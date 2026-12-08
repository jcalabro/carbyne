//! Streaming, zero-allocation, path-safe USTAR / PAX `tar` archive reader and writer.
//!
//! Validates every entry path and link target via [`carbyne_path::PathSlice`] to reject absolute
//! paths, `..` traversal escapes, and interior NUL bytes by default.

use core::fmt;
use core::mem::MaybeUninit;

use carbyne_bytes::ByteBuf;
use carbyne_path::{Component, FileMode, PathSlice};

const BLOCK_SIZE: usize = 512;

/// Entry kind stored in a tar header's `typeflag` byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryType {
    Regular,
    HardLink,
    SymLink,
    CharDevice,
    BlockDevice,
    Directory,
    Fifo,
    Other(u8),
}

impl EntryType {
    #[must_use]
    #[inline]
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0 | b'0' => Self::Regular,
            b'1' => Self::HardLink,
            b'2' => Self::SymLink,
            b'3' => Self::CharDevice,
            b'4' => Self::BlockDevice,
            b'5' => Self::Directory,
            b'6' => Self::Fifo,
            other => Self::Other(other),
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Regular => b'0',
            Self::HardLink => b'1',
            Self::SymLink => b'2',
            Self::CharDevice => b'3',
            Self::BlockDevice => b'4',
            Self::Directory => b'5',
            Self::Fifo => b'6',
            Self::Other(b) => b,
        }
    }
}

/// Path validation policy applied by [`TarReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PathPolicy {
    /// Reject absolute paths, `..` traversal, interior NULs, empty paths, and escaping links.
    #[default]
    StrictRelative,

    /// Allow raw NUL-free paths without lexical traversal enforcement.
    Permissive,
}

/// Limits & safety policy for [`TarReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TarLimits {
    pub path_policy: PathPolicy,
    pub max_entries: usize,
    pub max_entry_size: u64,
}

impl Default for TarLimits {
    fn default() -> Self {
        Self {
            path_policy: PathPolicy::StrictRelative,
            max_entries: 65_536,
            max_entry_size: 256 * 1024 * 1024,
        }
    }
}

/// Error returned while parsing or writing a tar archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TarError {
    Truncated,
    InvalidHeader,
    ChecksumMismatch,
    InvalidNumber,
    UnsafePath,
    LimitExceeded,
    OutputTooSmall,
    PathTooLong,
}

impl fmt::Display for TarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Truncated => "truncated tar archive",
            Self::InvalidHeader => "malformed tar header or PAX record",
            Self::ChecksumMismatch => "tar header checksum mismatch",
            Self::InvalidNumber => "invalid numeric field in tar header",
            Self::UnsafePath => "tar entry path or link target violates path safety policy",
            Self::LimitExceeded => "tar archive exceeded entry count or size limit",
            Self::OutputTooSmall => "destination ByteBuf lacked capacity for tar archive",
            Self::PathTooLong => "path exceeds tar field limit",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for TarError {}

/// Validated zero-copy tar entry yielded by [`TarReader::next_entry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarEntry<'a> {
    pub path: PathSlice<'a>,
    pub link_name: Option<PathSlice<'a>>,
    pub entry_type: EntryType,
    pub mode: FileMode,
    pub uid: u64,
    pub gid: u64,
    pub size: u64,
    pub mtime: u64,
    pub data: &'a [u8],
}

/// Validates a path against `PathPolicy` using `carbyne-path`.
fn validate_path(raw: &[u8], policy: PathPolicy) -> Result<PathSlice<'_>, TarError> {
    let trimmed = raw.strip_suffix(b"/").unwrap_or(raw);
    let ps = PathSlice::from_bytes(raw).map_err(|_| TarError::UnsafePath)?;
    if policy == PathPolicy::Permissive {
        return Ok(ps);
    }

    if trimmed.is_empty() || ps.is_absolute() || !ps.is_lexically_beneath() {
        return Err(TarError::UnsafePath);
    }

    // Reject backslashes (Windows-style traversal) and ASCII control characters.
    if raw.iter().any(|&b| b == b'\\' || b < 0x20) {
        return Err(TarError::UnsafePath);
    }

    Ok(ps)
}

/// Validates a symlink/hardlink target relative to the entry's parent directory.
fn validate_link_target<'a>(
    entry_path: PathSlice<'_>,
    target_raw: &'a [u8],
    policy: PathPolicy,
) -> Result<PathSlice<'a>, TarError> {
    let target = PathSlice::from_bytes(target_raw).map_err(|_| TarError::UnsafePath)?;
    if policy == PathPolicy::Permissive {
        return Ok(target);
    }

    if target.is_empty() || target.is_absolute() {
        return Err(TarError::UnsafePath);
    }

    if target_raw.iter().any(|&b| b == b'\\' || b < 0x20) {
        return Err(TarError::UnsafePath);
    }

    // Compute lexical depth of entry's parent directory and verify target never climbs above root.
    let mut depth: isize = 0;
    if let Some(parent) = entry_path.parent() {
        for comp in parent.components() {
            match comp {
                Component::ParentDir => depth -= 1,
                Component::Normal(_) => depth += 1,
                Component::CurDir | Component::RootDir => {}
            }
        }
    }

    for comp in target.components() {
        match comp {
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(TarError::UnsafePath);
                }
            }
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::RootDir => return Err(TarError::UnsafePath),
        }
    }

    Ok(target)
}

fn trim_nul_and_space(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = field.get(..end).unwrap_or(&[]);
    let mut start = 0usize;
    while start < s.len() && matches!(s.get(start), Some(b' ' | b'\t')) {
        start += 1;
    }

    let mut stop = s.len();
    while stop > start && matches!(s.get(stop - 1), Some(b' ' | b'\t')) {
        stop -= 1;
    }

    s.get(start..stop).unwrap_or(&[])
}

fn trim_nul(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    field.get(..end).unwrap_or(&[])
}

fn parse_tar_number(field: &[u8]) -> Result<u64, TarError> {
    if let Some(&first) = field.first()
        && (first & 0x80) != 0
    {
        // GNU/POSIX base-256 big-endian binary encoding (positive values have bit 6 clear).
        if (first & 0x40) != 0 {
            return Err(TarError::InvalidNumber);
        }

        let mut val = u64::from(first & 0x3f);
        for &b in field.get(1..).unwrap_or(&[]) {
            val = val.checked_shl(8).ok_or(TarError::InvalidNumber)? | u64::from(b);
        }

        return Ok(val);
    }

    let s = trim_nul_and_space(field);
    if s.is_empty() {
        return Ok(0);
    }

    let mut val = 0u64;
    for &b in s {
        if !(b'0'..=b'7').contains(&b) {
            return Err(TarError::InvalidNumber);
        }

        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(TarError::InvalidNumber)?;
    }

    Ok(val)
}

fn verify_header_checksum(hdr: &[u8; BLOCK_SIZE]) -> Result<(), TarError> {
    let expected = parse_tar_number(hdr.get(148..156).unwrap_or(&[]))?;
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;

    for (i, &b) in hdr.iter().enumerate() {
        let byte = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += u64::from(byte);
        #[allow(clippy::cast_possible_wrap)]
        {
            signed_sum += i64::from(byte as i8);
        }
    }

    if unsigned_sum == expected || (signed_sum >= 0 && signed_sum.cast_unsigned() == expected) {
        Ok(())
    } else {
        Err(TarError::ChecksumMismatch)
    }
}

fn parse_pax_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }

    let mut val = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }

        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }

    Some(val)
}

#[derive(Default)]
struct PaxOverrides<'a> {
    path: Option<&'a [u8]>,
    linkpath: Option<&'a [u8]>,
    size: Option<u64>,
    uid: Option<u64>,
    gid: Option<u64>,
    mtime: Option<u64>,
}

fn parse_pax_records<'a>(data: &'a [u8], out: &mut PaxOverrides<'a>) -> Result<(), TarError> {
    let mut pos = 0usize;
    while pos < data.len() {
        let rem = data.get(pos..).unwrap_or(&[]);
        let sp = rem
            .iter()
            .position(|&b| b == b' ')
            .ok_or(TarError::InvalidHeader)?;
        let len_u64 = parse_pax_u64(rem.get(..sp).unwrap_or(&[])).ok_or(TarError::InvalidHeader)?;
        let rec_len = usize::try_from(len_u64).map_err(|_| TarError::InvalidHeader)?;
        if rec_len <= sp + 2 || pos + rec_len > data.len() {
            return Err(TarError::InvalidHeader);
        }

        let rec = data
            .get(pos..pos + rec_len)
            .ok_or(TarError::InvalidHeader)?;
        if rec.last() != Some(&b'\n') {
            return Err(TarError::InvalidHeader);
        }

        let kv = rec.get(sp + 1..rec_len - 1).unwrap_or(&[]);
        let eq = kv
            .iter()
            .position(|&b| b == b'=')
            .ok_or(TarError::InvalidHeader)?;
        let key = kv.get(..eq).unwrap_or(&[]);
        let val = kv.get(eq + 1..).unwrap_or(&[]);

        match key {
            b"path" => out.path = Some(val),
            b"linkpath" => out.linkpath = Some(val),
            b"size" => out.size = Some(parse_pax_u64(val).ok_or(TarError::InvalidNumber)?),
            b"uid" => out.uid = Some(parse_pax_u64(val).ok_or(TarError::InvalidNumber)?),
            b"gid" => out.gid = Some(parse_pax_u64(val).ok_or(TarError::InvalidNumber)?),
            b"mtime" => {
                let sec = val.split(|&b| b == b'.').next().unwrap_or(b"");
                if let Some(m) = parse_pax_u64(sec) {
                    out.mtime = Some(m);
                }
            }
            _ => {}
        }

        pos += rec_len;
    }

    Ok(())
}

/// Zero-allocation streaming reader for USTAR / PAX / GNU-longname tar archives.
#[derive(Debug)]
pub struct TarReader<'a> {
    data: &'a [u8],
    pos: usize,
    limits: TarLimits,
    entries_seen: usize,
    global_pax: Option<&'a [u8]>,
}

impl<'a> TarReader<'a> {
    #[must_use]
    #[inline]
    pub const fn new(data: &'a [u8]) -> Self {
        Self::with_limits(
            data,
            TarLimits {
                path_policy: PathPolicy::StrictRelative,
                max_entries: 65_536,
                max_entry_size: 256 * 1024 * 1024,
            },
        )
    }

    #[must_use]
    #[inline]
    pub const fn with_limits(data: &'a [u8], limits: TarLimits) -> Self {
        Self {
            data,
            pos: 0,
            limits,
            entries_seen: 0,
            global_pax: None,
        }
    }

    /// Reads and validates the next archive entry, returning `Ok(None)` at EOF.
    ///
    /// Uses caller-provided `path_buf` only when combining a USTAR `prefix` + `name` (<= 256 bytes);
    /// single-field and PAX paths borrow directly from the archive slice.
    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    pub fn next_entry<'p>(
        &mut self,
        path_buf: &'p mut [u8; 256],
    ) -> Result<Option<TarEntry<'p>>, TarError>
    where
        'a: 'p,
    {
        let mut next_pax: Option<&'a [u8]> = None;
        let mut gnu_longname: Option<&'a [u8]> = None;
        let mut gnu_longlink: Option<&'a [u8]> = None;

        loop {
            if self.pos == self.data.len() {
                return Ok(None);
            }

            let hdr_slice = self
                .data
                .get(self.pos..self.pos + BLOCK_SIZE)
                .ok_or(TarError::Truncated)?;
            let hdr: &[u8; BLOCK_SIZE] = hdr_slice.try_into().map_err(|_| TarError::Truncated)?;
            self.pos += BLOCK_SIZE;

            if hdr.iter().all(|&b| b == 0) {
                // Zero block marks EOF (skip optional second zero block).
                if let Some(next_blk) = self.data.get(self.pos..self.pos + BLOCK_SIZE)
                    && next_blk.iter().all(|&b| b == 0)
                {
                    self.pos += BLOCK_SIZE;
                }

                return Ok(None);
            }

            verify_header_checksum(hdr)?;

            let typeflag = hdr[156];
            let raw_size = parse_tar_number(hdr.get(124..136).unwrap_or(&[]))?;

            // Handle PAX (`x`/`g`) and GNU (`L`/`K`) metadata headers transparently.
            if matches!(typeflag, b'x' | b'g' | b'L' | b'K') {
                let meta_len = usize::try_from(raw_size).map_err(|_| TarError::LimitExceeded)?;
                if meta_len > 64 * 1024 {
                    return Err(TarError::LimitExceeded);
                }

                let payload = self
                    .data
                    .get(self.pos..self.pos + meta_len)
                    .ok_or(TarError::Truncated)?;
                let padded = meta_len
                    .checked_add(BLOCK_SIZE - 1)
                    .map(|v| v & !(BLOCK_SIZE - 1))
                    .ok_or(TarError::Truncated)?;
                self.pos = self.pos.checked_add(padded).ok_or(TarError::Truncated)?;
                if self.pos > self.data.len() {
                    return Err(TarError::Truncated);
                }

                match typeflag {
                    b'x' => next_pax = Some(payload),
                    b'g' => self.global_pax = Some(payload),
                    b'L' => gnu_longname = Some(trim_nul(payload)),
                    b'K' => gnu_longlink = Some(trim_nul(payload)),
                    _ => {}
                }

                continue;
            }

            self.entries_seen += 1;
            if self.entries_seen > self.limits.max_entries {
                return Err(TarError::LimitExceeded);
            }

            let mut pax = PaxOverrides::default();
            if let Some(gp) = self.global_pax {
                parse_pax_records(gp, &mut pax)?;
            }

            if let Some(np) = next_pax {
                parse_pax_records(np, &mut pax)?;
            }

            let size = pax.size.unwrap_or(raw_size);
            if size > self.limits.max_entry_size {
                return Err(TarError::LimitExceeded);
            }

            let size_usize = usize::try_from(size).map_err(|_| TarError::LimitExceeded)?;
            let data = self
                .data
                .get(self.pos..self.pos + size_usize)
                .ok_or(TarError::Truncated)?;
            let padded = size_usize
                .checked_add(BLOCK_SIZE - 1)
                .map(|v| v & !(BLOCK_SIZE - 1))
                .ok_or(TarError::Truncated)?;
            self.pos = self.pos.checked_add(padded).ok_or(TarError::Truncated)?;
            if self.pos > self.data.len() {
                return Err(TarError::Truncated);
            }

            let mode_raw = parse_tar_number(hdr.get(100..108).unwrap_or(&[]))? as u32;
            let mode = FileMode::from_bits(mode_raw & 0o7777).ok_or(TarError::InvalidNumber)?;
            let uid = pax
                .uid
                .unwrap_or(parse_tar_number(hdr.get(108..116).unwrap_or(&[]))?);
            let gid = pax
                .gid
                .unwrap_or(parse_tar_number(hdr.get(116..124).unwrap_or(&[]))?);
            let mtime = pax
                .mtime
                .unwrap_or(parse_tar_number(hdr.get(136..148).unwrap_or(&[]))?);

            let raw_path: &'p [u8] = if let Some(p) = pax.path.or(gnu_longname) {
                p
            } else {
                let name = trim_nul(hdr.get(0..100).unwrap_or(&[]));
                let magic = hdr.get(257..263).unwrap_or(&[]);
                let prefix = if magic == b"ustar\0" || magic == b"ustar " {
                    trim_nul(hdr.get(345..500).unwrap_or(&[]))
                } else {
                    b""
                };

                if prefix.is_empty() {
                    name
                } else {
                    let total = prefix.len() + 1 + name.len();
                    if total > path_buf.len() {
                        return Err(TarError::PathTooLong);
                    }

                    if let Some(d) = path_buf.get_mut(..prefix.len()) {
                        d.copy_from_slice(prefix);
                    }

                    if let Some(slash) = path_buf.get_mut(prefix.len()) {
                        *slash = b'/';
                    }

                    if let Some(d) = path_buf.get_mut(prefix.len() + 1..total) {
                        d.copy_from_slice(name);
                    }

                    path_buf.get(..total).unwrap_or(&[])
                }
            };

            let path = validate_path(raw_path, self.limits.path_policy)?;
            let entry_type = EntryType::from_byte(typeflag);

            let raw_link = pax
                .linkpath
                .or(gnu_longlink)
                .unwrap_or_else(|| trim_nul(hdr.get(157..257).unwrap_or(&[])));
            let link_name = if raw_link.is_empty() {
                None
            } else {
                Some(validate_link_target(
                    path,
                    raw_link,
                    self.limits.path_policy,
                )?)
            };

            return Ok(Some(TarEntry {
                path,
                link_name,
                entry_type,
                mode,
                uid,
                gid,
                size,
                mtime,
                data,
            }));
        }
    }
}

// =============================================================================
// USTAR / PAX Writer
// =============================================================================

fn write_octal(dst: &mut [u8], mut val: u64) -> Result<(), TarError> {
    if dst.len() < 2 {
        return Err(TarError::InvalidHeader);
    }

    let last = dst.len() - 1;
    if let Some(slot) = dst.get_mut(last) {
        *slot = 0;
    }

    for i in (0..last).rev() {
        #[allow(clippy::cast_possible_truncation)]
        let digit = b'0' + (val & 7) as u8;
        if let Some(slot) = dst.get_mut(i) {
            *slot = digit;
        }

        val >>= 3;
    }

    if val != 0 {
        return Err(TarError::InvalidNumber);
    }

    Ok(())
}

fn finalize_header(hdr: &mut [u8; BLOCK_SIZE]) -> Result<(), TarError> {
    if let Some(chk) = hdr.get_mut(148..156) {
        chk.fill(b' ');
    }

    let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    if let Some(chk) = hdr.get_mut(148..155) {
        write_octal(chk, sum)?;
    }

    hdr[155] = b' ';
    Ok(())
}

fn format_pax_record(key: &[u8], val: &[u8], out: &mut ByteBuf<'_>) -> Result<(), TarError> {
    // Format: `<total_len> <key>=<val>\n`
    let base = 1 + key.len() + 1 + val.len() + 1;
    let mut digits = 1usize;
    let mut pow = 10usize;

    while base + digits >= pow {
        digits += 1;
        pow *= 10;
    }

    let total = base + digits;
    let mut num_buf = [0u8; 20];
    let mut n = total;
    let mut pos = num_buf.len();

    while n > 0 {
        pos -= 1;
        if let Some(slot) = num_buf.get_mut(pos) {
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = b'0' + (n % 10) as u8;
            }
        }

        n /= 10;
    }

    let _ = out
        .put_slice(num_buf.get(pos..).unwrap_or(b"0"))
        .map_err(|_| TarError::OutputTooSmall)?;
    out.put_u8(b' ').map_err(|_| TarError::OutputTooSmall)?;
    let _ = out.put_slice(key).map_err(|_| TarError::OutputTooSmall)?;
    out.put_u8(b'=').map_err(|_| TarError::OutputTooSmall)?;
    let _ = out.put_slice(val).map_err(|_| TarError::OutputTooSmall)?;
    out.put_u8(b'\n').map_err(|_| TarError::OutputTooSmall)?;
    Ok(())
}

/// Zero-allocation streaming USTAR/PAX tar archive writer into a [`ByteBuf`].
#[derive(Debug)]
pub struct TarWriter<'a, 'b> {
    out: &'a mut ByteBuf<'b>,
}

impl<'a, 'b> TarWriter<'a, 'b> {
    #[must_use]
    #[inline]
    pub const fn new(out: &'a mut ByteBuf<'b>) -> Self {
        Self { out }
    }

    /// Appends a regular file entry (validates path safety and auto-emits a PAX header if path > 100 bytes).
    pub fn append_file(
        &mut self,
        path: &str,
        mode: FileMode,
        mtime: u64,
        data: &[u8],
    ) -> Result<(), TarError> {
        self.append_entry(path, None, EntryType::Regular, mode, 0, 0, mtime, data)
    }

    /// Appends a directory entry.
    pub fn append_dir(&mut self, path: &str, mode: FileMode, mtime: u64) -> Result<(), TarError> {
        self.append_entry(path, None, EntryType::Directory, mode, 0, 0, mtime, b"")
    }

    /// Appends an arbitrary validated tar entry.
    #[allow(clippy::too_many_arguments)]
    pub fn append_entry(
        &mut self,
        path: &str,
        link_name: Option<&str>,
        entry_type: EntryType,
        mode: FileMode,
        uid: u64,
        gid: u64,
        mtime: u64,
        data: &[u8],
    ) -> Result<(), TarError> {
        let p = validate_path(path.as_bytes(), PathPolicy::StrictRelative)?;
        let raw_path = p.as_bytes();
        let raw_link = match link_name {
            Some(l) => {
                validate_link_target(p, l.as_bytes(), PathPolicy::StrictRelative)?.as_bytes()
            }
            None => b"",
        };

        let need_pax = raw_path.len() > 100 || raw_link.len() > 100;
        if need_pax {
            let mut pax_mem = [const { MaybeUninit::<u8>::uninit() }; 1024];
            let mut pax_buf = ByteBuf::from_uninit_slice(&mut pax_mem);
            if raw_path.len() > 100 {
                format_pax_record(b"path", raw_path, &mut pax_buf)?;
            }

            if raw_link.len() > 100 {
                format_pax_record(b"linkpath", raw_link, &mut pax_buf)?;
            }

            let pax_bytes = pax_buf.as_bytes();
            let mut phdr = [0u8; BLOCK_SIZE];
            let pax_name = b"PaxHeader/entry";
            if let Some(d) = phdr.get_mut(..pax_name.len()) {
                d.copy_from_slice(pax_name);
            }

            write_octal(phdr.get_mut(100..108).unwrap_or(&mut []), 0o644)?;
            write_octal(phdr.get_mut(108..116).unwrap_or(&mut []), 0)?;
            write_octal(phdr.get_mut(116..124).unwrap_or(&mut []), 0)?;

            write_octal(
                phdr.get_mut(124..136).unwrap_or(&mut []),
                pax_bytes.len() as u64,
            )?;

            write_octal(phdr.get_mut(136..148).unwrap_or(&mut []), mtime)?;
            phdr[156] = b'x';
            if let Some(m) = phdr.get_mut(257..263) {
                m.copy_from_slice(b"ustar\0");
            }

            if let Some(v) = phdr.get_mut(263..265) {
                v.copy_from_slice(b"00");
            }

            finalize_header(&mut phdr)?;
            let _ = self
                .out
                .put_slice(&phdr)
                .map_err(|_| TarError::OutputTooSmall)?;
            self.write_padded_data(pax_bytes)?;
        }

        let mut hdr = [0u8; BLOCK_SIZE];
        let name_copy = raw_path.len().min(100);
        if let (Some(d), Some(s)) = (hdr.get_mut(..name_copy), raw_path.get(..name_copy)) {
            d.copy_from_slice(s);
        }

        write_octal(
            hdr.get_mut(100..108).unwrap_or(&mut []),
            u64::from(mode.bits()),
        )?;

        write_octal(hdr.get_mut(108..116).unwrap_or(&mut []), uid)?;
        write_octal(hdr.get_mut(116..124).unwrap_or(&mut []), gid)?;
        write_octal(hdr.get_mut(124..136).unwrap_or(&mut []), data.len() as u64)?;
        write_octal(hdr.get_mut(136..148).unwrap_or(&mut []), mtime)?;
        hdr[156] = entry_type.to_byte();
        let link_copy = raw_link.len().min(100);
        if let (Some(d), Some(s)) = (hdr.get_mut(157..157 + link_copy), raw_link.get(..link_copy)) {
            d.copy_from_slice(s);
        }

        if let Some(m) = hdr.get_mut(257..263) {
            m.copy_from_slice(b"ustar\0");
        }

        if let Some(v) = hdr.get_mut(263..265) {
            v.copy_from_slice(b"00");
        }

        finalize_header(&mut hdr)?;

        let _ = self
            .out
            .put_slice(&hdr)
            .map_err(|_| TarError::OutputTooSmall)?;
        if !data.is_empty() {
            self.write_padded_data(data)?;
        }

        Ok(())
    }

    fn write_padded_data(&mut self, data: &[u8]) -> Result<(), TarError> {
        let _ = self
            .out
            .put_slice(data)
            .map_err(|_| TarError::OutputTooSmall)?;
        let rem = data.len() & (BLOCK_SIZE - 1);
        if rem != 0 {
            let pad = BLOCK_SIZE - rem;
            let zeros = [0u8; BLOCK_SIZE];
            let _ = self
                .out
                .put_slice(zeros.get(..pad).unwrap_or(&[]))
                .map_err(|_| TarError::OutputTooSmall)?;
        }

        Ok(())
    }

    /// Writes the mandatory two 512-byte zero EOF blocks.
    pub fn finish(self) -> Result<(), TarError> {
        let zeros = [0u8; BLOCK_SIZE];
        let _ = self
            .out
            .put_slice(&zeros)
            .map_err(|_| TarError::OutputTooSmall)?;
        let _ = self
            .out
            .put_slice(&zeros)
            .map_err(|_| TarError::OutputTooSmall)?;
        Ok(())
    }
}
