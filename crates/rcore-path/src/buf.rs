use core::ffi::{CStr, c_char};
use core::fmt;
use core::mem::MaybeUninit;
use core::str;

use rcore_alloc::{AllocError, Arena};
use rcore_bytes::ByteBuf;

use super::slice::{Component, FilePath, PathError, PathSlice};

/// Bounded, mutable path builder maintaining an inline trailing NUL (`0x00`) invariant.
///
/// Backed by a caller-supplied stack slice or [`Arena`], `PathBuf` always reserves 1 byte
/// for the trailing NUL so [`Self::as_cstr`] and [`Self::as_file_path`] are O(1), zero-copy,
/// and zero-allocation.
pub struct PathBuf<'a> {
    // Invariant:
    // - `inner.capacity() >= 1`
    // - `inner.len() >= 1`
    // - `inner.as_bytes()[inner.len() - 1] == 0`
    // - `inner.as_bytes()[..inner.len() - 1]` contains NO `0x00` bytes.
    inner: ByteBuf<'a>,
}

impl fmt::Debug for PathBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.as_path_slice(), f)
    }
}

impl<'a> PathBuf<'a> {
    /// Wraps a stack or arena slice. Requires `buf.len() >= 1` for the mandatory trailing NUL.
    /// Usable path capacity is `buf.len() - 1`.
    #[inline]
    pub fn from_uninit_slice(buf: &'a mut [MaybeUninit<u8>]) -> Result<Self, PathError> {
        if buf.is_empty() {
            return Err(PathError::CapacityExceeded);
        }
        let mut inner = ByteBuf::from_uninit_slice(buf);
        inner.put_u8(0).map_err(|_| PathError::CapacityExceeded)?;
        Ok(Self { inner })
    }

    /// Allocates a `PathBuf` in `arena` that can hold up to `max_bytes` path bytes
    /// (allocating `max_bytes + 1` bytes to include the inline trailing NUL).
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, max_bytes: usize) -> Result<Self, AllocError> {
        let total = max_bytes.checked_add(1).ok_or(AllocError::LayoutOverflow)?;
        let mut inner = ByteBuf::new_in(arena, total)?;
        let _ = inner.put_u8(0);
        Ok(Self { inner })
    }

    /// Current path byte length, excluding the trailing NUL.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.inner.len().saturating_sub(1)
    }

    /// Maximum path byte length, excluding the trailing NUL.
    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.inner.capacity().saturating_sub(1)
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.capacity().saturating_sub(self.len())
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes().split_at(self.len()).0
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes_with_nul(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    #[inline]
    pub const fn as_str(&self) -> Result<&str, str::Utf8Error> {
        str::from_utf8(self.as_bytes())
    }

    /// O(1), zero-copy view as a NUL-terminated `&CStr`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_cstr(&self) -> &CStr {
        // SAFETY: `PathBuf` maintains the invariant that `inner.as_bytes()` ends with `0x00`
        // and contains no interior NUL bytes.
        unsafe { CStr::from_bytes_with_nul_unchecked(self.inner.as_bytes()) }
    }

    /// O(1), zero-copy view as a [`FilePath`] for syscalls.
    #[must_use]
    #[inline]
    pub const fn as_file_path(&self) -> FilePath<'_> {
        FilePath::from_cstr(self.as_cstr())
    }

    /// O(1), zero-copy view as a [`PathSlice`].
    #[must_use]
    #[inline]
    pub const fn as_path_slice(&self) -> PathSlice<'_> {
        PathSlice::from_cstr(self.as_cstr())
    }

    #[must_use]
    #[inline]
    pub const fn as_c_ptr(&self) -> *const c_char {
        self.as_cstr().as_ptr()
    }

    /// Resets the path to empty (`""`, with trailing NUL at index 0).
    #[inline]
    pub fn clear(&mut self) {
        self.inner.clear();
        let _ = self.inner.put_u8(0);
    }

    /// Replaces the entire buffer with `path`.
    #[inline]
    pub fn set(&mut self, path: PathSlice<'_>) -> Result<(), PathError> {
        let bytes = path.as_bytes();
        if bytes.len() > self.capacity() {
            return Err(PathError::CapacityExceeded);
        }
        self.inner.clear();
        let _ = self.inner.put_slice(bytes);
        let _ = self.inner.put_u8(0);
        Ok(())
    }

    /// Validates `bytes` for interior NULs and replaces the buffer.
    #[inline]
    pub fn set_bytes(&mut self, bytes: &[u8]) -> Result<(), PathError> {
        let slice = PathSlice::from_bytes(bytes)?;
        self.set(slice)
    }

    /// Appends `path` following POSIX path join semantics.
    ///
    /// If `path` is absolute, it replaces the current contents. Otherwise, a `/` separator
    /// is inserted if `self` is non-empty and does not already end with `/`.
    pub fn push(&mut self, path: PathSlice<'_>) -> Result<(), PathError> {
        if path.is_absolute() {
            return self.set(path);
        }
        let add = path.as_bytes();
        if add.is_empty() {
            return Ok(());
        }
        let cur_len = self.len();
        let need_sep = cur_len > 0 && !self.as_path_slice().has_trailing_slash();
        let needed = add
            .len()
            .checked_add(usize::from(need_sep))
            .ok_or(PathError::CapacityExceeded)?;
        if needed > self.remaining() {
            return Err(PathError::CapacityExceeded);
        }

        // Remove trailing NUL, append separator + segment + trailing NUL.
        self.inner.truncate(cur_len);
        if need_sep {
            let _ = self.inner.put_u8(b'/');
        }
        let _ = self.inner.put_slice(add);
        let _ = self.inner.put_u8(0);
        Ok(())
    }

    /// Validates `bytes` and appends it via [`Self::push`].
    #[inline]
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), PathError> {
        let slice = PathSlice::from_bytes(bytes)?;
        self.push(slice)
    }

    /// Appends a single validated normal component (rejecting empty, `/`, `.`, `..`).
    pub fn push_component(&mut self, name: PathSlice<'_>) -> Result<(), PathError> {
        let bytes = name.as_bytes();
        if bytes.is_empty()
            || bytes == b"."
            || bytes == b".."
            || rcore_sys::mem::find_byte(bytes, b'/').is_some()
        {
            return Err(PathError::InvalidComponent);
        }
        self.push(name)
    }

    /// Truncates `self` to its [`PathSlice::parent`], returning `true` if modified.
    pub fn pop(&mut self) -> bool {
        let Some(parent) = self.as_path_slice().parent() else {
            return false;
        };
        let new_len = parent.len();
        self.inner.truncate(new_len);
        let _ = self.inner.put_u8(0);
        true
    }

    /// Lexically normalizes `src` into `self` without allocation.
    ///
    /// - Collapses repeated `/` and `.` segments.
    /// - Resolves `..` against preceding normal components.
    /// - Clamps `..` at `/` for absolute paths (`/../../a` -> `/a`).
    /// - Preserves leading `..` for relative paths (`a/../../b` -> `../b`).
    /// - Produces `.` when a non-empty relative path normalizes to empty (`./a/..` -> `.`).
    /// - Leaves `self` completely unmodified on `Err`.
    #[inline]
    pub fn normalize_from(&mut self, src: PathSlice<'_>) -> Result<(), PathError> {
        self.normalize_impl(src, false)
    }

    /// Capability-safe lexical normalization into `self`.
    ///
    /// Rejects absolute paths and any `..` that would escape the capability directory root
    /// with [`PathError::EscapesRoot`], leaving `self` completely unmodified on `Err`.
    #[inline]
    pub fn normalize_beneath(&mut self, src: PathSlice<'_>) -> Result<(), PathError> {
        self.normalize_impl(src, true)
    }

    #[allow(unsafe_code)]
    fn normalize_impl(&mut self, src: PathSlice<'_>, confine: bool) -> Result<(), PathError> {
        const STACK_NORM_MAX: usize = 512;

        let bytes = src.as_bytes();
        let is_abs = matches!(bytes.first(), Some(&b'/'));
        if confine && is_abs {
            return Err(PathError::EscapesRoot);
        }
        if bytes.is_empty() {
            self.clear();
            return Ok(());
        }

        // Fast path: already-normalized paths copy in a single `memcpy`.
        if is_already_clean_path(bytes) {
            return self.set(src);
        }

        // Single-pass right-to-left stack normalizer for all paths up to 512 bytes.
        if bytes.len() <= STACK_NORM_MAX {
            return self.normalize_stack_fast(bytes, is_abs, confine);
        }

        self.normalize_two_pass_large(src, is_abs, confine)
    }

    #[allow(unsafe_code)]
    fn normalize_stack_fast(
        &mut self,
        bytes: &[u8],
        is_abs: bool,
        confine: bool,
    ) -> Result<(), PathError> {
        let mut tmp = [const { MaybeUninit::<u8>::uninit() }; 513];
        let (mut rem_out, nul_tail) = tmp.split_at_mut(512);
        if let [nul, ..] = nul_tail {
            let _ = nul.write(0);
        }

        let mut body = bytes.split_at(usize::from(is_abs)).1;
        let mut skip_parents = 0usize;
        let mut wrote_any = false;

        loop {
            while let [rest @ .., b'/'] = body {
                body = rest;
            }
            if body.is_empty() {
                break;
            }

            let mut cur = body;
            while let [rest @ .., last] = cur {
                if *last == b'/' {
                    break;
                }
                cur = rest;
            }
            let seg = body.split_at(cur.len()).1;
            body = if let [before_slash @ .., _] = cur {
                before_slash
            } else {
                b""
            };

            if seg == b"." {
                continue;
            }
            if seg == b".." {
                skip_parents = skip_parents.wrapping_add(1);
                continue;
            }
            if skip_parents > 0 {
                skip_parents = skip_parents.wrapping_sub(1);
                continue;
            }

            if wrote_any && let [before_sep @ .., sep] = rem_out {
                let _ = sep.write(b'/');
                rem_out = before_sep;
            }
            let seg_len = seg.len();
            let new_len = rem_out.len().wrapping_sub(seg_len);
            let (before, dst_seg) = rem_out.split_at_mut(new_len);
            rem_out = before;
            let dst_ptr = dst_seg.as_mut_ptr().cast::<u8>();
            let src_ptr = seg.as_ptr();
            // SAFETY: `dst_seg` (`seg_len` bytes in `tmp`) and `seg` are valid and disjoint.
            let _ = unsafe { rcore_sys::mem::copy_nonoverlapping_bytes(dst_ptr, src_ptr, seg_len) };
            wrote_any = true;
        }

        if confine && skip_parents > 0 {
            return Err(PathError::EscapesRoot);
        }

        if is_abs {
            if let [before @ .., root] = rem_out {
                let _ = root.write(b'/');
                rem_out = before;
            }
        } else {
            while skip_parents > 0 {
                skip_parents = skip_parents.wrapping_sub(1);
                if wrote_any && let [before_sep @ .., sep] = rem_out {
                    let _ = sep.write(b'/');
                    rem_out = before_sep;
                }
                if let [before_dots @ .., d0, d1] = rem_out {
                    let _ = d0.write(b'.');
                    let _ = d1.write(b'.');
                    rem_out = before_dots;
                }
                wrote_any = true;
            }
            if !wrote_any && let [before @ .., dot] = rem_out {
                let _ = dot.write(b'.');
                rem_out = before;
            }
        }

        let start_idx = rem_out.len();
        let final_len = 512usize.wrapping_sub(start_idx);
        if final_len > self.capacity() {
            return Err(PathError::CapacityExceeded);
        }

        let total_with_nul = final_len.wrapping_add(1);
        self.inner.clear();
        let dst_ptr = self.inner.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let (_, init_slice) = tmp.split_at(start_idx);
        let src_ptr = init_slice.as_ptr().cast::<u8>();
        // SAFETY: `tmp[start_idx..=512]` (`total_with_nul` bytes) was fully initialized above,
        // and `self.inner` has `>= total_with_nul` writable spare bytes disjoint from `tmp`.
        let _ =
            unsafe { rcore_sys::mem::copy_nonoverlapping_bytes(dst_ptr, src_ptr, total_with_nul) };
        // SAFETY: `0..total_with_nul` was initialized by `copy_nonoverlapping_bytes`.
        unsafe {
            self.inner.set_len(total_with_nul);
        }
        Ok(())
    }

    #[cold]
    #[allow(unsafe_code)]
    fn normalize_two_pass_large(
        &mut self,
        src: PathSlice<'_>,
        is_abs: bool,
        confine: bool,
    ) -> Result<(), PathError> {
        let mut skip_parents = 0usize;
        let mut kept_count = 0usize;
        let mut kept_bytes = 0usize;
        for comp in src.components().rev() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    skip_parents = skip_parents.wrapping_add(1);
                }
                Component::Normal(seg) => {
                    if skip_parents > 0 {
                        skip_parents = skip_parents.wrapping_sub(1);
                    } else {
                        kept_count = kept_count.wrapping_add(1);
                        kept_bytes = kept_bytes.wrapping_add(seg.len());
                    }
                }
            }
        }

        if confine && skip_parents > 0 {
            return Err(PathError::EscapesRoot);
        }

        let lead_parents = if is_abs { 0 } else { skip_parents };
        let total_segs = lead_parents
            .checked_add(kept_count)
            .ok_or(PathError::CapacityExceeded)?;

        if total_segs == 0 {
            if self.capacity() < 1 {
                return Err(PathError::CapacityExceeded);
            }
            self.inner.clear();
            let _ = self.inner.put_array([if is_abs { b'/' } else { b'.' }, 0]);
            return Ok(());
        }

        let final_len = usize::from(is_abs)
            .checked_add(
                lead_parents
                    .checked_mul(2)
                    .ok_or(PathError::CapacityExceeded)?,
            )
            .and_then(|n| n.checked_add(kept_bytes))
            .and_then(|n| n.checked_add(total_segs.wrapping_sub(1)))
            .ok_or(PathError::CapacityExceeded)?;

        if final_len > self.capacity() {
            return Err(PathError::CapacityExceeded);
        }

        self.inner.clear();
        let total_with_nul = final_len.wrapping_add(1);
        let (dst, _) = self.inner.spare_capacity_mut().split_at_mut(total_with_nul);
        write_normalized_backward(dst, src, lead_parents);
        // SAFETY: `write_normalized_backward` initialized every byte in `dst[..total_with_nul]`.
        unsafe {
            self.inner.set_len(total_with_nul);
        }
        Ok(())
    }
}

#[allow(unsafe_code)]
fn write_normalized_backward(
    dst: &mut [MaybeUninit<u8>],
    src: PathSlice<'_>,
    mut rem_parents: usize,
) {
    let mut rem = dst;
    if let [before @ .., nul] = rem {
        let _ = nul.write(0);
        rem = before;
    }

    let mut skip = 0usize;
    for comp in src.components().rev() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                skip = skip.wrapping_add(1);
            }
            Component::Normal(seg) => {
                if skip > 0 {
                    skip = skip.wrapping_sub(1);
                } else {
                    let seg_bytes = seg.as_bytes();
                    let seg_len = seg_bytes.len();
                    let new_len = rem.len().wrapping_sub(seg_len);
                    let (before, dst_seg) = rem.split_at_mut(new_len);
                    rem = before;
                    if seg_len > 0 {
                        let dst_ptr = dst_seg.as_mut_ptr().cast::<u8>();
                        let src_ptr = seg_bytes.as_ptr();
                        // SAFETY: `dst_seg` and `seg_bytes` are disjoint valid `seg_len`-byte slices.
                        let _ = unsafe {
                            rcore_sys::mem::copy_nonoverlapping_bytes(dst_ptr, src_ptr, seg_len)
                        };
                    }
                    if let [before_sep @ .., sep] = rem {
                        let _ = sep.write(b'/');
                        rem = before_sep;
                    }
                }
            }
        }
    }

    while rem_parents > 0 {
        rem_parents = rem_parents.wrapping_sub(1);
        if let [before_dots @ .., d0, d1] = rem {
            let _ = d0.write(b'.');
            let _ = d1.write(b'.');
            rem = before_dots;
        }
        if let [before_sep @ .., sep] = rem {
            let _ = sep.write(b'/');
            rem = before_sep;
        }
    }
    debug_assert!(rem.is_empty());
}

/// Fast check returning `true` when non-empty `bytes` is guaranteed already lexically normalized
/// (and free of `..` components). May conservatively return `false`, falling back to 2-pass scan.
#[inline]
const fn is_already_clean_path(bytes: &[u8]) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const SLASH: u64 = 0x2f2f_2f2f_2f2f_2f2f;
    // `'.'` (`0x2e`) and `'/'` (`0x2f`) differ only in bit 0: `(b & 0xfe) == 0x2e`.
    const DOT_OR_SLASH_MASK: u64 = 0xfefe_fefe_fefe_fefe;
    const DOT_PAT: u64 = 0x2e2e_2e2e_2e2e_2e2e;

    let len = bytes.len();
    if len <= 1 {
        return true;
    }
    if matches!(bytes.last(), Some(&b'/')) {
        return false;
    }
    if matches!(bytes, [b'.', b'/' | b'.', ..]) {
        return false;
    }

    if len < 9 {
        let mut cur = bytes;
        while let [a, rest @ ..] = cur {
            if *a == b'/'
                && let [b, ..] = rest
                && (*b & 0xfe) == 0x2e
            {
                return false;
            }
            cur = rest;
        }
        return true;
    }

    let mut cur = bytes;
    while cur.len() >= 9 {
        if let (Some(&c0), Some((_, after1))) = (cur.first_chunk::<8>(), cur.split_first())
            && let Some(&c1) = after1.first_chunk::<8>()
        {
            let w0 = u64::from_le_bytes(c0);
            let w1 = u64::from_le_bytes(c1);
            let comb = (w0 ^ SLASH) | ((w1 & DOT_OR_SLASH_MASK) ^ DOT_PAT);
            if (comb.wrapping_sub(LO) & !comb & HI) != 0 {
                return false;
            }
        }
        cur = cur.split_at(8).1;
    }

    if cur.len() >= 2 {
        let (_, tail) = bytes.split_at(len.wrapping_sub(9));
        if let (Some(&c0), Some((_, after1))) = (tail.first_chunk::<8>(), tail.split_first())
            && let Some(&c1) = after1.first_chunk::<8>()
        {
            let w0 = u64::from_le_bytes(c0);
            let w1 = u64::from_le_bytes(c1);
            let comb = (w0 ^ SLASH) | ((w1 & DOT_OR_SLASH_MASK) ^ DOT_PAT);
            if (comb.wrapping_sub(LO) & !comb & HI) != 0 {
                return false;
            }
        }
    }

    true
}

impl PartialEq<PathSlice<'_>> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &PathSlice<'_>) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq<[u8]> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        self.as_bytes() == other
    }
}

impl PartialEq<&[u8]> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_bytes() == *other
    }
}

impl PartialEq<str> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq<&str> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for PathBuf<'_> {}
