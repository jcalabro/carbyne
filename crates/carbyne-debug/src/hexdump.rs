//! Canonical `hexdump -C` / `xxd` formatter and annotated byte-diff.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Formatting options for [`format_hexdump`] and [`format_byte_diff`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HexdumpOptions {
    /// Starting offset printed in the left gutter.
    pub base_offset: u64,

    /// Number of input bytes rendered per line (clamped to `>= 1`).
    pub bytes_per_line: usize,

    /// Insert an extra space after every `group_size` bytes (`0` disables grouping).
    pub group_size: usize,

    /// Append the `|...|` printable ASCII gutter.
    pub show_ascii: bool,

    /// Collapse consecutive identical lines to a single `*` (hexdump) or `...` (byte-diff).
    pub collapse_duplicates: bool,

    /// Emit uppercase hex digits (`A-F`) instead of lowercase (`a-f`).
    pub uppercase: bool,

    /// Append a trailing offset summary line (standard `hexdump -C` trailer).
    pub show_final_offset: bool,
}

impl HexdumpOptions {
    /// Canonical `hexdump -C` style: 16 bytes/line, 8-byte groups, ASCII gutter, `*` collapse.
    #[must_use]
    pub const fn canonical() -> Self {
        Self {
            base_offset: 0,
            bytes_per_line: 16,
            group_size: 8,
            show_ascii: true,
            collapse_duplicates: true,
            uppercase: false,
            show_final_offset: false,
        }
    }

    /// `xxd`-like style: 16 bytes/line, 2-byte groups, ASCII gutter, no duplicate collapsing.
    #[must_use]
    pub const fn xxd() -> Self {
        Self {
            base_offset: 0,
            bytes_per_line: 16,
            group_size: 2,
            show_ascii: true,
            collapse_duplicates: false,
            uppercase: false,
            show_final_offset: false,
        }
    }
}

impl Default for HexdumpOptions {
    fn default() -> Self {
        Self::canonical()
    }
}

#[inline]
const fn hex_lut(uppercase: bool) -> &'static [u8; 16] {
    if uppercase { HEX_UPPER } else { HEX_LOWER }
}

fn put_hex_offset(offset: u64, lut: &[u8; 16], out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let mut buf = [0u8; 16];
    let width = if offset > u64::from(u32::MAX) { 16 } else { 8 };
    for i in 0..width {
        #[allow(clippy::cast_possible_truncation)]
        let shift = ((width - 1 - i) * 4) as u32;
        let nibble = ((offset >> shift) & 0x0F) as usize;
        if let (Some(dst), Some(&ch)) = (buf.get_mut(i), lut.get(nibble)) {
            *dst = ch;
        }
    }

    if let Some(slice) = buf.get(..width) {
        let _ = out.put_slice(slice)?;
    }

    Ok(())
}

#[inline]
fn put_hex_byte(byte: u8, lut: &[u8; 16], out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let hi = usize::from(byte >> 4);
    let lo = usize::from(byte & 0x0F);
    let pair = [
        lut.get(hi).copied().unwrap_or(b'0'),
        lut.get(lo).copied().unwrap_or(b'0'),
    ];

    let _ = out.put_slice(&pair)?;
    Ok(())
}

#[inline]
const fn printable_ascii(b: u8) -> u8 {
    if b >= 0x20 && b <= 0x7E { b } else { b'.' }
}

fn write_hex_columns(
    row: &[u8],
    bpl: usize,
    group: usize,
    lut: &[u8; 16],
    missing_marker: [u8; 2],
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    for i in 0..bpl {
        if i > 0 {
            out.put_u8(b' ')?;
            if group > 0 && i % group == 0 {
                out.put_u8(b' ')?;
            }
        }

        if let Some(&b) = row.get(i) {
            put_hex_byte(b, lut, out)?;
        } else {
            let _ = out.put_slice(&missing_marker)?;
        }
    }

    Ok(())
}

fn write_ascii_gutter(row: &[u8], out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let _ = out.put_slice(b"  |")?;
    for &b in row {
        out.put_u8(printable_ascii(b))?;
    }

    out.put_u8(b'|')?;
    Ok(())
}

#[allow(clippy::indexing_slicing)]
const HEX_PAIR_LOWER: [[u8; 2]; 256] = {
    let mut t = [[0u8; 2]; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = [HEX_LOWER[i >> 4], HEX_LOWER[i & 0x0F]];
        i += 1;
    }

    t
};

#[allow(clippy::indexing_slicing)]
const HEX_PAIR_UPPER: [[u8; 2]; 256] = {
    let mut t = [[0u8; 2]; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = [HEX_UPPER[i >> 4], HEX_UPPER[i & 0x0F]];
        i += 1;
    }

    t
};

/// Fast stack-buffered single-row formatter for `bpl <= 32` (emits ONE `ByteBuf::put_slice` per row).
///
/// Reuses caller's `line` scratch buffer (pre-filled with `b' '`) so full rows never call `memset`.
fn format_hexdump_row_fast(
    line_off: u64,
    row: &[u8],
    bpl: usize,
    opts: HexdumpOptions,
    line: &mut [u8; 176],
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let pairs = if opts.uppercase {
        &HEX_PAIR_UPPER
    } else {
        &HEX_PAIR_LOWER
    };

    let mut pos = 0usize;

    // 8- or 16-digit hex offset using 2-byte pair LUT
    let off_bytes = line_off.to_be_bytes();
    let start_byte = if line_off > u64::from(u32::MAX) { 0 } else { 4 };
    for &ob in off_bytes.get(start_byte..).unwrap_or(&[]) {
        let p = pairs.get(usize::from(ob)).copied().unwrap_or(*b"00");
        if let Some(dst) = line.get_mut(pos..pos + 2) {
            dst.copy_from_slice(&p);
        }

        pos += 2;
    }

    if let Some(dst) = line.get_mut(pos..pos + 2) {
        dst.copy_from_slice(b"  ");
    }

    pos += 2;

    let is_partial = row.len() < bpl;
    for i in 0..bpl {
        if i > 0 {
            if let Some(slot) = line.get_mut(pos) {
                *slot = b' ';
            }

            pos += 1;
            if opts.group_size > 0 && i % opts.group_size == 0 {
                if let Some(slot) = line.get_mut(pos) {
                    *slot = b' ';
                }

                pos += 1;
            }
        }

        if let Some(&b) = row.get(i) {
            let p = pairs.get(usize::from(b)).copied().unwrap_or(*b"00");
            if let Some(dst) = line.get_mut(pos..pos + 2) {
                dst.copy_from_slice(&p);
            }
        } else if is_partial && let Some(dst) = line.get_mut(pos..pos + 2) {
            dst.copy_from_slice(b"  ");
        }

        pos += 2;
    }

    if opts.show_ascii {
        if let Some(dst) = line.get_mut(pos..pos + 3) {
            dst.copy_from_slice(b"  |");
        }

        pos += 3;
        for &b in row {
            if let Some(slot) = line.get_mut(pos) {
                *slot = printable_ascii(b);
            }

            pos += 1;
        }

        if let Some(slot) = line.get_mut(pos) {
            *slot = b'|';
        }

        pos += 1;
    }

    if let Some(slot) = line.get_mut(pos) {
        *slot = b'\n';
    }

    pos += 1;

    if let Some(slice) = line.get(..pos) {
        let _ = out.put_slice(slice)?;
    }

    Ok(())
}

/// Formats `data` as a canonical hexdump into `out`, returning the number of bytes written.
pub fn format_hexdump(
    data: &[u8],
    opts: HexdumpOptions,
    out: &mut ByteBuf<'_>,
) -> Result<usize, CapError> {
    let start_len = out.len();
    if data.is_empty() {
        return Ok(0);
    }

    let bpl = opts.bytes_per_line.max(1);
    let lut = hex_lut(opts.uppercase);
    let use_fast = bpl <= 32;
    let mut line_buf = [b' '; 176];
    let mut prev_row: Option<&[u8]> = None;
    let mut emitted_star = false;
    let mut offset = 0usize;

    while offset < data.len() {
        let end = (offset + bpl).min(data.len());
        let row = data.get(offset..end).unwrap_or(&[]);

        let is_dup = opts.collapse_duplicates
            && row.len() == bpl
            && prev_row.is_some_and(|prev| prev == row);

        if is_dup {
            if !emitted_star {
                let _ = out.put_slice(b"*\n")?;
                emitted_star = true;
            }
        } else {
            emitted_star = false;
            prev_row = Some(row);

            let line_off = opts.base_offset.wrapping_add(offset as u64);
            if use_fast {
                format_hexdump_row_fast(line_off, row, bpl, opts, &mut line_buf, out)?;
            } else {
                put_hex_offset(line_off, lut, out)?;
                let _ = out.put_slice(b"  ")?;
                write_hex_columns(row, bpl, opts.group_size, lut, *b"  ", out)?;
                if opts.show_ascii {
                    write_ascii_gutter(row, out)?;
                }

                out.put_u8(b'\n')?;
            }
        }

        offset = end;
    }

    if opts.show_final_offset {
        let end_off = opts.base_offset.wrapping_add(data.len() as u64);
        put_hex_offset(end_off, lut, out)?;
        out.put_u8(b'\n')?;
    }

    Ok(out.len() - start_len)
}

/// Formats an annotated byte-level diff between `a` and `b` into `out`.
///
/// Differing rows emit `-` (left), `+` (right), and a `^^` caret line under differing bytes.
/// Returns the number of bytes written.
pub fn format_byte_diff(
    a: &[u8],
    b: &[u8],
    opts: HexdumpOptions,
    out: &mut ByteBuf<'_>,
) -> Result<usize, CapError> {
    let start_len = out.len();
    let max_len = a.len().max(b.len());
    if max_len == 0 {
        return Ok(0);
    }

    let bpl = opts.bytes_per_line.max(1);
    let lut = hex_lut(opts.uppercase);
    let mut skipped_run = false;
    let mut offset = 0usize;

    while offset < max_len {
        let a_end = (offset + bpl).min(a.len());
        let b_end = (offset + bpl).min(b.len());
        let row_a = if offset < a.len() {
            a.get(offset..a_end).unwrap_or(&[])
        } else {
            &[]
        };

        let row_b = if offset < b.len() {
            b.get(offset..b_end).unwrap_or(&[])
        } else {
            &[]
        };

        let line_off = opts.base_offset.wrapping_add(offset as u64);
        if row_a == row_b {
            if opts.collapse_duplicates {
                if !skipped_run {
                    let _ = out.put_slice(b"...\n")?;
                    skipped_run = true;
                }
            } else {
                let _ = out.put_slice(b"  ")?;
                put_hex_offset(line_off, lut, out)?;
                let _ = out.put_slice(b"  ")?;
                write_hex_columns(row_a, bpl, opts.group_size, lut, *b"  ", out)?;
                if opts.show_ascii {
                    write_ascii_gutter(row_a, out)?;
                }

                out.put_u8(b'\n')?;
            }
        } else {
            skipped_run = false;

            // `-` row (left)
            let _ = out.put_slice(b"- ")?;
            put_hex_offset(line_off, lut, out)?;
            let _ = out.put_slice(b"  ")?;
            write_hex_columns(row_a, bpl, opts.group_size, lut, *b"--", out)?;
            if opts.show_ascii {
                write_ascii_gutter(row_a, out)?;
            }

            out.put_u8(b'\n')?;

            // `+` row (right)
            let _ = out.put_slice(b"+ ")?;
            put_hex_offset(line_off, lut, out)?;
            let _ = out.put_slice(b"  ")?;
            write_hex_columns(row_b, bpl, opts.group_size, lut, *b"--", out)?;
            if opts.show_ascii {
                write_ascii_gutter(row_b, out)?;
            }

            out.put_u8(b'\n')?;

            // Caret annotation row
            let off_width = if line_off > u64::from(u32::MAX) {
                16
            } else {
                8
            };

            for _ in 0..(off_width + 4) {
                out.put_u8(b' ')?;
            }

            let row_cols = row_a.len().max(row_b.len());
            for i in 0..row_cols {
                if i > 0 {
                    out.put_u8(b' ')?;
                    if opts.group_size > 0 && i % opts.group_size == 0 {
                        out.put_u8(b' ')?;
                    }
                }

                if row_a.get(i) == row_b.get(i) {
                    let _ = out.put_slice(b"  ")?;
                } else {
                    let _ = out.put_slice(b"^^")?;
                }
            }

            out.put_u8(b'\n')?;
        }

        offset += bpl;
    }

    Ok(out.len() - start_len)
}
