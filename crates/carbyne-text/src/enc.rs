//! Character encoding conversions, BOM/CRLF handling, lossy UTF-8, and compact Unicode display
//! width (`#![forbid(unsafe_code)]`):
//! - UTF-8 <-> UTF-16 LE/BE (strict RFC 2781 + canonical WTF-8 unpaired-surrogate round-trip)
//! - UTF-8 <-> UTF-32 LE/BE
//! - Latin-1 (ISO-8859-1) & Windows-1252 (WHATWG Encoding Standard) <-> UTF-8
//! - Lossy UTF-8 (Unicode Chapter 3 §3.9 maximal-subpart `U+FFFD` replacement)
//! - BOM detection & stripping (`UTF-8`, `UTF-16LE/BE`, `UTF-32LE/BE`)
//! - CRLF <-> LF line-ending normalization
//! - Compact East Asian Width + combining/control `char_display_width` / `str_display_width`

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

use crate::search::{memchr, memchr2, validate_utf8};

/// Error returned by strict character encoding conversions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncError {
    /// Destination [`ByteBuf`] lacks capacity.
    Capacity,

    /// Input byte length is not a multiple of the code-unit width (2 for UTF-16, 4 for UTF-32).
    OddLength,

    /// Encountered an unpaired or malformed UTF-16 surrogate code unit (`0xD800..=0xDFFF`).
    InvalidSurrogate { offset: usize },

    /// Encountered an invalid Unicode scalar value (`> 0x10FFFF` or surrogate in UTF-32/WTF-8).
    InvalidCodePoint { offset: usize },

    /// Input UTF-8/WTF-8 sequence is malformed.
    InvalidUtf8 { offset: usize },

    /// Unicode scalar cannot be represented in the target single-byte encoding.
    Unmappable { offset: usize },
}

impl From<CapError> for EncError {
    #[inline]
    fn from(_: CapError) -> Self {
        Self::Capacity
    }
}

impl core::fmt::Display for EncError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Capacity => f.write_str("destination buffer lacks capacity for encoded output"),
            Self::OddLength => f.write_str("input length not aligned to code-unit width"),
            Self::InvalidSurrogate { offset } => {
                write!(f, "invalid UTF-16 surrogate at byte {offset}")
            }
            Self::InvalidCodePoint { offset } => {
                write!(f, "invalid Unicode scalar value at byte {offset}")
            }
            Self::InvalidUtf8 { offset } => write!(f, "invalid UTF-8 sequence at byte {offset}"),
            Self::Unmappable { offset } => {
                write!(
                    f,
                    "unmappable character in target encoding at byte {offset}"
                )
            }
        }
    }
}

impl core::error::Error for EncError {}

/// Byte Order Mark (BOM) signature detected at the start of a byte stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bom {
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

impl Bom {
    /// Exact BOM byte sequence.
    #[must_use]
    #[inline]
    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::Utf8 => &[0xEF, 0xBB, 0xBF],
            Self::Utf16Le => &[0xFF, 0xFE],
            Self::Utf16Be => &[0xFE, 0xFF],
            Self::Utf32Le => &[0xFF, 0xFE, 0x00, 0x00],
            Self::Utf32Be => &[0x00, 0x00, 0xFE, 0xFF],
        }
    }

    /// Byte length of this BOM (`2`, `3`, or `4`).
    #[must_use]
    #[inline]
    pub const fn len(self) -> usize {
        self.bytes().len()
    }

    /// Always `false` (every BOM has 2..=4 bytes).
    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        false
    }
}

/// Detects a leading BOM, checking 4-byte UTF-32 signatures before 2-byte UTF-16LE.
#[must_use]
#[inline]
pub fn detect_bom(bytes: &[u8]) -> Option<Bom> {
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        Some(Bom::Utf32Be)
    } else if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        Some(Bom::Utf32Le)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Some(Bom::Utf8)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        Some(Bom::Utf16Be)
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        Some(Bom::Utf16Le)
    } else {
        None
    }
}

/// Strips a leading BOM if present, returning `(detected_bom, remaining_slice)`.
#[must_use]
#[inline]
pub fn strip_bom(bytes: &[u8]) -> (Option<Bom>, &[u8]) {
    detect_bom(bytes).map_or((None, bytes), |bom| {
        (Some(bom), bytes.get(bom.len()..).unwrap_or(&[]))
    })
}

// =============================================================================
// UTF-16 Surrogate Helpers & UTF-8 <-> UTF-16 (Strict + WTF-8)
// =============================================================================

/// Combines a high (`0xD800..=0xDBFF`) and low (`0xDC00..=0xDFFF`) UTF-16 surrogate pair
/// into its Unicode scalar value (`U+10000..=U+10FFFF`).
#[must_use]
#[inline]
pub const fn decode_surrogate_pair(high: u16, low: u16) -> Option<char> {
    if !matches!(high, 0xD800..=0xDBFF) || !matches!(low, 0xDC00..=0xDFFF) {
        return None;
    }

    let cp = 0x1_0000u32 + (((high as u32) - 0xD800) << 10) + ((low as u32) - 0xDC00);
    char::from_u32(cp)
}

/// Encodes a Unicode scalar value `c` into 1 or 2 UTF-16 code units.
#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub const fn encode_utf16_scalar(c: char) -> (u16, Option<u16>) {
    let cp = c as u32;
    if cp <= 0xFFFF {
        (cp as u16, None)
    } else {
        let adj = cp - 0x1_0000;
        let hi = (0xD800 + (adj >> 10)) as u16;
        let lo = (0xDC00 + (adj & 0x3FF)) as u16;
        (hi, Some(lo))
    }
}

#[inline]
fn put_char_utf8(c: char, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let mut tmp = [0u8; 4];
    let s = c.encode_utf8(&mut tmp);
    let _ = out.put_slice(s.as_bytes())?;
    Ok(s.len())
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn put_surrogate_wtf8(unit: u16, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let b0 = 0xE0 | ((unit >> 12) as u8);
    let b1 = 0x80 | (((unit >> 6) & 0x3F) as u8);
    let b2 = 0x80 | ((unit & 0x3F) as u8);
    let _ = out.put_slice(&[b0, b1, b2])?;
    Ok(3)
}

/// Encodes UTF-8 `src` into UTF-16LE bytes in `out`. Atomic on [`CapError`].
pub fn utf8_to_utf16le(src: &str, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    utf8_to_utf16_inner::<false>(src, out)
}

/// Encodes UTF-8 `src` into UTF-16BE bytes in `out`. Atomic on [`CapError`].
pub fn utf8_to_utf16be(src: &str, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    utf8_to_utf16_inner::<true>(src, out)
}

#[allow(clippy::indexing_slicing)]
fn utf8_to_utf16_inner<const BE: bool>(
    src: &str,
    out: &mut ByteBuf<'_>,
) -> Result<usize, CapError> {
    let saved = out.len();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut batch = [0u8; 64];

    while i < bytes.len() {
        // SWAR 8-byte ASCII fast path: expand 32 ASCII bytes -> 64 UTF-16 bytes per `put_slice`.
        let mut bi = 0usize;
        while bi <= 48 && i + 8 <= bytes.len() {
            let chunk: [u8; 8] = [
                bytes[i],
                bytes[i + 1],
                bytes[i + 2],
                bytes[i + 3],
                bytes[i + 4],
                bytes[i + 5],
                bytes[i + 6],
                bytes[i + 7],
            ];

            if (u64::from_ne_bytes(chunk) & 0x8080_8080_8080_8080) != 0 {
                break;
            }

            for k in 0..8 {
                if BE {
                    batch[bi + k * 2] = 0;
                    batch[bi + k * 2 + 1] = chunk[k];
                } else {
                    batch[bi + k * 2] = chunk[k];
                    batch[bi + k * 2 + 1] = 0;
                }
            }

            bi += 16;
            i += 8;
        }

        while bi < 64 && i < bytes.len() && bytes[i] < 0x80 {
            if BE {
                batch[bi] = 0;
                batch[bi + 1] = bytes[i];
            } else {
                batch[bi] = bytes[i];
                batch[bi + 1] = 0;
            }

            bi += 2;
            i += 1;
        }

        if bi > 0 {
            if out.put_slice(&batch[..bi]).is_err() {
                out.truncate(saved);
                return Err(CapError);
            }

            continue;
        }

        // Non-ASCII scalar path.
        let Some(c) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };

        i += c.len_utf8();
        let (u0, u1) = encode_utf16_scalar(c);
        let r0 = if BE {
            out.put_u16_be(u0)
        } else {
            out.put_u16_le(u0)
        };

        if r0.is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        if let Some(low) = u1 {
            let r1 = if BE {
                out.put_u16_be(low)
            } else {
                out.put_u16_le(low)
            };

            if r1.is_err() {
                out.truncate(saved);
                return Err(CapError);
            }
        }
    }

    Ok(out.len() - saved)
}

/// Strictly decodes UTF-16LE bytes into UTF-8 in `out`, rejecting unpaired surrogates and odd lengths.
pub fn utf16le_to_utf8(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    utf16_to_utf8_inner::<false, false>(src, out)
}

/// Strictly decodes UTF-16BE bytes into UTF-8 in `out`, rejecting unpaired surrogates and odd lengths.
pub fn utf16be_to_utf8(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    utf16_to_utf8_inner::<true, false>(src, out)
}

/// Losslessly decodes arbitrary UTF-16LE bytes into canonical WTF-8 in `out`.
///
/// Valid surrogate pairs combine into 4-byte UTF-8 scalars; unpaired surrogates encode as 3-byte WTF-8.
pub fn utf16le_to_wtf8(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    utf16_to_utf8_inner::<false, true>(src, out)
}

/// Losslessly decodes arbitrary UTF-16BE bytes into canonical WTF-8 in `out`.
pub fn utf16be_to_wtf8(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    utf16_to_utf8_inner::<true, true>(src, out)
}

#[allow(clippy::indexing_slicing, clippy::too_many_lines)]
fn utf16_to_utf8_inner<const BE: bool, const ALLOW_WTF8: bool>(
    src: &[u8],
    out: &mut ByteBuf<'_>,
) -> Result<usize, EncError> {
    if !src.len().is_multiple_of(2) {
        return Err(EncError::OddLength);
    }

    let saved = out.len();
    let (units, _) = src.as_chunks::<2>();
    let mut i = 0usize;
    let mut batch = [0u8; 64];

    while i < units.len() {
        // SWAR 4-unit (8-byte) ASCII fast path: single mask checks all 4 UTF-16 units < 0x80.
        let mut bi = 0usize;
        while bi <= 60 && i + 4 <= units.len() {
            let [a0, a1] = units[i];
            let [b0, b1] = units[i + 1];
            let [c0, c1] = units[i + 2];
            let [d0, d1] = units[i + 3];
            let raw = u64::from_le_bytes([a0, a1, b0, b1, c0, c1, d0, d1]);

            let mask = if BE {
                0x80FF_80FF_80FF_80FF
            } else {
                0xFF80_FF80_FF80_FF80
            };

            if (raw & mask) != 0 {
                break;
            }

            if BE {
                batch[bi] = a1;
                batch[bi + 1] = b1;
                batch[bi + 2] = c1;
                batch[bi + 3] = d1;
            } else {
                batch[bi] = a0;
                batch[bi + 1] = b0;
                batch[bi + 2] = c0;
                batch[bi + 3] = d0;
            }

            bi += 4;
            i += 4;
        }

        while bi < 64 && i < units.len() {
            let [b0, b1] = units[i];
            let (hi, lo) = if BE { (b0, b1) } else { (b1, b0) };
            if hi != 0 || lo >= 0x80 {
                break;
            }

            batch[bi] = lo;
            bi += 1;
            i += 1;
        }

        if bi > 0 {
            if out.put_slice(&batch[..bi]).is_err() {
                out.truncate(saved);
                return Err(EncError::Capacity);
            }

            continue;
        }

        let pair = units[i];
        let u = if BE {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        };

        if (0xD800..=0xDBFF).contains(&u) {
            if let Some(&next_pair) = units.get(i + 1) {
                let low = if BE {
                    u16::from_be_bytes(next_pair)
                } else {
                    u16::from_le_bytes(next_pair)
                };

                if let Some(c) = decode_surrogate_pair(u, low) {
                    if put_char_utf8(c, out).is_err() {
                        out.truncate(saved);
                        return Err(EncError::Capacity);
                    }

                    i += 2;
                    continue;
                }
            }

            if ALLOW_WTF8 {
                if put_surrogate_wtf8(u, out).is_err() {
                    out.truncate(saved);
                    return Err(EncError::Capacity);
                }

                i += 1;
                continue;
            }

            out.truncate(saved);
            return Err(EncError::InvalidSurrogate { offset: i * 2 });
        }

        if (0xDC00..=0xDFFF).contains(&u) {
            if ALLOW_WTF8 {
                if put_surrogate_wtf8(u, out).is_err() {
                    out.truncate(saved);
                    return Err(EncError::Capacity);
                }

                i += 1;
                continue;
            }

            out.truncate(saved);
            return Err(EncError::InvalidSurrogate { offset: i * 2 });
        }

        if let Some(c) = char::from_u32(u32::from(u))
            && put_char_utf8(c, out).is_err()
        {
            out.truncate(saved);
            return Err(EncError::Capacity);
        }

        i += 1;
    }

    Ok(out.len() - saved)
}

/// Decodes canonical WTF-8 bytes into UTF-16LE bytes in `out`.
///
/// Rejects malformed UTF-8 and non-canonical adjacent high+low surrogate 3-byte sequences.
pub fn wtf8_to_utf16le(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    wtf8_to_utf16_inner(src, out, false)
}

/// Decodes canonical WTF-8 bytes into UTF-16BE bytes in `out`.
pub fn wtf8_to_utf16be(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    wtf8_to_utf16_inner(src, out, true)
}

#[allow(clippy::cast_possible_truncation)]
fn wtf8_to_utf16_inner(src: &[u8], out: &mut ByteBuf<'_>, be: bool) -> Result<usize, EncError> {
    let saved = out.len();
    let mut i = 0usize;
    let mut prev_was_high_surrogate = false;

    while let Some(&b0) = src.get(i) {
        let (cp, len) = if b0 < 0x80 {
            (u32::from(b0), 1usize)
        } else if (0xC2..=0xDF).contains(&b0) {
            let Some(&b1) = src.get(i + 1) else {
                out.truncate(saved);
                return Err(EncError::InvalidUtf8 { offset: i });
            };

            if (b1 & 0xC0) != 0x80 {
                out.truncate(saved);
                return Err(EncError::InvalidUtf8 { offset: i });
            }

            ((u32::from(b0 & 0x1F) << 6) | u32::from(b1 & 0x3F), 2)
        } else if (0xE0..=0xEF).contains(&b0) {
            let (Some(&b1), Some(&b2)) = (src.get(i + 1), src.get(i + 2)) else {
                out.truncate(saved);
                return Err(EncError::InvalidUtf8 { offset: i });
            };

            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b0 == 0xE0 && b1 < 0xA0) {
                out.truncate(saved);
                return Err(EncError::InvalidUtf8 { offset: i });
            }

            let v =
                (u32::from(b0 & 0x0F) << 12) | (u32::from(b1 & 0x3F) << 6) | u32::from(b2 & 0x3F);
            (v, 3)
        } else if (0xF0..=0xF4).contains(&b0) {
            let (Some(&b1), Some(&b2), Some(&b3)) =
                (src.get(i + 1), src.get(i + 2), src.get(i + 3))
            else {
                out.truncate(saved);
                return Err(EncError::InvalidUtf8 { offset: i });
            };

            if (b1 & 0xC0) != 0x80
                || (b2 & 0xC0) != 0x80
                || (b3 & 0xC0) != 0x80
                || (b0 == 0xF0 && b1 < 0x90)
                || (b0 == 0xF4 && b1 > 0x8F)
            {
                out.truncate(saved);
                return Err(EncError::InvalidUtf8 { offset: i });
            }

            let v = (u32::from(b0 & 0x07) << 18)
                | (u32::from(b1 & 0x3F) << 12)
                | (u32::from(b2 & 0x3F) << 6)
                | u32::from(b3 & 0x3F);
            (v, 4)
        } else {
            out.truncate(saved);
            return Err(EncError::InvalidUtf8 { offset: i });
        };

        // WTF-8 forbids a low surrogate immediately following a high surrogate (must be combined).
        if prev_was_high_surrogate && (0xDC00..=0xDFFF).contains(&cp) {
            out.truncate(saved);
            return Err(EncError::InvalidSurrogate { offset: i });
        }

        prev_was_high_surrogate = (0xD800..=0xDBFF).contains(&cp);

        if cp <= 0xFFFF {
            let r = if be {
                out.put_u16_be(cp as u16)
            } else {
                out.put_u16_le(cp as u16)
            };

            if r.is_err() {
                out.truncate(saved);
                return Err(EncError::Capacity);
            }
        } else {
            let adj = cp - 0x1_0000;
            let hi = (0xD800 + (adj >> 10)) as u16;
            let lo = (0xDC00 + (adj & 0x3FF)) as u16;

            let r = if be {
                out.put_u16_be(hi).and_then(|()| out.put_u16_be(lo))
            } else {
                out.put_u16_le(hi).and_then(|()| out.put_u16_le(lo))
            };

            if r.is_err() {
                out.truncate(saved);
                return Err(EncError::Capacity);
            }
        }

        i += len;
    }

    Ok(out.len() - saved)
}

// =============================================================================
// UTF-8 <-> UTF-32 LE / BE
// =============================================================================

/// Encodes UTF-8 `src` into UTF-32LE bytes in `out`. Atomic on [`CapError`].
pub fn utf8_to_utf32le(src: &str, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    utf8_to_utf32_inner(src, out, false)
}

/// Encodes UTF-8 `src` into UTF-32BE bytes in `out`. Atomic on [`CapError`].
pub fn utf8_to_utf32be(src: &str, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    utf8_to_utf32_inner(src, out, true)
}

fn utf8_to_utf32_inner(src: &str, out: &mut ByteBuf<'_>, be: bool) -> Result<usize, CapError> {
    let saved = out.len();
    for c in src.chars() {
        let r = if be {
            out.put_u32_be(c as u32)
        } else {
            out.put_u32_le(c as u32)
        };

        if r.is_err() {
            out.truncate(saved);
            return Err(CapError);
        }
    }

    Ok(out.len() - saved)
}

/// Strictly decodes UTF-32LE bytes into UTF-8 in `out`. Atomic on error.
pub fn utf32le_to_utf8(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    utf32_to_utf8_inner(src, out, false)
}

/// Strictly decodes UTF-32BE bytes into UTF-8 in `out`. Atomic on error.
pub fn utf32be_to_utf8(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    utf32_to_utf8_inner(src, out, true)
}

fn utf32_to_utf8_inner(src: &[u8], out: &mut ByteBuf<'_>, be: bool) -> Result<usize, EncError> {
    if !src.len().is_multiple_of(4) {
        return Err(EncError::OddLength);
    }

    let saved = out.len();
    let (chunks, _) = src.as_chunks::<4>();
    for (idx, &raw) in chunks.iter().enumerate() {
        let cp = if be {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        };

        let Some(c) = char::from_u32(cp) else {
            out.truncate(saved);
            return Err(EncError::InvalidCodePoint { offset: idx * 4 });
        };

        if put_char_utf8(c, out).is_err() {
            out.truncate(saved);
            return Err(EncError::Capacity);
        }
    }

    Ok(out.len() - saved)
}

// =============================================================================
// Latin-1 (ISO-8859-1) & Windows-1252 (WHATWG) <-> UTF-8
// =============================================================================

/// Exact WHATWG Encoding Standard Windows-1252 `0x80..=0x9F` codepoint table.
const WIN1252_80_9F: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Scans the longest ASCII prefix (`< 0x80`) of `bytes` using 8-byte SWAR checks.
#[inline]
fn ascii_prefix_len(bytes: &[u8]) -> usize {
    const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
    let mut pos = 0usize;
    let (chunks, _) = bytes.as_chunks::<8>();

    for &c in chunks {
        let w = u64::from_ne_bytes(c);
        if (w & HIGH_BITS) != 0 {
            break;
        }

        pos += 8;
    }

    while let Some(&b) = bytes.get(pos) {
        if b >= 0x80 {
            break;
        }

        pos += 1;
    }

    pos
}

/// Decodes ISO-8859-1 (Latin-1) bytes into UTF-8 in `out` using SWAR ASCII run copies.
pub fn latin1_to_utf8(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let saved = out.len();
    let mut rem = src;
    while !rem.is_empty() {
        let asc = ascii_prefix_len(rem);
        if asc > 0 {
            if let Some(head) = rem.get(..asc)
                && out.put_slice(head).is_err()
            {
                out.truncate(saved);
                return Err(CapError);
            }

            rem = rem.get(asc..).unwrap_or(&[]);
        }

        while let Some((&b, rest)) = rem.split_first() {
            if b < 0x80 {
                break;
            }

            let pair = [0xC0 | (b >> 6), 0x80 | (b & 0x3F)];
            if out.put_slice(&pair).is_err() {
                out.truncate(saved);
                return Err(CapError);
            }

            rem = rest;
        }
    }

    Ok(out.len() - saved)
}

/// Encodes UTF-8 `src` into ISO-8859-1 (Latin-1), returning [`EncError::Unmappable`] for `> U+00FF`.
#[allow(clippy::cast_possible_truncation)]
pub fn utf8_to_latin1(src: &str, out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    let saved = out.len();
    let mut rem = src.as_bytes();
    let mut offset = 0usize;
    let asc = ascii_prefix_len(rem);

    if asc > 0 {
        if let Some(head) = rem.get(..asc)
            && out.put_slice(head).is_err()
        {
            out.truncate(saved);
            return Err(EncError::Capacity);
        }

        offset += asc;
        rem = rem.get(asc..).unwrap_or(&[]);
    }

    if !rem.is_empty() {
        let s = core::str::from_utf8(rem).map_err(|_| EncError::InvalidUtf8 { offset })?;
        for c in s.chars() {
            let cp = c as u32;
            if cp > 0xFF {
                out.truncate(saved);
                return Err(EncError::Unmappable { offset });
            }

            if out.put_u8(cp as u8).is_err() {
                out.truncate(saved);
                return Err(EncError::Capacity);
            }

            offset += c.len_utf8();
        }
    }

    Ok(out.len() - saved)
}

/// Decodes WHATWG Windows-1252 bytes into UTF-8 in `out` using SWAR ASCII run copies.
pub fn win1252_to_utf8(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let saved = out.len();
    let mut rem = src;
    while !rem.is_empty() {
        let asc = ascii_prefix_len(rem);
        if asc > 0 {
            if let Some(head) = rem.get(..asc)
                && out.put_slice(head).is_err()
            {
                out.truncate(saved);
                return Err(CapError);
            }

            rem = rem.get(asc..).unwrap_or(&[]);
        }

        while let Some((&b, rest)) = rem.split_first() {
            if b < 0x80 {
                break;
            }

            if b < 0xA0 {
                let c = WIN1252_80_9F
                    .get(usize::from(b - 0x80))
                    .copied()
                    .unwrap_or('\u{FFFD}');
                if put_char_utf8(c, out).is_err() {
                    out.truncate(saved);
                    return Err(CapError);
                }
            } else {
                let pair = [0xC0 | (b >> 6), 0x80 | (b & 0x3F)];
                if out.put_slice(&pair).is_err() {
                    out.truncate(saved);
                    return Err(CapError);
                }
            }

            rem = rest;
        }
    }

    Ok(out.len() - saved)
}

/// Encodes UTF-8 `src` into WHATWG Windows-1252 bytes in `out`.
#[allow(clippy::cast_possible_truncation)]
pub fn utf8_to_win1252(src: &str, out: &mut ByteBuf<'_>) -> Result<usize, EncError> {
    let saved = out.len();
    let mut offset = 0usize;
    for c in src.chars() {
        let cp = c as u32;
        let byte = if cp < 0x80 || (0xA0..=0xFF).contains(&cp) {
            cp as u8
        } else {
            let mut found = None;
            for (idx, &wc) in WIN1252_80_9F.iter().enumerate() {
                if wc == c {
                    found = Some((0x80 + idx) as u8);
                    break;
                }
            }

            let Some(b) = found else {
                out.truncate(saved);
                return Err(EncError::Unmappable { offset });
            };

            b
        };

        if out.put_u8(byte).is_err() {
            out.truncate(saved);
            return Err(EncError::Capacity);
        }

        offset += c.len_utf8();
    }

    Ok(out.len() - saved)
}

// =============================================================================
// Lossy UTF-8 (Unicode Chapter 3 §3.9 Maximal Subpart Replacement)
// =============================================================================

/// Computes the exact length (`1..=3`) of the maximal valid prefix of an ill-formed UTF-8
/// subsequence at `bytes[0]` per Unicode Standard Chapter 3 §3.9 / WHATWG.
#[inline]
fn maximal_ill_formed_subpart(bytes: &[u8]) -> usize {
    let Some(&b0) = bytes.first() else {
        return 0;
    };

    let is_cont = |b: u8| (b & 0xC0) == 0x80;
    match b0 {
        0xE0 => {
            if bytes.get(1).is_some_and(|&b1| (0xA0..=0xBF).contains(&b1)) {
                2
            } else {
                1
            }
        }
        0xE1..=0xEC | 0xEE..=0xEF => {
            if bytes.get(1).is_some_and(|&b1| is_cont(b1)) {
                2
            } else {
                1
            }
        }
        0xED => {
            if bytes.get(1).is_some_and(|&b1| (0x80..=0x9F).contains(&b1)) {
                2
            } else {
                1
            }
        }
        0xF0 => {
            if bytes.get(1).is_some_and(|&b1| (0x90..=0xBF).contains(&b1)) {
                if bytes.get(2).is_some_and(|&b2| is_cont(b2)) {
                    3
                } else {
                    2
                }
            } else {
                1
            }
        }
        0xF1..=0xF3 => {
            if bytes.get(1).is_some_and(|&b1| is_cont(b1)) {
                if bytes.get(2).is_some_and(|&b2| is_cont(b2)) {
                    3
                } else {
                    2
                }
            } else {
                1
            }
        }
        0xF4 if bytes.get(1).is_some_and(|&b1| (0x80..=0x8F).contains(&b1)) => {
            if bytes.get(2).is_some_and(|&b2| is_cont(b2)) {
                3
            } else {
                2
            }
        }
        _ => 1,
    }
}

/// Decodes arbitrary bytes into valid UTF-8 in `out`, replacing each maximal ill-formed
/// subsequence with `U+FFFD` (`\u{FFFD}`). Uses SIMD `validate_utf8` for valid runs.
pub fn utf8_lossy_into(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    const REPLACEMENT: &[u8; 3] = &[0xEF, 0xBF, 0xBD];
    let saved = out.len();
    let mut rem = src;

    while !rem.is_empty() {
        match validate_utf8(rem) {
            Ok(valid) => {
                if out.put_slice(valid.as_bytes()).is_err() {
                    out.truncate(saved);
                    return Err(CapError);
                }

                break;
            }
            Err(err) => {
                let good = err.valid_up_to;
                if good > 0
                    && let Some(head) = rem.get(..good)
                    && out.put_slice(head).is_err()
                {
                    out.truncate(saved);
                    return Err(CapError);
                }

                if out.put_slice(REPLACEMENT).is_err() {
                    out.truncate(saved);
                    return Err(CapError);
                }

                let bad_slice = rem.get(good..).unwrap_or(&[]);
                let skip = maximal_ill_formed_subpart(bad_slice).max(1);
                rem = bad_slice.get(skip..).unwrap_or(&[]);
            }
        }
    }

    Ok(out.len() - saved)
}

// =============================================================================
// CRLF <-> LF Normalization
// =============================================================================

/// Normalizes `\r\n` and bare `\r` line endings into `\n` in `out` using SIMD `memchr`.
pub fn normalize_lf_into(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let saved = out.len();
    let mut rem = src;
    while let Some(pos) = memchr(rem, b'\r') {
        if pos > 0
            && let Some(head) = rem.get(..pos)
            && out.put_slice(head).is_err()
        {
            out.truncate(saved);
            return Err(CapError);
        }

        if out.put_u8(b'\n').is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        let skip = if rem.get(pos + 1) == Some(&b'\n') {
            pos + 2
        } else {
            pos + 1
        };

        rem = rem.get(skip..).unwrap_or(&[]);
    }

    if !rem.is_empty() && out.put_slice(rem).is_err() {
        out.truncate(saved);
        return Err(CapError);
    }

    Ok(out.len() - saved)
}

/// Normalizes bare `\n` and bare `\r` into `\r\n` without doubling existing `\r\n`.
pub fn normalize_crlf_into(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let saved = out.len();
    let mut rem = src;
    while let Some(pos) = memchr2(rem, b'\r', b'\n') {
        if pos > 0
            && let Some(head) = rem.get(..pos)
            && out.put_slice(head).is_err()
        {
            out.truncate(saved);
            return Err(CapError);
        }

        if out.put_slice(b"\r\n").is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        let skip = if rem.get(pos) == Some(&b'\r') && rem.get(pos + 1) == Some(&b'\n') {
            pos + 2
        } else {
            pos + 1
        };

        rem = rem.get(skip..).unwrap_or(&[]);
    }

    if !rem.is_empty() && out.put_slice(rem).is_err() {
        out.truncate(saved);
        return Err(CapError);
    }

    Ok(out.len() - saved)
}

// =============================================================================
// Compact Unicode Display Width (~1.2 KiB static tables)
// =============================================================================

/// Inclusive Unicode ranges of zero-width combining marks and format characters.
const ZERO_WIDTH_RANGES: &[(u32, u32)] = &[
    (0x00AD, 0x00AD), // Soft hyphen (zero-width in terminal layout; note classic wcwidth varies)
    (0x0300, 0x036F), // Combining Diacritical Marks
    (0x0483, 0x0489), // Cyrillic combining
    (0x0591, 0x05BD),
    (0x05BF, 0x05BF),
    (0x05C1, 0x05C2),
    (0x05C4, 0x05C5),
    (0x05C7, 0x05C7),
    (0x0610, 0x061A),
    (0x064B, 0x065F),
    (0x0670, 0x0670),
    (0x06D6, 0x06DC),
    (0x06DF, 0x06E4),
    (0x06E7, 0x06E8),
    (0x06EA, 0x06ED),
    (0x0730, 0x074A),
    (0x0900, 0x0902),
    (0x093C, 0x093C),
    (0x0941, 0x0948),
    (0x094D, 0x094D),
    (0x0951, 0x0957),
    (0x1AB0, 0x1AFF),   // Combining Diacritical Marks Extended
    (0x1DC0, 0x1DFF),   // Combining Diacritical Marks Supplement
    (0x200B, 0x200F),   // ZWSP, ZWNJ, ZWJ, LRM, RLM
    (0x202A, 0x202E),   // Bidi embedding
    (0x2060, 0x206F),   // Word joiner, invisible ops
    (0x20D0, 0x20FF),   // Combining Diacritical Marks for Symbols
    (0xFE00, 0xFE0F),   // Variation Selectors
    (0xFE20, 0xFE2F),   // Combining Half Marks
    (0xFEFF, 0xFEFF),   // BOM / ZWNBSP
    (0xE0100, 0xE01EF), // Variation Selectors Supplement
];

/// Inclusive Unicode ranges of East Asian Wide (`W`) and Fullwidth (`F`) + wide Emoji blocks.
const WIDE_RANGES: &[(u32, u32)] = &[
    (0x1100, 0x115F), // Hangul Jamo init consonants
    (0x231A, 0x231B), // Watch, Hourglass
    (0x2329, 0x232A), // Angle brackets
    (0x23E9, 0x23EC),
    (0x23F0, 0x23F0),
    (0x23F3, 0x23F3),
    (0x25FD, 0x25FE),
    (0x2614, 0x2615),
    (0x2648, 0x2653),
    (0x267F, 0x267F),
    (0x2693, 0x2693),
    (0x26A1, 0x26A1),
    (0x26AA, 0x26AB),
    (0x26BD, 0x26BE),
    (0x26C4, 0x26C5),
    (0x26CE, 0x26CE),
    (0x26D4, 0x26D4),
    (0x26EA, 0x26EA),
    (0x26F2, 0x26F3),
    (0x26F5, 0x26F5),
    (0x26FA, 0x26FA),
    (0x26FD, 0x26FD),
    (0x2705, 0x2705),
    (0x270A, 0x270B),
    (0x2728, 0x2728),
    (0x274C, 0x274C),
    (0x274E, 0x274E),
    (0x2753, 0x2755),
    (0x2757, 0x2757),
    (0x2795, 0x2797),
    (0x27B0, 0x27B0),
    (0x27BF, 0x27BF),
    (0x2B1B, 0x2B1C),
    (0x2B50, 0x2B50),
    (0x2B55, 0x2B55),
    (0x2E80, 0x303E), // CJK Radicals .. CJK Symbols
    (0x3041, 0x33FF), // Hiragana, Katakana, Bopomofo, CJK Compat
    (0x3400, 0x4DBF), // CJK Unified Ideographs Ext A
    (0x4E00, 0xA4CF), // CJK Unified Ideographs + Yi
    (0xA960, 0xA97F), // Hangul Jamo Ext A
    (0xAC00, 0xD7A3), // Hangul Syllables
    (0xF900, 0xFAFF), // CJK Compatibility Ideographs
    (0xFE10, 0xFE19), // Vertical Forms
    (0xFE30, 0xFE6F), // CJK Compatibility Forms / Small Forms
    (0xFF01, 0xFF60), // Fullwidth ASCII variants
    (0xFFE0, 0xFFE6), // Fullwidth currency/symbols
    (0x1F004, 0x1F004),
    (0x1F0CF, 0x1F0CF),
    (0x1F18E, 0x1F18E),
    (0x1F191, 0x1F19A),
    (0x1F200, 0x1F251),
    (0x1F300, 0x1F64F), // Misc Symbols & Pictographs, Emoticons
    (0x1F680, 0x1F6FF), // Transport & Map
    (0x1F900, 0x1F9FF), // Supplemental Symbols & Pictographs
    (0x1FA70, 0x1FAFF), // Symbols & Pictographs Ext A
    (0x20000, 0x2FFFD), // SIP CJK Extensions B..F
    (0x30000, 0x3FFFD), // TIP CJK Extension G+
];

#[inline]
fn in_sorted_ranges(cp: u32, table: &[(u32, u32)]) -> bool {
    let mut lo = 0usize;
    let mut hi = table.len();
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let Some(&(start, end)) = table.get(mid) else {
            break;
        };

        if cp < start {
            hi = mid;
        } else if cp > end {
            lo = mid + 1;
        } else {
            return true;
        }
    }

    false
}

/// Returns the terminal column display width of `c`:
/// - `Some(0)` for NUL (`'\0'`) and zero-width combining/format characters
/// - `None` for non-NUL C0/C1 control characters (`0x01..=0x1F`, `0x7F..=0x9F`)
/// - `Some(2)` for East Asian Wide / Fullwidth / Emoji characters
/// - `Some(1)` for standard printable characters
#[must_use]
#[inline]
pub fn char_display_width(c: char) -> Option<u8> {
    let cp = c as u32;
    if (0x20..=0x7E).contains(&cp) {
        return Some(1);
    }

    if cp == 0 {
        return Some(0);
    }

    if cp < 0x20 || (0x7F..=0x9F).contains(&cp) {
        return None;
    }

    if in_sorted_ranges(cp, ZERO_WIDTH_RANGES) {
        return Some(0);
    }

    if in_sorted_ranges(cp, WIDE_RANGES) {
        return Some(2);
    }

    Some(1)
}

/// Computes the total terminal display column width of `s` (treating control chars as width `0`).
#[must_use]
#[inline]
pub fn str_display_width(s: &str) -> usize {
    let bytes = s.as_bytes();
    // Fast path for printable ASCII strings.
    let mut all_printable_ascii = true;
    for &b in bytes {
        if !(0x20..=0x7E).contains(&b) {
            all_printable_ascii = false;
            break;
        }
    }

    if all_printable_ascii {
        return bytes.len();
    }

    let mut width = 0usize;
    for c in s.chars() {
        width += usize::from(char_display_width(c).unwrap_or(0));
    }

    width
}
