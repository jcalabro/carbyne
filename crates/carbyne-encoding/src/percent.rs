//! RFC 3986 percent-encoding and `application/x-www-form-urlencoded` codecs.

use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, SmallBitSet};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Error returned when percent-decoding invalid `%XX` sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PercentDecodeError {
    InvalidEscape { offset: usize },
    Capacity,
}

impl core::fmt::Display for PercentDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidEscape { offset } => {
                write!(f, "invalid percent-escape at byte {offset}")
            }
            Self::Capacity => f.write_str("destination buffer lacks capacity for percent-decode"),
        }
    }
}

impl core::error::Error for PercentDecodeError {}

/// Bitset of ASCII bytes that pass through unescaped (RFC 3986).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeSet {
    safe: SmallBitSet<2>,
}

impl EncodeSet {
    #[must_use]
    pub const fn new(allow_extra: &[u8]) -> Self {
        let mut safe = SmallBitSet::<2>::new();
        // RFC 3986 unreserved: ALPHA / DIGIT / "-" / "." / "_" / "~"
        let mut b = 0u8;
        while b < 128 {
            let unreserved =
                b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' || b == b'~';
            if unreserved {
                let _ = safe.try_set(b as usize);
            }

            b += 1;
        }

        let mut i = 0usize;
        while i < allow_extra.len() {
            #[allow(clippy::indexing_slicing)]
            let c = allow_extra[i];
            // Never permit `%` unescaped or non-ASCII bytes (`SmallBitSet<2>` rejects >= 128).
            if c != b'%' {
                let _ = safe.try_set(c as usize);
            }

            i += 1;
        }

        Self { safe }
    }

    #[must_use]
    #[inline]
    pub const fn is_unencoded(self, b: u8) -> bool {
        self.safe.test(b as usize)
    }
}

/// Strict RFC 3986 unreserved set (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
pub const COMPONENT: EncodeSet = EncodeSet::new(b"");

/// URI path segment set (allows sub-delims, `:`, `@`).
pub const PATH_SEGMENT: EncodeSet = EncodeSet::new(b"!$&'()*+,;=:@");

/// URI full path set (allows `/` plus `PATH_SEGMENT`).
pub const PATH: EncodeSet = EncodeSet::new(b"!$&'()*+,;=:@/");

/// URI query set (allows `/` and `?` plus sub-delims).
pub const QUERY: EncodeSet = EncodeSet::new(b"!$&'()*+,;=:@/?");

/// URI query key/value component set (excludes `&`, `=`, `+` so pair splitting stays unambiguous).
pub const QUERY_VALUE: EncodeSet = EncodeSet::new(b"!$'()*,;:@/?");

/// Percent-encodes `src` into `out` using `set`, rolling back `out` on [`CapError`].
#[allow(clippy::indexing_slicing)]
pub fn encode(src: &[u8], set: EncodeSet, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let saved = out.len();
    let mut run_start = 0usize;
    for (i, &b) in src.iter().enumerate() {
        if set.is_unencoded(b) {
            continue;
        }

        if i > run_start && out.put_slice(&src[run_start..i]).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        let hi = HEX_UPPER[(b >> 4) as usize];
        let lo = HEX_UPPER[(b & 0x0F) as usize];
        if out.put_slice(&[b'%', hi, lo]).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        run_start = i + 1;
    }

    if run_start < src.len() && out.put_slice(&src[run_start..]).is_err() {
        out.truncate(saved);
        return Err(CapError);
    }

    Ok(out.len() - saved)
}

/// Encodes `src` per WHATWG `application/x-www-form-urlencoded` (`' '` -> `'+'`, unescaped
/// `A-Z`, `a-z`, `0-9`, `*`, `-`, `.`, `_`). Rolls back `out` on [`CapError`].
#[allow(clippy::indexing_slicing)]
pub fn encode_form(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let saved = out.len();
    for &b in src {
        if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
            if out.put_u8(b).is_err() {
                out.truncate(saved);
                return Err(CapError);
            }
        } else if b == b' ' {
            if out.put_u8(b'+').is_err() {
                out.truncate(saved);
                return Err(CapError);
            }
        } else {
            let hi = HEX_UPPER[(b >> 4) as usize];
            let lo = HEX_UPPER[(b & 0x0F) as usize];
            if out.put_slice(&[b'%', hi, lo]).is_err() {
                out.truncate(saved);
                return Err(CapError);
            }
        }
    }

    Ok(out.len() - saved)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes `%XX` escapes in `src` into `out`, rejecting malformed `%` sequences.
///
/// Unescaped bytes pass through verbatim; callers decoding URI paths should normalize or reject
/// decoded separators (e.g. `%2F`, `%00`) explicitly.
pub fn decode(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, PercentDecodeError> {
    decode_inner(src, out, false)
}

/// Decodes `application/x-www-form-urlencoded` bytes (`+` -> `' '` plus `%XX`) into `out`.
pub fn decode_form(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, PercentDecodeError> {
    decode_inner(src, out, true)
}

fn decode_inner(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    plus_as_space: bool,
) -> Result<usize, PercentDecodeError> {
    let saved = out.len();
    let mut i = 0usize;
    while i < src.len() {
        let b = src.get(i).copied().unwrap_or(0);
        if b == b'%' {
            let Some(h) = src.get(i + 1).copied().and_then(hex_nibble) else {
                out.truncate(saved);
                return Err(PercentDecodeError::InvalidEscape { offset: i });
            };

            let Some(l) = src.get(i + 2).copied().and_then(hex_nibble) else {
                out.truncate(saved);
                return Err(PercentDecodeError::InvalidEscape { offset: i });
            };

            if out.put_u8((h << 4) | l).is_err() {
                out.truncate(saved);
                return Err(PercentDecodeError::Capacity);
            }

            i += 3;
        } else if plus_as_space && b == b'+' {
            if out.put_u8(b' ').is_err() {
                out.truncate(saved);
                return Err(PercentDecodeError::Capacity);
            }

            i += 1;
        } else {
            if out.put_u8(b).is_err() {
                out.truncate(saved);
                return Err(PercentDecodeError::Capacity);
            }

            i += 1;
        }
    }

    Ok(out.len() - saved)
}
