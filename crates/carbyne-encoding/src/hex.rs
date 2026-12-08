//! Zero-allocation hexadecimal encoding and decoding.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Error returned when decoding hexadecimal input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HexDecodeError {
    OddLength,
    InvalidChar { offset: usize },
    Capacity,
}

impl core::fmt::Display for HexDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OddLength => f.write_str("hex input has odd length"),
            Self::InvalidChar { offset } => write!(f, "invalid hex character at byte {offset}"),
            Self::Capacity => f.write_str("destination buffer lacks capacity for hex decode"),
        }
    }
}

impl core::error::Error for HexDecodeError {}

/// Exact encoded hex byte length (`input_len * 2`, or `None` on overflow).
#[must_use]
#[inline]
pub const fn encoded_len(input_len: usize) -> Option<usize> {
    input_len.checked_mul(2)
}

/// Encodes `src` as lowercase hexadecimal into `out`, rolling back on [`CapError`].
pub fn encode_lower(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    encode_with_lut(src, out, HEX_LOWER)
}

/// Encodes `src` as uppercase hexadecimal into `out`, rolling back on [`CapError`].
pub fn encode_upper(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    encode_with_lut(src, out, HEX_UPPER)
}

#[allow(clippy::indexing_slicing)]
fn encode_with_lut(src: &[u8], out: &mut ByteBuf<'_>, lut: &[u8; 16]) -> Result<usize, CapError> {
    let needed = encoded_len(src.len()).ok_or(CapError)?;
    if needed > out.remaining() {
        return Err(CapError);
    }

    let mut chunk = [0u8; 64];
    let (blocks, tail) = src.as_chunks::<32>();
    for block in blocks {
        for (dst, &b) in chunk.as_chunks_mut::<2>().0.iter_mut().zip(block.iter()) {
            dst[0] = lut[(b >> 4) as usize];
            dst[1] = lut[(b & 0x0F) as usize];
        }

        let _ = out.put_slice(&chunk)?;
    }

    if !tail.is_empty() {
        for (dst, &b) in chunk.as_chunks_mut::<2>().0.iter_mut().zip(tail.iter()) {
            dst[0] = lut[(b >> 4) as usize];
            dst[1] = lut[(b & 0x0F) as usize];
        }

        let _ = out.put_slice(&chunk[..tail.len() * 2])?;
    }

    Ok(needed)
}

#[inline]
const fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes ASCII hexadecimal `src` into `out`, rolling back `out` on any error.
pub fn decode(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, HexDecodeError> {
    if !src.len().is_multiple_of(2) {
        return Err(HexDecodeError::OddLength);
    }

    let out_len = src.len() / 2;
    if out_len > out.remaining() {
        return Err(HexDecodeError::Capacity);
    }

    let saved = out.len();
    let (pairs, _) = src.as_chunks::<2>();
    for (idx, &[h, l]) in pairs.iter().enumerate() {
        let Some(hi) = decode_nibble(h) else {
            out.truncate(saved);
            return Err(HexDecodeError::InvalidChar { offset: idx * 2 });
        };

        let Some(lo) = decode_nibble(l) else {
            out.truncate(saved);
            return Err(HexDecodeError::InvalidChar {
                offset: idx * 2 + 1,
            });
        };

        if out.put_u8((hi << 4) | lo).is_err() {
            out.truncate(saved);
            return Err(HexDecodeError::Capacity);
        }
    }

    Ok(out_len)
}
