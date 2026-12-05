//! Zero-allocation hexadecimal encoding and decoding.

use rcore_bytes::ByteBuf;
use rcore_collections::CapError;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Error returned when decoding hexadecimal input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HexDecodeError {
    OddLength,
    InvalidChar { offset: usize },
    Capacity,
}

/// Encodes `src` as lowercase hexadecimal into `out`, rolling back on [`CapError`].
pub fn encode_lower(src: &[u8], out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    encode_with_lut(src, out, HEX_LOWER)
}

/// Encodes `src` as uppercase hexadecimal into `out`, rolling back on [`CapError`].
pub fn encode_upper(src: &[u8], out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    encode_with_lut(src, out, HEX_UPPER)
}

fn encode_with_lut(src: &[u8], out: &mut ByteBuf<'_>, lut: &[u8; 16]) -> Result<(), CapError> {
    let needed = src.len().checked_mul(2).ok_or(CapError)?;
    if needed > out.remaining() {
        return Err(CapError);
    }
    let mut chunk = [0u8; 64];
    let mut pos = 0usize;
    while pos < src.len() {
        let take = (src.len() - pos).min(32);
        let slice = src.get(pos..pos + take).unwrap_or(&[]);
        for (i, &b) in slice.iter().enumerate() {
            if let (Some(&hi), Some(&lo)) =
                (lut.get((b >> 4) as usize), lut.get((b & 0x0F) as usize))
            {
                if let Some(d0) = chunk.get_mut(i * 2) {
                    *d0 = hi;
                }
                if let Some(d1) = chunk.get_mut(i * 2 + 1) {
                    *d1 = lo;
                }
            }
        }
        if let Some(encoded) = chunk.get(..take * 2) {
            let _ = out.put_slice(encoded)?;
        }
        pos += take;
    }
    Ok(())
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
