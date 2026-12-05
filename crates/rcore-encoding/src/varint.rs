//! Compact integer wire codecs: unsigned/signed LEB128, `ZigZag`, and `PrefixVarint`.

use rcore_bytes::ByteBuf;
use rcore_collections::CapError;

/// Error returned when decoding a variable-length integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VarintError {
    Truncated,
    Overflow,
}

/// ZigZag-encodes a signed `i64` into an unsigned `u64` (small magnitudes -> small integers).
#[must_use]
#[inline]
pub const fn zigzag_encode_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)).cast_unsigned()
}

/// Decodes a ZigZag-encoded `u64` back into `i64`.
#[must_use]
#[inline]
pub const fn zigzag_decode_i64(v: u64) -> i64 {
    ((v >> 1).cast_signed()) ^ -((v & 1).cast_signed())
}

/// ZigZag-encodes `i32` into `u32`.
#[must_use]
#[inline]
pub const fn zigzag_encode_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)).cast_unsigned()
}

/// Decodes a ZigZag-encoded `u32` back into `i32`.
#[must_use]
#[inline]
pub const fn zigzag_decode_i32(v: u32) -> i32 {
    ((v >> 1).cast_signed()) ^ -((v & 1).cast_signed())
}

/// Encodes `v` as unsigned LEB128 (`1..=10` bytes) into `out`.
pub fn encode_uleb128(mut v: u64, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let mut tmp = [0u8; 10];
    let mut len = 0usize;
    loop {
        #[allow(clippy::cast_possible_truncation)]
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        if let Some(slot) = tmp.get_mut(len) {
            *slot = byte;
        }
        len += 1;
        if v == 0 {
            break;
        }
    }
    if let Some(slice) = tmp.get(..len) {
        let _ = out.put_slice(slice)?;
    }
    Ok(len)
}

/// Decodes an unsigned LEB128 `u64` from `src`, returning `(value, bytes_consumed)`.
pub fn decode_uleb128(src: &[u8]) -> Result<(u64, usize), VarintError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for (idx, &byte) in src.iter().enumerate() {
        if idx == 9 && byte > 1 {
            return Err(VarintError::Overflow);
        }
        result |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, idx + 1));
        }
        shift += 7;
    }
    Err(VarintError::Truncated)
}

/// Encodes `v` as signed LEB128 (`1..=10` bytes) into `out`.
pub fn encode_sleb128(mut v: i64, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let mut tmp = [0u8; 10];
    let mut len = 0usize;
    loop {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        let sign_bit = (byte & 0x40) != 0;
        let done = (v == 0 && !sign_bit) || (v == -1 && sign_bit);
        if !done {
            byte |= 0x80;
        }
        if let Some(slot) = tmp.get_mut(len) {
            *slot = byte;
        }
        len += 1;
        if done {
            break;
        }
    }
    if let Some(slice) = tmp.get(..len) {
        let _ = out.put_slice(slice)?;
    }
    Ok(len)
}

/// Decodes a signed LEB128 `i64` from `src`, returning `(value, bytes_consumed)`.
pub fn decode_sleb128(src: &[u8]) -> Result<(i64, usize), VarintError> {
    let mut result = 0i64;
    let mut shift = 0u32;
    for (idx, &byte) in src.iter().enumerate() {
        if idx == 9 {
            // 10th byte may only carry bit 0 (sign-extended: 0x00 for >=0, 0x7F for <0).
            if byte != 0x00 && byte != 0x7F {
                return Err(VarintError::Overflow);
            }
        }
        result |= i64::from(byte & 0x7F) << shift;
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Ok((result, idx + 1));
        }
    }
    Err(VarintError::Truncated)
}

/// Encodes `v` as a 1..=9 byte `PrefixVarint` (trailing zeros of byte 0 give extra byte count).
pub fn encode_prefix_varint(v: u64, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    if v < (1u64 << 7) {
        #[allow(clippy::cast_possible_truncation)]
        let b0 = ((v as u8) << 1) | 1;
        out.put_u8(b0)?;
        return Ok(1);
    }
    if v < (1u64 << 56) {
        let bits = 64 - v.leading_zeros();
        let extra = ((bits - 1) / 7) as usize; // 1..=7
        let total = extra + 1;
        let encoded = ((v << (extra + 1)) | (1u64 << extra)).to_le_bytes();
        if let Some(slice) = encoded.get(..total) {
            let _ = out.put_slice(slice)?;
        }
        return Ok(total);
    }
    let mut buf = [0u8; 9];
    buf[0] = 0;
    buf[1..9].copy_from_slice(&v.to_le_bytes());
    let _ = out.put_slice(&buf)?;
    Ok(9)
}

/// Decodes a `PrefixVarint` from `src`, returning `(value, bytes_consumed)`.
pub fn decode_prefix_varint(src: &[u8]) -> Result<(u64, usize), VarintError> {
    let first = src.first().copied().ok_or(VarintError::Truncated)?;
    let extra = first.trailing_zeros() as usize; // 0..=8
    let total = extra + 1;
    if src.len() < total {
        return Err(VarintError::Truncated);
    }
    if extra == 8 {
        let mut raw = [0u8; 8];
        if let Some(s) = src.get(1..9) {
            raw.copy_from_slice(s);
        }
        return Ok((u64::from_le_bytes(raw), 9));
    }
    let mut raw = [0u8; 8];
    if let (Some(dst), Some(s)) = (raw.get_mut(..total), src.get(..total)) {
        dst.copy_from_slice(s);
    }
    let val = u64::from_le_bytes(raw) >> (extra + 1);
    Ok((val, total))
}
