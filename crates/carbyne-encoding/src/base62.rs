//! Zero-allocation Base62 encoding and decoding (`0-9A-Za-z`) for `u64`, `u128`, and byte slices.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const INVALID: u8 = 0xFF;

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const fn build_decode_table() -> [u8; 256] {
    let mut t = [INVALID; 256];
    let mut i = 0usize;
    while i < 62 {
        t[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }

    t
}

const DECODE_TABLE: [u8; 256] = build_decode_table();

/// Error returned when decoding Base62 input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Base62Error {
    Empty,
    InvalidChar { offset: usize },
    Overflow,
    Capacity,
}

impl core::fmt::Display for Base62Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("empty Base62 input"),
            Self::InvalidChar { offset } => write!(f, "invalid Base62 character at byte {offset}"),
            Self::Overflow => f.write_str("Base62 integer overflow"),
            Self::Capacity => f.write_str("destination buffer lacks capacity for Base62"),
        }
    }
}

impl core::error::Error for Base62Error {}

/// Encodes a `u64` into Base62 (`"0"` for `0`, up to 11 ASCII chars). Atomic on [`CapError`].
#[allow(clippy::cast_possible_truncation)]
pub fn encode_u64(mut v: u64, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let mut buf = [0u8; 11];
    let mut i = buf.len();
    loop {
        i -= 1;
        let d = (v % 62) as usize;
        if let Some(slot) = buf.get_mut(i) {
            *slot = ALPHABET.get(d).copied().unwrap_or(b'0');
        }

        v /= 62;
        if v == 0 {
            break;
        }
    }

    let slice = buf.get(i..).ok_or(CapError)?;
    let _ = out.put_slice(slice)?;
    Ok(slice.len())
}

/// Decodes a Base62 string into a `u64`, rejecting empty input, invalid chars, and overflow.
pub fn decode_u64(src: &[u8]) -> Result<u64, Base62Error> {
    if src.is_empty() {
        return Err(Base62Error::Empty);
    }

    let mut acc = 0u64;
    for (idx, &b) in src.iter().enumerate() {
        let d = DECODE_TABLE.get(usize::from(b)).copied().unwrap_or(INVALID);
        if d == INVALID {
            return Err(Base62Error::InvalidChar { offset: idx });
        }

        acc = acc
            .checked_mul(62)
            .and_then(|v| v.checked_add(u64::from(d)))
            .ok_or(Base62Error::Overflow)?;
    }

    Ok(acc)
}

/// Encodes a `u128` into Base62 (up to 22 ASCII chars). Atomic on [`CapError`].
#[allow(clippy::cast_possible_truncation)]
pub fn encode_u128(mut v: u128, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let mut buf = [0u8; 22];
    let mut i = buf.len();
    loop {
        i -= 1;
        let d = (v % 62) as usize;
        if let Some(slot) = buf.get_mut(i) {
            *slot = ALPHABET.get(d).copied().unwrap_or(b'0');
        }

        v /= 62;
        if v == 0 {
            break;
        }
    }

    let slice = buf.get(i..).ok_or(CapError)?;
    let _ = out.put_slice(slice)?;
    Ok(slice.len())
}

/// Decodes a Base62 string into a `u128`, rejecting empty input, invalid chars, and overflow.
pub fn decode_u128(src: &[u8]) -> Result<u128, Base62Error> {
    if src.is_empty() {
        return Err(Base62Error::Empty);
    }

    let mut acc = 0u128;
    for (idx, &b) in src.iter().enumerate() {
        let d = DECODE_TABLE.get(usize::from(b)).copied().unwrap_or(INVALID);
        if d == INVALID {
            return Err(Base62Error::InvalidChar { offset: idx });
        }

        acc = acc
            .checked_mul(62)
            .and_then(|v| v.checked_add(u128::from(d)))
            .ok_or(Base62Error::Overflow)?;
    }

    Ok(acc)
}

/// Encodes arbitrary bytes into Base62, preserving leading `0x00` bytes as leading `'0'`.
#[allow(clippy::cast_possible_truncation)]
pub fn encode_bytes(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    if src.is_empty() {
        return Ok(0);
    }

    let saved = out.len();
    let leading_zeros = src.iter().take_while(|&&b| b == 0).count();
    let rem = src.get(leading_zeros..).unwrap_or(&[]);

    let max_digits = rem
        .len()
        .checked_mul(135)
        .map(|v| v / 100 + 1)
        .ok_or(CapError)?;
    let work_len = leading_zeros.checked_add(max_digits).ok_or(CapError)?;
    if work_len > out.remaining() {
        return Err(CapError);
    }

    let zeros = [0u8; 64];
    let mut left = work_len;
    while left >= 64 {
        if out.put_slice(&zeros).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        left -= 64;
    }

    if left > 0
        && let Some(tail) = zeros.get(..left)
        && out.put_slice(tail).is_err()
    {
        out.truncate(saved);
        return Err(CapError);
    }

    let work = out
        .as_mut_bytes()
        .get_mut(saved..saved + work_len)
        .ok_or(CapError)?;
    let mut high = work_len;
    for &byte in rem {
        let mut carry = u32::from(byte);
        let mut j = work_len;
        while j > high || carry != 0 {
            if j == 0 {
                out.truncate(saved);
                return Err(CapError);
            }

            j -= 1;
            if let Some(slot) = work.get_mut(j) {
                carry += 256 * u32::from(*slot);
                *slot = (carry % 62) as u8;
                carry /= 62;
            }
        }

        high = j;
    }

    while high < work_len && work.get(high) == Some(&0) {
        high += 1;
    }

    let digits_len = work_len - high;
    let final_len = leading_zeros + digits_len;
    for i in 0..digits_len {
        let d = work.get(high + i).copied().unwrap_or(0) as usize;
        let ch = ALPHABET.get(d).copied().unwrap_or(b'0');
        if let Some(dst) = work.get_mut(leading_zeros + i) {
            *dst = ch;
        }
    }

    if let Some(prefix) = work.get_mut(..leading_zeros) {
        prefix.fill(b'0');
    }

    out.truncate(saved + final_len);
    Ok(final_len)
}

/// Decodes a Base62 byte string produced by [`encode_bytes`] into `out`.
#[allow(clippy::cast_possible_truncation)]
pub fn decode_bytes(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, Base62Error> {
    if src.is_empty() {
        return Ok(0);
    }

    let saved = out.len();
    let leading_zeros = src.iter().take_while(|&&b| b == b'0').count();
    let rem = src.get(leading_zeros..).unwrap_or(&[]);

    for (i, &b) in rem.iter().enumerate() {
        if DECODE_TABLE.get(usize::from(b)).copied().unwrap_or(INVALID) == INVALID {
            return Err(Base62Error::InvalidChar {
                offset: leading_zeros + i,
            });
        }
    }

    let max_bytes = rem
        .len()
        .checked_mul(745)
        .map(|v| v / 1000 + 1)
        .ok_or(Base62Error::Capacity)?;
    let work_len = leading_zeros
        .checked_add(max_bytes)
        .ok_or(Base62Error::Capacity)?;
    if work_len > out.remaining() {
        return Err(Base62Error::Capacity);
    }

    let zeros = [0u8; 64];
    let mut left = work_len;
    while left >= 64 {
        if out.put_slice(&zeros).is_err() {
            out.truncate(saved);
            return Err(Base62Error::Capacity);
        }

        left -= 64;
    }

    if left > 0
        && let Some(tail) = zeros.get(..left)
        && out.put_slice(tail).is_err()
    {
        out.truncate(saved);
        return Err(Base62Error::Capacity);
    }

    let work = out
        .as_mut_bytes()
        .get_mut(saved..saved + work_len)
        .ok_or(Base62Error::Capacity)?;
    let mut high = work_len;
    for &b in rem {
        let mut carry = u32::from(DECODE_TABLE.get(usize::from(b)).copied().unwrap_or(0));
        let mut j = work_len;
        while j > high || carry != 0 {
            if j == 0 {
                out.truncate(saved);
                return Err(Base62Error::Capacity);
            }

            j -= 1;
            if let Some(slot) = work.get_mut(j) {
                carry += 62 * u32::from(*slot);
                *slot = (carry & 0xFF) as u8;
                carry >>= 8;
            }
        }

        high = j;
    }

    while high < work_len && work.get(high) == Some(&0) {
        high += 1;
    }

    let payload_len = work_len - high;
    let final_len = leading_zeros + payload_len;
    for i in 0..payload_len {
        let b = work.get(high + i).copied().unwrap_or(0);
        if let Some(dst) = work.get_mut(leading_zeros + i) {
            *dst = b;
        }
    }

    if let Some(prefix) = work.get_mut(..leading_zeros) {
        prefix.fill(0);
    }

    out.truncate(saved + final_len);
    Ok(final_len)
}
