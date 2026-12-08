//! Zero-allocation Base58 encoding and decoding (Bitcoin & Ripple alphabets).
//!
//! Preserves leading `0x00` bytes as leading `alphabet[0]` characters (`'1'` in Bitcoin)
//! using in-place radix conversion inside `out` with zero heap allocations.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

const BITCOIN_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const RIPPLE_ALPHABET: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

const INVALID: u8 = 0xFF;

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const fn build_decode_table(alphabet: &[u8; 58]) -> [u8; 256] {
    let mut t = [INVALID; 256];
    let mut i = 0usize;
    while i < 58 {
        t[alphabet[i] as usize] = i as u8;
        i += 1;
    }

    t
}

const BITCOIN_DECODE: [u8; 256] = build_decode_table(BITCOIN_ALPHABET);
const RIPPLE_DECODE: [u8; 256] = build_decode_table(RIPPLE_ALPHABET);

/// Base58 alphabet configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Base58Config {
    alphabet: &'static [u8; 58],
    decode_table: &'static [u8; 256],
}

/// Bitcoin / IPFS / Solana Base58 alphabet.
pub const BITCOIN: Base58Config = Base58Config {
    alphabet: BITCOIN_ALPHABET,
    decode_table: &BITCOIN_DECODE,
};

/// Ripple / XRP Base58 alphabet.
pub const RIPPLE: Base58Config = Base58Config {
    alphabet: RIPPLE_ALPHABET,
    decode_table: &RIPPLE_DECODE,
};

/// Error returned when decoding Base58 input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Base58Error {
    InvalidChar { offset: usize },
    Capacity,
}

impl core::fmt::Display for Base58Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidChar { offset } => write!(f, "invalid Base58 character at byte {offset}"),
            Self::Capacity => f.write_str("destination buffer lacks capacity for Base58"),
        }
    }
}

impl core::error::Error for Base58Error {}

impl Base58Config {
    /// Conservative upper bound on encoded length (`ceil(len * log_58(256)) <= len * 138 / 100 + 1`).
    #[must_use]
    #[inline]
    pub const fn encoded_len_upper_bound(self, input_len: usize) -> Option<usize> {
        let Some(scaled) = input_len.checked_mul(138) else {
            return None;
        };

        (scaled / 100).checked_add(1)
    }

    /// Encodes `src` into `out`, preserving leading zero bytes. Atomic on [`CapError`].
    #[allow(clippy::cast_possible_truncation)]
    pub fn encode(self, src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        if src.is_empty() {
            return Ok(0);
        }

        let saved = out.len();
        let leading_zeros = src.iter().take_while(|&&b| b == 0).count();
        let rem = src.get(leading_zeros..).unwrap_or(&[]);

        // Workspace length inside `out`: `leading_zeros + ceil(rem.len() * 138 / 100) + 1`.
        let max_digits = rem
            .len()
            .checked_mul(138)
            .map(|v| v / 100 + 1)
            .ok_or(CapError)?;
        let work_len = leading_zeros.checked_add(max_digits).ok_or(CapError)?;
        if work_len > out.remaining() {
            return Err(CapError);
        }

        // Zero-fill workspace inside `out` to perform base-256 -> base-58 in place.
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
        // Process 4 input bytes at a time in `u64` (4x fewer inner passes over `work`).
        let (quads, tail) = rem.as_chunks::<4>();

        for &chunk in quads {
            let mut carry = u64::from(u32::from_be_bytes(chunk));
            let mut j = work_len;
            while j > high || carry != 0 {
                if j == 0 {
                    out.truncate(saved);
                    return Err(CapError);
                }

                j -= 1;
                if let Some(slot) = work.get_mut(j) {
                    carry += u64::from(*slot) << 32;
                    *slot = (carry % 58) as u8;
                    carry /= 58;
                }
            }

            high = j;
        }

        for &byte in tail {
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
                    *slot = (carry % 58) as u8;
                    carry /= 58;
                }
            }

            high = j;
        }

        while high < work_len && work.get(high) == Some(&0) {
            high += 1;
        }

        let digits_len = work_len - high;
        let final_len = leading_zeros + digits_len;
        let zero_ch = self.alphabet.first().copied().unwrap_or(b'1');

        // Map base-58 digits to ASCII alphabet and compact to the front of `work`.
        for i in 0..digits_len {
            let d = work.get(high + i).copied().unwrap_or(0) as usize;
            let ch = self.alphabet.get(d).copied().unwrap_or(zero_ch);
            if let Some(dst) = work.get_mut(leading_zeros + i) {
                *dst = ch;
            }
        }

        if let Some(prefix) = work.get_mut(..leading_zeros) {
            prefix.fill(zero_ch);
        }

        out.truncate(saved + final_len);
        Ok(final_len)
    }

    /// Decodes `src` into `out`, preserving leading `alphabet[0]` characters as `0x00` bytes.
    /// Atomic on error.
    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    pub fn decode(self, src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, Base58Error> {
        if src.is_empty() {
            return Ok(0);
        }

        let saved = out.len();
        let zero_ch = self.alphabet.first().copied().unwrap_or(b'1');
        let leading_ones = src.iter().take_while(|&&b| b == zero_ch).count();
        let rem = src.get(leading_ones..).unwrap_or(&[]);

        // Validate every character up front for exact error offsets before touching `out`.
        for (i, &b) in rem.iter().enumerate() {
            if self
                .decode_table
                .get(usize::from(b))
                .copied()
                .unwrap_or(INVALID)
                == INVALID
            {
                return Err(Base58Error::InvalidChar {
                    offset: leading_ones + i,
                });
            }
        }

        let max_bytes = rem
            .len()
            .checked_mul(733)
            .map(|v| v / 1000 + 1)
            .ok_or(Base58Error::Capacity)?;
        let work_len = leading_ones
            .checked_add(max_bytes)
            .ok_or(Base58Error::Capacity)?;
        if work_len > out.remaining() {
            return Err(Base58Error::Capacity);
        }

        let zeros = [0u8; 64];
        let mut left = work_len;
        while left >= 64 {
            if out.put_slice(&zeros).is_err() {
                out.truncate(saved);
                return Err(Base58Error::Capacity);
            }

            left -= 64;
        }

        if left > 0
            && let Some(tail) = zeros.get(..left)
            && out.put_slice(tail).is_err()
        {
            out.truncate(saved);
            return Err(Base58Error::Capacity);
        }

        let work = out
            .as_mut_bytes()
            .get_mut(saved..saved + work_len)
            .ok_or(Base58Error::Capacity)?;
        let mut high = work_len;
        // Process 4 Base58 chars at a time (`58^4 = 11_316_496`, 4x fewer inner passes).
        let (quads, tail) = rem.as_chunks::<4>();

        for &[b0, b1, b2, b3] in quads {
            let d0 = u64::from(self.decode_table.get(usize::from(b0)).copied().unwrap_or(0));
            let d1 = u64::from(self.decode_table.get(usize::from(b1)).copied().unwrap_or(0));
            let d2 = u64::from(self.decode_table.get(usize::from(b2)).copied().unwrap_or(0));
            let d3 = u64::from(self.decode_table.get(usize::from(b3)).copied().unwrap_or(0));
            let mut carry = ((d0 * 58 + d1) * 58 + d2) * 58 + d3;
            let mut j = work_len;

            while j > high || carry != 0 {
                if j == 0 {
                    out.truncate(saved);
                    return Err(Base58Error::Capacity);
                }

                j -= 1;
                if let Some(slot) = work.get_mut(j) {
                    carry += 11_316_496u64 * u64::from(*slot);
                    *slot = (carry & 0xFF) as u8;
                    carry >>= 8;
                }
            }

            high = j;
        }

        for &b in tail {
            let mut carry = u32::from(self.decode_table.get(usize::from(b)).copied().unwrap_or(0));
            let mut j = work_len;
            while j > high || carry != 0 {
                if j == 0 {
                    out.truncate(saved);
                    return Err(Base58Error::Capacity);
                }

                j -= 1;
                if let Some(slot) = work.get_mut(j) {
                    carry += 58 * u32::from(*slot);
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
        let final_len = leading_ones + payload_len;
        for i in 0..payload_len {
            let b = work.get(high + i).copied().unwrap_or(0);
            if let Some(dst) = work.get_mut(leading_ones + i) {
                *dst = b;
            }
        }

        if let Some(prefix) = work.get_mut(..leading_ones) {
            prefix.fill(0);
        }

        out.truncate(saved + final_len);
        Ok(final_len)
    }
}
