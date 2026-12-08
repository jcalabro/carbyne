//! RFC 4648 Base32 (Standard, Extended Hex, padded/unpadded) and Douglas Crockford Base32.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

const STD_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const HEX_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const INVALID: u8 = 0xFF;

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const fn build_decode_table(alphabet: &[u8; 32], case_insensitive: bool) -> [u8; 256] {
    let mut table = [INVALID; 256];
    let mut i = 0usize;
    while i < 32 {
        let b = alphabet[i];
        table[b as usize] = i as u8;
        if case_insensitive && b >= b'A' && b <= b'Z' {
            table[(b + 32) as usize] = i as u8;
        }

        i += 1;
    }

    table
}

#[allow(clippy::indexing_slicing)]
const fn build_crockford_decode_table() -> [u8; 256] {
    let mut t = build_decode_table(CROCKFORD_ALPHABET, true);
    t[b'O' as usize] = 0;
    t[b'o' as usize] = 0;
    t[b'I' as usize] = 1;
    t[b'i' as usize] = 1;
    t[b'L' as usize] = 1;
    t[b'l' as usize] = 1;
    t
}

const STD_DECODE: [u8; 256] = build_decode_table(STD_ALPHABET, false);
const HEX_DECODE: [u8; 256] = build_decode_table(HEX_ALPHABET, false);
const CROCKFORD_DECODE: [u8; 256] = build_crockford_decode_table();

/// Base32 alphabet and padding configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Base32Config {
    alphabet: &'static [u8; 32],
    decode_table: &'static [u8; 256],
    pad: bool,
    ignore_hyphens: bool,
}

/// RFC 4648 §6 Standard Base32 (`A-Z2-7`, `=` padded).
pub const RFC4648: Base32Config = Base32Config {
    alphabet: STD_ALPHABET,
    decode_table: &STD_DECODE,
    pad: true,
    ignore_hyphens: false,
};

/// RFC 4648 §6 Standard Base32 without padding.
pub const RFC4648_NO_PAD: Base32Config = Base32Config {
    alphabet: STD_ALPHABET,
    decode_table: &STD_DECODE,
    pad: false,
    ignore_hyphens: false,
};

/// RFC 4648 §7 Extended Hex Base32 (`0-9A-V`, `=` padded).
pub const RFC4648_HEX: Base32Config = Base32Config {
    alphabet: HEX_ALPHABET,
    decode_table: &HEX_DECODE,
    pad: true,
    ignore_hyphens: false,
};

/// RFC 4648 §7 Extended Hex Base32 without padding.
pub const RFC4648_HEX_NO_PAD: Base32Config = Base32Config {
    alphabet: HEX_ALPHABET,
    decode_table: &HEX_DECODE,
    pad: false,
    ignore_hyphens: false,
};

/// Douglas Crockford Base32 (`0-9A-Z` excluding `I,L,O,U`, case-insensitive & hyphen-tolerant decode).
pub const CROCKFORD: Base32Config = Base32Config {
    alphabet: CROCKFORD_ALPHABET,
    decode_table: &CROCKFORD_DECODE,
    pad: false,
    ignore_hyphens: true,
};

/// Error returned when decoding Base32 input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Base32Error {
    InvalidLength,
    InvalidPadding,
    NonCanonicalTrailingBits,
    InvalidChar { offset: usize },
    Capacity,
}

impl core::fmt::Display for Base32Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid Base32 length"),
            Self::InvalidPadding => f.write_str("invalid Base32 padding"),
            Self::NonCanonicalTrailingBits => f.write_str("non-canonical Base32 trailing bits"),
            Self::InvalidChar { offset } => write!(f, "invalid Base32 character at byte {offset}"),
            Self::Capacity => f.write_str("destination buffer lacks capacity for Base32"),
        }
    }
}

impl core::error::Error for Base32Error {}

impl Base32Config {
    /// Exact encoded byte length for `input_len` raw bytes (`None` on overflow).
    #[must_use]
    #[inline]
    pub const fn encoded_len(self, input_len: usize) -> Option<usize> {
        let full = input_len / 5;
        let rem = input_len % 5;
        let Some(base) = full.checked_mul(8) else {
            return None;
        };

        let tail = match rem {
            0 => 0,
            _ if self.pad => 8,
            1 => 2,
            2 => 4,
            3 => 5,
            _ => 7,
        };

        base.checked_add(tail)
    }

    /// Conservative upper bound on decoded byte length for `encoded_len` input bytes.
    #[must_use]
    #[inline]
    pub const fn decoded_len_upper_bound(self, encoded_len: usize) -> usize {
        (encoded_len / 8) * 5 + ((encoded_len % 8) * 5) / 8
    }

    /// Encodes `src` into `out` in 40-byte batches. Atomic on [`CapError`].
    #[allow(clippy::indexing_slicing)]
    pub fn encode(self, src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let needed = self.encoded_len(src.len()).ok_or(CapError)?;
        if needed > out.remaining() {
            return Err(CapError);
        }

        let alph = self.alphabet;
        let (chunks, rem) = src.as_chunks::<5>();
        let mut batch = [0u8; 64];
        let mut bi = 0usize;

        for &[b0, b1, b2, b3, b4] in chunks {
            let v = (u64::from(b0) << 32)
                | (u64::from(b1) << 24)
                | (u64::from(b2) << 16)
                | (u64::from(b3) << 8)
                | u64::from(b4);
            batch[bi] = alph[((v >> 35) & 0x1F) as usize];
            batch[bi + 1] = alph[((v >> 30) & 0x1F) as usize];
            batch[bi + 2] = alph[((v >> 25) & 0x1F) as usize];
            batch[bi + 3] = alph[((v >> 20) & 0x1F) as usize];
            batch[bi + 4] = alph[((v >> 15) & 0x1F) as usize];
            batch[bi + 5] = alph[((v >> 10) & 0x1F) as usize];
            batch[bi + 6] = alph[((v >> 5) & 0x1F) as usize];
            batch[bi + 7] = alph[(v & 0x1F) as usize];
            bi += 8;

            if bi == batch.len() {
                let _ = out.put_slice(&batch)?;
                bi = 0;
            }
        }

        if bi > 0 {
            let _ = out.put_slice(&batch[..bi])?;
        }

        if !rem.is_empty() {
            let mut tail = [b'='; 8];
            let count = match rem {
                [b0] => {
                    let v = u64::from(*b0) << 32;
                    tail[0] = alph[((v >> 35) & 0x1F) as usize];
                    tail[1] = alph[((v >> 30) & 0x1F) as usize];
                    2
                }
                [b0, b1] => {
                    let v = (u64::from(*b0) << 32) | (u64::from(*b1) << 24);
                    tail[0] = alph[((v >> 35) & 0x1F) as usize];
                    tail[1] = alph[((v >> 30) & 0x1F) as usize];
                    tail[2] = alph[((v >> 25) & 0x1F) as usize];
                    tail[3] = alph[((v >> 20) & 0x1F) as usize];
                    4
                }
                [b0, b1, b2] => {
                    let v =
                        (u64::from(*b0) << 32) | (u64::from(*b1) << 24) | (u64::from(*b2) << 16);
                    tail[0] = alph[((v >> 35) & 0x1F) as usize];
                    tail[1] = alph[((v >> 30) & 0x1F) as usize];
                    tail[2] = alph[((v >> 25) & 0x1F) as usize];
                    tail[3] = alph[((v >> 20) & 0x1F) as usize];
                    tail[4] = alph[((v >> 15) & 0x1F) as usize];
                    5
                }
                [b0, b1, b2, b3] => {
                    let v = (u64::from(*b0) << 32)
                        | (u64::from(*b1) << 24)
                        | (u64::from(*b2) << 16)
                        | (u64::from(*b3) << 8);
                    tail[0] = alph[((v >> 35) & 0x1F) as usize];
                    tail[1] = alph[((v >> 30) & 0x1F) as usize];
                    tail[2] = alph[((v >> 25) & 0x1F) as usize];
                    tail[3] = alph[((v >> 20) & 0x1F) as usize];
                    tail[4] = alph[((v >> 15) & 0x1F) as usize];
                    tail[5] = alph[((v >> 10) & 0x1F) as usize];
                    tail[6] = alph[((v >> 5) & 0x1F) as usize];
                    7
                }
                _ => 0,
            };

            let emit = if self.pad { 8 } else { count };
            let _ = out.put_slice(&tail[..emit])?;
        }

        Ok(needed)
    }

    /// Strictly decodes `src` into `out`, enforcing canonical zero trailing bits (RFC 4648 §3.5).
    /// Rolls back `out` on any error.
    #[allow(
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        clippy::too_many_lines
    )]
    pub fn decode(self, src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, Base32Error> {
        if src.is_empty() {
            return Ok(0);
        }

        let saved = out.len();
        let table = self.decode_table;

        if self.ignore_hyphens {
            // Crockford streaming path skipping `-` separators.
            let mut acc = 0u64;
            let mut bits = 0u32;
            let mut sym_count = 0usize;

            for (idx, &b) in src.iter().enumerate() {
                if b == b'-' {
                    continue;
                }

                if b == b'=' {
                    out.truncate(saved);
                    return Err(Base32Error::InvalidPadding);
                }

                let v = table[usize::from(b)];
                if v == INVALID {
                    out.truncate(saved);
                    return Err(Base32Error::InvalidChar { offset: idx });
                }

                acc = (acc << 5) | u64::from(v);
                bits += 5;
                sym_count += 1;

                if bits >= 8 {
                    bits -= 8;
                    if out.put_u8((acc >> bits) as u8).is_err() {
                        out.truncate(saved);
                        return Err(Base32Error::Capacity);
                    }

                    acc &= (1u64 << bits) - 1;
                }
            }

            if matches!(sym_count % 8, 1 | 3 | 6) {
                out.truncate(saved);
                return Err(Base32Error::InvalidLength);
            }

            if acc != 0 {
                out.truncate(saved);
                return Err(Base32Error::NonCanonicalTrailingBits);
            }

            return Ok(out.len() - saved);
        }

        // Standard / Hex strict RFC 4648 path.
        let body = if self.pad {
            if !src.len().is_multiple_of(8) {
                return Err(Base32Error::InvalidLength);
            }

            let mut pad_count = 0usize;
            while pad_count < 6 && pad_count < src.len() && src[src.len() - 1 - pad_count] == b'=' {
                pad_count += 1;
            }

            if !matches!(pad_count, 0 | 1 | 3 | 4 | 6) {
                return Err(Base32Error::InvalidPadding);
            }

            &src[..src.len() - pad_count]
        } else {
            if src.ends_with(b"=") {
                return Err(Base32Error::InvalidPadding);
            }

            src
        };

        let rem_len = body.len() % 8;
        let tail_bytes = match rem_len {
            0 => 0,
            2 => 1,
            4 => 2,
            5 => 3,
            7 => 4,
            _ => return Err(Base32Error::InvalidLength),
        };

        let out_len = (body.len() / 8) * 5 + tail_bytes;
        if out_len > out.remaining() {
            return Err(Base32Error::Capacity);
        }

        let (chunks, rem) = body.as_chunks::<8>();
        let mut batch = [0u8; 40];
        let mut bi = 0usize;

        for (ci, c) in chunks.iter().enumerate() {
            let mut v = 0u64;
            for (j, &b) in c.iter().enumerate() {
                let d = table[usize::from(b)];
                if d == INVALID {
                    out.truncate(saved);
                    return Err(Base32Error::InvalidChar { offset: ci * 8 + j });
                }

                v = (v << 5) | u64::from(d);
            }

            batch[bi] = (v >> 32) as u8;
            batch[bi + 1] = (v >> 24) as u8;
            batch[bi + 2] = (v >> 16) as u8;
            batch[bi + 3] = (v >> 8) as u8;
            batch[bi + 4] = v as u8;
            bi += 5;

            if bi == batch.len() {
                if out.put_slice(&batch).is_err() {
                    out.truncate(saved);
                    return Err(Base32Error::Capacity);
                }

                bi = 0;
            }
        }

        if bi > 0 && out.put_slice(&batch[..bi]).is_err() {
            out.truncate(saved);
            return Err(Base32Error::Capacity);
        }

        if !rem.is_empty() {
            let base_off = chunks.len() * 8;
            let mut v = 0u64;
            for (j, &b) in rem.iter().enumerate() {
                let d = table[usize::from(b)];
                if d == INVALID {
                    out.truncate(saved);
                    return Err(Base32Error::InvalidChar {
                        offset: base_off + j,
                    });
                }

                v = (v << 5) | u64::from(d);
            }

            let extra_bits = (rem.len() * 5) - (tail_bytes * 8);
            if (v & ((1u64 << extra_bits) - 1)) != 0 {
                out.truncate(saved);
                return Err(Base32Error::NonCanonicalTrailingBits);
            }

            v >>= extra_bits;
            let mut tmp = [0u8; 4];
            for i in (0..tail_bytes).rev() {
                tmp[i] = (v & 0xFF) as u8;
                v >>= 8;
            }

            if out.put_slice(&tmp[..tail_bytes]).is_err() {
                out.truncate(saved);
                return Err(Base32Error::Capacity);
            }
        }

        Ok(out_len)
    }
}
