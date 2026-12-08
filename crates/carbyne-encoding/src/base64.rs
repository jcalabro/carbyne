//! RFC 4648 Base64 encoding and strict canonical decoding (Standard & URL-safe, padded/unpadded).

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

/// Base64 alphabet and padding configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Base64Config {
    alphabet: &'static [u8; 64],
    decode_table: &'static [u8; 256],
    pad: bool,
}

const STD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const INVALID: u8 = 0xFF;

#[allow(clippy::indexing_slicing)]
const fn build_decode_table(alphabet: &[u8; 64]) -> [u8; 256] {
    let mut table = [INVALID; 256];
    let mut i = 0usize;
    while i < 64 {
        #[allow(clippy::cast_possible_truncation)]
        {
            table[alphabet[i] as usize] = i as u8;
        }

        i += 1;
    }

    table
}

const STD_DECODE: [u8; 256] = build_decode_table(STD_ALPHABET);
const URL_DECODE: [u8; 256] = build_decode_table(URL_ALPHABET);

/// RFC 4648 §4 standard Base64 with `=` padding.
pub const STANDARD: Base64Config = Base64Config {
    alphabet: STD_ALPHABET,
    decode_table: &STD_DECODE,
    pad: true,
};

/// RFC 4648 §4 standard Base64 without padding.
pub const STANDARD_NO_PAD: Base64Config = Base64Config {
    alphabet: STD_ALPHABET,
    decode_table: &STD_DECODE,
    pad: false,
};

/// RFC 4648 §5 URL- and filename-safe Base64 with `=` padding.
pub const URL_SAFE: Base64Config = Base64Config {
    alphabet: URL_ALPHABET,
    decode_table: &URL_DECODE,
    pad: true,
};

/// RFC 4648 §5 URL- and filename-safe Base64 without padding (used by HTTP/2 `HTTP2-Settings`).
pub const URL_SAFE_NO_PAD: Base64Config = Base64Config {
    alphabet: URL_ALPHABET,
    decode_table: &URL_DECODE,
    pad: false,
};

/// Error returned when decoding Base64 input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Base64Error {
    InvalidLength,
    InvalidPadding,
    NonCanonicalTrailingBits,
    InvalidChar { offset: usize },
    Capacity,
}

impl core::fmt::Display for Base64Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid Base64 length"),
            Self::InvalidPadding => f.write_str("invalid Base64 padding"),
            Self::NonCanonicalTrailingBits => f.write_str("non-canonical Base64 trailing bits"),
            Self::InvalidChar { offset } => write!(f, "invalid Base64 character at byte {offset}"),
            Self::Capacity => f.write_str("destination buffer lacks capacity for Base64"),
        }
    }
}

impl core::error::Error for Base64Error {}

impl Base64Config {
    /// Exact encoded byte length for an input of `input_len` bytes (`None` on overflow).
    #[must_use]
    #[inline]
    pub const fn encoded_len(self, input_len: usize) -> Option<usize> {
        let full = input_len / 3;
        let rem = input_len % 3;
        let Some(base) = full.checked_mul(4) else {
            return None;
        };

        let tail = if rem == 0 {
            0
        } else if self.pad {
            4
        } else {
            rem + 1
        };

        base.checked_add(tail)
    }

    /// Upper bound on decoded byte length for an encoded input of `encoded_len` bytes.
    #[must_use]
    #[inline]
    pub const fn decoded_len_upper_bound(self, encoded_len: usize) -> usize {
        (encoded_len / 4) * 3 + (encoded_len % 4).saturating_sub(1)
    }

    /// Encodes `src` into `out` in 64-byte batches, rolling back `out` on [`CapError`].
    #[allow(clippy::indexing_slicing)]
    pub fn encode(self, src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let needed = self.encoded_len(src.len()).ok_or(CapError)?;
        if needed > out.remaining() {
            return Err(CapError);
        }

        let alph = self.alphabet;
        let (blocks, rest_src) = src.as_chunks::<48>();
        let mut batch = [0u8; 64];

        for block in blocks {
            let mut oi = 0usize;
            for &[b0, b1, b2] in block.as_chunks::<3>().0 {
                let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
                batch[oi] = alph[((n >> 18) & 0x3F) as usize];
                batch[oi + 1] = alph[((n >> 12) & 0x3F) as usize];
                batch[oi + 2] = alph[((n >> 6) & 0x3F) as usize];
                batch[oi + 3] = alph[(n & 0x3F) as usize];
                oi += 4;
            }

            let _ = out.put_slice(&batch)?;
        }

        let (chunks, rem) = rest_src.as_chunks::<3>();
        let mut oi = 0usize;
        for &[b0, b1, b2] in chunks {
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            batch[oi] = alph[((n >> 18) & 0x3F) as usize];
            batch[oi + 1] = alph[((n >> 12) & 0x3F) as usize];
            batch[oi + 2] = alph[((n >> 6) & 0x3F) as usize];
            batch[oi + 3] = alph[(n & 0x3F) as usize];
            oi += 4;
        }

        if oi > 0 {
            let _ = out.put_slice(&batch[..oi])?;
        }

        match rem {
            [b0] => {
                let n = u32::from(*b0) << 16;
                let c0 = alph[((n >> 18) & 0x3F) as usize];
                let c1 = alph[((n >> 12) & 0x3F) as usize];

                if self.pad {
                    let _ = out.put_slice(&[c0, c1, b'=', b'='])?;
                } else {
                    let _ = out.put_slice(&[c0, c1])?;
                }
            }
            [b0, b1] => {
                let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
                let c0 = alph[((n >> 18) & 0x3F) as usize];
                let c1 = alph[((n >> 12) & 0x3F) as usize];
                let c2 = alph[((n >> 6) & 0x3F) as usize];

                if self.pad {
                    let _ = out.put_slice(&[c0, c1, c2, b'='])?;
                } else {
                    let _ = out.put_slice(&[c0, c1, c2])?;
                }
            }
            _ => {}
        }

        Ok(needed)
    }

    /// Strictly decodes `src` into `out`, enforcing canonical zero trailing bits (RFC 4648 §3.5).
    /// Rolls back `out` on any error.
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    pub fn decode(self, src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, Base64Error> {
        if src.is_empty() {
            return Ok(0);
        }

        let body = if self.pad {
            if !src.len().is_multiple_of(4) {
                return Err(Base64Error::InvalidLength);
            }

            if src.ends_with(b"==") {
                src.get(..src.len() - 2).unwrap_or(&[])
            } else if src.ends_with(b"=") {
                src.get(..src.len() - 1).unwrap_or(&[])
            } else {
                src
            }
        } else {
            if src.ends_with(b"=") {
                return Err(Base64Error::InvalidPadding);
            }

            src
        };

        let rem_len = body.len() % 4;
        if rem_len == 1 {
            return Err(Base64Error::InvalidLength);
        }

        let out_len = (body.len() / 4) * 3 + if rem_len == 0 { 0 } else { rem_len - 1 };
        if out_len > out.remaining() {
            return Err(Base64Error::Capacity);
        }

        let saved = out.len();
        let tbl = self.decode_table;
        let (blocks, rest_body) = body.as_chunks::<64>();
        let mut batch = [0u8; 48];

        for (bi, block) in blocks.iter().enumerate() {
            let mut oi = 0usize;
            for (qi, &[c0, c1, c2, c3]) in block.as_chunks::<4>().0.iter().enumerate() {
                let v0 = tbl[usize::from(c0)];
                let v1 = tbl[usize::from(c1)];
                let v2 = tbl[usize::from(c2)];
                let v3 = tbl[usize::from(c3)];

                if (v0 | v1 | v2 | v3) == INVALID {
                    let bad_off = invalid_quad_offset(v0, v1, v2);
                    out.truncate(saved);
                    return Err(Base64Error::InvalidChar {
                        offset: bi * 64 + qi * 4 + bad_off,
                    });
                }

                let n = (u32::from(v0) << 18)
                    | (u32::from(v1) << 12)
                    | (u32::from(v2) << 6)
                    | u32::from(v3);
                batch[oi] = (n >> 16) as u8;
                batch[oi + 1] = (n >> 8) as u8;
                batch[oi + 2] = n as u8;
                oi += 3;
            }

            if out.put_slice(&batch).is_err() {
                out.truncate(saved);
                return Err(Base64Error::Capacity);
            }
        }

        let base_off = blocks.len() * 64;
        let (quads, tail) = rest_body.as_chunks::<4>();
        let mut oi = 0usize;

        for (qi, &[c0, c1, c2, c3]) in quads.iter().enumerate() {
            let v0 = tbl[usize::from(c0)];
            let v1 = tbl[usize::from(c1)];
            let v2 = tbl[usize::from(c2)];
            let v3 = tbl[usize::from(c3)];

            if (v0 | v1 | v2 | v3) == INVALID {
                let bad_off = invalid_quad_offset(v0, v1, v2);
                out.truncate(saved);
                return Err(Base64Error::InvalidChar {
                    offset: base_off + qi * 4 + bad_off,
                });
            }

            let n = (u32::from(v0) << 18)
                | (u32::from(v1) << 12)
                | (u32::from(v2) << 6)
                | u32::from(v3);
            batch[oi] = (n >> 16) as u8;
            batch[oi + 1] = (n >> 8) as u8;
            batch[oi + 2] = n as u8;
            oi += 3;
        }

        if oi > 0 && out.put_slice(&batch[..oi]).is_err() {
            out.truncate(saved);
            return Err(Base64Error::Capacity);
        }

        let tail_base = base_off + quads.len() * 4;
        if let Err(err) = decode_tail(tbl, tail, tail_base, out) {
            out.truncate(saved);
            return Err(err);
        }

        Ok(out_len)
    }
}

#[inline]
const fn invalid_quad_offset(v0: u8, v1: u8, v2: u8) -> usize {
    if v0 == INVALID {
        0
    } else if v1 == INVALID {
        1
    } else if v2 == INVALID {
        2
    } else {
        3
    }
}

fn decode_tail(
    tbl: &[u8; 256],
    tail: &[u8],
    tail_base: usize,
    out: &mut ByteBuf<'_>,
) -> Result<(), Base64Error> {
    match tail {
        [c0, c1] => {
            let v0 = tbl.get(usize::from(*c0)).copied().unwrap_or(INVALID);
            let v1 = tbl.get(usize::from(*c1)).copied().unwrap_or(INVALID);
            if v0 == INVALID {
                return Err(Base64Error::InvalidChar { offset: tail_base });
            }

            if v1 == INVALID {
                return Err(Base64Error::InvalidChar {
                    offset: tail_base + 1,
                });
            }

            if (v1 & 0x0F) != 0 {
                return Err(Base64Error::NonCanonicalTrailingBits);
            }

            out.put_u8((v0 << 2) | (v1 >> 4))
                .map_err(|_| Base64Error::Capacity)
        }
        [c0, c1, c2] => {
            let v0 = tbl.get(usize::from(*c0)).copied().unwrap_or(INVALID);
            let v1 = tbl.get(usize::from(*c1)).copied().unwrap_or(INVALID);
            let v2 = tbl.get(usize::from(*c2)).copied().unwrap_or(INVALID);

            if v0 == INVALID || v1 == INVALID || v2 == INVALID {
                let off = if v0 == INVALID {
                    0
                } else if v1 == INVALID {
                    1
                } else {
                    2
                };

                return Err(Base64Error::InvalidChar {
                    offset: tail_base + off,
                });
            }

            if (v2 & 0x03) != 0 {
                return Err(Base64Error::NonCanonicalTrailingBits);
            }

            let b0 = (v0 << 2) | (v1 >> 4);
            let b1 = (v1 << 4) | (v2 >> 2);
            let _ = out
                .put_slice(&[b0, b1])
                .map_err(|_| Base64Error::Capacity)?;
            Ok(())
        }
        _ => Ok(()),
    }
}
