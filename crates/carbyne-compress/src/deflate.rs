//! RFC 1951 DEFLATE, RFC 1950 Zlib, and RFC 1952 Gzip encoder & decoder (`#![forbid(unsafe_code)]`).
//!
//! Dogfoods [`carbyne_bytes::BitReader`] / [`carbyne_bytes::BitWriter`] (LSB-first) and
//! [`carbyne_hash::adler32`] / [`carbyne_hash::crc32`].

#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::suspicious_operation_groupings,
    clippy::too_many_lines
)]

use core::fmt;

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::{BitError, BitReader, BitWriter, ByteBuf};
use carbyne_hash::{Crc32, adler32, crc32};

use crate::{CompressError, Level, copy_match};

// RFC 1951 Section 3.2.5 length codes (symbols 257..=285)
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

// RFC 1951 Section 3.2.5 distance codes (symbols 0..=29)
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

// RFC 1951 Section 3.2.7 code-length alphabet order
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const MAX_BITS: usize = 15;
const FAST_BITS: usize = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;
const FAST_MASK: usize = FAST_SIZE - 1;

#[inline]
const fn map_bit_err(e: BitError) -> CompressError {
    match e {
        BitError::UnexpectedEof => CompressError::UnexpectedEof,
        BitError::Capacity => CompressError::OutputTooSmall,
        BitError::InvalidWidth => CompressError::CorruptData,
    }
}

#[inline]
const fn reverse_bits(mut v: u16, bits: u8) -> u16 {
    v = v.reverse_bits();
    v >> (16 - bits)
}

/// Fast canonical Huffman decoder (9-bit primary LUT + sorted canonical slow fallback for 10..=15b).
struct HuffDec {
    /// Entry format: `(symbol << 5) | bit_len` (`0` = overflow/invalid).
    fast: [u16; FAST_SIZE],

    /// For lengths `1..=15`: first canonical code of length `len`, symbol offset, and count.
    counts: [u16; MAX_BITS + 1],

    first_code: [u32; MAX_BITS + 1],
    first_sym: [u16; MAX_BITS + 1],
    symbols: [u16; 288],
    max_len: u8,
}

impl HuffDec {
    fn build(lengths: &[u8], allow_single: bool) -> Result<Self, CompressError> {
        let mut counts = [0u16; MAX_BITS + 1];
        let mut max_len = 0u8;
        let mut non_zero = 0usize;

        for &l in lengths {
            if usize::from(l) > MAX_BITS {
                return Err(CompressError::CorruptData);
            }

            if l > 0 {
                if let Some(c) = counts.get_mut(usize::from(l)) {
                    *c += 1;
                }

                if l > max_len {
                    max_len = l;
                }

                non_zero += 1;
            }
        }

        if non_zero == 0 {
            return Ok(Self {
                fast: [0; FAST_SIZE],
                counts,
                first_code: [0; MAX_BITS + 1],
                first_sym: [0; MAX_BITS + 1],
                symbols: [0; 288],
                max_len: 0,
            });
        }

        // Verify Kraft inequality: left == 0 for complete tree (or single symbol of length 1).
        let mut left: i32 = 1;
        for bits in 1..=MAX_BITS {
            left <<= 1;
            left -= i32::from(counts.get(bits).copied().unwrap_or(0));
            if left < 0 {
                return Err(CompressError::CorruptData);
            }
        }

        if left > 0 && !(allow_single && non_zero == 1 && max_len == 1) {
            return Err(CompressError::CorruptData);
        }

        let mut first_code = [0u32; MAX_BITS + 1];
        let mut first_sym = [0u16; MAX_BITS + 1];
        let mut next_code = [0u32; MAX_BITS + 1];
        let mut offsets = [0u16; MAX_BITS + 1];

        let mut code = 0u32;
        let mut sym_off = 0u16;
        for bits in 1..=MAX_BITS {
            let cnt = counts.get(bits).copied().unwrap_or(0);
            if let Some(fc) = first_code.get_mut(bits) {
                *fc = code;
            }

            if let Some(nc) = next_code.get_mut(bits) {
                *nc = code;
            }

            if let Some(fs) = first_sym.get_mut(bits) {
                *fs = sym_off;
            }

            if let Some(o) = offsets.get_mut(bits) {
                *o = sym_off;
            }

            code = (code + u32::from(cnt)) << 1;
            sym_off += cnt;
        }

        let mut symbols = [0u16; 288];
        let mut fast = [0u16; FAST_SIZE];

        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }

            let l = usize::from(len);
            let c = next_code.get(l).copied().unwrap_or(0);
            if let Some(nc) = next_code.get_mut(l) {
                *nc = c + 1;
            }

            let o = offsets.get(l).copied().unwrap_or(0);
            if let Some(slot) = symbols.get_mut(usize::from(o)) {
                *slot = sym as u16;
            }

            if let Some(off) = offsets.get_mut(l) {
                *off = o + 1;
            }

            if l <= FAST_BITS {
                let rev = usize::from(reverse_bits(c as u16, len));
                let step = 1usize << l;
                let entry = ((sym as u16) << 5) | u16::from(len);
                let mut idx = rev;

                while idx < FAST_SIZE {
                    if let Some(f) = fast.get_mut(idx) {
                        *f = entry;
                    }

                    idx += step;
                }
            }
        }

        Ok(Self {
            fast,
            counts,
            first_code,
            first_sym,
            symbols,
            max_len,
        })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, CompressError> {
        if self.max_len == 0 {
            return Err(CompressError::CorruptData);
        }

        // Fast path: peek up to `FAST_BITS` bits (clamped to remaining bits at EOF).
        let avail = br.bits_remaining();
        if avail == 0 {
            return Err(CompressError::UnexpectedEof);
        }

        let peek_n = avail.min(FAST_BITS) as u32;
        let bits = br.peek_bits(peek_n).map_err(map_bit_err)? as usize;
        let entry = self.fast.get(bits & FAST_MASK).copied().unwrap_or(0);

        if entry != 0 {
            let blen = usize::from(entry & 0x1f);
            if blen <= avail {
                br.skip_bits(blen).map_err(map_bit_err)?;
                return Ok(entry >> 5);
            }

            return Err(CompressError::UnexpectedEof);
        }

        // Slow canonical path for 10..=15 bit codes.
        let mut code = 0u32;
        for len in 1..=usize::from(self.max_len) {
            let bit = u32::from(br.read_bit().map_err(map_bit_err)?);
            code = (code << 1) | bit;
            let cnt = u32::from(self.counts.get(len).copied().unwrap_or(0));
            let first = self.first_code.get(len).copied().unwrap_or(0);

            if code >= first && code - first < cnt {
                let idx = usize::from(self.first_sym.get(len).copied().unwrap_or(0))
                    + (code - first) as usize;
                return self
                    .symbols
                    .get(idx)
                    .copied()
                    .ok_or(CompressError::CorruptData);
            }
        }

        Err(CompressError::CorruptData)
    }
}

#[allow(clippy::indexing_slicing)]
const fn fixed_litlen_lengths() -> [u8; 288] {
    let mut lens = [0u8; 288];
    let mut i = 0usize;
    while i < 288 {
        lens[i] = if i <= 143 {
            8
        } else if i <= 255 {
            9
        } else if i <= 279 {
            7
        } else {
            8
        };

        i += 1;
    }

    lens
}

/// Decompresses a raw RFC 1951 DEFLATE stream from `src` into `out`, returning `(bytes_written, bytes_consumed)`.
pub fn inflate_with_consumed(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    max_output_len: usize,
) -> Result<(usize, usize), CompressError> {
    let start_len = out.len();
    let max_total = start_len
        .checked_add(max_output_len)
        .ok_or(CompressError::OutputLimitExceeded)?;
    let mut br = BitReader::new_lsb(src);

    loop {
        let bfinal = br.read_bit().map_err(map_bit_err)?;
        let btype = br.read_bits(2).map_err(map_bit_err)?;

        match btype {
            0 => {
                // Stored (uncompressed) block
                let _ = br.align_to_byte();
                let hdr = br.read_aligned_bytes(4).map_err(map_bit_err)?;
                let (len, nlen) = if let [l0, l1, n0, n1] = *hdr {
                    (u16::from_le_bytes([l0, l1]), u16::from_le_bytes([n0, n1]))
                } else {
                    return Err(CompressError::UnexpectedEof);
                };

                if len != !nlen {
                    return Err(CompressError::CorruptData);
                }

                let raw = br
                    .read_aligned_bytes(usize::from(len))
                    .map_err(map_bit_err)?;
                if out.len().saturating_add(raw.len()) > max_total {
                    return Err(CompressError::OutputLimitExceeded);
                }

                let _ = out
                    .put_slice(raw)
                    .map_err(|_| CompressError::OutputTooSmall)?;
            }
            1 => {
                let ll = HuffDec::build(&fixed_litlen_lengths(), false)?;
                let dist = HuffDec::build(&[5u8; 32], false)?;
                decode_huff_block(&mut br, &ll, &dist, out, max_total)?;
            }
            2 => {
                let hlit = br.read_bits(5).map_err(map_bit_err)? as usize + 257;
                let hdist = br.read_bits(5).map_err(map_bit_err)? as usize + 1;
                let hclen = br.read_bits(4).map_err(map_bit_err)? as usize + 4;
                if hlit > 286 || hdist > 30 {
                    return Err(CompressError::CorruptData);
                }

                let mut cl_lens = [0u8; 19];
                for i in 0..hclen {
                    let ord = CL_ORDER.get(i).copied().unwrap_or(0);
                    let v = br.read_bits(3).map_err(map_bit_err)? as u8;
                    if let Some(slot) = cl_lens.get_mut(ord) {
                        *slot = v;
                    }
                }

                let cl_dec = HuffDec::build(&cl_lens, true)?;

                let total = hlit + hdist;
                let mut combined = [0u8; 286 + 32];
                let mut idx = 0usize;

                while idx < total {
                    let sym = cl_dec.decode(&mut br)?;
                    match sym {
                        0..=15 => {
                            if let Some(slot) = combined.get_mut(idx) {
                                *slot = sym as u8;
                            }

                            idx += 1;
                        }
                        16 => {
                            if idx == 0 {
                                return Err(CompressError::CorruptData);
                            }

                            let prev = combined.get(idx - 1).copied().unwrap_or(0);
                            let rep = br.read_bits(2).map_err(map_bit_err)? as usize + 3;
                            if idx + rep > total {
                                return Err(CompressError::CorruptData);
                            }

                            if let Some(dst) = combined.get_mut(idx..idx + rep) {
                                dst.fill(prev);
                            }

                            idx += rep;
                        }
                        17 => {
                            let rep = br.read_bits(3).map_err(map_bit_err)? as usize + 3;
                            if idx + rep > total {
                                return Err(CompressError::CorruptData);
                            }

                            if let Some(dst) = combined.get_mut(idx..idx + rep) {
                                dst.fill(0);
                            }

                            idx += rep;
                        }
                        18 => {
                            let rep = br.read_bits(7).map_err(map_bit_err)? as usize + 11;
                            if idx + rep > total {
                                return Err(CompressError::CorruptData);
                            }

                            if let Some(dst) = combined.get_mut(idx..idx + rep) {
                                dst.fill(0);
                            }

                            idx += rep;
                        }
                        _ => return Err(CompressError::CorruptData),
                    }
                }

                let ll_lens = combined.get(..hlit).unwrap_or(&[]);
                let d_lens = combined.get(hlit..total).unwrap_or(&[]);
                // EOB symbol (256) must have non-zero code length.
                if ll_lens.get(256).copied().unwrap_or(0) == 0 {
                    return Err(CompressError::CorruptData);
                }

                let ll = HuffDec::build(ll_lens, true)?;
                let dist = HuffDec::build(d_lens, true)?;
                decode_huff_block(&mut br, &ll, &dist, out, max_total)?;
            }
            _ => return Err(CompressError::CorruptData),
        }

        if bfinal {
            break;
        }
    }

    let _ = br.align_to_byte();
    let rem = br.into_aligned_slice();
    let consumed = src.len() - rem.len();
    Ok((out.len() - start_len, consumed))
}

fn decode_huff_block(
    br: &mut BitReader<'_>,
    ll: &HuffDec,
    dist: &HuffDec,
    out: &mut ByteBuf<'_>,
    max_total: usize,
) -> Result<(), CompressError> {
    loop {
        let sym = ll.decode(br)?;
        match sym.cmp(&256) {
            core::cmp::Ordering::Less => {
                if out.len() >= max_total {
                    return Err(CompressError::OutputLimitExceeded);
                }

                out.put_u8(sym as u8)
                    .map_err(|_| CompressError::OutputTooSmall)?;
            }
            core::cmp::Ordering::Equal => return Ok(()),
            core::cmp::Ordering::Greater => {
                let l_idx = usize::from(sym - 257);
                let base_len = usize::from(
                    LEN_BASE
                        .get(l_idx)
                        .copied()
                        .ok_or(CompressError::CorruptData)?,
                );

                let extra_len_bits = u32::from(
                    LEN_EXTRA
                        .get(l_idx)
                        .copied()
                        .ok_or(CompressError::CorruptData)?,
                );

                let extra_len = if extra_len_bits > 0 {
                    br.read_bits(extra_len_bits).map_err(map_bit_err)? as usize
                } else {
                    0
                };

                let match_len = base_len + extra_len;

                let d_sym = usize::from(dist.decode(br)?);
                let base_dist = usize::from(
                    DIST_BASE
                        .get(d_sym)
                        .copied()
                        .ok_or(CompressError::CorruptData)?,
                );

                let extra_dist_bits = u32::from(
                    DIST_EXTRA
                        .get(d_sym)
                        .copied()
                        .ok_or(CompressError::CorruptData)?,
                );

                let extra_dist = if extra_dist_bits > 0 {
                    br.read_bits(extra_dist_bits).map_err(map_bit_err)? as usize
                } else {
                    0
                };

                let match_dist = base_dist + extra_dist;
                copy_match(out, match_dist, match_len, max_total)?;
            }
        }
    }
}

/// Decompresses raw RFC 1951 DEFLATE bytes into `out`.
#[inline]
pub fn inflate(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    max_output_len: usize,
) -> Result<usize, CompressError> {
    inflate_with_consumed(src, out, max_output_len).map(|(written, _)| written)
}

/// Decompresses an RFC 1950 Zlib stream into `out`, verifying the Adler-32 trailer.
pub fn zlib_decompress(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    max_output_len: usize,
) -> Result<usize, CompressError> {
    if src.len() < 6 {
        return Err(CompressError::UnexpectedEof);
    }

    let cmf = src.first().copied().ok_or(CompressError::UnexpectedEof)?;
    let flg = src.get(1).copied().ok_or(CompressError::UnexpectedEof)?;
    let check = (u16::from(cmf) << 8) | u16::from(flg);
    if !check.is_multiple_of(31) {
        return Err(CompressError::InvalidHeader);
    }

    let cm = cmf & 0x0f;
    let cinfo = cmf >> 4;
    if cm != 8 || cinfo > 7 {
        return Err(CompressError::InvalidHeader);
    }

    if (flg & 0x20) != 0 {
        return Err(CompressError::InvalidHeader); // FDICT unsupported
    }

    let out_start = out.len();
    let body = src.get(2..).ok_or(CompressError::UnexpectedEof)?;
    let (written, consumed) = inflate_with_consumed(body, out, max_output_len)?;

    let trailer = body
        .get(consumed..consumed + 4)
        .ok_or(CompressError::UnexpectedEof)?;
    if consumed + 4 != body.len() {
        return Err(CompressError::CorruptData);
    }

    let expected = if let [b0, b1, b2, b3] = *trailer {
        u32::from_be_bytes([b0, b1, b2, b3])
    } else {
        return Err(CompressError::UnexpectedEof);
    };

    let actual = adler32(out.as_bytes().get(out_start..).unwrap_or(&[]));
    if actual != expected {
        return Err(CompressError::ChecksumMismatch);
    }

    Ok(written)
}

/// Decompresses one or more concatenated RFC 1952 Gzip members into `out`, verifying CRC32 & ISIZE.
pub fn gzip_decompress(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    max_output_len: usize,
) -> Result<usize, CompressError> {
    let total_start = out.len();
    let mut pos = 0usize;
    if src.len() < 18 {
        return Err(CompressError::UnexpectedEof);
    }

    while pos < src.len() {
        let hdr_start = pos;
        let hdr: [u8; 10] = src
            .get(pos..pos + 10)
            .ok_or(CompressError::UnexpectedEof)?
            .try_into()
            .map_err(|_| CompressError::UnexpectedEof)?;
        if hdr[0] != 0x1f || hdr[1] != 0x8b {
            return Err(CompressError::InvalidMagic);
        }

        if hdr[2] != 8 {
            return Err(CompressError::InvalidHeader);
        }

        let flg = hdr[3];
        if (flg & 0xe0) != 0 {
            return Err(CompressError::InvalidHeader); // reserved flags
        }

        pos += 10;

        // FEXTRA
        if (flg & 0x04) != 0 {
            let xlen_bytes = src.get(pos..pos + 2).ok_or(CompressError::UnexpectedEof)?;
            let xlen = if let [b0, b1] = *xlen_bytes {
                usize::from(u16::from_le_bytes([b0, b1]))
            } else {
                return Err(CompressError::UnexpectedEof);
            };

            pos = pos
                .checked_add(2)
                .and_then(|p| p.checked_add(xlen))
                .ok_or(CompressError::UnexpectedEof)?;
            if pos > src.len() {
                return Err(CompressError::UnexpectedEof);
            }
        }

        // FNAME (NUL-terminated)
        if (flg & 0x08) != 0 {
            let rem = src.get(pos..).ok_or(CompressError::UnexpectedEof)?;
            let nul = rem
                .iter()
                .position(|&b| b == 0)
                .ok_or(CompressError::UnexpectedEof)?;
            pos += nul + 1;
        }

        // FCOMMENT (NUL-terminated)
        if (flg & 0x10) != 0 {
            let rem = src.get(pos..).ok_or(CompressError::UnexpectedEof)?;
            let nul = rem
                .iter()
                .position(|&b| b == 0)
                .ok_or(CompressError::UnexpectedEof)?;
            pos += nul + 1;
        }

        // FHCRC (CRC16 = low 16 bits of CRC32 over header bytes)
        if (flg & 0x02) != 0 {
            let expected_crc16 = (crc32(src.get(hdr_start..pos).unwrap_or(&[])) & 0xffff) as u16;
            let fhcrc = src.get(pos..pos + 2).ok_or(CompressError::UnexpectedEof)?;
            let actual_crc16 = if let [b0, b1] = *fhcrc {
                u16::from_le_bytes([b0, b1])
            } else {
                return Err(CompressError::UnexpectedEof);
            };

            if actual_crc16 != expected_crc16 {
                return Err(CompressError::ChecksumMismatch);
            }

            pos += 2;
        }

        let member_out_start = out.len();
        let rem_budget = max_output_len
            .checked_sub(out.len() - total_start)
            .ok_or(CompressError::OutputLimitExceeded)?;
        let body = src.get(pos..).ok_or(CompressError::UnexpectedEof)?;
        let (written, consumed) = inflate_with_consumed(body, out, rem_budget)?;
        pos += consumed;

        let trailer: [u8; 8] = src
            .get(pos..pos + 8)
            .ok_or(CompressError::UnexpectedEof)?
            .try_into()
            .map_err(|_| CompressError::UnexpectedEof)?;
        pos += 8;
        let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        let produced = out.as_bytes().get(member_out_start..).unwrap_or(&[]);
        if crc32(produced) != expected_crc {
            return Err(CompressError::ChecksumMismatch);
        }

        if (written as u32) != expected_isize {
            return Err(CompressError::CorruptData);
        }
    }

    Ok(out.len() - total_start)
}

// =============================================================================
// DEFLATE / Zlib / Gzip Encoder (LZ77 Hash-Chain + Fixed & Dynamic Huffman)
// =============================================================================

const HASH_SIZE: usize = 4096;
const WIN_SIZE: usize = 32_768;
const WIN_MASK: usize = WIN_SIZE - 1;
const BLOCK_MAX_TOKENS: usize = 16_384;

#[derive(Clone, Copy)]
enum Token {
    Lit(u8),
    Match { len: u16, dist: u16 },
}

#[inline]
fn hash3(src: &[u8], pos: usize) -> usize {
    let v = if let Some(chunk) = src.get(pos..pos + 4)
        && let Ok(arr) = <[u8; 4]>::try_from(chunk)
    {
        u32::from_le_bytes(arr) & 0x00ff_ffff
    } else {
        let b0 = u32::from(src.get(pos).copied().unwrap_or(0));
        let b1 = u32::from(src.get(pos + 1).copied().unwrap_or(0));
        let b2 = u32::from(src.get(pos + 2).copied().unwrap_or(0));
        b0 | (b1 << 8) | (b2 << 16)
    };

    ((v.wrapping_mul(0x1E35_A7BD)) >> 20) as usize & 0xfff
}

#[allow(clippy::indexing_slicing)]
const LEN_IDX_LUT: [u8; 259] = {
    let mut t = [28u8; 259];
    let mut i = 0usize;
    while i < 29 {
        let base = LEN_BASE[i] as usize;
        let extra = LEN_EXTRA[i];
        let max_v = base + ((1usize << extra) - 1);
        let mut l = base;

        while l <= max_v && l < 259 {
            t[l] = i as u8;
            l += 1;
        }

        i += 1;
    }

    t[258] = 28;
    t
};

#[allow(clippy::indexing_slicing)]
const DIST_IDX_LO: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 16 {
        let base = DIST_BASE[i] as usize;
        let extra = DIST_EXTRA[i];
        let max_v = base + ((1usize << extra) - 1);
        let mut d = base;

        while d <= max_v && d <= 256 {
            t[d - 1] = i as u8;
            d += 1;
        }

        i += 1;
    }

    t
};

#[allow(clippy::indexing_slicing)]
const DIST_IDX_HI: [u8; 256] = {
    let mut t = [29u8; 256];
    let mut i = 16usize;
    while i < 30 {
        let base = (DIST_BASE[i] as usize - 1) >> 7;
        let extra = DIST_EXTRA[i];
        let max_v = ((DIST_BASE[i] as usize + ((1usize << extra) - 1)) - 1) >> 7;
        let mut k = base;

        while k <= max_v && k < 256 {
            t[k] = i as u8;
            k += 1;
        }

        i += 1;
    }

    t
};

#[inline]
fn encode_len_sym(len: u16) -> (usize, u16, u8) {
    let idx = usize::from(LEN_IDX_LUT.get(usize::from(len)).copied().unwrap_or(28));
    let base = LEN_BASE.get(idx).copied().unwrap_or(258);
    let extra = LEN_EXTRA.get(idx).copied().unwrap_or(0);
    (257 + idx, len.saturating_sub(base), extra)
}

#[inline]
fn encode_dist_sym(dist: u16) -> (usize, u16, u8) {
    let d_m1 = usize::from(dist.saturating_sub(1));
    let idx = if d_m1 < 256 {
        usize::from(DIST_IDX_LO.get(d_m1).copied().unwrap_or(0))
    } else {
        usize::from(DIST_IDX_HI.get((d_m1 >> 7).min(255)).copied().unwrap_or(29))
    };

    let base = DIST_BASE.get(idx).copied().unwrap_or(1);
    let extra = DIST_EXTRA.get(idx).copied().unwrap_or(0);
    (idx, dist.saturating_sub(base), extra)
}

#[allow(clippy::indexing_slicing)]
const fn build_canonical_codes_const<const N: usize>(lengths: &[u8; N]) -> [u16; N] {
    let mut bl_count = [0u16; MAX_BITS + 1];
    let mut i = 0usize;
    while i < N {
        let l = lengths[i] as usize;
        if l > 0 {
            bl_count[l] += 1;
        }

        i += 1;
    }

    let mut next_code = [0u16; MAX_BITS + 1];
    let mut code = 0u16;
    let mut bits = 1usize;

    while bits <= MAX_BITS {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
        bits += 1;
    }

    let mut codes = [0u16; N];
    let mut sym = 0usize;
    while sym < N {
        let len = lengths[sym];
        if len > 0 {
            let l = len as usize;
            let c = next_code[l];
            next_code[l] = c + 1;
            codes[sym] = reverse_bits(c, len);
        }

        sym += 1;
    }

    codes
}

const FIXED_LL_LENS: [u8; 288] = fixed_litlen_lengths();
const FIXED_LL_CODES: [u16; 288] = build_canonical_codes_const(&FIXED_LL_LENS);
const FIXED_D_LENS: [u8; 32] = [5u8; 32];
const FIXED_D_CODES: [u16; 32] = build_canonical_codes_const(&FIXED_D_LENS);

fn build_canonical_codes(lengths: &[u8], codes_out: &mut [u16]) {
    let mut bl_count = [0u16; MAX_BITS + 1];
    for &l in lengths {
        if l > 0
            && let Some(c) = bl_count.get_mut(usize::from(l))
        {
            *c += 1;
        }
    }

    let mut next_code = [0u16; MAX_BITS + 1];
    let mut code = 0u16;
    for bits in 1..=MAX_BITS {
        code = (code + bl_count.get(bits - 1).copied().unwrap_or(0)) << 1;
        if let Some(nc) = next_code.get_mut(bits) {
            *nc = code;
        }
    }

    for (sym, &len) in lengths.iter().enumerate() {
        if len > 0 {
            let l = usize::from(len);
            let c = next_code.get(l).copied().unwrap_or(0);
            if let Some(nc) = next_code.get_mut(l) {
                *nc = c + 1;
            }

            if let Some(slot) = codes_out.get_mut(sym) {
                *slot = reverse_bits(c, len);
            }
        }
    }
}

/// Builds optimal length-limited (<= `max_bits`) Huffman code lengths from symbol frequencies.
fn build_huff_lengths(freqs: &[u32], max_bits: u8, out_lens: &mut [u8]) {
    out_lens.fill(0);

    // Symbols that occur, the rarest first.
    let mut leaves = [(0u32, 0u16); 288];
    let mut active = 0usize;
    for (sym, &freq) in freqs.iter().take(out_lens.len()).enumerate() {
        if freq > 0
            && let Some(leaf) = leaves.get_mut(active)
        {
            *leaf = (freq, sym as u16);
            active += 1;
        }
    }

    let leaves = leaves.get_mut(..active).unwrap_or_default();
    leaves.sort_unstable();
    if let [(_, sym)] = *leaves {
        if let Some(len) = out_lens.get_mut(usize::from(sym)) {
            *len = 1;
        }

        return;
    }

    // Inner nodes come behind the leaves and are made in order of weight too. So the two lightest
    // nodes without a parent are always at the front of those two queues.
    let mut weights = [0u64; 576];
    let mut parents = [0u16; 576];
    for (weight, &(freq, _)) in weights.iter_mut().zip(leaves.iter()) {
        *weight = u64::from(freq);
    }

    let (mut leaf, mut inner) = (0usize, active);
    let nodes = (2 * active).saturating_sub(1);
    for node in active..nodes {
        let mut sum = 0u64;
        for _ in 0..2 {
            let weight = |i: usize| weights.get(i).copied().unwrap_or(0);
            let next = if leaf < active && (inner == node || weight(leaf) <= weight(inner)) {
                &mut leaf
            } else {
                &mut inner
            };
            sum += weight(*next);
            if let Some(parent) = parents.get_mut(*next) {
                *parent = node as u16;
            }

            *next += 1;
        }

        if let Some(weight) = weights.get_mut(node) {
            *weight = sum;
        }
    }

    // From the root, which is the last node, down to the leaves.
    let mut node_depths = [0u16; 576];
    for node in (0..nodes.saturating_sub(1)).rev() {
        let parent = usize::from(parents.get(node).copied().unwrap_or(0));
        let depth = node_depths.get(parent).copied().unwrap_or(0) + 1;
        if let Some(slot) = node_depths.get_mut(node) {
            *slot = depth;
        }
    }

    let mut depths = [0u8; 288];
    let mut overflow = false;
    for (slot, &depth) in depths.iter_mut().zip(&node_depths).take(active) {
        overflow |= depth > u16::from(max_bits);
        *slot = depth.min(u16::from(max_bits)) as u8;
    }

    if overflow {
        // Rebalance Kraft sum to exactly `1 << max_bits` (standard deflate length limiting).
        let target: i64 = 1i64 << max_bits;
        let mut kraft: i64 = 0;
        for i in 0..active {
            let d = depths.get(i).copied().unwrap_or(max_bits);
            kraft += 1i64 << (max_bits - d);
        }

        // Reduce kraft sum while > target by incrementing depths < max_bits.
        while kraft > target {
            let mut changed = false;
            for idx in 0..active {
                let d = depths.get(idx).copied().unwrap_or(max_bits);
                if d < max_bits {
                    if let Some(slot) = depths.get_mut(idx) {
                        *slot = d + 1;
                    }

                    kraft -= 1i64 << (max_bits - d - 1);
                    changed = true;
                    if kraft <= target {
                        break;
                    }
                }
            }

            if !changed {
                break;
            }
        }

        // Increase kraft sum if < target by decrementing highest-frequency depths > 1.
        while kraft < target {
            let mut changed = false;
            for idx in (0..active).rev() {
                let d = depths.get(idx).copied().unwrap_or(1);
                if d > 1 {
                    let gain = 1i64 << (max_bits - d);
                    if kraft + gain <= target {
                        if let Some(slot) = depths.get_mut(idx) {
                            *slot = d - 1;
                        }

                        kraft += gain;
                        changed = true;
                        if kraft == target {
                            break;
                        }
                    }
                }
            }

            if !changed {
                break;
            }
        }
    }

    for (&(_, sym), &depth) in leaves.iter().zip(&depths) {
        if let Some(slot) = out_lens.get_mut(usize::from(sym)) {
            *slot = depth;
        }
    }
}

fn write_stored_blocks(src: &[u8], bw: &mut BitWriter<'_, '_>) -> Result<(), CompressError> {
    if src.is_empty() {
        bw.write_bits(1, 1).map_err(map_bit_err)?; // BFINAL = 1
        bw.write_bits(0, 2).map_err(map_bit_err)?; // BTYPE = 00
        bw.align_to_byte(false).map_err(map_bit_err)?;
        bw.write_aligned_bytes(&[0, 0, 0xff, 0xff])
            .map_err(map_bit_err)?;
        return Ok(());
    }

    let mut pos = 0usize;
    while pos < src.len() {
        let chunk_len = (src.len() - pos).min(65_535);
        let is_final = pos + chunk_len == src.len();
        bw.write_bit(is_final).map_err(map_bit_err)?;
        bw.write_bits(0, 2).map_err(map_bit_err)?;
        bw.align_to_byte(false).map_err(map_bit_err)?;
        let len16 = chunk_len as u16;
        let nlen16 = !len16;
        bw.write_aligned_bytes(&len16.to_le_bytes())
            .map_err(map_bit_err)?;
        bw.write_aligned_bytes(&nlen16.to_le_bytes())
            .map_err(map_bit_err)?;
        bw.write_aligned_bytes(src.get(pos..pos + chunk_len).unwrap_or(&[]))
            .map_err(map_bit_err)?;
        pos += chunk_len;
    }

    Ok(())
}

/// Memory of a DEFLATE encoder. [`Level::Store`] does without it.
struct Tables<'a> {
    /// Last position of each hash, plus one.
    head: &'a mut [u32],
    /// For each position in the window, the one before it with the same hash. Only what `head`
    /// leads to is valid.
    prev: &'a mut [u32],
    tokens: &'a mut [Token],
    block: &'a mut Block,
}

/// The block that is being put together.
struct Block {
    start: usize,
    tok_count: usize,
    ll_freqs: [u32; 286],
    d_freqs: [u32; 30],
}

impl Block {
    const fn new(start: usize) -> Self {
        Self {
            start,
            tok_count: 0,
            ll_freqs: [0; 286],
            d_freqs: [0; 30],
        }
    }
}

impl<'a> Tables<'a> {
    fn new_in(arena: &mut Arena<'a>, level: Level) -> Result<Option<Self>, AllocError> {
        if level == Level::Store {
            return Ok(None);
        }

        Ok(Some(Self {
            head: arena.alloc_zeroed(HASH_SIZE)?,
            prev: arena.alloc_zeroed(WIN_SIZE)?,
            tokens: arena.alloc_copied(BLOCK_MAX_TOKENS, Token::Lit(0))?,
            block: arena.alloc_val(Block::new(0))?,
        }))
    }

    /// The same memory, for a new input.
    fn reset(&mut self) -> Tables<'_> {
        self.head.fill(0);
        *self.block = Block::new(0);
        Tables {
            head: self.head,
            prev: self.prev,
            tokens: self.tokens,
            block: self.block,
        }
    }
}

/// A DEFLATE stream in the making.
struct Deflater<'s, 'b> {
    src: &'s [u8],
    pos: usize,
    level: Level,
    tables: Option<Tables<'s>>,
    bw: BitWriter<'s, 'b>,
}

impl Deflater<'_, '_> {
    /// Takes up to `bytes` more of the input, and a bit more to finish a match. Returns whether
    /// that was all of it. Must not be called again then.
    fn step(&mut self, bytes: usize) -> Result<bool, CompressError> {
        let src = self.src;
        let Some(tables) = self.tables.as_mut().filter(|_| !src.is_empty()) else {
            write_stored_blocks(src, &mut self.bw)?;
            self.bw.align_to_byte(false).map_err(map_bit_err)?;
            self.pos = src.len();
            return Ok(true);
        };

        let end = self.pos.saturating_add(bytes.max(1)).min(src.len());
        self.pos = tables.tokenize(src, self.pos, end, self.level);
        let is_final = self.pos >= src.len();
        let tokens = tables.tokens.get(..tables.block.tok_count).unwrap_or(&[]);
        if is_final || tokens.len() == tables.tokens.len() {
            let raw = src.get(tables.block.start..self.pos).unwrap_or(&[]);
            write_block(raw, tokens, tables.block, is_final, &mut self.bw)?;
            *tables.block = Block::new(self.pos);
        }

        if is_final {
            self.bw.align_to_byte(false).map_err(map_bit_err)?;
        }

        Ok(is_final)
    }
}

impl Tables<'_> {
    /// Adds tokens to the block for `src[pos..end]`, or for less if it is full. Returns where the
    /// next one starts.
    fn tokenize(&mut self, src: &[u8], mut pos: usize, end: usize, level: Level) -> usize {
        let (max_chain, max_insert_len) = match level {
            Level::Store => (0usize, 0usize),
            Level::Fast => (4usize, 0usize),
            Level::Default => (16usize, 16usize),
            Level::Best => (64usize, 258usize),
        };
        let (head, prev, tokens) = (&mut *self.head, &mut *self.prev, &mut *self.tokens);
        let Block {
            tok_count: count,
            ll_freqs,
            d_freqs,
            ..
        } = &mut *self.block;
        let mut tok_count = *count;

        while pos < end && tok_count < BLOCK_MAX_TOKENS {
            let rem = src.len() - pos;
            let mut best_len = 0usize;
            let mut best_dist = 0usize;

            if rem >= 3 {
                let h = hash3(src, pos);
                let mut cur = head.get(h).copied().unwrap_or(0);
                if let Some(p) = prev.get_mut(pos & WIN_MASK) {
                    *p = cur;
                }

                if let Some(hd) = head.get_mut(h) {
                    *hd = (pos + 1) as u32;
                }

                let max_match = rem.min(258);
                let mut steps = 0usize;
                while cur != 0 && steps < max_chain {
                    let cpos = (cur - 1) as usize;
                    if pos <= cpos || pos - cpos > WIN_SIZE {
                        break;
                    }

                    let dist = pos - cpos;
                    if src.get(cpos + best_len) == src.get(pos + best_len)
                        && src.get(cpos..cpos + 3) == src.get(pos..pos + 3)
                    {
                        let s1 = src.get(cpos + 3..cpos + max_match).unwrap_or(&[]);
                        let s2 = src.get(pos + 3..pos + max_match).unwrap_or(&[]);
                        let mlen = 3 + crate::common_prefix_len(s1, s2);

                        if mlen > best_len {
                            best_len = mlen;
                            best_dist = dist;
                            if best_len == max_match {
                                break;
                            }
                        }
                    }

                    cur = prev.get(cpos & WIN_MASK).copied().unwrap_or(0);
                    steps += 1;
                }
            }

            if best_len >= 3 {
                if let Some(slot) = tokens.get_mut(tok_count) {
                    *slot = Token::Match {
                        len: best_len as u16,
                        dist: best_dist as u16,
                    };
                }

                tok_count += 1;
                let (lsym, _, _) = encode_len_sym(best_len as u16);
                let (dsym, _, _) = encode_dist_sym(best_dist as u16);
                if let Some(f) = ll_freqs.get_mut(lsym) {
                    *f += 1;
                }

                if let Some(f) = d_freqs.get_mut(dsym) {
                    *f += 1;
                }

                // Insert intermediate positions for short matches (zlib max_insert_length heuristic).
                let end_pos = pos + best_len;
                if best_len <= max_insert_len {
                    let mut ip = pos + 1;
                    while ip < end_pos && ip + 2 < src.len() {
                        let h = hash3(src, ip);
                        let old = head.get(h).copied().unwrap_or(0);
                        if let Some(p) = prev.get_mut(ip & WIN_MASK) {
                            *p = old;
                        }

                        if let Some(hd) = head.get_mut(h) {
                            *hd = (ip + 1) as u32;
                        }

                        ip += 1;
                    }
                }

                pos = end_pos;
            } else {
                let b = src.get(pos).copied().unwrap_or(0);
                if let Some(slot) = tokens.get_mut(tok_count) {
                    *slot = Token::Lit(b);
                }

                tok_count += 1;
                if let Some(f) = ll_freqs.get_mut(usize::from(b)) {
                    *f += 1;
                }

                pos += 1;
            }
        }

        *count = tok_count;
        pos
    }
}

/// Writes one block in whichever of the three formats is the shortest. `raw` is what `tokens`
/// stand for.
fn write_block(
    raw: &[u8],
    tokens: &[Token],
    block: &mut Block,
    is_final: bool,
    bw: &mut BitWriter<'_, '_>,
) -> Result<(), CompressError> {
    block.ll_freqs[256] = 1; // End-of-block symbol

    // Build dynamic Huffman trees & estimate bit cost vs Fixed vs Stored.
    let mut dyn_ll_lens = [0u8; 286];
    let mut dyn_d_lens = [0u8; 30];
    build_huff_lengths(&block.ll_freqs, 15, &mut dyn_ll_lens);
    build_huff_lengths(&block.d_freqs, 15, &mut dyn_d_lens);
    // Ensure at least one distance code exists if distance table is empty.
    if dyn_d_lens.iter().all(|&l| l == 0) {
        dyn_d_lens[0] = 1;
    }

    let mut hlit = 286usize;
    while hlit > 257 && dyn_ll_lens.get(hlit - 1).copied().unwrap_or(0) == 0 {
        hlit -= 1;
    }

    let mut hdist = 30usize;
    while hdist > 1 && dyn_d_lens.get(hdist - 1).copied().unwrap_or(0) == 0 {
        hdist -= 1;
    }

    // Encode code lengths using RLE symbols 0..=18.
    let mut rle_syms = [0u8; 320];
    let mut rle_extra = [0u8; 320];
    let mut rle_len = 0usize;
    let mut cl_freqs = [0u32; 19];

    {
        let mut combined = [0u8; 320];
        let total = hlit + hdist;
        if let Some(d) = combined.get_mut(..hlit) {
            d.copy_from_slice(dyn_ll_lens.get(..hlit).unwrap_or(&[]));
        }

        if let Some(d) = combined.get_mut(hlit..total) {
            d.copy_from_slice(dyn_d_lens.get(..hdist).unwrap_or(&[]));
        }

        let mut i = 0usize;
        while i < total {
            let v = combined.get(i).copied().unwrap_or(0);
            let mut run = 1usize;
            while i + run < total && combined.get(i + run).copied().unwrap_or(255) == v {
                run += 1;
            }

            if v == 0 {
                while run >= 11 {
                    let take = run.min(138);
                    if let (Some(s), Some(e)) =
                        (rle_syms.get_mut(rle_len), rle_extra.get_mut(rle_len))
                    {
                        *s = 18;
                        *e = (take - 11) as u8;
                    }

                    cl_freqs[18] += 1;
                    rle_len += 1;
                    run -= take;
                }

                while run >= 3 {
                    let take = run.min(10);
                    if let (Some(s), Some(e)) =
                        (rle_syms.get_mut(rle_len), rle_extra.get_mut(rle_len))
                    {
                        *s = 17;
                        *e = (take - 3) as u8;
                    }

                    cl_freqs[17] += 1;
                    rle_len += 1;
                    run -= take;
                }

                while run > 0 {
                    if let Some(s) = rle_syms.get_mut(rle_len) {
                        *s = 0;
                    }

                    cl_freqs[0] += 1;
                    rle_len += 1;
                    run -= 1;
                }
            } else {
                if let Some(s) = rle_syms.get_mut(rle_len) {
                    *s = v;
                }

                if let Some(f) = cl_freqs.get_mut(usize::from(v)) {
                    *f += 1;
                }

                rle_len += 1;
                run -= 1;
                while run >= 3 {
                    let take = run.min(6);
                    if let (Some(s), Some(e)) =
                        (rle_syms.get_mut(rle_len), rle_extra.get_mut(rle_len))
                    {
                        *s = 16;
                        *e = (take - 3) as u8;
                    }

                    cl_freqs[16] += 1;
                    rle_len += 1;
                    run -= take;
                }

                while run > 0 {
                    if let Some(s) = rle_syms.get_mut(rle_len) {
                        *s = v;
                    }

                    if let Some(f) = cl_freqs.get_mut(usize::from(v)) {
                        *f += 1;
                    }

                    rle_len += 1;
                    run -= 1;
                }
            }

            i += {
                let mut r = 1usize;
                while i + r < total && combined.get(i + r).copied().unwrap_or(255) == v {
                    r += 1;
                }

                r
            };
        }
    }

    let mut cl_lens = [0u8; 19];
    build_huff_lengths(&cl_freqs, 7, &mut cl_lens);
    let mut hclen = 19usize;

    while hclen > 4 {
        let ord = CL_ORDER.get(hclen - 1).copied().unwrap_or(0);
        if cl_lens.get(ord).copied().unwrap_or(0) != 0 {
            break;
        }

        hclen -= 1;
    }

    // Compute exact bit lengths for Fixed vs Dynamic vs Stored.
    let mut fixed_bits = 3u64;
    let mut dyn_bits = 3u64 + 14 + (hclen as u64) * 3;
    for (sym, &freq) in block.ll_freqs.iter().enumerate() {
        if freq > 0 {
            fixed_bits += u64::from(freq) * u64::from(FIXED_LL_LENS.get(sym).copied().unwrap_or(0));
            dyn_bits += u64::from(freq) * u64::from(dyn_ll_lens.get(sym).copied().unwrap_or(0));
            if sym >= 257 {
                let ex = u64::from(LEN_EXTRA.get(sym - 257).copied().unwrap_or(0));
                fixed_bits += u64::from(freq) * ex;
                dyn_bits += u64::from(freq) * ex;
            }
        }
    }

    for (sym, &freq) in block.d_freqs.iter().enumerate() {
        if freq > 0 {
            let ex = u64::from(DIST_EXTRA.get(sym).copied().unwrap_or(0));
            fixed_bits += u64::from(freq) * (5 + ex);
            dyn_bits +=
                u64::from(freq) * (u64::from(dyn_d_lens.get(sym).copied().unwrap_or(0)) + ex);
        }
    }

    for &sym in rle_syms.iter().take(rle_len) {
        dyn_bits += u64::from(cl_lens.get(usize::from(sym)).copied().unwrap_or(0));
        dyn_bits += match sym {
            16 => 2,
            17 => 3,
            18 => 7,
            _ => 0,
        };
    }

    let stored_bits = if raw.len() <= 65_535 {
        (raw.len() as u64) * 8 + 40
    } else {
        u64::MAX
    };

    if stored_bits <= fixed_bits && stored_bits <= dyn_bits {
        bw.write_bit(is_final).map_err(map_bit_err)?;
        bw.write_bits(0, 2).map_err(map_bit_err)?;
        bw.align_to_byte(false).map_err(map_bit_err)?;
        let l16 = raw.len() as u16;
        bw.write_aligned_bytes(&l16.to_le_bytes())
            .map_err(map_bit_err)?;
        bw.write_aligned_bytes(&(!l16).to_le_bytes())
            .map_err(map_bit_err)?;
        bw.write_aligned_bytes(raw).map_err(map_bit_err)?;
    } else if dyn_bits < fixed_bits {
        let mut dyn_ll_codes = [0u16; 286];
        let mut dyn_d_codes = [0u16; 30];
        let mut cl_codes = [0u16; 19];
        build_canonical_codes(&dyn_ll_lens, &mut dyn_ll_codes);
        build_canonical_codes(&dyn_d_lens, &mut dyn_d_codes);
        build_canonical_codes(&cl_lens, &mut cl_codes);

        bw.write_bit(is_final).map_err(map_bit_err)?;
        bw.write_bits(2, 2).map_err(map_bit_err)?;
        bw.write_bits((hlit - 257) as u64, 5).map_err(map_bit_err)?;
        bw.write_bits((hdist - 1) as u64, 5).map_err(map_bit_err)?;
        bw.write_bits((hclen - 4) as u64, 4).map_err(map_bit_err)?;

        for i in 0..hclen {
            let ord = CL_ORDER.get(i).copied().unwrap_or(0);
            bw.write_bits(u64::from(cl_lens.get(ord).copied().unwrap_or(0)), 3)
                .map_err(map_bit_err)?;
        }

        for i in 0..rle_len {
            let sym = usize::from(rle_syms.get(i).copied().unwrap_or(0));
            let c = u64::from(cl_codes.get(sym).copied().unwrap_or(0));
            let l = u32::from(cl_lens.get(sym).copied().unwrap_or(0));
            bw.write_bits(c, l).map_err(map_bit_err)?;
            let ex = u64::from(rle_extra.get(i).copied().unwrap_or(0));

            match sym {
                16 => bw.write_bits(ex, 2).map_err(map_bit_err)?,
                17 => bw.write_bits(ex, 3).map_err(map_bit_err)?,
                18 => bw.write_bits(ex, 7).map_err(map_bit_err)?,
                _ => {}
            }
        }

        emit_tokens(
            tokens,
            &dyn_ll_codes,
            &dyn_ll_lens,
            &dyn_d_codes,
            &dyn_d_lens,
            bw,
        )?;
    } else {
        bw.write_bit(is_final).map_err(map_bit_err)?;
        bw.write_bits(1, 2).map_err(map_bit_err)?;
        emit_tokens(
            tokens,
            &FIXED_LL_CODES,
            &FIXED_LL_LENS,
            &FIXED_D_CODES,
            &FIXED_D_LENS,
            bw,
        )?;
    }

    Ok(())
}

/// Compresses `src` into raw RFC 1951 DEFLATE appended to `out`, using `arena` for LZ77 hash chains.
pub fn deflate_compress_in(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    level: Level,
    arena: &mut Arena<'_>,
) -> Result<usize, CompressError> {
    let start_len = out.len();
    let mut sc = arena.checkpoint();
    let mut deflater = Deflater {
        src,
        pos: 0,
        level,
        tables: Tables::new_in(&mut sc, level)?,
        bw: BitWriter::new_lsb(out),
    };
    while !deflater.step(usize::MAX)? {}
    Ok(out.len() - start_len)
}

fn emit_tokens(
    tokens: &[Token],
    ll_codes: &[u16],
    ll_lens: &[u8],
    d_codes: &[u16],
    d_lens: &[u8],
    bw: &mut BitWriter<'_, '_>,
) -> Result<(), CompressError> {
    for &tok in tokens {
        match tok {
            Token::Lit(b) => {
                let sym = usize::from(b);
                let c = u64::from(ll_codes.get(sym).copied().unwrap_or(0));
                let l = u32::from(ll_lens.get(sym).copied().unwrap_or(0));
                bw.write_bits(c, l).map_err(map_bit_err)?;
            }
            Token::Match { len, dist } => {
                let (lsym, lex, lexb) = encode_len_sym(len);
                bw.write_bits(
                    u64::from(ll_codes.get(lsym).copied().unwrap_or(0)),
                    u32::from(ll_lens.get(lsym).copied().unwrap_or(0)),
                )
                .map_err(map_bit_err)?;
                if lexb > 0 {
                    bw.write_bits(u64::from(lex), u32::from(lexb))
                        .map_err(map_bit_err)?;
                }

                let (dsym, dex, dexb) = encode_dist_sym(dist);
                bw.write_bits(
                    u64::from(d_codes.get(dsym).copied().unwrap_or(0)),
                    u32::from(d_lens.get(dsym).copied().unwrap_or(0)),
                )
                .map_err(map_bit_err)?;
                if dexb > 0 {
                    bw.write_bits(u64::from(dex), u32::from(dexb))
                        .map_err(map_bit_err)?;
                }
            }
        }
    }

    // Emit EOB symbol 256
    bw.write_bits(
        u64::from(ll_codes.get(256).copied().unwrap_or(0)),
        u32::from(ll_lens.get(256).copied().unwrap_or(0)),
    )
    .map_err(map_bit_err)?;
    Ok(())
}

/// Compresses `src` into an RFC 1950 Zlib stream appended to `out`.
pub fn zlib_compress_in(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    level: Level,
    arena: &mut Arena<'_>,
) -> Result<usize, CompressError> {
    let start_len = out.len();
    // CMF = 0x78 (DEFLATE, 32 KiB window), FLG = 0x9C (default level, FCHECK valid: 0x789C % 31 == 0)
    let _ = out
        .put_slice(&[0x78, 0x9c])
        .map_err(|_| CompressError::OutputTooSmall)?;
    let _ = deflate_compress_in(src, out, level, arena)?;
    let chk = adler32(src);
    let _ = out
        .put_slice(&chk.to_be_bytes())
        .map_err(|_| CompressError::OutputTooSmall)?;
    Ok(out.len() - start_len)
}

/// Compresses `src` into an RFC 1952 Gzip stream appended to `out`.
pub fn gzip_compress_in(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    level: Level,
    arena: &mut Arena<'_>,
) -> Result<usize, CompressError> {
    let start_len = out.len();
    let mut encoder = GzipEncoder::new_in(&mut arena.checkpoint(), level)?;
    let mut stream = encoder.start(src, out)?;
    while !stream.step(usize::MAX)? {}
    Ok(out.len() - start_len)
}

/// Compresses one input after another as RFC 1952 Gzip in memory of its own, 240 KiB.
///
/// A long input can be done in steps, so that nothing else has to wait for it:
///
/// ```ignore
/// let mut gzip = encoder.start(src, &mut out)?;
/// while !gzip.step(32 * 1024)? {
///     ctx.sleep(Duration::from_nanos(1)).await;
/// }
/// ```
pub struct GzipEncoder<'a> {
    level: Level,
    tables: Option<Tables<'a>>,
}

impl fmt::Debug for GzipEncoder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GzipEncoder")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl<'a> GzipEncoder<'a> {
    pub fn new_in(arena: &mut Arena<'a>, level: Level) -> Result<Self, AllocError> {
        let tables = Tables::new_in(arena, level)?;
        Ok(Self { level, tables })
    }

    /// Starts a stream that is appended to `out`. It is complete once [`GzipStream::step`] says
    /// so, and is the same whatever the steps were.
    pub fn start<'s, 'b>(
        &'s mut self,
        src: &'s [u8],
        out: &'s mut ByteBuf<'b>,
    ) -> Result<GzipStream<'s, 'b>, CompressError> {
        let mut bw = BitWriter::new_lsb(out);
        // ID1=1f, ID2=8b, CM=8, FLG=0, MTIME=0, XFL=0, OS=255
        bw.write_aligned_bytes(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff])
            .map_err(map_bit_err)?;
        Ok(GzipStream {
            deflater: Deflater {
                src,
                pos: 0,
                level: self.level,
                tables: self.tables.as_mut().map(Tables::reset),
                bw,
            },
            crc: Crc32::new(),
            done: false,
        })
    }
}

/// A Gzip stream in the making. See [`GzipEncoder`].
pub struct GzipStream<'s, 'b> {
    deflater: Deflater<'s, 'b>,
    crc: Crc32,
    done: bool,
}

impl fmt::Debug for GzipStream<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GzipStream")
            .field("taken", &self.deflater.pos)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl GzipStream<'_, '_> {
    /// Compresses about `bytes` more of the input. Returns whether the stream is complete. After
    /// an error, it never will be.
    pub fn step(&mut self, bytes: usize) -> Result<bool, CompressError> {
        if self.done {
            return Ok(true);
        }

        let before = self.deflater.pos;
        let last = self.deflater.step(bytes)?;
        let src = self.deflater.src;
        self.crc
            .update(src.get(before..self.deflater.pos).unwrap_or(&[]));
        if last {
            let mut trailer = [0; 8];
            let (crc, len) = trailer.split_at_mut(4);
            crc.copy_from_slice(&self.crc.finalize().to_le_bytes());
            len.copy_from_slice(&(src.len() as u32).to_le_bytes());
            self.deflater
                .bw
                .write_aligned_bytes(&trailer)
                .map_err(map_bit_err)?;
            self.done = true;
        }

        Ok(last)
    }
}
