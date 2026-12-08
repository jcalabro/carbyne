//! LZ4 Block and LZ4 Frame v1.6.4 encoder and decoder (`#![forbid(unsafe_code)]`).
//!
//! Dogfoods `carbyne_hash::xxh32` for LZ4 Frame header, block, and content checksums.

use carbyne_alloc::Arena;
use carbyne_bytes::ByteBuf;
use carbyne_hash::{Xxh32, xxh32};
use carbyne_sys::invariant;

use crate::{CompressError, copy_match};

const LZ4_MAGIC: u32 = 0x184D_2204;
const SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
const SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;

const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MFLIMIT: usize = 12;
const MAX_DISTANCE: usize = 65_535;
const HASH_LOG: u32 = 12;
const HASH_SIZE: usize = 1 << HASH_LOG;

/// Maximum uncompressed block size for LZ4 Frame encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BlockMaxSize {
    #[default]
    Kb64 = 4,

    Kb256 = 5,
    Mb1 = 6,
    Mb4 = 7,
}

impl BlockMaxSize {
    #[must_use]
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Kb64 => 64 * 1024,
            Self::Kb256 => 256 * 1024,
            Self::Mb1 => 1024 * 1024,
            Self::Mb4 => 4 * 1024 * 1024,
        }
    }

    #[inline]
    const fn from_bd_code(code: u8) -> Option<Self> {
        match code {
            4 => Some(Self::Kb64),
            5 => Some(Self::Kb256),
            6 => Some(Self::Mb1),
            7 => Some(Self::Mb4),
            _ => None,
        }
    }
}

/// Options for LZ4 Frame v1.6.4 encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameOptions {
    pub block_max_size: BlockMaxSize,
    pub block_checksum: bool,
    pub content_checksum: bool,
    pub content_size: bool,
}

impl Default for FrameOptions {
    fn default() -> Self {
        Self {
            block_max_size: BlockMaxSize::Kb64,
            block_checksum: false,
            content_checksum: true,
            content_size: true,
        }
    }
}

#[inline]
fn read_u32_le(src: &[u8], pos: usize) -> u32 {
    let Some(s) = src.get(pos..pos + 4) else {
        return 0;
    };

    if let [b0, b1, b2, b3] = *s {
        u32::from_le_bytes([b0, b1, b2, b3])
    } else {
        0
    }
}

#[inline]
const fn hash4(v: u32) -> usize {
    (v.wrapping_mul(2_654_435_761) >> (32 - HASH_LOG)) as usize
}

#[inline]
fn write_ext_len(out: &mut ByteBuf<'_>, mut len: usize) -> Result<(), CompressError> {
    while len >= 255 {
        out.put_u8(255).map_err(|_| CompressError::OutputTooSmall)?;
        len -= 255;
    }

    #[allow(clippy::cast_possible_truncation)]
    out.put_u8(len as u8)
        .map_err(|_| CompressError::OutputTooSmall)
}

/// Compresses `src` into raw LZ4 Block format appended to `out`, using `arena` for the 16 KiB hash table.
///
/// Returns the number of compressed bytes written to `out`.
#[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
pub fn compress_block_in(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    arena: &mut Arena<'_>,
) -> Result<usize, CompressError> {
    let start_len = out.len();
    if src.is_empty() {
        return Ok(0);
    }

    let mut sc = arena.checkpoint();
    let table = sc.alloc_zeroed::<u32>(HASH_SIZE)?;
    let n = src.len();
    let mut anchor = 0usize;

    if n >= MFLIMIT {
        let match_limit = n - LAST_LITERALS;
        let mf_limit = n - MFLIMIT;

        // Seed position 0 and start searching from 1.
        if let Some(slot) = table.get_mut(hash4(read_u32_le(src, 0))) {
            *slot = 1; // store `pos + 1` so 0 means empty
        }

        let mut ip = 1usize;

        while ip <= mf_limit {
            let mut step = 1usize;
            let mut search_match_nb: usize = 1 << 6;
            let mut ref_pos = 0usize;
            let mut found = false;

            while ip <= mf_limit {
                let seq = read_u32_le(src, ip);
                let h = hash4(seq);
                let cand = table.get(h).copied().unwrap_or(0);
                if let Some(slot) = table.get_mut(h) {
                    *slot = (ip + 1) as u32;
                }

                if cand != 0 {
                    let cpos = (cand - 1) as usize;
                    if ip > cpos && ip - cpos <= MAX_DISTANCE && read_u32_le(src, cpos) == seq {
                        ref_pos = cpos;
                        found = true;
                        break;
                    }
                }

                ip += step;
                search_match_nb += 1;
                step = search_match_nb >> 6;
            }

            if !found {
                break;
            }

            // Extend match backward if possible.
            while ip > anchor && ref_pos > 0 && src.get(ip - 1) == src.get(ref_pos - 1) {
                ip -= 1;
                ref_pos -= 1;
            }

            // Extend match forward up to `match_limit`.
            let mut mlen = MIN_MATCH;
            while ip + mlen < match_limit {
                if ip + mlen + 8 <= match_limit
                    && src.get(ip + mlen..ip + mlen + 8)
                        == src.get(ref_pos + mlen..ref_pos + mlen + 8)
                {
                    mlen += 8;
                } else if src.get(ip + mlen) == src.get(ref_pos + mlen) {
                    mlen += 1;
                } else {
                    break;
                }
            }

            let lit_len = ip - anchor;
            let offset = ip - ref_pos;
            invariant!((1..=MAX_DISTANCE).contains(&offset) && mlen >= MIN_MATCH);

            let mlen_minus4 = mlen - MIN_MATCH;
            let lit_tok = lit_len.min(15) as u8;
            let mat_tok = mlen_minus4.min(15) as u8;
            out.put_u8((lit_tok << 4) | mat_tok)
                .map_err(|_| CompressError::OutputTooSmall)?;
            if lit_len >= 15 {
                write_ext_len(out, lit_len - 15)?;
            }

            if lit_len > 0 {
                let _ = out
                    .put_slice(src.get(anchor..ip).unwrap_or(&[]))
                    .map_err(|_| CompressError::OutputTooSmall)?;
            }

            let _ = out
                .put_slice(&(offset as u16).to_le_bytes())
                .map_err(|_| CompressError::OutputTooSmall)?;
            if mlen_minus4 >= 15 {
                write_ext_len(out, mlen_minus4 - 15)?;
            }

            ip += mlen;
            anchor = ip;
            if ip > mf_limit {
                break;
            }

            // Populate hash for ip - 2 to improve next match density.
            if ip >= 2 {
                let h_prev = hash4(read_u32_le(src, ip - 2));
                if let Some(slot) = table.get_mut(h_prev) {
                    *slot = (ip - 1) as u32;
                }
            }
        }
    }

    // Emit final literals sequence (no offset/match).
    let last_lits = n - anchor;
    let lit_tok = last_lits.min(15) as u8;
    out.put_u8(lit_tok << 4)
        .map_err(|_| CompressError::OutputTooSmall)?;
    if last_lits >= 15 {
        write_ext_len(out, last_lits - 15)?;
    }

    if last_lits > 0 {
        let _ = out
            .put_slice(src.get(anchor..n).unwrap_or(&[]))
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    Ok(out.len() - start_len)
}

/// Decompresses a raw LZ4 Block from `src` into `out`, enforcing `max_output_len` against zip bombs.
///
/// Returns the number of uncompressed bytes appended to `out`.
pub fn decompress_block(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    max_output_len: usize,
) -> Result<usize, CompressError> {
    decompress_block_with_dict(src, out, out.len(), max_output_len)
}

fn decompress_block_with_dict(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    base_len: usize,
    max_output_len: usize,
) -> Result<usize, CompressError> {
    let start_len = out.len();
    let max_total = base_len
        .checked_add(max_output_len)
        .ok_or(CompressError::OutputLimitExceeded)?;
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src.get(ip).copied().ok_or(CompressError::UnexpectedEof)?;
        ip += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let extra = src.get(ip).copied().ok_or(CompressError::UnexpectedEof)?;
                ip += 1;
                lit_len = lit_len
                    .checked_add(usize::from(extra))
                    .ok_or(CompressError::CorruptData)?;
                if extra != 255 {
                    break;
                }
            }
        }

        let lit_end = ip
            .checked_add(lit_len)
            .ok_or(CompressError::UnexpectedEof)?;
        let lits = src.get(ip..lit_end).ok_or(CompressError::UnexpectedEof)?;
        ip = lit_end;

        let next_out = out
            .len()
            .checked_add(lit_len)
            .ok_or(CompressError::OutputLimitExceeded)?;
        if next_out > max_total {
            return Err(CompressError::OutputLimitExceeded);
        }

        let _ = out
            .put_slice(lits)
            .map_err(|_| CompressError::OutputTooSmall)?;

        // End of block is reached immediately after the last literal sequence.
        if ip == src.len() {
            break;
        }

        let off_bytes = src.get(ip..ip + 2).ok_or(CompressError::UnexpectedEof)?;
        ip += 2;
        let offset = if let [b0, b1] = *off_bytes {
            usize::from(u16::from_le_bytes([b0, b1]))
        } else {
            return Err(CompressError::UnexpectedEof);
        };

        if offset == 0 {
            return Err(CompressError::CorruptData);
        }

        let mut match_len = usize::from(token & 0x0f) + MIN_MATCH;
        if (token & 0x0f) == 15 {
            loop {
                let extra = src.get(ip).copied().ok_or(CompressError::UnexpectedEof)?;
                ip += 1;
                match_len = match_len
                    .checked_add(usize::from(extra))
                    .ok_or(CompressError::CorruptData)?;
                if extra != 255 {
                    break;
                }
            }
        }

        copy_match(out, offset, match_len, max_total)?;
    }

    Ok(out.len() - start_len)
}

/// Encodes `src` as a standard LZ4 Frame (v1.6.4) appended to `out`.
#[allow(clippy::cast_possible_truncation)]
pub fn compress_frame_in(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    opts: FrameOptions,
    arena: &mut Arena<'_>,
) -> Result<usize, CompressError> {
    let start_len = out.len();

    // Magic number
    let _ = out
        .put_slice(&LZ4_MAGIC.to_le_bytes())
        .map_err(|_| CompressError::OutputTooSmall)?;

    // Frame descriptor: FLG (version=01, B.Indep=1), BD, optional ContentSize, HC
    let mut flg: u8 = 0x40 | 0x20; // version 01 | B.Indep = 1
    if opts.block_checksum {
        flg |= 0x10;
    }

    if opts.content_size {
        flg |= 0x08;
    }

    if opts.content_checksum {
        flg |= 0x04;
    }

    let bd: u8 = (opts.block_max_size as u8) << 4;

    let mut hdr = [0u8; 10];
    hdr[0] = flg;
    hdr[1] = bd;

    let hdr_len = if opts.content_size {
        let sz = (src.len() as u64).to_le_bytes();
        if let Some(dst) = hdr.get_mut(2..10) {
            dst.copy_from_slice(&sz);
        }

        10
    } else {
        2
    };

    let hdr_slice = hdr.get(..hdr_len).unwrap_or(&[]);
    let hc = (xxh32(hdr_slice, 0) >> 8) as u8;
    let _ = out
        .put_slice(hdr_slice)
        .map_err(|_| CompressError::OutputTooSmall)?;
    out.put_u8(hc).map_err(|_| CompressError::OutputTooSmall)?;

    // Allocate reusable block scratch workspace from a checkpointed scope so `arena` is never leaked.
    let mut sc = arena.checkpoint();
    let block_max = opts.block_max_size.bytes();
    let max_comp = block_max + block_max / 255 + 16;
    let comp_mem = sc.alloc_uninit::<u8>(max_comp)?;

    let mut pos = 0usize;
    while pos < src.len() {
        let end = (pos + block_max).min(src.len());
        let chunk = src.get(pos..end).unwrap_or(&[]);
        pos = end;

        // Compress chunk into temporary buffer; fall back to uncompressed block if not smaller.
        let mut tmp_buf = ByteBuf::from_uninit_slice(comp_mem);
        let comp_res = compress_block_stack(chunk, &mut tmp_buf);

        let (block_payload, raw_flag) = match comp_res {
            Ok(comp_len) if comp_len < chunk.len() => (tmp_buf.as_bytes(), 0u32),
            _ => (chunk, 0x8000_0000u32),
        };

        let header_word = (block_payload.len() as u32) | raw_flag;
        let _ = out
            .put_slice(&header_word.to_le_bytes())
            .map_err(|_| CompressError::OutputTooSmall)?;
        let _ = out
            .put_slice(block_payload)
            .map_err(|_| CompressError::OutputTooSmall)?;

        if opts.block_checksum {
            let bchk = xxh32(block_payload, 0);
            let _ = out
                .put_slice(&bchk.to_le_bytes())
                .map_err(|_| CompressError::OutputTooSmall)?;
        }
    }

    // EndMark (4 zero bytes)
    let _ = out
        .put_slice(&0u32.to_le_bytes())
        .map_err(|_| CompressError::OutputTooSmall)?;

    if opts.content_checksum {
        let cchk = xxh32(src, 0);
        let _ = out
            .put_slice(&cchk.to_le_bytes())
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    Ok(out.len() - start_len)
}

/// Internal block compressor using an 8 KiB stack hash table (`2048 x u32`) for multi-block frames.
#[allow(clippy::cast_possible_truncation)]
fn compress_block_stack(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CompressError> {
    const S_LOG: u32 = 11;
    const S_SIZE: usize = 1 << S_LOG;
    let start_len = out.len();
    if src.is_empty() {
        return Ok(0);
    }

    let mut table = [0u32; S_SIZE];
    let n = src.len();
    let mut anchor = 0usize;

    if n >= MFLIMIT {
        let match_limit = n - LAST_LITERALS;
        let mf_limit = n - MFLIMIT;
        let h0 = (read_u32_le(src, 0).wrapping_mul(2_654_435_761) >> (32 - S_LOG)) as usize;
        if let Some(s) = table.get_mut(h0) {
            *s = 1;
        }

        let mut ip = 1usize;
        while ip <= mf_limit {
            let mut step = 1usize;
            let mut search_nb: usize = 1 << 6;
            let mut ref_pos = 0usize;
            let mut found = false;

            while ip <= mf_limit {
                let seq = read_u32_le(src, ip);
                let h = (seq.wrapping_mul(2_654_435_761) >> (32 - S_LOG)) as usize;
                let cand = table.get(h).copied().unwrap_or(0);
                if let Some(s) = table.get_mut(h) {
                    *s = (ip + 1) as u32;
                }

                if cand != 0 {
                    let cpos = (cand - 1) as usize;
                    if ip > cpos && ip - cpos <= MAX_DISTANCE && read_u32_le(src, cpos) == seq {
                        ref_pos = cpos;
                        found = true;
                        break;
                    }
                }

                ip += step;
                search_nb += 1;
                step = search_nb >> 6;
            }

            if !found {
                break;
            }

            while ip > anchor && ref_pos > 0 && src.get(ip - 1) == src.get(ref_pos - 1) {
                ip -= 1;
                ref_pos -= 1;
            }

            let max_ext = match_limit.saturating_sub(ip + MIN_MATCH);
            let mlen = MIN_MATCH
                + if max_ext > 0 {
                    let s1 = src
                        .get(ip + MIN_MATCH..ip + MIN_MATCH + max_ext)
                        .unwrap_or(&[]);
                    let s2 = src
                        .get(ref_pos + MIN_MATCH..ref_pos + MIN_MATCH + max_ext)
                        .unwrap_or(&[]);
                    crate::common_prefix_len(s1, s2)
                } else {
                    0
                };

            let lit_len = ip - anchor;
            let offset = ip - ref_pos;
            let mlen_minus4 = mlen - MIN_MATCH;
            out.put_u8(((lit_len.min(15) as u8) << 4) | (mlen_minus4.min(15) as u8))
                .map_err(|_| CompressError::OutputTooSmall)?;
            if lit_len >= 15 {
                write_ext_len(out, lit_len - 15)?;
            }

            if lit_len > 0 {
                let _ = out
                    .put_slice(src.get(anchor..ip).unwrap_or(&[]))
                    .map_err(|_| CompressError::OutputTooSmall)?;
            }

            let _ = out
                .put_slice(&(offset as u16).to_le_bytes())
                .map_err(|_| CompressError::OutputTooSmall)?;
            if mlen_minus4 >= 15 {
                write_ext_len(out, mlen_minus4 - 15)?;
            }

            ip += mlen;
            anchor = ip;
        }
    }

    let last_lits = n - anchor;
    out.put_u8((last_lits.min(15) as u8) << 4)
        .map_err(|_| CompressError::OutputTooSmall)?;
    if last_lits >= 15 {
        write_ext_len(out, last_lits - 15)?;
    }

    if last_lits > 0 {
        let _ = out
            .put_slice(src.get(anchor..n).unwrap_or(&[]))
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    Ok(out.len() - start_len)
}

/// Decodes one or more concatenated LZ4 Frames (and skippable frames) into `out`.
///
/// Verifies header checksum, per-block checksums, content size, and content checksum (`XXH32`).
#[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
pub fn decompress_frame(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    max_output_len: usize,
) -> Result<usize, CompressError> {
    let start_len = out.len();
    let mut pos = 0usize;

    if src.len() < 4 {
        return Err(CompressError::UnexpectedEof);
    }

    while pos < src.len() {
        let magic_bytes = src.get(pos..pos + 4).ok_or(CompressError::UnexpectedEof)?;
        let magic = if let [b0, b1, b2, b3] = *magic_bytes {
            u32::from_le_bytes([b0, b1, b2, b3])
        } else {
            return Err(CompressError::UnexpectedEof);
        };

        pos += 4;

        // Skippable frame
        if (SKIPPABLE_MAGIC_MIN..=SKIPPABLE_MAGIC_MAX).contains(&magic) {
            let sz_bytes = src.get(pos..pos + 4).ok_or(CompressError::UnexpectedEof)?;
            let skip_len = if let [b0, b1, b2, b3] = *sz_bytes {
                u32::from_le_bytes([b0, b1, b2, b3]) as usize
            } else {
                return Err(CompressError::UnexpectedEof);
            };

            pos = pos
                .checked_add(4)
                .and_then(|p| p.checked_add(skip_len))
                .ok_or(CompressError::UnexpectedEof)?;
            if pos > src.len() {
                return Err(CompressError::UnexpectedEof);
            }

            continue;
        }

        if magic != LZ4_MAGIC {
            return Err(CompressError::InvalidMagic);
        }

        let hdr_start = pos;
        let flg = src.get(pos).copied().ok_or(CompressError::UnexpectedEof)?;
        let bd = src
            .get(pos + 1)
            .copied()
            .ok_or(CompressError::UnexpectedEof)?;
        pos += 2;

        // Version bits 7..6 must be 01; bit 1 is reserved (must be 0).
        if (flg >> 6) != 1 || (flg & 0x02) != 0 {
            return Err(CompressError::InvalidHeader);
        }

        // BD bits 7 and 3..0 are reserved (must be 0).
        if (bd & 0x8f) != 0 {
            return Err(CompressError::InvalidHeader);
        }

        let block_max = BlockMaxSize::from_bd_code((bd >> 4) & 0x07)
            .ok_or(CompressError::InvalidHeader)?
            .bytes();
        let b_indep = (flg & 0x20) != 0;
        let b_checksum = (flg & 0x10) != 0;
        let has_content_size = (flg & 0x08) != 0;
        let has_content_checksum = (flg & 0x04) != 0;
        let has_dict_id = (flg & 0x01) != 0;

        let expected_size = if has_content_size {
            let sz_bytes = src.get(pos..pos + 8).ok_or(CompressError::UnexpectedEof)?;
            pos += 8;
            let sz = if let Ok(arr) = <[u8; 8]>::try_from(sz_bytes) {
                u64::from_le_bytes(arr)
            } else {
                return Err(CompressError::UnexpectedEof);
            };

            if sz > max_output_len as u64 {
                return Err(CompressError::OutputLimitExceeded);
            }

            Some(sz)
        } else {
            None
        };

        if has_dict_id {
            // Preset dictionaries are unsupported; skip/reject cleanly.
            return Err(CompressError::InvalidHeader);
        }

        let hdr_desc = src
            .get(hdr_start..pos)
            .ok_or(CompressError::UnexpectedEof)?;
        let expected_hc = (xxh32(hdr_desc, 0) >> 8) as u8;
        let actual_hc = src.get(pos).copied().ok_or(CompressError::UnexpectedEof)?;
        pos += 1;
        if actual_hc != expected_hc {
            return Err(CompressError::ChecksumMismatch);
        }

        let frame_out_start = out.len();
        let mut content_hasher = Xxh32::new(0);

        loop {
            let bsz_bytes = src.get(pos..pos + 4).ok_or(CompressError::UnexpectedEof)?;
            pos += 4;
            let bsz_word = if let [b0, b1, b2, b3] = *bsz_bytes {
                u32::from_le_bytes([b0, b1, b2, b3])
            } else {
                return Err(CompressError::UnexpectedEof);
            };

            if bsz_word == 0 {
                break; // EndMark
            }

            let uncompressed = (bsz_word & 0x8000_0000) != 0;
            let blen = (bsz_word & 0x7fff_ffff) as usize;
            if blen > block_max {
                return Err(CompressError::CorruptData);
            }

            let bend = pos.checked_add(blen).ok_or(CompressError::UnexpectedEof)?;
            let block_data = src.get(pos..bend).ok_or(CompressError::UnexpectedEof)?;
            pos = bend;

            if b_checksum {
                let c_bytes = src.get(pos..pos + 4).ok_or(CompressError::UnexpectedEof)?;
                pos += 4;
                let expected_bchk = if let [b0, b1, b2, b3] = *c_bytes {
                    u32::from_le_bytes([b0, b1, b2, b3])
                } else {
                    return Err(CompressError::UnexpectedEof);
                };

                if xxh32(block_data, 0) != expected_bchk {
                    return Err(CompressError::ChecksumMismatch);
                }
            }

            let block_out_start = out.len();
            let used_so_far = out.len() - start_len;
            let rem_budget = max_output_len
                .checked_sub(used_so_far)
                .ok_or(CompressError::OutputLimitExceeded)?;

            if uncompressed {
                if block_data.len() > rem_budget {
                    return Err(CompressError::OutputLimitExceeded);
                }

                let _ = out
                    .put_slice(block_data)
                    .map_err(|_| CompressError::OutputTooSmall)?;
            } else {
                // For independent blocks, matches cannot look behind `block_out_start`;
                // for dependent blocks, matches may look up to 64 KiB into previous blocks.
                let dict_base = if b_indep {
                    block_out_start
                } else {
                    frame_out_start
                };

                let max_for_block = (out.len() - dict_base) + rem_budget.min(block_max);
                let written = if b_indep {
                    decompress_block(block_data, out, rem_budget.min(block_max))?
                } else {
                    decompress_block_with_dict(block_data, out, dict_base, max_for_block)?
                };

                if written > block_max {
                    return Err(CompressError::CorruptData);
                }
            }

            if has_content_checksum {
                let produced = out.as_bytes().get(block_out_start..).unwrap_or(&[]);
                content_hasher.update(produced);
            }
        }

        if has_content_checksum {
            let c_bytes = src.get(pos..pos + 4).ok_or(CompressError::UnexpectedEof)?;
            pos += 4;
            let expected_cchk = if let [b0, b1, b2, b3] = *c_bytes {
                u32::from_le_bytes([b0, b1, b2, b3])
            } else {
                return Err(CompressError::UnexpectedEof);
            };

            if content_hasher.finish() != expected_cchk {
                return Err(CompressError::ChecksumMismatch);
            }
        }

        if let Some(exp_sz) = expected_size {
            let actual_sz = (out.len() - frame_out_start) as u64;
            if actual_sz != exp_sz {
                return Err(CompressError::CorruptData);
            }
        }
    }

    Ok(out.len() - start_len)
}
