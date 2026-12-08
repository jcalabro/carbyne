//! RFC 8878 Zstandard (`zstd`) decoder and encoder (`#![forbid(unsafe_code)]`).
//!
//! Full RFC 8878 decoder (Raw/RLE/Compressed/Treeless Huffman literals with 1 & 4 streams,
//! Predefined/RLE/FSE/Repeat sequence tables, exact `Repeat_Offset` state transitions,
//! skippable frames, and `XXH64` content checksum verification) plus RFC 8878 encoder
//! (Raw, RLE, and LZ77 + Predefined FSE compressed blocks).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::too_many_lines
)]

use carbyne_alloc::Arena;
use carbyne_bytes::{BitWriter, ByteBuf};
use carbyne_hash::xxh64;
use carbyne_sys::invariant;

use crate::{CompressError, Level, copy_match};

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
const SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;
const MAX_BLOCK_SIZE: usize = 128 * 1024;
const DEFAULT_MAX_WINDOW: usize = 8 * 1024 * 1024;

// RFC 8878 Section 3.1.1.3.2.1 baseline & extra-bit tables for Literal Length (0..=35)
const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];

const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];

// RFC 8878 Section 3.1.1.3.2.1 baseline & extra-bit tables for Match Length (0..=52)
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];

const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

// RFC 8878 Section 3.1.1.3.2.2 predefined FSE default probability distributions
const LL_DEFAULT_LOG: u8 = 6;

const LL_DEFAULT_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];

const OF_DEFAULT_LOG: u8 = 5;

const OF_DEFAULT_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

const ML_DEFAULT_LOG: u8 = 6;

const ML_DEFAULT_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

// =============================================================================
// Reverse Bitstream Reader (RFC 8878 Section 4.2.2)
// =============================================================================

struct RevBitReader<'a> {
    data: &'a [u8],

    /// Number of unread bits remaining from the start of `data`.
    bits_left: usize,
}

impl<'a> RevBitReader<'a> {
    fn new(data: &'a [u8]) -> Result<Self, CompressError> {
        let &last = data.last().ok_or(CompressError::CorruptData)?;
        if last == 0 {
            return Err(CompressError::CorruptData);
        }

        let lz = last.leading_zeros() as usize;
        // Total bits = data.len() * 8 - (lz + 1) to strip the sentinel 1-bit and leading zeros.
        let bits_left = data
            .len()
            .checked_mul(8)
            .and_then(|b| b.checked_sub(lz + 1))
            .ok_or(CompressError::CorruptData)?;
        Ok(Self { data, bits_left })
    }

    #[inline]
    const fn bits_remaining(&self) -> usize {
        self.bits_left
    }

    /// Reads `n` bits (`0..=32`) from the current reverse cursor (MSB-first in reading order).
    #[inline]
    fn read_bits(&mut self, n: u8) -> Result<u32, CompressError> {
        let n_usize = usize::from(n);
        if n_usize == 0 {
            return Ok(0);
        }

        if n_usize > self.bits_left || n_usize > 32 {
            return Err(CompressError::CorruptData);
        }

        let new_left = self.bits_left - n_usize;
        self.bits_left = new_left;

        let byte_idx = new_left >> 3;
        let bit_off = new_left & 7;
        let acc = if let Some(chunk) = self.data.get(byte_idx..byte_idx + 8)
            && let Ok(arr) = <[u8; 8]>::try_from(chunk)
        {
            u64::from_le_bytes(arr)
        } else {
            let mut a = 0u64;
            for i in 0..5 {
                if let Some(&b) = self.data.get(byte_idx + i) {
                    a |= u64::from(b) << (i * 8);
                }
            }

            a
        };

        let mask = if n_usize == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << n_usize) - 1
        };

        Ok(((acc >> bit_off) & mask) as u32)
    }

    /// Peeks up to `n` bits (`1..=16`), zero-padding on the LSB side if fewer bits remain (for Huffman).
    #[inline]
    fn peek_bits_padded(&self, n: u8) -> u32 {
        let n_usize = usize::from(n);
        if self.bits_left == 0 {
            return 0;
        }

        let avail = self.bits_left.min(n_usize);
        let start = self.bits_left - avail;
        let byte_idx = start >> 3;
        let bit_off = start & 7;

        let acc = if let Some(chunk) = self.data.get(byte_idx..byte_idx + 8)
            && let Ok(arr) = <[u8; 8]>::try_from(chunk)
        {
            u64::from_le_bytes(arr)
        } else {
            let mut a = 0u64;
            for i in 0..4 {
                if let Some(&b) = self.data.get(byte_idx + i) {
                    a |= u64::from(b) << (i * 8);
                }
            }

            a
        };

        let val = ((acc >> bit_off) & ((1u64 << avail) - 1)) as u32;
        val << (n_usize - avail)
    }

    #[inline]
    fn consume(&mut self, n: u8) -> Result<(), CompressError> {
        let n_usize = usize::from(n);
        if n_usize > self.bits_left {
            return Err(CompressError::CorruptData);
        }

        self.bits_left -= n_usize;
        Ok(())
    }
}

// =============================================================================
// FSE Table Decoding (RFC 8878 Section 4.1)
// =============================================================================

#[derive(Clone, Copy, Default)]
struct FseEntry {
    symbol: u8,
    num_bits: u8,
    baseline: u16,
}

const MAX_FSE_LOG: usize = 9;
const MAX_FSE_TABLE: usize = 1 << MAX_FSE_LOG;

#[derive(Clone)]
struct FseTable {
    log: u8,
    entries: [FseEntry; MAX_FSE_TABLE],
}

impl FseTable {
    const fn empty() -> Self {
        Self {
            log: 0,
            entries: [FseEntry {
                symbol: 0,
                num_bits: 0,
                baseline: 0,
            }; MAX_FSE_TABLE],
        }
    }

    const fn build_rle(symbol: u8) -> Self {
        let mut t = Self::empty();
        t.log = 0;
        t.entries[0] = FseEntry {
            symbol,
            num_bits: 0,
            baseline: 0,
        };

        t
    }

    fn build_from_probs(probs: &[i16], accuracy_log: u8) -> Result<Self, CompressError> {
        if usize::from(accuracy_log) > MAX_FSE_LOG {
            return Err(CompressError::CorruptData);
        }

        let table_size = 1usize << accuracy_log;
        let table_mask = table_size - 1;
        let step = (table_size >> 1) + (table_size >> 3) + 3;

        let mut t = Self::empty();
        t.log = accuracy_log;

        let mut sym_next = [0u16; 256];
        let mut high_threshold = table_size;
        let mut total_prob = 0i32;

        // Pass 1: place "-1" (less-than-1) probability symbols at the top end of the table.
        for (sym, &prob) in probs.iter().enumerate() {
            if prob == -1 {
                if high_threshold == 0 {
                    return Err(CompressError::CorruptData);
                }

                high_threshold -= 1;
                if let Some(e) = t.entries.get_mut(high_threshold) {
                    e.symbol = sym as u8;
                }

                if let Some(sn) = sym_next.get_mut(sym) {
                    *sn = 1;
                }

                total_prob += 1;
            } else if prob > 0 {
                if let Some(sn) = sym_next.get_mut(sym) {
                    *sn = prob as u16;
                }

                total_prob += i32::from(prob);
            } else if prob < -1 {
                return Err(CompressError::CorruptData);
            }
        }

        if total_prob != table_size as i32 {
            return Err(CompressError::CorruptData);
        }

        // Pass 2: spread remaining symbols using RFC 8878 step formula.
        let mut pos = 0usize;
        for (sym, &prob) in probs.iter().enumerate() {
            if prob <= 0 {
                continue;
            }

            for _ in 0..prob {
                if let Some(e) = t.entries.get_mut(pos) {
                    e.symbol = sym as u8;
                }

                loop {
                    pos = (pos + step) & table_mask;
                    if pos < high_threshold {
                        break;
                    }
                }
            }
        }

        if pos != 0 {
            return Err(CompressError::CorruptData);
        }

        // Pass 3: compute `num_bits` and `baseline` per state.
        for i in 0..table_size {
            let sym = usize::from(t.entries.get(i).map_or(0, |e| e.symbol));
            let next_state = sym_next.get(sym).copied().unwrap_or(0);
            if next_state == 0 {
                return Err(CompressError::CorruptData);
            }

            if let Some(sn) = sym_next.get_mut(sym) {
                *sn = next_state + 1;
            }

            let high_bit = next_state.ilog2();
            let nb = accuracy_log.saturating_sub(high_bit as u8);
            let baseline = ((u32::from(next_state) << nb) as usize)
                .checked_sub(table_size)
                .ok_or(CompressError::CorruptData)? as u16;

            if let Some(e) = t.entries.get_mut(i) {
                e.num_bits = nb;
                e.baseline = baseline;
            }
        }

        Ok(t)
    }

    /// Reads an FSE distribution header from `src`, returning `(table, bytes_consumed)`.
    fn read_header(
        src: &[u8],
        max_sym: usize,
        max_log: u8,
    ) -> Result<(Self, usize), CompressError> {
        if src.is_empty() {
            return Err(CompressError::UnexpectedEof);
        }

        let mut bit_pos = 0usize;
        let read_fwd = |pos: &mut usize, n: u32| -> Result<u32, CompressError> {
            if n == 0 {
                return Ok(0);
            }

            let end_bit = *pos + (n as usize);
            if end_bit > src.len() * 8 {
                return Err(CompressError::UnexpectedEof);
            }

            let byte_idx = *pos >> 3;
            let bit_off = *pos & 7;
            let mut acc = 0u64;

            for i in 0..5 {
                if let Some(&b) = src.get(byte_idx + i) {
                    acc |= u64::from(b) << (i * 8);
                }
            }

            *pos = end_bit;
            Ok(((acc >> bit_off) & ((1u64 << n) - 1)) as u32)
        };

        let accuracy_log = (read_fwd(&mut bit_pos, 4)? as u8) + 5;
        if accuracy_log > max_log {
            return Err(CompressError::CorruptData);
        }

        let mut remaining: i32 = (1i32 << accuracy_log) + 1;
        let mut threshold: i32 = 1i32 << accuracy_log;
        let mut nb_bits: u32 = u32::from(accuracy_log) + 1;
        let mut probs = [0i16; 256];
        let mut sym = 0usize;
        let mut prev_was_zero = false;

        while remaining > 1 && sym <= max_sym {
            if prev_was_zero {
                let mut zeros = 0usize;
                loop {
                    let z = read_fwd(&mut bit_pos, 2)? as usize;
                    zeros += z;
                    if z < 3 {
                        break;
                    }
                }

                sym = sym.saturating_add(zeros);
                if sym > max_sym {
                    return Err(CompressError::CorruptData);
                }
            }

            let max_val = (2 * threshold - 1) - remaining;
            let small_bits = nb_bits - 1;
            let low = read_fwd(&mut bit_pos, small_bits)? as i32;

            let raw_val = if low < max_val {
                low
            } else {
                let extra = read_fwd(&mut bit_pos, 1)? as i32;
                let full = low + (extra << small_bits);
                if full >= threshold {
                    full - max_val
                } else {
                    full
                }
            };

            let prob = raw_val - 1;
            let used = if prob == -1 { 1 } else { prob };
            remaining -= used;
            if remaining < 1 {
                return Err(CompressError::CorruptData);
            }

            if let Some(p) = probs.get_mut(sym) {
                *p = prob as i16;
            }

            prev_was_zero = prob == 0;
            sym += 1;

            while remaining < threshold && nb_bits > 1 {
                nb_bits -= 1;
                threshold >>= 1;
            }
        }

        if remaining != 1 {
            return Err(CompressError::CorruptData);
        }

        let consumed = bit_pos.div_ceil(8);
        let table = Self::build_from_probs(probs.get(..sym).unwrap_or(&[]), accuracy_log)?;
        Ok((table, consumed))
    }

    #[inline]
    fn entry(&self, state: usize) -> FseEntry {
        self.entries.get(state).copied().unwrap_or_default()
    }
}

// =============================================================================
// Zstd Huffman Literals Decoder (RFC 8878 Section 4.2)
// =============================================================================

const MAX_HUFF_BITS: usize = 11;
const HUFF_TABLE_SIZE: usize = 1 << MAX_HUFF_BITS;

#[derive(Clone, Copy, Default)]
struct HuffEntry {
    sym: u8,
    nb_bits: u8,
}

#[derive(Clone)]
struct ZstdHuffTable {
    max_bits: u8,
    entries: [HuffEntry; HUFF_TABLE_SIZE],
}

impl ZstdHuffTable {
    const fn empty() -> Self {
        Self {
            max_bits: 0,
            entries: [HuffEntry { sym: 0, nb_bits: 0 }; HUFF_TABLE_SIZE],
        }
    }

    fn read_header(src: &[u8]) -> Result<(Self, usize), CompressError> {
        let &hdr = src.first().ok_or(CompressError::UnexpectedEof)?;
        let mut weights = [0u8; 256];
        let (num_weights, consumed) = if hdr >= 128 {
            let nw = usize::from(hdr) - 127;
            let bytes_needed = nw.div_ceil(2);
            let payload = src
                .get(1..1 + bytes_needed)
                .ok_or(CompressError::UnexpectedEof)?;

            for i in 0..nw {
                let b = payload.get(i / 2).copied().unwrap_or(0);
                let w = if (i & 1) == 0 { b >> 4 } else { b & 0x0f };
                if let Some(slot) = weights.get_mut(i) {
                    *slot = w;
                }
            }

            (nw, 1 + bytes_needed)
        } else {
            let comp_len = usize::from(hdr);
            let comp = src
                .get(1..1 + comp_len)
                .ok_or(CompressError::UnexpectedEof)?;
            let (fse, fse_hdr_len) = FseTable::read_header(comp, 12, 6)?;
            let bit_slice = comp.get(fse_hdr_len..).ok_or(CompressError::CorruptData)?;
            let mut rbr = RevBitReader::new(bit_slice)?;
            let mut state1 = rbr.read_bits(fse.log)? as usize;
            let mut state2 = rbr.read_bits(fse.log)? as usize;
            let mut count = 0usize;

            loop {
                if count >= 255 {
                    return Err(CompressError::CorruptData);
                }

                let e1 = fse.entry(state1);
                if let Some(slot) = weights.get_mut(count) {
                    *slot = e1.symbol;
                }

                count += 1;
                if rbr.bits_remaining() < usize::from(e1.num_bits) {
                    // Emit final state2 symbol and stop.
                    let e2 = fse.entry(state2);
                    if let Some(slot) = weights.get_mut(count) {
                        *slot = e2.symbol;
                    }

                    count += 1;
                    break;
                }

                state1 = usize::from(e1.baseline) + rbr.read_bits(e1.num_bits)? as usize;

                if count >= 255 {
                    return Err(CompressError::CorruptData);
                }

                let e2 = fse.entry(state2);
                if let Some(slot) = weights.get_mut(count) {
                    *slot = e2.symbol;
                }

                count += 1;
                if rbr.bits_remaining() < usize::from(e2.num_bits) {
                    let e1_last = fse.entry(state1);
                    if let Some(slot) = weights.get_mut(count) {
                        *slot = e1_last.symbol;
                    }

                    count += 1;
                    break;
                }

                state2 = usize::from(e2.baseline) + rbr.read_bits(e2.num_bits)? as usize;
            }

            (count, 1 + comp_len)
        };

        if num_weights == 0 || num_weights > 255 {
            return Err(CompressError::CorruptData);
        }

        let mut weight_sum = 0u32;
        for &w in weights.iter().take(num_weights) {
            if usize::from(w) > MAX_HUFF_BITS {
                return Err(CompressError::CorruptData);
            }

            if w > 0 {
                weight_sum += 1u32 << (w - 1);
            }
        }

        if weight_sum == 0 {
            return Err(CompressError::CorruptData);
        }

        let max_bits = (32 - weight_sum.leading_zeros()) as u8;
        if usize::from(max_bits) > MAX_HUFF_BITS {
            return Err(CompressError::CorruptData);
        }

        let left = (1u32 << max_bits)
            .checked_sub(weight_sum)
            .ok_or(CompressError::CorruptData)?;
        if left == 0 || !left.is_power_of_two() {
            return Err(CompressError::CorruptData);
        }

        let last_weight = (left.trailing_zeros() + 1) as u8;
        if let Some(slot) = weights.get_mut(num_weights) {
            *slot = last_weight;
        }

        let total_syms = num_weights + 1;

        // Build direct `1 << max_bits` lookup table (RFC 8878 Section 4.2.1).
        let mut rank_count = [0u16; MAX_HUFF_BITS + 2];
        for &w in weights.iter().take(total_syms) {
            if w > 0
                && let Some(rc) = rank_count.get_mut(usize::from(w))
            {
                *rc += 1;
            }
        }

        let mut rank_idx = [0usize; MAX_HUFF_BITS + 2];
        let mut idx = 0usize;
        for w in 1..=usize::from(max_bits) {
            if let Some(ri) = rank_idx.get_mut(w) {
                *ri = idx;
            }

            let cnt = usize::from(rank_count.get(w).copied().unwrap_or(0));
            idx += cnt << (w - 1);
        }

        if idx != (1usize << max_bits) {
            return Err(CompressError::CorruptData);
        }

        let mut table = Self::empty();
        table.max_bits = max_bits;
        for (sym, &w) in weights.iter().take(total_syms).enumerate() {
            if w == 0 {
                continue;
            }

            let wu = usize::from(w);
            let nb_bits = max_bits + 1 - w;
            let span = 1usize << (wu - 1);
            let start = rank_idx.get(wu).copied().unwrap_or(0);
            if let Some(ri) = rank_idx.get_mut(wu) {
                *ri = start + span;
            }

            let entry = HuffEntry {
                sym: sym as u8,
                nb_bits,
            };

            if let Some(dst) = table.entries.get_mut(start..start + span) {
                dst.fill(entry);
            }
        }

        Ok((table, consumed))
    }

    fn decode_stream(&self, stream: &[u8], dst: &mut [u8]) -> Result<(), CompressError> {
        if self.max_bits == 0 {
            return Err(CompressError::CorruptData);
        }

        let mut rbr = RevBitReader::new(stream)?;
        let mb = self.max_bits;
        for out_b in dst.iter_mut() {
            let bits = rbr.peek_bits_padded(mb) as usize;
            let entry = self.entries.get(bits).copied().unwrap_or_default();
            if entry.nb_bits == 0 {
                return Err(CompressError::CorruptData);
            }

            rbr.consume(entry.nb_bits)?;
            *out_b = entry.sym;
        }

        if rbr.bits_remaining() != 0 {
            return Err(CompressError::CorruptData);
        }

        Ok(())
    }
}

// =============================================================================
// Zstd Decoder
// =============================================================================

/// Decompresses one or more concatenated RFC 8878 Zstandard frames into `out`.
///
/// Uses `arena` for temporary block literals and Huffman/FSE state, enforcing `max_output_len`.
pub fn zstd_decompress_in(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    max_output_len: usize,
    arena: &mut Arena<'_>,
) -> Result<usize, CompressError> {
    if src.len() < 4 {
        return Err(CompressError::UnexpectedEof);
    }

    // Carve reusable literals scratch bounded by `max_output_len` (`<= 128 KiB`) in a checkpointed scope.
    let mut sc = arena.checkpoint();
    let lit_buf = sc.alloc_zeroed::<u8>(MAX_BLOCK_SIZE.min(max_output_len).max(1))?;
    zstd_decompress_with_scratch(src, out, max_output_len, lit_buf)
}

/// Decompresses one or more concatenated RFC 8878 Zstandard frames into `out` using an explicit
/// caller-provided `lit_buf` (`len >= max_output_len.min(131_072).max(1)`), with zero allocation.
pub fn zstd_decompress_with_scratch(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    max_output_len: usize,
    lit_buf: &mut [u8],
) -> Result<usize, CompressError> {
    let total_start = out.len();
    let mut pos = 0usize;
    if src.len() < 4 {
        return Err(CompressError::UnexpectedEof);
    }

    if lit_buf.len() < MAX_BLOCK_SIZE.min(max_output_len).max(1) {
        return Err(CompressError::Alloc);
    }

    while pos < src.len() {
        let magic_bytes: [u8; 4] = src
            .get(pos..pos + 4)
            .ok_or(CompressError::UnexpectedEof)?
            .try_into()
            .map_err(|_| CompressError::UnexpectedEof)?;
        let magic = u32::from_le_bytes(magic_bytes);
        pos += 4;

        if (SKIPPABLE_MAGIC_MIN..=SKIPPABLE_MAGIC_MAX).contains(&magic) {
            let sz_b: [u8; 4] = src
                .get(pos..pos + 4)
                .ok_or(CompressError::UnexpectedEof)?
                .try_into()
                .map_err(|_| CompressError::UnexpectedEof)?;
            let skip = u32::from_le_bytes(sz_b) as usize;
            pos = pos
                .checked_add(4)
                .and_then(|p| p.checked_add(skip))
                .ok_or(CompressError::UnexpectedEof)?;
            if pos > src.len() {
                return Err(CompressError::UnexpectedEof);
            }

            continue;
        }

        if magic != ZSTD_MAGIC {
            return Err(CompressError::InvalidMagic);
        }

        let fhd = src.get(pos).copied().ok_or(CompressError::UnexpectedEof)?;
        pos += 1;
        if (fhd & 0x08) != 0 {
            return Err(CompressError::InvalidHeader); // reserved bit must be 0
        }

        let fcs_flag = fhd >> 6;
        let single_segment = (fhd & 0x20) != 0;
        let content_checksum = (fhd & 0x04) != 0;
        let dict_id_flag = fhd & 0x03;

        let mut window_size: u64 = 0;
        if !single_segment {
            let wd = src.get(pos).copied().ok_or(CompressError::UnexpectedEof)?;
            pos += 1;
            let exp = wd >> 3;
            let mant = u64::from(wd & 7);
            let base = 1u64 << (10 + u32::from(exp));
            window_size = base + (base >> 3) * mant;
            if window_size > DEFAULT_MAX_WINDOW as u64 {
                return Err(CompressError::WindowTooLarge);
            }
        }

        let dict_id_len: usize = match dict_id_flag {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };

        if dict_id_len > 0 {
            // Custom dictionaries unsupported; ensure bytes exist and reject cleanly.
            let _ = src
                .get(pos..pos + dict_id_len)
                .ok_or(CompressError::UnexpectedEof)?;
            return Err(CompressError::InvalidHeader);
        }

        let expected_fcs: Option<u64> = match (fcs_flag, single_segment) {
            (0, false) => None,
            (0, true) => {
                let v = src.get(pos).copied().ok_or(CompressError::UnexpectedEof)?;
                pos += 1;
                Some(u64::from(v))
            }
            (1, _) => {
                let b: [u8; 2] = src
                    .get(pos..pos + 2)
                    .ok_or(CompressError::UnexpectedEof)?
                    .try_into()
                    .map_err(|_| CompressError::UnexpectedEof)?;
                pos += 2;
                Some(u64::from(u16::from_le_bytes(b)) + 256)
            }
            (2, _) => {
                let b: [u8; 4] = src
                    .get(pos..pos + 4)
                    .ok_or(CompressError::UnexpectedEof)?
                    .try_into()
                    .map_err(|_| CompressError::UnexpectedEof)?;
                pos += 4;
                Some(u64::from(u32::from_le_bytes(b)))
            }
            _ => {
                let b = src.get(pos..pos + 8).ok_or(CompressError::UnexpectedEof)?;
                pos += 8;
                let arr: [u8; 8] = b.try_into().map_err(|_| CompressError::UnexpectedEof)?;
                Some(u64::from_le_bytes(arr))
            }
        };

        if let Some(fcs) = expected_fcs {
            if fcs > max_output_len as u64 {
                return Err(CompressError::OutputLimitExceeded);
            }

            if single_segment {
                window_size = fcs;
            }
        }

        let frame_start = out.len();
        let max_total = total_start
            .checked_add(max_output_len)
            .ok_or(CompressError::OutputLimitExceeded)?;

        let mut huff_table: Option<ZstdHuffTable> = None;
        let mut ll_table: Option<FseTable> = None;
        let mut of_table: Option<FseTable> = None;
        let mut ml_table: Option<FseTable> = None;
        let mut rep_offsets = [1usize, 4usize, 8usize];

        loop {
            let bh: [u8; 3] = src
                .get(pos..pos + 3)
                .ok_or(CompressError::UnexpectedEof)?
                .try_into()
                .map_err(|_| CompressError::UnexpectedEof)?;
            pos += 3;
            let header = u32::from(bh[0]) | (u32::from(bh[1]) << 8) | (u32::from(bh[2]) << 16);
            let last_block = (header & 1) != 0;
            let block_type = (header >> 1) & 3;
            let block_size = (header >> 3) as usize;

            match block_type {
                0 => {
                    // Raw block
                    if block_size > MAX_BLOCK_SIZE {
                        return Err(CompressError::CorruptData);
                    }

                    let raw = src
                        .get(pos..pos + block_size)
                        .ok_or(CompressError::UnexpectedEof)?;
                    pos += block_size;
                    if out.len().saturating_add(raw.len()) > max_total {
                        return Err(CompressError::OutputLimitExceeded);
                    }

                    let _ = out
                        .put_slice(raw)
                        .map_err(|_| CompressError::OutputTooSmall)?;
                }
                1 => {
                    // RLE block
                    if block_size > MAX_BLOCK_SIZE {
                        return Err(CompressError::CorruptData);
                    }

                    let byte = src.get(pos).copied().ok_or(CompressError::UnexpectedEof)?;
                    pos += 1;
                    if out.len().saturating_add(block_size) > max_total {
                        return Err(CompressError::OutputLimitExceeded);
                    }

                    let fill = [byte; 32];
                    let mut rem = block_size;
                    while rem >= 32 {
                        let _ = out
                            .put_slice(&fill)
                            .map_err(|_| CompressError::OutputTooSmall)?;
                        rem -= 32;
                    }

                    if rem > 0 {
                        let _ = out
                            .put_slice(fill.get(..rem).unwrap_or(&[]))
                            .map_err(|_| CompressError::OutputTooSmall)?;
                    }
                }
                2 => {
                    // Compressed block
                    if block_size > MAX_BLOCK_SIZE {
                        return Err(CompressError::CorruptData);
                    }

                    let block = src
                        .get(pos..pos + block_size)
                        .ok_or(CompressError::UnexpectedEof)?;
                    pos += block_size;
                    decode_compressed_block(
                        block,
                        lit_buf,
                        &mut huff_table,
                        &mut ll_table,
                        &mut of_table,
                        &mut ml_table,
                        &mut rep_offsets,
                        frame_start,
                        window_size as usize,
                        max_total,
                        out,
                    )?;
                }
                _ => return Err(CompressError::CorruptData),
            }

            if last_block {
                break;
            }
        }

        let produced = out.as_bytes().get(frame_start..).unwrap_or(&[]);
        if let Some(fcs) = expected_fcs
            && (produced.len() as u64) != fcs
        {
            return Err(CompressError::CorruptData);
        }

        if content_checksum {
            let chk_b: [u8; 4] = src
                .get(pos..pos + 4)
                .ok_or(CompressError::UnexpectedEof)?
                .try_into()
                .map_err(|_| CompressError::UnexpectedEof)?;
            pos += 4;
            let expected = u32::from_le_bytes(chk_b);
            let actual = xxh64(produced, 0) as u32;
            if actual != expected {
                return Err(CompressError::ChecksumMismatch);
            }
        }
    }

    Ok(out.len() - total_start)
}

#[allow(clippy::too_many_arguments)]
fn decode_compressed_block(
    block: &[u8],
    lit_buf: &mut [u8],
    huff_table: &mut Option<ZstdHuffTable>,
    ll_table: &mut Option<FseTable>,
    of_table: &mut Option<FseTable>,
    ml_table: &mut Option<FseTable>,
    rep: &mut [usize; 3],
    frame_start: usize,
    window_size: usize,
    max_total: usize,
    out: &mut ByteBuf<'_>,
) -> Result<(), CompressError> {
    let mut bp = 0usize;
    let b0 = block.first().copied().ok_or(CompressError::UnexpectedEof)?;
    let lit_type = b0 & 3;
    let size_fmt = (b0 >> 2) & 3;

    // 1. Decode Literals Section
    let lit_len: usize = match lit_type {
        0 | 1 => {
            // Raw or RLE literals
            let (regen_size, hdr_len) = match size_fmt {
                0 | 2 => (usize::from(b0 >> 3), 1usize),
                1 => {
                    let b1 = block.get(1).copied().ok_or(CompressError::UnexpectedEof)?;
                    (usize::from(b0 >> 4) | (usize::from(b1) << 4), 2usize)
                }
                _ => {
                    let b1 = block.get(1).copied().ok_or(CompressError::UnexpectedEof)?;
                    let b2 = block.get(2).copied().ok_or(CompressError::UnexpectedEof)?;
                    (
                        usize::from(b0 >> 4) | (usize::from(b1) << 4) | (usize::from(b2) << 12),
                        3usize,
                    )
                }
            };

            bp += hdr_len;
            if regen_size > MAX_BLOCK_SIZE {
                return Err(CompressError::CorruptData);
            }

            if regen_size > max_total.saturating_sub(out.len()) || regen_size > lit_buf.len() {
                return Err(CompressError::OutputLimitExceeded);
            }

            if lit_type == 0 {
                let raw = block
                    .get(bp..bp + regen_size)
                    .ok_or(CompressError::UnexpectedEof)?;
                bp += regen_size;
                if let Some(d) = lit_buf.get_mut(..regen_size) {
                    d.copy_from_slice(raw);
                }
            } else {
                let byte = block.get(bp).copied().ok_or(CompressError::UnexpectedEof)?;
                bp += 1;
                if let Some(d) = lit_buf.get_mut(..regen_size) {
                    d.fill(byte);
                }
            }

            regen_size
        }
        2 | 3 => {
            // Huffman Compressed or Treeless literals
            let (four_streams, regen_size, comp_size, hdr_len) = match size_fmt {
                0 | 1 => {
                    let h: [u8; 3] = block
                        .get(0..3)
                        .ok_or(CompressError::UnexpectedEof)?
                        .try_into()
                        .map_err(|_| CompressError::UnexpectedEof)?;
                    let v = u32::from(h[0]) | (u32::from(h[1]) << 8) | (u32::from(h[2]) << 16);
                    (
                        size_fmt == 1,
                        ((v >> 4) & 0x3ff) as usize,
                        ((v >> 14) & 0x3ff) as usize,
                        3usize,
                    )
                }
                2 => {
                    let h: [u8; 4] = block
                        .get(0..4)
                        .ok_or(CompressError::UnexpectedEof)?
                        .try_into()
                        .map_err(|_| CompressError::UnexpectedEof)?;
                    let v = u32::from_le_bytes(h);
                    (
                        true,
                        ((v >> 4) & 0x3fff) as usize,
                        ((v >> 18) & 0x3fff) as usize,
                        4usize,
                    )
                }
                _ => {
                    let h: [u8; 5] = block
                        .get(0..5)
                        .ok_or(CompressError::UnexpectedEof)?
                        .try_into()
                        .map_err(|_| CompressError::UnexpectedEof)?;
                    let v = u64::from(h[0])
                        | (u64::from(h[1]) << 8)
                        | (u64::from(h[2]) << 16)
                        | (u64::from(h[3]) << 24)
                        | (u64::from(h[4]) << 32);
                    (
                        true,
                        ((v >> 4) & 0x3ffff) as usize,
                        ((v >> 22) & 0x3ffff) as usize,
                        5usize,
                    )
                }
            };

            bp += hdr_len;
            if regen_size > MAX_BLOCK_SIZE {
                return Err(CompressError::CorruptData);
            }

            if regen_size > max_total.saturating_sub(out.len()) || regen_size > lit_buf.len() {
                return Err(CompressError::OutputLimitExceeded);
            }

            let payload = block
                .get(bp..bp + comp_size)
                .ok_or(CompressError::UnexpectedEof)?;
            bp += comp_size;

            let streams_data = if lit_type == 2 {
                let (tbl, consumed) = ZstdHuffTable::read_header(payload)?;
                *huff_table = Some(tbl);
                payload.get(consumed..).ok_or(CompressError::CorruptData)?
            } else {
                payload
            };

            let tbl = huff_table.as_ref().ok_or(CompressError::CorruptData)?;

            if four_streams {
                let jt: [u8; 6] = streams_data
                    .get(0..6)
                    .ok_or(CompressError::UnexpectedEof)?
                    .try_into()
                    .map_err(|_| CompressError::UnexpectedEof)?;
                let s1_len = usize::from(u16::from_le_bytes([jt[0], jt[1]]));
                let s2_len = usize::from(u16::from_le_bytes([jt[2], jt[3]]));
                let s3_len = usize::from(u16::from_le_bytes([jt[4], jt[5]]));
                let off1 = 6usize;
                let off2 = off1.checked_add(s1_len).ok_or(CompressError::CorruptData)?;
                let off3 = off2.checked_add(s2_len).ok_or(CompressError::CorruptData)?;
                let off4 = off3.checked_add(s3_len).ok_or(CompressError::CorruptData)?;
                if off4 > streams_data.len() {
                    return Err(CompressError::CorruptData);
                }

                let q = regen_size.div_ceil(4);
                let d1_end = q.min(regen_size);
                let d2_end = (q * 2).min(regen_size);
                let d3_end = (q * 3).min(regen_size);

                tbl.decode_stream(
                    streams_data.get(off1..off2).unwrap_or(&[]),
                    lit_buf.get_mut(0..d1_end).unwrap_or(&mut []),
                )?;

                tbl.decode_stream(
                    streams_data.get(off2..off3).unwrap_or(&[]),
                    lit_buf.get_mut(d1_end..d2_end).unwrap_or(&mut []),
                )?;

                tbl.decode_stream(
                    streams_data.get(off3..off4).unwrap_or(&[]),
                    lit_buf.get_mut(d2_end..d3_end).unwrap_or(&mut []),
                )?;

                tbl.decode_stream(
                    streams_data.get(off4..).unwrap_or(&[]),
                    lit_buf.get_mut(d3_end..regen_size).unwrap_or(&mut []),
                )?;
            } else {
                let dst = lit_buf
                    .get_mut(..regen_size)
                    .ok_or(CompressError::CorruptData)?;
                tbl.decode_stream(streams_data, dst)?;
            }

            regen_size
        }
        _ => return Err(CompressError::CorruptData),
    };

    // 2. Decode Sequences Section
    let seq_b0 = block.get(bp).copied().ok_or(CompressError::UnexpectedEof)?;
    bp += 1;
    let num_seqs: usize = if seq_b0 == 0 {
        0
    } else if seq_b0 < 128 {
        usize::from(seq_b0)
    } else if seq_b0 < 255 {
        let seq_b1 = block.get(bp).copied().ok_or(CompressError::UnexpectedEof)?;
        bp += 1;
        ((usize::from(seq_b0) - 128) << 8) + usize::from(seq_b1)
    } else {
        let b: [u8; 2] = block
            .get(bp..bp + 2)
            .ok_or(CompressError::UnexpectedEof)?
            .try_into()
            .map_err(|_| CompressError::UnexpectedEof)?;
        bp += 2;
        usize::from(u16::from_le_bytes(b)) + 0x7F00
    };

    if num_seqs == 0 {
        if out.len().saturating_add(lit_len) > max_total {
            return Err(CompressError::OutputLimitExceeded);
        }

        let _ = out
            .put_slice(lit_buf.get(..lit_len).unwrap_or(&[]))
            .map_err(|_| CompressError::OutputTooSmall)?;
        return Ok(());
    }

    let modes = block.get(bp).copied().ok_or(CompressError::UnexpectedEof)?;
    bp += 1;
    if (modes & 0x03) != 0 {
        return Err(CompressError::CorruptData); // reserved bits must be 0
    }

    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    // Load LL, OF, ML FSE tables in strict RFC 8878 order.
    load_seq_table(
        ll_mode,
        block,
        &mut bp,
        ll_table,
        &LL_DEFAULT_DIST,
        LL_DEFAULT_LOG,
        35,
        9,
    )?;

    load_seq_table(
        of_mode,
        block,
        &mut bp,
        of_table,
        &OF_DEFAULT_DIST,
        OF_DEFAULT_LOG,
        31,
        8,
    )?;

    load_seq_table(
        ml_mode,
        block,
        &mut bp,
        ml_table,
        &ML_DEFAULT_DIST,
        ML_DEFAULT_LOG,
        52,
        9,
    )?;

    let ll_t = ll_table.as_ref().ok_or(CompressError::CorruptData)?;
    let of_t = of_table.as_ref().ok_or(CompressError::CorruptData)?;
    let ml_t = ml_table.as_ref().ok_or(CompressError::CorruptData)?;

    let seq_stream = block.get(bp..).ok_or(CompressError::CorruptData)?;
    let mut rbr = RevBitReader::new(seq_stream)?;
    let mut ll_state = rbr.read_bits(ll_t.log)? as usize;
    let mut of_state = rbr.read_bits(of_t.log)? as usize;
    let mut ml_state = rbr.read_bits(ml_t.log)? as usize;

    let mut lit_pos = 0usize;
    let max_dist = window_size.max(1);

    for seq_idx in 0..num_seqs {
        let ll_e = ll_t.entry(ll_state);
        let of_e = of_t.entry(of_state);
        let ml_e = ml_t.entry(ml_state);

        let of_code = of_e.symbol;
        let ml_code = usize::from(ml_e.symbol);
        let ll_code = usize::from(ll_e.symbol);
        if of_code > 31 || ml_code >= ML_BASE.len() || ll_code >= LL_BASE.len() {
            return Err(CompressError::CorruptData);
        }

        // Strict RFC 8878 extra-bit read order: Offset, Match Length, Literal Length.
        let of_extra = rbr.read_bits(of_code)?;
        let ml_bits = ML_BITS.get(ml_code).copied().unwrap_or(0);
        let ml_extra = rbr.read_bits(ml_bits)?;
        let ll_bits = LL_BITS.get(ll_code).copied().unwrap_or(0);
        let ll_extra = rbr.read_bits(ll_bits)?;

        let offset_val = ((1u64 << of_code) + u64::from(of_extra)) as usize;
        let match_len = (ML_BASE.get(ml_code).copied().unwrap_or(3) + ml_extra) as usize;
        let lit_take = (LL_BASE.get(ll_code).copied().unwrap_or(0) + ll_extra) as usize;

        // Update FSE states for next sequence in strict order: LL, ML, OF.
        if seq_idx + 1 < num_seqs {
            ll_state = usize::from(ll_e.baseline) + rbr.read_bits(ll_e.num_bits)? as usize;
            ml_state = usize::from(ml_e.baseline) + rbr.read_bits(ml_e.num_bits)? as usize;
            of_state = usize::from(of_e.baseline) + rbr.read_bits(of_e.num_bits)? as usize;
        }

        // Compute actual offset and update repeat offsets (RFC 8878 Section 3.1.1.5).
        let actual_offset = if offset_val > 3 {
            let off = offset_val - 3;
            rep[2] = rep[1];
            rep[1] = rep[0];
            rep[0] = off;
            off
        } else if lit_take == 0 {
            match offset_val {
                1 => {
                    rep.swap(0, 1);
                    rep[0]
                }
                2 => {
                    let off = rep[2];
                    rep[2] = rep[1];
                    rep[1] = rep[0];
                    rep[0] = off;
                    off
                }
                _ => {
                    let off = rep[0].checked_sub(1).ok_or(CompressError::CorruptData)?;
                    if off == 0 {
                        return Err(CompressError::CorruptData);
                    }

                    rep[2] = rep[1];
                    rep[1] = rep[0];
                    rep[0] = off;
                    off
                }
            }
        } else {
            match offset_val {
                1 => rep[0],
                2 => {
                    rep.swap(0, 1);
                    rep[0]
                }
                _ => {
                    let off = rep[2];
                    rep[2] = rep[1];
                    rep[1] = rep[0];
                    rep[0] = off;
                    off
                }
            }
        };

        // Emit literals then match.
        let lit_end = lit_pos
            .checked_add(lit_take)
            .ok_or(CompressError::CorruptData)?;
        if lit_end > lit_len {
            return Err(CompressError::CorruptData);
        }

        if out.len().saturating_add(lit_take) > max_total {
            return Err(CompressError::OutputLimitExceeded);
        }

        let _ = out
            .put_slice(lit_buf.get(lit_pos..lit_end).unwrap_or(&[]))
            .map_err(|_| CompressError::OutputTooSmall)?;
        lit_pos = lit_end;

        let produced_in_frame = out.len() - frame_start;
        if actual_offset == 0 || actual_offset > produced_in_frame || actual_offset > max_dist {
            return Err(CompressError::CorruptData);
        }

        copy_match(out, actual_offset, match_len, max_total)?;
    }

    if rbr.bits_remaining() != 0 {
        return Err(CompressError::CorruptData);
    }

    // Emit trailing literals.
    let rem_lits = lit_len - lit_pos;
    if rem_lits > 0 {
        if out.len().saturating_add(rem_lits) > max_total {
            return Err(CompressError::OutputLimitExceeded);
        }

        let _ = out
            .put_slice(lit_buf.get(lit_pos..lit_len).unwrap_or(&[]))
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn load_seq_table(
    mode: u8,
    block: &[u8],
    bp: &mut usize,
    slot: &mut Option<FseTable>,
    default_dist: &[i16],
    default_log: u8,
    max_sym: usize,
    max_log: u8,
) -> Result<(), CompressError> {
    match mode {
        0 => {
            *slot = Some(FseTable::build_from_probs(default_dist, default_log)?);
        }
        1 => {
            let sym = block
                .get(*bp)
                .copied()
                .ok_or(CompressError::UnexpectedEof)?;
            *bp += 1;
            if usize::from(sym) > max_sym {
                return Err(CompressError::CorruptData);
            }

            *slot = Some(FseTable::build_rle(sym));
        }
        2 => {
            let rem = block.get(*bp..).ok_or(CompressError::UnexpectedEof)?;
            let (tbl, consumed) = FseTable::read_header(rem, max_sym, max_log)?;
            *bp += consumed;
            *slot = Some(tbl);
        }
        _ => {
            if slot.is_none() {
                return Err(CompressError::CorruptData);
            }
        }
    }

    Ok(())
}

// =============================================================================
// Zstd Encoder (RFC 8878 Raw, RLE, and LZ77 + Predefined FSE Compressed Blocks)
// =============================================================================

#[derive(Clone, Copy)]
struct Seq {
    lit_len: u32,
    offset_val: u32,
    match_len: u32,
}

#[inline]
fn encode_ll(ll: u32) -> (u8, u32, u8) {
    if ll < 16 {
        return (ll as u8, 0, 0);
    }

    for i in (16..LL_BASE.len()).rev() {
        let base = LL_BASE.get(i).copied().unwrap_or(0);
        if ll >= base {
            return (i as u8, ll - base, LL_BITS.get(i).copied().unwrap_or(0));
        }
    }

    (0, 0, 0)
}

#[inline]
fn encode_ml(ml: u32) -> (u8, u32, u8) {
    invariant!(ml >= 3);
    if ml < 35 {
        return ((ml - 3) as u8, 0, 0);
    }

    for i in (32..ML_BASE.len()).rev() {
        let base = ML_BASE.get(i).copied().unwrap_or(3);
        if ml >= base {
            return (i as u8, ml - base, ML_BITS.get(i).copied().unwrap_or(0));
        }
    }

    (0, 0, 0)
}

#[inline]
fn encode_of(offset_val: u32) -> (u8, u32, u8) {
    invariant!(offset_val >= 1);
    let code = offset_val.ilog2() as u8;
    let extra = offset_val - (1u32 << code);
    (code, extra, code)
}

/// Finds an FSE state in `table` for `sym` whose transition range covers `next_state`.
/// Returns `(prev_state, bits_to_emit, num_bits)`.
fn fse_encode_step(table: &FseTable, sym: u8, next_state: usize) -> Option<(usize, u32, u8)> {
    let size = 1usize << table.log;
    for s in 0..size {
        let e = table.entry(s);
        if e.symbol == sym {
            let base = usize::from(e.baseline);
            let span = 1usize << e.num_bits;
            if next_state >= base && next_state < base + span {
                return Some((s, (next_state - base) as u32, e.num_bits));
            }
        }
    }

    None
}

/// Finds the first state in `table` that emits `sym` (used to seed the last sequence in reverse).
fn fse_first_state(table: &FseTable, sym: u8) -> Option<usize> {
    let size = 1usize << table.log;
    (0..size).find(|&s| table.entry(s).symbol == sym)
}

#[inline]
fn read_u32_zstd(src: &[u8], pos: usize) -> u32 {
    match src.get(pos..pos + 4) {
        Some(&[b0, b1, b2, b3]) => u32::from_le_bytes([b0, b1, b2, b3]),
        _ => 0,
    }
}

/// Compresses `src` into a valid RFC 8878 Zstandard frame (with `XXH64` content checksum).
pub fn zstd_compress_in(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    level: Level,
    arena: &mut Arena<'_>,
) -> Result<usize, CompressError> {
    const H_LOG: u32 = 12;
    const H_SIZE: usize = 1 << H_LOG;

    let start_len = out.len();

    // Magic number
    let _ = out
        .put_slice(&ZSTD_MAGIC.to_le_bytes())
        .map_err(|_| CompressError::OutputTooSmall)?;

    // Frame header: Single_Segment_Flag=1, Content_Checksum_Flag=1, Frame_Content_Size
    let src_len = src.len() as u64;
    let (fcs_flag, fcs_bytes_len) = if src_len < 256 {
        (0u8, 1usize)
    } else if src_len < 65_536 + 256 {
        (1u8, 2usize)
    } else if u32::try_from(src_len).is_ok() {
        (2u8, 4usize)
    } else {
        (3u8, 8usize)
    };

    let fhd = (fcs_flag << 6) | 0x20 | 0x04;
    out.put_u8(fhd).map_err(|_| CompressError::OutputTooSmall)?;
    match fcs_bytes_len {
        1 => out
            .put_u8(src_len as u8)
            .map_err(|_| CompressError::OutputTooSmall)?,
        2 => {
            let _ = out
                .put_slice(&((src_len - 256) as u16).to_le_bytes())
                .map_err(|_| CompressError::OutputTooSmall)?;
        }
        4 => {
            let _ = out
                .put_slice(&(src_len as u32).to_le_bytes())
                .map_err(|_| CompressError::OutputTooSmall)?;
        }
        _ => {
            let _ = out
                .put_slice(&src_len.to_le_bytes())
                .map_err(|_| CompressError::OutputTooSmall)?;
        }
    }

    if src.is_empty() {
        // Empty Raw Last_Block (3 bytes: 0x01, 0x00, 0x00)
        let _ = out
            .put_slice(&[1, 0, 0])
            .map_err(|_| CompressError::OutputTooSmall)?;
        let chk = xxh64(src, 0) as u32;
        let _ = out
            .put_slice(&chk.to_le_bytes())
            .map_err(|_| CompressError::OutputTooSmall)?;
        return Ok(out.len() - start_len);
    }

    // Allocate reusable workspace in a checkpointed scope so `arena` is restored on return.
    let mut sc = arena.checkpoint();
    let (mut hash_tbl_opt, mut seq_buf_opt, mut lit_scratch_opt, mut block_scratch_opt) =
        if level == Level::Store {
            (None, None, None, None)
        } else {
            (
                Some(sc.alloc_zeroed::<u32>(H_SIZE)?),
                Some(sc.alloc_copied(
                    MAX_BLOCK_SIZE / 4,
                    Seq {
                        lit_len: 0,
                        offset_val: 0,
                        match_len: 0,
                    },
                )?),
                Some(sc.alloc_zeroed::<u8>(MAX_BLOCK_SIZE)?),
                Some(sc.alloc_uninit::<u8>(MAX_BLOCK_SIZE + 1024)?),
            )
        };

    let ll_tbl = FseTable::build_from_probs(&LL_DEFAULT_DIST, LL_DEFAULT_LOG)?;
    let of_tbl = FseTable::build_from_probs(&OF_DEFAULT_DIST, OF_DEFAULT_LOG)?;
    let ml_tbl = FseTable::build_from_probs(&ML_DEFAULT_DIST, ML_DEFAULT_LOG)?;

    let mut pos = 0usize;

    while pos < src.len() {
        let block_end = (pos + MAX_BLOCK_SIZE).min(src.len());
        let block = src.get(pos..block_end).unwrap_or(&[]);
        let is_last = block_end == src.len();
        let last_flag = u32::from(is_last);

        // Fast check: uniform RLE block
        let first_b = block.first().copied().unwrap_or(0);
        if block.len() >= 4 && block.iter().all(|&b| b == first_b) {
            let hdr = last_flag | (1u32 << 1) | ((block.len() as u32) << 3);
            let _ = out
                .put_slice(&[hdr as u8, (hdr >> 8) as u8, (hdr >> 16) as u8])
                .map_err(|_| CompressError::OutputTooSmall)?;
            out.put_u8(first_b)
                .map_err(|_| CompressError::OutputTooSmall)?;
            pos = block_end;
            continue;
        }

        // Attempt LZ77 + Predefined FSE compressed block if enabled.
        let mut emitted_compressed = false;
        if let (Some(ht), Some(seqs), Some(lits), Some(bmem)) = (
            hash_tbl_opt.as_deref_mut(),
            seq_buf_opt.as_deref_mut(),
            lit_scratch_opt.as_deref_mut(),
            block_scratch_opt.as_deref_mut(),
        ) && block.len() >= 16
        {
            ht.fill(0);
            let mut lit_len = 0usize;
            let mut seq_len = 0usize;
            let mut anchor = 0usize;
            let mut ip = 0usize;
            let limit = block.len() - 4;
            let mut rep = [1usize, 4usize, 8usize];

            while ip < limit && seq_len < seqs.len() {
                let seq4 = read_u32_zstd(block, ip);
                let h = (seq4.wrapping_mul(2_654_435_761) >> (32 - H_LOG)) as usize;
                let cand = ht.get(h).copied().unwrap_or(0);
                if let Some(slot) = ht.get_mut(h) {
                    *slot = (ip + 1) as u32;
                }

                if cand != 0 {
                    let cpos = (cand - 1) as usize;
                    if ip > cpos && read_u32_zstd(block, cpos) == seq4 {
                        let max_ext = (block.len() - ip - 4).min(65_535);
                        let mlen = 4 + if max_ext > 0 {
                            let s1 = block.get(cpos + 4..cpos + 4 + max_ext).unwrap_or(&[]);
                            let s2 = block.get(ip + 4..ip + 4 + max_ext).unwrap_or(&[]);
                            crate::common_prefix_len(s1, s2)
                        } else {
                            0
                        };

                        let ll = ip - anchor;
                        if ll > 0
                            && let (Some(d), Some(s)) =
                                (lits.get_mut(lit_len..lit_len + ll), block.get(anchor..ip))
                        {
                            d.copy_from_slice(s);
                            lit_len += ll;
                        }

                        let dist = ip - cpos;
                        // Encode repeat offset when possible for higher ratio.
                        let offset_val = if ll > 0 && dist == rep[0] {
                            1
                        } else if ll > 0 && dist == rep[1] {
                            rep[1] = rep[0];
                            rep[0] = dist;
                            2
                        } else if ll > 0 && dist == rep[2] {
                            rep[2] = rep[1];
                            rep[1] = rep[0];
                            rep[0] = dist;
                            3
                        } else {
                            rep[2] = rep[1];
                            rep[1] = rep[0];
                            rep[0] = dist;
                            dist + 3
                        };

                        if let Some(s) = seqs.get_mut(seq_len) {
                            *s = Seq {
                                lit_len: ll as u32,
                                offset_val: offset_val as u32,
                                match_len: mlen as u32,
                            };
                        }

                        seq_len += 1;
                        ip += mlen;
                        anchor = ip;
                        continue;
                    }
                }

                ip += 1;
            }

            if seq_len > 0 {
                // Append trailing literals.
                let tail_ll = block.len() - anchor;
                if tail_ll > 0
                    && let (Some(d), Some(s)) = (
                        lits.get_mut(lit_len..lit_len + tail_ll),
                        block.get(anchor..block.len()),
                    )
                {
                    d.copy_from_slice(s);
                    lit_len += tail_ll;
                }

                let mut comp_buf = ByteBuf::from_uninit_slice(bmem);
                if encode_compressed_block(
                    lits.get(..lit_len).unwrap_or(&[]),
                    seqs.get(..seq_len).unwrap_or(&[]),
                    &ll_tbl,
                    &of_tbl,
                    &ml_tbl,
                    &mut comp_buf,
                )
                .is_ok()
                    && comp_buf.len() < block.len()
                {
                    let c_bytes = comp_buf.as_bytes();
                    let hdr = last_flag | (2u32 << 1) | ((c_bytes.len() as u32) << 3);
                    let _ = out
                        .put_slice(&[hdr as u8, (hdr >> 8) as u8, (hdr >> 16) as u8])
                        .map_err(|_| CompressError::OutputTooSmall)?;
                    let _ = out
                        .put_slice(c_bytes)
                        .map_err(|_| CompressError::OutputTooSmall)?;
                    emitted_compressed = true;
                }
            }
        }

        if !emitted_compressed {
            let hdr = last_flag | ((block.len() as u32) << 3);
            let _ = out
                .put_slice(&[hdr as u8, (hdr >> 8) as u8, (hdr >> 16) as u8])
                .map_err(|_| CompressError::OutputTooSmall)?;
            let _ = out
                .put_slice(block)
                .map_err(|_| CompressError::OutputTooSmall)?;
        }

        pos = block_end;
    }

    // Mandatory XXH64 content checksum (low 32 bits LE)
    let chk = xxh64(src, 0) as u32;
    let _ = out
        .put_slice(&chk.to_le_bytes())
        .map_err(|_| CompressError::OutputTooSmall)?;

    Ok(out.len() - start_len)
}

fn encode_compressed_block(
    lits: &[u8],
    seqs: &[Seq],
    ll_tbl: &FseTable,
    of_tbl: &FseTable,
    ml_tbl: &FseTable,
    out: &mut ByteBuf<'_>,
) -> Result<(), CompressError> {
    // 1. Literals header (Raw)
    let lit_len = lits.len();
    if lit_len < 32 {
        out.put_u8((lit_len as u8) << 3)
            .map_err(|_| CompressError::OutputTooSmall)?;
    } else if lit_len < 4096 {
        let v = ((lit_len as u16) << 4) | (1u16 << 2);
        let _ = out
            .put_slice(&v.to_le_bytes())
            .map_err(|_| CompressError::OutputTooSmall)?;
    } else {
        let v = ((lit_len as u32) << 4) | (3u32 << 2);
        let _ = out
            .put_slice(&[v as u8, (v >> 8) as u8, (v >> 16) as u8])
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    let _ = out
        .put_slice(lits)
        .map_err(|_| CompressError::OutputTooSmall)?;

    // 2. Number of sequences
    let n = seqs.len();
    if n < 128 {
        out.put_u8(n as u8)
            .map_err(|_| CompressError::OutputTooSmall)?;
    } else if n < 0x7F00 {
        out.put_u8(((n >> 8) + 128) as u8)
            .map_err(|_| CompressError::OutputTooSmall)?;
        out.put_u8((n & 0xff) as u8)
            .map_err(|_| CompressError::OutputTooSmall)?;
    } else {
        out.put_u8(255).map_err(|_| CompressError::OutputTooSmall)?;
        let _ = out
            .put_slice(&((n - 0x7F00) as u16).to_le_bytes())
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    // 3. Compression modes = 0x00 (all Predefined FSE tables: LL=0, OF=0, ML=0, Res=0)
    out.put_u8(0).map_err(|_| CompressError::OutputTooSmall)?;

    // 4. Reverse bitstream: write LSB-first from the last sequence back to the first,
    //    then emit initial FSE states (ML, OF, LL) and the sentinel `1` bit!
    let mut bw = BitWriter::new_lsb(out);
    let last = seqs.last().copied().ok_or(CompressError::CorruptData)?;
    let (ll_c, ll_ex, ll_b) = encode_ll(last.lit_len);
    let (ml_c, ml_ex, ml_b) = encode_ml(last.match_len);
    let (of_c, of_ex, of_b) = encode_of(last.offset_val);

    let mut ll_state = fse_first_state(ll_tbl, ll_c).ok_or(CompressError::CorruptData)?;
    let mut of_state = fse_first_state(of_tbl, of_c).ok_or(CompressError::CorruptData)?;
    let mut ml_state = fse_first_state(ml_tbl, ml_c).ok_or(CompressError::CorruptData)?;

    // Decoder reads (for last seq): OF_extra, ML_extra, LL_extra -> so write in reverse: LL, ML, OF!
    if ll_b > 0 {
        bw.write_bits(u64::from(ll_ex), u32::from(ll_b))
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    if ml_b > 0 {
        bw.write_bits(u64::from(ml_ex), u32::from(ml_b))
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    if of_b > 0 {
        bw.write_bits(u64::from(of_ex), u32::from(of_b))
            .map_err(|_| CompressError::OutputTooSmall)?;
    }

    // Earlier sequences from `n - 2` down to `0`
    for &seq in seqs.iter().take(n - 1).rev() {
        let (lc, lex, lb) = encode_ll(seq.lit_len);
        let (mc, mex, mb) = encode_ml(seq.match_len);
        let (oc, oex, ob) = encode_of(seq.offset_val);

        let (prev_of, of_fse_bits, of_fse_nb) =
            fse_encode_step(of_tbl, oc, of_state).ok_or(CompressError::CorruptData)?;
        let (prev_ml, ml_fse_bits, ml_fse_nb) =
            fse_encode_step(ml_tbl, mc, ml_state).ok_or(CompressError::CorruptData)?;
        let (prev_ll, ll_fse_bits, ll_fse_nb) =
            fse_encode_step(ll_tbl, lc, ll_state).ok_or(CompressError::CorruptData)?;

        // Decoder reads: OF_ex, ML_ex, LL_ex, then FSE updates LL, ML, OF.
        // Write in exact reverse order: OF_fse, ML_fse, LL_fse, LL_ex, ML_ex, OF_ex!
        if of_fse_nb > 0 {
            bw.write_bits(u64::from(of_fse_bits), u32::from(of_fse_nb))
                .map_err(|_| CompressError::OutputTooSmall)?;
        }

        if ml_fse_nb > 0 {
            bw.write_bits(u64::from(ml_fse_bits), u32::from(ml_fse_nb))
                .map_err(|_| CompressError::OutputTooSmall)?;
        }

        if ll_fse_nb > 0 {
            bw.write_bits(u64::from(ll_fse_bits), u32::from(ll_fse_nb))
                .map_err(|_| CompressError::OutputTooSmall)?;
        }

        if lb > 0 {
            bw.write_bits(u64::from(lex), u32::from(lb))
                .map_err(|_| CompressError::OutputTooSmall)?;
        }

        if mb > 0 {
            bw.write_bits(u64::from(mex), u32::from(mb))
                .map_err(|_| CompressError::OutputTooSmall)?;
        }

        if ob > 0 {
            bw.write_bits(u64::from(oex), u32::from(ob))
                .map_err(|_| CompressError::OutputTooSmall)?;
        }

        ll_state = prev_ll;
        of_state = prev_of;
        ml_state = prev_ml;
    }

    // Decoder reads initial states: LL, OF, ML -> write in reverse: ML, OF, LL, then sentinel `1` bit!
    bw.write_bits(ml_state as u64, u32::from(ml_tbl.log))
        .map_err(|_| CompressError::OutputTooSmall)?;
    bw.write_bits(of_state as u64, u32::from(of_tbl.log))
        .map_err(|_| CompressError::OutputTooSmall)?;
    bw.write_bits(ll_state as u64, u32::from(ll_tbl.log))
        .map_err(|_| CompressError::OutputTooSmall)?;
    bw.write_bit(true)
        .map_err(|_| CompressError::OutputTooSmall)?;
    let _ = bw
        .finish_zero_padded()
        .map_err(|_| CompressError::OutputTooSmall)?;

    Ok(())
}
