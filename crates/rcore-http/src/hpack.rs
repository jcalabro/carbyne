//! RFC 7541 HPACK header compression and decompression (`#![no_std]`, zero-heap, `#![forbid(unsafe_code)]`).
//!
//! Provides exact integer coding (§5.1), canonical Huffman coding with 4-bit nibble DFA decoding (§5.2),
//! fixed-capacity FIFO dynamic table (§4), and stateful [`HpackDecoder`] / [`HpackEncoder`].

use core::fmt;
use core::mem::MaybeUninit;

use rcore_bytes::ByteBuf;
use rcore_collections::CapError;

use crate::hpack_table::{
    HUFFMAN_DFA, HUFFMAN_FLAG_EMIT, HUFFMAN_FLAG_FAIL, HUFFMAN_TABLE, STATIC_TABLE,
};
use crate::types::StatusCode;

/// Fixed byte storage capacity for the dynamic table (4 KiB, RFC 9113 default).
const DYN_DATA_CAP: usize = 4096;

/// Fixed descriptor ring capacity for the dynamic table (power of 2; `128 * 32 == 4096`).
const DYN_ENTRIES_CAP: usize = 128;
const DYN_ENTRIES_MASK: usize = DYN_ENTRIES_CAP - 1;

/// Per-entry RFC 7541 §4.1 overhead in octets.
const ENTRY_OVERHEAD: usize = 32;

/// Number of static table entries (RFC 7541 Appendix A).
const STATIC_TABLE_LEN: usize = STATIC_TABLE.len();

/// Stack scratch buffer capacity for Huffman-decoded and dynamic-copied header strings.
const DECODE_SCRATCH_CAP: usize = 16_384;

/// HPACK decoding error (RFC 7541).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HpackError {
    /// Input ended before completing an integer, string literal, or header representation.
    Truncated,
    /// Prefix integer overflowed `u32` or exceeded 5 continuation bytes.
    IntegerOverflow,
    /// Referenced header index `0` or an index beyond `61 + dynamic_len`.
    InvalidIndex,
    /// Dynamic table size update exceeded the protocol-configured maximum size.
    DynamicTableSizeExceeded,
    /// Dynamic table size update appeared after a header field representation in a block.
    MisplacedTableSizeUpdate,
    /// Invalid Huffman stream (EOS symbol, padding > 7 bits, or non-1 padding bit).
    InvalidHuffman,
    /// Decoded header string exceeded internal decoder scratch capacity.
    HeaderBlockTooLarge,
    /// Caller-provided output buffer or fixed dynamic table backing storage lacks capacity.
    Capacity,
}

/// Result error type for [`HpackDecoder::decode`], distinguishing HPACK errors from callback errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpackDecodeErr<E> {
    /// Wire-level HPACK protocol error.
    Hpack(HpackError),
    /// Error returned by the caller's header callback.
    Callback(E),
}

impl<E> From<HpackError> for HpackDecodeErr<E> {
    #[inline]
    fn from(err: HpackError) -> Self {
        Self::Hpack(err)
    }
}

// =============================================================================
// Integer Representation (RFC 7541 §5.1)
// =============================================================================

/// Encodes an HPACK prefix integer (`prefix_bits` in `1..=8`) with high-bit `prefix_mask`.
///
/// Atomic: on [`CapError`], `out` is left unmodified.
#[allow(clippy::cast_possible_truncation)]
pub fn encode_int(
    prefix_bits: u8,
    prefix_mask: u8,
    value: u32,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let n = prefix_bits.clamp(1, 8);
    let max_prefix = u8::MAX >> (8 - n);
    let mask = prefix_mask & !max_prefix;

    if value < u32::from(max_prefix) {
        return out.put_u8(mask | (value as u8));
    }

    // At most 1 prefix byte + 5 continuation bytes for any `u32`.
    let mut tmp = [0u8; 6];
    let mut len: usize = 1;
    if let Some(slot) = tmp.first_mut() {
        *slot = mask | max_prefix;
    }

    let mut rem = value - u32::from(max_prefix);
    while rem >= 128 {
        if let Some(slot) = tmp.get_mut(len) {
            *slot = ((rem & 0x7f) as u8) | 0x80;
        }
        rem >>= 7;
        len += 1;
    }
    if let Some(slot) = tmp.get_mut(len) {
        *slot = rem as u8;
    }
    len += 1;

    let slice = tmp.get(..len).ok_or(CapError)?;
    let _ = out.put_slice(slice)?;
    Ok(())
}

/// Decodes an HPACK prefix integer (`prefix_bits` in `1..=8`), returning `(value, bytes_consumed)`.
///
/// Strictly rejects truncated input, `u32` overflow, and more than 5 continuation bytes.
pub fn decode_int(src: &[u8], prefix_bits: u8) -> Result<(u32, usize), HpackError> {
    let first_byte = *src.first().ok_or(HpackError::Truncated)?;
    let n = prefix_bits.clamp(1, 8);
    let max_prefix = u8::MAX >> (8 - n);
    let prefix_val = first_byte & max_prefix;

    if prefix_val < max_prefix {
        return Ok((u32::from(prefix_val), 1));
    }

    let mut value = u32::from(max_prefix);
    let mut shift: u32 = 0;
    let mut pos: usize = 1;

    loop {
        let byte = *src.get(pos).ok_or(HpackError::Truncated)?;
        pos += 1;

        let payload = u32::from(byte & 0x7f);
        if shift >= 28 && ((byte & 0x80) != 0 || payload > 0x0f) {
            return Err(HpackError::IntegerOverflow);
        }

        let addend = payload << shift;
        value = value
            .checked_add(addend)
            .ok_or(HpackError::IntegerOverflow)?;

        if (byte & 0x80) == 0 {
            return Ok((value, pos));
        }
        shift += 7;
    }
}

// =============================================================================
// Huffman Codec (RFC 7541 §5.2 & Appendix B)
// =============================================================================

/// Computes the exact Huffman-encoded byte length of `src`, or `None` on `usize` overflow.
#[inline]
#[allow(clippy::indexing_slicing)]
fn huffman_encoded_len(src: &[u8]) -> Option<usize> {
    let mut bits: usize = 0;
    for &b in src {
        // `b` is `u8` (`0..=255`), always in bounds of `HUFFMAN_TABLE` (`257` entries).
        let (_, len) = HUFFMAN_TABLE[usize::from(b)];
        bits = bits.checked_add(usize::from(len))?;
    }
    Some(bits.div_ceil(8))
}

/// Huffman-encodes `src` into `out`, padding any trailing partial octet with `1` bits (EOS prefix).
///
/// Returns the number of bytes written. Atomic: on [`CapError`], `out` is left unmodified.
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
pub fn huffman_encode(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let encoded_len = huffman_encoded_len(src).ok_or(CapError)?;
    if out.remaining() < encoded_len {
        return Err(CapError);
    }

    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;

    for &b in src {
        // `b` is `u8` (`0..=255`), always in bounds of `HUFFMAN_TABLE` (`257` entries).
        let (code, bits) = HUFFMAN_TABLE[usize::from(b)];
        let blen = u32::from(bits);
        acc = (acc << blen) | u64::from(code);
        nbits += blen;
        while nbits >= 8 {
            nbits -= 8;
            out.put_u8(((acc >> nbits) & 0xff) as u8)?;
        }
    }

    if nbits > 0 {
        let pad = 8 - nbits;
        let last = (((acc << pad) | ((1u64 << pad) - 1)) & 0xff) as u8;
        out.put_u8(last)?;
    }

    Ok(encoded_len)
}

/// Decodes an RFC 7541 Huffman-encoded byte slice into `out` via the 4-bit nibble DFA.
///
/// Strictly rejects the EOS symbol (`256`), padding longer than 7 bits, and any `0` bit in padding.
/// On error, rolls back any partial writes to `out`.
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
pub fn huffman_decode(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, HpackError> {
    let start_len = out.len();
    let mut state: u8 = 0;

    for &byte in src {
        let nibbles = [usize::from(byte >> 4), usize::from(byte & 0x0f)];
        for nib in nibbles {
            // `state` is `u8` (`0..=255`) and `nib` is `0..=15`; both are statically in bounds.
            let entry = HUFFMAN_DFA.transitions[usize::from(state)][nib];
            if (entry & HUFFMAN_FLAG_FAIL) != 0 {
                out.truncate(start_len);
                return Err(HpackError::InvalidHuffman);
            }
            if (entry & HUFFMAN_FLAG_EMIT) != 0 {
                let sym = ((entry >> 8) & 0xff) as u8;
                if out.put_u8(sym).is_err() {
                    out.truncate(start_len);
                    return Err(HpackError::Capacity);
                }
            }
            state = (entry & 0xff) as u8;
        }
    }

    // `state` is `u8` (`0..=255`), always in bounds of `accept: [bool; 256]`.
    if !HUFFMAN_DFA.accept[usize::from(state)] {
        out.truncate(start_len);
        return Err(HpackError::InvalidHuffman);
    }

    Ok(out.len() - start_len)
}

// =============================================================================
// Dynamic Table (RFC 7541 §4)
// =============================================================================

#[derive(Clone, Copy)]
struct DynEntry {
    offset: u16,
    name_len: u16,
    value_len: u16,
}

impl DynEntry {
    const EMPTY: Self = Self {
        offset: 0,
        name_len: 0,
        value_len: 0,
    };
}

/// Zero-heap fixed-capacity FIFO HPACK dynamic table.
///
/// Live header bytes are stored contiguously in `data[used_start..used_end]` in FIFO order,
/// compacted in place only when a new insertion would pass `DYN_DATA_CAP`.
struct DynamicTable {
    data: [u8; DYN_DATA_CAP],
    entries: [DynEntry; DYN_ENTRIES_CAP],
    head: usize,
    len: usize,
    used_start: usize,
    used_end: usize,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    #[must_use]
    const fn new(max_size: usize) -> Self {
        Self {
            data: [0u8; DYN_DATA_CAP],
            entries: [DynEntry::EMPTY; DYN_ENTRIES_CAP],
            head: 0,
            len: 0,
            used_start: 0,
            used_end: 0,
            size: 0,
            max_size,
        }
    }

    #[must_use]
    #[inline]
    const fn max_size(&self) -> usize {
        self.max_size
    }

    #[must_use]
    #[inline]
    const fn size(&self) -> usize {
        self.size
    }

    #[must_use]
    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    const fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.used_start = 0;
        self.used_end = 0;
        self.size = 0;
    }

    fn evict_one(&mut self) {
        if self.len == 0 {
            return;
        }
        let Some(&oldest) = self.entries.get(self.head) else {
            return;
        };
        let raw_bytes = usize::from(oldest.name_len) + usize::from(oldest.value_len);
        self.used_start += raw_bytes;
        self.size = self.size.saturating_sub(raw_bytes + ENTRY_OVERHEAD);
        self.head = (self.head + 1) & DYN_ENTRIES_MASK;
        self.len -= 1;
        if self.len == 0 {
            self.used_start = 0;
            self.used_end = 0;
        }
    }

    fn set_max_size(&mut self, new_max: usize) {
        self.max_size = new_max;
        while self.size > self.max_size && self.len > 0 {
            self.evict_one();
        }
    }

    fn compact(&mut self) {
        let shift = self.used_start;
        if shift == 0 {
            return;
        }
        self.data.copy_within(self.used_start..self.used_end, 0);
        self.used_end -= shift;
        self.used_start = 0;

        let Ok(shift_u16) = u16::try_from(shift) else {
            return;
        };
        for i in 0..self.len {
            let slot = (self.head + i) & DYN_ENTRIES_MASK;
            if let Some(entry) = self.entries.get_mut(slot) {
                entry.offset -= shift_u16;
            }
        }
    }

    /// Inserts `(name, value)` as the newest entry per RFC 7541 §4.4.
    ///
    /// An entry larger than `self.max_size` empties the table and succeeds per §4.4.
    fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<(), HpackError> {
        let Some(raw_len) = name.len().checked_add(value.len()) else {
            self.clear();
            return Ok(());
        };
        let Some(entry_size) = raw_len.checked_add(ENTRY_OVERHEAD) else {
            self.clear();
            return Ok(());
        };

        if entry_size > self.max_size {
            self.clear();
            return Ok(());
        }

        while self.len > 0 && self.size + entry_size > self.max_size {
            self.evict_one();
        }

        let live_bytes = self.used_end - self.used_start;
        if self.len >= DYN_ENTRIES_CAP || live_bytes + raw_len > DYN_DATA_CAP {
            return Err(HpackError::Capacity);
        }

        if self.used_end + raw_len > DYN_DATA_CAP {
            self.compact();
        }

        let start = self.used_end;
        let mid = start + name.len();
        let end = mid + value.len();

        let name_dst = self.data.get_mut(start..mid).ok_or(HpackError::Capacity)?;
        name_dst.copy_from_slice(name);
        let value_dst = self.data.get_mut(mid..end).ok_or(HpackError::Capacity)?;
        value_dst.copy_from_slice(value);

        let offset = u16::try_from(start).map_err(|_| HpackError::Capacity)?;
        let name_len = u16::try_from(name.len()).map_err(|_| HpackError::Capacity)?;
        let value_len = u16::try_from(value.len()).map_err(|_| HpackError::Capacity)?;

        let slot = (self.head + self.len) & DYN_ENTRIES_MASK;
        let entry_slot = self.entries.get_mut(slot).ok_or(HpackError::Capacity)?;
        *entry_slot = DynEntry {
            offset,
            name_len,
            value_len,
        };

        self.used_end = end;
        self.len += 1;
        self.size += entry_size;
        Ok(())
    }

    /// Returns dynamic entry at `dyn_index` (`0` = newest, `len - 1` = oldest).
    fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> {
        if dyn_index >= self.len {
            return None;
        }
        let slot = (self.head + self.len - 1 - dyn_index) & DYN_ENTRIES_MASK;
        let entry = *self.entries.get(slot)?;
        let start = usize::from(entry.offset);
        let mid = start + usize::from(entry.name_len);
        let end = mid + usize::from(entry.value_len);
        Some((self.data.get(start..mid)?, self.data.get(mid..end)?))
    }

    /// Searches dynamic entries newest-to-oldest for `(exact_hpack_idx, name_hpack_idx)`.
    #[inline]
    fn find(&self, name: &[u8], value: &[u8]) -> (Option<u32>, Option<u32>) {
        let Ok(nlen) = u16::try_from(name.len()) else {
            return (None, None);
        };
        let vlen = u16::try_from(value.len()).ok();
        let mut name_match: Option<u32> = None;
        for dyn_idx in 0..self.len {
            let slot = (self.head + self.len - 1 - dyn_idx) & DYN_ENTRIES_MASK;
            let Some(&entry) = self.entries.get(slot) else {
                break;
            };
            if entry.name_len != nlen {
                continue;
            }
            let start = usize::from(entry.offset);
            let mid = start + usize::from(entry.name_len);
            if self.data.get(start..mid) != Some(name) {
                continue;
            }
            let Ok(hpack_idx) = u32::try_from(STATIC_TABLE_LEN + 1 + dyn_idx) else {
                break;
            };
            if vlen == Some(entry.value_len) {
                let end = mid + usize::from(entry.value_len);
                if self.data.get(mid..end) == Some(value) {
                    return (Some(hpack_idx), Some(hpack_idx));
                }
            }
            if name_match.is_none() {
                name_match = Some(hpack_idx);
            }
        }
        (None, name_match)
    }
}

// =============================================================================
// HpackDecoder (RFC 7541 §6)
// =============================================================================

/// Reference to a decoded string slice living either in the input block / static table
/// or inside the decoder's stack scratch buffer.
enum DecodedSlice<'a> {
    Borrowed(&'a [u8]),
    Scratch(usize, usize),
}

impl<'a> DecodedSlice<'a> {
    fn resolve<'b>(&'b self, scratch: &'b [u8]) -> Option<&'b [u8]>
    where
        'a: 'b,
    {
        match *self {
            Self::Borrowed(s) => Some(s),
            Self::Scratch(start, end) => scratch.get(start..end),
        }
    }
}

/// Stateful RFC 7541 HPACK decoder.
pub struct HpackDecoder {
    table: DynamicTable,
    max_protocol_table_size: usize,
}

impl fmt::Debug for HpackDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpackDecoder")
            .field("max_protocol_table_size", &self.max_protocol_table_size)
            .field("max_table_size", &self.table.max_size())
            .field("dynamic_table_size", &self.table.size())
            .field("dynamic_entries", &self.table.len())
            .finish()
    }
}

impl HpackDecoder {
    /// Creates a decoder with the given protocol-configured dynamic table limit
    /// (e.g. HTTP/2 `SETTINGS_HEADER_TABLE_SIZE`, default `4096`).
    #[must_use]
    pub const fn new(max_protocol_table_size: usize) -> Self {
        let clamped = if max_protocol_table_size > DYN_DATA_CAP {
            DYN_DATA_CAP
        } else {
            max_protocol_table_size
        };
        Self {
            table: DynamicTable::new(clamped),
            max_protocol_table_size: clamped,
        }
    }

    /// Updates the protocol-configured maximum dynamic table size limit (clamped to `DYN_DATA_CAP`).
    ///
    /// If the current active table size exceeds `max_size`, it is reduced and excess entries evicted.
    pub fn set_max_protocol_table_size(&mut self, max_size: usize) {
        let clamped = max_size.min(DYN_DATA_CAP);
        self.max_protocol_table_size = clamped;
        if self.table.max_size() > clamped {
            self.table.set_max_size(clamped);
        }
    }

    /// Returns the current active maximum dynamic table size.
    #[must_use]
    #[inline]
    pub const fn max_table_size(&self) -> usize {
        self.table.max_size()
    }

    /// Returns the current dynamic table occupancy in RFC 7541 §4.1 octets.
    #[must_use]
    #[inline]
    pub const fn dynamic_table_size(&self) -> usize {
        self.table.size()
    }

    /// Looks up a 1-based HPACK index across static (`1..=61`) and dynamic (`62..`) tables.
    fn lookup_index(&self, index: u32) -> Result<(&[u8], &[u8]), HpackError> {
        let idx = usize::try_from(index).map_err(|_| HpackError::InvalidIndex)?;
        if idx == 0 {
            return Err(HpackError::InvalidIndex);
        }
        if idx <= STATIC_TABLE_LEN {
            return STATIC_TABLE
                .get(idx - 1)
                .copied()
                .ok_or(HpackError::InvalidIndex);
        }
        self.table
            .get(idx - STATIC_TABLE_LEN - 1)
            .ok_or(HpackError::InvalidIndex)
    }

    /// Decodes an HPACK string literal (raw or Huffman) starting at `block[pos..]`.
    fn decode_string<'a>(
        block: &'a [u8],
        pos: &mut usize,
        scratch: &mut ByteBuf<'_>,
    ) -> Result<DecodedSlice<'a>, HpackError> {
        let rest = block.get(*pos..).ok_or(HpackError::Truncated)?;
        let first = *rest.first().ok_or(HpackError::Truncated)?;
        let huffman = (first & 0x80) != 0;
        let (len_u32, consumed) = decode_int(rest, 7)?;
        let str_len = usize::try_from(len_u32).map_err(|_| HpackError::IntegerOverflow)?;

        let data_start = pos.checked_add(consumed).ok_or(HpackError::Truncated)?;
        let data_end = data_start
            .checked_add(str_len)
            .ok_or(HpackError::Truncated)?;
        let raw = block
            .get(data_start..data_end)
            .ok_or(HpackError::Truncated)?;
        *pos = data_end;

        if !huffman {
            return Ok(DecodedSlice::Borrowed(raw));
        }

        let scratch_start = scratch.len();
        let written = huffman_decode(raw, scratch).map_err(|err| match err {
            HpackError::Capacity => HpackError::HeaderBlockTooLarge,
            other => other,
        })?;
        Ok(DecodedSlice::Scratch(
            scratch_start,
            scratch_start + written,
        ))
    }

    /// Decodes a literal header representation (incremental, without indexing, or never indexed).
    fn decode_literal<E, F>(
        &mut self,
        block: &[u8],
        pos: &mut usize,
        prefix_bits: u8,
        incremental: bool,
        scratch: &mut ByteBuf<'_>,
        on_header: &mut F,
    ) -> Result<(), HpackDecodeErr<E>>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), E>,
    {
        scratch.clear();
        let rest = block.get(*pos..).ok_or(HpackError::Truncated)?;
        let (name_idx, consumed) = decode_int(rest, prefix_bits)?;
        *pos += consumed;

        let name_ref = if name_idx == 0 {
            Self::decode_string(block, pos, scratch)?
        } else {
            let idx = usize::try_from(name_idx).map_err(|_| HpackError::InvalidIndex)?;
            if idx <= STATIC_TABLE_LEN {
                let (static_name, _) = STATIC_TABLE
                    .get(idx - 1)
                    .copied()
                    .ok_or(HpackError::InvalidIndex)?;
                DecodedSlice::Borrowed(static_name)
            } else {
                let (dyn_name, _) = self
                    .table
                    .get(idx - STATIC_TABLE_LEN - 1)
                    .ok_or(HpackError::InvalidIndex)?;
                // Copy dynamic name into scratch so `self.table` is not borrowed across insert/callback.
                let start = scratch.len();
                let _ = scratch
                    .put_slice(dyn_name)
                    .map_err(|_| HpackError::HeaderBlockTooLarge)?;
                DecodedSlice::Scratch(start, scratch.len())
            }
        };

        let val_ref = Self::decode_string(block, pos, scratch)?;

        let scratch_bytes = scratch.as_bytes();
        let name = name_ref
            .resolve(scratch_bytes)
            .ok_or(HpackError::HeaderBlockTooLarge)?;
        let value = val_ref
            .resolve(scratch_bytes)
            .ok_or(HpackError::HeaderBlockTooLarge)?;

        if incremental {
            self.table.insert(name, value)?;
        }

        on_header(name, value).map_err(HpackDecodeErr::Callback)
    }

    /// Decodes a complete HPACK header block, invoking `on_header(name, value)` for each field.
    ///
    /// Per RFC 9113 §4.3, a callback (stream-level) error NEVER aborts HPACK decoding mid-block:
    /// all remaining representations are still decoded so the dynamic table stays synchronized
    /// with the peer, and the first callback error is returned after the block completes.
    pub fn decode<E, F>(&mut self, block: &[u8], mut on_header: F) -> Result<(), HpackDecodeErr<E>>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), E>,
    {
        let mut scratch_mem = [MaybeUninit::<u8>::uninit(); DECODE_SCRATCH_CAP];
        let mut scratch = ByteBuf::from_uninit_slice(&mut scratch_mem);

        let mut pos: usize = 0;
        let mut seen_header = false;
        let mut first_cb_err: Option<E> = None;

        while let Some(&first) = block.get(pos) {
            if (first & 0x80) != 0 {
                // RFC 7541 §6.1: Indexed Header Field (`1xxxxxxx`).
                seen_header = true;
                let rest = block.get(pos..).ok_or(HpackError::Truncated)?;
                let (index, consumed) = decode_int(rest, 7)?;
                pos += consumed;
                let (name, value) = self.lookup_index(index)?;
                if first_cb_err.is_none()
                    && let Err(e) = on_header(name, value)
                {
                    first_cb_err = Some(e);
                }
            } else if (first & 0xc0) == 0x40 {
                // RFC 7541 §6.2.1: Literal Header Field with Incremental Indexing (`01xxxxxx`).
                seen_header = true;
                let mut cb = |n: &[u8], v: &[u8]| {
                    if first_cb_err.is_none()
                        && let Err(e) = on_header(n, v)
                    {
                        first_cb_err = Some(e);
                    }
                    Ok::<(), E>(())
                };
                self.decode_literal(block, &mut pos, 6, true, &mut scratch, &mut cb)?;
            } else if (first & 0xe0) == 0x20 {
                // RFC 7541 §6.3: Dynamic Table Size Update (`001xxxxx`).
                if seen_header {
                    return Err(HpackDecodeErr::Hpack(HpackError::MisplacedTableSizeUpdate));
                }
                let rest = block.get(pos..).ok_or(HpackError::Truncated)?;
                let (new_size_u32, consumed) = decode_int(rest, 5)?;
                pos += consumed;
                let new_size = usize::try_from(new_size_u32)
                    .map_err(|_| HpackError::DynamicTableSizeExceeded)?;
                if new_size > self.max_protocol_table_size {
                    return Err(HpackDecodeErr::Hpack(HpackError::DynamicTableSizeExceeded));
                }
                self.table.set_max_size(new_size);
            } else {
                // RFC 7541 §6.2.2 (`0000xxxx` Without Indexing) and §6.2.3 (`0001xxxx` Never Indexed).
                seen_header = true;
                let mut cb = |n: &[u8], v: &[u8]| {
                    if first_cb_err.is_none()
                        && let Err(e) = on_header(n, v)
                    {
                        first_cb_err = Some(e);
                    }
                    Ok::<(), E>(())
                };
                self.decode_literal(block, &mut pos, 4, false, &mut scratch, &mut cb)?;
            }
        }

        if let Some(e) = first_cb_err {
            return Err(HpackDecodeErr::Callback(e));
        }
        Ok(())
    }
}

// =============================================================================
// HpackEncoder (RFC 7541 §4.2 & §6)
// =============================================================================

/// Searches RFC 7541 Appendix A static table in `O(1)` length-bucketed dispatch.
/// Returns `(exact_index, name_only_index)` (both 1-based `1..=61`).
#[allow(clippy::too_many_lines)]
fn find_static(name: &[u8], value: &[u8]) -> (Option<u32>, Option<u32>) {
    match name.len() {
        3 => {
            if name == b"age" {
                (if value.is_empty() { Some(21) } else { None }, Some(21))
            } else if name == b"via" {
                (if value.is_empty() { Some(60) } else { None }, Some(60))
            } else {
                (None, None)
            }
        }
        4 => match name {
            b"date" => (if value.is_empty() { Some(33) } else { None }, Some(33)),
            b"etag" => (if value.is_empty() { Some(34) } else { None }, Some(34)),
            b"from" => (if value.is_empty() { Some(37) } else { None }, Some(37)),
            b"host" => (if value.is_empty() { Some(38) } else { None }, Some(38)),
            b"link" => (if value.is_empty() { Some(45) } else { None }, Some(45)),
            b"vary" => (if value.is_empty() { Some(59) } else { None }, Some(59)),
            _ => (None, None),
        },
        5 => match name {
            b":path" => match value {
                b"/" => (Some(4), Some(4)),
                b"/index.html" => (Some(5), Some(5)),
                _ => (None, Some(4)),
            },
            b"allow" => (if value.is_empty() { Some(22) } else { None }, Some(22)),
            b"range" => (if value.is_empty() { Some(50) } else { None }, Some(50)),
            _ => (None, None),
        },
        6 => match name {
            b"accept" => (if value.is_empty() { Some(19) } else { None }, Some(19)),
            b"cookie" => (if value.is_empty() { Some(32) } else { None }, Some(32)),
            b"expect" => (if value.is_empty() { Some(35) } else { None }, Some(35)),
            b"server" => (if value.is_empty() { Some(54) } else { None }, Some(54)),
            _ => (None, None),
        },
        7 => match name {
            b":method" => match value {
                b"GET" => (Some(2), Some(2)),
                b"POST" => (Some(3), Some(3)),
                _ => (None, Some(2)),
            },
            b":scheme" => match value {
                b"http" => (Some(6), Some(6)),
                b"https" => (Some(7), Some(7)),
                _ => (None, Some(6)),
            },
            b":status" => match value {
                b"200" => (Some(8), Some(8)),
                b"204" => (Some(9), Some(9)),
                b"206" => (Some(10), Some(10)),
                b"304" => (Some(11), Some(11)),
                b"400" => (Some(12), Some(12)),
                b"404" => (Some(13), Some(13)),
                b"500" => (Some(14), Some(14)),
                _ => (None, Some(8)),
            },
            b"expires" => (if value.is_empty() { Some(36) } else { None }, Some(36)),
            b"referer" => (if value.is_empty() { Some(51) } else { None }, Some(51)),
            b"refresh" => (if value.is_empty() { Some(52) } else { None }, Some(52)),
            _ => (None, None),
        },
        8 => match name {
            b"if-match" => (if value.is_empty() { Some(39) } else { None }, Some(39)),
            b"if-range" => (if value.is_empty() { Some(42) } else { None }, Some(42)),
            b"location" => (if value.is_empty() { Some(46) } else { None }, Some(46)),
            _ => (None, None),
        },
        10 => match name {
            b":authority" => (if value.is_empty() { Some(1) } else { None }, Some(1)),
            b"set-cookie" => (if value.is_empty() { Some(55) } else { None }, Some(55)),
            b"user-agent" => (if value.is_empty() { Some(58) } else { None }, Some(58)),
            _ => (None, None),
        },
        11 => {
            if name == b"retry-after" {
                (if value.is_empty() { Some(53) } else { None }, Some(53))
            } else {
                (None, None)
            }
        }
        12 => match name {
            b"content-type" => (if value.is_empty() { Some(31) } else { None }, Some(31)),
            b"max-forwards" => (if value.is_empty() { Some(47) } else { None }, Some(47)),
            _ => (None, None),
        },
        13 => match name {
            b"accept-ranges" => (if value.is_empty() { Some(18) } else { None }, Some(18)),
            b"authorization" => (if value.is_empty() { Some(23) } else { None }, Some(23)),
            b"cache-control" => (if value.is_empty() { Some(24) } else { None }, Some(24)),
            b"content-range" => (if value.is_empty() { Some(30) } else { None }, Some(30)),
            b"if-none-match" => (if value.is_empty() { Some(41) } else { None }, Some(41)),
            b"last-modified" => (if value.is_empty() { Some(44) } else { None }, Some(44)),
            _ => (None, None),
        },
        14 => match name {
            b"accept-charset" => (if value.is_empty() { Some(15) } else { None }, Some(15)),
            b"content-length" => (if value.is_empty() { Some(28) } else { None }, Some(28)),
            _ => (None, None),
        },
        15 => match name {
            b"accept-encoding" => (
                if value == b"gzip, deflate" {
                    Some(16)
                } else {
                    None
                },
                Some(16),
            ),
            b"accept-language" => (if value.is_empty() { Some(17) } else { None }, Some(17)),
            _ => (None, None),
        },
        16 => match name {
            b"content-encoding" => (if value.is_empty() { Some(26) } else { None }, Some(26)),
            b"content-language" => (if value.is_empty() { Some(27) } else { None }, Some(27)),
            b"content-location" => (if value.is_empty() { Some(29) } else { None }, Some(29)),
            b"www-authenticate" => (if value.is_empty() { Some(61) } else { None }, Some(61)),
            _ => (None, None),
        },
        17 => match name {
            b"if-modified-since" => (if value.is_empty() { Some(40) } else { None }, Some(40)),
            b"transfer-encoding" => (if value.is_empty() { Some(57) } else { None }, Some(57)),
            _ => (None, None),
        },
        18 => {
            if name == b"proxy-authenticate" {
                (if value.is_empty() { Some(48) } else { None }, Some(48))
            } else {
                (None, None)
            }
        }
        19 => match name {
            b"content-disposition" => (if value.is_empty() { Some(25) } else { None }, Some(25)),
            b"if-unmodified-since" => (if value.is_empty() { Some(43) } else { None }, Some(43)),
            b"proxy-authorization" => (if value.is_empty() { Some(49) } else { None }, Some(49)),
            _ => (None, None),
        },
        25 => {
            if name == b"strict-transport-security" {
                (if value.is_empty() { Some(56) } else { None }, Some(56))
            } else {
                (None, None)
            }
        }
        27 => {
            if name == b"access-control-allow-origin" {
                (if value.is_empty() { Some(20) } else { None }, Some(20))
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    }
}

/// Encodes an HPACK string literal, using Huffman when `huffman` is set and strictly shorter.
fn encode_string(data: &[u8], huffman: bool, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    if huffman
        && let Some(huff_len) = huffman_encoded_len(data)
        && huff_len < data.len()
    {
        let len_u32 = u32::try_from(huff_len).map_err(|_| CapError)?;
        encode_int(7, 0x80, len_u32, out)?;
        let _ = huffman_encode(data, out)?;
        return Ok(());
    }
    let len_u32 = u32::try_from(data.len()).map_err(|_| CapError)?;
    encode_int(7, 0x00, len_u32, out)?;
    let _ = out.put_slice(data)?;
    Ok(())
}

/// Stateful RFC 7541 HPACK encoder.
pub struct HpackEncoder {
    table: DynamicTable,
    pending_min_size: Option<usize>,
    pending_final_size: Option<usize>,
}

impl fmt::Debug for HpackEncoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpackEncoder")
            .field("max_table_size", &self.table.max_size())
            .field("dynamic_table_size", &self.table.size())
            .field("dynamic_entries", &self.table.len())
            .field("pending_min_size", &self.pending_min_size)
            .field("pending_final_size", &self.pending_final_size)
            .finish()
    }
}

impl HpackEncoder {
    /// Creates an encoder targeting `max_table_size` (clamped to internal storage capacity;
    /// if clamped, a dynamic table size update is emitted at the start of the first block).
    #[must_use]
    pub const fn new(max_table_size: usize) -> Self {
        let (effective, pending) = if max_table_size > DYN_DATA_CAP {
            (DYN_DATA_CAP, Some(DYN_DATA_CAP))
        } else {
            (max_table_size, None)
        };
        Self {
            table: DynamicTable::new(effective),
            pending_min_size: pending,
            pending_final_size: pending,
        }
    }

    /// Returns the encoder's current maximum dynamic table size.
    #[must_use]
    #[inline]
    pub const fn max_table_size(&self) -> usize {
        self.table.max_size()
    }

    /// Returns the encoder's current dynamic table occupancy in RFC 7541 §4.1 octets.
    #[must_use]
    #[inline]
    pub const fn dynamic_table_size(&self) -> usize {
        self.table.size()
    }

    /// Schedules an RFC 7541 §4.2 dynamic table size update for the start of the next header block.
    ///
    /// Multiple calls before the next header block emit at most two updates: the minimum
    /// intermediate size (if smaller than the final size) followed by the final size.
    pub fn set_max_table_size(&mut self, max_size: usize) {
        let effective = max_size.min(DYN_DATA_CAP);
        self.table.set_max_size(effective);
        self.pending_min_size = Some(
            self.pending_min_size
                .map_or(effective, |prev| prev.min(effective)),
        );
        self.pending_final_size = Some(effective);
    }

    fn flush_pending_size_updates(&mut self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let Some(final_size) = self.pending_final_size else {
            return Ok(());
        };
        if let Some(min_size) = self.pending_min_size
            && min_size < final_size
        {
            let min_u32 = u32::try_from(min_size).map_err(|_| CapError)?;
            encode_int(5, 0x20, min_u32, out)?;
        }
        let final_u32 = u32::try_from(final_size).map_err(|_| CapError)?;
        encode_int(5, 0x20, final_u32, out)?;
        self.pending_min_size = None;
        self.pending_final_size = None;
        Ok(())
    }

    /// Encodes the `:status` pseudo-header, using static-table indices `8..=14` for common
    /// status codes (`200`, `204`, `206`, `304`, `400`, `404`, `500`) and literal indexed name `8`
    /// for all others.
    pub fn encode_status(
        &mut self,
        status: StatusCode,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        let start_len = out.len();
        let saved_min = self.pending_min_size;
        let saved_final = self.pending_final_size;

        let res = self.encode_status_inner(status, out);
        if res.is_err() {
            out.truncate(start_len);
            self.pending_min_size = saved_min;
            self.pending_final_size = saved_final;
        }
        res
    }

    fn encode_status_inner(
        &mut self,
        status: StatusCode,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        self.flush_pending_size_updates(out)?;
        let static_idx = match status.as_u16() {
            200 => Some(8u32),
            204 => Some(9u32),
            206 => Some(10u32),
            304 => Some(11u32),
            400 => Some(12u32),
            404 => Some(13u32),
            500 => Some(14u32),
            _ => None,
        };
        if let Some(idx) = static_idx {
            return encode_int(7, 0x80, idx, out);
        }
        // Literal without indexing with static name index 8 (`:status`).
        encode_int(4, 0x00, 8, out)?;
        let digits = status.to_ascii_bytes();
        encode_string(&digits, true, out)
    }

    /// Encodes a single header `(name, value)` into `out`.
    ///
    /// - Sensitive headers (`sensitive == true`) always use the Never Indexed representation
    ///   (`0001xxxx`, RFC 7541 §6.2.3) and are never inserted into the dynamic table.
    /// - Non-sensitive headers prefer exact static/dynamic indexed match, then incremental indexing
    ///   when the entry fits within `max_table_size()`, falling back to without-indexing otherwise.
    /// - Uses Huffman encoding when `huffman == true` and the encoded form is strictly shorter.
    pub fn encode_header(
        &mut self,
        name: &[u8],
        value: &[u8],
        sensitive: bool,
        huffman: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        let start_len = out.len();
        let saved_min = self.pending_min_size;
        let saved_final = self.pending_final_size;

        let res = self.encode_header_inner(name, value, sensitive, huffman, out);
        if res.is_err() {
            out.truncate(start_len);
            self.pending_min_size = saved_min;
            self.pending_final_size = saved_final;
        }
        res
    }

    fn encode_header_inner(
        &mut self,
        name: &[u8],
        value: &[u8],
        sensitive: bool,
        huffman: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        self.flush_pending_size_updates(out)?;

        let (static_exact, static_name) = find_static(name, value);
        let (dyn_exact, dyn_name) = if static_exact.is_some() && !sensitive {
            (None, None)
        } else {
            self.table.find(name, value)
        };
        let name_idx = static_name.or(dyn_name);

        if sensitive {
            // RFC 7541 §6.2.3: Literal Header Field Never Indexed (`0001xxxx`).
            if let Some(idx) = name_idx {
                encode_int(4, 0x10, idx, out)?;
            } else {
                out.put_u8(0x10)?;
                encode_string(name, huffman, out)?;
            }
            return encode_string(value, huffman, out);
        }

        if let Some(idx) = static_exact.or(dyn_exact) {
            // RFC 7541 §6.1: Indexed Header Field (`1xxxxxxx`).
            return encode_int(7, 0x80, idx, out);
        }

        let entry_size = name
            .len()
            .saturating_add(value.len())
            .saturating_add(ENTRY_OVERHEAD);
        let should_index = entry_size <= self.table.max_size();

        if should_index {
            // RFC 7541 §6.2.1: Literal Header Field with Incremental Indexing (`01xxxxxx`).
            if let Some(idx) = name_idx {
                encode_int(6, 0x40, idx, out)?;
            } else {
                out.put_u8(0x40)?;
                encode_string(name, huffman, out)?;
            }
            encode_string(value, huffman, out)?;
            // Insert only after wire bytes succeeded so `CapError` leaves encoder state untouched.
            let _ = self.table.insert(name, value);
            Ok(())
        } else {
            // RFC 7541 §6.2.2: Literal Header Field without Indexing (`0000xxxx`).
            if let Some(idx) = name_idx {
                encode_int(4, 0x00, idx, out)?;
            } else {
                out.put_u8(0x00)?;
                encode_string(name, huffman, out)?;
            }
            encode_string(value, huffman, out)
        }
    }
}
