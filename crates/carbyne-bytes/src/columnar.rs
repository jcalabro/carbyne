//! Columnar integer and byte codecs (`#![forbid(unsafe_code)]`):
//! - Fixed-width **`BitPack`** (`u32` and `u64`, `0..=64` bits)
//! - In-place **Delta** & `ZigZag` transforms + Frame-of-Reference **Delta-`BitPack`**
//! - Byte **RLE** (PackBits-style) and Parquet-style hybrid **RLE/`BitPack`** for `u32`/`u64`

use carbyne_sys::invariant;

use crate::bit_io::{BitReader, BitWriter};
use crate::{ByteBuf, ByteReader};

/// Error returned by columnar encoding and decoding operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColumnarError {
    /// Destination buffer or slice lacks capacity.
    Capacity,

    /// Encoded stream ended prematurely.
    UnexpectedEof,

    /// Bit width exceeds the integer type's bit width (`> 32` for `u32`, `> 64` for `u64`).
    InvalidBitWidth,

    /// Input value does not fit in the requested bit width.
    ValueOutOfRange,

    /// Encoded stream violated format invariants (bad header, non-zero padding, overflow).
    Malformed,
}

impl core::fmt::Display for ColumnarError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::Capacity => "destination buffer lacks capacity for columnar data",
            Self::UnexpectedEof => "unexpected end of columnar stream",
            Self::InvalidBitWidth => "invalid columnar bit width",
            Self::ValueOutOfRange => "value does not fit in requested bit width",
            Self::Malformed => "malformed columnar stream",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for ColumnarError {}

// =============================================================================
// Internal Varint Helpers (LEB128 u64, canonical <= 10 bytes)
// =============================================================================

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn put_varint_u64(mut v: u64, out: &mut ByteBuf<'_>) -> Result<(), ColumnarError> {
    let mut buf = [0u8; 10];
    let mut len = 0usize;
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }

        if let Some(slot) = buf.get_mut(len) {
            *slot = byte;
        }

        len += 1;
        if v == 0 {
            break;
        }
    }

    let slice = buf.get(..len).ok_or(ColumnarError::Malformed)?;
    let _ = out.put_slice(slice).map_err(|_| ColumnarError::Capacity)?;
    Ok(())
}

#[inline]
fn read_varint_u64(r: &mut ByteReader<'_>) -> Result<u64, ColumnarError> {
    let mut acc = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = r.read_u8().ok_or(ColumnarError::UnexpectedEof)?;
        if shift == 63 && b > 1 {
            return Err(ColumnarError::Malformed);
        }

        acc |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(acc);
        }

        shift += 7;
    }

    Err(ColumnarError::Malformed)
}

// =============================================================================
// ZigZag & Bit-Width Helpers
// =============================================================================

/// Maps a signed `i32` bijectively into `u32` so small-magnitude numbers stay small.
#[must_use]
#[inline]
pub const fn zigzag_encode_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)).cast_unsigned()
}

/// Inverse of [`zigzag_encode_i32`].
#[must_use]
#[inline]
pub const fn zigzag_decode_i32(v: u32) -> i32 {
    (v >> 1).cast_signed() ^ -((v & 1).cast_signed())
}

/// Maps a signed `i64` bijectively into `u64` so small-magnitude numbers stay small.
#[must_use]
#[inline]
pub const fn zigzag_encode_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)).cast_unsigned()
}

/// Inverse of [`zigzag_encode_i64`].
#[must_use]
#[inline]
pub const fn zigzag_decode_i64(v: u64) -> i64 {
    (v >> 1).cast_signed() ^ -((v & 1).cast_signed())
}

/// Minimum number of bits (`0..=32`) required to represent `val`.
#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub const fn bit_width_u32(val: u32) -> u8 {
    (32 - val.leading_zeros()) as u8
}

/// Minimum number of bits (`0..=64`) required to represent `val`.
#[must_use]
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub const fn bit_width_u64(val: u64) -> u8 {
    (64 - val.leading_zeros()) as u8
}

/// Minimum bit width (`0..=32`) required to represent every element in `values`.
#[must_use]
#[inline]
pub fn max_bit_width_u32(values: &[u32]) -> u8 {
    let mut or_all = 0u32;
    for &v in values {
        or_all |= v;
    }

    bit_width_u32(or_all)
}

/// Minimum bit width (`0..=64`) required to represent every element in `values`.
#[must_use]
#[inline]
pub fn max_bit_width_u64(values: &[u64]) -> u8 {
    let mut or_all = 0u64;
    for &v in values {
        or_all |= v;
    }

    bit_width_u64(or_all)
}

/// Exact byte length required to bit-pack `count` values at `width` bits each (`None` on overflow).
#[must_use]
#[inline]
pub const fn bitpack_encoded_len(count: usize, width: u8) -> Option<usize> {
    let Some(total_bits) = count.checked_mul(width as usize) else {
        return None;
    };

    Some(total_bits.div_ceil(8))
}

// =============================================================================
// BitPack Codecs (LSB-first)
// =============================================================================

/// Bit-packs `values` into `out` at fixed `width` (`0..=32`) bits per value (LSB-first).
///
/// Atomic: rolls back `out` on any error. Returns bytes written.
pub fn bitpack_encode_u32(
    values: &[u32],
    width: u8,
    out: &mut ByteBuf<'_>,
) -> Result<usize, ColumnarError> {
    if width > 32 {
        return Err(ColumnarError::InvalidBitWidth);
    }

    let needed = bitpack_encoded_len(values.len(), width).ok_or(ColumnarError::Capacity)?;
    if out.remaining() < needed {
        return Err(ColumnarError::Capacity);
    }

    if width < 32 {
        let max_val = (1u32 << width) - 1;
        let mut or_all = 0u32;
        for &v in values {
            or_all |= v;
        }

        if or_all > max_val {
            return Err(ColumnarError::ValueOutOfRange);
        }
    }

    if width == 0 || values.is_empty() {
        return Ok(0);
    }

    let saved = out.len();
    match width {
        8 => {
            for &v in values {
                #[allow(clippy::cast_possible_truncation)]
                if out.put_u8(v as u8).is_err() {
                    out.truncate(saved);
                    return Err(ColumnarError::Capacity);
                }
            }
        }
        16 => {
            for &v in values {
                #[allow(clippy::cast_possible_truncation)]
                if out.put_u16_le(v as u16).is_err() {
                    out.truncate(saved);
                    return Err(ColumnarError::Capacity);
                }
            }
        }
        32 => {
            for &v in values {
                if out.put_u32_le(v).is_err() {
                    out.truncate(saved);
                    return Err(ColumnarError::Capacity);
                }
            }
        }
        _ => {
            // Specialized LSB 64-bit accumulator loop (w in 1..=31, bits < 32 => bits + w <= 62 < 64).
            let w = u32::from(width);
            let mut acc = 0u64;
            let mut bits = 0u32;
            let mut batch = [0u8; 64];
            let mut bi = 0usize;

            for &v in values {
                acc |= u64::from(v) << bits;
                bits += w;
                if bits >= 32 {
                    #[allow(clippy::cast_possible_truncation)]
                    let word = (acc as u32).to_le_bytes();
                    if let Some(dst) = batch.get_mut(bi..bi + 4) {
                        dst.copy_from_slice(&word);
                    }

                    bi += 4;
                    acc >>= 32;
                    bits -= 32;

                    if bi == 64 {
                        if out.put_slice(&batch).is_err() {
                            out.truncate(saved);
                            return Err(ColumnarError::Capacity);
                        }

                        bi = 0;
                    }
                }
            }

            if bits > 0 {
                let tail_bytes = bits.div_ceil(8) as usize;
                let bytes = acc.to_le_bytes();
                if let (Some(src_b), Some(dst_b)) =
                    (bytes.get(..tail_bytes), batch.get_mut(bi..bi + tail_bytes))
                {
                    dst_b.copy_from_slice(src_b);
                    bi += tail_bytes;
                }
            }

            if bi > 0
                && let Some(rem_b) = batch.get(..bi)
                && out.put_slice(rem_b).is_err()
            {
                out.truncate(saved);
                return Err(ColumnarError::Capacity);
            }
        }
    }

    let written = out.len() - saved;
    invariant!(written == needed);
    Ok(written)
}

/// Unpacks `out.len()` `u32` values from `src` at fixed `width` (`0..=32`) bits per value.
///
/// Rejects truncated inputs and non-zero trailing padding bits. Returns bytes consumed.
pub fn bitpack_decode_u32(src: &[u8], width: u8, out: &mut [u32]) -> Result<usize, ColumnarError> {
    if width > 32 {
        return Err(ColumnarError::InvalidBitWidth);
    }

    let needed = bitpack_encoded_len(out.len(), width).ok_or(ColumnarError::UnexpectedEof)?;
    let body = src.get(..needed).ok_or(ColumnarError::UnexpectedEof)?;
    if width == 0 || out.is_empty() {
        out.fill(0);
        return Ok(0);
    }

    match width {
        8 => {
            for (dst, &b) in out.iter_mut().zip(body.iter()) {
                *dst = u32::from(b);
            }
        }
        16 => {
            let (chunks, _) = body.as_chunks::<2>();
            for (dst, &c) in out.iter_mut().zip(chunks.iter()) {
                *dst = u32::from(u16::from_le_bytes(c));
            }
        }
        32 => {
            let (chunks, _) = body.as_chunks::<4>();
            for (dst, &c) in out.iter_mut().zip(chunks.iter()) {
                *dst = u32::from_le_bytes(c);
            }
        }
        _ => {
            // Specialized LSB 64-bit accumulator unpacker (w in 1..=31, 4-byte refill).
            let w = u32::from(width);
            let mask = (1u64 << w) - 1;
            let mut acc = 0u64;
            let mut bits = 0u32;
            let mut pos = 0usize;

            for dst in out.iter_mut() {
                if bits < w {
                    if let Some(chunk) = body.get(pos..pos + 4)
                        && let Ok(arr) = <[u8; 4]>::try_from(chunk)
                    {
                        acc |= u64::from(u32::from_le_bytes(arr)) << bits;
                        bits += 32;
                        pos += 4;
                    } else {
                        while bits < w {
                            let Some(&b) = body.get(pos) else {
                                return Err(ColumnarError::UnexpectedEof);
                            };

                            acc |= u64::from(b) << bits;
                            bits += 8;
                            pos += 1;
                        }
                    }
                }

                #[allow(clippy::cast_possible_truncation)]
                {
                    *dst = (acc & mask) as u32;
                }

                acc >>= w;
                bits -= w;
            }

            if acc != 0 || pos != body.len() {
                return Err(ColumnarError::Malformed);
            }
        }
    }

    Ok(needed)
}

/// Bit-packs `values` into `out` at fixed `width` (`0..=64`) bits per value (LSB-first).
///
/// Atomic: rolls back `out` on any error. Returns bytes written.
#[allow(clippy::too_many_lines)]
pub fn bitpack_encode_u64(
    values: &[u64],
    width: u8,
    out: &mut ByteBuf<'_>,
) -> Result<usize, ColumnarError> {
    if width > 64 {
        return Err(ColumnarError::InvalidBitWidth);
    }

    let needed = bitpack_encoded_len(values.len(), width).ok_or(ColumnarError::Capacity)?;
    if out.remaining() < needed {
        return Err(ColumnarError::Capacity);
    }

    if width < 64 {
        let max_val = (1u64 << width) - 1;
        let mut or_all = 0u64;
        for &v in values {
            or_all |= v;
        }

        if or_all > max_val {
            return Err(ColumnarError::ValueOutOfRange);
        }
    }

    if width == 0 || values.is_empty() {
        return Ok(0);
    }

    let saved = out.len();
    match width {
        8 => {
            for &v in values {
                #[allow(clippy::cast_possible_truncation)]
                if out.put_u8(v as u8).is_err() {
                    out.truncate(saved);
                    return Err(ColumnarError::Capacity);
                }
            }
        }
        16 => {
            for &v in values {
                #[allow(clippy::cast_possible_truncation)]
                if out.put_u16_le(v as u16).is_err() {
                    out.truncate(saved);
                    return Err(ColumnarError::Capacity);
                }
            }
        }
        32 => {
            for &v in values {
                #[allow(clippy::cast_possible_truncation)]
                if out.put_u32_le(v as u32).is_err() {
                    out.truncate(saved);
                    return Err(ColumnarError::Capacity);
                }
            }
        }
        64 => {
            for &v in values {
                if out.put_u64_le(v).is_err() {
                    out.truncate(saved);
                    return Err(ColumnarError::Capacity);
                }
            }
        }
        _ => {
            // Specialized LSB 128-bit accumulator loop (w in 1..=63, bits < 64 => bits + w <= 126 < 128).
            let w = u32::from(width);
            let mut acc = 0u128;
            let mut bits = 0u32;
            let mut batch = [0u8; 64];
            let mut bi = 0usize;

            for &v in values {
                acc |= u128::from(v) << bits;
                bits += w;
                if bits >= 64 {
                    #[allow(clippy::cast_possible_truncation)]
                    let word = (acc as u64).to_le_bytes();
                    if let Some(dst) = batch.get_mut(bi..bi + 8) {
                        dst.copy_from_slice(&word);
                    }

                    bi += 8;
                    acc >>= 64;
                    bits -= 64;

                    if bi == 64 {
                        if out.put_slice(&batch).is_err() {
                            out.truncate(saved);
                            return Err(ColumnarError::Capacity);
                        }

                        bi = 0;
                    }
                }
            }

            if bits > 0 {
                let tail_bytes = bits.div_ceil(8) as usize;
                #[allow(clippy::cast_possible_truncation)]
                let bytes = (acc as u64).to_le_bytes();
                if let (Some(src_b), Some(dst_b)) =
                    (bytes.get(..tail_bytes), batch.get_mut(bi..bi + tail_bytes))
                {
                    dst_b.copy_from_slice(src_b);
                    bi += tail_bytes;
                }
            }

            if bi > 0
                && let Some(rem_b) = batch.get(..bi)
                && out.put_slice(rem_b).is_err()
            {
                out.truncate(saved);
                return Err(ColumnarError::Capacity);
            }
        }
    }

    let written = out.len() - saved;
    invariant!(written == needed);
    Ok(written)
}

/// Unpacks `out.len()` `u64` values from `src` at fixed `width` (`0..=64`) bits per value.
///
/// Rejects truncated inputs and non-zero trailing padding bits. Returns bytes consumed.
pub fn bitpack_decode_u64(src: &[u8], width: u8, out: &mut [u64]) -> Result<usize, ColumnarError> {
    if width > 64 {
        return Err(ColumnarError::InvalidBitWidth);
    }

    let needed = bitpack_encoded_len(out.len(), width).ok_or(ColumnarError::UnexpectedEof)?;
    let body = src.get(..needed).ok_or(ColumnarError::UnexpectedEof)?;
    if width == 0 || out.is_empty() {
        out.fill(0);
        return Ok(0);
    }

    match width {
        8 => {
            for (dst, &b) in out.iter_mut().zip(body.iter()) {
                *dst = u64::from(b);
            }
        }
        16 => {
            let (chunks, _) = body.as_chunks::<2>();
            for (dst, &c) in out.iter_mut().zip(chunks.iter()) {
                *dst = u64::from(u16::from_le_bytes(c));
            }
        }
        32 => {
            let (chunks, _) = body.as_chunks::<4>();
            for (dst, &c) in out.iter_mut().zip(chunks.iter()) {
                *dst = u64::from(u32::from_le_bytes(c));
            }
        }
        64 => {
            let (chunks, _) = body.as_chunks::<8>();
            for (dst, &c) in out.iter_mut().zip(chunks.iter()) {
                *dst = u64::from_le_bytes(c);
            }
        }
        _ => {
            // Specialized LSB 128-bit accumulator unpacker (w in 1..=63, 8-byte refill).
            let w = u32::from(width);
            let mask = (1u128 << w) - 1;
            let mut acc = 0u128;
            let mut bits = 0u32;
            let mut pos = 0usize;

            for dst in out.iter_mut() {
                if bits < w {
                    if let Some(chunk) = body.get(pos..pos + 8)
                        && let Ok(arr) = <[u8; 8]>::try_from(chunk)
                    {
                        acc |= u128::from(u64::from_le_bytes(arr)) << bits;
                        bits += 64;
                        pos += 8;
                    } else {
                        while bits < w {
                            let Some(&b) = body.get(pos) else {
                                return Err(ColumnarError::UnexpectedEof);
                            };

                            acc |= u128::from(b) << bits;
                            bits += 8;
                            pos += 1;
                        }
                    }
                }

                #[allow(clippy::cast_possible_truncation)]
                {
                    *dst = (acc & mask) as u64;
                }

                acc >>= w;
                bits -= w;
            }

            if acc != 0 || pos != body.len() {
                return Err(ColumnarError::Malformed);
            }
        }
    }

    Ok(needed)
}

// =============================================================================
// In-Place Delta Transforms & Frame-of-Reference Delta-BitPack
// =============================================================================

/// Transforms `values` in place to `[v0, v1 - v0, v2 - v1, ...]` (wrapping).
#[inline]
pub fn delta_encode_u32_in_place(values: &mut [u32]) {
    let mut prev = 0u32;
    for (i, slot) in values.iter_mut().enumerate() {
        let cur = *slot;
        if i > 0 {
            *slot = cur.wrapping_sub(prev);
        }

        prev = cur;
    }
}

/// Reverses [`delta_encode_u32_in_place`] via wrapping prefix sum.
#[inline]
pub fn delta_decode_u32_in_place(values: &mut [u32]) {
    let mut acc = 0u32;
    for (i, slot) in values.iter_mut().enumerate() {
        if i == 0 {
            acc = *slot;
        } else {
            acc = acc.wrapping_add(*slot);
            *slot = acc;
        }
    }
}

/// Transforms `values` in place to `[v0, v1 - v0, v2 - v1, ...]` (wrapping).
#[inline]
pub fn delta_encode_i32_in_place(values: &mut [i32]) {
    let mut prev = 0i32;
    for (i, slot) in values.iter_mut().enumerate() {
        let cur = *slot;
        if i > 0 {
            *slot = cur.wrapping_sub(prev);
        }

        prev = cur;
    }
}

/// Reverses [`delta_encode_i32_in_place`] via wrapping prefix sum.
#[inline]
pub fn delta_decode_i32_in_place(values: &mut [i32]) {
    let mut acc = 0i32;
    for (i, slot) in values.iter_mut().enumerate() {
        if i == 0 {
            acc = *slot;
        } else {
            acc = acc.wrapping_add(*slot);
            *slot = acc;
        }
    }
}

/// Transforms `values` in place to `[v0, v1 - v0, v2 - v1, ...]` (wrapping).
#[inline]
pub fn delta_encode_u64_in_place(values: &mut [u64]) {
    let mut prev = 0u64;
    for (i, slot) in values.iter_mut().enumerate() {
        let cur = *slot;
        if i > 0 {
            *slot = cur.wrapping_sub(prev);
        }

        prev = cur;
    }
}

/// Reverses [`delta_encode_u64_in_place`] via wrapping prefix sum.
#[inline]
pub fn delta_decode_u64_in_place(values: &mut [u64]) {
    let mut acc = 0u64;
    for (i, slot) in values.iter_mut().enumerate() {
        if i == 0 {
            acc = *slot;
        } else {
            acc = acc.wrapping_add(*slot);
            *slot = acc;
        }
    }
}

/// Transforms `values` in place to `[v0, v1 - v0, v2 - v1, ...]` (wrapping).
#[inline]
pub fn delta_encode_i64_in_place(values: &mut [i64]) {
    let mut prev = 0i64;
    for (i, slot) in values.iter_mut().enumerate() {
        let cur = *slot;
        if i > 0 {
            *slot = cur.wrapping_sub(prev);
        }

        prev = cur;
    }
}

/// Reverses [`delta_encode_i64_in_place`] via wrapping prefix sum.
#[inline]
pub fn delta_decode_i64_in_place(values: &mut [i64]) {
    let mut acc = 0i64;
    for (i, slot) in values.iter_mut().enumerate() {
        if i == 0 {
            acc = *slot;
        } else {
            acc = acc.wrapping_add(*slot);
            *slot = acc;
        }
    }
}

/// Encodes a block of `u64` values using Frame-of-Reference Delta + `BitPack`.
///
/// Format:
/// - `count == 0`: `[varint(0)]`
/// - `count == 1`: `[varint(1)][first: u64_le]`
/// - `count >= 2`: `[varint(count)][first: u64_le][min_delta: i64_le][width: u8][packed(count - 1)]`
///
/// Constant-stride sequences encode with `width == 0` (zero payload bits per element).
/// Bijective across the full `0..=u64::MAX` domain. Atomic on error.
pub fn delta_bitpack_encode_u64(
    values: &[u64],
    out: &mut ByteBuf<'_>,
) -> Result<usize, ColumnarError> {
    let saved = out.len();
    let res = delta_bitpack_encode_u64_inner(values, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res.map(|()| out.len() - saved)
}

fn delta_bitpack_encode_u64_inner(
    values: &[u64],
    out: &mut ByteBuf<'_>,
) -> Result<(), ColumnarError> {
    put_varint_u64(values.len() as u64, out)?;
    let Some((&first, rest)) = values.split_first() else {
        return Ok(());
    };

    out.put_u64_le(first).map_err(|_| ColumnarError::Capacity)?;
    if rest.is_empty() {
        return Ok(());
    }

    let mut min_delta = i64::MAX;
    let mut prev = first;
    for &v in rest {
        let d = v.wrapping_sub(prev).cast_signed();
        if d < min_delta {
            min_delta = d;
        }

        prev = v;
    }

    let mut or_offsets = 0u64;
    prev = first;
    for &v in rest {
        let d = v.wrapping_sub(prev).cast_signed();
        let offset = d.wrapping_sub(min_delta).cast_unsigned();
        or_offsets |= offset;
        prev = v;
    }

    let width = bit_width_u64(or_offsets);
    invariant!(width <= 64);

    out.put_i64_le(min_delta)
        .map_err(|_| ColumnarError::Capacity)?;
    out.put_u8(width).map_err(|_| ColumnarError::Capacity)?;

    if width == 0 {
        return Ok(());
    }

    let payload_bytes = bitpack_encoded_len(rest.len(), width).ok_or(ColumnarError::Capacity)?;
    if out.remaining() < payload_bytes {
        return Err(ColumnarError::Capacity);
    }

    let mut bw = BitWriter::new_lsb(out);
    let w = u32::from(width);
    prev = first;

    for &v in rest {
        let d = v.wrapping_sub(prev).cast_signed();
        let offset = d.wrapping_sub(min_delta).cast_unsigned();
        bw.write_bits(offset, w)
            .map_err(|_| ColumnarError::Capacity)?;
        prev = v;
    }

    let written = bw
        .finish_zero_padded()
        .map_err(|_| ColumnarError::Capacity)?;
    invariant!(written == payload_bytes);
    Ok(())
}

/// Decodes a block produced by [`delta_bitpack_encode_u64`] into `out`.
///
/// Returns `(values_decoded, bytes_consumed)`.
pub fn delta_bitpack_decode_u64(
    src: &[u8],
    out: &mut [u64],
) -> Result<(usize, usize), ColumnarError> {
    let mut r = ByteReader::new(src);
    let count_u64 = read_varint_u64(&mut r)?;
    let count = usize::try_from(count_u64).map_err(|_| ColumnarError::Malformed)?;
    if count > out.len() {
        return Err(ColumnarError::Capacity);
    }

    if count == 0 {
        return Ok((0, src.len() - r.remaining()));
    }

    let first = r.read_u64_le().ok_or(ColumnarError::UnexpectedEof)?;
    let Some((first_dst, rest_dst)) = out.get_mut(..count).and_then(<[u64]>::split_first_mut)
    else {
        return Err(ColumnarError::Capacity);
    };

    *first_dst = first;
    if rest_dst.is_empty() {
        return Ok((1, src.len() - r.remaining()));
    }

    let min_delta = r.read_i64_le().ok_or(ColumnarError::UnexpectedEof)?;
    let width = r.read_u8().ok_or(ColumnarError::UnexpectedEof)?;
    if width > 64 {
        return Err(ColumnarError::InvalidBitWidth);
    }

    let min_u = min_delta.cast_unsigned();
    if width == 0 {
        let mut prev = first;
        for dst in rest_dst.iter_mut() {
            prev = prev.wrapping_add(min_u);
            *dst = prev;
        }

        return Ok((count, src.len() - r.remaining()));
    }

    let payload_bytes =
        bitpack_encoded_len(rest_dst.len(), width).ok_or(ColumnarError::UnexpectedEof)?;
    let payload = r
        .read_exact(payload_bytes)
        .ok_or(ColumnarError::UnexpectedEof)?;
    let mut br = BitReader::new_lsb(payload);
    let w = u32::from(width);
    let mut prev = first;

    for dst in rest_dst.iter_mut() {
        let offset = br.read_bits(w).map_err(|_| ColumnarError::UnexpectedEof)?;
        prev = prev.wrapping_add(min_u.wrapping_add(offset));
        *dst = prev;
    }

    if br.align_to_byte() != 0 {
        return Err(ColumnarError::Malformed);
    }

    Ok((count, src.len() - r.remaining()))
}

/// Encodes a block of signed `i64` values using Frame-of-Reference Delta + `BitPack`.
pub fn delta_bitpack_encode_i64(
    values: &[i64],
    out: &mut ByteBuf<'_>,
) -> Result<usize, ColumnarError> {
    let saved = out.len();
    let res = delta_bitpack_encode_i64_inner(values, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res.map(|()| out.len() - saved)
}

fn delta_bitpack_encode_i64_inner(
    values: &[i64],
    out: &mut ByteBuf<'_>,
) -> Result<(), ColumnarError> {
    put_varint_u64(values.len() as u64, out)?;
    let Some((&first, rest)) = values.split_first() else {
        return Ok(());
    };

    out.put_u64_le(first.cast_unsigned())
        .map_err(|_| ColumnarError::Capacity)?;
    if rest.is_empty() {
        return Ok(());
    }

    let mut min_delta = i64::MAX;
    let mut prev = first;
    for &v in rest {
        let d = v.wrapping_sub(prev);
        if d < min_delta {
            min_delta = d;
        }

        prev = v;
    }

    let mut or_offsets = 0u64;
    prev = first;
    for &v in rest {
        let d = v.wrapping_sub(prev);
        or_offsets |= d.wrapping_sub(min_delta).cast_unsigned();
        prev = v;
    }

    let width = bit_width_u64(or_offsets);
    out.put_i64_le(min_delta)
        .map_err(|_| ColumnarError::Capacity)?;
    out.put_u8(width).map_err(|_| ColumnarError::Capacity)?;

    if width == 0 {
        return Ok(());
    }

    let payload_bytes = bitpack_encoded_len(rest.len(), width).ok_or(ColumnarError::Capacity)?;
    if out.remaining() < payload_bytes {
        return Err(ColumnarError::Capacity);
    }

    let mut bw = BitWriter::new_lsb(out);
    let w = u32::from(width);
    prev = first;

    for &v in rest {
        let d = v.wrapping_sub(prev);
        bw.write_bits(d.wrapping_sub(min_delta).cast_unsigned(), w)
            .map_err(|_| ColumnarError::Capacity)?;
        prev = v;
    }

    let _ = bw
        .finish_zero_padded()
        .map_err(|_| ColumnarError::Capacity)?;
    Ok(())
}

/// Decodes a block produced by [`delta_bitpack_encode_i64`] into `out`.
///
/// Returns `(values_decoded, bytes_consumed)`.
pub fn delta_bitpack_decode_i64(
    src: &[u8],
    out: &mut [i64],
) -> Result<(usize, usize), ColumnarError> {
    let mut r = ByteReader::new(src);
    let count_u64 = read_varint_u64(&mut r)?;
    let count = usize::try_from(count_u64).map_err(|_| ColumnarError::Malformed)?;
    if count > out.len() {
        return Err(ColumnarError::Capacity);
    }

    if count == 0 {
        return Ok((0, src.len() - r.remaining()));
    }

    let first = r
        .read_u64_le()
        .ok_or(ColumnarError::UnexpectedEof)?
        .cast_signed();
    let Some((first_dst, rest_dst)) = out.get_mut(..count).and_then(<[i64]>::split_first_mut)
    else {
        return Err(ColumnarError::Capacity);
    };

    *first_dst = first;
    if rest_dst.is_empty() {
        return Ok((1, src.len() - r.remaining()));
    }

    let min_delta = r.read_i64_le().ok_or(ColumnarError::UnexpectedEof)?;
    let width = r.read_u8().ok_or(ColumnarError::UnexpectedEof)?;
    if width > 64 {
        return Err(ColumnarError::InvalidBitWidth);
    }

    if width == 0 {
        let mut prev = first;
        for dst in rest_dst.iter_mut() {
            prev = prev.wrapping_add(min_delta);
            *dst = prev;
        }

        return Ok((count, src.len() - r.remaining()));
    }

    let payload_bytes =
        bitpack_encoded_len(rest_dst.len(), width).ok_or(ColumnarError::UnexpectedEof)?;
    let payload = r
        .read_exact(payload_bytes)
        .ok_or(ColumnarError::UnexpectedEof)?;
    let mut br = BitReader::new_lsb(payload);
    let w = u32::from(width);
    let mut prev = first;

    for dst in rest_dst.iter_mut() {
        let offset = br.read_bits(w).map_err(|_| ColumnarError::UnexpectedEof)?;
        let delta = min_delta.wrapping_add(offset.cast_signed());
        prev = prev.wrapping_add(delta);
        *dst = prev;
    }

    if br.align_to_byte() != 0 {
        return Err(ColumnarError::Malformed);
    }

    Ok((count, src.len() - r.remaining()))
}

// =============================================================================
// Byte RLE (PackBits-style literal + repeat runs)
// =============================================================================

/// Run-length encodes `src` bytes into `out`.
///
/// Token header byte:
/// - `0..=127`: literal run of `(hdr + 1)` bytes follow verbatim.
/// - `128..=255`: repeated run of `((hdr & 0x7F) + 3)` copies of the following byte.
///
/// Atomic on [`ColumnarError::Capacity`]. Returns bytes written.
pub fn rle_encode_bytes(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, ColumnarError> {
    let saved = out.len();
    let res = rle_encode_bytes_inner(src, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res.map(|()| out.len() - saved)
}

#[allow(clippy::cast_possible_truncation)]
fn rle_encode_bytes_inner(src: &[u8], out: &mut ByteBuf<'_>) -> Result<(), ColumnarError> {
    let mut i = 0usize;
    let n = src.len();
    while i < n {
        let b = *src.get(i).ok_or(ColumnarError::Malformed)?;
        let mut run = 1usize;
        while i + run < n && run < 130 && src.get(i + run) == Some(&b) {
            run += 1;
        }

        if run >= 3 {
            let hdr = 0x80u8 | ((run - 3) as u8);
            let _ = out
                .put_slice(&[hdr, b])
                .map_err(|_| ColumnarError::Capacity)?;
            i += run;
            continue;
        }

        // Accumulate literal run up to 128 bytes, stopping before any >= 3 byte repeat.
        let lit_start = i;
        while i < n && (i - lit_start) < 128 {
            if let Some(&cur) = src.get(i)
                && src.get(i + 1) == Some(&cur)
                && src.get(i + 2) == Some(&cur)
            {
                break;
            }

            i += 1;
        }

        let lit_len = i - lit_start;
        invariant!((1..=128).contains(&lit_len));
        out.put_u8((lit_len - 1) as u8)
            .map_err(|_| ColumnarError::Capacity)?;
        let lit = src.get(lit_start..i).ok_or(ColumnarError::Malformed)?;
        let _ = out.put_slice(lit).map_err(|_| ColumnarError::Capacity)?;
    }

    Ok(())
}

/// Decodes a byte stream produced by [`rle_encode_bytes`] into `out`.
///
/// Atomic on error. Returns decoded byte count.
pub fn rle_decode_bytes(src: &[u8], out: &mut ByteBuf<'_>) -> Result<usize, ColumnarError> {
    let saved = out.len();
    let res = rle_decode_bytes_inner(src, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res.map(|()| out.len() - saved)
}

fn rle_decode_bytes_inner(src: &[u8], out: &mut ByteBuf<'_>) -> Result<(), ColumnarError> {
    let mut r = ByteReader::new(src);
    while let Some(hdr) = r.read_u8() {
        if (hdr & 0x80) == 0 {
            let len = usize::from(hdr) + 1;
            let lit = r.read_exact(len).ok_or(ColumnarError::UnexpectedEof)?;
            let _ = out.put_slice(lit).map_err(|_| ColumnarError::Capacity)?;
        } else {
            let count = usize::from(hdr & 0x7F) + 3;
            let val = r.read_u8().ok_or(ColumnarError::UnexpectedEof)?;
            if out.remaining() < count {
                return Err(ColumnarError::Capacity);
            }

            let chunk = [val; 64];
            let mut rem = count;
            while rem >= 64 {
                let _ = out.put_slice(&chunk).map_err(|_| ColumnarError::Capacity)?;
                rem -= 64;
            }

            if rem > 0
                && let Some(tail) = chunk.get(..rem)
            {
                let _ = out.put_slice(tail).map_err(|_| ColumnarError::Capacity)?;
            }
        }
    }

    Ok(())
}

// =============================================================================
// Hybrid RLE / BitPack Codec (Parquet-style for u32 & u64)
// =============================================================================

/// Encodes `values` using hybrid RLE/BitPack into `out`.
///
/// Format: `[count: varint][width: u8][runs...]` where each run header is a varint:
/// - `(hdr & 1) == 0`: RLE run of `(hdr >> 1)` repeated values followed by `width.div_ceil(8)` LE bytes.
/// - `(hdr & 1) == 1`: Bit-packed run of `(hdr >> 1)` values packed at `width` bits each (LSB-first).
///
/// Atomic on error. Returns bytes written.
pub fn rle_bitpack_encode_u32(
    values: &[u32],
    out: &mut ByteBuf<'_>,
) -> Result<usize, ColumnarError> {
    let saved = out.len();
    let res = rle_bitpack_encode_u32_inner(values, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res.map(|()| out.len() - saved)
}

fn rle_bitpack_encode_u32_inner(
    values: &[u32],
    out: &mut ByteBuf<'_>,
) -> Result<(), ColumnarError> {
    put_varint_u64(values.len() as u64, out)?;
    let width = max_bit_width_u32(values);
    out.put_u8(width).map_err(|_| ColumnarError::Capacity)?;
    if values.is_empty() || width == 0 {
        return Ok(());
    }

    let val_bytes = usize::from(width.div_ceil(8));
    let mut i = 0usize;
    let n = values.len();

    while i < n {
        let v = *values.get(i).ok_or(ColumnarError::Malformed)?;
        let mut run = 1usize;
        while i + run < n && values.get(i + run) == Some(&v) {
            run += 1;
        }

        // Emit RLE when run >= 8 or when it covers the entire tail and beats bitpack.
        if run >= 8 || (i + run == n && run >= 4) {
            put_varint_u64((run as u64) << 1, out)?;
            let raw = v.to_le_bytes();
            let slice = raw.get(..val_bytes).ok_or(ColumnarError::Malformed)?;
            let _ = out.put_slice(slice).map_err(|_| ColumnarError::Capacity)?;
            i += run;
            continue;
        }

        // Accumulate non-repeating values until a run of >= 8 repeats starts.
        let lit_start = i;
        while i < n {
            if let Some(&cur) = values.get(i) {
                let mut look = 1usize;
                while look < 8 && i + look < n && values.get(i + look) == Some(&cur) {
                    look += 1;
                }

                if look >= 8 {
                    break;
                }
            }

            i += 1;
        }

        let lit_len = i - lit_start;
        invariant!(lit_len >= 1);
        put_varint_u64(((lit_len as u64) << 1) | 1, out)?;
        let slice = values.get(lit_start..i).ok_or(ColumnarError::Malformed)?;
        let _ = bitpack_encode_u32(slice, width, out)?;
    }

    Ok(())
}

/// Decodes a stream produced by [`rle_bitpack_encode_u32`] into `out`.
///
/// Returns `(values_decoded, bytes_consumed)`.
pub fn rle_bitpack_decode_u32(
    src: &[u8],
    out: &mut [u32],
) -> Result<(usize, usize), ColumnarError> {
    let mut r = ByteReader::new(src);
    let count_u64 = read_varint_u64(&mut r)?;
    let count = usize::try_from(count_u64).map_err(|_| ColumnarError::Malformed)?;
    if count > out.len() {
        return Err(ColumnarError::Capacity);
    }

    let width = r.read_u8().ok_or(ColumnarError::UnexpectedEof)?;
    if width > 32 {
        return Err(ColumnarError::InvalidBitWidth);
    }

    if count == 0 {
        return Ok((0, src.len() - r.remaining()));
    }

    if width == 0 {
        if let Some(dst) = out.get_mut(..count) {
            dst.fill(0);
        }

        return Ok((count, src.len() - r.remaining()));
    }

    let val_bytes = usize::from(width.div_ceil(8));
    let max_val = if width == 32 {
        u32::MAX
    } else {
        (1u32 << width) - 1
    };

    let mut written = 0usize;
    while written < count {
        let hdr = read_varint_u64(&mut r)?;
        let run_len = usize::try_from(hdr >> 1).map_err(|_| ColumnarError::Malformed)?;
        if run_len == 0 || written + run_len > count {
            return Err(ColumnarError::Malformed);
        }

        let dst = out
            .get_mut(written..written + run_len)
            .ok_or(ColumnarError::Malformed)?;
        if (hdr & 1) == 0 {
            let raw = r
                .read_exact(val_bytes)
                .ok_or(ColumnarError::UnexpectedEof)?;
            let mut le = [0u8; 4];
            if let Some(prefix) = le.get_mut(..val_bytes) {
                prefix.copy_from_slice(raw);
            }

            let val = u32::from_le_bytes(le);
            if val > max_val {
                return Err(ColumnarError::Malformed);
            }

            dst.fill(val);
        } else {
            let payload_len =
                bitpack_encoded_len(run_len, width).ok_or(ColumnarError::Malformed)?;
            let payload = r
                .read_exact(payload_len)
                .ok_or(ColumnarError::UnexpectedEof)?;
            let _ = bitpack_decode_u32(payload, width, dst)?;
        }

        written += run_len;
    }

    Ok((count, src.len() - r.remaining()))
}

/// Encodes `values` using hybrid RLE/BitPack into `out`.
///
/// Atomic on error. Returns bytes written.
pub fn rle_bitpack_encode_u64(
    values: &[u64],
    out: &mut ByteBuf<'_>,
) -> Result<usize, ColumnarError> {
    let saved = out.len();
    let res = rle_bitpack_encode_u64_inner(values, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res.map(|()| out.len() - saved)
}

fn rle_bitpack_encode_u64_inner(
    values: &[u64],
    out: &mut ByteBuf<'_>,
) -> Result<(), ColumnarError> {
    put_varint_u64(values.len() as u64, out)?;
    let width = max_bit_width_u64(values);
    out.put_u8(width).map_err(|_| ColumnarError::Capacity)?;
    if values.is_empty() || width == 0 {
        return Ok(());
    }

    let val_bytes = usize::from(width.div_ceil(8));
    let mut i = 0usize;
    let n = values.len();

    while i < n {
        let v = *values.get(i).ok_or(ColumnarError::Malformed)?;
        let mut run = 1usize;
        while i + run < n && values.get(i + run) == Some(&v) {
            run += 1;
        }

        if run >= 8 || (i + run == n && run >= 4) {
            put_varint_u64((run as u64) << 1, out)?;
            let raw = v.to_le_bytes();
            let slice = raw.get(..val_bytes).ok_or(ColumnarError::Malformed)?;
            let _ = out.put_slice(slice).map_err(|_| ColumnarError::Capacity)?;
            i += run;
            continue;
        }

        let lit_start = i;
        while i < n {
            if let Some(&cur) = values.get(i) {
                let mut look = 1usize;
                while look < 8 && i + look < n && values.get(i + look) == Some(&cur) {
                    look += 1;
                }

                if look >= 8 {
                    break;
                }
            }

            i += 1;
        }

        let lit_len = i - lit_start;
        invariant!(lit_len >= 1);
        put_varint_u64(((lit_len as u64) << 1) | 1, out)?;
        let slice = values.get(lit_start..i).ok_or(ColumnarError::Malformed)?;
        let _ = bitpack_encode_u64(slice, width, out)?;
    }

    Ok(())
}

/// Decodes a stream produced by [`rle_bitpack_encode_u64`] into `out`.
///
/// Returns `(values_decoded, bytes_consumed)`.
pub fn rle_bitpack_decode_u64(
    src: &[u8],
    out: &mut [u64],
) -> Result<(usize, usize), ColumnarError> {
    let mut r = ByteReader::new(src);
    let count_u64 = read_varint_u64(&mut r)?;
    let count = usize::try_from(count_u64).map_err(|_| ColumnarError::Malformed)?;
    if count > out.len() {
        return Err(ColumnarError::Capacity);
    }

    let width = r.read_u8().ok_or(ColumnarError::UnexpectedEof)?;
    if width > 64 {
        return Err(ColumnarError::InvalidBitWidth);
    }

    if count == 0 {
        return Ok((0, src.len() - r.remaining()));
    }

    if width == 0 {
        if let Some(dst) = out.get_mut(..count) {
            dst.fill(0);
        }

        return Ok((count, src.len() - r.remaining()));
    }

    let val_bytes = usize::from(width.div_ceil(8));
    let max_val = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };

    let mut written = 0usize;
    while written < count {
        let hdr = read_varint_u64(&mut r)?;
        let run_len = usize::try_from(hdr >> 1).map_err(|_| ColumnarError::Malformed)?;
        if run_len == 0 || written + run_len > count {
            return Err(ColumnarError::Malformed);
        }

        let dst = out
            .get_mut(written..written + run_len)
            .ok_or(ColumnarError::Malformed)?;
        if (hdr & 1) == 0 {
            let raw = r
                .read_exact(val_bytes)
                .ok_or(ColumnarError::UnexpectedEof)?;
            let mut le = [0u8; 8];
            if let Some(prefix) = le.get_mut(..val_bytes) {
                prefix.copy_from_slice(raw);
            }

            let val = u64::from_le_bytes(le);
            if val > max_val {
                return Err(ColumnarError::Malformed);
            }

            dst.fill(val);
        } else {
            let payload_len =
                bitpack_encoded_len(run_len, width).ok_or(ColumnarError::Malformed)?;
            let payload = r
                .read_exact(payload_len)
                .ok_or(ColumnarError::UnexpectedEof)?;
            let _ = bitpack_decode_u64(payload, width, dst)?;
        }

        written += run_len;
    }

    Ok((count, src.len() - r.remaining()))
}
