//! Arbitrary-width (0..=64-bit) LSB and MSB bit-stream reader and writer (`#![forbid(unsafe_code)]`).
//!
//! Uses a 64-bit bit-buffer accumulator for branch-minimal bulk refill/flush without heap
//! allocations or panics.

use carbyne_sys::invariant;

use crate::ByteBuf;

/// Bit ordering within each byte of a bitstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitOrder {
    /// Least-significant bit first (Deflate, Zstd, `BitPack`, Parquet).
    Lsb,

    /// Most-significant bit first (HPACK Huffman, network headers).
    Msb,
}

/// Error returned by [`BitReader`] and [`BitWriter`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitError {
    /// Requested more bits or bytes than remain in the input slice.
    UnexpectedEof,

    /// Requested a bit width greater than 64.
    InvalidWidth,

    /// Destination [`ByteBuf`] lacks capacity for the encoded bytes.
    Capacity,
}

impl core::fmt::Display for BitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of bitstream"),
            Self::InvalidWidth => f.write_str("invalid bit width (> 64)"),
            Self::Capacity => f.write_str("destination ByteBuf lacks capacity"),
        }
    }
}

impl core::error::Error for BitError {}

/// Zero-copy, bounds-checked bit cursor over an immutable byte slice.
#[derive(Debug, Clone, Copy)]
pub struct BitReader<'a> {
    buf: &'a [u8],

    /// Next unread byte index in `buf`.
    byte_pos: usize,

    /// Buffered bits:
    /// - `BitOrder::Lsb`: valid bits live in `[0..bits_in_acc)`, upper bits are `0`.
    /// - `BitOrder::Msb`: valid bits live in `[64 - bits_in_acc..64)`, lower bits are `0`.
    acc: u64,

    bits_in_acc: u32,
    order: BitOrder,
}

impl<'a> BitReader<'a> {
    /// Creates a new bit reader with explicit [`BitOrder`].
    #[must_use]
    #[inline]
    pub const fn new(buf: &'a [u8], order: BitOrder) -> Self {
        Self {
            buf,
            byte_pos: 0,
            acc: 0,
            bits_in_acc: 0,
            order,
        }
    }

    /// Creates a new LSB-first bit reader.
    #[must_use]
    #[inline]
    pub const fn new_lsb(buf: &'a [u8]) -> Self {
        Self::new(buf, BitOrder::Lsb)
    }

    /// Creates a new MSB-first bit reader.
    #[must_use]
    #[inline]
    pub const fn new_msb(buf: &'a [u8]) -> Self {
        Self::new(buf, BitOrder::Msb)
    }

    /// Returns the bit ordering of this reader.
    #[must_use]
    #[inline]
    pub const fn order(&self) -> BitOrder {
        self.order
    }

    /// Total number of unread bits remaining in the stream.
    #[must_use]
    #[inline]
    pub const fn bits_remaining(&self) -> usize {
        self.buf
            .len()
            .saturating_sub(self.byte_pos)
            .saturating_mul(8)
            .saturating_add(self.bits_in_acc as usize)
    }

    /// Current bit offset from the start of the input slice.
    #[must_use]
    #[inline]
    pub const fn bit_position(&self) -> usize {
        self.byte_pos
            .saturating_mul(8)
            .saturating_sub(self.bits_in_acc as usize)
    }

    /// Returns `true` if no unread bits remain.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bits_in_acc == 0 && self.byte_pos >= self.buf.len()
    }

    /// Returns `true` if the cursor is currently on a byte boundary.
    #[must_use]
    #[inline]
    pub const fn is_byte_aligned(&self) -> bool {
        self.bits_in_acc.trailing_zeros() >= 3
    }

    /// Refills `acc` up to at least 57 bits (or EOF) using a fast 8-byte load when available.
    #[inline]
    fn refill(&mut self) {
        if self.bits_in_acc > 56 {
            return;
        }

        let rem = self.buf.get(self.byte_pos..).unwrap_or(&[]);
        if let Some(chunk) = rem.first_chunk::<8>() {
            let consume_u32 = (64 - self.bits_in_acc) >> 3;
            let consume = consume_u32 as usize;
            let shift_bits = consume_u32 * 8;

            match self.order {
                BitOrder::Lsb => {
                    let word = u64::from_le_bytes(*chunk);
                    let mask = u64::MAX >> (64 - shift_bits);
                    self.acc |= (word & mask) << self.bits_in_acc;
                }
                BitOrder::Msb => {
                    let word = u64::from_be_bytes(*chunk);
                    let mask = u64::MAX << (64 - shift_bits);
                    self.acc |= (word & mask) >> self.bits_in_acc;
                }
            }

            self.byte_pos += consume;
            self.bits_in_acc += shift_bits;
        } else {
            self.refill_tail();
        }

        invariant!(self.bits_in_acc <= 64);
        invariant!(self.byte_pos <= self.buf.len());
    }

    #[cold]
    fn refill_tail(&mut self) {
        while self.bits_in_acc <= 56 {
            let Some(&b) = self.buf.get(self.byte_pos) else {
                break;
            };

            self.byte_pos += 1;
            match self.order {
                BitOrder::Lsb => {
                    self.acc |= u64::from(b) << self.bits_in_acc;
                }
                BitOrder::Msb => {
                    self.acc |= u64::from(b) << (56 - self.bits_in_acc);
                }
            }

            self.bits_in_acc += 8;
        }
    }

    /// Extracts `n` bits (`1..=64`) assuming `self.bits_in_acc >= n`.
    #[inline]
    fn take_from_acc(&mut self, n: u32) -> u64 {
        invariant!(n >= 1 && n <= self.bits_in_acc);
        let val = match self.order {
            BitOrder::Lsb => {
                let v = if n == 64 {
                    self.acc
                } else {
                    self.acc & ((1u64 << n) - 1)
                };

                self.acc = if n == 64 { 0 } else { self.acc >> n };
                v
            }
            BitOrder::Msb => {
                let v = self.acc >> (64 - n);
                self.acc = if n == 64 { 0 } else { self.acc << n };
                v
            }
        };

        self.bits_in_acc -= n;
        val
    }

    /// Reads a single bit.
    #[inline]
    pub fn read_bit(&mut self) -> Result<bool, BitError> {
        if self.bits_in_acc == 0 {
            self.refill();
            if self.bits_in_acc == 0 {
                return Err(BitError::UnexpectedEof);
            }
        }

        Ok(self.take_from_acc(1) != 0)
    }

    /// Reads `n` bits (`0..=64`) into the low `n` bits of a `u64`.
    #[inline]
    pub fn read_bits(&mut self, n: u32) -> Result<u64, BitError> {
        if n == 0 {
            return Ok(0);
        }

        if n > 64 {
            return Err(BitError::InvalidWidth);
        }

        if self.bits_in_acc >= n {
            return Ok(self.take_from_acc(n));
        }

        self.refill();
        if self.bits_in_acc >= n {
            return Ok(self.take_from_acc(n));
        }

        if self.bits_remaining() < n as usize {
            return Err(BitError::UnexpectedEof);
        }

        // Only reachable when `n` is 57..=64 and `bits_in_acc` is 57..n.
        self.read_bits_split(n)
    }

    #[cold]
    fn read_bits_split(&mut self, n: u32) -> Result<u64, BitError> {
        let first_n = self.bits_in_acc;
        invariant!(first_n > 0 && first_n < n);
        let rest_n = n - first_n;
        let first = self.take_from_acc(first_n);
        self.refill();
        if self.bits_in_acc < rest_n {
            return Err(BitError::UnexpectedEof);
        }

        let rest = self.take_from_acc(rest_n);
        let combined = match self.order {
            BitOrder::Lsb => first | (rest << first_n),
            BitOrder::Msb => (first << rest_n) | rest,
        };

        Ok(combined)
    }

    /// Peeks `n` bits (`0..=64`) without advancing the cursor.
    #[inline]
    pub fn peek_bits(&mut self, n: u32) -> Result<u64, BitError> {
        if n == 0 {
            return Ok(0);
        }

        if n > 64 {
            return Err(BitError::InvalidWidth);
        }

        if self.bits_in_acc < n {
            self.refill();
        }

        if self.bits_in_acc >= n {
            let val = match self.order {
                BitOrder::Lsb => {
                    if n == 64 {
                        self.acc
                    } else {
                        self.acc & ((1u64 << n) - 1)
                    }
                }
                BitOrder::Msb => self.acc >> (64 - n),
            };

            return Ok(val);
        }

        let mut clone = *self;
        clone.read_bits(n)
    }

    /// Skips `n` bits forward, returning `Err(BitError::UnexpectedEof)` without modifying
    /// the cursor if fewer than `n` bits remain.
    pub fn skip_bits(&mut self, n: usize) -> Result<(), BitError> {
        if n == 0 {
            return Ok(());
        }

        if n > self.bits_remaining() {
            return Err(BitError::UnexpectedEof);
        }

        let in_acc = self.bits_in_acc as usize;
        if n <= in_acc {
            #[allow(clippy::cast_possible_truncation)]
            let _ = self.take_from_acc(n as u32);
            return Ok(());
        }

        let rem_bits = n - in_acc;
        self.acc = 0;
        self.bits_in_acc = 0;
        let skip_bytes = rem_bits >> 3;
        #[allow(clippy::cast_possible_truncation)]
        let tail_bits = (rem_bits & 7) as u32;
        self.byte_pos += skip_bytes;
        invariant!(self.byte_pos <= self.buf.len());

        if tail_bits > 0 {
            self.refill();
            let _ = self.take_from_acc(tail_bits);
        }

        Ok(())
    }

    /// Discards `0..7` bits to advance to the next byte boundary, returning the discarded bits.
    #[inline]
    pub fn align_to_byte(&mut self) -> u8 {
        let rem = self.bits_in_acc & 7;
        if rem == 0 {
            return 0;
        }

        #[allow(clippy::cast_possible_truncation)]
        {
            self.take_from_acc(rem) as u8
        }
    }

    /// Aligns to the next byte boundary and returns the remaining unread byte slice zero-copy.
    #[must_use]
    #[inline]
    pub fn into_aligned_slice(mut self) -> &'a [u8] {
        let _ = self.align_to_byte();
        let buffered_bytes = (self.bits_in_acc >> 3) as usize;
        let start = self.byte_pos - buffered_bytes;
        self.buf.get(start..).unwrap_or(&[])
    }

    /// Aligns to the next byte boundary and reads `n` bytes zero-copy from the underlying slice.
    pub fn read_aligned_bytes(&mut self, n: usize) -> Result<&'a [u8], BitError> {
        let _ = self.align_to_byte();
        let buffered_bytes = (self.bits_in_acc >> 3) as usize;
        invariant!(buffered_bytes <= self.byte_pos);
        let start = self.byte_pos - buffered_bytes;
        let end = start.checked_add(n).ok_or(BitError::UnexpectedEof)?;
        let slice = self.buf.get(start..end).ok_or(BitError::UnexpectedEof)?;
        self.acc = 0;
        self.bits_in_acc = 0;
        self.byte_pos = end;
        Ok(slice)
    }
}

/// Zero-allocation bit writer streaming into a caller-supplied [`ByteBuf`].
#[derive(Debug)]
pub struct BitWriter<'a, 'b> {
    out: &'a mut ByteBuf<'b>,
    start_len: usize,

    /// Buffered bits (`bits_in_acc < 64`):
    /// - `BitOrder::Lsb`: valid bits live in `[0..bits_in_acc)`, upper bits are `0`.
    /// - `BitOrder::Msb`: valid bits live in `[64 - bits_in_acc..64)`, lower bits are `0`.
    acc: u64,

    bits_in_acc: u32,
    order: BitOrder,
}

impl<'a, 'b> BitWriter<'a, 'b> {
    /// Creates a new bit writer with explicit [`BitOrder`].
    #[must_use]
    #[inline]
    pub const fn new(out: &'a mut ByteBuf<'b>, order: BitOrder) -> Self {
        let start_len = out.len();
        Self {
            out,
            start_len,
            acc: 0,
            bits_in_acc: 0,
            order,
        }
    }

    /// Creates a new LSB-first bit writer.
    #[must_use]
    #[inline]
    pub const fn new_lsb(out: &'a mut ByteBuf<'b>) -> Self {
        Self::new(out, BitOrder::Lsb)
    }

    /// Creates a new MSB-first bit writer.
    #[must_use]
    #[inline]
    pub const fn new_msb(out: &'a mut ByteBuf<'b>) -> Self {
        Self::new(out, BitOrder::Msb)
    }

    /// Returns the bit ordering of this writer.
    #[must_use]
    #[inline]
    pub const fn order(&self) -> BitOrder {
        self.order
    }

    /// Total number of bits written so far (flushed + buffered).
    #[must_use]
    #[inline]
    pub const fn bits_written(&self) -> usize {
        self.out
            .len()
            .saturating_sub(self.start_len)
            .saturating_mul(8)
            .saturating_add(self.bits_in_acc as usize)
    }

    /// Writes a single bit.
    #[inline]
    pub fn write_bit(&mut self, bit: bool) -> Result<(), BitError> {
        self.write_bits(u64::from(bit), 1)
    }

    /// Writes the low `n` bits (`0..=64`) of `value`.
    #[inline]
    pub fn write_bits(&mut self, value: u64, n: u32) -> Result<(), BitError> {
        if n == 0 {
            return Ok(());
        }

        if n > 64 {
            return Err(BitError::InvalidWidth);
        }

        invariant!(self.bits_in_acc < 64);

        let v = if n == 64 {
            value
        } else {
            value & ((1u64 << n) - 1)
        };

        let space = 64 - self.bits_in_acc;

        match self.order {
            BitOrder::Lsb => {
                if n < space {
                    self.acc |= v << self.bits_in_acc;
                    self.bits_in_acc += n;
                } else {
                    let word = self.acc | (v << self.bits_in_acc);
                    self.out.put_u64_le(word).map_err(|_| BitError::Capacity)?;
                    let rem = n - space;
                    self.acc = if rem == 0 { 0 } else { v >> space };
                    self.bits_in_acc = rem;
                }
            }
            BitOrder::Msb => {
                if n < space {
                    self.acc |= v << (space - n);
                    self.bits_in_acc += n;
                } else {
                    let rem = n - space;
                    let word = self.acc | (v >> rem);
                    self.out.put_u64_be(word).map_err(|_| BitError::Capacity)?;
                    self.acc = if rem == 0 { 0 } else { v << (64 - rem) };
                    self.bits_in_acc = rem;
                }
            }
        }

        invariant!(self.bits_in_acc < 64);
        Ok(())
    }

    /// Flushes all complete bytes currently buffered in the accumulator to `out`.
    #[inline]
    pub fn flush_bytes(&mut self) -> Result<(), BitError> {
        let full_bytes_u32 = self.bits_in_acc >> 3;
        let full_bytes = full_bytes_u32 as usize;
        if full_bytes == 0 {
            return Ok(());
        }

        if self.out.remaining() < full_bytes {
            return Err(BitError::Capacity);
        }

        let bytes = match self.order {
            BitOrder::Lsb => self.acc.to_le_bytes(),
            BitOrder::Msb => self.acc.to_be_bytes(),
        };

        if let Some(slice) = bytes.get(..full_bytes) {
            let _ = self.out.put_slice(slice).map_err(|_| BitError::Capacity)?;
        }

        let shift = full_bytes_u32 * 8;
        match self.order {
            BitOrder::Lsb => self.acc >>= shift,
            BitOrder::Msb => self.acc <<= shift,
        }

        self.bits_in_acc -= shift;
        invariant!(self.bits_in_acc < 8);
        Ok(())
    }

    /// Pads `0..7` bits with either `0` (`pad_ones = false`) or `1` (`pad_ones = true`) to reach
    /// a byte boundary and flushes all buffered bytes.
    pub fn align_to_byte(&mut self, pad_ones: bool) -> Result<(), BitError> {
        let rem = self.bits_in_acc & 7;
        if rem > 0 {
            let pad = 8 - rem;
            let fill = if pad_ones { (1u64 << pad) - 1 } else { 0 };
            self.write_bits(fill, pad)?;
        }

        self.flush_bytes()
    }

    /// Aligns to the next byte boundary (zero-padded) and appends `bytes` directly to `out`.
    pub fn write_aligned_bytes(&mut self, bytes: &[u8]) -> Result<(), BitError> {
        self.align_to_byte(false)?;
        let _ = self.out.put_slice(bytes).map_err(|_| BitError::Capacity)?;
        Ok(())
    }

    /// Flushes all remaining bits, padding any final partial byte with `0` bits, and returns
    /// the total number of bytes written since construction.
    #[inline]
    pub fn finish_zero_padded(mut self) -> Result<usize, BitError> {
        let bytes_needed = self.bits_in_acc.div_ceil(8) as usize;
        if self.out.remaining() < bytes_needed {
            return Err(BitError::Capacity);
        }

        self.align_to_byte(false)?;
        Ok(self.out.len() - self.start_len)
    }

    /// Flushes all remaining bits, padding any final partial byte with `1` bits (e.g. HPACK EOS),
    /// and returns the total number of bytes written since construction.
    #[inline]
    pub fn finish_one_padded(mut self) -> Result<usize, BitError> {
        let bytes_needed = self.bits_in_acc.div_ceil(8) as usize;
        if self.out.remaining() < bytes_needed {
            return Err(BitError::Capacity);
        }

        self.align_to_byte(true)?;
        Ok(self.out.len() - self.start_len)
    }
}
