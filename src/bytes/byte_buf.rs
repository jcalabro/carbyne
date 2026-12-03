use core::ffi::CStr;
use core::fmt;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};

use crate::alloc::{AllocError, Arena};
use crate::collections::{CapError, FixedVec};
use crate::mem::find_byte;

const DEC_PAIR_LUT: &[u8; 200] = b"0001020304050607080910111213141516171819\
    2021222324252627282930313233343536373839\
    4041424344454647484950515253545556575859\
    6061626364656667686970717273747576777879\
    8081828384858687888990919293949596979899";

const HEX_LOWER_LUT: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER_LUT: &[u8; 16] = b"0123456789ABCDEF";

/// Error returned by [`ByteBuf::put_cstr_from_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CStrError {
    /// Input contained an interior NUL (`0x00`) byte.
    InteriorNul,
    /// Remaining buffer capacity cannot hold `bytes.len() + 1`.
    CapacityExceeded,
}

/// Bounded byte builder backed by an [`Arena`], [`crate::alloc::Scratch`], or stack slice.
///
/// Provides explicit endian wire encoders, fast LUT ASCII integer formatters, and zero-heap
/// NUL-terminated syscall path construction without `core::fmt` vtables.
pub struct ByteBuf<'a> {
    inner: FixedVec<'a, u8>,
}

impl fmt::Debug for ByteBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByteBuf")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl<'a> ByteBuf<'a> {
    #[must_use]
    #[inline]
    pub const fn from_uninit_slice(buf: &'a mut [MaybeUninit<u8>]) -> Self {
        Self {
            inner: FixedVec::from_uninit_slice(buf),
        }
    }

    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize) -> Result<Self, AllocError> {
        Ok(Self {
            inner: FixedVec::new_in(arena, capacity)?,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.inner.remaining()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.inner.is_full()
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8] {
        self.inner.as_slice()
    }

    #[must_use]
    #[inline]
    pub const fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.inner.as_mut_slice()
    }

    #[must_use]
    #[inline]
    pub const fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        self.inner.spare_capacity_mut()
    }

    #[inline]
    pub fn truncate(&mut self, new_len: usize) {
        self.inner.truncate(new_len);
    }

    #[inline]
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    #[must_use]
    #[inline]
    pub fn into_slice(self) -> &'a mut [u8] {
        self.inner.into_slice()
    }

    /// Appends as many bytes from `src` as fit, returning the count written.
    #[inline]
    pub fn put_slice_partial(&mut self, src: &[u8]) -> usize {
        self.inner.extend_copied(src)
    }

    /// All-or-nothing append of `src`.
    #[inline]
    pub const fn put_slice(&mut self, src: &[u8]) -> Result<&mut [u8], CapError> {
        self.inner.try_extend_copied(src)
    }

    /// All-or-nothing append of `count` zero bytes.
    #[inline]
    pub const fn put_zeroes(&mut self, count: usize) -> Result<&mut [u8], CapError> {
        self.inner.try_extend_zeroed(count)
    }

    #[inline]
    pub fn put_u8(&mut self, v: u8) -> Result<(), CapError> {
        self.inner.try_push(v).map(|_| ()).map_err(|_| CapError)
    }

    #[inline]
    pub fn put_i8(&mut self, v: i8) -> Result<(), CapError> {
        self.put_u8(v.cast_unsigned())
    }

    #[inline]
    pub fn put_u16_le(&mut self, v: u16) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_le_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_u16_be(&mut self, v: u16) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_be_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_i16_le(&mut self, v: i16) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_le_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_i16_be(&mut self, v: i16) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_be_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_u32_le(&mut self, v: u32) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_le_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_u32_be(&mut self, v: u32) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_be_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_i32_le(&mut self, v: i32) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_le_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_i32_be(&mut self, v: i32) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_be_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_u64_le(&mut self, v: u64) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_le_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_u64_be(&mut self, v: u64) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_be_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_i64_le(&mut self, v: i64) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_le_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_i64_be(&mut self, v: i64) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_be_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_u128_le(&mut self, v: u128) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_le_bytes())?;
        Ok(())
    }

    #[inline]
    pub fn put_u128_be(&mut self, v: u128) -> Result<(), CapError> {
        let _ = self.put_slice(&v.to_be_bytes())?;
        Ok(())
    }

    /// Formats `v` as base-10 ASCII digits using a 100-pair lookup table.
    #[inline]
    pub fn put_dec_u64(&mut self, v: u64) -> Result<&[u8], CapError> {
        let mut tmp = [0u8; 20];
        let start = format_dec_u64(&mut tmp, v);
        let digits = tmp.get(start..).unwrap_or(&[]);
        self.put_slice(digits).map(|s| &*s)
    }

    /// Formats signed `v` as base-10 ASCII digits.
    #[inline]
    pub fn put_dec_i64(&mut self, v: i64) -> Result<&[u8], CapError> {
        let mut tmp = [0u8; 21];
        let neg = v < 0;
        let mag = v.unsigned_abs();
        let mut start = format_dec_u64_into_tail(&mut tmp, mag);
        if neg {
            start -= 1;
            if let Some(slot) = tmp.get_mut(start) {
                *slot = b'-';
            }
        }
        let digits = tmp.get(start..).unwrap_or(&[]);
        self.put_slice(digits).map(|s| &*s)
    }

    /// Formats `v` as lowercase hexadecimal ASCII digits (no `0x` prefix).
    #[inline]
    pub fn put_hex_u64(&mut self, v: u64) -> Result<&[u8], CapError> {
        self.put_hex_u64_with_lut(v, HEX_LOWER_LUT)
    }

    /// Formats `v` as uppercase hexadecimal ASCII digits (no `0x` prefix).
    #[inline]
    pub fn put_hex_upper_u64(&mut self, v: u64) -> Result<&[u8], CapError> {
        self.put_hex_u64_with_lut(v, HEX_UPPER_LUT)
    }

    #[inline]
    fn put_hex_u64_with_lut(&mut self, mut v: u64, lut: &[u8; 16]) -> Result<&[u8], CapError> {
        if v == 0 {
            return self.put_slice(b"0").map(|s| &*s);
        }
        let mut tmp = [0u8; 16];
        let mut idx = 16usize;
        while v != 0 {
            idx -= 1;
            let nib = (v & 0x0f) as usize;
            if let (Some(dst), Some(&ch)) = (tmp.get_mut(idx), lut.get(nib)) {
                *dst = ch;
            }
            v >>= 4;
        }
        let digits = tmp.get(idx..).unwrap_or(&[]);
        self.put_slice(digits).map(|s| &*s)
    }

    /// Validates that `bytes` contains no interior NUL via SIMD scan, appends `bytes` plus a
    /// trailing `0x00`, and returns the resulting `&CStr`.
    #[inline]
    pub fn put_cstr_from_bytes(&mut self, bytes: &[u8]) -> Result<&CStr, CStrError> {
        if find_byte(bytes, 0).is_some() {
            return Err(CStrError::InteriorNul);
        }
        let needed = bytes
            .len()
            .checked_add(1)
            .ok_or(CStrError::CapacityExceeded)?;
        if needed > self.remaining() {
            return Err(CStrError::CapacityExceeded);
        }

        let start = self.len();
        let _ = self
            .put_slice(bytes)
            .map_err(|_| CStrError::CapacityExceeded)?;
        self.put_u8(0).map_err(|_| CStrError::CapacityExceeded)?;
        let raw = self.as_bytes().get(start..).unwrap_or(&[]);
        CStr::from_bytes_with_nul(raw).map_err(|_| CStrError::InteriorNul)
    }
}

#[inline]
fn format_dec_u64(buf: &mut [u8; 20], v: u64) -> usize {
    format_dec_u64_slice(buf, v)
}

#[inline]
fn format_dec_u64_into_tail(buf: &mut [u8; 21], v: u64) -> usize {
    format_dec_u64_slice(buf, v)
}

#[inline]
fn format_dec_u64_slice(buf: &mut [u8], mut v: u64) -> usize {
    let mut idx = buf.len();
    // Process 4 digits per 64-bit division to halve the serial division chain.
    while v >= 10_000 {
        let block = (v % 10_000) as usize;
        v /= 10_000;
        let hi = (block / 100) * 2;
        let lo = (block % 100) * 2;
        idx -= 4;
        if let (Some(dst), Some(p_hi), Some(p_lo)) = (
            buf.get_mut(idx..idx + 4),
            DEC_PAIR_LUT.get(hi..hi + 2),
            DEC_PAIR_LUT.get(lo..lo + 2),
        ) {
            let (d0, d1) = dst.split_at_mut(2);
            d0.copy_from_slice(p_hi);
            d1.copy_from_slice(p_lo);
        }
    }
    #[allow(clippy::cast_possible_truncation)]
    let mut rem32 = v as usize;
    if rem32 >= 100 {
        let lo = (rem32 % 100) * 2;
        rem32 /= 100;
        idx -= 2;
        if let (Some(dst), Some(pair)) = (buf.get_mut(idx..idx + 2), DEC_PAIR_LUT.get(lo..lo + 2)) {
            dst.copy_from_slice(pair);
        }
    }
    if rem32 >= 10 {
        let pair_off = rem32 * 2;
        idx -= 2;
        if let (Some(dst), Some(pair)) = (
            buf.get_mut(idx..idx + 2),
            DEC_PAIR_LUT.get(pair_off..pair_off + 2),
        ) {
            dst.copy_from_slice(pair);
        }
    } else {
        idx -= 1;
        if let Some(dst) = buf.get_mut(idx) {
            #[allow(clippy::cast_possible_truncation)]
            {
                *dst = b'0' + (rem32 as u8);
            }
        }
    }
    idx
}

impl Deref for ByteBuf<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl DerefMut for ByteBuf<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_bytes()
    }
}

impl AsRef<[u8]> for ByteBuf<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsMut<[u8]> for ByteBuf<'_> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_bytes()
    }
}

impl<U: AsRef<[u8]> + ?Sized> PartialEq<U> for ByteBuf<'_> {
    #[inline]
    fn eq(&self, other: &U) -> bool {
        self.as_bytes() == other.as_ref()
    }
}

impl Eq for ByteBuf<'_> {}

impl fmt::Write for ByteBuf<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.put_slice(s.as_bytes())
            .map(|_| ())
            .map_err(|_| fmt::Error)
    }
}
