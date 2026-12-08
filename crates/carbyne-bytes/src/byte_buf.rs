use core::borrow::{Borrow, BorrowMut};
use core::cmp::Ordering;
use core::ffi::CStr;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{CapError, FixedVec};
use carbyne_sys::mem::find_byte;

#[allow(clippy::redundant_pub_crate)]
pub const DEC_PAIR_LUT: &[u8; 200] = b"0001020304050607080910111213141516171819\
    2021222324252627282930313233343536373839\
    4041424344454647484950515253545556575859\
    6061626364656667686970717273747576777879\
    8081828384858687888990919293949596979899";

const POW10_U64: [u64; 20] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
];

#[allow(clippy::redundant_pub_crate)]
pub const HEX_LOWER_LUT: &[u8; 16] = b"0123456789abcdef";

const HEX_UPPER_LUT: &[u8; 16] = b"0123456789ABCDEF";

/// Error returned by [`ByteBuf::put_cstr_from_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CStrError {
    /// Input contained an interior NUL (`0x00`) byte.
    InteriorNul,

    /// Remaining buffer capacity cannot hold `bytes.len() + 1`.
    CapacityExceeded,
}

impl fmt::Display for CStrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InteriorNul => f.write_str("string contains interior NUL byte"),
            Self::CapacityExceeded => {
                f.write_str("buffer capacity exceeded for NUL-terminated string")
            }
        }
    }
}

impl core::error::Error for CStrError {}

/// Bounded byte builder backed by an [`Arena`], [`carbyne_alloc::Scratch`], or stack slice.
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

    /// Sets the initialized length after writing directly into [`Self::spare_capacity_mut`].
    ///
    /// # Safety
    ///
    /// `new_len` must be `<= self.capacity()`, and every byte in `0..new_len` must be initialized.
    #[inline]
    #[allow(unsafe_code)]
    pub unsafe fn set_len(&mut self, new_len: usize) {
        // SAFETY: Caller upholds `new_len <= self.capacity()` and initialized `0..new_len`.
        unsafe {
            self.inner.set_len(new_len);
        }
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
    #[allow(unsafe_code)]
    pub fn put_slice(&mut self, src: &[u8]) -> Result<&mut [u8], CapError> {
        let n = src.len();
        let start = self.len();
        let Some(dst) = self.spare_capacity_mut().get_mut(..n) else {
            return Err(CapError);
        };

        let _ = carbyne_sys::mem::copy_bytes_to_uninit(dst, src);
        // SAFETY: `copy_bytes_to_uninit` initialized all `n` bytes of `dst`.
        unsafe {
            self.set_len(start.wrapping_add(n));
        }

        Ok(self.as_mut_bytes().split_at_mut(start).1)
    }

    /// All-or-nothing append of a fixed-size byte array `bytes` via single immediate store.
    #[inline]
    pub const fn put_array<const N: usize>(
        &mut self,
        bytes: [u8; N],
    ) -> Result<&mut [u8; N], CapError> {
        self.inner.try_extend_array(bytes)
    }

    /// Invokes `f` with a safe forward-only [`UninitWriter`] over `self.spare_capacity_mut()` and
    /// commits the written byte count on `Ok(())`, leaving `self.len()` unchanged on `Err`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn write_uninit<E, F>(&mut self, f: F) -> Result<usize, E>
    where
        F: FnOnce(&mut UninitWriter<'_>) -> Result<(), E>,
    {
        let start = self.len();
        let cap = self.remaining();
        let mut writer = UninitWriter {
            rem: self.spare_capacity_mut(),
            cap,
        };

        f(&mut writer)?;
        let written = writer.written();
        // SAFETY: `UninitWriter` only shrinks `rem` from the front as each byte is initialized,
        // so `0..written` in `spare_capacity_mut` is guaranteed initialized and `written <= cap`.
        unsafe {
            self.set_len(start.wrapping_add(written));
        }

        Ok(written)
    }

    /// All-or-nothing append of `len` bytes copied from `self[self.len() - dist..]` (LZ77 match).
    ///
    /// Supports overlapping runs (`dist < len`) directly in-place with zero `unsafe`.
    #[inline]
    pub fn try_extend_from_within(&mut self, dist: usize, len: usize) -> Result<(), CapError> {
        self.inner.try_extend_from_within(dist, len)
    }

    /// All-or-nothing append of `count` zero bytes.
    #[inline]
    pub fn put_zeroes(&mut self, count: usize) -> Result<&mut [u8], CapError> {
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
    pub const fn put_u16_le(&mut self, v: u16) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_le_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_u16_be(&mut self, v: u16) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_be_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_i16_le(&mut self, v: i16) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_le_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_i16_be(&mut self, v: i16) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_be_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_u32_le(&mut self, v: u32) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_le_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_u32_be(&mut self, v: u32) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_be_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_i32_le(&mut self, v: i32) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_le_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_i32_be(&mut self, v: i32) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_be_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_u64_le(&mut self, v: u64) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_le_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_u64_be(&mut self, v: u64) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_be_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_i64_le(&mut self, v: i64) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_le_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_i64_be(&mut self, v: i64) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_be_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_u128_le(&mut self, v: u128) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_le_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_u128_be(&mut self, v: u128) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_be_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_i128_le(&mut self, v: i128) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_le_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    #[inline]
    pub const fn put_i128_be(&mut self, v: i128) -> Result<(), CapError> {
        if self.inner.try_extend_array(v.to_be_bytes()).is_ok() {
            Ok(())
        } else {
            Err(CapError)
        }
    }

    /// Formats `v` as base-10 ASCII digits directly in-place using a 100-pair lookup table.
    #[inline]
    #[allow(unsafe_code)]
    pub fn put_dec_u64(&mut self, v: u64) -> Result<&[u8], CapError> {
        let len = decimal_len_u64(v);
        let start = self.len();
        let Some(dst) = self.spare_capacity_mut().get_mut(..len) else {
            return Err(CapError);
        };

        format_dec_u64_exact(dst, v);
        // SAFETY: `format_dec_u64_exact` initialized all `len` bytes of `dst`.
        unsafe {
            self.set_len(start.wrapping_add(len));
        }

        Ok(self.as_bytes().split_at(start).1)
    }

    /// Formats signed `v` as base-10 ASCII digits directly in-place.
    #[inline]
    #[allow(unsafe_code)]
    pub fn put_dec_i64(&mut self, v: i64) -> Result<&[u8], CapError> {
        let neg = v < 0;
        let mag = v.unsigned_abs();
        let digits_len = decimal_len_u64(mag);
        let sign_len = usize::from(neg);
        let total_len = digits_len.wrapping_add(sign_len);
        let start = self.len();
        let Some(dst) = self.spare_capacity_mut().get_mut(..total_len) else {
            return Err(CapError);
        };

        let digits_dst = if neg {
            let Some((sign, rest)) = dst.split_first_mut() else {
                return Err(CapError);
            };

            let _ = sign.write(b'-');
            rest
        } else {
            dst
        };

        format_dec_u64_exact(digits_dst, mag);
        // SAFETY: Both sign byte (if negative) and all `digits_len` bytes were initialized above.
        unsafe {
            self.set_len(start.wrapping_add(total_len));
        }

        Ok(self.as_bytes().split_at(start).1)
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
    #[allow(unsafe_code)]
    fn put_hex_u64_with_lut(&mut self, mut v: u64, lut: &[u8; 16]) -> Result<&[u8], CapError> {
        let bits = 64usize.wrapping_sub((v | 1).leading_zeros() as usize);
        let len = bits.wrapping_add(3) >> 2;
        let start = self.len();
        let Some(dst) = self.spare_capacity_mut().get_mut(..len) else {
            return Err(CapError);
        };

        for slot in dst.iter_mut().rev() {
            let ch = lut.get((v & 0x0f) as usize).copied().unwrap_or(b'0');
            let _ = slot.write(ch);
            v >>= 4;
        }

        // SAFETY: Every element of `dst` (`len` bytes) was initialized in the loop above.
        unsafe {
            self.set_len(start.wrapping_add(len));
        }

        Ok(self.as_bytes().split_at(start).1)
    }

    /// Validates that `bytes` contains no interior NUL via SIMD scan, appends `bytes` plus a
    /// trailing `0x00`, and returns the resulting `&CStr`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn put_cstr_from_bytes(&mut self, bytes: &[u8]) -> Result<&CStr, CStrError> {
        if find_byte(bytes, 0).is_some() {
            return Err(CStrError::InteriorNul);
        }

        let start = self.len();
        let _ = self
            .write_uninit(|w| {
                w.put_slice(bytes)?;
                w.put_u8(0)
            })
            .map_err(|_| CStrError::CapacityExceeded)?;
        let raw = self.as_bytes().split_at(start).1;
        // SAFETY: `raw` ends with `0x00` and `find_byte` proved `bytes` has no interior NUL.
        Ok(unsafe { CStr::from_bytes_with_nul_unchecked(raw) })
    }
}

#[inline]
const fn decimal_len_u64(v: u64) -> usize {
    let v_or_1 = v | 1;
    let bits = 64u32.wrapping_sub(v_or_1.leading_zeros()) as usize;
    let t = bits.wrapping_mul(1233) >> 12;
    let thresh = POW10_U64.split_at(t).1.first().copied();

    let cmp = match thresh {
        Some(val) => v_or_1 >= val,
        None => false,
    };

    t.wrapping_add(cmp as usize)
}

/// Writes the exact `dst.len() == decimal_len_u64(v)` ASCII digits of `v` into `dst`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
fn format_dec_u64_exact(mut rem: &mut [MaybeUninit<u8>], mut v: u64) {
    let pairs = DEC_PAIR_LUT.as_chunks::<2>().0;

    // Process 4 digits per 64-bit division to halve the serial division chain.
    while v >= 10_000 {
        let block = (v % 10_000) as usize;
        v /= 10_000;
        if let (Some(&[a, b]), Some(&[c, d]), [before @ .., d0, d1, d2, d3]) =
            (pairs.get(block / 100), pairs.get(block % 100), rem)
        {
            let _ = d0.write(a);
            let _ = d1.write(b);
            let _ = d2.write(c);
            let _ = d3.write(d);
            rem = before;
        } else {
            return;
        }
    }

    let mut rem32 = v as usize;
    if rem32 >= 100 {
        let lo = rem32 % 100;
        rem32 /= 100;
        if let (Some(&[a, b]), [before @ .., d0, d1]) = (pairs.get(lo), rem) {
            let _ = d0.write(a);
            let _ = d1.write(b);
            rem = before;
        } else {
            return;
        }
    }

    if rem32 >= 10 {
        if let (Some(&[a, b]), [.., d0, d1]) = (pairs.get(rem32), rem) {
            let _ = d0.write(a);
            let _ = d1.write(b);
        }
    } else if let Some(slot) = rem.first_mut() {
        let _ = slot.write(b'0'.wrapping_add(rem32 as u8));
    }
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

impl Borrow<[u8]> for ByteBuf<'_> {
    #[inline]
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl BorrowMut<[u8]> for ByteBuf<'_> {
    #[inline]
    fn borrow_mut(&mut self) -> &mut [u8] {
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

impl PartialOrd for ByteBuf<'_> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ByteBuf<'_> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl Hash for ByteBuf<'_> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl fmt::Write for ByteBuf<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.put_slice(s.as_bytes())
            .map(|_| ())
            .map_err(|_| fmt::Error)
    }
}

/// Safe forward-only cursor that initializes `MaybeUninit<u8>` spare capacity without zero-filling.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub struct UninitWriter<'a> {
    rem: &'a mut [MaybeUninit<u8>],
    cap: usize,
}

impl<'a> UninitWriter<'a> {
    #[must_use]
    #[inline]
    pub const fn written(&self) -> usize {
        self.cap.wrapping_sub(self.rem.len())
    }

    #[inline]
    #[allow(clippy::mem_replace_with_default)]
    pub const fn take_rem(&mut self) -> &'a mut [MaybeUninit<u8>] {
        core::mem::replace(&mut self.rem, &mut [])
    }

    #[inline]
    pub const fn restore_rem(&mut self, rem: &'a mut [MaybeUninit<u8>]) {
        self.rem = rem;
    }

    #[inline]
    pub fn put_u8(&mut self, b: u8) -> Result<(), CapError> {
        let whole = core::mem::take(&mut self.rem);
        let Some((slot, rest)) = whole.split_first_mut() else {
            return Err(CapError);
        };

        let _ = slot.write(b);
        self.rem = rest;
        Ok(())
    }

    #[inline]
    pub fn put_array<const N: usize>(&mut self, arr: [u8; N]) -> Result<(), CapError> {
        if self.rem.len() < N {
            return Err(CapError);
        }

        let whole = core::mem::take(&mut self.rem);
        let (dst, rest) = whole.split_at_mut(N);
        let _ = dst.write_copy_of_slice(&arr);
        self.rem = rest;
        Ok(())
    }

    #[inline]
    pub fn put_slice(&mut self, src: &[u8]) -> Result<(), CapError> {
        let n = src.len();
        if self.rem.len() < n {
            return Err(CapError);
        }

        let whole = core::mem::take(&mut self.rem);
        let (dst, rest) = whole.split_at_mut(n);
        let _ = carbyne_sys::mem::copy_bytes_to_uninit(dst, src);
        self.rem = rest;
        Ok(())
    }
}

#[inline]
#[allow(clippy::redundant_pub_crate)]
pub const fn push_uninit_byte(
    rem: &mut [MaybeUninit<u8>],
    b: u8,
) -> Result<&mut [MaybeUninit<u8>], CapError> {
    let Some((slot, rest)) = rem.split_first_mut() else {
        return Err(CapError);
    };

    let _ = slot.write(b);
    Ok(rest)
}

#[inline]
#[allow(clippy::redundant_pub_crate)]
pub const fn push_uninit_array<const N: usize>(
    rem: &mut [MaybeUninit<u8>],
    arr: [u8; N],
) -> Result<&mut [MaybeUninit<u8>], CapError> {
    if rem.len() < N {
        return Err(CapError);
    }

    let (dst, rest) = rem.split_at_mut(N);
    let _ = dst.write_copy_of_slice(&arr);
    Ok(rest)
}

/// Validates UTF-8 with an inline register-wide ASCII fast path for short `0..=16` byte slices.
///
/// Delegates longer or non-ASCII slices to `core::str::from_utf8`.
#[inline]
#[allow(unsafe_code, clippy::redundant_pub_crate)]
pub const fn str_from_utf8_fast(bytes: &[u8]) -> Result<&str, core::str::Utf8Error> {
    let len = bytes.len();
    if len == 0 {
        return Ok("");
    }

    if len <= 16 && is_ascii_up_to_16(bytes) {
        // SAFETY: Every byte in `bytes` was proven `< 0x80` (valid single-byte ASCII UTF-8).
        return Ok(unsafe { core::str::from_utf8_unchecked(bytes) });
    }

    core::str::from_utf8(bytes)
}

#[inline]
const fn is_ascii_up_to_16(bytes: &[u8]) -> bool {
    if let (Some(&c0), Some(&c1)) = (bytes.first_chunk::<8>(), bytes.last_chunk::<8>()) {
        let w0 = u64::from_ne_bytes(c0);
        let w1 = u64::from_ne_bytes(c1);
        return ((w0 | w1) & 0x8080_8080_8080_8080) == 0;
    }

    if let (Some(&c0), Some(&c1)) = (bytes.first_chunk::<4>(), bytes.last_chunk::<4>()) {
        let d0 = u32::from_ne_bytes(c0);
        let d1 = u32::from_ne_bytes(c1);
        return ((d0 | d1) & 0x8080_8080) == 0;
    }

    match bytes {
        [a] => (*a & 0x80) == 0,
        [a, b] => ((*a | *b) & 0x80) == 0,
        [a, b, c] => ((*a | *b | *c) & 0x80) == 0,
        _ => true,
    }
}
