use core::borrow::{Borrow, BorrowMut};
use core::cmp::Ordering;
use core::ffi::CStr;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::slice;

use crate::alloc::{AllocError, Arena};
use crate::collections::{CapError, FixedVec};
use crate::mem::find_byte;

#[allow(clippy::redundant_pub_crate)]
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"0001020304050607080910111213141516171819\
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
pub(crate) const HEX_LOWER_LUT: &[u8; 16] = b"0123456789abcdef";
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

    /// Sets the initialized length after writing directly into [`Self::spare_capacity_mut`].
    ///
    /// # Safety
    ///
    /// `new_len` must be `<= self.capacity()`, and every byte in `0..new_len` must be initialized.
    #[inline]
    #[allow(unsafe_code)]
    pub const unsafe fn set_len(&mut self, new_len: usize) {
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
    pub fn put_slice(&mut self, src: &[u8]) -> Result<&mut [u8], CapError> {
        self.inner.try_extend_copied(src)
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
    pub(crate) fn write_uninit<E, F>(&mut self, f: F) -> Result<usize, E>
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
        if len > self.remaining() {
            return Err(CapError);
        }

        let start = self.len();
        let dst = self.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        // SAFETY: `len <= self.remaining()` writable bytes at `dst`, and `len == decimal_len_u64(v)`.
        unsafe {
            format_dec_u64_exact(dst, len, v);
        }
        // SAFETY: `dst[..len]` was fully initialized above.
        unsafe {
            self.set_len(start.wrapping_add(len));
        }
        // SAFETY: `dst[..len]` is initialized and tied to `&self`.
        Ok(unsafe { slice::from_raw_parts(dst.cast_const(), len) })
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
        if total_len > self.remaining() {
            return Err(CapError);
        }

        let start = self.len();
        let dst = self.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        if neg {
            // SAFETY: `total_len >= 2` writable bytes at `dst`.
            unsafe {
                *dst = b'-';
            }
        }
        // SAFETY: `sign_len + digits_len == total_len <= self.remaining()`.
        let digits_dst = unsafe { dst.add(sign_len) };
        // SAFETY: `digits_dst` has `digits_len == decimal_len_u64(mag)` writable bytes.
        unsafe {
            format_dec_u64_exact(digits_dst, digits_len, mag);
        }
        // SAFETY: `dst[..total_len]` was fully initialized above.
        unsafe {
            self.set_len(start.wrapping_add(total_len));
        }
        // SAFETY: `dst[..total_len]` is initialized and tied to `&self`.
        Ok(unsafe { slice::from_raw_parts(dst.cast_const(), total_len) })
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
        if len > self.remaining() {
            return Err(CapError);
        }

        let start = self.len();
        let dst = self.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let lut_ptr = lut.as_ptr();
        let mut idx = len;
        while idx > 0 {
            idx = idx.wrapping_sub(1);
            let nib = (v & 0x0f) as usize;
            // SAFETY: `nib < 16` within `lut`.
            let nib_ptr = unsafe { lut_ptr.add(nib) };
            // SAFETY: `nib_ptr` is readable within `lut`.
            let ch = unsafe { *nib_ptr };
            // SAFETY: `idx < len <= self.remaining()`.
            let out = unsafe { dst.add(idx) };
            // SAFETY: `out` is writable within spare capacity.
            unsafe {
                *out = ch;
            }
            v >>= 4;
        }

        // SAFETY: `dst[..len]` was fully initialized above.
        unsafe {
            self.set_len(start.wrapping_add(len));
        }
        // SAFETY: `dst[..len]` is initialized and tied to `&self`.
        Ok(unsafe { slice::from_raw_parts(dst.cast_const(), len) })
    }

    /// Validates that `bytes` contains no interior NUL via SIMD scan, appends `bytes` plus a
    /// trailing `0x00`, and returns the resulting `&CStr`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn put_cstr_from_bytes(&mut self, bytes: &[u8]) -> Result<&CStr, CStrError> {
        if find_byte(bytes, 0).is_some() {
            return Err(CStrError::InteriorNul);
        }
        let n = bytes.len();
        let needed = n.checked_add(1).ok_or(CStrError::CapacityExceeded)?;
        if needed > self.remaining() {
            return Err(CStrError::CapacityExceeded);
        }

        let start = self.len();
        let dst = self.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        if n > 0 {
            // SAFETY: `dst` has `needed > n` writable bytes disjoint from `bytes`.
            let _ = unsafe { crate::mem::copy_nonoverlapping_bytes(dst, bytes.as_ptr(), n) };
        }
        // SAFETY: `n < needed <= self.remaining()`.
        let nul_slot = unsafe { dst.add(n) };
        // SAFETY: `nul_slot` is writable within spare capacity.
        unsafe {
            *nul_slot = 0;
        }
        // SAFETY: `dst[..needed]` was fully initialized above.
        unsafe {
            self.set_len(start.wrapping_add(needed));
        }
        // SAFETY: `dst[..needed]` is initialized, ends with `0x00`, and `find_byte` proved no interior NUL.
        let raw = unsafe { slice::from_raw_parts(dst.cast_const(), needed) };
        // SAFETY: Verified NUL-terminated with zero interior NUL bytes.
        Ok(unsafe { CStr::from_bytes_with_nul_unchecked(raw) })
    }
}

#[inline]
#[allow(unsafe_code)]
const fn decimal_len_u64(v: u64) -> usize {
    let v_or_1 = v | 1;
    let bits = 64u32.wrapping_sub(v_or_1.leading_zeros()) as usize;
    let t = bits.wrapping_mul(1233) >> 12;
    // SAFETY: `1 <= bits <= 64`, so `0 <= t <= 19 < POW10_U64.len()`.
    let thresh_ptr = unsafe { POW10_U64.as_ptr().add(t) };
    // SAFETY: `thresh_ptr` is in bounds of `POW10_U64`.
    let thresh = unsafe { *thresh_ptr };
    t.wrapping_add((v_or_1 >= thresh) as usize)
}

/// Writes the exact `len == decimal_len_u64(v)` ASCII digits of `v` into `dst[..len]`.
///
/// # Safety
///
/// `len` must equal `decimal_len_u64(v)` and `dst` must be valid for writes of `len` bytes.
#[inline]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
unsafe fn format_dec_u64_exact(dst: *mut u8, len: usize, mut v: u64) {
    let lut = DEC_PAIR_LUT.as_ptr();
    // SAFETY: `len` writable bytes at `dst`.
    let mut cur = unsafe { dst.add(len) };

    // Process 4 digits per 64-bit division to halve the serial division chain.
    while v >= 10_000 {
        let block = (v % 10_000) as usize;
        v /= 10_000;
        let hi = (block / 100).wrapping_mul(2);
        let lo = (block % 100).wrapping_mul(2);
        // SAFETY: `v >= 10_000` before division guarantees at least 5 bytes preceded `cur`.
        cur = unsafe { cur.sub(4) };
        // SAFETY: `hi <= 198` within 200-byte `DEC_PAIR_LUT`.
        let p_hi = unsafe { lut.add(hi) };
        // SAFETY: `lo <= 198` within 200-byte `DEC_PAIR_LUT`.
        let p_lo = unsafe { lut.add(lo) };
        // SAFETY: `cur[..2]` is writable and disjoint from `DEC_PAIR_LUT`.
        unsafe {
            ptr::copy_nonoverlapping(p_hi, cur, 2);
        }
        // SAFETY: `cur + 2` is within `dst[..len]`.
        let cur_lo = unsafe { cur.add(2) };
        // SAFETY: `cur_lo[..2]` is writable and disjoint from `DEC_PAIR_LUT`.
        unsafe {
            ptr::copy_nonoverlapping(p_lo, cur_lo, 2);
        }
    }

    let mut rem32 = v as usize;
    if rem32 >= 100 {
        let lo = (rem32 % 100).wrapping_mul(2);
        rem32 /= 100;
        // SAFETY: `rem32 >= 100` guarantees 3 or 4 remaining bytes before `cur`.
        cur = unsafe { cur.sub(2) };
        // SAFETY: `lo <= 198` within `DEC_PAIR_LUT`.
        let p_lo = unsafe { lut.add(lo) };
        // SAFETY: `cur[..2]` is writable and disjoint from `DEC_PAIR_LUT`.
        unsafe {
            ptr::copy_nonoverlapping(p_lo, cur, 2);
        }
    }

    if rem32 >= 10 {
        let pair_off = rem32.wrapping_mul(2);
        // SAFETY: `pair_off <= 198` within `DEC_PAIR_LUT`.
        let pair = unsafe { lut.add(pair_off) };
        // SAFETY: Exactly 2 bytes remain at `dst[..2]`.
        unsafe {
            ptr::copy_nonoverlapping(pair, dst, 2);
        }
    } else {
        // SAFETY: Exactly 1 byte remains at `dst[0]`.
        unsafe {
            *dst = b'0'.wrapping_add(rem32 as u8);
        }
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
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct UninitWriter<'a> {
    rem: &'a mut [MaybeUninit<u8>],
    cap: usize,
}

impl<'a> UninitWriter<'a> {
    #[inline]
    pub(crate) const fn written(&self) -> usize {
        self.cap.wrapping_sub(self.rem.len())
    }

    #[inline]
    #[allow(clippy::mem_replace_with_default)]
    pub(crate) const fn take_rem(&mut self) -> &'a mut [MaybeUninit<u8>] {
        core::mem::replace(&mut self.rem, &mut [])
    }

    #[inline]
    pub(crate) const fn restore_rem(&mut self, rem: &'a mut [MaybeUninit<u8>]) {
        self.rem = rem;
    }

    #[inline]
    pub(crate) fn put_u8(&mut self, b: u8) -> Result<(), CapError> {
        let whole = core::mem::take(&mut self.rem);
        let Some((slot, rest)) = whole.split_first_mut() else {
            return Err(CapError);
        };
        let _ = slot.write(b);
        self.rem = rest;
        Ok(())
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn put_array<const N: usize>(&mut self, arr: [u8; N]) -> Result<(), CapError> {
        if self.rem.len() < N {
            return Err(CapError);
        }
        let whole = core::mem::take(&mut self.rem);
        let (dst, rest) = whole.split_at_mut(N);
        let dst_ptr = dst.as_mut_ptr().cast::<u8>();
        // SAFETY: `dst` has `N` writable bytes disjoint from stack value `arr`.
        unsafe {
            ptr::copy_nonoverlapping(arr.as_ptr(), dst_ptr, N);
        }
        self.rem = rest;
        Ok(())
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn put_slice(&mut self, src: &[u8]) -> Result<(), CapError> {
        let n = src.len();
        if self.rem.len() < n {
            return Err(CapError);
        }
        let whole = core::mem::take(&mut self.rem);
        let (dst, rest) = whole.split_at_mut(n);
        if n > 0 {
            // SAFETY: `dst` and `src` are valid non-overlapping `n`-byte slices.
            let _ = unsafe {
                crate::mem::copy_nonoverlapping_bytes(
                    dst.as_mut_ptr().cast::<u8>(),
                    src.as_ptr(),
                    n,
                )
            };
        }
        self.rem = rest;
        Ok(())
    }
}

#[inline]
#[allow(clippy::redundant_pub_crate)]
pub(crate) const fn push_uninit_byte(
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
#[allow(unsafe_code, clippy::redundant_pub_crate)]
pub(crate) fn push_uninit_array<const N: usize>(
    rem: &mut [MaybeUninit<u8>],
    arr: [u8; N],
) -> Result<&mut [MaybeUninit<u8>], CapError> {
    if rem.len() < N {
        return Err(CapError);
    }
    let (dst, rest) = rem.split_at_mut(N);
    let dst_ptr = dst.as_mut_ptr().cast::<u8>();
    // SAFETY: `dst` has `N` writable bytes disjoint from stack value `arr`.
    unsafe {
        ptr::copy_nonoverlapping(arr.as_ptr(), dst_ptr, N);
    }
    Ok(rest)
}

/// Validates UTF-8 with an inline register-wide ASCII fast path for short `0..=16` byte slices
/// (such as trace keys, targets, and short messages), delegating longer or non-ASCII slices to
/// `core::str::from_utf8`.
#[inline]
#[allow(unsafe_code, clippy::redundant_pub_crate)]
pub(crate) const fn str_from_utf8_fast(bytes: &[u8]) -> Result<&str, core::str::Utf8Error> {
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
#[allow(unsafe_code)]
const fn is_ascii_up_to_16(bytes: &[u8]) -> bool {
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    if len >= 8 {
        // SAFETY: `8 <= len <= 16`, so `[0..8]` and `[len-8..len]` are valid for unaligned reads.
        let w0 = unsafe { ptr.cast::<u64>().read_unaligned() };
        // SAFETY: `len >= 8` guarantees `ptr.add(len - 8)` is in-bounds for an 8-byte read.
        let tail_ptr = unsafe { ptr.add(len.wrapping_sub(8)) };
        // SAFETY: `tail_ptr` points to the last 8 initialized bytes of `bytes`.
        let w1 = unsafe { tail_ptr.cast::<u64>().read_unaligned() };
        return ((w0 | w1) & 0x8080_8080_8080_8080) == 0;
    }
    if len >= 4 {
        // SAFETY: `4 <= len <= 7`, so `[0..4]` and `[len-4..len]` are valid for unaligned reads.
        let d0 = unsafe { ptr.cast::<u32>().read_unaligned() };
        // SAFETY: `len >= 4` guarantees `ptr.add(len - 4)` is in-bounds for a 4-byte read.
        let tail_ptr = unsafe { ptr.add(len.wrapping_sub(4)) };
        // SAFETY: `tail_ptr` points to the last 4 initialized bytes of `bytes`.
        let d1 = unsafe { tail_ptr.cast::<u32>().read_unaligned() };
        return ((d0 | d1) & 0x8080_8080) == 0;
    }
    // `1 <= len <= 3`: inspect first, last, and middle byte (`len >> 1`).
    // SAFETY: `len >= 1`, so `0`, `len >> 1`, and `len - 1` are all `< len`.
    let b0 = unsafe { *ptr };
    // SAFETY: `(len >> 1) < len`.
    let mid_ptr = unsafe { ptr.add(len >> 1) };
    // SAFETY: `mid_ptr` is within `bytes`.
    let b1 = unsafe { *mid_ptr };
    // SAFETY: `len - 1 < len`.
    let last_ptr = unsafe { ptr.add(len.wrapping_sub(1)) };
    // SAFETY: `last_ptr` is within `bytes`.
    let b2 = unsafe { *last_ptr };
    ((b0 | b1 | b2) & 0x80) == 0
}
