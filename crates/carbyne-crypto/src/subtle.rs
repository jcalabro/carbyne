//! Constant-time primitives (`Choice`, `ConstantTimeEq`, `ConditionallySelectable`, `CtOption`).
//!
//! All comparison and selection primitives operate exclusively via bitwise arithmetic and
//! register-level optimization barriers (`carbyne_sys::mem::value_barrier_*`) so LLVM cannot lower
//! secret-dependent masks into data-dependent branches or spill secrets onto the stack.
//!
//! 100% `#![forbid(unsafe_code)]`.

use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Not};

use crate::secret::Zeroize;

/// Opaque optimization barrier preventing the compiler from reasoning about the runtime value
/// of `v` across constant-time mask derivations.
#[must_use]
#[inline]
pub fn barrier_u8(v: u8) -> u8 {
    carbyne_sys::mem::value_barrier_u8(v)
}

#[must_use]
#[inline]
pub fn barrier_u16(v: u16) -> u16 {
    carbyne_sys::mem::value_barrier_u16(v)
}

#[must_use]
#[inline]
pub fn barrier_u32(v: u32) -> u32 {
    carbyne_sys::mem::value_barrier_u32(v)
}

#[must_use]
#[inline]
pub fn barrier_u64(v: u64) -> u64 {
    carbyne_sys::mem::value_barrier_u64(v)
}

#[must_use]
#[inline]
pub fn barrier_usize(v: usize) -> usize {
    carbyne_sys::mem::value_barrier_usize(v)
}

/// Constant-time boolean represented as a byte guaranteed to be `0` (`FALSE`) or `1` (`TRUE`).
///
/// Unlike `bool`, bitwise operations on `Choice` never introduce short-circuit branches.
#[must_use = "Choice must be checked (e.g. via .to_bool()) or combined in constant time"]
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Choice(u8);

impl Choice {
    /// Constant-time `false` (`0`).
    pub const FALSE: Self = Self(0);

    /// Constant-time `true` (`1`).
    pub const TRUE: Self = Self(1);

    /// Wraps a `0` or `1` byte (masking to the low bit and passing through an opaque barrier).
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        Self(barrier_u8(v & 1))
    }

    /// Converts a `bool` to a [`Choice`] through an opaque barrier.
    #[inline]
    pub fn from_bool(b: bool) -> Self {
        Self(barrier_u8(u8::from(b)))
    }

    /// Returns the inner `0` or `1` value through an opaque barrier.
    #[must_use]
    #[inline]
    pub fn unwrap_u8(self) -> u8 {
        barrier_u8(self.0)
    }

    /// Converts to a `bool`.
    ///
    /// Branching on the returned `bool` leaks the value via control-flow timing; call this only
    /// at the public verification/error boundary after all secret-dependent work has completed.
    #[must_use]
    #[inline]
    pub fn to_bool(self) -> bool {
        self.unwrap_u8() != 0
    }

    /// Returns `0x00` if `FALSE` or `0xFF` if `TRUE`.
    #[must_use]
    #[inline]
    pub fn mask_u8(self) -> u8 {
        0u8.wrapping_sub(self.unwrap_u8())
    }

    /// Returns `0x0000` if `FALSE` or `0xFFFF` if `TRUE`.
    #[must_use]
    #[inline]
    pub fn mask_u16(self) -> u16 {
        0u16.wrapping_sub(u16::from(self.unwrap_u8()))
    }

    /// Returns `0` if `FALSE` or `u32::MAX` if `TRUE`.
    #[must_use]
    #[inline]
    pub fn mask_u32(self) -> u32 {
        0u32.wrapping_sub(u32::from(self.unwrap_u8()))
    }

    /// Returns `0` if `FALSE` or `u64::MAX` if `TRUE`.
    #[must_use]
    #[inline]
    pub fn mask_u64(self) -> u64 {
        0u64.wrapping_sub(u64::from(self.unwrap_u8()))
    }

    /// Returns `0` if `FALSE` or `u128::MAX` if `TRUE`.
    #[must_use]
    #[inline]
    pub fn mask_u128(self) -> u128 {
        0u128.wrapping_sub(u128::from(self.unwrap_u8()))
    }

    /// Returns `0` if `FALSE` or `usize::MAX` if `TRUE`.
    #[must_use]
    #[inline]
    pub fn mask_usize(self) -> usize {
        0usize.wrapping_sub(usize::from(self.unwrap_u8()))
    }
}

impl fmt::Debug for Choice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Choice([REDACTED])")
    }
}

impl Zeroize for Choice {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl From<Choice> for bool {
    #[inline]
    fn from(c: Choice) -> Self {
        c.to_bool()
    }
}

impl BitAnd for Choice {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for Choice {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl BitOr for Choice {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for Choice {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitXor for Choice {
    type Output = Self;

    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl BitXorAssign for Choice {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Not for Choice {
    type Output = Self;

    #[inline]
    fn not(self) -> Self {
        Self(1u8 ^ (self.0 & 1))
    }
}

/// Returns `Choice::TRUE` iff `v == 0`, without branching.
#[inline]
pub fn ct_is_zero_u8(v: u8) -> Choice {
    let x = u32::from(barrier_u8(v));
    let nz = (x | x.wrapping_neg()) >> 31;
    #[allow(clippy::cast_possible_truncation)]
    Choice::from_u8((1u32 ^ nz) as u8)
}

/// Returns `Choice::TRUE` iff `v == 0`, without branching.
#[inline]
pub fn ct_is_zero_u16(v: u16) -> Choice {
    let x = u32::from(barrier_u16(v));
    let nz = (x | x.wrapping_neg()) >> 31;
    #[allow(clippy::cast_possible_truncation)]
    Choice::from_u8((1u32 ^ nz) as u8)
}

/// Returns `Choice::TRUE` iff `v == 0`, without branching.
#[inline]
pub fn ct_is_zero_u32(v: u32) -> Choice {
    let x = barrier_u32(v);
    let nz = (x | x.wrapping_neg()) >> 31;
    #[allow(clippy::cast_possible_truncation)]
    Choice::from_u8((1u32 ^ nz) as u8)
}

/// Returns `Choice::TRUE` iff `v == 0`, without branching.
#[inline]
pub fn ct_is_zero_u64(v: u64) -> Choice {
    let x = barrier_u64(v);
    let nz = (x | x.wrapping_neg()) >> 63;
    #[allow(clippy::cast_possible_truncation)]
    Choice::from_u8((1u64 ^ nz) as u8)
}

/// Returns `Choice::TRUE` iff `v == 0`, without branching.
#[inline]
pub fn ct_is_zero_usize(v: usize) -> Choice {
    let x = barrier_usize(v);
    let nz = (x | x.wrapping_neg()) >> (usize::BITS - 1);
    #[allow(clippy::cast_possible_truncation)]
    Choice::from_u8((1usize ^ nz) as u8)
}

/// Constant-time unsigned `<` on `u32` (`a < b`).
#[inline]
pub fn ct_lt_u32(a: u32, b: u32) -> Choice {
    let a = u64::from(barrier_u32(a));
    let b = u64::from(barrier_u32(b));
    let diff = a.wrapping_sub(b);
    #[allow(clippy::cast_possible_truncation)]
    Choice::from_u8(((diff >> 63) & 1) as u8)
}

/// Constant-time unsigned `<=` on `u32` (`a <= b`).
#[inline]
pub fn ct_le_u32(a: u32, b: u32) -> Choice {
    Choice::from_u8(1 ^ ct_lt_u32(b, a).unwrap_u8())
}

/// Constant-time unsigned `>` on `u32` (`a > b`).
#[inline]
pub fn ct_gt_u32(a: u32, b: u32) -> Choice {
    ct_lt_u32(b, a)
}

/// Constant-time unsigned `>=` on `u32` (`a >= b`).
#[inline]
pub fn ct_ge_u32(a: u32, b: u32) -> Choice {
    Choice::from_u8(1 ^ ct_lt_u32(a, b).unwrap_u8())
}

/// Constant-time unsigned `<` on `u64` (`a < b`).
#[inline]
pub fn ct_lt_u64(a: u64, b: u64) -> Choice {
    let a = u128::from(barrier_u64(a));
    let b = u128::from(barrier_u64(b));
    let diff = a.wrapping_sub(b);
    #[allow(clippy::cast_possible_truncation)]
    Choice::from_u8(((diff >> 127) & 1) as u8)
}

/// Constant-time unsigned `<=` on `u64` (`a <= b`).
#[inline]
pub fn ct_le_u64(a: u64, b: u64) -> Choice {
    Choice::from_u8(1 ^ ct_lt_u64(b, a).unwrap_u8())
}

/// Constant-time unsigned `>` on `u64` (`a > b`).
#[inline]
pub fn ct_gt_u64(a: u64, b: u64) -> Choice {
    ct_lt_u64(b, a)
}

/// Constant-time unsigned `>=` on `u64` (`a >= b`).
#[inline]
pub fn ct_ge_u64(a: u64, b: u64) -> Choice {
    Choice::from_u8(1 ^ ct_lt_u64(a, b).unwrap_u8())
}

/// Constant-time equality comparison trait.
pub trait ConstantTimeEq {
    /// Returns `Choice::TRUE` iff `self` and `other` are equal without secret-dependent branches.
    fn ct_eq(&self, other: &Self) -> Choice;

    /// Returns `Choice::TRUE` iff `self` and `other` differ.
    #[inline]
    fn ct_ne(&self, other: &Self) -> Choice {
        !self.ct_eq(other)
    }
}

impl ConstantTimeEq for Choice {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        !(*self ^ *other)
    }
}

impl ConstantTimeEq for u8 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_is_zero_u8(*self ^ *other)
    }
}

impl ConstantTimeEq for i8 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_ne_bytes()[0].ct_eq(&other.to_ne_bytes()[0])
    }
}

impl ConstantTimeEq for u16 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_is_zero_u16(*self ^ *other)
    }
}

impl ConstantTimeEq for i16 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.cast_unsigned().ct_eq(&other.cast_unsigned())
    }
}

impl ConstantTimeEq for u32 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_is_zero_u32(*self ^ *other)
    }
}

impl ConstantTimeEq for i32 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.cast_unsigned().ct_eq(&other.cast_unsigned())
    }
}

impl ConstantTimeEq for u64 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_is_zero_u64(*self ^ *other)
    }
}

impl ConstantTimeEq for i64 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.cast_unsigned().ct_eq(&other.cast_unsigned())
    }
}

impl ConstantTimeEq for u128 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        let diff = *self ^ *other;
        #[allow(clippy::cast_possible_truncation)]
        let lo = diff as u64;
        let hi = (diff >> 64) as u64;
        ct_is_zero_u64(lo | hi)
    }
}

impl ConstantTimeEq for i128 {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.cast_unsigned().ct_eq(&other.cast_unsigned())
    }
}

impl ConstantTimeEq for usize {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_is_zero_usize(*self ^ *other)
    }
}

impl ConstantTimeEq for isize {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.cast_unsigned().ct_eq(&other.cast_unsigned())
    }
}

impl ConstantTimeEq for [u8] {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq(self, other)
    }
}

impl<T: ConstantTimeEq, const N: usize> ConstantTimeEq for [T; N] {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut acc = Choice::TRUE;
        for (a, b) in self.iter().zip(other.iter()) {
            acc &= a.ct_eq(b);
        }

        acc
    }
}

/// Constant-time byte-slice equality.
///
/// Always scans every byte when `a.len() == b.len()`. Slice lengths are public; mismatched
/// lengths return `Choice::FALSE`.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> Choice {
    if a.len() != b.len() {
        return Choice::FALSE;
    }

    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    let mut acc64 = 0u64;
    for (&xc, &yc) in a_chunks.iter().zip(b_chunks.iter()) {
        acc64 |= u64::from_ne_bytes(xc) ^ u64::from_ne_bytes(yc);
    }

    let mut acc8 = 0u8;
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        acc8 |= x ^ y;
    }

    ct_is_zero_u64(acc64 | u64::from(acc8))
}

/// Constant-time fixed-length byte-array equality.
#[inline]
pub fn ct_eq_fixed<const N: usize>(a: &[u8; N], b: &[u8; N]) -> Choice {
    ct_eq(a.as_slice(), b.as_slice())
}

/// Constant-time conditional selection and swap trait.
pub trait ConditionallySelectable: Copy {
    /// Returns `a` if `choice` is `Choice::FALSE`, or `b` if `choice` is `Choice::TRUE`.
    #[must_use]
    fn ct_select(a: &Self, b: &Self, choice: Choice) -> Self;

    /// Assigns `*self = *other` iff `choice` is `Choice::TRUE`.
    #[inline]
    fn ct_assign(&mut self, other: &Self, choice: Choice) {
        *self = Self::ct_select(self, other, choice);
    }

    /// Swaps `*a` and `*b` iff `choice` is `Choice::TRUE`.
    #[inline]
    fn ct_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        let tmp = *a;
        a.ct_assign(b, choice);
        b.ct_assign(&tmp, choice);
    }

    /// Internal helper allowing array loops to hoist the opaque mask derivation outside the loop.
    #[doc(hidden)]
    #[must_use]
    #[inline]
    fn ct_select_precomputed_mask(a: &Self, b: &Self, choice: Choice, _mask_u64: u64) -> Self {
        Self::ct_select(a, b, choice)
    }
}

/// Free-function helper for [`ConditionallySelectable::ct_select`].
#[must_use]
#[inline]
pub fn ct_select<T: ConditionallySelectable>(a: &T, b: &T, choice: Choice) -> T {
    T::ct_select(a, b, choice)
}

impl ConditionallySelectable for Choice {
    #[inline]
    fn ct_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mask = choice.mask_u8();
        Self(a.0 ^ (mask & (a.0 ^ b.0)))
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn ct_select_precomputed_mask(a: &Self, b: &Self, _choice: Choice, mask_u64: u64) -> Self {
        let mask = mask_u64 as u8;
        Self(a.0 ^ (mask & (a.0 ^ b.0)))
    }
}

macro_rules! impl_ct_selectable_uint {
    ($($ty:ty => ($mask_fn:ident, |$m:ident| $conv:expr)),* $(,)?) => {
        $(
            impl ConditionallySelectable for $ty {
                #[inline]
                fn ct_select(a: &Self, b: &Self, choice: Choice) -> Self {
                    let mask = choice.$mask_fn();
                    *a ^ (mask & (*a ^ *b))
                }

                #[inline]
                #[allow(clippy::cast_possible_truncation)]
                fn ct_select_precomputed_mask(
                    a: &Self,
                    b: &Self,
                    _choice: Choice,
                    $m: u64,
                ) -> Self {
                    let mask: Self = $conv;
                    *a ^ (mask & (*a ^ *b))
                }
            }
        )*
    };
}

impl_ct_selectable_uint!(
    u8 => (mask_u8, |m| m as u8),
    u16 => (mask_u16, |m| m as u16),
    u32 => (mask_u32, |m| m as u32),
    u64 => (mask_u64, |m| m),
    u128 => (mask_u128, |m| i128::from(m.cast_signed()).cast_unsigned()),
    usize => (mask_usize, |m| m as usize),
);

macro_rules! impl_ct_selectable_sint {
    ($($ty:ty => $uty:ty),* $(,)?) => {
        $(
            impl ConditionallySelectable for $ty {
                #[inline]
                fn ct_select(a: &Self, b: &Self, choice: Choice) -> Self {
                    <$uty>::ct_select(&a.cast_unsigned(), &b.cast_unsigned(), choice).cast_signed()
                }

                #[inline]
                fn ct_select_precomputed_mask(
                    a: &Self,
                    b: &Self,
                    choice: Choice,
                    mask_u64: u64,
                ) -> Self {
                    <$uty>::ct_select_precomputed_mask(
                        &a.cast_unsigned(),
                        &b.cast_unsigned(),
                        choice,
                        mask_u64,
                    )
                    .cast_signed()
                }
            }
        )*
    };
}

impl_ct_selectable_sint!(
    i8 => u8,
    i16 => u16,
    i32 => u32,
    i64 => u64,
    i128 => u128,
    isize => usize,
);

impl<T: ConditionallySelectable, const N: usize> ConditionallySelectable for [T; N] {
    #[inline]
    fn ct_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mask64 = choice.mask_u64();
        Self::ct_select_precomputed_mask(a, b, choice, mask64)
    }

    #[inline]
    fn ct_assign(&mut self, other: &Self, choice: Choice) {
        let mask64 = choice.mask_u64();
        for (dst, src) in self.iter_mut().zip(other.iter()) {
            *dst = T::ct_select_precomputed_mask(dst, src, choice, mask64);
        }
    }

    #[inline]
    fn ct_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        let mask64 = choice.mask_u64();
        for (x, y) in a.iter_mut().zip(b.iter_mut()) {
            let nx = T::ct_select_precomputed_mask(x, y, choice, mask64);
            let ny = T::ct_select_precomputed_mask(y, x, choice, mask64);
            *x = nx;
            *y = ny;
        }
    }

    #[inline]
    fn ct_select_precomputed_mask(a: &Self, b: &Self, choice: Choice, mask_u64: u64) -> Self {
        let mut out = *a;
        for (dst, src) in out.iter_mut().zip(b.iter()) {
            *dst = T::ct_select_precomputed_mask(dst, src, choice, mask_u64);
        }

        out
    }
}

/// Constant-time byte-slice conditional move: sets `dst[i] = src[i]` iff `choice == TRUE`.
///
/// Panics in debug/release via `invariant_eq!` if `dst.len() != src.len()`.
#[inline]
pub fn ct_cmov_bytes(dst: &mut [u8], src: &[u8], choice: Choice) {
    carbyne_sys::invariant_eq!(dst.len(), src.len());
    let mask = choice.mask_u8();
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= mask & (*d ^ s);
    }
}

/// Constant-time byte-slice conditional selection: writes `a` if `FALSE`, `b` if `TRUE`.
#[inline]
pub fn ct_select_bytes(dst: &mut [u8], a: &[u8], b: &[u8], choice: Choice) {
    carbyne_sys::invariant_eq!(dst.len(), a.len());
    carbyne_sys::invariant_eq!(dst.len(), b.len());
    let mask = choice.mask_u8();
    for ((d, &av), &bv) in dst.iter_mut().zip(a.iter()).zip(b.iter()) {
        *d = av ^ (mask & (av ^ bv));
    }
}

/// Constant-time table lookup returning `table[index]` by scanning every entry in `table`.
///
/// Never uses `index` as a memory address offset. If `index >= table.len()`, returns `T::default()`.
#[must_use]
#[inline]
pub fn ct_lookup<T: ConditionallySelectable + Default>(table: &[T], index: usize) -> T {
    let mut acc = T::default();
    for (i, entry) in table.iter().enumerate() {
        acc.ct_assign(entry, i.ct_eq(&index));
    }

    acc
}

/// Constant-time optional value carrying a payload and a [`Choice`] validity flag.
#[derive(Clone, Copy)]
pub struct CtOption<T> {
    value: T,
    is_some: Choice,
}

impl<T: fmt::Debug> fmt::Debug for CtOption<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtOption")
            .field("is_some", &self.is_some)
            .finish_non_exhaustive()
    }
}

impl<T: Zeroize> Zeroize for CtOption<T> {
    #[inline]
    fn zeroize(&mut self) {
        self.value.zeroize();
        self.is_some.zeroize();
    }
}

impl<T> CtOption<T> {
    #[must_use]
    #[inline]
    pub const fn new(value: T, is_some: Choice) -> Self {
        Self { value, is_some }
    }

    #[inline]
    pub const fn is_some(&self) -> Choice {
        self.is_some
    }

    #[inline]
    pub fn is_none(&self) -> Choice {
        !self.is_some
    }

    /// Converts to `Option<T>`, branching on `self.is_some`.
    #[must_use]
    #[inline]
    pub fn into_option(self) -> Option<T> {
        if self.is_some.to_bool() {
            Some(self.value)
        } else {
            None
        }
    }

    /// Constant-time unwrap returning `self.value` if `is_some`, or `default` otherwise.
    #[must_use]
    #[inline]
    pub fn unwrap_or(self, default: T) -> T
    where
        T: ConditionallySelectable,
    {
        T::ct_select(&default, &self.value, self.is_some)
    }
}
