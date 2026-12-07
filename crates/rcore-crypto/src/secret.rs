//! Volatile memory zeroization (`Zeroize`, `Secret<T>`, `Zeroizing<T>`).
//!
//! All wiping delegates to `rcore_sys::mem::zeroize_*`, which issues volatile stores followed
//! by a `SeqCst` compiler fence so dead-store elimination cannot elide secret erasure.
//!
//! 100% `#![forbid(unsafe_code)]`.

use core::fmt;
use core::ops::{Deref, DerefMut};

use crate::subtle::{Choice, ConstantTimeEq};

/// Trait for types whose sensitive contents can be deterministically wiped with volatile zeros.
pub trait Zeroize {
    /// Overwrites all sensitive state in `self` with zeros using volatile writes.
    fn zeroize(&mut self);
}

impl Zeroize for bool {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, false);
    }
}

impl Zeroize for u8 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for i8 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for u16 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for i16 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for u32 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for i32 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for u64 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for i64 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for u128 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for i128 {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for usize {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for isize {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_val(self, 0);
    }
}

impl Zeroize for [u8] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_bytes(self);
    }
}

impl Zeroize for [u16] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [i16] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [u32] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [i32] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [u64] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [i64] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [u128] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [i128] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [usize] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl Zeroize for [isize] {
    #[inline]
    fn zeroize(&mut self) {
        rcore_sys::mem::zeroize_primitives(self);
    }
}

impl<T: Zeroize, const N: usize> Zeroize for [T; N] {
    #[inline]
    fn zeroize(&mut self) {
        for elem in self.iter_mut() {
            elem.zeroize();
        }
    }
}

impl<T: Zeroize> Zeroize for Option<T> {
    #[inline]
    fn zeroize(&mut self) {
        if let Some(v) = self.as_mut() {
            v.zeroize();
        }
        *self = None;
    }
}

impl Zeroize for rcore_rand::Seed {
    #[inline]
    fn zeroize(&mut self) {
        Self::zeroize(self);
    }
}

/// Convenience helper for volatile-wiping a byte slice.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    rcore_sys::mem::zeroize_bytes(buf);
}

/// Wrapper for sensitive cryptographic material (keys, seeds, nonces, shared secrets).
///
/// - Redacts contents in [`fmt::Debug`] (`Secret([REDACTED])`).
/// - Intentionally omits `Copy` and `Display` to prevent accidental duplication or logging.
/// - Requires explicit [`Secret::expose_secret`] / [`Secret::expose_secret_mut`] at audit points.
/// - Compares in constant time via [`ConstantTimeEq`].
/// - Deterministically wipes memory with volatile zeros on [`Drop`].
pub struct Secret<T: Zeroize> {
    inner: T,
}

/// Fixed-length secret byte array alias.
pub type SecretBytes<const N: usize> = Secret<[u8; N]>;

impl<T: Zeroize> Secret<T> {
    /// Wraps `value` in a zeroize-on-drop [`Secret`] container.
    #[must_use]
    #[inline]
    pub const fn new(value: T) -> Self {
        Self { inner: value }
    }

    /// Explicitly borrows the protected secret value.
    #[must_use]
    #[inline]
    pub const fn expose_secret(&self) -> &T {
        &self.inner
    }

    /// Explicitly borrows the protected secret value mutably.
    #[must_use]
    #[inline]
    pub const fn expose_secret_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<const N: usize> Secret<[u8; N]> {
    /// Creates an all-zero [`SecretBytes<N>`] directly in place for any `N` (including `N > 32`),
    /// avoiding temporary stack copies of large key buffers.
    #[must_use]
    #[inline]
    pub const fn zeroed() -> Self {
        Self { inner: [0u8; N] }
    }
}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<T: Zeroize + Default> Default for Secret<T> {
    #[inline]
    fn default() -> Self {
        Self {
            inner: T::default(),
        }
    }
}

impl<T: Zeroize> Zeroize for Secret<T> {
    #[inline]
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    #[inline]
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl<T: Zeroize + ConstantTimeEq> ConstantTimeEq for Secret<T> {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.inner.ct_eq(&other.inner)
    }
}

/// RAII stack guard that transparently derefs to `T` and volatile-zeroizes `T` on [`Drop`].
pub struct Zeroizing<T: Zeroize> {
    inner: T,
}

impl<T: Zeroize> Zeroizing<T> {
    #[must_use]
    #[inline]
    pub const fn new(value: T) -> Self {
        Self { inner: value }
    }
}

impl<const N: usize> Zeroizing<[u8; N]> {
    /// Creates an all-zero [`Zeroizing<[u8; N]>`] directly in place for any `N`.
    #[must_use]
    #[inline]
    pub const fn zeroed() -> Self {
        Self { inner: [0u8; N] }
    }
}

impl<T: Zeroize> Deref for Zeroizing<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T: Zeroize> DerefMut for Zeroizing<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<T: Zeroize> Zeroize for Zeroizing<T> {
    #[inline]
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    #[inline]
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Zeroizing([REDACTED])")
    }
}
