use core::borrow::{Borrow, BorrowMut};
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::iter::FusedIterator;
use core::mem::{self, ManuallyDrop, MaybeUninit};
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::slice;

use rcore_alloc::Zeroable;
use rcore_sys::invariant;

use super::{CapError, FullError, uninit_buf};

/// Stack-owned, fixed-capacity contiguous vector with inline storage for up to `N` elements.
///
/// Tracks an initialized prefix `0..len` inside `[MaybeUninit<T>; N]` with zero heap allocation.
pub struct InlineVec<T, const N: usize> {
    buf: [MaybeUninit<T>; N],
    len: usize,
}

impl<T: fmt::Debug, const N: usize> fmt::Debug for InlineVec<T, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice().iter()).finish()
    }
}

impl<T, const N: usize> Default for InlineVec<T, N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Drop for InlineVec<T, N> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(miri)]
        {
            self.clear();
        }
        #[cfg(not(miri))]
        if mem::needs_drop::<T>() {
            self.clear();
        }
    }
}

impl<T: Clone, const N: usize> Clone for InlineVec<T, N> {
    fn clone(&self) -> Self {
        let mut out = Self::new();
        for item in self.as_slice() {
            let _ = out.try_push(item.clone());
        }
        invariant!(out.len == self.len);
        out
    }
}

impl<T, const N: usize> InlineVec<T, N> {
    /// Creates an empty `InlineVec`.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [const { MaybeUninit::uninit() }; N],
            len: 0,
        }
    }

    /// Number of initialized elements currently stored.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Compile-time element capacity `N`.
    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Number of additional elements that can be pushed before the vector is full.
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        N.wrapping_sub(self.len)
    }

    /// Returns `true` if `len() == 0`.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if `len() == N`.
    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Returns the initialized elements as a shared slice.
    #[must_use]
    #[inline]
    pub const fn as_slice(&self) -> &[T] {
        uninit_buf::as_slice(&self.buf, self.len)
    }

    /// Returns the initialized elements as a mutable slice.
    #[must_use]
    #[inline]
    pub const fn as_mut_slice(&mut self) -> &mut [T] {
        uninit_buf::as_mut_slice(&mut self.buf, self.len)
    }

    /// Returns the uninitialized tail `len..N`.
    #[must_use]
    #[inline]
    pub const fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<T>] {
        self.buf.split_at_mut(self.len).1
    }

    /// Sets the initialized length after writing into [`Self::spare_capacity_mut`].
    ///
    /// # Safety
    ///
    /// `new_len` must be `<= N`, and every element in `0..new_len` must be initialized.
    #[inline]
    #[allow(unsafe_code)]
    pub unsafe fn set_len(&mut self, new_len: usize) {
        invariant!(new_len <= N);
        self.len = new_len;
    }

    /// Appends `value`, returning it intact inside [`FullError`] if full.
    #[inline]
    pub fn try_push(&mut self, value: T) -> Result<&mut T, FullError<T>> {
        invariant!(self.len <= N);
        let Some(slot) = self.buf.get_mut(self.len) else {
            return Err(FullError(value));
        };
        let written = slot.write(value);
        self.len = self.len.wrapping_add(1);
        invariant!(self.len <= N);
        Ok(written)
    }

    /// Inserts `value` at `index`, shifting subsequent elements right.
    ///
    /// Returns `Err(FullError(value))` if full or if `index > self.len()`.
    #[inline]
    pub fn try_insert(&mut self, index: usize, value: T) -> Result<&mut T, FullError<T>> {
        invariant!(self.len <= N);
        if self.len == N || index > self.len {
            return Err(FullError(value));
        }
        let new_len = self.len.wrapping_add(1);
        let Some((first, rest)) = self
            .buf
            .get_mut(index..new_len)
            .and_then(<[MaybeUninit<T>]>::split_first_mut)
        else {
            return Err(FullError(value));
        };
        if !rest.is_empty() {
            rest.rotate_right(1);
            if let Some(r0) = rest.first_mut() {
                mem::swap(first, r0);
            }
        }
        self.len = new_len;
        Ok(first.write(value))
    }

    /// Removes and returns the last element, or `None` if empty.
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        invariant!(self.len <= N);
        uninit_buf::pop(&mut self.buf, &mut self.len)
    }

    /// Removes the element at `index` in `O(1)` by moving the last element into its slot.
    #[inline]
    pub fn swap_remove(&mut self, index: usize) -> Option<T> {
        invariant!(self.len <= N);
        if index >= self.len {
            return None;
        }
        let last = self.len.wrapping_sub(1);
        self.buf.swap(index, last);
        self.pop()
    }

    /// Removes the element at `index`, shifting subsequent elements left.
    pub fn remove(&mut self, index: usize) -> Option<T> {
        invariant!(self.len <= N);
        if index >= self.len {
            return None;
        }
        self.as_mut_slice().split_at_mut(index).1.rotate_left(1);
        self.pop()
    }

    /// Shortens the vector to `new_len`, dropping excess elements. No-op if `new_len >= len`.
    pub fn truncate(&mut self, new_len: usize) {
        invariant!(self.len <= N);
        uninit_buf::truncate(&mut self.buf, &mut self.len, new_len);
    }

    /// Drops all initialized elements and resets `len` to `0`.
    #[inline]
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Retains only elements for which `keep` returns `true`, preserving order.
    pub fn retain<F>(&mut self, keep: F)
    where
        F: FnMut(&mut T) -> bool,
    {
        invariant!(self.len <= N);
        let old_len = self.len;
        uninit_buf::retain(&mut self.buf, &mut self.len, keep);
        invariant!(self.len <= old_len);
    }

    /// Batch-appends `count` elements produced by `f(0..count)`, or returns [`CapError`] untouched.
    #[inline]
    pub fn try_extend_with<F>(&mut self, count: usize, f: F) -> Result<&mut [T], CapError>
    where
        F: FnMut(usize) -> T,
    {
        invariant!(self.len <= N);
        let Some(dst) = self.buf.split_at_mut(self.len).1.get_mut(..count) else {
            return Err(CapError);
        };
        let written = rcore_alloc::init_slice_with(dst, f);
        self.len = self.len.wrapping_add(count);
        Ok(written)
    }

    /// Converts a full `InlineVec` (`len == N`) into `[T; N]`, or returns `Err(self)` if not full.
    #[inline]
    #[allow(unsafe_code)]
    pub fn into_array(self) -> Result<[T; N], Self> {
        if self.len != N {
            return Err(self);
        }
        let this = ManuallyDrop::new(self);
        // SAFETY: `this.len == N` guarantees all `N` elements of `this.buf` are initialized,
        // and `ManuallyDrop` prevents `InlineVec::drop` from double-dropping them.
        Ok(unsafe { ptr::read(this.buf.as_ptr().cast::<[T; N]>()) })
    }
}

impl<T: Copy, const N: usize> InlineVec<T, N> {
    /// Constructs an `InlineVec` copied from `src`, or returns [`CapError`] if `src.len() > N`.
    #[inline]
    pub fn try_from_slice(src: &[T]) -> Result<Self, CapError> {
        let mut out = Self::new();
        let _ = out.try_extend_copied(src)?;
        Ok(out)
    }

    /// All-or-nothing batch append of `src`. Leaves `self` untouched on [`CapError`].
    #[inline]
    pub fn try_extend_copied(&mut self, src: &[T]) -> Result<&mut [T], CapError> {
        invariant!(self.len <= N);
        let count = src.len();
        let Some(dst) = self.buf.split_at_mut(self.len).1.get_mut(..count) else {
            return Err(CapError);
        };
        let written = dst.write_copy_of_slice(src);
        self.len = self.len.wrapping_add(count);
        invariant!(self.len <= N);
        Ok(written)
    }

    /// Partial batch append of as many elements from `src` as fit, returning count written.
    #[inline]
    pub fn extend_copied(&mut self, src: &[T]) -> usize {
        let take = src.len().min(self.remaining());
        if let Some(prefix) = src.get(..take) {
            let _ = self.try_extend_copied(prefix);
        }
        take
    }
}

impl<T: Zeroable, const N: usize> InlineVec<T, N> {
    /// All-or-nothing batch append of `count` zeroed elements.
    #[inline]
    pub fn try_extend_zeroed(&mut self, count: usize) -> Result<&mut [T], CapError> {
        invariant!(self.len <= N);
        let Some(dst) = self.buf.split_at_mut(self.len).1.get_mut(..count) else {
            return Err(CapError);
        };
        let written = rcore_alloc::zero_init_slice(dst);
        self.len = self.len.wrapping_add(count);
        invariant!(self.len <= N);
        Ok(written)
    }
}

impl<T, const N: usize> From<[T; N]> for InlineVec<T, N> {
    #[inline]
    fn from(arr: [T; N]) -> Self {
        Self {
            buf: arr.map(MaybeUninit::new),
            len: N,
        }
    }
}

impl<T: Copy, const N: usize> TryFrom<&[T]> for InlineVec<T, N> {
    type Error = CapError;

    #[inline]
    fn try_from(src: &[T]) -> Result<Self, Self::Error> {
        Self::try_from_slice(src)
    }
}

impl<T, const N: usize> Deref for InlineVec<T, N> {
    type Target = [T];

    #[inline]
    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T, const N: usize> DerefMut for InlineVec<T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T, const N: usize> AsRef<[T]> for InlineVec<T, N> {
    #[inline]
    fn as_ref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T, const N: usize> AsMut<[T]> for InlineVec<T, N> {
    #[inline]
    fn as_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T, const N: usize> Borrow<[T]> for InlineVec<T, N> {
    #[inline]
    fn borrow(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T, const N: usize> BorrowMut<[T]> for InlineVec<T, N> {
    #[inline]
    fn borrow_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T: PartialEq, const N: usize, const M: usize> PartialEq<InlineVec<T, M>> for InlineVec<T, N> {
    #[inline]
    fn eq(&self, other: &InlineVec<T, M>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: PartialEq, const N: usize> PartialEq<[T]> for InlineVec<T, N> {
    #[inline]
    fn eq(&self, other: &[T]) -> bool {
        self.as_slice() == other
    }
}

impl<T: PartialEq, const N: usize, const M: usize> PartialEq<[T; M]> for InlineVec<T, N> {
    #[inline]
    fn eq(&self, other: &[T; M]) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: Eq, const N: usize> Eq for InlineVec<T, N> {}

impl<T: PartialOrd, const N: usize> PartialOrd for InlineVec<T, N> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.as_slice().partial_cmp(other.as_slice())
    }
}

impl<T: Ord, const N: usize> Ord for InlineVec<T, N> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl<T: Hash, const N: usize> Hash for InlineVec<T, N> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a InlineVec<T, N> {
    type Item = &'a T;
    type IntoIter = slice::Iter<'a, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a mut InlineVec<T, N> {
    type Item = &'a mut T;
    type IntoIter = slice::IterMut<'a, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_mut_slice().iter_mut()
    }
}

/// By-value owning iterator over an [`InlineVec`].
pub struct InlineVecIntoIter<T, const N: usize> {
    buf: [MaybeUninit<T>; N],
    head: usize,
    tail: usize,
}

impl<T: fmt::Debug, const N: usize> fmt::Debug for InlineVecIntoIter<T, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice().iter()).finish()
    }
}

impl<T, const N: usize> InlineVecIntoIter<T, N> {
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_slice(&self) -> &[T] {
        let (_, from_head) = self.buf.split_at(self.head);
        let (init, _) = from_head.split_at(self.tail.wrapping_sub(self.head));
        // SAFETY: `head <= tail <= N` and `head..tail` are initialized.
        unsafe { init.assume_init_ref() }
    }
}

impl<T, const N: usize> Iterator for InlineVecIntoIter<T, N> {
    type Item = T;

    #[inline]
    #[allow(unsafe_code)]
    fn next(&mut self) -> Option<T> {
        if self.head == self.tail {
            return None;
        }
        let idx = self.head;
        self.head = idx.wrapping_add(1);
        let slot = self.buf.get(idx)?;
        // SAFETY: `idx < self.tail <= N` and holds an initialized `T` taken once.
        Some(unsafe { slot.assume_init_read() })
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.tail.wrapping_sub(self.head);
        (rem, Some(rem))
    }
}

impl<T, const N: usize> DoubleEndedIterator for InlineVecIntoIter<T, N> {
    #[inline]
    #[allow(unsafe_code)]
    fn next_back(&mut self) -> Option<T> {
        if self.head == self.tail {
            return None;
        }
        let idx = self.tail.wrapping_sub(1);
        self.tail = idx;
        let slot = self.buf.get(idx)?;
        // SAFETY: `self.head <= idx < old_tail <= N` and holds an initialized `T` taken once.
        Some(unsafe { slot.assume_init_read() })
    }
}

impl<T, const N: usize> ExactSizeIterator for InlineVecIntoIter<T, N> {}
impl<T, const N: usize> FusedIterator for InlineVecIntoIter<T, N> {}

impl<T, const N: usize> Drop for InlineVecIntoIter<T, N> {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if mem::needs_drop::<T>() && self.head < self.tail {
            let range = self.head..self.tail;
            self.head = self.tail;
            if let Some(rem) = self.buf.get_mut(range) {
                // SAFETY: Dropping remaining initialized elements exactly once.
                unsafe {
                    rem.assume_init_drop();
                }
            }
        }
    }
}

impl<T, const N: usize> IntoIterator for InlineVec<T, N> {
    type Item = T;
    type IntoIter = InlineVecIntoIter<T, N>;

    #[inline]
    fn into_iter(mut self) -> Self::IntoIter {
        let tail = self.len;
        self.len = 0;
        let buf = mem::replace(&mut self.buf, [const { MaybeUninit::uninit() }; N]);
        InlineVecIntoIter { buf, head: 0, tail }
    }
}
