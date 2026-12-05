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

use super::{CapError, FullError};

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
    #[allow(unsafe_code)]
    pub const fn as_slice(&self) -> &[T] {
        let ptr = self.buf.as_ptr().cast::<T>();
        // SAFETY: `0..self.len` elements are initialized and `self.len <= N`.
        unsafe { slice::from_raw_parts(ptr, self.len) }
    }

    /// Returns the initialized elements as a mutable slice.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_mut_slice(&mut self) -> &mut [T] {
        let ptr = self.buf.as_mut_ptr().cast::<T>();
        // SAFETY: `0..self.len` elements are initialized within uniquely borrowed `self.buf`.
        unsafe { slice::from_raw_parts_mut(ptr, self.len) }
    }

    /// Returns the uninitialized tail `len..N`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<T>] {
        let rem = N.wrapping_sub(self.len);
        // SAFETY: `self.len <= N`.
        let ptr = unsafe { self.buf.as_mut_ptr().add(self.len) };
        // SAFETY: `[ptr..ptr + rem]` is the disjoint tail of `self.buf`.
        unsafe { slice::from_raw_parts_mut(ptr, rem) }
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
    #[allow(unsafe_code)]
    pub fn try_push(&mut self, value: T) -> Result<&mut T, FullError<T>> {
        invariant!(self.len <= N);
        if self.len == N {
            return Err(FullError(value));
        }

        let idx = self.len;
        // SAFETY: `idx < N`.
        let slot = unsafe { self.buf.as_mut_ptr().add(idx) };
        // SAFETY: `slot` is valid and aligned for `MaybeUninit<T>`.
        let written = unsafe { (*slot).write(value) };
        self.len = idx.wrapping_add(1);
        invariant!(self.len <= N);
        Ok(written)
    }

    /// Inserts `value` at `index`, shifting subsequent elements right.
    ///
    /// Returns `Err(FullError(value))` if full or if `index > self.len()`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_insert(&mut self, index: usize, value: T) -> Result<&mut T, FullError<T>> {
        invariant!(self.len <= N);
        if self.len == N || index > self.len {
            return Err(FullError(value));
        }

        let shift = self.len.wrapping_sub(index);
        let base = self.buf.as_mut_ptr();
        // SAFETY: `index <= self.len < N`.
        let dst = unsafe { base.add(index) };
        if shift > 0 {
            // SAFETY: `index + 1 + shift == self.len + 1 <= N`.
            let dst_next = unsafe { dst.add(1) };
            // SAFETY: Overlapping right-shift of `shift` initialized elements within `self.buf`.
            unsafe {
                ptr::copy(dst, dst_next, shift);
            }
        }
        // SAFETY: `dst` is valid and aligned for `MaybeUninit<T>`.
        let written = unsafe { (*dst).write(value) };
        self.len = self.len.wrapping_add(1);
        invariant!(self.len <= N);
        Ok(written)
    }

    /// Removes and returns the last element, or `None` if empty.
    #[inline]
    #[allow(unsafe_code)]
    pub fn pop(&mut self) -> Option<T> {
        invariant!(self.len <= N);
        if self.len == 0 {
            return None;
        }

        let idx = self.len.wrapping_sub(1);
        self.len = idx;
        // SAFETY: `idx < N` and was initialized.
        let slot = unsafe { self.buf.as_mut_ptr().add(idx) };
        // SAFETY: `slot` holds an initialized `T`.
        let val = unsafe { ptr::read(slot.cast::<T>()) };
        Self::poison_range(slot, 1);
        Some(val)
    }

    /// Removes the element at `index` in `O(1)` by moving the last element into its slot.
    #[inline]
    #[allow(unsafe_code)]
    pub fn swap_remove(&mut self, index: usize) -> Option<T> {
        invariant!(self.len <= N);
        if index >= self.len {
            return None;
        }

        let last = self.len.wrapping_sub(1);
        self.len = last;
        let base = self.buf.as_mut_ptr();
        // SAFETY: `index <= last < N`.
        let hole = unsafe { base.add(index) };
        // SAFETY: `hole` holds an initialized `T`.
        let removed = unsafe { ptr::read(hole.cast::<T>()) };

        // SAFETY: `last < N`.
        let tail = unsafe { base.add(last) };
        if index != last {
            // SAFETY: `tail` and `hole` are distinct valid slots inside `self.buf`.
            unsafe {
                ptr::copy_nonoverlapping(tail, hole, 1);
            }
        }
        Self::poison_range(tail, 1);
        Some(removed)
    }

    /// Removes the element at `index`, shifting subsequent elements left.
    #[allow(unsafe_code)]
    pub fn remove(&mut self, index: usize) -> Option<T> {
        invariant!(self.len <= N);
        if index >= self.len {
            return None;
        }

        let new_len = self.len.wrapping_sub(1);
        self.len = new_len;
        let base = self.buf.as_mut_ptr();
        // SAFETY: `index < old_len <= N`.
        let hole = unsafe { base.add(index) };
        // SAFETY: `hole` holds an initialized `T`.
        let removed = unsafe { ptr::read(hole.cast::<T>()) };

        let shift = new_len.wrapping_sub(index);
        if shift > 0 {
            // SAFETY: `index + 1 <= old_len <= N`.
            let src = unsafe { base.add(index.wrapping_add(1)) };
            // SAFETY: Overlapping shift of `shift` initialized slots within `self.buf`.
            unsafe {
                ptr::copy(src, hole, shift);
            }
        }

        // SAFETY: `new_len < N`.
        let vacated = unsafe { base.add(new_len) };
        Self::poison_range(vacated, 1);
        Some(removed)
    }

    /// Shortens the vector to `new_len`, dropping excess elements. No-op if `new_len >= len`.
    #[allow(unsafe_code)]
    pub fn truncate(&mut self, new_len: usize) {
        invariant!(self.len <= N);
        if new_len >= self.len {
            return;
        }

        let drop_count = self.len.wrapping_sub(new_len);
        self.len = new_len;
        // SAFETY: `new_len < old_len <= N`.
        let tail_uninit = unsafe { self.buf.as_mut_ptr().add(new_len) };

        if mem::needs_drop::<T>() {
            let tail = ptr::slice_from_raw_parts_mut(tail_uninit.cast::<T>(), drop_count);
            // SAFETY: `new_len..old_len` were initialized and are now outside `0..self.len`.
            unsafe {
                ptr::drop_in_place(tail);
            }
        }

        Self::poison_range(tail_uninit, drop_count);
    }

    /// Drops all initialized elements and resets `len` to `0`.
    #[inline]
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Retains only elements for which `keep` returns `true`, preserving order.
    #[allow(unsafe_code)]
    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&mut T) -> bool,
    {
        invariant!(self.len <= N);
        let old_len = self.len;
        // Set `len = 0` before calling `keep` so unwinding (in downstream non-abort builds)
        // can never double-drop already-moved or dropped elements.
        self.len = 0;
        let base = self.buf.as_mut_ptr();
        let mut read = 0usize;
        let mut write = 0usize;

        while read < old_len {
            // SAFETY: `read < old_len <= N` and holds an initialized `T`.
            let src = unsafe { base.add(read) };
            // SAFETY: `src` is valid and uniquely borrowed for `&mut T`.
            let item = unsafe { &mut *src.cast::<T>() };
            if keep(item) {
                if write != read {
                    // SAFETY: `write < read < old_len <= N`.
                    let dst = unsafe { base.add(write) };
                    // SAFETY: `src` and `dst` are disjoint valid slots inside `self.buf`.
                    unsafe {
                        ptr::copy_nonoverlapping(src, dst, 1);
                    }
                }
                write = write.wrapping_add(1);
            } else if mem::needs_drop::<T>() {
                // SAFETY: `src` holds an initialized `T` that will not be read again.
                unsafe {
                    ptr::drop_in_place(src.cast::<T>());
                }
            }
            read = read.wrapping_add(1);
        }

        self.len = write;
        if write < old_len {
            // SAFETY: `write < old_len <= N`.
            let tail = unsafe { base.add(write) };
            Self::poison_range(tail, old_len.wrapping_sub(write));
        }
        invariant!(self.len <= old_len);
    }

    /// Batch-appends `count` elements produced by `f(0..count)`, or returns [`CapError`] untouched.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_extend_with<F>(&mut self, count: usize, mut f: F) -> Result<&mut [T], CapError>
    where
        F: FnMut(usize) -> T,
    {
        invariant!(self.len <= N);
        if count > self.remaining() {
            return Err(CapError);
        }

        let start = self.len;
        let base = self.buf.as_mut_ptr();
        let mut i = 0usize;
        while i < count {
            let val = f(i);
            let idx = start.wrapping_add(i);
            // SAFETY: `idx < N`.
            let slot = unsafe { base.add(idx) };
            // SAFETY: `slot` is valid and aligned for `MaybeUninit<T>`.
            let _ = unsafe { (*slot).write(val) };
            i = i.wrapping_add(1);
            self.len = start.wrapping_add(i);
        }

        // SAFETY: `start + count == self.len <= N`.
        let ptr = unsafe { base.add(start).cast::<T>() };
        // SAFETY: `start..start + count` are all initialized.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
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

    #[inline]
    #[allow(unsafe_code)]
    const fn poison_range(ptr: *mut MaybeUninit<T>, count: usize) {
        #[cfg(miri)]
        if count > 0 {
            let mut i = 0usize;
            while i < count {
                // SAFETY: Caller guarantees `[ptr..ptr + count)` is vacated storage in `self.buf`.
                let slot = unsafe { ptr.add(i) };
                // SAFETY: Writing `MaybeUninit::uninit()` marks vacated slots uninitialized under Miri.
                unsafe {
                    ptr::write(slot, MaybeUninit::uninit());
                }
                i = i.wrapping_add(1);
            }
        }
        #[cfg(not(miri))]
        {
            let _ = (ptr, count);
        }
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
    #[allow(unsafe_code)]
    pub fn try_extend_copied(&mut self, src: &[T]) -> Result<&mut [T], CapError> {
        invariant!(self.len <= N);
        if src.len() > self.remaining() {
            return Err(CapError);
        }

        let start = self.len;
        let count = src.len();
        // SAFETY: `start + count <= N`.
        let dst = unsafe { self.buf.as_mut_ptr().add(start).cast::<T>() };
        if count > 0 {
            // SAFETY: `src` and `dst` do not overlap (`&mut self` vs `&[T]`) and both hold `count` valid slots.
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), dst, count);
            }
        }
        self.len = start.wrapping_add(count);
        invariant!(self.len <= N);
        // SAFETY: `start..self.len` are now initialized.
        Ok(unsafe { slice::from_raw_parts_mut(dst, count) })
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
    #[allow(unsafe_code)]
    pub fn try_extend_zeroed(&mut self, count: usize) -> Result<&mut [T], CapError> {
        invariant!(self.len <= N);
        if count > self.remaining() {
            return Err(CapError);
        }

        let start = self.len;
        // SAFETY: `start + count <= N`.
        let dst = unsafe { self.buf.as_mut_ptr().add(start).cast::<T>() };
        if count > 0 {
            // SAFETY: `T: Zeroable` guarantees all-zero bytes are a valid `T` value.
            unsafe {
                ptr::write_bytes(dst, 0, count);
            }
        }
        self.len = start.wrapping_add(count);
        invariant!(self.len <= N);
        // SAFETY: `start..self.len` are initialized zeroed `T` values.
        Ok(unsafe { slice::from_raw_parts_mut(dst, count) })
    }
}

impl<T, const N: usize> From<[T; N]> for InlineVec<T, N> {
    #[inline]
    #[allow(unsafe_code)]
    fn from(arr: [T; N]) -> Self {
        let arr = ManuallyDrop::new(arr);
        let mut buf = [const { MaybeUninit::<T>::uninit() }; N];
        if N > 0 {
            // SAFETY: Copying `N` initialized elements from `ManuallyDrop<[T; N]>` into `[MaybeUninit<T>; N]`.
            unsafe {
                ptr::copy_nonoverlapping(arr.as_ptr(), buf.as_mut_ptr().cast::<T>(), N);
            }
        }
        Self { buf, len: N }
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
        let count = self.tail.wrapping_sub(self.head);
        // SAFETY: `head <= tail <= N` and `head..tail` are initialized.
        let ptr = unsafe { self.buf.as_ptr().add(self.head).cast::<T>() };
        // SAFETY: `[ptr..ptr + count]` are initialized elements.
        unsafe { slice::from_raw_parts(ptr, count) }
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
        // SAFETY: `idx < self.tail <= N` and holds an initialized `T`.
        let slot = unsafe { self.buf.as_ptr().add(idx) };
        // SAFETY: Taking ownership of initialized `T` once.
        Some(unsafe { ptr::read(slot.cast::<T>()) })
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
        // SAFETY: `self.head <= idx < old_tail <= N` and holds an initialized `T`.
        let slot = unsafe { self.buf.as_ptr().add(idx) };
        // SAFETY: Taking ownership of initialized `T` once.
        Some(unsafe { ptr::read(slot.cast::<T>()) })
    }
}

impl<T, const N: usize> ExactSizeIterator for InlineVecIntoIter<T, N> {}
impl<T, const N: usize> FusedIterator for InlineVecIntoIter<T, N> {}

impl<T, const N: usize> Drop for InlineVecIntoIter<T, N> {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if mem::needs_drop::<T>() && self.head < self.tail {
            let count = self.tail.wrapping_sub(self.head);
            // SAFETY: `head..tail` are remaining initialized elements.
            let ptr = unsafe { self.buf.as_mut_ptr().add(self.head).cast::<T>() };
            let slice_ptr = ptr::slice_from_raw_parts_mut(ptr, count);
            self.head = self.tail;
            // SAFETY: Dropping remaining initialized elements exactly once.
            unsafe {
                ptr::drop_in_place(slice_ptr);
            }
        }
    }
}

impl<T, const N: usize> IntoIterator for InlineVec<T, N> {
    type Item = T;
    type IntoIter = InlineVecIntoIter<T, N>;

    #[inline]
    #[allow(unsafe_code)]
    fn into_iter(self) -> Self::IntoIter {
        let this = ManuallyDrop::new(self);
        let tail = this.len;
        // SAFETY: Reading `[MaybeUninit<T>; N]` bitwise out of `ManuallyDrop<InlineVec>` transfers
        // ownership of the initialized `0..tail` prefix to `InlineVecIntoIter`.
        let buf = unsafe { ptr::read(ptr::addr_of!(this.buf)) };
        InlineVecIntoIter { buf, head: 0, tail }
    }
}
