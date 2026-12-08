use core::borrow::{Borrow, BorrowMut};
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::mem::{self, ManuallyDrop, MaybeUninit};
use core::ops::{Deref, DerefMut};
use core::slice;

use carbyne_alloc::{AllocError, Arena, Zeroable};

use super::{CapError, FullError, uninit_buf};

/// Bounded contiguous vector backed by a caller-owned `&'a mut [MaybeUninit<T>]` slice.
///
/// Tracks an initialized prefix `0..len` with zero implicit reallocation. Works identically over
/// an [`Arena`] allocation or a stack `[MaybeUninit<T>; N]` array.
pub struct FixedVec<'a, T> {
    buf: &'a mut [MaybeUninit<T>],
    len: usize,
}

impl<T: fmt::Debug> fmt::Debug for FixedVec<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice().iter()).finish()
    }
}

impl<T> Drop for FixedVec<'_, T> {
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

impl<'a, T> FixedVec<'a, T> {
    /// Wraps an uninitialized slice as an empty `FixedVec`.
    #[must_use]
    #[inline]
    pub const fn from_uninit_slice(buf: &'a mut [MaybeUninit<T>]) -> Self {
        Self { buf, len: 0 }
    }

    /// Carves an empty `FixedVec` with room for `capacity` elements from `arena` in `O(1)`.
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize) -> Result<Self, AllocError> {
        let buf = arena.alloc_uninit::<T>(capacity)?;
        Ok(Self { buf, len: 0 })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().wrapping_sub(self.len)
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == self.buf.len()
    }

    #[must_use]
    #[inline]
    pub const fn as_slice(&self) -> &[T] {
        uninit_buf::as_slice(self.buf, self.len)
    }

    #[must_use]
    #[inline]
    pub const fn as_mut_slice(&mut self) -> &mut [T] {
        uninit_buf::as_mut_slice(self.buf, self.len)
    }

    /// Returns the uninitialized tail `len..capacity` for direct kernel/DMA writes.
    #[must_use]
    #[inline]
    pub const fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<T>] {
        self.buf.split_at_mut(self.len).1
    }

    /// Sets the initialized length after writing into [`Self::spare_capacity_mut`].
    ///
    /// # Safety
    ///
    /// `new_len` must be `<= self.capacity()`, and every element in `0..new_len` must be initialized.
    #[inline]
    #[allow(unsafe_code)]
    pub unsafe fn set_len(&mut self, new_len: usize) {
        carbyne_sys::invariant!(new_len <= self.buf.len());
        self.len = new_len;
    }

    /// Appends `value`, returning it intact inside [`FullError`] if the vector is full.
    #[inline]
    pub fn try_push(&mut self, value: T) -> Result<&mut T, FullError<T>> {
        let idx = self.len;
        let Some(slot) = self.buf.get_mut(idx) else {
            return Err(FullError(value));
        };

        let written = slot.write(value);
        self.len = idx.wrapping_add(1);
        Ok(written)
    }

    /// Removes and returns the last element, or `None` if empty.
    #[inline]
    pub const fn pop(&mut self) -> Option<T> {
        uninit_buf::pop(self.buf, &mut self.len)
    }

    /// Removes the element at `index` in `O(1)` by moving the last element into its place.
    /// Returns `None` if `index >= self.len()`.
    #[inline]
    pub const fn swap_remove(&mut self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }

        let last = self.len.wrapping_sub(1);
        self.buf.swap(index, last);
        self.pop()
    }

    /// Removes the element at `index`, shifting subsequent elements left.
    /// Returns `None` if `index >= self.len()`.
    pub const fn remove(&mut self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }

        self.as_mut_slice().split_at_mut(index).1.rotate_left(1);
        self.pop()
    }

    /// Shortens the vector to `new_len`, dropping excess elements. No-op if `new_len >= len`.
    pub fn truncate(&mut self, new_len: usize) {
        uninit_buf::truncate(self.buf, &mut self.len, new_len);
    }

    /// Drops all initialized elements and resets `len` to `0`.
    #[inline]
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Copies as many elements from `src` as fit, returning the count appended.
    #[inline]
    pub fn extend_copied(&mut self, src: &[T]) -> usize
    where
        T: Copy,
    {
        let n = src.len().min(self.remaining());
        if n > 0
            && let Some(src_prefix) = src.get(..n)
            && let Some(dst) = self.spare_capacity_mut().get_mut(..n)
        {
            let _ = dst.write_copy_of_slice(src_prefix);
            self.len = self.len.wrapping_add(n);
        }

        n
    }

    /// All-or-nothing batch append of `src`, returning the newly appended mutable slice.
    #[inline]
    pub fn try_extend_copied(&mut self, src: &[T]) -> Result<&mut [T], CapError>
    where
        T: Copy,
    {
        let n = src.len();
        let Some(dst) = self.buf.split_at_mut(self.len).1.get_mut(..n) else {
            return Err(CapError);
        };

        let written = dst.write_copy_of_slice(src);
        self.len = self.len.wrapping_add(n);
        Ok(written)
    }

    /// All-or-nothing append of a fixed-size array `items`, returning the appended array reference.
    #[inline]
    pub const fn try_extend_array<const N: usize>(
        &mut self,
        items: [T; N],
    ) -> Result<&mut [T; N], CapError>
    where
        T: Copy,
    {
        let Some((dst, _)) = self
            .buf
            .split_at_mut(self.len)
            .1
            .split_first_chunk_mut::<N>()
        else {
            return Err(CapError);
        };

        let written = dst.write_copy_of_slice(&items);
        let Some(arr) = written.as_mut_array::<N>() else {
            return Err(CapError);
        };

        self.len = self.len.wrapping_add(N);
        Ok(arr)
    }

    /// All-or-nothing append of `len` elements copied from `self[self.len() - dist..]`.
    ///
    /// Handles overlapping RLE matches (`dist < len`) in place via logarithmic period doubling
    /// with zero intermediate buffers and zero `unsafe`.
    #[inline]
    pub fn try_extend_from_within(&mut self, dist: usize, len: usize) -> Result<(), CapError>
    where
        T: Copy,
    {
        if dist == 0 || dist > self.len {
            return Err(CapError);
        }

        let Some(new_len) = self.len.checked_add(len) else {
            return Err(CapError);
        };

        if new_len > self.buf.len() {
            return Err(CapError);
        }

        if len == 0 {
            return Ok(());
        }

        let cur = self.len;
        let (init, spare) = self.buf.split_at_mut(cur);
        let Some(out) = spare.get_mut(..len) else {
            return Err(CapError);
        };

        if dist == 1 {
            if let Some(&val) = init.get(cur - 1) {
                out.fill(val);
            }
        } else if dist >= len {
            let start = cur - dist;
            if let Some(src) = init.get(start..start + len) {
                out.copy_from_slice(src);
            }
        } else {
            // Overlapping match: copy initial `dist` elements, then double in-place inside `out`.
            let start = cur - dist;
            if let (Some(src), Some(first)) = (init.get(start..cur), out.get_mut(..dist)) {
                first.copy_from_slice(src);
            }

            let mut written = dist;
            while written < len {
                let step = written.min(len - written);
                let (filled, rest) = out.split_at_mut(written);
                if let (Some(src), Some(target)) = (filled.get(..step), rest.get_mut(..step)) {
                    target.copy_from_slice(src);
                }

                written += step;
            }
        }

        self.len = new_len;
        Ok(())
    }

    /// All-or-nothing batch append of `count` zeroed elements.
    #[inline]
    pub fn try_extend_zeroed(&mut self, count: usize) -> Result<&mut [T], CapError>
    where
        T: Zeroable,
    {
        let Some(dst) = self.buf.split_at_mut(self.len).1.get_mut(..count) else {
            return Err(CapError);
        };

        let written = carbyne_alloc::zero_init_slice(dst);
        self.len = self.len.wrapping_add(count);
        Ok(written)
    }

    /// All-or-nothing batch append of `count` elements produced by `init(index)`.
    pub fn try_extend_with<F>(&mut self, count: usize, init: F) -> Result<&mut [T], CapError>
    where
        F: FnMut(usize) -> T,
    {
        let Some(dst) = self.buf.split_at_mut(self.len).1.get_mut(..count) else {
            return Err(CapError);
        };

        let written = carbyne_alloc::init_slice_with(dst, init);
        self.len = self.len.wrapping_add(count);
        Ok(written)
    }

    /// Retains only elements for which `keep` returns `true`, preserving order.
    pub fn retain<F>(&mut self, keep: F)
    where
        F: FnMut(&mut T) -> bool,
    {
        uninit_buf::retain(self.buf, &mut self.len, keep);
    }

    /// Consumes the vector without dropping its elements and returns the initialized prefix
    /// tied to the original backing lifetime `'a`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn into_slice(self) -> &'a mut [T] {
        let mut me = ManuallyDrop::new(self);
        let len = me.len;
        let buf = mem::take(&mut me.buf);
        let (init, _) = buf.split_at_mut(len);
        // SAFETY: `0..len` elements are initialized in `buf`, which has lifetime `'a`.
        unsafe { init.assume_init_mut() }
    }
}

impl<T> Deref for FixedVec<'_, T> {
    type Target = [T];

    #[inline]
    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> DerefMut for FixedVec<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T> AsRef<[T]> for FixedVec<'_, T> {
    #[inline]
    fn as_ref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> AsMut<[T]> for FixedVec<'_, T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T> Borrow<[T]> for FixedVec<'_, T> {
    #[inline]
    fn borrow(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> BorrowMut<[T]> for FixedVec<'_, T> {
    #[inline]
    fn borrow_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T: PartialEq, U: AsRef<[T]> + ?Sized> PartialEq<U> for FixedVec<'_, T> {
    #[inline]
    fn eq(&self, other: &U) -> bool {
        self.as_slice() == other.as_ref()
    }
}

impl<T: Eq> Eq for FixedVec<'_, T> {}

impl<T: PartialOrd> PartialOrd for FixedVec<'_, T> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.as_slice().partial_cmp(other.as_slice())
    }
}

impl<T: Ord> Ord for FixedVec<'_, T> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl<T: Hash> Hash for FixedVec<'_, T> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl<'b, T> IntoIterator for &'b FixedVec<'_, T> {
    type Item = &'b T;
    type IntoIter = slice::Iter<'b, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<'b, T> IntoIterator for &'b mut FixedVec<'_, T> {
    type Item = &'b mut T;
    type IntoIter = slice::IterMut<'b, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_mut_slice().iter_mut()
    }
}
