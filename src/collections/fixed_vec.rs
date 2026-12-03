use core::fmt;
use core::mem::{self, ManuallyDrop, MaybeUninit};
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::slice;

use crate::alloc::{AllocError, Arena, Zeroable};

use super::{CapError, FullError};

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
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        self.clear();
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
        self.buf.len() - self.len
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
    #[allow(unsafe_code)]
    pub const fn as_slice(&self) -> &[T] {
        let ptr = self.buf.as_ptr().cast::<T>();
        // SAFETY: `0..self.len` elements are initialized within `self.buf`.
        unsafe { slice::from_raw_parts(ptr, self.len) }
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_mut_slice(&mut self) -> &mut [T] {
        let ptr = self.buf.as_mut_ptr().cast::<T>();
        // SAFETY: `0..self.len` elements are initialized within uniquely borrowed `self.buf`.
        unsafe { slice::from_raw_parts_mut(ptr, self.len) }
    }

    /// Returns the uninitialized tail `len..capacity` for direct kernel/DMA writes.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<T>] {
        let rem = self.buf.len() - self.len;
        // SAFETY: `self.len <= self.buf.len()`.
        let ptr = unsafe { self.buf.as_mut_ptr().add(self.len) };
        // SAFETY: `[ptr..ptr + rem]` is the disjoint tail of `self.buf`.
        unsafe { slice::from_raw_parts_mut(ptr, rem) }
    }

    /// Sets the initialized length after writing into [`Self::spare_capacity_mut`].
    ///
    /// # Safety
    ///
    /// `new_len` must be `<= self.capacity()`, and every element in `0..new_len` must be initialized.
    #[inline]
    #[allow(unsafe_code)]
    pub const unsafe fn set_len(&mut self, new_len: usize) {
        debug_assert!(new_len <= self.buf.len());
        self.len = new_len;
    }

    /// Appends `value`, returning it intact inside [`FullError`] if the vector is full.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_push(&mut self, value: T) -> Result<&mut T, FullError<T>> {
        if self.len == self.buf.len() {
            return Err(FullError(value));
        }

        let idx = self.len;
        // SAFETY: `idx < self.buf.len()`.
        let slot = unsafe { self.buf.as_mut_ptr().add(idx) };
        // SAFETY: `slot` is valid and aligned for `MaybeUninit<T>`.
        let written = unsafe { (*slot).write(value) };
        self.len = idx + 1;
        Ok(written)
    }

    /// Removes and returns the last element, or `None` if empty.
    #[inline]
    #[allow(unsafe_code)]
    pub const fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }

        let idx = self.len - 1;
        self.len = idx;
        // SAFETY: `idx < self.buf.len()` and was initialized.
        let slot = unsafe { self.buf.as_mut_ptr().add(idx) };
        // SAFETY: `slot` holds an initialized `T` that we now take ownership of.
        let val = unsafe { ptr::read(slot.cast::<T>()) };
        Self::poison_range(slot, 1);
        Some(val)
    }

    /// Removes the element at `index` in `O(1)` by moving the last element into its place.
    /// Returns `None` if `index >= self.len()`.
    #[inline]
    #[allow(unsafe_code)]
    pub const fn swap_remove(&mut self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }

        let last = self.len - 1;
        self.len = last;
        let base = self.buf.as_mut_ptr();
        // SAFETY: `index <= last < self.buf.len()`.
        let hole = unsafe { base.add(index) };
        // SAFETY: `hole` holds an initialized `T`.
        let removed = unsafe { ptr::read(hole.cast::<T>()) };

        // SAFETY: `last < self.buf.len()`.
        let tail = unsafe { base.add(last) };
        if index != last {
            // SAFETY: `tail` and `hole` are distinct valid slots; moves initialized `T` to `hole`.
            unsafe {
                ptr::copy_nonoverlapping(tail, hole, 1);
            }
        }
        Self::poison_range(tail, 1);
        Some(removed)
    }

    /// Removes the element at `index`, shifting subsequent elements left.
    /// Returns `None` if `index >= self.len()`.
    #[allow(unsafe_code)]
    pub const fn remove(&mut self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }

        let new_len = self.len - 1;
        self.len = new_len;
        let base = self.buf.as_mut_ptr();
        // SAFETY: `index < old_len <= self.buf.len()`.
        let hole = unsafe { base.add(index) };
        // SAFETY: `hole` holds an initialized `T`.
        let removed = unsafe { ptr::read(hole.cast::<T>()) };

        let shift = new_len - index;
        if shift > 0 {
            // SAFETY: `index + 1 <= old_len <= self.buf.len()`.
            let src = unsafe { base.add(index + 1) };
            // SAFETY: Overlapping shift of `shift` initialized slots within `self.buf`.
            unsafe {
                ptr::copy(src, hole, shift);
            }
        }

        // SAFETY: `new_len < self.buf.len()`.
        let vacated = unsafe { base.add(new_len) };
        Self::poison_range(vacated, 1);
        Some(removed)
    }

    /// Shortens the vector to `new_len`, dropping excess elements. No-op if `new_len >= len`.
    #[allow(unsafe_code)]
    pub fn truncate(&mut self, new_len: usize) {
        if new_len >= self.len {
            return;
        }

        let drop_count = self.len - new_len;
        self.len = new_len;
        // SAFETY: `new_len < old_len <= self.buf.len()`.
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

    /// Copies as many elements from `src` as fit, returning the count appended.
    #[inline]
    #[allow(unsafe_code)]
    pub fn extend_copied(&mut self, src: &[T]) -> usize
    where
        T: Copy,
    {
        let n = src.len().min(self.remaining());
        if n > 0 {
            // SAFETY: `self.len + n <= self.buf.len()`.
            let dst = unsafe { self.buf.as_mut_ptr().add(self.len) }.cast::<T>();
            // SAFETY: `src` and `self.buf` are disjoint valid buffers of at least `n` elements.
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), dst, n);
            }
            self.len += n;
        }
        n
    }

    /// All-or-nothing batch append of `src`, returning the newly appended mutable slice.
    #[inline]
    #[allow(unsafe_code)]
    pub const fn try_extend_copied(&mut self, src: &[T]) -> Result<&mut [T], CapError>
    where
        T: Copy,
    {
        let n = src.len();
        if n > self.remaining() {
            return Err(CapError);
        }

        let start = self.len;
        // SAFETY: `start + n <= self.buf.len()`.
        let dst = unsafe { self.buf.as_mut_ptr().add(start) }.cast::<T>();
        if n > 0 {
            // SAFETY: `src` and `self.buf` are disjoint valid buffers of at least `n` elements.
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), dst, n);
            }
            self.len = start + n;
        }

        // SAFETY: `dst[..n]` is now initialized within `self.buf`.
        Ok(unsafe { slice::from_raw_parts_mut(dst, n) })
    }

    /// All-or-nothing batch append of `count` zeroed elements.
    #[inline]
    #[allow(unsafe_code)]
    pub const fn try_extend_zeroed(&mut self, count: usize) -> Result<&mut [T], CapError>
    where
        T: Zeroable,
    {
        if count > self.remaining() {
            return Err(CapError);
        }

        let start = self.len;
        // SAFETY: `start + count <= self.buf.len()`.
        let dst = unsafe { self.buf.as_mut_ptr().add(start) }.cast::<T>();
        if count > 0 {
            // SAFETY: `dst` is uniquely valid and aligned for `count` elements of `T: Zeroable`.
            unsafe {
                ptr::write_bytes(dst, 0, count);
            }
            self.len = start + count;
        }

        // SAFETY: `dst[..count]` is now zero-initialized (`T: Zeroable`).
        Ok(unsafe { slice::from_raw_parts_mut(dst, count) })
    }

    /// All-or-nothing batch append of `count` elements produced by `init(index)`.
    #[allow(unsafe_code)]
    pub fn try_extend_with<F>(&mut self, count: usize, mut init: F) -> Result<&mut [T], CapError>
    where
        F: FnMut(usize) -> T,
    {
        struct PrefixGuard<T> {
            ptr: *mut T,
            written: usize,
        }

        impl<T> Drop for PrefixGuard<T> {
            fn drop(&mut self) {
                if mem::needs_drop::<T>() && self.written > 0 {
                    let s = ptr::slice_from_raw_parts_mut(self.ptr, self.written);
                    // SAFETY: `0..self.written` elements were initialized before unwind.
                    unsafe {
                        ptr::drop_in_place(s);
                    }
                }
            }
        }

        if count > self.remaining() {
            return Err(CapError);
        }

        let start = self.len;
        // SAFETY: `start + count <= self.buf.len()`.
        let base = unsafe { self.buf.as_mut_ptr().add(start) }.cast::<T>();
        let mut guard = PrefixGuard {
            ptr: base,
            written: 0,
        };

        let mut i = 0usize;
        while i < count {
            let val = init(i);
            // SAFETY: `i < count` within `base`.
            let dst = unsafe { guard.ptr.add(i) };
            // SAFETY: `dst` is valid and aligned for `T`.
            unsafe {
                ptr::write(dst, val);
            }
            i += 1;
            guard.written = i;
        }

        let final_ptr = guard.ptr;
        mem::forget(guard);
        self.len = start + count;

        // SAFETY: `final_ptr[..count]` is fully initialized within `self.buf`.
        Ok(unsafe { slice::from_raw_parts_mut(final_ptr, count) })
    }

    /// Retains only elements for which `keep` returns `true`, preserving order.
    #[allow(unsafe_code)]
    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&mut T) -> bool,
    {
        let old_len = self.len;
        let base = self.buf.as_mut_ptr();
        let mut write = 0usize;
        let mut read = 0usize;

        while read < old_len {
            // SAFETY: `read < old_len <= self.buf.len()`.
            let src = unsafe { base.add(read) };
            // SAFETY: `src` is initialized.
            let should_keep = keep(unsafe { &mut *src.cast::<T>() });
            if should_keep {
                if write != read {
                    // SAFETY: `write < read < old_len`.
                    let dst = unsafe { base.add(write) };
                    // SAFETY: `src` and `dst` are disjoint; moves initialized `T` to `dst`.
                    unsafe {
                        ptr::copy_nonoverlapping(src, dst, 1);
                    }
                }
                write += 1;
            } else if mem::needs_drop::<T>() {
                // SAFETY: `src` is initialized and will not be kept.
                unsafe {
                    ptr::drop_in_place(src.cast::<T>());
                }
            }
            read += 1;
        }

        self.len = write;
        if write < old_len {
            // SAFETY: `write < old_len <= self.buf.len()`.
            let tail = unsafe { base.add(write) };
            Self::poison_range(tail, old_len - write);
        }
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
        let ptr = buf.as_mut_ptr().cast::<T>();
        // SAFETY: `0..len` elements are initialized in `buf`, which has lifetime `'a`.
        unsafe { slice::from_raw_parts_mut(ptr, len) }
    }

    #[inline]
    #[allow(unsafe_code)]
    const fn poison_range(ptr: *mut MaybeUninit<T>, count: usize) {
        #[cfg(miri)]
        if size_of::<T>() > 0 && count > 0 {
            // SAFETY: `ptr` uniquely owns `count` uninitialized `MaybeUninit<T>` slots.
            unsafe {
                crate::sys::miri_mark_uninit(ptr.cast::<u8>(), count * size_of::<T>());
            }
        }
        #[cfg(not(miri))]
        {
            let _ = (ptr, count);
        }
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

impl<T: PartialEq, U: AsRef<[T]> + ?Sized> PartialEq<U> for FixedVec<'_, T> {
    #[inline]
    fn eq(&self, other: &U) -> bool {
        self.as_slice() == other.as_ref()
    }
}

impl<T: Eq> Eq for FixedVec<'_, T> {}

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
