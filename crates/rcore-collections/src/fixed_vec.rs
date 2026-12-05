use core::borrow::{Borrow, BorrowMut};
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::mem::{self, ManuallyDrop, MaybeUninit};
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::slice;

use rcore_alloc::{AllocError, Arena, Zeroable};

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
        let rem = self.buf.len().wrapping_sub(self.len);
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
        self.len = idx.wrapping_add(1);
        Ok(written)
    }

    /// Removes and returns the last element, or `None` if empty.
    #[inline]
    #[allow(unsafe_code)]
    pub const fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }

        let idx = self.len.wrapping_sub(1);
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

        let last = self.len.wrapping_sub(1);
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

        let new_len = self.len.wrapping_sub(1);
        self.len = new_len;
        let base = self.buf.as_mut_ptr();
        // SAFETY: `index < old_len <= self.buf.len()`.
        let hole = unsafe { base.add(index) };
        // SAFETY: `hole` holds an initialized `T`.
        let removed = unsafe { ptr::read(hole.cast::<T>()) };

        let shift = new_len.wrapping_sub(index);
        if shift > 0 {
            // SAFETY: `index + 1 <= old_len <= self.buf.len()`.
            let src = unsafe { base.add(index.wrapping_add(1)) };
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

        let drop_count = self.len.wrapping_sub(new_len);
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
            let start = self.len;
            if size_of::<T>() > 0 {
                // SAFETY: `start + n <= self.buf.len()`.
                let dst = unsafe { self.buf.as_mut_ptr().add(start) }.cast::<u8>();
                // SAFETY: `src` and `self.buf` are disjoint valid buffers of at least `n * size_of::<T>()` bytes.
                let _ = unsafe {
                    rcore_sys::mem::copy_nonoverlapping_bytes(
                        dst,
                        src.as_ptr().cast::<u8>(),
                        n.wrapping_mul(size_of::<T>()),
                    )
                };
            }
            self.len = start.wrapping_add(n);
        }
        n
    }

    /// All-or-nothing batch append of `src`, returning the newly appended mutable slice.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_extend_copied(&mut self, src: &[T]) -> Result<&mut [T], CapError>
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
            if size_of::<T>() > 0 {
                // SAFETY: `src` and `self.buf` are disjoint valid buffers of at least `n * size_of::<T>()` bytes.
                let _ = unsafe {
                    rcore_sys::mem::copy_nonoverlapping_bytes(
                        dst.cast::<u8>(),
                        src.as_ptr().cast::<u8>(),
                        n.wrapping_mul(size_of::<T>()),
                    )
                };
            }
            self.len = start.wrapping_add(n);
        }

        // SAFETY: `dst[..n]` is now initialized within `self.buf`.
        Ok(unsafe { slice::from_raw_parts_mut(dst, n) })
    }

    /// All-or-nothing append of a fixed-size array `items`, returning the appended array reference.
    #[inline]
    #[allow(unsafe_code)]
    pub const fn try_extend_array<const N: usize>(
        &mut self,
        items: [T; N],
    ) -> Result<&mut [T; N], CapError>
    where
        T: Copy,
    {
        if N > self.remaining() {
            return Err(CapError);
        }

        let start = self.len;
        // SAFETY: `start + N <= self.buf.len()`.
        let dst = unsafe { self.buf.as_mut_ptr().add(start) }.cast::<[T; N]>();
        if N > 0 {
            if size_of::<T>() > 0 {
                // SAFETY: `dst` is valid and aligned for `[T; N]`.
                unsafe {
                    ptr::write(dst, items);
                }
            }
            self.len = start.wrapping_add(N);
        }

        // SAFETY: `dst` is now initialized within `self.buf`.
        Ok(unsafe { &mut *dst })
    }

    /// All-or-nothing batch append of `count` zeroed elements.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_extend_zeroed(&mut self, count: usize) -> Result<&mut [T], CapError>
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
            if size_of::<T>() > 0 {
                // SAFETY: `dst` is uniquely valid for `count * size_of::<T>()` bytes.
                let _ = unsafe {
                    rcore_sys::mem::fill_bytes(
                        dst.cast::<u8>(),
                        0,
                        count.wrapping_mul(size_of::<T>()),
                    )
                };
            }
            self.len = start.wrapping_add(count);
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
            i = i.wrapping_add(1);
            guard.written = i;
        }

        let final_ptr = guard.ptr;
        mem::forget(guard);
        self.len = start.wrapping_add(count);

        // SAFETY: `final_ptr[..count]` is fully initialized within `self.buf`.
        Ok(unsafe { slice::from_raw_parts_mut(final_ptr, count) })
    }

    /// Retains only elements for which `keep` returns `true`, preserving order.
    #[allow(unsafe_code)]
    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&mut T) -> bool,
    {
        struct RetainGuard<T> {
            buf_ptr: *mut MaybeUninit<T>,
            len_ptr: *mut usize,
            old_len: usize,
            read: usize,
            write: usize,
        }

        impl<T> Drop for RetainGuard<T> {
            fn drop(&mut self) {
                let unvisited = self.old_len.wrapping_sub(self.read);
                let base = self.buf_ptr;
                if unvisited > 0 && self.write != self.read {
                    // SAFETY: `self.read + unvisited == self.old_len <= capacity`.
                    let src = unsafe { base.add(self.read) };
                    // SAFETY: `self.write < self.read`, so `self.write + unvisited < self.old_len`.
                    let dst = unsafe { base.add(self.write) };
                    // SAFETY: Shifts unvisited initialized items into the compacted prefix on unwind.
                    unsafe {
                        ptr::copy(src, dst, unvisited);
                    }
                }
                let final_len = self.write.wrapping_add(unvisited);
                // SAFETY: `self.len_ptr` points to `FixedVec::len` for the duration of `retain`.
                unsafe {
                    *self.len_ptr = final_len;
                }
                if final_len < self.old_len {
                    // SAFETY: `final_len < self.old_len <= capacity`.
                    let tail = unsafe { base.add(final_len) };
                    FixedVec::poison_range(tail, self.old_len.wrapping_sub(final_len));
                }
            }
        }

        let old_len = self.len;
        self.len = 0;
        let mut guard = RetainGuard {
            buf_ptr: self.buf.as_mut_ptr(),
            len_ptr: &raw mut self.len,
            old_len,
            read: 0,
            write: 0,
        };

        while guard.read < old_len {
            let cur_read = guard.read;
            // SAFETY: `cur_read < old_len <= capacity`.
            let src = unsafe { guard.buf_ptr.add(cur_read) };
            // SAFETY: `src` holds an unvisited initialized `T`. If `keep` unwinds here,
            // `guard.read == cur_read` so `RetainGuard::drop` preserves `src..old_len`.
            let should_keep = keep(unsafe { &mut *src.cast::<T>() });
            guard.read = cur_read.wrapping_add(1);

            if should_keep {
                let cur_write = guard.write;
                if cur_write != cur_read {
                    // SAFETY: `cur_write < cur_read < old_len`.
                    let dst = unsafe { guard.buf_ptr.add(cur_write) };
                    // SAFETY: `src` and `dst` are disjoint and share `guard.buf_ptr` provenance.
                    unsafe {
                        ptr::copy_nonoverlapping(src, dst, 1);
                    }
                }
                guard.write = cur_write.wrapping_add(1);
            } else if mem::needs_drop::<T>() {
                // SAFETY: `guard.read` already advanced past `cur_read`, so unwinding inside
                // `drop_in_place` will not re-drop `src`.
                unsafe {
                    ptr::drop_in_place(src.cast::<T>());
                }
            }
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
                rcore_sys::sys::miri_mark_uninit(ptr.cast::<u8>(), count * size_of::<T>());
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
