use core::cmp::Ordering;
use core::fmt;
use core::mem::{self, MaybeUninit};
use core::ptr;

use carbyne_alloc::{AllocError, Arena};

use super::{CapError, FullError, uninit_buf};

/// Power-of-two circular batch queue using unmasked monotonic `head`/`tail` counters.
///
/// 100% of backing slots are usable (`len = tail.wrapping_sub(head)`), and arbitrary batch
/// transfers split into at most two contiguous spans.
pub struct RingBuf<'a, T> {
    buf: &'a mut [MaybeUninit<T>],
    head: usize,
    tail: usize,
}

impl<T: fmt::Debug> fmt::Debug for RingBuf<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (a, b) = self.as_slices();
        f.debug_list().entries(a.iter().chain(b.iter())).finish()
    }
}

impl<T> Drop for RingBuf<'_, T> {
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

impl<'a, T> RingBuf<'a, T> {
    /// Wraps a backing slice whose length is `0` or a power of two.
    #[must_use]
    #[inline]
    pub const fn from_uninit_slice(buf: &'a mut [MaybeUninit<T>]) -> Option<Self> {
        let len = buf.len();
        if len != 0 && !len.is_power_of_two() {
            return None;
        }

        Some(Self {
            buf,
            head: 0,
            tail: 0,
        })
    }

    /// Carves a ring buffer with at least `min_capacity` slots (rounded up to a power of two).
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, min_capacity: usize) -> Result<Self, AllocError> {
        let cap = if min_capacity == 0 {
            0
        } else {
            min_capacity
                .checked_next_power_of_two()
                .ok_or(AllocError::LayoutOverflow)?
        };

        let buf = arena.alloc_uninit::<T>(cap)?;
        Ok(Self {
            buf,
            head: 0,
            tail: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head)
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().wrapping_sub(self.len())
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len() == self.buf.len()
    }

    #[inline]
    const fn mask(&self) -> usize {
        self.buf.len().wrapping_sub(1)
    }

    /// Resets `head` and `tail` to `cursor` when the ring is empty (for wraparound testing).
    #[doc(hidden)]
    #[inline]
    pub const fn __set_empty_cursor(&mut self, cursor: usize) -> bool {
        if !self.is_empty() {
            return false;
        }

        self.head = cursor;
        self.tail = cursor;
        true
    }

    /// Returns the live elements as up to two contiguous slices `(first, second)`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_slices(&self) -> (&[T], &[T]) {
        let len = self.len();
        if len == 0 {
            return (&[], &[]);
        }

        let cap = self.buf.len();
        let start = self.head & self.mask();
        let tail_space = cap.wrapping_sub(start);
        let first_len = if tail_space < len { tail_space } else { len };
        let second_len = len.wrapping_sub(first_len);

        let (lo, hi) = self.buf.split_at(start);
        let (first_raw, _) = hi.split_at(first_len);
        let (second_raw, _) = lo.split_at(second_len);
        // SAFETY: `[start..start + first_len]` are initialized live elements.
        let s1 = unsafe { first_raw.assume_init_ref() };
        // SAFETY: `[0..second_len]` are initialized live elements (empty if `second_len == 0`).
        let s2 = unsafe { second_raw.assume_init_ref() };
        (s1, s2)
    }

    /// Returns the live elements as up to two disjoint mutable slices `(first, second)`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_mut_slices(&mut self) -> (&mut [T], &mut [T]) {
        let len = self.len();
        if len == 0 {
            return (&mut [], &mut []);
        }

        let cap = self.buf.len();
        let start = self.head & self.mask();
        let tail_space = cap.wrapping_sub(start);
        let first_len = if tail_space < len { tail_space } else { len };
        let second_len = len.wrapping_sub(first_len);

        let (lo, hi) = self.buf.split_at_mut(start);
        let (first_raw, _) = hi.split_at_mut(first_len);
        let (second_raw, _) = lo.split_at_mut(second_len);
        // SAFETY: `[start..start + first_len]` are initialized live elements disjoint from `second_raw`.
        let s1 = unsafe { first_raw.assume_init_mut() };
        // SAFETY: `[0..second_len]` are initialized live elements disjoint from `first_raw`.
        let s2 = unsafe { second_raw.assume_init_mut() };
        (s1, s2)
    }

    /// Returns the uninitialized writable tail space as up to two disjoint slices.
    #[must_use]
    #[inline]
    pub const fn spare_slices_mut(&mut self) -> (&mut [MaybeUninit<T>], &mut [MaybeUninit<T>]) {
        let rem = self.remaining();
        if rem == 0 {
            return (&mut [], &mut []);
        }

        let cap = self.buf.len();
        let start = self.tail & self.mask();
        let tail_space = cap.wrapping_sub(start);
        let first_len = if tail_space < rem { tail_space } else { rem };
        let second_len = rem.wrapping_sub(first_len);

        let (lo, hi) = self.buf.split_at_mut(start);
        let (s1, _) = hi.split_at_mut(first_len);
        let (s2, _) = lo.split_at_mut(second_len);
        (s1, s2)
    }

    /// Advances `tail` by `count` after writing into [`Self::spare_slices_mut`].
    ///
    /// # Safety
    ///
    /// `count <= self.remaining()` and the next `count` spare slots must be initialized.
    #[inline]
    #[allow(unsafe_code)]
    pub unsafe fn advance_tail(&mut self, count: usize) {
        carbyne_sys::invariant!(count <= self.remaining());
        self.tail = self.tail.wrapping_add(count);
    }

    /// Returns a reference to the `index`-th logical element (`0` is front).
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len() {
            return None;
        }

        let slot = self.head.wrapping_add(index) & self.mask();
        let Some(elem) = self.buf.split_at(slot).1.first() else {
            return None;
        };

        // SAFETY: `slot` holds an initialized live element.
        Some(unsafe { elem.assume_init_ref() })
    }

    /// Returns a mutable reference to the `index`-th logical element (`0` is front).
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len() {
            return None;
        }

        let slot = self.head.wrapping_add(index) & self.mask();
        let Some(elem) = self.buf.split_at_mut(slot).1.first_mut() else {
            return None;
        };

        // SAFETY: `slot` holds an initialized live element.
        Some(unsafe { elem.assume_init_mut() })
    }

    #[must_use]
    #[inline]
    pub const fn front(&self) -> Option<&T> {
        self.get(0)
    }

    #[must_use]
    #[inline]
    pub const fn front_mut(&mut self) -> Option<&mut T> {
        self.get_mut(0)
    }

    #[must_use]
    #[inline]
    pub const fn back(&self) -> Option<&T> {
        let len = self.len();
        if len == 0 {
            None
        } else {
            self.get(len.wrapping_sub(1))
        }
    }

    #[must_use]
    #[inline]
    pub const fn back_mut(&mut self) -> Option<&mut T> {
        let len = self.len();
        if len == 0 {
            None
        } else {
            self.get_mut(len.wrapping_sub(1))
        }
    }

    /// Enqueues `value` at the back, returning it intact inside [`FullError`] if full.
    #[inline]
    pub fn try_push(&mut self, value: T) -> Result<(), FullError<T>> {
        if self.is_full() {
            return Err(FullError(value));
        }

        let slot = self.tail & self.mask();
        let Some(elem) = self.buf.get_mut(slot) else {
            return Err(FullError(value));
        };

        let _ = elem.write(value);
        self.tail = self.tail.wrapping_add(1);
        Ok(())
    }

    /// Dequeues and returns the front element, or `None` if empty.
    #[inline]
    #[allow(unsafe_code)]
    pub const fn pop(&mut self) -> Option<T> {
        if self.is_empty() {
            return None;
        }

        let slot = self.head & self.mask();
        self.head = self.head.wrapping_add(1);
        let Some(elem) = self.buf.split_at_mut(slot).1.first_mut() else {
            return None;
        };

        // SAFETY: `elem` held an initialized element now removed from `[head..tail)`.
        let val = unsafe { elem.assume_init_read() };
        uninit_buf::poison_slot(elem);
        Some(val)
    }

    /// Batch-enqueues as many elements from `src` as fit in at most two copies.
    #[inline]
    pub fn enqueue_copied(&mut self, src: &[T]) -> usize
    where
        T: Copy,
    {
        let n = src.len().min(self.remaining());
        if n == 0 {
            return 0;
        }

        let (s1, s2) = self.spare_slices_mut();
        let first = s1.len().min(n);
        let second = n.wrapping_sub(first);

        if let (Some(dst1), Some(src1)) = (s1.get_mut(..first), src.get(..first)) {
            let _ = dst1.write_copy_of_slice(src1);
        }

        if second > 0
            && let (Some(dst2), Some(src2)) = (s2.get_mut(..second), src.get(first..n))
        {
            let _ = dst2.write_copy_of_slice(src2);
        }

        self.tail = self.tail.wrapping_add(n);
        n
    }

    /// All-or-nothing batch enqueue of `src`.
    #[inline]
    pub fn try_enqueue_copied(&mut self, src: &[T]) -> Result<(), CapError>
    where
        T: Copy,
    {
        if src.len() > self.remaining() {
            return Err(CapError);
        }

        let _ = self.enqueue_copied(src);
        Ok(())
    }

    /// Batch-dequeues up to `dst.len()` elements (including non-`Copy` types) into `dst` in at
    /// most two copies, returning the initialized prefix of `dst`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn dequeue_uninit<'b>(&mut self, dst: &'b mut [MaybeUninit<T>]) -> &'b mut [T] {
        let n = self.len().min(dst.len());
        if n == 0 {
            return &mut [];
        }

        let cap = self.buf.len();
        let start = self.head & self.mask();
        let first = cap.wrapping_sub(start).min(n);
        let second = n.wrapping_sub(first);

        let (lo, hi) = self.buf.split_at_mut(start);
        let (src1, _) = hi.split_at_mut(first);
        let (src2, _) = lo.split_at_mut(second);
        let (dst_init, _) = dst.split_at_mut(n);
        let (dst1, dst2) = dst_init.split_at_mut(first);

        if size_of::<T>() > 0 {
            // SAFETY: Moves `first` initialized items out of the ring into `dst1`.
            unsafe {
                ptr::copy_nonoverlapping(src1.as_ptr(), dst1.as_mut_ptr(), first);
            }
        }

        uninit_buf::poison_slice(src1);

        if second > 0 {
            if size_of::<T>() > 0 {
                // SAFETY: Moves `second` initialized items from `src2` into `dst2`.
                unsafe {
                    ptr::copy_nonoverlapping(src2.as_ptr(), dst2.as_mut_ptr(), second);
                }
            }

            uninit_buf::poison_slice(src2);
        }

        self.head = self.head.wrapping_add(n);
        // SAFETY: `dst_init` (`dst[..n]`) has been initialized by the moves above.
        unsafe { dst_init.assume_init_mut() }
    }

    /// Batch-dequeues up to `dst.len()` `Copy` elements into `dst`, returning the count copied.
    #[inline]
    pub fn dequeue_copied(&mut self, dst: &mut [T]) -> usize
    where
        T: Copy,
    {
        let n = self.len().min(dst.len());
        if n == 0 {
            return 0;
        }

        let (s1, s2) = self.as_slices();
        let first = s1.len().min(n);
        let second = n.wrapping_sub(first);

        if let (Some(dst1), Some(src1)) = (dst.get_mut(..first), s1.get(..first)) {
            dst1.copy_from_slice(src1);
        }

        if second > 0
            && let (Some(dst2), Some(src2)) = (dst.get_mut(first..n), s2.get(..second))
        {
            dst2.copy_from_slice(src2);
        }

        #[cfg(miri)]
        {
            let start = self.head & self.mask();
            let (lo, hi) = self.buf.split_at_mut(start);
            if let Some(p1) = hi.get_mut(..first) {
                uninit_buf::poison_slice(p1);
            }

            if second > 0
                && let Some(p2) = lo.get_mut(..second)
            {
                uninit_buf::poison_slice(p2);
            }
        }

        self.head = self.head.wrapping_add(n);
        n
    }

    /// Drops up to `count` front elements and advances `head`. Returns the number dropped.
    #[allow(unsafe_code)]
    pub fn consume_front(&mut self, count: usize) -> usize {
        let n = self.len().min(count);
        if n == 0 {
            return 0;
        }

        let cap = self.buf.len();
        let start = self.head & self.mask();
        let first = cap.wrapping_sub(start).min(n);
        let second = n.wrapping_sub(first);

        // Advance `head` across `first` prior to dropping `s1` so an unwind in `s1` neither
        // double-drops `s1` nor leaks `s2`.
        self.head = self.head.wrapping_add(first);
        if let Some(s1) = self.buf.get_mut(start..start.wrapping_add(first)) {
            if mem::needs_drop::<T>() {
                // SAFETY: `s1` holds `first` initialized items removed from `[head..tail)`.
                unsafe {
                    s1.assume_init_drop();
                }
            }

            uninit_buf::poison_slice(s1);
        }

        if second > 0 {
            self.head = self.head.wrapping_add(second);
            if let Some(s2) = self.buf.get_mut(..second) {
                if mem::needs_drop::<T>() {
                    // SAFETY: `s2` holds `second` initialized items removed from `[head..tail)`.
                    unsafe {
                        s2.assume_init_drop();
                    }
                }

                uninit_buf::poison_slice(s2);
            }
        }

        n
    }

    /// Drops all live elements and empties the ring.
    #[inline]
    pub fn clear(&mut self) {
        let len = self.len();
        let _ = self.consume_front(len);
    }
}

impl<T: PartialEq> PartialEq for RingBuf<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }

        let (a1, a2) = self.as_slices();
        let (b1, b2) = other.as_slices();
        match a1.len().cmp(&b1.len()) {
            Ordering::Equal => a1 == b1 && a2 == b2,
            Ordering::Less => {
                let mid = a1.len();
                let (b1_head, b1_tail) = b1.split_at(mid);
                let (a2_head, a2_tail) = a2.split_at(b1_tail.len());
                a1 == b1_head && a2_head == b1_tail && a2_tail == b2
            }
            Ordering::Greater => {
                let mid = b1.len();
                let (a1_head, a1_tail) = a1.split_at(mid);
                let (b2_head, b2_tail) = b2.split_at(a1_tail.len());
                a1_head == b1 && a1_tail == b2_head && a2 == b2_tail
            }
        }
    }
}

impl<T: Eq> Eq for RingBuf<'_, T> {}

impl RingBuf<'_, u8> {
    /// Safely writes an exact `frame_len`-byte payload directly into contiguous spare ring space
    /// when it does not straddle the physical wrap boundary (`s1.len() >= frame_len`).
    ///
    /// Commits `frame_len` bytes only if `f` returns the initialized slice covering the exact
    /// `target` slice passed in; returns `None` otherwise or if wrap-around requires two spans.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_write_contiguous_init<F>(&mut self, frame_len: usize, f: F) -> Option<()>
    where
        F: for<'b> FnOnce(&'b mut [MaybeUninit<u8>]) -> &'b [u8],
    {
        if frame_len == 0 {
            return Some(());
        }

        let (s1, _) = self.spare_slices_mut();
        let target = s1.get_mut(..frame_len)?;
        let expected_ptr = target.as_ptr().cast::<u8>();
        let written = f(target);
        if !ptr::eq(written.as_ptr(), expected_ptr) || written.len() != frame_len {
            return None;
        }

        // SAFETY: `written` is a safe initialized `&[u8]` spanning the exact exclusive `target`
        // slice (`frame_len` bytes), so every byte in `target` was initialized by `f`.
        unsafe {
            self.advance_tail(frame_len);
        }

        Some(())
    }
}
