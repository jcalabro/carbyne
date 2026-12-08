//! Cache-friendly fixed-capacity d-ary priority queue (`#![forbid(unsafe_code)]`).
//!
//! Defaults to a 4-ary min-heap (`DaryHeap<'a, T, 4>`), halving tree height and L1 cache misses
//! compared to a binary heap. Also provides [`MaxDaryHeap`] for max-heap ordering.

use core::fmt;
use core::mem::MaybeUninit;

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

use crate::{CapError, FixedVec, FullError};

/// Fixed-capacity d-ary heap carved from an [`Arena`] or stack slice.
///
/// - `D`: branching factor (default `4`; must be `>= 2`).
/// - `MAX`: `false` for a min-heap (default), `true` for a max-heap.
pub struct DaryHeap<'a, T, const D: usize = 4, const MAX: bool = false> {
    data: FixedVec<'a, T>,
}

/// 4-ary max-heap alias.
pub type MaxDaryHeap<'a, T, const D: usize = 4> = DaryHeap<'a, T, D, true>;

impl<T: fmt::Debug, const D: usize, const MAX: bool> fmt::Debug for DaryHeap<'_, T, D, MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaryHeap")
            .field("d", &D)
            .field("max", &MAX)
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl<'a, T, const D: usize, const MAX: bool> DaryHeap<'a, T, D, MAX> {
    /// Carves an empty heap with capacity for `capacity` elements.
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize) -> Result<Self, AllocError> {
        const {
            assert!(D >= 2, "DaryHeap branching factor D must be >= 2");
        }

        Ok(Self {
            data: FixedVec::new_in(arena, capacity)?,
        })
    }

    /// Creates a heap backed by caller-provided uninitialized stack or scratch memory.
    #[must_use]
    #[inline]
    pub const fn from_uninit_slice(buf: &'a mut [MaybeUninit<T>]) -> Self {
        const {
            assert!(D >= 2, "DaryHeap branching factor D must be >= 2");
        }

        Self {
            data: FixedVec::from_uninit_slice(buf),
        }
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.data.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.data.remaining()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.data.is_full()
    }

    /// Borrows the top element (minimum for min-heap, maximum for max-heap) without removing it.
    #[must_use]
    #[inline]
    pub const fn peek(&self) -> Option<&T> {
        self.data.as_slice().first()
    }

    /// Underlying heap-ordered backing slice.
    #[must_use]
    #[inline]
    pub const fn as_slice(&self) -> &[T] {
        self.data.as_slice()
    }

    /// Drops all elements in the heap.
    #[inline]
    pub fn clear(&mut self) {
        self.data.clear();
    }

    /// Consumes the heap and returns the underlying [`FixedVec`].
    #[must_use]
    #[inline]
    pub fn into_vec(self) -> FixedVec<'a, T> {
        self.data
    }
}

impl<'a, T: Ord, const D: usize, const MAX: bool> DaryHeap<'a, T, D, MAX> {
    #[inline]
    fn has_higher_priority(a: &T, b: &T) -> bool {
        if MAX { a > b } else { a < b }
    }

    /// Builds a valid heap from an arbitrary [`FixedVec`] in `O(n)` time (Floyd bottom-up heapify).
    #[must_use]
    pub fn from_vec_heapify(vec: FixedVec<'a, T>) -> Self {
        const {
            assert!(D >= 2, "DaryHeap branching factor D must be >= 2");
        }

        let mut heap = Self { data: vec };
        let n = heap.data.len();
        if n > 1 {
            let mut idx = (n - 2) / D;
            loop {
                heap.sift_down(idx);
                if idx == 0 {
                    break;
                }

                idx -= 1;
            }
        }

        heap
    }

    #[inline]
    fn sift_up(&mut self, mut idx: usize) {
        let slice = self.data.as_mut_slice();
        while idx > 0 {
            let parent = (idx - 1) / D;
            let should_swap = match (slice.get(idx), slice.get(parent)) {
                (Some(child), Some(par)) => Self::has_higher_priority(child, par),
                _ => false,
            };

            if !should_swap {
                break;
            }

            slice.swap(idx, parent);
            idx = parent;
        }
    }

    #[inline]
    fn sift_down(&mut self, mut idx: usize) {
        let slice = self.data.as_mut_slice();
        let n = slice.len();
        loop {
            let first_child = idx.saturating_mul(D).saturating_add(1);
            if first_child >= n {
                break;
            }

            let last_child = first_child.saturating_add(D).min(n);
            let mut best = first_child;
            let mut c = first_child + 1;

            while c < last_child {
                if let (Some(cand), Some(cur_best)) = (slice.get(c), slice.get(best))
                    && Self::has_higher_priority(cand, cur_best)
                {
                    best = c;
                }

                c += 1;
            }

            let should_swap = match (slice.get(best), slice.get(idx)) {
                (Some(b), Some(cur)) => Self::has_higher_priority(b, cur),
                _ => false,
            };

            if !should_swap {
                break;
            }

            slice.swap(idx, best);
            idx = best;
        }
    }

    /// Inserts `value` into the heap, returning `Err(FullError(value))` if full.
    #[inline]
    pub fn push(&mut self, value: T) -> Result<(), FullError<T>> {
        let _ = self.data.try_push(value)?;
        let last = self.data.len() - 1;
        self.sift_up(last);
        Ok(())
    }

    /// Removes and returns the top element.
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        if self.data.is_empty() {
            return None;
        }

        let top = self.data.swap_remove(0)?;
        if !self.data.is_empty() {
            self.sift_down(0);
        }

        Some(top)
    }

    /// Replaces the top element with `value` in a single `sift_down`, returning the old top
    /// (or pushes `value` if empty, returning `None`).
    #[inline]
    pub fn replace_top(&mut self, value: T) -> Result<Option<T>, FullError<T>> {
        if let Some(first) = self.data.as_mut_slice().first_mut() {
            let old = core::mem::replace(first, value);
            self.sift_down(0);
            Ok(Some(old))
        } else {
            self.push(value)?;
            Ok(None)
        }
    }

    /// Pushes `value` and immediately pops the top element without exceeding current capacity.
    #[inline]
    pub fn push_pop(&mut self, value: T) -> T {
        if let Some(first) = self.data.as_mut_slice().first_mut()
            && Self::has_higher_priority(first, &value)
        {
            let old = core::mem::replace(first, value);
            self.sift_down(0);
            return old;
        }

        value
    }

    /// Batch-pushes copied elements, using `O(n)` Floyd heapify when adding a large batch.
    pub fn push_slice(&mut self, values: &[T]) -> Result<(), CapError>
    where
        T: Copy,
    {
        if values.len() > self.data.remaining() {
            return Err(CapError);
        }

        let old_len = self.data.len();
        let _ = self.data.try_extend_copied(values)?;
        let new_len = self.data.len();
        invariant!(new_len == old_len + values.len());

        if values.len() * 2 >= new_len && new_len > 1 {
            // Bulk Floyd heapify is faster when inserting a substantial fraction of the heap.
            let mut idx = (new_len - 2) / D;
            loop {
                self.sift_down(idx);
                if idx == 0 {
                    break;
                }

                idx -= 1;
            }
        } else {
            for idx in old_len..new_len {
                self.sift_up(idx);
            }
        }

        Ok(())
    }

    /// Batch-pops up to `out.len()` elements in priority order, returning the count popped.
    pub fn pop_batch(&mut self, out: &mut [T]) -> usize {
        let mut n = 0usize;
        for slot in out.iter_mut() {
            let Some(v) = self.pop() else {
                break;
            };

            *slot = v;
            n += 1;
        }

        n
    }
}
