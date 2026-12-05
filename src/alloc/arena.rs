use core::fmt;
use core::mem::{self, MaybeUninit};
use core::ptr;
use core::slice;

use crate::bytes::{ByteBuf, FixedStr};
use crate::collections::{BitSet, FixedTable, FixedVec, RingBuf, SlotMap};

use super::{Align, AllocError, MAX_ALLOC_BYTES, Pool, Zeroable, round_up_pow2};

/// Linear memory partitioner and batch slice allocator over a contiguous `'a` backing span.
///
/// Allocations permanently split off disjoint sub-slices tied to lifetime `'a`, so callers can
/// hold arbitrarily many non-aliasing slices, sub-arenas, [`Scratch`]es, and [`Pool`]s alive
/// simultaneously without interior mutability or atomic synchronization.
pub struct Arena<'a> {
    rest: &'a mut [MaybeUninit<u8>],
    base_align: Align,
    is_virgin_zeroed: bool,
}

impl fmt::Debug for Arena<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Arena")
            .field("remaining", &self.rest.len())
            .field("base_align", &self.base_align)
            .field("is_virgin_zeroed", &self.is_virgin_zeroed)
            .finish()
    }
}

impl<'a> Arena<'a> {
    #[must_use]
    #[inline]
    pub(crate) const fn from_raw_parts(
        rest: &'a mut [MaybeUninit<u8>],
        base_align: Align,
        is_virgin_zeroed: bool,
    ) -> Self {
        Self {
            rest,
            base_align,
            is_virgin_zeroed,
        }
    }

    /// Unallocated byte capacity remaining in this arena.
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Maximum alignment guaranteed by the underlying [`super::MemoryMap`].
    #[must_use]
    #[inline]
    pub const fn base_alignment(&self) -> Align {
        self.base_align
    }

    /// Returns `true` if the remaining unallocated bytes are guaranteed fresh all-zeros from the OS.
    #[must_use]
    #[inline]
    pub const fn is_virgin_zeroed(&self) -> bool {
        self.is_virgin_zeroed
    }

    /// Carves an independent sub-`Arena<'a>` of `bytes` aligned to `align`.
    /// Leaves `self` unmodified on failure.
    #[inline]
    pub fn split(&mut self, bytes: usize, align: Align) -> Result<Self, AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if bytes == 0 {
            return Ok(Self {
                rest: &mut [],
                base_align: self.base_align,
                is_virgin_zeroed: self.is_virgin_zeroed,
            });
        }

        let (chunk, was_zeroed) = self.split_raw(bytes, align)?;
        Ok(Self {
            rest: chunk,
            base_align: self.base_align,
            is_virgin_zeroed: was_zeroed,
        })
    }

    /// Carves `N` isolated sub-arenas of `bytes_each` bytes (e.g. one per CPU core) in a single
    /// all-or-nothing batch. Leaves `self` unmodified if total capacity is insufficient.
    pub fn split_array<const N: usize>(
        &mut self,
        bytes_each: usize,
        align: Align,
    ) -> Result<[Self; N], AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        let cur_virgin = self.is_virgin_zeroed;
        if N == 0 || bytes_each == 0 {
            return Ok([const { None }; N].map(|_: Option<Self>| Self {
                rest: &mut [],
                base_align: self.base_align,
                is_virgin_zeroed: cur_virgin,
            }));
        }

        let align_bytes = align.as_usize();
        let stride = round_up_pow2(bytes_each, align_bytes).ok_or(AllocError::LayoutOverflow)?;
        let init_spans = (N - 1)
            .checked_mul(stride)
            .ok_or(AllocError::LayoutOverflow)?;
        let total_bytes = init_spans
            .checked_add(bytes_each)
            .ok_or(AllocError::LayoutOverflow)?;
        if total_bytes > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        let (mut slab, was_zeroed) = self.split_raw(total_bytes, align)?;
        let base_align = self.base_align;

        let mut idx = 0usize;
        Ok([(); N].map(|()| {
            let cur = idx;
            idx += 1;

            let whole = mem::take(&mut slab);
            if cur + 1 < N {
                let (part, rest) = whole.split_at_mut(stride);
                let (exact, _) = part.split_at_mut(bytes_each);
                slab = rest;
                Self {
                    rest: exact,
                    base_align,
                    is_virgin_zeroed: was_zeroed,
                }
            } else {
                Self {
                    rest: whole,
                    base_align,
                    is_virgin_zeroed: was_zeroed,
                }
            }
        }))
    }

    /// Carves a dedicated reusable [`Scratch`] arena of `bytes` aligned to `align`.
    #[inline]
    pub fn carve_scratch(&mut self, bytes: usize, align: Align) -> Result<Scratch<'a>, AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if bytes == 0 {
            return Ok(Scratch::from_raw_parts(
                &mut [],
                self.base_align,
                self.is_virgin_zeroed,
            ));
        }

        let (chunk, was_zeroed) = self.split_raw(bytes, align)?;
        Ok(Scratch::from_raw_parts(chunk, self.base_align, was_zeroed))
    }

    /// Carves a fixed-capacity [`Pool`] for `capacity` elements of `T` at `T`'s natural alignment.
    #[inline]
    pub fn carve_pool<T>(&mut self, capacity: u32) -> Result<Pool<'a, T>, AllocError> {
        Pool::new_in(self, capacity, Align::of::<T>())
    }

    /// Carves a fixed-capacity [`Pool`] for `capacity` elements of `T` aligned to at least `slot_align`.
    #[inline]
    pub fn carve_pool_aligned<T>(
        &mut self,
        capacity: u32,
        slot_align: Align,
    ) -> Result<Pool<'a, T>, AllocError> {
        Pool::new_in(self, capacity, slot_align)
    }

    /// Carves a bounded [`FixedVec`] with room for `capacity` elements of `T` in `O(1)`.
    #[inline]
    pub fn carve_vec<T>(&mut self, capacity: usize) -> Result<FixedVec<'a, T>, AllocError> {
        FixedVec::new_in(self, capacity)
    }

    /// Carves a power-of-two [`RingBuf`] with at least `min_capacity` slots in `O(1)`.
    #[inline]
    pub fn carve_ring<T>(&mut self, min_capacity: usize) -> Result<RingBuf<'a, T>, AllocError> {
        RingBuf::new_in(self, min_capacity)
    }

    /// Carves a zero-initialized [`BitSet`] of `bit_len` bits (`O(1)` on virgin arenas).
    #[inline]
    pub fn carve_bitset(&mut self, bit_len: usize) -> Result<BitSet<'a>, AllocError> {
        BitSet::new_in(self, bit_len)
    }

    /// Carves a generational [`SlotMap`] for `capacity` entries in `O(1)` (0 bytes written).
    #[inline]
    pub fn carve_slot_map<V>(&mut self, capacity: u32) -> Result<SlotMap<'a, V>, AllocError> {
        SlotMap::new_in(self, capacity)
    }

    /// Carves a 16-way SIMD [`FixedTable`] for up to `capacity` entries with an explicit `seed`.
    #[inline]
    pub fn carve_table<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<FixedTable<'a, K, V>, AllocError> {
        FixedTable::new_in(self, capacity, seed)
    }

    /// Carves a [`FixedTable`] using a custom [`core::hash::BuildHasher`].
    #[inline]
    pub fn carve_table_with_hasher<K, V, S>(
        &mut self,
        capacity: usize,
        hasher: S,
    ) -> Result<FixedTable<'a, K, V, S>, AllocError> {
        FixedTable::new_in_with_hasher(self, capacity, hasher)
    }

    /// Carves a bounded [`ByteBuf`] with room for `capacity` bytes in `O(1)`.
    #[inline]
    pub fn carve_byte_buf(&mut self, capacity: usize) -> Result<ByteBuf<'a>, AllocError> {
        ByteBuf::new_in(self, capacity)
    }

    /// Carves a bounded UTF-8 [`FixedStr`] with room for `byte_capacity` bytes in `O(1)`.
    #[inline]
    pub fn carve_str(&mut self, byte_capacity: usize) -> Result<FixedStr<'a>, AllocError> {
        FixedStr::new_in(self, byte_capacity)
    }

    /// Carves a fixed-capacity [`crate::time::TimerWheel`] for `capacity` timers from this arena.
    #[inline]
    pub fn carve_timer_wheel(
        &mut self,
        capacity: u32,
        tick: crate::time::Duration,
        start: crate::time::Instant,
    ) -> Result<crate::time::TimerWheel<'a>, crate::time::TimerWheelError> {
        crate::time::TimerWheel::new_in(self, capacity, tick, start)
    }

    /// Carves a NUL-terminated [`crate::path::PathBuf`] holding up to `max_bytes` path bytes.
    #[inline]
    pub fn carve_path_buf(
        &mut self,
        max_bytes: usize,
    ) -> Result<crate::path::PathBuf<'a>, AllocError> {
        crate::path::PathBuf::new_in(self, max_bytes)
    }

    /// Carves a power-of-two structured [`crate::trace::Tracer`] sink from this arena.
    #[inline]
    pub fn carve_tracer<C: crate::time::Clock>(
        &mut self,
        min_capacity_bytes: usize,
        clock: C,
        max_level: crate::trace::Level,
        overflow: crate::trace::OverflowPolicy,
    ) -> Result<crate::trace::Tracer<'a, C>, AllocError> {
        crate::trace::Tracer::new_in(self, min_capacity_bytes, clock, max_level, overflow)
    }

    /// Carves a sector/page-aligned [`crate::io::IoPool`] from this arena.
    #[inline]
    pub fn carve_io_pool(
        &mut self,
        config: crate::io::IoPoolConfig,
    ) -> Result<crate::io::IoPool<'a>, crate::io::IoPoolError> {
        crate::io::IoPool::new_in(self, config)
    }

    /// Carves a cross-shard-capable [`crate::io::ForeignPool`] from this arena.
    #[inline]
    pub fn carve_foreign_pool<T>(
        &mut self,
        capacity: u32,
        align: Align,
    ) -> Result<crate::io::ForeignPool<'a, T>, AllocError> {
        crate::io::ForeignPool::new_in(self, capacity, align)
    }

    /// Carves an [`crate::io::InFlightTable`] for up to `capacity` concurrent I/O operations.
    #[inline]
    pub fn carve_inflight_table<'pool>(
        &mut self,
        capacity: u32,
    ) -> Result<crate::io::InFlightTable<'a, 'pool>, AllocError> {
        crate::io::InFlightTable::new_in(self, capacity)
    }

    /// Carves a homogeneous zero-padding [`crate::rt::TaskPool`] for up to `capacity` tasks of type `F`.
    #[inline]
    pub fn carve_task_pool<F: Future<Output = ()> + 'a>(
        &mut self,
        capacity: u32,
    ) -> Result<crate::rt::TaskPool<'a, F>, AllocError> {
        crate::rt::TaskPool::new_in(self, capacity)
    }

    /// Carves a [`crate::rt::ShardExecutor`] from this arena.
    #[inline]
    pub fn carve_shard_executor(
        &mut self,
        config: crate::rt::ShardConfig,
    ) -> Result<crate::rt::ShardExecutor<'a>, crate::rt::RuntimeError> {
        crate::rt::ShardExecutor::new_in(self, config)
    }

    /// Carves a shard-local FIFO [`crate::sync::Semaphore`].
    #[inline]
    pub fn carve_semaphore(
        &mut self,
        initial_permits: u32,
        max_waiters: u32,
    ) -> Result<crate::sync::Semaphore<'a>, AllocError> {
        crate::sync::Semaphore::new_in(self, initial_permits, max_waiters)
    }

    /// Carves a shard-local shutdown [`crate::sync::Gate`].
    #[inline]
    pub fn carve_gate(
        &mut self,
        max_close_waiters: u32,
    ) -> Result<crate::sync::Gate<'a>, AllocError> {
        crate::sync::Gate::new_in(self, max_close_waiters)
    }

    /// Carves a shard-local FIFO [`crate::sync::LocalMutex`].
    #[inline]
    pub fn carve_local_mutex<T: 'a>(
        &mut self,
        value: T,
        max_waiters: u32,
    ) -> Result<crate::sync::LocalMutex<'a, T>, AllocError> {
        crate::sync::LocalMutex::new_in(self, value, max_waiters)
    }

    /// Carves a bounded shard-local [`crate::sync::LocalChannel`].
    #[inline]
    pub fn carve_local_channel<T: 'a>(
        &mut self,
        ring_capacity: usize,
        max_waiters: u32,
    ) -> Result<crate::sync::LocalChannel<'a, T>, AllocError> {
        crate::sync::LocalChannel::new_in(self, ring_capacity, max_waiters)
    }

    /// Creates a lexical sub-scope over the unallocated remainder of `self`.
    ///
    /// Earlier `'a` allocations from `self` remain live and usable while the checkpoint scope is
    /// active; when the returned `Arena` ends, `self`'s cursor rewinds in zero instructions.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn checkpoint(&mut self) -> Arena<'_> {
        let virgin = self.is_virgin_zeroed;
        self.is_virgin_zeroed = false;

        #[cfg(miri)]
        if !virgin && !self.rest.is_empty() {
            // SAFETY: `&mut self` holds unique mutable ownership over `self.rest`.
            unsafe {
                crate::sys::miri_mark_uninit(self.rest.as_mut_ptr().cast::<u8>(), self.rest.len());
            }
        }

        Arena {
            rest: self.rest,
            base_align: self.base_align,
            is_virgin_zeroed: virgin,
        }
    }

    /// Allocates and initializes a single value `T` in this arena.
    #[inline]
    #[allow(unsafe_code)]
    pub fn alloc_val<T>(&mut self, value: T) -> Result<&'a mut T, AllocError> {
        if size_of::<T>() == 0 {
            let eff_align = Align::of::<T>();
            if eff_align > self.base_align {
                return Err(AllocError::AlignmentExceedsBase);
            }
            let dangling = ptr::without_provenance_mut::<T>(eff_align.as_usize());
            // SAFETY: `T` is zero-sized and `dangling` is non-null and aligned to `align_of::<T>()`.
            return Ok(unsafe { &mut *dangling });
        }
        let slot = self.alloc_uninit::<T>(1)?;
        let ptr = slot.as_mut_ptr().cast::<T>();
        // SAFETY: `ptr` is aligned and points to a uniquely owned uninitialized `T` slot.
        unsafe {
            ptr::write(ptr, value);
        }
        // SAFETY: `ptr` was just initialized above.
        Ok(unsafe { &mut *ptr })
    }

    /// Batch-allocates `count` zero-initialized elements of `T`.
    ///
    /// On virgin startup arenas, skips user-space `memset` completely (`O(1)`).
    #[inline]
    pub fn alloc_zeroed<T: Zeroable>(&mut self, count: usize) -> Result<&'a mut [T], AllocError> {
        self.alloc_zeroed_aligned(count, Align::of::<T>())
    }

    /// Batch-allocates `count` zero-initialized elements of `T` aligned to `max(align_of::<T>(), align)`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn alloc_zeroed_aligned<T: Zeroable>(
        &mut self,
        count: usize,
        align: Align,
    ) -> Result<&'a mut [T], AllocError> {
        let eff_align = Align::of::<T>().max(align);
        if eff_align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if size_of::<T>() == 0 || count == 0 {
            let dangling = ptr::without_provenance_mut::<T>(eff_align.as_usize());
            // SAFETY: Zero total bytes (`size_of::<T>() * count == 0`) and `dangling` is non-null & aligned.
            return Ok(unsafe { slice::from_raw_parts_mut(dangling, count) });
        }

        let byte_len = checked_slice_bytes::<T>(count)?;
        let (raw, was_virgin_zeroed) = self.split_raw(byte_len, eff_align)?;
        let ptr = raw.as_mut_ptr().cast::<T>();

        if !was_virgin_zeroed {
            // SAFETY: `ptr` is uniquely valid for `byte_len` bytes.
            let _ = unsafe { crate::mem::fill_bytes(ptr.cast::<u8>(), 0, byte_len) };
        }

        // SAFETY: `ptr` is aligned to `eff_align >= align_of::<T>()` and `count` elements are zeroed (`T: Zeroable`).
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    /// Batch-allocates `count` copies of `value`.
    #[inline]
    pub fn alloc_copied<T: Copy>(
        &mut self,
        count: usize,
        value: T,
    ) -> Result<&'a mut [T], AllocError> {
        self.alloc_copied_aligned(count, value, Align::of::<T>())
    }

    /// Batch-allocates `count` copies of `value` aligned to `max(align_of::<T>(), align)`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn alloc_copied_aligned<T: Copy>(
        &mut self,
        count: usize,
        value: T,
        align: Align,
    ) -> Result<&'a mut [T], AllocError> {
        let uninit = self.alloc_uninit_aligned::<T>(count, align)?;
        let ptr = uninit.as_mut_ptr().cast::<T>();

        if size_of::<T>() > 0 {
            let mut i = 0usize;
            while i < count {
                // SAFETY: `i < count` within aligned `ptr`.
                let dst = unsafe { ptr.add(i) };
                // SAFETY: `dst` is valid and aligned to `eff_align >= align_of::<T>()`.
                unsafe {
                    ptr::write(dst, value);
                }
                i = i.wrapping_add(1);
            }
        }

        // SAFETY: All `count` elements at `ptr` have been initialized.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    /// Batch-allocates `count` elements initialized by `init(index)`.
    #[inline]
    pub fn alloc_with<T, F>(&mut self, count: usize, init: F) -> Result<&'a mut [T], AllocError>
    where
        F: FnMut(usize) -> T,
    {
        self.alloc_with_aligned(count, Align::of::<T>(), init)
    }

    /// Batch-allocates `count` elements aligned to `max(align_of::<T>(), align)` initialized by `init(index)`.
    #[allow(unsafe_code)]
    pub fn alloc_with_aligned<T, F>(
        &mut self,
        count: usize,
        align: Align,
        mut init: F,
    ) -> Result<&'a mut [T], AllocError>
    where
        F: FnMut(usize) -> T,
    {
        struct InitGuard<T> {
            ptr: *mut T,
            initialized: usize,
        }

        impl<T> Drop for InitGuard<T> {
            fn drop(&mut self) {
                if mem::needs_drop::<T>() && self.initialized > 0 {
                    let slice = ptr::slice_from_raw_parts_mut(self.ptr, self.initialized);
                    // SAFETY: `0..initialized` elements were written prior to unwind.
                    unsafe {
                        ptr::drop_in_place(slice);
                    }
                }
            }
        }

        let uninit = self.alloc_uninit_aligned::<T>(count, align)?;
        let ptr = uninit.as_mut_ptr().cast::<T>();
        let mut guard = InitGuard {
            ptr,
            initialized: 0,
        };

        let mut idx = 0usize;
        while idx < count {
            let val = init(idx);
            // SAFETY: `idx < count` within uniquely owned `guard.ptr`.
            let dst = unsafe { guard.ptr.add(idx) };
            // SAFETY: `dst` is valid and aligned to `T`.
            unsafe {
                ptr::write(dst, val);
            }
            idx = idx.wrapping_add(1);
            guard.initialized = idx;
        }

        let final_ptr = guard.ptr;
        mem::forget(guard);

        // SAFETY: All `count` elements have been initialized.
        Ok(unsafe { slice::from_raw_parts_mut(final_ptr, count) })
    }

    /// Batch-allocates `count` uninitialized `MaybeUninit<T>` slots in `O(1)`.
    #[inline]
    pub fn alloc_uninit<T>(
        &mut self,
        count: usize,
    ) -> Result<&'a mut [MaybeUninit<T>], AllocError> {
        self.alloc_uninit_aligned(count, Align::of::<T>())
    }

    /// Batch-allocates `count` uninitialized `MaybeUninit<T>` slots aligned to `max(align_of::<T>(), align)`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn alloc_uninit_aligned<T>(
        &mut self,
        count: usize,
        align: Align,
    ) -> Result<&'a mut [MaybeUninit<T>], AllocError> {
        let eff_align = Align::of::<T>().max(align);
        if eff_align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if size_of::<T>() == 0 || count == 0 {
            let dangling = ptr::without_provenance_mut::<MaybeUninit<T>>(eff_align.as_usize());
            // SAFETY: Zero total bytes (`size_of::<MaybeUninit<T>>() * count == 0`) and aligned `dangling`.
            return Ok(unsafe { slice::from_raw_parts_mut(dangling, count) });
        }

        let byte_len = checked_slice_bytes::<T>(count)?;
        let (raw, _) = self.split_raw(byte_len, eff_align)?;
        let ptr = raw.as_mut_ptr().cast::<MaybeUninit<T>>();

        // SAFETY: `raw` is aligned to `eff_align >= align_of::<MaybeUninit<T>>()` and has `byte_len` bytes.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    /// Internal byte carver used by `Arena` and `Pool`; leaves `self` unchanged on `Err`.
    #[inline]
    pub(crate) fn split_raw(
        &mut self,
        byte_len: usize,
        align: Align,
    ) -> Result<(&'a mut [MaybeUninit<u8>], bool), AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }
        if byte_len > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        let base_addr = self.rest.as_ptr().addr();
        let pad = base_addr.wrapping_neg() & (align.as_usize() - 1);
        let needed = pad
            .checked_add(byte_len)
            .ok_or(AllocError::LayoutOverflow)?;

        if needed > self.rest.len() {
            return Err(AllocError::OutOfMemory);
        }

        let whole = mem::take(&mut self.rest);
        let (_, after_pad) = whole.split_at_mut(pad);
        let (chunk, tail) = after_pad.split_at_mut(byte_len);
        self.rest = tail;

        Ok((chunk, self.is_virgin_zeroed))
    }

    /// Checks whether sequential allocations `chunks` fit in `self` without mutating `self`.
    pub(crate) fn ensure_chunks_fit(&self, chunks: &[(usize, Align)]) -> Result<(), AllocError> {
        let base = self.rest.as_ptr().addr();
        let rem = self.rest.len();
        let mut used = 0usize;

        for &(len, align) in chunks {
            if align > self.base_align {
                return Err(AllocError::AlignmentExceedsBase);
            }
            if len > 0 {
                let pad = base.wrapping_add(used).wrapping_neg() & (align.as_usize() - 1);
                used = used
                    .checked_add(pad)
                    .and_then(|u| u.checked_add(len))
                    .ok_or(AllocError::LayoutOverflow)?;
                if used > MAX_ALLOC_BYTES {
                    return Err(AllocError::LayoutOverflow);
                }
                if used > rem {
                    return Err(AllocError::OutOfMemory);
                }
            }
        }

        Ok(())
    }

    /// Checks whether two sequential allocations `(len1, align1)` followed by `(len2, align2)`
    /// fit in `self` without mutating `self`. Uses relative byte offsets so mappings near the top
    /// of the address space return `OutOfMemory` rather than overflowing `usize::MAX`.
    pub(crate) fn ensure_two_chunks_fit(
        &self,
        len1: usize,
        align1: Align,
        len2: usize,
        align2: Align,
    ) -> Result<(), AllocError> {
        self.ensure_chunks_fit(&[(len1, align1), (len2, align2)])
    }
}

/// Reusable scoped scratch arena for temporary per-tick, per-request, or per-batch allocations.
///
/// Unlike [`Arena`], `Scratch` intentionally provides no permanent `'a` allocation methods —
/// callers must enter [`Scratch::scope`], guaranteeing via the borrow checker that temporary
/// allocations can never permanently consume scratch capacity across ticks.
pub struct Scratch<'a> {
    backing: &'a mut [MaybeUninit<u8>],
    base_align: Align,
    virgin_zeroed: bool,
}

impl fmt::Debug for Scratch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scratch")
            .field("capacity", &self.backing.len())
            .field("base_align", &self.base_align)
            .finish_non_exhaustive()
    }
}

impl<'a> Scratch<'a> {
    #[must_use]
    #[inline]
    const fn from_raw_parts(
        backing: &'a mut [MaybeUninit<u8>],
        base_align: Align,
        virgin_zeroed: bool,
    ) -> Self {
        Self {
            backing,
            base_align,
            virgin_zeroed,
        }
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.backing.len()
    }

    #[must_use]
    #[inline]
    pub const fn base_alignment(&self) -> Align {
        self.base_align
    }

    /// Starts a fresh allocation scope from byte `0` of this scratch buffer.
    ///
    /// When the returned [`Arena`] drops at the end of the scope, the entire scratch buffer is
    /// immediately reusable in zero instructions.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn scope(&mut self) -> Arena<'_> {
        let virgin = self.virgin_zeroed;
        self.virgin_zeroed = false;

        #[cfg(miri)]
        if !virgin && !self.backing.is_empty() {
            // SAFETY: `&mut self` guarantees exclusive access with zero live borrows from prior scopes.
            unsafe {
                crate::sys::miri_mark_uninit(
                    self.backing.as_mut_ptr().cast::<u8>(),
                    self.backing.len(),
                );
            }
        }

        Arena::from_raw_parts(self.backing, self.base_align, virgin)
    }
}

#[inline]
const fn checked_slice_bytes<T>(count: usize) -> Result<usize, AllocError> {
    match count.checked_mul(size_of::<T>()) {
        Some(bytes) if bytes <= MAX_ALLOC_BYTES => Ok(bytes),
        _ => Err(AllocError::LayoutOverflow),
    }
}
