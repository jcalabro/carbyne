use core::borrow::{Borrow, BorrowMut};
use core::cell::{Cell, UnsafeCell};
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::mem::{self, ManuallyDrop, MaybeUninit};
use core::ops::{Deref, DerefMut};
use core::ptr::{self, NonNull};

use super::ledger::{PoolSpan, Track};
use super::{Align, AllocError, Arena, MAX_ALLOC_BYTES, Zeroable, round_up_pow2};

/// Type-erased single-threaded LIFO free-pointer stack shared by `Pool<'a, T>` and `Lease<'pool, U>`.
///
/// Storing `NonNull<u8>` slot pointers directly keeps `Lease<'pool, T>` to 16 bytes (two machine
/// words, returned in registers on `x86_64` and `AArch64`) and eliminates multiply+add index scaling
/// on hot-path acquires and drops. Covariant over `'a` and `!Sync` (via `Cell<u32>`), which
/// automatically makes [`Lease`] `!Send`.
struct PoolFreeList<'a> {
    free_slots: NonNull<NonNull<u8>>,
    free_top: Cell<u32>,

    #[cfg(miri)]
    slot_size: usize,

    track: Track<'a>,
    _marker: PhantomData<&'a ()>,
}

// SAFETY: Moving `PoolFreeList` requires unique ownership of the enclosing `Pool` (zero active
// `&Pool` borrows or `Lease`s exist during the move). `PoolFreeList` remains `!Sync`.
#[allow(unsafe_code)]
unsafe impl Send for PoolFreeList<'_> {}

impl PoolFreeList<'_> {
    #[inline]
    #[allow(unsafe_code)]
    fn return_slot(&self, slot_ptr: NonNull<u8>) {
        #[cfg(miri)]
        if self.slot_size > 0 {
            // SAFETY: `slot_ptr` was uniquely owned by the dropping `Lease`, whose `NonNull`
            // carries no active reference protector. Marks returned slot bytes `Uninit` in Miri.
            unsafe {
                carbyne_sys::os::mem::miri_mark_uninit(slot_ptr.as_ptr(), self.slot_size);
            }
        }

        let top = self.free_top.get();

        // SAFETY: `top < capacity` because at most `capacity` unique `Lease`s exist for this pool,
        // and `PoolFreeList` is `!Sync` with no live slice references escaping.
        let dst = unsafe { self.free_slots.as_ptr().add(top as usize) };
        // SAFETY: `dst` points to a valid `NonNull<u8>` slot within `free_slots[..capacity]`.
        unsafe {
            ptr::write(dst, slot_ptr);
        }

        self.free_top.set(top.wrapping_add(1));
        self.track.pool_released(1);
    }
}

/// Fixed-capacity, single-threaded, lock-free object/buffer pool (`NodePool` pattern).
///
/// Carves `capacity` aligned slots of `T` plus an uninitialized `[NonNull<u8>]` free-pointer stack
/// from an [`Arena`] in `O(1)` time (zero memory writes at pool creation via a lazy high-water
/// cursor). Cold acquires hand out slots in sequential ascending address order; returned slots are
/// pushed onto the LIFO stack for cache-hot reuse.
pub struct Pool<'a, T> {
    freelist: PoolFreeList<'a>,
    slots_base: NonNull<u8>,
    bump_next: Cell<u32>,
    capacity: u32,
    slot_stride: usize,
    slot_align: Align,
    // Covariant in `'a` (via `PoolFreeList<'a>`), invariant in `T` and `!Sync` via `UnsafeCell<T>`.
    _marker: PhantomData<UnsafeCell<T>>,
}

// SAFETY: Moving `Pool<'a, T>` to another thread requires exclusive ownership of `Pool`, which
// statically guarantees zero active `&Pool` borrows or live `Lease`s exist during the move.
#[allow(unsafe_code)]
unsafe impl<T: Send> Send for Pool<'_, T> {}

impl<T> fmt::Debug for Pool<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("capacity", &self.capacity())
            .field("available", &self.available())
            .field("in_use", &self.in_use())
            .field("slot_stride", &self.slot_stride)
            .field("slot_align", &self.slot_align)
            .finish_non_exhaustive()
    }
}

impl<'a, T> Pool<'a, T> {
    pub(crate) fn new_in(
        arena: &mut Arena<'a>,
        capacity: u32,
        requested_align: Align,
    ) -> Result<Self, AllocError> {
        let eff_align = Align::of::<T>().max(requested_align);
        if eff_align > arena.base_alignment() {
            return Err(AllocError::AlignmentExceedsBase);
        }

        let cap = capacity as usize;
        let slot_size = size_of::<T>();
        let slot_stride = if slot_size == 0 {
            0
        } else {
            round_up_pow2(slot_size, eff_align.as_usize()).ok_or(AllocError::LayoutOverflow)?
        };

        let slots_bytes_len = cap
            .checked_mul(slot_stride)
            .ok_or(AllocError::LayoutOverflow)?;
        if slots_bytes_len > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        let stack_bytes_len = cap
            .checked_mul(size_of::<NonNull<u8>>())
            .ok_or(AllocError::LayoutOverflow)?;
        if stack_bytes_len > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        // Validate that BOTH `slots` and `free_slots` fit before mutating `arena` so `new_in`
        // is strictly transactional on `Err(AllocError::OutOfMemory)`.
        if slots_bytes_len > 0 || stack_bytes_len > 0 {
            arena.ensure_two_chunks_fit(
                slots_bytes_len,
                eff_align,
                stack_bytes_len,
                Align::of::<NonNull<u8>>(),
            )?;
        }

        let (slots_base, slots_pad) = if slots_bytes_len == 0 {
            // Non-null aligned dangling pointer for ZSTs or `capacity == 0`.
            (NonNull::without_provenance(eff_align.as_non_zero()), 0)
        } else {
            let (raw_slots, _, pad) = arena.carve(slots_bytes_len, eff_align)?;
            (NonNull::from_mut(raw_slots).cast::<u8>(), pad)
        };

        let (free_slots, stack_pad) = if cap == 0 {
            (NonNull::<NonNull<u8>>::dangling(), 0)
        } else {
            let (raw_stack, _, pad) = arena.carve(stack_bytes_len, Align::of::<NonNull<u8>>())?;
            (NonNull::from_mut(raw_stack).cast::<NonNull<u8>>(), pad)
        };

        let track = if cap == 0 {
            Track::NONE
        } else {
            let overhead = stack_pad + stack_bytes_len;
            let base = if slots_bytes_len == 0 {
                free_slots.addr().get()
            } else {
                slots_base.addr().get()
            };

            arena.track().child_pool(
                PoolSpan {
                    base,
                    len: slots_bytes_len + overhead,
                    pad: slots_pad,
                    slot_bytes: slot_stride,
                    capacity,
                    overhead,
                },
                core::any::type_name::<T>(),
            )
        };

        Ok(Self {
            freelist: PoolFreeList {
                free_slots,
                free_top: Cell::new(0),
                #[cfg(miri)]
                slot_size,
                track,
                _marker: PhantomData,
            },
            slots_base,
            bump_next: Cell::new(0),
            capacity,
            slot_stride,
            slot_align: eff_align,
            _marker: PhantomData,
        })
    }

    /// Names this pool in the memory ledger. No-op without `mem-ledger`.
    #[must_use]
    #[inline]
    pub fn tagged(self, tag: &'static str) -> Self {
        self.freelist.track.set_tag(tag);
        self
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity as usize
    }

    #[must_use]
    #[inline]
    pub const fn available(&self) -> usize {
        let stack = self.freelist.free_top.get() as usize;
        let unbumped = self.capacity.wrapping_sub(self.bump_next.get()) as usize;
        stack.wrapping_add(unbumped)
    }

    #[must_use]
    #[inline]
    pub const fn in_use(&self) -> usize {
        self.bump_next
            .get()
            .wrapping_sub(self.freelist.free_top.get()) as usize
    }

    #[must_use]
    #[inline]
    pub const fn slot_alignment(&self) -> Align {
        self.slot_align
    }

    /// Acquires up to `out.len()` uninitialized slots in batch and returns the count acquired.
    /// Any pre-existing `Some(Lease)` entries in `out` are released back to their pool first.
    #[inline]
    pub fn acquire_uninit<'p>(&'p self, out: &mut [Option<Lease<'p, MaybeUninit<T>>>]) -> usize {
        self.clear_existing_leases(out);
        self.acquire_raw_batch::<MaybeUninit<T>, _, false>(out, |_| {})
    }

    /// All-or-nothing batch acquire of exactly `out.len()` uninitialized slots.
    /// Any pre-existing `Some(Lease)` entries in `out` are released first; returns
    /// `Err(AllocError::OutOfMemory)` without acquiring any new slots if `available() < out.len()`.
    #[inline]
    pub fn try_acquire_uninit<'p>(
        &'p self,
        out: &mut [Option<Lease<'p, MaybeUninit<T>>>],
    ) -> Result<(), AllocError> {
        self.clear_existing_leases(out);

        if self.available() < out.len() {
            self.freelist.track.pool_failed(out.len());
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_raw_batch::<MaybeUninit<T>, _, false>(out, |_| {});
        Ok(())
    }

    /// Batch-acquires up to `out.len()` zero-initialized slots (`T: Zeroable`).
    #[inline]
    pub fn acquire_zeroed<'p>(&'p self, out: &mut [Option<Lease<'p, T>>]) -> usize
    where
        T: Zeroable,
    {
        self.clear_existing_leases(out);
        self.acquire_zeroed_cleared(out)
    }

    /// All-or-nothing batch acquire of `out.len()` zero-initialized slots.
    #[inline]
    pub fn try_acquire_zeroed<'p>(
        &'p self,
        out: &mut [Option<Lease<'p, T>>],
    ) -> Result<(), AllocError>
    where
        T: Zeroable,
    {
        self.clear_existing_leases(out);

        if self.available() < out.len() {
            self.freelist.track.pool_failed(out.len());
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_zeroed_cleared(out);
        Ok(())
    }

    #[inline]
    #[allow(unsafe_code)]
    fn acquire_zeroed_cleared<'p>(&'p self, out: &mut [Option<Lease<'p, T>>]) -> usize
    where
        T: Zeroable,
    {
        self.acquire_raw_batch::<T, _, true>(out, |slot_ptr| {
            if size_of::<T>() > 0 {
                // Cast to `*mut T` prior to `write_bytes` so LLVM sees `align_of::<T>()`.
                // SAFETY: `slot_ptr` is aligned to `T` and uniquely owned; `T: Zeroable`.
                unsafe {
                    ptr::write_bytes(slot_ptr.as_ptr().cast::<T>(), 0, 1);
                }
            }
        })
    }

    /// Batch-acquires up to `out.len()` slots initialized with copies of `value`.
    #[inline]
    pub fn acquire_copied<'p>(&'p self, out: &mut [Option<Lease<'p, T>>], value: T) -> usize
    where
        T: Copy,
    {
        self.clear_existing_leases(out);
        self.acquire_copied_cleared(out, value)
    }

    /// All-or-nothing batch acquire of `out.len()` slots initialized with copies of `value`.
    #[inline]
    pub fn try_acquire_copied<'p>(
        &'p self,
        out: &mut [Option<Lease<'p, T>>],
        value: T,
    ) -> Result<(), AllocError>
    where
        T: Copy,
    {
        self.clear_existing_leases(out);

        if self.available() < out.len() {
            self.freelist.track.pool_failed(out.len());
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_copied_cleared(out, value);
        Ok(())
    }

    #[inline]
    #[allow(unsafe_code)]
    fn acquire_copied_cleared<'p>(&'p self, out: &mut [Option<Lease<'p, T>>], value: T) -> usize
    where
        T: Copy,
    {
        self.acquire_raw_batch::<T, _, true>(out, |slot_ptr| {
            if size_of::<T>() > 0 {
                // SAFETY: `slot_ptr` is aligned to `T` and uniquely owned.
                unsafe {
                    ptr::write(slot_ptr.as_ptr().cast::<T>(), value);
                }
            }
        })
    }

    /// Internal batch popper used for non-reentrant `uninit`, `zeroed`, and `copied` acquisitions.
    /// `out` must already have been cleared to `None`.
    #[inline]
    #[allow(unsafe_code)]
    fn acquire_raw_batch<'p, U, F, const INIT: bool>(
        &'p self,
        out: &mut [Option<Lease<'p, U>>],
        mut init_slot: F,
    ) -> usize
    where
        F: FnMut(NonNull<u8>),
    {
        let stack_top_u32 = self.freelist.free_top.get();
        let bump_cur_u32 = self.bump_next.get();
        let stack_top = stack_top_u32 as usize;
        let bump_cur = bump_cur_u32 as usize;
        let unbumped = self.capacity.wrapping_sub(bump_cur_u32) as usize;
        let avail = stack_top.wrapping_add(unbumped);
        let count = out.len().min(avail);
        self.freelist.track.pool_failed(out.len() - count);
        if count == 0 {
            return 0;
        }

        self.freelist.track.pool_acquired(count, bump_cur_u32);

        // `count <= stack_top + unbumped <= self.capacity <= u32::MAX`.
        #[allow(clippy::cast_possible_truncation)]
        let count_u32 = count as u32;
        let (target, _) = out.split_at_mut(count);
        let stack_base = self.freelist.free_slots.as_ptr();

        // Steady-state fast path: pop all `count` pointers from `free_slots` into `target` first,
        // then run `init_slot` over `noalias` `target` so slot writes cannot alias `free_slots`.
        if count <= stack_top {
            self.freelist
                .free_top
                .set(stack_top_u32.wrapping_sub(count_u32));
            // SAFETY: `stack_top <= capacity` and `target.len() == count <= stack_top`.
            unsafe {
                self.pop_stack_leases(target, stack_base, stack_top);
            }

            if INIT {
                for lease in target.iter_mut().flatten() {
                    init_slot(lease.ptr.cast::<u8>());
                }
            }

            return count;
        }

        // Cold / hybrid path: drain all `stack_top` hot slots first, then bump `count - stack_top`
        // sequential virgin slots in ascending address order.
        let (from_stack_out, from_bump_out) = target.split_at_mut(stack_top);
        if stack_top > 0 {
            self.freelist.free_top.set(0);
            // SAFETY: `from_stack_out.len() == stack_top <= capacity`.
            unsafe {
                self.pop_stack_leases(from_stack_out, stack_base, stack_top);
            }
        }

        let from_bump_u32 = count_u32.wrapping_sub(stack_top_u32);
        let bump_new = bump_cur_u32.wrapping_add(from_bump_u32);
        self.bump_next.set(bump_new);
        self.freelist.track.pool_acquired(0, bump_new);

        if size_of::<T>() == 0 {
            let zst_ptr = self.slots_base;
            for dst in from_bump_out {
                // SAFETY: `clear_existing_leases` cleared `out` to `None`, so overwriting without
                // running `Option<Lease>` drop glue is sound and avoids per-element drop checks.
                unsafe {
                    ptr::write(
                        dst,
                        Some(Lease {
                            freelist: &self.freelist,
                            ptr: zst_ptr.cast::<U>(),
                        }),
                    );
                }
            }
        } else {
            let stride = self.slot_stride;
            // SAFETY: `bump_cur * stride <= capacity * stride` within `slots_base`.
            let mut cur_ptr = unsafe { self.slots_base.add(bump_cur.wrapping_mul(stride)) };
            for dst in from_bump_out {
                // SAFETY: `clear_existing_leases` cleared `out` to `None`.
                unsafe {
                    ptr::write(
                        dst,
                        Some(Lease {
                            freelist: &self.freelist,
                            ptr: cur_ptr.cast::<U>(),
                        }),
                    );
                }

                // SAFETY: Advances within `slots_base[..=capacity * stride]` (one-past-end on last slot).
                cur_ptr = unsafe { cur_ptr.add(stride) };
            }
        }

        if INIT {
            for lease in target.iter_mut().flatten() {
                init_slot(lease.ptr.cast::<u8>());
            }
        }

        count
    }

    /// Pops `out.len()` slot pointers from `stack_base[stack_top - out.len() .. stack_top]` into `out`.
    ///
    /// # Safety
    ///
    /// `out.len() <= stack_top <= self.capacity`, and every element in `out` must be `None`.
    #[inline]
    #[allow(unsafe_code)]
    unsafe fn pop_stack_leases<'p, U>(
        &'p self,
        out: &mut [Option<Lease<'p, U>>],
        stack_base: *mut NonNull<u8>,
        mut pos: usize,
    ) {
        for dst in out {
            pos = pos.wrapping_sub(1);
            // SAFETY: `pos < stack_top <= capacity` is in bounds of `free_slots`.
            let stack_slot = unsafe { stack_base.add(pos) };
            // SAFETY: `stack_slot` holds an initialized returned slot pointer.
            let slot_ptr = unsafe { ptr::read(stack_slot) };

            // SAFETY: Caller guarantees `*dst` is `None`.
            unsafe {
                ptr::write(
                    dst,
                    Some(Lease {
                        freelist: &self.freelist,
                        ptr: slot_ptr.cast::<U>(),
                    }),
                );
            }
        }
    }

    /// Batch-acquires up to `out.len()` slots initialized via `init(index)`.
    /// Reentrancy-safe even if `init` acquires or drops other leases on `self`.
    #[inline]
    pub fn acquire_with<'p, F>(&'p self, out: &mut [Option<Lease<'p, T>>], init: F) -> usize
    where
        F: FnMut(usize) -> T,
    {
        self.clear_existing_leases(out);
        self.acquire_with_cleared(out, init)
    }

    fn acquire_with_cleared<'p, F>(&'p self, out: &mut [Option<Lease<'p, T>>], mut init: F) -> usize
    where
        F: FnMut(usize) -> T,
    {
        let mut acquired = 0usize;
        for (idx, dst) in out.iter_mut().enumerate() {
            let Some(uninit) = self.acquire_one_uninit() else {
                break;
            };

            *dst = Some(uninit.write(init(idx)));
            acquired = acquired.wrapping_add(1);
        }

        acquired
    }

    /// All-or-nothing batch acquire of `out.len()` slots initialized via `init(index)`.
    pub fn try_acquire_with<'p, F>(
        &'p self,
        out: &mut [Option<Lease<'p, T>>],
        mut init: F,
    ) -> Result<(), AllocError>
    where
        F: FnMut(usize) -> T,
    {
        struct RollbackGuard<'s, 'p, T> {
            out: &'s mut [Option<Lease<'p, T>>],
            acquired: usize,
        }

        impl<T> Drop for RollbackGuard<'_, '_, T> {
            fn drop(&mut self) {
                for slot in self.out.iter_mut().take(self.acquired) {
                    drop(slot.take());
                }
            }
        }

        self.clear_existing_leases(out);
        let needed = out.len();

        if self.available() < needed {
            self.freelist.track.pool_failed(needed);
            return Err(AllocError::OutOfMemory);
        }

        let mut guard = RollbackGuard { out, acquired: 0 };
        while guard.acquired < needed {
            let Some(uninit) = self.acquire_one_uninit() else {
                return Err(AllocError::OutOfMemory);
            };

            let idx = guard.acquired;
            let val = init(idx);
            if let Some(dst) = guard.out.get_mut(idx) {
                *dst = Some(uninit.write(val));
            }

            guard.acquired = idx.wrapping_add(1);
        }

        mem::forget(guard);
        Ok(())
    }

    /// Acquires a single uninitialized slot, if available.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn acquire_one_uninit(&self) -> Option<Lease<'_, MaybeUninit<T>>> {
        let top = self.freelist.free_top.get();
        if top != 0 {
            let new_top = top.wrapping_sub(1);
            self.freelist.free_top.set(new_top);

            // SAFETY: `new_top < top <= capacity` is in bounds of `free_slots`.
            let stack_slot = unsafe { self.freelist.free_slots.as_ptr().add(new_top as usize) };
            // SAFETY: `stack_slot` holds an initialized returned slot pointer.
            let slot_ptr = unsafe { ptr::read(stack_slot) };
            self.freelist.track.pool_acquired(1, self.bump_next.get());
            return Some(Lease {
                freelist: &self.freelist,
                ptr: slot_ptr.cast::<MaybeUninit<T>>(),
            });
        }

        let next = self.bump_next.get();
        if next == self.capacity {
            self.freelist.track.pool_failed(1);
            return None;
        }

        self.bump_next.set(next.wrapping_add(1));
        self.freelist.track.pool_acquired(1, next.wrapping_add(1));

        let slot_ptr = if size_of::<T>() == 0 {
            self.slots_base
        } else {
            let byte_off = (next as usize).wrapping_mul(self.slot_stride);
            // SAFETY: `byte_off + size_of::<T>() <= capacity * stride` and aligned to `slot_align`.
            unsafe { self.slots_base.add(byte_off) }
        };

        Some(Lease {
            freelist: &self.freelist,
            ptr: slot_ptr.cast::<MaybeUninit<T>>(),
        })
    }

    /// Acquires a single slot initialized to `value`, if available.
    #[must_use]
    #[inline]
    pub fn acquire_one(&self, value: T) -> Option<Lease<'_, T>> {
        let uninit = self.acquire_one_uninit()?;
        Some(uninit.write(value))
    }

    /// Acquires a single slot first and initializes it lazily via `init()`, avoiding `T`
    /// construction entirely when the pool is full.
    #[must_use]
    #[inline]
    pub fn acquire_one_with<F>(&self, init: F) -> Option<Lease<'_, T>>
    where
        F: FnOnce() -> T,
    {
        let uninit = self.acquire_one_uninit()?;
        Some(uninit.write(init()))
    }

    /// Releases all `Some(Lease)` items in `leases` in batch and returns the count released.
    #[inline]
    pub fn release_batch(&self, leases: &mut [Option<Lease<'_, T>>]) -> usize {
        self.release_batch_from(leases, 0)
    }

    /// Releases all `Some(Lease<MaybeUninit<T>>)` items in `leases` in batch and returns the count released.
    #[inline]
    pub fn release_uninit_batch(&self, leases: &mut [Option<Lease<'_, MaybeUninit<T>>>]) -> usize {
        self.release_batch_from(leases, 0)
    }

    #[inline]
    fn clear_existing_leases<U>(&self, out: &mut [Option<Lease<'_, U>>]) {
        let first_some = Self::find_first_some(out);
        if first_some < out.len() {
            self.release_existing_cold(out, first_some);
        }
    }

    #[cold]
    #[inline(never)]
    fn release_existing_cold<U>(&self, out: &mut [Option<Lease<'_, U>>], first_some: usize) {
        let _ = self.release_batch_from(out, first_some);
    }

    #[inline]
    #[allow(unsafe_code)]
    fn release_batch_from<U>(&self, leases: &mut [Option<Lease<'_, U>>], start: usize) -> usize {
        #[cold]
        #[inline(never)]
        fn return_foreign_slot(
            self_fl: &PoolFreeList<'_>,
            top: u32,
            lease_fl: &PoolFreeList<'_>,
            raw_ptr: NonNull<u8>,
        ) -> u32 {
            self_fl.free_top.set(top);
            lease_fl.return_slot(raw_ptr);
            self_fl.free_top.get()
        }

        let len = leases.len();
        if start >= len {
            return 0;
        }

        if mem::needs_drop::<U>() {
            let mut released = 0usize;
            for slot in leases.iter_mut().skip(start) {
                if slot.take().is_some() {
                    released = released.wrapping_add(1);
                }
            }

            return released;
        }

        // `!mem::needs_drop::<U>()` guarantees no destructor runs reentrantly.
        let Some(slice) = leases.get_mut(start..) else {
            return 0;
        };

        let mut top = self.freelist.free_top.get();
        let stack_base = self.freelist.free_slots.as_ptr();
        let self_fl: *const PoolFreeList<'_> = &raw const self.freelist;
        let mut released = 0usize;
        let mut own_released = 0usize;

        for slot in slice {
            if let Some(lease) = slot.take() {
                let manual = ManuallyDrop::new(lease);
                let lease_fl: *const PoolFreeList<'_> = ptr::from_ref(manual.freelist);
                let raw_ptr = manual.ptr.cast::<u8>();

                if ptr::eq(lease_fl, self_fl) {
                    #[cfg(miri)]
                    if self.freelist.slot_size > 0 {
                        // SAFETY: `raw_ptr` was uniquely owned by `lease`.
                        unsafe {
                            carbyne_sys::os::mem::miri_mark_uninit(
                                raw_ptr.as_ptr(),
                                self.freelist.slot_size,
                            );
                        }
                    }

                    // SAFETY: `top < capacity` because at most `capacity` unique leases exist.
                    let dst = unsafe { stack_base.add(top as usize) };
                    // SAFETY: `dst` points to a valid slot within `free_slots[..capacity]`.
                    unsafe {
                        ptr::write(dst, raw_ptr);
                    }

                    top = top.wrapping_add(1);
                    own_released = own_released.wrapping_add(1);
                } else {
                    top = return_foreign_slot(&self.freelist, top, manual.freelist, raw_ptr);
                }

                released = released.wrapping_add(1);
            }
        }

        self.freelist.free_top.set(top);
        self.freelist.track.pool_released(own_released);
        released
    }

    /// 4-wide read-only prefix scan so LLVM unrolls `[None; 64]` (16 steps < unroll cap 32)
    /// and constant-folds fresh `[None; N]` batch arrays to zero instructions.
    #[inline]
    const fn find_first_some<U>(leases: &[Option<Lease<'_, U>>]) -> usize {
        let mut i = 0usize;
        let mut rem = leases;
        while let Some(([a, b, c, d], tail)) = rem.split_first_chunk::<4>() {
            if a.is_some() | b.is_some() | c.is_some() | d.is_some() {
                return i;
            }

            i = i.wrapping_add(4);
            rem = tail;
        }

        while let Some((slot, tail)) = rem.split_first() {
            if slot.is_some() {
                return i;
            }

            i = i.wrapping_add(1);
            rem = tail;
        }

        i
    }
}

/// Owned, non-`Copy`, non-`Clone` handle to a single leased slot from a [`Pool`].
///
/// Occupies exactly two machine words (`16` bytes on 64-bit, `Option<Lease>` is also `16` bytes via
/// `NonNull` niche optimization). Dereferences directly to `T` with zero bounds or generation
/// checks, and returns the slot to the pool's LIFO stack in `O(1)` on `Drop` or [`Pool::release_batch`].
pub struct Lease<'pool, T> {
    freelist: &'pool PoolFreeList<'pool>,
    ptr: NonNull<T>,
}

const _: () = assert!(size_of::<Lease<'static, u64>>() == 2 * size_of::<usize>());
const _: () = assert!(size_of::<Option<Lease<'static, u64>>>() == 2 * size_of::<usize>());

impl<'pool, T> Lease<'pool, MaybeUninit<T>> {
    /// Initializes this uninitialized pool slot with `value` and transitions to `Lease<'pool, T>`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn write(self, value: T) -> Lease<'pool, T> {
        let manual = ManuallyDrop::new(self);
        let freelist = manual.freelist;
        let ptr_t = manual.ptr.cast::<T>();

        if size_of::<T>() == 0 {
            mem::forget(value);
        } else {
            // SAFETY: `manual` uniquely owns `ptr_t` aligned to `T` of `size_of::<T>()` bytes.
            unsafe {
                ptr::write(ptr_t.as_ptr(), value);
            }
        }

        Lease {
            freelist,
            ptr: ptr_t,
        }
    }
}

impl<T> Deref for Lease<'_, T> {
    type Target = T;

    #[inline]
    #[allow(unsafe_code)]
    fn deref(&self) -> &Self::Target {
        // SAFETY: `Lease` uniquely owns an initialized `T` at `self.ptr` for its lifetime.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> DerefMut for Lease<'_, T> {
    #[inline]
    #[allow(unsafe_code)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `&mut Lease` uniquely owns mutable access to `T` at `self.ptr`.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> AsRef<T> for Lease<'_, T> {
    #[inline]
    fn as_ref(&self) -> &T {
        self
    }
}

impl<T> AsMut<T> for Lease<'_, T> {
    #[inline]
    fn as_mut(&mut self) -> &mut T {
        self
    }
}

impl<T> Borrow<T> for Lease<'_, T> {
    #[inline]
    fn borrow(&self) -> &T {
        self
    }
}

impl<T> BorrowMut<T> for Lease<'_, T> {
    #[inline]
    fn borrow_mut(&mut self) -> &mut T {
        self
    }
}

impl<T: fmt::Debug> fmt::Debug for Lease<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<T: PartialEq> PartialEq for Lease<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        (**self).eq(&**other)
    }
}

impl<T: Eq> Eq for Lease<'_, T> {}

impl<T: PartialOrd> PartialOrd for Lease<'_, T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        (**self).partial_cmp(&**other)
    }
}

impl<T: Ord> Ord for Lease<'_, T> {
    fn cmp(&self, other: &Self) -> Ordering {
        (**self).cmp(&**other)
    }
}

impl<T: Hash> Hash for Lease<'_, T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (**self).hash(state);
    }
}

impl<T> Drop for Lease<'_, T> {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        struct ReturnSlotGuard<'a> {
            freelist: &'a PoolFreeList<'a>,
            slot_ptr: NonNull<u8>,
        }

        impl Drop for ReturnSlotGuard<'_> {
            #[inline]
            fn drop(&mut self) {
                self.freelist.return_slot(self.slot_ptr);
            }
        }

        let _guard = ReturnSlotGuard {
            freelist: self.freelist,
            slot_ptr: self.ptr.cast::<u8>(),
        };

        if mem::needs_drop::<T>() {
            // SAFETY: `Lease` uniquely owns an initialized `T` at `self.ptr` and drops it once.
            unsafe {
                ptr::drop_in_place(self.ptr.as_ptr());
            }
        }
    }
}
