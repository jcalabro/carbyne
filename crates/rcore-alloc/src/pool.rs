use core::borrow::{Borrow, BorrowMut};
use core::cell::{Cell, UnsafeCell};
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::mem::{self, ManuallyDrop, MaybeUninit};
use core::ops::{Deref, DerefMut};
use core::ptr::{self, NonNull};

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
                rcore_sys::sys::miri_mark_uninit(slot_ptr.as_ptr(), self.slot_size);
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
    #[allow(unsafe_code)]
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

        let slots_base = if slots_bytes_len == 0 {
            // Non-null aligned dangling pointer for ZSTs or `capacity == 0`.
            // SAFETY: `eff_align.as_usize()` is a non-zero power of two (`>= 1`).
            unsafe {
                NonNull::new_unchecked(ptr::without_provenance_mut::<u8>(eff_align.as_usize()))
            }
        } else {
            let (raw_slots, _) = arena.split_raw(slots_bytes_len, eff_align)?;
            // SAFETY: `raw_slots.as_mut_ptr()` is non-null.
            unsafe { NonNull::new_unchecked(raw_slots.as_mut_ptr().cast::<u8>()) }
        };

        let free_slots = if cap == 0 {
            NonNull::<NonNull<u8>>::dangling()
        } else {
            let raw_stack = arena.alloc_uninit::<NonNull<u8>>(cap)?;
            // SAFETY: `raw_stack.as_mut_ptr()` is non-null and aligned to `NonNull<u8>`.
            unsafe { NonNull::new_unchecked(raw_stack.as_mut_ptr().cast::<NonNull<u8>>()) }
        };

        Ok(Self {
            freelist: PoolFreeList {
                free_slots,
                free_top: Cell::new(0),
                #[cfg(miri)]
                slot_size,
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
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_raw_batch::<MaybeUninit<T>, _, false>(out, |_| {});
        Ok(())
    }

    /// Batch-acquires up to `out.len()` zero-initialized slots (`T: Zeroable`).
    #[inline]
    #[allow(unsafe_code)]
    pub fn acquire_zeroed<'p>(&'p self, out: &mut [Option<Lease<'p, T>>]) -> usize
    where
        T: Zeroable,
    {
        self.clear_existing_leases(out);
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

    /// All-or-nothing batch acquire of `out.len()` zero-initialized slots.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_acquire_zeroed<'p>(
        &'p self,
        out: &mut [Option<Lease<'p, T>>],
    ) -> Result<(), AllocError>
    where
        T: Zeroable,
    {
        self.clear_existing_leases(out);

        if self.available() < out.len() {
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_raw_batch::<T, _, true>(out, |slot_ptr| {
            if size_of::<T>() > 0 {
                // SAFETY: `slot_ptr` is aligned to `T` and uniquely owned; `T: Zeroable`.
                unsafe {
                    ptr::write_bytes(slot_ptr.as_ptr().cast::<T>(), 0, 1);
                }
            }
        });
        Ok(())
    }

    /// Batch-acquires up to `out.len()` slots initialized with copies of `value`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn acquire_copied<'p>(&'p self, out: &mut [Option<Lease<'p, T>>], value: T) -> usize
    where
        T: Copy,
    {
        self.clear_existing_leases(out);
        self.acquire_raw_batch::<T, _, true>(out, |slot_ptr| {
            if size_of::<T>() > 0 {
                // SAFETY: `slot_ptr` is aligned to `T` and uniquely owned.
                unsafe {
                    ptr::write(slot_ptr.as_ptr().cast::<T>(), value);
                }
            }
        })
    }

    /// All-or-nothing batch acquire of `out.len()` slots initialized with copies of `value`.
    #[inline]
    #[allow(unsafe_code)]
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
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_raw_batch::<T, _, true>(out, |slot_ptr| {
            if size_of::<T>() > 0 {
                // SAFETY: `slot_ptr` is aligned to `T` and uniquely owned.
                unsafe {
                    ptr::write(slot_ptr.as_ptr().cast::<T>(), value);
                }
            }
        });
        Ok(())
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
        if count == 0 {
            return 0;
        }

        // `count <= stack_top + unbumped <= self.capacity <= u32::MAX`.
        #[allow(clippy::cast_possible_truncation)]
        let count_u32 = count as u32;
        let out_ptr = out.as_mut_ptr();
        let stack_base = self.freelist.free_slots.as_ptr();

        // Steady-state fast path: pop all `count` pointers from `free_slots` into `out` first,
        // then run `init_slot` over `noalias` `out[..count]` so slot writes cannot alias `free_slots`.
        if count <= stack_top {
            self.freelist
                .free_top
                .set(stack_top_u32.wrapping_sub(count_u32));
            // SAFETY: `stack_top <= capacity` and `count <= stack_top <= out.len()`.
            unsafe {
                self.pop_stack_leases(out_ptr, stack_base, stack_top, count);
            }
            if INIT {
                for lease in out.iter_mut().take(count).flatten() {
                    init_slot(lease.ptr.cast::<u8>());
                }
            }
            return count;
        }

        // Cold / hybrid path: drain all `stack_top` hot slots first, then bump `count - stack_top`
        // sequential virgin slots in ascending address order.
        if stack_top > 0 {
            self.freelist.free_top.set(0);
            // SAFETY: `stack_top < count <= out.len()`.
            unsafe {
                self.pop_stack_leases(out_ptr, stack_base, stack_top, stack_top);
            }
        }
        let from_bump_u32 = count_u32.wrapping_sub(stack_top_u32);
        self.bump_next.set(bump_cur_u32.wrapping_add(from_bump_u32));

        let mut i = stack_top;
        if size_of::<T>() == 0 {
            let zst_ptr = self.slots_base;
            while i < count {
                // SAFETY: `i < count <= out.len()`.
                let dst = unsafe { out_ptr.add(i) };
                // SAFETY: `out` was pre-cleared to `None`.
                unsafe {
                    ptr::write(
                        dst,
                        Some(Lease {
                            freelist: &self.freelist,
                            ptr: zst_ptr.cast::<U>(),
                        }),
                    );
                }
                i = i.wrapping_add(1);
            }
        } else {
            let stride = self.slot_stride;
            // SAFETY: `bump_cur * stride <= capacity * stride` within `slots_base`.
            let mut cur_raw =
                unsafe { self.slots_base.as_ptr().add(bump_cur.wrapping_mul(stride)) };
            while i < count {
                // SAFETY: `cur_raw` is non-null and aligned to `slot_align`.
                let slot_ptr = unsafe { NonNull::new_unchecked(cur_raw) };

                // SAFETY: `i < count <= out.len()`.
                let dst = unsafe { out_ptr.add(i) };
                // SAFETY: `out` was pre-cleared to `None`.
                unsafe {
                    ptr::write(
                        dst,
                        Some(Lease {
                            freelist: &self.freelist,
                            ptr: slot_ptr.cast::<U>(),
                        }),
                    );
                }

                // SAFETY: Advances within `slots_base[..=capacity * stride]` (one-past-end on last slot).
                cur_raw = unsafe { cur_raw.add(stride) };
                i = i.wrapping_add(1);
            }
        }

        if INIT {
            for lease in out.iter_mut().take(count).flatten() {
                init_slot(lease.ptr.cast::<u8>());
            }
        }

        count
    }

    /// Pops `count` slot pointers from `stack_base[stack_top - count .. stack_top]` into `out_ptr[..count]`.
    ///
    /// # Safety
    ///
    /// `count <= stack_top <= self.capacity`, and `out_ptr[..count]` must be writable `None` slots.
    #[inline]
    #[allow(unsafe_code)]
    const unsafe fn pop_stack_leases<'p, U>(
        &'p self,
        out_ptr: *mut Option<Lease<'p, U>>,
        stack_base: *mut NonNull<u8>,
        stack_top: usize,
        count: usize,
    ) {
        let mut i = 0usize;
        let mut pos = stack_top;
        while i < count {
            pos = pos.wrapping_sub(1);
            // SAFETY: `pos < stack_top <= capacity` is in bounds of `free_slots`.
            let stack_slot = unsafe { stack_base.add(pos) };
            // SAFETY: `stack_slot` holds an initialized returned slot pointer.
            let slot_ptr = unsafe { ptr::read(stack_slot) };
            // SAFETY: `i < count <= out.len()`.
            let dst = unsafe { out_ptr.add(i) };
            // SAFETY: `dst` was pre-cleared to `None`.
            unsafe {
                ptr::write(
                    dst,
                    Some(Lease {
                        freelist: &self.freelist,
                        ptr: slot_ptr.cast::<U>(),
                    }),
                );
            }
            i = i.wrapping_add(1);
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
                    let _ = slot.take();
                }
            }
        }

        self.clear_existing_leases(out);
        let needed = out.len();

        if self.available() < needed {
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
            return Some(Lease {
                freelist: &self.freelist,
                ptr: slot_ptr.cast::<MaybeUninit<T>>(),
            });
        }

        let next = self.bump_next.get();
        if next == self.capacity {
            return None;
        }
        self.bump_next.set(next.wrapping_add(1));

        let slot_ptr = if size_of::<T>() == 0 {
            self.slots_base
        } else {
            let byte_off = (next as usize).wrapping_mul(self.slot_stride);
            // SAFETY: `byte_off + size_of::<T>() <= capacity * stride` and aligned to `slot_align`.
            let raw = unsafe { self.slots_base.as_ptr().add(byte_off) };
            // SAFETY: `slots_base` is non-null.
            unsafe { NonNull::new_unchecked(raw) }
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

        // `!mem::needs_drop::<U>()` guarantees no destructor runs reentrantly. Writing `None`
        // unconditionally to each slot lets LLVM eliminate scope-exit Drop glue on `leases`.
        let leases_ptr = leases.as_mut_ptr();
        let mut top = self.freelist.free_top.get();
        let stack_base = self.freelist.free_slots.as_ptr();
        let self_fl: *const PoolFreeList<'_> = &raw const self.freelist;
        let mut released = 0usize;
        let mut idx = start;

        while idx < len {
            // SAFETY: `idx < len` within `leases`.
            let slot_ptr = unsafe { leases_ptr.add(idx) };
            // SAFETY: `slot_ptr` is initialized; `clear_idx` loop below resets `[start..len]` to `None`.
            let opt = unsafe { ptr::read(slot_ptr) };
            if let Some(lease) = opt {
                let manual = ManuallyDrop::new(lease);
                let lease_fl: *const PoolFreeList<'_> = ptr::from_ref(manual.freelist);
                let raw_ptr = manual.ptr.cast::<u8>();

                if ptr::eq(lease_fl, self_fl) {
                    #[cfg(miri)]
                    if self.freelist.slot_size > 0 {
                        // SAFETY: `raw_ptr` was uniquely owned by `lease`.
                        unsafe {
                            rcore_sys::sys::miri_mark_uninit(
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
                } else {
                    top = return_foreign_slot(&self.freelist, top, manual.freelist, raw_ptr);
                }

                released = released.wrapping_add(1);
            }
            idx = idx.wrapping_add(1);
        }

        self.freelist.free_top.set(top);

        // Bulk-zero `[start..len]` via SIMD `fill_bytes` (`0` == `None` niche, zero `.got` call).
        // SAFETY: `start < len` within `leases`.
        let clear_base = unsafe { leases_ptr.add(start) };
        // SAFETY: Ownership of every `Some` in `start..len` was consumed above.
        let _ = unsafe {
            rcore_sys::mem::fill_bytes(
                clear_base.cast::<u8>(),
                0,
                len.wrapping_sub(start)
                    .wrapping_mul(size_of::<Option<Lease<'_, U>>>()),
            )
        };

        released
    }

    /// 4-wide read-only prefix scan so LLVM unrolls `[None; 64]` (16 steps < unroll cap 32)
    /// and constant-folds fresh `[None; N]` batch arrays to zero instructions.
    #[inline]
    #[allow(unsafe_code)]
    const fn find_first_some<U>(leases: &[Option<Lease<'_, U>>]) -> usize {
        let len = leases.len();
        let base = leases.as_ptr();
        let mut i = 0usize;
        while len.wrapping_sub(i) >= 4 {
            // SAFETY: `i + 3 < len` within `leases`.
            let p0 = unsafe { base.add(i) };
            // SAFETY: `p0` is initialized.
            let s0 = unsafe { (&*p0).is_some() };
            // SAFETY: `i + 1 < len`.
            let p1 = unsafe { base.add(i.wrapping_add(1)) };
            // SAFETY: `p1` is initialized.
            let s1 = unsafe { (&*p1).is_some() };
            // SAFETY: `i + 2 < len`.
            let p2 = unsafe { base.add(i.wrapping_add(2)) };
            // SAFETY: `p2` is initialized.
            let s2 = unsafe { (&*p2).is_some() };
            // SAFETY: `i + 3 < len`.
            let p3 = unsafe { base.add(i.wrapping_add(3)) };
            // SAFETY: `p3` is initialized.
            let s3 = unsafe { (&*p3).is_some() };
            if s0 | s1 | s2 | s3 {
                break;
            }
            i = i.wrapping_add(4);
        }
        while i < len {
            // SAFETY: `i < len` within `leases`.
            let p = unsafe { base.add(i) };
            // SAFETY: `p` is initialized.
            if unsafe { (&*p).is_some() } {
                break;
            }
            i = i.wrapping_add(1);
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
