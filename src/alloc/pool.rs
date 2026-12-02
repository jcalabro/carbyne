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

/// Type-erased single-threaded free-index stack shared by `Pool<'a, T>` and `Lease<'pool, U>`.
///
/// Covariant over `'a` and `!Sync` (via `Cell<u32>`), which automatically makes [`Lease`] `!Send`.
struct PoolFreeList<'a> {
    free_indices: NonNull<u32>,
    capacity: u32,
    free_top: Cell<u32>,
    #[cfg(miri)]
    slots_base: NonNull<u8>,
    #[cfg(miri)]
    slot_stride: usize,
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
    fn return_slot(&self, slot_idx: u32) {
        #[cfg(miri)]
        if self.slot_size > 0 {
            let byte_offset = (slot_idx as usize) * self.slot_stride;
            // SAFETY: `slot_idx < capacity` was uniquely owned by the dropping `Lease`, whose
            // `NonNull` carries no active reference protector.
            let slot_ptr = unsafe { self.slots_base.as_ptr().add(byte_offset) };
            // SAFETY: Marks returned slot bytes as `Uninit` in Miri to catch stale reads on reuse.
            unsafe {
                crate::sys::miri_mark_uninit(slot_ptr, self.slot_size);
            }
        }

        let top = self.free_top.get();

        // SAFETY: `top < capacity` because at most `capacity` unique `Lease`s exist for this pool,
        // and `PoolFreeList` is `!Sync` with no live slice references escaping.
        let dst = unsafe { self.free_indices.as_ptr().add(top as usize) };
        // SAFETY: `dst` points to a valid `u32` slot within `free_indices[..capacity]`.
        unsafe {
            ptr::write(dst, slot_idx);
        }

        self.free_top.set(top.wrapping_add(1));
    }
}

/// Fixed-capacity, single-threaded, lock-free object/buffer pool (`NodePool` pattern).
///
/// Pre-allocates `capacity` aligned slots of `T` plus a contiguous `[u32]` free-index stack from
/// an [`Arena`] at startup. Supports `O(1)` batch acquisition and arbitrary out-of-order slot
/// reuse via move-typed [`Lease`] handles with zero external fragmentation and zero OS syscalls.
pub struct Pool<'a, T> {
    freelist: PoolFreeList<'a>,
    slots_base: NonNull<u8>,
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

        let indices_bytes_len = cap
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;
        if indices_bytes_len > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        // Validate that BOTH `slots` and `free_indices` fit before mutating `arena` so `new_in`
        // is strictly transactional on `Err(AllocError::OutOfMemory)`.
        if slots_bytes_len > 0 || indices_bytes_len > 0 {
            arena.ensure_two_chunks_fit(
                slots_bytes_len,
                eff_align,
                indices_bytes_len,
                Align::of::<u32>(),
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

        let free_indices = if cap == 0 {
            NonNull::<u32>::dangling()
        } else {
            let raw_idx = arena.alloc_uninit::<u32>(cap)?;
            let idx_ptr = raw_idx.as_mut_ptr().cast::<u32>();

            // Fill descending `[cap - 1, ..., 1, 0]` so initial cold acquires pop `0, 1, 2, ...`
            // in ascending sequential memory order while subsequent returns reuse LIFO cache-hot slots.
            let mut i = 0usize;
            while i < cap {
                let slot_val = capacity - 1 - u32::try_from(i).unwrap_or(0);
                // SAFETY: `i < cap` within aligned `raw_idx` allocation.
                let dst = unsafe { idx_ptr.add(i) };
                // SAFETY: `dst` is writable.
                unsafe {
                    ptr::write(dst, slot_val);
                }
                i += 1;
            }

            // SAFETY: `idx_ptr` is non-null.
            unsafe { NonNull::new_unchecked(idx_ptr) }
        };

        Ok(Self {
            freelist: PoolFreeList {
                free_indices,
                capacity,
                free_top: Cell::new(capacity),
                #[cfg(miri)]
                slots_base,
                #[cfg(miri)]
                slot_stride,
                #[cfg(miri)]
                slot_size,
                _marker: PhantomData,
            },
            slots_base,
            slot_stride,
            slot_align: eff_align,
            _marker: PhantomData,
        })
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.freelist.capacity as usize
    }

    #[must_use]
    pub const fn available(&self) -> usize {
        self.freelist.free_top.get() as usize
    }

    #[must_use]
    pub const fn in_use(&self) -> usize {
        self.capacity() - self.available()
    }

    #[must_use]
    pub const fn slot_alignment(&self) -> Align {
        self.slot_align
    }

    /// Acquires up to `out.len()` uninitialized slots in batch and returns the count acquired.
    /// Any pre-existing `Some(Lease)` entries in `out` are released back to their pool first.
    pub fn acquire_uninit<'p>(&'p self, out: &mut [Option<Lease<'p, MaybeUninit<T>>>]) -> usize {
        let _ = self.release_batch_inner(out);
        self.acquire_uninit_cleared(out)
    }

    #[allow(unsafe_code)]
    fn acquire_uninit_cleared<'p>(
        &'p self,
        out: &mut [Option<Lease<'p, MaybeUninit<T>>>],
    ) -> usize {
        let avail = self.freelist.free_top.get() as usize;
        let count = out.len().min(avail);
        if count == 0 {
            return 0;
        }

        let new_top = avail.wrapping_sub(count);
        self.freelist
            .free_top
            .set(u32::try_from(new_top).unwrap_or(0));

        let idx_base = self.freelist.free_indices.as_ptr();
        let slots_ptr = self.slots_base.as_ptr();
        let stride = self.slot_stride;
        let out_ptr = out.as_mut_ptr();

        let mut i = 0usize;
        let mut stack_pos = avail;
        while i < count {
            stack_pos = stack_pos.wrapping_sub(1);
            // SAFETY: `stack_pos < avail <= capacity` within `free_indices`.
            let idx_ptr = unsafe { idx_base.add(stack_pos) };
            // SAFETY: Initialized free slot index.
            let slot_idx = unsafe { ptr::read(idx_ptr) };

            let raw_slot = if stride == 0 {
                ptr::without_provenance_mut::<MaybeUninit<T>>(self.slot_align.as_usize())
            } else {
                let byte_off = (slot_idx as usize).wrapping_mul(stride);
                // SAFETY: `byte_off + size_of::<T>() <= capacity * stride` and aligned to `slot_align`.
                unsafe { slots_ptr.add(byte_off) }.cast::<MaybeUninit<T>>()
            };

            // SAFETY: `slots_base` is non-null, so `raw_slot` is non-null.
            let nn = unsafe { NonNull::new_unchecked(raw_slot) };

            // SAFETY: `i < count <= out.len()` within `out`.
            let dst = unsafe { out_ptr.add(i) };
            // SAFETY: Caller cleared `out` to `None`, so overwriting without dropping is sound.
            unsafe {
                ptr::write(
                    dst,
                    Some(Lease {
                        freelist: &self.freelist,
                        ptr: nn,
                        slot_idx,
                    }),
                );
            }

            i = i.wrapping_add(1);
        }

        count
    }

    /// All-or-nothing batch acquire of exactly `out.len()` uninitialized slots.
    /// Any pre-existing `Some(Lease)` entries in `out` are released first; returns
    /// `Err(AllocError::OutOfMemory)` without acquiring any new slots if `available() < out.len()`.
    #[inline]
    pub fn try_acquire_uninit<'p>(
        &'p self,
        out: &mut [Option<Lease<'p, MaybeUninit<T>>>],
    ) -> Result<(), AllocError> {
        let _ = self.release_batch_inner(out);

        if self.available() < out.len() {
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_uninit_cleared(out);
        Ok(())
    }

    /// Batch-acquires up to `out.len()` zero-initialized slots (`T: Zeroable`).
    pub fn acquire_zeroed<'p>(&'p self, out: &mut [Option<Lease<'p, T>>]) -> usize
    where
        T: Zeroable,
    {
        let _ = self.release_batch_inner(out);
        self.acquire_zeroed_cleared(out)
    }

    #[allow(unsafe_code)]
    fn acquire_zeroed_cleared<'p>(&'p self, out: &mut [Option<Lease<'p, T>>]) -> usize
    where
        T: Zeroable,
    {
        let avail = self.freelist.free_top.get() as usize;
        let count = out.len().min(avail);
        if count == 0 {
            return 0;
        }

        let new_top = avail.wrapping_sub(count);
        self.freelist
            .free_top
            .set(u32::try_from(new_top).unwrap_or(0));

        let idx_base = self.freelist.free_indices.as_ptr();
        let slots_ptr = self.slots_base.as_ptr();
        let stride = self.slot_stride;
        let out_ptr = out.as_mut_ptr();

        let mut i = 0usize;
        let mut stack_pos = avail;
        while i < count {
            stack_pos = stack_pos.wrapping_sub(1);
            // SAFETY: `stack_pos < avail <= capacity` within `free_indices`.
            let idx_ptr = unsafe { idx_base.add(stack_pos) };
            // SAFETY: Initialized free slot index.
            let slot_idx = unsafe { ptr::read(idx_ptr) };

            let elem_ptr = if stride == 0 {
                slots_ptr.cast::<T>()
            } else {
                let byte_off = (slot_idx as usize).wrapping_mul(stride);
                // SAFETY: `byte_off + size_of::<T>() <= capacity * stride`.
                let p = unsafe { slots_ptr.add(byte_off) };
                // SAFETY: Uniquely owned slot of `size_of::<T>()` bytes; `T: Zeroable`.
                unsafe {
                    ptr::write_bytes(p, 0, size_of::<T>());
                }
                p.cast::<T>()
            };

            // SAFETY: `slots_base` is non-null.
            let nn = unsafe { NonNull::new_unchecked(elem_ptr) };

            // SAFETY: `i < count <= out.len()` within `out`.
            let dst = unsafe { out_ptr.add(i) };
            // SAFETY: Caller cleared `out` to `None`, so overwriting without dropping is sound.
            unsafe {
                ptr::write(
                    dst,
                    Some(Lease {
                        freelist: &self.freelist,
                        ptr: nn,
                        slot_idx,
                    }),
                );
            }

            i = i.wrapping_add(1);
        }

        count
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
        let _ = self.release_batch_inner(out);

        if self.available() < out.len() {
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_zeroed_cleared(out);
        Ok(())
    }

    /// Batch-acquires up to `out.len()` slots initialized with copies of `value`.
    pub fn acquire_copied<'p>(&'p self, out: &mut [Option<Lease<'p, T>>], value: T) -> usize
    where
        T: Copy,
    {
        let _ = self.release_batch_inner(out);
        self.acquire_copied_cleared(out, value)
    }

    #[allow(unsafe_code)]
    fn acquire_copied_cleared<'p>(&'p self, out: &mut [Option<Lease<'p, T>>], value: T) -> usize
    where
        T: Copy,
    {
        let avail = self.freelist.free_top.get() as usize;
        let count = out.len().min(avail);
        if count == 0 {
            return 0;
        }

        let new_top = avail.wrapping_sub(count);
        self.freelist
            .free_top
            .set(u32::try_from(new_top).unwrap_or(0));

        let idx_base = self.freelist.free_indices.as_ptr();
        let slots_ptr = self.slots_base.as_ptr();
        let stride = self.slot_stride;
        let out_ptr = out.as_mut_ptr();

        let mut i = 0usize;
        let mut stack_pos = avail;
        while i < count {
            stack_pos = stack_pos.wrapping_sub(1);
            // SAFETY: `stack_pos < avail <= capacity` within `free_indices`.
            let idx_ptr = unsafe { idx_base.add(stack_pos) };
            // SAFETY: Initialized free slot index.
            let slot_idx = unsafe { ptr::read(idx_ptr) };

            let elem_ptr = if stride == 0 {
                slots_ptr.cast::<T>()
            } else {
                let byte_off = (slot_idx as usize).wrapping_mul(stride);
                // SAFETY: `byte_off + size_of::<T>() <= capacity * stride` and aligned to `T`.
                let p = unsafe { slots_ptr.add(byte_off) }.cast::<T>();
                // SAFETY: Uniquely owned slot; writes `Copy` value.
                unsafe {
                    ptr::write(p, value);
                }
                p
            };

            // SAFETY: `slots_base` is non-null.
            let nn = unsafe { NonNull::new_unchecked(elem_ptr) };

            // SAFETY: `i < count <= out.len()` within `out`.
            let dst = unsafe { out_ptr.add(i) };
            // SAFETY: Caller cleared `out` to `None`, so overwriting without dropping is sound.
            unsafe {
                ptr::write(
                    dst,
                    Some(Lease {
                        freelist: &self.freelist,
                        ptr: nn,
                        slot_idx,
                    }),
                );
            }

            i = i.wrapping_add(1);
        }

        count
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
        let _ = self.release_batch_inner(out);

        if self.available() < out.len() {
            return Err(AllocError::OutOfMemory);
        }

        let _ = self.acquire_copied_cleared(out, value);
        Ok(())
    }

    /// Batch-acquires up to `out.len()` slots initialized via `init(index)`.
    /// Reentrancy-safe even if `init` acquires or drops other leases on `self`.
    pub fn acquire_with<'p, F>(&'p self, out: &mut [Option<Lease<'p, T>>], init: F) -> usize
    where
        F: FnMut(usize) -> T,
    {
        let _ = self.release_batch_inner(out);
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
        init: F,
    ) -> Result<(), AllocError>
    where
        F: FnMut(usize) -> T,
    {
        let _ = self.release_batch_inner(out);

        if self.available() < out.len() {
            return Err(AllocError::OutOfMemory);
        }

        let got = self.acquire_with_cleared(out, init);
        if got < out.len() {
            let _ = self.release_batch_inner(out);
            return Err(AllocError::OutOfMemory);
        }

        Ok(())
    }

    /// Acquires a single uninitialized slot, if available.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn acquire_one_uninit(&self) -> Option<Lease<'_, MaybeUninit<T>>> {
        let avail = self.freelist.free_top.get();
        if avail == 0 {
            return None;
        }

        let new_top = avail.wrapping_sub(1);
        self.freelist.free_top.set(new_top);

        // SAFETY: `new_top < avail <= capacity` within `free_indices`.
        let idx_ptr = unsafe { self.freelist.free_indices.as_ptr().add(new_top as usize) };
        // SAFETY: Initialized free slot index.
        let slot_idx = unsafe { ptr::read(idx_ptr) };

        let raw_slot = if self.slot_stride == 0 {
            ptr::without_provenance_mut::<MaybeUninit<T>>(self.slot_align.as_usize())
        } else {
            let byte_off = (slot_idx as usize).wrapping_mul(self.slot_stride);
            // SAFETY: `byte_off + size_of::<T>() <= capacity * stride` and aligned to `slot_align`.
            unsafe { self.slots_base.as_ptr().add(byte_off) }.cast::<MaybeUninit<T>>()
        };

        // SAFETY: `slots_base` is non-null, so `raw_slot` is non-null.
        let nn = unsafe { NonNull::new_unchecked(raw_slot) };

        Some(Lease {
            freelist: &self.freelist,
            ptr: nn,
            slot_idx,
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
        self.release_batch_inner(leases)
    }

    /// Releases all `Some(Lease<MaybeUninit<T>>)` items in `leases` in batch and returns the count released.
    #[inline]
    pub fn release_uninit_batch(&self, leases: &mut [Option<Lease<'_, MaybeUninit<T>>>]) -> usize {
        self.release_batch_inner(leases)
    }

    #[allow(unsafe_code)]
    fn release_batch_inner<U>(&self, leases: &mut [Option<Lease<'_, U>>]) -> usize {
        if mem::needs_drop::<U>() {
            let mut released = 0usize;
            for slot in leases.iter_mut() {
                if slot.take().is_some() {
                    released = released.wrapping_add(1);
                }
            }
            return released;
        }

        // `!mem::needs_drop::<U>()` guarantees no user destructor can run reentrantly, so we can
        // batch-push slot indices into `self.freelist` and update `free_top` once at the end.
        let mut top = self.freelist.free_top.get();
        let idx_base = self.freelist.free_indices.as_ptr();
        let self_fl: *const PoolFreeList<'_> = &raw const self.freelist;
        let mut released = 0usize;

        for slot in leases.iter_mut() {
            if let Some(lease) = slot.take() {
                let manual = ManuallyDrop::new(lease);
                let lease_fl: *const PoolFreeList<'_> = ptr::from_ref(manual.freelist);

                if ptr::eq(lease_fl, self_fl) {
                    #[cfg(miri)]
                    if self.freelist.slot_size > 0 {
                        let byte_offset = (manual.slot_idx as usize) * self.freelist.slot_stride;
                        // SAFETY: `manual.slot_idx < capacity` was uniquely owned by `lease`.
                        let slot_ptr =
                            unsafe { self.freelist.slots_base.as_ptr().add(byte_offset) };
                        // SAFETY: Marks returned slot bytes as `Uninit` in Miri.
                        unsafe {
                            crate::sys::miri_mark_uninit(slot_ptr, self.freelist.slot_size);
                        }
                    }

                    // SAFETY: `top < capacity` because at most `capacity` unique leases exist.
                    let dst = unsafe { idx_base.add(top as usize) };
                    // SAFETY: `dst` points to a valid `u32` slot within `free_indices[..capacity]`.
                    unsafe {
                        ptr::write(dst, manual.slot_idx);
                    }
                    top = top.wrapping_add(1);
                } else {
                    self.freelist.free_top.set(top);
                    manual.freelist.return_slot(manual.slot_idx);
                    top = self.freelist.free_top.get();
                }

                released = released.wrapping_add(1);
            }
        }

        self.freelist.free_top.set(top);
        released
    }
}

/// Owned, non-`Copy`, non-`Clone` handle to a single leased slot from a [`Pool`].
///
/// Dereferences directly to `T` with zero runtime bounds or generation checks. Dropping `Lease`
/// (or passing it to [`Pool::release_batch`]) runs `T`'s destructor and returns the slot to the
/// pool's free-list in `O(1)`.
pub struct Lease<'pool, T> {
    freelist: &'pool PoolFreeList<'pool>,
    ptr: NonNull<T>,
    slot_idx: u32,
}

impl<'pool, T> Lease<'pool, MaybeUninit<T>> {
    /// Initializes this uninitialized pool slot with `value` and transitions to `Lease<'pool, T>`.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn write(self, value: T) -> Lease<'pool, T> {
        let manual = ManuallyDrop::new(self);
        let freelist = manual.freelist;
        let slot_idx = manual.slot_idx;
        let raw_t = manual.ptr.as_ptr().cast::<T>();

        if size_of::<T>() == 0 {
            mem::forget(value);
        } else {
            // SAFETY: `manual` uniquely owns `raw_t` aligned to `T` of `size_of::<T>()` bytes.
            unsafe {
                ptr::write(raw_t, value);
            }
        }

        // SAFETY: `manual.ptr` is non-null, so `raw_t` is non-null.
        let nn = unsafe { NonNull::new_unchecked(raw_t) };

        Lease {
            freelist,
            ptr: nn,
            slot_idx,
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
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if mem::needs_drop::<T>() {
            // SAFETY: `Lease` uniquely owns an initialized `T` at `self.ptr` and drops it once.
            unsafe {
                ptr::drop_in_place(self.ptr.as_ptr());
            }
        }

        self.freelist.return_slot(self.slot_idx);
    }
}
