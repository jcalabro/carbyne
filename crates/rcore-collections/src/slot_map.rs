use core::fmt;
use core::iter::FusedIterator;
use core::mem::{self, MaybeUninit};
use core::num::NonZeroU32;
use core::ptr;

use rcore_alloc::{Align, AllocError, Arena};

use super::{CapError, FullError};

const MAX_ALLOC_BYTES: usize = isize::MAX as usize;

/// 64-bit ABA-safe generational handle for [`SlotMap`].
///
/// Fits directly in an `io_uring` `sqe.user_data: u64`. Because `generation` is a `NonZeroU32`
/// (always odd for live entries), `Option<SlotKey>` is also 8 bytes via niche optimization.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotKey {
    index: u32,
    generation: NonZeroU32,
}

const _: () = {
    assert!(size_of::<SlotKey>() == 8);
    assert!(size_of::<Option<SlotKey>>() == 8);
};

impl fmt::Debug for SlotKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotKey")
            .field("index", &self.index)
            .field("generation", &self.generation.get())
            .finish()
    }
}

impl SlotKey {
    #[must_use]
    #[inline]
    pub const fn index(self) -> u32 {
        self.index
    }

    #[must_use]
    #[inline]
    pub const fn generation(self) -> NonZeroU32 {
        self.generation
    }

    /// Encodes this handle into a raw 64-bit integer (`generation << 32 | index`).
    #[must_use]
    #[inline]
    pub const fn to_u64(self) -> u64 {
        ((self.generation.get() as u64) << 32) | (self.index as u64)
    }

    /// Decodes a raw 64-bit integer into a `SlotKey`, rejecting zero or even (non-live) generations.
    #[must_use]
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        let gen_raw = (raw >> 32) as u32;
        if (gen_raw & 1) == 0 {
            return None;
        }
        // SAFETY: `(gen_raw & 1) != 0` proves bit 0 is set, so `gen_raw != 0`.
        let generation = unsafe { NonZeroU32::new_unchecked(gen_raw) };
        Some(Self {
            index: raw as u32,
            generation,
        })
    }
}

/// Returned by [`SlotMap::get_disjoint_mut`] when a key is stale/invalid or duplicated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisjointError {
    InvalidKey,
    DuplicateKey,
}

/// Fixed-capacity generational arena with `O(1)` lazy startup, cache-hot LIFO reuse,
/// and ABA-safe 64-bit [`SlotKey`] handles.
pub struct SlotMap<'a, V> {
    gens: &'a mut [MaybeUninit<u32>],
    values: &'a mut [MaybeUninit<V>],
    free_stack: &'a mut [MaybeUninit<u32>],
    bump_next: u32,
    free_top: u32,
    len: u32,
}

impl<V> fmt::Debug for SlotMap<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotMap")
            .field("len", &self.len)
            .field("capacity", &self.capacity())
            .field("high_water", &self.bump_next)
            .finish()
    }
}

impl<V> Drop for SlotMap<'_, V> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(miri)]
        {
            self.clear();
        }
        #[cfg(not(miri))]
        if mem::needs_drop::<V>() {
            self.clear();
        }
    }
}

impl<'a, V> SlotMap<'a, V> {
    /// Carves a `SlotMap` with room for `capacity` entries from `arena` in `O(1)` (0 bytes written).
    /// Leaves `arena` unmodified on failure.
    pub fn new_in(arena: &mut Arena<'a>, capacity: u32) -> Result<Self, AllocError> {
        let cap = capacity as usize;
        let u32_bytes = checked_bytes::<u32>(cap)?;
        let val_bytes = checked_bytes::<V>(cap)?;

        arena.ensure_chunks_fit(&[
            (u32_bytes, Align::of::<u32>()),
            (val_bytes, Align::of::<V>()),
            (u32_bytes, Align::of::<u32>()),
        ])?;

        let gens = arena.alloc_uninit::<u32>(cap)?;
        let values = arena.alloc_uninit::<V>(cap)?;
        let free_stack = arena.alloc_uninit::<u32>(cap)?;

        Ok(Self {
            gens,
            values,
            free_stack,
            bump_next: 0,
            free_top: 0,
            len: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> u32 {
        self.len
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn capacity(&self) -> u32 {
        self.gens.len() as u32
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> u32 {
        self.free_top
            .wrapping_add(self.capacity().wrapping_sub(self.bump_next))
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.remaining() == 0
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn contains_key(&self, key: SlotKey) -> bool {
        if key.index >= self.bump_next {
            return false;
        }
        // SAFETY: `key.index < self.bump_next <= self.gens.len()`.
        let gen_ptr = unsafe { self.gens.as_ptr().add(key.index as usize) };
        // SAFETY: All `gens[0..self.bump_next]` are initialized.
        let cur_gen = unsafe { *gen_ptr.cast::<u32>() };
        cur_gen == key.generation.get()
    }

    /// Inserts `value`, returning its ABA-safe [`SlotKey`], or `FullError(value)` if full.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_insert(&mut self, value: V) -> Result<SlotKey, FullError<V>> {
        if self.is_full() {
            return Err(FullError(value));
        }

        let (idx, gen_nz) = self.acquire_slot_index();
        // SAFETY: `idx < self.values.len()`.
        let val_ptr = unsafe { self.values.as_mut_ptr().add(idx as usize) };
        // SAFETY: `val_ptr` points to an uninitialized slot in `self.values`.
        let _ = unsafe { (*val_ptr).write(value) };
        self.len = self.len.wrapping_add(1);

        Ok(SlotKey {
            index: idx,
            generation: gen_nz,
        })
    }

    /// All-or-nothing batch insert of `keys_out.len()` elements generated by `init(i)`.
    #[allow(unsafe_code)]
    pub fn insert_batch_with<'b, F>(
        &mut self,
        keys_out: &'b mut [MaybeUninit<SlotKey>],
        mut init: F,
    ) -> Result<&'b mut [SlotKey], CapError>
    where
        F: FnMut(usize) -> V,
    {
        self.insert_batch_keyed_with(keys_out, |i, _| init(i))
    }

    /// All-or-nothing batch insert identical to [`Self::insert_batch_with`], additionally passing
    /// the newly allocated [`SlotKey`] to `init(batch_idx, key)` so Struct-of-Arrays sidecar tables
    /// can be populated in a single pass.
    #[inline]
    #[allow(unsafe_code)]
    pub fn insert_batch_keyed_with<'b, F>(
        &mut self,
        keys_out: &'b mut [MaybeUninit<SlotKey>],
        mut init: F,
    ) -> Result<&'b mut [SlotKey], CapError>
    where
        F: FnMut(usize, SlotKey) -> V,
    {
        struct RollbackGuard<'s, 'a, V> {
            map: &'s mut SlotMap<'a, V>,
            out_base: *mut MaybeUninit<SlotKey>,
            top: usize,
            bump: u32,
            written: usize,
        }

        impl<V> Drop for RollbackGuard<'_, '_, V> {
            #[allow(clippy::cast_possible_truncation)]
            fn drop(&mut self) {
                self.map.free_top = self.top as u32;
                self.map.bump_next = self.bump;
                self.map.len = self.map.len.wrapping_add(self.written as u32);
                let mut k = self.written;
                while k > 0 {
                    k = k.wrapping_sub(1);
                    // SAFETY: `0..self.written` entries in `out_base` were initialized before unwind.
                    let key_slot = unsafe { self.out_base.add(k) }.cast::<SlotKey>();
                    // SAFETY: `key_slot` holds a valid `SlotKey` committed above.
                    let key = unsafe { ptr::read(key_slot) };
                    let _ = self.map.remove(key);
                }
            }
        }

        let Ok(count_u32) = u32::try_from(keys_out.len()) else {
            return Err(CapError);
        };
        if count_u32 > self.remaining() {
            return Err(CapError);
        }

        let from_free = count_u32.min(self.free_top) as usize;
        let total = keys_out.len();
        let out_base = keys_out.as_mut_ptr();
        let mut guard = RollbackGuard {
            top: self.free_top as usize,
            bump: self.bump_next,
            map: self,
            out_base,
            written: 0,
        };

        // Phase 1: Reuse cache-hot freed slots from LIFO stack without per-item branch.
        while guard.written < from_free {
            let i = guard.written;
            let next_top = guard.top.wrapping_sub(1);
            // SAFETY: `next_top < guard.map.free_stack.len()` and holds an initialized index.
            let free_ptr = unsafe { guard.map.free_stack.as_ptr().add(next_top) };
            // SAFETY: `free_stack[next_top]` was initialized on remove.
            let idx = unsafe { *free_ptr.cast::<u32>() };
            // SAFETY: `idx < guard.bump <= guard.map.gens.len()`.
            let gen_ptr = unsafe { guard.map.gens.as_mut_ptr().add(idx as usize) };
            // SAFETY: `gens[idx]` was initialized to an even generation when freed.
            let prev_gen = unsafe { *gen_ptr.cast::<u32>() };
            let next_gen = prev_gen.wrapping_add(1);
            debug_assert_eq!(next_gen & 1, 1);
            // SAFETY: `prev_gen` was even, so `next_gen` is odd and strictly non-zero.
            let generation = unsafe { NonZeroU32::new_unchecked(next_gen) };
            let key = SlotKey {
                index: idx,
                generation,
            };

            let val = init(i, key);
            guard.top = next_top;
            // SAFETY: `gen_ptr` is valid within `gens`.
            let _ = unsafe { (*gen_ptr).write(next_gen) };
            // SAFETY: `idx < guard.map.values.len()`.
            let val_ptr = unsafe { guard.map.values.as_mut_ptr().add(idx as usize) };
            // SAFETY: `val_ptr` points to an uninitialized slot in `values`.
            let _ = unsafe { (*val_ptr).write(val) };
            // SAFETY: `i < keys_out.len()`.
            let out_ptr = unsafe { out_base.add(i) };
            // SAFETY: `out_ptr` is valid within `keys_out`.
            let _ = unsafe { (*out_ptr).write(key) };
            guard.written = i.wrapping_add(1);
        }

        // Phase 2: Bump-allocate remaining fresh slots sequentially without per-item branch.
        while guard.written < total {
            let i = guard.written;
            let idx = guard.bump;
            let key = SlotKey {
                index: idx,
                generation: NonZeroU32::MIN,
            };

            let val = init(i, key);
            guard.bump = idx.wrapping_add(1);
            // SAFETY: `idx < guard.map.gens.len()`.
            let gen_ptr = unsafe { guard.map.gens.as_mut_ptr().add(idx as usize) };
            // SAFETY: `gen_ptr` is valid within `gens`.
            let _ = unsafe { (*gen_ptr).write(1u32) };
            // SAFETY: `idx < guard.map.values.len()`.
            let val_ptr = unsafe { guard.map.values.as_mut_ptr().add(idx as usize) };
            // SAFETY: `val_ptr` points to an uninitialized slot in `values`.
            let _ = unsafe { (*val_ptr).write(val) };
            // SAFETY: `i < keys_out.len()`.
            let out_ptr = unsafe { out_base.add(i) };
            // SAFETY: `out_ptr` is valid within `keys_out`.
            let _ = unsafe { (*out_ptr).write(key) };
            guard.written = i.wrapping_add(1);
        }

        let final_top = guard.top;
        let final_bump = guard.bump;
        mem::forget(guard);

        #[allow(clippy::cast_possible_truncation)]
        {
            self.free_top = final_top as u32;
        }
        self.bump_next = final_bump;
        self.len = self.len.wrapping_add(count_u32);

        // SAFETY: All `keys_out.len()` entries have been initialized.
        Ok(unsafe { core::slice::from_raw_parts_mut(out_base.cast::<SlotKey>(), total) })
    }

    /// Batch-inserts `count` items generated by `init(batch_idx, raw_key)` without requiring
    /// a separate key output buffer when the caller embeds `raw_key` directly into its own queue.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn insert_count_with<F>(&mut self, count: usize, mut init: F) -> Result<(), CapError>
    where
        F: FnMut(usize, u64) -> V,
    {
        let Ok(count_u32) = u32::try_from(count) else {
            return Err(CapError);
        };
        if count_u32 > self.remaining() {
            return Err(CapError);
        }

        let from_free = count_u32.min(self.free_top) as usize;
        let gens_base = self.gens.as_mut_ptr().cast::<u32>();
        let vals_base = self.values.as_mut_ptr().cast::<V>();
        let free_base = self.free_stack.as_ptr().cast::<u32>();

        let mut top = self.free_top as usize;
        let mut bump = self.bump_next;
        let mut i = 0usize;

        while i < from_free {
            top = top.wrapping_sub(1);
            // SAFETY: `top < self.free_stack.len()` holds an initialized index.
            let fp = unsafe { free_base.add(top) };
            // SAFETY: Initialized on remove.
            let idx = unsafe { *fp };
            // SAFETY: `idx < bump <= self.gens.len()`.
            let gp = unsafe { gens_base.add(idx as usize) };
            // SAFETY: Freed slot holds an even generation.
            let next_gen = unsafe { *gp }.wrapping_add(1);
            let raw = (u64::from(next_gen) << 32) | u64::from(idx);
            let val = init(i, raw);
            // SAFETY: `gp` is valid within `self.gens`.
            unsafe {
                *gp = next_gen;
            }
            // SAFETY: `idx < self.values.len()`.
            let vp = unsafe { vals_base.add(idx as usize) };
            // SAFETY: `vp` points to an uninitialized slot in `self.values`.
            unsafe {
                ptr::write(vp, val);
            }
            i = i.wrapping_add(1);
        }

        while i < count {
            let idx = bump;
            bump = idx.wrapping_add(1);
            let raw = (1u64 << 32) | u64::from(idx);
            let val = init(i, raw);
            // SAFETY: `idx < self.gens.len()`.
            let gp = unsafe { gens_base.add(idx as usize) };
            // SAFETY: `gp` is valid within `self.gens`.
            unsafe {
                *gp = 1u32;
            }
            // SAFETY: `idx < self.values.len()`.
            let vp = unsafe { vals_base.add(idx as usize) };
            // SAFETY: `vp` points to an uninitialized slot in `self.values`.
            unsafe {
                ptr::write(vp, val);
            }
            i = i.wrapping_add(1);
        }

        self.free_top = top as u32;
        self.bump_next = bump;
        self.len = self.len.wrapping_add(count_u32);
        Ok(())
    }

    /// Returns a shared reference to the value for `key`, or `None` if stale/absent.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn get(&self, key: SlotKey) -> Option<&V> {
        if !self.contains_key(key) {
            return None;
        }
        // SAFETY: `key.index < self.bump_next <= self.values.len()`.
        let val_ptr = unsafe { self.values.as_ptr().add(key.index as usize) };
        // SAFETY: `contains_key` proved `gens[idx]` is odd and matches `key.generation`, so initialized.
        Some(unsafe { &*val_ptr.cast::<V>() })
    }

    /// Returns a mutable reference to the value for `key`, or `None` if stale/absent.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn get_mut(&mut self, key: SlotKey) -> Option<&mut V> {
        if !self.contains_key(key) {
            return None;
        }
        // SAFETY: `key.index < self.bump_next <= self.values.len()`.
        let val_ptr = unsafe { self.values.as_mut_ptr().add(key.index as usize) };
        // SAFETY: `contains_key` proved `values[idx]` is live and uniquely borrowed via `&mut self`.
        Some(unsafe { &mut *val_ptr.cast::<V>() })
    }

    /// Simultaneously borrows `N` distinct live slots mutably.
    #[allow(unsafe_code)]
    pub fn get_disjoint_mut<const N: usize>(
        &mut self,
        keys: [SlotKey; N],
    ) -> Result<[&mut V; N], DisjointError> {
        let mut i = 0usize;
        while i < N {
            // SAFETY: `i < N`.
            let ki_ptr = unsafe { keys.as_ptr().add(i) };
            // SAFETY: `ki_ptr` points to element `i` of `keys`.
            let ki = unsafe { *ki_ptr };
            if !self.contains_key(ki) {
                return Err(DisjointError::InvalidKey);
            }
            i += 1;
        }

        let mut i = 0usize;
        while i < N {
            // SAFETY: `i < N`.
            let ki_ptr = unsafe { keys.as_ptr().add(i) };
            // SAFETY: `ki_ptr` points to element `i` of `keys`.
            let ki = unsafe { *ki_ptr };
            let mut j = i + 1;
            while j < N {
                // SAFETY: `j < N`.
                let other_ptr = unsafe { keys.as_ptr().add(j) };
                // SAFETY: `other_ptr` points to element `j` of `keys`.
                let other_key = unsafe { *other_ptr };
                if ki.index == other_key.index {
                    return Err(DisjointError::DuplicateKey);
                }
                j += 1;
            }
            i += 1;
        }

        let base = self.values.as_mut_ptr();
        let mut out = [const { MaybeUninit::<&mut V>::uninit() }; N];
        let mut k = 0usize;
        while k < N {
            // SAFETY: `k < N`.
            let key_ptr = unsafe { keys.as_ptr().add(k) };
            // SAFETY: `key_ptr` points to element `k` of `keys`.
            let key = unsafe { *key_ptr };
            // SAFETY: `key.index < self.bump_next <= self.values.len()`, pairwise distinct from all other `keys`.
            let slot_ptr = unsafe { base.add(key.index as usize) };
            // SAFETY: `slot_ptr` is initialized and disjoint from all other slots in `keys`.
            let ref_mut = unsafe { &mut *slot_ptr.cast::<V>() };
            // SAFETY: `k < N`.
            let dst = unsafe { out.as_mut_ptr().add(k) };
            // SAFETY: `dst` is valid within `out`.
            let _ = unsafe { (*dst).write(ref_mut) };
            k += 1;
        }

        // SAFETY: All `N` elements of `out` were initialized above.
        Ok(unsafe { out.as_ptr().cast::<[&mut V; N]>().read() })
    }

    /// Removes and returns the value for `key`, or `None` if stale/absent.
    #[inline]
    #[allow(unsafe_code)]
    pub fn remove(&mut self, key: SlotKey) -> Option<V> {
        if !self.contains_key(key) {
            return None;
        }

        let idx = key.index;
        let next_gen = key.generation.get().wrapping_add(1);
        // SAFETY: `idx < self.bump_next <= self.gens.len()`.
        let gen_ptr = unsafe { self.gens.as_mut_ptr().add(idx as usize) };
        // SAFETY: `gen_ptr` is valid within `self.gens`.
        let _ = unsafe { (*gen_ptr).write(next_gen) };

        // SAFETY: `idx < self.values.len()`.
        let val_ptr = unsafe { self.values.as_mut_ptr().add(idx as usize) };
        // SAFETY: `contains_key` proved `values[idx]` was live; we now move it out.
        let val = unsafe { ptr::read(val_ptr.cast::<V>()) };
        Self::poison_value(val_ptr);

        if next_gen != 0 {
            let top = self.free_top as usize;
            // SAFETY: `self.free_top < self.free_stack.len()` because at most `capacity` slots exist.
            let free_ptr = unsafe { self.free_stack.as_mut_ptr().add(top) };
            // SAFETY: `free_ptr` is valid within `self.free_stack`.
            let _ = unsafe { (*free_ptr).write(idx) };
            self.free_top = self.free_top.wrapping_add(1);
        }
        self.len = self.len.wrapping_sub(1);

        Some(val)
    }

    /// Batch-removes a slice of keys, dropping live values and returning the count removed.
    #[inline]
    #[allow(unsafe_code)]
    pub fn remove_batch(&mut self, keys: &[SlotKey]) -> usize {
        if mem::needs_drop::<V>() {
            let mut removed = 0usize;
            for &key in keys {
                if self.remove(key).is_some() {
                    removed = removed.wrapping_add(1);
                }
            }
            return removed;
        }

        let bump_next = self.bump_next;
        let gens_base = self.gens.as_mut_ptr().cast::<u32>();
        let vals_base = self.values.as_mut_ptr();
        let free_base = self.free_stack.as_mut_ptr().cast::<u32>();
        let mut top = self.free_top as usize;
        let mut removed = 0u32;

        for &key in keys {
            let idx = key.index;
            if idx < bump_next {
                // SAFETY: `idx < bump_next <= self.gens.len()`.
                let gen_ptr = unsafe { gens_base.add(idx as usize) };
                // SAFETY: `gens[0..bump_next]` are initialized.
                let cur_gen = unsafe { *gen_ptr };
                if cur_gen == key.generation.get() {
                    let next_gen = cur_gen.wrapping_add(1);
                    // SAFETY: `gen_ptr` is valid within `self.gens`.
                    unsafe {
                        *gen_ptr = next_gen;
                    }
                    // SAFETY: `idx < bump_next <= self.values.len()`.
                    let val_ptr = unsafe { vals_base.add(idx as usize) };
                    Self::poison_value(val_ptr);
                    if next_gen != 0 {
                        // SAFETY: `top < self.free_stack.len()` because at most `capacity` live slots exist.
                        let free_ptr = unsafe { free_base.add(top) };
                        // SAFETY: `free_ptr` is valid within `self.free_stack`.
                        unsafe {
                            *free_ptr = idx;
                        }
                        top = top.wrapping_add(1);
                    }
                    removed = removed.wrapping_add(1);
                }
            }
        }

        if removed > 0 {
            #[allow(clippy::cast_possible_truncation)]
            {
                self.free_top = top as u32;
            }
            self.len = self.len.wrapping_sub(removed);
        }
        removed as usize
    }

    /// Batch-removes `keys`, passing each live `(key, value)` to `on_removed` in order while
    /// amortizing `free_top` and `len` bookkeeping across the entire slice.
    #[inline]
    #[allow(unsafe_code)]
    pub fn remove_batch_with<F>(&mut self, keys: &[SlotKey], mut on_removed: F) -> usize
    where
        F: FnMut(SlotKey, V),
    {
        if mem::needs_drop::<V>() {
            let mut removed = 0usize;
            for &key in keys {
                if let Some(val) = self.remove(key) {
                    on_removed(key, val);
                    removed = removed.wrapping_add(1);
                }
            }
            return removed;
        }

        let bump_next = self.bump_next;
        let gens_base = self.gens.as_mut_ptr().cast::<u32>();
        let vals_base = self.values.as_mut_ptr();
        let free_base = self.free_stack.as_mut_ptr().cast::<u32>();
        let mut top = self.free_top as usize;
        let mut removed = 0u32;

        for &key in keys {
            let idx = key.index;
            if idx < bump_next {
                // SAFETY: `idx < bump_next <= self.gens.len()`.
                let gen_ptr = unsafe { gens_base.add(idx as usize) };
                // SAFETY: `gens[0..bump_next]` are initialized.
                let cur_gen = unsafe { *gen_ptr };
                if cur_gen == key.generation.get() {
                    let next_gen = cur_gen.wrapping_add(1);
                    // SAFETY: `gen_ptr` is valid within `self.gens`.
                    unsafe {
                        *gen_ptr = next_gen;
                    }
                    // SAFETY: `idx < bump_next <= self.values.len()`.
                    let val_ptr = unsafe { vals_base.add(idx as usize) };
                    // SAFETY: `cur_gen == key.generation` proved `values[idx]` was live.
                    let val = unsafe { ptr::read(val_ptr.cast::<V>()) };
                    Self::poison_value(val_ptr);
                    if next_gen != 0 {
                        // SAFETY: `top < self.free_stack.len()`.
                        let free_ptr = unsafe { free_base.add(top) };
                        // SAFETY: `free_ptr` is valid within `self.free_stack`.
                        unsafe {
                            *free_ptr = idx;
                        }
                        top = top.wrapping_add(1);
                    }
                    removed = removed.wrapping_add(1);
                    on_removed(key, val);
                }
            }
        }

        if removed > 0 {
            #[allow(clippy::cast_possible_truncation)]
            {
                self.free_top = top as u32;
            }
            self.len = self.len.wrapping_sub(removed);
        }
        removed as usize
    }

    /// Batch-removes entries whose raw `u64` key (`SlotKey::to_u64`) is extracted via `key_of`,
    /// passing each removed value to `on_removed` and amortizing `free_top`/`len` updates.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn remove_by_raw_with<T, K, F>(
        &mut self,
        items: &[T],
        key_of: K,
        mut on_removed: F,
    ) -> usize
    where
        K: Fn(&T) -> u64,
        F: FnMut(V),
    {
        if mem::needs_drop::<V>() {
            let mut removed = 0usize;
            for item in items {
                if let Some(key) = SlotKey::from_u64(key_of(item))
                    && let Some(val) = self.remove(key)
                {
                    on_removed(val);
                    removed = removed.wrapping_add(1);
                }
            }
            return removed;
        }

        let bump_next = self.bump_next;
        let gens_base = self.gens.as_mut_ptr().cast::<u32>();
        let vals_base = self.values.as_mut_ptr();
        let free_base = self.free_stack.as_mut_ptr().cast::<u32>();
        let mut top = self.free_top as usize;
        let mut removed = 0u32;

        for item in items {
            let raw = key_of(item);
            let idx = raw as u32;
            let key_gen = (raw >> 32) as u32;
            if (key_gen & 1) != 0 && idx < bump_next {
                // SAFETY: `idx < bump_next <= self.gens.len()`.
                let gen_ptr = unsafe { gens_base.add(idx as usize) };
                // SAFETY: `gens[0..bump_next]` are initialized.
                let cur_gen = unsafe { *gen_ptr };
                if cur_gen == key_gen {
                    let next_gen = cur_gen.wrapping_add(1);
                    // SAFETY: `gen_ptr` is valid within `self.gens`.
                    unsafe {
                        *gen_ptr = next_gen;
                    }
                    // SAFETY: `idx < bump_next <= self.values.len()`.
                    let val_ptr = unsafe { vals_base.add(idx as usize) };
                    // SAFETY: `cur_gen == key_gen` (odd live generation) proved `values[idx]` was live.
                    let val = unsafe { ptr::read(val_ptr.cast::<V>()) };
                    Self::poison_value(val_ptr);
                    if next_gen != 0 {
                        // SAFETY: `top < self.free_stack.len()`.
                        let free_ptr = unsafe { free_base.add(top) };
                        // SAFETY: `free_ptr` is valid within `self.free_stack`.
                        unsafe {
                            *free_ptr = idx;
                        }
                        top = top.wrapping_add(1);
                    }
                    removed = removed.wrapping_add(1);
                    on_removed(val);
                }
            }
        }

        if removed > 0 {
            self.free_top = top as u32;
            self.len = self.len.wrapping_sub(removed);
        }
        removed as usize
    }

    /// Removes and returns the value for `key` in one lookup if it is live and `pred(&val)` holds.
    #[inline]
    #[allow(unsafe_code)]
    pub fn take_if<P>(&mut self, key: SlotKey, pred: P) -> Option<V>
    where
        P: FnOnce(&V) -> bool,
    {
        if !self.contains_key(key) {
            return None;
        }
        let idx = key.index;
        // SAFETY: `idx < self.bump_next <= self.values.len()` and `contains_key` proved initialized.
        let val_ptr = unsafe { self.values.as_mut_ptr().add(idx as usize) };
        // SAFETY: `val_ptr` holds a live `V`.
        if !pred(unsafe { &*val_ptr.cast::<V>() }) {
            return None;
        }

        let next_gen = key.generation.get().wrapping_add(1);
        // SAFETY: `idx < self.bump_next <= self.gens.len()`.
        let gen_ptr = unsafe { self.gens.as_mut_ptr().add(idx as usize) };
        // SAFETY: `gen_ptr` is valid within `self.gens`.
        let _ = unsafe { (*gen_ptr).write(next_gen) };

        // SAFETY: `val_ptr` was live; move ownership out before poisoning.
        let val = unsafe { ptr::read(val_ptr.cast::<V>()) };
        Self::poison_value(val_ptr);

        if next_gen != 0 {
            let top = self.free_top as usize;
            // SAFETY: `self.free_top < self.free_stack.len()` because at most `capacity` slots exist.
            let free_ptr = unsafe { self.free_stack.as_mut_ptr().add(top) };
            // SAFETY: `free_ptr` is valid within `self.free_stack`.
            let _ = unsafe { (*free_ptr).write(idx) };
            self.free_top = self.free_top.wrapping_add(1);
        }
        self.len = self.len.wrapping_sub(1);

        Some(val)
    }

    /// Single-pass conditional batch removal: inspects each live slot in `keys`, removes it when
    /// `pred(&val)` returns `true`, and delivers `(batch_idx, key, val)` to `on_removed`.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn remove_batch_if<P, F>(
        &mut self,
        keys: &[SlotKey],
        mut pred: P,
        mut on_removed: F,
    ) -> usize
    where
        P: FnMut(&V) -> bool,
        F: FnMut(usize, SlotKey, V),
    {
        struct CommitGuard<'s, 'a, V> {
            map: &'s mut SlotMap<'a, V>,
            top: usize,
            removed: u32,
        }

        impl<V> Drop for CommitGuard<'_, '_, V> {
            #[allow(clippy::cast_possible_truncation)]
            fn drop(&mut self) {
                if self.removed > 0 {
                    self.map.free_top = self.top as u32;
                    self.map.len = self.map.len.wrapping_sub(self.removed);
                }
            }
        }

        let bump_next = self.bump_next;
        let gens_base = self.gens.as_mut_ptr().cast::<u32>();
        let vals_base = self.values.as_mut_ptr();
        let free_base = self.free_stack.as_mut_ptr().cast::<u32>();
        let mut guard = CommitGuard {
            top: self.free_top as usize,
            removed: 0,
            map: self,
        };

        for (i, &key) in keys.iter().enumerate() {
            let idx = key.index;
            if idx < bump_next {
                // SAFETY: `idx < bump_next <= self.gens.len()`.
                let gen_ptr = unsafe { gens_base.add(idx as usize) };
                // SAFETY: `gens[0..bump_next]` are initialized.
                let cur_gen = unsafe { *gen_ptr };
                if cur_gen == key.generation.get() {
                    // SAFETY: `idx < bump_next <= self.values.len()`.
                    let val_ptr = unsafe { vals_base.add(idx as usize) };
                    // SAFETY: `cur_gen == key.generation` (odd) proves `val_ptr` is initialized.
                    let should_remove = pred(unsafe { &*val_ptr.cast::<V>() });
                    if should_remove {
                        let next_gen = cur_gen.wrapping_add(1);
                        // SAFETY: `gen_ptr` is valid within `self.gens`.
                        unsafe {
                            *gen_ptr = next_gen;
                        }
                        // SAFETY: `val_ptr` was live; move ownership out before poisoning.
                        let val = unsafe { ptr::read(val_ptr.cast::<V>()) };
                        Self::poison_value(val_ptr);
                        if next_gen != 0 {
                            // SAFETY: `guard.top < free_stack.len()` because at most `capacity` live slots exist.
                            let free_ptr = unsafe { free_base.add(guard.top) };
                            // SAFETY: `free_ptr` is valid within `self.free_stack`.
                            unsafe {
                                *free_ptr = idx;
                            }
                            guard.top = guard.top.wrapping_add(1);
                        }
                        guard.removed = guard.removed.wrapping_add(1);
                        on_removed(i, key, val);
                    }
                }
            }
        }
        guard.removed as usize
    }

    /// Drops all live values, advances their generations so all prior [`SlotKey`]s become stale,
    /// and returns their slots to the free stack.
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn clear(&mut self) {
        if self.len == 0 {
            return;
        }

        let high = self.bump_next as usize;
        let mut i = 0usize;
        while i < high {
            // SAFETY: `i < high <= self.gens.len()`.
            let gen_ptr = unsafe { self.gens.as_mut_ptr().add(i) };
            // SAFETY: `0..high` generations are initialized.
            let g = unsafe { *gen_ptr.cast::<u32>() };
            if (g & 1) != 0 {
                // Update generation, `free_stack`, and `len` prior to `drop_in_place` so an
                // unwinding destructor cannot double-drop or leave `self` inconsistent.
                let next_g = g.wrapping_add(1);
                // SAFETY: `gen_ptr` is valid within `self.gens`.
                let _ = unsafe { (*gen_ptr).write(next_g) };
                if next_g != 0 {
                    let top = self.free_top as usize;
                    // SAFETY: `top < self.free_stack.len()`.
                    let free_ptr = unsafe { self.free_stack.as_mut_ptr().add(top) };
                    // SAFETY: `free_ptr` is valid within `self.free_stack`.
                    let _ = unsafe { (*free_ptr).write(i as u32) };
                    self.free_top = self.free_top.wrapping_add(1);
                }
                self.len = self.len.wrapping_sub(1);

                // SAFETY: `i < high <= self.values.len()`.
                let val_ptr = unsafe { self.values.as_mut_ptr().add(i) };
                if mem::needs_drop::<V>() {
                    // SAFETY: Odd `g` proved `values[i]` was initialized.
                    unsafe {
                        ptr::drop_in_place(val_ptr.cast::<V>());
                    }
                }
                Self::poison_value(val_ptr);

                if self.len == 0 {
                    break;
                }
            }
            i = i.wrapping_add(1);
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter(&self) -> SlotMapIter<'_, V> {
        SlotMapIter {
            gens: self.gens,
            values: self.values,
            idx: 0,
            high_water: self.bump_next as usize,
            remaining: self.len as usize,
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter_mut(&mut self) -> SlotMapIterMut<'_, V> {
        SlotMapIterMut {
            gens: self.gens,
            values: self.values,
            idx: 0,
            high_water: self.bump_next as usize,
            remaining: self.len as usize,
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    fn acquire_slot_index(&mut self) -> (u32, NonZeroU32) {
        if self.free_top > 0 {
            let next_top = self.free_top.wrapping_sub(1);
            self.free_top = next_top;
            // SAFETY: `next_top < self.free_stack.len()` and holds an initialized index.
            let free_ptr = unsafe { self.free_stack.as_ptr().add(next_top as usize) };
            // SAFETY: `free_stack[next_top]` was initialized when pushed on remove.
            let idx = unsafe { *free_ptr.cast::<u32>() };
            // SAFETY: `idx < self.bump_next <= self.gens.len()`.
            let gen_ptr = unsafe { self.gens.as_mut_ptr().add(idx as usize) };
            // SAFETY: `gens[idx]` was initialized to an even value when freed.
            let prev_gen = unsafe { *gen_ptr.cast::<u32>() };
            let next_gen = prev_gen.wrapping_add(1);
            debug_assert_eq!(next_gen & 1, 1);
            // SAFETY: `gen_ptr` is valid within `self.gens`.
            let _ = unsafe { (*gen_ptr).write(next_gen) };
            // SAFETY: `prev_gen` was even, so `next_gen` is odd and strictly non-zero.
            let nz = unsafe { NonZeroU32::new_unchecked(next_gen) };
            (idx, nz)
        } else {
            let idx = self.bump_next;
            self.bump_next = idx.wrapping_add(1);
            // SAFETY: `idx < self.gens.len()`.
            let gen_ptr = unsafe { self.gens.as_mut_ptr().add(idx as usize) };
            // SAFETY: `gen_ptr` is valid within `self.gens`.
            let _ = unsafe { (*gen_ptr).write(1u32) };
            (idx, NonZeroU32::MIN)
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    const fn poison_value(ptr: *mut MaybeUninit<V>) {
        #[cfg(miri)]
        if size_of::<V>() > 0 {
            // SAFETY: `ptr` uniquely owns an uninitialized `MaybeUninit<V>` slot.
            unsafe {
                rcore_sys::sys::miri_mark_uninit(ptr.cast::<u8>(), size_of::<V>());
            }
        }
        #[cfg(not(miri))]
        {
            let _ = ptr;
        }
    }
}

/// Iterator over `(SlotKey, &V)` pairs in a [`SlotMap`].
pub struct SlotMapIter<'a, V> {
    gens: &'a [MaybeUninit<u32>],
    values: &'a [MaybeUninit<V>],
    idx: usize,
    high_water: usize,
    remaining: usize,
}

impl<V> fmt::Debug for SlotMapIter<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotMapIter")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<'a, V> Iterator for SlotMapIter<'a, V> {
    type Item = (SlotKey, &'a V);

    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    fn next(&mut self) -> Option<Self::Item> {
        while self.idx < self.high_water {
            let i = self.idx;
            self.idx = i.wrapping_add(1);
            // SAFETY: `i < self.high_water <= self.gens.len()`.
            let g_ptr = unsafe { self.gens.as_ptr().add(i) };
            // SAFETY: `gens[0..self.high_water]` are initialized.
            let g = unsafe { *g_ptr.cast::<u32>() };
            if (g & 1) != 0 {
                // SAFETY: Odd `g` is strictly non-zero.
                let generation = unsafe { NonZeroU32::new_unchecked(g) };
                // SAFETY: `i < self.high_water <= self.values.len()`.
                let v_ptr = unsafe { self.values.as_ptr().add(i) };
                // SAFETY: Odd generation guarantees `values[i]` is initialized.
                let val = unsafe { &*v_ptr.cast::<V>() };
                self.remaining = self.remaining.wrapping_sub(1);
                return Some((
                    SlotKey {
                        index: i as u32,
                        generation,
                    },
                    val,
                ));
            }
        }
        None
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<V> ExactSizeIterator for SlotMapIter<'_, V> {}
impl<V> FusedIterator for SlotMapIter<'_, V> {}

/// Iterator over `(SlotKey, &mut V)` pairs in a [`SlotMap`].
pub struct SlotMapIterMut<'a, V> {
    gens: &'a [MaybeUninit<u32>],
    values: &'a mut [MaybeUninit<V>],
    idx: usize,
    high_water: usize,
    remaining: usize,
}

impl<V> fmt::Debug for SlotMapIterMut<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotMapIterMut")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<'a, V> Iterator for SlotMapIterMut<'a, V> {
    type Item = (SlotKey, &'a mut V);

    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    fn next(&mut self) -> Option<Self::Item> {
        while self.idx < self.high_water {
            let i = self.idx;
            self.idx = i.wrapping_add(1);
            // SAFETY: `i < self.high_water <= self.gens.len()`.
            let g_ptr = unsafe { self.gens.as_ptr().add(i) };
            // SAFETY: `gens[0..self.high_water]` are initialized.
            let g = unsafe { *g_ptr.cast::<u32>() };
            if (g & 1) != 0 {
                // SAFETY: Odd `g` is strictly non-zero.
                let generation = unsafe { NonZeroU32::new_unchecked(g) };
                // SAFETY: `i < self.high_water <= self.values.len()`. Each `i` is yielded at most once.
                let v_ptr = unsafe { self.values.as_mut_ptr().add(i) };
                // SAFETY: Odd generation guarantees `values[i]` is initialized; lifetime `'a` is disjoint per index.
                let val = unsafe { &mut *v_ptr.cast::<V>() };
                self.remaining = self.remaining.wrapping_sub(1);
                return Some((
                    SlotKey {
                        index: i as u32,
                        generation,
                    },
                    val,
                ));
            }
        }
        None
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<V> ExactSizeIterator for SlotMapIterMut<'_, V> {}
impl<V> FusedIterator for SlotMapIterMut<'_, V> {}

impl<'b, V> IntoIterator for &'b SlotMap<'_, V> {
    type Item = (SlotKey, &'b V);
    type IntoIter = SlotMapIter<'b, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'b, V> IntoIterator for &'b mut SlotMap<'_, V> {
    type Item = (SlotKey, &'b mut V);
    type IntoIter = SlotMapIterMut<'b, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

#[inline]
const fn checked_bytes<T>(count: usize) -> Result<usize, AllocError> {
    match count.checked_mul(size_of::<T>()) {
        Some(bytes) if bytes <= MAX_ALLOC_BYTES => Ok(bytes),
        _ => Err(AllocError::LayoutOverflow),
    }
}
