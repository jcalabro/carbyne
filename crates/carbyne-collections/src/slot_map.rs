use core::fmt;
use core::iter::FusedIterator;
use core::mem::{self, MaybeUninit};
use core::num::NonZeroU32;

use carbyne_alloc::{Align, AllocError, Arena};

use super::{CapError, FixedVec, FullError, uninit_buf};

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
    #[allow(clippy::cast_possible_truncation)]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        let gen_raw = (raw >> 32) as u32;
        if (gen_raw & 1) == 0 {
            return None;
        }

        let Some(generation) = NonZeroU32::new(gen_raw) else {
            return None;
        };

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

impl fmt::Display for DisjointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("stale or invalid SlotKey"),
            Self::DuplicateKey => f.write_str("duplicate SlotKey in disjoint borrow"),
        }
    }
}

impl core::error::Error for DisjointError {}

/// Fixed-capacity generational arena with `O(1)` lazy startup, cache-hot LIFO reuse,
/// and ABA-safe 64-bit [`SlotKey`] handles.
pub struct SlotMap<'a, V> {
    gens: FixedVec<'a, u32>,
    values: &'a mut [MaybeUninit<V>],
    free_stack: FixedVec<'a, u32>,
    len: u32,
}

impl<V> fmt::Debug for SlotMap<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotMap")
            .field("len", &self.len)
            .field("capacity", &self.capacity())
            .field("high_water", &self.gens.len())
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

        let gens = FixedVec::new_in(arena, cap)?;
        let values = arena.alloc_uninit::<V>(cap)?;
        let free_stack = FixedVec::new_in(arena, cap)?;

        Ok(Self {
            gens,
            values,
            free_stack,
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
        self.gens.capacity() as u32
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn remaining(&self) -> u32 {
        (self.free_stack.len() as u32).wrapping_add(self.gens.remaining() as u32)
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
    pub const fn contains_key(&self, key: SlotKey) -> bool {
        let gens = self.gens.as_slice();
        let idx = key.index as usize;
        if idx >= gens.len() {
            return false;
        }

        let Some(&cur_gen) = gens.split_at(idx).1.first() else {
            return false;
        };

        cur_gen == key.generation.get()
    }

    /// Starts loading the slot `key` names into the cache, ahead of a lookup.
    #[inline]
    pub fn prefetch(&self, key: SlotKey) {
        let idx = key.index as usize;
        carbyne_sys::cpu::prefetch_read(self.gens.as_slice().as_ptr().wrapping_add(idx));
        carbyne_sys::cpu::prefetch_read(self.values.as_ptr().wrapping_add(idx));
    }

    /// Inserts `value`, returning its ABA-safe [`SlotKey`], or `FullError(value)` if full.
    #[inline]
    pub fn try_insert(&mut self, value: V) -> Result<SlotKey, FullError<V>> {
        if self.is_full() {
            return Err(FullError(value));
        }

        let (idx, generation) = self.acquire_slot_index();
        if let Some(slot) = self.values.get_mut(idx as usize) {
            let _ = slot.write(value);
        }

        self.len = self.len.wrapping_add(1);

        Ok(SlotKey {
            index: idx,
            generation,
        })
    }

    /// All-or-nothing batch insert of `keys_out.len()` elements generated by `init(i)`.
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
    #[allow(unsafe_code, clippy::cast_possible_truncation, clippy::too_many_lines)]
    pub fn insert_batch_keyed_with<'b, F>(
        &mut self,
        keys_out: &'b mut [MaybeUninit<SlotKey>],
        mut init: F,
    ) -> Result<&'b mut [SlotKey], CapError>
    where
        F: FnMut(usize, SlotKey) -> V,
    {
        struct RollbackGuard<'s, 'a, 'b, V> {
            map: &'s mut SlotMap<'a, V>,
            out: &'b mut [MaybeUninit<SlotKey>],
            written: usize,
            free_popped: usize,
            free_len_initial: usize,
        }

        impl<V> Drop for RollbackGuard<'_, '_, '_, V> {
            #[allow(unsafe_code, clippy::cast_possible_truncation)]
            fn drop(&mut self) {
                if self.free_popped > 0 {
                    self.map
                        .free_stack
                        .truncate(self.free_len_initial.wrapping_sub(self.free_popped));
                    self.map.len = self.map.len.wrapping_add(self.free_popped as u32);
                }

                while self.written > 0 {
                    self.written = self.written.wrapping_sub(1);
                    if let Some(slot) = self.out.get(self.written) {
                        // SAFETY: `self.out[..self.written]` holds initialized `SlotKey`s.
                        let key = unsafe { slot.assume_init_read() };
                        let _ = self.map.remove(key);
                    }
                }
            }
        }

        let Ok(count_u32) = u32::try_from(keys_out.len()) else {
            return Err(CapError);
        };

        if count_u32 > self.remaining() {
            return Err(CapError);
        }

        let total = keys_out.len();
        if total == 0 {
            return Ok(&mut []);
        }

        let free_len = self.free_stack.len();
        let from_free = total.min(free_len);
        if self.gens.len() > self.values.len() {
            return Err(CapError);
        }

        let mut guard = RollbackGuard {
            map: self,
            out: keys_out,
            written: 0,
            free_popped: 0,
            free_len_initial: free_len,
        };

        // Phase 1: Reuse cache-hot freed slots from LIFO stack without per-item branch.
        if from_free > 0 {
            let map = &mut *guard.map;
            let live_bound = map.gens.len();
            let free_slice = map.free_stack.as_slice();
            let gens = map.gens.as_mut_slice();
            let values = map.values.split_at_mut(live_bound).0;
            let out_free = guard.out.split_at_mut(from_free).0;

            for (i, out_slot) in out_free.iter_mut().enumerate() {
                let free_pos = free_len.wrapping_sub(1).wrapping_sub(i);
                let Some(&idx) = free_slice.get(free_pos) else {
                    break;
                };

                let slot_idx = idx as usize;
                let (Some(g), Some(val_slot)) = (gens.get_mut(slot_idx), values.get_mut(slot_idx))
                else {
                    break;
                };

                let prev_gen = *g;
                debug_assert_eq!(prev_gen & 1, 0);
                let next_gen = prev_gen | 1;
                let generation = NonZeroU32::new(next_gen).unwrap_or(NonZeroU32::MIN);

                let key = SlotKey {
                    index: idx,
                    generation,
                };

                let val = init(i, key);
                *g = next_gen;
                let _ = val_slot.write(val);
                let _ = out_slot.write(key);
                guard.written = guard.written.wrapping_add(1);
                guard.free_popped = guard.free_popped.wrapping_add(1);
            }
        }

        if guard.free_popped > 0 {
            guard
                .map
                .free_stack
                .truncate(free_len.wrapping_sub(guard.free_popped));
            guard.map.len = guard.map.len.wrapping_add(guard.free_popped as u32);
            guard.free_popped = 0;
        }

        // Phase 2: Bump-allocate remaining fresh slots sequentially without per-item branch.
        if from_free < total {
            let map = &mut *guard.map;
            let bump_start = map.gens.len();
            let bump_count = total.wrapping_sub(from_free);
            let values_tail = map.values.get_mut(bump_start..).unwrap_or(&mut []);
            let out_bump = guard.out.split_at_mut(from_free).1;
            let mut bump_written = 0usize;

            for ((k, out_slot), val_slot) in out_bump
                .iter_mut()
                .enumerate()
                .zip(values_tail.iter_mut())
                .take(bump_count)
            {
                let idx = bump_start.wrapping_add(k) as u32;
                let key = SlotKey {
                    index: idx,
                    generation: NonZeroU32::MIN,
                };

                let val = init(from_free.wrapping_add(k), key);
                let _ = val_slot.write(val);
                let _ = out_slot.write(key);
                bump_written = bump_written.wrapping_add(1);
                guard.written = guard.written.wrapping_add(1);
            }

            if bump_written > 0 {
                let gens_spare = map.gens.spare_capacity_mut();
                if let Some(dst) = gens_spare.get_mut(..bump_written) {
                    dst.fill(MaybeUninit::new(1u32));
                    // SAFETY: `dst` (`bump_written` elements) was just initialized to `1u32`.
                    unsafe {
                        map.gens.set_len(bump_start.wrapping_add(bump_written));
                    }

                    map.len = map.len.wrapping_add(bump_written as u32);
                }
            }
        }

        let written = guard.written;
        let out = mem::take(&mut guard.out);
        mem::forget(guard);
        let init_prefix = out.split_at_mut(written).0;
        // SAFETY: `written` entries of `out` were initialized above.
        Ok(unsafe { init_prefix.assume_init_mut() })
    }

    /// Batch-inserts `count` items generated by `init(batch_idx, raw_key)` without requiring
    /// a separate key output buffer when the caller embeds `raw_key` directly into its own queue.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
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

        let from_free = count.min(self.free_stack.len());
        let free_len = self.free_stack.len();

        if from_free > 0 && self.gens.len() <= self.values.len() {
            let live_bound = self.gens.len();
            let free_slice = self.free_stack.as_slice();
            let gens = self.gens.as_mut_slice();
            let values = self.values.split_at_mut(live_bound).0;

            for i in 0..from_free {
                let Some(&idx) = free_slice.get(free_len.wrapping_sub(1).wrapping_sub(i)) else {
                    break;
                };

                let idx_usize = idx as usize;
                let (Some(g_slot), Some(val_slot)) =
                    (gens.get_mut(idx_usize), values.get_mut(idx_usize))
                else {
                    break;
                };

                let next_gen = g_slot.wrapping_add(1) | 1;
                let raw = (u64::from(next_gen) << 32) | u64::from(idx);
                let val = init(i, raw);
                *g_slot = next_gen;
                let _ = val_slot.write(val);
            }

            self.free_stack.truncate(free_len.wrapping_sub(from_free));
        }

        for i in from_free..count {
            let idx = self.gens.len() as u32;
            let raw = (1u64 << 32) | u64::from(idx);
            let val = init(i, raw);
            let _ = self.gens.try_push(1u32);
            if let Some(slot) = self.values.get_mut(idx as usize) {
                let _ = slot.write(val);
            }
        }

        self.len = self.len.wrapping_add(count_u32);
        Ok(())
    }

    /// Moves the live entry behind `key` to the last generation before wrap-around and
    /// returns its new key (for wraparound testing).
    #[doc(hidden)]
    pub fn __age_to_last_generation(&mut self, key: SlotKey) -> Option<SlotKey> {
        let cur_gen = self.gens.as_mut_slice().get_mut(key.index as usize)?;
        if *cur_gen != key.generation.get() {
            return None;
        }

        *cur_gen = u32::MAX;
        Some(SlotKey {
            index: key.index,
            generation: NonZeroU32::MAX,
        })
    }

    /// Returns a shared reference to the value for `key`, or `None` if stale/absent.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn get(&self, key: SlotKey) -> Option<&V> {
        if !self.contains_key(key) {
            return None;
        }

        let Some(slot) = self.values.split_at(key.index as usize).1.first() else {
            return None;
        };

        // SAFETY: `contains_key` proved `gens[idx]` is odd and matches `key.generation`, so initialized.
        Some(unsafe { slot.assume_init_ref() })
    }

    /// Returns a mutable reference to the value for `key`, or `None` if stale/absent.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn get_mut(&mut self, key: SlotKey) -> Option<&mut V> {
        if !self.contains_key(key) {
            return None;
        }

        let Some(slot) = self.values.split_at_mut(key.index as usize).1.first_mut() else {
            return None;
        };

        // SAFETY: `contains_key` proved `values[idx]` is live and uniquely borrowed via `&mut self`.
        Some(unsafe { slot.assume_init_mut() })
    }

    /// Simultaneously borrows `N` distinct live slots mutably.
    #[allow(unsafe_code)]
    pub fn get_disjoint_mut<const N: usize>(
        &mut self,
        keys: [SlotKey; N],
    ) -> Result<[&mut V; N], DisjointError> {
        for &key in &keys {
            if !self.contains_key(key) {
                return Err(DisjointError::InvalidKey);
            }
        }

        let indices = keys.map(|k| k.index as usize);
        let slots = self
            .values
            .get_disjoint_mut(indices)
            .map_err(|_| DisjointError::DuplicateKey)?;
        // SAFETY: Every key in `keys` passed `contains_key`, so every returned slot is initialized,
        // and `slice::get_disjoint_mut` verified pairwise distinctness.
        Ok(slots.map(|slot| unsafe { slot.assume_init_mut() }))
    }

    /// Removes and returns the value for `key`, or `None` if stale/absent.
    #[inline]
    pub fn remove(&mut self, key: SlotKey) -> Option<V> {
        self.take_raw_if(key.index, key.generation.get(), |_| true)
    }

    /// Batch-removes a slice of keys, dropping live values and returning the count removed.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn remove_batch(&mut self, keys: &[SlotKey]) -> usize {
        if self.gens.len() > self.values.len() {
            return 0;
        }

        let mut removed = 0usize;
        let gens = self.gens.as_mut_slice();
        let values = &mut *self.values;
        let free_stack = &mut self.free_stack;

        for &key in keys {
            let idx = key.index as usize;
            let Some(cur_gen) = gens.get_mut(idx) else {
                continue;
            };

            let key_gen = key.generation.get();
            if *cur_gen != key_gen {
                continue;
            }

            let next_gen = key_gen.wrapping_add(1);
            *cur_gen = next_gen;
            if let Some(val_slot) = values.get_mut(idx) {
                if mem::needs_drop::<V>() {
                    // SAFETY: `cur_gen == key_gen` (odd live generation) proves `val_slot` is initialized.
                    unsafe {
                        val_slot.assume_init_drop();
                    }
                }

                uninit_buf::poison_slot(val_slot);
            }

            if next_gen != 0 {
                let _ = free_stack.try_push(key.index);
            }

            removed = removed.wrapping_add(1);
        }

        self.len = self.len.wrapping_sub(removed as u32);
        removed
    }

    /// Batch-removes `keys`, passing each live `(key, value)` to `on_removed` in order.
    #[inline]
    pub fn remove_batch_with<F>(&mut self, keys: &[SlotKey], mut on_removed: F) -> usize
    where
        F: FnMut(SlotKey, V),
    {
        let mut removed = 0usize;
        for &key in keys {
            if let Some(val) = self.remove(key) {
                on_removed(key, val);
                removed = removed.wrapping_add(1);
            }
        }

        removed
    }

    /// Batch-removes entries whose raw `u64` key (`SlotKey::to_u64`) is extracted via `key_of`,
    /// passing each removed value to `on_removed`.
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
        if self.gens.len() > self.values.len() {
            return 0;
        }

        let live_bound = self.gens.len();
        let gens = self.gens.as_mut_slice();
        let values = self.values.split_at_mut(live_bound).0;
        let old_free_len = self.free_stack.len();
        let free_spare = self.free_stack.spare_capacity_mut();
        let mut pushed = 0usize;
        let mut removed = 0usize;

        for item in items {
            let raw = key_of(item);
            let idx = raw as u32;
            let key_gen = (raw >> 32) as u32;
            if (key_gen & 1) == 0 {
                continue;
            }

            let idx_usize = idx as usize;
            let (Some(cur_gen), Some(val_slot)) =
                (gens.get_mut(idx_usize), values.get_mut(idx_usize))
            else {
                continue;
            };

            if *cur_gen != key_gen {
                continue;
            }

            // SAFETY: `*cur_gen == key_gen` (odd) proves `values[idx_usize]` is initialized.
            let val = unsafe { val_slot.assume_init_read() };
            uninit_buf::poison_slot(val_slot);
            let next_gen = key_gen.wrapping_add(1);
            *cur_gen = next_gen;

            // A slot whose generation wrapped is retired, not reused.
            if next_gen != 0
                && let Some(dst) = free_spare.get_mut(pushed)
            {
                let _ = dst.write(idx);
                pushed = pushed.wrapping_add(1);
            }

            removed = removed.wrapping_add(1);
            on_removed(val);
        }

        if pushed > 0 {
            // SAFETY: `pushed` entries were written to `free_spare[0..pushed]`.
            unsafe {
                self.free_stack.set_len(old_free_len.wrapping_add(pushed));
            }
        }

        if removed > 0 {
            self.len = self.len.wrapping_sub(removed as u32);
        }

        removed
    }

    /// Removes and returns the value for `key` in one lookup if it is live and `pred(&val)` holds.
    #[inline]
    pub fn take_if<P>(&mut self, key: SlotKey, pred: P) -> Option<V>
    where
        P: FnOnce(&V) -> bool,
    {
        self.take_raw_if(key.index, key.generation.get(), pred)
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
        if keys.is_empty() || self.gens.len() > self.values.len() {
            return 0;
        }

        let live_bound = self.gens.len();
        let gens = self.gens.as_mut_slice();
        let values = self.values.split_at_mut(live_bound).0;
        let free_len = self.free_stack.len();
        let free_spare = self.free_stack.spare_capacity_mut();
        let mut pushed = 0usize;
        let mut removed = 0usize;

        for (i, &key) in keys.iter().enumerate() {
            let idx = key.index;
            let idx_usize = idx as usize;
            let key_gen = key.generation.get();
            let Some(cur_gen) = gens.get_mut(idx_usize) else {
                continue;
            };

            if *cur_gen != key_gen {
                continue;
            }

            let Some(val_slot) = values.get_mut(idx_usize) else {
                continue;
            };

            // SAFETY: `cur_gen == key_gen` (odd live generation) proves `val_slot` is initialized.
            if !pred(unsafe { val_slot.assume_init_ref() }) {
                continue;
            }

            let next_gen = key_gen.wrapping_add(1);
            *cur_gen = next_gen;
            // SAFETY: `val_slot` was live; move ownership out before poisoning.
            let val = unsafe { val_slot.assume_init_read() };
            uninit_buf::poison_slot(val_slot);

            if next_gen != 0
                && let Some(dst) = free_spare.get_mut(pushed)
            {
                let _ = dst.write(idx);
                pushed = pushed.wrapping_add(1);
            }

            removed = removed.wrapping_add(1);
            on_removed(i, key, val);
        }

        if pushed > 0 {
            // SAFETY: `free_spare[..pushed]` was initialized with freed indices above.
            unsafe {
                self.free_stack.set_len(free_len.wrapping_add(pushed));
            }
        }

        if removed > 0 {
            self.len = self.len.wrapping_sub(removed as u32);
        }

        removed
    }

    #[inline]
    #[allow(unsafe_code)]
    fn take_raw_if<P>(&mut self, idx: u32, key_gen: u32, pred: P) -> Option<V>
    where
        P: FnOnce(&V) -> bool,
    {
        let cur_gen = self.gens.as_mut_slice().get_mut(idx as usize)?;
        if *cur_gen != key_gen {
            return None;
        }

        let val_slot = self.values.get_mut(idx as usize)?;
        // SAFETY: `cur_gen == key_gen` (odd live generation) proves `val_slot` is initialized.
        if !pred(unsafe { val_slot.assume_init_ref() }) {
            return None;
        }

        let next_gen = key_gen.wrapping_add(1);
        *cur_gen = next_gen;
        // SAFETY: `val_slot` was live; move ownership out before poisoning.
        let val = unsafe { val_slot.assume_init_read() };
        uninit_buf::poison_slot(val_slot);

        if next_gen != 0 {
            let _ = self.free_stack.try_push(idx);
        }

        self.len = self.len.wrapping_sub(1);
        Some(val)
    }

    /// Drops all live values, advances their generations so all prior [`SlotKey`]s become stale,
    /// and returns their slots to the free stack.
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn clear(&mut self) {
        if self.len == 0 {
            return;
        }

        for (i, cur_gen) in self.gens.as_mut_slice().iter_mut().enumerate() {
            let g = *cur_gen;
            if (g & 1) != 0 {
                // Update generation, `free_stack`, and `len` prior to drop so an unwinding
                // destructor cannot double-drop or leave `self` inconsistent.
                let next_g = g.wrapping_add(1);
                *cur_gen = next_g;
                if next_g != 0 {
                    let _ = self.free_stack.try_push(i as u32);
                }

                self.len = self.len.wrapping_sub(1);

                if let Some(val_slot) = self.values.get_mut(i) {
                    if mem::needs_drop::<V>() {
                        // SAFETY: Odd `g` proved `values[i]` was initialized.
                        unsafe {
                            val_slot.assume_init_drop();
                        }
                    }

                    uninit_buf::poison_slot(val_slot);
                }

                if self.len == 0 {
                    break;
                }
            }
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter(&self) -> SlotMapIter<'_, V> {
        let high_water = self.gens.len();
        SlotMapIter {
            gens: self.gens.as_slice(),
            values: self.values.split_at(high_water).0,
            idx: 0,
            remaining: self.len as usize,
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter_mut(&mut self) -> SlotMapIterMut<'_, V> {
        let high_water = self.gens.len();
        SlotMapIterMut {
            gens: self.gens.as_slice(),
            values: self.values.split_at_mut(high_water).0,
            idx: 0,
            remaining: self.len as usize,
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn acquire_slot_index(&mut self) -> (u32, NonZeroU32) {
        if let Some(idx) = self.free_stack.pop() {
            let prev_gen = self.gens.as_slice().get(idx as usize).copied().unwrap_or(0);
            let next_gen = prev_gen.wrapping_add(1);
            debug_assert_eq!(next_gen & 1, 1);
            if let Some(g) = self.gens.as_mut_slice().get_mut(idx as usize) {
                *g = next_gen;
            }

            let nz = NonZeroU32::new(next_gen).unwrap_or(NonZeroU32::MIN);
            (idx, nz)
        } else {
            let idx = self.gens.len() as u32;
            let _ = self.gens.try_push(1u32);
            (idx, NonZeroU32::MIN)
        }
    }
}

/// Iterator over `(SlotKey, &V)` pairs in a [`SlotMap`].
pub struct SlotMapIter<'a, V> {
    gens: &'a [u32],
    values: &'a [MaybeUninit<V>],
    idx: usize,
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
        while let (Some((&g, rest_g)), Some((val_slot, rest_v))) =
            (self.gens.split_first(), self.values.split_first())
        {
            let i = self.idx;
            self.idx = i.wrapping_add(1);
            self.gens = rest_g;
            self.values = rest_v;

            if (g & 1) != 0
                && let Some(generation) = NonZeroU32::new(g)
            {
                // SAFETY: Odd generation guarantees `val_slot` is initialized.
                let val = unsafe { val_slot.assume_init_ref() };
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
    gens: &'a [u32],
    values: &'a mut [MaybeUninit<V>],
    idx: usize,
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
        while let Some((&g, rest_g)) = self.gens.split_first() {
            let values = mem::take(&mut self.values);
            let (val_slot, rest_v) = values.split_first_mut()?;
            let i = self.idx;
            self.idx = i.wrapping_add(1);
            self.gens = rest_g;
            self.values = rest_v;

            if (g & 1) != 0
                && let Some(generation) = NonZeroU32::new(g)
            {
                // SAFETY: Odd generation guarantees `val_slot` is initialized; `split_first_mut`
                // proves disjointness for lifetime `'a`.
                let val = unsafe { val_slot.assume_init_mut() };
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
