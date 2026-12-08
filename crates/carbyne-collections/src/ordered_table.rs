//! Insertion-ordered fixed-capacity hash table (`#![forbid(unsafe_code)]`).
//!
//! Stores `(K, V)` entries densely in a contiguous [`FixedVec`] so iteration is a linear slice
//! scan in deterministic insertion order, indexed by an open-addressed `u32` bucket table with
//! tombstone-free backward-shift deletion.

use core::borrow::Borrow;
use core::fmt;
use core::hash::{BuildHasher, Hash};

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

use crate::{FastBuildHasher, FixedVec, FullError};

const EMPTY_BUCKET: u32 = u32::MAX;
const MAX_ORDERED_CAP: usize = (u32::MAX - 1) as usize;

/// Computes the power-of-2 bucket table size keeping load factor <= 50-75%.
#[inline]
pub(crate) fn bucket_table_len(capacity: usize) -> Result<usize, AllocError> {
    if capacity == 0 {
        return Ok(0);
    }

    if capacity > MAX_ORDERED_CAP {
        return Err(AllocError::LayoutOverflow);
    }

    // Load factor <= 67% -> min_buckets = ceil(capacity * 3 / 2), rounded up to power of 2.
    let min_buckets = capacity
        .checked_mul(3)
        .and_then(|v| v.checked_add(1))
        .map(|v| v / 2)
        .ok_or(AllocError::LayoutOverflow)?;
    min_buckets
        .max(8)
        .checked_next_power_of_two()
        .ok_or(AllocError::LayoutOverflow)
}

#[inline]
pub(crate) fn hash_value<S: BuildHasher, Q: Hash + ?Sized>(hasher: &S, key: &Q) -> u64 {
    hasher.hash_one(key)
}

/// Tombstone-free backward-shift deletion at `slot` in an open-addressed `u32` bucket table.
///
/// `hash_of(entry_idx)` returns the stored 64-bit hash of the entry currently at `entry_idx`.
#[inline]
pub(crate) fn backward_shift_delete<F>(buckets: &mut [u32], mut hole: usize, hash_of: F)
where
    F: Fn(u32) -> u64,
{
    let mask = buckets.len().wrapping_sub(1);
    invariant!(buckets.len().is_power_of_two());
    let mut cur = (hole + 1) & mask;

    while let Some(&idx) = buckets.get(cur) {
        if idx == EMPTY_BUCKET {
            break;
        }

        #[allow(clippy::cast_possible_truncation)]
        let origin = (hash_of(idx) as usize) & mask;
        // Distance from `origin` to `cur` vs distance from `origin` to `hole` (mod `buckets.len()`).
        let dist_cur = cur.wrapping_sub(origin) & mask;
        let dist_hole = hole.wrapping_sub(origin) & mask;

        if dist_hole < dist_cur {
            if let Some(h) = buckets.get_mut(hole) {
                *h = idx;
            }

            hole = cur;
        }

        cur = (cur + 1) & mask;
    }

    if let Some(h) = buckets.get_mut(hole) {
        *h = EMPTY_BUCKET;
    }
}

/// Fixed-capacity insertion-ordered hash map carved from an [`Arena`].
pub struct OrderedTable<'a, K, V, S = FastBuildHasher> {
    entries: FixedVec<'a, (K, V)>,
    hashes: FixedVec<'a, u64>,
    buckets: &'a mut [u32],
    hasher: S,
}

impl<K, V, S> fmt::Debug for OrderedTable<'_, K, V, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrderedTable")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl<'a, K, V> OrderedTable<'a, K, V, FastBuildHasher> {
    /// Carves an [`OrderedTable`] for up to `capacity` entries with an explicit deterministic `seed`.
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize, seed: u64) -> Result<Self, AllocError> {
        Self::new_in_with_hasher(arena, capacity, FastBuildHasher::with_seed(seed))
    }
}

impl<'a, K, V, S> OrderedTable<'a, K, V, S> {
    /// Carves an [`OrderedTable`] for up to `capacity` entries using a custom [`BuildHasher`].
    pub fn new_in_with_hasher(
        arena: &mut Arena<'a>,
        capacity: usize,
        build_hasher: S,
    ) -> Result<Self, AllocError> {
        let num_buckets = bucket_table_len(capacity)?;
        let entries = FixedVec::new_in(arena, capacity)?;
        let hashes = FixedVec::new_in(arena, capacity)?;
        let buckets = arena.alloc_copied(num_buckets, EMPTY_BUCKET)?;

        Ok(Self {
            entries,
            hashes,
            buckets,
            hasher: build_hasher,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.entries.remaining()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.entries.is_full()
    }

    /// Contiguous slice of all `(K, V)` entries in exact insertion order.
    #[must_use]
    #[inline]
    pub const fn as_slice(&self) -> &[(K, V)] {
        self.entries.as_slice()
    }

    /// Borrows the `(K, V)` pair at dense position `index`.
    #[must_use]
    #[inline]
    pub fn get_index(&self, index: usize) -> Option<(&K, &V)> {
        self.entries.as_slice().get(index).map(|(k, v)| (k, v))
    }

    /// Mutably borrows the value at dense position `index`.
    #[must_use]
    #[inline]
    pub fn get_index_mut(&mut self, index: usize) -> Option<(&K, &mut V)> {
        self.entries
            .as_mut_slice()
            .get_mut(index)
            .map(|(k, v)| (&*k, v))
    }

    /// First inserted `(K, V)` pair.
    #[must_use]
    #[inline]
    pub fn first(&self) -> Option<(&K, &V)> {
        self.entries.as_slice().first().map(|(k, v)| (k, v))
    }

    /// Most recently inserted `(K, V)` pair.
    #[must_use]
    #[inline]
    pub fn last(&self) -> Option<(&K, &V)> {
        self.entries.as_slice().last().map(|(k, v)| (k, v))
    }

    /// Clears all entries.
    #[inline]
    pub fn clear(&mut self) {
        self.entries.clear();
        self.hashes.clear();
        self.buckets.fill(EMPTY_BUCKET);
    }

    /// Iterates over `(&K, &V)` in insertion order.
    #[inline]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&K, &V)> + DoubleEndedIterator {
        self.entries.as_slice().iter().map(|(k, v)| (k, v))
    }

    /// Iterates over `(&K, &mut V)` in insertion order.
    #[inline]
    pub fn iter_mut(
        &mut self,
    ) -> impl ExactSizeIterator<Item = (&K, &mut V)> + DoubleEndedIterator {
        self.entries
            .as_mut_slice()
            .iter_mut()
            .map(|(k, v)| (&*k, v))
    }
}

impl<K, V, S> OrderedTable<'_, K, V, S>
where
    K: Eq + Hash,
    S: BuildHasher,
{
    /// Returns `(bucket_slot, Option<entry_idx>)` for `key` with precomputed `hash`.
    #[inline]
    fn probe<Q>(&self, hash: u64, key: &Q) -> Option<(usize, Option<u32>)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if self.buckets.is_empty() {
            return None;
        }

        let mask = self.buckets.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut slot = (hash as usize) & mask;
        let entries = self.entries.as_slice();
        let hashes = self.hashes.as_slice();

        for _ in 0..self.buckets.len() {
            let idx = *self.buckets.get(slot)?;
            if idx == EMPTY_BUCKET {
                return Some((slot, None));
            }

            let i = idx as usize;
            if hashes.get(i) == Some(&hash)
                && let Some((k, _)) = entries.get(i)
                && k.borrow() == key
            {
                return Some((slot, Some(idx)));
            }

            slot = (slot + 1) & mask;
        }

        None
    }

    /// Returns `true` if `key` is present.
    #[must_use]
    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        matches!(self.probe(hash, key), Some((_, Some(_))))
    }

    /// Looks up `(dense_index, &K, &V)` for `key`.
    #[must_use]
    #[inline]
    pub fn get_full<Q>(&self, key: &Q) -> Option<(usize, &K, &V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (_, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        let i = idx as usize;
        let (k, v) = self.entries.as_slice().get(i)?;
        Some((i, k, v))
    }

    /// Borrows the value for `key`.
    #[must_use]
    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.get_full(key).map(|(_, _, v)| v)
    }

    /// Mutably borrows the value for `key`.
    #[must_use]
    #[inline]
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (_, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        self.entries
            .as_mut_slice()
            .get_mut(idx as usize)
            .map(|(_, v)| v)
    }

    /// Inserts `(key, value)`, replacing and returning the previous value in-place if `key`
    /// already exists (preserving its insertion order), or appending at the end.
    #[allow(clippy::cast_possible_truncation)]
    pub fn insert(&mut self, key: K, value: V) -> Result<Option<V>, FullError<(K, V)>> {
        if self.buckets.is_empty() {
            return Err(FullError((key, value)));
        }

        let hash = hash_value(&self.hasher, &key);
        let Some((slot, found)) = self.probe(hash, &key) else {
            return Err(FullError((key, value)));
        };

        if let Some(idx) = found {
            if let Some((_, v_slot)) = self.entries.as_mut_slice().get_mut(idx as usize) {
                return Ok(Some(core::mem::replace(v_slot, value)));
            }

            return Err(FullError((key, value)));
        }

        if self.entries.is_full() {
            return Err(FullError((key, value)));
        }

        let new_idx = self.entries.len() as u32;
        if let Err(FullError((k, v))) = self.entries.try_push((key, value)) {
            return Err(FullError((k, v)));
        }

        let _ = self.hashes.try_push(hash);
        if let Some(b) = self.buckets.get_mut(slot) {
            *b = new_idx;
        }

        invariant!(self.entries.len() == self.hashes.len());
        Ok(None)
    }

    /// Removes `key` in `O(1)` by swapping the last entry into its dense slot (does not preserve order).
    #[allow(clippy::cast_possible_truncation)]
    pub fn swap_remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.swap_remove_entry(key).map(|(_, v)| v)
    }

    /// Removes and returns `(K, V)` in `O(1)` by swapping the last entry into its slot.
    #[allow(clippy::cast_possible_truncation)]
    pub fn swap_remove_entry<Q>(&mut self, key: &Q) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (slot, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        let hashes_slice = self.hashes.as_slice();
        backward_shift_delete(self.buckets, slot, |i| {
            hashes_slice.get(i as usize).copied().unwrap_or(0)
        });

        let last_idx = (self.entries.len() - 1) as u32;
        let removed = self.entries.swap_remove(idx as usize)?;
        let _ = self.hashes.swap_remove(idx as usize);

        if idx != last_idx {
            // Update the bucket pointing to `last_idx` so it now points to `idx`.
            let moved_hash = self
                .hashes
                .as_slice()
                .get(idx as usize)
                .copied()
                .unwrap_or(0);
            let mask = self.buckets.len() - 1;
            let mut cur = (moved_hash as usize) & mask;

            for _ in 0..self.buckets.len() {
                if let Some(b) = self.buckets.get_mut(cur) {
                    if *b == last_idx {
                        *b = idx;
                        break;
                    }

                    if *b == EMPTY_BUCKET {
                        break;
                    }
                }

                cur = (cur + 1) & mask;
            }
        }

        invariant!(self.entries.len() == self.hashes.len());
        Some(removed)
    }

    /// Removes `key` in `O(n)` while preserving the exact insertion order of all remaining entries.
    pub fn shift_remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.shift_remove_entry(key).map(|(_, v)| v)
    }

    /// Removes and returns `(K, V)` in `O(n)`, preserving insertion order of remaining entries.
    #[allow(clippy::cast_possible_truncation)]
    pub fn shift_remove_entry<Q>(&mut self, key: &Q) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (slot, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        let hashes_slice = self.hashes.as_slice();
        backward_shift_delete(self.buckets, slot, |i| {
            hashes_slice.get(i as usize).copied().unwrap_or(0)
        });

        // Shift `idx..len-1` left by 1 in both `entries` and `hashes` via pop + rotate.
        let i = idx as usize;
        let last = self.entries.len() - 1;
        if let Some(tail) = self.entries.as_mut_slice().get_mut(i..=last) {
            tail.rotate_left(1);
        }

        if let Some(tail) = self.hashes.as_mut_slice().get_mut(i..=last) {
            tail.rotate_left(1);
        }

        let removed = self.entries.pop()?;
        let _ = self.hashes.pop();

        // Decrement every bucket index greater than `idx`.
        for b in self.buckets.iter_mut() {
            if *b != EMPTY_BUCKET && *b > idx {
                *b -= 1;
            }
        }

        invariant!(self.entries.len() == self.hashes.len());
        Some(removed)
    }

    /// Removes and returns the most recently inserted `(K, V)` pair in `O(1)`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn pop(&mut self) -> Option<(K, V)> {
        if self.entries.is_empty() {
            return None;
        }

        let last_idx = (self.entries.len() - 1) as u32;
        let last_hash = *self.hashes.as_slice().last()?;
        let mask = self.buckets.len() - 1;
        let mut cur = (last_hash as usize) & mask;
        let mut found_slot = None;

        for _ in 0..self.buckets.len() {
            let b = *self.buckets.get(cur)?;
            if b == last_idx {
                found_slot = Some(cur);
                break;
            }

            if b == EMPTY_BUCKET {
                break;
            }

            cur = (cur + 1) & mask;
        }

        let slot = found_slot?;
        let hashes_slice = self.hashes.as_slice();
        backward_shift_delete(self.buckets, slot, |i| {
            hashes_slice.get(i as usize).copied().unwrap_or(0)
        });

        let _ = self.hashes.pop();
        let removed = self.entries.pop()?;
        invariant!(self.entries.len() == self.hashes.len());
        Some(removed)
    }
}
