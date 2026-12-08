//! Fixed-capacity eviction caches (`#![forbid(unsafe_code)]`):
//! - [`LruCache`]: `O(1)` Least-Recently-Used cache dogfooding [`IntrusiveList`] + index hashing.
//! - [`S3FifoCache`]: Scan-resistant S3-FIFO cache (Yang et al., SOSP '23) with Small, Main, and
//!   Ghost FIFO queues and 2-bit hit counters (zero list mutation on cache hits).

use core::borrow::Borrow;
use core::fmt;
use core::hash::{BuildHasher, Hash};

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

use crate::ordered_table::{backward_shift_delete, bucket_table_len, hash_value};
use crate::{FastBuildHasher, FixedSet, FixedVec, IntrusiveList, RingBuf};

const EMPTY_BUCKET: u32 = u32::MAX;

/// Explicit outcome of inserting into [`LruCache`] or [`S3FifoCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome<K, V> {
    /// Key was newly inserted without eviction.
    Inserted,

    /// Existing key's value was updated in place, returning the previous value.
    Replaced(V),

    /// Cache was full; returns the evicted `(key, value)` pair.
    Evicted { key: K, value: V },

    /// Cache has zero capacity; returns the uninserted `(key, value)` pair.
    ZeroCapacity { key: K, value: V },
}

// =============================================================================
// LruCache
// =============================================================================

struct LruEntry<K, V> {
    key: K,
    value: V,
    hash: u64,
}

/// Fixed-capacity `O(1)` LRU cache carved from an [`Arena`].
pub struct LruCache<'a, K, V, S = FastBuildHasher> {
    list: IntrusiveList<'a, LruEntry<K, V>>,
    buckets: &'a mut [u32],
    hasher: S,
}

impl<K, V, S> fmt::Debug for LruCache<'_, K, V, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LruCache")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl<'a, K, V> LruCache<'a, K, V, FastBuildHasher> {
    /// Carves an [`LruCache`] for up to `capacity` entries with an explicit deterministic `seed`.
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize, seed: u64) -> Result<Self, AllocError> {
        Self::new_in_with_hasher(arena, capacity, FastBuildHasher::with_seed(seed))
    }
}

impl<'a, K, V, S> LruCache<'a, K, V, S> {
    /// Carves an [`LruCache`] for up to `capacity` entries using a custom [`BuildHasher`].
    pub fn new_in_with_hasher(
        arena: &mut Arena<'a>,
        capacity: usize,
        hasher: S,
    ) -> Result<Self, AllocError> {
        let num_buckets = bucket_table_len(capacity)?;
        let list = IntrusiveList::new_in(arena, capacity)?;
        let buckets = arena.alloc_copied(num_buckets, EMPTY_BUCKET)?;

        Ok(Self {
            list,
            buckets,
            hasher,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.list.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.list.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.list.is_full()
    }

    /// Removes all cached entries.
    #[inline]
    pub fn clear(&mut self) {
        self.list.clear();
        self.buckets.fill(EMPTY_BUCKET);
    }

    /// Iterates from most-recently-used to least-recently-used.
    #[inline]
    pub fn iter_mru(&self) -> impl ExactSizeIterator<Item = (&K, &V)> {
        self.list.iter().map(|e| (&e.key, &e.value))
    }
}

impl<K, V, S> LruCache<'_, K, V, S>
where
    K: Eq + Hash,
    S: BuildHasher,
{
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
        for _ in 0..self.buckets.len() {
            let idx = *self.buckets.get(slot)?;
            if idx == EMPTY_BUCKET {
                return Some((slot, None));
            }

            if let Some(entry) = self.list.get(idx)
                && entry.hash == hash
                && entry.key.borrow() == key
            {
                return Some((slot, Some(idx)));
            }

            slot = (slot + 1) & mask;
        }

        None
    }

    #[inline]
    fn probe_by<F>(&self, hash: u64, eq: F) -> Option<(usize, Option<u32>)>
    where
        F: Fn(&K) -> bool,
    {
        if self.buckets.is_empty() {
            return None;
        }

        let mask = self.buckets.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut slot = (hash as usize) & mask;
        for _ in 0..self.buckets.len() {
            let idx = *self.buckets.get(slot)?;
            if idx == EMPTY_BUCKET {
                return Some((slot, None));
            }

            if let Some(entry) = self.list.get(idx)
                && entry.hash == hash
                && eq(&entry.key)
            {
                return Some((slot, Some(idx)));
            }

            slot = (slot + 1) & mask;
        }

        None
    }

    /// Returns a reference to the cache's deterministic [`BuildHasher`].
    #[must_use]
    #[inline]
    pub const fn hasher(&self) -> &S {
        &self.hasher
    }

    #[inline]
    fn remove_bucket_for_node(&mut self, hash: u64, target_idx: u32) {
        let mask = self.buckets.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut slot = (hash as usize) & mask;
        let mut found = None;

        for _ in 0..self.buckets.len() {
            let Some(&b) = self.buckets.get(slot) else {
                break;
            };

            if b == target_idx {
                found = Some(slot);
                break;
            }

            if b == EMPTY_BUCKET {
                break;
            }

            slot = (slot + 1) & mask;
        }

        if let Some(hole) = found {
            let list_ref = &self.list;
            backward_shift_delete(self.buckets, hole, |idx| {
                list_ref.get(idx).map_or(0, |e| e.hash)
            });
        }
    }

    /// Borrows the value for `key` without updating recency.
    #[must_use]
    #[inline]
    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (_, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        self.list.get(idx).map(|e| &e.value)
    }

    /// Looks up `key` and promotes it to the MRU position.
    #[must_use]
    #[inline]
    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (_, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        let moved = self.list.move_to_front(idx);
        invariant!(moved);
        self.list.get(idx).map(|e| &e.value)
    }

    /// Looks up an entry by precomputed `hash` and key predicate `eq`, promoting it to MRU.
    ///
    /// Allows zero-copy lookups with borrowed composite keys without materializing `K`.
    #[must_use]
    #[inline]
    pub fn get_by_hash<F>(&mut self, hash: u64, eq: F) -> Option<&V>
    where
        F: Fn(&K) -> bool,
    {
        let (_, Some(idx)) = self.probe_by(hash, eq)? else {
            return None;
        };

        let moved = self.list.move_to_front(idx);
        invariant!(moved);
        self.list.get(idx).map(|e| &e.value)
    }

    /// Removes and returns an entry matching precomputed `hash` and key predicate `eq`.
    #[must_use]
    #[inline]
    pub fn remove_by_hash<F>(&mut self, hash: u64, eq: F) -> Option<V>
    where
        F: Fn(&K) -> bool,
    {
        let (hole, Some(idx)) = self.probe_by(hash, eq)? else {
            return None;
        };

        let list_ref = &self.list;
        backward_shift_delete(self.buckets, hole, |i| {
            list_ref.get(i).map_or(0, |e| e.hash)
        });

        self.list.remove(idx).map(|e| e.value)
    }

    /// Mutably looks up `key` and promotes it to the MRU position.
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

        let moved = self.list.move_to_front(idx);
        invariant!(moved);
        self.list.get_mut(idx).map(|e| &mut e.value)
    }

    /// Inserts or updates `(key, value)`, promoting it to MRU and evicting the LRU entry if full.
    pub fn put(&mut self, key: K, value: V) -> PutOutcome<K, V> {
        if self.capacity() == 0 {
            return PutOutcome::ZeroCapacity { key, value };
        }

        let hash = hash_value(&self.hasher, &key);
        if let Some((_, Some(idx))) = self.probe(hash, &key) {
            let moved = self.list.move_to_front(idx);
            invariant!(moved);
            if let Some(entry) = self.list.get_mut(idx) {
                let old = core::mem::replace(&mut entry.value, value);
                return PutOutcome::Replaced(old);
            }
        }

        let evicted = if self.list.is_full() {
            self.pop_lru()
        } else {
            None
        };

        let Ok(new_idx) = self.list.push_front(LruEntry { key, value, hash }) else {
            invariant!(false);
            loop {
                core::hint::spin_loop();
            }
        };

        // Insert `new_idx` into the first empty bucket from `hash & mask`.
        let mask = self.buckets.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut slot = (hash as usize) & mask;
        for _ in 0..self.buckets.len() {
            if let Some(b) = self.buckets.get_mut(slot)
                && *b == EMPTY_BUCKET
            {
                *b = new_idx;
                break;
            }

            slot = (slot + 1) & mask;
        }

        match evicted {
            Some((ek, ev)) => PutOutcome::Evicted { key: ek, value: ev },
            None => PutOutcome::Inserted,
        }
    }

    /// Removes `key` from the cache, returning its value if present.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (slot, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        let list_ref = &self.list;
        backward_shift_delete(self.buckets, slot, |i| {
            list_ref.get(i).map_or(0, |e| e.hash)
        });

        self.list.remove(idx).map(|e| e.value)
    }

    /// Evicts and returns the least-recently-used `(K, V)` entry.
    pub fn pop_lru(&mut self) -> Option<(K, V)> {
        let tail_idx = self.list.tail_index()?;
        let tail_hash = self.list.get(tail_idx)?.hash;
        self.remove_bucket_for_node(tail_hash, tail_idx);
        let entry = self.list.remove(tail_idx)?;
        Some((entry.key, entry.value))
    }
}

// =============================================================================
// S3FifoCache (Yang et al., SOSP '23)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueKind {
    Small,
    Main,
}

struct S3Node<K, V> {
    key: K,
    value: V,
    hash: u64,
    freq: u8,
    queue: QueueKind,
    active: bool,
}

/// Fixed-capacity scan-resistant S3-FIFO cache carved from an [`Arena`].
///
/// Splits capacity into a 10% Small FIFO probation queue and a 90% Main FIFO protected queue,
/// plus a Ghost FIFO tracking hashes of one-hit wonders evicted from Small. Cache hits only
/// saturate a 2-bit frequency counter (`0..=3`) with zero queue mutations.
pub struct S3FifoCache<'a, K, V, S = FastBuildHasher> {
    nodes: FixedVec<'a, Option<S3Node<K, V>>>,
    free_slots: FixedVec<'a, u32>,
    buckets: &'a mut [u32],
    small: RingBuf<'a, u32>,
    main: RingBuf<'a, u32>,
    ghost_ring: RingBuf<'a, u64>,
    ghost_set: FixedSet<'a, u64>,
    small_cap: usize,
    main_cap: usize,
    ghost_cap: usize,
    capacity: usize,
    len: usize,
    hasher: S,
}

impl<K, V, S> fmt::Debug for S3FifoCache<'_, K, V, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3FifoCache")
            .field("len", &self.len)
            .field("capacity", &self.capacity)
            .field("small_len", &self.small.len())
            .field("main_len", &self.main.len())
            .field("ghost_len", &self.ghost_ring.len())
            .finish()
    }
}

impl<'a, K, V> S3FifoCache<'a, K, V, FastBuildHasher> {
    /// Carves an [`S3FifoCache`] for up to `capacity` entries with an explicit deterministic `seed`.
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize, seed: u64) -> Result<Self, AllocError> {
        Self::new_in_with_hasher(arena, capacity, FastBuildHasher::with_seed(seed), seed)
    }
}

impl<'a, K, V, S> S3FifoCache<'a, K, V, S> {
    /// Carves an [`S3FifoCache`] for up to `capacity` entries using a custom [`BuildHasher`].
    pub fn new_in_with_hasher(
        arena: &mut Arena<'a>,
        capacity: usize,
        hasher: S,
        ghost_seed: u64,
    ) -> Result<Self, AllocError> {
        let small_cap = if capacity >= 2 {
            (capacity / 10).max(1)
        } else {
            0
        };

        let main_cap = capacity.saturating_sub(small_cap);
        let ghost_cap = main_cap;
        let num_buckets = bucket_table_len(capacity)?;

        // RingBufs hold at most `capacity` live indices (even if remove leaves stale slots until lazy pop).
        let ring_cap = capacity.saturating_mul(2).max(4);
        let nodes = FixedVec::new_in(arena, capacity)?;
        let free_slots = FixedVec::new_in(arena, capacity)?;
        let buckets = arena.alloc_copied(num_buckets, EMPTY_BUCKET)?;
        let small = RingBuf::new_in(arena, ring_cap)?;
        let main = RingBuf::new_in(arena, ring_cap)?;
        let ghost_ring = RingBuf::new_in(arena, ghost_cap.max(1))?;
        let ghost_set = FixedSet::new_in(arena, ghost_cap.max(1), ghost_seed ^ 0x9E37_79B9)?;

        Ok(Self {
            nodes,
            free_slots,
            buckets,
            small,
            main,
            ghost_ring,
            ghost_set,
            small_cap,
            main_cap,
            ghost_cap,
            capacity,
            len: 0,
            hasher,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == self.capacity
    }

    /// Removes all cached entries and resets ghost history.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free_slots.clear();
        self.buckets.fill(EMPTY_BUCKET);
        self.small.clear();
        self.main.clear();
        self.ghost_ring.clear();
        self.ghost_set.clear();
        self.len = 0;
    }
}

impl<K, V, S> S3FifoCache<'_, K, V, S>
where
    K: Eq + Hash,
    S: BuildHasher,
{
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
        for _ in 0..self.buckets.len() {
            let idx = *self.buckets.get(slot)?;
            if idx == EMPTY_BUCKET {
                return Some((slot, None));
            }

            if let Some(Some(node)) = self.nodes.as_slice().get(idx as usize)
                && node.active
                && node.hash == hash
                && node.key.borrow() == key
            {
                return Some((slot, Some(idx)));
            }

            slot = (slot + 1) & mask;
        }

        None
    }

    #[inline]
    fn insert_bucket(&mut self, hash: u64, idx: u32) {
        let mask = self.buckets.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut slot = (hash as usize) & mask;
        for _ in 0..self.buckets.len() {
            if let Some(b) = self.buckets.get_mut(slot)
                && *b == EMPTY_BUCKET
            {
                *b = idx;
                return;
            }

            slot = (slot + 1) & mask;
        }

        invariant!(false);
    }

    #[inline]
    fn remove_bucket_for_node(&mut self, hash: u64, target_idx: u32) {
        let mask = self.buckets.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut slot = (hash as usize) & mask;
        let mut found = None;

        for _ in 0..self.buckets.len() {
            let Some(&b) = self.buckets.get(slot) else {
                break;
            };

            if b == target_idx {
                found = Some(slot);
                break;
            }

            if b == EMPTY_BUCKET {
                break;
            }

            slot = (slot + 1) & mask;
        }

        if let Some(hole) = found {
            let nodes_ref = self.nodes.as_slice();
            backward_shift_delete(self.buckets, hole, |idx| {
                nodes_ref
                    .get(idx as usize)
                    .and_then(Option::as_ref)
                    .map_or(0, |n| n.hash)
            });
        }
    }

    #[inline]
    fn push_ghost(&mut self, hash: u64) {
        if self.ghost_cap == 0 || self.ghost_set.contains(&hash) {
            return;
        }

        if self.ghost_ring.len() >= self.ghost_cap
            && let Some(old_h) = self.ghost_ring.pop()
        {
            let _ = self.ghost_set.remove(&old_h);
        }

        let _ = self.ghost_ring.try_push(hash);
        let _ = self.ghost_set.insert(hash);
    }

    #[inline]
    fn alloc_slot(&mut self, node: S3Node<K, V>) -> u32 {
        if let Some(idx) = self.free_slots.pop() {
            if let Some(slot) = self.nodes.as_mut_slice().get_mut(idx as usize) {
                *slot = Some(node);
            }

            return idx;
        }

        #[allow(clippy::cast_possible_truncation)]
        let idx = self.nodes.len() as u32;
        let ok = self.nodes.try_push(Some(node)).is_ok();
        invariant!(ok);
        idx
    }

    #[inline]
    fn free_slot(&mut self, idx: u32) -> Option<S3Node<K, V>> {
        let taken = self.nodes.as_mut_slice().get_mut(idx as usize)?.take()?;
        let _ = self.free_slots.try_push(idx);
        Some(taken)
    }

    /// Drains dead/removed indices from the front of `main` and evicts one entry from `main`.
    fn evict_main(&mut self) -> Option<(K, V)> {
        while let Some(idx) = self.main.pop() {
            let action = match self.nodes.as_mut_slice().get_mut(idx as usize) {
                Some(Some(node)) if node.active && node.queue == QueueKind::Main => {
                    if node.freq > 0 {
                        node.freq -= 1;
                        true // re-enqueue
                    } else {
                        false // evict
                    }
                }
                _ => continue,
            };

            if action {
                let _ = self.main.try_push(idx);
            } else {
                let hash = self
                    .nodes
                    .as_slice()
                    .get(idx as usize)
                    .and_then(Option::as_ref)
                    .map_or(0, |n| n.hash);
                self.remove_bucket_for_node(hash, idx);
                let node = self.free_slot(idx)?;
                self.len -= 1;
                return Some((node.key, node.value));
            }
        }

        None
    }

    /// Evicts from `small`: promotes items with `freq > 0` to `main`, evicting `freq == 0` to ghost.
    fn evict_small(&mut self) -> Option<(K, V)> {
        while let Some(idx) = self.small.pop() {
            let promote = match self.nodes.as_mut_slice().get_mut(idx as usize) {
                Some(Some(node)) if node.active && node.queue == QueueKind::Small => {
                    if node.freq > 0 {
                        node.freq = 0;
                        node.queue = QueueKind::Main;
                        true
                    } else {
                        false
                    }
                }
                _ => continue,
            };

            if promote {
                // Make room in main if full, then push promoted entry.
                let mut evicted = None;
                if self.main.len() >= self.main_cap {
                    evicted = self.evict_main();
                }

                let _ = self.main.try_push(idx);
                if evicted.is_some() {
                    return evicted;
                }
            } else {
                let hash = self
                    .nodes
                    .as_slice()
                    .get(idx as usize)
                    .and_then(Option::as_ref)
                    .map_or(0, |n| n.hash);
                self.remove_bucket_for_node(hash, idx);
                let node = self.free_slot(idx)?;
                self.len -= 1;
                self.push_ghost(node.hash);
                return Some((node.key, node.value));
            }
        }

        None
    }

    fn evict_one(&mut self) -> Option<(K, V)> {
        if self.small.len() >= self.small_cap
            && self.small_cap > 0
            && let Some(ev) = self.evict_small()
        {
            return Some(ev);
        }

        if let Some(ev) = self.evict_main() {
            return Some(ev);
        }

        self.evict_small()
    }

    /// Borrows the value for `key` without modifying its frequency counter.
    #[must_use]
    #[inline]
    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (_, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        self.nodes
            .as_slice()
            .get(idx as usize)
            .and_then(Option::as_ref)
            .map(|n| &n.value)
    }

    /// Looks up `key` and saturates its 2-bit frequency counter (`0..=3`). Zero queue mutation.
    #[must_use]
    #[inline]
    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (_, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        let node = self
            .nodes
            .as_mut_slice()
            .get_mut(idx as usize)
            .and_then(Option::as_mut)?;
        node.freq = node.freq.saturating_add(1).min(3);
        Some(&node.value)
    }

    /// Mutably looks up `key` and saturates its 2-bit frequency counter (`0..=3`).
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

        let node = self
            .nodes
            .as_mut_slice()
            .get_mut(idx as usize)
            .and_then(Option::as_mut)?;
        node.freq = node.freq.saturating_add(1).min(3);
        Some(&mut node.value)
    }

    /// Inserts or updates `(key, value)` following S3-FIFO admission & eviction rules.
    pub fn put(&mut self, key: K, value: V) -> PutOutcome<K, V> {
        if self.capacity == 0 {
            return PutOutcome::ZeroCapacity { key, value };
        }

        let hash = hash_value(&self.hasher, &key);
        if let Some((_, Some(idx))) = self.probe(hash, &key)
            && let Some(Some(node)) = self.nodes.as_mut_slice().get_mut(idx as usize)
        {
            node.freq = node.freq.saturating_add(1).min(3);
            let old = core::mem::replace(&mut node.value, value);
            return PutOutcome::Replaced(old);
        }

        let in_ghost = self.ghost_set.remove(&hash);
        let evicted = if self.len == self.capacity {
            self.evict_one()
        } else {
            None
        };

        // Compact queues if lazy deletions ever filled ring headroom.
        self.compact_queues_if_needed();

        let target_queue = if in_ghost || self.small_cap == 0 {
            QueueKind::Main
        } else {
            QueueKind::Small
        };

        let idx = self.alloc_slot(S3Node {
            key,
            value,
            hash,
            freq: 0,
            queue: target_queue,
            active: true,
        });

        self.insert_bucket(hash, idx);
        match target_queue {
            QueueKind::Small => {
                let _ = self.small.try_push(idx);
            }
            QueueKind::Main => {
                let _ = self.main.try_push(idx);
            }
        }

        self.len += 1;
        invariant!(self.len <= self.capacity);

        match evicted {
            Some((ek, ev)) => PutOutcome::Evicted { key: ek, value: ev },
            None => PutOutcome::Inserted,
        }
    }

    /// Removes `key` from the cache, returning its value if present.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_value(&self.hasher, key);
        let (slot, Some(idx)) = self.probe(hash, key)? else {
            return None;
        };

        let nodes_ref = self.nodes.as_slice();
        backward_shift_delete(self.buckets, slot, |i| {
            nodes_ref
                .get(i as usize)
                .and_then(Option::as_ref)
                .map_or(0, |n| n.hash)
        });

        let node = self.free_slot(idx)?;
        self.len -= 1;
        Some(node.value)
    }

    fn compact_queues_if_needed(&mut self) {
        if self.small.is_full() {
            let n = self.small.len();
            for _ in 0..n {
                if let Some(idx) = self.small.pop()
                    && let Some(Some(node)) = self.nodes.as_slice().get(idx as usize)
                    && node.active
                    && node.queue == QueueKind::Small
                {
                    let _ = self.small.try_push(idx);
                }
            }
        }

        if self.main.is_full() {
            let n = self.main.len();
            for _ in 0..n {
                if let Some(idx) = self.main.pop()
                    && let Some(Some(node)) = self.nodes.as_slice().get(idx as usize)
                    && node.active
                    && node.queue == QueueKind::Main
                {
                    let _ = self.main.try_push(idx);
                }
            }
        }
    }
}
