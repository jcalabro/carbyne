#![no_std]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Explicit, fixed-capacity collections carved from [`carbyne_alloc::Arena`] or stack slices.

#[forbid(unsafe_code)]
mod bit_set;
#[forbid(unsafe_code)]
mod btree;
#[forbid(unsafe_code)]
mod cache;
#[forbid(unsafe_code)]
mod csr_graph;
#[forbid(unsafe_code)]
mod dary_heap;
#[forbid(unsafe_code)]
mod enum_map;
#[forbid(unsafe_code)]
mod fixed_set;
mod fixed_table;
mod fixed_vec;
mod inline_vec;
#[forbid(unsafe_code)]
mod interner;
#[forbid(unsafe_code)]
mod intrusive_list;
#[forbid(unsafe_code)]
mod ordered_table;
#[forbid(unsafe_code)]
mod prob;
#[cfg(kani)]
mod proofs;
#[forbid(unsafe_code)]
mod radix_tree;
mod ring_buf;
mod slot_map;
#[forbid(unsafe_code)]
mod small_bit_set;
mod uninit_buf;

pub use bit_set::{BitSet, BitSetOnesIter, BitSetZerosIter};
pub use btree::{BTreeMap, BTreeMapIter, BTreeMapRangeIter, BTreeMapRevIter, BTreeSet};
pub use cache::{LruCache, PutOutcome, S3FifoCache};
pub use csr_graph::{CsrError, CsrGraph, TopoError};
pub use dary_heap::{DaryHeap, MaxDaryHeap};
pub use enum_map::{EnumIndex, EnumMap, EnumSet, EnumSetIter};
pub use fixed_set::{FixedSet, FixedSetIter};
pub use fixed_table::{FastBuildHasher, FastHasher, FixedTable, FixedTableIter, FixedTableIterMut};
pub use fixed_vec::FixedVec;
pub use inline_vec::{InlineVec, InlineVecIntoIter};
pub use interner::{StringInterner, Sym};
pub use intrusive_list::{IntrusiveList, IntrusiveListIter, IntrusiveListRevIter, LIST_NONE};
pub use ordered_table::OrderedTable;
pub use prob::{BloomFilter, CountMinSketch, HyperLogLog, XorBuildError, XorFilter};
pub use radix_tree::RadixTree;
pub use ring_buf::RingBuf;
pub use slot_map::{DisjointError, SlotKey, SlotMap, SlotMapIter, SlotMapIterMut};
pub use small_bit_set::{SmallBitSet, SmallBitSetOnesIter};

/// Returned when a batch or bounded operation exceeds remaining capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapError;

impl core::fmt::Display for CapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("fixed-capacity buffer overflow")
    }
}

impl core::error::Error for CapError {}

/// Returned when a single-element insertion fails because the container is full,
/// handing the unconsumed value back to the caller intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FullError<T>(pub T);

impl<T> FullError<T> {
    /// Extracts the unconsumed value.
    #[must_use]
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> core::fmt::Display for FullError<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("fixed-capacity collection is full")
    }
}

impl<T: core::fmt::Debug> core::error::Error for FullError<T> {}

// SAFETY: `Sym` is `#[repr(transparent)]` over `NonZeroU32`, so `Option<Sym>::None` is `0`.
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::NonZeroZeroable for Sym {}

/// Extension methods on [`carbyne_alloc::Arena`] for carving fixed-capacity collections.
pub trait ArenaCollectionsExt<'a> {
    fn carve_vec<T>(
        &mut self,
        capacity: usize,
    ) -> Result<FixedVec<'a, T>, carbyne_alloc::AllocError>;

    fn carve_ring<T>(
        &mut self,
        min_capacity: usize,
    ) -> Result<RingBuf<'a, T>, carbyne_alloc::AllocError>;

    fn carve_bitset(&mut self, bit_len: usize) -> Result<BitSet<'a>, carbyne_alloc::AllocError>;

    fn carve_slot_map<V>(
        &mut self,
        capacity: u32,
    ) -> Result<SlotMap<'a, V>, carbyne_alloc::AllocError>;

    fn carve_table<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<FixedTable<'a, K, V>, carbyne_alloc::AllocError>;

    fn carve_table_with_hasher<K, V, S>(
        &mut self,
        capacity: usize,
        hasher: S,
    ) -> Result<FixedTable<'a, K, V, S>, carbyne_alloc::AllocError>;

    fn carve_set<T>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<FixedSet<'a, T>, carbyne_alloc::AllocError>;

    fn carve_ordered_table<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<OrderedTable<'a, K, V>, carbyne_alloc::AllocError>;

    fn carve_heap<T>(
        &mut self,
        capacity: usize,
    ) -> Result<DaryHeap<'a, T>, carbyne_alloc::AllocError>;

    fn carve_btree_map<K, V>(
        &mut self,
        capacity: usize,
    ) -> Result<BTreeMap<'a, K, V>, carbyne_alloc::AllocError>;

    fn carve_btree_set<K>(
        &mut self,
        capacity: usize,
    ) -> Result<BTreeSet<'a, K>, carbyne_alloc::AllocError>;

    fn carve_lru<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<LruCache<'a, K, V>, carbyne_alloc::AllocError>;

    fn carve_s3fifo<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<S3FifoCache<'a, K, V>, carbyne_alloc::AllocError>;

    fn carve_interner(
        &mut self,
        max_strings: usize,
        max_bytes: usize,
        seed: u64,
    ) -> Result<StringInterner<'a>, carbyne_alloc::AllocError>;

    fn carve_intrusive_list<T>(
        &mut self,
        capacity: usize,
    ) -> Result<IntrusiveList<'a, T>, carbyne_alloc::AllocError>;

    fn carve_radix_tree<V>(
        &mut self,
        max_nodes: usize,
        max_label_bytes: usize,
    ) -> Result<RadixTree<'a, V>, carbyne_alloc::AllocError>;
}

impl<'a> ArenaCollectionsExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn carve_vec<T>(
        &mut self,
        capacity: usize,
    ) -> Result<FixedVec<'a, T>, carbyne_alloc::AllocError> {
        FixedVec::new_in(self, capacity)
    }

    #[inline]
    fn carve_ring<T>(
        &mut self,
        min_capacity: usize,
    ) -> Result<RingBuf<'a, T>, carbyne_alloc::AllocError> {
        RingBuf::new_in(self, min_capacity)
    }

    #[inline]
    fn carve_bitset(&mut self, bit_len: usize) -> Result<BitSet<'a>, carbyne_alloc::AllocError> {
        BitSet::new_in(self, bit_len)
    }

    #[inline]
    fn carve_slot_map<V>(
        &mut self,
        capacity: u32,
    ) -> Result<SlotMap<'a, V>, carbyne_alloc::AllocError> {
        SlotMap::new_in(self, capacity)
    }

    #[inline]
    fn carve_table<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<FixedTable<'a, K, V>, carbyne_alloc::AllocError> {
        FixedTable::new_in(self, capacity, seed)
    }

    #[inline]
    fn carve_table_with_hasher<K, V, S>(
        &mut self,
        capacity: usize,
        hasher: S,
    ) -> Result<FixedTable<'a, K, V, S>, carbyne_alloc::AllocError> {
        FixedTable::new_in_with_hasher(self, capacity, hasher)
    }

    #[inline]
    fn carve_set<T>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<FixedSet<'a, T>, carbyne_alloc::AllocError> {
        FixedSet::new_in(self, capacity, seed)
    }

    #[inline]
    fn carve_ordered_table<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<OrderedTable<'a, K, V>, carbyne_alloc::AllocError> {
        OrderedTable::new_in(self, capacity, seed)
    }

    #[inline]
    fn carve_heap<T>(
        &mut self,
        capacity: usize,
    ) -> Result<DaryHeap<'a, T>, carbyne_alloc::AllocError> {
        DaryHeap::new_in(self, capacity)
    }

    #[inline]
    fn carve_btree_map<K, V>(
        &mut self,
        capacity: usize,
    ) -> Result<BTreeMap<'a, K, V>, carbyne_alloc::AllocError> {
        BTreeMap::new_in(self, capacity)
    }

    #[inline]
    fn carve_btree_set<K>(
        &mut self,
        capacity: usize,
    ) -> Result<BTreeSet<'a, K>, carbyne_alloc::AllocError> {
        BTreeSet::new_in(self, capacity)
    }

    #[inline]
    fn carve_lru<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<LruCache<'a, K, V>, carbyne_alloc::AllocError> {
        LruCache::new_in(self, capacity, seed)
    }

    #[inline]
    fn carve_s3fifo<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<S3FifoCache<'a, K, V>, carbyne_alloc::AllocError> {
        S3FifoCache::new_in(self, capacity, seed)
    }

    #[inline]
    fn carve_interner(
        &mut self,
        max_strings: usize,
        max_bytes: usize,
        seed: u64,
    ) -> Result<StringInterner<'a>, carbyne_alloc::AllocError> {
        StringInterner::new_in(self, max_strings, max_bytes, seed)
    }

    #[inline]
    fn carve_intrusive_list<T>(
        &mut self,
        capacity: usize,
    ) -> Result<IntrusiveList<'a, T>, carbyne_alloc::AllocError> {
        IntrusiveList::new_in(self, capacity)
    }

    #[inline]
    fn carve_radix_tree<V>(
        &mut self,
        max_nodes: usize,
        max_label_bytes: usize,
    ) -> Result<RadixTree<'a, V>, carbyne_alloc::AllocError> {
        RadixTree::new_in(self, max_nodes, max_label_bytes)
    }
}
