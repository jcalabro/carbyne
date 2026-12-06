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

//! Explicit, fixed-capacity collections carved from [`rcore_alloc::Arena`] or stack slices.

#[forbid(unsafe_code)]
mod bit_set;
mod fixed_table;
mod fixed_vec;
mod inline_vec;
mod ring_buf;
mod slot_map;
mod uninit_buf;

pub use bit_set::{BitSet, BitSetOnesIter, BitSetZerosIter};
pub use fixed_table::{FastBuildHasher, FastHasher, FixedTable, FixedTableIter, FixedTableIterMut};
pub use fixed_vec::FixedVec;
pub use inline_vec::{InlineVec, InlineVecIntoIter};
pub use ring_buf::RingBuf;
pub use slot_map::{DisjointError, SlotKey, SlotMap, SlotMapIter, SlotMapIterMut};

/// Returned when a batch or bounded operation exceeds remaining capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapError;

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

/// Extension methods on [`rcore_alloc::Arena`] for carving fixed-capacity collections.
pub trait ArenaCollectionsExt<'a> {
    fn carve_vec<T>(&mut self, capacity: usize)
    -> Result<FixedVec<'a, T>, rcore_alloc::AllocError>;
    fn carve_ring<T>(
        &mut self,
        min_capacity: usize,
    ) -> Result<RingBuf<'a, T>, rcore_alloc::AllocError>;
    fn carve_bitset(&mut self, bit_len: usize) -> Result<BitSet<'a>, rcore_alloc::AllocError>;
    fn carve_slot_map<V>(
        &mut self,
        capacity: u32,
    ) -> Result<SlotMap<'a, V>, rcore_alloc::AllocError>;
    fn carve_table<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<FixedTable<'a, K, V>, rcore_alloc::AllocError>;
    fn carve_table_with_hasher<K, V, S>(
        &mut self,
        capacity: usize,
        hasher: S,
    ) -> Result<FixedTable<'a, K, V, S>, rcore_alloc::AllocError>;
}

impl<'a> ArenaCollectionsExt<'a> for rcore_alloc::Arena<'a> {
    #[inline]
    fn carve_vec<T>(
        &mut self,
        capacity: usize,
    ) -> Result<FixedVec<'a, T>, rcore_alloc::AllocError> {
        FixedVec::new_in(self, capacity)
    }

    #[inline]
    fn carve_ring<T>(
        &mut self,
        min_capacity: usize,
    ) -> Result<RingBuf<'a, T>, rcore_alloc::AllocError> {
        RingBuf::new_in(self, min_capacity)
    }

    #[inline]
    fn carve_bitset(&mut self, bit_len: usize) -> Result<BitSet<'a>, rcore_alloc::AllocError> {
        BitSet::new_in(self, bit_len)
    }

    #[inline]
    fn carve_slot_map<V>(
        &mut self,
        capacity: u32,
    ) -> Result<SlotMap<'a, V>, rcore_alloc::AllocError> {
        SlotMap::new_in(self, capacity)
    }

    #[inline]
    fn carve_table<K, V>(
        &mut self,
        capacity: usize,
        seed: u64,
    ) -> Result<FixedTable<'a, K, V>, rcore_alloc::AllocError> {
        FixedTable::new_in(self, capacity, seed)
    }

    #[inline]
    fn carve_table_with_hasher<K, V, S>(
        &mut self,
        capacity: usize,
        hasher: S,
    ) -> Result<FixedTable<'a, K, V, S>, rcore_alloc::AllocError> {
        FixedTable::new_in_with_hasher(self, capacity, hasher)
    }
}
