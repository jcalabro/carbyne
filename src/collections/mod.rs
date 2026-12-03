//! Explicit, fixed-capacity collections carved from [`crate::alloc::Arena`] or stack slices.

#[forbid(unsafe_code)]
mod bit_set;
mod fixed_table;
mod fixed_vec;
mod ring_buf;
mod slot_map;

pub use bit_set::{BitSet, BitSetOnesIter, BitSetZerosIter};
pub use fixed_table::{FastBuildHasher, FastHasher, FixedTable, FixedTableIter, FixedTableIterMut};
pub use fixed_vec::FixedVec;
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
