//! Zero-overhead dense enum-indexed [`EnumSet`] and [`EnumMap`] (`#![forbid(unsafe_code)]`).

use core::fmt;
use core::hash::{Hash, Hasher};
use core::iter::FusedIterator;
use core::marker::PhantomData;

use carbyne_sys::invariant;

use crate::{SmallBitSet, SmallBitSetOnesIter};

/// Dense bijection between an enum's variants and `0..Self::COUNT`.
pub trait EnumIndex: Copy + Eq {
    /// Total number of enum variants.
    const COUNT: usize;

    /// Maps a variant to its unique dense index in `0..Self::COUNT`.
    fn to_index(self) -> usize;

    /// Recovers a variant from its dense index, or `None` if out of range.
    fn from_index(index: usize) -> Option<Self>;
}

/// Stack-resident bitset of [`EnumIndex`] variants (`WORDS * 64 >= E::COUNT`).
pub struct EnumSet<E: EnumIndex, const WORDS: usize = 1> {
    bits: SmallBitSet<WORDS>,
    _marker: PhantomData<E>,
}

#[allow(clippy::expl_impl_clone_on_copy)]
impl<E: EnumIndex, const WORDS: usize> Clone for EnumSet<E, WORDS> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<E: EnumIndex, const WORDS: usize> Copy for EnumSet<E, WORDS> {}

impl<E: EnumIndex, const WORDS: usize> PartialEq for EnumSet<E, WORDS> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.bits == other.bits
    }
}

impl<E: EnumIndex, const WORDS: usize> Eq for EnumSet<E, WORDS> {}

impl<E: EnumIndex, const WORDS: usize> Hash for EnumSet<E, WORDS> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bits.hash(state);
    }
}

impl<E: EnumIndex, const WORDS: usize> Default for EnumSet<E, WORDS> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<E: EnumIndex + fmt::Debug, const WORDS: usize> fmt::Debug for EnumSet<E, WORDS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<E: EnumIndex, const WORDS: usize> EnumSet<E, WORDS> {
    /// Creates an empty [`EnumSet`].
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        const {
            assert!(
                WORDS * 64 >= E::COUNT,
                "EnumSet WORDS * 64 must be >= E::COUNT"
            );
        }

        Self {
            bits: SmallBitSet::new(),
            _marker: PhantomData,
        }
    }

    /// Creates an [`EnumSet`] containing all variants `0..E::COUNT`.
    #[must_use]
    pub const fn all() -> Self {
        const {
            assert!(
                WORDS * 64 >= E::COUNT,
                "EnumSet WORDS * 64 must be >= E::COUNT"
            );
        }

        let mut bits = SmallBitSet::new();
        let mut i = 0usize;
        while i < E::COUNT {
            let _ = bits.try_set(i);
            i += 1;
        }

        Self {
            bits,
            _marker: PhantomData,
        }
    }

    /// Creates an [`EnumSet`] containing a single variant `elem`.
    #[must_use]
    #[inline]
    pub fn singleton(elem: E) -> Self {
        let mut s = Self::new();
        let _ = s.insert(elem);
        s
    }

    /// Inserts `elem`, returning `true` if it was not previously present.
    #[inline]
    pub fn insert(&mut self, elem: E) -> bool {
        let idx = elem.to_index();
        invariant!(idx < E::COUNT);
        !self.bits.try_set(idx).unwrap_or(true)
    }

    /// Removes `elem`, returning `true` if it was previously present.
    #[inline]
    pub fn remove(&mut self, elem: E) -> bool {
        let idx = elem.to_index();
        invariant!(idx < E::COUNT);
        self.bits.try_clear(idx).unwrap_or(false)
    }

    /// Returns `true` if `elem` is in the set.
    #[must_use]
    #[inline]
    pub fn contains(&self, elem: E) -> bool {
        let idx = elem.to_index();
        invariant!(idx < E::COUNT);
        self.bits.test(idx)
    }

    /// Number of variants currently in the set.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.bits.count_ones()
    }

    /// Returns `true` if the set contains no variants.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bits.is_empty()
    }

    /// Removes all variants.
    #[inline]
    pub const fn clear(&mut self) {
        self.bits.clear_all();
    }

    /// Set union (`self | other`).
    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self {
            bits: self.bits.union(other.bits),
            _marker: PhantomData,
        }
    }

    /// Set intersection (`self & other`).
    #[must_use]
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self {
            bits: self.bits.intersection(other.bits),
            _marker: PhantomData,
        }
    }

    /// Set difference (`self \ other`).
    #[must_use]
    #[inline]
    pub const fn difference(self, other: Self) -> Self {
        Self {
            bits: self.bits.difference(other.bits),
            _marker: PhantomData,
        }
    }

    /// Returns `true` if every variant in `self` is in `other`.
    #[must_use]
    #[inline]
    pub const fn is_subset(&self, other: &Self) -> bool {
        self.bits.is_subset(&other.bits)
    }

    /// Returns `true` if `self` and `other` have no variants in common.
    #[must_use]
    #[inline]
    pub const fn is_disjoint(&self, other: &Self) -> bool {
        self.bits.is_disjoint(&other.bits)
    }

    /// Iterates over all present variants in ascending index order.
    #[must_use]
    #[inline]
    pub const fn iter(self) -> EnumSetIter<E, WORDS> {
        EnumSetIter {
            inner: self.bits.iter_ones(),
            _marker: PhantomData,
        }
    }
}

/// Iterator over variants stored in an [`EnumSet`].
pub struct EnumSetIter<E: EnumIndex, const WORDS: usize> {
    inner: SmallBitSetOnesIter<WORDS>,
    _marker: PhantomData<E>,
}

impl<E: EnumIndex, const WORDS: usize> fmt::Debug for EnumSetIter<E, WORDS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnumSetIter").finish()
    }
}

impl<E: EnumIndex, const WORDS: usize> Iterator for EnumSetIter<E, WORDS> {
    type Item = E;

    #[inline]
    fn next(&mut self) -> Option<E> {
        let idx = self.inner.next()?;
        E::from_index(idx)
    }
}

impl<E: EnumIndex, const WORDS: usize> FusedIterator for EnumSetIter<E, WORDS> {}

/// Dense total map from every variant of [`EnumIndex`] `E` to a value `V` (`N == E::COUNT`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnumMap<E: EnumIndex, V, const N: usize> {
    values: [V; N],
    _marker: PhantomData<E>,
}

impl<E: EnumIndex + fmt::Debug, V: fmt::Debug, const N: usize> fmt::Debug for EnumMap<E, V, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<E: EnumIndex, V: Copy, const N: usize> EnumMap<E, V, N> {
    /// Initializes every variant to `value`.
    #[must_use]
    #[inline]
    pub const fn from_val(value: V) -> Self {
        const {
            assert!(N == E::COUNT, "EnumMap N must equal E::COUNT");
        }

        Self {
            values: [value; N],
            _marker: PhantomData,
        }
    }
}

impl<E: EnumIndex, V, const N: usize> EnumMap<E, V, N> {
    /// Initializes each variant using `init(variant)`.
    #[must_use]
    #[inline]
    pub fn from_fn<F>(mut init: F) -> Self
    where
        F: FnMut(E) -> V,
    {
        const {
            assert!(N == E::COUNT, "EnumMap N must equal E::COUNT");
        }

        let values = core::array::from_fn(|i| {
            let Some(variant) = E::from_index(i) else {
                invariant!(false);
                // Unreachable after `invariant!(false)` trap.
                loop {
                    core::hint::spin_loop();
                }
            };

            init(variant)
        });

        Self {
            values,
            _marker: PhantomData,
        }
    }

    /// Borrows the value for `key`.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub fn get(&self, key: E) -> &V {
        const {
            assert!(N == E::COUNT, "EnumMap N must equal E::COUNT");
        }

        let idx = key.to_index();
        invariant!(idx < N);
        &self.values[idx]
    }

    /// Mutably borrows the value for `key`.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub fn get_mut(&mut self, key: E) -> &mut V {
        const {
            assert!(N == E::COUNT, "EnumMap N must equal E::COUNT");
        }

        let idx = key.to_index();
        invariant!(idx < N);
        &mut self.values[idx]
    }

    /// Replaces the value for `key`, returning the previous value.
    #[inline]
    pub fn set(&mut self, key: E, value: V) -> V {
        core::mem::replace(self.get_mut(key), value)
    }

    /// Underlying dense array of values in variant index order.
    #[must_use]
    #[inline]
    pub const fn as_slice(&self) -> &[V] {
        &self.values
    }

    /// Mutable underlying dense array of values in variant index order.
    #[must_use]
    #[inline]
    pub const fn as_mut_slice(&mut self) -> &mut [V] {
        &mut self.values
    }

    /// Iterates over `(E, &V)` pairs in variant index order.
    #[inline]
    pub fn iter(&self) -> impl FusedIterator<Item = (E, &V)> {
        self.values
            .iter()
            .enumerate()
            .filter_map(|(i, v)| E::from_index(i).map(|k| (k, v)))
    }

    /// Iterates over `(E, &mut V)` pairs in variant index order.
    #[inline]
    pub fn iter_mut(&mut self) -> impl FusedIterator<Item = (E, &mut V)> {
        self.values
            .iter_mut()
            .enumerate()
            .filter_map(|(i, v)| E::from_index(i).map(|k| (k, v)))
    }
}
