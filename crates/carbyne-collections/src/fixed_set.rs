//! Fixed-capacity hash set (`#![forbid(unsafe_code)]`) built directly on [`FixedTable`].

use core::borrow::Borrow;
use core::fmt;
use core::hash::{BuildHasher, Hash};
use core::iter::FusedIterator;

use carbyne_alloc::{AllocError, Arena};

use crate::{CapError, FastBuildHasher, FixedTable, FixedTableIter, FullError};

/// Fixed-capacity open-addressed hash set carved from an [`Arena`].
pub struct FixedSet<'a, T, S = FastBuildHasher> {
    inner: FixedTable<'a, T, (), S>,
}

impl<T, S> fmt::Debug for FixedSet<'_, T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedSet")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl<'a, T> FixedSet<'a, T, FastBuildHasher> {
    /// Carves a [`FixedSet`] for up to `capacity` elements with an explicit deterministic `seed`.
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize, seed: u64) -> Result<Self, AllocError> {
        Ok(Self {
            inner: FixedTable::new_in(arena, capacity, seed)?,
        })
    }
}

impl<'a, T, S> FixedSet<'a, T, S> {
    /// Carves a [`FixedSet`] for up to `capacity` elements using a custom [`BuildHasher`].
    #[inline]
    pub fn new_in_with_hasher(
        arena: &mut Arena<'a>,
        capacity: usize,
        hasher: S,
    ) -> Result<Self, AllocError> {
        Ok(Self {
            inner: FixedTable::new_in_with_hasher(arena, capacity, hasher)?,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.inner.remaining()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.inner.is_full()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    #[must_use]
    #[inline]
    pub const fn iter(&self) -> FixedSetIter<'_, T> {
        FixedSetIter {
            inner: self.inner.iter(),
        }
    }
}

impl<T, S> FixedSet<'_, T, S>
where
    T: Eq + Hash,
    S: BuildHasher,
{
    /// Inserts `value`, returning `Ok(true)` if newly inserted or `Ok(false)` if already present.
    #[inline]
    pub fn insert(&mut self, value: T) -> Result<bool, FullError<T>> {
        match self.inner.try_insert(value, ()) {
            Ok(None) => Ok(true),
            Ok(Some(())) => Ok(false),
            Err(FullError((v, ()))) => Err(FullError(v)),
        }
    }

    /// Batch-inserts copied elements from `values`, returning how many were newly inserted.
    /// Returns `Err(CapError)` if capacity is exhausted mid-batch (elements inserted earlier stay).
    pub fn insert_slice(&mut self, values: &[T]) -> Result<usize, CapError>
    where
        T: Copy,
    {
        let mut added = 0usize;
        for &v in values {
            if self.insert(v).map_err(|_| CapError)? {
                added += 1;
            }
        }

        Ok(added)
    }

    /// Returns `true` if `value` is in the set.
    #[must_use]
    #[inline]
    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.inner.contains_key(value)
    }

    /// Borrows the stored element equal to `value`, if present.
    #[must_use]
    #[inline]
    pub fn get<Q>(&self, value: &Q) -> Option<&T>
    where
        T: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.inner.get_key_value(value).map(|(k, ())| k)
    }

    /// Removes `value` from the set, returning `true` if it was present.
    #[inline]
    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.inner.remove(value).is_some()
    }

    /// Removes and returns the stored element equal to `value`, if present.
    #[inline]
    pub fn take<Q>(&mut self, value: &Q) -> Option<T>
    where
        T: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.inner.remove_entry(value).map(|(k, ())| k)
    }

    /// Returns `true` if every element of `self` is contained in `other`.
    #[must_use]
    pub fn is_subset(&self, other: &Self) -> bool {
        if self.len() > other.len() {
            return false;
        }

        self.iter().all(|v| other.contains(v))
    }

    /// Returns `true` if `self` and `other` have no elements in common.
    #[must_use]
    pub fn is_disjoint(&self, other: &Self) -> bool {
        if self.len() <= other.len() {
            self.iter().all(|v| !other.contains(v))
        } else {
            other.iter().all(|v| !self.contains(v))
        }
    }
}

/// Iterator over `&T` elements in a [`FixedSet`].
pub struct FixedSetIter<'a, T> {
    inner: FixedTableIter<'a, T, ()>,
}

impl<T> fmt::Debug for FixedSetIter<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedSetIter")
            .field("remaining", &self.inner.len())
            .finish()
    }
}

impl<'a, T> Iterator for FixedSetIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<&'a T> {
        self.inner.next().map(|(k, ())| k)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> ExactSizeIterator for FixedSetIter<'_, T> {}
impl<T> FusedIterator for FixedSetIter<'_, T> {}

impl<'b, T, S> IntoIterator for &'b FixedSet<'_, T, S> {
    type Item = &'b T;
    type IntoIter = FixedSetIter<'b, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
