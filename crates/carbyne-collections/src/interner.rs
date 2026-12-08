//! Arena-backed UTF-8 [`StringInterner`] and niche-optimized 4-byte [`Sym`] (`#![forbid(unsafe_code)]`).

use core::fmt;
use core::hash::{BuildHasher, Hash};
use core::num::NonZeroU32;

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

use crate::ordered_table::{bucket_table_len, hash_value};
use crate::{CapError, FastBuildHasher, FixedVec};

const EMPTY_BUCKET: u32 = u32::MAX;

/// Compact 4-byte interned string handle (`size_of::<Option<Sym>>() == 4`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sym(NonZeroU32);

const _: () = assert!(size_of::<Sym>() == 4);
const _: () = assert!(size_of::<Option<Sym>>() == 4);

impl Sym {
    #[inline]
    fn from_index(idx: u32) -> Option<Self> {
        idx.checked_add(1).and_then(NonZeroU32::new).map(Self)
    }

    /// Zero-based dense symbol index.
    #[must_use]
    #[inline]
    pub const fn to_usize(self) -> usize {
        (self.0.get() - 1) as usize
    }

    /// Raw non-zero representation.
    #[must_use]
    #[inline]
    pub const fn to_u32(self) -> u32 {
        self.0.get()
    }
}

#[derive(Debug, Clone, Copy)]
struct Span {
    offset: u32,
    len: u32,
    hash: u64,
}

/// Fixed-capacity deduplicating UTF-8 string interner carved from an [`Arena`].
pub struct StringInterner<'a, S = FastBuildHasher> {
    bytes: FixedVec<'a, u8>,
    spans: FixedVec<'a, Span>,
    buckets: &'a mut [u32],
    hasher: S,
}

impl<S> fmt::Debug for StringInterner<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StringInterner")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .field("bytes_used", &self.bytes_used())
            .field("bytes_capacity", &self.bytes_capacity())
            .finish()
    }
}

impl<'a> StringInterner<'a, FastBuildHasher> {
    /// Carves a [`StringInterner`] for up to `max_strings` unique strings and `max_bytes` total UTF-8 bytes.
    #[inline]
    pub fn new_in(
        arena: &mut Arena<'a>,
        max_strings: usize,
        max_bytes: usize,
        seed: u64,
    ) -> Result<Self, AllocError> {
        Self::new_in_with_hasher(
            arena,
            max_strings,
            max_bytes,
            FastBuildHasher::with_seed(seed),
        )
    }
}

impl<'a, S> StringInterner<'a, S> {
    /// Carves a [`StringInterner`] using a custom [`BuildHasher`].
    pub fn new_in_with_hasher(
        arena: &mut Arena<'a>,
        max_strings: usize,
        max_bytes: usize,
        hasher: S,
    ) -> Result<Self, AllocError> {
        if max_bytes > u32::MAX as usize {
            return Err(AllocError::LayoutOverflow);
        }

        let num_buckets = bucket_table_len(max_strings)?;
        let bytes = FixedVec::new_in(arena, max_bytes)?;
        let spans = FixedVec::new_in(arena, max_strings)?;
        let buckets = arena.alloc_copied(num_buckets, EMPTY_BUCKET)?;

        Ok(Self {
            bytes,
            spans,
            buckets,
            hasher,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.spans.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.spans.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn bytes_used(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    #[inline]
    pub const fn bytes_capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Resolves `sym` back to its interned `&str`, or `None` if `sym` does not belong to this interner.
    #[must_use]
    #[inline]
    pub fn resolve(&self, sym: Sym) -> Option<&str> {
        let span = self.spans.as_slice().get(sym.to_usize())?;
        let start = span.offset as usize;
        let end = start.checked_add(span.len as usize)?;
        let slice = self.bytes.as_slice().get(start..end)?;
        core::str::from_utf8(slice).ok()
    }

    /// Clears all interned strings.
    #[inline]
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.spans.clear();
        self.buckets.fill(EMPTY_BUCKET);
    }

    /// Iterates over `(Sym, &str)` in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (Sym, &str)> {
        self.spans
            .as_slice()
            .iter()
            .enumerate()
            .filter_map(|(i, span)| {
                #[allow(clippy::cast_possible_truncation)]
                let sym = Sym::from_index(i as u32)?;
                let start = span.offset as usize;
                let end = start + span.len as usize;
                let s = self
                    .bytes
                    .as_slice()
                    .get(start..end)
                    .and_then(|b| core::str::from_utf8(b).ok())?;
                Some((sym, s))
            })
    }
}

impl<S: BuildHasher> StringInterner<'_, S> {
    #[inline]
    fn probe(&self, hash: u64, s: &str) -> Option<(usize, Option<u32>)> {
        if self.buckets.is_empty() {
            return None;
        }

        let mask = self.buckets.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut slot = (hash as usize) & mask;
        let spans = self.spans.as_slice();
        let bytes = self.bytes.as_slice();
        let target = s.as_bytes();

        for _ in 0..self.buckets.len() {
            let idx = *self.buckets.get(slot)?;
            if idx == EMPTY_BUCKET {
                return Some((slot, None));
            }

            if let Some(span) = spans.get(idx as usize)
                && span.hash == hash
                && span.len as usize == target.len()
            {
                let start = span.offset as usize;
                let end = start + span.len as usize;
                if bytes.get(start..end) == Some(target) {
                    return Some((slot, Some(idx)));
                }
            }

            slot = (slot + 1) & mask;
        }

        None
    }

    /// Looks up `s` without inserting it.
    #[must_use]
    #[inline]
    pub fn get(&self, s: &str) -> Option<Sym> {
        let hash = hash_value(&self.hasher, s);
        let (_, Some(idx)) = self.probe(hash, s)? else {
            return None;
        };

        Sym::from_index(idx)
    }

    /// Interns `s`, returning its existing [`Sym`] if present or appending it into the slab.
    ///
    /// Atomic: returns `Err(CapError)` without mutating state if string or byte capacity is full.
    #[allow(clippy::cast_possible_truncation)]
    pub fn intern(&mut self, s: &str) -> Result<Sym, CapError> {
        if self.buckets.is_empty() {
            return Err(CapError);
        }

        let hash = hash_value(&self.hasher, s);
        let (slot, found) = self.probe(hash, s).ok_or(CapError)?;
        if let Some(idx) = found {
            return Sym::from_index(idx).ok_or(CapError);
        }

        if self.spans.is_full() || s.len() > self.bytes.remaining() {
            return Err(CapError);
        }

        let offset = self.bytes.len() as u32;
        let len = u32::try_from(s.len()).map_err(|_| CapError)?;
        let new_idx = self.spans.len() as u32;
        let sym = Sym::from_index(new_idx).ok_or(CapError)?;

        let _ = self.bytes.try_extend_copied(s.as_bytes())?;
        let pushed = self.spans.try_push(Span { offset, len, hash }).is_ok();
        invariant!(pushed);
        if let Some(b) = self.buckets.get_mut(slot) {
            *b = new_idx;
        }

        Ok(sym)
    }
}
