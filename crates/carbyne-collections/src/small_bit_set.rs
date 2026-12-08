//! Stack-resident fixed-width bitset (`64 * WORDS` bits, `const`-friendly, `#![forbid(unsafe_code)]`).

use core::iter::FusedIterator;

use crate::CapError;

/// Stack-resident fixed bitset of `64 * WORDS` bits with `const` construction and set algebra.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SmallBitSet<const WORDS: usize> {
    words: [u64; WORDS],
}

impl<const WORDS: usize> Default for SmallBitSet<WORDS> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize> SmallBitSet<WORDS> {
    /// Total number of addressable bits (`0..Self::BITS`).
    pub const BITS: usize = WORDS * 64;

    /// Empty bitset (all zeros).
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self { words: [0; WORDS] }
    }

    /// Full bitset (all ones).
    #[must_use]
    #[inline]
    pub const fn full() -> Self {
        Self {
            words: [u64::MAX; WORDS],
        }
    }

    /// Wraps raw `u64` words directly.
    #[must_use]
    #[inline]
    pub const fn from_words(words: [u64; WORDS]) -> Self {
        Self { words }
    }

    /// Underlying `u64` word array.
    #[must_use]
    #[inline]
    pub const fn as_words(&self) -> &[u64; WORDS] {
        &self.words
    }

    /// Returns `true` if `bit` is set (`false` if `bit >= Self::BITS`).
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn test(&self, bit: usize) -> bool {
        let word = bit >> 6;
        if word >= WORDS {
            return false;
        }

        (self.words[word] & (1u64 << (bit & 63))) != 0
    }

    /// Sets `bit` to `1`, returning `Ok(previous_state)` or `Err(CapError)` if `bit >= Self::BITS`.
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn try_set(&mut self, bit: usize) -> Result<bool, CapError> {
        let word = bit >> 6;
        if word >= WORDS {
            return Err(CapError);
        }

        let mask = 1u64 << (bit & 63);
        let prev = (self.words[word] & mask) != 0;
        self.words[word] |= mask;
        Ok(prev)
    }

    /// Clears `bit` to `0`, returning `Ok(previous_state)` or `Err(CapError)` if `bit >= Self::BITS`.
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn try_clear(&mut self, bit: usize) -> Result<bool, CapError> {
        let word = bit >> 6;
        if word >= WORDS {
            return Err(CapError);
        }

        let mask = 1u64 << (bit & 63);
        let prev = (self.words[word] & mask) != 0;
        self.words[word] &= !mask;
        Ok(prev)
    }

    /// Toggles `bit`, returning `Ok(new_state)` or `Err(CapError)` if `bit >= Self::BITS`.
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn try_toggle(&mut self, bit: usize) -> Result<bool, CapError> {
        let word = bit >> 6;
        if word >= WORDS {
            return Err(CapError);
        }

        let mask = 1u64 << (bit & 63);
        self.words[word] ^= mask;
        Ok((self.words[word] & mask) != 0)
    }

    /// Assigns `bit` to `value`, returning `Err(CapError)` if `bit >= Self::BITS`.
    #[inline]
    pub const fn try_assign(&mut self, bit: usize, value: bool) -> Result<bool, CapError> {
        if value {
            self.try_set(bit)
        } else {
            self.try_clear(bit)
        }
    }

    /// Clears all bits to `0`.
    #[inline]
    pub const fn clear_all(&mut self) {
        self.words = [0; WORDS];
    }

    /// Returns `true` if no bits are set.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn is_empty(&self) -> bool {
        let mut i = 0usize;
        while i < WORDS {
            if self.words[i] != 0 {
                return false;
            }

            i += 1;
        }

        true
    }

    /// Total number of `1` bits.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn count_ones(&self) -> usize {
        let mut total = 0usize;
        let mut i = 0usize;
        while i < WORDS {
            total += self.words[i].count_ones() as usize;
            i += 1;
        }

        total
    }

    /// Total number of `0` bits.
    #[must_use]
    #[inline]
    pub const fn count_zeros(&self) -> usize {
        Self::BITS - self.count_ones()
    }

    /// Index of the lowest set bit, or `None` if empty.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn first_one(&self) -> Option<usize> {
        let mut i = 0usize;
        while i < WORDS {
            let w = self.words[i];
            if w != 0 {
                return Some((i << 6) + (w.trailing_zeros() as usize));
            }

            i += 1;
        }

        None
    }

    /// Index of the lowest unset bit, or `None` if full.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn first_zero(&self) -> Option<usize> {
        let mut i = 0usize;
        while i < WORDS {
            let inv = !self.words[i];
            if inv != 0 {
                return Some((i << 6) + (inv.trailing_zeros() as usize));
            }

            i += 1;
        }

        None
    }

    /// Index of the highest set bit, or `None` if empty.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn last_one(&self) -> Option<usize> {
        let mut i = WORDS;
        while i > 0 {
            i -= 1;
            let w = self.words[i];
            if w != 0 {
                return Some((i << 6) + (63 - w.leading_zeros() as usize));
            }
        }

        None
    }

    /// Bitwise OR (`self | other`).
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn union(self, other: Self) -> Self {
        let mut out = [0u64; WORDS];
        let mut i = 0usize;
        while i < WORDS {
            out[i] = self.words[i] | other.words[i];
            i += 1;
        }

        Self { words: out }
    }

    /// Bitwise AND (`self & other`).
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn intersection(self, other: Self) -> Self {
        let mut out = [0u64; WORDS];
        let mut i = 0usize;
        while i < WORDS {
            out[i] = self.words[i] & other.words[i];
            i += 1;
        }

        Self { words: out }
    }

    /// Bitwise difference (`self & !other`).
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn difference(self, other: Self) -> Self {
        let mut out = [0u64; WORDS];
        let mut i = 0usize;
        while i < WORDS {
            out[i] = self.words[i] & !other.words[i];
            i += 1;
        }

        Self { words: out }
    }

    /// Bitwise XOR (`self ^ other`).
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn symmetric_difference(self, other: Self) -> Self {
        let mut out = [0u64; WORDS];
        let mut i = 0usize;
        while i < WORDS {
            out[i] = self.words[i] ^ other.words[i];
            i += 1;
        }

        Self { words: out }
    }

    /// Bitwise NOT (`!self`).
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn complement(self) -> Self {
        let mut out = [0u64; WORDS];
        let mut i = 0usize;
        while i < WORDS {
            out[i] = !self.words[i];
            i += 1;
        }

        Self { words: out }
    }

    /// Returns `true` if every bit set in `self` is also set in `other`.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn is_subset(&self, other: &Self) -> bool {
        let mut i = 0usize;
        while i < WORDS {
            if (self.words[i] & !other.words[i]) != 0 {
                return false;
            }

            i += 1;
        }

        true
    }

    /// Returns `true` if `self` and `other` share no set bits.
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub const fn is_disjoint(&self, other: &Self) -> bool {
        let mut i = 0usize;
        while i < WORDS {
            if (self.words[i] & other.words[i]) != 0 {
                return false;
            }

            i += 1;
        }

        true
    }

    /// Iterates over all set bit indices in ascending order.
    #[must_use]
    #[inline]
    pub const fn iter_ones(self) -> SmallBitSetOnesIter<WORDS> {
        SmallBitSetOnesIter {
            words: self.words,
            word_idx: 0,
        }
    }
}

/// Ascending iterator over set bit indices of a [`SmallBitSet`].
#[derive(Debug, Clone)]
pub struct SmallBitSetOnesIter<const WORDS: usize> {
    words: [u64; WORDS],
    word_idx: usize,
}

impl<const WORDS: usize> Iterator for SmallBitSetOnesIter<WORDS> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        while let Some(w) = self.words.get_mut(self.word_idx) {
            if *w != 0 {
                let tz = w.trailing_zeros() as usize;
                *w &= *w - 1;
                return Some((self.word_idx << 6) + tz);
            }

            self.word_idx += 1;
        }

        None
    }
}

impl<const WORDS: usize> FusedIterator for SmallBitSetOnesIter<WORDS> {}
