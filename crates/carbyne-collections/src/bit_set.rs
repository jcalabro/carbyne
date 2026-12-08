use core::fmt;
use core::iter::FusedIterator;

use carbyne_alloc::{AllocError, Arena};

use super::CapError;

/// Fixed-size bitset backed by `&'a mut [u64]` with 64-bit word scanning and zero `unsafe` code.
///
/// Unused high bits in the final word (when `bit_len % 64 != 0`) are always kept `0`, so
/// `count_ones`, `is_empty`, and `iter_ones` require zero tail masking.
pub struct BitSet<'a> {
    words: &'a mut [u64],
    bit_len: usize,
}

impl fmt::Debug for BitSet<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitSet")
            .field("bit_len", &self.bit_len)
            .field("ones", &self.count_ones())
            .finish()
    }
}

impl<'a> BitSet<'a> {
    /// Carves a zero-initialized `BitSet` of `bit_len` bits from `arena` (`O(1)` on virgin arenas).
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, bit_len: usize) -> Result<Self, AllocError> {
        let word_count = bit_len.div_ceil(64);
        let words = arena.alloc_zeroed::<u64>(word_count)?;
        Ok(Self { words, bit_len })
    }

    /// Wraps caller-provided storage, clearing all words and slicing to the exact word count.
    /// Returns `None` if `words.len() < bit_len.div_ceil(64)`.
    #[must_use]
    #[inline]
    pub fn from_words_cleared(words: &'a mut [u64], bit_len: usize) -> Option<Self> {
        let word_count = bit_len.div_ceil(64);
        let used = words.get_mut(..word_count)?;
        used.fill(0);

        Some(Self {
            words: used,
            bit_len,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.bit_len
    }

    #[must_use]
    #[inline]
    pub const fn word_len(&self) -> usize {
        self.words.len()
    }

    #[must_use]
    #[inline]
    pub const fn as_words(&self) -> &[u64] {
        self.words
    }

    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    #[must_use]
    #[inline]
    pub fn count_ones(&self) -> usize {
        let mut total = 0usize;
        for &w in self.words.iter() {
            total = total.wrapping_add(w.count_ones() as usize);
        }

        total
    }

    #[must_use]
    #[inline]
    pub fn count_zeros(&self) -> usize {
        self.bit_len.wrapping_sub(self.count_ones())
    }

    #[must_use]
    #[inline]
    pub fn is_full(&self) -> bool {
        self.count_ones() == self.bit_len
    }

    #[must_use]
    #[inline]
    pub fn contains(&self, bit: usize) -> bool {
        if bit >= self.bit_len {
            return false;
        }

        let Some(&w) = self.words.get(bit >> 6) else {
            return false;
        };

        (w & (1u64 << (bit & 63))) != 0
    }

    /// Sets `bit`, returning `Ok(previous_state)` or `Err(CapError)` if `bit >= bit_len`.
    #[inline]
    pub fn try_set(&mut self, bit: usize) -> Result<bool, CapError> {
        if bit >= self.bit_len {
            return Err(CapError);
        }

        let Some(w) = self.words.get_mut(bit >> 6) else {
            return Err(CapError);
        };

        let mask = 1u64 << (bit & 63);
        let prev = (*w & mask) != 0;
        *w |= mask;
        Ok(prev)
    }

    /// Sets `bit` if in bounds, returning its previous state (`false` if out of bounds).
    #[inline]
    pub fn set(&mut self, bit: usize) -> bool {
        self.try_set(bit).unwrap_or(false)
    }

    /// Clears `bit`, returning its previous state (`false` if out of bounds).
    #[inline]
    pub fn clear_bit(&mut self, bit: usize) -> bool {
        if bit >= self.bit_len {
            return false;
        }

        let Some(w) = self.words.get_mut(bit >> 6) else {
            return false;
        };

        let mask = 1u64 << (bit & 63);
        let prev = (*w & mask) != 0;
        *w &= !mask;
        prev
    }

    /// Clears all bits to `0`.
    #[inline]
    pub fn clear_all(&mut self) {
        self.words.fill(0);
    }

    /// Sets all `0..bit_len` bits to `1`, preserving the zeroed unused tail invariant.
    #[inline]
    pub fn fill_all(&mut self) {
        self.words.fill(u64::MAX);
        self.mask_tail();
    }

    /// Returns the index of the lowest set bit, or `None`.
    #[must_use]
    #[inline]
    pub fn first_one(&self) -> Option<usize> {
        for (wi, &w) in self.words.iter().enumerate() {
            if w != 0 {
                return Some((wi << 6).wrapping_add(w.trailing_zeros() as usize));
            }
        }

        None
    }

    /// Returns the index of the lowest unset bit within `0..bit_len`, or `None`.
    #[must_use]
    #[inline]
    pub fn first_zero(&self) -> Option<usize> {
        let last_wi = self.words.len().checked_sub(1)?;
        for (wi, &w) in self.words.iter().enumerate() {
            let valid_mask = if wi == last_wi {
                self.tail_valid_mask()
            } else {
                u64::MAX
            };

            let inv = !w & valid_mask;
            if inv != 0 {
                return Some((wi << 6).wrapping_add(inv.trailing_zeros() as usize));
            }
        }

        None
    }

    /// Batch-claims up to `out.len()` lowest unset bits (`0` -> `1`), writing their indices into
    /// `out` and returning the count claimed. Scans 64 bits per word with one store per word.
    #[inline]
    pub fn claim_next_zeros(&mut self, out: &mut [u32]) -> usize {
        if out.is_empty() || self.bit_len == 0 {
            return 0;
        }

        let Some(last_wi) = self.words.len().checked_sub(1) else {
            return 0;
        };

        let tail_mask = self.tail_valid_mask();
        let mut claimed = 0usize;

        for (wi, word_ref) in self.words.iter_mut().enumerate() {
            let base = wi << 6;
            // `base` is a multiple of 64, so any `u32` value has low 6 bits `0` (`<= u32::MAX - 63`).
            let Ok(base_u32) = u32::try_from(base) else {
                break;
            };

            let w = *word_ref;
            let valid_mask = if wi == last_wi { tail_mask } else { u64::MAX };
            let mut inv = !w & valid_mask;
            if inv == 0 {
                continue;
            }

            let Some(rem_out) = out.get_mut(claimed..) else {
                break;
            };

            // Fast path: completely free full 64-bit word with >= 64 output slots.
            if inv == u64::MAX
                && let Some(chunk) = rem_out.get_mut(..64)
            {
                for (i, slot) in chunk.iter_mut().enumerate() {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        *slot = base_u32 | (i as u32);
                    }
                }

                *word_ref = u64::MAX;
                claimed = claimed.wrapping_add(64);
                if claimed == out.len() {
                    break;
                }

                continue;
            }

            let mut set_mask = 0u64;
            let mut take = 0usize;
            for slot in rem_out.iter_mut() {
                if inv == 0 {
                    break;
                }

                let tz = inv.trailing_zeros();
                *slot = base_u32 | tz;
                set_mask |= 1u64 << tz;
                inv &= inv - 1;
                take = take.wrapping_add(1);
            }

            *word_ref = w | set_mask;
            claimed = claimed.wrapping_add(take);
            if claimed == out.len() {
                break;
            }
        }

        claimed
    }

    /// Batch-releases a slice of bit indices (clearing each in-bounds bit to `0`), coalescing
    /// same-word IDs 4-at-a-time into a single memory update per word.
    #[inline]
    pub fn release_batch(&mut self, ids: &[u32]) {
        let bit_len = self.bit_len;
        let full_words = bit_len >> 6;
        let mut cur_wi = usize::MAX;
        let mut clear_mask = 0u64;

        let (chunks, rem) = ids.as_chunks::<4>();
        for &[id0, id1, id2, id3] in chunks {
            let w0 = (id0 >> 6) as usize;
            if ((id0 ^ id1) | (id2 ^ id3) | (id0 ^ id2)) < 64 && w0 < full_words {
                let m = (1u64 << (id0 & 63))
                    | (1u64 << (id1 & 63))
                    | (1u64 << (id2 & 63))
                    | (1u64 << (id3 & 63));
                if w0 == cur_wi {
                    clear_mask |= m;
                } else {
                    if clear_mask != 0
                        && let Some(w) = self.words.get_mut(cur_wi)
                    {
                        *w &= !clear_mask;
                    }

                    cur_wi = w0;
                    clear_mask = m;
                }
            } else {
                for id in [id0, id1, id2, id3] {
                    let bit = id as usize;
                    if bit >= bit_len {
                        continue;
                    }

                    let wi = bit >> 6;
                    let mask = 1u64 << (bit & 63);
                    if wi == cur_wi {
                        clear_mask |= mask;
                    } else {
                        if clear_mask != 0
                            && let Some(w) = self.words.get_mut(cur_wi)
                        {
                            *w &= !clear_mask;
                        }

                        cur_wi = wi;
                        clear_mask = mask;
                    }
                }
            }
        }

        for &id in rem {
            let bit = id as usize;
            if bit >= bit_len {
                continue;
            }

            let wi = bit >> 6;
            let mask = 1u64 << (bit & 63);
            if wi == cur_wi {
                clear_mask |= mask;
            } else {
                if clear_mask != 0
                    && let Some(w) = self.words.get_mut(cur_wi)
                {
                    *w &= !clear_mask;
                }

                cur_wi = wi;
                clear_mask = mask;
            }
        }

        if clear_mask != 0
            && let Some(w) = self.words.get_mut(cur_wi)
        {
            *w &= !clear_mask;
        }
    }

    /// In-place bitwise OR with `other` (over the shared prefix of words).
    #[inline]
    pub fn union_with(&mut self, other: &Self) {
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst |= src;
        }

        self.mask_tail();
    }

    /// In-place bitwise AND with `other`. Bits beyond `other.len()` are cleared.
    #[inline]
    pub fn intersect_with(&mut self, other: &Self) {
        let shared = self.words.len().min(other.words.len());
        if let (Some(dst), Some(src)) = (self.words.get_mut(..shared), other.words.get(..shared)) {
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d &= s;
            }
        }

        if let Some(rest) = self.words.get_mut(shared..) {
            rest.fill(0);
        }
    }

    /// In-place bitwise difference (`self &= !other`).
    #[inline]
    pub fn difference_with(&mut self, other: &Self) {
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst &= !src;
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter_ones(&self) -> BitSetOnesIter<'_> {
        BitSetOnesIter {
            words: self.words,
            word_idx: 0,
            current: 0,
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter_zeros(&self) -> BitSetZerosIter<'_> {
        BitSetZerosIter {
            words: self.words,
            word_idx: 0,
            current: 0,
            tail_mask: self.tail_valid_mask(),
        }
    }

    #[inline]
    const fn tail_valid_mask(&self) -> u64 {
        let rem = self.bit_len & 63;
        if rem == 0 {
            u64::MAX
        } else {
            (1u64 << rem) - 1
        }
    }

    #[inline]
    const fn mask_tail(&mut self) {
        let mask = self.tail_valid_mask();
        if let Some(last) = self.words.last_mut() {
            *last &= mask;
        }
    }
}

impl PartialEq for BitSet<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.bit_len == other.bit_len && self.words == other.words
    }
}

impl Eq for BitSet<'_> {}

/// Word-at-a-time iterator over set bit indices in ascending order.
#[derive(Debug, Clone)]
pub struct BitSetOnesIter<'a> {
    words: &'a [u64],
    word_idx: usize,
    current: u64,
}

impl Iterator for BitSetOnesIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        while self.current == 0 {
            let &w = self.words.get(self.word_idx)?;
            self.word_idx = self.word_idx.wrapping_add(1);
            self.current = w;
        }

        let tz = self.current.trailing_zeros() as usize;
        self.current &= self.current - 1;
        Some((self.word_idx.wrapping_sub(1) << 6).wrapping_add(tz))
    }
}

impl FusedIterator for BitSetOnesIter<'_> {}

/// Word-at-a-time iterator over unset bit indices in ascending order.
#[derive(Debug, Clone)]
pub struct BitSetZerosIter<'a> {
    words: &'a [u64],
    word_idx: usize,
    current: u64,
    tail_mask: u64,
}

impl Iterator for BitSetZerosIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        while self.current == 0 {
            let &w = self.words.get(self.word_idx)?;
            let next_wi = self.word_idx.wrapping_add(1);
            self.word_idx = next_wi;

            let valid = if next_wi == self.words.len() {
                self.tail_mask
            } else {
                u64::MAX
            };

            self.current = !w & valid;
        }

        let tz = self.current.trailing_zeros() as usize;
        self.current &= self.current - 1;
        Some((self.word_idx.wrapping_sub(1) << 6).wrapping_add(tz))
    }
}

impl FusedIterator for BitSetZerosIter<'_> {}
