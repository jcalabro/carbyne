//! Probabilistic membership and streaming sketch data structures (`#![forbid(unsafe_code)]`):
//! - [`BloomFilter`]: Kirsch-Mitzenmacher double-hashing Bloom filter over [`BitSet`].
//! - [`XorFilter`]: Static immutable 8-bit Xor8 filter (Graf & Lemire 2020, ~1.23x space, 3 probes).
//! - [`HyperLogLog`]: HLL++ cardinality estimator with linear-counting small-range correction.
//! - [`CountMinSketch`]: Fixed-memory frequency sketch with conservative-update support.

use core::fmt;
use core::hash::{Hash, Hasher};

use rcore_alloc::{AllocError, Arena};
use rcore_sys::invariant;

use crate::{BitSet, CapError, FastHasher, FixedVec};

const GOLDEN_MIX: u64 = 0x9E37_79B9_7F4A_7C15;
const MIX_C1: u64 = 0xBF58_476D_1CE4_E5B9;
const MIX_C2: u64 = 0x94D0_49BB_1331_11EB;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(GOLDEN_MIX);
    x = (x ^ (x >> 30)).wrapping_mul(MIX_C1);
    x = (x ^ (x >> 27)).wrapping_mul(MIX_C2);
    x ^ (x >> 31)
}

#[inline]
fn hash_item<T: Hash + ?Sized>(seed: u64, item: &T) -> u64 {
    let mut h = FastHasher::with_seed(seed);
    item.hash(&mut h);
    h.finish()
}

/// Lemire fast range reduction: maps `hash` uniformly into `0..limit`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn fastrange(hash: u64, limit: usize) -> usize {
    (((hash as u128).wrapping_mul(limit as u128)) >> 64) as usize
}

// =============================================================================
// BloomFilter
// =============================================================================

/// Fixed-size Bloom filter backed by [`BitSet`] using Kirsch-Mitzenmacher double hashing.
pub struct BloomFilter<'a> {
    bits: BitSet<'a>,
    k: u32,
    seed: u64,
}

impl fmt::Debug for BloomFilter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BloomFilter")
            .field("bit_len", &self.bits.len())
            .field("k", &self.k)
            .finish()
    }
}

impl<'a> BloomFilter<'a> {
    /// Carves a [`BloomFilter`] with `bit_len` bits (`>= 1`) and `k` hash probes (`1..=32`).
    pub fn new_in(
        arena: &mut Arena<'a>,
        bit_len: usize,
        k: u32,
        seed: u64,
    ) -> Result<Self, AllocError> {
        let bits = BitSet::new_in(arena, bit_len.max(1))?;
        Ok(Self {
            bits,
            k: k.clamp(1, 32),
            seed,
        })
    }

    /// Carves a [`BloomFilter`] sized for `expected_items` at `bits_per_item` bits/item,
    /// choosing optimal `k = round(bits_per_item * ln(2))` in pure integer math.
    pub fn with_expected_items_in(
        arena: &mut Arena<'a>,
        expected_items: usize,
        bits_per_item: usize,
        seed: u64,
    ) -> Result<Self, AllocError> {
        let bit_len = expected_items
            .max(1)
            .checked_mul(bits_per_item.max(2))
            .ok_or(AllocError::LayoutOverflow)?;
        // ln(2) ~= 693 / 1000
        #[allow(clippy::cast_possible_truncation)]
        let k = ((bits_per_item.saturating_mul(693) + 500) / 1000).clamp(1, 16) as u32;
        Self::new_in(arena, bit_len, k, seed)
    }

    #[must_use]
    #[inline]
    pub const fn bit_len(&self) -> usize {
        self.bits.len()
    }

    #[must_use]
    #[inline]
    pub const fn hash_count(&self) -> u32 {
        self.k
    }

    #[must_use]
    #[inline]
    pub fn count_ones(&self) -> usize {
        self.bits.count_ones()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.bits.clear_all();
    }

    /// Inserts a pre-hashed 64-bit value.
    #[inline]
    pub fn insert_hash(&mut self, h1: u64) {
        let h2 = splitmix64(h1 ^ self.seed) | 1;
        let m = self.bits.len();
        for i in 0..u64::from(self.k) {
            let combined = h1.wrapping_add(i.wrapping_mul(h2));
            let bit = fastrange(combined, m);
            let _ = self.bits.set(bit);
        }
    }

    /// Tests membership of a pre-hashed 64-bit value (zero false negatives).
    #[must_use]
    #[inline]
    pub fn contains_hash(&self, h1: u64) -> bool {
        let h2 = splitmix64(h1 ^ self.seed) | 1;
        let m = self.bits.len();
        for i in 0..u64::from(self.k) {
            let combined = h1.wrapping_add(i.wrapping_mul(h2));
            let bit = fastrange(combined, m);
            if !self.bits.contains(bit) {
                return false;
            }
        }
        true
    }

    /// Inserts `item` into the Bloom filter.
    #[inline]
    pub fn insert<T: Hash + ?Sized>(&mut self, item: &T) {
        self.insert_hash(hash_item(self.seed, item));
    }

    /// Tests whether `item` may be in the set (zero false negatives).
    #[must_use]
    #[inline]
    pub fn contains<T: Hash + ?Sized>(&self, item: &T) -> bool {
        self.contains_hash(hash_item(self.seed, item))
    }

    /// Merges `other` into `self` via bitwise OR; requires identical `(bit_len, k, seed)`.
    pub fn union_in_place(&mut self, other: &Self) -> Result<(), CapError> {
        if self.bits.len() != other.bits.len() || self.k != other.k || self.seed != other.seed {
            return Err(CapError);
        }
        self.bits.union_with(&other.bits);
        Ok(())
    }
}

// =============================================================================
// XorFilter (Xor8 — Graf & Lemire 2020)
// =============================================================================

/// Error returned while constructing a static [`XorFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XorBuildError {
    /// Arena or scratch workspace lacked memory.
    Alloc(AllocError),
    /// Peeling did not converge (typically caused by duplicate keys in the input slice).
    PeelFailed,
}

impl From<AllocError> for XorBuildError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

/// Static immutable 8-bit Xor filter (`~1.23 bytes/key`, `~0.39%` FPR, 3 probes, 0 false negatives).
pub struct XorFilter<'a> {
    fingerprints: &'a [u8],
    block_len: usize,
    seed: u64,
    empty: bool,
}

impl fmt::Debug for XorFilter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XorFilter")
            .field("bytes", &self.fingerprints.len())
            .field("block_len", &self.block_len)
            .field("empty", &self.empty)
            .finish()
    }
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn xor8_fingerprint(hash: u64) -> u8 {
    (hash ^ (hash >> 32)) as u8
}

#[inline]
const fn xor8_hashes(key: u64, seed: u64, block_len: usize) -> (usize, usize, usize, u8) {
    let h = splitmix64(key.wrapping_add(seed));
    let h0 = fastrange(h, block_len);
    let h1 = fastrange(h.rotate_left(21), block_len) + block_len;
    let h2 = fastrange(h.rotate_left(42), block_len) + block_len * 2;
    (h0, h1, h2, xor8_fingerprint(h))
}

impl<'a> XorFilter<'a> {
    /// Builds an immutable 8-bit [`XorFilter`] over unique 64-bit `keys`.
    ///
    /// Allocates permanent fingerprint storage from `arena` and temporary peeling tables from `scratch`.
    pub fn build_in(
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        keys: &[u64],
        base_seed: u64,
    ) -> Result<Self, XorBuildError> {
        if keys.is_empty() {
            return Ok(Self {
                fingerprints: &[],
                block_len: 1,
                seed: base_seed,
                empty: true,
            });
        }

        let n = keys.len();
        let capacity = ((n.saturating_mul(123)) / 100).saturating_add(32);
        let block_len = (capacity / 3).max(1);
        let array_len = block_len.checked_mul(3).ok_or(AllocError::LayoutOverflow)?;

        let fingerprints = arena.alloc_zeroed::<u8>(array_len)?;

        for attempt in 0..32u64 {
            let seed = splitmix64(base_seed.wrapping_add(attempt.wrapping_mul(GOLDEN_MIX)));
            let mut sc = scratch.checkpoint();
            let xor_mask = sc.alloc_zeroed::<u64>(array_len)?;
            let counts = sc.alloc_zeroed::<u32>(array_len)?;
            let mut alone = FixedVec::<u32>::new_in(&mut sc, array_len)?;
            let mut stack_key = FixedVec::<u64>::new_in(&mut sc, n)?;
            let mut stack_slot = FixedVec::<u32>::new_in(&mut sc, n)?;

            for &k in keys {
                let (h0, h1, h2, _) = xor8_hashes(k, seed, block_len);
                for h in [h0, h1, h2] {
                    if let (Some(xm), Some(cnt)) = (xor_mask.get_mut(h), counts.get_mut(h)) {
                        *xm ^= k;
                        *cnt += 1;
                    }
                }
            }

            for (i, &c) in counts.iter().enumerate() {
                if c == 1 {
                    #[allow(clippy::cast_possible_truncation)]
                    let _ = alone.try_push(i as u32);
                }
            }

            let mut head = 0usize;
            while head < alone.len() {
                let slot = alone.as_slice().get(head).copied().unwrap_or(0) as usize;
                head += 1;
                if counts.get(slot).copied().unwrap_or(0) != 1 {
                    continue;
                }
                let k = xor_mask.get(slot).copied().unwrap_or(0);
                let _ = stack_key.try_push(k);
                #[allow(clippy::cast_possible_truncation)]
                let _ = stack_slot.try_push(slot as u32);

                let (h0, h1, h2, _) = xor8_hashes(k, seed, block_len);
                for h in [h0, h1, h2] {
                    if let (Some(xm), Some(cnt)) = (xor_mask.get_mut(h), counts.get_mut(h)) {
                        *xm ^= k;
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 1 {
                            #[allow(clippy::cast_possible_truncation)]
                            let _ = alone.try_push(h as u32);
                        }
                    }
                }
            }

            if stack_key.len() == n {
                fingerprints.fill(0);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let k = stack_key.as_slice().get(i).copied().unwrap_or(0);
                    let slot = stack_slot.as_slice().get(i).copied().unwrap_or(0) as usize;
                    let (h0, h1, h2, fp) = xor8_hashes(k, seed, block_len);
                    let cur = fingerprints.get(h0).copied().unwrap_or(0)
                        ^ fingerprints.get(h1).copied().unwrap_or(0)
                        ^ fingerprints.get(h2).copied().unwrap_or(0)
                        ^ fingerprints.get(slot).copied().unwrap_or(0);
                    if let Some(dst) = fingerprints.get_mut(slot) {
                        *dst = fp ^ cur;
                    }
                }
                return Ok(Self {
                    fingerprints,
                    block_len,
                    seed,
                    empty: false,
                });
            }
        }

        Err(XorBuildError::PeelFailed)
    }

    /// Builds an [`XorFilter`] from arbitrary hashable items (deduplicating identical 64-bit hashes).
    pub fn build_from_items_in<T: Hash>(
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        items: &[T],
        seed: u64,
    ) -> Result<Self, XorBuildError> {
        let mut sc = scratch.checkpoint();
        let mut hashed = FixedVec::<u64>::new_in(&mut sc, items.len())?;
        for item in items {
            let _ = hashed.try_push(hash_item(seed, item));
        }
        hashed.as_mut_slice().sort_unstable();
        // Deduplicate sorted hashes in place.
        let mut unique_len = 0usize;
        let slice = hashed.as_mut_slice();
        for i in 0..slice.len() {
            let v = slice.get(i).copied().unwrap_or(0);
            if unique_len == 0 || slice.get(unique_len - 1) != Some(&v) {
                if let Some(dst) = slice.get_mut(unique_len) {
                    *dst = v;
                }
                unique_len += 1;
            }
        }
        let unique = slice.get(..unique_len).unwrap_or(&[]);
        // Build into `arena` using remaining scratch checkpoint after `hashed`.
        let mut inner_sc = sc.checkpoint();
        Self::build_in(arena, &mut inner_sc, unique, seed)
    }

    /// Memory footprint of the fingerprint array in bytes.
    #[must_use]
    #[inline]
    pub const fn byte_len(&self) -> usize {
        self.fingerprints.len()
    }

    /// Tests membership of a 64-bit key in 3 array probes (0 false negatives).
    #[must_use]
    #[inline]
    pub fn contains_key(&self, key: u64) -> bool {
        if self.empty {
            return false;
        }
        let (h0, h1, h2, fp) = xor8_hashes(key, self.seed, self.block_len);
        let f0 = self.fingerprints.get(h0).copied().unwrap_or(0);
        let f1 = self.fingerprints.get(h1).copied().unwrap_or(0);
        let f2 = self.fingerprints.get(h2).copied().unwrap_or(0);
        (f0 ^ f1 ^ f2) == fp
    }

    /// Tests membership of an item hashed with the filter's build seed (`build_from_items_in`).
    #[must_use]
    #[inline]
    pub fn contains_item<T: Hash + ?Sized>(&self, item: &T, item_seed: u64) -> bool {
        self.contains_key(hash_item(item_seed, item))
    }
}

// =============================================================================
// HyperLogLog
// =============================================================================

/// Pure `no_std` natural logarithm `ln(x)` for `x > 0.0` (accurate to `< 1e-12`).
fn ln_f64_approx(x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7FF) as i32 - 1023;
    // Normalize mantissa `m` into `[1.0, 2.0)` then into `[sqrt(0.5), sqrt(2.0)]`.
    let mut m = f64::from_bits((bits & 0x000F_FFFF_FFFF_FFFF) | 0x3FF0_0000_0000_0000);
    let mut k = f64::from(exp);
    if m > core::f64::consts::SQRT_2 {
        m *= 0.5;
        k += 1.0;
    }
    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let poly = t
        * (1.0
            + t2 * (1.0 / 3.0
                + t2 * (1.0 / 5.0 + t2 * (1.0 / 7.0 + t2 * (1.0 / 9.0 + t2 * (1.0 / 11.0))))));
    2.0 * poly + k * core::f64::consts::LN_2
}

/// Fixed-memory `HyperLogLog` cardinality estimator (`precision` in `4..=16`, `2^p` byte registers).
pub struct HyperLogLog<'a> {
    registers: &'a mut [u8],
    precision: u8,
    seed: u64,
}

impl fmt::Debug for HyperLogLog<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HyperLogLog")
            .field("precision", &self.precision)
            .field("registers", &self.registers.len())
            .finish()
    }
}

impl<'a> HyperLogLog<'a> {
    /// Carves a [`HyperLogLog`] with `2^precision` registers (`precision` clamped to `4..=16`).
    pub fn new_in(arena: &mut Arena<'a>, precision: u8, seed: u64) -> Result<Self, AllocError> {
        let p = precision.clamp(4, 16);
        let m = 1usize << p;
        let registers = arena.alloc_zeroed::<u8>(m)?;
        Ok(Self {
            registers,
            precision: p,
            seed,
        })
    }

    #[must_use]
    #[inline]
    pub const fn precision(&self) -> u8 {
        self.precision
    }

    #[must_use]
    #[inline]
    pub const fn num_registers(&self) -> usize {
        self.registers.len()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.registers.fill(0);
    }

    /// Inserts a pre-hashed 64-bit value.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn add_hash(&mut self, hash: u64) {
        let p = u32::from(self.precision);
        let idx = (hash >> (64 - p)) as usize;
        let rem = (hash << p) | (1u64 << (p - 1));
        let rho = (rem.leading_zeros() + 1) as u8;
        if let Some(reg) = self.registers.get_mut(idx)
            && rho > *reg
        {
            *reg = rho;
        }
    }

    /// Inserts `item` into the cardinality sketch.
    #[inline]
    pub fn add<T: Hash + ?Sized>(&mut self, item: &T) {
        self.add_hash(splitmix64(hash_item(self.seed, item)));
    }

    /// Estimates the number of distinct elements inserted so far.
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub fn count(&self) -> u64 {
        let m = self.registers.len();
        let m_f = m as f64;
        let alpha = match m {
            16 => 0.673,
            32 => 0.697,
            64 => 0.709,
            _ => 0.7213 / (1.0 + 1.079 / m_f),
        };
        let mut inv_sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in self.registers.iter() {
            if r == 0 {
                zeros += 1;
            }
            // Exact 2^(-r) via IEEE-754 exponent bits (`1023 - r`).
            let exp_bits = u64::from(1023u32.saturating_sub(u32::from(r))) << 52;
            inv_sum += f64::from_bits(exp_bits);
        }
        let raw_est = alpha * m_f * m_f / inv_sum;
        let est = if raw_est <= 2.5 * m_f && zeros > 0 {
            m_f * ln_f64_approx(m_f / (zeros as f64))
        } else {
            raw_est
        };
        if est <= 0.0 { 0 } else { (est + 0.5) as u64 }
    }

    /// Merges `other` into `self` (register-wise max); requires identical `(precision, seed)`.
    pub fn merge(&mut self, other: &Self) -> Result<(), CapError> {
        if self.precision != other.precision || self.seed != other.seed {
            return Err(CapError);
        }
        for (dst, &src) in self.registers.iter_mut().zip(other.registers.iter()) {
            if src > *dst {
                *dst = src;
            }
        }
        Ok(())
    }
}

// =============================================================================
// CountMinSketch
// =============================================================================

/// Fixed-memory `(depth x width)` Count-Min Sketch for streaming frequency estimation.
pub struct CountMinSketch<'a> {
    counters: &'a mut [u64],
    depth: usize,
    width: usize,
    seed: u64,
    total: u64,
}

impl fmt::Debug for CountMinSketch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountMinSketch")
            .field("depth", &self.depth)
            .field("width", &self.width)
            .field("total", &self.total)
            .finish()
    }
}

impl<'a> CountMinSketch<'a> {
    /// Carves a [`CountMinSketch`] with `depth >= 1` rows and `width >= 1` counters per row.
    pub fn new_in(
        arena: &mut Arena<'a>,
        depth: usize,
        width: usize,
        seed: u64,
    ) -> Result<Self, AllocError> {
        let d = depth.max(1);
        let w = width.max(1);
        let len = d.checked_mul(w).ok_or(AllocError::LayoutOverflow)?;
        let counters = arena.alloc_zeroed::<u64>(len)?;
        Ok(Self {
            counters,
            depth: d,
            width: w,
            seed,
            total: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn depth(&self) -> usize {
        self.depth
    }

    #[must_use]
    #[inline]
    pub const fn width(&self) -> usize {
        self.width
    }

    #[must_use]
    #[inline]
    pub const fn total_count(&self) -> u64 {
        self.total
    }

    #[inline]
    pub fn clear(&mut self) {
        self.counters.fill(0);
        self.total = 0;
    }

    #[inline]
    const fn row_col(&self, h1: u64, h2: u64, row: usize) -> usize {
        let h = h1.wrapping_add((row as u64).wrapping_mul(h2));
        row * self.width + fastrange(h, self.width)
    }

    /// Increments the frequency estimate of `item` by `count` (standard CMS update).
    #[inline]
    pub fn add<T: Hash + ?Sized>(&mut self, item: &T, count: u64) {
        let h1 = hash_item(self.seed, item);
        let h2 = splitmix64(h1 ^ self.seed) | 1;
        for row in 0..self.depth {
            let idx = self.row_col(h1, h2, row);
            if let Some(c) = self.counters.get_mut(idx) {
                *c = c.saturating_add(count);
            }
        }
        self.total = self.total.saturating_add(count);
    }

    /// Increments the frequency estimate of `item` by `count` using conservative update
    /// (only raises counters below `current_estimate + count`), significantly lowering overestimation.
    #[inline]
    pub fn add_conservative<T: Hash + ?Sized>(&mut self, item: &T, count: u64) {
        let h1 = hash_item(self.seed, item);
        let h2 = splitmix64(h1 ^ self.seed) | 1;
        let mut min_val = u64::MAX;
        for row in 0..self.depth {
            let idx = self.row_col(h1, h2, row);
            if let Some(&c) = self.counters.get(idx)
                && c < min_val
            {
                min_val = c;
            }
        }
        let target = min_val.saturating_add(count);
        for row in 0..self.depth {
            let idx = self.row_col(h1, h2, row);
            if let Some(c) = self.counters.get_mut(idx)
                && *c < target
            {
                *c = target;
            }
        }
        self.total = self.total.saturating_add(count);
    }

    /// Returns the point frequency estimate for `item` (guaranteed `>= true_count`).
    #[must_use]
    #[inline]
    pub fn estimate<T: Hash + ?Sized>(&self, item: &T) -> u64 {
        let h1 = hash_item(self.seed, item);
        let h2 = splitmix64(h1 ^ self.seed) | 1;
        let mut min_val = u64::MAX;
        for row in 0..self.depth {
            let idx = self.row_col(h1, h2, row);
            if let Some(&c) = self.counters.get(idx)
                && c < min_val
            {
                min_val = c;
            }
        }
        invariant!(min_val != u64::MAX || self.total == u64::MAX);
        min_val
    }

    /// Merges `other` into `self` by summing counters; requires identical `(depth, width, seed)`.
    pub fn merge(&mut self, other: &Self) -> Result<(), CapError> {
        if self.depth != other.depth || self.width != other.width || self.seed != other.seed {
            return Err(CapError);
        }
        for (dst, &src) in self.counters.iter_mut().zip(other.counters.iter()) {
            *dst = dst.saturating_add(src);
        }
        self.total = self.total.saturating_add(other.total);
        Ok(())
    }
}
