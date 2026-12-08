//! Fixed-memory, sub-bucketed, mergeable High Dynamic Range histogram ([`HdrHist`]).
//!
//! Uses Gil Tene's logarithmic bucket + linear sub-bucket layout:
//! - `O(1)` integer-only recording (`leading_zeros` + shift, zero floats on the hot path).
//! - Exact merge across shards (`O(buckets)`).
//! - Configurable `sig_figs` in `1..=3` (`1` = ~6.25%, `2` = ~0.78%, `3` = ~0.10% max error).

use core::fmt;

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::invariant;

/// Error returned by [`HdrHist`] construction, recording, or merging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HistError {
    /// Caller `Arena` lacked space for bucket counters.
    Alloc,

    /// `sig_figs` was outside `1..=3` or `max_value < 2`.
    InvalidConfig,

    /// Recorded value exceeded `max_value`.
    OutOfRange,

    /// Attempted to merge histograms with incompatible `(sig_figs, max_value)` geometry.
    IncompatibleGeometry,
}

impl From<AllocError> for HistError {
    #[inline]
    fn from(_: AllocError) -> Self {
        Self::Alloc
    }
}

impl fmt::Display for HistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Alloc => "arena exhausted allocating HdrHist buckets",
            Self::InvalidConfig => {
                "invalid HdrHist config (sig_figs must be 1..=3, max_value >= 2)"
            }
            Self::OutOfRange => "sample exceeded HdrHist max_value",
            Self::IncompatibleGeometry => "cannot merge HdrHist with different geometry",
        };

        f.write_str(msg)
    }
}

/// Computes `(sub_bucket_half_bits, bucket_count, total_counts_len)` for `(max_value, sig_figs)`.
#[allow(clippy::cast_possible_truncation)]
const fn compute_geometry(max_value: u64, sig_figs: u8) -> Option<(u8, u32, usize)> {
    if sig_figs < 1 || sig_figs > 3 || max_value < 2 {
        return None;
    }

    // `sub_bucket_count = 2 * sub_bucket_half_count`:
    // sig_figs=1 -> half_bits=4 (32 sub-buckets, 16 per octave -> <= 6.25% error)
    // sig_figs=2 -> half_bits=7 (256 sub-buckets, 128 per octave -> <= 0.78% error)
    // sig_figs=3 -> half_bits=10 (2048 sub-buckets, 1024 per octave -> <= 0.098% error)
    let half_bits: u8 = match sig_figs {
        1 => 4,
        2 => 7,
        _ => 10,
    };

    let sub_bits = (half_bits as u32) + 1;
    let highest_bit = max_value.ilog2();
    let bucket_count = if highest_bit < sub_bits {
        1
    } else {
        (highest_bit - sub_bits) + 2
    };

    let half_count = 1usize << half_bits;
    let total = (bucket_count as usize + 1) * half_count;
    Some((half_bits, bucket_count, total))
}

/// Fixed-memory High Dynamic Range histogram carved from a caller [`Arena`].
pub struct HdrHist<'a> {
    counts: &'a mut [u64],
    max_value: u64,
    total_count: u64,
    sum: u128,
    min_value: u64,
    max_recorded: u64,
    sig_figs: u8,
    sub_bucket_half_bits: u8,
    sub_bucket_mask: u64,
    bucket_count: u32,
}

impl fmt::Debug for HdrHist<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HdrHist")
            .field("sig_figs", &self.sig_figs)
            .field("max_value", &self.max_value)
            .field("buckets_len", &self.counts.len())
            .field("total_count", &self.total_count)
            .field("min", &self.min())
            .field("max", &self.max())
            .finish()
    }
}

impl<'a> HdrHist<'a> {
    /// Returns the exact number of `u64` counter slots required for `(max_value, sig_figs)`.
    #[must_use]
    pub const fn required_slots(max_value: u64, sig_figs: u8) -> Option<usize> {
        match compute_geometry(max_value, sig_figs) {
            Some((_, _, total)) => Some(total),
            None => None,
        }
    }

    /// Carves a new [`HdrHist`] from `arena` for values in `0..=max_value` with `sig_figs` in `1..=3`.
    pub fn new_in(arena: &mut Arena<'a>, max_value: u64, sig_figs: u8) -> Result<Self, HistError> {
        let (half_bits, bucket_count, total) =
            compute_geometry(max_value, sig_figs).ok_or(HistError::InvalidConfig)?;
        let counts = arena.alloc_zeroed::<u64>(total)?;
        let sub_bucket_mask = (1u64 << (u32::from(half_bits) + 1)) - 1;
        invariant!(counts.len() == total && sub_bucket_mask >= 31);

        Ok(Self {
            counts,
            max_value,
            total_count: 0,
            sum: 0,
            min_value: u64::MAX,
            max_recorded: 0,
            sig_figs,
            sub_bucket_half_bits: half_bits,
            sub_bucket_mask,
            bucket_count,
        })
    }

    #[must_use]
    #[inline]
    pub const fn sig_figs(&self) -> u8 {
        self.sig_figs
    }

    #[must_use]
    #[inline]
    pub const fn max_value(&self) -> u64 {
        self.max_value
    }

    #[must_use]
    #[inline]
    pub const fn total_count(&self) -> u64 {
        self.total_count
    }

    #[must_use]
    #[inline]
    pub const fn sum(&self) -> u128 {
        self.sum
    }

    #[must_use]
    #[inline]
    pub const fn len_slots(&self) -> usize {
        self.counts.len()
    }

    #[must_use]
    #[inline]
    pub const fn min(&self) -> u64 {
        if self.total_count == 0 {
            0
        } else {
            self.min_value
        }
    }

    #[must_use]
    #[inline]
    pub const fn max(&self) -> u64 {
        if self.total_count == 0 {
            0
        } else {
            self.max_recorded
        }
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_precision_loss)]
    pub fn mean(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            (self.sum as f64) / (self.total_count as f64)
        }
    }

    /// Resets all buckets and summary counters to zero in `O(buckets)`.
    pub fn reset(&mut self) {
        self.counts.fill(0);
        self.total_count = 0;
        self.sum = 0;
        self.min_value = u64::MAX;
        self.max_recorded = 0;
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn index_for(&self, value: u64) -> usize {
        let masked = value | self.sub_bucket_mask;
        let lz = masked.leading_zeros();
        let sub_bits = (self.sub_bucket_half_bits as u32) + 1;
        let bucket_idx = (64 - sub_bits).saturating_sub(lz);
        let sub_idx = (value >> bucket_idx) as usize;
        let half_bits = self.sub_bucket_half_bits as u32;
        ((bucket_idx as usize) << half_bits) + sub_idx
    }

    /// Converts a flat bucket slot index back into its inclusive upper bound value.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn value_upper_bound_for(&self, idx: usize) -> u64 {
        let half = 1usize << self.sub_bucket_half_bits;
        let (bucket_idx, sub_idx) = if idx < (half << 1) {
            (0u32, idx)
        } else {
            let shifted = idx - half;
            let b = (shifted >> self.sub_bucket_half_bits) as u32;
            let s = (shifted & (half - 1)) + half;
            (b, s)
        };

        if bucket_idx == 0 {
            sub_idx as u64
        } else {
            let lo = (sub_idx as u64) << bucket_idx;
            let step = 1u64 << bucket_idx;
            let hi = lo.saturating_add(step - 1);

            if hi > self.max_value {
                self.max_value
            } else {
                hi
            }
        }
    }

    /// Records a single sample in `O(1)` (zero floating point).
    #[inline]
    pub fn record(&mut self, value: u64) -> Result<(), HistError> {
        self.record_n(value, 1)
    }

    /// Records `value` clamped to `self.max_value` (never fails).
    #[inline]
    pub fn record_clamped(&mut self, value: u64) {
        let v = value.min(self.max_value);
        let _ = self.record_n(v, 1);
    }

    /// Records `count` occurrences of `value` in `O(1)`.
    #[inline]
    pub fn record_n(&mut self, value: u64, count: u64) -> Result<(), HistError> {
        if value > self.max_value {
            return Err(HistError::OutOfRange);
        }

        if count == 0 {
            return Ok(());
        }

        let idx = self.index_for(value);
        let slot = self.counts.get_mut(idx).ok_or(HistError::OutOfRange)?;
        *slot = slot.saturating_add(count);
        self.total_count = self.total_count.saturating_add(count);
        self.sum = self
            .sum
            .saturating_add(u128::from(value).saturating_mul(u128::from(count)));
        if value < self.min_value {
            self.min_value = value;
        }

        if value > self.max_recorded {
            self.max_recorded = value;
        }

        Ok(())
    }

    /// Merges another identically-configured [`HdrHist`] into `self` (e.g. across runtime shards).
    pub fn merge(&mut self, other: &HdrHist<'_>) -> Result<(), HistError> {
        if self.sig_figs != other.sig_figs
            || self.max_value != other.max_value
            || self.bucket_count != other.bucket_count
            || self.counts.len() != other.counts.len()
        {
            return Err(HistError::IncompatibleGeometry);
        }

        if other.total_count == 0 {
            return Ok(());
        }

        for (dst, &src) in self.counts.iter_mut().zip(other.counts.iter()) {
            *dst = dst.saturating_add(src);
        }

        self.total_count = self.total_count.saturating_add(other.total_count);
        self.sum = self.sum.saturating_add(other.sum);
        if other.min_value < self.min_value {
            self.min_value = other.min_value;
        }

        if other.max_recorded > self.max_recorded {
            self.max_recorded = other.max_recorded;
        }

        Ok(())
    }

    /// Exact integer rational quantile (`num / den`, e.g. `(99, 100)` for p99, `(999, 1000)` for p99.9).
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn value_at_quantile(&self, num: u64, den: u64) -> u64 {
        if self.total_count == 0 || den == 0 {
            return 0;
        }

        let clamped_num = num.min(den);
        let target = ((u128::from(self.total_count) * u128::from(clamped_num))
            .div_ceil(u128::from(den)))
        .max(1) as u64;

        let mut acc = 0u64;
        for (idx, &c) in self.counts.iter().enumerate() {
            if c == 0 {
                continue;
            }

            acc = acc.saturating_add(c);
            if acc >= target {
                return self.value_upper_bound_for(idx).min(self.max_recorded);
            }
        }

        self.max_recorded
    }

    /// Quantile by percentile `p` in `0.0..=100.0` (e.g. `99.9`).
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::suboptimal_flops
    )]
    pub fn value_at_percentile(&self, p: f64) -> u64 {
        let clamped = p.clamp(0.0, 100.0);
        let scaled = (clamped * 10_000.0 + 0.5) as u64;
        self.value_at_quantile(scaled, 1_000_000)
    }

    #[must_use]
    #[inline]
    pub fn p50(&self) -> u64 {
        self.value_at_quantile(50, 100)
    }

    #[must_use]
    #[inline]
    pub fn p95(&self) -> u64 {
        self.value_at_quantile(95, 100)
    }

    #[must_use]
    #[inline]
    pub fn p99(&self) -> u64 {
        self.value_at_quantile(99, 100)
    }

    #[must_use]
    #[inline]
    pub fn p999(&self) -> u64 {
        self.value_at_quantile(999, 1000)
    }

    /// Returns the cumulative count of samples `<= upper_bound`.
    #[must_use]
    pub fn count_le(&self, upper_bound: u64) -> u64 {
        let mut idx = 0usize;
        let mut acc = 0u64;
        self.advance_count_le(upper_bound, &mut idx, &mut acc)
    }

    /// Advances a monotonic `(cursor_idx, cursor_acc)` cursor through `self.counts` up to
    /// `upper_bound`, returning the cumulative count of samples `<= upper_bound`.
    #[must_use]
    pub(crate) fn advance_count_le(
        &self,
        upper_bound: u64,
        cursor_idx: &mut usize,
        cursor_acc: &mut u64,
    ) -> u64 {
        if self.total_count == 0 {
            return 0;
        }

        if upper_bound >= self.max_recorded {
            return self.total_count;
        }

        let max_idx = self.index_for(upper_bound.min(self.max_value));
        let end = max_idx.saturating_add(1).min(self.counts.len());
        if let Some(slice) = self.counts.get(*cursor_idx..end) {
            for &c in slice {
                *cursor_acc = cursor_acc.saturating_add(c);
            }

            *cursor_idx = end;
        }

        *cursor_acc
    }

    /// Iterates over all non-zero buckets as `(upper_bound_value, count)`.
    #[must_use]
    #[inline]
    pub const fn iter_recorded(&self) -> RecordedIter<'_, 'a> {
        RecordedIter { hist: self, idx: 0 }
    }
}

/// Iterator yielding `(value_upper_bound, count)` for every non-zero bucket in [`HdrHist`].
#[derive(Debug)]
pub struct RecordedIter<'h, 'a> {
    hist: &'h HdrHist<'a>,
    idx: usize,
}

impl Iterator for RecordedIter<'_, '_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(&c) = self.hist.counts.get(self.idx) {
            let cur = self.idx;
            self.idx += 1;
            if c > 0 {
                return Some((self.hist.value_upper_bound_for(cur), c));
            }
        }

        None
    }
}
