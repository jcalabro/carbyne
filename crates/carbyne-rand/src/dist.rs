use core::fmt;

use carbyne_math::libm::{exp as exp_f64, expm1 as expm1_f64, ln as ln_f64, ln1p as ln1p_f64};

use super::RngCore;

#[inline]
fn range_u64_core<R: RngCore + ?Sized>(rng: &mut R, upper: u64) -> Option<u64> {
    if upper == 0 {
        return None;
    }

    let mut m = u128::from(rng.next_u64()) * u128::from(upper);
    #[allow(clippy::cast_possible_truncation)]
    let mut l = m as u64;
    if l < upper {
        let t = upper.wrapping_neg() % upper;
        while l < t {
            m = u128::from(rng.next_u64()) * u128::from(upper);
            #[allow(clippy::cast_possible_truncation)]
            {
                l = m as u64;
            }
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    Some((m >> 64) as u64)
}

/// Returns a uniform `u64` in `lo..=hi`, or `None` if `lo > hi`.
#[inline]
pub fn range_inclusive_u64<R: RngCore + ?Sized>(rng: &mut R, lo: u64, hi: u64) -> Option<u64> {
    if lo > hi {
        return None;
    }

    let span = hi.wrapping_sub(lo);
    if span == u64::MAX {
        return Some(rng.next_u64());
    }

    Some(lo.wrapping_add(range_u64_core(rng, span + 1)?))
}

#[inline]
fn range_usize_core<R: RngCore + ?Sized>(rng: &mut R, upper: usize) -> Option<usize> {
    #[allow(clippy::cast_possible_truncation)]
    range_u64_core(rng, upper as u64).map(|v| v as usize)
}

/// Error returned when constructing a [`Zipf`] distribution with invalid parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZipfError {
    /// Population size `n` was zero.
    ZeroPopulation,

    /// Skew exponent was negative, NaN, or infinite.
    InvalidSkew,
}

impl fmt::Display for ZipfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroPopulation => f.write_str("Zipf population size must be non-zero"),
            Self::InvalidSkew => f.write_str("Zipf skew must be finite and non-negative"),
        }
    }
}

impl core::error::Error for ZipfError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZipfMode {
    /// `n == 1` or `skew == 0.0` (uniform).
    Trivial,

    /// `|1.0 - skew| <= 1e-15` (`H(x) = ln(x)`).
    Harmonic,

    /// `|1.0 - skew| <= 0.5` (`H(x) = expm1(q * ln(x)) / q`, cancellation-free near `skew = 1`).
    NearHarmonic,

    /// `|1.0 - skew| > 0.5` (`H(x) = exp(q * ln(x)) / q`, full dynamic range for extreme skew).
    Power,
}

/// Exact, `O(1)`-space, `#![no_std]` Zipfian power-law sampler (`P(k) ∝ 1 / (k + 1)^skew`
/// for `k in 0..n`).
///
/// Uses Hörmann-Derflinger rejection-inversion with an exact inner squeeze and pure IEEE-754
/// `f64` math (zero `libm` dependency, zero allocations, bit-exact across `x86_64` and `aarch64`).
#[derive(Debug, Clone, Copy)]
pub struct Zipf {
    n: u64,
    skew: f64,
    q: f64,
    h_x0: f64,
    h_1_5: f64,
    h_span_scaled: f64,
    squeeze_c: f64,
    fast_x_limit: f64,
    mode: ZipfMode,
}

impl Zipf {
    /// Creates a Zipf distribution over `0..n` with exponent `skew >= 0.0`.
    ///
    /// - `skew == 0.0`: uniform distribution over `0..n`.
    /// - `skew == 1.0`: classic harmonic Zipf (`1 / (k + 1)`).
    /// - `skew > 1.0`: heavier head concentration.
    #[allow(clippy::cast_precision_loss)]
    pub fn new(n: u64, skew: f64) -> Result<Self, ZipfError> {
        const SCALE_53: f64 = 1.0 / ((1u64 << 53) as f64);

        if n == 0 {
            return Err(ZipfError::ZeroPopulation);
        }

        if !skew.is_finite() || skew < 0.0 {
            return Err(ZipfError::InvalidSkew);
        }

        let q = 1.0 - skew;
        if n == 1 || skew == 0.0 {
            return Ok(Self {
                n,
                skew,
                q,
                h_x0: 0.0,
                h_1_5: 0.0,
                h_span_scaled: 0.0,
                squeeze_c: 0.0,
                fast_x_limit: 0.0,
                mode: ZipfMode::Trivial,
            });
        }

        let mode = if q.abs() <= 1e-15 {
            ZipfMode::Harmonic
        } else if q.abs() <= 0.5 {
            ZipfMode::NearHarmonic
        } else {
            ZipfMode::Power
        };

        let h_1_5 = h_eval(1.5, q, mode);
        let h_x0 = h_1_5 - 1.0;
        let h_n = h_eval((n as f64) + 0.5, q, mode);
        let h_span = h_n - h_x0;

        // Tight universal lower bound `(1 - 1/(2k))^skew >= 1 - squeeze_c / k` for all `k >= 2`:
        // Bernoulli `0.5 * skew` for `skew >= 1`, secant `2 * (1 - 0.75^skew)` for `0 < skew < 1`.
        let squeeze_c = if skew >= 1.0 {
            0.5 * skew
        } else {
            (-2.0 * expm1_f64(skew * ln_f64(0.75))).max(f64::MIN_POSITIVE)
        };

        let fast_x_limit = (n.min(1u64 << 51) as f64) + 0.5;

        Ok(Self {
            n,
            skew,
            q,
            h_x0,
            h_1_5,
            h_span_scaled: h_span * SCALE_53,
            squeeze_c,
            fast_x_limit,
            mode,
        })
    }

    #[must_use]
    #[inline]
    pub const fn n(&self) -> u64 {
        self.n
    }

    #[must_use]
    #[inline]
    pub const fn skew(&self) -> f64 {
        self.skew
    }

    /// Draws one sample in `0..self.n()`.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn sample<R: RngCore + ?Sized>(&self, rng: &mut R) -> u64 {
        if self.mode == ZipfMode::Trivial {
            if self.n == 1 {
                return 0;
            }

            return range_u64_core(rng, self.n).unwrap_or(0);
        }

        loop {
            let u = self.h_x0 + ((rng.next_u64() >> 11) as f64) * self.h_span_scaled;
            if u <= self.h_1_5 {
                return 0;
            }

            let x = h_inv(u, self.q, self.mode);

            // Fast IEEE-754 magic-constant rounding + O(1) squeeze on `(1.5, fast_x_limit)`,
            // avoiding float-to-u64/u64-to-float round-trips and clamp branches on >98% of draws.
            if x > 1.5 && x < self.fast_x_limit {
                const MAGIC_ROUND: f64 = f64::from_bits(0x4338_0000_0000_0000);
                let shifted = x + MAGIC_ROUND;
                let kf = shifted - MAGIC_ROUND;
                if ((kf + 0.5 - x) - (16.0 * f64::EPSILON) * kf) * kf >= self.squeeze_c {
                    return (shifted.to_bits() & 0x0007_ffff_ffff_ffff) - 1;
                }
            }

            let k = ((x + 0.5) as u64).clamp(2, self.n);
            let kf = k as f64;
            if ((kf + 0.5 - x) - (16.0 * f64::EPSILON) * kf) * kf >= self.squeeze_c {
                return k - 1;
            }

            let h_lo = h_eval(kf - 0.5, self.q, self.mode);
            let p_k = pow_neg(kf, self.skew, self.mode);

            if u - h_lo <= p_k {
                return k - 1;
            }
        }
    }
}

/// Selects an index `0..weights.len()` with probability proportional to `weights[i]`.
/// Returns `None` if `weights` is empty or the sum of all weights is zero (or overflows `u64`).
#[must_use]
pub fn weighted_index<R: RngCore + ?Sized>(rng: &mut R, weights: &[u64]) -> Option<usize> {
    let mut total = 0u64;
    for &w in weights {
        total = total.checked_add(w)?;
    }

    if total == 0 {
        return None;
    }

    let mut pick = range_u64_core(rng, total)?;
    for (idx, &w) in weights.iter().enumerate() {
        if pick < w {
            return Some(idx);
        }

        pick -= w;
    }

    None
}

/// Generates a swarm-testing weight vector of length `N`.
///
/// At least `min_active` entries are non-zero (drawn from `1..=max_weight`) and the remaining
/// entries may be disabled (`0`) so each simulation seed explores a distinct behavioral regime.
#[must_use]
pub fn swarm_weights<const N: usize>(
    rng: &mut (impl RngCore + ?Sized),
    min_active: usize,
    max_weight: u64,
) -> [u64; N] {
    let mut weights = [0u64; N];
    if N == 0 || max_weight == 0 {
        return weights;
    }

    let required = min_active.min(N);
    let mut active = 0usize;

    for slot in &mut weights {
        if (rng.next_u64() >> 63) != 0 {
            *slot = range_inclusive_u64(rng, 1, max_weight).unwrap_or(1);
            active += 1;
        }
    }

    // Uniformly activate `need` of the `zero_left` remaining zero slots in deterministic `O(N)`
    // time via Knuth's Algorithm S (avoiding coupon-collector rejection loops near `min_active = N`).
    if active < required {
        let mut need = required - active;
        let mut zero_left = N - active;
        for slot in &mut weights {
            if *slot == 0 {
                if range_usize_core(rng, zero_left).is_some_and(|r| r < need) {
                    *slot = range_inclusive_u64(rng, 1, max_weight).unwrap_or(1);
                    need -= 1;
                    if need == 0 {
                        break;
                    }
                }

                zero_left -= 1;
            }
        }
    }

    weights
}

#[inline]
fn h_eval(x: f64, q: f64, mode: ZipfMode) -> f64 {
    match mode {
        ZipfMode::Harmonic | ZipfMode::Trivial => ln_f64(x),
        ZipfMode::NearHarmonic => expm1_f64(q * ln_f64(x)) / q,
        ZipfMode::Power => exp_f64(q * ln_f64(x)) / q,
    }
}

#[inline]
fn h_inv(y: f64, q: f64, mode: ZipfMode) -> f64 {
    match mode {
        ZipfMode::Harmonic | ZipfMode::Trivial => exp_f64(y),
        ZipfMode::NearHarmonic => exp_f64(ln1p_f64(q * y) / q),
        ZipfMode::Power => exp_f64(ln_f64(q * y) / q),
    }
}

#[inline]
fn pow_neg(x: f64, skew: f64, mode: ZipfMode) -> f64 {
    if mode == ZipfMode::Harmonic {
        1.0 / x
    } else {
        exp_f64(-skew * ln_f64(x))
    }
}
