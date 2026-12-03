use super::Rng;

/// Error returned when constructing a [`Zipf`] distribution with invalid parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZipfError {
    /// Population size `n` was zero.
    ZeroPopulation,
    /// Skew exponent was negative, NaN, or infinite.
    InvalidSkew,
}

/// Exact, `O(1)`-space, `#![no_std]` Zipfian power-law sampler (`P(k) ∝ 1 / (k + 1)^skew`
/// for `k in 0..n`).
///
/// Uses Hörmann-Derflinger rejection-inversion with pure IEEE-754 `f64` math (zero `libm`
/// dependency, zero allocations, bit-exact across `x86_64` and `aarch64`).
#[derive(Debug, Clone, Copy)]
pub struct Zipf {
    n: u64,
    skew: f64,
    q: f64,
    h_x0: f64,
    h_1_5: f64,
    h_span: f64,
}

impl Zipf {
    /// Creates a Zipf distribution over `0..n` with exponent `skew >= 0.0`.
    ///
    /// - `skew == 0.0`: uniform distribution over `0..n`.
    /// - `skew == 1.0`: classic harmonic Zipf (`1 / (k + 1)`).
    /// - `skew > 1.0`: heavier head concentration.
    #[allow(clippy::cast_precision_loss)]
    pub fn new(n: u64, skew: f64) -> Result<Self, ZipfError> {
        if n == 0 {
            return Err(ZipfError::ZeroPopulation);
        }
        if !skew.is_finite() || skew < 0.0 {
            return Err(ZipfError::InvalidSkew);
        }

        if n == 1 || skew == 0.0 {
            return Ok(Self {
                n,
                skew,
                q: 1.0 - skew,
                h_x0: 0.0,
                h_1_5: 0.0,
                h_span: 0.0,
            });
        }

        let q = 1.0 - skew;
        let h_1_5 = h_eval(1.5, skew, q);
        let h_x0 = h_1_5 - 1.0;
        let h_n = h_eval((n as f64) + 0.5, skew, q);

        Ok(Self {
            n,
            skew,
            q,
            h_x0,
            h_1_5,
            h_span: h_n - h_x0,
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
    pub fn sample(&self, rng: &mut Rng) -> u64 {
        if self.n == 1 {
            return 0;
        }
        if self.skew == 0.0 {
            return rng.range_u64(self.n).unwrap_or(0);
        }

        loop {
            let u = self.h_x0 + rng.next_f64() * self.h_span;
            if u <= self.h_1_5 {
                return 0;
            }

            let x = h_inv(u, self.skew, self.q);
            let k_raw = (x + 0.5) as u64;
            let k = k_raw.clamp(2, self.n);
            let kf = k as f64;

            let h_lo = h_eval(kf - 0.5, self.skew, self.q);
            let p_k = pow_neg(kf, self.skew);

            if u - h_lo <= p_k {
                return k - 1;
            }
        }
    }
}

/// Selects an index `0..weights.len()` with probability proportional to `weights[i]`.
/// Returns `None` if `weights` is empty or the sum of all weights is zero (or overflows `u64`).
#[must_use]
pub fn weighted_index(rng: &mut Rng, weights: &[u64]) -> Option<usize> {
    let mut total = 0u64;
    for &w in weights {
        total = total.checked_add(w)?;
    }
    if total == 0 {
        return None;
    }

    let mut pick = rng.range_u64(total)?;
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
    rng: &mut Rng,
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
        if rng.next_bool() {
            *slot = rng.range_inclusive_u64(1, max_weight).unwrap_or(1);
            active += 1;
        }
    }

    while active < required {
        let Some(idx) = rng.range_usize(N) else {
            break;
        };
        if let Some(slot) = weights.get_mut(idx)
            && *slot == 0
        {
            *slot = rng.range_inclusive_u64(1, max_weight).unwrap_or(1);
            active += 1;
        }
    }

    weights
}

#[inline]
fn is_harmonic(skew: f64) -> bool {
    (skew - 1.0).abs() <= 1e-12
}

#[inline]
fn h_eval(x: f64, skew: f64, q: f64) -> f64 {
    if is_harmonic(skew) {
        ln_f64(x)
    } else {
        exp_f64(q * ln_f64(x)) / q
    }
}

#[inline]
fn h_inv(y: f64, skew: f64, q: f64) -> f64 {
    if is_harmonic(skew) {
        exp_f64(y)
    } else {
        exp_f64(ln_f64(q * y) / q)
    }
}

#[inline]
fn pow_neg(x: f64, skew: f64) -> f64 {
    if is_harmonic(skew) {
        1.0 / x
    } else {
        exp_f64(-skew * ln_f64(x))
    }
}

/// Pure `#![no_std]` natural logarithm for finite `x > 0.0` (full IEEE-754 `f64` accuracy).
#[allow(clippy::cast_possible_wrap, clippy::cast_precision_loss)]
fn ln_f64(x: f64) -> f64 {
    const SQRT2: f64 = core::f64::consts::SQRT_2;
    const LN2: f64 = core::f64::consts::LN_2;
    // Coefficients for 2 * z * sum_{k=0..8} z^(2k) / (2k + 1) on |z| <= 0.1716.
    const TERMS: [f64; 8] = [
        1.0 / 17.0,
        1.0 / 15.0,
        1.0 / 13.0,
        1.0 / 11.0,
        1.0 / 9.0,
        1.0 / 7.0,
        1.0 / 5.0,
        1.0 / 3.0,
    ];

    let bits = x.to_bits();
    let mut exp = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let mant_bits = (bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52);
    let mut m = f64::from_bits(mant_bits);

    if m > SQRT2 {
        m *= 0.5;
        exp += 1;
    }

    let z = (m - 1.0) / (m + 1.0);
    let z2 = z * z;

    let mut poly = 0.0;
    for &c in &TERMS {
        poly = c + z2 * poly;
    }
    poly = 1.0 + z2 * poly;

    (exp as f64) * LN2 + 2.0 * z * poly
}

/// Pure `#![no_std]` exponential for finite `x` (full IEEE-754 `f64` accuracy).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn exp_f64(x: f64) -> f64 {
    const LN2: f64 = core::f64::consts::LN_2;
    const INV_LN2: f64 = core::f64::consts::LOG2_E;
    // Reciprocals of 12! down to 1! for degree-12 Horner evaluation on |r| <= ln(2)/2.
    const COEFFS: [f64; 12] = [
        1.0 / 479_001_600.0,
        1.0 / 39_916_800.0,
        1.0 / 3_628_800.0,
        1.0 / 362_880.0,
        1.0 / 40_320.0,
        1.0 / 5_040.0,
        1.0 / 720.0,
        1.0 / 120.0,
        1.0 / 24.0,
        1.0 / 6.0,
        1.0 / 2.0,
        1.0,
    ];

    if x >= 709.78 {
        return f64::INFINITY;
    }
    if x <= -708.39 {
        return 0.0;
    }

    let scaled = x * INV_LN2;
    let k = if scaled >= 0.0 {
        (scaled + 0.5) as i64
    } else {
        (scaled - 0.5) as i64
    };

    let r = x - (k as f64) * LN2;

    let mut p = 0.0;
    for &c in &COEFFS {
        p = c + r * p;
    }
    p = 1.0 + r * p;

    let pow2 = f64::from_bits(((k + 1023) as u64) << 52);
    p * pow2
}
