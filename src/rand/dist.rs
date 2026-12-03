use super::Rng;

/// Error returned when constructing a [`Zipf`] distribution with invalid parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZipfError {
    /// Population size `n` was zero.
    ZeroPopulation,
    /// Skew exponent was negative, NaN, or infinite.
    InvalidSkew,
}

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
    pub fn sample(&self, rng: &mut Rng) -> u64 {
        if self.mode == ZipfMode::Trivial {
            if self.n == 1 {
                return 0;
            }
            return rng.range_u64(self.n).unwrap_or(0);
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

    // Uniformly activate `need` of the `zero_left` remaining zero slots in deterministic `O(N)`
    // time via Knuth's Algorithm S (avoiding coupon-collector rejection loops near `min_active = N`).
    if active < required {
        let mut need = required - active;
        let mut zero_left = N - active;
        for slot in &mut weights {
            if *slot == 0 {
                if rng.range_usize(zero_left).is_some_and(|r| r < need) {
                    *slot = rng.range_inclusive_u64(1, max_weight).unwrap_or(1);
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

const LN2_HI: f64 = f64::from_bits(0x3fe6_2e42_fee0_0000); // 6.93147180369123816490e-01
const LN2_LO: f64 = f64::from_bits(0x3dea_39ef_3579_3c76); // 1.90821492927058770002e-10
const INV_LN2: f64 = f64::from_bits(0x3ff7_1547_652b_82fe); // 1.44269504088896338700e+00
const EXP_MAX_X: f64 = f64::from_bits(0x4086_2e42_fefa_39ef); // 709.782712893383973096e+00
const EXP_MIN_X: f64 = f64::from_bits(0xc087_4910_d52d_3051); // -745.133219101941108420e+00
const MAGIC_ROUND: f64 = f64::from_bits(0x4338_0000_0000_0000); // 1.5 * 2^52 = 6755399441055744.0
const TWO_54: f64 = f64::from_bits((1023 + 54) << 52);
const TWO_M54: f64 = f64::from_bits((1023 - 54) << 52);

// Minimax coefficients for `log((1 + s) / (1 - s))` (`fdlibm` `__ieee754_log`, <= 1 ULP).
const LG1: f64 = f64::from_bits(0x3fe5_5555_5555_5593);
const LG2: f64 = f64::from_bits(0x3fd9_9999_9997_fa04);
const LG3: f64 = f64::from_bits(0x3fd2_4924_9422_9359);
const LG4: f64 = f64::from_bits(0x3fcc_71c5_1d8e_78af);
const LG5: f64 = f64::from_bits(0x3fc7_4664_96cb_03de);
const LG6: f64 = f64::from_bits(0x3fc3_9a09_d078_c69f);
const LG7: f64 = f64::from_bits(0x3fc2_f112_df3e_5244);

#[inline]
fn ln_poly_terms(f: f64) -> (f64, f64, f64) {
    let s = f / (2.0 + f);
    let z = s * s;
    let w = z * z;
    let t1 = w * (LG2 + w * (LG4 + w * LG6));
    let t2 = z * (LG1 + w * (LG3 + w * (LG5 + w * LG7)));
    let hfsq = 0.5 * f * f;
    (s, hfsq, t2 + t1)
}

/// Pure `#![no_std]` natural logarithm for finite `x > 0.0` (`<= 1 ULP` across normals & subnormals).
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn ln_f64(x: f64) -> f64 {
    let raw_bits = x.to_bits();
    let (bits, mut exp_k) = if raw_bits < (1u64 << 52) {
        if x == 0.0 {
            return f64::NEG_INFINITY;
        }
        ((x * TWO_54).to_bits(), -54i32)
    } else {
        (raw_bits, 0i32)
    };

    exp_k = exp_k.wrapping_add((((bits >> 52) & 0x7ff) as i32).wrapping_sub(1023));
    let mant = bits & 0x000f_ffff_ffff_ffff;
    let norm_bits = if mant <= 0x0006_a09e_667f_3bcd {
        mant | (1023u64 << 52)
    } else {
        exp_k = exp_k.wrapping_add(1);
        mant | (1022u64 << 52)
    };

    let frac = f64::from_bits(norm_bits) - 1.0;
    let (ratio, hfsq, poly) = ln_poly_terms(frac);
    let corr = hfsq - ratio * (hfsq + poly);

    if exp_k == 0 {
        frac - corr
    } else {
        let dk = f64::from(exp_k);
        dk * LN2_HI - ((corr - dk * LN2_LO) - frac)
    }
}

/// Pure `#![no_std]` `ln(1 + x)` for `x > -1.0` (`<= 1 ULP`, cancellation-free near `x = 0`).
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn ln1p_f64(x: f64) -> f64 {
    let ax = x.abs();
    if ax < f64::from_bits(0x3fd2_bec3_3301_8866) {
        if ax < f64::from_bits(0x3c90_0000_0000_0000) {
            return x;
        }
        let (ratio, hfsq, poly) = ln_poly_terms(x);
        return x - (hfsq - ratio * (hfsq + poly));
    }

    let sum_u = 1.0 + x;
    if sum_u <= 0.0 {
        return if sum_u == 0.0 {
            f64::NEG_INFINITY
        } else {
            f64::NAN
        };
    }

    let raw_bits = sum_u.to_bits();
    let (bits, mut exp_k) = if raw_bits < (1u64 << 52) {
        ((sum_u * TWO_54).to_bits(), -54i32)
    } else {
        (raw_bits, 0i32)
    };

    exp_k = exp_k.wrapping_add((((bits >> 52) & 0x7ff) as i32).wrapping_sub(1023));
    let mant = bits & 0x000f_ffff_ffff_ffff;
    let norm_bits = if mant <= 0x0006_a09e_667f_3bcd {
        mant | (1023u64 << 52)
    } else {
        exp_k = exp_k.wrapping_add(1);
        mant | (1022u64 << 52)
    };

    let frac = f64::from_bits(norm_bits) - 1.0;
    let corr_c = if exp_k < 53 {
        let corr_u = if exp_k >= 2 {
            1.0 - (sum_u - x)
        } else {
            x - (sum_u - 1.0)
        };
        corr_u / sum_u
    } else {
        0.0
    };

    let (ratio, hfsq, poly) = ln_poly_terms(frac);
    let dk = f64::from(exp_k);
    dk * LN2_HI - ((hfsq - (ratio * (hfsq + poly) + (dk * LN2_LO + corr_c))) - frac)
}

/// Degree-13 Estrin polynomial for `exp(r) - 1 - r` on `|r| <= ln(2) / 2`.
#[inline]
fn exp_poly_r2(r: f64) -> f64 {
    const C2: f64 = 1.0 / 2.0;
    const C3: f64 = 1.0 / 6.0;
    const C4: f64 = 1.0 / 24.0;
    const C5: f64 = 1.0 / 120.0;
    const C6: f64 = 1.0 / 720.0;
    const C7: f64 = 1.0 / 5_040.0;
    const C8: f64 = 1.0 / 40_320.0;
    const C9: f64 = 1.0 / 362_880.0;
    const C10: f64 = 1.0 / 3_628_800.0;
    const C11: f64 = 1.0 / 39_916_800.0;
    const C12: f64 = 1.0 / 479_001_600.0;
    const C13: f64 = 1.0 / 6_227_020_800.0;

    let r2 = r * r;
    let r4 = r2 * r2;
    let q0 = (C2 + r * C3) + r2 * (C4 + r * C5);
    let q1 = (C6 + r * C7) + r2 * (C8 + r * C9);
    let q2 = (C10 + r * C11) + r2 * (C12 + r * C13);
    r2 * (q0 + r4 * (q1 + r4 * q2))
}

/// Pure `#![no_std]` exponential for finite `x` (`<= 1 ULP` across normals, subnormals & `k = 1024`).
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn exp_f64(x: f64) -> f64 {
    if x.abs() < 708.396_418_532_264_1 {
        let shifted = x * INV_LN2 + MAGIC_ROUND;
        let dk = shifted - MAGIC_ROUND;
        let exp_k = shifted.to_bits() as i32;
        let hi = x - dk * LN2_HI;
        let lo = dk * LN2_LO;
        let rem = hi - lo;
        let val_y = 1.0 + (hi + (exp_poly_r2(rem) - lo));
        let pow2 = f64::from_bits((exp_k.wrapping_add(1023) as u64) << 52);
        return val_y * pow2;
    }

    if x > EXP_MAX_X {
        return f64::INFINITY;
    }
    if x < EXP_MIN_X {
        return 0.0;
    }

    let shifted = x * INV_LN2 + MAGIC_ROUND;
    let dk = shifted - MAGIC_ROUND;
    let exp_k = shifted.to_bits() as i32;
    let hi = x - dk * LN2_HI;
    let lo = dk * LN2_LO;
    let rem = hi - lo;
    let val_y = 1.0 + (hi + (exp_poly_r2(rem) - lo));

    if exp_k >= 0 {
        let pow2 = f64::from_bits((exp_k.wrapping_add(1021) as u64) << 52);
        (val_y * pow2) * 4.0
    } else {
        let pow2 = f64::from_bits((exp_k.wrapping_add(1077) as u64) << 52);
        (val_y * pow2) * TWO_M54
    }
}

/// Pure `#![no_std]` `exp(x) - 1` (`<= 2 ULP`, cancellation-free near `x = 0`).
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn expm1_f64(x: f64) -> f64 {
    let ax = x.abs();
    if ax <= 0.346_573_590_279_972_64 {
        if ax < f64::from_bits(0x3c90_0000_0000_0000) {
            return x;
        }
        return x + exp_poly_r2(x);
    }

    if x > EXP_MAX_X {
        return f64::INFINITY;
    }
    if x < -37.429_947_750_237_05 {
        return -1.0;
    }

    let shifted = x * INV_LN2 + MAGIC_ROUND;
    let dk = shifted - MAGIC_ROUND;
    let exp_k = shifted.to_bits() as i32;
    let hi = x - dk * LN2_HI;
    let lo = dk * LN2_LO;
    let rem = hi - lo;
    let e_minus_1 = hi + (exp_poly_r2(rem) - lo);

    if exp_k == 0 {
        return e_minus_1;
    }
    if exp_k < -52 {
        let pow2 = f64::from_bits((exp_k.wrapping_add(1023) as u64) << 52);
        return pow2 * (1.0 + e_minus_1) - 1.0;
    }
    if exp_k <= 52 {
        let pow2 = f64::from_bits((exp_k.wrapping_add(1023) as u64) << 52);
        let two_m_k = f64::from_bits((1023i32.wrapping_sub(exp_k) as u64) << 52);
        return ((1.0 - two_m_k) + e_minus_1) * pow2;
    }

    let val_y = 1.0 + e_minus_1;
    let pow2 = f64::from_bits((exp_k.wrapping_add(1021) as u64) << 52);
    (val_y * pow2) * 4.0
}
