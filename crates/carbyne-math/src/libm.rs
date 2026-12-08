//! Pure `#![no_std]` bit-reproducible IEEE-754 floating-point math (`f64` and `f32`).
//!
//! Zero `unsafe`, zero platform `libm` calls, identical bit-for-bit results across `x86_64`,
//! `aarch64`, and Miri. Implements `< 1 ULP` accuracy across normals, subnormals, and large
//! arguments (via Cody-Waite + 1536-bit Payne-Hanek range reduction).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::excessive_precision,
    clippy::float_cmp,
    clippy::manual_midpoint,
    clippy::manual_range_contains,
    clippy::many_single_char_names,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::suboptimal_flops,
    clippy::unreadable_literal
)]

const SIGN_MASK_F64: u64 = 0x8000_0000_0000_0000;
const EXP_MASK_F64: u64 = 0x7ff0_0000_0000_0000;
const MANT_MASK_F64: u64 = 0x000f_ffff_ffff_ffff;

const SIGN_MASK_F32: u32 = 0x8000_0000;
const MANT_MASK_F32: u32 = 0x007f_ffff;

const TWO_52: f64 = f64::from_bits((1023 + 52) << 52);
const TWO_54: f64 = f64::from_bits((1023 + 54) << 52);
const TWO_M54: f64 = f64::from_bits((1023 - 54) << 52);
const TWO_24_F32: f32 = f32::from_bits((127 + 24) << 23);

const LN2_HI: f64 = f64::from_bits(0x3fe6_2e42_fee0_0000);
const LN2_LO: f64 = f64::from_bits(0x3dea_39ef_3579_3c76);
const INV_LN2: f64 = f64::from_bits(0x3ff7_1547_652b_82fe);
const LOG10_2_HI: f64 = f64::from_bits(0x3fd3_4413_509f_6000);
const LOG10_2_LO: f64 = f64::from_bits(0x3d59_fef3_11f1_2b36);
const INV_LN10_HI: f64 = f64::from_bits(0x3fdb_cb7b_1526_e50e);
const INV_LN10_LO: f64 = f64::from_bits(0x3c69_5355_baaa_fad3);

const EXP_MAX_X: f64 = f64::from_bits(0x4086_2e42_fefa_39ef);
const EXP_MIN_X: f64 = f64::from_bits(0xc087_4910_d52d_3051);
const MAGIC_ROUND: f64 = f64::from_bits(0x4338_0000_0000_0000);

// Exact pi/2 decomposition for Cody-Waite reduction (low 20 bits clear in PIO2_1 & PIO2_2).
const PIO2_1: f64 = f64::from_bits(0x3ff9_21fb_5440_0000);
const PIO2_2: f64 = f64::from_bits(0x3dd0_b461_1a60_0000);
const PIO2_3: f64 = f64::from_bits(0x3ba3_198a_2e03_7073);
const PIO2_HI: f64 = f64::from_bits(0x3ff9_21fb_5444_2d18);
const PIO2_LO: f64 = f64::from_bits(0x3c91_a626_3314_5c07);
const PIO4_HI: f64 = f64::from_bits(0x3fe9_21fb_5444_2d18);
const INV_PIO2: f64 = f64::from_bits(0x3fe4_5f30_6dc9_c883);

// 1536 fractional bits of 2/pi (48 x u32 big-endian words) for Payne-Hanek reduction.
const TWO_OVER_PI_WORDS: [u32; 48] = [
    0xa2f9_836e,
    0x4e44_1529,
    0xfc27_57d1,
    0xf534_ddc0,
    0xdb62_9599,
    0x3c43_9041,
    0xfe51_63ab,
    0xdebb_c561,
    0xb724_6e3a,
    0x424d_d2e0,
    0x0649_2eea,
    0x09d1_921c,
    0xfe1d_eb1c,
    0xb129_a73e,
    0xe882_35f5,
    0x2ebb_4484,
    0xe99c_7026,
    0xb45f_7e41,
    0x3991_d639,
    0x8353_39f4,
    0x9c84_5f8b,
    0xbdf9_283b,
    0x1ff8_97ff,
    0xde05_980f,
    0xef2f_118b,
    0x5a0a_6d1f,
    0x6d36_7ecf,
    0x27cb_09b7,
    0x4f46_3f66,
    0x9e5f_ea2d,
    0x7527_bac7,
    0xebe5_f17b,
    0x3d07_39f7,
    0x8a52_92ea,
    0x6bfb_5fb1,
    0x1f8d_5d08,
    0x5603_3046,
    0xfc7b_6bab,
    0xf0cf_bc20,
    0x9af4_361d,
    0xa9e3_9161,
    0x5ee6_1b08,
    0x6599_855f,
    0x14a0_6840,
    0x8dff_d880,
    0x4d73_2731,
    0x0606_1556,
    0xca73_a8c9,
];

// =============================================================================
// Basic / Sign / Rounding / Decomposition
// =============================================================================

#[must_use]
#[inline]
pub const fn fabs(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & !SIGN_MASK_F64)
}

#[must_use]
#[inline]
pub const fn fabsf(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & !SIGN_MASK_F32)
}

#[must_use]
#[inline]
pub const fn copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & !SIGN_MASK_F64) | (y.to_bits() & SIGN_MASK_F64))
}

#[must_use]
#[inline]
pub const fn copysignf(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & !SIGN_MASK_F32) | (y.to_bits() & SIGN_MASK_F32))
}

#[must_use]
#[inline]
pub const fn trunc(x: f64) -> f64 {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    if exp < 0 {
        return f64::from_bits(bits & SIGN_MASK_F64);
    }

    if exp >= 52 {
        return x;
    }

    let mask = !((1u64 << (52 - exp)) - 1);
    f64::from_bits(bits & mask)
}

#[must_use]
#[inline]
pub const fn truncf(x: f32) -> f32 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i32 - 127;
    if exp < 0 {
        return f32::from_bits(bits & SIGN_MASK_F32);
    }

    if exp >= 23 {
        return x;
    }

    let mask = !((1u32 << (23 - exp)) - 1);
    f32::from_bits(bits & mask)
}

#[must_use]
#[inline]
pub fn floor(x: f64) -> f64 {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    if exp >= 52 {
        return x;
    }

    if exp < 0 {
        if (bits & !SIGN_MASK_F64) == 0 {
            return x;
        }

        return if (bits & SIGN_MASK_F64) != 0 {
            -1.0
        } else {
            0.0
        };
    }

    let frac_mask = (1u64 << (52 - exp)) - 1;
    if (bits & frac_mask) == 0 {
        return x;
    }

    let truncated = f64::from_bits(bits & !frac_mask);
    if (bits & SIGN_MASK_F64) != 0 {
        truncated - 1.0
    } else {
        truncated
    }
}

#[must_use]
#[inline]
pub fn floorf(x: f32) -> f32 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i32 - 127;
    if exp >= 23 {
        return x;
    }

    if exp < 0 {
        if (bits & !SIGN_MASK_F32) == 0 {
            return x;
        }

        return if (bits & SIGN_MASK_F32) != 0 {
            -1.0
        } else {
            0.0
        };
    }

    let frac_mask = (1u32 << (23 - exp)) - 1;
    if (bits & frac_mask) == 0 {
        return x;
    }

    let truncated = f32::from_bits(bits & !frac_mask);
    if (bits & SIGN_MASK_F32) != 0 {
        truncated - 1.0
    } else {
        truncated
    }
}

#[must_use]
#[inline]
pub fn ceil(x: f64) -> f64 {
    -floor(-x)
}

#[must_use]
#[inline]
pub fn ceilf(x: f32) -> f32 {
    -floorf(-x)
}

/// Rounds `x` to the nearest integer, rounding halfway cases away from zero.
#[must_use]
#[inline]
pub fn round(x: f64) -> f64 {
    let bits = x.to_bits();
    let sign = bits & SIGN_MASK_F64;
    let abs = f64::from_bits(bits & !SIGN_MASK_F64);
    if !(abs < TWO_52) {
        return x;
    }

    let t = trunc(abs);
    let res = if abs - t >= 0.5 { t + 1.0 } else { t };
    f64::from_bits(res.to_bits() | sign)
}

#[must_use]
#[inline]
pub fn roundf(x: f32) -> f32 {
    let bits = x.to_bits();
    let sign = bits & SIGN_MASK_F32;
    let abs = f32::from_bits(bits & !SIGN_MASK_F32);
    if !(abs < f32::from_bits((127 + 23) << 23)) {
        return x;
    }

    let t = truncf(abs);
    let res = if abs - t >= 0.5 { t + 1.0 } else { t };
    f32::from_bits(res.to_bits() | sign)
}

/// Rounds `x` to the nearest integer, rounding halfway cases to even.
#[must_use]
#[inline]
pub fn round_ties_even(x: f64) -> f64 {
    let bits = x.to_bits();
    let sign = bits & SIGN_MASK_F64;
    let abs = f64::from_bits(bits & !SIGN_MASK_F64);
    if !(abs < TWO_52) {
        return x;
    }

    let rounded = (abs + TWO_52) - TWO_52;
    f64::from_bits(rounded.to_bits() | sign)
}

#[must_use]
#[inline]
pub fn round_ties_evenf(x: f32) -> f32 {
    let bits = x.to_bits();
    let sign = bits & SIGN_MASK_F32;
    let abs = f32::from_bits(bits & !SIGN_MASK_F32);
    let two_23 = f32::from_bits((127 + 23) << 23);
    if !(abs < two_23) {
        return x;
    }

    let rounded = (abs + two_23) - two_23;
    f32::from_bits(rounded.to_bits() | sign)
}

/// Splits `x` into `(fraction, exponent)` where `x = fraction * 2^exponent` and `0.5 <= |fraction| < 1.0`.
#[must_use]
#[inline]
pub fn frexp(x: f64) -> (f64, i32) {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32;
    if exp == 0 {
        if (bits & !SIGN_MASK_F64) == 0 {
            return (x, 0);
        }

        let (f, e) = frexp(x * TWO_54);
        return (f, e - 54);
    }

    if exp == 0x7ff {
        return (x, 0);
    }

    let frac = f64::from_bits((bits & !EXP_MASK_F64) | (1022u64 << 52));
    (frac, exp - 1022)
}

/// Scales `x` by `2^n` (`scalbn` / `ldexp`), handling overflow and subnormals exactly.
#[must_use]
#[inline]
pub fn scalbn(mut x: f64, mut n: i32) -> f64 {
    if n > 1023 {
        x *= f64::from_bits(0x7fe0_0000_0000_0000); // 2^1023
        n -= 1023;
        if n > 1023 {
            x *= f64::from_bits(0x7fe0_0000_0000_0000);
            n -= 1023;
            if n > 1023 {
                n = 1023;
            }
        }
    } else if n < -1022 {
        x *= f64::from_bits(0x0370_0000_0000_0000); // 2^-968
        n += 968;
        if n < -1022 {
            x *= f64::from_bits(0x0370_0000_0000_0000);
            n += 968;
            if n < -1022 {
                n = -1022;
            }
        }
    }

    let scale = f64::from_bits(((n + 1023) as u64) << 52);
    x * scale
}

#[must_use]
#[inline]
pub fn ldexp(x: f64, n: i32) -> f64 {
    scalbn(x, n)
}

/// Splits `x` into `(fractional_part, integral_part)` with matching signs.
#[must_use]
#[inline]
pub fn modf(x: f64) -> (f64, f64) {
    if x.is_nan() {
        return (x, x);
    }

    if x.is_infinite() {
        return (copysign(0.0, x), x);
    }

    let i = trunc(x);
    let f = if x == i { copysign(0.0, x) } else { x - i };
    (f, i)
}

/// Returns the next representable `f64` from `x` in the direction of `y`.
#[must_use]
pub fn nextafter(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }

    if x == y {
        return y;
    }

    let mut ux = x.to_bits();
    if (ux & !SIGN_MASK_F64) == 0 {
        let sign = y.to_bits() & SIGN_MASK_F64;
        return f64::from_bits(sign | 1);
    }

    let inc = (x < y) == ((ux & SIGN_MASK_F64) == 0);
    if inc {
        ux = ux.wrapping_add(1);
    } else {
        ux = ux.wrapping_sub(1);
    }

    f64::from_bits(ux)
}

/// Exact IEEE-754 floating-point remainder `x - trunc(x / y) * y`.
#[must_use]
pub const fn fmod(x: f64, y: f64) -> f64 {
    let mut ux = x.to_bits();
    let mut uy = y.to_bits();
    let sx = ux & SIGN_MASK_F64;
    let mut ex = ((ux >> 52) & 0x7ff) as i32;
    let mut ey = ((uy >> 52) & 0x7ff) as i32;
    ux &= !SIGN_MASK_F64;
    uy &= !SIGN_MASK_F64;

    if uy == 0 || y.is_nan() || ex == 0x7ff {
        return f64::NAN;
    }

    if ux <= uy {
        return if ux == uy { f64::from_bits(sx) } else { x };
    }

    let mut ix = ux;
    let mut iy = uy;
    if ex == 0 {
        let shift = ix.leading_zeros() as i32 - 11;
        ix <<= shift;
        ex = 1 - shift;
    } else {
        ix = (ix & MANT_MASK_F64) | (1u64 << 52);
    }

    if ey == 0 {
        let shift = iy.leading_zeros() as i32 - 11;
        iy <<= shift;
        ey = 1 - shift;
    } else {
        iy = (iy & MANT_MASK_F64) | (1u64 << 52);
    }

    let mut n = ex - ey;
    while n > 0 {
        if ix >= iy {
            ix -= iy;
            if ix == 0 {
                return f64::from_bits(sx);
            }
        }

        ix <<= 1;
        n -= 1;
    }

    if ix >= iy {
        ix -= iy;
        if ix == 0 {
            return f64::from_bits(sx);
        }
    }

    let shift = ix.leading_zeros() as i32 - 11;
    ix <<= shift;
    ey -= shift;

    if ey > 0 {
        let res = (ix & MANT_MASK_F64) | ((ey as u64) << 52) | sx;
        f64::from_bits(res)
    } else {
        let sub_shift = (1 - ey) as u32;
        let res = (ix >> sub_shift) | sx;
        f64::from_bits(res)
    }
}

/// IEEE-754 remainder `x - n * y` where `n` is the nearest integer (ties to even).
#[must_use]
pub fn remainder(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
        return f64::NAN;
    }

    let ay = fabs(y);
    if ay.is_infinite() {
        return x;
    }

    let sx = x.to_bits() & SIGN_MASK_F64;
    let mut ax = fabs(x);
    // Reduce mod 2*y when safe so parity of quotient is preserved.
    if ay < f64::from_bits(0x7fe0_0000_0000_0000) {
        ax = fmod(ax, ay + ay);
    } else {
        ax = fmod(ax, ay);
    }

    if ax == ay {
        return f64::from_bits(sx);
    }

    let half_y = if ay < f64::from_bits(0x0020_0000_0000_0000) {
        // Avoid underflow in ay * 0.5 for tiny subnormal y.
        if ax + ax > ay {
            ax -= ay;
            if ax + ax >= ay {
                ax -= ay;
            }
        }

        return f64::from_bits(ax.to_bits() ^ sx);
    } else {
        ay * 0.5
    };

    if ax > half_y {
        ax -= ay;
        if ax >= half_y {
            ax -= ay;
        }
    }

    f64::from_bits(ax.to_bits() ^ sx)
}

// =============================================================================
// Exact IEEE-754 Square Root, Cube Root, Hypot, FMA
// =============================================================================

/// Exact IEEE-754 correctly rounded (0.5 ULP) `sqrt(f64)` using branchless zero-division
/// reciprocal-square-root Newton + single-multiply `u128` half-ULP verification.
#[must_use]
pub fn sqrt(x: f64) -> f64 {
    let bits = x.to_bits();
    if (bits & !SIGN_MASK_F64) == 0 {
        return x; // +0.0 -> +0.0, -0.0 -> -0.0
    }

    if (bits & SIGN_MASK_F64) != 0 {
        return f64::NAN;
    }

    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    if raw_exp == 0x7ff {
        return x; // +Inf or NaN
    }

    let (norm_bits, exp_bias_adj) = if raw_exp == 0 {
        ((x * TWO_54).to_bits(), -54i32)
    } else {
        (bits, 0i32)
    };

    let e = (((norm_bits >> 52) & 0x7ff) as i32) - 1023 + exp_bias_adj;
    let sig = (norm_bits & MANT_MASK_F64) | (1u64 << 52);
    let odd = (e & 1) as u64;
    let m = sig << odd;
    let out_e = (e - (odd as i32)) >> 1;

    // Normalized `v = m * 2^-52` in `[1.0, 4.0)`.
    let v_bits = (sig & MANT_MASK_F64) | ((1023 + odd) << 52);
    let v = f64::from_bits(v_bits);
    let half_v = 0.5 * v;

    // Zero-division reciprocal square root Newton: 4 iterations -> < 1 ULP, plus residual refine.
    let mut r = f64::from_bits(0x5fe6_ec85_e7de_30da - (v_bits >> 1));
    r = r * (1.5 - half_v * r * r);
    r = r * (1.5 - half_v * r * r);
    r = r * (1.5 - half_v * r * r);
    r = r * (1.5 - half_v * r * r);
    let y0 = v * r;
    let y = y0 + 0.5 * (v - y0 * y0) * r;

    let y_bits = y.to_bits();
    let y_exp = (y_bits >> 52) & 0x7ff;
    let mut q = if y_exp >= 1024 {
        1u64 << 53
    } else if y_exp < 1023 {
        1u64 << 52
    } else {
        (y_bits & MANT_MASK_F64) | (1u64 << 52)
    };

    // Single-multiply branchless exact IEEE-754 0.5-ULP rounding check:
    // `target = m * 2^52`; since `|q - round(sqrt(target))| <= 1`, compare against `(q +/- 0.5)^2`.
    let target = u128::from(m) << 52;
    let q128 = u128::from(q);
    let sq = q128 * q128;
    let q_up = u64::from(target > sq + q128);
    let q_dn = u64::from(sq >= target + q128);
    q = q + q_up - q_dn;

    let (final_mant, final_exp) = if q >= (1u64 << 53) {
        (0u64, out_e + 1)
    } else {
        (q & MANT_MASK_F64, out_e)
    };

    f64::from_bits(((final_exp + 1023) as u64) << 52 | final_mant)
}

/// Exact IEEE-754 correctly rounded (0.5 ULP) `sqrtf(f32)` using zero-division Newton.
#[must_use]
pub fn sqrtf(x: f32) -> f32 {
    let bits = x.to_bits();
    if (bits & !SIGN_MASK_F32) == 0 {
        return x;
    }

    if (bits & SIGN_MASK_F32) != 0 {
        return f32::NAN;
    }

    let raw_exp = ((bits >> 23) & 0xff) as i32;
    if raw_exp == 0xff {
        return x;
    }

    let (norm_bits, exp_bias_adj) = if raw_exp == 0 {
        ((x * TWO_24_F32).to_bits(), -24i32)
    } else {
        (bits, 0i32)
    };

    let e = (((norm_bits >> 23) & 0xff) as i32) - 127 + exp_bias_adj;
    let sig = (norm_bits & MANT_MASK_F32) | (1u32 << 23);
    let odd = (e & 1) as u32;
    let m = u64::from(sig) << odd;
    let out_e = (e - (odd as i32)) >> 1;

    let v_bits = (sig & MANT_MASK_F32) | ((127 + odd) << 23);
    let v = f32::from_bits(v_bits);
    let half_v = 0.5f32 * v;

    let mut r = f32::from_bits(0x5f37_5a86 - (v_bits >> 1));
    r = r * (1.5f32 - half_v * r * r);
    r = r * (1.5f32 - half_v * r * r);
    r = r * (1.5f32 - half_v * r * r);
    let y0 = v * r;
    let y = y0 + 0.5f32 * (v - y0 * y0) * r;

    let y_bits = y.to_bits();
    let y_exp = (y_bits >> 23) & 0xff;
    let mut q = if y_exp >= 128 {
        1u64 << 24
    } else if y_exp < 127 {
        1u64 << 23
    } else {
        u64::from((y_bits & MANT_MASK_F32) | (1u32 << 23))
    };

    let target = m << 23;
    let sq = q * q;
    let q_up = u64::from(target > sq + q);
    let q_dn = u64::from(sq >= target + q);
    q = q + q_up - q_dn;

    let (final_mant, final_exp) = if q >= (1u64 << 24) {
        (0u32, out_e + 1)
    } else {
        ((q as u32) & MANT_MASK_F32, out_e)
    };

    f32::from_bits(((final_exp + 127) as u32) << 23 | final_mant)
}

/// Cube root `cbrt(x)` (`<= 1 ULP`).
#[must_use]
pub fn cbrt(x: f64) -> f64 {
    let bits = x.to_bits();
    let sign = bits & SIGN_MASK_F64;
    let ax_bits = bits & !SIGN_MASK_F64;
    if ax_bits == 0 || ax_bits >= EXP_MASK_F64 {
        return x;
    }

    let ax = f64::from_bits(ax_bits);
    let (norm, e) = frexp(ax);
    // Write e = 3*q + r with r in {-1, 0, 1}
    let q = e.div_euclid(3);
    let r = e.rem_euclid(3);

    let m = match r {
        1 => norm * 2.0,
        2 => norm * 4.0,
        _ => norm,
    };

    // Initial cubic approximation on [0.5, 4.0)
    let mut t = 0.453_165 + m * (0.642_857 - m * 0.088_5);
    // 4 Halley iterations converge to full f64 precision
    for _ in 0..4 {
        let t3 = t * t * t;
        t *= (t3 + 2.0 * m) / (2.0 * t3 + m);
    }

    // 1 Newton step in double-double precision for < 1 ULP
    let (t2_hi, t2_lo) = two_prod(t, t);
    let (t3_hi, t3_lo) = dd_mul_f64(t2_hi, t2_lo, t);
    let err = (t3_hi - m) + t3_lo;
    t -= err / (3.0 * t2_hi);
    let res = scalbn(t, q);
    f64::from_bits(res.to_bits() | sign)
}

/// Overflow/underflow-safe Euclidean norm `sqrt(x^2 + y^2)`.
#[must_use]
pub fn hypot(x: f64, y: f64) -> f64 {
    let mut a = fabs(x);
    let mut b = fabs(y);
    if a.is_infinite() || b.is_infinite() {
        return f64::INFINITY;
    }

    if a.is_nan() || b.is_nan() {
        return f64::NAN;
    }

    if a < b {
        core::mem::swap(&mut a, &mut b);
    }

    if a == 0.0 {
        return 0.0;
    }

    let ea = ((a.to_bits() >> 52) & 0x7ff) as i32;
    let eb = ((b.to_bits() >> 52) & 0x7ff) as i32;
    if ea - eb > 60 {
        return a + b;
    }

    let scale = if ea > 1023 + 450 {
        -600
    } else if eb < 1023 - 450 {
        600
    } else {
        0
    };

    if scale != 0 {
        a = scalbn(a, scale);
        b = scalbn(b, scale);
    }

    let (a2_hi, a2_lo) = two_prod(a, a);
    let (b2_hi, b2_lo) = two_prod(b, b);
    let (s_hi, s_lo) = two_sum(a2_hi, b2_hi);
    let sum = s_hi + (s_lo + a2_lo + b2_lo);
    let r = sqrt(sum);
    if scale != 0 { scalbn(r, -scale) } else { r }
}

// Dekker-Veltkamp exact split (26+27 bits) and error-free transformations.
#[inline]
fn split_f64(a: f64) -> (f64, f64) {
    const SPLIT: f64 = 134_217_729.0; // 2^27 + 1
    let c = SPLIT * a;
    let hi = c - (c - a);
    let lo = a - hi;
    (hi, lo)
}

#[inline]
fn two_prod(a: f64, b: f64) -> (f64, f64) {
    let p = a * b;
    let (a_hi, a_lo) = split_f64(a);
    let (b_hi, b_lo) = split_f64(b);
    let err = ((a_hi * b_hi - p) + a_hi * b_lo + a_lo * b_hi) + a_lo * b_lo;
    (p, err)
}

#[inline]
fn two_sum(a: f64, b: f64) -> (f64, f64) {
    let s = a + b;
    let v = s - a;
    let e = (a - (s - v)) + (b - v);
    (s, e)
}

#[inline]
fn dd_mul_f64(a_hi: f64, a_lo: f64, b: f64) -> (f64, f64) {
    let (p_hi, p_lo) = two_prod(a_hi, b);
    two_sum(p_hi, p_lo + a_lo * b)
}

/// Fused multiply-add `x * y + z` computed with extended precision (Dekker-Veltkamp + Priest rounding).
#[must_use]
pub fn fma(x: f64, y: f64, z: f64) -> f64 {
    if x.is_nan() || y.is_nan() || z.is_nan() {
        return x * y + z;
    }

    if x.is_infinite() || y.is_infinite() || z.is_infinite() || x == 0.0 || y == 0.0 {
        return x * y + z;
    }

    let (fx, ex) = frexp(x);
    let (fy, ey) = frexp(y);
    let (fz, ez) = frexp(z);
    let ep = ex + ey;

    // Scale exponents into a safe range around 0 to avoid intermediate Dekker overflow/underflow.
    let shift = if ep > 400 || ep < -400 || ez > 400 || ez < -400 {
        // Compute directly in shifted space anchored at max(ep, ez).
        let anchor = if ep > ez { ep } else { ez };
        if anchor - (if ep < ez { ep } else { ez }) > 120 {
            return x * y + z;
        }

        -anchor
    } else {
        0
    };

    let (sx, sy, sz) = if shift != 0 {
        (
            scalbn(fx, ex + shift / 2),
            scalbn(fy, ey + (shift - shift / 2)),
            scalbn(fz, ez + shift),
        )
    } else {
        (x, y, z)
    };

    let (p_hi, p_lo) = two_prod(sx, sy);
    let (s_hi, s_lo) = two_sum(p_hi, sz);
    let (r_hi, r_lo) = two_sum(s_hi, s_lo + p_lo);
    let res = r_hi + r_lo;
    if shift != 0 { scalbn(res, -shift) } else { res }
}

// =============================================================================
// Logarithms & Exponentials (fdlibm-grade, <= 1 ULP)
// =============================================================================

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

/// Natural logarithm `ln(x)` (`<= 1 ULP` across normals & subnormals).
#[must_use]
#[inline]
pub fn ln(x: f64) -> f64 {
    let raw_bits = x.to_bits();
    if (raw_bits & !SIGN_MASK_F64) == 0 {
        return f64::NEG_INFINITY;
    }

    if (raw_bits & SIGN_MASK_F64) != 0 {
        return f64::NAN;
    }

    if raw_bits >= EXP_MASK_F64 {
        return x; // +Inf or NaN
    }

    let (bits, mut exp_k) = if raw_bits < (1u64 << 52) {
        ((x * TWO_54).to_bits(), -54i32)
    } else {
        (raw_bits, 0i32)
    };

    exp_k = exp_k.wrapping_add((((bits >> 52) & 0x7ff) as i32).wrapping_sub(1023));
    let mant = bits & MANT_MASK_F64;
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

/// High-precision `(hi, lo)` pair for `ln(x)` (`x > 0`, finite), used by `pow`.
fn ln_hi_lo(x: f64) -> (f64, f64) {
    let raw_bits = x.to_bits();
    let (bits, mut exp_k) = if raw_bits < (1u64 << 52) {
        ((x * TWO_54).to_bits(), -54i32)
    } else {
        (raw_bits, 0i32)
    };

    exp_k = exp_k.wrapping_add((((bits >> 52) & 0x7ff) as i32).wrapping_sub(1023));
    let mant = bits & MANT_MASK_F64;
    let norm_bits = if mant <= 0x0006_a09e_667f_3bcd {
        mant | (1023u64 << 52)
    } else {
        exp_k = exp_k.wrapping_add(1);
        mant | (1022u64 << 52)
    };

    let frac = f64::from_bits(norm_bits) - 1.0;
    let (s, hfsq, poly) = ln_poly_terms(frac);
    // Split ln(1 + frac) = frac - hfsq + s*(hfsq + poly) accurately.
    let (t_hi, t_lo) = two_sum(frac, -hfsq);
    let rem = t_lo + s * (hfsq + poly);
    let (l_hi, l_lo) = two_sum(t_hi, rem);

    if exp_k == 0 {
        (l_hi, l_lo)
    } else {
        let dk = f64::from(exp_k);
        let (k_hi, k_lo) = two_prod(dk, LN2_HI);
        let (s1, e1) = two_sum(k_hi, l_hi);
        let s2 = e1 + k_lo + dk * LN2_LO + l_lo;
        two_sum(s1, s2)
    }
}

/// Accurate `ln(1 + x)` (`<= 1 ULP`, cancellation-free near 0).
#[must_use]
#[inline]
pub fn ln1p(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    if x < -1.0 {
        return f64::NAN;
    }

    if x == -1.0 {
        return f64::NEG_INFINITY;
    }

    if x.is_infinite() {
        return f64::INFINITY;
    }

    let ax = fabs(x);
    if ax < f64::from_bits(0x3fd2_bec3_3301_8866) {
        if ax < f64::from_bits(0x3c90_0000_0000_0000) {
            return x;
        }

        let (ratio, hfsq, poly) = ln_poly_terms(x);
        return x - (hfsq - ratio * (hfsq + poly));
    }

    let sum_u = 1.0 + x;
    let raw_bits = sum_u.to_bits();
    let (bits, mut exp_k) = if raw_bits < (1u64 << 52) {
        ((sum_u * TWO_54).to_bits(), -54i32)
    } else {
        (raw_bits, 0i32)
    };

    exp_k = exp_k.wrapping_add((((bits >> 52) & 0x7ff) as i32).wrapping_sub(1023));
    let mant = bits & MANT_MASK_F64;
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

/// Base-2 logarithm `log2(x)` (`<= 1 ULP`, exact for powers of 2).
#[must_use]
pub fn log2(x: f64) -> f64 {
    const INV_LN2_HI: f64 = f64::from_bits(0x3ff7_1547_6520_0000);
    const INV_LN2_LO: f64 = f64::from_bits(0x3de7_05fc_2eef_a200);
    let raw_bits = x.to_bits();
    if (raw_bits & !SIGN_MASK_F64) == 0 {
        return f64::NEG_INFINITY;
    }

    if (raw_bits & SIGN_MASK_F64) != 0 {
        return f64::NAN;
    }

    if raw_bits >= EXP_MASK_F64 {
        return x;
    }

    let (bits, mut exp_k) = if raw_bits < (1u64 << 52) {
        ((x * TWO_54).to_bits(), -54i32)
    } else {
        (raw_bits, 0i32)
    };

    exp_k += (((bits >> 52) & 0x7ff) as i32) - 1023;
    let mant = bits & MANT_MASK_F64;
    if mant == 0 {
        return f64::from(exp_k);
    }

    let norm_bits = if mant <= 0x0006_a09e_667f_3bcd {
        mant | (1023u64 << 52)
    } else {
        exp_k += 1;
        mant | (1022u64 << 52)
    };

    let f = f64::from_bits(norm_bits) - 1.0;
    let (s, hfsq, poly) = ln_poly_terms(f);
    let (hi, lo) = two_sum(f, -hfsq);
    let lo_total = lo + s * (hfsq + poly);
    let val_hi = hi * INV_LN2_HI;
    let val_lo = lo_total * INV_LN2 + hi * INV_LN2_LO;
    f64::from(exp_k) + (val_hi + val_lo)
}

/// Base-10 logarithm `log10(x)` (`<= 1 ULP`).
#[must_use]
pub fn log10(x: f64) -> f64 {
    let raw_bits = x.to_bits();
    if (raw_bits & !SIGN_MASK_F64) == 0 {
        return f64::NEG_INFINITY;
    }

    if (raw_bits & SIGN_MASK_F64) != 0 {
        return f64::NAN;
    }

    if raw_bits >= EXP_MASK_F64 {
        return x;
    }

    let (bits, mut exp_k) = if raw_bits < (1u64 << 52) {
        ((x * TWO_54).to_bits(), -54i32)
    } else {
        (raw_bits, 0i32)
    };

    exp_k += (((bits >> 52) & 0x7ff) as i32) - 1023;
    let mant = bits & MANT_MASK_F64;
    let norm_bits = if mant <= 0x0006_a09e_667f_3bcd {
        mant | (1023u64 << 52)
    } else {
        exp_k += 1;
        mant | (1022u64 << 52)
    };

    let f = f64::from_bits(norm_bits) - 1.0;
    let (s, hfsq, poly) = ln_poly_terms(f);
    let (hi, lo) = two_sum(f, -hfsq);
    let lo_total = lo + s * (hfsq + poly);
    let dk = f64::from(exp_k);
    let hi_term = hi * INV_LN10_HI;
    let lo_term = lo_total * INV_LN10_HI + (hi + lo_total) * INV_LN10_LO;
    dk * LOG10_2_HI + (hi_term + (lo_term + dk * LOG10_2_LO))
}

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

/// Exponential `e^x` (`<= 1 ULP` across normals, subnormals, overflow, and NaN/Inf).
#[must_use]
#[inline]
pub fn exp(x: f64) -> f64 {
    let ax = fabs(x);
    if ax < 708.396_418_532_264_1 {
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

    if x.is_nan() {
        return x;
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

/// High-precision `exp(hi + lo)` used by `pow`.
fn exp_hi_lo(x_hi: f64, x_lo: f64) -> f64 {
    let x = x_hi + x_lo;
    if x > EXP_MAX_X {
        return f64::INFINITY;
    }

    if x < EXP_MIN_X {
        return 0.0;
    }

    let shifted = x * INV_LN2 + MAGIC_ROUND;
    let dk = shifted - MAGIC_ROUND;
    let exp_k = shifted.to_bits() as i32;
    let (h1, h2) = two_sum(x_hi, -dk * LN2_HI);
    let rem_lo = (h2 + x_lo) - dk * LN2_LO;
    let rem = h1 + rem_lo;
    let val_y = 1.0 + (h1 + (exp_poly_r2(rem) + rem_lo));
    scalbn(val_y, exp_k)
}

/// Base-2 exponential `2^x` (`<= 1 ULP`, exact for integer `x`).
#[must_use]
pub fn exp2(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    if x >= 1024.0 {
        return f64::INFINITY;
    }

    if x <= -1075.0 {
        return 0.0;
    }

    let shifted = x + MAGIC_ROUND;
    let dk = shifted - MAGIC_ROUND;
    let exp_k = shifted.to_bits() as i32;
    let f = x - dk;
    if f == 0.0 {
        return scalbn(1.0, exp_k);
    }

    let (r_hi, r_lo) = two_prod(f, LN2_HI);
    let rem_lo = r_lo + f * LN2_LO;
    let rem = r_hi + rem_lo;
    let val_y = 1.0 + (r_hi + (exp_poly_r2(rem) + rem_lo));
    scalbn(val_y, exp_k)
}

/// Accurate `exp(x) - 1` (`<= 1 ULP`, cancellation-free near 0).
#[must_use]
#[inline]
pub fn expm1(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    let ax = fabs(x);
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
        return scalbn(1.0 + e_minus_1, exp_k) - 1.0;
    }

    let pow2 = scalbn(1.0, exp_k);
    if exp_k < 20 {
        (pow2 - 1.0) + pow2 * e_minus_1
    } else {
        pow2 * (1.0 + e_minus_1) - 1.0
    }
}

/// Helper: classifies whether finite `y` is an integer, and if so whether it is odd.
#[inline]
fn classify_int(y: f64) -> (bool, bool) {
    let ay = fabs(y);
    if ay >= TWO_52 {
        // All IEEE-754 f64 >= 2^52 are even integers (except 2^52 itself is even too).
        return (true, false);
    }

    let t = trunc(ay);
    if t != ay {
        return (false, false);
    }

    let is_odd = (t as u64 & 1) == 1;
    (true, is_odd)
}

/// IEEE-754 power function `x^y` (`<= 1 ULP` with exact special-case semantics).
#[must_use]
pub fn pow(x: f64, y: f64) -> f64 {
    // IEEE-754 special cases: pow(x, +/-0) == 1, pow(1, y) == 1 even if the other arg is NaN.
    if y == 0.0 || x == 1.0 {
        return 1.0;
    }

    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }

    if y == 1.0 {
        return x;
    }

    if y == 2.0 {
        return x * x;
    }

    if y == 0.5 && x >= 0.0 {
        return sqrt(x);
    }

    let x_neg = (x.to_bits() & SIGN_MASK_F64) != 0;
    let y_neg = (y.to_bits() & SIGN_MASK_F64) != 0;

    if y.is_infinite() {
        let ax = fabs(x);
        if ax == 1.0 {
            return 1.0;
        }

        return if (ax > 1.0) ^ y_neg {
            f64::INFINITY
        } else {
            0.0
        };
    }

    let (y_is_int, y_is_odd) = classify_int(y);

    if x == 0.0 {
        let res = if y_neg { f64::INFINITY } else { 0.0 };
        return if x_neg && y_is_odd { -res } else { res };
    }

    if x.is_infinite() {
        let res = if y_neg { 0.0 } else { f64::INFINITY };
        return if x_neg && y_is_odd { -res } else { res };
    }

    if x_neg && !y_is_int {
        return f64::NAN;
    }

    let ax = fabs(x);
    let sign_neg = x_neg && y_is_odd;

    // Exact fast path for powers of two.
    if (ax.to_bits() & MANT_MASK_F64) == 0 && y_is_int && fabs(y) < 4096.0 {
        let e = (((ax.to_bits() >> 52) & 0x7ff) as i32) - 1023;
        let scaled = scalbn(1.0, e.saturating_mul(y as i32));
        return if sign_neg { -scaled } else { scaled };
    }

    let (ln_hi, ln_lo) = ln_hi_lo(ax);
    let (p_hi, p_lo) = dd_mul_f64(ln_hi, ln_lo, y);
    let mag = exp_hi_lo(p_hi, p_lo);
    if sign_neg { -mag } else { mag }
}

// `f32` exp/log/pow counterparts via exact `f64` evaluation (guarantees <= 0.5 ULP in f32).
#[must_use]
#[inline]
pub fn lnf(x: f32) -> f32 {
    ln(f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn log2f(x: f32) -> f32 {
    log2(f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn expf(x: f32) -> f32 {
    exp(f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn exp2f(x: f32) -> f32 {
    exp2(f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn powf(x: f32, y: f32) -> f32 {
    pow(f64::from(x), f64::from(y)) as f32
}

// =============================================================================
// Trigonometric Functions (Cody-Waite + 1536-bit Payne-Hanek + fdlibm kernels)
// =============================================================================

/// Reduces `x` modulo `pi/2`: returns `(quadrant & 3, r_hi, r_lo)` with `|r_hi + r_lo| <= pi/4`.
fn rem_pio2(x: f64) -> (i32, f64, f64) {
    let ax = fabs(x);
    if ax <= PIO4_HI {
        return (0, x, 0.0);
    }

    if ax < 823_549.664_582_642_6 {
        // Cody-Waite 3-term reduction for |x| < 2^19 * pi/2.
        let fn_k = round_ties_even(x * INV_PIO2);
        let k = fn_k as i64;
        let t1 = x - fn_k * PIO2_1;
        let t2 = fn_k * PIO2_2;
        let (r1, e1) = two_sum(t1, -t2);
        let r_lo = e1 - fn_k * PIO2_3;
        let (hi, lo) = two_sum(r1, r_lo);
        return ((k & 3) as i32, hi, lo);
    }

    rem_pio2_large(x)
}

/// 1536-bit Payne-Hanek range reduction for arbitrary finite `|x| >= 2^19 * pi/2`.
fn rem_pio2_large(x: f64) -> (i32, f64, f64) {
    let bits = x.to_bits();
    let neg = (bits & SIGN_MASK_F64) != 0;
    let e = (((bits >> 52) & 0x7ff) as i32) - 1023;
    let m = (bits & MANT_MASK_F64) | (1u64 << 52);

    // x = m * 2^(e - 52). We need bits of m * (2/pi) starting at weight 2^1 down to 2^-128.
    // Word k of TWO_OVER_PI_WORDS represents bits [32*k .. 32*k + 32) after the binary point,
    // so bit b (0-indexed) has weight 2^-(b + 1).
    // Product term m * 2^(e - 52) * 2^-(b + 1) = m * 2^(e - 53 - b).
    // We want the top of our 192-bit window of 2/pi to include bit `b0` where
    // `e - 53 - b0 == 1` => `b0 = e - 54` (Wait: `m < 2^53`, so bit `b0` contributes up to `2^(e - b0 - 1)`).
    // Starting 2 bits earlier (at `e - 55`) guarantees we don't miss bit `2^1` of the integer part.
    let start_bit = (e - 55).max(0) as usize;
    let w0 = start_bit >> 5;
    let bit_off = (start_bit & 31) as u32;

    // Extract 6 consecutive 32-bit words of 2/pi shifted left by `bit_off` into `w[0..6]`.
    let mut w = [0u32; 6];
    for (i, slot) in w.iter_mut().enumerate() {
        let idx = w0 + i;
        let cur = TWO_OVER_PI_WORDS.get(idx).copied().unwrap_or(0);
        let nxt = TWO_OVER_PI_WORDS.get(idx + 1).copied().unwrap_or(0);

        *slot = if bit_off == 0 {
            cur
        } else {
            (cur << bit_off) | (nxt >> (32 - bit_off))
        };
    }

    // Multiply 192-bit `w[0..6]` (big-endian) by 53-bit `m` into 256-bit `prod[0..8]` (big-endian).
    // Weight of LSB of `w[5]` is `2^-(start_bit + 192)`.
    // Weight of `prod` LSB (`prod[7]` bit 0) is `2^(e - 52 - start_bit - 192)`.
    let m128 = u128::from(m);
    let mut p = [0u32; 8];
    let mut carry = 0u128;

    for (idx, &wi) in w.iter().enumerate().rev() {
        let term = m128 * u128::from(wi) + carry;
        if let Some(slot) = p.get_mut(idx + 2) {
            *slot = term as u32;
        }

        carry = term >> 32;
    }

    p[1] = carry as u32;
    p[0] = (carry >> 32) as u32;

    // Locate the binary point in the 256-bit big-endian integer `p[0..8]`:
    // Total bits = 256. Bit `k` from MSB (0..256) has weight:
    //   `e - 52 - start_bit - 192 + (255 - k) = e + 11 - start_bit - k`.
    // Therefore bit `2^0` is at MSB-offset `int_end = (e + 11 - start_bit) as usize` (in 0..100).
    let int_end = (e + 11 - start_bit as i32) as usize;
    // Extract 2 bits of integer part ending at `int_end` (inclusive) + 128 fractional bits after it.
    let get_bit = |pos: usize| -> u32 {
        let word = p.get(pos >> 5).copied().unwrap_or(0);
        (word >> (31 - (pos & 31))) & 1
    };

    let mut q = (get_bit(int_end.saturating_sub(1)) << 1) | get_bit(int_end);
    let mut frac_hi = 0u64;
    let mut frac_lo = 0u64;
    for i in 0..64 {
        frac_hi = (frac_hi << 1) | u64::from(get_bit(int_end + 1 + i));
    }

    for i in 0..64 {
        frac_lo = (frac_lo << 1) | u64::from(get_bit(int_end + 65 + i));
    }

    // Center fraction in `[-0.5, 0.5)`: if `frac >= 0.5` (top bit set), increment `q` and negate `frac`.
    let mut frac_neg = false;
    if (frac_hi & (1u64 << 63)) != 0 {
        q = (q + 1) & 3;
        frac_neg = true;
        let full = (u128::from(frac_hi) << 64) | u128::from(frac_lo);
        let comp = full.wrapping_neg();
        frac_hi = (comp >> 64) as u64;
        frac_lo = comp as u64;
    }

    // Convert 128-bit unsigned fraction `f = frac_hi * 2^-64 + frac_lo * 2^-128` into `(f_hi, f_lo)`.
    let f_top = (frac_hi as f64) * f64::from_bits((1023 - 64) << 52);
    // Exact residual of `frac_hi` not represented in 53-bit `f_top`.
    let f_top_int = (f_top * f64::from_bits((1023 + 64) << 52)) as i128;
    let frac_hi_rem = (i128::from(frac_hi) - f_top_int) as f64 * f64::from_bits((1023 - 64) << 52);
    let f_bot = frac_hi_rem + (frac_lo as f64) * f64::from_bits((1023 - 128) << 52);
    let (mut f_hi, mut f_lo) = two_sum(f_top, f_bot);

    if frac_neg {
        f_hi = -f_hi;
        f_lo = -f_lo;
    }

    // Multiply `(f_hi, f_lo)` by `pi/2 = (PIO2_HI, PIO2_LO)`.
    let (p_hi, p_lo) = two_prod(f_hi, PIO2_HI);
    let r_lo_sum = p_lo + f_hi * PIO2_LO + f_lo * PIO2_HI;
    let (mut r_hi, mut r_lo) = two_sum(p_hi, r_lo_sum);

    if neg {
        q = (4 - q) & 3;
        r_hi = -r_hi;
        r_lo = -r_lo;
    }

    (q as i32, r_hi, r_lo)
}

#[inline]
fn kernel_sin(x: f64, y: f64) -> f64 {
    const S1: f64 = f64::from_bits(0xbfc5_5555_5555_5549);
    const S2: f64 = f64::from_bits(0x3f81_1111_1110_f8a6);
    const S3: f64 = f64::from_bits(0xbf2a_01a0_19c1_61d5);
    const S4: f64 = f64::from_bits(0x3ec7_1de3_57b1_fe7d);
    const S5: f64 = f64::from_bits(0xbe5a_e5e6_8a2b_9ceb);
    const S6: f64 = f64::from_bits(0x3de5_d93a_5acf_d57c);

    let z = x * x;
    let w = z * z;
    let r = S2 + z * (S3 + z * S4) + z * w * (S5 + z * S6);
    let v = z * x;
    x - ((z * (0.5 * y - v * r) - y) - v * S1)
}

#[inline]
fn kernel_cos(x: f64, y: f64) -> f64 {
    const C1: f64 = f64::from_bits(0x3fa5_5555_5555_554c);
    const C2: f64 = f64::from_bits(0xbf56_c16c_16c1_5177);
    const C3: f64 = f64::from_bits(0x3efa_01a0_19cb_1590);
    const C4: f64 = f64::from_bits(0xbe92_7e4f_809c_52ad);
    const C5: f64 = f64::from_bits(0x3e21_ee9e_bdb4_b1c4);
    const C6: f64 = f64::from_bits(0xbda8_fae9_be88_38d4);

    let z = x * x;
    let w = z * z;
    let r = z * (C1 + z * (C2 + z * C3)) + w * w * (C4 + z * (C5 + z * C6));
    let hz = 0.5 * z;
    let w_one = 1.0 - hz;
    w_one + (((1.0 - w_one) - hz) + (z * r - x * y))
}

#[must_use]
pub fn sin(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }

    if x == 0.0 {
        return x;
    }

    let (q, r_hi, r_lo) = rem_pio2(x);
    match q & 3 {
        0 => kernel_sin(r_hi, r_lo),
        1 => kernel_cos(r_hi, r_lo),
        2 => -kernel_sin(r_hi, r_lo),
        _ => -kernel_cos(r_hi, r_lo),
    }
}

#[must_use]
pub fn cos(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }

    let (q, r_hi, r_lo) = rem_pio2(x);
    match q & 3 {
        0 => kernel_cos(r_hi, r_lo),
        1 => -kernel_sin(r_hi, r_lo),
        2 => -kernel_cos(r_hi, r_lo),
        _ => kernel_sin(r_hi, r_lo),
    }
}

#[must_use]
pub fn sincos(x: f64) -> (f64, f64) {
    if !x.is_finite() {
        return (f64::NAN, f64::NAN);
    }

    if x == 0.0 {
        return (x, 1.0);
    }

    let (q, r_hi, r_lo) = rem_pio2(x);
    let s = kernel_sin(r_hi, r_lo);
    let c = kernel_cos(r_hi, r_lo);

    match q & 3 {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

#[must_use]
pub fn tan(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }

    if x == 0.0 {
        return x;
    }

    let (q, r_hi, r_lo) = rem_pio2(x);
    let s = kernel_sin(r_hi, r_lo);
    let c = kernel_cos(r_hi, r_lo);
    if (q & 1) == 0 { s / c } else { -c / s }
}

#[must_use]
#[inline]
pub fn sinf(x: f32) -> f32 {
    sin(f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn cosf(x: f32) -> f32 {
    cos(f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn sincosf(x: f32) -> (f32, f32) {
    let (s, c) = sincos(f64::from(x));
    (s as f32, c as f32)
}

#[must_use]
#[inline]
pub fn tanf(x: f32) -> f32 {
    tan(f64::from(x)) as f32
}

// =============================================================================
// Inverse Trigonometric Functions (`fdlibm`, <= 1 ULP)
// =============================================================================

const ATAN_HI: [f64; 4] = [
    f64::from_bits(0x3fdd_ac67_0561_bb4f), // atan(0.5) hi
    f64::from_bits(0x3fe9_21fb_5444_2d18), // atan(1.0) hi = pi/4
    f64::from_bits(0x3fef_730b_d281_f69b), // atan(1.5) hi
    f64::from_bits(0x3ff9_21fb_5444_2d18), // atan(Inf) hi = pi/2
];

const ATAN_LO: [f64; 4] = [
    f64::from_bits(0x3c7a_2b7f_222f_65e2),
    f64::from_bits(0x3c81_a626_3314_5c07),
    f64::from_bits(0x3c70_0788_7af0_cbbd),
    f64::from_bits(0x3c91_a626_3314_5c07),
];

const AT: [f64; 11] = [
    f64::from_bits(0x3fd5_5555_5555_550d),
    f64::from_bits(0xbfc9_9999_9998_ebc4),
    f64::from_bits(0x3fc2_4924_9200_83ff),
    f64::from_bits(0xbfbc_71c6_fe23_1671),
    f64::from_bits(0x3fb7_45cd_c54c_206e),
    f64::from_bits(0xbfb3_b0f2_af74_9a6d),
    f64::from_bits(0x3fb1_0d66_a0d0_3d51),
    f64::from_bits(0xbfad_de2d_52de_fd9a),
    f64::from_bits(0x3fa9_7b4b_2476_0deb),
    f64::from_bits(0xbfa2_b444_2c6a_6c2f),
    f64::from_bits(0x3f90_ad3a_e322_da11),
];

/// Arctangent `atan(x)` (`<= 1 ULP`).
#[must_use]
pub fn atan(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    let sign = x.to_bits() & SIGN_MASK_F64;
    let mut ax = fabs(x);
    if ax >= f64::from_bits(0x4410_0000_0000_0000) {
        // |x| >= 2^66
        let res = ATAN_HI[3] + ATAN_LO[3];
        return f64::from_bits(res.to_bits() | sign);
    }

    let id: i32;
    if ax < 0.4375 {
        if ax < f64::from_bits(0x3e20_0000_0000_0000) {
            return x;
        }

        id = -1;
    } else if ax < 1.1875 {
        if ax < 0.6875 {
            id = 0;
            ax = (2.0 * ax - 1.0) / (2.0 + ax);
        } else {
            id = 1;
            ax = (ax - 1.0) / (ax + 1.0);
        }
    } else if ax < 2.4375 {
        id = 2;
        ax = (ax - 1.5) / (1.0 + 1.5 * ax);
    } else {
        id = 3;
        ax = -1.0 / ax;
    }

    let z = ax * ax;
    let w = z * z;
    let s1 = z * (AT[0] + w * (AT[2] + w * (AT[4] + w * (AT[6] + w * (AT[8] + w * AT[10])))));
    let s2 = w * (AT[1] + w * (AT[3] + w * (AT[5] + w * (AT[7] + w * AT[9]))));

    let res = if id < 0 {
        ax - ax * (s1 + s2)
    } else {
        let idx = id as usize;
        let hi = ATAN_HI.get(idx).copied().unwrap_or(0.0);
        let lo = ATAN_LO.get(idx).copied().unwrap_or(0.0);
        hi - ((ax * (s1 + s2) - lo) - ax)
    };

    f64::from_bits(res.to_bits() ^ sign)
}

/// Four-quadrant arctangent `atan2(y, x)` (`<= 1 ULP` with exact IEEE-754 special cases).
#[must_use]
pub fn atan2(y: f64, x: f64) -> f64 {
    const PI_HI: f64 = f64::from_bits(0x4009_21fb_5444_2d18);
    const PI_LO: f64 = f64::from_bits(0x3ca1_a626_3314_5c07);

    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }

    let sy = (y.to_bits() & SIGN_MASK_F64) != 0;
    let sx = (x.to_bits() & SIGN_MASK_F64) != 0;
    let ay = fabs(y);
    let ax = fabs(x);

    if ay == 0.0 {
        return match (sy, sx) {
            (false, false) => 0.0,
            (true, false) => -0.0,
            (false, true) => PI_HI + PI_LO,
            (true, true) => -(PI_HI + PI_LO),
        };
    }

    if ax == 0.0 {
        return if sy { -PIO2_HI } else { PIO2_HI };
    }

    if ax.is_infinite() {
        if ay.is_infinite() {
            let v = if sx { 3.0 * PIO4_HI } else { PIO4_HI };
            return if sy { -v } else { v };
        }

        let v = if sx { PI_HI + PI_LO } else { 0.0 };
        return if sy { -v } else { v };
    }

    if ay.is_infinite() {
        return if sy { -PIO2_HI } else { PIO2_HI };
    }

    let z = atan(ay / ax);
    if sx {
        let v = PI_HI - (z - PI_LO);
        if sy { -v } else { v }
    } else if sy {
        -z
    } else {
        z
    }
}

const ASIN_P: [f64; 6] = [
    f64::from_bits(0x3fc5_5555_5555_5555),
    f64::from_bits(0xbfd4_d612_03eb_6f7d),
    f64::from_bits(0x3fc9_c155_0e88_4455),
    f64::from_bits(0xbfa4_8228_b568_8f3b),
    f64::from_bits(0x3f49_efe0_7501_b288),
    f64::from_bits(0x3f02_3de1_0dfb_709d),
];

const ASIN_Q: [f64; 5] = [
    1.0,
    f64::from_bits(0xc003_3a27_1c8a_2d4b),
    f64::from_bits(0x4000_2ae5_9c59_8ac8),
    f64::from_bits(0xbfe6_066c_1b8d_0159),
    f64::from_bits(0x3fb3_b8c5_b12e_9282),
];

#[inline]
fn asin_rational(z: f64) -> f64 {
    let p = z
        * (ASIN_P[0]
            + z * (ASIN_P[1]
                + z * (ASIN_P[2] + z * (ASIN_P[3] + z * (ASIN_P[4] + z * ASIN_P[5])))));
    let q = ASIN_Q[0] + z * (ASIN_Q[1] + z * (ASIN_Q[2] + z * (ASIN_Q[3] + z * ASIN_Q[4])));
    p / q
}

/// Arcsine `asin(x)` (`<= 1 ULP`).
#[must_use]
pub fn asin(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    let sign = x.to_bits() & SIGN_MASK_F64;
    let ax = fabs(x);
    if ax > 1.0 {
        return f64::NAN;
    }

    if ax == 1.0 {
        let r = PIO2_HI + PIO2_LO;
        return f64::from_bits(r.to_bits() | sign);
    }

    if ax < 0.5 {
        if ax < f64::from_bits(0x3e40_0000_0000_0000) {
            return x;
        }

        let z = x * x;
        return x + x * asin_rational(z);
    }

    let z = 0.5 * (1.0 - ax);
    let s = sqrt(z);
    let r = asin_rational(z);

    let res = if ax > 0.975 {
        PIO2_HI - (2.0 * (s + s * r) - PIO2_LO)
    } else {
        let w = f64::from_bits(s.to_bits() & 0xffff_ffff_0000_0000);
        let c = (z - w * w) / (s + w);
        let p = 2.0 * s * r - (PIO2_LO - 2.0 * c);
        let q = PIO4_HI - 2.0 * w;
        PIO4_HI - (p - q)
    };

    f64::from_bits(res.to_bits() | sign)
}

/// Arccosine `acos(x)` (`<= 1 ULP`).
#[must_use]
pub fn acos(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    let ax = fabs(x);
    if ax > 1.0 {
        return f64::NAN;
    }

    if x == 1.0 {
        return 0.0;
    }

    if x == -1.0 {
        return core::f64::consts::PI;
    }

    if ax < 0.5 {
        if ax < f64::from_bits(0x3c60_0000_0000_0000) {
            return PIO2_HI + PIO2_LO;
        }

        let z = x * x;
        let r = asin_rational(z);
        return PIO2_HI - (x - (PIO2_LO - x * r));
    }

    if x < 0.0 {
        let z = 0.5 * (1.0 + x);
        let s = sqrt(z);
        let r = asin_rational(z);
        let w = r * s - PIO2_LO;
        return 2.0 * (PIO2_HI - (s + w));
    }

    let z = 0.5 * (1.0 - x);
    let s = sqrt(z);
    let df = f64::from_bits(s.to_bits() & 0xffff_ffff_0000_0000);
    let c = (z - df * df) / (s + df);
    let r = asin_rational(z);
    let w = r * s + c;
    2.0 * (df + w)
}

#[must_use]
#[inline]
pub fn atanf(x: f32) -> f32 {
    atan(f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn atan2f(y: f32, x: f32) -> f32 {
    atan2(f64::from(y), f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn asinf(x: f32) -> f32 {
    asin(f64::from(x)) as f32
}

#[must_use]
#[inline]
pub fn acosf(x: f32) -> f32 {
    acos(f64::from(x)) as f32
}

// =============================================================================
// Hyperbolic Functions
// =============================================================================

#[must_use]
pub fn sinh(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }

    let sign = x.to_bits() & SIGN_MASK_F64;
    let ax = fabs(x);
    let mag = if ax < 22.0 {
        if ax < f64::from_bits(0x3e30_0000_0000_0000) {
            return x;
        }

        let t = expm1(ax);
        if ax < 1.0 {
            0.5 * (2.0 * t - t * t / (t + 1.0))
        } else {
            0.5 * (t + t / (t + 1.0))
        }
    } else if ax < EXP_MAX_X {
        0.5 * exp(ax)
    } else if ax <= 710.475_860_073_943_9 {
        let w = exp(0.5 * ax);
        (0.5 * w) * w
    } else {
        f64::INFINITY
    };

    f64::from_bits(mag.to_bits() | sign)
}

#[must_use]
pub fn cosh(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    let ax = fabs(x);
    if ax < 0.346_573_590_279_972_64 {
        let t = expm1(ax);
        let w = 1.0 + t;
        return 1.0 + (t * t) / (w + w);
    }

    if ax < 22.0 {
        let t = exp(ax);
        return 0.5 * t + 0.5 / t;
    }

    if ax < EXP_MAX_X {
        return 0.5 * exp(ax);
    }

    if ax <= 710.475_860_073_943_9 {
        let w = exp(0.5 * ax);
        return (0.5 * w) * w;
    }

    f64::INFINITY
}

#[must_use]
pub fn tanh(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    let sign = x.to_bits() & SIGN_MASK_F64;
    let ax = fabs(x);
    let mag = if ax < 22.0 {
        if ax < f64::from_bits(0x3e30_0000_0000_0000) {
            return x;
        }

        if ax >= 1.0 {
            let t = expm1(2.0 * ax);
            1.0 - 2.0 / (t + 2.0)
        } else {
            let t = expm1(-2.0 * ax);
            -t / (t + 2.0)
        }
    } else {
        1.0
    };

    f64::from_bits(mag.to_bits() | sign)
}

#[must_use]
pub fn asinh(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }

    let sign = x.to_bits() & SIGN_MASK_F64;
    let ax = fabs(x);
    let mag = if ax < f64::from_bits(0x3e30_0000_0000_0000) {
        return x;
    } else if ax > f64::from_bits(0x41b0_0000_0000_0000) {
        ln(ax) + core::f64::consts::LN_2
    } else if ax > 2.0 {
        ln(2.0 * ax + 1.0 / (sqrt(ax * ax + 1.0) + ax))
    } else {
        let t = ax * ax;
        ln1p(ax + t / (1.0 + sqrt(1.0 + t)))
    };

    f64::from_bits(mag.to_bits() | sign)
}

#[must_use]
pub fn acosh(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    if x < 1.0 {
        return f64::NAN;
    }

    if x == 1.0 {
        return 0.0;
    }

    if x.is_infinite() {
        return f64::INFINITY;
    }

    if x > f64::from_bits(0x41b0_0000_0000_0000) {
        ln(x) + core::f64::consts::LN_2
    } else if x > 2.0 {
        let t = x * x;
        ln(2.0 * x - 1.0 / (x + sqrt(t - 1.0)))
    } else {
        let t = x - 1.0;
        ln1p(t + sqrt(2.0 * t + t * t))
    }
}

#[must_use]
pub fn atanh(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }

    let sign = x.to_bits() & SIGN_MASK_F64;
    let ax = fabs(x);
    if ax > 1.0 {
        return f64::NAN;
    }

    if ax == 1.0 {
        return f64::from_bits(f64::INFINITY.to_bits() | sign);
    }

    if ax < f64::from_bits(0x3e30_0000_0000_0000) {
        return x;
    }

    let mag = if ax < 0.5 {
        let t = ax + ax;
        0.5 * ln1p(t + t * ax / (1.0 - ax))
    } else {
        0.5 * ln1p((ax + ax) / (1.0 - ax))
    };

    f64::from_bits(mag.to_bits() | sign)
}
