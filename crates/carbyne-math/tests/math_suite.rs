#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::float_cmp,
    clippy::too_many_lines,
    clippy::unreadable_literal
)]

use core::fmt::Write as _;

use carbyne_alloc::{Align, Arena, MemoryMap};
use carbyne_math::{
    ColorError, Decimal, DecimalError, Hsl, Insets, LinearRgba, Mat3, Mat4, Point, Rect, Rgba8,
    RoundingStrategy, Size, TopoError, Transform2D, U256, U512, UintParseError, Vec2, Vec3, Vec4,
    algo, color, libm,
};
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

const fn next_u256(rng: &mut carbyne_prop::PropRng) -> U256 {
    U256([
        rng.next_u64(),
        rng.next_u64(),
        rng.next_u64(),
        rng.next_u64(),
    ])
}

struct StackFmt {
    buf: [u8; 256],
    len: usize,
}

impl StackFmt {
    const fn new() -> Self {
        Self {
            buf: [0; 256],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for StackFmt {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len() - self.len;
        if bytes.len() > avail {
            return Err(core::fmt::Error);
        }

        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

const fn ulp_diff_f64(a: f64, b: f64) -> u64 {
    if a.is_nan() && b.is_nan() {
        return 0;
    }

    if a.is_nan() || b.is_nan() {
        return u64::MAX;
    }

    let ua = a.to_bits();
    let ub = b.to_bits();
    // Map IEEE-754 bits to monotone unsigned space
    let ma = if (ua >> 63) != 0 {
        !ua
    } else {
        ua | (1u64 << 63)
    };

    let mb = if (ub >> 63) != 0 {
        !ub
    } else {
        ub | (1u64 << 63)
    };

    ma.abs_diff(mb)
}

#[allow(clippy::items_after_statements)]
fn test_libm(runner: &mut carbyne_prop::PropRunner) -> i32 {
    // 1. Exact trig reference vectors from Python 3.14 (including Payne-Hanek 1e20, 1e100, 1e300)
    const TRIG: &[(u64, u64, u64, u64)] = &[
        (
            0x0000000000000000,
            0x0000000000000000,
            0x3ff0000000000000,
            0x0000000000000000,
        ),
        (
            0x3d719799812dea11,
            0x3d719799812dea11,
            0x3ff0000000000000,
            0x3d719799812dea11,
        ),
        (
            0x3fe0000000000000,
            0x3fdeaee8744b05f0,
            0x3fec1528065b7d50,
            0x3fe17b4f5bf3474a,
        ),
        (
            0x3ff0000000000000,
            0x3feaed548f090cee,
            0x3fe14a280fb5068c,
            0x3ff8eb245cbee3a6,
        ),
        (
            0x3ff921fb54442d18,
            0x3ff0000000000000,
            0x3c91a62633145c07,
            0x434d02967c31cdb5,
        ),
        (
            0x400921fb54442d18,
            0x3ca1a62633145c07,
            0xbff0000000000000,
            0xbca1a62633145c07,
        ),
        (
            0xc004000000000000,
            0xbfe326af0dcfcab1,
            0xbfe9a2f7ef858b7d,
            0x3fe7e79b4e00bb15,
        ),
        (
            0x4059000000000000,
            0xbfe03425b78c4db8,
            0x3feb981dbf665fdf,
            0xbfe2ca74d62b5d38,
        ),
        (
            0x412e848000000000,
            0xbfd6664b2568d867,
            0x3fedf9df9906d32c,
            0xbfd7e9768ab734c0,
        ),
        (
            0x4202a05f20000000,
            0xbfdf334c7896a4e3,
            0x3febf098901c931a,
            0xbfe1de000f443f50,
        ),
        (
            0x4415af1d78b58c40,
            0xbfe4a5e605fd6450,
            0x3fe872720fc60d3d,
            0xbfeb06fbbe995394,
        ),
        (
            0x54b249ad2594c37d,
            0xbfd85c5e5b929359,
            0x3fed9757496841f5,
            0xbfda5807d6f76f7d,
        ),
        (
            0x7e37e43c8800759c,
            0xbfea2c16b010e385,
            0xbfe2699022adc4c1,
            0x3ff6be411f37ac77,
        ),
        (
            0xc30c6bf526340000,
            0xbfeb76f88136ceba,
            0xbfe06c154609d33f,
            0x3ffac23600a95be4,
        ),
    ];

    for (idx, &(xb, sb, cb, tb)) in TRIG.iter().enumerate() {
        let x = f64::from_bits(xb);
        let (s, c) = libm::sincos(x);
        if ulp_diff_f64(libm::sin(x), f64::from_bits(sb)) > 2
            || ulp_diff_f64(s, f64::from_bits(sb)) > 2
            || ulp_diff_f64(libm::cos(x), f64::from_bits(cb)) > 2
            || ulp_diff_f64(c, f64::from_bits(cb)) > 2
            || ulp_diff_f64(libm::tan(x), f64::from_bits(tb)) > 3
        {
            return 100 + idx as i32;
        }
    }

    // 2. Exact exp/expm1 vectors
    const EXP: &[(u64, u64, u64)] = &[
        (0xc087400000000000, 0x0000000000000002, 0xbff0000000000000),
        (0xc085e00000000000, 0x00d14f2b0fb9307f, 0xbff0000000000000),
        (0xc024000000000000, 0x3f07cd79b5647c9b, 0xbfefffa0ca192a6e),
        (0xbff0000000000000, 0x3fd78b56362cef38, 0xbfe43a54e4e98864),
        (0xbe112e0be826d695, 0x3fefffffff768fa1, 0xbe112e0be801f1d9),
        (0x0000000000000000, 0x3ff0000000000000, 0x0000000000000000),
        (0x3e112e0be826d695, 0x3ff000000044b830, 0x3e112e0be84bbb51),
        (0x3fe0000000000000, 0x3ffa61298e1e069c, 0x3fe4c2531c3c0d38),
        (0x3ff0000000000000, 0x4005bf0a8b145769, 0x3ffb7e151628aed2),
        (0x4024000000000000, 0x40d5829dcf950560, 0x40d5825dcf950560),
        (0x4086280000000000, 0x7fdd422d2be5dc9b, 0x7fdd422d2be5dc9b),
    ];

    for (idx, &(xb, eb, em1b)) in EXP.iter().enumerate() {
        let x = f64::from_bits(xb);
        if ulp_diff_f64(libm::exp(x), f64::from_bits(eb)) > 1
            || ulp_diff_f64(libm::expm1(x), f64::from_bits(em1b)) > 2
        {
            return 200 + idx as i32;
        }
    }

    // 3. Exact log/log2/log10 vectors (including min subnormal 5e-324)
    const LOG: &[(u64, u64, u64, u64)] = &[
        (
            0x0000000000000001,
            0xc0874385446d71c3,
            0xc090c80000000000,
            0xc07434e6420f4374,
        ),
        (
            0x0010000000000000,
            0xc086232bdd7abcd2,
            0xc08ff00000000000,
            0xc0733a7146f72a42,
        ),
        (
            0x2b2bff2ee48e0530,
            0xc06cc845b54b54f2,
            0xc074c315bf6707b1,
            0xc059000000000000,
        ),
        (
            0x3fe0000000000000,
            0xbfe62e42fefa39ef,
            0xbff0000000000000,
            0xbfd34413509f79ff,
        ),
        (
            0x3fefffffca501acb,
            0xbe7ad7f2b1049b9f,
            0xbe835d100a8009b2,
            0xbe6750e5f0ba08cd,
        ),
        (
            0x3ff0000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
        ),
        (
            0x3ff000001ad7f29b,
            0x3e7ad7f2847b6492,
            0x3e835d0fea5fccb7,
            0x3e6750e5ca0b1098,
        ),
        (
            0x4000000000000000,
            0x3fe62e42fefa39ef,
            0x3ff0000000000000,
            0x3fd34413509f79ff,
        ),
        (
            0x4005bf0a8b145769,
            0x3ff0000000000000,
            0x3ff71547652b82fe,
            0x3fdbcb7b1526e50e,
        ),
        (
            0x4024000000000000,
            0x40026bb1bbb55516,
            0x400a934f0979a371,
            0x3ff0000000000000,
        ),
        (
            0x408f400000000000,
            0x401ba18a998fffa0,
            0x4023ee7b471b3a95,
            0x4008000000000000,
        ),
        (
            0x7e37e43c8800759c,
            0x4085963447f87fb5,
            0x408f24a09f1a8b89,
            0x4072c00000000000,
        ),
    ];

    for (idx, &(xb, lnb, l2b, l10b)) in LOG.iter().enumerate() {
        let x = f64::from_bits(xb);
        if ulp_diff_f64(libm::ln(x), f64::from_bits(lnb)) > 1
            || ulp_diff_f64(libm::log2(x), f64::from_bits(l2b)) > 2
            || ulp_diff_f64(libm::log10(x), f64::from_bits(l10b)) > 2
        {
            return 300 + idx as i32;
        }
    }

    // 4. Exact 0.5 ULP sqrt / sqrtf across normals, subnormals, special cases
    if libm::sqrt(0.0).to_bits() != 0.0f64.to_bits()
        || libm::sqrt(-0.0).to_bits() != (-0.0f64).to_bits()
        || !libm::sqrt(-1.0).is_nan()
        || libm::sqrt(f64::INFINITY) != f64::INFINITY
        || libm::sqrt(4.0) != 2.0
        || libm::sqrt(f64::from_bits(1)) != f64::from_bits(0x1e60_0000_0000_0000)
        || libm::sqrtf(9.0) != 3.0
        || libm::sqrtf(-0.0).to_bits() != (-0.0f32).to_bits()
        || !libm::sqrtf(-1.0).is_nan()
    {
        return 40;
    }

    // 5. pow IEEE-754 edge cases + identities
    if libm::pow(f64::NAN, 0.0) != 1.0
        || libm::pow(1.0, f64::NAN) != 1.0
        || libm::pow(-1.0, f64::INFINITY) != 1.0
        || libm::pow(-1.0, f64::NEG_INFINITY) != 1.0
        || libm::pow(-2.0, 3.0) != -8.0
        || libm::pow(-2.0, 2.0) != 4.0
        || !libm::pow(-2.0, 0.5).is_nan()
        || libm::pow(-0.0, -3.0) != f64::NEG_INFINITY
        || libm::pow(-0.0, -2.0) != f64::INFINITY
        || ulp_diff_f64(libm::pow(2.0, 100.0), f64::from_bits((1023 + 100) << 52)) != 0
        || ulp_diff_f64(libm::exp2(10.0), 1024.0) != 0
    {
        return 50;
    }

    // 6. Inverse trig, hyperbolic, cbrt, hypot, rounding, fmod, remainder, nextafter
    if (libm::asin(libm::sin(0.7)) - 0.7).abs() > 1e-15
        || (libm::acos(libm::cos(1.2)) - 1.2).abs() > 1e-15
        || (libm::atan(libm::tan(0.9)) - 0.9).abs() > 1e-15
        || (libm::atan2(1.0, -1.0) - 3.0 * core::f64::consts::FRAC_PI_4).abs() > 1e-15
        || libm::atan2(-0.0, -1.0) != -core::f64::consts::PI
        || (libm::asinh(libm::sinh(2.5)) - 2.5).abs() > 1e-14
        || (libm::acosh(libm::cosh(2.5)) - 2.5).abs() > 1e-14
        || (libm::atanh(libm::tanh(0.8)) - 0.8).abs() > 1e-14
        || (libm::cbrt(-27.0) + 3.0).abs() > 1e-15
        || libm::hypot(f64::INFINITY, f64::NAN) != f64::INFINITY
        || (libm::hypot(3e200, 4e200) - 5e200).abs() > 1e186
        || libm::floor(-1.1) != -2.0
        || libm::ceil(-1.1) != -1.0
        || libm::round(2.5) != 3.0
        || libm::round(-2.5) != -3.0
        || libm::round_ties_even(2.5) != 2.0
        || libm::round_ties_even(3.5) != 4.0
        || (libm::fmod(5.5, 2.0) - 1.5).abs() > 1e-15
        || (libm::remainder(5.5, 2.0) + 0.5).abs() > 1e-15
        || libm::nextafter(0.0, 1.0).to_bits() != 1
        || libm::nextafter(0.0, -1.0).to_bits() != (1u64 << 63 | 1)
    {
        return 60;
    }

    // 7. Property check: exp(ln(x)) ~= x, sqrt(x)^2 ~= x, sin^2 + cos^2 == 1
    if runner
        .check("libm_identities", 2_000, 16, |rng| {
            let u = (rng.next_u64() as f64) / (u64::MAX as f64);
            let x = 0.001 + u * 100.0;
            let sq = libm::sqrt(x);
            if ulp_diff_f64(sq * sq, x) > 2 {
                return Err(70i32);
            }

            let el = libm::exp(libm::ln(x));
            if (el - x).abs() > x * 1e-14 {
                return Err(71);
            }

            let (s, c) = libm::sincos(x);
            if (s * s + c * c - 1.0).abs() > 1e-14 {
                return Err(72);
            }
            Ok(())
        })
        .is_err()
    {
        return 70;
    }

    0
}

fn test_uint(runner: &mut carbyne_prop::PropRunner) -> bool {
    // Edge cases
    if U256::MAX.checked_add(U256::ONE).is_some()
        || U256::ZERO.checked_sub(U256::ONE).is_some()
        || U256::ONE.div_rem(U256::ZERO).is_some()
        || U512::ONE.div_rem(U512::ZERO).is_some()
    {
        return false;
    }

    if U256::from_str_radix("", 10) != Err(UintParseError::Empty)
        || U256::from_str_radix("123", 1) != Err(UintParseError::InvalidRadix)
        || U256::from_str_radix("xyz", 16) != Err(UintParseError::InvalidDigit)
    {
        return false;
    }

    // Parse & display round-trip for U256::MAX
    let max_str = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    let Ok(parsed_max) = U256::from_str_radix(max_str, 10) else {
        return false;
    };

    if parsed_max != U256::MAX {
        return false;
    }

    let mut fmt_buf = StackFmt::new();
    let _ = write!(fmt_buf, "{parsed_max}");
    if fmt_buf.as_str() != max_str {
        return false;
    }

    // Randomized division & widening_mul invariants
    if runner
        .check("uint_div_rem_and_mul", 1_000, 12, |rng| {
            let a = next_u256(rng);
            let b_shift = rng.range_u32(256);
            let b = next_u256(rng) >> b_shift;

            if !b.is_zero() {
                let Some((q, r)) = a.div_rem(b) else {
                    return Err(1i32);
                };

                if r >= b {
                    return Err(2);
                }

                let recon = q.widening_mul(b).checked_add(U512::from_u256(r));
                if recon != Some(U512::from_u256(a)) {
                    return Err(3);
                }
            }

            // Bytes round-trip
            if U256::from_le_bytes(a.to_le_bytes()) != a
                || U256::from_be_bytes(a.to_be_bytes()) != a
            {
                return Err(4);
            }

            // isqrt invariant: s^2 <= a < (s+1)^2
            let s = a.isqrt();
            let sq = s.widening_mul(s);
            let s1 = s.saturating_add(U256::ONE);
            let sq1 = s1.widening_mul(s1);
            if sq > U512::from_u256(a) || (s != U256::MAX && sq1 <= U512::from_u256(a)) {
                return Err(5);
            }
            Ok(())
        })
        .is_err()
    {
        return false;
    }

    // Modular exponentiation (Fermat's little theorem with 61-bit Mersenne prime 2^61 - 1)
    let p = U256::from_u64((1u64 << 61) - 1);
    let base = U256::from_u64(42);
    base.pow_mod(p.wrapping_sub(U256::ONE), p) == Some(U256::ONE)
}

fn test_decimal() -> bool {
    // Classic floating-point killer: 0.1 + 0.2 == 0.3 exactly
    let Ok(d01) = Decimal::parse("0.1") else {
        return false;
    };

    let Ok(d02) = Decimal::parse("0.2") else {
        return false;
    };

    let Ok(d03) = Decimal::parse("0.3") else {
        return false;
    };

    let Some(sum) = d01.checked_add(d02) else {
        return false;
    };

    if sum != d03 {
        return false;
    }

    // Scale-invariant equality & ordering: 1.0 == 1.00 == 1
    let Ok(a) = Decimal::parse("1.0") else {
        return false;
    };

    let Ok(b) = Decimal::parse("1.00") else {
        return false;
    };

    if a != b || a.normalize().scale() != 0 {
        return false;
    }

    // Scientific notation & negative
    let Ok(sci) = Decimal::parse("-1.25e-3") else {
        return false;
    };

    let mut sbuf = StackFmt::new();
    let _ = write!(sbuf, "{sci}");
    if sbuf.as_str() != "-0.00125" {
        return false;
    }

    // Rounding strategies
    let Ok(two_five) = Decimal::parse("2.5") else {
        return false;
    };

    let Ok(three_five) = Decimal::parse("3.5") else {
        return false;
    };

    if two_five.round_dp_with_strategy(0, RoundingStrategy::MidpointNearestEven)
        != Decimal::from_i64(2)
        || three_five.round_dp_with_strategy(0, RoundingStrategy::MidpointNearestEven)
            != Decimal::from_i64(4)
        || two_five.round_dp_with_strategy(0, RoundingStrategy::MidpointAwayFromZero)
            != Decimal::from_i64(3)
        || two_five
            .neg()
            .round_dp_with_strategy(0, RoundingStrategy::ToNegativeInfinity)
            != Decimal::from_i64(-3)
    {
        return false;
    }

    // Exact division & remainder
    let Some(third) = Decimal::ONE.checked_div(Decimal::from_i64(3)) else {
        return false;
    };

    let mut tbuf = StackFmt::new();
    let _ = write!(tbuf, "{third}");
    if tbuf.as_str() != "0.3333333333333333333333333333" {
        return false;
    }

    let Some(rem) = Decimal::from_i64(10).checked_rem(Decimal::from_i64(3)) else {
        return false;
    };

    if rem != Decimal::ONE || Decimal::ONE.checked_div(Decimal::ZERO).is_some() {
        return false;
    }

    if Decimal::parse("") != Err(DecimalError::Empty)
        || Decimal::parse("abc") != Err(DecimalError::InvalidSyntax)
        || Decimal::new(1, 29) != Err(DecimalError::ScaleOutOfRange)
    {
        return false;
    }

    true
}

fn test_geom_and_color() -> bool {
    let v = Vec2::new(3.0, 4.0);
    if (v.length() - 5.0).abs() > 1e-6 {
        return false;
    }

    // Mat3 & Mat4 inverse round-trip
    let m3 = Mat3::from_cols(
        Vec3::new(1.0, 2.0, 0.0),
        Vec3::new(0.0, 1.0, 3.0),
        Vec3::new(4.0, 0.0, 1.0),
    );

    let Some(m3_inv) = m3.inverse() else {
        return false;
    };

    let id3 = m3.mul_mat3(m3_inv);
    if (id3.x_axis.x - 1.0).abs() > 1e-5
        || id3.x_axis.y.abs() > 1e-5
        || (id3.z_axis.z - 1.0).abs() > 1e-5
    {
        return false;
    }

    let m4 = Mat4::from_translation(Vec3::new(10.0, -5.0, 2.0))
        .mul_mat4(Mat4::from_rotation_z(0.7))
        .mul_mat4(Mat4::from_scale(Vec3::new(2.0, 3.0, 4.0)));
    let Some(m4_inv) = m4.inverse() else {
        return false;
    };

    let p4 = Vec4::new(1.0, 2.0, 3.0, 1.0);
    let back = m4_inv.mul_vec4(m4.mul_vec4(p4));
    if (back - p4).length() > 1e-4 {
        return false;
    }

    // Rect & Transform2D
    let r = Rect::from_xywh(10.0, 20.0, 100.0, 50.0);
    let inset = r.inset(Insets::uniform(5.0));
    if inset.size() != Size::new(90.0, 40.0) || !inset.contains(Point::new(15.0, 25.0)) {
        return false;
    }

    let xf = Transform2D::translate(10.0, 20.0).then(Transform2D::scale(2.0, 2.0));
    let Some(xf_inv) = xf.inverse() else {
        return false;
    };

    let pt = Point::new(7.0, -3.0);
    let rt_pt = xf_inv.transform_point(xf.transform_point(pt));
    if (rt_pt.x - pt.x).abs() > 1e-5 || (rt_pt.y - pt.y).abs() > 1e-5 {
        return false;
    }

    // Color hex, sRGB round-trip across ALL 256 levels, Oklab, HSL, WCAG contrast
    if Rgba8::from_hex("#f0a") != Ok(Rgba8::rgb(255, 0, 170))
        || Rgba8::from_hex("#12345678") != Ok(Rgba8::rgba(0x12, 0x34, 0x56, 0x78))
        || Rgba8::from_hex("#12") != Err(ColorError::InvalidLength)
        || Rgba8::from_hex("#zzzzzz") != Err(ColorError::InvalidHexDigit)
    {
        return false;
    }

    for v in 0..=255u8 {
        let back = color::linear_to_srgb_u8(color::srgb_u8_to_linear(v));
        if back != v {
            return false;
        }
    }

    let contrast = Rgba8::WHITE
        .to_linear()
        .contrast_ratio(Rgba8::BLACK.to_linear());
    if (contrast - 21.0).abs() > 1e-4 {
        return false;
    }

    let sample = Rgba8::rgb(64, 180, 230);
    let ok = sample
        .to_linear()
        .to_oklab()
        .to_oklch()
        .to_oklab()
        .to_linear_rgba()
        .to_srgb8();
    if sample.r.abs_diff(ok.r) > 1 || sample.g.abs_diff(ok.g) > 1 || sample.b.abs_diff(ok.b) > 1 {
        return false;
    }

    let hsl_back = Hsl::from_rgba8(sample).to_rgba8();
    if sample.r.abs_diff(hsl_back.r) > 1
        || sample.g.abs_diff(hsl_back.g) > 1
        || sample.b.abs_diff(hsl_back.b) > 1
    {
        return false;
    }

    let blended = Rgba8::rgba(255, 0, 0, 128).blend_over(Rgba8::BLUE);
    if blended.a != 255 || blended.r == 0 || blended.b == 0 {
        return false;
    }

    let _ = LinearRgba::new(0.0, 0.0, 0.0, 1.0);
    true
}

fn test_algo(arena: &mut Arena<'_>, runner: &carbyne_prop::PropRunner) -> bool {
    let mut rng = runner.rng_for("algo_sort_and_select");
    let n = if cfg!(miri) { 48 } else { 2_048 };

    let Ok(buf) = arena.alloc_zeroed::<u64>(n) else {
        return false;
    };

    let Ok(ref_buf) = arena.alloc_zeroed::<u64>(n) else {
        return false;
    };

    // Test adversarial distributions on pdqsort, stable_sort_in, radix_sort_u64_in, quickselect
    for pattern in 0..6u32 {
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = match pattern {
                0 => rng.next_u64(),
                1 => i as u64,                     // sorted
                2 => (n - i) as u64,               // reverse
                3 => 42,                           // all equal
                4 => (i % 5) as u64,               // few unique
                _ => ((i * 2) % n) as u64 ^ 0x555, // sawtooth / organ-pipe
            };
        }

        ref_buf.copy_from_slice(buf);
        algo::pdqsort(buf);
        for w in buf.windows(2) {
            if w[0] > w[1] {
                return false;
            }
        }

        // Check radix sort matches pdqsort identically
        let Ok(mut scratch) = arena.split(n * 32 + 4096, Align::CACHE_LINE) else {
            return false;
        };

        let Ok(rad) = scratch.alloc_zeroed::<u64>(n) else {
            return false;
        };

        rad.copy_from_slice(ref_buf);
        if algo::radix_sort_u64_in(rad, &mut scratch).is_err() || rad != buf {
            return false;
        }

        // Check quickselect finds exact median
        let Ok(sel) = scratch.alloc_zeroed::<u64>(n) else {
            return false;
        };

        sel.copy_from_slice(ref_buf);
        let mid = n / 2;
        if algo::quickselect(sel, mid).copied() != Some(buf[mid]) {
            return false;
        }

        for &x in &sel[..mid] {
            if x > sel[mid] {
                return false;
            }
        }

        for &x in &sel[mid + 1..] {
            if x < sel[mid] {
                return false;
            }
        }
    }

    // Stability proof for stable_sort_by_in and radix_sort_by_key_u64_in
    let Ok(mut s_arena) = arena.split(n * 128 + 4096, Align::CACHE_LINE) else {
        return false;
    };

    let Ok(pairs) = s_arena.alloc_with(n, |i| ((rng.next_u64() % 17), i as u32)) else {
        return false;
    };

    let Ok(pairs_rad) = s_arena.alloc_copied(n, (0u64, 0u32)) else {
        return false;
    };

    pairs_rad.copy_from_slice(pairs);
    if algo::stable_sort_by_in(pairs, &mut s_arena, |a, b| a.0.cmp(&b.0)).is_err() {
        return false;
    }

    if algo::radix_sort_by_key_u64_in(pairs_rad, &mut s_arena, |p| p.0).is_err() {
        return false;
    }

    if pairs != pairs_rad {
        return false;
    }

    for w in pairs.windows(2) {
        if w[0].0 > w[1].0 || (w[0].0 == w[1].0 && w[0].1 >= w[1].1) {
            return false;
        }
    }

    // Radix sort u32
    let Ok(u32_arr) = s_arena.alloc_with(n, |_| rng.next_u64() as u32) else {
        return false;
    };

    let Ok(u32_ref) = s_arena.alloc_zeroed::<u32>(n) else {
        return false;
    };

    u32_ref.copy_from_slice(u32_arr);
    algo::pdqsort(u32_ref);
    if algo::radix_sort_u32_in(u32_arr, &mut s_arena).is_err() || u32_arr != u32_ref {
        return false;
    }

    // Topological sort: valid DAG + cycle detection
    // DAG: 0 -> 1, 0 -> 2, 1 -> 3, 2 -> 3
    let offsets = [0u32, 2, 3, 4, 4];
    let edges = [1u32, 2, 3, 3];
    let mut order = [0u32; 4];
    if algo::topo_sort_in(&offsets, &edges, &mut order, &mut s_arena).is_err() {
        return false;
    }

    if order[0] != 0 || order[3] != 3 {
        return false;
    }

    // Cycle: 0 -> 1 -> 2 -> 0
    let cyc_off = [0u32, 1, 2, 3];
    let cyc_edg = [1u32, 2, 0];
    let mut cyc_out = [0u32; 3];
    algo::topo_sort_in(&cyc_off, &cyc_edg, &mut cyc_out, &mut s_arena) == Err(TopoError::Cycle)
}

fn main(args: ProcessArgs) -> i32 {
    let map_bytes = if cfg!(miri) {
        128 * 1024
    } else {
        2 * 1024 * 1024
    };

    let Ok(mut map) = MemoryMap::new(map_bytes, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let mut runner = carbyne_prop::PropRunner::new(args, "carbyne-math", "math_suite");

    let rc = test_libm(&mut runner);
    if rc != 0 {
        let mut msg = StackFmt::new();
        let _ = writeln!(msg, "math_suite: test_libm failed code={rc}");
        let _ = carbyne_sys::write_stderr_all(msg.as_str().as_bytes());
        return 10;
    }

    if !test_uint(&mut runner) {
        let _ = carbyne_sys::write_stderr_all(b"math_suite: test_uint failed\n");
        return 11;
    }

    if !test_decimal() {
        let _ = carbyne_sys::write_stderr_all(b"math_suite: test_decimal failed\n");
        return 12;
    }

    if !test_geom_and_color() {
        let _ = carbyne_sys::write_stderr_all(b"math_suite: test_geom_and_color failed\n");
        return 13;
    }

    if !test_algo(&mut arena, &runner) {
        let _ = carbyne_sys::write_stderr_all(b"math_suite: test_algo failed\n");
        return 14;
    }

    let _ = carbyne_sys::write_stdout_all(b"math_suite ok\n");
    0
}
