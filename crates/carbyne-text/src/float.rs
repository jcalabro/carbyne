use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;
use carbyne_sys::invariant;

use crate::pow5_table::{POW5_INV_SPLIT, POW5_SPLIT};

/// Error returned when parsing a floating-point number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloatParseError {
    Empty,
    InvalidSyntax,
}

impl core::fmt::Display for FloatParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("empty float string"),
            Self::InvalidSyntax => f.write_str("invalid floating-point syntax"),
        }
    }
}

impl core::error::Error for FloatParseError {}

const DOUBLE_POW5_INV_BITCOUNT: i32 = 125;
const DOUBLE_POW5_BITCOUNT: i32 = 125;

#[inline]
const fn pow5bits(e: i32) -> i32 {
    if e == 0 {
        1
    } else {
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_wrap)]
        {
            (((e as u32).wrapping_mul(1_217_359)) >> 19) as i32 + 1
        }
    }
}

#[inline]
const fn log10_pow2(e: i32) -> u32 {
    #[allow(clippy::cast_sign_loss)]
    {
        ((e as u32).wrapping_mul(78_913)) >> 18
    }
}

#[inline]
const fn log10_pow5(e: i32) -> u32 {
    #[allow(clippy::cast_sign_loss)]
    {
        ((e as u32).wrapping_mul(732_923)) >> 20
    }
}

// =============================================================================
// Ryu Double-to-Decimal (`d2d`) & Float-to-Decimal (`f2d`) Formatting
// =============================================================================

#[inline]
const fn mul_shift64(m: u64, mul: (u64, u64), j: u32) -> u64 {
    let b0 = (m as u128) * (mul.0 as u128);
    let b2 = (m as u128) * (mul.1 as u128);
    #[allow(clippy::cast_possible_truncation)]
    {
        (((b0 >> 64) + b2) >> (j - 64)) as u64
    }
}

#[inline]
const fn mul_shift_all64(m: u64, mul: (u64, u64), j: u32, mm_shift: u32) -> (u64, u64, u64) {
    let vm = mul_shift64(4 * m - 1 - (mm_shift as u64), mul, j);
    let v = mul_shift64(4 * m, mul, j);
    let vp = mul_shift64(4 * m + 2, mul, j);
    (vm, v, vp)
}

#[inline]
const fn pow5_factor(mut value: u64) -> u32 {
    let mut count = 0u32;
    loop {
        let q = value / 5;
        let r = value % 5;
        if r != 0 {
            break;
        }

        value = q;
        count += 1;
    }

    count
}

#[inline]
const fn multiple_of_power_of_5(value: u64, p: u32) -> bool {
    pow5_factor(value) >= p
}

#[inline]
const fn multiple_of_power_of_2(value: u64, p: u32) -> bool {
    value == 0 || value.trailing_zeros() >= p
}

#[inline]
const fn decimal_length17(v: u64) -> u32 {
    if v >= 10_000_000_000_000_000 {
        17
    } else if v >= 1_000_000_000_000_000 {
        16
    } else if v >= 100_000_000_000_000 {
        15
    } else if v >= 10_000_000_000_000 {
        14
    } else if v >= 1_000_000_000_000 {
        13
    } else if v >= 100_000_000_000 {
        12
    } else if v >= 10_000_000_000 {
        11
    } else if v >= 1_000_000_000 {
        10
    } else if v >= 100_000_000 {
        9
    } else if v >= 10_000_000 {
        8
    } else if v >= 1_000_000 {
        7
    } else if v >= 100_000 {
        6
    } else if v >= 10_000 {
        5
    } else if v >= 1_000 {
        4
    } else if v >= 100 {
        3
    } else if v >= 10 {
        2
    } else {
        1
    }
}

/// Core Ryu `d2d`: returns `(mantissa, exp10)` for finite non-zero `(ieee_mantissa, ieee_exponent)`.
#[allow(
    clippy::similar_names,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]
fn ryu_d2d(ieee_mantissa: u64, ieee_exponent: u32) -> (u64, i32) {
    const DOUBLE_MANTISSA_BITS: u32 = 52;
    const DOUBLE_BIAS: i32 = 1023;

    let (e2, m2) = if ieee_exponent == 0 {
        (
            1 - DOUBLE_BIAS - DOUBLE_MANTISSA_BITS as i32 - 2,
            ieee_mantissa,
        )
    } else {
        (
            ieee_exponent as i32 - DOUBLE_BIAS - DOUBLE_MANTISSA_BITS as i32 - 2,
            (1u64 << DOUBLE_MANTISSA_BITS) | ieee_mantissa,
        )
    };

    let even = (m2 & 1) == 0;
    let accept_bounds = even;

    let mv = 4 * m2;
    let mm_shift = u32::from(ieee_mantissa != 0 || ieee_exponent <= 1);

    let mut vr: u64;
    let mut vp: u64;
    let mut vm: u64;
    let e10: i32;
    let mut vm_is_trailing_zeros = false;
    let mut vr_is_trailing_zeros = false;

    if e2 >= 0 {
        let q = log10_pow2(e2).saturating_sub(u32::from(e2 > 3));
        e10 = q as i32;
        let k = DOUBLE_POW5_INV_BITCOUNT + pow5bits(q as i32) - 1;
        #[allow(clippy::cast_sign_loss)]
        let i = (-e2 + q as i32 + k) as u32;
        let mul = POW5_INV_SPLIT.get(q as usize).copied().unwrap_or((0, 0));
        (vm, vr, vp) = mul_shift_all64(m2, mul, i, mm_shift);

        if q <= 21 {
            if mv.is_multiple_of(5) {
                vr_is_trailing_zeros = multiple_of_power_of_5(mv, q);
            } else if accept_bounds {
                vm_is_trailing_zeros = multiple_of_power_of_5(mv - 1 - u64::from(mm_shift), q);
            } else {
                vp = vp.saturating_sub(u64::from(multiple_of_power_of_5(mv + 2, q)));
            }
        }
    } else {
        let q = log10_pow5(-e2).saturating_sub(u32::from(-e2 > 1));
        e10 = q as i32 + e2;
        let i = -e2 - q as i32;
        let k = pow5bits(i) - DOUBLE_POW5_BITCOUNT;
        #[allow(clippy::cast_sign_loss)]
        let j = (q as i32 - k) as u32;
        #[allow(clippy::cast_sign_loss)]
        let mul = POW5_SPLIT.get(i as usize).copied().unwrap_or((0, 0));
        (vm, vr, vp) = mul_shift_all64(m2, mul, j, mm_shift);

        if q <= 1 {
            vr_is_trailing_zeros = true;
            if accept_bounds {
                vm_is_trailing_zeros = mm_shift == 1;
            } else {
                vp = vp.saturating_sub(1);
            }
        } else if q < 63 {
            vr_is_trailing_zeros = multiple_of_power_of_2(mv, q);
        }
    }

    let mut removed = 0i32;
    let mut last_removed_digit = 0u8;

    let output = if vm_is_trailing_zeros || vr_is_trailing_zeros {
        loop {
            let vp_div10 = vp / 10;
            let vm_div10 = vm / 10;
            if vp_div10 <= vm_div10 {
                break;
            }

            let vm_mod10 = (vm % 10) as u32;
            let vr_div10 = vr / 10;
            #[allow(clippy::cast_possible_truncation)]
            let vr_mod10 = (vr % 10) as u8;
            vm_is_trailing_zeros &= vm_mod10 == 0;
            vr_is_trailing_zeros &= last_removed_digit == 0;
            last_removed_digit = vr_mod10;
            vr = vr_div10;
            vp = vp_div10;
            vm = vm_div10;
            removed += 1;
        }

        if vm_is_trailing_zeros {
            loop {
                let vm_div10 = vm / 10;
                let vm_mod10 = (vm % 10) as u32;
                if vm_mod10 != 0 {
                    break;
                }

                let vp_div10 = vp / 10;
                let vr_div10 = vr / 10;
                #[allow(clippy::cast_possible_truncation)]
                let vr_mod10 = (vr % 10) as u8;
                vr_is_trailing_zeros &= last_removed_digit == 0;
                last_removed_digit = vr_mod10;
                vr = vr_div10;
                vp = vp_div10;
                vm = vm_div10;
                removed += 1;
            }
        }

        if vr_is_trailing_zeros && last_removed_digit == 5 && (vr & 1) == 0 {
            last_removed_digit = 4;
        }

        vr + u64::from(
            (vr == vm && (!accept_bounds || !vm_is_trailing_zeros)) || last_removed_digit >= 5,
        )
    } else {
        let mut round_up = false;
        let vp_div100 = vp / 100;
        let vm_div100 = vm / 100;

        if vp_div100 > vm_div100 {
            let vr_div100 = vr / 100;
            let vr_mod100 = vr % 100;
            round_up = vr_mod100 >= 50;
            vr = vr_div100;
            vp = vp_div100;
            vm = vm_div100;
            removed += 2;
        }

        loop {
            let vp_div10 = vp / 10;
            let vm_div10 = vm / 10;
            if vp_div10 <= vm_div10 {
                break;
            }

            let vr_div10 = vr / 10;
            let vr_mod10 = vr % 10;
            round_up = vr_mod10 >= 5;
            vr = vr_div10;
            vp = vp_div10;
            vm = vm_div10;
            removed += 1;
        }

        vr + u64::from(vr == vm || round_up)
    };

    (output, e10 + removed)
}

/// Core Ryu `f2d`: returns `(mantissa, exp10)` for finite non-zero `f32` `(ieee_mantissa, ieee_exponent)`.
#[allow(
    clippy::similar_names,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]
fn ryu_f2d(ieee_mantissa: u32, ieee_exponent: u32) -> (u64, i32) {
    const FLOAT_MANTISSA_BITS: u32 = 23;
    const FLOAT_BIAS: i32 = 127;

    let (e2, m2) = if ieee_exponent == 0 {
        (
            1 - FLOAT_BIAS - FLOAT_MANTISSA_BITS as i32 - 2,
            u64::from(ieee_mantissa),
        )
    } else {
        (
            ieee_exponent as i32 - FLOAT_BIAS - FLOAT_MANTISSA_BITS as i32 - 2,
            u64::from((1u32 << FLOAT_MANTISSA_BITS) | ieee_mantissa),
        )
    };

    let even = (m2 & 1) == 0;
    let accept_bounds = even;
    let mv = 4 * m2;
    let mm_shift = u32::from(ieee_mantissa != 0 || ieee_exponent <= 1);

    let mut vr: u64;
    let mut vp: u64;
    let mut vm: u64;
    let e10: i32;
    let mut vm_is_trailing_zeros = false;
    let mut vr_is_trailing_zeros = false;

    if e2 >= 0 {
        let q = log10_pow2(e2).saturating_sub(u32::from(e2 > 3));
        e10 = q as i32;
        let k = DOUBLE_POW5_INV_BITCOUNT + pow5bits(q as i32) - 1;
        #[allow(clippy::cast_sign_loss)]
        let i = (-e2 + q as i32 + k) as u32;
        let mul = POW5_INV_SPLIT.get(q as usize).copied().unwrap_or((0, 0));
        (vm, vr, vp) = mul_shift_all64(m2, mul, i, mm_shift);

        if q <= 9 {
            if mv.is_multiple_of(5) {
                vr_is_trailing_zeros = multiple_of_power_of_5(mv, q);
            } else if accept_bounds {
                vm_is_trailing_zeros = multiple_of_power_of_5(mv - 1 - u64::from(mm_shift), q);
            } else {
                vp = vp.saturating_sub(u64::from(multiple_of_power_of_5(mv + 2, q)));
            }
        }
    } else {
        let q = log10_pow5(-e2).saturating_sub(u32::from(-e2 > 1));
        e10 = q as i32 + e2;
        let i = -e2 - q as i32;
        let k = pow5bits(i) - DOUBLE_POW5_BITCOUNT;
        #[allow(clippy::cast_sign_loss)]
        let j = (q as i32 - k) as u32;
        #[allow(clippy::cast_sign_loss)]
        let mul = POW5_SPLIT.get(i as usize).copied().unwrap_or((0, 0));
        (vm, vr, vp) = mul_shift_all64(m2, mul, j, mm_shift);

        if q <= 1 {
            vr_is_trailing_zeros = true;
            if accept_bounds {
                vm_is_trailing_zeros = mm_shift == 1;
            } else {
                vp = vp.saturating_sub(1);
            }
        } else if q < 31 {
            vr_is_trailing_zeros = multiple_of_power_of_2(mv, q);
        }
    }

    let mut removed = 0i32;
    let mut last_removed_digit = 0u8;

    let output = if vm_is_trailing_zeros || vr_is_trailing_zeros {
        loop {
            let vp_div10 = vp / 10;
            let vm_div10 = vm / 10;
            if vp_div10 <= vm_div10 {
                break;
            }

            let vm_mod10 = (vm % 10) as u32;
            let vr_div10 = vr / 10;
            #[allow(clippy::cast_possible_truncation)]
            let vr_mod10 = (vr % 10) as u8;
            vm_is_trailing_zeros &= vm_mod10 == 0;
            vr_is_trailing_zeros &= last_removed_digit == 0;
            last_removed_digit = vr_mod10;
            vr = vr_div10;
            vp = vp_div10;
            vm = vm_div10;
            removed += 1;
        }

        if vm_is_trailing_zeros {
            loop {
                let vm_div10 = vm / 10;
                let vm_mod10 = (vm % 10) as u32;
                if vm_mod10 != 0 {
                    break;
                }

                let vp_div10 = vp / 10;
                let vr_div10 = vr / 10;
                #[allow(clippy::cast_possible_truncation)]
                let vr_mod10 = (vr % 10) as u8;
                vr_is_trailing_zeros &= last_removed_digit == 0;
                last_removed_digit = vr_mod10;
                vr = vr_div10;
                vp = vp_div10;
                vm = vm_div10;
                removed += 1;
            }
        }

        if vr_is_trailing_zeros && last_removed_digit == 5 && (vr & 1) == 0 {
            last_removed_digit = 4;
        }

        vr + u64::from(
            (vr == vm && (!accept_bounds || !vm_is_trailing_zeros)) || last_removed_digit >= 5,
        )
    } else {
        loop {
            let vp_div10 = vp / 10;
            let vm_div10 = vm / 10;
            if vp_div10 <= vm_div10 {
                break;
            }

            let vr_div10 = vr / 10;
            #[allow(clippy::cast_possible_truncation)]
            let vr_mod10 = (vr % 10) as u8;
            last_removed_digit = vr_mod10;
            vr = vr_div10;
            vp = vp_div10;
            vm = vm_div10;
            removed += 1;
        }

        vr + u64::from(vr == vm || last_removed_digit >= 5)
    };

    (output, e10 + removed)
}

fn format_decimal_into(
    out: &mut ByteBuf<'_>,
    neg: bool,
    mant: u64,
    exp: i32,
) -> Result<(), CapError> {
    if neg {
        let _ = out.put_slice(b"-")?;
    }

    let mut digits = [0u8; 20];
    let n_digits = decimal_length17(mant) as usize;
    let mut v = mant;
    let mut i = n_digits;

    while i > 0 {
        i -= 1;
        if let Some(slot) = digits.get_mut(i) {
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = b'0' + (v % 10) as u8;
            }
        }

        v /= 10;
    }

    // Scientific exponent of the leading digit: `d.ddd * 10^sci_exp`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    let n_digits_i32 = n_digits as i32;
    let sci_exp = exp + n_digits_i32 - 1;
    let dslice = digits.get(..n_digits).unwrap_or(&[]);

    if (-4..=15).contains(&sci_exp) && exp <= 0 && n_digits_i32 + exp > 0 {
        // Plain fixed form with decimal point inside digits: e.g. `123.45`
        #[allow(clippy::cast_sign_loss)]
        let int_len = (n_digits_i32 + exp) as usize;
        if let Some(int_part) = dslice.get(..int_len) {
            let _ = out.put_slice(int_part)?;
        }

        let frac_part = dslice.get(int_len..).unwrap_or(&[]);
        if frac_part.is_empty() {
            let _ = out.put_slice(b".0")?;
        } else {
            let _ = out.put_slice(b".")?;
            let _ = out.put_slice(frac_part)?;
        }
    } else if (-4..0).contains(&sci_exp) {
        // Plain fixed form < 1: `0.000123`
        let _ = out.put_slice(b"0.")?;
        #[allow(clippy::cast_sign_loss)]
        let zeros = (-sci_exp - 1) as usize;
        for _ in 0..zeros {
            let _ = out.put_slice(b"0")?;
        }

        let _ = out.put_slice(dslice)?;
    } else if (0..=15).contains(&sci_exp) && exp >= 0 {
        // Plain integer-like form: `12300.0`
        let _ = out.put_slice(dslice)?;
        #[allow(clippy::cast_sign_loss)]
        let zeros = exp as usize;
        for _ in 0..zeros {
            let _ = out.put_slice(b"0")?;
        }

        let _ = out.put_slice(b".0")?;
    } else {
        // Scientific notation: `1.23e45`
        if let Some(&first) = dslice.first() {
            let _ = out.put_slice(&[first])?;
        }

        if n_digits > 1
            && let Some(rest) = dslice.get(1..)
        {
            let _ = out.put_slice(b".")?;
            let _ = out.put_slice(rest)?;
        }

        let _ = out.put_slice(b"e")?;
        let _ = out.put_dec_i64(i64::from(sci_exp))?;
    }

    Ok(())
}

/// Formats `value` as its exact shortest round-trip decimal representation into `out` (Ryu).
///
/// Rolls back `out` on [`CapError`].
pub fn format_f64(value: f64, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let saved = out.len();
    let res = format_f64_inner(value, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res
}

fn format_f64_inner(value: f64, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let bits = value.to_bits();
    let neg = (bits >> 63) != 0;
    let ieee_exp = ((bits >> 52) & 0x7FF) as u32;
    let ieee_mant = bits & ((1u64 << 52) - 1);

    if ieee_exp == 0x7FF {
        if ieee_mant != 0 {
            let _ = out.put_slice(b"NaN")?;
        } else if neg {
            let _ = out.put_slice(b"-inf")?;
        } else {
            let _ = out.put_slice(b"inf")?;
        }

        return Ok(());
    }

    if ieee_exp == 0 && ieee_mant == 0 {
        let _ = out.put_slice(if neg { b"-0.0" } else { b"0.0" })?;
        return Ok(());
    }

    let (mant, exp) = ryu_d2d(ieee_mant, ieee_exp);
    format_decimal_into(out, neg, mant, exp)
}

/// Formats `value` (`f32`) as its exact shortest round-trip decimal representation into `out` (Ryu).
pub fn format_f32(value: f32, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let saved = out.len();
    let res = format_f32_inner(value, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res
}

fn format_f32_inner(value: f32, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let bits = value.to_bits();
    let neg = (bits >> 31) != 0;
    let ieee_exp = (bits >> 23) & 0xFF;
    let ieee_mant = bits & ((1u32 << 23) - 1);

    if ieee_exp == 0xFF {
        if ieee_mant != 0 {
            let _ = out.put_slice(b"NaN")?;
        } else if neg {
            let _ = out.put_slice(b"-inf")?;
        } else {
            let _ = out.put_slice(b"inf")?;
        }

        return Ok(());
    }

    if ieee_exp == 0 && ieee_mant == 0 {
        let _ = out.put_slice(if neg { b"-0.0" } else { b"0.0" })?;
        return Ok(());
    }

    let (mant, exp) = ryu_f2d(ieee_mant, ieee_exp);
    format_decimal_into(out, neg, mant, exp)
}

// =============================================================================
// Eisel-Lemire Fast Path + Exact Multiprecision Fallback Float Parser
// =============================================================================

struct ParsedDecimal<'a> {
    neg: bool,
    int_digits: &'a [u8],
    frac_digits: &'a [u8],
    mantissa: u64,
    exp10: i64,
    truncated: bool,
}

#[allow(clippy::too_many_lines)]
fn parse_decimal_syntax(bytes: &[u8]) -> Result<ParsedDecimal<'_>, FloatParseError> {
    if bytes.is_empty() {
        return Err(FloatParseError::Empty);
    }

    let mut pos = 0usize;
    let neg = match bytes.first().copied() {
        Some(b'-') => {
            pos = 1;
            true
        }
        Some(b'+') => {
            pos = 1;
            false
        }
        _ => false,
    };

    let int_start = pos;
    let mut mantissa = 0u64;
    let mut sig_digits = 0usize;
    let mut truncated = false;
    let mut extra_int_zeros = 0i64;

    while let Some(&b) = bytes.get(pos) {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            break;
        }

        if sig_digits == 0 && d == 0 {
            // Skip leading zeros
        } else if sig_digits < 19 {
            mantissa = mantissa * 10 + u64::from(d);
            sig_digits += 1;
        } else {
            if d != 0 {
                truncated = true;
            }

            extra_int_zeros += 1;
        }

        pos += 1;
    }

    let int_end = pos;

    let mut frac_start = pos;
    let mut frac_end = pos;
    let mut frac_shift = 0i64;

    if bytes.get(pos).copied() == Some(b'.') {
        pos += 1;
        frac_start = pos;
        while let Some(&b) = bytes.get(pos) {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                break;
            }

            if sig_digits == 0 && d == 0 {
                frac_shift -= 1;
            } else if sig_digits < 19 {
                mantissa = mantissa * 10 + u64::from(d);
                sig_digits += 1;
                frac_shift -= 1;
            } else if d != 0 {
                truncated = true;
            }

            pos += 1;
        }

        frac_end = pos;
    }

    let int_digits = bytes.get(int_start..int_end).unwrap_or(&[]);
    let frac_digits = bytes.get(frac_start..frac_end).unwrap_or(&[]);
    if int_digits.is_empty() && frac_digits.is_empty() {
        return Err(FloatParseError::InvalidSyntax);
    }

    let mut exp_val = 0i64;
    if matches!(bytes.get(pos).copied(), Some(b'e' | b'E')) {
        pos += 1;
        let exp_neg = match bytes.get(pos).copied() {
            Some(b'-') => {
                pos += 1;
                true
            }
            Some(b'+') => {
                pos += 1;
                false
            }
            _ => false,
        };

        let exp_start = pos;
        while let Some(&b) = bytes.get(pos) {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                break;
            }

            if exp_val < 1_000_000 {
                exp_val = exp_val * 10 + i64::from(d);
            }

            pos += 1;
        }

        if pos == exp_start {
            return Err(FloatParseError::InvalidSyntax);
        }

        if exp_neg {
            exp_val = -exp_val;
        }
    }

    if pos != bytes.len() {
        return Err(FloatParseError::InvalidSyntax);
    }

    let exp10 = exp_val + extra_int_zeros + frac_shift;
    Ok(ParsedDecimal {
        neg,
        int_digits,
        frac_digits,
        mantissa,
        exp10,
        truncated,
    })
}

/// Computes normalized 128-bit power of 5 `(hi, lo)` (MSB at bit 63 of `hi`) and exact binary
/// exponent adjustment for `5^q` where `-291 <= q <= 325`.
///
/// Reuses `POW5_SPLIT` and `POW5_INV_SPLIT` with zero extra `.rodata`!
#[inline]
fn eisel_lemire_pow5(q: i32) -> Option<(u64, u64)> {
    if q >= 0 {
        #[allow(clippy::cast_sign_loss)]
        let (lo, hi) = POW5_SPLIT.get(q as usize).copied()?;
        // `POW5_SPLIT` has 125 bits (`hi` has 61 bits), so shift left by 3 to normalize bit 63.
        let v = (u128::from(lo) | (u128::from(hi) << 64)) << 3;
        #[allow(clippy::cast_possible_truncation)]
        Some(((v >> 64) as u64, v as u64))
    } else {
        #[allow(clippy::cast_sign_loss)]
        let idx = (-q) as usize;
        let (lo, hi) = POW5_INV_SPLIT.get(idx).copied()?;
        // `POW5_INV_SPLIT` is `ceil(2^(125 + bitlen(5^-q) - 1) / 5^-q)`, bitlen 125 or 126.
        // Subtract 1 to get `floor(...)` (strictly `< 2^125` for `idx >= 1`), then normalize bit 63.
        let raw = (u128::from(lo) | (u128::from(hi) << 64)).wrapping_sub(1);
        let lz = raw.leading_zeros();
        let norm = raw << lz;
        #[allow(clippy::cast_possible_truncation)]
        Some(((norm >> 64) as u64, norm as u64))
    }
}

/// Fast Eisel-Lemire 128-bit `f64` conversion. Returns `None` on rare ambiguous/halfway ties so
/// caller invokes the exact multiprecision fallback.
fn try_eisel_lemire_f64(w: u64, q: i64) -> Option<f64> {
    if !(-291..=308).contains(&q) || w == 0 {
        return None;
    }

    #[allow(clippy::cast_possible_truncation)]
    let q32 = q as i32;
    let (p5_hi, p5_lo) = eisel_lemire_pow5(q32)?;

    let lz = w.leading_zeros();
    let w_norm = w << lz;

    // 64 x 128 -> top 128 bits of product
    let prod_hi = u128::from(w_norm) * u128::from(p5_hi);
    let prod_lo = u128::from(w_norm) * u128::from(p5_lo);
    let mid = (prod_hi & u128::from(u64::MAX)) + (prod_lo >> 64);
    let upper = (prod_hi >> 64) + (mid >> 64);
    #[allow(clippy::cast_possible_truncation)]
    let hi = upper as u64;
    #[allow(clippy::cast_possible_truncation)]
    let lo = mid as u64;

    // Ambiguity check: `POW5_SPLIT`/`POW5_INV_SPLIT` carry 125 bits (bottom 3 bits of `p5_lo` are 0),
    // so `hi:lo` can sit up to ~16 units of `lo` below the exact 192-bit product. Defer to the exact
    // `StackDecimal` fallback whenever `lo` is within 16 of carrying across the sticky/round boundary.
    #[allow(clippy::cast_possible_truncation)]
    let upperbit = (hi >> 63) as i32;
    let shift = upperbit + 64 - 53 - 2; // 9 or 10
    let low_mask = (1u64 << shift) - 1;
    let rem = hi & low_mask;
    if (rem == low_mask && lo >= u64::MAX - 16) || (rem == 0 && lo <= 16) {
        return None;
    }

    let mut m = hi >> (upperbit + 9); // 54 bits (53 mantissa + 1 round bit)
    let mut exp2 = ((217_706i64 * q) >> 16) + 63 - i64::from(lz) + i64::from(upperbit) + 1023;
    // Defer exact midpoint ties (including `±16` `lo` margin) to exact fallback.
    let round_mask = (1u64 << (upperbit + 9)) - 1;
    let round_rem = hi & round_mask;

    if (m & 1) == 1
        && (round_rem == 0 && lo <= 16 || round_rem == round_mask && lo >= u64::MAX - 16)
    {
        return None;
    }

    // Reject subnormal boundary or overflow edge to exact fallback for simplicity and 100% accuracy.
    if exp2 <= 0 || exp2 >= 2047 {
        return None;
    }

    // Round to nearest, ties to even
    m += m & 1;
    m >>= 1;
    if m >= (1u64 << 53) {
        m >>= 1;
        exp2 += 1;
        if exp2 >= 2047 {
            return None;
        }
    }

    #[allow(clippy::cast_sign_loss)]
    let bits = ((exp2 as u64) << 52) | (m & ((1u64 << 52) - 1));
    Some(f64::from_bits(bits))
}

/// Fast Eisel-Lemire 128-bit `f32` conversion (zero double-rounding).
fn try_eisel_lemire_f32(w: u64, q: i64) -> Option<f32> {
    if !(-65..=45).contains(&q) || w == 0 {
        return None;
    }

    #[allow(clippy::cast_possible_truncation)]
    let q32 = q as i32;
    let (p5_hi, p5_lo) = eisel_lemire_pow5(q32)?;

    let lz = w.leading_zeros();
    let w_norm = w << lz;

    let prod_hi = u128::from(w_norm) * u128::from(p5_hi);
    let prod_lo = u128::from(w_norm) * u128::from(p5_lo);
    let mid = (prod_hi & u128::from(u64::MAX)) + (prod_lo >> 64);
    let upper = (prod_hi >> 64) + (mid >> 64);
    #[allow(clippy::cast_possible_truncation)]
    let hi = upper as u64;
    #[allow(clippy::cast_possible_truncation)]
    let lo = mid as u64;

    #[allow(clippy::cast_possible_truncation)]
    let upperbit = (hi >> 63) as i32;
    let shift = upperbit + 64 - 24 - 2; // 38 or 39
    let low_mask = (1u64 << shift) - 1;
    let rem = hi & low_mask;
    if (rem == low_mask && lo >= u64::MAX - 16) || (rem == 0 && lo <= 16) {
        return None;
    }

    let mut m = hi >> (upperbit + 38); // 25 bits (24 mantissa + 1 round bit)
    let mut exp2 = ((217_706i64 * q) >> 16) + 63 - i64::from(lz) + i64::from(upperbit) + 127;
    let round_mask = (1u64 << (upperbit + 38)) - 1;
    let round_rem = hi & round_mask;

    if (m & 1) == 1
        && (round_rem == 0 && lo <= 16 || round_rem == round_mask && lo >= u64::MAX - 16)
    {
        return None;
    }

    if exp2 <= 0 || exp2 >= 255 {
        return None;
    }

    m += m & 1;
    m >>= 1;
    if m >= (1u64 << 24) {
        m >>= 1;
        exp2 += 1;
        if exp2 >= 255 {
            return None;
        }
    }

    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    let bits = ((exp2 as u32) << 23) | ((m as u32) & ((1u32 << 23) - 1));
    Some(f32::from_bits(bits))
}

/// Exact zero-heap multiprecision decimal representation (`<= 768` significant decimal digits on stack)
/// implementing Nigel Tao / Go `strconv` / Rust `core::num::dec2flt` Algorithm M decimal shifting.
///
/// Guarantees bit-exact IEEE-754 round-to-nearest-even for EVERY finite, subnormal, extreme, and
/// halfway-tie decimal input with zero heap allocation.
struct StackDecimal {
    digits: [u8; 780],
    len: usize,
    decimal_point: i32,
    truncated: bool,
}

impl StackDecimal {
    fn from_parsed(p: &ParsedDecimal<'_>) -> Self {
        let mut dec = Self {
            digits: [0u8; 780],
            len: 0,
            decimal_point: 0,
            truncated: false,
        };

        let mut started = false;
        let mut int_count = 0i32;

        for &b in p.int_digits {
            let d = b.wrapping_sub(b'0');
            if !started && d == 0 {
                continue;
            }

            started = true;
            int_count = int_count.saturating_add(1);
            if dec.len < 768 {
                if let Some(slot) = dec.digits.get_mut(dec.len) {
                    *slot = d;
                }

                dec.len += 1;
            } else if d != 0 {
                dec.truncated = true;
            }
        }

        let mut leading_frac_zeros = 0i32;
        for &b in p.frac_digits {
            let d = b.wrapping_sub(b'0');
            if !started && d == 0 {
                leading_frac_zeros = leading_frac_zeros.saturating_add(1);
                continue;
            }

            started = true;
            if dec.len < 768 {
                if let Some(slot) = dec.digits.get_mut(dec.len) {
                    *slot = d;
                }

                dec.len += 1;
            } else if d != 0 {
                dec.truncated = true;
            }
        }

        // Trim trailing zeros
        while dec.len > 0 && dec.digits.get(dec.len - 1).copied() == Some(0) {
            dec.len -= 1;
        }

        let base_dp = if int_count > 0 {
            int_count
        } else {
            -leading_frac_zeros
        };

        dec.decimal_point = base_dp;
        dec
    }

    fn set_exp(&mut self, raw_exp: i64) {
        let clamped = raw_exp.clamp(-100_000, 100_000);
        #[allow(clippy::cast_possible_truncation)]
        {
            self.decimal_point = self.decimal_point.saturating_add(clamped as i32);
        }
    }

    /// Multiplies the decimal value by `2^shift` (`shift in 1..=28`).
    fn left_shift(&mut self, shift: u32) {
        const POW2_DEC_ADD: [usize; 29] = [
            0, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 9, 9,
        ];

        if self.len == 0 {
            return;
        }

        let add = POW2_DEC_ADD.get(shift as usize).copied().unwrap_or(1);
        let new_cap = (self.len + add).min(780);
        // Shift digits right by `add` to make room for carry digits.
        if self.len + add > 780 {
            // Check if any digits pushed past 768 are non-zero.
            let drop_from = 780 - add;
            for idx in drop_from..self.len {
                if self.digits.get(idx).copied().unwrap_or(0) != 0 {
                    self.truncated = true;
                }
            }

            self.len = drop_from;
        }

        let mut i = self.len;
        while i > 0 {
            i -= 1;
            let val = self.digits.get(i).copied().unwrap_or(0);
            if let Some(slot) = self.digits.get_mut(i + add) {
                *slot = val;
            }
        }

        for z in 0..add {
            if let Some(slot) = self.digits.get_mut(z) {
                *slot = 0;
            }
        }

        let mut carry = 0u64;
        let mut idx = self.len + add;
        while idx > 0 {
            idx -= 1;
            let d = u64::from(self.digits.get(idx).copied().unwrap_or(0));
            let v = (d << shift) + carry;

            if let Some(slot) = self.digits.get_mut(idx) {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *slot = (v % 10) as u8;
                }
            }

            carry = v / 10;
        }

        invariant!(carry == 0);

        // Strip any unused leading zeros from `add`.
        let mut lead = 0usize;
        while lead < new_cap && self.digits.get(lead).copied() == Some(0) {
            lead += 1;
        }

        let total = self.len + add;
        if lead > 0 && lead < total {
            let new_len = total - lead;
            for j in 0..new_len {
                let v = self.digits.get(j + lead).copied().unwrap_or(0);
                if let Some(slot) = self.digits.get_mut(j) {
                    *slot = v;
                }
            }

            self.len = new_len;
        } else {
            self.len = total;
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        {
            self.decimal_point += (add - lead) as i32;
        }

        if self.len > 768 {
            for j in 768..self.len {
                if self.digits.get(j).copied().unwrap_or(0) != 0 {
                    self.truncated = true;
                }
            }

            self.len = 768;
        }

        while self.len > 0 && self.digits.get(self.len - 1).copied() == Some(0) {
            self.len -= 1;
        }
    }

    /// Divides the decimal value by `2^shift` (`shift in 1..=28`).
    fn right_shift(&mut self, shift: u32) {
        if self.len == 0 {
            return;
        }

        let mut rem = 0u64;
        let mut read = 0usize;
        let mut write = 0usize;
        let mask = (1u64 << shift) - 1;

        while read < self.len || rem != 0 {
            let d = if read < self.len {
                u64::from(self.digits.get(read).copied().unwrap_or(0))
            } else {
                0
            };

            read += 1;
            let cur = rem * 10 + d;
            let q = cur >> shift;
            rem = cur & mask;

            if write == 0 && q == 0 {
                self.decimal_point -= 1;
                continue;
            }

            if write < 768 {
                if let Some(slot) = self.digits.get_mut(write) {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        *slot = q as u8;
                    }
                }

                write += 1;
            } else if q != 0 || rem != 0 {
                self.truncated = true;
                break;
            }
        }

        self.len = write;
        while self.len > 0 && self.digits.get(self.len - 1).copied() == Some(0) {
            self.len -= 1;
        }
    }

    /// Rounds the decimal value to an integer with IEEE-754 ties-to-even.
    fn round_to_u64(&self) -> u64 {
        if self.len == 0 || self.decimal_point <= 0 {
            if self.decimal_point == 0 {
                let first = self.digits.first().copied().unwrap_or(0);
                if first > 5 || (first == 5 && (self.len > 1 || self.truncated)) {
                    return 1;
                }
            }

            return 0;
        }

        #[allow(clippy::cast_sign_loss)]
        let dp = self.decimal_point as usize;
        let mut acc = 0u64;
        for i in 0..dp {
            let d = u64::from(if i < self.len {
                self.digits.get(i).copied().unwrap_or(0)
            } else {
                0
            });

            acc = acc * 10 + d;
        }

        // Check fractional part starting at `dp`
        let frac0 = if dp < self.len {
            self.digits.get(dp).copied().unwrap_or(0)
        } else {
            0
        };

        if frac0 > 5 {
            acc += 1;
        } else if frac0 == 5 {
            let has_more = self.truncated || dp + 1 < self.len;
            if has_more || (acc & 1) == 1 {
                acc += 1;
            }
        }

        acc
    }

    /// Converts exact decimal into IEEE-754 bits for `(mantissa_bits, bias, max_exp)`.
    fn encode_ieee_bits(&mut self, mantissa_bits: u32, bias: i32, max_exp: i32) -> u64 {
        if self.len == 0 {
            return 0;
        }

        // Quick bounds check: `f64` max ~ 1.8e308, min subnormal ~ 5e-324.
        if self.decimal_point > 320 {
            #[allow(clippy::cast_sign_loss)]
            return (max_exp as u64) << mantissa_bits;
        }

        if self.decimal_point < -340 {
            return 0;
        }

        // Shift binary exponent so value lies in `[2^mantissa_bits, 2^(mantissa_bits+1))`.
        let mut exp2 = 0i32;
        while self.decimal_point > 0 {
            let shift = if self.decimal_point > 10 {
                28
            } else {
                self.decimal_point.cast_unsigned().min(28)
            };

            self.right_shift(shift);
            exp2 += shift.cast_signed();
        }

        while self.decimal_point <= 0 {
            let shift = if self.decimal_point < -10 {
                28
            } else {
                (-self.decimal_point + 1).cast_unsigned().min(28)
            };

            self.left_shift(shift);
            exp2 -= shift.cast_signed();
        }

        // Now `value` is in `[1, 10)`. Fine-tune into `[1, 2)`.
        while self.decimal_point > 1
            || (self.decimal_point == 1 && self.digits.first().copied().unwrap_or(0) >= 2)
        {
            self.right_shift(1);
            exp2 += 1;
        }

        // `value` is in `[1, 2)`, true value = `self * 2^exp2`.
        let mut biased_exp = exp2 + bias;
        if biased_exp >= max_exp {
            #[allow(clippy::cast_sign_loss)]
            return (max_exp as u64) << mantissa_bits;
        }

        let shift_up = if biased_exp <= 0 {
            // Subnormal: we want `self * 2^(mantissa_bits + biased_exp - 1)`.
            let s = mantissa_bits.cast_signed() + biased_exp - 1;
            if s < -2 {
                return 0;
            }

            biased_exp = 0;
            s
        } else {
            mantissa_bits.cast_signed()
        };

        if shift_up > 0 {
            #[allow(clippy::cast_sign_loss)]
            let mut rem = shift_up as u32;
            while rem > 0 {
                let step = rem.min(28);
                self.left_shift(step);
                rem -= step;
            }
        } else if shift_up < 0 {
            #[allow(clippy::cast_sign_loss)]
            let mut rem = (-shift_up) as u32;
            while rem > 0 {
                let step = rem.min(28);
                self.right_shift(step);
                rem -= step;
            }
        }

        let mut mant = self.round_to_u64();
        let top = 1u64 << mantissa_bits;
        if biased_exp == 0 {
            if mant >= top {
                // Subnormal rounded up into smallest normal!
                biased_exp = 1;
                mant &= top - 1;
            }
        } else if mant >= (top << 1) {
            mant >>= 1;
            biased_exp += 1;
            if biased_exp >= max_exp {
                #[allow(clippy::cast_sign_loss)]
                return (max_exp as u64) << mantissa_bits;
            }
        }

        #[allow(clippy::cast_sign_loss)]
        {
            ((biased_exp as u64) << mantissa_bits) | (mant & (top - 1))
        }
    }
}

fn parse_raw_exponent(bytes: &[u8]) -> i64 {
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes.get(i).copied(), Some(b'e' | b'E')) {
            i += 1;
            let neg = match bytes.get(i).copied() {
                Some(b'-') => {
                    i += 1;
                    true
                }
                Some(b'+') => {
                    i += 1;
                    false
                }
                _ => false,
            };

            let mut val = 0i64;
            while let Some(&b) = bytes.get(i) {
                let d = b.wrapping_sub(b'0');
                if d > 9 {
                    break;
                }

                if val < 1_000_000 {
                    val = val * 10 + i64::from(d);
                }

                i += 1;
            }

            return if neg { -val } else { val };
        }

        i += 1;
    }

    0
}

const fn parse_special_f64(bytes: &[u8]) -> Option<f64> {
    if bytes.eq_ignore_ascii_case(b"inf")
        || bytes.eq_ignore_ascii_case(b"+inf")
        || bytes.eq_ignore_ascii_case(b"infinity")
        || bytes.eq_ignore_ascii_case(b"+infinity")
    {
        return Some(f64::INFINITY);
    }

    if bytes.eq_ignore_ascii_case(b"-inf") || bytes.eq_ignore_ascii_case(b"-infinity") {
        return Some(f64::NEG_INFINITY);
    }

    if bytes.eq_ignore_ascii_case(b"nan") || bytes.eq_ignore_ascii_case(b"+nan") {
        return Some(f64::NAN);
    }

    if bytes.eq_ignore_ascii_case(b"-nan") {
        return Some(-f64::NAN);
    }

    None
}

/// Exact IEEE-754 `f64` powers of 10 (`10^0..=10^22`, all `< 2^53` mantissa bits -> 0 rounding error).
const POW10_F64: [f64; 23] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18, 1e19, 1e20, 1e21, 1e22,
];

/// Exact IEEE-754 `f32` powers of 10 (`10^0..=10^10`, all `< 2^24` mantissa bits -> 0 rounding error).
const POW10_F32: [f32; 11] = [1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10];

/// Clinger (1990) single-instruction exact IEEE-754 fast path for `f64`.
#[inline]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation
)]
fn try_clinger_f64(w: u64, q: i64) -> Option<f64> {
    if w > ((1u64 << 53) - 1) {
        return None;
    }

    if (0..=22).contains(&q) {
        let p = POW10_F64.get(q as usize).copied()?;
        return Some((w as f64) * p);
    }

    if (-22..0).contains(&q) {
        let p = POW10_F64.get((-q) as usize).copied()?;
        return Some((w as f64) / p);
    }

    None
}

/// Clinger (1990) single-instruction exact IEEE-754 fast path for `f32`.
#[inline]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation
)]
fn try_clinger_f32(w: u64, q: i64) -> Option<f32> {
    if w > ((1u64 << 24) - 1) {
        return None;
    }

    if (0..=10).contains(&q) {
        let p = POW10_F32.get(q as usize).copied()?;
        return Some((w as f32) * p);
    }

    if (-10..0).contains(&q) {
        let p = POW10_F32.get((-q) as usize).copied()?;
        return Some((w as f32) / p);
    }

    None
}

/// Parses an ASCII floating-point string into an exact IEEE-754 `f64` (Clinger + Eisel-Lemire + exact fallback).
pub fn parse_f64(bytes: &[u8]) -> Result<f64, FloatParseError> {
    if bytes.is_empty() {
        return Err(FloatParseError::Empty);
    }

    if let Some(v) = parse_special_f64(bytes) {
        return Ok(v);
    }

    let parsed = parse_decimal_syntax(bytes)?;
    if parsed.mantissa == 0 {
        return Ok(if parsed.neg { -0.0 } else { 0.0 });
    }

    if !parsed.truncated {
        if let Some(val) = try_clinger_f64(parsed.mantissa, parsed.exp10) {
            return Ok(if parsed.neg { -val } else { val });
        }

        if let Some(val) = try_eisel_lemire_f64(parsed.mantissa, parsed.exp10) {
            return Ok(if parsed.neg { -val } else { val });
        }
    }

    let mut dec = StackDecimal::from_parsed(&parsed);
    dec.set_exp(parse_raw_exponent(bytes));
    let mut bits = dec.encode_ieee_bits(52, 1023, 2047);
    if parsed.neg {
        bits |= 1u64 << 63;
    }

    Ok(f64::from_bits(bits))
}

/// Parses an ASCII floating-point string into an exact IEEE-754 `f32` (no double rounding).
pub fn parse_f32(bytes: &[u8]) -> Result<f32, FloatParseError> {
    if bytes.is_empty() {
        return Err(FloatParseError::Empty);
    }

    if let Some(v) = parse_special_f64(bytes) {
        if v.is_nan() {
            return Ok(if v.is_sign_negative() {
                f32::from_bits(0xFFC0_0000)
            } else {
                f32::from_bits(0x7FC0_0000)
            });
        }

        #[allow(clippy::cast_possible_truncation)]
        return Ok(v as f32);
    }

    let parsed = parse_decimal_syntax(bytes)?;
    if parsed.mantissa == 0 {
        return Ok(if parsed.neg { -0.0 } else { 0.0 });
    }

    if !parsed.truncated {
        if let Some(val) = try_clinger_f32(parsed.mantissa, parsed.exp10) {
            return Ok(if parsed.neg { -val } else { val });
        }

        if let Some(val) = try_eisel_lemire_f32(parsed.mantissa, parsed.exp10) {
            return Ok(if parsed.neg { -val } else { val });
        }
    }

    // Exact direct `f32` conversion avoids double-rounding from `f64 -> f32`.
    let mut dec = StackDecimal::from_parsed(&parsed);
    dec.set_exp(parse_raw_exponent(bytes));
    #[allow(clippy::cast_possible_truncation)]
    let mut bits = dec.encode_ieee_bits(23, 127, 255) as u32;
    if parsed.neg {
        bits |= 1u32 << 31;
    }

    Ok(f32::from_bits(bits))
}
