//! Exact 128-bit base-10 [`Decimal`] (96-bit mantissa, sign bit, scale `0..=28`).
//!
//! Compact 16-byte layout (`size_of::<Decimal>() == 16`), matching .NET `System.Decimal` /
//! `rust_decimal` semantics: exact base-10 arithmetic, scale-invariant equality & hashing
//! (`1.0 == 1.00`), explicit rounding strategies, and zero-allocation parsing & formatting.

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use carbyne_sys::invariant;

use crate::uint::U256;

const MAX_SCALE: u8 = 28;
const MAX_MANTISSA: u128 = (1u128 << 96) - 1; // 79_228_162_514_264_337_593_543_950_335
const SIGN_BIT: u32 = 0x8000_0000;
const SCALE_SHIFT: u32 = 16;
const SCALE_MASK: u32 = 0x00ff_0000;

const POW10_U128: [u128; 29] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
    100_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000,
];

/// Rounding rule used by [`Decimal::round_dp_with_strategy`] and overflow truncation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoundingStrategy {
    /// Banker's rounding (round half to nearest even digit).
    MidpointNearestEven,

    /// Round half away from zero (`+0.5 -> +1`, `-0.5 -> -1`).
    MidpointAwayFromZero,

    /// Round half toward zero (`+0.5 -> 0`, `-0.5 -> 0`).
    MidpointTowardZero,

    /// Truncate toward zero.
    ToZero,

    /// Ceiling (toward `+infinity`).
    ToPositiveInfinity,

    /// Floor (toward `-infinity`).
    ToNegativeInfinity,
}

/// Error returned when constructing or parsing a [`Decimal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecimalError {
    Empty,
    InvalidSyntax,
    ScaleOutOfRange,
    Overflow,
    DivisionByZero,
}

impl fmt::Display for DecimalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "empty decimal string",
            Self::InvalidSyntax => "invalid decimal syntax",
            Self::ScaleOutOfRange => "decimal scale exceeds 28",
            Self::Overflow => "decimal overflow",
            Self::DivisionByZero => "decimal division by zero",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for DecimalError {}

impl core::str::FromStr for Decimal {
    type Err = DecimalError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Exact 128-bit base-10 decimal (`(-1)^sign * mantissa * 10^-scale`, `scale <= 28`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Decimal {
    lo: u64,
    hi: u32,
    flags: u32,
}

const _: () = assert!(size_of::<Decimal>() == 16);

impl Default for Decimal {
    #[inline]
    fn default() -> Self {
        Self::ZERO
    }
}

impl Decimal {
    pub const ZERO: Self = Self {
        lo: 0,
        hi: 0,
        flags: 0,
    };

    pub const ONE: Self = Self {
        lo: 1,
        hi: 0,
        flags: 0,
    };

    pub const MAX: Self = Self {
        lo: u64::MAX,
        hi: u32::MAX,
        flags: 0,
    };

    pub const MIN: Self = Self {
        lo: u64::MAX,
        hi: u32::MAX,
        flags: SIGN_BIT,
    };

    pub const MAX_SCALE: u8 = MAX_SCALE;

    /// Constructs a [`Decimal`] from a signed 128-bit mantissa (must fit in 96 bits) and `scale <= 28`.
    pub const fn new(mantissa: i128, scale: u8) -> Result<Self, DecimalError> {
        if scale > MAX_SCALE {
            return Err(DecimalError::ScaleOutOfRange);
        }

        let neg = mantissa < 0;
        let mag = mantissa.unsigned_abs();
        Self::from_u128_parts(mag, scale, neg)
    }

    /// Constructs a [`Decimal`] from `(magnitude <= 2^96 - 1, scale <= 28, negative)`.
    #[allow(clippy::cast_possible_truncation)]
    pub const fn from_u128_parts(mag: u128, scale: u8, neg: bool) -> Result<Self, DecimalError> {
        if scale > MAX_SCALE {
            return Err(DecimalError::ScaleOutOfRange);
        }

        if mag > MAX_MANTISSA {
            return Err(DecimalError::Overflow);
        }

        let sign = if neg && mag != 0 { SIGN_BIT } else { 0 };
        Ok(Self {
            lo: mag as u64,
            hi: (mag >> 64) as u32,
            flags: sign | ((scale as u32) << SCALE_SHIFT),
        })
    }

    #[must_use]
    #[inline]
    pub const fn from_i64(v: i64) -> Self {
        let neg = v < 0;
        let mag = v.unsigned_abs();
        Self {
            lo: mag,
            hi: 0,
            flags: if neg { SIGN_BIT } else { 0 },
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self {
            lo: v,
            hi: 0,
            flags: 0,
        }
    }

    #[must_use]
    #[inline]
    pub const fn scale(self) -> u8 {
        ((self.flags & SCALE_MASK) >> SCALE_SHIFT) as u8
    }

    #[must_use]
    #[inline]
    pub const fn is_negative(self) -> bool {
        (self.flags & SIGN_BIT) != 0 && !self.is_zero()
    }

    #[must_use]
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.lo == 0 && self.hi == 0
    }

    #[must_use]
    #[inline]
    pub const fn mantissa_u128(self) -> u128 {
        (self.lo as u128) | ((self.hi as u128) << 64)
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    pub const fn mantissa(self) -> i128 {
        let m = self.mantissa_u128() as i128;
        if self.is_negative() { -m } else { m }
    }

    #[must_use]
    #[inline]
    pub const fn abs(self) -> Self {
        Self {
            lo: self.lo,
            hi: self.hi,
            flags: self.flags & !SIGN_BIT,
        }
    }

    #[must_use]
    #[inline]
    pub const fn neg(self) -> Self {
        if self.is_zero() {
            Self {
                lo: 0,
                hi: 0,
                flags: self.flags & !SIGN_BIT,
            }
        } else {
            Self {
                lo: self.lo,
                hi: self.hi,
                flags: self.flags ^ SIGN_BIT,
            }
        }
    }

    /// Strips trailing fractional zeros (`1.2300` -> `1.23`, `0.000` -> `0`).
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn normalize(self) -> Self {
        let mut m = self.mantissa_u128();
        if m == 0 {
            return Self::ZERO;
        }

        let mut s = self.scale();
        while s > 0 && m.is_multiple_of(10) {
            m /= 10;
            s -= 1;
        }

        invariant!(s <= MAX_SCALE && m <= MAX_MANTISSA);
        Self {
            lo: m as u64,
            hi: (m >> 64) as u32,
            flags: (self.flags & SIGN_BIT) | (u32::from(s) << SCALE_SHIFT),
        }
    }

    /// Rounds `self` to `dp` decimal places using `strategy`.
    #[must_use]
    pub fn round_dp_with_strategy(self, dp: u8, strategy: RoundingStrategy) -> Self {
        let cur_scale = self.scale();
        if dp >= cur_scale {
            return self;
        }

        let drop = usize::from(cur_scale - dp);
        let div = POW10_U128.get(drop).copied().unwrap_or(1);
        let mag = self.mantissa_u128();
        let q = mag / div;
        let rem = mag % div;
        let neg = self.is_negative();
        let inc = should_round_up(q, rem, div, neg, strategy);
        let rounded = q + u128::from(inc);
        invariant!(rounded <= MAX_MANTISSA);
        Self::from_u128_parts(rounded, dp, neg).unwrap_or(Self::ZERO)
    }

    /// Rounds `self` to `dp` decimal places using Banker's rounding (`MidpointNearestEven`).
    #[must_use]
    #[inline]
    pub fn round_dp(self, dp: u8) -> Self {
        self.round_dp_with_strategy(dp, RoundingStrategy::MidpointNearestEven)
    }

    /// Exact checked addition. Returns `None` on overflow beyond `Decimal::MIN..=Decimal::MAX`.
    #[must_use]
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        if self.is_zero() {
            return Some(rhs);
        }

        if rhs.is_zero() {
            return Some(self);
        }

        let sa = self.scale();
        let sb = rhs.scale();
        let target_scale = sa.max(sb);
        let a256 = U256::from_u128(self.mantissa_u128())
            .checked_mul(pow10_u256(u32::from(target_scale - sa)))?;
        let b256 = U256::from_u128(rhs.mantissa_u128())
            .checked_mul(pow10_u256(u32::from(target_scale - sb)))?;

        let (mag, neg) = if self.is_negative() == rhs.is_negative() {
            (a256.checked_add(b256)?, self.is_negative())
        } else if a256 >= b256 {
            (a256.checked_sub(b256)?, self.is_negative())
        } else {
            (b256.checked_sub(a256)?, rhs.is_negative())
        };

        pack_u256_scaled(mag, u32::from(target_scale), neg)
    }

    #[must_use]
    #[inline]
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.checked_add(rhs.neg())
    }

    /// Exact checked multiplication. Rounds with Banker's rounding if product exceeds 96 bits.
    #[must_use]
    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        if self.is_zero() || rhs.is_zero() {
            return Some(Self::ZERO);
        }

        let neg = self.is_negative() ^ rhs.is_negative();
        let scale = u32::from(self.scale()) + u32::from(rhs.scale());
        let a = U256::from_u128(self.mantissa_u128());
        let b = U256::from_u128(rhs.mantissa_u128());
        let prod = a.checked_mul(b)?;
        pack_u256_scaled(prod, scale, neg)
    }

    /// Exact checked division up to 28 decimal places (Banker's rounding on the last digit).
    #[must_use]
    pub fn checked_div(self, rhs: Self) -> Option<Self> {
        if rhs.is_zero() {
            return None;
        }

        if self.is_zero() {
            return Some(Self::ZERO);
        }

        let neg = self.is_negative() ^ rhs.is_negative();
        let mut num = U256::from_u128(self.mantissa_u128());
        let den = U256::from_u128(rhs.mantissa_u128());
        let mut scale = i32::from(self.scale()) - i32::from(rhs.scale());

        // Scale numerator up while remaining within 256 bits so quotient fills up to 96 bits.
        let mut q = U256::ZERO;
        let max_mant = U256::from_u128(MAX_MANTISSA);
        let ten = U256::from_u64(10);

        loop {
            let (step_q, rem) = num.div_rem(den)?;
            q = q.checked_add(step_q)?;
            if rem.is_zero() || scale >= i32::from(MAX_SCALE) {
                // Round if remainder is non-zero.
                if !rem.is_zero() {
                    let twice_rem = rem << 1;
                    let round_up = match twice_rem.cmp(&den) {
                        Ordering::Greater => true,
                        Ordering::Equal => (q.low_u64() & 1) == 1,
                        Ordering::Less => false,
                    };

                    if round_up {
                        q = q.checked_add(U256::ONE)?;
                    }
                }

                break;
            }

            // Check if multiplying quotient by 10 would exceed 96-bit mantissa.
            let next_q = q.checked_mul(ten)?;
            if next_q > max_mant {
                let twice_rem = rem << 1;
                let round_up = match twice_rem.cmp(&den) {
                    Ordering::Greater => true,
                    Ordering::Equal => (q.low_u64() & 1) == 1,
                    Ordering::Less => false,
                };

                if round_up {
                    q = q.checked_add(U256::ONE)?;
                }

                break;
            }

            q = next_q;
            num = rem.checked_mul(ten)?;
            scale += 1;
        }

        #[allow(clippy::cast_sign_loss)]
        {
            if scale < 0 {
                let factor = pow10_u256((-scale) as u32);
                q = q.checked_mul(factor)?;
                scale = 0;
            }

            pack_u256_scaled(q, scale as u32, neg)
        }
    }

    /// Exact checked remainder `self - trunc(self / rhs) * rhs`.
    #[must_use]
    pub fn checked_rem(self, rhs: Self) -> Option<Self> {
        if rhs.is_zero() {
            return None;
        }

        if self.is_zero() {
            return Some(Self::ZERO);
        }

        let target_scale = self.scale().max(rhs.scale());
        let a = U256::from_u128(self.mantissa_u128())
            .checked_mul(pow10_u256(u32::from(target_scale - self.scale())))?;
        let b = U256::from_u128(rhs.mantissa_u128())
            .checked_mul(pow10_u256(u32::from(target_scale - rhs.scale())))?;
        let (_, rem) = a.div_rem(b)?;
        pack_u256_scaled(rem, u32::from(target_scale), self.is_negative())
    }

    /// Parses a decimal string (optional sign, digits, optional `.frac`, optional `e`/`E` exponent).
    pub fn parse(s: &str) -> Result<Self, DecimalError> {
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Err(DecimalError::Empty);
        }

        let mut idx = 0usize;
        let neg = match bytes.first().copied() {
            Some(b'-') => {
                idx = 1;
                true
            }
            Some(b'+') => {
                idx = 1;
                false
            }
            _ => false,
        };

        let mut mant = U256::ZERO;
        let mut seen_dot = false;
        let mut digits = 0u32;
        let mut frac_digits = 0i32;
        let mut exp_part = 0i32;

        while let Some(&b) = bytes.get(idx) {
            match b {
                b'0'..=b'9' => {
                    let (scaled, carry) = mant.widening_mul_u64(10);
                    if carry != 0 {
                        return Err(DecimalError::Overflow);
                    }

                    mant = scaled
                        .checked_add(U256::from_u64(u64::from(b - b'0')))
                        .ok_or(DecimalError::Overflow)?;
                    digits += 1;
                    if seen_dot {
                        frac_digits += 1;
                    }

                    idx += 1;
                }
                b'.' if !seen_dot => {
                    seen_dot = true;
                    idx += 1;
                }
                b'_' => {
                    idx += 1;
                }
                b'e' | b'E' => {
                    idx += 1;
                    let exp_neg = match bytes.get(idx).copied() {
                        Some(b'-') => {
                            idx += 1;
                            true
                        }
                        Some(b'+') => {
                            idx += 1;
                            false
                        }
                        _ => false,
                    };

                    let mut exp_digits = 0u32;
                    let mut exp_val = 0i32;
                    while let Some(&eb) = bytes.get(idx) {
                        if !eb.is_ascii_digit() {
                            return Err(DecimalError::InvalidSyntax);
                        }

                        exp_val = exp_val
                            .checked_mul(10)
                            .and_then(|v| v.checked_add(i32::from(eb - b'0')))
                            .ok_or(DecimalError::Overflow)?;
                        exp_digits += 1;
                        idx += 1;
                    }

                    if exp_digits == 0 {
                        return Err(DecimalError::InvalidSyntax);
                    }

                    exp_part = if exp_neg { -exp_val } else { exp_val };
                    break;
                }
                _ => return Err(DecimalError::InvalidSyntax),
            }
        }

        if digits == 0 {
            return Err(DecimalError::InvalidSyntax);
        }

        if mant.is_zero() {
            let final_scale = (frac_digits - exp_part).clamp(0, i32::from(MAX_SCALE));
            #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
            return Self::from_u128_parts(0, final_scale as u8, false);
        }

        let mut scale = frac_digits - exp_part;
        if scale < 0 {
            if scale < -29 {
                return Err(DecimalError::Overflow);
            }

            #[allow(clippy::cast_sign_loss)]
            let factor = pow10_u256((-scale) as u32);
            mant = mant.checked_mul(factor).ok_or(DecimalError::Overflow)?;
            scale = 0;
        }

        #[allow(clippy::cast_sign_loss)]
        pack_u256_scaled(mant, scale as u32, neg).ok_or(DecimalError::Overflow)
    }
}

fn should_round_up(
    quotient: u128,
    rem: u128,
    div: u128,
    neg: bool,
    strategy: RoundingStrategy,
) -> bool {
    if rem == 0 {
        return false;
    }

    let cmp_half = (rem.saturating_mul(2)).cmp(&div);
    match strategy {
        RoundingStrategy::ToZero => false,
        RoundingStrategy::ToPositiveInfinity => !neg,
        RoundingStrategy::ToNegativeInfinity => neg,
        RoundingStrategy::MidpointAwayFromZero => cmp_half != Ordering::Less,
        RoundingStrategy::MidpointTowardZero => cmp_half == Ordering::Greater,
        RoundingStrategy::MidpointNearestEven => match cmp_half {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => (quotient & 1) == 1,
        },
    }
}

const fn pow10_u256(mut exp: u32) -> U256 {
    let mut base = U256::from_u64(10);
    let mut acc = U256::ONE;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = acc.wrapping_mul(base);
        }

        exp >>= 1;
        if exp > 0 {
            base = base.wrapping_mul(base);
        }
    }

    acc
}

fn pack_u256_scaled(mut val: U256, mut scale: u32, neg: bool) -> Option<Decimal> {
    let max_mant = U256::from_u128(MAX_MANTISSA);
    let ten = U256::from_u64(10);
    let mut sticky = false;
    let mut last_rem = 0u64;

    while val > max_mant || scale > u32::from(MAX_SCALE) {
        if scale == 0 {
            return None;
        }

        if last_rem != 0 {
            sticky = true;
        }

        let (q, r) = val.div_rem(ten)?;
        val = q;
        last_rem = r.low_u64();
        scale -= 1;
    }

    // Banker's rounding on any truncated digits.
    let round_up = last_rem > 5 || (last_rem == 5 && (sticky || (val.low_u64() & 1) == 1));
    if round_up {
        val = val.checked_add(U256::ONE)?;
        if val > max_mant {
            if scale == 0 {
                return None;
            }

            let (q, r) = val.div_rem(ten)?;
            let r_u64 = r.low_u64();
            val = q;
            scale -= 1;

            if r_u64 > 5 || (r_u64 == 5 && (val.low_u64() & 1) == 1) {
                val = val.checked_add(U256::ONE)?;
                if val > max_mant {
                    return None;
                }
            }
        }
    }

    invariant!(scale <= u32::from(MAX_SCALE));
    let mag = val.low_u128();
    #[allow(clippy::cast_possible_truncation)]
    Decimal::from_u128_parts(mag, scale as u8, neg).ok()
}

impl PartialEq for Decimal {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Decimal {}

impl Hash for Decimal {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let norm = self.normalize();
        norm.lo.hash(state);
        norm.hi.hash(state);
        norm.flags.hash(state);
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.is_zero() && other.is_zero() {
            return Ordering::Equal;
        }

        match (self.is_negative(), other.is_negative()) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }

        let sa = self.scale();
        let sb = other.scale();
        let mag_ord = if sa == sb {
            self.mantissa_u128().cmp(&other.mantissa_u128())
        } else {
            let max_s = sa.max(sb);
            let a = U256::from_u128(self.mantissa_u128())
                .wrapping_mul(pow10_u256(u32::from(max_s - sa)));
            let b = U256::from_u128(other.mantissa_u128())
                .wrapping_mul(pow10_u256(u32::from(max_s - sb)));
            a.cmp(&b)
        };

        if self.is_negative() {
            mag_ord.reverse()
        } else {
            mag_ord
        }
    }
}

impl PartialOrd for Decimal {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_negative() {
            f.write_str("-")?;
        }

        let mut mag = self.mantissa_u128();
        let mut digits = [b'0'; 32];
        let mut pos = digits.len();

        if mag == 0 {
            pos -= 1;
        } else {
            while mag > 0 {
                pos -= 1;
                if let Some(slot) = digits.get_mut(pos) {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        *slot = b'0' + (mag % 10) as u8;
                    }
                }

                mag /= 10;
            }
        }

        let slice = digits.get(pos..).unwrap_or(b"0");
        let scale = usize::from(self.scale());
        if scale == 0 {
            let s = core::str::from_utf8(slice).unwrap_or("0");
            return f.write_str(s);
        }

        if slice.len() <= scale {
            f.write_str("0.")?;
            for _ in 0..(scale - slice.len()) {
                f.write_str("0")?;
            }

            let s = core::str::from_utf8(slice).unwrap_or("0");
            f.write_str(s)
        } else {
            let split = slice.len() - scale;
            let int_s = core::str::from_utf8(slice.get(..split).unwrap_or(b"0")).unwrap_or("0");
            let frac_s = core::str::from_utf8(slice.get(split..).unwrap_or(b"0")).unwrap_or("0");
            f.write_str(int_s)?;
            f.write_str(".")?;
            f.write_str(frac_s)
        }
    }
}

impl fmt::Debug for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Decimal({self})")
    }
}
