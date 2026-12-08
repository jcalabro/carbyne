//! Fixed-width 256-bit and 512-bit unsigned integers (`U256`, `U512`).
//!
//! Stored in little-endian 64-bit limbs (`[u64; 4]` and `[u64; 8]`) with zero heap allocation,
//! zero `unsafe`, exact overflow-checked/saturating/wrapping arithmetic, Knuth Algorithm D
//! division, integer square root, and modular exponentiation.

use core::cmp::Ordering;
use core::fmt;
use core::ops::{Add, BitAnd, BitOr, BitXor, Not, Shl, Shr, Sub};

use carbyne_sys::invariant;

/// Error returned when parsing a [`U256`] or [`U512`] from ASCII text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UintParseError {
    Empty,
    InvalidDigit,
    InvalidRadix,
    Overflow,
}

impl fmt::Display for UintParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "empty integer string",
            Self::InvalidDigit => "invalid digit for radix",
            Self::InvalidRadix => "radix must be in 2..=36",
            Self::Overflow => "integer overflow",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for UintParseError {}

impl core::str::FromStr for U256 {
    type Err = UintParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str_radix(s, 10)
    }
}

impl core::str::FromStr for U512 {
    type Err = UintParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str_radix(s, 10)
    }
}

/// 256-bit unsigned integer (`[u64; 4]` little-endian limbs).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

/// 512-bit unsigned integer (`[u64; 8]` little-endian limbs).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U512(pub [u64; 8]);

const _: () = assert!(size_of::<U256>() == 32);
const _: () = assert!(size_of::<U512>() == 64);

// =============================================================================
// Shared Limb Arithmetic (Knuth Algorithm D, Add/Sub/Mul/Shift)
// =============================================================================

#[inline]
const fn adc(a: u64, b: u64, carry: bool) -> (u64, bool) {
    let (s1, c1) = a.overflowing_add(b);
    let (s2, c2) = s1.overflowing_add(carry as u64);
    (s2, c1 || c2)
}

#[inline]
const fn sbb(a: u64, b: u64, borrow: bool) -> (u64, bool) {
    let (d1, b1) = a.overflowing_sub(b);
    let (d2, b2) = d1.overflowing_sub(borrow as u64);
    (d2, b1 || b2)
}

#[inline]
const fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = (a as u128) * (b as u128) + (acc as u128) + (carry as u128);
    #[allow(clippy::cast_possible_truncation)]
    (wide as u64, (wide >> 64) as u64)
}

#[inline]
fn cmp_limbs<const N: usize>(a: &[u64; N], b: &[u64; N]) -> Ordering {
    for i in (0..N).rev() {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }

    Ordering::Equal
}

#[allow(clippy::cast_possible_truncation)]
fn shl_limbs<const N: usize>(limbs: [u64; N], bits: u32) -> [u64; N] {
    let total_bits = (N as u32) * 64;
    if bits == 0 {
        return limbs;
    }

    if bits >= total_bits {
        return [0; N];
    }

    let word_shift = (bits / 64) as usize;
    let bit_shift = bits & 63;
    let mut out = [0u64; N];

    for i in word_shift..N {
        let lo = limbs.get(i - word_shift).copied().unwrap_or(0);
        let val = if bit_shift == 0 {
            lo
        } else {
            let prev = if i > word_shift {
                limbs.get(i - word_shift - 1).copied().unwrap_or(0) >> (64 - bit_shift)
            } else {
                0
            };

            (lo << bit_shift) | prev
        };

        if let Some(slot) = out.get_mut(i) {
            *slot = val;
        }
    }

    out
}

#[allow(clippy::cast_possible_truncation)]
fn shr_limbs<const N: usize>(limbs: [u64; N], bits: u32) -> [u64; N] {
    let total_bits = (N as u32) * 64;
    if bits == 0 {
        return limbs;
    }

    if bits >= total_bits {
        return [0; N];
    }

    let word_shift = (bits / 64) as usize;
    let bit_shift = bits & 63;
    let mut out = [0u64; N];

    for i in 0..(N - word_shift) {
        let hi = limbs.get(i + word_shift).copied().unwrap_or(0);
        let val = if bit_shift == 0 {
            hi
        } else {
            let next = limbs.get(i + word_shift + 1).copied().unwrap_or(0) << (64 - bit_shift);
            (hi >> bit_shift) | next
        };

        if let Some(slot) = out.get_mut(i) {
            *slot = val;
        }
    }

    out
}

fn leading_zeros_limbs<const N: usize>(limbs: &[u64; N]) -> u32 {
    let mut zeros = 0u32;
    for &limb in limbs.iter().rev() {
        if limb == 0 {
            zeros += 64;
        } else {
            zeros += limb.leading_zeros();
            break;
        }
    }

    zeros
}

fn trailing_zeros_limbs<const N: usize>(limbs: &[u64; N]) -> u32 {
    let mut zeros = 0u32;
    for &limb in limbs {
        if limb == 0 {
            zeros += 64;
        } else {
            zeros += limb.trailing_zeros();
            break;
        }
    }

    zeros
}

/// Knuth Algorithm D (TAOCP Vol. 2, 4.3.1) for `N`-limb unsigned division.
/// Returns `None` if `divisor == 0`.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines
)]
fn div_rem_limbs<const N: usize>(
    dividend: [u64; N],
    divisor: [u64; N],
) -> Option<([u64; N], [u64; N])> {
    let mut d_len = N;
    while d_len > 0 && divisor.get(d_len - 1).copied().unwrap_or(0) == 0 {
        d_len -= 1;
    }

    if d_len == 0 {
        return None;
    }

    match cmp_limbs(&dividend, &divisor) {
        Ordering::Less => return Some(([0; N], dividend)),
        Ordering::Equal => {
            let mut one = [0u64; N];
            if let Some(slot) = one.first_mut() {
                *slot = 1;
            }

            return Some((one, [0; N]));
        }
        Ordering::Greater => {}
    }

    // Fast path: single-limb divisor.
    if d_len == 1 {
        let d = divisor.first().copied().unwrap_or(1);
        invariant!(d != 0);
        let mut q = [0u64; N];
        let mut rem = 0u128;

        for i in (0..N).rev() {
            let num = (rem << 64) | u128::from(dividend.get(i).copied().unwrap_or(0));
            if let Some(slot) = q.get_mut(i) {
                *slot = (num / u128::from(d)) as u64;
            }

            rem = num % u128::from(d);
        }

        let mut r = [0u64; N];
        if let Some(slot) = r.first_mut() {
            *slot = rem as u64;
        }

        return Some((q, r));
    }

    let mut u_len = N;
    while u_len > 0 && dividend.get(u_len - 1).copied().unwrap_or(0) == 0 {
        u_len -= 1;
    }

    invariant!(u_len >= d_len && d_len >= 2);

    // D1: Normalize so MSB of divisor's top limb is 1.
    let top_d = divisor.get(d_len - 1).copied().unwrap_or(0);
    let shift = top_d.leading_zeros();
    let mut vn = [0u64; N];
    let mut un = [0u64; 9]; // N <= 8 => N + 1 <= 9
    invariant!(N <= 8);

    if shift == 0 {
        for i in 0..d_len {
            if let Some(slot) = vn.get_mut(i) {
                *slot = divisor.get(i).copied().unwrap_or(0);
            }
        }

        for i in 0..u_len {
            if let Some(slot) = un.get_mut(i) {
                *slot = dividend.get(i).copied().unwrap_or(0);
            }
        }
    } else {
        let rshift = 64 - shift;
        for i in (1..d_len).rev() {
            let hi = divisor.get(i).copied().unwrap_or(0);
            let lo = divisor.get(i - 1).copied().unwrap_or(0);
            if let Some(slot) = vn.get_mut(i) {
                *slot = (hi << shift) | (lo >> rshift);
            }
        }

        if let Some(slot) = vn.first_mut() {
            *slot = divisor.first().copied().unwrap_or(0) << shift;
        }

        if let Some(slot) = un.get_mut(u_len) {
            *slot = dividend.get(u_len - 1).copied().unwrap_or(0) >> rshift;
        }

        for i in (1..u_len).rev() {
            let hi = dividend.get(i).copied().unwrap_or(0);
            let lo = dividend.get(i - 1).copied().unwrap_or(0);
            if let Some(slot) = un.get_mut(i) {
                *slot = (hi << shift) | (lo >> rshift);
            }
        }

        if let Some(slot) = un.first_mut() {
            *slot = dividend.first().copied().unwrap_or(0) << shift;
        }
    }

    let vn_hi = vn.get(d_len - 1).copied().unwrap_or(1);
    let vn_lo = vn.get(d_len - 2).copied().unwrap_or(0);
    let mut q = [0u64; N];
    let m = u_len - d_len;

    // D2..D7: Loop over quotient limbs j = m down to 0.
    for j in (0..=m).rev() {
        let u_hi = un.get(j + d_len).copied().unwrap_or(0);
        let u_mid = un.get(j + d_len - 1).copied().unwrap_or(0);
        let u_lo = un.get(j + d_len - 2).copied().unwrap_or(0);

        let num = (u128::from(u_hi) << 64) | u128::from(u_mid);
        let mut qhat = num / u128::from(vn_hi);
        let mut rhat = num % u128::from(vn_hi);

        loop {
            if qhat >= (1u128 << 64) || qhat * u128::from(vn_lo) > ((rhat << 64) | u128::from(u_lo))
            {
                qhat -= 1;
                rhat += u128::from(vn_hi);
                if rhat >= (1u128 << 64) {
                    break;
                }
            } else {
                break;
            }
        }

        // D4: Multiply and subtract `qhat * vn` from `un[j..=j+d_len]`.
        let qhat_u64 = qhat as u64;
        let mut borrow: i128 = 0;
        for i in 0..d_len {
            let prod = u128::from(qhat_u64) * u128::from(vn.get(i).copied().unwrap_or(0));
            let ui = i128::from(un.get(j + i).copied().unwrap_or(0));
            let diff = ui - i128::from(prod as u64) - borrow;
            if let Some(slot) = un.get_mut(j + i) {
                *slot = diff as u64;
            }

            borrow = i128::from((prod >> 64) as u64) - (diff >> 64);
        }

        let ui_top = i128::from(un.get(j + d_len).copied().unwrap_or(0));
        let top_diff = ui_top - borrow;
        if let Some(slot) = un.get_mut(j + d_len) {
            *slot = top_diff as u64;
        }

        let mut qj = qhat_u64;
        // D6: Add back if subtraction went negative (probability <= 2/2^64).
        if top_diff < 0 {
            qj = qj.wrapping_sub(1);
            let mut carry = false;
            for i in 0..d_len {
                let ui = un.get(j + i).copied().unwrap_or(0);
                let vi = vn.get(i).copied().unwrap_or(0);
                let (sum, c) = adc(ui, vi, carry);
                if let Some(slot) = un.get_mut(j + i) {
                    *slot = sum;
                }

                carry = c;
            }

            if let Some(slot) = un.get_mut(j + d_len) {
                *slot = slot.wrapping_add(u64::from(carry));
            }
        }

        if let Some(slot) = q.get_mut(j) {
            *slot = qj;
        }
    }

    // D8: Unnormalize remainder.
    let mut r = [0u64; N];
    if shift == 0 {
        for i in 0..d_len {
            if let Some(slot) = r.get_mut(i) {
                *slot = un.get(i).copied().unwrap_or(0);
            }
        }
    } else {
        let lshift = 64 - shift;
        for i in 0..d_len {
            let lo = un.get(i).copied().unwrap_or(0);
            let hi = un.get(i + 1).copied().unwrap_or(0);
            if let Some(slot) = r.get_mut(i) {
                *slot = (lo >> shift) | (hi << lshift);
            }
        }
    }

    invariant!(cmp_limbs(&r, &divisor) == Ordering::Less);
    Some((q, r))
}

fn fmt_limbs_dec<const N: usize>(mut limbs: [u64; N], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    // 512 bits fits in at most 155 decimal digits.
    let mut buf = [0u8; 160];
    let mut pos = buf.len();
    loop {
        let mut rem = 0u128;
        let mut non_zero = false;
        for i in (0..N).rev() {
            let v = limbs.get(i).copied().unwrap_or(0);
            let cur = (rem << 64) | u128::from(v);
            #[allow(clippy::cast_possible_truncation)]
            let q = (cur / 1_000_000_000) as u64;
            rem = cur % 1_000_000_000;
            if let Some(slot) = limbs.get_mut(i) {
                *slot = q;
            }

            if q != 0 {
                non_zero = true;
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        let mut chunk = rem as u32;
        if non_zero {
            for _ in 0..9 {
                pos -= 1;
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b'0' + (chunk % 10) as u8;
                }

                chunk /= 10;
            }
        } else {
            loop {
                pos -= 1;
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b'0' + (chunk % 10) as u8;
                }

                chunk /= 10;
                if chunk == 0 {
                    break;
                }
            }

            break;
        }
    }

    let slice = buf.get(pos..).unwrap_or(b"0");
    let s = core::str::from_utf8(slice).unwrap_or("0");
    f.write_str(s)
}

fn fmt_limbs_hex<const N: usize>(
    limbs: &[u64; N],
    upper: bool,
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    let mut started = false;
    for &limb in limbs.iter().rev() {
        if !started {
            if limb == 0 {
                continue;
            }

            started = true;
            if upper {
                write!(f, "{limb:X}")?;
            } else {
                write!(f, "{limb:x}")?;
            }
        } else if upper {
            write!(f, "{limb:016X}")?;
        } else {
            write!(f, "{limb:016x}")?;
        }
    }

    if !started {
        f.write_str("0")?;
    }

    Ok(())
}

fn digit_value(b: u8, radix: u32) -> Option<u32> {
    let v = match b {
        b'0'..=b'9' => u32::from(b - b'0'),
        b'a'..=b'z' => u32::from(b - b'a') + 10,
        b'A'..=b'Z' => u32::from(b - b'A') + 10,
        _ => return None,
    };

    (v < radix).then_some(v)
}

// =============================================================================
// U256 Implementation
// =============================================================================

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);
    pub const BITS: u32 = 256;

    #[must_use]
    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    #[must_use]
    #[inline]
    pub const fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    #[must_use]
    #[inline]
    pub const fn low_u64(self) -> u64 {
        self.0[0]
    }

    #[must_use]
    #[inline]
    pub const fn low_u128(self) -> u128 {
        (self.0[0] as u128) | ((self.0[1] as u128) << 64)
    }

    #[must_use]
    pub const fn from_le_bytes(b: [u8; 32]) -> Self {
        Self([
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        ])
    }

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 32] {
        let a = self.0[0].to_le_bytes();
        let b = self.0[1].to_le_bytes();
        let c = self.0[2].to_le_bytes();
        let d = self.0[3].to_le_bytes();

        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5],
            b[6], b[7], c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], d[0], d[1], d[2], d[3],
            d[4], d[5], d[6], d[7],
        ]
    }

    #[must_use]
    pub const fn from_be_bytes(b: [u8; 32]) -> Self {
        Self([
            u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
            u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        ])
    }

    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 32] {
        let a = self.0[3].to_be_bytes();
        let b = self.0[2].to_be_bytes();
        let c = self.0[1].to_be_bytes();
        let d = self.0[0].to_be_bytes();

        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5],
            b[6], b[7], c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], d[0], d[1], d[2], d[3],
            d[4], d[5], d[6], d[7],
        ]
    }

    #[must_use]
    #[inline]
    pub const fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let (r0, c0) = adc(self.0[0], rhs.0[0], false);
        let (r1, c1) = adc(self.0[1], rhs.0[1], c0);
        let (r2, c2) = adc(self.0[2], rhs.0[2], c1);
        let (r3, c3) = adc(self.0[3], rhs.0[3], c2);
        (Self([r0, r1, r2, r3]), c3)
    }

    #[must_use]
    #[inline]
    pub const fn overflowing_sub(self, rhs: Self) -> (Self, bool) {
        let (r0, b0) = sbb(self.0[0], rhs.0[0], false);
        let (r1, b1) = sbb(self.0[1], rhs.0[1], b0);
        let (r2, b2) = sbb(self.0[2], rhs.0[2], b1);
        let (r3, b3) = sbb(self.0[3], rhs.0[3], b2);
        (Self([r0, r1, r2, r3]), b3)
    }

    #[must_use]
    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        let (val, ovf) = self.overflowing_add(rhs);
        if ovf { None } else { Some(val) }
    }

    #[must_use]
    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (val, ovf) = self.overflowing_sub(rhs);
        if ovf { None } else { Some(val) }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        let (val, ovf) = self.overflowing_add(rhs);
        if ovf { Self::MAX } else { val }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        let (val, ovf) = self.overflowing_sub(rhs);
        if ovf { Self::ZERO } else { val }
    }

    #[must_use]
    #[inline]
    pub const fn wrapping_add(self, rhs: Self) -> Self {
        self.overflowing_add(rhs).0
    }

    #[must_use]
    #[inline]
    pub const fn wrapping_sub(self, rhs: Self) -> Self {
        self.overflowing_sub(rhs).0
    }

    /// Exact full 256 x 256 -> 512-bit product.
    #[must_use]
    pub const fn widening_mul(self, rhs: Self) -> U512 {
        let a = self.0;
        let b = rhs.0;
        let (r0, c) = mac(0, a[0], b[0], 0);
        let (r1, c) = mac(0, a[0], b[1], c);
        let (r2, c) = mac(0, a[0], b[2], c);
        let (r3, r4) = mac(0, a[0], b[3], c);

        let (r1, c) = mac(r1, a[1], b[0], 0);
        let (r2, c) = mac(r2, a[1], b[1], c);
        let (r3, c) = mac(r3, a[1], b[2], c);
        let (r4, r5) = mac(r4, a[1], b[3], c);

        let (r2, c) = mac(r2, a[2], b[0], 0);
        let (r3, c) = mac(r3, a[2], b[1], c);
        let (r4, c) = mac(r4, a[2], b[2], c);
        let (r5, r6) = mac(r5, a[2], b[3], c);

        let (r3, c) = mac(r3, a[3], b[0], 0);
        let (r4, c) = mac(r4, a[3], b[1], c);
        let (r5, c) = mac(r5, a[3], b[2], c);
        let (r6, r7) = mac(r6, a[3], b[3], c);

        U512([r0, r1, r2, r3, r4, r5, r6, r7])
    }

    #[must_use]
    #[inline]
    pub const fn overflowing_mul(self, rhs: Self) -> (Self, bool) {
        let wide = self.widening_mul(rhs);
        let lo = Self([wide.0[0], wide.0[1], wide.0[2], wide.0[3]]);
        let ovf = (wide.0[4] | wide.0[5] | wide.0[6] | wide.0[7]) != 0;
        (lo, ovf)
    }

    #[must_use]
    #[inline]
    pub const fn checked_mul(self, rhs: Self) -> Option<Self> {
        let (val, ovf) = self.overflowing_mul(rhs);
        if ovf { None } else { Some(val) }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_mul(self, rhs: Self) -> Self {
        let (val, ovf) = self.overflowing_mul(rhs);
        if ovf { Self::MAX } else { val }
    }

    #[must_use]
    #[inline]
    pub const fn wrapping_mul(self, rhs: Self) -> Self {
        self.overflowing_mul(rhs).0
    }

    /// Multiplies by a `u64`, returning `(low_u256, carry_u64)`.
    #[must_use]
    #[inline]
    pub const fn widening_mul_u64(self, rhs: u64) -> (Self, u64) {
        let (r0, c0) = mac(0, self.0[0], rhs, 0);
        let (r1, c1) = mac(0, self.0[1], rhs, c0);
        let (r2, c2) = mac(0, self.0[2], rhs, c1);
        let (r3, c3) = mac(0, self.0[3], rhs, c2);
        (Self([r0, r1, r2, r3]), c3)
    }

    #[must_use]
    pub fn div_rem(self, rhs: Self) -> Option<(Self, Self)> {
        let (q, r) = div_rem_limbs(self.0, rhs.0)?;
        Some((Self(q), Self(r)))
    }

    #[must_use]
    #[inline]
    pub fn checked_div(self, rhs: Self) -> Option<Self> {
        self.div_rem(rhs).map(|(q, _)| q)
    }

    #[must_use]
    #[inline]
    pub fn checked_rem(self, rhs: Self) -> Option<Self> {
        self.div_rem(rhs).map(|(_, r)| r)
    }

    #[must_use]
    #[inline]
    pub fn leading_zeros(self) -> u32 {
        leading_zeros_limbs(&self.0)
    }

    #[must_use]
    #[inline]
    pub fn trailing_zeros(self) -> u32 {
        trailing_zeros_limbs(&self.0)
    }

    #[must_use]
    #[inline]
    pub fn bits(self) -> u32 {
        Self::BITS - self.leading_zeros()
    }

    #[must_use]
    #[inline]
    pub fn bit(self, idx: u32) -> bool {
        if idx >= Self::BITS {
            return false;
        }

        let word = self.0.get((idx / 64) as usize).copied().unwrap_or(0);
        ((word >> (idx & 63)) & 1) != 0
    }

    /// Exact integer square root `floor(sqrt(self))` via Newton's method.
    #[must_use]
    pub fn isqrt(self) -> Self {
        if self.is_zero() {
            return Self::ZERO;
        }

        let b = self.bits();
        let mut x = Self::ONE << b.div_ceil(2);
        loop {
            let q = self.checked_div(x).unwrap_or(Self::ZERO);
            let next = match x.overflowing_add(q) {
                (sum, false) => sum >> 1,
                (sum, true) => (sum >> 1) | (Self::ONE << 255),
            };

            if next >= x {
                return x;
            }

            x = next;
        }
    }

    /// Computes `(self * rhs) % modulus` without intermediate overflow via `U512`.
    #[must_use]
    pub fn mul_mod(self, rhs: Self, modulus: Self) -> Option<Self> {
        if modulus.is_zero() {
            return None;
        }

        let wide = self.widening_mul(rhs);
        let (_, rem) = wide.div_rem(U512::from_u256(modulus))?;
        Some(rem.low_u256())
    }

    /// Computes `self^exp mod modulus` via binary exponentiation.
    #[must_use]
    pub fn pow_mod(self, mut exp: Self, modulus: Self) -> Option<Self> {
        if modulus.is_zero() {
            return None;
        }

        if modulus == Self::ONE {
            return Some(Self::ZERO);
        }

        let mut base = self.checked_rem(modulus)?;
        let mut acc = Self::ONE;
        while !exp.is_zero() {
            if (exp.0[0] & 1) != 0 {
                acc = acc.mul_mod(base, modulus)?;
            }

            exp = exp >> 1;
            if !exp.is_zero() {
                base = base.mul_mod(base, modulus)?;
            }
        }

        Some(acc)
    }

    /// Parses an unsigned integer in `radix` (`2..=36`), ignoring `_` separators.
    pub fn from_str_radix(s: &str, radix: u32) -> Result<Self, UintParseError> {
        if !(2..=36).contains(&radix) {
            return Err(UintParseError::InvalidRadix);
        }

        let mut acc = Self::ZERO;
        let mut any = false;
        for &b in s.as_bytes() {
            if b == b'_' {
                continue;
            }

            let d = digit_value(b, radix).ok_or(UintParseError::InvalidDigit)?;
            let (scaled, carry) = acc.widening_mul_u64(u64::from(radix));
            if carry != 0 {
                return Err(UintParseError::Overflow);
            }

            acc = scaled
                .checked_add(Self::from_u64(u64::from(d)))
                .ok_or(UintParseError::Overflow)?;
            any = true;
        }

        if !any {
            return Err(UintParseError::Empty);
        }

        Ok(acc)
    }
}

impl Ord for U256 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_limbs(&self.0, &other.0)
    }
}

impl PartialOrd for U256 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("U256(0x")?;
        fmt_limbs_hex(&self.0, false, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_limbs_dec(self.0, f)
    }
}

impl fmt::LowerHex for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_limbs_hex(&self.0, false, f)
    }
}

impl fmt::UpperHex for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_limbs_hex(&self.0, true, f)
    }
}

impl Shl<u32> for U256 {
    type Output = Self;

    #[inline]
    fn shl(self, rhs: u32) -> Self {
        Self(shl_limbs(self.0, rhs))
    }
}

impl Shr<u32> for U256 {
    type Output = Self;

    #[inline]
    fn shr(self, rhs: u32) -> Self {
        Self(shr_limbs(self.0, rhs))
    }
}

impl BitAnd for U256 {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }
}

impl BitOr for U256 {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self([
            self.0[0] | rhs.0[0],
            self.0[1] | rhs.0[1],
            self.0[2] | rhs.0[2],
            self.0[3] | rhs.0[3],
        ])
    }
}

impl BitXor for U256 {
    type Output = Self;

    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }
}

impl Not for U256 {
    type Output = Self;

    #[inline]
    fn not(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }
}

impl Add for U256 {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self {
        self.wrapping_add(rhs)
    }
}

impl Sub for U256 {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self.wrapping_sub(rhs)
    }
}

// =============================================================================
// U512 Implementation
// =============================================================================

impl U512 {
    pub const ZERO: Self = Self([0; 8]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX; 8]);
    pub const BITS: u32 = 512;

    #[must_use]
    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0, 0, 0, 0, 0])
    }

    #[must_use]
    #[inline]
    pub const fn from_u256(v: U256) -> Self {
        Self([v.0[0], v.0[1], v.0[2], v.0[3], 0, 0, 0, 0])
    }

    #[must_use]
    #[inline]
    pub const fn from_lo_hi(lo: U256, hi: U256) -> Self {
        Self([
            lo.0[0], lo.0[1], lo.0[2], lo.0[3], hi.0[0], hi.0[1], hi.0[2], hi.0[3],
        ])
    }

    #[must_use]
    #[inline]
    pub const fn low_u256(self) -> U256 {
        U256([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    #[must_use]
    #[inline]
    pub const fn high_u256(self) -> U256 {
        U256([self.0[4], self.0[5], self.0[6], self.0[7]])
    }

    #[must_use]
    #[inline]
    pub const fn is_zero(self) -> bool {
        (self.0[0]
            | self.0[1]
            | self.0[2]
            | self.0[3]
            | self.0[4]
            | self.0[5]
            | self.0[6]
            | self.0[7])
            == 0
    }

    #[must_use]
    pub fn from_le_bytes(b: [u8; 64]) -> Self {
        let mut out = [0u64; 8];
        for (i, slot) in out.iter_mut().enumerate() {
            let off = i * 8;
            if let Some(chunk) = b.get(off..off + 8)
                && let Ok(arr) = <[u8; 8]>::try_from(chunk)
            {
                *slot = u64::from_le_bytes(arr);
            }
        }

        Self(out)
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        for (i, &limb) in self.0.iter().enumerate() {
            let off = i * 8;
            if let Some(dst) = out.get_mut(off..off + 8) {
                dst.copy_from_slice(&limb.to_le_bytes());
            }
        }

        out
    }

    #[must_use]
    pub fn from_be_bytes(b: [u8; 64]) -> Self {
        let mut out = [0u64; 8];
        for (i, slot) in out.iter_mut().enumerate() {
            let off = (7 - i) * 8;
            if let Some(chunk) = b.get(off..off + 8)
                && let Ok(arr) = <[u8; 8]>::try_from(chunk)
            {
                *slot = u64::from_be_bytes(arr);
            }
        }

        Self(out)
    }

    #[must_use]
    pub fn to_be_bytes(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        for (i, &limb) in self.0.iter().enumerate() {
            let off = (7 - i) * 8;
            if let Some(dst) = out.get_mut(off..off + 8) {
                dst.copy_from_slice(&limb.to_be_bytes());
            }
        }

        out
    }

    #[must_use]
    #[inline]
    pub const fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let (r0, c) = adc(self.0[0], rhs.0[0], false);
        let (r1, c) = adc(self.0[1], rhs.0[1], c);
        let (r2, c) = adc(self.0[2], rhs.0[2], c);
        let (r3, c) = adc(self.0[3], rhs.0[3], c);
        let (r4, c) = adc(self.0[4], rhs.0[4], c);
        let (r5, c) = adc(self.0[5], rhs.0[5], c);
        let (r6, c) = adc(self.0[6], rhs.0[6], c);
        let (r7, c) = adc(self.0[7], rhs.0[7], c);
        (Self([r0, r1, r2, r3, r4, r5, r6, r7]), c)
    }

    #[must_use]
    #[inline]
    pub const fn overflowing_sub(self, rhs: Self) -> (Self, bool) {
        let (r0, b) = sbb(self.0[0], rhs.0[0], false);
        let (r1, b) = sbb(self.0[1], rhs.0[1], b);
        let (r2, b) = sbb(self.0[2], rhs.0[2], b);
        let (r3, b) = sbb(self.0[3], rhs.0[3], b);
        let (r4, b) = sbb(self.0[4], rhs.0[4], b);
        let (r5, b) = sbb(self.0[5], rhs.0[5], b);
        let (r6, b) = sbb(self.0[6], rhs.0[6], b);
        let (r7, b) = sbb(self.0[7], rhs.0[7], b);
        (Self([r0, r1, r2, r3, r4, r5, r6, r7]), b)
    }

    #[must_use]
    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        let (val, ovf) = self.overflowing_add(rhs);
        if ovf { None } else { Some(val) }
    }

    #[must_use]
    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (val, ovf) = self.overflowing_sub(rhs);
        if ovf { None } else { Some(val) }
    }

    #[must_use]
    #[inline]
    pub const fn widening_mul_u64(self, rhs: u64) -> (Self, u64) {
        let (r0, c) = mac(0, self.0[0], rhs, 0);
        let (r1, c) = mac(0, self.0[1], rhs, c);
        let (r2, c) = mac(0, self.0[2], rhs, c);
        let (r3, c) = mac(0, self.0[3], rhs, c);
        let (r4, c) = mac(0, self.0[4], rhs, c);
        let (r5, c) = mac(0, self.0[5], rhs, c);
        let (r6, c) = mac(0, self.0[6], rhs, c);
        let (r7, c) = mac(0, self.0[7], rhs, c);
        (Self([r0, r1, r2, r3, r4, r5, r6, r7]), c)
    }

    #[must_use]
    pub fn overflowing_mul(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 8];
        let mut ovf = false;
        for (i, &ai) in self.0.iter().enumerate() {
            if ai == 0 {
                continue;
            }

            let mut carry = 0u64;
            for (j, &bj) in rhs.0.iter().enumerate() {
                let k = i + j;
                if k < 8 {
                    let cur = out.get(k).copied().unwrap_or(0);
                    let (lo, hi) = mac(cur, ai, bj, carry);
                    if let Some(slot) = out.get_mut(k) {
                        *slot = lo;
                    }

                    carry = hi;
                } else if bj != 0 {
                    ovf = true;
                }
            }

            if carry != 0 {
                ovf = true;
            }
        }

        (Self(out), ovf)
    }

    #[must_use]
    #[inline]
    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let (val, ovf) = self.overflowing_mul(rhs);
        if ovf { None } else { Some(val) }
    }

    #[must_use]
    pub fn div_rem(self, rhs: Self) -> Option<(Self, Self)> {
        let (q, r) = div_rem_limbs(self.0, rhs.0)?;
        Some((Self(q), Self(r)))
    }

    #[must_use]
    #[inline]
    pub fn checked_div(self, rhs: Self) -> Option<Self> {
        self.div_rem(rhs).map(|(q, _)| q)
    }

    #[must_use]
    #[inline]
    pub fn checked_rem(self, rhs: Self) -> Option<Self> {
        self.div_rem(rhs).map(|(_, r)| r)
    }

    #[must_use]
    #[inline]
    pub fn leading_zeros(self) -> u32 {
        leading_zeros_limbs(&self.0)
    }

    #[must_use]
    #[inline]
    pub fn trailing_zeros(self) -> u32 {
        trailing_zeros_limbs(&self.0)
    }

    #[must_use]
    #[inline]
    pub fn bits(self) -> u32 {
        Self::BITS - self.leading_zeros()
    }

    pub fn from_str_radix(s: &str, radix: u32) -> Result<Self, UintParseError> {
        if !(2..=36).contains(&radix) {
            return Err(UintParseError::InvalidRadix);
        }

        let mut acc = Self::ZERO;
        let mut any = false;
        for &b in s.as_bytes() {
            if b == b'_' {
                continue;
            }

            let d = digit_value(b, radix).ok_or(UintParseError::InvalidDigit)?;
            let (scaled, carry) = acc.widening_mul_u64(u64::from(radix));
            if carry != 0 {
                return Err(UintParseError::Overflow);
            }

            acc = scaled
                .checked_add(Self::from_u64(u64::from(d)))
                .ok_or(UintParseError::Overflow)?;
            any = true;
        }

        if !any {
            return Err(UintParseError::Empty);
        }

        Ok(acc)
    }
}

impl Ord for U512 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_limbs(&self.0, &other.0)
    }
}

impl PartialOrd for U512 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for U512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("U512(0x")?;
        fmt_limbs_hex(&self.0, false, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for U512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_limbs_dec(self.0, f)
    }
}

impl fmt::LowerHex for U512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_limbs_hex(&self.0, false, f)
    }
}

impl fmt::UpperHex for U512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_limbs_hex(&self.0, true, f)
    }
}

impl Shl<u32> for U512 {
    type Output = Self;

    #[inline]
    fn shl(self, rhs: u32) -> Self {
        Self(shl_limbs(self.0, rhs))
    }
}

impl Shr<u32> for U512 {
    type Output = Self;

    #[inline]
    fn shr(self, rhs: u32) -> Self {
        Self(shr_limbs(self.0, rhs))
    }
}
