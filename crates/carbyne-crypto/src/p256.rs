//! Constant-time ECDSA & ECDHE over NIST P-256 (`secp256r1` / `prime256v1`) for X.509 and TLS 1.3.
//!
//! - Signing ([`EcdsaP256SigningKey`]) and ECDHE ([`P256SecretKey`]) execute in strict constant time:
//!   branchless 64-bit Solinas-Montgomery limb arithmetic (`wrapping_*` under `overflow-checks = true`),
//!   Renes–Costello–Batina (2015) complete prime-order projective addition/doubling, opaque-barrier
//!   table scanning over a compile-time `16 x 15` affine basepoint comb table (`G_PRECOMP`), hedged
//!   RFC 6979 `HMAC-SHA256` nonce derivation, and automatic [`Zeroize`] on [`Drop`].
//! - Public-input signature verification ([`EcdsaP256VerifyingKey`]) fuses the `16 x 15` affine
//!   basepoint table with a 4-bit window table on `Q` (`[u_1]G + [u_2]Q` in a single 64-step pass).
//!
//! 100% `#![forbid(unsafe_code)]`.

#![cfg_attr(miri, allow(dead_code))]

use core::fmt;
use core::mem::MaybeUninit;

use carbyne_bytes::ByteBuf;
use carbyne_math::U256;
use carbyne_rand::SecureRng;

use crate::asn1::{
    DerError, DerReader, der_tlv_size, tag, write_der_positive_integer, write_der_tlv,
    write_spki_oid_param,
};
use crate::hmac::HmacSha256;
use crate::secret::{Secret, Zeroize};
use crate::sha2::{sha256, sha384};
use crate::subtle::Choice;

/// Prime modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
const P_MOD: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

const P_MINUS_2: [u64; 4] = [
    0xffff_ffff_ffff_fffd,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

const P_R: [u64; 4] = [
    0x0000_0000_0000_0001,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_fffe,
];

const P_R2: [u64; 4] = [
    0x0000_0000_0000_0003,
    0xffff_fffb_ffff_ffff,
    0xffff_ffff_ffff_fffe,
    0x0000_0004_ffff_fffd,
];

const P_B_MONT: [u64; 4] = [
    0xd89c_df62_29c4_bddf,
    0xacf0_05cd_7884_3090,
    0xe5a2_20ab_f721_2ed6,
    0xdc30_061d_0487_4834,
];

const P_GX_MONT: [u64; 4] = [
    0x79e7_30d4_18a9_143c,
    0x75ba_95fc_5fed_b601,
    0x79fb_732b_7762_2510,
    0x1890_5f76_a537_55c6,
];

const P_GY_MONT: [u64; 4] = [
    0xddf2_5357_ce95_560a,
    0x8b4a_b8e4_ba19_e45c,
    0xd2e8_8688_dd21_f325,
    0x8571_ff18_2588_5d85,
];

/// Group order `n` of NIST P-256.
const N_MOD: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

const N_MINUS_2: [u64; 4] = [
    0xf3b9_cac2_fc63_254f,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

const N_R: [u64; 4] = [
    0x0c46_353d_039c_daaf,
    0x4319_0552_58e8_617b,
    0x0000_0000_0000_0000,
    0x0000_0000_ffff_ffff,
];

const N_R2: [u64; 4] = [
    0x8324_4c95_be79_eea2,
    0x4699_799c_49bd_6fa6,
    0x2845_b239_2b6b_ec59,
    0x66e1_2d94_f3d9_5620,
];

const N_INV64: u64 = 0xccd1_c8aa_ee00_bc4f;

/// Error returned by ECDSA-P256 or P-256 ECDHE operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcdsaP256Error {
    InvalidPrivateKey,
    InvalidPublicKey,
    InvalidSignature,
    Der(DerError),
    VerificationFailed,
}

impl fmt::Display for EcdsaP256Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrivateKey => f.write_str("invalid P-256 private scalar"),
            Self::InvalidPublicKey => f.write_str("invalid SEC1 P-256 public key"),
            Self::InvalidSignature => f.write_str("invalid ECDSA-P256 signature encoding or range"),
            Self::Der(e) => write!(f, "invalid DER ECDSA signature: {e}"),
            Self::VerificationFailed => f.write_str("ECDSA-P256 signature verification failed"),
        }
    }
}

impl core::error::Error for EcdsaP256Error {}

// =============================================================================
// Branchless 256-bit Limb Primitives (`wrapping_*` safe under `overflow-checks = true`)
// =============================================================================

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn adc64(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let s = (a as u128)
        .wrapping_add(b as u128)
        .wrapping_add(carry as u128);
    (s as u64, (s >> 64) as u64)
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn sbb64(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let d = (a as u128)
        .wrapping_sub(b as u128)
        .wrapping_sub(borrow as u128);
    (d as u64, ((d >> 127) as u64) & 1)
}

#[inline]
const fn add4(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let (r0, c0) = adc64(a[0], b[0], 0);
    let (r1, c1) = adc64(a[1], b[1], c0);
    let (r2, c2) = adc64(a[2], b[2], c1);
    let (r3, c3) = adc64(a[3], b[3], c2);
    ([r0, r1, r2, r3], c3)
}

#[inline]
const fn sub4(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let (r0, b0) = sbb64(a[0], b[0], 0);
    let (r1, b1) = sbb64(a[1], b[1], b0);
    let (r2, b2) = sbb64(a[2], b[2], b1);
    let (r3, b3) = sbb64(a[3], b[3], b2);
    ([r0, r1, r2, r3], b3)
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn u64_nonzero_bit(v: u64) -> u8 {
    ((v | v.wrapping_neg()) >> 63) as u8
}

#[inline]
fn select_limbs4(a: [u64; 4], b: [u64; 4], choice: Choice) -> [u64; 4] {
    let m = choice.mask_u64();
    [
        a[0] ^ ((a[0] ^ b[0]) & m),
        a[1] ^ ((a[1] ^ b[1]) & m),
        a[2] ^ ((a[2] ^ b[2]) & m),
        a[3] ^ ((a[3] ^ b[3]) & m),
    ]
}

#[inline]
const fn select_limbs4_const(a: [u64; 4], b: [u64; 4], take_b: u64) -> [u64; 4] {
    let m = 0u64.wrapping_sub(take_b & 1);
    [
        a[0] ^ ((a[0] ^ b[0]) & m),
        a[1] ^ ((a[1] ^ b[1]) & m),
        a[2] ^ ((a[2] ^ b[2]) & m),
        a[3] ^ ((a[3] ^ b[3]) & m),
    ]
}

#[inline]
fn limbs4_is_zero_ct(a: [u64; 4]) -> Choice {
    let any = a[0] | a[1] | a[2] | a[3];
    Choice::from_u8(u64_nonzero_bit(any) ^ 1)
}

#[inline]
fn limbs4_eq_ct(a: [u64; 4], b: [u64; 4]) -> Choice {
    limbs4_is_zero_ct([a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]])
}

#[inline]
fn add_mod_ct(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (sum, carry) = add4(a, b);
    let (sub, borrow) = sub4(sum, m);
    #[allow(clippy::cast_possible_truncation)]
    let take_sub = Choice::from_u8((carry as u8) | ((borrow as u8) ^ 1));
    select_limbs4(sum, sub, take_sub)
}

#[inline]
fn sub_mod_ct(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sub4(a, b);
    let (wrapped, _) = add4(diff, m);
    #[allow(clippy::cast_possible_truncation)]
    let take_wrap = Choice::from_u8(borrow as u8);
    select_limbs4(diff, wrapped, take_wrap)
}

#[inline]
const fn add_mod_const(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (sum, carry) = add4(a, b);
    let (sub, borrow) = sub4(sum, m);
    select_limbs4_const(sum, sub, carry | (borrow ^ 1))
}

#[inline]
const fn sub_mod_const(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sub4(a, b);
    let (wrapped, _) = add4(diff, m);
    select_limbs4_const(diff, wrapped, borrow)
}

/// Unrolled Solinas-Montgomery CIOS step for P-256 `p` (`-p^-1 mod 2^64 == 1`, `p[0..2] = 2^96 - 1`, `p[2] = 0`).
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]
const fn fp_cios_round(
    ai: u64,
    b: [u64; 4],
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
    t4: u64,
) -> (u64, u64, u64, u64, u64) {
    let a = ai as u128;
    let v0 = (t0 as u128).wrapping_add(a.wrapping_mul(b[0] as u128));
    let u0 = v0 as u64;
    let c0 = v0 >> 64;

    let v1 = (t1 as u128)
        .wrapping_add(a.wrapping_mul(b[1] as u128))
        .wrapping_add(c0);
    let r1 = v1 as u64;
    let c1 = v1 >> 64;

    let v2 = (t2 as u128)
        .wrapping_add(a.wrapping_mul(b[2] as u128))
        .wrapping_add(c1);
    let r2 = v2 as u64;
    let c2 = v2 >> 64;

    let v3 = (t3 as u128)
        .wrapping_add(a.wrapping_mul(b[3] as u128))
        .wrapping_add(c2);
    let r3 = v3 as u64;
    let c3 = v3 >> 64;

    let hi = (t4 as u128).wrapping_add(c3);
    let r4 = hi as u64;
    let top_carry = (hi >> 64) as u64;

    let u = u0 as u128;
    let w1 = (r1 as u128).wrapping_add(u << 32);
    let n0 = w1 as u64;
    let rc1 = w1 >> 64;

    let w2 = (r2 as u128).wrapping_add(rc1);
    let n1 = w2 as u64;
    let rc2 = w2 >> 64;

    let w3 = (r3 as u128)
        .wrapping_add(u.wrapping_mul(0xffff_ffff_0000_0001))
        .wrapping_add(rc2);
    let n2 = w3 as u64;
    let rc3 = w3 >> 64;

    let w4 = (r4 as u128).wrapping_add(rc3);
    let n3 = w4 as u64;
    let n4 = top_carry.wrapping_add((w4 >> 64) as u64);
    (n0, n1, n2, n3, n4)
}

#[inline]
const fn fp_mont_mul_raw(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let (t0, t1, t2, t3, t4) = fp_cios_round(a[0], b, 0, 0, 0, 0, 0);
    let (t0, t1, t2, t3, t4) = fp_cios_round(a[1], b, t0, t1, t2, t3, t4);
    let (t0, t1, t2, t3, t4) = fp_cios_round(a[2], b, t0, t1, t2, t3, t4);
    let (t0, t1, t2, t3, t4) = fp_cios_round(a[3], b, t0, t1, t2, t3, t4);
    ([t0, t1, t2, t3], t4)
}

#[inline]
fn fp_mont_mul_ct(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (res, t4) = fp_mont_mul_raw(a, b);
    let (sub, borrow) = sub4(res, P_MOD);
    #[allow(clippy::cast_possible_truncation)]
    let take_sub = Choice::from_u8(u64_nonzero_bit(t4) | ((borrow as u8) ^ 1));
    select_limbs4(res, sub, take_sub)
}

#[inline]
const fn fp_mont_mul_const(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (res, t4) = fp_mont_mul_raw(a, b);
    let (sub, borrow) = sub4(res, P_MOD);
    select_limbs4_const(res, sub, (u64_nonzero_bit(t4) as u64) | (borrow ^ 1))
}

/// Unrolled CIOS step for P-256 scalar modulus `n` (`n[2] = u64::MAX`).
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]
const fn fn_cios_round(
    ai: u64,
    b: [u64; 4],
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
    t4: u64,
) -> (u64, u64, u64, u64, u64) {
    let a = ai as u128;
    let v0 = (t0 as u128).wrapping_add(a.wrapping_mul(b[0] as u128));
    let u0 = v0 as u64;
    let c0 = v0 >> 64;

    let v1 = (t1 as u128)
        .wrapping_add(a.wrapping_mul(b[1] as u128))
        .wrapping_add(c0);
    let r1 = v1 as u64;
    let c1 = v1 >> 64;

    let v2 = (t2 as u128)
        .wrapping_add(a.wrapping_mul(b[2] as u128))
        .wrapping_add(c1);
    let r2 = v2 as u64;
    let c2 = v2 >> 64;

    let v3 = (t3 as u128)
        .wrapping_add(a.wrapping_mul(b[3] as u128))
        .wrapping_add(c2);
    let r3 = v3 as u64;
    let c3 = v3 >> 64;

    let hi = (t4 as u128).wrapping_add(c3);
    let r4 = hi as u64;
    let top_carry = (hi >> 64) as u64;

    let u = u0.wrapping_mul(N_INV64) as u128;
    let rc0 = ((u0 as u128).wrapping_add(u.wrapping_mul(N_MOD[0] as u128))) >> 64;

    let w1 = (r1 as u128)
        .wrapping_add(u.wrapping_mul(N_MOD[1] as u128))
        .wrapping_add(rc0);
    let n0 = w1 as u64;
    let rc1 = w1 >> 64;

    let w2 = (r2 as u128)
        .wrapping_add(u.wrapping_mul(N_MOD[2] as u128))
        .wrapping_add(rc1);
    let n1 = w2 as u64;
    let rc2 = w2 >> 64;

    let w3 = (r3 as u128)
        .wrapping_add(u.wrapping_mul(N_MOD[3] as u128))
        .wrapping_add(rc2);
    let n2 = w3 as u64;
    let rc3 = w3 >> 64;

    let w4 = (r4 as u128).wrapping_add(rc3);
    let n3 = w4 as u64;
    let n4 = top_carry.wrapping_add((w4 >> 64) as u64);
    (n0, n1, n2, n3, n4)
}

#[inline]
fn fn_mont_mul_ct(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (t0, t1, t2, t3, t4) = fn_cios_round(a[0], b, 0, 0, 0, 0, 0);
    let (t0, t1, t2, t3, t4) = fn_cios_round(a[1], b, t0, t1, t2, t3, t4);
    let (t0, t1, t2, t3, t4) = fn_cios_round(a[2], b, t0, t1, t2, t3, t4);
    let (t0, t1, t2, t3, t4) = fn_cios_round(a[3], b, t0, t1, t2, t3, t4);
    let res = [t0, t1, t2, t3];
    let (sub, borrow) = sub4(res, N_MOD);
    #[allow(clippy::cast_possible_truncation)]
    let take_sub = Choice::from_u8(u64_nonzero_bit(t4) | ((borrow as u8) ^ 1));
    select_limbs4(res, sub, take_sub)
}

/// 4-bit windowed exponentiation with a PUBLIC compile-time exponent (`P_MINUS_2` or `N_MINUS_2`).
///
/// Control flow depends strictly on `public_exp` (never on `base`), so execution is 100% constant-time
/// with respect to `base`.
#[inline]
#[allow(clippy::indexing_slicing)]
fn mont_pow_public_exp_ct(
    base: [u64; 4],
    public_exp: [u64; 4],
    r_one: [u64; 4],
    mul_fn: fn([u64; 4], [u64; 4]) -> [u64; 4],
) -> [u64; 4] {
    let mut tbl = [r_one; 16];
    tbl[1] = base;
    let mut k = 2usize;

    while k < 16 {
        tbl[k] = if (k & 1) == 0 {
            let half = tbl[k >> 1];
            mul_fn(half, half)
        } else {
            mul_fn(tbl[k - 1], base)
        };

        k += 1;
    }

    let mut acc = r_one;
    let mut started = false;
    let mut limb_idx = 4usize;

    while limb_idx > 0 {
        limb_idx -= 1;
        let word = public_exp[limb_idx];
        let mut shift = 64u32;

        while shift > 0 {
            shift -= 4;
            if started {
                acc = mul_fn(acc, acc);
                acc = mul_fn(acc, acc);
                acc = mul_fn(acc, acc);
                acc = mul_fn(acc, acc);
            }

            let w = ((word >> shift) & 0xF) as usize;
            if w != 0 {
                acc = if started { mul_fn(acc, tbl[w]) } else { tbl[w] };
                started = true;
            }
        }
    }

    tbl.zeroize();
    acc
}

#[allow(clippy::indexing_slicing)]
const fn fp_pow_const(base: [u64; 4], exp: [u64; 4]) -> [u64; 4] {
    let mut acc = P_R;
    let mut limb_idx = 4usize;
    while limb_idx > 0 {
        limb_idx -= 1;
        let word = exp[limb_idx];
        let mut bit = 64u32;

        while bit > 0 {
            bit -= 1;
            acc = fp_mont_mul_const(acc, acc);
            if ((word >> bit) & 1) != 0 {
                acc = fp_mont_mul_const(acc, base);
            }
        }
    }

    acc
}

// =============================================================================
// Field GF(p) in Montgomery Representation
// =============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp([u64; 4]);

impl Zeroize for Fp {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Fp {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self(P_R);
    const B: Self = Self(P_B_MONT);

    #[inline]
    fn from_u256(u: U256) -> Option<Self> {
        let (_, borrow) = sub4(u.0, P_MOD);
        if borrow == 0 {
            return None;
        }

        Some(Self(fp_mont_mul_ct(u.0, P_R2)))
    }

    #[inline]
    fn from_be_bytes(bytes: &[u8; 32]) -> Option<Self> {
        Self::from_u256(U256::from_be_bytes(*bytes))
    }

    #[inline]
    fn to_u256_ct(self) -> U256 {
        U256(fp_mont_mul_ct(self.0, [1, 0, 0, 0]))
    }

    #[inline]
    fn to_be_bytes(self) -> [u8; 32] {
        self.to_u256_ct().to_be_bytes()
    }

    #[inline]
    fn is_zero_ct(self) -> Choice {
        limbs4_is_zero_ct(self.0)
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(add_mod_ct(self.0, rhs.0, P_MOD))
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(sub_mod_ct(self.0, rhs.0, P_MOD))
    }

    #[inline]
    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(fp_mont_mul_ct(self.0, rhs.0))
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    #[inline]
    fn invert_ct(self) -> Self {
        Self(mont_pow_public_exp_ct(
            self.0,
            P_MINUS_2,
            P_R,
            fp_mont_mul_ct,
        ))
    }

    #[inline]
    const fn add_const(self, rhs: Self) -> Self {
        Self(add_mod_const(self.0, rhs.0, P_MOD))
    }

    #[inline]
    const fn sub_const(self, rhs: Self) -> Self {
        Self(sub_mod_const(self.0, rhs.0, P_MOD))
    }

    #[inline]
    const fn mul_const(self, rhs: Self) -> Self {
        Self(fp_mont_mul_const(self.0, rhs.0))
    }

    #[inline]
    const fn square_const(self) -> Self {
        self.mul_const(self)
    }

    #[inline]
    const fn invert_const(self) -> Self {
        Self(fp_pow_const(self.0, P_MINUS_2))
    }

    /// Square root in `GF(p)`: since `p == 3 (mod 4)`, `sqrt(a) = a^((p + 1) / 4)`.
    fn sqrt(self) -> Option<Self> {
        const P_PLUS_1_DIV_4: [u64; 4] = [
            0x0000_0000_0000_0000,
            0x0000_0000_4000_0000,
            0x4000_0000_0000_0000,
            0x3fff_ffff_c000_0000,
        ];

        let root = Self(mont_pow_public_exp_ct(
            self.0,
            P_PLUS_1_DIV_4,
            P_R,
            fp_mont_mul_ct,
        ));

        if root.square() == self {
            Some(root)
        } else {
            None
        }
    }
}

// =============================================================================
// Scalar GF(n) in Montgomery Representation
// =============================================================================

#[derive(Clone, Copy)]
struct Fn256([u64; 4]);

impl Zeroize for Fn256 {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Fn256 {
    #[inline]
    fn from_nonzero_u256(u: U256) -> Option<Self> {
        if u.is_zero() {
            return None;
        }

        let (_, borrow) = sub4(u.0, N_MOD);
        if borrow == 0 {
            return None;
        }

        Some(Self(fn_mont_mul_ct(u.0, N_R2)))
    }

    /// Parses `bytes` in strict constant time, returning `(Choice /* 1 <= k < n */, Fn256)`.
    #[inline]
    fn from_be_bytes_nonzero_ct(bytes: &[u8; 32]) -> (Choice, Self) {
        let limbs = U256::from_be_bytes(*bytes).0;
        let is_zero = limbs4_is_zero_ct(limbs);
        let (_, borrow) = sub4(limbs, N_MOD);
        #[allow(clippy::cast_possible_truncation)]
        let lt_n = Choice::from_u8(borrow as u8);
        let valid = (!is_zero) & lt_n;
        let safe_limbs = select_limbs4([1, 0, 0, 0], limbs, valid);
        (valid, Self(fn_mont_mul_ct(safe_limbs, N_R2)))
    }

    #[inline]
    fn from_u256_reduced_ct(u: U256) -> Self {
        let (sub, borrow) = sub4(u.0, N_MOD);
        #[allow(clippy::cast_possible_truncation)]
        let take_sub = Choice::from_u8((borrow as u8) ^ 1);
        let reduced = select_limbs4(u.0, sub, take_sub);
        Self(fn_mont_mul_ct(reduced, N_R2))
    }

    #[inline]
    fn to_u256_ct(self) -> U256 {
        U256(fn_mont_mul_ct(self.0, [1, 0, 0, 0]))
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(add_mod_ct(self.0, rhs.0, N_MOD))
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(fn_mont_mul_ct(self.0, rhs.0))
    }

    #[inline]
    fn invert_ct(self) -> Self {
        Self(mont_pow_public_exp_ct(
            self.0,
            N_MINUS_2,
            N_R,
            fn_mont_mul_ct,
        ))
    }
}

// =============================================================================
// Complete Projective & Mixed Affine P-256 Arithmetic + Precomputed Basepoint Table
// =============================================================================

#[derive(Clone, Copy)]
struct AffinePoint {
    x: Fp,
    y: Fp,
}

impl AffinePoint {
    #[inline]
    fn select_ct(a: &Self, b: &Self, choice: Choice) -> Self {
        let m = choice.mask_u64();
        Self {
            x: Fp([
                a.x.0[0] ^ ((a.x.0[0] ^ b.x.0[0]) & m),
                a.x.0[1] ^ ((a.x.0[1] ^ b.x.0[1]) & m),
                a.x.0[2] ^ ((a.x.0[2] ^ b.x.0[2]) & m),
                a.x.0[3] ^ ((a.x.0[3] ^ b.x.0[3]) & m),
            ]),
            y: Fp([
                a.y.0[0] ^ ((a.y.0[0] ^ b.y.0[0]) & m),
                a.y.0[1] ^ ((a.y.0[1] ^ b.y.0[1]) & m),
                a.y.0[2] ^ ((a.y.0[2] ^ b.y.0[2]) & m),
                a.y.0[3] ^ ((a.y.0[3] ^ b.y.0[3]) & m),
            ]),
        }
    }
}

#[derive(Clone, Copy)]
struct ProjectivePoint {
    x: Fp,
    y: Fp,
    z: Fp,
}

impl Zeroize for ProjectivePoint {
    #[inline]
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl ProjectivePoint {
    const IDENTITY: Self = Self {
        x: Fp::ZERO,
        y: Fp::ONE,
        z: Fp::ZERO,
    };

    const GENERATOR: Self = Self {
        x: Fp(P_GX_MONT),
        y: Fp(P_GY_MONT),
        z: Fp::ONE,
    };

    #[inline]
    fn select_ct(a: &Self, b: &Self, choice: Choice) -> Self {
        let m = choice.mask_u64();
        Self {
            x: Fp([
                a.x.0[0] ^ ((a.x.0[0] ^ b.x.0[0]) & m),
                a.x.0[1] ^ ((a.x.0[1] ^ b.x.0[1]) & m),
                a.x.0[2] ^ ((a.x.0[2] ^ b.x.0[2]) & m),
                a.x.0[3] ^ ((a.x.0[3] ^ b.x.0[3]) & m),
            ]),
            y: Fp([
                a.y.0[0] ^ ((a.y.0[0] ^ b.y.0[0]) & m),
                a.y.0[1] ^ ((a.y.0[1] ^ b.y.0[1]) & m),
                a.y.0[2] ^ ((a.y.0[2] ^ b.y.0[2]) & m),
                a.y.0[3] ^ ((a.y.0[3] ^ b.y.0[3]) & m),
            ]),
            z: Fp([
                a.z.0[0] ^ ((a.z.0[0] ^ b.z.0[0]) & m),
                a.z.0[1] ^ ((a.z.0[1] ^ b.z.0[1]) & m),
                a.z.0[2] ^ ((a.z.0[2] ^ b.z.0[2]) & m),
                a.z.0[3] ^ ((a.z.0[3] ^ b.z.0[3]) & m),
            ]),
        }
    }

    /// Complete prime-order addition for `a = -3` (Renes–Costello–Batina 2015 Alg. 4).
    #[allow(clippy::many_single_char_names)]
    fn add(&self, rhs: &Self) -> Self {
        let t0 = self.x.mul(rhs.x);
        let t1 = self.y.mul(rhs.y);
        let t2 = self.z.mul(rhs.z);

        let mut t3 = self.x.add(self.y);
        let mut t4 = rhs.x.add(rhs.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);

        t4 = self.y.add(self.z);
        let mut x3 = rhs.y.add(rhs.z);
        t4 = t4.mul(x3);
        x3 = t1.add(t2);
        t4 = t4.sub(x3);

        x3 = self.x.add(self.z);
        let mut y3 = rhs.x.add(rhs.z);
        x3 = x3.mul(y3);
        y3 = t0.add(t2);
        y3 = x3.sub(y3);

        let mut z3 = Fp::B.mul(t2);
        x3 = y3.sub(z3);
        z3 = x3.add(x3);
        x3 = x3.add(z3);
        z3 = t1.sub(x3);
        x3 = t1.add(x3);

        y3 = Fp::B.mul(y3);
        let mut t1 = t2.add(t2);
        let mut t2 = t1.add(t2);
        y3 = y3.sub(t2);
        y3 = y3.sub(t0);
        t1 = y3.add(y3);
        y3 = t1.add(y3);

        t1 = t0.add(t0);
        let mut t0 = t1.add(t0);
        t0 = t0.sub(t2);

        t1 = t4.mul(y3);
        t2 = t0.mul(y3);
        y3 = x3.mul(z3);
        y3 = y3.add(t2);
        x3 = t3.mul(x3);
        x3 = x3.sub(t1);
        z3 = t4.mul(z3);
        t1 = t3.mul(t0);
        z3 = z3.add(t1);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete prime-order mixed projective + non-identity affine (`Z2 = 1`) addition
    /// (Renes–Costello–Batina 2015 Alg. 5).
    #[allow(clippy::many_single_char_names)]
    fn add_mixed(&self, rhs: &AffinePoint) -> Self {
        let t0 = self.x.mul(rhs.x);
        let t1 = self.y.mul(rhs.y);
        let t2 = self.z;

        let mut t3 = self.x.add(self.y);
        let mut t4 = rhs.x.add(rhs.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);

        t4 = rhs.y.mul(self.z).add(self.y);
        let mut y3 = rhs.x.mul(self.z).add(self.x);

        let mut z3 = Fp::B.mul(t2);
        let mut x3 = y3.sub(z3);
        z3 = x3.add(x3);
        x3 = x3.add(z3);
        z3 = t1.sub(x3);
        x3 = t1.add(x3);

        y3 = Fp::B.mul(y3);
        let mut t1 = t2.add(t2);
        let mut t2 = t1.add(t2);
        y3 = y3.sub(t2);
        y3 = y3.sub(t0);
        t1 = y3.add(y3);
        y3 = t1.add(y3);

        t1 = t0.add(t0);
        let mut t0 = t1.add(t0);
        t0 = t0.sub(t2);

        t1 = t4.mul(y3);
        t2 = t0.mul(y3);
        y3 = x3.mul(z3);
        y3 = y3.add(t2);
        x3 = t3.mul(x3);
        x3 = x3.sub(t1);
        z3 = t4.mul(z3);
        t1 = t3.mul(t0);
        z3 = z3.add(t1);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete prime-order doubling for `a = -3` (Renes–Costello–Batina 2015 Alg. 6).
    #[allow(clippy::many_single_char_names)]
    fn double(&self) -> Self {
        let t0 = self.x.square();
        let t1 = self.y.square();
        let t2 = self.z.square();

        let xy = self.x.mul(self.y);
        let t3 = xy.add(xy);
        let xz = self.x.mul(self.z);
        let xz2 = xz.add(xz);

        let b_t2 = Fp::B.mul(t2);
        let m = xz2.sub(b_t2);
        let m3 = m.add(m).add(m);
        let z3_a = t1.sub(m3);
        let x3_a = t1.add(m3);

        let b_xz2 = Fp::B.mul(xz2);
        let t2_3 = t2.add(t2).add(t2);
        let y3_tmp = b_xz2.sub(t2_3).sub(t0);
        let y3_b = y3_tmp.add(y3_tmp).add(y3_tmp);

        let t0_3 = t0.add(t0).add(t0);
        let t0_b = t0_3.sub(t2_3);

        let yz = self.y.mul(self.z);
        let t4 = yz.add(yz);

        let x_out = t3.mul(x3_a).sub(t4.mul(y3_b));
        let y_out = x3_a.mul(z3_a).add(t0_b.mul(y3_b));
        let yt4 = t1.mul(t4);
        let z2 = yt4.add(yt4);
        let z_out = z2.add(z2);

        Self {
            x: x_out,
            y: y_out,
            z: z_out,
        }
    }

    #[allow(clippy::many_single_char_names)]
    const fn add_const(&self, rhs: &Self) -> Self {
        let t0 = self.x.mul_const(rhs.x);
        let t1 = self.y.mul_const(rhs.y);
        let t2 = self.z.mul_const(rhs.z);

        let mut t3 = self.x.add_const(self.y);
        let mut t4 = rhs.x.add_const(rhs.y);
        t3 = t3.mul_const(t4);
        t4 = t0.add_const(t1);
        t3 = t3.sub_const(t4);

        t4 = self.y.add_const(self.z);
        let mut x3 = rhs.y.add_const(rhs.z);
        t4 = t4.mul_const(x3);
        x3 = t1.add_const(t2);
        t4 = t4.sub_const(x3);

        x3 = self.x.add_const(self.z);
        let mut y3 = rhs.x.add_const(rhs.z);
        x3 = x3.mul_const(y3);
        y3 = t0.add_const(t2);
        y3 = x3.sub_const(y3);

        let mut z3 = Fp::B.mul_const(t2);
        x3 = y3.sub_const(z3);
        z3 = x3.add_const(x3);
        x3 = x3.add_const(z3);
        z3 = t1.sub_const(x3);
        x3 = t1.add_const(x3);

        y3 = Fp::B.mul_const(y3);
        let mut t1 = t2.add_const(t2);
        let mut t2 = t1.add_const(t2);
        y3 = y3.sub_const(t2);
        y3 = y3.sub_const(t0);
        t1 = y3.add_const(y3);
        y3 = t1.add_const(y3);

        t1 = t0.add_const(t0);
        let mut t0 = t1.add_const(t0);
        t0 = t0.sub_const(t2);

        t1 = t4.mul_const(y3);
        t2 = t0.mul_const(y3);
        y3 = x3.mul_const(z3);
        y3 = y3.add_const(t2);
        x3 = t3.mul_const(x3);
        x3 = x3.sub_const(t1);
        z3 = t4.mul_const(z3);
        t1 = t3.mul_const(t0);
        z3 = z3.add_const(t1);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    #[allow(clippy::many_single_char_names)]
    const fn double_const(&self) -> Self {
        let t0 = self.x.square_const();
        let t1 = self.y.square_const();
        let t2 = self.z.square_const();

        let xy = self.x.mul_const(self.y);
        let t3 = xy.add_const(xy);
        let xz = self.x.mul_const(self.z);
        let xz2 = xz.add_const(xz);

        let b_t2 = Fp::B.mul_const(t2);
        let m = xz2.sub_const(b_t2);
        let m3 = m.add_const(m).add_const(m);
        let z3_a = t1.sub_const(m3);
        let x3_a = t1.add_const(m3);

        let b_xz2 = Fp::B.mul_const(xz2);
        let t2_3 = t2.add_const(t2).add_const(t2);
        let y3_tmp = b_xz2.sub_const(t2_3).sub_const(t0);
        let y3_b = y3_tmp.add_const(y3_tmp).add_const(y3_tmp);

        let t0_3 = t0.add_const(t0).add_const(t0);
        let t0_b = t0_3.sub_const(t2_3);

        let yz = self.y.mul_const(self.z);
        let t4 = yz.add_const(yz);

        let x_out = t3.mul_const(x3_a).sub_const(t4.mul_const(y3_b));
        let y_out = x3_a.mul_const(z3_a).add_const(t0_b.mul_const(y3_b));
        let yt4 = t1.mul_const(t4);
        let z2 = yt4.add_const(yt4);
        let z_out = z2.add_const(z2);

        Self {
            x: x_out,
            y: y_out,
            z: z_out,
        }
    }

    /// Constant-time basepoint multiplication `[k]G` using `G_PRECOMP` (`8 x 32`-bit groups: `28` doublings + `64` mixed adds).
    #[cfg(not(miri))]
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    fn mul_base_ct(scalar_limbs: [u64; 4]) -> Self {
        let mut acc = Self::IDENTITY;
        let mut step = 8u32;
        while step > 0 {
            step -= 1;
            if step < 7 {
                acc = acc.double().double().double().double();
            }

            let mut g = 0usize;
            while g < 8 {
                let limb = g >> 1;
                let shift = ((g & 1) as u32) * 32 + step * 4;
                let w = ((scalar_limbs[limb] >> shift) & 0xF) as u8;
                let row = &G_PRECOMP[g];
                let mut selected = row[0];
                let mut j = 1u8;

                while j <= 15 {
                    let eq = Choice::from_u8((u16::from(w ^ j).wrapping_sub(1) >> 15) as u8);
                    selected = AffinePoint::select_ct(&selected, &row[usize::from(j - 1)], eq);
                    j += 1;
                }

                let added = acc.add_mixed(&selected);
                let nz = Choice::from_u8((u16::from(w).wrapping_neg() >> 15) as u8);
                acc = Self::select_ct(&acc, &added, nz);
                g += 1;
            }
        }

        acc
    }

    #[cfg(miri)]
    fn mul_base_ct(scalar_limbs: [u64; 4]) -> Self {
        Self::mul_ct(&Self::GENERATOR, scalar_limbs)
    }

    /// Constant-time variable-base scalar multiplication `[k]P` (64 4-bit windows scanned completely).
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    fn mul_ct(point: &Self, scalar_limbs: [u64; 4]) -> Self {
        let mut tbl = [Self::IDENTITY; 16];
        tbl[1] = *point;
        let mut i = 2usize;

        while i < 16 {
            tbl[i] = if (i & 1) == 0 {
                tbl[i >> 1].double()
            } else {
                tbl[i - 1].add(point)
            };

            i += 1;
        }

        let mut acc = Self::IDENTITY;
        let mut limb_idx = 4usize;
        while limb_idx > 0 {
            limb_idx -= 1;
            let word = scalar_limbs[limb_idx];
            let mut shift = 64u32;

            while shift > 0 {
                shift -= 4;
                if !(limb_idx == 3 && shift == 60) {
                    acc = acc.double().double().double().double();
                }

                let w = ((word >> shift) & 0xF) as u8;
                let mut selected = tbl[0];
                let mut j = 1u8;

                while j < 16 {
                    let eq = Choice::from_u8((u16::from(w ^ j).wrapping_sub(1) >> 15) as u8);
                    selected = Self::select_ct(&selected, &tbl[usize::from(j)], eq);
                    j += 1;
                }

                acc = acc.add(&selected);
            }
        }

        tbl.zeroize();
        acc
    }

    /// Public-input fused `[u_1]G + [u_2]Q` using `G_PRECOMP` (zero extra doublings for `[u_1]G`)
    /// + 4-bit window on `Q`.
    #[cfg(not(miri))]
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    fn double_scalar_mul_vartime(u1: [u64; 4], u2: [u64; 4], q: &Self) -> Self {
        let mut q_tbl = [Self::IDENTITY; 16];
        q_tbl[1] = *q;
        let mut i = 2usize;

        while i < 16 {
            q_tbl[i] = if (i & 1) == 0 {
                q_tbl[i >> 1].double()
            } else {
                q_tbl[i - 1].add(q)
            };

            i += 1;
        }

        let mut acc = Self::IDENTITY;
        let mut started = false;
        let mut step = 64u32;

        while step > 0 {
            step -= 1;
            if started {
                acc = acc.double().double().double().double();
            }

            let u2_limb = (step >> 4) as usize;
            let u2_shift = (step & 15) * 4;
            let w_q = ((u2[u2_limb] >> u2_shift) & 0xF) as usize;

            if w_q != 0 {
                acc = if started {
                    acc.add(&q_tbl[w_q])
                } else {
                    started = true;
                    q_tbl[w_q]
                };
            }

            if step < 8 {
                let mut g = 0usize;
                while g < 8 {
                    let limb = g >> 1;
                    let shift = ((g & 1) as u32) * 32 + step * 4;
                    let w_g = ((u1[limb] >> shift) & 0xF) as usize;

                    if w_g != 0 {
                        let aff = &G_PRECOMP[g][w_g - 1];
                        acc = if started {
                            acc.add_mixed(aff)
                        } else {
                            started = true;
                            Self {
                                x: aff.x,
                                y: aff.y,
                                z: Fp::ONE,
                            }
                        };
                    }

                    g += 1;
                }
            }
        }

        acc
    }

    #[cfg(miri)]
    fn double_scalar_mul_vartime(u1: [u64; 4], u2: [u64; 4], q: &Self) -> Self {
        let g1 = Self::GENERATOR;
        let g2 = g1.double();
        let g3 = g2.add(&g1);
        let q1 = *q;
        let q2 = q1.double();
        let q3 = q2.add(&q1);

        let table = [
            Self::IDENTITY,
            q1,
            q2,
            q3,
            g1,
            g1.add(&q1),
            g1.add(&q2),
            g1.add(&q3),
            g2,
            g2.add(&q1),
            g2.add(&q2),
            g2.add(&q3),
            g3,
            g3.add(&q1),
            g3.add(&q2),
            g3.add(&q3),
        ];

        let mut acc = Self::IDENTITY;
        let mut started = false;
        let mut step = 128u32;

        while step > 0 {
            step -= 1;
            if started {
                acc = acc.double().double();
            }

            let limb = (step >> 5) as usize;
            let shift = (step & 31) * 2;
            let w1 = ((u1[limb] >> shift) & 3) as usize;
            let w2 = ((u2[limb] >> shift) & 3) as usize;
            let idx = (w1 << 2) | w2;

            if idx != 0
                && let Some(entry) = table.get(idx)
            {
                acc = if started { acc.add(entry) } else { *entry };
                started = true;
            }
        }

        acc
    }

    #[inline]
    fn to_affine_ct(self) -> (Choice, Fp, Fp) {
        let is_inf = self.z.is_zero_ct();
        let z_inv = self.z.invert_ct();
        (!is_inf, self.x.mul(z_inv), self.y.mul(z_inv))
    }
}

/// Builds `G_PRECOMP[g][w - 1] = [w * 2^(32*g)] G` (`g in 0..8`, `w in 1..=15`, `120` affine points = `7.5 KiB`)
/// at compile time using Montgomery's batch inversion (`1` inversion + `360` multiplies).
#[cfg(not(miri))]
#[allow(clippy::indexing_slicing)]
const fn build_g_precomp() -> [[AffinePoint; 15]; 8] {
    let mut proj = [ProjectivePoint::IDENTITY; 120];
    let mut base = ProjectivePoint::GENERATOR;
    let mut g = 0usize;

    while g < 8 {
        proj[g * 15] = base;
        proj[g * 15 + 1] = base.double_const();
        let mut w = 2usize;

        while w < 15 {
            proj[g * 15 + w] = proj[g * 15 + w - 1].add_const(&base);
            w += 1;
        }

        if g < 7 {
            let mut d = 0usize;
            while d < 32 {
                base = base.double_const();
                d += 1;
            }
        }

        g += 1;
    }

    let mut z_prod = [Fp::ONE; 120];
    z_prod[0] = proj[0].z;
    let mut i = 1usize;

    while i < 120 {
        z_prod[i] = z_prod[i - 1].mul_const(proj[i].z);
        i += 1;
    }

    let mut inv = z_prod[119].invert_const();
    let mut out = [[AffinePoint {
        x: Fp::ZERO,
        y: Fp::ZERO,
    }; 15]; 8];

    let mut idx = 119usize;
    while idx > 0 {
        let z_inv = inv.mul_const(z_prod[idx - 1]);
        inv = inv.mul_const(proj[idx].z);
        out[idx / 15][idx % 15] = AffinePoint {
            x: proj[idx].x.mul_const(z_inv),
            y: proj[idx].y.mul_const(z_inv),
        };

        idx -= 1;
    }

    out[0][0] = AffinePoint {
        x: proj[0].x.mul_const(inv),
        y: proj[0].y.mul_const(inv),
    };

    out
}

#[cfg(not(miri))]
static G_PRECOMP: [[AffinePoint; 15]; 8] = build_g_precomp();

#[cfg(not(miri))]
const _: () = {
    assert!(is_on_curve_const(G_PRECOMP[0][0].x, G_PRECOMP[0][0].y));
    assert!(is_on_curve_const(G_PRECOMP[7][14].x, G_PRECOMP[7][14].y));
};

// =============================================================================
// ECDSA-P256 Signature, Signing Key, and Verifying Key
// =============================================================================

/// Validated ECDSA-P256 signature (`1 <= r < n`, `1 <= s < n`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EcdsaP256Signature {
    rs: [u8; 64],
}

impl fmt::Debug for EcdsaP256Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256Signature").finish_non_exhaustive()
    }
}

impl EcdsaP256Signature {
    /// Maximum ASN.1 DER `Ecdsa-Sig-Value` byte length for P-256 (`SEQUENCE` + two 33-byte `INTEGER`s).
    pub const MAX_DER_LEN: usize = 72;

    /// Parses and range-validates (`1 <= r, s < n`) a fixed 64-byte `(r || s)` signature.
    pub fn from_fixed_bytes(bytes: &[u8; 64]) -> Result<Self, EcdsaP256Error> {
        let mut rb = [0u8; 32];
        let mut sb = [0u8; 32];
        rb.copy_from_slice(&bytes[..32]);
        sb.copy_from_slice(&bytes[32..64]);
        let _ = Fn256::from_nonzero_u256(U256::from_be_bytes(rb))
            .ok_or(EcdsaP256Error::InvalidSignature)?;
        let _ = Fn256::from_nonzero_u256(U256::from_be_bytes(sb))
            .ok_or(EcdsaP256Error::InvalidSignature)?;
        Ok(Self { rs: *bytes })
    }

    /// Parses a strict ASN.1 DER `Ecdsa-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`).
    pub fn from_der(der_sig: &[u8]) -> Result<Self, EcdsaP256Error> {
        let mut reader = DerReader::new(der_sig);
        let (r_slice, s_slice) = reader
            .read_sequence(|seq| {
                let r = seq.read_positive_integer()?;
                let s = seq.read_positive_integer()?;
                Ok((r, s))
            })
            .map_err(EcdsaP256Error::Der)?;
        reader.finish().map_err(EcdsaP256Error::Der)?;

        if r_slice.len() > 32 || s_slice.len() > 32 {
            return Err(EcdsaP256Error::InvalidSignature);
        }

        let mut rs = [0u8; 64];
        if let Some(dst) = rs.get_mut(32 - r_slice.len()..32) {
            dst.copy_from_slice(r_slice);
        }

        if let Some(dst) = rs.get_mut(64 - s_slice.len()..64) {
            dst.copy_from_slice(s_slice);
        }

        Self::from_fixed_bytes(&rs)
    }

    /// Returns the fixed-width 64-byte big-endian `(r || s)` representation.
    #[must_use]
    #[inline]
    pub const fn to_fixed_bytes(&self) -> [u8; 64] {
        self.rs
    }

    /// Encodes this signature as canonical ASN.1 DER `Ecdsa-Sig-Value` into `out`.
    pub fn write_der(&self, out: &mut ByteBuf<'_>) -> Result<usize, DerError> {
        let mut body_raw = [MaybeUninit::<u8>::uninit(); 70];
        let mut body = ByteBuf::from_uninit_slice(&mut body_raw);
        write_der_positive_integer(&mut body, &self.rs[..32])?;
        write_der_positive_integer(&mut body, &self.rs[32..64])?;
        let start = out.len();
        write_der_tlv(out, tag::SEQUENCE, body.as_bytes())?;
        let _ = der_tlv_size;
        Ok(out.len().saturating_sub(start))
    }

    /// Returns `(der_array, der_len)` on the stack with zero allocation.
    #[must_use]
    pub fn to_der_bytes(&self) -> ([u8; Self::MAX_DER_LEN], usize) {
        let mut raw = [MaybeUninit::<u8>::uninit(); Self::MAX_DER_LEN];
        let mut bb = ByteBuf::from_uninit_slice(&mut raw);
        let len = self.write_der(&mut bb).unwrap_or(0);
        let mut out = [0u8; Self::MAX_DER_LEN];
        if let Some(dst) = out.get_mut(..len) {
            dst.copy_from_slice(bb.as_bytes());
        }

        (out, len)
    }
}

/// Branchless single-candidate ECDSA-P256 evaluation `(d, z, k_bytes) -> (valid, r || s)`.
fn try_sign_candidate_ct(d: Fn256, z: Fn256, k_bytes: &[u8; 32]) -> (Choice, [u8; 64]) {
    let (k_valid, mut k) = Fn256::from_be_bytes_nonzero_ct(k_bytes);
    let mut k_limbs = k.to_u256_ct().0;
    let mut r_pt = ProjectivePoint::mul_base_ct(k_limbs);
    k_limbs.zeroize();

    let (not_inf, mut x_aff, mut y_aff) = r_pt.to_affine_ct();
    r_pt.zeroize();
    y_aff.zeroize();

    let mut x_u256 = x_aff.to_u256_ct();
    x_aff.zeroize();
    let r_fn = Fn256::from_u256_reduced_ct(x_u256);
    x_u256.0.zeroize();

    let r_u256 = r_fn.to_u256_ct();
    let r_nonzero = !limbs4_is_zero_ct(r_u256.0);

    let mut k_inv = k.invert_ct();
    k.zeroize();
    let mut rd = r_fn.mul(d);
    let mut e_plus_rd = z.add(rd);
    rd.zeroize();
    let mut s_fn = k_inv.mul(e_plus_rd);
    k_inv.zeroize();
    e_plus_rd.zeroize();

    let mut s_u256 = s_fn.to_u256_ct();
    s_fn.zeroize();
    let s_nonzero = !limbs4_is_zero_ct(s_u256.0);

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r_u256.to_be_bytes());
    out[32..64].copy_from_slice(&s_u256.to_be_bytes());
    s_u256.0.zeroize();

    (k_valid & not_inf & r_nonzero & s_nonzero, out)
}

/// Branchless Valgrind `ctgrind` audit entry point for ECDSA-P256 candidate signing.
#[doc(hidden)]
#[inline(never)]
pub fn __audit_p256_sign_ct(
    sk_bytes: &[u8; 32],
    digest: &[u8; 32],
    k_bytes: &[u8; 32],
) -> (Choice, [u8; 64]) {
    let (sk_ok, mut d) = Fn256::from_be_bytes_nonzero_ct(sk_bytes);
    let z = Fn256::from_u256_reduced_ct(U256::from_be_bytes(*digest));
    let (cand_ok, sig) = try_sign_candidate_ct(d, z, k_bytes);
    d.zeroize();
    (sk_ok & cand_ok, sig)
}

/// Constant-time NIST P-256 ECDSA signing (private) key, automatically zeroized on [`Drop`].
pub struct EcdsaP256SigningKey {
    scalar_be: Secret<[u8; 32]>,
    scalar_fn: Fn256,
    verifying: EcdsaP256VerifyingKey,
}

impl fmt::Debug for EcdsaP256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256SigningKey")
            .field("scalar", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for EcdsaP256SigningKey {
    #[inline]
    fn zeroize(&mut self) {
        self.scalar_be.zeroize();
        self.scalar_fn.zeroize();
    }
}

impl Drop for EcdsaP256SigningKey {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl EcdsaP256SigningKey {
    /// Generates a uniform random P-256 signing key (`1 <= d < n`) from `rng`.
    #[must_use]
    pub fn generate(rng: &mut SecureRng) -> Self {
        let mut raw = [0u8; 32];
        loop {
            rng.fill_bytes(&mut raw);
            if let Ok(sk) = Self::from_bytes(&raw) {
                raw.zeroize();
                return sk;
            }
        }
    }

    /// Constructs a signing key from a 32-byte big-endian scalar `1 <= d < n` in constant time.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, EcdsaP256Error> {
        let _dit = crate::dit::DitGuard::enter();
        let (valid, mut d_fn) = Fn256::from_be_bytes_nonzero_ct(bytes);
        if !valid.to_bool() {
            d_fn.zeroize();
            return Err(EcdsaP256Error::InvalidPrivateKey);
        }

        let mut d_limbs = d_fn.to_u256_ct().0;
        let pub_pt = ProjectivePoint::mul_base_ct(d_limbs);
        d_limbs.zeroize();

        Ok(Self {
            scalar_be: Secret::new(*bytes),
            scalar_fn: d_fn,
            verifying: EcdsaP256VerifyingKey { point: pub_pt },
        })
    }

    /// Returns a [`Secret`]-wrapped copy of the 32-byte big-endian private scalar.
    #[must_use]
    #[inline]
    pub const fn to_bytes(&self) -> Secret<[u8; 32]> {
        Secret::new(*self.scalar_be.expose_secret())
    }

    /// Returns the public [`EcdsaP256VerifyingKey`] corresponding to this signing key.
    #[must_use]
    #[inline]
    pub const fn verifying_key(&self) -> &EcdsaP256VerifyingKey {
        &self.verifying
    }

    /// Signs `message` (hashed with SHA-256) using hedged RFC 6979 (`HMAC-SHA256` + 32B `rng` entropy).
    #[must_use]
    pub fn sign(&self, message: &[u8], rng: &mut SecureRng) -> EcdsaP256Signature {
        let digest = sha256(message);
        self.sign_prehash(&digest, rng)
    }

    /// Signs a pre-computed 32-byte SHA-256 `digest` using hedged RFC 6979 (`HMAC-SHA256` + 32B `rng`).
    #[must_use]
    pub fn sign_prehash(&self, digest: &[u8; 32], rng: &mut SecureRng) -> EcdsaP256Signature {
        let mut hedge = [0u8; 32];
        rng.fill_bytes(&mut hedge);
        let sig = self.sign_rfc6979_inner(digest, Some(&hedge));
        hedge.zeroize();
        sig
    }

    /// Signs `message` (hashed with SHA-256) using pure deterministic RFC 6979 (for RFC vector tests).
    #[must_use]
    pub fn sign_deterministic_rfc6979(&self, message: &[u8]) -> EcdsaP256Signature {
        let digest = sha256(message);
        self.sign_prehash_deterministic_rfc6979(&digest)
    }

    /// Signs a 32-byte `digest` using pure deterministic RFC 6979 §3.2 (`HMAC-SHA256`).
    #[must_use]
    pub fn sign_prehash_deterministic_rfc6979(&self, digest: &[u8; 32]) -> EcdsaP256Signature {
        self.sign_rfc6979_inner(digest, None)
    }

    fn sign_rfc6979_inner(
        &self,
        digest: &[u8; 32],
        extra_entropy: Option<&[u8; 32]>,
    ) -> EcdsaP256Signature {
        let _dit = crate::dit::DitGuard::enter();
        // RFC 6979 §2.3.4: bits2octets(h1) reduces h1 mod n into 32 big-endian octets.
        let z = Fn256::from_u256_reduced_ct(U256::from_be_bytes(*digest));
        let mut h1_octets = z.to_u256_ct().to_be_bytes();
        let x_octets = self.scalar_be.expose_secret();

        let mut v = [0x01u8; 32];
        let mut k_mac = [0x00u8; 32];

        // Step d: K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1) [|| extra])
        {
            let mut mac = HmacSha256::new(&k_mac);
            mac.update(&v);
            mac.update(&[0x00]);
            mac.update(x_octets);
            mac.update(&h1_octets);
            if let Some(ent) = extra_entropy {
                mac.update(ent);
            }

            k_mac = mac.finalize();
        }

        // Step e: V = HMAC_K(V)
        v = HmacSha256::mac(&k_mac, &v);

        // Step f: K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1) [|| extra])
        {
            let mut mac = HmacSha256::new(&k_mac);
            mac.update(&v);
            mac.update(&[0x01]);
            mac.update(x_octets);
            mac.update(&h1_octets);
            if let Some(ent) = extra_entropy {
                mac.update(ent);
            }

            k_mac = mac.finalize();
        }

        // Step g: V = HMAC_K(V)
        v = HmacSha256::mac(&k_mac, &v);
        h1_octets.zeroize();

        // Step h: generate candidate nonces T = HMAC_K(V)
        loop {
            v = HmacSha256::mac(&k_mac, &v);
            let (ok, rs) = try_sign_candidate_ct(self.scalar_fn, z, &v);
            if ok.to_bool() {
                v.zeroize();
                k_mac.zeroize();
                return EcdsaP256Signature { rs };
            }

            let mut mac = HmacSha256::new(&k_mac);
            mac.update(&v);
            mac.update(&[0x00]);
            k_mac = mac.finalize();
            v = HmacSha256::mac(&k_mac, &v);
        }
    }
}

/// Validated NIST P-256 ECDSA verifying (public) key.
#[derive(Clone, Copy)]
pub struct EcdsaP256VerifyingKey {
    point: ProjectivePoint,
}

impl fmt::Debug for EcdsaP256VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256VerifyingKey")
            .finish_non_exhaustive()
    }
}

impl EcdsaP256VerifyingKey {
    /// IANA TLS 1.3 `NamedGroup` codepoint for `secp256r1` (RFC 8446).
    pub const TLS_NAMED_GROUP: u16 = 0x0017;

    /// IANA TLS 1.3 `SignatureScheme` codepoint for `ecdsa_secp256r1_sha256` (RFC 8446).
    pub const TLS_SIGNATURE_SCHEME: u16 = 0x0403;

    /// Decodes a SEC1 uncompressed (`0x04 || x || y`, 65 bytes) or compressed (`0x02`/`0x03 || x`,
    /// 33 bytes) P-256 public key, verifying `x < p`, `y < p`, and `y^2 == x^3 - 3*x + b`.
    pub fn from_sec1_bytes(sec1: &[u8]) -> Result<Self, EcdsaP256Error> {
        let (x, y) = match sec1.len() {
            65 if sec1.first().copied() == Some(0x04) => {
                let mut xb = [0u8; 32];
                let mut yb = [0u8; 32];
                xb.copy_from_slice(sec1.get(1..33).ok_or(EcdsaP256Error::InvalidPublicKey)?);
                yb.copy_from_slice(sec1.get(33..65).ok_or(EcdsaP256Error::InvalidPublicKey)?);
                let x = Fp::from_be_bytes(&xb).ok_or(EcdsaP256Error::InvalidPublicKey)?;
                let y = Fp::from_be_bytes(&yb).ok_or(EcdsaP256Error::InvalidPublicKey)?;
                if !is_on_curve(x, y) {
                    return Err(EcdsaP256Error::InvalidPublicKey);
                }

                (x, y)
            }
            33 if matches!(sec1.first().copied(), Some(0x02 | 0x03)) => {
                let want_odd = sec1.first().copied() == Some(0x03);
                let mut xb = [0u8; 32];
                xb.copy_from_slice(sec1.get(1..33).ok_or(EcdsaP256Error::InvalidPublicKey)?);
                let x = Fp::from_be_bytes(&xb).ok_or(EcdsaP256Error::InvalidPublicKey)?;
                let rhs = curve_rhs(x);
                let mut y = rhs.sqrt().ok_or(EcdsaP256Error::InvalidPublicKey)?;
                if y == Fp::ZERO && want_odd {
                    return Err(EcdsaP256Error::InvalidPublicKey);
                }

                let y_odd = (y.to_be_bytes()[31] & 1) != 0;
                if y_odd != want_odd {
                    y = y.neg();
                }

                (x, y)
            }
            _ => return Err(EcdsaP256Error::InvalidPublicKey),
        };

        Ok(Self {
            point: ProjectivePoint { x, y, z: Fp::ONE },
        })
    }

    /// Encodes this public key in 65-byte uncompressed SEC1 form (`0x04 || X || Y`).
    #[must_use]
    pub fn to_sec1_uncompressed(&self) -> [u8; 65] {
        let (_, x, y) = self.point.to_affine_ct();
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&x.to_be_bytes());
        out[33..65].copy_from_slice(&y.to_be_bytes());
        out
    }

    /// Encodes this public key as an X.509 `SubjectPublicKeyInfo` DER structure into `out`.
    pub fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), DerError> {
        let sec1 = self.to_sec1_uncompressed();
        write_spki_oid_param(
            out,
            crate::asn1::oid::EC_PUBLIC_KEY,
            crate::asn1::oid::SECP256R1,
            &sec1,
        )
    }

    /// Parses a DER-encoded X.509 `SubjectPublicKeyInfo` containing an ECDSA P-256 public key.
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, EcdsaP256Error> {
        let mut reader = DerReader::new(spki_der);
        let key_bytes = reader
            .read_sequence(|seq| {
                seq.read_sequence(|alg| {
                    let alg_oid = alg.read_oid()?;
                    let curve_oid = alg.read_oid()?;
                    if alg_oid != crate::asn1::oid::EC_PUBLIC_KEY
                        || curve_oid != crate::asn1::oid::SECP256R1
                    {
                        return Err(DerError::InvalidOid);
                    }

                    Ok(())
                })?;

                seq.read_bit_string_bytes()
            })
            .map_err(EcdsaP256Error::Der)?;
        reader.finish().map_err(EcdsaP256Error::Der)?;
        Self::from_sec1_bytes(key_bytes)
    }

    /// Verifies a fixed-width 64-byte `(r || s)` ECDSA signature against a pre-hashed digest.
    pub fn verify_prehash_fixed(
        &self,
        digest: &[u8],
        sig_rs: &[u8; 64],
    ) -> Result<(), EcdsaP256Error> {
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&sig_rs[..32]);
        s_bytes.copy_from_slice(&sig_rs[32..64]);

        let r_u256 = U256::from_be_bytes(r_bytes);
        let s_u256 = U256::from_be_bytes(s_bytes);
        let r = Fn256::from_nonzero_u256(r_u256).ok_or(EcdsaP256Error::InvalidSignature)?;
        let s = Fn256::from_nonzero_u256(s_u256).ok_or(EcdsaP256Error::InvalidSignature)?;

        let mut z_bytes = [0u8; 32];
        if digest.len() >= 32 {
            if let Some(src) = digest.get(..32) {
                z_bytes.copy_from_slice(src);
            }
        } else {
            let start = 32 - digest.len();
            if let Some(dst) = z_bytes.get_mut(start..) {
                dst.copy_from_slice(digest);
            }
        }

        let z = Fn256::from_u256_reduced_ct(U256::from_be_bytes(z_bytes));

        let s_inv = s.invert_ct();
        let u1 = z.mul(s_inv).to_u256_ct().0;
        let u2 = r.mul(s_inv).to_u256_ct().0;

        let pt = ProjectivePoint::double_scalar_mul_vartime(u1, u2, &self.point);
        if pt.z == Fp::ZERO {
            return Err(EcdsaP256Error::VerificationFailed);
        }

        let r_fp = Fp::from_u256(r_u256).ok_or(EcdsaP256Error::VerificationFailed)?;
        let mut ok = pt.x == r_fp.mul(pt.z);
        let (r_plus_n, carry) = r_u256.overflowing_add(U256(N_MOD));
        if !carry && let Some(rn_fp) = Fp::from_u256(r_plus_n) {
            ok |= pt.x == rn_fp.mul(pt.z);
        }

        if ok {
            Ok(())
        } else {
            Err(EcdsaP256Error::VerificationFailed)
        }
    }

    /// Verifies a strict ASN.1 DER `Ecdsa-Sig-Value` against a pre-hashed digest.
    pub fn verify_prehash_der(&self, digest: &[u8], der_sig: &[u8]) -> Result<(), EcdsaP256Error> {
        let sig = EcdsaP256Signature::from_der(der_sig)?;
        self.verify_prehash_fixed(digest, &sig.rs)
    }

    /// Verifies a DER-encoded ECDSA-P256 signature over `message` hashed with SHA-256.
    pub fn verify_der_sha256(&self, message: &[u8], der_sig: &[u8]) -> Result<(), EcdsaP256Error> {
        let digest = sha256(message);
        self.verify_prehash_der(&digest, der_sig)
    }

    /// Verifies a DER-encoded ECDSA-P256 signature over `message` hashed with SHA-384.
    pub fn verify_der_sha384(&self, message: &[u8], der_sig: &[u8]) -> Result<(), EcdsaP256Error> {
        let digest = sha384(message);
        self.verify_prehash_der(&digest, der_sig)
    }

    /// Verifies a fixed 64-byte `(r || s)` ECDSA-P256 signature over `message` hashed with SHA-256.
    pub fn verify_fixed_sha256(
        &self,
        message: &[u8],
        sig_rs: &[u8; 64],
    ) -> Result<(), EcdsaP256Error> {
        let digest = sha256(message);
        self.verify_prehash_fixed(&digest, sig_rs)
    }
}

// =============================================================================
// Constant-Time P-256 ECDHE (`secp256r1`, RFC 8446 §4.2.8.2 & §7.4.2)
// =============================================================================

/// Validated 65-byte uncompressed SEC1 (`0x04 || X || Y`) P-256 ECDHE public share.
#[derive(Clone, Copy)]
pub struct P256PublicKey {
    sec1: [u8; 65],
    point: ProjectivePoint,
}

impl PartialEq for P256PublicKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.sec1 == other.sec1
    }
}

impl Eq for P256PublicKey {}

impl fmt::Debug for P256PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256PublicKey").finish_non_exhaustive()
    }
}

impl P256PublicKey {
    pub const LEN: usize = 65;

    /// Parses and validates a 65-byte uncompressed SEC1 (`0x04 || X || Y`) ECDHE key share.
    ///
    /// Rejects compressed encodings, out-of-range coordinates (`>= p`), and off-curve points
    /// per RFC 8446 §4.2.8.2.
    pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self, EcdsaP256Error> {
        if bytes.len() != Self::LEN || bytes.first().copied() != Some(0x04) {
            return Err(EcdsaP256Error::InvalidPublicKey);
        }

        let vk = EcdsaP256VerifyingKey::from_sec1_bytes(bytes)?;
        let mut sec1 = [0u8; Self::LEN];
        sec1.copy_from_slice(bytes);

        Ok(Self {
            sec1,
            point: vk.point,
        })
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.sec1
    }
}

/// Ephemeral or static NIST P-256 ECDHE secret key, automatically zeroized on [`Drop`].
pub struct P256SecretKey {
    scalar_limbs: [u64; 4],
}

impl fmt::Debug for P256SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256SecretKey")
            .field("scalar", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for P256SecretKey {
    #[inline]
    fn zeroize(&mut self) {
        self.scalar_limbs.zeroize();
    }
}

impl Drop for P256SecretKey {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl P256SecretKey {
    /// Generates a uniform random P-256 ECDHE secret key (`1 <= d < n`) from `rng`.
    #[must_use]
    pub fn generate(rng: &mut SecureRng) -> Self {
        let mut raw = [0u8; 32];
        loop {
            rng.fill_bytes(&mut raw);
            if let Ok(sk) = Self::from_bytes(&raw) {
                raw.zeroize();
                return sk;
            }
        }
    }

    /// Constructs an ECDHE secret key from 32 big-endian bytes (`1 <= d < n`) in constant time.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, EcdsaP256Error> {
        let _dit = crate::dit::DitGuard::enter();
        let (valid, mut d_fn) = Fn256::from_be_bytes_nonzero_ct(bytes);
        if !valid.to_bool() {
            d_fn.zeroize();
            return Err(EcdsaP256Error::InvalidPrivateKey);
        }

        let scalar_limbs = d_fn.to_u256_ct().0;
        d_fn.zeroize();
        Ok(Self { scalar_limbs })
    }

    /// Derives the 65-byte uncompressed SEC1 (`0x04 || X || Y`) public key share in constant time.
    #[must_use]
    pub fn public_key(&self) -> P256PublicKey {
        let _dit = crate::dit::DitGuard::enter();
        let pt = ProjectivePoint::mul_base_ct(self.scalar_limbs);
        let (_, x, y) = pt.to_affine_ct();
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x.to_be_bytes());
        sec1[33..65].copy_from_slice(&y.to_be_bytes());

        P256PublicKey {
            sec1,
            point: ProjectivePoint { x, y, z: Fp::ONE },
        }
    }

    /// Computes the raw 32-byte big-endian ECDH shared secret `x([d] peer_pub)` in constant time.
    pub fn diffie_hellman(
        &self,
        peer_pub: &P256PublicKey,
    ) -> Result<Secret<[u8; 32]>, EcdsaP256Error> {
        let (ok, shared) = self.diffie_hellman_ct(peer_pub);
        if !ok.to_bool() {
            return Err(EcdsaP256Error::InvalidPublicKey);
        }

        Ok(shared)
    }

    /// Branchless ECDH returning `(not_infinity, Secret<[u8; 32]>)` (used directly by `ctgrind`).
    #[doc(hidden)]
    pub fn diffie_hellman_ct(&self, peer_pub: &P256PublicKey) -> (Choice, Secret<[u8; 32]>) {
        let _dit = crate::dit::DitGuard::enter();
        let mut shared_pt = ProjectivePoint::mul_ct(&peer_pub.point, self.scalar_limbs);
        let (not_inf, mut x, mut y) = shared_pt.to_affine_ct();
        shared_pt.zeroize();
        y.zeroize();
        let x_bytes = Secret::new(x.to_be_bytes());
        x.zeroize();
        let _ = limbs4_eq_ct;
        (not_inf, x_bytes)
    }
}

#[inline]
fn curve_rhs(x: Fp) -> Fp {
    let x2 = x.square();
    let x3 = x2.mul(x);
    x3.sub(x).sub(x).sub(x).add(Fp::B)
}

#[inline]
const fn curve_rhs_const(x: Fp) -> Fp {
    let x2 = x.square_const();
    let x3 = x2.mul_const(x);
    x3.sub_const(x).sub_const(x).sub_const(x).add_const(Fp::B)
}

#[inline]
fn is_on_curve(x: Fp, y: Fp) -> bool {
    y.square() == curve_rhs(x)
}

#[inline]
const fn is_on_curve_const(x: Fp, y: Fp) -> bool {
    let lhs = y.square_const().0;
    let rhs = curve_rhs_const(x).0;
    lhs[0] == rhs[0] && lhs[1] == rhs[1] && lhs[2] == rhs[2] && lhs[3] == rhs[3]
}
