//! Constant-time ECDSA & ECDHE over NIST P-384 (`secp384r1`) for X.509 `WebPKI` and TLS 1.3.
//!
//! - Signing ([`EcdsaP384SigningKey`]) and ECDHE ([`P384SecretKey`]) execute in strict constant time:
//!   branchless 64-bit Montgomery limb arithmetic (`wrapping_*` under `overflow-checks = true`),
//!   Renes–Costello–Batina (2015) complete prime-order projective addition/doubling, opaque-barrier
//!   table scanning over a compile-time `12 x 15` affine basepoint comb table (`G384_PRECOMP`),
//!   hedged RFC 6979 `HMAC-SHA384` nonce derivation, and automatic [`Zeroize`] on [`Drop`].
//! - Public-input signature verification ([`EcdsaP384VerifyingKey`]) fuses `G384_PRECOMP` with a
//!   4-bit window table on `Q` (`[u_1]G + [u_2]Q` in a single 96-step pass).
//!
//! 100% `#![forbid(unsafe_code)]`.

#![cfg_attr(miri, allow(dead_code))]

use core::fmt;
use core::mem::MaybeUninit;

use carbyne_bytes::ByteBuf;
use carbyne_rand::SecureRng;

use crate::asn1::{
    DerError, DerReader, der_tlv_size, tag, write_der_positive_integer, write_der_tlv,
    write_spki_oid_param,
};
use crate::hmac::HmacSha384;
use crate::secret::{Secret, Zeroize};
use crate::sha2::{sha384, sha512};
use crate::subtle::Choice;

/// Prime modulus `p = 2^384 - 2^128 - 2^96 + 2^32 - 1`.
const P_MOD: [u64; 6] = [
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

const P_MINUS_2: [u64; 6] = [
    0x0000_0000_ffff_fffd,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

const P_R: [u64; 6] = [
    0xffff_ffff_0000_0001,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

const P_R2: [u64; 6] = [
    0xffff_fffe_0000_0001,
    0x0000_0002_0000_0000,
    0xffff_fffe_0000_0000,
    0x0000_0002_0000_0000,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0000,
];

const P_INV64: u64 = 0x0000_0001_0000_0001;

const P_B_MONT: [u64; 6] = [
    0x0811_8871_9d41_2dcc,
    0xf729_add8_7a4c_32ec,
    0x77f2_209b_1920_022e,
    0xe337_4bee_9493_8ae2,
    0xb62b_21f4_1f02_2094,
    0xcd08_114b_604f_bff9,
];

const P_GX_MONT: [u64; 6] = [
    0x3dd0_7566_49c0_b528,
    0x20e3_78e2_a0d6_ce38,
    0x879c_3afc_541b_4d6e,
    0x6454_8684_59a3_0eff,
    0x812f_f723_614e_de2b,
    0x4d3a_adc2_299e_1513,
];

const P_GY_MONT: [u64; 6] = [
    0x2304_3dad_4b03_a4fe,
    0xa1bf_a8bf_7bb4_a9ac,
    0x8bad_e756_2e83_b050,
    0xc6c3_5219_68f4_ffd9,
    0xdd80_0226_3969_a840,
    0x2b78_abc2_5a15_c5e9,
];

/// Group order `n` of NIST P-384.
const N_MOD: [u64; 6] = [
    0xecec_196a_ccc5_2973,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

const N_MINUS_2: [u64; 6] = [
    0xecec_196a_ccc5_2971,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

const N_R: [u64; 6] = [
    0x1313_e695_333a_d68d,
    0xa7e5_f24d_b74f_5885,
    0x389c_b27e_0bc8_d220,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

const N_R2: [u64; 6] = [
    0x2d31_9b24_19b4_09a9,
    0xff3d_81e5_df1a_a419,
    0xbc3e_483a_fcb8_2947,
    0xd40d_4917_4aab_1cc5,
    0x3fb0_5b7a_2826_6895,
    0x0c84_ee01_2b39_bf21,
];

const N_INV64: u64 = 0x6ed4_6089_e88f_dc45;

/// Error returned by ECDSA-P384 or P-384 ECDHE operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcdsaP384Error {
    InvalidPrivateKey,
    InvalidPublicKey,
    InvalidSignature,
    Der(DerError),
    VerificationFailed,
}

impl fmt::Display for EcdsaP384Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrivateKey => f.write_str("invalid P-384 private scalar"),
            Self::InvalidPublicKey => f.write_str("invalid SEC1 P-384 public key"),
            Self::InvalidSignature => f.write_str("invalid ECDSA-P384 signature encoding or range"),
            Self::Der(e) => write!(f, "invalid DER ECDSA signature: {e}"),
            Self::VerificationFailed => f.write_str("ECDSA-P384 signature verification failed"),
        }
    }
}

impl core::error::Error for EcdsaP384Error {}

// =============================================================================
// Branchless 384-bit Limb Primitives (`wrapping_*` safe under `overflow-checks = true`)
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
const fn add6(a: [u64; 6], b: [u64; 6]) -> ([u64; 6], u64) {
    let (r0, c0) = adc64(a[0], b[0], 0);
    let (r1, c1) = adc64(a[1], b[1], c0);
    let (r2, c2) = adc64(a[2], b[2], c1);
    let (r3, c3) = adc64(a[3], b[3], c2);
    let (r4, c4) = adc64(a[4], b[4], c3);
    let (r5, c5) = adc64(a[5], b[5], c4);
    ([r0, r1, r2, r3, r4, r5], c5)
}

#[inline]
const fn sub6(a: [u64; 6], b: [u64; 6]) -> ([u64; 6], u64) {
    let (r0, b0) = sbb64(a[0], b[0], 0);
    let (r1, b1) = sbb64(a[1], b[1], b0);
    let (r2, b2) = sbb64(a[2], b[2], b1);
    let (r3, b3) = sbb64(a[3], b[3], b2);
    let (r4, b4) = sbb64(a[4], b[4], b3);
    let (r5, b5) = sbb64(a[5], b[5], b4);
    ([r0, r1, r2, r3, r4, r5], b5)
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn u64_nonzero_bit(v: u64) -> u8 {
    ((v | v.wrapping_neg()) >> 63) as u8
}

#[inline]
const fn is_zero6_const(a: [u64; 6]) -> bool {
    (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) == 0
}

#[inline]
fn limbs6_is_zero_ct(a: [u64; 6]) -> Choice {
    let any = a[0] | a[1] | a[2] | a[3] | a[4] | a[5];
    Choice::from_u8(u64_nonzero_bit(any) ^ 1)
}

#[inline]
fn select_limbs6(a: [u64; 6], b: [u64; 6], choice: Choice) -> [u64; 6] {
    let m = choice.mask_u64();
    [
        a[0] ^ ((a[0] ^ b[0]) & m),
        a[1] ^ ((a[1] ^ b[1]) & m),
        a[2] ^ ((a[2] ^ b[2]) & m),
        a[3] ^ ((a[3] ^ b[3]) & m),
        a[4] ^ ((a[4] ^ b[4]) & m),
        a[5] ^ ((a[5] ^ b[5]) & m),
    ]
}

#[inline]
const fn select_limbs6_const(a: [u64; 6], b: [u64; 6], take_b: u64) -> [u64; 6] {
    let m = 0u64.wrapping_sub(take_b & 1);
    [
        a[0] ^ ((a[0] ^ b[0]) & m),
        a[1] ^ ((a[1] ^ b[1]) & m),
        a[2] ^ ((a[2] ^ b[2]) & m),
        a[3] ^ ((a[3] ^ b[3]) & m),
        a[4] ^ ((a[4] ^ b[4]) & m),
        a[5] ^ ((a[5] ^ b[5]) & m),
    ]
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn from_be_bytes48(bytes: &[u8; 48]) -> [u64; 6] {
    let mut out = [0u64; 6];
    let mut i = 0usize;
    while i < 6 {
        let off = (5 - i) * 8;
        out[i] = u64::from_be_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);

        i += 1;
    }

    out
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn to_be_bytes48(limbs: [u64; 6]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let mut i = 0usize;
    while i < 6 {
        let b = limbs[5 - i].to_be_bytes();
        let off = i * 8;
        out[off] = b[0];
        out[off + 1] = b[1];
        out[off + 2] = b[2];
        out[off + 3] = b[3];
        out[off + 4] = b[4];
        out[off + 5] = b[5];
        out[off + 6] = b[6];
        out[off + 7] = b[7];
        i += 1;
    }

    out
}

#[inline]
fn add_mod6_ct(a: [u64; 6], b: [u64; 6], m: [u64; 6]) -> [u64; 6] {
    let (sum, carry) = add6(a, b);
    let (sub, borrow) = sub6(sum, m);
    #[allow(clippy::cast_possible_truncation)]
    let take_sub = Choice::from_u8((carry as u8) | ((borrow as u8) ^ 1));
    select_limbs6(sum, sub, take_sub)
}

#[inline]
fn sub_mod6_ct(a: [u64; 6], b: [u64; 6], m: [u64; 6]) -> [u64; 6] {
    let (diff, borrow) = sub6(a, b);
    let (wrapped, _) = add6(diff, m);
    #[allow(clippy::cast_possible_truncation)]
    let take_wrap = Choice::from_u8(borrow as u8);
    select_limbs6(diff, wrapped, take_wrap)
}

#[inline]
const fn add_mod6_const(a: [u64; 6], b: [u64; 6], m: [u64; 6]) -> [u64; 6] {
    let (sum, carry) = add6(a, b);
    let (sub, borrow) = sub6(sum, m);
    select_limbs6_const(sum, sub, carry | (borrow ^ 1))
}

#[inline]
const fn sub_mod6_const(a: [u64; 6], b: [u64; 6], m: [u64; 6]) -> [u64; 6] {
    let (diff, borrow) = sub6(a, b);
    let (wrapped, _) = add6(diff, m);
    select_limbs6_const(diff, wrapped, borrow)
}

/// Unrolled 6-limb CIOS round exploiting `m[3] == m[4] == m[5] == u64::MAX` (true for BOTH `P_MOD` and `N_MOD`!).
///
/// Notice `u * u64::MAX = (u << 64) - u`, eliminating three 64x64 multiplies per outer round!
#[inline]
#[allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::too_many_arguments
)]
const fn cios6_round_top_ones(
    ai: u64,
    b: [u64; 6],
    m0: u64,
    m1: u64,
    m2: u64,
    inv64: u64,
    t: [u64; 7],
) -> [u64; 7] {
    let a = ai as u128;
    let v0 = (t[0] as u128).wrapping_add(a.wrapping_mul(b[0] as u128));
    let u0 = v0 as u64;
    let c0 = v0 >> 64;

    let v1 = (t[1] as u128)
        .wrapping_add(a.wrapping_mul(b[1] as u128))
        .wrapping_add(c0);
    let r1 = v1 as u64;
    let c1 = v1 >> 64;

    let v2 = (t[2] as u128)
        .wrapping_add(a.wrapping_mul(b[2] as u128))
        .wrapping_add(c1);
    let r2 = v2 as u64;
    let c2 = v2 >> 64;

    let v3 = (t[3] as u128)
        .wrapping_add(a.wrapping_mul(b[3] as u128))
        .wrapping_add(c2);
    let r3 = v3 as u64;
    let c3 = v3 >> 64;

    let v4 = (t[4] as u128)
        .wrapping_add(a.wrapping_mul(b[4] as u128))
        .wrapping_add(c3);
    let r4 = v4 as u64;
    let c4 = v4 >> 64;

    let v5 = (t[5] as u128)
        .wrapping_add(a.wrapping_mul(b[5] as u128))
        .wrapping_add(c4);
    let r5 = v5 as u64;
    let c5 = v5 >> 64;

    let hi = (t[6] as u128).wrapping_add(c5);
    let r6 = hi as u64;
    let top_carry = (hi >> 64) as u64;

    let u = u0.wrapping_mul(inv64) as u128;
    let u_ones = (u << 64).wrapping_sub(u);

    let rc0 = ((u0 as u128).wrapping_add(u.wrapping_mul(m0 as u128))) >> 64;

    let w1 = (r1 as u128)
        .wrapping_add(u.wrapping_mul(m1 as u128))
        .wrapping_add(rc0);
    let n0 = w1 as u64;
    let rc1 = w1 >> 64;

    let w2 = (r2 as u128)
        .wrapping_add(u.wrapping_mul(m2 as u128))
        .wrapping_add(rc1);
    let n1 = w2 as u64;
    let rc2 = w2 >> 64;

    let w3 = (r3 as u128).wrapping_add(u_ones).wrapping_add(rc2);
    let n2 = w3 as u64;
    let rc3 = w3 >> 64;

    let w4 = (r4 as u128).wrapping_add(u_ones).wrapping_add(rc3);
    let n3 = w4 as u64;
    let rc4 = w4 >> 64;

    let w5 = (r5 as u128).wrapping_add(u_ones).wrapping_add(rc4);
    let n4 = w5 as u64;
    let rc5 = w5 >> 64;

    let w6 = (r6 as u128).wrapping_add(rc5);
    let n5 = w6 as u64;
    let n6 = top_carry.wrapping_add((w6 >> 64) as u64);

    [n0, n1, n2, n3, n4, n5, n6]
}

#[inline]
const fn mont_mul6_raw(a: [u64; 6], b: [u64; 6], m: [u64; 6], inv64: u64) -> ([u64; 6], u64) {
    let t = [0u64; 7];
    let t = cios6_round_top_ones(a[0], b, m[0], m[1], m[2], inv64, t);
    let t = cios6_round_top_ones(a[1], b, m[0], m[1], m[2], inv64, t);
    let t = cios6_round_top_ones(a[2], b, m[0], m[1], m[2], inv64, t);
    let t = cios6_round_top_ones(a[3], b, m[0], m[1], m[2], inv64, t);
    let t = cios6_round_top_ones(a[4], b, m[0], m[1], m[2], inv64, t);
    let t = cios6_round_top_ones(a[5], b, m[0], m[1], m[2], inv64, t);
    ([t[0], t[1], t[2], t[3], t[4], t[5]], t[6])
}

#[inline]
fn fp384_mont_mul_ct(a: [u64; 6], b: [u64; 6]) -> [u64; 6] {
    let (res, t6) = mont_mul6_raw(a, b, P_MOD, P_INV64);
    let (sub, borrow) = sub6(res, P_MOD);
    #[allow(clippy::cast_possible_truncation)]
    let take_sub = Choice::from_u8(u64_nonzero_bit(t6) | ((borrow as u8) ^ 1));
    select_limbs6(res, sub, take_sub)
}

#[inline]
const fn fp384_mont_mul_const(a: [u64; 6], b: [u64; 6]) -> [u64; 6] {
    let (res, t6) = mont_mul6_raw(a, b, P_MOD, P_INV64);
    let (sub, borrow) = sub6(res, P_MOD);
    select_limbs6_const(res, sub, (u64_nonzero_bit(t6) as u64) | (borrow ^ 1))
}

#[inline]
fn fn384_mont_mul_ct(a: [u64; 6], b: [u64; 6]) -> [u64; 6] {
    let (res, t6) = mont_mul6_raw(a, b, N_MOD, N_INV64);
    let (sub, borrow) = sub6(res, N_MOD);
    #[allow(clippy::cast_possible_truncation)]
    let take_sub = Choice::from_u8(u64_nonzero_bit(t6) | ((borrow as u8) ^ 1));
    select_limbs6(res, sub, take_sub)
}

#[inline]
#[allow(clippy::indexing_slicing)]
fn mont_pow6_public_exp_ct(
    base: [u64; 6],
    public_exp: [u64; 6],
    r_one: [u64; 6],
    mul_fn: fn([u64; 6], [u64; 6]) -> [u64; 6],
) -> [u64; 6] {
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
    let mut limb_idx = 6usize;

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
const fn fp384_pow_const(base: [u64; 6], exp: [u64; 6]) -> [u64; 6] {
    let mut acc = P_R;
    let mut limb_idx = 6usize;
    while limb_idx > 0 {
        limb_idx -= 1;
        let word = exp[limb_idx];
        let mut bit = 64u32;

        while bit > 0 {
            bit -= 1;
            acc = fp384_mont_mul_const(acc, acc);
            if ((word >> bit) & 1) != 0 {
                acc = fp384_mont_mul_const(acc, base);
            }
        }
    }

    acc
}

// =============================================================================
// Field GF(p) in Montgomery Representation
// =============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp384([u64; 6]);

impl Zeroize for Fp384 {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Fp384 {
    const ZERO: Self = Self([0; 6]);
    const ONE: Self = Self(P_R);
    const B: Self = Self(P_B_MONT);

    #[inline]
    fn from_limbs(u: [u64; 6]) -> Option<Self> {
        let (_, borrow) = sub6(u, P_MOD);
        if borrow == 0 {
            return None;
        }

        Some(Self(fp384_mont_mul_ct(u, P_R2)))
    }

    #[inline]
    fn from_be_bytes(bytes: &[u8; 48]) -> Option<Self> {
        Self::from_limbs(from_be_bytes48(bytes))
    }

    #[inline]
    fn to_limbs_ct(self) -> [u64; 6] {
        fp384_mont_mul_ct(self.0, [1, 0, 0, 0, 0, 0])
    }

    #[inline]
    fn to_be_bytes(self) -> [u8; 48] {
        to_be_bytes48(self.to_limbs_ct())
    }

    #[inline]
    fn is_zero_ct(self) -> Choice {
        limbs6_is_zero_ct(self.0)
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(add_mod6_ct(self.0, rhs.0, P_MOD))
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(sub_mod6_ct(self.0, rhs.0, P_MOD))
    }

    #[inline]
    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(fp384_mont_mul_ct(self.0, rhs.0))
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    #[inline]
    fn invert_ct(self) -> Self {
        Self(mont_pow6_public_exp_ct(
            self.0,
            P_MINUS_2,
            P_R,
            fp384_mont_mul_ct,
        ))
    }

    #[inline]
    const fn add_const(self, rhs: Self) -> Self {
        Self(add_mod6_const(self.0, rhs.0, P_MOD))
    }

    #[inline]
    const fn sub_const(self, rhs: Self) -> Self {
        Self(sub_mod6_const(self.0, rhs.0, P_MOD))
    }

    #[inline]
    const fn mul_const(self, rhs: Self) -> Self {
        Self(fp384_mont_mul_const(self.0, rhs.0))
    }

    #[inline]
    const fn square_const(self) -> Self {
        self.mul_const(self)
    }

    #[inline]
    const fn invert_const(self) -> Self {
        Self(fp384_pow_const(self.0, P_MINUS_2))
    }

    fn sqrt(self) -> Option<Self> {
        const P_PLUS_1_DIV_4: [u64; 6] = [
            0x0000_0000_4000_0000,
            0xbfff_ffff_c000_0000,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x3fff_ffff_ffff_ffff,
        ];

        let root = Self(mont_pow6_public_exp_ct(
            self.0,
            P_PLUS_1_DIV_4,
            P_R,
            fp384_mont_mul_ct,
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
struct Fn384([u64; 6]);

impl Zeroize for Fn384 {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Fn384 {
    #[inline]
    fn from_nonzero_limbs(u: [u64; 6]) -> Option<Self> {
        if is_zero6_const(u) {
            return None;
        }

        let (_, borrow) = sub6(u, N_MOD);
        if borrow == 0 {
            return None;
        }

        Some(Self(fn384_mont_mul_ct(u, N_R2)))
    }

    #[inline]
    fn from_be_bytes_nonzero_ct(bytes: &[u8; 48]) -> (Choice, Self) {
        let limbs = from_be_bytes48(bytes);
        let is_zero = limbs6_is_zero_ct(limbs);
        let (_, borrow) = sub6(limbs, N_MOD);
        #[allow(clippy::cast_possible_truncation)]
        let lt_n = Choice::from_u8(borrow as u8);
        let valid = (!is_zero) & lt_n;
        let safe_limbs = select_limbs6([1, 0, 0, 0, 0, 0], limbs, valid);
        (valid, Self(fn384_mont_mul_ct(safe_limbs, N_R2)))
    }

    #[inline]
    fn from_limbs_reduced_ct(u: [u64; 6]) -> Self {
        let (sub, borrow) = sub6(u, N_MOD);
        #[allow(clippy::cast_possible_truncation)]
        let take_sub = Choice::from_u8((borrow as u8) ^ 1);
        let reduced = select_limbs6(u, sub, take_sub);
        Self(fn384_mont_mul_ct(reduced, N_R2))
    }

    #[inline]
    fn to_limbs_ct(self) -> [u64; 6] {
        fn384_mont_mul_ct(self.0, [1, 0, 0, 0, 0, 0])
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(add_mod6_ct(self.0, rhs.0, N_MOD))
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(fn384_mont_mul_ct(self.0, rhs.0))
    }

    #[inline]
    fn invert_ct(self) -> Self {
        Self(mont_pow6_public_exp_ct(
            self.0,
            N_MINUS_2,
            N_R,
            fn384_mont_mul_ct,
        ))
    }
}

// =============================================================================
// Complete Projective & Mixed Affine P-384 Arithmetic + Precomputed Basepoint Table
// =============================================================================

#[derive(Clone, Copy)]
struct AffinePoint384 {
    x: Fp384,
    y: Fp384,
}

impl AffinePoint384 {
    #[inline]
    fn select_ct(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: Fp384(select_limbs6(a.x.0, b.x.0, choice)),
            y: Fp384(select_limbs6(a.y.0, b.y.0, choice)),
        }
    }
}

#[derive(Clone, Copy)]
struct ProjectivePoint384 {
    x: Fp384,
    y: Fp384,
    z: Fp384,
}

impl Zeroize for ProjectivePoint384 {
    #[inline]
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl ProjectivePoint384 {
    const IDENTITY: Self = Self {
        x: Fp384::ZERO,
        y: Fp384::ONE,
        z: Fp384::ZERO,
    };

    const GENERATOR: Self = Self {
        x: Fp384(P_GX_MONT),
        y: Fp384(P_GY_MONT),
        z: Fp384::ONE,
    };

    #[inline]
    fn select_ct(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: Fp384(select_limbs6(a.x.0, b.x.0, choice)),
            y: Fp384(select_limbs6(a.y.0, b.y.0, choice)),
            z: Fp384(select_limbs6(a.z.0, b.z.0, choice)),
        }
    }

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

        let mut z3 = Fp384::B.mul(t2);
        x3 = y3.sub(z3);
        z3 = x3.add(x3);
        x3 = x3.add(z3);
        z3 = t1.sub(x3);
        x3 = t1.add(x3);

        y3 = Fp384::B.mul(y3);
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

    #[allow(clippy::many_single_char_names)]
    fn add_mixed(&self, rhs: &AffinePoint384) -> Self {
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

        let mut z3 = Fp384::B.mul(t2);
        let mut x3 = y3.sub(z3);
        z3 = x3.add(x3);
        x3 = x3.add(z3);
        z3 = t1.sub(x3);
        x3 = t1.add(x3);

        y3 = Fp384::B.mul(y3);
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

    #[allow(clippy::many_single_char_names)]
    fn double(&self) -> Self {
        let t0 = self.x.square();
        let t1 = self.y.square();
        let t2 = self.z.square();

        let xy = self.x.mul(self.y);
        let t3 = xy.add(xy);
        let xz = self.x.mul(self.z);
        let xz2 = xz.add(xz);

        let b_t2 = Fp384::B.mul(t2);
        let m = xz2.sub(b_t2);
        let m3 = m.add(m).add(m);
        let z3_a = t1.sub(m3);
        let x3_a = t1.add(m3);

        let b_xz2 = Fp384::B.mul(xz2);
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

        let mut z3 = Fp384::B.mul_const(t2);
        x3 = y3.sub_const(z3);
        z3 = x3.add_const(x3);
        x3 = x3.add_const(z3);
        z3 = t1.sub_const(x3);
        x3 = t1.add_const(x3);

        y3 = Fp384::B.mul_const(y3);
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

        let b_t2 = Fp384::B.mul_const(t2);
        let m = xz2.sub_const(b_t2);
        let m3 = m.add_const(m).add_const(m);
        let z3_a = t1.sub_const(m3);
        let x3_a = t1.add_const(m3);

        let b_xz2 = Fp384::B.mul_const(xz2);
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

    /// Constant-time basepoint multiplication `[k]G` using `G384_PRECOMP` (`6 x 64`-bit groups: `60` doublings + `96` mixed adds).
    #[cfg(not(miri))]
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    fn mul_base_ct(scalar_limbs: [u64; 6]) -> Self {
        let mut acc = Self::IDENTITY;
        let mut step = 16u32;
        while step > 0 {
            step -= 1;
            if step < 15 {
                acc = acc.double().double().double().double();
            }

            let mut g = 0usize;
            while g < 6 {
                let shift = step * 4;
                let w = ((scalar_limbs[g] >> shift) & 0xF) as u8;
                let row = &G384_PRECOMP[g];
                let mut selected = row[0];
                let mut j = 1u8;

                while j <= 15 {
                    let eq = Choice::from_u8((u16::from(w ^ j).wrapping_sub(1) >> 15) as u8);
                    selected = AffinePoint384::select_ct(&selected, &row[usize::from(j - 1)], eq);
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
    fn mul_base_ct(scalar_limbs: [u64; 6]) -> Self {
        Self::mul_ct(&Self::GENERATOR, scalar_limbs)
    }

    /// Constant-time variable-base scalar multiplication `[k]P` (96 4-bit windows scanned completely).
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    fn mul_ct(point: &Self, scalar_limbs: [u64; 6]) -> Self {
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
        let mut limb_idx = 6usize;
        while limb_idx > 0 {
            limb_idx -= 1;
            let word = scalar_limbs[limb_idx];
            let mut shift = 64u32;

            while shift > 0 {
                shift -= 4;
                if !(limb_idx == 5 && shift == 60) {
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

    /// Public-input fused `[u_1]G + [u_2]Q` using `G384_PRECOMP` (zero extra doublings for `[u_1]G`)
    /// + 4-bit window on `Q`.
    #[cfg(not(miri))]
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    fn double_scalar_mul_vartime(u1: [u64; 6], u2: [u64; 6], q: &Self) -> Self {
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
        let mut step = 96u32;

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

            if step < 16 {
                let shift = step * 4;
                let mut g = 0usize;
                while g < 6 {
                    let w_g = ((u1[g] >> shift) & 0xF) as usize;
                    if w_g != 0 {
                        let aff = &G384_PRECOMP[g][w_g - 1];
                        acc = if started {
                            acc.add_mixed(aff)
                        } else {
                            started = true;
                            Self {
                                x: aff.x,
                                y: aff.y,
                                z: Fp384::ONE,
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
    fn double_scalar_mul_vartime(u1: [u64; 6], u2: [u64; 6], q: &Self) -> Self {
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
        let mut step = 192u32;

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
    fn to_affine_ct(self) -> (Choice, Fp384, Fp384) {
        let is_inf = self.z.is_zero_ct();
        let z_inv = self.z.invert_ct();
        (!is_inf, self.x.mul(z_inv), self.y.mul(z_inv))
    }
}

/// Builds `G384_PRECOMP[g][w - 1] = [w * 2^(64*g)] G` (`g in 0..6`, `w in 1..=15`, `90` affine points = `8.4 KiB`)
/// at compile time using Montgomery's batch inversion (`1` inversion + `270` multiplies).
#[cfg(not(miri))]
#[allow(clippy::indexing_slicing, long_running_const_eval)]
const fn build_g384_precomp() -> [[AffinePoint384; 15]; 6] {
    let mut proj = [ProjectivePoint384::IDENTITY; 90];
    let mut base = ProjectivePoint384::GENERATOR;
    let mut g = 0usize;

    while g < 6 {
        proj[g * 15] = base;
        proj[g * 15 + 1] = base.double_const();
        let mut w = 2usize;

        while w < 15 {
            proj[g * 15 + w] = proj[g * 15 + w - 1].add_const(&base);
            w += 1;
        }

        if g < 5 {
            let mut d = 0usize;
            while d < 64 {
                base = base.double_const();
                d += 1;
            }
        }

        g += 1;
    }

    let mut z_prod = [Fp384::ONE; 90];
    z_prod[0] = proj[0].z;
    let mut i = 1usize;

    while i < 90 {
        z_prod[i] = z_prod[i - 1].mul_const(proj[i].z);
        i += 1;
    }

    let mut inv = z_prod[89].invert_const();
    let mut out = [[AffinePoint384 {
        x: Fp384::ZERO,
        y: Fp384::ZERO,
    }; 15]; 6];

    let mut idx = 89usize;
    while idx > 0 {
        let z_inv = inv.mul_const(z_prod[idx - 1]);
        inv = inv.mul_const(proj[idx].z);
        out[idx / 15][idx % 15] = AffinePoint384 {
            x: proj[idx].x.mul_const(z_inv),
            y: proj[idx].y.mul_const(z_inv),
        };

        idx -= 1;
    }

    out[0][0] = AffinePoint384 {
        x: proj[0].x.mul_const(inv),
        y: proj[0].y.mul_const(inv),
    };

    out
}

#[cfg(not(miri))]
#[allow(long_running_const_eval)]
static G384_PRECOMP: [[AffinePoint384; 15]; 6] = build_g384_precomp();

#[cfg(not(miri))]
const _: () = {
    assert!(is_on_curve_const(
        G384_PRECOMP[0][0].x,
        G384_PRECOMP[0][0].y
    ));

    assert!(is_on_curve_const(
        G384_PRECOMP[5][14].x,
        G384_PRECOMP[5][14].y
    ));
};

// =============================================================================
// ECDSA-P384 Signature, Signing Key, and Verifying Key
// =============================================================================

/// Validated ECDSA-P384 signature (`1 <= r < n`, `1 <= s < n`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EcdsaP384Signature {
    rs: [u8; 96],
}

impl fmt::Debug for EcdsaP384Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP384Signature").finish_non_exhaustive()
    }
}

impl EcdsaP384Signature {
    /// Maximum ASN.1 DER `Ecdsa-Sig-Value` byte length for P-384 (`SEQUENCE` + two 49-byte `INTEGER`s).
    pub const MAX_DER_LEN: usize = 104;

    /// Parses and range-validates (`1 <= r, s < n`) a fixed 96-byte `(r || s)` signature.
    pub fn from_fixed_bytes(bytes: &[u8; 96]) -> Result<Self, EcdsaP384Error> {
        let mut rb = [0u8; 48];
        let mut sb = [0u8; 48];
        rb.copy_from_slice(&bytes[..48]);
        sb.copy_from_slice(&bytes[48..96]);
        let _ = Fn384::from_nonzero_limbs(from_be_bytes48(&rb))
            .ok_or(EcdsaP384Error::InvalidSignature)?;
        let _ = Fn384::from_nonzero_limbs(from_be_bytes48(&sb))
            .ok_or(EcdsaP384Error::InvalidSignature)?;
        Ok(Self { rs: *bytes })
    }

    /// Parses a strict ASN.1 DER `Ecdsa-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`).
    pub fn from_der(der_sig: &[u8]) -> Result<Self, EcdsaP384Error> {
        let mut reader = DerReader::new(der_sig);
        let (r_slice, s_slice) = reader
            .read_sequence(|seq| {
                let r = seq.read_positive_integer()?;
                let s = seq.read_positive_integer()?;
                Ok((r, s))
            })
            .map_err(EcdsaP384Error::Der)?;
        reader.finish().map_err(EcdsaP384Error::Der)?;

        if r_slice.len() > 48 || s_slice.len() > 48 {
            return Err(EcdsaP384Error::InvalidSignature);
        }

        let mut rs = [0u8; 96];
        if let Some(dst) = rs.get_mut(48 - r_slice.len()..48) {
            dst.copy_from_slice(r_slice);
        }

        if let Some(dst) = rs.get_mut(96 - s_slice.len()..96) {
            dst.copy_from_slice(s_slice);
        }

        Self::from_fixed_bytes(&rs)
    }

    /// Returns the fixed-width 96-byte big-endian `(r || s)` representation.
    #[must_use]
    #[inline]
    pub const fn to_fixed_bytes(&self) -> [u8; 96] {
        self.rs
    }

    /// Encodes this signature as canonical ASN.1 DER `Ecdsa-Sig-Value` into `out`.
    pub fn write_der(&self, out: &mut ByteBuf<'_>) -> Result<usize, DerError> {
        let mut body_raw = [MaybeUninit::<u8>::uninit(); 102];
        let mut body = ByteBuf::from_uninit_slice(&mut body_raw);
        write_der_positive_integer(&mut body, &self.rs[..48])?;
        write_der_positive_integer(&mut body, &self.rs[48..96])?;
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

fn try_sign_candidate384_ct(d: Fn384, z: Fn384, k_bytes: &[u8; 48]) -> (Choice, [u8; 96]) {
    let (k_valid, mut k) = Fn384::from_be_bytes_nonzero_ct(k_bytes);
    let mut k_limbs = k.to_limbs_ct();
    let mut r_pt = ProjectivePoint384::mul_base_ct(k_limbs);
    k_limbs.zeroize();

    let (not_inf, mut x_aff, mut y_aff) = r_pt.to_affine_ct();
    r_pt.zeroize();
    y_aff.zeroize();

    let mut x_limbs = x_aff.to_limbs_ct();
    x_aff.zeroize();
    let r_fn = Fn384::from_limbs_reduced_ct(x_limbs);
    x_limbs.zeroize();

    let r_limbs = r_fn.to_limbs_ct();
    let r_nonzero = !limbs6_is_zero_ct(r_limbs);

    let mut k_inv = k.invert_ct();
    k.zeroize();
    let mut rd = r_fn.mul(d);
    let mut e_plus_rd = z.add(rd);
    rd.zeroize();
    let mut s_fn = k_inv.mul(e_plus_rd);
    k_inv.zeroize();
    e_plus_rd.zeroize();

    let mut s_limbs = s_fn.to_limbs_ct();
    s_fn.zeroize();
    let s_nonzero = !limbs6_is_zero_ct(s_limbs);

    let mut out = [0u8; 96];
    out[..48].copy_from_slice(&to_be_bytes48(r_limbs));
    out[48..96].copy_from_slice(&to_be_bytes48(s_limbs));
    s_limbs.zeroize();

    (k_valid & not_inf & r_nonzero & s_nonzero, out)
}

/// Branchless Valgrind `ctgrind` audit entry point for ECDSA-P384 candidate signing.
#[doc(hidden)]
#[inline(never)]
pub fn __audit_p384_sign_ct(
    sk_bytes: &[u8; 48],
    digest: &[u8; 48],
    k_bytes: &[u8; 48],
) -> (Choice, [u8; 96]) {
    let (sk_ok, mut d) = Fn384::from_be_bytes_nonzero_ct(sk_bytes);
    let z = Fn384::from_limbs_reduced_ct(from_be_bytes48(digest));
    let (cand_ok, sig) = try_sign_candidate384_ct(d, z, k_bytes);
    d.zeroize();
    (sk_ok & cand_ok, sig)
}

/// Constant-time NIST P-384 ECDSA signing (private) key, automatically zeroized on [`Drop`].
pub struct EcdsaP384SigningKey {
    scalar_be: Secret<[u8; 48]>,
    scalar_fn: Fn384,
    verifying: EcdsaP384VerifyingKey,
}

impl fmt::Debug for EcdsaP384SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP384SigningKey")
            .field("scalar", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for EcdsaP384SigningKey {
    #[inline]
    fn zeroize(&mut self) {
        self.scalar_be.zeroize();
        self.scalar_fn.zeroize();
    }
}

impl Drop for EcdsaP384SigningKey {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl EcdsaP384SigningKey {
    /// Generates a uniform random P-384 signing key (`1 <= d < n`) from `rng`.
    #[must_use]
    pub fn generate(rng: &mut SecureRng) -> Self {
        let mut raw = [0u8; 48];
        loop {
            rng.fill_bytes(&mut raw);
            if let Ok(sk) = Self::from_bytes(&raw) {
                raw.zeroize();
                return sk;
            }
        }
    }

    /// Constructs a signing key from a 48-byte big-endian scalar `1 <= d < n` in constant time.
    pub fn from_bytes(bytes: &[u8; 48]) -> Result<Self, EcdsaP384Error> {
        let _dit = crate::dit::DitGuard::enter();
        let (valid, mut d_fn) = Fn384::from_be_bytes_nonzero_ct(bytes);
        if !valid.to_bool() {
            d_fn.zeroize();
            return Err(EcdsaP384Error::InvalidPrivateKey);
        }

        let mut d_limbs = d_fn.to_limbs_ct();
        let pub_pt = ProjectivePoint384::mul_base_ct(d_limbs);
        d_limbs.zeroize();

        Ok(Self {
            scalar_be: Secret::new(*bytes),
            scalar_fn: d_fn,
            verifying: EcdsaP384VerifyingKey { point: pub_pt },
        })
    }

    /// Returns a [`Secret`]-wrapped copy of the 48-byte big-endian private scalar.
    #[must_use]
    #[inline]
    pub const fn to_bytes(&self) -> Secret<[u8; 48]> {
        Secret::new(*self.scalar_be.expose_secret())
    }

    /// Returns the public [`EcdsaP384VerifyingKey`] corresponding to this signing key.
    #[must_use]
    #[inline]
    pub const fn verifying_key(&self) -> &EcdsaP384VerifyingKey {
        &self.verifying
    }

    /// Signs `message` (hashed with SHA-384) using hedged RFC 6979 (`HMAC-SHA384` + 32B `rng` entropy).
    #[must_use]
    pub fn sign(&self, message: &[u8], rng: &mut SecureRng) -> EcdsaP384Signature {
        let digest = sha384(message);
        self.sign_prehash(&digest, rng)
    }

    /// Signs a pre-computed 48-byte SHA-384 `digest` using hedged RFC 6979 (`HMAC-SHA384` + 32B `rng`).
    #[must_use]
    pub fn sign_prehash(&self, digest: &[u8; 48], rng: &mut SecureRng) -> EcdsaP384Signature {
        let mut hedge = [0u8; 32];
        rng.fill_bytes(&mut hedge);
        let sig = self.sign_rfc6979_inner(digest, Some(&hedge));
        hedge.zeroize();
        sig
    }

    /// Signs `message` (hashed with SHA-384) using pure deterministic RFC 6979 (for RFC vector tests).
    #[must_use]
    pub fn sign_deterministic_rfc6979(&self, message: &[u8]) -> EcdsaP384Signature {
        let digest = sha384(message);
        self.sign_prehash_deterministic_rfc6979(&digest)
    }

    /// Signs a 48-byte `digest` using pure deterministic RFC 6979 §3.2 (`HMAC-SHA384`).
    #[must_use]
    pub fn sign_prehash_deterministic_rfc6979(&self, digest: &[u8; 48]) -> EcdsaP384Signature {
        self.sign_rfc6979_inner(digest, None)
    }

    fn sign_rfc6979_inner(
        &self,
        digest: &[u8; 48],
        extra_entropy: Option<&[u8; 32]>,
    ) -> EcdsaP384Signature {
        let _dit = crate::dit::DitGuard::enter();
        let z = Fn384::from_limbs_reduced_ct(from_be_bytes48(digest));
        let mut h1_octets = to_be_bytes48(z.to_limbs_ct());
        let x_octets = self.scalar_be.expose_secret();

        let mut v = [0x01u8; 48];
        let mut k_mac = [0x00u8; 48];

        {
            let mut mac = HmacSha384::new(&k_mac);
            mac.update(&v);
            mac.update(&[0x00]);
            mac.update(x_octets);
            mac.update(&h1_octets);
            if let Some(ent) = extra_entropy {
                mac.update(ent);
            }

            k_mac = mac.finalize();
        }

        v = HmacSha384::mac(&k_mac, &v);

        {
            let mut mac = HmacSha384::new(&k_mac);
            mac.update(&v);
            mac.update(&[0x01]);
            mac.update(x_octets);
            mac.update(&h1_octets);
            if let Some(ent) = extra_entropy {
                mac.update(ent);
            }

            k_mac = mac.finalize();
        }

        v = HmacSha384::mac(&k_mac, &v);
        h1_octets.zeroize();

        loop {
            v = HmacSha384::mac(&k_mac, &v);
            let (ok, rs) = try_sign_candidate384_ct(self.scalar_fn, z, &v);
            if ok.to_bool() {
                v.zeroize();
                k_mac.zeroize();
                return EcdsaP384Signature { rs };
            }

            let mut mac = HmacSha384::new(&k_mac);
            mac.update(&v);
            mac.update(&[0x00]);
            k_mac = mac.finalize();
            v = HmacSha384::mac(&k_mac, &v);
        }
    }
}

/// Validated NIST P-384 ECDSA verifying (public) key.
#[derive(Clone, Copy)]
pub struct EcdsaP384VerifyingKey {
    point: ProjectivePoint384,
}

impl fmt::Debug for EcdsaP384VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP384VerifyingKey")
            .finish_non_exhaustive()
    }
}

impl EcdsaP384VerifyingKey {
    /// IANA TLS 1.3 `NamedGroup` codepoint for `secp384r1` (RFC 8446).
    pub const TLS_NAMED_GROUP: u16 = 0x0018;

    /// IANA TLS 1.3 `SignatureScheme` codepoint for `ecdsa_secp384r1_sha384` (RFC 8446).
    pub const TLS_SIGNATURE_SCHEME: u16 = 0x0503;

    /// Decodes a SEC1 uncompressed (`0x04 || x || y`, 97 bytes) or compressed (`0x02`/`0x03 || x`,
    /// 49 bytes) P-384 public key, verifying `x < p`, `y < p`, and `y^2 == x^3 - 3*x + b`.
    pub fn from_sec1_bytes(sec1: &[u8]) -> Result<Self, EcdsaP384Error> {
        let (x, y) = match sec1.len() {
            97 if sec1.first().copied() == Some(0x04) => {
                let mut xb = [0u8; 48];
                let mut yb = [0u8; 48];
                xb.copy_from_slice(sec1.get(1..49).ok_or(EcdsaP384Error::InvalidPublicKey)?);
                yb.copy_from_slice(sec1.get(49..97).ok_or(EcdsaP384Error::InvalidPublicKey)?);
                let x = Fp384::from_be_bytes(&xb).ok_or(EcdsaP384Error::InvalidPublicKey)?;
                let y = Fp384::from_be_bytes(&yb).ok_or(EcdsaP384Error::InvalidPublicKey)?;
                if !is_on_curve(x, y) {
                    return Err(EcdsaP384Error::InvalidPublicKey);
                }

                (x, y)
            }
            49 if matches!(sec1.first().copied(), Some(0x02 | 0x03)) => {
                let want_odd = sec1.first().copied() == Some(0x03);
                let mut xb = [0u8; 48];
                xb.copy_from_slice(sec1.get(1..49).ok_or(EcdsaP384Error::InvalidPublicKey)?);
                let x = Fp384::from_be_bytes(&xb).ok_or(EcdsaP384Error::InvalidPublicKey)?;
                let rhs = curve_rhs(x);
                let mut y = rhs.sqrt().ok_or(EcdsaP384Error::InvalidPublicKey)?;
                if y == Fp384::ZERO && want_odd {
                    return Err(EcdsaP384Error::InvalidPublicKey);
                }

                let y_odd = (y.to_be_bytes()[47] & 1) != 0;
                if y_odd != want_odd {
                    y = y.neg();
                }

                (x, y)
            }
            _ => return Err(EcdsaP384Error::InvalidPublicKey),
        };

        Ok(Self {
            point: ProjectivePoint384 {
                x,
                y,
                z: Fp384::ONE,
            },
        })
    }

    /// Encodes this public key in 97-byte uncompressed SEC1 form (`0x04 || X || Y`).
    #[must_use]
    pub fn to_sec1_uncompressed(&self) -> [u8; 97] {
        let (_, x, y) = self.point.to_affine_ct();
        let mut out = [0u8; 97];
        out[0] = 0x04;
        out[1..49].copy_from_slice(&x.to_be_bytes());
        out[49..97].copy_from_slice(&y.to_be_bytes());
        out
    }

    /// Encodes this public key as an X.509 `SubjectPublicKeyInfo` DER structure into `out`.
    pub fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), DerError> {
        let sec1 = self.to_sec1_uncompressed();
        write_spki_oid_param(
            out,
            crate::asn1::oid::EC_PUBLIC_KEY,
            crate::asn1::oid::SECP384R1,
            &sec1,
        )
    }

    /// Parses a DER-encoded X.509 `SubjectPublicKeyInfo` containing an ECDSA P-384 public key.
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, EcdsaP384Error> {
        let mut reader = DerReader::new(spki_der);
        let key_bytes = reader
            .read_sequence(|seq| {
                seq.read_sequence(|alg| {
                    let alg_oid = alg.read_oid()?;
                    let curve_oid = alg.read_oid()?;
                    if alg_oid != crate::asn1::oid::EC_PUBLIC_KEY
                        || curve_oid != crate::asn1::oid::SECP384R1
                    {
                        return Err(DerError::InvalidOid);
                    }

                    Ok(())
                })?;

                seq.read_bit_string_bytes()
            })
            .map_err(EcdsaP384Error::Der)?;
        reader.finish().map_err(EcdsaP384Error::Der)?;
        Self::from_sec1_bytes(key_bytes)
    }

    /// Verifies a fixed-width 96-byte `(r || s)` ECDSA signature against a pre-hashed digest.
    pub fn verify_prehash_fixed(
        &self,
        digest: &[u8],
        sig_rs: &[u8; 96],
    ) -> Result<(), EcdsaP384Error> {
        let mut r_bytes = [0u8; 48];
        let mut s_bytes = [0u8; 48];
        r_bytes.copy_from_slice(&sig_rs[..48]);
        s_bytes.copy_from_slice(&sig_rs[48..96]);

        let r_limbs = from_be_bytes48(&r_bytes);
        let r = Fn384::from_nonzero_limbs(r_limbs).ok_or(EcdsaP384Error::InvalidSignature)?;
        let s = Fn384::from_nonzero_limbs(from_be_bytes48(&s_bytes))
            .ok_or(EcdsaP384Error::InvalidSignature)?;

        let mut z_bytes = [0u8; 48];
        if digest.len() >= 48 {
            if let Some(src) = digest.get(..48) {
                z_bytes.copy_from_slice(src);
            }
        } else {
            let start = 48 - digest.len();
            if let Some(dst) = z_bytes.get_mut(start..) {
                dst.copy_from_slice(digest);
            }
        }

        let z = Fn384::from_limbs_reduced_ct(from_be_bytes48(&z_bytes));

        let s_inv = s.invert_ct();
        let u1 = z.mul(s_inv).to_limbs_ct();
        let u2 = r.mul(s_inv).to_limbs_ct();

        let pt = ProjectivePoint384::double_scalar_mul_vartime(u1, u2, &self.point);
        if pt.z == Fp384::ZERO {
            return Err(EcdsaP384Error::VerificationFailed);
        }

        let r_fp = Fp384::from_limbs(r_limbs).ok_or(EcdsaP384Error::VerificationFailed)?;
        let mut ok = pt.x == r_fp.mul(pt.z);
        let (r_plus_n, carry) = add6(r_limbs, N_MOD);

        if carry == 0
            && let Some(rn_fp) = Fp384::from_limbs(r_plus_n)
        {
            ok |= pt.x == rn_fp.mul(pt.z);
        }

        if ok {
            Ok(())
        } else {
            Err(EcdsaP384Error::VerificationFailed)
        }
    }

    /// Verifies a strict ASN.1 DER `Ecdsa-Sig-Value` against a pre-hashed digest.
    pub fn verify_prehash_der(&self, digest: &[u8], der_sig: &[u8]) -> Result<(), EcdsaP384Error> {
        let sig = EcdsaP384Signature::from_der(der_sig)?;
        self.verify_prehash_fixed(digest, &sig.rs)
    }

    /// Verifies a DER-encoded ECDSA-P384 signature over `message` hashed with SHA-384.
    pub fn verify_der_sha384(&self, message: &[u8], der_sig: &[u8]) -> Result<(), EcdsaP384Error> {
        let digest = sha384(message);
        self.verify_prehash_der(&digest, der_sig)
    }

    /// Verifies a DER-encoded ECDSA-P384 signature over `message` hashed with SHA-512.
    pub fn verify_der_sha512(&self, message: &[u8], der_sig: &[u8]) -> Result<(), EcdsaP384Error> {
        let digest = sha512(message);
        self.verify_prehash_der(&digest, der_sig)
    }

    /// Verifies a fixed 96-byte `(r || s)` ECDSA-P384 signature over `message` hashed with SHA-384.
    pub fn verify_fixed_sha384(
        &self,
        message: &[u8],
        sig_rs: &[u8; 96],
    ) -> Result<(), EcdsaP384Error> {
        let digest = sha384(message);
        self.verify_prehash_fixed(&digest, sig_rs)
    }
}

// =============================================================================
// Constant-Time P-384 ECDHE (`secp384r1`, RFC 8446 §4.2.8.2 & §7.4.2)
// =============================================================================

/// Validated 97-byte uncompressed SEC1 (`0x04 || X || Y`) P-384 ECDHE public share.
#[derive(Clone, Copy)]
pub struct P384PublicKey {
    sec1: [u8; 97],
    point: ProjectivePoint384,
}

impl PartialEq for P384PublicKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.sec1 == other.sec1
    }
}

impl Eq for P384PublicKey {}

impl fmt::Debug for P384PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P384PublicKey").finish_non_exhaustive()
    }
}

impl P384PublicKey {
    pub const LEN: usize = 97;

    /// Parses and validates a 97-byte uncompressed SEC1 (`0x04 || X || Y`) ECDHE key share.
    pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self, EcdsaP384Error> {
        if bytes.len() != Self::LEN || bytes.first().copied() != Some(0x04) {
            return Err(EcdsaP384Error::InvalidPublicKey);
        }

        let vk = EcdsaP384VerifyingKey::from_sec1_bytes(bytes)?;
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

/// Ephemeral or static NIST P-384 ECDHE secret key, automatically zeroized on [`Drop`].
pub struct P384SecretKey {
    scalar_limbs: [u64; 6],
}

impl fmt::Debug for P384SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P384SecretKey")
            .field("scalar", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for P384SecretKey {
    #[inline]
    fn zeroize(&mut self) {
        self.scalar_limbs.zeroize();
    }
}

impl Drop for P384SecretKey {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl P384SecretKey {
    /// Generates a uniform random P-384 ECDHE secret key (`1 <= d < n`) from `rng`.
    #[must_use]
    pub fn generate(rng: &mut SecureRng) -> Self {
        let mut raw = [0u8; 48];
        loop {
            rng.fill_bytes(&mut raw);
            if let Ok(sk) = Self::from_bytes(&raw) {
                raw.zeroize();
                return sk;
            }
        }
    }

    /// Constructs an ECDHE secret key from 48 big-endian bytes (`1 <= d < n`) in constant time.
    pub fn from_bytes(bytes: &[u8; 48]) -> Result<Self, EcdsaP384Error> {
        let _dit = crate::dit::DitGuard::enter();
        let (valid, mut d_fn) = Fn384::from_be_bytes_nonzero_ct(bytes);
        if !valid.to_bool() {
            d_fn.zeroize();
            return Err(EcdsaP384Error::InvalidPrivateKey);
        }

        let scalar_limbs = d_fn.to_limbs_ct();
        d_fn.zeroize();
        Ok(Self { scalar_limbs })
    }

    /// Derives the 97-byte uncompressed SEC1 (`0x04 || X || Y`) public key share in constant time.
    #[must_use]
    pub fn public_key(&self) -> P384PublicKey {
        let _dit = crate::dit::DitGuard::enter();
        let pt = ProjectivePoint384::mul_base_ct(self.scalar_limbs);
        let (_, x, y) = pt.to_affine_ct();
        let mut sec1 = [0u8; 97];
        sec1[0] = 0x04;
        sec1[1..49].copy_from_slice(&x.to_be_bytes());
        sec1[49..97].copy_from_slice(&y.to_be_bytes());

        P384PublicKey {
            sec1,
            point: ProjectivePoint384 {
                x,
                y,
                z: Fp384::ONE,
            },
        }
    }

    /// Computes the raw 48-byte big-endian ECDH shared secret `x([d] peer_pub)` in constant time.
    pub fn diffie_hellman(
        &self,
        peer_pub: &P384PublicKey,
    ) -> Result<Secret<[u8; 48]>, EcdsaP384Error> {
        let (ok, shared) = self.diffie_hellman_ct(peer_pub);
        if !ok.to_bool() {
            return Err(EcdsaP384Error::InvalidPublicKey);
        }

        Ok(shared)
    }

    /// Branchless ECDH returning `(not_infinity, Secret<[u8; 48]>)` (used directly by `ctgrind`).
    #[doc(hidden)]
    pub fn diffie_hellman_ct(&self, peer_pub: &P384PublicKey) -> (Choice, Secret<[u8; 48]>) {
        let _dit = crate::dit::DitGuard::enter();
        let mut shared_pt = ProjectivePoint384::mul_ct(&peer_pub.point, self.scalar_limbs);
        let (not_inf, mut x, mut y) = shared_pt.to_affine_ct();
        shared_pt.zeroize();
        y.zeroize();
        let x_bytes = Secret::new(x.to_be_bytes());
        x.zeroize();
        (not_inf, x_bytes)
    }
}

#[inline]
fn curve_rhs(x: Fp384) -> Fp384 {
    let x2 = x.square();
    let x3 = x2.mul(x);
    x3.sub(x).sub(x).sub(x).add(Fp384::B)
}

#[inline]
const fn curve_rhs_const(x: Fp384) -> Fp384 {
    let x2 = x.square_const();
    let x3 = x2.mul_const(x);
    x3.sub_const(x)
        .sub_const(x)
        .sub_const(x)
        .add_const(Fp384::B)
}

#[inline]
fn is_on_curve(x: Fp384, y: Fp384) -> bool {
    y.square() == curve_rhs(x)
}

#[inline]
const fn is_on_curve_const(x: Fp384, y: Fp384) -> bool {
    let lhs = y.square_const().0;
    let rhs = curve_rhs_const(x).0;
    lhs[0] == rhs[0]
        && lhs[1] == rhs[1]
        && lhs[2] == rhs[2]
        && lhs[3] == rhs[3]
        && lhs[4] == rhs[4]
        && lhs[5] == rhs[5]
}
