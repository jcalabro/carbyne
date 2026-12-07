//! Verification-only ECDSA over NIST P-384 (`secp384r1`) for X.509 `WebPKI` chains and TLS 1.3.
//!
//! > **Post-Quantum Notice:** ECDSA-P384 is verification-only here for `WebPKI` intermediate/root
//! > CA certificates (e.g. ISRG Root X2 / Let's Encrypt E5/E6) and CNSA transition chains.
//! > For new signatures, prefer [`crate::mldsa::MlDsa65`] / [`crate::mldsa::MlDsa87`] or
//! > [`crate::pq::Ed25519MlDsa65`].
//!
//! 100% `#![forbid(unsafe_code)]`.

use core::fmt;

use crate::asn1::{DerError, DerReader};
use crate::sha2::{sha384, sha512};

/// Prime modulus `p = 2^384 - 2^128 - 2^96 + 2^32 - 1`.
const P_MOD: [u64; 6] = [
    0x0000_0000_ffff_ffff,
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

/// Error returned by ECDSA-P384 key decoding or signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcdsaP384Error {
    InvalidPublicKey,
    InvalidSignature,
    Der(DerError),
    VerificationFailed,
}

impl fmt::Display for EcdsaP384Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => f.write_str("invalid SEC1 P-384 public key"),
            Self::InvalidSignature => f.write_str("invalid ECDSA-P384 signature encoding or range"),
            Self::Der(e) => write!(f, "invalid DER ECDSA signature: {e}"),
            Self::VerificationFailed => f.write_str("ECDSA-P384 signature verification failed"),
        }
    }
}

impl core::error::Error for EcdsaP384Error {}

// =============================================================================
// 384-bit Unsigned Limb Helpers & Montgomery Arithmetic (`GF(p)` and `GF(n)`)
// =============================================================================

#[inline]
#[allow(clippy::indexing_slicing)]
const fn overflowing_add6(a: [u64; 6], b: [u64; 6]) -> ([u64; 6], bool) {
    let mut out = [0u64; 6];
    let mut carry = false;
    let mut i = 0usize;
    while i < 6 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry as u64);
        out[i] = s2;
        carry = c1 || c2;
        i += 1;
    }
    (out, carry)
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn overflowing_sub6(a: [u64; 6], b: [u64; 6]) -> ([u64; 6], bool) {
    let mut out = [0u64; 6];
    let mut borrow = false;
    let mut i = 0usize;
    while i < 6 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow as u64);
        out[i] = d2;
        borrow = b1 || b2;
        i += 1;
    }
    (out, borrow)
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn is_zero6(a: [u64; 6]) -> bool {
    (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) == 0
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
#[allow(clippy::indexing_slicing)]
const fn bit6(a: [u64; 6], bit_idx: u32) -> bool {
    let limb = (bit_idx / 64) as usize;
    let shift = bit_idx % 64;
    ((a[limb] >> shift) & 1) != 0
}

#[inline]
const fn add_mod(a: [u64; 6], b: [u64; 6], m: [u64; 6]) -> [u64; 6] {
    let (sum, carry) = overflowing_add6(a, b);
    let (sub, borrow) = overflowing_sub6(sum, m);
    if carry || !borrow { sub } else { sum }
}

#[inline]
const fn sub_mod(a: [u64; 6], b: [u64; 6], m: [u64; 6]) -> [u64; 6] {
    let (diff, borrow) = overflowing_sub6(a, b);
    if borrow {
        overflowing_add6(diff, m).0
    } else {
        diff
    }
}

#[inline]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]
const fn mont_mul(a: [u64; 6], b: [u64; 6], m: [u64; 6], inv64: u64) -> [u64; 6] {
    let mut t = [0u64; 7];
    let mut i = 0usize;
    while i < 6 {
        let ai = a[i] as u128;
        let mut carry = 0u128;
        let mut j = 0usize;
        while j < 6 {
            let v = (t[j] as u128) + ai * (b[j] as u128) + carry;
            t[j] = v as u64;
            carry = v >> 64;
            j += 1;
        }
        let hi_sum = (t[6] as u128) + carry;
        t[6] = hi_sum as u64;
        let top_carry = (hi_sum >> 64) as u64;

        let u = t[0].wrapping_mul(inv64) as u128;
        let mut c2 = ((t[0] as u128) + u * (m[0] as u128)) >> 64;
        let mut k = 1usize;
        while k < 6 {
            let v = (t[k] as u128) + u * (m[k] as u128) + c2;
            t[k - 1] = v as u64;
            c2 = v >> 64;
            k += 1;
        }
        let v6 = (t[6] as u128) + c2;
        t[5] = v6 as u64;
        t[6] = top_carry + ((v6 >> 64) as u64);
        i += 1;
    }

    let res = [t[0], t[1], t[2], t[3], t[4], t[5]];
    let (sub, borrow) = overflowing_sub6(res, m);
    if t[6] != 0 || !borrow { sub } else { res }
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn mont_pow(
    base: [u64; 6],
    exp: [u64; 6],
    r_one: [u64; 6],
    m: [u64; 6],
    inv64: u64,
) -> [u64; 6] {
    let mut acc = r_one;
    let mut limb_idx = 6usize;
    while limb_idx > 0 {
        limb_idx -= 1;
        let word = exp[limb_idx];
        let mut bit = 64u32;
        while bit > 0 {
            bit -= 1;
            acc = mont_mul(acc, acc, m, inv64);
            if ((word >> bit) & 1) != 0 {
                acc = mont_mul(acc, base, m, inv64);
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

impl Fp384 {
    const ZERO: Self = Self([0; 6]);
    const ONE: Self = Self(P_R);
    const B: Self = Self(P_B_MONT);

    #[inline]
    const fn from_limbs(u: [u64; 6]) -> Option<Self> {
        let (_, borrow) = overflowing_sub6(u, P_MOD);
        if !borrow {
            return None; // u >= p
        }
        Some(Self(mont_mul(u, P_R2, P_MOD, P_INV64)))
    }

    #[inline]
    const fn from_be_bytes(bytes: &[u8; 48]) -> Option<Self> {
        Self::from_limbs(from_be_bytes48(bytes))
    }

    #[inline]
    const fn to_be_bytes(self) -> [u8; 48] {
        let raw = mont_mul(self.0, [1, 0, 0, 0, 0, 0], P_MOD, P_INV64);
        to_be_bytes48(raw)
    }

    #[inline]
    const fn add(self, rhs: Self) -> Self {
        Self(add_mod(self.0, rhs.0, P_MOD))
    }

    #[inline]
    const fn sub(self, rhs: Self) -> Self {
        Self(sub_mod(self.0, rhs.0, P_MOD))
    }

    #[inline]
    const fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    const fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(self.0, rhs.0, P_MOD, P_INV64))
    }

    #[inline]
    const fn square(self) -> Self {
        self.mul(self)
    }

    /// Square root in `GF(p)`: since `p == 3 (mod 4)`, `sqrt(a) = a^((p + 1) / 4)`.
    fn sqrt(self) -> Option<Self> {
        const P_PLUS_1_DIV_4: [u64; 6] = [
            0x0000_0000_4000_0000,
            0xbfff_ffff_c000_0000,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x3fff_ffff_ffff_ffff,
        ];
        let root = Self(mont_pow(self.0, P_PLUS_1_DIV_4, P_R, P_MOD, P_INV64));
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

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fn384([u64; 6]);

impl Fn384 {
    #[inline]
    const fn from_nonzero_limbs(u: [u64; 6]) -> Option<Self> {
        if is_zero6(u) {
            return None;
        }
        let (_, borrow) = overflowing_sub6(u, N_MOD);
        if !borrow {
            return None;
        }
        Some(Self(mont_mul(u, N_R2, N_MOD, N_INV64)))
    }

    #[inline]
    const fn from_limbs_reduced(u: [u64; 6]) -> Self {
        let (sub, borrow) = overflowing_sub6(u, N_MOD);
        let reduced = if borrow { u } else { sub };
        Self(mont_mul(reduced, N_R2, N_MOD, N_INV64))
    }

    #[inline]
    const fn to_limbs(self) -> [u64; 6] {
        mont_mul(self.0, [1, 0, 0, 0, 0, 0], N_MOD, N_INV64)
    }

    #[inline]
    const fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(self.0, rhs.0, N_MOD, N_INV64))
    }

    /// `self^(n - 2) mod n`.
    #[inline]
    const fn invert(self) -> Self {
        const N_MINUS_2: [u64; 6] = [
            0xecec_196a_ccc5_2971,
            0x581a_0db2_48b0_a77a,
            0xc763_4d81_f437_2ddf,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
        ];
        Self(mont_pow(self.0, N_MINUS_2, N_R, N_MOD, N_INV64))
    }
}

// =============================================================================
// Complete Projective P-384 Point Arithmetic (Renes-Costello-Batina 2015 Alg. 4 & 6)
// =============================================================================

#[derive(Clone, Copy)]
struct ProjectivePoint384 {
    x: Fp384,
    y: Fp384,
    z: Fp384,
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

    /// Complete prime-order addition for `a = -3` (valid for ALL points including `P == Q`,
    /// `P == -Q`, and identity).
    #[allow(clippy::many_single_char_names)]
    const fn add(&self, rhs: &Self) -> Self {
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

    /// Complete prime-order doubling for `a = -3` (Renes-Costello-Batina 2015 Alg. 6, valid for
    /// ALL points including `IDENTITY`).
    #[allow(clippy::many_single_char_names)]
    const fn double(&self) -> Self {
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

    /// Simultaneous 2-bit Shamir scalar multiplication `u1 * G + u2 * Q` (public inputs during verify).
    fn double_scalar_mul(u1: [u64; 6], u2: [u64; 6], q: &Self) -> Self {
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
        let mut bit_idx = 384u32;
        while bit_idx > 0 {
            bit_idx -= 2;
            if started {
                acc = acc.double().double();
            }
            let w1 = (usize::from(bit6(u1, bit_idx + 1)) << 1) | usize::from(bit6(u1, bit_idx));
            let w2 = (usize::from(bit6(u2, bit_idx + 1)) << 1) | usize::from(bit6(u2, bit_idx));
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
    ///
    /// Per FIPS 186-4, digests longer than 48 bytes (e.g. SHA-512) are truncated to their leftmost
    /// 48 bytes; shorter digests are left-padded with zeros.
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
        let z = Fn384::from_limbs_reduced(from_be_bytes48(&z_bytes));

        let s_inv = s.invert();
        let u1 = z.mul(s_inv).to_limbs();
        let u2 = r.mul(s_inv).to_limbs();

        let pt = ProjectivePoint384::double_scalar_mul(u1, u2, &self.point);
        if pt.z == Fp384::ZERO {
            return Err(EcdsaP384Error::VerificationFailed);
        }

        // Inversion-free projective verification `(pt.x / pt.z mod p) mod n == r` (`n < p < 2*n`).
        let r_fp = Fp384::from_limbs(r_limbs).ok_or(EcdsaP384Error::VerificationFailed)?;
        let mut ok = pt.x == r_fp.mul(pt.z);
        let (r_plus_n, carry) = overflowing_add6(r_limbs, N_MOD);
        if !carry && let Some(rn_fp) = Fp384::from_limbs(r_plus_n) {
            ok |= pt.x == rn_fp.mul(pt.z);
        }

        if ok {
            Ok(())
        } else {
            Err(EcdsaP384Error::VerificationFailed)
        }
    }

    /// Verifies a strict ASN.1 DER `Ecdsa-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`)
    /// against a pre-hashed digest.
    pub fn verify_prehash_der(&self, digest: &[u8], der_sig: &[u8]) -> Result<(), EcdsaP384Error> {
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
        self.verify_prehash_fixed(digest, &rs)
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

#[inline]
const fn curve_rhs(x: Fp384) -> Fp384 {
    let x2 = x.square();
    let x3 = x2.mul(x);
    let x3_m3x = x3.sub(x).sub(x).sub(x);
    x3_m3x.add(Fp384::B)
}

#[inline]
fn is_on_curve(x: Fp384, y: Fp384) -> bool {
    y.square() == curve_rhs(x)
}
