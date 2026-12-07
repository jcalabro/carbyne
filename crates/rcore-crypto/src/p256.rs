//! Verification-only ECDSA over NIST P-256 (`secp256r1` / `prime256v1`) for X.509 and TLS 1.3.
//!
//! > **Post-Quantum Notice:** ECDSA-P256 is verification-only here for legacy X.509 certificate
//! > chains. For new signatures, prefer [`crate::mldsa::MlDsa65`] / [`crate::mldsa::MlDsa87`] or
//! > [`crate::pq::Ed25519MlDsa65`].
//!
//! Dogfoods [`rcore_math::U256`] and [`crate::asn1::DerReader`]. 100% `#![forbid(unsafe_code)]`.

use core::fmt;

use rcore_math::U256;

use crate::asn1::{DerError, DerReader};
use crate::sha2::{sha256, sha384};
use crate::subtle::{Choice, ConditionallySelectable};

/// Prime modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
const P_MOD: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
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
const P_INV64: u64 = 0x0000_0000_0000_0001;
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

/// Error returned by ECDSA-P256 key decoding or signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcdsaP256Error {
    InvalidPublicKey,
    InvalidSignature,
    Der(DerError),
    VerificationFailed,
}

impl fmt::Display for EcdsaP256Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => f.write_str("invalid SEC1 P-256 public key"),
            Self::InvalidSignature => f.write_str("invalid ECDSA-P256 signature encoding or range"),
            Self::Der(e) => write!(f, "invalid DER ECDSA signature: {e}"),
            Self::VerificationFailed => f.write_str("ECDSA-P256 signature verification failed"),
        }
    }
}

impl core::error::Error for EcdsaP256Error {}

// =============================================================================
// Generic 256-bit Montgomery Arithmetic (`GF(p)` and `GF(n)`)
// =============================================================================

#[inline]
const fn add_mod(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (sum, carry) = U256(a).overflowing_add(U256(b));
    let (sub, borrow) = sum.overflowing_sub(U256(m));
    if carry || !borrow { sub.0 } else { sum.0 }
}

#[inline]
const fn sub_mod(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (diff, borrow) = U256(a).overflowing_sub(U256(b));
    if borrow {
        diff.overflowing_add(U256(m)).0.0
    } else {
        diff.0
    }
}

#[inline]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]
const fn mont_mul(a: [u64; 4], b: [u64; 4], m: [u64; 4], inv64: u64) -> [u64; 4] {
    let mut t = [0u64; 5];
    let mut i = 0usize;
    while i < 4 {
        let ai = a[i] as u128;
        let mut carry = 0u128;
        let mut j = 0usize;
        while j < 4 {
            let v = (t[j] as u128) + ai * (b[j] as u128) + carry;
            t[j] = v as u64;
            carry = v >> 64;
            j += 1;
        }
        let hi_sum = (t[4] as u128) + carry;
        t[4] = hi_sum as u64;
        let top_carry = (hi_sum >> 64) as u64;

        let u = t[0].wrapping_mul(inv64) as u128;
        let mut c2 = ((t[0] as u128) + u * (m[0] as u128)) >> 64;
        let mut k = 1usize;
        while k < 4 {
            let v = (t[k] as u128) + u * (m[k] as u128) + c2;
            t[k - 1] = v as u64;
            c2 = v >> 64;
            k += 1;
        }
        let v4 = (t[4] as u128) + c2;
        t[3] = v4 as u64;
        t[4] = top_carry + ((v4 >> 64) as u64);
        i += 1;
    }

    let res = U256([t[0], t[1], t[2], t[3]]);
    let (sub, borrow) = res.overflowing_sub(U256(m));
    if t[4] != 0 || !borrow { sub.0 } else { res.0 }
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn mont_pow(
    base: [u64; 4],
    exp: [u64; 4],
    r_one: [u64; 4],
    m: [u64; 4],
    inv64: u64,
) -> [u64; 4] {
    let mut acc = r_one;
    let mut limb_idx = 4usize;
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
struct Fp([u64; 4]);

impl Fp {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self(P_R);
    const B: Self = Self(P_B_MONT);

    #[inline]
    const fn from_u256(u: U256) -> Option<Self> {
        let (_, borrow) = u.overflowing_sub(U256(P_MOD));
        if !borrow {
            return None; // u >= p
        }
        Some(Self(mont_mul(u.0, P_R2, P_MOD, P_INV64)))
    }

    #[inline]
    const fn from_be_bytes(bytes: &[u8; 32]) -> Option<Self> {
        Self::from_u256(U256::from_be_bytes(*bytes))
    }

    #[inline]
    const fn to_be_bytes(self) -> [u8; 32] {
        let raw = mont_mul(self.0, [1, 0, 0, 0], P_MOD, P_INV64);
        U256(raw).to_be_bytes()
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
        const P_PLUS_1_DIV_4: [u64; 4] = [
            0x0000_0000_0000_0000,
            0x0000_0000_4000_0000,
            0x4000_0000_0000_0000,
            0x3fff_ffff_c000_0000,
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
struct Fn256([u64; 4]);

impl Fn256 {
    #[inline]
    const fn from_nonzero_u256(u: U256) -> Option<Self> {
        if u.is_zero() {
            return None;
        }
        let (_, borrow) = u.overflowing_sub(U256(N_MOD));
        if !borrow {
            return None;
        }
        Some(Self(mont_mul(u.0, N_R2, N_MOD, N_INV64)))
    }

    #[inline]
    const fn from_u256_reduced(u: U256) -> Self {
        let (sub, borrow) = u.overflowing_sub(U256(N_MOD));
        let reduced = if borrow { u.0 } else { sub.0 };
        Self(mont_mul(reduced, N_R2, N_MOD, N_INV64))
    }

    #[inline]
    const fn to_u256(self) -> U256 {
        U256(mont_mul(self.0, [1, 0, 0, 0], N_MOD, N_INV64))
    }

    #[inline]
    const fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(self.0, rhs.0, N_MOD, N_INV64))
    }

    /// `self^(n - 2) mod n`.
    #[inline]
    const fn invert(self) -> Self {
        const N_MINUS_2: [u64; 4] = [
            0xf3b9_cac2_fc63_254f,
            0xbce6_faad_a717_9e84,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_0000_0000,
        ];
        Self(mont_pow(self.0, N_MINUS_2, N_R, N_MOD, N_INV64))
    }
}

// =============================================================================
// Complete Projective P-256 Point Arithmetic (Renes-Costello-Batina 2015 Alg. 4 & 6)
// =============================================================================

#[derive(Clone, Copy)]
struct ProjectivePoint {
    x: Fp,
    y: Fp,
    z: Fp,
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

    /// Simultaneous 2-bit Shamir scalar multiplication `u1 * G + u2 * Q` (public inputs during verify).
    fn double_scalar_mul(u1: U256, u2: U256, q: &Self) -> Self {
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
        let mut bit_idx = 256u32;
        while bit_idx > 0 {
            bit_idx -= 2;
            if started {
                acc = acc.double().double();
            }
            let w1 = (usize::from(u1.bit(bit_idx + 1)) << 1) | usize::from(u1.bit(bit_idx));
            let w2 = (usize::from(u2.bit(bit_idx + 1)) << 1) | usize::from(u2.bit(bit_idx));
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
    ///
    /// Per FIPS 186-4, digests longer than 32 bytes (e.g. SHA-384) are truncated to their leftmost
    /// 32 bytes; shorter digests are left-padded with zeros.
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
        let z = Fn256::from_u256_reduced(U256::from_be_bytes(z_bytes));

        let s_inv = s.invert();
        let u1 = z.mul(s_inv).to_u256();
        let u2 = r.mul(s_inv).to_u256();

        let pt = ProjectivePoint::double_scalar_mul(u1, u2, &self.point);
        if pt.z == Fp::ZERO {
            return Err(EcdsaP256Error::VerificationFailed);
        }

        // Inversion-free projective verification `(pt.x / pt.z mod p) mod n == r` (`n < p < 2*n`).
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

    /// Verifies a strict ASN.1 DER `Ecdsa-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`)
    /// against a pre-hashed digest.
    pub fn verify_prehash_der(&self, digest: &[u8], der_sig: &[u8]) -> Result<(), EcdsaP256Error> {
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
        self.verify_prehash_fixed(digest, &rs)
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

#[inline]
const fn curve_rhs(x: Fp) -> Fp {
    // x^3 - 3*x + b
    let x2 = x.square();
    let x3 = x2.mul(x);
    let x3_m3x = x3.sub(x).sub(x).sub(x);
    x3_m3x.add(Fp::B)
}

#[inline]
fn is_on_curve(x: Fp, y: Fp) -> bool {
    y.square() == curve_rhs(x)
}

#[inline]
pub(crate) fn _use_ct_select_p256(a: u64, b: u64, c: Choice) -> u64 {
    u64::ct_select(&a, &b, c)
}
