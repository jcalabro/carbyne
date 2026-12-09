//! NIST FIPS 204 ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) post-quantum digital signatures.
//!
//! - **Recommended default:** [`MlDsa65`] (NIST Security Category 3) or hybrid
//!   [`crate::pq::Ed25519MlDsa65`].
//! - **CNSA 2.0 / Category 5:** [`MlDsa87`].
//! - 100% `#![forbid(unsafe_code)]`, zero hidden heap allocations, supports both hedged
//!   (recommended, explicit [`RngCore`]) and deterministic signing, full FIPS 204 pure ML-DSA
//!   context domain separation (`0x00 || len(ctx) || ctx || M`), and optional [`Scratch`]-backed
//!   matrix caching (`sign_in`) for ~4x faster signing without large stack frames.

use core::fmt;

use carbyne_alloc::{AllocError, Scratch};
use carbyne_rand::RngCore;
use carbyne_sys::CpuFeatures;

use crate::secret::{SecretBytes, Zeroize};
use crate::sha3::{Shake128, Shake128x4, Shake256, Shake256x4};
use crate::subtle::{Choice, ConstantTimeEq, ct_eq, ct_ge_u32, ct_gt_u32, ct_le_u32};

const Q: i32 = 8_380_417;

/// `Q^-1 mod 2^32 = 58_728_449` (for signed Montgomery reduction).
const QINV: i32 = 58_728_449;

/// `2^64 mod Q = 2_365_951` (converts Montgomery-reduced product back to standard domain).
const R2_MOD_Q: i32 = 2_365_951;

/// `(256^-1 * 2^32) mod Q = 16_382`.
const INV_N_MONT: i32 = 16_382;

const N: usize = 256;
const D_BITS: u32 = 13;

/// `(1753^BitRev8(k) * 2^32) mod 8380417` for `k in 0..256` (FIPS 204 §8.5, Montgomery-scaled).
const ZETAS_MONT: [i32; 256] = build_zetas_mont();

/// `((Q - 1753^BitRev8(k)) * 2^32) mod 8380417` for `k in 0..256` (inverse NTT twiddles).
const NEG_ZETAS_MONT: [i32; 256] = build_neg_zetas_mont();

const fn bitrev8(mut x: usize) -> u32 {
    let mut r = 0u32;
    let mut i = 0;
    while i < 8 {
        #[allow(clippy::cast_possible_truncation)]
        {
            r = (r << 1) | ((x & 1) as u32);
        }

        x >>= 1;
        i += 1;
    }

    r
}

const fn pow_mod_q(mut base: i64, mut exp: u32) -> i32 {
    let mut acc = 1i64;
    let q = Q as i64;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = (acc * base) % q;
        }

        base = (base * base) % q;
        exp >>= 1;
    }

    #[allow(clippy::cast_possible_truncation)]
    {
        acc as i32
    }
}

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const fn build_zetas_mont() -> [i32; 256] {
    let mut out = [0i32; 256];
    let q = Q as i64;
    let mut k = 0usize;

    while k < 256 {
        let z = pow_mod_q(1753, bitrev8(k)) as i64;
        out[k] = ((z << 32) % q) as i32;
        k += 1;
    }

    out
}

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const fn build_neg_zetas_mont() -> [i32; 256] {
    let mut out = [0i32; 256];
    let q = Q as i64;
    let mut k = 0usize;

    while k < 256 {
        let z = (Q - pow_mod_q(1753, bitrev8(k))) as i64;
        out[k] = ((z << 32) % q) as i32;
        k += 1;
    }

    out
}

/// Error returned by ML-DSA key parsing, signing, or verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsaError {
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidSignature,
    ContextTooLong,
    VerificationFailed,
    Alloc(AllocError),
}

impl fmt::Display for MlDsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidPublicKey => "invalid ML-DSA public key length",
            Self::InvalidSecretKey => "invalid ML-DSA secret key encoding",
            Self::InvalidSignature => "invalid ML-DSA signature length or hint encoding",
            Self::ContextTooLong => "ML-DSA context string exceeds 255 bytes",
            Self::VerificationFailed => "ML-DSA signature verification failed",
            Self::Alloc(_) => "ML-DSA scratch allocation failed",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for MlDsaError {}

// =============================================================================
// Polynomial Arithmetic in R_q = Z_8380417[X] / (X^256 + 1)
// =============================================================================

#[derive(Clone, Copy)]
pub(crate) struct Poly(pub(crate) [i32; N]);

impl Default for Poly {
    #[inline]
    fn default() -> Self {
        Self([0i32; N])
    }
}

impl Zeroize for Poly {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Constant-time signed Montgomery reduction: returns `r ≡ a * 2^-32 (mod Q)` in `(-Q, Q)`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    (a.wrapping_sub((t as i64).wrapping_mul(Q as i64)) >> 32) as i32
}

/// Constant-time centered Barrett-like reduction for `|a| < 2^30` into `(-Q, Q)`.
#[inline]
const fn reduce32(a: i32) -> i32 {
    let t = a.wrapping_add(1 << 22) >> 23;
    a.wrapping_sub(t.wrapping_mul(Q))
}

/// Constant-time conditional `+ Q` if `a < 0`.
#[inline]
const fn caddq(a: i32) -> i32 {
    a.wrapping_add((a >> 31) & Q)
}

/// Constant-time reduction of `|a| < 2^30` into `[0, Q)`.
#[inline]
const fn mod_pos(a: i32) -> i32 {
    let r = caddq(reduce32(a));
    let d = r.wrapping_sub(Q);
    d.wrapping_add(Q & (d >> 31))
}

#[inline]
const fn mod_add(a: i32, b: i32) -> i32 {
    let s = a.wrapping_add(b);
    let d = s.wrapping_sub(Q);
    d.wrapping_add(Q & (d >> 31))
}

#[inline]
const fn mod_sub(a: i32, b: i32) -> i32 {
    let d = a.wrapping_sub(b);
    d.wrapping_add(Q & (d >> 31))
}

/// Constant-time, division-free `(a * b) mod Q` for `a, b in [0, Q)` via Montgomery reduction.
#[inline]
const fn mod_mul(lhs: i32, rhs: i32) -> i32 {
    let prod = montgomery_reduce((lhs as i64).wrapping_mul(rhs as i64));
    let reduced = montgomery_reduce((prod as i64).wrapping_mul(R2_MOD_Q as i64));
    let pos = caddq(reduced);
    let diff = pos.wrapping_sub(Q);
    diff.wrapping_add(Q & (diff >> 31))
}

/// Branchless centered representative `a mod+- Q` in `(-Q/2, Q/2]` for `a in [0, Q)`.
#[inline]
const fn center(a: i32) -> i32 {
    let mask = ((Q - 1) / 2).wrapping_sub(a) >> 31;
    a.wrapping_sub(Q & mask)
}

/// Branchless `|s|` for bounded signed values (`|s| < Q`).
#[inline]
const fn branchless_abs_i32(s: i32) -> i32 {
    let sign = s >> 31;
    (s ^ sign).wrapping_sub(sign)
}

/// Branchless infinity norm `max_i |center(p[i])|` for `p[i] in [0, Q)`.
#[allow(clippy::indexing_slicing)]
const fn inf_norm(p: &Poly) -> i32 {
    let mut max_v = 0i32;
    let mut i = 0usize;
    while i < N {
        let v = branchless_abs_i32(center(p.0[i]));
        let gt = max_v.wrapping_sub(v) >> 31;
        max_v = (v & gt) | (max_v & !gt);
        i += 1;
    }

    max_v
}

impl Poly {
    #[inline]
    #[allow(clippy::indexing_slicing)]
    const fn add(&self, rhs: &Self) -> Self {
        let mut out = Self([0i32; N]);
        let mut i = 0usize;
        while i < N {
            out.0[i] = mod_add(self.0[i], rhs.0[i]);
            i += 1;
        }

        out
    }

    #[inline]
    #[allow(clippy::indexing_slicing)]
    const fn add_assign(&mut self, rhs: &Self) {
        let mut i = 0usize;
        while i < N {
            self.0[i] = mod_add(self.0[i], rhs.0[i]);
            i += 1;
        }
    }

    #[inline]
    #[allow(clippy::indexing_slicing)]
    const fn sub(&self, rhs: &Self) -> Self {
        let mut out = Self([0i32; N]);
        let mut i = 0usize;
        while i < N {
            out.0[i] = mod_sub(self.0[i], rhs.0[i]);
            i += 1;
        }

        out
    }

    /// FIPS 204 Algorithm 41: Forward NTT in-place (`[0, Q)` in -> `[0, Q)` out), division-free.
    fn ntt(&mut self) {
        self.ntt_with_features(CpuFeatures::cached());
    }

    #[allow(clippy::indexing_slicing)]
    fn ntt_with_features(&mut self, features: CpuFeatures) {
        if crate::pq_simd::try_mldsa_ntt_with_features(&mut self.0, &ZETAS_MONT, features) {
            return;
        }

        let mut m = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < N {
                m += 1;
                let z = i64::from(ZETAS_MONT[m]);
                for j in start..start + len {
                    let t = montgomery_reduce(z.wrapping_mul(i64::from(self.0[j + len])));
                    let a = self.0[j];
                    self.0[j + len] = a.wrapping_sub(t);
                    self.0[j] = a.wrapping_add(t);
                }

                start += 2 * len;
            }

            len >>= 1;
        }

        for c in &mut self.0 {
            *c = mod_pos(*c);
        }
    }

    /// FIPS 204 Algorithm 42: Inverse NTT in-place (`[0, Q)` in -> `[0, Q)` out), division-free.
    fn inv_ntt(&mut self) {
        self.inv_ntt_with_features(CpuFeatures::cached());
    }

    #[allow(clippy::indexing_slicing)]
    fn inv_ntt_with_features(&mut self, features: CpuFeatures) {
        if crate::pq_simd::try_mldsa_inv_ntt_with_features(&mut self.0, &NEG_ZETAS_MONT, features) {
            return;
        }

        let mut m = 256usize;
        let mut len = 1usize;
        while len < 256 {
            let mut start = 0usize;
            while start < N {
                m -= 1;
                let neg_z = i64::from(NEG_ZETAS_MONT[m]);
                for j in start..start + len {
                    let t = self.0[j];
                    let b = self.0[j + len];
                    self.0[j] = t.wrapping_add(b);
                    self.0[j + len] =
                        montgomery_reduce(neg_z.wrapping_mul(i64::from(t.wrapping_sub(b))));
                }

                start += 2 * len;
            }

            if len == 16 {
                for c in &mut self.0 {
                    *c = reduce32(*c);
                }
            }

            len <<= 1;
        }

        // Multiply by `256^-1 mod Q` via Montgomery reduction (`INV_N_MONT = 256^-1 * 2^32 mod Q`).
        let f = i64::from(INV_N_MONT);
        for c in &mut self.0 {
            *c = mod_pos(montgomery_reduce(f.wrapping_mul(i64::from(*c))));
        }
    }

    #[inline]
    fn mul_ntt(&self, rhs: &Self) -> Self {
        self.mul_ntt_with_features(rhs, CpuFeatures::cached())
    }

    #[inline]
    fn mul_ntt_with_features(&self, rhs: &Self, features: CpuFeatures) -> Self {
        let mut out = Self::default();
        if crate::pq_simd::try_mldsa_mul_ntt_with_features(&self.0, &rhs.0, &mut out.0, features) {
            return out;
        }

        for ((d, &a), &b) in out.0.iter_mut().zip(self.0.iter()).zip(rhs.0.iter()) {
            *d = mod_mul(a, b);
        }

        out
    }

    /// Computes `sum_j (a_row[j] * b_vec[j])` in NTT domain using single-pass `i64` accumulation
    /// and a single Montgomery reduction per output coefficient (up to `L <= 7`, zero overflow).
    #[inline]
    fn mul_ntt_row_dot(a_row: &[Self], b_vec: &[Self]) -> Self {
        Self::mul_ntt_row_dot_with_features(a_row, b_vec, CpuFeatures::cached())
    }

    #[inline]
    #[allow(clippy::indexing_slicing)]
    fn mul_ntt_row_dot_with_features(
        a_row: &[Self],
        b_vec: &[Self],
        features: CpuFeatures,
    ) -> Self {
        let mut out = Self::default();
        if crate::pq_simd::try_mldsa_row_dot_with_features(a_row, b_vec, &mut out.0, features) {
            return out;
        }

        let cols = a_row.len().min(b_vec.len());
        for coeff in 0..N {
            let mut sum = 0i64;
            for j in 0..cols {
                sum = sum.wrapping_add(
                    i64::from(a_row[j].0[coeff]).wrapping_mul(i64::from(b_vec[j].0[coeff])),
                );
            }

            let t = montgomery_reduce(sum);
            let r = montgomery_reduce(i64::from(t).wrapping_mul(i64::from(R2_MOD_Q)));
            let pos = caddq(r);
            let diff = pos.wrapping_sub(Q);
            out.0[coeff] = diff.wrapping_add(Q & (diff >> 31));
        }

        out
    }
}

// =============================================================================
// Rounding, Decomposition, Hints (FIPS 204 Algorithms 35–40)
// =============================================================================

/// FIPS 204 Algorithm 35: branchless `Power2Round(r)` for `r in [0, Q)`.
#[inline]
const fn power2round(r: i32) -> (i32, i32) {
    let r1 = r.wrapping_add((1 << (D_BITS - 1)) - 1) >> D_BITS;
    let r0 = r.wrapping_sub(r1 << D_BITS);
    (r1, r0)
}

/// FIPS 204 Algorithm 36: branchless, division-free `Decompose(r)` for `r in [0, Q)`.
#[inline]
const fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
    let mut r1 = r.wrapping_add(127) >> 7;
    if gamma2 == (Q - 1) / 32 {
        r1 = r1.wrapping_mul(1025).wrapping_add(1 << 21) >> 22;
        r1 &= 15;
    } else {
        r1 = r1.wrapping_mul(11_275).wrapping_add(1 << 23) >> 24;
        r1 ^= (43i32.wrapping_sub(r1) >> 31) & r1;
    }

    let mut r0 = r.wrapping_sub(r1.wrapping_mul(2 * gamma2));
    r0 = r0.wrapping_sub((((Q - 1) / 2).wrapping_sub(r0) >> 31) & Q);
    (r1, r0)
}

#[inline]
const fn high_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).0
}

#[inline]
const fn low_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).1
}

/// FIPS 204 Algorithm 39: branchless constant-time `MakeHint(z, r)` (both in `[0, Q)`).
#[inline]
fn make_hint_ct(z: i32, r: i32, gamma2: i32) -> Choice {
    let r1 = high_bits(r, gamma2);
    let v1 = high_bits(mod_add(r, z), gamma2);
    r1.ct_ne(&v1)
}

/// FIPS 204 Algorithm 40: `UseHint(h, r)`.
#[inline]
const fn use_hint(h: bool, r: i32, gamma2: i32) -> i32 {
    let m = if gamma2 == (Q - 1) / 32 { 16 } else { 44 };
    let (r1, r0) = decompose(r, gamma2);
    if !h {
        return r1;
    }

    if r0 > 0 {
        if r1 == m - 1 { 0 } else { r1 + 1 }
    } else if r1 == 0 {
        m - 1
    } else {
        r1 - 1
    }
}

// =============================================================================
// Sampling (FIPS 204 Algorithms 29–34)
// =============================================================================

/// FIPS 204 Algorithm 30 (`RejNTTPoly`): samples uniform `A_hat[row][col]` via SHAKE128.
#[allow(clippy::indexing_slicing)]
fn rej_ntt_poly(rho: &[u8; 32], col: u8, row: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.update(rho);
    xof.update(&[col, row]);
    let mut reader = xof.finalize_xof();

    let mut poly = Poly::default();
    let mut buf = [0u8; 168];
    let mut j = 0usize;

    while j < N {
        reader.squeeze(&mut buf);
        let mut pos = 0usize;
        while pos + 3 <= buf.len() && j < N {
            let b0 = i32::from(buf[pos]);
            let b1 = i32::from(buf[pos + 1]);
            let b2 = i32::from(buf[pos + 2] & 0x7F);
            pos += 3;
            let cand = b0 | (b1 << 8) | (b2 << 16);

            if cand < Q {
                poly.0[j] = cand;
                j += 1;
            }
        }
    }

    poly
}

/// 4-way parallel `RejNTTPoly` using AVX2 4-way SHAKE128.
#[allow(clippy::indexing_slicing)]
fn rej_ntt_poly_x4(rho: &[u8; 32], coords: [(u8, u8); 4]) -> [Poly; 4] {
    let mut in0 = [0u8; 34];
    let mut in1 = [0u8; 34];
    let mut in2 = [0u8; 34];
    let mut in3 = [0u8; 34];

    for (dst, (col, row)) in [
        (&mut in0, coords[0]),
        (&mut in1, coords[1]),
        (&mut in2, coords[2]),
        (&mut in3, coords[3]),
    ] {
        dst[..32].copy_from_slice(rho);
        dst[32] = col;
        dst[33] = row;
    }

    let mut xof = Shake128x4::absorb_short([&in0, &in1, &in2, &in3]);
    let mut polys = [Poly::default(); 4];
    let mut filled = [0usize; 4];
    let mut bufs = [[0u8; 168]; 4];

    while filled[0] < N || filled[1] < N || filled[2] < N || filled[3] < N {
        xof.squeeze_block(&mut bufs);
        for lane in 0..4 {
            let mut j = filled[lane];
            if j >= N {
                continue;
            }

            let buf = &bufs[lane];
            let mut pos = 0usize;
            while pos + 3 <= buf.len() && j < N {
                let b0 = i32::from(buf[pos]);
                let b1 = i32::from(buf[pos + 1]);
                let b2 = i32::from(buf[pos + 2] & 0x7F);
                pos += 3;
                let cand = b0 | (b1 << 8) | (b2 << 16);

                if cand < Q {
                    polys[lane].0[j] = cand;
                    j += 1;
                }
            }

            filled[lane] = j;
        }
    }

    polys
}

/// 4-way parallel `RejBoundedPoly` using AVX2 4-way SHAKE256.
#[allow(clippy::indexing_slicing)]
fn rej_bounded_poly_x4(rho_prime: &[u8; 64], nonces: [u16; 4], eta: i32) -> [Poly; 4] {
    let mut in0 = [0u8; 66];
    let mut in1 = [0u8; 66];
    let mut in2 = [0u8; 66];
    let mut in3 = [0u8; 66];

    for (dst, nonce) in [
        (&mut in0, nonces[0]),
        (&mut in1, nonces[1]),
        (&mut in2, nonces[2]),
        (&mut in3, nonces[3]),
    ] {
        dst[..64].copy_from_slice(rho_prime);
        dst[64..66].copy_from_slice(&nonce.to_le_bytes());
    }

    let mut xof = Shake256x4::absorb_short([&in0, &in1, &in2, &in3]);
    let mut polys = [Poly::default(); 4];
    let mut filled = [0usize; 4];
    let mut bufs = [[0u8; 136]; 4];

    while filled[0] < N || filled[1] < N || filled[2] < N || filled[3] < N {
        xof.squeeze_block(&mut bufs);
        for lane in 0..4 {
            let mut j = filled[lane];
            if j >= N {
                continue;
            }

            for &byte in &bufs[lane] {
                if j >= N {
                    break;
                }

                let z0 = i32::from(byte & 0x0F);
                let z1 = i32::from(byte >> 4);
                if eta == 2 {
                    if z0 < 15 {
                        let rem0 = z0 - ((z0 * 13) >> 6) * 5;
                        polys[lane].0[j] = mod_pos(2 - rem0);
                        j += 1;
                    }

                    if z1 < 15 && j < N {
                        let rem1 = z1 - ((z1 * 13) >> 6) * 5;
                        polys[lane].0[j] = mod_pos(2 - rem1);
                        j += 1;
                    }
                } else {
                    if z0 < 9 {
                        polys[lane].0[j] = mod_pos(4 - z0);
                        j += 1;
                    }

                    if z1 < 9 && j < N {
                        polys[lane].0[j] = mod_pos(4 - z1);
                        j += 1;
                    }
                }
            }

            filled[lane] = j;
        }
    }

    bufs.zeroize();
    in0.zeroize();
    in1.zeroize();
    in2.zeroize();
    in3.zeroize();
    polys
}

/// 4-way parallel `ExpandMask` using AVX2 4-way SHAKE256.
#[allow(clippy::indexing_slicing)]
fn expand_mask_poly_x4(rho_pp: &[u8; 64], nonces: [u16; 4], gamma1: i32) -> [Poly; 4] {
    let mut in0 = [0u8; 66];
    let mut in1 = [0u8; 66];
    let mut in2 = [0u8; 66];
    let mut in3 = [0u8; 66];

    for (dst, nonce) in [
        (&mut in0, nonces[0]),
        (&mut in1, nonces[1]),
        (&mut in2, nonces[2]),
        (&mut in3, nonces[3]),
    ] {
        dst[..64].copy_from_slice(rho_pp);
        dst[64..66].copy_from_slice(&nonce.to_le_bytes());
    }

    let mut xof = Shake256x4::absorb_short([&in0, &in1, &in2, &in3]);
    let mut out = [Poly::default(); 4];
    let mut blk = [[0u8; 136]; 4];

    if gamma1 == (1 << 17) {
        let mut raw = [[0u8; 576]; 4];
        for b in 0..4 {
            xof.squeeze_block(&mut blk);
            for lane in 0..4 {
                raw[lane][b * 136..(b + 1) * 136].copy_from_slice(&blk[lane]);
            }
        }

        xof.squeeze_block(&mut blk);
        for lane in 0..4 {
            raw[lane][544..576].copy_from_slice(&blk[lane][..32]);
            out[lane] = unpack_z_18(&raw[lane], gamma1);
        }

        raw.zeroize();
    } else {
        let mut raw = [[0u8; 640]; 4];
        for b in 0..4 {
            xof.squeeze_block(&mut blk);
            for lane in 0..4 {
                raw[lane][b * 136..(b + 1) * 136].copy_from_slice(&blk[lane]);
            }
        }

        xof.squeeze_block(&mut blk);
        for lane in 0..4 {
            raw[lane][544..640].copy_from_slice(&blk[lane][..96]);
            out[lane] = unpack_z_20(&raw[lane], gamma1);
        }

        raw.zeroize();
    }

    blk.zeroize();
    in0.zeroize();
    in1.zeroize();
    in2.zeroize();
    in3.zeroize();
    out
}

/// FIPS 204 Algorithm 31 (`RejBoundedPoly`): samples coefficients in `[-eta, eta]` (`mod Q`).
#[allow(clippy::indexing_slicing)]
fn rej_bounded_poly(rho_prime: &[u8; 64], nonce: u16, eta: i32) -> Poly {
    let mut xof = Shake256::new();
    xof.update(rho_prime);
    xof.update(&nonce.to_le_bytes());
    let mut reader = xof.finalize_xof();

    let mut poly = Poly::default();
    let mut buf = [0u8; 136];
    let mut j = 0usize;

    while j < N {
        reader.squeeze(&mut buf);
        for &byte in &buf {
            if j >= N {
                break;
            }

            let z0 = i32::from(byte & 0x0F);
            let z1 = i32::from(byte >> 4);
            if eta == 2 {
                if z0 < 15 {
                    let rem0 = z0 - ((z0 * 13) >> 6) * 5;
                    poly.0[j] = mod_pos(2 - rem0);
                    j += 1;
                }

                if z1 < 15 && j < N {
                    let rem1 = z1 - ((z1 * 13) >> 6) * 5;
                    poly.0[j] = mod_pos(2 - rem1);
                    j += 1;
                }
            } else {
                // eta == 4
                if z0 < 9 {
                    poly.0[j] = mod_pos(4 - z0);
                    j += 1;
                }

                if z1 < 9 && j < N {
                    poly.0[j] = mod_pos(4 - z1);
                    j += 1;
                }
            }
        }
    }

    buf.zeroize();
    reader.zeroize();
    poly
}

/// FIPS 204 Algorithm 29 (`SampleInBall`): samples challenge polynomial `c` with `tau` non-zeros
/// in `{-1, +1}` (represented `mod Q`).
#[allow(clippy::indexing_slicing)]
fn sample_in_ball(c_tilde: &[u8], tau: usize) -> Poly {
    let mut xof = Shake256::new();
    xof.update(c_tilde);
    let mut reader = xof.finalize_xof();

    let mut sign_bytes = [0u8; 8];
    reader.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut poly = Poly::default();
    let mut buf = [0u8; 136];
    let mut pos = buf.len();

    for i in (N - tau)..N {
        let j = loop {
            if pos == buf.len() {
                reader.squeeze(&mut buf);
                pos = 0;
            }

            let cand = usize::from(buf[pos]);
            pos += 1;
            if cand <= i {
                break cand;
            }
        };

        poly.0[i] = poly.0[j];
        poly.0[j] = if (signs & 1) == 0 { 1 } else { Q - 1 };
        signs >>= 1;
    }

    poly
}

/// FIPS 204 Algorithm 34 (`ExpandMask` for one polynomial `y[j]`).
fn expand_mask_poly(rho_prime_prime: &[u8; 64], nonce: u16, gamma1: i32) -> Poly {
    let mut xof = Shake256::new();
    xof.update(rho_prime_prime);
    xof.update(&nonce.to_le_bytes());
    let mut reader = xof.finalize_xof();

    if gamma1 == (1 << 17) {
        let mut buf = [0u8; 576]; // 256 * 18 / 8
        reader.squeeze(&mut buf);
        reader.zeroize();
        let p = unpack_z_18(&buf, gamma1);
        buf.zeroize();
        p
    } else {
        let mut buf = [0u8; 640]; // 256 * 20 / 8
        reader.squeeze(&mut buf);
        reader.zeroize();
        let p = unpack_z_20(&buf, gamma1);
        buf.zeroize();
        p
    }
}

// =============================================================================
// Bit Packing & Unpacking (FIPS 204 Algorithms 16–28)
// =============================================================================

/// Packs 10-bit `t1` polynomial into 320 bytes (`SimpleBitPack`, `b = 2^10 - 1`).
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn pack_t1(p: &Poly, out: &mut [u8]) {
    for i in 0..64 {
        let t0 = p.0[4 * i] as u32;
        let t1 = p.0[4 * i + 1] as u32;
        let t2 = p.0[4 * i + 2] as u32;
        let t3 = p.0[4 * i + 3] as u32;
        let o = 5 * i;
        out[o] = t0 as u8;
        out[o + 1] = ((t0 >> 8) | (t1 << 2)) as u8;
        out[o + 2] = ((t1 >> 6) | (t2 << 4)) as u8;
        out[o + 3] = ((t2 >> 4) | (t3 << 6)) as u8;
        out[o + 4] = (t3 >> 2) as u8;
    }
}

/// Unpacks 320 bytes into 10-bit `t1` polynomial.
#[allow(clippy::indexing_slicing)]
fn unpack_t1(bytes: &[u8]) -> Poly {
    let mut p = Poly::default();
    for i in 0..64 {
        let o = 5 * i;
        let b0 = i32::from(bytes[o]);
        let b1 = i32::from(bytes[o + 1]);
        let b2 = i32::from(bytes[o + 2]);
        let b3 = i32::from(bytes[o + 3]);
        let b4 = i32::from(bytes[o + 4]);
        p.0[4 * i] = (b0 | (b1 << 8)) & 0x3FF;
        p.0[4 * i + 1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF;
        p.0[4 * i + 2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF;
        p.0[4 * i + 3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF;
    }

    p
}

/// Packs 13-bit signed `t0` (`[-4095, 4096]` -> `4096 - t0` in `[0, 8191]`) into 416 bytes.
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn pack_t0(p: &Poly, out: &mut [u8]) {
    for i in 0..32 {
        let mut t = [0u32; 8];
        for j in 0..8 {
            t[j] = (1i32 << (D_BITS - 1)).wrapping_sub(p.0[8 * i + j]) as u32;
        }

        let o = 13 * i;
        out[o] = t[0] as u8;
        out[o + 1] = ((t[0] >> 8) | (t[1] << 5)) as u8;
        out[o + 2] = (t[1] >> 3) as u8;
        out[o + 3] = ((t[1] >> 11) | (t[2] << 2)) as u8;
        out[o + 4] = ((t[2] >> 6) | (t[3] << 7)) as u8;
        out[o + 5] = (t[3] >> 1) as u8;
        out[o + 6] = ((t[3] >> 9) | (t[4] << 4)) as u8;
        out[o + 7] = (t[4] >> 4) as u8;
        out[o + 8] = ((t[4] >> 12) | (t[5] << 1)) as u8;
        out[o + 9] = ((t[5] >> 7) | (t[6] << 6)) as u8;
        out[o + 10] = (t[6] >> 2) as u8;
        out[o + 11] = ((t[6] >> 10) | (t[7] << 3)) as u8;
        out[o + 12] = (t[7] >> 5) as u8;
    }
}

/// Unpacks 416 bytes into `t0` coefficients (reduced `mod Q`).
#[allow(clippy::indexing_slicing)]
fn unpack_t0(bytes: &[u8]) -> Poly {
    let mut p = Poly::default();
    let half = 1i32 << (D_BITS - 1);
    for i in 0..32 {
        let o = 13 * i;
        let mut b = [0i32; 13];
        for j in 0..13 {
            b[j] = i32::from(bytes[o + j]);
        }

        let t = [
            (b[0] | (b[1] << 8)) & 0x1FFF,
            ((b[1] >> 5) | (b[2] << 3) | (b[3] << 11)) & 0x1FFF,
            ((b[3] >> 2) | (b[4] << 6)) & 0x1FFF,
            ((b[4] >> 7) | (b[5] << 1) | (b[6] << 9)) & 0x1FFF,
            ((b[6] >> 4) | (b[7] << 4) | (b[8] << 12)) & 0x1FFF,
            ((b[8] >> 1) | (b[9] << 7)) & 0x1FFF,
            ((b[9] >> 6) | (b[10] << 2) | (b[11] << 10)) & 0x1FFF,
            ((b[11] >> 3) | (b[12] << 5)) & 0x1FFF,
        ];

        for j in 0..8 {
            p.0[8 * i + j] = mod_pos(half.wrapping_sub(t[j]));
        }
    }

    p
}

/// Packs `s1` or `s2` with `eta in {2, 4}` (96 bytes for `eta=2`, 128 bytes for `eta=4`).
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn pack_eta(p: &Poly, eta: i32, out: &mut [u8]) {
    if eta == 2 {
        for i in 0..32 {
            let mut t = [0u8; 8];
            for j in 0..8 {
                t[j] = eta.wrapping_sub(center(p.0[8 * i + j])) as u8;
            }

            let o = 3 * i;
            out[o] = t[0] | (t[1] << 3) | (t[2] << 6);
            out[o + 1] = (t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7);
            out[o + 2] = (t[5] >> 1) | (t[6] << 2) | (t[7] << 5);
        }
    } else {
        for i in 0..128 {
            let t0 = eta.wrapping_sub(center(p.0[2 * i])) as u8;
            let t1 = eta.wrapping_sub(center(p.0[2 * i + 1])) as u8;
            out[i] = t0 | (t1 << 4);
        }
    }
}

/// Unpacks `s1` or `s2` with `eta in {2, 4}` in constant time (returns `(Poly, Choice::TRUE)` iff
/// every coefficient is `<= 2 * eta`).
#[allow(clippy::indexing_slicing, clippy::cast_sign_loss)]
fn unpack_eta_ct(bytes: &[u8], eta: i32) -> (Poly, Choice) {
    let mut p = Poly::default();
    let mut ok = Choice::TRUE;
    if eta == 2 {
        for i in 0..32 {
            let o = 3 * i;
            let b0 = i32::from(bytes[o]);
            let b1 = i32::from(bytes[o + 1]);
            let b2 = i32::from(bytes[o + 2]);

            let t = [
                b0 & 7,
                (b0 >> 3) & 7,
                ((b0 >> 6) | (b1 << 2)) & 7,
                (b1 >> 1) & 7,
                (b1 >> 4) & 7,
                ((b1 >> 7) | (b2 << 1)) & 7,
                (b2 >> 2) & 7,
                (b2 >> 5) & 7,
            ];

            for j in 0..8 {
                ok &= ct_le_u32(t[j] as u32, 4);
                p.0[8 * i + j] = mod_pos(eta.wrapping_sub(t[j]));
            }
        }
    } else {
        for i in 0..128 {
            let b = i32::from(bytes[i]);
            let t0 = b & 0x0F;
            let t1 = b >> 4;
            ok &= ct_le_u32(t0 as u32, 8);
            ok &= ct_le_u32(t1 as u32, 8);
            p.0[2 * i] = mod_pos(eta.wrapping_sub(t0));
            p.0[2 * i + 1] = mod_pos(eta.wrapping_sub(t1));
        }
    }

    (p, ok)
}

/// Packs `z` polynomial (576 bytes for `gamma1 = 2^17`, 640 bytes for `gamma1 = 2^19`).
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn pack_z(p: &Poly, gamma1: i32, out: &mut [u8]) {
    if gamma1 == (1 << 17) {
        for i in 0..64 {
            let mut t = [0u32; 4];
            for j in 0..4 {
                t[j] = gamma1.wrapping_sub(center(p.0[4 * i + j])) as u32;
            }

            let o = 9 * i;
            out[o] = t[0] as u8;
            out[o + 1] = (t[0] >> 8) as u8;
            out[o + 2] = ((t[0] >> 16) | (t[1] << 2)) as u8;
            out[o + 3] = (t[1] >> 6) as u8;
            out[o + 4] = ((t[1] >> 14) | (t[2] << 4)) as u8;
            out[o + 5] = (t[2] >> 4) as u8;
            out[o + 6] = ((t[2] >> 12) | (t[3] << 6)) as u8;
            out[o + 7] = (t[3] >> 2) as u8;
            out[o + 8] = (t[3] >> 10) as u8;
        }
    } else {
        for i in 0..128 {
            let t0 = gamma1.wrapping_sub(center(p.0[2 * i])) as u32;
            let t1 = gamma1.wrapping_sub(center(p.0[2 * i + 1])) as u32;
            let o = 5 * i;
            out[o] = t0 as u8;
            out[o + 1] = (t0 >> 8) as u8;
            out[o + 2] = ((t0 >> 16) | (t1 << 4)) as u8;
            out[o + 3] = (t1 >> 4) as u8;
            out[o + 4] = (t1 >> 12) as u8;
        }
    }
}

#[allow(clippy::indexing_slicing)]
fn unpack_z_18(bytes: &[u8], gamma1: i32) -> Poly {
    let mut p = Poly::default();
    for i in 0..64 {
        let o = 9 * i;
        let b = [
            i32::from(bytes[o]),
            i32::from(bytes[o + 1]),
            i32::from(bytes[o + 2]),
            i32::from(bytes[o + 3]),
            i32::from(bytes[o + 4]),
            i32::from(bytes[o + 5]),
            i32::from(bytes[o + 6]),
            i32::from(bytes[o + 7]),
            i32::from(bytes[o + 8]),
        ];

        let t0 = (b[0] | (b[1] << 8) | (b[2] << 16)) & 0x3_FFFF;
        let t1 = ((b[2] >> 2) | (b[3] << 6) | (b[4] << 14)) & 0x3_FFFF;
        let t2 = ((b[4] >> 4) | (b[5] << 4) | (b[6] << 12)) & 0x3_FFFF;
        let t3 = ((b[6] >> 6) | (b[7] << 2) | (b[8] << 10)) & 0x3_FFFF;
        p.0[4 * i] = mod_pos(gamma1.wrapping_sub(t0));
        p.0[4 * i + 1] = mod_pos(gamma1.wrapping_sub(t1));
        p.0[4 * i + 2] = mod_pos(gamma1.wrapping_sub(t2));
        p.0[4 * i + 3] = mod_pos(gamma1.wrapping_sub(t3));
    }

    p
}

#[allow(clippy::indexing_slicing)]
fn unpack_z_20(bytes: &[u8], gamma1: i32) -> Poly {
    let mut p = Poly::default();
    for i in 0..128 {
        let o = 5 * i;
        let b0 = i32::from(bytes[o]);
        let b1 = i32::from(bytes[o + 1]);
        let b2 = i32::from(bytes[o + 2]);
        let b3 = i32::from(bytes[o + 3]);
        let b4 = i32::from(bytes[o + 4]);
        let t0 = (b0 | (b1 << 8) | (b2 << 16)) & 0xF_FFFF;
        let t1 = ((b2 >> 4) | (b3 << 4) | (b4 << 12)) & 0xF_FFFF;
        p.0[2 * i] = mod_pos(gamma1.wrapping_sub(t0));
        p.0[2 * i + 1] = mod_pos(gamma1.wrapping_sub(t1));
    }

    p
}

fn unpack_z(bytes: &[u8], gamma1: i32) -> Poly {
    if gamma1 == (1 << 17) {
        unpack_z_18(bytes, gamma1)
    } else {
        unpack_z_20(bytes, gamma1)
    }
}

/// Encodes `w1` into bytes (192 bytes/poly for ML-DSA-44 where `0..43` fits in 6 bits;
/// 128 bytes/poly for ML-DSA-65/87 where `0..15` fits in 4 bits).
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::many_single_char_names
)]
fn pack_w1(p: &Poly, gamma2: i32, out: &mut [u8]) {
    if gamma2 == (Q - 1) / 88 {
        // 6 bits per coefficient -> 192 bytes
        for i in 0..64 {
            let a = p.0[4 * i] as u8;
            let b = p.0[4 * i + 1] as u8;
            let c = p.0[4 * i + 2] as u8;
            let d = p.0[4 * i + 3] as u8;
            let o = 3 * i;
            out[o] = a | (b << 6);
            out[o + 1] = (b >> 2) | (c << 4);
            out[o + 2] = (c >> 4) | (d << 2);
        }
    } else {
        // 4 bits per coefficient -> 128 bytes
        for i in 0..128 {
            let a = p.0[2 * i] as u8;
            let b = p.0[2 * i + 1] as u8;
            out[i] = a | (b << 4);
        }
    }
}

/// FIPS 204 Algorithm 20: `HintBitPack` (run only on the public accepted signature hints).
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
fn pack_hints<const K: usize>(hints: &[[u8; N]; K], omega: usize, out: &mut [u8]) {
    out.fill(0);
    let mut idx = 0usize;
    for (i, row) in hints.iter().enumerate() {
        for (j, &flag) in row.iter().enumerate() {
            if flag != 0 {
                out[idx] = j as u8;
                idx += 1;
            }
        }

        out[omega + i] = idx as u8;
    }
}

/// FIPS 204 Algorithm 21: strict `HintBitUnpack` (rejects unsorted/duplicate/extra hints).
#[allow(clippy::indexing_slicing)]
fn unpack_hints<const K: usize>(bytes: &[u8], omega: usize) -> Option<[[bool; N]; K]> {
    if bytes.len() != omega + K {
        return None;
    }

    let mut hints = [[false; N]; K];
    let mut idx = 0usize;
    for i in 0..K {
        let limit = usize::from(bytes[omega + i]);
        if limit < idx || limit > omega {
            return None;
        }

        let first = idx;
        while idx < limit {
            if idx > first && bytes[idx] <= bytes[idx - 1] {
                return None;
            }

            hints[i][usize::from(bytes[idx])] = true;
            idx += 1;
        }
    }

    for &b in &bytes[idx..omega] {
        if b != 0 {
            return None;
        }
    }

    Some(hints)
}

// =============================================================================
// Parameterized FIPS 204 ML-DSA Core (`KeyGen`, `Sign`, `Verify`)
// =============================================================================

#[derive(Clone, Copy)]
struct DsaCfg {
    tau: usize,
    c_tilde_len: usize,
    gamma1: i32,
    gamma2: i32,
    eta: i32,
    beta: i32,
    omega: usize,
    eta_poly_bytes: usize,
    z_poly_bytes: usize,
    w1_poly_bytes: usize,
}

#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]
fn mldsa_keygen_internal<const K: usize, const L: usize>(
    cfg: DsaCfg,
    xi: &[u8; 32],
    pk_out: &mut [u8],
    sk_out: &mut [u8],
) {
    // `(rho, rho', K_seed) = SHAKE256(xi || K || L, 128)` (FIPS 204 Alg. 6 step 1).
    let mut xof = Shake256::new();
    xof.update(xi);
    xof.update(&[K as u8, L as u8]);
    let mut reader = xof.finalize_xof();
    let mut seed_buf = [0u8; 128];
    reader.squeeze(&mut seed_buf);
    reader.zeroize();

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut k_seed = [0u8; 32];
    rho.copy_from_slice(&seed_buf[..32]);
    rho_prime.copy_from_slice(&seed_buf[32..96]);
    k_seed.copy_from_slice(&seed_buf[96..128]);
    seed_buf.zeroize();

    let mut s1 = [Poly::default(); L];
    let mut s1_hat = [Poly::default(); L];
    let mut s2 = [Poly::default(); K];
    // Sample all `L + K` bounded secret polynomials in 4-way AVX2 SHAKE256 batches.
    let total_s = L + K;
    let mut s_all = [Poly::default(); 15]; // max L + K = 7 + 8 = 15 (ML-DSA-87)
    let mut s_idx = 0usize;

    while s_idx + 4 <= total_s {
        let mut batch = rej_bounded_poly_x4(
            &rho_prime,
            [
                s_idx as u16,
                (s_idx + 1) as u16,
                (s_idx + 2) as u16,
                (s_idx + 3) as u16,
            ],
            cfg.eta,
        );

        s_all[s_idx..s_idx + 4].copy_from_slice(&batch);
        batch.zeroize();
        s_idx += 4;
    }

    while s_idx < total_s {
        s_all[s_idx] = rej_bounded_poly(&rho_prime, s_idx as u16, cfg.eta);
        s_idx += 1;
    }

    for j in 0..L {
        s1[j] = s_all[j];
        s1_hat[j] = s1[j];
        s1_hat[j].ntt();
    }

    s2[..K].copy_from_slice(&s_all[L..L + K]);
    s_all.zeroize();
    rho_prime.zeroize();

    // `t = NTT^-1(A_hat * s1_hat) + s2`, expanding each row in 4-way AVX2 SHAKE128 batches.
    let mut t1 = [Poly::default(); K];
    let mut t0 = [Poly::default(); K];
    let mut a_row = [Poly::default(); L];

    for i in 0..K {
        let mut j = 0usize;
        while j + 4 <= L {
            let batch = rej_ntt_poly_x4(
                &rho,
                [
                    (j as u8, i as u8),
                    ((j + 1) as u8, i as u8),
                    ((j + 2) as u8, i as u8),
                    ((j + 3) as u8, i as u8),
                ],
            );

            a_row[j..j + 4].copy_from_slice(&batch);
            j += 4;
        }

        while j < L {
            a_row[j] = rej_ntt_poly(&rho, j as u8, i as u8);
            j += 1;
        }

        let mut ti = Poly::mul_ntt_row_dot(&a_row, &s1_hat);
        ti.inv_ntt();
        ti.add_assign(&s2[i]);

        for c_idx in 0..N {
            let (hi, lo) = power2round(ti.0[c_idx]);
            t1[i].0[c_idx] = hi;
            t0[i].0[c_idx] = lo;
        }

        ti.zeroize();
    }

    // Encode `pk = rho || pack_t1(t1)`.
    pk_out[..32].copy_from_slice(&rho);
    for i in 0..K {
        pack_t1(&t1[i], &mut pk_out[32 + i * 320..32 + (i + 1) * 320]);
    }

    // `tr = SHAKE256(pk, 64)`.
    let mut tr = [0u8; 64];
    let mut tr_xof = Shake256::new();
    tr_xof.update(pk_out);
    tr_xof.finalize_xof().squeeze(&mut tr);

    // Encode `sk = rho || K_seed || tr || pack_eta(s1) || pack_eta(s2) || pack_t0(t0)`.
    sk_out[..32].copy_from_slice(&rho);
    sk_out[32..64].copy_from_slice(&k_seed);
    sk_out[64..128].copy_from_slice(&tr);
    let mut pos = 128usize;

    for s1_j in &s1 {
        pack_eta(s1_j, cfg.eta, &mut sk_out[pos..pos + cfg.eta_poly_bytes]);
        pos += cfg.eta_poly_bytes;
    }

    for s2_i in &s2 {
        pack_eta(s2_i, cfg.eta, &mut sk_out[pos..pos + cfg.eta_poly_bytes]);
        pos += cfg.eta_poly_bytes;
    }

    for t0_i in &t0 {
        pack_t0(t0_i, &mut sk_out[pos..pos + 416]);
        pos += 416;
    }

    k_seed.zeroize();
    s1.zeroize();
    s1_hat.zeroize();
    s2.zeroize();
    t0.zeroize();
}

/// Validates an expanded FIPS 204 secret key in constant time (verifying `s1`/`s2` `eta` bounds,
/// `Power2Round` consistency of `t0` with `A*s1 + s2`, and `tr == SHAKE256(pk, 64)`), deriving the
/// matching verifying key `(pk_out, tr_out)` on success.
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
fn mldsa_validate_sk_derive_pk<const K: usize, const L: usize>(
    cfg: DsaCfg,
    sk: &[u8],
    pk_out: &mut [u8],
    tr_out: &mut [u8; 64],
) -> Result<(), MlDsaError> {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&sk[..32]);
    let tr_stored = &sk[64..128];

    let mut pos = 128usize;
    let mut s1_hat = [Poly::default(); L];
    let mut valid = Choice::TRUE;

    for slot in &mut s1_hat {
        let (p, ok) = unpack_eta_ct(&sk[pos..pos + cfg.eta_poly_bytes], cfg.eta);
        valid &= ok;
        *slot = p;
        slot.ntt();
        pos += cfg.eta_poly_bytes;
    }

    let mut s2 = [Poly::default(); K];
    for slot in &mut s2 {
        let (p, ok) = unpack_eta_ct(&sk[pos..pos + cfg.eta_poly_bytes], cfg.eta);
        valid &= ok;
        *slot = p;
        pos += cfg.eta_poly_bytes;
    }

    let mut unpacked_t0 = [Poly::default(); K];
    for slot in &mut unpacked_t0 {
        *slot = unpack_t0(&sk[pos..pos + 416]);
        pos += 416;
    }

    pk_out[..32].copy_from_slice(&rho);
    let mut a_row = [Poly::default(); L];
    for i in 0..K {
        let mut j = 0usize;
        while j + 4 <= L {
            let batch = rej_ntt_poly_x4(
                &rho,
                [
                    (j as u8, i as u8),
                    ((j + 1) as u8, i as u8),
                    ((j + 2) as u8, i as u8),
                    ((j + 3) as u8, i as u8),
                ],
            );

            a_row[j..j + 4].copy_from_slice(&batch);
            j += 4;
        }

        while j < L {
            a_row[j] = rej_ntt_poly(&rho, j as u8, i as u8);
            j += 1;
        }

        let mut ti = Poly::mul_ntt_row_dot(&a_row, &s1_hat);
        ti.inv_ntt();
        ti.add_assign(&s2[i]);
        let mut t1_i = Poly::default();

        for c_idx in 0..N {
            let (hi, lo) = power2round(ti.0[c_idx]);
            t1_i.0[c_idx] = hi;
            valid &= mod_pos(lo).ct_eq(&unpacked_t0[i].0[c_idx]);
        }

        ti.zeroize();
        pack_t1(&t1_i, &mut pk_out[32 + i * 320..32 + (i + 1) * 320]);
    }

    s1_hat.zeroize();
    s2.zeroize();
    unpacked_t0.zeroize();

    let mut tr_xof = Shake256::new();
    tr_xof.update(pk_out);
    tr_xof.finalize_xof().squeeze(tr_out);
    valid &= ct_eq(tr_out, tr_stored);

    if valid.to_bool() {
        Ok(())
    } else {
        pk_out.zeroize();
        tr_out.zeroize();
        Err(MlDsaError::InvalidSecretKey)
    }
}

/// Maximum rejection-sampling attempts before aborting (`(1 - 1/7)^1024 < 10^-68` for valid keys).
const MAX_SIGN_ATTEMPTS: usize = 1024;

/// RAII guard that volatile-zeroizes a secret [`Poly`] workspace slice on drop.
struct PolySliceZeroizer<'a>(&'a mut [Poly]);

impl Drop for PolySliceZeroizer<'_> {
    #[inline]
    fn drop(&mut self) {
        for p in self.0.iter_mut() {
            p.zeroize();
        }
    }
}

#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]
fn mldsa_sign_with_workspace<const K: usize, const L: usize>(
    cfg: DsaCfg,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
    mut cached_a: Option<&mut [Poly]>,
    secret_ws: &mut [Poly],
    sig_out: &mut [u8],
) -> Result<(), MlDsaError> {
    if ctx.len() > 255 {
        return Err(MlDsaError::ContextTooLong);
    }

    carbyne_sys::invariant!(secret_ws.len() >= 4 * L + 4 * K);
    let ws_guard = PolySliceZeroizer(secret_ws);

    // Carve `(s1_hat, s2_hat, t0_hat, y, y_hat, w, z, w_minus_cs2)` from `ws_guard.0` (zero stack arrays!).
    let (s1_hat, rem) = ws_guard.0.split_at_mut(L);
    let (s2_hat, rem) = rem.split_at_mut(K);
    let (t0_hat, rem) = rem.split_at_mut(K);
    let (y, rem) = rem.split_at_mut(L);
    let (y_hat, rem) = rem.split_at_mut(L);
    let (w, rem) = rem.split_at_mut(K);
    let (z, rem) = rem.split_at_mut(L);
    let (w_minus_cs2, _) = rem.split_at_mut(K);

    // Unpack `sk = rho || K || tr || s1 || s2 || t0` in constant time.
    let mut rho = [0u8; 32];
    let mut k_seed = [0u8; 32];
    let mut tr = [0u8; 64];
    rho.copy_from_slice(&sk[..32]);
    k_seed.copy_from_slice(&sk[32..64]);
    tr.copy_from_slice(&sk[64..128]);

    let mut pos = 128usize;
    let mut eta_ok = Choice::TRUE;
    for slot in s1_hat.iter_mut() {
        let (p, ok) = unpack_eta_ct(&sk[pos..pos + cfg.eta_poly_bytes], cfg.eta);
        eta_ok &= ok;
        *slot = p;
        slot.ntt();
        pos += cfg.eta_poly_bytes;
    }

    for slot in s2_hat.iter_mut() {
        let (p, ok) = unpack_eta_ct(&sk[pos..pos + cfg.eta_poly_bytes], cfg.eta);
        eta_ok &= ok;
        *slot = p;
        slot.ntt();
        pos += cfg.eta_poly_bytes;
    }

    if !eta_ok.to_bool() {
        k_seed.zeroize();
        return Err(MlDsaError::InvalidSecretKey);
    }

    for slot in t0_hat.iter_mut() {
        *slot = unpack_t0(&sk[pos..pos + 416]);
        slot.ntt();
        pos += 416;
    }

    // `mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)`.
    let mut mu = [0u8; 64];
    let mut mu_xof = Shake256::new();
    mu_xof.update(&tr);
    mu_xof.update(&[0x00, ctx.len() as u8]);
    mu_xof.update(ctx);
    mu_xof.update(msg);
    mu_xof.finalize_xof().squeeze(&mut mu);

    // `rho'' = SHAKE256(K || rnd || mu, 64)`.
    let mut rho_pp = [0u8; 64];
    let mut rpp_xof = Shake256::new();
    rpp_xof.update(&k_seed);
    rpp_xof.update(rnd);
    rpp_xof.update(&mu);
    let mut rpp_reader = rpp_xof.finalize_xof();
    rpp_reader.squeeze(&mut rho_pp);
    rpp_reader.zeroize();
    k_seed.zeroize();

    // Pre-expand `A_hat` into caller's scratch slice (`K * L` polys) in 4-way batches if provided.
    if let Some(a_buf) = cached_a.as_deref_mut()
        && a_buf.len() >= K * L
    {
        let total = K * L;
        let mut idx = 0usize;
        while idx + 4 <= total {
            let mut coords = [(0u8, 0u8); 4];
            for (lane, c_slot) in coords.iter_mut().enumerate() {
                let flat = idx + lane;
                *c_slot = ((flat % L) as u8, (flat / L) as u8);
            }

            let batch = rej_ntt_poly_x4(&rho, coords);
            a_buf[idx..idx + 4].copy_from_slice(&batch);
            idx += 4;
        }

        while idx < total {
            a_buf[idx] = rej_ntt_poly(&rho, (idx % L) as u8, (idx / L) as u8);
            idx += 1;
        }
    }

    let mut kappa = 0u16;
    let mut w1_poly_buf = [0u8; 192]; // max(192, 128)
    let mut c_tilde = [0u8; 64]; // max(32, 48, 64)
    let mut hints = [[0u8; N]; K];
    let z_bound = (cfg.gamma1 - cfg.beta) as u32;
    let r0_bound = (cfg.gamma2 - cfg.beta) as u32;
    let ct0_bound = cfg.gamma2 as u32;

    for _attempt in 0..MAX_SIGN_ATTEMPTS {
        let mut j = 0usize;
        while j + 4 <= L {
            let mut batch = expand_mask_poly_x4(
                &rho_pp,
                [
                    kappa.wrapping_add(j as u16),
                    kappa.wrapping_add((j + 1) as u16),
                    kappa.wrapping_add((j + 2) as u16),
                    kappa.wrapping_add((j + 3) as u16),
                ],
                cfg.gamma1,
            );

            y[j..j + 4].copy_from_slice(&batch);
            batch.zeroize();
            j += 4;
        }

        while j < L {
            y[j] = expand_mask_poly(&rho_pp, kappa.wrapping_add(j as u16), cfg.gamma1);
            j += 1;
        }

        for col in 0..L {
            y_hat[col] = y[col];
            y_hat[col].ntt();
        }

        kappa = kappa.wrapping_add(L as u16);

        // `w = NTT^-1(A_hat * y_hat)` and hash `w1` into `c_tilde`.
        let mut c_xof = Shake256::new();
        c_xof.update(&mu);
        for i in 0..K {
            if let Some(a_buf) = cached_a.as_deref()
                && a_buf.len() >= K * L
            {
                w[i] = Poly::mul_ntt_row_dot(&a_buf[i * L..(i + 1) * L], y_hat);
            } else {
                let mut a_row = [Poly::default(); L];
                let mut col = 0usize;
                while col + 4 <= L {
                    let batch = rej_ntt_poly_x4(
                        &rho,
                        [
                            (col as u8, i as u8),
                            ((col + 1) as u8, i as u8),
                            ((col + 2) as u8, i as u8),
                            ((col + 3) as u8, i as u8),
                        ],
                    );

                    a_row[col..col + 4].copy_from_slice(&batch);
                    col += 4;
                }

                while col < L {
                    a_row[col] = rej_ntt_poly(&rho, col as u8, i as u8);
                    col += 1;
                }

                w[i] = Poly::mul_ntt_row_dot(&a_row, y_hat);
            }

            w[i].inv_ntt();
            let mut w1_i = Poly::default();
            for coeff_idx in 0..N {
                w1_i.0[coeff_idx] = high_bits(w[i].0[coeff_idx], cfg.gamma2);
            }

            pack_w1(&w1_i, cfg.gamma2, &mut w1_poly_buf[..cfg.w1_poly_bytes]);
            w1_i.zeroize();
            c_xof.update(&w1_poly_buf[..cfg.w1_poly_bytes]);
        }

        w1_poly_buf.zeroize();
        c_xof
            .finalize_xof()
            .squeeze(&mut c_tilde[..cfg.c_tilde_len]);

        let mut c_hat = sample_in_ball(&c_tilde[..cfg.c_tilde_len], cfg.tau);
        c_hat.ntt();

        // Stage 1: evaluate `z = y + cs1` across ALL `L` polynomials with zero early exit.
        let mut z_reject = Choice::FALSE;
        for col in 0..L {
            let mut cs1_j = c_hat.mul_ntt(&s1_hat[col]);
            cs1_j.inv_ntt();
            z[col] = y[col].add(&cs1_j);
            cs1_j.zeroize();
            z_reject |= ct_ge_u32(inf_norm(&z[col]) as u32, z_bound);
        }

        if z_reject.to_bool() {
            continue;
        }

        // Stage 2: evaluate `r0 = LowBits(w - cs2)` across ALL `K` polynomials branchlessly.
        let mut r0_reject = Choice::FALSE;
        for i in 0..K {
            let mut cs2_i = c_hat.mul_ntt(&s2_hat[i]);
            cs2_i.inv_ntt();
            w_minus_cs2[i] = w[i].sub(&cs2_i);
            cs2_i.zeroize();
            let mut r0_max = 0i32;

            for &coeff in &w_minus_cs2[i].0 {
                let lb = branchless_abs_i32(low_bits(coeff, cfg.gamma2));
                let gt = r0_max.wrapping_sub(lb) >> 31;
                r0_max = (lb & gt) | (r0_max & !gt);
            }

            r0_reject |= ct_ge_u32(r0_max as u32, r0_bound);
        }

        if r0_reject.to_bool() {
            continue;
        }

        // Stage 3: evaluate `ct0` norm `< gamma2` and `MakeHint` across ALL `K` polynomials branchlessly.
        let mut h_reject = Choice::FALSE;
        let mut hint_count = 0u32;
        for i in 0..K {
            let mut ct0_i = c_hat.mul_ntt(&t0_hat[i]);
            ct0_i.inv_ntt();
            h_reject |= ct_ge_u32(inf_norm(&ct0_i) as u32, ct0_bound);
            let mut r_plus = w_minus_cs2[i].add(&ct0_i);

            for coeff_idx in 0..N {
                let neg_ct0 = mod_sub(0, ct0_i.0[coeff_idx]);
                let h_bit = make_hint_ct(neg_ct0, r_plus.0[coeff_idx], cfg.gamma2).unwrap_u8();
                hints[i][coeff_idx] = h_bit;
                hint_count = hint_count.wrapping_add(u32::from(h_bit));
            }

            ct0_i.zeroize();
            r_plus.zeroize();
        }

        h_reject |= ct_gt_u32(hint_count, cfg.omega as u32);
        if h_reject.to_bool() {
            hints.zeroize();
            continue;
        }

        // Candidate accepted: `(c_tilde, z, hints)` is now the public signature.
        sig_out[..cfg.c_tilde_len].copy_from_slice(&c_tilde[..cfg.c_tilde_len]);
        let mut spos = cfg.c_tilde_len;
        for z_j in z.iter() {
            pack_z(z_j, cfg.gamma1, &mut sig_out[spos..spos + cfg.z_poly_bytes]);
            spos += cfg.z_poly_bytes;
        }

        pack_hints::<K>(&hints, cfg.omega, &mut sig_out[spos..]);
        hints.zeroize();
        rho_pp.zeroize();
        return Ok(());
    }

    hints.zeroize();
    rho_pp.zeroize();
    Err(MlDsaError::InvalidSecretKey)
}

/// Branchless single-attempt ML-DSA-65 candidate evaluation anchor for Valgrind `ctgrind`
/// auditing (verifies zero secret-dependent jumps or memory accesses across `s1`/`s2`/`t0`
/// unpacking, NTT/INTT, norm checks, `Decompose`/`LowBits`, `MakeHint`, and `pack_z`).
#[doc(hidden)]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation
)]
pub fn __audit_mldsa65_ct_candidate(
    sk_secret_tail: &[u8; 3904],
    c_tilde: &[u8; 48],
    y_seed: &[u8; 64],
    z_packed_out: &mut [u8; 3200],
) -> Choice {
    const K: usize = 6;
    const L: usize = 5;
    let cfg = CFG_65;

    let mut pos = 0usize;
    let mut ok = Choice::TRUE;
    let mut s1_hat = [Poly::default(); L];

    for slot in &mut s1_hat {
        let (p, e_ok) = unpack_eta_ct(&sk_secret_tail[pos..pos + cfg.eta_poly_bytes], cfg.eta);
        ok &= e_ok;
        *slot = p;
        slot.ntt();
        pos += cfg.eta_poly_bytes;
    }

    let mut s2_hat = [Poly::default(); K];
    for slot in &mut s2_hat {
        let (p, e_ok) = unpack_eta_ct(&sk_secret_tail[pos..pos + cfg.eta_poly_bytes], cfg.eta);
        ok &= e_ok;
        *slot = p;
        slot.ntt();
        pos += cfg.eta_poly_bytes;
    }

    let mut t0_hat = [Poly::default(); K];
    for slot in &mut t0_hat {
        *slot = unpack_t0(&sk_secret_tail[pos..pos + 416]);
        slot.ntt();
        pos += 416;
    }

    let mut y = [Poly::default(); L];
    for (j, y_slot) in y.iter_mut().enumerate() {
        *y_slot = expand_mask_poly(y_seed, j as u16, cfg.gamma1);
    }

    let w = [Poly::default(); K];
    let mut c_hat = sample_in_ball(c_tilde, cfg.tau);
    c_hat.ntt();

    let mut reject = !ok;
    for j in 0..L {
        let mut cs1_j = c_hat.mul_ntt(&s1_hat[j]);
        cs1_j.inv_ntt();
        let z_j = y[j].add(&cs1_j);
        cs1_j.zeroize();
        reject |= ct_ge_u32(inf_norm(&z_j) as u32, (cfg.gamma1 - cfg.beta) as u32);
        pack_z(&z_j, cfg.gamma1, &mut z_packed_out[j * 640..(j + 1) * 640]);
    }

    let mut hint_count = 0u32;
    for i in 0..K {
        let mut cs2_i = c_hat.mul_ntt(&s2_hat[i]);
        cs2_i.inv_ntt();
        let w_m = w[i].sub(&cs2_i);
        cs2_i.zeroize();
        let mut r0_max = 0i32;

        for &coeff in &w_m.0 {
            let lb = branchless_abs_i32(low_bits(coeff, cfg.gamma2));
            let gt = r0_max.wrapping_sub(lb) >> 31;
            r0_max = (lb & gt) | (r0_max & !gt);
        }

        reject |= ct_ge_u32(r0_max as u32, (cfg.gamma2 - cfg.beta) as u32);

        let mut t0_prod = c_hat.mul_ntt(&t0_hat[i]);
        t0_prod.inv_ntt();
        reject |= ct_ge_u32(inf_norm(&t0_prod) as u32, cfg.gamma2 as u32);
        let r_plus = w_m.add(&t0_prod);

        for coeff_idx in 0..N {
            let neg_ct0 = mod_sub(0, t0_prod.0[coeff_idx]);
            let h_bit = make_hint_ct(neg_ct0, r_plus.0[coeff_idx], cfg.gamma2).unwrap_u8();
            hint_count = hint_count.wrapping_add(u32::from(h_bit));
        }

        t0_prod.zeroize();
    }

    reject |= ct_gt_u32(hint_count, cfg.omega as u32);
    s1_hat.zeroize();
    s2_hat.zeroize();
    t0_hat.zeroize();
    y.zeroize();
    !reject
}

/// Dual-ISA NTT/INTT/mul_ntt/row_dot equivalence self-test (`BASELINE` vs `cached()`).
#[doc(hidden)]
#[must_use]
pub fn __test_mldsa_ntt_dual_isa(seed: &[u8; 32]) -> bool {
    let p0 = rej_ntt_poly(seed, 0, 0);
    let p1 = rej_ntt_poly(seed, 1, 0);
    let mut f_base = p0;
    let mut f_simd = p0;
    f_base.ntt_with_features(CpuFeatures::BASELINE);
    f_simd.ntt_with_features(CpuFeatures::cached());
    if f_base.0 != f_simd.0 {
        return false;
    }

    let m_base = f_base.mul_ntt_with_features(&p1, CpuFeatures::BASELINE);
    let m_simd = f_simd.mul_ntt_with_features(&p1, CpuFeatures::cached());
    if m_base.0 != m_simd.0 {
        return false;
    }

    let row_a = [f_base, p1];
    let row_b = [p1, f_base];
    let d_base = Poly::mul_ntt_row_dot_with_features(&row_a, &row_b, CpuFeatures::BASELINE);
    let d_simd = Poly::mul_ntt_row_dot_with_features(&row_a, &row_b, CpuFeatures::cached());
    if d_base.0 != d_simd.0 {
        return false;
    }

    f_base.inv_ntt_with_features(CpuFeatures::BASELINE);
    f_simd.inv_ntt_with_features(CpuFeatures::cached());
    f_base.0 == f_simd.0 && f_base.0 == p0.0
}

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
fn mldsa_verify_internal<const K: usize, const L: usize>(
    cfg: DsaCfg,
    pk: &[u8],
    tr: &[u8; 64],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), MlDsaError> {
    if ctx.len() > 255 {
        return Err(MlDsaError::ContextTooLong);
    }

    let c_tilde = &sig[..cfg.c_tilde_len];
    let mut spos = cfg.c_tilde_len;
    let mut z_hat = [Poly::default(); L];

    for slot in &mut z_hat {
        let z_j = unpack_z(&sig[spos..spos + cfg.z_poly_bytes], cfg.gamma1);
        if inf_norm(&z_j) >= cfg.gamma1 - cfg.beta {
            return Err(MlDsaError::VerificationFailed);
        }

        *slot = z_j;
        slot.ntt();
        spos += cfg.z_poly_bytes;
    }

    let hints = unpack_hints::<K>(&sig[spos..], cfg.omega).ok_or(MlDsaError::InvalidSignature)?;

    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);

    let mut mu = [0u8; 64];
    let mut mu_xof = Shake256::new();
    mu_xof.update(tr);
    mu_xof.update(&[0x00, ctx.len() as u8]);
    mu_xof.update(ctx);
    mu_xof.update(msg);
    mu_xof.finalize_xof().squeeze(&mut mu);

    let mut c_hat = sample_in_ball(c_tilde, cfg.tau);
    c_hat.ntt();

    let mut w1_poly_buf = [0u8; 192];
    let mut c_xof = Shake256::new();
    c_xof.update(&mu);

    let mut a_row = [Poly::default(); L];
    for i in 0..K {
        let mut col = 0usize;
        while col + 4 <= L {
            let batch = rej_ntt_poly_x4(
                &rho,
                [
                    (col as u8, i as u8),
                    ((col + 1) as u8, i as u8),
                    ((col + 2) as u8, i as u8),
                    ((col + 3) as u8, i as u8),
                ],
            );

            a_row[col..col + 4].copy_from_slice(&batch);
            col += 4;
        }

        while col < L {
            a_row[col] = rej_ntt_poly(&rho, col as u8, i as u8);
            col += 1;
        }

        let mut w_i = Poly::mul_ntt_row_dot(&a_row, &z_hat);
        let mut t1_i = unpack_t1(&pk[32 + i * 320..32 + (i + 1) * 320]);
        for coeff in &mut t1_i.0 {
            *coeff = mod_pos(*coeff << D_BITS);
        }

        t1_i.ntt();
        let ct1_i = c_hat.mul_ntt(&t1_i);
        w_i = w_i.sub(&ct1_i);
        w_i.inv_ntt();

        let mut high_w1 = Poly::default();
        for coeff_idx in 0..N {
            high_w1.0[coeff_idx] = use_hint(hints[i][coeff_idx], w_i.0[coeff_idx], cfg.gamma2);
        }

        pack_w1(&high_w1, cfg.gamma2, &mut w1_poly_buf[..cfg.w1_poly_bytes]);
        c_xof.update(&w1_poly_buf[..cfg.w1_poly_bytes]);
    }

    let mut c_tilde_prime = [0u8; 64];
    c_xof
        .finalize_xof()
        .squeeze(&mut c_tilde_prime[..cfg.c_tilde_len]);

    if ct_eq(c_tilde, &c_tilde_prime[..cfg.c_tilde_len]).to_bool() {
        Ok(())
    } else {
        Err(MlDsaError::VerificationFailed)
    }
}

// =============================================================================
// Macro defining typed ML-DSA-44, ML-DSA-65, and ML-DSA-87 APIs
// =============================================================================

macro_rules! define_mldsa_variant {
    (
        $doc:expr,
        $dsa:ident,
        $pk_ty:ident,
        $sk_ty:ident,
        $sig_ty:ident,
        K = $k:expr,
        L = $l:expr,
        PK_LEN = $pk_len:expr,
        SK_LEN = $sk_len:expr,
        SIG_LEN = $sig_len:expr,
        CFG = $cfg:expr,
        OID = $oid:expr,
        TLS_SCHEME = $tls_scheme:expr
    ) => {
        /// ML-DSA verifying (public) key (with precomputed `tr = SHAKE256(pk, 64)`).
        #[derive(Clone)]
        pub struct $pk_ty {
            bytes: [u8; $pk_len],
            tr: [u8; 64],
        }

        impl PartialEq for $pk_ty {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                self.bytes == other.bytes
            }
        }

        impl Eq for $pk_ty {}

        impl fmt::Debug for $pk_ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($pk_ty))
                    .field("len", &$pk_len)
                    .finish_non_exhaustive()
            }
        }

        impl $pk_ty {
            /// IANA TLS 1.3 `SignatureScheme` codepoint (`draft-ietf-tls-mldsa`).
            pub const TLS_SIGNATURE_SCHEME: u16 = $tls_scheme;
            pub const LEN: usize = $pk_len;

            pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlDsaError> {
                if bytes.len() != $pk_len {
                    return Err(MlDsaError::InvalidPublicKey);
                }
                let mut arr = [0u8; $pk_len];
                arr.copy_from_slice(bytes);
                let mut tr = [0u8; 64];
                let mut tr_xof = Shake256::new();
                tr_xof.update(&arr);
                tr_xof.finalize_xof().squeeze(&mut tr);
                Ok(Self { bytes: arr, tr })
            }

            /// Parses an X.509 `SubjectPublicKeyInfo` DER per RFC 9881 (requiring exact OID
            /// and absent `AlgorithmIdentifier` parameters).
            pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, MlDsaError> {
                let key_bytes = crate::asn1::parse_spki_no_params(spki_der, $oid)
                    .map_err(|_| MlDsaError::InvalidPublicKey)?;
                Self::from_bytes(key_bytes)
            }

            #[must_use]
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; $pk_len] {
                &self.bytes
            }

            /// Precomputed 64-byte FIPS 204 public-key transcript hash `tr = SHAKE256(pk, 64)`.
            #[must_use]
            #[inline]
            pub const fn transcript_hash(&self) -> &[u8; 64] {
                &self.tr
            }

            /// Verifies a pure ML-DSA signature with empty context `""` (FIPS 204 §5.3).
            pub fn verify(&self, message: &[u8], signature: &$sig_ty) -> Result<(), MlDsaError> {
                self.verify_with_context(message, &[], signature)
            }

            /// Verifies a pure ML-DSA signature with an explicit domain-separation context (`<= 255` bytes).
            pub fn verify_with_context(
                &self,
                message: &[u8],
                context: &[u8],
                signature: &$sig_ty,
            ) -> Result<(), MlDsaError> {
                mldsa_verify_internal::<$k, $l>(
                    $cfg,
                    &self.bytes,
                    &self.tr,
                    message,
                    context,
                    &signature.bytes,
                )
            }
        }

        /// ML-DSA signature.
        #[derive(Clone, PartialEq, Eq)]
        pub struct $sig_ty {
            bytes: [u8; $sig_len],
        }

        impl fmt::Debug for $sig_ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($sig_ty))
                    .field("len", &$sig_len)
                    .finish_non_exhaustive()
            }
        }

        impl $sig_ty {
            pub const LEN: usize = $sig_len;

            pub const fn from_bytes(bytes: &[u8]) -> Result<Self, MlDsaError> {
                if bytes.len() != $sig_len {
                    return Err(MlDsaError::InvalidSignature);
                }
                let mut arr = [0u8; $sig_len];
                arr.copy_from_slice(bytes);
                Ok(Self { bytes: arr })
            }

            #[must_use]
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; $sig_len] {
                &self.bytes
            }
        }

        /// ML-DSA signing (private) key (validated for consistency and volatile-zeroized on [`Drop`]).
        pub struct $sk_ty {
            bytes: SecretBytes<$sk_len>,
            pk: $pk_ty,
        }

        impl fmt::Debug for $sk_ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($sk_ty), "([REDACTED])"))
            }
        }

        impl Zeroize for $sk_ty {
            #[inline]
            fn zeroize(&mut self) {
                self.bytes.zeroize();
            }
        }

        impl $sk_ty {
            pub const LEN: usize = $sk_len;

            /// Parses and validates an expanded FIPS 204 signing key in constant time (verifying
            /// `s1`/`s2` `eta` bounds, `Power2Round` consistency of `t0`, and `tr == SHAKE256(pk)`).
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlDsaError> {
                if bytes.len() != $sk_len {
                    return Err(MlDsaError::InvalidSecretKey);
                }
                let mut pk_bytes = [0u8; $pk_len];
                let mut tr = [0u8; 64];
                mldsa_validate_sk_derive_pk::<$k, $l>($cfg, bytes, &mut pk_bytes, &mut tr)?;
                let mut sk_bytes = SecretBytes::<$sk_len>::zeroed();
                sk_bytes.expose_secret_mut().copy_from_slice(bytes);
                Ok(Self {
                    bytes: sk_bytes,
                    pk: $pk_ty {
                        bytes: pk_bytes,
                        tr,
                    },
                })
            }

            /// Generates an ML-DSA keypair deterministically from a 32-byte seed `xi` (FIPS 204 Alg. 6).
            #[must_use]
            pub fn from_seed(xi: &[u8; 32]) -> (Self, $pk_ty) {
                let _dit = crate::dit::DitGuard::enter();
                let mut pk_bytes = [0u8; $pk_len];
                let mut sk_bytes = SecretBytes::<$sk_len>::zeroed();
                mldsa_keygen_internal::<$k, $l>(
                    $cfg,
                    xi,
                    &mut pk_bytes,
                    sk_bytes.expose_secret_mut(),
                );
                let mut tr = [0u8; 64];
                if let Some(src) = sk_bytes.expose_secret().get(64..128) {
                    tr.copy_from_slice(src);
                }
                let pk = $pk_ty {
                    bytes: pk_bytes,
                    tr,
                };
                (
                    Self {
                        bytes: sk_bytes,
                        pk: pk.clone(),
                    },
                    pk,
                )
            }

            /// Generates a fresh ML-DSA keypair using explicit randomness from `rng`.
            #[must_use]
            pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> (Self, $pk_ty) {
                let mut xi = [0u8; 32];
                rng.fill_bytes(&mut xi);
                let pair = Self::from_seed(&xi);
                xi.zeroize();
                pair
            }

            /// Returns the corresponding [`VerifyingKey`]($pk_ty).
            #[must_use]
            #[inline]
            pub const fn verifying_key(&self) -> &$pk_ty {
                &self.pk
            }

            #[must_use]
            #[inline]
            pub const fn expose_bytes(&self) -> &[u8; $sk_len] {
                self.bytes.expose_secret()
            }

            /// Signs `message` in hedged mode (recommended per FIPS 204 §5.2) using `rng`.
            /// Hedged ML-DSA signing with empty context `""` (`rnd` drawn from `rng`).
            pub fn sign<R: RngCore + ?Sized>(
                &self,
                rng: &mut R,
                message: &[u8],
            ) -> Result<$sig_ty, MlDsaError> {
                self.sign_with_context(rng, message, &[])
            }

            /// Hedged ML-DSA signing under explicit `context` (`<= 255` bytes).
            pub fn sign_with_context<R: RngCore + ?Sized>(
                &self,
                rng: &mut R,
                message: &[u8],
                context: &[u8],
            ) -> Result<$sig_ty, MlDsaError> {
                let mut rnd = [0u8; 32];
                rng.fill_bytes(&mut rnd);
                let res = self.sign_with_rnd(message, context, &rnd);
                rnd.zeroize();
                res
            }

            /// Fast scratch-accelerated hedged signing with empty context `""`.
            pub fn sign_in<R: RngCore + ?Sized>(
                &self,
                scratch: &mut Scratch<'_>,
                rng: &mut R,
                message: &[u8],
            ) -> Result<$sig_ty, MlDsaError> {
                self.sign_in_with_context(scratch, rng, message, &[])
            }

            /// Fast scratch-accelerated hedged signing under explicit `context` (`<= 255` bytes).
            pub fn sign_in_with_context<R: RngCore + ?Sized>(
                &self,
                scratch: &mut Scratch<'_>,
                rng: &mut R,
                message: &[u8],
                context: &[u8],
            ) -> Result<$sig_ty, MlDsaError> {
                let mut rnd = [0u8; 32];
                rng.fill_bytes(&mut rnd);
                let res = self.sign_in_with_rnd(scratch, message, context, &rnd);
                rnd.zeroize();
                res
            }

            /// Deterministic pure ML-DSA signing (`rnd = [0u8; 32]`, empty context `""`).
            pub fn sign_deterministic(&self, message: &[u8]) -> Result<$sig_ty, MlDsaError> {
                self.sign_deterministic_with_context(message, &[])
            }

            /// Deterministic pure ML-DSA signing (`rnd = [0u8; 32]`, FIPS 204 §5.2) under `context`.
            pub fn sign_deterministic_with_context(
                &self,
                message: &[u8],
                context: &[u8],
            ) -> Result<$sig_ty, MlDsaError> {
                self.sign_with_rnd(message, context, &[0u8; 32])
            }

            /// Scratch-backed deterministic pure ML-DSA signing (`rnd = [0u8; 32]`, empty context `""`).
            pub fn sign_deterministic_in(
                &self,
                scratch: &mut Scratch<'_>,
                message: &[u8],
            ) -> Result<$sig_ty, MlDsaError> {
                self.sign_deterministic_in_with_context(scratch, message, &[])
            }

            /// Scratch-backed deterministic pure ML-DSA signing (`rnd = [0u8; 32]`) under `context`.
            pub fn sign_deterministic_in_with_context(
                &self,
                scratch: &mut Scratch<'_>,
                message: &[u8],
                context: &[u8],
            ) -> Result<$sig_ty, MlDsaError> {
                self.sign_in_with_rnd(scratch, message, context, &[0u8; 32])
            }

            /// Signs with explicit 32-byte `rnd` (streaming `A_hat` without requiring a `Scratch`).
            #[allow(clippy::large_stack_arrays)]
            pub fn sign_with_rnd(
                &self,
                message: &[u8],
                context: &[u8],
                rnd: &[u8; 32],
            ) -> Result<$sig_ty, MlDsaError> {
                let _dit = crate::dit::DitGuard::enter();
                let mut ws = [Poly::default(); 4 * $l + 4 * $k];
                let mut sig = [0u8; $sig_len];
                mldsa_sign_with_workspace::<$k, $l>(
                    $cfg,
                    self.bytes.expose_secret(),
                    message,
                    context,
                    rnd,
                    None,
                    &mut ws,
                    &mut sig,
                )?;
                Ok($sig_ty { bytes: sig })
            }

            /// Scratch-accelerated signing with explicit `rnd` (zero large polynomial arrays on stack).
            pub fn sign_in_with_rnd(
                &self,
                scratch: &mut Scratch<'_>,
                message: &[u8],
                context: &[u8],
                rnd: &[u8; 32],
            ) -> Result<$sig_ty, MlDsaError> {
                let _dit = crate::dit::DitGuard::enter();
                let mut scope = scratch.scope();
                let total_polys = $k * $l + 4 * $l + 4 * $k;
                let all_polys = scope
                    .alloc_copied(total_polys, Poly::default())
                    .map_err(MlDsaError::Alloc)?;
                let (a_buf, secret_ws) = all_polys.split_at_mut($k * $l);
                let mut sig = [0u8; $sig_len];
                mldsa_sign_with_workspace::<$k, $l>(
                    $cfg,
                    self.bytes.expose_secret(),
                    message,
                    context,
                    rnd,
                    Some(a_buf),
                    secret_ws,
                    &mut sig,
                )?;
                Ok($sig_ty { bytes: sig })
            }
        }

        #[doc = $doc]
        #[derive(Debug, Clone, Copy)]
        pub struct $dsa;

        impl $dsa {
            /// IANA TLS 1.3 `SignatureScheme` codepoint (`draft-ietf-tls-mldsa`).
            pub const TLS_SIGNATURE_SCHEME: u16 = $tls_scheme;
            pub const PK_LEN: usize = $pk_len;
            pub const SK_LEN: usize = $sk_len;
            pub const SIG_LEN: usize = $sig_len;

            #[must_use]
            #[inline]
            pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> ($sk_ty, $pk_ty) {
                $sk_ty::generate(rng)
            }

            #[must_use]
            #[inline]
            pub fn from_seed(xi: &[u8; 32]) -> ($sk_ty, $pk_ty) {
                $sk_ty::from_seed(xi)
            }
        }
    };
}

const CFG_44: DsaCfg = DsaCfg {
    tau: 39,
    c_tilde_len: 32,
    gamma1: 1 << 17,
    gamma2: (Q - 1) / 88,
    eta: 2,
    beta: 78,
    omega: 80,
    eta_poly_bytes: 96,
    z_poly_bytes: 576,
    w1_poly_bytes: 192,
};

const CFG_65: DsaCfg = DsaCfg {
    tau: 49,
    c_tilde_len: 48,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    eta: 4,
    beta: 196,
    omega: 55,
    eta_poly_bytes: 128,
    z_poly_bytes: 640,
    w1_poly_bytes: 128,
};

const CFG_87: DsaCfg = DsaCfg {
    tau: 60,
    c_tilde_len: 64,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    eta: 2,
    beta: 120,
    omega: 75,
    eta_poly_bytes: 96,
    z_poly_bytes: 640,
    w1_poly_bytes: 128,
};

/// Disassembly audit anchor keeping both scalar and SIMD ML-DSA `Poly` NTT/mul/decompose live under LTO.
#[doc(hidden)]
#[inline(never)]
pub fn __audit_mldsa_poly_ops(a: &mut [i32; N], b: &[i32; N]) -> u8 {
    let mut pa = Poly(*a);
    let mut pb = Poly(*b);
    pa.ntt_with_features(CpuFeatures::BASELINE);
    pb.ntt_with_features(CpuFeatures::BASELINE);
    let mut prod = pa.mul_ntt_with_features(&pb, CpuFeatures::BASELINE);
    let row_a = [pa, pb];
    let row_b = [pb, pa];
    let dot_base = Poly::mul_ntt_row_dot_with_features(&row_a, &row_b, CpuFeatures::BASELINE);
    let dot_simd = Poly::mul_ntt_row_dot(&row_a, &row_b);
    prod = prod.add(&dot_base).add(&dot_simd);
    prod.inv_ntt_with_features(CpuFeatures::BASELINE);
    prod.ntt();
    prod.inv_ntt();
    let mut h = Choice::FALSE;

    for (dst, &x) in a.iter_mut().zip(prod.0.iter()) {
        let (p1, p0) = power2round(x);
        let (d1, d0) = decompose(x, CFG_65.gamma2);
        h |= make_hint_ct(d1, p1, CFG_44.gamma2);
        *dst = p0.wrapping_add(d0);
    }

    h.unwrap_u8()
}

/// Dual-ISA NTT/INTT/MulNTT/RowDot equivalence self-test on caller-supplied polynomials in `[0, Q)`.
#[doc(hidden)]
#[must_use]
pub fn __test_mldsa_poly_dual_isa(a: &[i32; N], b: &[i32; N]) -> bool {
    let mut f_base = Poly(*a);
    let mut f_simd = Poly(*a);
    f_base.ntt_with_features(CpuFeatures::BASELINE);
    f_simd.ntt_with_features(CpuFeatures::cached());
    if f_base.0 != f_simd.0 {
        return false;
    }

    let rhs = Poly(*b);
    let m_base = f_base.mul_ntt_with_features(&rhs, CpuFeatures::BASELINE);
    let m_simd = f_simd.mul_ntt_with_features(&rhs, CpuFeatures::cached());
    if m_base.0 != m_simd.0 {
        return false;
    }

    let row = [f_base, rhs];
    let vec = [rhs, m_base];
    let d_base = Poly::mul_ntt_row_dot_with_features(&row, &vec, CpuFeatures::BASELINE);
    let d_simd = Poly::mul_ntt_row_dot_with_features(&row, &vec, CpuFeatures::cached());
    if d_base.0 != d_simd.0 {
        return false;
    }

    f_base.inv_ntt_with_features(CpuFeatures::BASELINE);
    f_simd.inv_ntt_with_features(CpuFeatures::cached());
    f_base.0 == f_simd.0 && f_base.0 == *a
}

define_mldsa_variant!(
    "NIST FIPS 204 ML-DSA-44 (NIST Security Category 2).",
    MlDsa44,
    MlDsa44VerifyingKey,
    MlDsa44SigningKey,
    MlDsa44Signature,
    K = 4,
    L = 4,
    PK_LEN = 1312,
    SK_LEN = 2560,
    SIG_LEN = 2420,
    CFG = CFG_44,
    OID = crate::asn1::oid::ML_DSA_44,
    TLS_SCHEME = 0x0904
);

define_mldsa_variant!(
    "NIST FIPS 204 ML-DSA-65 (NIST Security Category 3 — recommended default PQ signature).",
    MlDsa65,
    MlDsa65VerifyingKey,
    MlDsa65SigningKey,
    MlDsa65Signature,
    K = 6,
    L = 5,
    PK_LEN = 1952,
    SK_LEN = 4032,
    SIG_LEN = 3309,
    CFG = CFG_65,
    OID = crate::asn1::oid::ML_DSA_65,
    TLS_SCHEME = 0x0905
);

define_mldsa_variant!(
    "NIST FIPS 204 ML-DSA-87 (NIST Security Category 5 / NSA CNSA 2.0).",
    MlDsa87,
    MlDsa87VerifyingKey,
    MlDsa87SigningKey,
    MlDsa87Signature,
    K = 8,
    L = 7,
    PK_LEN = 2592,
    SK_LEN = 4896,
    SIG_LEN = 4627,
    CFG = CFG_87,
    OID = crate::asn1::oid::ML_DSA_87,
    TLS_SCHEME = 0x0906
);
