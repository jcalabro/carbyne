//! NIST FIPS 203 ML-KEM (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) post-quantum
//! Key-Encapsulation Mechanism.
//!
//! - **Recommended default:** [`MlKem768`] (NIST Security Category 3) or hybrid
//!   [`crate::pq::X25519MlKem768`].
//! - **CNSA 2.0 / Category 5:** [`MlKem1024`].
//! - 100% `#![forbid(unsafe_code)]`, zero heap allocation, division-free constant-time
//!   `Compress_d` / `Decompress_d`, constant-time implicit rejection (FIPS 203 Alg. 18), and
//!   strict encapsulation/decapsulation key validation (FIPS 203 §7.2–7.3).

use core::fmt;

use carbyne_rand::RngCore;
use carbyne_sys::CpuFeatures;

use crate::secret::{SecretBytes, Zeroize};
use crate::sha3::{Shake128, Shake128x4, Shake256, Shake256x4, sha3_256, sha3_512};
use crate::subtle::{Choice, ct_eq, ct_lt_u32, ct_select_bytes};

const Q: i32 = 3329;
const N: usize = 256;

/// `zeta^BitRev7(k) mod 3329` for `k in 0..128` (FIPS 203 §4.3).
const ZETAS: [i16; 128] = build_zetas();

/// Centered Montgomery-scaled `(zeta^BitRev7(k) * 2^16) mod+- 3329` in `[-1664, 1664]` for AVX2 NTT.
const ZETAS_MONT: [i16; 128] = build_zetas_mont();

/// `zeta^(2 * BitRev7(k) + 1) mod 3329` for `k in 0..128` (FIPS 203 Alg. 11).
const GAMMAS: [i16; 128] = build_gammas();

/// Centered Montgomery-scaled `(GAMMAS[k] * 2^16) mod+- 3329` in `[-1664, 1664]` for SIMD `MulNTT`.
const GAMMAS_MONT: [i16; 128] = build_gammas_mont();

const fn bitrev7(mut x: usize) -> u32 {
    let mut r = 0u32;
    let mut i = 0;
    while i < 7 {
        #[allow(clippy::cast_possible_truncation)]
        {
            r = (r << 1) | ((x & 1) as u32);
        }

        x >>= 1;
        i += 1;
    }

    r
}

const fn pow_mod_q(mut base: i32, mut exp: u32) -> i16 {
    let mut acc = 1i32;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = (acc * base) % Q;
        }

        base = (base * base) % Q;
        exp >>= 1;
    }

    #[allow(clippy::cast_possible_truncation)]
    {
        acc as i16
    }
}

#[allow(clippy::indexing_slicing)]
const fn build_zetas() -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut k = 0usize;
    while k < 128 {
        out[k] = pow_mod_q(17, bitrev7(k));
        k += 1;
    }

    out
}

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const fn build_zetas_mont() -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut k = 0usize;
    while k < 128 {
        let mut v = ((ZETAS[k] as i32) << 16) % Q;
        if v > Q / 2 {
            v -= Q;
        }

        out[k] = v as i16;
        k += 1;
    }

    out
}

#[allow(clippy::indexing_slicing)]
const fn build_gammas() -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut k = 0usize;
    while k < 128 {
        out[k] = pow_mod_q(17, 2 * bitrev7(k) + 1);
        k += 1;
    }

    out
}

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const fn build_gammas_mont() -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut k = 0usize;
    while k < 128 {
        let mut v = ((GAMMAS[k] as i32) << 16) % Q;
        if v > Q / 2 {
            v -= Q;
        }

        out[k] = v as i16;
        k += 1;
    }

    out
}

/// Error returned when validating an ML-KEM encapsulation or decapsulation key or ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlKemError {
    /// Encapsulation key failed length or FIPS 203 §7.2 modulus check (`coeff >= 3329`).
    InvalidEncapsulationKey,

    /// Decapsulation key failed length or FIPS 203 §7.3 `H(ek)` hash check.
    InvalidDecapsulationKey,

    /// Ciphertext has wrong length for the chosen parameter set.
    InvalidCiphertextLength,
}

impl fmt::Display for MlKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidEncapsulationKey => {
                "invalid ML-KEM encapsulation key (modulus check failed)"
            }
            Self::InvalidDecapsulationKey => "invalid ML-KEM decapsulation key (hash check failed)",
            Self::InvalidCiphertextLength => "invalid ML-KEM ciphertext length",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for MlKemError {}

/// 32-byte ML-KEM shared secret (volatile-zeroized on [`Drop`]).
pub struct MlKemSharedSecret(SecretBytes<32>);

impl fmt::Debug for MlKemSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKemSharedSecret([REDACTED])")
    }
}

impl Zeroize for MlKemSharedSecret {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl crate::subtle::ConstantTimeEq for MlKemSharedSecret {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        crate::subtle::ct_eq_fixed(self.0.expose_secret(), other.0.expose_secret())
    }
}

impl MlKemSharedSecret {
    pub const LEN: usize = 32;

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

// =============================================================================
// Polynomial Arithmetic in R_q = Z_3329[X] / (X^256 + 1)
// =============================================================================

#[derive(Clone, Copy)]
struct Poly([i16; N]);

impl Default for Poly {
    #[inline]
    fn default() -> Self {
        Self([0i16; N])
    }
}

impl Zeroize for Poly {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Constant-time reduction of `x` (where `0 <= x < 2*Q`) into `[0, Q)`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn cond_sub_q(x: i32) -> i16 {
    let diff = x.wrapping_sub(Q);
    let mask = diff >> 31; // -1 if x < Q, 0 if x >= Q
    diff.wrapping_add(Q & mask) as i16
}

/// Constant-time Barrett reduction for `|x| < 2^26` into `[0, Q)`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn barrett_reduce(x: i32) -> i16 {
    // 2^26 / 3329 = 20158.76 -> v = 20159
    let t = ((x as i64).wrapping_mul(20_159).wrapping_add(1 << 25) >> 26) as i32;
    let r = x.wrapping_sub(t.wrapping_mul(Q));
    // Map `r` from `[-Q, Q]` into `[0, Q)` branchlessly.
    let r_pos = r.wrapping_add(Q & (r >> 31));
    cond_sub_q(r_pos)
}

#[inline]
const fn mod_add(a: i16, b: i16) -> i16 {
    cond_sub_q((a as i32).wrapping_add(b as i32))
}

#[inline]
const fn mod_sub(a: i16, b: i16) -> i16 {
    cond_sub_q((a as i32).wrapping_add(Q).wrapping_sub(b as i32))
}

#[inline]
const fn mod_mul(a: i16, b: i16) -> i16 {
    barrett_reduce((a as i32).wrapping_mul(b as i32))
}

impl Poly {
    #[inline]
    fn add_assign(&mut self, rhs: &Self) {
        for (d, &b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *d = mod_add(*d, b);
        }
    }

    #[inline]
    fn sub(&self, rhs: &Self) -> Self {
        let mut out = Self::default();
        for ((d, &a), &b) in out.0.iter_mut().zip(self.0.iter()).zip(rhs.0.iter()) {
            *d = mod_sub(a, b);
        }

        out
    }

    /// FIPS 203 Algorithm 9: Forward NTT in-place (`[0, Q)` in -> `[0, Q)` out).
    fn ntt(&mut self) {
        self.ntt_with_features(CpuFeatures::cached());
    }

    #[allow(clippy::indexing_slicing)]
    fn ntt_with_features(&mut self, features: CpuFeatures) {
        if crate::pq_simd::try_mlkem_ntt_with_features(&mut self.0, &ZETAS_MONT, features) {
            return;
        }

        let mut i = 1usize;
        let mut len = 128usize;
        while len >= 2 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS[i];
                i += 1;
                for j in start..start + len {
                    let t = mod_mul(zeta, self.0[j + len]);
                    let a = self.0[j];
                    self.0[j + len] = mod_sub(a, t);
                    self.0[j] = mod_add(a, t);
                }

                start += 2 * len;
            }

            len >>= 1;
        }
    }

    /// FIPS 203 Algorithm 10: Inverse NTT in-place (`[0, Q)` in -> `[0, Q)` out).
    fn inv_ntt(&mut self) {
        self.inv_ntt_with_features(CpuFeatures::cached());
    }

    #[allow(clippy::indexing_slicing)]
    fn inv_ntt_with_features(&mut self, features: CpuFeatures) {
        if crate::pq_simd::try_mlkem_inv_ntt_with_features(&mut self.0, &ZETAS_MONT, features) {
            return;
        }

        let mut i = 127usize;
        let mut len = 2usize;
        while len <= 128 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS[i];
                i = i.wrapping_sub(1);
                for j in start..start + len {
                    let t = self.0[j];
                    let b = self.0[j + len];
                    self.0[j] = mod_add(t, b);
                    self.0[j + len] = mod_mul(zeta, mod_sub(b, t));
                }

                start += 2 * len;
            }

            len <<= 1;
        }

        // Multiply by `128^-1 mod 3329 = 3303`.
        for coeff in &mut self.0 {
            *coeff = mod_mul(*coeff, 3303);
        }
    }

    /// FIPS 203 Algorithm 11 & 12: `MultiplyNTTs(self, rhs)` accumulated into `acc`.
    #[inline]
    fn mul_ntt_acc(&self, rhs: &Self, acc: &mut Self) {
        self.mul_ntt_acc_with_features(rhs, acc, CpuFeatures::cached());
    }

    #[allow(clippy::indexing_slicing)]
    fn mul_ntt_acc_with_features(&self, rhs: &Self, acc: &mut Self, features: CpuFeatures) {
        if crate::pq_simd::try_mlkem_mul_ntt_acc_with_features(
            &self.0,
            &rhs.0,
            &mut acc.0,
            &GAMMAS_MONT,
            features,
        ) {
            return;
        }

        for i in 0..128 {
            let a0 = i32::from(self.0[2 * i]);
            let a1 = i32::from(self.0[2 * i + 1]);
            let b0 = i32::from(rhs.0[2 * i]);
            let b1 = i32::from(rhs.0[2 * i + 1]);
            let gamma = i32::from(GAMMAS[i]);

            let a1b1 = i32::from(barrett_reduce(a1.wrapping_mul(b1)));
            let c0 = barrett_reduce(a0.wrapping_mul(b0).wrapping_add(a1b1.wrapping_mul(gamma)));
            let c1 = barrett_reduce(a0.wrapping_mul(b1).wrapping_add(a1.wrapping_mul(b0)));

            acc.0[2 * i] = mod_add(acc.0[2 * i], c0);
            acc.0[2 * i + 1] = mod_add(acc.0[2 * i + 1], c1);
        }
    }
}

/// Constant-time, division-free `Compress_d(x) = round((2^d / q) * x) mod 2^d` (exact for all
/// `x in 0..3329` and `d in {1, 4, 5, 10, 11}`).
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
const fn compress_d(x: i16, d: u32) -> u16 {
    let num = ((x as u64) << d).wrapping_add(1664);
    ((num.wrapping_mul(161_271) >> 29) & ((1u64 << d) - 1)) as u16
}

/// Constant-time `Decompress_d(y) = round((q / 2^d) * y)`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn decompress_d(y: u16, d: u32) -> i16 {
    ((y as u32)
        .wrapping_mul(Q as u32)
        .wrapping_add(1u32 << (d - 1))
        >> d) as i16
}

/// FIPS 203 Algorithm 7: `SampleNTT(rho || j || i)` via SHAKE128.
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
fn sample_ntt(rho: &[u8; 32], col_j: u8, row_i: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.update(rho);
    xof.update(&[col_j, row_i]);
    let mut reader = xof.finalize_xof();

    let mut poly = Poly::default();
    let mut buf = [0u8; 168];
    let mut j = 0usize;

    while j < N {
        reader.squeeze(&mut buf);
        let mut pos = 0usize;
        while pos + 3 <= buf.len() && j < N {
            let b0 = u16::from(buf[pos]);
            let b1 = u16::from(buf[pos + 1]);
            let b2 = u16::from(buf[pos + 2]);
            pos += 3;

            let d1 = b0 | ((b1 & 0x0F) << 8);
            let d2 = (b1 >> 4) | (b2 << 4);
            if i32::from(d1) < Q {
                poly.0[j] = d1 as i16;
                j += 1;
            }

            if i32::from(d2) < Q && j < N {
                poly.0[j] = d2 as i16;
                j += 1;
            }
        }
    }

    poly
}

/// 4-way parallel `SampleNTT(rho || j || i)` using AVX2 4-way SHAKE128.
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
fn sample_ntt_x4(rho: &[u8; 32], coords: [(u8, u8); 4]) -> [Poly; 4] {
    let mut in0 = [0u8; 34];
    let mut in1 = [0u8; 34];
    let mut in2 = [0u8; 34];
    let mut in3 = [0u8; 34];

    for (dst, (cj, ri)) in [
        (&mut in0, coords[0]),
        (&mut in1, coords[1]),
        (&mut in2, coords[2]),
        (&mut in3, coords[3]),
    ] {
        dst[..32].copy_from_slice(rho);
        dst[32] = cj;
        dst[33] = ri;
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
                let b0 = u16::from(buf[pos]);
                let b1 = u16::from(buf[pos + 1]);
                let b2 = u16::from(buf[pos + 2]);
                pos += 3;
                let d1 = b0 | ((b1 & 0x0F) << 8);
                let d2 = (b1 >> 4) | (b2 << 4);

                if i32::from(d1) < Q {
                    polys[lane].0[j] = d1 as i16;
                    j += 1;
                }

                if i32::from(d2) < Q && j < N {
                    polys[lane].0[j] = d2 as i16;
                    j += 1;
                }
            }

            filled[lane] = j;
        }
    }

    polys
}

#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]
fn cbd_from_bytes(buf: &[u8], eta: usize) -> Poly {
    let mut poly = Poly::default();
    if eta == 2 {
        for i in 0..64 {
            let o = 2 * i;
            let t = u32::from(buf[o]) | (u32::from(buf[o + 1]) << 8);
            let mut d = t & 0x5555;
            d += (t >> 1) & 0x5555;

            for j in 0..4 {
                let a = ((d >> (4 * j)) & 0x3) as i16;
                let b = ((d >> (4 * j + 2)) & 0x3) as i16;
                poly.0[4 * i + j] = mod_sub(a, b);
            }
        }
    } else {
        for i in 0..64 {
            let o = 3 * i;
            let t =
                u32::from(buf[o]) | (u32::from(buf[o + 1]) << 8) | (u32::from(buf[o + 2]) << 16);
            let mut d = t & 0x0024_9249;
            d += (t >> 1) & 0x0024_9249;
            d += (t >> 2) & 0x0024_9249;

            for j in 0..4 {
                let a = ((d >> (6 * j)) & 0x7) as i16;
                let b = ((d >> (6 * j + 3)) & 0x7) as i16;
                poly.0[4 * i + j] = mod_sub(a, b);
            }
        }
    }

    poly
}

/// 4-way parallel `SamplePolyCBD_eta` using AVX2 4-way SHAKE256.
#[allow(clippy::indexing_slicing)]
fn sample_poly_cbd_x4(sigma: &[u8; 32], nonces: [u8; 4], eta: usize) -> [Poly; 4] {
    let mut in0 = [0u8; 33];
    let mut in1 = [0u8; 33];
    let mut in2 = [0u8; 33];
    let mut in3 = [0u8; 33];

    for (dst, nonce) in [
        (&mut in0, nonces[0]),
        (&mut in1, nonces[1]),
        (&mut in2, nonces[2]),
        (&mut in3, nonces[3]),
    ] {
        dst[..32].copy_from_slice(sigma);
        dst[32] = nonce;
    }

    let mut xof = Shake256x4::absorb_short([&in0, &in1, &in2, &in3]);
    let mut blk0 = [[0u8; 136]; 4];
    xof.squeeze_block(&mut blk0);
    let mut out = [Poly::default(); 4];

    if eta == 2 {
        for lane in 0..4 {
            out[lane] = cbd_from_bytes(&blk0[lane][..128], 2);
        }
    } else {
        let mut blk1 = [[0u8; 136]; 4];
        xof.squeeze_block(&mut blk1);
        let mut raw = [0u8; 192];

        for lane in 0..4 {
            raw[..136].copy_from_slice(&blk0[lane]);
            raw[136..192].copy_from_slice(&blk1[lane][..56]);
            out[lane] = cbd_from_bytes(&raw, 3);
        }

        raw.zeroize();
        blk1.zeroize();
    }

    blk0.zeroize();
    in0.zeroize();
    in1.zeroize();
    in2.zeroize();
    in3.zeroize();
    out
}

/// FIPS 203 Algorithm 8: `SamplePolyCBD_eta(PRF_eta(sigma, nonce))` (`eta` is `2` or `3`).
#[allow(clippy::indexing_slicing)]
fn sample_poly_cbd(sigma: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    let mut xof = Shake256::new();
    xof.update(sigma);
    xof.update(&[nonce]);
    let mut reader = xof.finalize_xof();

    if eta == 2 {
        let mut buf = [0u8; 128];
        reader.squeeze(&mut buf);
        let p = cbd_from_bytes(&buf, 2);
        buf.zeroize();
        p
    } else {
        let mut buf = [0u8; 192];
        reader.squeeze(&mut buf);
        let p = cbd_from_bytes(&buf, 3);
        buf.zeroize();
        p
    }
}

/// FIPS 203 Algorithm 5 (`ByteEncode_12`): packs 256 coefficients in `[0, 3329)` into 384 bytes.
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn encode_poly_12(p: &Poly, out: &mut [u8]) {
    for i in 0..128 {
        let a = p.0[2 * i] as u16;
        let b = p.0[2 * i + 1] as u16;
        out[3 * i] = a as u8;
        out[3 * i + 1] = ((a >> 8) | (b << 4)) as u8;
        out[3 * i + 2] = (b >> 4) as u8;
    }
}

/// FIPS 203 Algorithm 6 (`ByteDecode_12`), returning `None` if `check_mod` and any coeff >= `Q`.
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
fn decode_poly_12(bytes: &[u8], check_mod: bool) -> Option<Poly> {
    if bytes.len() < 384 {
        return None;
    }

    let mut p = Poly::default();
    for i in 0..128 {
        let b0 = u16::from(bytes[3 * i]);
        let b1 = u16::from(bytes[3 * i + 1]);
        let b2 = u16::from(bytes[3 * i + 2]);
        let a = b0 | ((b1 & 0x0F) << 8);
        let b = (b1 >> 4) | (b2 << 4);
        if check_mod && (i32::from(a) >= Q || i32::from(b) >= Q) {
            return None;
        }

        p.0[2 * i] = cond_sub_q(i32::from(a));
        p.0[2 * i + 1] = cond_sub_q(i32::from(b));
    }

    Some(p)
}

/// Packs `Compress_d(p)` (`d` in `{1, 4, 5, 10, 11}`) into `32 * d` bytes.
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
fn compress_encode_poly(p: &Poly, d: u32, out: &mut [u8]) {
    match d {
        1 => {
            for i in 0..32 {
                let mut byte = 0u8;
                for j in 0..8 {
                    byte |= (compress_d(p.0[8 * i + j], 1) as u8) << j;
                }

                out[i] = byte;
            }
        }
        4 => {
            for i in 0..128 {
                let c0 = compress_d(p.0[2 * i], 4) as u8;
                let c1 = compress_d(p.0[2 * i + 1], 4) as u8;
                out[i] = c0 | (c1 << 4);
            }
        }
        5 => {
            for i in 0..32 {
                let mut t = [0u8; 8];
                for j in 0..8 {
                    t[j] = compress_d(p.0[8 * i + j], 5) as u8;
                }

                let o = 5 * i;
                out[o] = t[0] | (t[1] << 5);
                out[o + 1] = (t[1] >> 3) | (t[2] << 2) | (t[3] << 7);
                out[o + 2] = (t[3] >> 1) | (t[4] << 4);
                out[o + 3] = (t[4] >> 4) | (t[5] << 1) | (t[6] << 6);
                out[o + 4] = (t[6] >> 2) | (t[7] << 3);
            }
        }
        10 => {
            for i in 0..64 {
                let mut t = [0u16; 4];
                for j in 0..4 {
                    t[j] = compress_d(p.0[4 * i + j], 10);
                }

                let o = 5 * i;
                out[o] = t[0] as u8;
                out[o + 1] = ((t[0] >> 8) | (t[1] << 2)) as u8;
                out[o + 2] = ((t[1] >> 6) | (t[2] << 4)) as u8;
                out[o + 3] = ((t[2] >> 4) | (t[3] << 6)) as u8;
                out[o + 4] = (t[3] >> 2) as u8;
            }
        }
        11 => {
            for i in 0..32 {
                let mut t = [0u16; 8];
                for j in 0..8 {
                    t[j] = compress_d(p.0[8 * i + j], 11);
                }

                let o = 11 * i;
                out[o] = t[0] as u8;
                out[o + 1] = ((t[0] >> 8) | (t[1] << 3)) as u8;
                out[o + 2] = ((t[1] >> 5) | (t[2] << 6)) as u8;
                out[o + 3] = (t[2] >> 2) as u8;
                out[o + 4] = ((t[2] >> 10) | (t[3] << 1)) as u8;
                out[o + 5] = ((t[3] >> 7) | (t[4] << 4)) as u8;
                out[o + 6] = ((t[4] >> 4) | (t[5] << 7)) as u8;
                out[o + 7] = (t[5] >> 1) as u8;
                out[o + 8] = ((t[5] >> 9) | (t[6] << 2)) as u8;
                out[o + 9] = ((t[6] >> 6) | (t[7] << 5)) as u8;
                out[o + 10] = (t[7] >> 3) as u8;
            }
        }
        _ => {}
    }
}

/// Unpacks `32 * d` bytes and applies `Decompress_d` (`d` in `{1, 4, 5, 10, 11}`).
#[allow(clippy::indexing_slicing, clippy::many_single_char_names)]
fn decode_decompress_poly(bytes: &[u8], d: u32) -> Poly {
    let mut p = Poly::default();
    match d {
        1 => {
            for i in 0..32 {
                let b = bytes[i];
                for j in 0..8 {
                    p.0[8 * i + j] = decompress_d(u16::from((b >> j) & 1), 1);
                }
            }
        }
        4 => {
            for i in 0..128 {
                let b = bytes[i];
                p.0[2 * i] = decompress_d(u16::from(b & 0x0F), 4);
                p.0[2 * i + 1] = decompress_d(u16::from(b >> 4), 4);
            }
        }
        5 => {
            for i in 0..32 {
                let o = 5 * i;
                let b = [
                    bytes[o],
                    bytes[o + 1],
                    bytes[o + 2],
                    bytes[o + 3],
                    bytes[o + 4],
                ];

                let t = [
                    u16::from(b[0] & 0x1F),
                    u16::from((b[0] >> 5) | ((b[1] & 0x03) << 3)),
                    u16::from((b[1] >> 2) & 0x1F),
                    u16::from((b[1] >> 7) | ((b[2] & 0x0F) << 1)),
                    u16::from((b[2] >> 4) | ((b[3] & 0x01) << 4)),
                    u16::from((b[3] >> 1) & 0x1F),
                    u16::from((b[3] >> 6) | ((b[4] & 0x07) << 2)),
                    u16::from(b[4] >> 3),
                ];

                for j in 0..8 {
                    p.0[8 * i + j] = decompress_d(t[j], 5);
                }
            }
        }
        10 => {
            for i in 0..64 {
                let o = 5 * i;
                let b = [
                    u16::from(bytes[o]),
                    u16::from(bytes[o + 1]),
                    u16::from(bytes[o + 2]),
                    u16::from(bytes[o + 3]),
                    u16::from(bytes[o + 4]),
                ];

                p.0[4 * i] = decompress_d((b[0] | (b[1] << 8)) & 0x3FF, 10);
                p.0[4 * i + 1] = decompress_d(((b[1] >> 2) | (b[2] << 6)) & 0x3FF, 10);
                p.0[4 * i + 2] = decompress_d(((b[2] >> 4) | (b[3] << 4)) & 0x3FF, 10);
                p.0[4 * i + 3] = decompress_d(((b[3] >> 6) | (b[4] << 2)) & 0x3FF, 10);
            }
        }
        11 => {
            for i in 0..32 {
                let o = 11 * i;
                let mut b = [0u16; 11];
                for j in 0..11 {
                    b[j] = u16::from(bytes[o + j]);
                }

                let t = [
                    (b[0] | (b[1] << 8)) & 0x7FF,
                    ((b[1] >> 3) | (b[2] << 5)) & 0x7FF,
                    ((b[2] >> 6) | (b[3] << 2) | (b[4] << 10)) & 0x7FF,
                    ((b[4] >> 1) | (b[5] << 7)) & 0x7FF,
                    ((b[5] >> 4) | (b[6] << 4)) & 0x7FF,
                    ((b[6] >> 7) | (b[7] << 1) | (b[8] << 9)) & 0x7FF,
                    ((b[8] >> 2) | (b[9] << 6)) & 0x7FF,
                    ((b[9] >> 5) | (b[10] << 3)) & 0x7FF,
                ];

                for j in 0..8 {
                    p.0[8 * i + j] = decompress_d(t[j], 11);
                }
            }
        }
        _ => {}
    }

    p
}

// =============================================================================
// Generic Parameterized FIPS 203 Core (`K in {2, 3, 4}`)
// =============================================================================

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
fn kpke_keygen<const K: usize>(
    eta1: usize,
    d: &[u8; 32],
    ek_out: &mut [u8],
    dk_pke_out: &mut [u8],
) {
    // FIPS 203 Alg. 13 step 1: `(rho, sigma) = G(d || k)` (critical FIPS 203 domain sep!).
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = K as u8;
    let mut g_out = sha3_512(&g_in);
    g_in.zeroize();

    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..64]);
    g_out.zeroize();

    let mut s = [Poly::default(); K];
    let mut e = [Poly::default(); K];
    // Sample all `2*K` noise polynomials (`4`, `6`, or `8`) in 4-way AVX2 SHAKE256 batches.
    let mut noise = [Poly::default(); 8];
    let total_noise = 2 * K;
    let mut idx = 0usize;

    while idx + 4 <= total_noise {
        let mut batch = sample_poly_cbd_x4(
            &sigma,
            [idx as u8, (idx + 1) as u8, (idx + 2) as u8, (idx + 3) as u8],
            eta1,
        );

        noise[idx..idx + 4].copy_from_slice(&batch);
        batch.zeroize();
        idx += 4;
    }

    while idx < total_noise {
        noise[idx] = sample_poly_cbd(&sigma, idx as u8, eta1);
        idx += 1;
    }

    for i in 0..K {
        s[i] = noise[i];
        s[i].ntt();
        e[i] = noise[K + i];
        e[i].ntt();
    }

    noise.zeroize();
    sigma.zeroize();

    // `t_hat = A_hat * s_hat + e_hat`, sampling `A_hat` 4 polynomials at a time via SHAKE128x4.
    let mut t_hat = [Poly::default(); K];
    let total_a = K * K;
    let mut a_idx = 0usize;

    while a_idx + 4 <= total_a {
        let mut coords = [(0u8, 0u8); 4];
        for (lane, c_slot) in coords.iter_mut().enumerate() {
            let flat = a_idx + lane;
            let row = flat / K;
            let col = flat % K;
            *c_slot = (col as u8, row as u8);
        }

        let batch = sample_ntt_x4(&rho, coords);
        for (lane, poly) in batch.iter().enumerate() {
            let flat = a_idx + lane;
            let row = flat / K;
            let col = flat % K;
            poly.mul_ntt_acc(&s[col], &mut t_hat[row]);
        }

        a_idx += 4;
    }

    while a_idx < total_a {
        let row = a_idx / K;
        let col = a_idx % K;
        let a_ij = sample_ntt(&rho, col as u8, row as u8);
        a_ij.mul_ntt_acc(&s[col], &mut t_hat[row]);
        a_idx += 1;
    }

    for i in 0..K {
        t_hat[i].add_assign(&e[i]);
        encode_poly_12(&t_hat[i], &mut ek_out[i * 384..(i + 1) * 384]);
        encode_poly_12(&s[i], &mut dk_pke_out[i * 384..(i + 1) * 384]);
    }

    ek_out[K * 384..K * 384 + 32].copy_from_slice(&rho);

    s.zeroize();
    e.zeroize();
    t_hat.zeroize();
}

#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::too_many_arguments
)]
fn kpke_encrypt<const K: usize>(
    eta1: usize,
    eta2: usize,
    du: u32,
    dv: u32,
    ek: &[u8],
    msg: &[u8; 32],
    randomness: &[u8; 32],
    ct_out: &mut [u8],
) {
    let mut t_hat = [Poly::default(); K];
    for i in 0..K {
        t_hat[i] = decode_poly_12(&ek[i * 384..(i + 1) * 384], false).unwrap_or_default();
    }

    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[K * 384..K * 384 + 32]);

    let mut r = [Poly::default(); K];
    let mut e1 = [Poly::default(); K];
    let mut e2;

    if eta1 == eta2 {
        // ML-KEM-768 / 1024 (`eta1 == eta2 == 2`): batch all `2*K + 1` CBD polys in 4-way SHAKE256!
        let mut all = [Poly::default(); 9];
        let total = 2 * K + 1;
        let mut idx = 0usize;

        while idx + 4 <= total {
            let mut batch = sample_poly_cbd_x4(
                randomness,
                [idx as u8, (idx + 1) as u8, (idx + 2) as u8, (idx + 3) as u8],
                eta1,
            );

            all[idx..idx + 4].copy_from_slice(&batch);
            batch.zeroize();
            idx += 4;
        }

        while idx < total {
            all[idx] = sample_poly_cbd(randomness, idx as u8, eta1);
            idx += 1;
        }

        for i in 0..K {
            r[i] = all[i];
            r[i].ntt();
            e1[i] = all[K + i];
        }

        e2 = all[2 * K];
        all.zeroize();
    } else {
        let mut nonce = 0u8;
        for slot in &mut r {
            *slot = sample_poly_cbd(randomness, nonce, eta1);
            slot.ntt();
            nonce += 1;
        }

        for slot in &mut e1 {
            *slot = sample_poly_cbd(randomness, nonce, eta2);
            nonce += 1;
        }

        e2 = sample_poly_cbd(randomness, nonce, eta2);
    }

    // `u = NTT^-1(A_hat^T * r_hat) + e1`, sampling `A_hat^T` 4 polys at a time via SHAKE128x4.
    let mut u_acc = [Poly::default(); K];
    let total_a = K * K;
    let mut a_idx = 0usize;

    while a_idx + 4 <= total_a {
        let mut coords = [(0u8, 0u8); 4];
        for (lane, c_slot) in coords.iter_mut().enumerate() {
            let flat = a_idx + lane;
            let row = flat / K;
            let col = flat % K;
            // Transpose: `A_hat^T[row][col] = A_hat[col][row] = SampleNTT(rho, row, col)`.
            *c_slot = (row as u8, col as u8);
        }

        let batch = sample_ntt_x4(&rho, coords);
        for (lane, poly) in batch.iter().enumerate() {
            let flat = a_idx + lane;
            let row = flat / K;
            let col = flat % K;
            poly.mul_ntt_acc(&r[col], &mut u_acc[row]);
        }

        a_idx += 4;
    }

    while a_idx < total_a {
        let row = a_idx / K;
        let col = a_idx % K;
        let a_ji = sample_ntt(&rho, row as u8, col as u8);
        a_ji.mul_ntt_acc(&r[col], &mut u_acc[row]);
        a_idx += 1;
    }

    let u_stride = 32 * (du as usize);
    for i in 0..K {
        u_acc[i].inv_ntt();
        u_acc[i].add_assign(&e1[i]);
        compress_encode_poly(&u_acc[i], du, &mut ct_out[i * u_stride..(i + 1) * u_stride]);
    }

    u_acc.zeroize();

    // `v = NTT^-1(t_hat^T * r_hat) + e2 + Decompress_1(msg)`
    let mut v = Poly::default();
    for i in 0..K {
        t_hat[i].mul_ntt_acc(&r[i], &mut v);
    }

    v.inv_ntt();
    v.add_assign(&e2);
    e2.zeroize();
    let mut mu = decode_decompress_poly(msg, 1);
    v.add_assign(&mu);
    mu.zeroize();
    compress_encode_poly(&v, dv, &mut ct_out[K * u_stride..]);
    v.zeroize();

    r.zeroize();
    e1.zeroize();
}

#[allow(clippy::indexing_slicing)]
fn kpke_decrypt<const K: usize>(du: u32, dv: u32, dk_pke: &[u8], ct: &[u8]) -> [u8; 32] {
    let u_stride = 32 * (du as usize);
    let mut s_hat = [Poly::default(); K];
    let mut u_hat = [Poly::default(); K];

    for i in 0..K {
        s_hat[i] = decode_poly_12(&dk_pke[i * 384..(i + 1) * 384], false).unwrap_or_default();
        u_hat[i] = decode_decompress_poly(&ct[i * u_stride..(i + 1) * u_stride], du);
        u_hat[i].ntt();
    }

    let v = decode_decompress_poly(&ct[K * u_stride..], dv);

    let mut prod = Poly::default();
    for i in 0..K {
        s_hat[i].mul_ntt_acc(&u_hat[i], &mut prod);
    }

    prod.inv_ntt();
    let mut w = v.sub(&prod);

    let mut msg = [0u8; 32];
    compress_encode_poly(&w, 1, &mut msg);

    w.zeroize();
    s_hat.zeroize();
    u_hat.zeroize();
    prod.zeroize();
    msg
}

/// Validates FIPS 203 §7.2 encapsulation key modulus check (`all coeffs < 3329`).
fn validate_ek<const K: usize>(ek: &[u8]) -> Result<(), MlKemError> {
    if ek.len() != 384 * K + 32 {
        return Err(MlKemError::InvalidEncapsulationKey);
    }

    for i in 0..K {
        let slice = ek
            .get(i * 384..(i + 1) * 384)
            .ok_or(MlKemError::InvalidEncapsulationKey)?;
        if decode_poly_12(slice, true).is_none() {
            return Err(MlKemError::InvalidEncapsulationKey);
        }
    }

    Ok(())
}

/// Constant-time canonicality check on secret `dk_pke` (`s_hat`) 12-bit coefficients (`< 3329`).
#[allow(clippy::cast_sign_loss)]
fn validate_dk_pke_ct(dk_pke: &[u8]) -> Choice {
    let q_u32 = Q as u32;
    let mut ok = Choice::TRUE;
    let (triples, _) = dk_pke.as_chunks::<3>();

    for &[b0, b1, b2] in triples {
        let d0 = u32::from(b0) | (u32::from(b1 & 0x0F) << 8);
        let d1 = (u32::from(b1) >> 4) | (u32::from(b2) << 4);
        ok &= ct_lt_u32(d0, q_u32);
        ok &= ct_lt_u32(d1, q_u32);
    }

    ok
}

/// Generates a full FIPS 203 ML-KEM keypair from `(d, z)` seeds.
#[allow(clippy::indexing_slicing)]
fn mlkem_keygen_internal<const K: usize>(
    eta1: usize,
    d: &[u8; 32],
    z: &[u8; 32],
    ek_out: &mut [u8],
    h_ek_out: &mut [u8; 32],
    dk_out: &mut [u8],
) {
    let dk_pke_len = 384 * K;
    let ek_len = 384 * K + 32;
    kpke_keygen::<K>(eta1, d, ek_out, &mut dk_out[..dk_pke_len]);
    dk_out[dk_pke_len..dk_pke_len + ek_len].copy_from_slice(ek_out);
    *h_ek_out = sha3_256(ek_out);
    dk_out[dk_pke_len + ek_len..dk_pke_len + ek_len + 32].copy_from_slice(h_ek_out);
    dk_out[dk_pke_len + ek_len + 32..dk_pke_len + ek_len + 64].copy_from_slice(z);
}

#[derive(Clone, Copy)]
struct KemCfg {
    eta1: usize,
    eta2: usize,
    du: u32,
    dv: u32,
}

/// FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m)` using precomputed `h_ek = SHA3-256(ek)`.
#[allow(clippy::indexing_slicing)]
fn mlkem_encaps_internal<const K: usize>(
    cfg: KemCfg,
    ek: &[u8],
    h_ek: &[u8; 32],
    m: &[u8; 32],
    ct_out: &mut [u8],
) -> MlKemSharedSecret {
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..64].copy_from_slice(h_ek);
    let mut kr = sha3_512(&g_in);
    g_in.zeroize();

    let mut secret_bytes = SecretBytes::<32>::zeroed();
    let mut r = [0u8; 32];
    secret_bytes.expose_secret_mut().copy_from_slice(&kr[..32]);
    r.copy_from_slice(&kr[32..64]);
    kr.zeroize();

    kpke_encrypt::<K>(cfg.eta1, cfg.eta2, cfg.du, cfg.dv, ek, m, &r, ct_out);
    r.zeroize();

    MlKemSharedSecret(secret_bytes)
}

/// FIPS 203 Algorithm 18: `ML-KEM.Decaps_internal(dk, c)` with constant-time implicit rejection.
#[allow(clippy::indexing_slicing)]
fn mlkem_decaps_internal<const K: usize, const CT_LEN: usize>(
    cfg: KemCfg,
    dk: &[u8],
    ct: &[u8; CT_LEN],
) -> MlKemSharedSecret {
    let dk_pke_len = 384 * K;
    let ek_len = 384 * K + 32;
    let dk_pke = &dk[..dk_pke_len];
    let ek = &dk[dk_pke_len..dk_pke_len + ek_len];
    let h_ek = &dk[dk_pke_len + ek_len..dk_pke_len + ek_len + 32];
    let z = &dk[dk_pke_len + ek_len + 32..dk_pke_len + ek_len + 64];

    let mut m_prime = kpke_decrypt::<K>(cfg.du, cfg.dv, dk_pke, ct);

    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..64].copy_from_slice(h_ek);
    let mut kr_pair = sha3_512(&g_in);
    g_in.zeroize();

    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&kr_pair[..32]);
    r_prime.copy_from_slice(&kr_pair[32..64]);
    kr_pair.zeroize();

    // Compute implicit rejection key `K_bar = SHAKE256(z || c, 32)`.
    let mut j_xof = Shake256::new();
    j_xof.update(z);
    j_xof.update(ct);
    let mut j_reader = j_xof.finalize_xof();
    let mut k_bar = [0u8; 32];
    j_reader.squeeze(&mut k_bar);
    j_reader.zeroize();

    // Re-encrypt and select `K_prime` vs `K_bar` in constant time!
    let mut c_prime = [0u8; CT_LEN];
    kpke_encrypt::<K>(
        cfg.eta1,
        cfg.eta2,
        cfg.du,
        cfg.dv,
        ek,
        &m_prime,
        &r_prime,
        &mut c_prime,
    );

    m_prime.zeroize();
    r_prime.zeroize();

    let match_choice = ct_eq(ct, &c_prime);
    c_prime.zeroize();

    let mut secret_bytes = SecretBytes::<32>::zeroed();
    ct_select_bytes(
        secret_bytes.expose_secret_mut(),
        &k_bar,
        &k_prime,
        match_choice,
    );

    k_prime.zeroize();
    k_bar.zeroize();

    MlKemSharedSecret(secret_bytes)
}

/// Disassembly audit anchor keeping both scalar and SIMD ML-KEM `Poly` NTT/mul/reduce live under LTO.
#[doc(hidden)]
#[inline(never)]
pub fn __audit_mlkem_poly_ops(a: &mut [i16; N], b: &[i16; N]) {
    let mut pa = Poly(*a);
    let mut pb = Poly(*b);
    pa.ntt_with_features(CpuFeatures::BASELINE);
    pb.ntt_with_features(CpuFeatures::BASELINE);
    let mut acc = Poly::default();
    pa.mul_ntt_acc_with_features(&pb, &mut acc, CpuFeatures::BASELINE);
    pa.mul_ntt_acc(&pb, &mut acc);
    acc.inv_ntt_with_features(CpuFeatures::BASELINE);
    acc.ntt();
    acc.inv_ntt();
    *a = acc.0;
}

/// Dual-ISA NTT/INTT/MulNTT equivalence self-test (`CpuFeatures::BASELINE` vs `CpuFeatures::cached()`).
#[doc(hidden)]
#[must_use]
pub fn __test_mlkem_ntt_dual_isa(seed: &[u8; 32]) -> bool {
    let p_base = sample_ntt(seed, 0, 1);
    let q_base = sample_ntt(seed, 1, 2);
    __test_mlkem_poly_dual_isa(&p_base.0, &q_base.0, &q_base.0)
}

/// Dual-ISA NTT/INTT/MulNTT equivalence self-test on caller-supplied polynomials in `[0, 3329)`.
#[doc(hidden)]
#[must_use]
pub fn __test_mlkem_poly_dual_isa(a: &[i16; N], b: &[i16; N], init_acc: &[i16; N]) -> bool {
    let mut f_base = Poly(*a);
    let mut f_simd = Poly(*a);
    f_base.ntt_with_features(CpuFeatures::BASELINE);
    f_simd.ntt_with_features(CpuFeatures::cached());
    if f_base.0 != f_simd.0 {
        return false;
    }

    let rhs = Poly(*b);
    let mut acc_base = Poly(*init_acc);
    let mut acc_simd = Poly(*init_acc);
    f_base.mul_ntt_acc_with_features(&rhs, &mut acc_base, CpuFeatures::BASELINE);
    f_simd.mul_ntt_acc_with_features(&rhs, &mut acc_simd, CpuFeatures::cached());
    if acc_base.0 != acc_simd.0 {
        return false;
    }

    f_base.inv_ntt_with_features(CpuFeatures::BASELINE);
    f_simd.inv_ntt_with_features(CpuFeatures::cached());
    f_base.0 == f_simd.0 && f_base.0 == *a
}

// =============================================================================
// Macro defining typed ML-KEM-512, ML-KEM-768, and ML-KEM-1024 APIs
// =============================================================================

macro_rules! define_mlkem_variant {
    (
        $mod_doc:expr,
        $kem:ident,
        $ek_ty:ident,
        $dk_ty:ident,
        $ct_ty:ident,
        K = $k:expr,
        ETA1 = $eta1:expr,
        ETA2 = $eta2:expr,
        DU = $du:expr,
        DV = $dv:expr,
        EK_LEN = $ek_len:expr,
        DK_LEN = $dk_len:expr,
        CT_LEN = $ct_len:expr,
        TLS_GROUP = $tls_group:expr
    ) => {
        /// Encapsulation (public) key validated per FIPS 203 §7.2 (with precomputed `SHA3-256(ek)`).
        #[derive(Clone)]
        pub struct $ek_ty {
            bytes: [u8; $ek_len],
            h_ek: [u8; 32],
        }

        impl PartialEq for $ek_ty {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                self.bytes == other.bytes
            }
        }

        impl Eq for $ek_ty {}

        impl fmt::Debug for $ek_ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ek_ty))
                    .field("len", &$ek_len)
                    .finish_non_exhaustive()
            }
        }

        impl $ek_ty {
            pub const LEN: usize = $ek_len;

            /// Parses and validates an encapsulation key per FIPS 203 §7.2.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlKemError> {
                validate_ek::<$k>(bytes)?;
                let mut arr = [0u8; $ek_len];
                arr.copy_from_slice(bytes);
                let h_ek = sha3_256(&arr);
                Ok(Self { bytes: arr, h_ek })
            }

            #[must_use]
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; $ek_len] {
                &self.bytes
            }

            /// Encapsulates a fresh 32-byte shared secret using randomness from `rng`.
            #[must_use]
            pub fn encapsulate<R: RngCore + ?Sized>(
                &self,
                rng: &mut R,
            ) -> ($ct_ty, MlKemSharedSecret) {
                let mut m = [0u8; 32];
                rng.fill_bytes(&mut m);
                let res = self.encapsulate_deterministic(&m);
                m.zeroize();
                res
            }

            /// FIPS 203 `ML-KEM.Encaps_internal(ek, m)` (for KATs and deterministic testing).
            #[must_use]
            pub fn encapsulate_deterministic(&self, m: &[u8; 32]) -> ($ct_ty, MlKemSharedSecret) {
                let _dit = crate::dit::DitGuard::enter();
                let mut ct = [0u8; $ct_len];
                let ss = mlkem_encaps_internal::<$k>(
                    KemCfg {
                        eta1: $eta1,
                        eta2: $eta2,
                        du: $du,
                        dv: $dv,
                    },
                    &self.bytes,
                    &self.h_ek,
                    m,
                    &mut ct,
                );
                ($ct_ty { bytes: ct }, ss)
            }
        }

        /// ML-KEM ciphertext.
        #[derive(Clone, PartialEq, Eq)]
        pub struct $ct_ty {
            bytes: [u8; $ct_len],
        }

        impl fmt::Debug for $ct_ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ct_ty))
                    .field("len", &$ct_len)
                    .finish_non_exhaustive()
            }
        }

        impl $ct_ty {
            pub const LEN: usize = $ct_len;

            pub const fn from_bytes(bytes: &[u8]) -> Result<Self, MlKemError> {
                if bytes.len() != $ct_len {
                    return Err(MlKemError::InvalidCiphertextLength);
                }
                let mut arr = [0u8; $ct_len];
                arr.copy_from_slice(bytes);
                Ok(Self { bytes: arr })
            }

            #[must_use]
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; $ct_len] {
                &self.bytes
            }
        }

        /// Decapsulation (private) key (volatile-zeroized on [`Drop`]).
        pub struct $dk_ty {
            bytes: SecretBytes<$dk_len>,
        }

        impl fmt::Debug for $dk_ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($dk_ty), "([REDACTED])"))
            }
        }

        impl Zeroize for $dk_ty {
            #[inline]
            fn zeroize(&mut self) {
                self.bytes.zeroize();
            }
        }

        impl $dk_ty {
            pub const LEN: usize = $dk_len;

            /// Parses and validates an expanded decapsulation key per FIPS 203 §7.3 (plus
            /// constant-time canonicality validation of `s_hat` 12-bit coefficients).
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlKemError> {
                if bytes.len() != $dk_len {
                    return Err(MlKemError::InvalidDecapsulationKey);
                }
                let dk_pke_len = 384 * $k;
                let dk_pke_slice = bytes
                    .get(..dk_pke_len)
                    .ok_or(MlKemError::InvalidDecapsulationKey)?;
                let ek_slice = bytes
                    .get(dk_pke_len..dk_pke_len + $ek_len)
                    .ok_or(MlKemError::InvalidDecapsulationKey)?;
                let h_slice = bytes
                    .get(dk_pke_len + $ek_len..dk_pke_len + $ek_len + 32)
                    .ok_or(MlKemError::InvalidDecapsulationKey)?;
                validate_ek::<$k>(ek_slice).map_err(|_| MlKemError::InvalidDecapsulationKey)?;
                let expected_h = sha3_256(ek_slice);
                let valid = validate_dk_pke_ct(dk_pke_slice) & ct_eq(&expected_h, h_slice);
                if !valid.to_bool() {
                    return Err(MlKemError::InvalidDecapsulationKey);
                }
                let mut dk_bytes = SecretBytes::<$dk_len>::zeroed();
                dk_bytes.expose_secret_mut().copy_from_slice(bytes);
                Ok(Self { bytes: dk_bytes })
            }

            /// Generates a keypair from a 64-byte FIPS 203 seed `(d || z)`.
            #[must_use]
            pub fn from_seed(d: &[u8; 32], z: &[u8; 32]) -> (Self, $ek_ty) {
                let _dit = crate::dit::DitGuard::enter();
                let mut ek = [0u8; $ek_len];
                let mut h_ek = [0u8; 32];
                let mut dk_bytes = SecretBytes::<$dk_len>::zeroed();
                mlkem_keygen_internal::<$k>(
                    $eta1,
                    d,
                    z,
                    &mut ek,
                    &mut h_ek,
                    dk_bytes.expose_secret_mut(),
                );
                (Self { bytes: dk_bytes }, $ek_ty { bytes: ek, h_ek })
            }

            /// Generates a fresh keypair using randomness from `rng`.
            #[must_use]
            pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> (Self, $ek_ty) {
                let mut d = [0u8; 32];
                let mut z = [0u8; 32];
                rng.fill_bytes(&mut d);
                rng.fill_bytes(&mut z);
                let pair = Self::from_seed(&d, &z);
                d.zeroize();
                z.zeroize();
                pair
            }

            /// Exposes the expanded decapsulation key bytes.
            #[must_use]
            #[inline]
            pub const fn expose_bytes(&self) -> &[u8; $dk_len] {
                self.bytes.expose_secret()
            }

            /// Extracts the embedded encapsulation (public) key.
            #[must_use]
            pub fn encapsulation_key(&self) -> $ek_ty {
                let mut ek = [0u8; $ek_len];
                let mut h_ek = [0u8; 32];
                let start = 384 * $k;
                let secret = self.bytes.expose_secret();
                if let Some(src) = secret.get(start..start + $ek_len) {
                    ek.copy_from_slice(src);
                }
                if let Some(h_src) = secret.get(start + $ek_len..start + $ek_len + 32) {
                    h_ek.copy_from_slice(h_src);
                }
                $ek_ty { bytes: ek, h_ek }
            }

            /// Decapsulates `ct` in constant time (implicit rejection on tampered ciphertexts).
            #[must_use]
            pub fn decapsulate(&self, ct: &$ct_ty) -> MlKemSharedSecret {
                let _dit = crate::dit::DitGuard::enter();
                mlkem_decaps_internal::<$k, $ct_len>(
                    KemCfg {
                        eta1: $eta1,
                        eta2: $eta2,
                        du: $du,
                        dv: $dv,
                    },
                    self.bytes.expose_secret(),
                    &ct.bytes,
                )
            }
        }

        #[doc = $mod_doc]
        #[derive(Debug, Clone, Copy)]
        pub struct $kem;

        impl $kem {
            /// IANA TLS 1.3 `NamedGroup` codepoint for this pure ML-KEM parameter set.
            pub const TLS_NAMED_GROUP: u16 = $tls_group;
            pub const EK_LEN: usize = $ek_len;
            pub const DK_LEN: usize = $dk_len;
            pub const CT_LEN: usize = $ct_len;
            pub const SS_LEN: usize = 32;

            #[must_use]
            #[inline]
            pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> ($dk_ty, $ek_ty) {
                $dk_ty::generate(rng)
            }

            #[must_use]
            #[inline]
            pub fn from_seed(d: &[u8; 32], z: &[u8; 32]) -> ($dk_ty, $ek_ty) {
                $dk_ty::from_seed(d, z)
            }
        }
    };
}

define_mlkem_variant!(
    "NIST FIPS 203 ML-KEM-512 (NIST Security Category 1).",
    MlKem512,
    MlKem512EncapsulationKey,
    MlKem512DecapsulationKey,
    MlKem512Ciphertext,
    K = 2,
    ETA1 = 3,
    ETA2 = 2,
    DU = 10,
    DV = 4,
    EK_LEN = 800,
    DK_LEN = 1632,
    CT_LEN = 768,
    TLS_GROUP = 0x0200
);

define_mlkem_variant!(
    "NIST FIPS 203 ML-KEM-768 (NIST Security Category 3 — recommended default PQ KEM).",
    MlKem768,
    MlKem768EncapsulationKey,
    MlKem768DecapsulationKey,
    MlKem768Ciphertext,
    K = 3,
    ETA1 = 2,
    ETA2 = 2,
    DU = 10,
    DV = 4,
    EK_LEN = 1184,
    DK_LEN = 2400,
    CT_LEN = 1088,
    TLS_GROUP = 0x0201
);

define_mlkem_variant!(
    "NIST FIPS 203 ML-KEM-1024 (NIST Security Category 5 / NSA CNSA 2.0).",
    MlKem1024,
    MlKem1024EncapsulationKey,
    MlKem1024DecapsulationKey,
    MlKem1024Ciphertext,
    K = 4,
    ETA1 = 2,
    ETA2 = 2,
    DU = 11,
    DV = 5,
    EK_LEN = 1568,
    DK_LEN = 3168,
    CT_LEN = 1568,
    TLS_GROUP = 0x0202
);
