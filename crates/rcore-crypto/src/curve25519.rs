//! Constant-time Curve25519 (`GF(2^255 - 19)`) field, scalar (`mod L`), and twisted Edwards
//! (`Edwards25519`) arithmetic shared by [`crate::x25519`] and [`crate::ed25519`].
//!
//! Field elements use radix-2^51 limbs (`[u64; 5]`) with `u128` products.
//! 100% `#![forbid(unsafe_code)]` and zero secret-dependent branches or memory accesses.

use crate::secret::Zeroize;
use crate::subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ct_is_zero_u64, ct_lt_u64};

const MASK51: u64 = (1u64 << 51) - 1;

/// Element of `GF(2^255 - 19)` represented as 5 radix-2^51 limbs.
#[derive(Clone, Copy, Default)]
pub(crate) struct Fe(pub [u64; 5]);

impl Zeroize for Fe {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ConditionallySelectable for Fe {
    #[inline]
    fn ct_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mask = choice.mask_u64();
        Self([
            a.0[0] ^ (mask & (a.0[0] ^ b.0[0])),
            a.0[1] ^ (mask & (a.0[1] ^ b.0[1])),
            a.0[2] ^ (mask & (a.0[2] ^ b.0[2])),
            a.0[3] ^ (mask & (a.0[3] ^ b.0[3])),
            a.0[4] ^ (mask & (a.0[4] ^ b.0[4])),
        ])
    }

    #[inline]
    fn ct_assign(&mut self, other: &Self, choice: Choice) {
        let mask = choice.mask_u64();
        self.0[0] ^= mask & (self.0[0] ^ other.0[0]);
        self.0[1] ^= mask & (self.0[1] ^ other.0[1]);
        self.0[2] ^= mask & (self.0[2] ^ other.0[2]);
        self.0[3] ^= mask & (self.0[3] ^ other.0[3]);
        self.0[4] ^= mask & (self.0[4] ^ other.0[4]);
    }

    #[inline]
    fn ct_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        let mask = choice.mask_u64();
        for (al, bl) in a.0.iter_mut().zip(b.0.iter_mut()) {
            let t = mask & (*al ^ *bl);
            *al ^= t;
            *bl ^= t;
        }
    }
}

impl Fe {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Edwards curve constant `d = -121665 / 121666 mod p`.
    pub(crate) const EDWARDS_D: Self = Self([
        929_955_233_495_203,
        466_365_720_129_213,
        1_662_059_464_998_953,
        2_033_849_074_728_123,
        1_442_794_654_840_575,
    ]);

    /// `2 * d mod p` (used by unified twisted Edwards addition).
    pub(crate) const EDWARDS_2D: Self = Self([
        1_859_910_466_990_425,
        932_731_440_258_426,
        1_072_319_116_312_658,
        1_815_898_335_770_999,
        633_789_495_995_903,
    ]);

    /// `sqrt(-1) = 2^((p - 1) / 4) mod p`.
    pub(crate) const SQRT_M1: Self = Self([
        1_718_705_420_411_056,
        234_908_883_556_509,
        2_233_514_472_574_048,
        2_117_202_627_021_982,
        765_476_049_583_133,
    ]);

    /// Decodes 32 little-endian bytes into a field element, masking bit 255 (RFC 7748 / RFC 8032).
    #[must_use]
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub(crate) const fn from_bytes(bytes: &[u8; 32]) -> Self {
        const fn load8(bytes: &[u8; 32], off: usize) -> u64 {
            u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ])
        }
        let l0 = load8(bytes, 0) & MASK51;
        let l1 = (load8(bytes, 6) >> 3) & MASK51;
        let l2 = (load8(bytes, 12) >> 6) & MASK51;
        let l3 = (load8(bytes, 19) >> 1) & MASK51;
        let l4 = (load8(bytes, 24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    /// Encodes a field element canonically into 32 little-endian bytes (`0 <= x < p`).
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
    pub(crate) const fn to_bytes(self) -> [u8; 32] {
        let mut t = self.reduce();

        // Compute `q = (t + 19) >> 255` (1 iff `t >= 2^255 - 19`, else 0).
        let mut q = t[0].wrapping_add(19) >> 51;
        q = t[1].wrapping_add(q) >> 51;
        q = t[2].wrapping_add(q) >> 51;
        q = t[3].wrapping_add(q) >> 51;
        q = t[4].wrapping_add(q) >> 51;

        t[0] = t[0].wrapping_add(19u64.wrapping_mul(q));
        let c0 = t[0] >> 51;
        t[0] &= MASK51;
        t[1] = t[1].wrapping_add(c0);
        let c1 = t[1] >> 51;
        t[1] &= MASK51;
        t[2] = t[2].wrapping_add(c1);
        let c2 = t[2] >> 51;
        t[2] &= MASK51;
        t[3] = t[3].wrapping_add(c2);
        let c3 = t[3] >> 51;
        t[3] &= MASK51;
        t[4] = t[4].wrapping_add(c3);
        t[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = t[0] | (t[1] << 51);
        let w1 = (t[1] >> 13) | (t[2] << 38);
        let w2 = (t[2] >> 26) | (t[3] << 25);
        let w3 = (t[3] >> 39) | (t[4] << 12);

        let b0 = w0.to_le_bytes();
        let b1 = w1.to_le_bytes();
        let b2 = w2.to_le_bytes();
        let b3 = w3.to_le_bytes();
        let mut i = 0usize;
        while i < 8 {
            out[i] = b0[i];
            out[8 + i] = b1[i];
            out[16 + i] = b2[i];
            out[24 + i] = b3[i];
            i += 1;
        }
        out
    }

    #[inline]
    const fn reduce(self) -> [u64; 5] {
        let mut t = self.0;
        let c0 = t[0] >> 51;
        t[0] &= MASK51;
        t[1] = t[1].wrapping_add(c0);
        let c1 = t[1] >> 51;
        t[1] &= MASK51;
        t[2] = t[2].wrapping_add(c1);
        let c2 = t[2] >> 51;
        t[2] &= MASK51;
        t[3] = t[3].wrapping_add(c2);
        let c3 = t[3] >> 51;
        t[3] &= MASK51;
        t[4] = t[4].wrapping_add(c3);
        let c4 = t[4] >> 51;
        t[4] &= MASK51;
        t[0] = t[0].wrapping_add(c4.wrapping_mul(19));
        let c5 = t[0] >> 51;
        t[0] &= MASK51;
        t[1] = t[1].wrapping_add(c5);
        t
    }

    #[inline]
    pub(crate) const fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0].wrapping_add(rhs.0[0]),
            self.0[1].wrapping_add(rhs.0[1]),
            self.0[2].wrapping_add(rhs.0[2]),
            self.0[3].wrapping_add(rhs.0[3]),
            self.0[4].wrapping_add(rhs.0[4]),
        ])
    }

    /// Computes `self - rhs mod p` adding `2*p` bias so limbs never underflow.
    #[inline]
    pub(crate) const fn sub(self, rhs: Self) -> Self {
        // `2 * p` in radix-2^51 limbs:
        const P2_0: u64 = 0x000f_ffff_ffff_ffda; // 2 * (2^51 - 19)
        const P2_N: u64 = 0x000f_ffff_ffff_fffe; // 2 * (2^51 - 1)
        let r = Self([
            self.0[0].wrapping_add(P2_0).wrapping_sub(rhs.0[0]),
            self.0[1].wrapping_add(P2_N).wrapping_sub(rhs.0[1]),
            self.0[2].wrapping_add(P2_N).wrapping_sub(rhs.0[2]),
            self.0[3].wrapping_add(P2_N).wrapping_sub(rhs.0[3]),
            self.0[4].wrapping_add(P2_N).wrapping_sub(rhs.0[4]),
        ]);
        Self(r.reduce())
    }

    #[inline]
    pub(crate) const fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) const fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = b[1].wrapping_mul(19);
        let b2_19 = b[2].wrapping_mul(19);
        let b3_19 = b[3].wrapping_mul(19);
        let b4_19 = b[4].wrapping_mul(19);

        let t0 = (a[0] as u128)
            .wrapping_mul(b[0] as u128)
            .wrapping_add((a[1] as u128).wrapping_mul(b4_19 as u128))
            .wrapping_add((a[2] as u128).wrapping_mul(b3_19 as u128))
            .wrapping_add((a[3] as u128).wrapping_mul(b2_19 as u128))
            .wrapping_add((a[4] as u128).wrapping_mul(b1_19 as u128));
        let mut t1 = (a[0] as u128)
            .wrapping_mul(b[1] as u128)
            .wrapping_add((a[1] as u128).wrapping_mul(b[0] as u128))
            .wrapping_add((a[2] as u128).wrapping_mul(b4_19 as u128))
            .wrapping_add((a[3] as u128).wrapping_mul(b3_19 as u128))
            .wrapping_add((a[4] as u128).wrapping_mul(b2_19 as u128));
        let mut t2 = (a[0] as u128)
            .wrapping_mul(b[2] as u128)
            .wrapping_add((a[1] as u128).wrapping_mul(b[1] as u128))
            .wrapping_add((a[2] as u128).wrapping_mul(b[0] as u128))
            .wrapping_add((a[3] as u128).wrapping_mul(b4_19 as u128))
            .wrapping_add((a[4] as u128).wrapping_mul(b3_19 as u128));
        let mut t3 = (a[0] as u128)
            .wrapping_mul(b[3] as u128)
            .wrapping_add((a[1] as u128).wrapping_mul(b[2] as u128))
            .wrapping_add((a[2] as u128).wrapping_mul(b[1] as u128))
            .wrapping_add((a[3] as u128).wrapping_mul(b[0] as u128))
            .wrapping_add((a[4] as u128).wrapping_mul(b4_19 as u128));
        let mut t4 = (a[0] as u128)
            .wrapping_mul(b[4] as u128)
            .wrapping_add((a[1] as u128).wrapping_mul(b[3] as u128))
            .wrapping_add((a[2] as u128).wrapping_mul(b[2] as u128))
            .wrapping_add((a[3] as u128).wrapping_mul(b[1] as u128))
            .wrapping_add((a[4] as u128).wrapping_mul(b[0] as u128));

        let mut r0 = (t0 as u64) & MASK51;
        t1 = t1.wrapping_add(t0 >> 51);
        let mut r1 = (t1 as u64) & MASK51;
        t2 = t2.wrapping_add(t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        t3 = t3.wrapping_add(t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        t4 = t4.wrapping_add(t3 >> 51);
        let r4 = (t4 as u64) & MASK51;

        r0 = r0.wrapping_add(((t4 >> 51) as u64).wrapping_mul(19));
        r1 = r1.wrapping_add(r0 >> 51);
        r0 &= MASK51;

        Self([r0, r1, r2, r3, r4])
    }

    /// Multiplies `self` by a small constant `k` (`k < 2^19`, e.g. `121665` in X25519).
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) const fn mul_small(self, k: u64) -> Self {
        let ku = k as u128;
        let t0 = (self.0[0] as u128).wrapping_mul(ku);
        let mut t1 = (self.0[1] as u128).wrapping_mul(ku);
        let mut t2 = (self.0[2] as u128).wrapping_mul(ku);
        let mut t3 = (self.0[3] as u128).wrapping_mul(ku);
        let mut t4 = (self.0[4] as u128).wrapping_mul(ku);

        let mut r0 = (t0 as u64) & MASK51;
        t1 = t1.wrapping_add(t0 >> 51);
        let mut r1 = (t1 as u64) & MASK51;
        t2 = t2.wrapping_add(t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        t3 = t3.wrapping_add(t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        t4 = t4.wrapping_add(t3 >> 51);
        let r4 = (t4 as u64) & MASK51;

        r0 = r0.wrapping_add(((t4 >> 51) as u64).wrapping_mul(19));
        r1 = r1.wrapping_add(r0 >> 51);
        r0 &= MASK51;

        Self([r0, r1, r2, r3, r4])
    }

    /// Dedicated 15-multiply squaring in `GF(2^255 - 19)` (40% fewer `u128` products than `mul`).
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) const fn square(self) -> Self {
        let a = self.0;
        let a0_2 = a[0].wrapping_mul(2);
        let a1_2 = a[1].wrapping_mul(2);
        let a3_19 = a[3].wrapping_mul(19);
        let a3_38 = a[3].wrapping_mul(38);
        let a4_19 = a[4].wrapping_mul(19);
        let a4_38 = a[4].wrapping_mul(38);

        let t0 = (a[0] as u128)
            .wrapping_mul(a[0] as u128)
            .wrapping_add((a[1] as u128).wrapping_mul(a4_38 as u128))
            .wrapping_add((a[2] as u128).wrapping_mul(a3_38 as u128));
        let mut t1 = (a0_2 as u128)
            .wrapping_mul(a[1] as u128)
            .wrapping_add((a[2] as u128).wrapping_mul(a4_38 as u128))
            .wrapping_add((a[3] as u128).wrapping_mul(a3_19 as u128));
        let mut t2 = (a0_2 as u128)
            .wrapping_mul(a[2] as u128)
            .wrapping_add((a[1] as u128).wrapping_mul(a[1] as u128))
            .wrapping_add((a[3] as u128).wrapping_mul(a4_38 as u128));
        let mut t3 = (a0_2 as u128)
            .wrapping_mul(a[3] as u128)
            .wrapping_add((a1_2 as u128).wrapping_mul(a[2] as u128))
            .wrapping_add((a[4] as u128).wrapping_mul(a4_19 as u128));
        let mut t4 = (a0_2 as u128)
            .wrapping_mul(a[4] as u128)
            .wrapping_add((a1_2 as u128).wrapping_mul(a[3] as u128))
            .wrapping_add((a[2] as u128).wrapping_mul(a[2] as u128));

        let mut r0 = (t0 as u64) & MASK51;
        t1 = t1.wrapping_add(t0 >> 51);
        let mut r1 = (t1 as u64) & MASK51;
        t2 = t2.wrapping_add(t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        t3 = t3.wrapping_add(t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        t4 = t4.wrapping_add(t3 >> 51);
        let r4 = (t4 as u64) & MASK51;

        r0 = r0.wrapping_add(((t4 >> 51) as u64).wrapping_mul(19));
        r1 = r1.wrapping_add(r0 >> 51);
        r0 &= MASK51;

        Self([r0, r1, r2, r3, r4])
    }

    #[inline]
    pub(crate) const fn square_n(mut self, n: u32) -> Self {
        let mut i = 0;
        while i < n {
            self = self.square();
            i += 1;
        }
        self
    }

    /// Computes `(self^(2^250 - 1), self^11)` via optimal addition chain.
    const fn pow22501(self) -> (Self, Self) {
        let t0 = self.square();
        let t1 = t0.square_n(2);
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.square();
        let t5 = t2.mul(t4);
        let t6 = t5.square_n(5);
        let t7 = t6.mul(t5);
        let t8 = t7.square_n(10);
        let t9 = t8.mul(t7);
        let t10 = t9.square_n(20);
        let t11 = t10.mul(t9);
        let t12 = t11.square_n(10);
        let t13 = t12.mul(t7);
        let t14 = t13.square_n(50);
        let t15 = t14.mul(t13);
        let t16 = t15.square_n(100);
        let t17 = t16.mul(t15);
        let t18 = t17.square_n(50);
        let t19 = t18.mul(t13);
        (t19, t3)
    }

    /// Constant-time modular inverse `self^(p - 2) mod p` (returns `0` for `0`).
    #[must_use]
    pub(crate) const fn invert(self) -> Self {
        let (t19, t3) = self.pow22501();
        let t20 = t19.square_n(5);
        t20.mul(t3)
    }

    /// Computes `self^((p - 5) / 8) = self^(2^252 - 3) mod p` (for Ed25519 square roots).
    #[must_use]
    pub(crate) const fn pow_p58(self) -> Self {
        let (t19, _) = self.pow22501();
        let t20 = t19.square_n(2);
        self.mul(t20)
    }

    /// Constant-time parity (LSB of canonical representation).
    #[must_use]
    #[inline]
    pub(crate) const fn is_negative(self) -> Choice {
        let b = self.to_bytes();
        Choice::from_u8(b[0] & 1)
    }

    #[must_use]
    #[inline]
    pub(crate) fn is_zero(self) -> Choice {
        let b = self.to_bytes();
        crate::subtle::ct_eq_fixed(&b, &[0u8; 32])
    }

    #[must_use]
    #[inline]
    pub(crate) fn ct_eq(self, other: Self) -> Choice {
        crate::subtle::ct_eq_fixed(&self.to_bytes(), &other.to_bytes())
    }
}

/// Checks whether a 32-byte little-endian encoding (with bit 255 cleared) represents a canonical
/// field element strictly `< 2^255 - 19`.
#[must_use]
pub(crate) fn is_canonical_fe_bytes(bytes: &[u8; 32]) -> Choice {
    let mut masked = *bytes;
    masked[31] &= 0x7F;
    let fe = Fe::from_bytes(&masked);
    crate::subtle::ct_eq_fixed(&fe.to_bytes(), &masked)
}

// =============================================================================
// Scalar25519 arithmetic modulo L = 2^252 + 27742317777372353535851937790883648493
// =============================================================================

/// Group order `L` of Edwards25519 in little-endian 64-bit limbs.
const ORDER_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// Checks in constant time whether a 32-byte little-endian integer is strictly `< L`.
#[must_use]
pub(crate) fn scalar_is_canonical(bytes: &[u8; 32]) -> Choice {
    let s = bytes_to_u64x4_le(bytes);
    limbs4_lt(&s, &ORDER_L)
}

#[inline]
fn bytes_to_u64x4_le(b: &[u8; 32]) -> [u64; 4] {
    let (chunks, _) = b.as_chunks::<8>();
    [
        u64::from_le_bytes(chunks.first().copied().unwrap_or([0; 8])),
        u64::from_le_bytes(chunks.get(1).copied().unwrap_or([0; 8])),
        u64::from_le_bytes(chunks.get(2).copied().unwrap_or([0; 8])),
        u64::from_le_bytes(chunks.get(3).copied().unwrap_or([0; 8])),
    ]
}

#[inline]
fn u64x4_to_bytes_le(w: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let (chunks, _) = out.as_chunks_mut::<8>();
    for (chunk, &word) in chunks.iter_mut().zip(w.iter()) {
        *chunk = word.to_le_bytes();
    }
    out
}

/// Constant-time `a < b` for 4-limb little-endian integers.
#[inline]
#[allow(clippy::cast_possible_truncation)]
fn limbs4_lt(a: &[u64; 4], b: &[u64; 4]) -> Choice {
    let mut borrow = 0u64;
    for (&av, &bv) in a.iter().zip(b.iter()) {
        let diff = u128::from(av)
            .wrapping_sub(u128::from(bv))
            .wrapping_sub(u128::from(borrow));
        borrow = ((diff >> 127) & 1) as u64;
    }
    Choice::from_u8(borrow as u8)
}

/// Reduces a 64-byte little-endian unsigned integer modulo `L` in constant time.
///
/// Uses bit-by-bit shift-and-conditional-subtract over 512 bits (zero branches, 100% constant
/// time, exact for all 512-bit inputs).
#[must_use]
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
pub(crate) fn scalar_reduce_wide(wide: &[u8; 64]) -> [u8; 32] {
    // Represent accumulator in 5 limbs `[u64; 5]` (to hold carry bit after shift by 1).
    let mut rem = [0u64; 5];

    for byte_idx in (0..64).rev() {
        let byte = wide[byte_idx];
        for bit_idx in (0..8).rev() {
            let bit = u64::from((byte >> bit_idx) & 1);
            // rem = (rem << 1) | bit
            let c0 = rem[0] >> 63;
            let c1 = rem[1] >> 63;
            let c2 = rem[2] >> 63;
            let c3 = rem[3] >> 63;
            rem[0] = (rem[0] << 1) | bit;
            rem[1] = (rem[1] << 1) | c0;
            rem[2] = (rem[2] << 1) | c1;
            rem[3] = (rem[3] << 1) | c2;
            rem[4] = (rem[4] << 1) | c3;

            // Compute `sub = rem - L` and select `sub` iff no borrow (`rem >= L`).
            let mut sub = [0u64; 5];
            let mut borrow = 0u128;
            let l5 = [ORDER_L[0], ORDER_L[1], ORDER_L[2], ORDER_L[3], 0];
            for i in 0..5 {
                let d = u128::from(rem[i])
                    .wrapping_sub(u128::from(l5[i]))
                    .wrapping_sub(borrow);
                sub[i] = d as u64;
                borrow = (d >> 127) & 1;
            }
            let ge = ct_is_zero_u64(borrow as u64);
            rem.ct_assign(&sub, ge);
        }
    }

    u64x4_to_bytes_le([rem[0], rem[1], rem[2], rem[3]])
}

/// Computes `(a * b + c) mod L` in constant time for 32-byte little-endian scalars.
#[must_use]
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
pub(crate) fn scalar_mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let aw = bytes_to_u64x4_le(a);
    let bw = bytes_to_u64x4_le(b);
    let cw = bytes_to_u64x4_le(c);

    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let acc = u128::from(prod[i + j]) + u128::from(aw[i]) * u128::from(bw[j]) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        prod[i + 4] = prod[i + 4].wrapping_add(carry as u64);
    }

    // Add `cw` into `prod[0..4]` propagating carry up to `prod[7]`.
    let mut carry = 0u128;
    for i in 0..4 {
        let s = u128::from(prod[i]) + u128::from(cw[i]) + carry;
        prod[i] = s as u64;
        carry = s >> 64;
    }
    for slot in &mut prod[4..8] {
        let s = u128::from(*slot) + carry;
        *slot = s as u64;
        carry = s >> 64;
    }

    let mut wide = [0u8; 64];
    let (chunks, _) = wide.as_chunks_mut::<8>();
    for (chunk, &word) in chunks.iter_mut().zip(prod.iter()) {
        *chunk = word.to_le_bytes();
    }
    let out = scalar_reduce_wide(&wide);
    wide.zeroize();
    prod.zeroize();
    out
}

// =============================================================================
// Twisted Edwards Curve Point Arithmetic (Extended Homogeneous `(X : Y : Z : T)`)
// =============================================================================

/// Point on `Edwards25519` (`-x^2 + y^2 = 1 + d*x^2*y^2`) in extended coordinates `(X, Y, Z, T)`
/// satisfying `x = X/Z`, `y = Y/Z`, `x*y = T/Z`.
#[derive(Clone, Copy)]
pub(crate) struct EdwardsPoint {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
    pub t: Fe,
}

impl Zeroize for EdwardsPoint {
    #[inline]
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.t.zeroize();
    }
}

impl ConditionallySelectable for EdwardsPoint {
    #[inline]
    fn ct_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: Fe::ct_select(&a.x, &b.x, choice),
            y: Fe::ct_select(&a.y, &b.y, choice),
            z: Fe::ct_select(&a.z, &b.z, choice),
            t: Fe::ct_select(&a.t, &b.t, choice),
        }
    }

    #[inline]
    fn ct_assign(&mut self, other: &Self, choice: Choice) {
        self.x.ct_assign(&other.x, choice);
        self.y.ct_assign(&other.y, choice);
        self.z.ct_assign(&other.z, choice);
        self.t.ct_assign(&other.t, choice);
    }
}

/// Affine Niels representation `(y + x, y - x, 2 * d * x * y)` for fast 7M mixed addition.
#[derive(Clone, Copy)]
struct NielsPoint {
    y_plus_x: Fe,
    y_minus_x: Fe,
    xy2d: Fe,
}

impl NielsPoint {
    const IDENTITY: Self = Self {
        y_plus_x: Fe::ONE,
        y_minus_x: Fe::ONE,
        xy2d: Fe::ZERO,
    };

    #[inline]
    fn ct_assign(&mut self, other: &Self, choice: Choice) {
        let mask = choice.mask_u64();
        for (d, &s) in self.y_plus_x.0.iter_mut().zip(other.y_plus_x.0.iter()) {
            *d ^= mask & (*d ^ s);
        }
        for (d, &s) in self.y_minus_x.0.iter_mut().zip(other.y_minus_x.0.iter()) {
            *d ^= mask & (*d ^ s);
        }
        for (d, &s) in self.xy2d.0.iter_mut().zip(other.xy2d.0.iter()) {
            *d ^= mask & (*d ^ s);
        }
    }

    #[inline]
    fn ct_neg(&mut self, choice: Choice) {
        let neg_xy2d = self.xy2d.neg();
        let mask = choice.mask_u64();
        for (yp, ym) in self.y_plus_x.0.iter_mut().zip(self.y_minus_x.0.iter_mut()) {
            let sw = mask & (*yp ^ *ym);
            *yp ^= sw;
            *ym ^= sw;
        }
        for (d, &s) in self.xy2d.0.iter_mut().zip(neg_xy2d.0.iter()) {
            *d ^= mask & (*d ^ s);
        }
    }
}

/// RFC 8032 basepoint `B` in exact radix-2^51 extended coordinates.
const BASEPOINT_EXT: EdwardsPoint = {
    let x = Fe([
        0x0006_2d60_8f25_d51a,
        0x0004_12a4_b4f6_592a,
        0x0007_5b71_71a4_b31d,
        0x0001_ff60_5271_18fe,
        0x0002_1693_6d3c_d6e5,
    ]);
    let y = Fe([
        0x0006_6666_6666_6658,
        0x0004_cccc_cccc_cccc,
        0x0001_9999_9999_9999,
        0x0003_3333_3333_3333,
        0x0006_6666_6666_6666,
    ]);
    EdwardsPoint {
        x,
        y,
        z: Fe::ONE,
        t: x.mul(y),
    }
};

/// Precomputed signed radix-16 basepoint table: `BASEPOINT_TABLE.0[i][j - 1] = j * 256^i * B`
/// for `i in 0..32`, `j in 1..=8`, plus `2^256 * B` for carry overflow (30 KiB in `.rodata`).
static BASEPOINT_TABLE: ([[NielsPoint; 8]; 32], NielsPoint) = build_basepoint_table();

#[allow(
    clippy::indexing_slicing,
    clippy::large_stack_arrays,
    clippy::many_single_char_names
)]
const fn build_basepoint_table() -> ([[NielsPoint; 8]; 32], NielsPoint) {
    let mut pts = [EdwardsPoint::IDENTITY; 257];
    let mut base_i = BASEPOINT_EXT;
    let mut i = 0usize;
    while i < 32 {
        let mut cur = base_i;
        let mut j = 0usize;
        while j < 8 {
            pts[i * 8 + j] = cur;
            if j < 7 {
                cur = cur.add(&base_i);
            }
            j += 1;
        }
        // Advance `base_i` by 256x = 8 doublings.
        let mut d = 0usize;
        while d < 8 {
            base_i = base_i.double();
            d += 1;
        }
        i += 1;
    }
    // `pts[256] = 2^256 * B` (reached after 32 * 8 = 256 doublings).
    pts[256] = base_i;

    // Montgomery batch inversion: 1 single `Fe::invert()` for all 257 points!
    let mut prefix = [Fe::ONE; 257];
    prefix[0] = pts[0].z;
    let mut k = 1usize;
    while k < 257 {
        prefix[k] = prefix[k - 1].mul(pts[k].z);
        k += 1;
    }
    let mut inv = prefix[256].invert();
    let mut z_inv = [Fe::ONE; 257];
    let mut r = 256usize;
    while r > 0 {
        z_inv[r] = inv.mul(prefix[r - 1]);
        inv = inv.mul(pts[r].z);
        r -= 1;
    }
    z_inv[0] = inv;

    let mut table = [[NielsPoint::IDENTITY; 8]; 32];
    let mut idx = 0usize;
    while idx < 256 {
        let x = pts[idx].x.mul(z_inv[idx]);
        let y = pts[idx].y.mul(z_inv[idx]);
        table[idx / 8][idx % 8] = NielsPoint {
            y_plus_x: y.add(x),
            y_minus_x: y.sub(x),
            xy2d: x.mul(y).mul(Fe::EDWARDS_2D),
        };
        idx += 1;
    }
    let x256 = pts[256].x.mul(z_inv[256]);
    let y256 = pts[256].y.mul(z_inv[256]);
    let overflow_pt = NielsPoint {
        y_plus_x: y256.add(x256),
        y_minus_x: y256.sub(x256),
        xy2d: x256.mul(y256).mul(Fe::EDWARDS_2D),
    };
    (table, overflow_pt)
}

impl EdwardsPoint {
    /// Neutral identity point `(0, 1, 1, 0)`.
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// RFC 8032 standard basepoint `B` (`y = 4/5 mod p`, positive `x`).
    #[must_use]
    #[allow(dead_code)]
    pub(crate) const fn basepoint() -> Self {
        BASEPOINT_EXT
    }

    /// Mixed addition of extended point `self` and affine `NielsPoint` (7 `Fe::mul` vs 9).
    #[inline]
    #[allow(clippy::many_single_char_names)]
    const fn add_niels(&self, rhs: &NielsPoint) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y_minus_x);
        let b = self.y.add(self.x).mul(rhs.y_plus_x);
        let c = self.t.mul(rhs.xy2d);
        let d2 = self.z.add(self.z);
        let e = b.sub(a);
        let f = d2.sub(c);
        let g = d2.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Constant-time fixed-basepoint scalar multiplication `scalar * B` using the precomputed
    /// signed radix-16 Niels table (4 doublings + 64 mixed 7M additions, zero secret branches).
    #[must_use]
    #[allow(
        clippy::indexing_slicing,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation
    )]
    pub(crate) fn scalar_mul_base(scalar: &[u8; 32]) -> Self {
        let mut e = [0i8; 64];
        for i in 0..32 {
            e[2 * i] = (scalar[i] & 0x0F) as i8;
            e[2 * i + 1] = (scalar[i] >> 4) as i8;
        }
        let mut carry = 0i8;
        for slot in &mut e {
            let v = slot.wrapping_add(carry);
            carry = v.wrapping_add(8) >> 4;
            *slot = v.wrapping_sub(carry << 4);
        }

        let (table, overflow_pt) = &BASEPOINT_TABLE;
        let select_signed = |row: &[NielsPoint; 8], digit: i8| -> NielsPoint {
            let sign_mask = digit >> 7; // 0 or -1
            let abs_d = (digit ^ sign_mask).wrapping_sub(sign_mask) as u8;
            let mut n = NielsPoint::IDENTITY;
            for (j, entry) in row.iter().enumerate() {
                n.ct_assign(entry, abs_d.ct_eq(&((j + 1) as u8)));
            }
            n.ct_neg(Choice::from_u8((sign_mask & 1) as u8));
            n
        };

        // Pass 1: odd nibbles `e[2*i + 1]` (shifted by 4 bits).
        let mut acc = Self::IDENTITY;
        for i in 0..32 {
            let n = select_signed(&table[i], e[2 * i + 1]);
            acc = acc.add_niels(&n);
        }
        // 4 doublings shift odd nibbles into their 16^(2*i + 1) positions.
        acc = acc.double().double().double().double();
        // Pass 2: even nibbles `e[2*i]`.
        for i in 0..32 {
            let n = select_signed(&table[i], e[2 * i]);
            acc = acc.add_niels(&n);
        }
        // Conditional carry overflow `carry * 2^256 * B` (0 for all reduced scalars `< L`, 1 if top nibble > 7).
        let mut ov = NielsPoint::IDENTITY;
        ov.ct_assign(overflow_pt, (carry as u8).ct_eq(&1));
        acc = acc.add_niels(&ov);
        e.zeroize();
        acc
    }

    /// Strict canonical RFC 8032 point decompression.
    ///
    /// Rejects non-canonical `y >= p`, non-curve points, and negative-zero (`x == 0 && sign == 1`).
    #[must_use]
    pub(crate) fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        if !is_canonical_fe_bytes(bytes).to_bool() {
            return None;
        }
        let sign = Choice::from_u8(bytes[31] >> 7);
        let y = Fe::from_bytes(bytes);
        let y2 = y.square();
        let u = y2.sub(Fe::ONE); // y^2 - 1
        let v = y2.mul(Fe::EDWARDS_D).add(Fe::ONE); // d*y^2 + 1

        // Compute candidate `x = u * v^3 * (u * v^7)^((p - 5) / 8)` (RFC 8032 §5.1.3).
        let v3 = v.square().mul(v);
        let v7 = v3.square().mul(v);
        let uv7 = u.mul(v7);
        let mut x = u.mul(v3).mul(uv7.pow_p58());

        // Check `v * x^2 == u` or `v * x^2 == -u`.
        let vx2 = v.mul(x.square());
        let eq_u = vx2.ct_eq(u);
        let eq_neg_u = vx2.ct_eq(u.neg());
        if !(eq_u | eq_neg_u).to_bool() {
            return None;
        }
        let x_sqrt_m1 = x.mul(Fe::SQRT_M1);
        x.ct_assign(&x_sqrt_m1, eq_neg_u);

        // RFC 8032 §5.1.3: if x == 0 and sign == 1, decoding MUST fail!
        if (x.is_zero() & sign).to_bool() {
            return None;
        }
        let flip = x.is_negative() ^ sign;
        let neg_x = x.neg();
        x.ct_assign(&neg_x, flip);

        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    /// Compresses `self` to canonical 32-byte RFC 8032 encoding.
    #[must_use]
    pub(crate) const fn compress(&self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= x.is_negative().unwrap_u8() << 7;
        out
    }

    /// Complete unified twisted Edwards point addition (valid for ALL points including `P == Q`
    /// and identity).
    #[must_use]
    #[allow(clippy::many_single_char_names)]
    pub(crate) const fn add(&self, rhs: &Self) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(Fe::EDWARDS_2D).mul(rhs.t);
        let d = self.z.mul(rhs.z);
        let d2 = d.add(d);
        let e = b.sub(a);
        let f = d2.sub(c);
        let g = d2.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Fast point doubling on twisted Edwards (`a = -1`).
    #[must_use]
    #[allow(clippy::many_single_char_names)]
    pub(crate) const fn double(&self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square();
        let c2 = c.add(c);
        let h = a.add(b);
        let xy = self.x.add(self.y);
        let e = h.sub(xy.square());
        let g = a.sub(b);
        let f = c2.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Negates a point: `-(X, Y, Z, T) = (-X, Y, Z, -T)`.
    #[must_use]
    pub(crate) const fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// Multiplies `self` by cofactor `8` (3 doublings).
    #[must_use]
    pub(crate) const fn mul_by_cofactor(&self) -> Self {
        self.double().double().double()
    }

    /// Returns `Choice::TRUE` iff `self` is a small-order point (`8 * self == IDENTITY`).
    #[must_use]
    pub(crate) fn is_small_order(&self) -> Choice {
        self.mul_by_cofactor().ct_eq(&Self::IDENTITY)
    }

    /// Constant-time projective equality `P == Q` (`X1*Z2 == X2*Z1 && Y1*Z2 == Y2*Z1`).
    #[must_use]
    pub(crate) fn ct_eq(&self, other: &Self) -> Choice {
        let x_eq = self.x.mul(other.z).ct_eq(other.x.mul(self.z));
        let y_eq = self.y.mul(other.z).ct_eq(other.y.mul(self.z));
        x_eq & y_eq
    }

    /// Constant-time scalar multiplication `scalar * self` using 4-bit fixed-window constant-time
    /// table lookup (zero secret-dependent branches or memory accesses).
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn scalar_mul_ct(&self, scalar: &[u8; 32]) -> Self {
        // Precompute `[0*P, 1*P, ..., 15*P]`.
        let mut table = [Self::IDENTITY; 16];
        if let Some(slot) = table.get_mut(1) {
            *slot = *self;
        }
        for i in 2..16 {
            let prev = table.get(i - 1).copied().unwrap_or(Self::IDENTITY);
            if let Some(slot) = table.get_mut(i) {
                *slot = prev.add(self);
            }
        }

        let mut acc = Self::IDENTITY;
        for &byte in scalar.iter().rev() {
            // High nibble
            acc = acc.double().double().double().double();
            let hi = usize::from(byte >> 4);
            let mut pick = Self::IDENTITY;
            for (idx, entry) in table.iter().enumerate() {
                pick.ct_assign(entry, idx.ct_eq(&hi));
            }
            acc = acc.add(&pick);

            // Low nibble
            acc = acc.double().double().double().double();
            let lo = usize::from(byte & 0x0F);
            let mut pick_lo = Self::IDENTITY;
            for (idx, entry) in table.iter().enumerate() {
                pick_lo.ct_assign(entry, idx.ct_eq(&lo));
            }
            acc = acc.add(&pick_lo);
        }

        table.zeroize();
        acc
    }

    /// Public-inputs Straus / wNAF simultaneous double scalar multiplication `a*B + b*P`
    /// (width-4 NAF on both scalars: ~60 point additions vs ~192, for fast Ed25519 verify).
    #[must_use]
    #[allow(clippy::indexing_slicing, clippy::cast_sign_loss)]
    pub(crate) fn vartime_double_scalar_mul(a: &[u8; 32], b: &[u8; 32], p: &Self) -> Self {
        // Compute width-4 NAF (`digits in {-7, -5, -3, -1, 0, 1, 3, 5, 7}`) for a 256-bit scalar.
        fn wnaf4(s: &[u8; 32]) -> [i8; 257] {
            let mut out = [0i8; 257];
            let mut carry = 0i32;
            let mut bit = 0usize;
            while bit < 256 {
                let cur = i32::from((s[bit >> 3] >> (bit & 7)) & 1) + carry;
                if (cur & 1) == 0 {
                    carry = cur >> 1;
                    bit += 1;
                    continue;
                }
                // Extract 4-bit window starting at `bit`.
                let mut w = cur;
                let mut k = 1usize;
                while k < 4 && bit + k < 256 {
                    let bk = bit + k;
                    w += i32::from((s[bk >> 3] >> (bk & 7)) & 1) << k;
                    k += 1;
                }
                let digit = if w >= 8 {
                    carry = 1;
                    w - 16
                } else {
                    carry = 0;
                    w
                };
                #[allow(clippy::cast_possible_truncation)]
                {
                    out[bit] = digit as i8;
                }
                // Skip the next 3 zero bits (window width 4 -> next nonzero at bit + 4).
                bit += 4;
            }
            if carry != 0 {
                #[allow(clippy::cast_possible_truncation)]
                {
                    out[256] = carry as i8;
                }
            }
            out
        }

        let na = wnaf4(a);
        let nb = wnaf4(b);

        // Precompute odd multiples `[1P, 3P, 5P, 7P]` for `P`, and reuse `[1B, 3B, 5B, 7B]` from `BASEPOINT_TABLE[0]`.
        let p2 = p.double();
        let p3 = p2.add(p);
        let p5 = p3.add(&p2);
        let p7 = p5.add(&p2);
        let p_tbl = [*p, p3, p5, p7];
        let b_row = &BASEPOINT_TABLE.0[0];
        let b_tbl = [b_row[0], b_row[2], b_row[4], b_row[6]];

        let mut acc = Self::IDENTITY;
        let mut started = false;
        for i in (0..257).rev() {
            if started {
                acc = acc.double();
            }
            let da = na[i];
            if da != 0 {
                started = true;
                let idx = (da.unsigned_abs() as usize - 1) >> 1;
                let mut n = b_tbl[idx];
                if da < 0 {
                    core::mem::swap(&mut n.y_plus_x, &mut n.y_minus_x);
                    n.xy2d = n.xy2d.neg();
                }
                acc = acc.add_niels(&n);
            }
            let db = nb[i];
            if db != 0 {
                started = true;
                let idx = (db.unsigned_abs() as usize - 1) >> 1;
                if db > 0 {
                    acc = acc.add(&p_tbl[idx]);
                } else {
                    acc = acc.add(&p_tbl[idx].neg());
                }
            }
        }
        acc
    }
}

/// Unused lint guard for `ct_lt_u64` if needed externally.
#[inline]
pub(crate) const fn _use_ct_lt(a: u64, b: u64) -> Choice {
    ct_lt_u64(a, b)
}
