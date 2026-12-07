//! RFC 8439 Poly1305 one-time authenticator using constant-time 3-limb radix-2^44 arithmetic.
//!
//! Zero `unsafe`, zero secret-dependent branches, and volatile zeroization on [`Drop`].

use crate::secret::Zeroize;

/// Streaming RFC 8439 Poly1305 authenticator with 4-block parallel radix-2^44 accumulation.
pub struct Poly1305 {
    // Clamped `r` split into 3 radix-2^44 limbs (`r0`: 44b, `r1`: 44b, `r2`: 42b).
    r: [u64; 3],
    // Pre-scaled `20 * r1` and `20 * r2` for fast reduction mod `2^130 - 5`.
    s1: u64,
    s2: u64,
    // Lazily precomputed powers `[r^2, r^3, r^4]` and their `20 * limb` multiples for 4-block parallel MAC.
    r_pows: [[u64; 3]; 3],
    s_pows: [[u64; 2]; 3],
    has_pows: bool,
    // Accumulator in 3 radix-2^44 limbs (`h0`: 44b, `h1`: 44b, `h2`: 42b + small carry).
    h: [u64; 3],
    // One-time pad `s` (two 64-bit little-endian words).
    pad: [u64; 2],
    buf: [u8; 16],
    buf_len: usize,
}

impl core::fmt::Debug for Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Poly1305").finish_non_exhaustive()
    }
}

impl Zeroize for Poly1305 {
    #[inline]
    fn zeroize(&mut self) {
        self.r.zeroize();
        self.s1.zeroize();
        self.s2.zeroize();
        self.r_pows.zeroize();
        self.s_pows.zeroize();
        self.has_pows.zeroize();
        self.h.zeroize();
        self.pad.zeroize();
        self.buf.zeroize();
        self.buf_len.zeroize();
    }
}

impl Drop for Poly1305 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Poly1305 {
    /// Initializes Poly1305 from a 32-byte one-time key (`r || s`).
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub const fn new(key: &[u8; 32]) -> Self {
        let t0 = u64::from_le_bytes([
            key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        ]);
        let t1 = u64::from_le_bytes([
            key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
        ]);

        // Clamp `r` per RFC 8439 §2.5:
        // r[3], r[7], r[11], r[15] have top 4 bits cleared; r[4], r[8], r[12] have bottom 2 bits cleared.
        let r0 = t0 & 0x0fff_fffc_0fff_ffff;
        let r1 = t1 & 0x0fff_fffc_0fff_fffc;

        // Split 128-bit clamped `r` into 44 + 44 + 40 bits.
        let l0 = r0 & 0x0fff_ffff_ffff;
        let l1 = ((r0 >> 44) | (r1 << 20)) & 0x0fff_ffff_ffff;
        let l2 = r1 >> 24;

        let pad0 = u64::from_le_bytes([
            key[16], key[17], key[18], key[19], key[20], key[21], key[22], key[23],
        ]);
        let pad1 = u64::from_le_bytes([
            key[24], key[25], key[26], key[27], key[28], key[29], key[30], key[31],
        ]);

        Self {
            r: [l0, l1, l2],
            s1: l1.wrapping_mul(20),
            s2: l2.wrapping_mul(20),
            r_pows: [[0; 3]; 3],
            s_pows: [[0; 2]; 3],
            has_pows: false,
            h: [0, 0, 0],
            pad: [pad0, pad1],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn mul_r_pow(a: [u64; 3], r: [u64; 3], s1: u64, s2: u64) -> [u64; 3] {
        let r0 = r[0] as u128;
        let r1 = r[1] as u128;
        let r2 = r[2] as u128;
        let d0 = (a[0] as u128)
            .wrapping_mul(r0)
            .wrapping_add((a[1] as u128).wrapping_mul(s2 as u128))
            .wrapping_add((a[2] as u128).wrapping_mul(s1 as u128));
        let mut d1 = (a[0] as u128)
            .wrapping_mul(r1)
            .wrapping_add((a[1] as u128).wrapping_mul(r0))
            .wrapping_add((a[2] as u128).wrapping_mul(s2 as u128));
        let mut d2 = (a[0] as u128)
            .wrapping_mul(r2)
            .wrapping_add((a[1] as u128).wrapping_mul(r1))
            .wrapping_add((a[2] as u128).wrapping_mul(r0));
        let c0 = d0 >> 44;
        let mut out0 = (d0 as u64) & 0x0fff_ffff_ffff;
        d1 = d1.wrapping_add(c0);
        let c1 = d1 >> 44;
        let mut out1 = (d1 as u64) & 0x0fff_ffff_ffff;
        d2 = d2.wrapping_add(c1);
        let c2 = (d2 >> 42) as u64;
        let out2 = (d2 as u64) & 0x03ff_ffff_ffff;
        out0 = out0.wrapping_add(c2.wrapping_mul(5));
        let c3 = out0 >> 44;
        out0 &= 0x0fff_ffff_ffff;
        out1 = out1.wrapping_add(c3);
        [out0, out1, out2]
    }

    #[inline]
    const fn ensure_pows(&mut self) {
        if !self.has_pows {
            let r2 = Self::mul_r_pow(self.r, self.r, self.s1, self.s2);
            let r3 = Self::mul_r_pow(r2, self.r, self.s1, self.s2);
            let r4 = Self::mul_r_pow(r3, self.r, self.s1, self.s2);
            self.r_pows = [r2, r3, r4];
            self.s_pows = [
                [r2[1].wrapping_mul(20), r2[2].wrapping_mul(20)],
                [r3[1].wrapping_mul(20), r3[2].wrapping_mul(20)],
                [r4[1].wrapping_mul(20), r4[2].wrapping_mul(20)],
            ];
            self.has_pows = true;
        }
    }

    #[inline]
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    fn absorb_4blocks(&mut self, blocks: &[[u8; 16]; 4]) {
        const HIBIT: u64 = 1u64 << 40;
        let load = |b: &[u8; 16]| -> [u64; 3] {
            let t0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            let t1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
            [
                t0 & 0x0fff_ffff_ffff,
                ((t0 >> 44) | (t1 << 20)) & 0x0fff_ffff_ffff,
                (t1 >> 24) | HIBIT,
            ]
        };

        let m0 = load(&blocks[0]);
        let m1 = load(&blocks[1]);
        let m2 = load(&blocks[2]);
        let m3 = load(&blocks[3]);

        let h0 = self.h[0].wrapping_add(m0[0]);
        let h1 = self.h[1].wrapping_add(m0[1]);
        let h2 = self.h[2].wrapping_add(m0[2]);

        let [r1_0, r1_1, r1_2] = self.r;
        let [s1_1, s1_2] = [self.s1, self.s2];
        let [r2_0, r2_1, r2_2] = self.r_pows[0];
        let [s2_1, s2_2] = self.s_pows[0];
        let [r3_0, r3_1, r3_2] = self.r_pows[1];
        let [s3_1, s3_2] = self.s_pows[1];
        let [r4_0, r4_1, r4_2] = self.r_pows[2];
        let [s4_1, s4_2] = self.s_pows[2];

        let d0 = u128::from(h0)
            .wrapping_mul(u128::from(r4_0))
            .wrapping_add(u128::from(h1).wrapping_mul(u128::from(s4_2)))
            .wrapping_add(u128::from(h2).wrapping_mul(u128::from(s4_1)))
            .wrapping_add(u128::from(m1[0]).wrapping_mul(u128::from(r3_0)))
            .wrapping_add(u128::from(m1[1]).wrapping_mul(u128::from(s3_2)))
            .wrapping_add(u128::from(m1[2]).wrapping_mul(u128::from(s3_1)))
            .wrapping_add(u128::from(m2[0]).wrapping_mul(u128::from(r2_0)))
            .wrapping_add(u128::from(m2[1]).wrapping_mul(u128::from(s2_2)))
            .wrapping_add(u128::from(m2[2]).wrapping_mul(u128::from(s2_1)))
            .wrapping_add(u128::from(m3[0]).wrapping_mul(u128::from(r1_0)))
            .wrapping_add(u128::from(m3[1]).wrapping_mul(u128::from(s1_2)))
            .wrapping_add(u128::from(m3[2]).wrapping_mul(u128::from(s1_1)));

        let mut d1 = u128::from(h0)
            .wrapping_mul(u128::from(r4_1))
            .wrapping_add(u128::from(h1).wrapping_mul(u128::from(r4_0)))
            .wrapping_add(u128::from(h2).wrapping_mul(u128::from(s4_2)))
            .wrapping_add(u128::from(m1[0]).wrapping_mul(u128::from(r3_1)))
            .wrapping_add(u128::from(m1[1]).wrapping_mul(u128::from(r3_0)))
            .wrapping_add(u128::from(m1[2]).wrapping_mul(u128::from(s3_2)))
            .wrapping_add(u128::from(m2[0]).wrapping_mul(u128::from(r2_1)))
            .wrapping_add(u128::from(m2[1]).wrapping_mul(u128::from(r2_0)))
            .wrapping_add(u128::from(m2[2]).wrapping_mul(u128::from(s2_2)))
            .wrapping_add(u128::from(m3[0]).wrapping_mul(u128::from(r1_1)))
            .wrapping_add(u128::from(m3[1]).wrapping_mul(u128::from(r1_0)))
            .wrapping_add(u128::from(m3[2]).wrapping_mul(u128::from(s1_2)));

        let mut d2 = u128::from(h0)
            .wrapping_mul(u128::from(r4_2))
            .wrapping_add(u128::from(h1).wrapping_mul(u128::from(r4_1)))
            .wrapping_add(u128::from(h2).wrapping_mul(u128::from(r4_0)))
            .wrapping_add(u128::from(m1[0]).wrapping_mul(u128::from(r3_2)))
            .wrapping_add(u128::from(m1[1]).wrapping_mul(u128::from(r3_1)))
            .wrapping_add(u128::from(m1[2]).wrapping_mul(u128::from(r3_0)))
            .wrapping_add(u128::from(m2[0]).wrapping_mul(u128::from(r2_2)))
            .wrapping_add(u128::from(m2[1]).wrapping_mul(u128::from(r2_1)))
            .wrapping_add(u128::from(m2[2]).wrapping_mul(u128::from(r2_0)))
            .wrapping_add(u128::from(m3[0]).wrapping_mul(u128::from(r1_2)))
            .wrapping_add(u128::from(m3[1]).wrapping_mul(u128::from(r1_1)))
            .wrapping_add(u128::from(m3[2]).wrapping_mul(u128::from(r1_0)));

        let c0 = d0 >> 44;
        let mut out0 = (d0 as u64) & 0x0fff_ffff_ffff;
        d1 = d1.wrapping_add(c0);
        let c1 = d1 >> 44;
        let mut out1 = (d1 as u64) & 0x0fff_ffff_ffff;
        d2 = d2.wrapping_add(c1);
        let c2 = (d2 >> 42) as u64;
        let out2 = (d2 as u64) & 0x03ff_ffff_ffff;

        out0 = out0.wrapping_add(c2.wrapping_mul(5));
        let c3 = out0 >> 44;
        out0 &= 0x0fff_ffff_ffff;
        out1 = out1.wrapping_add(c3);

        self.h = [out0, out1, out2];
    }

    /// Absorbs arbitrary-length message bytes.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len += take;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 16 {
                let mut block = self.buf;
                self.absorb_block(&block, false);
                block.zeroize();
                self.buf_len = 0;
            }
        }

        let (blocks, rem) = data.as_chunks::<16>();
        let (quads, tail_blocks) = blocks.as_chunks::<4>();
        if !quads.is_empty() {
            self.ensure_pows();
            for quad in quads {
                self.absorb_4blocks(quad);
            }
        }
        for block in tail_blocks {
            self.absorb_block(block, false);
        }
        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.buf_len = rem.len();
        }
    }

    /// Absorbs `data` followed by `0..15` zero padding bytes to align to a 16-byte boundary
    /// (as required by RFC 8439 §2.8 for AAD and ciphertext).
    pub fn update_padded(&mut self, data: &[u8]) {
        self.update(data);
        let rem = data.len() % 16;
        if rem != 0 {
            let zeros = [0u8; 16];
            if let Some(pad) = zeros.get(..16 - rem) {
                self.update(pad);
            }
        }
    }

    #[inline]
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    fn absorb_block(&mut self, block: &[u8; 16], is_final_partial: bool) {
        let t0 = u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]);
        let t1 = u64::from_le_bytes([
            block[8], block[9], block[10], block[11], block[12], block[13], block[14], block[15],
        ]);

        let hibit = if is_final_partial { 0u64 } else { 1u64 << 40 };

        let h0 = self.h[0].wrapping_add(t0 & 0x0fff_ffff_ffff);
        let h1 = self.h[1].wrapping_add(((t0 >> 44) | (t1 << 20)) & 0x0fff_ffff_ffff);
        let h2 = self.h[2].wrapping_add(t1 >> 24).wrapping_add(hibit);

        let r0 = u128::from(self.r[0]);
        let r1 = u128::from(self.r[1]);
        let r2 = u128::from(self.r[2]);
        let s1 = u128::from(self.s1);
        let s2 = u128::from(self.s2);

        let d0 = u128::from(h0)
            .wrapping_mul(r0)
            .wrapping_add(u128::from(h1).wrapping_mul(s2))
            .wrapping_add(u128::from(h2).wrapping_mul(s1));
        let mut d1 = u128::from(h0)
            .wrapping_mul(r1)
            .wrapping_add(u128::from(h1).wrapping_mul(r0))
            .wrapping_add(u128::from(h2).wrapping_mul(s2));
        let mut d2 = u128::from(h0)
            .wrapping_mul(r2)
            .wrapping_add(u128::from(h1).wrapping_mul(r1))
            .wrapping_add(u128::from(h2).wrapping_mul(r0));

        // Carry propagation in radix 2^44 / 2^44 / 2^42 (`2^130 = 5 mod p`).
        let c0 = d0 >> 44;
        let mut out0 = (d0 as u64) & 0x0fff_ffff_ffff;
        d1 = d1.wrapping_add(c0);
        let c1 = d1 >> 44;
        let mut out1 = (d1 as u64) & 0x0fff_ffff_ffff;
        d2 = d2.wrapping_add(c1);
        let c2 = (d2 >> 42) as u64;
        let out2 = (d2 as u64) & 0x03ff_ffff_ffff;

        out0 = out0.wrapping_add(c2.wrapping_mul(5));
        let c3 = out0 >> 44;
        out0 &= 0x0fff_ffff_ffff;
        out1 = out1.wrapping_add(c3);

        self.h = [out0, out1, out2];
    }

    /// Finalizes and returns the 16-byte Poly1305 authentication tag.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut last = [0u8; 16];
            if let (Some(dst), Some(src)) =
                (last.get_mut(..self.buf_len), self.buf.get(..self.buf_len))
            {
                dst.copy_from_slice(src);
            }
            if let Some(slot) = last.get_mut(self.buf_len) {
                *slot = 1;
            }
            self.absorb_block(&last, true);
            last.zeroize();
        }

        // Full carry propagation.
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];

        let mut c = h1 >> 44;
        h1 &= 0x0fff_ffff_ffff;
        h2 = h2.wrapping_add(c);
        c = h2 >> 42;
        h2 &= 0x03ff_ffff_ffff;
        h0 = h0.wrapping_add(c.wrapping_mul(5));
        c = h0 >> 44;
        h0 &= 0x0fff_ffff_ffff;
        h1 = h1.wrapping_add(c);
        c = h1 >> 44;
        h1 &= 0x0fff_ffff_ffff;
        h2 = h2.wrapping_add(c);
        c = h2 >> 42;
        h2 &= 0x03ff_ffff_ffff;
        h0 = h0.wrapping_add(c.wrapping_mul(5));
        c = h0 >> 44;
        h0 &= 0x0fff_ffff_ffff;
        h1 = h1.wrapping_add(c);

        // Constant-time conditional subtraction of `p = 2^130 - 5`: compute `g = h + 5 - 2^130`.
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 44;
        g0 &= 0x0fff_ffff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 44;
        g1 &= 0x0fff_ffff_ffff;
        let g2 = h2.wrapping_add(c).wrapping_sub(1u64 << 42);

        // If `h >= p`, bit 63 of `g2` is 0; if `h < p`, bit 63 of `g2` is 1.
        let mask = crate::subtle::barrier_u64(g2 >> 63).wrapping_sub(1); // all 1s if h >= p, else 0
        g0 &= mask;
        g1 &= mask;
        let mut g2_m = g2 & mask;
        let nmask = !mask;
        h0 = (h0 & nmask) | g0;
        h1 = (h1 & nmask) | g1;
        h2 = (h2 & nmask) | g2_m;

        // Reassemble `h` into 128 bits and add `pad` mod 2^128.
        let mut f0 = u128::from(h0 | (h1 << 44)).wrapping_add(u128::from(self.pad[0]));
        let carry = f0 >> 64;
        let mut f1 = u128::from((h1 >> 20) | (h2 << 24))
            .wrapping_add(u128::from(self.pad[1]))
            .wrapping_add(carry);

        let mut tag = [0u8; 16];
        tag[..8].copy_from_slice(&(f0 as u64).to_le_bytes());
        tag[8..16].copy_from_slice(&(f1 as u64).to_le_bytes());

        h0.zeroize();
        h1.zeroize();
        h2.zeroize();
        g0.zeroize();
        g1.zeroize();
        g2_m.zeroize();
        f0.zeroize();
        f1.zeroize();
        tag
    }
}

/// One-shot RFC 8439 Poly1305 tag computation.
#[must_use]
#[inline]
pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.update(msg);
    mac.finalize()
}
