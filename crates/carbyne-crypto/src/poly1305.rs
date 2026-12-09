//! RFC 8439 Poly1305 one-time authenticator using constant-time 3-limb radix-2^44 portable
//! arithmetic and runtime-dispatched `AVX2` / `NEON` 4-way vectorized radix-2^26 accumulation.
//!
//! Zero secret-dependent branches and volatile zeroization on [`Drop`].

use carbyne_sys::CpuFeatures;

use crate::secret::Zeroize;

/// Streaming RFC 8439 Poly1305 authenticator with 4-block parallel accumulation.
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
    features: CpuFeatures,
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
    /// Initializes Poly1305 from a 32-byte one-time key (`r || s`) using detected CPU features.
    #[must_use]
    #[inline]
    pub fn new(key: &[u8; 32]) -> Self {
        Self::with_features(key, CpuFeatures::cached())
    }

    /// Initializes Poly1305 from a 32-byte one-time key (`r || s`) with explicit [`CpuFeatures`].
    #[must_use]
    #[inline]
    pub fn with_features(key: &[u8; 32], features: CpuFeatures) -> Self {
        let mut s = Self::new_portable(key);
        s.features = features.intersection(CpuFeatures::cached());
        s
    }

    #[must_use]
    #[allow(clippy::indexing_slicing)]
    const fn new_portable(key: &[u8; 32]) -> Self {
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
            features: CpuFeatures::BASELINE,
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
        let _dit = crate::dit::DitGuard::enter();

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
            #[cfg(all(not(miri), target_arch = "x86_64"))]
            if self.features.has_x86_avx2() {
                // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
                #[allow(unsafe_code)]
                unsafe {
                    __carbyne_isa_avx2_poly1305_quads(&mut self.h, &self.r, &self.r_pows, quads);
                }
            } else {
                for quad in quads {
                    self.absorb_4blocks(quad);
                }
            }

            #[cfg(all(not(miri), target_arch = "aarch64"))]
            if self.features.has_arm_neon() {
                // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
                #[allow(unsafe_code)]
                unsafe {
                    __carbyne_isa_arm_neon_poly1305_quads(
                        &mut self.h,
                        &self.r,
                        &self.r_pows,
                        quads,
                    );
                }
            } else {
                for quad in quads {
                    self.absorb_4blocks(quad);
                }
            }

            #[cfg(not(all(not(miri), any(target_arch = "x86_64", target_arch = "aarch64"))))]
            {
                let _ = self.features;
                for quad in quads {
                    self.absorb_4blocks(quad);
                }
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

    /// Absorbs `data` followed by `0..15` zero padding bytes to align the running stream to a
    /// 16-byte boundary (as required by RFC 8439 §2.8 for AAD and ciphertext).
    pub fn update_padded(&mut self, data: &[u8]) {
        self.update(data);
        if self.buf_len != 0 {
            let zeros = [0u8; 16];
            if let Some(pad) = zeros.get(..16 - self.buf_len) {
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
        let _dit = crate::dit::DitGuard::enter();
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

#[cfg(all(not(miri), any(target_arch = "x86_64", target_arch = "aarch64")))]
const fn poly_r44_to_r26(mut a: [u64; 3]) -> [u64; 5] {
    let mut i = 0;
    while i < 2 {
        let mut c = a[1] >> 44;
        a[1] &= 0x0fff_ffff_ffff;
        a[2] = a[2].wrapping_add(c);
        c = a[2] >> 42;
        a[2] &= 0x03ff_ffff_ffff;
        a[0] = a[0].wrapping_add(c.wrapping_mul(5));
        c = a[0] >> 44;
        a[0] &= 0x0fff_ffff_ffff;
        a[1] = a[1].wrapping_add(c);
        i += 1;
    }

    [
        a[0] & 0x3ff_ffff,
        ((a[0] >> 26) | (a[1] << 18)) & 0x3ff_ffff,
        (a[1] >> 8) & 0x3ff_ffff,
        ((a[1] >> 34) | (a[2] << 10)) & 0x3ff_ffff,
        a[2] >> 16,
    ]
}

#[cfg(all(not(miri), any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline]
#[allow(clippy::indexing_slicing)]
fn poly_pack_r26_to_r44(u: &mut [u64; 5]) -> [u64; 3] {
    for _ in 0..2 {
        let mut c = u[0] >> 26;
        u[0] &= 0x3ff_ffff;
        u[1] = u[1].wrapping_add(c);
        c = u[1] >> 26;
        u[1] &= 0x3ff_ffff;
        u[2] = u[2].wrapping_add(c);
        c = u[2] >> 26;
        u[2] &= 0x3ff_ffff;
        u[3] = u[3].wrapping_add(c);
        c = u[3] >> 26;
        u[3] &= 0x3ff_ffff;
        u[4] = u[4].wrapping_add(c);
        c = u[4] >> 26;
        u[4] &= 0x3ff_ffff;
        u[0] = u[0].wrapping_add(c.wrapping_mul(5));
    }

    let c0_last = u[0] >> 26;
    u[0] &= 0x3ff_ffff;
    u[1] = u[1].wrapping_add(c0_last);

    let c1_last = u[1] >> 26;
    u[1] &= 0x3ff_ffff;
    u[2] = u[2].wrapping_add(c1_last);
    let c2_last = u[2] >> 26;
    u[2] &= 0x3ff_ffff;
    u[3] = u[3].wrapping_add(c2_last);
    let c3_last = u[3] >> 26;
    u[3] &= 0x3ff_ffff;
    u[4] = u[4].wrapping_add(c3_last);

    [
        u[0] | ((u[1] & 0x3_ffff) << 26),
        (u[1] >> 18) | (u[2] << 8) | ((u[3] & 0x3ff) << 34),
        (u[3] >> 10) | (u[4] << 16),
    ]
}

/// Hardware `AVX2` 4-way parallel radix-2^26 `Poly1305` multi-block accumulator (`64` bytes/step).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_avx2_poly1305_quads(
    h: &mut [u64; 3],
    r: &[u64; 3],
    r_pows: &[[u64; 3]; 3],
    quads: &[[[u8; 16]; 4]],
) {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_and_si256, _mm256_loadu_si256, _mm256_mul_epu32,
        _mm256_or_si256, _mm256_permute4x64_epi64, _mm256_set_epi64x, _mm256_set1_epi64x,
        _mm256_slli_epi64, _mm256_srli_epi64, _mm256_storeu_si256, _mm256_unpackhi_epi64,
        _mm256_unpacklo_epi64,
    };

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn load_quad_r26(quad: &[[u8; 16]; 4], mask26: __m256i, hibit: __m256i) -> [__m256i; 5] {
        let ptr = quad.as_ptr().cast::<__m256i>();
        // SAFETY: `quad` is 64 contiguous bytes (`2 x __m256i`).
        let lo = unsafe { _mm256_loadu_si256(ptr) };
        // SAFETY: `ptr.add(1)` points to bytes `32..64` of `quad`.
        let ptr_hi = unsafe { ptr.add(1) };
        // SAFETY: `ptr_hi` points to 32 readable bytes inside `quad`.
        let hi = unsafe { _mm256_loadu_si256(ptr_hi) };
        let a = _mm256_unpacklo_epi64(lo, hi);
        let b = _mm256_unpackhi_epi64(lo, hi);
        let t0 = _mm256_permute4x64_epi64::<0xD8>(a);
        let t1 = _mm256_permute4x64_epi64::<0xD8>(b);

        [
            _mm256_and_si256(t0, mask26),
            _mm256_and_si256(_mm256_srli_epi64::<26>(t0), mask26),
            _mm256_and_si256(
                _mm256_or_si256(_mm256_srli_epi64::<52>(t0), _mm256_slli_epi64::<12>(t1)),
                mask26,
            ),
            _mm256_and_si256(_mm256_srli_epi64::<14>(t1), mask26),
            _mm256_or_si256(_mm256_srli_epi64::<40>(t1), hibit),
        ]
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn mul_unreduced(u: &[__m256i; 5], rv: &[__m256i; 5], sv: &[__m256i; 4]) -> [__m256i; 5] {
        macro_rules! dot5 {
            ($a0:expr, $b0:expr, $a1:expr, $b1:expr, $a2:expr, $b2:expr, $a3:expr, $b3:expr, $a4:expr, $b4:expr) => {{
                let p0 = _mm256_mul_epu32($a0, $b0);
                let p1 = _mm256_mul_epu32($a1, $b1);
                let p2 = _mm256_mul_epu32($a2, $b2);
                let p3 = _mm256_mul_epu32($a3, $b3);
                let p4 = _mm256_mul_epu32($a4, $b4);
                _mm256_add_epi64(
                    _mm256_add_epi64(_mm256_add_epi64(p0, p1), _mm256_add_epi64(p2, p3)),
                    p4,
                )
            }};
        }

        [
            dot5!(
                u[0], rv[0], u[1], sv[3], u[2], sv[2], u[3], sv[1], u[4], sv[0]
            ),
            dot5!(
                u[0], rv[1], u[1], rv[0], u[2], sv[3], u[3], sv[2], u[4], sv[1]
            ),
            dot5!(
                u[0], rv[2], u[1], rv[1], u[2], rv[0], u[3], sv[3], u[4], sv[2]
            ),
            dot5!(
                u[0], rv[3], u[1], rv[2], u[2], rv[1], u[3], rv[0], u[4], sv[3]
            ),
            dot5!(
                u[0], rv[4], u[1], rv[3], u[2], rv[2], u[3], rv[1], u[4], rv[0]
            ),
        ]
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn carry_reduce_vec(mut d: [__m256i; 5], mask26: __m256i) -> [__m256i; 5] {
        let c0 = _mm256_srli_epi64::<26>(d[0]);
        let mut h0 = _mm256_and_si256(d[0], mask26);
        d[1] = _mm256_add_epi64(d[1], c0);

        let c1 = _mm256_srli_epi64::<26>(d[1]);
        let mut h1 = _mm256_and_si256(d[1], mask26);
        d[2] = _mm256_add_epi64(d[2], c1);

        let c2 = _mm256_srli_epi64::<26>(d[2]);
        let h2 = _mm256_and_si256(d[2], mask26);
        d[3] = _mm256_add_epi64(d[3], c2);

        let c3 = _mm256_srli_epi64::<26>(d[3]);
        let h3 = _mm256_and_si256(d[3], mask26);
        d[4] = _mm256_add_epi64(d[4], c3);

        let c4 = _mm256_srli_epi64::<26>(d[4]);
        let h4 = _mm256_and_si256(d[4], mask26);

        let c4_x5 = _mm256_add_epi64(c4, _mm256_slli_epi64::<2>(c4));
        h0 = _mm256_add_epi64(h0, c4_x5);
        let c0_2 = _mm256_srli_epi64::<26>(h0);
        h0 = _mm256_and_si256(h0, mask26);
        h1 = _mm256_add_epi64(h1, c0_2);

        [h0, h1, h2, h3, h4]
    }

    let mut h26 = poly_r44_to_r26(*h);
    let mut r1 = poly_r44_to_r26(*r);
    let mut r2 = poly_r44_to_r26(r_pows[0]);
    let mut r3 = poly_r44_to_r26(r_pows[1]);
    let mut r4 = poly_r44_to_r26(r_pows[2]);

    let mask26 = _mm256_set1_epi64x(0x3ff_ffff);
    let hibit = _mm256_set1_epi64x(1 << 24);

    let r4_v = [
        _mm256_set1_epi64x(r4[0] as i64),
        _mm256_set1_epi64x(r4[1] as i64),
        _mm256_set1_epi64x(r4[2] as i64),
        _mm256_set1_epi64x(r4[3] as i64),
        _mm256_set1_epi64x(r4[4] as i64),
    ];

    let s4_v = [
        _mm256_set1_epi64x(r4[1].wrapping_mul(5) as i64),
        _mm256_set1_epi64x(r4[2].wrapping_mul(5) as i64),
        _mm256_set1_epi64x(r4[3].wrapping_mul(5) as i64),
        _mm256_set1_epi64x(r4[4].wrapping_mul(5) as i64),
    ];

    let m_first = load_quad_r26(&quads[0], mask26, hibit);
    let mut hv = [
        _mm256_add_epi64(_mm256_set_epi64x(0, 0, 0, h26[0] as i64), m_first[0]),
        _mm256_add_epi64(_mm256_set_epi64x(0, 0, 0, h26[1] as i64), m_first[1]),
        _mm256_add_epi64(_mm256_set_epi64x(0, 0, 0, h26[2] as i64), m_first[2]),
        _mm256_add_epi64(_mm256_set_epi64x(0, 0, 0, h26[3] as i64), m_first[3]),
        _mm256_add_epi64(_mm256_set_epi64x(0, 0, 0, h26[4] as i64), m_first[4]),
    ];

    for quad in &quads[1..] {
        hv = carry_reduce_vec(mul_unreduced(&hv, &r4_v, &s4_v), mask26);
        let m = load_quad_r26(quad, mask26, hibit);
        hv[0] = _mm256_add_epi64(hv[0], m[0]);
        hv[1] = _mm256_add_epi64(hv[1], m[1]);
        hv[2] = _mm256_add_epi64(hv[2], m[2]);
        hv[3] = _mm256_add_epi64(hv[3], m[3]);
        hv[4] = _mm256_add_epi64(hv[4], m[4]);
    }

    let r_fin = [
        _mm256_set_epi64x(r1[0] as i64, r2[0] as i64, r3[0] as i64, r4[0] as i64),
        _mm256_set_epi64x(r1[1] as i64, r2[1] as i64, r3[1] as i64, r4[1] as i64),
        _mm256_set_epi64x(r1[2] as i64, r2[2] as i64, r3[2] as i64, r4[2] as i64),
        _mm256_set_epi64x(r1[3] as i64, r2[3] as i64, r3[3] as i64, r4[3] as i64),
        _mm256_set_epi64x(r1[4] as i64, r2[4] as i64, r3[4] as i64, r4[4] as i64),
    ];

    let s_fin = [
        _mm256_set_epi64x(
            r1[1].wrapping_mul(5) as i64,
            r2[1].wrapping_mul(5) as i64,
            r3[1].wrapping_mul(5) as i64,
            r4[1].wrapping_mul(5) as i64,
        ),
        _mm256_set_epi64x(
            r1[2].wrapping_mul(5) as i64,
            r2[2].wrapping_mul(5) as i64,
            r3[2].wrapping_mul(5) as i64,
            r4[2].wrapping_mul(5) as i64,
        ),
        _mm256_set_epi64x(
            r1[3].wrapping_mul(5) as i64,
            r2[3].wrapping_mul(5) as i64,
            r3[3].wrapping_mul(5) as i64,
            r4[3].wrapping_mul(5) as i64,
        ),
        _mm256_set_epi64x(
            r1[4].wrapping_mul(5) as i64,
            r2[4].wrapping_mul(5) as i64,
            r3[4].wrapping_mul(5) as i64,
            r4[4].wrapping_mul(5) as i64,
        ),
    ];

    let dfin = mul_unreduced(&hv, &r_fin, &s_fin);
    let mut lanes = [0u64; 4];
    let mut u = [0u64; 5];

    for i in 0..5 {
        // SAFETY: `lanes` is 32 writable bytes.
        unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), dfin[i]) };
        u[i] = lanes[0]
            .wrapping_add(lanes[1])
            .wrapping_add(lanes[2])
            .wrapping_add(lanes[3]);
    }

    lanes.zeroize();

    *h = poly_pack_r26_to_r44(&mut u);

    u.zeroize();
    h26.zeroize();
    r1.zeroize();
    r2.zeroize();
    r3.zeroize();
    r4.zeroize();
}

/// Hardware `AArch64` `NEON` 4-way parallel radix-2^26 `Poly1305` multi-block accumulator (`64` bytes/step).
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_arm_neon_poly1305_quads(
    h: &mut [u64; 3],
    r: &[u64; 3],
    r_pows: &[[u64; 3]; 3],
    quads: &[[[u8; 16]; 4]],
) {
    use core::arch::aarch64::{
        uint32x2_t, uint64x2_t, vaddq_u64, vaddvq_u64, vandq_u64, vdup_n_u32, vdupq_n_u64,
        vld1_u32, vld1q_u8, vmlal_u32, vmovn_u64, vmull_u32, vorrq_u64, vreinterpretq_u64_u8,
        vsetq_lane_u64, vshlq_n_u64, vshrq_n_u64, vtrn1q_u64, vtrn2q_u64,
    };

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn load_pair_r26(
        b0_bytes: &[u8; 16],
        b1_bytes: &[u8; 16],
        mask26: uint64x2_t,
        hibit: uint64x2_t,
    ) -> [uint64x2_t; 5] {
        // SAFETY: `b0_bytes` is a 16-byte array.
        let b0 = vreinterpretq_u64_u8(unsafe { vld1q_u8(b0_bytes.as_ptr()) });
        // SAFETY: `b1_bytes` is a 16-byte array.
        let b1 = vreinterpretq_u64_u8(unsafe { vld1q_u8(b1_bytes.as_ptr()) });
        let t0 = vtrn1q_u64(b0, b1);
        let t1 = vtrn2q_u64(b0, b1);

        [
            vandq_u64(t0, mask26),
            vandq_u64(vshrq_n_u64::<26>(t0), mask26),
            vandq_u64(
                vorrq_u64(vshrq_n_u64::<52>(t0), vshlq_n_u64::<12>(t1)),
                mask26,
            ),
            vandq_u64(vshrq_n_u64::<14>(t1), mask26),
            vorrq_u64(vshrq_n_u64::<40>(t1), hibit),
        ]
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn mul_unreduced_pair(
        u64v: &[uint64x2_t; 5],
        rv: &[uint32x2_t; 5],
        sv: &[uint32x2_t; 4],
    ) -> [uint64x2_t; 5] {
        let u = [
            vmovn_u64(u64v[0]),
            vmovn_u64(u64v[1]),
            vmovn_u64(u64v[2]),
            vmovn_u64(u64v[3]),
            vmovn_u64(u64v[4]),
        ];

        macro_rules! dot5 {
            ($b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {{
                let mut acc = vmull_u32(u[0], $b0);
                acc = vmlal_u32(acc, u[1], $b1);
                acc = vmlal_u32(acc, u[2], $b2);
                acc = vmlal_u32(acc, u[3], $b3);
                vmlal_u32(acc, u[4], $b4)
            }};
        }

        [
            dot5!(rv[0], sv[3], sv[2], sv[1], sv[0]),
            dot5!(rv[1], rv[0], sv[3], sv[2], sv[1]),
            dot5!(rv[2], rv[1], rv[0], sv[3], sv[2]),
            dot5!(rv[3], rv[2], rv[1], rv[0], sv[3]),
            dot5!(rv[4], rv[3], rv[2], rv[1], rv[0]),
        ]
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn carry_reduce_pair(mut d: [uint64x2_t; 5], mask26: uint64x2_t) -> [uint64x2_t; 5] {
        let c0 = vshrq_n_u64::<26>(d[0]);
        let mut h0 = vandq_u64(d[0], mask26);
        d[1] = vaddq_u64(d[1], c0);

        let c1 = vshrq_n_u64::<26>(d[1]);
        let mut h1 = vandq_u64(d[1], mask26);
        d[2] = vaddq_u64(d[2], c1);

        let c2 = vshrq_n_u64::<26>(d[2]);
        let h2 = vandq_u64(d[2], mask26);
        d[3] = vaddq_u64(d[3], c2);

        let c3 = vshrq_n_u64::<26>(d[3]);
        let h3 = vandq_u64(d[3], mask26);
        d[4] = vaddq_u64(d[4], c3);

        let c4 = vshrq_n_u64::<26>(d[4]);
        let h4 = vandq_u64(d[4], mask26);

        let c4_x5 = vaddq_u64(c4, vshlq_n_u64::<2>(c4));
        h0 = vaddq_u64(h0, c4_x5);
        let c0_2 = vshrq_n_u64::<26>(h0);
        h0 = vandq_u64(h0, mask26);
        h1 = vaddq_u64(h1, c0_2);

        [h0, h1, h2, h3, h4]
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn pair_u32(a: u64, b: u64) -> uint32x2_t {
        let arr = [a as u32, b as u32];
        // SAFETY: `arr` is a 2-element `u32` array.
        unsafe { vld1_u32(arr.as_ptr()) }
    }

    let mut h26 = poly_r44_to_r26(*h);
    let mut r1 = poly_r44_to_r26(*r);
    let mut r2 = poly_r44_to_r26(r_pows[0]);
    let mut r3 = poly_r44_to_r26(r_pows[1]);
    let mut r4 = poly_r44_to_r26(r_pows[2]);

    let mask26 = vdupq_n_u64(0x3ff_ffff);
    let hibit = vdupq_n_u64(1 << 24);
    let zero = vdupq_n_u64(0);

    let r4_v = [
        vdup_n_u32(r4[0] as u32),
        vdup_n_u32(r4[1] as u32),
        vdup_n_u32(r4[2] as u32),
        vdup_n_u32(r4[3] as u32),
        vdup_n_u32(r4[4] as u32),
    ];

    let s4_v = [
        vdup_n_u32(r4[1].wrapping_mul(5) as u32),
        vdup_n_u32(r4[2].wrapping_mul(5) as u32),
        vdup_n_u32(r4[3].wrapping_mul(5) as u32),
        vdup_n_u32(r4[4].wrapping_mul(5) as u32),
    ];

    let m0_lo = load_pair_r26(&quads[0][0], &quads[0][1], mask26, hibit);
    let m0_hi = load_pair_r26(&quads[0][2], &quads[0][3], mask26, hibit);
    let mut hv_lo = [
        vaddq_u64(vsetq_lane_u64::<0>(h26[0], zero), m0_lo[0]),
        vaddq_u64(vsetq_lane_u64::<0>(h26[1], zero), m0_lo[1]),
        vaddq_u64(vsetq_lane_u64::<0>(h26[2], zero), m0_lo[2]),
        vaddq_u64(vsetq_lane_u64::<0>(h26[3], zero), m0_lo[3]),
        vaddq_u64(vsetq_lane_u64::<0>(h26[4], zero), m0_lo[4]),
    ];

    let mut hv_hi = m0_hi;

    for quad in &quads[1..] {
        hv_lo = carry_reduce_pair(mul_unreduced_pair(&hv_lo, &r4_v, &s4_v), mask26);
        hv_hi = carry_reduce_pair(mul_unreduced_pair(&hv_hi, &r4_v, &s4_v), mask26);
        let m_lo = load_pair_r26(&quad[0], &quad[1], mask26, hibit);
        let m_hi = load_pair_r26(&quad[2], &quad[3], mask26, hibit);

        for i in 0..5 {
            hv_lo[i] = vaddq_u64(hv_lo[i], m_lo[i]);
            hv_hi[i] = vaddq_u64(hv_hi[i], m_hi[i]);
        }
    }

    let r_fin_lo = [
        pair_u32(r4[0], r3[0]),
        pair_u32(r4[1], r3[1]),
        pair_u32(r4[2], r3[2]),
        pair_u32(r4[3], r3[3]),
        pair_u32(r4[4], r3[4]),
    ];

    let s_fin_lo = [
        pair_u32(r4[1].wrapping_mul(5), r3[1].wrapping_mul(5)),
        pair_u32(r4[2].wrapping_mul(5), r3[2].wrapping_mul(5)),
        pair_u32(r4[3].wrapping_mul(5), r3[3].wrapping_mul(5)),
        pair_u32(r4[4].wrapping_mul(5), r3[4].wrapping_mul(5)),
    ];

    let r_fin_hi = [
        pair_u32(r2[0], r1[0]),
        pair_u32(r2[1], r1[1]),
        pair_u32(r2[2], r1[2]),
        pair_u32(r2[3], r1[3]),
        pair_u32(r2[4], r1[4]),
    ];

    let s_fin_hi = [
        pair_u32(r2[1].wrapping_mul(5), r1[1].wrapping_mul(5)),
        pair_u32(r2[2].wrapping_mul(5), r1[2].wrapping_mul(5)),
        pair_u32(r2[3].wrapping_mul(5), r1[3].wrapping_mul(5)),
        pair_u32(r2[4].wrapping_mul(5), r1[4].wrapping_mul(5)),
    ];

    let dfin_lo = mul_unreduced_pair(&hv_lo, &r_fin_lo, &s_fin_lo);
    let dfin_hi = mul_unreduced_pair(&hv_hi, &r_fin_hi, &s_fin_hi);
    let mut u = [0u64; 5];
    for i in 0..5 {
        u[i] = vaddvq_u64(vaddq_u64(dfin_lo[i], dfin_hi[i]));
    }

    *h = poly_pack_r26_to_r44(&mut u);

    u.zeroize();
    h26.zeroize();
    r1.zeroize();
    r2.zeroize();
    r3.zeroize();
    r4.zeroize();
}
