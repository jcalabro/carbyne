//! NIST SP 800-38D GHASH (`GF(2^128)` universal hash) with constant-time portable Karatsuba
//! `bmul64` (zero lookup tables) and runtime-dispatched `PCLMULQDQ` / `ARMv8 PMULL` acceleration.

use rcore_sys::CpuFeatures;

use crate::secret::Zeroize;

/// Constant-time 32x32 -> 64 carryless polynomial multiplication (`BearSSL` `bmul32`).
///
/// Zero lookup tables, zero branches, zero `unsafe`.
#[inline]
const fn bmul32(x: u32, y: u32) -> u64 {
    let x = x as u64;
    let y = y as u64;
    let x0 = x & 0x1111_1111;
    let x1 = x & 0x2222_2222;
    let x2 = x & 0x4444_4444;
    let x3 = x & 0x8888_8888;
    let y0 = y & 0x1111_1111;
    let y1 = y & 0x2222_2222;
    let y2 = y & 0x4444_4444;
    let y3 = y & 0x8888_8888;

    let z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    let z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    let z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    let z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);

    (z0 & 0x1111_1111_1111_1111)
        | (z1 & 0x2222_2222_2222_2222)
        | (z2 & 0x4444_4444_4444_4444)
        | (z3 & 0x8888_8888_8888_8888)
}

/// Constant-time 64x64 -> 128 carryless polynomial multiplication via Karatsuba.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn bmul64(x: u64, y: u64) -> (u64, u64) {
    let x_lo = x as u32;
    let x_hi = (x >> 32) as u32;
    let y_lo = y as u32;
    let y_hi = (y >> 32) as u32;

    let z0 = bmul32(x_lo, y_lo);
    let z2 = bmul32(x_hi, y_hi);
    let z1 = bmul32(x_lo ^ x_hi, y_lo ^ y_hi) ^ z0 ^ z2;

    let lo = z0 ^ (z1 << 32);
    let hi = z2 ^ (z1 >> 32);
    (lo, hi)
}

/// Multiplies two bit-reversed `GF(2^128)` elements modulo `x^128 + x^7 + x^2 + x + 1`
/// (NIST SP 800-38D bit ordering: byte 0 MSB = degree 0).
///
/// Uses bit-reversal (`reverse_bits`) so polynomial degrees align with standard integer bit
/// positions, performs Karatsuba 128x128 carryless multiplication, reduces by `x^128 + x^7 + x^2 + x + 1`,
/// and reverses back.
#[inline]
const fn gf128_mul_portable(a: (u64, u64), b: (u64, u64)) -> (u64, u64) {
    // Convert from GCM big-endian bit-order `(hi, lo)` to natural polynomial bit-order
    // where bit 0 of `a0` is `x^0` and bit 63 of `a1` is `x^127`.
    let a0 = a.0.reverse_bits();
    let a1 = a.1.reverse_bits();
    let b0 = b.0.reverse_bits();
    let b1 = b.1.reverse_bits();

    let (z0_lo, z0_hi) = bmul64(a0, b0);
    let (z2_lo, z2_hi) = bmul64(a1, b1);
    let (mid_lo, mid_hi) = bmul64(a0 ^ a1, b0 ^ b1);

    let m_lo = mid_lo ^ z0_lo ^ z2_lo;
    let m_hi = mid_hi ^ z0_hi ^ z2_hi;

    let w0 = z0_lo;
    let w1 = z0_hi ^ m_lo;
    let w2 = z2_lo ^ m_hi;
    let w3 = z2_hi;

    // Reduce `(w3, w2)` modulo `x^128 + x^7 + x^2 + x + 1` (poly = 0x87 at low bits).
    // Step 1: reduce `w3` into `(w2, w1)`.
    let r2 = w2 ^ (w3 >> 63) ^ (w3 >> 62) ^ (w3 >> 57);
    let r1 = w1 ^ w3 ^ (w3 << 1) ^ (w3 << 2) ^ (w3 << 7);
    // Step 2: reduce `r2` into `(r1, w0)`.
    let f1 = r1 ^ (r2 >> 63) ^ (r2 >> 62) ^ (r2 >> 57);
    let f0 = w0 ^ r2 ^ (r2 << 1) ^ (r2 << 2) ^ (r2 << 7);

    (f0.reverse_bits(), f1.reverse_bits())
}

#[inline]
const fn bytes_to_pair(b: &[u8; 16]) -> (u64, u64) {
    let hi = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let lo = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    (hi, lo)
}

#[inline]
fn pair_to_bytes(p: (u64, u64)) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&p.0.to_be_bytes());
    out[8..16].copy_from_slice(&p.1.to_be_bytes());
    out
}

/// Hardware `x86_64` PCLMULQDQ + SSSE3 4-way aggregated GHASH kernel.
///
/// Uses reflected (`x * H * x^-1` -> `H << 1 mod poly`) representation in `xmm` registers
/// (Intel whitepaper "Carry-Less Multiplication Instruction and its Usage for Computing the GCM Mode").
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "pclmulqdq,sse4.1")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::too_many_lines
)]
unsafe fn __rcore_isa_pclmul_ghash_blocks(
    h_powers: &[[u8; 16]; 8],
    acc: &mut (u64, u64),
    blocks: &[[u8; 16]],
) {
    use core::arch::x86_64::{
        __m128i, _mm_clmulepi64_si128, _mm_loadu_si128, _mm_set_epi64x, _mm_shuffle_epi8,
        _mm_slli_epi64, _mm_slli_si128, _mm_srli_epi64, _mm_srli_si128, _mm_storeu_si128,
        _mm_xor_si128,
    };

    #[target_feature(enable = "pclmulqdq,sse4.1")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn reflect_mul_shift1(h_raw: __m128i) -> __m128i {
        // Compute `(H << 1) mod (x^128 + x^7 + x^2 + x + 1)` in reflected form.
        let v = h_raw;
        let carry_mid = _mm_srli_epi64::<63>(v);
        let top_bit = _mm_srli_si128::<8>(carry_mid);
        let lo_carry = _mm_slli_si128::<8>(carry_mid);
        let shifted = _mm_xor_si128(_mm_slli_epi64::<1>(v), lo_carry);
        let mask =
            core::arch::x86_64::_mm_sub_epi64(core::arch::x86_64::_mm_setzero_si128(), top_bit);
        let mask_hi = _mm_slli_si128::<8>(mask);
        let mask_all = _mm_xor_si128(mask, mask_hi);
        let poly = _mm_set_epi64x(0xC200_0000_0000_0000_u64 as i64, 1);
        _mm_xor_si128(shifted, core::arch::x86_64::_mm_and_si128(mask_all, poly))
    }

    /// Deferred-XOR Karatsuba accumulation: adds `(lo, mid_raw, hi)` without intermediate `^ lo ^ hi`.
    #[target_feature(enable = "pclmulqdq,sse4.1")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn karatsuba_acc(
        x: __m128i,
        h: __m128i,
        h_xor: __m128i,
        lo: &mut __m128i,
        mid_raw: &mut __m128i,
        hi: &mut __m128i,
    ) {
        let p_lo = _mm_clmulepi64_si128::<0x00>(x, h);
        let p_hi = _mm_clmulepi64_si128::<0x11>(x, h);
        let x_xor = _mm_xor_si128(x, _mm_srli_si128::<8>(x));
        let p_mid = _mm_clmulepi64_si128::<0x00>(x_xor, h_xor);
        *lo = _mm_xor_si128(*lo, p_lo);
        *hi = _mm_xor_si128(*hi, p_hi);
        *mid_raw = _mm_xor_si128(*mid_raw, p_mid);
    }

    /// Gueron's fast reflected Montgomery reduction modulo `x^128 + x^127 + x^126 + x^121 + 1`.
    #[target_feature(enable = "pclmulqdq,sse4.1")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn reduce_reflected(lo: __m128i, mid_raw: __m128i, hi: __m128i, poly: __m128i) -> __m128i {
        let mid = _mm_xor_si128(mid_raw, _mm_xor_si128(lo, hi));
        let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
        let hi = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));

        // First fold: reduce low 64 bits of `lo` into high 64 bits of `lo`.
        let t1 = _mm_clmulepi64_si128::<0x10>(lo, poly);
        let swapped = core::arch::x86_64::_mm_shuffle_epi32::<0x4E>(lo);
        let x1 = _mm_xor_si128(swapped, t1);

        // Second fold: reduce low 64 bits of `x1` into `hi`.
        let t2 = _mm_clmulepi64_si128::<0x10>(x1, poly);
        let swapped2 = core::arch::x86_64::_mm_shuffle_epi32::<0x4E>(x1);
        _mm_xor_si128(hi, _mm_xor_si128(swapped2, t2))
    }

    let bswap = _mm_set_epi64x(
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
    );
    let poly = _mm_set_epi64x(0xC200_0000_0000_0000_u64 as i64, 0);

    let mut hp = [core::arch::x86_64::_mm_setzero_si128(); 8];
    let mut hp_xor = [core::arch::x86_64::_mm_setzero_si128(); 8];
    for i in 0..8 {
        // SAFETY: `h_powers[i]` is 16 bytes.
        let raw = _mm_shuffle_epi8(
            unsafe { _mm_loadu_si128(h_powers[i].as_ptr().cast::<__m128i>()) },
            bswap,
        );
        let h_ref = reflect_mul_shift1(raw);
        hp[i] = h_ref;
        hp_xor[i] = _mm_xor_si128(h_ref, _mm_srli_si128::<8>(h_ref));
    }

    let acc_bytes = pair_to_bytes(*acc);
    // SAFETY: `acc_bytes` is 16 bytes.
    let mut y = _mm_shuffle_epi8(
        unsafe { _mm_loadu_si128(acc_bytes.as_ptr().cast::<__m128i>()) },
        bswap,
    );

    // 8-way aggregated deferred-Karatsuba GHASH: 1 reduction per 128 bytes!
    let (octs, rem) = blocks.as_chunks::<8>();
    for oct in octs {
        // SAFETY: `oct[0]` is 16 bytes.
        let b0 = _mm_xor_si128(
            y,
            _mm_shuffle_epi8(
                unsafe { _mm_loadu_si128(oct[0].as_ptr().cast::<__m128i>()) },
                bswap,
            ),
        );
        let mut lo = _mm_clmulepi64_si128::<0x00>(b0, hp[7]);
        let mut hi = _mm_clmulepi64_si128::<0x11>(b0, hp[7]);
        let b0_xor = _mm_xor_si128(b0, _mm_srli_si128::<8>(b0));
        let mut mid = _mm_clmulepi64_si128::<0x00>(b0_xor, hp_xor[7]);

        for k in 1..8 {
            // SAFETY: `oct[k]` is 16 bytes.
            let bk = _mm_shuffle_epi8(
                unsafe { _mm_loadu_si128(oct[k].as_ptr().cast::<__m128i>()) },
                bswap,
            );
            karatsuba_acc(bk, hp[7 - k], hp_xor[7 - k], &mut lo, &mut mid, &mut hi);
        }
        y = reduce_reflected(lo, mid, hi, poly);
    }

    for block in rem {
        // SAFETY: `block` is 16 bytes.
        let b = _mm_xor_si128(
            y,
            _mm_shuffle_epi8(
                unsafe { _mm_loadu_si128(block.as_ptr().cast::<__m128i>()) },
                bswap,
            ),
        );
        let lo = _mm_clmulepi64_si128::<0x00>(b, hp[0]);
        let hi = _mm_clmulepi64_si128::<0x11>(b, hp[0]);
        let b_xor = _mm_xor_si128(b, _mm_srli_si128::<8>(b));
        let mid = _mm_clmulepi64_si128::<0x00>(b_xor, hp_xor[0]);
        y = reduce_reflected(lo, mid, hi, poly);
    }

    let mut out_bytes = [0u8; 16];
    let y_be = _mm_shuffle_epi8(y, bswap);
    // SAFETY: `out_bytes` is 16 writable bytes.
    unsafe { _mm_storeu_si128(out_bytes.as_mut_ptr().cast::<__m128i>(), y_be) };
    *acc = bytes_to_pair(&out_bytes);
}

/// Streaming NIST SP 800-38D GHASH authenticator.
#[derive(Clone)]
pub struct Ghash {
    h: (u64, u64),
    h_powers: [[u8; 16]; 8],
    acc: (u64, u64),
    features: CpuFeatures,
}

impl core::fmt::Debug for Ghash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ghash").finish_non_exhaustive()
    }
}

impl Zeroize for Ghash {
    #[inline]
    fn zeroize(&mut self) {
        self.h.0.zeroize();
        self.h.1.zeroize();
        self.h_powers.zeroize();
        self.acc.0.zeroize();
        self.acc.1.zeroize();
    }
}

impl Drop for Ghash {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Ghash {
    /// Initializes GHASH from the 16-byte hash subkey `H = E_K(0^128)`.
    #[must_use]
    pub fn new(h_bytes: &[u8; 16], features: CpuFeatures) -> Self {
        let features = features.intersection(CpuFeatures::cached());
        let h1 = bytes_to_pair(h_bytes);
        let h2 = gf128_mul_portable(h1, h1);
        let h3 = gf128_mul_portable(h2, h1);
        let h4 = gf128_mul_portable(h2, h2);
        let h5 = gf128_mul_portable(h4, h1);
        let h6 = gf128_mul_portable(h4, h2);
        let h7 = gf128_mul_portable(h4, h3);
        let h8 = gf128_mul_portable(h4, h4);
        Self {
            h: h1,
            h_powers: [
                *h_bytes,
                pair_to_bytes(h2),
                pair_to_bytes(h3),
                pair_to_bytes(h4),
                pair_to_bytes(h5),
                pair_to_bytes(h6),
                pair_to_bytes(h7),
                pair_to_bytes(h8),
            ],
            acc: (0, 0),
            features,
        }
    }

    /// Resets the running GHASH accumulator to zero while keeping precomputed `H` powers.
    #[inline]
    pub const fn reset(&mut self) {
        self.acc = (0, 0);
    }

    /// Feeds full 16-byte blocks into the GHASH state.
    pub fn update_blocks(&mut self, blocks: &[[u8; 16]]) {
        if blocks.is_empty() {
            return;
        }
        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self
            .features
            .contains(CpuFeatures::X86_PCLMULQDQ.union(CpuFeatures::X86_SSE4_1))
        {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_pclmul_ghash_blocks(&self.h_powers, &mut self.acc, blocks);
            }
            return;
        }

        let _ = self.features;
        for block in blocks {
            let b = bytes_to_pair(block);
            self.acc = gf128_mul_portable((self.acc.0 ^ b.0, self.acc.1 ^ b.1), self.h);
        }
    }

    /// Feeds arbitrary bytes, zero-padding the final partial block to 16 bytes per NIST SP 800-38D.
    pub fn update_padded(&mut self, data: &[u8]) {
        let (blocks, rem) = data.as_chunks::<16>();
        if !blocks.is_empty() {
            self.update_blocks(blocks);
        }
        if !rem.is_empty() {
            let mut last = [0u8; 16];
            if let Some(dst) = last.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.update_blocks(core::slice::from_ref(&last));
        }
    }

    /// Finalizes and returns the 16-byte GHASH output.
    #[must_use]
    #[inline]
    pub fn finalize(&self) -> [u8; 16] {
        pair_to_bytes(self.acc)
    }
}
