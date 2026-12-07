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

    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);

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

/// Precomputes `(H << 1) mod (x^128 + x^127 + x^126 + x^121 + 1)` in reflected `[lo, hi]`
/// little-endian lane order, plus `lo ^ hi` for Karatsuba middle products.
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn reflect_shift1_pair(pair: (u64, u64)) -> ([u64; 2], u64) {
    let v128 = ((pair.0 as u128) << 64) | (pair.1 as u128);
    let top_mask = 0u128.wrapping_sub(v128 >> 127);
    let poly128 = (0xC200_0000_0000_0000_u128 << 64) | 1u128;
    let r = (v128 << 1) ^ (top_mask & poly128);
    let lo = r as u64;
    let hi = (r >> 64) as u64;
    ([lo, hi], lo ^ hi)
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
const AVX512_VPCLMUL: CpuFeatures = CpuFeatures::X86_AVX512F
    .union(CpuFeatures::X86_AVX512VL)
    .union(CpuFeatures::X86_AVX512BW)
    .union(CpuFeatures::X86_VPCLMULQDQ);

/// Hardware `x86_64` AVX-512 + VPCLMULQDQ 16-way (`256`-byte, `4 x __m512i`) aggregated GHASH kernel.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,vpclmulqdq")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::too_many_lines
)]
unsafe fn __rcore_isa_avx512_vpclmul_ghash_blocks(
    hp_ref: &[[u64; 2]; 16],
    hp_xor: &[u64; 16],
    acc: &mut (u64, u64),
    blocks: &[[u8; 16]],
) {
    use core::arch::x86_64::{
        __m128i, __m512i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_shuffle_epi32, _mm_slli_si128,
        _mm_srli_si128, _mm_storeu_si128, _mm_xor_si128, _mm256_castsi256_si128,
        _mm256_extracti128_si256, _mm256_xor_si256, _mm512_bsrli_epi128, _mm512_castsi512_si256,
        _mm512_clmulepi64_epi128, _mm512_extracti64x4_epi64, _mm512_loadu_si512, _mm512_set_epi64,
        _mm512_shuffle_epi8, _mm512_xor_si512, _mm512_zextsi128_si512,
    };

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,vpclmulqdq")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn pack_h4(hp: &[[u64; 2]; 16], base_high: usize) -> __m512i {
        // Lane 0 (low 128b) = H^(base_high), ..., Lane 3 (high 128b) = H^(base_high - 3).
        _mm512_set_epi64(
            hp[base_high - 4][1] as i64,
            hp[base_high - 4][0] as i64,
            hp[base_high - 3][1] as i64,
            hp[base_high - 3][0] as i64,
            hp[base_high - 2][1] as i64,
            hp[base_high - 2][0] as i64,
            hp[base_high - 1][1] as i64,
            hp[base_high - 1][0] as i64,
        )
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,vpclmulqdq")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn pack_m4(hx: &[u64; 16], base_high: usize) -> __m512i {
        _mm512_set_epi64(
            0,
            hx[base_high - 4] as i64,
            0,
            hx[base_high - 3] as i64,
            0,
            hx[base_high - 2] as i64,
            0,
            hx[base_high - 1] as i64,
        )
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,vpclmulqdq")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn hxor_512_to_128(v: __m512i) -> __m128i {
        let v256 = _mm256_xor_si256(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64::<1>(v));
        _mm_xor_si128(
            _mm256_castsi256_si128(v256),
            _mm256_extracti128_si256::<1>(v256),
        )
    }

    let bswap512 = _mm512_set_epi64(
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
    );
    let poly128 = _mm_set_epi64x(0xC200_0000_0000_0000_u64 as i64, 0);

    let p_16_13 = pack_h4(hp_ref, 16);
    let p_12_9 = pack_h4(hp_ref, 12);
    let p_8_5 = pack_h4(hp_ref, 8);
    let p_4_1 = pack_h4(hp_ref, 4);
    let m_16_13 = pack_m4(hp_xor, 16);
    let m_12_9 = pack_m4(hp_xor, 12);
    let m_8_5 = pack_m4(hp_xor, 8);
    let m_4_1 = pack_m4(hp_xor, 4);

    let mut y = _mm_set_epi64x(acc.0 as i64, acc.1 as i64);

    let (hexs, rem) = blocks.as_chunks::<16>();
    for hex in hexs {
        // Multiply blocks 4..15 first so OOO overlaps 9 `vpclmulqdq` ops with previous `y` reduction.
        // SAFETY: each `hex[i..i+4]` is 64 contiguous bytes inside `hex`.
        let x1 = _mm512_shuffle_epi8(
            unsafe { _mm512_loadu_si512(hex[4].as_ptr().cast::<__m512i>()) },
            bswap512,
        );
        // SAFETY: `hex[8..12]` is 64 contiguous bytes inside `hex`.
        let x2 = _mm512_shuffle_epi8(
            unsafe { _mm512_loadu_si512(hex[8].as_ptr().cast::<__m512i>()) },
            bswap512,
        );
        // SAFETY: `hex[12..16]` is 64 contiguous bytes inside `hex`.
        let x3 = _mm512_shuffle_epi8(
            unsafe { _mm512_loadu_si512(hex[12].as_ptr().cast::<__m512i>()) },
            bswap512,
        );
        // SAFETY: `hex[0..4]` is 64 contiguous bytes inside `hex`.
        let x0_raw = _mm512_shuffle_epi8(
            unsafe { _mm512_loadu_si512(hex[0].as_ptr().cast::<__m512i>()) },
            bswap512,
        );

        let mut lo512 = _mm512_clmulepi64_epi128::<0x00>(x1, p_12_9);
        let mut hi512 = _mm512_clmulepi64_epi128::<0x11>(x1, p_12_9);
        let mut mid512 = _mm512_clmulepi64_epi128::<0x00>(
            _mm512_xor_si512(x1, _mm512_bsrli_epi128::<8>(x1)),
            m_12_9,
        );

        lo512 = _mm512_xor_si512(lo512, _mm512_clmulepi64_epi128::<0x00>(x2, p_8_5));
        hi512 = _mm512_xor_si512(hi512, _mm512_clmulepi64_epi128::<0x11>(x2, p_8_5));
        mid512 = _mm512_xor_si512(
            mid512,
            _mm512_clmulepi64_epi128::<0x00>(
                _mm512_xor_si512(x2, _mm512_bsrli_epi128::<8>(x2)),
                m_8_5,
            ),
        );

        lo512 = _mm512_xor_si512(lo512, _mm512_clmulepi64_epi128::<0x00>(x3, p_4_1));
        hi512 = _mm512_xor_si512(hi512, _mm512_clmulepi64_epi128::<0x11>(x3, p_4_1));
        mid512 = _mm512_xor_si512(
            mid512,
            _mm512_clmulepi64_epi128::<0x00>(
                _mm512_xor_si512(x3, _mm512_bsrli_epi128::<8>(x3)),
                m_4_1,
            ),
        );

        let x0 = _mm512_xor_si512(x0_raw, _mm512_zextsi128_si512(y));
        lo512 = _mm512_xor_si512(lo512, _mm512_clmulepi64_epi128::<0x00>(x0, p_16_13));
        hi512 = _mm512_xor_si512(hi512, _mm512_clmulepi64_epi128::<0x11>(x0, p_16_13));
        mid512 = _mm512_xor_si512(
            mid512,
            _mm512_clmulepi64_epi128::<0x00>(
                _mm512_xor_si512(x0, _mm512_bsrli_epi128::<8>(x0)),
                m_16_13,
            ),
        );

        let lo = hxor_512_to_128(lo512);
        let hi = hxor_512_to_128(hi512);
        let mid_raw = hxor_512_to_128(mid512);

        let mid = _mm_xor_si128(mid_raw, _mm_xor_si128(lo, hi));
        let lo_f = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
        let hi_f = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));
        let t1 = _mm_clmulepi64_si128::<0x10>(lo_f, poly128);
        let s1 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo_f), t1);
        let t2 = _mm_clmulepi64_si128::<0x10>(s1, poly128);
        y = _mm_xor_si128(hi_f, _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(s1), t2));
    }

    let mut pair_out = [0u64; 2];
    // SAFETY: `pair_out` is 16 writable bytes.
    unsafe { _mm_storeu_si128(pair_out.as_mut_ptr().cast::<__m128i>(), y) };
    *acc = (pair_out[1], pair_out[0]);
    pair_out.zeroize();

    if !rem.is_empty() {
        let hp8 = hp_ref.first_chunk::<8>().unwrap_or(&[[0; 2]; 8]);
        let hx8 = hp_xor.first_chunk::<8>().unwrap_or(&[0; 8]);
        // SAFETY: AVX-512 + VPCLMULQDQ implies AVX2 + VPCLMULQDQ.
        unsafe {
            __rcore_isa_vpclmul_ghash_blocks(hp8, hx8, acc, rem);
        }
    }
}

/// Hardware `x86_64` VPCLMULQDQ + AVX2 8-way (`128`-byte, 256-bit YMM) aggregated GHASH kernel.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "vpclmulqdq,avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::too_many_lines
)]
unsafe fn __rcore_isa_vpclmul_ghash_blocks(
    hp_ref: &[[u64; 2]; 8],
    hp_xor: &[u64; 8],
    acc: &mut (u64, u64),
    blocks: &[[u8; 16]],
) {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_shuffle_epi32, _mm_slli_si128,
        _mm_srli_si128, _mm_storeu_si128, _mm_xor_si128, _mm256_castsi256_si128,
        _mm256_clmulepi64_epi128, _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_set_epi64x,
        _mm256_shuffle_epi8, _mm256_srli_si256, _mm256_xor_si256, _mm256_zextsi128_si256,
    };

    let bswap256 = _mm256_set_epi64x(
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
    );
    let poly128 = _mm_set_epi64x(0xC200_0000_0000_0000_u64 as i64, 0);

    // Pair powers `(H^8, H^7)`, `(H^6, H^5)`, `(H^4, H^3)`, `(H^2, H^1)` into 4 YMM registers.
    let p_87 = _mm256_set_epi64x(
        hp_ref[6][1] as i64,
        hp_ref[6][0] as i64,
        hp_ref[7][1] as i64,
        hp_ref[7][0] as i64,
    );
    let p_65 = _mm256_set_epi64x(
        hp_ref[4][1] as i64,
        hp_ref[4][0] as i64,
        hp_ref[5][1] as i64,
        hp_ref[5][0] as i64,
    );
    let p_43 = _mm256_set_epi64x(
        hp_ref[2][1] as i64,
        hp_ref[2][0] as i64,
        hp_ref[3][1] as i64,
        hp_ref[3][0] as i64,
    );
    let p_21 = _mm256_set_epi64x(
        hp_ref[0][1] as i64,
        hp_ref[0][0] as i64,
        hp_ref[1][1] as i64,
        hp_ref[1][0] as i64,
    );
    let m_87 = _mm256_set_epi64x(0, hp_xor[6] as i64, 0, hp_xor[7] as i64);
    let m_65 = _mm256_set_epi64x(0, hp_xor[4] as i64, 0, hp_xor[5] as i64);
    let m_43 = _mm256_set_epi64x(0, hp_xor[2] as i64, 0, hp_xor[3] as i64);
    let m_21 = _mm256_set_epi64x(0, hp_xor[0] as i64, 0, hp_xor[1] as i64);

    let mut y = _mm_set_epi64x(acc.0 as i64, acc.1 as i64);

    let (octs, rem) = blocks.as_chunks::<8>();
    for oct in octs {
        // SAFETY: `oct[0..2]` is 32 contiguous bytes inside `oct`.
        let mut x01 = _mm256_shuffle_epi8(
            unsafe { _mm256_loadu_si256(oct[0].as_ptr().cast::<__m256i>()) },
            bswap256,
        );
        // SAFETY: `oct[2..4]` is 32 contiguous bytes inside `oct`.
        let x23 = _mm256_shuffle_epi8(
            unsafe { _mm256_loadu_si256(oct[2].as_ptr().cast::<__m256i>()) },
            bswap256,
        );
        // SAFETY: `oct[4..6]` is 32 contiguous bytes inside `oct`.
        let x45 = _mm256_shuffle_epi8(
            unsafe { _mm256_loadu_si256(oct[4].as_ptr().cast::<__m256i>()) },
            bswap256,
        );
        // SAFETY: `oct[6..8]` is 32 contiguous bytes inside `oct`.
        let x67 = _mm256_shuffle_epi8(
            unsafe { _mm256_loadu_si256(oct[6].as_ptr().cast::<__m256i>()) },
            bswap256,
        );

        x01 = _mm256_xor_si256(x01, _mm256_zextsi128_si256(y));

        let mut lo256 = _mm256_clmulepi64_epi128::<0x00>(x01, p_87);
        let mut hi256 = _mm256_clmulepi64_epi128::<0x11>(x01, p_87);
        let mut mid256 = _mm256_clmulepi64_epi128::<0x00>(
            _mm256_xor_si256(x01, _mm256_srli_si256::<8>(x01)),
            m_87,
        );

        for (xpair, hpair, hxpair) in [(x23, p_65, m_65), (x45, p_43, m_43), (x67, p_21, m_21)] {
            lo256 = _mm256_xor_si256(lo256, _mm256_clmulepi64_epi128::<0x00>(xpair, hpair));
            hi256 = _mm256_xor_si256(hi256, _mm256_clmulepi64_epi128::<0x11>(xpair, hpair));
            let xx = _mm256_xor_si256(xpair, _mm256_srli_si256::<8>(xpair));
            mid256 = _mm256_xor_si256(mid256, _mm256_clmulepi64_epi128::<0x00>(xx, hxpair));
        }

        let lo = _mm_xor_si128(
            _mm256_castsi256_si128(lo256),
            _mm256_extracti128_si256::<1>(lo256),
        );
        let hi = _mm_xor_si128(
            _mm256_castsi256_si128(hi256),
            _mm256_extracti128_si256::<1>(hi256),
        );
        let mid_raw = _mm_xor_si128(
            _mm256_castsi256_si128(mid256),
            _mm256_extracti128_si256::<1>(mid256),
        );

        let mid = _mm_xor_si128(mid_raw, _mm_xor_si128(lo, hi));
        let lo_f = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
        let hi_f = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));
        let t1 = _mm_clmulepi64_si128::<0x10>(lo_f, poly128);
        let x1 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo_f), t1);
        let t2 = _mm_clmulepi64_si128::<0x10>(x1, poly128);
        y = _mm_xor_si128(hi_f, _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(x1), t2));
    }

    let mut pair_out = [0u64; 2];
    // SAFETY: `pair_out` is 16 writable bytes.
    unsafe { _mm_storeu_si128(pair_out.as_mut_ptr().cast::<__m128i>(), y) };
    *acc = (pair_out[1], pair_out[0]);
    pair_out.zeroize();

    if !rem.is_empty() {
        // SAFETY: VPCLMULQDQ + AVX2 implies PCLMULQDQ + SSSE3.
        unsafe {
            __rcore_isa_pclmul_ghash_blocks(hp_ref, hp_xor, acc, rem);
        }
    }
}

/// Hardware `x86_64` PCLMULQDQ + SSSE3 8-way aggregated GHASH kernel using pre-reflected `H` powers.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "pclmulqdq,ssse3")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment
)]
unsafe fn __rcore_isa_pclmul_ghash_blocks(
    hp_ref: &[[u64; 2]; 8],
    hp_xor: &[u64; 8],
    acc: &mut (u64, u64),
    blocks: &[[u8; 16]],
) {
    use core::arch::x86_64::{
        __m128i, _mm_clmulepi64_si128, _mm_loadu_si128, _mm_set_epi64x, _mm_shuffle_epi8,
        _mm_shuffle_epi32, _mm_slli_si128, _mm_srli_si128, _mm_storeu_si128, _mm_xor_si128,
    };

    /// Deferred-XOR Karatsuba accumulation: adds `(lo, mid_raw, hi)` without intermediate `^ lo ^ hi`.
    #[target_feature(enable = "pclmulqdq,ssse3")]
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
    #[target_feature(enable = "pclmulqdq,ssse3")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn reduce_reflected(lo: __m128i, mid_raw: __m128i, hi: __m128i, poly: __m128i) -> __m128i {
        let mid = _mm_xor_si128(mid_raw, _mm_xor_si128(lo, hi));
        let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
        let hi = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));

        let t1 = _mm_clmulepi64_si128::<0x10>(lo, poly);
        let swapped = _mm_shuffle_epi32::<0x4E>(lo);
        let x1 = _mm_xor_si128(swapped, t1);

        let t2 = _mm_clmulepi64_si128::<0x10>(x1, poly);
        let swapped2 = _mm_shuffle_epi32::<0x4E>(x1);
        _mm_xor_si128(hi, _mm_xor_si128(swapped2, t2))
    }

    let bswap = _mm_set_epi64x(
        0x0001_0203_0405_0607_u64 as i64,
        0x0809_0a0b_0c0d_0e0f_u64 as i64,
    );
    let poly = _mm_set_epi64x(0xC200_0000_0000_0000_u64 as i64, 0);
    let mut y = _mm_set_epi64x(acc.0 as i64, acc.1 as i64);

    let (octs, rem) = blocks.as_chunks::<8>();
    if !octs.is_empty() {
        let mut hp = [core::arch::x86_64::_mm_setzero_si128(); 8];
        let mut hpx = [core::arch::x86_64::_mm_setzero_si128(); 8];
        for i in 0..8 {
            // SAFETY: `hp_ref[i]` is 16 bytes (`[u64; 2]`).
            hp[i] = unsafe { _mm_loadu_si128(hp_ref[i].as_ptr().cast::<__m128i>()) };
            hpx[i] = _mm_set_epi64x(0, hp_xor[i] as i64);
        }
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
            let mut mid = _mm_clmulepi64_si128::<0x00>(b0_xor, hpx[7]);

            for k in 1..8 {
                // SAFETY: `oct[k]` is 16 bytes.
                let bk = _mm_shuffle_epi8(
                    unsafe { _mm_loadu_si128(oct[k].as_ptr().cast::<__m128i>()) },
                    bswap,
                );
                karatsuba_acc(bk, hp[7 - k], hpx[7 - k], &mut lo, &mut mid, &mut hi);
            }
            y = reduce_reflected(lo, mid, hi, poly);
        }
    }

    if !rem.is_empty() {
        // SAFETY: `hp_ref[0]` is 16 bytes (`[u64; 2]`).
        let h1 = unsafe { _mm_loadu_si128(hp_ref[0].as_ptr().cast::<__m128i>()) };
        let hx1 = _mm_set_epi64x(0, hp_xor[0] as i64);
        for block in rem {
            // SAFETY: `block` is 16 bytes.
            let b = _mm_xor_si128(
                y,
                _mm_shuffle_epi8(
                    unsafe { _mm_loadu_si128(block.as_ptr().cast::<__m128i>()) },
                    bswap,
                ),
            );
            let lo = _mm_clmulepi64_si128::<0x00>(b, h1);
            let hi = _mm_clmulepi64_si128::<0x11>(b, h1);
            let b_xor = _mm_xor_si128(b, _mm_srli_si128::<8>(b));
            let mid = _mm_clmulepi64_si128::<0x00>(b_xor, hx1);
            y = reduce_reflected(lo, mid, hi, poly);
        }
    }

    let mut pair_out = [0u64; 2];
    // SAFETY: `pair_out` is 16 writable bytes.
    unsafe { _mm_storeu_si128(pair_out.as_mut_ptr().cast::<__m128i>(), y) };
    *acc = (pair_out[1], pair_out[0]);
    pair_out.zeroize();
}

/// Hardware `aarch64` `ARMv8 PMULL` 8-way aggregated GHASH kernel using `vmull_p64`.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "aes")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
unsafe fn __rcore_isa_arm_pmull_ghash_blocks(
    hp_ref: &[[u64; 2]; 8],
    hp_xor: &[u64; 8],
    acc: &mut (u64, u64),
    blocks: &[[u8; 16]],
) {
    use core::arch::aarch64::vmull_p64;

    const POLY_HI: u64 = 0xC200_0000_0000_0000;

    #[target_feature(enable = "aes")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn reduce_pmull(lo: u128, mid_raw: u128, hi: u128) -> (u64, u64) {
        let mid = mid_raw ^ lo ^ hi;
        let lo_f = lo ^ (mid << 64);
        let hi_f = hi ^ (mid >> 64);

        let lo_0 = lo_f as u64;
        let lo_1 = (lo_f >> 64) as u64;
        let t1 = vmull_p64(lo_0, POLY_HI);
        let x1 = ((u128::from(lo_0) << 64) | u128::from(lo_1)) ^ t1;

        let x1_0 = x1 as u64;
        let x1_1 = (x1 >> 64) as u64;
        let t2 = vmull_p64(x1_0, POLY_HI);
        let y = hi_f ^ ((u128::from(x1_0) << 64) | u128::from(x1_1)) ^ t2;
        ((y >> 64) as u64, y as u64)
    }

    let mut y = *acc; // (y_hi, y_lo)

    let (octs, rem) = blocks.as_chunks::<8>();
    for oct in octs {
        let p0 = bytes_to_pair(&oct[0]);
        let b0_hi = p0.0 ^ y.0;
        let b0_lo = p0.1 ^ y.1;
        let mut lo = vmull_p64(b0_lo, hp_ref[7][0]);
        let mut hi = vmull_p64(b0_hi, hp_ref[7][1]);
        let mut mid = vmull_p64(b0_lo ^ b0_hi, hp_xor[7]);

        for k in 1..8 {
            let pk = bytes_to_pair(&oct[k]);
            let hk = &hp_ref[7 - k];
            lo ^= vmull_p64(pk.1, hk[0]);
            hi ^= vmull_p64(pk.0, hk[1]);
            mid ^= vmull_p64(pk.1 ^ pk.0, hp_xor[7 - k]);
        }
        y = reduce_pmull(lo, mid, hi);
    }

    for block in rem {
        let p = bytes_to_pair(block);
        let b_hi = p.0 ^ y.0;
        let b_lo = p.1 ^ y.1;
        let lo = vmull_p64(b_lo, hp_ref[0][0]);
        let hi = vmull_p64(b_hi, hp_ref[0][1]);
        let mid = vmull_p64(b_lo ^ b_hi, hp_xor[0]);
        y = reduce_pmull(lo, mid, hi);
    }

    *acc = y;
}

/// Block-oriented NIST SP 800-38D GHASH authenticator with precomputed reflected `H` powers.
///
/// Note: [`Self::update_padded`] zero-pads its slice argument to a 16-byte boundary immediately
/// (as NIST SP 800-38D requires between AAD and ciphertext); for unpadded streaming across
/// multiple chunks, feed full 16-byte blocks via [`Self::update_blocks`] and only pass the final
/// tail to [`Self::update_padded`].
#[derive(Clone)]
pub struct Ghash {
    h: (u64, u64),
    hp_ref: [[u64; 2]; 16],
    hp_xor: [u64; 16],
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
        self.hp_ref.zeroize();
        self.hp_xor.zeroize();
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
    /// Initializes GHASH from the 16-byte hash subkey `H = E_K(0^128)` using detected CPU features.
    #[must_use]
    #[inline]
    pub fn new(h_bytes: &[u8; 16]) -> Self {
        Self::with_features(h_bytes, CpuFeatures::cached())
    }

    /// Initializes GHASH from `h_bytes` with an explicit [`CpuFeatures`] mask.
    #[must_use]
    pub fn with_features(h_bytes: &[u8; 16], features: CpuFeatures) -> Self {
        let features = features.intersection(CpuFeatures::cached());
        let h1 = bytes_to_pair(h_bytes);
        let h2 = gf128_mul_portable(h1, h1);
        let h3 = gf128_mul_portable(h2, h1);
        let h4 = gf128_mul_portable(h2, h2);
        let h5 = gf128_mul_portable(h4, h1);
        let h6 = gf128_mul_portable(h4, h2);
        let h7 = gf128_mul_portable(h4, h3);
        let h8 = gf128_mul_portable(h4, h4);
        let mut pairs = [(0u64, 0u64); 16];
        pairs[..8].copy_from_slice(&[h1, h2, h3, h4, h5, h6, h7, h8]);

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        let count = if features.contains(AVX512_VPCLMUL) {
            let h9 = gf128_mul_portable(h8, h1);
            let h10 = gf128_mul_portable(h8, h2);
            let h11 = gf128_mul_portable(h8, h3);
            let h12 = gf128_mul_portable(h8, h4);
            let h13 = gf128_mul_portable(h8, h5);
            let h14 = gf128_mul_portable(h8, h6);
            let h15 = gf128_mul_portable(h8, h7);
            let h16 = gf128_mul_portable(h8, h8);
            pairs[8..16].copy_from_slice(&[h9, h10, h11, h12, h13, h14, h15, h16]);
            16usize
        } else {
            8usize
        };
        #[cfg(not(all(not(miri), target_arch = "x86_64")))]
        let count = 8usize;

        let mut hp_ref = [[0u64; 2]; 16];
        let mut hp_xor = [0u64; 16];
        let mut i = 0usize;
        while i < count {
            if let (Some(r_slot), Some(x_slot), Some(&p)) =
                (hp_ref.get_mut(i), hp_xor.get_mut(i), pairs.get(i))
            {
                let (rp, xp) = reflect_shift1_pair(p);
                *r_slot = rp;
                *x_slot = xp;
            }
            i += 1;
        }
        for p in &mut pairs {
            p.0.zeroize();
            p.1.zeroize();
        }
        Self {
            h: h1,
            hp_ref,
            hp_xor,
            acc: (0, 0),
            features,
        }
    }

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    #[inline]
    pub(crate) const fn hp_ref(&self) -> &[[u64; 2]; 16] {
        &self.hp_ref
    }

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    #[inline]
    pub(crate) const fn hp_xor(&self) -> &[u64; 16] {
        &self.hp_xor
    }

    #[inline]
    fn hp8(&self) -> (&[[u64; 2]; 8], &[u64; 8]) {
        let r = self.hp_ref.first_chunk::<8>().unwrap_or(&[[0; 2]; 8]);
        let x = self.hp_xor.first_chunk::<8>().unwrap_or(&[0; 8]);
        (r, x)
    }

    /// Resets the running GHASH accumulator to zero while keeping precomputed `H` powers.
    #[inline]
    pub const fn reset(&mut self) {
        self.acc = (0, 0);
    }

    #[inline]
    pub(crate) fn absorb_blocks_into(&self, acc: &mut (u64, u64), blocks: &[[u8; 16]]) {
        if blocks.is_empty() {
            return;
        }
        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if blocks.len() >= 16 && self.features.contains(AVX512_VPCLMUL) {
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_avx512_vpclmul_ghash_blocks(&self.hp_ref, &self.hp_xor, acc, blocks);
            }
            return;
        }

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if blocks.len() >= 8
            && self
                .features
                .contains(CpuFeatures::X86_VPCLMULQDQ.union(CpuFeatures::X86_AVX2))
        {
            let (hp8, hx8) = self.hp8();
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_vpclmul_ghash_blocks(hp8, hx8, acc, blocks);
            }
            return;
        }

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if self
            .features
            .contains(CpuFeatures::X86_PCLMULQDQ.union(CpuFeatures::X86_SSSE3))
        {
            let (hp8, hx8) = self.hp8();
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_pclmul_ghash_blocks(hp8, hx8, acc, blocks);
            }
            return;
        }

        #[cfg(all(not(miri), target_arch = "aarch64"))]
        if self.features.contains(CpuFeatures::ARM_PMULL) {
            let (hp8, hx8) = self.hp8();
            // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
            #[allow(unsafe_code)]
            unsafe {
                __rcore_isa_arm_pmull_ghash_blocks(hp8, hx8, acc, blocks);
            }
            return;
        }

        let _ = (self.hp8(), self.features);
        for block in blocks {
            let b = bytes_to_pair(block);
            *acc = gf128_mul_portable((acc.0 ^ b.0, acc.1 ^ b.1), self.h);
        }
    }

    #[inline]
    pub(crate) fn absorb_padded_into(&self, acc: &mut (u64, u64), data: &[u8]) {
        let (blocks, rem) = data.as_chunks::<16>();
        if !blocks.is_empty() {
            self.absorb_blocks_into(acc, blocks);
        }
        if !rem.is_empty() {
            let mut last = [0u8; 16];
            if let Some(dst) = last.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.absorb_blocks_into(acc, core::slice::from_ref(&last));
            last.zeroize();
        }
    }

    /// Computes `J0 = GHASH_H(IV || 0^(s+64) || [len(IV)_bits]_64)` without cloning `self`.
    #[must_use]
    pub(crate) fn hash_gcm_iv(&self, nonce: &[u8]) -> [u8; 16] {
        let mut acc = (0u64, 0u64);
        self.absorb_padded_into(&mut acc, nonce);
        let mut len_block = [0u8; 16];
        let bits = (nonce.len() as u64).wrapping_mul(8);
        len_block[8..16].copy_from_slice(&bits.to_be_bytes());
        self.absorb_blocks_into(&mut acc, core::slice::from_ref(&len_block));
        let out = pair_to_bytes(acc);
        acc.0.zeroize();
        acc.1.zeroize();
        out
    }

    /// Computes `GHASH_H(A || 0^v || C || 0^u || [len(A)_bits]_64 || [len(C)_bits]_64)` without cloning `self`.
    #[must_use]
    pub(crate) fn hash_gcm_aead(&self, aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut acc = (0u64, 0u64);
        self.absorb_padded_into(&mut acc, aad);
        self.absorb_padded_into(&mut acc, ct);
        self.finalize_gcm_lengths(acc, aad.len(), ct.len())
    }

    #[must_use]
    #[inline]
    pub(crate) fn finalize_gcm_lengths(
        &self,
        mut acc: (u64, u64),
        aad_len: usize,
        ct_len: usize,
    ) -> [u8; 16] {
        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&((aad_len as u64).wrapping_mul(8)).to_be_bytes());
        len_block[8..16].copy_from_slice(&((ct_len as u64).wrapping_mul(8)).to_be_bytes());
        self.absorb_blocks_into(&mut acc, core::slice::from_ref(&len_block));
        let out = pair_to_bytes(acc);
        acc.0.zeroize();
        acc.1.zeroize();
        out
    }

    /// Feeds full 16-byte blocks into the GHASH state.
    pub fn update_blocks(&mut self, blocks: &[[u8; 16]]) {
        let mut acc = self.acc;
        self.absorb_blocks_into(&mut acc, blocks);
        self.acc = acc;
    }

    /// Feeds `data` zero-padded to a 16-byte boundary per NIST SP 800-38D.
    pub fn update_padded(&mut self, data: &[u8]) {
        let mut acc = self.acc;
        self.absorb_padded_into(&mut acc, data);
        self.acc = acc;
    }

    /// Finalizes and returns the 16-byte GHASH output.
    #[must_use]
    #[inline]
    pub fn finalize(&self) -> [u8; 16] {
        pair_to_bytes(self.acc)
    }
}
