//! AVX2 SIMD NTT, Inverse-NTT, and pointwise polynomial kernels for ML-KEM (16-wide `i16`)
//! and ML-DSA (8-wide `i32`).
//!
//! All functions emitting AVX2 instructions are isolated inside `.rcore_isa` and dispatched at
//! runtime via `CpuFeatures`, keeping `mlkem.rs` and `mldsa.rs` 100% `#[forbid(unsafe_code)]`.

#![allow(clippy::missing_const_for_fn)]

use rcore_sys::CpuFeatures;

/// Attempts AVX2 8-wide forward NTT for ML-DSA (`q = 8_380_417`), returning `true` if executed.
#[inline]
pub(crate) fn try_mldsa_ntt_with_features(
    coeffs: &mut [i32; 256],
    zetas_mont: &[i32; 256],
    features: CpuFeatures,
) -> bool {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.intersection(CpuFeatures::cached()).has_x86_avx2() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying AVX2.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_mldsa_ntt(coeffs, zetas_mont);
        }
        return true;
    }
    let _ = (coeffs, zetas_mont, features);
    false
}

/// Attempts AVX2 8-wide inverse NTT for ML-DSA (`q = 8_380_417`), returning `true` if executed.
#[inline]
pub(crate) fn try_mldsa_inv_ntt_with_features(
    coeffs: &mut [i32; 256],
    neg_zetas_mont: &[i32; 256],
    features: CpuFeatures,
) -> bool {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.intersection(CpuFeatures::cached()).has_x86_avx2() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying AVX2.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_mldsa_inv_ntt(coeffs, neg_zetas_mont);
        }
        return true;
    }
    let _ = (coeffs, neg_zetas_mont, features);
    false
}

/// Attempts AVX2 8-wide pointwise NTT multiply `(lhs * rhs) mod Q` for ML-DSA.
#[inline]
pub(crate) fn try_mldsa_mul_ntt_with_features(
    lhs: &[i32; 256],
    rhs: &[i32; 256],
    out: &mut [i32; 256],
    features: CpuFeatures,
) -> bool {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.intersection(CpuFeatures::cached()).has_x86_avx2() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying AVX2.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_mldsa_mul_ntt(lhs, rhs, out);
        }
        return true;
    }
    let _ = (lhs, rhs, out, features);
    false
}

/// Attempts AVX2 8-wide NTT row dot product `sum_j (a_row[j] * b_vec[j]) mod Q` for ML-DSA.
#[inline]
pub(crate) fn try_mldsa_row_dot_with_features(
    a_row: &[crate::mldsa::Poly],
    b_vec: &[crate::mldsa::Poly],
    out: &mut [i32; 256],
    features: CpuFeatures,
) -> bool {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.intersection(CpuFeatures::cached()).has_x86_avx2() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying AVX2.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_mldsa_row_dot(a_row, b_vec, out);
        }
        return true;
    }
    let _ = (a_row, b_vec, out, features);
    false
}

/// Attempts AVX2 16-wide forward NTT for ML-KEM (`q = 3329`), returning `true` if executed.
#[inline]
pub(crate) fn try_mlkem_ntt_with_features(
    coeffs: &mut [i16; 256],
    zetas_mont: &[i16; 128],
    features: CpuFeatures,
) -> bool {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.intersection(CpuFeatures::cached()).has_x86_avx2() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying AVX2.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_mlkem_ntt(coeffs, zetas_mont);
        }
        return true;
    }
    let _ = (coeffs, zetas_mont, features);
    false
}

/// Attempts AVX2 16-wide inverse NTT for ML-KEM (`q = 3329`), returning `true` if executed.
#[inline]
pub(crate) fn try_mlkem_inv_ntt_with_features(
    coeffs: &mut [i16; 256],
    zetas_mont: &[i16; 128],
    features: CpuFeatures,
) -> bool {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.intersection(CpuFeatures::cached()).has_x86_avx2() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying AVX2.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_mlkem_inv_ntt(coeffs, zetas_mont);
        }
        return true;
    }
    let _ = (coeffs, zetas_mont, features);
    false
}

// =============================================================================
// x86_64 AVX2 Kernels (`.rcore_isa`)
// =============================================================================

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code)]
fn __rcore_isa_avx2_mldsa_mont_mul8(
    a: core::arch::x86_64::__m256i,
    z: core::arch::x86_64::__m256i,
    q_vec: core::arch::x86_64::__m256i,
    qinv_vec: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::{
        _mm256_blend_epi32, _mm256_mul_epi32, _mm256_srli_epi64, _mm256_sub_epi64,
    };
    let p_even = _mm256_mul_epi32(a, z);
    let t_even = _mm256_mul_epi32(p_even, qinv_vec);
    let r_even = _mm256_sub_epi64(p_even, _mm256_mul_epi32(t_even, q_vec));

    let a_odd = _mm256_srli_epi64::<32>(a);
    let z_odd = _mm256_srli_epi64::<32>(z);
    let p_odd = _mm256_mul_epi32(a_odd, z_odd);
    let t_odd = _mm256_mul_epi32(p_odd, qinv_vec);
    let r_odd = _mm256_sub_epi64(p_odd, _mm256_mul_epi32(t_odd, q_vec));

    _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(r_even), r_odd)
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code)]
fn __rcore_isa_avx2_mldsa_mod_pos8(
    v: core::arch::x86_64::__m256i,
    q_vec: core::arch::x86_64::__m256i,
    half_23: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::{
        _mm256_add_epi32, _mm256_and_si256, _mm256_mullo_epi32, _mm256_srai_epi32, _mm256_sub_epi32,
    };
    // reduce32: t = (v + 2^22) >> 23; r = v - t * Q
    let t = _mm256_srai_epi32::<23>(_mm256_add_epi32(v, half_23));
    let r = _mm256_sub_epi32(v, _mm256_mullo_epi32(t, q_vec));
    // caddq: r + ((r >> 31) & Q)
    let r = _mm256_add_epi32(r, _mm256_and_si256(_mm256_srai_epi32::<31>(r), q_vec));
    // cond_sub_q: d = r - Q; d + ((d >> 31) & Q)
    let d = _mm256_sub_epi32(r, q_vec);
    _mm256_add_epi32(d, _mm256_and_si256(_mm256_srai_epi32::<31>(d), q_vec))
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment, clippy::indexing_slicing)]
fn __rcore_isa_avx2_load_i32x8(coeffs: &[i32; 256], idx: usize) -> core::arch::x86_64::__m256i {
    let ptr = coeffs[idx..idx + 8]
        .as_ptr()
        .cast::<core::arch::x86_64::__m256i>();
    // SAFETY: `idx + 8 <= 256` and `_mm256_loadu_si256` permits unaligned loads.
    unsafe { core::arch::x86_64::_mm256_loadu_si256(ptr) }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment, clippy::indexing_slicing)]
fn __rcore_isa_avx2_store_i32x8(
    coeffs: &mut [i32; 256],
    idx: usize,
    v: core::arch::x86_64::__m256i,
) {
    let ptr = coeffs[idx..idx + 8]
        .as_mut_ptr()
        .cast::<core::arch::x86_64::__m256i>();
    // SAFETY: `idx + 8 <= 256` and `_mm256_storeu_si256` permits unaligned stores.
    unsafe { core::arch::x86_64::_mm256_storeu_si256(ptr, v) }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code)]
fn __rcore_isa_avx2_mldsa_canon_mont8(
    r: core::arch::x86_64::__m256i,
    q_vec: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::{
        _mm256_add_epi32, _mm256_and_si256, _mm256_srai_epi32, _mm256_sub_epi32,
    };
    let pos = _mm256_add_epi32(r, _mm256_and_si256(_mm256_srai_epi32::<31>(r), q_vec));
    let diff = _mm256_sub_epi32(pos, q_vec);
    _mm256_add_epi32(diff, _mm256_and_si256(_mm256_srai_epi32::<31>(diff), q_vec))
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code)]
unsafe fn __rcore_isa_avx2_mldsa_mul_ntt(lhs: &[i32; 256], rhs: &[i32; 256], out: &mut [i32; 256]) {
    use core::arch::x86_64::_mm256_set1_epi32;
    let q_vec = _mm256_set1_epi32(8_380_417);
    let qinv_vec = _mm256_set1_epi32(58_728_449);
    let r2_vec = _mm256_set1_epi32(2_365_951);

    let mut idx = 0usize;
    while idx < 256 {
        let a = __rcore_isa_avx2_load_i32x8(lhs, idx);
        let b = __rcore_isa_avx2_load_i32x8(rhs, idx);
        let prod = __rcore_isa_avx2_mldsa_mont_mul8(a, b, q_vec, qinv_vec);
        let red = __rcore_isa_avx2_mldsa_mont_mul8(prod, r2_vec, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i32x8(out, idx, __rcore_isa_avx2_mldsa_canon_mont8(red, q_vec));
        idx += 8;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing)]
unsafe fn __rcore_isa_avx2_mldsa_row_dot(
    a_row: &[crate::mldsa::Poly],
    b_vec: &[crate::mldsa::Poly],
    out: &mut [i32; 256],
) {
    use core::arch::x86_64::{
        _mm256_add_epi64, _mm256_blend_epi32, _mm256_mul_epi32, _mm256_set1_epi32,
        _mm256_setzero_si256, _mm256_srli_epi64, _mm256_sub_epi64,
    };
    let q_vec = _mm256_set1_epi32(8_380_417);
    let qinv_vec = _mm256_set1_epi32(58_728_449);
    let r2_vec = _mm256_set1_epi32(2_365_951);
    let cols = a_row.len().min(b_vec.len());

    let mut idx = 0usize;
    while idx < 256 {
        let mut sum_even = _mm256_setzero_si256();
        let mut sum_odd = _mm256_setzero_si256();
        for j in 0..cols {
            let a = __rcore_isa_avx2_load_i32x8(&a_row[j].0, idx);
            let b = __rcore_isa_avx2_load_i32x8(&b_vec[j].0, idx);
            sum_even = _mm256_add_epi64(sum_even, _mm256_mul_epi32(a, b));
            let a_odd = _mm256_srli_epi64::<32>(a);
            let b_odd = _mm256_srli_epi64::<32>(b);
            sum_odd = _mm256_add_epi64(sum_odd, _mm256_mul_epi32(a_odd, b_odd));
        }
        let t_even = _mm256_mul_epi32(sum_even, qinv_vec);
        let r_even = _mm256_sub_epi64(sum_even, _mm256_mul_epi32(t_even, q_vec));
        let t_odd = _mm256_mul_epi32(sum_odd, qinv_vec);
        let r_odd = _mm256_sub_epi64(sum_odd, _mm256_mul_epi32(t_odd, q_vec));
        let t = _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(r_even), r_odd);
        let red = __rcore_isa_avx2_mldsa_mont_mul8(t, r2_vec, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i32x8(out, idx, __rcore_isa_avx2_mldsa_canon_mont8(red, q_vec));
        idx += 8;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __rcore_isa_avx2_mldsa_ntt(coeffs: &mut [i32; 256], zetas_mont: &[i32; 256]) {
    use core::arch::x86_64::{
        _mm256_add_epi32, _mm256_castps_si256, _mm256_castsi256_ps, _mm256_permute2x128_si256,
        _mm256_set_epi32, _mm256_set1_epi32, _mm256_shuffle_ps, _mm256_sub_epi32,
        _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
    };

    const Q: i32 = 8_380_417;
    const QINV: i32 = 58_728_449;
    let q_vec = _mm256_set1_epi32(Q);
    let qinv_vec = _mm256_set1_epi32(QINV);
    let half_23 = _mm256_set1_epi32(1 << 22);

    let mut m = 0usize;
    // Stages `len = 128, 64, 32, 16, 8`: straight contiguous 8-wide butterflies.
    let mut len = 128usize;
    while len >= 8 {
        let mut start = 0usize;
        while start < 256 {
            m += 1;
            let zv = _mm256_set1_epi32(zetas_mont[m]);
            let mut j = start;
            while j < start + len {
                let a = __rcore_isa_avx2_load_i32x8(coeffs, j);
                let b = __rcore_isa_avx2_load_i32x8(coeffs, j + len);
                let t = __rcore_isa_avx2_mldsa_mont_mul8(b, zv, q_vec, qinv_vec);
                __rcore_isa_avx2_store_i32x8(coeffs, j, _mm256_add_epi32(a, t));
                __rcore_isa_avx2_store_i32x8(coeffs, j + len, _mm256_sub_epi32(a, t));
                j += 8;
            }
            start += 2 * len;
        }
        len >>= 1;
    }

    // Stage `len = 4`: 16 coefficients (2 groups of 8) per iteration.
    let mut start = 0usize;
    while start < 256 {
        let z0 = zetas_mont[m + 1];
        let z1 = zetas_mont[m + 2];
        m += 2;
        let v0 = __rcore_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_permute2x128_si256::<0x20>(v0, v1);
        let hi = _mm256_permute2x128_si256::<0x31>(v0, v1);
        let zv = _mm256_set_epi32(z1, z1, z1, z1, z0, z0, z0, z0);
        let t = __rcore_isa_avx2_mldsa_mont_mul8(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi32(lo, t);
        let hi2 = _mm256_sub_epi32(lo, t);
        __rcore_isa_avx2_store_i32x8(coeffs, start, _mm256_permute2x128_si256::<0x20>(lo2, hi2));
        __rcore_isa_avx2_store_i32x8(
            coeffs,
            start + 8,
            _mm256_permute2x128_si256::<0x31>(lo2, hi2),
        );
        start += 16;
    }

    // Stage `len = 2`: 16 coefficients (4 groups of 4) per iteration.
    start = 0;
    while start < 256 {
        let z0 = zetas_mont[m + 1];
        let z1 = zetas_mont[m + 2];
        let z2 = zetas_mont[m + 3];
        let z3 = zetas_mont[m + 4];
        m += 4;
        let v0 = __rcore_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_unpacklo_epi64(v0, v1);
        let hi = _mm256_unpackhi_epi64(v0, v1);
        let zv = _mm256_set_epi32(z3, z3, z1, z1, z2, z2, z0, z0);
        let t = __rcore_isa_avx2_mldsa_mont_mul8(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi32(lo, t);
        let hi2 = _mm256_sub_epi32(lo, t);
        __rcore_isa_avx2_store_i32x8(coeffs, start, _mm256_unpacklo_epi64(lo2, hi2));
        __rcore_isa_avx2_store_i32x8(coeffs, start + 8, _mm256_unpackhi_epi64(lo2, hi2));
        start += 16;
    }

    // Stage `len = 1` + final canonical `[0, Q)` reduction.
    start = 0;
    while start < 256 {
        let z0 = zetas_mont[m + 1];
        let z1 = zetas_mont[m + 2];
        let z2 = zetas_mont[m + 3];
        let z3 = zetas_mont[m + 4];
        let z4 = zetas_mont[m + 5];
        let z5 = zetas_mont[m + 6];
        let z6 = zetas_mont[m + 7];
        let z7 = zetas_mont[m + 8];
        m += 8;
        let v0 = __rcore_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_castps_si256(_mm256_shuffle_ps::<0x88>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));
        let hi = _mm256_castps_si256(_mm256_shuffle_ps::<0xDD>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));
        let zv = _mm256_set_epi32(z7, z6, z3, z2, z5, z4, z1, z0);
        let t = __rcore_isa_avx2_mldsa_mont_mul8(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi32(lo, t);
        let hi2 = _mm256_sub_epi32(lo, t);
        let out0 = __rcore_isa_avx2_mldsa_mod_pos8(_mm256_unpacklo_epi32(lo2, hi2), q_vec, half_23);
        let out1 = __rcore_isa_avx2_mldsa_mod_pos8(_mm256_unpackhi_epi32(lo2, hi2), q_vec, half_23);
        __rcore_isa_avx2_store_i32x8(coeffs, start, out0);
        __rcore_isa_avx2_store_i32x8(coeffs, start + 8, out1);
        start += 16;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __rcore_isa_avx2_mldsa_inv_ntt(coeffs: &mut [i32; 256], neg_zetas_mont: &[i32; 256]) {
    use core::arch::x86_64::{
        _mm256_add_epi32, _mm256_castps_si256, _mm256_castsi256_ps, _mm256_mullo_epi32,
        _mm256_permute2x128_si256, _mm256_set_epi32, _mm256_set1_epi32, _mm256_shuffle_ps,
        _mm256_srai_epi32, _mm256_sub_epi32, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
        _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
    };

    const Q: i32 = 8_380_417;
    const QINV: i32 = 58_728_449;
    const INV_N_MONT: i32 = 16_382;
    let q_vec = _mm256_set1_epi32(Q);
    let qinv_vec = _mm256_set1_epi32(QINV);
    let half_23 = _mm256_set1_epi32(1 << 22);
    let inv_n_vec = _mm256_set1_epi32(INV_N_MONT);

    let mut m = 256usize;

    // Stage `len = 1`
    let mut start = 0usize;
    while start < 256 {
        let z0 = neg_zetas_mont[m - 1];
        let z1 = neg_zetas_mont[m - 2];
        let z2 = neg_zetas_mont[m - 3];
        let z3 = neg_zetas_mont[m - 4];
        let z4 = neg_zetas_mont[m - 5];
        let z5 = neg_zetas_mont[m - 6];
        let z6 = neg_zetas_mont[m - 7];
        let z7 = neg_zetas_mont[m - 8];
        m -= 8;
        let v0 = __rcore_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_castps_si256(_mm256_shuffle_ps::<0x88>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));
        let hi = _mm256_castps_si256(_mm256_shuffle_ps::<0xDD>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));
        let zv = _mm256_set_epi32(z7, z6, z3, z2, z5, z4, z1, z0);
        let lo2 = _mm256_add_epi32(lo, hi);
        let hi2 = __rcore_isa_avx2_mldsa_mont_mul8(_mm256_sub_epi32(lo, hi), zv, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i32x8(coeffs, start, _mm256_unpacklo_epi32(lo2, hi2));
        __rcore_isa_avx2_store_i32x8(coeffs, start + 8, _mm256_unpackhi_epi32(lo2, hi2));
        start += 16;
    }

    // Stage `len = 2`
    start = 0;
    while start < 256 {
        let z0 = neg_zetas_mont[m - 1];
        let z1 = neg_zetas_mont[m - 2];
        let z2 = neg_zetas_mont[m - 3];
        let z3 = neg_zetas_mont[m - 4];
        m -= 4;
        let v0 = __rcore_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_unpacklo_epi64(v0, v1);
        let hi = _mm256_unpackhi_epi64(v0, v1);
        let zv = _mm256_set_epi32(z3, z3, z1, z1, z2, z2, z0, z0);
        let lo2 = _mm256_add_epi32(lo, hi);
        let hi2 = __rcore_isa_avx2_mldsa_mont_mul8(_mm256_sub_epi32(lo, hi), zv, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i32x8(coeffs, start, _mm256_unpacklo_epi64(lo2, hi2));
        __rcore_isa_avx2_store_i32x8(coeffs, start + 8, _mm256_unpackhi_epi64(lo2, hi2));
        start += 16;
    }

    // Stage `len = 4`
    start = 0;
    while start < 256 {
        let z0 = neg_zetas_mont[m - 1];
        let z1 = neg_zetas_mont[m - 2];
        m -= 2;
        let v0 = __rcore_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_permute2x128_si256::<0x20>(v0, v1);
        let hi = _mm256_permute2x128_si256::<0x31>(v0, v1);
        let zv = _mm256_set_epi32(z1, z1, z1, z1, z0, z0, z0, z0);
        let lo2 = _mm256_add_epi32(lo, hi);
        let hi2 = __rcore_isa_avx2_mldsa_mont_mul8(_mm256_sub_epi32(lo, hi), zv, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i32x8(coeffs, start, _mm256_permute2x128_si256::<0x20>(lo2, hi2));
        __rcore_isa_avx2_store_i32x8(
            coeffs,
            start + 8,
            _mm256_permute2x128_si256::<0x31>(lo2, hi2),
        );
        start += 16;
    }

    // Stages `len = 8, 16, 32, 64, 128`
    let mut len = 8usize;
    while len <= 128 {
        let mut s = 0usize;
        while s < 256 {
            m -= 1;
            let zv = _mm256_set1_epi32(neg_zetas_mont[m]);
            let mut j = s;
            while j < s + len {
                let a = __rcore_isa_avx2_load_i32x8(coeffs, j);
                let b = __rcore_isa_avx2_load_i32x8(coeffs, j + len);
                let sum = _mm256_add_epi32(a, b);
                let diff =
                    __rcore_isa_avx2_mldsa_mont_mul8(_mm256_sub_epi32(a, b), zv, q_vec, qinv_vec);
                if len == 16 {
                    let ts = _mm256_srai_epi32::<23>(_mm256_add_epi32(sum, half_23));
                    __rcore_isa_avx2_store_i32x8(
                        coeffs,
                        j,
                        _mm256_sub_epi32(sum, _mm256_mullo_epi32(ts, q_vec)),
                    );
                } else {
                    __rcore_isa_avx2_store_i32x8(coeffs, j, sum);
                }
                __rcore_isa_avx2_store_i32x8(coeffs, j + len, diff);
                j += 8;
            }
            s += 2 * len;
        }
        len <<= 1;
    }

    // Final scale by `256^-1` and canonical `[0, Q)` reduction.
    let mut j = 0usize;
    while j < 256 {
        let v = __rcore_isa_avx2_load_i32x8(coeffs, j);
        let scaled = __rcore_isa_avx2_mldsa_mont_mul8(v, inv_n_vec, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i32x8(
            coeffs,
            j,
            __rcore_isa_avx2_mldsa_mod_pos8(scaled, q_vec, half_23),
        );
        j += 8;
    }
}

// =============================================================================
// ML-KEM 16-Wide AVX2 Montgomery NTT / Inverse-NTT (`q = 3329`, `qinv = -3327`)
// =============================================================================

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code)]
fn __rcore_isa_avx2_mlkem_mont_mul16(
    a: core::arch::x86_64::__m256i,
    z_mont: core::arch::x86_64::__m256i,
    q_vec: core::arch::x86_64::__m256i,
    qinv_vec: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::{_mm256_mulhi_epi16, _mm256_mullo_epi16, _mm256_sub_epi16};
    let lo = _mm256_mullo_epi16(a, z_mont);
    let hi = _mm256_mulhi_epi16(a, z_mont);
    let t = _mm256_mullo_epi16(lo, qinv_vec);
    let th = _mm256_mulhi_epi16(t, q_vec);
    _mm256_sub_epi16(hi, th)
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code)]
fn __rcore_isa_avx2_mlkem_barrett16(
    v: core::arch::x86_64::__m256i,
    q_vec: core::arch::x86_64::__m256i,
    barrett_v: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::{
        _mm256_add_epi16, _mm256_mulhi_epi16, _mm256_mullo_epi16, _mm256_set1_epi16,
        _mm256_srai_epi16, _mm256_sub_epi16,
    };
    // `t = (v * 20159 + 2^25) >> 26` using signed 16-bit mulhi (`>> 16`) + `>> 10`.
    let t = _mm256_mulhi_epi16(v, barrett_v);
    let t = _mm256_srai_epi16::<10>(_mm256_add_epi16(t, _mm256_set1_epi16(512)));
    _mm256_sub_epi16(v, _mm256_mullo_epi16(t, q_vec))
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code)]
fn __rcore_isa_avx2_mlkem_to_canon16(
    v: core::arch::x86_64::__m256i,
    q_vec: core::arch::x86_64::__m256i,
    barrett_v: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::{
        _mm256_add_epi16, _mm256_and_si256, _mm256_srai_epi16, _mm256_sub_epi16,
    };
    let r = __rcore_isa_avx2_mlkem_barrett16(v, q_vec, barrett_v);
    let r = _mm256_add_epi16(r, _mm256_and_si256(_mm256_srai_epi16::<15>(r), q_vec));
    let d = _mm256_sub_epi16(r, q_vec);
    _mm256_add_epi16(d, _mm256_and_si256(_mm256_srai_epi16::<15>(d), q_vec))
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment, clippy::indexing_slicing)]
fn __rcore_isa_avx2_load_i16x16(coeffs: &[i16; 256], idx: usize) -> core::arch::x86_64::__m256i {
    let ptr = coeffs[idx..idx + 16]
        .as_ptr()
        .cast::<core::arch::x86_64::__m256i>();
    // SAFETY: `idx + 16 <= 256` and `_mm256_loadu_si256` permits unaligned loads.
    unsafe { core::arch::x86_64::_mm256_loadu_si256(ptr) }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment, clippy::indexing_slicing)]
fn __rcore_isa_avx2_store_i16x16(
    coeffs: &mut [i16; 256],
    idx: usize,
    v: core::arch::x86_64::__m256i,
) {
    let ptr = coeffs[idx..idx + 16]
        .as_mut_ptr()
        .cast::<core::arch::x86_64::__m256i>();
    // SAFETY: `idx + 16 <= 256` and `_mm256_storeu_si256` permits unaligned stores.
    unsafe { core::arch::x86_64::_mm256_storeu_si256(ptr, v) }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __rcore_isa_avx2_mlkem_ntt(coeffs: &mut [i16; 256], zetas_mont: &[i16; 128]) {
    use core::arch::x86_64::{
        _mm256_add_epi16, _mm256_castps_si256, _mm256_castsi256_ps, _mm256_permute2x128_si256,
        _mm256_set_epi16, _mm256_set1_epi16, _mm256_shuffle_ps, _mm256_sub_epi16,
        _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
    };

    const Q: i16 = 3329;
    const QINV: i16 = -3327;
    let q_vec = _mm256_set1_epi16(Q);
    let qinv_vec = _mm256_set1_epi16(QINV);
    let barrett_v = _mm256_set1_epi16(20_159);

    let mut m = 1usize;
    // Stages `len = 128, 64, 32, 16`: straight contiguous 16-wide butterflies.
    let mut len = 128usize;
    while len >= 16 {
        let mut start = 0usize;
        while start < 256 {
            let zv = _mm256_set1_epi16(zetas_mont[m]);
            m += 1;
            let mut j = start;
            while j < start + len {
                let a = __rcore_isa_avx2_load_i16x16(coeffs, j);
                let b = __rcore_isa_avx2_load_i16x16(coeffs, j + len);
                let t = __rcore_isa_avx2_mlkem_mont_mul16(b, zv, q_vec, qinv_vec);
                __rcore_isa_avx2_store_i16x16(coeffs, j, _mm256_add_epi16(a, t));
                __rcore_isa_avx2_store_i16x16(coeffs, j + len, _mm256_sub_epi16(a, t));
                j += 16;
            }
            start += 2 * len;
        }
        len >>= 1;
    }

    // Stage `len = 8`: 32 coefficients (2 groups of 16) per iteration.
    let mut start = 0usize;
    while start < 256 {
        let z0 = zetas_mont[m];
        let z1 = zetas_mont[m + 1];
        m += 2;
        let v0 = __rcore_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_permute2x128_si256::<0x20>(v0, v1);
        let hi = _mm256_permute2x128_si256::<0x31>(v0, v1);
        let zv = _mm256_set_epi16(
            z1, z1, z1, z1, z1, z1, z1, z1, z0, z0, z0, z0, z0, z0, z0, z0,
        );
        let t = __rcore_isa_avx2_mlkem_mont_mul16(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi16(lo, t);
        let hi2 = _mm256_sub_epi16(lo, t);
        __rcore_isa_avx2_store_i16x16(coeffs, start, _mm256_permute2x128_si256::<0x20>(lo2, hi2));
        __rcore_isa_avx2_store_i16x16(
            coeffs,
            start + 16,
            _mm256_permute2x128_si256::<0x31>(lo2, hi2),
        );
        start += 32;
    }

    // Stage `len = 4`: 32 coefficients (4 groups of 8) per iteration.
    start = 0;
    while start < 256 {
        let z0 = zetas_mont[m];
        let z1 = zetas_mont[m + 1];
        let z2 = zetas_mont[m + 2];
        let z3 = zetas_mont[m + 3];
        m += 4;
        let v0 = __rcore_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_unpacklo_epi64(v0, v1);
        let hi = _mm256_unpackhi_epi64(v0, v1);
        let zv = _mm256_set_epi16(
            z3, z3, z3, z3, z1, z1, z1, z1, z2, z2, z2, z2, z0, z0, z0, z0,
        );
        let t = __rcore_isa_avx2_mlkem_mont_mul16(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi16(lo, t);
        let hi2 = _mm256_sub_epi16(lo, t);
        __rcore_isa_avx2_store_i16x16(coeffs, start, _mm256_unpacklo_epi64(lo2, hi2));
        __rcore_isa_avx2_store_i16x16(coeffs, start + 16, _mm256_unpackhi_epi64(lo2, hi2));
        start += 32;
    }

    // Stage `len = 2` + final canonical `[0, Q)` reduction.
    start = 0;
    while start < 256 {
        let z0 = zetas_mont[m];
        let z1 = zetas_mont[m + 1];
        let z2 = zetas_mont[m + 2];
        let z3 = zetas_mont[m + 3];
        let z4 = zetas_mont[m + 4];
        let z5 = zetas_mont[m + 5];
        let z6 = zetas_mont[m + 6];
        let z7 = zetas_mont[m + 7];
        m += 8;
        let v0 = __rcore_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_castps_si256(_mm256_shuffle_ps::<0x88>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));
        let hi = _mm256_castps_si256(_mm256_shuffle_ps::<0xDD>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));
        let zv = _mm256_set_epi16(
            z7, z7, z6, z6, z3, z3, z2, z2, z5, z5, z4, z4, z1, z1, z0, z0,
        );
        let t = __rcore_isa_avx2_mlkem_mont_mul16(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi16(lo, t);
        let hi2 = _mm256_sub_epi16(lo, t);
        let out0 =
            __rcore_isa_avx2_mlkem_to_canon16(_mm256_unpacklo_epi32(lo2, hi2), q_vec, barrett_v);
        let out1 =
            __rcore_isa_avx2_mlkem_to_canon16(_mm256_unpackhi_epi32(lo2, hi2), q_vec, barrett_v);
        __rcore_isa_avx2_store_i16x16(coeffs, start, out0);
        __rcore_isa_avx2_store_i16x16(coeffs, start + 16, out1);
        start += 32;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __rcore_isa_avx2_mlkem_inv_ntt(coeffs: &mut [i16; 256], zetas_mont: &[i16; 128]) {
    use core::arch::x86_64::{
        _mm256_add_epi16, _mm256_castps_si256, _mm256_castsi256_ps, _mm256_permute2x128_si256,
        _mm256_set_epi16, _mm256_set1_epi16, _mm256_shuffle_ps, _mm256_sub_epi16,
        _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
    };

    const Q: i16 = 3329;
    const QINV: i16 = -3327;
    // `(3303 * 2^16) mod 3329 = 512` (since `128^-1 * 2^16 = 2^9 = 512`!).
    const INV_N_MONT: i16 = 512;
    let q_vec = _mm256_set1_epi16(Q);
    let qinv_vec = _mm256_set1_epi16(QINV);
    let barrett_v = _mm256_set1_epi16(20_159);
    let inv_n_vec = _mm256_set1_epi16(INV_N_MONT);

    let mut m = 128usize;

    // Stage `len = 2`
    let mut start = 0usize;
    while start < 256 {
        let z0 = zetas_mont[m - 1];
        let z1 = zetas_mont[m - 2];
        let z2 = zetas_mont[m - 3];
        let z3 = zetas_mont[m - 4];
        let z4 = zetas_mont[m - 5];
        let z5 = zetas_mont[m - 6];
        let z6 = zetas_mont[m - 7];
        let z7 = zetas_mont[m - 8];
        m -= 8;
        let v0 = __rcore_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_castps_si256(_mm256_shuffle_ps::<0x88>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));
        let hi = _mm256_castps_si256(_mm256_shuffle_ps::<0xDD>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));
        let zv = _mm256_set_epi16(
            z7, z7, z6, z6, z3, z3, z2, z2, z5, z5, z4, z4, z1, z1, z0, z0,
        );
        let lo2 = _mm256_add_epi16(lo, hi);
        let hi2 = __rcore_isa_avx2_mlkem_mont_mul16(_mm256_sub_epi16(hi, lo), zv, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i16x16(coeffs, start, _mm256_unpacklo_epi32(lo2, hi2));
        __rcore_isa_avx2_store_i16x16(coeffs, start + 16, _mm256_unpackhi_epi32(lo2, hi2));
        start += 32;
    }

    // Stage `len = 4`
    start = 0;
    while start < 256 {
        let z0 = zetas_mont[m - 1];
        let z1 = zetas_mont[m - 2];
        let z2 = zetas_mont[m - 3];
        let z3 = zetas_mont[m - 4];
        m -= 4;
        let v0 = __rcore_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_unpacklo_epi64(v0, v1);
        let hi = _mm256_unpackhi_epi64(v0, v1);
        let zv = _mm256_set_epi16(
            z3, z3, z3, z3, z1, z1, z1, z1, z2, z2, z2, z2, z0, z0, z0, z0,
        );
        let lo2 = _mm256_add_epi16(lo, hi);
        let hi2 = __rcore_isa_avx2_mlkem_mont_mul16(_mm256_sub_epi16(hi, lo), zv, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i16x16(coeffs, start, _mm256_unpacklo_epi64(lo2, hi2));
        __rcore_isa_avx2_store_i16x16(coeffs, start + 16, _mm256_unpackhi_epi64(lo2, hi2));
        start += 32;
    }

    // Stage `len = 8` (Barrett-reduce `lo2` to prevent i16 overflow in later stages!)
    start = 0;
    while start < 256 {
        let z0 = zetas_mont[m - 1];
        let z1 = zetas_mont[m - 2];
        m -= 2;
        let v0 = __rcore_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __rcore_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_permute2x128_si256::<0x20>(v0, v1);
        let hi = _mm256_permute2x128_si256::<0x31>(v0, v1);
        let zv = _mm256_set_epi16(
            z1, z1, z1, z1, z1, z1, z1, z1, z0, z0, z0, z0, z0, z0, z0, z0,
        );
        let lo2 = __rcore_isa_avx2_mlkem_barrett16(_mm256_add_epi16(lo, hi), q_vec, barrett_v);
        let hi2 = __rcore_isa_avx2_mlkem_mont_mul16(_mm256_sub_epi16(hi, lo), zv, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i16x16(coeffs, start, _mm256_permute2x128_si256::<0x20>(lo2, hi2));
        __rcore_isa_avx2_store_i16x16(
            coeffs,
            start + 16,
            _mm256_permute2x128_si256::<0x31>(lo2, hi2),
        );
        start += 32;
    }

    // Stages `len = 16, 32, 64, 128` (Barrett-reduce `sum` at `len == 32` to stay in `[-4Q, 4Q]`).
    let mut len = 16usize;
    while len <= 128 {
        let mut s = 0usize;
        while s < 256 {
            m -= 1;
            let zv = _mm256_set1_epi16(zetas_mont[m]);
            let mut j = s;
            while j < s + len {
                let a = __rcore_isa_avx2_load_i16x16(coeffs, j);
                let b = __rcore_isa_avx2_load_i16x16(coeffs, j + len);
                let sum = _mm256_add_epi16(a, b);
                let diff =
                    __rcore_isa_avx2_mlkem_mont_mul16(_mm256_sub_epi16(b, a), zv, q_vec, qinv_vec);
                let sum_out = if len == 32 {
                    __rcore_isa_avx2_mlkem_barrett16(sum, q_vec, barrett_v)
                } else {
                    sum
                };
                __rcore_isa_avx2_store_i16x16(coeffs, j, sum_out);
                __rcore_isa_avx2_store_i16x16(coeffs, j + len, diff);
                j += 16;
            }
            s += 2 * len;
        }
        len <<= 1;
    }

    // Final scale by `128^-1` and canonical `[0, Q)` reduction.
    let mut j = 0usize;
    while j < 256 {
        let v = __rcore_isa_avx2_load_i16x16(coeffs, j);
        let scaled = __rcore_isa_avx2_mlkem_mont_mul16(v, inv_n_vec, q_vec, qinv_vec);
        __rcore_isa_avx2_store_i16x16(
            coeffs,
            j,
            __rcore_isa_avx2_mlkem_to_canon16(scaled, q_vec, barrett_v),
        );
        j += 16;
    }
}
