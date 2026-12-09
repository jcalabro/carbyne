//! AVX2 (`x86_64`) and NEON (`aarch64`) SIMD NTT, Inverse-NTT, and pointwise polynomial kernels
//! for ML-KEM (`i16`) and ML-DSA (`i32`).
//!
//! All functions emitting target-specific SIMD instructions are isolated inside `.carbyne_isa` and
//! dispatched at runtime via `CpuFeatures`, keeping `mlkem.rs` and `mldsa.rs` 100% `#[forbid(unsafe_code)]`.

#![allow(clippy::missing_const_for_fn)]

use carbyne_sys::CpuFeatures;

/// Attempts SIMD forward NTT for ML-DSA (`q = 8_380_417`), returning `true` if executed.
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
            __carbyne_isa_avx2_mldsa_ntt(coeffs, zetas_mont);
        }

        return true;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.intersection(CpuFeatures::cached()).has_arm_neon() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying NEON.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_arm_neon_mldsa_ntt(coeffs, zetas_mont);
        }

        return true;
    }

    let _ = (coeffs, zetas_mont, features);
    false
}

/// Attempts SIMD inverse NTT for ML-DSA (`q = 8_380_417`), returning `true` if executed.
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
            __carbyne_isa_avx2_mldsa_inv_ntt(coeffs, neg_zetas_mont);
        }

        return true;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.intersection(CpuFeatures::cached()).has_arm_neon() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying NEON.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_arm_neon_mldsa_inv_ntt(coeffs, neg_zetas_mont);
        }

        return true;
    }

    let _ = (coeffs, neg_zetas_mont, features);
    false
}

/// Attempts SIMD pointwise NTT multiply `(lhs * rhs) mod Q` for ML-DSA.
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
            __carbyne_isa_avx2_mldsa_mul_ntt(lhs, rhs, out);
        }

        return true;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.intersection(CpuFeatures::cached()).has_arm_neon() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying NEON.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_arm_neon_mldsa_mul_ntt(lhs, rhs, out);
        }

        return true;
    }

    let _ = (lhs, rhs, out, features);
    false
}

/// Attempts SIMD NTT row dot product `sum_j (a_row[j] * b_vec[j]) mod Q` for ML-DSA.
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
            __carbyne_isa_avx2_mldsa_row_dot(a_row, b_vec, out);
        }

        return true;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.intersection(CpuFeatures::cached()).has_arm_neon() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying NEON.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_arm_neon_mldsa_row_dot(a_row, b_vec, out);
        }

        return true;
    }

    let _ = (a_row, b_vec, out, features);
    false
}

/// Attempts SIMD forward NTT for ML-KEM (`q = 3329`), returning `true` if executed.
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
            __carbyne_isa_avx2_mlkem_ntt(coeffs, zetas_mont);
        }

        return true;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.intersection(CpuFeatures::cached()).has_arm_neon() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying NEON.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_arm_neon_mlkem_ntt(coeffs, zetas_mont);
        }

        return true;
    }

    let _ = (coeffs, zetas_mont, features);
    false
}

/// Attempts SIMD inverse NTT for ML-KEM (`q = 3329`), returning `true` if executed.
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
            __carbyne_isa_avx2_mlkem_inv_ntt(coeffs, zetas_mont);
        }

        return true;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.intersection(CpuFeatures::cached()).has_arm_neon() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying NEON.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_arm_neon_mlkem_inv_ntt(coeffs, zetas_mont);
        }

        return true;
    }

    let _ = (coeffs, zetas_mont, features);
    false
}

/// Attempts SIMD `MultiplyNTTs(lhs, rhs)` accumulated into `acc` for ML-KEM (`q = 3329`).
#[inline]
pub(crate) fn try_mlkem_mul_ntt_acc_with_features(
    lhs: &[i16; 256],
    rhs: &[i16; 256],
    acc: &mut [i16; 256],
    gammas_mont: &[i16; 128],
    features: CpuFeatures,
) -> bool {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.intersection(CpuFeatures::cached()).has_x86_avx2() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying AVX2.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_avx2_mlkem_mul_ntt_acc(lhs, rhs, acc, gammas_mont);
        }

        return true;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.intersection(CpuFeatures::cached()).has_arm_neon() {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying NEON.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_arm_neon_mlkem_mul_ntt_acc(lhs, rhs, acc, gammas_mont);
        }

        return true;
    }

    let _ = (lhs, rhs, acc, gammas_mont, features);
    false
}

// =============================================================================
// x86_64 AVX2 Kernels (`.carbyne_isa`)
// =============================================================================

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_avx2_mldsa_mont_mul8(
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
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_avx2_mldsa_mod_pos8(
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
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment, clippy::indexing_slicing)]
fn __carbyne_isa_avx2_load_i32x8(coeffs: &[i32; 256], idx: usize) -> core::arch::x86_64::__m256i {
    let ptr = coeffs[idx..idx + 8]
        .as_ptr()
        .cast::<core::arch::x86_64::__m256i>();
    // SAFETY: `idx + 8 <= 256` and `_mm256_loadu_si256` permits unaligned loads.
    unsafe { core::arch::x86_64::_mm256_loadu_si256(ptr) }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment, clippy::indexing_slicing)]
fn __carbyne_isa_avx2_store_i32x8(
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
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_avx2_mldsa_canon_mont8(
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
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code)]
unsafe fn __carbyne_isa_avx2_mldsa_mul_ntt(
    lhs: &[i32; 256],
    rhs: &[i32; 256],
    out: &mut [i32; 256],
) {
    use core::arch::x86_64::_mm256_set1_epi32;
    let q_vec = _mm256_set1_epi32(8_380_417);
    let qinv_vec = _mm256_set1_epi32(58_728_449);
    let r2_vec = _mm256_set1_epi32(2_365_951);

    let mut idx = 0usize;
    while idx < 256 {
        let a = __carbyne_isa_avx2_load_i32x8(lhs, idx);
        let b = __carbyne_isa_avx2_load_i32x8(rhs, idx);
        let prod = __carbyne_isa_avx2_mldsa_mont_mul8(a, b, q_vec, qinv_vec);
        let red = __carbyne_isa_avx2_mldsa_mont_mul8(prod, r2_vec, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i32x8(out, idx, __carbyne_isa_avx2_mldsa_canon_mont8(red, q_vec));
        idx += 8;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing)]
unsafe fn __carbyne_isa_avx2_mldsa_row_dot(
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
            let a = __carbyne_isa_avx2_load_i32x8(&a_row[j].0, idx);
            let b = __carbyne_isa_avx2_load_i32x8(&b_vec[j].0, idx);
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
        let red = __carbyne_isa_avx2_mldsa_mont_mul8(t, r2_vec, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i32x8(out, idx, __carbyne_isa_avx2_mldsa_canon_mont8(red, q_vec));
        idx += 8;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __carbyne_isa_avx2_mldsa_ntt(coeffs: &mut [i32; 256], zetas_mont: &[i32; 256]) {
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
                let a = __carbyne_isa_avx2_load_i32x8(coeffs, j);
                let b = __carbyne_isa_avx2_load_i32x8(coeffs, j + len);
                let t = __carbyne_isa_avx2_mldsa_mont_mul8(b, zv, q_vec, qinv_vec);
                __carbyne_isa_avx2_store_i32x8(coeffs, j, _mm256_add_epi32(a, t));
                __carbyne_isa_avx2_store_i32x8(coeffs, j + len, _mm256_sub_epi32(a, t));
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
        let v0 = __carbyne_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_permute2x128_si256::<0x20>(v0, v1);
        let hi = _mm256_permute2x128_si256::<0x31>(v0, v1);
        let zv = _mm256_set_epi32(z1, z1, z1, z1, z0, z0, z0, z0);
        let t = __carbyne_isa_avx2_mldsa_mont_mul8(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi32(lo, t);
        let hi2 = _mm256_sub_epi32(lo, t);
        __carbyne_isa_avx2_store_i32x8(coeffs, start, _mm256_permute2x128_si256::<0x20>(lo2, hi2));

        __carbyne_isa_avx2_store_i32x8(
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
        let v0 = __carbyne_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_unpacklo_epi64(v0, v1);
        let hi = _mm256_unpackhi_epi64(v0, v1);
        let zv = _mm256_set_epi32(z3, z3, z1, z1, z2, z2, z0, z0);
        let t = __carbyne_isa_avx2_mldsa_mont_mul8(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi32(lo, t);
        let hi2 = _mm256_sub_epi32(lo, t);
        __carbyne_isa_avx2_store_i32x8(coeffs, start, _mm256_unpacklo_epi64(lo2, hi2));
        __carbyne_isa_avx2_store_i32x8(coeffs, start + 8, _mm256_unpackhi_epi64(lo2, hi2));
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
        let v0 = __carbyne_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i32x8(coeffs, start + 8);

        let lo = _mm256_castps_si256(_mm256_shuffle_ps::<0x88>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));

        let hi = _mm256_castps_si256(_mm256_shuffle_ps::<0xDD>(
            _mm256_castsi256_ps(v0),
            _mm256_castsi256_ps(v1),
        ));

        let zv = _mm256_set_epi32(z7, z6, z3, z2, z5, z4, z1, z0);
        let t = __carbyne_isa_avx2_mldsa_mont_mul8(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi32(lo, t);
        let hi2 = _mm256_sub_epi32(lo, t);
        let out0 =
            __carbyne_isa_avx2_mldsa_mod_pos8(_mm256_unpacklo_epi32(lo2, hi2), q_vec, half_23);
        let out1 =
            __carbyne_isa_avx2_mldsa_mod_pos8(_mm256_unpackhi_epi32(lo2, hi2), q_vec, half_23);
        __carbyne_isa_avx2_store_i32x8(coeffs, start, out0);
        __carbyne_isa_avx2_store_i32x8(coeffs, start + 8, out1);
        start += 16;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __carbyne_isa_avx2_mldsa_inv_ntt(coeffs: &mut [i32; 256], neg_zetas_mont: &[i32; 256]) {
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
        let v0 = __carbyne_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i32x8(coeffs, start + 8);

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
        let hi2 = __carbyne_isa_avx2_mldsa_mont_mul8(_mm256_sub_epi32(lo, hi), zv, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i32x8(coeffs, start, _mm256_unpacklo_epi32(lo2, hi2));
        __carbyne_isa_avx2_store_i32x8(coeffs, start + 8, _mm256_unpackhi_epi32(lo2, hi2));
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
        let v0 = __carbyne_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_unpacklo_epi64(v0, v1);
        let hi = _mm256_unpackhi_epi64(v0, v1);
        let zv = _mm256_set_epi32(z3, z3, z1, z1, z2, z2, z0, z0);
        let lo2 = _mm256_add_epi32(lo, hi);
        let hi2 = __carbyne_isa_avx2_mldsa_mont_mul8(_mm256_sub_epi32(lo, hi), zv, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i32x8(coeffs, start, _mm256_unpacklo_epi64(lo2, hi2));
        __carbyne_isa_avx2_store_i32x8(coeffs, start + 8, _mm256_unpackhi_epi64(lo2, hi2));
        start += 16;
    }

    // Stage `len = 4`
    start = 0;
    while start < 256 {
        let z0 = neg_zetas_mont[m - 1];
        let z1 = neg_zetas_mont[m - 2];
        m -= 2;
        let v0 = __carbyne_isa_avx2_load_i32x8(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i32x8(coeffs, start + 8);
        let lo = _mm256_permute2x128_si256::<0x20>(v0, v1);
        let hi = _mm256_permute2x128_si256::<0x31>(v0, v1);
        let zv = _mm256_set_epi32(z1, z1, z1, z1, z0, z0, z0, z0);
        let lo2 = _mm256_add_epi32(lo, hi);
        let hi2 = __carbyne_isa_avx2_mldsa_mont_mul8(_mm256_sub_epi32(lo, hi), zv, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i32x8(coeffs, start, _mm256_permute2x128_si256::<0x20>(lo2, hi2));

        __carbyne_isa_avx2_store_i32x8(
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
                let a = __carbyne_isa_avx2_load_i32x8(coeffs, j);
                let b = __carbyne_isa_avx2_load_i32x8(coeffs, j + len);
                let sum = _mm256_add_epi32(a, b);
                let diff =
                    __carbyne_isa_avx2_mldsa_mont_mul8(_mm256_sub_epi32(a, b), zv, q_vec, qinv_vec);

                if len == 16 {
                    let ts = _mm256_srai_epi32::<23>(_mm256_add_epi32(sum, half_23));
                    __carbyne_isa_avx2_store_i32x8(
                        coeffs,
                        j,
                        _mm256_sub_epi32(sum, _mm256_mullo_epi32(ts, q_vec)),
                    );
                } else {
                    __carbyne_isa_avx2_store_i32x8(coeffs, j, sum);
                }

                __carbyne_isa_avx2_store_i32x8(coeffs, j + len, diff);
                j += 8;
            }

            s += 2 * len;
        }

        len <<= 1;
    }

    // Final scale by `256^-1` and canonical `[0, Q)` reduction.
    let mut j = 0usize;
    while j < 256 {
        let v = __carbyne_isa_avx2_load_i32x8(coeffs, j);
        let scaled = __carbyne_isa_avx2_mldsa_mont_mul8(v, inv_n_vec, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i32x8(
            coeffs,
            j,
            __carbyne_isa_avx2_mldsa_mod_pos8(scaled, q_vec, half_23),
        );

        j += 8;
    }
}

// =============================================================================
// ML-KEM 16-Wide AVX2 Montgomery NTT / Inverse-NTT (`q = 3329`, `qinv = -3327`)
// =============================================================================

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_avx2_mlkem_mont_mul16(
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
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_avx2_mlkem_barrett16(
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
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_avx2_mlkem_to_canon16(
    v: core::arch::x86_64::__m256i,
    q_vec: core::arch::x86_64::__m256i,
    barrett_v: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::{
        _mm256_add_epi16, _mm256_and_si256, _mm256_srai_epi16, _mm256_sub_epi16,
    };

    let r = __carbyne_isa_avx2_mlkem_barrett16(v, q_vec, barrett_v);
    let r = _mm256_add_epi16(r, _mm256_and_si256(_mm256_srai_epi16::<15>(r), q_vec));
    let d = _mm256_sub_epi16(r, q_vec);
    _mm256_add_epi16(d, _mm256_and_si256(_mm256_srai_epi16::<15>(d), q_vec))
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment, clippy::indexing_slicing)]
fn __carbyne_isa_avx2_load_i16x16(coeffs: &[i16; 256], idx: usize) -> core::arch::x86_64::__m256i {
    let ptr = coeffs[idx..idx + 16]
        .as_ptr()
        .cast::<core::arch::x86_64::__m256i>();
    // SAFETY: `idx + 16 <= 256` and `_mm256_loadu_si256` permits unaligned loads.
    unsafe { core::arch::x86_64::_mm256_loadu_si256(ptr) }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment, clippy::indexing_slicing)]
fn __carbyne_isa_avx2_store_i16x16(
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
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __carbyne_isa_avx2_mlkem_ntt(coeffs: &mut [i16; 256], zetas_mont: &[i16; 128]) {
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
                let a = __carbyne_isa_avx2_load_i16x16(coeffs, j);
                let b = __carbyne_isa_avx2_load_i16x16(coeffs, j + len);
                let t = __carbyne_isa_avx2_mlkem_mont_mul16(b, zv, q_vec, qinv_vec);
                __carbyne_isa_avx2_store_i16x16(coeffs, j, _mm256_add_epi16(a, t));
                __carbyne_isa_avx2_store_i16x16(coeffs, j + len, _mm256_sub_epi16(a, t));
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
        let v0 = __carbyne_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_permute2x128_si256::<0x20>(v0, v1);
        let hi = _mm256_permute2x128_si256::<0x31>(v0, v1);
        let zv = _mm256_set_epi16(
            z1, z1, z1, z1, z1, z1, z1, z1, z0, z0, z0, z0, z0, z0, z0, z0,
        );

        let t = __carbyne_isa_avx2_mlkem_mont_mul16(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi16(lo, t);
        let hi2 = _mm256_sub_epi16(lo, t);
        __carbyne_isa_avx2_store_i16x16(coeffs, start, _mm256_permute2x128_si256::<0x20>(lo2, hi2));

        __carbyne_isa_avx2_store_i16x16(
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
        let v0 = __carbyne_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_unpacklo_epi64(v0, v1);
        let hi = _mm256_unpackhi_epi64(v0, v1);
        let zv = _mm256_set_epi16(
            z3, z3, z3, z3, z1, z1, z1, z1, z2, z2, z2, z2, z0, z0, z0, z0,
        );

        let t = __carbyne_isa_avx2_mlkem_mont_mul16(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi16(lo, t);
        let hi2 = _mm256_sub_epi16(lo, t);
        __carbyne_isa_avx2_store_i16x16(coeffs, start, _mm256_unpacklo_epi64(lo2, hi2));
        __carbyne_isa_avx2_store_i16x16(coeffs, start + 16, _mm256_unpackhi_epi64(lo2, hi2));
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
        let v0 = __carbyne_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i16x16(coeffs, start + 16);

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

        let t = __carbyne_isa_avx2_mlkem_mont_mul16(hi, zv, q_vec, qinv_vec);
        let lo2 = _mm256_add_epi16(lo, t);
        let hi2 = _mm256_sub_epi16(lo, t);
        let out0 =
            __carbyne_isa_avx2_mlkem_to_canon16(_mm256_unpacklo_epi32(lo2, hi2), q_vec, barrett_v);
        let out1 =
            __carbyne_isa_avx2_mlkem_to_canon16(_mm256_unpackhi_epi32(lo2, hi2), q_vec, barrett_v);
        __carbyne_isa_avx2_store_i16x16(coeffs, start, out0);
        __carbyne_isa_avx2_store_i16x16(coeffs, start + 16, out1);
        start += 32;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __carbyne_isa_avx2_mlkem_inv_ntt(coeffs: &mut [i16; 256], zetas_mont: &[i16; 128]) {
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
        let v0 = __carbyne_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i16x16(coeffs, start + 16);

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
        let hi2 =
            __carbyne_isa_avx2_mlkem_mont_mul16(_mm256_sub_epi16(hi, lo), zv, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i16x16(coeffs, start, _mm256_unpacklo_epi32(lo2, hi2));
        __carbyne_isa_avx2_store_i16x16(coeffs, start + 16, _mm256_unpackhi_epi32(lo2, hi2));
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
        let v0 = __carbyne_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_unpacklo_epi64(v0, v1);
        let hi = _mm256_unpackhi_epi64(v0, v1);
        let zv = _mm256_set_epi16(
            z3, z3, z3, z3, z1, z1, z1, z1, z2, z2, z2, z2, z0, z0, z0, z0,
        );

        let lo2 = _mm256_add_epi16(lo, hi);
        let hi2 =
            __carbyne_isa_avx2_mlkem_mont_mul16(_mm256_sub_epi16(hi, lo), zv, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i16x16(coeffs, start, _mm256_unpacklo_epi64(lo2, hi2));
        __carbyne_isa_avx2_store_i16x16(coeffs, start + 16, _mm256_unpackhi_epi64(lo2, hi2));
        start += 32;
    }

    // Stage `len = 8` (Barrett-reduce `lo2` to prevent i16 overflow in later stages!)
    start = 0;
    while start < 256 {
        let z0 = zetas_mont[m - 1];
        let z1 = zetas_mont[m - 2];
        m -= 2;
        let v0 = __carbyne_isa_avx2_load_i16x16(coeffs, start);
        let v1 = __carbyne_isa_avx2_load_i16x16(coeffs, start + 16);
        let lo = _mm256_permute2x128_si256::<0x20>(v0, v1);
        let hi = _mm256_permute2x128_si256::<0x31>(v0, v1);
        let zv = _mm256_set_epi16(
            z1, z1, z1, z1, z1, z1, z1, z1, z0, z0, z0, z0, z0, z0, z0, z0,
        );

        let lo2 = __carbyne_isa_avx2_mlkem_barrett16(_mm256_add_epi16(lo, hi), q_vec, barrett_v);
        let hi2 =
            __carbyne_isa_avx2_mlkem_mont_mul16(_mm256_sub_epi16(hi, lo), zv, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i16x16(coeffs, start, _mm256_permute2x128_si256::<0x20>(lo2, hi2));

        __carbyne_isa_avx2_store_i16x16(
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
                let a = __carbyne_isa_avx2_load_i16x16(coeffs, j);
                let b = __carbyne_isa_avx2_load_i16x16(coeffs, j + len);
                let sum = _mm256_add_epi16(a, b);

                let diff = __carbyne_isa_avx2_mlkem_mont_mul16(
                    _mm256_sub_epi16(b, a),
                    zv,
                    q_vec,
                    qinv_vec,
                );

                let sum_out = if len == 32 {
                    __carbyne_isa_avx2_mlkem_barrett16(sum, q_vec, barrett_v)
                } else {
                    sum
                };

                __carbyne_isa_avx2_store_i16x16(coeffs, j, sum_out);
                __carbyne_isa_avx2_store_i16x16(coeffs, j + len, diff);
                j += 16;
            }

            s += 2 * len;
        }

        len <<= 1;
    }

    // Final scale by `128^-1` and canonical `[0, Q)` reduction.
    let mut j = 0usize;
    while j < 256 {
        let v = __carbyne_isa_avx2_load_i16x16(coeffs, j);
        let scaled = __carbyne_isa_avx2_mlkem_mont_mul16(v, inv_n_vec, q_vec, qinv_vec);
        __carbyne_isa_avx2_store_i16x16(
            coeffs,
            j,
            __carbyne_isa_avx2_mlkem_to_canon16(scaled, q_vec, barrett_v),
        );

        j += 16;
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_ptr_alignment,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_avx2_mlkem_mul_ntt_acc(
    lhs: &[i16; 256],
    rhs: &[i16; 256],
    acc: &mut [i16; 256],
    gammas_mont: &[i16; 128],
) {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi16, _mm256_and_si256, _mm256_loadu_si256, _mm256_or_si256,
        _mm256_permute4x64_epi64, _mm256_set1_epi16, _mm256_set1_epi32, _mm256_slli_epi32,
        _mm256_srai_epi32, _mm256_unpackhi_epi16, _mm256_unpacklo_epi16,
    };

    const Q: i16 = 3329;
    const QINV: i16 = -3327;
    // `2^32 mod 3329 = 1353`.
    const R2_MOD_Q: i16 = 1353;
    let q_vec = _mm256_set1_epi16(Q);
    let qinv_vec = _mm256_set1_epi16(QINV);
    let r2_vec = _mm256_set1_epi16(R2_MOD_Q);
    let barrett_v = _mm256_set1_epi16(20_159);
    let mask_even = _mm256_set1_epi32(0x0000_FFFF);

    let mut blk = 0usize;
    while blk < 8 {
        let off = blk * 32;
        let a_lo = __carbyne_isa_avx2_load_i16x16(lhs, off);
        let a_hi = __carbyne_isa_avx2_load_i16x16(lhs, off + 16);
        let b_lo = __carbyne_isa_avx2_load_i16x16(rhs, off);
        let b_hi = __carbyne_isa_avx2_load_i16x16(rhs, off + 16);
        let acc_lo = __carbyne_isa_avx2_load_i16x16(acc, off);
        let acc_hi = __carbyne_isa_avx2_load_i16x16(acc, off + 16);

        // Load 16 `gammas_mont[blk * 16 .. (blk + 1) * 16]` matching lanes `(0..7, 8..15)`.
        let g_ptr = gammas_mont[blk * 16..(blk + 1) * 16]
            .as_ptr()
            .cast::<__m256i>();
        // SAFETY: `blk * 16 + 16 <= 128` (`32` bytes).
        let g_raw = unsafe { _mm256_loadu_si256(g_ptr) };
        // Pack even/odd pairs from `(a_lo, a_hi)` into 16 pairs aligned with `g_perm`:
        // `_mm256_unpacklo_epi16` / `_mm256_unpackhi_epi16` or 32-bit shifts + `_mm256_packus`?
        // Even simpler: keep each 16-coeff vector in-lane!
        // `a0_lo = a_lo & 0xFFFF` (in i32 lanes 0..7), `a1_lo = a_lo >> 16`!
        // Or de-interleave `(a_lo, a_hi)` via 16-bit permute:
        // Wait: `g_perm = _mm256_permute4x64_epi64::<0xD8>(g_raw)` puts `[g0..g3, g8..g11, g4..g7, g12..g15]`.
        let g_perm = _mm256_permute4x64_epi64::<0xD8>(g_raw);
        let g_lo_dup = _mm256_unpacklo_epi16(g_perm, g_perm);
        let g_hi_dup = _mm256_unpackhi_epi16(g_perm, g_perm);

        // Within `a_lo` (`[a0, a1, a2, a3, ...]`), extract `a_even` duplicated or shift:
        // `a0` in even i16s, `a1` in odd i16s:
        let a0_lo = _mm256_or_si256(
            _mm256_and_si256(a_lo, mask_even),
            _mm256_slli_epi32::<16>(a_lo),
        );

        let a1_lo = _mm256_or_si256(
            _mm256_and_si256(_mm256_srai_epi32::<16>(a_lo), mask_even),
            _mm256_and_si256(a_lo, _mm256_set1_epi32(!0x0000_FFFF)),
        );

        let b1_b0_lo = _mm256_or_si256(
            _mm256_and_si256(_mm256_srai_epi32::<16>(b_lo), mask_even),
            _mm256_slli_epi32::<16>(b_lo),
        );

        // Look at lanes of `a0_lo` = `[a0, a0, ...]`, `b_lo` = `[b0, b1, ...]`:
        // `mont_mul(a0_lo, b_lo)` = `[a0*b0*R^-1, a0*b1*R^-1, ...]`!
        // And `a1_lo` = `[a1, a1, ...]`, `b1_b0_lo` = `[b1, b0, ...]`:
        // We need `[a1*gamma*b1*R^-1, a1*b0*R^-1]`!
        // Set `g_or_r_lo` = `[gamma_mont, R_MOD_Q, gamma_mont, R_MOD_Q, ...]` (`2^16 mod+- 3329 = -1044`)!
        let r1_even = _mm256_set1_epi32((-1044i32) << 16);
        let g_sel_lo = _mm256_or_si256(_mm256_and_si256(g_lo_dup, mask_even), r1_even);
        let a1g_lo = __carbyne_isa_avx2_mlkem_mont_mul16(a1_lo, g_sel_lo, q_vec, qinv_vec);
        let p0_lo = __carbyne_isa_avx2_mlkem_mont_mul16(a0_lo, b_lo, q_vec, qinv_vec);
        let p1_lo = __carbyne_isa_avx2_mlkem_mont_mul16(a1g_lo, b1_b0_lo, q_vec, qinv_vec);

        let c_lo = __carbyne_isa_avx2_mlkem_mont_mul16(
            _mm256_add_epi16(p0_lo, p1_lo),
            r2_vec,
            q_vec,
            qinv_vec,
        );

        __carbyne_isa_avx2_store_i16x16(
            acc,
            off,
            __carbyne_isa_avx2_mlkem_to_canon16(_mm256_add_epi16(acc_lo, c_lo), q_vec, barrett_v),
        );

        let a0_hi = _mm256_or_si256(
            _mm256_and_si256(a_hi, mask_even),
            _mm256_slli_epi32::<16>(a_hi),
        );

        let a1_hi = _mm256_or_si256(
            _mm256_and_si256(_mm256_srai_epi32::<16>(a_hi), mask_even),
            _mm256_and_si256(a_hi, _mm256_set1_epi32(!0x0000_FFFF)),
        );

        let b1_b0_hi = _mm256_or_si256(
            _mm256_and_si256(_mm256_srai_epi32::<16>(b_hi), mask_even),
            _mm256_slli_epi32::<16>(b_hi),
        );

        let g_sel_hi = _mm256_or_si256(_mm256_and_si256(g_hi_dup, mask_even), r1_even);
        let a1g_hi = __carbyne_isa_avx2_mlkem_mont_mul16(a1_hi, g_sel_hi, q_vec, qinv_vec);
        let p0_hi = __carbyne_isa_avx2_mlkem_mont_mul16(a0_hi, b_hi, q_vec, qinv_vec);
        let p1_hi = __carbyne_isa_avx2_mlkem_mont_mul16(a1g_hi, b1_b0_hi, q_vec, qinv_vec);

        let c_hi = __carbyne_isa_avx2_mlkem_mont_mul16(
            _mm256_add_epi16(p0_hi, p1_hi),
            r2_vec,
            q_vec,
            qinv_vec,
        );

        __carbyne_isa_avx2_store_i16x16(
            acc,
            off + 16,
            __carbyne_isa_avx2_mlkem_to_canon16(_mm256_add_epi16(acc_hi, c_hi), q_vec, barrett_v),
        );

        blk += 1;
    }
}

// =============================================================================
// aarch64 NEON Kernels (`.carbyne_isa`)
// =============================================================================

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_arm_neon_mldsa_mont_mul4(
    a: core::arch::aarch64::int32x4_t,
    z: core::arch::aarch64::int32x4_t,
    q_vec: core::arch::aarch64::int32x4_t,
    qinv_vec: core::arch::aarch64::int32x4_t,
) -> core::arch::aarch64::int32x4_t {
    use core::arch::aarch64::{
        vget_low_s32, vmlsl_high_s32, vmlsl_s32, vmull_high_s32, vmull_s32, vmulq_s32,
        vreinterpretq_s32_s64, vuzp1q_s32, vuzp2q_s32,
    };

    let p_lo = vmull_s32(vget_low_s32(a), vget_low_s32(z));
    let p_hi = vmull_high_s32(a, z);
    let p_low32 = vuzp1q_s32(vreinterpretq_s32_s64(p_lo), vreinterpretq_s32_s64(p_hi));
    let t = vmulq_s32(p_low32, qinv_vec);
    let r_lo = vmlsl_s32(p_lo, vget_low_s32(t), vget_low_s32(q_vec));
    let r_hi = vmlsl_high_s32(p_hi, t, q_vec);
    vuzp2q_s32(vreinterpretq_s32_s64(r_lo), vreinterpretq_s32_s64(r_hi))
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_arm_neon_mldsa_mod_pos4(
    v: core::arch::aarch64::int32x4_t,
    q_vec: core::arch::aarch64::int32x4_t,
    half_23: core::arch::aarch64::int32x4_t,
) -> core::arch::aarch64::int32x4_t {
    use core::arch::aarch64::{vaddq_s32, vandq_s32, vmlsq_s32, vshrq_n_s32, vsubq_s32};
    let t = vshrq_n_s32::<23>(vaddq_s32(v, half_23));
    let r = vmlsq_s32(v, t, q_vec);
    let r = vaddq_s32(r, vandq_s32(vshrq_n_s32::<31>(r), q_vec));
    let d = vsubq_s32(r, q_vec);
    vaddq_s32(d, vandq_s32(vshrq_n_s32::<31>(d), q_vec))
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_arm_neon_mldsa_canon_mont4(
    r: core::arch::aarch64::int32x4_t,
    q_vec: core::arch::aarch64::int32x4_t,
) -> core::arch::aarch64::int32x4_t {
    use core::arch::aarch64::{vaddq_s32, vandq_s32, vshrq_n_s32, vsubq_s32};
    let pos = vaddq_s32(r, vandq_s32(vshrq_n_s32::<31>(r), q_vec));
    let diff = vsubq_s32(pos, q_vec);
    vaddq_s32(diff, vandq_s32(vshrq_n_s32::<31>(diff), q_vec))
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::indexing_slicing)]
fn __carbyne_isa_arm_neon_load_i32x4(
    coeffs: &[i32; 256],
    idx: usize,
) -> core::arch::aarch64::int32x4_t {
    // SAFETY: `idx + 4 <= 256`.
    unsafe { core::arch::aarch64::vld1q_s32(coeffs[idx..idx + 4].as_ptr()) }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::indexing_slicing)]
fn __carbyne_isa_arm_neon_store_i32x4(
    coeffs: &mut [i32; 256],
    idx: usize,
    v: core::arch::aarch64::int32x4_t,
) {
    // SAFETY: `idx + 4 <= 256`.
    unsafe { core::arch::aarch64::vst1q_s32(coeffs[idx..idx + 4].as_mut_ptr(), v) }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code)]
unsafe fn __carbyne_isa_arm_neon_mldsa_mul_ntt(
    lhs: &[i32; 256],
    rhs: &[i32; 256],
    out: &mut [i32; 256],
) {
    use core::arch::aarch64::vdupq_n_s32;
    let q_vec = vdupq_n_s32(8_380_417);
    let qinv_vec = vdupq_n_s32(58_728_449);
    let r2_vec = vdupq_n_s32(2_365_951);

    let mut idx = 0usize;
    while idx < 256 {
        let a = __carbyne_isa_arm_neon_load_i32x4(lhs, idx);
        let b = __carbyne_isa_arm_neon_load_i32x4(rhs, idx);
        let prod = __carbyne_isa_arm_neon_mldsa_mont_mul4(a, b, q_vec, qinv_vec);
        let red = __carbyne_isa_arm_neon_mldsa_mont_mul4(prod, r2_vec, q_vec, qinv_vec);

        __carbyne_isa_arm_neon_store_i32x4(
            out,
            idx,
            __carbyne_isa_arm_neon_mldsa_canon_mont4(red, q_vec),
        );

        idx += 4;
    }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing)]
unsafe fn __carbyne_isa_arm_neon_mldsa_row_dot(
    a_row: &[crate::mldsa::Poly],
    b_vec: &[crate::mldsa::Poly],
    out: &mut [i32; 256],
) {
    use core::arch::aarch64::{
        vdupq_n_s32, vdupq_n_s64, vget_low_s32, vmlal_high_s32, vmlal_s32, vmlsl_high_s32,
        vmlsl_s32, vmulq_s32, vreinterpretq_s32_s64, vuzp1q_s32, vuzp2q_s32,
    };

    let q_vec = vdupq_n_s32(8_380_417);
    let qinv_vec = vdupq_n_s32(58_728_449);
    let r2_vec = vdupq_n_s32(2_365_951);
    let cols = a_row.len().min(b_vec.len());

    let mut idx = 0usize;
    while idx < 256 {
        let mut sum_lo = vdupq_n_s64(0);
        let mut sum_hi = vdupq_n_s64(0);
        for j in 0..cols {
            let a = __carbyne_isa_arm_neon_load_i32x4(&a_row[j].0, idx);
            let b = __carbyne_isa_arm_neon_load_i32x4(&b_vec[j].0, idx);
            sum_lo = vmlal_s32(sum_lo, vget_low_s32(a), vget_low_s32(b));
            sum_hi = vmlal_high_s32(sum_hi, a, b);
        }

        let sum_low32 = vuzp1q_s32(vreinterpretq_s32_s64(sum_lo), vreinterpretq_s32_s64(sum_hi));
        let t_q = vmulq_s32(sum_low32, qinv_vec);
        let r_lo = vmlsl_s32(sum_lo, vget_low_s32(t_q), vget_low_s32(q_vec));
        let r_hi = vmlsl_high_s32(sum_hi, t_q, q_vec);
        let t = vuzp2q_s32(vreinterpretq_s32_s64(r_lo), vreinterpretq_s32_s64(r_hi));
        let red = __carbyne_isa_arm_neon_mldsa_mont_mul4(t, r2_vec, q_vec, qinv_vec);

        __carbyne_isa_arm_neon_store_i32x4(
            out,
            idx,
            __carbyne_isa_arm_neon_mldsa_canon_mont4(red, q_vec),
        );

        idx += 4;
    }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __carbyne_isa_arm_neon_mldsa_ntt(coeffs: &mut [i32; 256], zetas_mont: &[i32; 256]) {
    use core::arch::aarch64::{
        vaddq_s32, vcombine_s32, vdup_n_s32, vdupq_n_s32, vld1q_s32, vreinterpretq_s32_s64,
        vreinterpretq_s64_s32, vsubq_s32, vtrn1q_s64, vtrn2q_s64, vuzp1q_s32, vuzp2q_s32,
        vzip1q_s32, vzip2q_s32,
    };

    const Q: i32 = 8_380_417;
    const QINV: i32 = 58_728_449;
    let q_vec = vdupq_n_s32(Q);
    let qinv_vec = vdupq_n_s32(QINV);
    let half_23 = vdupq_n_s32(1 << 22);

    let mut m = 0usize;
    // Stages `len = 128, 64, 32, 16, 8, 4`: contiguous 4-wide butterflies.
    let mut len = 128usize;
    while len >= 4 {
        let mut start = 0usize;
        while start < 256 {
            m += 1;
            let zv = vdupq_n_s32(zetas_mont[m]);
            let mut j = start;

            while j < start + len {
                let a = __carbyne_isa_arm_neon_load_i32x4(coeffs, j);
                let b = __carbyne_isa_arm_neon_load_i32x4(coeffs, j + len);
                let t = __carbyne_isa_arm_neon_mldsa_mont_mul4(b, zv, q_vec, qinv_vec);
                __carbyne_isa_arm_neon_store_i32x4(coeffs, j, vaddq_s32(a, t));
                __carbyne_isa_arm_neon_store_i32x4(coeffs, j + len, vsubq_s32(a, t));
                j += 4;
            }

            start += 2 * len;
        }

        len >>= 1;
    }

    // Stage `len = 2`: 8 coefficients per step.
    let mut start = 0usize;
    while start < 256 {
        let z0 = zetas_mont[m + 1];
        let z1 = zetas_mont[m + 2];
        m += 2;
        let v0 = vreinterpretq_s64_s32(__carbyne_isa_arm_neon_load_i32x4(coeffs, start));
        let v1 = vreinterpretq_s64_s32(__carbyne_isa_arm_neon_load_i32x4(coeffs, start + 4));
        let lo = vreinterpretq_s32_s64(vtrn1q_s64(v0, v1));
        let hi = vreinterpretq_s32_s64(vtrn2q_s64(v0, v1));
        let zv = vcombine_s32(vdup_n_s32(z0), vdup_n_s32(z1));
        let t = __carbyne_isa_arm_neon_mldsa_mont_mul4(hi, zv, q_vec, qinv_vec);
        let lo2 = vreinterpretq_s64_s32(vaddq_s32(lo, t));
        let hi2 = vreinterpretq_s64_s32(vsubq_s32(lo, t));

        __carbyne_isa_arm_neon_store_i32x4(
            coeffs,
            start,
            vreinterpretq_s32_s64(vtrn1q_s64(lo2, hi2)),
        );

        __carbyne_isa_arm_neon_store_i32x4(
            coeffs,
            start + 4,
            vreinterpretq_s32_s64(vtrn2q_s64(lo2, hi2)),
        );

        start += 8;
    }

    // Stage `len = 1` + final canonical `[0, Q)` reduction.
    start = 0;
    while start < 256 {
        // SAFETY: `m + 5 <= 256`.
        let zv = unsafe { vld1q_s32(zetas_mont[m + 1..m + 5].as_ptr()) };
        m += 4;
        let v0 = __carbyne_isa_arm_neon_load_i32x4(coeffs, start);
        let v1 = __carbyne_isa_arm_neon_load_i32x4(coeffs, start + 4);
        let lo = vuzp1q_s32(v0, v1);
        let hi = vuzp2q_s32(v0, v1);
        let t = __carbyne_isa_arm_neon_mldsa_mont_mul4(hi, zv, q_vec, qinv_vec);
        let lo2 = vaddq_s32(lo, t);
        let hi2 = vsubq_s32(lo, t);
        let out0 = __carbyne_isa_arm_neon_mldsa_mod_pos4(vzip1q_s32(lo2, hi2), q_vec, half_23);
        let out1 = __carbyne_isa_arm_neon_mldsa_mod_pos4(vzip2q_s32(lo2, hi2), q_vec, half_23);
        __carbyne_isa_arm_neon_store_i32x4(coeffs, start, out0);
        __carbyne_isa_arm_neon_store_i32x4(coeffs, start + 4, out1);
        start += 8;
    }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __carbyne_isa_arm_neon_mldsa_inv_ntt(
    coeffs: &mut [i32; 256],
    neg_zetas_mont: &[i32; 256],
) {
    use core::arch::aarch64::{
        vaddq_s32, vcombine_s32, vdup_n_s32, vdupq_n_s32, vld1q_s32, vmlsq_s32,
        vreinterpretq_s32_s64, vreinterpretq_s64_s32, vshrq_n_s32, vsubq_s32, vtrn1q_s64,
        vtrn2q_s64, vuzp1q_s32, vuzp2q_s32, vzip1q_s32, vzip2q_s32,
    };

    const Q: i32 = 8_380_417;
    const QINV: i32 = 58_728_449;
    const INV_N_MONT: i32 = 16_382;
    let q_vec = vdupq_n_s32(Q);
    let qinv_vec = vdupq_n_s32(QINV);
    let half_23 = vdupq_n_s32(1 << 22);
    let inv_n_vec = vdupq_n_s32(INV_N_MONT);

    let mut m = 256usize;

    // Stage `len = 1`
    let mut start = 0usize;
    while start < 256 {
        let z_arr = [
            neg_zetas_mont[m - 1],
            neg_zetas_mont[m - 2],
            neg_zetas_mont[m - 3],
            neg_zetas_mont[m - 4],
        ];

        m -= 4;
        // SAFETY: `z_arr` is a 4-element `i32` array.
        let zv = unsafe { vld1q_s32(z_arr.as_ptr()) };
        let v0 = __carbyne_isa_arm_neon_load_i32x4(coeffs, start);
        let v1 = __carbyne_isa_arm_neon_load_i32x4(coeffs, start + 4);
        let lo = vuzp1q_s32(v0, v1);
        let hi = vuzp2q_s32(v0, v1);
        let lo2 = vaddq_s32(lo, hi);
        let hi2 = __carbyne_isa_arm_neon_mldsa_mont_mul4(vsubq_s32(lo, hi), zv, q_vec, qinv_vec);
        __carbyne_isa_arm_neon_store_i32x4(coeffs, start, vzip1q_s32(lo2, hi2));
        __carbyne_isa_arm_neon_store_i32x4(coeffs, start + 4, vzip2q_s32(lo2, hi2));
        start += 8;
    }

    // Stage `len = 2`
    start = 0;
    while start < 256 {
        let z0 = neg_zetas_mont[m - 1];
        let z1 = neg_zetas_mont[m - 2];
        m -= 2;
        let v0 = vreinterpretq_s64_s32(__carbyne_isa_arm_neon_load_i32x4(coeffs, start));
        let v1 = vreinterpretq_s64_s32(__carbyne_isa_arm_neon_load_i32x4(coeffs, start + 4));
        let lo = vreinterpretq_s32_s64(vtrn1q_s64(v0, v1));
        let hi = vreinterpretq_s32_s64(vtrn2q_s64(v0, v1));
        let zv = vcombine_s32(vdup_n_s32(z0), vdup_n_s32(z1));
        let lo2 = vreinterpretq_s64_s32(vaddq_s32(lo, hi));

        let hi2 = vreinterpretq_s64_s32(__carbyne_isa_arm_neon_mldsa_mont_mul4(
            vsubq_s32(lo, hi),
            zv,
            q_vec,
            qinv_vec,
        ));

        __carbyne_isa_arm_neon_store_i32x4(
            coeffs,
            start,
            vreinterpretq_s32_s64(vtrn1q_s64(lo2, hi2)),
        );

        __carbyne_isa_arm_neon_store_i32x4(
            coeffs,
            start + 4,
            vreinterpretq_s32_s64(vtrn2q_s64(lo2, hi2)),
        );

        start += 8;
    }

    // Stages `len = 4, 8, 16, 32, 64, 128`
    let mut len = 4usize;
    while len <= 128 {
        let mut s = 0usize;
        while s < 256 {
            m -= 1;
            let zv = vdupq_n_s32(neg_zetas_mont[m]);
            let mut j = s;

            while j < s + len {
                let a = __carbyne_isa_arm_neon_load_i32x4(coeffs, j);
                let b = __carbyne_isa_arm_neon_load_i32x4(coeffs, j + len);
                let sum = vaddq_s32(a, b);
                let diff =
                    __carbyne_isa_arm_neon_mldsa_mont_mul4(vsubq_s32(a, b), zv, q_vec, qinv_vec);

                if len == 16 {
                    let ts = vshrq_n_s32::<23>(vaddq_s32(sum, half_23));
                    __carbyne_isa_arm_neon_store_i32x4(coeffs, j, vmlsq_s32(sum, ts, q_vec));
                } else {
                    __carbyne_isa_arm_neon_store_i32x4(coeffs, j, sum);
                }

                __carbyne_isa_arm_neon_store_i32x4(coeffs, j + len, diff);
                j += 4;
            }

            s += 2 * len;
        }

        len <<= 1;
    }

    // Final scale by `256^-1` and canonical `[0, Q)` reduction.
    let mut j = 0usize;
    while j < 256 {
        let v = __carbyne_isa_arm_neon_load_i32x4(coeffs, j);
        let scaled = __carbyne_isa_arm_neon_mldsa_mont_mul4(v, inv_n_vec, q_vec, qinv_vec);
        __carbyne_isa_arm_neon_store_i32x4(
            coeffs,
            j,
            __carbyne_isa_arm_neon_mldsa_mod_pos4(scaled, q_vec, half_23),
        );

        j += 4;
    }
}

// =============================================================================
// ML-KEM 8-Wide NEON Montgomery NTT / Inverse-NTT / MulNTT (`q = 3329`)
// =============================================================================

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_arm_neon_mlkem_mont_mul8(
    a: core::arch::aarch64::int16x8_t,
    z_mont: core::arch::aarch64::int16x8_t,
    q_vec: core::arch::aarch64::int16x8_t,
    qinv_vec: core::arch::aarch64::int16x8_t,
) -> core::arch::aarch64::int16x8_t {
    use core::arch::aarch64::{
        vget_low_s16, vmlsl_high_s16, vmlsl_s16, vmull_high_s16, vmull_s16, vmulq_s16,
        vreinterpretq_s16_s32, vuzp2q_s16,
    };

    let p_lo = vmull_s16(vget_low_s16(a), vget_low_s16(z_mont));
    let p_hi = vmull_high_s16(a, z_mont);
    let lo = vmulq_s16(a, z_mont);
    let t = vmulq_s16(lo, qinv_vec);
    let r_lo = vmlsl_s16(p_lo, vget_low_s16(t), vget_low_s16(q_vec));
    let r_hi = vmlsl_high_s16(p_hi, t, q_vec);
    vuzp2q_s16(vreinterpretq_s16_s32(r_lo), vreinterpretq_s16_s32(r_hi))
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_arm_neon_mlkem_barrett8(
    v: core::arch::aarch64::int16x8_t,
    q_vec: core::arch::aarch64::int16x8_t,
    barrett_v: core::arch::aarch64::int16x8_t,
) -> core::arch::aarch64::int16x8_t {
    use core::arch::aarch64::{vmlsq_s16, vqdmulhq_s16, vrshrq_n_s16};
    let t = vrshrq_n_s16::<11>(vqdmulhq_s16(v, barrett_v));
    vmlsq_s16(v, t, q_vec)
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code)]
fn __carbyne_isa_arm_neon_mlkem_to_canon8(
    v: core::arch::aarch64::int16x8_t,
    q_vec: core::arch::aarch64::int16x8_t,
    barrett_v: core::arch::aarch64::int16x8_t,
) -> core::arch::aarch64::int16x8_t {
    use core::arch::aarch64::{vaddq_s16, vandq_s16, vshrq_n_s16, vsubq_s16};
    let r = __carbyne_isa_arm_neon_mlkem_barrett8(v, q_vec, barrett_v);
    let r = vaddq_s16(r, vandq_s16(vshrq_n_s16::<15>(r), q_vec));
    let d = vsubq_s16(r, q_vec);
    vaddq_s16(d, vandq_s16(vshrq_n_s16::<15>(d), q_vec))
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::indexing_slicing)]
fn __carbyne_isa_arm_neon_load_i16x8(
    coeffs: &[i16; 256],
    idx: usize,
) -> core::arch::aarch64::int16x8_t {
    // SAFETY: `idx + 8 <= 256`.
    unsafe { core::arch::aarch64::vld1q_s16(coeffs[idx..idx + 8].as_ptr()) }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::indexing_slicing)]
fn __carbyne_isa_arm_neon_store_i16x8(
    coeffs: &mut [i16; 256],
    idx: usize,
    v: core::arch::aarch64::int16x8_t,
) {
    // SAFETY: `idx + 8 <= 256`.
    unsafe { core::arch::aarch64::vst1q_s16(coeffs[idx..idx + 8].as_mut_ptr(), v) }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __carbyne_isa_arm_neon_mlkem_ntt(coeffs: &mut [i16; 256], zetas_mont: &[i16; 128]) {
    use core::arch::aarch64::{
        vaddq_s16, vcombine_s16, vdup_n_s16, vdupq_n_s16, vld1_s16, vreinterpretq_s16_s32,
        vreinterpretq_s16_s64, vreinterpretq_s32_s16, vreinterpretq_s64_s16, vsubq_s16, vtrn1q_s64,
        vtrn2q_s64, vuzp1q_s32, vuzp2q_s32, vzip1_s16, vzip1q_s32, vzip2_s16, vzip2q_s32,
    };

    const Q: i16 = 3329;
    const QINV: i16 = -3327;
    let q_vec = vdupq_n_s16(Q);
    let qinv_vec = vdupq_n_s16(QINV);
    let barrett_v = vdupq_n_s16(20_159);

    let mut m = 1usize;
    // Stages `len = 128, 64, 32, 16, 8`: contiguous 8-wide butterflies.
    let mut len = 128usize;
    while len >= 8 {
        let mut start = 0usize;
        while start < 256 {
            let zv = vdupq_n_s16(zetas_mont[m]);
            m += 1;
            let mut j = start;

            while j < start + len {
                let a = __carbyne_isa_arm_neon_load_i16x8(coeffs, j);
                let b = __carbyne_isa_arm_neon_load_i16x8(coeffs, j + len);
                let t = __carbyne_isa_arm_neon_mlkem_mont_mul8(b, zv, q_vec, qinv_vec);
                __carbyne_isa_arm_neon_store_i16x8(coeffs, j, vaddq_s16(a, t));
                __carbyne_isa_arm_neon_store_i16x8(coeffs, j + len, vsubq_s16(a, t));
                j += 8;
            }

            start += 2 * len;
        }

        len >>= 1;
    }

    // Stage `len = 4`: 16 coefficients per step.
    let mut start = 0usize;
    while start < 256 {
        let z0 = zetas_mont[m];
        let z1 = zetas_mont[m + 1];
        m += 2;
        let v0 = vreinterpretq_s64_s16(__carbyne_isa_arm_neon_load_i16x8(coeffs, start));
        let v1 = vreinterpretq_s64_s16(__carbyne_isa_arm_neon_load_i16x8(coeffs, start + 8));
        let lo = vreinterpretq_s16_s64(vtrn1q_s64(v0, v1));
        let hi = vreinterpretq_s16_s64(vtrn2q_s64(v0, v1));
        let zv = vcombine_s16(vdup_n_s16(z0), vdup_n_s16(z1));
        let t = __carbyne_isa_arm_neon_mlkem_mont_mul8(hi, zv, q_vec, qinv_vec);
        let lo2 = vreinterpretq_s64_s16(vaddq_s16(lo, t));
        let hi2 = vreinterpretq_s64_s16(vsubq_s16(lo, t));

        __carbyne_isa_arm_neon_store_i16x8(
            coeffs,
            start,
            vreinterpretq_s16_s64(vtrn1q_s64(lo2, hi2)),
        );

        __carbyne_isa_arm_neon_store_i16x8(
            coeffs,
            start + 8,
            vreinterpretq_s16_s64(vtrn2q_s64(lo2, hi2)),
        );

        start += 16;
    }

    // Stage `len = 2` + final canonical `[0, Q)` reduction.
    start = 0;
    while start < 256 {
        // SAFETY: `m + 4 <= 128`.
        let z_quad = unsafe { vld1_s16(zetas_mont[m..m + 4].as_ptr()) };
        m += 4;
        let zv = vcombine_s16(vzip1_s16(z_quad, z_quad), vzip2_s16(z_quad, z_quad));
        let v0 = vreinterpretq_s32_s16(__carbyne_isa_arm_neon_load_i16x8(coeffs, start));
        let v1 = vreinterpretq_s32_s16(__carbyne_isa_arm_neon_load_i16x8(coeffs, start + 8));
        let lo = vreinterpretq_s16_s32(vuzp1q_s32(v0, v1));
        let hi = vreinterpretq_s16_s32(vuzp2q_s32(v0, v1));
        let t = __carbyne_isa_arm_neon_mlkem_mont_mul8(hi, zv, q_vec, qinv_vec);
        let lo2 = vreinterpretq_s32_s16(vaddq_s16(lo, t));
        let hi2 = vreinterpretq_s32_s16(vsubq_s16(lo, t));

        let out0 = __carbyne_isa_arm_neon_mlkem_to_canon8(
            vreinterpretq_s16_s32(vzip1q_s32(lo2, hi2)),
            q_vec,
            barrett_v,
        );

        let out1 = __carbyne_isa_arm_neon_mlkem_to_canon8(
            vreinterpretq_s16_s32(vzip2q_s32(lo2, hi2)),
            q_vec,
            barrett_v,
        );

        __carbyne_isa_arm_neon_store_i16x8(coeffs, start, out0);
        __carbyne_isa_arm_neon_store_i16x8(coeffs, start + 8, out1);
        start += 16;
    }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
unsafe fn __carbyne_isa_arm_neon_mlkem_inv_ntt(coeffs: &mut [i16; 256], zetas_mont: &[i16; 128]) {
    use core::arch::aarch64::{
        vaddq_s16, vcombine_s16, vdup_n_s16, vdupq_n_s16, vld1q_s16, vreinterpretq_s16_s32,
        vreinterpretq_s16_s64, vreinterpretq_s32_s16, vreinterpretq_s64_s16, vsubq_s16, vtrn1q_s64,
        vtrn2q_s64, vuzp1q_s32, vuzp2q_s32, vzip1q_s32, vzip2q_s32,
    };

    const Q: i16 = 3329;
    const QINV: i16 = -3327;
    const INV_N_MONT: i16 = 512;
    let q_vec = vdupq_n_s16(Q);
    let qinv_vec = vdupq_n_s16(QINV);
    let barrett_v = vdupq_n_s16(20_159);
    let inv_n_vec = vdupq_n_s16(INV_N_MONT);

    let mut m = 128usize;

    // Stage `len = 2`
    let mut start = 0usize;
    while start < 256 {
        let z0 = zetas_mont[m - 1];
        let z1 = zetas_mont[m - 2];
        let z2 = zetas_mont[m - 3];
        let z3 = zetas_mont[m - 4];
        m -= 4;
        let z_arr = [z0, z0, z1, z1, z2, z2, z3, z3];
        // SAFETY: `z_arr` is an 8-element `i16` array.
        let zv = unsafe { vld1q_s16(z_arr.as_ptr()) };
        let v0 = vreinterpretq_s32_s16(__carbyne_isa_arm_neon_load_i16x8(coeffs, start));
        let v1 = vreinterpretq_s32_s16(__carbyne_isa_arm_neon_load_i16x8(coeffs, start + 8));
        let lo = vreinterpretq_s16_s32(vuzp1q_s32(v0, v1));
        let hi = vreinterpretq_s16_s32(vuzp2q_s32(v0, v1));
        let lo2 = vreinterpretq_s32_s16(vaddq_s16(lo, hi));

        let hi2 = vreinterpretq_s32_s16(__carbyne_isa_arm_neon_mlkem_mont_mul8(
            vsubq_s16(hi, lo),
            zv,
            q_vec,
            qinv_vec,
        ));

        __carbyne_isa_arm_neon_store_i16x8(
            coeffs,
            start,
            vreinterpretq_s16_s32(vzip1q_s32(lo2, hi2)),
        );

        __carbyne_isa_arm_neon_store_i16x8(
            coeffs,
            start + 8,
            vreinterpretq_s16_s32(vzip2q_s32(lo2, hi2)),
        );

        start += 16;
    }

    // Stage `len = 4`
    start = 0;
    while start < 256 {
        let z0 = zetas_mont[m - 1];
        let z1 = zetas_mont[m - 2];
        m -= 2;
        let v0 = vreinterpretq_s64_s16(__carbyne_isa_arm_neon_load_i16x8(coeffs, start));
        let v1 = vreinterpretq_s64_s16(__carbyne_isa_arm_neon_load_i16x8(coeffs, start + 8));
        let lo = vreinterpretq_s16_s64(vtrn1q_s64(v0, v1));
        let hi = vreinterpretq_s16_s64(vtrn2q_s64(v0, v1));
        let zv = vcombine_s16(vdup_n_s16(z0), vdup_n_s16(z1));
        let lo2 = vreinterpretq_s64_s16(vaddq_s16(lo, hi));

        let hi2 = vreinterpretq_s64_s16(__carbyne_isa_arm_neon_mlkem_mont_mul8(
            vsubq_s16(hi, lo),
            zv,
            q_vec,
            qinv_vec,
        ));

        __carbyne_isa_arm_neon_store_i16x8(
            coeffs,
            start,
            vreinterpretq_s16_s64(vtrn1q_s64(lo2, hi2)),
        );

        __carbyne_isa_arm_neon_store_i16x8(
            coeffs,
            start + 8,
            vreinterpretq_s16_s64(vtrn2q_s64(lo2, hi2)),
        );

        start += 16;
    }

    // Stages `len = 8, 16, 32, 64, 128` (Barrett-reduce `sum` at `len == 8` and `len == 32`).
    let mut len = 8usize;
    while len <= 128 {
        let mut s = 0usize;
        while s < 256 {
            m -= 1;
            let zv = vdupq_n_s16(zetas_mont[m]);
            let mut j = s;

            while j < s + len {
                let a = __carbyne_isa_arm_neon_load_i16x8(coeffs, j);
                let b = __carbyne_isa_arm_neon_load_i16x8(coeffs, j + len);
                let sum = vaddq_s16(a, b);
                let diff =
                    __carbyne_isa_arm_neon_mlkem_mont_mul8(vsubq_s16(b, a), zv, q_vec, qinv_vec);

                let sum_out = if len == 8 || len == 32 {
                    __carbyne_isa_arm_neon_mlkem_barrett8(sum, q_vec, barrett_v)
                } else {
                    sum
                };

                __carbyne_isa_arm_neon_store_i16x8(coeffs, j, sum_out);
                __carbyne_isa_arm_neon_store_i16x8(coeffs, j + len, diff);
                j += 8;
            }

            s += 2 * len;
        }

        len <<= 1;
    }

    // Final scale by `128^-1` and canonical `[0, Q)` reduction.
    let mut j = 0usize;
    while j < 256 {
        let v = __carbyne_isa_arm_neon_load_i16x8(coeffs, j);
        let scaled = __carbyne_isa_arm_neon_mlkem_mont_mul8(v, inv_n_vec, q_vec, qinv_vec);
        __carbyne_isa_arm_neon_store_i16x8(
            coeffs,
            j,
            __carbyne_isa_arm_neon_mlkem_to_canon8(scaled, q_vec, barrett_v),
        );

        j += 8;
    }
}

#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::similar_names
)]
unsafe fn __carbyne_isa_arm_neon_mlkem_mul_ntt_acc(
    lhs: &[i16; 256],
    rhs: &[i16; 256],
    acc: &mut [i16; 256],
    gammas_mont: &[i16; 128],
) {
    use core::arch::aarch64::{
        int16x8x2_t, vaddq_s16, vdupq_n_s16, vld1q_s16, vld2q_s16, vst2q_s16,
    };

    const Q: i16 = 3329;
    const QINV: i16 = -3327;
    const R2_MOD_Q: i16 = 1353;
    let q_vec = vdupq_n_s16(Q);
    let qinv_vec = vdupq_n_s16(QINV);
    let r2_vec = vdupq_n_s16(R2_MOD_Q);
    let barrett_v = vdupq_n_s16(20_159);

    let mut blk = 0usize;
    while blk < 16 {
        let off = blk * 16;
        // SAFETY: `off + 16 <= 256`.
        let a = unsafe { vld2q_s16(lhs[off..off + 16].as_ptr()) };
        // SAFETY: `off + 16 <= 256`.
        let b = unsafe { vld2q_s16(rhs[off..off + 16].as_ptr()) };
        // SAFETY: `off + 16 <= 256`.
        let cur = unsafe { vld2q_s16(acc[off..off + 16].as_ptr()) };
        // SAFETY: `blk * 8 + 8 <= 128`.
        let g = unsafe { vld1q_s16(gammas_mont[blk * 8..(blk + 1) * 8].as_ptr()) };

        let a1g = __carbyne_isa_arm_neon_mlkem_mont_mul8(a.1, g, q_vec, qinv_vec);
        let c0_m = vaddq_s16(
            __carbyne_isa_arm_neon_mlkem_mont_mul8(a.0, b.0, q_vec, qinv_vec),
            __carbyne_isa_arm_neon_mlkem_mont_mul8(a1g, b.1, q_vec, qinv_vec),
        );

        let c1_m = vaddq_s16(
            __carbyne_isa_arm_neon_mlkem_mont_mul8(a.0, b.1, q_vec, qinv_vec),
            __carbyne_isa_arm_neon_mlkem_mont_mul8(a.1, b.0, q_vec, qinv_vec),
        );

        let c0 = __carbyne_isa_arm_neon_mlkem_mont_mul8(c0_m, r2_vec, q_vec, qinv_vec);
        let c1 = __carbyne_isa_arm_neon_mlkem_mont_mul8(c1_m, r2_vec, q_vec, qinv_vec);

        let out0 = __carbyne_isa_arm_neon_mlkem_to_canon8(vaddq_s16(cur.0, c0), q_vec, barrett_v);
        let out1 = __carbyne_isa_arm_neon_mlkem_to_canon8(vaddq_s16(cur.1, c1), q_vec, barrett_v);
        // SAFETY: `off + 16 <= 256`.
        unsafe { vst2q_s16(acc[off..off + 16].as_mut_ptr(), int16x8x2_t(out0, out1)) };
        blk += 1;
    }
}
