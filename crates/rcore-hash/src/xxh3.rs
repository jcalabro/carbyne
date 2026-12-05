use core::hash::{BuildHasher, Hasher};

use rcore_sys::{CpuFeatures, invariant};

const PRIME32_1: u32 = 0x9E37_79B1;
const PRIME32_2: u32 = 0x85EB_CA77;
const PRIME32_3: u32 = 0xC2B2_AE3D;

const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

const PRIME_MX1: u64 = 0x1656_6791_9E37_79F9;
const PRIME_MX2: u64 = 0x9FB2_1C65_1E98_DF25;

const SECRET_DEFAULT_SIZE: usize = 192;
const STRIPE_LEN: usize = 64;
const SECRET_CONSUME_RATE: usize = 8;
const SECRET_LASTACC_START: usize = 7;
const SECRET_MERGEACCS_START: usize = 11;
const MIDSIZE_MAX: usize = 240;
const MIDSIZE_STARTOFFSET: usize = 3;
const MIDSIZE_LASTOFFSET: usize = 17;
const INTERNAL_BUFFER_SIZE: usize = 256;
const INTERNAL_BUFFER_STRIPES: usize = INTERNAL_BUFFER_SIZE / STRIPE_LEN;
const NB_STRIPES_PER_BLOCK: usize = (SECRET_DEFAULT_SIZE - STRIPE_LEN) / SECRET_CONSUME_RATE;

/// Official XXH3 192-byte default secret (xxHash v0.8.2 specification).
const DEFAULT_SECRET: [u8; SECRET_DEFAULT_SIZE] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
];

const INIT_ACC: [u64; 8] = [
    PRIME32_3 as u64,
    PRIME64_1,
    PRIME64_2,
    PRIME64_3,
    PRIME64_4,
    PRIME32_2 as u64,
    PRIME64_5,
    PRIME32_1 as u64,
];

#[inline]
fn read_le_u32(data: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    if let Some(s) = data.get(off..off + 4) {
        b.copy_from_slice(s);
    }
    u32::from_le_bytes(b)
}

#[inline]
fn read_le_u64(data: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    if let Some(s) = data.get(off..off + 8) {
        b.copy_from_slice(s);
    }
    u64::from_le_bytes(b)
}

#[inline]
const fn mul32_to64(a: u32, b: u32) -> u64 {
    (a as u64).wrapping_mul(b as u64)
}

#[inline]
const fn mul64_to128(lhs: u64, rhs: u64) -> (u64, u64) {
    let product = (lhs as u128).wrapping_mul(rhs as u128);
    #[allow(clippy::cast_possible_truncation)]
    let lo = product as u64;
    let hi = (product >> 64) as u64;
    (lo, hi)
}

#[inline]
const fn mul128_fold64(lhs: u64, rhs: u64) -> u64 {
    let (lo, hi) = mul64_to128(lhs, rhs);
    lo ^ hi
}

#[inline]
const fn xorshift64(v: u64, shift: u32) -> u64 {
    v ^ (v >> shift)
}

#[inline]
const fn avalanche(mut h: u64) -> u64 {
    h = xorshift64(h, 37);
    h = h.wrapping_mul(PRIME_MX1);
    xorshift64(h, 32)
}

#[inline]
const fn avalanche_xxh64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(PRIME64_2);
    h ^= h >> 29;
    h = h.wrapping_mul(PRIME64_3);
    h ^ (h >> 32)
}

#[inline]
const fn rrmxmx(mut h: u64, len: u64) -> u64 {
    h ^= h.rotate_left(49) ^ h.rotate_left(24);
    h = h.wrapping_mul(PRIME_MX2);
    h ^= (h >> 35).wrapping_add(len);
    h = h.wrapping_mul(PRIME_MX2);
    xorshift64(h, 28)
}

#[inline]
fn mix16b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let in_lo = read_le_u64(input, 0);
    let in_hi = read_le_u64(input, 8);
    let key_lo = read_le_u64(secret, 0).wrapping_add(seed);
    let key_hi = read_le_u64(secret, 8).wrapping_sub(seed);
    mul128_fold64(in_lo ^ key_lo, in_hi ^ key_hi)
}

#[inline]
fn mix32b(acc: (u64, u64), input1: &[u8], input2: &[u8], secret: &[u8], seed: u64) -> (u64, u64) {
    let mut lo = acc.0;
    let mut hi = acc.1;
    lo = lo.wrapping_add(mix16b(input1, secret, seed));
    lo ^= read_le_u64(input2, 0).wrapping_add(read_le_u64(input2, 8));
    hi = hi.wrapping_add(mix16b(input2, secret.get(16..).unwrap_or(&[]), seed));
    hi ^= read_le_u64(input1, 0).wrapping_add(read_le_u64(input1, 8));
    (lo, hi)
}

#[inline]
fn init_custom_secret(seed: u64) -> [u8; SECRET_DEFAULT_SIZE] {
    let mut out = [0u8; SECRET_DEFAULT_SIZE];
    let mut i = 0usize;
    while i < SECRET_DEFAULT_SIZE {
        let lo = read_le_u64(&DEFAULT_SECRET, i).wrapping_add(seed);
        let hi = read_le_u64(&DEFAULT_SECRET, i + 8).wrapping_sub(seed);
        if let Some(dst) = out.get_mut(i..i + 8) {
            dst.copy_from_slice(&lo.to_le_bytes());
        }
        if let Some(dst) = out.get_mut(i + 8..i + 16) {
            dst.copy_from_slice(&hi.to_le_bytes());
        }
        i += 16;
    }
    out
}

#[inline]
fn mix_2accs(acc0: u64, acc1: u64, secret: &[u8]) -> u64 {
    mul128_fold64(acc0 ^ read_le_u64(secret, 0), acc1 ^ read_le_u64(secret, 8))
}

#[inline]
fn merge_accs(acc: &[u64; 8], secret: &[u8], start: u64) -> u64 {
    let mut result = start;
    result = result.wrapping_add(mix_2accs(acc[0], acc[1], secret));
    result = result.wrapping_add(mix_2accs(acc[2], acc[3], secret.get(16..).unwrap_or(&[])));
    result = result.wrapping_add(mix_2accs(acc[4], acc[5], secret.get(32..).unwrap_or(&[])));
    result = result.wrapping_add(mix_2accs(acc[6], acc[7], secret.get(48..).unwrap_or(&[])));
    avalanche(result)
}

#[inline]
#[allow(clippy::indexing_slicing)]
fn accumulate_512_scalar(acc: &mut [u64; 8], input: &[u8], secret: &[u8]) {
    let mut i = 0usize;
    while i < 8 {
        let data_val = read_le_u64(input, i * 8);
        let data_key = data_val ^ read_le_u64(secret, i * 8);
        acc[i ^ 1] = acc[i ^ 1].wrapping_add(data_val);
        #[allow(clippy::cast_possible_truncation)]
        let lo = data_key as u32;
        let hi = (data_key >> 32) as u32;
        acc[i] = acc[i].wrapping_add(mul32_to64(lo, hi));
        i += 1;
    }
}

#[inline]
#[allow(clippy::indexing_slicing)]
fn scramble_acc_scalar(acc: &mut [u64; 8], secret: &[u8]) {
    let mut i = 0usize;
    while i < 8 {
        let key64 = read_le_u64(secret, i * 8);
        let mut a = acc[i];
        a = xorshift64(a, 47);
        a ^= key64;
        a = a.wrapping_mul(u64::from(PRIME32_1));
        acc[i] = a;
        i += 1;
    }
}

/// Baseline SSE2 `accumulate_512` (`x86-64-v1` compliant).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
fn accumulate_512_sse2(acc: &mut [u64; 8], input: &[u8], secret: &[u8]) {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi64, _mm_loadu_si128, _mm_mul_epu32, _mm_shuffle_epi32,
        _mm_storeu_si128, _mm_xor_si128,
    };

    invariant!(input.len() >= STRIPE_LEN && secret.len() >= STRIPE_LEN);
    let acc_ptr = acc.as_mut_ptr().cast::<__m128i>();
    let in_ptr = input.as_ptr().cast::<__m128i>();
    let sec_ptr = secret.as_ptr().cast::<__m128i>();

    let mut i = 0usize;
    while i < 4 {
        // SAFETY: `i < 4` -> within 64-byte `input`.
        let p_in = unsafe { in_ptr.add(i) };
        // SAFETY: `p_in` has 16 readable bytes.
        let data_vec = unsafe { _mm_loadu_si128(p_in) };
        // SAFETY: `i < 4` -> within 64-byte `secret`.
        let p_sec = unsafe { sec_ptr.add(i) };
        // SAFETY: `p_sec` has 16 readable bytes.
        let key_vec = unsafe { _mm_loadu_si128(p_sec) };
        let data_key = _mm_xor_si128(data_vec, key_vec);
        let data_key_lo = _mm_shuffle_epi32::<0x31>(data_key);
        let product = _mm_mul_epu32(data_key, data_key_lo);
        let data_swap = _mm_shuffle_epi32::<0x4E>(data_vec);
        // SAFETY: `i < 4` -> within 64-byte `acc`.
        let p_acc = unsafe { acc_ptr.add(i) };
        // SAFETY: `p_acc` has 16 readable bytes.
        let acc_vec = unsafe { _mm_loadu_si128(p_acc) };
        let sum = _mm_add_epi64(acc_vec, data_swap);
        let res = _mm_add_epi64(product, sum);
        // SAFETY: `p_acc` has 16 writable bytes.
        unsafe {
            _mm_storeu_si128(p_acc, res);
        }
        i += 1;
    }
}

/// Baseline SSE2 `scramble_acc` (`x86-64-v1` compliant).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
fn scramble_acc_sse2(acc: &mut [u64; 8], secret: &[u8]) {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi64, _mm_loadu_si128, _mm_mul_epu32, _mm_set1_epi32, _mm_shuffle_epi32,
        _mm_slli_epi64, _mm_srli_epi64, _mm_storeu_si128, _mm_xor_si128,
    };

    invariant!(secret.len() >= STRIPE_LEN);
    let acc_ptr = acc.as_mut_ptr().cast::<__m128i>();
    let sec_ptr = secret.as_ptr().cast::<__m128i>();
    #[allow(clippy::cast_possible_wrap)]
    let prime32 = _mm_set1_epi32(PRIME32_1 as i32);

    let mut i = 0usize;
    while i < 4 {
        // SAFETY: `i < 4` -> within 64-byte `acc`.
        let p_acc = unsafe { acc_ptr.add(i) };
        // SAFETY: `p_acc` has 16 readable bytes.
        let acc_vec = unsafe { _mm_loadu_si128(p_acc) };
        let shifted = _mm_srli_epi64::<47>(acc_vec);
        let data_vec = _mm_xor_si128(acc_vec, shifted);
        // SAFETY: `i < 4` -> within 64-byte `secret`.
        let p_sec = unsafe { sec_ptr.add(i) };
        // SAFETY: `p_sec` has 16 readable bytes.
        let key_vec = unsafe { _mm_loadu_si128(p_sec) };
        let data_key = _mm_xor_si128(data_vec, key_vec);

        let data_key_hi = _mm_shuffle_epi32::<0x31>(data_key);
        let prod_lo = _mm_mul_epu32(data_key, prime32);
        let prod_hi = _mm_mul_epu32(data_key_hi, prime32);
        let res = _mm_add_epi64(prod_lo, _mm_slli_epi64::<32>(prod_hi));
        // SAFETY: `p_acc` has 16 writable bytes.
        unsafe {
            _mm_storeu_si128(p_acc, res);
        }
        i += 1;
    }
}

/// AVX2-accelerated stripe loop in `.rcore_isa`.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
unsafe fn __rcore_isa_avx2_xxh3_accumulate_loop(
    acc: &mut [u64; 8],
    input: &[u8],
    secret: &[u8],
    nb_stripes: usize,
) {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_loadu_si256, _mm256_mul_epu32, _mm256_shuffle_epi32,
        _mm256_srli_epi64, _mm256_storeu_si256, _mm256_xor_si256,
    };

    invariant!(input.len() >= nb_stripes * STRIPE_LEN);
    invariant!(secret.len() >= (nb_stripes - 1) * SECRET_CONSUME_RATE + STRIPE_LEN);

    let acc_ptr = acc.as_mut_ptr().cast::<__m256i>();
    // SAFETY: `acc` holds 8 `u64`s = 2 `__m256i` vectors.
    let acc_ptr1 = unsafe { acc_ptr.add(1) };
    // SAFETY: `acc_ptr` has 32 readable bytes.
    let mut a0 = unsafe { _mm256_loadu_si256(acc_ptr) };
    // SAFETY: `acc_ptr1` has 32 readable bytes.
    let mut a1 = unsafe { _mm256_loadu_si256(acc_ptr1) };

    let mut n = 0usize;
    while n < nb_stripes {
        let in_off = n * STRIPE_LEN;
        let sec_off = n * SECRET_CONSUME_RATE;

        // SAFETY: `in_off + 64 <= input.len()`.
        let in_ptr = unsafe { input.as_ptr().add(in_off) }.cast::<__m256i>();
        // SAFETY: `sec_off + 64 <= secret.len()`.
        let sec_ptr = unsafe { secret.as_ptr().add(sec_off) }.cast::<__m256i>();

        // Lane 0 (elements 0..4)
        // SAFETY: `in_ptr` has 32 readable bytes.
        let d0 = unsafe { _mm256_loadu_si256(in_ptr) };
        // SAFETY: `sec_ptr` has 32 readable bytes.
        let k0 = unsafe { _mm256_loadu_si256(sec_ptr) };
        let dk0 = _mm256_xor_si256(d0, k0);
        let dk0_hi = _mm256_srli_epi64::<32>(dk0);
        let p0 = _mm256_mul_epu32(dk0, dk0_hi);
        let s0 = _mm256_shuffle_epi32::<0x4E>(d0);
        a0 = _mm256_add_epi64(_mm256_add_epi64(a0, s0), p0);

        // Lane 1 (elements 4..8)
        // SAFETY: `in_ptr.add(1)` is within the 64-byte stripe.
        let in_ptr1 = unsafe { in_ptr.add(1) };
        // SAFETY: `in_ptr1` has 32 readable bytes.
        let d1 = unsafe { _mm256_loadu_si256(in_ptr1) };
        // SAFETY: `sec_ptr.add(1)` is within the 64-byte secret slice.
        let sec_ptr1 = unsafe { sec_ptr.add(1) };
        // SAFETY: `sec_ptr1` has 32 readable bytes.
        let k1 = unsafe { _mm256_loadu_si256(sec_ptr1) };
        let dk1 = _mm256_xor_si256(d1, k1);
        let dk1_hi = _mm256_srli_epi64::<32>(dk1);
        let p1 = _mm256_mul_epu32(dk1, dk1_hi);
        let s1 = _mm256_shuffle_epi32::<0x4E>(d1);
        a1 = _mm256_add_epi64(_mm256_add_epi64(a1, s1), p1);

        n += 1;
    }

    // SAFETY: `acc_ptr` points to 32 writable bytes.
    unsafe {
        _mm256_storeu_si256(acc_ptr, a0);
    }
    // SAFETY: `acc_ptr1` points to bytes 32..64 of `acc`.
    unsafe {
        _mm256_storeu_si256(acc_ptr1, a1);
    }
}

/// AVX2-accelerated `scramble_acc` in `.rcore_isa`.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
unsafe fn __rcore_isa_avx2_xxh3_scramble_acc(acc: &mut [u64; 8], secret: &[u8]) {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_loadu_si256, _mm256_mul_epu32, _mm256_set1_epi32,
        _mm256_slli_epi64, _mm256_srli_epi64, _mm256_storeu_si256, _mm256_xor_si256,
    };

    invariant!(secret.len() >= STRIPE_LEN);
    let acc_ptr = acc.as_mut_ptr().cast::<__m256i>();
    let sec_ptr = secret.as_ptr().cast::<__m256i>();
    #[allow(clippy::cast_possible_wrap)]
    let prime32 = _mm256_set1_epi32(PRIME32_1 as i32);

    let mut i = 0usize;
    while i < 2 {
        // SAFETY: `i < 2` -> within 64-byte `acc`.
        let p_acc = unsafe { acc_ptr.add(i) };
        // SAFETY: `p_acc` has 32 readable bytes.
        let acc_vec = unsafe { _mm256_loadu_si256(p_acc) };
        let shifted = _mm256_srli_epi64::<47>(acc_vec);
        let data_vec = _mm256_xor_si256(acc_vec, shifted);
        // SAFETY: `i < 2` -> within 64-byte `secret`.
        let p_sec = unsafe { sec_ptr.add(i) };
        // SAFETY: `p_sec` has 32 readable bytes.
        let key_vec = unsafe { _mm256_loadu_si256(p_sec) };
        let data_key = _mm256_xor_si256(data_vec, key_vec);

        let data_key_hi = _mm256_srli_epi64::<32>(data_key);
        let prod_lo = _mm256_mul_epu32(data_key, prime32);
        let prod_hi = _mm256_mul_epu32(data_key_hi, prime32);
        let res = _mm256_add_epi64(prod_lo, _mm256_slli_epi64::<32>(prod_hi));
        // SAFETY: `p_acc` has 32 writable bytes.
        unsafe {
            _mm256_storeu_si256(p_acc, res);
        }
        i += 1;
    }
}

/// Baseline NEON `accumulate_512` on `aarch64`.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[inline]
#[allow(unsafe_code)]
fn accumulate_512_neon(acc: &mut [u64; 8], input: &[u8], secret: &[u8]) {
    use core::arch::aarch64::{
        vaddq_u64, veorq_u64, vextq_u64, vget_high_u32, vget_low_u32, vld1q_u8, vld1q_u64,
        vmlal_u32, vreinterpretq_u32_u64, vreinterpretq_u64_u8, vst1q_u64, vuzp1q_u32, vuzp2q_u32,
    };

    invariant!(input.len() >= STRIPE_LEN && secret.len() >= STRIPE_LEN);
    let mut i = 0usize;
    while i < 4 {
        let off = i * 16;
        // SAFETY: `off + 16 <= 64 <= input.len()`.
        let p_in = unsafe { input.as_ptr().add(off) };
        // SAFETY: `p_in` has 16 readable bytes.
        let data_bytes = unsafe { vld1q_u8(p_in) };
        let data_vec = vreinterpretq_u64_u8(data_bytes);
        // SAFETY: `off + 16 <= 64 <= secret.len()`.
        let p_sec = unsafe { secret.as_ptr().add(off) };
        // SAFETY: `p_sec` has 16 readable bytes.
        let key_bytes = unsafe { vld1q_u8(p_sec) };
        let key_vec = vreinterpretq_u64_u8(key_bytes);

        let data_key = vreinterpretq_u32_u64(veorq_u64(data_vec, key_vec));
        let lo = vget_low_u32(vuzp1q_u32(data_key, data_key));
        let hi = vget_high_u32(vuzp2q_u32(data_key, data_key));
        let data_swap = vextq_u64::<1>(data_vec, data_vec);

        // SAFETY: `i * 2 + 2 <= 8`.
        let acc_ptr = unsafe { acc.as_mut_ptr().add(i * 2) };
        // SAFETY: `acc_ptr` holds 2 `u64`s.
        let acc_vec = unsafe { vld1q_u64(acc_ptr) };
        let sum = vaddq_u64(acc_vec, data_swap);
        let res = vmlal_u32(sum, lo, hi);
        // SAFETY: `acc_ptr` holds 2 writable `u64`s.
        unsafe {
            vst1q_u64(acc_ptr, res);
        }
        i += 1;
    }
}

#[inline]
fn accumulate_stripes(
    acc: &mut [u64; 8],
    input: &[u8],
    secret: &[u8],
    nb_stripes: usize,
    features: CpuFeatures,
) {
    if nb_stripes == 0 {
        return;
    }

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.has_x86_avx2() {
        // SAFETY: `features` confirmed AVX2 support on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_xxh3_accumulate_loop(acc, input, secret, nb_stripes);
        }
        return;
    }

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.contains(CpuFeatures::X86_SSE2) {
        let mut n = 0usize;
        while n < nb_stripes {
            if let (Some(inp), Some(sec)) = (
                input.get(n * STRIPE_LEN..n * STRIPE_LEN + STRIPE_LEN),
                secret.get(n * SECRET_CONSUME_RATE..n * SECRET_CONSUME_RATE + STRIPE_LEN),
            ) {
                // SAFETY: `SSE2` is mandatory on `x86_64` and confirmed by `features`.
                #[allow(unsafe_code)]
                unsafe {
                    accumulate_512_sse2(acc, inp, sec);
                }
            }
            n += 1;
        }
        return;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.contains(CpuFeatures::ARM_NEON) {
        let mut n = 0usize;
        while n < nb_stripes {
            if let (Some(inp), Some(sec)) = (
                input.get(n * STRIPE_LEN..n * STRIPE_LEN + STRIPE_LEN),
                secret.get(n * SECRET_CONSUME_RATE..n * SECRET_CONSUME_RATE + STRIPE_LEN),
            ) {
                // SAFETY: `NEON` is mandatory on `aarch64` and confirmed by `features`.
                #[allow(unsafe_code)]
                unsafe {
                    accumulate_512_neon(acc, inp, sec);
                }
            }
            n += 1;
        }
        return;
    }

    let _ = features;
    let mut n = 0usize;
    while n < nb_stripes {
        if let (Some(inp), Some(sec)) = (
            input.get(n * STRIPE_LEN..n * STRIPE_LEN + STRIPE_LEN),
            secret.get(n * SECRET_CONSUME_RATE..n * SECRET_CONSUME_RATE + STRIPE_LEN),
        ) {
            accumulate_512_scalar(acc, inp, sec);
        }
        n += 1;
    }
}

#[inline]
fn scramble_acc(acc: &mut [u64; 8], secret: &[u8], features: CpuFeatures) {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.has_x86_avx2() {
        // SAFETY: `features` confirmed AVX2 support on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_xxh3_scramble_acc(acc, secret);
        }
        return;
    }

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.contains(CpuFeatures::X86_SSE2) {
        // SAFETY: `SSE2` is mandatory on `x86_64` and confirmed by `features`.
        #[allow(unsafe_code)]
        unsafe {
            scramble_acc_sse2(acc, secret);
        }
        return;
    }

    let _ = features;
    scramble_acc_scalar(acc, secret);
}

/// Fused AVX2 long-input loop (blocks + scramble + tail stripes + last stripe) in `.rcore_isa`.
/// Keeps all 8 `u64` accumulators live in `ymm` registers across every stripe and scramble.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
unsafe fn __rcore_isa_avx2_xxh3_hash_long_loop(
    acc: &mut [u64; 8],
    input: &[u8],
    secret: &[u8; SECRET_DEFAULT_SIZE],
) {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_loadu_si256, _mm256_mul_epu32, _mm256_set1_epi32,
        _mm256_shuffle_epi32, _mm256_slli_epi64, _mm256_srli_epi64, _mm256_storeu_si256,
        _mm256_xor_si256,
    };

    invariant!(input.len() > MIDSIZE_MAX);
    let block_len = STRIPE_LEN * NB_STRIPES_PER_BLOCK;
    let nb_blocks = (input.len() - 1) / block_len;

    let acc_ptr = acc.as_mut_ptr().cast::<__m256i>();
    // SAFETY: `acc` holds 8 `u64`s = 2 `__m256i` vectors.
    let acc_ptr1 = unsafe { acc_ptr.add(1) };
    // SAFETY: `acc_ptr` has 32 readable bytes.
    let mut a0 = unsafe { _mm256_loadu_si256(acc_ptr) };
    // SAFETY: `acc_ptr1` has 32 readable bytes.
    let mut a1 = unsafe { _mm256_loadu_si256(acc_ptr1) };

    #[allow(clippy::cast_possible_wrap)]
    let prime32 = _mm256_set1_epi32(PRIME32_1 as i32);
    // SAFETY: `SECRET_DEFAULT_SIZE - STRIPE_LEN == 128`, within 192-byte `secret`.
    let last_sec0 =
        unsafe { secret.as_ptr().add(SECRET_DEFAULT_SIZE - STRIPE_LEN) }.cast::<__m256i>();
    // SAFETY: `last_sec0.add(1)` is offset 160, within 192-byte `secret`.
    let last_sec1 = unsafe { last_sec0.add(1) };
    // SAFETY: `last_sec0` has 32 readable bytes.
    let lsk0 = unsafe { _mm256_loadu_si256(last_sec0) };
    // SAFETY: `last_sec1` has 32 readable bytes.
    let lsk1 = unsafe { _mm256_loadu_si256(last_sec1) };

    let mut blk_idx = 0usize;
    while blk_idx < nb_blocks {
        let blk_base = blk_idx * block_len;
        let mut s = 0usize;
        while s < NB_STRIPES_PER_BLOCK {
            // SAFETY: `blk_base + s * 64 + 64 <= input.len()`.
            let in_p0 = unsafe { input.as_ptr().add(blk_base + s * STRIPE_LEN) }.cast::<__m256i>();
            // SAFETY: `in_p0.add(1)` is within the 64-byte stripe.
            let in_p1 = unsafe { in_p0.add(1) };
            // SAFETY: `s * 8 + 64 <= 192`.
            let sec_p0 = unsafe { secret.as_ptr().add(s * SECRET_CONSUME_RATE) }.cast::<__m256i>();
            // SAFETY: `sec_p0.add(1)` is within 192-byte `secret`.
            let sec_p1 = unsafe { sec_p0.add(1) };

            // SAFETY: `in_p0` has 32 readable bytes.
            let d0 = unsafe { _mm256_loadu_si256(in_p0) };
            // SAFETY: `sec_p0` has 32 readable bytes.
            let k0 = unsafe { _mm256_loadu_si256(sec_p0) };
            let dk0 = _mm256_xor_si256(d0, k0);
            let p0 = _mm256_mul_epu32(dk0, _mm256_srli_epi64::<32>(dk0));
            a0 = _mm256_add_epi64(_mm256_add_epi64(a0, _mm256_shuffle_epi32::<0x4E>(d0)), p0);

            // SAFETY: `in_p1` has 32 readable bytes.
            let d1 = unsafe { _mm256_loadu_si256(in_p1) };
            // SAFETY: `sec_p1` has 32 readable bytes.
            let k1 = unsafe { _mm256_loadu_si256(sec_p1) };
            let dk1 = _mm256_xor_si256(d1, k1);
            let p1 = _mm256_mul_epu32(dk1, _mm256_srli_epi64::<32>(dk1));
            a1 = _mm256_add_epi64(_mm256_add_epi64(a1, _mm256_shuffle_epi32::<0x4E>(d1)), p1);

            s += 1;
        }

        // Inline scramble_acc directly in registers!
        let sc0 = _mm256_xor_si256(_mm256_xor_si256(a0, _mm256_srli_epi64::<47>(a0)), lsk0);
        a0 = _mm256_add_epi64(
            _mm256_mul_epu32(sc0, prime32),
            _mm256_slli_epi64::<32>(_mm256_mul_epu32(_mm256_srli_epi64::<32>(sc0), prime32)),
        );
        let sc1 = _mm256_xor_si256(_mm256_xor_si256(a1, _mm256_srli_epi64::<47>(a1)), lsk1);
        a1 = _mm256_add_epi64(
            _mm256_mul_epu32(sc1, prime32),
            _mm256_slli_epi64::<32>(_mm256_mul_epu32(_mm256_srli_epi64::<32>(sc1), prime32)),
        );

        blk_idx += 1;
    }

    let nb_stripes = ((input.len() - 1) - (block_len * nb_blocks)) / STRIPE_LEN;
    let tail_base = nb_blocks * block_len;
    let mut s = 0usize;
    while s < nb_stripes {
        // SAFETY: `tail_base + s * 64 + 64 <= input.len()`.
        let in_p0 = unsafe { input.as_ptr().add(tail_base + s * STRIPE_LEN) }.cast::<__m256i>();
        // SAFETY: `in_p0.add(1)` is within the 64-byte stripe.
        let in_p1 = unsafe { in_p0.add(1) };
        // SAFETY: `s * 8 + 64 <= 192`.
        let sec_p0 = unsafe { secret.as_ptr().add(s * SECRET_CONSUME_RATE) }.cast::<__m256i>();
        // SAFETY: `sec_p0.add(1)` is within 192-byte `secret`.
        let sec_p1 = unsafe { sec_p0.add(1) };

        // SAFETY: `in_p0` has 32 readable bytes.
        let d0 = unsafe { _mm256_loadu_si256(in_p0) };
        // SAFETY: `sec_p0` has 32 readable bytes.
        let k0 = unsafe { _mm256_loadu_si256(sec_p0) };
        let dk0 = _mm256_xor_si256(d0, k0);
        let p0 = _mm256_mul_epu32(dk0, _mm256_srli_epi64::<32>(dk0));
        a0 = _mm256_add_epi64(_mm256_add_epi64(a0, _mm256_shuffle_epi32::<0x4E>(d0)), p0);

        // SAFETY: `in_p1` has 32 readable bytes.
        let d1 = unsafe { _mm256_loadu_si256(in_p1) };
        // SAFETY: `sec_p1` has 32 readable bytes.
        let k1 = unsafe { _mm256_loadu_si256(sec_p1) };
        let dk1 = _mm256_xor_si256(d1, k1);
        let p1 = _mm256_mul_epu32(dk1, _mm256_srli_epi64::<32>(dk1));
        a1 = _mm256_add_epi64(_mm256_add_epi64(a1, _mm256_shuffle_epi32::<0x4E>(d1)), p1);

        s += 1;
    }

    // Final overlapping stripe
    // SAFETY: `input.len() >= 64`.
    let last_in0 = unsafe { input.as_ptr().add(input.len() - STRIPE_LEN) }.cast::<__m256i>();
    // SAFETY: `last_in0.add(1)` is within the final 64 bytes of `input`.
    let last_in1 = unsafe { last_in0.add(1) };
    // SAFETY: `SECRET_DEFAULT_SIZE - STRIPE_LEN - SECRET_LASTACC_START == 121`, `121 + 64 <= 192`.
    let last_acc_s0 = unsafe {
        secret
            .as_ptr()
            .add(SECRET_DEFAULT_SIZE - STRIPE_LEN - SECRET_LASTACC_START)
    }
    .cast::<__m256i>();
    // SAFETY: `last_acc_s0.add(1)` is offset 153, `153 + 32 <= 192`.
    let last_acc_s1 = unsafe { last_acc_s0.add(1) };

    // SAFETY: `last_in0` has 32 readable bytes.
    let d0 = unsafe { _mm256_loadu_si256(last_in0) };
    // SAFETY: `last_acc_s0` has 32 readable bytes.
    let k0 = unsafe { _mm256_loadu_si256(last_acc_s0) };
    let dk0 = _mm256_xor_si256(d0, k0);
    let p0 = _mm256_mul_epu32(dk0, _mm256_srli_epi64::<32>(dk0));
    a0 = _mm256_add_epi64(_mm256_add_epi64(a0, _mm256_shuffle_epi32::<0x4E>(d0)), p0);

    // SAFETY: `last_in1` has 32 readable bytes.
    let d1 = unsafe { _mm256_loadu_si256(last_in1) };
    // SAFETY: `last_acc_s1` has 32 readable bytes.
    let k1 = unsafe { _mm256_loadu_si256(last_acc_s1) };
    let dk1 = _mm256_xor_si256(d1, k1);
    let p1 = _mm256_mul_epu32(dk1, _mm256_srli_epi64::<32>(dk1));
    a1 = _mm256_add_epi64(_mm256_add_epi64(a1, _mm256_shuffle_epi32::<0x4E>(d1)), p1);

    // SAFETY: `acc_ptr` points to 32 writable bytes.
    unsafe {
        _mm256_storeu_si256(acc_ptr, a0);
    }
    // SAFETY: `acc_ptr1` points to bytes 32..64 of `acc`.
    unsafe {
        _mm256_storeu_si256(acc_ptr1, a1);
    }
}

#[inline]
fn hash_long_internal_loop(
    acc: &mut [u64; 8],
    input: &[u8],
    secret: &[u8; SECRET_DEFAULT_SIZE],
    features: CpuFeatures,
) {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.has_x86_avx2() {
        // SAFETY: `features` confirmed AVX2 support on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_xxh3_hash_long_loop(acc, input, secret);
        }
        return;
    }

    let block_len = STRIPE_LEN * NB_STRIPES_PER_BLOCK;
    let nb_blocks = (input.len() - 1) / block_len;
    let last_secret = secret
        .get(SECRET_DEFAULT_SIZE - STRIPE_LEN..)
        .unwrap_or(&[]);

    let mut n = 0usize;
    while n < nb_blocks {
        let blk = input.get(n * block_len..).unwrap_or(&[]);
        accumulate_stripes(acc, blk, secret, NB_STRIPES_PER_BLOCK, features);
        scramble_acc(acc, last_secret, features);
        n += 1;
    }

    let nb_stripes = ((input.len() - 1) - (block_len * nb_blocks)) / STRIPE_LEN;
    let tail_blk = input.get(nb_blocks * block_len..).unwrap_or(&[]);
    accumulate_stripes(acc, tail_blk, secret, nb_stripes, features);

    let last_stripe = input.get(input.len() - STRIPE_LEN..).unwrap_or(&[]);
    let last_acc_secret = secret
        .get(SECRET_DEFAULT_SIZE - STRIPE_LEN - SECRET_LASTACC_START..)
        .unwrap_or(&[]);
    accumulate_stripes(acc, last_stripe, last_acc_secret, 1, features);
}

// =============================================================================
// XXH3-64
// =============================================================================

#[inline]
fn len_1to3_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let c1 = u32::from(input.first().copied().unwrap_or(0));
    let c2 = u32::from(input.get(input.len() >> 1).copied().unwrap_or(0));
    let c3 = u32::from(input.last().copied().unwrap_or(0));
    #[allow(clippy::cast_possible_truncation)]
    let combined = (c1 << 16) | (c2 << 24) | c3 | ((input.len() as u32) << 8);
    let bitflip = u64::from(read_le_u32(secret, 0) ^ read_le_u32(secret, 4)).wrapping_add(seed);
    let keyed = u64::from(combined) ^ bitflip;
    avalanche_xxh64(keyed)
}

#[inline]
fn len_4to8_64b(input: &[u8], secret: &[u8], mut seed: u64) -> u64 {
    #[allow(clippy::cast_possible_truncation)]
    let low = (seed as u32).swap_bytes();
    seed ^= u64::from(low) << 32;
    let in1 = read_le_u32(input, 0);
    let in2 = read_le_u32(input, input.len() - 4);
    let bitflip = (read_le_u64(secret, 8) ^ read_le_u64(secret, 16)).wrapping_sub(seed);
    let in64 = u64::from(in2).wrapping_add(u64::from(in1) << 32);
    let keyed = in64 ^ bitflip;
    rrmxmx(keyed, input.len() as u64)
}

#[inline]
fn len_9to16_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let bitflip1 = (read_le_u64(secret, 24) ^ read_le_u64(secret, 32)).wrapping_add(seed);
    let bitflip2 = (read_le_u64(secret, 40) ^ read_le_u64(secret, 48)).wrapping_sub(seed);
    let in_lo = read_le_u64(input, 0) ^ bitflip1;
    let in_hi = read_le_u64(input, input.len() - 8) ^ bitflip2;
    let acc = (input.len() as u64)
        .wrapping_add(in_lo.swap_bytes())
        .wrapping_add(in_hi)
        .wrapping_add(mul128_fold64(in_lo, in_hi));
    avalanche(acc)
}

#[inline]
fn len_0to16_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    if input.len() > 8 {
        len_9to16_64b(input, secret, seed)
    } else if input.len() >= 4 {
        len_4to8_64b(input, secret, seed)
    } else if !input.is_empty() {
        len_1to3_64b(input, secret, seed)
    } else {
        avalanche_xxh64(seed ^ (read_le_u64(secret, 56) ^ read_le_u64(secret, 64)))
    }
}

#[inline]
fn len_17to128_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let len = input.len();
    let mut acc = (len as u64).wrapping_mul(PRIME64_1);
    if len > 32 {
        if len > 64 {
            if len > 96 {
                acc = acc.wrapping_add(mix16b(
                    input.get(48..).unwrap_or(&[]),
                    secret.get(96..).unwrap_or(&[]),
                    seed,
                ));
                acc = acc.wrapping_add(mix16b(
                    input.get(len - 64..).unwrap_or(&[]),
                    secret.get(112..).unwrap_or(&[]),
                    seed,
                ));
            }
            acc = acc.wrapping_add(mix16b(
                input.get(32..).unwrap_or(&[]),
                secret.get(64..).unwrap_or(&[]),
                seed,
            ));
            acc = acc.wrapping_add(mix16b(
                input.get(len - 48..).unwrap_or(&[]),
                secret.get(80..).unwrap_or(&[]),
                seed,
            ));
        }
        acc = acc.wrapping_add(mix16b(
            input.get(16..).unwrap_or(&[]),
            secret.get(32..).unwrap_or(&[]),
            seed,
        ));
        acc = acc.wrapping_add(mix16b(
            input.get(len - 32..).unwrap_or(&[]),
            secret.get(48..).unwrap_or(&[]),
            seed,
        ));
    }
    acc = acc.wrapping_add(mix16b(input, secret, seed));
    acc = acc.wrapping_add(mix16b(
        input.get(len - 16..).unwrap_or(&[]),
        secret.get(16..).unwrap_or(&[]),
        seed,
    ));
    avalanche(acc)
}

#[inline]
fn len_129to240_64b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let len = input.len();
    let mut acc = (len as u64).wrapping_mul(PRIME64_1);
    let nb_rounds = len / 16;
    let mut i = 0usize;
    while i < 8 {
        acc = acc.wrapping_add(mix16b(
            input.get(16 * i..).unwrap_or(&[]),
            secret.get(16 * i..).unwrap_or(&[]),
            seed,
        ));
        i += 1;
    }
    acc = avalanche(acc);
    let mut j = 8usize;
    while j < nb_rounds {
        acc = acc.wrapping_add(mix16b(
            input.get(16 * j..).unwrap_or(&[]),
            secret
                .get(16 * (j - 8) + MIDSIZE_STARTOFFSET..)
                .unwrap_or(&[]),
            seed,
        ));
        j += 1;
    }
    acc = acc.wrapping_add(mix16b(
        input.get(len - 16..).unwrap_or(&[]),
        secret.get(136 - MIDSIZE_LASTOFFSET..).unwrap_or(&[]),
        seed,
    ));
    avalanche(acc)
}

/// Computes the 64-bit XXH3 hash of `data` with seed `0`.
#[must_use]
#[inline]
pub fn xxh3_64(data: &[u8]) -> u64 {
    xxh3_64_with_features(data, 0, CpuFeatures::cached())
}

/// Computes the 64-bit XXH3 hash of `data` with an explicit `seed`.
#[must_use]
#[inline]
pub fn xxh3_64_with_seed(data: &[u8], seed: u64) -> u64 {
    xxh3_64_with_features(data, seed, CpuFeatures::cached())
}

/// Computes the 64-bit XXH3 hash of `data` with explicit `seed` and [`CpuFeatures`].
#[must_use]
pub fn xxh3_64_with_features(data: &[u8], seed: u64, features: CpuFeatures) -> u64 {
    let features = features.intersection(CpuFeatures::cached());
    if data.len() <= 16 {
        return len_0to16_64b(data, &DEFAULT_SECRET, seed);
    }
    if data.len() <= 128 {
        return len_17to128_64b(data, &DEFAULT_SECRET, seed);
    }
    if data.len() <= MIDSIZE_MAX {
        return len_129to240_64b(data, &DEFAULT_SECRET, seed);
    }

    let mut acc = INIT_ACC;
    if seed == 0 {
        hash_long_internal_loop(&mut acc, data, &DEFAULT_SECRET, features);
        merge_accs(
            &acc,
            DEFAULT_SECRET.get(SECRET_MERGEACCS_START..).unwrap_or(&[]),
            (data.len() as u64).wrapping_mul(PRIME64_1),
        )
    } else {
        let custom = init_custom_secret(seed);
        hash_long_internal_loop(&mut acc, data, &custom, features);
        merge_accs(
            &acc,
            custom.get(SECRET_MERGEACCS_START..).unwrap_or(&[]),
            (data.len() as u64).wrapping_mul(PRIME64_1),
        )
    }
}

// =============================================================================
// XXH3-128
// =============================================================================

#[inline]
fn len_1to3_128b(input: &[u8], secret: &[u8], seed: u64) -> u128 {
    let c1 = u32::from(input.first().copied().unwrap_or(0));
    let c2 = u32::from(input.get(input.len() >> 1).copied().unwrap_or(0));
    let c3 = u32::from(input.last().copied().unwrap_or(0));
    #[allow(clippy::cast_possible_truncation)]
    let combined_lo = (c1 << 16) | (c2 << 24) | c3 | ((input.len() as u32) << 8);
    let combined_hi = combined_lo.swap_bytes().rotate_left(13);
    let flip_lo = u64::from(read_le_u32(secret, 0) ^ read_le_u32(secret, 4)).wrapping_add(seed);
    let flip_hi = u64::from(read_le_u32(secret, 8) ^ read_le_u32(secret, 12)).wrapping_sub(seed);
    let keyed_lo = u64::from(combined_lo) ^ flip_lo;
    let keyed_hi = u64::from(combined_hi) ^ flip_hi;
    let lo = avalanche_xxh64(keyed_lo);
    let hi = avalanche_xxh64(keyed_hi);
    u128::from(lo) | (u128::from(hi) << 64)
}

#[inline]
fn len_4to8_128b(input: &[u8], secret: &[u8], mut seed: u64) -> u128 {
    #[allow(clippy::cast_possible_truncation)]
    let low = (seed as u32).swap_bytes();
    seed ^= u64::from(low) << 32;
    let in_lo = read_le_u32(input, 0);
    let in_hi = read_le_u32(input, input.len() - 4);
    let in64 = u64::from(in_lo).wrapping_add(u64::from(in_hi) << 32);
    let bitflip = (read_le_u64(secret, 16) ^ read_le_u64(secret, 24)).wrapping_add(seed);
    let keyed = in64 ^ bitflip;
    let (mut m_lo, mut m_hi) =
        mul64_to128(keyed, PRIME64_1.wrapping_add((input.len() as u64) << 2));
    m_hi = m_hi.wrapping_add(m_lo << 1);
    m_lo ^= m_hi >> 3;
    m_lo = xorshift64(m_lo, 35);
    m_lo = m_lo.wrapping_mul(PRIME_MX2);
    m_lo = xorshift64(m_lo, 28);
    m_hi = avalanche(m_hi);
    u128::from(m_lo) | (u128::from(m_hi) << 64)
}

#[inline]
fn len_9to16_128b(input: &[u8], secret: &[u8], seed: u64) -> u128 {
    let flip_lo = (read_le_u64(secret, 32) ^ read_le_u64(secret, 40)).wrapping_sub(seed);
    let flip_hi = (read_le_u64(secret, 48) ^ read_le_u64(secret, 56)).wrapping_add(seed);
    let in_lo = read_le_u64(input, 0);
    let mut in_hi = read_le_u64(input, input.len() - 8);
    let (mut m_lo, mut m_hi) = mul64_to128(in_lo ^ in_hi ^ flip_lo, PRIME64_1);
    m_lo = m_lo.wrapping_add((input.len() as u64 - 1) << 54);
    in_hi ^= flip_hi;
    #[allow(clippy::cast_possible_truncation)]
    let in_hi_lo32 = in_hi as u32;
    m_hi = m_hi.wrapping_add(in_hi.wrapping_add(mul32_to64(in_hi_lo32, PRIME32_2.wrapping_sub(1))));
    m_lo ^= m_hi.swap_bytes();
    let (h_lo, mut h_hi) = mul64_to128(m_lo, PRIME64_2);
    h_hi = h_hi.wrapping_add(m_hi.wrapping_mul(PRIME64_2));
    let lo = avalanche(h_lo);
    let hi = avalanche(h_hi);
    u128::from(lo) | (u128::from(hi) << 64)
}

#[inline]
fn len_0to16_128b(input: &[u8], secret: &[u8], seed: u64) -> u128 {
    if input.len() > 8 {
        len_9to16_128b(input, secret, seed)
    } else if input.len() >= 4 {
        len_4to8_128b(input, secret, seed)
    } else if !input.is_empty() {
        len_1to3_128b(input, secret, seed)
    } else {
        let flip_lo = read_le_u64(secret, 64) ^ read_le_u64(secret, 72);
        let flip_hi = read_le_u64(secret, 80) ^ read_le_u64(secret, 88);
        let lo = avalanche_xxh64(seed ^ flip_lo);
        let hi = avalanche_xxh64(seed ^ flip_hi);
        u128::from(lo) | (u128::from(hi) << 64)
    }
}

#[inline]
fn len_17to128_128b(input: &[u8], secret: &[u8], seed: u64) -> u128 {
    let len = input.len();
    let mut acc = ((len as u64).wrapping_mul(PRIME64_1), 0u64);
    if len > 32 {
        if len > 64 {
            if len > 96 {
                acc = mix32b(
                    acc,
                    input.get(48..).unwrap_or(&[]),
                    input.get(len - 64..).unwrap_or(&[]),
                    secret.get(96..).unwrap_or(&[]),
                    seed,
                );
            }
            acc = mix32b(
                acc,
                input.get(32..).unwrap_or(&[]),
                input.get(len - 48..).unwrap_or(&[]),
                secret.get(64..).unwrap_or(&[]),
                seed,
            );
        }
        acc = mix32b(
            acc,
            input.get(16..).unwrap_or(&[]),
            input.get(len - 32..).unwrap_or(&[]),
            secret.get(32..).unwrap_or(&[]),
            seed,
        );
    }
    acc = mix32b(
        acc,
        input,
        input.get(len - 16..).unwrap_or(&[]),
        secret,
        seed,
    );
    let lo = avalanche(acc.0.wrapping_add(acc.1));
    let hi = avalanche(
        acc.0
            .wrapping_mul(PRIME64_1)
            .wrapping_add(acc.1.wrapping_mul(PRIME64_4))
            .wrapping_add((len as u64).wrapping_sub(seed).wrapping_mul(PRIME64_2)),
    )
    .wrapping_neg();
    u128::from(lo) | (u128::from(hi) << 64)
}

#[inline]
fn len_129to240_128b(input: &[u8], secret: &[u8], seed: u64) -> u128 {
    let len = input.len();
    let nb_rounds = len / 32;
    let mut acc = ((len as u64).wrapping_mul(PRIME64_1), 0u64);
    let mut i = 0usize;
    while i < 4 {
        acc = mix32b(
            acc,
            input.get(32 * i..).unwrap_or(&[]),
            input.get(32 * i + 16..).unwrap_or(&[]),
            secret.get(32 * i..).unwrap_or(&[]),
            seed,
        );
        i += 1;
    }
    acc.0 = avalanche(acc.0);
    acc.1 = avalanche(acc.1);

    let mut j = 4usize;
    while j < nb_rounds {
        acc = mix32b(
            acc,
            input.get(32 * j..).unwrap_or(&[]),
            input.get(32 * j + 16..).unwrap_or(&[]),
            secret
                .get(MIDSIZE_STARTOFFSET + 32 * (j - 4)..)
                .unwrap_or(&[]),
            seed,
        );
        j += 1;
    }
    acc = mix32b(
        acc,
        input.get(len - 16..).unwrap_or(&[]),
        input.get(len - 32..).unwrap_or(&[]),
        secret.get(136 - MIDSIZE_LASTOFFSET - 16..).unwrap_or(&[]),
        0u64.wrapping_sub(seed),
    );
    let lo = avalanche(acc.0.wrapping_add(acc.1));
    let hi = avalanche(
        acc.0
            .wrapping_mul(PRIME64_1)
            .wrapping_add(acc.1.wrapping_mul(PRIME64_4))
            .wrapping_add((len as u64).wrapping_sub(seed).wrapping_mul(PRIME64_2)),
    )
    .wrapping_neg();
    u128::from(lo) | (u128::from(hi) << 64)
}

/// Computes the 128-bit XXH3 hash of `data` with seed `0`.
#[must_use]
#[inline]
pub fn xxh3_128(data: &[u8]) -> u128 {
    xxh3_128_with_features(data, 0, CpuFeatures::cached())
}

/// Computes the 128-bit XXH3 hash of `data` with an explicit `seed`.
#[must_use]
#[inline]
pub fn xxh3_128_with_seed(data: &[u8], seed: u64) -> u128 {
    xxh3_128_with_features(data, seed, CpuFeatures::cached())
}

/// Computes the 128-bit XXH3 hash of `data` with explicit `seed` and [`CpuFeatures`].
#[must_use]
pub fn xxh3_128_with_features(data: &[u8], seed: u64, features: CpuFeatures) -> u128 {
    let features = features.intersection(CpuFeatures::cached());
    if data.len() <= 16 {
        return len_0to16_128b(data, &DEFAULT_SECRET, seed);
    }
    if data.len() <= 128 {
        return len_17to128_128b(data, &DEFAULT_SECRET, seed);
    }
    if data.len() <= MIDSIZE_MAX {
        return len_129to240_128b(data, &DEFAULT_SECRET, seed);
    }

    let mut acc = INIT_ACC;
    let custom;
    let secret = if seed == 0 {
        &DEFAULT_SECRET
    } else {
        custom = init_custom_secret(seed);
        &custom
    };
    hash_long_internal_loop(&mut acc, data, secret, features);

    let lo = merge_accs(
        &acc,
        secret.get(SECRET_MERGEACCS_START..).unwrap_or(&[]),
        (data.len() as u64).wrapping_mul(PRIME64_1),
    );
    let hi = merge_accs(
        &acc,
        secret
            .get(SECRET_DEFAULT_SIZE - 64 - SECRET_MERGEACCS_START..)
            .unwrap_or(&[]),
        !(data.len() as u64).wrapping_mul(PRIME64_2),
    );
    u128::from(lo) | (u128::from(hi) << 64)
}

// =============================================================================
// Streaming XXH3 State (shared by 64-bit & 128-bit streaming hashers)
// =============================================================================

#[derive(Debug, Clone)]
struct Xxh3State {
    acc: [u64; 8],
    secret: [u8; SECRET_DEFAULT_SIZE],
    buf: [u8; INTERNAL_BUFFER_SIZE],
    buffered_size: usize,
    nb_stripes_so_far: usize,
    total_len: u64,
    seed: u64,
}

impl Xxh3State {
    fn new(seed: u64) -> Self {
        let secret = if seed == 0 {
            DEFAULT_SECRET
        } else {
            init_custom_secret(seed)
        };
        Self::with_precomputed_secret(seed, secret)
    }

    const fn with_precomputed_secret(seed: u64, secret: [u8; SECRET_DEFAULT_SIZE]) -> Self {
        Self {
            acc: INIT_ACC,
            secret,
            buf: [0u8; INTERNAL_BUFFER_SIZE],
            buffered_size: 0,
            nb_stripes_so_far: 0,
            total_len: 0,
            seed,
        }
    }

    fn consume_stripes(&mut self, input: &[u8], nb_stripes: usize, features: CpuFeatures) {
        let last_secret = self
            .secret
            .get(SECRET_DEFAULT_SIZE - STRIPE_LEN..)
            .unwrap_or(&[]);

        if NB_STRIPES_PER_BLOCK - self.nb_stripes_so_far <= nb_stripes {
            let stripes_to_end = NB_STRIPES_PER_BLOCK - self.nb_stripes_so_far;
            let stripes_after = nb_stripes - stripes_to_end;
            let sec_off = self.nb_stripes_so_far * SECRET_CONSUME_RATE;
            accumulate_stripes(
                &mut self.acc,
                input,
                self.secret.get(sec_off..).unwrap_or(&[]),
                stripes_to_end,
                features,
            );
            scramble_acc(&mut self.acc, last_secret, features);
            accumulate_stripes(
                &mut self.acc,
                input.get(stripes_to_end * STRIPE_LEN..).unwrap_or(&[]),
                &self.secret,
                stripes_after,
                features,
            );
            self.nb_stripes_so_far = stripes_after;
        } else {
            let sec_off = self.nb_stripes_so_far * SECRET_CONSUME_RATE;
            accumulate_stripes(
                &mut self.acc,
                input,
                self.secret.get(sec_off..).unwrap_or(&[]),
                nb_stripes,
                features,
            );
            self.nb_stripes_so_far += nb_stripes;
        }
        invariant!(self.nb_stripes_so_far < NB_STRIPES_PER_BLOCK);
    }

    fn update(&mut self, input: &[u8], features: CpuFeatures) {
        if input.is_empty() {
            return;
        }
        self.total_len = self.total_len.wrapping_add(input.len() as u64);

        // Fast path: fits inside internal 256-byte buffer.
        if self.buffered_size + input.len() <= INTERNAL_BUFFER_SIZE {
            if let Some(dst) = self
                .buf
                .get_mut(self.buffered_size..self.buffered_size + input.len())
            {
                dst.copy_from_slice(input);
            }
            self.buffered_size += input.len();
            return;
        }

        let mut offset = 0usize;
        if self.buffered_size > 0 {
            let load_size = INTERNAL_BUFFER_SIZE - self.buffered_size;
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buffered_size..),
                input.get(..load_size),
            ) {
                dst.copy_from_slice(src);
            }
            offset += load_size;
            let buf_copy = self.buf;
            self.consume_stripes(&buf_copy, INTERNAL_BUFFER_STRIPES, features);
            self.buffered_size = 0;
        }

        let remaining = input.len() - offset;
        if remaining > INTERNAL_BUFFER_SIZE {
            let full_stripes = (remaining - 1) / STRIPE_LEN;
            let full_bytes = full_stripes * STRIPE_LEN;
            let block_len = NB_STRIPES_PER_BLOCK * STRIPE_LEN;
            let mut pos = offset;
            let end_full = offset + full_bytes;
            while end_full - pos >= block_len {
                let slice = input.get(pos..).unwrap_or(&[]);
                self.consume_stripes(slice, NB_STRIPES_PER_BLOCK, features);
                pos += block_len;
            }
            let rem_stripes = (end_full - pos) / STRIPE_LEN;
            if rem_stripes > 0 {
                let slice = input.get(pos..).unwrap_or(&[]);
                self.consume_stripes(slice, rem_stripes, features);
                pos += rem_stripes * STRIPE_LEN;
            }
            // Save the last 64 bytes right before `pos` at the end of `self.buf` so digest_long
            // can read the final overlapping stripe if `buffered_size < 64`.
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(INTERNAL_BUFFER_SIZE - STRIPE_LEN..),
                input.get(pos - STRIPE_LEN..pos),
            ) {
                dst.copy_from_slice(src);
            }
            offset = pos;
        }

        let tail = input.get(offset..).unwrap_or(&[]);
        if let Some(dst) = self.buf.get_mut(..tail.len()) {
            dst.copy_from_slice(tail);
        }
        self.buffered_size = tail.len();
        invariant!(self.buffered_size <= INTERNAL_BUFFER_SIZE);
    }

    fn digest_long(&self, features: CpuFeatures) -> [u64; 8] {
        let mut acc = self.acc;
        let mut nb_stripes_so_far = self.nb_stripes_so_far;
        let last_secret = self
            .secret
            .get(SECRET_DEFAULT_SIZE - STRIPE_LEN..)
            .unwrap_or(&[]);

        if self.buffered_size >= STRIPE_LEN {
            let nb_stripes = (self.buffered_size - 1) / STRIPE_LEN;
            if NB_STRIPES_PER_BLOCK - nb_stripes_so_far <= nb_stripes {
                let to_end = NB_STRIPES_PER_BLOCK - nb_stripes_so_far;
                let after = nb_stripes - to_end;
                accumulate_stripes(
                    &mut acc,
                    &self.buf,
                    self.secret
                        .get(nb_stripes_so_far * SECRET_CONSUME_RATE..)
                        .unwrap_or(&[]),
                    to_end,
                    features,
                );
                scramble_acc(&mut acc, last_secret, features);
                accumulate_stripes(
                    &mut acc,
                    self.buf.get(to_end * STRIPE_LEN..).unwrap_or(&[]),
                    &self.secret,
                    after,
                    features,
                );
            } else {
                accumulate_stripes(
                    &mut acc,
                    &self.buf,
                    self.secret
                        .get(nb_stripes_so_far * SECRET_CONSUME_RATE..)
                        .unwrap_or(&[]),
                    nb_stripes,
                    features,
                );
            }
            let last_stripe = self
                .buf
                .get(self.buffered_size - STRIPE_LEN..self.buffered_size)
                .unwrap_or(&[]);
            accumulate_stripes(
                &mut acc,
                last_stripe,
                self.secret
                    .get(SECRET_DEFAULT_SIZE - STRIPE_LEN - SECRET_LASTACC_START..)
                    .unwrap_or(&[]),
                1,
                features,
            );
        } else {
            let mut last_stripe = [0u8; STRIPE_LEN];
            let catchup = STRIPE_LEN - self.buffered_size;
            if let (Some(dst), Some(src)) = (
                last_stripe.get_mut(..catchup),
                self.buf
                    .get(INTERNAL_BUFFER_SIZE - catchup..INTERNAL_BUFFER_SIZE),
            ) {
                dst.copy_from_slice(src);
            }
            if let (Some(dst), Some(src)) = (
                last_stripe.get_mut(catchup..),
                self.buf.get(..self.buffered_size),
            ) {
                dst.copy_from_slice(src);
            }
            let _ = &mut nb_stripes_so_far;
            accumulate_stripes(
                &mut acc,
                &last_stripe,
                self.secret
                    .get(SECRET_DEFAULT_SIZE - STRIPE_LEN - SECRET_LASTACC_START..)
                    .unwrap_or(&[]),
                1,
                features,
            );
        }
        acc
    }

    fn finish_64(&self, features: CpuFeatures) -> u64 {
        if self.total_len <= MIDSIZE_MAX as u64 {
            #[allow(clippy::cast_possible_truncation)]
            let slice = self.buf.get(..self.total_len as usize).unwrap_or(&[]);
            return xxh3_64_with_features(slice, self.seed, features);
        }
        let acc = self.digest_long(features);
        merge_accs(
            &acc,
            self.secret.get(SECRET_MERGEACCS_START..).unwrap_or(&[]),
            self.total_len.wrapping_mul(PRIME64_1),
        )
    }

    fn finish_128(&self, features: CpuFeatures) -> u128 {
        if self.total_len <= MIDSIZE_MAX as u64 {
            #[allow(clippy::cast_possible_truncation)]
            let slice = self.buf.get(..self.total_len as usize).unwrap_or(&[]);
            return xxh3_128_with_features(slice, self.seed, features);
        }
        let acc = self.digest_long(features);
        let lo = merge_accs(
            &acc,
            self.secret.get(SECRET_MERGEACCS_START..).unwrap_or(&[]),
            self.total_len.wrapping_mul(PRIME64_1),
        );
        let hi = merge_accs(
            &acc,
            self.secret
                .get(SECRET_DEFAULT_SIZE - 64 - SECRET_MERGEACCS_START..)
                .unwrap_or(&[]),
            !self.total_len.wrapping_mul(PRIME64_2),
        );
        u128::from(lo) | (u128::from(hi) << 64)
    }
}

/// Streaming 64-bit XXH3 hasher (also implements [`core::hash::Hasher`]).
#[derive(Debug, Clone)]
pub struct Xxh3Hasher64 {
    state: Xxh3State,
}

impl Default for Xxh3Hasher64 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Xxh3Hasher64 {
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::with_seed(0)
    }

    #[must_use]
    #[inline]
    pub fn with_seed(seed: u64) -> Self {
        Self {
            state: Xxh3State::new(seed),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data, CpuFeatures::cached());
    }

    #[must_use]
    #[inline]
    pub fn finalize(&self) -> u64 {
        self.state.finish_64(CpuFeatures::cached())
    }
}

impl Hasher for Xxh3Hasher64 {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.finalize()
    }
}

/// Streaming 128-bit XXH3 hasher.
#[derive(Debug, Clone)]
pub struct Xxh3Hasher128 {
    state: Xxh3State,
}

impl Default for Xxh3Hasher128 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Xxh3Hasher128 {
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::with_seed(0)
    }

    #[must_use]
    #[inline]
    pub fn with_seed(seed: u64) -> Self {
        Self {
            state: Xxh3State::new(seed),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data, CpuFeatures::cached());
    }

    #[must_use]
    #[inline]
    pub fn finalize(&self) -> u128 {
        self.state.finish_128(CpuFeatures::cached())
    }
}

/// Explicit-seed [`BuildHasher`] producing [`Xxh3Hasher64`] (precomputes custom secret once).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xxh3BuildHasher {
    seed: u64,
    secret: [u8; SECRET_DEFAULT_SIZE],
}

impl Default for Xxh3BuildHasher {
    #[inline]
    fn default() -> Self {
        Self::new(0)
    }
}

impl Xxh3BuildHasher {
    #[must_use]
    #[inline]
    pub fn new(seed: u64) -> Self {
        let secret = if seed == 0 {
            DEFAULT_SECRET
        } else {
            init_custom_secret(seed)
        };
        Self { seed, secret }
    }
}

impl BuildHasher for Xxh3BuildHasher {
    type Hasher = Xxh3Hasher64;

    #[inline]
    fn build_hasher(&self) -> Xxh3Hasher64 {
        Xxh3Hasher64 {
            state: Xxh3State::with_precomputed_secret(self.seed, self.secret),
        }
    }
}
