use core::fmt;

use carbyne_sys::{CpuFeatures, invariant};

/// Error returned when validating UTF-8 byte sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Utf8Error {
    /// Byte offset up to which the input is valid UTF-8.
    pub valid_up_to: usize,

    /// Length of the invalid sequence, or `None` if an incomplete multi-byte sequence hit EOF.
    pub error_len: Option<u8>,
}

impl fmt::Display for Utf8Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid UTF-8 at byte {}", self.valid_up_to)
    }
}

impl core::error::Error for Utf8Error {}

// =============================================================================
// Portable SWAR / scalar kernels
// =============================================================================

#[inline]
const fn has_zero_byte(v: u64) -> u64 {
    v.wrapping_sub(0x0101_0101_0101_0101) & !v & 0x8080_8080_8080_8080
}

#[inline]
const fn splat_u64(b: u8) -> u64 {
    (b as u64).wrapping_mul(0x0101_0101_0101_0101)
}

#[must_use]
fn memchr_scalar(haystack: &[u8], n1: u8) -> Option<usize> {
    let splat = splat_u64(n1);
    let (chunks, rem) = haystack.as_chunks::<8>();
    for (ci, &chunk) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(chunk);
        let mask = has_zero_byte(word ^ splat);
        if mask != 0 {
            let lane = (mask.trailing_zeros() >> 3) as usize;
            return Some(ci * 8 + lane);
        }
    }

    let base = chunks.len() * 8;
    for (i, &b) in rem.iter().enumerate() {
        if b == n1 {
            return Some(base + i);
        }
    }

    None
}

#[must_use]
fn memchr2_scalar(haystack: &[u8], n1: u8, n2: u8) -> Option<usize> {
    let s1 = splat_u64(n1);
    let s2 = splat_u64(n2);
    let (chunks, rem) = haystack.as_chunks::<8>();

    for (ci, &chunk) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(chunk);
        let mask = has_zero_byte(word ^ s1) | has_zero_byte(word ^ s2);
        if mask != 0 {
            let lane = (mask.trailing_zeros() >> 3) as usize;
            return Some(ci * 8 + lane);
        }
    }

    let base = chunks.len() * 8;
    for (i, &b) in rem.iter().enumerate() {
        if b == n1 || b == n2 {
            return Some(base + i);
        }
    }

    None
}

#[must_use]
fn memchr3_scalar(haystack: &[u8], n1: u8, n2: u8, n3: u8) -> Option<usize> {
    let s1 = splat_u64(n1);
    let s2 = splat_u64(n2);
    let s3 = splat_u64(n3);
    let (chunks, rem) = haystack.as_chunks::<8>();

    for (ci, &chunk) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(chunk);
        let mask = has_zero_byte(word ^ s1) | has_zero_byte(word ^ s2) | has_zero_byte(word ^ s3);
        if mask != 0 {
            let lane = (mask.trailing_zeros() >> 3) as usize;
            return Some(ci * 8 + lane);
        }
    }

    let base = chunks.len() * 8;
    for (i, &b) in rem.iter().enumerate() {
        if b == n1 || b == n2 || b == n3 {
            return Some(base + i);
        }
    }

    None
}

// =============================================================================
// SSE2 (x86-64-v1 baseline) & AVX2 (.carbyne_isa) kernels
// =============================================================================

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
fn load_m128i(chunk: &[u8; 16]) -> core::arch::x86_64::__m128i {
    // SAFETY: `chunk` has 16 readable bytes for an unaligned load.
    unsafe { core::arch::x86_64::_mm_loadu_si128(chunk.as_ptr().cast()) }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline]
#[allow(unsafe_code, clippy::cast_ptr_alignment)]
fn __carbyne_isa_avx2_load_m256i(chunk: &[u8; 32]) -> core::arch::x86_64::__m256i {
    // SAFETY: `chunk` has 32 readable bytes for an unaligned load.
    unsafe { core::arch::x86_64::_mm256_loadu_si256(chunk.as_ptr().cast()) }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
#[allow(clippy::cast_possible_wrap)]
fn memchr_sse2(haystack: &[u8], n1: u8) -> Option<usize> {
    use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_movemask_epi8, _mm_set1_epi8};

    let v1 = _mm_set1_epi8(n1 as i8);
    let (chunks, rem) = haystack.as_chunks::<16>();
    for (ci, chunk) in chunks.iter().enumerate() {
        let mask = _mm_movemask_epi8(_mm_cmpeq_epi8(load_m128i(chunk), v1));
        if mask != 0 {
            return Some(ci * 16 + mask.trailing_zeros() as usize);
        }
    }

    let base = chunks.len() * 16;
    for (i, &b) in rem.iter().enumerate() {
        if b == n1 {
            return Some(base + i);
        }
    }

    None
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
#[allow(clippy::cast_possible_wrap)]
fn memchr2_sse2(haystack: &[u8], n1: u8, n2: u8) -> Option<usize> {
    use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8};

    let v1 = _mm_set1_epi8(n1 as i8);
    let v2 = _mm_set1_epi8(n2 as i8);
    let (chunks, rem) = haystack.as_chunks::<16>();

    for (ci, chunk) in chunks.iter().enumerate() {
        let vec = load_m128i(chunk);
        let eq = _mm_or_si128(_mm_cmpeq_epi8(vec, v1), _mm_cmpeq_epi8(vec, v2));
        let mask = _mm_movemask_epi8(eq);
        if mask != 0 {
            return Some(ci * 16 + mask.trailing_zeros() as usize);
        }
    }

    let base = chunks.len() * 16;
    for (i, &b) in rem.iter().enumerate() {
        if b == n1 || b == n2 {
            return Some(base + i);
        }
    }

    None
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
#[allow(clippy::cast_possible_wrap)]
fn memchr3_sse2(haystack: &[u8], n1: u8, n2: u8, n3: u8) -> Option<usize> {
    use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8};

    let v1 = _mm_set1_epi8(n1 as i8);
    let v2 = _mm_set1_epi8(n2 as i8);
    let v3 = _mm_set1_epi8(n3 as i8);
    let (chunks, rem) = haystack.as_chunks::<16>();

    for (ci, chunk) in chunks.iter().enumerate() {
        let vec = load_m128i(chunk);
        let eq12 = _mm_or_si128(_mm_cmpeq_epi8(vec, v1), _mm_cmpeq_epi8(vec, v2));
        let eq = _mm_or_si128(eq12, _mm_cmpeq_epi8(vec, v3));
        let mask = _mm_movemask_epi8(eq);
        if mask != 0 {
            return Some(ci * 16 + mask.trailing_zeros() as usize);
        }
    }

    let base = chunks.len() * 16;
    for (i, &b) in rem.iter().enumerate() {
        if b == n1 || b == n2 || b == n3 {
            return Some(base + i);
        }
    }

    None
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_possible_wrap)]
fn __carbyne_isa_avx2_memchr(haystack: &[u8], n1: u8) -> Option<usize> {
    use core::arch::x86_64::{_mm256_cmpeq_epi8, _mm256_movemask_epi8, _mm256_set1_epi8};

    let v1 = _mm256_set1_epi8(n1 as i8);
    let (chunks, rem) = haystack.as_chunks::<32>();
    for (ci, chunk) in chunks.iter().enumerate() {
        let mask =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(__carbyne_isa_avx2_load_m256i(chunk), v1));
        if mask != 0 {
            return Some(ci * 32 + mask.trailing_zeros() as usize);
        }
    }

    let base = chunks.len() * 32;
    memchr_sse2(rem, n1).map(|off| base + off)
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_possible_wrap)]
fn __carbyne_isa_avx2_memchr2(haystack: &[u8], n1: u8, n2: u8) -> Option<usize> {
    use core::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi8,
    };

    let v1 = _mm256_set1_epi8(n1 as i8);
    let v2 = _mm256_set1_epi8(n2 as i8);
    let (chunks, rem) = haystack.as_chunks::<32>();

    for (ci, chunk) in chunks.iter().enumerate() {
        let vec = __carbyne_isa_avx2_load_m256i(chunk);
        let eq = _mm256_or_si256(_mm256_cmpeq_epi8(vec, v1), _mm256_cmpeq_epi8(vec, v2));
        let mask = _mm256_movemask_epi8(eq);
        if mask != 0 {
            return Some(ci * 32 + mask.trailing_zeros() as usize);
        }
    }

    let base = chunks.len() * 32;
    memchr2_sse2(rem, n1, n2).map(|off| base + off)
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::cast_possible_wrap)]
fn __carbyne_isa_avx2_memchr3(haystack: &[u8], n1: u8, n2: u8, n3: u8) -> Option<usize> {
    use core::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi8,
    };

    let v1 = _mm256_set1_epi8(n1 as i8);
    let v2 = _mm256_set1_epi8(n2 as i8);
    let v3 = _mm256_set1_epi8(n3 as i8);
    let (chunks, rem) = haystack.as_chunks::<32>();

    for (ci, chunk) in chunks.iter().enumerate() {
        let vec = __carbyne_isa_avx2_load_m256i(chunk);
        let eq12 = _mm256_or_si256(_mm256_cmpeq_epi8(vec, v1), _mm256_cmpeq_epi8(vec, v2));
        let eq = _mm256_or_si256(eq12, _mm256_cmpeq_epi8(vec, v3));
        let mask = _mm256_movemask_epi8(eq);
        if mask != 0 {
            return Some(ci * 32 + mask.trailing_zeros() as usize);
        }
    }

    let base = chunks.len() * 32;
    memchr3_sse2(rem, n1, n2, n3).map(|off| base + off)
}

// =============================================================================
// Public byte & substring search API
// =============================================================================

/// Finds the first occurrence of `needle` in `haystack`.
#[must_use]
#[inline]
pub fn memchr(haystack: &[u8], needle: u8) -> Option<usize> {
    memchr_with_features(haystack, needle, CpuFeatures::cached())
}

/// Finds the first occurrence of `needle` in `haystack` using explicit [`CpuFeatures`].
#[must_use]
#[inline]
pub fn memchr_with_features(haystack: &[u8], needle: u8, features: CpuFeatures) -> Option<usize> {
    let features = features.intersection(CpuFeatures::cached());
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    {
        if haystack.len() >= 32 && features.has_x86_avx2() {
            // SAFETY: `features` confirmed AVX2 support on this CPU.
            #[allow(unsafe_code)]
            return unsafe { __carbyne_isa_avx2_memchr(haystack, needle) };
        }

        if haystack.len() >= 16 && features.contains(CpuFeatures::X86_SSE2) {
            // SAFETY: `SSE2` is mandatory on `x86_64` and confirmed by `features`.
            #[allow(unsafe_code)]
            return unsafe { memchr_sse2(haystack, needle) };
        }
    }

    let _ = features;
    memchr_scalar(haystack, needle)
}

/// Finds the last occurrence of `needle` in `haystack`.
#[must_use]
#[inline]
pub fn memrchr(haystack: &[u8], needle: u8) -> Option<usize> {
    let mut i = haystack.len();
    let splat = splat_u64(needle);
    while i >= 8 {
        i -= 8;
        if let Some(slice) = haystack.get(i..i + 8) {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(slice);
            let mask = has_zero_byte(u64::from_be_bytes(arr) ^ splat);

            if mask != 0 {
                let lane = 7 - (mask.trailing_zeros() >> 3) as usize;
                return Some(i + lane);
            }
        }
    }

    while i > 0 {
        i -= 1;
        if haystack.get(i).copied() == Some(needle) {
            return Some(i);
        }
    }

    None
}

/// Finds the first occurrence of either `n1` or `n2` in `haystack`.
#[must_use]
#[inline]
pub fn memchr2(haystack: &[u8], n1: u8, n2: u8) -> Option<usize> {
    memchr2_with_features(haystack, n1, n2, CpuFeatures::cached())
}

/// Finds the first occurrence of `n1` or `n2` in `haystack` using explicit [`CpuFeatures`].
#[must_use]
#[inline]
pub fn memchr2_with_features(
    haystack: &[u8],
    n1: u8,
    n2: u8,
    features: CpuFeatures,
) -> Option<usize> {
    let features = features.intersection(CpuFeatures::cached());
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    {
        if haystack.len() >= 32 && features.has_x86_avx2() {
            // SAFETY: `features` confirmed AVX2 support on this CPU.
            #[allow(unsafe_code)]
            return unsafe { __carbyne_isa_avx2_memchr2(haystack, n1, n2) };
        }

        if haystack.len() >= 16 && features.contains(CpuFeatures::X86_SSE2) {
            // SAFETY: `SSE2` is mandatory on `x86_64` and confirmed by `features`.
            #[allow(unsafe_code)]
            return unsafe { memchr2_sse2(haystack, n1, n2) };
        }
    }

    let _ = features;
    memchr2_scalar(haystack, n1, n2)
}

/// Finds the first occurrence of `n1`, `n2`, or `n3` in `haystack`.
#[must_use]
#[inline]
pub fn memchr3(haystack: &[u8], n1: u8, n2: u8, n3: u8) -> Option<usize> {
    memchr3_with_features(haystack, n1, n2, n3, CpuFeatures::cached())
}

/// Finds the first occurrence of `n1`, `n2`, or `n3` in `haystack` using explicit [`CpuFeatures`].
#[must_use]
#[inline]
pub fn memchr3_with_features(
    haystack: &[u8],
    n1: u8,
    n2: u8,
    n3: u8,
    features: CpuFeatures,
) -> Option<usize> {
    let features = features.intersection(CpuFeatures::cached());
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    {
        if haystack.len() >= 32 && features.has_x86_avx2() {
            // SAFETY: `features` confirmed AVX2 support on this CPU.
            #[allow(unsafe_code)]
            return unsafe { __carbyne_isa_avx2_memchr3(haystack, n1, n2, n3) };
        }

        if haystack.len() >= 16 && features.contains(CpuFeatures::X86_SSE2) {
            // SAFETY: `SSE2` is mandatory on `x86_64` and confirmed by `features`.
            #[allow(unsafe_code)]
            return unsafe { memchr3_sse2(haystack, n1, n2, n3) };
        }
    }

    let _ = features;
    memchr3_scalar(haystack, n1, n2, n3)
}

/// Fast SIMD scan for the first `\r\n` sequence in `haystack`, returning the index of `\r`.
#[must_use]
#[inline]
pub fn find_crlf(haystack: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    while pos + 1 < haystack.len() {
        let rem = haystack.get(pos..haystack.len() - 1)?;
        let off = memchr(rem, b'\r')?;
        let idx = pos + off;
        if haystack.get(idx + 1).copied() == Some(b'\n') {
            return Some(idx);
        }

        pos = idx + 1;
    }

    None
}

/// Two-Way critical factorization (Crochemore & Perrin) for guaranteed `O(n + m)` substring search.
#[allow(clippy::many_single_char_names)]
fn maximal_suffix(needle: &[u8], reverse: bool) -> (usize, usize) {
    let n = needle.len();
    let mut ms: usize = 0;
    let mut ms_valid = false;
    let mut j: usize = 0;
    let mut k: usize = 1;
    let mut p: usize = 1;

    while j + k < n {
        let a = needle.get(j + k).copied().unwrap_or(0);
        let b = if ms_valid {
            needle.get(ms + k).copied().unwrap_or(0)
        } else {
            needle.get(k - 1).copied().unwrap_or(0)
        };

        let lt = if reverse { a > b } else { a < b };
        if lt {
            j += k;
            k = 1;
            p = if ms_valid { j - ms } else { j + 1 };
        } else if a == b {
            if k == p {
                j += p;
                k = 1;
            } else {
                k += 1;
            }
        } else {
            ms = j;
            ms_valid = true;
            j += 1;
            k = 1;
            p = 1;
        }
    }

    let split = if ms_valid { ms + 1 } else { 0 };
    (split, p)
}

#[allow(clippy::many_single_char_names)]
fn memmem_two_way(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let n = haystack.len();
    let m = needle.len();
    invariant!(m >= 2 && m <= n);

    let (ell_a, p_a) = maximal_suffix(needle, false);
    let (ell_b, p_b) = maximal_suffix(needle, true);
    let (ell, period) = if ell_a >= ell_b {
        (ell_a, p_a)
    } else {
        (ell_b, p_b)
    };

    let periodic = ell <= m / 2 && needle.get(..ell) == needle.get(period..period + ell);

    if periodic {
        let mut pos = 0usize;
        let mut memory = 0usize;
        while pos + m <= n {
            let mut i = ell.max(memory);
            while i < m && needle.get(i) == haystack.get(pos + i) {
                i += 1;
            }

            if i < m {
                pos += i - ell + 1;
                memory = 0;
            } else {
                let mut j = ell;
                while j > memory && needle.get(j - 1) == haystack.get(pos + j - 1) {
                    j -= 1;
                }

                if j <= memory {
                    return Some(pos);
                }

                pos += period;
                memory = m - period;
            }
        }
    } else {
        let q = ell.max(m - ell) + 1;
        let mut pos = 0usize;
        while pos + m <= n {
            let mut i = ell;
            while i < m && needle.get(i) == haystack.get(pos + i) {
                i += 1;
            }

            if i < m {
                pos += i - ell + 1;
            } else {
                let mut j = ell;
                while j > 0 && needle.get(j - 1) == haystack.get(pos + j - 1) {
                    j -= 1;
                }

                if j == 0 {
                    return Some(pos);
                }

                pos += q;
            }
        }
    }

    None
}

/// Finds the first occurrence of `needle` in `haystack` (SIMD fast path + linear Two-Way fallback).
#[must_use]
pub fn memmem(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }

    if needle.len() > haystack.len() {
        return None;
    }

    let first = needle.first().copied()?;
    if needle.len() == 1 {
        return memchr(haystack, first);
    }

    let last = needle.last().copied()?;
    let last_off = needle.len() - 1;
    let limit = haystack.len() - last_off;
    let mut pos = 0usize;
    let mut false_positives = 0usize;

    // Fast SIMD filter on first byte + last byte check; fall back to Two-Way if pathological.
    while pos < limit {
        let window = haystack.get(pos..limit)?;
        let rel = memchr(window, first)?;
        let idx = pos + rel;

        if haystack.get(idx + last_off).copied() == Some(last) {
            if haystack.get(idx..idx + needle.len()) == Some(needle) {
                return Some(idx);
            }

            false_positives += 1;
            if false_positives >= 32 {
                let rem = haystack.get(idx + 1..)?;
                if rem.len() < needle.len() {
                    return None;
                }

                return memmem_two_way(rem, needle).map(|off| idx + 1 + off);
            }
        }

        pos = idx + 1;
    }

    None
}

/// Finds the last occurrence of `needle` in `haystack` (SIMD fast path + linear Two-Way fallback).
#[must_use]
pub fn rmemmem(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }

    if needle.len() > haystack.len() {
        return None;
    }

    let first = needle.first().copied()?;
    if needle.len() == 1 {
        return memrchr(haystack, first);
    }

    let last = needle.last().copied()?;
    let last_off = needle.len() - 1;
    let mut end = haystack.len() - last_off;
    let mut false_positives = 0usize;

    while end > 0 {
        let prefix = haystack.get(..end)?;
        let idx = memrchr(prefix, first)?;
        if haystack.get(idx + last_off).copied() == Some(last) {
            if haystack.get(idx..idx + needle.len()) == Some(needle) {
                return Some(idx);
            }

            false_positives += 1;
            if false_positives >= 32 {
                // Linear-time fallback: scan forward through the remaining prefix `[0..idx + last_off]`
                // with `memmem_two_way`, tracking the rightmost match in `O(n + m)`.
                let bound = idx + last_off;
                let mut cur = 0usize;
                let mut rightmost = None;

                while cur + needle.len() <= bound {
                    let slice = haystack.get(cur..bound)?;
                    let Some(rel) = memmem_two_way(slice, needle) else {
                        break;
                    };

                    let found = cur + rel;
                    rightmost = Some(found);
                    cur = found + 1;
                }

                return rightmost;
            }
        }

        end = idx;
    }

    None
}

// =============================================================================
// Fast ASCII & UTF-8 validation
// =============================================================================

/// Returns `true` if every byte in `bytes` is 7-bit ASCII (`< 0x80`).
#[must_use]
#[inline]
pub fn is_ascii(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut acc = 0u64;
    for &c in chunks {
        acc |= u64::from_le_bytes(c);
    }

    if (acc & 0x8080_8080_8080_8080) != 0 {
        return false;
    }

    for &b in rem {
        if b >= 0x80 {
            return false;
        }
    }

    true
}

/// Validates `bytes` as strict RFC 3629 UTF-8.
#[inline]
pub fn validate_utf8(bytes: &[u8]) -> Result<&str, Utf8Error> {
    core::str::from_utf8(bytes).map_err(|e| Utf8Error {
        valid_up_to: e.valid_up_to(),
        error_len: e.error_len().and_then(|n| u8::try_from(n).ok()),
    })
}

/// Fast ASCII case-insensitive byte-slice equality.
#[must_use]
#[inline]
pub const fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}
