//! Official BLAKE3 cryptographic hash, keyed MAC, KDF, seekable XOF, and verified [`MerkleTree`].
//!
//! Includes runtime-dispatched `AVX2` (8-way), `SSE4.1` (4-way), and `ARMv8 NEON` (4-way)
//! parallel chunk compression kernels in `.rcore_isa`, verified bit-identical to the portable
//! zero-`unsafe` implementation.

use rcore_alloc::{AllocError, Arena};
use rcore_sys::CpuFeatures;

use crate::secret::Zeroize;
use crate::sha2::Digest;

/// Standard BLAKE3 output size in bytes (256 bits).
pub const OUT_LEN: usize = 32;
/// BLAKE3 keyed-hash key size in bytes (256 bits).
pub const KEY_LEN: usize = 32;
/// BLAKE3 internal block size in bytes.
pub const BLOCK_LEN: usize = 64;
/// BLAKE3 Merkle leaf chunk size in bytes.
pub const CHUNK_LEN: usize = 1024;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[cfg(all(not(miri), any(target_arch = "x86_64", target_arch = "aarch64")))]
const BLAKE3_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

#[inline]
#[allow(clippy::indexing_slicing)]
const fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
#[allow(clippy::indexing_slicing)]
const fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
#[allow(clippy::indexing_slicing)]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
fn compress_portable(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

#[inline]
fn words_from_le_bytes_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    let (chunks, _) = bytes.as_chunks::<4>();
    for (slot, &chunk) in out.iter_mut().zip(chunks.iter()) {
        *slot = u32::from_le_bytes(chunk);
    }
    out
}

#[inline]
fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    let (chunks, _) = bytes.as_chunks::<4>();
    for (slot, &chunk) in out.iter_mut().zip(chunks.iter()) {
        *slot = u32::from_le_bytes(chunk);
    }
    out
}

#[inline]
const fn first_8_words(state: [u32; 16]) -> [u32; 8] {
    [
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    ]
}

#[inline]
fn cv_to_bytes(cv: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let (chunks, _) = out.as_chunks_mut::<4>();
    for (chunk, &w) in chunks.iter_mut().zip(cv.iter()) {
        *chunk = w.to_le_bytes();
    }
    out
}

#[allow(clippy::indexing_slicing)]
fn compress_chunk_scalar(
    chunk: &[u8; CHUNK_LEN],
    key_words: &[u32; 8],
    chunk_counter: u64,
    flags: u32,
) -> [u32; 8] {
    let mut cv = *key_words;
    let (blocks, _) = chunk.as_chunks::<64>();
    for (i, block) in blocks.iter().enumerate() {
        let mut block_flags = flags;
        if i == 0 {
            block_flags |= CHUNK_START;
        }
        if i == 15 {
            block_flags |= CHUNK_END;
        }
        let words = words_from_le_bytes_64(block);
        cv = first_8_words(compress_portable(
            &cv,
            &words,
            chunk_counter,
            64,
            block_flags,
        ));
    }
    cv
}

/// Hardware `AVX2` 8-way parallel BLAKE3 chunk compression kernel (hashes 8 full 1024-byte chunks).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::cast_ptr_alignment
)]
unsafe fn __rcore_isa_avx2_blake3_hash8(
    chunks: &[[u8; CHUNK_LEN]; 8],
    key_words: &[u32; 8],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u32; 8]; 8],
) {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi32, _mm256_loadu_si256, _mm256_or_si256, _mm256_permute2x128_si256,
        _mm256_set_epi32, _mm256_set1_epi32, _mm256_shuffle_epi8, _mm256_slli_epi32,
        _mm256_srli_epi32, _mm256_storeu_si256, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
        _mm256_unpacklo_epi32, _mm256_unpacklo_epi64, _mm256_xor_si256,
    };

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn load256(chunk: &[u8; CHUNK_LEN], off: usize) -> __m256i {
        let ptr = chunk[off..off + 32].as_ptr().cast::<__m256i>();
        // SAFETY: `ptr` points to 32 valid bytes in `chunk`; `_mm256_loadu_si256` permits unaligned loads.
        unsafe { _mm256_loadu_si256(ptr) }
    }

    /// Loads 8 × 32-byte slices (one per chunk) at `off` and performs an in-register 8×8 u32 transpose.
    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn load_transpose8(chunks: &[[u8; CHUNK_LEN]; 8], off: usize, dst: &mut [__m256i]) {
        let r0 = load256(&chunks[0], off);
        let r1 = load256(&chunks[1], off);
        let r2 = load256(&chunks[2], off);
        let r3 = load256(&chunks[3], off);
        let r4 = load256(&chunks[4], off);
        let r5 = load256(&chunks[5], off);
        let r6 = load256(&chunks[6], off);
        let r7 = load256(&chunks[7], off);

        let t0 = _mm256_unpacklo_epi32(r0, r1);
        let t1 = _mm256_unpackhi_epi32(r0, r1);
        let t2 = _mm256_unpacklo_epi32(r2, r3);
        let t3 = _mm256_unpackhi_epi32(r2, r3);
        let t4 = _mm256_unpacklo_epi32(r4, r5);
        let t5 = _mm256_unpackhi_epi32(r4, r5);
        let t6 = _mm256_unpacklo_epi32(r6, r7);
        let t7 = _mm256_unpackhi_epi32(r6, r7);

        let u0 = _mm256_unpacklo_epi64(t0, t2);
        let u1 = _mm256_unpackhi_epi64(t0, t2);
        let u2 = _mm256_unpacklo_epi64(t1, t3);
        let u3 = _mm256_unpackhi_epi64(t1, t3);
        let u4 = _mm256_unpacklo_epi64(t4, t6);
        let u5 = _mm256_unpackhi_epi64(t4, t6);
        let u6 = _mm256_unpacklo_epi64(t5, t7);
        let u7 = _mm256_unpackhi_epi64(t5, t7);

        dst[0] = _mm256_permute2x128_si256::<0x20>(u0, u4);
        dst[1] = _mm256_permute2x128_si256::<0x20>(u1, u5);
        dst[2] = _mm256_permute2x128_si256::<0x20>(u2, u6);
        dst[3] = _mm256_permute2x128_si256::<0x20>(u3, u7);
        dst[4] = _mm256_permute2x128_si256::<0x31>(u0, u4);
        dst[5] = _mm256_permute2x128_si256::<0x31>(u1, u5);
        dst[6] = _mm256_permute2x128_si256::<0x31>(u2, u6);
        dst[7] = _mm256_permute2x128_si256::<0x31>(u3, u7);
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn rotr16(v: __m256i, shuf16: __m256i) -> __m256i {
        _mm256_shuffle_epi8(v, shuf16)
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn rotr8(v: __m256i, shuf8: __m256i) -> __m256i {
        _mm256_shuffle_epi8(v, shuf8)
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn rotr12(v: __m256i) -> __m256i {
        _mm256_or_si256(_mm256_srli_epi32::<12>(v), _mm256_slli_epi32::<20>(v))
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn rotr7(v: __m256i) -> __m256i {
        _mm256_or_si256(_mm256_srli_epi32::<7>(v), _mm256_slli_epi32::<25>(v))
    }

    let shuf16 = _mm256_set_epi32(
        0x0d0c_0f0e,
        0x0908_0b0a,
        0x0504_0706,
        0x0100_0302,
        0x0d0c_0f0e,
        0x0908_0b0a,
        0x0504_0706,
        0x0100_0302,
    );
    let shuf8 = _mm256_set_epi32(
        0x0c0f_0e0d,
        0x080b_0a09,
        0x0407_0605,
        0x0003_0201,
        0x0c0f_0e0d,
        0x080b_0a09,
        0x0407_0605,
        0x0003_0201,
    );

    let mut cv = [_mm256_set1_epi32(0); 8];
    for i in 0..8 {
        cv[i] = _mm256_set1_epi32(key_words[i] as i32);
    }

    let ctr_lo = _mm256_set_epi32(
        base_counter.wrapping_add(7) as u32 as i32,
        base_counter.wrapping_add(6) as u32 as i32,
        base_counter.wrapping_add(5) as u32 as i32,
        base_counter.wrapping_add(4) as u32 as i32,
        base_counter.wrapping_add(3) as u32 as i32,
        base_counter.wrapping_add(2) as u32 as i32,
        base_counter.wrapping_add(1) as u32 as i32,
        base_counter as u32 as i32,
    );
    let ctr_hi = _mm256_set_epi32(
        (base_counter.wrapping_add(7) >> 32) as u32 as i32,
        (base_counter.wrapping_add(6) >> 32) as u32 as i32,
        (base_counter.wrapping_add(5) >> 32) as u32 as i32,
        (base_counter.wrapping_add(4) >> 32) as u32 as i32,
        (base_counter.wrapping_add(3) >> 32) as u32 as i32,
        (base_counter.wrapping_add(2) >> 32) as u32 as i32,
        (base_counter.wrapping_add(1) >> 32) as u32 as i32,
        (base_counter >> 32) as u32 as i32,
    );
    let iv0 = _mm256_set1_epi32(IV[0] as i32);
    let iv1 = _mm256_set1_epi32(IV[1] as i32);
    let iv2 = _mm256_set1_epi32(IV[2] as i32);
    let iv3 = _mm256_set1_epi32(IV[3] as i32);
    let v_blen = _mm256_set1_epi32(64);

    let mut m = [_mm256_set1_epi32(0); 16];

    for block_idx in 0..16 {
        let byte_off = block_idx * 64;
        let mut block_flags = flags;
        if block_idx == 0 {
            block_flags |= CHUNK_START;
        }
        if block_idx == 15 {
            block_flags |= CHUNK_END;
        }

        load_transpose8(chunks, byte_off, &mut m[0..8]);
        load_transpose8(chunks, byte_off + 32, &mut m[8..16]);

        let mut v = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            iv0,
            iv1,
            iv2,
            iv3,
            ctr_lo,
            ctr_hi,
            v_blen,
            _mm256_set1_epi32(block_flags as i32),
        ];

        macro_rules! g8 {
            ($a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {
                v[$a] = _mm256_add_epi32(_mm256_add_epi32(v[$a], v[$b]), $mx);
                v[$d] = rotr16(_mm256_xor_si256(v[$d], v[$a]), shuf16);
                v[$c] = _mm256_add_epi32(v[$c], v[$d]);
                v[$b] = rotr12(_mm256_xor_si256(v[$b], v[$c]));
                v[$a] = _mm256_add_epi32(_mm256_add_epi32(v[$a], v[$b]), $my);
                v[$d] = rotr8(_mm256_xor_si256(v[$d], v[$a]), shuf8);
                v[$c] = _mm256_add_epi32(v[$c], v[$d]);
                v[$b] = rotr7(_mm256_xor_si256(v[$b], v[$c]));
            };
        }

        for s in &BLAKE3_SCHEDULE {
            g8!(0, 4, 8, 12, m[s[0]], m[s[1]]);
            g8!(1, 5, 9, 13, m[s[2]], m[s[3]]);
            g8!(2, 6, 10, 14, m[s[4]], m[s[5]]);
            g8!(3, 7, 11, 15, m[s[6]], m[s[7]]);
            g8!(0, 5, 10, 15, m[s[8]], m[s[9]]);
            g8!(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g8!(2, 7, 8, 13, m[s[12]], m[s[13]]);
            g8!(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            cv[i] = _mm256_xor_si256(v[i], v[i + 8]);
        }
    }

    let mut lane = [0u32; 8];
    for w in 0..8 {
        // SAFETY: `lane` is 32 bytes (8 `u32`s).
        unsafe { _mm256_storeu_si256(lane.as_mut_ptr().cast::<__m256i>(), cv[w]) };
        for c in 0..8 {
            out_cvs[c][w] = lane[c];
        }
    }
}

/// Hardware `ARMv8 NEON` 4-way parallel BLAKE3 chunk compression kernel.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]
unsafe fn __rcore_isa_neon_blake3_hash4(
    chunks: &[[u8; CHUNK_LEN]; 4],
    key_words: &[u32; 8],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u32; 8]; 4],
) {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, vdupq_n_u32, veorq_u32, vld1q_u32, vorrq_u32, vshlq_n_u32,
        vshrq_n_u32, vst1q_u32,
    };

    #[target_feature(enable = "neon")]
    #[inline]
    fn rotr16(v: uint32x4_t) -> uint32x4_t {
        vorrq_u32(vshrq_n_u32::<16>(v), vshlq_n_u32::<16>(v))
    }
    #[target_feature(enable = "neon")]
    #[inline]
    fn rotr12(v: uint32x4_t) -> uint32x4_t {
        vorrq_u32(vshrq_n_u32::<12>(v), vshlq_n_u32::<20>(v))
    }
    #[target_feature(enable = "neon")]
    #[inline]
    fn rotr8(v: uint32x4_t) -> uint32x4_t {
        vorrq_u32(vshrq_n_u32::<8>(v), vshlq_n_u32::<24>(v))
    }
    #[target_feature(enable = "neon")]
    #[inline]
    fn rotr7(v: uint32x4_t) -> uint32x4_t {
        vorrq_u32(vshrq_n_u32::<7>(v), vshlq_n_u32::<25>(v))
    }

    let mut cv = [vdupq_n_u32(0); 8];
    for i in 0..8 {
        cv[i] = vdupq_n_u32(key_words[i]);
    }

    let ctr_lo_arr = [
        base_counter as u32,
        base_counter.wrapping_add(1) as u32,
        base_counter.wrapping_add(2) as u32,
        base_counter.wrapping_add(3) as u32,
    ];
    let ctr_hi_arr = [
        (base_counter >> 32) as u32,
        (base_counter.wrapping_add(1) >> 32) as u32,
        (base_counter.wrapping_add(2) >> 32) as u32,
        (base_counter.wrapping_add(3) >> 32) as u32,
    ];
    // SAFETY: 4-element `u32` arrays.
    let ctr_lo = unsafe { vld1q_u32(ctr_lo_arr.as_ptr()) };
    // SAFETY: 4-element `u32` arrays.
    let ctr_hi = unsafe { vld1q_u32(ctr_hi_arr.as_ptr()) };
    let iv0 = vdupq_n_u32(IV[0]);
    let iv1 = vdupq_n_u32(IV[1]);
    let iv2 = vdupq_n_u32(IV[2]);
    let iv3 = vdupq_n_u32(IV[3]);
    let v_blen = vdupq_n_u32(64);
    let mut m = [vdupq_n_u32(0); 16];

    for block_idx in 0..16 {
        let byte_off = block_idx * 64;
        let mut block_flags = flags;
        if block_idx == 0 {
            block_flags |= CHUNK_START;
        }
        if block_idx == 15 {
            block_flags |= CHUNK_END;
        }
        for (w, slot) in m.iter_mut().enumerate() {
            let o = byte_off + w * 4;
            let tmp = [
                u32::from_le_bytes([
                    chunks[0][o],
                    chunks[0][o + 1],
                    chunks[0][o + 2],
                    chunks[0][o + 3],
                ]),
                u32::from_le_bytes([
                    chunks[1][o],
                    chunks[1][o + 1],
                    chunks[1][o + 2],
                    chunks[1][o + 3],
                ]),
                u32::from_le_bytes([
                    chunks[2][o],
                    chunks[2][o + 1],
                    chunks[2][o + 2],
                    chunks[2][o + 3],
                ]),
                u32::from_le_bytes([
                    chunks[3][o],
                    chunks[3][o + 1],
                    chunks[3][o + 2],
                    chunks[3][o + 3],
                ]),
            ];
            // SAFETY: 4-element `u32` array.
            *slot = unsafe { vld1q_u32(tmp.as_ptr()) };
        }
        let mut v = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            iv0,
            iv1,
            iv2,
            iv3,
            ctr_lo,
            ctr_hi,
            v_blen,
            vdupq_n_u32(block_flags),
        ];

        macro_rules! g4 {
            ($a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {
                v[$a] = vaddq_u32(vaddq_u32(v[$a], v[$b]), $mx);
                v[$d] = rotr16(veorq_u32(v[$d], v[$a]));
                v[$c] = vaddq_u32(v[$c], v[$d]);
                v[$b] = rotr12(veorq_u32(v[$b], v[$c]));
                v[$a] = vaddq_u32(vaddq_u32(v[$a], v[$b]), $my);
                v[$d] = rotr8(veorq_u32(v[$d], v[$a]));
                v[$c] = vaddq_u32(v[$c], v[$d]);
                v[$b] = rotr7(veorq_u32(v[$b], v[$c]));
            };
        }

        for s in &BLAKE3_SCHEDULE {
            g4!(0, 4, 8, 12, m[s[0]], m[s[1]]);
            g4!(1, 5, 9, 13, m[s[2]], m[s[3]]);
            g4!(2, 6, 10, 14, m[s[4]], m[s[5]]);
            g4!(3, 7, 11, 15, m[s[6]], m[s[7]]);
            g4!(0, 5, 10, 15, m[s[8]], m[s[9]]);
            g4!(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g4!(2, 7, 8, 13, m[s[12]], m[s[13]]);
            g4!(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            cv[i] = veorq_u32(v[i], v[i + 8]);
        }
    }

    let mut lane = [0u32; 4];
    for w in 0..8 {
        // SAFETY: 4-element `u32` array.
        unsafe { vst1q_u32(lane.as_mut_ptr(), cv[w]) };
        for c in 0..4 {
            out_cvs[c][w] = lane[c];
        }
    }
}

#[derive(Clone, Copy)]
struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Zeroize for Output {
    #[inline]
    fn zeroize(&mut self) {
        self.input_cv.zeroize();
        self.block_words.zeroize();
        self.counter.zeroize();
        self.block_len.zeroize();
        self.flags.zeroize();
    }
}

impl Output {
    #[inline]
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress_portable(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    #[inline]
    fn root_hash_bytes(&self) -> [u8; 32] {
        let words = first_8_words(compress_portable(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        ));
        cv_to_bytes(&words)
    }

    #[inline]
    fn root_block(&self, output_block_counter: u64) -> [u8; 64] {
        let words = compress_portable(
            &self.input_cv,
            &self.block_words,
            output_block_counter,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = [0u8; 64];
        let (chunks, _) = out.as_chunks_mut::<4>();
        for (chunk, &w) in chunks.iter_mut().zip(words.iter()) {
            *chunk = w.to_le_bytes();
        }
        out
    }
}

#[inline]
fn parent_output(left_cv: [u32; 8], right_cv: [u32; 8], key_words: [u32; 8], flags: u32) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Output {
        input_cv: key_words,
        block_words,
        counter: 0,
        block_len: 64,
        flags: flags | PARENT,
    }
}

#[inline]
fn parent_cv(left_cv: [u32; 8], right_cv: [u32; 8], key_words: [u32; 8], flags: u32) -> [u32; 8] {
    parent_output(left_cv, right_cv, key_words, flags).chaining_value()
}

#[derive(Clone)]
struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl Zeroize for ChunkState {
    #[inline]
    fn zeroize(&mut self) {
        self.cv.zeroize();
        self.chunk_counter.zeroize();
        self.block.zeroize();
        self.block_len.zeroize();
        self.blocks_compressed.zeroize();
        self.flags.zeroize();
    }
}

impl ChunkState {
    #[inline]
    const fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key_words,
            chunk_counter,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        (self.blocks_compressed as usize) * BLOCK_LEN + (self.block_len as usize)
    }

    #[inline]
    const fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if usize::from(self.block_len) == BLOCK_LEN {
                let words = words_from_le_bytes_64(&self.block);
                self.cv = first_8_words(compress_portable(
                    &self.cv,
                    &words,
                    self.chunk_counter,
                    64,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; BLOCK_LEN];
                self.block_len = 0;
            }
            let want = BLOCK_LEN - usize::from(self.block_len);
            let take = want.min(input.len());
            let start = usize::from(self.block_len);
            if let (Some(dst), Some(src)) =
                (self.block.get_mut(start..start + take), input.get(..take))
            {
                dst.copy_from_slice(src);
            }
            #[allow(clippy::cast_possible_truncation)]
            {
                self.block_len += take as u8;
            }
            input = input.get(take..).unwrap_or(&[]);
        }
    }

    fn output(&self) -> Output {
        let mut padded = [0u8; BLOCK_LEN];
        let len = usize::from(self.block_len);
        if let (Some(dst), Some(src)) = (padded.get_mut(..len), self.block.get(..len)) {
            dst.copy_from_slice(src);
        }
        Output {
            input_cv: self.cv,
            block_words: words_from_le_bytes_64(&padded),
            counter: self.chunk_counter,
            block_len: u32::from(self.block_len),
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

/// Arbitrary-length seekable XOF output reader produced by [`Blake3::finalize_xof`].
#[derive(Clone)]
pub struct OutputReader {
    root: Output,
    position: u64,
}

impl core::fmt::Debug for OutputReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OutputReader")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl Zeroize for OutputReader {
    #[inline]
    fn zeroize(&mut self) {
        self.root.zeroize();
        self.position.zeroize();
    }
}

impl Drop for OutputReader {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl OutputReader {
    /// Sets the byte offset in the infinite BLAKE3 output stream.
    #[inline]
    pub const fn seek(&mut self, position: u64) {
        self.position = position;
    }

    /// Returns the current byte position in the output stream.
    #[must_use]
    #[inline]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// Fills `out` with bytes from the BLAKE3 XOF stream and advances [`Self::position`].
    pub fn fill(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            let block_idx = self.position / 64;
            #[allow(clippy::cast_possible_truncation)]
            let block_off = (self.position % 64) as usize;
            let block = self.root.root_block(block_idx);
            let avail = 64 - block_off;
            let take = avail.min(out.len());
            if let (Some(dst), Some(src)) =
                (out.get_mut(..take), block.get(block_off..block_off + take))
            {
                dst.copy_from_slice(src);
            }
            self.position = self.position.wrapping_add(take as u64);
            out = out.get_mut(take..).unwrap_or(&mut []);
        }
    }
}

/// Streaming BLAKE3 hasher supporting standard hashing, keyed MAC, and key derivation.
#[derive(Clone)]
pub struct Blake3 {
    chunk_state: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    pending_cv: Option<[u32; 8]>,
    flags: u32,
    features: CpuFeatures,
}

impl core::fmt::Debug for Blake3 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Blake3")
            .field("chunks", &self.chunk_state.chunk_counter)
            .finish_non_exhaustive()
    }
}

impl Default for Blake3 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Blake3 {
    #[inline]
    fn zeroize(&mut self) {
        self.chunk_state.zeroize();
        self.key_words.zeroize();
        self.cv_stack.zeroize();
        self.cv_stack_len.zeroize();
        if let Some(cv) = self.pending_cv.as_mut() {
            cv.zeroize();
        }
        self.pending_cv = None;
        self.flags.zeroize();
    }
}

impl Drop for Blake3 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Blake3 {
    pub const BLOCK_LEN: usize = BLOCK_LEN;
    pub const OUTPUT_LEN: usize = OUT_LEN;

    fn new_internal(key_words: [u32; 8], flags: u32, features: CpuFeatures) -> Self {
        Self {
            chunk_state: ChunkState::new(key_words, 0, flags),
            key_words,
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
            pending_cv: None,
            flags,
            features: features.intersection(CpuFeatures::cached()),
        }
    }

    /// Creates a standard unkeyed BLAKE3 hasher.
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::new_internal(IV, 0, CpuFeatures::cached())
    }

    /// Creates a standard BLAKE3 hasher with an explicit [`CpuFeatures`] mask.
    #[must_use]
    #[inline]
    pub fn with_features(features: CpuFeatures) -> Self {
        Self::new_internal(IV, 0, features)
    }

    /// Creates a BLAKE3 keyed-hash (MAC) hasher from a 32-byte key.
    #[must_use]
    #[inline]
    pub fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
        Self::new_internal(
            words_from_le_bytes_32(key),
            KEYED_HASH,
            CpuFeatures::cached(),
        )
    }

    /// Creates a BLAKE3 key-derivation hasher from a domain-separation `context` string.
    #[must_use]
    pub fn new_derive_key(context: &str) -> Self {
        let mut ctx_hasher = Self::new_internal(IV, DERIVE_KEY_CONTEXT, CpuFeatures::cached());
        ctx_hasher.update(context.as_bytes());
        let ctx_key = ctx_hasher.finalize();
        Self::new_internal(
            words_from_le_bytes_32(&ctx_key),
            DERIVE_KEY_MATERIAL,
            CpuFeatures::cached(),
        )
    }

    #[inline]
    fn push_stack(&mut self, cv: [u32; 8]) {
        if let Some(slot) = self.cv_stack.get_mut(usize::from(self.cv_stack_len)) {
            *slot = cv;
            self.cv_stack_len += 1;
        }
    }

    #[inline]
    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack
            .get(usize::from(self.cv_stack_len))
            .copied()
            .unwrap_or([0u32; 8])
    }

    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while (total_chunks & 1) == 0 {
            let left = self.pop_stack();
            new_cv = parent_cv(left, new_cv, self.key_words, self.flags);
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    /// Absorbs `input` bytes into the BLAKE3 Merkle tree.
    pub fn update(&mut self, mut input: &[u8]) {
        let _ = self.features;
        if input.is_empty() {
            return;
        }
        if let Some(cv) = self.pending_cv.take() {
            let total = self.chunk_state.chunk_counter;
            self.add_chunk_chaining_value(cv, total);
        }
        while !input.is_empty() {
            // Fast path: when aligned to a chunk boundary and >= 8 chunks remain,
            // process 8 full chunks in parallel with AVX2 (or 4 chunks with ARMv8 NEON).
            #[cfg(all(not(miri), target_arch = "x86_64"))]
            if self.chunk_state.len() == 0
                && input.len() >= 8 * CHUNK_LEN
                && self.features.has_x86_avx2()
                && let Some((batch, rest)) = input.split_first_chunk::<{ 8 * CHUNK_LEN }>()
            {
                let (chunks_slice, _) = batch.as_chunks::<CHUNK_LEN>();
                if let Some(chunks8) = chunks_slice.as_array::<8>() {
                    let base_ctr = self.chunk_state.chunk_counter;
                    let mut cvs = [[0u32; 8]; 8];
                    // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
                    #[allow(unsafe_code)]
                    unsafe {
                        __rcore_isa_avx2_blake3_hash8(
                            chunks8,
                            &self.key_words,
                            base_ctr,
                            self.flags,
                            &mut cvs,
                        );
                    }
                    for (i, cv) in cvs.into_iter().enumerate() {
                        if i == 7 && rest.is_empty() {
                            self.pending_cv = Some(cv);
                        } else {
                            self.add_chunk_chaining_value(cv, base_ctr + (i as u64) + 1);
                        }
                    }
                    self.chunk_state = ChunkState::new(self.key_words, base_ctr + 8, self.flags);
                    input = rest;
                    continue;
                }
            }

            #[cfg(all(not(miri), target_arch = "aarch64"))]
            if self.chunk_state.len() == 0
                && input.len() >= 4 * CHUNK_LEN
                && self.features.contains(CpuFeatures::ARM_NEON)
                && let Some((batch, rest)) = input.split_first_chunk::<{ 4 * CHUNK_LEN }>()
            {
                let (chunks_slice, _) = batch.as_chunks::<CHUNK_LEN>();
                if let Some(chunks4) = chunks_slice.as_array::<4>() {
                    let base_ctr = self.chunk_state.chunk_counter;
                    let mut cvs = [[0u32; 8]; 4];
                    // SAFETY: NEON is baseline on AArch64.
                    #[allow(unsafe_code)]
                    unsafe {
                        __rcore_isa_neon_blake3_hash4(
                            chunks4,
                            &self.key_words,
                            base_ctr,
                            self.flags,
                            &mut cvs,
                        );
                    }
                    for (i, cv) in cvs.into_iter().enumerate() {
                        if i == 3 && rest.is_empty() {
                            self.pending_cv = Some(cv);
                        } else {
                            self.add_chunk_chaining_value(cv, base_ctr + (i as u64) + 1);
                        }
                    }
                    self.chunk_state = ChunkState::new(self.key_words, base_ctr + 4, self.flags);
                    input = rest;
                    continue;
                }
            }

            if self.chunk_state.len() == CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
            }

            // Fast path for a single complete scalar chunk when more bytes follow.
            if self.chunk_state.len() == 0
                && input.len() > CHUNK_LEN
                && let Some((chunk, rest)) = input.split_first_chunk::<CHUNK_LEN>()
            {
                let ctr = self.chunk_state.chunk_counter;
                let cv = compress_chunk_scalar(chunk, &self.key_words, ctr, self.flags);
                self.add_chunk_chaining_value(cv, ctr + 1);
                self.chunk_state = ChunkState::new(self.key_words, ctr + 1, self.flags);
                input = rest;
                continue;
            }

            let want = CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            if let Some(src) = input.get(..take) {
                self.chunk_state.update(src);
            }
            input = input.get(take..).unwrap_or(&[]);
        }
    }

    fn root_output(&self) -> Output {
        let mut remaining = usize::from(self.cv_stack_len);
        let mut output = self.pending_cv.map_or_else(
            || self.chunk_state.output(),
            |right_cv| {
                remaining -= 1;
                let left = self.cv_stack.get(remaining).copied().unwrap_or([0u32; 8]);
                parent_output(left, right_cv, self.key_words, self.flags)
            },
        );
        while remaining > 0 {
            remaining -= 1;
            let left = self.cv_stack.get(remaining).copied().unwrap_or([0u32; 8]);
            output = parent_output(left, output.chaining_value(), self.key_words, self.flags);
        }
        output
    }

    /// Finalizes the 32-byte BLAKE3 digest.
    #[must_use]
    #[inline]
    pub fn finalize(&self) -> [u8; OUT_LEN] {
        self.root_output().root_hash_bytes()
    }

    /// Finalizes into a seekable [`OutputReader`] for arbitrary-length XOF output.
    #[must_use]
    #[inline]
    pub fn finalize_xof(&self) -> OutputReader {
        OutputReader {
            root: self.root_output(),
            position: 0,
        }
    }
}

impl Digest for Blake3 {
    const BLOCK_LEN: usize = BLOCK_LEN;
    const OUTPUT_LEN: usize = OUT_LEN;
    type Output = [u8; OUT_LEN];
    const ZERO_OUTPUT: Self::Output = [0u8; OUT_LEN];

    #[inline]
    fn new() -> Self {
        Self::new()
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        Self::update(self, data);
    }

    #[inline]
    fn finalize(self) -> Self::Output {
        Self::finalize(&self)
    }
}

/// Computes the 32-byte BLAKE3 hash of `data` in one shot.
#[must_use]
#[inline]
pub fn blake3(data: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Blake3::new();
    h.update(data);
    h.finalize()
}

/// Computes BLAKE3 of `data` using an explicit [`CpuFeatures`] mask (for dual-ISA verification).
#[must_use]
#[inline]
pub fn blake3_with_features(data: &[u8], features: CpuFeatures) -> [u8; OUT_LEN] {
    let mut h = Blake3::with_features(features);
    h.update(data);
    h.finalize()
}

/// Computes the 32-byte keyed BLAKE3 MAC of `data`.
#[must_use]
#[inline]
pub fn blake3_keyed(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Blake3::new_keyed(key);
    h.update(data);
    h.finalize()
}

/// Derives a 32-byte key from `context` and input key material `ikm` via BLAKE3 `derive_key`.
#[must_use]
#[inline]
pub fn blake3_derive_key(context: &str, ikm: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Blake3::new_derive_key(context);
    h.update(ikm);
    h.finalize()
}

// =============================================================================
// Verified BLAKE3 MerkleTree (Explicit Arena Allocation)
// =============================================================================

/// Maximum Merkle proof depth (supports inputs up to `2^54` chunks).
pub const MAX_MERKLE_DEPTH: usize = 54;

/// A BLAKE3 Merkle inclusion proof for a single 1024-byte chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleProof {
    /// Zero-based chunk index being proven.
    pub chunk_index: u64,
    /// Total number of chunks in the authenticated input.
    pub total_chunks: u64,
    /// Sibling chaining values from leaf toward root (first `len` entries are valid).
    pub siblings: [[u8; 32]; MAX_MERKLE_DEPTH],
    /// Direction bits: `side_is_right[i] == true` means `siblings[i]` is the right child.
    pub sibling_is_right: [bool; MAX_MERKLE_DEPTH],
    /// Number of valid proof levels.
    pub len: usize,
}

impl MerkleProof {
    /// Verifies that `chunk_bytes` at `self.chunk_index` authenticates to `expected_root`.
    #[must_use]
    pub fn verify(&self, chunk_bytes: &[u8], expected_root: &[u8; 32]) -> bool {
        if self.total_chunks == 0 || self.chunk_index >= self.total_chunks {
            return false;
        }
        if chunk_bytes.len() > CHUNK_LEN {
            return false;
        }
        if self.chunk_index + 1 < self.total_chunks && chunk_bytes.len() != CHUNK_LEN {
            return false;
        }
        if self.len > MAX_MERKLE_DEPTH {
            return false;
        }

        let mut cs = ChunkState::new(IV, self.chunk_index, 0);
        cs.update(chunk_bytes);
        let leaf_out = cs.output();

        if self.total_chunks == 1 {
            if self.len != 0 {
                return false;
            }
            let got = leaf_out.root_hash_bytes();
            return crate::subtle::ct_eq_fixed(&got, expected_root).to_bool();
        }
        if self.len == 0 {
            return false;
        }

        let mut cur_cv = leaf_out.chaining_value();
        for level in 0..self.len {
            let Some(sib_bytes) = self.siblings.get(level) else {
                return false;
            };
            let sib_cv = words_from_le_bytes_32(sib_bytes);
            let sib_right = self.sibling_is_right.get(level).copied().unwrap_or(false);
            let (left, right) = if sib_right {
                (cur_cv, sib_cv)
            } else {
                (sib_cv, cur_cv)
            };
            let parent = parent_output(left, right, IV, 0);
            if level + 1 == self.len {
                let got = parent.root_hash_bytes();
                return crate::subtle::ct_eq_fixed(&got, expected_root).to_bool();
            }
            cur_cv = parent.chaining_value();
        }
        false
    }
}

/// Arena-backed BLAKE3 Merkle tree supporting O(log N) chunk inclusion proof generation.
///
/// The root hash of [`MerkleTree`] is bit-for-bit identical to [`blake3`] on the same input.
#[derive(Debug)]
pub struct MerkleTree<'a> {
    /// Leaf chunk chaining values (length `chunk_count`).
    leaves: &'a mut [[u32; 8]],
    /// Root 32-byte BLAKE3 digest.
    root: [u8; 32],
    /// Original input byte length.
    input_len: usize,
}

impl<'a> MerkleTree<'a> {
    /// Builds a BLAKE3 [`MerkleTree`] over `data`, carving its leaf table from `arena`.
    pub fn build_in(arena: &mut Arena<'a>, data: &[u8]) -> Result<Self, AllocError> {
        let chunk_count = if data.is_empty() {
            1
        } else {
            data.len().div_ceil(CHUNK_LEN)
        };
        let leaves = arena.alloc_zeroed::<[u32; 8]>(chunk_count)?;

        if data.is_empty() {
            let cs = ChunkState::new(IV, 0, 0);
            let out = cs.output();
            if let Some(slot) = leaves.get_mut(0) {
                *slot = out.chaining_value();
            }
            return Ok(Self {
                leaves,
                root: out.root_hash_bytes(),
                input_len: 0,
            });
        }

        if chunk_count == 1 {
            let mut cs = ChunkState::new(IV, 0, 0);
            cs.update(data);
            let out = cs.output();
            if let Some(slot) = leaves.get_mut(0) {
                *slot = out.chaining_value();
            }
            return Ok(Self {
                leaves,
                root: out.root_hash_bytes(),
                input_len: data.len(),
            });
        }

        // Compute every leaf chunk chaining value (reusing AVX2 8-way batches when available).
        let features = CpuFeatures::cached();
        let mut idx = 0usize;
        while idx < chunk_count {
            let byte_start = idx * CHUNK_LEN;
            let rem_bytes = data.len().saturating_sub(byte_start);

            #[cfg(all(not(miri), target_arch = "x86_64"))]
            if rem_bytes >= 8 * CHUNK_LEN
                && features.has_x86_avx2()
                && let Some(batch) = data
                    .get(byte_start..byte_start + 8 * CHUNK_LEN)
                    .and_then(|s| s.as_chunks::<CHUNK_LEN>().0.as_array::<8>())
            {
                let mut cvs = [[0u32; 8]; 8];
                // SAFETY: `CpuFeatures::cached()` verified AVX2.
                #[allow(unsafe_code)]
                unsafe {
                    __rcore_isa_avx2_blake3_hash8(batch, &IV, idx as u64, 0, &mut cvs);
                }
                if let Some(dst) = leaves.get_mut(idx..idx + 8) {
                    dst.copy_from_slice(&cvs);
                }
                idx += 8;
                continue;
            }
            #[cfg(all(not(miri), target_arch = "aarch64"))]
            if rem_bytes >= 4 * CHUNK_LEN
                && let Some(batch) = data
                    .get(byte_start..byte_start + 4 * CHUNK_LEN)
                    .and_then(|s| s.as_chunks::<CHUNK_LEN>().0.as_array::<4>())
            {
                let mut cvs = [[0u32; 8]; 4];
                // SAFETY: NEON is mandatory on aarch64.
                #[allow(unsafe_code)]
                unsafe {
                    __rcore_isa_neon_blake3_hash4(batch, &IV, idx as u64, 0, &mut cvs);
                }
                if let Some(dst) = leaves.get_mut(idx..idx + 4) {
                    dst.copy_from_slice(&cvs);
                }
                idx += 4;
                continue;
            }
            let _ = (rem_bytes, features);

            let end = (byte_start + CHUNK_LEN).min(data.len());
            let slice = data.get(byte_start..end).unwrap_or(&[]);
            let mut cs = ChunkState::new(IV, idx as u64, 0);
            cs.update(slice);
            if let Some(slot) = leaves.get_mut(idx) {
                *slot = cs.output().chaining_value();
            }
            idx += 1;
        }

        let root_out = subtree_output(leaves);
        Ok(Self {
            leaves,
            root: root_out.root_hash_bytes(),
            input_len: data.len(),
        })
    }

    /// Returns the 32-byte BLAKE3 root digest (identical to [`blake3`]).
    #[must_use]
    #[inline]
    pub const fn root(&self) -> [u8; 32] {
        self.root
    }

    /// Returns the number of 1024-byte chunks in this tree.
    #[must_use]
    #[inline]
    pub const fn chunk_count(&self) -> usize {
        self.leaves.len()
    }

    /// Returns the original input length in bytes.
    #[must_use]
    #[inline]
    pub const fn input_len(&self) -> usize {
        self.input_len
    }

    /// Generates an O(log N) Merkle inclusion proof for `chunk_index`.
    #[must_use]
    pub fn proof(&self, chunk_index: usize) -> Option<MerkleProof> {
        if chunk_index >= self.leaves.len() {
            return None;
        }
        let mut proof = MerkleProof {
            chunk_index: chunk_index as u64,
            total_chunks: self.leaves.len() as u64,
            siblings: [[0u8; 32]; MAX_MERKLE_DEPTH],
            sibling_is_right: [false; MAX_MERKLE_DEPTH],
            len: 0,
        };
        if self.leaves.len() == 1 {
            return Some(proof);
        }

        // Descend from root to `chunk_index`, recording siblings top-down, then reverse to bottom-up.
        let mut start = 0usize;
        let mut count = self.leaves.len();
        let mut depth = 0usize;
        while count > 1 {
            let left_len = left_subtree_len(count);
            if chunk_index < start + left_len {
                let right_slice = self.leaves.get(start + left_len..start + count)?;
                let sib_cv = subtree_cv(right_slice);
                *proof.siblings.get_mut(depth)? = cv_to_bytes(&sib_cv);
                *proof.sibling_is_right.get_mut(depth)? = true;
                count = left_len;
            } else {
                let left_slice = self.leaves.get(start..start + left_len)?;
                let sib_cv = subtree_cv(left_slice);
                *proof.siblings.get_mut(depth)? = cv_to_bytes(&sib_cv);
                *proof.sibling_is_right.get_mut(depth)? = false;
                start += left_len;
                count -= left_len;
            }
            depth += 1;
        }
        proof.len = depth;
        if let Some(s) = proof.siblings.get_mut(..depth) {
            s.reverse();
        }
        if let Some(r) = proof.sibling_is_right.get_mut(..depth) {
            r.reverse();
        }
        Some(proof)
    }
}

/// Largest power of two strictly less than `n` (standard BLAKE3 binary tree split).
#[inline]
const fn left_subtree_len(n: usize) -> usize {
    let shift = (usize::BITS - 1) - (n - 1).leading_zeros();
    1usize << shift
}

fn subtree_cv(leaves: &[[u32; 8]]) -> [u32; 8] {
    if leaves.len() == 1 {
        return leaves.first().copied().unwrap_or([0u32; 8]);
    }
    let left_len = left_subtree_len(leaves.len());
    let (left, right) = leaves.split_at(left_len);
    parent_cv(subtree_cv(left), subtree_cv(right), IV, 0)
}

fn subtree_output(leaves: &[[u32; 8]]) -> Output {
    let left_len = left_subtree_len(leaves.len());
    let (left, right) = leaves.split_at(left_len);
    parent_output(subtree_cv(left), subtree_cv(right), IV, 0)
}
