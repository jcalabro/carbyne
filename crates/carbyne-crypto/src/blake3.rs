//! Official BLAKE3 cryptographic hash, keyed MAC, KDF, seekable XOF, and verified [`MerkleTree`].
//!
//! Includes runtime-dispatched `AVX-512` (16-way), `AVX2` (8-way), and `ARMv8 NEON` (4-way)
//! parallel chunk compression kernels in `.carbyne_isa`, verified bit-identical to the portable
//! zero-`unsafe` implementation.

use carbyne_alloc::{AllocError, Arena};
use carbyne_sys::CpuFeatures;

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
macro_rules! blake3_7rounds {
    ($g:ident, $m:ident) => {
        macro_rules! one_round {
            (
                                        $s0:literal, $s1:literal, $s2:literal, $s3:literal,
                                        $s4:literal, $s5:literal, $s6:literal, $s7:literal,
                                        $s8:literal, $s9:literal, $s10:literal, $s11:literal,
                                        $s12:literal, $s13:literal, $s14:literal, $s15:literal
                                    ) => {
                $g!(0, 4, 8, 12, $m[$s0], $m[$s1]);
                $g!(1, 5, 9, 13, $m[$s2], $m[$s3]);
                $g!(2, 6, 10, 14, $m[$s4], $m[$s5]);
                $g!(3, 7, 11, 15, $m[$s6], $m[$s7]);
                $g!(0, 5, 10, 15, $m[$s8], $m[$s9]);
                $g!(1, 6, 11, 12, $m[$s10], $m[$s11]);
                $g!(2, 7, 8, 13, $m[$s12], $m[$s13]);
                $g!(3, 4, 9, 14, $m[$s14], $m[$s15]);
            };
        }
        one_round!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        one_round!(2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8);
        one_round!(3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1);
        one_round!(10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6);
        one_round!(12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4);
        one_round!(9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7);
        one_round!(11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13);
    };
}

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

/// Hardware `AVX-512F` 16-way parallel BLAKE3 chunk compression kernel (hashes 16 full 1024-byte chunks).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx512f")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::cast_ptr_alignment
)]
unsafe fn __carbyne_isa_avx512_blake3_hash16(
    chunks: &[[u8; CHUNK_LEN]; 16],
    key_words: &[u32; 8],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u32; 8]; 16],
) {
    use core::arch::x86_64::{
        __m512i, _mm512_add_epi32, _mm512_loadu_si512, _mm512_ror_epi32, _mm512_set_epi32,
        _mm512_set1_epi32, _mm512_shuffle_i32x4, _mm512_storeu_si512, _mm512_unpackhi_epi32,
        _mm512_unpackhi_epi64, _mm512_unpacklo_epi32, _mm512_unpacklo_epi64, _mm512_xor_si512,
    };

    #[target_feature(enable = "avx512f")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn load512(chunk: &[u8; CHUNK_LEN], off: usize) -> __m512i {
        let ptr = chunk[off..off + 64].as_ptr().cast::<__m512i>();
        // SAFETY: `ptr` points to 64 valid bytes in `chunk`; `_mm512_loadu_si512` permits unaligned loads.
        unsafe { _mm512_loadu_si512(ptr) }
    }

    #[target_feature(enable = "avx512f")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn transpose4_in128(
        r0: __m512i,
        r1: __m512i,
        r2: __m512i,
        r3: __m512i,
    ) -> (__m512i, __m512i, __m512i, __m512i) {
        let t0 = _mm512_unpacklo_epi32(r0, r1);
        let t1 = _mm512_unpackhi_epi32(r0, r1);
        let t2 = _mm512_unpacklo_epi32(r2, r3);
        let t3 = _mm512_unpackhi_epi32(r2, r3);

        (
            _mm512_unpacklo_epi64(t0, t2),
            _mm512_unpackhi_epi64(t0, t2),
            _mm512_unpacklo_epi64(t1, t3),
            _mm512_unpackhi_epi64(t1, t3),
        )
    }

    #[target_feature(enable = "avx512f")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn load_transpose16(chunks: &[[u8; CHUNK_LEN]; 16], off: usize, m: &mut [__m512i; 16]) {
        let (u0, u1, u2, u3) = transpose4_in128(
            load512(&chunks[0], off),
            load512(&chunks[1], off),
            load512(&chunks[2], off),
            load512(&chunks[3], off),
        );

        let (u4, u5, u6, u7) = transpose4_in128(
            load512(&chunks[4], off),
            load512(&chunks[5], off),
            load512(&chunks[6], off),
            load512(&chunks[7], off),
        );

        let (u8, u9, u10, u11) = transpose4_in128(
            load512(&chunks[8], off),
            load512(&chunks[9], off),
            load512(&chunks[10], off),
            load512(&chunks[11], off),
        );

        let (u12, u13, u14, u15) = transpose4_in128(
            load512(&chunks[12], off),
            load512(&chunks[13], off),
            load512(&chunks[14], off),
            load512(&chunks[15], off),
        );

        macro_rules! finish_col {
            ($k:expr, $a:ident, $b:ident, $c:ident, $d:ident) => {{
                let v0 = _mm512_shuffle_i32x4::<0x88>($a, $b);
                let v1 = _mm512_shuffle_i32x4::<0xDD>($a, $b);
                let v2 = _mm512_shuffle_i32x4::<0x88>($c, $d);
                let v3 = _mm512_shuffle_i32x4::<0xDD>($c, $d);
                m[$k] = _mm512_shuffle_i32x4::<0x88>(v0, v2);
                m[$k + 4] = _mm512_shuffle_i32x4::<0x88>(v1, v3);
                m[$k + 8] = _mm512_shuffle_i32x4::<0xDD>(v0, v2);
                m[$k + 12] = _mm512_shuffle_i32x4::<0xDD>(v1, v3);
            }};
        }

        finish_col!(0, u0, u4, u8, u12);
        finish_col!(1, u1, u5, u9, u13);
        finish_col!(2, u2, u6, u10, u14);
        finish_col!(3, u3, u7, u11, u15);
    }

    let mut cv = [_mm512_set1_epi32(0); 8];
    for i in 0..8 {
        cv[i] = _mm512_set1_epi32(key_words[i] as i32);
    }

    let ctr_lo = _mm512_set_epi32(
        base_counter.wrapping_add(15) as u32 as i32,
        base_counter.wrapping_add(14) as u32 as i32,
        base_counter.wrapping_add(13) as u32 as i32,
        base_counter.wrapping_add(12) as u32 as i32,
        base_counter.wrapping_add(11) as u32 as i32,
        base_counter.wrapping_add(10) as u32 as i32,
        base_counter.wrapping_add(9) as u32 as i32,
        base_counter.wrapping_add(8) as u32 as i32,
        base_counter.wrapping_add(7) as u32 as i32,
        base_counter.wrapping_add(6) as u32 as i32,
        base_counter.wrapping_add(5) as u32 as i32,
        base_counter.wrapping_add(4) as u32 as i32,
        base_counter.wrapping_add(3) as u32 as i32,
        base_counter.wrapping_add(2) as u32 as i32,
        base_counter.wrapping_add(1) as u32 as i32,
        base_counter as u32 as i32,
    );

    let ctr_hi = _mm512_set_epi32(
        (base_counter.wrapping_add(15) >> 32) as u32 as i32,
        (base_counter.wrapping_add(14) >> 32) as u32 as i32,
        (base_counter.wrapping_add(13) >> 32) as u32 as i32,
        (base_counter.wrapping_add(12) >> 32) as u32 as i32,
        (base_counter.wrapping_add(11) >> 32) as u32 as i32,
        (base_counter.wrapping_add(10) >> 32) as u32 as i32,
        (base_counter.wrapping_add(9) >> 32) as u32 as i32,
        (base_counter.wrapping_add(8) >> 32) as u32 as i32,
        (base_counter.wrapping_add(7) >> 32) as u32 as i32,
        (base_counter.wrapping_add(6) >> 32) as u32 as i32,
        (base_counter.wrapping_add(5) >> 32) as u32 as i32,
        (base_counter.wrapping_add(4) >> 32) as u32 as i32,
        (base_counter.wrapping_add(3) >> 32) as u32 as i32,
        (base_counter.wrapping_add(2) >> 32) as u32 as i32,
        (base_counter.wrapping_add(1) >> 32) as u32 as i32,
        (base_counter >> 32) as u32 as i32,
    );

    let iv0 = _mm512_set1_epi32(IV[0] as i32);
    let iv1 = _mm512_set1_epi32(IV[1] as i32);
    let iv2 = _mm512_set1_epi32(IV[2] as i32);
    let iv3 = _mm512_set1_epi32(IV[3] as i32);
    let v_blen = _mm512_set1_epi32(64);
    let mut m = [_mm512_set1_epi32(0); 16];

    for block_idx in 0..16 {
        let byte_off = block_idx * 64;
        let mut block_flags = flags;
        if block_idx == 0 {
            block_flags |= CHUNK_START;
        }

        if block_idx == 15 {
            block_flags |= CHUNK_END;
        }

        load_transpose16(chunks, byte_off, &mut m);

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
            _mm512_set1_epi32(block_flags as i32),
        ];

        macro_rules! g16 {
            ($a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {
                v[$a] = _mm512_add_epi32(_mm512_add_epi32(v[$a], v[$b]), $mx);
                v[$d] = _mm512_ror_epi32::<16>(_mm512_xor_si512(v[$d], v[$a]));
                v[$c] = _mm512_add_epi32(v[$c], v[$d]);
                v[$b] = _mm512_ror_epi32::<12>(_mm512_xor_si512(v[$b], v[$c]));
                v[$a] = _mm512_add_epi32(_mm512_add_epi32(v[$a], v[$b]), $my);
                v[$d] = _mm512_ror_epi32::<8>(_mm512_xor_si512(v[$d], v[$a]));
                v[$c] = _mm512_add_epi32(v[$c], v[$d]);
                v[$b] = _mm512_ror_epi32::<7>(_mm512_xor_si512(v[$b], v[$c]));
            };
        }

        blake3_7rounds!(g16, m);

        for i in 0..8 {
            cv[i] = _mm512_xor_si512(v[i], v[i + 8]);
        }
    }

    let mut lane = [0u32; 16];
    for w in 0..8 {
        // SAFETY: `lane` is 64 bytes (16 `u32`s).
        unsafe { _mm512_storeu_si512(lane.as_mut_ptr().cast::<__m512i>(), cv[w]) };
        for c in 0..16 {
            out_cvs[c][w] = lane[c];
        }
    }

    lane.zeroize();
}

/// Hardware `AVX2` 8-way parallel BLAKE3 chunk compression kernel (hashes 8 full 1024-byte chunks).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::cast_ptr_alignment
)]
unsafe fn __carbyne_isa_avx2_blake3_hash8(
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
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn load256(chunk: &[u8; CHUNK_LEN], off: usize) -> __m256i {
        let ptr = chunk[off..off + 32].as_ptr().cast::<__m256i>();
        // SAFETY: `ptr` points to 32 valid bytes in `chunk`; `_mm256_loadu_si256` permits unaligned loads.
        unsafe { _mm256_loadu_si256(ptr) }
    }

    /// Loads 8 × 32-byte slices (one per chunk) at `off` and performs an in-register 8×8 u32 transpose.
    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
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
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotr16(v: __m256i, shuf16: __m256i) -> __m256i {
        _mm256_shuffle_epi8(v, shuf16)
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotr8(v: __m256i, shuf8: __m256i) -> __m256i {
        _mm256_shuffle_epi8(v, shuf8)
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotr12(v: __m256i) -> __m256i {
        _mm256_or_si256(_mm256_srli_epi32::<12>(v), _mm256_slli_epi32::<20>(v))
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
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

        blake3_7rounds!(g8, m);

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

    lane.zeroize();
}

/// Hardware `ARMv8 NEON` 4-way parallel BLAKE3 chunk compression kernel.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_neon_blake3_hash4(
    chunks: &[[u8; CHUNK_LEN]; 4],
    key_words: &[u32; 8],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u32; 8]; 4],
) {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, vdupq_n_u32, veorq_u32, vld1q_u8, vld1q_u32, vreinterpretq_u16_u32,
        vreinterpretq_u32_u8, vreinterpretq_u32_u16, vreinterpretq_u32_u64, vreinterpretq_u64_u32,
        vrev32q_u16, vshrq_n_u32, vsliq_n_u32, vst1q_u32, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32,
        vtrn2q_u64,
    };

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotr16(v: uint32x4_t) -> uint32x4_t {
        vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)))
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotr12(v: uint32x4_t) -> uint32x4_t {
        vsliq_n_u32::<20>(vshrq_n_u32::<12>(v), v)
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotr8(v: uint32x4_t) -> uint32x4_t {
        vsliq_n_u32::<24>(vshrq_n_u32::<8>(v), v)
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotr7(v: uint32x4_t) -> uint32x4_t {
        vsliq_n_u32::<25>(vshrq_n_u32::<7>(v), v)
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

        for grp in 0..4 {
            let w_base = grp * 4;
            let o = byte_off + w_base * 4;
            // SAFETY: `o + 16 <= 1024 == CHUNK_LEN` for `block_idx < 16` and `grp < 4`.
            let r0 = vreinterpretq_u32_u8(unsafe { vld1q_u8(chunks[0][o..o + 16].as_ptr()) });
            // SAFETY: `o + 16 <= CHUNK_LEN`.
            let r1 = vreinterpretq_u32_u8(unsafe { vld1q_u8(chunks[1][o..o + 16].as_ptr()) });
            // SAFETY: `o + 16 <= CHUNK_LEN`.
            let r2 = vreinterpretq_u32_u8(unsafe { vld1q_u8(chunks[2][o..o + 16].as_ptr()) });
            // SAFETY: `o + 16 <= CHUNK_LEN`.
            let r3 = vreinterpretq_u32_u8(unsafe { vld1q_u8(chunks[3][o..o + 16].as_ptr()) });

            let t0 = vreinterpretq_u64_u32(vtrn1q_u32(r0, r1));
            let t1 = vreinterpretq_u64_u32(vtrn2q_u32(r0, r1));
            let t2 = vreinterpretq_u64_u32(vtrn1q_u32(r2, r3));
            let t3 = vreinterpretq_u64_u32(vtrn2q_u32(r2, r3));

            m[w_base] = vreinterpretq_u32_u64(vtrn1q_u64(t0, t2));
            m[w_base + 1] = vreinterpretq_u32_u64(vtrn1q_u64(t1, t3));
            m[w_base + 2] = vreinterpretq_u32_u64(vtrn2q_u64(t0, t2));
            m[w_base + 3] = vreinterpretq_u32_u64(vtrn2q_u64(t1, t3));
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

        blake3_7rounds!(g4, m);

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

    lane.zeroize();
}

#[derive(Clone)]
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

impl Drop for Output {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Output {
    #[inline]
    fn chaining_value(&self) -> [u32; 8] {
        let mut full = compress_portable(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );

        let cv = first_8_words(full);
        full.zeroize();
        cv
    }

    #[inline]
    fn root_hash_bytes(&self) -> [u8; 32] {
        let mut full = compress_portable(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        );

        let mut words = first_8_words(full);
        full.zeroize();
        let out = cv_to_bytes(&words);
        words.zeroize();
        out
    }

    #[inline]
    fn root_block(&self, output_block_counter: u64) -> [u8; 64] {
        let mut words = compress_portable(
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

        words.zeroize();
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
                let mut words = words_from_le_bytes_64(&self.block);
                let mut full = compress_portable(
                    &self.cv,
                    &words,
                    self.chunk_counter,
                    64,
                    self.flags | self.start_flag(),
                );

                words.zeroize();
                self.cv = first_8_words(full);
                full.zeroize();
                self.blocks_compressed += 1;
                self.block.zeroize();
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

        let block_words = words_from_le_bytes_64(&padded);
        padded.zeroize();
        Output {
            input_cv: self.cv,
            block_words,
            counter: self.chunk_counter,
            block_len: u32::from(self.block_len),
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

/// Maximum BLAKE3 XOF stream length in bytes (`2^64` 64-byte blocks = `2^70` bytes).
pub const MAX_XOF_BYTES: u128 = 1u128 << 70;

/// Arbitrary-length seekable XOF output reader produced by [`Blake3::finalize_xof`].
#[derive(Clone)]
pub struct OutputReader {
    root: Output,
    position: u128,
    cached_block: [u8; BLOCK_LEN],
    cached_block_idx: u64,
    has_cached_block: bool,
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
        self.cached_block.zeroize();
        self.cached_block_idx.zeroize();
        self.has_cached_block.zeroize();
    }
}

impl Drop for OutputReader {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl OutputReader {
    /// Sets the byte offset in the BLAKE3 output stream (`0..=u64::MAX`).
    #[inline]
    pub const fn seek(&mut self, position: u64) {
        self.position = position as u128;
    }

    /// Sets the full 70-bit byte offset (`0..=2^70`) in the BLAKE3 XOF stream.
    #[inline]
    pub fn seek_u128(&mut self, position: u128) {
        carbyne_sys::invariant!(position <= MAX_XOF_BYTES);
        self.position = position;
    }

    /// Returns the current byte position saturated to `u64::MAX` (see [`Self::position_u128`]).
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn position(&self) -> u64 {
        if self.position > (u64::MAX as u128) {
            u64::MAX
        } else {
            self.position as u64
        }
    }

    /// Returns the exact 70-bit byte position (`0..=2^70`) in the BLAKE3 XOF stream.
    #[must_use]
    #[inline]
    pub const fn position_u128(&self) -> u128 {
        self.position
    }

    /// Fills `out` with bytes from the BLAKE3 XOF stream and advances [`Self::position_u128`].
    pub fn fill(&mut self, mut out: &mut [u8]) {
        carbyne_sys::invariant!(
            self.position
                .checked_add(out.len() as u128)
                .is_some_and(|end| end <= MAX_XOF_BYTES)
        );

        while !out.is_empty() {
            #[allow(clippy::cast_possible_truncation)]
            let block_idx = (self.position / 64) as u64;
            #[allow(clippy::cast_possible_truncation)]
            let block_off = (self.position % 64) as usize;
            if !self.has_cached_block || self.cached_block_idx != block_idx {
                self.cached_block = self.root.root_block(block_idx);
                self.cached_block_idx = block_idx;
                self.has_cached_block = true;
            }

            let avail = 64 - block_off;
            let take = avail.min(out.len());
            if let (Some(dst), Some(src)) = (
                out.get_mut(..take),
                self.cached_block.get(block_off..block_off + take),
            ) {
                dst.copy_from_slice(src);
            }

            self.position += take as u128;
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
    max_cv_stack_len: u8,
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
        if let Some(touched) = self.cv_stack.get_mut(..usize::from(self.max_cv_stack_len)) {
            for slot in touched {
                slot.zeroize();
            }
        }

        self.cv_stack_len.zeroize();
        self.max_cv_stack_len.zeroize();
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
            max_cv_stack_len: 0,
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
        let mut ctx_key = ctx_hasher.finalize();
        let kw = words_from_le_bytes_32(&ctx_key);
        ctx_key.zeroize();
        Self::new_internal(kw, DERIVE_KEY_MATERIAL, CpuFeatures::cached())
    }

    /// Resets the hasher to its initial empty state (preserving its keyed or `derive_key` mode and ISA),
    /// volatile-zeroizing any previously absorbed chunk and chaining-value state.
    pub fn reset(&mut self) {
        let key_words = self.key_words;
        let flags = self.flags;
        self.chunk_state.zeroize();

        if let Some(used) = self.cv_stack.get_mut(..usize::from(self.max_cv_stack_len)) {
            for cv in used {
                cv.zeroize();
            }
        }

        if let Some(mut p) = self.pending_cv.take() {
            p.zeroize();
        }

        self.chunk_state = ChunkState::new(key_words, 0, flags);
        self.cv_stack_len = 0;
        self.max_cv_stack_len = 0;
    }

    #[inline]
    fn push_stack(&mut self, cv: [u32; 8]) {
        if let Some(slot) = self.cv_stack.get_mut(usize::from(self.cv_stack_len)) {
            *slot = cv;
            self.cv_stack_len += 1;
            if self.cv_stack_len > self.max_cv_stack_len {
                self.max_cv_stack_len = self.cv_stack_len;
            }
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
    #[allow(clippy::too_many_lines)]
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
            // Fast path: when aligned to a chunk boundary, process 16 chunks in parallel with
            // AVX-512F, 8 chunks with AVX2, or 4 chunks with ARMv8 NEON.
            #[cfg(all(not(miri), target_arch = "x86_64"))]
            if self.chunk_state.len() == 0
                && input.len() >= 16 * CHUNK_LEN
                && self.features.contains(CpuFeatures::X86_AVX512F)
                && let Some((batch, rest)) = input.split_first_chunk::<{ 16 * CHUNK_LEN }>()
            {
                let (chunks_slice, _) = batch.as_chunks::<CHUNK_LEN>();
                if let Some(chunks16) = chunks_slice.as_array::<16>() {
                    let base_ctr = self.chunk_state.chunk_counter;
                    let mut cvs = [[0u32; 8]; 16];
                    // SAFETY: `self.features` is intersected with `CpuFeatures::cached()`.
                    #[allow(unsafe_code)]
                    unsafe {
                        __carbyne_isa_avx512_blake3_hash16(
                            chunks16,
                            &self.key_words,
                            base_ctr,
                            self.flags,
                            &mut cvs,
                        );
                    }

                    for (i, cv) in cvs.iter().copied().enumerate() {
                        if i == 15 && rest.is_empty() {
                            self.pending_cv = Some(cv);
                        } else {
                            self.add_chunk_chaining_value(cv, base_ctr + (i as u64) + 1);
                        }
                    }

                    cvs.zeroize();
                    self.chunk_state = ChunkState::new(self.key_words, base_ctr + 16, self.flags);
                    input = rest;
                    continue;
                }
            }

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
                        __carbyne_isa_avx2_blake3_hash8(
                            chunks8,
                            &self.key_words,
                            base_ctr,
                            self.flags,
                            &mut cvs,
                        );
                    }

                    for (i, cv) in cvs.iter().copied().enumerate() {
                        if i == 7 && rest.is_empty() {
                            self.pending_cv = Some(cv);
                        } else {
                            self.add_chunk_chaining_value(cv, base_ctr + (i as u64) + 1);
                        }
                    }

                    cvs.zeroize();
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
                        __carbyne_isa_neon_blake3_hash4(
                            chunks4,
                            &self.key_words,
                            base_ctr,
                            self.flags,
                            &mut cvs,
                        );
                    }

                    for (i, cv) in cvs.iter().copied().enumerate() {
                        if i == 3 && rest.is_empty() {
                            self.pending_cv = Some(cv);
                        } else {
                            self.add_chunk_chaining_value(cv, base_ctr + (i as u64) + 1);
                        }
                    }

                    cvs.zeroize();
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
            cached_block: [0u8; BLOCK_LEN],
            cached_block_idx: 0,
            has_cached_block: false,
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
    fn finalize_in_place(&mut self) -> Self::Output {
        let out = Self::finalize(self);
        self.reset();
        out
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

/// Verifies a 32-byte keyed BLAKE3 MAC in constant time, volatile-zeroizing the computed tag.
#[inline]
pub fn blake3_verify_keyed(
    key: &[u8; KEY_LEN],
    data: &[u8],
    expected_tag: &[u8; OUT_LEN],
) -> crate::subtle::Choice {
    let mut actual = blake3_keyed(key, data);
    let ok = crate::subtle::ct_eq_fixed(&actual, expected_tag);
    actual.zeroize();
    ok
}

/// Verifies a 32-byte keyed BLAKE3 MAC in constant time, returning `Result<(), MacError>`.
#[inline]
pub fn blake3_verify_mac(
    key: &[u8; KEY_LEN],
    data: &[u8],
    expected_tag: &[u8; OUT_LEN],
) -> Result<(), crate::hmac::MacError> {
    if blake3_verify_keyed(key, data, expected_tag).to_bool() {
        Ok(())
    } else {
        Err(crate::hmac::MacError)
    }
}

/// Derives a 32-byte key from `context` and input key material `ikm` via BLAKE3 `derive_key`.
#[must_use]
#[inline]
pub fn blake3_derive_key(context: &str, ikm: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Blake3::new_derive_key(context);
    h.update(ikm);
    h.finalize()
}

/// Derives an arbitrary `N`-byte (`N <= MAX_XOF_BYTES`) zeroize-on-drop [`crate::secret::SecretBytes`]
/// key from `context` and `ikm` via BLAKE3 `derive_key` XOF output.
#[must_use]
pub fn blake3_derive_secret<const N: usize>(
    context: &str,
    ikm: &[u8],
) -> crate::secret::SecretBytes<N> {
    let mut h = Blake3::new_derive_key(context);
    h.update(ikm);
    let mut out = crate::secret::SecretBytes::<N>::zeroed();
    h.finalize_xof().fill(out.expose_secret_mut());
    out
}

// =============================================================================
// Verified BLAKE3 MerkleTree (Explicit Arena Allocation)
// =============================================================================

/// Maximum Merkle proof depth (supports inputs up to `2^54` chunks).
pub const MAX_MERKLE_DEPTH: usize = 54;

/// Maximum number of BLAKE3 chunks representable in a [`MerkleProof`] (`2^54`).
pub const MAX_MERKLE_CHUNKS: u64 = 1u64 << MAX_MERKLE_DEPTH;

/// A canonical BLAKE3 Merkle inclusion proof for a single chunk (`<= 1024` bytes).
///
/// Left/right child positions and proof depth are uniquely determined by
/// `(chunk_index, total_chunks)` under BLAKE3's left-complete binary tree rule, making direction
/// spoofing and message-truncation forgeries unrepresentable by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleProof {
    /// Zero-based chunk index being proven.
    pub chunk_index: u64,

    /// Total number of chunks in the authenticated input (`1..=2^54`).
    pub total_chunks: u64,

    /// Sibling chaining values from leaf toward root (first `len` entries are active;
    /// trailing entries `len..MAX_MERKLE_DEPTH` must be all-zero).
    pub siblings: [[u8; 32]; MAX_MERKLE_DEPTH],

    /// Number of valid proof levels (must match the exact tree depth of `chunk_index` in `total_chunks`).
    pub len: usize,
}

impl MerkleProof {
    /// Verifies that `chunk_bytes` at `self.chunk_index` authenticates against the trusted
    /// `(expected_root, expected_input_len)` commitment (mirroring BLAKE3 `bao` verified streaming,
    /// since BLAKE3 `PARENT` chaining values omit total stream length).
    #[must_use]
    pub fn verify(
        &self,
        chunk_bytes: &[u8],
        expected_root: &[u8; 32],
        expected_input_len: u64,
    ) -> bool {
        let expected_total_chunks = if expected_input_len == 0 {
            1
        } else {
            expected_input_len.div_ceil(CHUNK_LEN as u64)
        };

        if self.total_chunks != expected_total_chunks
            || self.total_chunks > MAX_MERKLE_CHUNKS
            || self.chunk_index >= self.total_chunks
        {
            return false;
        }

        let expected_chunk_len = if expected_input_len == 0 {
            0usize
        } else if self.chunk_index + 1 < expected_total_chunks {
            CHUNK_LEN
        } else {
            #[allow(clippy::cast_possible_truncation)]
            {
                (expected_input_len - self.chunk_index * (CHUNK_LEN as u64)) as usize
            }
        };

        if chunk_bytes.len() != expected_chunk_len {
            return false;
        }

        if self.len > MAX_MERKLE_DEPTH {
            return false;
        }

        // Deterministically derive the unique top-down left/right path and exact depth
        // required by `(self.chunk_index, self.total_chunks)`.
        let mut sib_is_right_top_down = [false; MAX_MERKLE_DEPTH];
        let mut start = 0u64;
        let mut count = self.total_chunks;
        let mut expected_depth = 0usize;

        while count > 1 {
            let left_len = left_subtree_len_u64(count);
            let Some(dir_slot) = sib_is_right_top_down.get_mut(expected_depth) else {
                return false;
            };

            if self.chunk_index < start + left_len {
                *dir_slot = true;
                count = left_len;
            } else {
                *dir_slot = false;
                start += left_len;
                count -= left_len;
            }

            expected_depth += 1;
        }

        if self.len != expected_depth {
            return false;
        }

        // Reject non-zero trailing sibling slots so valid proofs have a unique canonical representation.
        if let Some(unused) = self.siblings.get(self.len..) {
            let mut trailing_or = 0u8;
            for slot in unused {
                for &b in slot {
                    trailing_or |= b;
                }
            }

            if trailing_or != 0 {
                return false;
            }
        }

        let mut cs = ChunkState::new(IV, self.chunk_index, 0);
        cs.update(chunk_bytes);
        let leaf_out = cs.output();

        if expected_depth == 0 {
            let got = leaf_out.root_hash_bytes();
            return crate::subtle::ct_eq_fixed(&got, expected_root).to_bool();
        }

        let mut cur_cv = leaf_out.chaining_value();
        for level in 0..expected_depth {
            let Some(sib_bytes) = self.siblings.get(level) else {
                return false;
            };

            let sib_cv = words_from_le_bytes_32(sib_bytes);
            let sib_right = sib_is_right_top_down
                .get(expected_depth - 1 - level)
                .copied()
                .unwrap_or(false);
            let (left, right) = if sib_right {
                (cur_cv, sib_cv)
            } else {
                (sib_cv, cur_cv)
            };

            let parent = parent_output(left, right, IV, 0);
            if level + 1 == expected_depth {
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
        Self::build_in_with_features(arena, data, CpuFeatures::cached())
    }

    /// Builds a BLAKE3 [`MerkleTree`] over `data` with an explicit [`CpuFeatures`] mask.
    #[allow(clippy::too_many_lines)]
    pub fn build_in_with_features(
        arena: &mut Arena<'a>,
        data: &[u8],
        features: CpuFeatures,
    ) -> Result<Self, AllocError> {
        let features = features.intersection(CpuFeatures::cached());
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

        // Compute every leaf chunk chaining value (reusing AVX-512 16-way / AVX2 8-way / NEON 4-way).
        let mut idx = 0usize;
        while idx < chunk_count {
            let byte_start = idx * CHUNK_LEN;
            let rem_bytes = data.len().saturating_sub(byte_start);

            #[cfg(all(not(miri), target_arch = "x86_64"))]
            if rem_bytes >= 16 * CHUNK_LEN
                && features.contains(CpuFeatures::X86_AVX512F)
                && let Some(batch) = data
                    .get(byte_start..byte_start + 16 * CHUNK_LEN)
                    .and_then(|s| s.as_chunks::<CHUNK_LEN>().0.as_array::<16>())
            {
                let mut cvs = [[0u32; 8]; 16];
                // SAFETY: `features` is intersected with `CpuFeatures::cached()`.
                #[allow(unsafe_code)]
                unsafe {
                    __carbyne_isa_avx512_blake3_hash16(batch, &IV, idx as u64, 0, &mut cvs);
                }

                if let Some(dst) = leaves.get_mut(idx..idx + 16) {
                    dst.copy_from_slice(&cvs);
                }

                idx += 16;
                continue;
            }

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
                    __carbyne_isa_avx2_blake3_hash8(batch, &IV, idx as u64, 0, &mut cvs);
                }

                if let Some(dst) = leaves.get_mut(idx..idx + 8) {
                    dst.copy_from_slice(&cvs);
                }

                idx += 8;
                continue;
            }

            #[cfg(all(not(miri), target_arch = "aarch64"))]
            if rem_bytes >= 4 * CHUNK_LEN
                && features.contains(CpuFeatures::ARM_NEON)
                && let Some(batch) = data
                    .get(byte_start..byte_start + 4 * CHUNK_LEN)
                    .and_then(|s| s.as_chunks::<CHUNK_LEN>().0.as_array::<4>())
            {
                let mut cvs = [[0u32; 8]; 4];
                // SAFETY: NEON is mandatory on aarch64.
                #[allow(unsafe_code)]
                unsafe {
                    __carbyne_isa_neon_blake3_hash4(batch, &IV, idx as u64, 0, &mut cvs);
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
                count = left_len;
            } else {
                let left_slice = self.leaves.get(start..start + left_len)?;
                let sib_cv = subtree_cv(left_slice);
                *proof.siblings.get_mut(depth)? = cv_to_bytes(&sib_cv);
                start += left_len;
                count -= left_len;
            }

            depth += 1;
        }

        proof.len = depth;
        if let Some(s) = proof.siblings.get_mut(..depth) {
            s.reverse();
        }

        Some(proof)
    }
}

/// Largest power of two strictly less than `n` (`n > 1`, standard BLAKE3 binary tree split).
#[inline]
const fn left_subtree_len(n: usize) -> usize {
    let shift = (usize::BITS - 1) - (n - 1).leading_zeros();
    1usize << shift
}

#[inline]
const fn left_subtree_len_u64(n: u64) -> u64 {
    let shift = (u64::BITS - 1) - (n - 1).leading_zeros();
    1u64 << shift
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
