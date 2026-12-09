//! RFC 8439 `ChaCha20` stream cipher and `HChaCha20` subkey derivation.
//!
//! Includes runtime-dispatched `AVX2` (8-block parallel) and `ARMv8 NEON` (4-block parallel)
//! XOR kernels in `.carbyne_isa`, verified bit-identical to the portable implementation.

use carbyne_sys::CpuFeatures;

use crate::secret::Zeroize;

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
#[allow(clippy::indexing_slicing, clippy::many_single_char_names)]
const fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

#[inline]
const fn double_round(s: &mut [u32; 16]) {
    quarter_round(s, 0, 4, 8, 12);
    quarter_round(s, 1, 5, 9, 13);
    quarter_round(s, 2, 6, 10, 14);
    quarter_round(s, 3, 7, 11, 15);
    quarter_round(s, 0, 5, 10, 15);
    quarter_round(s, 1, 6, 11, 12);
    quarter_round(s, 2, 7, 8, 13);
    quarter_round(s, 3, 4, 9, 14);
}

#[inline]
fn key_to_words(key: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    let (chunks, _) = key.as_chunks::<4>();
    for (slot, &c) in out.iter_mut().zip(chunks.iter()) {
        *slot = u32::from_le_bytes(c);
    }

    out
}

#[inline]
fn nonce_to_words(nonce: &[u8; 12]) -> [u32; 3] {
    let (chunks, _) = nonce.as_chunks::<4>();
    [
        u32::from_le_bytes(chunks.first().copied().unwrap_or([0; 4])),
        u32::from_le_bytes(chunks.get(1).copied().unwrap_or([0; 4])),
        u32::from_le_bytes(chunks.get(2).copied().unwrap_or([0; 4])),
    ]
}

/// Computes a single 64-byte RFC 8439 `ChaCha20` keystream block.
#[must_use]
#[allow(clippy::indexing_slicing)]
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let _dit = crate::dit::DitGuard::enter();
    let mut kw = key_to_words(key);
    let nw = nonce_to_words(nonce);
    let mut initial = [
        SIGMA[0], SIGMA[1], SIGMA[2], SIGMA[3], kw[0], kw[1], kw[2], kw[3], kw[4], kw[5], kw[6],
        kw[7], counter, nw[0], nw[1], nw[2],
    ];

    kw.zeroize();
    let mut state = initial;
    for _ in 0..10 {
        double_round(&mut state);
    }

    let mut out = [0u8; 64];
    let (chunks, _) = out.as_chunks_mut::<4>();
    for ((chunk, &s), &init) in chunks.iter_mut().zip(state.iter()).zip(initial.iter()) {
        *chunk = s.wrapping_add(init).to_le_bytes();
    }

    initial.zeroize();
    state.zeroize();
    out
}

/// Computes `HChaCha20(key, nonce16)` (draft-irtf-cfrg-xchacha §2.2) returning a 32-byte subkey.
#[must_use]
#[allow(clippy::indexing_slicing)]
pub fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let _dit = crate::dit::DitGuard::enter();
    let mut kw = key_to_words(key);
    let (n_chunks, _) = nonce16.as_chunks::<4>();
    let nw = [
        u32::from_le_bytes(n_chunks[0]),
        u32::from_le_bytes(n_chunks[1]),
        u32::from_le_bytes(n_chunks[2]),
        u32::from_le_bytes(n_chunks[3]),
    ];

    let mut state = [
        SIGMA[0], SIGMA[1], SIGMA[2], SIGMA[3], kw[0], kw[1], kw[2], kw[3], kw[4], kw[5], kw[6],
        kw[7], nw[0], nw[1], nw[2], nw[3],
    ];

    kw.zeroize();
    for _ in 0..10 {
        double_round(&mut state);
    }

    let mut out = [0u8; 32];
    let mut selected = [
        state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15],
    ];

    let (chunks, _) = out.as_chunks_mut::<4>();
    for (chunk, &w) in chunks.iter_mut().zip(selected.iter()) {
        *chunk = w.to_le_bytes();
    }

    selected.zeroize();
    state.zeroize();
    out
}

/// Applies RFC 8439 `ChaCha20` keystream XOR in-place using the best detected CPU ISA.
#[inline]
pub fn chacha20_xor_in_place(key: &[u8; 32], counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
    chacha20_xor_in_place_with_features(key, counter, nonce, buf, CpuFeatures::cached());
}

/// Applies `ChaCha20` XOR in-place using an explicit [`CpuFeatures`] mask (for dual-ISA verification).
///
/// Aborts via `invariant!` if `counter + ceil(buf.len() / 64) > 2^32` (RFC 8439 §2.4 32-bit block
/// counter exhaustion / keystream reuse guard).
pub fn chacha20_xor_in_place_with_features(
    key: &[u8; 32],
    mut counter: u32,
    nonce: &[u8; 12],
    mut buf: &mut [u8],
    features: CpuFeatures,
) {
    if buf.is_empty() {
        return;
    }

    let _dit = crate::dit::DitGuard::enter();
    let blocks = (buf.len() as u64).div_ceil(64);
    carbyne_sys::invariant!(u64::from(counter).saturating_add(blocks) <= (1u64 << 32));
    let features = features.intersection(CpuFeatures::cached());
    let mut kw = key_to_words(key);
    let nw = nonce_to_words(nonce);

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.contains(CpuFeatures::X86_AVX512F) && buf.len() >= 1024 {
        let n_batches = buf.len() / 1024;
        let fast_len = n_batches * 1024;
        let (fast, rest) = buf.split_at_mut(fast_len);

        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, confirming AVX-512F.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_avx512_chacha20_xor16(&kw, &nw, &mut counter, fast);
        }

        buf = rest;
    }

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.has_x86_avx2() {
        if buf.len() >= 512 {
            let n_batches = buf.len() / 512;
            let fast_len = n_batches * 512;
            let (fast, rest) = buf.split_at_mut(fast_len);

            // SAFETY: `features` is intersected with `CpuFeatures::cached()`, confirming AVX2.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_avx2_chacha20_xor8(&kw, &nw, &mut counter, fast);
            }

            buf = rest;
        }

        // Handle > 64-byte tails via a single 8-way AVX2 batch rather than up to 7 scalar blocks.
        if buf.len() > 64 {
            let mut pad = [0u8; 512];
            if let Some(dst) = pad.get_mut(..buf.len()) {
                dst.copy_from_slice(buf);
            }

            let mut tmp_ctr = counter;
            // SAFETY: AVX2 verified above.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_avx2_chacha20_xor8(&kw, &nw, &mut tmp_ctr, &mut pad);
            }

            if let Some(src) = pad.get(..buf.len()) {
                buf.copy_from_slice(src);
            }

            pad.zeroize();
            kw.zeroize();
            return;
        }
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.contains(CpuFeatures::ARM_NEON) {
        if buf.len() >= 256 {
            let n_batches = buf.len() / 256;
            let fast_len = n_batches * 256;
            let (fast, rest) = buf.split_at_mut(fast_len);

            // SAFETY: NEON is baseline on AArch64.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_neon_chacha20_xor4(&kw, &nw, &mut counter, fast);
            }

            buf = rest;
        }

        if buf.len() > 64 {
            let mut pad = [0u8; 256];
            if let Some(dst) = pad.get_mut(..buf.len()) {
                dst.copy_from_slice(buf);
            }

            let mut tmp_ctr = counter;
            // SAFETY: NEON verified above.
            #[allow(unsafe_code)]
            unsafe {
                __carbyne_isa_neon_chacha20_xor4(&kw, &nw, &mut tmp_ctr, &mut pad);
            }

            if let Some(src) = pad.get(..buf.len()) {
                buf.copy_from_slice(src);
            }

            pad.zeroize();
            kw.zeroize();
            return;
        }
    }

    kw.zeroize();
    let _ = (features, nw);
    while !buf.is_empty() {
        let mut ks = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        let take = buf.len().min(64);

        if let (Some(dst), Some(src)) = (buf.get_mut(..take), ks.get(..take)) {
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d ^= s;
            }
        }

        ks.zeroize();
        buf = buf.get_mut(take..).unwrap_or(&mut []);
    }
}

/// Hardware `AVX-512F` 16-block parallel `ChaCha20` XOR kernel (`1024` bytes per iteration).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx512f")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_avx512_chacha20_xor16(
    kw: &[u32; 8],
    nw: &[u32; 3],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::x86_64::{
        __m512i, _mm512_add_epi32, _mm512_loadu_si512, _mm512_rol_epi32, _mm512_set_epi32,
        _mm512_set1_epi32, _mm512_shuffle_i32x4, _mm512_storeu_si512, _mm512_unpackhi_epi32,
        _mm512_unpackhi_epi64, _mm512_unpacklo_epi32, _mm512_unpacklo_epi64, _mm512_xor_si512,
    };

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

    let init_const = [
        _mm512_set1_epi32(SIGMA[0] as i32),
        _mm512_set1_epi32(SIGMA[1] as i32),
        _mm512_set1_epi32(SIGMA[2] as i32),
        _mm512_set1_epi32(SIGMA[3] as i32),
        _mm512_set1_epi32(kw[0] as i32),
        _mm512_set1_epi32(kw[1] as i32),
        _mm512_set1_epi32(kw[2] as i32),
        _mm512_set1_epi32(kw[3] as i32),
        _mm512_set1_epi32(kw[4] as i32),
        _mm512_set1_epi32(kw[5] as i32),
        _mm512_set1_epi32(kw[6] as i32),
        _mm512_set1_epi32(kw[7] as i32),
        _mm512_set1_epi32(0),
        _mm512_set1_epi32(nw[0] as i32),
        _mm512_set1_epi32(nw[1] as i32),
        _mm512_set1_epi32(nw[2] as i32),
    ];

    let (batches, _) = buf.as_chunks_mut::<1024>();
    for batch in batches {
        let c = *counter;
        let ctr_vec = _mm512_set_epi32(
            c.wrapping_add(15) as i32,
            c.wrapping_add(14) as i32,
            c.wrapping_add(13) as i32,
            c.wrapping_add(12) as i32,
            c.wrapping_add(11) as i32,
            c.wrapping_add(10) as i32,
            c.wrapping_add(9) as i32,
            c.wrapping_add(8) as i32,
            c.wrapping_add(7) as i32,
            c.wrapping_add(6) as i32,
            c.wrapping_add(5) as i32,
            c.wrapping_add(4) as i32,
            c.wrapping_add(3) as i32,
            c.wrapping_add(2) as i32,
            c.wrapping_add(1) as i32,
            c as i32,
        );

        *counter = c.wrapping_add(16);

        let mut x = init_const;
        x[12] = ctr_vec;

        macro_rules! qr16 {
            ($a:expr, $b:expr, $c:expr, $d:expr) => {
                x[$a] = _mm512_add_epi32(x[$a], x[$b]);
                x[$d] = _mm512_rol_epi32::<16>(_mm512_xor_si512(x[$d], x[$a]));
                x[$c] = _mm512_add_epi32(x[$c], x[$d]);
                x[$b] = _mm512_rol_epi32::<12>(_mm512_xor_si512(x[$b], x[$c]));
                x[$a] = _mm512_add_epi32(x[$a], x[$b]);
                x[$d] = _mm512_rol_epi32::<8>(_mm512_xor_si512(x[$d], x[$a]));
                x[$c] = _mm512_add_epi32(x[$c], x[$d]);
                x[$b] = _mm512_rol_epi32::<7>(_mm512_xor_si512(x[$b], x[$c]));
            };
        }

        for _ in 0..10 {
            qr16!(0, 4, 8, 12);
            qr16!(1, 5, 9, 13);
            qr16!(2, 6, 10, 14);
            qr16!(3, 7, 11, 15);
            qr16!(0, 5, 10, 15);
            qr16!(1, 6, 11, 12);
            qr16!(2, 7, 8, 13);
            qr16!(3, 4, 9, 14);
        }

        for i in 0..16 {
            let init_i = if i == 12 { ctr_vec } else { init_const[i] };
            x[i] = _mm512_add_epi32(x[i], init_i);
        }

        // In-register 16×16 `u32` transpose into 16 contiguous 64-byte keystream blocks.
        let (u0, u1, u2, u3) = transpose4_in128(x[0], x[1], x[2], x[3]);
        let (u4, u5, u6, u7) = transpose4_in128(x[4], x[5], x[6], x[7]);
        let (u8, u9, u10, u11) = transpose4_in128(x[8], x[9], x[10], x[11]);
        let (u12, u13, u14, u15) = transpose4_in128(x[12], x[13], x[14], x[15]);

        let base_ptr = batch.as_mut_ptr();
        macro_rules! xor_group4 {
            ($k:expr, $a:ident, $b:ident, $c:ident, $d:ident) => {{
                let v0 = _mm512_shuffle_i32x4::<0x88>($a, $b);
                let v1 = _mm512_shuffle_i32x4::<0xDD>($a, $b);
                let v2 = _mm512_shuffle_i32x4::<0x88>($c, $d);
                let v3 = _mm512_shuffle_i32x4::<0xDD>($c, $d);
                let ks = [
                    ($k, _mm512_shuffle_i32x4::<0x88>(v0, v2)),
                    ($k + 4, _mm512_shuffle_i32x4::<0x88>(v1, v3)),
                    ($k + 8, _mm512_shuffle_i32x4::<0xDD>(v0, v2)),
                    ($k + 12, _mm512_shuffle_i32x4::<0xDD>(v1, v3)),
                ];
                for (blk, keystream) in ks {
                    // SAFETY: `blk * 64 + 64 <= 1024`.
                    let ptr = unsafe { base_ptr.add(blk * 64) }.cast::<__m512i>();
                    // SAFETY: `ptr` points to 64 bytes inside `batch`.
                    let cur = unsafe { _mm512_loadu_si512(ptr) };
                    let res = _mm512_xor_si512(cur, keystream);
                    // SAFETY: `ptr` points to 64 writable bytes inside `batch`.
                    unsafe { _mm512_storeu_si512(ptr, res) };
                }
            }};
        }

        xor_group4!(0, u0, u4, u8, u12);
        xor_group4!(1, u1, u5, u9, u13);
        xor_group4!(2, u2, u6, u10, u14);
        xor_group4!(3, u3, u7, u11, u15);
    }
}

/// Hardware `AVX2` 8-block parallel `ChaCha20` XOR kernel (`512` bytes per iteration).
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
unsafe fn __carbyne_isa_avx2_chacha20_xor8(
    kw: &[u32; 8],
    nw: &[u32; 3],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi32, _mm256_or_si256, _mm256_set_epi32, _mm256_set1_epi32,
        _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_srli_epi32, _mm256_unpackhi_epi32,
        _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64, _mm256_xor_si256,
    };

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotl16(v: __m256i, shuf16: __m256i) -> __m256i {
        _mm256_shuffle_epi8(v, shuf16)
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotl8(v: __m256i, shuf8: __m256i) -> __m256i {
        _mm256_shuffle_epi8(v, shuf8)
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotl12(v: __m256i) -> __m256i {
        _mm256_or_si256(_mm256_slli_epi32::<12>(v), _mm256_srli_epi32::<20>(v))
    }

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotl7(v: __m256i) -> __m256i {
        _mm256_or_si256(_mm256_slli_epi32::<7>(v), _mm256_srli_epi32::<25>(v))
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
        0x0e0d_0c0f,
        0x0a09_080b,
        0x0605_0407,
        0x0201_0003,
        0x0e0d_0c0f,
        0x0a09_080b,
        0x0605_0407,
        0x0201_0003,
    );

    let init_const = [
        _mm256_set1_epi32(SIGMA[0] as i32),
        _mm256_set1_epi32(SIGMA[1] as i32),
        _mm256_set1_epi32(SIGMA[2] as i32),
        _mm256_set1_epi32(SIGMA[3] as i32),
        _mm256_set1_epi32(kw[0] as i32),
        _mm256_set1_epi32(kw[1] as i32),
        _mm256_set1_epi32(kw[2] as i32),
        _mm256_set1_epi32(kw[3] as i32),
        _mm256_set1_epi32(kw[4] as i32),
        _mm256_set1_epi32(kw[5] as i32),
        _mm256_set1_epi32(kw[6] as i32),
        _mm256_set1_epi32(kw[7] as i32),
        _mm256_set1_epi32(0),
        _mm256_set1_epi32(nw[0] as i32),
        _mm256_set1_epi32(nw[1] as i32),
        _mm256_set1_epi32(nw[2] as i32),
    ];

    let (batches, _) = buf.as_chunks_mut::<512>();
    for batch in batches {
        let c = *counter;
        let ctr_vec = _mm256_set_epi32(
            c.wrapping_add(7) as i32,
            c.wrapping_add(6) as i32,
            c.wrapping_add(5) as i32,
            c.wrapping_add(4) as i32,
            c.wrapping_add(3) as i32,
            c.wrapping_add(2) as i32,
            c.wrapping_add(1) as i32,
            c as i32,
        );

        *counter = c.wrapping_add(8);

        let mut x = init_const;
        x[12] = ctr_vec;

        macro_rules! qr8 {
            ($a:expr, $b:expr, $c:expr, $d:expr) => {
                x[$a] = _mm256_add_epi32(x[$a], x[$b]);
                x[$d] = rotl16(_mm256_xor_si256(x[$d], x[$a]), shuf16);
                x[$c] = _mm256_add_epi32(x[$c], x[$d]);
                x[$b] = rotl12(_mm256_xor_si256(x[$b], x[$c]));
                x[$a] = _mm256_add_epi32(x[$a], x[$b]);
                x[$d] = rotl8(_mm256_xor_si256(x[$d], x[$a]), shuf8);
                x[$c] = _mm256_add_epi32(x[$c], x[$d]);
                x[$b] = rotl7(_mm256_xor_si256(x[$b], x[$c]));
            };
        }

        for _ in 0..10 {
            qr8!(0, 4, 8, 12);
            qr8!(1, 5, 9, 13);
            qr8!(2, 6, 10, 14);
            qr8!(3, 7, 11, 15);
            qr8!(0, 5, 10, 15);
            qr8!(1, 6, 11, 12);
            qr8!(2, 7, 8, 13);
            qr8!(3, 4, 9, 14);
        }

        for i in 0..16 {
            let init_i = if i == 12 { ctr_vec } else { init_const[i] };
            x[i] = _mm256_add_epi32(x[i], init_i);
        }

        // Transpose 4 groups of 4 `__m256i` words into 8 contiguous 64-byte blocks and XOR in-place.
        let base_ptr = batch.as_mut_ptr();
        for g in 0..4 {
            let w0 = x[g * 4];
            let w1 = x[g * 4 + 1];
            let w2 = x[g * 4 + 2];
            let w3 = x[g * 4 + 3];

            let t0 = _mm256_unpacklo_epi32(w0, w1);
            let t1 = _mm256_unpacklo_epi32(w2, w3);
            let t2 = _mm256_unpackhi_epi32(w0, w1);
            let t3 = _mm256_unpackhi_epi32(w2, w3);

            // Lane 0..3 hold blocks 0..3, lane 4..7 hold blocks 4..7.
            let r04 = _mm256_unpacklo_epi64(t0, t1); // [b0_g, b4_g]
            let r15 = _mm256_unpackhi_epi64(t0, t1); // [b1_g, b5_g]
            let r26 = _mm256_unpacklo_epi64(t2, t3); // [b2_g, b6_g]
            let r37 = _mm256_unpackhi_epi64(t2, t3); // [b3_g, b7_g]

            let rows = [r04, r15, r26, r37];
            for (k, &row) in rows.iter().enumerate() {
                // Low 128 bits -> block `k`, offset `g * 16`.
                // High 128 bits -> block `k + 4`, offset `g * 16`.
                let lo128 = core::arch::x86_64::_mm256_castsi256_si128(row);
                let hi128 = core::arch::x86_64::_mm256_extracti128_si256::<1>(row);

                let off_lo = k * 64 + g * 16;
                let off_hi = (k + 4) * 64 + g * 16;

                // SAFETY: `off_lo + 16 <= 512`.
                let p_lo = unsafe { base_ptr.add(off_lo) }.cast::<core::arch::x86_64::__m128i>();
                // SAFETY: `p_lo` points to 16 bytes inside `batch`.
                let cur_lo = unsafe { core::arch::x86_64::_mm_loadu_si128(p_lo) };
                let res_lo = core::arch::x86_64::_mm_xor_si128(cur_lo, lo128);
                // SAFETY: `p_lo` points to 16 writable bytes inside `batch`.
                unsafe { core::arch::x86_64::_mm_storeu_si128(p_lo, res_lo) };

                // SAFETY: `off_hi + 16 <= 512`.
                let p_hi = unsafe { base_ptr.add(off_hi) }.cast::<core::arch::x86_64::__m128i>();
                // SAFETY: `p_hi` points to 16 bytes inside `batch`.
                let cur_hi = unsafe { core::arch::x86_64::_mm_loadu_si128(p_hi) };
                let res_hi = core::arch::x86_64::_mm_xor_si128(cur_hi, hi128);
                // SAFETY: `p_hi` points to 16 writable bytes inside `batch`.
                unsafe { core::arch::x86_64::_mm_storeu_si128(p_hi, res_hi) };
            }
        }
    }
}

/// Hardware `ARMv8 NEON` 4-block parallel `ChaCha20` XOR kernel (`256` bytes per iteration).
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing, clippy::too_many_lines)]
unsafe fn __carbyne_isa_neon_chacha20_xor4(
    kw: &[u32; 8],
    nw: &[u32; 3],
    counter: &mut u32,
    buf: &mut [u8],
) {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, vdupq_n_u32, veorq_u8, veorq_u32, vld1q_u8, vld1q_u32, vorrq_u32,
        vreinterpretq_u8_u32, vshlq_n_u32, vshrq_n_u32, vst1q_u8, vtrn1q_u32, vtrn2q_u32,
        vzip1q_u64, vzip2q_u64,
    };

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotl16(v: uint32x4_t) -> uint32x4_t {
        vorrq_u32(vshlq_n_u32::<16>(v), vshrq_n_u32::<16>(v))
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotl12(v: uint32x4_t) -> uint32x4_t {
        vorrq_u32(vshlq_n_u32::<12>(v), vshrq_n_u32::<20>(v))
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotl8(v: uint32x4_t) -> uint32x4_t {
        vorrq_u32(vshlq_n_u32::<8>(v), vshrq_n_u32::<24>(v))
    }

    #[target_feature(enable = "neon")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn rotl7(v: uint32x4_t) -> uint32x4_t {
        vorrq_u32(vshlq_n_u32::<7>(v), vshrq_n_u32::<25>(v))
    }

    let init_const = [
        vdupq_n_u32(SIGMA[0]),
        vdupq_n_u32(SIGMA[1]),
        vdupq_n_u32(SIGMA[2]),
        vdupq_n_u32(SIGMA[3]),
        vdupq_n_u32(kw[0]),
        vdupq_n_u32(kw[1]),
        vdupq_n_u32(kw[2]),
        vdupq_n_u32(kw[3]),
        vdupq_n_u32(kw[4]),
        vdupq_n_u32(kw[5]),
        vdupq_n_u32(kw[6]),
        vdupq_n_u32(kw[7]),
        vdupq_n_u32(0),
        vdupq_n_u32(nw[0]),
        vdupq_n_u32(nw[1]),
        vdupq_n_u32(nw[2]),
    ];

    let (batches, _) = buf.as_chunks_mut::<256>();
    for batch in batches {
        let c = *counter;
        let ctr_arr = [c, c.wrapping_add(1), c.wrapping_add(2), c.wrapping_add(3)];
        *counter = c.wrapping_add(4);
        // SAFETY: 4-element `u32` array.
        let ctr_vec = unsafe { vld1q_u32(ctr_arr.as_ptr()) };

        let mut x = init_const;
        x[12] = ctr_vec;

        macro_rules! qr4 {
            ($a:expr, $b:expr, $c:expr, $d:expr) => {
                x[$a] = vaddq_u32(x[$a], x[$b]);
                x[$d] = rotl16(veorq_u32(x[$d], x[$a]));
                x[$c] = vaddq_u32(x[$c], x[$d]);
                x[$b] = rotl12(veorq_u32(x[$b], x[$c]));
                x[$a] = vaddq_u32(x[$a], x[$b]);
                x[$d] = rotl8(veorq_u32(x[$d], x[$a]));
                x[$c] = vaddq_u32(x[$c], x[$d]);
                x[$b] = rotl7(veorq_u32(x[$b], x[$c]));
            };
        }

        for _ in 0..10 {
            qr4!(0, 4, 8, 12);
            qr4!(1, 5, 9, 13);
            qr4!(2, 6, 10, 14);
            qr4!(3, 7, 11, 15);
            qr4!(0, 5, 10, 15);
            qr4!(1, 6, 11, 12);
            qr4!(2, 7, 8, 13);
            qr4!(3, 4, 9, 14);
        }

        for i in 0..16 {
            let init_i = if i == 12 { ctr_vec } else { init_const[i] };
            x[i] = vaddq_u32(x[i], init_i);
        }

        let base_ptr = batch.as_mut_ptr();
        for g in 0..4 {
            let w0 = x[g * 4];
            let w1 = x[g * 4 + 1];
            let w2 = x[g * 4 + 2];
            let w3 = x[g * 4 + 3];

            let t0 = core::arch::aarch64::vreinterpretq_u64_u32(vtrn1q_u32(w0, w1));
            let t1 = core::arch::aarch64::vreinterpretq_u64_u32(vtrn2q_u32(w0, w1));
            let t2 = core::arch::aarch64::vreinterpretq_u64_u32(vtrn1q_u32(w2, w3));
            let t3 = core::arch::aarch64::vreinterpretq_u64_u32(vtrn2q_u32(w2, w3));

            let rows = [
                vreinterpretq_u8_u32(core::arch::aarch64::vreinterpretq_u32_u64(vzip1q_u64(
                    t0, t2,
                ))),
                vreinterpretq_u8_u32(core::arch::aarch64::vreinterpretq_u32_u64(vzip1q_u64(
                    t1, t3,
                ))),
                vreinterpretq_u8_u32(core::arch::aarch64::vreinterpretq_u32_u64(vzip2q_u64(
                    t0, t2,
                ))),
                vreinterpretq_u8_u32(core::arch::aarch64::vreinterpretq_u32_u64(vzip2q_u64(
                    t1, t3,
                ))),
            ];

            for (k, &row) in rows.iter().enumerate() {
                let off = k * 64 + g * 16;
                // SAFETY: `off + 16 <= 256`.
                let p = unsafe { base_ptr.add(off) };
                // SAFETY: `p` points to 16 bytes inside `batch`.
                let cur = unsafe { vld1q_u8(p) };
                let xored = veorq_u8(cur, row);
                // SAFETY: `p` points to 16 writable bytes inside `batch`.
                unsafe { vst1q_u8(p, xored) };
            }
        }
    }
}
