//! FIPS 180-4 SHA-256, SHA-384, and SHA-512 with runtime SHA-NI / `ARMv8` SHA2 dispatch.
//!
//! Portable kernels are 100% safe Rust; hardware-accelerated kernels live in runtime-gated
//! `.carbyne_isa` functions verified bit-identical to the portable implementation.

use carbyne_sys::CpuFeatures;

use crate::secret::Zeroize;

/// Common interface for fixed-output cryptographic hash functions (used by `Hmac` and `Hkdf`).
pub trait Digest: Clone + Default + Zeroize {
    /// Block size in bytes (e.g. 64 for SHA-256, 128 for SHA-512).
    const BLOCK_LEN: usize;

    /// Output digest size in bytes (e.g. 32 for SHA-256, 48 for SHA-384, 64 for SHA-512).
    const OUTPUT_LEN: usize;

    /// Fixed-size digest byte array (`[u8; OUTPUT_LEN]`).
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy + Zeroize;

    /// All-zero output sentinel.
    const ZERO_OUTPUT: Self::Output;

    /// Creates a fresh hasher state.
    #[must_use]
    fn new() -> Self;

    /// Absorbs `data` into the running hash state.
    fn update(&mut self, data: &[u8]);

    /// Finalizes the hash in place without cloning, volatile-zeroizing intermediate state and
    /// resetting `self` to a clean empty hasher ready for reuse.
    #[must_use]
    fn finalize_in_place(&mut self) -> Self::Output;

    /// Finalizes the hash and returns the digest, zeroizing internal state on drop.
    #[must_use]
    #[inline]
    fn finalize(mut self) -> Self::Output {
        self.finalize_in_place()
    }

    /// Computes the digest of `data` in one shot.
    #[must_use]
    #[inline]
    fn digest(data: &[u8]) -> Self::Output {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

// =============================================================================
// SHA-256 (FIPS 180-4)
// =============================================================================

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
    features: CpuFeatures,
}

impl core::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha256")
            .field("total_len", &self.total_len)
            .finish_non_exhaustive()
    }
}

impl Default for Sha256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Sha256 {
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
        self.buf_len.zeroize();
        self.total_len.zeroize();
    }
}

impl Drop for Sha256 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Sha256 {
    pub const BLOCK_LEN: usize = 64;
    pub const OUTPUT_LEN: usize = 32;

    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::with_features(CpuFeatures::cached())
    }

    #[must_use]
    #[inline]
    pub fn with_features(features: CpuFeatures) -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
            features: features.intersection(CpuFeatures::cached()),
        }
    }

    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }

        let new_len = self.total_len.saturating_add(data.len() as u64);
        carbyne_sys::invariant!(
            new_len < (1u64 << 61),
            "SHA-256 input exceeds FIPS 180-4 2^64-1 bit maximum"
        );

        self.total_len = new_len;

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }

            self.buf_len += take;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                compress_sha256_blocks(
                    &mut self.state,
                    core::slice::from_ref(&self.buf),
                    self.features,
                );

                self.buf_len = 0;
            }
        }

        let (blocks, rem) = data.as_chunks::<64>();
        if !blocks.is_empty() {
            compress_sha256_blocks(&mut self.state, blocks, self.features);
        }

        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }

            self.buf_len = rem.len();
        }
    }

    #[must_use]
    fn finalize_in_place(&mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut pad = [0u8; 64];
        if let (Some(dst), Some(src)) = (pad.get_mut(..self.buf_len), self.buf.get(..self.buf_len))
        {
            dst.copy_from_slice(src);
        }

        if let Some(slot) = pad.get_mut(self.buf_len) {
            *slot = 0x80;
        }

        if self.buf_len >= 56 {
            compress_sha256_blocks(&mut self.state, core::slice::from_ref(&pad), self.features);
            pad = [0u8; 64];
        }

        if let Some(len_slot) = pad.get_mut(56..64) {
            len_slot.copy_from_slice(&bit_len.to_be_bytes());
        }

        compress_sha256_blocks(&mut self.state, core::slice::from_ref(&pad), self.features);
        pad.zeroize();

        let mut out = [0u8; 32];
        let (chunks, _) = out.as_chunks_mut::<4>();
        for (chunk, &word) in chunks.iter_mut().zip(self.state.iter()) {
            *chunk = word.to_be_bytes();
        }

        self.zeroize();
        self.state = SHA256_IV;
        out
    }

    #[must_use]
    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        self.finalize_in_place()
    }
}

impl Digest for Sha256 {
    const BLOCK_LEN: usize = 64;
    const OUTPUT_LEN: usize = 32;

    type Output = [u8; 32];

    const ZERO_OUTPUT: Self::Output = [0u8; 32];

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
        Self::finalize_in_place(self)
    }
}

/// Computes SHA-256 of `data` in one shot.
#[must_use]
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Computes SHA-256 of `data` using an explicit [`CpuFeatures`] mask (for dual-ISA verification).
#[must_use]
#[inline]
pub fn sha256_with_features(data: &[u8], features: CpuFeatures) -> [u8; 32] {
    let mut h = Sha256::with_features(features);
    h.update(data);
    h.finalize()
}

#[inline]
fn compress_sha256_blocks(state: &mut [u32; 8], blocks: &[[u8; 64]], features: CpuFeatures) {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.has_x86_sha() && features.contains(CpuFeatures::X86_SSE4_1) {
        // SAFETY: `CpuFeatures` verified both `SHA` and `SSE4.1` on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_sha_ni_sha256_blocks(state, blocks);
        }

        return;
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    if features.has_arm_sha2() {
        // SAFETY: `CpuFeatures` verified ARMv8 `SHA2` on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_arm_sha256_blocks(state, blocks);
        }

        return;
    }

    let _ = features;
    compress_sha256_scalar(state, blocks);
}

#[allow(clippy::indexing_slicing, clippy::many_single_char_names)]
fn compress_sha256_scalar(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let mut w = [0u32; 64];

    for block in blocks {
        let (b_chunks, _) = block.as_chunks::<4>();
        for (slot, &b) in w.iter_mut().zip(b_chunks.iter()) {
            *slot = u32::from_be_bytes(b);
        }

        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

        macro_rules! round {
            ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
                let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
                let ch = ($e & $f) ^ ((!$e) & $g);
                let t1 = $h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(SHA256_K[$i])
                    .wrapping_add(w[$i]);
                let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
                let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
                let t2 = s0.wrapping_add(maj);
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(t2);
            }};
        }

        let mut i = 0usize;
        while i < 64 {
            round!(i, a, b, c, d, e, f, g, h);
            round!(i + 1, h, a, b, c, d, e, f, g);
            round!(i + 2, g, h, a, b, c, d, e, f);
            round!(i + 3, f, g, h, a, b, c, d, e);
            round!(i + 4, e, f, g, h, a, b, c, d);
            round!(i + 5, d, e, f, g, h, a, b, c);
            round!(i + 6, c, d, e, f, g, h, a, b);
            round!(i + 7, b, c, d, e, f, g, h, a);
            i += 8;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    w.zeroize();
}

/// Hardware `x86_64` SHA-NI + SSE4.1 SHA-256 block compression kernel.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "sha,sse4.1")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_sha_ni_sha256_blocks(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_loadu_si128, _mm_set_epi32, _mm_set_epi64x,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8,
        _mm_shuffle_epi32, _mm_storeu_si128, _mm_unpackhi_epi64, _mm_unpacklo_epi64,
    };

    #[target_feature(enable = "sse4.1")]
    #[unsafe(link_section = carbyne_sys::isa_section!())]
    #[inline]
    fn k4(i: usize) -> __m128i {
        _mm_set_epi32(
            SHA256_K[i + 3] as i32,
            SHA256_K[i + 2] as i32,
            SHA256_K[i + 1] as i32,
            SHA256_K[i] as i32,
        )
    }

    let shuf_mask = _mm_set_epi64x(
        0x0c0d_0e0f_0809_0a0b_u64 as i64,
        0x0405_0607_0001_0203_u64 as i64,
    );

    // Load state into `state0 = [a, b, e, f]` (in high..low lane order) and `state1 = [c, d, g, h]`.
    let st_lo_ptr = state.as_ptr().cast::<__m128i>();
    // SAFETY: `state` holds 8 `u32` words = 32 bytes.
    let tmp0 = unsafe { _mm_loadu_si128(st_lo_ptr) }; // [d, c, b, a]
    // SAFETY: offset 4 `u32` words is in bounds of `state`.
    let st_hi_ptr = unsafe { state.as_ptr().add(4) }.cast::<__m128i>();
    // SAFETY: `st_hi_ptr` points to the upper 16 bytes of `state`.
    let tmp1 = unsafe { _mm_loadu_si128(st_hi_ptr) }; // [h, g, f, e]

    let abcd = _mm_shuffle_epi32::<0x1B>(tmp0); // [a, b, c, d] (a in lane 3)
    let efgh = _mm_shuffle_epi32::<0x1B>(tmp1); // [e, f, g, h] (e in lane 3)

    let mut state0 = _mm_unpackhi_epi64(efgh, abcd); // [a, b, e, f]
    let mut state1 = _mm_unpacklo_epi64(efgh, abcd); // [c, d, g, h]

    for block in blocks {
        let abef_save = state0;
        let cdgh_save = state1;

        let bp0 = block.as_ptr().cast::<__m128i>();
        // SAFETY: offset 16..32 within 64-byte block.
        let bp1 = unsafe { bp0.add(1) };
        // SAFETY: offset 32..48 within 64-byte block.
        let bp2 = unsafe { bp0.add(2) };
        // SAFETY: offset 48..64 within 64-byte block.
        let bp3 = unsafe { bp0.add(3) };
        // SAFETY: `bp0` points to bytes 0..16 of `block`.
        let mut msg0 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(bp0) }, shuf_mask);
        // SAFETY: `bp1` points to bytes 16..32 of `block`.
        let mut msg1 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(bp1) }, shuf_mask);
        // SAFETY: `bp2` points to bytes 32..48 of `block`.
        let mut msg2 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(bp2) }, shuf_mask);
        // SAFETY: `bp3` points to bytes 48..64 of `block`.
        let mut msg3 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(bp3) }, shuf_mask);

        // Rounds 0..4
        let mut msg = _mm_add_epi32(msg0, k4(0));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        msg = _mm_shuffle_epi32::<0x0E>(msg);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

        // Rounds 4..8
        msg = _mm_add_epi32(msg1, k4(4));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        msg = _mm_shuffle_epi32::<0x0E>(msg);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
        msg0 = _mm_sha256msg1_epu32(msg0, msg1);

        // Rounds 8..12
        msg = _mm_add_epi32(msg2, k4(8));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        msg = _mm_shuffle_epi32::<0x0E>(msg);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
        msg1 = _mm_sha256msg1_epu32(msg1, msg2);

        // Rounds 12..16
        msg = _mm_add_epi32(msg3, k4(12));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        let mut tmp = _mm_alignr_epi8::<4>(msg3, msg2);
        msg0 = _mm_add_epi32(msg0, tmp);
        msg0 = _mm_sha256msg2_epu32(msg0, msg3);
        msg = _mm_shuffle_epi32::<0x0E>(msg);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
        msg2 = _mm_sha256msg1_epu32(msg2, msg3);

        // Macro for rounds 16..52 (each step advances 4 rounds and updates message schedule).
        macro_rules! step4 {
            ($k_idx:expr, $m0:ident, $m1:ident, $m2:ident, $m3:ident) => {{
                msg = _mm_add_epi32($m0, k4($k_idx));
                state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
                tmp = _mm_alignr_epi8::<4>($m0, $m3);
                $m1 = _mm_add_epi32($m1, tmp);
                $m1 = _mm_sha256msg2_epu32($m1, $m0);
                msg = _mm_shuffle_epi32::<0x0E>(msg);
                state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
                $m3 = _mm_sha256msg1_epu32($m3, $m0);
            }};
        }

        step4!(16, msg0, msg1, msg2, msg3);
        step4!(20, msg1, msg2, msg3, msg0);
        step4!(24, msg2, msg3, msg0, msg1);
        step4!(28, msg3, msg0, msg1, msg2);
        step4!(32, msg0, msg1, msg2, msg3);
        step4!(36, msg1, msg2, msg3, msg0);
        step4!(40, msg2, msg3, msg0, msg1);
        step4!(44, msg3, msg0, msg1, msg2);
        step4!(48, msg0, msg1, msg2, msg3);

        // Rounds 52..56
        msg = _mm_add_epi32(msg1, k4(52));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        tmp = _mm_alignr_epi8::<4>(msg1, msg0);
        msg2 = _mm_add_epi32(msg2, tmp);
        msg2 = _mm_sha256msg2_epu32(msg2, msg1);
        msg = _mm_shuffle_epi32::<0x0E>(msg);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

        // Rounds 56..60
        msg = _mm_add_epi32(msg2, k4(56));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        tmp = _mm_alignr_epi8::<4>(msg2, msg1);
        msg3 = _mm_add_epi32(msg3, tmp);
        msg3 = _mm_sha256msg2_epu32(msg3, msg2);
        msg = _mm_shuffle_epi32::<0x0E>(msg);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

        // Rounds 60..64
        msg = _mm_add_epi32(msg3, k4(60));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        msg = _mm_shuffle_epi32::<0x0E>(msg);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);
    }

    // Unpack `[a, b, e, f]` and `[c, d, g, h]` back to `[a, b, c, d, e, f, g, h]`.
    let out_abcd = _mm_shuffle_epi32::<0x1B>(_mm_unpackhi_epi64(state1, state0));
    let out_efgh = _mm_shuffle_epi32::<0x1B>(_mm_unpacklo_epi64(state1, state0));
    let out_lo_ptr = state.as_mut_ptr().cast::<__m128i>();
    // SAFETY: offset 4 `u32` words is in bounds of `state`.
    let out_hi_ptr = unsafe { state.as_mut_ptr().add(4) }.cast::<__m128i>();
    // SAFETY: `out_lo_ptr` points to lower 4 `u32` words of `state`.
    unsafe { _mm_storeu_si128(out_lo_ptr, out_abcd) };
    // SAFETY: `out_hi_ptr` points to upper 4 `u32` words of `state`.
    unsafe { _mm_storeu_si128(out_hi_ptr, out_efgh) };
}

/// Hardware `aarch64` `ARMv8` SHA2 SHA-256 block compression kernel.
#[cfg(all(not(miri), target_arch = "aarch64"))]
#[target_feature(enable = "sha2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(unsafe_code, clippy::indexing_slicing)]
unsafe fn __carbyne_isa_arm_sha256_blocks(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    use core::arch::aarch64::{
        vaddq_u32, vld1q_u8, vld1q_u32, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
        vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
    };

    let st_lo = state.as_ptr();
    // SAFETY: offset 4 `u32` words is in bounds of `state`.
    let st_hi = unsafe { st_lo.add(4) };
    // SAFETY: `state` holds 8 `u32` words.
    let mut abcd = unsafe { vld1q_u32(st_lo) };
    // SAFETY: upper 4 `u32` words of `state`.
    let mut efgh = unsafe { vld1q_u32(st_hi) };

    for block in blocks {
        let abcd_save = abcd;
        let efgh_save = efgh;

        let bp0 = block.as_ptr();
        // SAFETY: offset 16..32 within 64-byte block.
        let bp1 = unsafe { bp0.add(16) };
        // SAFETY: offset 32..48 within 64-byte block.
        let bp2 = unsafe { bp0.add(32) };
        // SAFETY: offset 48..64 within 64-byte block.
        let bp3 = unsafe { bp0.add(48) };
        // SAFETY: `bp0` points to bytes 0..16 of `block`.
        let mut s0 = vreinterpretq_u32_u8(vrev32q_u8(unsafe { vld1q_u8(bp0) }));
        // SAFETY: `bp1` points to bytes 16..32 of `block`.
        let mut s1 = vreinterpretq_u32_u8(vrev32q_u8(unsafe { vld1q_u8(bp1) }));
        // SAFETY: `bp2` points to bytes 32..48 of `block`.
        let mut s2 = vreinterpretq_u32_u8(vrev32q_u8(unsafe { vld1q_u8(bp2) }));
        // SAFETY: `bp3` points to bytes 48..64 of `block`.
        let mut s3 = vreinterpretq_u32_u8(vrev32q_u8(unsafe { vld1q_u8(bp3) }));

        macro_rules! arm_step4 {
            ($k_idx:expr, $m0:ident, $m1:ident, $m2:ident, $m3:ident, $update:expr) => {{
                // SAFETY: `SHA256_K` has 64 elements; `$k_idx + 4 <= 64`.
                let kp = unsafe { SHA256_K.as_ptr().add($k_idx) };
                // SAFETY: `kp` points to 4 `u32` words in `SHA256_K`.
                let k = unsafe { vld1q_u32(kp) };
                let wk = vaddq_u32($m0, k);
                let prev = abcd;
                abcd = vsha256hq_u32(abcd, efgh, wk);
                efgh = vsha256h2q_u32(efgh, prev, wk);
                if $update {
                    $m0 = vsha256su0q_u32($m0, $m1);
                    $m0 = vsha256su1q_u32($m0, $m2, $m3);
                }
            }};
        }

        arm_step4!(0, s0, s1, s2, s3, true);
        arm_step4!(4, s1, s2, s3, s0, true);
        arm_step4!(8, s2, s3, s0, s1, true);
        arm_step4!(12, s3, s0, s1, s2, true);
        arm_step4!(16, s0, s1, s2, s3, true);
        arm_step4!(20, s1, s2, s3, s0, true);
        arm_step4!(24, s2, s3, s0, s1, true);
        arm_step4!(28, s3, s0, s1, s2, true);
        arm_step4!(32, s0, s1, s2, s3, true);
        arm_step4!(36, s1, s2, s3, s0, true);
        arm_step4!(40, s2, s3, s0, s1, true);
        arm_step4!(44, s3, s0, s1, s2, true);
        arm_step4!(48, s0, s1, s2, s3, false);
        arm_step4!(52, s1, s2, s3, s0, false);
        arm_step4!(56, s2, s3, s0, s1, false);
        arm_step4!(60, s3, s0, s1, s2, false);

        abcd = vaddq_u32(abcd, abcd_save);
        efgh = vaddq_u32(efgh, efgh_save);
    }

    let out_lo = state.as_mut_ptr();
    // SAFETY: offset 4 `u32` words is in bounds of `state`.
    let out_hi = unsafe { out_lo.add(4) };
    // SAFETY: `out_lo` points to lower 4 `u32` words of `state`.
    unsafe { vst1q_u32(out_lo, abcd) };
    // SAFETY: `out_hi` points to upper 4 `u32` words of `state`.
    unsafe { vst1q_u32(out_hi, efgh) };
}

// =============================================================================
// SHA-512 & SHA-384 (FIPS 180-4)
// =============================================================================

const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA384_IV: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

#[derive(Clone)]
struct Sha512Core {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
    features: CpuFeatures,
}

impl Zeroize for Sha512Core {
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
        self.buf_len.zeroize();
        self.total_len.zeroize();
    }
}

impl Drop for Sha512Core {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Sha512Core {
    #[inline]
    fn with_features(iv: [u64; 8], features: CpuFeatures) -> Self {
        Self {
            state: iv,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
            features: features.intersection(CpuFeatures::cached()),
        }
    }

    #[inline]
    fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }

        let new_len = self.total_len.saturating_add(data.len() as u128);
        carbyne_sys::invariant!(
            new_len < (1u128 << 125),
            "SHA-512/384 input exceeds FIPS 180-4 2^128-1 bit maximum"
        );

        self.total_len = new_len;

        if self.buf_len > 0 {
            let need = 128 - self.buf_len;
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }

            self.buf_len += take;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 128 {
                compress_sha512_blocks(
                    &mut self.state,
                    core::slice::from_ref(&self.buf),
                    self.features,
                );

                self.buf_len = 0;
            }
        }

        let (blocks, rem) = data.as_chunks::<128>();
        if !blocks.is_empty() {
            compress_sha512_blocks(&mut self.state, blocks, self.features);
        }

        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }

            self.buf_len = rem.len();
        }
    }

    fn finalize_state(&mut self) {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut pad = [0u8; 128];
        if let (Some(dst), Some(src)) = (pad.get_mut(..self.buf_len), self.buf.get(..self.buf_len))
        {
            dst.copy_from_slice(src);
        }

        if let Some(slot) = pad.get_mut(self.buf_len) {
            *slot = 0x80;
        }

        if self.buf_len >= 112 {
            compress_sha512_blocks(&mut self.state, core::slice::from_ref(&pad), self.features);
            pad = [0u8; 128];
        }

        if let Some(len_slot) = pad.get_mut(112..128) {
            len_slot.copy_from_slice(&bit_len.to_be_bytes());
        }

        compress_sha512_blocks(&mut self.state, core::slice::from_ref(&pad), self.features);
        pad.zeroize();
    }
}

#[inline]
fn compress_sha512_blocks(state: &mut [u64; 8], blocks: &[[u8; 128]], features: CpuFeatures) {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.contains(
        CpuFeatures::X86_AVX2
            .union(CpuFeatures::X86_BMI1)
            .union(CpuFeatures::X86_BMI2),
    ) {
        // SAFETY: `features` is intersected with `CpuFeatures::cached()`, verifying AVX2+BMI1+BMI2.
        #[allow(unsafe_code)]
        unsafe {
            __carbyne_isa_avx2_sha512_compress(state, blocks);
        }

        return;
    }

    let _ = features;
    compress_sha512_portable(state, blocks);
}

#[allow(clippy::indexing_slicing, clippy::many_single_char_names)]
fn compress_sha512_portable(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let mut w = [0u64; 80];

    for block in blocks {
        let (b_chunks, _) = block.as_chunks::<8>();
        for (slot, &b) in w.iter_mut().zip(b_chunks.iter()) {
            *slot = u64::from_be_bytes(b);
        }

        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

        macro_rules! round64 {
            ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
                let s1 = $e.rotate_right(14) ^ $e.rotate_right(18) ^ $e.rotate_right(41);
                let ch = ($e & $f) ^ ((!$e) & $g);
                let t1 = $h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(SHA512_K[$i])
                    .wrapping_add(w[$i]);
                let s0 = $a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39);
                let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
                let t2 = s0.wrapping_add(maj);
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(t2);
            }};
        }

        let mut i = 0usize;
        while i < 80 {
            round64!(i, a, b, c, d, e, f, g, h);
            round64!(i + 1, h, a, b, c, d, e, f, g);
            round64!(i + 2, g, h, a, b, c, d, e, f);
            round64!(i + 3, f, g, h, a, b, c, d, e);
            round64!(i + 4, e, f, g, h, a, b, c, d);
            round64!(i + 5, d, e, f, g, h, a, b, c);
            round64!(i + 6, c, d, e, f, g, h, a, b);
            round64!(i + 7, b, c, d, e, f, g, h, a);
            i += 8;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    w.zeroize();
}

/// Hardware `x86_64` `AVX2 + BMI1 + BMI2` SHA-512 compression kernel (16-word rolling register
/// schedule interleaved with rounds, BMI2 `rorx` non-destructive rotates, and BMI1 `andn` `Ch`).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2,bmi1,bmi2")]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]
unsafe fn __carbyne_isa_avx2_sha512_compress(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let mut w = [0u64; 16];

    for block in blocks {
        let (b_chunks, _) = block.as_chunks::<8>();
        w[0] = u64::from_be_bytes(b_chunks[0]);
        w[1] = u64::from_be_bytes(b_chunks[1]);
        w[2] = u64::from_be_bytes(b_chunks[2]);
        w[3] = u64::from_be_bytes(b_chunks[3]);
        w[4] = u64::from_be_bytes(b_chunks[4]);
        w[5] = u64::from_be_bytes(b_chunks[5]);
        w[6] = u64::from_be_bytes(b_chunks[6]);
        w[7] = u64::from_be_bytes(b_chunks[7]);
        w[8] = u64::from_be_bytes(b_chunks[8]);
        w[9] = u64::from_be_bytes(b_chunks[9]);
        w[10] = u64::from_be_bytes(b_chunks[10]);
        w[11] = u64::from_be_bytes(b_chunks[11]);
        w[12] = u64::from_be_bytes(b_chunks[12]);
        w[13] = u64::from_be_bytes(b_chunks[13]);
        w[14] = u64::from_be_bytes(b_chunks[14]);
        w[15] = u64::from_be_bytes(b_chunks[15]);

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

        macro_rules! round64_bmi {
            ($r:expr, $wi:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
                let s1 = $e.rotate_right(14) ^ $e.rotate_right(18) ^ $e.rotate_right(41);
                let ch = ($e & $f) ^ ((!$e) & $g);
                let t1 = $h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(SHA512_K[$r])
                    .wrapping_add($wi);
                let s0 = $a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39);
                let maj = ($a & ($b ^ $c)) ^ ($b & $c);
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(s0).wrapping_add(maj);
            }};
        }

        macro_rules! sched_round64_bmi {
            ($r:expr, $i0:expr, $i1:expr, $i9:expr, $i14:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
                let w15 = w[$i1];
                let w2 = w[$i14];
                let sig0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
                let sig1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
                let wi = w[$i0]
                    .wrapping_add(sig0)
                    .wrapping_add(w[$i9])
                    .wrapping_add(sig1);
                w[$i0] = wi;
                round64_bmi!($r, wi, $a, $b, $c, $d, $e, $f, $g, $h);
            }};
        }

        macro_rules! block16_expand {
            ($base:expr) => {{
                sched_round64_bmi!($base, 0, 1, 9, 14, a, b, c, d, e, f, g, h);
                sched_round64_bmi!($base + 1, 1, 2, 10, 15, h, a, b, c, d, e, f, g);
                sched_round64_bmi!($base + 2, 2, 3, 11, 0, g, h, a, b, c, d, e, f);
                sched_round64_bmi!($base + 3, 3, 4, 12, 1, f, g, h, a, b, c, d, e);
                sched_round64_bmi!($base + 4, 4, 5, 13, 2, e, f, g, h, a, b, c, d);
                sched_round64_bmi!($base + 5, 5, 6, 14, 3, d, e, f, g, h, a, b, c);
                sched_round64_bmi!($base + 6, 6, 7, 15, 4, c, d, e, f, g, h, a, b);
                sched_round64_bmi!($base + 7, 7, 8, 0, 5, b, c, d, e, f, g, h, a);
                sched_round64_bmi!($base + 8, 8, 9, 1, 6, a, b, c, d, e, f, g, h);
                sched_round64_bmi!($base + 9, 9, 10, 2, 7, h, a, b, c, d, e, f, g);
                sched_round64_bmi!($base + 10, 10, 11, 3, 8, g, h, a, b, c, d, e, f);
                sched_round64_bmi!($base + 11, 11, 12, 4, 9, f, g, h, a, b, c, d, e);
                sched_round64_bmi!($base + 12, 12, 13, 5, 10, e, f, g, h, a, b, c, d);
                sched_round64_bmi!($base + 13, 13, 14, 6, 11, d, e, f, g, h, a, b, c);
                sched_round64_bmi!($base + 14, 14, 15, 7, 12, c, d, e, f, g, h, a, b);
                sched_round64_bmi!($base + 15, 15, 0, 8, 13, b, c, d, e, f, g, h, a);
            }};
        }

        round64_bmi!(0, w[0], a, b, c, d, e, f, g, h);
        round64_bmi!(1, w[1], h, a, b, c, d, e, f, g);
        round64_bmi!(2, w[2], g, h, a, b, c, d, e, f);
        round64_bmi!(3, w[3], f, g, h, a, b, c, d, e);
        round64_bmi!(4, w[4], e, f, g, h, a, b, c, d);
        round64_bmi!(5, w[5], d, e, f, g, h, a, b, c);
        round64_bmi!(6, w[6], c, d, e, f, g, h, a, b);
        round64_bmi!(7, w[7], b, c, d, e, f, g, h, a);
        round64_bmi!(8, w[8], a, b, c, d, e, f, g, h);
        round64_bmi!(9, w[9], h, a, b, c, d, e, f, g);
        round64_bmi!(10, w[10], g, h, a, b, c, d, e, f);
        round64_bmi!(11, w[11], f, g, h, a, b, c, d, e);
        round64_bmi!(12, w[12], e, f, g, h, a, b, c, d);
        round64_bmi!(13, w[13], d, e, f, g, h, a, b, c);
        round64_bmi!(14, w[14], c, d, e, f, g, h, a, b);
        round64_bmi!(15, w[15], b, c, d, e, f, g, h, a);

        block16_expand!(16);
        block16_expand!(32);
        block16_expand!(48);
        block16_expand!(64);

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    w.zeroize();
}

/// Streaming FIPS 180-4 SHA-512 hasher.
#[derive(Clone)]
pub struct Sha512 {
    core: Sha512Core,
}

impl core::fmt::Debug for Sha512 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha512")
            .field("total_len", &self.core.total_len)
            .finish_non_exhaustive()
    }
}

impl Default for Sha512 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Sha512 {
    #[inline]
    fn zeroize(&mut self) {
        self.core.zeroize();
    }
}

impl Sha512 {
    pub const BLOCK_LEN: usize = 128;
    pub const OUTPUT_LEN: usize = 64;

    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::with_features(CpuFeatures::cached())
    }

    #[must_use]
    #[inline]
    pub fn with_features(features: CpuFeatures) -> Self {
        Self {
            core: Sha512Core::with_features(SHA512_IV, features),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.core.update(data);
    }

    #[must_use]
    fn finalize_in_place(&mut self) -> [u8; 64] {
        self.core.finalize_state();
        let mut out = [0u8; 64];
        let (chunks, _) = out.as_chunks_mut::<8>();
        for (chunk, &word) in chunks.iter_mut().zip(self.core.state.iter()) {
            *chunk = word.to_be_bytes();
        }

        self.core.zeroize();
        self.core.state = SHA512_IV;
        out
    }

    #[must_use]
    #[inline]
    pub fn finalize(mut self) -> [u8; 64] {
        self.finalize_in_place()
    }
}

impl Digest for Sha512 {
    const BLOCK_LEN: usize = 128;
    const OUTPUT_LEN: usize = 64;

    type Output = [u8; 64];

    const ZERO_OUTPUT: Self::Output = [0u8; 64];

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
        Self::finalize_in_place(self)
    }
}

/// Computes SHA-512 of `data` in one shot.
#[must_use]
#[inline]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

/// Computes SHA-512 of `data` with an explicit [`CpuFeatures`] mask (for dual-ISA verification).
#[must_use]
#[inline]
pub fn sha512_with_features(data: &[u8], features: CpuFeatures) -> [u8; 64] {
    let mut h = Sha512::with_features(features);
    h.update(data);
    h.finalize()
}

/// Streaming FIPS 180-4 SHA-384 hasher.
#[derive(Clone)]
pub struct Sha384 {
    core: Sha512Core,
}

impl core::fmt::Debug for Sha384 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha384")
            .field("total_len", &self.core.total_len)
            .finish_non_exhaustive()
    }
}

impl Default for Sha384 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Sha384 {
    #[inline]
    fn zeroize(&mut self) {
        self.core.zeroize();
    }
}

impl Sha384 {
    pub const BLOCK_LEN: usize = 128;
    pub const OUTPUT_LEN: usize = 48;

    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::with_features(CpuFeatures::cached())
    }

    #[must_use]
    #[inline]
    pub fn with_features(features: CpuFeatures) -> Self {
        Self {
            core: Sha512Core::with_features(SHA384_IV, features),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.core.update(data);
    }

    #[must_use]
    fn finalize_in_place(&mut self) -> [u8; 48] {
        self.core.finalize_state();
        let mut out = [0u8; 48];
        let (chunks, _) = out.as_chunks_mut::<8>();
        for (chunk, &word) in chunks.iter_mut().zip(self.core.state.iter().take(6)) {
            *chunk = word.to_be_bytes();
        }

        self.core.zeroize();
        self.core.state = SHA384_IV;
        out
    }

    #[must_use]
    #[inline]
    pub fn finalize(mut self) -> [u8; 48] {
        self.finalize_in_place()
    }
}

impl Digest for Sha384 {
    const BLOCK_LEN: usize = 128;
    const OUTPUT_LEN: usize = 48;

    type Output = [u8; 48];

    const ZERO_OUTPUT: Self::Output = [0u8; 48];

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
        Self::finalize_in_place(self)
    }
}

/// Computes SHA-384 of `data` in one shot.
#[must_use]
#[inline]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(data);
    h.finalize()
}

/// Computes SHA-384 of `data` with an explicit [`CpuFeatures`] mask (for dual-ISA verification).
#[must_use]
#[inline]
pub fn sha384_with_features(data: &[u8], features: CpuFeatures) -> [u8; 48] {
    let mut h = Sha384::with_features(features);
    h.update(data);
    h.finalize()
}
