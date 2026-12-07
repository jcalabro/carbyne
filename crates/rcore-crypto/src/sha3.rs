//! FIPS 202 SHA-3 (`Sha3_256`, `Sha3_512`) and extendable-output functions (`Shake128`, `Shake256`),
//! plus 4-way parallel `Keccak-f[1600]` (`AVX2` accelerated on `x86_64`) for ML-KEM and ML-DSA.

use rcore_sys::CpuFeatures;

use crate::secret::Zeroize;
use crate::sha2::Digest;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Portable in-place `Keccak-f[1600]` permutation (24 rounds, zero `unsafe`).
#[allow(clippy::indexing_slicing)]
pub fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta
        let c0 = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];
        let c1 = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];
        let c2 = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];
        let c3 = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];
        let c4 = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        st[0] ^= d0;
        st[5] ^= d0;
        st[10] ^= d0;
        st[15] ^= d0;
        st[20] ^= d0;
        st[1] ^= d1;
        st[6] ^= d1;
        st[11] ^= d1;
        st[16] ^= d1;
        st[21] ^= d1;
        st[2] ^= d2;
        st[7] ^= d2;
        st[12] ^= d2;
        st[17] ^= d2;
        st[22] ^= d2;
        st[3] ^= d3;
        st[8] ^= d3;
        st[13] ^= d3;
        st[18] ^= d3;
        st[23] ^= d3;
        st[4] ^= d4;
        st[9] ^= d4;
        st[14] ^= d4;
        st[19] ^= d4;
        st[24] ^= d4;

        // Rho + Pi
        let mut last = st[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = st[j];
            st[j] = last.rotate_left(RHO[i]);
            last = tmp;
        }

        // Chi
        let mut y = 0usize;
        while y < 25 {
            let t0 = st[y];
            let t1 = st[y + 1];
            let t2 = st[y + 2];
            let t3 = st[y + 3];
            let t4 = st[y + 4];
            st[y] = t0 ^ ((!t1) & t2);
            st[y + 1] = t1 ^ ((!t2) & t3);
            st[y + 2] = t2 ^ ((!t3) & t4);
            st[y + 3] = t3 ^ ((!t4) & t0);
            st[y + 4] = t4 ^ ((!t0) & t1);
            y += 5;
        }

        // Iota
        st[0] ^= rc;
    }
}

/// 4-way parallel `Keccak-f[1600]` over 4 independent states (`AVX2` accelerated on `x86_64`).
#[inline]
pub fn keccak_f1600_x4(states: &mut [[u64; 25]; 4]) {
    keccak_f1600_x4_with_features(states, CpuFeatures::cached());
}

/// 4-way parallel `Keccak-f[1600]` with explicit [`CpuFeatures`] (for dual-ISA verification).
#[inline]
pub fn keccak_f1600_x4_with_features(states: &mut [[u64; 25]; 4], features: CpuFeatures) {
    let features = features.intersection(CpuFeatures::cached());

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    if features.has_x86_avx2() {
        // SAFETY: `CpuFeatures` confirmed `AVX2` on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            __rcore_isa_avx2_keccak_f1600_x4(states);
        }
        return;
    }

    let _ = features;
    for st in states.iter_mut() {
        keccak_f1600(st);
    }
}

/// Hardware `AVX2` 4-way parallel `Keccak-f[1600]` permutation (4 independent lanes in `__m256i`).
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[unsafe(link_section = ".rcore_isa")]
#[inline(never)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::cast_ptr_alignment
)]
unsafe fn __rcore_isa_avx2_keccak_f1600_x4(states: &mut [[u64; 25]; 4]) {
    use core::arch::x86_64::{
        __m256i, _mm256_andnot_si256, _mm256_or_si256, _mm256_set_epi64x, _mm256_set1_epi64x,
        _mm256_slli_epi64, _mm256_srli_epi64, _mm256_storeu_si256, _mm256_xor_si256,
    };

    #[target_feature(enable = "avx2")]
    #[unsafe(link_section = ".rcore_isa")]
    #[inline]
    fn rotl64(v: __m256i, n: u32) -> __m256i {
        let l = match n {
            1 => _mm256_slli_epi64::<1>(v),
            2 => _mm256_slli_epi64::<2>(v),
            3 => _mm256_slli_epi64::<3>(v),
            6 => _mm256_slli_epi64::<6>(v),
            8 => _mm256_slli_epi64::<8>(v),
            10 => _mm256_slli_epi64::<10>(v),
            14 => _mm256_slli_epi64::<14>(v),
            15 => _mm256_slli_epi64::<15>(v),
            18 => _mm256_slli_epi64::<18>(v),
            20 => _mm256_slli_epi64::<20>(v),
            21 => _mm256_slli_epi64::<21>(v),
            25 => _mm256_slli_epi64::<25>(v),
            27 => _mm256_slli_epi64::<27>(v),
            28 => _mm256_slli_epi64::<28>(v),
            36 => _mm256_slli_epi64::<36>(v),
            39 => _mm256_slli_epi64::<39>(v),
            41 => _mm256_slli_epi64::<41>(v),
            43 => _mm256_slli_epi64::<43>(v),
            44 => _mm256_slli_epi64::<44>(v),
            45 => _mm256_slli_epi64::<45>(v),
            55 => _mm256_slli_epi64::<55>(v),
            56 => _mm256_slli_epi64::<56>(v),
            61 => _mm256_slli_epi64::<61>(v),
            62 => _mm256_slli_epi64::<62>(v),
            _ => v,
        };
        let r = match n {
            1 => _mm256_srli_epi64::<63>(v),
            2 => _mm256_srli_epi64::<62>(v),
            3 => _mm256_srli_epi64::<61>(v),
            6 => _mm256_srli_epi64::<58>(v),
            8 => _mm256_srli_epi64::<56>(v),
            10 => _mm256_srli_epi64::<54>(v),
            14 => _mm256_srli_epi64::<50>(v),
            15 => _mm256_srli_epi64::<49>(v),
            18 => _mm256_srli_epi64::<46>(v),
            20 => _mm256_srli_epi64::<44>(v),
            21 => _mm256_srli_epi64::<43>(v),
            25 => _mm256_srli_epi64::<39>(v),
            27 => _mm256_srli_epi64::<37>(v),
            28 => _mm256_srli_epi64::<36>(v),
            36 => _mm256_srli_epi64::<28>(v),
            39 => _mm256_srli_epi64::<25>(v),
            41 => _mm256_srli_epi64::<23>(v),
            43 => _mm256_srli_epi64::<21>(v),
            44 => _mm256_srli_epi64::<20>(v),
            45 => _mm256_srli_epi64::<19>(v),
            55 => _mm256_srli_epi64::<9>(v),
            56 => _mm256_srli_epi64::<8>(v),
            61 => _mm256_srli_epi64::<3>(v),
            62 => _mm256_srli_epi64::<2>(v),
            _ => v,
        };
        _mm256_or_si256(l, r)
    }

    let mut st = [_mm256_set1_epi64x(0); 25];
    for i in 0..25 {
        st[i] = _mm256_set_epi64x(
            states[3][i] as i64,
            states[2][i] as i64,
            states[1][i] as i64,
            states[0][i] as i64,
        );
    }

    for &rc in &RC {
        let c0 = _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_xor_si256(st[0], st[5]),
                _mm256_xor_si256(st[10], st[15]),
            ),
            st[20],
        );
        let c1 = _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_xor_si256(st[1], st[6]),
                _mm256_xor_si256(st[11], st[16]),
            ),
            st[21],
        );
        let c2 = _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_xor_si256(st[2], st[7]),
                _mm256_xor_si256(st[12], st[17]),
            ),
            st[22],
        );
        let c3 = _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_xor_si256(st[3], st[8]),
                _mm256_xor_si256(st[13], st[18]),
            ),
            st[23],
        );
        let c4 = _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_xor_si256(st[4], st[9]),
                _mm256_xor_si256(st[14], st[19]),
            ),
            st[24],
        );

        let d = [
            _mm256_xor_si256(c4, rotl64(c1, 1)),
            _mm256_xor_si256(c0, rotl64(c2, 1)),
            _mm256_xor_si256(c1, rotl64(c3, 1)),
            _mm256_xor_si256(c2, rotl64(c4, 1)),
            _mm256_xor_si256(c3, rotl64(c0, 1)),
        ];
        for x in 0..5 {
            st[x] = _mm256_xor_si256(st[x], d[x]);
            st[x + 5] = _mm256_xor_si256(st[x + 5], d[x]);
            st[x + 10] = _mm256_xor_si256(st[x + 10], d[x]);
            st[x + 15] = _mm256_xor_si256(st[x + 15], d[x]);
            st[x + 20] = _mm256_xor_si256(st[x + 20], d[x]);
        }

        let mut last = st[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = st[j];
            st[j] = rotl64(last, RHO[i]);
            last = tmp;
        }

        let mut y = 0usize;
        while y < 25 {
            let t0 = st[y];
            let t1 = st[y + 1];
            let t2 = st[y + 2];
            let t3 = st[y + 3];
            let t4 = st[y + 4];
            st[y] = _mm256_xor_si256(t0, _mm256_andnot_si256(t1, t2));
            st[y + 1] = _mm256_xor_si256(t1, _mm256_andnot_si256(t2, t3));
            st[y + 2] = _mm256_xor_si256(t2, _mm256_andnot_si256(t3, t4));
            st[y + 3] = _mm256_xor_si256(t3, _mm256_andnot_si256(t4, t0));
            st[y + 4] = _mm256_xor_si256(t4, _mm256_andnot_si256(t0, t1));
            y += 5;
        }

        st[0] = _mm256_xor_si256(st[0], _mm256_set1_epi64x(rc as i64));
    }

    let mut lane = [0u64; 4];
    for i in 0..25 {
        // SAFETY: `lane` is 32 bytes (4 `u64`s).
        unsafe { _mm256_storeu_si256(lane.as_mut_ptr().cast::<__m256i>(), st[i]) };
        states[0][i] = lane[0];
        states[1][i] = lane[1];
        states[2][i] = lane[2];
        states[3][i] = lane[3];
    }
    lane.zeroize();
    // SAFETY: `st` is `25 * 32 = 800` POD bytes on the stack (`25` YMMs spill on 16-reg AVX2).
    let st_bytes =
        unsafe { core::slice::from_raw_parts_mut(st.as_mut_ptr().cast::<u8>(), size_of_val(&st)) };
    crate::secret::zeroize_bytes(st_bytes);
}

#[derive(Clone)]
struct Sponge<const RATE: usize, const DOMAIN: u8> {
    state: [u64; 25],
    pos: usize,
}

impl<const RATE: usize, const DOMAIN: u8> Zeroize for Sponge<RATE, DOMAIN> {
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.pos.zeroize();
    }
}

impl<const RATE: usize, const DOMAIN: u8> Drop for Sponge<RATE, DOMAIN> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const RATE: usize, const DOMAIN: u8> Sponge<RATE, DOMAIN> {
    #[inline]
    const fn new() -> Self {
        Self {
            state: [0u64; 25],
            pos: 0,
        }
    }

    #[inline]
    fn xor_byte(&mut self, idx: usize, val: u8) {
        if let Some(word) = self.state.get_mut(idx / 8) {
            *word ^= u64::from(val) << ((idx % 8) * 8);
        }
    }

    #[inline]
    fn read_byte(&self, idx: usize) -> u8 {
        let word = self.state.get(idx / 8).copied().unwrap_or(0);
        #[allow(clippy::cast_possible_truncation)]
        {
            (word >> ((idx % 8) * 8)) as u8
        }
    }

    fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.pos == 0 && data.len() >= RATE {
                let words = RATE / 8;
                let (block, rest) = data.split_at(RATE);
                let (chunks, _) = block.as_chunks::<8>();
                for (slot, &arr) in self.state.iter_mut().take(words).zip(chunks.iter()) {
                    *slot ^= u64::from_le_bytes(arr);
                }
                keccak_f1600(&mut self.state);
                data = rest;
            } else {
                let take = (RATE - self.pos).min(data.len());
                if let Some(src) = data.get(..take) {
                    for &b in src {
                        self.xor_byte(self.pos, b);
                        self.pos += 1;
                    }
                }
                data = data.get(take..).unwrap_or(&[]);
                if self.pos == RATE {
                    keccak_f1600(&mut self.state);
                    self.pos = 0;
                }
            }
        }
    }

    fn pad_and_permute(&mut self) {
        self.xor_byte(self.pos, DOMAIN);
        self.xor_byte(RATE - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            if self.pos == 0 && out.len() >= RATE {
                let words = RATE / 8;
                let (dst, rest) = out.split_at_mut(RATE);
                let (chunks, _) = dst.as_chunks_mut::<8>();
                for (chunk, &w) in chunks.iter_mut().zip(self.state.iter().take(words)) {
                    *chunk = w.to_le_bytes();
                }
                self.pos = RATE;
                out = rest;
            } else {
                let take = (RATE - self.pos).min(out.len());
                if let Some(dst) = out.get_mut(..take) {
                    for slot in dst {
                        *slot = self.read_byte(self.pos);
                        self.pos += 1;
                    }
                }
                out = out.get_mut(take..).unwrap_or(&mut []);
            }
        }
    }
}

/// Streaming FIPS 202 SHA3-256 hasher (rate = 136 bytes).
#[derive(Clone)]
pub struct Sha3_256 {
    sponge: Sponge<136, 0x06>,
}

impl core::fmt::Debug for Sha3_256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha3_256").finish_non_exhaustive()
    }
}

impl Default for Sha3_256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Sha3_256 {
    #[inline]
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

impl Sha3_256 {
    pub const BLOCK_LEN: usize = 136;
    pub const OUTPUT_LEN: usize = 32;

    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    #[must_use]
    fn finalize_in_place(&mut self) -> [u8; 32] {
        self.sponge.pad_and_permute();
        let mut out = [0u8; 32];
        self.sponge.squeeze(&mut out);
        self.sponge.zeroize();
        out
    }

    #[must_use]
    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        self.finalize_in_place()
    }
}

impl Digest for Sha3_256 {
    const BLOCK_LEN: usize = 136;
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

/// Computes SHA3-256 of `data` in one shot.
#[must_use]
#[inline]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize()
}

/// Streaming FIPS 202 SHA3-512 hasher (rate = 72 bytes).
#[derive(Clone)]
pub struct Sha3_512 {
    sponge: Sponge<72, 0x06>,
}

impl core::fmt::Debug for Sha3_512 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha3_512").finish_non_exhaustive()
    }
}

impl Default for Sha3_512 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Sha3_512 {
    #[inline]
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

impl Sha3_512 {
    pub const BLOCK_LEN: usize = 72;
    pub const OUTPUT_LEN: usize = 64;

    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    #[must_use]
    fn finalize_in_place(&mut self) -> [u8; 64] {
        self.sponge.pad_and_permute();
        let mut out = [0u8; 64];
        self.sponge.squeeze(&mut out);
        self.sponge.zeroize();
        out
    }

    #[must_use]
    #[inline]
    pub fn finalize(mut self) -> [u8; 64] {
        self.finalize_in_place()
    }
}

impl Digest for Sha3_512 {
    const BLOCK_LEN: usize = 72;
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

/// Computes SHA3-512 of `data` in one shot.
#[must_use]
#[inline]
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(data);
    h.finalize()
}

/// Streaming FIPS 202 SHAKE128 extendable-output function (rate = 168 bytes).
#[derive(Clone)]
pub struct Shake128 {
    sponge: Sponge<168, 0x1F>,
}

impl core::fmt::Debug for Shake128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake128").finish_non_exhaustive()
    }
}

impl Default for Shake128 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Shake128 {
    #[inline]
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

impl Shake128 {
    pub const RATE: usize = 168;

    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    #[must_use]
    #[inline]
    pub fn finalize_xof(mut self) -> Shake128Reader {
        self.sponge.pad_and_permute();
        Shake128Reader {
            sponge: self.sponge,
        }
    }
}

/// Arbitrary-length output reader for [`Shake128`].
#[derive(Clone)]
pub struct Shake128Reader {
    sponge: Sponge<168, 0x1F>,
}

impl core::fmt::Debug for Shake128Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake128Reader").finish_non_exhaustive()
    }
}

impl Zeroize for Shake128Reader {
    #[inline]
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

impl Shake128Reader {
    /// Squeezes `out.len()` bytes from the SHAKE128 stream.
    #[inline]
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.sponge.squeeze(out);
    }
}

/// Computes SHAKE128 into `out` in one shot.
#[inline]
pub fn shake128(data: &[u8], out: &mut [u8]) {
    let mut xof = Shake128::new();
    xof.update(data);
    let mut reader = xof.finalize_xof();
    reader.squeeze(out);
}

/// Streaming FIPS 202 SHAKE256 extendable-output function (rate = 136 bytes).
#[derive(Clone)]
pub struct Shake256 {
    sponge: Sponge<136, 0x1F>,
}

impl core::fmt::Debug for Shake256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake256").finish_non_exhaustive()
    }
}

impl Default for Shake256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Shake256 {
    #[inline]
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

impl Shake256 {
    pub const RATE: usize = 136;

    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    #[must_use]
    #[inline]
    pub fn finalize_xof(mut self) -> Shake256Reader {
        self.sponge.pad_and_permute();
        Shake256Reader {
            sponge: self.sponge,
        }
    }
}

/// Arbitrary-length output reader for [`Shake256`].
#[derive(Clone)]
pub struct Shake256Reader {
    sponge: Sponge<136, 0x1F>,
}

impl core::fmt::Debug for Shake256Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake256Reader").finish_non_exhaustive()
    }
}

impl Zeroize for Shake256Reader {
    #[inline]
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

impl Shake256Reader {
    /// Squeezes `out.len()` bytes from the SHAKE256 stream.
    #[inline]
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.sponge.squeeze(out);
    }
}

/// Computes SHAKE256 into `out` in one shot.
#[inline]
pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut xof = Shake256::new();
    xof.update(data);
    let mut reader = xof.finalize_xof();
    reader.squeeze(out);
}

/// 4-way parallel SHAKE XOF (`RATE = 168` for SHAKE128, `RATE = 136` for SHAKE256) backed by
/// AVX2 4-way [`keccak_f1600_x4`] on `x86_64`. Used by ML-KEM & ML-DSA matrix/noise expansion.
pub(crate) struct ShakeX4<const RATE: usize> {
    states: [[u64; 25]; 4],
}

impl<const RATE: usize> Zeroize for ShakeX4<RATE> {
    #[inline]
    fn zeroize(&mut self) {
        self.states.zeroize();
    }
}

impl<const RATE: usize> Drop for ShakeX4<RATE> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const RATE: usize> ShakeX4<RATE> {
    /// Absorbs 4 short equal-length inputs (`inputs[i].len() < RATE`) and applies SHAKE `0x1F` padding.
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub(crate) fn absorb_short(inputs: [&[u8]; 4]) -> Self {
        let mut states = [[0u64; 25]; 4];
        for lane in 0..4 {
            let inp = inputs[lane];
            rcore_sys::invariant!(inp.len() < RATE);
            let (chunks, rem) = inp.as_chunks::<8>();
            for (wi, chunk) in chunks.iter().enumerate() {
                states[lane][wi] ^= u64::from_le_bytes(*chunk);
            }
            let base = chunks.len() * 8;
            for (k, &b) in rem.iter().enumerate() {
                let idx = base + k;
                states[lane][idx / 8] ^= u64::from(b) << ((idx % 8) * 8);
            }
            let pos = inp.len();
            states[lane][pos / 8] ^= 0x1Fu64 << ((pos % 8) * 8);
            states[lane][(RATE - 1) / 8] ^= 0x80u64 << (((RATE - 1) % 8) * 8);
        }
        Self { states }
    }

    /// Permutes all 4 states in parallel via AVX2 `keccak_f1600_x4` and extracts one `RATE`-byte block each.
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub(crate) fn squeeze_block(&mut self, out: &mut [[u8; RATE]; 4]) {
        keccak_f1600_x4(&mut self.states);
        let words = RATE / 8;
        for lane in 0..4 {
            for w in 0..words {
                out[lane][w * 8..(w + 1) * 8].copy_from_slice(&self.states[lane][w].to_le_bytes());
            }
        }
    }
}

pub(crate) type Shake128x4 = ShakeX4<168>;
pub(crate) type Shake256x4 = ShakeX4<136>;
