use core::fmt;

use super::seed::{Seed, splitmix64_next};

/// Core trait implemented by deterministic PRNGs in `carbyne`.
pub trait RngCore {
    fn next_u64(&mut self) -> u64;
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

impl<R: RngCore + ?Sized> RngCore for &mut R {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        (**self).next_u64()
    }

    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        (**self).fill_bytes(dest);
    }
}

/// Fast, high-quality deterministic PRNG backed by `Xoshiro256++`, for simulation, tests, and load
/// spreading.
///
/// Not cryptographic: nothing stops an observer of its output from working out its state and
/// every later output. Use [`SecureRng`](super::SecureRng) for anything another party must not
/// predict.
///
/// Features 256 bits of state, `2^256 - 1` period, `O(1)` non-overlapping stream forking via
/// the `2^128` jump polynomial, Lemire unbiased bounded integers, Fisher-Yates shuffle, and
/// batch fill methods.
#[derive(Clone)]
pub struct Rng {
    s: [u64; 4],
}

impl fmt::Debug for Rng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rng").finish_non_exhaustive()
    }
}

impl Rng {
    /// Initializes an `Rng` from an explicit 256-bit [`Seed`].
    ///
    /// Guarantees a non-zero internal state even if `Seed::from_bytes([0; 32])` is supplied.
    #[must_use]
    #[inline]
    pub const fn from_seed(seed: Seed) -> Self {
        let w = seed.to_u64_words();
        if (w[0] | w[1] | w[2] | w[3]) == 0 {
            let mut st = 0x243f_6a88_85a3_08d3u64;
            return Self {
                s: [
                    splitmix64_next(&mut st),
                    splitmix64_next(&mut st),
                    splitmix64_next(&mut st),
                    splitmix64_next(&mut st),
                ],
            };
        }

        Self { s: w }
    }

    /// Initializes an `Rng` from a 64-bit integer seed.
    #[must_use]
    #[inline]
    pub const fn from_u64(seed: u64) -> Self {
        Self::from_seed(Seed::from_u64(seed))
    }

    /// Generates the next uniform 64-bit unsigned integer.
    #[must_use]
    #[inline]
    pub const fn next_u64(&mut self) -> u64 {
        let result = self.s[0]
            .wrapping_add(self.s[3])
            .rotate_left(23)
            .wrapping_add(self.s[0]);

        let t = self.s[1] << 17;

        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];

        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);

        result
    }

    /// Generates the next uniform 32-bit unsigned integer (taking the high 32 bits).
    #[must_use]
    #[inline]
    pub const fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Generates a uniform boolean (`50%` true / `50%` false).
    #[must_use]
    #[inline]
    pub const fn next_bool(&mut self) -> bool {
        (self.next_u64() >> 63) != 0
    }

    /// Generates a uniform `f64` in the half-open interval `[0.0, 1.0)` with 53 bits of precision.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_precision_loss)]
    pub const fn next_f64(&mut self) -> f64 {
        const SCALE: f64 = 1.0 / ((1u64 << 53) as f64);
        ((self.next_u64() >> 11) as f64) * SCALE
    }

    /// Fills `dest` with deterministic pseudo-random bytes in 8-byte chunks.
    #[inline]
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        let [mut s0, mut s1, mut s2, mut s3] = self.s;
        let (chunks, rem) = dest.as_chunks_mut::<8>();
        for chunk in chunks {
            let result = s0.wrapping_add(s3).rotate_left(23).wrapping_add(s0);
            let t = s1 << 17;
            s2 ^= s0;
            s3 ^= s1;
            s1 ^= s2;
            s0 ^= s3;
            s2 ^= t;
            s3 = s3.rotate_left(45);
            *chunk = result.to_le_bytes();
        }

        self.s = [s0, s1, s2, s3];

        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            if let Some(src) = tail.get(..rem.len()) {
                rem.copy_from_slice(src);
            }
        }
    }

    /// Fills `dest` with deterministic pseudo-random `u64` values in a tight batch loop.
    #[inline]
    pub fn fill_u64(&mut self, dest: &mut [u64]) {
        let [mut s0, mut s1, mut s2, mut s3] = self.s;
        for slot in dest {
            let result = s0.wrapping_add(s3).rotate_left(23).wrapping_add(s0);
            let t = s1 << 17;
            s2 ^= s0;
            s3 ^= s1;
            s1 ^= s2;
            s0 ^= s3;
            s2 ^= t;
            s3 = s3.rotate_left(45);
            *slot = result;
        }

        self.s = [s0, s1, s2, s3];
    }

    /// Returns a uniform integer in `0..bound` using Lemire's nearly divisionless unbiased method.
    /// Returns `None` if `bound == 0`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn range_u64(&mut self, bound: u64) -> Option<u64> {
        if bound == 0 {
            return None;
        }

        let mut x = self.next_u64();
        let mut m = (x as u128) * (bound as u128);
        let mut l = m as u64;

        if l < bound {
            let t = bound.wrapping_neg() % bound;
            while l < t {
                x = self.next_u64();
                m = (x as u128) * (bound as u128);
                l = m as u64;
            }
        }

        Some((m >> 64) as u64)
    }

    /// Returns a uniform integer in `0..bound` using Lemire's unbiased 32-bit multiply-high method.
    /// Returns `None` if `bound == 0`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn range_u32(&mut self, bound: u32) -> Option<u32> {
        if bound == 0 {
            return None;
        }

        let mut x = self.next_u32();
        let mut m = (x as u64) * (bound as u64);
        let mut l = m as u32;

        if l < bound {
            let t = bound.wrapping_neg() % bound;
            while l < t {
                x = self.next_u32();
                m = (x as u64) * (bound as u64);
                l = m as u32;
            }
        }

        Some((m >> 32) as u32)
    }

    /// Returns a uniform `usize` in `0..bound`, or `None` if `bound == 0`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn range_usize(&mut self, bound: usize) -> Option<usize> {
        match self.range_u64(bound as u64) {
            Some(v) => Some(v as usize),
            None => None,
        }
    }

    /// Returns a uniform `u64` in the inclusive range `lo..=hi`, or `None` if `lo > hi`.
    #[must_use]
    #[inline]
    pub const fn range_inclusive_u64(&mut self, lo: u64, hi: u64) -> Option<u64> {
        if lo > hi {
            return None;
        }

        let span = hi - lo;
        if span == u64::MAX {
            return Some(self.next_u64());
        }

        match self.range_u64(span + 1) {
            Some(offset) => Some(lo + offset),
            None => None,
        }
    }

    /// Returns `true` with exact probability `numerator / denominator`.
    ///
    /// Returns `false` if `denominator == 0 || numerator == 0`, and `true` if
    /// `numerator >= denominator`.
    #[must_use]
    #[inline]
    pub const fn chance(&mut self, numerator: u32, denominator: u32) -> bool {
        if denominator == 0 || numerator == 0 {
            return false;
        }

        if numerator >= denominator {
            return true;
        }

        match self.range_u32(denominator) {
            Some(v) => v < numerator,
            None => false,
        }
    }

    /// Shuffles `slice` uniformly in place using Fisher-Yates with unbiased range sampling.
    pub const fn shuffle<T>(&mut self, slice: &mut [T]) {
        let mut i = slice.len();
        while i > 1 {
            i -= 1;
            if let Some(j) = self.range_usize(i + 1) {
                slice.swap(i, j);
            }
        }
    }

    /// Returns a uniform random reference to an element of `slice`, or `None` if empty.
    #[must_use]
    #[inline]
    pub fn choose<'a, T>(&mut self, slice: &'a [T]) -> Option<&'a T> {
        let idx = self.range_usize(slice.len())?;
        slice.get(idx)
    }

    /// Returns a uniform random mutable reference to an element of `slice`, or `None` if empty.
    #[must_use]
    #[inline]
    pub fn choose_mut<'a, T>(&mut self, slice: &'a mut [T]) -> Option<&'a mut T> {
        let idx = self.range_usize(slice.len())?;
        slice.get_mut(idx)
    }

    /// Advances the internal state by `2^128` steps in `O(1)` time.
    pub const fn jump(&mut self) {
        const JUMP: [u64; 4] = [
            0x180e_c6d3_3cfd_0aba,
            0xd5a6_1266_f0c9_392c,
            0xa958_2618_e03f_c9aa,
            0x39ab_dc45_29b1_661c,
        ];

        let mut s0 = 0u64;
        let mut s1 = 0u64;
        let mut s2 = 0u64;
        let mut s3 = 0u64;

        let mut i = 0usize;
        while i < 4 {
            let jump_word = match i {
                0 => JUMP[0],
                1 => JUMP[1],
                2 => JUMP[2],
                _ => JUMP[3],
            };

            let mut b = 0u32;
            while b < 64 {
                if (jump_word & (1u64 << b)) != 0 {
                    s0 ^= self.s[0];
                    s1 ^= self.s[1];
                    s2 ^= self.s[2];
                    s3 ^= self.s[3];
                }

                let _ = self.next_u64();
                b += 1;
            }

            i += 1;
        }

        self.s[0] = s0;
        self.s[1] = s1;
        self.s[2] = s2;
        self.s[3] = s3;
    }

    /// Forks an independent non-overlapping stream by cloning `self` and jumping `self` forward
    /// by `2^128` steps.
    #[must_use]
    pub const fn fork(&mut self) -> Self {
        let child = Self { s: self.s };
        self.jump();
        child
    }
}

impl RngCore for Rng {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        Self::next_u64(self)
    }

    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        Self::fill_bytes(self, dest);
    }
}

/// Cryptographic-grade deterministic stream PRNG backed by 8-round `ChaCha` (`ChaCha8`).
///
/// Ideal for reproducible simulation roots, independent keyed substreams (`stream`), and
/// high-assurance byte generation where zero statistical correlation between streams is required.
#[derive(Clone)]
pub struct ChaCha8Rng {
    key: [u32; 8],
    counter: u64,
    stream: u64,
    buf: [u8; 64],
    pos: usize,
}

impl fmt::Debug for ChaCha8Rng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaCha8Rng")
            .field("block_counter", &self.block_counter())
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

impl ChaCha8Rng {
    #[must_use]
    #[inline]
    pub const fn from_seed(seed: Seed) -> Self {
        Self::with_stream(seed, 0)
    }

    #[must_use]
    #[inline]
    pub const fn from_u64(seed: u64) -> Self {
        Self::from_seed(Seed::from_u64(seed))
    }

    #[must_use]
    #[inline]
    pub const fn with_stream(seed: Seed, stream: u64) -> Self {
        Self {
            key: seed.to_u32_words(),
            counter: 0,
            stream,
            buf: [0; 64],
            pos: 64,
        }
    }

    /// Seeks the stream directly to the start of 64-byte block `counter`.
    #[inline]
    pub const fn set_block_counter(&mut self, counter: u64) {
        self.counter = counter;
        self.pos = 64;
    }

    /// Returns the index of the current 64-byte block (`initial_counter + bytes_consumed / 64`).
    #[must_use]
    #[inline]
    pub const fn block_counter(&self) -> u64 {
        if self.pos < 64 {
            self.counter.wrapping_sub(1)
        } else {
            self.counter
        }
    }

    #[must_use]
    #[inline]
    pub const fn stream(&self) -> u64 {
        self.stream
    }

    /// Scrubs the `ChaCha8` key, buffered keystream, and counters with volatile zeros.
    #[inline]
    pub fn zeroize(&mut self) {
        carbyne_sys::mem::zeroize_slice(&mut self.key, 0);
        carbyne_sys::mem::zeroize_bytes(&mut self.buf);
        carbyne_sys::mem::zeroize_val(&mut self.counter, 0);
        carbyne_sys::mem::zeroize_val(&mut self.stream, 0);
        carbyne_sys::mem::zeroize_val(&mut self.pos, 64);
    }

    /// Generates the next uniform `u64` from the `ChaCha8` keystream.
    #[must_use]
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        if let Some(chunk) = self
            .buf
            .get(self.pos..self.pos.wrapping_add(8))
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
        {
            self.pos += 8;
            return u64::from_le_bytes(chunk);
        }

        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    /// Generates the next uniform `u32` from the `ChaCha8` keystream.
    #[must_use]
    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        if let Some(chunk) = self
            .buf
            .get(self.pos..self.pos.wrapping_add(4))
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
        {
            self.pos += 4;
            return u32::from_le_bytes(chunk);
        }

        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    /// Fills `dest` directly from the `ChaCha8` keystream, emitting full 64-byte blocks via SIMD
    /// with zero extra buffering whenever possible.
    pub fn fill_bytes(&mut self, mut dest: &mut [u8]) {
        // 1. Drain any buffered bytes first.
        if self.pos < 64 && !dest.is_empty() {
            let avail = 64 - self.pos;
            let take = avail.min(dest.len());
            if let (Some(src), Some(dst)) = (
                self.buf.get(self.pos..self.pos + take),
                dest.get_mut(..take),
            ) {
                dst.copy_from_slice(src);
            }

            self.pos += take;
            dest = dest.get_mut(take..).unwrap_or(&mut []);
        }

        // 2. Emit full 64-byte blocks directly into `dest`.
        let full_bytes = dest.len() & !63;
        if full_bytes >= 64
            && let Some(full_dst) = dest.get_mut(..full_bytes)
        {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                self.counter = super::chacha_simd::fill_full_blocks(
                    &self.key,
                    self.counter,
                    self.stream,
                    full_dst,
                );
            }

            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                let (blocks, _) = full_dst.as_chunks_mut::<64>();
                for block in blocks {
                    *block = chacha_block::<4>(&self.key, self.counter, self.stream);
                    self.counter = self.counter.wrapping_add(1);
                }
            }

            dest = dest.get_mut(full_bytes..).unwrap_or(&mut []);
        }

        // 3. Refill internal buffer for any trailing `< 64` bytes.
        if !dest.is_empty() {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                self.counter = super::chacha_simd::fill_full_blocks(
                    &self.key,
                    self.counter,
                    self.stream,
                    &mut self.buf,
                );
            }

            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                self.buf = chacha_block::<4>(&self.key, self.counter, self.stream);
                self.counter = self.counter.wrapping_add(1);
            }

            let take = dest.len();
            if let Some(src) = self.buf.get(..take) {
                dest.copy_from_slice(src);
            }

            self.pos = take;
        }
    }

    /// Fills `dest` with `u64` values from the `ChaCha8` keystream in 64-byte SIMD batches.
    pub fn fill_u64(&mut self, dest: &mut [u64]) {
        let (chunks, rem) = dest.as_chunks_mut::<32>();
        let mut raw = [0u8; 256];
        for chunk in chunks {
            self.fill_bytes(&mut raw);
            for (slot, bytes) in chunk.iter_mut().zip(raw.as_chunks::<8>().0.iter()) {
                *slot = u64::from_le_bytes(*bytes);
            }
        }

        for slot in rem {
            *slot = self.next_u64();
        }
    }

    /// Derives a fast [`Rng`] seeded from 32 bytes of this `ChaCha8` keystream.
    #[must_use]
    pub fn next_rng(&mut self) -> Rng {
        let mut seed_bytes = [0u8; 32];
        self.fill_bytes(&mut seed_bytes);
        Rng::from_seed(Seed::from_bytes(seed_bytes))
    }
}

impl RngCore for ChaCha8Rng {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        Self::next_u64(self)
    }

    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        Self::fill_bytes(self, dest);
    }
}

#[inline]
const fn quarter_round(mut a: u32, mut b: u32, mut c: u32, mut d: u32) -> (u32, u32, u32, u32) {
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(16);

    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(12);

    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(8);

    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(7);

    (a, b, c, d)
}

/// Computes one 64-byte `ChaCha` block (4 double rounds for `ChaCha8`, 10 for `ChaCha20`) per
/// RFC 8439 layout with a 64-bit block counter and 64-bit stream/nonce.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub(super) const fn chacha_block<const DOUBLE_ROUNDS: usize>(
    key: &[u32; 8],
    counter: u64,
    stream: u64,
) -> [u8; 64] {
    const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

    let [i0, i1, i2, i3] = CONSTANTS;
    let [i4, i5, i6, i7, i8, i9, i10, i11] = *key;
    let i12 = counter as u32;
    let i13 = (counter >> 32) as u32;
    let i14 = stream as u32;
    let i15 = (stream >> 32) as u32;

    let (mut s0, mut s1, mut s2, mut s3) = (i0, i1, i2, i3);
    let (mut s4, mut s5, mut s6, mut s7) = (i4, i5, i6, i7);
    let (mut s8, mut s9, mut s10, mut s11) = (i8, i9, i10, i11);
    let (mut s12, mut s13, mut s14, mut s15) = (i12, i13, i14, i15);

    let mut round = 0usize;
    while round < DOUBLE_ROUNDS {
        // Column rounds
        (s0, s4, s8, s12) = quarter_round(s0, s4, s8, s12);
        (s1, s5, s9, s13) = quarter_round(s1, s5, s9, s13);
        (s2, s6, s10, s14) = quarter_round(s2, s6, s10, s14);
        (s3, s7, s11, s15) = quarter_round(s3, s7, s11, s15);
        // Diagonal rounds
        (s0, s5, s10, s15) = quarter_round(s0, s5, s10, s15);
        (s1, s6, s11, s12) = quarter_round(s1, s6, s11, s12);
        (s2, s7, s8, s13) = quarter_round(s2, s7, s8, s13);
        (s3, s4, s9, s14) = quarter_round(s3, s4, s9, s14);
        round += 1;
    }

    let w0 = s0.wrapping_add(i0).to_le_bytes();
    let w1 = s1.wrapping_add(i1).to_le_bytes();
    let w2 = s2.wrapping_add(i2).to_le_bytes();
    let w3 = s3.wrapping_add(i3).to_le_bytes();
    let w4 = s4.wrapping_add(i4).to_le_bytes();
    let w5 = s5.wrapping_add(i5).to_le_bytes();
    let w6 = s6.wrapping_add(i6).to_le_bytes();
    let w7 = s7.wrapping_add(i7).to_le_bytes();
    let w8 = s8.wrapping_add(i8).to_le_bytes();
    let w9 = s9.wrapping_add(i9).to_le_bytes();
    let w10 = s10.wrapping_add(i10).to_le_bytes();
    let w11 = s11.wrapping_add(i11).to_le_bytes();
    let w12 = s12.wrapping_add(i12).to_le_bytes();
    let w13 = s13.wrapping_add(i13).to_le_bytes();
    let w14 = s14.wrapping_add(i14).to_le_bytes();
    let w15 = s15.wrapping_add(i15).to_le_bytes();

    [
        w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2], w2[3], w3[0],
        w3[1], w3[2], w3[3], w4[0], w4[1], w4[2], w4[3], w5[0], w5[1], w5[2], w5[3], w6[0], w6[1],
        w6[2], w6[3], w7[0], w7[1], w7[2], w7[3], w8[0], w8[1], w8[2], w8[3], w9[0], w9[1], w9[2],
        w9[3], w10[0], w10[1], w10[2], w10[3], w11[0], w11[1], w11[2], w11[3], w12[0], w12[1],
        w12[2], w12[3], w13[0], w13[1], w13[2], w13[3], w14[0], w14[1], w14[2], w14[3], w15[0],
        w15[1], w15[2], w15[3],
    ]
}
