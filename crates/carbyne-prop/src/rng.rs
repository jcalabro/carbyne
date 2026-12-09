/// Deterministic `SplitMix64` PRNG for property testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropRng {
    state: u64,
}

/// Const FNV-1a 64-bit hash used to derive independent per-property seeds.
#[must_use]
pub const fn hash_label(label: &str) -> u64 {
    let bytes = label.as_bytes();
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        i += 1;
    }
    h
}

const fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl PropRng {
    #[must_use]
    #[inline]
    pub const fn from_seed(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Derives an independent stream for `(base_seed, label, case)`.
    #[must_use]
    #[inline]
    pub const fn derive(base_seed: u64, label: &str, case: u32) -> Self {
        let label_hash = hash_label(label);
        let mixed = mix64(
            base_seed
                ^ label_hash.rotate_left(17)
                ^ (case as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        Self { state: mixed }
    }

    /// Splits off a deterministic child stream tagged with `tag`.
    #[must_use]
    #[inline]
    pub const fn fork(&mut self, tag: u64) -> Self {
        let base = self.next_u64();
        Self {
            state: mix64(base ^ tag.wrapping_mul(0x9E37_79B9_7F4A_7C15)),
        }
    }

    #[must_use]
    #[inline]
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix64(self.state)
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    pub const fn next_i64(&mut self) -> i64 {
        self.next_u64() as i64
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    pub const fn next_i32(&mut self) -> i32 {
        self.next_u32() as i32
    }

    #[must_use]
    #[inline]
    pub const fn next_bool(&mut self) -> bool {
        (self.next_u64() >> 63) != 0
    }

    /// Returns `true` with probability `num / den`. Returns `false` if `den == 0`.
    #[must_use]
    #[inline]
    pub const fn chance(&mut self, num: u32, den: u32) -> bool {
        if den == 0 || num == 0 {
            return false;
        }
        if num >= den {
            return true;
        }
        self.range_u32(den) < num
    }

    /// Unbiased uniform integer in `0..bound`. Returns `0` when `bound <= 1`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn range_u64(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let m = (self.next_u64() as u128) * (bound as u128);
            if (m as u64) >= threshold {
                return (m >> 64) as u64;
            }
        }
    }

    /// Unbiased uniform integer in `0..bound`. Returns `0` when `bound <= 1`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn range_u32(&mut self, bound: u32) -> u32 {
        self.range_u64(bound as u64) as u32
    }

    /// Unbiased uniform integer in `0..bound`. Returns `0` when `bound <= 1`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn range_usize(&mut self, bound: usize) -> usize {
        self.range_u64(bound as u64) as usize
    }

    /// Unbiased uniform integer in `lo..=hi`. Returns `lo` if `hi <= lo`.
    #[must_use]
    #[inline]
    pub const fn range_inclusive_u64(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        let span = hi - lo;
        if span == u64::MAX {
            return self.next_u64();
        }
        lo + self.range_u64(span + 1)
    }

    /// Unbiased uniform integer in `lo..=hi`. Returns `lo` if `hi <= lo`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn range_inclusive_usize(&mut self, lo: usize, hi: usize) -> usize {
        self.range_inclusive_u64(lo as u64, hi as u64) as usize
    }

    /// Fills `dst` with pseudo-random bytes.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) {
        let (chunks, rem) = dst.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64().to_le_bytes();
        }
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }

    /// Picks a uniform random element from `slice`, or `None` if empty.
    #[must_use]
    pub fn choose<'a, T>(&mut self, slice: &'a [T]) -> Option<&'a T> {
        if slice.is_empty() {
            return None;
        }
        let idx = self.range_usize(slice.len());
        slice.get(idx)
    }

    /// Fisher-Yates in-place shuffle.
    pub const fn shuffle<T>(&mut self, slice: &mut [T]) {
        let mut i = slice.len();
        while i > 1 {
            i -= 1;
            let j = self.range_usize(i + 1);
            slice.swap(i, j);
        }
    }
}
