use core::borrow::Borrow;
use core::fmt;
use core::hash::{BuildHasher, Hash, Hasher};
use core::iter::FusedIterator;
use core::mem::{self, MaybeUninit};

use carbyne_alloc::{Align, AllocError, Arena};

use super::{FullError, uninit_buf};

const MAX_ALLOC_BYTES: usize = isize::MAX as usize;
const GROUP_WIDTH: usize = 16;

const CTRL_EMPTY: u8 = 0x00;
const CTRL_TOMBSTONE: u8 = 0x01;

#[inline]
const fn h2_tag(hash: u64) -> u8 {
    0x80 | ((hash >> 57) as u8)
}

#[inline]
const fn is_occupied(ctrl: u8) -> bool {
    (ctrl & 0x80) != 0
}

#[inline]
const fn folded_mul(a: u64, b: u64) -> u64 {
    let prod = (a as u128).wrapping_mul(b as u128);
    #[allow(clippy::cast_possible_truncation)]
    let lo = prod as u64;
    let hi = (prod >> 64) as u64;
    lo ^ hi
}

/// Deterministic, explicitly seeded 64-bit hasher (no `Default` implementation).
#[derive(Debug, Clone, Copy)]
pub struct FastHasher {
    state: u64,
}

impl FastHasher {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;
    const K3: u64 = 0x94d0_49bb_1331_11eb;

    #[must_use]
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    const fn mix_word(&mut self, word: u64) {
        let s = self.state.wrapping_add(Self::K1);
        self.state = s ^ folded_mul(s ^ word, Self::K2);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let len = bytes.len();

        if len <= 16 {
            let (a, b) = if len >= 9 {
                let lo = bytes
                    .first_chunk::<8>()
                    .copied()
                    .map_or(0, u64::from_le_bytes);
                let hi = bytes
                    .last_chunk::<8>()
                    .copied()
                    .map_or(0, u64::from_le_bytes);
                (lo, hi)
            } else if len >= 4 {
                let lo = u64::from(
                    bytes
                        .first_chunk::<4>()
                        .copied()
                        .map_or(0, u32::from_le_bytes),
                );

                let hi = u64::from(
                    bytes
                        .last_chunk::<4>()
                        .copied()
                        .map_or(0, u32::from_le_bytes),
                );

                ((lo << 32) | hi, 0)
            } else {
                match bytes {
                    [b0] => {
                        let b0 = u64::from(*b0);
                        ((b0 << 16) | (b0 << 8) | b0, 0)
                    }
                    [b0, b1] => {
                        let b0 = u64::from(*b0);
                        let b1 = u64::from(*b1);
                        ((b0 << 16) | (b1 << 8) | b1, 0)
                    }
                    [b0, b1, b2] => {
                        let b0 = u64::from(*b0);
                        let b1 = u64::from(*b1);
                        let b2 = u64::from(*b2);
                        ((b0 << 16) | (b1 << 8) | b2, 0)
                    }
                    _ => (0, 0),
                }
            };

            let s = self
                .state
                .wrapping_add(Self::K1)
                .wrapping_add((len as u64).wrapping_mul(Self::K3));
            self.state = s ^ folded_mul(s ^ a, Self::K2 ^ b);
            return;
        }

        let mut acc = self
            .state
            .wrapping_add(Self::K1)
            .wrapping_add((len as u64).wrapping_mul(Self::K3));
        if let Some(prefix) = bytes.get(..len.wrapping_sub(1)) {
            let (chunks, _) = prefix.as_chunks::<16>();
            for chunk in chunks {
                if let [lo_b, hi_b] = chunk.as_chunks::<8>().0 {
                    let a = u64::from_le_bytes(*lo_b);
                    let b = u64::from_le_bytes(*hi_b);
                    acc = folded_mul(acc ^ a, Self::K2 ^ b) ^ Self::K3;
                }
            }
        }

        if let Some(tail) = bytes.last_chunk::<16>()
            && let [lo_b, hi_b] = tail.as_chunks::<8>().0
        {
            let tail_lo = u64::from_le_bytes(*lo_b);
            let tail_hi = u64::from_le_bytes(*hi_b);
            self.state = acc ^ folded_mul(acc ^ tail_lo, Self::K3 ^ tail_hi);
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix_word(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix_word(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix_word(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix_word(i);
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        #[allow(clippy::cast_possible_truncation)]
        let lo = i as u64;
        let hi = (i >> 64) as u64;
        let s = self.state.wrapping_add(Self::K1);
        self.state = s ^ folded_mul(s ^ lo, Self::K2 ^ hi);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix_word(i as u64);
    }

    #[inline]
    fn write_i8(&mut self, i: i8) {
        self.write_u8(i.cast_unsigned());
    }

    #[inline]
    fn write_i16(&mut self, i: i16) {
        self.write_u16(i.cast_unsigned());
    }

    #[inline]
    fn write_i32(&mut self, i: i32) {
        self.write_u32(i.cast_unsigned());
    }

    #[inline]
    fn write_i64(&mut self, i: i64) {
        self.write_u64(i.cast_unsigned());
    }

    #[inline]
    fn write_i128(&mut self, i: i128) {
        self.write_u128(i.cast_unsigned());
    }

    #[inline]
    fn write_isize(&mut self, i: isize) {
        self.write_usize(i.cast_unsigned());
    }
}

/// Explicitly seeded [`BuildHasher`] factory for [`FixedTable`]. Intentionally omits `Default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastBuildHasher {
    seed: u64,
}

impl FastBuildHasher {
    #[must_use]
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self { seed }
    }

    #[must_use]
    #[inline]
    pub const fn seed(self) -> u64 {
        self.seed
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> FastHasher {
        FastHasher::with_seed(self.seed)
    }
}

// -----------------------------------------------------------------------------
// 16-Byte SIMD Group Probing (SSE2 on x86_64, AdvSIMD on AArch64, SWAR/scalar fallback)
// -----------------------------------------------------------------------------

#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
mod group {
    use core::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
        _mm_setzero_si128,
    };

    #[derive(Clone, Copy)]
    pub(super) struct Group(__m128i);

    #[derive(Clone)]
    pub(super) struct BitMask(u16);

    impl BitMask {
        #[inline]
        pub(super) const fn any_bit_set(&self) -> bool {
            self.0 != 0
        }

        #[inline]
        pub(super) const fn lowest_set_bit(self) -> Option<usize> {
            if self.0 == 0 {
                None
            } else {
                Some(self.0.trailing_zeros() as usize)
            }
        }

        #[inline]
        #[allow(clippy::cast_lossless)]
        pub(super) const fn leading_zeros(&self) -> usize {
            if self.0 == 0 {
                16
            } else {
                (self.0 as u32).leading_zeros() as usize - 16
            }
        }

        #[inline]
        #[allow(clippy::cast_lossless)]
        pub(super) const fn trailing_zeros(&self) -> usize {
            if self.0 == 0 {
                16
            } else {
                (self.0 as u32).trailing_zeros() as usize
            }
        }
    }

    impl Iterator for BitMask {
        type Item = usize;

        #[inline]
        fn next(&mut self) -> Option<usize> {
            if self.0 == 0 {
                return None;
            }

            let tz = self.0.trailing_zeros() as usize;
            self.0 &= self.0 - 1;
            Some(tz)
        }
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    fn match_byte_sse2(v: __m128i, byte: u8) -> BitMask {
        let splat = _mm_set1_epi8(byte.cast_signed());
        let cmp = _mm_cmpeq_epi8(v, splat);
        BitMask(_mm_movemask_epi8(cmp) as u16)
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    fn match_empty_sse2(v: __m128i) -> BitMask {
        let zero = _mm_setzero_si128();
        let cmp = _mm_cmpeq_epi8(v, zero);
        BitMask(_mm_movemask_epi8(cmp) as u16)
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    fn match_empty_or_deleted_sse2(v: __m128i) -> BitMask {
        // Occupied bytes have MSB = 1; empty (0x00) and tombstone (0x01) have MSB = 0.
        let occupied = _mm_movemask_epi8(v) as u16;
        BitMask(!occupied)
    }

    impl Group {
        /// # Safety
        /// `ptr` must be valid for an unaligned 16-byte read.
        #[inline]
        #[allow(unsafe_code)]
        #[allow(clippy::missing_const_for_fn)]
        pub(super) unsafe fn load_ptr(ptr: *const u8) -> Self {
            // SAFETY: Caller guarantees `ptr` is valid for an unaligned 16-byte read.
            Self(unsafe { _mm_loadu_si128(ptr.cast()) })
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_byte(self, byte: u8) -> BitMask {
            // SAFETY: Module is gated on `target_feature = "sse2"`.
            unsafe { match_byte_sse2(self.0, byte) }
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_empty(self) -> BitMask {
            // SAFETY: Module is gated on `target_feature = "sse2"`.
            unsafe { match_empty_sse2(self.0) }
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_empty_or_deleted(self) -> BitMask {
            // SAFETY: Module is gated on `target_feature = "sse2"`.
            unsafe { match_empty_or_deleted_sse2(self.0) }
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
mod group {
    use core::arch::aarch64::{
        uint8x16_t, vceqq_u8, vceqzq_u8, vcgezq_s8, vdupq_n_u8, vget_lane_u64, vld1q_u8,
        vreinterpret_u64_u8, vreinterpretq_s8_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    };

    const BITMASK_STRIDE: usize = 4;
    const BITMASK_MASK: u64 = 0x1111_1111_1111_1111;

    #[derive(Clone, Copy)]
    pub(super) struct Group(uint8x16_t);

    #[derive(Clone)]
    pub(super) struct BitMask(u64);

    impl BitMask {
        #[inline]
        pub(super) const fn any_bit_set(&self) -> bool {
            self.0 != 0
        }

        #[inline]
        pub(super) const fn lowest_set_bit(self) -> Option<usize> {
            if self.0 == 0 {
                None
            } else {
                Some(self.0.trailing_zeros() as usize >> 2)
            }
        }

        #[inline]
        pub(super) const fn leading_zeros(&self) -> usize {
            self.0.leading_zeros() as usize / BITMASK_STRIDE
        }

        #[inline]
        pub(super) const fn trailing_zeros(&self) -> usize {
            self.0.trailing_zeros() as usize / BITMASK_STRIDE
        }
    }

    impl Iterator for BitMask {
        type Item = usize;

        #[inline]
        fn next(&mut self) -> Option<usize> {
            if self.0 == 0 {
                return None;
            }

            let lane = self.0.trailing_zeros() as usize >> 2;
            self.0 &= self.0 - 1;
            Some(lane)
        }
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn narrow_mask(cmp: uint8x16_t) -> BitMask {
        let cmp_u16 = vreinterpretq_u16_u8(cmp);
        let narrow = vshrn_n_u16::<4>(cmp_u16);
        let u64_vec = vreinterpret_u64_u8(narrow);
        let bits = vget_lane_u64::<0>(u64_vec);
        BitMask(bits & BITMASK_MASK)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn match_byte_neon(v: uint8x16_t, byte: u8) -> BitMask {
        let splat = vdupq_n_u8(byte);
        let cmp = vceqq_u8(v, splat);
        narrow_mask(cmp)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn match_empty_neon(v: uint8x16_t) -> BitMask {
        let cmp = vceqzq_u8(v);
        narrow_mask(cmp)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn match_empty_or_deleted_neon(v: uint8x16_t) -> BitMask {
        // Empty (`0x00`) and tombstone (`0x01`) have MSB = 0 (`>= 0` as `i8`).
        let signed = vreinterpretq_s8_u8(v);
        let avail_cmp = vcgezq_s8(signed);
        narrow_mask(avail_cmp)
    }

    impl Group {
        /// # Safety
        /// `ptr` must be valid for an unaligned 16-byte read.
        #[inline]
        #[allow(unsafe_code)]
        #[allow(clippy::missing_const_for_fn)]
        pub(super) unsafe fn load_ptr(ptr: *const u8) -> Self {
            // SAFETY: Caller guarantees `ptr` is valid for an unaligned 16-byte read.
            Self(unsafe { vld1q_u8(ptr) })
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_byte(self, byte: u8) -> BitMask {
            // SAFETY: Module is gated on `target_feature = "neon"`.
            unsafe { match_byte_neon(self.0, byte) }
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_empty(self) -> BitMask {
            // SAFETY: Module is gated on `target_feature = "neon"`.
            unsafe { match_empty_neon(self.0) }
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_empty_or_deleted(self) -> BitMask {
            // SAFETY: Module is gated on `target_feature = "neon"`.
            unsafe { match_empty_or_deleted_neon(self.0) }
        }
    }
}

#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sse2", not(miri)),
    all(target_arch = "aarch64", target_feature = "neon", not(miri)),
)))]
mod group {
    #[derive(Clone, Copy)]
    pub(super) struct Group([u8; 16]);

    #[derive(Clone)]
    pub(super) struct BitMask(u16);

    impl BitMask {
        #[inline]
        pub(super) const fn any_bit_set(&self) -> bool {
            self.0 != 0
        }

        #[inline]
        pub(super) const fn lowest_set_bit(self) -> Option<usize> {
            if self.0 == 0 {
                None
            } else {
                Some(self.0.trailing_zeros() as usize)
            }
        }

        #[inline]
        #[allow(clippy::cast_lossless)]
        pub(super) const fn leading_zeros(&self) -> usize {
            if self.0 == 0 {
                16
            } else {
                (self.0 as u32).leading_zeros() as usize - 16
            }
        }

        #[inline]
        #[allow(clippy::cast_lossless)]
        pub(super) const fn trailing_zeros(&self) -> usize {
            if self.0 == 0 {
                16
            } else {
                (self.0 as u32).trailing_zeros() as usize
            }
        }
    }

    impl Iterator for BitMask {
        type Item = usize;

        #[inline]
        fn next(&mut self) -> Option<usize> {
            if self.0 == 0 {
                return None;
            }

            let tz = self.0.trailing_zeros() as usize;
            self.0 &= self.0 - 1;
            Some(tz)
        }
    }

    impl Group {
        /// # Safety
        /// `ptr` must be valid for an unaligned 16-byte read.
        #[inline]
        #[allow(unsafe_code)]
        #[allow(clippy::missing_const_for_fn)]
        pub(super) unsafe fn load_ptr(ptr: *const u8) -> Self {
            // SAFETY: Caller guarantees `ptr` is valid for an unaligned 16-byte read.
            Self(unsafe { ptr.cast::<[u8; 16]>().read_unaligned() })
        }

        #[inline]
        pub(super) fn match_byte(self, byte: u8) -> BitMask {
            let mut mask = 0u16;
            for (i, &b) in self.0.iter().enumerate() {
                if b == byte {
                    mask |= 1u16 << i;
                }
            }

            BitMask(mask)
        }

        #[inline]
        pub(super) fn match_empty(self) -> BitMask {
            self.match_byte(0x00)
        }

        #[inline]
        pub(super) fn match_empty_or_deleted(self) -> BitMask {
            let mut mask = 0u16;
            for (i, &b) in self.0.iter().enumerate() {
                if (b & 0x80) == 0 {
                    mask |= 1u16 << i;
                }
            }

            BitMask(mask)
        }
    }
}

use group::Group;

/// Fixed-capacity, 16-way SIMD open-addressed hash table with `0x00` virgin-zero control bytes
/// and zero-allocation `rehash_in_place` tombstone compaction.
pub struct FixedTable<'a, K, V, S = FastBuildHasher> {
    ctrl: &'a mut [u8],
    slots: &'a mut [MaybeUninit<(K, V)>],
    max_entries: usize,
    len: usize,
    growth_left: usize,
    hasher: S,
}

impl<K, V, S> fmt::Debug for FixedTable<'_, K, V, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedTable")
            .field("len", &self.len)
            .field("capacity", &self.max_entries)
            .field("buckets", &self.slots.len())
            .field("growth_left", &self.growth_left)
            .finish()
    }
}

impl<K, V, S> Drop for FixedTable<'_, K, V, S> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(miri)]
        {
            self.drop_entries_in_place();
        }

        #[cfg(not(miri))]
        if mem::needs_drop::<(K, V)>() {
            self.drop_entries_in_place();
        }
    }
}

impl<'a, K, V> FixedTable<'a, K, V, FastBuildHasher> {
    /// Carves a `FixedTable` for up to `capacity` entries with an explicit deterministic `seed`.
    /// On a virgin `Arena`, touches 0 bytes of RAM (`O(1)` startup).
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, capacity: usize, seed: u64) -> Result<Self, AllocError> {
        Self::new_in_with_hasher(arena, capacity, FastBuildHasher::with_seed(seed))
    }
}

impl<'a, K, V, S> FixedTable<'a, K, V, S> {
    /// Carves a `FixedTable` for up to `capacity` entries using a custom `BuildHasher`.
    /// Leaves `arena` unmodified on failure.
    pub fn new_in_with_hasher(
        arena: &mut Arena<'a>,
        capacity: usize,
        hasher: S,
    ) -> Result<Self, AllocError> {
        if capacity == 0 {
            return Ok(Self {
                ctrl: &mut [],
                slots: &mut [],
                max_entries: 0,
                len: 0,
                growth_left: 0,
                hasher,
            });
        }

        let buckets = buckets_for_capacity(capacity)?;
        let ctrl_len = buckets
            .checked_add(GROUP_WIDTH)
            .ok_or(AllocError::LayoutOverflow)?;
        if ctrl_len > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        let slots_bytes = checked_bytes::<(K, V)>(buckets)?;

        arena.ensure_two_chunks_fit(
            ctrl_len,
            Align::of::<u8>(),
            slots_bytes,
            Align::of::<(K, V)>(),
        )?;

        let ctrl = arena.alloc_zeroed::<u8>(ctrl_len)?;
        let slots = arena.alloc_uninit::<(K, V)>(buckets)?;

        Ok(Self {
            ctrl,
            slots,
            max_entries: capacity,
            len: 0,
            growth_left: max_load_for_buckets(buckets),
            hasher,
        })
    }

    /// Table over caller-owned buckets, for Kani harnesses. Carving from an `Arena` needs a
    /// higher loop bound, which the probe loops then pay for many times over.
    #[cfg(kani)]
    pub(crate) fn for_kani(
        ctrl: &'a mut [u8; 2 * GROUP_WIDTH],
        slots: &'a mut [MaybeUninit<(K, V)>; GROUP_WIDTH],
        capacity: usize,
        hasher: S,
    ) -> Self {
        assert!(capacity <= max_load_for_buckets(GROUP_WIDTH));
        *ctrl = [CTRL_EMPTY; 2 * GROUP_WIDTH];
        Self {
            ctrl,
            slots,
            max_entries: capacity,
            len: 0,
            growth_left: max_load_for_buckets(GROUP_WIDTH),
            hasher,
        }
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.max_entries
    }

    #[must_use]
    #[inline]
    pub const fn buckets(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.max_entries.wrapping_sub(self.len)
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == self.max_entries
    }

    #[must_use]
    #[inline]
    pub const fn hasher(&self) -> &S {
        &self.hasher
    }

    #[inline]
    const fn bucket_mask(&self) -> usize {
        self.slots.len().wrapping_sub(1)
    }

    /// Drops all live entries and resets control bytes to `0x00` (`CTRL_EMPTY`).
    pub fn clear(&mut self) {
        let buckets = self.slots.len();
        if buckets == 0 {
            return;
        }

        let max_load = max_load_for_buckets(buckets);
        if self.len == 0 && self.growth_left == max_load {
            return;
        }

        let had_tombstones = self.len.wrapping_add(self.growth_left) != max_load;
        if self.len > 0 {
            #[cfg(miri)]
            {
                self.drop_entries_in_place();
            }

            #[cfg(not(miri))]
            if mem::needs_drop::<(K, V)>() {
                self.drop_entries_in_place();
            } else {
                self.len = 0;
                carbyne_sys::mem::fill(self.ctrl, i32::from(CTRL_EMPTY));
                self.growth_left = max_load;
                return;
            }
        }

        if had_tombstones {
            carbyne_sys::mem::fill(self.ctrl, i32::from(CTRL_EMPTY));
        }

        self.growth_left = max_load;
    }

    #[allow(unsafe_code)]
    fn drop_entries_in_place(&mut self) {
        if self.len == 0 {
            return;
        }

        let buckets = self.slots.len();
        for i in 0..buckets {
            if self.ctrl.get(i).copied().is_some_and(is_occupied) {
                // Mark `CTRL_EMPTY` and decrement `len` prior to drop so an
                // unwinding destructor cannot double-drop this bucket.
                self.set_ctrl(i, CTRL_EMPTY);
                self.len = self.len.wrapping_sub(1);

                if let Some(slot) = self.slots.get_mut(i) {
                    if mem::needs_drop::<(K, V)>() {
                        // SAFETY: Occupied control byte guaranteed `slots[i]` was initialized.
                        unsafe {
                            slot.assume_init_drop();
                        }
                    }

                    uninit_buf::poison_slot(slot);
                }

                if self.len == 0 {
                    break;
                }
            }
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter(&self) -> FixedTableIter<'_, K, V> {
        let buckets = self.slots.len();
        FixedTableIter {
            ctrl: self.ctrl.split_at(buckets).0,
            slots: self.slots,
            remaining: self.len,
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter_mut(&mut self) -> FixedTableIterMut<'_, K, V> {
        let buckets = self.slots.len();
        FixedTableIterMut {
            ctrl: self.ctrl.split_at(buckets).0,
            slots: self.slots,
            remaining: self.len,
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    fn load_group(&self, pos: usize) -> Group {
        debug_assert!(pos.wrapping_add(GROUP_WIDTH) <= self.ctrl.len());
        // SAFETY: Every caller passes `pos < self.slots.len()`, and `self.ctrl.len() == self.slots.len() + GROUP_WIDTH`.
        let ptr = unsafe { self.ctrl.as_ptr().add(pos) };
        // SAFETY: `ptr` has at least `GROUP_WIDTH` (16) readable bytes inside `self.ctrl`.
        unsafe { Group::load_ptr(ptr) }
    }

    #[inline]
    fn set_ctrl(&mut self, index: usize, byte: u8) {
        let mask = self.bucket_mask();
        let mirror = (index.wrapping_sub(GROUP_WIDTH) & mask).wrapping_add(GROUP_WIDTH);
        if let Some(c) = self.ctrl.get_mut(index) {
            *c = byte;
        }

        if let Some(c) = self.ctrl.get_mut(mirror) {
            *c = byte;
        }
    }
}

impl<K, V, S> FixedTable<'_, K, V, S>
where
    K: Eq + Hash,
    S: BuildHasher,
{
    #[inline]
    fn hash_key<Q: Hash + ?Sized>(&self, key: &Q) -> u64 {
        self.hasher.hash_one(key)
    }

    /// Looks up `key` and returns shared references to its `(K, V)` entry.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn get_key_value<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        let slot = self.slots.get(idx)?;
        // SAFETY: `find_index` returned an occupied bucket holding an initialized `(K, V)`.
        let (k, v) = unsafe { slot.assume_init_ref() };
        Some((k, v))
    }

    /// Looks up `key` and returns a shared reference to its value.
    #[must_use]
    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.get_key_value(key).map(|(_, v)| v)
    }

    /// Looks up `key` and returns a mutable reference to its value.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        let slot = self.slots.get_mut(idx)?;
        // SAFETY: `find_index` returned an occupied bucket holding an initialized `(K, V)`.
        Some(unsafe { &mut slot.assume_init_mut().1 })
    }

    /// Returns `true` if `key` is present in the table.
    #[must_use]
    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.find_index(key).is_some()
    }

    /// Inserts `(key, value)`. If `key` already exists, replaces its value and returns `Ok(Some(old))`.
    /// If the table is at `capacity()`, returns `Err(FullError((key, value)))` intact.
    #[inline]
    pub fn try_insert(&mut self, key: K, value: V) -> Result<Option<V>, FullError<(K, V)>> {
        if self.max_entries == 0 {
            return Err(FullError((key, value)));
        }

        let hash = self.hash_key(&key);
        let tag = h2_tag(hash);
        let mask = self.bucket_mask();
        let pos = hash_h1(hash) & mask;
        let grp = self.load_group(pos);

        // Single-group fast path: home group has no tag collision, at least one `EMPTY` terminator,
        // and spare entry + load-factor budget.
        if !grp.match_byte(tag).any_bit_set()
            && grp.match_empty().any_bit_set()
            && self.len < self.max_entries
            && self.growth_left > 0
        {
            let avail_bit = grp.match_empty_or_deleted().trailing_zeros();
            let insert_idx = pos.wrapping_add(avail_bit) & mask;
            if self.ctrl.get(insert_idx).copied() == Some(CTRL_EMPTY) {
                self.growth_left = self.growth_left.wrapping_sub(1);
            }

            self.set_ctrl(insert_idx, tag);
            if let Some(slot) = self.slots.get_mut(insert_idx) {
                let _ = slot.write((key, value));
            }

            self.len = self.len.wrapping_add(1);
            return Ok(None);
        }

        self.try_insert_slow(hash, tag, pos, key, value)
    }

    #[inline(never)]
    #[allow(unsafe_code)]
    fn try_insert_slow(
        &mut self,
        hash: u64,
        tag: u8,
        mut pos: usize,
        key: K,
        value: V,
    ) -> Result<Option<V>, FullError<(K, V)>> {
        let mask = self.bucket_mask();
        let mut stride = 0usize;
        let mut first_avail = usize::MAX;

        loop {
            let grp = self.load_group(pos);

            for bit in grp.match_byte(tag) {
                let idx = pos.wrapping_add(bit) & mask;
                if let Some(slot) = self.slots.get_mut(idx) {
                    // SAFETY: `tag` has MSB=1 so `slots[idx]` is initialized.
                    let entry = unsafe { slot.assume_init_mut() };
                    if entry.0 == key {
                        let old = mem::replace(&mut entry.1, value);
                        return Ok(Some(old));
                    }
                }
            }

            if first_avail == usize::MAX
                && let Some(bit) = grp.match_empty_or_deleted().lowest_set_bit()
            {
                first_avail = pos.wrapping_add(bit) & mask;
            }

            if grp.match_empty().any_bit_set() {
                break;
            }

            stride = stride.wrapping_add(GROUP_WIDTH);
            pos = pos.wrapping_add(stride) & mask;
        }

        if self.len == self.max_entries {
            return Err(FullError((key, value)));
        }

        let insert_idx = if first_avail == usize::MAX {
            self.rehash_and_claim_slot(hash)
        } else {
            let old_ctrl = self.ctrl.get(first_avail).copied().unwrap_or(CTRL_EMPTY);
            if old_ctrl == CTRL_EMPTY {
                if self.growth_left == 0 {
                    self.rehash_and_claim_slot(hash)
                } else {
                    self.growth_left = self.growth_left.wrapping_sub(1);
                    first_avail
                }
            } else {
                first_avail
            }
        };

        self.set_ctrl(insert_idx, tag);
        if let Some(slot) = self.slots.get_mut(insert_idx) {
            let _ = slot.write((key, value));
        }

        self.len = self.len.wrapping_add(1);

        Ok(None)
    }

    #[cold]
    #[inline(never)]
    fn rehash_and_claim_slot(&mut self, hash: u64) -> usize {
        self.rehash_in_place();
        self.growth_left = self.growth_left.wrapping_sub(1);
        self.find_insert_slot(hash)
    }

    /// Removes `key` from the table and returns its `(K, V)` entry, or `None` if absent.
    #[inline]
    #[allow(unsafe_code)]
    pub fn remove_entry<Q>(&mut self, key: &Q) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        let mask = self.bucket_mask();

        // If the 16-byte window straddling `idx` already has an `EMPTY` terminator close enough
        // that no probe group could have skipped past `idx`, revert directly to `CTRL_EMPTY`.
        let before = idx.wrapping_sub(GROUP_WIDTH) & mask;
        let empty_before = self.load_group(before).match_empty();
        let was_never_full = if empty_before.any_bit_set() {
            let empty_after = self.load_group(idx).match_empty();
            empty_after.any_bit_set()
                && empty_before
                    .leading_zeros()
                    .wrapping_add(empty_after.trailing_zeros())
                    < GROUP_WIDTH
        } else {
            false
        };

        if was_never_full {
            self.set_ctrl(idx, CTRL_EMPTY);
            self.growth_left = self.growth_left.wrapping_add(1);
        } else {
            self.set_ctrl(idx, CTRL_TOMBSTONE);
        }

        let slot = self.slots.get_mut(idx)?;
        // SAFETY: `find_index` proved `slots[idx]` was occupied; we move `(K, V)` out.
        let pair = unsafe { slot.assume_init_read() };
        uninit_buf::poison_slot(slot);
        self.len = self.len.wrapping_sub(1);

        Some(pair)
    }

    /// Removes `key` from the table and returns its value, or `None` if absent.
    #[inline]
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.remove_entry(key).map(|(_, v)| v)
    }

    /// Compacts tombstones back to `CTRL_EMPTY` and relocates displaced entries in-place
    /// using zero extra memory.
    #[allow(unsafe_code)]
    pub fn rehash_in_place(&mut self) {
        let buckets = self.slots.len();
        if buckets == 0 {
            return;
        }

        let mask = self.bucket_mask();

        // Pass 1: TOMBSTONE -> EMPTY, OCCUPIED -> TOMBSTONE (pending relocation),
        // then mirror `ctrl[0..GROUP_WIDTH]` to `ctrl[buckets..buckets + GROUP_WIDTH]`.
        let (main_ctrl, mirror_ctrl) = self.ctrl.split_at_mut(buckets);
        for c in main_ctrl.iter_mut() {
            *c = if is_occupied(*c) {
                CTRL_TOMBSTONE
            } else {
                CTRL_EMPTY
            };
        }

        if let (Some(src_head), Some(dst_mirror)) = (
            main_ctrl.get(..GROUP_WIDTH),
            mirror_ctrl.get_mut(..GROUP_WIDTH),
        ) {
            dst_mirror.copy_from_slice(src_head);
        }

        // Pass 2: Relocate every `CTRL_TOMBSTONE` entry to its optimal probe group.
        for idx in 0..buckets {
            if self.ctrl.get(idx).copied() != Some(CTRL_TOMBSTONE) {
                continue;
            }

            while let Some(slot_i) = self.slots.get(idx) {
                // SAFETY: `ctrl[idx] == CTRL_TOMBSTONE` means `slots[idx]` holds an un-relocated live `(K, V)`.
                let hash = self.hash_key(unsafe { &slot_i.assume_init_ref().0 });
                let tag = h2_tag(hash);
                let h1 = hash_h1(hash) & mask;
                let new_idx = self.find_insert_slot(hash);

                let probe_old = idx.wrapping_sub(h1) & mask;
                let probe_new = new_idx.wrapping_sub(h1) & mask;
                if (probe_old / GROUP_WIDTH) == (probe_new / GROUP_WIDTH) {
                    self.set_ctrl(idx, tag);
                    break;
                }

                let target_ctrl = self.ctrl.get(new_idx).copied().unwrap_or(CTRL_EMPTY);
                if target_ctrl == CTRL_EMPTY {
                    self.set_ctrl(new_idx, tag);
                    self.set_ctrl(idx, CTRL_EMPTY);
                    self.slots.swap(idx, new_idx);
                    if let Some(vacated) = self.slots.get_mut(idx) {
                        uninit_buf::poison_slot(vacated);
                    }

                    break;
                }

                // `target_ctrl == CTRL_TOMBSTONE`: swap and continue relocating the displaced entry.
                self.set_ctrl(new_idx, tag);
                self.slots.swap(idx, new_idx);
            }
        }

        self.growth_left = max_load_for_buckets(buckets).wrapping_sub(self.len);
    }

    #[inline]
    #[allow(unsafe_code)]
    fn find_index<Q>(&self, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if self.len == 0 {
            return None;
        }

        let hash = self.hash_key(key);
        let tag = h2_tag(hash);
        let mask = self.bucket_mask();
        let mut pos = hash_h1(hash) & mask;
        let mut stride = 0usize;

        loop {
            let grp = self.load_group(pos);

            for bit in grp.match_byte(tag) {
                let idx = pos.wrapping_add(bit) & mask;
                if let Some(slot) = self.slots.get(idx) {
                    // SAFETY: `tag` has MSB=1 so `slots[idx]` is initialized.
                    let k = unsafe { &slot.assume_init_ref().0 };
                    if k.borrow() == key {
                        return Some(idx);
                    }
                }
            }

            if grp.match_empty().any_bit_set() {
                return None;
            }

            stride = stride.wrapping_add(GROUP_WIDTH);
            pos = pos.wrapping_add(stride) & mask;
        }
    }

    #[inline]
    fn find_insert_slot(&self, hash: u64) -> usize {
        let mask = self.bucket_mask();
        let mut pos = hash_h1(hash) & mask;
        let mut stride = 0usize;

        loop {
            let grp = self.load_group(pos);
            if let Some(bit) = grp.match_empty_or_deleted().lowest_set_bit() {
                return pos.wrapping_add(bit) & mask;
            }

            stride = stride.wrapping_add(GROUP_WIDTH);
            pos = pos.wrapping_add(stride) & mask;
        }
    }
}

/// Iterator over `(&K, &V)` entries in a [`FixedTable`].
pub struct FixedTableIter<'a, K, V> {
    ctrl: &'a [u8],
    slots: &'a [MaybeUninit<(K, V)>],
    remaining: usize,
}

impl<K, V> fmt::Debug for FixedTableIter<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedTableIter")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<'a, K, V> Iterator for FixedTableIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    #[allow(unsafe_code)]
    fn next(&mut self) -> Option<Self::Item> {
        while let (Some((&c, rest_c)), Some((slot, rest_s))) =
            (self.ctrl.split_first(), self.slots.split_first())
        {
            self.ctrl = rest_c;
            self.slots = rest_s;
            if is_occupied(c) {
                // SAFETY: Occupied control byte guarantees `slot` is initialized.
                let (k, v) = unsafe { slot.assume_init_ref() };
                self.remaining = self.remaining.wrapping_sub(1);
                return Some((k, v));
            }
        }

        None
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for FixedTableIter<'_, K, V> {}
impl<K, V> FusedIterator for FixedTableIter<'_, K, V> {}

/// Iterator over `(&K, &mut V)` entries in a [`FixedTable`].
pub struct FixedTableIterMut<'a, K, V> {
    ctrl: &'a [u8],
    slots: &'a mut [MaybeUninit<(K, V)>],
    remaining: usize,
}

impl<K, V> fmt::Debug for FixedTableIterMut<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedTableIterMut")
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl<'a, K, V> Iterator for FixedTableIterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);

    #[inline]
    #[allow(unsafe_code)]
    fn next(&mut self) -> Option<Self::Item> {
        while let Some((&c, rest_c)) = self.ctrl.split_first() {
            let slots = mem::take(&mut self.slots);
            let (slot, rest_s) = slots.split_first_mut()?;
            self.ctrl = rest_c;
            self.slots = rest_s;

            if is_occupied(c) {
                // SAFETY: Occupied control byte guarantees `slot` is initialized; `split_first_mut`
                // proves disjointness for lifetime `'a`.
                let (k, v) = unsafe { slot.assume_init_mut() };
                self.remaining = self.remaining.wrapping_sub(1);
                return Some((&*k, v));
            }
        }

        None
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for FixedTableIterMut<'_, K, V> {}
impl<K, V> FusedIterator for FixedTableIterMut<'_, K, V> {}

impl<'b, K, V, S> IntoIterator for &'b FixedTable<'_, K, V, S> {
    type Item = (&'b K, &'b V);
    type IntoIter = FixedTableIter<'b, K, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'b, K, V, S> IntoIterator for &'b mut FixedTable<'_, K, V, S> {
    type Item = (&'b K, &'b mut V);
    type IntoIter = FixedTableIterMut<'b, K, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn hash_h1(hash: u64) -> usize {
    hash as usize
}

#[inline]
const fn max_load_for_buckets(buckets: usize) -> usize {
    buckets - (buckets / 8)
}

#[inline]
const fn buckets_for_capacity(capacity: usize) -> Result<usize, AllocError> {
    let Some(scaled) = capacity.checked_mul(8) else {
        return Err(AllocError::LayoutOverflow);
    };

    let min_buckets = scaled.div_ceil(7);
    let clamped = if min_buckets < GROUP_WIDTH {
        GROUP_WIDTH
    } else {
        min_buckets
    };

    match clamped.checked_next_power_of_two() {
        Some(b) => Ok(b),
        None => Err(AllocError::LayoutOverflow),
    }
}

#[inline]
const fn checked_bytes<T>(count: usize) -> Result<usize, AllocError> {
    match count.checked_mul(size_of::<T>()) {
        Some(bytes) if bytes <= MAX_ALLOC_BYTES => Ok(bytes),
        _ => Err(AllocError::LayoutOverflow),
    }
}
