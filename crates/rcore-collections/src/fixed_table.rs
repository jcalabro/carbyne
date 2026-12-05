use core::borrow::Borrow;
use core::fmt;
use core::hash::{BuildHasher, Hash, Hasher};
use core::iter::FusedIterator;
use core::mem::{self, MaybeUninit};
use core::ptr;

use rcore_alloc::{Align, AllocError, Arena};

use super::FullError;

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

#[inline]
#[allow(unsafe_code)]
const unsafe fn read_le_u32(ptr: *const u8) -> u64 {
    let arr_ptr = ptr.cast::<[u8; 4]>();
    // SAFETY: Caller guarantees `ptr` is valid for 4 readable bytes (`[u8; 4]` has align 1).
    u32::from_le_bytes(unsafe { ptr::read(arr_ptr) }) as u64
}

#[inline]
#[allow(unsafe_code)]
const unsafe fn read_le_u64(ptr: *const u8) -> u64 {
    let arr_ptr = ptr.cast::<[u8; 8]>();
    // SAFETY: Caller guarantees `ptr` is valid for 8 readable bytes (`[u8; 8]` has align 1).
    u64::from_le_bytes(unsafe { ptr::read(arr_ptr) })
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
    #[allow(unsafe_code)]
    fn write(&mut self, bytes: &[u8]) {
        let len = bytes.len();
        let p = bytes.as_ptr();

        if len <= 16 {
            let (a, b) = if len >= 9 {
                // SAFETY: `9 <= len <= 16`, so `[0..8]` is readable.
                let lo = unsafe { read_le_u64(p) };
                // SAFETY: `len - 8 < len`.
                let hi_ptr = unsafe { p.add(len.wrapping_sub(8)) };
                // SAFETY: `hi_ptr` has 8 readable bytes.
                let hi = unsafe { read_le_u64(hi_ptr) };
                (lo, hi)
            } else if len >= 4 {
                // SAFETY: `4 <= len <= 8`, so `[0..4]` is readable.
                let lo = unsafe { read_le_u32(p) };
                // SAFETY: `len - 4 < len`.
                let hi_ptr = unsafe { p.add(len.wrapping_sub(4)) };
                // SAFETY: `hi_ptr` has 4 readable bytes.
                let hi = unsafe { read_le_u32(hi_ptr) };
                ((lo << 32) | hi, 0)
            } else if len > 0 {
                // SAFETY: `1 <= len <= 3`, so `p` is readable.
                let b0 = u64::from(unsafe { *p });
                // SAFETY: `(len >> 1) < len`.
                let p1 = unsafe { p.add(len >> 1) };
                // SAFETY: `p1` is readable.
                let b1 = u64::from(unsafe { *p1 });
                // SAFETY: `(len - 1) < len`.
                let p2 = unsafe { p.add(len.wrapping_sub(1)) };
                // SAFETY: `p2` is readable.
                let b2 = u64::from(unsafe { *p2 });
                ((b0 << 16) | (b1 << 8) | b2, 0)
            } else {
                (0, 0)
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
        let mut cur = p;
        let mut rem = len;
        while rem > 16 {
            // SAFETY: `rem > 16` readable bytes remain starting at `cur`.
            let a = unsafe { read_le_u64(cur) };
            // SAFETY: `cur + 8` is in bounds of `bytes`.
            let cur_hi = unsafe { cur.add(8) };
            // SAFETY: `cur_hi[..8]` is within `bytes`.
            let b = unsafe { read_le_u64(cur_hi) };
            acc = folded_mul(acc ^ a, Self::K2 ^ b) ^ Self::K3;
            // SAFETY: `cur + 16` is in bounds of `bytes`.
            cur = unsafe { cur.add(16) };
            rem = rem.wrapping_sub(16);
        }

        // SAFETY: `len > 16`, so `len - 16` is in bounds.
        let tail_lo_ptr = unsafe { p.add(len.wrapping_sub(16)) };
        // SAFETY: `[len-16..len-8]` is readable.
        let tail_lo = unsafe { read_le_u64(tail_lo_ptr) };
        // SAFETY: `len - 8` is in bounds.
        let tail_hi_ptr = unsafe { p.add(len.wrapping_sub(8)) };
        // SAFETY: `[len-8..len]` is readable.
        let tail_hi = unsafe { read_le_u64(tail_hi_ptr) };
        self.state = acc ^ folded_mul(acc ^ tail_lo, Self::K3 ^ tail_hi);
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

#[cfg(all(target_arch = "x86_64", not(miri)))]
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

    impl Group {
        /// # Safety
        /// `ptr` must be valid for an unaligned 16-byte read.
        #[inline]
        #[allow(unsafe_code)]
        pub(super) unsafe fn load_unaligned(ptr: *const u8) -> Self {
            // SAFETY: Caller guarantees `ptr` is valid for 16 readable bytes.
            Self(unsafe { _mm_loadu_si128(ptr.cast()) })
        }

        #[inline]
        #[allow(unsafe_code, clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        pub(super) fn match_byte(self, byte: u8) -> BitMask {
            // SAFETY: Baseline `x86_64` supports SSE2.
            let splat = unsafe { _mm_set1_epi8(byte.cast_signed()) };
            // SAFETY: Pure SSE2 register op.
            let cmp = unsafe { _mm_cmpeq_epi8(self.0, splat) };
            // SAFETY: Pure SSE2 register op.
            let mask = unsafe { _mm_movemask_epi8(cmp) };
            BitMask(mask as u16)
        }

        #[inline]
        #[allow(unsafe_code, clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        pub(super) fn match_empty(self) -> BitMask {
            // SAFETY: Baseline `x86_64` supports SSE2.
            let zero = unsafe { _mm_setzero_si128() };
            // SAFETY: Pure SSE2 register op.
            let cmp = unsafe { _mm_cmpeq_epi8(self.0, zero) };
            // SAFETY: Pure SSE2 register op.
            let mask = unsafe { _mm_movemask_epi8(cmp) };
            BitMask(mask as u16)
        }

        #[inline]
        #[allow(unsafe_code, clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        pub(super) fn match_empty_or_deleted(self) -> BitMask {
            // Occupied bytes have MSB = 1; empty (0x00) and tombstone (0x01) have MSB = 0.
            // SAFETY: Pure SSE2 register op.
            let occupied = unsafe { _mm_movemask_epi8(self.0) } as u16;
            BitMask(!occupied)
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

    #[inline]
    #[allow(unsafe_code)]
    fn narrow_mask(cmp: uint8x16_t) -> BitMask {
        // SAFETY: Pure AdvSIMD register op.
        let cmp_u16 = unsafe { vreinterpretq_u16_u8(cmp) };
        // SAFETY: Pure AdvSIMD register op.
        let narrow = unsafe { vshrn_n_u16(cmp_u16, 4) };
        // SAFETY: Pure AdvSIMD register op.
        let u64_vec = unsafe { vreinterpret_u64_u8(narrow) };
        // SAFETY: Pure AdvSIMD register op.
        let bits = unsafe { vget_lane_u64(u64_vec, 0) };
        BitMask(bits & BITMASK_MASK)
    }

    impl Group {
        /// # Safety
        /// `ptr` must be valid for an unaligned 16-byte read.
        #[inline]
        #[allow(unsafe_code)]
        pub(super) unsafe fn load_unaligned(ptr: *const u8) -> Self {
            // SAFETY: Caller guarantees `ptr` is valid for 16 readable bytes.
            Self(unsafe { vld1q_u8(ptr) })
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_byte(self, byte: u8) -> BitMask {
            // SAFETY: Pure AdvSIMD register op.
            let splat = unsafe { vdupq_n_u8(byte) };
            // SAFETY: Pure AdvSIMD register op.
            let cmp = unsafe { vceqq_u8(self.0, splat) };
            narrow_mask(cmp)
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_empty(self) -> BitMask {
            // SAFETY: Pure AdvSIMD register op.
            let cmp = unsafe { vceqzq_u8(self.0) };
            narrow_mask(cmp)
        }

        #[inline]
        #[allow(unsafe_code)]
        pub(super) fn match_empty_or_deleted(self) -> BitMask {
            // Empty (`0x00`) and tombstone (`0x01`) have MSB = 0 (`>= 0` as `i8`).
            // SAFETY: Pure AdvSIMD register op.
            let signed = unsafe { vreinterpretq_s8_u8(self.0) };
            // SAFETY: Pure AdvSIMD register op.
            let avail_cmp = unsafe { vcgezq_s8(signed) };
            narrow_mask(avail_cmp)
        }
    }
}

#[cfg(not(any(
    all(target_arch = "x86_64", not(miri)),
    all(target_arch = "aarch64", target_feature = "neon", not(miri)),
)))]
mod group {
    use core::ptr;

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
        pub(super) unsafe fn load_unaligned(ptr: *const u8) -> Self {
            let mut bytes = [0u8; 16];
            // SAFETY: Caller guarantees `ptr` is valid for 16 readable bytes.
            unsafe {
                ptr::copy_nonoverlapping(ptr, bytes.as_mut_ptr(), 16);
            }
            Self(bytes)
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
    bucket_mask: usize,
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
                bucket_mask: 0,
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
            bucket_mask: buckets - 1,
            max_entries: capacity,
            len: 0,
            growth_left: max_load_for_buckets(buckets),
            hasher,
        })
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

    /// Drops all live entries and resets control bytes to `0x00` (`CTRL_EMPTY`).
    #[allow(unsafe_code)]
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
                rcore_sys::mem::fill(self.ctrl, i32::from(CTRL_EMPTY));
                self.growth_left = max_load;
                return;
            }
        }

        if had_tombstones {
            rcore_sys::mem::fill(self.ctrl, i32::from(CTRL_EMPTY));
        }
        self.growth_left = max_load;
    }

    #[allow(unsafe_code)]
    fn drop_entries_in_place(&mut self) {
        if self.len == 0 {
            return;
        }
        let buckets = self.slots.len();
        let mut i = 0usize;
        while i < buckets {
            // SAFETY: `i < buckets < self.ctrl.len()`.
            let c_ptr = unsafe { self.ctrl.as_ptr().add(i) };
            // SAFETY: `c_ptr` is within `self.ctrl`.
            let c = unsafe { *c_ptr };
            if is_occupied(c) {
                // Mark `CTRL_EMPTY` and decrement `len` prior to `drop_in_place` so an
                // unwinding destructor cannot double-drop this bucket.
                self.set_ctrl(i, CTRL_EMPTY);
                self.len = self.len.wrapping_sub(1);

                // SAFETY: `i < buckets == self.slots.len()`.
                let slot = unsafe { self.slots.as_mut_ptr().add(i) };
                if mem::needs_drop::<(K, V)>() {
                    // SAFETY: Occupied control byte guaranteed `slots[i]` was initialized.
                    unsafe {
                        ptr::drop_in_place(slot.cast::<(K, V)>());
                    }
                }
                Self::poison_slot(slot);

                if self.len == 0 {
                    break;
                }
            }
            i = i.wrapping_add(1);
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter(&self) -> FixedTableIter<'_, K, V> {
        FixedTableIter {
            ctrl: self.ctrl,
            slots: self.slots,
            idx: 0,
            buckets: self.slots.len(),
            remaining: self.len,
        }
    }

    #[must_use]
    #[inline]
    pub const fn iter_mut(&mut self) -> FixedTableIterMut<'_, K, V> {
        let buckets = self.slots.len();
        FixedTableIterMut {
            ctrl: self.ctrl,
            slots: self.slots,
            idx: 0,
            buckets,
            remaining: self.len,
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    fn load_group(&self, pos: usize) -> Group {
        debug_assert!(pos < self.slots.len());
        // SAFETY: `pos < buckets`, so `[pos..pos + 16]` lies within `self.ctrl[..buckets + 16]`.
        let ptr = unsafe { self.ctrl.as_ptr().add(pos) };
        // SAFETY: `ptr` is valid for an unaligned 16-byte read.
        unsafe { Group::load_unaligned(ptr) }
    }

    #[inline]
    #[allow(unsafe_code)]
    fn set_ctrl(&mut self, index: usize, byte: u8) {
        let mask = self.bucket_mask;
        let mirror = (index.wrapping_sub(GROUP_WIDTH) & mask).wrapping_add(GROUP_WIDTH);
        let base = self.ctrl.as_mut_ptr();
        // SAFETY: `index < buckets < self.ctrl.len()`.
        let p1 = unsafe { base.add(index) };
        // SAFETY: `p1` is within `self.ctrl`.
        unsafe {
            *p1 = byte;
        }
        // SAFETY: `mirror < buckets + GROUP_WIDTH == self.ctrl.len()`.
        let p2 = unsafe { base.add(mirror) };
        // SAFETY: `p2` is within `self.ctrl`.
        unsafe {
            *p2 = byte;
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    const fn poison_slot(slot: *mut MaybeUninit<(K, V)>) {
        #[cfg(miri)]
        if size_of::<(K, V)>() > 0 {
            // SAFETY: `slot` uniquely owns an uninitialized `MaybeUninit<(K, V)>`.
            unsafe {
                rcore_sys::sys::miri_mark_uninit(slot.cast::<u8>(), size_of::<(K, V)>());
            }
        }
        #[cfg(not(miri))]
        {
            let _ = slot;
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

    /// Looks up `key` and returns a shared reference to its value.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        // SAFETY: `find_index` returned an occupied bucket index `< self.slots.len()`.
        let slot = unsafe { self.slots.as_ptr().add(idx) };
        // SAFETY: Occupied bucket holds an initialized `(K, V)`.
        Some(unsafe { &(*slot.cast::<(K, V)>()).1 })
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
        // SAFETY: `find_index` returned an occupied bucket index `< self.slots.len()`.
        let slot = unsafe { self.slots.as_mut_ptr().add(idx) };
        // SAFETY: Occupied bucket holds an initialized `(K, V)`.
        Some(unsafe { &mut (*slot.cast::<(K, V)>()).1 })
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
    #[allow(unsafe_code)]
    pub fn try_insert(&mut self, key: K, value: V) -> Result<Option<V>, FullError<(K, V)>> {
        if self.max_entries == 0 {
            return Err(FullError((key, value)));
        }

        let hash = self.hash_key(&key);
        let tag = h2_tag(hash);
        let mask = self.bucket_mask;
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
            // SAFETY: `insert_idx < buckets < self.ctrl.len()`.
            let old_ptr = unsafe { self.ctrl.as_ptr().add(insert_idx) };
            // SAFETY: `old_ptr` is within `self.ctrl`.
            if unsafe { *old_ptr } == CTRL_EMPTY {
                self.growth_left = self.growth_left.wrapping_sub(1);
            }
            self.set_ctrl(insert_idx, tag);
            // SAFETY: `insert_idx < buckets == self.slots.len()`.
            let slot = unsafe { self.slots.as_mut_ptr().add(insert_idx) };
            // SAFETY: `slot` is uninitialized and within `self.slots`.
            let _ = unsafe { (*slot).write((key, value)) };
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
        let mask = self.bucket_mask;
        let mut stride = 0usize;
        let mut first_avail = usize::MAX;

        loop {
            let grp = self.load_group(pos);

            for bit in grp.match_byte(tag) {
                let idx = pos.wrapping_add(bit) & mask;
                // SAFETY: `idx < buckets == self.slots.len()`.
                let slot = unsafe { self.slots.as_mut_ptr().add(idx) };
                // SAFETY: `tag` has MSB=1 so `slots[idx]` is initialized.
                let entry = unsafe { &mut *slot.cast::<(K, V)>() };
                if entry.0 == key {
                    let old = mem::replace(&mut entry.1, value);
                    return Ok(Some(old));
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
            // SAFETY: `first_avail < buckets < self.ctrl.len()`.
            let old_ptr = unsafe { self.ctrl.as_ptr().add(first_avail) };
            // SAFETY: `old_ptr` is within `self.ctrl`.
            let old_ctrl = unsafe { *old_ptr };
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
        // SAFETY: `insert_idx < buckets == self.slots.len()`.
        let slot = unsafe { self.slots.as_mut_ptr().add(insert_idx) };
        // SAFETY: `slot` is uninitialized and within `self.slots`.
        let _ = unsafe { (*slot).write((key, value)) };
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

    /// Removes `key` from the table and returns its value, or `None` if absent.
    #[inline]
    #[allow(unsafe_code)]
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        let mask = self.bucket_mask;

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

        // SAFETY: `idx < buckets == self.slots.len()`.
        let slot = unsafe { self.slots.as_mut_ptr().add(idx) };
        // SAFETY: `find_index` proved `slots[idx]` was occupied; we move `(K, V)` out.
        let (_k, v) = unsafe { ptr::read(slot.cast::<(K, V)>()) };
        Self::poison_slot(slot);
        self.len = self.len.wrapping_sub(1);

        Some(v)
    }

    /// Compacts tombstones back to `CTRL_EMPTY` and relocates displaced entries in-place
    /// using zero extra memory.
    #[allow(unsafe_code)]
    pub fn rehash_in_place(&mut self) {
        let buckets = self.slots.len();
        if buckets == 0 {
            return;
        }
        let mask = self.bucket_mask;

        // Pass 1: TOMBSTONE -> EMPTY, OCCUPIED -> TOMBSTONE (pending relocation).
        let mut i = 0usize;
        while i < buckets {
            // SAFETY: `i < buckets < self.ctrl.len()`.
            let p = unsafe { self.ctrl.as_mut_ptr().add(i) };
            // SAFETY: `p` is within `self.ctrl`.
            let c = unsafe { *p };
            let next = if is_occupied(c) {
                CTRL_TOMBSTONE
            } else {
                CTRL_EMPTY
            };
            // SAFETY: `p` is within `self.ctrl`.
            unsafe {
                *p = next;
            }
            i = i.wrapping_add(1);
        }

        // Mirror `ctrl[0..GROUP_WIDTH]` to `ctrl[buckets..buckets + GROUP_WIDTH]`.
        let mut m = 0usize;
        while m < GROUP_WIDTH {
            // SAFETY: `m < GROUP_WIDTH <= buckets`.
            let src = unsafe { self.ctrl.as_ptr().add(m) };
            // SAFETY: `src` is within `self.ctrl`.
            let b = unsafe { *src };
            // SAFETY: `buckets + m < self.ctrl.len()`.
            let dst = unsafe { self.ctrl.as_mut_ptr().add(buckets.wrapping_add(m)) };
            // SAFETY: `dst` is within `self.ctrl`.
            unsafe {
                *dst = b;
            }
            m = m.wrapping_add(1);
        }

        // Pass 2: Relocate every `CTRL_TOMBSTONE` entry to its optimal probe group.
        let mut idx = 0usize;
        while idx < buckets {
            // SAFETY: `idx < buckets < self.ctrl.len()`.
            let cur_ptr = unsafe { self.ctrl.as_ptr().add(idx) };
            // SAFETY: `cur_ptr` is within `self.ctrl`.
            if unsafe { *cur_ptr } != CTRL_TOMBSTONE {
                idx = idx.wrapping_add(1);
                continue;
            }

            loop {
                // SAFETY: `idx < buckets == self.slots.len()`.
                let slot_i = unsafe { self.slots.as_mut_ptr().add(idx) };
                // SAFETY: `ctrl[idx] == CTRL_TOMBSTONE` means `slots[idx]` holds an un-relocated live `(K, V)`.
                let key_ref = unsafe { &(*slot_i.cast::<(K, V)>()).0 };
                let hash = self.hash_key(key_ref);
                let tag = h2_tag(hash);
                let h1 = hash_h1(hash) & mask;
                let new_idx = self.find_insert_slot(hash);

                let probe_old = idx.wrapping_sub(h1) & mask;
                let probe_new = new_idx.wrapping_sub(h1) & mask;
                if (probe_old / GROUP_WIDTH) == (probe_new / GROUP_WIDTH) {
                    self.set_ctrl(idx, tag);
                    break;
                }

                // SAFETY: `new_idx < buckets < self.ctrl.len()`.
                let target_ptr = unsafe { self.ctrl.as_ptr().add(new_idx) };
                // SAFETY: `target_ptr` is within `self.ctrl`.
                let target_ctrl = unsafe { *target_ptr };
                if target_ctrl == CTRL_EMPTY {
                    self.set_ctrl(new_idx, tag);
                    self.set_ctrl(idx, CTRL_EMPTY);
                    // SAFETY: `new_idx < buckets == self.slots.len()`.
                    let slot_new = unsafe { self.slots.as_mut_ptr().add(new_idx) };
                    // SAFETY: `idx != new_idx` (since `ctrl[idx] == TOMBSTONE != EMPTY`).
                    unsafe {
                        ptr::copy_nonoverlapping(slot_i, slot_new, 1);
                    }
                    Self::poison_slot(slot_i);
                    break;
                }

                // `target_ctrl == CTRL_TOMBSTONE`: swap and continue relocating the displaced entry.
                self.set_ctrl(new_idx, tag);
                // SAFETY: `new_idx < buckets == self.slots.len()`.
                let slot_new = unsafe { self.slots.as_mut_ptr().add(new_idx) };
                // SAFETY: Both `slot_i` and `slot_new` hold live `(K, V)` entries.
                unsafe {
                    ptr::swap(slot_i, slot_new);
                }
            }

            idx = idx.wrapping_add(1);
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
        let mask = self.bucket_mask;
        let mut pos = hash_h1(hash) & mask;
        let mut stride = 0usize;

        loop {
            let grp = self.load_group(pos);

            for bit in grp.match_byte(tag) {
                let idx = pos.wrapping_add(bit) & mask;
                // SAFETY: `idx < buckets == self.slots.len()`.
                let slot = unsafe { self.slots.as_ptr().add(idx) };
                // SAFETY: `tag` has MSB=1 so `slots[idx]` is initialized.
                let k = unsafe { &(*slot.cast::<(K, V)>()).0 };
                if k.borrow() == key {
                    return Some(idx);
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
    #[allow(unsafe_code)]
    fn find_insert_slot(&self, hash: u64) -> usize {
        let mask = self.bucket_mask;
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
    idx: usize,
    buckets: usize,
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
        while self.idx < self.buckets {
            let i = self.idx;
            self.idx = i.wrapping_add(1);
            // SAFETY: `i < self.buckets < self.ctrl.len()`.
            let c_ptr = unsafe { self.ctrl.as_ptr().add(i) };
            // SAFETY: `c_ptr` is within `self.ctrl`.
            let c = unsafe { *c_ptr };
            if is_occupied(c) {
                // SAFETY: `i < self.buckets == self.slots.len()`.
                let slot = unsafe { self.slots.as_ptr().add(i) };
                // SAFETY: Occupied control byte guarantees `slots[i]` is initialized.
                let (k, v) = unsafe { &*slot.cast::<(K, V)>() };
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
    idx: usize,
    buckets: usize,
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
        while self.idx < self.buckets {
            let i = self.idx;
            self.idx = i.wrapping_add(1);
            // SAFETY: `i < self.buckets < self.ctrl.len()`.
            let c_ptr = unsafe { self.ctrl.as_ptr().add(i) };
            // SAFETY: `c_ptr` is within `self.ctrl`.
            let c = unsafe { *c_ptr };
            if is_occupied(c) {
                // SAFETY: `i < self.buckets == self.slots.len()`. Each `i` is yielded at most once.
                let slot = unsafe { self.slots.as_mut_ptr().add(i) };
                // SAFETY: Occupied control byte guarantees `slots[i]` is initialized.
                let (k, v) = unsafe { &mut *slot.cast::<(K, V)>() };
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
