use core::fmt;
use core::num::NonZeroU64;

use rcore_alloc::{Align, AllocError, Arena};
use rcore_collections::CapError;

use super::{Duration, Instant};

const NUM_LEVELS: usize = 6;
const SLOTS_PER_LEVEL: usize = 64;
const OVERFLOW_LEVEL: u8 = 6;
const WHEEL_BITS: u32 = 36; // 6 levels * 6 bits/level
const NONE_IDX: u32 = u32::MAX;

/// Branchless Granlund-Montgomery exact unsigned 64-bit divider (`n / d` for any `d >= 1`).
#[derive(Clone, Copy)]
struct FastDivU64 {
    mul: u64,
    s1: u32,
    s2: u32,
}

impl FastDivU64 {
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn new(d: u64) -> Self {
        if d == 1 {
            return Self {
                mul: 0,
                s1: 0,
                s2: 0,
            };
        }
        if d.is_power_of_two() {
            let k = d.trailing_zeros();
            return Self {
                mul: 0,
                s1: 1,
                s2: k - 1,
            };
        }
        let l = 64 - d.leading_zeros();
        let two_l_minus_d = (1u64 << (l - 1)).wrapping_mul(2).wrapping_sub(d);
        let mul = (((two_l_minus_d as u128) << 64) / (d as u128)) as u64 + 1;
        Self {
            mul,
            s1: 1,
            s2: l - 1,
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn div(self, n: u64) -> u64 {
        let t = (((n as u128) * (self.mul as u128)) >> 64) as u64;
        (t.wrapping_add(n.wrapping_sub(t) >> self.s1)) >> self.s2
    }
}

/// Error returned when constructing a [`TimerWheel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerWheelError {
    /// Tick duration was zero.
    ZeroTick,
    /// Arena did not have enough space for the requested capacity.
    Alloc(AllocError),
}

impl From<AllocError> for TimerWheelError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl fmt::Display for TimerWheelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTick => f.write_str("timer wheel tick duration must be non-zero"),
            Self::Alloc(e) => write!(f, "timer wheel allocation failed: {e}"),
        }
    }
}

impl core::error::Error for TimerWheelError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Alloc(e) => Some(e),
            Self::ZeroTick => None,
        }
    }
}

/// 64-bit ABA-safe handle identifying a scheduled timer in a [`TimerWheel`].
///
/// Encodes `(generation << 32) | index` in a `NonZeroU64` (`8` bytes; `Option<TimerToken>` is also
/// `8` bytes and [`rcore_alloc::Zeroable`]), suitable for `io_uring` `user_data` round-trips.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimerToken(NonZeroU64);

const _: () = {
    assert!(size_of::<TimerToken>() == 8);
    assert!(size_of::<Option<TimerToken>>() == 8);
};

impl fmt::Debug for TimerToken {
    #[allow(clippy::cast_possible_truncation)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw = self.0.get();
        f.debug_struct("TimerToken")
            .field("index", &(raw as u32))
            .field("generation", &((raw >> 32) as u32))
            .finish()
    }
}

impl TimerToken {
    /// Sentinel token guaranteed never to match any live timer in any [`TimerWheel`].
    ///
    /// Convenient for stack-initializing output buffers passed to [`TimerWheel::advance_to`]
    /// (e.g. `let mut expired = [TimerToken::DANGLING; 64];`).
    pub const DANGLING: Self =
        Self(NonZeroU64::MIN.saturating_add(((2u64 << 32) | (NONE_IDX as u64)) - 1));

    #[inline]
    const fn pack(index: u32, generation: u32) -> Option<Self> {
        if generation == 0 {
            return None;
        }
        match NonZeroU64::new(((generation as u64) << 32) | (index as u64)) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn unpack(self) -> (u32, u32) {
        let raw = self.0.get();
        (raw as u32, (raw >> 32) as u32)
    }

    #[must_use]
    #[inline]
    pub const fn to_u64(self) -> u64 {
        self.0.get()
    }

    #[must_use]
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        if (raw >> 32) == 0 {
            return None;
        }
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }
}

/// 24-byte `Zeroable` entry tuple: `(deadline_nanos, [prev, next_or_free, generation, packed_loc])`.
///
/// - `generation` is odd (`1, 3, 5, ...`) when occupied and even (`0` virgin, `2, 4, ...` freed)
///   when unoccupied. If `generation == u32::MAX` on removal, the slot is retired (`generation = 0`)
///   so ABA wraparound is impossible.
/// - `packed_loc` stores `((level as u32) << 8) | (slot as u32)`.
type RawEntry = (u64, [u32; 4]);
type RawHeads = [[u32; SLOTS_PER_LEVEL]; NUM_LEVELS];

/// Fixed-capacity 6-level hierarchical hashed timer wheel carved from an [`Arena`].
///
/// Provides `O(1)` schedule, `O(1)` ABA-safe cancel, `O(1)` empty time leaps via per-level
/// 64-bit occupancy bitmasks, exact nanosecond expiry (never fires early), and backpressure-safe
/// batch draining via [`TimerWheel::advance_to`].
pub struct TimerWheel<'a> {
    entries: &'a mut [RawEntry],
    /// Stores `head_idx + 1` (`0` means empty) so `Arena::alloc_zeroed` initializes in `O(1)`.
    heads: &'a mut RawHeads,
    occupied: [u64; NUM_LEVELS],
    overflow_head: u32,
    min_overflow_tick: u64,
    free_head: u32,
    initialized: u32,
    len: u32,
    capacity: u32,
    tick_nanos: u64,
    tick_div: FastDivU64,
    current_tick: u64,
    now: Instant,
}

impl fmt::Debug for TimerWheel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimerWheel")
            .field("len", &self.len)
            .field("capacity", &self.capacity)
            .field("tick_nanos", &self.tick_nanos)
            .field("now", &self.now)
            .finish()
    }
}

impl<'a> TimerWheel<'a> {
    /// Carves a `TimerWheel` with `capacity` timer slots and bucket granularity `tick` from `arena`.
    ///
    /// Leaves `arena` unmodified on failure. `tick` controls bucket width for hashing; timers
    /// still expire at their exact nanosecond `deadline` (never early).
    pub fn new_in(
        arena: &mut Arena<'a>,
        capacity: u32,
        tick: Duration,
        start: Instant,
    ) -> Result<Self, TimerWheelError> {
        let tick_nanos = tick.as_nanos();
        if tick_nanos == 0 {
            return Err(TimerWheelError::ZeroTick);
        }
        if capacity == NONE_IDX {
            return Err(TimerWheelError::Alloc(AllocError::LayoutOverflow));
        }

        let cap = capacity as usize;
        let entry_bytes = cap
            .checked_mul(size_of::<RawEntry>())
            .ok_or(AllocError::LayoutOverflow)?;
        let heads_bytes = size_of::<RawHeads>();

        arena.ensure_chunks_fit(&[
            (entry_bytes, Align::of::<RawEntry>()),
            (heads_bytes, Align::of::<RawHeads>()),
        ])?;

        let entries = arena.alloc_zeroed::<RawEntry>(cap)?;
        let heads_slice = arena.alloc_zeroed::<RawHeads>(1)?;
        let Some(heads) = heads_slice.first_mut() else {
            return Err(TimerWheelError::Alloc(AllocError::OutOfMemory));
        };

        let tick_div = FastDivU64::new(tick_nanos);

        Ok(Self {
            entries,
            heads,
            occupied: [0; NUM_LEVELS],
            overflow_head: NONE_IDX,
            min_overflow_tick: u64::MAX,
            free_head: NONE_IDX,
            initialized: 0,
            len: 0,
            capacity,
            tick_nanos,
            tick_div,
            current_tick: tick_div.div(start.as_nanos()),
            now: start,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> u32 {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> u32 {
        self.capacity - self.len
    }

    #[must_use]
    #[inline]
    pub const fn now(&self) -> Instant {
        self.now
    }

    #[must_use]
    #[inline]
    pub const fn tick(&self) -> Duration {
        Duration::from_nanos(self.tick_nanos)
    }

    #[must_use]
    #[inline]
    pub fn contains(&self, token: TimerToken) -> bool {
        let (idx, generation) = token.unpack();
        if (generation & 1) == 0 {
            return false;
        }
        self.entries
            .get(idx as usize)
            .is_some_and(|entry| entry.1[2] == generation)
    }

    #[must_use]
    #[inline]
    pub fn deadline_of(&self, token: TimerToken) -> Option<Instant> {
        let (idx, generation) = token.unpack();
        if (generation & 1) == 0 {
            return None;
        }
        let entry = self.entries.get(idx as usize)?;
        if entry.1[2] == generation {
            Some(Instant::from_nanos(entry.0))
        } else {
            None
        }
    }

    /// Schedules a timer to fire at `deadline` (or on the next [`TimerWheel::advance_to`] call if
    /// `deadline <= self.now()`). Returns `Err(CapError)` when at capacity.
    pub fn schedule(&mut self, deadline: Instant) -> Result<TimerToken, CapError> {
        if self.len >= self.capacity {
            return Err(CapError);
        }

        let (idx, generation) = if self.free_head == NONE_IDX {
            if self.initialized >= self.capacity {
                return Err(CapError);
            }
            let idx = self.initialized;
            self.initialized += 1;
            (idx, 1)
        } else {
            let idx = self.free_head;
            let Some(slot_ref) = self.entries.get(idx as usize) else {
                return Err(CapError);
            };
            self.free_head = slot_ref.1[1];
            (idx, slot_ref.1[2].wrapping_add(1))
        };

        let target_tick = self.tick_div.div(deadline.as_nanos());
        let (level, slot) = locate_bucket(self.current_tick, target_tick);
        let old_head = self.get_head(level, slot);
        let packed_loc = (u32::from(level) << 8) | u32::from(slot);

        let Some(entry_mut) = self.entries.get_mut(idx as usize) else {
            return Err(CapError);
        };
        *entry_mut = (
            deadline.as_nanos(),
            [NONE_IDX, old_head, generation, packed_loc],
        );

        if old_head != NONE_IDX
            && let Some(prev_head_entry) = self.entries.get_mut(old_head as usize)
        {
            prev_head_entry.1[0] = idx;
        }

        self.set_head(level, slot, idx);
        if level == OVERFLOW_LEVEL && target_tick < self.min_overflow_tick {
            self.min_overflow_tick = target_tick;
        }

        self.len += 1;
        TimerToken::pack(idx, generation).ok_or(CapError)
    }

    /// Schedules a timer relative to `self.now()` (saturating at `Instant::MAX` on overflow).
    #[inline]
    pub fn schedule_after(&mut self, delay: Duration) -> Result<TimerToken, CapError> {
        self.schedule(self.now.saturating_add(delay))
    }

    /// Cancels `token` in `O(1)` time. Returns `false` if already expired, cancelled, or stale.
    #[allow(clippy::cast_possible_truncation)]
    pub fn cancel(&mut self, token: TimerToken) -> bool {
        let (idx, generation) = token.unpack();
        if (generation & 1) == 0 {
            return false;
        }
        let Some(&(_, meta)) = self.entries.get(idx as usize) else {
            return false;
        };
        if meta[2] != generation {
            return false;
        }

        let prev = meta[0];
        let next = meta[1];
        let level = (meta[3] >> 8) as u8;
        let slot = (meta[3] & 0xff) as u8;

        if prev == NONE_IDX {
            self.set_head(level, slot, next);
        } else if let Some(prev_entry) = self.entries.get_mut(prev as usize) {
            prev_entry.1[1] = next;
        }

        if next != NONE_IDX
            && let Some(next_entry) = self.entries.get_mut(next as usize)
        {
            next_entry.1[0] = prev;
        }

        self.release_slot(idx, generation);
        self.len -= 1;
        true
    }

    /// Removes all scheduled timers in `O(len)` time while preserving `self.now()` and ABA safety.
    #[allow(clippy::cast_possible_truncation)]
    pub fn clear(&mut self) {
        if self.len == 0 {
            return;
        }

        for level in 0..NUM_LEVELS {
            let Some(&mask_init) = self.occupied.get(level) else {
                continue;
            };
            let mut mask = mask_init;
            while mask != 0 {
                let slot = mask.trailing_zeros() as usize;
                mask &= mask - 1;

                let mut cur = if let Some(lvl_heads) = self.heads.get_mut(level)
                    && let Some(cell) = lvl_heads.get_mut(slot)
                {
                    let raw = *cell;
                    *cell = 0;
                    if raw == 0 { NONE_IDX } else { raw - 1 }
                } else {
                    NONE_IDX
                };

                while cur != NONE_IDX {
                    let Some(&(_, meta)) = self.entries.get(cur as usize) else {
                        break;
                    };
                    let next = meta[1];
                    self.release_slot(cur, meta[2]);
                    cur = next;
                }
            }
        }

        self.occupied = [0; NUM_LEVELS];

        let mut cur = self.overflow_head;
        self.overflow_head = NONE_IDX;
        self.min_overflow_tick = u64::MAX;
        while cur != NONE_IDX {
            let Some(&(_, meta)) = self.entries.get(cur as usize) else {
                break;
            };
            let next = meta[1];
            self.release_slot(cur, meta[2]);
            cur = next;
        }

        self.len = 0;
    }

    /// Returns the exact earliest scheduled deadline across all live timers, or `None` if empty.
    #[must_use]
    pub fn next_expiry(&self) -> Option<Instant> {
        if self.is_empty() {
            return None;
        }

        let mut cursor = self.earliest_bucket_head();
        let mut best: Option<u64> = None;

        while cursor != NONE_IDX {
            let Some(&(deadline_ns, meta)) = self.entries.get(cursor as usize) else {
                break;
            };
            best = Some(match best {
                Some(cur) if cur <= deadline_ns => cur,
                _ => deadline_ns,
            });
            cursor = meta[1];
        }

        best.map(Instant::from_nanos)
    }

    /// Advances the wheel toward `now`, writing expired [`TimerToken`]s into `out_expired` and
    /// returning the count written.
    ///
    /// If `out_expired` fills before all timers with `deadline <= now` have been drained, this
    /// method returns `out_expired.len()` and leaves remaining expired timers queued for the next
    /// `advance_to(now, ...)` call without advancing `self.now()` past undrained non-overdue
    /// timers. Moving `now` backward relative to `self.now()` is a no-op.
    pub fn advance_to(&mut self, now: Instant, out_expired: &mut [TimerToken]) -> usize {
        if now < self.now {
            return 0;
        }

        let target_tick = self.tick_div.div(now.as_nanos());

        if self.is_empty() {
            self.now = now;
            self.current_tick = target_tick;
            return 0;
        }

        let mut emitted = 0usize;

        loop {
            // 1. Drain any occupied level-0 slot with `slot_tick <= target_tick`.
            if let Some(slot) = self.earliest_level0_slot_le(target_tick) {
                let slot_tick = slot_base_tick(self.current_tick, 0, slot);
                self.current_tick = slot_tick;

                if slot_tick < target_tick {
                    if emitted == out_expired.len() {
                        self.advance_now_floor(slot_tick);
                        return emitted;
                    }
                    // Every node in this bucket has `deadline < (slot_tick + 1) * tick <= now`.
                    let Some(rem) = out_expired.get_mut(emitted..) else {
                        self.advance_now_floor(slot_tick);
                        return emitted;
                    };
                    let (n, finished_bucket) = self.drain_level0_slot_all(slot, rem);
                    emitted += n;
                    if !finished_bucket {
                        self.advance_now_floor(slot_tick);
                        return emitted;
                    }
                    continue;
                }

                // `slot_tick == target_tick`: expire only nodes with `deadline <= now`.
                let rem = out_expired.get_mut(emitted..).unwrap_or(&mut []);
                let (n, finished_bucket) = self.drain_level0_slot_le(slot, now.as_nanos(), rem);
                emitted += n;
                if !finished_bucket {
                    self.advance_now_floor(slot_tick);
                    return emitted;
                }
                self.now = now;
                return emitted;
            }

            // 2. Cascade the lowest higher-level occupied slot whose base tick is `<= target_tick`.
            if let Some((level, slot, base_tick)) = self.earliest_higher_slot_le(target_tick) {
                self.current_tick = base_tick;
                self.cascade_slot(level, slot);
                continue;
            }

            // 3. Cascade overflow list into the earliest overflow epoch `<= target_epoch`.
            if self.overflow_head != NONE_IDX {
                let cur_epoch = self.current_tick >> WHEEL_BITS;
                let target_epoch = target_tick >> WHEEL_BITS;
                if target_epoch > cur_epoch {
                    let min_ovf_epoch = (self.min_overflow_tick >> WHEEL_BITS).max(cur_epoch + 1);
                    if min_ovf_epoch <= target_epoch {
                        self.current_tick = min_ovf_epoch << WHEEL_BITS;
                        self.cascade_overflow();
                        continue;
                    }
                }
            }

            // 4. No remaining timers have `deadline <= now`.
            self.current_tick = target_tick;
            self.now = now;
            break;
        }

        emitted
    }

    #[inline]
    fn release_slot(&mut self, idx: u32, cur_gen: u32) {
        let Some(entry_mut) = self.entries.get_mut(idx as usize) else {
            return;
        };
        if cur_gen == u32::MAX {
            // Retire slot permanently after 2^31 cycles so generation never wraps.
            entry_mut.1[2] = 0;
        } else {
            entry_mut.1[1] = self.free_head;
            entry_mut.1[2] = cur_gen.wrapping_add(1);
            self.free_head = idx;
        }
    }

    #[inline]
    fn advance_now_floor(&mut self, slot_tick: u64) {
        let floor_now = Instant::from_nanos(slot_tick.saturating_mul(self.tick_nanos));
        if floor_now > self.now {
            self.now = floor_now;
        }
    }

    #[inline]
    fn get_head(&self, level: u8, slot: u8) -> u32 {
        if level == OVERFLOW_LEVEL {
            self.overflow_head
        } else if let Some(lvl_heads) = self.heads.get(usize::from(level))
            && let Some(&raw) = lvl_heads.get(usize::from(slot))
        {
            if raw == 0 { NONE_IDX } else { raw - 1 }
        } else {
            NONE_IDX
        }
    }

    #[inline]
    fn set_head(&mut self, level: u8, slot: u8, head: u32) {
        if level == OVERFLOW_LEVEL {
            self.overflow_head = head;
            if head == NONE_IDX {
                self.min_overflow_tick = u64::MAX;
            }
        } else {
            let lvl = usize::from(level);
            let slot_idx = usize::from(slot);
            if let Some(lvl_heads) = self.heads.get_mut(lvl)
                && let Some(cell) = lvl_heads.get_mut(slot_idx)
            {
                *cell = if head == NONE_IDX { 0 } else { head + 1 };
            }
            if let Some(mask) = self.occupied.get_mut(lvl) {
                let bit = 1u64 << slot_idx;
                if head == NONE_IDX {
                    *mask &= !bit;
                } else {
                    *mask |= bit;
                }
            }
        }
    }

    #[inline]
    fn link_existing_into_bucket(&mut self, idx: u32, level: u8, slot: u8, target_tick: u64) {
        let old_head = self.get_head(level, slot);
        let packed_loc = (u32::from(level) << 8) | u32::from(slot);

        if let Some(entry) = self.entries.get_mut(idx as usize) {
            entry.1[0] = NONE_IDX;
            entry.1[1] = old_head;
            entry.1[3] = packed_loc;
        }

        if old_head != NONE_IDX
            && let Some(prev_head) = self.entries.get_mut(old_head as usize)
        {
            prev_head.1[0] = idx;
        }

        self.set_head(level, slot, idx);
        if level == OVERFLOW_LEVEL && target_tick < self.min_overflow_tick {
            self.min_overflow_tick = target_tick;
        }
    }

    fn earliest_bucket_head(&self) -> u32 {
        for (level, &mask) in self.occupied.iter().enumerate() {
            if mask != 0 {
                let slot = mask.trailing_zeros() as usize;
                if let Some(lvl_heads) = self.heads.get(level)
                    && let Some(&raw) = lvl_heads.get(slot)
                {
                    return if raw == 0 { NONE_IDX } else { raw - 1 };
                }
            }
        }
        self.overflow_head
    }

    #[inline]
    const fn earliest_level0_slot_le(&self, target_tick: u64) -> Option<usize> {
        let mask = self.occupied[0];
        if mask == 0 {
            return None;
        }
        let slot = mask.trailing_zeros() as usize;
        let tick = slot_base_tick(self.current_tick, 0, slot);
        if tick <= target_tick {
            Some(slot)
        } else {
            None
        }
    }

    #[inline]
    fn earliest_higher_slot_le(&self, target_tick: u64) -> Option<(usize, usize, u64)> {
        let mut level = 1usize;
        while level < NUM_LEVELS {
            let mask = self.occupied.get(level).copied().unwrap_or(0);
            if mask != 0 {
                let slot = mask.trailing_zeros() as usize;
                let base_tick = slot_base_tick(self.current_tick, level, slot);
                if base_tick <= target_tick {
                    return Some((level, slot, base_tick));
                }
                return None;
            }
            level += 1;
        }
        None
    }

    /// Drains as many nodes from level-0 `slot` as fit in `out`, updating bucket head once.
    /// Returns `(emitted, finished_bucket)`.
    #[allow(clippy::cast_possible_truncation)]
    fn drain_level0_slot_all(&mut self, slot: usize, out: &mut [TimerToken]) -> (usize, bool) {
        let slot_u8 = slot as u8;
        let mut cur = self.get_head(0, slot_u8);
        let mut emitted = 0usize;

        while cur != NONE_IDX && emitted < out.len() {
            let Some(&(_, meta)) = self.entries.get(cur as usize) else {
                cur = NONE_IDX;
                break;
            };
            let next = meta[1];
            let generation = meta[2];

            if let Some(tok) = TimerToken::pack(cur, generation)
                && let Some(dst) = out.get_mut(emitted)
            {
                *dst = tok;
                emitted += 1;
            }

            self.release_slot(cur, generation);
            self.len -= 1;
            cur = next;
        }

        if cur != NONE_IDX
            && let Some(new_head) = self.entries.get_mut(cur as usize)
        {
            new_head.1[0] = NONE_IDX;
        }
        self.set_head(0, slot_u8, cur);

        (emitted, cur == NONE_IDX)
    }

    /// Drains nodes in level-0 `slot` with `deadline_nanos <= now_nanos`.
    /// Returns `(emitted, finished_all_expired_in_bucket)`.
    #[allow(clippy::cast_possible_truncation)]
    fn drain_level0_slot_le(
        &mut self,
        slot: usize,
        now_nanos: u64,
        out: &mut [TimerToken],
    ) -> (usize, bool) {
        let slot_u8 = slot as u8;
        let mut cur = self.get_head(0, slot_u8);
        let mut emitted = 0usize;

        while cur != NONE_IDX {
            let Some(&(deadline_ns, meta)) = self.entries.get(cur as usize) else {
                break;
            };
            let prev = meta[0];
            let next = meta[1];
            let generation = meta[2];

            if deadline_ns <= now_nanos {
                if emitted == out.len() {
                    return (emitted, false);
                }

                if prev == NONE_IDX {
                    self.set_head(0, slot_u8, next);
                } else if let Some(prev_entry) = self.entries.get_mut(prev as usize) {
                    prev_entry.1[1] = next;
                }

                if next != NONE_IDX
                    && let Some(next_entry) = self.entries.get_mut(next as usize)
                {
                    next_entry.1[0] = prev;
                }

                if let Some(tok) = TimerToken::pack(cur, generation)
                    && let Some(dst) = out.get_mut(emitted)
                {
                    *dst = tok;
                    emitted += 1;
                }

                self.release_slot(cur, generation);
                self.len -= 1;
            }

            cur = next;
        }

        (emitted, true)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn cascade_slot(&mut self, level: usize, slot: usize) {
        let level_u8 = level as u8;
        let slot_u8 = slot as u8;
        let head = self.get_head(level_u8, slot_u8);
        self.set_head(level_u8, slot_u8, NONE_IDX);
        self.reinsert_chain(head);
    }

    fn cascade_overflow(&mut self) {
        let head = self.overflow_head;
        self.overflow_head = NONE_IDX;
        self.min_overflow_tick = u64::MAX;
        self.reinsert_chain(head);
    }

    fn reinsert_chain(&mut self, mut cursor: u32) {
        while cursor != NONE_IDX {
            let Some(&(deadline_ns, meta)) = self.entries.get(cursor as usize) else {
                break;
            };
            let next = meta[1];

            let target_tick = self.tick_div.div(deadline_ns);
            let (new_level, new_slot) = locate_bucket(self.current_tick, target_tick);
            self.link_existing_into_bucket(cursor, new_level, new_slot, target_tick);
            cursor = next;
        }
    }
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn locate_bucket(current_tick: u64, target_tick: u64) -> (u8, u8) {
    if target_tick <= current_tick {
        return (0, (current_tick & 63) as u8);
    }

    let xor = target_tick ^ current_tick;
    let msb = xor.ilog2();
    let level = (msb / 6) as usize;

    if level < NUM_LEVELS {
        let slot = ((target_tick >> (level * 6)) & 63) as u8;
        (level as u8, slot)
    } else {
        (OVERFLOW_LEVEL, 0)
    }
}

#[inline]
const fn slot_base_tick(current_tick: u64, level: usize, slot: usize) -> u64 {
    let shift = level * 6;
    let high_shift = (level + 1) * 6;
    let high_mask = !((1u64 << high_shift) - 1);
    (current_tick & high_mask) | ((slot as u64) << shift)
}
