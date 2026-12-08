use core::fmt;
use core::num::NonZeroU64;

use carbyne_alloc::{Align, AllocError, Arena};
use carbyne_collections::CapError;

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
/// `8` bytes and [`carbyne_alloc::Zeroable`]), suitable for `io_uring` `user_data` round-trips.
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

/// Entry storing deadline, intrusive doubly-linked list links, ABA generation, bucket location,
/// and inline payload `T` in a single cache-local struct (`24` bytes when `T = ()`).
///
/// - `generation` is odd (`1, 3, 5, ...`) when occupied and even (`0` virgin, `2, 4, ...` freed)
///   when unoccupied. If `generation == u32::MAX` on removal, the slot is retired (`generation = 0`)
///   so ABA wraparound is impossible.
/// - `packed_loc` stores `((level as u32) << 8) | (slot as u32)`.
#[derive(Clone, Copy)]
struct WheelEntry<T> {
    deadline_ns: u64,
    prev: u32,
    next: u32,
    generation: u32,
    packed_loc: u32,
    payload: T,
}

const _: () = assert!(size_of::<WheelEntry<()>>() == 24);

type RawHeads = [[u32; SLOTS_PER_LEVEL]; NUM_LEVELS];

/// Fixed-capacity 6-level hierarchical hashed timer wheel carved from an [`Arena`].
///
/// Generic over an optional `Copy` payload `T` (default `()` with zero extra arena overhead).
/// Provides `O(1)` FIFO schedule, `O(1)` ABA-safe cancel, `O(1)` empty time leaps via per-level
/// 64-bit occupancy bitmasks, exact nanosecond expiry (never fires early), backpressure-safe
/// batch draining via [`TimerWheel::advance_to`], and single-event popping via
/// [`TimerWheel::pop_next`] / [`TimerWheel::pop_up_to`].
pub struct TimerWheel<'a, T = ()> {
    entries: &'a mut [WheelEntry<T>],

    /// Stores `head_idx + 1` (`0` means empty) so `Arena::alloc_zeroed` initializes in `O(1)`.
    heads: &'a mut RawHeads,

    /// Stores `tail_idx + 1` (`0` means empty) for FIFO insertion & cascade order.
    tails: &'a mut RawHeads,

    occupied: [u64; NUM_LEVELS],
    overflow_head: u32,
    overflow_tail: u32,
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

impl<T> fmt::Debug for TimerWheel<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimerWheel")
            .field("len", &self.len)
            .field("capacity", &self.capacity)
            .field("tick_nanos", &self.tick_nanos)
            .field("now", &self.now)
            .finish()
    }
}

impl<'a> TimerWheel<'a, ()> {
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
        Self::new_with_payload_in(arena, capacity, tick, start, ())
    }

    /// Schedules a timer to fire at `deadline` (or on the next [`TimerWheel::advance_to`] call if
    /// `deadline <= self.now()`). Returns `Err(CapError)` when at capacity.
    #[inline]
    pub fn schedule(&mut self, deadline: Instant) -> Result<TimerToken, CapError> {
        self.schedule_with(deadline, ())
    }

    /// Schedules a timer relative to `self.now()` (saturating at `Instant::MAX` on overflow).
    #[inline]
    pub fn schedule_after(&mut self, delay: Duration) -> Result<TimerToken, CapError> {
        self.schedule_with(self.now.saturating_add(delay), ())
    }
}

impl<'a, T: Copy> TimerWheel<'a, T> {
    /// Carves a payload-carrying `TimerWheel` with `capacity` slots from `arena`.
    ///
    /// Leaves `arena` unmodified on failure. When `T = ()`, `payloads` consumes zero arena bytes.
    pub fn new_with_payload_in(
        arena: &mut Arena<'a>,
        capacity: u32,
        tick: Duration,
        start: Instant,
        sentinel: T,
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
            .checked_mul(size_of::<WheelEntry<T>>())
            .ok_or(AllocError::LayoutOverflow)?;
        let heads_bytes = size_of::<RawHeads>();

        arena.ensure_chunks_fit(&[
            (entry_bytes, Align::of::<WheelEntry<T>>()),
            (heads_bytes, Align::of::<RawHeads>()),
            (heads_bytes, Align::of::<RawHeads>()),
        ])?;

        let entries = arena.alloc_copied::<WheelEntry<T>>(
            cap,
            WheelEntry {
                deadline_ns: 0,
                prev: NONE_IDX,
                next: NONE_IDX,
                generation: 0,
                packed_loc: 0,
                payload: sentinel,
            },
        )?;

        let heads_slice = arena.alloc_zeroed::<RawHeads>(1)?;
        let Some(heads) = heads_slice.first_mut() else {
            return Err(TimerWheelError::Alloc(AllocError::OutOfMemory));
        };

        let tails_slice = arena.alloc_zeroed::<RawHeads>(1)?;
        let Some(tails) = tails_slice.first_mut() else {
            return Err(TimerWheelError::Alloc(AllocError::OutOfMemory));
        };

        let tick_div = FastDivU64::new(tick_nanos);
        let current_tick = if tick_nanos == 1 {
            start.as_nanos()
        } else {
            tick_div.div(start.as_nanos())
        };

        Ok(Self {
            entries,
            heads,
            tails,
            occupied: [0; NUM_LEVELS],
            overflow_head: NONE_IDX,
            overflow_tail: NONE_IDX,
            min_overflow_tick: u64::MAX,
            free_head: NONE_IDX,
            initialized: 0,
            len: 0,
            capacity,
            tick_nanos,
            tick_div,
            current_tick,
            now: start,
        })
    }

    #[inline]
    const fn to_tick(&self, nanos: u64) -> u64 {
        if self.tick_nanos == 1 {
            nanos
        } else {
            self.tick_div.div(nanos)
        }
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
            .is_some_and(|entry| entry.generation == generation)
    }

    #[must_use]
    #[inline]
    pub fn deadline_of(&self, token: TimerToken) -> Option<Instant> {
        let (idx, generation) = token.unpack();
        if (generation & 1) == 0 {
            return None;
        }

        let entry = self.entries.get(idx as usize)?;
        if entry.generation == generation {
            Some(Instant::from_nanos(entry.deadline_ns))
        } else {
            None
        }
    }

    /// Schedules `payload` to fire at `deadline` in FIFO order within its bucket.
    /// Returns `Err(CapError)` when at capacity.
    #[inline]
    pub fn schedule_with(&mut self, deadline: Instant, payload: T) -> Result<TimerToken, CapError> {
        if self.len >= self.capacity {
            return Err(CapError);
        }

        let (idx, generation) = if self.free_head == NONE_IDX {
            if self.initialized >= self.capacity {
                return Err(CapError);
            }

            let idx = self.initialized;
            self.initialized = idx.wrapping_add(1);
            (idx, 1)
        } else {
            let idx = self.free_head;
            let Some(slot_ref) = self.entries.get(idx as usize) else {
                return Err(CapError);
            };

            self.free_head = slot_ref.next;
            (idx, slot_ref.generation.wrapping_add(1))
        };

        let target_tick = self.to_tick(deadline.as_nanos());
        let (level, slot) = locate_bucket(self.current_tick, target_tick);
        let packed_loc = (u32::from(level) << 8) | u32::from(slot);

        let Some(entry_mut) = self.entries.get_mut(idx as usize) else {
            return Err(CapError);
        };

        *entry_mut = WheelEntry {
            deadline_ns: deadline.as_nanos(),
            prev: NONE_IDX,
            next: NONE_IDX,
            generation,
            packed_loc,
            payload,
        };

        self.link_tail(idx, level, slot, target_tick);
        self.len = self.len.wrapping_add(1);
        TimerToken::pack(idx, generation).ok_or(CapError)
    }

    /// Cancels `token` in `O(1)` time. Returns `false` if already expired, cancelled, or stale.
    #[inline]
    pub fn cancel(&mut self, token: TimerToken) -> bool {
        self.cancel_take(token).is_some()
    }

    /// Cancels `token` in `O(1)` time, returning its `(deadline, payload)` if still queued.
    #[allow(clippy::cast_possible_truncation)]
    pub fn cancel_take(&mut self, token: TimerToken) -> Option<(Instant, T)> {
        let (idx, generation) = token.unpack();
        if (generation & 1) == 0 {
            return None;
        }

        let entry = *self.entries.get(idx as usize)?;
        if entry.generation != generation {
            return None;
        }

        let level = (entry.packed_loc >> 8) as u8;
        let slot = (entry.packed_loc & 0xff) as u8;

        self.unlink_node(entry.prev, entry.next, level, slot);
        self.release_slot(idx, generation);
        self.len -= 1;
        Some((Instant::from_nanos(entry.deadline_ns), entry.payload))
    }

    /// Cancels all live entries matching `pred`, returning the number of removed entries.
    #[allow(clippy::cast_possible_truncation)]
    pub fn cancel_matching<F>(&mut self, mut pred: F) -> usize
    where
        F: FnMut(Instant, &T) -> bool,
    {
        if self.len == 0 {
            return 0;
        }

        let high = self.initialized as usize;
        let mut removed = 0usize;
        for idx in 0..high {
            let hit = self.entries.get(idx).and_then(|e| {
                if (e.generation & 1) != 0 && pred(Instant::from_nanos(e.deadline_ns), &e.payload) {
                    TimerToken::pack(idx as u32, e.generation)
                } else {
                    None
                }
            });

            if let Some(tok) = hit
                && self.cancel_take(tok).is_some()
            {
                removed = removed.wrapping_add(1);
            }
        }

        removed
    }

    /// Pops the earliest scheduled `(deadline, payload)` entry in `O(1)` amortized time,
    /// advancing `self.now()` monotonically to `deadline` (leaves `self.now()` unchanged if empty).
    #[inline]
    pub fn pop_next(&mut self) -> Option<(Instant, T)> {
        if self.is_empty() {
            return None;
        }

        loop {
            let occ0 = self.occupied[0];
            if occ0 != 0 {
                let slot = occ0.trailing_zeros() as usize;
                let slot_tick = (self.current_tick & !63) | (slot as u64);
                self.current_tick = slot_tick;

                if let Some((dl, payload)) = self.pop_level0_slot_head(slot) {
                    if dl > self.now {
                        self.now = dl;
                    }

                    return Some((dl, payload));
                }

                continue;
            }

            if let Some((level, slot, base_tick)) = self.earliest_higher_slot() {
                self.current_tick = base_tick;
                self.cascade_slot(level, slot);
                continue;
            }

            if self.overflow_head != NONE_IDX {
                let cur_epoch = self.current_tick >> WHEEL_BITS;
                let min_ovf_epoch = (self.min_overflow_tick >> WHEEL_BITS).max(cur_epoch + 1);
                self.current_tick = min_ovf_epoch << WHEEL_BITS;
                self.cascade_overflow();
                continue;
            }

            return None;
        }
    }

    /// Pops the earliest scheduled `(deadline, payload)` entry with `deadline <= limit`.
    ///
    /// If no entry has `deadline <= limit`, monotonically advances `self.now()` to
    /// `max(self.now(), limit)` and returns `None`.
    #[inline]
    pub fn pop_up_to(&mut self, limit: Instant) -> Option<(Instant, T)> {
        if limit < self.now {
            return None;
        }

        let limit_tick = self.to_tick(limit.as_nanos());
        if self.is_empty() {
            self.now = limit;
            self.current_tick = limit_tick;
            return None;
        }

        loop {
            if let Some(slot) = self.earliest_level0_slot_le(limit_tick) {
                let slot_tick = slot_base_tick(self.current_tick, 0, slot);
                self.current_tick = slot_tick;

                if self.tick_nanos == 1 || slot_tick < limit_tick {
                    if let Some((dl, payload)) = self.pop_level0_slot_head(slot) {
                        if dl > self.now {
                            self.now = dl;
                        }

                        return Some((dl, payload));
                    }

                    continue;
                }

                // `tick_nanos > 1` and `slot_tick == limit_tick`: pop earliest item with `dl <= limit`.
                if let Some((dl, payload)) = self.pop_level0_slot_le(slot, limit.as_nanos()) {
                    if dl > self.now {
                        self.now = dl;
                    }

                    return Some((dl, payload));
                }

                self.now = limit;
                return None;
            }

            if let Some((level, slot, base_tick)) = self.earliest_higher_slot_le(limit_tick) {
                self.current_tick = base_tick;
                self.cascade_slot(level, slot);
                continue;
            }

            if self.overflow_head != NONE_IDX {
                let cur_epoch = self.current_tick >> WHEEL_BITS;
                let limit_epoch = limit_tick >> WHEEL_BITS;
                if limit_epoch > cur_epoch {
                    let min_ovf_epoch = (self.min_overflow_tick >> WHEEL_BITS).max(cur_epoch + 1);
                    if min_ovf_epoch <= limit_epoch {
                        self.current_tick = min_ovf_epoch << WHEEL_BITS;
                        self.cascade_overflow();
                        continue;
                    }
                }
            }

            self.current_tick = limit_tick;
            self.now = limit;
            return None;
        }
    }

    /// Peeks at the FIFO head payload scheduled at the exact current `self.now()` tick without popping.
    #[must_use]
    #[inline]
    pub fn peek_at_now(&self) -> Option<&T> {
        if self.is_empty() {
            return None;
        }

        let occ0 = self.occupied[0];
        if occ0 == 0 {
            return None;
        }

        let slot0 = occ0.trailing_zeros() as usize;
        if slot_base_tick(self.current_tick, 0, slot0) != self.current_tick {
            return None;
        }

        let raw = self.heads.first()?.get(slot0).copied()?;
        if raw == 0 {
            return None;
        }

        let head = (raw - 1) as usize;
        let entry = self.entries.get(head)?;
        if entry.deadline_ns <= self.now.as_nanos() {
            Some(&entry.payload)
        } else {
            None
        }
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

                if let Some(lvl_tails) = self.tails.get_mut(level)
                    && let Some(cell) = lvl_tails.get_mut(slot)
                {
                    *cell = 0;
                }

                while cur != NONE_IDX {
                    let Some(entry) = self.entries.get(cur as usize) else {
                        break;
                    };

                    let next = entry.next;
                    let generation = entry.generation;
                    self.release_slot(cur, generation);
                    cur = next;
                }
            }
        }

        self.occupied = [0; NUM_LEVELS];

        let mut cur = self.overflow_head;
        self.overflow_head = NONE_IDX;
        self.overflow_tail = NONE_IDX;
        self.min_overflow_tick = u64::MAX;

        while cur != NONE_IDX {
            let Some(entry) = self.entries.get(cur as usize) else {
                break;
            };

            let next = entry.next;
            let generation = entry.generation;
            self.release_slot(cur, generation);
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
            let Some(entry) = self.entries.get(cursor as usize) else {
                break;
            };

            best = Some(match best {
                Some(cur) if cur <= entry.deadline_ns => cur,
                _ => entry.deadline_ns,
            });

            cursor = entry.next;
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

        let target_tick = self.to_tick(now.as_nanos());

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
            entry_mut.generation = 0;
        } else {
            entry_mut.next = self.free_head;
            entry_mut.generation = cur_gen.wrapping_add(1);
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
    fn set_tail(&mut self, level: u8, slot: u8, tail: u32) {
        if level == OVERFLOW_LEVEL {
            self.overflow_tail = tail;
        } else {
            let lvl = usize::from(level);
            let slot_idx = usize::from(slot);
            if let Some(lvl_tails) = self.tails.get_mut(lvl)
                && let Some(cell) = lvl_tails.get_mut(slot_idx)
            {
                *cell = if tail == NONE_IDX { 0 } else { tail + 1 };
            }
        }
    }

    #[inline]
    fn unlink_node(&mut self, prev: u32, next: u32, level: u8, slot: u8) {
        if prev == NONE_IDX {
            self.set_head(level, slot, next);
        } else if let Some(prev_entry) = self.entries.get_mut(prev as usize) {
            prev_entry.next = next;
        }

        if next == NONE_IDX {
            self.set_tail(level, slot, prev);
        } else if let Some(next_entry) = self.entries.get_mut(next as usize) {
            next_entry.prev = prev;
        }
    }

    #[inline]
    fn link_tail(&mut self, idx: u32, level: u8, slot: u8, target_tick: u64) {
        let packed_loc = (u32::from(level) << 8) | u32::from(slot);
        let idx_plus1 = idx.wrapping_add(1);
        if level < OVERFLOW_LEVEL {
            let lvl = usize::from(level);
            let slot_idx = usize::from(slot);
            let old_tail_raw = self
                .tails
                .get_mut(lvl)
                .and_then(|row| row.get_mut(slot_idx))
                .map_or(0, |t| {
                    let prev = *t;
                    *t = idx_plus1;
                    prev
                });

            let old_tail = if old_tail_raw == 0 {
                NONE_IDX
            } else {
                old_tail_raw.wrapping_sub(1)
            };

            if let Some(entry) = self.entries.get_mut(idx as usize) {
                entry.prev = old_tail;
                entry.next = NONE_IDX;
                entry.packed_loc = packed_loc;
            }

            if old_tail == NONE_IDX {
                if let Some(h) = self
                    .heads
                    .get_mut(lvl)
                    .and_then(|row| row.get_mut(slot_idx))
                {
                    *h = idx_plus1;
                }

                if let Some(mask) = self.occupied.get_mut(lvl) {
                    *mask |= 1u64 << slot_idx;
                }
            } else if let Some(prev_tail) = self.entries.get_mut(old_tail as usize) {
                prev_tail.next = idx;
            }

            return;
        }

        let old_tail = self.overflow_tail;
        if let Some(entry) = self.entries.get_mut(idx as usize) {
            entry.prev = old_tail;
            entry.next = NONE_IDX;
            entry.packed_loc = packed_loc;
        }

        if old_tail == NONE_IDX {
            self.overflow_head = idx;
        } else if let Some(prev_tail) = self.entries.get_mut(old_tail as usize) {
            prev_tail.next = idx;
        }

        self.overflow_tail = idx;
        if target_tick < self.min_overflow_tick {
            self.min_overflow_tick = target_tick;
        }
    }

    #[inline]
    fn pop_level0_slot_head(&mut self, slot: usize) -> Option<(Instant, T)> {
        let raw = self.heads[0].get(slot).copied().unwrap_or(0);
        if raw == 0 {
            self.occupied[0] &= !(1u64 << slot);
            return None;
        }

        let head = raw.wrapping_sub(1);
        let entry = *self.entries.get(head as usize)?;
        let next = entry.next;

        if let Some(h_cell) = self.heads[0].get_mut(slot) {
            *h_cell = if next == NONE_IDX {
                0
            } else {
                next.wrapping_add(1)
            };
        }

        if next == NONE_IDX {
            if let Some(t_cell) = self.tails[0].get_mut(slot) {
                *t_cell = 0;
            }

            self.occupied[0] &= !(1u64 << slot);
        } else if let Some(next_entry) = self.entries.get_mut(next as usize) {
            next_entry.prev = NONE_IDX;
        }

        self.release_slot(head, entry.generation);
        self.len = self.len.wrapping_sub(1);
        Some((Instant::from_nanos(entry.deadline_ns), entry.payload))
    }

    #[allow(clippy::cast_possible_truncation)]
    fn pop_level0_slot_le(&mut self, slot: usize, limit_ns: u64) -> Option<(Instant, T)> {
        let slot_u8 = slot as u8;
        let mut cur = self.get_head(0, slot_u8);
        let mut best_idx = NONE_IDX;
        let mut best_ns = u64::MAX;

        while cur != NONE_IDX {
            let Some(entry) = self.entries.get(cur as usize) else {
                break;
            };

            if entry.deadline_ns <= limit_ns && entry.deadline_ns < best_ns {
                best_ns = entry.deadline_ns;
                best_idx = cur;
            }

            cur = entry.next;
        }

        if best_idx == NONE_IDX {
            return None;
        }

        let entry = *self.entries.get(best_idx as usize)?;
        self.unlink_node(entry.prev, entry.next, 0, slot_u8);
        self.release_slot(best_idx, entry.generation);
        self.len -= 1;
        Some((Instant::from_nanos(entry.deadline_ns), entry.payload))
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
    fn earliest_higher_slot(&self) -> Option<(usize, usize, u64)> {
        let mut level = 1usize;
        while level < NUM_LEVELS {
            let mask = self.occupied.get(level).copied().unwrap_or(0);
            if mask != 0 {
                let slot = mask.trailing_zeros() as usize;
                let base_tick = slot_base_tick(self.current_tick, level, slot);
                return Some((level, slot, base_tick));
            }

            level += 1;
        }

        None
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
            let Some(entry) = self.entries.get(cur as usize) else {
                cur = NONE_IDX;
                break;
            };

            let next = entry.next;
            let generation = entry.generation;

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

        if cur == NONE_IDX {
            self.set_tail(0, slot_u8, NONE_IDX);
        } else if let Some(new_head) = self.entries.get_mut(cur as usize) {
            new_head.prev = NONE_IDX;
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
            let Some(entry) = self.entries.get(cur as usize) else {
                break;
            };

            let deadline_ns = entry.deadline_ns;
            let prev = entry.prev;
            let next = entry.next;
            let generation = entry.generation;

            if deadline_ns <= now_nanos {
                if emitted == out.len() {
                    return (emitted, false);
                }

                self.unlink_node(prev, next, 0, slot_u8);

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

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn cascade_slot(&mut self, level: usize, slot: usize) {
        let level_u8 = level as u8;
        let slot_u8 = slot as u8;
        let head = self.get_head(level_u8, slot_u8);
        self.set_head(level_u8, slot_u8, NONE_IDX);
        self.set_tail(level_u8, slot_u8, NONE_IDX);
        self.reinsert_chain(head);
    }

    fn cascade_overflow(&mut self) {
        let head = self.overflow_head;
        self.overflow_head = NONE_IDX;
        self.overflow_tail = NONE_IDX;
        self.min_overflow_tick = u64::MAX;
        self.reinsert_chain(head);
    }

    #[inline]
    fn reinsert_chain(&mut self, mut cursor: u32) {
        let unit_tick = self.tick_nanos == 1;
        let cur_tick = self.current_tick;
        while cursor != NONE_IDX {
            let Some(entry) = self.entries.get(cursor as usize) else {
                break;
            };

            let deadline_ns = entry.deadline_ns;
            let next = entry.next;

            let target_tick = if unit_tick {
                deadline_ns
            } else {
                self.tick_div.div(deadline_ns)
            };

            let (new_level, new_slot) = locate_bucket(cur_tick, target_tick);
            self.link_tail(cursor, new_level, new_slot, target_tick);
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
    if xor < 64 {
        return (0, (target_tick & 63) as u8);
    }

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
#[allow(clippy::cast_possible_truncation)]
const fn slot_base_tick(current_tick: u64, level: usize, slot: usize) -> u64 {
    let shift = (level * 6) as u32;
    let high_shift = shift + 6;
    let high_mask = !(1u64.wrapping_shl(high_shift).wrapping_sub(1));
    (current_tick & high_mask) | ((slot as u64).wrapping_shl(shift))
}
