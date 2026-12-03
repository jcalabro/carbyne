use core::fmt;

use crate::alloc::{Align, AllocError, Arena};
use crate::collections::{CapError, SlotKey, SlotMap};

use super::{Duration, Instant};

const NUM_LEVELS: usize = 6;
const SLOTS_PER_LEVEL: usize = 64;
const TOTAL_SLOTS: usize = NUM_LEVELS * SLOTS_PER_LEVEL;
const OVERFLOW_LEVEL: u8 = 6;
const WHEEL_BITS: u32 = 36; // 6 levels * 6 bits/level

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

/// 64-bit ABA-safe handle identifying a scheduled timer in a [`TimerWheel`].
///
/// Matches [`SlotKey`] layout (8 bytes; `Option<TimerToken>` is also 8 bytes) and can be
/// round-tripped through a raw `u64` for `io_uring` `user_data` or protocol tables.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimerToken(SlotKey);

const _: () = {
    assert!(size_of::<TimerToken>() == 8);
    assert!(size_of::<Option<TimerToken>>() == 8);
};

impl fmt::Debug for TimerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TimerToken").field(&self.0).finish()
    }
}

impl TimerToken {
    #[must_use]
    #[inline]
    pub const fn to_u64(self) -> u64 {
        self.0.to_u64()
    }

    #[must_use]
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match SlotKey::from_u64(raw) {
            Some(key) => Some(Self(key)),
            None => None,
        }
    }
}

#[derive(Clone, Copy)]
struct TimerNode {
    deadline: Instant,
    level: u8,
    slot: u8,
    prev: Option<SlotKey>,
    next: Option<SlotKey>,
}

/// Fixed-capacity 6-level hierarchical hashed timer wheel carved from an [`Arena`].
///
/// Provides `O(1)` schedule, `O(1)` ABA-safe cancel, `O(1)` empty time leaps via per-level
/// 64-bit occupancy bitmasks, exact nanosecond expiry (never fires early), and backpressure-safe
/// batch draining via [`TimerWheel::advance_to`].
pub struct TimerWheel<'a> {
    slots: SlotMap<'a, TimerNode>,
    heads: &'a mut [Option<SlotKey>],
    occupied: [u64; NUM_LEVELS],
    overflow_head: Option<SlotKey>,
    tick_nanos: u64,
    current_tick: u64,
    now: Instant,
}

impl fmt::Debug for TimerWheel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimerWheel")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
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

        let cap = capacity as usize;
        let u32_bytes = cap
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;
        let node_bytes = cap
            .checked_mul(size_of::<TimerNode>())
            .ok_or(AllocError::LayoutOverflow)?;
        let heads_bytes = TOTAL_SLOTS * size_of::<Option<SlotKey>>();

        arena.ensure_chunks_fit(&[
            (u32_bytes, Align::of::<u32>()),
            (node_bytes, Align::of::<TimerNode>()),
            (u32_bytes, Align::of::<u32>()),
            (heads_bytes, Align::of::<Option<SlotKey>>()),
        ])?;

        let slots = SlotMap::new_in(arena, capacity)?;
        let heads = arena.alloc_copied(TOTAL_SLOTS, None)?;

        Ok(Self {
            slots,
            heads,
            occupied: [0; NUM_LEVELS],
            overflow_head: None,
            tick_nanos,
            current_tick: start.as_nanos() / tick_nanos,
            now: start,
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> u32 {
        self.slots.len()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.slots.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> u32 {
        self.slots.remaining()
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
    pub const fn contains(&self, token: TimerToken) -> bool {
        self.slots.contains_key(token.0)
    }

    #[must_use]
    #[inline]
    pub fn deadline_of(&self, token: TimerToken) -> Option<Instant> {
        self.slots.get(token.0).map(|n| n.deadline)
    }

    /// Schedules a timer to fire at `deadline` (or on the next [`TimerWheel::advance_to`] call if
    /// `deadline <= self.now()`). Returns `Err(CapError)` when at capacity.
    pub fn schedule(&mut self, deadline: Instant) -> Result<TimerToken, CapError> {
        let target_tick = deadline.as_nanos() / self.tick_nanos;
        let (level, slot) = locate_bucket(self.current_tick, target_tick);

        let node = TimerNode {
            deadline,
            level,
            slot,
            prev: None,
            next: None,
        };

        let key = self.slots.try_insert(node).map_err(|_| CapError)?;
        self.link_into_bucket(key, level, slot);
        Ok(TimerToken(key))
    }

    /// Schedules a timer relative to `self.now()` (saturating at `Instant::MAX` on overflow).
    pub fn schedule_after(&mut self, delay: Duration) -> Result<TimerToken, CapError> {
        self.schedule(self.now.saturating_add(delay))
    }

    /// Cancels `token` in `O(1)` time. Returns `false` if already expired, cancelled, or stale.
    pub fn cancel(&mut self, token: TimerToken) -> bool {
        let Some(node) = self.slots.get(token.0).copied() else {
            return false;
        };

        self.unlink_from_bucket(token.0, node);
        let _ = self.slots.remove(token.0);
        true
    }

    /// Removes all scheduled timers in `O(len)` time while preserving `self.now()`.
    pub fn clear(&mut self) {
        self.slots.clear();
        self.heads.fill(None);
        self.occupied = [0; NUM_LEVELS];
        self.overflow_head = None;
    }

    /// Returns the exact earliest scheduled deadline across all live timers, or `None` if empty.
    #[must_use]
    pub fn next_expiry(&self) -> Option<Instant> {
        if self.is_empty() {
            return None;
        }

        let head = self.earliest_bucket_head()?;
        let mut cursor = Some(head);
        let mut best: Option<Instant> = None;

        while let Some(key) = cursor {
            let Some(node) = self.slots.get(key) else {
                break;
            };
            best = Some(match best {
                Some(cur) if cur <= node.deadline => cur,
                _ => node.deadline,
            });
            cursor = node.next;
        }

        best
    }

    /// Advances the wheel toward `now`, writing expired [`TimerToken`]s into `out_expired` and
    /// returning the count written.
    ///
    /// If `out_expired` fills before all timers with `deadline <= now` have been drained, this
    /// method returns `out_expired.len()` and leaves remaining expired timers queued for the next
    /// `advance_to(now, ...)` call. Moving `now` backward relative to `self.now()` is a no-op.
    pub fn advance_to(&mut self, now: Instant, out_expired: &mut [TimerToken]) -> usize {
        if now < self.now {
            return 0;
        }

        if self.is_empty() {
            self.now = now;
            self.current_tick = now.as_nanos() / self.tick_nanos;
            return 0;
        }

        let target_tick = now.as_nanos() / self.tick_nanos;
        let mut emitted = 0usize;

        while emitted < out_expired.len() {
            // 1. Drain any occupied level-0 slot with `slot_tick <= target_tick`.
            if let Some(slot) = self.earliest_level0_slot_le(target_tick) {
                let slot_tick = slot_base_tick(self.current_tick, 0, slot);
                self.current_tick = slot_tick;

                if slot_tick < target_tick {
                    // Every node in this bucket has `deadline < (slot_tick + 1) * tick <= now`.
                    let Some(rem) = out_expired.get_mut(emitted..) else {
                        return emitted;
                    };
                    emitted += self.drain_level0_slot_all(slot, rem);
                    if emitted == out_expired.len() {
                        self.advance_now_floor(slot_tick);
                        return emitted;
                    }
                    continue;
                }

                // `slot_tick == target_tick`: expire only nodes with `deadline <= now`.
                let Some(rem) = out_expired.get_mut(emitted..) else {
                    return emitted;
                };
                let (n, finished_bucket) = self.drain_level0_slot_le(slot, now, rem);
                emitted += n;
                self.now = now;
                if !finished_bucket {
                    return emitted;
                }
                // All buckets with `slot_tick <= target_tick` have now been checked.
                return emitted;
            }

            // 2. Cascade the lowest higher-level occupied slot whose base tick is `<= target_tick`.
            if let Some((level, slot, base_tick)) = self.earliest_higher_slot_le(target_tick) {
                self.current_tick = base_tick;
                self.cascade_slot(level, slot);
                continue;
            }

            // 3. Cascade overflow list if `target_tick` crossed into a new 36-bit wheel epoch.
            if self.overflow_head.is_some()
                && (target_tick >> WHEEL_BITS) > (self.current_tick >> WHEEL_BITS)
            {
                let epoch_mask = !((1u64 << WHEEL_BITS) - 1);
                self.current_tick = target_tick & epoch_mask;
                self.cascade_overflow();
                continue;
            }

            // 4. No remaining timers have `tick <= target_tick`.
            self.current_tick = target_tick;
            self.now = now;
            break;
        }

        emitted
    }

    #[inline]
    fn advance_now_floor(&mut self, slot_tick: u64) {
        let floor_now = Instant::from_nanos(slot_tick.saturating_mul(self.tick_nanos));
        if floor_now > self.now {
            self.now = floor_now;
        }
    }

    #[inline]
    const fn bucket_index(level: usize, slot: usize) -> usize {
        level * SLOTS_PER_LEVEL + slot
    }

    #[inline]
    fn get_head(&self, level: u8, slot: u8) -> Option<SlotKey> {
        if level == OVERFLOW_LEVEL {
            self.overflow_head
        } else {
            let idx = Self::bucket_index(usize::from(level), usize::from(slot));
            self.heads.get(idx).copied().flatten()
        }
    }

    #[inline]
    fn set_head(&mut self, level: u8, slot: u8, head: Option<SlotKey>) {
        if level == OVERFLOW_LEVEL {
            self.overflow_head = head;
        } else {
            let lvl = usize::from(level);
            let slot_idx = usize::from(slot);
            let idx = Self::bucket_index(lvl, slot_idx);
            if let Some(cell) = self.heads.get_mut(idx) {
                *cell = head;
            }
            if let Some(mask) = self.occupied.get_mut(lvl) {
                let bit = 1u64 << slot_idx;
                if head.is_some() {
                    *mask |= bit;
                } else {
                    *mask &= !bit;
                }
            }
        }
    }

    fn link_into_bucket(&mut self, key: SlotKey, level: u8, slot: u8) {
        let old_head = self.get_head(level, slot);

        if let Some(node) = self.slots.get_mut(key) {
            node.level = level;
            node.slot = slot;
            node.prev = None;
            node.next = old_head;
        }

        if let Some(prev_head) = old_head
            && let Some(head_node) = self.slots.get_mut(prev_head)
        {
            head_node.prev = Some(key);
        }

        self.set_head(level, slot, Some(key));
    }

    fn unlink_from_bucket(&mut self, _key: SlotKey, node: TimerNode) {
        if let Some(prev_key) = node.prev {
            if let Some(prev_node) = self.slots.get_mut(prev_key) {
                prev_node.next = node.next;
            }
        } else {
            self.set_head(node.level, node.slot, node.next);
        }

        if let Some(next_key) = node.next
            && let Some(next_node) = self.slots.get_mut(next_key)
        {
            next_node.prev = node.prev;
        }
    }

    fn earliest_bucket_head(&self) -> Option<SlotKey> {
        for (level, &mask) in self.occupied.iter().enumerate() {
            if mask != 0 {
                let slot = mask.trailing_zeros() as usize;
                let idx = Self::bucket_index(level, slot);
                return self.heads.get(idx).copied().flatten();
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

    fn drain_level0_slot_all(&mut self, slot: usize, out: &mut [TimerToken]) -> usize {
        let mut emitted = 0usize;
        let slot_u8 = u8::try_from(slot).unwrap_or(0);

        while emitted < out.len() {
            let Some(head) = self.get_head(0, slot_u8) else {
                break;
            };
            let Some(node) = self.slots.remove(head) else {
                self.set_head(0, slot_u8, None);
                break;
            };

            self.set_head(0, slot_u8, node.next);
            if let Some(next_key) = node.next
                && let Some(next_node) = self.slots.get_mut(next_key)
            {
                next_node.prev = None;
            }

            if let Some(dst) = out.get_mut(emitted) {
                *dst = TimerToken(head);
                emitted += 1;
            }
        }

        emitted
    }

    fn drain_level0_slot_le(
        &mut self,
        slot: usize,
        now: Instant,
        out: &mut [TimerToken],
    ) -> (usize, bool) {
        let mut emitted = 0usize;
        let slot_u8 = u8::try_from(slot).unwrap_or(0);
        let mut cursor = self.get_head(0, slot_u8);

        while let Some(key) = cursor {
            let Some(node) = self.slots.get(key).copied() else {
                break;
            };
            cursor = node.next;

            if node.deadline <= now {
                if emitted == out.len() {
                    return (emitted, false);
                }

                self.unlink_from_bucket(key, node);
                let _ = self.slots.remove(key);

                if let Some(dst) = out.get_mut(emitted) {
                    *dst = TimerToken(key);
                    emitted += 1;
                }
            }
        }

        (emitted, true)
    }

    fn cascade_slot(&mut self, level: usize, slot: usize) {
        let level_u8 = u8::try_from(level).unwrap_or(0);
        let slot_u8 = u8::try_from(slot).unwrap_or(0);
        let head = self.get_head(level_u8, slot_u8);
        self.set_head(level_u8, slot_u8, None);
        self.reinsert_chain(head);
    }

    fn cascade_overflow(&mut self) {
        let head = self.overflow_head.take();
        self.reinsert_chain(head);
    }

    fn reinsert_chain(&mut self, mut cursor: Option<SlotKey>) {
        while let Some(key) = cursor {
            let Some(node) = self.slots.get(key).copied() else {
                break;
            };
            cursor = node.next;

            let target_tick = node.deadline.as_nanos() / self.tick_nanos;
            let (new_level, new_slot) = locate_bucket(self.current_tick, target_tick);
            self.link_into_bucket(key, new_level, new_slot);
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
