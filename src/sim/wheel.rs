#![forbid(unsafe_code)]

use core::fmt;
use core::num::NonZeroU64;

use crate::alloc::{AllocError, Arena};
use crate::collections::FullError;

const NUM_LEVELS: usize = 6;
const SLOTS_PER_LEVEL: usize = 64;
const OVERFLOW_LEVEL: u8 = 6;
const WHEEL_BITS: u32 = 36; // 6 levels * 6 bits/level (~68.72 seconds at 1 ns resolution)
const WHEEL_SPAN_NS: u64 = 1u64 << WHEEL_BITS;
const WHEEL_EPOCH_MASK: u64 = !(WHEEL_SPAN_NS - 1);
const NONE_IDX: u32 = u32::MAX;

/// 64-bit ABA-safe handle identifying a scheduled discrete event in an [`EventWheel`].
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventToken(NonZeroU64);

impl fmt::Debug for EventToken {
    #[allow(clippy::cast_possible_truncation)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw = self.0.get();
        f.debug_struct("EventToken")
            .field("index", &(raw as u32))
            .field("generation", &((raw >> 32) as u32))
            .finish()
    }
}

impl EventToken {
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

#[derive(Clone, Copy)]
struct WheelNode<E> {
    at_ns: u64,
    prev: u32,
    next: u32,
    generation: u32,
    level: u8,
    slot: u8,
    payload: E,
}

/// Inductive 6-level 64-ary hierarchical bitmask discrete-event wheel (`1 ns` Level-0 buckets).
///
/// Appends each bucket's intrusive list in FIFO order (`head -> tail`) and eagerly cascades
/// prefix boundaries on monotonic time advances, preserving exact `(at_ns, insertion_order)`
/// total ordering with `O(1)` bitmask `tzcnt` dispatch, zero sorting, and zero heap allocations.
pub struct EventWheel<'a, E> {
    nodes: &'a mut [WheelNode<E>],
    heads: &'a mut [[u32; SLOTS_PER_LEVEL]; NUM_LEVELS],
    tails: &'a mut [[u32; SLOTS_PER_LEVEL]; NUM_LEVELS],
    occupied: [u64; NUM_LEVELS],
    overflow_head: u32,
    overflow_tail: u32,
    min_overflow_ns: u64,
    free_head: u32,
    initialized: u32,
    len: u32,
    capacity: u32,
    cur_ns: u64,
    total_pushed: u64,
    total_popped: u64,
}

impl<E> fmt::Debug for EventWheel<'_, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventWheel")
            .field("cur_ns", &self.cur_ns)
            .field("len", &self.len)
            .field("capacity", &self.capacity)
            .field("total_pushed", &self.total_pushed)
            .field("total_popped", &self.total_popped)
            .finish()
    }
}

impl<'a, E: Copy> EventWheel<'a, E> {
    /// Carves an [`EventWheel`] for up to `capacity` concurrent events from `arena`.
    pub fn new_in(
        arena: &mut Arena<'a>,
        capacity: u32,
        initial_ns: u64,
        sentinel: E,
    ) -> Result<Self, AllocError> {
        let cap = capacity as usize;
        let nodes_bytes = cap
            .checked_mul(size_of::<WheelNode<E>>())
            .ok_or(AllocError::LayoutOverflow)?;
        let grid_bytes = size_of::<[[u32; SLOTS_PER_LEVEL]; NUM_LEVELS]>();
        let grid_align = crate::alloc::Align::of::<[[u32; SLOTS_PER_LEVEL]; NUM_LEVELS]>();
        arena.ensure_chunks_fit(&[
            (nodes_bytes, crate::alloc::Align::of::<WheelNode<E>>()),
            (grid_bytes, grid_align),
            (grid_bytes, grid_align),
        ])?;

        let nodes = arena.alloc_copied(
            cap,
            WheelNode {
                at_ns: 0,
                prev: NONE_IDX,
                next: NONE_IDX,
                generation: 0,
                level: 0,
                slot: 0,
                payload: sentinel,
            },
        )?;
        let heads = arena.alloc_val([[NONE_IDX; SLOTS_PER_LEVEL]; NUM_LEVELS])?;
        let tails = arena.alloc_val([[NONE_IDX; SLOTS_PER_LEVEL]; NUM_LEVELS])?;

        Ok(Self {
            nodes,
            heads,
            tails,
            occupied: [0; NUM_LEVELS],
            overflow_head: NONE_IDX,
            overflow_tail: NONE_IDX,
            min_overflow_ns: u64::MAX,
            free_head: NONE_IDX,
            initialized: 0,
            len: 0,
            capacity,
            cur_ns: initial_ns,
            total_pushed: 0,
            total_popped: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn now_ns(&self) -> u64 {
        self.cur_ns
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
    pub const fn total_pushed(&self) -> u64 {
        self.total_pushed
    }

    #[must_use]
    #[inline]
    pub const fn total_popped(&self) -> u64 {
        self.total_popped
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn locate(cur_ns: u64, target_ns: u64) -> (u8, u8) {
        let diff = cur_ns ^ target_ns;
        if diff < 64 {
            return (0, (target_ns & 63) as u8);
        }
        let bit = diff.ilog2();
        if bit >= WHEEL_BITS {
            return (OVERFLOW_LEVEL, 0);
        }
        let lvl = (bit / 6) as u8;
        let slot = ((target_ns >> (lvl * 6)) & 63) as u8;
        (lvl, slot)
    }

    /// Schedules `payload` at `max(at_ns, self.now_ns())` in `O(1)` time.
    #[inline]
    pub fn push(&mut self, at_ns: u64, payload: E) -> Result<EventToken, FullError<E>> {
        let idx = if self.free_head != NONE_IDX {
            let i = self.free_head;
            let next_free = self.nodes.get(i as usize).map_or(NONE_IDX, |n| n.next);
            self.free_head = next_free;
            i
        } else if self.initialized < self.capacity {
            let i = self.initialized;
            self.initialized = i.wrapping_add(1);
            i
        } else {
            return Err(FullError(payload));
        };

        let target_ns = at_ns.max(self.cur_ns);
        let (lvl, slot) = Self::locate(self.cur_ns, target_ns);

        let Some(gen_odd) = self.nodes.get_mut(idx as usize).map(|node| {
            let next_gen = node.generation.wrapping_add(1) | 1;
            node.at_ns = target_ns;
            node.generation = next_gen;
            node.level = lvl;
            node.slot = slot;
            node.payload = payload;
            next_gen
        }) else {
            return Err(FullError(payload));
        };

        self.link_tail(idx, target_ns, lvl, slot);
        self.len = self.len.wrapping_add(1);
        self.total_pushed = self.total_pushed.wrapping_add(1);

        EventToken::pack(idx, gen_odd).ok_or(FullError(payload))
    }

    /// Cancels `token` in `O(1)` if it is still queued, returning its `(at_ns, payload)`.
    pub fn cancel(&mut self, token: EventToken) -> Option<(u64, E)> {
        let (idx, expected_gen) = token.unpack();
        if (expected_gen & 1) == 0 {
            return None;
        }
        let (at_ns, prev, next, lvl, slot, payload, next_gen) = {
            let node = self.nodes.get_mut(idx as usize)?;
            if node.generation != expected_gen {
                return None;
            }
            let ng = node.generation.wrapping_add(1);
            node.generation = ng;
            (
                node.at_ns,
                node.prev,
                node.next,
                node.level,
                node.slot,
                node.payload,
                ng,
            )
        };

        self.unlink_node(prev, next, lvl, slot);
        self.recycle_index(idx, next_gen);
        self.len = self.len.wrapping_sub(1);
        Some((at_ns, payload))
    }

    /// Cancels all queued events satisfying `pred`, returning the number of removed events.
    #[allow(clippy::cast_possible_truncation)]
    pub fn cancel_matching<F>(&mut self, mut pred: F) -> usize
    where
        F: FnMut(u64, &E) -> bool,
    {
        if self.len == 0 {
            return 0;
        }
        let high = self.initialized as usize;
        let mut removed = 0usize;
        for idx in 0..high {
            let hit = self.nodes.get(idx).and_then(|n| {
                if (n.generation & 1) != 0 && pred(n.at_ns, &n.payload) {
                    EventToken::pack(idx as u32, n.generation)
                } else {
                    None
                }
            });
            if let Some(tok) = hit
                && self.cancel(tok).is_some()
            {
                removed = removed.wrapping_add(1);
            }
        }
        removed
    }

    /// Pops the earliest scheduled `(at_ns, payload)` event in `O(1)` amortized time,
    /// advancing `now_ns()` monotonically to `at_ns` (leaves `now_ns()` unchanged when empty).
    #[inline]
    pub fn pop_next(&mut self) -> Option<(u64, E)> {
        if self.len == 0 {
            return None;
        }
        self.pop_up_to(u64::MAX)
    }

    /// Pops the earliest scheduled event with `at_ns <= limit_ns`.
    ///
    /// If no event has `at_ns <= limit_ns`, monotonically advances `now_ns()` to
    /// `max(now_ns(), limit_ns)` while preserving all hierarchical wheel invariants and returns `None`.
    #[inline]
    pub fn pop_up_to(&mut self, limit_ns: u64) -> Option<(u64, E)> {
        if limit_ns < self.cur_ns {
            return None;
        }
        if self.len == 0 {
            self.cur_ns = limit_ns;
            return None;
        }

        loop {
            let occ0 = self.occupied[0];
            if occ0 != 0 {
                let slot0 = occ0.trailing_zeros() as usize;
                let event_ns = (self.cur_ns & !63) | (slot0 as u64);
                if event_ns > limit_ns {
                    self.cur_ns = limit_ns;
                    return None;
                }
                self.cur_ns = event_ns;
                return self.pop_level0_slot(slot0);
            }

            if let Some((lvl, slot, bucket_base_ns)) = self.find_lowest_upper_bucket() {
                if bucket_base_ns > limit_ns {
                    self.cur_ns = limit_ns;
                    return None;
                }
                self.cur_ns = bucket_base_ns;
                self.cascade_bucket(lvl, slot);
                continue;
            }

            if self.overflow_head != NONE_IDX {
                let ov_min = self.refresh_min_overflow_ns();
                let epoch_base = ov_min & WHEEL_EPOCH_MASK;
                if epoch_base > limit_ns {
                    self.cur_ns = limit_ns;
                    return None;
                }
                self.cur_ns = epoch_base;
                self.cascade_overflow();
                continue;
            }

            self.cur_ns = limit_ns;
            return None;
        }
    }

    /// Peeks at the FIFO head event scheduled at the exact current `self.now_ns()` without popping.
    #[must_use]
    #[inline]
    pub fn peek_at_now(&self) -> Option<&E> {
        if self.len == 0 {
            return None;
        }
        let occ0 = self.occupied[0];
        if occ0 == 0 {
            return None;
        }
        let slot0 = occ0.trailing_zeros() as usize;
        if ((self.cur_ns & !63) | (slot0 as u64)) != self.cur_ns {
            return None;
        }
        let head = self.heads.first()?.get(slot0).copied()?;
        if head == NONE_IDX {
            return None;
        }
        self.nodes.get(head as usize).map(|n| &n.payload)
    }

    /// Returns a lower-bound or exact timestamp of the next event without popping it.
    ///
    /// Note: Cascades at `now_ns()` if needed so the exact next Level-0 timestamp is visible.
    pub fn peek_next_ns(&mut self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        let occ0 = self.occupied[0];
        if occ0 != 0 {
            let slot0 = u64::from(occ0.trailing_zeros());
            return Some((self.cur_ns & !63) | slot0);
        }
        // Scan live nodes inside the earliest occupied upper bucket without advancing `cur_ns`.
        if let Some((lvl, slot, _)) = self.find_lowest_upper_bucket() {
            let mut cur = self
                .heads
                .get(lvl)
                .and_then(|row| row.get(slot))
                .copied()
                .unwrap_or(NONE_IDX);
            let mut best = u64::MAX;
            while cur != NONE_IDX {
                let Some(n) = self.nodes.get(cur as usize) else {
                    break;
                };
                if n.at_ns < best {
                    best = n.at_ns;
                }
                cur = n.next;
            }
            return (best != u64::MAX).then_some(best);
        }
        if self.overflow_head != NONE_IDX {
            let ov_min = self.refresh_min_overflow_ns();
            return (ov_min != u64::MAX).then_some(ov_min);
        }
        None
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn find_lowest_upper_bucket(&self) -> Option<(usize, usize, u64)> {
        let mut lvl = 1usize;
        while lvl < NUM_LEVELS {
            let occ = self.occupied.get(lvl).copied().unwrap_or(0);
            if occ != 0 {
                let slot = occ.trailing_zeros() as usize;
                let shift = (lvl * 6) as u32;
                let prefix_mask = !((1u64 << (shift + 6)) - 1);
                let bucket_base_ns = (self.cur_ns & prefix_mask) | ((slot as u64) << shift);
                return Some((lvl, slot, bucket_base_ns));
            }
            lvl += 1;
        }
        None
    }

    #[inline]
    fn pop_level0_slot(&mut self, slot0: usize) -> Option<(u64, E)> {
        let head = self.heads[0].get(slot0).copied().unwrap_or(NONE_IDX);
        if head == NONE_IDX {
            self.occupied[0] &= !(1u64 << slot0);
            return None;
        }
        let (at_ns, next, payload, next_gen) = {
            let node = self.nodes.get_mut(head as usize)?;
            let ng = node.generation.wrapping_add(1);
            node.generation = ng;
            (node.at_ns, node.next, node.payload, ng)
        };
        if let Some(h_slot) = self.heads[0].get_mut(slot0) {
            *h_slot = next;
        }
        if next == NONE_IDX {
            if let Some(t_slot) = self.tails[0].get_mut(slot0) {
                *t_slot = NONE_IDX;
            }
            self.occupied[0] &= !(1u64 << slot0);
        } else if let Some(next_node) = self.nodes.get_mut(next as usize) {
            next_node.prev = NONE_IDX;
        }

        self.recycle_index(head, next_gen);
        self.len = self.len.wrapping_sub(1);
        self.total_popped = self.total_popped.wrapping_add(1);
        Some((at_ns, payload))
    }

    #[inline]
    fn cascade_bucket(&mut self, lvl: usize, slot: usize) {
        let head = self
            .heads
            .get_mut(lvl)
            .and_then(|row| row.get_mut(slot))
            .map_or(NONE_IDX, |h| {
                let old = *h;
                *h = NONE_IDX;
                old
            });
        if let Some(t_slot) = self.tails.get_mut(lvl).and_then(|row| row.get_mut(slot)) {
            *t_slot = NONE_IDX;
        }
        if let Some(occ) = self.occupied.get_mut(lvl) {
            *occ &= !(1u64 << slot);
        }

        let cur_ns = self.cur_ns;
        let mut cur = head;
        while cur != NONE_IDX {
            let Some((at_ns, next)) = self.nodes.get_mut(cur as usize).map(|node| {
                let (new_lvl, new_slot) = Self::locate(cur_ns, node.at_ns);
                node.level = new_lvl;
                node.slot = new_slot;
                (node.at_ns, node.next)
            }) else {
                break;
            };
            let (new_lvl, new_slot) = Self::locate(cur_ns, at_ns);
            self.link_tail(cur, at_ns, new_lvl, new_slot);
            cur = next;
        }
    }

    fn cascade_overflow(&mut self) {
        let mut cur = self.overflow_head;
        self.overflow_head = NONE_IDX;
        self.overflow_tail = NONE_IDX;
        self.min_overflow_ns = u64::MAX;

        let cur_ns = self.cur_ns;
        while cur != NONE_IDX {
            let Some((at_ns, next)) = self.nodes.get_mut(cur as usize).map(|node| {
                let (new_lvl, new_slot) = Self::locate(cur_ns, node.at_ns);
                node.level = new_lvl;
                node.slot = new_slot;
                (node.at_ns, node.next)
            }) else {
                break;
            };
            let (new_lvl, new_slot) = Self::locate(cur_ns, at_ns);
            self.link_tail(cur, at_ns, new_lvl, new_slot);
            cur = next;
        }
    }

    fn refresh_min_overflow_ns(&mut self) -> u64 {
        if self.min_overflow_ns != u64::MAX {
            return self.min_overflow_ns;
        }
        let mut cur = self.overflow_head;
        let mut best = u64::MAX;
        while cur != NONE_IDX {
            let Some(node) = self.nodes.get(cur as usize) else {
                break;
            };
            if node.at_ns < best {
                best = node.at_ns;
            }
            cur = node.next;
        }
        self.min_overflow_ns = best;
        best
    }

    #[inline]
    fn link_tail(&mut self, idx: u32, at_ns: u64, lvl: u8, slot: u8) {
        if lvl == OVERFLOW_LEVEL {
            let old_tail = self.overflow_tail;
            if let Some(node) = self.nodes.get_mut(idx as usize) {
                node.prev = old_tail;
                node.next = NONE_IDX;
            }
            if old_tail == NONE_IDX {
                self.overflow_head = idx;
            } else if let Some(t_node) = self.nodes.get_mut(old_tail as usize) {
                t_node.next = idx;
            }
            self.overflow_tail = idx;
            if at_ns < self.min_overflow_ns {
                self.min_overflow_ns = at_ns;
            }
            return;
        }

        let l = lvl as usize;
        let s = slot as usize;
        let old_tail = self
            .tails
            .get(l)
            .and_then(|row| row.get(s))
            .copied()
            .unwrap_or(NONE_IDX);

        if let Some(node) = self.nodes.get_mut(idx as usize) {
            node.prev = old_tail;
            node.next = NONE_IDX;
        }
        if old_tail == NONE_IDX {
            if let Some(h_slot) = self.heads.get_mut(l).and_then(|row| row.get_mut(s)) {
                *h_slot = idx;
            }
            if let Some(t_slot) = self.tails.get_mut(l).and_then(|row| row.get_mut(s)) {
                *t_slot = idx;
            }
            if let Some(occ) = self.occupied.get_mut(l) {
                *occ |= 1u64 << s;
            }
        } else {
            if let Some(t_node) = self.nodes.get_mut(old_tail as usize) {
                t_node.next = idx;
            }
            if let Some(t_slot) = self.tails.get_mut(l).and_then(|row| row.get_mut(s)) {
                *t_slot = idx;
            }
        }
    }

    #[inline]
    fn unlink_node(&mut self, prev: u32, next: u32, lvl: u8, slot: u8) {
        if prev != NONE_IDX {
            if let Some(p_node) = self.nodes.get_mut(prev as usize) {
                p_node.next = next;
            }
        } else if lvl == OVERFLOW_LEVEL {
            self.overflow_head = next;
        } else if let Some(h_slot) = self
            .heads
            .get_mut(lvl as usize)
            .and_then(|row| row.get_mut(slot as usize))
        {
            *h_slot = next;
        }

        if next != NONE_IDX {
            if let Some(n_node) = self.nodes.get_mut(next as usize) {
                n_node.prev = prev;
            }
        } else if lvl == OVERFLOW_LEVEL {
            self.overflow_tail = prev;
        } else {
            let l = lvl as usize;
            let s = slot as usize;
            if let Some(t_slot) = self.tails.get_mut(l).and_then(|row| row.get_mut(s)) {
                *t_slot = prev;
            }
            if prev == NONE_IDX
                && let Some(occ) = self.occupied.get_mut(l)
            {
                *occ &= !(1u64 << s);
            }
        }

        if lvl == OVERFLOW_LEVEL {
            // Recompute lazily on next overflow cascade if the minimum node was cancelled.
            self.min_overflow_ns = u64::MAX;
        }
    }

    #[inline]
    fn recycle_index(&mut self, idx: u32, next_gen: u32) {
        // Retire slot permanently at generation wraparound (`u32::MAX + 1 == 0`) so ABA is impossible.
        if next_gen == 0 {
            return;
        }
        if let Some(node) = self.nodes.get_mut(idx as usize) {
            node.next = self.free_head;
            node.prev = NONE_IDX;
        }
        self.free_head = idx;
    }
}
