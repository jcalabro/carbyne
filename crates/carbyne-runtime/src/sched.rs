use crate::task::ReadyItem;
use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{CapError, RingBuf};

/// Maximum number of CPU [`SchedGroup`]s per shard (`8`).
pub const MAX_SCHED_GROUPS: usize = 8;

/// Default cooperative operation budget per single `Future::poll` invocation (`64` ops).
pub const DEFAULT_COOP_BUDGET: u16 = 64;

/// Default maximum tasks polled from one [`SchedGroup`] before re-evaluating `vruntime` (`64`).
pub const DEFAULT_TASK_QUOTA: u16 = 64;

/// Minimum deterministic virtual CPU cost (`16 ns`) charged per cooperative operation when the
/// underlying clock does not advance between polls (e.g. `SimClock` or sub-ns channel spin).
pub const MIN_COOP_OP_COST_NS: u64 = 16;

/// Preset share weights matching Seastar `scheduling_group` conventions.
pub mod shares {
    pub const REALTIME: u16 = 1_000;
    pub const FOREGROUND: u16 = 800;
    pub const DEFAULT: u16 = 500;
    pub const BACKGROUND: u16 = 100;
    pub const IDLE: u16 = 10;
}

/// Strongly typed handle (`0..8`) identifying a shard [`SchedGroup`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchedGroupId(u8);

impl Default for SchedGroupId {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl SchedGroupId {
    /// Always-present default scheduling group (`0`).
    pub const DEFAULT: Self = Self(0);

    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        if (raw as usize) < MAX_SCHED_GROUPS {
            Some(Self(raw))
        } else {
            None
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

/// Configuration for a CPU [`SchedGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SchedGroupConfig {
    /// Static human-readable label (`<= 16` ASCII bytes recommended).
    pub name: &'static str,

    /// Proportional CPU share weight (`1..=10_000`; clamped to `>= 1`).
    pub shares: u16,

    /// Max task polls per scheduling burst before re-checking peer groups (`>= 1`).
    pub task_quota: u16,
}

impl SchedGroupConfig {
    #[must_use]
    #[inline]
    pub const fn new(name: &'static str, shares: u16) -> Self {
        Self {
            name,
            shares: if shares == 0 { 1 } else { shares },
            task_quota: DEFAULT_TASK_QUOTA,
        }
    }

    #[must_use]
    #[inline]
    pub const fn with_task_quota(mut self, quota: u16) -> Self {
        self.task_quota = if quota == 0 { 1 } else { quota };
        self
    }
}

/// Single CPU scheduling class owning a FIFO ready `RingBuf<ReadyItem>` and integer `vruntime`.
#[derive(Debug)]
pub(crate) struct SchedGroupQueue<'a> {
    pub(crate) config: SchedGroupConfig,
    pub(crate) inv_shares_q32: u64,
    pub(crate) ready: RingBuf<'a, ReadyItem>,
    pub(crate) vruntime: u64,
    pub(crate) total_polls: u64,
    pub(crate) total_cpu_ns: u64,
    pub(crate) configured: bool,
}

#[inline]
const fn compute_inv_shares_q32(shares: u16) -> u64 {
    let s = if shares == 0 { 1 } else { shares as u64 };
    (1024u64 << 32) / s
}

/// Proportional-share multi-group CPU scheduler.
///
/// Generational wake deduplication lives on `TaskMeta::is_queued` inside `SlotMap<TaskMeta>`,
/// guaranteeing 100% ABA immunity even when cancelled task slots are immediately reused.
#[derive(Debug)]
pub(crate) struct GroupScheduler<'a> {
    groups: &'a mut [SchedGroupQueue<'a>],
    group_count: u8,
    active_group_mask: u8,
    running_group: Option<SchedGroupId>,
    runnable_count: u32,
    queued_cancels: u32,
}

impl<'a> GroupScheduler<'a> {
    pub(crate) fn new_in(
        arena: &mut Arena<'a>,
        max_tasks: u32,
        default_shares: u16,
    ) -> Result<Self, AllocError> {
        // Double ring capacity so stale keys from cancelled tasks never crowd out live tasks.
        let ring_cap = if max_tasks == 0 {
            0
        } else {
            (max_tasks as usize)
                .saturating_mul(2)
                .checked_next_power_of_two()
                .ok_or(AllocError::LayoutOverflow)?
        };

        {
            let mut probe = arena.checkpoint();
            for _ in 0..MAX_SCHED_GROUPS {
                let _ = RingBuf::<ReadyItem>::new_in(&mut probe, ring_cap)?;
            }

            let _ = probe.alloc_uninit::<SchedGroupQueue<'a>>(MAX_SCHED_GROUPS)?;
        }

        let mut tmp_rings: [Option<RingBuf<'a, ReadyItem>>; MAX_SCHED_GROUPS] =
            [const { None }; MAX_SCHED_GROUPS];
        for slot in &mut tmp_rings {
            *slot = Some(RingBuf::new_in(arena, ring_cap)?);
        }

        let def_s = default_shares.max(1);
        let groups = arena.alloc_with(MAX_SCHED_GROUPS, |i| {
            let Some(ready) = tmp_rings.get_mut(i).and_then(Option::take) else {
                carbyne_sys::exit(134);
            };

            let is_default = i == 0;
            let s = if is_default { def_s } else { shares::DEFAULT };
            SchedGroupQueue {
                config: SchedGroupConfig::new(if is_default { "default" } else { "unused" }, s),
                inv_shares_q32: compute_inv_shares_q32(s),
                ready,
                vruntime: 0,
                total_polls: 0,
                total_cpu_ns: 0,
                configured: is_default,
            }
        })?;

        Ok(Self {
            groups,
            group_count: 1,
            active_group_mask: 0,
            running_group: None,
            runnable_count: 0,
            queued_cancels: 0,
        })
    }

    #[inline]
    pub(crate) const fn runnable_count(&self) -> u32 {
        self.runnable_count
    }

    #[inline]
    pub(crate) const fn queued_cancels(&self) -> u32 {
        self.queued_cancels
    }

    #[inline]
    pub(crate) const fn dec_runnable_on_cancel(&mut self) {
        self.runnable_count = self.runnable_count.wrapping_sub(1);
        self.queued_cancels = self.queued_cancels.wrapping_add(1);
    }

    #[inline]
    pub(crate) const fn note_stale_pop(&mut self) {
        self.queued_cancels = self.queued_cancels.saturating_sub(1);
    }

    #[inline]
    pub(crate) const fn group_count(&self) -> u8 {
        self.group_count
    }

    pub(crate) fn create_group(&mut self, cfg: SchedGroupConfig) -> Result<SchedGroupId, CapError> {
        let idx = self.group_count as usize;
        if idx >= MAX_SCHED_GROUPS {
            return Err(CapError);
        }

        let min_vr = self.min_active_vruntime().unwrap_or(0);
        let Some(grp) = self.groups.get_mut(idx) else {
            return Err(CapError);
        };

        let eff_shares = cfg.shares.max(1);
        grp.config = SchedGroupConfig {
            name: cfg.name,
            shares: eff_shares,
            task_quota: cfg.task_quota.max(1),
        };

        grp.inv_shares_q32 = compute_inv_shares_q32(eff_shares);
        grp.vruntime = min_vr;
        grp.configured = true;
        let id = SchedGroupId(self.group_count);
        self.group_count = self.group_count.wrapping_add(1);
        Ok(id)
    }

    #[inline]
    pub(crate) fn group_stats(
        &self,
        id: SchedGroupId,
    ) -> Option<(SchedGroupConfig, u64, u64, u64)> {
        let grp = self.groups.get(id.as_usize())?;
        if !grp.configured {
            return None;
        }

        Some((grp.config, grp.vruntime, grp.total_polls, grp.total_cpu_ns))
    }

    #[inline]
    pub(crate) const fn set_running_group(&mut self, group: Option<SchedGroupId>) {
        self.running_group = group;
    }

    /// Minimum `vruntime` across all currently active (queued OR currently executing) `SchedGroup`s.
    #[inline]
    fn min_active_vruntime(&self) -> Option<u64> {
        let mut mask = self.active_group_mask;
        if let Some(rg) = self.running_group {
            mask |= 1u8 << rg.as_usize();
        }

        let mut best: Option<u64> = None;
        while mask != 0 {
            let g_idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(grp) = self.groups.get(g_idx) {
                best = Some(best.map_or(grp.vruntime, |cur| cur.min(grp.vruntime)));
            }
        }

        best
    }

    /// Returns `true` if any other runnable `SchedGroup` currently precedes `group_id` in `vruntime`.
    #[inline]
    pub(crate) fn has_higher_priority_peer(&self, group_id: SchedGroupId) -> bool {
        if self.group_count <= 1 {
            return false;
        }

        let g_idx = group_id.as_usize();
        let mut peer_mask = self.active_group_mask & !(1u8 << g_idx);
        if peer_mask == 0 {
            return false;
        }

        let Some(cur) = self.groups.get(g_idx) else {
            return true;
        };

        let cur_vr = cur.vruntime;
        let cur_shares = cur.config.shares;
        while peer_mask != 0 {
            let p_idx = peer_mask.trailing_zeros() as usize;
            peer_mask &= peer_mask - 1;
            if let Some(peer) = self.groups.get(p_idx)
                && (peer.vruntime < cur_vr
                    || (peer.vruntime == cur_vr && peer.config.shares > cur_shares))
            {
                return true;
            }
        }

        false
    }

    /// Enqueues `item` into `group_id` (caller verified `!task_meta.is_queued`).
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn enqueue_unqueued(&mut self, group_id: SchedGroupId, item: ReadyItem) -> bool {
        if self.group_count <= 1 {
            let Some(grp0) = self.groups.first_mut() else {
                return false;
            };

            if grp0.ready.try_push(item).is_err() {
                return false;
            }

            self.active_group_mask = 1;
            self.runnable_count = self.runnable_count.wrapping_add(1);
            return true;
        }

        let g_idx = if group_id.as_usize() < (self.group_count as usize) {
            group_id.as_usize()
        } else {
            0
        };

        let bit = 1u8 << g_idx;
        let was_group_idle = (self.active_group_mask & bit) == 0
            && self.running_group != Some(SchedGroupId(g_idx as u8));
        let min_vr = if was_group_idle {
            self.min_active_vruntime()
        } else {
            None
        };

        let Some(grp) = self.groups.get_mut(g_idx) else {
            return false;
        };

        if was_group_idle
            && let Some(floor_vr) = min_vr
            && grp.vruntime < floor_vr
        {
            grp.vruntime = floor_vr;
        }

        if grp.ready.try_push(item).is_err() {
            return false;
        }

        self.active_group_mask |= bit;
        self.runnable_count = self.runnable_count.wrapping_add(1);
        true
    }

    #[inline]
    pub(crate) fn remaining_in_group(&self, group_id: SchedGroupId) -> usize {
        let g_idx = if group_id.as_usize() < self.groups.len() {
            group_id.as_usize()
        } else {
            0
        };

        self.groups.get(g_idx).map_or(0, |g| g.ready.remaining())
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn compact_group_ring<P>(&mut self, group_id: SchedGroupId, is_live_queued: P)
    where
        P: Fn(u64) -> bool,
    {
        let g_idx = if group_id.as_usize() < self.groups.len() {
            group_id.as_usize()
        } else {
            0
        };

        let Some(grp) = self.groups.get_mut(g_idx) else {
            return;
        };

        let len = grp.ready.len();
        let mut stale_removed = 0u32;
        for _ in 0..len {
            let Some(item) = grp.ready.pop() else {
                break;
            };

            if is_live_queued(item.raw_key) {
                let _ = grp.ready.try_push(item);
            } else {
                stale_removed = stale_removed.wrapping_add(1);
            }
        }

        if stale_removed > 0 {
            self.queued_cancels = self.queued_cancels.saturating_sub(stale_removed);
        }

        if grp.ready.is_empty() {
            self.active_group_mask &= !(1u8 << g_idx);
            if self.active_group_mask == 0 {
                self.queued_cancels = 0;
            }
        }
    }

    /// Selects the runnable `SchedGroupId` with the lowest `vruntime` (tie-breaking in favor of
    /// higher `shares`, then lower `SchedGroupId`).
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn pick_next_group(&self) -> Option<(SchedGroupId, u16)> {
        let mut mask = self.active_group_mask;
        if mask == 0 {
            return None;
        }

        if mask == 1
            && let Some(grp0) = self.groups.first()
        {
            return Some((SchedGroupId::DEFAULT, grp0.config.task_quota));
        }

        let mut best_id = SchedGroupId::DEFAULT;
        let mut best_vr = u64::MAX;
        let mut best_shares = 0u16;
        let mut best_quota = DEFAULT_TASK_QUOTA;

        while mask != 0 {
            let g_idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(grp) = self.groups.get(g_idx) {
                let shares = grp.config.shares;
                let better =
                    grp.vruntime < best_vr || (grp.vruntime == best_vr && shares > best_shares);
                if better {
                    best_id = SchedGroupId(g_idx as u8);
                    best_vr = grp.vruntime;
                    best_shares = shares;
                    best_quota = grp.config.task_quota;
                }
            }
        }

        Some((best_id, best_quota))
    }

    /// Batch-enqueues `items` into the default `SchedGroup` (`group_count <= 1` fast path).
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn enqueue_batch_default(&mut self, items: &[ReadyItem]) -> usize {
        if items.is_empty() {
            return 0;
        }

        let Some(grp0) = self.groups.first_mut() else {
            return 0;
        };

        let n = grp0.ready.enqueue_copied(items);
        if n > 0 {
            self.active_group_mask |= 1;
            self.runnable_count = self.runnable_count.wrapping_add(n as u32);
        }

        n
    }

    #[inline]
    pub(crate) const fn is_default_ring_empty(&self) -> bool {
        match self.groups.first() {
            Some(grp0) => grp0.ready.is_empty(),
            None => true,
        }
    }

    #[inline]
    pub(crate) const fn note_nursery_enqueue(&mut self, count: u32) {
        if count > 0 {
            self.active_group_mask |= 1;
            self.runnable_count = self.runnable_count.wrapping_add(count);
        }
    }

    #[inline]
    pub(crate) fn spill_nursery_to_default_ring(&mut self, items: &[ReadyItem]) {
        if items.is_empty() {
            return;
        }

        if let Some(grp0) = self.groups.first_mut() {
            let _ = grp0.ready.enqueue_copied(items);
            self.active_group_mask |= 1;
        }
    }

    #[inline]
    pub(crate) const fn consume_nursery(&mut self, live_popped: u32) {
        self.runnable_count = self.runnable_count.wrapping_sub(live_popped);
        if self.is_default_ring_empty() {
            self.active_group_mask &= !1u8;
            if self.active_group_mask == 0 {
                self.queued_cancels = 0;
            }
        }
    }

    /// Peeks the live [`ReadyItem`] slices of the default `SchedGroup` without advancing `head`.
    #[inline]
    pub(crate) const fn peek_default_slices(&self) -> (&[ReadyItem], &[ReadyItem]) {
        let Some(grp0) = self.groups.first() else {
            return (&[], &[]);
        };

        grp0.ready.as_slices()
    }

    /// Advances the default `SchedGroup`'s ready ring by `raw_count` entries and decrements
    /// `runnable_count` by `live_popped` (and `queued_cancels` by `raw_count - live_popped`).
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn consume_default_front(&mut self, raw_count: usize, live_popped: u32) {
        let stale_popped = (raw_count as u32).saturating_sub(live_popped);
        if stale_popped > 0 {
            self.queued_cancels = self.queued_cancels.saturating_sub(stale_popped);
        }

        if let Some(grp0) = self.groups.first_mut() {
            let _ = grp0.ready.consume_front(raw_count);
            if grp0.ready.is_empty() {
                self.active_group_mask &= !1u8;
                if self.active_group_mask == 0 {
                    self.queued_cancels = 0;
                }
            }
        }

        self.runnable_count = self.runnable_count.wrapping_sub(live_popped);
    }

    /// Pops one [`ReadyItem`] from `group_id` (may be stale if cancelled; caller validates generation).
    #[inline]
    pub(crate) fn pop_raw_from_group(&mut self, group_id: SchedGroupId) -> Option<ReadyItem> {
        let g_idx = group_id.as_usize();
        let grp = self.groups.get_mut(g_idx)?;
        let item = grp.ready.pop()?;

        if grp.ready.is_empty() {
            self.active_group_mask &= !(1u8 << g_idx);
            if self.active_group_mask == 0 {
                self.queued_cancels = 0;
            }
        }

        Some(item)
    }

    #[inline]
    pub(crate) const fn note_live_pop(&mut self) {
        self.runnable_count = self.runnable_count.wrapping_sub(1);
    }

    /// Charges deterministic `vruntime` (`cost_ns * 1024 / shares`) to `group_id` via Q32 multiply-shift.
    #[inline]
    pub(crate) fn charge_poll(
        &mut self,
        group_id: SchedGroupId,
        elapsed_cpu_ns: u64,
        coop_ops: u16,
        pure_virtual_cost: bool,
    ) {
        let Some(grp) = self.groups.get_mut(group_id.as_usize()) else {
            return;
        };

        let min_cost = u64::from(coop_ops.max(1)).wrapping_mul(MIN_COOP_OP_COST_NS);
        let effective_cost = if pure_virtual_cost {
            min_cost
        } else {
            elapsed_cpu_ns.max(min_cost)
        };

        #[allow(clippy::cast_possible_truncation)]
        let delta_vr = ((u128::from(effective_cost) * u128::from(grp.inv_shares_q32)) >> 32) as u64;
        grp.vruntime = grp.vruntime.saturating_add(delta_vr.max(1));
        grp.total_polls = grp.total_polls.wrapping_add(1);
        if elapsed_cpu_ns != 0 {
            grp.total_cpu_ns = grp.total_cpu_ns.saturating_add(elapsed_cpu_ns);
        }
    }

    #[inline]
    pub(crate) fn charge_poll_batch(
        &mut self,
        group_id: SchedGroupId,
        polls: u32,
        total_effective_cost_ns: u64,
    ) {
        if polls == 0 {
            return;
        }

        let Some(grp) = self.groups.get_mut(group_id.as_usize()) else {
            return;
        };

        #[allow(clippy::cast_possible_truncation)]
        let delta_vr =
            ((u128::from(total_effective_cost_ns) * u128::from(grp.inv_shares_q32)) >> 32) as u64;
        grp.vruntime = grp.vruntime.saturating_add(delta_vr.max(u64::from(polls)));
        grp.total_polls = grp.total_polls.wrapping_add(u64::from(polls));
    }
}
