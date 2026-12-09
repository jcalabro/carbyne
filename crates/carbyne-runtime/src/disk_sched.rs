//! Calibrated ticket-based userspace `DiskIoScheduler` (`Start-Time Weighted Fair Queueing`)
//! isolating foreground reads & WAL syncs from background bulk writes before SQE submission.

#![forbid(unsafe_code)]

use core::fmt;

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{RingBuf, SlotKey};
use carbyne_io::{Completion, OpDescriptor, StagedOpView, Submission};

use super::sched::{MAX_SCHED_GROUPS, SchedGroupId};

/// Calibrated device concurrency and read/write cost model for [`DiskIoScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSchedConfig {
    /// Whether userspace disk fair-queueing is active (`false` bypasses with zero overhead).
    pub enabled: bool,

    /// Maximum concurrent disk operations permitted in the kernel/NVMe queue (`>= 1`).
    pub max_inflight_iops: u32,

    /// Maximum concurrent disk transfer bytes permitted in the kernel/NVMe queue (`>= 4096`).
    pub max_inflight_bytes: u64,

    /// Minimum virtual-byte charge unit (`4096` bytes).
    pub quantum_bytes: u32,

    /// Write byte-cost multiplier in percent relative to reads (`200` = 2.0x write cost on `NVMe`).
    pub write_weight_pct: u16,

    /// Virtual byte cost charged for `fsync` / `fdatasync` barriers.
    pub fsync_virtual_bytes: u32,
}

impl DiskSchedConfig {
    /// Calibrated `NVMe` profile capping device queue depth before the P99 latency knee (`32` IOPS, `512 KiB`).
    #[must_use]
    pub const fn calibrated_nvme() -> Self {
        Self {
            enabled: true,
            max_inflight_iops: 32,
            max_inflight_bytes: 512 * 1024,
            quantum_bytes: 4096,
            write_weight_pct: 200,
            fsync_virtual_bytes: 16_384,
        }
    }

    /// Calibrated Apple Silicon APFS profile accounting for ~4 ms `F_FULLFSYNC` barrier latency.
    #[must_use]
    pub const fn calibrated_darwin_apfs() -> Self {
        Self {
            enabled: true,
            max_inflight_iops: 16,
            max_inflight_bytes: 512 * 1024,
            quantum_bytes: 16_384,
            write_weight_pct: 200,
            fsync_virtual_bytes: 262_144,
        }
    }

    /// Disables userspace disk throttling (pass-through directly to SQ ring).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            max_inflight_iops: u32::MAX,
            max_inflight_bytes: u64::MAX,
            quantum_bytes: 4096,
            write_weight_pct: 100,
            fsync_virtual_bytes: 4096,
        }
    }
}

impl Default for DiskSchedConfig {
    #[inline]
    fn default() -> Self {
        Self::calibrated_nvme()
    }
}

/// Disk operation held in [`DiskIoScheduler`] awaiting IOPS/byte concurrency admission.
#[derive(Debug, Clone, Copy)]
pub struct QueuedDiskOp {
    pub key: SlotKey,
    pub submission: Submission,
    pub dma_addr: usize,
    pub dma_ptr: *mut u8,
    pub dma_len: u32,
    pub buf_index: Option<u16>,
    pub bytes_ticket: u32,
    pub virtual_cost: u64,
}

#[derive(Clone, Copy, Default)]
struct QueuedKeyEntry {
    key_raw: u64,
    group_idx: u8,
}

#[derive(Clone, Copy, Default)]
struct InflightTicket {
    key_raw: u64,
    bytes: u32,
}

struct DiskGroupQueue<'a> {
    ring: RingBuf<'a, QueuedDiskOp>,
    live_count: u32,
    vruntime: u64,
    shares: u16,
    dispatched_ops: u64,
    dispatched_bytes: u64,
}

/// Snapshot of [`DiskIoScheduler`] telemetry for a single [`SchedGroupId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskGroupStats {
    pub shares: u16,
    pub vruntime: u64,
    pub queued_ops: usize,
    pub dispatched_ops: u64,
    pub dispatched_bytes: u64,
}

/// Per-shard calibrated userspace disk I/O fair-queue scheduler carved from a startup [`Arena`].
pub struct DiskIoScheduler<'a> {
    cfg: DiskSchedConfig,
    groups: [DiskGroupQueue<'a>; MAX_SCHED_GROUPS],
    active_mask: u8,
    queued_keys: &'a mut [QueuedKeyEntry],
    inflight_tickets: &'a mut [InflightTicket],
    queued_live: u32,
    inflight_iops: u32,
    inflight_bytes: u64,
}

impl fmt::Debug for DiskIoScheduler<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskIoScheduler")
            .field("enabled", &self.cfg.enabled)
            .field("queued_live", &self.queued_live)
            .field("inflight_iops", &self.inflight_iops)
            .field("inflight_bytes", &self.inflight_bytes)
            .finish()
    }
}

impl<'a> DiskIoScheduler<'a> {
    /// Carves a bounded `DiskIoScheduler` for up to `max_inflight_io` shard operations from `arena`.
    pub fn new_in(
        arena: &mut Arena<'a>,
        max_inflight_io: u32,
        default_shares: u16,
        cfg: DiskSchedConfig,
    ) -> Result<Self, AllocError> {
        let cap = (max_inflight_io.max(1) as usize)
            .checked_next_power_of_two()
            .ok_or(AllocError::LayoutOverflow)?;
        let shares_clamped = default_shares.clamp(1, 10_000);

        let r0 = RingBuf::new_in(arena, cap)?;
        let r1 = RingBuf::new_in(arena, cap)?;
        let r2 = RingBuf::new_in(arena, cap)?;
        let r3 = RingBuf::new_in(arena, cap)?;
        let r4 = RingBuf::new_in(arena, cap)?;
        let r5 = RingBuf::new_in(arena, cap)?;
        let r6 = RingBuf::new_in(arena, cap)?;
        let r7 = RingBuf::new_in(arena, cap)?;

        let make_q = |ring: RingBuf<'a, QueuedDiskOp>| DiskGroupQueue {
            ring,
            live_count: 0,
            vruntime: 0,
            shares: shares_clamped,
            dispatched_ops: 0,
            dispatched_bytes: 0,
        };

        let slot_cap = max_inflight_io.max(1) as usize;
        let queued_keys = arena.alloc_with(slot_cap, |_| QueuedKeyEntry::default())?;
        let inflight_tickets = arena.alloc_with(slot_cap, |_| InflightTicket::default())?;

        Ok(Self {
            cfg,
            groups: [
                make_q(r0),
                make_q(r1),
                make_q(r2),
                make_q(r3),
                make_q(r4),
                make_q(r5),
                make_q(r6),
                make_q(r7),
            ],
            active_mask: 0,
            queued_keys,
            inflight_tickets,
            queued_live: 0,
            inflight_iops: 0,
            inflight_bytes: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.cfg.enabled
    }

    #[must_use]
    #[inline]
    pub const fn queued_count(&self) -> u32 {
        self.queued_live
    }

    #[must_use]
    #[inline]
    pub const fn inflight_iops(&self) -> u32 {
        self.inflight_iops
    }

    #[must_use]
    #[inline]
    pub const fn inflight_bytes(&self) -> u64 {
        self.inflight_bytes
    }

    /// Updates proportional `shares` (`1..=10_000`) for `group`.
    pub fn set_group_shares(&mut self, group: SchedGroupId, group_shares: u16) {
        if let Some(gq) = self.groups.get_mut(group.as_usize()) {
            gq.shares = group_shares.clamp(1, 10_000);
        }
    }

    #[must_use]
    pub fn group_stats(&self, group: SchedGroupId) -> Option<DiskGroupStats> {
        let gq = self.groups.get(group.as_usize())?;
        Some(DiskGroupStats {
            shares: gq.shares,
            vruntime: gq.vruntime,
            queued_ops: gq.live_count as usize,
            dispatched_ops: gq.dispatched_ops,
            dispatched_bytes: gq.dispatched_bytes,
        })
    }

    /// Returns `true` when `op` is a storage data/durability operation governed by `DiskIoScheduler`.
    #[must_use]
    #[inline]
    pub const fn should_schedule(&self, op: &OpDescriptor) -> bool {
        if !self.cfg.enabled {
            return false;
        }

        match *op {
            OpDescriptor::ReadAt { offset, .. } | OpDescriptor::WriteAt { offset, .. } => {
                offset != u64::MAX
            }
            OpDescriptor::Fsync { .. }
            | OpDescriptor::Fallocate { .. }
            | OpDescriptor::Ftruncate { .. } => true,
            _ => false,
        }
    }

    /// Computes `(bytes_ticket, virtual_cost)` for `op`.
    #[must_use]
    #[inline]
    pub fn compute_cost(&self, op: &OpDescriptor, dma_len: u32) -> (u32, u64) {
        let q = u64::from(self.cfg.quantum_bytes.max(512));
        match *op {
            OpDescriptor::ReadAt { len, .. } => {
                let b = len.min(dma_len);
                let virt = u64::from(b).max(q);
                (b.max(512), virt)
            }
            OpDescriptor::WriteAt { len, .. } => {
                let b = len.min(dma_len);
                let base = u64::from(b).max(q);
                let mult = u64::from(self.cfg.write_weight_pct.max(1));
                let virt = base.saturating_mul(mult) / 100;
                (b.max(512), virt.max(1))
            }
            OpDescriptor::Fsync { .. } => {
                let fb = self.cfg.fsync_virtual_bytes.max(512);
                (fb.min(4096), u64::from(fb))
            }
            OpDescriptor::Fallocate { .. } | OpDescriptor::Ftruncate { .. } => (4096, q),
            _ => (0, 1),
        }
    }

    /// Enqueues a staged disk operation into its `SchedGroup`'s fair queue.
    pub fn enqueue(&mut self, view: &StagedOpView<'_, '_>) -> bool {
        self.enqueue_raw(
            view.key,
            view.submission,
            view.dma_ptr,
            view.dma_len,
            view.buf_index,
        )
    }

    /// Enqueues a raw disk operation tuple (also usable directly in standalone Miri tests).
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    pub fn enqueue_raw(
        &mut self,
        key: SlotKey,
        submission: Submission,
        dma_ptr: *mut u8,
        dma_len: u32,
        buf_index: Option<u16>,
    ) -> bool {
        let g_idx = (submission.sched_group as usize).min(MAX_SCHED_GROUPS - 1);
        let (bytes_ticket, virtual_cost) = self.compute_cost(&submission.op, dma_len);
        let min_vrt = self.min_active_vruntime();

        let queued_keys = &*self.queued_keys;
        let Some(gq) = self.groups.get_mut(g_idx) else {
            return false;
        };

        if gq.ring.is_full() && (gq.live_count as usize) < gq.ring.capacity() {
            let old_len = gq.ring.len();
            for _ in 0..old_len {
                let Some(entry) = gq.ring.pop() else {
                    break;
                };

                let is_live = queued_keys
                    .get(entry.key.index() as usize)
                    .is_some_and(|qk| qk.key_raw == entry.key.to_u64());
                if is_live {
                    let _ = gq.ring.try_push(entry);
                }
            }
        }

        let was_empty = gq.live_count == 0;
        if gq
            .ring
            .try_push(QueuedDiskOp {
                key,
                submission,
                dma_addr: dma_ptr.addr(),
                dma_ptr,
                dma_len,
                buf_index,
                bytes_ticket,
                virtual_cost,
            })
            .is_err()
        {
            return false;
        }

        if was_empty
            && let Some(m) = min_vrt
            && (gq.vruntime.wrapping_sub(m) as i64) < 0
        {
            gq.vruntime = m;
        }

        gq.live_count = gq.live_count.saturating_add(1);
        self.active_mask |= 1u8 << g_idx;
        if let Some(q_slot) = self.queued_keys.get_mut(key.index() as usize) {
            *q_slot = QueuedKeyEntry {
                key_raw: key.to_u64(),
                group_idx: g_idx as u8,
            };
        }

        self.queued_live = self.queued_live.wrapping_add(1);
        true
    }

    /// Cancels `key` if it is still queued in userspace (not yet dispatched to kernel SQ).
    /// Returns `true` if cancelled in userspace (`UringReactor` posts synthetic `-ECANCELED` CQE),
    /// or `false` if `key` is already live in the kernel (`UringReactor` sends `ASYNC_CANCEL` SQE).
    pub fn cancel_queued(&mut self, key: SlotKey) -> bool {
        let idx = key.index() as usize;
        let raw = key.to_u64();
        if self
            .inflight_tickets
            .get(idx)
            .is_some_and(|t| t.key_raw == raw)
        {
            return false;
        }

        if let Some(q_slot) = self.queued_keys.get_mut(idx)
            && q_slot.key_raw == raw
        {
            let g_idx = q_slot.group_idx as usize;
            q_slot.key_raw = 0;
            self.queued_live = self.queued_live.saturating_sub(1);

            if let Some(gq) = self.groups.get_mut(g_idx) {
                gq.live_count = gq.live_count.saturating_sub(1);
                if gq.live_count == 0 {
                    self.active_mask &= !(1u8 << g_idx);
                }
            }

            return true;
        }

        false
    }

    /// Returns `true` if an admissible queued disk operation is ready to be popped right now.
    pub fn has_admissible_ready(&mut self) -> bool {
        let Some((_, op)) = self.pick_earliest_vfinish_group() else {
            return false;
        };

        self.can_admit(op.bytes_ticket)
    }

    /// Pops the next admissible [`QueuedDiskOp`] ordered by Virtual Finish-Time WFQ
    /// (`vfinish = vruntime + (virtual_cost * 1024) / shares`) if device IOPS and byte
    /// concurrency budgets allow.
    pub fn pop_admissible(&mut self) -> Option<QueuedDiskOp> {
        let (g_idx, op) = self.pick_earliest_vfinish_group()?;
        if !self.can_admit(op.bytes_ticket) {
            return None;
        }

        let gq = self.groups.get_mut(g_idx)?;
        let popped = gq.ring.pop()?;
        gq.live_count = gq.live_count.saturating_sub(1);
        if gq.live_count == 0 {
            self.active_mask &= !(1u8 << g_idx);
        }

        let sh = u64::from(gq.shares.max(1));
        let delta_vrt = (popped.virtual_cost.saturating_mul(1024) / sh).max(1);
        gq.vruntime = gq.vruntime.wrapping_add(delta_vrt);
        gq.dispatched_ops = gq.dispatched_ops.wrapping_add(1);
        gq.dispatched_bytes = gq
            .dispatched_bytes
            .wrapping_add(u64::from(popped.bytes_ticket));

        let slot_idx = popped.key.index() as usize;
        if let Some(q_slot) = self.queued_keys.get_mut(slot_idx) {
            q_slot.key_raw = 0;
        }

        if let Some(t_slot) = self.inflight_tickets.get_mut(slot_idx) {
            *t_slot = InflightTicket {
                key_raw: popped.key.to_u64(),
                bytes: popped.bytes_ticket,
            };
        }

        self.queued_live = self.queued_live.saturating_sub(1);
        self.inflight_iops = self.inflight_iops.wrapping_add(1);
        self.inflight_bytes = self
            .inflight_bytes
            .saturating_add(u64::from(popped.bytes_ticket));
        Some(popped)
    }

    /// Releases the in-flight IOPS & byte ticket held by `cqe` when a terminal CQE arrives.
    #[inline]
    pub fn on_cqe(&mut self, cqe: Completion) {
        if !self.cfg.enabled || cqe.flags.has_more() {
            return;
        }

        let Some(key) = cqe.slot_key() else {
            return;
        };

        let slot_idx = key.index() as usize;
        let raw = key.to_u64();
        if let Some(ticket) = self.inflight_tickets.get_mut(slot_idx)
            && ticket.key_raw == raw
        {
            let b = ticket.bytes;
            ticket.key_raw = 0;
            ticket.bytes = 0;
            self.inflight_iops = self.inflight_iops.saturating_sub(1);
            self.inflight_bytes = self.inflight_bytes.saturating_sub(u64::from(b));
        }
    }

    #[inline]
    const fn can_admit(&self, bytes_ticket: u32) -> bool {
        if self.inflight_iops == 0 {
            return true;
        }

        if self.inflight_iops >= self.cfg.max_inflight_iops {
            return false;
        }

        self.inflight_bytes.saturating_add(bytes_ticket as u64) <= self.cfg.max_inflight_bytes
    }

    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    fn min_active_vruntime(&self) -> Option<u64> {
        let mut mask = self.active_mask;
        let mut min_v: Option<u64> = None;
        while mask != 0 {
            let g = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(gq) = self.groups.get(g)
                && gq.live_count > 0
            {
                min_v = Some(match min_v {
                    None => gq.vruntime,
                    Some(cur) if (gq.vruntime.wrapping_sub(cur) as i64) < 0 => gq.vruntime,
                    Some(cur) => cur,
                });
            }
        }

        min_v
    }

    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    fn pick_earliest_vfinish_group(&mut self) -> Option<(usize, QueuedDiskOp)> {
        let mut mask = self.active_mask;
        let mut best: Option<(usize, QueuedDiskOp, u64, u16)> = None;
        while mask != 0 {
            let g = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let Some(head) = self.prune_and_peek_group(g) else {
                self.active_mask &= !(1u8 << g);
                continue;
            };

            let Some(gq) = self.groups.get(g) else {
                continue;
            };

            let sh = u64::from(gq.shares.max(1));
            let delta_vrt = (head.virtual_cost.saturating_mul(1024) / sh).max(1);
            let vfinish = gq.vruntime.wrapping_add(delta_vrt);

            match best {
                None => best = Some((g, head, vfinish, gq.shares)),
                Some((_, _, best_vf, best_sh)) => {
                    let diff = vfinish.wrapping_sub(best_vf) as i64;
                    if diff < 0 || (diff == 0 && gq.shares > best_sh) {
                        best = Some((g, head, vfinish, gq.shares));
                    }
                }
            }
        }

        best.map(|(g, op, _, _)| (g, op))
    }

    fn prune_and_peek_group(&mut self, g_idx: usize) -> Option<QueuedDiskOp> {
        let queued_keys = &*self.queued_keys;
        let gq = self.groups.get_mut(g_idx)?;
        while let Some(&front) = gq.ring.as_slices().0.first() {
            let live = queued_keys
                .get(front.key.index() as usize)
                .is_some_and(|qk| qk.key_raw == front.key.to_u64());
            if live {
                return Some(front);
            }

            let _ = gq.ring.pop();
        }

        None
    }
}
