//! Single-shard 5-stage deterministic Linux `io_uring` reactor driving [`ShardExecutor`],
//! calibrated [`DiskIoScheduler`], and [`LinuxUring`].

use core::fmt;
use core::future::Future;

use crate::alloc::Arena;
use crate::collections::FullError;
use crate::io::{Completion, IoPool};
use crate::sys::uring::{
    BufRegMode, KernelCapMask, LinuxUring, ProvidedBufGroup, RemoteWakeHandle, UringConfig,
    UringTier,
};
use crate::time::{Clock, Duration, Instant, OsClock};
use crate::{Errno, Fd};

use super::disk_sched::{DiskIoScheduler, DiskSchedConfig};
use super::sched::SchedGroupId;
use super::scope::TaskHandle;
use super::{RuntimeError, ShardConfig, ShardCtx, ShardExecutor, TickStats};

/// Configuration for building a single-shard [`UringReactor`].
#[derive(Debug, Clone, Copy)]
pub struct UringReactorConfig {
    pub shard: ShardConfig,
    pub uring: UringConfig,
    pub disk_sched: DiskSchedConfig,
    pub max_polls_per_tick: usize,
    pub max_reap_per_tick: usize,
}

impl UringReactorConfig {
    #[must_use]
    pub const fn new(shard: ShardConfig) -> Self {
        let max_io = if shard.max_inflight_io < 8 {
            8
        } else {
            shard.max_inflight_io
        };
        Self {
            shard,
            uring: UringConfig::new(max_io, shard.max_inflight_io),
            disk_sched: DiskSchedConfig::calibrated_nvme(),
            max_polls_per_tick: 512,
            max_reap_per_tick: 256,
        }
    }

    #[must_use]
    #[inline]
    pub const fn with_cap_mask(mut self, mask: KernelCapMask) -> Self {
        self.uring.cap_mask = mask;
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_disk_sched(mut self, disk_sched: DiskSchedConfig) -> Self {
        self.disk_sched = disk_sched;
        self
    }
}

#[allow(unsafe_code)]
fn remote_wake_uring_trampoline(ctx: *const ()) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: `ctx` points to `&'a RemoteWakeHandle` (`Sync`, containing only `AtomicI32` fields)
    // carved in `Arena<'a>`; never aliases `&mut LinuxUring<'a>`.
    let handle = unsafe { &*ctx.cast::<RemoteWakeHandle>() };
    let _ = handle.wake();
}

/// Complete single-shard Linux `io_uring` reactor executing the 5-stage deterministic tick loop.
pub struct UringReactor<'a> {
    executor: ShardExecutor<'a>,
    ring: &'a mut LinuxUring<'a>,
    disk_sched: DiskIoScheduler<'a>,
    clock: OsClock,
    cqe_scratch: &'a mut [Completion],
    max_polls_per_tick: usize,
    max_reap_per_tick: usize,
    synced_groups: u8,
    pending_orphan_closes: u32,
}

impl fmt::Debug for UringReactor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UringReactor")
            .field("tier", &self.ring.tier())
            .field("executor", &self.executor)
            .field("disk_sched", &self.disk_sched)
            .finish()
    }
}

impl Drop for UringReactor<'_> {
    fn drop(&mut self) {
        self.shutdown_and_drain();
    }
}

impl<'a> UringReactor<'a> {
    /// Probes kernel `io_uring` support and carves a complete `UringReactor` from `arena`.
    pub fn new_in(
        arena: &mut Arena<'a>,
        clock: OsClock,
        mut cfg: UringReactorConfig,
    ) -> Result<Self, RuntimeError> {
        if cfg.shard.initial_now == Instant::EPOCH {
            cfg.shard.initial_now = clock.now();
        }
        cfg.uring.max_inflight_ops = cfg.uring.max_inflight_ops.max(cfg.shard.max_inflight_io);

        // Probe and construct `LinuxUring` FIRST so `ENOSYS` fails cleanly before registering globals.
        let ring_val = LinuxUring::new_in(arena, cfg.uring)?;
        let ring = arena.alloc_val(ring_val)?;

        let executor = match ShardExecutor::new_in(arena, cfg.shard) {
            Ok(ex) => ex,
            Err(err) => {
                ring.shutdown_ring();
                return Err(err);
            }
        };

        let disk_sched = match DiskIoScheduler::new_in(
            arena,
            cfg.shard.max_inflight_io,
            cfg.shard.default_shares,
            cfg.disk_sched,
        ) {
            Ok(ds) => ds,
            Err(err) => {
                ring.shutdown_ring();
                return Err(RuntimeError::Alloc(err));
            }
        };

        let reap_cap = cfg.max_reap_per_tick.clamp(16, 512);
        let cqe_scratch = match arena.alloc_with(reap_cap, |_| Completion {
            user_data: 0,
            result: Ok(0),
            flags: crate::io::CompletionFlags::NONE,
        }) {
            Ok(s) => s,
            Err(err) => {
                ring.shutdown_ring();
                return Err(RuntimeError::Alloc(err));
            }
        };

        let wake_ptr = core::ptr::from_ref(ring.remote_wake_handle()).cast::<()>();
        executor.set_remote_wake_notify(remote_wake_uring_trampoline, wake_ptr);

        Ok(Self {
            executor,
            ring,
            disk_sched,
            clock,
            cqe_scratch,
            max_polls_per_tick: cfg.max_polls_per_tick.max(1),
            max_reap_per_tick: reap_cap,
            synced_groups: 1,
            pending_orphan_closes: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn ctx(&self) -> ShardCtx<'a> {
        self.executor.ctx()
    }

    #[must_use]
    #[inline]
    pub const fn tier(&self) -> UringTier {
        self.ring.tier()
    }

    #[must_use]
    #[inline]
    pub const fn raw_ring_fd(&self) -> Fd {
        self.ring.raw_ring_fd()
    }

    #[must_use]
    #[inline]
    pub const fn ring(&self) -> &LinuxUring<'a> {
        self.ring
    }

    #[inline]
    pub const fn ring_mut(&mut self) -> &mut LinuxUring<'a> {
        self.ring
    }

    #[must_use]
    #[inline]
    pub const fn executor(&self) -> &ShardExecutor<'a> {
        &self.executor
    }

    #[inline]
    pub const fn executor_mut(&mut self) -> &mut ShardExecutor<'a> {
        &mut self.executor
    }

    #[must_use]
    #[inline]
    pub const fn disk_scheduler(&self) -> &DiskIoScheduler<'a> {
        &self.disk_sched
    }

    #[inline]
    pub const fn disk_scheduler_mut(&mut self) -> &mut DiskIoScheduler<'a> {
        &mut self.disk_sched
    }

    #[inline]
    pub const fn provided_buf_group_mut(&mut self) -> Option<&mut ProvidedBufGroup<'a>> {
        self.ring.provided_buf_group_mut()
    }

    /// Registers `pool` with the underlying `LinuxUring` (`PinnedFixed` or `UnpinnedFallback`),
    /// statically requiring `pool` to live at least as long as `'a`.
    pub fn register_io_pool(&mut self, pool: &'a IoPool<'a>) -> Result<BufRegMode, Errno> {
        self.ring.register_io_pool(pool)
    }

    /// Clones locked buffer registrations from `src_ring` (6.13+) or falls back to `register_io_pool`.
    pub fn clone_or_register_io_pool(
        &mut self,
        src_ring: &LinuxUring<'_>,
        pool: &'a IoPool<'a>,
    ) -> Result<BufRegMode, Errno> {
        self.ring.clone_or_register_io_pool(src_ring, pool)
    }

    /// Spawns a shard-local task onto the default `SchedGroup`.
    #[inline]
    pub fn spawn<F>(&self, fut: F) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.executor.ctx().spawn(fut)
    }

    /// Returns `true` when all tasks, staged ops, disk queues, `Zombie` cancellations, and orphan
    /// closes have completely drained.
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.executor.ctx().active_tasks() == 0
            && self.executor.staged_io_count() == 0
            && self.executor.inflight_or_zombie_io() == 0
            && self.disk_sched.queued_count() == 0
            && self.executor.peek_orphaned_open().is_none()
            && self.pending_orphan_closes == 0
            && !self.ring.has_pending_cqes_or_overflow()
            && self.ring.pending_sqes() == 0
    }

    /// Executes one full 5-stage deterministic reactor tick.
    pub fn tick(&mut self, allow_block: bool) -> Result<TickStats, Errno> {
        // Stage 1: Sample vDSO clock once & batch-expire due `TimerWheel` timers.
        let now = self.clock.now();
        let expired_timers = self.executor.advance_time(now);

        // Stage 2: Reap kernel & synthetic CQEs (bounded by `ms_nodes` headroom) + close orphaned fds.
        let reaped_cqes = self.reap_stage()?;

        // Stage 3: Poll runnable tasks ordered by `SchedGroup` `vruntime` + 64-op `Coop` budget.
        self.sync_sched_group_shares();
        let (polled_tasks, completed_tasks) =
            self.executor.poll_ready_tasks(self.max_polls_per_tick);

        // Stage 4: Batch-flush cancellations, staged ops, and admissible `DiskIoScheduler` tickets.
        let flushed_io = self.flush_stage()?;

        // Stage 5: Single `io_uring_enter` syscall (non-blocking if work remains, or timed wait).
        self.enter_stage(allow_block)?;

        Ok(TickStats {
            expired_timers,
            reaped_cqes,
            polled_tasks,
            completed_tasks,
            flushed_io,
        })
    }

    /// Drives the reactor loop until all tasks, in-flight I/O, and `Zombie` cancellations complete.
    pub fn run_until_done(&mut self) -> Result<u64, Errno> {
        let mut ticks = 0u64;
        while !self.is_quiescent() {
            let _ = self.tick(true)?;
            ticks = ticks.wrapping_add(1);
        }
        Ok(ticks)
    }

    /// Synchronously cancels all remaining tasks and drains every in-flight kernel DMA operation,
    /// `OpSidecar`, `Zombie` buffer lease, and internal ring SQE before closing `ring_fd` so the
    /// kernel can never write into reused/unmapped `Arena` or `IoPool` memory after teardown.
    pub fn shutdown_and_drain(&mut self) {
        self.executor.clear_remote_wake_notify();
        self.executor.cancel_all_tasks_for_shutdown();

        let mut cancelled_internal = false;
        let mut guard_rounds = 0u32;

        loop {
            let _ = self.drain_cancel_requests();
            let _ = self.drain_orphaned_opens();

            if !cancelled_internal
                && self.executor.peek_cancel_request().is_none()
                && (!self.ring.has_internal_inflight()
                    || self.ring.cancel_internal_sqes_for_shutdown())
            {
                cancelled_internal = true;
            }

            let _ = self.reap_stage();

            let done = self.executor.inflight_or_zombie_io() == 0
                && self.executor.peek_cancel_request().is_none()
                && self.executor.peek_orphaned_open().is_none()
                && self.pending_orphan_closes == 0
                && !self.ring.has_pending_cqes_or_overflow()
                && !self.ring.has_internal_inflight();

            if done {
                self.ring.shutdown_ring();
                return;
            }

            guard_rounds = guard_rounds.saturating_add(1);
            if guard_rounds > 500 {
                // Pathological hung kernel device (> 5s): keep `ring_fd` + mappings alive rather
                // than unmapping/reusing memory under active kernel DMA.
                self.ring.leak_on_wedged_shutdown();
                return;
            }

            let _ = self
                .ring
                .submit_and_wait(1, Some(Duration::from_millis_saturating(10)));
        }
    }

    fn drain_orphaned_opens(&mut self) -> Result<(), Errno> {
        while let Some(orphan) = self.executor.peek_orphaned_open() {
            if self.ring.sq_space_remaining() == 0 {
                match self.ring.submit_nonblocking() {
                    Ok(_) => {}
                    Err(Errno::EBUSY) => break,
                    Err(err) => return Err(err),
                }
            }
            let Some(staged_sqe) = self.ring.try_close_orphaned_open(orphan) else {
                break;
            };
            let _ = self.executor.pop_orphaned_open();
            if staged_sqe {
                self.pending_orphan_closes = self.pending_orphan_closes.wrapping_add(1);
            }
        }
        Ok(())
    }

    fn drain_cancel_requests(&mut self) -> Result<usize, Errno> {
        let mut pushed = 0usize;
        while let Some(cancel_key) = self.executor.peek_cancel_request() {
            if self.disk_sched.cancel_queued(cancel_key) {
                if self.ring.push_synthetic_cqe(Completion::for_key(
                    cancel_key,
                    Err(Errno::ECANCELED),
                    crate::io::CompletionFlags::NONE,
                )) {
                    let _ = self.executor.consume_cancel_request();
                    continue;
                }
                // `synthetic_cqes` temporarily full; wait until next reap pass.
                break;
            }
            if self.ring.sq_space_remaining() == 0 {
                match self.ring.submit_nonblocking() {
                    Ok(_) => {}
                    Err(Errno::EBUSY) => break,
                    Err(err) => return Err(err),
                }
            }
            if self.ring.push_async_cancel(cancel_key) {
                let _ = self.executor.consume_cancel_request();
                pushed = pushed.wrapping_add(1);
            } else {
                break;
            }
        }
        Ok(pushed)
    }

    fn reap_stage(&mut self) -> Result<usize, Errno> {
        if self.ring.cq_overflow_count() > 0 {
            return Err(Errno::ENOMEM);
        }
        let _ = self.executor.drain_external_wakers();
        let ms_headroom = self.executor.available_multishot_nodes();
        let budget = self.max_reap_per_tick.min(ms_headroom.max(1));
        let mut total_reaped = 0usize;

        while total_reaped < budget {
            let rem = budget
                .wrapping_sub(total_reaped)
                .min(self.cqe_scratch.len());
            let Some(buf_window) = self.cqe_scratch.get_mut(..rem) else {
                break;
            };
            let n = self.ring.reap_batch(buf_window)?;
            if n == 0 {
                break;
            }
            if let Some(got) = buf_window.get(..n) {
                for &cqe in got {
                    if cqe.user_data == Completion::INTERNAL_ORPHAN_CLOSE_USER_DATA {
                        self.pending_orphan_closes = self.pending_orphan_closes.saturating_sub(1);
                    } else {
                        self.disk_sched.on_cqe(cqe);
                    }
                }
                let _ = self.executor.reap_completions(got);
            }
            total_reaped = total_reaped.wrapping_add(n);
            if n < rem {
                break;
            }
        }

        self.drain_orphaned_opens()?;
        Ok(total_reaped)
    }

    fn sync_sched_group_shares(&mut self) {
        if !self.disk_sched.is_enabled() {
            return;
        }
        let grp_cnt = self.executor.ctx().sched_group_count();
        while self.synced_groups < grp_cnt {
            if let Some(gid) = SchedGroupId::from_raw(self.synced_groups)
                && let Some((cfg, _, _, _)) = self.executor.ctx().sched_group_stats(gid)
            {
                self.disk_sched.set_group_shares(gid, cfg.shares);
            }
            self.synced_groups = self.synced_groups.wrapping_add(1);
        }
    }

    fn flush_stage(&mut self) -> Result<usize, Errno> {
        let mut pushed = self.drain_cancel_requests()?;

        while self.executor.staged_io_count() > 0 {
            if !self.disk_sched.is_enabled() && self.ring.sq_space_remaining() == 0 {
                match self.ring.submit_nonblocking() {
                    Ok(_) => {}
                    Err(Errno::EBUSY) => break,
                    Err(err) => return Err(err),
                }
                if self.ring.sq_space_remaining() == 0 {
                    break;
                }
            }
            let batch_limit = if self.disk_sched.is_enabled() {
                64
            } else {
                self.ring.sq_space_remaining().min(64)
            };
            if batch_limit == 0 {
                break;
            }

            let mut stalled = false;
            let ring = &mut *self.ring;
            let ds = &mut self.disk_sched;
            let n = self.executor.try_flush_staged_io(batch_limit, |view| {
                if ds.should_schedule(&view.submission.op) {
                    if ds.enqueue(&view) {
                        true
                    } else {
                        stalled = true;
                        false
                    }
                } else {
                    if ring.sq_space_remaining() == 0 {
                        let _ = ring.submit_nonblocking();
                    }
                    if ring.push_staged_op(&view) {
                        pushed = pushed.wrapping_add(1);
                        true
                    } else {
                        stalled = true;
                        false
                    }
                }
            });
            if n == 0 || stalled {
                break;
            }
        }

        if self.disk_sched.is_enabled() {
            while self.disk_sched.has_admissible_ready() {
                if self.ring.sq_space_remaining() == 0 {
                    match self.ring.submit_nonblocking() {
                        Ok(_) => {}
                        Err(Errno::EBUSY) => break,
                        Err(err) => return Err(err),
                    }
                    if self.ring.sq_space_remaining() == 0 {
                        break;
                    }
                }
                let Some(op) = self.disk_sched.pop_admissible() else {
                    break;
                };
                if self.ring.push_raw_op(
                    op.key,
                    &op.submission,
                    op.dma_ptr,
                    op.dma_len,
                    op.buf_index,
                ) {
                    pushed = pushed.wrapping_add(1);
                } else {
                    // Re-enqueue so the ticket is never lost if `synthetic_cqes` was full.
                    self.disk_sched.on_cqe(Completion::for_key(
                        op.key,
                        Err(Errno::EAGAIN),
                        crate::io::CompletionFlags::NONE,
                    ));
                    let _ = self.disk_sched.enqueue_raw(
                        op.key,
                        op.submission,
                        op.dma_ptr,
                        op.dma_len,
                        op.buf_index,
                    );
                    break;
                }
            }
        }

        self.drain_orphaned_opens()?;
        Ok(pushed)
    }

    fn enter_stage(&mut self, allow_block: bool) -> Result<(), Errno> {
        let has_local_work = self.executor.ctx().runnable_tasks() > 0
            || self.executor.has_pending_external_wakers()
            || self.ring.has_pending_cqes_or_overflow();

        if !allow_block || has_local_work {
            if self.ring.needs_kernel_enter() {
                match self.ring.submit_nonblocking() {
                    Ok(_) | Err(Errno::EBUSY) => {}
                    Err(err) => return Err(err),
                }
            }
            return Ok(());
        }

        let live_io = self.executor.inflight_or_zombie_io();
        let active_tasks = self.executor.ctx().active_tasks();
        if active_tasks == 0
            && live_io == 0
            && self.pending_orphan_closes == 0
            && self.executor.peek_orphaned_open().is_none()
        {
            if self.ring.needs_kernel_enter() {
                match self.ring.submit_nonblocking() {
                    Ok(_) | Err(Errno::EBUSY) => {}
                    Err(err) => return Err(err),
                }
            }
            return Ok(());
        }

        let wait_timeout = if active_tasks == 0 {
            Some(Duration::from_millis_saturating(20))
        } else if let Some(exp) = self.executor.next_timer_expiry() {
            let cur_now = self.clock.now();
            exp.checked_duration_since(cur_now).or(Some(Duration::ZERO))
        } else {
            None
        };

        match self.ring.submit_and_wait(1, wait_timeout) {
            Ok(_) | Err(Errno::EBUSY) => Ok(()),
            Err(err) => Err(err),
        }
    }
}
