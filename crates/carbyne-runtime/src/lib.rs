#![no_std]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]
// Thread-per-core share-nothing tasks and futures are intentionally `!Send`.
#![allow(clippy::future_not_send)]

//! Zero-heap thread-per-core cooperative executor, `SchedGroup` `vruntime` `QoS`, deadline-first
//! combinators, `io_uring` reactor, sharded runtime, sync, threads, signals, processes, and tracing.

pub mod debug;
pub mod disk_sched;
mod observe;
pub mod platform;
pub mod sched;
pub mod scope;
pub mod sync;
pub mod task;
pub mod trace;
pub mod waker;

use core::cell::{Cell, OnceCell, RefCell, UnsafeCell};
use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::Ordering;
use core::task::{Context, Poll, Waker};

use carbyne_alloc::{Align, AllocError, Arena, Gauge};
use carbyne_collections::{CapError, FullError, InlineVec, RingBuf, SlotKey, SlotMap};
use carbyne_io::{
    CancelAction, Completion, CompletionDisposition, CompletionFlags, DirCap, DmaResource, FileCap,
    FileStat, InFlightSlotState, InFlightTable, Interest, IoBuf, IoPool, IoRole, OpDescriptor,
    RawIoHandle, SendAllError, ShardId, ShutdownHow, StageError, StageErrorKind, StagedOpView,
    Submission, TcpConn, TcpListenerCap, UdpSock,
};
use carbyne_net::SocketAddr;
use carbyne_ops::ShardTelemetry;
use carbyne_path::{
    FallocateMode, FileMode, IntoPathSlice, LeafName, OpenHow, RenameFlags, UnlinkFlags,
};
use carbyne_rand::{Rng, Seed};
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::{Deadline, Duration, Instant, TimerToken, TimerWheel, TimerWheelError};

pub use carbyne_ops as ops;
pub use carbyne_sys::topology::{CoreInfo, SINGLE_SHARD_TOPOLOGY, TopologyConfig, TopologyMap};
pub use debug::{
    __CARBYNE_DEBUG_ROOT, DEBUG_ROOT_MAGIC, DEBUG_ROOT_VERSION, DebugRoot, Log2Hist,
    MAX_DEBUG_SHARDS, ShardDebugHeader, TaskExecState, TaskHeader, WaitKind, WaitReason,
};
pub use disk_sched::{DiskGroupStats, DiskIoScheduler, DiskSchedConfig, QueuedDiskOp};
pub use platform::*;
pub use sched::{
    DEFAULT_COOP_BUDGET, DEFAULT_TASK_QUOTA, MAX_SCHED_GROUPS, MIN_COOP_OP_COST_NS,
    SchedGroupConfig, SchedGroupId, shares,
};
pub use scope::{
    Either, IoFuture, IoMultishot, Sleep, TaskHandle, TaskScope, YieldNow, race, send_all_on_conn,
    with_deadline,
};
pub use task::{
    InlineSlabConfig, MAX_INLINE_TASK_BYTES, MEDIUM_TASK_BYTES, SMALL_TASK_BYTES, TASK_SLAB_ALIGN,
    TaskId, TaskPool,
};
#[cfg(feature = "explore")]
pub use waker::ExploreWakerTable;
pub use waker::RemoteWakeNotify;

/// Active `IoPool` buffer registration mode reported by [`OsReactor::register_io_pool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BufRegMode {
    /// No `IoPool` registered yet (or backend uses standard user-space DMA buffers).
    None,

    /// Fixed buffers registered and pinned in kernel (`IORING_REGISTER_BUFFERS`).
    PinnedFixed,

    /// Fixed buffers cloned lock-free from a sibling shard (`IORING_REGISTER_CLONE_BUFFERS`).
    ClonedFixed,

    /// Unpinned fallback when `RLIMIT_MEMLOCK` rejects fixed-buffer pinning.
    UnpinnedFallback,
}

/// Explicit reactor timer-coalescing policy (required on every reactor config; no hidden default).
///
/// Server and latency-critical shards select [`TimerPrecision::Precise`]; client and
/// battery-powered targets select [`TimerPrecision::Coalesced`] with an explicit leeway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerPrecision {
    /// Wake as close to the requested deadline as the OS allows (`PR_SET_TIMERSLACK(1)` on Linux;
    /// `NOTE_CRITICAL` on Darwin).
    Precise,
    /// Allow the OS and simulator to coalesce timer wakeups up to `leeway` late to conserve power.
    Coalesced { leeway: Duration },
}

use observe::{ShardObserver, UNTIMED, is_on_file};
use sched::GroupScheduler;
use task::{
    ErasedDropFn, ErasedPollFn, InlineTaskSlabs, ReadyItem, SlabOrigin, TaskPoolCommon, TaskVtable,
    poll_erased, task_vtable_for,
};
use waker::{WakerPage, WakerTable};

pub(crate) type ScopeKey = SlotKey;

const NONE_U32: u32 = u32::MAX;

/// Custom simulation fault-decision hook for `ctx.buggify("site")`.
pub trait BuggifyHook {
    fn eval(&self, site: &'static str, rng: &mut Rng) -> bool;
}

/// Errors returned when constructing a [`ShardExecutor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeError {
    ZeroCapacity,
    Timer(TimerWheelError),
    Alloc(AllocError),
    UnsupportedKernel,
    NotInitialized,
}

impl From<AllocError> for RuntimeError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCapacity => f.write_str("runtime capacity must be non-zero"),
            Self::Timer(e) => write!(f, "runtime timer wheel error: {e}"),
            Self::Alloc(e) => write!(f, "runtime allocation failed: {e}"),
            Self::UnsupportedKernel => f.write_str("kernel lacks required io_uring features"),
            Self::NotInitialized => {
                f.write_str("hosted runtime requires carbyne_sys::os::embed::attach() first")
            }
        }
    }
}

impl core::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Timer(e) => Some(e),
            Self::Alloc(e) => Some(e),
            Self::ZeroCapacity | Self::UnsupportedKernel | Self::NotInitialized => None,
        }
    }
}

impl From<TimerWheelError> for RuntimeError {
    #[inline]
    fn from(err: TimerWheelError) -> Self {
        Self::Timer(err)
    }
}

/// Lifecycle event delivered to a shard after an OS suspension/resume jump.
///
/// Emitted when `ClockId::Boot` diverges from `ClockId::Monotonic` past the configured threshold,
/// or on deterministic `SimEngine::suspend_node` recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifecycleEvent {
    /// Execution resumed after a suspension interval of `gap` during which monotonic uptime
    /// paused while boot/wall time advanced.
    Resumed { gap: Duration },
}

/// Pure suspension-jump detector comparing `ClockId::Boot` and `ClockId::Monotonic` deltas.
///
/// Returns `Some(gap)` when `(now_boot - prev_boot) - (now_mono - prev_mono) >= threshold_ns`
/// (with `threshold_ns > 0`).
#[must_use]
#[inline]
pub const fn detect_suspension_gap(
    prev_mono_ns: u64,
    prev_boot_ns: u64,
    now_mono_ns: u64,
    now_boot_ns: u64,
    threshold_ns: u64,
) -> Option<Duration> {
    if threshold_ns == 0 {
        return None;
    }

    let mono_delta = now_mono_ns.saturating_sub(prev_mono_ns);
    let boot_delta = now_boot_ns.saturating_sub(prev_boot_ns);
    let gap_ns = boot_delta.saturating_sub(mono_delta);
    if gap_ns >= threshold_ns {
        Some(Duration::from_nanos(gap_ns))
    } else {
        None
    }
}

/// Configuration for carving a [`ShardExecutor`] from a pre-faulted [`Arena`].
#[derive(Debug, Clone, Copy)]
pub struct ShardConfig {
    pub node_id: u16,
    pub shard_id: ShardId,
    pub max_tasks: u32,
    pub max_scopes: u32,
    pub inline_slabs: InlineSlabConfig,
    /// Concurrent sleeps and `sync` deadlines. Deadlines on I/O do not count: each task and
    /// each in-flight operation has its own timer slot.
    pub max_timers: u32,
    pub timer_tick: Duration,
    pub max_inflight_io: u32,
    pub initial_now: Instant,
    pub seed: Seed,
    pub default_shares: u16,
    pub coop_budget: u16,
    pub pure_virtual_vruntime: bool,
    pub register_debug_root: bool,
    pub cpu_clock_fn: Option<fn() -> u64>,
    /// Minimum `Boot - Monotonic` divergence required to emit [`LifecycleEvent::Resumed`].
    pub resume_gap_threshold: Duration,
    /// How many [`IoRole::Admit`] completions a tick lets in.
    ///
    /// Completions the tick has already handled for work in progress count against it, down
    /// to a floor of one eighth, so admissions always advance. Zero turns admission control
    /// off: every completion is handled as it is reaped.
    pub admit_per_tick: u32,
}

impl ShardConfig {
    /// Small enough that the requests a tick lets in are finished while their state is still
    /// cached, large enough that a tick still batches its system call.
    pub const DEFAULT_ADMIT_PER_TICK: u32 = 64;

    /// Standard shard configuration with sensible bounded capacities and deterministic `seed`.
    #[must_use]
    pub const fn new(shard_id: ShardId, seed: Seed) -> Self {
        Self {
            node_id: 0,
            shard_id,
            max_tasks: 256,
            max_scopes: 64,
            inline_slabs: InlineSlabConfig::new(192, 48, 16),
            max_timers: 256,
            timer_tick: Duration::from_micros_saturating(10),
            max_inflight_io: 256,
            initial_now: Instant::EPOCH,
            seed,
            default_shares: shares::DEFAULT,
            coop_budget: DEFAULT_COOP_BUDGET,
            pure_virtual_vruntime: false,
            register_debug_root: true,
            cpu_clock_fn: None,
            resume_gap_threshold: Duration::from_secs_saturating(1),
            admit_per_tick: Self::DEFAULT_ADMIT_PER_TICK,
        }
    }
}

/// Work performed during one deterministic reactor tick.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickStats {
    pub expired_timers: usize,
    pub reaped_cqes: usize,
    pub polled_tasks: usize,
    pub completed_tasks: usize,
    pub flushed_io: usize,
}

const META_QUEUED: u8 = 1 << 0;
const META_RUNNING: u8 = 1 << 1;
const META_CANCEL_REQ: u8 = 1 << 2;
const META_EXT_JOIN: u8 = 1 << 3;
const META_JOIN_WAITER: u8 = 1 << 4;
const META_SCOPED: u8 = 1 << 5;
const META_HAS_COLD: u8 = META_EXT_JOIN | META_JOIN_WAITER | META_SCOPED;

#[repr(C, align(32))]
#[derive(Clone, Copy)]
struct TaskMeta<'a> {
    frame_ptr: *mut (),
    vtable: &'static TaskVtable,
    pool_common: Option<&'a TaskPoolCommon<'a>>,
    slab_idx: u32,
    origin: SlabOrigin,
    group: SchedGroupId,
    flags: u8,
    _pad: u8,
}

const _: () = assert!(size_of::<TaskMeta<'_>>() == 32);

#[derive(Clone, Copy)]
struct TaskColdMeta {
    join_waiter_task: Option<SlotKey>,
    scope_key: Option<ScopeKey>,
    scope_prev: Option<SlotKey>,
    scope_next: Option<SlotKey>,
}

impl TaskColdMeta {
    const EMPTY: Self = Self {
        join_waiter_task: None,
        scope_key: None,
        scope_prev: None,
        scope_next: None,
    };
}

struct ScopeEntry {
    head: Option<SlotKey>,
    live_count: u32,
    waiter_task: Option<SlotKey>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NextJob<'a> {
    key: SlotKey,
    frame_ptr: *mut (),
    poll_fn: ErasedPollFn,
    waker: &'a Waker,
}

struct ExecCore<'a> {
    tasks: SlotMap<'a, TaskMeta<'a>>,
    cold_meta: &'a mut [TaskColdMeta],
    join_ext_wakers: &'a mut [Option<Waker>],
    scopes: SlotMap<'a, ScopeEntry>,
    scope_ext_wakers: &'a mut [Option<Waker>],
    sched: GroupScheduler<'a>,
    slabs: &'a InlineTaskSlabs<'a>,
    headers: &'a mut [TaskHeader],
    wakers: WakerTable<'a>,
}

#[derive(Clone, Copy)]
struct TimerWaiterSlot {
    waiter_task: Option<SlotKey>,
    active_gen: u32,
    fired_gen: u32,
    class: TimerClass,
}

/// Which budget a timer is charged to.
///
/// The wheel holds `max_timers + max_inflight_io + max_tasks` slots. An in-flight I/O operation
/// has at most one deadline timer and a task slot at most one alarm, so `Io` and `Alarm` timers
/// always fit and only `Task` timers can run out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimerClass {
    /// Sleeps and deadlines on `sync` primitives; bounded by `ShardConfig::max_timers`.
    Task,
    /// The deadline of one in-flight I/O operation awaited outside a task.
    Io,
    /// The alarm one task shares between its I/O deadlines.
    Alarm,
}

/// The one timer a task keeps armed for the I/O deadlines it is waiting on.
///
/// A connection starts an operation with a deadline for every request and response. Arming
/// and cancelling a timer for each costs more than the operation's own bookkeeping, and the
/// deadlines almost never expire. The alarm stays armed across operations instead: it is
/// re-armed only when it fires or when a deadline falls before it.
#[derive(Clone, Copy)]
struct TaskAlarm {
    owner: Option<SlotKey>,
    token: Option<TimerToken>,
    at: Instant,
}

struct TimerCore<'a> {
    wheel: TimerWheel<'a>,
    slots: &'a mut [TimerWaiterSlot],
    ext_wakers: &'a mut [Option<Waker>],
    /// Indexed by task slot.
    alarms: &'a mut [TaskAlarm],
    task_timers: u32,
    task_cap: u32,
    gauge: Gauge<'a>,
}

const FAST_OUT_NONE: u8 = 0;
const FAST_OUT_YIELD: u8 = 1;
const FAST_OUT_WAIT: u8 = 2;
const FAST_OUT_DONE: u8 = 3;

/// How many jobs ahead of the one being polled a fast burst prefetches.
const FAST_BURST_PREFETCH_AHEAD: usize = 4;

struct FastBurstState {
    items: [ReadyItem; 64],
    raw_ring_consumed: [u8; 64],
    outcomes: [u8; 64],
    prior_yield_passes: u32,
    job_count: u8,
    cur_idx: u8,
    has_tombstones: bool,
    from_nursery: bool,
}

impl FastBurstState {
    const fn new() -> Self {
        Self {
            items: [ReadyItem::EMPTY; 64],
            raw_ring_consumed: [0; 64],
            outcomes: [FAST_OUT_NONE; 64],
            prior_yield_passes: 0,
            job_count: 0,
            cur_idx: 0,
            has_tombstones: false,
            from_nursery: false,
        }
    }
}

/// Interior shard state allocated in `Arena<'a>` and shared across `!Send` [`ShardCtx`] handles.
///
/// `#[repr(C, align(64))]` packs all hot per-poll scalar `Cell`s into the first 64-byte cache line.
#[repr(C, align(64))]
pub(crate) struct ShardState<'a> {
    current_task_raw: Cell<u64>,
    cached_now: Cell<Instant>,
    current_span: Cell<u64>,
    contexts_slice: &'a [UnsafeCell<Context<'a>>],
    waker_page: &'a WakerPage<'a>,
    debug_header: &'a ShardDebugHeader,
    coop_remaining: Cell<u16>,
    coop_budget_cfg: u16,
    node_id: u16,
    shard_id: ShardId,
    current_group: Cell<SchedGroupId>,
    self_yielded: Cell<bool>,
    in_fast_burst: Cell<bool>,
    nursery_len: Cell<u8>,
    pure_virtual_vruntime: bool,
    buggify_enabled: Cell<bool>,
    exec_borrowed: Cell<bool>,
    driving: Cell<bool>,
    crashed: Cell<bool>,
    next_sync_id: Cell<u32>,
    next_direct_gen: Cell<u32>,
    cpu_clock_fn: Option<fn() -> u64>,
    buggify_prob_ppm: Cell<u32>,
    buggify_hook: Cell<Option<&'a dyn BuggifyHook>>,
    resume_epoch: Cell<u64>,
    last_resume_gap: Cell<Option<Duration>>,
    pending_lifecycle: Cell<Option<LifecycleEvent>>,

    topology: Cell<&'a TopologyMap>,

    debug_slot: Cell<Option<usize>>,
    slabs: &'a InlineTaskSlabs<'a>,
    exec: UnsafeCell<ExecCore<'a>>,
    fast_burst: UnsafeCell<FastBurstState>,
    timers: RefCell<TimerCore<'a>>,
    io: RefCell<InFlightTable<'a, 'a>>,
    admission: RefCell<Admission<'a>>,
    rng: RefCell<Rng>,

    observer: OnceCell<ShardObserver<'a>>,
    /// When the file operation in each slot of `io` was staged, or [`UNTIMED`].
    io_started: &'a [Cell<Instant>],
}

/// One reaped [`IoRole::Admit`] completion waiting to be let in.
#[derive(Clone, Copy)]
struct Deferred {
    cqe: Completion,
    /// Reaped from the kernel, which wrote the bytes its result reports.
    kernel: bool,
}

/// Admissions the shard has reaped but not yet let in, oldest first.
///
/// Letting every admission in as it arrives spreads a busy shard over all its connections at
/// once: each request waits behind every other between its steps, and by the time a step
/// runs, the request's buffers, task frame and socket have left the cache. Holding
/// admissions back keeps the work in progress small enough to finish while it is cached.
struct Admission<'a> {
    queue: RingBuf<'a, Deferred>,
    per_tick: u32,
    /// Completions handled as they were reaped since the last admission pass.
    handled: u32,
    /// Admissions that have had to wait, over the shard's life.
    waited: u64,
    gauge: Gauge<'a>,
}

impl Admission<'_> {
    /// How many admissions the next pass lets in.
    fn quota(&self) -> usize {
        let floor = self.per_tick.div_ceil(8);
        self.per_tick.saturating_sub(self.handled).max(floor) as usize
    }
}

#[cold]
#[inline(never)]
fn borrow_violation_abort() -> ! {
    let _ = carbyne_sys::write_stderr_all(b"carbyne::rt re-entrant borrow violation\n");
    carbyne_sys::exit(134)
}

impl<'a> ShardState<'a> {
    #[cold]
    fn task_refused(&self) {
        if let Some(observer) = self.observer.get() {
            observer.task_refused();
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    fn with_exec<R, F: FnOnce(&mut ExecCore<'a>) -> R>(&self, f: F) -> R {
        if self.in_fast_burst.get() {
            self.sync_fast_burst_cold();
        }

        if self.nursery_len.get() != 0 {
            self.flush_nursery_cold();
        }

        if self.exec_borrowed.replace(true) {
            borrow_violation_abort();
        }

        // SAFETY: `!Send` shard-local single-threaded access enforced by release-active `exec_borrowed`.
        let out = f(unsafe { &mut *self.exec.get() });
        self.exec_borrowed.set(false);
        out
    }

    #[inline]
    #[allow(unsafe_code)]
    fn with_exec_and_fast_burst<R, F: FnOnce(&mut ExecCore<'a>, &mut FastBurstState) -> R>(
        &self,
        f: F,
    ) -> R {
        if self.in_fast_burst.get() {
            self.sync_fast_burst_cold();
        }

        if self.exec_borrowed.replace(true) {
            borrow_violation_abort();
        }

        // SAFETY: Single-threaded `!Send` shard enforced by `exec_borrowed`; `in_fast_burst` is `false`.
        let ex = unsafe { &mut *self.exec.get() };
        // SAFETY: Disjoint `UnsafeCell` on the same `!Send` shard.
        let fb = unsafe { &mut *self.fast_burst.get() };
        let out = f(ex, fb);
        self.exec_borrowed.set(false);
        out
    }

    #[cold]
    #[inline(never)]
    #[allow(unsafe_code)]
    fn flush_nursery_cold(&self) {
        let n = self.nursery_len.replace(0) as usize;
        if n == 0 {
            return;
        }

        if self.exec_borrowed.replace(true) {
            borrow_violation_abort();
        }

        // SAFETY: Single-threaded `!Send` shard enforced by `exec_borrowed`.
        let ex = unsafe { &mut *self.exec.get() };
        // SAFETY: `fast_burst` is unborrowed here.
        let fb = unsafe { &*self.fast_burst.get() };
        let items = fb.items.get(..n).unwrap_or(&[]);
        ShardCtx::spill_nursery_in_exec(ex, items);
        self.exec_borrowed.set(false);
    }

    #[cold]
    #[inline(never)]
    #[allow(unsafe_code)]
    fn sync_fast_burst_cold(&self) {
        self.in_fast_burst.set(false);
        if self.exec_borrowed.replace(true) {
            borrow_violation_abort();
        }

        // SAFETY: Single-threaded `!Send` shard enforced by `exec_borrowed`.
        let ex = unsafe { &mut *self.exec.get() };
        // SAFETY: `fast_burst` is only accessed on this shard thread.
        let fb = unsafe { &*self.fast_burst.get() };
        let cur = fb.cur_idx as usize;
        let prior_passes = fb.prior_yield_passes;
        let j_count = fb.job_count as usize;
        let items_slice = fb.items.get(..j_count).unwrap_or(&[]);

        #[allow(clippy::cast_possible_truncation)]
        if prior_passes > 0 {
            for (k, item) in items_slice.iter().enumerate() {
                let slot_idx = (item.raw_key as u32) as usize;
                if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                    hdr.poll_count = hdr.poll_count.wrapping_add(prior_passes);
                    if k > cur {
                        hdr.state = TaskExecState::Runnable as u8;
                        hdr.wait_kind = WaitKind::Yielded as u8;
                    }
                }
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        let live_cons = (cur.wrapping_add(1)) as u32;
        if fb.from_nursery {
            if let Some(rem_tail) = items_slice.get(cur.wrapping_add(1)..) {
                ShardCtx::spill_nursery_in_exec(ex, rem_tail);
            }

            ex.sched.consume_nursery(live_cons);
        } else {
            let raw_cons = if fb.has_tombstones {
                fb.raw_ring_consumed.get(cur).copied().unwrap_or(0) as usize
            } else {
                cur.wrapping_add(1)
            };

            ex.sched.consume_default_front(raw_cons, live_cons);
        }

        let mut ext_out: InlineVec<Waker, 16> = InlineVec::new();
        let _ = ShardExecutor::commit_fast_mixed_in_exec(
            ex,
            self.waker_page,
            fb,
            items_slice.get(..cur).unwrap_or(&[]),
            1,
            &mut ext_out,
        );

        if let Some(cur_item) = items_slice.get(cur)
            && let Some(cur_key) = SlotKey::from_u64(cur_item.raw_key)
            && let Some(meta) = ex.tasks.get_mut(cur_key)
        {
            meta.flags = (meta.flags & !META_QUEUED) | META_RUNNING;
            if let Some(hdr) = ex.headers.get_mut(cur_key.index() as usize) {
                hdr.state = TaskExecState::Running as u8;
                hdr.wait_kind = WaitKind::Running as u8;
            }
        }

        ex.sched.set_running_group(Some(SchedGroupId::DEFAULT));
        self.exec_borrowed.set(false);

        for w in ext_out.as_slice() {
            w.wake_by_ref();
        }
    }

    #[inline]
    fn with_timers<R, F: FnOnce(&mut TimerCore<'a>) -> R>(&self, f: F) -> R {
        let Ok(mut guard) = self.timers.try_borrow_mut() else {
            borrow_violation_abort();
        };

        f(&mut guard)
    }

    #[inline]
    pub(crate) fn with_io<R, F: FnOnce(&mut InFlightTable<'a, 'a>) -> R>(&self, f: F) -> R {
        let Ok(mut guard) = self.io.try_borrow_mut() else {
            borrow_violation_abort();
        };

        f(&mut guard)
    }

    #[inline]
    fn with_admission<R, F: FnOnce(&mut Admission<'a>) -> R>(&self, f: F) -> R {
        let Ok(mut guard) = self.admission.try_borrow_mut() else {
            borrow_violation_abort();
        };

        f(&mut guard)
    }

    #[inline]
    fn with_rng<R, F: FnOnce(&mut Rng) -> R>(&self, f: F) -> R {
        let Ok(mut guard) = self.rng.try_borrow_mut() else {
            borrow_violation_abort();
        };

        f(&mut guard)
    }
}

/// Lightweight (`8`-byte), `Copy`, `!Send` capability handle passed explicitly to shard tasks.
///
/// Provides access to task spawning, `SchedGroup` `QoS`, cooperative yielding, `TimerWheel`
/// deadlines, seeded `Rng` / `buggify` hooks, and completion I/O without global TLS or `std`.
#[derive(Clone, Copy)]
pub struct ShardCtx<'a> {
    pub(crate) state: &'a ShardState<'a>,
    _not_send: PhantomData<*mut ()>,
}

impl fmt::Debug for ShardCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardCtx")
            .field("node_id", &self.node_id())
            .field("shard_id", &self.shard_id())
            .field("now", &self.now())
            .field("active_tasks", &self.active_tasks())
            .finish()
    }
}

impl<'a> ShardCtx<'a> {
    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn raw_state_ptr(self) -> *const () {
        ptr::from_ref(self.state).cast::<()>()
    }

    /// Reconstructs a `ShardCtx` from a non-null `ShardState` pointer on the owning shard thread.
    ///
    /// # Safety
    ///
    /// `raw` must point to a live `ShardState<'a>` on the current shard thread.
    #[allow(dead_code, unsafe_code)]
    #[inline]
    pub(crate) const unsafe fn from_raw_state_ptr(raw: *const ()) -> Self {
        // SAFETY: Caller guarantees `raw` points to a live `ShardState<'a>` on this shard thread.
        let state_ref = unsafe { &*raw.cast::<ShardState<'a>>() };
        Self {
            state: state_ref,
            _not_send: PhantomData,
        }
    }

    #[must_use]
    #[inline]
    pub const fn node_id(self) -> u16 {
        self.state.node_id
    }

    #[must_use]
    #[inline]
    pub const fn shard_id(self) -> ShardId {
        self.state.shard_id
    }

    /// Hardware or simulated [`TopologyMap`] (`ctx.topology().shard_for_hash(h)`) for this node.
    #[must_use]
    #[inline]
    pub const fn topology(self) -> &'a TopologyMap {
        self.state.topology.get()
    }

    /// Cached monotonic tick timestamp (`0` syscalls during task polling).
    #[must_use]
    #[inline]
    pub const fn now(self) -> Instant {
        self.state.cached_now.get()
    }

    /// Computes `Deadline::after_saturating(self.now(), duration)`.
    #[must_use]
    #[inline]
    pub const fn deadline_in(self, duration: Duration) -> Deadline {
        Deadline::after_saturating(self.now(), duration)
    }

    #[must_use]
    #[inline]
    pub const fn current_task_id(self) -> Option<TaskId> {
        TaskId::from_u64(self.state.current_task_raw.get())
    }

    #[must_use]
    #[inline]
    pub const fn current_task_key(self) -> Option<SlotKey> {
        SlotKey::from_u64(self.state.current_task_raw.get())
    }

    #[must_use]
    #[inline]
    pub const fn current_sched_group(self) -> SchedGroupId {
        self.state.current_group.get()
    }

    #[must_use]
    #[inline]
    pub fn sched_group_count(self) -> u8 {
        self.state.with_exec(|ex| ex.sched.group_count())
    }

    #[must_use]
    #[inline]
    pub fn available_inline_task_slots(self) -> u32 {
        self.state.with_exec(|ex| ex.slabs.available_total())
    }

    #[must_use]
    #[inline]
    pub fn active_tasks(self) -> u32 {
        self.state.with_exec(|ex| ex.tasks.len())
    }

    #[must_use]
    #[inline]
    pub fn runnable_tasks(self) -> u32 {
        self.state.with_exec(|ex| ex.sched.runnable_count())
    }

    /// Admissions reaped on this shard that have not been let in yet. While there are any,
    /// new work is already waiting behind the work in progress.
    #[must_use]
    #[inline]
    pub fn admission_backlog(self) -> usize {
        self.state.with_admission(|adm| adm.queue.len())
    }

    /// How many admissions have had to wait their turn on this shard since it started.
    #[must_use]
    #[inline]
    pub fn admissions_waited(self) -> u64 {
        self.state.with_admission(|adm| adm.waited)
    }

    #[must_use]
    #[inline]
    pub const fn debug_header(self) -> &'a ShardDebugHeader {
        self.state.debug_header
    }

    /// Draws deterministic pseudo-random `u64` from the shard's explicit `Seed`-initialized `Rng`.
    ///
    /// The value is predictable. Draw keys, tokens, and IDs from a `carbyne_rand::SecureRng`.
    #[must_use]
    #[inline]
    pub fn rand_u64(self) -> u64 {
        self.state.with_rng(carbyne_rand::RngCore::next_u64)
    }

    /// Draws an unbiased deterministic integer in `0..upper_bound` (`0` if `upper_bound == 0`).
    /// Predictable, like [`Self::rand_u64`].
    #[must_use]
    #[inline]
    pub fn rand_below(self, upper_bound: u64) -> u64 {
        self.state
            .with_rng(|rng| rng.range_u64(upper_bound).unwrap_or(0))
    }

    /// FoundationDB-style deterministic chaos hook (`0`-cost `false` in production; seeded per-site
    /// activation when enabled under `SimEngine`).
    #[must_use]
    #[inline]
    pub fn buggify(self, site: &'static str) -> bool {
        if !self.state.buggify_enabled.get() {
            return false;
        }

        self.buggify_slow(site)
    }

    #[cold]
    #[inline(never)]
    fn buggify_slow(self, site: &'static str) -> bool {
        if let Some(hook) = self.state.buggify_hook.get() {
            return self.state.with_rng(|rng| hook.eval(site, rng));
        }

        let ppm = self.state.buggify_prob_ppm.get();
        if ppm == 0 {
            return false;
        }

        if ppm >= 1_000_000 {
            return true;
        }

        self.state
            .with_rng(|rng| rng.range_u64(1_000_000).unwrap_or(0) < u64::from(ppm))
    }

    /// Decrements the current poll's 64-op cooperative budget.
    ///
    /// Returns `true` if budget remains (`> 0` before decrement), or `false` if exhausted (`0`),
    /// signaling that a ready primitive should wake the current task and return `Poll::Pending`
    /// so peer tasks and higher-priority `SchedGroup`s are never starved.
    #[must_use]
    #[inline]
    pub fn consume_coop_budget(self) -> bool {
        if self.state.current_task_raw.get() == 0 {
            return true;
        }

        let rem = self.state.coop_remaining.get();
        if rem == 0 {
            return false;
        }

        self.state.coop_remaining.set(rem.wrapping_sub(1));
        true
    }

    #[must_use]
    #[inline]
    pub const fn is_coop_exhausted(self) -> bool {
        self.state.current_task_raw.get() != 0 && self.state.coop_remaining.get() == 0
    }

    /// Cooperatively yields execution to the back of the current `SchedGroup`'s FIFO ready queue.
    #[inline]
    pub const fn yield_now(self) -> YieldNow<'a> {
        YieldNow {
            ctx: self,
            yielded: false,
        }
    }

    /// Suspends for `duration` using the shard's `O(1)` `TimerWheel`.
    #[inline]
    pub const fn sleep(self, duration: Duration) -> Sleep<'a> {
        self.sleep_until(self.now().saturating_add(duration))
    }

    /// Suspends until `target` `Instant` using the shard's `O(1)` `TimerWheel`.
    #[inline]
    pub const fn sleep_until(self, target: Instant) -> Sleep<'a> {
        Sleep {
            ctx: self,
            target,
            token: None,
            done: false,
        }
    }

    /// Creates a new CPU [`SchedGroupId`] (up to `MAX_SCHED_GROUPS = 8`).
    pub fn create_sched_group(self, cfg: SchedGroupConfig) -> Result<SchedGroupId, CapError> {
        self.state.with_exec(|ex| ex.sched.create_group(cfg))
    }

    /// Queries `(config, vruntime, total_polls, total_cpu_ns)` for `id`.
    #[must_use]
    pub fn sched_group_stats(self, id: SchedGroupId) -> Option<(SchedGroupConfig, u64, u64, u64)> {
        self.state.with_exec(|ex| ex.sched.group_stats(id))
    }

    /// Creates a structured concurrency [`TaskScope`] whose `Drop` cancels any unawaited children.
    pub fn create_scope(self) -> Result<TaskScope<'a>, CapError> {
        let key = self.state.with_exec(|ex| {
            ex.scopes
                .try_insert(ScopeEntry {
                    head: None,
                    live_count: 0,
                    waiter_task: None,
                })
                .map_err(|_| CapError)
        })?;

        Ok(TaskScope {
            ctx: self,
            key,
            closed: false,
            _not_send: PhantomData,
        })
    }

    /// Spawns `fut` (`size_of::<F>() <= 4 KiB` checked at compile time!) into the default `SchedGroup`.
    #[inline]
    pub fn spawn<F>(self, fut: F) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.spawn_scoped_internal(SchedGroupId::DEFAULT, None, fut)
    }

    /// Spawns `fut` (`size_of::<F>() <= 4 KiB` checked at compile time!) into `group`.
    #[inline]
    pub fn spawn_in_group<F>(
        self,
        group: SchedGroupId,
        fut: F,
    ) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.spawn_scoped_internal(group, None, fut)
    }

    /// Spawns `fut` using an exact-sized [`TaskPool`] carved via `Arena::carve_task_pool`.
    #[inline]
    pub fn spawn_from_pool<F>(
        self,
        pool: &TaskPool<'a, F>,
        fut: F,
    ) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.spawn_from_pool_internal(pool, SchedGroupId::DEFAULT, None, fut)
    }

    /// Spawns `fut` using `pool` into `group`.
    #[inline]
    pub fn spawn_from_pool_in_group<F>(
        self,
        pool: &TaskPool<'a, F>,
        group: SchedGroupId,
        fut: F,
    ) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.spawn_from_pool_internal(pool, group, None, fut)
    }

    /// Allocates a deterministic shard-local primitive ID (`1, 2, ...`, never process-global)
    /// for `Semaphore`, `Gate`, `LocalMutex`, and `LocalChannel` wait-graph diagnostics.
    #[must_use]
    #[inline]
    pub fn alloc_sync_id(self) -> u32 {
        let id = self.state.next_sync_id.get();
        self.state.next_sync_id.set(id.wrapping_add(1).max(1));
        id
    }

    /// Batch-spawns `count` inline futures produced by `make_fut(i)` with zero `ExecCore` borrows
    /// held across `make_fut` or `Drop`, returning the number of tasks spawned (`<= count`).
    #[allow(clippy::too_many_lines)]
    pub fn spawn_batch_with<F, G>(self, count: usize, mut make_fut: G) -> usize
    where
        F: Future<Output = ()> + 'a,
        G: FnMut(usize) -> F,
    {
        const {
            assert!(
                size_of::<F>() <= MAX_INLINE_TASK_BYTES,
                "future exceeds 4 KiB inline shard slab limit"
            );

            assert!(
                align_of::<F>() <= TASK_SLAB_ALIGN,
                "future alignment exceeds 64-byte task slab alignment"
            );
        }

        let span_id = self.state.current_span.get();
        let spawn_pc = poll_erased::<F> as *const () as usize;
        let vtable = const { task_vtable_for::<F>() };
        let mut spawned = 0usize;
        if self.state.crashed.get() {
            return 0;
        }

        if size_of::<F>() <= SMALL_TASK_BYTES {
            let mut popped = [0u32; 64];
            while spawned < count {
                let chunk_req = count.wrapping_sub(spawned).min(64);
                let cur = self.state.slabs.begin_small_batch(chunk_req, &mut popped);
                if cur.count == 0 {
                    break;
                }

                let got = cur.count;
                let base = spawned;

                for k in 0..got {
                    cur.write_at(&popped, k, make_fut(base.wrapping_add(k)));
                }

                let committed = self.state.with_exec_and_fast_burst(|ex, fb| {
                    if ex.sched.group_count() > 1 {
                        return 0;
                    }

                    let commit_n = got.min(ex.tasks.remaining() as usize);
                    if commit_n > 0 {
                        let n_cur = self.state.nursery_len.get() as usize;
                        let use_nursery = ex.sched.group_count() <= 1
                            && ex.sched.is_default_ring_empty()
                            && ex.sched.queued_cancels() == 0
                            && n_cur.wrapping_add(commit_n) <= 64;
                        if use_nursery {
                            let dst_slice = fb
                                .items
                                .get_mut(n_cur..n_cur.wrapping_add(commit_n))
                                .unwrap_or(&mut []);
                            let waker_page = self.state.waker_page;
                            let headers = &mut ex.headers;

                            let _ = ex.tasks.insert_count_with(commit_n, |k, raw| {
                                let (s_idx, f_ptr) = cur.slot_at(&popped, k);
                                if let Some(slot) = dst_slice.get_mut(k) {
                                    *slot = ReadyItem {
                                        raw_key: raw,
                                        frame_ptr: f_ptr,
                                        vtable,
                                    };
                                }

                                #[allow(clippy::cast_possible_truncation)]
                                let idx_u32 = raw as u32;
                                #[allow(clippy::cast_possible_truncation)]
                                let gen_u32 = (raw >> 32) as u32;
                                waker_page.bind_task_slot(idx_u32, gen_u32);

                                if let Some(hdr) = headers.get_mut(idx_u32 as usize) {
                                    hdr.init_spawned_fast(
                                        raw,
                                        0,
                                        SlabOrigin::InlineSmall as u8,
                                        spawn_pc,
                                        span_id,
                                    );
                                }

                                TaskMeta {
                                    frame_ptr: f_ptr,
                                    vtable,
                                    pool_common: None,
                                    slab_idx: s_idx,
                                    origin: SlabOrigin::InlineSmall,
                                    group: SchedGroupId::DEFAULT,
                                    flags: META_QUEUED,
                                    _pad: 0,
                                }
                            });

                            #[allow(clippy::cast_possible_truncation)]
                            {
                                self.state
                                    .nursery_len
                                    .set((n_cur.wrapping_add(commit_n)) as u8);
                                ex.sched.note_nursery_enqueue(commit_n as u32);
                            }
                        } else {
                            if n_cur > 0 {
                                let spill = fb.items.get(..n_cur).unwrap_or(&[]);
                                Self::spill_nursery_in_exec(ex, spill);
                                self.state.nursery_len.set(0);
                            }

                            if ex.sched.remaining_in_group(SchedGroupId::DEFAULT) < commit_n {
                                Self::compact_ring_in_exec(ex, SchedGroupId::DEFAULT);
                            }

                            let sched_ref = &mut ex.sched;
                            let headers_ref = &mut *ex.headers;
                            let waker_page = self.state.waker_page;

                            let _ = ex.tasks.insert_count_with(commit_n, |k, raw| {
                                let (s_idx, f_ptr) = cur.slot_at(&popped, k);
                                #[allow(clippy::cast_possible_truncation)]
                                let idx_u32 = raw as u32;
                                #[allow(clippy::cast_possible_truncation)]
                                let gen_u32 = (raw >> 32) as u32;
                                waker_page.bind_task_slot(idx_u32, gen_u32);

                                if let Some(hdr) = headers_ref.get_mut(idx_u32 as usize) {
                                    hdr.init_spawned_fast(
                                        raw,
                                        0,
                                        SlabOrigin::InlineSmall as u8,
                                        spawn_pc,
                                        span_id,
                                    );
                                }

                                let _ = sched_ref.enqueue_unqueued(
                                    SchedGroupId::DEFAULT,
                                    ReadyItem {
                                        raw_key: raw,
                                        frame_ptr: f_ptr,
                                        vtable,
                                    },
                                );

                                TaskMeta {
                                    frame_ptr: f_ptr,
                                    vtable,
                                    pool_common: None,
                                    slab_idx: s_idx,
                                    origin: SlabOrigin::InlineSmall,
                                    group: SchedGroupId::DEFAULT,
                                    flags: META_QUEUED,
                                    _pad: 0,
                                }
                            });
                        }

                        self.state
                            .debug_header
                            .active_tasks
                            .store(ex.tasks.len(), Ordering::Relaxed);
                    }

                    commit_n
                });

                if committed < got {
                    for k in committed..got {
                        let (s_idx, f_ptr) = cur.slot_at(&popped, k);
                        #[allow(unsafe_code)]
                        // SAFETY: `f_ptr` was initialized by `cur.write_at` and not committed.
                        unsafe {
                            ptr::drop_in_place(f_ptr.cast::<F>());
                        }

                        self.state.slabs.free_slot(SlabOrigin::InlineSmall, s_idx);
                    }

                    spawned = spawned.wrapping_add(committed);
                    break;
                }

                spawned = spawned.wrapping_add(committed);
            }
        }

        while spawned < count {
            let can_try = self
                .state
                .with_exec(|ex| !ex.tasks.is_full() && ex.slabs.available_total() > 0);
            if !can_try {
                break;
            }

            let fut = make_fut(spawned);
            match self.spawn_scoped_internal(SchedGroupId::DEFAULT, None, fut) {
                Ok(handle) => {
                    handle.detach();
                    spawned = spawned.wrapping_add(1);
                }
                Err(FullError(unspawned)) => {
                    drop(unspawned);
                    break;
                }
            }
        }

        spawned
    }

    /// Pops any pending [`LifecycleEvent`] (such as `Resumed { gap }` after app suspension).
    #[must_use]
    #[inline]
    pub fn take_lifecycle_event(self) -> Option<LifecycleEvent> {
        self.state.pending_lifecycle.take()
    }

    /// Monotonically increasing counter of app-suspension resume events observed on this shard.
    #[must_use]
    #[inline]
    pub const fn resume_epoch(self) -> u64 {
        self.state.resume_epoch.get()
    }

    /// Duration of the most recent observed suspension gap on this shard, if any.
    #[must_use]
    #[inline]
    pub const fn last_resume_gap(self) -> Option<Duration> {
        self.state.last_resume_gap.get()
    }

    /// Batch-spawns `count` homogeneous futures into `pool` produced by `make_fut(i)` with zero
    /// `ExecCore` borrows held across `make_fut` or `Drop`, returning the count spawned (`<= count`).
    #[allow(clippy::too_many_lines)]
    pub fn spawn_from_pool_batch_with<F, G>(
        self,
        pool: &TaskPool<'a, F>,
        count: usize,
        mut make_fut: G,
    ) -> usize
    where
        F: Future<Output = ()> + 'a,
        G: FnMut(usize) -> F,
    {
        let span_id = self.state.current_span.get();
        let spawn_pc = poll_erased::<F> as *const () as usize;
        let vtable = const { task_vtable_for::<F>() };
        let mut spawned = 0usize;
        if self.state.crashed.get() {
            return 0;
        }

        let mut popped = [0u32; 64];
        while spawned < count {
            let chunk_req = count.wrapping_sub(spawned).min(64);
            let (cur, pool_common) = pool.begin_batch(chunk_req, &mut popped);
            if cur.count == 0 {
                break;
            }

            let got = cur.count;
            let base = spawned;

            for k in 0..got {
                cur.write_at(&popped, k, make_fut(base.wrapping_add(k)));
            }

            let committed = self.state.with_exec_and_fast_burst(|ex, fb| {
                if ex.sched.group_count() > 1 {
                    return 0;
                }

                let commit_n = got.min(ex.tasks.remaining() as usize);
                if commit_n > 0 {
                    let n_cur = self.state.nursery_len.get() as usize;
                    let use_nursery = ex.sched.group_count() <= 1
                        && ex.sched.is_default_ring_empty()
                        && ex.sched.queued_cancels() == 0
                        && n_cur.wrapping_add(commit_n) <= 64;
                    if use_nursery {
                        let dst_slice = fb
                            .items
                            .get_mut(n_cur..n_cur.wrapping_add(commit_n))
                            .unwrap_or(&mut []);
                        let waker_page = self.state.waker_page;
                        let headers = &mut ex.headers;

                        let _ = ex.tasks.insert_count_with(commit_n, |k, raw| {
                            let (s_idx, f_ptr) = cur.slot_at(&popped, k);
                            if let Some(slot) = dst_slice.get_mut(k) {
                                *slot = ReadyItem {
                                    raw_key: raw,
                                    frame_ptr: f_ptr,
                                    vtable,
                                };
                            }

                            #[allow(clippy::cast_possible_truncation)]
                            let idx_u32 = raw as u32;
                            #[allow(clippy::cast_possible_truncation)]
                            let gen_u32 = (raw >> 32) as u32;
                            waker_page.bind_task_slot(idx_u32, gen_u32);

                            if let Some(hdr) = headers.get_mut(idx_u32 as usize) {
                                hdr.init_spawned_fast(
                                    raw,
                                    0,
                                    SlabOrigin::TypedPool as u8,
                                    spawn_pc,
                                    span_id,
                                );
                            }

                            TaskMeta {
                                frame_ptr: f_ptr,
                                vtable,
                                pool_common: Some(pool_common),
                                slab_idx: s_idx,
                                origin: SlabOrigin::TypedPool,
                                group: SchedGroupId::DEFAULT,
                                flags: META_QUEUED,
                                _pad: 0,
                            }
                        });

                        #[allow(clippy::cast_possible_truncation)]
                        {
                            self.state
                                .nursery_len
                                .set((n_cur.wrapping_add(commit_n)) as u8);
                            ex.sched.note_nursery_enqueue(commit_n as u32);
                        }
                    } else {
                        if n_cur > 0 {
                            let spill = fb.items.get(..n_cur).unwrap_or(&[]);
                            Self::spill_nursery_in_exec(ex, spill);
                            self.state.nursery_len.set(0);
                        }

                        if ex.sched.remaining_in_group(SchedGroupId::DEFAULT) < commit_n {
                            Self::compact_ring_in_exec(ex, SchedGroupId::DEFAULT);
                        }

                        let sched_ref = &mut ex.sched;
                        let headers_ref = &mut *ex.headers;
                        let waker_page = self.state.waker_page;

                        let _ = ex.tasks.insert_count_with(commit_n, |k, raw| {
                            let (s_idx, f_ptr) = cur.slot_at(&popped, k);
                            #[allow(clippy::cast_possible_truncation)]
                            let idx_u32 = raw as u32;
                            #[allow(clippy::cast_possible_truncation)]
                            let gen_u32 = (raw >> 32) as u32;
                            waker_page.bind_task_slot(idx_u32, gen_u32);

                            if let Some(hdr) = headers_ref.get_mut(idx_u32 as usize) {
                                hdr.init_spawned_fast(
                                    raw,
                                    0,
                                    SlabOrigin::TypedPool as u8,
                                    spawn_pc,
                                    span_id,
                                );
                            }

                            let _ = sched_ref.enqueue_unqueued(
                                SchedGroupId::DEFAULT,
                                ReadyItem {
                                    raw_key: raw,
                                    frame_ptr: f_ptr,
                                    vtable,
                                },
                            );

                            TaskMeta {
                                frame_ptr: f_ptr,
                                vtable,
                                pool_common: Some(pool_common),
                                slab_idx: s_idx,
                                origin: SlabOrigin::TypedPool,
                                group: SchedGroupId::DEFAULT,
                                flags: META_QUEUED,
                                _pad: 0,
                            }
                        });
                    }

                    self.state
                        .debug_header
                        .active_tasks
                        .store(ex.tasks.len(), Ordering::Relaxed);
                }

                commit_n
            });

            if committed < got {
                for k in committed..got {
                    let (s_idx, f_ptr) = cur.slot_at(&popped, k);
                    #[allow(unsafe_code)]
                    // SAFETY: `f_ptr` was initialized by `cur.write_at` and not committed.
                    unsafe {
                        ptr::drop_in_place(f_ptr.cast::<F>());
                    }

                    pool_common.release_slot(s_idx);
                }

                spawned = spawned.wrapping_add(committed);
                break;
            }

            spawned = spawned.wrapping_add(committed);
        }

        while spawned < count {
            let can_try = self
                .state
                .with_exec(|ex| !ex.tasks.is_full() && pool.available() > 0);
            if !can_try {
                break;
            }

            let fut = make_fut(spawned);
            match self.spawn_from_pool_internal(pool, SchedGroupId::DEFAULT, None, fut) {
                Ok(handle) => {
                    handle.detach();
                    spawned = spawned.wrapping_add(1);
                }
                Err(FullError(unspawned)) => {
                    drop(unspawned);
                    break;
                }
            }
        }

        spawned
    }

    #[inline]
    pub(crate) fn spawn_scoped_internal<F>(
        self,
        group: SchedGroupId,
        scope_key: Option<ScopeKey>,
        fut: F,
    ) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        if self.state.crashed.get() {
            return Err(FullError(fut));
        }

        let span_id = self.state.current_span.get();
        let spawn_pc = poll_erased::<F> as *const () as usize;
        let vtable = const { task_vtable_for::<F>() };

        self.state.with_exec(|ex| {
            if ex.tasks.is_full() {
                self.state.task_refused();
                return Err(FullError(fut));
            }

            if let Some(sk) = scope_key
                && !ex.scopes.contains_key(sk)
            {
                return Err(FullError(fut));
            }

            let (origin, slab_idx, frame_ptr) = ex
                .slabs
                .write_future(fut)
                .inspect_err(|_| self.state.task_refused())?;
            let flags = if scope_key.is_some() {
                META_QUEUED | META_SCOPED
            } else {
                META_QUEUED
            };

            let meta = TaskMeta {
                frame_ptr,
                vtable,
                pool_common: None,
                slab_idx,
                origin,
                group,
                flags,
                _pad: 0,
            };

            let Ok(task_key) = ex.tasks.try_insert(meta) else {
                #[allow(unsafe_code)]
                // SAFETY: `frame_ptr` was just initialized with `fut` above.
                let recovered = unsafe { ptr::read(frame_ptr.cast::<F>()) };
                ex.slabs.free_slot(origin, slab_idx);
                return Err(FullError(recovered));
            };

            Self::finish_spawn_registration(
                ex,
                self.state.waker_page,
                self.state.debug_header,
                task_key,
                frame_ptr,
                vtable,
                group,
                origin,
                spawn_pc,
                span_id,
                scope_key,
            );

            Ok(TaskHandle {
                ctx: self,
                id: TaskId(task_key),
            })
        })
    }

    #[inline]
    pub(crate) fn spawn_from_pool_internal<F>(
        self,
        pool: &TaskPool<'a, F>,
        group: SchedGroupId,
        scope_key: Option<ScopeKey>,
        fut: F,
    ) -> Result<TaskHandle<'a>, FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        if self.state.crashed.get() {
            return Err(FullError(fut));
        }

        let span_id = self.state.current_span.get();
        let spawn_pc = poll_erased::<F> as *const () as usize;
        let vtable = const { task_vtable_for::<F>() };

        self.state.with_exec(|ex| {
            if ex.tasks.is_full() {
                self.state.task_refused();
                return Err(FullError(fut));
            }

            if let Some(sk) = scope_key
                && !ex.scopes.contains_key(sk)
            {
                return Err(FullError(fut));
            }

            let (slab_idx, frame_ptr, pool_common) = pool
                .alloc_and_write(fut)
                .inspect_err(|_| self.state.task_refused())?;
            let flags = if scope_key.is_some() {
                META_QUEUED | META_SCOPED
            } else {
                META_QUEUED
            };

            let meta = TaskMeta {
                frame_ptr,
                vtable,
                pool_common: Some(pool_common),
                slab_idx,
                origin: SlabOrigin::TypedPool,
                group,
                flags,
                _pad: 0,
            };

            let Ok(task_key) = ex.tasks.try_insert(meta) else {
                #[allow(unsafe_code)]
                // SAFETY: `frame_ptr` was just initialized with `fut` above.
                let recovered = unsafe { ptr::read(frame_ptr.cast::<F>()) };
                pool_common.release_slot(slab_idx);
                return Err(FullError(recovered));
            };

            Self::finish_spawn_registration(
                ex,
                self.state.waker_page,
                self.state.debug_header,
                task_key,
                frame_ptr,
                vtable,
                group,
                SlabOrigin::TypedPool,
                spawn_pc,
                span_id,
                scope_key,
            );

            Ok(TaskHandle {
                ctx: self,
                id: TaskId(task_key),
            })
        })
    }

    #[inline]
    fn compact_ring_in_exec(ex: &mut ExecCore<'a>, group: SchedGroupId) {
        let tasks = &ex.tasks;
        ex.sched.compact_group_ring(group, |raw| {
            SlotKey::from_u64(raw)
                .is_some_and(|k| tasks.get(k).is_some_and(|m| (m.flags & META_QUEUED) != 0))
        });
    }

    #[inline]
    fn spill_nursery_in_exec(ex: &mut ExecCore<'a>, items: &[ReadyItem]) {
        if items.is_empty() {
            return;
        }

        if ex.sched.remaining_in_group(SchedGroupId::DEFAULT) < items.len() {
            Self::compact_ring_in_exec(ex, SchedGroupId::DEFAULT);
        }

        ex.sched.spill_nursery_to_default_ring(items);
    }

    #[inline]
    fn enqueue_item_in_exec(ex: &mut ExecCore<'a>, group: SchedGroupId, item: ReadyItem) -> bool {
        if ex.sched.remaining_in_group(group) == 0 {
            Self::compact_ring_in_exec(ex, group);
        }

        ex.sched.enqueue_unqueued(group, item)
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn register_fast_unscoped(
        ex: &mut ExecCore<'a>,
        waker_page: &WakerPage<'a>,
        task_key: SlotKey,
        frame_ptr: *mut (),
        vtable: &'static TaskVtable,
        group: SchedGroupId,
        origin: SlabOrigin,
        spawn_pc: usize,
        span_id: u64,
    ) {
        let slot_idx = task_key.index() as usize;
        let raw_key = task_key.to_u64();
        waker_page.bind_task_slot(task_key.index(), task_key.generation().get());
        if let Some(hdr) = ex.headers.get_mut(slot_idx) {
            hdr.init_spawned_fast(raw_key, group.as_u8(), origin as u8, spawn_pc, span_id);
        }

        let _ = Self::enqueue_item_in_exec(
            ex,
            group,
            ReadyItem {
                raw_key,
                frame_ptr,
                vtable,
            },
        );
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn finish_spawn_registration(
        ex: &mut ExecCore<'a>,
        waker_page: &WakerPage<'a>,
        dbg: &ShardDebugHeader,
        task_key: SlotKey,
        frame_ptr: *mut (),
        vtable: &'static TaskVtable,
        group: SchedGroupId,
        origin: SlabOrigin,
        spawn_pc: usize,
        span_id: u64,
        scope_key: Option<ScopeKey>,
    ) {
        Self::register_fast_unscoped(
            ex, waker_page, task_key, frame_ptr, vtable, group, origin, spawn_pc, span_id,
        );

        if let Some(sk) = scope_key {
            let slot_idx = task_key.index() as usize;
            let mut old_head = None;
            if let Some(scope_entry) = ex.scopes.get_mut(sk) {
                old_head = scope_entry.head;
                scope_entry.head = Some(task_key);
                scope_entry.live_count = scope_entry.live_count.wrapping_add(1);

                if let Some(old_k) = old_head
                    && let Some(old_cm) = ex.cold_meta.get_mut(old_k.index() as usize)
                {
                    old_cm.scope_prev = Some(task_key);
                }
            }

            if let Some(cm) = ex.cold_meta.get_mut(slot_idx) {
                *cm = TaskColdMeta {
                    join_waiter_task: None,
                    scope_key: Some(sk),
                    scope_prev: None,
                    scope_next: old_head,
                };
            }
        }

        dbg.active_tasks.store(ex.tasks.len(), Ordering::Relaxed);
    }

    /// Wakes a shard-local task by generational `SlotKey` (`0` atomics, `O(1)` deduplicated).
    #[must_use]
    #[inline]
    pub fn wake_task_key(self, task_key: SlotKey) -> bool {
        if self.state.crashed.get() {
            return false;
        }

        if self.state.current_task_raw.get() == task_key.to_u64() {
            self.state.self_yielded.set(true);
            return true;
        }

        self.state.with_exec(|ex| Self::wake_in_exec(ex, task_key))
    }

    #[inline]
    fn wake_in_exec(ex: &mut ExecCore<'a>, task_key: SlotKey) -> bool {
        let (group, item) = {
            let Some(meta) = ex.tasks.get_mut(task_key) else {
                return false;
            };

            if (meta.flags & META_QUEUED) != 0 {
                return false;
            }

            (
                meta.group,
                ReadyItem {
                    raw_key: task_key.to_u64(),
                    frame_ptr: meta.frame_ptr,
                    vtable: meta.vtable,
                },
            )
        };

        if Self::enqueue_item_in_exec(ex, group, item) {
            if let Some(meta) = ex.tasks.get_mut(task_key) {
                meta.flags |= META_QUEUED;
            }

            if let Some(hdr) = ex.headers.get_mut(task_key.index() as usize) {
                hdr.state = TaskExecState::Runnable as u8;
                hdr.clear_wait_reason();
            }

            true
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn schedule_current_task_yield(self) -> bool {
        if self.state.current_task_raw.get() != 0 {
            self.state.self_yielded.set(true);
            true
        } else {
            false
        }
    }

    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    #[doc(hidden)]
    pub fn set_current_wait_reason(self, reason: WaitReason) {
        let cur_raw = self.state.current_task_raw.get();
        if cur_raw == 0 {
            return;
        }

        // SAFETY: `!Send` shard-local access during `Future::poll` while `ExecCore` is unborrowed;
        // writing `headers[cur_idx]` wait fields does not alias any active reference.
        let headers = unsafe { &mut (*self.state.exec.get()).headers };
        if let Some(hdr) = headers.get_mut((cur_raw as u32) as usize) {
            hdr.set_wait_reason(reason);
        }
    }

    #[inline]
    pub(crate) fn is_task_live(self, id: TaskId) -> bool {
        self.state.with_exec(|ex| ex.tasks.contains_key(id.0))
    }

    #[inline]
    pub(crate) fn register_join_waiter(
        self,
        target: TaskId,
        waiter_task: Option<SlotKey>,
        ext_waker: &Waker,
    ) -> bool {
        self.state.with_exec(|ex| {
            let Some(meta) = ex.tasks.get_mut(target.0) else {
                return false;
            };

            let slot_idx = target.0.index() as usize;
            if (meta.flags & META_HAS_COLD) == 0
                && let Some(cm) = ex.cold_meta.get_mut(slot_idx)
            {
                *cm = TaskColdMeta::EMPTY;
            }

            if let Some(cm) = ex.cold_meta.get_mut(slot_idx) {
                cm.join_waiter_task = waiter_task;
            }

            if waiter_task.is_some() {
                meta.flags |= META_JOIN_WAITER;
            } else {
                meta.flags &= !META_JOIN_WAITER;
                if let Some(w_slot) = ex.join_ext_wakers.get_mut(slot_idx) {
                    meta.flags |= META_EXT_JOIN;
                    match w_slot {
                        Some(prev) if prev.will_wake(ext_waker) => {}
                        other => *other = Some(ext_waker.clone()),
                    }
                }
            }

            true
        })
    }

    #[inline]
    pub(crate) fn scope_active_count(self, scope_key: ScopeKey) -> u32 {
        self.state
            .with_exec(|ex| ex.scopes.get(scope_key).map_or(0, |s| s.live_count))
    }

    #[inline]
    pub(crate) fn register_scope_waiter(
        self,
        scope_key: ScopeKey,
        waiter_task: Option<SlotKey>,
        ext_waker: &Waker,
    ) -> bool {
        self.state.with_exec(|ex| {
            let Some(scope) = ex.scopes.get_mut(scope_key) else {
                return false;
            };

            if scope.live_count == 0 {
                return false;
            }

            scope.waiter_task = waiter_task;
            if waiter_task.is_none()
                && let Some(w_slot) = ex.scope_ext_wakers.get_mut(scope_key.index() as usize)
            {
                match w_slot {
                    Some(prev) if prev.will_wake(ext_waker) => {}
                    other => *other = Some(ext_waker.clone()),
                }
            }

            true
        })
    }

    pub(crate) fn cancel_scope_children(self, scope_key: ScopeKey) -> usize {
        let mut cancelled = 0usize;
        loop {
            let next_child = self
                .state
                .with_exec(|ex| ex.scopes.get(scope_key).and_then(|s| s.head));
            let Some(child_key) = next_child else {
                break;
            };

            if self.cancel_task(TaskId(child_key)) {
                cancelled = cancelled.wrapping_add(1);
            } else {
                self.state.with_exec(|ex| {
                    let _ = Self::unlink_from_scope(ex, child_key, Some(scope_key));
                    if let Some(sc) = ex.scopes.get_mut(scope_key)
                        && sc.head == Some(child_key)
                    {
                        sc.head = ex
                            .cold_meta
                            .get(child_key.index() as usize)
                            .and_then(|cm| cm.scope_next);
                    }
                });
            }
        }

        cancelled
    }

    pub(crate) fn destroy_scope(self, scope_key: ScopeKey) -> usize {
        let n = self.cancel_scope_children(scope_key);
        let ext_w = self.state.with_exec(|ex| {
            let _ = ex.scopes.remove(scope_key);
            ex.scope_ext_wakers
                .get_mut(scope_key.index() as usize)
                .and_then(Option::take)
        });

        if let Some(w) = ext_w {
            w.wake();
        }

        n
    }

    fn unlink_from_scope(
        ex: &mut ExecCore<'a>,
        task_key: SlotKey,
        scope_key_opt: Option<ScopeKey>,
    ) -> (Option<SlotKey>, Option<Waker>) {
        let Some(sk) = scope_key_opt else {
            return (None, None);
        };

        if let Some(meta) = ex.tasks.get_mut(task_key) {
            if (meta.flags & META_SCOPED) == 0 {
                return (None, None);
            }

            meta.flags &= !META_SCOPED;
        }

        Self::unlink_scope_cold_links(ex, task_key, sk)
    }

    fn unlink_scope_cold_links(
        ex: &mut ExecCore<'a>,
        task_key: SlotKey,
        sk: ScopeKey,
    ) -> (Option<SlotKey>, Option<Waker>) {
        let slot_idx = task_key.index() as usize;
        let Some((prev_key, next_key)) = ex.cold_meta.get_mut(slot_idx).and_then(|cm| {
            if cm.scope_key != Some(sk) {
                return None;
            }

            let p = cm.scope_prev.take();
            let n = cm.scope_next.take();
            cm.scope_key = None;
            Some((p, n))
        }) else {
            return (None, None);
        };

        if let Some(pk) = prev_key
            && let Some(p_cm) = ex.cold_meta.get_mut(pk.index() as usize)
            && p_cm.scope_key == Some(sk)
        {
            p_cm.scope_next = next_key;
        }

        if let Some(nk) = next_key
            && let Some(n_cm) = ex.cold_meta.get_mut(nk.index() as usize)
            && n_cm.scope_key == Some(sk)
        {
            n_cm.scope_prev = prev_key;
        }

        let Some(scope) = ex.scopes.get_mut(sk) else {
            return (None, None);
        };

        if scope.head == Some(task_key) {
            scope.head = next_key;
        }

        scope.live_count = scope.live_count.saturating_sub(1);
        if scope.live_count == 0 {
            let local_w = scope.waiter_task.take();
            let ext_w = ex
                .scope_ext_wakers
                .get_mut(sk.index() as usize)
                .and_then(Option::take);
            return (local_w, ext_w);
        }

        (None, None)
    }

    #[inline]
    fn slot_key_from_hdr(ex: &ExecCore<'a>, idx: u32) -> Option<SlotKey> {
        if idx == NONE_U32 {
            return None;
        }

        ex.headers
            .get(idx as usize)
            .and_then(|h| SlotKey::from_u64(h.task_key_raw))
    }

    /// Cancels `id` immediately if suspended/runnable, or marks it for immediate teardown after
    /// `poll` returns if `id` is the currently executing task.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn cancel_task(self, id: TaskId) -> bool {
        enum CancelExtraction<'b> {
            NotFoundOrRunning,

            RetireNow {
                frame_ptr: *mut (),
                drop_fn: Option<ErasedDropFn>,
                pool_common: Option<&'b TaskPoolCommon<'b>>,
                slab_idx: u32,
                origin: SlabOrigin,
                join_ext: Option<Waker>,
                scope_ext: Option<Waker>,
            },
        }

        let extracted = self.state.with_exec(|ex| {
            let Some(meta_ref) = ex.tasks.get_mut(id.0) else {
                return CancelExtraction::NotFoundOrRunning;
            };

            if (meta_ref.flags & META_RUNNING) != 0 {
                meta_ref.flags |= META_CANCEL_REQ;
                return CancelExtraction::NotFoundOrRunning;
            }

            let slot_idx = id.0.index() as usize;
            let flags = meta_ref.flags;
            let scope_key = if (flags & META_SCOPED) != 0 {
                ex.cold_meta.get(slot_idx).and_then(|cm| cm.scope_key)
            } else {
                None
            };

            let join_waiter = if (flags & META_JOIN_WAITER) != 0 {
                ex.cold_meta
                    .get_mut(slot_idx)
                    .and_then(|cm| cm.join_waiter_task.take())
            } else {
                None
            };

            let (scope_local, scope_ext) = if scope_key.is_some() {
                Self::unlink_from_scope(ex, id.0, scope_key)
            } else {
                (None, None)
            };

            let Some(removed) = ex.tasks.remove(id.0) else {
                return CancelExtraction::NotFoundOrRunning;
            };

            if (removed.flags & META_QUEUED) != 0 {
                ex.sched.dec_runnable_on_cancel();
            }

            self.state.waker_page.clear_task_slot(id.0.index());
            if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                hdr.mark_free();
            }

            self.state
                .debug_header
                .active_tasks
                .store(ex.tasks.len(), Ordering::Relaxed);

            if let Some(jw) = join_waiter {
                let _ = Self::wake_in_exec(ex, jw);
            }

            if let Some(sw) = scope_local {
                let _ = Self::wake_in_exec(ex, sw);
            }

            let join_ext = if (flags & META_EXT_JOIN) != 0 {
                ex.join_ext_wakers.get_mut(slot_idx).and_then(Option::take)
            } else {
                None
            };

            CancelExtraction::RetireNow {
                frame_ptr: removed.frame_ptr,
                drop_fn: removed.vtable.drop_fn,
                pool_common: removed.pool_common,
                slab_idx: removed.slab_idx,
                origin: removed.origin,
                join_ext,
                scope_ext,
            }
        });

        match extracted {
            CancelExtraction::NotFoundOrRunning => false,
            CancelExtraction::RetireNow {
                frame_ptr,
                drop_fn,
                pool_common,
                slab_idx,
                origin,
                join_ext,
                scope_ext,
            } => {
                // Drop future OUTSIDE `with_exec` so nested Permit/IoFuture/Gate drops can mutate shard state!
                if let Some(dfn) = drop_fn {
                    #[allow(unsafe_code)]
                    // SAFETY: `frame_ptr` was owned by `id.0` which has just been removed from `ex.tasks`.
                    unsafe {
                        dfn(frame_ptr);
                    }
                }

                if let Some(pool) = pool_common {
                    pool.release_slot(slab_idx);
                } else {
                    self.state
                        .with_exec(|ex| ex.slabs.free_slot(origin, slab_idx));
                }

                if let Some(w) = join_ext {
                    w.wake();
                }

                if let Some(w) = scope_ext {
                    w.wake();
                }

                true
            }
        }
    }

    // =========================================================================
    // TimerWheel Integration Helpers (Used by `Sleep`, `IoFuture`, `carbyne::sync`)
    // =========================================================================

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn register_timer(
        self,
        deadline: Instant,
        waiter_task: Option<SlotKey>,
        ext_waker: Option<&Waker>,
        class: TimerClass,
    ) -> Option<TimerToken> {
        self.state.with_timers(|tm| {
            if class == TimerClass::Task && tm.task_timers >= tm.task_cap {
                tm.gauge.failed(1);
                return None;
            }

            let Ok(tok) = tm.wheel.schedule(deadline) else {
                tm.gauge.failed(1);
                return None;
            };

            let raw = tok.to_u64();
            let idx = (raw as u32) as usize;
            let gen_u32 = (raw >> 32) as u32;

            if class == TimerClass::Task {
                tm.task_timers += 1;
                tm.gauge.observe(tm.task_timers);
            }

            if let Some(slot) = tm.slots.get_mut(idx) {
                slot.waiter_task = waiter_task;
                slot.active_gen = gen_u32;
                slot.fired_gen = 0;
                slot.class = class;
            }

            if let Some(w_slot) = tm.ext_wakers.get_mut(idx) {
                if waiter_task.is_none() {
                    *w_slot = ext_waker.cloned();
                } else {
                    *w_slot = None;
                }
            }

            Some(tok)
        })
    }

    /// Arms the deadline of a parked future.
    ///
    /// With no timer slot free the future is woken instead, so it keeps re-checking the clock
    /// and still observes its deadline. A deadline is never dropped.
    #[inline]
    pub(crate) fn arm_deadline(
        self,
        deadline: Instant,
        waiter_task: Option<SlotKey>,
        waker: &Waker,
        class: TimerClass,
    ) -> Option<TimerToken> {
        let tok = self.register_timer(deadline, waiter_task, Some(waker), class);
        if tok.is_none() {
            waker.wake_by_ref();
        }

        tok
    }

    /// Makes sure `task` is woken at `deadline` or before, through its shared alarm.
    ///
    /// Whoever calls this re-checks its own deadline when the task is next polled, so an alarm
    /// that fires early for another deadline costs one poll and is armed again here.
    #[inline]
    pub(crate) fn ensure_task_alarm(self, task: SlotKey, deadline: Instant, waker: &Waker) {
        let idx = task.index() as usize;
        let stale = self.state.with_timers(|tm| {
            let alarm = tm.alarms.get(idx)?;
            if alarm.owner == Some(task) && alarm.token.is_some() && alarm.at <= deadline {
                return None;
            }

            Some(alarm.token)
        });

        let Some(stale_token) = stale else {
            return;
        };

        self.rearm_task_alarm(task, deadline, stale_token, waker);
    }

    #[inline(never)]
    fn rearm_task_alarm(
        self,
        task: SlotKey,
        deadline: Instant,
        stale_token: Option<TimerToken>,
        waker: &Waker,
    ) {
        // Left by an earlier task in this slot, or set for a later deadline.
        if let Some(tok) = stale_token {
            self.cancel_timer(tok);
        }

        let token = self.arm_deadline(deadline, Some(task), waker, TimerClass::Alarm);
        self.state.with_timers(|tm| {
            if let Some(alarm) = tm.alarms.get_mut(task.index() as usize) {
                *alarm = TaskAlarm {
                    owner: Some(task),
                    token,
                    at: deadline,
                };
            }
        });
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn update_timer_waiter(
        self,
        token: TimerToken,
        waiter_task: Option<SlotKey>,
        ext_waker: &Waker,
    ) {
        let raw = token.to_u64();
        let idx = (raw as u32) as usize;
        let gen_u32 = (raw >> 32) as u32;

        self.state.with_timers(|tm| {
            if let Some(slot) = tm.slots.get_mut(idx)
                && slot.active_gen == gen_u32
            {
                slot.waiter_task = waiter_task;
                if waiter_task.is_none()
                    && let Some(w_slot) = tm.ext_wakers.get_mut(idx)
                {
                    match w_slot {
                        Some(prev) if prev.will_wake(ext_waker) => {}
                        other => *other = Some(ext_waker.clone()),
                    }
                }
            }
        });
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn take_timer_fired(self, token: TimerToken) -> bool {
        let raw = token.to_u64();
        let idx = (raw as u32) as usize;
        let gen_u32 = (raw >> 32) as u32;

        self.state.with_timers(|tm| {
            if let Some(slot) = tm.slots.get_mut(idx)
                && slot.fired_gen == gen_u32
            {
                slot.fired_gen = 0;
                return true;
            }

            false
        })
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn cancel_timer(self, token: TimerToken) {
        let raw = token.to_u64();
        let idx = (raw as u32) as usize;
        let gen_u32 = (raw >> 32) as u32;

        self.state.with_timers(|tm| {
            let was_scheduled = tm.wheel.cancel(token);
            if let Some(slot) = tm.slots.get_mut(idx)
                && slot.active_gen == gen_u32
            {
                if was_scheduled && slot.class == TimerClass::Task {
                    tm.task_timers = tm.task_timers.saturating_sub(1);
                }

                slot.waiter_task = None;
                slot.active_gen = 0;
                slot.fired_gen = 0;
                if let Some(w_slot) = tm.ext_wakers.get_mut(idx) {
                    *w_slot = None;
                }
            }
        });
    }

    // =========================================================================
    // Completion I/O Staging & Capability Futures
    // =========================================================================

    /// Reports this shard's ticks, tasks, I/O buffers, and file operations to `tel` from now on.
    pub fn observe(self, tel: ShardTelemetry<'a>) {
        let _ = self.state.observer.set(ShardObserver::new(tel));
    }

    /// Notes when an operation starts, if it is one that an observed shard times.
    #[inline]
    fn io_staged(self, key: SlotKey, op: &OpDescriptor) {
        if self.state.observer.get().is_some()
            && let Some(started) = self.state.io_started.get(key.index() as usize)
        {
            started.set(if is_on_file(op) { self.now() } else { UNTIMED });
        }
    }

    /// Reports an operation whose result its task now has.
    #[inline]
    pub(crate) fn io_finished(self, key: SlotKey, opcode: u8, result: Result<u32, OsError>) {
        if let Some(observer) = self.state.observer.get()
            && let Some(started) = self.state.io_started.get(key.index() as usize)
            && started.get() != UNTIMED
        {
            let took = self.now().saturating_duration_since(started.get());
            observer.file_operation(opcode, took, result.err());
        }
    }

    /// Stages a general [`Submission`] + [`DmaResource`] and returns an [`IoFuture`] bounded by `deadline`.
    pub fn submit_io(
        self,
        mut submission: Submission,
        dma: DmaResource<'a>,
        deadline: Option<Deadline>,
    ) -> IoFuture<'a> {
        if submission.sched_group == 0 {
            submission.sched_group = self.current_sched_group().as_u8();
        }

        if let Some(dl) = deadline
            && dl.is_expired(self.now())
        {
            return IoFuture {
                ctx: self,
                op_key: None,
                immediate: Some((Err(OsError::timed_out()), dma)),
                deadline: None,
                timer_token: None,
                cancel_requested_on_timeout: false,
                io_opcode: submission.op.opcode() as u8,
                handle_id: submission.op.primary_handle_debug_id(),
            };
        }

        let io_opcode = submission.op.opcode() as u8;
        let handle_id = submission.op.primary_handle_debug_id();
        let staged = self.state.with_io(|table| table.stage(submission, dma));

        match staged {
            Ok(key) => {
                self.io_staged(key, &submission.op);
                IoFuture {
                    ctx: self,
                    op_key: Some(key),
                    immediate: None,
                    deadline,
                    timer_token: None,
                    cancel_requested_on_timeout: false,
                    io_opcode,
                    handle_id,
                }
            }
            Err(StageError {
                kind,
                dma: returned_dma,
            }) => {
                let err = match kind {
                    StageErrorKind::Full => OsError::would_block(),
                    StageErrorKind::InvalidDma => OsError::invalid_input(),
                };

                IoFuture {
                    ctx: self,
                    op_key: None,
                    immediate: Some((Err(err), returned_dma)),
                    deadline: None,
                    timer_token: None,
                    cancel_requested_on_timeout: false,
                    io_opcode,
                    handle_id,
                }
            }
        }
    }

    async fn submit_read_buf(
        self,
        sub: Submission,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        let (res, dma) = self
            .submit_io(sub, DmaResource::ReadBuf(buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        match res {
            Ok(n) => {
                // Initialized length was already committed by either the kernel reactor
                // (`reap_kernel_completions`) or the simulator (`write_simulated_read`).
                let capped = (n as usize).min(out_buf.len());
                (Ok(capped), out_buf)
            }
            Err(err) => (Err(err), out_buf),
        }
    }

    /// Reads up to `buf.capacity()` bytes from `file` at `offset`, returning `(Result<usize, OsError>, IoBuf)`.
    pub async fn read_at(
        self,
        file: &FileCap,
        offset: u64,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        #[allow(clippy::cast_possible_truncation)]
        let sub_res = Submission::read_at(file, offset, buf.capacity() as u32, buf.base_addr());
        let Ok(sub) = sub_res else {
            return (Err(OsError::invalid_input()), buf);
        };

        self.submit_read_buf(sub, buf, deadline).await
    }

    /// Writes `buf.as_slice()` (`0..buf.len()`) to `file` at `offset`, returning `(Result<usize, OsError>, IoBuf)`.
    pub async fn write_at(
        self,
        file: &FileCap,
        offset: u64,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        #[allow(clippy::cast_possible_truncation)]
        let sub_res = Submission::write_at(file, offset, buf.len() as u32, buf.base_addr());
        let Ok(sub) = sub_res else {
            return (Err(OsError::invalid_input()), buf);
        };

        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        (res.map(|n| n as usize), out_buf)
    }

    /// Flushes `file` (`fsync` or `fdatasync`).
    pub async fn fsync(
        self,
        file: &FileCap,
        datasync_only: bool,
        deadline: Option<Deadline>,
    ) -> Result<(), OsError> {
        let (res, _) = self
            .submit_io(
                Submission::fsync(file, datasync_only),
                DmaResource::None,
                deadline,
            )
            .await;
        res.map(|_| ())
    }

    /// Flushes directory metadata (`fsync(dir_fd)`), ensuring newly created/renamed/unlinked dentries
    /// survive power loss on both real filesystems and `SimStorage`.
    pub async fn fsync_dir(self, dir: &DirCap, deadline: Option<Deadline>) -> Result<(), OsError> {
        let (res, _) = self
            .submit_io(Submission::fsync_dir(dir), DmaResource::None, deadline)
            .await;
        res.map(|_| ())
    }

    /// Writes all `buf.len()` bytes to `file` starting at `offset` across any short buffered writes.
    pub async fn write_all_at(
        self,
        file: &FileCap,
        offset: u64,
        mut buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<(), SendAllError>, IoBuf<'a>) {
        let total = buf.len();
        let mut sent = 0usize;
        while sent < total {
            let slice = match buf.slice(sent..total) {
                Ok(s) => s,
                Err((_, recovered)) => {
                    return (
                        Err(SendAllError {
                            err: OsError::invalid_input(),
                            bytes_sent: sent,
                        }),
                        recovered,
                    );
                }
            };

            #[allow(clippy::cast_possible_truncation)]
            let sub_res = Submission::write_at(
                file,
                offset.saturating_add(sent as u64),
                slice.len() as u32,
                slice.as_ptr().addr(),
            );

            let Ok(sub) = sub_res else {
                return (
                    Err(SendAllError {
                        err: OsError::invalid_input(),
                        bytes_sent: sent,
                    }),
                    slice.into_inner(),
                );
            };

            let (res, dma) = self
                .submit_io(sub, DmaResource::WriteSlice(slice), deadline)
                .await;
            let Some(recovered) = dma.into_io_buf() else {
                carbyne_sys::exit(134);
            };

            buf = recovered;
            match res {
                Ok(0) => {
                    return (
                        Err(SendAllError {
                            err: OsError::io(),
                            bytes_sent: sent,
                        }),
                        buf,
                    );
                }
                Ok(n) => sent = sent.saturating_add(n as usize),
                Err(err) => {
                    return (
                        Err(SendAllError {
                            err,
                            bytes_sent: sent,
                        }),
                        buf,
                    );
                }
            }
        }

        (Ok(()), buf)
    }

    /// Opens a file confined beneath `dir` via Zombie-safe `OpenAt2` path staging, returning `(Result<FileCap, OsError>, IoBuf)`.
    pub async fn open_file_at<'p>(
        self,
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        how: OpenHow,
        direct_align: Option<Align>,
        mut scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<FileCap, OsError>, IoBuf<'a>) {
        let is_virt = matches!(dir.raw_handle(), RawIoHandle::Virtual { .. });
        let sub =
            match Submission::open_at2(dir, path, how, direct_align.is_some(), &mut scratch_buf) {
                Ok(s) => s,
                Err(e) => return (Err(e), scratch_buf),
            };

        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(scratch_buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        let cap_res = res.map(|raw_val| {
            let h = decode_returned_handle(is_virt, raw_val);
            direct_align.map_or_else(
                || FileCap::new_buffered(h),
                |align| FileCap::new_direct(h, align),
            )
        });

        (cap_res, out_buf)
    }

    /// Opens a subdirectory confined beneath `dir` via `OpenAt2`.
    pub async fn open_dir_at<'p>(
        self,
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        how: OpenHow,
        mut scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<DirCap, OsError>, IoBuf<'a>) {
        let is_virt = matches!(dir.raw_handle(), RawIoHandle::Virtual { .. });
        let sub = match Submission::open_at2(dir, path, how, false, &mut scratch_buf) {
            Ok(s) => s,
            Err(e) => return (Err(e), scratch_buf),
        };

        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(scratch_buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        (
            res.map(|v| DirCap::from_raw(decode_returned_handle(is_virt, v))),
            out_buf,
        )
    }

    /// Unlinks a confined [`LeafName`] entry beneath `dir`.
    pub async fn unlink_at(
        self,
        dir: &DirCap,
        name: LeafName<'_>,
        flags: UnlinkFlags,
        mut scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<(), OsError>, IoBuf<'a>) {
        let sub = match Submission::unlink_at(dir, name, flags, &mut scratch_buf) {
            Ok(s) => s,
            Err(e) => return (Err(e), scratch_buf),
        };

        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(scratch_buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        (res.map(|_| ()), out_buf)
    }

    /// Atomically renames confined [`LeafName`] `old_name` in `old_dir` to `new_name` in `new_dir`.
    #[allow(clippy::too_many_arguments)]
    pub async fn rename_at(
        self,
        old_dir: &DirCap,
        old_name: LeafName<'_>,
        new_dir: &DirCap,
        new_name: LeafName<'_>,
        flags: RenameFlags,
        mut scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<(), OsError>, IoBuf<'a>) {
        let sub = match Submission::rename_at(
            old_dir,
            old_name,
            new_dir,
            new_name,
            flags,
            &mut scratch_buf,
        ) {
            Ok(s) => s,
            Err(e) => return (Err(e), scratch_buf),
        };

        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(scratch_buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        (res.map(|_| ()), out_buf)
    }

    /// Creates a confined [`LeafName`] directory beneath `dir`.
    pub async fn mkdir_at(
        self,
        dir: &DirCap,
        name: LeafName<'_>,
        mode: FileMode,
        mut scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<(), OsError>, IoBuf<'a>) {
        let sub = match Submission::mkdir_at(dir, name, mode, &mut scratch_buf) {
            Ok(s) => s,
            Err(e) => return (Err(e), scratch_buf),
        };

        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(scratch_buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        (res.map(|_| ()), out_buf)
    }

    /// Opens a file confined beneath `dir` into a shard-private `io_uring` direct descriptor
    /// (`IORING_FILE_INDEX_ALLOC`), or a virtual handle under `SimEngine`.
    pub async fn open_file_direct_at<'p>(
        self,
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        how: OpenHow,
        direct_align: Option<Align>,
        mut scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<FileCap, OsError>, IoBuf<'a>) {
        let is_virt = matches!(dir.raw_handle(), RawIoHandle::Virtual { .. });
        let sub = match Submission::open_at2_direct(
            dir,
            path,
            how,
            direct_align.is_some(),
            &mut scratch_buf,
        ) {
            Ok(s) => s,
            Err(e) => return (Err(e), scratch_buf),
        };

        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(scratch_buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        let cap_res = res.map(|raw_val| {
            let h = if is_virt {
                RawIoHandle::unpack_virtual_u32(raw_val)
            } else {
                decode_returned_direct_fd(raw_val, &self.state.next_direct_gen)
            };

            direct_align.map_or_else(
                || FileCap::new_buffered(h),
                |align| FileCap::new_direct(h, align),
            )
        });

        (cap_res, out_buf)
    }

    /// Queries [`FileStat`] metadata for confined [`LeafName`] beneath `dir` (always nofollow).
    pub async fn stat_at(
        self,
        dir: &DirCap,
        name: LeafName<'_>,
        mut scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<FileStat, OsError>, IoBuf<'a>) {
        let sub = match Submission::stat_at(dir, name, &mut scratch_buf) {
            Ok(s) => s,
            Err(e) => return (Err(e), scratch_buf),
        };

        let (res, dma) = self
            .submit_io(sub, DmaResource::ReadBuf(scratch_buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        match res {
            Ok(_) => {
                let parsed = FileStat::decode_wire(out_buf.as_slice()).ok_or_else(OsError::io);
                (parsed, out_buf)
            }
            Err(err) => (Err(err), out_buf),
        }
    }

    async fn fstat_raw(
        self,
        handle: RawIoHandle,
        mut scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<FileStat, OsError>, IoBuf<'a>) {
        let sub = match Submission::fstat(handle, &mut scratch_buf) {
            Ok(s) => s,
            Err(e) => return (Err(e), scratch_buf),
        };

        let (res, dma) = self
            .submit_io(sub, DmaResource::ReadBuf(scratch_buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        match res {
            Ok(_) => {
                let parsed = FileStat::decode_wire(out_buf.as_slice()).ok_or_else(OsError::io);
                (parsed, out_buf)
            }
            Err(err) => (Err(err), out_buf),
        }
    }

    /// Queries [`FileStat`] metadata for an already-open [`FileCap`].
    pub async fn fstat(
        self,
        file: &FileCap,
        scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<FileStat, OsError>, IoBuf<'a>) {
        self.fstat_raw(file.raw_handle(), scratch_buf, deadline)
            .await
    }

    /// Queries [`FileStat`] metadata for an already-open [`DirCap`].
    pub async fn fstat_dir(
        self,
        dir: &DirCap,
        scratch_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<FileStat, OsError>, IoBuf<'a>) {
        self.fstat_raw(dir.raw_handle(), scratch_buf, deadline)
            .await
    }

    /// Truncates or extends `file` to `len` bytes.
    pub async fn ftruncate(
        self,
        file: &FileCap,
        len: u64,
        deadline: Option<Deadline>,
    ) -> Result<(), OsError> {
        let (res, _) = self
            .submit_io(
                Submission::ftruncate(file, len),
                DmaResource::None,
                deadline,
            )
            .await;
        res.map(|_| ())
    }

    /// Pre-allocates `[offset..offset + len]` disk blocks on `file`.
    pub async fn fallocate(
        self,
        file: &FileCap,
        mode: FallocateMode,
        offset: u64,
        len: u64,
        deadline: Option<Deadline>,
    ) -> Result<(), OsError> {
        let (res, _) = self
            .submit_io(
                Submission::fallocate(file, mode, offset, len),
                DmaResource::None,
                deadline,
            )
            .await;
        res.map(|_| ())
    }

    /// Accepts an inbound connection on `listener` into a shard-private direct descriptor slot
    /// (or virtual handle under `SimEngine`).
    pub async fn accept_direct(
        self,
        listener: &TcpListenerCap,
        deadline: Option<Deadline>,
    ) -> Result<TcpConn, OsError> {
        let is_virt = matches!(listener.raw_handle(), RawIoHandle::Virtual { .. });
        let (res, _) = self
            .submit_io(
                Submission::accept_direct(listener, false),
                DmaResource::None,
                deadline,
            )
            .await;
        let raw_val = res?;

        let h = if is_virt {
            RawIoHandle::unpack_virtual_u32(raw_val)
        } else {
            decode_returned_direct_fd(raw_val, &self.state.next_direct_gen)
        };

        Ok(TcpConn::from_raw(h))
    }

    /// Closes any consumed capability handle (`file.into_raw()`, `conn.into_raw()`, etc.).
    pub async fn close_raw(
        self,
        handle: RawIoHandle,
        deadline: Option<Deadline>,
    ) -> Result<(), OsError> {
        let (res, _) = self
            .submit_io(Submission::close_raw(handle), DmaResource::None, deadline)
            .await;
        res.map(|_| ())
    }

    /// Closes `handle` without waiting for the result, so that `Drop` can use it. OS descriptors
    /// close at once, and the reactor closes the others at the end of its tick.
    pub fn close_detached(self, handle: RawIoHandle) {
        #[allow(clippy::cast_possible_truncation)]
        let (allocate_direct_slot, raw_val) = match handle {
            RawIoHandle::OsFd(fd) => {
                let _ = carbyne_sys::os::fs::close(fd);
                return;
            }
            RawIoHandle::DirectSlot { slot, .. } => (true, slot),
            RawIoHandle::Virtual { id, generation } => (
                false,
                RawIoHandle::pack_virtual_u32(id as u16, generation as u16),
            ),
        };

        let queued = self.state.with_io(|table| {
            table.push_orphaned_open(carbyne_io::OrphanedOpen {
                opcode: carbyne_io::OpCode::Close,
                allocate_direct_slot,
                raw_val,
            })
        });
        debug_assert!(queued, "close queue is full");
    }

    /// Receives `0..=buf.capacity()` bytes on `conn`, setting `buf.len()` to bytes read on `Ok(n)`.
    pub async fn recv_some(
        self,
        conn: &TcpConn,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        #[allow(clippy::cast_possible_truncation)]
        let sub = Submission::recv(conn, buf.capacity() as u32, 0, false);
        self.submit_read_buf(sub, buf, deadline).await
    }

    /// Receives `0..=max_len.min(buf.capacity())` bytes on `conn`, setting `buf.len()` to bytes read on `Ok(n)`.
    pub fn recv_up_to(
        self,
        conn: &TcpConn,
        buf: IoBuf<'a>,
        max_len: usize,
        deadline: Option<Deadline>,
    ) -> impl Future<Output = (Result<usize, OsError>, IoBuf<'a>)> {
        self.recv_up_to_as(conn, buf, max_len, IoRole::Continue, deadline)
    }

    /// [`Self::recv_up_to`] for a receive in the given `role`.
    pub async fn recv_up_to_as(
        self,
        conn: &TcpConn,
        mut buf: IoBuf<'a>,
        max_len: usize,
        role: IoRole,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        buf.clear();
        let req = max_len.min(buf.capacity());
        if req == 0 {
            return (Ok(0), buf);
        }

        #[allow(clippy::cast_possible_truncation)]
        let sub = Submission::recv(conn, req as u32, 0, false).with_role(role);
        self.submit_read_buf(sub, buf, deadline).await
    }

    /// Receives bytes from `conn` directly into the writable tail of `stream` via zero-copy DMA.
    /// Returns `Err(OsError::out_of_memory())` if `stream` has no remaining capacity even after compaction.
    pub fn recv_into_stream(
        self,
        conn: &TcpConn,
        stream: &mut carbyne_io::StreamBuf<'a>,
        deadline: Option<Deadline>,
    ) -> impl Future<Output = Result<usize, OsError>> {
        self.recv_into_stream_as(conn, stream, IoRole::Continue, deadline)
    }

    /// [`Self::recv_into_stream`] for a receive in the given `role`.
    pub async fn recv_into_stream_as(
        self,
        conn: &TcpConn,
        stream: &mut carbyne_io::StreamBuf<'a>,
        role: IoRole,
        deadline: Option<Deadline>,
    ) -> Result<usize, OsError> {
        let Some(tail) = stream.take_recv_tail() else {
            return Err(OsError::out_of_memory());
        };

        let tail_len = tail.capacity();
        let Ok(tail_u32) = u32::try_from(tail_len) else {
            stream.restore_buf(tail.into_inner());
            return Err(OsError::invalid_input());
        };

        let sub = Submission::recv(conn, tail_u32, 0, false).with_role(role);
        let (res, dma) = self
            .submit_io(sub, DmaResource::ReadSlice(tail), deadline)
            .await;
        match (res, dma) {
            (Ok(n), DmaResource::ReadBuf(buf)) => {
                let added = n as usize;
                stream.restore_buf(buf);
                if added > tail_len {
                    return Err(OsError::io());
                }

                Ok(added)
            }
            (Ok(n), DmaResource::ReadSlice(slice_mut)) => {
                let added = n as usize;
                stream.restore_buf(slice_mut.into_inner());
                if added == 0 {
                    Ok(0)
                } else {
                    // Driver did not commit initialized bytes into the `ReadSlice`.
                    Err(OsError::io())
                }
            }
            (Err(e), dma) => {
                if let Some(buf) = dma.into_io_buf() {
                    stream.restore_buf(buf);
                }

                Err(e)
            }
            (Ok(_), dma) => {
                if let Some(buf) = dma.into_io_buf() {
                    stream.restore_buf(buf);
                }

                Err(OsError::io())
            }
        }
    }

    /// Awaits poll readiness (`Interest`) on `handle`, returning the triggered event bits.
    pub fn poll_ready(
        self,
        handle: RawIoHandle,
        interest: Interest,
        deadline: Option<Deadline>,
    ) -> impl Future<Output = Result<u32, OsError>> {
        self.poll_ready_as(handle, interest, IoRole::Continue, deadline)
    }

    /// [`Self::poll_ready`] for a wait in the given `role`.
    pub async fn poll_ready_as(
        self,
        handle: RawIoHandle,
        interest: Interest,
        role: IoRole,
        deadline: Option<Deadline>,
    ) -> Result<u32, OsError> {
        let (res, _) = self
            .submit_io(
                Submission::poll_add(handle, interest).with_role(role),
                DmaResource::None,
                deadline,
            )
            .await;
        res
    }

    /// Awaits OS process exit notification for `pid` on backends supporting `EVFILT_PROC`.
    #[allow(dead_code)]
    pub(crate) async fn wait_pid(
        self,
        pid: u32,
        deadline: Option<Deadline>,
    ) -> Result<u32, OsError> {
        let (res, _) = self
            .submit_io(Submission::wait_pid(pid), DmaResource::None, deadline)
            .await;
        res
    }

    /// Offloads a blocking worker-pool evaluation over `buf[..buf.len()]`, keeping `buf` pinned
    /// through `Zombie` cancellation until the worker completes.
    #[allow(clippy::cast_possible_truncation)]
    pub async fn offload_blocking(
        self,
        func: carbyne_io::BlockingWorkFn,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<u32, OsError>, Option<IoBuf<'a>>) {
        let len = buf.len() as u32;
        let (res, dma) = self
            .submit_io(
                Submission::offload(func, len),
                DmaResource::WriteBuf(buf),
                deadline,
            )
            .await;
        let returned = match dma {
            DmaResource::WriteBuf(b) | DmaResource::ReadBuf(b) => Some(b),
            _ => None,
        };
        (res, returned)
    }

    /// Reads `1..=max_len` bytes from a non-seekable stream descriptor (`pipe`, `signalfd`) at
    /// `offset = u64::MAX` into `buf`.
    pub async fn read_stream(
        self,
        handle: RawIoHandle,
        mut buf: IoBuf<'a>,
        max_len: usize,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        buf.clear();
        let req = max_len.min(buf.capacity());
        #[allow(clippy::cast_possible_truncation)]
        let sub = Submission::new(OpDescriptor::ReadAt {
            handle,
            offset: u64::MAX,
            len: req as u32,
            direct: false,
        });

        self.submit_read_buf(sub, buf, deadline).await
    }

    /// Writes all `buf.len()` bytes to a non-seekable stream descriptor (`pipe`) across any
    /// partial writes, returning exact `bytes_sent` on error or timeout.
    pub async fn write_stream_all(
        self,
        handle: RawIoHandle,
        mut buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<(), SendAllError>, IoBuf<'a>) {
        let total = buf.len();
        let mut written = 0usize;
        while written < total {
            let rem = total - written;
            let slice = match buf.slice(written..total) {
                Ok(s) => s,
                Err((_, recovered_buf)) => {
                    return (
                        Err(SendAllError {
                            err: OsError::invalid_input(),
                            bytes_sent: written,
                        }),
                        recovered_buf,
                    );
                }
            };

            #[allow(clippy::cast_possible_truncation)]
            let sub = Submission::new(OpDescriptor::WriteAt {
                handle,
                offset: u64::MAX,
                len: rem as u32,
                direct: false,
            });

            let (res, dma) = self
                .submit_io(sub, DmaResource::WriteSlice(slice), deadline)
                .await;
            let Some(recovered) = dma.into_io_buf() else {
                carbyne_sys::exit(134);
            };

            buf = recovered;
            match res {
                Ok(0) => {
                    return (
                        Err(SendAllError {
                            err: OsError::broken_pipe(),
                            bytes_sent: written,
                        }),
                        buf,
                    );
                }
                Ok(n) => {
                    written = written.saturating_add(n as usize);
                }
                Err(err) => {
                    return (
                        Err(SendAllError {
                            err,
                            bytes_sent: written,
                        }),
                        buf,
                    );
                }
            }
        }

        (Ok(()), buf)
    }

    /// Sends `1..=buf.len()` bytes on `conn` (explicit partial-write primitive; prefer [`Self::send_all`]).
    pub async fn send_some(
        self,
        conn: &TcpConn,
        mut buf: IoBuf<'a>,
        deadline: Option<Deadline>,
        mut zero_copy: bool,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        loop {
            #[allow(clippy::cast_possible_truncation)]
            let sub = Submission::send(conn, buf.len() as u32, 0, zero_copy);
            let (res, dma) = self
                .submit_io(sub, DmaResource::WriteBuf(buf), deadline)
                .await;
            let Some(out_buf) = dma.into_io_buf() else {
                carbyne_sys::exit(134);
            };

            if zero_copy
                && let Err(e) = res
                && matches!(e.kind(), ErrorKind::OutOfMemory | ErrorKind::Unsupported)
            {
                zero_copy = false;
                buf = out_buf;
                continue;
            }

            return (res.map(|n| n as usize), out_buf);
        }
    }

    /// Transmits all `buf.len()` bytes on `conn` across any short writes, returning exact `bytes_written` on error.
    pub async fn send_all(
        self,
        conn: &TcpConn,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<(), SendAllError>, IoBuf<'a>) {
        send_all_on_conn(self, conn, buf, deadline, false).await
    }

    /// Accepts an inbound connection on `listener`, returning a typed [`TcpConn`] across both
    /// OS (`LinuxUring`/`kqueue`/`IOCP`) and virtual (`SimEngine`) backends.
    pub async fn accept(
        self,
        listener: &TcpListenerCap,
        deadline: Option<Deadline>,
    ) -> Result<TcpConn, OsError> {
        let is_virt = matches!(listener.raw_handle(), RawIoHandle::Virtual { .. });
        let raw_val = self.accept_raw(listener, deadline).await?;
        Ok(TcpConn::from_raw(decode_returned_handle(is_virt, raw_val)))
    }

    /// Starts accepting on `listener` with one standing operation, so every connection that is
    /// already waiting is reaped in the same reactor turn instead of one per turn. Each
    /// connection is an admission ([`IoRole::Admit`]).
    pub const fn accept_stream<'l>(self, listener: &'l TcpListenerCap) -> TcpAccept<'a, 'l> {
        TcpAccept {
            ctx: self,
            listener,
            stream: None,
        }
    }

    /// Accepts an inbound connection on `listener`, returning the raw accepted fd/slot result.
    pub async fn accept_raw(
        self,
        listener: &TcpListenerCap,
        deadline: Option<Deadline>,
    ) -> Result<u32, OsError> {
        let (res, _) = self
            .submit_io(
                Submission::accept(listener, false),
                DmaResource::None,
                deadline,
            )
            .await;
        res
    }

    /// Connects `conn` to `peer`.
    pub async fn connect(
        self,
        conn: &TcpConn,
        peer: SocketAddr,
        deadline: Option<Deadline>,
    ) -> Result<(), OsError> {
        let (res, _) = self
            .submit_io(Submission::connect(conn, peer), DmaResource::None, deadline)
            .await;
        res.map(|_| ())
    }

    /// Shuts down `conn`.
    pub async fn shutdown(
        self,
        conn: &TcpConn,
        how: ShutdownHow,
        deadline: Option<Deadline>,
    ) -> Result<(), OsError> {
        let (res, _) = self
            .submit_io(Submission::shutdown(conn, how), DmaResource::None, deadline)
            .await;
        res.map(|_| ())
    }

    /// Sends a datagram on `sock` to `peer`.
    pub async fn send_to(
        self,
        sock: &UdpSock,
        peer: SocketAddr,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        #[allow(clippy::cast_possible_truncation)]
        let sub = Submission::send_to(sock, peer, buf.len() as u32, 0);
        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        (res.map(|n| n as usize), out_buf)
    }

    /// Sends a datagram to the peer that `sock` is connected to. Darwin rejects [`Self::send_to`]
    /// on a connected socket.
    pub async fn send_connected(
        self,
        sock: &UdpSock,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        #[allow(clippy::cast_possible_truncation)]
        let sub = Submission::send_connected(sock, buf.len() as u32, 0);
        let (res, dma) = self
            .submit_io(sub, DmaResource::WriteBuf(buf), deadline)
            .await;
        let Some(out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        (res.map(|n| n as usize), out_buf)
    }

    /// Receives a datagram on `sock` into `buf`.
    pub async fn recv_from(
        self,
        sock: &UdpSock,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, OsError>, IoBuf<'a>) {
        #[allow(clippy::cast_possible_truncation)]
        let sub = Submission::recv_from(sock, buf.capacity() as u32, 0);
        self.submit_read_buf(sub, buf, deadline).await
    }

    /// Receives a datagram on `sock` into `buf`, returning both the payload length and sender
    /// [`SocketAddr`]. `buf.capacity()` must be at least 128 bytes (`SockAddrStorage::SIZE`);
    /// on success `buf.as_slice()` contains the exact `n`-byte datagram payload.
    pub async fn recv_from_peer(
        self,
        sock: &UdpSock,
        mut buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> (Result<(usize, SocketAddr), OsError>, IoBuf<'a>) {
        let prefix = carbyne_net::SockAddrStorage::SIZE as usize;
        if buf.capacity() < prefix {
            return (Err(OsError::invalid_input()), buf);
        }

        buf.clear();
        if buf.resize_zeroed(prefix).is_err() {
            return (Err(OsError::invalid_input()), buf);
        }

        #[allow(clippy::cast_possible_truncation)]
        let payload_cap = (buf.capacity() - prefix) as u32;
        let sub = Submission::recv_from_peer(sock, payload_cap, 0);
        let (res, dma) = self
            .submit_io(sub, DmaResource::ReadBuf(buf), deadline)
            .await;
        let Some(mut out_buf) = dma.into_io_buf() else {
            carbyne_sys::exit(134);
        };

        let n = match res {
            Ok(n) => n as usize,
            Err(e) => {
                out_buf.clear();
                return (Err(e), out_buf);
            }
        };

        let Some(total) = prefix.checked_add(n) else {
            out_buf.clear();
            return (Err(OsError::io()), out_buf);
        };

        if total > out_buf.capacity() || out_buf.len() < total {
            out_buf.clear();
            return (Err(OsError::io()), out_buf);
        }

        let mut storage = carbyne_net::SockAddrStorage::zeroed();
        if let Some(addr_bytes) = out_buf.as_slice().get(..prefix) {
            storage.as_mut_bytes().copy_from_slice(addr_bytes);
        }

        let Ok(peer) = storage.to_socket_addr(carbyne_net::SockAddrStorage::SIZE) else {
            out_buf.clear();
            return (Err(OsError::unsupported()), out_buf);
        };

        if n > 0 {
            out_buf.as_mut_slice().copy_within(prefix..total, 0);
        }

        out_buf.truncate(n);
        (Ok((n, peer)), out_buf)
    }

    #[inline]
    pub(crate) fn try_take_io_completed(
        self,
        key: SlotKey,
    ) -> Option<(Result<u32, OsError>, DmaResource<'a>)> {
        self.state.with_io(|table| table.take_completed(key))
    }

    #[inline]
    pub(crate) fn cancel_staged_or_request_async_cancel(
        self,
        key: SlotKey,
    ) -> Result<(Option<Result<u32, OsError>>, DmaResource<'a>), ()> {
        self.state.with_io(|table| {
            if table.slot_state(key) == InFlightSlotState::Submitted {
                let _ = table.request_cancel_keep_waiter(key);
                Err(())
            } else {
                table.cancel_and_try_reclaim(key).map_err(|_| ())
            }
        })
    }

    #[inline]
    pub(crate) fn register_io_waiter(
        self,
        key: SlotKey,
        waiter_task: Option<SlotKey>,
        ext_waker: &Waker,
    ) {
        let ext = if waiter_task.is_none() {
            Some(ext_waker.clone())
        } else {
            None
        };

        self.state
            .with_io(|table| _ = table.register_waiter(key, waiter_task, ext));
    }

    #[inline]
    pub(crate) fn drop_io_future(self, key: SlotKey) -> CancelAction {
        self.state.with_io(|table| table.cancel_or_drop(key))
    }

    /// Stages a multishot [`Submission`] (`Accept { multishot: true, .. }` or provided-buffer
    /// `Recv { multishot: true, .. }`) and returns an [`IoMultishot`] stream handle.
    pub fn submit_multishot(self, mut submission: Submission) -> IoMultishot<'a> {
        if submission.sched_group == 0 {
            submission.sched_group = self.current_sched_group().as_u8();
        }

        let io_opcode = submission.op.opcode() as u8;
        let handle_id = submission.op.primary_handle_debug_id();
        if !submission.op.is_multishot() {
            return IoMultishot {
                ctx: self,
                op_key: None,
                immediate_err: Some(OsError::invalid_input()),
                io_opcode,
                handle_id,
            };
        }

        match self
            .state
            .with_io(|table| table.stage(submission, DmaResource::None))
        {
            Ok(key) => IoMultishot {
                ctx: self,
                op_key: Some(key),
                immediate_err: None,
                io_opcode,
                handle_id,
            },
            Err(StageError { kind, .. }) => IoMultishot {
                ctx: self,
                op_key: None,
                immediate_err: Some(match kind {
                    StageErrorKind::Full => OsError::would_block(),
                    StageErrorKind::InvalidDma => OsError::invalid_input(),
                }),
                io_opcode,
                handle_id,
            },
        }
    }

    #[inline]
    pub(crate) fn pop_io_multishot_item(
        self,
        key: SlotKey,
    ) -> Option<(Result<u32, OsError>, CompletionFlags)> {
        self.state.with_io(|table| table.pop_multishot_cqe(key))
    }
}

/// Single-shard cooperative executor & 5-stage deterministic reactor carved from a startup [`Arena`].
///
///Identical [`ShardExecutor`] instances run pinned to dedicated cores over `LinuxUring` in
/// production and multiplexed `M x K`-way on a single thread inside `SimCluster`.
pub struct ShardExecutor<'a> {
    state: &'a ShardState<'a>,
    cleaned_up: bool,
    _not_send: PhantomData<*mut ()>,
}

impl fmt::Debug for ShardExecutor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardExecutor")
            .field("node_id", &self.state.node_id)
            .field("shard_id", &self.state.shard_id)
            .field("active_tasks", &self.ctx().active_tasks())
            .field("runnable_tasks", &self.ctx().runnable_tasks())
            .finish()
    }
}

impl<'a> ShardExecutor<'a> {
    /// Carves a complete `ShardExecutor` from `arena` with zero heap allocations.
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, cfg: ShardConfig) -> Result<Self, RuntimeError> {
        Self::new_in_with_notify(arena, cfg, None)
    }

    /// Carves a complete `ShardExecutor` from `arena` with an optional cross-thread wakeup hook.
    #[allow(clippy::too_many_lines)]
    pub fn new_in_with_notify(
        arena: &mut Arena<'a>,
        cfg: ShardConfig,
        remote_notify: Option<&'a dyn RemoteWakeNotify>,
    ) -> Result<Self, RuntimeError> {
        if cfg.max_tasks == 0 {
            return Err(RuntimeError::ZeroCapacity);
        }

        let max_tasks = cfg.max_tasks;
        let max_scopes = cfg.max_scopes.max(1);
        let max_timers = cfg.max_timers.max(1);
        let max_io = cfg.max_inflight_io.max(1);

        arena.section("runtime.tasks");
        let tasks = SlotMap::new_in(arena, max_tasks)?;
        let cold_meta = arena.alloc_with(max_tasks as usize, |_| TaskColdMeta::EMPTY)?;
        let join_ext_wakers = arena.alloc_with(max_tasks as usize, |_| None)?;
        let scopes = SlotMap::new_in(arena, max_scopes)?;
        let scope_ext_wakers = arena.alloc_with(max_scopes as usize, |_| None)?;
        arena.section("runtime.sched");
        let sched = GroupScheduler::new_in(arena, max_tasks, cfg.default_shares)?;
        arena.section("runtime.task_slabs");
        let slabs_val = InlineTaskSlabs::new_in(arena, cfg.inline_slabs)?;
        let slabs: &'a InlineTaskSlabs<'a> = arena.alloc_val(slabs_val)?;
        arena.section("runtime.task_headers");
        let headers = arena.alloc_zeroed::<TaskHeader>(max_tasks as usize)?;
        arena.section("runtime.wakers");
        let wakers = WakerTable::new_in(arena, max_tasks, remote_notify)?;

        arena.section("runtime.timers");
        // One slot per in-flight I/O operation and one per task are added so an I/O deadline
        // can always be armed.
        let timer_slots_total = max_timers.saturating_add(max_io).saturating_add(max_tasks);
        let timer_gauge = arena.gauge("timers", size_of::<TimerWaiterSlot>(), max_timers);
        let wheel = TimerWheel::new_in(arena, timer_slots_total, cfg.timer_tick, cfg.initial_now)?;
        let timer_slots = arena.alloc_with(timer_slots_total as usize, |_| TimerWaiterSlot {
            waiter_task: None,
            active_gen: 0,
            fired_gen: 0,
            class: TimerClass::Task,
        })?;

        let timer_ext_wakers = arena.alloc_with(timer_slots_total as usize, |_| None)?;
        let alarms = arena.alloc_with(max_tasks as usize, |_| TaskAlarm {
            owner: None,
            token: None,
            at: cfg.initial_now,
        })?;

        arena.section("runtime.io_table");
        let io_table = InFlightTable::new_in(arena, max_io)?;
        let io_started = arena.alloc_with(max_io as usize, |_| Cell::new(UNTIMED))?;

        arena.section("runtime.admission");
        let admit_cap = if cfg.admit_per_tick == 0 { 1 } else { max_io };
        let admit_gauge = arena.gauge("admissions", size_of::<Deferred>(), admit_cap);
        let admit_queue = RingBuf::new_in(arena, admit_cap as usize)?;
        let tasks_ptr = headers.as_ptr();
        let io_meta_slice = io_table.debug_metadata();
        let io_meta_ptr = io_meta_slice.as_ptr();
        #[allow(clippy::cast_possible_truncation)]
        let io_meta_cap = io_meta_slice.len() as u32;

        arena.section("runtime.state");
        let debug_header = arena.alloc_val(ShardDebugHeader::new(
            cfg.node_id,
            cfg.shard_id.as_u16(),
            tasks_ptr,
            max_tasks,
            io_meta_ptr,
            io_meta_cap,
        ))?;

        debug_header
            .cached_now_ns
            .store(cfg.initial_now.as_nanos(), Ordering::Relaxed);

        let reg_slot = if cfg.register_debug_root {
            __CARBYNE_DEBUG_ROOT.register(debug_header)
        } else {
            None
        };

        let contexts_slice = wakers.context_slice();
        let waker_page = wakers.page();
        let state = arena.alloc_val(ShardState {
            current_task_raw: Cell::new(0),
            cached_now: Cell::new(cfg.initial_now),
            current_span: Cell::new(0),
            contexts_slice,
            waker_page,
            debug_header,
            coop_remaining: Cell::new(cfg.coop_budget.max(1)),
            coop_budget_cfg: cfg.coop_budget.max(1),
            node_id: cfg.node_id,
            shard_id: cfg.shard_id,
            current_group: Cell::new(SchedGroupId::DEFAULT),
            self_yielded: Cell::new(false),
            in_fast_burst: Cell::new(false),
            nursery_len: Cell::new(0),
            pure_virtual_vruntime: cfg.pure_virtual_vruntime,
            buggify_enabled: Cell::new(false),
            exec_borrowed: Cell::new(false),
            driving: Cell::new(false),
            crashed: Cell::new(false),
            next_sync_id: Cell::new(1),
            next_direct_gen: Cell::new(1),
            cpu_clock_fn: cfg.cpu_clock_fn,
            buggify_prob_ppm: Cell::new(0),
            buggify_hook: Cell::new(None),
            resume_epoch: Cell::new(0),
            last_resume_gap: Cell::new(None),
            pending_lifecycle: Cell::new(None),
            topology: Cell::new(&SINGLE_SHARD_TOPOLOGY),
            debug_slot: Cell::new(reg_slot),
            slabs,
            exec: UnsafeCell::new(ExecCore {
                tasks,
                cold_meta,
                join_ext_wakers,
                scopes,
                scope_ext_wakers,
                sched,
                slabs,
                headers,
                wakers,
            }),
            fast_burst: UnsafeCell::new(FastBurstState::new()),
            timers: RefCell::new(TimerCore {
                wheel,
                slots: timer_slots,
                ext_wakers: timer_ext_wakers,
                alarms,
                task_timers: 0,
                task_cap: max_timers,
                gauge: timer_gauge,
            }),
            io: RefCell::new(io_table),
            admission: RefCell::new(Admission {
                queue: admit_queue,
                per_tick: cfg.admit_per_tick,
                handled: 0,
                waited: 0,
                gauge: admit_gauge,
            }),
            rng: RefCell::new(Rng::from_seed(cfg.seed)),
            observer: OnceCell::new(),
            io_started,
        })?;

        Ok(Self {
            state,
            cleaned_up: false,
            _not_send: PhantomData,
        })
    }

    /// Returns the `Copy`, `!Send` [`ShardCtx`] capability handle for this shard.
    #[must_use]
    #[inline]
    pub const fn ctx(&self) -> ShardCtx<'a> {
        ShardCtx {
            state: self.state,
            _not_send: PhantomData,
        }
    }

    /// Records an OS app-suspension resume gap (`LifecycleEvent::Resumed { gap }`) on this shard.
    #[inline]
    pub fn record_resume(&self, gap: Duration) {
        self.state
            .resume_epoch
            .set(self.state.resume_epoch.get().wrapping_add(1));
        self.state.last_resume_gap.set(Some(gap));
        self.state
            .pending_lifecycle
            .set(Some(LifecycleEvent::Resumed { gap }));
    }

    /// Pops any pending [`LifecycleEvent`] (such as `Resumed { gap }`) observed on this shard.
    #[must_use]
    #[inline]
    pub fn take_lifecycle_event(&self) -> Option<LifecycleEvent> {
        self.state.pending_lifecycle.take()
    }

    /// Monotonically increasing counter of app-suspension resume events observed on this shard.
    #[must_use]
    #[inline]
    pub const fn resume_epoch(&self) -> u64 {
        self.state.resume_epoch.get()
    }

    /// Duration of the most recent observed suspension gap on this shard, if any.
    #[must_use]
    #[inline]
    pub const fn last_resume_gap(&self) -> Option<Duration> {
        self.state.last_resume_gap.get()
    }

    /// Binds the node's [`TopologyMap`] so `ctx.topology().shard_for_hash(...)` routes across all shards.
    #[inline]
    pub fn set_topology(&self, topology: &'a TopologyMap) {
        self.state.topology.set(topology);
    }

    /// Enables or disables `ctx.buggify("site")` with uniform probability in parts-per-million (`0..=1_000_000`).
    pub fn set_buggify_ppm(&self, enabled: bool, prob_ppm: u32) {
        self.state.buggify_enabled.set(enabled);
        self.state.buggify_prob_ppm.set(prob_ppm.min(1_000_000));
    }

    /// Installs a custom per-site [`BuggifyHook`] (used by `SimEngine` Swarm configurations).
    pub fn set_buggify_hook(&self, enabled: bool, hook: &'a dyn BuggifyHook) {
        self.state.buggify_enabled.set(enabled);
        self.state.buggify_hook.set(Some(hook));
    }

    /// Clears any remote wakeup callback and unregisters from `WAKER_REGISTRY`, waiting for any
    /// concurrent remote `wake()` reader to exit.
    pub fn clear_remote_wake_notify(&self) {
        self.state
            .with_exec(|ex| ex.wakers.clear_remote_notify_and_unregister());
    }

    /// Returns `true` if external `Waker::wake()` calls are waiting to be drained.
    #[must_use]
    #[inline]
    pub fn has_pending_external_wakers(&self) -> bool {
        self.state.waker_page.has_pending()
    }

    /// Number of operations currently `Staged` in userspace inside [`InFlightTable`].
    #[must_use]
    #[inline]
    pub fn staged_io_count(&self) -> u32 {
        self.state.with_io(|t| t.staged_ops())
    }

    /// Number of operations currently live in kernel/simulator DMA (`Submitted + Zombie`).
    #[must_use]
    #[inline]
    pub fn inflight_or_zombie_io(&self) -> u32 {
        self.state.with_io(|t| t.inflight_or_zombie_count())
    }

    /// Number of free multishot item nodes currently available in [`InFlightTable`].
    #[must_use]
    #[inline]
    pub fn available_multishot_nodes(&self) -> usize {
        self.state.with_io(|t| t.available_multishot_nodes())
    }

    /// Cancels all live tasks cleanly (transitioning in-flight `IoFuture`s to `Zombie`) prior to
    /// ring shutdown.
    pub fn cancel_all_tasks_for_shutdown(&mut self) {
        loop {
            let next_id = self
                .state
                .with_exec(|ex| ex.tasks.iter().next().map(|(k, _)| TaskId(k)));
            let Some(tid) = next_id else {
                break;
            };

            if !self.ctx().cancel_task(tid) {
                break;
            }
        }
    }

    /// Earliest scheduled `Instant` in the shard's `TimerWheel`, if any timers are armed.
    #[must_use]
    pub fn next_timer_expiry(&self) -> Option<Instant> {
        self.state.with_timers(|tm| tm.wheel.next_expiry())
    }

    /// Scoped read-only inspection of the shard's contiguous `#[repr(C)]` [`TaskHeader`] array
    /// for Glass-Box / deadlock analysis (guarded by `exec_borrowed` so task mutations cannot alias).
    pub fn with_task_headers<R, F>(&self, f: F) -> R
    where
        F: FnOnce(&[TaskHeader]) -> R,
    {
        self.state.with_exec(|ex| f(ex.headers))
    }

    /// Exclusive access to the shard's [`InFlightTable`] for completion drivers (`LinuxUring`, `SimEngine`, etc.).
    pub fn with_inflight_table<R, F>(&self, f: F) -> R
    where
        F: FnOnce(&mut InFlightTable<'a, 'a>) -> R,
    {
        self.state.with_io(f)
    }

    /// Deregisters `__CARBYNE_DEBUG_ROOT` and `WAKER_REGISTRY` without running task or buffer `Drop`
    /// destructors, allowing `SimCluster::crash_node` to `core::mem::forget(executor)` and rewind
    /// `Scratch` memory cleanly with zero dangling waker pointers!
    pub fn prepare_hard_crash_forget(&mut self) {
        self.state.crashed.set(true);
        if let Some(slot) = self.state.debug_slot.take() {
            __CARBYNE_DEBUG_ROOT.unregister(slot, self.state.debug_header);
        }

        self.state.with_exec(|ex| ex.wakers.unregister());
        self.cleaned_up = true;
    }

    // =========================================================================
    // Five-Stage Deterministic Reactor Pipeline
    // =========================================================================

    /// **Stage 1:** Updates `cached_now` and batch-expires all timers `<= now` into ready task queues.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn advance_time(&mut self, now: Instant) -> usize {
        if self.state.driving.replace(true) {
            borrow_violation_abort();
        }

        let cur = self.state.cached_now.get();
        let next_now = if now > cur { now } else { cur };
        self.state.cached_now.set(next_now);
        self.state
            .debug_header
            .cached_now_ns
            .store(next_now.as_nanos(), Ordering::Relaxed);

        let mut total_expired = 0usize;
        let mut batch = [TimerToken::DANGLING; 64];
        let mut to_wake_local = [None; 64];
        let mut to_wake_ext: [Option<Waker>; 64] = [const { None }; 64];

        loop {
            let n = self.state.with_timers(|tm| {
                let count = tm.wheel.advance_to(next_now, &mut batch);
                for (b_idx, &tok) in batch.iter().take(count).enumerate() {
                    let raw = tok.to_u64();
                    let idx = (raw as u32) as usize;
                    let gen_u32 = (raw >> 32) as u32;

                    let (local_w, ext_w) = if let Some(slot) = tm.slots.get_mut(idx)
                        && slot.active_gen == gen_u32
                    {
                        slot.fired_gen = gen_u32;
                        slot.active_gen = 0;
                        if slot.class == TimerClass::Task {
                            tm.task_timers = tm.task_timers.saturating_sub(1);
                        }

                        let lw = slot.waiter_task.take();
                        let ew = tm.ext_wakers.get_mut(idx).and_then(Option::take);
                        if slot.class == TimerClass::Alarm
                            && let Some(alarm) =
                                lw.and_then(|tk| tm.alarms.get_mut(tk.index() as usize))
                            && alarm.token == Some(tok)
                        {
                            alarm.token = None;
                        }

                        (lw, ew)
                    } else {
                        (None, None)
                    };

                    if let Some(dst) = to_wake_local.get_mut(b_idx) {
                        *dst = local_w;
                    }

                    if let Some(dst) = to_wake_ext.get_mut(b_idx) {
                        *dst = ext_w;
                    }
                }

                count
            });

            if n == 0 {
                break;
            }

            total_expired = total_expired.wrapping_add(n);

            self.state.with_exec(|ex| {
                for &tk_opt in to_wake_local.iter().take(n) {
                    if let Some(tk) = tk_opt {
                        let _ = ShardCtx::wake_in_exec(ex, tk);
                    }
                }
            });

            for w_slot in to_wake_ext.iter_mut().take(n) {
                if let Some(w) = w_slot.take() {
                    w.wake();
                }
            }

            if n < batch.len() {
                break;
            }
        }

        self.state.driving.set(false);
        total_expired
    }

    /// **Stage 2 (safe):** Drains external `Waker::wake()` bits and processes a batch of
    /// already-initialized simulated CQEs (where the simulator populated read buffers via
    /// `DriverDmaView::write_simulated_read` / `fill_simulated_read`).
    #[must_use]
    pub fn reap_completions(&mut self, cqes: &[Completion]) -> usize {
        self.reap_completions_inner(cqes, false, true)
    }

    /// **Stage 2 (kernel DMA):** Commits kernel DMA read lengths for real OS `io_uring` CQEs and
    /// reaps them into the executor.
    ///
    /// # Safety
    ///
    /// Every `Completion` in `cqes` must originate from the real OS kernel `io_uring` completion
    /// queue for this executor's `InFlightTable`, guaranteeing that the kernel initialized the
    /// reported read bytes in each op's DMA buffer prior to posting the CQE.
    #[must_use]
    #[allow(unsafe_code)]
    pub unsafe fn reap_kernel_completions(&mut self, cqes: &[Completion]) -> usize {
        self.reap_completions_inner(cqes, true, true)
    }

    /// **Stage 2b:** Lets in this tick's share of the admissions reaped so far, oldest first.
    /// Returns how many it let in.
    ///
    /// Every reactor calls this once a tick, after reaping and before polling.
    pub fn admit_completions(&mut self) -> usize {
        let quota = self.state.with_admission(|adm| {
            let quota = adm.quota();
            adm.handled = 0;
            quota
        });

        self.admit_up_to(quota)
    }

    /// Spends what is left of this tick's admission budget, as a tick full of work in progress
    /// does: until the next [`Self::admit_completions`], every admission reaped is queued.
    /// The simulator uses this to produce the backlog a loaded shard has.
    pub fn hold_admissions(&mut self) {
        self.state
            .with_admission(|adm| adm.handled = adm.handled.max(adm.per_tick));
    }

    /// Lets in every waiting admission, for a shard that is shutting down.
    pub fn admit_all_completions(&mut self) -> usize {
        self.admit_up_to(usize::MAX)
    }

    /// Admissions reaped but not yet let in. While there are any the shard has work to do,
    /// whatever its run queue says.
    #[must_use]
    #[inline]
    pub fn deferred_completions(&self) -> usize {
        self.state.with_admission(|adm| adm.queue.len())
    }

    /// Queues an admission behind the ones already waiting, and returns the admission to
    /// handle now, if any. `handled` counts the completions this reap has handled so far.
    ///
    /// With none waiting and the tick's budget not yet spent, that is the arriving admission
    /// itself: a shard that is keeping up handles completions in the order they arrive.
    /// A full queue gives up its oldest admission to make room. Admissions are therefore let
    /// in early under overflow, never reordered.
    fn defer_admission(&self, cqe: Completion, kernel: bool, handled: u32) -> Option<Deferred> {
        self.state.with_admission(|adm| {
            if adm.queue.is_empty() && adm.handled.saturating_add(handled) < adm.per_tick {
                return Some(Deferred { cqe, kernel });
            }

            let oldest = if adm.queue.is_full() {
                adm.gauge.failed(1);
                adm.queue.pop()
            } else {
                None
            };

            let _ = adm.queue.try_push(Deferred { cqe, kernel });
            adm.waited = adm.waited.wrapping_add(1);
            #[allow(clippy::cast_possible_truncation)]
            adm.gauge.observe(adm.queue.len() as u32);
            oldest
        })
    }

    fn admit_up_to(&mut self, quota: usize) -> usize {
        const EMPTY: Completion = Completion::new(0, Ok(0), CompletionFlags::NONE);
        let mut batch = [EMPTY; 64];
        let mut admitted = 0usize;

        while admitted < quota {
            // Each admission may be a multishot item, which needs a node to queue on.
            let room = self.available_multishot_nodes().max(1);
            let take = (quota - admitted).min(batch.len()).min(room);
            let mut len = 0usize;
            let mut kernel = false;
            self.state.with_admission(|adm| {
                while len < take {
                    let Some(&next) = adm.queue.front() else {
                        break;
                    };

                    // One batch is all from the kernel or all not: only the kernel's have
                    // read lengths to commit.
                    if len > 0 && next.kernel != kernel {
                        break;
                    }

                    kernel = next.kernel;
                    let _ = adm.queue.pop();
                    if let Some(dst) = batch.get_mut(len) {
                        *dst = next.cqe;
                    }

                    len += 1;
                }
            });

            let Some(now) = batch.get(..len).filter(|b| !b.is_empty()) else {
                break;
            };

            let _ = self.reap_completions_inner(now, kernel, false);
            admitted += len;
        }

        admitted
    }

    /// `defer` holds [`IoRole::Admit`] completions back for [`Self::admit_completions`].
    /// `commit_kernel_dma` is set only for completions `reap_kernel_completions` was given,
    /// now or when they were deferred.
    #[allow(unsafe_code)]
    fn reap_completions_inner(
        &mut self,
        cqes: &[Completion],
        commit_kernel_dma: bool,
        defer: bool,
    ) -> usize {
        let _ = self.drain_external_wakers();
        if cqes.is_empty() {
            return 0;
        }

        if self.state.driving.replace(true) {
            borrow_violation_abort();
        }

        let mut wake_keys = [None; 64];
        let mut ext_wakers: [Option<Waker>; 64] = [const { None }; 64];
        let mut total = 0usize;
        let defer = defer && self.state.with_admission(|adm| adm.per_tick != 0);

        for chunk in cqes.chunks(64) {
            let mut wake_len = 0usize;
            let mut ext_len = 0usize;
            self.state.with_io(|table| {
                // With many operations in flight their slots are not cached. Asking for the
                // whole chunk first lets the misses overlap.
                for &cqe in chunk {
                    table.prefetch_completion(cqe);
                }

                let mut handled = 0u32;
                for &arrived in chunk {
                    total = total.wrapping_add(1);
                    let (cqe, kernel) = if defer && table.admits(arrived) {
                        match self.defer_admission(arrived, commit_kernel_dma, handled) {
                            None => continue,
                            Some(oldest) => (oldest.cqe, oldest.kernel),
                        }
                    } else {
                        (arrived, commit_kernel_dma)
                    };

                    handled += 1;
                    if kernel {
                        // SAFETY: `kernel` is set only for a completion that the caller of
                        // `unsafe fn reap_kernel_completions` guaranteed came from the real
                        // kernel `io_uring` CQ, whether it arrived now or was deferred then.
                        unsafe {
                            table.commit_kernel_cqe_dma(cqe);
                        }
                    }

                    let (disp, ext_w) = table.complete_cqe_deferred_waker(cqe);
                    match disp {
                        CompletionDisposition::CompletedWake {
                            waiter_task: Some(tk),
                            ..
                        }
                        | CompletionDisposition::MultishotItem {
                            waiter_task: Some(tk),
                            ..
                        } => {
                            if let Some(dst) = wake_keys.get_mut(wake_len) {
                                *dst = Some(tk);
                                wake_len = wake_len.wrapping_add(1);
                            }
                        }
                        _ => {}
                    }

                    if let Some(w) = ext_w
                        && let Some(dst) = ext_wakers.get_mut(ext_len)
                    {
                        *dst = Some(w);
                        ext_len = ext_len.wrapping_add(1);
                    }
                }

                if defer {
                    self.state
                        .with_admission(|adm| adm.handled = adm.handled.saturating_add(handled));
                }
            });

            if wake_len > 0 {
                self.state.with_exec(|ex| {
                    // With many tasks a woken one's table entry and header are not cached.
                    // Asking for the whole batch first lets the misses overlap.
                    for tk in wake_keys.iter().take(wake_len).flatten() {
                        ex.tasks.prefetch(*tk);
                        carbyne_sys::cpu::prefetch_read(
                            ex.headers.as_ptr().wrapping_add(tk.index() as usize),
                        );
                    }

                    for &tk_opt in wake_keys.iter().take(wake_len) {
                        if let Some(tk) = tk_opt {
                            let _ = ShardCtx::wake_in_exec(ex, tk);
                        }
                    }
                });
            }

            for w_slot in ext_wakers.iter_mut().take(ext_len) {
                if let Some(w) = w_slot.take() {
                    w.wake();
                }
            }
        }

        self.state.driving.set(false);
        total
    }

    /// Drains all tasks woken through `core::task::Waker::wake()` without losing wakes past 64.
    #[must_use]
    #[inline]
    pub fn drain_external_wakers(&mut self) -> usize {
        if !self.state.waker_page.has_pending() {
            return 0;
        }

        self.drain_external_wakers_inner()
    }

    #[inline(never)]
    fn drain_external_wakers_inner(&self) -> usize {
        let mut total = 0usize;
        let mut woken_slots = [0u32; 64];
        loop {
            let count = self.state.waker_page.drain_woken_batch(&mut woken_slots);
            if count == 0 {
                break;
            }

            total = total.wrapping_add(count);
            self.state.with_exec(|ex| {
                for &slot_idx in woken_slots.iter().take(count) {
                    if let Some(tk) = ShardCtx::slot_key_from_hdr(ex, slot_idx) {
                        let _ = ShardCtx::wake_in_exec(ex, tk);
                    }
                }
            });
        }

        total
    }

    /// Reports the tick that began with the last [`Self::advance_time`], if the shard is observed.
    ///
    /// Call it before waiting for I/O. `now` is only called if `polls` tasks is not zero.
    #[inline]
    pub fn report_tick(
        &self,
        polls: usize,
        buffers: Option<&IoPool<'_>>,
        now: impl FnOnce() -> Instant,
    ) {
        if let Some(observer) = self.state.observer.get() {
            if polls > 0 {
                let started = self.state.cached_now.get();
                observer.ticked(now().saturating_duration_since(started), polls);
            }

            let tasks = self.state.with_exec(|ex| ex.tasks.len());
            let operations = self
                .state
                .with_io(|t| t.staged_ops() + t.inflight_or_zombie_count());
            observer.set_load(tasks, operations, buffers);
        }
    }

    /// **Stage 3:** Polls up to `max_polls` runnable tasks across `SchedGroup`s ordered by `vruntime`.
    /// Returns `(polled_count, completed_count)`.
    #[must_use]
    pub fn poll_ready_tasks(&mut self, max_polls: usize) -> (usize, usize) {
        if self.state.driving.replace(true) {
            borrow_violation_abort();
        }

        if self.state.waker_page.has_pending() {
            let _ = self.drain_external_wakers_inner();
        }

        let dbg = self.state.debug_header;
        let epoch = dbg.tick_epoch.load(Ordering::Relaxed).wrapping_add(1);
        dbg.tick_epoch.store(epoch, Ordering::Relaxed);

        let mut polled = 0usize;
        let mut completed = 0usize;

        while polled < max_polls {
            let rem_budget = max_polls.wrapping_sub(polled);
            if let Some((fb_polled, fb_completed)) = self.try_poll_fast_burst(rem_budget) {
                if fb_polled == 0 {
                    break;
                }

                polled = polled.wrapping_add(fb_polled);
                completed = completed.wrapping_add(fb_completed);
                if self.state.waker_page.has_pending() {
                    let _ = self.drain_external_wakers_inner();
                }

                continue;
            }

            let (step_polled, step_completed) = self.poll_ready_multi_group_step(rem_budget);
            if step_polled == 0 {
                break;
            }

            polled = polled.wrapping_add(step_polled);
            completed = completed.wrapping_add(step_completed);
            if self.state.waker_page.has_pending() {
                let _ = self.drain_external_wakers_inner();
            }
        }

        if completed > 0 {
            let live = self.state.with_exec(|ex| ex.tasks.len());
            dbg.active_tasks.store(live, Ordering::Relaxed);
        }

        self.state.driving.set(false);
        (polled, completed)
    }

    #[inline(never)]
    fn poll_ready_multi_group_step(&self, rem_budget: usize) -> (usize, usize) {
        const TASK_QUOTA_CPU_NS: u64 = 500_000;
        let coop_cfg = self.state.coop_budget_cfg;
        let pure_virt = self.state.pure_virtual_vruntime;
        let clock_fn = self.state.cpu_clock_fn;

        let first_step = self.state.with_exec(|ex| {
            let single_group = ex.sched.group_count() <= 1;
            let (group_id, quota) = ex.sched.pick_next_group()?;
            let job = Self::pop_job_in_exec(ex, group_id)?;
            Some((group_id, quota, single_group, job))
        });

        let Some((group_id, quota, single_group, mut cur_job)) = first_step else {
            return (0, 0);
        };

        let burst_limit = (quota as usize).min(rem_budget);
        let mut burst = 0usize;
        let mut completed = 0usize;
        let mut burst_cost_ns = 0u64;
        let mut burst_cpu_ns = 0u64;
        self.state.current_group.set(group_id);

        loop {
            let task_key = cur_job.key;
            self.state.current_task_raw.set(task_key.to_u64());
            self.state.coop_remaining.set(coop_cfg);
            self.state.self_yielded.set(false);

            let start_ns = clock_fn.map_or(0, |f| {
                let t = f();
                self.state
                    .debug_header
                    .poll_start_ns
                    .store(t, Ordering::Relaxed);
                t
            });

            let mut task_cx = Context::from_waker(cur_job.waker);
            #[allow(unsafe_code)]
            // SAFETY: `frame_ptr` is pinned in its `UnsafeCell` slot; `ExecCore` is NOT borrowed!
            let poll_res = unsafe { (cur_job.poll_fn)(cur_job.frame_ptr, &mut task_cx) };

            let elapsed_ns = clock_fn.map_or(0, |f| {
                let dt = f().saturating_sub(start_ns);
                self.state
                    .debug_header
                    .poll_start_ns
                    .store(0, Ordering::Relaxed);
                self.state.debug_header.poll_ns_hist.record(dt);
                dt
            });

            let coop_used = coop_cfg.saturating_sub(self.state.coop_remaining.get());
            let self_yield = self.state.self_yielded.replace(false);
            self.state.current_task_raw.set(0);

            burst = burst.wrapping_add(1);
            burst_cpu_ns = burst_cpu_ns.wrapping_add(elapsed_ns);
            if single_group {
                let min_c = u64::from(coop_used.max(1)).wrapping_mul(MIN_COOP_OP_COST_NS);
                burst_cost_ns = burst_cost_ns.wrapping_add(if pure_virt {
                    min_c
                } else {
                    elapsed_ns.max(min_c)
                });
            }

            let want_next_in_burst =
                burst < burst_limit && (pure_virt || burst_cpu_ns < TASK_QUOTA_CPU_NS);

            let next_job_opt = match poll_res {
                Poll::Pending => self.finish_pending_and_pop_next(
                    group_id,
                    task_key,
                    elapsed_ns,
                    coop_used,
                    pure_virt,
                    single_group,
                    self_yield,
                    want_next_in_burst,
                ),
                Poll::Ready(()) => {
                    completed = completed.wrapping_add(1);
                    self.retire_completed_and_pop_next(
                        group_id,
                        task_key,
                        elapsed_ns,
                        coop_used,
                        pure_virt,
                        single_group,
                        want_next_in_burst,
                    )
                }
            };

            if let Some(nj) = next_job_opt {
                cur_job = nj;
            } else {
                break;
            }
        }

        if single_group && burst > 0 {
            #[allow(clippy::cast_possible_truncation)]
            let b_u32 = burst as u32;
            self.state
                .with_exec(|ex| ex.sched.charge_poll_batch(group_id, b_u32, burst_cost_ns));
        }

        (burst, completed)
    }

    /// Peek-Commit Fast Burst for single-group execution (`<= 64` tasks per burst, `0` `with_exec`
    /// transitions across all `poll_fn` calls unless a task mutates `ExecCore` mid-poll).
    #[allow(unsafe_code, clippy::cast_possible_truncation, clippy::too_many_lines)]
    fn try_poll_fast_burst(&self, max_polls: usize) -> Option<(usize, usize)> {
        let state = self.state;
        let n_ready = state.nursery_len.get() as usize;
        let (job_count, total_raw_scanned, stationary_fifo, from_nursery) =
            if n_ready > 0 && n_ready <= max_polls && !state.waker_page.has_pending() {
                state.nursery_len.set(0);
                // SAFETY: Single-threaded `!Send` shard; `fast_burst` is unborrowed here.
                let fb = unsafe { &mut *state.fast_burst.get() };
                fb.prior_yield_passes = 0;
                fb.job_count = n_ready as u8;
                fb.cur_idx = 0;
                fb.has_tombstones = false;
                fb.from_nursery = true;
                (n_ready, n_ready, true, true)
            } else {
                state.with_exec(|ex| {
                    if ex.sched.group_count() > 1 || ex.wakers.has_pending() {
                        return None;
                    }

                    let Some((_, quota)) = ex.sched.pick_next_group() else {
                        return Some((0usize, 0usize, false, false));
                    };

                    let limit = (quota as usize).min(max_polls).min(64);
                    if limit == 0 {
                        return Some((0, 0, false, false));
                    }

                    // SAFETY: Single-threaded `!Send` shard; `fast_burst` is unborrowed here.
                    let fb = unsafe { &mut *state.fast_burst.get() };
                    let (s1, s2) = ex.sched.peek_default_slices();
                    let ring_total_raw = s1.len().wrapping_add(s2.len());
                    let mut j_len = 0usize;
                    let mut raw_scanned = 0usize;

                    if ex.sched.queued_cancels() == 0 {
                        let n1 = s1.len().min(limit);
                        if let (Some(dst1), Some(src1)) = (fb.items.get_mut(..n1), s1.get(..n1)) {
                            dst1.copy_from_slice(src1);
                        }

                        let rem = limit.wrapping_sub(n1);
                        let n2 = s2.len().min(rem);
                        if let (Some(dst2), Some(src2)) =
                            (fb.items.get_mut(n1..n1.wrapping_add(n2)), s2.get(..n2))
                        {
                            dst2.copy_from_slice(src2);
                        }

                        j_len = n1.wrapping_add(n2);
                        raw_scanned = j_len;
                        fb.has_tombstones = false;
                    } else {
                        fb.has_tombstones = true;
                        for slice in [s1, s2] {
                            for &item in slice {
                                if j_len >= limit {
                                    break;
                                }

                                raw_scanned = raw_scanned.wrapping_add(1);
                                if let Some(ck) = SlotKey::from_u64(item.raw_key)
                                    && ex.tasks.contains_key(ck)
                                {
                                    if let Some(rc_dst) = fb.raw_ring_consumed.get_mut(j_len) {
                                        *rc_dst = raw_scanned as u8;
                                    }

                                    if let Some(j_dst) = fb.items.get_mut(j_len) {
                                        *j_dst = item;
                                    }

                                    j_len = j_len.wrapping_add(1);
                                }
                            }

                            if j_len >= limit {
                                break;
                            }
                        }
                    }

                    if j_len == 0 && raw_scanned > 0 {
                        ex.sched.consume_default_front(raw_scanned, 0);
                    }

                    fb.prior_yield_passes = 0;
                    fb.job_count = j_len as u8;
                    fb.cur_idx = 0;
                    fb.from_nursery = false;
                    let stationary =
                        j_len > 0 && raw_scanned == ring_total_raw && !fb.has_tombstones;
                    Some((j_len, raw_scanned, stationary, false))
                })?
            };

        let job_count = job_count.min(64);
        if job_count == 0 {
            return Some((0, 0));
        }

        let coop_cfg = state.coop_budget_cfg;
        let pure_virt = state.pure_virtual_vruntime;
        let contexts_slice = state.contexts_slice;
        state.current_group.set(SchedGroupId::DEFAULT);
        state.in_fast_burst.set(true);

        let mut polled = 0usize;
        let mut prior_yield_passes = 0u32;

        loop {
            let mut pass_all_yield = true;
            let mut pass_all_done = true;
            // SAFETY: Single-threaded `!Send` shard.
            unsafe {
                let fb = &mut *state.fast_burst.get();
                fb.prior_yield_passes = prior_yield_passes;
                fb.cur_idx = 0;
            }

            for idx in 0..job_count {
                // SAFETY: Single-threaded `!Send` shard.
                let fb_ref = unsafe { &mut *state.fast_burst.get() };
                fb_ref.cur_idx = idx as u8;
                let Some(&item) = fb_ref.items.get(idx) else {
                    break;
                };

                let ahead_idx = idx.wrapping_add(FAST_BURST_PREFETCH_AHEAD);
                if ahead_idx < job_count
                    && let Some(ahead) = fb_ref.items.get(ahead_idx)
                {
                    ahead.prefetch_frame();
                }

                let raw = item.raw_key;

                state.current_task_raw.set(raw);
                state.coop_remaining.set(coop_cfg);
                state.self_yielded.set(false);

                let slot_idx = (raw as u32) as usize;
                let Some(ctx_cell) = contexts_slice.get(slot_idx) else {
                    break;
                };

                // SAFETY: Exclusive during this single-threaded poll of `slot_idx`.
                let cx_mut = unsafe { &mut *ctx_cell.get() };
                // SAFETY: `frame_ptr` is pinned in its `UnsafeCell` slot; `ExecCore` is NOT borrowed!
                let res = unsafe { (item.vtable.poll_fn)(item.frame_ptr, cx_mut) };

                let self_yield = state.self_yielded.get();
                polled = polled.wrapping_add(1);

                if !state.in_fast_burst.get() {
                    let coop_used = coop_cfg.saturating_sub(state.coop_remaining.get());
                    state.self_yielded.set(false);
                    state.current_task_raw.set(0);
                    let mut completed = self.count_fast_done_prefix(idx);

                    if let Some(tk) = SlotKey::from_u64(raw) {
                        match res {
                            Poll::Pending => {
                                let _ = self.finish_pending_and_pop_next(
                                    SchedGroupId::DEFAULT,
                                    tk,
                                    0,
                                    coop_used,
                                    pure_virt,
                                    true,
                                    self_yield,
                                    false,
                                );
                            }
                            Poll::Ready(()) => {
                                completed = completed.wrapping_add(1);
                                let _ = self.retire_completed_and_pop_next(
                                    SchedGroupId::DEFAULT,
                                    tk,
                                    0,
                                    coop_used,
                                    pure_virt,
                                    true,
                                    false,
                                );
                            }
                        }
                    }

                    let burst_cost_ns = (polled as u64).wrapping_mul(MIN_COOP_OP_COST_NS);
                    state.with_exec(|ex| {
                        ex.sched.charge_poll_batch(
                            SchedGroupId::DEFAULT,
                            polled as u32,
                            burst_cost_ns,
                        );
                    });

                    return Some((polled, completed));
                }

                let out_tag = match res {
                    Poll::Pending if self_yield => {
                        pass_all_done = false;
                        FAST_OUT_YIELD
                    }
                    Poll::Pending => {
                        pass_all_yield = false;
                        pass_all_done = false;
                        FAST_OUT_WAIT
                    }
                    Poll::Ready(()) => {
                        pass_all_yield = false;
                        FAST_OUT_DONE
                    }
                };

                // SAFETY: Single-threaded `!Send` shard; `in_fast_burst` is `true`.
                let fb = unsafe { &mut *state.fast_burst.get() };
                if let Some(oc_dst) = fb.outcomes.get_mut(idx) {
                    *oc_dst = out_tag;
                }
            }

            if stationary_fifo
                && pass_all_yield
                && max_polls.wrapping_sub(polled) >= job_count
                && !state.waker_page.has_pending()
            {
                prior_yield_passes = prior_yield_passes.wrapping_add(1);
                continue;
            }

            state.self_yielded.set(false);
            state.in_fast_burst.set(false);
            state.current_task_raw.set(0);
            let burst_cost_ns = (polled as u64).wrapping_mul(MIN_COOP_OP_COST_NS);

            if stationary_fifo && pass_all_yield {
                let total_passes = prior_yield_passes.wrapping_add(1);
                state.with_exec(|ex| {
                    // SAFETY: Single-threaded `!Send` shard.
                    let fb = unsafe { &*state.fast_burst.get() };
                    let items_slice = fb.items.get(..job_count).unwrap_or(&[]);
                    for item in items_slice {
                        let slot_idx = (item.raw_key as u32) as usize;
                        if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                            hdr.poll_count = hdr.poll_count.wrapping_add(total_passes);
                            hdr.state = TaskExecState::Runnable as u8;
                            hdr.wait_kind = WaitKind::Yielded as u8;
                        }
                    }

                    if from_nursery {
                        ShardCtx::spill_nursery_in_exec(ex, items_slice);
                    }

                    ex.sched
                        .charge_poll_batch(SchedGroupId::DEFAULT, polled as u32, burst_cost_ns);
                });

                return Some((polled, 0));
            }

            let mut ext_out: InlineVec<Waker, 16> = InlineVec::new();
            let completed = state.with_exec(|ex| {
                if from_nursery {
                    ex.sched.consume_nursery(job_count as u32);
                } else {
                    ex.sched
                        .consume_default_front(total_raw_scanned, job_count as u32);
                }

                // SAFETY: Single-threaded `!Send` shard.
                let fb = unsafe { &*state.fast_burst.get() };
                let r = Self::commit_fast_outcomes_in_exec(
                    ex,
                    state.waker_page,
                    fb,
                    job_count,
                    prior_yield_passes,
                    pass_all_yield,
                    pass_all_done,
                    &mut ext_out,
                );

                ex.sched
                    .charge_poll_batch(SchedGroupId::DEFAULT, polled as u32, burst_cost_ns);
                r
            });

            for w in ext_out.as_slice() {
                w.wake_by_ref();
            }

            return Some((polled, completed));
        }
    }

    #[allow(unsafe_code)]
    fn count_fast_done_prefix(&self, count: usize) -> usize {
        // SAFETY: Single-threaded `!Send` shard.
        let fb = unsafe { &*self.state.fast_burst.get() };
        let mut c = 0usize;
        for &oc in fb.outcomes.iter().take(count) {
            if oc == FAST_OUT_DONE {
                c = c.wrapping_add(1);
            }
        }

        c
    }

    #[inline]
    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        clippy::cast_possible_truncation
    )]
    fn commit_fast_outcomes_in_exec(
        ex: &mut ExecCore<'a>,
        waker_page: &WakerPage<'a>,
        fb: &FastBurstState,
        count: usize,
        extra_yield_polls: u32,
        all_yield: bool,
        all_done: bool,
        ext_out: &mut InlineVec<Waker, 16>,
    ) -> usize {
        if count == 0 {
            return 0;
        }

        let poll_delta = extra_yield_polls.wrapping_add(1);
        let items_slice = fb.items.get(..count).unwrap_or(&[]);

        // Fast homogeneous Case 1: All `count` tasks yielded (`0` stack arrays, `0` SlotMap mutations!).
        if all_yield {
            for item in items_slice {
                let slot_idx = (item.raw_key as u32) as usize;
                if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                    hdr.poll_count = hdr.poll_count.wrapping_add(poll_delta);
                    hdr.state = TaskExecState::Runnable as u8;
                    hdr.wait_kind = WaitKind::Yielded as u8;
                }
            }

            if ex.sched.remaining_in_group(SchedGroupId::DEFAULT) < items_slice.len() {
                ShardCtx::compact_ring_in_exec(ex, SchedGroupId::DEFAULT);
            }

            let _ = ex.sched.enqueue_batch_default(items_slice);
            return 0;
        }

        // Fast homogeneous Case 2: All `count` tasks completed (`SlotMap::remove_by_raw_with`!).
        if all_done {
            let mut small_free = [0u32; 64];
            let mut small_free_len = 0usize;
            let mut pool_free_target: Option<&'a TaskPoolCommon<'a>> = None;
            let mut pool_free = [0u32; 64];
            let mut pool_free_len = 0usize;
            let mut has_any_cold = false;

            let slabs_ref = ex.slabs;
            let removed_count = ex.tasks.remove_by_raw_with(
                items_slice,
                |it| it.raw_key,
                |removed| {
                    if let Some(pool) = removed.pool_common {
                        match pool_free_target {
                            None => {
                                pool_free_target = Some(pool);
                                if let Some(d) = pool_free.get_mut(pool_free_len) {
                                    *d = removed.slab_idx;
                                    pool_free_len = pool_free_len.wrapping_add(1);
                                }
                            }
                            Some(prev) if ptr::eq(prev, pool) => {
                                if let Some(d) = pool_free.get_mut(pool_free_len) {
                                    *d = removed.slab_idx;
                                    pool_free_len = pool_free_len.wrapping_add(1);
                                }
                            }
                            Some(_) => pool.release_slot(removed.slab_idx),
                        }
                    } else if removed.origin == SlabOrigin::InlineSmall {
                        if let Some(d) = small_free.get_mut(small_free_len) {
                            *d = removed.slab_idx;
                            small_free_len = small_free_len.wrapping_add(1);
                        }
                    } else {
                        slabs_ref.free_slot(removed.origin, removed.slab_idx);
                    }

                    if (removed.flags & META_HAS_COLD) != 0 {
                        has_any_cold = true;
                    }
                },
            );

            let clear_wakers = waker_page.ever_used();
            for item in items_slice {
                let idx_u32 = item.raw_key as u32;
                if clear_wakers {
                    waker_page.clear_task_slot(idx_u32);
                }

                if let Some(hdr) = ex.headers.get_mut(idx_u32 as usize) {
                    hdr.mark_free();
                }
            }

            if let Some(s) = small_free.get(..small_free_len)
                && !s.is_empty()
            {
                ex.slabs.free_small_batch(s);
            }

            if let Some(s) = pool_free.get(..pool_free_len)
                && !s.is_empty()
                && let Some(pool) = pool_free_target
            {
                pool.release_batch(s);
            }

            if !has_any_cold {
                return removed_count;
            }

            Self::drain_cold_completions_in_exec(ex, items_slice, ext_out);
            return removed_count;
        }

        Self::commit_fast_mixed_in_exec(ex, waker_page, fb, items_slice, poll_delta, ext_out)
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn commit_fast_mixed_in_exec(
        ex: &mut ExecCore<'a>,
        waker_page: &WakerPage<'a>,
        fb: &FastBurstState,
        items_slice: &[ReadyItem],
        poll_delta: u32,
        ext_out: &mut InlineVec<Waker, 16>,
    ) -> usize {
        if items_slice.is_empty() {
            return 0;
        }

        // Mixed outcome batch fallback.
        let mut yield_items: InlineVec<ReadyItem, 64> = InlineVec::new();
        let mut small_free: InlineVec<u32, 64> = InlineVec::new();
        let mut pool_free_target: Option<&'a TaskPoolCommon<'a>> = None;
        let mut pool_free: InlineVec<u32, 64> = InlineVec::new();
        let mut completed = 0usize;
        let mut local_wakes: InlineVec<SlotKey, 64> = InlineVec::new();

        for (i, &item) in items_slice.iter().enumerate() {
            let Some(tk) = SlotKey::from_u64(item.raw_key) else {
                continue;
            };

            let oc = fb.outcomes.get(i).copied().unwrap_or(FAST_OUT_NONE);
            let slot_idx = tk.index() as usize;

            match oc {
                FAST_OUT_YIELD => {
                    let _ = yield_items.try_push(item);
                    if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                        hdr.poll_count = hdr.poll_count.wrapping_add(poll_delta);
                        hdr.state = TaskExecState::Runnable as u8;
                        hdr.wait_kind = WaitKind::Yielded as u8;
                    }
                }
                FAST_OUT_WAIT => {
                    if let Some(meta) = ex.tasks.get_mut(tk) {
                        meta.flags &= !(META_QUEUED | META_RUNNING);
                    }

                    if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                        hdr.poll_count = hdr.poll_count.wrapping_add(poll_delta);
                        hdr.state = TaskExecState::Waiting as u8;
                    }
                }
                FAST_OUT_DONE => {
                    completed = completed.wrapping_add(1);
                    if let Some(removed) = ex.tasks.remove(tk) {
                        if let Some(pool) = removed.pool_common {
                            match pool_free_target {
                                None => {
                                    pool_free_target = Some(pool);
                                    let _ = pool_free.try_push(removed.slab_idx);
                                }
                                Some(prev) if ptr::eq(prev, pool) => {
                                    let _ = pool_free.try_push(removed.slab_idx);
                                }
                                Some(_) => pool.release_slot(removed.slab_idx),
                            }
                        } else if removed.origin == SlabOrigin::InlineSmall {
                            let _ = small_free.try_push(removed.slab_idx);
                        } else {
                            ex.slabs.free_slot(removed.origin, removed.slab_idx);
                        }

                        if (removed.flags & META_HAS_COLD) != 0 {
                            Self::collect_cold_completion_one(
                                ex,
                                tk,
                                removed.flags,
                                &mut local_wakes,
                                ext_out,
                            );
                        }
                    }

                    waker_page.clear_task_slot(tk.index());
                    if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                        hdr.mark_free();
                    }
                }
                _ => {}
            }
        }

        if !small_free.is_empty() {
            ex.slabs.free_small_batch(small_free.as_slice());
        }

        if !pool_free.is_empty()
            && let Some(pool) = pool_free_target
        {
            pool.release_batch(pool_free.as_slice());
        }

        if !yield_items.is_empty() {
            if ex.sched.remaining_in_group(SchedGroupId::DEFAULT) < yield_items.len() {
                ShardCtx::compact_ring_in_exec(ex, SchedGroupId::DEFAULT);
            }

            let _ = ex.sched.enqueue_batch_default(yield_items.as_slice());
        }

        for &tk in local_wakes.as_slice() {
            let _ = ShardCtx::wake_in_exec(ex, tk);
        }

        completed
    }

    #[cold]
    #[inline(never)]
    fn drain_cold_completions_in_exec(
        ex: &mut ExecCore<'a>,
        items: &[ReadyItem],
        ext_out: &mut InlineVec<Waker, 16>,
    ) {
        let mut local_wakes: InlineVec<SlotKey, 64> = InlineVec::new();
        for item in items {
            if let Some(tk) = SlotKey::from_u64(item.raw_key) {
                Self::collect_cold_completion_one(ex, tk, META_HAS_COLD, &mut local_wakes, ext_out);
            }
        }

        for &wk in local_wakes.as_slice() {
            let _ = ShardCtx::wake_in_exec(ex, wk);
        }
    }

    #[cold]
    #[inline(never)]
    fn collect_cold_completion_one(
        ex: &mut ExecCore<'a>,
        tk: SlotKey,
        flags: u8,
        local_wakes: &mut InlineVec<SlotKey, 64>,
        ext_out: &mut InlineVec<Waker, 16>,
    ) {
        let slot_idx = tk.index() as usize;
        let (sk_opt, jw) = ex.cold_meta.get_mut(slot_idx).map_or((None, None), |cm| {
            (cm.scope_key, cm.join_waiter_task.take())
        });

        if let Some(sk) = sk_opt {
            let (sw, sext) = ShardCtx::unlink_scope_cold_links(ex, tk, sk);
            if let Some(s_tk) = sw {
                let _ = local_wakes.try_push(s_tk);
            }

            if let Some(w) = sext {
                let _ = ext_out.try_push(w);
            }
        }

        if let Some(j_tk) = jw {
            let _ = local_wakes.try_push(j_tk);
        }

        if (flags & META_EXT_JOIN) != 0
            && let Some(w) = ex.join_ext_wakers.get_mut(slot_idx).and_then(Option::take)
        {
            let _ = ext_out.try_push(w);
        }
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn pop_job_in_exec(ex: &mut ExecCore<'a>, group_id: SchedGroupId) -> Option<NextJob<'a>> {
        while let Some(cand_item) = ex.sched.pop_raw_from_group(group_id) {
            if let Some(cand_key) = SlotKey::from_u64(cand_item.raw_key)
                && let Some(meta) = ex.tasks.get_mut(cand_key)
            {
                ex.sched.note_live_pop();
                ex.sched.set_running_group(Some(group_id));
                meta.flags = (meta.flags & !META_QUEUED) | META_RUNNING;
                let slot_idx = cand_key.index() as usize;
                let waker = ex.wakers.waker_slice().get(slot_idx)?;

                if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                    hdr.state = TaskExecState::Running as u8;
                    hdr.wait_kind = WaitKind::Running as u8;
                }

                return Some(NextJob {
                    key: cand_key,
                    frame_ptr: cand_item.frame_ptr,
                    poll_fn: cand_item.vtable.poll_fn,
                    waker,
                });
            }

            ex.sched.note_stale_pop();
        }

        None
    }

    #[inline(always)]
    #[allow(
        clippy::inline_always,
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools
    )]
    fn finish_pending_and_pop_next(
        &self,
        group_id: SchedGroupId,
        task_key: SlotKey,
        elapsed_ns: u64,
        coop_used: u16,
        pure_virt: bool,
        single_group: bool,
        self_yield: bool,
        want_next: bool,
    ) -> Option<NextJob<'a>> {
        let (cancel_after_poll, next_job) = self.state.with_exec(|ex| {
            if !single_group {
                ex.sched
                    .charge_poll(group_id, elapsed_ns, coop_used, pure_virt);
            }

            let slot_idx = task_key.index() as usize;
            let mut cancel_req = false;
            let mut yielded_enq = false;
            let mut self_yield_item = None;

            if let Some(meta) = ex.tasks.get_mut(task_key) {
                meta.flags &= !META_RUNNING;
                if (meta.flags & META_CANCEL_REQ) != 0 {
                    cancel_req = true;
                } else if self_yield && (meta.flags & META_QUEUED) == 0 {
                    self_yield_item = Some((
                        meta.group,
                        ReadyItem {
                            raw_key: task_key.to_u64(),
                            frame_ptr: meta.frame_ptr,
                            vtable: meta.vtable,
                        },
                    ));
                }
            }

            if let Some((grp, item)) = self_yield_item
                && ShardCtx::enqueue_item_in_exec(ex, grp, item)
            {
                if let Some(meta) = ex.tasks.get_mut(task_key) {
                    meta.flags |= META_QUEUED;
                }

                yielded_enq = true;
            }

            if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                hdr.poll_count = hdr.poll_count.wrapping_add(1);
                if elapsed_ns > 0 {
                    hdr.total_cpu_ns = hdr.total_cpu_ns.saturating_add(elapsed_ns);
                    #[allow(clippy::cast_possible_truncation)]
                    let max_u32 = elapsed_ns.min(u64::from(u32::MAX)) as u32;
                    if max_u32 > hdr.max_poll_ns {
                        hdr.max_poll_ns = max_u32;
                    }
                }

                if yielded_enq {
                    hdr.state = TaskExecState::Runnable as u8;
                    hdr.wait_kind = WaitKind::Yielded as u8;
                } else if hdr.state == TaskExecState::Running as u8 {
                    hdr.state = TaskExecState::Waiting as u8;
                }
            }

            ex.sched.set_running_group(None);
            let nj = if !cancel_req
                && want_next
                && !ex.wakers.has_pending()
                && (single_group || !ex.sched.has_higher_priority_peer(group_id))
            {
                Self::pop_job_in_exec(ex, group_id)
            } else {
                None
            };

            (cancel_req, nj)
        });

        if cancel_after_poll {
            let _ = self.ctx().cancel_task(TaskId(task_key));
        }

        next_job
    }

    #[inline(always)]
    #[allow(clippy::inline_always, clippy::too_many_arguments)]
    fn retire_completed_and_pop_next(
        &self,
        group_id: SchedGroupId,
        task_key: SlotKey,
        elapsed_ns: u64,
        coop_used: u16,
        pure_virt: bool,
        single_group: bool,
        want_next: bool,
    ) -> Option<NextJob<'a>> {
        // Note: `poll_erased` already dropped `F` in place upon `Poll::Ready(())`!
        let (next_job, join_ext, scope_ext) = self.state.with_exec(|ex| {
            if !single_group {
                ex.sched
                    .charge_poll(group_id, elapsed_ns, coop_used, pure_virt);
            }

            ex.sched.set_running_group(None);
            let Some(removed) = ex.tasks.remove(task_key) else {
                return (None, None, None);
            };

            if let Some(pool) = removed.pool_common {
                pool.release_slot(removed.slab_idx);
            } else {
                ex.slabs.free_slot(removed.origin, removed.slab_idx);
            }

            if (removed.flags & META_QUEUED) != 0 {
                ex.sched.dec_runnable_on_cancel();
            }

            self.state.waker_page.clear_task_slot(task_key.index());
            let slot_idx = task_key.index() as usize;
            if let Some(hdr) = ex.headers.get_mut(slot_idx) {
                hdr.mark_free();
            }

            let mut scope_ext = None;
            let mut join_ext = None;
            if (removed.flags & META_HAS_COLD) != 0 {
                let (jw, sk_opt) = ex.cold_meta.get_mut(slot_idx).map_or((None, None), |cm| {
                    (cm.join_waiter_task.take(), cm.scope_key)
                });

                if let Some(sk) = sk_opt {
                    let (sw, sext) = ShardCtx::unlink_scope_cold_links(ex, task_key, sk);
                    scope_ext = sext;
                    if let Some(s_tk) = sw {
                        let _ = ShardCtx::wake_in_exec(ex, s_tk);
                    }
                }

                if let Some(j_tk) = jw {
                    let _ = ShardCtx::wake_in_exec(ex, j_tk);
                }

                if (removed.flags & META_EXT_JOIN) != 0 {
                    join_ext = ex.join_ext_wakers.get_mut(slot_idx).and_then(Option::take);
                }
            }

            let nj = if join_ext.is_none()
                && scope_ext.is_none()
                && want_next
                && !ex.wakers.has_pending()
                && (single_group || !ex.sched.has_higher_priority_peer(group_id))
            {
                Self::pop_job_in_exec(ex, group_id)
            } else {
                None
            };

            (nj, join_ext, scope_ext)
        });

        if join_ext.is_some() || scope_ext.is_some() {
            return self.wake_ext_and_pop_next(
                group_id,
                single_group,
                want_next,
                join_ext,
                scope_ext,
            );
        }

        next_job
    }

    #[cold]
    #[inline(never)]
    fn wake_ext_and_pop_next(
        &self,
        group_id: SchedGroupId,
        single_group: bool,
        want_next: bool,
        join_ext: Option<Waker>,
        scope_ext: Option<Waker>,
    ) -> Option<NextJob<'a>> {
        if let Some(w) = join_ext {
            w.wake();
        }

        if let Some(w) = scope_ext {
            w.wake();
        }

        if want_next {
            self.state.with_exec(|ex| {
                if !ex.wakers.has_pending()
                    && (single_group || !ex.sched.has_higher_priority_peer(group_id))
                {
                    Self::pop_job_in_exec(ex, group_id)
                } else {
                    None
                }
            })
        } else {
            None
        }
    }

    /// **Stage 4/5:** Flushes up to `max_ops` staged I/O submissions to the backend driver.
    pub fn flush_staged_io<F>(&mut self, max_ops: usize, emit: F) -> usize
    where
        F: FnMut(StagedOpView<'_, 'a>),
    {
        if self.state.driving.replace(true) {
            borrow_violation_abort();
        }

        let n = self
            .state
            .with_io(|table| table.flush_staged_batch(max_ops, emit));
        self.state.driving.set(false);
        n
    }

    /// **Stage 4/5:** Backpressure-aware staged I/O flush; stops without losing operations when `emit` returns `false`.
    pub fn try_flush_staged_io<F>(&mut self, max_ops: usize, emit: F) -> usize
    where
        F: FnMut(StagedOpView<'_, 'a>) -> bool,
    {
        if self.state.driving.replace(true) {
            borrow_violation_abort();
        }

        let n = self
            .state
            .with_io(|table| table.try_flush_staged_batch(max_ops, emit));
        self.state.driving.set(false);
        n
    }

    /// Peeks the next pending `ASYNC_CANCEL` target key without consuming it until dispatched.
    pub fn peek_cancel_request(&mut self) -> Option<SlotKey> {
        self.state.with_io(InFlightTable::peek_next_cancel_request)
    }

    /// Consumes the head `ASYNC_CANCEL` request after [`Self::peek_cancel_request`] succeeded.
    pub fn consume_cancel_request(&mut self) -> Option<SlotKey> {
        self.state.with_io(InFlightTable::consume_cancel_request)
    }

    /// Pops pending `ASYNC_CANCEL` target keys queued by dropped or timed-out `IoFuture`s.
    pub fn pop_cancel_request(&mut self) -> Option<SlotKey> {
        self.state.with_io(InFlightTable::pop_next_cancel_request)
    }

    /// Peeks any newly-opened descriptor (`OpenAt2` / `Accept`) whose owning `IoFuture` was cancelled
    /// before harvest without removing it until SQ space is available.
    #[must_use]
    pub fn peek_orphaned_open(&self) -> Option<carbyne_io::OrphanedOpen> {
        self.state.with_io(|table| table.peek_orphaned_open())
    }

    /// Pops any newly-opened descriptor (`OpenAt2` / `Accept`) whose owning `IoFuture` was cancelled
    /// before harvest so the backend reactor (`LinuxUring` / `SimEngine`) can close it cleanly.
    pub fn pop_orphaned_open(&mut self) -> Option<carbyne_io::OrphanedOpen> {
        self.state.with_io(InFlightTable::pop_orphaned_open)
    }

    /// Runs ready tasks until the ready queue drains or `max_polls` is reached.
    #[must_use]
    pub fn drain_ready(&mut self, max_polls: usize) -> (usize, usize) {
        self.poll_ready_tasks(max_polls)
    }

    fn cleanup_all_tasks(&mut self) {
        if self.cleaned_up {
            return;
        }

        self.cleaned_up = true;
        if let Some(slot) = self.state.debug_slot.take() {
            __CARBYNE_DEBUG_ROOT.unregister(slot, self.state.debug_header);
        }

        // Cancel all remaining tasks cleanly outside `with_exec` so destructors run safely.
        loop {
            let next_id = self
                .state
                .with_exec(|ex| ex.tasks.iter().next().map(|(k, _)| TaskId(k)));
            let Some(tid) = next_id else {
                break;
            };

            if !self.ctx().cancel_task(tid) {
                break;
            }
        }

        self.state.with_exec(|ex| ex.wakers.unregister());

        // Reclaim all remaining `InFlightTable` DMA leases cleanly before `Arena` tears down.
        self.state.with_io(InFlightTable::clear_and_reclaim_all);
    }
}

impl Drop for ShardExecutor<'_> {
    fn drop(&mut self) {
        self.cleanup_all_tasks();
    }
}

/// Stream of accepted connections from [`ShardCtx::accept_stream`].
///
/// Dropping it stops accepting; connections accepted but not yet taken are closed.
#[derive(Debug)]
#[must_use = "an accept stream does nothing until `next` is awaited"]
pub struct TcpAccept<'a, 'l> {
    ctx: ShardCtx<'a>,
    listener: &'l TcpListenerCap,
    stream: Option<IoMultishot<'a>>,
}

impl TcpAccept<'_, '_> {
    /// Waits for the next connection. A `TimedOut` error leaves the stream accepting; after
    /// any other error the next call starts accepting again.
    pub async fn next(&mut self, deadline: Option<Deadline>) -> Result<TcpConn, OsError> {
        let is_virt = matches!(self.listener.raw_handle(), RawIoHandle::Virtual { .. });
        loop {
            let ctx = self.ctx;
            let listener = self.listener;
            let stream = self.stream.get_or_insert_with(|| {
                ctx.submit_multishot(Submission::accept(listener, true).with_role(IoRole::Admit))
            });
            let Some((res, flags)) = stream.next(deadline).await else {
                self.stream = None;
                continue;
            };

            let timed_out = matches!(&res, Err(e) if e.kind() == ErrorKind::TimedOut);
            if !flags.has_more() && !timed_out {
                self.stream = None;
            }

            return res.map(|raw| TcpConn::from_raw(decode_returned_handle(is_virt, raw)));
        }
    }
}

#[inline]
fn decode_returned_handle(is_virt: bool, raw_val: u32) -> RawIoHandle {
    if is_virt {
        RawIoHandle::unpack_virtual_u32(raw_val)
    } else {
        decode_returned_os_fd(raw_val)
    }
}

/// Extension methods on [`carbyne_alloc::Arena`] for carving runtime executors, pools, sync, and tracing.
pub trait ArenaRuntimeExt<'a> {
    fn carve_task_pool<F: Future<Output = ()> + 'a>(
        &mut self,
        capacity: u32,
    ) -> Result<TaskPool<'a, F>, AllocError>;

    fn carve_shard_executor(
        &mut self,
        config: ShardConfig,
    ) -> Result<ShardExecutor<'a>, RuntimeError>;

    fn carve_semaphore(
        &mut self,
        initial_permits: u32,
        max_waiters: u32,
    ) -> Result<sync::Semaphore<'a>, AllocError>;

    fn carve_gate(&mut self, max_close_waiters: u32) -> Result<sync::Gate<'a>, AllocError>;

    fn carve_local_mutex<T: 'a>(
        &mut self,
        value: T,
        max_waiters: u32,
    ) -> Result<sync::LocalMutex<'a, T>, AllocError>;

    fn carve_local_channel<T: 'a>(
        &mut self,
        ring_capacity: usize,
        max_waiters: u32,
    ) -> Result<sync::LocalChannel<'a, T>, AllocError>;

    fn carve_tracer<C: carbyne_time::Clock>(
        &mut self,
        min_capacity_bytes: usize,
        clock: C,
        max_level: trace::Level,
        overflow: trace::OverflowPolicy,
    ) -> Result<trace::Tracer<'a, C>, AllocError>;
}

impl<'a> ArenaRuntimeExt<'a> for Arena<'a> {
    #[inline]
    fn carve_task_pool<F: Future<Output = ()> + 'a>(
        &mut self,
        capacity: u32,
    ) -> Result<TaskPool<'a, F>, AllocError> {
        TaskPool::new_in(self, capacity)
    }

    #[inline]
    fn carve_shard_executor(
        &mut self,
        config: ShardConfig,
    ) -> Result<ShardExecutor<'a>, RuntimeError> {
        ShardExecutor::new_in(self, config)
    }

    #[inline]
    fn carve_semaphore(
        &mut self,
        initial_permits: u32,
        max_waiters: u32,
    ) -> Result<sync::Semaphore<'a>, AllocError> {
        sync::Semaphore::new_in(self, initial_permits, max_waiters)
    }

    #[inline]
    fn carve_gate(&mut self, max_close_waiters: u32) -> Result<sync::Gate<'a>, AllocError> {
        sync::Gate::new_in(self, max_close_waiters)
    }

    #[inline]
    fn carve_local_mutex<T: 'a>(
        &mut self,
        value: T,
        max_waiters: u32,
    ) -> Result<sync::LocalMutex<'a, T>, AllocError> {
        sync::LocalMutex::new_in(self, value, max_waiters)
    }

    #[inline]
    fn carve_local_channel<T: 'a>(
        &mut self,
        ring_capacity: usize,
        max_waiters: u32,
    ) -> Result<sync::LocalChannel<'a, T>, AllocError> {
        sync::LocalChannel::new_in(self, ring_capacity, max_waiters)
    }

    #[inline]
    fn carve_tracer<C: carbyne_time::Clock>(
        &mut self,
        min_capacity_bytes: usize,
        clock: C,
        max_level: trace::Level,
        overflow: trace::OverflowPolicy,
    ) -> Result<trace::Tracer<'a, C>, AllocError> {
        trace::Tracer::new_in(self, min_capacity_bytes, clock, max_level, overflow)
    }
}
