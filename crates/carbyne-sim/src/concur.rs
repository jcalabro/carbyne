//! Exhaustive & probabilistic concurrency explorer (`ConcurrencyExplorer`) for lock-free runtime
//! primitives, supporting both Sequential Consistency (SC) and RC11 weak-memory checking.
//!
//! - **Source-DPOR** (Abdulla et al., POPL 2014): exact address-level conflict detection explores
//!   each Mazurkiewicz equivalence class without redundant interleavings.
//! - **Preemption-Bounded DFS** (CHESS / ICB): polynomial bound on forced preemptions.
//! - **PCT** (Probabilistic Concurrency Testing): seeded randomized priority-drop scheduling for
//!   larger multi-shard stress scenarios.
//! - **RC11 Weak Memory**: per-address modification-order store history, per-thread happens-before
//!   vector clocks, `Acquire`/`Release` synchronization, and `SeqCst` total order + `fence(SeqCst)`.
//! - **Rich Diagnostics**: `#[track_caller]` `file:line:col`, old/new values, preemption markers,
//!   `[WEAK READ]` annotations, automatic preemption shrinking, and one-line deterministic replay.

use core::fmt;
use core::panic::Location;
use core::ptr;
use core::sync::atomic::{AtomicU32 as CoreAtomicU32, Ordering};

use carbyne_alloc::{Arena, Scratch};
use carbyne_runtime::thread::{
    DEFAULT_THREAD_STACK_BYTES, ScopeJoinHandle, ThreadConfig, ThreadStack, scope as thread_scope,
};
use carbyne_sys::os::wait::{raw_wait_on_u32, raw_wake_one};
use carbyne_sys::sync::explore::{
    AtomicOpKind, ExploreHandler, ExploreLock, LoadOverride, SendPtr, with_explore_handler,
};
use carbyne_sys::{ErrorKind, OsError};

/// Maximum concurrent logical worker threads per exploration scenario.
pub const MAX_CONCUR_THREADS: usize = 6;

/// Maximum nondeterministic decision points (schedules + weak-memory reads) per run.
pub const MAX_CONCUR_DECISIONS: usize = 128;

/// Maximum recorded trace events for failure diagnostics.
pub const MAX_CONCUR_TRACE: usize = 192;

/// Maximum distinct atomic addresses tracked per execution.
const MAX_TRACKED_ADDRS: usize = 32;

/// Maximum RC11 modification-order store entries retained per atomic address.
const MAX_STORES_PER_ADDR: usize = 8;

/// Memory consistency model checked by [`ConcurrencyExplorer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryModel {
    /// Sequential consistency: every load observes the latest store in schedule order.
    SeqCst,
    /// RC11 weak memory: `Relaxed`/`Acquire` loads branch over visible modification-order stores;
    /// `Acquire`/`Release` synchronize happens-before vector clocks; `SeqCst` ops and fences
    /// enforce total SC ordering.
    Rc11,
}

impl MemoryModel {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SeqCst => "SeqCst",
            Self::Rc11 => "RC11",
        }
    }
}

/// Schedule exploration strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ExploreStrategy {
    /// Exhaustive Source-DPOR (eliminates redundant Mazurkiewicz-equivalent interleavings).
    Dpor,
    /// Exhaustive DFS bounded to at most `max_preemptions` forced thread switches.
    PreemptionBounded { max_preemptions: u8 },
    /// Probabilistic Concurrency Testing (seeded priority-drop scheduling).
    Pct {
        seed: u64,
        iterations: u64,
        depth: u8,
    },
    /// Deterministic replay of a recorded decision sequence.
    Replay {
        choices: [u8; MAX_CONCUR_DECISIONS],
        len: usize,
    },
}

impl ExploreStrategy {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Dpor => "Source-DPOR",
            Self::PreemptionBounded { .. } => "PreemptionBounded",
            Self::Pct { .. } => "PCT",
            Self::Replay { .. } => "Replay",
        }
    }
}

/// Configuration for [`ConcurrencyExplorer::explore`].
#[derive(Debug, Clone, Copy)]
pub struct ConcurConfig {
    pub scenario_name: &'static str,
    pub strategy: ExploreStrategy,
    pub memory_model: MemoryModel,
    pub max_schedules: u64,
    pub max_steps: usize,
    pub shrink_on_failure: bool,
}

impl ConcurConfig {
    /// Default exhaustive Source-DPOR configuration under `memory_model`.
    #[must_use]
    pub const fn dpor(scenario_name: &'static str, memory_model: MemoryModel) -> Self {
        Self {
            scenario_name,
            strategy: ExploreStrategy::Dpor,
            memory_model,
            max_schedules: 50_000,
            max_steps: 256,
            shrink_on_failure: true,
        }
    }

    /// Preemption-bounded DFS configuration.
    #[must_use]
    pub const fn preemption_bounded(
        scenario_name: &'static str,
        memory_model: MemoryModel,
        max_preemptions: u8,
    ) -> Self {
        Self {
            scenario_name,
            strategy: ExploreStrategy::PreemptionBounded { max_preemptions },
            memory_model,
            max_schedules: 50_000,
            max_steps: 256,
            shrink_on_failure: true,
        }
    }

    /// Seeded PCT randomized configuration.
    #[must_use]
    pub const fn pct(
        scenario_name: &'static str,
        memory_model: MemoryModel,
        seed: u64,
        iterations: u64,
        depth: u8,
    ) -> Self {
        Self {
            scenario_name,
            strategy: ExploreStrategy::Pct {
                seed,
                iterations,
                depth,
            },
            memory_model,
            max_schedules: iterations,
            max_steps: 256,
            shrink_on_failure: true,
        }
    }

    /// Overrides the maximum number of schedules explored.
    #[must_use]
    pub const fn with_max_schedules(mut self, max_schedules: u64) -> Self {
        self.max_schedules = max_schedules;
        self
    }

    /// Overrides the strategy with a `Replay` schedule parsed from a CSV byte string
    /// (e.g. `CARBYNE_EXPLORE_REPLAY=0,0,1,0,1`).
    #[must_use]
    pub fn with_replay_csv(mut self, csv: &[u8]) -> Option<Self> {
        let mut choices = [0u8; MAX_CONCUR_DECISIONS];
        let mut len = 0usize;
        let mut cur: u16 = 0;
        let mut in_num = false;

        for &b in csv {
            if b.is_ascii_digit() {
                cur = cur.saturating_mul(10).saturating_add(u16::from(b - b'0'));
                in_num = true;
            } else if b == b',' || b.is_ascii_whitespace() {
                if in_num {
                    if len >= MAX_CONCUR_DECISIONS || cur > 255 {
                        return None;
                    }
                    if let Some(slot) = choices.get_mut(len) {
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            *slot = cur as u8;
                        }
                        len += 1;
                    }
                    cur = 0;
                    in_num = false;
                }
            } else {
                return None;
            }
        }

        if in_num {
            if len >= MAX_CONCUR_DECISIONS || cur > 255 {
                return None;
            }
            if let Some(slot) = choices.get_mut(len) {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *slot = cur as u8;
                }
                len += 1;
            }
        }

        self.strategy = ExploreStrategy::Replay { choices, len };
        self.max_schedules = 1;
        self.shrink_on_failure = false;
        Some(self)
    }
}

/// Summary returned when every explored schedule satisfies all invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcurSummary {
    pub schedules_explored: u64,
    pub max_steps_reached: usize,
    pub max_preemptions_seen: u8,
    pub weak_reads_explored: u64,
    pub exhausted_all: bool,
    pub elapsed_ns: u64,
}

/// Classification of a concurrency failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// All unfinished threads are blocked in `os::wait` with no runnable thread left.
    Deadlock { blocked_mask: u8 },
    /// Execution exceeded `max_steps` (possible livelock or unbounded spin).
    Livelock { steps: usize },
    /// A worker closure or post-schedule verifier returned an invariant error.
    Invariant(&'static str),
}

/// Single recorded event in a failure execution transcript.
#[derive(Debug, Clone, Copy)]
pub struct TraceEvent {
    pub step: u32,
    pub tid: u8,
    pub op: AtomicOpKind,
    pub ordering: Ordering,
    pub addr: usize,
    pub old_val: u64,
    pub new_val: u64,
    pub succeeded: bool,
    pub preempted_from: Option<u8>,
    pub weak_read_from_step: Option<u32>,
    pub weak_latest_val: u64,
    pub loc: &'static Location<'static>,
}

impl TraceEvent {
    const EMPTY: Self = Self {
        step: 0,
        tid: 0,
        op: AtomicOpKind::Load,
        ordering: Ordering::Relaxed,
        addr: 0,
        old_val: 0,
        new_val: 0,
        succeeded: true,
        preempted_from: None,
        weak_read_from_step: None,
        weak_latest_val: 0,
        loc: Location::caller(),
    };
}

/// Detailed failure report with minimized schedule, annotated trace, and one-line replay string.
#[derive(Debug)]
pub struct ConcurFailure {
    pub scenario_name: &'static str,
    pub strategy_name: &'static str,
    pub memory_model: MemoryModel,
    pub kind: FailureKind,
    pub schedule_index: u64,
    pub preemptions: u8,
    pub shrunk: bool,
    pub replay_choices: [u8; MAX_CONCUR_DECISIONS],
    pub replay_len: usize,
    pub trace: [TraceEvent; MAX_CONCUR_TRACE],
    pub trace_len: usize,
    pub thread_names: [&'static str; MAX_CONCUR_THREADS],
    pub num_threads: usize,
}

const fn ord_short(o: Ordering) -> &'static str {
    match o {
        Ordering::Relaxed => "Rlx",
        Ordering::Acquire => "Acq",
        Ordering::Release => "Rel",
        Ordering::AcqRel => "AcqRel",
        Ordering::SeqCst => "SeqCst",
        _ => "Ord",
    }
}

impl ConcurFailure {
    /// Writes a human-readable diagnostic transcript to `w`.
    #[allow(clippy::too_many_lines)]
    pub fn write_report(&self, w: &mut dyn fmt::Write) -> fmt::Result {
        writeln!(w, "=== CONCURRENCY EXPLORER FAILURE ===")?;
        writeln!(w, "Scenario:   {}", self.scenario_name)?;
        writeln!(
            w,
            "Engine:     {} ({})",
            self.strategy_name,
            self.memory_model.name()
        )?;
        match self.kind {
            FailureKind::Deadlock { blocked_mask } => {
                writeln!(
                    w,
                    "Reason:     DEADLOCK (blocked_mask=0b{blocked_mask:06b})"
                )?;
            }
            FailureKind::Livelock { steps } => {
                writeln!(w, "Reason:     LIVELOCK (exceeded {steps} steps)")?;
            }
            FailureKind::Invariant(msg) => {
                writeln!(w, "Reason:     INVARIANT: {msg}")?;
            }
        }
        writeln!(
            w,
            "Schedule:   #{} (preemptions: {}, steps: {}, shrunk: {})",
            self.schedule_index, self.preemptions, self.trace_len, self.shrunk
        )?;
        write!(w, "Replay:     CARBYNE_EXPLORE_REPLAY=")?;
        for i in 0..self.replay_len {
            if i > 0 {
                write!(w, ",")?;
            }
            if let Some(&c) = self.replay_choices.get(i) {
                write!(w, "{c}")?;
            }
        }
        writeln!(w)?;
        writeln!(w, "\nExecution trace:")?;

        for i in 0..self.trace_len {
            let Some(ev) = self.trace.get(i) else {
                break;
            };
            if let Some(prev_t) = ev.preempted_from {
                let prev_name = self
                    .thread_names
                    .get(usize::from(prev_t))
                    .copied()
                    .unwrap_or("?");
                let cur_name = self
                    .thread_names
                    .get(usize::from(ev.tid))
                    .copied()
                    .unwrap_or("?");
                writeln!(
                    w,
                    "  --- PREEMPT T{prev_t}:{prev_name} -> T{}:{cur_name} ---",
                    ev.tid
                )?;
            }
            let tname = self
                .thread_names
                .get(usize::from(ev.tid))
                .copied()
                .unwrap_or("?");
            write!(
                w,
                "  #{:03} [T{}:{:<10}] {:<8}({:<6}) 0x{:x} ",
                ev.step,
                ev.tid,
                tname,
                ev.op.tag(),
                ord_short(ev.ordering),
                ev.addr
            )?;
            match ev.op {
                AtomicOpKind::Load => {
                    write!(w, "-> 0x{:x}", ev.new_val)?;
                }
                AtomicOpKind::Store
                | AtomicOpKind::Swap
                | AtomicOpKind::FetchAdd
                | AtomicOpKind::FetchSub
                | AtomicOpKind::FetchAnd
                | AtomicOpKind::FetchOr => {
                    write!(w, "(0x{:x} -> 0x{:x})", ev.old_val, ev.new_val)?;
                }
                AtomicOpKind::CompareExchange => {
                    let tag = if ev.succeeded { "OK" } else { "ERR" };
                    write!(w, "{tag}(0x{:x} -> 0x{:x})", ev.old_val, ev.new_val)?;
                }
                AtomicOpKind::Fence
                | AtomicOpKind::SpinYield
                | AtomicOpKind::WaitBlock
                | AtomicOpKind::WaitWakeOne
                | AtomicOpKind::WaitWakeAll => {}
            }
            if let Some(from_step) = ev.weak_read_from_step {
                write!(
                    w,
                    " [WEAK READ: stale store from step #{from_step}, latest=0x{:x}]",
                    ev.weak_latest_val
                )?;
            }
            writeln!(w, "  @ {}:{}", ev.loc.file(), ev.loc.line())?;
        }
        writeln!(w, "====================================")
    }

    /// Prints the formatted report directly to stderr without heap allocation.
    pub fn print_stderr(&self) {
        struct StderrWriter;
        impl fmt::Write for StderrWriter {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let _ = carbyne_sys::write_stderr_all(s.as_bytes());
                Ok(())
            }
        }
        let mut w = StderrWriter;
        let _ = self.write_report(&mut w);
    }
}

// ============================================================================
// Internal Vector Clock, RC11 Store History, and Source-DPOR Decision Tree
// ============================================================================

type VecClock = [u16; MAX_CONCUR_THREADS];

#[inline]
fn vc_bump(vc: &mut VecClock, tid: usize) {
    if let Some(c) = vc.get_mut(tid) {
        *c = c.saturating_add(1);
    }
}

#[inline]
fn vc_join(dst: &mut VecClock, src: &VecClock) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        if s > *d {
            *d = s;
        }
    }
}

#[inline]
fn vc_leq(a: &VecClock, b: &VecClock) -> bool {
    a.iter().zip(b.iter()).all(|(&x, &y)| x <= y)
}

#[derive(Clone, Copy)]
struct StoreEntry {
    val: u64,
    ptr: SendPtr,
    writer_tid: u8,
    writer_step: u32,
    writer_vc: VecClock,
    release_vc: VecClock,
    sc_visible_seq: u32,
}

impl StoreEntry {
    const EMPTY: Self = Self {
        val: 0,
        ptr: SendPtr::NULL,
        writer_tid: u8::MAX,
        writer_step: 0,
        writer_vc: [0; MAX_CONCUR_THREADS],
        release_vc: [0; MAX_CONCUR_THREADS],
        sc_visible_seq: 0,
    };
}

#[derive(Clone, Copy)]
struct AddrState {
    addr: usize,
    stores: [StoreEntry; MAX_STORES_PER_ADDR],
    store_len: usize,
    last_read_store: [u8; MAX_CONCUR_THREADS],
}

impl AddrState {
    const EMPTY: Self = Self {
        addr: 0,
        stores: [StoreEntry::EMPTY; MAX_STORES_PER_ADDR],
        store_len: 0,
        last_read_store: [0; MAX_CONCUR_THREADS],
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecisionKind {
    None,
    Schedule,
    WeakRead,
}

#[derive(Clone, Copy)]
struct DecisionFrame {
    kind: DecisionKind,
    chosen: u8,
    /// For `Schedule`: bitmask of runnable threads at this decision point.
    enabled_mask: u8,
    /// For `Schedule`: bitmask of threads to explore (DPOR backtrack set, or all enabled for ICB).
    backtrack_mask: u8,
    /// For `Schedule`: bitmask of threads already explored from this decision point.
    done_mask: u8,
    /// For `WeakRead`: number of visible stores (`0..arity`).
    arity: u8,
}

impl DecisionFrame {
    const EMPTY: Self = Self {
        kind: DecisionKind::None,
        chosen: 0,
        enabled_mask: 0,
        backtrack_mask: 0,
        done_mask: 0,
        arity: 0,
    };
}

/// DPOR event record for retroactive race detection.
#[derive(Clone, Copy)]
struct DporEvent {
    tid: u8,
    addr: usize,
    kind: AtomicOpKind,
    decision_idx: u16,
    vc: VecClock,
}

impl DporEvent {
    const EMPTY: Self = Self {
        tid: 0,
        addr: 0,
        kind: AtomicOpKind::Load,
        decision_idx: 0,
        vc: [0; MAX_CONCUR_THREADS],
    };
}

#[inline]
const fn events_dependent(a: &DporEvent, b: &DporEvent) -> bool {
    if a.tid == b.tid {
        return true;
    }
    if matches!(a.kind, AtomicOpKind::Fence) || matches!(b.kind, AtomicOpKind::Fence) {
        return true;
    }
    if a.addr != b.addr {
        return false;
    }
    if matches!(
        a.kind,
        AtomicOpKind::WaitBlock | AtomicOpKind::WaitWakeOne | AtomicOpKind::WaitWakeAll
    ) || matches!(
        b.kind,
        AtomicOpKind::WaitBlock | AtomicOpKind::WaitWakeOne | AtomicOpKind::WaitWakeAll
    ) {
        return true;
    }
    a.kind.is_write() || b.kind.is_write()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ThreadStatus {
    Starting,
    Runnable,
    BlockedOn { addr: usize, timed: bool },
    Finished,
}

#[derive(Clone, Copy)]
struct ThreadSlot {
    status: ThreadStatus,
    stack_lo: usize,
    stack_hi: usize,
    os_tid: u64,
    hb: VecClock,
    acq_vc: VecClock,
    rel_fence_vc: VecClock,
    dpor_vc: VecClock,
    last_sc_fence_seq: u32,
    woken_timed_out: bool,
    err: Option<&'static str>,
}

impl ThreadSlot {
    const EMPTY: Self = Self {
        status: ThreadStatus::Starting,
        stack_lo: 0,
        stack_hi: 0,
        os_tid: 0,
        hb: [0; MAX_CONCUR_THREADS],
        acq_vc: [0; MAX_CONCUR_THREADS],
        rel_fence_vc: [0; MAX_CONCUR_THREADS],
        dpor_vc: [0; MAX_CONCUR_THREADS],
        last_sc_fence_seq: 0,
        woken_timed_out: false,
        err: None,
    };
}

struct RunState {
    num_threads: usize,
    started_count: usize,
    active_tid: Option<usize>,
    last_ran_tid: u8,
    preemptions: u8,
    steps: usize,
    max_steps: usize,
    memory_model: MemoryModel,
    strategy: ExploreStrategy,
    aborted: Option<FailureKind>,
    sc_seq: u32,
    weak_reads_this_run: u64,
    threads: [ThreadSlot; MAX_CONCUR_THREADS],
    /// Persistent decision tree across runs (only the prefix `0..prefix_len` is replayed).
    tree: [DecisionFrame; MAX_CONCUR_DECISIONS],
    prefix_len: usize,
    decision_cursor: usize,
    /// Flat sequence of choices made in this run (for exact replay).
    run_choices: [u8; MAX_CONCUR_DECISIONS],
    run_choices_len: usize,
    /// DPOR event log for this run.
    dpor_events: [DporEvent; MAX_CONCUR_TRACE],
    dpor_len: usize,
    /// Pending decision index recorded at `before_op` so `after_load`/`after_write` attach to it.
    last_decision_for_tid: [u16; MAX_CONCUR_THREADS],
    /// Preempted-from marker for next trace event.
    pending_preempt_from: Option<u8>,
    /// RC11 per-address store histories.
    addrs: [AddrState; MAX_TRACKED_ADDRS],
    addr_len: usize,
    /// Trace buffer for diagnostics.
    trace: [TraceEvent; MAX_CONCUR_TRACE],
    trace_len: usize,
    /// PCT per-run priorities & drop points.
    pct_priority: [u8; MAX_CONCUR_THREADS],
    pct_drop_points: [u16; MAX_CONCUR_THREADS],
    pct_drops_used: usize,
    pct_depth: u8,
}

impl RunState {
    const fn new(
        num_threads: usize,
        strategy: ExploreStrategy,
        memory_model: MemoryModel,
        max_steps: usize,
    ) -> Self {
        Self {
            num_threads,
            started_count: 0,
            active_tid: None,
            last_ran_tid: u8::MAX,
            preemptions: 0,
            steps: 0,
            max_steps,
            memory_model,
            strategy,
            aborted: None,
            sc_seq: 0,
            weak_reads_this_run: 0,
            threads: [ThreadSlot::EMPTY; MAX_CONCUR_THREADS],
            tree: [DecisionFrame::EMPTY; MAX_CONCUR_DECISIONS],
            prefix_len: 0,
            decision_cursor: 0,
            run_choices: [0; MAX_CONCUR_DECISIONS],
            run_choices_len: 0,
            dpor_events: [DporEvent::EMPTY; MAX_CONCUR_TRACE],
            dpor_len: 0,
            last_decision_for_tid: [0; MAX_CONCUR_THREADS],
            pending_preempt_from: None,
            addrs: [AddrState::EMPTY; MAX_TRACKED_ADDRS],
            addr_len: 0,
            trace: [TraceEvent::EMPTY; MAX_CONCUR_TRACE],
            trace_len: 0,
            pct_priority: [0; MAX_CONCUR_THREADS],
            pct_drop_points: [u16::MAX; MAX_CONCUR_THREADS],
            pct_drops_used: 0,
            pct_depth: 0,
        }
    }

    fn reset_for_run(&mut self, pct_rng_state: &mut u64) {
        self.started_count = 0;
        self.active_tid = None;
        self.last_ran_tid = u8::MAX;
        self.preemptions = 0;
        self.steps = 0;
        self.aborted = None;
        self.sc_seq = 0;
        self.weak_reads_this_run = 0;
        self.decision_cursor = 0;
        self.run_choices_len = 0;
        self.dpor_len = 0;
        self.pending_preempt_from = None;
        self.addr_len = 0;
        self.trace_len = 0;

        for t in self.threads.iter_mut().take(self.num_threads) {
            *t = ThreadSlot::EMPTY;
        }

        if let ExploreStrategy::Pct { depth, .. } = self.strategy {
            self.init_pct_run(depth, pct_rng_state);
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn init_pct_run(&mut self, depth: u8, rng: &mut u64) {
        let n = self.num_threads;
        for i in 0..n {
            if let Some(p) = self.pct_priority.get_mut(i) {
                *p = (depth as usize + i + 1) as u8;
            }
        }
        // Fisher-Yates shuffle of initial thread priorities.
        for i in (1..n).rev() {
            let j = (splitmix64(rng) as usize) % (i + 1);
            self.pct_priority.swap(i, j);
        }
        self.pct_depth = depth.saturating_sub(1);
        self.pct_drops_used = 0;
        let est_len = self.max_steps.clamp(8, 64);
        for d in 0..usize::from(self.pct_depth).min(MAX_CONCUR_THREADS) {
            if let Some(slot) = self.pct_drop_points.get_mut(d) {
                *slot = ((splitmix64(rng) as usize) % est_len) as u16;
            }
        }
    }

    #[inline]
    fn find_worker_tid(&self, sp: usize) -> Option<usize> {
        #[cfg(not(miri))]
        {
            for i in 0..self.num_threads {
                if let Some(t) = self.threads.get(i)
                    && sp >= t.stack_lo
                    && sp < t.stack_hi
                {
                    return Some(i);
                }
            }
            None
        }
        #[cfg(miri)]
        {
            let _ = sp;
            let os_tid = carbyne_sys::os::thread::current_tid();
            for i in 0..self.num_threads {
                if let Some(t) = self.threads.get(i)
                    && t.os_tid == os_tid
                {
                    return Some(i);
                }
            }
            None
        }
    }

    #[inline]
    fn runnable_mask(&self) -> u8 {
        let mut mask = 0u8;
        for i in 0..self.num_threads {
            if self
                .threads
                .get(i)
                .is_some_and(|t| t.status == ThreadStatus::Runnable)
            {
                mask |= 1u8 << i;
            }
        }
        mask
    }

    #[inline]
    fn blocked_mask(&self) -> u8 {
        let mut mask = 0u8;
        for i in 0..self.num_threads {
            if self
                .threads
                .get(i)
                .is_some_and(|t| matches!(t.status, ThreadStatus::BlockedOn { .. }))
            {
                mask |= 1u8 << i;
            }
        }
        mask
    }

    fn record_choice(&mut self, c: u8) {
        if let Some(slot) = self.run_choices.get_mut(self.run_choices_len) {
            *slot = c;
            self.run_choices_len += 1;
        }
    }

    /// Selects the next runnable thread at a scheduling point.
    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    fn pick_next_runnable(&mut self, cur_tid: Option<usize>, prefer_switch: bool) -> Option<usize> {
        let mut enabled = self.runnable_mask();
        if enabled == 0 {
            // If all remaining threads are timed-waiters, wake one with `TimedOut`.
            for i in 0..self.num_threads {
                if let Some(t) = self.threads.get_mut(i)
                    && matches!(t.status, ThreadStatus::BlockedOn { timed: true, .. })
                {
                    t.status = ThreadStatus::Runnable;
                    t.woken_timed_out = true;
                    enabled |= 1u8 << i;
                    break;
                }
            }
            if enabled == 0 {
                return None;
            }
        }

        // Single runnable thread: deterministic, no decision point needed.
        if enabled.is_power_of_two() {
            let only = enabled.trailing_zeros() as usize;
            return Some(only);
        }

        let d = self.decision_cursor;
        if d >= MAX_CONCUR_DECISIONS {
            let fallback = if let Some(ct) = cur_tid
                && (enabled & (1u8 << ct)) != 0
                && !prefer_switch
            {
                ct
            } else {
                enabled.trailing_zeros() as usize
            };
            return Some(fallback);
        }

        self.decision_cursor = d + 1;

        match self.strategy {
            ExploreStrategy::Replay { choices, len } => {
                let want = if d < len {
                    choices.get(d).copied().unwrap_or(0) as usize
                } else {
                    enabled.trailing_zeros() as usize
                };
                let picked = if want < self.num_threads && (enabled & (1u8 << want)) != 0 {
                    want
                } else {
                    enabled.trailing_zeros() as usize
                };
                self.record_choice(picked as u8);
                if let Some(ct) = cur_tid
                    && picked != ct
                    && (enabled & (1u8 << ct)) != 0
                {
                    self.preemptions = self.preemptions.saturating_add(1);
                }
                Some(picked)
            }
            ExploreStrategy::Pct { .. } => {
                // Check if current step triggers a PCT priority drop.
                if let Some(ct) = cur_tid {
                    let step_u16 = self.steps as u16;
                    let depth_lim = usize::from(self.pct_depth).min(MAX_CONCUR_THREADS);
                    for drop_i in self.pct_drops_used..depth_lim {
                        if self.pct_drop_points.get(drop_i).copied() == Some(step_u16) {
                            if let Some(p) = self.pct_priority.get_mut(ct) {
                                *p = (self.pct_depth.saturating_sub(drop_i as u8)) + 1;
                            }
                            self.pct_drops_used = drop_i + 1;
                            break;
                        }
                    }
                }
                if prefer_switch
                    && let Some(ct) = cur_tid
                    && let Some(p) = self.pct_priority.get_mut(ct)
                {
                    // Yielding from a spin loop demotes this thread so peers can make progress.
                    *p = 0;
                }
                let cand_mask = if prefer_switch
                    && let Some(ct) = cur_tid
                    && (enabled & !(1u8 << ct)) != 0
                {
                    enabled & !(1u8 << ct)
                } else {
                    enabled
                };
                let mut best = cand_mask.trailing_zeros() as usize;
                let mut best_p = 0u8;
                let start = cur_tid.map_or(0, |ct| (ct + 1) % self.num_threads);
                for off in 0..self.num_threads {
                    let i = (start + off) % self.num_threads;
                    if (cand_mask & (1u8 << i)) != 0 {
                        let p = self.pct_priority.get(i).copied().unwrap_or(0);
                        if p > best_p || (best_p == 0 && off == 0) {
                            best_p = p;
                            best = i;
                        }
                    }
                }
                if best_p == 0 {
                    // All remaining threads yielded; pick next runnable peer round-robin.
                    for off in 0..self.num_threads {
                        let i = (start + off) % self.num_threads;
                        if (cand_mask & (1u8 << i)) != 0 {
                            best = i;
                            break;
                        }
                    }
                }
                self.record_choice(best as u8);
                if let Some(ct) = cur_tid
                    && best != ct
                    && (enabled & (1u8 << ct)) != 0
                {
                    self.preemptions = self.preemptions.saturating_add(1);
                }
                Some(best)
            }
            ExploreStrategy::Dpor => {
                let picked = if d < self.prefix_len {
                    let frame = self.tree.get(d).copied().unwrap_or(DecisionFrame::EMPTY);
                    let c = usize::from(frame.chosen);
                    if c < self.num_threads && (enabled & (1u8 << c)) != 0 {
                        c
                    } else {
                        enabled.trailing_zeros() as usize
                    }
                } else {
                    // Prefer staying on current thread (unless spinning) to minimize futex switches.
                    let first = if !prefer_switch
                        && let Some(ct) = cur_tid
                        && (enabled & (1u8 << ct)) != 0
                    {
                        ct
                    } else if prefer_switch
                        && let Some(ct) = cur_tid
                        && (enabled & !(1u8 << ct)) != 0
                    {
                        (enabled & !(1u8 << ct)).trailing_zeros() as usize
                    } else {
                        enabled.trailing_zeros() as usize
                    };

                    if let Some(slot) = self.tree.get_mut(d) {
                        *slot = DecisionFrame {
                            kind: DecisionKind::Schedule,
                            chosen: first as u8,
                            enabled_mask: enabled,
                            // Source-DPOR starts with only `first` in backtrack set; retroactive
                            // race detection adds conflicting threads!
                            backtrack_mask: 1u8 << first,
                            done_mask: 1u8 << first,
                            arity: 0,
                        };
                    }
                    first
                };

                self.record_choice(picked as u8);
                if let Some(ct) = cur_tid
                    && picked != ct
                    && (enabled & (1u8 << ct)) != 0
                {
                    self.preemptions = self.preemptions.saturating_add(1);
                }
                Some(picked)
            }
            ExploreStrategy::PreemptionBounded { max_preemptions } => {
                let picked = if d < self.prefix_len {
                    let frame = self.tree.get(d).copied().unwrap_or(DecisionFrame::EMPTY);
                    let c = usize::from(frame.chosen);
                    if c < self.num_threads && (enabled & (1u8 << c)) != 0 {
                        c
                    } else {
                        enabled.trailing_zeros() as usize
                    }
                } else {
                    let can_stay = cur_tid.is_some_and(|ct| (enabled & (1u8 << ct)) != 0);
                    let first = if !prefer_switch && can_stay {
                        cur_tid.unwrap_or(0)
                    } else if prefer_switch
                        && let Some(ct) = cur_tid
                        && (enabled & !(1u8 << ct)) != 0
                    {
                        (enabled & !(1u8 << ct)).trailing_zeros() as usize
                    } else {
                        enabled.trailing_zeros() as usize
                    };

                    let allowed = if can_stay && self.preemptions >= max_preemptions {
                        1u8 << first
                    } else {
                        enabled
                    };

                    if let Some(slot) = self.tree.get_mut(d) {
                        *slot = DecisionFrame {
                            kind: DecisionKind::Schedule,
                            chosen: first as u8,
                            enabled_mask: enabled,
                            backtrack_mask: allowed,
                            done_mask: 1u8 << first,
                            arity: 0,
                        };
                    }
                    first
                };

                self.record_choice(picked as u8);
                if let Some(ct) = cur_tid
                    && picked != ct
                    && (enabled & (1u8 << ct)) != 0
                {
                    self.preemptions = self.preemptions.saturating_add(1);
                }
                Some(picked)
            }
        }
    }

    /// Retroactively records a DPOR event and populates Source-DPOR backtrack sets for any
    /// reversible race with earlier dependent events.
    #[allow(clippy::cast_possible_truncation)]
    fn record_dpor_event(&mut self, tid: usize, addr: usize, kind: AtomicOpKind) {
        if self.dpor_len >= MAX_CONCUR_TRACE {
            return;
        }
        let Some(t_slot) = self.threads.get_mut(tid) else {
            return;
        };
        let prev_vc = t_slot.dpor_vc;
        let mut ev_vc = prev_vc;
        if let Some(c) = ev_vc.get_mut(tid) {
            *c = c.saturating_add(1);
        }

        let cur_dec = self.last_decision_for_tid.get(tid).copied().unwrap_or(0);
        let cur_ev = DporEvent {
            tid: tid as u8,
            addr,
            kind,
            decision_idx: cur_dec,
            vc: ev_vc,
        };

        // Find all earlier dependent events and compute happens-before + reversible races.
        let mut race_indices = [usize::MAX; MAX_CONCUR_THREADS];
        for j in 0..self.dpor_len {
            let Some(prev) = self.dpor_events.get(j).copied() else {
                continue;
            };
            if events_dependent(&prev, &cur_ev) {
                if usize::from(prev.tid) != tid {
                    // Reversible race check: `prev` is NOT already happened-before `cur_ev`
                    // (before incorporating `prev`), and we track the latest such race per thread.
                    let prev_clock_at_prev_tid =
                        prev.vc.get(usize::from(prev.tid)).copied().unwrap_or(0);
                    let cur_knows = prev_vc.get(usize::from(prev.tid)).copied().unwrap_or(0);
                    if prev_clock_at_prev_tid > cur_knows
                        && let Some(rslot) = race_indices.get_mut(usize::from(prev.tid))
                    {
                        *rslot = j;
                    }
                }
                vc_join(&mut ev_vc, &prev.vc);
            }
        }

        // Update thread's DPOR vector clock and store event.
        if let Some(t_slot) = self.threads.get_mut(tid) {
            t_slot.dpor_vc = ev_vc;
        }
        let stored_ev = DporEvent {
            vc: ev_vc,
            ..cur_ev
        };
        if let Some(slot) = self.dpor_events.get_mut(self.dpor_len) {
            *slot = stored_ev;
            self.dpor_len += 1;
        }

        // Only populate backtrack sets in DPOR mode.
        if !matches!(self.strategy, ExploreStrategy::Dpor) {
            return;
        }

        for r_idx in race_indices {
            if r_idx == usize::MAX {
                continue;
            }
            let Some(race_ev) = self.dpor_events.get(r_idx).copied() else {
                continue;
            };
            let dec_idx = usize::from(race_ev.decision_idx);
            let Some(frame) = self.tree.get_mut(dec_idx) else {
                continue;
            };
            if frame.kind != DecisionKind::Schedule {
                continue;
            }

            // Compute initial runnable thread at `dec_idx` that leads to `cur_ev`:
            // if `tid` was enabled at `dec_idx`, add `tid`; otherwise add any enabled thread `q`
            // whose first event after `r_idx` happens-before `cur_ev`.
            let tid_bit = 1u8 << tid;
            if (frame.enabled_mask & tid_bit) != 0 {
                frame.backtrack_mask |= tid_bit;
            } else {
                let mut added = false;
                for k in (r_idx + 1)..self.dpor_len.saturating_sub(1) {
                    if let Some(mid) = self.dpor_events.get(k) {
                        let q_bit = 1u8 << mid.tid;
                        if (frame.enabled_mask & q_bit) != 0 && vc_leq(&mid.vc, &ev_vc) {
                            frame.backtrack_mask |= q_bit;
                            added = true;
                            break;
                        }
                    }
                }
                if !added {
                    // Conservative fallback: add all enabled threads at `dec_idx`.
                    frame.backtrack_mask |= frame.enabled_mask;
                }
            }
        }
    }

    fn get_or_create_addr(&mut self, addr: usize, init_val: u64, init_ptr: *mut ()) -> usize {
        for i in 0..self.addr_len {
            if self.addrs.get(i).is_some_and(|a| a.addr == addr) {
                return i;
            }
        }
        let idx = if self.addr_len < MAX_TRACKED_ADDRS {
            let i = self.addr_len;
            self.addr_len += 1;
            i
        } else {
            MAX_TRACKED_ADDRS - 1
        };
        if let Some(slot) = self.addrs.get_mut(idx) {
            *slot = AddrState::EMPTY;
            slot.addr = addr;
            slot.stores[0] = StoreEntry {
                val: init_val,
                ptr: SendPtr(init_ptr),
                writer_tid: u8::MAX,
                writer_step: 0,
                writer_vc: [0; MAX_CONCUR_THREADS],
                release_vc: [0; MAX_CONCUR_THREADS],
                sc_visible_seq: 0,
            };
            slot.store_len = 1;
        }
        idx
    }

    #[allow(clippy::cast_possible_truncation)]
    fn rc11_stamp_sc_visible(&mut self, tid: usize, sc_seq: u32) {
        let Some(t_hb) = self.threads.get(tid).map(|t| t.hb) else {
            return;
        };
        for a in self.addrs.iter_mut().take(self.addr_len) {
            for s in a.stores.iter_mut().take(a.store_len) {
                if s.sc_visible_seq == 0 && vc_leq(&s.writer_vc, &t_hb) {
                    s.sc_visible_seq = sc_seq;
                }
            }
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    fn handle_after_load(
        &mut self,
        tid: usize,
        addr: usize,
        ordering: Ordering,
        actual_val: u64,
        actual_ptr: *mut (),
        loc: &'static Location<'static>,
    ) -> LoadOverride {
        self.record_dpor_event(tid, addr, AtomicOpKind::Load);

        let mut chosen_val = actual_val;
        let mut chosen_ptr = actual_ptr;
        let mut is_override = false;
        let mut weak_from_step = None;

        if self.memory_model == MemoryModel::Rc11 {
            let a_idx = self.get_or_create_addr(addr, actual_val, actual_ptr);
            let is_sc = matches!(ordering, Ordering::SeqCst);
            let is_acq = matches!(ordering, Ordering::Acquire | Ordering::SeqCst);

            let eff_sc_seq = if is_sc {
                self.sc_seq = self.sc_seq.saturating_add(1);
                let s = self.sc_seq;
                if let Some(t) = self.threads.get_mut(tid) {
                    vc_bump(&mut t.hb, tid);
                    t.last_sc_fence_seq = s;
                }
                self.rc11_stamp_sc_visible(tid, s);
                s
            } else if let Some(t) = self.threads.get_mut(tid) {
                vc_bump(&mut t.hb, tid);
                t.last_sc_fence_seq
            } else {
                0
            };

            let t_hb = self
                .threads
                .get(tid)
                .map_or([0; MAX_CONCUR_THREADS], |t| t.hb);

            let (min_idx, total_len) = self.addrs.get(a_idx).map_or((0, 1), |a| {
                let mut lo = usize::from(a.last_read_store.get(tid).copied().unwrap_or(0));
                for (i, s) in a.stores.iter().take(a.store_len).enumerate() {
                    let hb_vis = usize::from(s.writer_tid) == tid || vc_leq(&s.writer_vc, &t_hb);
                    let sc_vis =
                        eff_sc_seq != 0 && s.sc_visible_seq != 0 && s.sc_visible_seq <= eff_sc_seq;
                    if hb_vis || sc_vis {
                        lo = lo.max(i);
                    }
                }
                (lo.min(a.store_len.saturating_sub(1)), a.store_len)
            });

            let num_visible = total_len.saturating_sub(min_idx).max(1);
            let offset = if num_visible > 1 {
                self.choose_weak_read_offset(num_visible as u8)
            } else {
                0
            };

            let chosen_idx = total_len
                .saturating_sub(1)
                .saturating_sub(usize::from(offset))
                .max(min_idx);

            if let Some(a) = self.addrs.get_mut(a_idx) {
                if let Some(lr) = a.last_read_store.get_mut(tid) {
                    *lr = (*lr).max(chosen_idx as u8);
                }
                if let Some(st) = a.stores.get(chosen_idx).copied() {
                    if chosen_idx + 1 < a.store_len {
                        is_override = true;
                        chosen_val = st.val;
                        chosen_ptr = st.ptr.0;
                        weak_from_step = Some(st.writer_step);
                        self.weak_reads_this_run = self.weak_reads_this_run.saturating_add(1);
                    }
                    if let Some(t) = self.threads.get_mut(tid) {
                        if is_acq {
                            vc_join(&mut t.hb, &st.release_vc);
                        } else {
                            vc_join(&mut t.acq_vc, &st.release_vc);
                        }
                    }
                }
            }
        }

        let step = self.steps as u32;
        let preempted_from = self.pending_preempt_from.take();
        self.push_trace(TraceEvent {
            step,
            tid: tid as u8,
            op: AtomicOpKind::Load,
            ordering,
            addr,
            old_val: chosen_val,
            new_val: chosen_val,
            succeeded: true,
            preempted_from,
            weak_read_from_step: weak_from_step,
            weak_latest_val: actual_val,
            loc,
        });

        if is_override {
            LoadOverride {
                val: Some(chosen_val),
                ptr: chosen_ptr,
            }
        } else {
            LoadOverride::NONE
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn choose_weak_read_offset(&mut self, arity: u8) -> u8 {
        let d = self.decision_cursor;
        if d >= MAX_CONCUR_DECISIONS {
            return 0;
        }
        self.decision_cursor = d + 1;

        match self.strategy {
            ExploreStrategy::Replay { choices, len } => {
                let c = if d < len {
                    choices.get(d).copied().unwrap_or(0).min(arity - 1)
                } else {
                    0
                };
                self.record_choice(c);
                c
            }
            ExploreStrategy::Pct { seed, .. } => {
                // Deterministically mix seed + step + cursor to occasionally inject weak reads.
                let mut s = seed ^ ((self.steps as u64) << 16) ^ (d as u64);
                let c = (splitmix64(&mut s) % u64::from(arity)) as u8;
                self.record_choice(c);
                c
            }
            ExploreStrategy::Dpor | ExploreStrategy::PreemptionBounded { .. } => {
                let chosen = if d < self.prefix_len {
                    self.tree
                        .get(d)
                        .map_or(0, |f| f.chosen.min(arity.saturating_sub(1)))
                } else {
                    if let Some(slot) = self.tree.get_mut(d) {
                        *slot = DecisionFrame {
                            kind: DecisionKind::WeakRead,
                            chosen: 0,
                            enabled_mask: 0,
                            backtrack_mask: 0,
                            done_mask: 0,
                            arity,
                        };
                    }
                    0
                };
                self.record_choice(chosen);
                chosen
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::cast_possible_truncation)]
    fn handle_after_write(
        &mut self,
        tid: usize,
        addr: usize,
        kind: AtomicOpKind,
        ordering: Ordering,
        fail_ordering: Ordering,
        old_val: u64,
        new_val: u64,
        new_ptr: *mut (),
        succeeded: bool,
        loc: &'static Location<'static>,
    ) {
        let eff_kind = if kind == AtomicOpKind::CompareExchange && !succeeded {
            AtomicOpKind::Load
        } else {
            kind
        };
        self.record_dpor_event(tid, addr, eff_kind);

        if self.memory_model == MemoryModel::Rc11 {
            let a_idx = self.get_or_create_addr(addr, old_val, ptr::null_mut());
            let eff_ord = if succeeded { ordering } else { fail_ordering };
            let is_acq = matches!(
                eff_ord,
                Ordering::Acquire | Ordering::AcqRel | Ordering::SeqCst
            );
            let is_rel = matches!(
                eff_ord,
                Ordering::Release | Ordering::AcqRel | Ordering::SeqCst
            );
            let is_sc = matches!(eff_ord, Ordering::SeqCst);

            // RMW (or failed CAS) reads from the latest store in modification order.
            if kind.is_rmw() {
                let latest_rel_vc = self
                    .addrs
                    .get(a_idx)
                    .and_then(|a| a.stores.get(a.store_len.saturating_sub(1)))
                    .map(|s| s.release_vc);
                if let (Some(rel_vc), Some(t)) = (latest_rel_vc, self.threads.get_mut(tid)) {
                    if is_acq {
                        vc_join(&mut t.hb, &rel_vc);
                    } else {
                        vc_join(&mut t.acq_vc, &rel_vc);
                    }
                }
            }

            if let Some(t) = self.threads.get_mut(tid) {
                vc_bump(&mut t.hb, tid);
            }

            let sc_stamp = if is_sc {
                self.sc_seq = self.sc_seq.saturating_add(1);
                let s = self.sc_seq;
                if let Some(t) = self.threads.get_mut(tid) {
                    t.last_sc_fence_seq = s;
                }
                self.rc11_stamp_sc_visible(tid, s);
                s
            } else {
                0
            };

            if succeeded {
                let (w_vc, rel_vc) = self
                    .threads
                    .get(tid)
                    .map_or(([0; MAX_CONCUR_THREADS], [0; MAX_CONCUR_THREADS]), |t| {
                        (t.hb, if is_rel { t.hb } else { t.rel_fence_vc })
                    });

                if let Some(a) = self.addrs.get_mut(a_idx) {
                    if a.store_len >= MAX_STORES_PER_ADDR {
                        // Drop oldest store to stay bounded.
                        a.stores.copy_within(1..MAX_STORES_PER_ADDR, 0);
                        a.store_len = MAX_STORES_PER_ADDR - 1;
                        for lr in &mut a.last_read_store {
                            *lr = lr.saturating_sub(1);
                        }
                    }
                    let idx = a.store_len;
                    if let Some(slot) = a.stores.get_mut(idx) {
                        *slot = StoreEntry {
                            val: new_val,
                            ptr: SendPtr(new_ptr),
                            writer_tid: tid as u8,
                            writer_step: self.steps as u32,
                            writer_vc: w_vc,
                            release_vc: rel_vc,
                            sc_visible_seq: sc_stamp,
                        };
                        a.store_len += 1;
                    }
                    if let Some(lr) = a.last_read_store.get_mut(tid) {
                        *lr = idx as u8;
                    }
                }
            }
        }

        let step = self.steps as u32;
        let preempted_from = self.pending_preempt_from.take();
        self.push_trace(TraceEvent {
            step,
            tid: tid as u8,
            op: kind,
            ordering,
            addr,
            old_val,
            new_val,
            succeeded,
            preempted_from,
            weak_read_from_step: None,
            weak_latest_val: new_val,
            loc,
        });
    }

    #[allow(clippy::cast_possible_truncation)]
    fn handle_fence(&mut self, tid: usize, ordering: Ordering, loc: &'static Location<'static>) {
        self.record_dpor_event(tid, 0, AtomicOpKind::Fence);

        if self.memory_model == MemoryModel::Rc11 {
            if let Some(t) = self.threads.get_mut(tid) {
                vc_bump(&mut t.hb, tid);
                if matches!(
                    ordering,
                    Ordering::Acquire | Ordering::AcqRel | Ordering::SeqCst
                ) {
                    let acq = t.acq_vc;
                    vc_join(&mut t.hb, &acq);
                }
                if matches!(
                    ordering,
                    Ordering::Release | Ordering::AcqRel | Ordering::SeqCst
                ) {
                    t.rel_fence_vc = t.hb;
                }
            }
            if matches!(ordering, Ordering::SeqCst) {
                self.sc_seq = self.sc_seq.saturating_add(1);
                let s = self.sc_seq;
                if let Some(t) = self.threads.get_mut(tid) {
                    t.last_sc_fence_seq = s;
                }
                self.rc11_stamp_sc_visible(tid, s);
            }
        }

        let step = self.steps as u32;
        let preempted_from = self.pending_preempt_from.take();
        self.push_trace(TraceEvent {
            step,
            tid: tid as u8,
            op: AtomicOpKind::Fence,
            ordering,
            addr: 0,
            old_val: 0,
            new_val: 0,
            succeeded: true,
            preempted_from,
            weak_read_from_step: None,
            weak_latest_val: 0,
            loc,
        });
    }

    fn push_trace(&mut self, ev: TraceEvent) {
        if let Some(slot) = self.trace.get_mut(self.trace_len) {
            *slot = ev;
            self.trace_len += 1;
        }
    }

    /// Advances the DFS decision tree to the next unexplored branch. Returns `false` if exhausted.
    #[allow(clippy::cast_possible_truncation)]
    fn advance_tree(&mut self) -> bool {
        let mut d = self.decision_cursor;
        while d > 0 {
            d -= 1;
            let Some(frame) = self.tree.get_mut(d) else {
                continue;
            };
            match frame.kind {
                DecisionKind::WeakRead => {
                    if frame.chosen + 1 < frame.arity {
                        frame.chosen += 1;
                        self.prefix_len = d + 1;
                        return true;
                    }
                }
                DecisionKind::Schedule => {
                    let untried = frame.backtrack_mask & !frame.done_mask;
                    if untried != 0 {
                        let next_t = untried.trailing_zeros() as u8;
                        frame.chosen = next_t;
                        frame.done_mask |= 1u8 << next_t;
                        self.prefix_len = d + 1;
                        return true;
                    }
                }
                DecisionKind::None => {}
            }
        }
        false
    }
}

#[inline]
const fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

// ============================================================================
// Baton-Passing ExploreHandler Implementation
// ============================================================================

struct RunnerEngine {
    state: ExploreLock<RunState>,
    turns: [CoreAtomicU32; MAX_CONCUR_THREADS],
}

impl RunnerEngine {
    const fn new(
        num_threads: usize,
        strategy: ExploreStrategy,
        memory_model: MemoryModel,
        max_steps: usize,
    ) -> Self {
        Self {
            state: ExploreLock::new(RunState::new(
                num_threads,
                strategy,
                memory_model,
                max_steps,
            )),
            turns: [const { CoreAtomicU32::new(0) }; MAX_CONCUR_THREADS],
        }
    }

    fn reset_turns(&self) {
        for t in &self.turns {
            t.store(0, Ordering::SeqCst);
        }
    }

    fn wake_worker(&self, tid: usize, val: u32) {
        if let Some(turn) = self.turns.get(tid) {
            turn.store(val, Ordering::Release);
            let _ = raw_wake_one(turn);
        }
    }

    fn park_worker(&self, tid: usize) -> bool {
        let Some(turn) = self.turns.get(tid) else {
            return true;
        };
        loop {
            let v = turn.load(Ordering::Acquire);
            if v == 1 {
                return false;
            }
            if v == 2 {
                return true;
            }
            let _ = raw_wait_on_u32(turn, 0, None);
        }
    }

    fn wake_all_abort(&self, num_threads: usize) {
        for i in 0..num_threads {
            self.wake_worker(i, 2);
        }
    }

    /// Called by each worker thread at startup before executing the scenario closure.
    fn worker_enter(&self, tid: usize, stack_lo: usize, stack_hi: usize) -> bool {
        let os_tid = carbyne_sys::os::thread::current_tid();
        let wake_target = {
            let mut st = self.state.lock();
            if let Some(slot) = st.threads.get_mut(tid) {
                slot.stack_lo = stack_lo;
                slot.stack_hi = stack_hi;
                slot.os_tid = os_tid;
                slot.status = ThreadStatus::Runnable;
            }
            st.started_count += 1;
            if st.started_count == st.num_threads {
                let first = st.pick_next_runnable(None, false).unwrap_or(0);
                st.active_tid = Some(first);
                st.last_ran_tid = u8::try_from(first).unwrap_or(0);
                Some(first)
            } else {
                None
            }
        };

        if let Some(first) = wake_target {
            if first == tid {
                return false;
            }
            self.wake_worker(first, 1);
        }

        self.park_worker(tid)
    }

    /// Called by each worker thread when its scenario closure returns.
    fn worker_exit(&self, tid: usize, res: Result<(), &'static str>) {
        let (wake_next, abort_all) = {
            let mut st = self.state.lock();
            if let Some(slot) = st.threads.get_mut(tid) {
                slot.status = ThreadStatus::Finished;
                slot.stack_lo = 0;
                slot.stack_hi = 0;
                slot.os_tid = u64::MAX;
                if let Err(msg) = res {
                    slot.err = Some(msg);
                    if st.aborted.is_none() {
                        st.aborted = Some(FailureKind::Invariant(msg));
                    }
                }
            }
            st.active_tid = None;

            if st.aborted.is_some() {
                (None, true)
            } else if let Some(next) = st.pick_next_runnable(None, false) {
                st.active_tid = Some(next);
                st.last_ran_tid = u8::try_from(next).unwrap_or(0);
                (Some(next), false)
            } else {
                let bmask = st.blocked_mask();
                if bmask != 0 {
                    st.aborted = Some(FailureKind::Deadlock {
                        blocked_mask: bmask,
                    });
                    (None, true)
                } else {
                    (None, false)
                }
            }
        };

        if abort_all {
            let n = self.state.lock().num_threads;
            self.wake_all_abort(n);
        } else if let Some(next) = wake_next {
            self.wake_worker(next, 1);
        }
    }

    /// Core yield point invoked before atomic ops, fences, spins, and waits.
    #[allow(clippy::cast_possible_truncation)]
    fn yield_point(&self, prefer_switch: bool, block_on: Option<(usize, bool)>) -> Option<usize> {
        let local_anchor = 0u8;
        let sp = ptr::from_ref(&local_anchor).addr();

        let (tid, switch_to, abort_all) = {
            let mut st = self.state.lock();
            let tid = st.find_worker_tid(sp)?;
            if st.aborted.is_some() {
                return None;
            }

            st.steps += 1;
            if st.steps > st.max_steps {
                st.aborted = Some(FailureKind::Livelock { steps: st.steps });
                return {
                    let n = st.num_threads;
                    drop(st);
                    self.wake_all_abort(n);
                    None
                };
            }

            if let Some((addr, timed)) = block_on
                && let Some(slot) = st.threads.get_mut(tid)
            {
                slot.status = ThreadStatus::BlockedOn { addr, timed };
            }

            let prev_dec = st.decision_cursor;
            let cur_arg = if block_on.is_some() { None } else { Some(tid) };
            let next_opt = st.pick_next_runnable(cur_arg, prefer_switch);

            if let Some(dslot) = st.last_decision_for_tid.get_mut(tid) {
                *dslot = prev_dec as u16;
            }

            let Some(next) = next_opt else {
                let bmask = st.blocked_mask();
                st.aborted = Some(FailureKind::Deadlock {
                    blocked_mask: bmask,
                });
                let n = st.num_threads;
                drop(st);
                self.wake_all_abort(n);
                return None;
            };

            if next == tid {
                st.active_tid = Some(tid);
                return Some(tid);
            }

            if block_on.is_none() {
                st.pending_preempt_from = Some(tid as u8);
            }
            st.active_tid = Some(next);
            st.last_ran_tid = next as u8;
            (tid, Some(next), false)
        };

        if abort_all {
            return None;
        }

        if let Some(next) = switch_to {
            if let Some(my_turn) = self.turns.get(tid) {
                my_turn.store(0, Ordering::Release);
            }
            self.wake_worker(next, 1);
            if self.park_worker(tid) {
                return None;
            }
        }

        Some(tid)
    }
}

impl ExploreHandler for RunnerEngine {
    fn before_op(
        &self,
        _addr: usize,
        _kind: AtomicOpKind,
        _ordering: Ordering,
        _loc: &'static Location<'static>,
    ) {
        let _ = self.yield_point(false, None);
    }

    fn after_load(
        &self,
        addr: usize,
        ordering: Ordering,
        actual_val: u64,
        actual_ptr: *mut (),
        loc: &'static Location<'static>,
    ) -> LoadOverride {
        let local_anchor = 0u8;
        let sp = ptr::from_ref(&local_anchor).addr();
        let mut st = self.state.lock();
        let Some(tid) = st.find_worker_tid(sp) else {
            return LoadOverride::NONE;
        };
        if st.aborted.is_some() {
            return LoadOverride::NONE;
        }
        st.handle_after_load(tid, addr, ordering, actual_val, actual_ptr, loc)
    }

    fn after_write(
        &self,
        addr: usize,
        kind: AtomicOpKind,
        ordering: Ordering,
        fail_ordering: Ordering,
        old_val: u64,
        new_val: u64,
        new_ptr: *mut (),
        succeeded: bool,
        loc: &'static Location<'static>,
    ) {
        let local_anchor = 0u8;
        let sp = ptr::from_ref(&local_anchor).addr();
        let mut st = self.state.lock();
        let Some(tid) = st.find_worker_tid(sp) else {
            return;
        };
        if st.aborted.is_some() {
            return;
        }
        st.handle_after_write(
            tid,
            addr,
            kind,
            ordering,
            fail_ordering,
            old_val,
            new_val,
            new_ptr,
            succeeded,
            loc,
        );
    }

    fn on_fence(&self, ordering: Ordering, loc: &'static Location<'static>) {
        let Some(tid) = self.yield_point(false, None) else {
            return;
        };
        let mut st = self.state.lock();
        if st.aborted.is_some() {
            return;
        }
        st.handle_fence(tid, ordering, loc);
    }

    fn on_spin(&self, loc: &'static Location<'static>) {
        let Some(tid) = self.yield_point(true, None) else {
            return;
        };
        let mut st = self.state.lock();
        if st.aborted.is_some() {
            return;
        }
        #[allow(clippy::cast_possible_truncation)]
        let step = st.steps as u32;
        let preempted_from = st.pending_preempt_from.take();
        #[allow(clippy::cast_possible_truncation)]
        st.push_trace(TraceEvent {
            step,
            tid: tid as u8,
            op: AtomicOpKind::SpinYield,
            ordering: Ordering::Relaxed,
            addr: 0,
            old_val: 0,
            new_val: 0,
            succeeded: true,
            preempted_from,
            weak_read_from_step: None,
            weak_latest_val: 0,
            loc,
        });
    }

    fn on_wait(
        &self,
        addr: &CoreAtomicU32,
        expected: u32,
        timeout_ns: Option<u64>,
        loc: &'static Location<'static>,
    ) -> Result<(), OsError> {
        let local_anchor = 0u8;
        let sp = ptr::from_ref(&local_anchor).addr();
        let is_worker = self.state.lock().find_worker_tid(sp).is_some();
        if !is_worker {
            return raw_wait_on_u32(addr, expected, timeout_ns);
        }

        let addr_usize = ptr::from_ref(addr).addr();
        let Some(tid) = self.yield_point(false, None) else {
            return Ok(());
        };
        let cur = addr.load(Ordering::SeqCst);
        if cur != expected {
            return Ok(());
        }
        if timeout_ns == Some(0) {
            return Err(OsError::from_carbyne(ErrorKind::TimedOut));
        }

        {
            let mut st = self.state.lock();
            st.record_dpor_event(tid, addr_usize, AtomicOpKind::WaitBlock);
            #[allow(clippy::cast_possible_truncation)]
            let step = st.steps as u32;
            let preempted_from = st.pending_preempt_from.take();
            #[allow(clippy::cast_possible_truncation)]
            st.push_trace(TraceEvent {
                step,
                tid: tid as u8,
                op: AtomicOpKind::WaitBlock,
                ordering: Ordering::Acquire,
                addr: addr_usize,
                old_val: u64::from(cur),
                new_val: u64::from(expected),
                succeeded: true,
                preempted_from,
                weak_read_from_step: None,
                weak_latest_val: u64::from(cur),
                loc,
            });
        }

        let _ = self.yield_point(true, Some((addr_usize, timeout_ns.is_some())));

        let mut st = self.state.lock();
        if let Some(slot) = st.threads.get_mut(tid)
            && slot.woken_timed_out
        {
            slot.woken_timed_out = false;
            return Err(OsError::from_carbyne(ErrorKind::TimedOut));
        }
        Ok(())
    }

    fn on_wake(&self, addr: usize, all: bool, loc: &'static Location<'static>) -> usize {
        let Some(tid) = self.yield_point(false, None) else {
            return 0;
        };
        let mut st = self.state.lock();
        if st.aborted.is_some() {
            return 0;
        }
        let kind = if all {
            AtomicOpKind::WaitWakeAll
        } else {
            AtomicOpKind::WaitWakeOne
        };
        st.record_dpor_event(tid, addr, kind);

        let mut woken = 0usize;
        for i in 0..st.num_threads {
            if let Some(slot) = st.threads.get_mut(i)
                && matches!(slot.status, ThreadStatus::BlockedOn { addr: a, .. } if a == addr)
            {
                slot.status = ThreadStatus::Runnable;
                woken += 1;
                if !all {
                    break;
                }
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        let step = st.steps as u32;
        let preempted_from = st.pending_preempt_from.take();
        #[allow(clippy::cast_possible_truncation)]
        st.push_trace(TraceEvent {
            step,
            tid: tid as u8,
            op: kind,
            ordering: Ordering::Release,
            addr,
            old_val: 0,
            new_val: woken as u64,
            succeeded: true,
            preempted_from,
            weak_read_from_step: None,
            weak_latest_val: woken as u64,
            loc,
        });
        woken
    }
}

// ============================================================================
// Public ConcurScope, ConcurSpawner, and ConcurrencyExplorer Entrypoint
// ============================================================================

/// Scoped launcher passed to each [`ConcurrencyExplorer::explore`] scenario iteration.
pub struct ConcurScope<'r> {
    engine: &'r RunnerEngine,
    stacks: &'r mut [Option<ThreadStack>; MAX_CONCUR_THREADS],
    num_threads: usize,
}

impl fmt::Debug for ConcurScope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcurScope")
            .field("num_threads", &self.num_threads)
            .finish()
    }
}

impl ConcurScope<'_> {
    /// Runs a scoped batch of concurrent worker threads under explorer control.
    ///
    /// Inside `f`, call `spawner.spawn(tid, move || ...)` once for each `tid` in `0..num_threads`.
    /// All workers are joined before `run` returns.
    pub fn run<'env>(
        &'env mut self,
        f: impl for<'s> FnOnce(&mut ConcurSpawner<'s, 'env>),
    ) -> Result<(), &'static str> {
        let engine = self.engine;
        let stacks = &mut *self.stacks;
        let num_threads = self.num_threads;

        with_explore_handler(engine, || {
            thread_scope(|sc| {
                let mut stack_refs: [Option<&mut ThreadStack>; MAX_CONCUR_THREADS] =
                    [const { None }; MAX_CONCUR_THREADS];
                for (dst, src) in stack_refs.iter_mut().zip(stacks.iter_mut()) {
                    *dst = src.as_mut();
                }
                let mut spawner = ConcurSpawner {
                    engine,
                    scope: sc,
                    stacks: stack_refs,
                    handles: [const { None }; MAX_CONCUR_THREADS],
                    num_threads,
                };
                f(&mut spawner);
                for h in spawner.handles.into_iter().flatten() {
                    let _ = h.join();
                }
            });
        });

        let st = engine.state.lock();
        if let Some(FailureKind::Invariant(msg)) = st.aborted {
            return Err(msg);
        }
        Ok(())
    }
}

/// Spawner handle inside [`ConcurScope::run`].
pub struct ConcurSpawner<'s, 'env> {
    engine: &'env RunnerEngine,
    scope: &'s carbyne_runtime::thread::ThreadScope<'s, 'env>,
    stacks: [Option<&'env mut ThreadStack>; MAX_CONCUR_THREADS],
    handles: [Option<ScopeJoinHandle<'s, ()>>; MAX_CONCUR_THREADS],
    num_threads: usize,
}

impl fmt::Debug for ConcurSpawner<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcurSpawner")
            .field("num_threads", &self.num_threads)
            .finish()
    }
}

impl<'env> ConcurSpawner<'_, 'env> {
    /// Spawns logical worker `tid` (`0..num_threads`) on its pre-allocated `ThreadStack`.
    pub fn spawn<F>(&mut self, tid: usize, f: F)
    where
        F: FnOnce() -> Result<(), &'static str> + Send + 'env,
    {
        if tid >= self.num_threads {
            return;
        }
        let Some(stack) = self.stacks.get_mut(tid).and_then(Option::take) else {
            return;
        };
        let (stack_lo, stack_hi) = stack.usable_address_range();
        let engine = self.engine;
        if let Ok(h) = self.scope.spawn(stack, ThreadConfig::new(), move || {
            if engine.worker_enter(tid, stack_lo, stack_hi) {
                engine.worker_exit(tid, Ok(()));
                return;
            }
            let res = f();
            engine.worker_exit(tid, res);
        }) && let Some(hslot) = self.handles.get_mut(tid)
        {
            *hslot = Some(h);
        }
    }
}

/// Exhaustive & probabilistic concurrency explorer for Carbyne's lock-free primitives.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConcurrencyExplorer;

impl ConcurrencyExplorer {
    /// Explores interleavings of `thread_names.len()` workers launched inside `scenario`.
    ///
    /// Worker `ThreadStack`s are mapped **once** up front and reused across all schedules.
    #[allow(clippy::too_many_lines, clippy::result_large_err)]
    pub fn explore<F>(
        scratch: &mut Scratch<'_>,
        config: ConcurConfig,
        thread_names: &[&'static str],
        mut scenario: F,
    ) -> Result<ConcurSummary, ConcurFailure>
    where
        F: FnMut(&mut Arena<'_>, &mut ConcurScope<'_>) -> Result<(), &'static str>,
    {
        let num_threads = thread_names.len().clamp(1, MAX_CONCUR_THREADS);
        let mut names_arr = ["worker"; MAX_CONCUR_THREADS];
        for (i, &n) in thread_names.iter().take(num_threads).enumerate() {
            if let Some(dst) = names_arr.get_mut(i) {
                *dst = n;
            }
        }

        let page_size = carbyne_sys::os::mem::page_size();
        let mut stacks: [Option<ThreadStack>; MAX_CONCUR_THREADS] =
            [const { None }; MAX_CONCUR_THREADS];
        for slot in stacks.iter_mut().take(num_threads) {
            let Ok(st) = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page_size) else {
                return Err(Self::make_env_failure(
                    &config,
                    names_arr,
                    num_threads,
                    "failed to map worker ThreadStack",
                ));
            };
            *slot = Some(st);
        }

        let start_ns = carbyne_sys::monotonic_nanos().unwrap_or(0);
        let engine = RunnerEngine::new(
            num_threads,
            config.strategy,
            config.memory_model,
            config.max_steps,
        );
        let mut pct_rng = match config.strategy {
            ExploreStrategy::Pct { seed, .. } => seed,
            _ => 0,
        };

        let mut schedules_explored = 0u64;
        let mut max_steps_reached = 0usize;
        let mut max_preemptions_seen = 0u8;
        let mut weak_reads_explored = 0u64;

        let run_limit = match config.strategy {
            ExploreStrategy::Pct { iterations, .. } => iterations.min(config.max_schedules),
            ExploreStrategy::Replay { .. } => 1,
            _ => config.max_schedules,
        };

        let exhausted = loop {
            if schedules_explored >= run_limit {
                break false;
            }

            engine.reset_turns();
            engine.state.lock().reset_for_run(&mut pct_rng);

            let run_err = {
                let mut scope_arena = scratch.scope();
                let mut cscope = ConcurScope {
                    engine: &engine,
                    stacks: &mut stacks,
                    num_threads,
                };
                scenario(&mut scope_arena, &mut cscope)
            };

            schedules_explored = schedules_explored.wrapping_add(1);

            let (steps, pre, weak, aborted) = {
                let st = engine.state.lock();
                (st.steps, st.preemptions, st.weak_reads_this_run, st.aborted)
            };
            if steps > max_steps_reached {
                max_steps_reached = steps;
            }
            if pre > max_preemptions_seen {
                max_preemptions_seen = pre;
            }
            weak_reads_explored = weak_reads_explored.saturating_add(weak);

            let failure_kind = aborted.or_else(|| run_err.err().map(FailureKind::Invariant));
            if let Some(kind) = failure_kind {
                let mut fail = Self::snapshot_failure(
                    &engine,
                    &config,
                    names_arr,
                    num_threads,
                    kind,
                    schedules_explored,
                    false,
                );

                if config.shrink_on_failure
                    && fail.replay_len > 1
                    && let Some(shrunk) = Self::shrink_failure(
                        scratch,
                        &mut stacks,
                        &config,
                        names_arr,
                        num_threads,
                        &fail,
                        &mut scenario,
                    )
                {
                    fail = shrunk;
                }
                return Err(fail);
            }

            match config.strategy {
                ExploreStrategy::Replay { .. } => break true,
                ExploreStrategy::Pct { .. } => {}
                ExploreStrategy::Dpor | ExploreStrategy::PreemptionBounded { .. } => {
                    if !engine.state.lock().advance_tree() {
                        break true;
                    }
                }
            }
        };

        let end_ns = carbyne_sys::monotonic_nanos().unwrap_or(start_ns);
        Ok(ConcurSummary {
            schedules_explored,
            max_steps_reached,
            max_preemptions_seen,
            weak_reads_explored,
            exhausted_all: exhausted,
            elapsed_ns: end_ns.saturating_sub(start_ns),
        })
    }

    fn snapshot_failure(
        engine: &RunnerEngine,
        config: &ConcurConfig,
        thread_names: [&'static str; MAX_CONCUR_THREADS],
        num_threads: usize,
        kind: FailureKind,
        schedule_index: u64,
        shrunk: bool,
    ) -> ConcurFailure {
        let st = engine.state.lock();
        ConcurFailure {
            scenario_name: config.scenario_name,
            strategy_name: config.strategy.name(),
            memory_model: config.memory_model,
            kind,
            schedule_index,
            preemptions: st.preemptions,
            shrunk,
            replay_choices: st.run_choices,
            replay_len: st.run_choices_len,
            trace: st.trace,
            trace_len: st.trace_len,
            thread_names,
            num_threads,
        }
    }

    const fn make_env_failure(
        config: &ConcurConfig,
        thread_names: [&'static str; MAX_CONCUR_THREADS],
        num_threads: usize,
        msg: &'static str,
    ) -> ConcurFailure {
        ConcurFailure {
            scenario_name: config.scenario_name,
            strategy_name: config.strategy.name(),
            memory_model: config.memory_model,
            kind: FailureKind::Invariant(msg),
            schedule_index: 0,
            preemptions: 0,
            shrunk: false,
            replay_choices: [0; MAX_CONCUR_DECISIONS],
            replay_len: 0,
            trace: [TraceEvent::EMPTY; MAX_CONCUR_TRACE],
            trace_len: 0,
            thread_names,
            num_threads,
        }
    }

    /// Attempts to simplify a failing schedule by greedily removing thread switches while
    /// preserving the failure.
    fn shrink_failure<F>(
        scratch: &mut Scratch<'_>,
        stacks: &mut [Option<ThreadStack>; MAX_CONCUR_THREADS],
        config: &ConcurConfig,
        thread_names: [&'static str; MAX_CONCUR_THREADS],
        num_threads: usize,
        original: &ConcurFailure,
        scenario: &mut F,
    ) -> Option<ConcurFailure>
    where
        F: FnMut(&mut Arena<'_>, &mut ConcurScope<'_>) -> Result<(), &'static str>,
    {
        let mut best_choices = original.replay_choices;
        let mut best_len = original.replay_len;
        let mut best_preemptions = original.preemptions;
        let mut improved = false;

        let mut i = 1usize;
        let mut attempts = 0usize;
        while i < best_len && attempts < 64 {
            let prev = best_choices.get(i - 1).copied().unwrap_or(0);
            let cur = best_choices.get(i).copied().unwrap_or(0);
            if cur != prev {
                attempts += 1;
                let mut cand = best_choices;
                if let Some(slot) = cand.get_mut(i) {
                    *slot = prev;
                }
                let replay_engine = RunnerEngine::new(
                    num_threads,
                    ExploreStrategy::Replay {
                        choices: cand,
                        len: best_len,
                    },
                    config.memory_model,
                    config.max_steps,
                );
                let mut dummy_rng = 0u64;
                replay_engine.state.lock().reset_for_run(&mut dummy_rng);
                let res = {
                    let mut scope_arena = scratch.scope();
                    let mut cscope = ConcurScope {
                        engine: &replay_engine,
                        stacks,
                        num_threads,
                    };
                    scenario(&mut scope_arena, &mut cscope)
                };
                let (aborted, pre, rlen) = {
                    let st = replay_engine.state.lock();
                    (st.aborted, st.preemptions, st.run_choices_len)
                };
                let still_fails = aborted.is_some() || res.is_err();
                if still_fails && (pre < best_preemptions || rlen < best_len) {
                    let st = replay_engine.state.lock();
                    best_choices = st.run_choices;
                    best_len = st.run_choices_len;
                    best_preemptions = st.preemptions;
                    improved = true;
                }
            }
            i += 1;
        }

        if !improved {
            return None;
        }

        let replay_engine = RunnerEngine::new(
            num_threads,
            ExploreStrategy::Replay {
                choices: best_choices,
                len: best_len,
            },
            config.memory_model,
            config.max_steps,
        );
        let mut dummy_rng = 0u64;
        replay_engine.state.lock().reset_for_run(&mut dummy_rng);
        let res = {
            let mut scope_arena = scratch.scope();
            let mut cscope = ConcurScope {
                engine: &replay_engine,
                stacks,
                num_threads,
            };
            scenario(&mut scope_arena, &mut cscope)
        };
        let aborted = replay_engine.state.lock().aborted;
        let kind = aborted
            .or_else(|| res.err().map(FailureKind::Invariant))
            .unwrap_or(original.kind);

        Some(Self::snapshot_failure(
            &replay_engine,
            config,
            thread_names,
            num_threads,
            kind,
            original.schedule_index,
            true,
        ))
    }
}
