//! Concurrency explorer for the lock-free parts of the runtime.
//!
//! [`explore`] runs a scenario of a few threads over and over, each time under a different
//! schedule, until every schedule that can change the outcome has run. The threads are real
//! OS threads, but only one runs at a time: every atomic operation, fence, wait and wake
//! reaches the explorer through `carbyne_sys::sync::explore`, and the explorer decides which
//! thread goes next. Under [`MemoryModel::Weak`] a load may also return an older value where
//! the language allows it.
//!
//! An error returned by a thread or by the scenario's final check comes back as a
//! [`Failure`]. A deadlock or a livelock leaves threads that can never finish, so those are
//! reported on stderr and end the process.

// An index out of range in here is an explorer bug. Aborting is the right response; quietly
// skipping the access would hide it.
#![allow(clippy::indexing_slicing)]

mod clock;
mod dpor;
mod memory;
mod path;
mod report;

use core::array;
use core::fmt::{self, Write as _};
use core::mem;
use core::panic::Location;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::InlineVec;
use carbyne_runtime::thread::{DEFAULT_THREAD_STACK_BYTES, Pool, ThreadStack, with_pool};
use carbyne_sys::os::wait::{raw_wait_on_u32, raw_wake_one};
use carbyne_sys::sync::explore::{
    Access, ExploreCell, ExploreHandler, ExploreRef, Op, Word, with_handler,
};
use carbyne_sys::{ErrorKind, OsError};

use dpor::{Dpor, Object, Pending};
use memory::{Memory, Store};
use path::{Branch, NO_ENTRY, Path, PathError};

pub use report::{Event, Failure, FailureKind, TraceEvent};

/// Most threads one scenario can run.
pub const MAX_THREADS: usize = 8;

/// Largest accepted [`Config::max_steps`].
pub const MAX_STEPS: u32 = 30_000;

/// Exit status of the process after a deadlock, a livelock, or a misuse of the explorer.
pub const FATAL_EXIT: i32 = 101;

/// Most priority change points of [`Strategy::Pct`].
const MAX_PCT_CHANGES: usize = 8;

const NO_THREAD: usize = usize::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryModel {
    /// Every load returns the latest store.
    SeqCst,
    /// Loads may return older stores as far as the orderings in the code allow, following
    /// the C++20 rules as Miri implements them. Never reports a value the language forbids.
    Weak,
}

impl MemoryModel {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SeqCst => "SeqCst",
            Self::Weak => "weak memory",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Strategy<'c> {
    /// Every schedule that can change the outcome, found by partial-order reduction.
    Dpor,
    /// Every schedule, or with `max_preemptions` only those that switch away from a
    /// runnable thread at most that many times.
    Dfs { max_preemptions: Option<u8> },
    /// `executions` random schedules by probabilistic concurrency testing (Burckhardt et
    /// al., ASPLOS 2010), aimed at bugs that need `depth` ordering constraints.
    Pct {
        seed: u64,
        executions: u64,
        depth: u8,
    },
    /// The one execution described by a [`Failure::replay`].
    Replay(&'c [u8]),
}

impl Strategy<'_> {
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Dpor => "DPOR",
            Self::Dfs {
                max_preemptions: None,
            } => "DFS",
            Self::Dfs { .. } => "preemption-bounded DFS",
            Self::Pct { .. } => "PCT",
            Self::Replay(_) => "replay",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Config<'c> {
    pub name: &'static str,
    /// One name per thread; the scenario must run exactly this many.
    pub threads: &'c [&'static str],
    pub model: MemoryModel,
    pub strategy: Strategy<'c>,
    /// Stops [`Strategy::Dpor`] and [`Strategy::Dfs`] early. The summary then says the
    /// search was not exhausted.
    pub max_executions: Option<u64>,
    /// Most steps of one execution. Going over is reported as a livelock.
    pub max_steps: u32,
    /// Most choice points of one execution.
    pub max_branches: u32,
    /// Most distinct atomics one execution may touch.
    pub max_addrs: u32,
}

impl<'c> Config<'c> {
    #[must_use]
    pub const fn new(
        name: &'static str,
        threads: &'c [&'static str],
        model: MemoryModel,
        strategy: Strategy<'c>,
    ) -> Self {
        Self {
            name,
            threads,
            model,
            strategy,
            max_executions: None,
            max_steps: 2_000,
            max_branches: 2_000,
            max_addrs: 128,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub executions: u64,
    /// True if [`Strategy::Dpor`] or [`Strategy::Dfs`] ran out of schedules to try.
    pub exhausted: bool,
    /// Steps of the longest execution.
    pub longest: u32,
    /// Loads that returned an older value.
    pub stale_reads: u64,
    pub elapsed_ns: u64,
}

/// Code of one thread. An `Err` fails the exploration.
pub type Body<'b> = dyn FnMut() -> Result<(), &'static str> + Send + 'b;

trait Runner {
    fn run(&mut self, bodies: &mut [&mut Body<'_>]) -> Result<(), &'static str>;
}

/// Handed to the scenario once per execution to run its threads.
pub struct Execution<'e> {
    runner: &'e mut dyn Runner,
}

impl fmt::Debug for Execution<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Execution").finish_non_exhaustive()
    }
}

impl Execution<'_> {
    /// Runs one body per configured thread to completion under the explorer's schedule.
    /// Must be called exactly once. Returns the first error a body returned.
    pub fn run(&mut self, bodies: &mut [&mut Body<'_>]) -> Result<(), &'static str> {
        self.runner.run(bodies)
    }
}

struct Stderr;

impl fmt::Write for Stderr {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let _ = carbyne_sys::write_stderr_all(s.as_bytes());
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Ready,
    /// In a wait that has not been woken.
    Blocked {
        object: u32,
        timed: bool,
    },
    Finished,
}

#[derive(Clone, Copy)]
struct Thread {
    status: Status,
    /// What the thread does when it is next scheduled.
    pending: Pending,
    /// The atomic access between `begin` and its completion.
    access: Option<(Access, u32)>,
    /// Threads that must make a step before this one runs again; set by `spin_loop`.
    held_by: u8,
    timed_out: bool,
}

#[derive(Clone, Copy)]
struct Pct {
    priority: [u8; MAX_THREADS],
    /// Steps at which the running thread drops to a low priority; zero once used.
    change_at: [u32; MAX_PCT_CHANGES],
}

const fn bit(thread: usize) -> u8 {
    1 << thread
}

const fn lowest(mask: u8) -> usize {
    mask.trailing_zeros() as usize
}

const fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Everything the explorer knows. Only the thread holding the turn touches it.
struct State<'a> {
    name: &'static str,
    names: &'a [&'static str],
    model: MemoryModel,
    strategy: Strategy<'a>,
    max_steps: u32,

    path: Path<'a>,
    dpor: Dpor<'a>,
    memory: Memory<'a>,
    /// Address of each object the execution has touched.
    addrs: &'a mut [usize],
    objects: usize,

    threads: [Thread; MAX_THREADS],
    running: usize,
    /// Thread that made the previous step.
    last: usize,
    steps: u32,
    preemptions: u32,
    trace: &'a mut [TraceEvent],
    trace_len: usize,
    /// First error returned by a thread body, and the thread.
    error: Option<(&'static str, usize)>,
    ran: bool,

    replay_out: &'a mut [u8],
    replay_at: usize,
    rng: u64,
    pct: Pct,

    executions: u64,
    longest: u32,
    stale_reads: u64,
}

impl<'a> State<'a> {
    fn new(arena: &mut Arena<'a>, config: &Config<'_>) -> Result<Self, AllocError> {
        let steps = config.max_steps as usize;
        let branches = config.max_branches as usize;
        let addrs = config.max_addrs as usize;
        let weak = config.model == MemoryModel::Weak;
        let workers = config.threads.len();

        let strategy = match config.strategy {
            Strategy::Dpor => Strategy::Dpor,
            Strategy::Dfs { max_preemptions } => Strategy::Dfs { max_preemptions },
            Strategy::Pct {
                seed,
                executions,
                depth,
            } => Strategy::Pct {
                seed,
                executions,
                depth,
            },
            Strategy::Replay(choices) => {
                Strategy::Replay(arena.alloc_with(choices.len(), |i| choices[i])?)
            }
        };
        // Every store takes a step; the rest is for initial values.
        let stores = if weak { steps + 2 * addrs } else { 0 };

        Ok(Self {
            name: config.name,
            names: arena.alloc_with(workers, |i| config.threads[i])?,
            model: config.model,
            strategy,
            max_steps: config.max_steps,
            path: Path::new(arena.alloc_copied(branches, Branch::EMPTY)?),
            dpor: Dpor::new(arena.alloc_copied(addrs, Object::NEW)?, weak),
            memory: Memory::new(
                arena.alloc_copied(stores, Store::EMPTY)?,
                arena.alloc_copied(addrs, 0)?,
            ),
            addrs: arena.alloc_copied(addrs, 0)?,
            objects: 0,
            threads: [Thread {
                status: Status::Finished,
                pending: Pending::Local,
                access: None,
                held_by: 0,
                timed_out: false,
            }; MAX_THREADS],
            running: NO_THREAD,
            last: NO_THREAD,
            steps: 0,
            preemptions: 0,
            trace: arena.alloc_copied(
                steps,
                TraceEvent {
                    thread: 0,
                    event: Event::Load,
                    order: Ordering::Relaxed,
                    addr: 0,
                    old: 0,
                    new: 0,
                    stale: None,
                    loc: Location::caller(),
                },
            )?,
            trace_len: 0,
            error: None,
            ran: false,
            replay_out: arena.alloc_copied(branches, 0)?,
            replay_at: 0,
            rng: match config.strategy {
                Strategy::Pct { seed, .. } => seed,
                _ => 0,
            },
            pct: Pct {
                priority: [0; MAX_THREADS],
                change_at: [0; MAX_PCT_CHANGES],
            },
            executions: 0,
            longest: 0,
            stale_reads: 0,
        })
    }

    const fn weak(&self) -> bool {
        matches!(self.model, MemoryModel::Weak)
    }

    /// Ends the process over a misuse or an exceeded limit.
    fn abort(&self, message: &str) -> ! {
        let _ = writeln!(Stderr, "explore: scenario `{}`: {message}", self.name);
        carbyne_sys::exit(FATAL_EXIT)
    }

    /// Writes the choices of the current execution to `replay_out` and returns their count.
    fn fill_replay(&mut self) -> usize {
        let branches = self.path.branches();
        for (out, branch) in self.replay_out.iter_mut().zip(branches) {
            *out = branch.chosen();
        }
        branches.len()
    }

    fn failure(&mut self, kind: FailureKind) -> Failure<'_> {
        let choices = self.fill_replay();
        Failure {
            scenario: self.name,
            strategy: self.strategy.name(),
            model: self.model,
            kind,
            execution: self.executions,
            threads: self.names,
            trace: &self.trace[..self.trace_len],
            replay: &self.replay_out[..choices],
        }
    }

    /// Like [`Self::failure`], but the result outlives the explorer's state.
    fn into_failure(mut self, kind: FailureKind) -> Failure<'a> {
        let choices = self.fill_replay();
        let trace: &'a [TraceEvent] = self.trace;
        let replay: &'a [u8] = self.replay_out;
        Failure {
            scenario: self.name,
            strategy: self.strategy.name(),
            model: self.model,
            kind,
            execution: self.executions,
            threads: self.names,
            trace: &trace[..self.trace_len],
            replay: &replay[..choices],
        }
    }

    /// Reports a failure that leaves threads unable to finish, and ends the process.
    fn fatal(&mut self, kind: FailureKind) -> ! {
        if let Some((message, thread)) = self.error {
            let name = self.names[thread];
            let _ = writeln!(
                Stderr,
                "explore: thread `{name}` reported earlier: {message}"
            );
        }
        let failure = self.failure(kind);
        let _ = write!(Stderr, "{failure}");
        carbyne_sys::exit(FATAL_EXIT)
    }

    fn path_error(&self, error: PathError) -> ! {
        self.abort(match error {
            PathError::Full => "an execution has more choice points than max_branches",
            PathError::Diverged => {
                "the scenario is not deterministic: the same choices led to a different execution"
            }
        })
    }

    const fn random(&mut self) -> u64 {
        splitmix64(&mut self.rng)
    }

    fn begin_execution(&mut self) {
        match self.strategy {
            Strategy::Dpor | Strategy::Dfs { .. } => self.path.restart(),
            Strategy::Pct { .. } | Strategy::Replay(_) => self.path.clear(),
        }
        self.dpor.reset();
        self.memory.reset();
        self.objects = 0;
        let count = self.names.len();
        for (index, thread) in self.threads.iter_mut().enumerate() {
            *thread = Thread {
                status: if index < count {
                    Status::Ready
                } else {
                    Status::Finished
                },
                pending: Pending::Local,
                access: None,
                held_by: 0,
                timed_out: false,
            };
        }
        self.running = NO_THREAD;
        self.last = NO_THREAD;
        self.steps = 0;
        self.preemptions = 0;
        self.trace_len = 0;
        self.error = None;
        self.ran = false;
        self.replay_at = 0;
        self.executions += 1;
        if let Strategy::Pct { depth, .. } = self.strategy {
            self.pct_reset(depth);
        }
    }

    /// Checks the finished execution. Returns why it failed, if it did.
    fn end_execution(&mut self, verdict: Result<(), &'static str>) -> Option<FailureKind> {
        self.longest = self.longest.max(self.steps);
        if self.ran {
            if !self.path.at_end() {
                self.path_error(PathError::Diverged);
            }
            if let Strategy::Replay(choices) = self.strategy
                && self.replay_at != choices.len()
            {
                self.abort("the replay has more choices than the execution made");
            }
        }
        if let Some((message, thread)) = self.error {
            return Some(FailureKind::Invariant {
                message,
                thread: Some(self.names[thread]),
            });
        }
        verdict.err().map(|message| FailureKind::Invariant {
            message,
            thread: None,
        })
    }

    /// Prepares the next execution. Returns `false` if the strategy has nothing left to run.
    const fn advance(&mut self) -> bool {
        match self.strategy {
            Strategy::Dpor | Strategy::Dfs { .. } => self.path.advance(),
            Strategy::Pct { executions, .. } => self.executions < executions,
            Strategy::Replay(_) => false,
        }
    }

    /// Index of the object at `addr`, added on first use.
    fn object(&mut self, addr: usize) -> u32 {
        let known = &self.addrs[..self.objects];
        let found = known.iter().position(|&a| a == addr);
        let index = found.unwrap_or(self.objects);
        // `max_addrs` is a `u32`.
        #[allow(clippy::cast_possible_truncation)]
        let object = index as u32;
        if found.is_none() {
            if index == self.addrs.len() {
                self.abort("an execution touches more atomics than max_addrs");
            }
            self.addrs[index] = addr;
            self.objects += 1;
            self.dpor.add_object(object);
            self.memory.add_object(object);
        }
        object
    }

    fn count_step(&mut self) {
        self.steps += 1;
        if self.steps > self.max_steps {
            self.fatal(FailureKind::StepLimit);
        }
    }

    const fn record(&mut self, event: TraceEvent) {
        // Every event follows a counted step, so the trace cannot outgrow `max_steps`.
        self.trace[self.trace_len] = event;
        self.trace_len += 1;
    }

    /// Bit mask of the threads matching `f`.
    fn mask(&self, f: impl Fn(&Thread) -> bool) -> u8 {
        let mut mask = 0;
        for (index, thread) in self.threads.iter().enumerate() {
            if f(thread) {
                mask |= bit(index);
            }
        }
        mask
    }

    /// Chooses the thread that makes the next step. `None` once every thread has finished.
    fn pick(&mut self) -> Option<usize> {
        let ready = self.mask(|t| t.status == Status::Ready);
        // A thread that spun waits for the threads that were runnable then to make a step.
        // Those cannot block or finish without one, and a thread only holds ones that spun
        // after its own last step, so some runnable thread is always free.
        let mut enabled = self.mask(|t| t.status == Status::Ready && t.held_by == 0);
        if enabled == 0 && ready != 0 {
            self.abort("explorer bug: every runnable thread waits for another one");
        }
        // A timed wait gives up only when nothing else can run.
        let timeout = enabled == 0;
        if timeout {
            enabled = self.mask(|t| matches!(t.status, Status::Blocked { timed: true, .. }));
        }
        if enabled == 0 {
            let blocked = self.mask(|t| matches!(t.status, Status::Blocked { .. }));
            if blocked == 0 {
                return None;
            }
            self.fatal(FailureKind::Deadlock { blocked });
        }
        self.count_step();

        let dpor = matches!(self.strategy, Strategy::Dpor);
        if dpor && !timeout {
            for thread in 0..self.names.len() {
                if ready & bit(thread) != 0
                    && let Some(entry) = self.dpor.race(thread, self.threads[thread].pending)
                {
                    self.path.backtrack(entry, thread);
                }
            }
        }
        if let Strategy::Pct { .. } = self.strategy {
            self.pct_demote(enabled);
        }

        // A step that touches nothing shared (thread start, return from a wait) commutes
        // with every other step, so it runs right away and is not a choice.
        let local = enabled & self.mask(|t| matches!(t.pending, Pending::Local));
        let (chosen, entry) = if timeout || local == 0 {
            if enabled.is_power_of_two() {
                (lowest(enabled), NO_ENTRY)
            } else {
                self.choose_thread(enabled, timeout)
            }
        } else {
            (lowest(local), NO_ENTRY)
        };

        if timeout {
            let thread = &mut self.threads[chosen];
            thread.status = Status::Ready;
            thread.pending = Pending::Local;
            thread.timed_out = true;
            self.dpor.timed_out(chosen);
        }
        if dpor {
            self.dpor
                .execute(chosen, self.threads[chosen].pending, entry);
        }
        if timeout || local == 0 {
            for (index, thread) in self.threads.iter_mut().enumerate() {
                if thread.held_by & bit(chosen) != 0 {
                    thread.held_by &= !bit(chosen);
                    self.dpor.order_after(chosen, index);
                }
            }
            if self.last != chosen && self.last != NO_THREAD && enabled & bit(self.last) != 0 {
                self.preemptions += 1;
            }
            self.last = chosen;
        }
        Some(chosen)
    }

    /// Scheduling choice among two or more threads.
    fn choose_thread(&mut self, enabled: u8, timeout: bool) -> (usize, u32) {
        let previous = if self.last == NO_THREAD {
            0
        } else {
            bit(self.last) & enabled
        };
        // Staying on the running thread first keeps the first executions short on switches.
        let prefer = |allowed: u8| {
            let thread = lowest(if previous & allowed == 0 {
                allowed
            } else {
                previous
            });
            // Below `MAX_THREADS`.
            #[allow(clippy::cast_possible_truncation)]
            let thread = thread as u8;
            thread
        };

        let result = match self.strategy {
            Strategy::Dpor => self.path.thread(enabled, || {
                let first = prefer(enabled);
                // Timeouts of different threads do not commute: one makes its thread
                // runnable, which keeps the others from firing.
                (first, if timeout { enabled } else { 1 << first })
            }),
            Strategy::Dfs { max_preemptions } => {
                let spent = max_preemptions.is_some_and(|max| self.preemptions >= u32::from(max));
                let allowed = if spent && previous != 0 {
                    previous
                } else {
                    enabled
                };
                self.path.thread(enabled, || (prefer(allowed), allowed))
            }
            Strategy::Pct { .. } => {
                let mut best = prefer(enabled);
                for thread in 0..self.names.len() {
                    let higher = self.pct.priority[thread] > self.pct.priority[usize::from(best)];
                    if enabled & bit(thread) != 0 && higher {
                        // Below `MAX_THREADS`.
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            best = thread as u8;
                        }
                    }
                }
                self.path.thread(enabled, || (best, 0))
            }
            Strategy::Replay(_) => {
                let choice = self.replay_choice();
                if usize::from(choice) >= MAX_THREADS || enabled & bit(usize::from(choice)) == 0 {
                    self.abort("the replay names a thread that cannot run at that point");
                }
                self.path.thread(enabled, || (choice, 0))
            }
        };
        match result {
            Ok((chosen, entry)) => (usize::from(chosen), entry),
            Err(error) => self.path_error(error),
        }
    }

    /// Choice among `count` alternatives that are not threads. Zero is the default one.
    fn choose_value(&mut self, count: usize) -> usize {
        if count <= 1 {
            return 0;
        }
        let Ok(arity) = u8::try_from(count) else {
            self.abort("more than 255 alternatives at one choice point");
        };
        let first = match self.strategy {
            Strategy::Dpor | Strategy::Dfs { .. } => 0,
            Strategy::Pct { .. } => {
                // Below `arity`, which is a `u8`.
                #[allow(clippy::cast_possible_truncation)]
                let choice = (self.random() % u64::from(arity)) as u8;
                choice
            }
            Strategy::Replay(_) => {
                let choice = self.replay_choice();
                if choice >= arity {
                    self.abort("the replay picks an alternative that does not exist");
                }
                choice
            }
        };
        match self.path.value(arity, || first) {
            Ok(chosen) => usize::from(chosen),
            Err(error) => self.path_error(error),
        }
    }

    fn replay_choice(&mut self) -> u8 {
        let Strategy::Replay(choices) = self.strategy else {
            return 0;
        };
        let Some(&choice) = choices.get(self.replay_at) else {
            self.abort("the execution makes more choices than the replay has");
        };
        self.replay_at += 1;
        choice
    }

    /// Gives every thread a distinct random priority and picks the change points.
    fn pct_reset(&mut self, depth: u8) {
        let count = self.names.len();
        let mut order: [u8; MAX_THREADS] = [0, 1, 2, 3, 4, 5, 6, 7];
        for i in (1..count).rev() {
            // Below `MAX_THREADS`.
            #[allow(clippy::cast_possible_truncation)]
            let j = (self.random() % (i as u64 + 1)) as usize;
            order.swap(i, j);
        }
        // Initial priorities sit above the ones change points hand out.
        #[allow(clippy::cast_possible_truncation)]
        let base = MAX_PCT_CHANGES as u8 + 1;
        for (rank, &thread) in order.iter().enumerate().take(count) {
            #[allow(clippy::cast_possible_truncation)]
            let rank = rank as u8;
            self.pct.priority[usize::from(thread)] = base + rank;
        }

        let changes = usize::from(depth.saturating_sub(1)).min(MAX_PCT_CHANGES);
        let span = u64::from(self.longest.max(1));
        self.pct.change_at = [0; MAX_PCT_CHANGES];
        for change in 0..changes {
            // Below `span`, which is a `u32`.
            #[allow(clippy::cast_possible_truncation)]
            let at = (self.random() % span) as u32 + 1;
            self.pct.change_at[change] = at;
        }
    }

    /// At a change point, drops the thread that would run to a priority below all others.
    fn pct_demote(&mut self, enabled: u8) {
        for change in 0..MAX_PCT_CHANGES {
            if self.pct.change_at[change] != self.steps {
                continue;
            }
            self.pct.change_at[change] = 0;
            let mut top = lowest(enabled);
            for thread in 0..self.names.len() {
                if enabled & bit(thread) != 0 && self.pct.priority[thread] > self.pct.priority[top]
                {
                    top = thread;
                }
            }
            // Below `MAX_PCT_CHANGES`.
            #[allow(clippy::cast_possible_truncation)]
            {
                self.pct.priority[top] = change as u8 + 1;
            }
        }
    }

    fn current_access(&self, thread: usize) -> (Access, u32) {
        let Some(access) = self.threads[thread].access else {
            self.abort("an atomic operation completed without starting");
        };
        access
    }

    fn store_pool_full(&self) -> ! {
        self.abort("the store history is full; values are being changed behind the explorer")
    }

    /// Completes a load or a failed compare-exchange by the running thread.
    fn finish_load(&mut self, current: Word) -> Word {
        let me = self.running;
        let (access, object) = self.current_access(me);
        let failed = access.op == Op::CompareExchange;
        let mut value = current;
        let mut stale = None;

        if self.weak() {
            if failed {
                if self
                    .memory
                    .load_newest(me, object, access.failure, current)
                    .is_err()
                {
                    self.store_pool_full();
                }
            } else {
                let Ok(read) = self.memory.begin_load(me, object, access.order, current) else {
                    self.store_pool_full();
                };
                let wanted = self.choose_value(read.count);
                let loaded = self
                    .memory
                    .finish_load(me, read, access.order, wanted, current);
                value = loaded.value;
                stale = loaded.stale;
                self.stale_reads += u64::from(stale.is_some());
            }
        }

        self.record(TraceEvent {
            thread: me,
            event: if failed {
                Event::CompareExchangeFailed
            } else {
                Event::Load
            },
            order: if failed { access.failure } else { access.order },
            addr: access.addr,
            old: value.bits,
            new: value.bits,
            stale,
            loc: access.loc,
        });
        value
    }

    /// Completes a store or a successful read-modify-write by the running thread.
    fn finish_store(&mut self, old: Word, new: Word) {
        let me = self.running;
        let (access, object) = self.current_access(me);
        // A trace cannot be longer than `MAX_STEPS`.
        #[allow(clippy::cast_possible_truncation)]
        let step = self.trace_len as u32 + 1;
        let rmw = access.op != Op::Store;
        if self.weak()
            && self
                .memory
                .store(me, object, access.order, rmw, old, new, step)
                .is_err()
        {
            self.store_pool_full();
        }

        self.record(TraceEvent {
            thread: me,
            event: match access.op {
                Op::Load | Op::Store => Event::Store,
                Op::Swap => Event::Swap,
                Op::CompareExchange => Event::CompareExchange,
                Op::FetchAdd => Event::FetchAdd,
                Op::FetchSub => Event::FetchSub,
                Op::FetchAnd => Event::FetchAnd,
                Op::FetchOr => Event::FetchOr,
            },
            order: access.order,
            addr: access.addr,
            old: old.bits,
            new: new.bits,
            stale: None,
            loc: access.loc,
        });
    }

    const fn record_plain(&mut self, event: Event, addr: usize, loc: &'static Location<'static>) {
        self.record(TraceEvent {
            thread: self.running,
            event,
            order: Ordering::Relaxed,
            addr,
            old: 0,
            new: 0,
            stale: None,
            loc,
        });
    }

    /// The value check of a wait. `None` means the thread is now blocked.
    fn wait_check(
        &mut self,
        object: u32,
        addr: usize,
        value: u32,
        expected: u32,
        timeout_ns: Option<u64>,
        loc: &'static Location<'static>,
    ) -> Option<Result<(), OsError>> {
        let me = self.running;
        // The kernel compares the word under the lock that wakes take, so it sees the
        // latest value, and no later load on this thread can see an older one.
        let word = Word {
            bits: u64::from(value),
            ptr: ptr::null_mut(),
        };
        if self.weak()
            && self
                .memory
                .load_newest(me, object, Ordering::Relaxed, word)
                .is_err()
        {
            self.store_pool_full();
        }

        let (event, result) = if value != expected {
            (Event::WaitMismatch, Some(Ok(())))
        } else if timeout_ns == Some(0) {
            let timed_out = OsError::from_carbyne(ErrorKind::TimedOut);
            (Event::WaitTimedOut, Some(Err(timed_out)))
        } else {
            let thread = &mut self.threads[me];
            thread.status = Status::Blocked {
                object,
                timed: timeout_ns.is_some(),
            };
            thread.pending = Pending::Local;
            (Event::WaitBlocked, None)
        };
        self.record(TraceEvent {
            thread: me,
            event,
            order: Ordering::Relaxed,
            addr,
            old: u64::from(value),
            new: 0,
            stale: None,
            loc,
        });
        result
    }

    /// The return of a wait that blocked.
    fn wait_return(&mut self, addr: usize, loc: &'static Location<'static>) -> Result<(), OsError> {
        let me = self.running;
        if mem::take(&mut self.threads[me].timed_out) {
            self.record_plain(Event::WaitTimedOut, addr, loc);
            Err(OsError::from_carbyne(ErrorKind::TimedOut))
        } else {
            self.record_plain(Event::WaitWoken, addr, loc);
            Ok(())
        }
    }

    fn wake(
        &mut self,
        object: u32,
        addr: usize,
        all: bool,
        loc: &'static Location<'static>,
    ) -> usize {
        let me = self.running;
        let waiters =
            self.mask(|t| matches!(t.status, Status::Blocked { object: o, .. } if o == object));
        let woken = if all || waiters == 0 {
            waiters
        } else {
            // Which waiter the kernel picks is not ours to assume.
            let mut rest = waiters;
            for _ in 0..self.choose_value(waiters.count_ones() as usize) {
                rest &= rest - 1;
            }
            bit(lowest(rest))
        };
        for thread in 0..MAX_THREADS {
            if woken & bit(thread) != 0 {
                self.threads[thread].status = Status::Ready;
                self.dpor.order_after(me, thread);
            }
        }

        let count = woken.count_ones();
        self.record(TraceEvent {
            thread: me,
            event: Event::Wake,
            order: Ordering::Relaxed,
            addr,
            old: 0,
            new: u64::from(count),
            stale: None,
            loc,
        });
        count as usize
    }
}

const IDLE: u32 = 0;
const PARKED: u32 = 1;
const GO: u32 = 2;

/// Turn checks before a thread waiting for its turn sleeps in the kernel.
const PARK_SPINS: u32 = if cfg!(miri) { 0 } else { 200 };

struct Engine<'a> {
    state: ExploreCell<State<'a>>,
    /// One word per thread; `GO` hands that thread the turn.
    turns: [AtomicU32; MAX_THREADS],
}

impl<'a> Engine<'a> {
    fn grant(&self, thread: usize) {
        if self.turns[thread].swap(GO, Ordering::AcqRel) == PARKED {
            let _ = raw_wake_one(&self.turns[thread]);
        }
    }

    /// Returns once `thread` has the turn.
    fn park(&self, thread: usize) {
        let turn = &self.turns[thread];
        let mut spins = 0;
        while turn.load(Ordering::Acquire) != GO {
            if spins < PARK_SPINS {
                spins += 1;
                core::hint::spin_loop();
            } else if turn
                .compare_exchange(IDLE, PARKED, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                while turn.load(Ordering::Acquire) == PARKED {
                    let _ = raw_wait_on_u32(turn, PARKED, None);
                }
            }
        }
        turn.store(IDLE, Ordering::Release);
    }

    /// Schedule point: hands the turn to the thread that makes the next step and returns
    /// when `me` has it again. Returns at once if `me` is that thread or has finished.
    fn switch(&self, mut state: ExploreRef<'_, State<'a>>, me: usize) {
        let Some(next) = state.pick() else {
            return;
        };
        if next == me {
            return;
        }
        state.running = next;
        let finished = state.threads[me].status == Status::Finished;
        drop(state);
        self.grant(next);
        if !finished {
            self.park(me);
        }
    }

    /// Gives the first turn of an execution.
    fn start(&self) {
        let mut state = self.state.enter();
        state.ran = true;
        if let Some(first) = state.pick() {
            state.running = first;
            drop(state);
            self.grant(first);
        }
    }

    fn thread_main(&self, me: usize, body: &mut Body<'_>) {
        self.park(me);
        let result = body();
        let mut state = self.state.enter();
        state.threads[me].status = Status::Finished;
        if let Err(message) = result
            && state.error.is_none()
        {
            state.error = Some((message, me));
        }
        self.switch(state, me);
    }
}

impl ExploreHandler for Engine<'_> {
    fn begin(&self, access: Access) {
        let mut state = self.state.enter();
        let me = state.running;
        let object = state.object(access.addr);
        let thread = &mut state.threads[me];
        thread.pending = Pending::Access {
            object,
            write: access.op != Op::Load,
            sc: matches!(access.order, Ordering::SeqCst)
                || matches!(access.failure, Ordering::SeqCst),
        };
        thread.access = Some((access, object));
        self.switch(state, me);
    }

    fn load(&self, current: Word) -> Word {
        self.state.enter().finish_load(current)
    }

    fn store(&self, old: Word, new: Word) {
        self.state.enter().finish_store(old, new);
    }

    fn fence(&self, order: Ordering, loc: &'static Location<'static>) {
        let mut state = self.state.enter();
        if !state.weak() {
            return;
        }
        let me = state.running;
        if matches!(order, Ordering::SeqCst) {
            // Only a `SeqCst` fence is visible to other threads.
            state.threads[me].pending = Pending::Fence;
            self.switch(state, me);
            state = self.state.enter();
        } else {
            state.count_step();
        }
        state.memory.fence(me, order);
        state.record(TraceEvent {
            thread: me,
            event: Event::Fence,
            order,
            addr: 0,
            old: 0,
            new: 0,
            stale: None,
            loc,
        });
    }

    fn spin(&self, loc: &'static Location<'static>) {
        let mut state = self.state.enter();
        let me = state.running;
        state.threads[me].pending = Pending::Spin;
        self.switch(state, me);

        let mut state = self.state.enter();
        let others = state.mask(|t| t.status == Status::Ready) & !bit(me);
        state.threads[me].held_by = others;
        state.memory.spin(me);
        state.record_plain(Event::SpinLoop, 0, loc);
    }

    fn wait(
        &self,
        word: &AtomicU32,
        expected: u32,
        timeout_ns: Option<u64>,
        loc: &'static Location<'static>,
    ) -> Result<(), OsError> {
        let addr = ptr::from_ref(word).addr();
        let mut state = self.state.enter();
        let me = state.running;
        let object = state.object(addr);
        state.threads[me].pending = Pending::Wait { object };
        self.switch(state, me);

        let mut state = self.state.enter();
        let value = word.load(Ordering::SeqCst);
        if let Some(result) = state.wait_check(object, addr, value, expected, timeout_ns, loc) {
            return result;
        }
        self.switch(state, me);

        self.state.enter().wait_return(addr, loc)
    }

    fn wake(&self, addr: usize, all: bool, loc: &'static Location<'static>) -> usize {
        let mut state = self.state.enter();
        let me = state.running;
        let object = state.object(addr);
        state.threads[me].pending = Pending::Wake { object };
        self.switch(state, me);

        self.state.enter().wake(object, addr, all, loc)
    }
}

struct Run<'e, 'a, 'p> {
    engine: &'e Engine<'a>,
    pool: &'e mut Pool<'p>,
}

impl Runner for Run<'_, '_, '_> {
    fn run(&mut self, bodies: &mut [&mut Body<'_>]) -> Result<(), &'static str> {
        let engine = self.engine;
        {
            let state = engine.state.enter();
            if state.ran {
                state.abort("Execution::run was called twice");
            }
            if bodies.len() != self.pool.workers() {
                state.abort("Execution::run needs one body per configured thread");
            }
        }

        let mut cells: [Option<ExploreCell<&mut Body<'_>>>; MAX_THREADS] = array::from_fn(|_| None);
        for (cell, body) in cells.iter_mut().zip(bodies.iter_mut()) {
            *cell = Some(ExploreCell::new(&mut **body));
        }

        engine.start();
        with_handler(engine, || {
            self.pool.run(&|thread| {
                if let Some(cell) = &cells[thread] {
                    engine.thread_main(thread, &mut **cell.enter());
                }
            });
        });

        let error = engine.state.enter().error;
        error.map_or(Ok(()), |(message, _)| Err(message))
    }
}

/// Explores `scenario` as `config` says.
///
/// The scenario is called once per execution. It sets up its shared state (in the arena it is
/// given, which is reset for each execution), calls [`Execution::run`] once, and checks the
/// result. It must be deterministic apart from the order in which its threads run.
///
/// The explorer's own state is allocated from `arena`, and a returned [`Failure`] points
/// into it.
#[allow(clippy::result_large_err)]
pub fn explore<'a, F>(
    arena: &mut Arena<'a>,
    config: &Config<'_>,
    mut scenario: F,
) -> Result<Summary, Failure<'a>>
where
    F: FnMut(&mut Arena<'_>, &mut Execution<'_>) -> Result<(), &'static str>,
{
    let setup = |message| Failure {
        scenario: config.name,
        strategy: config.strategy.name(),
        model: config.model,
        kind: FailureKind::Setup(message),
        execution: 0,
        threads: &[],
        trace: &[],
        replay: &[],
    };

    let workers = config.threads.len();
    if workers == 0 || workers > MAX_THREADS {
        return Err(setup("a scenario needs between 1 and 8 threads"));
    }
    if config.max_steps == 0 || config.max_steps > MAX_STEPS {
        return Err(setup("max_steps must be between 1 and 30000"));
    }
    let state = State::new(arena, config)
        .map_err(|_| setup("the arena is too small for the explorer's state"))?;
    let engine = Engine {
        state: ExploreCell::new(state),
        turns: [const { AtomicU32::new(IDLE) }; MAX_THREADS],
    };

    let mut stacks = InlineVec::<ThreadStack, MAX_THREADS>::new();
    let page = carbyne_sys::os::mem::page_size();
    for _ in 0..workers {
        let stack = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page)
            .map_err(|_| setup("could not map a thread stack"))?;
        if stacks.try_push(stack).is_err() {
            return Err(setup("could not map a thread stack"));
        }
    }

    let started = carbyne_sys::monotonic_nanos().unwrap_or(0);
    let outcome = with_pool(stacks.as_mut_slice(), |pool| {
        loop {
            engine.state.enter().begin_execution();
            let verdict = {
                let mut scope = arena.checkpoint();
                let mut run = Run {
                    engine: &engine,
                    pool: &mut *pool,
                };
                scenario(&mut scope, &mut Execution { runner: &mut run })
            };

            let mut state = engine.state.enter();
            if !state.ran && verdict.is_ok() {
                state.abort("the scenario returned without calling Execution::run");
            }
            if let Some(kind) = state.end_execution(verdict) {
                break Err(kind);
            }
            if !state.advance() {
                break Ok(matches!(
                    state.strategy,
                    Strategy::Dpor | Strategy::Dfs { .. }
                ));
            }
            if config
                .max_executions
                .is_some_and(|max| state.executions >= max)
            {
                break Ok(false);
            }
        }
    });
    let elapsed_ns = carbyne_sys::monotonic_nanos()
        .unwrap_or(started)
        .saturating_sub(started);

    let state = engine.state.into_inner();
    match outcome {
        Err(_) => Err(setup("could not start the worker threads")),
        Ok(Err(kind)) => Err(state.into_failure(kind)),
        Ok(Ok(exhausted)) => Ok(Summary {
            executions: state.executions,
            exhausted,
            longest: state.longest,
            stale_reads: state.stale_reads,
            elapsed_ns,
        }),
    }
}

/// Parses the comma-separated choices of a `CARBYNE_EXPLORE_REPLAY` string into `out`.
#[must_use]
pub fn parse_replay<'o>(text: &[u8], out: &'o mut [u8]) -> Option<&'o [u8]> {
    let mut len = 0;
    for part in text.split(|&b| b == b',') {
        let digits = part.trim_ascii();
        if digits.is_empty() {
            continue;
        }
        let mut value = 0u8;
        for &digit in digits {
            if !digit.is_ascii_digit() {
                return None;
            }
            value = value.checked_mul(10)?.checked_add(digit - b'0')?;
        }
        *out.get_mut(len)? = value;
        len += 1;
    }
    out.get(..len)
}
