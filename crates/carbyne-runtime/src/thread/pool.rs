//! Fixed set of threads that run one borrowed job at a time. Exploration-only: it lets the
//! concurrency explorer reuse its OS threads across executions.

use core::cell::UnsafeCell;
use core::fmt;
use core::mem;
use core::sync::atomic::{AtomicU32, Ordering};

use carbyne_sys::os::wait::{raw_wait_on_u32, raw_wake_all, raw_wake_one};

use super::{ThreadConfig, ThreadError, ThreadStack, scope};

type Job<'a> = dyn Fn(usize) + Sync + 'a;

static NO_JOB: fn(usize) = |_| {};

/// `round` value that tells the workers to exit. Real rounds are even.
const EXIT: u32 = 1;

// Uses `core` atomics and the raw wait calls on purpose: a concurrency explorer drives its
// workers through this pool and must not see the pool's own handshake.
struct Shared {
    /// Bumped by two for every [`Pool::run`].
    round: AtomicU32,
    /// Workers that have not finished the current job.
    busy: AtomicU32,
    job: UnsafeCell<*const Job<'static>>,
}

// SAFETY: `job` is written by `Pool::run` before it bumps `round` and read by workers only
// after they observe the new `round`.
#[allow(unsafe_code)]
unsafe impl Sync for Shared {}

#[allow(unsafe_code)]
fn worker(shared: &Shared, index: usize) {
    let mut seen = 0u32;
    loop {
        let mut round = shared.round.load(Ordering::Acquire);
        while round == seen {
            let _ = raw_wait_on_u32(&shared.round, seen, None);
            round = shared.round.load(Ordering::Acquire);
        }
        if round == EXIT {
            return;
        }
        seen = round;

        // SAFETY: The `Acquire` load of the new `round` orders this read after the write in
        // `Pool::run`.
        let job = unsafe { *shared.job.get() };
        // SAFETY: `Pool::run` keeps the job borrowed until `busy` reaches zero, which happens
        // only after this call returns.
        unsafe { (*job)(index) };

        if shared.busy.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = raw_wake_one(&shared.busy);
        }
    }
}

/// Handle to the workers started by [`with_pool`].
pub struct Pool<'p> {
    shared: &'p Shared,
    workers: u32,
}

impl fmt::Debug for Pool<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("workers", &self.workers)
            .finish()
    }
}

impl Pool<'_> {
    #[must_use]
    pub const fn workers(&self) -> usize {
        self.workers as usize
    }

    /// Calls `job(i)` on worker `i`, for every worker, and returns once all calls have returned.
    #[allow(unsafe_code)]
    pub fn run(&mut self, job: &(dyn Fn(usize) + Sync)) {
        if self.workers == 0 {
            return;
        }

        // SAFETY: Only the lifetime changes. Workers use the pointer between the `round` bump
        // below and their `busy` decrement, and this function does not return before `busy`
        // reaches zero.
        #[allow(clippy::transmute_ptr_to_ptr)]
        let erased = unsafe { mem::transmute::<*const Job<'_>, *const Job<'static>>(job) };
        // SAFETY: Workers are idle (the previous `run` saw `busy == 0`), so nothing reads `job`.
        unsafe { *self.shared.job.get() = erased };

        self.shared.busy.store(self.workers, Ordering::Release);
        let round = self.shared.round.load(Ordering::Relaxed).wrapping_add(2);
        self.shared.round.store(round, Ordering::Release);
        let _ = raw_wake_all(&self.shared.round);

        loop {
            let busy = self.shared.busy.load(Ordering::Acquire);
            if busy == 0 {
                return;
            }
            let _ = raw_wait_on_u32(&self.shared.busy, busy, None);
        }
    }
}

/// Starts one worker per stack, runs `body`, then stops and joins the workers.
pub fn with_pool<R>(
    stacks: &mut [ThreadStack],
    body: impl FnOnce(&mut Pool<'_>) -> R,
) -> Result<R, ThreadError> {
    let shared = Shared {
        round: AtomicU32::new(0),
        busy: AtomicU32::new(0),
        job: UnsafeCell::new(&raw const NO_JOB),
    };

    scope(|sc| {
        let mut workers = 0u32;
        let mut spawned = Ok(());
        for (index, stack) in stacks.iter_mut().enumerate() {
            let shared = &shared;
            match sc.spawn(stack, ThreadConfig::new(), move || worker(shared, index)) {
                // The scope joins the thread at its end; the handle would join it right now.
                Ok(handle) => {
                    mem::forget(handle);
                    workers += 1;
                }
                Err((err, _)) => {
                    spawned = Err(err);
                    break;
                }
            }
        }

        let res = spawned.map(|()| {
            body(&mut Pool {
                shared: &shared,
                workers,
            })
        });

        shared.round.store(EXIT, Ordering::Release);
        let _ = raw_wake_all(&shared.round);
        res
    })
}
