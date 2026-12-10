//! Dynamic partial-order reduction (Flanagan and Godefroid, POPL 2005).
//!
//! Two steps are dependent when swapping them could change the result. Before each scheduling
//! choice, every thread's next step is compared with the latest earlier step it depends on;
//! if the two are unordered, the thread is scheduled for a try at the point just before that
//! earlier step.

use super::MAX_THREADS;
use super::clock::Clock;
use super::path::NO_ENTRY;

/// What a thread does when it next runs, as far as other threads can tell.
#[derive(Debug, Clone, Copy)]
pub(super) enum Pending {
    /// Thread start, or return from a blocked wait.
    Local,
    /// `sc` only matters under the weak memory model, where `SeqCst` accesses also interact
    /// with `SeqCst` fences and with each other's view of the location.
    Access {
        object: u32,
        write: bool,
        sc: bool,
    },
    /// `fence(SeqCst)` under the weak memory model.
    Fence,
    /// `spin_loop`. It holds the thread back until the other runnable threads have made a
    /// step, so it does not commute with any step of another thread.
    Spin,
    /// Value check and enqueue of a futex wait.
    Wait {
        object: u32,
    },
    Wake {
        object: u32,
    },
}

/// A step that already ran.
#[derive(Debug, Clone, Copy)]
struct Step {
    /// Position in the execution, from one. Zero means no such step yet.
    seq: u32,
    /// Branch at which the step's thread was chosen, or `NO_ENTRY` if it was the only choice.
    entry: u32,
    thread: usize,
    /// Everything that happens before the step, including itself.
    clock: Clock,
}

const NEVER: Step = Step {
    seq: 0,
    entry: NO_ENTRY,
    thread: 0,
    clock: Clock::ZERO,
};

/// Latest steps on one address, by kind.
#[derive(Debug, Clone, Copy)]
pub(super) struct Object {
    write: Step,
    reads: [Step; MAX_THREADS],
    sc_reads: [Step; MAX_THREADS],
    wake: Step,
    waits: [Step; MAX_THREADS],
}

impl Object {
    pub(super) const NEW: Self = Self {
        write: NEVER,
        reads: [NEVER; MAX_THREADS],
        sc_reads: [NEVER; MAX_THREADS],
        wake: NEVER,
        waits: [NEVER; MAX_THREADS],
    };
}

#[derive(Debug)]
pub(super) struct Dpor<'a> {
    objects: &'a mut [Object],
    clocks: [Clock; MAX_THREADS],
    sc_fence: Step,
    sc_access: [Step; MAX_THREADS],
    /// Latest step of each thread that other threads can observe.
    latest: [Step; MAX_THREADS],
    spins: [Step; MAX_THREADS],
    seq: u32,
    weak: bool,
}

impl<'a> Dpor<'a> {
    pub(super) const fn new(objects: &'a mut [Object], weak: bool) -> Self {
        Self {
            objects,
            clocks: [Clock::ZERO; MAX_THREADS],
            sc_fence: NEVER,
            sc_access: [NEVER; MAX_THREADS],
            latest: [NEVER; MAX_THREADS],
            spins: [NEVER; MAX_THREADS],
            seq: 0,
            weak,
        }
    }

    pub(super) const fn reset(&mut self) {
        self.clocks = [Clock::ZERO; MAX_THREADS];
        self.sc_fence = NEVER;
        self.sc_access = [NEVER; MAX_THREADS];
        self.latest = [NEVER; MAX_THREADS];
        self.spins = [NEVER; MAX_THREADS];
        self.seq = 0;
    }

    pub(super) const fn add_object(&mut self, object: u32) {
        self.objects[object as usize] = Object::NEW;
    }

    /// Calls `f` with the latest earlier steps that `op` depends on.
    fn dependencies(&self, op: Pending, mut f: impl FnMut(&Step)) {
        if !matches!(op, Pending::Local) {
            self.spins.iter().for_each(&mut f);
        }
        match op {
            Pending::Local => {}
            Pending::Spin => self.latest.iter().for_each(&mut f),
            Pending::Access { object, write, sc } => {
                let object = &self.objects[object as usize];
                f(&object.write);
                if write {
                    object.reads.iter().for_each(&mut f);
                }
                if sc && self.weak {
                    if !write {
                        object.sc_reads.iter().for_each(&mut f);
                    }
                    f(&self.sc_fence);
                }
            }
            Pending::Fence => {
                f(&self.sc_fence);
                self.sc_access.iter().for_each(&mut f);
            }
            Pending::Wait { object } => {
                let object = &self.objects[object as usize];
                f(&object.write);
                f(&object.wake);
            }
            Pending::Wake { object } => {
                let object = &self.objects[object as usize];
                f(&object.wake);
                object.waits.iter().for_each(&mut f);
            }
        }
    }

    /// The branch to revisit so that `thread` can run `op` ahead of the latest step it races
    /// with, if there is such a step and it was a real choice.
    pub(super) fn race(&self, thread: usize, op: Pending) -> Option<u32> {
        let seen = &self.clocks[thread];
        let mut latest = NEVER;
        self.dependencies(op, |step| {
            let unordered = step.clock.get(step.thread) > seen.get(step.thread);
            if step.thread != thread && unordered && step.seq > latest.seq {
                latest = *step;
            }
        });
        (latest.entry != NO_ENTRY).then_some(latest.entry)
    }

    /// Records that `thread`, chosen at branch `entry`, ran `op`.
    pub(super) fn execute(&mut self, thread: usize, op: Pending, entry: u32) {
        let mut clock = self.clocks[thread];
        self.dependencies(op, |step| clock.join(&step.clock));
        let _ = clock.tick(thread);
        self.clocks[thread] = clock;
        self.seq += 1;
        let step = Step {
            seq: self.seq,
            entry,
            thread,
            clock,
        };

        if !matches!(op, Pending::Local) {
            self.latest[thread] = step;
        }
        match op {
            Pending::Local => {}
            Pending::Spin => self.spins[thread] = step,
            Pending::Access { object, write, sc } => {
                let object = &mut self.objects[object as usize];
                if write {
                    object.write = step;
                } else {
                    object.reads[thread] = step;
                    if sc {
                        object.sc_reads[thread] = step;
                    }
                }
                if sc && self.weak {
                    self.sc_access[thread] = step;
                }
            }
            Pending::Fence => self.sc_fence = step,
            Pending::Wait { object } => {
                let object = &mut self.objects[object as usize];
                object.reads[thread] = step;
                object.waits[thread] = step;
            }
            Pending::Wake { object } => self.objects[object as usize].wake = step,
        }
    }

    /// Orders everything `later` does from now on after what `earlier` has done so far:
    /// `earlier` just woke `later`, or made the step a spinning `later` was held for.
    pub(super) fn order_after(&mut self, earlier: usize, later: usize) {
        let clock = self.clocks[earlier];
        self.clocks[later].join(&clock);
    }

    /// A timeout fires only once no other thread can run, so it comes after all they did.
    pub(super) fn timed_out(&mut self, thread: usize) {
        let mut clock = self.clocks[thread];
        for other in &self.clocks {
            clock.join(other);
        }
        self.clocks[thread] = clock;
    }
}
