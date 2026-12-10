//! Weak-memory model: the store-buffer semantics of "Dynamic Race Detection for C++11"
//! (Lidbury and Donaldson, POPL 2017) with the C++20 adjustments Miri makes to it.
//!
//! Every location keeps all stores of the current execution, newest first. A load may return
//! any store the rules below do not rule out, so it never produces a value the language
//! forbids. Like Miri, it cannot produce every allowed one: a load never sees a store that
//! runs later in the schedule.

use core::sync::atomic::Ordering;

use carbyne_sys::sync::explore::Word;

use super::MAX_THREADS;
use super::clock::Clock;

const NONE: u32 = u32::MAX;

/// `Store::thread` of the value a location held when it was first touched.
const INITIAL: usize = usize::MAX;

#[derive(Debug, Clone, Copy)]
pub(super) struct Store {
    /// Next older store to the same location.
    older: u32,
    thread: usize,
    /// The storing thread's timestamp.
    stamp: u16,
    /// Stored with `SeqCst`, or ordered before a `SeqCst` store to the location.
    seq_cst: bool,
    /// Returned by some `SeqCst` load.
    sc_loaded: bool,
    /// What an acquiring load of this store synchronizes with.
    sync: Clock,
    /// Each thread's timestamp at its first load of this store.
    loads: Clock,
    value: Word,
    /// Trace step that performed the store, zero for the initial value.
    step: u32,
}

impl Store {
    pub(super) const EMPTY: Self = Self {
        older: NONE,
        thread: INITIAL,
        stamp: 0,
        seq_cst: false,
        sc_loaded: false,
        sync: Clock::ZERO,
        loads: Clock::ZERO,
        value: Word {
            bits: 0,
            ptr: core::ptr::null_mut(),
        },
        step: 0,
    };

    /// True if the store, or a load of it, happens before a thread whose clock is `seen`.
    fn ordered_before(&self, seen: &Clock) -> bool {
        self.thread == INITIAL || self.stamp <= seen.get(self.thread) || self.loads.any_within(seen)
    }
}

#[derive(Debug, Clone, Copy)]
struct View {
    /// Happens-before clock.
    clock: Clock,
    /// Clocks of relaxed loads, joined into `clock` by an acquire fence.
    fence_acquire: Clock,
    /// `clock` at the last release fence; what a relaxed store releases.
    fence_release: Clock,
    /// Last `SeqCst` store of each thread, as of this thread's last `SeqCst` fence.
    write_sc: Clock,
    /// The global fence clock, as of this thread's last `SeqCst` load.
    read_sc: Clock,
    /// `clock`'s own entry at the last `spin_loop`.
    spun_at: u16,
}

const FRESH: View = View {
    clock: Clock::ZERO,
    fence_acquire: Clock::ZERO,
    fence_release: Clock::ZERO,
    write_sc: Clock::ZERO,
    read_sc: Clock::ZERO,
    spun_at: 0,
};

/// The store pool is full.
#[derive(Debug, Clone, Copy)]
pub(super) struct Full;

/// A load between [`Memory::begin_load`] and [`Memory::finish_load`].
#[derive(Debug, Clone, Copy)]
pub(super) struct Read {
    head: u32,
    stamp: u16,
    /// Number of stores the load may return.
    pub(super) count: usize,
}

/// Result of a load.
#[derive(Debug, Clone, Copy)]
pub(super) struct Loaded {
    pub(super) value: Word,
    /// Trace step of the store that was read, if it was not the newest one.
    pub(super) stale: Option<u32>,
}

const fn acquires(order: Ordering) -> bool {
    matches!(
        order,
        Ordering::Acquire | Ordering::AcqRel | Ordering::SeqCst
    )
}

const fn releases(order: Ordering) -> bool {
    matches!(
        order,
        Ordering::Release | Ordering::AcqRel | Ordering::SeqCst
    )
}

const fn is_sc(order: Ordering) -> bool {
    matches!(order, Ordering::SeqCst)
}

#[derive(Debug)]
pub(super) struct Memory<'a> {
    stores: &'a mut [Store],
    used: usize,
    /// Newest store of each location.
    newest: &'a mut [u32],
    views: [View; MAX_THREADS],
    /// Joined clocks of all `SeqCst` fences.
    sc_fence: Clock,
    /// Timestamp of each thread's last `SeqCst` store.
    sc_write: Clock,
}

impl<'a> Memory<'a> {
    pub(super) const fn new(stores: &'a mut [Store], newest: &'a mut [u32]) -> Self {
        Self {
            stores,
            used: 0,
            newest,
            views: [FRESH; MAX_THREADS],
            sc_fence: Clock::ZERO,
            sc_write: Clock::ZERO,
        }
    }

    pub(super) const fn reset(&mut self) {
        self.used = 0;
        self.views = [FRESH; MAX_THREADS];
        self.sc_fence = Clock::ZERO;
        self.sc_write = Clock::ZERO;
    }

    pub(super) const fn add_object(&mut self, object: u32) {
        self.newest[object as usize] = NONE;
    }

    fn push(&mut self, object: u32, store: Store) -> Result<u32, Full> {
        let index = u32::try_from(self.used).map_err(|_| Full)?;
        *self.stores.get_mut(self.used).ok_or(Full)? = store;
        self.used += 1;
        self.newest[object as usize] = index;
        Ok(index)
    }

    /// The newest store of `object`. If memory holds something else, the value was written
    /// without the explorer seeing it (first use, or reuse of the address), and it becomes a
    /// fresh initial value.
    fn newest(&mut self, object: u32, in_memory: Word) -> Result<u32, Full> {
        let head = self.newest[object as usize];
        if head != NONE && self.stores[head as usize].value.bits == in_memory.bits {
            return Ok(head);
        }
        self.push(
            object,
            Store {
                value: in_memory,
                ..Store::EMPTY
            },
        )
    }

    /// Calls `f` with each store a load by `thread` may return, newest first, and returns
    /// how many there are.
    fn candidates(&self, thread: usize, head: u32, sc: bool, mut f: impl FnMut(u32)) -> usize {
        let view = &self.views[thread];
        let mut count = 0;
        let mut seen_sc = false;
        let mut at = head;
        while at != NONE {
            let store = &self.stores[at as usize];

            // A `SeqCst` load sees only the newest of the `SeqCst` stores.
            let shadowed = sc && store.seq_cst && seen_sc;
            seen_sc |= sc && store.seq_cst;
            // A thread that spun does not return to a stale value it read before spinning,
            // so a spin loop cannot read the same old store forever.
            let first_load = store.loads.get(thread);
            let outwaited = at != head && first_load != 0 && first_load <= view.spun_at;
            if !shadowed && !outwaited {
                f(at);
                count += 1;
            }

            // Nothing older is visible once this store or a load of it happens before the
            // load (coherence), once a `SeqCst` fence of this thread followed this `SeqCst`
            // store, or, for a `SeqCst` load, once this store preceded such a fence or was
            // returned by another `SeqCst` load.
            let last = store.ordered_before(&view.clock)
                || (store.seq_cst && store.stamp <= view.write_sc.get(store.thread))
                || (sc && (store.stamp <= view.read_sc.get(store.thread) || store.sc_loaded));
            if last {
                break;
            }
            at = store.older;
        }
        count
    }

    /// Records a load of `store` by `thread` at timestamp `stamp`.
    fn observe(&mut self, thread: usize, store: u32, order: Ordering, stamp: u16) {
        let store = &mut self.stores[store as usize];
        if store.loads.get(thread) == 0 {
            store.loads.set(thread, stamp);
        }
        store.sc_loaded |= is_sc(order);

        let view = &mut self.views[thread];
        if acquires(order) {
            view.clock.join(&store.sync);
        } else {
            view.fence_acquire.join(&store.sync);
        }
    }

    /// Starts a read by `thread` and returns its timestamp.
    fn begin_read(&mut self, thread: usize, order: Ordering) -> u16 {
        let view = &mut self.views[thread];
        if is_sc(order) {
            view.read_sc.join(&self.sc_fence);
        }
        view.clock.tick(thread)
    }

    /// Starts a load of `object` and returns how many stores it may return.
    pub(super) fn begin_load(
        &mut self,
        thread: usize,
        object: u32,
        order: Ordering,
        in_memory: Word,
    ) -> Result<Read, Full> {
        let head = self.newest(object, in_memory)?;
        let stamp = self.begin_read(thread, order);
        let count = self.candidates(thread, head, is_sc(order), |_| {});
        Ok(Read { head, stamp, count })
    }

    /// Finishes a load by returning visible store number `wanted`, zero being the newest.
    pub(super) fn finish_load(
        &mut self,
        thread: usize,
        read: Read,
        order: Ordering,
        wanted: usize,
        in_memory: Word,
    ) -> Loaded {
        let mut chosen = read.head;
        let mut index = 0;
        let _ = self.candidates(thread, read.head, is_sc(order), |store| {
            if index == wanted {
                chosen = store;
            }
            index += 1;
        });

        self.observe(thread, chosen, order, read.stamp);
        let store = &self.stores[chosen as usize];
        if chosen == read.head {
            Loaded {
                value: in_memory,
                stale: None,
            }
        } else {
            Loaded {
                value: store.value,
                stale: Some(store.step),
            }
        }
    }

    /// A load that always returns the newest store: a failed compare-exchange, or the value
    /// check of a futex wait.
    pub(super) fn load_newest(
        &mut self,
        thread: usize,
        object: u32,
        order: Ordering,
        in_memory: Word,
    ) -> Result<(), Full> {
        let head = self.newest(object, in_memory)?;
        let stamp = self.begin_read(thread, order);
        self.observe(thread, head, order, stamp);
        Ok(())
    }

    /// Stores `new` over `old`. A read-modify-write (`rmw`) also loads the newest store.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn store(
        &mut self,
        thread: usize,
        object: u32,
        order: Ordering,
        rmw: bool,
        old: Word,
        new: Word,
        step: u32,
    ) -> Result<(), Full> {
        let head = self.newest(object, old)?;
        // A read-modify-write continues the release sequence of the store it replaces.
        let mut sync = Clock::ZERO;
        let stamp = if rmw {
            let stamp = self.begin_read(thread, order);
            self.observe(thread, head, order, stamp);
            sync = self.stores[head as usize].sync;
            stamp
        } else {
            self.views[thread].clock.tick(thread)
        };
        let view = &self.views[thread];
        sync.join(if releases(order) {
            &view.clock
        } else {
            &view.fence_release
        });
        let clock = view.clock;

        let _ = self.push(
            object,
            Store {
                older: head,
                thread,
                stamp,
                seq_cst: is_sc(order),
                sync,
                value: new,
                step,
                ..Store::EMPTY
            },
        )?;

        if is_sc(order) {
            self.sc_write.set(thread, stamp);
            // Stores ordered before a `SeqCst` store count as `SeqCst` for later loads.
            let mut at = head;
            while at != NONE {
                let store = &mut self.stores[at as usize];
                store.seq_cst |= store.ordered_before(&clock);
                at = store.older;
            }
        }
        Ok(())
    }

    pub(super) fn fence(&mut self, thread: usize, order: Ordering) {
        let view = &mut self.views[thread];
        let _ = view.clock.tick(thread);
        if acquires(order) {
            let loaded = view.fence_acquire;
            view.clock.join(&loaded);
        }
        if is_sc(order) {
            // Totally ordered with every other `SeqCst` fence.
            self.sc_fence.join(&view.clock);
            view.clock.join(&self.sc_fence);
            view.write_sc.join(&self.sc_write);
        }
        if releases(order) {
            view.fence_release = view.clock;
        }
    }

    pub(super) const fn spin(&mut self, thread: usize) {
        self.views[thread].spun_at = self.views[thread].clock.get(thread);
    }
}
