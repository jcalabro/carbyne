//! Kani harnesses. Run with `just kani carbyne-alloc`.

use core::mem::MaybeUninit;

use crate::{Arena, Lease, Pool};

const CAP: usize = 3;

/// A pool of any capacity up to `CAP`, the leases a harness holds from it, and the value
/// written through each lease.
struct Model<'p> {
    pool: &'p Pool<'p, u64>,
    capacity: usize,
    held: [Option<Lease<'p, u64>>; CAP],
    tags: [u64; CAP],
}

impl Model<'_> {
    fn live(&self) -> usize {
        let mut live = 0;
        for i in 0..CAP {
            live += usize::from(self.held[i].is_some());
        }
        live
    }

    /// Acquires into every empty entry, or into a subset Kani picks.
    fn acquire(&mut self, any_subset: bool) {
        for i in 0..CAP {
            if self.held[i].is_none() && (!any_subset || kani::any()) {
                let had_room = self.live() < self.capacity;
                self.tags[i] = kani::any();
                self.held[i] = self.pool.acquire_one(self.tags[i]);
                assert!(self.held[i].is_some() == had_room);
            }
        }
    }

    /// Drops a subset Kani picks, which puts those slots on the free stack.
    fn drop_any(&mut self) {
        for i in 0..CAP {
            if kani::any() {
                self.held[i] = None;
            }
        }
    }

    /// Every live slot still holds the value written to it, so no two leases share a slot.
    /// Kani checks on its own that each access is in bounds and aligned.
    fn check(&self) {
        let live = self.live();
        assert!(self.pool.in_use() == live);
        assert!(self.pool.available() == self.capacity - live);

        self.check_values();
    }

    fn check_values(&self) {
        for i in 0..CAP {
            if let Some(lease) = &self.held[i] {
                assert!(**lease == self.tags[i]);
            }
        }
    }
}

/// Runs `body` on a fresh pool of any capacity up to `CAP`.
fn with_pool(body: impl FnOnce(Model<'_>)) {
    let mut words = [MaybeUninit::<u64>::uninit(); 2 * CAP];
    let mut arena = Arena::for_kani(&mut words);

    let capacity: usize = kani::any();
    kani::assume(capacity <= CAP);
    let pool = arena.carve_pool::<u64>(capacity as u32).unwrap();
    body(Model {
        pool: &pool,
        capacity,
        held: [const { None }; CAP],
        tags: [0; CAP],
    });
}

/// Acquire any subset and drop any subset, twice, so the second round reuses slots.
#[kani::proof]
#[kani::unwind(4)]
fn pool_single_acquire_release() {
    with_pool(|mut m| {
        m.acquire(true);
        m.drop_any();
        m.check();
        m.acquire(true);
        m.drop_any();
        m.check();
    });
}

/// After filling the pool and dropping any subset, a batch acquire of two more slots and a batch release.
#[kani::proof]
#[kani::unwind(4)]
fn pool_batch_acquire_release() {
    with_pool(|mut m| {
        m.acquire(false);
        m.drop_any();

        let room = m.capacity - m.live();
        let mut out = [const { None }; 2];
        let got = m.pool.acquire_uninit(&mut out);
        assert!(got == room.min(2));

        let [a, b] = out;
        let tags: [u64; 2] = kani::any();
        let mut batch = [a.map(|l| l.write(tags[0])), b.map(|l| l.write(tags[1]))];
        assert!(batch[0].is_some() == (got >= 1) && batch[1].is_some() == (got == 2));
        assert!(batch[0].as_deref().is_none_or(|v| *v == tags[0]));
        assert!(batch[1].as_deref().is_none_or(|v| *v == tags[1]));
        m.check_values();

        assert!(m.pool.release_batch(&mut batch) == got);
        m.check();
    });
}

/// A batch acquire into entries that already hold leases releases those first.
#[kani::proof]
#[kani::unwind(4)]
fn pool_batch_acquire_replaces() {
    with_pool(|mut m| {
        m.acquire(false);

        let kept = usize::from(m.held[0].is_some());
        let batch = (CAP - 1).min(m.capacity - kept);
        let tag: u64 = kani::any();
        assert!(m.pool.acquire_copied(&mut m.held[1..], tag) == batch);
        m.tags[1] = tag;
        m.tags[2] = tag;
        m.check();
    });
}
