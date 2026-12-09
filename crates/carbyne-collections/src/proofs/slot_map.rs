use core::mem::MaybeUninit;

use carbyne_alloc::Arena;

use crate::{SlotKey, SlotMap};

const CAP: usize = 2;
const STEPS: usize = 4;

/// The reference: the keys handed out and not yet removed, with their values.
struct Live([Option<(SlotKey, u8)>; CAP]);

impl Live {
    fn count(&self) -> usize {
        let mut count = 0;
        for i in 0..CAP {
            count += usize::from(self.0[i].is_some());
        }
        count
    }

    fn add(&mut self, key: SlotKey, value: u8) {
        for i in 0..CAP {
            if self.0[i].is_none() {
                self.0[i] = Some((key, value));
                return;
            }
        }
        unreachable!();
    }

    fn value(&self, key: SlotKey) -> Option<u8> {
        self.find(key)
            .and_then(|i| self.0[i])
            .map(|(_, value)| value)
    }

    fn find(&self, key: SlotKey) -> Option<usize> {
        let mut found = None;
        for i in 0..CAP {
            if let Some((live, _)) = self.0[i]
                && live == key
            {
                found = Some(i);
            }
        }
        found
    }
}

/// A map of any capacity up to `CAP` next to its reference.
struct Model<'a> {
    map: SlotMap<'a, u8>,
    live: Live,
    cap: usize,
}

impl Model<'_> {
    fn insert(&mut self) {
        let value: u8 = kani::any();
        let had_room = self.live.count() < self.cap;
        let inserted = self.map.try_insert(value).ok();
        assert!(inserted.is_some() == had_room);
        if let Some(key) = inserted {
            assert!(self.live.find(key).is_none());
            self.live.add(key, value);
        }
    }

    /// Removes any key at all: live, stale, or never issued.
    fn remove_any(&mut self) {
        if let Some(key) = SlotKey::from_u64(kani::any()) {
            let at = self.live.find(key);
            assert!(self.map.remove(key) == self.live.value(key));
            if let Some(i) = at {
                self.live.0[i] = None;
            }
        }
    }

    /// A key resolves exactly when it was handed out and not yet removed. The probe is any
    /// 64-bit value, so this covers stale keys and keys that were never issued.
    fn check(&self) {
        assert!(self.map.len() as usize == self.live.count());
        assert!(self.map.remaining() as usize == self.cap - self.live.count());
        if let Some(probe) = SlotKey::from_u64(kani::any()) {
            let expect = self.live.value(probe);
            assert!(self.map.get(probe).copied() == expect);
            assert!(self.map.contains_key(probe) == expect.is_some());
        }
    }
}

fn with_map(body: impl FnOnce(Model<'_>)) {
    let mut words = [MaybeUninit::<u64>::uninit(); 2 * CAP];
    let mut arena = Arena::for_kani(&mut words);
    let cap: usize = kani::any();
    kani::assume(cap <= CAP);
    let map = SlotMap::new_in(&mut arena, cap as u32).unwrap();
    body(Model {
        map,
        live: Live([None; CAP]),
        cap,
    });
}

/// Any `STEPS` inserts and removes.
#[kani::proof]
#[kani::unwind(5)]
fn slot_map_insert_remove() {
    with_map(|mut m| {
        for _ in 0..STEPS {
            if kani::any() {
                m.insert();
            } else {
                m.remove_any();
            }
            m.check();
        }
    });
}

/// `clear` makes every earlier key stale and leaves the map usable.
#[kani::proof]
#[kani::unwind(4)]
fn slot_map_clear() {
    with_map(|mut m| {
        m.insert();
        m.insert();
        m.remove_any();

        m.map.clear();
        m.live.0 = [None; CAP];
        m.check();

        m.insert();
        m.check();
    });
}

/// A slot whose generation would wrap is retired by every removal path: its index is never
/// handed out again, so the first key ever issued for it cannot come back to life.
#[kani::proof]
#[kani::unwind(4)]
fn slot_map_retires_wrapped_slot() {
    with_map(|mut m| {
        let Ok(first) = m.map.try_insert(kani::any()) else {
            return;
        };
        let last = m.map.age_for_kani(first).unwrap();

        match kani::any::<u8>() {
            0 => assert!(m.map.remove(last).is_some()),
            1 => assert!(m.map.remove_batch(&[last]) == 1),
            2 => assert!(m.map.remove_batch_if(&[last], |_| true, |_, _, _| {}) == 1),
            3 => assert!(
                m.map
                    .remove_by_raw_with(&[last.to_u64()], |raw| *raw, |_| {})
                    == 1
            ),
            _ => m.map.clear(),
        }
        assert!(m.map.is_empty());
        assert!(m.map.remaining() as usize == m.cap - 1);

        for _ in 0..CAP {
            if let Ok(key) = m.map.try_insert(kani::any()) {
                assert!(key.index() != first.index());
            }
            assert!(!m.map.contains_key(first) && !m.map.contains_key(last));
        }
    });
}
