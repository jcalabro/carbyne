use core::mem::MaybeUninit;

use carbyne_alloc::Arena;

use crate::{DisjointError, SlotKey, SlotMap};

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

    fn set(&mut self, key: SlotKey, value: u8) {
        let at = self.find(key).unwrap();
        self.0[at] = Some((key, value));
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

    fn remove(&mut self, key: SlotKey) -> Option<u8> {
        let at = self.find(key)?;
        self.0[at].take().map(|(_, value)| value)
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
    // One key Kani picks up front. Handing it out twice would bring a stale key back to
    // life, and since it can be any key, this covers them all.
    watched: Option<SlotKey>,
    watched_issued: bool,
}

impl Model<'_> {
    fn issued(&mut self, key: SlotKey, value: u8) {
        assert!(self.live.find(key).is_none());
        if Some(key) == self.watched {
            assert!(!self.watched_issued);
            self.watched_issued = true;
        }
        self.live.add(key, value);
    }

    fn insert(&mut self) {
        let value: u8 = kani::any();
        let had_room = self.live.count() < self.cap;
        let inserted = self.map.try_insert(value).ok();
        assert!(inserted.is_some() == had_room);
        if let Some(key) = inserted {
            self.issued(key, value);
        }
    }

    /// Removes any key at all: live, stale, or never issued.
    fn remove_any(&mut self) {
        if let Some(key) = SlotKey::from_u64(kani::any()) {
            let expect = self.live.remove(key);
            assert!(self.map.remove(key) == expect);
        }
    }

    /// Any state up to two inserts and a remove can reach: fresh slots, reused slots, or
    /// both.
    fn churn(&mut self) {
        if kani::any() {
            self.insert();
        }
        if kani::any() {
            self.insert();
        }
        self.remove_any();
    }

    /// A key resolves exactly when it was handed out and not yet removed. The probe is any
    /// 64-bit value, so this covers stale keys and keys that were never issued.
    fn check(&self) {
        assert!(self.map.len() as usize == self.live.count());
        assert!(self.map.capacity() as usize == self.cap);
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
        watched: SlotKey::from_u64(kani::any()),
        watched_issued: false,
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
        }
        // Removing a key that is not live changes nothing, so `STEPS` steps also cover
        // every shorter run.
        m.check();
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

fn any_keys() -> [SlotKey; 2] {
    let raw: [u64; 2] = kani::any();
    let (Some(a), Some(b)) = (SlotKey::from_u64(raw[0]), SlotKey::from_u64(raw[1])) else {
        kani::assume(false);
        unreachable!();
    };
    [a, b]
}

/// From any state `churn` reaches, each batch insert is all-or-nothing, hands out fresh
/// keys, and stores the value built for each key. Iteration then yields exactly the live
/// entries.
#[kani::proof]
#[kani::unwind(4)]
fn slot_map_batch_insert() {
    with_map(|mut m| {
        m.churn();
        let room = m.cap - m.live.count();
        let count: usize = kani::any();
        kani::assume(count <= CAP);
        let values: [u8; CAP] = kani::any();
        let mut keys = [None; CAP];

        let inserted = if kani::any() {
            let mut out = [MaybeUninit::uninit(); CAP];
            let result = m.map.insert_batch_keyed_with(&mut out[..count], |i, key| {
                keys[i] = Some(key);
                values[i]
            });
            match result {
                Ok(handed) => {
                    for i in 0..count {
                        assert!(keys[i] == Some(handed[i]));
                    }
                    true
                }
                Err(_) => false,
            }
        } else {
            m.map
                .insert_count_with(count, |i, raw| {
                    keys[i] = SlotKey::from_u64(raw);
                    values[i]
                })
                .is_ok()
        };

        assert!(inserted == (count <= room));
        if inserted {
            for i in 0..count {
                m.issued(keys[i].unwrap(), values[i]);
            }
        }
        m.check();

        let mut seen = 0;
        for (key, value) in &m.map {
            assert!(m.live.value(key) == Some(*value));
            seen += 1;
        }
        assert!(seen == m.live.count());
    });
}

/// From any state `churn` reaches, each batch remove of any two keys, equal or not, removes
/// exactly the live ones and hands back their values.
#[kani::proof]
#[kani::unwind(4)]
fn slot_map_batch_remove() {
    with_map(|mut m| {
        m.churn();
        let keys = any_keys();
        let limit: u8 = kani::any();
        let mut handed = [None; 2];
        let mut expect = [None; 2];

        let removed = match kani::any::<u8>() {
            0 => {
                expect = keys.map(|key| m.live.remove(key));
                let removed = m.map.remove_batch(&keys);
                handed = expect;
                removed
            }
            1 => {
                for i in 0..2 {
                    if m.live.value(keys[i]).is_some_and(|value| value < limit) {
                        expect[i] = m.live.remove(keys[i]);
                    }
                }
                m.map.remove_batch_if(
                    &keys,
                    |value| *value < limit,
                    |i, key, value| {
                        assert!(key == keys[i]);
                        handed[i] = Some(value);
                    },
                )
            }
            _ => {
                expect = keys.map(|key| m.live.remove(key));
                let raw = keys.map(SlotKey::to_u64);
                let mut next = 0;
                let removed = m.map.remove_by_raw_with(
                    &raw,
                    |raw| *raw,
                    |value| {
                        // Values arrive in key order, skipping keys that were not live.
                        while expect[next].is_none() {
                            next += 1;
                        }
                        handed[next] = Some(value);
                        next += 1;
                    },
                );
                removed
            }
        };

        assert!(handed == expect);
        assert!(removed == usize::from(expect[0].is_some()) + usize::from(expect[1].is_some()));
        m.check();
    });
}

/// From any state `churn` reaches, the mutable lookups reach the right values, and a
/// disjoint lookup refuses stale and duplicate keys.
#[kani::proof]
#[kani::unwind(4)]
fn slot_map_mut_lookups() {
    with_map(|mut m| {
        m.churn();
        let keys = any_keys();
        let fresh: [u8; 2] = kani::any();

        if kani::any() {
            let slot = m.map.get_mut(keys[0]);
            assert!(slot.is_some() == m.live.value(keys[0]).is_some());
            if let Some(slot) = slot {
                *slot = fresh[0];
                m.live.set(keys[0], fresh[0]);
            }
        } else {
            let all_live = m.live.find(keys[0]).is_some() && m.live.find(keys[1]).is_some();
            match m.map.get_disjoint_mut(keys) {
                Ok([a, b]) => {
                    assert!(all_live && keys[0] != keys[1]);
                    *a = fresh[0];
                    *b = fresh[1];
                    m.live.set(keys[0], fresh[0]);
                    m.live.set(keys[1], fresh[1]);
                }
                Err(DisjointError::InvalidKey) => assert!(!all_live),
                Err(DisjointError::DuplicateKey) => assert!(all_live && keys[0] == keys[1]),
            }
        }
        m.check();
    });
}
