use core::hash::{BuildHasher, Hash, Hasher};
use core::mem::MaybeUninit;

use crate::FixedTable;

const CAP: usize = 2;
const KEYS: usize = 2;

/// A hash function Kani picks: one arbitrary 64-bit hash per key. Proving against it covers
/// every collision of home bucket and tag, and skips the multiply in the real hasher.
#[derive(Clone, Copy)]
struct AnyHash([u64; KEYS]);

struct AnyHasher {
    table: [u64; KEYS],
    hash: u64,
}

impl BuildHasher for AnyHash {
    type Hasher = AnyHasher;

    fn build_hasher(&self) -> AnyHasher {
        AnyHasher {
            table: self.0,
            hash: 0,
        }
    }
}

impl Hasher for AnyHasher {
    fn finish(&self) -> u64 {
        self.hash
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!();
    }

    fn write_u8(&mut self, key: u8) {
        self.hash = self.table[usize::from(key)];
    }
}

/// Stands in for `rehash_in_place`, whose loops Kani cannot get through. No harness can
/// reach it: it runs once 14 of the 16 buckets have been used. The stub fails the proof if
/// that ever stops being true.
impl<K: Eq + Hash, V, S: BuildHasher> FixedTable<'_, K, V, S> {
    #[allow(dead_code, reason = "only referenced by `kani::stub`")]
    fn no_rehash(&mut self) {
        unreachable!();
    }
}

fn any_key() -> u8 {
    let key: u8 = kani::any();
    kani::assume(usize::from(key) < KEYS);
    key
}

/// The table next to the reference: a plain array indexed by key.
struct Model<'a> {
    table: FixedTable<'a, u8, u8, AnyHash>,
    map: [Option<u8>; KEYS],
    len: usize,
    cap: usize,
}

impl Model<'_> {
    fn insert(&mut self, key: u8) {
        let value: u8 = kani::any();
        let entry = &mut self.map[usize::from(key)];
        match self.table.try_insert(key, value) {
            Ok(old) => {
                assert!(old == *entry);
                self.len += usize::from(old.is_none());
                *entry = Some(value);
            }
            Err(_) => assert!(entry.is_none() && self.len == self.cap),
        }
    }

    fn remove(&mut self, key: u8) {
        let entry = &mut self.map[usize::from(key)];
        assert!(self.table.remove(&key) == *entry);
        self.len -= usize::from(entry.is_some());
        *entry = None;
    }

    fn check(&self) {
        assert!(self.table.len() == self.len && self.len <= self.cap);
        assert!(self.table.capacity() == self.cap && self.table.remaining() == self.cap - self.len);
        assert!(self.table.is_empty() == (self.len == 0));
        assert!(self.table.is_full() == (self.len == self.cap));
        // One lookup only: each one costs the solver several seconds.
        let probe = any_key();
        let found = self
            .table
            .get_key_value(&probe)
            .map(|(key, value)| (*key, *value));
        assert!(found == self.map[usize::from(probe)].map(|value| (probe, value)));
    }
}

fn with_table(body: impl FnOnce(Model<'_>)) {
    let mut ctrl = [0; 32];
    let mut slots = [MaybeUninit::uninit(); 16];
    let cap: usize = kani::any();
    kani::assume(cap <= CAP);
    let hasher = AnyHash(kani::any());
    body(Model {
        table: FixedTable::for_kani(&mut ctrl, &mut slots, cap, hasher),
        map: [None; KEYS],
        len: 0,
        cap,
    });
}

/// Two inserts of any keys, so the second may replace, collide, or find the table full.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(FixedTable::rehash_in_place, FixedTable::no_rehash)]
fn fixed_table_insert_insert() {
    with_table(|mut m| {
        m.insert(any_key());
        m.insert(any_key());
        m.check();
    });
}

/// An insert then a remove of any key, present or not.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(FixedTable::rehash_in_place, FixedTable::no_rehash)]
fn fixed_table_insert_remove() {
    with_table(|mut m| {
        m.insert(any_key());
        m.remove(any_key());
        m.check();
    });
}
