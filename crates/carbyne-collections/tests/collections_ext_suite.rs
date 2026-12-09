#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::too_many_lines)]

use core::cell::Cell;
use core::hash::{BuildHasher, Hasher};

use carbyne_alloc::{Align, MemoryMap};
use carbyne_collections::{
    ArenaCollectionsExt, BTreeMap, BTreeSet, BloomFilter, CapError, CountMinSketch, CsrError,
    CsrGraph, DaryHeap, EnumIndex, EnumMap, EnumSet, FixedVec, FullError, HyperLogLog,
    IntrusiveList, LruCache, MaxDaryHeap, OrderedTable, PutOutcome, RadixTree, S3FifoCache,
    SmallBitSet, StringInterner, TopoError, XorFilter,
};
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

/// Pathological constant hasher forcing 100% hash collisions.
#[derive(Debug, Clone, Copy)]
struct ConstBuildHasher(u64);

struct ConstHasher(u64);

impl Hasher for ConstHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, _bytes: &[u8]) {}
}

impl BuildHasher for ConstBuildHasher {
    type Hasher = ConstHasher;

    fn build_hasher(&self) -> ConstHasher {
        ConstHasher(self.0)
    }
}

#[derive(Debug)]
struct DropVal<'a> {
    drops: &'a Cell<usize>,
    v: u32,
}

impl Drop for DropVal<'_> {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Color {
    Red,
    Green,
    Blue,
    Alpha,
}

impl EnumIndex for Color {
    const COUNT: usize = 4;

    fn to_index(self) -> usize {
        match self {
            Self::Red => 0,
            Self::Green => 1,
            Self::Blue => 2,
            Self::Alpha => 3,
        }
    }

    fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::Red),
            1 => Some(Self::Green),
            2 => Some(Self::Blue),
            3 => Some(Self::Alpha),
            _ => None,
        }
    }
}

// =============================================================================
// 1. SmallBitSet + EnumSet + EnumMap
// =============================================================================
fn test_small_bitset_and_enum() -> Result<(), i32> {
    const CONST_SET: SmallBitSet<4> = {
        let mut s = SmallBitSet::<4>::new();
        let _ = s.try_set(0);
        let _ = s.try_set(63);
        let _ = s.try_set(64);
        let _ = s.try_set(255);
        s
    };

    check(CONST_SET.count_ones() == 4, 100)?;
    check(CONST_SET.first_one() == Some(0), 101)?;
    check(CONST_SET.last_one() == Some(255), 102)?;
    check(CONST_SET.first_zero() == Some(1), 103)?;

    check(
        CONST_SET.test(63) && CONST_SET.test(64) && !CONST_SET.test(65),
        104,
    )?;

    check(!CONST_SET.test(256), 105)?;

    let mut s = CONST_SET;
    check(s.try_set(256) == Err(CapError), 106)?;
    check(s.try_clear(63) == Ok(true) && !s.test(63), 107)?;
    check(s.try_toggle(63) == Ok(true) && s.test(63), 108)?;

    let mut ones = [0usize; 4];
    let mut n = 0usize;
    for bit in CONST_SET.iter_ones() {
        ones[n] = bit;
        n += 1;
    }

    check(n == 4 && ones == [0, 63, 64, 255], 109)?;

    let mut a = SmallBitSet::<2>::new();
    let mut b = SmallBitSet::<2>::new();
    let _ = a.try_set(5);
    let _ = a.try_set(70);
    let _ = b.try_set(70);
    let _ = b.try_set(120);
    check(a.union(b).count_ones() == 3, 110)?;

    check(
        a.intersection(b).count_ones() == 1 && a.intersection(b).test(70),
        111,
    )?;

    check(
        a.difference(b).count_ones() == 1 && a.difference(b).test(5),
        112,
    )?;

    check(a.symmetric_difference(b).count_ones() == 2, 113)?;
    check(a.intersection(b).is_subset(&a), 114)?;
    check(a.difference(b).is_disjoint(&b), 115)?;

    // EnumSet + EnumMap
    let mut es = EnumSet::<Color>::new();
    check(es.is_empty(), 120)?;
    check(es.insert(Color::Green) && !es.insert(Color::Green), 121)?;
    check(es.insert(Color::Alpha) && es.len() == 2, 122)?;
    check(es.contains(Color::Green) && !es.contains(Color::Red), 123)?;
    check(EnumSet::<Color>::all().len() == 4, 124)?;
    let mut collected = [Color::Red; 4];
    let mut ci = 0;

    for c in es.iter() {
        collected[ci] = c;
        ci += 1;
    }

    check(
        ci == 2 && collected[0] == Color::Green && collected[1] == Color::Alpha,
        125,
    )?;

    let mut em =
        EnumMap::<Color, u32, 4>::from_fn(|c| u32::try_from(c.to_index()).unwrap_or(0) * 10);
    check(*em.get(Color::Blue) == 20, 126)?;
    check(
        em.set(Color::Blue, 99) == 20 && *em.get(Color::Blue) == 99,
        127,
    )?;

    let mut sum = 0u32;
    for (_, &v) in em.iter() {
        sum += v;
    }

    check(sum == 139, 128)?;
    Ok(())
}

// =============================================================================
// 2. IntrusiveList + FixedSet + OrderedTable (including 100% hash collision stress)
// =============================================================================
#[derive(Debug, Clone, Copy)]
enum OtOp {
    Insert(u32, u32),
    ShiftRemove(u32),
    SwapRemove(u32),
}

fn test_list_set_and_ordered_table(
    args: &ProcessArgs,
    runner: &mut carbyne_prop::PropRunner,
) -> Result<(), i32> {
    let mut map = MemoryMap::new(512 * 1024, args).map_err(|_| 200)?;
    let mut arena = map.arena();

    // IntrusiveList with Drop tracking
    let drops = Cell::new(0usize);
    {
        let mut list = IntrusiveList::<DropVal<'_>>::new_in(&mut arena, 4).map_err(|_| 201)?;
        let h0 = list
            .push_back(DropVal {
                drops: &drops,
                v: 10,
            })
            .map_err(|_| 202)?;
        let h1 = list
            .push_back(DropVal {
                drops: &drops,
                v: 20,
            })
            .map_err(|_| 203)?;
        let h2 = list
            .push_front(DropVal {
                drops: &drops,
                v: 5,
            })
            .map_err(|_| 204)?;
        check(list.len() == 3, 205)?;
        check(list.move_to_front(h1), 206)?;
        // Order: 20, 5, 10
        let mut vals = [0u32; 3];
        for (i, item) in list.iter().enumerate() {
            vals[i] = item.v;
        }

        check(vals == [20, 5, 10], 207)?;
        // Reverse order: 10, 5, 20
        for (i, item) in list.iter_rev().enumerate() {
            vals[i] = item.v;
        }

        check(vals == [10, 5, 20], 208)?;
        let removed = list.remove(h2);
        check(removed.is_some_and(|d| d.v == 5) && list.len() == 2, 209)?;
        // Double-remove returns None safely
        check(list.remove(h2).is_none(), 210)?;
        check(list.move_to_back(h1), 211)?;
        check(list.front().is_some_and(|d| d.v == 10), 212)?;
        check(list.back().is_some_and(|d| d.v == 20), 213)?;
        let _ = h0;
    }

    check(drops.get() == 3, 214)?;

    // FixedSet + set algebra
    let mut set_a = arena.carve_set::<u32>(16, 0x1111).map_err(|_| 220)?;
    let mut set_b = arena.carve_set::<u32>(16, 0x2222).map_err(|_| 221)?;
    check(set_a.insert_slice(&[1, 2, 3, 2, 1]) == Ok(3), 222)?;
    check(set_b.insert_slice(&[1, 2, 3, 4, 5]) == Ok(5), 223)?;
    check(set_a.is_subset(&set_b) && !set_b.is_subset(&set_a), 224)?;
    check(!set_a.is_disjoint(&set_b), 225)?;
    check(set_a.take(&2) == Some(2) && !set_a.contains(&2), 226)?;

    // OrderedTable under 100% hash collision + swap_remove & shift_remove differential check
    let mut ot = OrderedTable::<u32, u32, ConstBuildHasher>::new_in_with_hasher(
        &mut arena,
        32,
        ConstBuildHasher(7),
    )
    .map_err(|_| 230)?;
    for i in 0..32u32 {
        check(ot.insert(i, i * 10) == Ok(None), 231)?;
    }

    check(
        ot.is_full() && ot.insert(99, 1) == Err(FullError((99, 1))),
        232,
    )?;

    // Updating existing key while full succeeds and preserves order
    check(ot.insert(5, 555) == Ok(Some(50)), 233)?;
    check(ot.get_index(5) == Some((&5, &555)), 234)?;
    // shift_remove preserves order of 0..4, 6..32
    check(ot.shift_remove(&5) == Some(555), 235)?;
    check(ot.get_index(5) == Some((&6, &60)), 236)?;
    // swap_remove swaps last (31) into position 0
    check(ot.swap_remove(&0) == Some(0), 237)?;
    check(ot.get_index(0) == Some((&31, &310)), 238)?;
    check(ot.get(&31) == Some(&310) && ot.get(&0).is_none(), 239)?;
    // pop removes last
    check(ot.pop() == Some((30, 300)) && ot.get(&30).is_none(), 240)?;

    // Randomized OrderedTable model-based property with automatic ddmin shrinking.
    let mut prop_map = MemoryMap::new(128 * 1024, args).map_err(|_| 241)?;
    let max_ops = if cfg!(miri) { 32usize } else { 128usize };
    runner
        .check_ops::<OtOp, 128, i32, _, _>(
            "ordered_table_model",
            48,
            4,
            OtOp::SwapRemove(0),
            |rng, buf| {
                let len = rng.range_usize(max_ops) + 1;
                for slot in buf.iter_mut().take(len) {
                    let k = rng.range_u32(96);
                    let v = rng.next_u16().into();
                    *slot = match rng.range_u32(4) {
                        0 | 1 => OtOp::Insert(k, v),
                        2 => OtOp::ShiftRemove(k),
                        _ => OtOp::SwapRemove(k),
                    };
                }
                len
            },
            |ops| {
                let mut a = prop_map.arena();
                let mut ot2 = a
                    .carve_ordered_table::<u32, u32>(64, 0xCAFE)
                    .map_err(|_| 241)?;
                let mut oracle = [(0u32, 0u32); 64];
                let mut olen = 0usize;

                for &op in ops {
                    match op {
                        OtOp::Insert(k, v) => {
                            let pos = oracle[..olen].iter().position(|&(ok, _)| ok == k);
                            match pos {
                                Some(idx) => {
                                    let old = oracle[idx].1;
                                    oracle[idx].1 = v;
                                    check(ot2.insert(k, v) == Ok(Some(old)), 242)?;
                                }
                                None if olen < 64 => {
                                    oracle[olen] = (k, v);
                                    olen += 1;
                                    check(ot2.insert(k, v) == Ok(None), 243)?;
                                }
                                None => {
                                    check(ot2.insert(k, v) == Err(FullError((k, v))), 244)?;
                                }
                            }
                        }
                        OtOp::ShiftRemove(k) => {
                            let pos = oracle[..olen].iter().position(|&(ok, _)| ok == k);
                            match pos {
                                Some(idx) => {
                                    let old = oracle[idx].1;
                                    oracle[idx..olen].rotate_left(1);
                                    olen -= 1;
                                    check(ot2.shift_remove(&k) == Some(old), 245)?;
                                }
                                None => check(ot2.shift_remove(&k).is_none(), 246)?,
                            }
                        }
                        OtOp::SwapRemove(k) => {
                            let pos = oracle[..olen].iter().position(|&(ok, _)| ok == k);
                            match pos {
                                Some(idx) => {
                                    let old = oracle[idx].1;
                                    oracle[idx] = oracle[olen - 1];
                                    olen -= 1;
                                    check(ot2.swap_remove(&k) == Some(old), 247)?;
                                }
                                None => check(ot2.swap_remove(&k).is_none(), 248)?,
                            }
                        }
                    }
                    check(ot2.as_slice() == &oracle[..olen], 249)?;
                }
                Ok(())
            },
        )
        .map_err(|_| 249)?;

    Ok(())
}

// =============================================================================
// 3. DaryHeap & MaxDaryHeap
// =============================================================================
#[derive(Debug, Clone, Copy)]
enum LruOp {
    Put(u32, u32),
    Get(u32),
    Peek(u32),
    Remove(u32),
    PopLru,
}

#[derive(Debug, Clone, Copy)]
enum HeapOp {
    Push(u32),
    Pop,
    ReplaceTop(u32),
    PushPop(u32),
}

fn test_dary_heap(args: &ProcessArgs, runner: &mut carbyne_prop::PropRunner) -> Result<(), i32> {
    let mut map = MemoryMap::new(256 * 1024, args).map_err(|_| 300)?;
    let mut arena = map.arena();
    let mut rng = runner.rng_for("dary_heap_sort");

    let mut min_h = DaryHeap::<u32, 4>::new_in(&mut arena, 256).map_err(|_| 301)?;
    let mut max_h = MaxDaryHeap::<u32, 4>::new_in(&mut arena, 256).map_err(|_| 302)?;

    let mut data = [0u32; 200];
    for slot in &mut data {
        *slot = rng.range_u32(1000);
    }

    min_h.push_slice(&data).map_err(|_| 303)?;
    max_h.push_slice(&data).map_err(|_| 304)?;

    let mut sorted = data;
    sorted.sort_unstable();
    let mut out = [0u32; 200];
    check(min_h.pop_batch(&mut out) == 200 && out == sorted, 305)?;
    sorted.reverse();
    check(max_h.pop_batch(&mut out) == 200 && out == sorted, 306)?;

    // replace_top & push_pop
    min_h.push(10).map_err(|_| 307)?;
    min_h.push(20).map_err(|_| 308)?;
    min_h.push(30).map_err(|_| 309)?;
    check(min_h.replace_top(25) == Ok(Some(10)), 310)?;
    check(min_h.peek() == Some(&20), 311)?;
    check(min_h.push_pop(5) == 5 && min_h.peek() == Some(&20), 312)?;
    check(min_h.push_pop(40) == 20 && min_h.peek() == Some(&25), 313)?;

    // from_vec_heapify
    let mut fv = FixedVec::<u32>::new_in(&mut arena, 64).map_err(|_| 314)?;
    let _ = fv.try_extend_copied(&data[..64]).map_err(|_| 315)?;
    let mut h2 = DaryHeap::<u32, 4>::from_vec_heapify(fv);
    let mut prev = 0u32;
    let mut popped = 0usize;

    while let Some(v) = h2.pop() {
        check(v >= prev, 316)?;
        prev = v;
        popped += 1;
    }

    check(popped == 64, 317)?;
    drop((min_h, max_h, h2));

    // Model-based DaryHeap property with automatic ddmin shrinking.
    let max_ops = if cfg!(miri) { 32usize } else { 128usize };
    runner
        .check_ops::<HeapOp, 128, i32, _, _>(
            "dary_heap_model",
            64,
            4,
            HeapOp::Pop,
            |rng, buf| {
                let len = rng.range_usize(max_ops) + 1;
                for slot in buf.iter_mut().take(len) {
                    *slot = match rng.range_u32(6) {
                        0..=2 => HeapOp::Push(rng.range_u32(256)),
                        3 => HeapOp::Pop,
                        4 => HeapOp::ReplaceTop(rng.range_u32(256)),
                        _ => HeapOp::PushPop(rng.range_u32(256)),
                    };
                }
                len
            },
            |ops| {
                let mut a = map.arena();
                let mut heap = DaryHeap::<u32, 4>::new_in(&mut a, 32).map_err(|_| 318)?;
                let mut oracle = [0u32; 32];
                let mut olen = 0usize;

                for &op in ops {
                    match op {
                        HeapOp::Push(v) => {
                            let res = heap.push(v);
                            if olen < 32 {
                                check(res.is_ok(), 319)?;
                                oracle[olen] = v;
                                olen += 1;
                                oracle[..olen].sort_unstable();
                            } else {
                                check(res == Err(FullError(v)), 320)?;
                            }
                        }
                        HeapOp::Pop => {
                            let got = heap.pop();
                            if olen == 0 {
                                check(got.is_none(), 321)?;
                            } else {
                                let exp = oracle[0];
                                oracle[..olen].rotate_left(1);
                                olen -= 1;
                                check(got == Some(exp), 322)?;
                            }
                        }
                        HeapOp::ReplaceTop(v) => {
                            let got = heap.replace_top(v);
                            if olen == 0 {
                                check(got == Ok(None), 323)?;
                                oracle[0] = v;
                                olen = 1;
                            } else {
                                let exp = oracle[0];
                                oracle[0] = v;
                                oracle[..olen].sort_unstable();
                                check(got == Ok(Some(exp)), 324)?;
                            }
                        }
                        HeapOp::PushPop(v) => {
                            let got = heap.push_pop(v);
                            if olen == 0 || v <= oracle[0] {
                                check(got == v, 325)?;
                            } else {
                                let exp = oracle[0];
                                oracle[0] = v;
                                oracle[..olen].sort_unstable();
                                check(got == exp, 326)?;
                            }
                        }
                    }
                    check(heap.len() == olen, 327)?;
                    let exp_peek = if olen > 0 { Some(&oracle[0]) } else { None };
                    check(heap.peek() == exp_peek, 328)?;
                }
                Ok(())
            },
        )
        .map_err(|_| 329)?;

    Ok(())
}

// =============================================================================
// 4. BTreeMap & BTreeSet (stateful differential fuzz against sorted oracle)
// =============================================================================
fn test_btree(args: &ProcessArgs, runner: &mut carbyne_prop::PropRunner) -> Result<(), i32> {
    #[derive(Debug, Clone, Copy)]
    enum BTreeOp {
        Insert(u32, u32),
        Remove(u32),
        PopFirst,
        PopLast,
        Probe(u32),
    }

    let map_bytes = if cfg!(miri) { 128 * 1024 } else { 1024 * 1024 };
    let mut map = MemoryMap::new(map_bytes, args).map_err(|_| 400)?;
    let cap = 160usize;
    let max_ops = if cfg!(miri) { 40usize } else { 256usize };

    runner
        .check_ops::<BTreeOp, 256, i32, _, _>(
            "btree_map_model",
            64,
            3,
            BTreeOp::PopFirst,
            |rng, buf| {
                let len = rng.range_usize(max_ops) + 1;
                for slot in buf.iter_mut().take(len) {
                    let k = rng.range_u32(220);
                    let v = u32::from(rng.next_u16());
                    *slot = match rng.range_u32(7) {
                        0..=2 => BTreeOp::Insert(k, v),
                        3 | 4 => BTreeOp::Remove(k),
                        5 => {
                            if rng.next_bool() {
                                BTreeOp::PopFirst
                            } else {
                                BTreeOp::PopLast
                            }
                        }
                        _ => BTreeOp::Probe(rng.range_u32(230)),
                    };
                }
                len
            },
            |ops| {
                let mut arena = map.arena();
                let mut btree = BTreeMap::<u32, u32>::new_in(&mut arena, cap).map_err(|_| 401)?;
                let mut oracle = [(0u32, 0u32); 160];
                let mut olen = 0usize;

                for &op in ops {
                    match op {
                        BTreeOp::Insert(k, v) => {
                            let res = oracle[..olen].binary_search_by_key(&k, |&(ok, _)| ok);
                            match res {
                                Ok(idx) => {
                                    let old = oracle[idx].1;
                                    oracle[idx].1 = v;
                                    check(btree.insert(k, v) == Ok(Some(old)), 402)?;
                                }
                                Err(idx) if olen < cap => {
                                    oracle[idx..=olen].rotate_right(1);
                                    oracle[idx] = (k, v);
                                    olen += 1;
                                    check(btree.insert(k, v) == Ok(None), 403)?;
                                }
                                Err(_) => {
                                    check(btree.insert(k, v) == Err(FullError((k, v))), 404)?;
                                }
                            }
                        }
                        BTreeOp::Remove(k) => {
                            let res = oracle[..olen].binary_search_by_key(&k, |&(ok, _)| ok);
                            match res {
                                Ok(idx) => {
                                    let old = oracle[idx].1;
                                    oracle[idx..olen].rotate_left(1);
                                    olen -= 1;
                                    check(btree.remove(&k) == Some(old), 405)?;
                                }
                                Err(_) => {
                                    check(btree.remove(&k).is_none(), 406)?;
                                }
                            }
                        }
                        BTreeOp::PopFirst => {
                            if olen > 0 {
                                let expected = oracle[0];
                                oracle[0..olen].rotate_left(1);
                                olen -= 1;
                                check(btree.pop_first() == Some(expected), 407)?;
                            } else {
                                check(btree.pop_first().is_none(), 407)?;
                            }
                        }
                        BTreeOp::PopLast => {
                            if olen > 0 {
                                let expected = oracle[olen - 1];
                                olen -= 1;
                                check(btree.pop_last() == Some(expected), 408)?;
                            } else {
                                check(btree.pop_last().is_none(), 408)?;
                            }
                        }
                        BTreeOp::Probe(probe) => {
                            let lb_exp =
                                oracle[..olen].iter().find(|&&(ok, _)| ok >= probe).copied();
                            let ub_exp =
                                oracle[..olen].iter().find(|&&(ok, _)| ok > probe).copied();
                            check(
                                btree.lower_bound(&probe).map(|(&k, &v)| (k, v)) == lb_exp,
                                414,
                            )?;
                            check(
                                btree.upper_bound(&probe).map(|(&k, &v)| (k, v)) == ub_exp,
                                415,
                            )?;
                        }
                    }

                    check(btree.len() == olen, 409)?;
                }

                // Verify full forward & reverse iteration and range queries at end of sequence.
                let mut idx = 0usize;
                for (&bk, &bv) in &btree {
                    check(idx < olen && oracle[idx] == (bk, bv), 410)?;
                    idx += 1;
                }
                check(idx == olen, 411)?;

                let mut ridx = olen;
                for (&bk, &bv) in btree.iter_rev() {
                    check(ridx > 0 && oracle[ridx - 1] == (bk, bv), 412)?;
                    ridx -= 1;
                }
                check(ridx == 0, 413)?;

                let lo = 40u32;
                let hi = 140u32;
                let mut rit = btree.range(lo..=hi);
                for &(ok, ov) in &oracle[..olen] {
                    if (lo..=hi).contains(&ok) {
                        check(rit.next() == Some((&ok, &ov)), 416)?;
                    }
                }
                check(rit.next().is_none(), 417)
            },
        )
        .map_err(|_| 418)?;

    let mut arena = map.arena();
    // Drain completely and check BTreeSet + Drop accounting
    let mut bset = BTreeSet::<u32>::new_in(&mut arena, 64).map_err(|_| 420)?;
    for i in (0..64u32).rev() {
        check(bset.insert(i) == Ok(true), 421)?;
    }

    check(bset.first() == Some(&0) && bset.last() == Some(&63), 422)?;
    let mut prev = 0u32;
    for (idx, &k) in bset.iter().enumerate() {
        check(k as usize == idx && k >= prev, 423)?;
        prev = k;
    }

    let drops = Cell::new(0usize);
    {
        let mut drop_arena = arena.checkpoint();
        let mut dm = BTreeMap::<u32, DropVal<'_>>::new_in(&mut drop_arena, 40).map_err(|_| 424)?;
        for i in 0..40u32 {
            let _ = dm.insert(
                i,
                DropVal {
                    drops: &drops,
                    v: i,
                },
            );
        }

        for i in (0..40u32).step_by(2) {
            let _ = dm.remove(&i);
        }

        check(drops.get() == 20, 425)?;
    }

    check(drops.get() == 40, 426)?;
    Ok(())
}

// =============================================================================
// 5. LruCache & S3FifoCache
// =============================================================================
fn test_caches(args: &ProcessArgs, runner: &mut carbyne_prop::PropRunner) -> Result<(), i32> {
    let mut map = MemoryMap::new(512 * 1024, args).map_err(|_| 500)?;
    let mut arena = map.arena();

    // LruCache exact eviction order + 100% collision safety
    let mut lru = LruCache::<u32, u32, ConstBuildHasher>::new_in_with_hasher(
        &mut arena,
        3,
        ConstBuildHasher(1),
    )
    .map_err(|_| 501)?;
    check(lru.put(1, 10) == PutOutcome::Inserted, 502)?;
    check(lru.put(2, 20) == PutOutcome::Inserted, 503)?;
    check(lru.put(3, 30) == PutOutcome::Inserted, 504)?;
    // Touch 1 -> order MRU..LRU is 1, 3, 2
    check(lru.get(&1) == Some(&10), 505)?;

    // Insert 4 -> evicts 2
    check(
        lru.put(4, 40) == PutOutcome::Evicted { key: 2, value: 20 },
        506,
    )?;

    check(lru.peek(&2).is_none() && lru.peek(&4) == Some(&40), 507)?;
    // Update 3 in place -> no eviction, moves 3 to MRU
    check(lru.put(3, 300) == PutOutcome::Replaced(30), 508)?;
    check(lru.pop_lru() == Some((1, 10)), 509)?;
    check(lru.remove(&4) == Some(40) && lru.len() == 1, 510)?;

    // S3FifoCache: scan resistance — hot items survive a sequential scan!
    let mut s3 = S3FifoCache::<u32, u32>::new_in(&mut arena, 20, 0x53F0).map_err(|_| 520)?;
    // Insert 5 hot keys and access them multiple times so they promote to Main
    for k in 0..5u32 {
        let _ = s3.put(k, k * 100);
        let _ = s3.get(&k);
        let _ = s3.get(&k);
    }

    // Flood with 200 one-hit scan keys (never accessed again)
    for k in 100..300u32 {
        let _ = s3.put(k, k);
    }

    check(s3.len() == 20, 521)?;
    // All 5 hot keys must have survived the one-hit scan!
    let mut hot_hits = 0usize;
    for k in 0..5u32 {
        if s3.peek(&k) == Some(&(k * 100)) {
            hot_hits += 1;
        }
    }

    check(hot_hits == 5, 522)?;
    // Re-inserting a ghost key goes straight into Main
    check(s3.remove(&0) == Some(0) && s3.len() == 19, 523)?;

    // Model-based LruCache property with automatic ddmin shrinking.
    let mut prop_map = MemoryMap::new(128 * 1024, args).map_err(|_| 530)?;
    let max_ops = if cfg!(miri) { 32usize } else { 128usize };
    runner
        .check_ops::<LruOp, 128, i32, _, _>(
            "lru_cache_model",
            64,
            4,
            LruOp::PopLru,
            |rng, buf| {
                let len = rng.range_usize(max_ops) + 1;
                for slot in buf.iter_mut().take(len) {
                    let k = rng.range_u32(24);
                    *slot = match rng.range_u32(7) {
                        0..=2 => LruOp::Put(k, u32::from(rng.next_u16())),
                        3 => LruOp::Get(k),
                        4 => LruOp::Peek(k),
                        5 => LruOp::Remove(k),
                        _ => LruOp::PopLru,
                    };
                }
                len
            },
            |ops| {
                const CAP: usize = 8;
                let mut a = prop_map.arena();
                let mut cache =
                    LruCache::<u32, u32>::new_in(&mut a, CAP, 0x1A0C).map_err(|_| 531)?;
                // oracle[0] is MRU, oracle[olen - 1] is LRU.
                let mut oracle = [(0u32, 0u32); CAP];
                let mut olen = 0usize;

                for &op in ops {
                    match op {
                        LruOp::Put(k, v) => {
                            let got = cache.put(k, v);
                            if let Some(pos) = oracle[..olen].iter().position(|&(ok, _)| ok == k) {
                                let old = oracle[pos].1;
                                oracle[..=pos].rotate_right(1);
                                oracle[0] = (k, v);
                                check(got == PutOutcome::Replaced(old), 532)?;
                            } else if olen < CAP {
                                oracle[..=olen].rotate_right(1);
                                oracle[0] = (k, v);
                                olen += 1;
                                check(got == PutOutcome::Inserted, 533)?;
                            } else {
                                let (ek, ev) = oracle[CAP - 1];
                                oracle[..CAP].rotate_right(1);
                                oracle[0] = (k, v);
                                check(got == PutOutcome::Evicted { key: ek, value: ev }, 534)?;
                            }
                        }
                        LruOp::Get(k) => {
                            let got = cache.get(&k).copied();
                            if let Some(pos) = oracle[..olen].iter().position(|&(ok, _)| ok == k) {
                                let entry = oracle[pos];
                                oracle[..=pos].rotate_right(1);
                                oracle[0] = entry;
                                check(got == Some(entry.1), 535)?;
                            } else {
                                check(got.is_none(), 536)?;
                            }
                        }
                        LruOp::Peek(k) => {
                            let got = cache.peek(&k).copied();
                            let exp = oracle[..olen]
                                .iter()
                                .find(|&&(ok, _)| ok == k)
                                .map(|&(_, ov)| ov);
                            check(got == exp, 537)?;
                        }
                        LruOp::Remove(k) => {
                            let got = cache.remove(&k);
                            if let Some(pos) = oracle[..olen].iter().position(|&(ok, _)| ok == k) {
                                let old = oracle[pos].1;
                                oracle[pos..olen].rotate_left(1);
                                olen -= 1;
                                check(got == Some(old), 538)?;
                            } else {
                                check(got.is_none(), 539)?;
                            }
                        }
                        LruOp::PopLru => {
                            let got = cache.pop_lru();
                            if olen == 0 {
                                check(got.is_none(), 540)?;
                            } else {
                                olen -= 1;
                                check(got == Some(oracle[olen]), 541)?;
                            }
                        }
                    }
                    check(cache.len() == olen, 542)?;
                }
                Ok(())
            },
        )
        .map_err(|_| 543)?;

    Ok(())
}

// =============================================================================
// 6. StringInterner + Sym
// =============================================================================
fn test_interner(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(256 * 1024, args).map_err(|_| 600)?;
    let mut arena = map.arena();

    let mut interner = StringInterner::new_in(&mut arena, 8, 32, 0x1234).map_err(|_| 601)?;
    let s_empty = interner.intern("").map_err(|_| 602)?;
    let s_hello = interner.intern("hello").map_err(|_| 603)?;
    let s_world = interner.intern("world").map_err(|_| 604)?;
    let s_hello2 = interner.intern("hello").map_err(|_| 605)?;
    check(s_hello == s_hello2 && s_hello != s_world, 606)?;
    check(interner.resolve(s_empty) == Some(""), 607)?;
    check(interner.resolve(s_hello) == Some("hello"), 608)?;
    check(interner.resolve(s_world) == Some("world"), 609)?;
    check(interner.get("hello") == Some(s_hello), 610)?;
    check(interner.get("missing").is_none(), 611)?;
    check(interner.len() == 3 && interner.bytes_used() == 10, 612)?;

    // Exceeding byte budget fails atomically
    let oversized = "abcdefghijklmnopqrstuvwxyz0123456789";
    check(interner.intern(oversized) == Err(CapError), 613)?;
    check(interner.len() == 3 && interner.bytes_used() == 10, 614)?;
    Ok(())
}

// =============================================================================
// 7. Probabilistic: BloomFilter, XorFilter, HyperLogLog, CountMinSketch
// =============================================================================
fn test_probabilistic(args: &ProcessArgs) -> Result<(), i32> {
    let map_bytes = if cfg!(miri) { 128 * 1024 } else { 1024 * 1024 };
    let sc_bytes = if cfg!(miri) { 64 * 1024 } else { 512 * 1024 };
    let mut map = MemoryMap::new(map_bytes, args).map_err(|_| 700)?;
    let mut arena = map.arena();
    let mut scratch = arena.split(sc_bytes, Align::CACHE_LINE).map_err(|_| 701)?;

    // BloomFilter: 0 false negatives, low FPR, union
    let n = if cfg!(miri) { 40usize } else { 1_000usize };
    let mut b1 = BloomFilter::with_expected_items_in(&mut arena, n, 10, 0xB100).map_err(|_| 702)?;
    let mut b2 = BloomFilter::with_expected_items_in(&mut arena, n, 10, 0xB100).map_err(|_| 703)?;

    for i in 0..n {
        if i % 2 == 0 {
            b1.insert(&(i as u64));
        } else {
            b2.insert(&(i as u64));
        }
    }

    b1.union_in_place(&b2).map_err(|_| 704)?;
    for i in 0..n {
        check(b1.contains(&(i as u64)), 705)?;
    }

    let mut fp = 0usize;
    for i in n..(n * 2) {
        if b1.contains(&(i as u64)) {
            fp += 1;
        }
    }

    // 10 bits/item theoretical FPR ~0.82%; assert < 5%
    check(fp * 20 <= n, 706)?;

    // XorFilter: 0 false negatives, ~0.39% FPR (< 2%)
    let mut keys = FixedVec::<u64>::new_in(&mut arena, n).map_err(|_| 710)?;
    for i in 0..n {
        let _ = keys.try_push((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x5555);
    }

    let xf =
        XorFilter::build_in(&mut arena, &mut scratch, keys.as_slice(), 0x80F1).map_err(|_| 711)?;
    for &k in keys.as_slice() {
        check(xf.contains_key(k), 712)?;
    }

    let mut xfp = 0usize;
    for i in 0..n {
        let absent = ((i + n * 4) as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        if xf.contains_key(absent) {
            xfp += 1;
        }
    }

    check(xfp * 30 <= n.max(30), 713)?;

    // Empty XorFilter
    let xf_empty = XorFilter::build_in(&mut arena, &mut scratch, &[], 42).map_err(|_| 714)?;
    check(!xf_empty.contains_key(0), 715)?;

    // HyperLogLog: accuracy & merge
    let hll_n = if cfg!(miri) { 120u64 } else { 10_000u64 };
    let mut hll_a = HyperLogLog::new_in(&mut arena, 12, 0x4110).map_err(|_| 720)?;
    let mut hll_b = HyperLogLog::new_in(&mut arena, 12, 0x4110).map_err(|_| 721)?;

    for i in 0..hll_n {
        if i % 2 == 0 {
            hll_a.add(&i);
        } else {
            hll_b.add(&i);
        }
    }

    hll_a.merge(&hll_b).map_err(|_| 722)?;
    let est = hll_a.count();
    // Standard error for p=12 (m=4096) is ~1.6%; allow generous bound (higher relative tol on small Miri n)
    let diff = est.abs_diff(hll_n);
    let max_pct = if cfg!(miri) { 15u64 } else { 8u64 };
    check(diff * 100 <= hll_n * max_pct, 723)?;

    // CountMinSketch: conservative update <= standard estimate and >= true count
    let cms_n = if cfg!(miri) { 60u64 } else { 500u64 };
    let mut cms_std = CountMinSketch::new_in(&mut arena, 4, 256, 0xC115).map_err(|_| 730)?;
    let mut cms_con = CountMinSketch::new_in(&mut arena, 4, 256, 0xC115).map_err(|_| 731)?;

    for i in 0..cms_n {
        cms_std.add(&i, 1);
        cms_con.add_conservative(&i, 1);
    }

    cms_std.add(&42u64, 500);
    cms_con.add_conservative(&42u64, 500);
    check(cms_std.estimate(&42u64) >= 501, 732)?;
    check(cms_con.estimate(&42u64) >= 501, 733)?;
    check(cms_con.estimate(&7u64) <= cms_std.estimate(&7u64), 734)?;
    Ok(())
}

// =============================================================================
// 8. RadixTree & CsrGraph
// =============================================================================
fn test_radix_and_csr(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(512 * 1024, args).map_err(|_| 800)?;
    let mut arena = map.arena();
    let mut scratch = arena
        .split(128 * 1024, Align::CACHE_LINE)
        .map_err(|_| 801)?;

    // RadixTree: splits, LPM, prefix traversal, removal
    let mut rt = RadixTree::<u32>::new_in(&mut arena, 64, 1024).map_err(|_| 802)?;
    let routes: [(&[u8], u32); 8] = [
        (b"/", 1),
        (b"/api", 2),
        (b"/api/v1", 3),
        (b"/api/v1/users", 4),
        (b"/api/v2/items", 5),
        (b"/assets", 6),
        (b"/app", 7),
        (b"/api/v1/user", 8),
    ];

    for &(k, v) in &routes {
        check(rt.insert(k, v) == Ok(None), 803)?;
    }

    check(rt.len() == 8, 804)?;
    for &(k, v) in &routes {
        check(rt.get(k) == Some(&v), 805)?;
    }

    check(rt.get(b"/api/v1/u").is_none(), 806)?;

    // Longest prefix match
    check(
        rt.longest_prefix_match(b"/api/v1/users/42") == Some((13, &4)),
        807,
    )?;

    check(
        rt.longest_prefix_match(b"/api/v1/user/99") == Some((12, &8)),
        808,
    )?;

    check(
        rt.longest_prefix_match(b"/api/v3/foo") == Some((4, &2)),
        809,
    )?;

    check(rt.longest_prefix_match(b"/unknown") == Some((1, &1)), 810)?;

    // Prefix traversal yields exact lexicographic order
    let mut kbuf = FixedVec::<u8>::new_in(&mut arena, 64).map_err(|_| 811)?;
    let mut found = [0u32; 8];
    let mut fcnt = 0usize;

    rt.for_each_with_prefix(b"/api/v1", &mut kbuf, |_k, &v| {
        if fcnt < found.len() {
            found[fcnt] = v;
            fcnt += 1;
        }
    });

    // Lex order: "/api/v1" (3), "/api/v1/user" (8), "/api/v1/users" (4)
    check(fcnt == 3 && found[..3] == [3, 8, 4], 812)?;

    // Removal + re-insertion
    check(
        rt.remove(b"/api/v1/users") == Some(4) && rt.get(b"/api/v1/users").is_none(),
        813,
    )?;

    check(rt.get(b"/api/v1/user") == Some(&8) && rt.len() == 7, 814)?;
    check(
        rt.insert(b"/api/v1/users", 44) == Ok(None) && rt.get(b"/api/v1/users") == Some(&44),
        815,
    )?;

    // CsrGraph: DAG, BFS, DFS, Topological Sort, Transpose, Cycle Detection
    let edges = [
        (0u32, 1u32, 10u32),
        (0, 2, 20),
        (1, 3, 30),
        (2, 3, 40),
        (3, 4, 50),
    ];

    let g = CsrGraph::from_edges_in(&mut arena, &mut scratch, 5, &edges).map_err(|_| 820)?;
    check(g.num_nodes() == 5 && g.num_edges() == 5, 821)?;
    check(g.neighbors(0) == [1, 2], 822)?;
    check(g.weighted_neighbors(0) == (&[1, 2][..], &[10, 20][..]), 823)?;

    // Invalid edge rejected
    check(
        CsrGraph::from_unweighted_edges_in(&mut arena, &mut scratch, 3, &[(0, 3)]).err()
            == Some(CsrError::NodeOutOfBounds),
        824,
    )?;

    // BFS distances from 0
    let mut dists = [u32::MAX; 5];
    let visited = g
        .bfs(0, &mut scratch, |u, d| {
            dists[u as usize] = d;
        })
        .map_err(|_| 825)?;
    check(visited == 5 && dists == [0, 1, 1, 2, 3], 826)?;

    // DFS visits all 5 nodes
    let mut dfs_cnt = 0usize;
    let dvis = g
        .dfs(0, &mut scratch, |_| {
            dfs_cnt += 1;
        })
        .map_err(|_| 827)?;
    check(dvis == 5 && dfs_cnt == 5, 828)?;

    // Topological sort respects every edge u -> v
    let mut topo = [0u32; 5];
    let tlen = g
        .topological_sort(&mut scratch, &mut topo)
        .map_err(|_| 829)?;
    check(tlen == 5, 830)?;
    let mut pos = [0usize; 5];
    for (idx, &node) in topo.iter().enumerate() {
        pos[node as usize] = idx;
    }

    for &(u, v, _) in &edges {
        check(pos[u as usize] < pos[v as usize], 831)?;
    }

    // Transpose reverses all edges & preserves weights
    let gt = g.transpose_in(&mut arena, &mut scratch).map_err(|_| 832)?;
    check(gt.neighbors(3) == [1, 2], 833)?;
    check(gt.weighted_neighbors(4) == (&[3][..], &[50][..]), 834)?;

    // Cycle detection
    let cyclic =
        CsrGraph::from_unweighted_edges_in(&mut arena, &mut scratch, 3, &[(0, 1), (1, 2), (2, 0)])
            .map_err(|_| 835)?;
    let mut out = [0u32; 3];
    check(
        cyclic.topological_sort(&mut scratch, &mut out) == Err(TopoError::Cycle),
        836,
    )?;

    Ok(())
}

fn test_error_display_small_bitset_and_hasher() -> Result<(), i32> {
    use carbyne_collections::{CapError, FastHasher, FullError, SmallBitSet};
    use core::fmt::Write;
    use core::hash::Hasher as _;

    struct SmallBuf {
        buf: [u8; 64],
        len: usize,
    }
    impl Write for SmallBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let b = s.as_bytes();
            let n = b.len().min(self.buf.len().saturating_sub(self.len));
            self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
            self.len += n;
            Ok(())
        }
    }

    let mut sb = SmallBuf {
        buf: [0; 64],
        len: 0,
    };
    let _ = write!(sb, "{CapError}");
    check(sb.len > 0, 900)?;
    sb.len = 0;
    let _ = write!(sb, "{}", FullError(42u32));
    check(sb.len > 0, 901)?;

    let mut s1 = SmallBitSet::<2>::new();
    let mut s2 = SmallBitSet::<2>::new();
    check(
        s1.is_empty() && s1.first_one().is_none() && s1.last_one().is_none(),
        902,
    )?;
    check(s1.first_zero() == Some(0), 903)?;
    let _ = s1.try_set(65);
    check(s1.first_one() == Some(65) && s1.last_one() == Some(65), 904)?;
    let _ = s1.try_set(100);
    check(
        s1.first_one() == Some(65) && s1.last_one() == Some(100),
        905,
    )?;
    let _ = s2.try_set(65);
    check(s2.is_subset(&s1) && !s1.is_subset(&s2), 906)?;
    check(!s1.is_disjoint(&s2), 907)?;
    let mut s3 = SmallBitSet::<2>::new();
    let _ = s3.try_set(10);
    check(s1.is_disjoint(&s3), 908)?;
    let comp = s1.complement();
    check(
        !comp.test(65) && !comp.test(100) && comp.test(0) && comp.test(64),
        909,
    )?;

    let mut prev_h = 0u64;
    for len in 1u8..=32 {
        let mut h = FastHasher::with_seed(0x1234_5678);
        let bytes = [len; 32];
        h.write(&bytes[..usize::from(len)]);
        let cur = h.finish();
        check(cur != prev_h, 910)?;
        prev_h = cur;
    }
    let mut h128_a = FastHasher::with_seed(1);
    let mut h128_b = FastHasher::with_seed(1);
    h128_a.write_u128(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
    h128_b.write_u128(0x0123_4567_89ab_cdef_fedc_ba98_7654_3211);
    check(h128_a.finish() != h128_b.finish(), 911)?;

    Ok(())
}

fn test_collection_batch_and_slice_ops(args: &ProcessArgs) -> Result<(), i32> {
    use carbyne_collections::{ArenaCollectionsExt, BitSet, DaryHeap};

    let mut map = MemoryMap::new(131_072, args).map_err(|_| 912)?;
    {
        let mut arena = map.arena();

        let mut words = [u64::MAX; 3];
        let mut bs = BitSet::from_words_cleared(&mut words, 130).ok_or(913)?;
        check(bs.word_len() == 3 && bs.is_empty() && !bs.is_full(), 914)?;
        check(bs.first_one().is_none() && bs.first_zero() == Some(0), 915)?;
        let _ = bs.set(70);
        check(bs.first_one() == Some(70) && !bs.is_empty(), 916)?;
        bs.fill_all();
        check(bs.is_full() && bs.first_zero().is_none(), 917)?;
        bs.release_batch(&[0, 1, 2, 3, 64, 65, 66, 67, 129, 999]);
        check(bs.first_zero() == Some(0) && bs.count_ones() == 121, 918)?;

        let mut fv = arena.carve_vec::<u32>(16).map_err(|_| 919)?;
        let _ = fv.try_extend_copied(&[10, 20, 30, 40]).map_err(|_| 920)?;
        fv.try_extend_from_within(3, 3).map_err(|_| 921)?;
        check(fv.as_slice() == [10, 20, 30, 40, 20, 30, 40], 922)?;

        let mut rb1 = arena.carve_ring::<u32>(8).map_err(|_| 923)?;
        let mut rb2 = arena.carve_ring::<u32>(8).map_err(|_| 924)?;
        let _ = rb1.enqueue_copied(&[1, 2, 3, 4, 5]);
        let mut tmp = [0u32; 3];
        check(rb1.dequeue_copied(&mut tmp) == 3 && tmp == [1, 2, 3], 925)?;
        let _ = rb1.enqueue_copied(&[6, 7, 8, 9]);
        let _ = rb2.enqueue_copied(&[4, 5, 6, 7, 8, 9]);
        check(rb1 == rb2, 926)?;
        let (h, t) = rb1.as_mut_slices();
        check(
            h.len() + t.len() == 6 && !h.is_empty() && !t.is_empty(),
            927,
        )?;
        h[0] = 99;
        check(rb1 != rb2, 928)?;

        let mut sm = arena.carve_slot_map::<u32>(16).map_err(|_| 929)?;
        let placeholder = carbyne_collections::SlotKey::from_u64(1u64 << 32).ok_or(929)?;
        let mut keys = [placeholder; 6];
        sm.insert_count_with(6, |i, k| {
            if let Some(sk) = carbyne_collections::SlotKey::from_u64(k) {
                keys[i] = sk;
            }
            u32::try_from(i).unwrap_or(0) * 10
        })
        .map_err(|_| 930)?;
        check(sm.len() == 6, 930)?;
        let mut removed = 0usize;
        let rem = sm.remove_batch_if(
            &keys,
            |v| *v >= 30,
            |_, _, _| {
                removed += 1;
            },
        );
        check(rem == 3 && removed == 3 && sm.len() == 3, 931)?;

        let mut heap = DaryHeap::<u32, 4, false>::new_in(&mut arena, 16).map_err(|_| 932)?;
        heap.push_slice(&[5, 1, 9, 3, 7]).map_err(|_| 932)?;
        check(heap.pop() == Some(1) && heap.pop() == Some(3), 933)?;
    }

    map.unmap().map_err(|_| 934)?;
    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    let mut runner =
        carbyne_prop::PropRunner::new(*args, "carbyne-collections", "collections_ext_suite");
    test_small_bitset_and_enum()?;
    test_list_set_and_ordered_table(args, &mut runner)?;
    test_dary_heap(args, &mut runner)?;
    test_btree(args, &mut runner)?;
    test_caches(args, &mut runner)?;
    test_interner(args)?;
    test_probabilistic(args)?;
    test_radix_and_csr(args)?;
    test_error_display_small_bitset_and_hasher()?;
    test_collection_batch_and_slice_ops(args)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"collections_ext_suite ok\n");
            0
        }
        Err(code) => {
            let mut buf = [0u8; 64];
            let prefix = b"collections_ext_suite fail code=";
            buf[..prefix.len()].copy_from_slice(prefix);
            let mut pos = prefix.len();
            let mut n = code.unsigned_abs();
            let mut digits = [0u8; 16];
            let mut di = digits.len();

            loop {
                di -= 1;
                digits[di] = b'0' + (n % 10) as u8;
                n /= 10;
                if n == 0 {
                    break;
                }
            }

            let d = &digits[di..];
            buf[pos..pos + d.len()].copy_from_slice(d);
            pos += d.len();
            buf[pos] = b'\n';
            pos += 1;
            let _ = carbyne_sys::write_stderr_all(&buf[..pos]);
            code
        }
    }
}
