#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::borrow::{Borrow, BorrowMut};
use core::cell::Cell;
use core::cmp::Ordering;
use core::fmt::Write as _;
use core::hash::{BuildHasher, Hasher};
use core::iter::FusedIterator;
use core::mem::MaybeUninit;

use carbyne_alloc::{Align, AllocError, MemoryMap};
#[cfg(not(miri))]
use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, PrefaultPolicy};
use carbyne_bytes::ArenaBytesExt;
use carbyne_bytes::columnar::{
    self, ColumnarError, bit_width_u32, bit_width_u64, bitpack_decode_u32, bitpack_decode_u64,
    bitpack_encode_u32, bitpack_encode_u64, delta_bitpack_decode_i64, delta_bitpack_decode_u64,
    delta_bitpack_encode_i64, delta_bitpack_encode_u64, delta_decode_i32_in_place,
    delta_decode_i64_in_place, delta_decode_u32_in_place, delta_decode_u64_in_place,
    delta_encode_i32_in_place, delta_encode_i64_in_place, delta_encode_u32_in_place,
    delta_encode_u64_in_place, rle_bitpack_decode_u32, rle_bitpack_decode_u64,
    rle_bitpack_encode_u32, rle_bitpack_encode_u64, rle_decode_bytes, rle_encode_bytes,
    zigzag_decode_i32, zigzag_decode_i64, zigzag_encode_i32, zigzag_encode_i64,
};
use carbyne_bytes::{
    BitError, BitOrder, BitReader, BitWriter, ByteBuf, ByteReader, CStrError, InlineStr,
};
use carbyne_collections::ArenaCollectionsExt;
use carbyne_collections::{
    BitSet, CapError, DisjointError, FastBuildHasher, FastHasher, FixedVec, FullError, InlineVec,
    RingBuf, SlotKey,
};
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

fn assert_fused<I: FusedIterator>(mut it: I) -> bool {
    while it.next().is_some() {}
    it.next().is_none() && it.next().is_none()
}

#[derive(Debug, Clone, Copy)]
enum InlineVecOp {
    Push(u32),
    Insert(usize, u32),
    Pop,
    Remove(usize),
    SwapRemove(usize),
    RetainGe(u32),
}

#[derive(Debug, Clone, Copy)]
enum RingOp {
    Push(u64),
    Pop,
    Enqueue(usize, u64),
    Dequeue(usize),
    ConsumeFront(usize),
}

#[derive(Debug)]
struct DropItem<'a> {
    drops: &'a Cell<usize>,
    id: u64,
}

impl Drop for DropItem<'_> {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct NonCopy(u64);

#[derive(Debug)]
struct DropZst<'a>(&'a Cell<usize>);

impl Drop for DropZst<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

/// Pathological hasher that returns a constant hash to force 100% hash collisions.
#[derive(Debug, Clone, Copy)]
struct ConstBuildHasher(u64);

#[derive(Debug, Clone, Copy)]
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

// =============================================================================
// 1. FixedVec happy + sad paths
// =============================================================================
fn test_fixed_vec(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(64 * 1024, args).map_err(|_| 100)?;
    let mut arena = map.arena();

    // Stack construction & basic ops
    let mut stack_raw = [const { MaybeUninit::<u32>::uninit() }; 4];
    let mut sv = FixedVec::from_uninit_slice(&mut stack_raw);
    check(
        sv.is_empty() && sv.capacity() == 4 && sv.remaining() == 4,
        101,
    )?;

    check(sv.pop().is_none(), 102)?;
    check(sv.remove(0).is_none(), 103)?;
    check(sv.swap_remove(0).is_none(), 104)?;

    let _ = sv.try_push(10).map_err(|_| 105)?;
    let _ = sv.try_push(20).map_err(|_| 106)?;
    let _ = sv.try_push(30).map_err(|_| 107)?;
    let _ = sv.try_push(40).map_err(|_| 108)?;
    check(sv.is_full(), 109)?;
    // Sad path: full push hands value back intact
    check(sv.try_push(99) == Err(FullError(99)), 110)?;
    check(sv.as_slice() == [10, 20, 30, 40], 111)?;

    // swap_remove & remove (happy + OOB sad)
    check(sv.swap_remove(4).is_none(), 112)?;
    check(sv.remove(4).is_none(), 113)?;
    check(sv.swap_remove(1) == Some(20), 114)?;
    check(sv.as_slice() == [10, 40, 30], 115)?;
    check(sv.remove(0) == Some(10), 116)?;
    check(sv.as_slice() == [40, 30], 117)?;
    check(sv.pop() == Some(30), 118)?;
    check(sv.pop() == Some(40), 119)?;
    check(sv.pop().is_none(), 120)?;

    // Batch ops + sad CapError leaves vec untouched
    check(sv.extend_copied(&[1, 2, 3]) == 3, 121)?;
    check(sv.try_extend_copied(&[4, 5]) == Err(CapError), 122)?;
    check(sv.as_slice() == [1, 2, 3], 123)?;
    check(sv.extend_copied(&[4, 5]) == 1, 124)?;
    check(sv.as_slice() == [1, 2, 3, 4], 125)?;

    sv.clear();
    let z = sv.try_extend_zeroed(3).map_err(|_| 126)?;
    check(z == [0, 0, 0], 127)?;
    check(sv.try_extend_zeroed(2) == Err(CapError), 128)?;
    let w = sv
        .try_extend_with(1, |i| u32::try_from(i + 77).unwrap_or(0))
        .map_err(|_| 129)?;
    check(w == [77], 130)?;

    // retain
    sv.retain(|x| *x != 0);
    check(sv.as_slice() == [77], 131)?;

    // Non-Copy Drop counting + FullError preservation + into_slice
    let drops = Cell::new(0usize);
    {
        let mut dv = arena.carve_vec::<DropItem<'_>>(3).map_err(|_| 132)?;
        let _ = dv
            .try_push(DropItem {
                drops: &drops,
                id: 1,
            })
            .map_err(|_| 133)?;
        let _ = dv
            .try_push(DropItem {
                drops: &drops,
                id: 2,
            })
            .map_err(|_| 134)?;
        let _ = dv
            .try_push(DropItem {
                drops: &drops,
                id: 3,
            })
            .map_err(|_| 135)?;
        let returned = dv
            .try_push(DropItem {
                drops: &drops,
                id: 4,
            })
            .err()
            .ok_or(136)?;
        check(returned.into_inner().id == 4, 137)?;
        check(drops.get() == 1, 138)?; // `returned` dropped here
        dv.truncate(2);
        check(drops.get() == 2, 139)?;
        let _ = dv.remove(0);
        check(drops.get() == 3, 140)?;
        let frozen = dv.into_slice();
        check(frozen.len() == 1 && frozen[0].id == 2, 141)?;
        check(drops.get() == 3, 142)?; // `into_slice` did not drop
    }

    check(drops.get() == 3, 143)?;

    // ZST with Drop
    let zst_drops = Cell::new(0usize);
    {
        let mut zv = arena.carve_vec::<DropZst<'_>>(5).map_err(|_| 144)?;
        let _ = zv
            .try_extend_with(5, |_| DropZst(&zst_drops))
            .map_err(|_| 145)?;
        check(zv.len() == 5 && zv.is_full(), 146)?;
        let _ = zv.pop();
        check(zst_drops.get() == 1, 147)?;
    }

    check(zst_drops.get() == 5, 148)?;

    // Zero-capacity & OOM
    let mut zv0 = arena.carve_vec::<u64>(0).map_err(|_| 149)?;
    check(zv0.is_empty() && zv0.is_full(), 150)?;
    check(zv0.try_push(1) == Err(FullError(1)), 151)?;
    let rem_before = arena.remaining();

    check(
        arena.carve_vec::<u64>(1_000_000).err() == Some(AllocError::OutOfMemory),
        152,
    )?;

    check(arena.remaining() == rem_before, 153)?;

    // try_extend_array + Borrow/BorrowMut/Ord/Hash traits
    let mut av_raw = [const { MaybeUninit::<u32>::uninit() }; 6];
    let mut av = FixedVec::from_uninit_slice(&mut av_raw);
    check(
        av.try_extend_array([10, 20, 30]) == Ok(&mut [10, 20, 30]),
        154,
    )?;

    check(av.try_extend_array([40, 50, 60, 70]) == Err(CapError), 155)?;
    check(av.as_slice() == [10, 20, 30], 156)?;
    BorrowMut::<[u32]>::borrow_mut(&mut av)[1] = 25;
    check(Borrow::<[u32]>::borrow(&av) == [10, 25, 30], 157)?;
    let mut bv_raw = [const { MaybeUninit::<u32>::uninit() }; 4];
    let mut bv = FixedVec::from_uninit_slice(&mut bv_raw);
    let _ = bv.try_extend_array([10, 25, 31]);
    check(av < bv && av.cmp(&bv) == Ordering::Less, 158)?;
    let bh = FastBuildHasher::with_seed(123);

    check(
        bh.hash_one(&av) == bh.hash_one([10u32, 25, 30].as_slice()),
        159,
    )?;

    Ok(())
}

// =============================================================================
// 2. RingBuf happy + sad paths + usize::MAX wraparound
// =============================================================================
fn test_ring_buf(args: &ProcessArgs) -> Result<(), i32> {
    let drops = Cell::new(0usize);
    let mut map = MemoryMap::new(64 * 1024, args).map_err(|_| 200)?;
    let mut arena = map.arena();

    // Non-power-of-two rejected
    let mut bad = [const { MaybeUninit::<u32>::uninit() }; 3];
    check(RingBuf::from_uninit_slice(&mut bad).is_none(), 201)?;

    // Zero-capacity ring
    let mut r0 = arena.carve_ring::<u32>(0).map_err(|_| 202)?;
    check(r0.capacity() == 0 && r0.is_empty() && r0.is_full(), 203)?;
    check(r0.try_push(1) == Err(FullError(1)), 204)?;
    check(r0.pop().is_none(), 205)?;

    // Rounding up to power-of-two + 100% slot usability
    let mut rb = arena.carve_ring::<u32>(5).map_err(|_| 206)?;
    check(rb.capacity() == 8, 207)?;

    // Test usize::MAX counter wraparound!
    check(rb.__set_empty_cursor(usize::MAX - 2), 208)?;
    for i in 0u32..8 {
        rb.try_push(100 + i).map_err(|_| 209)?;
    }

    check(rb.is_full() && rb.len() == 8 && rb.remaining() == 0, 210)?;
    check(rb.try_push(999) == Err(FullError(999)), 211)?;
    check(rb.front() == Some(&100) && rb.back() == Some(&107), 212)?;
    check(rb.get(8).is_none(), 213)?;

    let (s1, s2) = rb.as_slices();
    check(s1.len() + s2.len() == 8, 214)?;
    check(
        s1 == [100, 101, 102] && s2 == [103, 104, 105, 106, 107],
        215,
    )?;

    // Batch dequeue across wrap boundary
    let mut out = [0u32; 5];
    check(rb.dequeue_copied(&mut out) == 5, 216)?;
    check(out == [100, 101, 102, 103, 104], 217)?;
    check(rb.len() == 3, 218)?;

    // Batch enqueue across wrap boundary + CapError sad path
    check(
        rb.try_enqueue_copied(&[1, 2, 3, 4, 5, 6]) == Err(CapError),
        219,
    )?;

    check(rb.len() == 3, 220)?;
    rb.try_enqueue_copied(&[200, 201, 202, 203, 204])
        .map_err(|_| 221)?;
    check(rb.is_full(), 222)?;

    let mut out2 = [0u32; 8];
    check(rb.dequeue_copied(&mut out2) == 8, 223)?;
    check(out2 == [105, 106, 107, 200, 201, 202, 203, 204], 224)?;
    check(rb.is_empty(), 225)?;

    // Non-Copy exact Drop counting on RingBuf
    {
        let mut dr = arena.carve_ring::<DropItem<'_>>(4).map_err(|_| 226)?;
        check(dr.__set_empty_cursor(usize::MAX - 1), 227)?;
        for id in 0..4 {
            dr.try_push(DropItem { drops: &drops, id })
                .map_err(|_| 228)?;
        }

        check(dr.consume_front(2) == 2 && drops.get() == 2, 229)?;
        let popped = dr.pop();
        check(popped.is_some() && drops.get() == 2, 230)?;
        drop(popped);
        check(drops.get() == 3, 231)?;
    }

    check(drops.get() == 4, 232)?;

    // Non-Copy (without Drop) `dequeue_uninit`
    let mut ncr = arena.carve_ring::<NonCopy>(4).map_err(|_| 232)?;
    check(ncr.__set_empty_cursor(usize::MAX - 1), 233)?;
    for i in 10..14 {
        ncr.try_push(NonCopy(i)).map_err(|_| 234)?;
    }

    let mut nc_out = [const { MaybeUninit::<NonCopy>::uninit() }; 4];
    let slice = ncr.dequeue_uninit(&mut nc_out);
    check(
        slice == [NonCopy(10), NonCopy(11), NonCopy(12), NonCopy(13)],
        235,
    )?;

    check(ncr.is_empty(), 236)?;

    // Overflowing capacity request
    check(
        arena.carve_ring::<u64>(usize::MAX).err() == Some(AllocError::LayoutOverflow),
        237,
    )?;

    // RingBuf PartialEq / Eq across wrapped vs contiguous storage
    let mut eq_a = arena.carve_ring::<u32>(4).map_err(|_| 238)?;
    let mut eq_b = arena.carve_ring::<u32>(8).map_err(|_| 239)?;
    check(eq_a.__set_empty_cursor(3), 240)?;

    for x in [11u32, 22, 33, 44] {
        eq_a.try_push(x).map_err(|_| 241)?;
        eq_b.try_push(x).map_err(|_| 242)?;
    }

    check(eq_a == eq_b, 243)?;
    let _ = eq_b.pop();
    check(eq_a != eq_b, 244)?;

    Ok(())
}

// =============================================================================
// 3. BitSet happy + sad paths + non-64-multiple tails
// =============================================================================
fn test_bit_set(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(64 * 1024, args).map_err(|_| 300)?;
    let mut arena = map.arena();

    // Too-small backing rejected
    let mut small = [0u64; 1];
    check(BitSet::from_words_cleared(&mut small, 65).is_none(), 301)?;

    // Edge bit lengths: 0, 1, 63, 64, 65, 100
    for &blen in &[0usize, 1, 63, 64, 65, 100] {
        let mut bs = arena.carve_bitset(blen).map_err(|_| 302)?;
        check(
            bs.len() == blen && bs.is_empty() && bs.count_ones() == 0,
            303,
        )?;

        check(bs.count_zeros() == blen, 304)?;
        check(bs.try_set(blen) == Err(CapError), 305)?;
        check(!bs.contains(blen), 306)?;

        bs.fill_all();
        check(bs.count_ones() == blen && bs.is_full(), 307)?;
        check(bs.first_zero().is_none(), 308)?;

        if blen > 0 {
            check(bs.first_one() == Some(0), 309)?;
        } else {
            check(bs.first_one().is_none(), 310)?;
        }

        // Unused high bits in last word MUST be zero
        if blen % 64 != 0 {
            let last = *bs.as_words().last().ok_or(311)?;
            check((last >> (blen % 64)) == 0, 312)?;
        }

        bs.clear_all();
        check(bs.is_empty(), 313)?;
    }

    // Batch claim_next_zeros & release_batch
    let mut bs = arena.carve_bitset(100).map_err(|_| 314)?;
    let mut batch = [0u32; 70];
    let n1 = bs.claim_next_zeros(&mut batch);
    check(n1 == 70, 315)?;
    for (i, &id) in batch.iter().enumerate() {
        check(id as usize == i && bs.contains(i), 316)?;
    }

    let n2 = bs.claim_next_zeros(&mut batch);
    check(n2 == 30 && bs.is_full(), 317)?;
    check(bs.claim_next_zeros(&mut batch) == 0, 318)?;

    bs.release_batch(&[5, 64, 99, 100, 999]);
    check(bs.count_zeros() == 3, 319)?;
    let mut reclaimed = [0u32; 4];
    check(bs.claim_next_zeros(&mut reclaimed) == 3, 320)?;
    check(reclaimed[..3] == [5, 64, 99], 321)?;

    // Set operations
    let mut a = arena.carve_bitset(70).map_err(|_| 322)?;
    let mut b = arena.carve_bitset(70).map_err(|_| 323)?;
    let _ = a.set(1);
    let _ = a.set(65);
    let _ = b.set(65);
    let _ = b.set(69);
    a.union_with(&b);

    check(
        a.count_ones() == 3 && a.contains(1) && a.contains(65) && a.contains(69),
        324,
    )?;

    a.intersect_with(&b);
    check(
        a.count_ones() == 2 && !a.contains(1) && a.contains(65) && a.contains(69),
        325,
    )?;

    a.difference_with(&b);
    check(a.is_empty(), 326)?;

    // Multi-word 4-chunk release_batch + partial tail word + PartialEq/Eq + FusedIterator
    let mut mbs = arena.carve_bitset(200).map_err(|_| 327)?;
    let mut mbs2 = arena.carve_bitset(200).map_err(|_| 328)?;
    mbs.fill_all();
    mbs2.fill_all();
    check(mbs == mbs2, 329)?;

    let rel_ids = [
        0u32, 1, 2, 3, // 4 in full word 0
        63, 64, 65, 66, // crosses word 0 -> word 1
        128, 130, 140, 191, // 4 in full word 2
        192, 195, 199, 200, // 3 in partial tail word 3 + 1 OOB (200)
        999, // remainder OOB
    ];

    mbs.release_batch(&rel_ids);
    check(mbs != mbs2, 330)?;
    check(mbs.count_zeros() == 15, 331)?;

    for &id in &rel_ids {
        if (id as usize) < 200 {
            check(!mbs.contains(id as usize), 332)?;
        }
    }

    check(
        assert_fused(mbs.iter_ones()) && assert_fused(mbs.iter_zeros()),
        333,
    )?;

    Ok(())
}

// =============================================================================
// 4. SlotMap & SlotKey ABA immunity + disjoint mut + Drop counting
// =============================================================================
fn test_slot_map(args: &ProcessArgs) -> Result<(), i32> {
    let drops = Cell::new(0usize);
    let clear_drops = Cell::new(0usize);
    let mut map = MemoryMap::new(64 * 1024, args).map_err(|_| 400)?;
    let mut arena = map.arena();

    // SlotKey raw u64 encoding sad paths
    check(SlotKey::from_u64(0).is_none(), 401)?;
    check(SlotKey::from_u64(2u64 << 32).is_none(), 402)?; // even generation rejected

    let mut sm = arena.carve_slot_map::<u64>(4).map_err(|_| 403)?;
    check(
        sm.is_empty() && sm.capacity() == 4 && sm.remaining() == 4,
        404,
    )?;

    // ABA lifecycle
    let ka = sm.try_insert(111).map_err(|_| 405)?;
    check(SlotKey::from_u64(ka.to_u64()) == Some(ka), 406)?;
    check(sm.get(ka) == Some(&111), 407)?;
    check(sm.remove(ka) == Some(111), 408)?;
    check(sm.get(ka).is_none() && sm.remove(ka).is_none(), 409)?;

    let kb = sm.try_insert(222).map_err(|_| 410)?;
    check(
        kb.index() == ka.index() && kb.generation() != ka.generation(),
        411,
    )?;

    check(sm.get(ka).is_none(), 412)?; // ABA blocked!
    check(sm.get(kb) == Some(&222), 413)?;

    // Fill to capacity & verify FullError preserves value
    let kc = sm.try_insert(333).map_err(|_| 414)?;
    let kd = sm.try_insert(444).map_err(|_| 415)?;
    let ke = sm.try_insert(555).map_err(|_| 416)?;
    check(sm.is_full(), 417)?;
    check(sm.try_insert(666) == Err(FullError(666)), 418)?;

    // get_disjoint_mut happy + DuplicateKey + InvalidKey
    check(
        sm.get_disjoint_mut([kb, kb]).err() == Some(DisjointError::DuplicateKey),
        419,
    )?;

    check(
        sm.get_disjoint_mut([kb, ka]).err() == Some(DisjointError::InvalidKey),
        420,
    )?;

    {
        let [rb, rd] = sm.get_disjoint_mut([kb, kd]).map_err(|_| 421)?;
        *rb += 1;
        *rd += 1;
    }

    check(sm.get(kb) == Some(&223) && sm.get(kd) == Some(&445), 422)?;

    // Batch remove + batch insert
    check(sm.remove_batch(&[ka, kb, kc, kb]) == 2, 423)?;
    check(sm.len() == 2, 424)?;
    let mut batch_keys = [const { MaybeUninit::<SlotKey>::uninit() }; 3];

    check(
        sm.insert_batch_with(&mut batch_keys, |i| i as u64).is_err(),
        425,
    )?;

    check(sm.len() == 2, 426)?; // transactional!
    let inserted = sm
        .insert_batch_with(&mut batch_keys[..2], |i| 700 + i as u64)
        .map_err(|_| 427)?;
    check(inserted.len() == 2 && sm.is_full(), 428)?;
    let _ = ke;

    // Drop counting & transactional OOM
    {
        let mut dsm = arena.carve_slot_map::<DropItem<'_>>(4).map_err(|_| 429)?;
        let k1 = dsm
            .try_insert(DropItem {
                drops: &drops,
                id: 1,
            })
            .map_err(|_| 430)?;
        let _k2 = dsm
            .try_insert(DropItem {
                drops: &drops,
                id: 2,
            })
            .map_err(|_| 431)?;
        let _ = dsm.remove(k1);
        check(drops.get() == 1, 432)?;
    }

    check(drops.get() == 2, 433)?;

    let rem_before = arena.remaining();
    check(
        arena.carve_slot_map::<[u64; 16]>(100_000).err() == Some(AllocError::OutOfMemory),
        434,
    )?;

    check(arena.remaining() == rem_before, 435)?;

    // Regression: SlotMap::clear() ABA immunity across both pre-removed and live-at-clear keys!
    {
        let mut csm = arena.carve_slot_map::<DropItem<'_>>(4).map_err(|_| 436)?;
        let pre_rm = csm
            .try_insert(DropItem {
                drops: &clear_drops,
                id: 10,
            })
            .map_err(|_| 437)?;
        let live_a = csm
            .try_insert(DropItem {
                drops: &clear_drops,
                id: 20,
            })
            .map_err(|_| 438)?;
        let live_b = csm
            .try_insert(DropItem {
                drops: &clear_drops,
                id: 30,
            })
            .map_err(|_| 439)?;
        check(csm.remove(pre_rm).is_some() && clear_drops.get() == 1, 440)?;

        csm.clear();
        check(
            csm.is_empty() && csm.remaining() == 4 && clear_drops.get() == 3,
            441,
        )?;

        // Repeated clear on empty map must not corrupt free_stack or generations
        csm.clear();
        check(csm.is_empty() && csm.remaining() == 4, 442)?;

        let mut post_keys = [const { MaybeUninit::<SlotKey>::uninit() }; 4];
        let fresh = csm
            .insert_batch_with(&mut post_keys, |i| DropItem {
                drops: &clear_drops,
                id: 100 + i as u64,
            })
            .map_err(|_| 443)?;
        for &fk in &*fresh {
            check(
                fk != pre_rm
                    && fk != live_a
                    && fk != live_b
                    && SlotKey::from_u64(fk.to_u64()) == Some(fk),
                444,
            )?;
        }

        check(
            csm.get(pre_rm).is_none()
                && csm.get(live_a).is_none()
                && csm.get(live_b).is_none()
                && csm.remove(live_a).is_none(),
            445,
        )?;

        let fk0 = fresh[0];
        let fk1 = fresh[1];
        check(csm.remove_batch(&[live_a, fk0, fk0, fk1]) == 2, 446)?;
        check(clear_drops.get() == 5 && csm.len() == 2, 447)?;

        check(
            assert_fused(csm.iter()) && assert_fused(csm.iter_mut()),
            448,
        )?;
    }

    // A slot whose generation would wrap is retired by every removal path, so its first key
    // can never resolve again.
    {
        let mut wsm = arena.carve_slot_map::<u64>(4).map_err(|_| 449)?;
        for path in 0u32..4 {
            let first = wsm.try_insert(7).map_err(|_| 450)?;
            let last = wsm.__age_to_last_generation(first).ok_or(451)?;
            check(wsm.get(first).is_none() && wsm.get(last) == Some(&7), 452)?;

            let removed = match path {
                0 => usize::from(wsm.remove(last).is_some()),
                1 => wsm.remove_batch(&[last]),
                2 => wsm.remove_batch_if(&[last], |_| true, |_, _, _| {}),
                _ => wsm.remove_by_raw_with(&[last.to_u64()], |raw| *raw, |_| {}),
            };

            check(removed == 1 && wsm.is_empty(), 453)?;
            check(wsm.remaining() == 3 - path, 454)?;
            check(wsm.get(first).is_none() && wsm.get(last).is_none(), 455)?;
        }

        check(wsm.try_insert(8) == Err(FullError(8)), 456)?;
    }

    Ok(())
}

// =============================================================================
// 5. FixedTable: 0x00 virgin startup, collisions, tombstone rehash_in_place
// =============================================================================
fn test_fixed_table(args: &ProcessArgs) -> Result<(), i32> {
    let drops = Cell::new(0usize);
    let mut map = MemoryMap::new(256 * 1024, args).map_err(|_| 500)?;
    let mut arena = map.arena();

    // Zero-capacity table
    let mut t0 = arena.carve_table::<u64, u64>(0, 0x1234).map_err(|_| 501)?;
    check(t0.is_empty() && t0.is_full() && t0.get(&1).is_none(), 502)?;
    check(t0.try_insert(1, 2) == Err(FullError((1, 2))), 503)?;
    check(t0.remove(&1).is_none(), 504)?;

    // Basic ops + overwrite + full error
    let mut t = arena
        .carve_table::<u64, u64>(14, 0xdead_beef)
        .map_err(|_| 505)?;
    check(t.buckets() == 16 && t.capacity() == 14, 506)?;
    for i in 0u64..14 {
        check(t.try_insert(i, i * 10) == Ok(None), 507)?;
    }

    check(t.is_full(), 508)?;
    // Overwriting existing key when full MUST succeed!
    check(t.try_insert(7, 777) == Ok(Some(70)), 509)?;
    // Inserting new key when full returns FullError((k, v))
    check(t.try_insert(99, 999) == Err(FullError((99, 999))), 510)?;
    check(t.get(&7) == Some(&777), 511)?;

    // Pathological 100% hash-collision storm across 2+ SIMD groups + tombstone rehash_in_place
    let mut ct = arena
        .carve_table_with_hasher::<u64, u64, _>(28, ConstBuildHasher(0xabcd_0000_0000_0005))
        .map_err(|_| 512)?;
    check(ct.buckets() == 32, 513)?;

    // Fill 28 colliding keys, then churn insert/remove to force multiple rehash_in_place cycles
    let churn_rounds = if cfg!(miri) { 16u64 } else { 200u64 };
    for i in 0u64..28 {
        check(ct.try_insert(i, i + 1000) == Ok(None), 514)?;
    }

    for round in 0u64..churn_rounds {
        let evict = round;
        let add = round + 28;
        check(ct.remove(&evict) == Some(evict + 1000), 515)?;
        check(ct.try_insert(add, add + 1000) == Ok(None), 516)?;
        check(ct.len() == 28, 517)?;
    }

    for k in churn_rounds..(churn_rounds + 28) {
        check(ct.get(&k) == Some(&(k + 1000)), 518)?;
    }

    check(
        ct.get(&0).is_none() && ct.get(&(churn_rounds - 1)).is_none(),
        519,
    )?;

    // Deterministic iteration order with identical seeds
    let mut ta = arena.carve_table::<u64, u64>(32, 42).map_err(|_| 520)?;
    let mut tb = arena.carve_table::<u64, u64>(32, 42).map_err(|_| 521)?;
    for i in 0u64..32 {
        let _ = ta.try_insert(i * 13, i);
        let _ = tb.try_insert(i * 13, i);
    }

    let mut ia = ta.iter();
    let mut ib = tb.iter();
    for _ in 0..32 {
        check(ia.next() == ib.next(), 522)?;
    }

    // Drop counting + transactional OOM rollback
    {
        let mut dt = arena
            .carve_table::<u64, DropItem<'_>>(16, 7)
            .map_err(|_| 523)?;
        for i in 0u64..16 {
            let _ = dt.try_insert(
                i,
                DropItem {
                    drops: &drops,
                    id: i,
                },
            );
        }

        // Overwrite drops old value
        let old = dt
            .try_insert(
                3,
                DropItem {
                    drops: &drops,
                    id: 300,
                },
            )
            .map_err(|_| 524)?;
        check(old.is_some(), 525)?;
        drop(old);
        check(drops.get() == 1, 526)?;
        let _ = dt.remove(&4);
        check(drops.get() == 2, 527)?;
        dt.rehash_in_place();
        check(drops.get() == 2, 528)?;
    }

    check(drops.get() == 17, 529)?;

    let rem_before = arena.remaining();
    check(
        arena.carve_table::<u64, [u64; 32]>(100_000, 1).err() == Some(AllocError::OutOfMemory),
        530,
    )?;

    check(arena.remaining() == rem_before, 531)?;

    // Verify FastBuildHasher is explicitly seeded
    let bh = FastBuildHasher::with_seed(99);
    check(bh.seed() == 99, 532)?;

    // Regression: FastHasher non-collision on empty write, 7B vs 8B, zero streams, & signed ints
    {
        let mut h_raw = FastHasher::with_seed(77);
        let raw_fin = h_raw.finish();
        h_raw.write(b"");
        check(h_raw.finish() != raw_fin, 533)?;
        check(bh.hash_one(("a", "")) != bh.hash_one(("", "a")), 534)?;

        check(
            bh.hash_one([1u8, 2, 3, 4, 5, 6, 7].as_slice())
                != bh.hash_one([1u8, 2, 3, 4, 5, 6, 7, 7].as_slice()),
            535,
        )?;

        // Seed chosen so `state.wrapping_add(K1) == 0`; zero words must still change state!
        let zero_bh = FastBuildHasher::with_seed(0u64.wrapping_sub(0x9e37_79b9_7f4a_7c15));
        let hz1 = zero_bh.hash_one([0u64]);
        let hz2 = zero_bh.hash_one([0u64, 0u64]);
        let hz3 = zero_bh.hash_one([0u64, 0u64, 0u64]);
        check(hz1 != hz2 && hz2 != hz3 && hz1 != hz3, 536)?;

        let mut hs = FastHasher::with_seed(12345);
        hs.write_i8(-1);
        hs.write_i16(-2);
        hs.write_i32(-3);
        hs.write_i64(-4);
        hs.write_i128(-5);
        hs.write_isize(-6);
        let mut hu = FastHasher::with_seed(12345);
        hu.write_u8(u8::MAX);
        hu.write_u16(u16::MAX - 1);
        hu.write_u32(u32::MAX - 2);
        hu.write_u64(u64::MAX - 3);
        hu.write_u128(u128::MAX - 4);
        hu.write_usize(usize::MAX - 5);
        check(hs.finish() == hu.finish(), 537)?;

        // Every prefix length 0..=65 of repeating bytes must hash distinctly
        let sample = [0x5au8; 65];
        let mut hashes = [0u64; 66];
        for (len, slot) in hashes.iter_mut().enumerate() {
            let mut h = FastHasher::with_seed(0xfeed_cafe);
            h.write(&sample[..len]);
            *slot = h.finish();
        }

        for i in 0..hashes.len() {
            for j in (i + 1)..hashes.len() {
                check(hashes[i] != hashes[j], 538)?;
            }
        }
    }

    // Heterogeneous lookup on FixedTable<FixedStr, u64> via &str (`Borrow<str>`) + clear() with tombstones
    {
        let mut str_tbl = arena
            .carve_table::<carbyne_bytes::FixedStr<'_>, u64>(8, 0x7777)
            .map_err(|_| 539)?;
        let mut k1 = arena.carve_str(16).map_err(|_| 540)?;
        k1.try_push_str("alpha").map_err(|_| 541)?;
        let mut k2 = arena.carve_str(16).map_err(|_| 542)?;
        k2.try_push_str("beta").map_err(|_| 543)?;
        check(str_tbl.try_insert(k1, 10) == Ok(None), 544)?;
        check(str_tbl.try_insert(k2, 20) == Ok(None), 545)?;

        check(
            str_tbl.contains_key("alpha") && str_tbl.get("alpha") == Some(&10),
            546,
        )?;

        if let Some(v) = str_tbl.get_mut("beta") {
            *v = 25;
        }

        check(str_tbl.remove("beta") == Some(25), 547)?;
        str_tbl.clear();
        check(str_tbl.is_empty() && str_tbl.get("alpha").is_none(), 548)?;

        check(
            assert_fused(str_tbl.iter()) && assert_fused(str_tbl.iter_mut()),
            549,
        )?;
    }

    Ok(())
}

// =============================================================================
// 6. ByteBuf, ByteReader & FixedStr happy + sad paths
// =============================================================================
fn test_bytes_and_str(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(64 * 1024, args).map_err(|_| 600)?;
    let mut arena = map.arena();
    let mut scratch = arena
        .carve_scratch(4096, Align::CACHE_LINE)
        .map_err(|_| 601)?;

    {
        let mut sc = scratch.scope();
        let mut bb = sc.carve_byte_buf(256).map_err(|_| 602)?;

        // Endian roundtrip
        bb.put_u8(0xAB).map_err(|_| 603)?;
        bb.put_i8(-42).map_err(|_| 604)?;
        bb.put_u16_le(0x1234).map_err(|_| 605)?;
        bb.put_u16_be(0x5678).map_err(|_| 606)?;
        bb.put_u32_le(0xdead_beef).map_err(|_| 607)?;
        bb.put_u32_be(0xcafe_babe).map_err(|_| 608)?;
        bb.put_u64_le(0x0123_4567_89ab_cdef).map_err(|_| 609)?;
        bb.put_u64_be(0xfedc_ba98_7654_3210).map_err(|_| 610)?;
        bb.put_u128_le(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210)
            .map_err(|_| 611)?;
        bb.put_u128_be(0x1111_2222_3333_4444_5555_6666_7777_8888)
            .map_err(|_| 612)?;

        let mut r = ByteReader::new(bb.as_bytes());
        check(r.read_u8() == Some(0xAB), 613)?;
        check(r.read_i8() == Some(-42), 614)?;
        check(r.read_u16_le() == Some(0x1234), 615)?;
        check(r.read_u16_be() == Some(0x5678), 616)?;
        check(r.read_u32_le() == Some(0xdead_beef), 617)?;
        check(r.read_u32_be() == Some(0xcafe_babe), 618)?;
        check(r.read_u64_le() == Some(0x0123_4567_89ab_cdef), 619)?;
        check(r.read_u64_be() == Some(0xfedc_ba98_7654_3210), 620)?;

        check(
            r.read_u128_le() == Some(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210),
            621,
        )?;

        check(
            r.read_u128_be() == Some(0x1111_2222_3333_4444_5555_6666_7777_8888),
            622,
        )?;

        check(r.is_empty(), 623)?;
        // Sad path: reading past EOF returns None without panicking
        check(
            r.read_u8().is_none() && r.read_u64_le().is_none() && !r.skip(1),
            624,
        )?;

        // Decimal & hex LUT formatting
        bb.clear();
        check(bb.put_dec_u64(0) == Ok(&b"0"[..]), 625)?;
        bb.clear();
        check(bb.put_dec_u64(9) == Ok(&b"9"[..]), 626)?;
        bb.clear();
        check(bb.put_dec_u64(10) == Ok(&b"10"[..]), 627)?;
        bb.clear();
        check(bb.put_dec_u64(99) == Ok(&b"99"[..]), 628)?;
        bb.clear();
        check(bb.put_dec_u64(100) == Ok(&b"100"[..]), 629)?;
        bb.clear();

        check(
            bb.put_dec_u64(u64::MAX) == Ok(&b"18446744073709551615"[..]),
            630,
        )?;

        bb.clear();
        check(
            bb.put_dec_i64(i64::MIN) == Ok(&b"-9223372036854775808"[..]),
            631,
        )?;

        bb.clear();
        check(bb.put_dec_i64(-1) == Ok(&b"-1"[..]), 632)?;
        bb.clear();
        check(bb.put_hex_u64(0) == Ok(&b"0"[..]), 633)?;
        bb.clear();
        check(bb.put_hex_u64(0xdead_beef) == Ok(&b"deadbeef"[..]), 634)?;
        bb.clear();

        check(
            bb.put_hex_upper_u64(u64::MAX) == Ok(&b"FFFFFFFFFFFFFFFF"[..]),
            635,
        )?;

        // CStr builder (happy + interior NUL at many offsets + capacity exceeded)
        bb.clear();
        let cstr = bb
            .put_cstr_from_bytes(b"/var/lib/carbyne/wal")
            .map_err(|_| 636)?;
        check(cstr.to_bytes() == b"/var/lib/carbyne/wal", 637)?;

        check(
            bb.put_cstr_from_bytes(b"abc\0def") == Err(CStrError::InteriorNul),
            638,
        )?;

        // Test SIMD interior NUL detection across lengths 1..=90
        let mut probe_buf = [b'x'; 90];
        #[cfg(miri)]
        let nul_positions: &[usize] = &[0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 89];
        #[cfg(not(miri))]
        let nul_positions: &[usize] = &[
            0, 1, 2, 3, 7, 8, 14, 15, 16, 17, 23, 30, 31, 32, 33, 47, 48, 49, 62, 63, 64, 65, 79,
            80, 88, 89,
        ];

        for &pos in nul_positions {
            probe_buf[pos] = 0;
            check(
                bb.put_cstr_from_bytes(&probe_buf[..=pos]) == Err(CStrError::InteriorNul),
                639,
            )?;

            probe_buf[pos] = b'x';
        }

        let mut tiny = sc.carve_byte_buf(4).map_err(|_| 640)?;
        check(
            tiny.put_cstr_from_bytes(b"1234") == Err(CStrError::CapacityExceeded),
            641,
        )?;

        check(tiny.is_empty(), 642)?;

        // ByteReader read_until & read_cstr (happy + sad)
        let mut r2 = ByteReader::new(b"alpha:beta\0gamma");
        check(r2.read_until(b':') == Some(&b"alpha"[..]), 643)?;
        check(
            r2.read_cstr().map(core::ffi::CStr::to_bytes) == Some(&b"beta"[..]),
            644,
        )?;

        check(r2.read_until(b':').is_none(), 645)?; // unchanged
        check(r2.read_cstr().is_none(), 646)?; // unchanged
        check(r2.as_slice() == b"gamma", 647)?;

        // FixedStr UTF-8 invariants
        let mut fs = sc.carve_str(16).map_err(|_| 648)?;
        fs.try_push_str("hi ").map_err(|_| 649)?;
        fs.try_push_char('🦀').map_err(|_| 650)?; // 4 bytes (total 7)
        check(fs.as_str() == "hi 🦀" && fs.len() == 7, 651)?;
        // Reject mid-char truncate
        check(!fs.truncate(4), 652)?;
        check(fs.len() == 7, 653)?;
        check(fs.truncate(3), 654)?;
        check(fs.as_str() == "hi ", 655)?;
        // Truncated push stops cleanly at UTF-8 char boundary
        let mut small_str = sc.carve_str(5).map_err(|_| 656)?;
        check(small_str.push_str_truncated("ab🦀") == 2, 657)?; // 2 + 4 > 5 -> stops at 2
        check(small_str.as_str() == "ab", 658)?;
        let _ = write!(fs, "ok");
        check(fs.as_str() == "hi ok", 659)?;
        let frozen = fs.into_str();
        check(frozen == "hi ok", 660)?;

        // i128 roundtrip + ByteBuf spare_capacity_mut / set_len + exhaustive decimal boundaries
        bb.clear();
        bb.put_i128_le(i128::MIN).map_err(|_| 661)?;
        bb.put_i128_be(i128::MAX).map_err(|_| 662)?;
        bb.put_i128_le(-1).map_err(|_| 663)?;
        let mut ir = ByteReader::new(bb.as_bytes());
        check(ir.read_i128_le() == Some(i128::MIN), 664)?;
        check(ir.read_i128_be() == Some(i128::MAX), 665)?;
        check(ir.read_i128_le() == Some(-1) && ir.is_empty(), 666)?;

        bb.clear();
        let spare = bb.spare_capacity_mut();
        let _ = spare[0].write(b'R');
        let _ = spare[1].write(b'C');

        #[allow(unsafe_code)]
        // SAFETY: First 2 bytes of `bb` were initialized via `spare_capacity_mut()`.
        unsafe {
            bb.set_len(2);
        }

        check(bb.as_bytes() == b"RC", 667)?;

        // Verify 10^k boundaries (k = 0..=19) against core::fmt::Write + exact CapError bounds
        #[cfg(miri)]
        let pow10_exponents: &[u32] = &[0, 1, 2, 9, 19];
        #[cfg(not(miri))]
        let pow10_exponents: &[u32] = &[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        ];

        for &exp_k in pow10_exponents {
            let pow10 = 10u64.saturating_pow(exp_k);
            for cand in [pow10.saturating_sub(1), pow10, pow10.saturating_add(1)] {
                let mut ref_raw = [const { MaybeUninit::<u8>::uninit() }; 24];
                let mut ref_str = carbyne_bytes::FixedStr::from_uninit_slice(&mut ref_raw);
                let _ = write!(ref_str, "{cand}");
                let exp = ref_str.as_bytes();

                bb.clear();
                let formatted = bb.put_dec_u64(cand).map_err(|_| 668)?;
                check(formatted == exp && bb.as_bytes() == exp, 669)?;

                let mut tight_raw = [const { MaybeUninit::<u8>::uninit() }; 24];
                {
                    let mut too_small = ByteBuf::from_uninit_slice(&mut tight_raw[..exp.len() - 1]);
                    check(
                        too_small.put_dec_u64(cand) == Err(CapError) && too_small.is_empty(),
                        670,
                    )?;
                }

                let mut exact = ByteBuf::from_uninit_slice(&mut tight_raw[..exp.len()]);
                check(
                    exact.put_dec_u64(cand) == Ok(exp) && exact.remaining() == 0,
                    671,
                )?;
            }
        }

        // FixedStr DerefMut + BorrowMut<str>
        let mut mut_s = sc.carve_str(8).map_err(|_| 672)?;
        mut_s.try_push_str("rust").map_err(|_| 673)?;
        mut_s.make_ascii_uppercase();
        BorrowMut::<str>::borrow_mut(&mut mut_s).make_ascii_lowercase();
        check(Borrow::<str>::borrow(&mut_s) == "rust", 674)?;
    }

    Ok(())
}

// =============================================================================
// 7. Differential Property & Swarm Fuzz Tests (multi-capacity across debug/release/Miri)
// =============================================================================
fn test_differential_fuzz(
    args: &ProcessArgs,
    runner: &mut carbyne_prop::PropRunner,
) -> Result<(), i32> {
    let map_bytes = if cfg!(miri) { 32 * 1024 } else { 128 * 1024 };
    let scratch_bytes = if cfg!(miri) { 16 * 1024 } else { 64 * 1024 };
    let mut map = MemoryMap::new(map_bytes, args).map_err(|_| 700)?;
    let mut arena = map.arena();
    let mut scratch = arena
        .carve_scratch(scratch_bytes, Align::CACHE_LINE)
        .map_err(|_| 701)?;

    let ops: usize = if cfg!(miri) {
        16
    } else if cfg!(debug_assertions) {
        250
    } else {
        600
    };
    let default_cases: u32 = if cfg!(debug_assertions) { 15 } else { 30 };

    let vec_caps = [1usize, 8, 16, 32];
    let ring_caps = [1usize, 2, 8, 16, 32];
    let bit_lens = [1usize, 63, 64, 65, 128, 137, 200];
    let slot_caps = [1u32, 8, 16, 24];
    let table_caps = [1usize, 7, 14, 28, 56];

    let mut seed_idx = 0usize;
    runner
        .check("collections_differential_fuzz", default_cases, 2, |rng| {
            let seed = seed_idx;
            seed_idx += 1;
            let mut sc = scratch.scope();

            // A) FixedVec vs reference array across varying capacities
            {
                const MAX_CAP: usize = 32;
                let cap = vec_caps[seed % vec_caps.len()];
                let mut vec = sc.carve_vec::<u64>(cap).map_err(|_| 702)?;
                let mut model = [0u64; MAX_CAP];
                let mut mlen = 0usize;

                for _ in 0..ops {
                    match rng.range_usize(7) {
                        0 => {
                            let v = rng.next_u64();
                            let res = vec.try_push(v);
                            if mlen < cap {
                                check(res.is_ok(), 703)?;
                                model[mlen] = v;
                                mlen += 1;
                            } else {
                                check(res == Err(FullError(v)), 704)?;
                            }
                        }
                        1 => {
                            let got = vec.pop();
                            if mlen > 0 {
                                mlen -= 1;
                                check(got == Some(model[mlen]), 705)?;
                            } else {
                                check(got.is_none(), 706)?;
                            }
                        }
                        2 => {
                            let idx = rng.range_usize(mlen + 2);
                            let got = vec.swap_remove(idx);
                            if idx < mlen {
                                let exp = model[idx];
                                mlen -= 1;
                                model[idx] = model[mlen];
                                check(got == Some(exp), 707)?;
                            } else {
                                check(got.is_none(), 708)?;
                            }
                        }
                        3 => {
                            let idx = rng.range_usize(mlen + 2);
                            let got = vec.remove(idx);
                            if idx < mlen {
                                let exp = model[idx];
                                let mut j = idx;
                                while j + 1 < mlen {
                                    model[j] = model[j + 1];
                                    j += 1;
                                }

                                mlen -= 1;
                                check(got == Some(exp), 709)?;
                            } else {
                                check(got.is_none(), 710)?;
                            }
                        }
                        4 => {
                            let batch_len = rng.range_usize(8);
                            let mut batch = [0u64; 8];
                            for b in &mut batch[..batch_len] {
                                *b = rng.next_u64();
                            }

                            let copied = vec.extend_copied(&batch[..batch_len]);
                            let exp = batch_len.min(cap - mlen);
                            check(copied == exp, 711)?;
                            model[mlen..mlen + exp].copy_from_slice(&batch[..exp]);
                            mlen += exp;
                        }
                        5 => {
                            let new_len = rng.range_usize(cap + 4);
                            vec.truncate(new_len);
                            if new_len < mlen {
                                mlen = new_len;
                            }
                        }
                        _ => {
                            vec.retain(|x| (*x & 1) == 0);
                            let mut w = 0usize;
                            for r in 0..mlen {
                                if (model[r] & 1) == 0 {
                                    model[w] = model[r];
                                    w += 1;
                                }
                            }

                            mlen = w;
                        }
                    }

                    check(vec.as_slice() == &model[..mlen], 712)?;
                }
            }

            // B) RingBuf vs linear model across power-of-two capacities
            {
                const MAX_CAP: usize = 32;
                let cap = ring_caps[seed % ring_caps.len()];
                let mut rb = sc.carve_ring::<u64>(cap).map_err(|_| 713)?;
                let mut model = [0u64; MAX_CAP];
                let mut mlen = 0usize;

                for _ in 0..ops {
                    match rng.range_usize(5) {
                        0 => {
                            let v = rng.next_u64();
                            let res = rb.try_push(v);
                            if mlen < cap {
                                check(res.is_ok(), 714)?;
                                model[mlen] = v;
                                mlen += 1;
                            } else {
                                check(res == Err(FullError(v)), 715)?;
                            }
                        }
                        1 => {
                            let got = rb.pop();
                            if mlen > 0 {
                                let exp = model[0];
                                model.copy_within(1..mlen, 0);
                                mlen -= 1;
                                check(got == Some(exp), 716)?;
                            } else {
                                check(got.is_none(), 717)?;
                            }
                        }
                        2 => {
                            let blen = rng.range_usize(10);
                            let mut batch = [0u64; 10];
                            for b in &mut batch[..blen] {
                                *b = rng.next_u64();
                            }

                            let enq = rb.enqueue_copied(&batch[..blen]);
                            let exp = blen.min(cap - mlen);
                            check(enq == exp, 718)?;
                            model[mlen..mlen + exp].copy_from_slice(&batch[..exp]);
                            mlen += exp;
                        }
                        3 => {
                            let want = rng.range_usize(10);
                            let mut out = [0u64; 10];
                            let deq = rb.dequeue_copied(&mut out[..want]);
                            let exp = want.min(mlen);
                            check(deq == exp && out[..deq] == model[..deq], 719)?;
                            model.copy_within(exp..mlen, 0);
                            mlen -= exp;
                        }
                        _ => {
                            let n = rng.range_usize(6);
                            let dropped = rb.consume_front(n);
                            let exp = n.min(mlen);
                            check(dropped == exp, 720)?;
                            model.copy_within(exp..mlen, 0);
                            mlen -= exp;
                        }
                    }

                    check(rb.len() == mlen, 721)?;
                    let (s1, s2) = rb.as_slices();
                    check(
                        s1 == &model[..s1.len()] && s2 == &model[s1.len()..mlen],
                        722,
                    )?;
                }
            }

            // C) BitSet vs bool model across word-aligned and partial-tail bit lengths
            {
                const MAX_BITS: usize = 200;
                let bits = bit_lens[seed % bit_lens.len()];
                let mut bs = sc.carve_bitset(bits).map_err(|_| 723)?;
                let mut model = [false; MAX_BITS];

                for _ in 0..(ops / 2) {
                    match rng.range_usize(4) {
                        0 => {
                            let b = rng.range_usize(bits);
                            let prev = bs.set(b);
                            check(prev == model[b], 724)?;
                            model[b] = true;
                        }
                        1 => {
                            let b = rng.range_usize(bits);
                            let prev = bs.clear_bit(b);
                            check(prev == model[b], 725)?;
                            model[b] = false;
                        }
                        2 => {
                            let want = rng.range_usize(16);
                            let mut out = [0u32; 16];
                            let got = bs.claim_next_zeros(&mut out[..want]);
                            let mut exp_count = 0usize;

                            for (i, m) in model.iter_mut().take(bits).enumerate() {
                                if !*m && exp_count < want {
                                    *m = true;
                                    check(out[exp_count] as usize == i, 726)?;
                                    exp_count += 1;
                                }
                            }

                            check(got == exp_count, 727)?;
                        }
                        _ => {
                            let mut ones = 0usize;
                            for (i, &m) in model.iter().take(bits).enumerate() {
                                check(bs.contains(i) == m, 728)?;
                                if m {
                                    ones += 1;
                                }
                            }

                            check(bs.count_ones() == ones, 729)?;
                        }
                    }
                }
            }

            // D) SlotMap vs reference model (ABA + LIFO reuse) across capacities
            {
                const MAX_CAP: usize = 24;
                let cap_u32 = slot_caps[seed % slot_caps.len()];
                let cap = cap_u32 as usize;
                let mut sm = sc.carve_slot_map::<u64>(cap_u32).map_err(|_| 730)?;
                let mut keys: [Option<(SlotKey, u64)>; MAX_CAP] = [None; MAX_CAP];
                let mut stale: [Option<SlotKey>; MAX_CAP] = [None; MAX_CAP];
                let mut stale_n = 0usize;

                for _ in 0..ops {
                    match rng.range_usize(4) {
                        0 => {
                            let v = rng.next_u64();
                            let live = keys[..cap].iter().filter(|x| x.is_some()).count();
                            let res = sm.try_insert(v);

                            if live < cap {
                                let k = res.map_err(|_| 731)?;
                                let slot =
                                    keys[..cap].iter_mut().find(|x| x.is_none()).ok_or(732)?;
                                *slot = Some((k, v));
                            } else {
                                check(res == Err(FullError(v)), 733)?;
                            }
                        }
                        1 => {
                            let idx = rng.range_usize(cap);
                            if let Some((k, exp)) = keys[idx].take() {
                                check(sm.remove(k) == Some(exp), 734)?;
                                stale[stale_n % cap] = Some(k);
                                stale_n += 1;
                            }
                        }
                        2 => {
                            let idx = rng.range_usize(cap);
                            if let Some((k, exp)) = keys[idx] {
                                check(sm.get(k) == Some(&exp), 735)?;
                            }
                        }
                        _ => {
                            if stale_n > 0
                                && let Some(sk) = stale[rng.range_usize(stale_n.min(cap))]
                            {
                                check(sm.get(sk).is_none(), 736)?;
                            }
                        }
                    }
                }
            }

            // E) FixedTable heavy tombstone-churn differential test across 1, 2, and 4 SIMD groups
            {
                const MAX_CAP: usize = 56;
                let cap = table_caps[seed % table_caps.len()];
                let key_domain = (cap * 2).max(4);
                let mut tbl = sc
                    .carve_table::<u64, u64>(cap, (seed as u64).wrapping_mul(0x9e37_79b9))
                    .map_err(|_| 737)?;
                let mut model: [Option<(u64, u64)>; MAX_CAP] = [None; MAX_CAP];
                let mut mlen = 0usize;

                for _ in 0..ops {
                    let key = rng.range_usize(key_domain) as u64;
                    match rng.range_usize(3) {
                        0 => {
                            let val = rng.next_u64();
                            let existing = model[..cap]
                                .iter_mut()
                                .find(|e| e.is_some_and(|(k, _)| k == key));
                            if let Some(Some((_, old_v))) = existing {
                                let prev = *old_v;
                                *old_v = val;
                                check(tbl.try_insert(key, val) == Ok(Some(prev)), 738)?;
                            } else if mlen < cap {
                                let slot =
                                    model[..cap].iter_mut().find(|e| e.is_none()).ok_or(739)?;
                                *slot = Some((key, val));
                                mlen += 1;
                                check(tbl.try_insert(key, val) == Ok(None), 740)?;
                            } else {
                                check(tbl.try_insert(key, val) == Err(FullError((key, val))), 741)?;
                            }
                        }
                        1 => {
                            let existing = model[..cap]
                                .iter_mut()
                                .find(|e| e.is_some_and(|(k, _)| k == key));
                            if let Some(slot) = existing {
                                let (_, exp) = slot.take().ok_or(742)?;
                                mlen -= 1;
                                check(tbl.remove(&key) == Some(exp), 743)?;
                            } else {
                                check(tbl.remove(&key).is_none(), 744)?;
                            }
                        }
                        _ => {
                            let exp = model[..cap].iter().find_map(|e| {
                                e.and_then(|(k, v)| if k == key { Some(v) } else { None })
                            });

                            check(tbl.get(&key).copied() == exp, 745)?;
                        }
                    }

                    check(tbl.len() == mlen, 746)?;
                }
            }
            Ok::<(), i32>(())
        })
        .map_err(|_| 747)?;

    // Dedicated shrinking model-based property for RingBuf across wrap-around boundaries.
    let ring_max_ops = if cfg!(miri) { 24usize } else { 128usize };
    runner
        .check_ops::<RingOp, 128, i32, _, _>(
            "ring_buf_model",
            64,
            3,
            RingOp::Pop,
            |rng, buf| {
                let len = rng.range_usize(ring_max_ops) + 1;
                for slot in buf.iter_mut().take(len) {
                    *slot = match rng.range_u32(5) {
                        0 => RingOp::Push(rng.next_u64()),
                        1 => RingOp::Pop,
                        2 => RingOp::Enqueue(rng.range_usize(10), rng.next_u64()),
                        3 => RingOp::Dequeue(rng.range_usize(10)),
                        _ => RingOp::ConsumeFront(rng.range_usize(6)),
                    };
                }
                len
            },
            |ops| {
                const CAP: usize = 16;
                let mut sc = scratch.scope();
                let mut rb = sc.carve_ring::<u64>(CAP).map_err(|_| 748)?;
                let mut model = [0u64; CAP];
                let mut mlen = 0usize;

                for &op in ops {
                    match op {
                        RingOp::Push(v) => {
                            let res = rb.try_push(v);
                            if mlen < CAP {
                                check(res.is_ok(), 749)?;
                                model[mlen] = v;
                                mlen += 1;
                            } else {
                                check(res == Err(FullError(v)), 750)?;
                            }
                        }
                        RingOp::Pop => {
                            let got = rb.pop();
                            if mlen > 0 {
                                let exp = model[0];
                                model.copy_within(1..mlen, 0);
                                mlen -= 1;
                                check(got == Some(exp), 751)?;
                            } else {
                                check(got.is_none(), 752)?;
                            }
                        }
                        RingOp::Enqueue(blen, base) => {
                            let mut batch = [0u64; 10];
                            for (i, b) in batch.iter_mut().take(blen).enumerate() {
                                *b = base.wrapping_add(i as u64);
                            }
                            let enq = rb.enqueue_copied(&batch[..blen]);
                            let exp = blen.min(CAP - mlen);
                            check(enq == exp, 753)?;
                            model[mlen..mlen + exp].copy_from_slice(&batch[..exp]);
                            mlen += exp;
                        }
                        RingOp::Dequeue(want) => {
                            let mut out = [0u64; 10];
                            let deq = rb.dequeue_copied(&mut out[..want]);
                            let exp = want.min(mlen);
                            check(deq == exp && out[..deq] == model[..deq], 754)?;
                            model.copy_within(exp..mlen, 0);
                            mlen -= exp;
                        }
                        RingOp::ConsumeFront(n) => {
                            let dropped = rb.consume_front(n);
                            let exp = n.min(mlen);
                            check(dropped == exp, 755)?;
                            model.copy_within(exp..mlen, 0);
                            mlen -= exp;
                        }
                    }

                    check(rb.len() == mlen, 756)?;
                    let (s1, s2) = rb.as_slices();
                    check(
                        s1 == &model[..s1.len()] && s2 == &model[s1.len()..mlen],
                        757,
                    )?;
                }
                Ok(())
            },
        )
        .map_err(|_| 758)
}

// =============================================================================
// 8. Hardware PROT_NONE Guard-Page Boundary & Zero-Page-Fault Tests
// =============================================================================
#[cfg(not(miri))]
#[inline(never)]
fn run_prefaulted_collections_pass(
    args: &ProcessArgs,
    out: &mut [u32; 64],
) -> Result<(u64, u64), i32> {
    let mut big_map = MemoryMap::new(4 * 1024 * 1024, args).map_err(|_| 815)?;
    let flt0 = carbyne_sys::page_fault_counts().map_err(|_| 816)?;
    {
        let mut a = big_map.arena();
        let mut bs = a.carve_bitset(65_536).map_err(|_| 817)?;
        let mut sm = a.carve_slot_map::<u64>(4_096).map_err(|_| 818)?;
        let mut tbl = a.carve_table::<u64, u64>(16_384, 0x9999).map_err(|_| 819)?;
        check(bs.claim_next_zeros(out) == 64, 820)?;
        let k = sm.try_insert(42).map_err(|_| 821)?;
        check(sm.get(k) == Some(&42), 822)?;
        check(tbl.try_insert(1, 2) == Ok(None), 823)?;
        check(tbl.get(&1) == Some(&2), 824)?;
    }

    let flt1 = carbyne_sys::page_fault_counts().map_err(|_| 825)?;
    Ok((
        flt1.minor.saturating_sub(flt0.minor),
        flt1.major.saturating_sub(flt0.major),
    ))
}

#[cfg(not(miri))]
fn test_guard_pages_and_zero_faults(args: &ProcessArgs) -> Result<(), i32> {
    // 1. Place ByteBuf / ByteReader / find_byte flush against trailing PROT_NONE guard page.
    let mut cfg = MapConfig::for_args(args);
    cfg.guard = GuardPolicy::Pages(1);
    cfg.huge_pages = HugePagePolicy::None;
    cfg.prefault = PrefaultPolicy::PopulateWrite;
    let mut map = MemoryMap::with_config(cfg.page_size, cfg).map_err(|_| 800)?;
    let mut arena = map.arena();
    let page_bytes = arena.remaining();
    let full_page = arena.alloc_zeroed::<u8>(page_bytes).map_err(|_| 801)?;
    full_page.fill(b'A');

    // Test every suffix length 0..=129 ending at the exact last byte before PROT_NONE
    for len in 0..=129usize {
        let start = page_bytes - len;
        let tail = &full_page[start..page_bytes];
        check(carbyne_sys::mem::find_byte(tail, 0).is_none(), 802)?;
        check(carbyne_sys::mem::find_byte(tail, b'Z').is_none(), 803)?;
        if len > 0 {
            check(carbyne_sys::mem::find_byte(tail, b'A') == Some(0), 804)?;
        }

        let mut r = ByteReader::new(tail);
        check(r.read_until(0).is_none(), 805)?;
        check(r.read_cstr().is_none(), 806)?;
        check(carbyne_sys::mem::split_cstr_prefix(tail).is_none(), 806)?;
        if len >= 16 {
            check(r.read_u128_le().is_some(), 807)?;
        }

        let mut fh = FastHasher::with_seed(0x42);
        fh.write(tail);
        let _ = core::hint::black_box(fh.finish());
    }

    // 2. Place FixedTable mirrored control tail flush against trailing PROT_NONE guard page.
    let mut map2 = MemoryMap::with_config(cfg.page_size, cfg).map_err(|_| 808)?;
    let mut arena2 = map2.arena();
    let page2 = arena2.remaining();
    let ctrl_len = 16 + 16; // buckets=16 + 16-byte mirror tail
    let _pad = arena2
        .alloc_uninit::<u8>(page2 - ctrl_len)
        .map_err(|_| 809)?;
    let mut zst_tbl = arena2.carve_table::<(), ()>(14, 0x1234).map_err(|_| 810)?;
    check(arena2.remaining() == 0, 811)?;
    check(zst_tbl.try_insert((), ()) == Ok(None), 812)?;
    check(zst_tbl.get(&()) == Some(&()), 813)?;
    zst_tbl.rehash_in_place();
    check(zst_tbl.remove(&()) == Some(()), 814)?;

    // 3. Zero runtime page faults when carving and using virgin collections on pre-faulted map.
    // Call `#[inline(never)]` helper twice so QEMU TCG JIT-compiles its basic blocks on pass 0
    // (avoiding loop-unroll PC duplication!) before measuring pass 1.
    let mut out = [0u32; 64];
    let _ = run_prefaulted_collections_pass(args, &mut out)?;
    let (minor_delta, major_delta) = run_prefaulted_collections_pass(args, &mut out)?;
    check(minor_delta <= 2 && major_delta == 0, 826)?;

    Ok(())
}

// =============================================================================
// 9. InlineVec & InlineStr (stack-owned value types, Drop, ZST, UTF-8, model fuzz)
// =============================================================================
fn test_inline_vec_and_str(runner: &mut carbyne_prop::PropRunner) -> Result<(), i32> {
    // InlineVec basics, try_insert, remove, swap_remove, retain, into_array
    let mut vec = InlineVec::<u32, 4>::new();
    check(
        vec.is_empty() && vec.capacity() == 4 && vec.remaining() == 4,
        900,
    )?;

    check(vec.pop().is_none() && vec.remove(0).is_none(), 901)?;
    let _ = vec.try_push(10).map_err(|_| 902)?;
    let _ = vec.try_push(30).map_err(|_| 903)?;
    let _ = vec.try_insert(1, 20).map_err(|_| 904)?;
    let _ = vec.try_insert(3, 40).map_err(|_| 905)?;
    check(vec.is_full() && vec.as_slice() == [10, 20, 30, 40], 906)?;
    check(vec.try_push(50) == Err(FullError(50)), 907)?;
    check(vec.try_insert(0, 50) == Err(FullError(50)), 908)?;

    let v_clone = vec.clone();
    check(v_clone == vec && v_clone.cmp(&vec) == Ordering::Equal, 909)?;

    let arr = vec.into_array().map_err(|_| 910)?;
    check(arr == [10, 20, 30, 40], 911)?;

    let mut v2 = InlineVec::from([1u32, 2, 3, 4]);
    check(v2.swap_remove(1) == Some(2), 912)?;
    check(v2.as_slice() == [1, 4, 3], 913)?;
    check(v2.remove(0) == Some(1), 914)?;
    check(v2.as_slice() == [4, 3], 915)?;
    v2.retain(|x| *x == 3);
    check(v2.as_slice() == [3], 916)?;
    check(v2.into_array().is_err(), 917)?;

    // Batch ops: try_extend_copied, extend_copied, try_extend_zeroed, try_extend_with
    let mut vb = InlineVec::<u16, 5>::try_from_slice(&[7, 8]).map_err(|_| 918)?;
    check(vb.try_extend_copied(&[1, 2, 3, 4]) == Err(CapError), 919)?;
    check(vb.as_slice() == [7, 8], 920)?;
    check(vb.extend_copied(&[9, 10, 11, 12]) == 3, 921)?;
    check(vb.as_slice() == [7, 8, 9, 10, 11], 922)?;
    vb.clear();
    let zeroed = vb.try_extend_zeroed(3).map_err(|_| 923)?;
    check(zeroed == [0, 0, 0], 924)?;
    let written = vb
        .try_extend_with(2, |i| u16::try_from(i + 5).unwrap_or(0))
        .map_err(|_| 925)?;
    check(written == [5, 6] && vb.as_slice() == [0, 0, 0, 5, 6], 926)?;

    // Drop counting + IntoIter partial drop + ZST drop
    let drops = Cell::new(0usize);
    {
        let mut dv = InlineVec::<DropItem<'_>, 4>::new();
        for id in 1..=4u64 {
            let _ = dv
                .try_push(DropItem { drops: &drops, id })
                .map_err(|_| 927)?;
        }

        let mut it = dv.into_iter();
        check(it.next().map(|x| x.id) == Some(1), 928)?;
        check(it.next_back().map(|x| x.id) == Some(4), 929)?;
        check(drops.get() == 2, 930)?;
        check(it.len() == 2, 931)?;
        // Remaining 2 items (ids 2, 3) dropped when `it` drops.
    }

    check(drops.get() == 4, 932)?;

    let zst_drops = Cell::new(0usize);
    {
        let mut zv = InlineVec::<DropZst<'_>, 3>::new();
        let _ = zv.try_push(DropZst(&zst_drops)).map_err(|_| 933)?;
        let _ = zv.try_push(DropZst(&zst_drops)).map_err(|_| 934)?;
        let _ = zv.remove(0);
        check(zst_drops.get() == 1, 935)?;
    }

    check(zst_drops.get() == 2, 936)?;

    // Zero-capacity InlineVec edge case
    let mut empty = InlineVec::<u32, 0>::new();
    check(empty.is_empty() && empty.is_full(), 937)?;
    check(empty.try_push(1) == Err(FullError(1)), 938)?;
    check(empty.into_array().is_ok_and(|a| a.is_empty()), 939)?;

    // Randomized differential model against fixed array with automatic ddmin shrinking.
    let max_ops = if cfg!(miri) { 32usize } else { 128usize };
    runner
        .check_ops::<InlineVecOp, 128, i32, _, _>(
            "inline_vec_model",
            64,
            4,
            InlineVecOp::Pop,
            |rng, buf| {
                let len = rng.range_usize(max_ops) + 1;
                for slot in buf.iter_mut().take(len) {
                    *slot = match rng.range_u32(6) {
                        0 => InlineVecOp::Push(rng.range_u32(1000)),
                        1 => InlineVecOp::Insert(rng.range_usize(18), rng.range_u32(1000)),
                        2 => InlineVecOp::Pop,
                        3 => InlineVecOp::Remove(rng.range_usize(18)),
                        4 => InlineVecOp::SwapRemove(rng.range_usize(18)),
                        _ => InlineVecOp::RetainGe(rng.range_u32(1000)),
                    };
                }
                len
            },
            |ops| {
                let mut iv = InlineVec::<u32, 16>::new();
                let mut oracle = [0u32; 16];
                let mut olen = 0usize;

                for &op in ops {
                    match op {
                        InlineVecOp::Push(val) => {
                            let res = iv.try_push(val);
                            if olen < 16 {
                                check(res.is_ok(), 940)?;
                                oracle[olen] = val;
                                olen += 1;
                            } else {
                                check(res == Err(FullError(val)), 941)?;
                            }
                        }
                        InlineVecOp::Insert(idx, val) => {
                            let res = iv.try_insert(idx, val);
                            if olen < 16 && idx <= olen {
                                check(res.is_ok(), 942)?;
                                let mut pos = olen;
                                while pos > idx {
                                    oracle[pos] = oracle[pos - 1];
                                    pos -= 1;
                                }
                                oracle[idx] = val;
                                olen += 1;
                            } else {
                                check(res == Err(FullError(val)), 943)?;
                            }
                        }
                        InlineVecOp::Pop => {
                            let got = iv.pop();
                            if olen == 0 {
                                check(got.is_none(), 944)?;
                            } else {
                                olen -= 1;
                                check(got == Some(oracle[olen]), 945)?;
                            }
                        }
                        InlineVecOp::Remove(idx) => {
                            let got = iv.remove(idx);
                            if idx < olen {
                                check(got == Some(oracle[idx]), 946)?;
                                let mut pos = idx;
                                while pos + 1 < olen {
                                    oracle[pos] = oracle[pos + 1];
                                    pos += 1;
                                }
                                olen -= 1;
                            } else {
                                check(got.is_none(), 947)?;
                            }
                        }
                        InlineVecOp::SwapRemove(idx) => {
                            let got = iv.swap_remove(idx);
                            if idx < olen {
                                check(got == Some(oracle[idx]), 948)?;
                                olen -= 1;
                                if idx != olen {
                                    oracle[idx] = oracle[olen];
                                }
                            } else {
                                check(got.is_none(), 949)?;
                            }
                        }
                        InlineVecOp::RetainGe(pivot) => {
                            iv.retain(|x| *x >= pivot);
                            let mut write_idx = 0usize;
                            for read_idx in 0..olen {
                                if oracle[read_idx] >= pivot {
                                    oracle[write_idx] = oracle[read_idx];
                                    write_idx += 1;
                                }
                            }
                            olen = write_idx;
                        }
                    }

                    check(iv.as_slice() == &oracle[..olen], 950)?;
                }
                Ok(())
            },
        )
        .map_err(|_| 951)?;

    // InlineStr tests: UTF-8 boundaries, Copy, numbers, fmt::Write, case conversion
    let mut s = InlineStr::<16>::try_from_str("Hello").map_err(|_| 951)?;
    let s_copy = s; // Copy check
    check(
        s_copy == "Hello" && s_copy.len() == 5 && s_copy.remaining() == 11,
        952,
    )?;

    s.try_push_str(", ").map_err(|_| 953)?;
    s.try_push_char('🦀').map_err(|_| 954)?;
    check(s.as_str() == "Hello, 🦀" && s.len() == 11, 955)?;
    // Truncate inside 4-byte emoji fails without modifying
    check(!s.truncate(9) && s.as_str() == "Hello, 🦀", 956)?;
    check(s.pop() == Some('🦀') && s.as_str() == "Hello, ", 957)?;
    check(s.truncate(5) && s.as_str() == "Hello", 958)?;
    s.make_ascii_lowercase();
    check(s == "hello", 959)?;
    s.make_ascii_uppercase();
    check(s == "HELLO", 960)?;

    // Truncated multi-byte push respects UTF-8 char boundaries
    let trunc = InlineStr::<5>::from_str_truncated("ab🦀cd");
    check(trunc.as_str() == "ab", 961)?;
    let trunc2 = InlineStr::<6>::from_str_truncated("ab🦀cd");
    check(trunc2.as_str() == "ab🦀", 962)?;

    // Numeric & fmt::Write helpers + rollback on overflow
    let mut num = InlineStr::<24>::new();
    num.put_dec_i64(i64::MIN).map_err(|_| 963)?;
    check(num == "-9223372036854775808", 964)?;
    num.clear();
    num.put_hex_u64(0xdead_beef).map_err(|_| 965)?;
    check(num == "deadbeef", 966)?;

    let mut tiny = InlineStr::<3>::new();
    check(
        tiny.put_dec_i64(-123) == Err(CapError) && tiny.is_empty(),
        967,
    )?;

    let mut fmt_s = InlineStr::<16>::new();
    write!(fmt_s, "n={}", 42).map_err(|_| 968)?;
    check(fmt_s == "n=42", 969)?;
    check(InlineStr::<4>::try_from_str("12345") == Err(CapError), 970)?;

    Ok(())
}

// =============================================================================
// 10. BitReader / BitWriter & Columnar Codecs (M3.4)
// =============================================================================
fn test_bit_io_and_columnar(runner: &carbyne_prop::PropRunner) -> Result<(), i32> {
    // 1. Exact bit patterns in both LSB and MSB orders
    for order in [BitOrder::Lsb, BitOrder::Msb] {
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
        let mut buf = ByteBuf::from_uninit_slice(&mut raw);
        {
            let mut bw = BitWriter::new(&mut buf, order);
            check(bw.order() == order, 1001)?;
            check(bw.write_bits(0, 65) == Err(BitError::InvalidWidth), 1002)?;
            bw.write_bits(0x5, 3).map_err(|_| 1003)?;
            bw.write_bit(true).map_err(|_| 1004)?;
            bw.write_bits(0xDEAD_BEEF_CAFE_BABE, 64).map_err(|_| 1005)?;
            bw.write_bits(0, 0).map_err(|_| 1006)?;
            bw.write_bits(0x123_4567_89AB_CDEF, 59).map_err(|_| 1007)?;
            bw.write_aligned_bytes(b"SYNC").map_err(|_| 1008)?;
            bw.write_bits(0b101, 3).map_err(|_| 1009)?;
            let written = bw.finish_one_padded().map_err(|_| 1010)?;
            check(written == buf.len(), 1011)?;
        }

        let mut br = BitReader::new(buf.as_bytes(), order);
        check(br.order() == order && br.bit_position() == 0, 1012)?;
        check(br.read_bits(65) == Err(BitError::InvalidWidth), 1013)?;
        check(br.peek_bits(3) == Ok(0x5), 1014)?;
        check(br.read_bits(3) == Ok(0x5), 1015)?;
        check(br.read_bit() == Ok(true), 1016)?;
        check(br.peek_bits(64) == Ok(0xDEAD_BEEF_CAFE_BABE), 1017)?;
        check(br.read_bits(64) == Ok(0xDEAD_BEEF_CAFE_BABE), 1018)?;
        check(br.read_bits(0) == Ok(0), 1019)?;

        check(
            br.read_bits(59) == Ok(0x123_4567_89AB_CDEF & ((1u64 << 59) - 1)),
            1020,
        )?;

        check(br.read_aligned_bytes(4) == Ok(b"SYNC".as_slice()), 1021)?;
        check(br.read_bits(3) == Ok(0b101), 1022)?;
        // Remaining 5 padding bits must all be 1s from `finish_one_padded`
        check(br.align_to_byte() == 0b1_1111, 1023)?;

        check(
            br.is_empty() && br.read_bit() == Err(BitError::UnexpectedEof),
            1024,
        )?;
    }

    // 2. Randomized variable-width (0..=64) round-trip + skip_bits + exact-capacity check
    let mut rng = runner.rng_for("bit_io_and_columnar");
    let trials = if cfg!(miri) { 3 } else { 200 };
    for order in [BitOrder::Lsb, BitOrder::Msb] {
        for _ in 0..trials {
            let mut widths = [0u32; 64];
            let mut vals = [0u64; 64];
            let mut total_bits = 0usize;

            for i in 0..64 {
                let w = (rng.next_u64() % 65) as u32;
                let mask = if w == 64 {
                    u64::MAX
                } else if w == 0 {
                    0
                } else {
                    (1u64 << w) - 1
                };

                widths[i] = w;
                vals[i] = rng.next_u64() & mask;
                total_bits += w as usize;
            }

            let exact_bytes = total_bits.div_ceil(8);
            let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
            // Exact capacity fit check
            let mut exact_buf = ByteBuf::from_uninit_slice(&mut raw[..exact_bytes]);

            {
                let mut bw = BitWriter::new(&mut exact_buf, order);
                for i in 0..64 {
                    bw.write_bits(vals[i], widths[i]).map_err(|_| 1025)?;
                }

                check(bw.bits_written() == total_bits, 1026)?;
                let n = bw.finish_zero_padded().map_err(|_| 1027)?;
                check(n == exact_bytes, 1028)?;
            }

            let mut br = BitReader::new(exact_buf.as_bytes(), order);
            for i in 0..64 {
                if i % 7 == 0 && widths[i] > 0 {
                    check(br.peek_bits(widths[i]) == Ok(vals[i]), 1029)?;
                }

                check(br.read_bits(widths[i]) == Ok(vals[i]), 1030)?;
            }

            check(br.align_to_byte() == 0, 1031)?;
            check(br.is_empty(), 1032)?;

            // Verify skip_bits jumps to exact position
            let mut br2 = BitReader::new(exact_buf.as_bytes(), order);
            let mut skipped = 0usize;
            for &w in &widths[..32] {
                skipped += w as usize;
            }

            br2.skip_bits(skipped).map_err(|_| 1033)?;
            check(br2.bit_position() == skipped, 1034)?;
            for i in 32..64 {
                check(br2.read_bits(widths[i]) == Ok(vals[i]), 1035)?;
            }
        }
    }

    // 3. ZigZag & bit_width exact edges
    for v in [0i32, -1, 1, -2, 2, i32::MIN, i32::MAX, -123_456, 789_012] {
        check(zigzag_decode_i32(zigzag_encode_i32(v)) == v, 1040)?;
    }

    for v in [0i64, -1, 1, -2, 2, i64::MIN, i64::MAX, -9_876_543_210, 42] {
        check(zigzag_decode_i64(zigzag_encode_i64(v)) == v, 1041)?;
    }

    check(
        bit_width_u32(0) == 0 && bit_width_u32(1) == 1 && bit_width_u32(u32::MAX) == 32,
        1042,
    )?;

    check(
        bit_width_u64(0) == 0 && bit_width_u64(1) == 1 && bit_width_u64(u64::MAX) == 64,
        1043,
    )?;

    // 4. BitPack exhaustive widths 0..=32 (u32) and 0..=64 (u64)
    let mut enc_raw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    #[cfg(miri)]
    let u32_widths: &[u8] = &[0, 1, 7, 8, 9, 15, 16, 17, 31, 32];
    #[cfg(not(miri))]
    let u32_widths: &[u8] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32,
    ];

    for &width in u32_widths {
        let mask = if width == 32 {
            u32::MAX
        } else if width == 0 {
            0
        } else {
            (1u32 << width) - 1
        };

        let mut src = [0u32; 37];
        for s in &mut src {
            #[allow(clippy::cast_possible_truncation)]
            {
                *s = (rng.next_u64() as u32) & mask;
            }
        }

        let mut enc = ByteBuf::from_uninit_slice(&mut enc_raw);
        let written = bitpack_encode_u32(&src, width, &mut enc).map_err(|_| 1045)?;
        check(
            written == columnar::bitpack_encoded_len(src.len(), width).unwrap_or(usize::MAX),
            1046,
        )?;

        let mut dec = [0xFFFF_FFFFu32; 37];
        let consumed = bitpack_decode_u32(enc.as_bytes(), width, &mut dec).map_err(|_| 1047)?;
        check(consumed == written && dec == src, 1048)?;
    }

    // Out-of-range value & invalid width errors
    let mut enc = ByteBuf::from_uninit_slice(&mut enc_raw);
    check(
        bitpack_encode_u32(&[8], 3, &mut enc) == Err(ColumnarError::ValueOutOfRange),
        1049,
    )?;

    check(
        bitpack_encode_u32(&[0], 33, &mut enc) == Err(ColumnarError::InvalidBitWidth),
        1050,
    )?;

    check(
        bitpack_encode_u64(&[16], 4, &mut enc) == Err(ColumnarError::ValueOutOfRange),
        1051,
    )?;

    check(
        bitpack_encode_u64(&[0], 65, &mut enc) == Err(ColumnarError::InvalidBitWidth),
        1052,
    )?;

    // Non-zero trailing padding bit rejected
    check(
        bitpack_decode_u32(&[0x80], 3, &mut [0u32; 1]) == Err(ColumnarError::Malformed),
        1053,
    )?;

    #[cfg(miri)]
    let u64_widths: &[u8] = &[0, 1, 7, 8, 9, 31, 32, 33, 63, 64];
    #[cfg(not(miri))]
    let u64_widths: &[u8] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64,
    ];

    for &width in u64_widths {
        let mask = if width == 64 {
            u64::MAX
        } else if width == 0 {
            0
        } else {
            (1u64 << width) - 1
        };

        let mut src = [0u64; 33];
        for s in &mut src {
            *s = rng.next_u64() & mask;
        }

        enc.clear();
        let written = bitpack_encode_u64(&src, width, &mut enc).map_err(|_| 1054)?;
        let mut dec = [u64::MAX; 33];
        let consumed = bitpack_decode_u64(enc.as_bytes(), width, &mut dec).map_err(|_| 1055)?;
        check(consumed == written && dec == src, 1056)?;
    }

    // 5. In-place delta transforms & Frame-of-Reference Delta-BitPack
    let mut d32 = [10u32, 0, u32::MAX, 5, 5, 100];
    let d32_orig = d32;
    delta_encode_u32_in_place(&mut d32);
    delta_decode_u32_in_place(&mut d32);
    check(d32 == d32_orig, 1060)?;

    let mut s32 = [i32::MIN, i32::MAX, 0, -1, 1, -42];
    let s32_orig = s32;
    delta_encode_i32_in_place(&mut s32);
    delta_decode_i32_in_place(&mut s32);
    check(s32 == s32_orig, 1061)?;

    let mut d64 = [0u64, u64::MAX, 1, u64::MAX / 2, 100, 100];
    let d64_orig = d64;
    delta_encode_u64_in_place(&mut d64);
    delta_decode_u64_in_place(&mut d64);
    check(d64 == d64_orig, 1062)?;

    let mut s64 = [i64::MIN, i64::MAX, -1, 0, 1, i64::MIN];
    let s64_orig = s64;
    delta_encode_i64_in_place(&mut s64);
    delta_decode_i64_in_place(&mut s64);
    check(s64 == s64_orig, 1063)?;

    // Constant-stride monotonic timestamps compress to width == 0 (18 bytes for 100 values!)
    let mut ts = [0u64; 100];
    for (i, slot) in ts.iter_mut().enumerate() {
        *slot = 1_700_000_000_000 + (i as u64) * 1_000;
    }

    enc.clear();
    let ts_bytes = delta_bitpack_encode_u64(&ts, &mut enc).map_err(|_| 1064)?;
    check(ts_bytes <= 20, 1065)?;
    let mut ts_out = [0u64; 100];
    let (n_dec, used) = delta_bitpack_decode_u64(enc.as_bytes(), &mut ts_out).map_err(|_| 1066)?;
    check(n_dec == 100 && used == ts_bytes && ts_out == ts, 1067)?;

    // Extreme u64/i64 boundary round-trips (empty, 1-elem, full-range wrap)
    for slice in [
        &[][..],
        &[42u64][..],
        &[0u64, u64::MAX, 0, u64::MAX, 1, u64::MAX - 1][..],
    ] {
        enc.clear();
        let w = delta_bitpack_encode_u64(slice, &mut enc).map_err(|_| 1068)?;
        let mut out = [0u64; 8];
        let (cnt, used) = delta_bitpack_decode_u64(enc.as_bytes(), &mut out).map_err(|_| 1069)?;

        check(
            cnt == slice.len() && used == w && &out[..cnt] == slice,
            1070,
        )?;
    }

    for slice in [
        &[][..],
        &[i64::MIN][..],
        &[i64::MIN, i64::MAX, i64::MIN, 0, -5, -10, -15][..],
    ] {
        enc.clear();
        let w = delta_bitpack_encode_i64(slice, &mut enc).map_err(|_| 1071)?;
        let mut out = [0i64; 8];
        let (cnt, used) = delta_bitpack_decode_i64(enc.as_bytes(), &mut out).map_err(|_| 1072)?;

        check(
            cnt == slice.len() && used == w && &out[..cnt] == slice,
            1073,
        )?;
    }

    // 6. Byte RLE (empty, single, 2-repeat literal, 3-repeat run, 130+ split, random)
    let mut rle_in = [0u8; 300];
    for (i, b) in rle_in.iter_mut().enumerate() {
        *b = if i < 150 {
            b'A'
        } else if i < 200 {
            #[allow(clippy::cast_possible_truncation)]
            {
                (i as u8).wrapping_mul(37)
            }
        } else {
            0xFF
        };
    }

    enc.clear();
    let rle_written = rle_encode_bytes(&rle_in, &mut enc).map_err(|_| 1075)?;
    check(rle_written < 100, 1076)?;
    let mut dec_raw = [const { MaybeUninit::<u8>::uninit() }; 320];
    let mut dec_buf = ByteBuf::from_uninit_slice(&mut dec_raw);
    let rle_dec = rle_decode_bytes(enc.as_bytes(), &mut dec_buf).map_err(|_| 1077)?;

    check(
        rle_dec == rle_in.len() && dec_buf.as_bytes() == rle_in,
        1078,
    )?;

    // Truncated byte RLE errors atomically
    let saved_len = dec_buf.len();
    check(
        rle_decode_bytes(&[0x85], &mut dec_buf) == Err(ColumnarError::UnexpectedEof),
        1079,
    )?;

    check(dec_buf.len() == saved_len, 1080)?;

    // 7. Hybrid RLE/BitPack for u32 & u64 (all-zero, constant, mixed runs+random, full width)
    let mut h32 = [0u32; 128];
    for (i, slot) in h32.iter_mut().enumerate() {
        *slot = if i < 40 {
            7
        } else if i < 64 {
            #[allow(clippy::cast_possible_truncation)]
            {
                (i as u32) * 3
            }
        } else if i < 100 {
            1023
        } else {
            #[allow(clippy::cast_possible_truncation)]
            {
                (rng.next_u64() as u32) & 0x3FF
            }
        };
    }

    enc.clear();
    let h32_w = rle_bitpack_encode_u32(&h32, &mut enc).map_err(|_| 1082)?;
    let mut h32_out = [0u32; 128];
    let (h32_cnt, h32_used) =
        rle_bitpack_decode_u32(enc.as_bytes(), &mut h32_out).map_err(|_| 1083)?;
    check(h32_cnt == 128 && h32_used == h32_w && h32_out == h32, 1084)?;

    let mut h64 = [0u64; 96];
    for (i, slot) in h64.iter_mut().enumerate() {
        *slot = if i < 32 {
            u64::MAX
        } else if i < 64 {
            rng.next_u64()
        } else {
            0xDEAD_BEEF
        };
    }

    enc.clear();
    let h64_w = rle_bitpack_encode_u64(&h64, &mut enc).map_err(|_| 1085)?;
    let mut h64_out = [0u64; 96];
    let (h64_cnt, h64_used) =
        rle_bitpack_decode_u64(enc.as_bytes(), &mut h64_out).map_err(|_| 1086)?;
    check(h64_cnt == 96 && h64_used == h64_w && h64_out == h64, 1087)?;

    // All-zero and empty hybrid RLE/BitPack
    for z in [&[][..], &[0u32; 32][..]] {
        enc.clear();
        let w = rle_bitpack_encode_u32(z, &mut enc).map_err(|_| 1088)?;
        let mut out = [99u32; 32];
        let (cnt, used) = rle_bitpack_decode_u32(enc.as_bytes(), &mut out).map_err(|_| 1089)?;
        check(cnt == z.len() && used == w && &out[..cnt] == z, 1090)?;
    }

    Ok(())
}

#[allow(clippy::similar_names)]
fn test_str_and_byte_buf_traits(args: &ProcessArgs) -> Result<(), i32> {
    use core::hash::Hash as _;

    let mut fmt_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut fmt_buf = ByteBuf::from_uninit_slice(&mut fmt_raw);
    let _ = write!(fmt_buf, "{}", BitError::UnexpectedEof);
    check(!fmt_buf.is_empty(), 900)?;
    fmt_buf.clear();
    let _ = write!(fmt_buf, "{}", CStrError::InteriorNul);
    check(!fmt_buf.is_empty(), 901)?;
    fmt_buf.clear();
    let _ = write!(fmt_buf, "{}", ColumnarError::Malformed);
    check(!fmt_buf.is_empty(), 902)?;

    let mut map = MemoryMap::new(16_384, args).map_err(|_| 903)?;
    {
        let mut arena = map.arena();
        let mut ring = arena.carve_ring::<u8>(8).map_err(|_| 904)?;
        check(
            carbyne_bytes::try_write_ring_contiguous(&mut ring, 4, |b| {
                let _ = b.put_slice(b"ABCD");
            })
            .is_some(),
            905,
        )?;
        check(ring.len() == 4, 906)?;
        check(
            carbyne_bytes::try_write_ring_contiguous(&mut ring, 6, |_| {}).is_none(),
            907,
        )?;

        let mut fs = arena.carve_str(16).map_err(|_| 908)?;
        check(fs.capacity() == 16 && fs.is_empty() && !fs.is_full(), 909)?;
        let _ = fs.push_str_truncated("0123456789abcdef");
        check(
            fs.is_full() && !fs.is_empty() && fs.as_str() == "0123456789abcdef",
            910,
        )?;
        let deref_s: &str = &fs;
        let asref_s: &str = fs.as_ref();
        check(
            deref_s == "0123456789abcdef" && asref_s == "0123456789abcdef",
            911,
        )?;
        fmt_buf.clear();
        let _ = write!(fmt_buf, "{fs}");
        check(fmt_buf.as_bytes() == b"0123456789abcdef", 912)?;
        fs.clear();
        check(fs.is_empty(), 913)?;
        fs.put_dec_u64(12345).map_err(|_| 914)?;
        check(fs == "12345" && fs != "99999", 915)?;
        check(fs == *"12345" && fs != *"99999", 916)?;
        fs.clear();
        fs.put_dec_i64(-42).map_err(|_| 917)?;
        check(fs.as_str() == "-42", 918)?;
        fs.clear();
        fs.put_hex_u64(0x1a2b).map_err(|_| 919)?;
        check(fs.as_str() == "1a2b", 920)?;
        let mut fs2 = arena.carve_str(16).map_err(|_| 921)?;
        let _ = fs2.push_str_truncated("1a2b");
        check(fs == fs2, 922)?;
        fs2.clear();
        let _ = fs2.push_str_truncated("9999");
        check(
            fs != fs2 && fs.partial_cmp(&fs2) == Some(Ordering::Less),
            923,
        )?;

        let mut is1 = InlineStr::<8>::new();
        check(is1.capacity() == 8 && is1.is_empty() && !is1.is_full(), 924)?;
        is1.try_push_ascii(b"12345678").map_err(|_| 925)?;
        check(is1.is_full() && !is1.is_empty(), 926)?;
        is1.clear();
        check(is1.try_push_ascii(&[0x80]).is_err(), 927)?;
        is1.try_push_ascii(b"Z").map_err(|_| 928)?;
        check(is1.as_str() == "Z", 929)?;
        is1.clear();
        is1.try_push_str("abcdefgh").map_err(|_| 930)?;
        check(is1.is_full(), 931)?;
        is1.clear();
        let _ = is1.push_str_truncated("12345678");
        check(is1.as_str() == "12345678", 932)?;
        is1.clear();
        is1.put_dec_u64(9876_5432).map_err(|_| 933)?;
        check(is1.as_str() == "98765432", 934)?;
        let mut is_neg = InlineStr::<4>::new();
        is_neg.put_dec_i64(-123).map_err(|_| 935)?;
        check(is_neg.as_str() == "-123", 936)?;
        let mut is_zero = InlineStr::<1>::new();
        is_zero.put_dec_u64(0).map_err(|_| 937)?;
        check(is_zero.as_str() == "0", 938)?;
        let mut is_z2 = InlineStr::<1>::new();
        is_z2.put_dec_i64(0).map_err(|_| 939)?;
        check(is_z2.as_str() == "0", 940)?;
        let is_tf = InlineStr::<8>::try_from("1a2b").map_err(|_| 941)?;
        let is_other = InlineStr::<12>::try_from("1a2b").map_err(|_| 942)?;
        let is_diff = InlineStr::<12>::try_from("zzzz").map_err(|_| 943)?;
        let d_ref: &str = &is_tf;
        let a_ref: &str = is_tf.as_ref();
        let b_ref: &str = Borrow::<str>::borrow(&is_tf);
        check(d_ref == "1a2b" && a_ref == "1a2b" && b_ref == "1a2b", 944)?;
        fmt_buf.clear();
        let _ = write!(fmt_buf, "{is_tf}");
        check(fmt_buf.as_bytes() == b"1a2b", 945)?;
        check(is_tf == is_other && is_tf != is_diff, 946)?;
        check(is_tf == *"1a2b" && is_tf != *"zzzz", 947)?;
        check(is_tf == "1a2b" && is_tf != "zzzz", 948)?;
        check(is_tf == fs && is_tf != fs2, 949)?;
        check(is_tf.partial_cmp(&is1) == Some(Ordering::Less), 950)?;
        let mut h1 = FastHasher::with_seed(1);
        let mut h2 = FastHasher::with_seed(1);
        is_tf.hash(&mut h1);
        is1.hash(&mut h2);
        check(h1.finish() != h2.finish(), 951)?;
    }

    let mut bb_raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut bb = ByteBuf::from_uninit_slice(&mut bb_raw);
    check(bb.capacity() == 32 && bb.is_empty() && !bb.is_full(), 952)?;
    bb.put_i16_le(-1234).map_err(|_| 953)?;
    bb.put_i16_be(-5678).map_err(|_| 954)?;
    bb.put_i32_le(-123_456).map_err(|_| 955)?;
    bb.put_i32_be(-654_321).map_err(|_| 956)?;
    bb.put_i64_be(-9_876_543_210).map_err(|_| 957)?;
    check(bb.len() == 20, 958)?;
    bb.try_extend_from_within(20, 4).map_err(|_| 959)?;
    check(
        bb.len() == 24 && bb.as_bytes()[20..24] == bb.as_bytes()[0..4],
        960,
    )?;

    let mut rd = ByteReader::new(bb.as_bytes());
    check(!rd.is_empty() && rd.remaining() == 24, 961)?;
    check(rd.peek_u8() == Some(bb.as_bytes()[0]), 962)?;
    check(rd.peek_exact(2) == Some(&bb.as_bytes()[..2]), 963)?;
    check(rd.read_i16_le() == Some(-1234), 964)?;
    check(rd.read_i16_be() == Some(-5678), 965)?;
    check(rd.read_i32_le() == Some(-123_456), 966)?;
    check(rd.read_i32_be() == Some(-654_321), 967)?;
    check(rd.read_i64_be() == Some(-9_876_543_210), 968)?;
    check(rd.skip(4) && rd.is_empty() && rd.remaining() == 0, 969)?;
    check(rd.peek_u8().is_none() && !rd.skip(1), 970)?;

    let mut bb2_raw = [const { MaybeUninit::<u8>::uninit() }; 4];
    let mut bb2 = ByteBuf::from_uninit_slice(&mut bb2_raw);
    let _ = bb2.put_dec_i64(0).map_err(|_| 971)?;
    check(bb2 == b"0".as_slice() && bb2 != b"1".as_slice(), 972)?;
    let _ = write!(bb2, "abc");
    check(bb2.is_full() && bb2 == b"0abc".as_slice(), 973)?;
    let mut bb3_raw = [const { MaybeUninit::<u8>::uninit() }; 4];
    let mut bb3 = ByteBuf::from_uninit_slice(&mut bb3_raw);
    let _ = bb3.put_slice(b"9xyz").map_err(|_| 974)?;
    check(bb2.partial_cmp(&bb3) == Some(Ordering::Less), 975)?;
    let mut bh1 = FastHasher::with_seed(7);
    let mut bh2 = FastHasher::with_seed(7);
    bb2.hash(&mut bh1);
    bb3.hash(&mut bh2);
    check(bh1.finish() != bh2.finish(), 976)?;

    map.unmap().map_err(|_| 1018)?;
    Ok(())
}

fn test_utf8_ascii_fast_path() -> Result<(), i32> {
    check(carbyne_bytes::str_from_utf8_fast(b"") == Ok(""), 977)?;
    for len in 1..=17usize {
        let mut buf = [b'a'; 17];
        check(
            carbyne_bytes::str_from_utf8_fast(&buf[..len])
                .map_err(|_| 978)?
                .len()
                == len,
            979,
        )?;
        for bad_pos in 0..len {
            buf[bad_pos] = 0x80;
            check(carbyne_bytes::str_from_utf8_fast(&buf[..len]).is_err(), 980)?;
            buf[bad_pos] = b'a';
        }
    }
    Ok(())
}

fn test_bit_io_and_columnar_edge_cases() -> Result<(), i32> {
    let src = [0xA5u8, 0x3C, 0xF0, 0x0F, 0x55, 0xAA, 0x12, 0x34, 0x56, 0x78];
    let mut br = BitReader::new_lsb(&src);
    check(!br.is_empty() && br.is_byte_aligned(), 981)?;
    check(br.peek_bits(4).map_err(|_| 982)? == 0x5, 983)?;
    check(br.read_bits(4).map_err(|_| 984)? == 0x5, 985)?;
    check(!br.is_byte_aligned(), 986)?;
    check(
        br.read_aligned_bytes(2).map_err(|_| 987)? == [0x3C, 0xF0],
        988,
    )?;
    check(br.is_byte_aligned(), 989)?;
    br.skip_bits(12).map_err(|_| 990)?;
    check(br.skip_bits(1000).is_err(), 991)?;
    let tail = br.into_aligned_slice();
    check(tail == [0xAA, 0x12, 0x34, 0x56, 0x78], 992)?;
    let mut br_eof = BitReader::new_lsb(&[0xFF]);
    check(br_eof.read_bits(8).map_err(|_| 993)? == 0xFF, 994)?;
    check(br_eof.is_empty() && br_eof.is_byte_aligned(), 995)?;

    for order in [BitOrder::Lsb, BitOrder::Msb] {
        let mut wraw = [const { MaybeUninit::<u8>::uninit() }; 16];
        let mut wb = ByteBuf::from_uninit_slice(&mut wraw);
        wb.put_u8(0xEE).map_err(|_| 996)?;
        let mut bw = BitWriter::new(&mut wb, order);
        bw.write_bits(0b101_1001_0101, 11).map_err(|_| 997)?;
        bw.flush_bytes().map_err(|_| 998)?;
        bw.write_bits(0b10, 2).map_err(|_| 999)?;
        let written = bw.finish_one_padded().map_err(|_| 1000)?;
        check(written == 2 && wb.len() == 3, 1001)?;
    }

    let mut out_u32 = [0u32; 8];
    let mut enc_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    for width in [8u8, 16, 32] {
        let vals = [1u32, 2, 3, 4, 5, 6, 7, 8];
        let mut eb = ByteBuf::from_uninit_slice(&mut enc_raw);
        let _ = bitpack_encode_u32(&vals, width, &mut eb).map_err(|_| 1002)?;
        let used = bitpack_decode_u32(eb.as_bytes(), width, &mut out_u32).map_err(|_| 1003)?;
        check(used == eb.len() && out_u32 == vals, 1004)?;
    }
    let mut out_u64 = [0u64; 4];
    for width in [8u8, 16, 32, 64] {
        let vals = [10u64, 20, 30, 40];
        let mut eb = ByteBuf::from_uninit_slice(&mut enc_raw);
        let _ = bitpack_encode_u64(&vals, width, &mut eb).map_err(|_| 1005)?;
        let used = bitpack_decode_u64(eb.as_bytes(), width, &mut out_u64).map_err(|_| 1006)?;
        check(used == eb.len() && out_u64 == vals, 1007)?;
    }

    let bad_varint = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    let mut dec_u64 = [0u64; 4];
    check(
        delta_bitpack_decode_u64(&bad_varint, &mut dec_u64).is_err(),
        1008,
    )?;

    let rle_in = [7u8, 7, 7, 7, 7, 1, 2, 3, 4, 9, 9, 9, 9];
    let mut rle_enc = ByteBuf::from_uninit_slice(&mut enc_raw);
    let n_enc = rle_encode_bytes(&rle_in, &mut rle_enc).map_err(|_| 1009)?;
    let mut rle_dec_raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut rle_dec = ByteBuf::from_uninit_slice(&mut rle_dec_raw);
    let n_dec = rle_decode_bytes(&rle_enc.as_bytes()[..n_enc], &mut rle_dec).map_err(|_| 1010)?;
    check(n_dec == rle_in.len() && rle_dec.as_bytes() == rle_in, 1011)?;

    let rbp32_in = [
        5u32, 5, 5, 5, 5, 5, 5, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 9, 9, 9, 9,
    ];
    let mut rbp_buf = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut rbp_eb = ByteBuf::from_uninit_slice(&mut rbp_buf);
    let n32 = rle_bitpack_encode_u32(&rbp32_in, &mut rbp_eb).map_err(|_| 1012)?;
    let mut rbp32_out = [0u32; 24];
    let (dec32, used32) =
        rle_bitpack_decode_u32(&rbp_eb.as_bytes()[..n32], &mut rbp32_out).map_err(|_| 1013)?;
    check(
        dec32 == rbp32_in.len() && used32 == n32 && rbp32_out == rbp32_in,
        1014,
    )?;

    rbp_eb.clear();
    let rbp64_in = [
        5u64, 5, 5, 5, 5, 5, 5, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 9, 9, 9, 9,
    ];
    let n64 = rle_bitpack_encode_u64(&rbp64_in, &mut rbp_eb).map_err(|_| 1015)?;
    let mut rbp64_out = [0u64; 24];
    let (dec64, used64) =
        rle_bitpack_decode_u64(&rbp_eb.as_bytes()[..n64], &mut rbp64_out).map_err(|_| 1016)?;
    check(
        dec64 == rbp64_in.len() && used64 == n64 && rbp64_out == rbp64_in,
        1017,
    )?;

    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    let mut miri_part: u8 = 0;
    for arg in args.args().skip(1) {
        match arg {
            b"--miri-part=1" => miri_part = 1,
            b"--miri-part=2" => miri_part = 2,
            b"--miri-part=3" => miri_part = 3,
            b"--miri-part=4" => miri_part = 4,
            _ => {}
        }
    }

    if miri_part == 0 || miri_part == 1 {
        test_fixed_vec(args)?;
        test_ring_buf(args)?;
        test_bit_set(args)?;
        test_slot_map(args)?;
    }

    let mut runner = carbyne_prop::PropRunner::new(*args, "carbyne-bytes", "collections_suite");

    if miri_part == 0 || miri_part == 2 {
        test_fixed_table(args)?;
        test_bytes_and_str(args)?;
        test_inline_vec_and_str(&mut runner)?;
        test_str_and_byte_buf_traits(args)?;
        test_utf8_ascii_fast_path()?;
    }

    if miri_part == 0 || miri_part == 3 {
        test_bit_io_and_columnar(&runner)?;
        test_bit_io_and_columnar_edge_cases()?;
    }

    if miri_part == 0 || miri_part == 4 {
        test_differential_fuzz(args, &mut runner)?;
    }

    #[cfg(not(miri))]
    test_guard_pages_and_zero_faults(args)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"collections_suite ok\n");
            0
        }
        Err(code) => {
            let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
            let mut b = ByteBuf::from_uninit_slice(&mut raw);
            let _ = b.put_slice(b"collections_suite fail code=");
            let _ = b.put_dec_i64(i64::from(code));
            let _ = b.put_slice(b"\n");
            let _ = carbyne_sys::write_stderr_all(b.as_bytes());
            code
        }
    }
}
