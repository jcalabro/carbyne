#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::too_many_lines)]

use core::hint::black_box;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_collections::{
    BTreeMap, BloomFilter, CountMinSketch, CsrGraph, DaryHeap, FixedVec, HyperLogLog, LruCache,
    OrderedTable, RadixTree, S3FifoCache, StringInterner, XorFilter,
};
use carbyne_sys::{ProcessArgs, monotonic_nanos};

carbyne_sys::entry!(main);

fn write_u64(buf: &mut [u8], pos: &mut usize, mut v: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        #[allow(clippy::cast_possible_truncation)]
        {
            digits[i] = b'0' + (v % 10) as u8;
        }

        v /= 10;
        if v == 0 {
            break;
        }
    }

    let slice = &digits[i..];
    let end = (*pos + slice.len()).min(buf.len());
    let take = end - *pos;
    buf[*pos..end].copy_from_slice(&slice[..take]);
    *pos = end;
}

fn write_str(buf: &mut [u8], pos: &mut usize, s: &[u8]) {
    let end = (*pos + s.len()).min(buf.len());
    let take = end - *pos;
    buf[*pos..end].copy_from_slice(&s[..take]);
    *pos = end;
}

fn report(name: &[u8], val: u64, unit: &[u8]) {
    let mut line = [0u8; 128];
    let mut pos = 0usize;
    write_str(&mut line, &mut pos, name);
    write_str(&mut line, &mut pos, b": ");
    write_u64(&mut line, &mut pos, val);
    write_str(&mut line, &mut pos, unit);
    write_str(&mut line, &mut pos, b"\n");
    let _ = carbyne_sys::write_stdout_all(&line[..pos]);
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let iters: u64 = if full { 500_000 } else { 2_000 };

    let Ok(mut map) = MemoryMap::new(4 * 1024 * 1024, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let Ok(mut scratch) = arena.split(1024 * 1024, Align::CACHE_LINE) else {
        return 2;
    };

    let mut acc = 0u64;

    // 1. BTreeMap lookup (4096 entries)
    let Ok(mut btree) = BTreeMap::<u64, u64>::new_in(&mut arena, 4096) else {
        return 3;
    };

    for i in 0..4096u64 {
        let _ = btree.insert(i.wrapping_mul(2_654_435_761) & 0xFFFF_FFFF, i);
    }

    let t0 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let k = ((i & 4095).wrapping_mul(2_654_435_761)) & 0xFFFF_FFFF;
        acc ^= btree.get(black_box(&k)).copied().unwrap_or(0);
    }

    let dt0 = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
    if full {
        report(b"btree_4k_get        ", dt0 / iters.max(1), b" ns/op");
    }

    // 2. OrderedTable lookup (4096 entries)
    let Ok(mut ot) = OrderedTable::<u64, u64>::new_in(&mut arena, 4096, 0x1234) else {
        return 4;
    };

    for i in 0..4096u64 {
        let _ = ot.insert(i, i ^ 0x5555);
    }

    let t1 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let k = i & 4095;
        acc ^= ot.get(black_box(&k)).copied().unwrap_or(0);
    }

    let dt1 = monotonic_nanos().unwrap_or(0).saturating_sub(t1);
    if full {
        report(b"ordered_table_4k_get", dt1 / iters.max(1), b" ns/op");
    }

    // 3. DaryHeap (4-ary) push+pop cycle
    let Ok(mut heap) = DaryHeap::<u64, 4>::new_in(&mut arena, 1024) else {
        return 5;
    };

    for i in 0..512u64 {
        let _ = heap.push(i.wrapping_mul(0x9E37_79B9) & 0xFFFF);
    }

    let t2 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let v = heap.push_pop(black_box(i.wrapping_mul(0x9E37_79B9) & 0xFFFF));
        acc ^= v;
    }

    let dt2 = monotonic_nanos().unwrap_or(0).saturating_sub(t2);
    if full {
        report(b"dary_heap4_push_pop ", dt2 / iters.max(1), b" ns/op");
    }

    // 4. LruCache vs S3FifoCache hit throughput
    let Ok(mut lru) = LruCache::<u64, u64>::new_in(&mut arena, 1024, 0x11) else {
        return 6;
    };

    let Ok(mut s3) = S3FifoCache::<u64, u64>::new_in(&mut arena, 1024, 0x22) else {
        return 7;
    };

    for i in 0..1024u64 {
        let _ = lru.put(i, i * 3);
        let _ = s3.put(i, i * 3);
    }

    let t3 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let k = i & 1023;
        acc ^= lru.get(black_box(&k)).copied().unwrap_or(0);
    }

    let dt3 = monotonic_nanos().unwrap_or(0).saturating_sub(t3);
    let t4 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let k = i & 1023;
        acc ^= s3.get(black_box(&k)).copied().unwrap_or(0);
    }

    let dt4 = monotonic_nanos().unwrap_or(0).saturating_sub(t4);
    if full {
        report(b"lru_1k_get_hit      ", dt3 / iters.max(1), b" ns/op");
        report(b"s3fifo_1k_get_hit   ", dt4 / iters.max(1), b" ns/op");
    }

    // 5. XorFilter & BloomFilter lookup
    let Ok(mut xkeys) = FixedVec::<u64>::new_in(&mut arena, 4096) else {
        return 8;
    };

    let Ok(mut bloom) = BloomFilter::with_expected_items_in(&mut arena, 4096, 10, 0x42) else {
        return 9;
    };

    for i in 0..4096u64 {
        let k = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let _ = xkeys.try_push(k);
        bloom.insert_hash(k);
    }

    let Ok(xf) = XorFilter::build_in(&mut arena, &mut scratch, xkeys.as_slice(), 0x42) else {
        return 10;
    };

    let t5 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let k = (i & 4095).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        acc ^= u64::from(xf.contains_key(black_box(k)));
    }

    let dt5 = monotonic_nanos().unwrap_or(0).saturating_sub(t5);
    let t6 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let k = (i & 4095).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        acc ^= u64::from(bloom.contains_hash(black_box(k)));
    }

    let dt6 = monotonic_nanos().unwrap_or(0).saturating_sub(t6);
    if full {
        report(b"xor_filter_4k_query ", dt5 / iters.max(1), b" ns/op");
        report(b"bloom_4k_query      ", dt6 / iters.max(1), b" ns/op");
    }

    // 6. HLL, CMS, StringInterner, RadixTree, CsrGraph smoke/bench
    let Ok(mut hll) = HyperLogLog::new_in(&mut arena, 12, 7) else {
        return 11;
    };

    let Ok(mut cms) = CountMinSketch::new_in(&mut arena, 4, 1024, 7) else {
        return 12;
    };

    let Ok(mut interner) = StringInterner::new_in(&mut arena, 64, 1024, 7) else {
        return 13;
    };

    let _ = interner.intern("content-type");
    let _ = interner.intern("authorization");
    let Ok(mut rt) = RadixTree::<u32>::new_in(&mut arena, 64, 512) else {
        return 14;
    };

    let _ = rt.insert(b"/api/v1/users", 1);
    let _ = rt.insert(b"/api/v1/orders", 2);
    let Ok(g) =
        CsrGraph::from_unweighted_edges_in(&mut arena, &mut scratch, 4, &[(0, 1), (1, 2), (2, 3)])
    else {
        return 15;
    };

    for i in 0..1000u64 {
        hll.add_hash(i.wrapping_mul(0x9E37_79B9));
        cms.add_conservative(&i, 1);
    }

    acc ^= hll.count()
        ^ cms.estimate(&42u64)
        ^ u64::from(
            rt.longest_prefix_match(b"/api/v1/users/99")
                .map_or(0, |(_, &v)| v),
        )
        ^ (g.neighbors(1).len() as u64);

    let _ = black_box(acc);
    let _ = carbyne_sys::write_stdout_all(b"collections_ext_bench ok\n");
    0
}
