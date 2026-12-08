#![no_std]
#![no_main]

//! Freestanding `#![no_std]` collections & byte-buffer performance benchmark suite.
//!
//! Modes:
//! - Default (`cargo test --tests`): fast smoke benchmark pass (~10 ms).
//! - Full (`CARBYNE_BENCH=full` or `--full`): multi-trial latency (`min`, `p50`, `p99`, `p99.9`, `max`)
//!   and throughput benchmarks for `FixedVec`, `RingBuf`, `BitSet`, `SlotMap`, `FixedTable`,
//!   `ByteBuf`, `ByteReader`, and SIMD `find_byte`.

use core::hint::black_box;
use core::mem::MaybeUninit;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::ArenaBytesExt;
use carbyne_bytes::columnar::{
    bitpack_decode_u32, bitpack_encode_u32, delta_bitpack_decode_u64, delta_bitpack_encode_u64,
    rle_bitpack_decode_u32, rle_bitpack_encode_u32,
};
use carbyne_bytes::{BitReader, BitWriter, ByteBuf, ByteReader};
use carbyne_collections::ArenaCollectionsExt;
use carbyne_collections::SlotKey;
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

struct BenchOut {
    raw: [MaybeUninit<u8>; 256],
}

impl BenchOut {
    const fn new() -> Self {
        Self {
            raw: [const { MaybeUninit::uninit() }; 256],
        }
    }

    fn print_hist(&mut self, label: &[u8], samples: &mut [u64], divisor: u64, unit: &[u8]) {
        sort_u64(samples);
        let n = samples.len();
        if n == 0 || divisor == 0 {
            return;
        }

        let min = samples[0] / divisor;
        let p50 = samples[n / 2] / divisor;
        let p99 = samples[(n * 99) / 100] / divisor;
        let p999 = samples[(n * 999) / 1000] / divisor;
        let max = samples[n - 1] / divisor;

        let mut buf = ByteBuf::from_uninit_slice(&mut self.raw);
        let _ = buf.put_slice(label);
        let _ = buf.put_slice(b" | min=");
        push_padded(&mut buf, min, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p50=");
        push_padded(&mut buf, p50, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p99=");
        push_padded(&mut buf, p99, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p99.9=");
        push_padded(&mut buf, p999, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" max=");
        push_padded(&mut buf, max, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b"\n");
        let _ = carbyne_sys::write_stdout_all(buf.as_bytes());
    }
}

fn push_padded(buf: &mut ByteBuf<'_>, val: u64, width: usize) {
    let mut tmp_raw = [const { MaybeUninit::<u8>::uninit() }; 24];
    let mut tmp = ByteBuf::from_uninit_slice(&mut tmp_raw);
    let _ = tmp.put_dec_u64(val);
    let digits = tmp.as_bytes();
    for _ in digits.len()..width {
        let _ = buf.put_u8(b' ');
    }

    let _ = buf.put_slice(digits);
}

const fn sort_u64(samples: &mut [u64]) {
    let mut i = 1usize;
    while i < samples.len() {
        let key = samples[i];
        let mut j = i;
        while j > 0 && samples[j - 1] > key {
            samples[j] = samples[j - 1];
            j -= 1;
        }

        samples[j] = key;
        i += 1;
    }
}

fn is_full_mode(args: &ProcessArgs) -> bool {
    if args.env(b"CARBYNE_BENCH") == Some(b"full") {
        return true;
    }

    for arg in args.args() {
        if arg == b"--full" || arg == b"--bench" {
            return true;
        }
    }

    false
}

fn bench_fixed_vec_and_ring(args: &ProcessArgs, full: bool, out: &mut BenchOut) -> Result<(), i32> {
    let mut map = MemoryMap::new(1024 * 1024, args).map_err(|_| 10)?;
    let mut arena = map.arena();
    let trials = if full { 64usize } else { 4usize };
    let iters = if full { 2_048u64 } else { 16u64 };

    let mut vec = arena.carve_vec::<u64>(64).map_err(|_| 11)?;
    let mut ring = arena.carve_ring::<u64>(64).map_err(|_| 12)?;
    let batch = [0x1234_5678_9abc_def0u64; 64];
    let mut sink = [0u64; 64];

    let mut vec_single = [0u64; 256];
    let mut vec_batch = [0u64; 256];
    let mut ring_single = [0u64; 256];
    let mut ring_batch = [0u64; 256];

    for t in 0..trials {
        // FixedVec single push x64
        let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 13)?;
        for _ in 0..iters {
            vec.clear();
            for &v in &batch {
                let _ = black_box(vec.try_push(black_box(v)));
            }

            let _ = black_box(vec.as_slice());
        }

        let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 14)?;
        vec_single[t] = (t1.saturating_sub(t0) * 1000) / (iters * 64);

        // FixedVec batch try_extend_copied x64
        let t2 = carbyne_sys::monotonic_nanos().map_err(|_| 15)?;
        for _ in 0..iters {
            vec.clear();
            let _ = black_box(vec.try_extend_copied(black_box(&batch)));
            let _ = black_box(vec.as_slice());
        }

        let t3 = carbyne_sys::monotonic_nanos().map_err(|_| 16)?;
        vec_batch[t] = (t3.saturating_sub(t2) * 1000) / (iters * 64);

        // RingBuf single push+pop x64
        let t4 = carbyne_sys::monotonic_nanos().map_err(|_| 17)?;
        for _ in 0..iters {
            for &v in &batch {
                let _ = ring.try_push(black_box(v));
            }

            for s in &mut sink {
                *s = ring.pop().unwrap_or(0);
            }

            let _ = black_box(&sink);
        }

        let t5 = carbyne_sys::monotonic_nanos().map_err(|_| 18)?;
        ring_single[t] = (t5.saturating_sub(t4) * 1000) / (iters * 64);

        // RingBuf batch enqueue_copied + dequeue_copied x64
        let t6 = carbyne_sys::monotonic_nanos().map_err(|_| 19)?;
        for _ in 0..iters {
            let _ = ring.enqueue_copied(black_box(&batch));
            let _ = ring.dequeue_copied(black_box(&mut sink));
            let _ = black_box(&sink);
        }

        let t7 = carbyne_sys::monotonic_nanos().map_err(|_| 20)?;
        ring_batch[t] = (t7.saturating_sub(t6) * 1000) / (iters * 64);
    }

    if full {
        out.print_hist(
            b"fixed_vec_single_push_64  ",
            &mut vec_single[..trials],
            1,
            b"ps/it",
        );

        out.print_hist(
            b"fixed_vec_batch_copy_64   ",
            &mut vec_batch[..trials],
            1,
            b"ps/it",
        );

        out.print_hist(
            b"ring_buf_single_rt_64     ",
            &mut ring_single[..trials],
            1,
            b"ps/it",
        );

        out.print_hist(
            b"ring_buf_batch_rt_64      ",
            &mut ring_batch[..trials],
            1,
            b"ps/it",
        );
    }

    Ok(())
}

fn bench_bitset_and_slotmap(args: &ProcessArgs, full: bool, out: &mut BenchOut) -> Result<(), i32> {
    let mut map = MemoryMap::new(1024 * 1024, args).map_err(|_| 30)?;
    let mut arena = map.arena();
    let trials = if full { 64usize } else { 4usize };
    let iters = if full { 2_048u64 } else { 16u64 };

    let mut bs = arena.carve_bitset(4096).map_err(|_| 31)?;
    let mut sm = arena.carve_slot_map::<u64>(256).map_err(|_| 32)?;
    let mut ids = [0u32; 64];
    let mut keys_uninit = [const { MaybeUninit::<SlotKey>::uninit() }; 64];

    let mut bs_claim = [0u64; 256];
    let mut sm_rt = [0u64; 256];

    for t in 0..trials {
        let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 33)?;
        for _ in 0..iters {
            let n = bs.claim_next_zeros(black_box(&mut ids));
            let _ = black_box(n);
            bs.release_batch(black_box(&ids[..n]));
        }

        let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 34)?;
        bs_claim[t] = (t1.saturating_sub(t0) * 1000) / (iters * 64);

        let t2 = carbyne_sys::monotonic_nanos().map_err(|_| 35)?;
        for _ in 0..iters {
            if let Ok(ks) = sm.insert_batch_with(&mut keys_uninit, |i| i as u64) {
                let mut acc = 0u64;
                for &k in ks.iter() {
                    acc = acc.wrapping_add(*sm.get(k).unwrap_or(&0));
                }

                let _ = black_box(acc);
                let _ = sm.remove_batch(ks);
            }
        }

        let t3 = carbyne_sys::monotonic_nanos().map_err(|_| 36)?;
        sm_rt[t] = (t3.saturating_sub(t2) * 1000) / (iters * 64);
    }

    if full {
        out.print_hist(
            b"bitset_claim_release_64   ",
            &mut bs_claim[..trials],
            1,
            b"ps/id",
        );

        out.print_hist(
            b"slotmap_batch_ins_get_rm  ",
            &mut sm_rt[..trials],
            1,
            b"ps/it",
        );
    }

    Ok(())
}

fn bench_fixed_table(args: &ProcessArgs, full: bool, out: &mut BenchOut) -> Result<(), i32> {
    let bytes = if full { 64 * 1024 * 1024 } else { 1024 * 1024 };
    let mut map = MemoryMap::new(bytes, args).map_err(|_| 40)?;
    let mut arena = map.arena();
    let trials = if full { 64usize } else { 4usize };

    // 1. O(1) virgin startup of 1M-entry FixedTable
    if full {
        let mut virgin_start = [0u64; 7];
        for sample in &mut virgin_start {
            let mut m = MemoryMap::new(64 * 1024 * 1024, args).map_err(|_| 41)?;
            let mut a = m.arena();
            let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 42)?;
            let tbl = a
                .carve_table::<u64, u64>(1_000_000, 0x1234)
                .map_err(|_| 43)?;
            let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 44)?;
            let _ = black_box(tbl.buckets());
            *sample = t1.saturating_sub(t0);
        }

        out.print_hist(
            b"table_1M_virgin_carve     ",
            &mut virgin_start,
            1,
            b"ns   ",
        );
    }

    // 2. L1-resident table (2048 entries) get hit / get miss / insert+remove churn
    let cap = if full { 2048usize } else { 128usize };
    let mut tbl = arena
        .carve_table::<u64, u64>(cap, 0xfeed_face)
        .map_err(|_| 45)?;
    for i in 0..(cap as u64) {
        let _ = tbl.try_insert(i, i.wrapping_mul(3));
    }

    let lookups = if full { 16_384u64 } else { 128u64 };
    let mut hit_ns = [0u64; 128];
    let mut miss_ns = [0u64; 128];
    let mut churn_ns = [0u64; 128];

    for t in 0..trials {
        let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 46)?;
        let mut acc = 0u64;
        for i in 0..lookups {
            let k = i & ((cap as u64) - 1);
            acc = acc.wrapping_add(*tbl.get(black_box(&k)).unwrap_or(&0));
        }

        let _ = black_box(acc);
        let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 47)?;
        hit_ns[t] = (t1.saturating_sub(t0) * 1000) / lookups;

        let t2 = carbyne_sys::monotonic_nanos().map_err(|_| 48)?;
        let mut miss = 0u64;
        for i in 0..lookups {
            let k = (cap as u64) + i;
            if tbl.get(black_box(&k)).is_none() {
                miss += 1;
            }
        }

        let _ = black_box(miss);
        let t3 = carbyne_sys::monotonic_nanos().map_err(|_| 49)?;
        miss_ns[t] = (t3.saturating_sub(t2) * 1000) / lookups;

        let churn_ops = if full { 2048u64 } else { 32u64 };
        let base_k = (t as u64) * churn_ops;
        let t4 = carbyne_sys::monotonic_nanos().map_err(|_| 50)?;

        for i in 0..churn_ops {
            let evict = (base_k + i) & ((cap as u64) - 1);
            let _ = tbl.remove(&evict);
            let _ = tbl.try_insert(evict, evict.wrapping_mul(5));
        }

        let t5 = carbyne_sys::monotonic_nanos().map_err(|_| 51)?;
        churn_ns[t] = (t5.saturating_sub(t4) * 1000) / churn_ops;
    }

    if full {
        out.print_hist(
            b"table_2k_get_hit          ",
            &mut hit_ns[..trials],
            1,
            b"ps/op",
        );

        out.print_hist(
            b"table_2k_get_miss         ",
            &mut miss_ns[..trials],
            1,
            b"ps/op",
        );

        out.print_hist(
            b"table_2k_rm_ins_churn     ",
            &mut churn_ns[..trials],
            1,
            b"ps/op",
        );
    }

    Ok(())
}

fn bench_bytes(args: &ProcessArgs, full: bool, out: &mut BenchOut) -> Result<(), i32> {
    let mut map = MemoryMap::new(1024 * 1024, args).map_err(|_| 60)?;
    let mut arena = map.arena();
    let mut scratch = arena
        .carve_scratch(65_536, Align::CACHE_LINE)
        .map_err(|_| 61)?;
    let trials = if full { 64usize } else { 4usize };
    let iters = if full { 4_096u64 } else { 16u64 };

    let mut dec_ps = [0u64; 128];
    let mut codec_ps = [0u64; 128];
    let mut find_ps = [0u64; 128];

    let haystack = arena.alloc_copied::<u8>(4096, b'x').map_err(|_| 62)?;
    haystack[4095] = 0;

    for t in 0..trials {
        let mut sc = scratch.scope();
        let mut bb = sc.carve_byte_buf(128).map_err(|_| 63)?;

        let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 64)?;
        for i in 0..iters {
            bb.clear();
            let _ = black_box(bb.put_dec_u64(black_box(123_456_789_012_345u64.wrapping_add(i))));
        }

        let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 65)?;
        dec_ps[t] = (t1.saturating_sub(t0) * 1000) / iters;

        let t2 = carbyne_sys::monotonic_nanos().map_err(|_| 66)?;
        for i in 0..iters {
            bb.clear();
            let _ = bb.put_u32_be(0xdead_beef);
            let _ = bb.put_u64_le(i);
            let _ = bb.put_cstr_from_bytes(b"/var/lib/carbyne/wal/00001");
            let mut r = ByteReader::new(bb.as_bytes());
            let a = r.read_u32_be().unwrap_or(0);
            let b = r.read_u64_le().unwrap_or(0);
            let c = r.read_cstr().map_or(0, |s| s.to_bytes().len());
            let _ = black_box((a, b, c));
        }

        let t3 = carbyne_sys::monotonic_nanos().map_err(|_| 67)?;
        codec_ps[t] = (t3.saturating_sub(t2) * 1000) / iters;

        let find_iters = if full { 2_048u64 } else { 8u64 };
        let t4 = carbyne_sys::monotonic_nanos().map_err(|_| 68)?;
        for _ in 0..find_iters {
            let idx = carbyne_sys::mem::find_byte(black_box(haystack), 0);
            let _ = black_box(idx);
        }

        let t5 = carbyne_sys::monotonic_nanos().map_err(|_| 69)?;
        find_ps[t] = (t5.saturating_sub(t4) * 1000) / find_iters;
    }

    if full {
        out.print_hist(
            b"bytebuf_put_dec_u64       ",
            &mut dec_ps[..trials],
            1,
            b"ps/op",
        );

        out.print_hist(
            b"bytebuf_wire_cstr_rt      ",
            &mut codec_ps[..trials],
            1,
            b"ps/op",
        );

        out.print_hist(
            b"simd_find_byte_4kb        ",
            &mut find_ps[..trials],
            1,
            b"ps/4k",
        );
    }

    Ok(())
}

fn bench_bit_io_and_columnar(full: bool, out: &mut BenchOut) -> Result<(), i32> {
    let trials = if full { 64usize } else { 4usize };
    let iters = if full { 4_096u64 } else { 16u64 };

    let mut vals32 = [0u32; 256];
    let mut vals64 = [0u64; 256];
    let mut dec32 = [0u32; 256];
    let mut dec64 = [0u64; 256];

    for i in 0..256 {
        #[allow(clippy::cast_possible_truncation)]
        {
            vals32[i] = ((i * 31 + 7) & 0x1FFF) as u32;
        }

        vals64[i] = 1_700_000_000_000 + (i as u64) * 1_000 + ((i as u64) & 7);
    }

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut bp_ps = [0u64; 256];
    let mut delta_ps = [0u64; 256];
    let mut rle_ps = [0u64; 256];
    let mut bitio_ps = [0u64; 256];

    for t in 0..trials {
        let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 70)?;
        for _ in 0..iters {
            let mut buf = ByteBuf::from_uninit_slice(&mut raw);
            let _ = bitpack_encode_u32(black_box(&vals32), 13, &mut buf);
            let _ = bitpack_decode_u32(buf.as_bytes(), 13, black_box(&mut dec32));
        }

        let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 71)?;
        bp_ps[t] = (t1.saturating_sub(t0) * 1000) / (iters * 256);

        let t2 = carbyne_sys::monotonic_nanos().map_err(|_| 72)?;
        for _ in 0..iters {
            let mut buf = ByteBuf::from_uninit_slice(&mut raw);
            let _ = delta_bitpack_encode_u64(black_box(&vals64), &mut buf);
            let _ = delta_bitpack_decode_u64(buf.as_bytes(), black_box(&mut dec64));
        }

        let t3 = carbyne_sys::monotonic_nanos().map_err(|_| 73)?;
        delta_ps[t] = (t3.saturating_sub(t2) * 1000) / (iters * 256);

        let t4 = carbyne_sys::monotonic_nanos().map_err(|_| 74)?;
        for _ in 0..iters {
            let mut buf = ByteBuf::from_uninit_slice(&mut raw);
            let _ = rle_bitpack_encode_u32(black_box(&vals32), &mut buf);
            let _ = rle_bitpack_decode_u32(buf.as_bytes(), black_box(&mut dec32));
        }

        let t5 = carbyne_sys::monotonic_nanos().map_err(|_| 75)?;
        rle_ps[t] = (t5.saturating_sub(t4) * 1000) / (iters * 256);

        let t6 = carbyne_sys::monotonic_nanos().map_err(|_| 76)?;
        for _ in 0..iters {
            let mut buf = ByteBuf::from_uninit_slice(&mut raw);
            {
                let mut bw = BitWriter::new_msb(&mut buf);
                for &v in black_box(&vals32) {
                    let _ = bw.write_bits(u64::from(v), 13);
                }

                let _ = bw.finish_one_padded();
            }

            let mut br = BitReader::new_msb(buf.as_bytes());
            let mut acc = 0u64;
            for _ in 0..256 {
                acc ^= br.read_bits(13).unwrap_or(0);
            }

            let _ = black_box(acc);
        }

        let t7 = carbyne_sys::monotonic_nanos().map_err(|_| 77)?;
        bitio_ps[t] = (t7.saturating_sub(t6) * 1000) / (iters * 256);
    }

    if full {
        out.print_hist(
            b"bitpack_u32_13b_rt_256    ",
            &mut bp_ps[..trials],
            1,
            b"ps/el",
        );

        out.print_hist(
            b"delta_bitpack_u64_rt_256  ",
            &mut delta_ps[..trials],
            1,
            b"ps/el",
        );

        out.print_hist(
            b"rle_bitpack_u32_rt_256    ",
            &mut rle_ps[..trials],
            1,
            b"ps/el",
        );

        out.print_hist(
            b"bit_io_msb_13b_rt_256     ",
            &mut bitio_ps[..trials],
            1,
            b"ps/el",
        );
    }

    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    let full = is_full_mode(args);
    let mut out = BenchOut::new();
    bench_fixed_vec_and_ring(args, full, &mut out)?;
    bench_bitset_and_slotmap(args, full, &mut out)?;
    bench_fixed_table(args, full, &mut out)?;
    bench_bytes(args, full, &mut out)?;
    bench_bit_io_and_columnar(full, &mut out)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"collections_bench ok\n");
            0
        }
        Err(code) => {
            let _ = carbyne_sys::write_stderr_all(b"collections_bench fail\n");
            code
        }
    }
}
