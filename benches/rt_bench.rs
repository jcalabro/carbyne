#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

//! Freestanding `#![no_std]` performance benchmark suite for `rcore::io`, `rcore::rt`, `rcore::sync`, and `rcore::sim`.

use core::hint::black_box;
use core::mem::MaybeUninit;

use rcore::ProcessArgs;
use rcore::alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
use rcore::bytes::ByteBuf;
use rcore::collections::SlotKey;
use rcore::io::{Completion, CompletionFlags, IoBuf, IoPoolConfig, Submission};
use rcore::time::{Clock, OsClock};

rcore::entry!(main);

struct BenchOut {
    raw: [MaybeUninit<u8>; 256],
}

impl BenchOut {
    const fn new() -> Self {
        Self {
            raw: [const { MaybeUninit::uninit() }; 256],
        }
    }

    fn print_hist_ps(&mut self, label: &[u8], samples_ns: &mut [u64], ops: u64, unit: &[u8]) {
        sort_u64(samples_ns);
        let n = samples_ns.len();
        if n == 0 || ops == 0 {
            return;
        }
        let min = (samples_ns[0] * 1000) / ops;
        let p50 = (samples_ns[n / 2] * 1000) / ops;
        let p99 = (samples_ns[(n * 99) / 100] * 1000) / ops;
        let p999 = (samples_ns[(n * 999) / 1000] * 1000) / ops;
        let max = (samples_ns[n - 1] * 1000) / ops;

        let mut buf = ByteBuf::from_uninit_slice(&mut self.raw);
        let _ = buf.put_slice(label);
        let _ = buf.put_slice(b" | min=");
        push_padded(&mut buf, min, 7);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p50=");
        push_padded(&mut buf, p50, 7);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p99=");
        push_padded(&mut buf, p99, 7);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p99.9=");
        push_padded(&mut buf, p999, 7);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" max=");
        push_padded(&mut buf, max, 7);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b"\n");
        let _ = rcore::write_stdout_all(buf.as_bytes());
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

fn is_full_mode(args: ProcessArgs) -> bool {
    if args.env(b"RCORE_BENCH") == Some(b"full") {
        return true;
    }
    for arg in args.args() {
        if arg == b"--full" || arg == b"--bench" {
            return true;
        }
    }
    false
}

#[inline(never)]
fn bench_io_seam(
    map: &mut MemoryMap,
    clock: OsClock,
    trials: usize,
    batches: u64,
    out: &mut BenchOut,
) {
    let mut arena = map.arena();
    let Ok(pool) = arena.carve_io_pool(IoPoolConfig::page_4k(128, 4096)) else {
        return;
    };
    let Ok(mut table) = arena.carve_inflight_table(128) else {
        return;
    };

    let mut samples = [0u64; 64];
    let mut bufs: [Option<IoBuf<'_>>; 64] = [const { None }; 64];
    let mut keys_uninit: [MaybeUninit<SlotKey>; 64] = [const { MaybeUninit::uninit() }; 64];
    let mut cqes = [Completion::from_raw_cqe(0, 0, 0); 64];

    // 1. Pure 64-buffer batch acquire + release on IoPool.
    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        for _ in 0..batches {
            let n = pool.acquire_batch(black_box(&mut bufs));
            let _ = black_box(n);
            let r = pool.release_batch(black_box(&mut bufs));
            let _ = black_box(r);
        }
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"io::pool_batch64_acq_rel  ",
        &mut samples[..trials],
        batches * 64,
        b" ps/op",
    );

    let mut results = [Ok(0u32); 64];

    // 2. Direct 64-buffer DMA acquire + batch SQE submit + single-pass CQE reap + release cycle.
    for s in &mut samples[..trials] {
        let mut checksum = 0u64;
        let t0 = clock.now().as_nanos();
        for _ in 0..batches {
            let _ = pool.acquire_batch(&mut bufs);
            let Ok(_keys) = table.submit_buf_batch(
                &mut keys_uninit,
                &mut bufs,
                false,
                |_, _| Submission::nop(),
                |i, v| {
                    if let Some(c_dst) = cqes.get_mut(i) {
                        *c_dst = Completion::for_key(v.key, Ok(64), CompletionFlags::NONE);
                    }
                    checksum = checksum.wrapping_add(u64::from(v.dma_len));
                },
            ) else {
                return;
            };
            let reaped = table.reap_cqe_buf_batch(&cqes, |i, _, res, buf_opt, _| {
                if let Some(b_dst) = bufs.get_mut(i) {
                    *b_dst = buf_opt;
                }
                if let Some(r_dst) = results.get_mut(i) {
                    *r_dst = res;
                }
            });
            let released = pool.release_batch(&mut bufs);
            checksum = checksum.wrapping_add((reaped ^ released) as u64);
        }
        let _ = black_box(checksum);
        let _ = black_box(&results);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"io::dma_batch64_lifecycle ",
        &mut samples[..trials],
        batches * 64,
        b" ps/op",
    );

    // 3. Two-stage (task stage_buf_batch -> reactor flush_staged_batch -> CQE complete -> harvest -> release).
    for s in &mut samples[..trials] {
        let mut checksum = 0u64;
        let t0 = clock.now().as_nanos();
        for _ in 0..batches {
            let _ = pool.acquire_batch(&mut bufs);
            let Ok(keys) =
                table.stage_buf_batch(&mut keys_uninit, &mut bufs, false, |_, _| Submission::nop())
            else {
                return;
            };
            let flushed = table.flush_staged_batch(64, |v| {
                checksum = checksum.wrapping_add(u64::from(v.dma_len));
            });
            for (c_dst, &k) in cqes.iter_mut().zip(keys.iter()) {
                *c_dst = Completion::for_key(k, Ok(64), CompletionFlags::NONE);
            }
            table.complete_batch(&cqes, |disp| {
                checksum = checksum.wrapping_add(u64::from(matches!(
                    disp,
                    rcore::io::CompletionDisposition::CompletedWake { .. }
                )));
            });
            let harvested = table.take_completed_bufs(keys, &mut bufs, &mut results);
            let released = pool.release_batch(&mut bufs);
            checksum = checksum.wrapping_add((flushed ^ harvested ^ released) as u64);
        }
        let _ = black_box(checksum);
        let _ = black_box(&results);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"io::dma_batch64_two_stage ",
        &mut samples[..trials],
        batches * 64,
        b" ps/op",
    );
}

fn main(args: ProcessArgs) -> i32 {
    let full = is_full_mode(args);
    let trials = if full { 48 } else { 8 };
    let batches = if full { 2_000 } else { 64 };

    let clock = OsClock::from_args(args);
    let cfg = MapConfig {
        page_size: args.page_size(),
        min_align: Align::PAGE_4K,
        guard: GuardPolicy::Pages(1),
        huge_pages: HugePagePolicy::Transparent,
        prefault: PrefaultPolicy::PopulateWrite,
        lock_in_ram: false,
        exclude_core_dump: true,
    };
    let Ok(mut map) = MemoryMap::with_config(4 * 1024 * 1024, cfg) else {
        return 1;
    };

    let mut out = BenchOut::new();
    if full {
        // Ramp CPU P-state to boost frequency before sampling sub-nanosecond loops.
        let warm_deadline = clock.now().as_nanos().saturating_add(25_000_000);
        let mut acc = 1u64;
        while clock.now().as_nanos() < warm_deadline {
            for _ in 0..4096 {
                acc = black_box(acc.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
            }
        }
        let _ = black_box(acc);
    }
    bench_io_seam(&mut map, clock, trials, batches, &mut out);
    0
}
