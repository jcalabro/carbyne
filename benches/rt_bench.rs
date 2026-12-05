#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send)]

//! Freestanding `#![no_std]` performance benchmark suite for `rcore::io`, `rcore::rt`, `rcore::sync`, and `rcore::sim`.

use core::cell::Cell;
use core::hint::black_box;
use core::mem::MaybeUninit;

use rcore::ProcessArgs;
use rcore::alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
use rcore::bytes::ByteBuf;
use rcore::collections::SlotKey;
use rcore::io::{Completion, CompletionFlags, IoBuf, IoPoolConfig, ShardId, Submission};
use rcore::rand::{Rng, Seed};
use rcore::rt::{InlineSlabConfig, ShardConfig, ShardCtx, TaskPool};
use rcore::sim::EventWheel;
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
        let warm_deadline = clock.now().as_nanos().saturating_add(150_000_000);
        let mut acc = 1u64;
        while clock.now().as_nanos() < warm_deadline {
            for _ in 0..4096 {
                acc = black_box(acc.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
            }
        }
        let _ = black_box(acc);
    }
    bench_io_seam(&mut map, clock, trials, batches, &mut out);
    bench_rt_and_sync(&mut map, clock, trials, batches, &mut out);
    bench_sim_wheel(&mut map, clock, trials, batches, &mut out);
    0
}

async fn make_yield_task(ctx: ShardCtx<'_>, done: &Cell<u64>) {
    ctx.yield_now().await;
    done.set(done.get().wrapping_add(1));
}

#[inline(never)]
fn bench_rt_and_sync(
    map: &mut MemoryMap,
    clock: OsClock,
    trials: usize,
    batches: u64,
    out: &mut BenchOut,
) {
    let counter = Cell::new(0u64);
    let mut arena = map.arena();
    let mut cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xBEEF_5200));
    cfg.max_tasks = 128;
    cfg.inline_slabs = InlineSlabConfig::new(128, 16, 16);
    cfg.register_debug_root = false;
    let Ok(mut exec) = arena.carve_shard_executor(cfg) else {
        return;
    };
    let ctx = exec.ctx();

    let mut probe_pool: Option<TaskPool<'_, _>> = None;
    if false {
        let f = make_yield_task(ctx, &counter);
        if let Some(ref p) = probe_pool {
            let _ = ctx.spawn_from_pool(p, f);
        }
    }
    let _ = &mut probe_pool;
    let Ok(task_pool) = arena.carve_task_pool(64) else {
        return;
    };
    let Ok(sem) = arena.carve_semaphore(64, 64) else {
        return;
    };
    let Ok(chan) = arena.carve_local_channel::<u64>(64, 16) else {
        return;
    };

    let mut samples = [0u64; 64];

    // 1. Inline slab: batch-64 task spawn + yield + wake + complete!
    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        for _ in 0..batches {
            let n = ctx.spawn_batch_with(64, |_| make_yield_task(ctx, &counter));
            let (_, done) = exec.poll_ready_tasks(128);
            if n != 64 || done != 64 {
                rcore::exit(20);
            }
        }
        let _ = black_box(counter.get());
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"rt::inline_spawn_yield_64 ",
        &mut samples[..trials],
        batches * 64,
        b" ps/op",
    );

    // 2. Typed `TaskPool<F>`: batch-64 task spawn + yield + wake + complete!
    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        for _ in 0..batches {
            let n =
                ctx.spawn_from_pool_batch_with(&task_pool, 64, |_| make_yield_task(ctx, &counter));
            let (_, done) = exec.poll_ready_tasks(128);
            if n != 64 || done != 64 {
                rcore::exit(21);
            }
        }
        let _ = black_box(counter.get());
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"rt::pool_spawn_yield_64   ",
        &mut samples[..trials],
        batches * 64,
        b" ps/op",
    );

    // 2b. Single-item `ctx.spawn_from_pool` + yield + wake + complete!
    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        for _ in 0..batches {
            for _ in 0..64 {
                if let Ok(h) = ctx.spawn_from_pool(&task_pool, make_yield_task(ctx, &counter)) {
                    h.detach();
                }
            }
            let (_, done) = exec.poll_ready_tasks(128);
            if done != 64 {
                rcore::exit(22);
            }
        }
        let _ = black_box(counter.get());
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"rt::single_spawn_yield_64 ",
        &mut samples[..trials],
        batches * 64,
        b" ps/op",
    );

    // 3. Uncontended `Semaphore` try_acquire + release.
    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        for _ in 0..batches {
            for _ in 0..64 {
                let p = sem.try_acquire(black_box(1));
                let _ = black_box(&p);
                drop(p);
            }
        }
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"sync::sem_uncontended_64  ",
        &mut samples[..trials],
        batches * 64,
        b" ps/op",
    );

    // 4. Bounded `LocalChannel` 64-item batch send + batch receive.
    let mut tx_src = [None; 64];
    let mut rx_dst = [MaybeUninit::<u64>::uninit(); 64];
    for s in &mut samples[..trials] {
        let mut sum = 0u64;
        let t0 = clock.now().as_nanos();
        for _ in 0..batches {
            for (i, slot) in tx_src.iter_mut().enumerate() {
                *slot = Some(black_box(i as u64));
            }
            let sent = chan.try_send_batch(&mut tx_src);
            let slice = chan.try_recv_batch(&mut rx_dst);
            sum = sum.wrapping_add((sent ^ slice.len()) as u64);
        }
        let _ = black_box(sum);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"sync::channel_batch64     ",
        &mut samples[..trials],
        batches * 64,
        b" ps/op",
    );
}

#[inline(never)]
fn bench_sim_wheel(
    map: &mut MemoryMap,
    clock: OsClock,
    trials: usize,
    batches: u64,
    out: &mut BenchOut,
) {
    let mut arena = map.arena();
    let Ok(mut wheel) = EventWheel::new_in(&mut arena, 8_192, 0, 0u64) else {
        return;
    };
    let mut rng = Rng::from_seed(Seed::from_u64(0x51A0_B39C));
    for i in 0..4_096u64 {
        let delta = 1 + (rng.next_u64() & 0x3FFF);
        let _ = wheel.push(delta, i);
    }

    let mut samples = [0u64; 64];
    let ops_per_trial = batches * 64;
    for s in &mut samples[..trials] {
        let mut acc = 0u64;
        let t0 = clock.now().as_nanos();
        for i in 0..ops_per_trial {
            if let Some((at_ns, payload)) = wheel.pop_next() {
                acc = acc.wrapping_add(payload);
                let delta = 1 + (rng.next_u64() & 0x3FFF);
                let _ = wheel.push(at_ns.wrapping_add(delta), i);
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"sim::event_wheel_4096     ",
        &mut samples[..trials],
        ops_per_trial,
        b" ps/ev",
    );
}
