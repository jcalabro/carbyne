#![no_std]
#![no_main]

//! Freestanding `#![no_std]` allocator & virtual-memory performance benchmark suite.
//!
//! Modes:
//! - Default (`cargo test --tests`): runs a fast validation & smoke microbenchmark pass (~10 ms).
//! - Full (`just bench` / `--full` / `CARBYNE_BENCH=full`): runs multi-trial throughput and
//!   latency-distribution (`min`, `p50`, `p99`, `p99.9`, `max`) benchmarks across `MemoryMap`
//!   prefault/THP modes, virgin vs reused `Arena::alloc_zeroed`, `Scratch::scope` ticks, and
//!   single-item vs batched `Pool` acquire/release.

use core::hint::black_box;

use carbyne_alloc::{
    Align, GuardPolicy, HugePagePolicy, Lease, MapConfig, MemoryMap, Pool, PrefaultPolicy,
};
use carbyne_sys::ProcessArgs;

carbyne_sys::entry!(main);

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
struct Slot64([u64; 8]);

struct Writer {
    buf: [u8; 256],
    len: usize,
}

impl Writer {
    const fn new() -> Self {
        Self {
            buf: [0; 256],
            len: 0,
        }
    }

    fn flush(&mut self) {
        if self.len > 0 {
            let _ = carbyne_sys::write_stdout_all(&self.buf[..self.len]);
            self.len = 0;
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.len == self.buf.len() {
                self.flush();
            }

            self.buf[self.len] = b;
            self.len += 1;
        }
    }

    fn push_padded_u64(&mut self, val: u64, width: usize) {
        let mut tmp = [0u8; 24];
        let mut idx = tmp.len();
        let mut v = val;

        if v == 0 {
            idx -= 1;
            tmp[idx] = b'0';
        } else {
            while v > 0 {
                idx -= 1;
                tmp[idx] = b'0' + u8::try_from(v % 10).unwrap_or(0);
                v /= 10;
            }
        }

        let digits = tmp.len() - idx;
        for _ in digits..width {
            self.push_bytes(b" ");
        }

        self.push_bytes(&tmp[idx..]);
    }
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

fn report_hist(out: &mut Writer, label: &[u8], samples_ns: &mut [u64], divisor: u64, unit: &[u8]) {
    sort_u64(samples_ns);
    let n = samples_ns.len();
    if n == 0 || divisor == 0 {
        return;
    }

    let min = samples_ns[0] / divisor;
    let p50 = samples_ns[n / 2] / divisor;
    let p99 = samples_ns[(n * 99) / 100] / divisor;
    let p999 = samples_ns[(n * 999) / 1000] / divisor;
    let max = samples_ns[n - 1] / divisor;

    out.push_bytes(label);
    out.push_bytes(b" | min=");
    out.push_padded_u64(min, 6);
    out.push_bytes(unit);
    out.push_bytes(b" p50=");
    out.push_padded_u64(p50, 6);
    out.push_bytes(unit);
    out.push_bytes(b" p99=");
    out.push_padded_u64(p99, 6);
    out.push_bytes(unit);
    out.push_bytes(b" p99.9=");
    out.push_padded_u64(p999, 6);
    out.push_bytes(unit);
    out.push_bytes(b" max=");
    out.push_padded_u64(max, 6);
    out.push_bytes(unit);
    out.push_bytes(b"\n");
    out.flush();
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

fn bench_mmap_and_tlb(args: &ProcessArgs, full: bool, out: &mut Writer) -> Result<(), i32> {
    let bytes = if full {
        256 * 1024 * 1024
    } else {
        4 * 1024 * 1024
    };

    let trials = if full { 5usize } else { 2usize };
    let lookups = if full { 256_000u64 } else { 16_384u64 };

    let mut setup_samples = [0u64; 5];
    let mut lookup_thp = [0u64; 5];
    let mut lookup_base = [0u64; 5];

    // Map baseline 4 KiB comparison arena once outside the timed THP setup loop.
    let mut base_cfg = MapConfig::for_args(args);
    base_cfg.guard = GuardPolicy::None;
    base_cfg.huge_pages = HugePagePolicy::None;
    base_cfg.prefault = PrefaultPolicy::PopulateWrite;
    let mut map_4k = MemoryMap::with_config(bytes, base_cfg).map_err(|_| 17)?;
    let words_len_4k = map_4k.capacity() / 8;
    let mask_4k = words_len_4k - 1;

    let words_4k = {
        let mut arena_4k = map_4k.arena();
        arena_4k.alloc_zeroed::<u64>(words_len_4k).map_err(|_| 19)?
    };

    for t in 0..trials {
        let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 10)?;
        let mut map = MemoryMap::new(bytes, args).map_err(|_| 11)?;
        let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 12)?;
        setup_samples[t] = t1.saturating_sub(t0);

        let flt0 = carbyne_sys::page_fault_counts().map_err(|_| 13)?;
        let chase_ns = run_dependent_chase(&mut map, lookups)?;
        let flt1 = carbyne_sys::page_fault_counts().map_err(|_| 14)?;
        // On fragmented hosts, `kcompactd` may migrate movable 4K pages via temporary migration
        // PTEs (`ru_minflt`); demand-paging 256 MiB would incur 65,536 minor faults.
        let max_migration_faults = (bytes / args.page_size().max(4096)) as u64 / 64;

        if flt1.major != flt0.major || flt1.minor.saturating_sub(flt0.minor) > max_migration_faults
        {
            return Err(15);
        }

        lookup_thp[t] = (chase_ns * 1000) / lookups; // picoseconds per lookup
        map.unmap().map_err(|_| 16)?;

        let chase_4k_ns = run_dependent_chase_slice(words_4k, mask_4k, lookups)?;
        lookup_base[t] = (chase_4k_ns * 1000) / lookups;
    }

    map_4k.unmap().map_err(|_| 18)?;

    if full {
        report_hist(
            out,
            b"mmap_256mb_thp_prefault   ",
            &mut setup_samples[..trials],
            1_000,
            b"us",
        );

        report_hist(
            out,
            b"dep_lookup_256mb_4k_base  ",
            &mut lookup_base[..trials],
            1_000,
            b"ns",
        );

        report_hist(
            out,
            b"dep_lookup_256mb_2m_thp   ",
            &mut lookup_thp[..trials],
            1_000,
            b"ns",
        );
    }

    Ok(())
}

fn run_dependent_chase(map: &mut MemoryMap, iters: u64) -> Result<u64, i32> {
    let words_len = map.capacity() / 8;
    let mask = words_len - 1;
    let mut arena = map.arena();
    let words = arena.alloc_zeroed::<u64>(words_len).map_err(|_| 19)?;
    run_dependent_chase_slice(words, mask, iters)
}

fn run_dependent_chase_slice(words: &[u64], mask: usize, iters: u64) -> Result<u64, i32> {
    let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 20)?;
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..iters {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let idx = usize::try_from(state).unwrap_or(0) & mask;
        let v = words[idx];
        state = state.wrapping_add(v ^ 1);
    }

    let _ = black_box(state);
    let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 21)?;
    Ok(t1.saturating_sub(t0))
}

fn bench_arena_and_scratch(args: &ProcessArgs, full: bool, out: &mut Writer) -> Result<(), i32> {
    #[cfg(miri)]
    let (map_size, slice_words, samples, batches, ticks_per_batch) =
        (256 * 1024, 1024usize, 2usize, 2usize, 8u64);
    #[cfg(not(miri))]
    let (map_size, slice_words, samples, batches, ticks_per_batch) = if full {
        (
            32 * 1024 * 1024,
            128 * 1024usize,
            16usize,
            32usize,
            4_000u64,
        )
    } else {
        (8 * 1024 * 1024, 128 * 1024usize, 4usize, 4usize, 250u64)
    };

    let mut map = MemoryMap::new(map_size, args).map_err(|_| 30)?;
    let scratch_bytes = slice_words * size_of::<u64>();

    // 1. Virgin O(1) `alloc_zeroed` vs dirty `Scratch` `alloc_zeroed`.
    let mut virgin_ps = [0u64; 32];
    let mut dirty_us = [0u64; 32];

    {
        let mut root = map.arena();
        let mut scratch = root
            .carve_scratch(scratch_bytes, Align::CACHE_LINE)
            .map_err(|_| 31)?;
        // Prime scratch once so it is dirty (`virgin_zeroed == false`).
        {
            let mut s = scratch.scope();
            let b = s.alloc_copied::<u8>(scratch_bytes, 0xaa).map_err(|_| 32)?;
            let _ = black_box(b[0]);
        }

        for i in 0..samples {
            let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 33)?;
            let v_slice = black_box(&mut root)
                .alloc_zeroed::<u64>(slice_words)
                .map_err(|_| 34)?;
            let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 35)?;
            let _ = black_box(v_slice.as_ptr());
            virgin_ps[i] = t1.saturating_sub(t0) * 1_000;

            let d0 = carbyne_sys::monotonic_nanos().map_err(|_| 36)?;
            {
                let mut sc = scratch.scope();
                let d_slice = sc.alloc_zeroed::<u64>(slice_words).map_err(|_| 37)?;
                let _ = black_box(d_slice[0]);
            }

            let d1 = carbyne_sys::monotonic_nanos().map_err(|_| 38)?;
            dirty_us[i] = d1.saturating_sub(d0);
        }
    }

    // 2. Scoped `Scratch` tick latency (2 uninit batch allocations + 0-cost reset per tick).
    let mut tick_samples_ps = [0u64; 64];

    {
        let mut root = map.arena();
        let mut scratch = root
            .carve_scratch(64 * 1024, Align::CACHE_LINE)
            .map_err(|_| 39)?;

        for sample_slot in tick_samples_ps.iter_mut().take(batches) {
            let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 40)?;
            let mut acc = 0u64;
            for tick in 0..ticks_per_batch {
                let mut scope = scratch.scope();
                let a = scope.alloc_uninit::<Slot64>(8).map_err(|_| 41)?;
                let c = scope.alloc_uninit::<u64>(32).map_err(|_| 42)?;
                let _ = a[0].write(Slot64([tick; 8]));
                let v = c[0].write(tick ^ 7);
                acc = acc.wrapping_add(*v);
            }

            let _ = black_box(acc);
            let elapsed_ns = carbyne_sys::monotonic_nanos()
                .map_err(|_| 43)?
                .saturating_sub(t0);
            *sample_slot = (elapsed_ns * 1_000) / ticks_per_batch;
        }
    }

    if full {
        report_hist(
            out,
            b"arena_virgin_zeroed_1mb   ",
            &mut virgin_ps[..samples],
            1_000,
            b"ns",
        );

        report_hist(
            out,
            b"scratch_memset_zeroed_1mb ",
            &mut dirty_us[..samples],
            1_000,
            b"us",
        );

        report_hist(
            out,
            b"scratch_scope_tick_2alloc ",
            &mut tick_samples_ps[..batches],
            1,
            b"ps",
        );
    }

    map.unmap().map_err(|_| 44)?;
    Ok(())
}

#[inline(never)]
fn pool_single_round(pool: &Pool<'_, Slot64>, count: usize) -> Result<(), i32> {
    let mut held: [Option<Lease<'_, Slot64>>; 64] = [const { None }; 64];
    for slot in held.iter_mut().take(count) {
        let uninit = pool.acquire_one_uninit().ok_or(55)?;
        *slot = Some(uninit.write(Slot64([1; 8])));
    }

    let _ = black_box(&held);
    Ok(())
}

#[inline(never)]
fn pool_batch64_round(pool: &Pool<'_, Slot64>) -> Result<(), i32> {
    let mut batch = [const { None }; 64];
    let got = pool.acquire_copied(&mut batch, Slot64([1; 8]));
    if got != 64 {
        return Err(56);
    }

    let _ = black_box(&batch);
    let _ = pool.release_batch(&mut batch);
    Ok(())
}

#[inline(never)]
fn pool_batch64_uninit_round(pool: &Pool<'_, Slot64>) -> Result<(), i32> {
    let mut batch = [const { None }; 64];
    let got = pool.acquire_uninit(&mut batch);
    if got != 64 {
        return Err(57);
    }

    let _ = black_box(&batch);
    let _ = pool.release_uninit_batch(&mut batch);
    Ok(())
}

fn bench_pool_throughput(args: &ProcessArgs, full: bool, out: &mut Writer) -> Result<(), i32> {
    #[cfg(miri)]
    let (map_bytes, pool_cap, samples, rounds) = (256 * 1024usize, 128u32, 1usize, 2u64);
    #[cfg(not(miri))]
    let (map_bytes, pool_cap, samples, rounds) = if full {
        (4 * 1024 * 1024usize, 1024u32, 32usize, 1_000u64)
    } else {
        (4 * 1024 * 1024usize, 1024u32, 4usize, 32u64)
    };

    let mut map = MemoryMap::new(map_bytes, args).map_err(|_| 50)?;
    let mut arena = map.arena();
    let pool = arena.carve_pool::<Slot64>(pool_cap).map_err(|_| 51)?;

    let mut single_ps = [0u64; 64];
    let mut batch_copy_ps = [0u64; 64];
    let mut batch_uninit_ps = [0u64; 64];

    for s in 0..samples {
        let items = rounds * 64;

        let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 52)?;
        for _ in 0..rounds {
            pool_single_round(black_box(&pool), 64)?;
        }

        let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 53)?;
        single_ps[s] = ((t1.saturating_sub(t0)) * 1_000) / items;

        let b0 = carbyne_sys::monotonic_nanos().map_err(|_| 54)?;
        for _ in 0..rounds {
            pool_batch64_round(black_box(&pool))?;
        }

        let b1 = carbyne_sys::monotonic_nanos().map_err(|_| 58)?;
        batch_copy_ps[s] = ((b1.saturating_sub(b0)) * 1_000) / items;

        let u0 = carbyne_sys::monotonic_nanos().map_err(|_| 59)?;
        for _ in 0..rounds {
            pool_batch64_uninit_round(black_box(&pool))?;
        }

        let u1 = carbyne_sys::monotonic_nanos().map_err(|_| 60)?;
        batch_uninit_ps[s] = ((u1.saturating_sub(u0)) * 1_000) / items;
    }

    if full {
        report_hist(
            out,
            b"pool_single_init64B_drop  ",
            &mut single_ps[..samples],
            1,
            b"ps",
        );

        report_hist(
            out,
            b"pool_batch64_copied_64B   ",
            &mut batch_copy_ps[..samples],
            1,
            b"ps",
        );

        report_hist(
            out,
            b"pool_batch64_uninit_64B   ",
            &mut batch_uninit_ps[..samples],
            1,
            b"ps",
        );
    }

    Ok(())
}

fn bench_mem_routines(args: &ProcessArgs, full: bool, out: &mut Writer) -> Result<(), i32> {
    #[cfg(miri)]
    let (buf_len, samples, iters) = (4096usize, 1usize, 2u64);
    #[cfg(not(miri))]
    let (buf_len, samples, iters) = if full {
        (65_536usize, 32usize, 500u64)
    } else {
        (4096usize, 2usize, 8u64)
    };

    let mut map = MemoryMap::new(buf_len * 4, args).map_err(|_| 70)?;
    let mut arena = map.arena();
    let buf_a = arena.alloc_copied::<u8>(buf_len, 0x5a).map_err(|_| 71)?;
    let buf_b = arena.alloc_copied::<u8>(buf_len, 0x5a).map_err(|_| 72)?;

    let mut cmp_ns = [0u64; 32];
    let mut move_back_ns = [0u64; 32];

    for s in 0..samples {
        let t0 = carbyne_sys::monotonic_nanos().map_err(|_| 73)?;
        let mut acc = 0i32;
        for _ in 0..iters {
            acc = acc.wrapping_add(carbyne_sys::mem::compare(
                black_box(&*buf_a),
                black_box(&*buf_b),
            ));
        }

        let _ = black_box(acc);
        let t1 = carbyne_sys::monotonic_nanos().map_err(|_| 74)?;
        cmp_ns[s] = t1.saturating_sub(t0) / iters;

        let m0 = carbyne_sys::monotonic_nanos().map_err(|_| 75)?;
        for _ in 0..iters {
            let _ = black_box(carbyne_sys::mem::copy_within(
                black_box(&mut *buf_a),
                0,
                1,
                buf_len - 1,
            ));
        }

        let m1 = carbyne_sys::monotonic_nanos().map_err(|_| 76)?;
        move_back_ns[s] = m1.saturating_sub(m0) / iters;
    }

    if full {
        report_hist(
            out,
            b"mem_compare_64kb          ",
            &mut cmp_ns[..samples],
            1,
            b"ns",
        );

        report_hist(
            out,
            b"mem_move_backward_64kb    ",
            &mut move_back_ns[..samples],
            1,
            b"ns",
        );
    }

    map.unmap().map_err(|_| 77)?;
    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    let full = is_full_mode(args);
    let mut out = Writer::new();

    if full {
        out.push_bytes(b"=== carbyne freestanding allocator benchmark suite ===\n");
        out.flush();
    }

    #[cfg(not(miri))]
    bench_mmap_and_tlb(args, full, &mut out)?;
    #[cfg(miri)]
    let _ = bench_mmap_and_tlb;

    bench_arena_and_scratch(args, full, &mut out)?;
    bench_pool_throughput(args, full, &mut out)?;
    bench_mem_routines(args, full, &mut out)?;

    if !full {
        out.push_bytes(b"alloc_bench ok\n");
        out.flush();
    }

    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
