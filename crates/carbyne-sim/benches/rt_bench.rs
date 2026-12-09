#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send)]

//! Freestanding `#![no_std]` performance benchmark suite for `carbyne_sys::io`, `carbyne_sys::rt`, `carbyne_sys::sync`, and `carbyne_sys::sim`.

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod os_bench {
    use core::cell::Cell;
    use core::hint::black_box;
    use core::mem::MaybeUninit;

    use carbyne_alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
    use carbyne_bytes::ByteBuf;
    use carbyne_collections::SlotKey;
    use carbyne_io::ArenaIoExt;
    use carbyne_io::{Completion, CompletionFlags, IoBuf, IoPoolConfig, ShardId, Submission};
    use carbyne_rand::{Rng, Seed};
    use carbyne_runtime::ArenaRuntimeExt;
    use carbyne_runtime::{InlineSlabConfig, ShardConfig, ShardCtx, TaskPool};
    use carbyne_sim::EventWheel;
    use carbyne_sys::ProcessArgs;
    use carbyne_time::{Clock, OsClock};

    #[cfg(not(miri))]
    use carbyne_io::{IoPool, RawIoHandle};
    #[cfg(not(miri))]
    use carbyne_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    #[cfg(not(miri))]
    use carbyne_path::{DirFd, FileMode, LeafName, OpenHow, ResolveFlags};
    #[cfg(not(miri))]
    use carbyne_runtime::sync::SmpMesh;
    #[cfg(not(miri))]
    use carbyne_runtime::thread::{self, ThreadConfig, ThreadStack};
    #[cfg(all(target_os = "linux", not(miri)))]
    use carbyne_runtime::uring::{LinuxUring, UringConfig};
    #[cfg(not(miri))]
    use carbyne_runtime::{
        DiskSchedConfig, OsReactor, OsReactorConfig, ShardedConfig, ShardedMaps, ShardedRuntime,
        TimerPrecision, TopologyConfig, TopologyMap,
    };
    #[cfg(all(target_vendor = "apple", not(miri)))]
    use carbyne_sys::os::darwin::{AsRawFd, FromRawFd};
    #[cfg(all(target_os = "linux", not(miri)))]
    use carbyne_sys::os::linux::{AsRawFd, FromRawFd, set_thread_affinity};
    #[cfg(not(miri))]
    use carbyne_sys::{ErrorKind, OsError};
    #[cfg(not(miri))]
    use carbyne_time::Duration;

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

    fn sort_u64(samples: &mut [u64]) {
        carbyne_math::algo::pdqsort(samples);
    }

    fn is_full_mode(args: ProcessArgs) -> bool {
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
        let mut cqes = [Completion {
            user_data: 0,
            result: Ok(0),
            flags: CompletionFlags::NONE,
        }; 64];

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
                let Ok(keys) = table
                    .stage_buf_batch(&mut keys_uninit, &mut bufs, false, |_, _| Submission::nop())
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
                        carbyne_io::CompletionDisposition::CompletedWake { .. }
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

    pub(crate) fn run(args: ProcessArgs) -> i32 {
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
        #[cfg(not(miri))]
        bench_uring_live(args, clock, trials, full, &mut out);
        #[cfg(not(miri))]
        bench_smp_multicore(args, clock, trials, full, &mut out);
        #[cfg(not(miri))]
        bench_flagship_sharded_rpc(args, clock, full, &mut out);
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
                    carbyne_sys::exit(20);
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
                let n = ctx
                    .spawn_from_pool_batch_with(&task_pool, 64, |_| make_yield_task(ctx, &counter));
                let (_, done) = exec.poll_ready_tasks(128);
                if n != 64 || done != 64 {
                    carbyne_sys::exit(21);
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
                    carbyne_sys::exit(22);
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

    #[cfg(not(miri))]
    #[inline(never)]
    fn bench_uring_live(
        args: ProcessArgs,
        clock: OsClock,
        trials: usize,
        full: bool,
        out: &mut BenchOut,
    ) {
        let mut cfg = MapConfig::for_args(&args);
        cfg.min_align = Align::PAGE_64K;
        cfg.guard = GuardPolicy::Pages(1);
        cfg.huge_pages = HugePagePolicy::None;
        cfg.prefault = PrefaultPolicy::PopulateWrite;
        let Ok(mut map) = MemoryMap::with_config(16 * 1024 * 1024, cfg) else {
            return;
        };

        // 1. Live `LinuxUring` batched-64 NOP throughput (`<= 25 ns/op` gate on modern x86_64).
        #[cfg(target_os = "linux")]
        {
            let mut arena = map.arena();
            let mut ring_cfg = UringConfig::new(128, 128);
            ring_cfg.direct_file_capacity = 0;
            let Ok(mut ring) = LinuxUring::new_in(&mut arena, ring_cfg) else {
                return;
            };

            let mut cqe_buf = [Completion {
                user_data: 0,
                result: Ok(0),
                flags: CompletionFlags::NONE,
            }; 64];

            let mut samples = [0u64; 64];
            let ring_batches = if full { 500u64 } else { 32u64 };

            // Warm up 8 batches.
            run_uring_nop_loop(&mut ring, &mut cqe_buf, 8);

            for s in &mut samples[..trials] {
                let t0 = clock.now().as_nanos();
                run_uring_nop_loop(&mut ring, &mut cqe_buf, ring_batches);
                *s = clock.now().as_nanos().saturating_sub(t0);
            }

            out.print_hist_ps(
                b"uring::nop_batch64        ",
                &mut samples[..trials],
                ring_batches * 64,
                b" ps/op",
            );

            drop(ring);
        }

        #[cfg(not(target_os = "linux"))]
        let _ = trials;

        // 2. Live `OsReactor` pipelined loopback TCP 64-byte RPC echo + 4 KiB WAL write.
        let mut arena2 = map.arena();
        let Ok(pool_v) = IoPool::new_in(&mut arena2, IoPoolConfig::page_4k(64, 4096)) else {
            return;
        };

        let Ok(io_pool) = arena2.alloc_val(pool_v) else {
            return;
        };

        let io_pool: &_ = io_pool;

        let mut s_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0xB39C_5501));
        s_cfg.max_tasks = 32;
        s_cfg.max_inflight_io = 128;
        s_cfg.register_debug_root = false;
        let r_cfg = OsReactorConfig::new(s_cfg, TimerPrecision::Precise)
            .with_disk_sched(DiskSchedConfig::disabled());
        let Ok(mut reactor) = OsReactor::new_in(&mut arena2, clock, r_cfg) else {
            return;
        };

        let _ = reactor.register_io_pool(io_pool);

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok((listener, bound_addr)) = carbyne_io::bind_tcp_listener(loop_any, 16, false) else {
            return;
        };

        let Ok(cli_raw) = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4) else {
            return;
        };

        let Ok(cli_conn) = arena2.alloc_val(cli_raw) else {
            return;
        };

        let cli_conn: &_ = cli_conn;

        let rpc_rounds = if full { 256usize } else { 32usize };
        let Ok(rpc_samples) = arena2.alloc_val([const { Cell::new(0u64) }; 256]) else {
            return;
        };

        let rpc_samples: &_ = rpc_samples;

        let ctx = reactor.ctx();
        let listener_raw = listener.raw_handle();
        let _ = reactor.spawn(async move {
            let l = carbyne_io::TcpListenerCap::from_raw(listener_raw);
            let Ok(srv) = ctx.accept_direct(&l, None).await else {
                return;
            };

            let Some(mut sbuf) = io_pool.acquire_one() else {
                return;
            };

            loop {
                let (rr, b1) = ctx.recv_some(&srv, sbuf, None).await;
                sbuf = b1;
                match rr {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = sbuf.resize_zeroed(n);
                        let (sr, b2) = ctx.send_all(&srv, sbuf, None).await;
                        sbuf = b2;
                        if sr.is_err() {
                            break;
                        }
                    }
                }
            }

            drop(sbuf);
            let _ = ctx.close_raw(srv.into_raw(), None).await;
        });

        let _ = reactor.spawn(async move {
            if ctx.connect(cli_conn, bound_addr, None).await.is_err() {
                return;
            }

            let Some(mut tx) = io_pool.acquire_one() else {
                return;
            };

            let Some(mut rx) = io_pool.acquire_one() else {
                return;
            };

            for idx in 0..rpc_rounds {
                let t0 = clock.now().as_nanos();
                tx.clear();
                let _ = tx.put_slice(&[0x55u8; 64]);
                let (sr, tx2) = ctx.send_all(cli_conn, tx, None).await;
                tx = tx2;
                if sr.is_err() {
                    break;
                }

                let mut got = 0usize;
                while got < 64 {
                    let (rr, rx2) = ctx.recv_some(cli_conn, rx, None).await;
                    rx = rx2;
                    match rr {
                        Ok(n) if n > 0 => got += n,
                        _ => break,
                    }
                }

                if let Some(cell) = rpc_samples.get(idx) {
                    cell.set(clock.now().as_nanos().saturating_sub(t0));
                }
            }

            drop(tx);
            drop(rx);
            let _ = ctx
                .shutdown(cli_conn, carbyne_io::ShutdownHow::Write, None)
                .await;
        });

        let _ = reactor.run_until_done();
        if let RawIoHandle::OsFd(fd) = cli_conn.raw_handle() {
            let _ = carbyne_sys::os::fs::close(fd);
        }

        if let RawIoHandle::OsFd(fd) = listener_raw {
            let _ = carbyne_sys::os::fs::close(fd);
        }

        let mut rpc_ns = [0u64; 256];
        for i in 0..rpc_rounds {
            rpc_ns[i] = rpc_samples[i].get();
        }

        out.print_hist_ps(
            b"uring::tcp_rpc_echo_64b   ",
            &mut rpc_ns[..rpc_rounds],
            1000,
            b" ns/op",
        );

        // 3. 4 KiB WAL sequential write throughput via `UringReactor` (`WRITE_FIXED`).
        let mut wal_path = *b"/tmp/carbyne_wal_bench_00000000";
        let mut ent = [0u8; 4];
        let _ = carbyne_sys::os::entropy::fill(&mut ent);
        let hex = b"0123456789abcdef";

        for (i, &b) in ent.iter().enumerate() {
            wal_path[21 + i * 2] = hex[(b >> 4) as usize];
            wal_path[22 + i * 2] = hex[(b & 0xF) as usize];
        }

        let mut wal_lbuf = [0u8; 40];
        let wal_leaf = wal_path
            .strip_prefix(b"/tmp/")
            .and_then(|b| {
                let l = b.len().min(39);
                wal_lbuf[..l].copy_from_slice(&b[..l]);
                wal_lbuf[l] = 0;
                core::ffi::CStr::from_bytes_until_nul(&wal_lbuf[..=l]).ok()
            })
            .and_then(LeafName::from_cstr);
        if let Some(leaf) = wal_leaf
            && let Ok(tmp) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ = carbyne_io::mkdir_at_sync(DirFd::from_fd(tfd), leaf, FileMode::PRIVATE_DIR);
            let _ = carbyne_sys::os::fs::close(tfd);
        }
        if let Ok(wdir_v) = carbyne_io::open_dir_sync(DirFd::CWD, &wal_path, ResolveFlags::NONE)
            && let Ok(wdir) = arena2.alloc_val(wdir_v)
        {
            let wdir: &_ = wdir;
            let wal_rounds = if full { 256usize } else { 32usize };
            let Ok(wal_samples) = arena2.alloc_val([const { Cell::new(0u64) }; 256]) else {
                return;
            };

            let wal_samples: &_ = wal_samples;
            let _ = reactor.spawn(async move {
                let Some(mut wbuf) = io_pool.acquire_one() else {
                    return;
                };

                let (fo, wb) = ctx
                    .open_file_direct_at(
                        wdir,
                        b"wal.seg",
                        OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                        None,
                        wbuf,
                        None,
                    )
                    .await;
                wbuf = wb;
                let Ok(wf) = fo else {
                    drop(wbuf);
                    return;
                };

                let _ = ctx
                    .fallocate(
                        &wf,
                        carbyne_path::FallocateMode::ALLOCATE,
                        0,
                        (wal_rounds * 4096) as u64,
                        None,
                    )
                    .await;
                let _ = wbuf.resize_zeroed(4096);
                wbuf.as_mut_slice().fill(0xA7);

                for i in 0..wal_rounds {
                    let t0 = clock.now().as_nanos();
                    let (wr, wb2) = ctx.write_at(&wf, (i * 4096) as u64, wbuf, None).await;
                    wbuf = wb2;
                    if wr != Ok(4096) {
                        break;
                    }

                    if let Some(c) = wal_samples.get(i) {
                        c.set(clock.now().as_nanos().saturating_sub(t0));
                    }
                }

                let _ = ctx.fsync(&wf, true, None).await;
                let _ = ctx.close_raw(wf.into_raw(), None).await;
                let (_, wb3) = ctx
                    .unlink_at(
                        wdir,
                        LeafName::from_cstr(c"wal.seg").unwrap(),
                        carbyne_path::UnlinkFlags::NONE,
                        wbuf,
                        None,
                    )
                    .await;
                drop(wb3);
            });

            let _ = reactor.run_until_done();
            if let RawIoHandle::OsFd(fd) = wdir.raw_handle() {
                let _ = carbyne_sys::os::fs::close(fd);
            }

            if let Some(leaf) = wal_leaf
                && let Ok(tmp) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
                && let RawIoHandle::OsFd(tfd) = tmp.into_raw()
            {
                let _ = carbyne_io::unlink_at_sync(
                    DirFd::from_fd(tfd),
                    leaf,
                    carbyne_path::UnlinkFlags::REMOVEDIR,
                );
                let _ = carbyne_sys::os::fs::close(tfd);
            }

            let mut wal_ns = [0u64; 256];
            for i in 0..wal_rounds {
                wal_ns[i] = wal_samples[i].get();
            }

            out.print_hist_ps(
                b"uring::wal_write_fixed_4k ",
                &mut wal_ns[..wal_rounds],
                1000,
                b" ns/op",
            );
        }
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    #[inline(never)]
    fn run_uring_nop_loop(ring: &mut LinuxUring<'_>, cqe_buf: &mut [Completion; 64], batches: u64) {
        for _ in 0..batches {
            for i in 0..64u32 {
                let Some(k) = SlotKey::from_u64((1u64 << 32) | u64::from(i)) else {
                    return;
                };

                let _ = ring.push_nop(k);
            }

            let _ = ring.submit_and_wait(64, None);
            let mut reaped = 0usize;
            while reaped < 64 {
                match ring.reap_batch(cqe_buf) {
                    Ok(n) if n > 0 => reaped += n,
                    _ => {
                        let _ = ring.submit_and_wait(1, None);
                    }
                }
            }
        }
    }

    #[cfg(not(miri))]
    #[allow(clippy::cast_possible_truncation)]
    #[inline(never)]
    fn bench_smp_multicore(
        args: ProcessArgs,
        clock: OsClock,
        trials: usize,
        full: bool,
        out: &mut BenchOut,
    ) {
        use core::sync::atomic::{AtomicU64, Ordering};

        let page_size = args.page_size();
        let topo = carbyne_sys::os::topology::discover(
            TopologyConfig::physical_cores_only().with_max_shards(2),
        );
        #[allow(unused_variables)]
        let pin = topo.num_shards() >= 2;
        let use_topo = if pin { topo } else { TopologyMap::uniform(2) };

        let Ok(mut map) =
            MemoryMap::with_config(8 * 1024 * 1024, MapConfig::for_page_size(page_size))
        else {
            return;
        };

        let mut arena = map.arena();
        let Ok(mesh_val) = SmpMesh::<u64>::new_in(&mut arena, 2, 4096) else {
            return;
        };

        let Ok(mesh) = arena.alloc_val(mesh_val) else {
            return;
        };

        let (Some(ep0), Some(ep1)) = (
            mesh.claim_endpoint(ShardId::ZERO),
            mesh.claim_endpoint(ShardId::new(1)),
        ) else {
            return;
        };

        let Ok(mut st1) = ThreadStack::new(64 * 1024, page_size) else {
            return;
        };

        #[cfg(target_os = "linux")]
        if pin && let Some(c0) = use_topo.core_for_shard(ShardId::ZERO) {
            let _ = set_thread_affinity(&c0.cpuset());
        }

        let stream_batches = if full { 4_000u64 } else { 256u64 };
        let rtt_rounds = if full { 16_384u64 } else { 1_024u64 };
        let phase_gate = AtomicU64::new(0);
        let done_gate = AtomicU64::new(0);

        let mut stream_samples = [0u64; 64];
        let mut rtt_samples = [0u64; 64];

        #[allow(unused_mut)]
        let mut worker_cfg = ThreadConfig::new();
        #[cfg(target_os = "linux")]
        if pin && let Some(c1) = use_topo.core_for_shard(ShardId::new(1)) {
            worker_cfg = worker_cfg.with_affinity(c1.cpuset(), false);
        }

        thread::scope(|s| {
            let pg = &phase_gate;
            let dg = &done_gate;
            let Ok(h1) = s.spawn(&mut st1, worker_cfg, move || {
                let smp1 = ep1.local();
                let mut sum = 0u64;

                // Warmup + `trials` stream trials (`1..=trials + 1`).
                let total_stream_runs = (trials + 1) as u64;
                let msgs_per_run = (stream_batches * 64) as usize;
                for run in 1..=total_stream_runs {
                    while pg.load(Ordering::Acquire) < run {
                        core::hint::spin_loop();
                    }

                    let mut got = 0usize;
                    while got < msgs_per_run {
                        let n = smp1.drain_slice_copy(ShardId::ZERO, 256, |slice| {
                            for &v in slice {
                                sum = sum.wrapping_add(v);
                            }
                        });

                        if n == 0 {
                            core::hint::spin_loop();
                        } else {
                            got += n;
                        }
                    }

                    dg.store(run, Ordering::Release);
                }

                // Warmup + `trials` ping-pong RTT trials.
                for run in 1..=total_stream_runs {
                    let tag = total_stream_runs + run;
                    while pg.load(Ordering::Acquire) < tag {
                        core::hint::spin_loop();
                    }

                    for _ in 0..rtt_rounds {
                        let mut val = 0u64;
                        while smp1.drain_from(ShardId::ZERO, 1, |v| val = v) == 0 {
                            core::hint::spin_loop();
                        }

                        while smp1.try_send(ShardId::ZERO, val.wrapping_add(1)).is_err() {
                            core::hint::spin_loop();
                        }
                    }

                    dg.store(tag, Ordering::Release);
                }

                sum
            }) else {
                return;
            };

            let smp0 = ep0.local();
            let tx_batch = [1u64; 64];
            let total_stream_runs = (trials + 1) as u64;
            let msgs_per_run = (stream_batches * 64) as usize;

            for run in 1..=total_stream_runs {
                phase_gate.store(run, Ordering::Release);
                let t0 = clock.now().as_nanos();
                let mut sent = 0usize;

                while sent < msgs_per_run {
                    let mut tick_staged = 0usize;
                    for _ in 0..4 {
                        if sent >= msgs_per_run {
                            break;
                        }

                        let chunk = (msgs_per_run - sent).min(64);
                        let n = smp0.stage_batch_copy(ShardId::new(1), &tx_batch[..chunk]);
                        if n == 0 {
                            break;
                        }

                        sent += n;
                        tick_staged += n;
                    }

                    if tick_staged > 0 {
                        let _ = smp0.flush_staged();
                    } else {
                        core::hint::spin_loop();
                    }
                }

                while done_gate.load(Ordering::Acquire) < run {
                    core::hint::spin_loop();
                }

                let elapsed = clock.now().as_nanos().saturating_sub(t0);
                if run >= 2
                    && let Some(slot) = stream_samples.get_mut((run - 2) as usize)
                {
                    *slot = elapsed;
                }
            }

            for run in 1..=total_stream_runs {
                let tag = total_stream_runs + run;
                phase_gate.store(tag, Ordering::Release);
                let t0 = clock.now().as_nanos();
                let mut token = 1u64;

                for _ in 0..rtt_rounds {
                    while smp0.try_send(ShardId::new(1), token).is_err() {
                        core::hint::spin_loop();
                    }

                    while smp0.drain_from(ShardId::new(1), 1, |v| token = v) == 0 {
                        core::hint::spin_loop();
                    }
                }

                let _ = black_box(token);
                while done_gate.load(Ordering::Acquire) < tag {
                    core::hint::spin_loop();
                }

                let elapsed = clock.now().as_nanos().saturating_sub(t0);
                if run >= 2
                    && let Some(slot) = rtt_samples.get_mut((run - 2) as usize)
                {
                    *slot = elapsed;
                }
            }

            let _ = h1.join();
        });

        out.print_hist_ps(
            b"smp::spsc_stream_batch64  ",
            &mut stream_samples[..trials],
            stream_batches * 64,
            b" ps/msg",
        );

        out.print_hist_ps(
            b"smp::spsc_pingpong_rtt    ",
            &mut rtt_samples[..trials],
            rtt_rounds,
            b" ps/rtt",
        );

        // 3. Sleeping-shard `IORING_OP_MSG_RING` wake latency (`P0` wakes `P1` parked in `io_uring_enter`).
        let mut wake_ns = [0u64; 256];
        let wake_rounds = (if full { 256usize } else { 32usize }).min(wake_ns.len());
        let Ok(wake_samples) = arena.alloc_val([const { AtomicU64::new(0) }; 256]) else {
            return;
        };

        let wake_samples: &_ = wake_samples;
        #[allow(unused_mut)]
        let mut scfg = ShardedConfig::with_page_size(
            page_size,
            use_topo.num_shards(),
            Seed::from_u64(0x6006_BEEF),
            TimerPrecision::Precise,
        )
        .with_topology(use_topo)
        .with_shard_arena_bytes(2 * 1024 * 1024)
        .with_smp_capacity(64)
        .with_io_pool(None);
        #[cfg(target_os = "linux")]
        {
            scfg = scfg.with_pinning(pin);
        }
        if let Ok(mut maps) = ShardedMaps::new_numa_local(1024 * 1024, &scfg)
            && ShardedRuntime::run_with_maps::<u64, (), _>(&mut maps, clock, &scfg, |rt| {
                let sid = rt.shard_id();
                let ctx = rt.ctx();
                let smp = rt.smp();

                if sid == ShardId::ZERO {
                    let _ = rt.spawn(async move {
                        // Warm up 4 rounds, then record `wake_rounds` sleeping-shard wakeups.
                        for idx in 0..(wake_rounds + 4) {
                            while !smp.mesh().is_shard_sleeping(ShardId::new(1)) {
                                let _ = ctx.sleep(Duration::from_micros_saturating(2)).await;
                            }

                            // Settle 5 us so Shard 1 is parked inside `io_uring_enter` (`cqring_wait`)
                            // without entering deep laptop ACPI C2/CC6 voltage power-down.
                            let _ = ctx.sleep(Duration::from_micros_saturating(5)).await;
                            let t0 = clock.now().as_nanos();
                            let _ = smp.send(ctx, ShardId::new(1), t0, None).await;
                            let _ = smp.recv(ctx, ShardId::new(1), None).await;

                            if idx >= 4
                                && let Some(slot) = wake_samples.get(idx - 4)
                            {
                                // Slot already recorded one-way wake latency on Shard 1!
                                let _ = slot;
                            }
                        }

                        smp.mesh().request_shutdown();
                    });
                } else {
                    let _ = rt.spawn(async move {
                        let mut idx = 0usize;
                        while let Ok(t0) = smp.recv(ctx, ShardId::ZERO, None).await {
                            let t1 = clock.now().as_nanos();
                            if idx >= 4
                                && let Some(slot) = wake_samples.get(idx - 4)
                            {
                                slot.store(t1.saturating_sub(t0), Ordering::Relaxed);
                            }

                            idx += 1;
                            let _ = smp.send(ctx, ShardId::ZERO, t1, None).await;
                        }
                    });
                }

                let _ = rt.run_until_mesh_shutdown()?;
                Ok(())
            })
            .is_ok()
        {
            for i in 0..wake_rounds {
                wake_ns[i] = wake_samples[i].load(Ordering::Relaxed);
            }

            out.print_hist_ps(
                b"smp::msg_ring_sleep_wake  ",
                &mut wake_ns[..wake_rounds],
                1000,
                b" ns/op",
            );
        }
    }

    #[cfg(not(miri))]
    #[inline(never)]
    fn bench_flagship_sharded_rpc(
        args: ProcessArgs,
        clock: OsClock,
        full: bool,
        out: &mut BenchOut,
    ) {
        use carbyne_collections::SlotMap;
        use carbyne_sim::flagship::{
            DecodePoll, FlagshipClient, FlagshipSmpMsg, KvKey, KvStateMachine, MAX_VAL_LEN,
            PendingSmpSlot, RpcOp, RpcStatus, StreamAccum, WalOpKind, WalRecord, route_key_hash,
            try_decode_request_stream,
        };

        use core::cell::RefCell;
        use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

        struct BenchShardSlot<'s> {
            state: KvStateMachine<'s>,
            pending: SlotMap<'s, PendingSmpSlot<'s>>,
        }

        let page_size = args.page_size();
        let probed = carbyne_sys::os::topology::discover(TopologyConfig::physical_cores_only());
        let n_shards = probed.num_shards().clamp(2, 4);

        let use_topo = if probed.num_shards() >= n_shards {
            probed
        } else {
            TopologyMap::uniform(n_shards)
        };

        #[allow(unused_variables)]
        let pin = probed.num_shards() >= n_shards;

        let Ok(mut sample_map) =
            MemoryMap::with_config(512 * 1024, MapConfig::for_page_size(page_size))
        else {
            return;
        };

        let mut s_arena = sample_map.arena();
        let num_samples = if full { 512usize } else { 64usize };
        let Ok(wire_samples) = s_arena.alloc_with(num_samples, |_| AtomicU64::new(0)) else {
            return;
        };

        let Ok(http_samples) = s_arena.alloc_with(num_samples, |_| AtomicU64::new(0)) else {
            return;
        };

        let wire_samples: &_ = wire_samples;
        let http_samples: &_ = http_samples;

        #[allow(unused_mut)]
        let mut scfg = ShardedConfig::with_page_size(
            page_size,
            n_shards,
            Seed::from_u64(0x8200_B39C),
            TimerPrecision::Precise,
        )
        .with_topology(use_topo)
        .with_shard_arena_bytes(4 * 1024 * 1024)
        .with_smp_capacity(128)
        .with_io_pool(Some(IoPoolConfig::page_4k(32, 4096)));
        #[cfg(target_os = "linux")]
        {
            scfg = scfg.with_pinning(pin);
        }
        let Ok(mut maps) = ShardedMaps::new_numa_local(1024 * 1024, &scfg) else {
            return;
        };

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok((listener, srv_addr)) = carbyne_io::bind_tcp_listener(loop_any, 32, false) else {
            return;
        };

        let RawIoHandle::OsFd(lfd) = listener.into_raw() else {
            return;
        };

        let shared_lfd = AtomicI32::new(lfd.as_raw_fd());

        let _ = ShardedRuntime::run_with_maps::<FlagshipSmpMsg<'_>, (), _>(
            &mut maps,
            clock,
            &scfg,
            |rt| {
                let sid = rt.shard_id();
                let ctx = rt.ctx();
                let smp = rt.smp();
                let Some(pool) = rt.io_pool() else {
                    return Err(OsError::from_carbyne(ErrorKind::OutOfMemory));
                };

                let mut sm = KvStateMachine::new_in(rt.arena_mut(), 32, 16, 0x9988_7766)
                    .map_err(|_| OsError::from_carbyne(ErrorKind::OutOfMemory))?;
                // Pre-populate deterministic keys across all shards:
                for idx in 0..8u8 {
                    let name = [b'k', b'0' + idx];
                    if let Some(k) = KvKey::from_slice(&name)
                        && let Some(rec) = WalRecord::new(
                            1,
                            0,
                            sid.as_u16(),
                            0,
                            1,
                            u64::from(idx) + 1,
                            WalOpKind::Put,
                            1,
                            u64::from(idx) + 1,
                            0,
                            k,
                            b"flagship_bench_value_64b_payload",
                        )
                    {
                        let _ = sm.apply(&rec);
                    }
                }

                let pending = SlotMap::new_in(rt.arena_mut(), 32)
                    .map_err(|_| OsError::from_carbyne(ErrorKind::OutOfMemory))?;
                let slot: &_ = rt
                    .alloc_local(RefCell::new(BenchShardSlot { state: sm, pending }))
                    .map_err(|_| OsError::from_carbyne(ErrorKind::OutOfMemory))?;

                // Spawn cross-shard zero-copy `ForeignIoBuf` router:
                let _ = rt.spawn(async move {
                    while let Ok((_src, msg)) = smp.recv_any(ctx, None).await {
                        match msg {
                            FlagshipSmpMsg::Shutdown => break,
                            FlagshipSmpMsg::ForwardReq {
                                origin_shard,
                                reply_slot,
                                key,
                                mut payload_buf,
                                ..
                            } => {
                                payload_buf.clear();
                                let found = {
                                    let g = slot.borrow();
                                    g.state.get(key.as_bytes()).map(|(v, lsn)| {
                                        let _ = payload_buf.put_slice(v);
                                        lsn
                                    })
                                };

                                let (st_code, lsn) =
                                    found.map_or((RpcStatus::NotFound, 0), |l| (RpcStatus::Ok, l));
                                let _ = smp
                                    .send(
                                        ctx,
                                        origin_shard,
                                        FlagshipSmpMsg::ForwardResp {
                                            reply_slot,
                                            status: st_code,
                                            served_shard: sid.as_u16(),
                                            lsn,
                                            payload_buf,
                                        },
                                        None,
                                    )
                                    .await;
                            }
                            FlagshipSmpMsg::ForwardResp {
                                reply_slot,
                                status,
                                served_shard,
                                lsn,
                                payload_buf,
                            } => {
                                let wk = {
                                    let mut g = slot.borrow_mut();
                                    if let Some(p) = g.pending.get_mut(reply_slot) {
                                        p.completed =
                                            Some((status, served_shard, lsn, payload_buf));
                                        p.waiter_task
                                    } else {
                                        smp.return_foreign_buf(payload_buf);
                                        None
                                    }
                                };

                                if let Some(tk) = wk {
                                    let _ = ctx.wake_task_key(tk);
                                }
                            }
                        }
                    }
                });

                if sid == ShardId::ZERO {
                    let raw_lfd = shared_lfd.swap(-1, Ordering::AcqRel);
                    if raw_lfd < 0 {
                        return Err(OsError::from_carbyne(ErrorKind::BadHandle));
                    }

                    let lcap = carbyne_io::TcpListenerCap::from_raw(RawIoHandle::OsFd(
                        carbyne_sys::Fd::from_raw_fd(raw_lfd),
                    ));

                    let cli_w = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4)?;
                    let cli_h = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4)?;

                    // Acceptor on Shard 0:
                    let _ = rt.spawn(async move {
                        for _ in 0..2 {
                            let Ok(conn) = ctx.accept(&lcap, None).await else {
                                break;
                            };

                            let _ = ctx.spawn(async move {
                                let Some(mut buf) = pool.acquire_one() else {
                                    let _ = ctx.close_raw(conn.into_raw(), None).await;
                                    return;
                                };

                                let mut acc = StreamAccum::new();
                                loop {
                                    while let DecodePoll::Frame { frame, consumed } =
                                        try_decode_request_stream(acc.as_bytes())
                                    {
                                        acc.consume(consumed);
                                        let owner = ctx
                                            .topology()
                                            .shard_for_hash(route_key_hash(frame.key.as_bytes()));
                                        let (st_code, served, lsn) = if owner == ShardId::ZERO {
                                            buf.clear();
                                            let f =
                                                slot.borrow().state.get(frame.key.as_bytes()).map(
                                                    |(v, l)| {
                                                        let _ = buf.put_slice(v);
                                                        l
                                                    },
                                                );

                                            f.map_or((RpcStatus::NotFound, 0u16, 0u64), |l| {
                                                (RpcStatus::Ok, 0u16, l)
                                            })
                                        } else {
                                            let Ok(rk) = slot.borrow_mut().pending.try_insert(
                                                PendingSmpSlot {
                                                    waiter_task: ctx.current_task_key(),
                                                    completed: None,
                                                },
                                            ) else {
                                                break;
                                            };

                                            buf.clear();
                                            let _ = smp
                                                .send(
                                                    ctx,
                                                    owner,
                                                    FlagshipSmpMsg::ForwardReq {
                                                        origin_shard: ShardId::ZERO,
                                                        reply_slot: rk,
                                                        op: frame.op,
                                                        client_id: frame.client_id,
                                                        req_id: frame.req_id,
                                                        term: 0,
                                                        lsn: 0,
                                                        key: frame.key,
                                                        payload_buf: buf
                                                            .into_foreign(ShardId::ZERO),
                                                    },
                                                    None,
                                                )
                                                .await;
                                            let (sc, sv, ls, fb) = core::future::poll_fn(|_| {
                                                let mut g = slot.borrow_mut();
                                                if let Some(p) = g.pending.get_mut(rk) {
                                                    p.waiter_task = ctx.current_task_key();
                                                    if p.completed.is_some()
                                                        && let Some(done) = g
                                                            .pending
                                                            .remove(rk)
                                                            .and_then(|x| x.completed)
                                                    {
                                                        return core::task::Poll::Ready(done);
                                                    }
                                                }

                                                core::task::Poll::Pending
                                            })
                                            .await;
                                            let Ok(rb) = fb.try_reclaim_into_pool(pool) else {
                                                carbyne_sys::exit(99);
                                            };

                                            buf = rb;
                                            (sc, sv, ls)
                                        };

                                        let mut resp = frame;
                                        resp.status = st_code;
                                        resp.lsn = lsn;
                                        let vlen = buf.len().min(MAX_VAL_LEN);

                                        #[allow(clippy::cast_possible_truncation)]
                                        {
                                            resp.val_len = vlen as u16;
                                        }

                                        resp.val[..vlen].copy_from_slice(&buf.as_slice()[..vlen]);
                                        if frame.is_http {
                                            let _ = resp.encode_http_response(served, &mut buf);
                                        } else {
                                            let _ = resp.encode_wire(&mut buf);
                                        }

                                        let (sr, b2) = ctx.send_all(&conn, buf, None).await;
                                        buf = b2;
                                        if sr.is_err() {
                                            drop(buf);
                                            let _ = ctx.close_raw(conn.into_raw(), None).await;
                                            return;
                                        }
                                    }

                                    buf.clear();
                                    let (rr, br) = ctx.recv_some(&conn, buf, None).await;
                                    buf = br;

                                    match rr {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            let _ = acc.push(&buf.as_slice()[..n]);
                                        }
                                    }
                                }

                                drop(buf);
                                let _ = ctx.close_raw(conn.into_raw(), None).await;
                            });
                        }

                        let _ = ctx.close_raw(lcap.into_raw(), None).await;
                    });

                    // Client benchmark driver (selects a key guaranteed to route to a remote shard != 0!):
                    let _ = rt.spawn(async move {
                        let mut remote_idx = 0u8;
                        for idx in 0..8u8 {
                            let name = [b'k', b'0' + idx];
                            if ctx.topology().shard_for_hash(route_key_hash(&name)) != ShardId::ZERO
                            {
                                remote_idx = idx;
                                break;
                            }
                        }

                        let name = [b'k', b'0' + remote_idx];
                        let Some(rkey) = KvKey::from_slice(&name) else {
                            return;
                        };

                        let path_bytes = [b'/', b'k', b'v', b'/', b'k', b'0' + remote_idx];
                        let path_str = core::str::from_utf8(&path_bytes).unwrap_or("/kv/k1");

                        let _ = ctx.connect(&cli_w, srv_addr, None).await;
                        let _ = ctx.connect(&cli_h, srv_addr, None).await;
                        let mut wcli = FlagshipClient::new(cli_w, 10);
                        let mut hcli = FlagshipClient::new(cli_h, 11);
                        let Some(mut cbuf) = pool.acquire_one() else {
                            return;
                        };

                        // Warmup 16 Wire + 16 HTTP cross-shard RPCs:
                        for _ in 0..16 {
                            let (_, b1) =
                                wcli.call_wire(ctx, cbuf, RpcOp::Get, rkey, b"", None).await;
                            let (_, b2) = hcli.call_http(ctx, b1, "GET", path_str, b"", None).await;
                            cbuf = b2;
                        }

                        for slot_s in wire_samples {
                            let t0 = clock.now().as_nanos();
                            let (_, b1) =
                                wcli.call_wire(ctx, cbuf, RpcOp::Get, rkey, b"", None).await;
                            cbuf = b1;
                            slot_s.store(
                                clock.now().as_nanos().saturating_sub(t0),
                                Ordering::Relaxed,
                            );
                        }

                        for slot_s in http_samples {
                            let t0 = clock.now().as_nanos();
                            let (_, b1) =
                                hcli.call_http(ctx, cbuf, "GET", path_str, b"", None).await;
                            cbuf = b1;
                            slot_s.store(
                                clock.now().as_nanos().saturating_sub(t0),
                                Ordering::Relaxed,
                            );
                        }

                        drop(cbuf);
                        wcli.close(ctx).await;
                        hcli.close(ctx).await;

                        for peer in 1..n_shards {
                            let _ = smp
                                .send(ctx, ShardId::new(peer), FlagshipSmpMsg::Shutdown, None)
                                .await;
                        }

                        smp.mesh().request_shutdown();
                    });
                }

                let _ = rt.run_until_mesh_shutdown()?;
                Ok(())
            },
        );

        let mut w_ns = [0u64; 512];
        let mut h_ns = [0u64; 512];
        for i in 0..num_samples {
            w_ns[i] = wire_samples[i].load(Ordering::Relaxed);
            h_ns[i] = http_samples[i].load(Ordering::Relaxed);
        }

        out.print_hist_ps(
            b"flagship::wire_xshard_get ",
            &mut w_ns[..num_samples],
            1000,
            b" ns/op",
        );

        out.print_hist_ps(
            b"flagship::http_xshard_get ",
            &mut h_ns[..num_samples],
            1000,
            b" ns/op",
        );
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    os_bench::run(args)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stderr_all(b"rt_bench requires Linux or Darwin\n");
    1
}

carbyne_sys::entry!(main);
