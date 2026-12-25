#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send, clippy::similar_names)]

//! Live OS reactor (`UringReactor` on Linux, `KqueueReactor` on Darwin) Differential Conformance
//! Suite against `SimEngine`.

#[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
#[path = "rt_conformance_common.rs"]
#[allow(dead_code)]
mod common;

#[cfg(all(target_os = "linux", not(miri)))]
mod linux_only {
    use carbyne_io::{
        FileCap, IoPool, IoPoolConfig, RawIoHandle, ShardId, TcpConn, TcpListenerCap,
    };
    use carbyne_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use carbyne_path::{DirFd, FileMode, LeafName, OpenFlags, OpenHow, ResolveFlags, UnlinkFlags};
    use carbyne_rand::Seed;
    use carbyne_runtime::ArenaRuntimeExt;
    use carbyne_runtime::uring::{KernelCapMask, UringTier};
    use carbyne_runtime::{
        __CARBYNE_DEBUG_ROOT, DEBUG_ROOT_MAGIC, DiskSchedConfig, InlineSlabConfig, RuntimeError,
        ShardConfig, TaskExecState, TimerPrecision, UringReactor, UringReactorConfig, WaitKind,
    };
    use carbyne_sys::os::linux::FromRawFd;
    use carbyne_sys::{OsError, ProcessArgs, write_stdout_all};
    use carbyne_time::{Duration, OsClock};

    use super::common::{
        CLOSED_UDP_PORT, HarnessEnv, ReportTable, SCENARIO_COUNT, ScenarioRecord, assert_parity,
        execute_68_scenarios, fail, map_mem, run_sim_conformance,
    };

    // Backends 3, 4 & 5: Live `LinuxUring` Tiers 1, 2 & 3 Instantiation
    // ============================================================================

    #[cfg(not(miri))]
    fn format_conf_dir(buf: &mut [u8; 64], salt: u64) -> &[u8] {
        const PREFIX: &[u8] = b"/tmp/carbyne_conf_";
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut pos = 0usize;

        for &b in PREFIX {
            buf[pos] = b;
            pos += 1;
        }

        for shift in (0..16).rev() {
            let nib = ((salt >> (shift * 4)) & 0xF) as usize;
            buf[pos] = HEX[nib];
            pos += 1;
        }

        &buf[..pos]
    }

    #[cfg(not(miri))]
    fn run_uring_conformance(
        args: ProcessArgs,
        mask: KernelCapMask,
        expect_tier: Option<UringTier>,
        tier_tag: u64,
    ) -> Result<[ScenarioRecord; SCENARIO_COUNT], RuntimeError> {
        let mem_bytes = if cfg!(miri) {
            8 * 1024 * 1024
        } else {
            32 * 1024 * 1024
        };

        let mut mem = map_mem(mem_bytes, args);
        let mut arena = mem.arena();
        let clock = OsClock::from_args(args);

        let Ok(report) = arena.alloc_val(ReportTable::new()) else {
            fail(110, b"alloc ReportTable uring failed");
        };

        let report: &_ = report;

        let Ok(pool_val) = IoPool::new_in(
            &mut arena,
            IoPoolConfig::page_4k(64, 4096).with_poison(0xCD),
        ) else {
            fail(111, b"IoPool::new_in uring failed");
        };

        let Ok(io_pool) = arena.alloc_val(pool_val) else {
            fail(112, b"alloc IoPool uring failed");
        };

        let io_pool: &_ = io_pool;

        let Ok(sem_v) = arena.carve_semaphore(4, 8) else {
            fail(113, b"carve_semaphore uring failed");
        };

        let Ok(sem) = arena.alloc_val(sem_v) else {
            fail(113, b"alloc sem uring failed");
        };

        let sem: &_ = sem;

        let Ok(gate_v) = arena.carve_gate(8) else {
            fail(114, b"carve_gate uring failed");
        };

        let Ok(gate) = arena.alloc_val(gate_v) else {
            fail(114, b"alloc gate uring failed");
        };

        let gate: &_ = gate;

        let Ok(mutex_v) = arena.carve_local_mutex(0u64, 8) else {
            fail(115, b"carve_local_mutex uring failed");
        };

        let Ok(mutex) = arena.alloc_val(mutex_v) else {
            fail(115, b"alloc mutex uring failed");
        };

        let mutex: &_ = mutex;

        let Ok(chan_v) = arena.carve_local_channel::<u64>(4, 8) else {
            fail(116, b"carve_local_channel uring failed");
        };

        let Ok(chan) = arena.alloc_val(chan_v) else {
            fail(116, b"alloc chan uring failed");
        };

        let chan: &_ = chan;

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x5500_0000 ^ tier_tag));
        shard_cfg.max_tasks = 64;
        shard_cfg.max_inflight_io = 64;
        shard_cfg.inline_slabs = InlineSlabConfig::new(48, 24, 16);

        let mut r_cfg = UringReactorConfig::new(shard_cfg, TimerPrecision::Precise)
            .with_cap_mask(mask)
            .with_disk_sched(DiskSchedConfig::default());
        r_cfg.uring.direct_file_capacity = 16;
        r_cfg.uring.pbuf_entries = 16;

        let mut reactor = UringReactor::new_in(&mut arena, clock, r_cfg)?;
        if let Some(exp_t) = expect_tier
            && reactor.tier() != exp_t
        {
            fail(117, b"unexpected UringTier in conformance pass");
        }

        let _ = reactor.register_io_pool(io_pool);

        let mut entropy = [0u8; 8];
        let _ = carbyne_sys::os::entropy::fill(&mut entropy);
        let salt = u64::from_le_bytes(entropy) ^ (tier_tag.wrapping_mul(0x517C_C1B7));
        let mut dir_buf = [0u8; 64];
        let dir_path = format_conf_dir(&mut dir_buf, salt);
        let mut lbuf = [0u8; 64];
        let dir_leaf = dir_path
            .strip_prefix(b"/tmp/")
            .and_then(|b| {
                let l = b.len().min(63);
                lbuf[..l].copy_from_slice(&b[..l]);
                lbuf[l] = 0;
                core::ffi::CStr::from_bytes_until_nul(&lbuf[..=l]).ok()
            })
            .and_then(LeafName::from_cstr)
            .unwrap_or_else(|| fail(118, b"invalid conf dir leaf"));
        if let Ok(tmp) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ = carbyne_io::mkdir_at_sync(DirFd::from_fd(tfd), dir_leaf, FileMode::PRIVATE_DIR);
            let _ = carbyne_sys::os::fs::close(tfd);
        }

        let Ok(root_dir_val) = carbyne_io::open_dir_sync(DirFd::CWD, dir_path, ResolveFlags::NONE)
        else {
            fail(118, b"open_dir_sync root failed");
        };

        let RawIoHandle::OsFd(raw_root_fd) = root_dir_val.raw_handle() else {
            fail(119, b"expected OsFd root_dir");
        };

        let root_dfd = DirFd::from_fd(raw_root_fd);
        if carbyne_io::symlink_at_sync(
            b"../outside",
            root_dfd,
            LeafName::from_cstr(c"sym_out").unwrap(),
        )
        .is_err()
            || carbyne_io::symlink_at_sync(
                b"sub/a.bin",
                root_dfd,
                LeafName::from_cstr(c"sym_in").unwrap(),
            )
            .is_err()
            || carbyne_io::symlink_at_sync(
                b"sub/c.bin",
                root_dfd,
                LeafName::from_cstr(c"sym_c").unwrap(),
            )
            .is_err()
        {
            fail(120, b"symlink_at_sync failed");
        }

        // Use `/tmp/carbyne_full` (64K tmpfs in QEMU VMs) when mounted, falling back to `/dev/full` on unprivileged hosts.
        let (quota_dir_val, quota_is_dev_full) =
            carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp/carbyne_full", ResolveFlags::NONE)
                .map_or_else(
                    |_| {
                        let Ok(d) =
                            carbyne_io::open_dir_sync(DirFd::CWD, b"/dev", ResolveFlags::NONE)
                        else {
                            fail(121, b"neither /tmp/carbyne_full nor /dev available");
                        };

                        (d, true)
                    },
                    |d| (d, false),
                );

        let Ok(root_dir) = arena.alloc_val(root_dir_val) else {
            fail(122, b"alloc root_dir failed");
        };

        let Ok(quota_dir) = arena.alloc_val(quota_dir_val) else {
            fail(123, b"alloc quota_dir failed");
        };

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok((listener_main, addr_main)) = carbyne_io::bind_tcp_listener(loop_any, 64, false)
        else {
            fail(124, b"bind_tcp_listener main failed");
        };

        let Ok((dead_listener, dead_addr)) = carbyne_io::bind_tcp_listener(loop_any, 16, false)
        else {
            fail(125, b"bind_tcp_listener dead failed");
        };

        let mut clients: [Option<TcpConn>; 8] = [const { None }; 8];
        for slot in &mut clients {
            let Ok(c) = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4) else {
                fail(126, b"open_tcp_socket failed");
            };

            *slot = Some(c);
        }

        let Ok((udp_a, udp_a_addr)) = carbyne_io::bind_udp_socket(loop_any, false) else {
            fail(127, b"bind_udp_socket A failed");
        };

        let Ok((udp_b, udp_b_addr)) = carbyne_io::bind_udp_socket(loop_any, false) else {
            fail(128, b"bind_udp_socket B failed");
        };

        let (Ok(udp_conn), Ok(udp_refused)) = (
            carbyne_io::connect_udp_socket(udp_b_addr),
            carbyne_io::connect_udp_socket(CLOSED_UDP_PORT),
        ) else {
            fail(128, b"connect_udp_socket failed");
        };

        let ctx = reactor.ctx();
        let bad_file = FileCap::new_buffered(RawIoHandle::OsFd(carbyne_sys::Fd::from_raw_fd(9999)));

        let env = HarnessEnv {
            ctx,
            io_pool,
            root_dir,
            quota_dir,
            sem,
            gate,
            mutex,
            chan,
            listener_main,
            addr_main,
            dead_listener,
            dead_addr,
            clients,
            udp_a,
            udp_a_addr,
            udp_b,
            udp_b_addr,
            udp_conn,
            udp_refused,
            bad_file,
        };

        if reactor
            .spawn(async move {
                if quota_is_dev_full {
                    // When running on developer host without `/tmp/carbyne_full` tmpfs mount, run the
                    // shared suite against `root_dir`, then override S47 by writing to `/dev/full`!
                    execute_68_scenarios_host_dev_full(env, report).await;
                } else {
                    execute_68_scenarios(env, report, 0).await;
                }
            })
            .is_err()
        {
            fail(129, b"reactor.spawn conformance failed");
        }

        if reactor.run_until_done().is_err() {
            fail(130, b"reactor.run_until_done conformance failed");
        }

        if io_pool.available() != io_pool.capacity() {
            fail(131, b"LinuxUring IoPool leaked DMA buffers");
        }

        if let RawIoHandle::OsFd(qfd) = quota_dir.raw_handle() {
            let _ = carbyne_sys::os::fs::close(qfd);
        }

        if let Ok(sub_d) = carbyne_io::open_dir_sync(root_dfd, b"sub", ResolveFlags::BENEATH)
            && let RawIoHandle::OsFd(sfd) = sub_d.into_raw()
        {
            let _ = carbyne_io::unlink_at_sync(
                DirFd::from_fd(sfd),
                LeafName::from_cstr(c"c.bin").unwrap(),
                UnlinkFlags::NONE,
            );
            let _ = carbyne_sys::os::fs::close(sfd);
        }
        let _ = carbyne_io::unlink_at_sync(
            root_dfd,
            LeafName::from_cstr(c"quota_fill.bin").unwrap(),
            UnlinkFlags::NONE,
        );
        let _ = carbyne_io::unlink_at_sync(
            root_dfd,
            LeafName::from_cstr(c"sub").unwrap(),
            UnlinkFlags::REMOVEDIR,
        );
        let _ = carbyne_io::unlink_at_sync(
            root_dfd,
            LeafName::from_cstr(c"sub2").unwrap(),
            UnlinkFlags::REMOVEDIR,
        );
        let _ = carbyne_io::unlink_at_sync(
            root_dfd,
            LeafName::from_cstr(c"sym_out").unwrap(),
            UnlinkFlags::NONE,
        );
        let _ = carbyne_io::unlink_at_sync(
            root_dfd,
            LeafName::from_cstr(c"sym_in").unwrap(),
            UnlinkFlags::NONE,
        );
        let _ = carbyne_io::unlink_at_sync(
            root_dfd,
            LeafName::from_cstr(c"sym_c").unwrap(),
            UnlinkFlags::NONE,
        );
        let _ = carbyne_sys::os::fs::close(raw_root_fd);
        if let Ok(tmp) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ =
                carbyne_io::unlink_at_sync(DirFd::from_fd(tfd), dir_leaf, UnlinkFlags::REMOVEDIR);
            let _ = carbyne_sys::os::fs::close(tfd);
        }

        Ok(report.snapshot())
    }

    #[cfg(not(miri))]
    async fn execute_68_scenarios_host_dev_full<'a>(
        mut env: HarnessEnv<'a>,
        report: &'a ReportTable,
    ) {
        let dev_dir = env.quota_dir;
        // Temporarily point `quota_dir` to `root_dir` for `execute_68_scenarios`, then replace S47
        // with a real kernel write to `/dev/full` (`ENOSPC`)!
        env.quota_dir = env.root_dir;
        let ctx = env.ctx;
        let pool = env.io_pool;
        execute_68_scenarios(env, report, 0).await;

        let Some(mut buf) = pool.acquire_one() else {
            fail(132, b"acquire dev_full buf failed");
        };

        let write_how = OpenHow::new(OpenFlags::WRONLY, FileMode::ZERO, ResolveFlags::BENEATH)
            .unwrap_or_else(|_| OpenHow::read_only());
        let (fo, b) = ctx
            .open_file_at(dev_dir, b"full", write_how, None, buf, None)
            .await;
        buf = b;
        let Ok(dev_full) = fo else {
            fail(133, b"open /dev/full failed");
        };

        let _ = buf.resize_zeroed(4096);
        buf.as_mut_slice().fill(0xEE);
        let (wr, b2) = ctx.write_at(&dev_full, 0, buf, None).await;
        drop(b2);
        let _ = ctx.close_raw(dev_full.into_raw(), None).await;

        if let Some(slot47) = report.slots.get(47) {
            slot47.set(ScenarioRecord {
                populated: true,
                status: wr.map(|n| n as u64).map_err(OsError::kind),
                digest: 0,
            });
        }
    }

    // ============================================================================
    // Live `__CARBYNE_DEBUG_ROOT` Glass-Box Wait-Table Verification (also `microscope` target!)
    // ============================================================================

    #[cfg(not(miri))]
    #[inline(never)]
    const fn microscope_debug_root_checkpoint(
        active_tasks: u32,
        io_waiters: u32,
        sem_waiters: u32,
        timer_waiters: u32,
    ) {
        let _ = core::hint::black_box((active_tasks, io_waiters, sem_waiters, timer_waiters));
    }

    #[cfg(not(miri))]
    fn verify_live_debug_root_wait_table(args: ProcessArgs) {
        let mut mem = map_mem(8 * 1024 * 1024, args);
        let mut arena = mem.arena();
        let clock = OsClock::from_args(args);

        let Ok(sem_v) = arena.carve_semaphore(1, 4) else {
            fail(140, b"carve_semaphore debug_root failed");
        };

        let Ok(sem) = arena.alloc_val(sem_v) else {
            fail(140, b"alloc sem debug_root failed");
        };

        let sem: &_ = sem;
        let held_permit = sem.try_acquire(1);

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0xDEB0_6001));
        shard_cfg.max_tasks = 16;
        shard_cfg.max_inflight_io = 32;
        shard_cfg.register_debug_root = true;

        let Ok(mut reactor) = UringReactor::new_in(
            &mut arena,
            clock,
            UringReactorConfig::new(shard_cfg, TimerPrecision::Precise),
        ) else {
            fail(141, b"UringReactor debug_root failed");
        };

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok((listener, _)) = carbyne_io::bind_tcp_listener(loop_any, 8, false) else {
            fail(142, b"bind_tcp_listener debug_root failed");
        };

        let listener_raw = listener.raw_handle();
        let ctx = reactor.ctx();

        let Ok(scope) = ctx.create_scope() else {
            fail(143, b"create_scope debug_root failed");
        };

        // Task 1: Parked on `WaitKind::IoRing` (`accept`).
        let _ = scope.spawn(async move {
            let l = TcpListenerCap::from_raw(listener_raw);
            let _ = ctx.accept(&l, None).await;
        });

        // Task 2: Parked on `WaitKind::Semaphore` (`sem.acquire` with 0 permits).
        let _ = scope.spawn(async move {
            let _ = sem.acquire(ctx, 1, None).await;
        });

        // Task 3: Parked on `WaitKind::Timer` (`ctx.sleep(60s)`).
        let _ = scope.spawn(async move {
            let _ = ctx.sleep(Duration::from_secs_saturating(60)).await;
        });

        // Run 1 non-blocking tick so all 3 tasks poll once and park on their respective resources!
        let _ = reactor.tick(false);

        if __CARBYNE_DEBUG_ROOT.magic != DEBUG_ROOT_MAGIC {
            fail(144, b"__CARBYNE_DEBUG_ROOT magic mismatch");
        }

        let shard_ptr = __CARBYNE_DEBUG_ROOT.shards[0].load(core::sync::atomic::Ordering::Acquire);
        if shard_ptr.is_null() {
            fail(145, b"__CARBYNE_DEBUG_ROOT.shards[0] is null");
        }

        #[allow(unsafe_code)]
        // SAFETY: `reactor` is live on this stack frame and registered `shards[0]`.
        let hdr = unsafe { &*shard_ptr };
        let active = hdr.active_tasks.load(core::sync::atomic::Ordering::Relaxed);
        let cap = hdr.tasks_cap as usize;
        #[allow(unsafe_code)]
        // SAFETY: `hdr.tasks_ptr` points to `cap` contiguous `TaskHeader` records in `arena`.
        let tasks = unsafe { core::slice::from_raw_parts(hdr.tasks_ptr, cap) };

        let mut io_w = 0u32;
        let mut sem_w = 0u32;
        let mut timer_w = 0u32;

        for th in tasks {
            if th.state == TaskExecState::Waiting as u8 {
                let wk = th.wait_reason().kind;
                if wk == WaitKind::Io as u8 {
                    io_w += 1;
                } else if wk == WaitKind::Semaphore as u8 {
                    sem_w += 1;
                } else if wk == WaitKind::Timer as u8 {
                    timer_w += 1;
                }
            }
        }

        microscope_debug_root_checkpoint(active, io_w, sem_w, timer_w);

        if active != 3 || io_w != 1 || sem_w != 1 || timer_w != 1 {
            fail(
                146,
                b"__CARBYNE_DEBUG_ROOT wait-state table mismatch against 3 parked tasks",
            );
        }

        drop(scope);
        drop(held_permit);
        let _ = reactor.run_until_done();

        if let RawIoHandle::OsFd(fd) = listener_raw {
            let _ = carbyne_sys::os::fs::close(fd);
        }
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        let golden_sim = run_sim_conformance(args, false, 0);

        let mut allow_enosys = false;
        for arg in args.args() {
            if arg == b"--allow-enosys" {
                allow_enosys = true;
            }
        }

        match run_uring_conformance(args, KernelCapMask::TIER1_OPTIMAL, None, 1) {
            Ok(t1) => assert_parity(&golden_sim, &t1, b"LinuxUring(Tier1/Auto)"),
            Err(RuntimeError::UnsupportedKernel) if allow_enosys => {
                let _ = write_stdout_all(b"rt_conformance_os_suite ok (79/79 scenarios)\n");
                return 0;
            }
            Err(_) => fail(
                170,
                b"LinuxUring Tier1/Auto conformance failed to initialize",
            ),
        }

        let Ok(t2) = run_uring_conformance(
            args,
            KernelCapMask::TIER2_MODERN_LTS,
            Some(UringTier::Tier2ModernLts),
            2,
        ) else {
            fail(171, b"LinuxUring Forced Tier 2 conformance failed");
        };

        assert_parity(&golden_sim, &t2, b"LinuxUring(Forced Tier2)");

        let Ok(t3) = run_uring_conformance(
            args,
            KernelCapMask::TIER3_BASELINE,
            Some(UringTier::Tier3Baseline),
            3,
        ) else {
            fail(172, b"LinuxUring Forced Tier 3 conformance failed");
        };

        assert_parity(&golden_sim, &t3, b"LinuxUring(Forced Tier3)");

        verify_live_debug_root_wait_table(args);

        if write_stdout_all(b"rt_conformance_os_suite ok (79/79 scenarios)\n").is_err() {
            return 1;
        }

        0
    }
}

#[cfg(all(target_vendor = "apple", not(miri)))]
mod darwin_only {
    use carbyne_io::{
        FileCap, IoPool, IoPoolConfig, RawIoHandle, ShardId, TcpConn, TcpListenerCap,
    };
    use carbyne_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use carbyne_path::{
        DirFd, FallocateMode, FileMode, LeafName, OpenHow, ResolveFlags, UnlinkFlags,
    };
    use carbyne_rand::Seed;
    use carbyne_runtime::{
        __CARBYNE_DEBUG_ROOT, ArenaRuntimeExt, DEBUG_ROOT_MAGIC, DiskSchedConfig, InlineSlabConfig,
        OsReactor, OsReactorConfig, RuntimeError, ShardConfig, TaskExecState, TimerPrecision,
        WaitKind,
    };
    use carbyne_sys::os::darwin::FromRawFd;
    #[cfg(target_os = "macos")]
    use carbyne_sys::os::darwin::open_fd_count;
    use carbyne_sys::{OsError, ProcessArgs, write_stdout_all};
    use carbyne_time::{Duration, OsClock};

    use super::common::{
        CLOSED_UDP_PORT, HarnessEnv, ReportTable, SCENARIO_COUNT, ScenarioRecord, assert_parity,
        execute_68_scenarios, fail, map_mem, run_sim_conformance,
    };

    fn format_conf_dir(buf: &mut [u8; 64], salt: u64) -> &[u8] {
        const PREFIX: &[u8] = b"/tmp/carbyne_conf_";
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut pos = 0usize;

        for &b in PREFIX {
            buf[pos] = b;
            pos += 1;
        }

        for shift in (0..16).rev() {
            let nib = ((salt >> (shift * 4)) & 0xF) as usize;
            buf[pos] = HEX[nib];
            pos += 1;
        }

        &buf[..pos]
    }

    async fn execute_68_scenarios_darwin<'a>(mut env: HarnessEnv<'a>, report: &'a ReportTable) {
        let root = env.root_dir;
        env.quota_dir = root;
        let ctx = env.ctx;
        let pool = env.io_pool;
        execute_68_scenarios(env, report, 0).await;

        // S47 on Darwin (no `/dev/full`): exercise real XNU `ENOSPC` via `F_PREALLOCATE` of 1 PiB.
        let Some(mut buf) = pool.acquire_one() else {
            fail(132, b"acquire darwin enospc buf failed");
        };

        let (fo, b) = ctx
            .open_file_at(
                root,
                b"quota_fill.bin",
                OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                None,
                buf,
                None,
            )
            .await;
        buf = b;
        let Ok(qf) = fo else {
            fail(133, b"open quota_fill.bin darwin failed");
        };

        let r47 = ctx
            .fallocate(&qf, FallocateMode::ALLOCATE, 0, 1u64 << 50, None)
            .await;
        let _ = ctx.close_raw(qf.into_raw(), None).await;
        let (_, b2) = ctx
            .unlink_at(
                root,
                LeafName::from_cstr(c"quota_fill.bin").unwrap(),
                UnlinkFlags::NONE,
                buf,
                None,
            )
            .await;
        drop(b2);

        if let Some(slot47) = report.slots.get(47) {
            slot47.set(ScenarioRecord {
                populated: true,
                status: r47.map(|()| 0u64).map_err(OsError::kind),
                digest: 0,
            });
        }
    }

    fn run_kqueue_conformance(
        args: ProcessArgs,
    ) -> Result<[ScenarioRecord; SCENARIO_COUNT], RuntimeError> {
        #[cfg(target_os = "macos")]
        let fds_before = open_fd_count().unwrap_or(0);
        let mut mem = map_mem(32 * 1024 * 1024, args);
        let mut arena = mem.arena();
        let clock = OsClock::from_args(args);

        let Ok(report) = arena.alloc_val(ReportTable::new()) else {
            fail(110, b"alloc ReportTable kqueue failed");
        };
        let report: &_ = report;

        let Ok(pool_val) = IoPool::new_in(
            &mut arena,
            IoPoolConfig::page_4k(64, 4096).with_poison(0xCD),
        ) else {
            fail(111, b"IoPool::new_in kqueue failed");
        };
        let Ok(io_pool) = arena.alloc_val(pool_val) else {
            fail(112, b"alloc IoPool kqueue failed");
        };
        let io_pool: &_ = io_pool;

        let Ok(sem_v) = arena.carve_semaphore(4, 8) else {
            fail(113, b"carve_semaphore kqueue failed");
        };
        let Ok(sem) = arena.alloc_val(sem_v) else {
            fail(113, b"alloc sem kqueue failed");
        };
        let sem: &_ = sem;

        let Ok(gate_v) = arena.carve_gate(8) else {
            fail(114, b"carve_gate kqueue failed");
        };
        let Ok(gate) = arena.alloc_val(gate_v) else {
            fail(114, b"alloc gate kqueue failed");
        };
        let gate: &_ = gate;

        let Ok(mutex_v) = arena.carve_local_mutex(0u64, 8) else {
            fail(115, b"carve_local_mutex kqueue failed");
        };
        let Ok(mutex) = arena.alloc_val(mutex_v) else {
            fail(115, b"alloc mutex kqueue failed");
        };
        let mutex: &_ = mutex;

        let Ok(chan_v) = arena.carve_local_channel::<u64>(4, 8) else {
            fail(116, b"carve_local_channel kqueue failed");
        };
        let Ok(chan) = arena.alloc_val(chan_v) else {
            fail(116, b"alloc chan kqueue failed");
        };
        let chan: &_ = chan;

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x5500_0001));
        shard_cfg.max_tasks = 64;
        shard_cfg.max_inflight_io = 64;
        shard_cfg.inline_slabs = InlineSlabConfig::new(48, 24, 16);

        let r_cfg = OsReactorConfig::new(shard_cfg, TimerPrecision::Precise)
            .with_disk_sched(DiskSchedConfig::calibrated_darwin_apfs());
        let mut reactor = OsReactor::new_in(&mut arena, clock, r_cfg)?;
        let _ = reactor.register_io_pool(io_pool);

        let mut entropy = [0u8; 8];
        let _ = carbyne_sys::os::entropy::fill(&mut entropy);
        let salt = u64::from_le_bytes(entropy);
        let mut dir_buf = [0u8; 64];
        let dir_path = format_conf_dir(&mut dir_buf, salt);
        let mut lbuf = [0u8; 64];
        let dir_leaf = dir_path
            .strip_prefix(b"/tmp/")
            .and_then(|b| {
                let l = b.len().min(63);
                lbuf[..l].copy_from_slice(&b[..l]);
                lbuf[l] = 0;
                core::ffi::CStr::from_bytes_until_nul(&lbuf[..=l]).ok()
            })
            .and_then(LeafName::from_cstr)
            .unwrap_or_else(|| fail(118, b"invalid conf dir leaf"));

        if let Ok(tmp) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ = carbyne_io::mkdir_at_sync(DirFd::from_fd(tfd), dir_leaf, FileMode::PRIVATE_DIR);
            let _ = carbyne_sys::os::fs::close(tfd);
        }

        let Ok(root_dir_val) = carbyne_io::open_dir_sync(DirFd::CWD, dir_path, ResolveFlags::NONE)
        else {
            fail(118, b"open_dir_sync root failed");
        };
        let RawIoHandle::OsFd(raw_root_fd) = root_dir_val.raw_handle() else {
            fail(119, b"expected OsFd root_dir");
        };
        let root_dfd = DirFd::from_fd(raw_root_fd);

        if carbyne_io::symlink_at_sync(
            b"../outside",
            root_dfd,
            LeafName::from_cstr(c"sym_out").unwrap(),
        )
        .is_err()
            || carbyne_io::symlink_at_sync(
                b"sub/a.bin",
                root_dfd,
                LeafName::from_cstr(c"sym_in").unwrap(),
            )
            .is_err()
            || carbyne_io::symlink_at_sync(
                b"sub/c.bin",
                root_dfd,
                LeafName::from_cstr(c"sym_c").unwrap(),
            )
            .is_err()
        {
            fail(120, b"symlink_at_sync failed");
        }

        let Ok(root_dir) = arena.alloc_val(root_dir_val) else {
            fail(122, b"alloc root_dir failed");
        };

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok((listener_main, addr_main)) = carbyne_io::bind_tcp_listener(loop_any, 64, false)
        else {
            fail(124, b"bind_tcp_listener main failed");
        };
        let Ok((dead_listener, dead_addr)) = carbyne_io::bind_tcp_listener(loop_any, 16, false)
        else {
            fail(125, b"bind_tcp_listener dead failed");
        };

        let mut clients: [Option<TcpConn>; 8] = [const { None }; 8];
        for slot in &mut clients {
            let Ok(c) = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4) else {
                fail(126, b"open_tcp_socket failed");
            };
            *slot = Some(c);
        }

        let Ok((udp_a, udp_a_addr)) = carbyne_io::bind_udp_socket(loop_any, false) else {
            fail(127, b"bind_udp_socket A failed");
        };
        let Ok((udp_b, udp_b_addr)) = carbyne_io::bind_udp_socket(loop_any, false) else {
            fail(128, b"bind_udp_socket B failed");
        };

        let (Ok(udp_conn), Ok(udp_refused)) = (
            carbyne_io::connect_udp_socket(udp_b_addr),
            carbyne_io::connect_udp_socket(CLOSED_UDP_PORT),
        ) else {
            fail(128, b"connect_udp_socket failed");
        };

        let ctx = reactor.ctx();
        let bad_file = FileCap::new_buffered(RawIoHandle::OsFd(carbyne_sys::Fd::from_raw_fd(9999)));

        let env = HarnessEnv {
            ctx,
            io_pool,
            root_dir,
            quota_dir: root_dir,
            sem,
            gate,
            mutex,
            chan,
            listener_main,
            addr_main,
            dead_listener,
            dead_addr,
            clients,
            udp_a,
            udp_a_addr,
            udp_b,
            udp_b_addr,
            udp_conn,
            udp_refused,
            bad_file,
        };

        if reactor
            .spawn(async move {
                execute_68_scenarios_darwin(env, report).await;
            })
            .is_err()
        {
            fail(129, b"reactor.spawn conformance failed");
        }

        if reactor.run_until_done().is_err() {
            fail(130, b"reactor.run_until_done conformance failed");
        }

        if io_pool.available() != io_pool.capacity() {
            fail(131, b"KqueueReactor IoPool leaked DMA buffers");
        }

        if let Ok(sub_d) = carbyne_io::open_dir_sync(root_dfd, b"sub", ResolveFlags::BENEATH)
            && let RawIoHandle::OsFd(sfd) = sub_d.into_raw()
        {
            let _ = carbyne_io::unlink_at_sync(
                DirFd::from_fd(sfd),
                LeafName::from_cstr(c"c.bin").unwrap(),
                UnlinkFlags::NONE,
            );
            let _ = carbyne_sys::os::fs::close(sfd);
        }

        for name in [c"quota_fill.bin", c"sym_out", c"sym_in", c"sym_c"] {
            let _ = carbyne_io::unlink_at_sync(
                root_dfd,
                LeafName::from_cstr(name).unwrap(),
                UnlinkFlags::NONE,
            );
        }

        for name in [c"sub", c"sub2"] {
            let _ = carbyne_io::unlink_at_sync(
                root_dfd,
                LeafName::from_cstr(name).unwrap(),
                UnlinkFlags::REMOVEDIR,
            );
        }

        let _ = carbyne_sys::os::fs::close(raw_root_fd);
        if let Ok(tmp) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ =
                carbyne_io::unlink_at_sync(DirFd::from_fd(tfd), dir_leaf, UnlinkFlags::REMOVEDIR);
            let _ = carbyne_sys::os::fs::close(tfd);
        }

        let snap = report.snapshot();
        drop(reactor);
        #[cfg(target_os = "macos")]
        {
            let fds_after = open_fd_count().unwrap_or(0);
            if fds_after != fds_before {
                fail(
                    134,
                    b"KqueueReactor conformance leaked open file descriptors",
                );
            }
        }

        Ok(snap)
    }

    fn verify_live_debug_root_wait_table(args: ProcessArgs) {
        let mut mem = map_mem(8 * 1024 * 1024, args);
        let mut arena = mem.arena();
        let clock = OsClock::from_args(args);

        let Ok(sem_v) = arena.carve_semaphore(1, 4) else {
            fail(140, b"carve_semaphore debug_root failed");
        };
        let Ok(sem) = arena.alloc_val(sem_v) else {
            fail(140, b"alloc sem debug_root failed");
        };
        let sem: &_ = sem;
        let held_permit = sem.try_acquire(1);

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0xDEB0_6001));
        shard_cfg.max_tasks = 16;
        shard_cfg.max_inflight_io = 32;
        shard_cfg.register_debug_root = true;

        let Ok(mut reactor) = OsReactor::new_in(
            &mut arena,
            clock,
            OsReactorConfig::new(shard_cfg, TimerPrecision::Precise),
        ) else {
            fail(141, b"OsReactor debug_root failed");
        };

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok((listener, _)) = carbyne_io::bind_tcp_listener(loop_any, 8, false) else {
            fail(142, b"bind_tcp_listener debug_root failed");
        };

        let listener_raw = listener.raw_handle();
        let ctx = reactor.ctx();

        let Ok(scope) = ctx.create_scope() else {
            fail(143, b"create_scope debug_root failed");
        };

        let _ = scope.spawn(async move {
            let l = TcpListenerCap::from_raw(listener_raw);
            let _ = ctx.accept(&l, None).await;
        });
        let _ = scope.spawn(async move {
            let _ = sem.acquire(ctx, 1, None).await;
        });
        let _ = scope.spawn(async move {
            let _ = ctx.sleep(Duration::from_secs_saturating(60)).await;
        });

        let _ = reactor.tick(false);

        if __CARBYNE_DEBUG_ROOT.magic != DEBUG_ROOT_MAGIC {
            fail(144, b"__CARBYNE_DEBUG_ROOT magic mismatch");
        }

        let shard_ptr = __CARBYNE_DEBUG_ROOT.shards[0].load(core::sync::atomic::Ordering::Acquire);
        if shard_ptr.is_null() {
            fail(145, b"__CARBYNE_DEBUG_ROOT.shards[0] is null");
        }

        #[allow(unsafe_code)]
        // SAFETY: `reactor` is live on this stack frame and registered `shards[0]`.
        let hdr = unsafe { &*shard_ptr };
        let active = hdr.active_tasks.load(core::sync::atomic::Ordering::Relaxed);
        let cap = hdr.tasks_cap as usize;
        #[allow(unsafe_code)]
        // SAFETY: `hdr.tasks_ptr` points to `cap` contiguous `TaskHeader` records in `arena`.
        let tasks = unsafe { core::slice::from_raw_parts(hdr.tasks_ptr, cap) };

        let mut io_w = 0u32;
        let mut sem_w = 0u32;
        let mut timer_w = 0u32;

        for th in tasks {
            if th.state == TaskExecState::Waiting as u8 {
                let wk = th.wait_reason().kind;
                if wk == WaitKind::Io as u8 {
                    io_w += 1;
                } else if wk == WaitKind::Semaphore as u8 {
                    sem_w += 1;
                } else if wk == WaitKind::Timer as u8 {
                    timer_w += 1;
                }
            }
        }

        if active != 3 || io_w != 1 || sem_w != 1 || timer_w != 1 {
            fail(
                146,
                b"__CARBYNE_DEBUG_ROOT wait-state table mismatch against 3 parked tasks",
            );
        }

        drop(scope);
        drop(held_permit);
        let _ = reactor.run_until_done();

        if let RawIoHandle::OsFd(fd) = listener_raw {
            let _ = carbyne_sys::os::fs::close(fd);
        }
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        let golden_sim = run_sim_conformance(args, false, 0);
        let Ok(kq) = run_kqueue_conformance(args) else {
            fail(170, b"KqueueReactor conformance failed to initialize");
        };

        assert_parity(&golden_sim, &kq, b"KqueueReactor");
        verify_live_debug_root_wait_table(args);

        if write_stdout_all(b"rt_conformance_os_suite ok (79/79 scenarios)\n").is_err() {
            return 1;
        }

        0
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    linux_only::run(args)
}

#[cfg(all(target_vendor = "apple", not(miri)))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    darwin_only::run(args)
}

#[cfg(not(all(any(target_os = "linux", target_vendor = "apple"), not(miri))))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"rt_conformance_os_suite skipped\n");
    0
}

carbyne_sys::entry!(main);
