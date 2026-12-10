#![no_std]
#![no_main]

//! Linux Multi-Core `clone3` Threads, Hybrid `TopologyMap`, `FutexWord`/`futex_waitv`,
//! `128 B` `SmpMesh` Weak-Memory, `PROT_NONE` Stack Guard Trap & `ShardedRuntime` Suite.

#[cfg(target_os = "linux")]
mod linux_only {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use carbyne_alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
    #[cfg(not(miri))]
    use carbyne_io::DmaResource;
    use carbyne_io::{ForeignIoBuf, IoPool, IoPoolConfig, ShardId};
    #[cfg(not(miri))]
    use carbyne_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use carbyne_rand::Seed;
    use carbyne_runtime::sync::{SmpMesh, SmpSendError};
    use carbyne_runtime::thread::{self, ThreadConfig, ThreadError, ThreadStack};
    #[cfg(not(miri))]
    use carbyne_runtime::uring::KernelCapMask;
    use carbyne_runtime::{
        CoreInfo, InlineSlabConfig, ShardConfig, ShardExecutor, TopologyConfig, TopologyMap,
        parse_cpu_list,
    };
    #[cfg(not(miri))]
    use carbyne_runtime::{
        ReusePortSteer, ShardedConfig, ShardedError, ShardedMaps, ShardedRuntime, TimerPrecision,
        UringReactorConfig, attach_reuseport_cbpf,
    };
    use carbyne_sys::os::linux::{FutexWaitv, FutexWord, futex_waitv_nanos};
    #[cfg(not(miri))]
    use carbyne_sys::os::linux::{mask_async_signals, restore_sigmask, run_in_child_process};
    use carbyne_sys::os::wait::WaitBarrier;
    #[cfg(not(miri))]
    use carbyne_sys::process::ChildExitStatus;
    use carbyne_sys::{ErrorKind, OsError, ProcessArgs};
    #[cfg(not(miri))]
    use carbyne_time::OsClock;
    use carbyne_time::{Deadline, Duration, Instant};

    fn fail(code: i32, msg: &[u8]) -> ! {
        let _ = carbyne_sys::write_stderr_all(b"smp_linux_suite FAIL: ");
        let _ = carbyne_sys::write_stderr_all(msg);
        let _ = carbyne_sys::write_stderr_all(b"\n");
        carbyne_prop::fail_exit("smp_linux_suite", code);
    }

    // ============================================================================
    // Gate 2: `clone3` Threads, 16-Byte Stack Alignment, Reuse, Drop & Scoped Forget
    // ============================================================================

    struct DropCounter<'a>(&'a AtomicUsize);

    impl Drop for DropCounter<'_> {
        fn drop(&mut self) {
            let _ = self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[repr(C, align(16))]
    struct Aligned16Probe([u64; 2]);

    #[inline(never)]
    fn check_child_stack_alignment() -> usize {
        let probe = Aligned16Probe([0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00]);
        let addr = (&raw const probe).addr();
        let _ = core::hint::black_box(&probe);
        addr
    }

    static STATIC_DROPS: AtomicUsize = AtomicUsize::new(0);

    struct StaticDropGuard;

    impl Drop for StaticDropGuard {
        fn drop(&mut self) {
            let _ = STATIC_DROPS.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn verify_threads_and_scopes(page_size: usize, quick: bool) {
        let Ok(mut stack) = ThreadStack::new(64 * 1024, page_size) else {
            fail(20, b"ThreadStack::new failed");
        };

        let reuse_iters = if cfg!(miri) || quick { 3usize } else { 32usize };
        for i in 0..reuse_iters {
            let Ok(handle) = thread::spawn(stack, ThreadConfig::new(), move || {
                let aligned_addr = check_child_stack_alignment();
                if (aligned_addr & 15) != 0 {
                    return Err(OsError::invalid_input());
                }

                Ok(i.wrapping_mul(17).wrapping_add(3))
            }) else {
                fail(21, b"thread::spawn failed during reuse loop");
            };

            let (res, returned_stack) = handle.join_into_stack();
            stack = returned_stack;
            match res {
                Ok(Ok(v)) if v == i.wrapping_mul(17).wrapping_add(3) => {}
                _ => fail(
                    22,
                    b"thread::spawn return value or 16B stack alignment mismatch",
                ),
            }
        }

        STATIC_DROPS.store(0, Ordering::SeqCst);
        {
            let Ok(drop_handle) = thread::spawn(stack, ThreadConfig::new(), || StaticDropGuard)
            else {
                fail(23, b"thread::spawn StaticDropGuard failed");
            };

            drop(drop_handle);
        }

        if STATIC_DROPS.load(Ordering::SeqCst) != 1 {
            fail(
                24,
                b"JoinHandle::drop failed to join and drop unharvested output",
            );
        }

        let tiny_cfg = MapConfig {
            page_size,
            min_align: Align::PAGE_4K,
            guard: GuardPolicy::Pages(1),
            huge_pages: HugePagePolicy::None,
            prefault: PrefaultPolicy::PopulateWrite,
            lock_in_ram: false,
            exclude_core_dump: false,
        };

        let Ok(tiny_map) = MemoryMap::with_config(4096, tiny_cfg) else {
            fail(25, b"tiny MemoryMap failed");
        };

        match ThreadStack::from_memory_map(tiny_map) {
            Err((ThreadError::StackTooSmall, _recovered)) => {}
            Ok(_) | Err(_) => fail(26, b"expected StackTooSmall on 4 KiB stack"),
        }

        let unguarded_cfg = MapConfig {
            guard: GuardPolicy::None,
            ..tiny_cfg
        };

        let Ok(unguarded_map) = MemoryMap::with_config(64 * 1024, unguarded_cfg) else {
            fail(26, b"unguarded MemoryMap failed");
        };

        match ThreadStack::from_memory_map(unguarded_map) {
            Err((ThreadError::MissingGuardPages, _recovered)) => {}
            Ok(_) | Err(_) => fail(
                26,
                b"expected MissingGuardPages on GuardPolicy::None ThreadStack",
            ),
        }

        let Ok(mut s1) = ThreadStack::new(64 * 1024, page_size) else {
            fail(27, b"scope stack 1 failed");
        };

        let Ok(mut s2) = ThreadStack::new(64 * 1024, page_size) else {
            fail(28, b"scope stack 2 failed");
        };

        let Ok(mut s3) = ThreadStack::new(64 * 1024, page_size) else {
            fail(29, b"scope stack 3 failed");
        };

        let scoped_drops = AtomicUsize::new(0);
        let shared_acc = AtomicU64::new(0);
        let local_array = [10u64, 20, 30, 40];

        thread::scope(|s| {
            let Ok(h1) = s.spawn(&mut s1, ThreadConfig::new(), || {
                let sum: u64 = local_array.iter().copied().sum();
                let _ = shared_acc.fetch_add(sum, Ordering::SeqCst);
                DropCounter(&scoped_drops)
            }) else {
                fail(30, b"scope spawn 1 failed");
            };

            let Ok(h2) = s.spawn(&mut s2, ThreadConfig::new(), || {
                let _ = shared_acc.fetch_add(300, Ordering::SeqCst);
                DropCounter(&scoped_drops)
            }) else {
                fail(31, b"scope spawn 2 failed");
            };

            let Ok(h3) = s.spawn(&mut s3, ThreadConfig::new(), || {
                let _ = shared_acc.fetch_add(600, Ordering::SeqCst);
                42u64
            }) else {
                fail(32, b"scope spawn 3 failed");
            };

            core::mem::forget(h1);
            drop(h2);
            if h3.join() != Ok(42) {
                fail(33, b"scope h3 join mismatch");
            }
        });

        if shared_acc.load(Ordering::SeqCst) != 1000 {
            fail(34, b"scoped threads shared_acc != 1000");
        }

        if scoped_drops.load(Ordering::SeqCst) != 2 {
            fail(
                35,
                b"scoped threads failed to drop forgotten/unjoined DropCounter",
            );
        }

        // Regression (`C1` + `H1`):
        // 1. Nested `s.spawn` inside scoped thread `X` where `X` calls `mem::forget(handle_nested)`
        //    must still join & drop `DropCounter` before `thread::scope` returns!
        // 2. Sibling thread `Z` joining `ScopeJoinHandle` for `W` concurrently with `ScopeDropGuard`
        //    must drop `DropCounter` **exactly once**!
        let nested_drops = AtomicUsize::new(0);
        let sibling_drops = AtomicUsize::new(0);
        let nested_ran = AtomicU64::new(0);
        let Ok(mut st_outer) = ThreadStack::new(64 * 1024, page_size) else {
            fail(35, b"st_outer failed");
        };

        let Ok(mut st_nested) = ThreadStack::new(64 * 1024, page_size) else {
            fail(35, b"st_nested failed");
        };

        let Ok(mut st_w) = ThreadStack::new(64 * 1024, page_size) else {
            fail(35, b"st_w failed");
        };

        let Ok(mut st_z) = ThreadStack::new(64 * 1024, page_size) else {
            fail(35, b"st_z failed");
        };

        thread::scope(|s| {
            let st_nested_ref: &_ = &mut st_nested;
            let _ = st_nested_ref;
            let nested_slot = &mut st_nested;
            let drops_nested_ref = &nested_drops;
            let ran_nested_ref = &nested_ran;

            let Ok(h_outer) = s.spawn(&mut st_outer, ThreadConfig::new(), move || {
                let Ok(h_nested) = s.spawn(nested_slot, ThreadConfig::new(), move || {
                    ran_nested_ref.store(77, Ordering::SeqCst);
                    DropCounter(drops_nested_ref)
                }) else {
                    fail(35, b"nested scope spawn failed");
                };

                core::mem::forget(h_nested);
            }) else {
                fail(35, b"outer scope spawn failed");
            };

            core::mem::forget(h_outer);

            let sd_ref = &sibling_drops;
            let Ok(h_w) = s.spawn(&mut st_w, ThreadConfig::new(), move || DropCounter(sd_ref))
            else {
                fail(35, b"sibling w spawn failed");
            };

            let Ok(h_z) = s.spawn(&mut st_z, ThreadConfig::new(), move || {
                let dc = h_w.join().unwrap_or_else(|_| fail(35, b"h_w join failed"));
                drop(dc);
            }) else {
                fail(35, b"sibling z spawn failed");
            };

            core::mem::forget(h_z);
        });

        if nested_ran.load(Ordering::SeqCst) != 77 || nested_drops.load(Ordering::SeqCst) != 1 {
            fail(
                35,
                b"nested forgotten scoped thread did not complete and drop before scope exit!",
            );
        }

        if sibling_drops.load(Ordering::SeqCst) != 1 {
            fail(
                35,
                b"sibling join + scope teardown dropped output != 1 times!",
            );
        }

        #[cfg(not(miri))]
        {
            let mask_def = carbyne_sys::os::linux::SigSet::all_async_signals();
            if mask_def.contains(11)
                || mask_def.contains(4)
                || mask_def.contains(7)
                || !mask_def.contains(15)
            {
                fail(
                36,
                b"SigSet::all_async_signals must block SIGTERM(15) and leave SIGSEGV(11)/SIGILL(4)/SIGBUS(7) unblocked",
            );
            }

            let Ok(prev) = mask_async_signals() else {
                fail(37, b"mask_async_signals syscall failed");
            };

            if restore_sigmask(prev).is_err() {
                fail(38, b"restore_sigmask syscall failed");
            }
        }
    }

    // ============================================================================
    // Gate 3: Hardware `PROT_NONE` Guard-Page Stack Overflow Trap (`SIGSEGV = 11`)
    // ============================================================================

    #[cfg(not(miri))]
    #[inline(never)]
    #[allow(unconditional_recursion, clippy::cast_possible_truncation)]
    fn deliberate_stack_overflow(depth: u64) -> u64 {
        let mut frame = [0u8; 4096];
        frame[0] = (depth & 0xFF) as u8;
        let frame_ref = core::hint::black_box(&mut frame);

        let next = if depth < 1_000_000 {
            deliberate_stack_overflow(depth + 1)
        } else {
            0
        };

        let read_back = core::hint::black_box(frame_ref[0]);
        next.wrapping_add(u64::from(read_back))
    }

    #[cfg(not(miri))]
    fn verify_guard_page_stack_overflow(page_size: usize) {
        let status = match run_in_child_process(|| {
            let Ok(stack) = ThreadStack::new(24 * 1024, page_size) else {
                return 50;
            };

            let Ok(handle) =
                thread::spawn(stack, ThreadConfig::new(), || deliberate_stack_overflow(1))
            else {
                return 51;
            };

            let _ = handle.join();
            0
        }) {
            Ok(s) => s,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Unsupported | ErrorKind::PermissionDenied
                ) =>
            {
                return;
            }
            Err(_) => fail(40, b"run_in_child_process failed"),
        };

        if status != ChildExitStatus::Signaled(11) {
            fail(
            41,
            b"expected ChildExitStatus::Signaled(SIGSEGV = 11) on ThreadStack guard-page overflow",
        );
        }
    }

    // ============================================================================
    // Gate 4: `FutexWord`, `FutexBarrier` & Batch `futex_waitv` (`futex2`)
    // ============================================================================

    fn verify_futex_and_waitv(page_size: usize) {
        let word = FutexWord::new(7);
        if !matches!(
            word.wait_nanos(8, Some(Duration::from_millis_saturating(5).as_nanos())),
            Err(e) if e.kind() == ErrorKind::WouldBlock
        ) {
            fail(
                45,
                b"FutexWord::wait on mismatched value must return WouldBlock",
            );
        }

        #[cfg(not(miri))]
        if !matches!(
            word.wait_nanos(7, Some(Duration::from_micros_saturating(200).as_nanos())),
            Err(e) if e.kind() == ErrorKind::TimedOut
        ) {
            fail(46, b"FutexWord::wait short timeout must return TimedOut");
        }

        let Ok(mut st1) = ThreadStack::new(64 * 1024, page_size) else {
            fail(47, b"futex stack 1 failed");
        };

        let Ok(mut st2) = ThreadStack::new(64 * 1024, page_size) else {
            fail(48, b"futex stack 2 failed");
        };

        let barrier = WaitBarrier::new(3);
        let words = [
            FutexWord::new(10),
            FutexWord::new(20),
            FutexWord::new(30),
            FutexWord::new(40),
        ];

        thread::scope(|s| {
            let b_ref = &barrier;
            let w_ref = &words;
            let Ok(h1) = s.spawn(&mut st1, ThreadConfig::new(), move || {
                for _ in 0..4 {
                    let _ = b_ref.wait();
                }
            }) else {
                fail(49, b"futex barrier spawn 1 failed");
            };

            let Ok(h2) = s.spawn(&mut st2, ThreadConfig::new(), move || {
                for _ in 0..4 {
                    let _ = b_ref.wait();
                }

                if let Some(w2) = w_ref.get(2) {
                    w2.store(31, Ordering::Release);
                    let _ = w2.wake_one();
                }
            }) else {
                fail(50, b"futex barrier spawn 2 failed");
            };

            for _ in 0..4 {
                let _ = barrier.wait();
            }

            #[cfg(not(miri))]
            {
                let waiters = [
                    FutexWaitv::private_u32(&words[0], 10),
                    FutexWaitv::private_u32(&words[1], 20),
                    FutexWaitv::private_u32(&words[2], 30),
                    FutexWaitv::private_u32(&words[3], 40),
                ];

                loop {
                    if words[2].load(Ordering::Acquire) == 31 {
                        break;
                    }

                    match futex_waitv_nanos(
                        &waiters,
                        Some(Duration::from_secs_saturating(2).as_nanos()),
                    ) {
                        Ok(idx) => {
                            if idx != 2 {
                                fail(51, b"futex_waitv woke unexpected waiter index");
                            }

                            break;
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::WouldBlock | ErrorKind::Interrupted
                            ) => {}
                        Err(e) if e.kind() == ErrorKind::Unsupported => break,
                        Err(_) => fail(52, b"futex_waitv returned unexpected error"),
                    }
                }
            }

            #[cfg(miri)]
            {
                let probe = [FutexWaitv::private_u32(&words[0], 10)];
                let _ = futex_waitv_nanos(&probe, None);
            }

            let _ = h1.join();
            let _ = h2.join();
        });
    }

    // ============================================================================
    // Gate 5: Hybrid P/E `TopologyMap`, SMT Filtering & Weighted SWRR Hash Ring
    // ============================================================================

    #[allow(clippy::too_many_lines)]
    fn verify_topology_and_reuseport() {
        let Some(parsed) = parse_cpu_list(b"0-3, 8, 12-15\n") else {
            fail(60, b"parse_cpu_list valid range failed");
        };

        if parsed.count() != 9
            || !parsed.contains(0)
            || !parsed.contains(3)
            || parsed.contains(4)
            || !parsed.contains(8)
            || !parsed.contains(15)
        {
            fail(61, b"parse_cpu_list bitmask mismatch");
        }

        if parse_cpu_list(b"5-2").is_some() || parse_cpu_list(b"1024").is_some() {
            fail(
                62,
                b"parse_cpu_list accepted invalid inverted or out-of-range CPU ID",
            );
        }

        let mut ryzen_24 = [CoreInfo {
            shard_id: ShardId::ZERO,
            cpu_id: 0,
            smt_primary_cpu: 0,
            core_id: 0,
            package_id: 0,
            ccx_id: 0,
            numa_node: 0,
            capacity: 1024,
            raw_perf: 1024,
            is_performance_core: true,
        }; 24];

        for (idx, slot) in ryzen_24.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let cpu = idx as u16;
            let phys = if cpu >= 12 { cpu - 12 } else { cpu };
            let is_p = phys < 4;

            *slot = CoreInfo {
                shard_id: ShardId::ZERO,
                cpu_id: cpu,
                smt_primary_cpu: phys,
                core_id: phys,
                package_id: 0,
                ccx_id: u16::from(!is_p),
                numa_node: 0,
                capacity: 1024,
                raw_perf: if is_p { 5_157_895 } else { 3_289_474 },
                is_performance_core: is_p,
            };
        }

        let topo = TopologyMap::from_cores(&ryzen_24, TopologyConfig::physical_cores_only());
        if topo.num_shards() != 12 || !topo.is_hybrid() || topo.num_ccx() != 2 {
            fail(
                63,
                b"hybrid 24T -> 12P/E physical topology summary mismatch",
            );
        }

        for s in 0..12u16 {
            let Some(c) = topo.core_for_shard(ShardId::new(s)) else {
                fail(64, b"missing core_for_shard");
            };

            if c.cpu_id != s {
                fail(65, b"expected physical core cpu_id == s");
            }

            if s < 4 && (!c.is_performance_core || c.capacity != 1024) {
                fail(66, b"P-core capacity normalization mismatch");
            }

            if s >= 4 && (c.is_performance_core || c.capacity >= 700 || c.capacity < 600) {
                fail(67, b"E-core capacity normalization mismatch");
            }
        }

        if !topo.are_same_ccx(ShardId::new(0), ShardId::new(3))
            || topo.are_same_ccx(ShardId::new(0), ShardId::new(4))
        {
            fail(68, b"CCX locality boundary mismatch");
        }

        let mut ring_sum = 0u16;
        for s in 0..12u16 {
            ring_sum += topo.ring_slots_for_shard(ShardId::new(s));
        }

        let p0_slots = topo.ring_slots_for_shard(ShardId::new(0));
        let e4_slots = topo.ring_slots_for_shard(ShardId::new(4));
        if ring_sum != 1024 || p0_slots <= e4_slots || p0_slots < 95 || e4_slots < 55 {
            fail(
                69,
                b"weighted SWRR partition ring conservation or P/E ratio mismatch",
            );
        }

        let smt_only = &ryzen_24[12..16];
        let smt_topo = TopologyMap::from_cores(smt_only, TopologyConfig::physical_cores_only());
        if smt_topo.num_shards() != 4 {
            fail(
                70,
                b"cgroup SMT-sibling-only fallback dropped physical cores",
            );
        }

        let Ok(live_topo) = TopologyMap::probe() else {
            fail(71, b"live TopologyMap::probe() failed");
        };

        let Ok(live_smt) = TopologyMap::probe_with_config(TopologyConfig::default().with_smt(true))
        else {
            fail(71, b"live TopologyMap::probe_with_config(smt=true) failed");
        };

        if live_topo.num_shards() == 0 || live_smt.num_shards() < live_topo.num_shards() {
            fail(
                72,
                b"live TopologyMap::probe() shard count invariant failed",
            );
        }

        #[cfg(not(miri))]
        {
            let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            if let Ok((l0, addr)) = carbyne_io::bind_tcp_listener(loop_any, 16, true) {
                if let Ok((l1, _)) = carbyne_io::bind_tcp_listener(addr, 16, true) {
                    let raw_fd0 = match l0.raw_handle() {
                        carbyne_io::RawIoHandle::OsFd(fd) => fd,
                        _ => carbyne_sys::Fd::STDIN,
                    };

                    if let Err(err) =
                        attach_reuseport_cbpf(raw_fd0, ReusePortSteer::ByRxHash { num_sockets: 2 })
                        && !matches!(err.kind(), ErrorKind::Unsupported | ErrorKind::Protocol)
                    {
                        fail(
                            73,
                            b"attach_reuseport_cbpf failed on live SO_REUSEPORT socket",
                        );
                    }

                    if let carbyne_io::RawIoHandle::OsFd(fd1) = l1.into_raw() {
                        let _ = carbyne_sys::os::fs::close(fd1);
                    }
                }

                if let carbyne_io::RawIoHandle::OsFd(fd0) = l0.into_raw() {
                    let _ = carbyne_sys::os::fs::close(fd0);
                }
            }
        }
    }

    // ============================================================================
    // Gate 6: Multi-Thread Weak-Memory `SmpMesh` + `ForeignIoBuf` + Dekker Stress
    // (Runs Under Miri `-Zmiri-many-seeds` C++20 Weak Memory AND Hardware `clone3`!)
    // ============================================================================

    #[derive(Debug)]
    enum WireMsg<'a> {
        Seq { seq: u64, tag: u64 },
        Buf { buf: ForeignIoBuf<'a>, seq: u64 },
    }

    #[allow(clippy::too_many_lines)]
    fn verify_smp_weak_memory_and_foreign_leases(
        page_size: usize,
        quick: bool,
        miri_weak_only: bool,
    ) {
        let map_bytes = if cfg!(miri) {
            768 * 1024
        } else {
            12 * 1024 * 1024
        };

        let Ok(mut map) = MemoryMap::with_config(map_bytes, MapConfig::for_page_size(page_size))
        else {
            fail(80, b"SmpMesh MemoryMap failed");
        };

        let mut arena = map.arena();

        let num_shards: u16 = if cfg!(miri) {
            2
        } else if miri_weak_only {
            3
        } else {
            4
        };

        let n = num_shards as usize;
        let msgs_per_peer: u64 = if cfg!(miri) {
            if miri_weak_only { 4 } else { 2 }
        } else if quick {
            1_024
        } else {
            8_192
        };

        // Ring capacity `8` forces frequent ring-full backpressure (`sender_waiting` Dekker check)
        // AND empty-ring `park_on_futex` (`SLEEPING` -> `WAKING` Dekker check)!
        let Ok(mesh_val) = SmpMesh::<WireMsg<'_>>::new_in(&mut arena, num_shards, 8) else {
            fail(81, b"SmpMesh::new_in failed");
        };

        let Ok(mesh) = arena.alloc_val(mesh_val) else {
            fail(82, b"alloc SmpMesh failed");
        };

        // Double-claim must fail cleanly (`None`) while claimed!
        {
            let Some(ep0) = mesh.claim_endpoint(ShardId::ZERO) else {
                fail(83, b"initial claim_endpoint(0) failed");
            };

            if mesh.claim_endpoint(ShardId::ZERO).is_some() {
                fail(84, b"duplicate claim_endpoint(0) must return None");
            }

            drop(ep0);
        }

        // Pre-split disjoint sub-arenas (`1.5 MiB` per shard) for each worker thread's `IoPool` + `ShardExecutor`.
        let mut shard_arenas = [const { None }; 4];
        let sub_bytes = if cfg!(miri) { 256 * 1024 } else { 1536 * 1024 };
        for slot in shard_arenas.iter_mut().take(n) {
            let Ok(sub) = arena.split(sub_bytes, Align::PAGE_4K) else {
                fail(85, b"split per-shard sub-arena failed");
            };

            *slot = Some(sub);
        }

        let mut stacks = [const { None }; 4];
        for slot in stacks.iter_mut().take(n) {
            let Ok(st) = ThreadStack::new(64 * 1024, page_size) else {
                fail(86, b"worker ThreadStack failed");
            };

            *slot = Some(st);
        }

        let start_barrier = WaitBarrier::new(u32::from(num_shards));
        let done_exchange_barrier = WaitBarrier::new(u32::from(num_shards));
        let total_received = AtomicU64::new(0);
        let total_checksum = AtomicU64::new(0);

        thread::scope(|s| {
            let mut handles = [const { None }; 4];
            for (idx, (st_opt, sub_opt)) in stacks
                .iter_mut()
                .zip(shard_arenas.iter_mut())
                .take(n)
                .enumerate()
            {
                let Some(st_ref) = st_opt.as_mut() else {
                    continue;
                };

                let Some(mut sub_arena) = sub_opt.take() else {
                    continue;
                };

                #[allow(clippy::cast_possible_truncation)]
                let my_sid = ShardId::new(idx as u16);
                let Some(ep_val) = mesh.claim_endpoint(my_sid) else {
                    fail(87, b"claim_endpoint for worker failed");
                };

                let Ok(ep) = sub_arena.alloc_val(ep_val) else {
                    fail(87, b"alloc worker endpoint failed");
                };

                let b_start = &start_barrier;
                let b_done = &done_exchange_barrier;
                let rx_cnt = &total_received;
                let rx_sum = &total_checksum;

                let Ok(h) =
                    s.spawn(st_ref, ThreadConfig::new(), move || {
                        let pool_bufs = if cfg!(miri) { 3 } else { 12 };
                        let Ok(pool_val) =
                            IoPool::new_in(&mut sub_arena, IoPoolConfig::page_4k(pool_bufs, 4096))
                        else {
                            fail(88, b"worker IoPool::new_in failed");
                        };

                        let Ok(pool_mut) = sub_arena.alloc_val(pool_val) else {
                            fail(89, b"worker alloc_val IoPool failed");
                        };

                        let pool: &_ = pool_mut;

                        let mut scfg = ShardConfig::new(
                            my_sid,
                            Seed::from_u64(0x9000 + u64::from(my_sid.as_u16())),
                        );
                        scfg.register_debug_root = false;
                        if cfg!(miri) {
                            scfg.max_tasks = 16;
                            scfg.max_scopes = 4;
                            scfg.max_timers = 16;
                            scfg.max_inflight_io = 16;
                            scfg.inline_slabs = InlineSlabConfig::new(12, 2, 2);
                        }

                        let Ok(mut exec) = ShardExecutor::new_in(&mut sub_arena, scfg) else {
                            fail(90, b"worker ShardExecutor::new_in failed");
                        };

                        let ctx = exec.ctx();
                        let smp = ep.local();

                        // Spawn async task sending `msgs_per_peer` ordered messages (alternating `Seq` and
                        // zero-copy `ForeignIoBuf`) to every peer shard `peer != my_sid`!
                        if ctx
                            .spawn(async move {
                                for seq in 0..msgs_per_peer {
                                    for p in 0..num_shards {
                                        let dst = ShardId::new(p);
                                        if dst == my_sid {
                                            continue;
                                        }

                                        let tag = (u64::from(my_sid.as_u16()) << 40)
                                            | (u64::from(p) << 32)
                                            | seq;
                                        let msg = if seq.trailing_zeros() >= 2
                                            && let Some(mut b) = pool.acquire_one()
                                        {
                                            let _ = b.put_slice(&tag.to_le_bytes());
                                            WireMsg::Buf {
                                                buf: b.into_foreign(my_sid),
                                                seq,
                                            }
                                        } else {
                                            WireMsg::Seq { seq, tag }
                                        };

                                        if smp.send(ctx, dst, msg, None).await.is_err() {
                                            fail(91, b"async smp.send failed");
                                        }
                                    }

                                    if (seq & 7) == 7 {
                                        ctx.yield_now().await;
                                    }
                                }
                            })
                            .is_err()
                        {
                            fail(92, b"spawn sender task failed");
                        }

                        // Spawn async receiver task checking strict per-sender FIFO sequence `0..msgs_per_peer`!
                        let expected_from_peers = u64::from(num_shards - 1) * msgs_per_peer;
                        if ctx
                    .spawn(async move {
                        let mut next_seq = [0u64; 4];
                        let mut got = 0u64;
                        let mut local_sum = 0u64;

                        while got < expected_from_peers {
                            let Ok((src, msg)) = smp.recv_any(ctx, None).await else {
                                fail(93, b"async smp.recv_any failed");
                            };

                            let s_i = src.as_usize();
                            let exp = next_seq.get(s_i).copied().unwrap_or(u64::MAX);
                            match msg {
                                WireMsg::Seq { seq, tag } => {
                                    if seq != exp {
                                        fail(94, b"SmpMesh FIFO sequence violation on Seq!");
                                    }

                                    let expected_tag = (u64::from(src.as_u16()) << 40)
                                        | (u64::from(my_sid.as_u16()) << 32)
                                        | seq;
                                    if tag != expected_tag {
                                        fail(95, b"SmpMesh payload corruption on Seq!");
                                    }

                                    local_sum = local_sum.wrapping_add(seq + 1);
                                }
                                WireMsg::Buf { buf, seq } => {
                                    if seq != exp || buf.origin() != src || buf.len() != 8 {
                                        fail(96, b"SmpMesh ForeignIoBuf metadata/FIFO violation!");
                                    }

                                    let s8 = buf.as_slice();
                                    let mut arr = [0u8; 8];
                                    arr.copy_from_slice(s8);
                                    let tag = u64::from_le_bytes(arr);
                                    let expected_tag = (u64::from(src.as_u16()) << 40)
                                        | (u64::from(my_sid.as_u16()) << 32)
                                        | seq;

                                    if tag != expected_tag {
                                        fail(
                                            97,
                                            b"SmpMesh ForeignIoBuf zero-copy bytes corrupted!",
                                        );
                                    }

                                    smp.return_foreign_buf(buf);
                                    local_sum = local_sum.wrapping_add(seq + 1);
                                }
                            }

                            if let Some(ns) = next_seq.get_mut(s_i) {
                                *ns = exp + 1;
                            }

                            got += 1;
                        }

                        let _ = rx_cnt.fetch_add(got, Ordering::AcqRel);
                        let _ = rx_sum.fetch_add(local_sum, Ordering::AcqRel);
                    })
                    .is_err()
                {
                    fail(98, b"spawn receiver task failed");
                }

                        let _ = b_start.wait();

                        // Drive shard executor + Dekker `park_on_futex` sleep/wake loop until tasks finish!
                        let mut virt_ns = 1_000u64;
                        while exec.ctx().active_tasks() > 0 {
                            let _ = pool.reap_foreign();
                            let _ = smp.poll_inbound_waiters();
                            virt_ns += 100;
                            let _ = exec.advance_time(Instant::from_nanos(virt_ns));
                            let _ = exec.poll_ready_tasks(64);
                            let _ = smp.flush_staged();
                            if exec.ctx().runnable_tasks() == 0 && exec.ctx().active_tasks() > 0 {
                                ep.park_on_futex(Some(Duration::from_millis_saturating(5)));
                            }
                        }

                        // Wait for all peers to finish returning any in-flight `ForeignIoBuf`s!
                        let _ = b_done.wait();
                        let _ = pool.reap_foreign();
                        if pool.available() != pool.capacity() || pool.foreign_in_flight() != 0 {
                            fail(
                                99,
                                b"ForeignIoBuf conservation violated on worker IoPool teardown!",
                            );
                        }
                    })
                else {
                    fail(100, b"spawn weak-memory worker failed");
                };

                handles[idx] = Some(h);
            }

            for h in handles.into_iter().flatten() {
                if h.join().is_err() {
                    fail(101, b"weak-memory worker join failed");
                }
            }
        });

        let expected_total_msgs = u64::from(num_shards) * u64::from(num_shards - 1) * msgs_per_peer;
        let per_pair_sum = msgs_per_peer * (msgs_per_peer + 1) / 2;
        let expected_checksum = u64::from(num_shards) * u64::from(num_shards - 1) * per_pair_sum;
        if total_received.load(Ordering::Acquire) != expected_total_msgs {
            fail(102, b"total_received message count mismatch");
        }

        if total_checksum.load(Ordering::Acquire) != expected_checksum {
            fail(103, b"total_checksum sum mismatch");
        }

        // Verify `SmpSendFuture` & `SmpRecvFuture` deadline timeout cancellation & message recovery!
        if !miri_weak_only {
            verify_smp_future_deadlines(page_size);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn verify_smp_future_deadlines(page_size: usize) {
        let dl_map_bytes = if cfg!(miri) {
            256 * 1024
        } else {
            2 * 1024 * 1024
        };

        let Ok(mut map) = MemoryMap::with_config(dl_map_bytes, MapConfig::for_page_size(page_size))
        else {
            fail(104, b"deadline map failed");
        };

        let mut arena = map.arena();
        let Ok(mesh_val) = SmpMesh::<u64>::new_in(&mut arena, 2, 2) else {
            fail(105, b"deadline SmpMesh failed");
        };

        let Ok(mesh) = arena.alloc_val(mesh_val) else {
            fail(106, b"alloc deadline SmpMesh failed");
        };

        let Some(ep0_val) = mesh.claim_endpoint(ShardId::ZERO) else {
            fail(107, b"claim ep0 failed");
        };

        if mesh.claim_endpoint(ShardId::ZERO).is_some() {
            fail(107, b"duplicate claim_endpoint(0) must return None");
        }

        let Ok(ep0) = arena.alloc_val(ep0_val) else {
            fail(107, b"alloc ep0 failed");
        };

        let mut scfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x7777));
        scfg.initial_now = Instant::from_nanos(1_000_000);
        scfg.register_debug_root = false;

        if cfg!(miri) {
            scfg.max_tasks = 16;
            scfg.max_scopes = 4;
            scfg.max_timers = 16;
            scfg.max_inflight_io = 16;
            scfg.inline_slabs = InlineSlabConfig::new(12, 2, 2);
        }

        let Ok(mut exec) = ShardExecutor::new_in(&mut arena, scfg) else {
            fail(108, b"deadline exec failed");
        };

        let ctx = exec.ctx();
        let smp = ep0.local();

        // Fill `(0 -> 1)` ring of capacity 2 completely, then verify `send(..., Some(dl))` returns
        // `Err(SmpSendError::TimedOut(999))` with payload `999` intact when `dl` expires!
        if smp.try_send(ShardId::new(1), 111).is_err()
            || smp.try_send(ShardId::new(1), 222).is_err()
        {
            fail(109, b"initial ring fill failed");
        }

        let ok_flag: &_ = arena
            .alloc_val(core::cell::Cell::new(false))
            .unwrap_or_else(|_| {
                fail(110, b"alloc ok_flag failed");
            });

        if ctx
            .spawn(async move {
                let dl = Deadline::at(Instant::from_nanos(2_000_000));
                let send_res = smp.send(ctx, ShardId::new(1), 999, Some(dl)).await;
                if send_res != Err(SmpSendError::TimedOut(999)) {
                    fail(
                        111,
                        b"expected SmpSendError::TimedOut(999) with intact message",
                    );
                }

                let dl2 = Deadline::at(Instant::from_nanos(3_000_000));
                let recv_res = smp.recv(ctx, ShardId::new(1), Some(dl2)).await;
                if !matches!(recv_res, Err(e) if e.kind() == ErrorKind::TimedOut) {
                    fail(112, b"expected TimedOut on empty SmpRecvFuture");
                }

                ok_flag.set(true);
            })
            .is_err()
        {
            fail(113, b"spawn deadline task failed");
        }

        let _ = exec.poll_ready_tasks(16);
        let _ = exec.advance_time(Instant::from_nanos(2_500_000));
        let _ = exec.poll_ready_tasks(16);
        let _ = exec.advance_time(Instant::from_nanos(3_500_000));
        let _ = exec.poll_ready_tasks(16);
        if !ok_flag.get() {
            fail(114, b"deadline task did not complete");
        }

        // Exercise `recv_batch_uninit` and `send_batch_copy` across ring wraparound (`cap == 2`, index `1 -> 0`)!
        let Some(ep1) = mesh.claim_endpoint(ShardId::new(1)) else {
            fail(115, b"claim ep1 failed");
        };

        let smp1 = ep1.local();
        let mut dst_uninit = [core::mem::MaybeUninit::<u64>::uninit(); 2];
        if smp1.recv_batch_uninit(ShardId::ZERO, &mut dst_uninit[..1]) != [111] {
            fail(116, b"recv_batch_uninit first item mismatch");
        }

        // Now `head == 1`, `tail == 2`; sending `[333]` writes slot `0` (wraparound!), then draining `2`
        // reads `[slot 1 = 222, slot 0 = 333]` across the wraparound boundary!
        if smp.send_batch_copy(ShardId::new(1), &[333, 444]) != 1 {
            fail(117, b"send_batch_copy wraparound count mismatch");
        }

        if smp1.recv_batch_uninit(ShardId::ZERO, &mut dst_uninit) != [222, 333] {
            fail(118, b"recv_batch_uninit wraparound slice mismatch");
        }

        if smp.stage_batch_copy(ShardId::new(1), &[555, 666]) != 2 || smp.flush_staged() != 2 {
            fail(119, b"stage_batch_copy + flush_staged mismatch");
        }

        let mut slice_sum = 0u64;
        if smp1.drain_slice_copy(ShardId::ZERO, 4, |sl| {
            // Regression (`H2`): re-entrant `try_recv` inside `drain_slice_copy` must return `None`.
            if smp1.try_recv(ShardId::ZERO).is_some() {
                fail(
                    119,
                    b"re-entrant try_recv inside drain_slice_copy succeeded!",
                );
            }

            for &x in sl {
                slice_sum += x;
            }
        }) != 2
            || slice_sum != 1221
        {
            fail(119, b"drain_slice_copy sum mismatch");
        }

        // Regression (`H2`): re-entrant `try_send` inside `send_batch_with` and `try_recv` inside `drain_from`.
        if smp.send_batch_with(ShardId::new(1), 1, |_| {
            if smp.try_send(ShardId::new(1), 9999).is_ok() {
                fail(
                    119,
                    b"re-entrant try_send inside send_batch_with succeeded!",
                );
            }

            Some(888)
        }) != 1
        {
            fail(119, b"send_batch_with single item failed");
        }

        let mut got_reent = 0u64;
        if smp1.drain_from(ShardId::ZERO, 1, |v| {
            if smp1.try_recv(ShardId::ZERO).is_some() {
                fail(119, b"re-entrant try_recv inside drain_from succeeded!");
            }

            got_reent = v;
        }) != 1
            || got_reent != 888
        {
            fail(119, b"drain_from single item failed");
        }

        // Regression (`H3` + `H5`):
        // 1. `40` concurrent sender tasks (`> 32` old fixed waiter array!) + same-task `race(send, send)`
        //    parked simultaneously on full `(0 -> 1)` ring (`cap == 2`), drained 1-by-1!
        // 2. `H4`: Blocked `SmpSendFuture` returns `Err(SmpSendError::Shutdown(msg))` with `msg` intact
        //    when `mesh.request_shutdown()` fires!
        verify_smp_many_waiters_and_shutdown(page_size);
    }

    #[allow(clippy::too_many_lines)]
    fn verify_smp_many_waiters_and_shutdown(page_size: usize) {
        let mw_bytes = if cfg!(miri) {
            1024 * 1024
        } else {
            4 * 1024 * 1024
        };

        let Ok(mut map) = MemoryMap::with_config(mw_bytes, MapConfig::for_page_size(page_size))
        else {
            fail(119, b"many_waiters map failed");
        };

        let mut arena = map.arena();
        let Ok(mesh_val) = SmpMesh::<u64>::new_in(&mut arena, 2, 2) else {
            fail(119, b"many_waiters SmpMesh failed");
        };

        let Ok(mesh) = arena.alloc_val(mesh_val) else {
            fail(119, b"alloc many_waiters SmpMesh failed");
        };

        let (Some(ep0_v), Some(ep1_v)) = (
            mesh.claim_endpoint(ShardId::ZERO),
            mesh.claim_endpoint(ShardId::new(1)),
        ) else {
            fail(119, b"claim many_waiters endpoints failed");
        };

        let (Ok(ep0), Ok(ep1)) = (arena.alloc_val(ep0_v), arena.alloc_val(ep1_v)) else {
            fail(119, b"alloc many_waiters endpoints failed");
        };

        let mut scfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x8888));
        scfg.max_tasks = 64;
        scfg.register_debug_root = false;
        let Ok(mut exec) = ShardExecutor::new_in(&mut arena, scfg) else {
            fail(119, b"many_waiters exec failed");
        };

        let ctx = exec.ctx();
        let smp0 = ep0.local();
        let smp1 = ep1.local();

        // Pre-fill capacity-2 ring `(0 -> 1)`.
        if smp0.try_send(ShardId::new(1), 1).is_err() || smp0.try_send(ShardId::new(1), 2).is_err()
        {
            fail(119, b"many_waiters prefill failed");
        }

        let completed_sends: &_ = arena
            .alloc_val(core::cell::Cell::new(0u64))
            .unwrap_or_else(|_| fail(119, b"alloc completed_sends failed"));

        // Spawn 1 task racing two `SmpSendFuture`s on the SAME full channel (`H5` key collision test)!
        if ctx
            .spawn(async move {
                let res = carbyne_runtime::race(
                    smp0.send(ctx, ShardId::new(1), 100, None),
                    smp0.send(ctx, ShardId::new(1), 100, None),
                )
                .await;
                let (carbyne_runtime::Either::Left(Ok(()))
                | carbyne_runtime::Either::Right(Ok(()))) = res
                else {
                    fail(119, b"same-task race(send, send) failed!");
                };

                completed_sends.set(completed_sends.get() + 1);
            })
            .is_err()
        {
            fail(119, b"spawn race(send, send) failed");
        }

        // Spawn additional tasks parked on `(0 -> 1)` (39 natively -> 41 simultaneous waiters > 32).
        let extra_tasks: u64 = if cfg!(miri) { 6 } else { 39 };
        for i in 0..extra_tasks {
            if ctx
                .spawn(async move {
                    if smp0
                        .send(ctx, ShardId::new(1), 200 + i, None)
                        .await
                        .is_err()
                    {
                        fail(119, b"many-waiter smp0.send failed");
                    }

                    completed_sends.set(completed_sends.get() + 1);
                })
                .is_err()
            {
                fail(119, b"spawn many-waiter task failed");
            }
        }

        // Poll all tasks so every `SmpSendFuture` parks on `(0 -> 1)`.
        let total_tasks = extra_tasks + 1;
        let _ = exec.poll_ready_tasks(128);
        if completed_sends.get() != 0 {
            fail(119, b"send succeeded while ring was full!");
        }

        // Drain 1 item at a time (`H3`: `sender_waiting` must remain armed across incremental drains).
        let mut drained = 0usize;
        while completed_sends.get() < total_tasks {
            if smp1.try_recv(ShardId::ZERO).is_some() {
                drained += 1;
            }

            let _ = smp0.poll_inbound_waiters();
            let _ = exec.poll_ready_tasks(128);
            let _ = smp0.flush_staged();
            if drained > 64 {
                fail(119, b"many-waiter drain hung!");
            }
        }

        while smp1.try_recv(ShardId::ZERO).is_some() {
            drained += 1;
        }

        // 2 prefilled + 1 race winner + `extra_tasks` messages total!
        #[allow(clippy::cast_possible_truncation)]
        let expected_drained = (extra_tasks + 3) as usize;
        if drained != expected_drained {
            fail(119, b"many-waiter total message conservation mismatch!");
        }

        // Now test `H4`: park a sender on full `(0 -> 1)` and trigger `mesh.request_shutdown()`.
        if smp0.try_send(ShardId::new(1), 1).is_err() || smp0.try_send(ShardId::new(1), 2).is_err()
        {
            fail(119, b"shutdown prefill failed");
        }

        let shutdown_recovered: &_ = arena
            .alloc_val(core::cell::Cell::new(0u64))
            .unwrap_or_else(|_| fail(119, b"alloc shutdown_recovered failed"));
        if ctx
            .spawn(async move {
                match smp0.send(ctx, ShardId::new(1), 7777, None).await {
                    Err(SmpSendError::Shutdown(v)) => shutdown_recovered.set(v),
                    Ok(()) | Err(_) => fail(119, b"expected SmpSendError::Shutdown(7777)"),
                }
            })
            .is_err()
        {
            fail(119, b"spawn shutdown sender failed");
        }

        let _ = exec.poll_ready_tasks(16);
        mesh.request_shutdown();
        let _ = smp0.poll_inbound_waiters();
        let _ = exec.poll_ready_tasks(16);

        if shutdown_recovered.get() != 7777 {
            fail(
                119,
                b"blocked SmpSendFuture did not wake on request_shutdown!",
            );
        }
    }

    // ============================================================================
    // Gate 7: Full Multi-Core `ShardedRuntime` over Live `LinuxUring` (Tiers 1, 2 & 3)
    // + Zero Steady-State Page Faults + `IORING_OP_MSG_RING` / `eventfd` Wakeups
    // ============================================================================

    #[cfg(not(miri))]
    #[derive(Debug)]
    enum RpcWire<'a> {
        Ping {
            req_id: u64,
            reply_to: ShardId,
        },

        ZeroCopyEcho {
            buf: ForeignIoBuf<'a>,
            reply_to: ShardId,
        },

        Pong {
            req_id: u64,
            from: ShardId,
        },

        ZeroCopyAck {
            checksum: u64,
            from: ShardId,
        },
    }

    #[cfg(not(miri))]
    #[allow(clippy::too_many_lines)]
    fn verify_sharded_runtime_tier(
        args: &ProcessArgs,
        clock: OsClock,
        cap_mask: KernelCapMask,
        allow_enosys: bool,
        quick: bool,
    ) -> bool {
        let page_size = args.page_size();

        // Synthesize or probe up to 4 shards (`TopologyMap::probe()` if >= 2 cores, else 4-shard uniform
        // with `pin_threads = false` on 1-vCPU environments so multi-shard `clone3` + `MSG_RING` STILL runs!).
        let live_topo = TopologyMap::probe_with_config(
            TopologyConfig::physical_cores_only().with_max_shards(4),
        )
        .unwrap_or_else(|_| TopologyMap::uniform(4));
        let (use_topo, pin) = if live_topo.num_shards() >= 2 {
            (live_topo, true)
        } else {
            (TopologyMap::uniform(4), false)
        };

        let n_shards = use_topo.num_shards();

        let base_seed = Seed::from_u64(0x6006_2026);
        let rcfg = UringReactorConfig::new(
            ShardConfig::new(ShardId::ZERO, base_seed),
            TimerPrecision::Precise,
        )
        .with_cap_mask(cap_mask);
        let mut scfg =
            ShardedConfig::with_page_size(page_size, n_shards, base_seed, TimerPrecision::Precise)
                .with_topology(use_topo)
                .with_shard_arena_bytes(4 * 1024 * 1024)
                .with_smp_capacity(128)
                .with_io_pool(Some(IoPoolConfig::page_4k(32, 4096)))
                .with_pinning(pin);
        scfg.reactor = rcfg;

        let Ok(mut maps) = ShardedMaps::new_numa_local(2 * 1024 * 1024, &scfg) else {
            fail(120, b"ShardedMaps::new_numa_local failed");
        };

        let rpcs_per_client: u64 = if quick { 64 } else { 512 };
        let fault_barrier = WaitBarrier::new(u32::from(n_shards));

        let run_res =
            ShardedRuntime::run_with_maps::<RpcWire<'_>, u64, _>(&mut maps, clock, &scfg, |rt| {
                let sid = rt.shard_id();
                let ctx = rt.ctx();
                let smp = rt.smp();
                let Some(pool) = rt.io_pool() else {
                    return Err(OsError::out_of_memory());
                };

                // Verify `ctx.topology()` matches `rt.topology()`!
                if ctx.topology().num_shards() != n_shards {
                    return Err(OsError::invalid_input());
                }

                // Synchronize all shards AFTER startup `MemoryMap` pre-faulting so we can assert
                // `delta_minor == 0 && delta_major == 0` on the steady-state shard hot path!
                let _ = fault_barrier.wait();
                let faults_before = if sid == ShardId::ZERO && !quick {
                    carbyne_sys::page_fault_counts().ok()
                } else {
                    None
                };

                if sid == ShardId::ZERO {
                    // Shard 0 acts as RPC coordinator with concurrent sender and receiver tasks so
                    // bounded SPSC rings never deadlock when `n_shards == 2` (`rpcs_per_client > ring_cap`).
                    let done_sum: &_ = rt
                        .alloc_local(core::cell::Cell::new(0u64))
                        .map_err(|_| OsError::out_of_memory())?;
                    let _ = rt.spawn(async move {
                        // Pause 2ms first so Shards 1..N park in `STATE_SLEEPING`, exercising real
                        // `IORING_OP_MSG_RING` (and Tier-3 `eventfd`) wakeups.
                        let _ = ctx.sleep(Duration::from_millis_saturating(2)).await;

                        for i in 0..rpcs_per_client {
                            let owner = ctx
                                .topology()
                                .shard_for_hash(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                            let target = if owner == ShardId::ZERO {
                                ShardId::new(1 % n_shards)
                            } else {
                                owner
                            };

                            if i.trailing_zeros() >= 2
                                && let Some(mut buf) = pool.acquire_one()
                            {
                                let payload = i.wrapping_add(0xABCD_0000);
                                let _ = buf.put_slice(&payload.to_le_bytes());
                                let _ = smp
                                    .send(
                                        ctx,
                                        target,
                                        RpcWire::ZeroCopyEcho {
                                            buf: buf.into_foreign(ShardId::ZERO),
                                            reply_to: ShardId::ZERO,
                                        },
                                        None,
                                    )
                                    .await;
                            } else {
                                let _ = smp
                                    .send(
                                        ctx,
                                        target,
                                        RpcWire::Ping {
                                            req_id: i,
                                            reply_to: ShardId::ZERO,
                                        },
                                        None,
                                    )
                                    .await;
                            }

                            // Every 64 ops, sleep 400us on `TimerWheel` so peers re-enter `SLEEPING`
                            // and get woken again via `MSG_RING` / `eventfd`.
                            if (i & 63) == 63 && i + 1 < rpcs_per_client {
                                let _ = ctx.sleep(Duration::from_micros_saturating(400)).await;
                            }
                        }
                    });

                    let _ = rt.spawn(async move {
                        let mut acc = 0u64;
                        for _ in 0..rpcs_per_client {
                            match smp.recv_any(ctx, None).await {
                                Ok((_, RpcWire::Pong { req_id, from })) => {
                                    if from == ShardId::ZERO {
                                        fail(124, b"expected Pong from worker shard != 0");
                                    }

                                    acc = acc.wrapping_add(req_id + 1);
                                }
                                Ok((_, RpcWire::ZeroCopyAck { checksum, from })) => {
                                    if from == ShardId::ZERO {
                                        fail(124, b"expected ZeroCopyAck from worker shard != 0");
                                    }

                                    acc = acc.wrapping_add(checksum.wrapping_sub(0xABCD_0000) + 1);
                                }
                                _ => fail(125, b"unexpected reply variant on Shard 0"),
                            }
                        }

                        // Execute one real `io_uring` NOP on Shard 0 as well.
                        let _ = ctx
                            .submit_io(carbyne_io::Submission::nop(), DmaResource::None, None)
                            .await;

                        done_sum.set(acc);
                        smp.mesh().request_shutdown();
                    });

                    let _ = rt.run_until_mesh_shutdown()?;

                    if let Some(before) = faults_before
                        && let Ok(after) = carbyne_sys::page_fault_counts()
                        && after.major != before.major
                    {
                        fail(
                            126,
                            b"major page fault occurred during ShardedRuntime steady state!",
                        );
                    }

                    let _ = pool.reap_foreign();
                    if pool.available() != pool.capacity() || pool.foreign_in_flight() != 0 {
                        fail(127, b"Shard 0 IoPool lease leak at shutdown!");
                    }

                    Ok(done_sum.get())
                } else {
                    // Worker Shards `1..N`: sleep in `io_uring_enter` until woken by `MSG_RING`/`eventfd`,
                    // execute an `io_uring` NOP per request, and reply over SPSC!
                    let served: &_ = rt
                        .alloc_local(core::cell::Cell::new(0u64))
                        .map_err(|_| OsError::out_of_memory())?;
                    let _ = rt.spawn(async move {
                        let mut count = 0u64;
                        while let Ok((_src, req)) = smp.recv_any(ctx, None).await {
                            let _ = ctx
                                .submit_io(carbyne_io::Submission::nop(), DmaResource::None, None)
                                .await;
                            match req {
                                RpcWire::Ping { req_id, reply_to } => {
                                    let _ = smp
                                        .send(
                                            ctx,
                                            reply_to,
                                            RpcWire::Pong { req_id, from: sid },
                                            None,
                                        )
                                        .await;
                                }
                                RpcWire::ZeroCopyEcho { buf, reply_to } => {
                                    let mut bytes = [0u8; 8];
                                    bytes.copy_from_slice(buf.as_slice());
                                    let val = u64::from_le_bytes(bytes);
                                    smp.return_foreign_buf(buf);
                                    let _ = smp
                                        .send(
                                            ctx,
                                            reply_to,
                                            RpcWire::ZeroCopyAck {
                                                checksum: val,
                                                from: sid,
                                            },
                                            None,
                                        )
                                        .await;
                                }
                                _ => {}
                            }

                            count += 1;
                        }

                        served.set(count);
                    });

                    let _ = rt.run_until_mesh_shutdown()?;
                    if pool.available() != pool.capacity() || pool.foreign_in_flight() != 0 {
                        fail(128, b"Worker shard IoPool lease leak at shutdown!");
                    }

                    Ok(served.get())
                }
            });

        match run_res {
            Ok(outputs) => {
                let expected_sum = rpcs_per_client * (rpcs_per_client + 1) / 2;
                let s0_sum = outputs.first().copied().unwrap_or(0);
                let workers_served: u64 = outputs.get(1..).map_or(0, |sl| sl.iter().copied().sum());

                if s0_sum != expected_sum || workers_served != rpcs_per_client {
                    fail(
                        129,
                        b"ShardedRuntime multi-core RPC sum or served count mismatch!",
                    );
                }

                true
            }
            Err(ShardedError::Reactor {
                err: carbyne_runtime::RuntimeError::UnsupportedKernel,
                ..
            }) if allow_enosys => false,
            Err(_) => fail(130, b"ShardedRuntime::run failed"),
        }
    }

    #[cfg(not(miri))]
    fn verify_sharded_oneshot_and_idle_sleep(args: &ProcessArgs, clock: OsClock) {
        let page_size = args.page_size();
        let Ok(mut out_map) =
            MemoryMap::with_config(512 * 1024, MapConfig::for_page_size(page_size))
        else {
            fail(131, b"oneshot out_map failed");
        };

        let mut out_arena = out_map.arena();
        let scfg = ShardedConfig::with_page_size(
            page_size,
            2,
            Seed::from_u64(0x6006_7777),
            TimerPrecision::Precise,
        )
        .with_topology(TopologyMap::uniform(2))
        .with_shard_arena_bytes(2 * 1024 * 1024)
        .with_smp_capacity(64)
        .with_io_pool(None)
        .with_pinning(false);

        // Regression (`M4` + `M5`): `ShardedRuntime::run` with Shard 1 having `active_tasks == 0`
        // (pure idle worker sleeping in `run_until_mesh_shutdown` at 0% CPU until `request_shutdown()`).
        let Ok(res) = ShardedRuntime::run::<u64, u64, _>(&mut out_arena, clock, scfg, |rt| {
            let sid = rt.shard_id();
            let ctx = rt.ctx();
            let smp = rt.smp();

            if sid == ShardId::ZERO {
                let _ = rt.spawn(async move {
                    while !smp.mesh().is_shard_sleeping(ShardId::new(1)) {
                        let _ = ctx.sleep(Duration::from_micros_saturating(50)).await;
                    }

                    smp.mesh().request_shutdown();
                });
            }

            // Shard 1 spawns ZERO tasks — must enter `STATE_SLEEPING` and wake cleanly on `request_shutdown()`!
            let ticks = rt.run_until_mesh_shutdown()?;
            Ok(ticks)
        }) else {
            fail(132, b"ShardedRuntime::run idle-shard test failed");
        };

        if res.len() != 2 || res.get(1).copied().unwrap_or(999) > 8 {
            fail(
                133,
                b"idle Shard 1 spun instead of parking in STATE_SLEEPING!",
            );
        }
    }

    /// `ShardedConfig::measure_runtime_bytes` must cover what a real shard carves, tightly.
    #[cfg(not(miri))]
    fn verify_measured_runtime_bytes(args: &ProcessArgs, clock: OsClock) {
        let page_size = args.page_size();
        let Ok(mut out_map) =
            MemoryMap::with_config(512 * 1024, MapConfig::for_page_size(page_size))
        else {
            fail(140, b"measure out_map failed");
        };

        let mut out_arena = out_map.arena();
        for (max_tasks, io_bufs) in [(32u32, 0u16), (300, 48)] {
            let mut scfg = ShardedConfig::with_page_size(
                page_size,
                1,
                Seed::from_u64(0x6006_8888),
                TimerPrecision::Precise,
            )
            .with_topology(TopologyMap::uniform(1))
            .with_smp_capacity(64)
            .with_io_pool((io_bufs > 0).then(|| IoPoolConfig::page_4k(io_bufs, 8192)))
            .with_pinning(false);
            scfg.reactor.shard.max_tasks = max_tasks;

            let measured = match scfg.measure_runtime_bytes(clock) {
                Ok(bytes) => bytes,
                Err(ShardedError::Reactor {
                    err: carbyne_runtime::RuntimeError::UnsupportedKernel,
                    ..
                }) => return,
                Err(_) => fail(141, b"measure_runtime_bytes failed"),
            };

            // A shard arena of exactly the measured size (rounded to pages) must be enough,
            // and must leave less than the rounding plus the documented slack unused.
            let mapped = measured.next_multiple_of(page_size);
            let scfg = scfg.with_shard_arena_bytes(mapped);
            let Ok(res) = ShardedRuntime::run::<u64, u64, _>(&mut out_arena, clock, scfg, |rt| {
                Ok(rt.arena_mut().remaining() as u64)
            }) else {
                fail(142, b"measured shard arena was too small");
            };

            let left = res.first().copied().unwrap_or(u64::MAX);
            if left > (mapped - measured + 8192) as u64 {
                fail(143, b"measure_runtime_bytes overestimates the runtime");
            }
        }
    }

    #[cfg(not(miri))]
    fn verify_zero_fault_single_process_smp_burst(page_size: usize) {
        // Dedicated strict `delta_minor == 0 && delta_major == 0` multi-core SPSC burst gate:
        // Pre-faults `MemoryMap` + `ThreadStack`s, synchronizes threads at `FutexBarrier`, snapshots
        // `page_fault_counts()`, streams 200,000 batched SPSC messages across cores, and asserts 0 faults!
        let mw_bytes = if cfg!(miri) {
            1024 * 1024
        } else {
            4 * 1024 * 1024
        };

        let Ok(mut map) = MemoryMap::with_config(mw_bytes, MapConfig::for_page_size(page_size))
        else {
            fail(135, b"zero-fault map failed");
        };

        let mut arena = map.arena();
        let Ok(mesh_val) = SmpMesh::<u64>::new_in(&mut arena, 2, 256) else {
            fail(136, b"zero-fault SmpMesh failed");
        };

        let Ok(mesh) = arena.alloc_val(mesh_val) else {
            fail(137, b"zero-fault alloc mesh failed");
        };

        let (Some(ep0), Some(ep1)) = (
            mesh.claim_endpoint(ShardId::ZERO),
            mesh.claim_endpoint(ShardId::new(1)),
        ) else {
            fail(138, b"zero-fault claim endpoints failed");
        };

        let Ok(mut st1) = ThreadStack::new(64 * 1024, page_size) else {
            fail(139, b"zero-fault stack failed");
        };

        let b_ready = WaitBarrier::new(2);
        let b_done = WaitBarrier::new(2);
        let total = 200_000usize;

        thread::scope(|s| {
            let br = &b_ready;
            let bd = &b_done;
            let Ok(h1) = s.spawn(&mut st1, ThreadConfig::new(), move || {
                // Touch stack frame BEFORE `b_ready` so stack PTEs are already dirty in TLB/PT!
                let mut batch_probe = [0u64; 64];
                batch_probe[0] = 1;
                let _ = core::hint::black_box(&batch_probe);

                let _ = br.wait();
                let smp1 = ep1.local();
                let mut got = 0usize;
                let mut sum = 0u64;

                while got < total {
                    let n = smp1.drain_from(ShardId::ZERO, 64, |v| {
                        sum = sum.wrapping_add(v);
                    });

                    if n == 0 {
                        ep1.park_on_futex(Some(Duration::from_millis_saturating(2)));
                    } else {
                        got += n;
                    }
                }

                let _ = bd.wait();
                sum
            }) else {
                fail(140, b"zero-fault spawn failed");
            };

            let mut tx_batch = [0u64; 64];
            for (i, slot) in tx_batch.iter_mut().enumerate() {
                *slot = (i + 1) as u64;
            }

            let _ = b_ready.wait();

            let Ok(before) = carbyne_sys::page_fault_counts() else {
                fail(141, b"page_fault_counts before failed");
            };

            let smp0 = ep0.local();
            let mut sent = 0usize;
            while sent < total {
                let chunk = (total - sent).min(64);
                let n = smp0.send_batch_copy(ShardId::new(1), &tx_batch[..chunk]);
                if n == 0 {
                    core::hint::spin_loop();
                } else {
                    sent += n;
                }
            }

            let _ = b_done.wait();
            let Ok(after) = carbyne_sys::page_fault_counts() else {
                fail(142, b"page_fault_counts after failed");
            };

            if after.minor != before.minor || after.major != before.major {
                fail(
                    143,
                    b"steady-state SmpMesh multi-core burst incurred non-zero page faults!",
                );
            }

            let Ok(rx_sum) = h1.join() else {
                fail(144, b"zero-fault join failed");
            };

            if rx_sum == 0 {
                fail(145, b"zero-fault rx_sum == 0");
            }
        });
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        let mut quick_vm = false;
        let mut allow_enosys = false;
        let mut miri_weak_only = false;
        let mut miri_part: u8 = 0;

        for arg in args.args().skip(1) {
            if arg == b"--quick-vm" {
                quick_vm = true;
            } else if arg == b"--allow-enosys" {
                allow_enosys = true;
                quick_vm = true;
            } else if arg == b"--miri-weak-mem" {
                miri_weak_only = true;
            } else if arg == b"--miri-part=1" {
                miri_part = 1;
            } else if arg == b"--miri-part=2" {
                miri_part = 2;
            } else if arg == b"--miri-part=3" {
                miri_part = 3;
            }
        }

        let page_size = args.page_size();

        if miri_weak_only {
            verify_smp_weak_memory_and_foreign_leases(page_size, true, true);
            let _ = carbyne_sys::write_stdout_all(b"smp_linux_suite ok\n");
            return 0;
        }

        if miri_part == 0 || miri_part == 1 {
            verify_threads_and_scopes(page_size, quick_vm);
            #[cfg(not(miri))]
            if !allow_enosys {
                verify_guard_page_stack_overflow(page_size);
            }
        }

        if miri_part == 0 || miri_part == 2 {
            verify_futex_and_waitv(page_size);
            verify_topology_and_reuseport();
        }

        if miri_part == 0 {
            verify_smp_weak_memory_and_foreign_leases(page_size, quick_vm, false);
        } else if miri_part == 3 {
            // Under sharded Miri, `--miri-weak-mem` already exercises `verify_smp_weak_memory_and_foreign_leases`
            // across all 4 C++20 weak-memory seeds (`0..2` + `2..4`).
            verify_smp_future_deadlines(page_size);
        }

        #[cfg(not(miri))]
        {
            let clock = OsClock::from_args(args);
            let masks = [
                KernelCapMask::ALL,
                KernelCapMask::TIER2_MODERN_LTS,
                KernelCapMask::TIER3_BASELINE,
            ];

            for mask in masks {
                if !verify_sharded_runtime_tier(&args, clock, mask, allow_enosys, quick_vm) {
                    break;
                }
            }

            if !allow_enosys && !quick_vm {
                verify_sharded_oneshot_and_idle_sleep(&args, clock);
                verify_measured_runtime_bytes(&args, clock);
                verify_zero_fault_single_process_smp_burst(page_size);
            }
        }

        #[cfg(miri)]
        let _ = allow_enosys;

        let _ = carbyne_sys::write_stdout_all(b"smp_linux_suite ok\n");
        0
    }
}

#[cfg(target_os = "linux")]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    linux_only::run(args)
}

#[cfg(not(target_os = "linux"))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"smp_linux_suite skipped (linux-only)\n");
    0
}

carbyne_sys::entry!(main);
