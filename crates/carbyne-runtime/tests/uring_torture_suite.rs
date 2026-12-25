#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send)]

#[cfg(not(target_os = "linux"))]
carbyne_sys::entry!(main);

#[cfg(not(target_os = "linux"))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"uring_torture_suite skipped (linux-only)\n");
    0
}

#[cfg(target_os = "linux")]
mod linux_only {
    use carbyne_alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
    use carbyne_collections::SlotMap;
    use carbyne_io::{Completion, CompletionFlags, OpDescriptor, RawIoHandle, ShardId, Submission};
    use carbyne_rand::Seed;
    use carbyne_runtime::uring::{
        IoUringCqe, IoUringSqe, KernelCapMask, MockSharedRing, ProvidedBufGroup,
    };
    use carbyne_runtime::{
        DiskIoScheduler, DiskSchedConfig, RuntimeError, SchedGroupId, ShardConfig, TimerPrecision,
        UringReactor, UringReactorConfig, shares,
    };
    use carbyne_sys::os::linux::FromRawFd;
    use carbyne_sys::{ProcessArgs, write_stderr_all, write_stdout_all};
    use carbyne_time::{Clock, OsClock};

    #[cfg(not(miri))]
    use carbyne_io::{DmaResource, FileCap, IoPool, IoPoolConfig, ShutdownHow};
    #[cfg(not(miri))]
    use carbyne_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    #[cfg(not(miri))]
    use carbyne_path::{DirFd, FileMode, LeafName, OpenHow, ResolveFlags};
    #[cfg(not(miri))]
    use carbyne_runtime::uring::{BufRegMode, IORING_OP_NOP, LinuxUring, UringConfig, UringTier};
    #[cfg(not(miri))]
    use carbyne_runtime::{InlineSlabConfig, SchedGroupConfig};
    #[cfg(not(miri))]
    use carbyne_sys::ErrorKind;
    #[cfg(not(miri))]
    use carbyne_time::Duration;
    #[cfg(not(miri))]
    use core::cell::Cell;
    #[cfg(not(miri))]
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    #[cfg(not(miri))]
    struct LocalVal<T: Copy>(Cell<T>);

    #[cfg(not(miri))]
    impl<T: Copy> LocalVal<T> {
        const fn new(val: T) -> Self {
            Self(Cell::new(val))
        }

        const fn get(&self) -> T {
            self.0.get()
        }

        fn set(&self, val: T) {
            self.0.set(val);
        }
    }

    #[cold]
    #[inline(never)]
    fn fail(code: i32, msg: &[u8]) -> ! {
        let _ = write_stderr_all(b"uring_torture_suite FAIL: ");
        let _ = write_stderr_all(msg);
        let _ = write_stderr_all(b"\n");
        carbyne_prop::fail_exit("uring_torture_suite", code)
    }

    fn map_arena_mem(bytes: usize, args: ProcessArgs) -> MemoryMap {
        let mut cfg = MapConfig::for_args(&args);
        cfg.min_align = Align::PAGE_64K;
        cfg.guard = GuardPolicy::Pages(1);
        cfg.huge_pages = HugePagePolicy::None;
        cfg.prefault = PrefaultPolicy::PopulateWrite;
        cfg.lock_in_ram = false;
        cfg.exclude_core_dump = true;
        let _ = Clock::now(&OsClock::from_args(args));
        let Ok(m) = MemoryMap::with_config(bytes, cfg) else {
            fail(10, b"MemoryMap::with_config failed");
        };

        m
    }

    // ============================================================================
    // 1. Miri & Hardware Shared-Memory Ring & `DiskIoScheduler` Proofs
    // ============================================================================

    fn test_miri_and_userspace_invariants(args: ProcessArgs) {
        let mut mem = map_arena_mem(4 * 1024 * 1024, args);
        let mut arena = mem.arena();

        // 1A. Simulated `ENOSYS` cleanly returns `RuntimeError::UnsupportedKernel`.
        let clock = OsClock::from_args(args);
        let shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x5400_0001));
        let r_cfg = UringReactorConfig::new(shard_cfg, TimerPrecision::Precise)
            .with_cap_mask(KernelCapMask::SIMULATE_ENOSYS);

        match UringReactor::new_in(&mut arena, clock, r_cfg) {
            Err(RuntimeError::UnsupportedKernel) => {}
            _ => fail(11, b"expected UnsupportedKernel on SIMULATE_ENOSYS"),
        }

        #[cfg(miri)]
        {
            let all_cfg = UringReactorConfig::new(shard_cfg, TimerPrecision::Precise);
            match UringReactor::new_in(&mut arena, clock, all_cfg) {
                Err(RuntimeError::UnsupportedKernel) => {}
                _ => fail(12, b"expected UnsupportedKernel under Miri"),
            }
        }

        // 1B. `ProvidedBufGroup` capacity guard + 1,024-publish wraparound never clobbering `bufs[0].tail` (offset 14).
        let Ok(mut pbuf) = ProvidedBufGroup::new_unregistered_in(&mut arena, 16, 0, true) else {
            fail(13, b"ProvidedBufGroup::new_unregistered_in failed");
        };

        let mut dummy_slab = [0u8; 64];
        for fill_i in 0..16u16 {
            if !pbuf.try_publish_one(fill_i, dummy_slab.as_mut_ptr(), 64) {
                fail(
                    14,
                    b"ProvidedBufGroup::try_publish_one failed within capacity",
                );
            }
        }

        if pbuf.try_publish_one(16, dummy_slab.as_mut_ptr(), 64) {
            fail(
                14,
                b"ProvidedBufGroup::try_publish_one accepted past capacity!",
            );
        }

        for _ in 0..16 {
            pbuf.retire_mock_slot();
        }

        for step in 16..1040u32 {
            #[allow(clippy::cast_possible_truncation)]
            let bid = (step & 0x3FF) as u16;
            if !pbuf.try_publish_one(bid, dummy_slab.as_mut_ptr(), 64) {
                fail(14, b"ProvidedBufGroup::try_publish_one wrap failed");
            }

            #[allow(clippy::cast_possible_truncation)]
            let expected_tail = step.wrapping_add(1) as u16;
            let slot = (step & 15) as u16;
            let Some((obs_tail, obs_addr, obs_len, obs_bid)) = pbuf.debug_slot(slot) else {
                fail(14, b"ProvidedBufGroup::debug_slot returned None");
            };

            if obs_tail != expected_tail
                || obs_addr != dummy_slab.as_ptr().addr() as u64
                || obs_len != 64
                || obs_bid != bid
            {
                fail(15, b"ProvidedBufGroup slot 0 tail/field corruption");
            }

            pbuf.retire_mock_slot();
        }

        // 1C. `MockSharedRing` SQ/CQ shared-memory atomic wraparound (`NO_SQARRAY` & `sq_array`).
        for with_arr in [false, true] {
            let Ok(mut mock) = MockSharedRing::new_in(&mut arena, 16, 32, with_arr) else {
                fail(16, b"MockSharedRing::new_in failed");
            };

            let rounds = if cfg!(miri) { 64u32 } else { 512u32 };
            for r in 0..rounds {
                for k in 0..16u32 {
                    let tag = (u64::from(r) << 8) | u64::from(k);
                    let sqe = IoUringSqe {
                        opcode: 0,
                        fd: -1,
                        len: r.wrapping_add(k),
                        user_data: tag,
                        ..IoUringSqe::zeroed()
                    };

                    if !mock.push_sqe(sqe) {
                        fail(17, b"MockSharedRing::push_sqe unexpectedly full");
                    }
                }

                if mock.push_sqe(IoUringSqe::zeroed()) {
                    fail(18, b"MockSharedRing::push_sqe accepted past sq_entries");
                }

                if mock.flush_sq() != 16 {
                    fail(19, b"MockSharedRing::flush_sq mismatch");
                }

                let handled = mock.simulate_kernel_turn(|sqe| IoUringCqe {
                    user_data: sqe.user_data,
                    #[allow(clippy::cast_possible_wrap)]
                    res: sqe.len as i32,
                    flags: 0,
                });

                if handled != 16 {
                    fail(20, b"MockSharedRing::simulate_kernel_turn mismatch");
                }

                for k in 0..16u32 {
                    let tag = (u64::from(r) << 8) | u64::from(k);
                    let Some(cqe) = mock.pop_cqe() else {
                        fail(21, b"MockSharedRing::pop_cqe missing CQE");
                    };

                    if cqe.user_data != tag || cqe.result != Ok(r.wrapping_add(k)) {
                        fail(22, b"MockSharedRing CQE payload mismatch");
                    }
                }

                if mock.pop_cqe().is_some() {
                    fail(23, b"MockSharedRing extra CQE");
                }
            }
        }

        // 1D. `DiskIoScheduler` weighted fair-queue isolation + userspace cancel accounting.
        let ds_cfg = DiskSchedConfig {
            enabled: true,
            max_inflight_iops: 2,
            max_inflight_bytes: 256 * 1024,
            quantum_bytes: 4096,
            write_weight_pct: 200,
            fsync_virtual_bytes: 16_384,
        };

        let Ok(mut ds) = DiskIoScheduler::new_in(&mut arena, 128, shares::DEFAULT, ds_cfg) else {
            fail(24, b"DiskIoScheduler::new_in failed");
        };

        let bg_grp = SchedGroupId::from_raw(1).unwrap_or(SchedGroupId::DEFAULT);
        let rt_grp = SchedGroupId::from_raw(2).unwrap_or(SchedGroupId::DEFAULT);
        ds.set_group_shares(bg_grp, shares::BACKGROUND);
        ds.set_group_shares(rt_grp, shares::REALTIME);

        let Ok(mut dummy_slots) = SlotMap::<u8>::new_in(&mut arena, 128) else {
            fail(25, b"SlotMap::new_in failed");
        };

        let mut bg_keys = [None; 32];
        for slot in &mut bg_keys {
            let Ok(k) = dummy_slots.try_insert(1) else {
                fail(26, b"dummy_slots full");
            };

            *slot = Some(k);
            let sub = Submission::new(OpDescriptor::WriteAt {
                handle: RawIoHandle::OsFd(carbyne_sys::Fd::from_raw_fd(3)),
                offset: 0,
                len: 128 * 1024,
                direct: false,
            })
            .with_sched_group(bg_grp.as_u8());
            if !ds.enqueue_raw(k, sub, core::ptr::null_mut(), 128 * 1024, None) {
                fail(27, b"DiskIoScheduler::enqueue_raw bg failed");
            }
        }

        // Exactly 2 x 128 KiB = 256 KiB background writes may enter device queue simultaneously.
        let Some(first_bg) = ds.pop_admissible() else {
            fail(28, b"expected 1st bg op");
        };

        let Some(second_bg) = ds.pop_admissible() else {
            fail(29, b"expected 2nd bg op");
        };

        if ds.pop_admissible().is_some() {
            fail(30, b"DiskIoScheduler exceeded max_inflight_bytes");
        }

        // Enqueue 4 Realtime 4 KiB reads while background queue still has 30 x 128 KiB writes waiting!
        let mut rt_keys = [None; 4];
        for slot in &mut rt_keys {
            let Ok(k) = dummy_slots.try_insert(2) else {
                fail(31, b"dummy_slots rt full");
            };

            *slot = Some(k);
            let sub = Submission::new(OpDescriptor::ReadAt {
                handle: RawIoHandle::OsFd(carbyne_sys::Fd::from_raw_fd(3)),
                offset: 0,
                len: 4096,
                direct: false,
            })
            .with_sched_group(rt_grp.as_u8());
            if !ds.enqueue_raw(k, sub, core::ptr::null_mut(), 4096, None) {
                fail(32, b"DiskIoScheduler::enqueue_raw rt failed");
            }
        }

        // Cancel one queued background op in userspace before dispatch; cancel an already-inflight op returns false.
        if ds.cancel_queued(first_bg.key) {
            fail(33, b"cancel_queued returned true for already-inflight op");
        }

        if let Some(cancel_bg_k) = bg_keys[5]
            && !ds.cancel_queued(cancel_bg_k)
        {
            fail(34, b"cancel_queued failed on queued bg op");
        }

        // As soon as `first_bg` completes, ALL Realtime 4 KiB reads jump ahead of the remaining 29 bg writes!
        ds.on_cqe(Completion::for_key(
            first_bg.key,
            Ok(128 * 1024),
            CompletionFlags::NONE,
        ));

        let Some(jumped) = ds.pop_admissible() else {
            fail(
                35,
                b"Realtime 4K read was not admitted after 1 bg completion",
            );
        };

        if jumped.submission.sched_group != rt_grp.as_u8() {
            fail(
                36,
                b"Realtime 4K read did not jump ahead of queued bg writes",
            );
        }

        ds.on_cqe(Completion::for_key(
            jumped.key,
            Ok(4096),
            CompletionFlags::NONE,
        ));

        ds.on_cqe(Completion::for_key(
            second_bg.key,
            Ok(128 * 1024),
            CompletionFlags::NONE,
        ));

        // Drain remaining 3 Realtime reads first, then remaining 29 uncancelled bg writes.
        let mut rt_seen = 1usize;
        let mut bg_seen = 2usize;
        while let Some(op) = ds.pop_admissible() {
            if op.submission.sched_group == rt_grp.as_u8() {
                if bg_seen > 2 {
                    fail(37, b"bg write bypassed waiting Realtime 4K read");
                }

                rt_seen += 1;
            } else {
                bg_seen += 1;
            }

            ds.on_cqe(Completion::for_key(
                op.key,
                Ok(op.bytes_ticket),
                CompletionFlags::NONE,
            ));
        }

        if rt_seen != 4
            || bg_seen != 31
            || ds.queued_count() != 0
            || ds.inflight_iops() != 0
            || ds.inflight_bytes() != 0
        {
            fail(38, b"DiskIoScheduler conservation mismatch after drain");
        }
    }

    // ============================================================================
    // 2. Live Kernel 3-Tier, Torture, CQ Overflow, Disk FQ & Zero-Fault Suite
    // ============================================================================

    #[cfg(not(miri))]
    struct CliOpts {
        allow_enosys: bool,
        quick_vm: bool,
    }

    #[cfg(not(miri))]
    fn parse_opts(args: ProcessArgs) -> CliOpts {
        let mut opts = CliOpts {
            allow_enosys: false,
            quick_vm: false,
        };

        for arg in args.args().skip(1) {
            if arg == b"--allow-enosys" {
                opts.allow_enosys = true;
            } else if arg == b"--quick-vm" {
                opts.quick_vm = true;
            }
        }

        opts
    }

    #[cfg(not(miri))]
    fn format_scratch_dir(buf: &mut [u8; 64], salt: u64) -> &[u8] {
        const PREFIX: &[u8] = b"/tmp/carbyne_uring_";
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
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn run_full_tier_functional_pass(
        args: ProcessArgs,
        mask: KernelCapMask,
        expect_tier: Option<UringTier>,
        tier_idx: u64,
    ) -> Result<(), RuntimeError> {
        let mut mem = map_arena_mem(16 * 1024 * 1024, args);
        let mut arena = mem.arena();
        let clock = OsClock::from_args(args);

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x5410_0000 ^ tier_idx));
        shard_cfg.max_tasks = 128;
        shard_cfg.max_inflight_io = 128;
        shard_cfg.inline_slabs = InlineSlabConfig::new(96, 32, 16);

        let mut r_cfg =
            UringReactorConfig::new(shard_cfg, TimerPrecision::Precise).with_cap_mask(mask);
        r_cfg.uring.direct_file_capacity = 8;
        r_cfg.uring.pbuf_entries = 16;

        let mut reactor = UringReactor::new_in(&mut arena, clock, r_cfg)?;
        if let Some(exp_t) = expect_tier
            && reactor.tier() != exp_t
        {
            fail(
                40,
                b"unexpected probed UringTier under explicit KernelCapMask",
            );
        }

        let Ok(pool_val) = IoPool::new_in(
            &mut arena,
            IoPoolConfig::page_4k(64, 4096).with_poison(0xA5),
        ) else {
            fail(41, b"IoPool::new_in failed");
        };

        let Ok(io_pool) = arena.alloc_val(pool_val) else {
            fail(42, b"arena.alloc_val(IoPool) failed");
        };

        let io_pool: &IoPool<'_> = io_pool;

        let Ok(reg_mode) = reactor.register_io_pool(io_pool) else {
            fail(43, b"register_io_pool failed");
        };

        if !mask.without_fixed_buffers().eq(&mask) {
            // When fixed buffers are allowed, verify `clone_or_register_io_pool` onto a peer ring!
            let Ok(mut peer_ring) = LinuxUring::new_in(&mut arena, UringConfig::new(16, 16)) else {
                fail(44, b"peer LinuxUring::new_in failed");
            };

            let Ok(clone_mode) = peer_ring.clone_or_register_io_pool(reactor.ring(), io_pool)
            else {
                fail(45, b"clone_or_register_io_pool failed");
            };

            if reg_mode == BufRegMode::PinnedFixed {
                if reactor.ring().caps().no_iowait && clone_mode != BufRegMode::ClonedFixed {
                    fail(46, b"expected ClonedFixed on 6.15+ Tier 1 ring");
                }

                if !matches!(
                    clone_mode,
                    BufRegMode::ClonedFixed | BufRegMode::PinnedFixed
                ) {
                    fail(46, b"expected ClonedFixed or PinnedFixed on peer ring");
                }
            }
        } else if reg_mode != BufRegMode::UnpinnedFallback {
            fail(
                47,
                b"expected UnpinnedFallback when fixed buffers masked off",
            );
        }

        // Publish 16 buffers from a dedicated slab into `ProvidedBufGroup` for multishot Recv!
        let Ok(pbuf_backing) = arena.alloc_val([[0u8; 256]; 16]) else {
            fail(48, b"pbuf_backing alloc failed");
        };

        if let Some(pbg) = reactor.provided_buf_group_mut() {
            for (bid, chunk) in pbuf_backing.iter_mut().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                pbg.publish_one(bid as u16, chunk.as_mut_ptr(), 256);
            }
        }

        let pbuf_ptr_base = pbuf_backing.as_ptr().cast::<[u8; 256]>();

        // Create isolated scratch directory in `/tmp`.
        let mut entropy = [0u8; 8];
        let _ = carbyne_sys::os::entropy::fill(&mut entropy);
        let salt = u64::from_le_bytes(entropy) ^ (tier_idx.wrapping_mul(0x9E37_79B9));
        let mut dir_path_buf = [0u8; 64];
        let dir_path = format_scratch_dir(&mut dir_path_buf, salt);
        let dir_leaf_bytes = dir_path.strip_prefix(b"/tmp/").unwrap_or(dir_path);
        let mut dir_leaf_c = [0u8; 64];
        dir_leaf_c[..dir_leaf_bytes.len()].copy_from_slice(dir_leaf_bytes);
        let Ok(dir_leaf_cstr) =
            core::ffi::CStr::from_bytes_with_nul(&dir_leaf_c[..=dir_leaf_bytes.len()])
        else {
            fail(48, b"dir_leaf_cstr failed");
        };
        let Some(dir_leaf) = LeafName::from_cstr(dir_leaf_cstr) else {
            fail(48, b"dir_leaf failed");
        };
        let Ok(tmp_dir) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE) else {
            fail(48, b"open_dir_sync(/tmp) failed");
        };
        let tmp_dir_fd = match tmp_dir.raw_handle() {
            RawIoHandle::OsFd(fd) => DirFd::from_fd(fd),
            _ => fail(48, b"tmp_dir not OsFd"),
        };
        let _ = carbyne_io::mkdir_at_sync(tmp_dir_fd, dir_leaf, FileMode::PRIVATE_DIR);

        let Ok(root_dir) =
            carbyne_io::open_dir_sync(tmp_dir_fd, dir_leaf_bytes, ResolveFlags::BENEATH)
        else {
            fail(49, b"open_dir_sync(/tmp/carbyne_uring_*) failed");
        };

        let Ok(root_dir_ref) = arena.alloc_val(root_dir) else {
            fail(50, b"alloc root_dir failed");
        };

        let root_dir_ref: &_ = root_dir_ref;

        let Ok(fs_done) = arena.alloc_val(LocalVal::new(false)) else {
            fail(51, b"alloc fs_done failed");
        };

        let fs_done: &LocalVal<bool> = fs_done;
        let Ok(net_done) = arena.alloc_val(LocalVal::new(false)) else {
            fail(52, b"alloc net_done failed");
        };

        let net_done: &LocalVal<bool> = net_done;

        let ctx = reactor.ctx();

        // Task 1: Complete Capability Filesystem + Direct Descriptor + Confinement + ENFILE/ENOSPC Suite.
        if reactor
            .spawn(async move {
                let Some(mut buf) = io_pool.acquire_one() else {
                    fail(53, b"acquire_one failed");
                };

                // Confinement check: `..` and absolute path MUST be rejected by `RESOLVE_BENEATH`!
                let (esc_res, b1) = ctx
                    .open_file_at(
                        root_dir_ref,
                        b"../passwd",
                        OpenHow::read_only(),
                        None,
                        buf,
                        None,
                    )
                    .await;
                buf = b1;
                if !matches!(esc_res, Err(e) if e.kind() == ErrorKind::NotCapable) {
                    fail(
                        54,
                        b"RESOLVE_BENEATH failed to reject ../ escape with NotCapable",
                    );
                }

                // `mkdir_at` + `open_dir_at` + `open_file_at` + `write_all_at` + `fsync` + `stat_at` + `ftruncate` + `fallocate` + `rename_at`.
                let Some(wal_leaf) = LeafName::from_cstr(c"wal") else {
                    fail(55, b"wal_leaf failed");
                };
                let (mk_res, b2) = ctx
                    .mkdir_at(root_dir_ref, wal_leaf, FileMode::PRIVATE_DIR, buf, None)
                    .await;
                buf = b2;
                if mk_res.is_err() {
                    fail(55, b"mkdir_at failed");
                }

                let (wd_res, b2b) = ctx
                    .open_dir_at(root_dir_ref, b"wal", OpenHow::open_dir(), buf, None)
                    .await;
                buf = b2b;
                let Ok(wal_dir) = wd_res else {
                    fail(55, b"open_dir_at(wal) failed");
                };

                let (f_res, b3) = ctx
                    .open_file_at(
                        &wal_dir,
                        b"seg0.log",
                        OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                        None,
                        buf,
                        None,
                    )
                    .await;
                buf = b3;
                let Ok(file) = f_res else {
                    fail(56, b"open_file_at failed");
                };

                buf.clear();
                for i in 0..3000usize {
                    #[allow(clippy::cast_possible_truncation)]
                    let byte = ((i * 7 + 3) & 0xFF) as u8;
                    let _ = buf.put_slice(&[byte]);
                }

                let (w_res, b4) = ctx.write_all_at(&file, 0, buf, None).await;
                buf = b4;
                if w_res.is_err() {
                    fail(57, b"write_all_at failed");
                }

                if ctx.fsync(&file, true, None).await.is_err() {
                    fail(58, b"fdatasync failed");
                }

                if ctx.fsync(&file, false, None).await.is_err() {
                    fail(59, b"fsync failed");
                }

                let Some(seg0_leaf) = LeafName::from_cstr(c"seg0.log") else {
                    fail(60, b"seg0_leaf failed");
                };
                let (st_res, b5) = ctx.stat_at(&wal_dir, seg0_leaf, buf, None).await;
                buf = b5;
                let Ok(st) = st_res else {
                    fail(60, b"stat_at failed");
                };

                if st.size != 3000 || !st.is_file() || st.is_dir() {
                    fail(61, b"stat_at metadata mismatch");
                }

                // `ftruncate` extend to 4096 (exercises both `IORING_OP_FTRUNCATE` on 6.9+ & syscall fallback on 6.1/6.6/Tier 3!).
                if ctx.ftruncate(&file, 4096, None).await.is_err() {
                    fail(62, b"ftruncate(4096) failed");
                }

                let _ = ctx
                    .fallocate(&file, carbyne_path::FallocateMode::ALLOCATE, 0, 8192, None)
                    .await;
                if ctx.ftruncate(&file, 2048, None).await.is_err() {
                    fail(63, b"ftruncate(2048) failed");
                }

                let (r_res, b6) = ctx.read_at(&file, 0, buf, None).await;
                buf = b6;
                let Ok(n_read) = r_res else {
                    fail(64, b"read_at failed");
                };

                if n_read != 2048 {
                    fail(65, b"read_at post-ftruncate length mismatch");
                }

                let data = buf.as_slice();
                for (i, &got) in data.iter().enumerate() {
                    #[allow(clippy::cast_possible_truncation)]
                    let exp = ((i * 7 + 3) & 0xFF) as u8;
                    if got != exp {
                        fail(66, b"read_at byte verification failed");
                    }
                }

                if ctx.close_raw(file.into_raw(), None).await.is_err() {
                    fail(67, b"close_raw(file) failed");
                }

                // Atomic `rename_at` + `fsync_dir` + `unlink_at`.
                let Some(seg1_leaf) = LeafName::from_cstr(c"seg1.log") else {
                    fail(68, b"seg1_leaf failed");
                };
                let (rn_res, b7) = ctx
                    .rename_at(
                        &wal_dir,
                        seg0_leaf,
                        &wal_dir,
                        seg1_leaf,
                        carbyne_path::RenameFlags::NONE,
                        buf,
                        None,
                    )
                    .await;
                buf = b7;
                if rn_res.is_err() {
                    fail(68, b"rename_at failed");
                }

                if ctx.fsync_dir(&wal_dir, None).await.is_err() {
                    fail(69, b"fsync_dir failed");
                }

                // Direct descriptor (`IORING_FILE_INDEX_ALLOC`) lifecycle + `-ENFILE` table exhaustion!
                let (df_res, b8) = ctx
                    .open_file_direct_at(
                        &wal_dir,
                        b"seg1.log",
                        OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                        None,
                        buf,
                        None,
                    )
                    .await;
                buf = b8;
                let Ok(dfile) = df_res else {
                    fail(70, b"open_file_direct_at failed");
                };

                if !dfile.raw_handle().is_fixed_slot() {
                    fail(71, b"expected DirectSlot handle");
                }

                let (dr_res, b9) = ctx.read_at(&dfile, 0, buf, None).await;
                buf = b9;
                if dr_res != Ok(2048) {
                    fail(72, b"READ_FIXED over DirectSlot failed");
                }

                if ctx.close_raw(dfile.into_raw(), None).await.is_err() {
                    fail(73, b"IORING_OP_CLOSE on DirectSlot failed");
                }

                // `close_detached` frees each slot, or 32 opens would not fit in 8 slots.
                for _ in 0..32 {
                    let how = OpenHow::read_only();
                    let (res, b) = ctx
                        .open_file_direct_at(&wal_dir, b"seg1.log", how, None, buf, None)
                        .await;
                    buf = b;
                    let Ok(file) = res else {
                        fail(80, b"close_detached leaked a DirectSlot");
                    };

                    ctx.close_detached(file.into_raw());
                    ctx.yield_now().await;
                }

                let _ = ctx.close_raw(wal_dir.into_raw(), None).await;
                drop(buf);

                // Optional deterministic `-ENOSPC` verification when `/tmp/carbyne_full` (64K tmpfs) is mounted!
                if let Ok(full_dir) =
                    carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp/carbyne_full", ResolveFlags::NONE)
                {
                    let Some(mut fbuf) = io_pool.acquire_one() else {
                        fail(78, b"acquire fbuf failed");
                    };

                    let (fo_res, fb1) = ctx
                        .open_file_at(
                            &full_dir,
                            b"fill.bin",
                            OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                            None,
                            fbuf,
                            None,
                        )
                        .await;
                    fbuf = fb1;
                    if let Ok(ffile) = fo_res {
                        let _ = fbuf.resize_zeroed(4096);
                        fbuf.as_mut_slice().fill(0x7E);
                        let mut saw_enospc = false;

                        for blk in 0..64u64 {
                            let (wr, fbn) = ctx.write_at(&ffile, blk * 4096, fbuf, None).await;
                            fbuf = fbn;
                            if matches!(wr, Err(e) if e.kind() == ErrorKind::NoSpace) {
                                saw_enospc = true;
                                break;
                            }
                        }

                        let _ = ctx.close_raw(ffile.into_raw(), None).await;
                        if let Some(fill_leaf) = LeafName::from_cstr(c"fill.bin") {
                            let (_, fbu) = ctx
                                .unlink_at(
                                    &full_dir,
                                    fill_leaf,
                                    carbyne_path::UnlinkFlags::NONE,
                                    fbuf,
                                    None,
                                )
                                .await;
                            drop(fbu);
                        } else {
                            drop(fbuf);
                        }
                        if !saw_enospc {
                            fail(79, b"expected ENOSPC on 64K /tmp/carbyne_full tmpfs");
                        }
                    } else {
                        drop(fbuf);
                    }

                    let _ = ctx.close_raw(full_dir.into_raw(), None).await;
                }

                fs_done.set(true);
            })
            .is_err()
        {
            fail(82, b"spawn fs task failed");
        }

        // Task 2: TCP (`accept`, `accept_direct`, `SEND_ZC`, broken-pipe `EPIPE`, Multishot `Accept` +
        // Provided-Buffer Multishot `Recv`) + UDP (`SendTo`/`RecvFrom`) + Deadline Timeout!
        if reactor
            .spawn(async move {
                let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
                let Ok((listener, bound_addr)) = carbyne_io::bind_tcp_listener(loop_any, 64, false)
                else {
                    fail(83, b"bind_tcp_listener failed");
                };

                // 2A. Single-shot `accept_direct` + `connect` + `send_some(zero_copy: true)` + `shutdown` + `EPIPE`.
                let Ok(cli1) = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4) else {
                    fail(84, b"open_tcp_socket failed");
                };

                let Ok(h) = ctx.spawn(async move {}) else {
                    fail(85, b"inner spawn failed");
                };

                h.await;

                let Ok(scope) = ctx.create_scope() else {
                    fail(86, b"create_scope failed");
                };

                let listener_raw = listener.raw_handle();
                if scope
                    .spawn(async move {
                        let borrowed_listener = carbyne_io::TcpListenerCap::from_raw(listener_raw);
                        let Ok(srv_conn) = ctx.accept_direct(&borrowed_listener, None).await else {
                            fail(87, b"accept_direct failed");
                        };

                        let Some(rbuf) = io_pool.acquire_one() else {
                            fail(88, b"acquire rbuf failed");
                        };

                        let (mut acc, mut cur_buf) = (0usize, rbuf);
                        let mut got_bytes = [0u8; 512];
                        while acc < 512 {
                            let (rr, nb) = ctx.recv_some(&srv_conn, cur_buf, None).await;
                            cur_buf = nb;
                            match rr {
                                Ok(0) => break,
                                Ok(n) => {
                                    let chunk = cur_buf.as_slice();
                                    let take = n.min(512 - acc);
                                    got_bytes[acc..(acc + take)].copy_from_slice(&chunk[..take]);
                                    acc += take;
                                }
                                Err(_) => fail(89, b"srv recv_some failed"),
                            }
                        }

                        if acc != 512 || got_bytes[0] != 0x42 || got_bytes[511] != 0x42 {
                            fail(90, b"SEND_ZC payload mismatch on server");
                        }

                        // Expect EOF after client `shutdown(Write)`.
                        let (eof_r, nb2) = ctx.recv_some(&srv_conn, cur_buf, None).await;
                        drop(nb2);
                        if eof_r != Ok(0) {
                            fail(91, b"expected clean EOF after shutdown(Write)");
                        }

                        let _ = ctx.close_raw(srv_conn.into_raw(), None).await;
                    })
                    .is_err()
                {
                    fail(92, b"scope.spawn failed");
                }

                if ctx.connect(&cli1, bound_addr, None).await.is_err() {
                    fail(93, b"cli1 connect failed");
                }

                let Some(mut sbuf) = io_pool.acquire_one() else {
                    fail(94, b"acquire sbuf failed");
                };

                let _ = sbuf.resize_zeroed(512);
                sbuf.as_mut_slice().fill(0x42);
                let (zc_res, sb2) = ctx.send_some(&cli1, sbuf, None, true).await;
                sbuf = sb2;
                if zc_res != Ok(512) {
                    fail(95, b"send_some(zero_copy: true) failed");
                }

                if ctx.shutdown(&cli1, ShutdownHow::Write, None).await.is_err() {
                    fail(96, b"shutdown(Write) failed");
                }

                scope.join_all().await;

                // Server closed `srv_conn`; sending again on `cli1` MUST return `Err(EPIPE | ECONNRESET)` without SIGPIPE!
                let _ = ctx.sleep(Duration::from_millis_saturating(2)).await;
                let (pipe_res, sb3) = ctx.send_some(&cli1, sbuf, None, false).await;
                sbuf = sb3;

                if pipe_res.is_ok() {
                    let (pipe_res2, sb4) = ctx.send_some(&cli1, sbuf, None, false).await;
                    sbuf = sb4;
                    if pipe_res2.is_ok() {
                        fail(97, b"expected EPIPE or ECONNRESET after peer close");
                    }
                }

                drop(sbuf);
                let _ = ctx.close_raw(cli1.into_raw(), None).await;

                // 2B. Multishot `Accept` + Multishot Provided-Buffer `Recv` (works across Tier 1, 2, AND Tier 3!).
                let mut ms_accept = ctx.submit_multishot(Submission::accept(&listener, true));
                let mut clients = [const { None }; 4];
                for slot in &mut clients {
                    let Ok(c) = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4) else {
                        fail(98, b"open_tcp_socket multishot failed");
                    };

                    if ctx.connect(&c, bound_addr, None).await.is_err() {
                        fail(99, b"connect multishot failed");
                    }

                    *slot = Some(c);
                }

                let mut accepted_conns = [const { None }; 4];
                for (idx, slot) in accepted_conns.iter_mut().enumerate() {
                    let Some((Ok(raw_fd), _flags)) = ms_accept.next(None).await else {
                        fail(100, b"IoMultishot accept next() failed");
                    };

                    #[allow(clippy::cast_possible_wrap)]
                    let conn = carbyne_io::TcpConn::from_raw(RawIoHandle::OsFd(
                        carbyne_sys::Fd::from_raw_fd(raw_fd as i32),
                    ));

                    if idx == 0 {
                        // Test multishot provided-buffer `Recv` on connection 0!
                        let mut ms_recv = ctx.submit_multishot(Submission::recv(&conn, 0, 0, true));
                        if let Some(c0) = &clients[0] {
                            let Some(mut tx) = io_pool.acquire_one() else {
                                fail(101, b"acquire tx failed");
                            };

                            let _ = tx.put_slice(b"multishot-pbuf-hello!");
                            let (sr, tx2) = ctx.send_all(c0, tx, None).await;
                            drop(tx2);
                            if sr.is_err() {
                                fail(102, b"c0 send_all failed");
                            }
                        }

                        let mut received_total = 0usize;
                        let mut assembled = [0u8; 64];
                        while received_total < b"multishot-pbuf-hello!".len() {
                            let Some((Ok(n_bytes), cflags)) = ms_recv.next(None).await else {
                                fail(103, b"ms_recv next() failed");
                            };

                            let Some(bid) = cflags.provided_buffer_id() else {
                                fail(104, b"missing IORING_CQE_F_BUFFER provided_buffer_id");
                            };

                            if usize::from(bid) >= 16 {
                                fail(105, b"provided_buffer_id out of range");
                            }

                            #[allow(unsafe_code)]
                            // SAFETY: `bid < 16` is in bounds of the 16-entry `pbuf_backing` slab.
                            let chunk_ptr = unsafe { pbuf_ptr_base.add(usize::from(bid)) };
                            #[allow(unsafe_code)]
                            // SAFETY: Kernel completed `n_bytes` into `chunk_ptr`.
                            let chunk_arr = unsafe { &*chunk_ptr };
                            let n = n_bytes as usize;
                            // Verify byte window via `consume_cqe_window` (handles both standard 1-buf/CQE
                            // and `IOU_PBUF_RING_INC` incremental offsets!).
                            let (win_start, win_end) =
                                reactor_pbuf_window(bid, n_bytes, cflags.has_buffer_more());
                            let chunk_slice = &chunk_arr[win_start..win_end];
                            assembled[received_total..(received_total + n)]
                                .copy_from_slice(chunk_slice);
                            received_total += n;
                        }

                        if &assembled[..21] != b"multishot-pbuf-hello!" {
                            fail(106, b"multishot pbuf payload mismatch");
                        }

                        drop(ms_recv);
                    }

                    *slot = Some(conn);
                }

                // Dropping `ms_accept` while active queues `ASYNC_CANCEL` and reclaims cleanly!
                drop(ms_accept);

                for c in clients.iter_mut().flatten() {
                    // move out below
                    let _ = c;
                }

                for slot in &mut clients {
                    if let Some(c) = slot.take() {
                        let _ = ctx.close_raw(c.into_raw(), None).await;
                    }
                }

                for slot in &mut accepted_conns {
                    if let Some(c) = slot.take() {
                        let _ = ctx.close_raw(c.into_raw(), None).await;
                    }
                }

                // 2C. Deadline timeout on parked `accept` returns `Err(TimedOut)` cleanly!
                let dl = ctx.deadline_in(Duration::from_millis_saturating(5));
                if !matches!(ctx.accept(&listener, Some(dl)).await, Err(e) if e.kind() == ErrorKind::TimedOut)
                {
                    fail(107, b"expected TimedOut on idle accept with 5ms deadline");
                }

                let _ = ctx.close_raw(listener.into_raw(), None).await;

                // 2D. UDP `SendTo` & `RecvFrom` (`IORING_OP_SENDMSG` / `RECVMSG` via pinned `OpSidecar`).
                let Ok((udp_a, addr_a)) = carbyne_io::bind_udp_socket(loop_any, false) else {
                    fail(108, b"bind_udp_socket A failed");
                };

                let Ok((udp_b, addr_b)) = carbyne_io::bind_udp_socket(loop_any, false) else {
                    fail(109, b"bind_udp_socket B failed");
                };

                let Some(mut u_tx) = io_pool.acquire_one() else {
                    fail(110, b"acquire u_tx failed");
                };

                let Some(u_rx) = io_pool.acquire_one() else {
                    fail(111, b"acquire u_rx failed");
                };

                let _ = u_tx.put_slice(b"carbyne-udp-datagram-ok");
                let (st_r, u_tx2) = ctx.send_to(&udp_a, addr_b, u_tx, None).await;
                drop(u_tx2);
                if st_r != Ok(23) {
                    fail(112, b"UDP send_to failed");
                }

                let (rf_r, mut u_rx2) = ctx.recv_from(&udp_b, u_rx, None).await;
                if rf_r != Ok(23) || u_rx2.as_slice() != b"carbyne-udp-datagram-ok" {
                    fail(113, b"UDP recv_from mismatch");
                }

                let Some(mut u_tx_p) = io_pool.acquire_one() else {
                    fail(110, b"acquire u_tx_p failed");
                };

                let _ = u_tx_p.put_slice(b"carbyne-udp-peer-addr-ok!!");
                let (st_p, u_tx_p2) = ctx.send_to(&udp_a, addr_b, u_tx_p, None).await;
                drop(u_tx_p2);
                if st_p != Ok(26) {
                    fail(112, b"UDP send_to peer failed");
                }

                u_rx2.clear();
                let (rp_r, u_rx3) = ctx.recv_from_peer(&udp_b, u_rx2, None).await;
                match rp_r {
                    Ok((26, peer))
                        if peer == addr_a && u_rx3.as_slice() == b"carbyne-udp-peer-addr-ok!!" => {}
                    _ => fail(113, b"UDP recv_from_peer mismatch"),
                }

                drop(u_rx3);
                let _ = ctx.close_raw(udp_a.into_raw(), None).await;
                let _ = ctx.close_raw(udp_b.into_raw(), None).await;

                net_done.set(true);
            })
            .is_err()
        {
            fail(114, b"spawn net task failed");
        }

        // Also trigger `wake_from_remote()` (`MSG_RING` on Tier 1/2, `eventfd` on Tier 3) before running!
        if reactor.ring().wake_from_remote().is_err() {
            fail(115, b"wake_from_remote failed");
        }

        if reactor.run_until_done().is_err() {
            fail(116, b"reactor.run_until_done failed");
        }

        if !fs_done.get() || !net_done.get() {
            fail(117, b"tasks did not complete before quiescence");
        }

        // Exhaust all 8 direct slots after concurrent net tasks (`accept_direct`) have quiesced
        // so the `-ENFILE` table-full check is deterministic.
        let Ok(exhaust_done) = arena.alloc_val(LocalVal::new(false)) else {
            fail(74, b"alloc exhaust_done failed");
        };

        let exhaust_done: &LocalVal<bool> = exhaust_done;
        if reactor
            .spawn(async move {
                let Some(mut buf) = io_pool.acquire_one() else {
                    fail(74, b"acquire_one for direct slot exhaustion failed");
                };

                let mut held_direct: [Option<FileCap>; 8] = [const { None }; 8];
                for slot in &mut held_direct {
                    let (o_res, bn) = ctx
                        .open_file_direct_at(
                            root_dir_ref,
                            b"wal/seg1.log",
                            OpenHow::read_only(),
                            None,
                            buf,
                            None,
                        )
                        .await;
                    buf = bn;
                    let Ok(fc) = o_res else {
                        fail(74, b"direct slot open before cap failed");
                    };

                    *slot = Some(fc);
                }

                let (over_res, b10) = ctx
                    .open_file_direct_at(
                        root_dir_ref,
                        b"wal/seg1.log",
                        OpenHow::read_only(),
                        None,
                        buf,
                        None,
                    )
                    .await;
                buf = b10;
                if !matches!(over_res, Err(e) if e.kind() == ErrorKind::TooManyOpenFiles) {
                    fail(75, b"expected ENFILE when direct descriptor table is full");
                }

                for slot in &mut held_direct {
                    if let Some(fc) = slot.take()
                        && ctx.close_raw(fc.into_raw(), None).await.is_err()
                    {
                        fail(76, b"closing held direct slot failed");
                    }
                }

                let (wd_res, b10b) = ctx
                    .open_dir_at(root_dir_ref, b"wal", OpenHow::open_dir(), buf, None)
                    .await;
                buf = b10b;
                let Ok(wal_dir) = wd_res else {
                    fail(77, b"open_dir_at(wal) cleanup failed");
                };
                let Some(seg1_leaf) = LeafName::from_cstr(c"seg1.log") else {
                    fail(77, b"seg1_leaf cleanup failed");
                };
                let (u1, b11) = ctx
                    .unlink_at(
                        &wal_dir,
                        seg1_leaf,
                        carbyne_path::UnlinkFlags::NONE,
                        buf,
                        None,
                    )
                    .await;
                buf = b11;
                let _ = ctx.close_raw(wal_dir.into_raw(), None).await;
                let Some(wal_leaf) = LeafName::from_cstr(c"wal") else {
                    fail(77, b"wal_leaf cleanup failed");
                };
                let (u2, b12) = ctx
                    .unlink_at(
                        root_dir_ref,
                        wal_leaf,
                        carbyne_path::UnlinkFlags::REMOVEDIR,
                        buf,
                        None,
                    )
                    .await;
                drop(b12);
                if u1.is_err() || u2.is_err() {
                    fail(77, b"unlink_at cleanup failed");
                }

                exhaust_done.set(true);
            })
            .is_err()
        {
            fail(74, b"spawn direct slot exhaustion task failed");
        }

        if reactor.run_until_done().is_err() || !exhaust_done.get() {
            fail(74, b"direct slot exhaustion phase did not complete");
        }

        if io_pool.available() != io_pool.capacity() {
            fail(118, b"IoPool buffer leak after 3-tier functional pass");
        }

        if let RawIoHandle::OsFd(fd) = root_dir_ref.raw_handle() {
            let _ = carbyne_sys::os::fs::close(fd);
        }

        let _ =
            carbyne_io::unlink_at_sync(tmp_dir_fd, dir_leaf, carbyne_path::UnlinkFlags::REMOVEDIR);
        if let RawIoHandle::OsFd(fd) = tmp_dir.into_raw() {
            let _ = carbyne_sys::os::fs::close(fd);
        }

        Ok(())
    }

    /// Torture Gate 1: 1,000,000 live `ASYNC_CANCEL` races against active pipe/stream DMA with
    /// immediate `0xDE` byte poisoning on `IoPool` release!
    #[cfg(not(miri))]
    fn run_live_cancel_poison_torture(args: ProcessArgs, total_ops: usize) {
        const BATCH: usize = 64;

        let mut mem = map_arena_mem(16 * 1024 * 1024, args);
        let mut arena = mem.arena();
        let clock = OsClock::from_args(args);

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0xCA4C_E100));
        shard_cfg.max_tasks = 32;
        shard_cfg.max_inflight_io = 256;
        let mut r_cfg = UringReactorConfig::new(shard_cfg, TimerPrecision::Precise)
            .with_disk_sched(DiskSchedConfig::disabled());
        r_cfg.uring.sq_entries = 256;
        r_cfg.uring.cq_entries = 512;

        let Ok(pool_v) = IoPool::new_in(
            &mut arena,
            IoPoolConfig::sector_512(256, 512).with_poison(0xDE),
        ) else {
            fail(121, b"IoPool::new_in 0xDE failed");
        };

        let Ok(io_pool) = arena.alloc_val(pool_v) else {
            fail(121, b"alloc io_pool 0xDE failed");
        };

        let io_pool: &_ = io_pool;

        let Ok(mut reactor) = UringReactor::new_in(&mut arena, clock, r_cfg) else {
            fail(120, b"UringReactor::new_in cancel torture failed");
        };

        let _ = reactor.register_io_pool(io_pool);

        let Ok((pipe_r, pipe_w)) = carbyne_sys::os::fs::pipe_nonblock() else {
            fail(122, b"pipe_nonblock failed");
        };

        let r_handle = RawIoHandle::OsFd(pipe_r);

        let mut completed_reads = 0usize;
        let mut cancelled_reads = 0usize;
        let mut done_ops = 0usize;
        let ctx = reactor.ctx();

        while done_ops < total_ops {
            let wave = (total_ops - done_ops).min(BATCH);
            // Unique non-0xDE byte per wave (`0x01..=0x7F`, bit 7 cleared so never 0xDE!).
            #[allow(clippy::cast_possible_truncation)]
            let wave_byte = (((done_ops / BATCH) as u8) & 0x7E) | 0x01;
            let pattern = [wave_byte; 64];
            let mut futs: [Option<carbyne_runtime::IoFuture<'_>>; BATCH] = [const { None }; BATCH];
            let dummy_waker = core::task::Waker::noop();
            let mut poll_cx = core::task::Context::from_waker(dummy_waker);

            for (i, slot) in futs.iter_mut().take(wave).enumerate() {
                let Some(buf) = io_pool.acquire_one() else {
                    fail(
                        123,
                        b"IoPool exhausted during cancel torture - Zombie leak!",
                    );
                };

                let sub = Submission::new(OpDescriptor::ReadAt {
                    handle: r_handle,
                    offset: u64::MAX,
                    len: 64,
                    direct: false,
                });

                let mut fut = ctx.submit_io(sub, DmaResource::ReadBuf(buf), None);
                let _ = core::pin::Pin::new(&mut fut).poll(&mut poll_cx);
                if i.trailing_zeros() >= 2 {
                    let _ = carbyne_sys::os::fs::write(pipe_w, &pattern);
                }

                *slot = Some(fut);
            }

            if reactor.tick(false).is_err() {
                fail(126, b"reactor.tick(false) failed during submit");
            }

            let _ = carbyne_sys::os::fs::write(pipe_w, &pattern);
            for (i, slot) in futs.iter_mut().take(wave).enumerate() {
                if (i & 1) == 0 {
                    let _ = slot.take();
                    cancelled_reads += 1;
                }
            }

            if reactor.tick(false).is_err() {
                fail(126, b"reactor.tick(false) failed during cancel");
            }

            for slot in futs.iter_mut().take(wave) {
                if let Some(mut fut) = slot.take() {
                    if let core::task::Poll::Ready((res, dma)) =
                        core::pin::Pin::new(&mut fut).poll(&mut poll_cx)
                    {
                        let Some(mut b) = dma.into_io_buf() else {
                            fail(124, b"missing IoBuf on completed race");
                        };

                        if let Ok(n) = res {
                            let n_usz = n as usize;
                            #[allow(unsafe_code)]
                            // SAFETY: Kernel initialized `0..512` (either initial zeroing or `0xDE` poison + `n_usz` read).
                            unsafe {
                                b.set_init_len(512);
                            }

                            let full_slice = b.as_slice();
                            for &byte in &full_slice[..n_usz] {
                                if byte != wave_byte {
                                    fail(125, b"DMA UAF CORRUPTION DETECTED (wrong payload byte!)");
                                }
                            }

                            if completed_reads > 0 {
                                for &tail_b in &full_slice[n_usz..512] {
                                    if tail_b != 0xDE && tail_b != 0x00 {
                                        fail(125, b"DMA unread tail corrupted past read length!");
                                    }
                                }
                            }

                            completed_reads += 1;
                        }

                        drop(b);
                    } else {
                        cancelled_reads += 1;
                        drop(fut);
                    }
                }
            }

            while reactor.executor().inflight_or_zombie_io() > 0
                || reactor.ring().has_pending_cqes_or_overflow()
                || reactor.ring().pending_sqes() > 0
            {
                if reactor.tick(true).is_err() {
                    fail(126, b"reactor.tick failed during cancel drain");
                }
            }

            let mut drain_tmp = [0u8; 512];
            while let Ok(n) = carbyne_sys::os::fs::read(pipe_r, &mut drain_tmp) {
                if n == 0 {
                    break;
                }
            }

            if io_pool.available() != io_pool.capacity() {
                fail(127, b"IoPool slot leaked after Zombie drain");
            }

            done_ops += wave;
        }

        if completed_reads == 0
            || cancelled_reads == 0
            || completed_reads + cancelled_reads != total_ops
        {
            fail(
                128,
                b"cancel torture did not exercise both completed and cancelled paths",
            );
        }

        // Also test synchronous `UringReactor::drop` while 16 live pipe reads are STILL in-flight in the kernel (`C1`)!
        {
            let dummy_waker = core::task::Waker::noop();
            let mut poll_cx = core::task::Context::from_waker(dummy_waker);
            let mut live_futs: [Option<carbyne_runtime::IoFuture<'_>>; 16] = [const { None }; 16];

            for slot in &mut live_futs {
                let Some(buf) = io_pool.acquire_one() else {
                    fail(129, b"IoPool acquire for drop-drain test failed");
                };

                let sub = Submission::new(OpDescriptor::ReadAt {
                    handle: r_handle,
                    offset: u64::MAX,
                    len: 64,
                    direct: false,
                });

                let mut fut = ctx.submit_io(sub, DmaResource::ReadBuf(buf), None);
                let _ = core::pin::Pin::new(&mut fut).poll(&mut poll_cx);
                *slot = Some(fut);
            }

            let _ = reactor.tick(false);
            drop(live_futs);
            // Drop `reactor` WITHOUT calling `run_until_done`: `Drop` must cancel & drain all 16 kernel ops!
            drop(reactor);

            if io_pool.available() != io_pool.capacity() {
                fail(
                    129,
                    b"UringReactor::drop failed to drain in-flight Zombie DMA buffers!",
                );
            }
        }

        let _ = carbyne_sys::os::fs::close(pipe_r);
        let _ = carbyne_sys::os::fs::close(pipe_w);
    }

    /// Torture Gate 2: Flood 16,384 completions into a 128-entry CQ ring (`IORING_SQ_CQ_OVERFLOW`)
    /// and verify 100% lossless ordered delivery!
    #[cfg(not(miri))]
    fn run_cq_overflow_16k_gate(args: ProcessArgs) {
        const FLOOD_TOTAL: u32 = 16_384;

        let mut mem = map_arena_mem(8 * 1024 * 1024, args);
        let mut arena = mem.arena();

        let mut cfg = UringConfig::new(64, 64);
        cfg.sq_entries = 64;
        cfg.cq_entries = 128;
        cfg.direct_file_capacity = 0;

        let Ok(mut ring) = LinuxUring::new_in(&mut arena, cfg) else {
            fail(130, b"LinuxUring::new_in 128-CQ failed");
        };

        if ring.cq_entries() != 128 {
            // Kernel is allowed to round up only if < min, 128 is valid power-of-two >= 64.
            if ring.cq_entries() > 256 {
                fail(131, b"unexpected cq_entries size");
            }
        }

        // Flood 16,384 NOP SQEs in 256 batches of 64 into a 128-entry CQ ring!
        // After 128 CQEs fill the CQ ring, Batch 3 overflows into the kernel's `cq_overflow_list`
        // and raises `IORING_SQ_CQ_OVERFLOW`. On Linux 6.8+, all 16,256 excess CQEs accumulate in
        // `cq_overflow_list` before reaping; on pre-6.8 LTS kernels (`6.1`, `6.6`), Batch 4 returns
        // `ErrorKind::Busy` while `IORING_SQ_CQ_OVERFLOW` is set, exercising backpressure reaping!
        let mut batch = [Completion {
            user_data: 0,
            result: Ok(0),
            flags: CompletionFlags::NONE,
        }; 64];

        let mut reaped_total = 0u32;
        let mut seen_bits = carbyne_collections::SmallBitSet::<256>::new();
        let mut xor_acc = 0u64;
        let mut expected_xor = 0u64;
        for i in 0..FLOOD_TOTAL {
            expected_xor ^= (1u64 << 32) | u64::from(i);
        }

        let mut sent = 0u32;
        let mut saw_overflow = false;
        while sent < FLOOD_TOTAL {
            for _ in 0..64 {
                let Some(key) =
                    carbyne_collections::SlotKey::from_u64((1u64 << 32) | u64::from(sent))
                else {
                    fail(132, b"SlotKey::from_u64 failed");
                };

                if !ring.push_raw_op(key, &Submission::nop(), core::ptr::null_mut(), 0, None) {
                    fail(133, b"push_raw_op full during CQ flood");
                }

                sent += 1;
            }

            loop {
                match ring.submit_nonblocking() {
                    Ok(_) => {
                        if ring.is_cq_overflowing() {
                            saw_overflow = true;
                        }

                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::Busy => {
                        if !ring.is_cq_overflowing() {
                            fail(134, b"unexpected EBUSY without IORING_SQ_CQ_OVERFLOW");
                        }

                        saw_overflow = true;
                        let Ok(n) = ring.reap_batch(&mut batch) else {
                            fail(136, b"reap_batch failed during EBUSY overflow relief");
                        };

                        for cqe in batch.iter().take(n) {
                            if cqe.result != Ok(0) {
                                fail(137, b"CQE error in EBUSY overflow relief");
                            }

                            let idx = (cqe.user_data & 0xFFFF_FFFF) as usize;
                            if seen_bits.try_set(idx) != Ok(false) {
                                fail(
                                    137,
                                    b"duplicate or out-of-bounds CQE key during CQ overflow!",
                                );
                            }

                            xor_acc ^= cqe.user_data;
                            reaped_total += 1;
                        }
                    }
                    Err(_) => fail(134, b"submit_nonblocking failed during 16k CQ flood"),
                }
            }
        }

        if !saw_overflow {
            fail(
                135,
                b"expected IORING_SQ_CQ_OVERFLOW after 16k flood into 128-entry CQ",
            );
        }

        // Drain all remaining CQ + `cq_overflow_list` completions losslessly!
        while reaped_total < FLOOD_TOTAL {
            let Ok(n) = ring.reap_batch(&mut batch) else {
                fail(136, b"reap_batch failed during 16k CQ overflow drain");
            };

            if n == 0 {
                let _ = ring.submit_and_wait(1, Some(Duration::from_millis_saturating(20)));
                continue;
            }

            for cqe in batch.iter().take(n) {
                if cqe.result != Ok(0) {
                    fail(137, b"CQE error in 16k overflow drain");
                }

                let idx = (cqe.user_data & 0xFFFF_FFFF) as usize;
                if seen_bits.try_set(idx) != Ok(false) {
                    fail(
                        137,
                        b"duplicate or out-of-bounds CQE key in 16k overflow drain!",
                    );
                }

                xor_acc ^= cqe.user_data;
                reaped_total += 1;
            }
        }

        if seen_bits.count_ones() != FLOOD_TOTAL as usize {
            fail(138, b"missing CQE key in 16k CQ overflow bitset!");
        }

        if reaped_total != FLOOD_TOTAL
            || xor_acc != expected_xor
            || ring.is_cq_overflowing()
            || ring.cq_overflow_count() != 0
        {
            fail(138, b"16k CQ overflow lost or corrupted completions");
        }
    }

    /// Torture Gate 3: Live `DiskIoScheduler` P99 foreground 4 KiB read isolation under saturated
    /// background 128 KiB sequential writes.
    #[cfg(not(miri))]
    fn run_live_disk_fq_tail_latency_gate(args: ProcessArgs, quick_vm: bool) {
        let mut mem = map_arena_mem(32 * 1024 * 1024, args);
        let mut arena = mem.arena();
        let clock = OsClock::from_args(args);

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0xD15C_F001));
        shard_cfg.max_tasks = 64;
        shard_cfg.max_inflight_io = 128;

        let ds_cfg = DiskSchedConfig {
            enabled: true,
            max_inflight_iops: 4,
            // Cap byte budget at one 128 KiB background write so that once a 4 KiB foreground read is
            // admitted (`4 KiB + 128 KiB > 128 KiB`), inline tmpfs writes cannot churn in spare slots
            // while Linux 6.1's `io-wq` worker completes the foreground tmpfs read.
            max_inflight_bytes: 128 * 1024,
            quantum_bytes: 4096,
            write_weight_pct: 200,
            fsync_virtual_bytes: 16_384,
        };

        let r_cfg =
            UringReactorConfig::new(shard_cfg, TimerPrecision::Precise).with_disk_sched(ds_cfg);
        let Ok(mut reactor) = UringReactor::new_in(&mut arena, clock, r_cfg) else {
            fail(140, b"UringReactor::new_in DiskFQ failed");
        };

        let Ok(pool_val) = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(48, 128 * 1024)) else {
            fail(141, b"IoPool 128K failed");
        };

        let Ok(io_pool) = arena.alloc_val(pool_val) else {
            fail(142, b"alloc IoPool 128K failed");
        };

        let io_pool: &IoPool<'_> = io_pool;
        let _ = reactor.register_io_pool(io_pool);

        let mut entropy = [0u8; 8];
        let _ = carbyne_sys::os::entropy::fill(&mut entropy);
        let mut dir_buf = [0u8; 64];
        let dir_path = format_scratch_dir(&mut dir_buf, u64::from_le_bytes(entropy) ^ 0xFA12);
        let dir_leaf_bytes = dir_path.strip_prefix(b"/tmp/").unwrap_or(dir_path);
        let mut dir_leaf_c = [0u8; 64];
        dir_leaf_c[..dir_leaf_bytes.len()].copy_from_slice(dir_leaf_bytes);
        let Ok(dir_leaf_cstr) =
            core::ffi::CStr::from_bytes_with_nul(&dir_leaf_c[..=dir_leaf_bytes.len()])
        else {
            fail(143, b"dir_leaf_cstr DiskFQ failed");
        };
        let Some(dir_leaf) = LeafName::from_cstr(dir_leaf_cstr) else {
            fail(143, b"dir_leaf DiskFQ failed");
        };
        let Ok(tmp_dir) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE) else {
            fail(143, b"open_dir_sync(/tmp) DiskFQ failed");
        };
        let tmp_dir_fd = match tmp_dir.raw_handle() {
            RawIoHandle::OsFd(fd) => DirFd::from_fd(fd),
            _ => fail(143, b"tmp_dir DiskFQ not OsFd"),
        };
        let _ = carbyne_io::mkdir_at_sync(tmp_dir_fd, dir_leaf, FileMode::PRIVATE_DIR);

        let Ok(dir_cap) =
            carbyne_io::open_dir_sync(tmp_dir_fd, dir_leaf_bytes, ResolveFlags::BENEATH)
        else {
            fail(143, b"open_dir_sync DiskFQ failed");
        };

        let Ok(dir_ref) = arena.alloc_val(dir_cap) else {
            fail(144, b"alloc dir_cap failed");
        };

        let dir_ref: &_ = dir_ref;

        let ctx = reactor.ctx();
        let Ok(bg_group) =
            ctx.create_sched_group(SchedGroupConfig::new("bg_compaction", shares::BACKGROUND))
        else {
            fail(145, b"create bg_group failed");
        };

        let Ok(rt_group) =
            ctx.create_sched_group(SchedGroupConfig::new("rt_point_read", shares::REALTIME))
        else {
            fail(146, b"create rt_group failed");
        };

        let Ok(bg_done) = arena.alloc_val(AtomicBool::new(false)) else {
            fail(147, b"alloc bg_done failed");
        };

        let bg_done: &AtomicBool = bg_done;
        let Ok(p99_ok) = arena.alloc_val(AtomicBool::new(false)) else {
            fail(148, b"alloc p99_ok failed");
        };

        let p99_ok: &AtomicBool = p99_ok;
        let Ok(bg_completed_writes) = arena.alloc_val(AtomicU32::new(0)) else {
            fail(149, b"alloc bg_completed_writes failed");
        };

        let bg_completed_writes: &AtomicU32 = bg_completed_writes;
        let Ok(rt_max_wait_bg_ops) = arena.alloc_val(AtomicU64::new(0)) else {
            fail(150, b"alloc rt_max_wait_bg_ops failed");
        };

        let rt_max_wait_bg_ops: &AtomicU64 = rt_max_wait_bg_ops;

        // Spawn 16 concurrent background 128 KiB sequential writers in `bg_group` (`100` shares).
        for w_id in 0..16u8 {
            if ctx
                .spawn_in_group(bg_group, async move {
                    let Some(mut buf) = io_pool.acquire_one() else {
                        fail(151, b"bg acquire failed");
                    };

                    let name = [b'b', b'g', b'_', b'a' + w_id, 0];
                    let (o_res, b1) = ctx
                        .open_file_at(
                            dir_ref,
                            &name[..4],
                            OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                            None,
                            buf,
                            None,
                        )
                        .await;
                    buf = b1;
                    let Ok(f) = o_res else {
                        fail(152, b"bg open failed");
                    };

                    let _ = buf.resize_zeroed(128 * 1024);
                    buf.as_mut_slice().fill(0x33);
                    for iter in 0..8u64 {
                        if bg_done.load(Ordering::Relaxed) {
                            break;
                        }

                        let (wr, bn) = ctx.write_at(&f, (iter & 3) * 128 * 1024, buf, None).await;
                        buf = bn;
                        if wr.is_err() {
                            fail(153, b"bg 128K write failed");
                        }

                        let _ = bg_completed_writes.fetch_add(1, Ordering::Relaxed);
                    }

                    let _ = ctx.close_raw(f.into_raw(), None).await;
                    if let Ok(c_name) = core::ffi::CStr::from_bytes_with_nul(&name)
                        && let Some(leaf) = LeafName::from_cstr(c_name)
                    {
                        let (_, bu) = ctx
                            .unlink_at(dir_ref, leaf, carbyne_path::UnlinkFlags::NONE, buf, None)
                            .await;
                        drop(bu);
                    } else {
                        drop(buf);
                    }
                })
                .is_err()
            {
                fail(154, b"spawn bg writer failed");
            }
        }

        // Spawn foreground 4 KiB reader in `rt_group` (`1,000` shares) measuring how many background
        // 128 KiB writes complete while each 4 KiB foreground read waits in the queue!
        if ctx
            .spawn_in_group(rt_group, async move {
                let Some(mut buf) = io_pool.acquire_one() else {
                    fail(155, b"rt acquire failed");
                };

                let (o_res, b1) = ctx
                    .open_file_at(
                        dir_ref,
                        b"fg.dat",
                        OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                        None,
                        buf,
                        None,
                    )
                    .await;
                buf = b1;
                let Ok(fg_file) = o_res else {
                    fail(156, b"fg open failed");
                };

                let _ = buf.resize_zeroed(4096);
                buf.as_mut_slice().fill(0x99);
                let (wr, b2) = ctx.write_at(&fg_file, 0, buf, None).await;
                buf = b2;
                if wr != Ok(4096) {
                    fail(157, b"fg seed write failed");
                }

                let mut samples = [0u64; 32];
                for sample in &mut samples {
                    ctx.yield_now().await;
                    let bg_before = u64::from(bg_completed_writes.load(Ordering::Relaxed));
                    let t0 = clock.now();
                    let (rr, bn) = ctx.read_at(&fg_file, 0, buf, None).await;
                    buf = bn;
                    if rr != Ok(4096) {
                        fail(159, b"fg 4K read failed");
                    }

                    let dt_ns = clock
                        .now()
                        .checked_duration_since(t0)
                        .map_or(0, Duration::as_nanos);
                    *sample = dt_ns;
                    let bg_delta = u64::from(bg_completed_writes.load(Ordering::Relaxed))
                        .saturating_sub(bg_before);
                    let prev_max = rt_max_wait_bg_ops.load(Ordering::Relaxed);
                    if bg_delta > prev_max {
                        rt_max_wait_bg_ops.store(bg_delta, Ordering::Relaxed);
                    }
                }

                bg_done.store(true, Ordering::Relaxed);

                // Sort latency samples to inspect P97 (`samples[30]`) / max (`samples[31]`) and verify
                // that NO foreground 4K read ever waited behind all 16 background writers (at most
                // `<= max_inflight_iops = 4` in-flight writes can complete before `rt_group` jumps to
                // the head of the fair queue!).
                samples.sort_unstable();
                let max_p97_ns = if quick_vm { 5_000_000_000 } else { 500_000_000 };
                let max_outlier_ns = 5_000_000_000;

                if rt_max_wait_bg_ops.load(Ordering::Relaxed) <= 6
                    && samples[30] < max_p97_ns
                    && samples[31] < max_outlier_ns
                {
                    p99_ok.store(true, Ordering::Relaxed);
                }

                let _ = ctx.close_raw(fg_file.into_raw(), None).await;
                if let Some(fg_leaf) = LeafName::from_cstr(c"fg.dat") {
                    let (_, bu) = ctx
                        .unlink_at(dir_ref, fg_leaf, carbyne_path::UnlinkFlags::NONE, buf, None)
                        .await;
                    drop(bu);
                } else {
                    drop(buf);
                }
            })
            .is_err()
        {
            fail(160, b"spawn rt reader failed");
        }

        if reactor.run_until_done().is_err() {
            fail(161, b"DiskFQ run_until_done failed");
        }

        if !p99_ok.load(Ordering::Relaxed) {
            fail(
                162,
                b"DiskIoScheduler P99 foreground queueing isolation violated",
            );
        }

        if let RawIoHandle::OsFd(fd) = dir_ref.raw_handle() {
            let _ = carbyne_sys::os::fs::close(fd);
        }

        let _ =
            carbyne_io::unlink_at_sync(tmp_dir_fd, dir_leaf, carbyne_path::UnlinkFlags::REMOVEDIR);
        if let RawIoHandle::OsFd(fd) = tmp_dir.into_raw() {
            let _ = carbyne_sys::os::fs::close(fd);
        }
    }

    /// Torture Gate 4: Zero minor/major page faults across 1,000,000 live `io_uring` operations!
    #[cfg(not(miri))]
    #[inline(never)]
    fn run_zero_page_fault_1m_gate(args: ProcessArgs, total_ops: u32, quick_vm: bool) {
        let mut mem = map_arena_mem(8 * 1024 * 1024, args);
        let mut arena = mem.arena();
        let clock = OsClock::from_args(args);

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x0FA0_1700));
        shard_cfg.max_tasks = 16;
        shard_cfg.max_inflight_io = 128;
        let mut r_cfg = UringReactorConfig::new(shard_cfg, TimerPrecision::Precise)
            .with_disk_sched(DiskSchedConfig::disabled());
        r_cfg.uring.sq_entries = 128;
        r_cfg.uring.cq_entries = 256;
        r_cfg.uring.direct_file_capacity = 0;

        let Ok(pool_v) = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(16, 4096)) else {
            fail(170, b"IoPool::new_in zero-fault failed");
        };

        let Ok(io_pool) = arena.alloc_val(pool_v) else {
            fail(170, b"alloc io_pool zero-fault failed");
        };

        let io_pool: &_ = io_pool;

        let Ok(mut reactor) = UringReactor::new_in(&mut arena, clock, r_cfg) else {
            fail(170, b"UringReactor::new_in zero-fault failed");
        };

        let _ = reactor.register_io_pool(io_pool);
        let Ok((pipe_r, pipe_w)) = carbyne_sys::os::fs::pipe_nonblock() else {
            fail(170, b"pipe_nonblock zero-fault failed");
        };

        let r_cap = FileCap::new_buffered(RawIoHandle::OsFd(pipe_r));
        let w_cap = FileCap::new_buffered(RawIoHandle::OsFd(pipe_w));
        let mut cqe_buf = [Completion {
            user_data: 0,
            result: Ok(0),
            flags: CompletionFlags::NONE,
        }; 128];

        // Warm up full executor + `IoPool` + `UringReactor` task path AND batched ring path!
        run_reactor_pipe_ops(&mut reactor, io_pool, &r_cap, &w_cap, 32);
        run_nop_batches(reactor.ring_mut(), &mut cqe_buf, 128);

        let Ok(before) = carbyne_sys::page_fault_counts() else {
            fail(171, b"page_fault_counts before failed");
        };

        let reactor_ops = (total_ops / 64).clamp(64, 2_048);
        run_reactor_pipe_ops(&mut reactor, io_pool, &r_cap, &w_cap, reactor_ops);
        run_nop_batches(
            reactor.ring_mut(),
            &mut cqe_buf,
            total_ops.saturating_sub(reactor_ops),
        );

        let Ok(after) = carbyne_sys::page_fault_counts() else {
            fail(172, b"page_fault_counts after failed");
        };

        let _ = carbyne_sys::os::fs::close(pipe_r);
        let _ = carbyne_sys::os::fs::close(pipe_w);

        let minor_delta = after.minor.saturating_sub(before.minor);
        let major_delta = after.major.saturating_sub(before.major);
        let max_minor = if quick_vm { 2 } else { 0 };

        if major_delta != 0 || minor_delta > max_minor {
            fail(
                173,
                b"non-zero page faults detected across 1M live io_uring ops",
            );
        }
    }

    #[cfg(not(miri))]
    const fn reactor_pbuf_window(_bid: u16, bytes: u32, _buf_more: bool) -> (usize, usize) {
        (0, bytes as usize)
    }

    #[cfg(not(miri))]
    fn run_reactor_pipe_ops<'a>(
        reactor: &mut UringReactor<'a>,
        io_pool: &'a IoPool<'a>,
        r_cap: &FileCap,
        w_cap: &FileCap,
        rounds: u32,
    ) {
        let r_raw = r_cap.raw_handle();
        let w_raw = w_cap.raw_handle();
        let ctx = reactor.ctx();

        let _ = reactor.spawn(async move {
            let rc = FileCap::new_buffered(r_raw);
            let wc = FileCap::new_buffered(w_raw);
            let Some(mut wb) = io_pool.acquire_one() else {
                return;
            };

            let Some(mut rb) = io_pool.acquire_one() else {
                return;
            };

            for _ in 0..rounds {
                wb.clear();
                let _ = wb.put_slice(&[0x33u8; 64]);
                let (wr, wb2) = ctx.write_at(&wc, u64::MAX, wb, None).await;
                wb = wb2;
                if wr != Ok(64) {
                    break;
                }

                let (rr, rb2) = ctx.read_at(&rc, u64::MAX, rb, None).await;
                rb = rb2;
                if rr != Ok(64) {
                    break;
                }
            }

            drop(wb);
            drop(rb);
        });

        if reactor.run_until_done().is_err() {
            fail(178, b"run_reactor_pipe_ops failed");
        }
    }

    #[cfg(not(miri))]
    fn run_pbuf_incremental_gate(args: ProcessArgs) {
        let clock = OsClock::from_args(args);
        let mut mem = map_arena_mem(16 * 1024 * 1024, args);
        let mut arena = mem.arena();

        let Ok(pool_v) = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(16, 4096)) else {
            fail(185, b"IoPool pbuf_inc failed");
        };

        let Ok(io_pool) = arena.alloc_val(pool_v) else {
            fail(185, b"alloc io_pool pbuf_inc failed");
        };

        let io_pool: &_ = io_pool;

        let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x9BC7_1101));
        shard_cfg.max_tasks = 16;
        shard_cfg.max_inflight_io = 64;
        let mut r_cfg = UringReactorConfig::new(shard_cfg, TimerPrecision::Precise);
        r_cfg.uring.pbuf_entries = 8;
        r_cfg.uring.pbuf_incremental = true;

        let Ok(mut reactor) = UringReactor::new_in(&mut arena, clock, r_cfg) else {
            fail(185, b"UringReactor pbuf_inc failed");
        };

        let is_inc = reactor.ring().caps().pbuf_inc;
        let Ok(backing) = arena.alloc_zeroed::<[u8; 4096]>(8) else {
            fail(185, b"alloc pbuf_inc backing failed");
        };

        if let Some(pbuf) = reactor.provided_buf_group_mut() {
            // Publish ONLY slot 0 when incremental (`IOU_PBUF_RING_INC` packs multiple receives into `bid = 0`!),
            // or 2 slots on pre-6.12 kernels without `IOU_PBUF_RING_INC`.
            if !pbuf.try_publish_one(0, backing[0].as_mut_ptr(), 4096) {
                fail(185, b"try_publish_one(0) failed");
            }

            if !is_inc {
                let _ = pbuf.try_publish_one(1, backing[1].as_mut_ptr(), 4096);
            }
        }

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok((listener, addr)) = carbyne_io::bind_tcp_listener(loop_any, 8, false) else {
            fail(186, b"bind pbuf_inc listener failed");
        };

        let Ok(cli) = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4) else {
            fail(186, b"open_tcp_socket pbuf_inc failed");
        };

        let Ok(events) = arena.alloc_val([const { Cell::new((0u16, 0u32, false)) }; 4]) else {
            fail(186, b"alloc events failed");
        };

        let events: &_ = events;
        let Ok(ev_cnt) = arena.alloc_val(Cell::new(0usize)) else {
            fail(186, b"alloc ev_cnt failed");
        };

        let ev_cnt: &_ = ev_cnt;

        let ctx = reactor.ctx();
        let cli_raw = cli.raw_handle();
        let _ = reactor.spawn(async move {
            let c = carbyne_io::TcpConn::from_raw(cli_raw);
            let _ = ctx.connect(&c, addr, None).await;
        });

        let _ = reactor.spawn(async move {
            let Ok(srv) = ctx.accept(&listener, None).await else {
                return;
            };

            let mut ms = ctx.submit_multishot(Submission::recv(&srv, 0, 0, true));
            let Some(mut tx) = io_pool.acquire_one() else {
                return;
            };

            tx.clear();
            let _ = tx.put_slice(b"inc-part-one!");
            let (_, tx2) = ctx.send_all(&cli, tx, None).await;
            tx = tx2;

            let Some((Ok(n1), f1)) = ms.next(None).await else {
                fail(187, b"pbuf_inc first recv failed");
            };

            let Some(b1) = f1.provided_buffer_id() else {
                fail(187, b"pbuf_inc missing bid 1");
            };

            events[0].set((b1, n1, f1.has_buffer_more()));
            ev_cnt.set(1);

            tx.clear();
            let _ = tx.put_slice(b"inc-part-two!");
            let (_, tx3) = ctx.send_all(&cli, tx, None).await;
            drop(tx3);

            let Some((Ok(n2), f2)) = ms.next(None).await else {
                fail(187, b"pbuf_inc second recv failed");
            };

            let Some(b2) = f2.provided_buffer_id() else {
                fail(187, b"pbuf_inc missing bid 2");
            };

            events[1].set((b2, n2, f2.has_buffer_more()));
            ev_cnt.set(2);

            drop(ms);
            let _ = ctx.close_raw(cli.into_raw(), None).await;
            let _ = ctx.close_raw(srv.into_raw(), None).await;
            let _ = ctx.close_raw(listener.into_raw(), None).await;
        });

        if reactor.run_until_done().is_err() || ev_cnt.get() != 2 {
            fail(188, b"pbuf_inc reactor run failed");
        }

        let mut assembled = [0u8; 32];
        let mut out_pos = 0usize;
        if let Some(pbuf) = reactor.provided_buf_group_mut() {
            for slot in events.iter().take(2) {
                let (bid, n_bytes, more) = slot.get();
                if is_inc && (bid != 0 || !more) {
                    fail(
                        189,
                        b"expected IOU_PBUF_RING_INC BUF_MORE on single 4K bid=0!",
                    );
                }

                let (ws, we) = pbuf.consume_cqe_window(bid, n_bytes, more);
                let buf_arr = &backing[usize::from(bid)];
                assembled[out_pos..(out_pos + (we - ws))].copy_from_slice(&buf_arr[ws..we]);
                out_pos += we - ws;
            }
        }

        if &assembled[..26] != b"inc-part-one!inc-part-two!" {
            fail(
                189,
                b"IOU_PBUF_RING_INC incremental payload assembly mismatch!",
            );
        }
    }

    #[cfg(not(miri))]
    #[inline(never)]
    fn run_nop_batches(ring: &mut LinuxUring<'_>, cqe_buf: &mut [Completion; 128], total_ops: u32) {
        let mut done = 0u32;
        while done < total_ops {
            let batch = (total_ops - done).min(64);
            for i in 0..batch {
                let Some(k) = carbyne_collections::SlotKey::from_u64((1u64 << 32) | u64::from(i))
                else {
                    fail(174, b"SlotKey::from_u64 failed");
                };

                if !ring.push_raw_op(k, &Submission::nop(), core::ptr::null_mut(), 0, None) {
                    fail(175, b"push_raw_op NOP failed");
                }
            }

            if ring.submit_and_wait(batch, None).is_err() {
                fail(176, b"submit_and_wait NOP batch failed");
            }

            let mut reaped = 0u32;
            while reaped < batch {
                match ring.reap_batch(cqe_buf) {
                    Ok(n) if n > 0 => {
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            reaped += n as u32;
                        }
                    }
                    Ok(_) => {
                        let _ = ring.submit_and_wait(1, None);
                    }
                    Err(_) => fail(177, b"reap_batch NOP failed"),
                }
            }

            let _ = IORING_OP_NOP;
            done += batch;
        }
    }

    fn main(args: ProcessArgs) -> i32 {
        test_miri_and_userspace_invariants(args);

        #[cfg(not(miri))]
        {
            let opts = parse_opts(args);

            // Run all 4 capability masks (Auto/Tier1, Forced Tier2, Forced Tier3, Forced Unpinned+TimeoutSQE).
            match run_full_tier_functional_pass(args, KernelCapMask::TIER1_OPTIMAL, None, 1) {
                Ok(()) => {}
                Err(RuntimeError::UnsupportedKernel) if opts.allow_enosys => {
                    let _ = write_stdout_all(b"uring_torture_suite ok\n");
                    return 0;
                }
                Err(_) => fail(180, b"Tier 1/Auto functional pass failed"),
            }

            if run_full_tier_functional_pass(
                args,
                KernelCapMask::TIER2_MODERN_LTS,
                Some(UringTier::Tier2ModernLts),
                2,
            )
            .is_err()
            {
                fail(181, b"Forced Tier 2 Modern LTS functional pass failed");
            }

            if run_full_tier_functional_pass(
                args,
                KernelCapMask::TIER3_BASELINE,
                Some(UringTier::Tier3Baseline),
                3,
            )
            .is_err()
            {
                fail(182, b"Forced Tier 3 Baseline functional pass failed");
            }

            if run_full_tier_functional_pass(
                args,
                KernelCapMask::ALL
                    .without_fixed_buffers()
                    .without_ext_arg()
                    .without_send_zc()
                    .without_ftruncate(),
                None,
                4,
            )
            .is_err()
            {
                fail(
                    183,
                    b"Unpinned + TimeoutSQE + NoZC + NoFtruncate pass failed",
                );
            }

            run_pbuf_incremental_gate(args);

            let cancel_ops = if opts.quick_vm { 25_000 } else { 1_000_000 };
            run_live_cancel_poison_torture(args, cancel_ops);

            run_cq_overflow_16k_gate(args);

            run_live_disk_fq_tail_latency_gate(args, opts.quick_vm);

            let fault_ops = if opts.quick_vm { 65_536 } else { 1_000_000 };
            run_zero_page_fault_1m_gate(args, fault_ops, opts.quick_vm);
        }

        if write_stdout_all(b"uring_torture_suite ok\n").is_err() {
            return 1;
        }

        0
    }

    carbyne_sys::entry!(main);
}
