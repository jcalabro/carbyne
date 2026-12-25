#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

//! Darwin `libmalloc` heap-quiet audit gate (E19, §5).
//!
//! Installs `libSystem`'s `malloc_logger` callback and verifies that zero `libSystem` heap
//! allocations occur across `os::{time,entropy,cpu,mem,topology,fs,wait,thread}`,
//! `carbyne-runtime` threads/stacks, `carbyne-crypto`, and `carbyne-sim` steady-state execution.

use carbyne::ProcessArgs;

carbyne::entry!(main);

#[cfg(all(target_vendor = "apple", not(miri)))]
mod darwin_audit {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    use carbyne::alloc::{MapConfig, MemoryMap};
    use carbyne::crypto::{
        Aes256Gcm, Ed25519SigningKey, MlKem768, X25519SecretKey, blake3, sha256,
    };
    use carbyne::os::{self, fs, mem, time, topology, wait};
    use carbyne::rand::{SecureRng, Seed};
    use carbyne::runtime::thread::{DEFAULT_THREAD_STACK_BYTES, ThreadConfig, ThreadStack, spawn};
    use carbyne::sim::{SimConfig, SimEngine};
    use carbyne::time::Instant;
    use carbyne::{ProcessArgs, invariant, invariant_eq};

    type MallocLoggerFn = unsafe extern "C" fn(u32, usize, usize, usize, usize, u32);

    #[allow(unsafe_code)]
    #[link(name = "System", kind = "dylib")]
    unsafe extern "C" {
        static mut malloc_logger: Option<MallocLoggerFn>;
    }

    static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
    static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
    static PING: AtomicU32 = AtomicU32::new(0);
    static PONG: AtomicU32 = AtomicU32::new(0);

    // `MALLOC_LOG_TYPE_ALLOCATE` = 2 in Apple `libmalloc` (`malloc_logger`).
    #[allow(unsafe_code)]
    unsafe extern "C" fn count_allocs(
        ty: u32,
        _arg1: usize,
        arg2: usize,
        _arg3: usize,
        _result: usize,
        _skip: u32,
    ) {
        if (ty & 2) != 0 {
            let _ = ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            let _ = ALLOC_BYTES.fetch_add(arg2 as u64, Ordering::Relaxed);
        }
    }

    fn reset_counts() {
        ALLOC_CALLS.store(0, Ordering::SeqCst);
        ALLOC_BYTES.store(0, Ordering::SeqCst);
    }

    fn assert_zero_allocs(phase: &[u8]) {
        let calls = ALLOC_CALLS.load(Ordering::SeqCst);
        if calls != 0 {
            let _ = carbyne::write_stderr_all(b"HEAP-QUIET VIOLATION in phase: ");
            let _ = carbyne::write_stderr_all(phase);
            let _ = carbyne::write_stderr_all(b"\n");
            invariant_eq!(calls, 0);
        }
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        // One-time process attach/init before arming strict steady-state zero-alloc gate.
        os::embed::attach().expect("embed attach");
        let _ = os::cpu::features();

        // SAFETY: Single-threaded setup before spawning worker threads; `count_allocs` only
        // performs relaxed atomic increments.
        #[allow(unsafe_code)]
        unsafe {
            malloc_logger = Some(count_allocs);
        }

        // 1. Clocks, entropy, CPU features, topology, and virtual memory.
        reset_counts();
        for _ in 0..32 {
            let _ = time::now_nanos(time::ClockId::Monotonic).expect("monotonic");
            let _ = time::now_nanos(time::ClockId::Boot).expect("boot");
            let _ = time::now_nanos(time::ClockId::Wall).expect("wall");
        }
        let mut ent = [0u8; 512];
        os::entropy::fill(&mut ent).expect("entropy");
        let _ = os::cpu::features();
        let topo = topology::discover(topology::TopologyConfig::physical_cores_only());
        invariant!(topo.num_shards() >= 1);
        let page = args.page_size();
        let region = mem::reserve(page * 4, mem::MemProt::READ_WRITE).expect("reserve");
        // SAFETY: `region` is a valid 4-page mapping.
        #[allow(unsafe_code)]
        unsafe {
            mem::protect(region, page, mem::MemProt::NONE).expect("mprotect");
        }
        // SAFETY: `region` was reserved for `page * 4` bytes and is not referenced again.
        #[allow(unsafe_code)]
        unsafe {
            mem::unmap(region, page * 4).expect("unmap");
        }
        let _ = mem::page_fault_counts().expect("rusage");
        assert_zero_allocs(b"os::{time,entropy,cpu,topology,mem}");

        // 2. Confined filesystem operations (`openat`, `O_RESOLVE_BENEATH`, `fstat`, `unlinkat`).
        reset_counts();
        let tmp_dir = fs::open_at(
            None,
            c"/tmp",
            fs::OpenFlags::READ
                .union(fs::OpenFlags::DIRECTORY)
                .union(fs::OpenFlags::CLOEXEC),
            fs::ResolveMode::NONE,
            0,
        )
        .expect("open /tmp dir");
        let leaf = fs::LeafName::from_cstr(c"carbyne_heap_quiet_probe.tmp").expect("leaf");
        let _ = fs::unlink_at(Some(tmp_dir), leaf, fs::UnlinkFlags::NONE);
        let fd = fs::open_at(
            Some(tmp_dir),
            leaf.as_cstr(),
            fs::OpenFlags::READ_WRITE
                .union(fs::OpenFlags::CREATE)
                .union(fs::OpenFlags::TRUNCATE)
                .union(fs::OpenFlags::CLOEXEC),
            fs::ResolveMode::BENEATH,
            0o600,
        )
        .expect("open_at");
        let written = fs::write(fd, b"carbyne-heap-quiet").expect("write");
        invariant_eq!(written, 18);
        let st = fs::fstat(fd).expect("fstat");
        invariant_eq!(st.size, 18);
        let st2 = fs::stat_at(Some(tmp_dir), leaf).expect("stat_at");
        invariant_eq!(st2.size, 18);
        fs::close(fd).expect("close");
        fs::unlink_at(Some(tmp_dir), leaf, fs::UnlinkFlags::NONE).expect("unlink");
        fs::close(tmp_dir).expect("close dir");
        assert_zero_allocs(b"os::fs");

        // 3. Hardware threads on caller stacks + `os::wait` round-trip.
        reset_counts();
        let stack = ThreadStack::new(DEFAULT_THREAD_STACK_BYTES, page).expect("thread stack");
        PING.store(0, Ordering::SeqCst);
        PONG.store(0, Ordering::SeqCst);

        let handle = spawn(stack, ThreadConfig::new(), || {
            while PING.load(Ordering::Acquire) == 0 {
                let _ = wait::wait_on_u32(&PING, 0, Some(5_000_000));
            }
            PONG.store(1, Ordering::Release);
            let _ = wait::wake_one(&PONG);
        })
        .map_err(|(e, _, _)| e)
        .expect("spawn");

        PING.store(1, Ordering::Release);
        let _ = wait::wake_one(&PING);
        while PONG.load(Ordering::Acquire) == 0 {
            let _ = wait::wait_on_u32(&PONG, 0, Some(5_000_000));
        }
        handle.join().expect("join");
        assert_zero_allocs(b"os::thread + os::wait");

        // 4. Cryptography with hardware `PSTATE.DIT` active.
        reset_counts();
        let mut rng = SecureRng::from_seed(Seed::from_u64(0xC0FF_EE01));
        let mut key = [0u8; 32];
        rng.fill_bytes(&mut key);
        let gcm = Aes256Gcm::new(&key);
        let mut buf = [0x42u8; 128];
        let tag = gcm
            .encrypt_in_place_detached(&[1u8; 12], b"aad", &mut buf)
            .expect("gcm enc");
        gcm.decrypt_in_place_detached(&[1u8; 12], b"aad", &mut buf, &tag)
            .expect("gcm dec");
        let _ = sha256(&buf);
        let _ = blake3(&buf);
        let sk_x = X25519SecretKey::generate(&mut rng);
        let pk_x = sk_x.public_key();
        let _ = sk_x.diffie_hellman(&pk_x).expect("x25519");
        let sk_ed = Ed25519SigningKey::generate(&mut rng);
        let sig = sk_ed.sign(b"heap-quiet");
        sk_ed
            .verifying_key()
            .verify(b"heap-quiet", &sig)
            .expect("ed25519");
        let (dk, ek) = MlKem768::generate(&mut rng);
        let (ct, ss1) = ek.encapsulate(&mut rng);
        let ss2 = dk.decapsulate(&ct);
        invariant_eq!(ss1.as_bytes(), ss2.as_bytes());
        assert_zero_allocs(b"carbyne-crypto");

        // 5. Deterministic simulation engine (`SimEngine`).
        reset_counts();
        let mut sim_map = MemoryMap::with_config(4 * 1024 * 1024, MapConfig::for_page_size(page))
            .expect("sim map");
        let mut sim_arena = sim_map.arena();
        let mut sim = SimEngine::new_in(
            &mut sim_arena,
            SimConfig::new(Seed::from_u64(0x1234_5678), 2, 1),
        )
        .expect("sim");
        let _ = sim.run_until(Instant::from_nanos(1_000_000), 1_000);
        assert_zero_allocs(b"carbyne-sim");

        // 6. M2 Exit Criterion: 10,000-request post-warmup `ShardedRuntime` HTTP + WAL storage run
        // asserting 0 `libSystem` malloc calls, 0 major faults, 0 steady-state minor page faults,
        // full `IoPool` conservation, and unchanged `open_fd_count()`.
        verify_steady_state_http_and_wal(args);

        // SAFETY: Clear global hook before exit.
        #[allow(unsafe_code)]
        unsafe {
            malloc_logger = None;
        }

        let _ = carbyne::write_stdout_all(
            b"darwin_heap_quiet ok (0 libSystem malloc calls, 0 steady-state page faults)\n",
        );
        0
    }

    fn verify_steady_state_http_and_wal(args: ProcessArgs) {
        use core::cell::Cell;
        use core::mem::MaybeUninit;
        use core::sync::atomic::{AtomicBool, Ordering as AtmOrd};

        use carbyne::bytes::ByteBuf;
        use carbyne::http::{
            ClientRequest, HttpServer, Request, ResponseBuilder, ServerConfig, StatusCode,
            http1_request,
        };
        use carbyne::io::{
            IoPoolConfig, RawIoHandle, bind_tcp_listener, mkdir_at_sync, open_dir_sync,
            open_tcp_socket, unlink_at_sync,
        };
        use carbyne::net::{IpVersion, Ipv4Addr, SocketAddr, SocketAddrV4};
        use carbyne::path::{DirFd, FileMode, LeafName, ResolveFlags, UnlinkFlags};
        use carbyne::runtime::{
            InlineSlabConfig, ShardedConfig, ShardedMaps, ShardedRuntime, TimerPrecision,
        };
        use carbyne::storage::{AppendEntry, LogIdentity, RecordLog, SyncMode, WalRecoveryAnchor};
        use carbyne::time::OsClock;

        static SHUTDOWN: AtomicBool = AtomicBool::new(false);
        SHUTDOWN.store(false, AtmOrd::Release);

        #[cfg(target_os = "macos")]
        let fds_before = os::darwin::open_fd_count().ok();

        // Create temporary directory for WAL.
        let ts = time::now_nanos(time::ClockId::Monotonic).unwrap_or(1) & 0xFFFF_FFFF;
        let mut dir_raw = [MaybeUninit::<u8>::uninit(); 96];
        let mut dir_bb = ByteBuf::from_uninit_slice(&mut dir_raw);
        let _ = core::fmt::write(&mut dir_bb, format_args!("/tmp/carbyne_hq_wal_{ts}"));
        let dlen = dir_bb.len().min(95);
        let mut dir_bytes = [0u8; 96];
        dir_bytes[..dlen].copy_from_slice(&dir_bb.as_bytes()[..dlen]);
        let dir_path = &dir_bytes[..dlen];

        let mut leaf_bytes = [0u8; 64];
        let dir_leaf = dir_path
            .strip_prefix(b"/tmp/")
            .and_then(|b| {
                let l = b.len().min(63);
                leaf_bytes[..l].copy_from_slice(&b[..l]);
                leaf_bytes[l] = 0;
                core::ffi::CStr::from_bytes_until_nul(&leaf_bytes[..=l]).ok()
            })
            .and_then(LeafName::from_cstr)
            .expect("wal temp dir leaf");

        if let Ok(tmp) = open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ = mkdir_at_sync(DirFd::from_fd(tfd), dir_leaf, FileMode::PRIVATE_DIR);
            let _ = fs::close(tfd);
        }

        let clock = OsClock::from_args(args);
        let mut cfg = ShardedConfig::for_args(
            &args,
            1,
            Seed::from_u64(0x4851_0001),
            TimerPrecision::Precise,
        );
        cfg.shard_arena_bytes = 8 * 1024 * 1024;
        cfg.io_pool = Some(IoPoolConfig::page_4k(32, 16 * 1024));
        cfg.reactor.shard.max_inflight_io = 64;
        cfg.reactor.shard.max_tasks = 32;
        cfg.reactor.shard.inline_slabs = InlineSlabConfig::new(16, 16, 16);

        let mut maps = ShardedMaps::new_numa_local(512 * 1024, &cfg).expect("sharded maps");
        let dir_slice: &[u8] = dir_path;

        let res =
            ShardedRuntime::run_with_maps::<u64, u64, _>(&mut maps, clock, &cfg, move |shard| {
                let io_pool = shard
                    .io_pool()
                    .ok_or_else(carbyne::OsError::out_of_memory)?;
                let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
                let (listener, bound) = bind_tcp_listener(bind_addr, 64, false)?;

                let srv_val =
                    HttpServer::new_in(shard.arena_mut(), io_pool, ServerConfig::STANDARD, 8)
                        .map_err(|_| carbyne::OsError::out_of_memory())?;
                let server: &_ = shard
                    .arena_mut()
                    .alloc_val(srv_val)
                    .map_err(|_| carbyne::OsError::out_of_memory())?;
                let clock_ref: &_ = shard
                    .arena_mut()
                    .alloc_val(clock)
                    .map_err(|_| carbyne::OsError::out_of_memory())?;
                let client_ok: &_ = shard
                    .arena_mut()
                    .alloc_val(Cell::new(false))
                    .map_err(|_| carbyne::OsError::out_of_memory())?;
                let wal_dir = open_dir_sync(DirFd::CWD, dir_slice, ResolveFlags::NONE)?;
                let ctx = shard.reactor().ctx();

                let _ = shard.spawn(async move {
                    server
                        .serve_listener(
                            ctx,
                            &listener,
                            clock_ref,
                            Some(&SHUTDOWN),
                            None,
                            &|_req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                                res.text(StatusCode::OK, "ok");
                            },
                        )
                        .await;
                    let _ = ctx.close_raw(listener.into_raw(), None).await;
                });

                let _ = shard.spawn(async move {
                    const WARMUP_REQS: u32 = 100;
                    const STEADY_REQS: u32 = 10_000;

                    let Some(mut wal_buf) = io_pool.acquire_one() else {
                        SHUTDOWN.store(true, AtmOrd::Release);
                        return;
                    };
                    let wal_id = LogIdentity::new(0x4851_0001, 0, 0, 0x5741_4C00);
                    let (w_res, b1) = RecordLog::open_or_recover(
                        ctx,
                        &wal_dir,
                        b"hq.wal",
                        wal_id,
                        WalRecoveryAnchor::Genesis,
                        wal_buf,
                        None,
                        |_| Ok(()),
                    )
                    .await;
                    wal_buf = b1;
                    let Ok((mut wal, _)) = w_res else {
                        drop(wal_buf);
                        let _ = ctx.close_raw(wal_dir.into_raw(), None).await;
                        SHUTDOWN.store(true, AtmOrd::Release);
                        return;
                    };

                    let Ok(conn) = open_tcp_socket(IpVersion::V4) else {
                        let _ = wal.close(ctx).await;
                        drop(wal_buf);
                        let _ = ctx.close_raw(wal_dir.into_raw(), None).await;
                        SHUTDOWN.store(true, AtmOrd::Release);
                        return;
                    };
                    if ctx.connect(&conn, bound, None).await.is_err() {
                        let _ = ctx.close_raw(conn.into_raw(), None).await;
                        let _ = wal.close(ctx).await;
                        drop(wal_buf);
                        let _ = ctx.close_raw(wal_dir.into_raw(), None).await;
                        SHUTDOWN.store(true, AtmOrd::Release);
                        return;
                    }

                    let mut body_raw = [MaybeUninit::<u8>::uninit(); 128];
                    let mut body = ByteBuf::from_uninit_slice(&mut body_raw);
                    let req = ClientRequest::get("/ping").host("127.0.0.1");
                    let wal_batch = [
                        AppendEntry {
                            term: 1,
                            user_tag: 1,
                            flags: 0,
                            payload: b"hq_steady_entry_0",
                        },
                        AppendEntry {
                            term: 1,
                            user_tag: 2,
                            flags: 0,
                            payload: b"hq_steady_entry_1",
                        },
                    ];

                    // Warmup: touch all code paths, server buffers, socket buffers, and disk workers.
                    for i in 0..WARMUP_REQS {
                        body.clear();
                        let Ok(r) = http1_request(ctx, &conn, io_pool, &req, &mut body).await
                        else {
                            break;
                        };
                        invariant_eq!(r.status, StatusCode::OK);
                        if i == WARMUP_REQS - 1 {
                            let (ar, b2) = wal
                                .append_batch(ctx, wal_buf, &wal_batch, SyncMode::DataSync, None)
                                .await;
                            wal_buf = b2;
                            invariant!(ar.is_ok());
                        }
                    }

                    // Arm strict steady-state zero-alloc & zero-page-fault gate!
                    reset_counts();
                    let pf_before = mem::page_fault_counts().expect("rusage before");

                    let mut ok_reqs = 0u32;
                    for i in 0..STEADY_REQS {
                        body.clear();
                        let Ok(r) = http1_request(ctx, &conn, io_pool, &req, &mut body).await
                        else {
                            break;
                        };
                        if r.status != StatusCode::OK || body.as_bytes() != b"ok" {
                            break;
                        }
                        ok_reqs += 1;

                        // Amortized group-commit WAL batch every 500 HTTP requests (20 F_FULLFSYNCs).
                        if (i + 1) % 500 == 0 {
                            let (ar, b2) = wal
                                .append_batch(ctx, wal_buf, &wal_batch, SyncMode::DataSync, None)
                                .await;
                            wal_buf = b2;
                            if ar.is_err() {
                                ok_reqs = 0;
                                break;
                            }
                        }
                    }

                    let pf_after = mem::page_fault_counts().expect("rusage after");
                    assert_zero_allocs(b"ShardedRuntime 10k HTTP + WAL steady-state");
                    invariant_eq!(pf_after.major, pf_before.major);
                    invariant_eq!(pf_after.minor, pf_before.minor);
                    invariant_eq!(ok_reqs, STEADY_REQS);

                    let _ = ctx.close_raw(conn.into_raw(), None).await;
                    let _ = wal.close(ctx).await;
                    drop(wal_buf);
                    let _ = ctx.close_raw(wal_dir.into_raw(), None).await;
                    client_ok.set(true);
                    SHUTDOWN.store(true, AtmOrd::Release);
                });

                let _ = shard.run_until_done()?;
                invariant!(client_ok.get());
                invariant_eq!(io_pool.available(), io_pool.capacity());
                Ok(1)
            });

        invariant!(res.is_ok());
        drop(maps);

        // Cleanup WAL temp directory.
        if let Ok(d) = open_dir_sync(DirFd::CWD, dir_path, ResolveFlags::NONE)
            && let RawIoHandle::OsFd(fd) = d.into_raw()
        {
            if let Some(leaf) = LeafName::from_cstr(c"hq.wal") {
                let _ = unlink_at_sync(DirFd::from_fd(fd), leaf, UnlinkFlags::NONE);
            }
            let _ = fs::close(fd);
        }
        if let Ok(tmp) = open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ = unlink_at_sync(DirFd::from_fd(tfd), dir_leaf, UnlinkFlags::REMOVEDIR);
            let _ = fs::close(tfd);
        }

        #[cfg(target_os = "macos")]
        if let (Some(before), Ok(after)) = (fds_before, os::darwin::open_fd_count()) {
            invariant_eq!(after, before);
        }
    }
}

fn main(args: ProcessArgs) -> i32 {
    #[cfg(all(target_vendor = "apple", not(miri)))]
    {
        darwin_audit::run(args)
    }

    #[cfg(not(all(target_vendor = "apple", not(miri))))]
    {
        let _ = args;
        let _ = carbyne::write_stdout_all(b"darwin_heap_quiet skipped\n");
        0
    }
}
