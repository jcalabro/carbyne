#![no_std]
#![no_main]
#![deny(unsafe_code)]

//! Live Signal (`signalfd4`/`EVFILT_SIGNAL`), Process (`clone3`/`posix_spawn` + `EVFILT_PROC`),
//! and Multi-Thread Swarm Determinism Suite.

#[cfg(all(any(target_os = "linux", target_os = "macos"), not(miri)))]
mod os_tests {
    use core::cell::Cell;

    use carbyne_alloc::{MapConfig, MemoryMap};
    use carbyne_bytes::ByteBuf;
    use carbyne_cli::parse_utf8;
    #[cfg(target_os = "linux")]
    use carbyne_io::FileCap;
    use carbyne_io::{IoPool, IoPoolConfig, ShardId};
    #[cfg(target_os = "linux")]
    use carbyne_path::OpenHow;
    use carbyne_path::{DirFd, FileMode, LeafName, ResolveFlags};
    use carbyne_rand::Seed;
    use carbyne_runtime::process::{
        ExecutableSpec, ExitStatus, ProcessCommand, SpawnError, StdioSpec,
    };
    use carbyne_runtime::signal::{Signal, SignalInfo, SignalSet, send_signal_to_calling_thread};
    #[cfg(target_os = "linux")]
    use carbyne_runtime::uring::KernelCapMask;
    use carbyne_runtime::{OsReactor, OsReactorConfig, ShardConfig, TimerPrecision};
    use carbyne_sim::run_cli as sim_run_cli;
    use carbyne_sim::{SwarmCampaignConfig, SwarmProgress, SwarmProgressReporter, SwarmRunner};
    #[cfg(target_os = "linux")]
    use carbyne_sys::os::linux::{AuxKey, restore_sigmask};
    use carbyne_sys::{ErrorKind, Fd, ProcessArgs};
    use carbyne_time::{Clock, Deadline, Duration, OsClock};

    #[allow(clippy::missing_const_for_fn)]
    fn self_exe_path(args: &ProcessArgs) -> &'static [u8] {
        #[cfg(target_os = "linux")]
        {
            let _ = args;
            b"/proc/self/exe"
        }
        #[cfg(target_os = "macos")]
        {
            for entry in carbyne_sys::os::darwin::apple_strings(&args.start_info()) {
                if let Some(rest) = entry.strip_prefix(b"executable_path=")
                    && !rest.is_empty()
                {
                    return rest;
                }
            }
            args.args().next().unwrap_or(b"")
        }
    }

    #[cfg(target_os = "linux")]
    fn restore_signals(saved: carbyne_sys::os::linux::SigSet) {
        let _ = restore_sigmask(saved);
    }

    #[cfg(target_os = "macos")]
    const fn restore_signals(saved: carbyne_runtime::signal::SavedDispositions) {
        let _ = saved.restore();
    }

    fn fail(code: i32, msg: &[u8]) -> ! {
        let _ = carbyne_sys::write_stderr_all(b"process_signal_cli_os_suite FAIL: ");
        let _ = carbyne_sys::write_stderr_all(msg);
        let _ = carbyne_sys::write_stderr_all(b"\n");
        carbyne_prop::fail_exit("process_signal_cli_os_suite", code);
    }

    // ============================================================================
    // Self-Exec Child Entrypoints (`--child-mode <echo|exit-42|env-cwd|hang>`)
    // ============================================================================

    #[cfg(not(miri))]
    #[allow(clippy::too_many_lines)]
    fn run_child_mode(mode: &[u8], args: ProcessArgs) -> i32 {
        if mode == b"exit-42" {
            return 42;
        }

        if mode == b"echo" {
            let mut in_buf = [0u8; 256];
            loop {
                match carbyne_sys::os::fs::read(Fd::STDIN, &mut in_buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(chunk) = in_buf.get_mut(..n) {
                            for b in chunk.iter_mut() {
                                if b.is_ascii_lowercase() {
                                    *b = b.to_ascii_uppercase();
                                }
                            }

                            if carbyne_sys::write_stdout_all(chunk).is_err() {
                                return 91;
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => return 92,
                }
            }

            if carbyne_sys::write_stderr_all(b"CHILD_STDERR_OK").is_err() {
                return 93;
            }

            return 0;
        }

        if mode == b"env-cwd" {
            let mut env_count = 0usize;
            let mut saw_key = false;
            for entry in args.envs() {
                env_count += 1;
                if entry.key() == b"CARBYNE_CHILD_KEY" && entry.value() == Some(&b"hello_8_1"[..]) {
                    saw_key = true;
                }
            }

            if env_count != 1 || !saw_key {
                return 94;
            }

            // Verify `current_dir` was switched into the temporary directory containing `cwd_marker`!
            let Ok(cwd_cap) = carbyne_io::open_dir_sync(DirFd::CWD, b".", ResolveFlags::NONE)
            else {
                return 95;
            };

            let carbyne_io::RawIoHandle::OsFd(cwd_fd) = cwd_cap.raw_handle() else {
                return 96;
            };

            if carbyne_io::unlink_at_sync(
                DirFd::from_fd(cwd_fd),
                LeafName::from_cstr(c"cwd_marker").unwrap(),
                carbyne_path::UnlinkFlags::NONE,
            )
            .is_err()
            {
                return 97;
            }

            return 7;
        }

        if mode == b"env-override-parent" {
            // Intermediate child with controlled 2-key env (`CARBYNE_OVERRIDE=from_parent`, `CARBYNE_BASE=keep_me`)
            // that spawns `env-override-leaf` using BOTH `inherit_env_from(args)` and `with_env(...)`.
            let Ok(mut map) =
                MemoryMap::with_config(256 * 1024, MapConfig::for_page_size(args.page_size()))
            else {
                return 101;
            };

            let mut scratch = map.arena();
            let leaf_argv: &[&[u8]] = &[b"carbyne_child", b"--child-mode", b"env-override-leaf"];
            let overrides: &[&[u8]] = &[b"CARBYNE_OVERRIDE=from_child"];
            let cmd = ProcessCommand::new(ExecutableSpec::Path(self_exe_path(&args)), leaf_argv)
                .with_env(overrides)
                .inherit_env_from(args)
                .stdin(StdioSpec::Null)
                .stdout(StdioSpec::Null)
                .stderr(StdioSpec::Null);
            let Ok(mut spawned) = cmd.spawn_in(&mut scratch) else {
                return 102;
            };

            loop {
                match spawned.child.try_wait() {
                    Ok(Some(ExitStatus::Exited(c))) => return c,
                    Ok(Some(_)) | Err(_) => return 103,
                    Ok(None) => core::hint::spin_loop(),
                }
            }
        }

        if mode == b"env-override-leaf" {
            let mut ov_matches = 0usize;
            let mut saw_child_val = false;
            let mut saw_base = false;

            for entry in args.envs() {
                if entry.key() == b"CARBYNE_OVERRIDE" {
                    ov_matches += 1;
                    if entry.value() == Some(&b"from_child"[..]) {
                        saw_child_val = true;
                    }
                } else if entry.key() == b"CARBYNE_BASE" && entry.value() == Some(&b"keep_me"[..]) {
                    saw_base = true;
                }
            }

            return if ov_matches == 1 && saw_child_val && saw_base {
                9
            } else {
                104
            };
        }

        if mode == b"hang" {
            // Verify child inherited an unblocked signal mask (`SIGTERM` unblocked!) even when parent
            // masked async signals, notify parent on stdout, and block on stdin until `SIGTERM`.
            let _ = carbyne_sys::write_stdout_all(b"HANG_READY\n");
            let mut sink = [0u8; 16];
            loop {
                match carbyne_sys::os::fs::read(Fd::STDIN, &mut sink) {
                    Ok(0) => {
                        // Stdin closed without signal: wait briefly via sleep-like pipe read? Keep open in parent!
                        return 98;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => return 99,
                }
            }
        }

        90
    }

    // ============================================================================
    // Gate 3: Live Linux `signalfd4` + `clone3(CLONE_PIDFD)` + `execveat` Across Tiers 1–3
    // ============================================================================

    #[cfg(not(miri))]
    #[allow(clippy::too_many_lines)]
    fn verify_live_signals_and_processes_tier(
        args: ProcessArgs,
        clock: OsClock,
        #[cfg(target_os = "linux")] cap_mask: KernelCapMask,
        tier_idx: usize,
        allow_enosys: bool,
    ) -> bool {
        #[cfg(target_os = "macos")]
        let fds_before = carbyne_sys::os::darwin::open_fd_count().ok();

        let page_size = args.page_size();
        let Ok(mut map) =
            MemoryMap::with_config(8 * 1024 * 1024, MapConfig::for_page_size(page_size))
        else {
            fail(60, b"MemoryMap failed");
        };

        let mut arena = map.arena();
        let Ok(mut scratch) = arena.split(512 * 1024, carbyne_alloc::Align::PAGE_4K) else {
            fail(61, b"split scratch failed");
        };

        let Ok(pool_val) = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(16, 4096)) else {
            fail(62, b"IoPool failed");
        };

        let Ok(pool) = arena.alloc_val(pool_val) else {
            fail(63, b"alloc IoPool failed");
        };

        let pool: &_ = pool;

        let mut scfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x8181));
        scfg.register_debug_root = false;
        #[cfg(target_os = "linux")]
        let rcfg = OsReactorConfig::new(scfg, TimerPrecision::Precise).with_cap_mask(cap_mask);
        #[cfg(target_os = "macos")]
        let rcfg = OsReactorConfig::new(scfg, TimerPrecision::Precise);

        let mut reactor = match OsReactor::new_in(&mut arena, clock, rcfg) {
            Ok(r) => r,
            Err(carbyne_runtime::RuntimeError::UnsupportedKernel) if allow_enosys => return false,
            Err(_) => fail(64, b"OsReactor::new_in failed"),
        };

        let _ = reactor.register_io_pool(pool);
        let ctx = reactor.ctx();

        // 1. Live `SignalCap::open_masked` (`SIGUSR1 | SIGUSR2 | SIGTERM`, also blocking `SIGTERM`
        // on the parent so Test D verifies child sigmask reset):
        let Ok(sig_mask) = SignalSet::empty()
            .with(Signal::SIGUSR1)
            .and_then(|s| s.with(Signal::SIGUSR2))
            .and_then(|s| s.with(Signal::SIGTERM))
        else {
            fail(65, b"SignalSet build failed");
        };

        let (sig_cap, saved_sigmask) =
            match carbyne_runtime::signal::SignalCap::open_masked(sig_mask) {
                Ok(pair) => pair,
                Err(e) if allow_enosys && e.kind() == ErrorKind::Unsupported => return false,
                Err(_) => fail(66, b"SignalCap::open_masked failed"),
            };

        // Queue 2 signals to calling thread BEFORE polling reactor -> batch reaped in 1 CQE!
        if send_signal_to_calling_thread(Signal::SIGUSR1).is_err()
            || send_signal_to_calling_thread(Signal::SIGUSR2).is_err()
        {
            restore_signals(saved_sigmask);
            fail(67, b"send_signal_to_calling_thread failed");
        }

        let sig_verified: &_ = arena
            .alloc_val(Cell::new(false))
            .unwrap_or_else(|_| fail(68, b"alloc sig_verified failed"));
        let sig_cap_ref: &_ = arena
            .alloc_val(sig_cap)
            .unwrap_or_else(|_| fail(69, b"alloc sig_cap failed"));

        let _ = reactor.spawn(async move {
            let Some(buf) = pool.acquire_one() else {
                fail(70, b"acquire buf for SignalCap failed");
            };

            let (b_res, buf) = sig_cap_ref.recv_batch(ctx, buf, None).await;
            let Ok(cnt) = b_res else {
                fail(71, b"live SignalCap::recv_batch failed");
            };

            let mut infos = [SignalInfo {
                signal: Signal::SIGINT,
            }; 4];

            let dec = carbyne_runtime::signal::SignalCap::decode_batch(buf.as_slice(), &mut infos);
            if dec != cnt || dec < 1 {
                fail(72, b"live SignalCap::decode_batch count mismatch");
            }

            // Standard signals (`1..31`) coalesce duplicates per signo, so `USR1` + `USR2` == 2 records!
            if dec != 2 {
                fail(73, b"live SignalCap coalesced count mismatch");
            }

            // Verify `recv_one` timeout cancellation (`TimedOut`) on live `signalfd`:
            let dl = Deadline::at(
                clock
                    .now()
                    .saturating_add(Duration::from_millis_saturating(3)),
            );

            let (to_res, buf2) = sig_cap_ref.recv_one(ctx, buf, Some(dl)).await;
            drop(buf2);
            if !to_res.is_err_and(|e| e.kind() == ErrorKind::TimedOut) {
                fail(74, b"expected TimedOut on idle live SignalCap::recv_one");
            }

            sig_verified.set(true);
        });

        if reactor.run_until_done().is_err() || !sig_verified.get() {
            restore_signals(saved_sigmask);
            fail(75, b"live SignalCap reactor run failed");
        }

        // 2. Live `ProcessCommand` (`clone3(CLONE_PIDFD)` + `execveat` + pipes + `pidfd_send_signal`):
        let self_exe: &[u8] = self_exe_path(&args);
        let proc_done: &_ = arena
            .alloc_val(Cell::new(false))
            .unwrap_or_else(|_| fail(76, b"alloc proc_done failed"));

        // Prepare temporary directory `/tmp/carbyne_proc_8_1_<pid>` for `current_dir` & `AtDir` tests:
        let mut dir_buf_mem = [core::mem::MaybeUninit::uninit(); 64];
        let mut dir_name = ByteBuf::from_uninit_slice(&mut dir_buf_mem);
        let _ = core::fmt::write(
            &mut dir_name,
            format_args!(
                "/tmp/carbyne_p81_{}_{}",
                carbyne_sys::os::process::current_pid(),
                tier_idx
            ),
        );

        let mut lbuf = [0u8; 64];
        let dir_leaf = dir_name
            .as_bytes()
            .strip_prefix(b"/tmp/")
            .and_then(|b| {
                let l = b.len().min(63);
                lbuf[..l].copy_from_slice(&b[..l]);
                lbuf[l] = 0;
                core::ffi::CStr::from_bytes_until_nul(&lbuf[..=l]).ok()
            })
            .and_then(LeafName::from_cstr)
            .unwrap_or_else(|| fail(77, b"invalid p81 dir leaf"));
        let dir_mode = FileMode::from_bits(0o700).unwrap_or(FileMode::PRIVATE_FILE);
        if let Ok(tmp) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let carbyne_io::RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ = carbyne_io::unlink_at_sync(
                DirFd::from_fd(tfd),
                dir_leaf,
                carbyne_path::UnlinkFlags::REMOVEDIR,
            );
            let _ = carbyne_io::mkdir_at_sync(DirFd::from_fd(tfd), dir_leaf, dir_mode);
            let _ = carbyne_sys::os::fs::close(tfd);
        }
        let Ok(work_dir_cap) =
            carbyne_io::open_dir_sync(DirFd::CWD, dir_name.as_bytes(), ResolveFlags::NONE)
        else {
            restore_signals(saved_sigmask);
            fail(77, b"open_dir_sync work_dir failed");
        };

        let work_dir_ref: &_ = arena
            .alloc_val(work_dir_cap)
            .unwrap_or_else(|_| fail(78, b"alloc work_dir_cap failed"));

        // Open `/proc/self/exe` as an `O_RDONLY | O_CLOEXEC` `FileCap` on Linux to test `ExecutableSpec::File` (`AT_EMPTY_PATH`)!
        #[cfg(target_os = "linux")]
        let self_file_cap: &FileCap = {
            let f_cell: &_ = arena
                .alloc_val(Cell::new(None::<FileCap>))
                .unwrap_or_else(|_| fail(79, b"alloc f_cell failed"));
            let Ok(root_dir) = carbyne_io::open_dir_sync(DirFd::CWD, b"/", ResolveFlags::NONE)
            else {
                restore_signals(saved_sigmask);
                fail(79, b"open_dir_sync / failed");
            };
            let root_ref: &_ = arena
                .alloc_val(root_dir)
                .unwrap_or_else(|_| fail(79, b"alloc root_dir failed"));

            let _ = reactor.spawn(async move {
                let Some(b) = pool.acquire_one() else {
                    return;
                };

                let Ok(how) = OpenHow::read_only().with_resolve(ResolveFlags::NONE) else {
                    drop(b);
                    return;
                };

                let (fo, b2) = ctx
                    .open_file_at(root_ref, self_exe, how, None, b, None)
                    .await;
                if let Ok(fc) = fo {
                    f_cell.set(Some(fc));
                }

                // Also create `cwd_marker` inside `work_dir_ref`!
                let c_how = OpenHow::create_read_write(FileMode::PRIVATE_FILE);
                let (mo, b3) = ctx
                    .open_file_at(work_dir_ref, b"cwd_marker", c_how, None, b2, None)
                    .await;
                drop(b3);
                if let Ok(mf) = mo {
                    let _ = ctx.close_raw(mf.into_raw(), None).await;
                }
            });

            let _ = reactor.run_until_done();
            let f_slot = f_cell.take();
            let Some(fc) = f_slot.and_then(|fc| arena.alloc_val(fc).ok().map(|r| &*r)) else {
                restore_signals(saved_sigmask);
                fail(80, b"opening /proc/self/exe as FileCap failed");
            };
            fc
        };

        #[cfg(target_os = "macos")]
        {
            let _ = reactor.spawn(async move {
                let Some(b) = pool.acquire_one() else {
                    return;
                };
                let c_how = carbyne_path::OpenHow::create_read_write(FileMode::PRIVATE_FILE);
                let (mo, b2) = ctx
                    .open_file_at(work_dir_ref, b"cwd_marker", c_how, None, b, None)
                    .await;
                drop(b2);
                if let Ok(mf) = mo {
                    let _ = ctx.close_raw(mf.into_raw(), None).await;
                }
            });
            let _ = reactor.run_until_done();
        }

        // Test A: Non-existent binary via `spawn_in` returns `SpawnError::Os` (`ErrorKind::NotFound`).
        let missing_cmd = ProcessCommand::new(
            ExecutableSpec::Path(b"/nonexistent/carbyne_missing_8_1"),
            &[b"missing"],
        );

        if !matches!(
            missing_cmd.spawn_in(&mut scratch),
            Err(SpawnError::Os(e)) if e.kind() == ErrorKind::NotFound
        ) {
            restore_signals(saved_sigmask);
            fail(
                81,
                b"expected ENOENT from O_CLOEXEC status pipe on missing binary",
            );
        }

        // Test B: `ExecutableSpec::File(&self_file_cap)` (`execveat(..., AT_EMPTY_PATH)`) + `spawn_async_in`
        // + piped `stdin` -> uppercase `stdout` + `stderr` + `ExitStatus::Exited(0)`!
        let _ = reactor.spawn(async move {
            let Some(buf) = pool.acquire_one() else {
                fail(83, b"acquire buf for spawn_async_in failed");
            };

            let echo_argv: &[&[u8]] = &[b"carbyne_child", b"--child-mode", b"echo"];
            #[cfg(target_os = "linux")]
            let echo_spec = ExecutableSpec::File(self_file_cap);
            #[cfg(target_os = "macos")]
            let echo_spec = ExecutableSpec::Path(self_exe);
            let echo_cmd = ProcessCommand::new(echo_spec, echo_argv)
                .stdin(StdioSpec::Piped)
                .stdout(StdioSpec::Piped)
                .stderr(StdioSpec::Piped);

            let (spawn_res, mut buf) = echo_cmd.spawn_async_in(ctx, &mut scratch, buf, None).await;
            let Ok(mut spawned) = spawn_res else {
                fail(84, b"spawn_async_in AT_EMPTY_PATH echo failed");
            };

            let (Some(child_in), Some(child_out), Some(child_err)) = (
                spawned.stdin.take(),
                spawned.stdout.take(),
                spawned.stderr.take(),
            ) else {
                fail(85, b"missing piped stdio caps");
            };

            buf.clear();
            let _ = buf.put_slice(b"carbyne pidfd + execveat rocks!");
            let (wr, b2) = child_in.write_all(ctx, buf, None).await;
            buf = b2;
            if wr.is_err() {
                fail(86, b"child_in.write_all failed");
            }

            // Close `child_in` so child sees `EOF`!
            drop(child_in);

            let mut out_bytes = [core::mem::MaybeUninit::uninit(); 128];
            let mut out_bb = ByteBuf::from_uninit_slice(&mut out_bytes);
            let (or, b3) = child_out.read_until_eof(ctx, buf, &mut out_bb, None).await;
            buf = b3;
            if or != Ok(31) || out_bb.as_bytes() != b"CARBYNE PIDFD + EXECVEAT ROCKS!" {
                fail(87, b"child_out uppercase echo mismatch");
            }

            let mut err_bytes = [core::mem::MaybeUninit::uninit(); 64];
            let mut err_bb = ByteBuf::from_uninit_slice(&mut err_bytes);
            let (er, b4) = child_err.read_until_eof(ctx, buf, &mut err_bb, None).await;
            buf = b4;
            if er != Ok(15) || err_bb.as_bytes() != b"CHILD_STDERR_OK" {
                fail(88, b"child_err output mismatch");
            }

            if spawned.child.wait(ctx, None).await != Ok(ExitStatus::Exited(0)) {
                fail(89, b"echo child ExitStatus != Exited(0)");
            }

            // Test C: Clean-room `with_env` + `current_dir(&work_dir_ref)` + `StdioSpec::Null`:
            let env_argv: &[&[u8]] = &[b"carbyne_child", b"--child-mode", b"env-cwd"];
            let env_slice: &[&[u8]] = &[b"CARBYNE_CHILD_KEY=hello_8_1"];
            let env_cmd = ProcessCommand::new(ExecutableSpec::Path(self_exe), env_argv)
                .with_env(env_slice)
                .current_dir(work_dir_ref)
                .stdin(StdioSpec::Null)
                .stdout(StdioSpec::Null)
                .stderr(StdioSpec::Null);
            let (env_res, b5) = env_cmd.spawn_async_in(ctx, &mut scratch, buf, None).await;
            buf = b5;
            let Ok(mut env_child) = env_res else {
                fail(90, b"spawn_async_in env-cwd failed");
            };

            if env_child.child.wait(ctx, None).await != Ok(ExitStatus::Exited(7)) {
                fail(91, b"env-cwd child ExitStatus != Exited(7)");
            }

            // Test C2: `inherit_env_from` + `with_env` key override deduplication:
            let ov_parent_argv: &[&[u8]] =
                &[b"carbyne_child", b"--child-mode", b"env-override-parent"];
            let ov_parent_env: &[&[u8]] =
                &[b"CARBYNE_OVERRIDE=from_parent", b"CARBYNE_BASE=keep_me"];
            let ov_parent_cmd = ProcessCommand::new(ExecutableSpec::Path(self_exe), ov_parent_argv)
                .with_env(ov_parent_env)
                .stdin(StdioSpec::Null)
                .stdout(StdioSpec::Null)
                .stderr(StdioSpec::Null);
            let (ov_res, b_ov) = ov_parent_cmd
                .spawn_async_in(ctx, &mut scratch, buf, None)
                .await;
            buf = b_ov;
            let Ok(mut ov_child) = ov_res else {
                fail(91, b"spawn_async_in env-override-parent failed");
            };

            if ov_child.child.wait(ctx, None).await != Ok(ExitStatus::Exited(9)) {
                fail(91, b"env-override-parent ExitStatus != Exited(9)");
            }

            // Test C3: Dropping an unpolled `spawn_async_in` future closes `err_rx`, kills & reaps child,
            // and returns `IoBuf` to `pool` without leak:
            {
                let cancel_argv: &[&[u8]] = &[b"carbyne_child", b"--child-mode", b"hang"];
                let cancel_cmd = ProcessCommand::new(ExecutableSpec::Path(self_exe), cancel_argv)
                    .stdin(StdioSpec::Piped)
                    .stdout(StdioSpec::Null)
                    .stderr(StdioSpec::Null);
                let unpolled = cancel_cmd.spawn_async_in(ctx, &mut scratch, buf, None);
                drop(unpolled);
            }

            let Some(reacquired) = pool.acquire_one() else {
                fail(
                    91,
                    b"IoBuf leaked when dropping unpolled spawn_async_in future",
                );
            };

            buf = reacquired;

            // Test D: Hang child + `wait` `Deadline` timeout (`ASYNC_CANCEL` on `POLL_ADD`) +
            // `pidfd_send_signal(SIGTERM)` -> `ExitStatus::Signaled(Signal::SIGTERM)`!
            let hang_argv: &[&[u8]] = &[b"carbyne_child", b"--child-mode", b"hang"];
            let hang_cmd = ProcessCommand::new(ExecutableSpec::Path(self_exe), hang_argv)
                .stdin(StdioSpec::Piped)
                .stdout(StdioSpec::Piped)
                .stderr(StdioSpec::Null);
            let (hang_res, b6) = hang_cmd.spawn_async_in(ctx, &mut scratch, buf, None).await;
            buf = b6;
            let Ok(mut hang_spawned) = hang_res else {
                fail(92, b"spawn_async_in hang failed");
            };

            let Some(hang_out) = hang_spawned.stdout.take() else {
                fail(93, b"hang stdout missing");
            };

            // Wait for child to print `"HANG_READY\n"`!
            let (hr, b7) = hang_out.read_some(ctx, buf, None).await;
            drop(b7);
            if hr != Ok(11) {
                fail(94, b"hang child did not print HANG_READY");
            }

            if hang_spawned.child.try_wait() != Ok(None) {
                fail(95, b"hang child exited prematurely");
            }

            let short_dl = Deadline::at(
                clock
                    .now()
                    .saturating_add(Duration::from_millis_saturating(3)),
            );

            if !hang_spawned
                .child
                .wait(ctx, Some(short_dl))
                .await
                .is_err_and(|e| e.kind() == ErrorKind::TimedOut)
            {
                fail(96, b"expected TimedOut on live ChildProcess::wait");
            }

            if hang_spawned.child.send_signal(Signal::SIGTERM).is_err() {
                fail(97, b"ChildProcess::send_signal(SIGTERM) failed");
            }

            if hang_spawned.child.wait(ctx, None).await != Ok(ExitStatus::Signaled(Signal::SIGTERM))
            {
                fail(
                    98,
                    b"expected ExitStatus::Signaled(SIGTERM) after pidfd_send_signal",
                );
            }

            drop(hang_spawned.stdin.take());
            drop(hang_out);
            proc_done.set(true);
        });

        let run_ok = reactor.run_until_done().is_ok() && proc_done.get();
        restore_signals(saved_sigmask);
        if let Ok(tmp) = carbyne_io::open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let carbyne_io::RawIoHandle::OsFd(tfd) = tmp.into_raw()
        {
            let _ = carbyne_io::unlink_at_sync(
                DirFd::from_fd(tfd),
                dir_leaf,
                carbyne_path::UnlinkFlags::REMOVEDIR,
            );
            let _ = carbyne_sys::os::fs::close(tfd);
        }

        if !run_ok {
            fail(99, b"live ProcessCommand reactor run failed");
        }

        // M3 cancellation & zombie-free stress check: spawn 200 short-lived & hanging children,
        // cancel in-flight `wait()` futures mid-flight, reap cleanly, and verify 0 fd leaks!
        #[cfg(target_os = "macos")]
        {
            let stress_ok: &_ = arena
                .alloc_val(Cell::new(false))
                .unwrap_or_else(|_| fail(112, b"alloc stress_ok failed"));
            let mut stress_scratch_map =
                MemoryMap::with_config(256 * 1024, MapConfig::for_page_size(args.page_size()))
                    .unwrap_or_else(|_| fail(113, b"stress scratch map failed"));
            let _ = reactor.spawn(async move {
                let exit_argv: &[&[u8]] = &[b"carbyne_child", b"--child-mode", b"exit-42"];
                let hang_argv: &[&[u8]] = &[b"carbyne_child", b"--child-mode", b"hang"];
                for i in 0u32..200 {
                    let mut stress_scratch = stress_scratch_map.arena();
                    if i % 4 == 0 {
                        // Spawn hanging child, cancel its `wait()` via immediate deadline, kill + reap!
                        let cmd = ProcessCommand::new(ExecutableSpec::Path(self_exe), hang_argv)
                            .stdin(StdioSpec::Piped)
                            .stdout(StdioSpec::Null)
                            .stderr(StdioSpec::Null);
                        let Ok(mut sp) = cmd.spawn_in(&mut stress_scratch) else {
                            return;
                        };
                        let dl = Deadline::after(ctx.now(), Duration::from_micros_saturating(50));
                        let _ = sp.child.wait(ctx, dl).await;
                        let _ = sp.child.send_signal(Signal::SIGKILL);
                        let Ok(ExitStatus::Signaled(Signal::SIGKILL)) =
                            sp.child.wait(ctx, None).await
                        else {
                            return;
                        };
                        // Reaped handle must reject subsequent `send_signal` (cannot hit recycled PID).
                        if !sp
                            .child
                            .send_signal(Signal::SIGTERM)
                            .is_err_and(|e| e.kind() == ErrorKind::NotFound)
                        {
                            return;
                        }
                    } else {
                        // Spawn fast-exiting child (`exit-42`) to exercise both live & zombie ESRCH `EVFILT_PROC`!
                        let cmd = ProcessCommand::new(ExecutableSpec::Path(self_exe), exit_argv)
                            .stdin(StdioSpec::Null)
                            .stdout(StdioSpec::Null)
                            .stderr(StdioSpec::Null);
                        let Ok(mut sp) = cmd.spawn_in(&mut stress_scratch) else {
                            return;
                        };
                        if sp.child.wait(ctx, None).await != Ok(ExitStatus::Exited(42)) {
                            return;
                        }
                    }
                }
                stress_ok.set(true);
            });
            if reactor.run_until_done().is_err() || !stress_ok.get() {
                fail(114, b"200-child cancellation/reap stress check failed");
            }
        }

        drop(reactor);
        if pool.available() != pool.capacity() {
            fail(115, b"IoPool buffer leaked in process_signal_cli_os_suite");
        }
        let _ = sig_cap_ref;
        let _ = work_dir_ref;
        #[cfg(target_os = "macos")]
        {
            // Close owned `sig_cap_ref` and `work_dir_ref`? They live in `arena` (no Drop); close raw handles
            // before comparing `open_fd_count`!
            if let carbyne_io::RawIoHandle::OsFd(sfd) = sig_cap_ref.raw_handle() {
                let _ = carbyne_sys::os::fs::close(sfd);
            }
            if let carbyne_io::RawIoHandle::OsFd(wfd) = work_dir_ref.raw_handle() {
                let _ = carbyne_sys::os::fs::close(wfd);
            }
            if let (Some(before), Ok(after)) =
                (fds_before, carbyne_sys::os::darwin::open_fd_count())
                && before != after
            {
                fail(116, b"open fd count leaked in process_signal_cli_os_suite");
            }
        }

        if pool.available() != pool.capacity() {
            fail(100, b"IoPool lease leak in process_signal_cli_suite!");
        }

        true
    }

    #[cfg(not(miri))]
    #[allow(clippy::too_many_lines)]
    fn verify_parallel_swarm_determinism(args: ProcessArgs, clock: OsClock) {
        use core::sync::atomic::{AtomicU32, Ordering};

        let page_size = args.page_size();
        let base = Seed::from_u64(0x8181_9999);
        let mut cfg = SwarmCampaignConfig::new(base, 24);
        cfg.arena_bytes = 6 * 1024 * 1024;
        cfg.aslr_canary_every = 8;

        let Ok(seq_sum) = SwarmRunner::run_campaign(cfg, |arena, s, prof, filt| {
            carbyne_sim::cli::run_reference_cluster_seed(arena, s, prof, filt, 3, 2, 15)
        }) else {
            fail(105, b"sequential SwarmRunner::run_campaign failed");
        };

        let par_ticks = AtomicU32::new(0);
        let on_par_prog = |p: &SwarmProgress| {
            if p.seeds_completed == 0 || p.seeds_completed > p.seed_count {
                fail(106, b"invalid parallel SwarmProgress bounds");
            }

            let _ = par_ticks.fetch_add(1, Ordering::Relaxed);
        };

        let par_rep = SwarmProgressReporter {
            clock: &clock,
            interval: Duration::NANOSECOND,
            on_progress: &on_par_prog,
        };

        let Ok(par_sum) = SwarmRunner::run_campaign_parallel_with_progress(
            cfg,
            4,
            page_size,
            |arena, s, prof, filt| {
                carbyne_sim::cli::run_reference_cluster_seed(arena, s, prof, filt, 3, 2, 15)
            },
            Some(par_rep),
        ) else {
            fail(
                106,
                b"parallel SwarmRunner::run_campaign_parallel_with_progress failed",
            );
        };

        if par_ticks.load(Ordering::Relaxed) == 0
            || seq_sum.campaign_digest != par_sum.campaign_digest
            || seq_sum.canaries_verified != par_sum.canaries_verified
            || seq_sum.watermarks.total_events != par_sum.watermarks.total_events
        {
            fail(
                107,
                b"run_campaign_parallel_with_progress digest or watermarks diverged!",
            );
        }

        // End-to-end subprocess check invoking `sim_run_cli` with `--stats-every 1ms`:
        let Ok(mut map) = MemoryMap::with_config(512 * 1024, MapConfig::for_page_size(page_size))
        else {
            fail(108, b"MemoryMap for sim_run_cli subprocess failed");
        };

        let mut scratch = map.arena();
        let sim_argv: &[&[u8]] = &[
            b"carbyne_sim",
            b"-f",
            b"-n",
            b"16",
            b"-j",
            b"2",
            b"--chaos-ms",
            b"15",
            b"--stats-every",
            b"1ms",
        ];

        let sim_env: &[&[u8]] = &[b"CARBYNE_TEST_SIM_CLI=1"];
        let cmd = ProcessCommand::new(ExecutableSpec::Path(self_exe_path(&args)), sim_argv)
            .with_env(sim_env)
            .stdin(StdioSpec::Null)
            .stdout(StdioSpec::Piped)
            .stderr(StdioSpec::Null);
        if let Ok(mut spawned) = cmd.spawn_in(&mut scratch)
            && let Some(out_pipe) = spawned.stdout.take()
        {
            let carbyne_io::RawIoHandle::OsFd(rfd) = out_pipe.into_raw() else {
                fail(108, b"expected OsFd stdout pipe");
            };

            // Drain child stdout all the way to EOF (`Ok(0)`) so closing `rfd` never sends `SIGPIPE`
            // when debug builds emit >4 KiB of 1ms progress lines!
            let mut head_buf = [0u8; 2048];
            let mut head_len = 0usize;
            let mut tail_buf = [0u8; 2048];
            let mut tail_len = 0usize;
            let mut chunk = [0u8; 512];

            loop {
                match carbyne_sys::os::fs::read(rfd, &mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let bytes = chunk.get(..n).unwrap_or(&[]);
                        if head_len < head_buf.len() {
                            let copy_n = (head_buf.len() - head_len).min(bytes.len());
                            if let Some(d) = head_buf.get_mut(head_len..head_len + copy_n)
                                && let Some(s) = bytes.get(..copy_n)
                            {
                                d.copy_from_slice(s);
                            }

                            head_len += copy_n;
                        }

                        if bytes.len() >= tail_buf.len() {
                            if let Some(s) = bytes.get(bytes.len() - tail_buf.len()..) {
                                tail_buf.copy_from_slice(s);
                                tail_len = tail_buf.len();
                            }
                        } else {
                            let keep = (tail_buf.len() - bytes.len()).min(tail_len);
                            if keep > 0 {
                                tail_buf.copy_within(tail_len - keep..tail_len, 0);
                            }

                            if let Some(d) = tail_buf.get_mut(keep..keep + bytes.len()) {
                                d.copy_from_slice(bytes);
                            }

                            tail_len = keep + bytes.len();
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }

            let _ = carbyne_sys::os::fs::close(rfd);
            loop {
                match spawned.child.try_wait() {
                    Ok(Some(ExitStatus::Exited(0))) => break,
                    Ok(Some(_)) | Err(_) => fail(109, b"sim_run_cli child exited non-zero"),
                    Ok(None) => core::hint::spin_loop(),
                }
            }

            let head_str = parse_utf8(head_buf.get(..head_len).unwrap_or(&[])).unwrap_or("");
            let tail_str = parse_utf8(tail_buf.get(..tail_len).unwrap_or(&[])).unwrap_or("");
            if !head_str.contains("carbyne_sim [") || !tail_str.contains("carbyne_sim ok |") {
                fail(
                    109,
                    b"sim_run_cli child missing periodic progress or final summary",
                );
            }
        }

        #[cfg(target_os = "linux")]
        let _ = AuxKey::EXECFN;
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        if args.env(b"CARBYNE_TEST_SIM_CLI") == Some(b"1") {
            return sim_run_cli(args);
        }

        let mut iter = args.args().skip(1);
        let mut allow_enosys = false;
        #[cfg(target_os = "linux")]
        let mut quick_vm = false;

        while let Some(arg) = iter.next() {
            if arg == b"--child-mode" {
                let Some(mode) = iter.next() else {
                    return 89;
                };

                return run_child_mode(mode, args);
            }

            if arg == b"--allow-enosys" {
                allow_enosys = true;
                #[cfg(target_os = "linux")]
                {
                    quick_vm = true;
                }
            } else if arg == b"--quick-vm" {
                #[cfg(target_os = "linux")]
                {
                    quick_vm = true;
                }
            }
        }

        let clock = OsClock::from_args(args);
        #[cfg(target_os = "linux")]
        {
            let tiers = if quick_vm {
                &[KernelCapMask::ALL, KernelCapMask::TIER3_BASELINE][..]
            } else {
                &[
                    KernelCapMask::ALL,
                    KernelCapMask::TIER2_MODERN_LTS,
                    KernelCapMask::TIER3_BASELINE,
                ][..]
            };

            for (idx, &mask) in tiers.iter().enumerate() {
                if !verify_live_signals_and_processes_tier(args, clock, mask, idx, allow_enosys) {
                    break;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = verify_live_signals_and_processes_tier(args, clock, 0, allow_enosys);
        }

        if !allow_enosys {
            verify_parallel_swarm_determinism(args, clock);
        }

        let _ = carbyne_sys::write_stdout_all(b"process_signal_cli_os_suite ok\n");
        0
    }
}

#[cfg(all(any(target_os = "linux", target_os = "macos"), not(miri)))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    os_tests::run(args)
}

#[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(miri))))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"process_signal_cli_os_suite skipped\n");
    0
}

carbyne_sys::entry!(main);
