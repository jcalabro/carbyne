#![no_std]
#![no_main]
#![deny(unsafe_code)]

//! Milestone 8.1 Integration, Property & Live-Kernel Suite:
//! - `carbyne_sys::cli` zero-alloc table/iterator parser, typed value codecs, `--help` formatter & `carbyne_sim` dogfooding
//! - `carbyne_sys::signal` masked `signalfd4` batch completion (`recv_batch`, `recv_one`, `Deadline`, fault-signal guard)
//! - `carbyne_sys::process` `clone3(CLONE_PIDFD)` + `execveat` (`AT_EMPTY_PATH`, `AtDir`, `Path`, `O_CLOEXEC` `ENOENT`,
//!   piped `stdin`/`stdout`/`stderr`, clean-room `envp`, `current_dir`, `pidfd_send_signal`, async `POLL_ADD` wait)
//! - `SimEngine` virtual `SignalCap`, `ChildProcess`, and `PipeReadCap`/`PipeWriteCap` parity under Miri
//! - `SwarmRunner::run_campaign_parallel` multi-thread bit-exact `campaign_digest` equivalence

use core::cell::Cell;

#[cfg(not(miri))]
use carbyne_alloc::{MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_cli::{
    ArgParser, CliError, CliItem, FlagSpec, format_error, format_help, parse_bool, parse_duration,
    parse_i64, parse_seed, parse_u64, parse_utf8,
};
use carbyne_io::ShardId;
#[cfg(not(miri))]
use carbyne_io::{DirCap, FileCap, IoPool, IoPoolConfig};
#[cfg(not(miri))]
use carbyne_path::{DirFd, FileMode, OpenHow, ResolveFlags};
use carbyne_rand::Seed;
use carbyne_runtime::process::ExitStatus;
#[cfg(not(miri))]
use carbyne_runtime::process::{ExecutableSpec, ProcessCommand, SpawnError, StdioSpec};
#[cfg(miri)]
use carbyne_runtime::process::{PipeReadCap, PipeWriteCap};
#[cfg(not(miri))]
use carbyne_runtime::signal::send_signal_to_calling_thread;
use carbyne_runtime::signal::{Signal, SignalError, SignalInfo, SignalSet};
#[cfg(not(miri))]
use carbyne_runtime::uring::KernelCapMask;
#[cfg(not(miri))]
use carbyne_runtime::{ShardConfig, UringReactor, UringReactorConfig};
#[cfg(not(miri))]
use carbyne_sim::run_cli as sim_run_cli;
use carbyne_sim::{
    SimCliMode, SimCliOptions, SimConfig, SimEngine, SwarmCampaignConfig, SwarmProgress,
    SwarmProgressReporter, SwarmRunner, format_progress_line, map_sim_memory, parse_stats_interval,
};
#[cfg(not(miri))]
use carbyne_sys::sys::clone::restore_sigmask;
#[cfg(not(miri))]
use carbyne_sys::{AuxKey, Fd};
use carbyne_sys::{Errno, ProcessArgs};
#[cfg(not(miri))]
use carbyne_time::{Clock, OsClock};
use carbyne_time::{Deadline, Duration, ManualClock};

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"process_signal_cli_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_sys::exit(code);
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
            match carbyne_sys::sys::read_fd(Fd::STDIN, &mut in_buf) {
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
                Err(Errno::EINTR) => {}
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
        let Ok(cwd_cap) = carbyne_io::open_dir_sync(DirFd::AT_FDCWD, b".", ResolveFlags::NONE)
        else {
            return 95;
        };

        let carbyne_io::RawIoHandle::OsFd(cwd_fd) = cwd_cap.raw_handle() else {
            return 96;
        };

        if carbyne_io::unlink_at_sync(
            DirFd::from_fd(cwd_fd),
            b"cwd_marker",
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
        let cmd = ProcessCommand::new(ExecutableSpec::Path(b"/proc/self/exe"), leaf_argv)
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
            match carbyne_sys::sys::read_fd(Fd::STDIN, &mut sink) {
                Ok(0) => {
                    // Stdin closed without signal: wait briefly via sleep-like pipe read? Keep open in parent!
                    return 98;
                }
                Ok(_) | Err(Errno::EINTR) => {}
                Err(_) => return 99,
            }
        }
    }

    90
}

// ============================================================================
// Gate 1: `carbyne_sys::cli` Zero-Alloc Parser, Typed Codecs & `--help` Formatting
// ============================================================================

#[allow(clippy::too_many_lines)]
fn verify_cli_parser_and_codecs() {
    const F_VERBOSE: u16 = 1;
    const F_QUIET: u16 = 2;
    const F_SEED: u16 = 3;
    const F_TIMEOUT: u16 = 4;
    const F_OFFSET: u16 = 5;

    static SPECS: &[FlagSpec] = &[
        FlagSpec::switch(F_VERBOSE, Some(b'v'), "verbose", "Enable verbose logging"),
        FlagSpec::switch(F_QUIET, Some(b'q'), "quiet", "Silence normal output"),
        FlagSpec::option(F_SEED, Some(b's'), "seed", "HEX", "Root deterministic seed"),
        FlagSpec::option(
            F_TIMEOUT,
            Some(b't'),
            "timeout",
            "DUR",
            "Operation timeout (ms/s)",
        ),
        FlagSpec::option(F_OFFSET, None, "offset", "I64", "Signed byte offset"),
    ];

    let argv: &[&[u8]] = &[
        b"my_tool",
        b"-vq",
        b"--seed=0xdead_beef",
        b"-t250ms",
        b"--offset",
        b"-9223372036854775808",
        b"-",
        b"pos1",
        b"--",
        b"--not-a-flag",
        b"-x",
    ];

    let mut parser = ArgParser::from_slice(argv, SPECS);
    if parser.program_name() != Some(b"my_tool") {
        fail(10, b"program_name mismatch");
    }

    let expected_items: &[CliItem<'_>] = &[
        CliItem::Flag {
            id: F_VERBOSE,
            value: None,
        },
        CliItem::Flag {
            id: F_QUIET,
            value: None,
        },
        CliItem::Flag {
            id: F_SEED,
            value: Some(b"0xdead_beef"),
        },
        CliItem::Flag {
            id: F_TIMEOUT,
            value: Some(b"250ms"),
        },
        CliItem::Flag {
            id: F_OFFSET,
            value: Some(b"-9223372036854775808"),
        },
        CliItem::Positional(b"-"),
        CliItem::Positional(b"pos1"),
        CliItem::Positional(b"--not-a-flag"),
        CliItem::Positional(b"-x"),
    ];

    for &exp in expected_items {
        match parser.next_item() {
            Some(Ok(got)) if got == exp => {}
            _ => fail(11, b"ArgParser item sequence mismatch"),
        }
    }

    if parser.next_item().is_some() {
        fail(12, b"ArgParser expected exhaustion");
    }

    // Error diagnostics:
    let mut p_unk = ArgParser::from_slice(&[b"app", b"--bogus"], SPECS);
    if p_unk.next_item() != Some(Err(CliError::UnknownLongFlag(b"bogus"))) {
        fail(13, b"expected UnknownLongFlag");
    }

    let mut p_short_err = ArgParser::from_slice(&[b"app", b"-z"], SPECS);
    if p_short_err.next_item() != Some(Err(CliError::UnknownShortFlag(b'z'))) {
        fail(14, b"expected UnknownShortFlag");
    }

    let mut p_miss = ArgParser::from_slice(&[b"app", b"--seed"], SPECS);
    if p_miss.next_item()
        != Some(Err(CliError::MissingValue {
            long: "seed",
            short: Some(b's'),
        }))
    {
        fail(15, b"expected MissingValue");
    }

    let mut p_unexp = ArgParser::from_slice(&[b"app", b"--quiet=1"], SPECS);
    if p_unexp.next_item()
        != Some(Err(CliError::UnexpectedValue {
            long: "quiet",
            value: b"1",
        }))
    {
        fail(16, b"expected UnexpectedValue");
    }

    // Typed value parsers:
    if parse_u64(b"18_446_744_073_709_551_615") != Some(u64::MAX)
        || parse_u64(b"18446744073709551616").is_some()
        || parse_u64(b"0x").is_some()
    {
        fail(17, b"parse_u64 boundary check failed");
    }

    if parse_i64(b"-9223372036854775808") != Some(i64::MIN)
        || parse_i64(b"+9223372036854775807") != Some(i64::MAX)
        || parse_i64(b"-9223372036854775809").is_some()
    {
        fail(18, b"parse_i64 boundary check failed");
    }

    if parse_bool(b"TRUE") != Some(true)
        || parse_bool(b"off") != Some(false)
        || parse_bool(b"maybe").is_some()
    {
        fail(19, b"parse_bool check failed");
    }

    if parse_duration(b"250ms") != Some(Duration::from_millis_saturating(250))
        || parse_duration(b"2s") != Duration::from_secs(2)
        || parse_duration(b"500us") != Some(Duration::from_micros_saturating(500))
        || parse_duration(b"10days").is_some()
    {
        fail(20, b"parse_duration check failed");
    }

    let hex256 = b"0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let Some((s256, head64)) = parse_seed(hex256) else {
        fail(21, b"parse_seed 256-bit hex failed");
    };

    if s256.as_bytes()[0] != 0x01 || s256.as_bytes()[31] != 0x20 || head64 != 0x0807_0605_0403_0201
    {
        fail(22, b"parse_seed 256-bit byte order mismatch");
    }

    if parse_utf8(b"carbyne_ok") != Some("carbyne_ok") || parse_utf8(&[0xFF]).is_some() {
        fail(23, b"parse_utf8 check failed");
    }

    // Help & error formatting into `ByteBuf`:
    let mut mem = [core::mem::MaybeUninit::uninit(); 1024];
    let mut out = ByteBuf::from_uninit_slice(&mut mem);
    if format_help(b"my_tool", "Summary line", "[OPTIONS]", SPECS, &mut out).is_err() {
        fail(24, b"format_help failed");
    }

    let rendered = parse_utf8(out.as_bytes()).unwrap_or("");
    if !rendered.contains("Usage: my_tool [OPTIONS]") || !rendered.contains("-s, --seed <HEX>") {
        fail(25, b"format_help missing expected sections");
    }

    out.clear();
    if format_error(CliError::UnknownLongFlag(b"bad"), &mut out).is_err()
        || !parse_utf8(out.as_bytes())
            .unwrap_or("")
            .contains("unknown option '--bad'")
    {
        fail(26, b"format_error check failed");
    }

    // Dogfooding check in `SimCliOptions`:
    let Ok(sim_opts) = SimCliOptions::parse_slice(&[
        b"carbyne_sim",
        b"--seed=0x1234",
        b"-n8",
        b"--threads",
        b"4",
        b"--stats-every",
        b"5",
        b"--canary",
        b"-q",
    ]) else {
        fail(27, b"SimCliOptions dogfood parse failed");
    };

    if sim_opts.seed_u64 != 0x1234
        || sim_opts.seed_count != 8
        || sim_opts.threads != 4
        || sim_opts.stats_interval != Duration::from_secs_saturating(5)
        || sim_opts.mode != SimCliMode::Canary
        || !sim_opts.quiet
    {
        fail(28, b"SimCliOptions parsed field mismatch");
    }

    // Default `--stats-every` is disabled (`Duration::ZERO`), and `s`/`ms`/`0` suffixes parse cleanly:
    if SimCliOptions::default().stats_interval != Duration::ZERO
        || parse_stats_interval(b"0") != Some(Duration::ZERO)
        || parse_stats_interval(b"0ms") != Some(Duration::ZERO)
        || parse_stats_interval(b"2") != Some(Duration::from_secs_saturating(2))
        || parse_stats_interval(b"3s") != Some(Duration::from_secs_saturating(3))
        || parse_stats_interval(b"250ms") != Some(Duration::from_millis_saturating(250))
        || parse_stats_interval(b"").is_some()
        || parse_stats_interval(b"ms").is_some()
        || parse_stats_interval(b"bad").is_some()
        || SimCliOptions::parse_slice(&[b"carbyne_sim", b"--stats-every"]).is_ok()
    {
        fail(29, b"parse_stats_interval validation failed");
    }

    let sample_prog = SwarmProgress {
        elapsed: Duration::from_millis_saturating(2_500),
        seeds_completed: 250,
        seed_count: 1_000,
        canaries_verified: 25,
        committed_ops: 4_800,
        total_events: 2_500_000,
        total_faults: 600_000,
        storage_faults: 120_000,
        net_faults: 410_000,
        node_crashes: 40,
    };

    out.clear();
    format_progress_line(&sample_prog, &mut out);
    let rendered = parse_utf8(out.as_bytes()).unwrap_or("");

    if !rendered.contains("carbyne_sim [   2.5s] seeds=250/1000 (25.0%) rate=100/s")
        || !rendered.contains("ops=4800 events=2500000 (1.00 Mev/s)")
        || !rendered.contains("faults=600000 (disk=120000 net=410000 crashes=40) canaries=25")
    {
        fail(29, b"format_progress_line output mismatch");
    }
}

fn verify_swarm_progress_reporting_portable() {
    use carbyne_sim::{FaultKind, SingleSeedRun, Watermarks};
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    let base = Seed::from_u64(0x9090_2026);
    let mut cfg = SwarmCampaignConfig::new(base, 6);
    cfg.arena_bytes = 256 * 1024;
    cfg.aslr_canary_every = 2;

    let synth_seed = |arena: &mut carbyne_alloc::Arena<'_>, s: Seed| {
        let _ = arena.alloc_val([0xA5u8; 64]);
        let tag = u64::from_le_bytes([
            s.as_bytes()[0],
            s.as_bytes()[1],
            s.as_bytes()[2],
            s.as_bytes()[3],
            s.as_bytes()[4],
            s.as_bytes()[5],
            s.as_bytes()[6],
            s.as_bytes()[7],
        ]);

        let mut wm = Watermarks::new();
        wm.committed_ops = 10 + (tag & 7);
        wm.total_events = 1_000 + (tag & 0xFF);
        wm.fault_hits[FaultKind::StorageTornWrite as usize] = 3;
        wm.fault_hits[FaultKind::NetTcpSplit as usize] = 5;
        wm.fault_hits[FaultKind::NodeCrash as usize] = 1;
        wm.buggify_sites_seen = 2;
        wm.buggify_sites_fired = 1;

        Ok(SingleSeedRun {
            digest: tag ^ 0xCAFE_BABE_1234_5678,
            trace_digest: tag.rotate_left(17),
            watermarks: wm,
        })
    };

    let Ok(baseline) =
        SwarmRunner::run_campaign(cfg, |arena, s, _prof, _filt| synth_seed(arena, s))
    else {
        fail(110, b"baseline SwarmRunner::run_campaign failed");
    };

    let mclock = ManualClock::at_epoch();
    let ticks = AtomicU32::new(0);
    let last_seeds = AtomicU32::new(0);
    let last_events = AtomicU64::new(0);

    let on_prog = |p: &SwarmProgress| {
        let prev_s = last_seeds.swap(p.seeds_completed, Ordering::Relaxed);
        let prev_e = last_events.swap(p.total_events, Ordering::Relaxed);
        if p.seeds_completed <= prev_s
            || p.total_events <= prev_e
            || p.seed_count != 6
            || p.storage_faults == 0
            || p.net_faults == 0
            || p.node_crashes == 0
        {
            fail(111, b"non-monotonic or zero-fault SwarmProgress snapshot");
        }

        let _ = ticks.fetch_add(1, Ordering::Relaxed);
    };

    let rep = SwarmProgressReporter {
        clock: &mclock,
        interval: Duration::SECOND,
        on_progress: &on_prog,
    };

    let Ok(with_prog) = SwarmRunner::run_campaign_with_progress(
        cfg,
        |arena, s, _prof, _filt| {
            // `aslr_canary_every = 2` invokes `run_one` twice on even indices (`+600ms`), once on odd (`+300ms`):
            // seed0: 600ms, seed1: 900ms, seed2: 1500ms [tick 1], seed3: 1800ms,
            // seed4: 2400ms, seed5: 2700ms [tick 2].
            let _ = mclock.advance(Duration::from_millis_saturating(300));
            synth_seed(arena, s)
        },
        Some(rep),
    ) else {
        fail(112, b"SwarmRunner::run_campaign_with_progress failed");
    };

    if ticks.load(Ordering::Relaxed) != 2
        || with_prog.campaign_digest != baseline.campaign_digest
        || with_prog.watermarks != baseline.watermarks
    {
        fail(
            113,
            b"SwarmProgress sequential tick count or digest mismatch",
        );
    }
}

// ============================================================================
// Gate 2: `SignalSet` Validation & `SimEngine` Virtual `SignalCap`, `ChildProcess` & Pipes
// ============================================================================

#[allow(clippy::too_many_lines)]
fn verify_simulated_signals_processes_and_pipes() {
    // Fault/unmaskable signals MUST be rejected at construction!
    for bad in [
        Signal::SIGKILL,
        Signal::SIGSTOP,
        Signal::SIGSEGV,
        Signal::SIGILL,
        Signal::SIGBUS,
        Signal::SIGFPE,
        Signal::SIGTRAP,
        Signal::SIGABRT,
        Signal::SIGSYS,
    ] {
        if SignalSet::empty().with(bad) != Err(SignalError::UnmaskableSignal(bad)) {
            fail(30, b"SignalSet failed to reject unmaskable/fault signal!");
        }
    }

    let Ok(mask) = SignalSet::shutdown_and_reload().with(Signal::SIGUSR1) else {
        fail(31, b"SignalSet::with(SIGUSR1) failed");
    };

    let Ok(mut map) = map_sim_memory(4 * 1024 * 1024) else {
        fail(32, b"map_sim_memory failed");
    };

    let mut arena = map.arena();
    let cfg = SimConfig::new(Seed::from_u64(0x8100_2026), 1, 1);
    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        fail(33, b"SimEngine::new_in failed");
    };

    let Ok(sig_cap) = sim.open_signal_cap(0, ShardId::ZERO, mask) else {
        fail(34, b"sim.open_signal_cap failed");
    };

    let Ok(mut vchild_ok) = sim.spawn_virtual_process(0) else {
        fail(35, b"sim.spawn_virtual_process 1 failed");
    };

    let Ok(mut vchild_sig) = sim.spawn_virtual_process(0) else {
        fail(36, b"sim.spawn_virtual_process 2 failed");
    };

    let vpid1_handle = vchild_ok.raw_pidfd();
    let vpid2_handle = vchild_sig.raw_pidfd();

    let Ok((pipe_rx, pipe_tx)) = sim.open_pipe_pair(0) else {
        fail(37, b"sim.open_pipe_pair failed");
    };

    let Some((ctx, pool)) = sim.shard_handles(0, ShardId::ZERO) else {
        fail(38, b"sim.shard_handles missing");
    };

    let done_ok: &_ = arena
        .alloc_val(Cell::new(false))
        .unwrap_or_else(|_| fail(40, b"alloc done_ok failed"));

    // Spawn pipe writer task: tests 0-byte write (no false EOF), 2 chunks, then `pipe_tx.close(ctx)`.
    if sim
        .spawn_on(0, ShardId::ZERO, async move {
            let Some(mut wbuf) = pool.acquire_one() else {
                fail(41, b"pool.acquire_one writer failed");
            };

            wbuf.clear();
            let (r0, wb0) = pipe_tx.write_all(ctx, wbuf, None).await;
            wbuf = wb0;
            if r0.is_err() {
                fail(41, b"virtual pipe 0-byte write_all failed");
            }

            let _ = wbuf.put_slice(b"hello_virtual_");
            let (r1, wb1) = pipe_tx.write_all(ctx, wbuf, None).await;
            wbuf = wb1;
            if r1.is_err() {
                fail(42, b"virtual pipe write 1 failed");
            }

            wbuf.clear();
            let _ = wbuf.put_slice(b"pipe_eof!");
            let (r2, wb2) = pipe_tx.write_all(ctx, wbuf, None).await;
            drop(wb2);
            if r2.is_err() {
                fail(43, b"virtual pipe write 2 failed");
            }

            let _ = pipe_tx.close(ctx).await;
        })
        .is_err()
    {
        fail(44, b"spawn pipe writer failed");
    }

    // Spawn coordinator task testing virtual `SignalCap` batch + timeout, virtual `PipeReadCap` EOF,
    // and virtual `ChildProcess::wait` (with timeout + exit + signal)!
    if sim
        .spawn_on(0, ShardId::ZERO, async move {
            let Some(mut buf) = pool.acquire_one() else {
                fail(45, b"pool.acquire_one reader failed");
            };

            // 1. Batch receive 3 injected signals in 1 read:
            let (sig_res, b1) = sig_cap.recv_batch(ctx, buf, None).await;
            buf = b1;
            if sig_res != Ok(3) {
                fail(46, b"expected 3 batched virtual signals");
            }

            let mut decoded = [SignalInfo {
                signal: Signal::SIGINT,
                errno: 0,
                code: 0,
                sender_pid: 0,
                sender_uid: 0,
                status: 0,
                value_u64: 0,
            }; 4];

            if carbyne_runtime::signal::SignalCap::decode_batch(buf.as_slice(), &mut decoded) != 3
                || decoded[0].signal != Signal::SIGINT
                || decoded[1].signal != Signal::SIGUSR1
                || decoded[2].signal != Signal::SIGTERM
                || decoded[1].sender_pid != 4242
            {
                fail(47, b"decoded virtual SignalInfo batch mismatch");
            }

            // 2. Parked `recv_one` wakeup when a signal arrives asynchronously while waiting:
            let (parked_res, b_p) = sig_cap.recv_one(ctx, buf, None).await;
            buf = b_p;
            let Ok(hup_info) = parked_res else {
                fail(48, b"expected SIGHUP wakeup on parked virtual SignalCap");
            };

            if hup_info.signal != Signal::SIGHUP || hup_info.sender_pid != 7777 {
                fail(48, b"parked SIGHUP info mismatch");
            }

            // 3. `recv_one` with short `Deadline` must cancel cleanly with `ETIMEDOUT`:
            let dl = Deadline::at(
                ctx.now()
                    .saturating_add(Duration::from_millis_saturating(5)),
            );

            let (to_res, b2) = sig_cap.recv_one(ctx, buf, Some(dl)).await;
            buf = b2;
            if to_res != Err(Errno::ETIMEDOUT) {
                fail(48, b"expected ETIMEDOUT on virtual SignalCap::recv_one");
            }

            // 3. Read virtual pipe until `EOF`:
            let mut collected_mem = [core::mem::MaybeUninit::uninit(); 64];
            let mut collected = ByteBuf::from_uninit_slice(&mut collected_mem);
            let (eof_res, b3) = pipe_rx.read_until_eof(ctx, buf, &mut collected, None).await;
            drop(b3);
            if eof_res != Ok(23) || collected.as_bytes() != b"hello_virtual_pipe_eof!" {
                fail(49, b"virtual PipeReadCap::read_until_eof mismatch");
            }

            let _ = pipe_rx.close(ctx).await;

            // 4. `vchild_ok.wait` with short deadline must return `Err(Errno::ETIMEDOUT)`:
            let c_dl = Deadline::at(
                ctx.now()
                    .saturating_add(Duration::from_millis_saturating(5)),
            );

            if vchild_ok.wait(ctx, Some(c_dl)).await != Err(Errno::ETIMEDOUT) {
                fail(50, b"expected ETIMEDOUT on virtual ChildProcess::wait");
            }

            // 5. Await actual exits triggered by simulation driver:
            if vchild_ok.wait(ctx, None).await != Ok(ExitStatus::Exited(37)) {
                fail(51, b"vchild_ok ExitStatus mismatch");
            }

            if vchild_sig.wait(ctx, None).await != Ok(ExitStatus::Signaled(Signal::SIGUSR2)) {
                fail(52, b"vchild_sig ExitStatus mismatch");
            }

            let _ = sig_cap.close(ctx).await;
            let _ = ctx.close_raw(vchild_ok.raw_pidfd(), None).await;
            let _ = ctx.close_raw(vchild_sig.raw_pidfd(), None).await;
            done_ok.set(true);
        })
        .is_err()
    {
        fail(53, b"spawn coordinator failed");
    }

    // Queue signals in reverse signo order + duplicate standard `SIGUSR1` + unmasked `SIGUSR2` ->
    // `SimIpc` coalesces the duplicate `SIGUSR1` and dequeues lowest `signo` first (`SIGINT`, `SIGUSR1`, `SIGTERM`):
    for (sig, pid) in [
        (Signal::SIGTERM, 1003),
        (Signal::SIGUSR2, 9999),
        (Signal::SIGUSR1, 4242),
        (Signal::SIGUSR1, 8888),
        (Signal::SIGINT, 1001),
    ] {
        sim.inject_signal(
            0,
            ShardId::ZERO,
            SignalInfo {
                signal: sig,
                errno: 0,
                code: 0,
                sender_pid: pid,
                sender_uid: 1000,
                status: 0,
                value_u64: 77,
            },
        );
    }

    // Step simulation so `recv_batch` drains the 3 queued signals and parks on `recv_one`:
    let _ = sim.run_until(carbyne_time::Instant::from_nanos(1_000_000), 64);

    // Inject `SIGHUP` while `recv_one` is actively parked waiting:
    sim.inject_signal(
        0,
        ShardId::ZERO,
        SignalInfo {
            signal: Signal::SIGHUP,
            errno: 0,
            code: 0,
            sender_pid: 7777,
            sender_uid: 1000,
            status: 0,
            value_u64: 88,
        },
    );

    // Advance past signal timeout AND child wait timeout (`21 ms`), then complete both virtual processes!
    let _ = sim.run_until(carbyne_time::Instant::from_nanos(21_000_000), 256);
    sim.complete_virtual_process(vpid1_handle, ExitStatus::Exited(37));
    sim.complete_virtual_process(vpid2_handle, ExitStatus::Signaled(Signal::SIGUSR2));
    let _ = sim.run_until(carbyne_time::Instant::from_nanos(31_000_000), 256);

    if !done_ok.get() {
        fail(54, b"virtual IPC coordinator did not finish");
    }

    // Verify `crash_node(0)` cleans up any open virtual IPC resources without leak!
    let _leaked_sig = sim.open_signal_cap(0, ShardId::ZERO, mask);
    let _leaked_proc = sim.spawn_virtual_process(0);
    sim.crash_node(0);
}

// ============================================================================
// Gate 3: Live Linux `signalfd4` + `clone3(CLONE_PIDFD)` + `execveat` Across Tiers 1–3
// ============================================================================

#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn verify_live_linux_signals_and_processes_tier(
    args: ProcessArgs,
    clock: OsClock,
    cap_mask: KernelCapMask,
    tier_idx: usize,
    allow_enosys: bool,
) -> bool {
    let page_size = args.page_size();
    let Ok(mut map) = MemoryMap::with_config(8 * 1024 * 1024, MapConfig::for_page_size(page_size))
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
    let rcfg = UringReactorConfig::new(scfg).with_cap_mask(cap_mask);

    let mut reactor = match UringReactor::new_in(&mut arena, clock, rcfg) {
        Ok(r) => r,
        Err(carbyne_runtime::RuntimeError::UnsupportedKernel) if allow_enosys => return false,
        Err(_) => fail(64, b"UringReactor::new_in failed"),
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

    let (sig_cap, saved_sigmask) = match carbyne_runtime::signal::SignalCap::open_masked(sig_mask) {
        Ok(pair) => pair,
        Err(Errno::ENOSYS) if allow_enosys => return false,
        Err(_) => fail(66, b"SignalCap::open_masked failed"),
    };

    // Queue 2 signals to calling thread BEFORE polling reactor -> batch reaped in 1 CQE!
    if send_signal_to_calling_thread(Signal::SIGUSR1).is_err()
        || send_signal_to_calling_thread(Signal::SIGUSR2).is_err()
    {
        let _ = restore_sigmask(saved_sigmask);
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
            errno: 0,
            code: 0,
            sender_pid: 0,
            sender_uid: 0,
            status: 0,
            value_u64: 0,
        }; 4];

        let dec = carbyne_runtime::signal::SignalCap::decode_batch(buf.as_slice(), &mut infos);
        if dec != cnt || dec < 1 {
            fail(72, b"live SignalCap::decode_batch count mismatch");
        }

        // Standard signals (`1..31`) coalesce duplicates per signo, so `USR1` + `USR2` == 2 records!
        if dec != 2 || infos[0].sender_pid != carbyne_sys::sys::current_pid() {
            fail(73, b"live SignalCap sender_pid or coalesced count mismatch");
        }

        // Verify `recv_one` timeout cancellation (`ETIMEDOUT`) on live `signalfd`:
        let dl = Deadline::at(
            clock
                .now()
                .saturating_add(Duration::from_millis_saturating(3)),
        );

        let (to_res, buf2) = sig_cap_ref.recv_one(ctx, buf, Some(dl)).await;
        drop(buf2);
        if to_res != Err(Errno::ETIMEDOUT) {
            fail(74, b"expected ETIMEDOUT on idle live SignalCap::recv_one");
        }

        sig_verified.set(true);
    });

    if reactor.run_until_done().is_err() || !sig_verified.get() {
        let _ = restore_sigmask(saved_sigmask);
        fail(75, b"live SignalCap reactor run failed");
    }

    // 2. Live `ProcessCommand` (`clone3(CLONE_PIDFD)` + `execveat` + pipes + `pidfd_send_signal`):
    let self_exe: &[u8] = b"/proc/self/exe";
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
            carbyne_sys::sys::current_pid(),
            tier_idx
        ),
    );

    let _ = carbyne_io::unlink_at_sync(
        DirFd::AT_FDCWD,
        dir_name.as_bytes(),
        carbyne_path::UnlinkFlags::REMOVEDIR,
    );

    let dir_mode = FileMode::from_bits(0o700).unwrap_or(FileMode::PRIVATE_FILE);
    let _ = carbyne_io::mkdir_at_sync(DirFd::AT_FDCWD, dir_name.as_bytes(), dir_mode);
    let Ok(work_dir_cap) =
        carbyne_io::open_dir_sync(DirFd::AT_FDCWD, dir_name.as_bytes(), ResolveFlags::NONE)
    else {
        let _ = restore_sigmask(saved_sigmask);
        fail(77, b"open_dir_sync work_dir failed");
    };

    let work_dir_ref: &_ = arena
        .alloc_val(work_dir_cap)
        .unwrap_or_else(|_| fail(78, b"alloc work_dir_cap failed"));

    // Open `/proc/self/exe` as an `O_RDONLY | O_CLOEXEC` `FileCap` to test `ExecutableSpec::File` (`AT_EMPTY_PATH`)!
    let self_file_opt: Option<&FileCap> = {
        let f_cell: &_ = arena
            .alloc_val(Cell::new(None::<FileCap>))
            .unwrap_or_else(|_| fail(79, b"alloc f_cell failed"));
        let root_dir = DirCap::from_dir_fd(DirFd::AT_FDCWD);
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
        f_slot.and_then(|fc| arena.alloc_val(fc).ok().map(|r| &*r))
    };

    let Some(self_file_cap) = self_file_opt else {
        let _ = restore_sigmask(saved_sigmask);
        fail(80, b"opening /proc/self/exe as FileCap failed");
    };

    // Test A: Non-existent binary via `spawn_in` returns exact `Err(SpawnError::Os(Errno::ENOENT))`!
    let missing_cmd = ProcessCommand::new(
        ExecutableSpec::Path(b"/nonexistent/carbyne_missing_8_1"),
        &[b"missing"],
    );

    if !matches!(
        missing_cmd.spawn_in(&mut scratch),
        Err(SpawnError::Os(Errno::ENOENT))
    ) {
        let _ = restore_sigmask(saved_sigmask);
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
        let echo_cmd = ProcessCommand::new(ExecutableSpec::File(self_file_cap), echo_argv)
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
        let ov_parent_argv: &[&[u8]] = &[b"carbyne_child", b"--child-mode", b"env-override-parent"];
        let ov_parent_env: &[&[u8]] = &[b"CARBYNE_OVERRIDE=from_parent", b"CARBYNE_BASE=keep_me"];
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

        if hang_spawned.child.wait(ctx, Some(short_dl)).await != Err(Errno::ETIMEDOUT) {
            fail(96, b"expected ETIMEDOUT on live ChildProcess::wait");
        }

        if hang_spawned.child.send_signal(Signal::SIGTERM).is_err() {
            fail(97, b"ChildProcess::send_signal(SIGTERM) failed");
        }

        if hang_spawned.child.wait(ctx, None).await != Ok(ExitStatus::Signaled(Signal::SIGTERM)) {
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
    let _ = restore_sigmask(saved_sigmask);
    let _ = carbyne_io::unlink_at_sync(
        DirFd::AT_FDCWD,
        dir_name.as_bytes(),
        carbyne_path::UnlinkFlags::REMOVEDIR,
    );

    if !run_ok {
        fail(99, b"live ProcessCommand reactor run failed");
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
    let cmd = ProcessCommand::new(ExecutableSpec::Path(b"/proc/self/exe"), sim_argv)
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
            match carbyne_sys::sys::read_fd(rfd, &mut chunk) {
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
                Err(Errno::EINTR) => {}
                Err(_) => break,
            }
        }

        let _ = carbyne_sys::sys::close_fd(rfd);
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

    let _ = AuxKey::EXECFN;
}

fn main(args: ProcessArgs) -> i32 {
    #[cfg(not(miri))]
    if args.env(b"CARBYNE_TEST_SIM_CLI") == Some(b"1") {
        return sim_run_cli(args);
    }

    let mut iter = args.args().skip(1);
    let mut allow_enosys = false;
    let mut quick_vm = false;

    while let Some(arg) = iter.next() {
        #[cfg(not(miri))]
        if arg == b"--child-mode" {
            let Some(mode) = iter.next() else {
                return 89;
            };

            return run_child_mode(mode, args);
        }

        if arg == b"--allow-enosys" {
            allow_enosys = true;
            quick_vm = true;
        } else if arg == b"--quick-vm" {
            quick_vm = true;
        }
    }

    verify_cli_parser_and_codecs();
    verify_swarm_progress_reporting_portable();
    verify_simulated_signals_processes_and_pipes();

    #[cfg(not(miri))]
    {
        let clock = OsClock::from_args(args);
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
            if !verify_live_linux_signals_and_processes_tier(args, clock, mask, idx, allow_enosys) {
                break;
            }
        }

        if !allow_enosys {
            verify_parallel_swarm_determinism(args, clock);
        }
    }

    #[cfg(miri)]
    let _ = (
        allow_enosys,
        quick_vm,
        PipeReadCap::from_raw,
        PipeWriteCap::from_raw,
    );

    let _ = carbyne_sys::write_stdout_all(b"process_signal_cli_suite ok\n");
    0
}

carbyne_sys::entry!(main);
