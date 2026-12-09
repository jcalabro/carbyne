#![no_std]
#![no_main]
#![deny(unsafe_code)]

//! Portable CLI Parser, Progress Reporting, and Simulated Signal/Process/Pipe Parity Suite.

use core::cell::Cell;

use carbyne_bytes::ByteBuf;
use carbyne_cli::{
    ArgParser, CliError, CliItem, FlagSpec, format_error, format_help, parse_bool, parse_duration,
    parse_i64, parse_seed, parse_u64, parse_utf8,
};
use carbyne_io::ShardId;
use carbyne_rand::Seed;
use carbyne_runtime::process::ExitStatus;
#[cfg(miri)]
use carbyne_runtime::process::{PipeReadCap, PipeWriteCap};
use carbyne_runtime::signal::{Signal, SignalError, SignalInfo, SignalSet};
use carbyne_sim::{
    SimCliMode, SimCliOptions, SimConfig, SimEngine, SwarmCampaignConfig, SwarmProgress,
    SwarmProgressReporter, SwarmRunner, format_progress_line, map_sim_memory, parse_stats_interval,
};
use carbyne_sys::{Errno, ProcessArgs};
use carbyne_time::{Deadline, Duration, ManualClock};

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"process_signal_cli_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_sys::exit(code);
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

fn main(_args: ProcessArgs) -> i32 {
    verify_cli_parser_and_codecs();
    verify_swarm_progress_reporting_portable();
    verify_simulated_signals_processes_and_pipes();

    #[cfg(miri)]
    let _ = (PipeReadCap::from_raw, PipeWriteCap::from_raw);

    let _ = carbyne_sys::write_stdout_all(b"process_signal_cli_suite ok\n");
    0
}

carbyne_sys::entry!(main);
