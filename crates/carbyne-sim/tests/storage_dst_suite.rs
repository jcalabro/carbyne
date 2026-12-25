#![no_std]
#![no_main]
#![allow(
    clippy::too_many_lines,
    clippy::future_not_send,
    clippy::cast_possible_truncation
)]

//! M7 Crash-Safe Storage Engine Deterministic Simulation Suite:
//! 1. Bit-for-bit single-seed determinism under hostile `SimStorage` fault injection (Miri-clean).
//! 2. Multi-seed `SwarmRunner` campaign exercising torn writes, short transfers, out-of-order
//!    persists, `EIO`/`ENOSPC`, bitrot, misdirected I/O, phantom writes, and mid-flight crashes.

use core::cell::Cell;

use carbyne_alloc::{Align, MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_ops::{Registry, RegistryConfig, Telemetry, TextFormat};
use carbyne_rand::{Rng, Seed};
use carbyne_sim::{
    SimConfig, SimEngine, SwarmCampaignConfig, SwarmProfile, SwarmRunner, run_m7_storage_seed,
};
use carbyne_storage::{AppendEntry, LogIdentity, RecordLog, SyncKind, SyncMode};
use carbyne_sys::{ProcessArgs, ShardId};
use carbyne_time::Duration;

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"storage_dst_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_prop::fail_exit("storage_dst_suite", code);
}

fn verify_seed_determinism_and_swarm(args: &ProcessArgs) {
    let cfg = MapConfig::for_args(args);
    let Ok(mut map_a) = MemoryMap::with_config(2 * 1024 * 1024, cfg) else {
        fail(10, b"MemoryMap A failed");
    };

    let Ok(mut map_b) = MemoryMap::with_config(2 * 1024 * 1024, cfg) else {
        fail(11, b"MemoryMap B failed");
    };

    let seed = Seed::from_u64(0x5243_4F52_455F_4D37);
    let mut prng = Rng::from_seed(seed);
    let profile = SwarmProfile::from_swarm_rng(&mut prng);

    let mut arena_a = map_a.arena();
    let run_a = match run_m7_storage_seed(&mut arena_a, seed, profile, None) {
        Ok(r) => r,
        Err(err) => {
            let mut msg = [core::mem::MaybeUninit::<u8>::uninit(); 160];
            let mut bb = ByteBuf::from_uninit_slice(&mut msg);
            let _ = core::fmt::write(
                &mut bb,
                format_args!("run_m7_storage_seed A failed: {err:?}"),
            );

            fail(12, bb.as_bytes());
        }
    };

    let mut arena_b = map_b.arena();
    let Ok(run_b) = run_m7_storage_seed(&mut arena_b, seed, profile, None) else {
        fail(13, b"run_m7_storage_seed B failed");
    };

    if run_a.digest != run_b.digest
        || run_a.trace_digest != run_b.trace_digest
        || run_a.watermarks.committed_ops != run_b.watermarks.committed_ops
        || run_a.watermarks.total_events != run_b.watermarks.total_events
    {
        fail(14, b"non-deterministic storage seed digest/watermarks");
    }

    let seed_count = if cfg!(miri) { 4 } else { 64 };
    let mut camp_cfg = SwarmCampaignConfig::new(Seed::from_u64(0x4D37_0000_0001), seed_count);
    camp_cfg.arena_bytes = 1024 * 1024;
    camp_cfg.aslr_canary_every = if cfg!(miri) { 4 } else { 16 };
    camp_cfg.require_buggify_if_seen = false;

    let summary = match SwarmRunner::run_campaign(camp_cfg, run_m7_storage_seed) {
        Ok(s) => s,
        Err(err) => {
            let mut msg = [core::mem::MaybeUninit::<u8>::uninit(); 192];
            let mut bb = ByteBuf::from_uninit_slice(&mut msg);
            let _ = core::fmt::write(
                &mut bb,
                format_args!("storage SwarmRunner campaign failed: {err:?}"),
            );

            fail(15, bb.as_bytes());
        }
    };

    if summary.seeds_run != seed_count {
        fail(16, b"unexpected seeds_run");
    }
}

/// Sum of the samples of `name` that hold every one of `labels`.
fn sum_samples(page: &str, name: &str, labels: &[&str]) -> i64 {
    page.lines()
        .filter(|line| {
            line.strip_prefix(name)
                .is_some_and(|rest| rest.starts_with(['{', ' ']))
        })
        .filter(|line| labels.iter().all(|label| line.contains(label)))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<i64>().ok())
        .sum()
}

/// The page of an observed shard, checked against `want`.
fn check_page(tel: &Telemetry<'_>, page: &mut ByteBuf<'_>, want: &[(&str, &[&str], i64)]) {
    page.clear();
    if tel.scrape(TextFormat::Prometheus).fill(page) != Ok(true) {
        fail(30, b"scrape");
    }

    let text = core::str::from_utf8(page.as_bytes()).unwrap_or("");
    for &(name, labels, value) in want {
        if sum_samples(text, name, labels) != value {
            let _ = carbyne_sys::write_stderr_all(text.as_bytes());
            fail(31, name.as_bytes());
        }
    }
}

/// An observed shard and log report each of their operations once, whatever became of it.
fn verify_metrics(args: &ProcessArgs) {
    const APPENDS: &str = "carbyne_wal_append_duration_seconds_count";
    const SYNCS: &str = "carbyne_wal_sync_duration_seconds_count";
    const FILE_OPS: &str = "carbyne_io_file_operation_duration_seconds_count";
    const BUFFERS: &str = "carbyne_io_buffers";
    const OK: &str = "{otel_scope";

    let Ok(mut map) = MemoryMap::new(6 * 1024 * 1024, args) else {
        fail(20, b"MemoryMap");
    };

    let mut arena = map.arena();
    let Ok(mut own) = arena.split(1024 * 1024, Align::PAGE_4K) else {
        fail(20, b"split");
    };

    let Ok(telemetry) =
        Registry::new_in(&mut own, RegistryConfig::new("storage", 1)).and_then(Registry::finish)
    else {
        fail(21, b"registry");
    };

    let mut cfg = SimConfig::new(Seed::from_u64(0x4D45_5452), 1, 1);
    cfg.profile = SwarmProfile::healthy();
    // The rest of a short write is an operation of its own.
    cfg.profile.storage_short_io_ppm = 0;
    cfg.max_tasks_per_shard = 8;
    cfg.io_bufs_per_shard = 4;
    cfg.io_buf_size = 4096;
    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        fail(22, b"SimEngine");
    };

    let (Ok(dir), Ok((listener, _)), Some((ctx, pool)), Some(tel)) = (
        sim.open_node_root_dir(0),
        sim.bind_tcp_listener(0, 80),
        sim.shard_handles(0, ShardId::ZERO),
        telemetry.claim(ShardId::ZERO),
    ) else {
        fail(23, b"handles");
    };

    let (Ok(done), Ok(mut page), Ok(mut last_page)) = (
        own.alloc_val(Cell::new(false)),
        ByteBuf::new_in(&mut own, 64 * 1024),
        ByteBuf::new_in(&mut own, 64 * 1024),
    ) else {
        fail(24, b"arena");
    };

    let done: &_ = done;
    ctx.observe(tel);
    let spawned = sim.spawn_on(0, ShardId::ZERO, async move {
        let (Some(buf), Some(spare)) = (pool.acquire_one(), pool.acquire_one()) else {
            return;
        };

        let id = LogIdentity::new(1, 0, 0, 1);
        let (log, mut buf) = RecordLog::format_fresh(ctx, &dir, b"log", id, buf, None).await;
        let Ok(mut log) = log else {
            return;
        };

        log.observe(tel);
        let entry = |payload| AppendEntry {
            term: 1,
            user_tag: 0,
            flags: 0,
            payload,
        };
        for sync in [SyncMode::DataSync, SyncMode::FullSync, SyncMode::None] {
            let (appended, back) = log.append(ctx, buf, entry(b"one"), sync, None).await;
            buf = back;
            if appended.is_err() {
                return;
            }
        }

        let batch = [entry(b"many"); 5];
        let sync = SyncMode::DataSync;
        let (appended, back) = log.append_batch(ctx, buf, &batch, sync, None).await;
        if appended.is_err() || log.sync(ctx, SyncKind::Full, None).await.is_err() {
            return;
        }

        // One append is refused, and one is given up while it writes.
        let (refused, buf) = log.append(ctx, back, entry(&[0; 429]), sync, None).await;
        if refused.is_ok() {
            return;
        }

        let _ = carbyne_runtime::race(
            log.append(ctx, spare, entry(b"late"), sync, None),
            ctx.yield_now(),
        )
        .await;

        // Waiting for a peer is an operation, but not one on a file.
        let _ = ctx.spawn(async move {
            let deadline = ctx.deadline_in(Duration::from_millis_saturating(5));
            let _ = ctx.accept(&listener, Some(deadline)).await;
            let _ = ctx.close_raw(listener.into_raw(), None).await;
        });

        // As many others as fit.
        let sleep = Duration::from_millis_saturating(5);
        let nap = || async move {
            let _ = ctx.sleep(sleep).await;
        };
        let naps = (0..64).take_while(|_| ctx.spawn(nap()).is_ok()).count();
        let _ = ctx.sleep(Duration::from_millis_saturating(1)).await;
        let live = i64::try_from(naps + 2).unwrap_or(0);
        check_page(
            telemetry,
            &mut page,
            &[
                (APPENDS, &[OK], 4),
                (APPENDS, &["\"capacity\""], 1),
                (APPENDS, &["\"aborted\""], 1),
                (APPENDS, &[], 6),
                ("carbyne_wal_appended_records_total", &[], 8),
                (SYNCS, &[OK], 4),
                (SYNCS, &[], 4),
                // Making the log wrote nothing, but synced the file and its directory.
                (FILE_OPS, &["\"open\""], 1),
                (FILE_OPS, &["\"write\""], 4),
                (FILE_OPS, &["\"sync\""], 6),
                (FILE_OPS, &[], 11),
                ("carbyne_runtime_tasks", &[], live),
                ("carbyne_runtime_refused_tasks_total", &[], 1),
                ("carbyne_io_active_operations", &[], 1),
                (BUFFERS, &["\"used\""], 1),
                (BUFFERS, &["\"idle\""], 3),
            ],
        );
        drop(buf);
        let _ = log.close(ctx).await;
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        done.set(true);
    });
    if spawned.is_err() {
        fail(25, b"spawn");
    }

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(1_000_000_000), 100_000);
    if !done.get() {
        fail(26, b"scenario did not finish");
    }

    check_page(
        telemetry,
        &mut last_page,
        &[
            ("carbyne_runtime_tasks", &[], 0),
            ("carbyne_io_active_operations", &[], 0),
            (BUFFERS, &["\"used\""], 0),
            (BUFFERS, &["\"idle\""], 4),
        ],
    );
}

fn main(args: ProcessArgs) -> i32 {
    verify_seed_determinism_and_swarm(&args);
    // Miri would take minutes for this, and neither the log nor its metrics have unsafe code.
    if !cfg!(miri) {
        verify_metrics(&args);
    }

    let _ = carbyne_sys::write_stdout_all(b"storage_dst_suite ok\n");
    0
}

carbyne_sys::entry!(main);
