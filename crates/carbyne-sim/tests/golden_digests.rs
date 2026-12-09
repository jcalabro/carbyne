//! Cross-host golden 64-bit simulation digest suite.
//!
//! Verifies bit-identical `SwarmRunner` campaign digests across architectures, OSes,
//! page sizes (4 KiB / 16 KiB / 64 KiB), debug/release builds, and Miri.

#![no_std]
#![no_main]
#![deny(unsafe_code)]

use core::fmt::Write as _;

use carbyne_bytes::ByteBuf;
use carbyne_rand::Seed;
use carbyne_sim::cli::run_reference_cluster_seed;
use carbyne_sim::flagship::run_flagship_seed;
use carbyne_sim::{SwarmCampaignConfig, SwarmRunner, run_m6_net_seed, run_m7_storage_seed};
use carbyne_sys::ProcessArgs;

const GOLDEN_SEED: Seed = Seed::from_u64(0x51A0_2026_0000_0001);

fn fail_digest(label: &str, expected: u64, got: u64) -> ! {
    let mut raw = [core::mem::MaybeUninit::<u8>::uninit(); 192];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw);
    let _ = writeln!(
        bb,
        "golden_digests FAIL [{label}]: expected=0x{expected:016x} got=0x{got:016x}"
    );
    let _ = carbyne_sys::write_stderr_all(bb.as_bytes());
    carbyne_sys::exit(10);
}

fn fail_run(label: &str) -> ! {
    let mut raw = [core::mem::MaybeUninit::<u8>::uninit(); 128];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw);
    let _ = writeln!(bb, "golden_digests FAIL [{label}]: campaign failed");
    let _ = carbyne_sys::write_stderr_all(bb.as_bytes());
    carbyne_sys::exit(11);
}

fn cluster_arena_bytes(nodes: u16, shards: u16) -> usize {
    (4 * 1024 * 1024usize)
        .saturating_add(
            (nodes as usize)
                .saturating_mul((shards as usize).max(1))
                .saturating_mul(768 * 1024),
        )
        .max(8 * 1024 * 1024)
}

fn check_cluster(label: &str, seeds: u32, nodes: u16, shards: u16, chaos_ms: u64, expected: u64) {
    let mut cfg = SwarmCampaignConfig::new(GOLDEN_SEED, seeds);
    cfg.arena_bytes = cluster_arena_bytes(nodes, shards);
    cfg.require_buggify_if_seen = seeds >= 4;
    let Ok(sum) = SwarmRunner::run_campaign(cfg, |arena, s, prof, filt| {
        run_reference_cluster_seed(arena, s, prof, filt, nodes, shards, chaos_ms)
    }) else {
        fail_run(label);
    };

    if sum.campaign_digest != expected {
        fail_digest(label, expected, sum.campaign_digest);
    }
}

fn check_storage(label: &str, seeds: u32, expected: u64) {
    let mut cfg = SwarmCampaignConfig::new(GOLDEN_SEED, seeds);
    cfg.arena_bytes = 2 * 1024 * 1024;
    cfg.require_buggify_if_seen = false;
    let Ok(sum) = SwarmRunner::run_campaign(cfg, run_m7_storage_seed) else {
        fail_run(label);
    };

    if sum.campaign_digest != expected {
        fail_digest(label, expected, sum.campaign_digest);
    }
}

fn check_net(label: &str, seeds: u32, expected: u64) {
    let mut cfg = SwarmCampaignConfig::new(GOLDEN_SEED, seeds);
    cfg.arena_bytes = 12 * 1024 * 1024;
    cfg.require_buggify_if_seen = false;
    let Ok(sum) = SwarmRunner::run_campaign(cfg, run_m6_net_seed) else {
        fail_run(label);
    };

    if sum.campaign_digest != expected {
        fail_digest(label, expected, sum.campaign_digest);
    }
}

fn check_flagship(label: &str, seeds: u32, nodes: u16, shards: u16, chaos_ms: u64, expected: u64) {
    let mut cfg = SwarmCampaignConfig::new(GOLDEN_SEED, seeds);
    cfg.arena_bytes = cluster_arena_bytes(nodes, shards);
    cfg.require_buggify_if_seen = seeds >= 4;
    let Ok(sum) = SwarmRunner::run_campaign(cfg, |arena, s, prof, filt| {
        run_flagship_seed(arena, s, prof, filt, nodes, shards, chaos_ms)
    }) else {
        fail_run(label);
    };

    if sum.campaign_digest != expected {
        fail_digest(label, expected, sum.campaign_digest);
    }
}

#[allow(clippy::too_many_lines)]
fn check_suspend_node(label: &str, expected: u64) {
    use core::cell::Cell;

    use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
    use carbyne_hash::xxh3_64;
    use carbyne_runtime::{LifecycleEvent, detect_suspension_gap};
    use carbyne_sim::{ArenaSimExt, SimConfig};
    use carbyne_sys::ShardId;
    use carbyne_time::{Duration, Instant};

    // Pure Boot-vs-Monotonic suspension detector sanity checks.
    if detect_suspension_gap(1_000, 1_000, 2_000, 2_000, 500).is_some()
        || detect_suspension_gap(1_000, 1_000, 1_500, 6_500, 1_000)
            != Some(Duration::from_nanos(5_000))
    {
        fail_run(label);
    }

    let Ok(mut mem) = MemoryMap::with_config(
        4 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(carbyne_sys::os::mem::page_size())
        },
    ) else {
        fail_run(label);
    };

    let mut arena = mem.arena();
    let cfg = SimConfig::new(GOLDEN_SEED, 2, 2);
    let Ok(mut engine) = arena.carve_sim_engine(cfg) else {
        fail_run(label);
    };

    let Ok(n0_mono_before) = arena.alloc_val(Cell::new(0u64)).map(|r| &*r) else {
        fail_run(label);
    };
    let Ok(n0_mono_after) = arena.alloc_val(Cell::new(0u64)).map(|r| &*r) else {
        fail_run(label);
    };
    let Ok(n0_resume_gap) = arena.alloc_val(Cell::new(0u64)).map(|r| &*r) else {
        fail_run(label);
    };
    let Ok(n0_resume_epoch) = arena.alloc_val(Cell::new(0u64)).map(|r| &*r) else {
        fail_run(label);
    };
    let Ok(n1_ticks) = arena.alloc_val(Cell::new(0u64)).map(|r| &*r) else {
        fail_run(label);
    };

    let Some((ctx0, _)) = engine.shard_handles(0, ShardId::ZERO) else {
        fail_run(label);
    };
    if engine
        .spawn_on(0, ShardId::ZERO, async move {
            let _ = ctx0.sleep(Duration::from_millis_saturating(10)).await;
            n0_mono_before.set(ctx0.now().as_nanos());
            // Wait until woken after suspension + 10 ms local sleep.
            let _ = ctx0.sleep(Duration::from_millis_saturating(10)).await;
            if let Some(LifecycleEvent::Resumed { gap }) = ctx0.take_lifecycle_event() {
                n0_resume_gap.set(gap.as_nanos());
            }
            n0_resume_epoch.set(ctx0.resume_epoch());
            n0_mono_after.set(ctx0.now().as_nanos());
        })
        .is_err()
    {
        fail_run(label);
    }

    let Some((ctx1, _)) = engine.shard_handles(1, ShardId::ZERO) else {
        fail_run(label);
    };
    if engine
        .spawn_on(1, ShardId::ZERO, async move {
            for _ in 0..10u32 {
                let _ = ctx1.sleep(Duration::from_millis_saturating(500)).await;
                n1_ticks.set(n1_ticks.get().wrapping_add(1));
            }
        })
        .is_err()
    {
        fail_run(label);
    }

    // Advance 15 ms so node 0 records `mono_before` and arms its second 10 ms timer.
    let _ = engine.run_until(Instant::from_nanos(15_000_000), 10_000);
    let boot_before = engine.node_boot_time(0).as_nanos();
    let suspend_gap = Duration::from_secs_saturating(5);
    if !engine.suspend_node(0, suspend_gap) || !engine.is_node_suspended(0) {
        fail_run(label);
    }

    let _ = engine.run_until(Instant::from_nanos(10_000_000_000), 100_000);
    let boot_after = engine.node_boot_time(0).as_nanos();

    let mono_delta = n0_mono_after.get().saturating_sub(n0_mono_before.get());
    let boot_delta = boot_after.saturating_sub(boot_before);
    if n0_resume_gap.get() != suspend_gap.as_nanos()
        || n0_resume_epoch.get() != 1
        || mono_delta >= 1_000_000_000
        || boot_delta < suspend_gap.as_nanos()
        || n1_ticks.get() != 10
    {
        fail_run(label);
    }

    let mut digest_in = [0u8; 40];
    digest_in[0..8].copy_from_slice(&mono_delta.to_le_bytes());
    digest_in[8..16].copy_from_slice(&boot_delta.to_le_bytes());
    digest_in[16..24].copy_from_slice(&n0_resume_gap.get().to_le_bytes());
    digest_in[24..32].copy_from_slice(&n0_resume_epoch.get().to_le_bytes());
    digest_in[32..40].copy_from_slice(&n1_ticks.get().to_le_bytes());
    let got = xxh3_64(&digest_in);
    if got != expected {
        fail_digest(label, expected, got);
    }
}

fn main(args: ProcessArgs) -> i32 {
    let mut quick_vm = false;
    let mut miri_part: u8 = 0;
    for arg in args.args().skip(1) {
        if arg == b"--quick-vm" || arg == b"--allow-enosys" {
            quick_vm = true;
        } else if arg == b"--miri-part=1" {
            miri_part = 1;
        } else if arg == b"--miri-part=2" {
            miri_part = 2;
        } else if arg == b"--miri-part=3" {
            miri_part = 3;
        } else if arg == b"--miri-part=4" {
            miri_part = 4;
        } else if arg == b"--miri-part=5" {
            miri_part = 5;
        }
    }

    // Core E4 cross-host digests (verified natively on every OS/arch and under Miri).
    if miri_part == 0 || miri_part == 1 {
        check_cluster("cluster -n 2", 2, 3, 2, 50, 0x8754_439f_399c_3ec7);
        check_suspend_node("suspend_node 5s", 0xcaa7_a889_b1af_54c9);
    }

    if miri_part == 0 || miri_part == 2 {
        check_cluster(
            "cluster -n 3 --nodes 4 --shards 3",
            3,
            4,
            3,
            50,
            0xc5b4_aa2a_6a80_b3d4,
        );
    }

    if miri_part == 0 || miri_part == 3 {
        check_storage("storage -n 1", 1, 0x5840_8d37_eb85_f4c8);
    }

    if miri_part == 0 || miri_part == 4 {
        check_net("net -n 1", 1, 0x575d_2bbf_7d28_5510);
    }

    if miri_part == 0 || miri_part == 5 {
        check_flagship("flagship -n 1", 1, 3, 2, 50, 0xeff8_3eb0_6a5b_3bfc);
    }

    // Extended multi-seed native campaigns (E4).
    #[cfg(not(miri))]
    if miri_part == 0 && !quick_vm {
        check_cluster("cluster -n 200", 200, 3, 2, 50, 0x5e03_a2cf_d467_1d01);
        check_flagship("flagship -n 50", 50, 3, 2, 50, 0x52bf_7da7_35d3_2f10);
        check_net("net -n 50", 50, 0x68a0_a43f_9858_a0a0);
        check_storage("storage -n 50", 50, 0x418a_20d2_d940_0480);
        check_cluster(
            "cluster -n 20 --nodes 5 --shards 4 --chaos-ms 200",
            20,
            5,
            4,
            200,
            0x1051_bd50_7879_d878,
        );
    }

    #[cfg(miri)]
    let _ = quick_vm;

    let _ = carbyne_sys::write_stdout_all(b"golden_digests ok\n");
    0
}

carbyne_sys::entry!(main);
