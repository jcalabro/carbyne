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
