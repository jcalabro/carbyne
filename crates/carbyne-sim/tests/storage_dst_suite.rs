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

use carbyne_alloc::{MapConfig, MemoryMap};
use carbyne_rand::{Rng, Seed};
use carbyne_sim::{SwarmCampaignConfig, SwarmProfile, SwarmRunner, run_m7_storage_seed};
use carbyne_sys::ProcessArgs;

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
            let mut bb = carbyne_bytes::ByteBuf::from_uninit_slice(&mut msg);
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
            let mut bb = carbyne_bytes::ByteBuf::from_uninit_slice(&mut msg);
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

fn main(args: ProcessArgs) -> i32 {
    verify_seed_determinism_and_swarm(&args);

    let _ = carbyne_sys::write_stdout_all(b"storage_dst_suite ok\n");
    0
}

carbyne_sys::entry!(main);
