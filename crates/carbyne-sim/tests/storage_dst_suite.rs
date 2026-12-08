#![no_std]
#![no_main]
#![allow(
    clippy::too_many_lines,
    clippy::future_not_send,
    clippy::cast_possible_truncation
)]

//! M7 Crash-Safe Storage Engine Deterministic Simulation & Twin-Backend Conformance Suite:
//! 1. Bit-for-bit single-seed determinism under hostile `SimStorage` fault injection (Miri-clean).
//! 2. Multi-seed `SwarmRunner` campaign exercising torn writes, short transfers, out-of-order
//!    persists, `EIO`/`ENOSPC`, bitrot, misdirected I/O, phantom writes, and mid-flight crashes.
//! 3. Twin-backend `LinuxUring` <-> `SimStorage` byte-for-byte conformance: identical workload
//!    produces bit-identical `wal.log` and `ckpt.dat` on disk and identical recovery reports.

#[cfg(not(miri))]
use core::cell::RefCell;

use carbyne_alloc::{MapConfig, MemoryMap};
#[cfg(not(miri))]
use carbyne_io::{IoPool, IoPoolConfig, RawIoHandle, ShardId, open_dir_sync, unlink_at_sync};
#[cfg(not(miri))]
use carbyne_path::{DirFd, OpenHow, ResolveFlags};
use carbyne_rand::{Rng, Seed};
#[cfg(not(miri))]
use carbyne_runtime::{ShardConfig, ShardCtx, UringReactor, UringReactorConfig};
#[cfg(not(miri))]
use carbyne_sim::{SimConfig, SimEngine, SimStorageConfig};
use carbyne_sim::{SwarmCampaignConfig, SwarmProfile, SwarmRunner, run_m7_storage_seed};
#[cfg(not(miri))]
use carbyne_storage::{
    AppendEntry, CheckpointHeader, CheckpointStore, LogIdentity, RecordLog, SyncMode,
    WalRecoveryAnchor, compact_wal_with_checkpoint,
};
use carbyne_sys::ProcessArgs;
#[cfg(not(miri))]
use carbyne_sys::sys;
#[cfg(not(miri))]
use carbyne_time::OsClock;

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"storage_dst_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_sys::exit(code);
}

// ============================================================================
// 1. Bit-for-Bit Determinism & Swarm DST Campaign (Miri-Clean)
// ============================================================================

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

    // Run a multi-seed Swarm campaign with ASLR determinism canaries.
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

// ============================================================================
// 2. Twin-Backend Conformance (`SimStorage` <-> `LinuxUring` Byte-for-Byte)
// ============================================================================

#[cfg(not(miri))]
struct ConformanceCapture {
    wal_len: usize,
    wal_bytes: [u8; 4096],
    ckpt_len: usize,
    ckpt_bytes: [u8; 4096],
    recovered_lsn: u64,
    recovered_hash: u64,
    recovered_term: u64,
    ckpt_lsn: u64,
    ok: bool,
}

#[cfg(not(miri))]
impl ConformanceCapture {
    const fn new() -> Self {
        Self {
            wal_len: 0,
            wal_bytes: [0u8; 4096],
            ckpt_len: 0,
            ckpt_bytes: [0u8; 4096],
            recovered_lsn: 0,
            recovered_hash: 0,
            recovered_term: 0,
            ckpt_lsn: 0,
            ok: false,
        }
    }
}

#[cfg(not(miri))]
async fn run_conformance_workload<'a>(
    ctx: ShardCtx<'a>,
    dir: carbyne_io::DirCap,
    mut buf: carbyne_io::IoBuf<'a>,
    out: &RefCell<ConformanceCapture>,
) {
    let wal_id = LogIdentity::new(0xC0AF_0001, 0, 0, 0x5741_0000);
    let ckpt_id = LogIdentity::new(0xC0AF_0001, 0, 0, 0x434B_0000);

    // 1. Open fresh WAL and append LSN 1 + batch LSNs 2..=4.
    let (w0, b1) = RecordLog::open_or_recover(
        ctx,
        &dir,
        b"wal.log",
        wal_id,
        WalRecoveryAnchor::Genesis,
        buf,
        None,
        |_| Ok(()),
    )
    .await;
    buf = b1;
    let Ok((mut wal, _)) = w0 else {
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    };

    let (a1, b2) = wal
        .append(
            ctx,
            buf,
            AppendEntry {
                term: 1,
                user_tag: 10,
                flags: 0,
                payload: b"alpha_one",
            },
            SyncMode::DataSync,
            None,
        )
        .await;
    buf = b2;
    if a1.is_err() {
        let _ = wal.close(ctx).await;
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    }

    let batch = [
        AppendEntry {
            term: 1,
            user_tag: 11,
            flags: 0,
            payload: b"beta_two",
        },
        AppendEntry {
            term: 2,
            user_tag: 12,
            flags: 1,
            payload: b"gamma_three",
        },
        AppendEntry {
            term: 2,
            user_tag: 13,
            flags: 1,
            payload: b"delta_four",
        },
    ];

    let (ab, b3) = wal
        .append_batch(ctx, buf, &batch, SyncMode::DataSync, None)
        .await;
    buf = b3;
    if ab.is_err() {
        let _ = wal.close(ctx).await;
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    }

    // 2. Compact WAL with an atomic 700-byte checkpoint (2 sectors).
    let ck_hdr = CheckpointHeader {
        identity: ckpt_id,
        lsn: wal.last_lsn(),
        term: 2,
        wal_chain_hash: wal.prev_hash(),
        payload_len: 700,
        format_version: 1,
    };

    let (comp, b4) = compact_wal_with_checkpoint(
        ctx,
        &dir,
        &mut wal,
        b"ckpt.tmp",
        b"ckpt.dat",
        &ck_hdr,
        buf,
        None,
        |off, dst| {
            for (i, b) in dst.iter_mut().enumerate() {
                *b = ((off + (i as u64)).wrapping_mul(17) ^ 0x5A) as u8;
            }

            Ok(())
        },
    )
    .await;
    buf = b4;
    if comp.is_err() {
        let _ = wal.close(ctx).await;
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    }

    // 3. Append 2 post-compaction records (LSNs 5 and 6), then rollback LSN 6 via `truncate_to`
    // and write a replacement LSN 6 in term 3.
    let (a5, b5) = wal
        .append(
            ctx,
            buf,
            AppendEntry {
                term: 2,
                user_tag: 20,
                flags: 0,
                payload: b"post_five",
            },
            SyncMode::DataSync,
            None,
        )
        .await;
    buf = b5;
    let Ok(r5) = a5 else {
        let _ = wal.close(ctx).await;
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    };

    let (a6_old, b6) = wal
        .append(
            ctx,
            buf,
            AppendEntry {
                term: 2,
                user_tag: 21,
                flags: 0,
                payload: b"stale_six",
            },
            SyncMode::DataSync,
            None,
        )
        .await;
    buf = b6;
    if a6_old.is_err() {
        let _ = wal.close(ctx).await;
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    }

    if wal
        .truncate_to(ctx, r5.byte_offset + 512, r5.lsn, r5.record_hash, None)
        .await
        .is_err()
    {
        let _ = wal.close(ctx).await;
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    }

    let (a6_new, b7) = wal
        .append(
            ctx,
            buf,
            AppendEntry {
                term: 3,
                user_tag: 22,
                flags: 0,
                payload: b"committed_six_term3",
            },
            SyncMode::FullSync,
            None,
        )
        .await;
    buf = b7;
    if a6_new.is_err() {
        let _ = wal.close(ctx).await;
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    }

    let _ = wal.close(ctx).await;

    // 4. Reopen and verify recovery.
    let (ck_load, b8) =
        CheckpointStore::load_verified(ctx, &dir, b"ckpt.dat", ckpt_id, buf, None, |_, _| Ok(()))
            .await;
    buf = b8;
    let Ok(Some(loaded_hdr)) = ck_load else {
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    };

    let (w_rec, b9) = RecordLog::open_or_recover(
        ctx,
        &dir,
        b"wal.log",
        wal_id,
        WalRecoveryAnchor::Checkpoint {
            lsn: loaded_hdr.lsn,
            chain_hash: loaded_hdr.wal_chain_hash,
        },
        buf,
        None,
        |_| Ok(()),
    )
    .await;
    buf = b9;
    let Ok((wal2, rep)) = w_rec else {
        let _ = ctx.close_raw(dir.into_raw(), None).await;
        return;
    };

    let _ = wal2.close(ctx).await;

    // 5. Read raw on-disk bytes of `wal.log` and `ckpt.dat` to compare across backends.
    let rd = OpenHow::read_only();
    let (fw, b10) = ctx
        .open_file_at(&dir, b"wal.log", rd, None, buf, None)
        .await;
    buf = b10;

    if let Ok(f) = fw {
        buf.clear();
        let (rn, b11) = ctx.read_at(&f, 0, buf, None).await;
        buf = b11;

        if let Ok(n) = rn {
            let mut cap = out.borrow_mut();
            cap.wal_len = n;
            cap.wal_bytes[..n].copy_from_slice(&buf.as_slice()[..n]);
        }

        let _ = ctx.close_raw(f.into_raw(), None).await;
    }

    let (fc, b12) = ctx
        .open_file_at(&dir, b"ckpt.dat", rd, None, buf, None)
        .await;
    buf = b12;
    if let Ok(f) = fc {
        buf.clear();
        let (rn, b13) = ctx.read_at(&f, 0, buf, None).await;
        buf = b13;

        if let Ok(n) = rn {
            let mut cap = out.borrow_mut();
            cap.ckpt_len = n;
            cap.ckpt_bytes[..n].copy_from_slice(&buf.as_slice()[..n]);
        }

        let _ = ctx.close_raw(f.into_raw(), None).await;
    }

    drop(buf);
    let _ = ctx.close_raw(dir.into_raw(), None).await;

    let mut cap = out.borrow_mut();
    cap.recovered_lsn = rep.last_lsn;
    cap.recovered_hash = rep.prev_hash;
    cap.recovered_term = rep.highest_term;
    cap.ckpt_lsn = loaded_hdr.lsn;
    cap.ok = true;
}

#[cfg(not(miri))]
fn verify_twin_backend_conformance(args: &ProcessArgs) {
    let cfg = MapConfig::for_args(args);
    let Ok(mut sim_map) = MemoryMap::with_config(4 * 1024 * 1024, cfg) else {
        fail(20, b"sim MemoryMap failed");
    };

    let mut sim_arena = sim_map.arena();
    let mut scfg = SimConfig::new(Seed::from_u64(0x1111), 1, 1);
    scfg.profile = SwarmProfile::healthy();

    scfg.storage = SimStorageConfig {
        num_nodes: 1,
        max_inodes_per_node: 16,
        sector_pool_cap: 128,
        max_sectors_per_node: 128,
        max_open_handles: 16,
    };

    scfg.io_bufs_per_shard = 4;
    scfg.io_buf_size = 4096;
    let Ok(sim_cap_mut) = sim_arena.alloc_val(RefCell::new(ConformanceCapture::new())) else {
        fail(21, b"sim_cap alloc failed");
    };

    let sim_cap_ref: &RefCell<ConformanceCapture> = sim_cap_mut;
    let Ok(mut sim) = SimEngine::new_in(&mut sim_arena, scfg) else {
        fail(21, b"SimEngine init failed");
    };

    let Ok(sim_dir) = sim.open_node_root_dir(0) else {
        fail(22, b"sim open_node_root_dir failed");
    };

    let Some((sim_ctx, sim_pool)) = sim.shard_handles(0, ShardId::ZERO) else {
        fail(23, b"sim pool missing");
    };

    if sim
        .spawn_on(0, ShardId::ZERO, async move {
            let Some(buf) = sim_pool.acquire_one() else {
                return;
            };

            run_conformance_workload(sim_ctx, sim_dir, buf, sim_cap_ref).await;
        })
        .is_err()
    {
        fail(24, b"sim spawn failed");
    }

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(100_000_000), 10_000);

    // Now run the exact same workload on real Linux `io_uring`.
    let pid = carbyne_sys::monotonic_nanos().unwrap_or(1) & 0xFFFF_FFFF;
    let mut path_raw = [core::mem::MaybeUninit::<u8>::uninit(); 96];
    let mut pbuf = carbyne_bytes::ByteBuf::from_uninit_slice(&mut path_raw);
    let _ = core::fmt::write(&mut pbuf, format_args!("/tmp/carbyne_twin_{pid}"));
    let mut dir_bytes = [0u8; 96];
    let dlen = pbuf.len().min(95);
    dir_bytes[..dlen].copy_from_slice(&pbuf.as_bytes()[..dlen]);
    let cstr = core::ffi::CStr::from_bytes_until_nul(&dir_bytes[..=dlen]).unwrap();
    let _ = sys::mkdirat_raw(DirFd::AT_FDCWD.as_raw(), cstr, 0o700);
    let dir_path = &dir_bytes[..dlen];

    let Ok(mut rt_map) = MemoryMap::with_config(4 * 1024 * 1024, cfg) else {
        fail(25, b"rt MemoryMap failed");
    };

    let mut rt_arena = rt_map.arena();
    let Ok(pool_val) = IoPool::new_in(&mut rt_arena, IoPoolConfig::page_4k(4, 4096)) else {
        fail(26, b"rt IoPool failed");
    };

    let Ok(pool_mut) = rt_arena.alloc_val(pool_val) else {
        fail(26, b"rt IoPool box failed");
    };

    let rt_pool: &_ = pool_mut;

    let Ok(rt_cap_mut) = rt_arena.alloc_val(RefCell::new(ConformanceCapture::new())) else {
        fail(27, b"rt_cap alloc failed");
    };

    let rt_cap_ref: &RefCell<ConformanceCapture> = rt_cap_mut;
    let allow_enosys = args.args().any(|a| a == b"--allow-enosys");
    let rcfg = UringReactorConfig::new(ShardConfig::new(ShardId::new(0), Seed::from_u64(0x2222)));

    let mut reactor = match UringReactor::new_in(&mut rt_arena, OsClock::from_args(*args), rcfg) {
        Ok(r) => r,
        Err(_) if allow_enosys => {
            let _ = unlink_at_sync(
                DirFd::AT_FDCWD,
                dir_path,
                carbyne_path::UnlinkFlags::REMOVEDIR,
            );

            return;
        }
        Err(_) => fail(27, b"UringReactor init failed"),
    };

    let ctx = reactor.ctx();
    let Ok(rt_dir) = open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE) else {
        fail(28, b"open_dir_sync failed");
    };

    let _ = reactor.spawn(async move {
        let Some(buf) = rt_pool.acquire_one() else {
            return;
        };

        run_conformance_workload(ctx, rt_dir, buf, rt_cap_ref).await;
    });

    let _ = reactor.run_until_done();

    // Cleanup temp directory.
    if let Ok(d) = open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE)
        && let RawIoHandle::OsFd(fd) = d.raw_handle()
    {
        let dfd = DirFd::from_fd(fd);
        let _ = unlink_at_sync(dfd, b"wal.log", carbyne_path::UnlinkFlags::NONE);
        let _ = unlink_at_sync(dfd, b"ckpt.dat", carbyne_path::UnlinkFlags::NONE);
        let _ = unlink_at_sync(dfd, b"ckpt.tmp", carbyne_path::UnlinkFlags::NONE);
        let _ = sys::close_fd(fd);
    }

    let _ = unlink_at_sync(
        DirFd::AT_FDCWD,
        dir_path,
        carbyne_path::UnlinkFlags::REMOVEDIR,
    );

    let sc = sim_cap_ref.borrow();
    let rc = rt_cap_ref.borrow();
    if !sc.ok || !rc.ok {
        fail(29, b"conformance workload did not complete");
    }

    if sc.recovered_lsn != 6
        || rc.recovered_lsn != 6
        || sc.recovered_hash != rc.recovered_hash
        || sc.recovered_term != 3
        || rc.recovered_term != 3
        || sc.ckpt_lsn != 4
        || rc.ckpt_lsn != 4
    {
        fail(30, b"twin-backend recovery metadata mismatch");
    }

    if sc.wal_len != 1024
        || rc.wal_len != 1024
        || sc.wal_bytes[..sc.wal_len] != rc.wal_bytes[..rc.wal_len]
    {
        fail(31, b"twin-backend wal.log bytes diverged");
    }

    if sc.ckpt_len != 1024
        || rc.ckpt_len != 1024
        || sc.ckpt_bytes[..sc.ckpt_len] != rc.ckpt_bytes[..rc.ckpt_len]
    {
        fail(32, b"twin-backend ckpt.dat bytes diverged");
    }

    let _ = OpenHow::read_only();
}

fn main(args: ProcessArgs) -> i32 {
    verify_seed_determinism_and_swarm(&args);
    #[cfg(not(miri))]
    verify_twin_backend_conformance(&args);

    let _ = carbyne_sys::write_stdout_all(b"storage_dst_suite ok\n");
    0
}

carbyne_sys::entry!(main);
