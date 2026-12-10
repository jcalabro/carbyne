#![no_std]
#![no_main]

use core::cell::Cell;

use carbyne_alloc::Arena;
#[cfg(not(miri))]
use carbyne_collections::SlotMap;
use carbyne_io::ShardId;
use carbyne_path::{FileMode, OpenFlags, OpenHow, ResolveFlags};
use carbyne_rand::Seed;
use carbyne_sim::{
    FaultFilter, SimConfig, SimEngine, SingleSeedRun, SwarmCampaignConfig, SwarmFailure,
    SwarmProfile, SwarmRunner,
};
#[cfg(not(miri))]
use carbyne_sim::{LinkState, SimNet, SimSmp, Watermarks};
#[cfg(not(miri))]
use carbyne_time::{Deadline, Duration};

const MAX_SEEDS_BUDGET: u32 = 500;

fn check(cond: bool, code: i32) {
    if !cond {
        carbyne_prop::fail_exit("sim_nemesis_gauntlet", code);
    }
}

#[cfg(not(miri))]
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }

    h
}

fn create_trunc_how() -> OpenHow {
    OpenHow::new(
        OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC,
        FileMode::PRIVATE_FILE,
        ResolveFlags::BENEATH,
    )
    .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE))
}

const fn compact_gauntlet_cfg(
    seed: Seed,
    nodes: u16,
    shards: u16,
    prof: SwarmProfile,
) -> SimConfig {
    let mut cfg = SimConfig::new(seed, nodes, shards);
    cfg.profile = prof;
    cfg.event_wheel_cap = 256;
    cfg.max_tasks_per_shard = 16;
    cfg.max_timers_per_shard = 16;
    cfg.max_io_per_shard = 16;
    cfg.io_bufs_per_shard = 4;
    cfg.node_partition_bytes = (shards as usize) * (160 * 1024);
    cfg.max_recorded_faults = 128;
    cfg.max_buggify_sites = 16;
    cfg.storage.max_inodes_per_node = 8;
    cfg.storage.max_open_handles = 16;
    cfg.storage.sector_pool_cap = 64;
    cfg.storage.max_sectors_per_node = 64;
    cfg.net.max_sockets = 16;
    cfg.net.packet_pool_cap = 32;
    cfg
}

/// Verifies `SwarmRunner::run_campaign` KILLS a sabotaged mutant (`is_mutant == true`) within
/// `<= 500` seeds, and PASSES the hardened control (`is_mutant == false`).
fn assert_killed_and_control_clean<F>(base_seed: u64, mut runner: F, err_base: i32)
where
    F: FnMut(
        bool,
        &mut Arena<'_>,
        Seed,
        SwarmProfile,
        Option<FaultFilter<'_>>,
    ) -> Result<SingleSeedRun, SwarmFailure>,
{
    let mut kill_cfg = SwarmCampaignConfig::new(Seed::from_u64(base_seed), MAX_SEEDS_BUDGET);
    kill_cfg.arena_bytes = 2 * 1024 * 1024;
    kill_cfg.aslr_canary_every = 0;
    kill_cfg.require_buggify_if_seen = false;

    let mutant_res = SwarmRunner::run_campaign(kill_cfg, |arena, s, prof, filt| {
        runner(true, arena, s, prof, filt)
    });

    check(
        matches!(mutant_res, Err(SwarmFailure::SafetyViolation { .. })),
        err_base,
    );

    let ctrl_seeds = if cfg!(miri) { 1 } else { 16 };
    let mut ctrl_cfg = SwarmCampaignConfig::new(Seed::from_u64(base_seed), ctrl_seeds);
    ctrl_cfg.arena_bytes = 2 * 1024 * 1024;
    ctrl_cfg.aslr_canary_every = if cfg!(miri) { 0 } else { 8 };
    ctrl_cfg.require_buggify_if_seen = false;

    let ctrl_res = SwarmRunner::run_campaign(ctrl_cfg, |arena, s, prof, filt| {
        runner(false, arena, s, prof, filt)
    });

    check(ctrl_res.is_ok(), err_base + 1);
}

/// **M1. Unsynced Parent `DirFd`**
#[allow(clippy::too_many_lines)]
fn gauntlet_m1_unsynced_parent_dir() {
    assert_killed_and_control_clean(
        0xA101_0001,
        |is_mutant, arena, seed, mut prof, filt| {
            prof.storage_eio_ppm = 0;
            prof.storage_enospc_ppm = 0;
            prof.storage_phantom_ppm = 0;
            prof.storage_misdirected_ppm = 0;
            prof.storage_bitrot_ppm = 0;

            let cfg = compact_gauntlet_cfg(seed, 1, 1, prof);
            let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
            sim.set_fault_filter(filt);

            let root = sim
                .open_node_root_dir(0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 1 })?;
            let committed = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;
            let comm_ref: &_ = committed;

            if let Some((ctx, pool)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Some(mut buf) = pool.acquire_one() else {
                        return;
                    };

                    let (f_res, b1) = ctx
                        .open_file_at(&root, b"wal_001.tmp", create_trunc_how(), None, buf, None)
                        .await;
                    buf = b1;
                    if let Ok(f) = f_res {
                        buf.clear();
                        let _ = buf.put_slice(b"COMMITTED_TX_99");
                        let (w_res, b2) = ctx.write_all_at(&f, 0, buf, None).await;
                        buf = b2;

                        if w_res.is_ok() && ctx.fsync(&f, false, None).await.is_ok() {
                            let _ = ctx.close_raw(f.into_raw(), None).await;
                            let (ren_res, b3) = ctx
                                .rename_at(
                                    &root,
                                    carbyne_path::LeafName::from_cstr(c"wal_001.tmp").unwrap(),
                                    &root,
                                    carbyne_path::LeafName::from_cstr(c"wal_001.log").unwrap(),
                                    carbyne_path::RenameFlags::NONE,
                                    buf,
                                    None,
                                )
                                .await;
                            buf = b3;

                            if ren_res.is_ok() {
                                if !is_mutant {
                                    let _ = ctx.fsync_dir(&root, None).await;
                                }

                                comm_ref.set(true);
                            }
                        }
                    }

                    drop(buf);
                    let _ = ctx.close_raw(root.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(20_000_000), 10_000);
            if !committed.get() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 2 });
            }

            sim.crash_node(0);
            sim.reboot_node(0).map_err(SwarmFailure::Alloc)?;

            let recovered_ok = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;
            let rec_ref: &_ = recovered_ok;
            let root2 = sim
                .open_node_root_dir(0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 3 })?;

            if let Some((ctx, pool)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Some(buf) = pool.acquire_one() else {
                        return;
                    };

                    let (f_res, b2) = ctx
                        .open_file_at(
                            &root2,
                            b"wal_001.log",
                            OpenHow::read_only(),
                            None,
                            buf,
                            None,
                        )
                        .await;
                    if let Ok(f) = f_res {
                        let mut full = [0u8; 15];
                        let mut got = 0usize;
                        let mut cur_b = b2;

                        while got < 15 {
                            let (r_res, next_b) = ctx.read_at(&f, got as u64, cur_b, None).await;
                            cur_b = next_b;
                            match r_res {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let take = n.min(15 - got);
                                    full[got..(got + take)]
                                        .copy_from_slice(&cur_b.as_slice()[..take]);
                                    got += take;
                                }
                            }
                        }

                        if got == 15 && &full == b"COMMITTED_TX_99" {
                            rec_ref.set(true);
                        }

                        drop(cur_b);
                        let _ = ctx.close_raw(f.into_raw(), None).await;
                    } else {
                        drop(b2);
                    }

                    let _ = ctx.close_raw(root2.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(40_000_000), 10_000);
            if !recovered_ok.get() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 101 });
            }

            sim.note_committed_ops(1);
            Ok(SingleSeedRun {
                digest: sim.digest(),
                trace_digest: sim.trace_digest(),
                watermarks: sim.watermarks(),
            })
        },
        10,
    );
}

/// **M2. Torn-Sector Checksum Blindness**
#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn gauntlet_m2_torn_sector_checksum_blindness() {
    assert_killed_and_control_clean(
        0xA102_0002,
        |is_mutant, arena, seed, mut prof, filt| {
            prof.storage_eio_ppm = 0;
            prof.storage_enospc_ppm = 0;
            prof.storage_phantom_ppm = 0;
            prof.storage_misdirected_ppm = 0;
            prof.storage_bitrot_ppm = 0;
            prof.storage_short_io_ppm = 0;

            let cfg = compact_gauntlet_cfg(seed, 1, 1, prof);
            let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
            sim.set_fault_filter(filt);

            let root = sim
                .open_node_root_dir(0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 1 })?;

            if let Some((ctx, pool)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Some(mut buf) = pool.acquire_one() else {
                        return;
                    };

                    let (f_res, b1) = ctx
                        .open_file_at(&root, b"wal.bin", create_trunc_how(), None, buf, None)
                        .await;
                    buf = b1;
                    if let Ok(f) = f_res {
                        let _ = ctx.fsync_dir(&root, None).await;
                        buf.clear();
                        let _ = buf.resize_zeroed(4096);
                        let (_, b2) = ctx.write_all_at(&f, 0, buf, None).await;
                        buf = b2;
                        let _ = ctx.fsync(&f, false, None).await;

                        buf.clear();
                        let _ = buf.resize_zeroed(4096);
                        {
                            let s = buf.as_mut_slice();
                            s.fill(0xA5);
                            s[0..8].copy_from_slice(b"WALMAGIC");
                            let csum = fnv1a(&s[16..4096]);
                            s[8..16].copy_from_slice(&csum.to_le_bytes());
                        }

                        let (_, b3) = ctx.write_all_at(&f, 0, buf, None).await;
                        buf = b3;
                        let _ = ctx.close_raw(f.into_raw(), None).await;
                    }

                    drop(buf);
                    let _ = ctx.close_raw(root.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(20_000_000), 10_000);
            sim.crash_node(0);
            sim.reboot_node(0).map_err(SwarmFailure::Alloc)?;

            let corrupted_accepted = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;
            let corr_ref: &_ = corrupted_accepted;
            let root2 = sim
                .open_node_root_dir(0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 2 })?;

            if let Some((ctx, pool)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Some(buf) = pool.acquire_one() else {
                        return;
                    };

                    let (f_res, b1) = ctx
                        .open_file_at(&root2, b"wal.bin", OpenHow::read_only(), None, buf, None)
                        .await;
                    if let Ok(f) = f_res {
                        let (r_res, b2) = ctx.read_at(&f, 0, b1, None).await;
                        if r_res == Ok(4096) {
                            let s = b2.as_slice();
                            let has_magic = s.get(0..8) == Some(b"WALMAGIC");
                            let stored_csum = u64::from_le_bytes(
                                s.get(8..16)
                                    .and_then(|x| x.try_into().ok())
                                    .unwrap_or([0; 8]),
                            );

                            let actual_csum = fnv1a(s.get(16..4096).unwrap_or(&[]));
                            let accepted = if is_mutant {
                                has_magic
                            } else {
                                has_magic && stored_csum == actual_csum
                            };

                            if accepted
                                && s.get(16..4096)
                                    .is_some_and(|p| p.iter().any(|&b| b != 0xA5))
                            {
                                corr_ref.set(true);
                            }
                        }

                        drop(b2);
                        let _ = ctx.close_raw(f.into_raw(), None).await;
                    } else {
                        drop(b1);
                    }

                    let _ = ctx.close_raw(root2.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(40_000_000), 10_000);
            if corrupted_accepted.get() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 102 });
            }

            sim.note_committed_ops(1);
            Ok(SingleSeedRun {
                digest: sim.digest(),
                trace_digest: sim.trace_digest(),
                watermarks: sim.watermarks(),
            })
        },
        20,
    );
}

/// **M3. Misdirected / Phantom Write**
#[cfg(not(miri))]
fn gauntlet_m3_misdirected_or_phantom_write() {
    assert_killed_and_control_clean(
        0xA103_0003,
        |is_mutant, arena, seed, mut prof, filt| {
            prof.storage_eio_ppm = 0;
            prof.storage_enospc_ppm = 0;
            prof.storage_short_io_ppm = 0;
            prof.storage_bitrot_ppm = 0;

            let cfg = compact_gauntlet_cfg(seed, 1, 1, prof);
            let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
            sim.set_fault_filter(filt);

            let root = sim
                .open_node_root_dir(0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 1 })?;
            let bad_read = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;
            let bad_ref: &_ = bad_read;

            if let Some((ctx, pool)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Some(mut buf) = pool.acquire_one() else {
                        return;
                    };

                    let (f_res, b1) = ctx
                        .open_file_at(&root, b"data.db", create_trunc_how(), None, buf, None)
                        .await;
                    buf = b1;
                    if let Ok(f) = f_res {
                        let fill_page =
                            |b: &mut carbyne_io::IoBuf<'_>, lba: u64, epoch: u64, val: u8| {
                                b.clear();
                                let _ = b.resize_zeroed(4096);
                                let p = b.as_mut_slice();
                                p.fill(val);
                                p[8..16].copy_from_slice(&lba.to_le_bytes());
                                p[16..24].copy_from_slice(&epoch.to_le_bytes());
                                let csum = fnv1a(&p[8..4096]);
                                p[0..8].copy_from_slice(&csum.to_le_bytes());
                            };

                        for (off, v) in [(0u64, 0x11u8), (4096u64, 0x22u8)] {
                            fill_page(&mut buf, off, 1, v);
                            let (_, b_next) = ctx.write_all_at(&f, off, buf, None).await;
                            buf = b_next;
                        }

                        let _ = ctx.fsync(&f, false, None).await;

                        fill_page(&mut buf, 0, 2, 0xEE);
                        let (_, b2) = ctx.write_all_at(&f, 0, buf, None).await;
                        buf = b2;

                        let (r_res, b3) = ctx.read_at(&f, 0, buf, None).await;
                        buf = b3;
                        if r_res == Ok(4096) {
                            let s = buf.as_slice();
                            let stored_csum = u64::from_le_bytes(
                                s.get(0..8)
                                    .and_then(|x| x.try_into().ok())
                                    .unwrap_or([0; 8]),
                            );

                            let lba = u64::from_le_bytes(
                                s.get(8..16)
                                    .and_then(|x| x.try_into().ok())
                                    .unwrap_or([0; 8]),
                            );

                            let epoch = u64::from_le_bytes(
                                s.get(16..24)
                                    .and_then(|x| x.try_into().ok())
                                    .unwrap_or([0; 8]),
                            );

                            let csum_ok = stored_csum == fnv1a(s.get(8..4096).unwrap_or(&[]));
                            let accepted = if is_mutant {
                                csum_ok
                            } else {
                                csum_ok && lba == 0 && epoch == 2
                            };

                            if accepted && s.get(24) != Some(&0xEE) {
                                bad_ref.set(true);
                            }
                        }

                        let _ = ctx.close_raw(f.into_raw(), None).await;
                    }

                    drop(buf);
                    let _ = ctx.close_raw(root.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(20_000_000), 10_000);
            if bad_read.get() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 103 });
            }

            sim.note_committed_ops(1);
            Ok(SingleSeedRun {
                digest: sim.digest(),
                trace_digest: sim.trace_digest(),
                watermarks: sim.watermarks(),
            })
        },
        30,
    );
}

/// **M4. TCP Message-Boundary Assumption**
#[cfg(not(miri))]
fn gauntlet_m4_tcp_message_boundary_assumption() {
    assert_killed_and_control_clean(
        0xA104_0004,
        |is_mutant, arena, seed, mut prof, filt| {
            prof.net_drop_ppm = 0;
            prof.net_rst_ppm = 0;

            let cfg = compact_gauntlet_cfg(seed, 2, 1, prof);
            let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
            sim.set_fault_filter(filt);

            let (listener, srv_addr) = sim
                .bind_tcp_listener(0, 9100)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 1 })?;
            let frames_ok = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;
            let ok_ref: &_ = frames_ok;

            if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    if let Ok(conn) = ctx0.accept(&listener, None).await
                        && let Some(mut buf) = pool0.acquire_one()
                    {
                        if is_mutant {
                            let (r1, b1) = ctx0.recv_some(&conn, buf, None).await;
                            buf = b1;
                            let f1_ok =
                                r1 == Ok(128) && buf.as_slice().get(..128) == Some(&[0xAA; 128]);
                            let (r2, b2) = ctx0.recv_some(&conn, buf, None).await;
                            buf = b2;
                            let f2_ok =
                                r2 == Ok(128) && buf.as_slice().get(..128) == Some(&[0xBB; 128]);
                            if f1_ok && f2_ok {
                                ok_ref.set(true);
                            }
                        } else {
                            let mut stream = [0u8; 256];
                            let mut got = 0usize;
                            while got < 256 {
                                let (r, b_next) = ctx0.recv_some(&conn, buf, None).await;
                                buf = b_next;
                                match r {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        let take = n.min(256 - got);
                                        stream[got..(got + take)]
                                            .copy_from_slice(&buf.as_slice()[..take]);
                                        got += take;
                                    }
                                }
                            }

                            if got == 256
                                && stream[0..128] == [0xAA; 128]
                                && stream[128..256] == [0xBB; 128]
                            {
                                ok_ref.set(true);
                            }
                        }

                        drop(buf);
                        let _ = ctx0.close_raw(conn.into_raw(), None).await;
                    }

                    let _ = ctx0.close_raw(listener.into_raw(), None).await;
                });
            }

            let cli = sim
                .open_tcp_socket(1)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 2 })?;
            if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
                let _ = sim.spawn_on(1, ShardId::new(0), async move {
                    if ctx1.connect(&cli, srv_addr, None).await.is_ok()
                        && let Some(mut buf) = pool1.acquire_one()
                    {
                        buf.clear();
                        let _ = buf.put_slice(&[0xAA; 128]);
                        let (_, b1) = ctx1.send_all(&cli, buf, None).await;
                        buf = b1;
                        buf.clear();
                        let _ = buf.put_slice(&[0xBB; 128]);
                        let (_, b2) = ctx1.send_all(&cli, buf, None).await;
                        drop(b2);
                    }

                    let _ = ctx1.close_raw(cli.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(50_000_000), 20_000);
            if !frames_ok.get() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 104 });
            }

            sim.note_committed_ops(1);
            Ok(SingleSeedRun {
                digest: sim.digest(),
                trace_digest: sim.trace_digest(),
                watermarks: sim.watermarks(),
            })
        },
        40,
    );
}

/// **M5. Unchecked Short Write**
#[cfg(not(miri))]
fn gauntlet_m5_unchecked_short_write() {
    assert_killed_and_control_clean(
        0xA105_0005,
        |is_mutant, arena, seed, mut prof, filt| {
            prof.net_drop_ppm = 0;
            prof.net_rst_ppm = 0;

            let cfg = compact_gauntlet_cfg(seed, 2, 1, prof);
            let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
            sim.set_fault_filter(filt);

            let (listener, srv_addr) = sim
                .bind_tcp_listener(0, 9200)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 1 })?;
            let received_bytes = arena
                .alloc_val(Cell::new(0usize))
                .map_err(SwarmFailure::Alloc)?;
            let rx_ref: &_ = received_bytes;

            if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    if let Ok(conn) = ctx0.accept(&listener, None).await
                        && let Some(mut buf) = pool0.acquire_one()
                    {
                        let mut total = 0usize;
                        loop {
                            let (r, b2) = ctx0.recv_some(&conn, buf, None).await;
                            buf = b2;
                            match r {
                                Ok(0) | Err(_) => break,
                                Ok(n) => total += n,
                            }
                        }

                        rx_ref.set(total);
                        drop(buf);
                        let _ = ctx0.close_raw(conn.into_raw(), None).await;
                    }

                    let _ = ctx0.close_raw(listener.into_raw(), None).await;
                });
            }

            let cli = sim
                .open_tcp_socket(1)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 2 })?;
            if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
                let _ = sim.spawn_on(1, ShardId::new(0), async move {
                    if ctx1.connect(&cli, srv_addr, None).await.is_ok()
                        && let Some(mut buf) = pool1.acquire_one()
                    {
                        buf.clear();
                        let _ = buf.put_slice(&[0x5A; 256]);
                        if is_mutant {
                            let (res, b2) = ctx1.send_some(&cli, buf, None, false).await;
                            check(res.is_ok(), 55);
                            drop(b2);
                        } else {
                            let (_, b2) = ctx1.send_all(&cli, buf, None).await;
                            drop(b2);
                        }
                    }

                    let _ = ctx1.close_raw(cli.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(50_000_000), 20_000);
            if received_bytes.get() != 256 {
                return Err(SwarmFailure::SafetyViolation { seed, code: 105 });
            }

            sim.note_committed_ops(1);
            Ok(SingleSeedRun {
                digest: sim.digest(),
                trace_digest: sim.trace_digest(),
                watermarks: sim.watermarks(),
            })
        },
        50,
    );
}

/// **M6. Asymmetric Split-Brain Lease**
#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn gauntlet_m6_asymmetric_split_brain_lease() {
    assert_killed_and_control_clean(
        0xA106_0006,
        |is_mutant, arena, seed, mut prof, filt| {
            prof.net_drop_ppm = 0;
            prof.net_rst_ppm = 0;

            let cfg = compact_gauntlet_cfg(seed, 3, 1, prof);
            let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
            sim.set_fault_filter(filt);

            let do_asym = sim.with_faults(|fc| {
                fc.decide_ppm(
                    carbyne_sim::FaultKind::NetworkPartition,
                    prof.partition_ppm.max(200_000),
                    0,
                    0,
                    6,
                )
            });

            if do_asym {
                sim.set_node_clock_skew_ppm(0, -150_000);
                sim.set_node_clock_skew_ppm(1, 150_000);
                sim.net_mut().set_link_state(0, 1, LinkState::Blackhole);
            }

            let witness_epoch = arena
                .alloc_val(Cell::new(1u64))
                .map_err(SwarmFailure::Alloc)?;
            let node0_leader_at_check = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;
            let node1_leader_at_check = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;

            let (hb_udp_1, hb_addr_1) = sim
                .bind_udp_socket(1, 9601)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 1 })?;
            let (hb_tx_0, _) = sim
                .bind_udp_socket(0, 0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 2 })?;
            let (wit_srv, wit_addr) = sim
                .bind_udp_socket(2, 9602)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 3 })?;
            let (wit_cli_0, _) = sim
                .bind_udp_socket(0, 0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 4 })?;
            let (wit_cli_1, _) = sim
                .bind_udp_socket(1, 0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 5 })?;

            let w_epoch_ref: &_ = witness_epoch;
            let n0_ref: &_ = node0_leader_at_check;
            let n1_ref: &_ = node1_leader_at_check;

            if let Some((ctx2, pool2)) = sim.shard_handles(2, ShardId::new(0)) {
                let _ = sim.spawn_on(2, ShardId::new(0), async move {
                    let Some(mut buf) = pool2.acquire_one() else {
                        return;
                    };

                    let dl = Deadline::after(ctx2.now(), Duration::from_millis_saturating(80));
                    loop {
                        let (res, b2) = ctx2.recv_from(&wit_srv, buf, dl).await;
                        buf = b2;
                        let Ok(n) = res else {
                            break;
                        };

                        if n >= 12 {
                            let s = buf.as_slice();
                            let op = s[0];
                            let req_ep = u64::from_le_bytes(s[1..9].try_into().unwrap_or([0; 8]));
                            let reply_port = u16::from_le_bytes([s[9], s[10]]);
                            let caller_node = u16::from(s[11]);
                            if op == 1 && req_ep > w_epoch_ref.get() {
                                w_epoch_ref.set(req_ep);
                            }

                            let ok_byte = u8::from(req_ep >= w_epoch_ref.get());
                            buf.clear();
                            let _ = buf.put_slice(&[ok_byte]);
                            let peer = SimNet::node_addr(caller_node, reply_port);
                            let (_, b3) = ctx2.send_to(&wit_srv, peer, buf, dl).await;
                            buf = b3;
                        }
                    }

                    drop(buf);
                    let _ = ctx2.close_raw(wit_srv.into_raw(), None).await;
                });
            }

            if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let lease_start = ctx0.now();
                    let Some(mut buf) = pool0.acquire_one() else {
                        return;
                    };

                    buf.clear();
                    let _ = buf.put_slice(b"HB");
                    let (_, b2) = ctx0.send_to(&hb_tx_0, hb_addr_1, buf, None).await;
                    buf = b2;

                    // On Node 0 (-150,000 ppm slow clock), 38ms local = 44.7ms global.
                    let _ = ctx0.sleep(Duration::from_millis_saturating(38)).await;

                    let elapsed_local = ctx0.now().saturating_duration_since(lease_start);
                    if is_mutant {
                        // Mutant trusts raw 40ms local lease without drift bound or witness fencing!
                        if elapsed_local < Duration::from_millis_saturating(40) {
                            n0_ref.set(true);
                        }
                    } else {
                        // Control enforces conservative drift-bounded lease (`40ms * 0.70 = 28ms`)!
                        if elapsed_local < Duration::from_millis_saturating(28)
                            && w_epoch_ref.get() == 1
                        {
                            n0_ref.set(true);
                        }
                    }

                    drop(buf);
                    let _ = ctx0.close_raw(hb_tx_0.into_raw(), None).await;
                    let _ = ctx0.close_raw(wit_cli_0.into_raw(), None).await;
                });
            }

            if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
                let _ = sim.spawn_on(1, ShardId::new(0), async move {
                    let Some(mut buf) = pool1.acquire_one() else {
                        return;
                    };

                    // On Node 1 (+150,000 ppm fast clock), 36ms local = 31.3ms global.
                    let hb_dl = Deadline::after(ctx1.now(), Duration::from_millis_saturating(36));
                    let (hb_res, b2) = ctx1.recv_from(&hb_udp_1, buf, hb_dl).await;
                    buf = b2;

                    if hb_res.is_err() {
                        let mut pkt = [0u8; 12];
                        pkt[0] = 1;
                        pkt[1..9].copy_from_slice(&2u64.to_le_bytes());
                        pkt[9..11].copy_from_slice(&9601u16.to_le_bytes());
                        pkt[11] = 1;
                        buf.clear();
                        let _ = buf.put_slice(&pkt);
                        let (_, b3) = ctx1.send_to(&wit_cli_1, wit_addr, buf, None).await;
                        buf = b3;
                        let eq_dl =
                            Deadline::after(ctx1.now(), Duration::from_millis_saturating(12));
                        let (ack, b4) = ctx1.recv_from(&hb_udp_1, buf, eq_dl).await;
                        buf = b4;
                        if ack == Ok(1) && buf.as_slice().first() == Some(&1) {
                            n1_ref.set(true);
                        }
                    }

                    drop(buf);
                    let _ = ctx1.close_raw(wit_cli_1.into_raw(), None).await;
                    let _ = ctx1.close_raw(hb_udp_1.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(120_000_000), 20_000);
            if node0_leader_at_check.get() && node1_leader_at_check.get() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 106 });
            }

            sim.note_committed_ops(1);
            Ok(SingleSeedRun {
                digest: sim.digest(),
                trace_digest: sim.trace_digest(),
                watermarks: sim.watermarks(),
            })
        },
        60,
    );
}

/// **M7. Out-of-Order `NVMe` Reordering**
#[cfg(not(miri))]
fn gauntlet_m7_out_of_order_nvme_reordering() {
    assert_killed_and_control_clean(
        0xA107_0007,
        |is_mutant, arena, seed, mut prof, filt| {
            prof.storage_eio_ppm = 0;
            prof.storage_enospc_ppm = 0;
            prof.storage_phantom_ppm = 0;
            prof.storage_misdirected_ppm = 0;
            prof.storage_bitrot_ppm = 0;
            prof.storage_short_io_ppm = 0;
            prof.storage_torn_write_ppm = 0;

            let cfg = compact_gauntlet_cfg(seed, 1, 1, prof);
            let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
            sim.set_fault_filter(filt);

            let root = sim
                .open_node_root_dir(0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 1 })?;

            if let Some((ctx, pool)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Some(mut buf) = pool.acquire_one() else {
                        return;
                    };

                    let (f_res, b1) = ctx
                        .open_file_at(&root, b"tx.wal", create_trunc_how(), None, buf, None)
                        .await;
                    buf = b1;
                    if let Ok(f) = f_res {
                        let _ = ctx.fsync_dir(&root, None).await;

                        buf.clear();
                        let _ = buf.put_slice(&[0xCC; 512]);
                        let (_, b2) = ctx.write_all_at(&f, 0, buf, None).await;
                        buf = b2;

                        if !is_mutant {
                            let _ = ctx.fsync(&f, false, None).await;
                        }

                        buf.clear();
                        let _ = buf.put_slice(b"COMMIT=1");
                        let (_, b3) = ctx.write_all_at(&f, 4096, buf, None).await;
                        buf = b3;
                        let _ = ctx.close_raw(f.into_raw(), None).await;
                    }

                    drop(buf);
                    let _ = ctx.close_raw(root.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(20_000_000), 10_000);
            sim.crash_node(0);
            sim.reboot_node(0).map_err(SwarmFailure::Alloc)?;

            let violated = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;
            let v_ref: &_ = violated;
            let root2 = sim
                .open_node_root_dir(0)
                .map_err(|_| SwarmFailure::SafetyViolation { seed, code: 2 })?;

            if let Some((ctx, pool)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Some(buf) = pool.acquire_one() else {
                        return;
                    };

                    let (f_res, b1) = ctx
                        .open_file_at(&root2, b"tx.wal", OpenHow::read_only(), None, buf, None)
                        .await;
                    if let Ok(f) = f_res {
                        let (r_hdr, b2) = ctx.read_at(&f, 4096, b1, None).await;
                        if r_hdr == Ok(8) && b2.as_slice().get(..8) == Some(b"COMMIT=1") {
                            let (r_dat, b3) = ctx.read_at(&f, 0, b2, None).await;
                            if !r_dat.is_ok_and(|n| n >= 512)
                                || b3.as_slice().get(..512) != Some(&[0xCC; 512])
                            {
                                v_ref.set(true);
                            }

                            drop(b3);
                        } else {
                            drop(b2);
                        }

                        let _ = ctx.close_raw(f.into_raw(), None).await;
                    } else {
                        drop(b1);
                    }

                    let _ = ctx.close_raw(root2.into_raw(), None).await;
                });
            }

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(40_000_000), 10_000);
            if violated.get() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 107 });
            }

            sim.note_committed_ops(1);
            Ok(SingleSeedRun {
                digest: sim.digest(),
                trace_digest: sim.trace_digest(),
                watermarks: sim.watermarks(),
            })
        },
        70,
    );
}

/// **M8. Cross-Shard Stale Handle ABA**
#[cfg(not(miri))]
fn gauntlet_m8_cross_shard_stale_handle_aba() {
    assert_killed_and_control_clean(
        0xA108_0008,
        |is_mutant, arena, seed, prof, filt| {
            let cfg = compact_gauntlet_cfg(seed, 1, 2, prof);
            let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
            sim.set_fault_filter(filt);

            let smp_val = SimSmp::<u64>::new_in(arena, 1, 2, 16).map_err(SwarmFailure::Alloc)?;
            let smp_ref: &_ = arena.alloc_val(smp_val).map_err(SwarmFailure::Alloc)?;
            let aba_corrupted = arena
                .alloc_val(Cell::new(false))
                .map_err(SwarmFailure::Alloc)?;
            let aba_ref: &_ = aba_corrupted;

            let sessions_val = SlotMap::<u32>::new_in(arena, 16).map_err(SwarmFailure::Alloc)?;
            let sessions_ref: &_ = arena
                .alloc_val(core::cell::RefCell::new(sessions_val))
                .map_err(SwarmFailure::Alloc)?;

            if let Some((ctx1, _)) = sim.shard_handles(0, ShardId::new(1)) {
                let _ = sim.spawn_on(0, ShardId::new(1), async move {
                    let tok = smp_ref.recv(ctx1, ShardId::new(0)).await;
                    let _ = smp_ref.send(ctx1, ShardId::new(0), tok).await;
                });
            }

            if let Some((ctx0, _)) = sim.shard_handles(0, ShardId::new(0)) {
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Ok(key_a) = sessions_ref.borrow_mut().try_insert(1) else {
                        return;
                    };

                    let wire_tok = if is_mutant {
                        u64::from(key_a.index())
                    } else {
                        key_a.to_u64()
                    };

                    let _ = smp_ref.send(ctx0, ShardId::new(1), wire_tok).await;

                    let _ = ctx0.sleep(Duration::from_micros_saturating(40)).await;
                    let _ = sessions_ref.borrow_mut().remove(key_a);
                    let _ = sessions_ref.borrow_mut().try_insert(2);

                    let reply_tok = smp_ref.recv(ctx0, ShardId::new(1)).await;
                    if is_mutant {
                        #[allow(clippy::cast_possible_truncation)]
                        let raw_idx = reply_tok as u32;
                        let hit_tenant = sessions_ref
                            .borrow()
                            .iter()
                            .find(|(k, _)| k.index() == raw_idx)
                            .map(|(_, &t)| t);
                        if hit_tenant == Some(2) {
                            aba_ref.set(true);
                        }
                    } else if let Some(rk) = carbyne_collections::SlotKey::from_u64(reply_tok)
                        && let Some(&tenant) = sessions_ref.borrow().get(rk)
                        && tenant != 1
                    {
                        aba_ref.set(true);
                    }
                });
            }

            let _ = sim.run_with_smp_until(
                smp_ref,
                carbyne_time::Instant::from_nanos(10_000_000),
                10_000,
            );

            if aba_corrupted.get() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 108 });
            }

            let mut wm: Watermarks = sim.watermarks();
            wm.committed_ops = 1;
            Ok(SingleSeedRun {
                digest: sim.digest(),
                trace_digest: sim.trace_digest(),
                watermarks: wm,
            })
        },
        80,
    );
}

fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    gauntlet_m1_unsynced_parent_dir();
    #[cfg(not(miri))]
    {
        gauntlet_m2_torn_sector_checksum_blindness();
        gauntlet_m3_misdirected_or_phantom_write();
        gauntlet_m4_tcp_message_boundary_assumption();
        gauntlet_m5_unchecked_short_write();
        gauntlet_m6_asymmetric_split_brain_lease();
        gauntlet_m7_out_of_order_nvme_reordering();
        gauntlet_m8_cross_shard_stale_handle_aba();
    }

    let _ = carbyne_sys::write_stdout_all(b"sim_nemesis_gauntlet ok (8/8 mutants killed)\n");
    0
}

carbyne_sys::entry!(main);
