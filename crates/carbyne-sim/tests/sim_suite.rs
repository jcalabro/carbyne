#![no_std]
#![no_main]

use core::cell::Cell;

#[cfg(not(miri))]
use carbyne_alloc::Align;
#[cfg(not(miri))]
use carbyne_bytes::ByteBuf;
use carbyne_io::ShardId;
#[cfg(not(miri))]
use carbyne_io::{ArenaIoExt, CompletionFlags, DmaResource, RawIoHandle, ShutdownHow, Submission};
#[cfg(not(miri))]
use carbyne_path::{FileMode, OpenHow, ResolveFlags};
#[cfg(not(miri))]
use carbyne_rand::SecureRng;
use carbyne_rand::{Rng, Seed};
#[cfg(not(miri))]
use carbyne_runtime::{ArenaRuntimeExt, ShardConfig};
use carbyne_sim::{
    EventToken, EventWheel, FaultKind, RunOutcome, SimConfig, SimEngine, SwarmProfile,
    map_sim_memory,
};
#[cfg(not(miri))]
use carbyne_sim::{
    FaultFilter, FaultShrinker, LinkState, RecordedFault, ScheduleExplorer, SimCliMode,
    SimCliOptions, SimSmp, SwarmCampaignConfig, SwarmFailure, SwarmRunner, parse_u64_dec_or_hex,
};
use carbyne_sys::ErrorKind;
#[cfg(not(miri))]
use carbyne_sys::OsError;
#[cfg(not(miri))]
use carbyne_time::Deadline;
use carbyne_time::{Duration, Instant};

fn check(cond: bool, code: i32) {
    if !cond {
        carbyne_prop::fail_exit("sim_suite", code);
    }
}

const fn compact_miri_sim_cfg(mut cfg: SimConfig) -> SimConfig {
    if cfg!(miri) {
        cfg.event_wheel_cap = 128;
        cfg.max_tasks_per_shard = 16;
        cfg.max_timers_per_shard = 16;
        cfg.max_io_per_shard = 16;
        cfg.io_bufs_per_shard = 4;
        cfg.node_partition_bytes = (cfg.shards_per_node as usize) * (128 * 1024);
        cfg.max_recorded_faults = 32;
        cfg.max_buggify_sites = 16;
        cfg.storage.max_inodes_per_node = 8;
        cfg.storage.max_open_handles = 16;
        cfg.storage.sector_pool_cap = 32;
        cfg.storage.max_sectors_per_node = 32;
        cfg.net.max_sockets = 16;
        cfg.net.packet_pool_cap = 16;
    }

    cfg
}

/// Exhaustive oracle comparing the Inductive 6-Level Bitmask `EventWheel` against a sorted
/// `(at_ns, insertion_seq)` ground-truth reference across multi-level cascades, >68.7s overflow,
/// simultaneous-timestamp FIFO ties, and random `EventToken` cancellations.
#[allow(clippy::too_many_lines)]
fn test_inductive_event_wheel_oracle() {
    #[derive(Clone, Copy)]
    struct RefEv {
        alive: bool,
        at_ns: u64,
        seq: u64,
        tok: Option<EventToken>,
    }

    let wheel_cap = if cfg!(miri) { 128usize } else { 2048usize };
    let map_bytes = if cfg!(miri) {
        256 * 1024
    } else {
        4 * 1024 * 1024
    };

    let Ok(mut map) = map_sim_memory(map_bytes) else {
        carbyne_sys::exit(10);
    };

    let mut arena = map.arena();
    #[allow(clippy::cast_possible_truncation)]
    let Ok(mut wheel) = EventWheel::new_in(&mut arena, wheel_cap as u32, 0, 0u64) else {
        carbyne_sys::exit(11);
    };

    let Ok(oracle) = arena.alloc_with(wheel_cap, |_| RefEv {
        alive: false,
        at_ns: 0,
        seq: 0,
        tok: None,
    }) else {
        carbyne_sys::exit(12);
    };

    let mut rng = Rng::from_seed(Seed::from_u64(0xBEEF_6464_0001));
    let mut next_seq = 1u64;
    let total_steps = if cfg!(miri) { 48usize } else { 6_000usize };
    let max_live = if cfg!(miri) { 64usize } else { 512usize };
    let mut live_cnt = 0usize;

    for _ in 0..total_steps {
        let op = rng.range_u64(10).unwrap_or(0);
        if (op < 6 || live_cnt == 0) && live_cnt < max_live {
            let cur = wheel.now_ns();
            let delta = match rng.range_u64(6).unwrap_or(0) {
                0 => 0,
                1 => rng.range_u64(64).unwrap_or(0),
                2 => rng.range_u64(4_096).unwrap_or(0),
                3 => rng.range_u64(1 << 20).unwrap_or(0),
                4 => rng.range_u64(1 << 35).unwrap_or(0),
                _ => (1u64 << 36) + rng.range_u64(1_000_000).unwrap_or(0),
            };

            let target_ns = cur.saturating_add(delta);
            let seq = next_seq;
            next_seq += 1;

            let Ok(tok) = wheel.push(target_ns, seq) else {
                carbyne_sys::exit(13);
            };

            if let Some(slot) = oracle.iter_mut().find(|e| !e.alive) {
                *slot = RefEv {
                    alive: true,
                    at_ns: target_ns,
                    seq,
                    tok: Some(tok),
                };

                live_cnt += 1;
            }
        } else if op == 6 && live_cnt > 0 {
            #[allow(clippy::cast_possible_truncation)]
            let k = (rng.range_u64(live_cnt as u64).unwrap_or(0)) as usize;
            let mut seen = 0usize;
            for slot in oracle.iter_mut() {
                if slot.alive {
                    if seen == k {
                        slot.alive = false;
                        live_cnt -= 1;
                        if let Some(tok) = slot.tok.take() {
                            let cancelled = wheel.cancel(tok);
                            check(cancelled == Some((slot.at_ns, slot.seq)), 14);
                            check(wheel.cancel(tok).is_none(), 15);
                        }

                        break;
                    }

                    seen += 1;
                }
            }
        } else {
            let mut best_idx = None;
            for (idx, e) in oracle.iter().enumerate() {
                if !e.alive {
                    continue;
                }

                match best_idx {
                    None => best_idx = Some(idx),
                    Some(bi) => {
                        if (e.at_ns, e.seq) < (oracle[bi].at_ns, oracle[bi].seq) {
                            best_idx = Some(idx);
                        }
                    }
                }
            }

            let popped = wheel.pop_next();
            match best_idx {
                None => check(popped.is_none(), 16),
                Some(bi) => {
                    let exp = oracle[bi];
                    oracle[bi].alive = false;
                    live_cnt -= 1;
                    check(popped == Some((exp.at_ns, exp.seq)), 17);
                }
            }
        }
    }

    while live_cnt > 0 {
        let mut best_idx = 0usize;
        let mut found = false;
        for (idx, e) in oracle.iter().enumerate() {
            if e.alive
                && (!found || (e.at_ns, e.seq) < (oracle[best_idx].at_ns, oracle[best_idx].seq))
            {
                best_idx = idx;
                found = true;
            }
        }

        check(found, 18);
        let exp = oracle[best_idx];
        oracle[best_idx].alive = false;
        live_cnt -= 1;
        let got = wheel.pop_next();
        check(got == Some((exp.at_ns, exp.seq)), 19);
    }

    check(wheel.pop_next().is_none(), 20);
}

/// 2. Triple Determinism Proof (Repeatability + Dual-Arena ASLR Canary + Cross-ISA Equivalence).
#[cfg(not(miri))]
fn test_triple_determinism_and_aslr_canary() {
    const EXPECTED_CROSS_ISA_DIGEST: u64 = 0x53da_e50f_ebe9_e67c;
    const EXPECTED_CROSS_ISA_TRACE_DIGEST: u64 = 0x5df3_d142_8b18_4a2a;

    let canonical_seed = Seed::from_u64(0x51A0_0000_2026_0503);
    let mut prof_rng = Rng::from_seed(canonical_seed.derive(b"sim.swarm_profile", 0));
    let profile = SwarmProfile::from_swarm_rng(&mut prof_rng);

    if cfg!(miri) {
        let Ok(mut map) = map_sim_memory(5 * 1024 * 1024) else {
            carbyne_sys::exit(32);
        };

        let mut arena = map.arena();
        let Ok(r) = carbyne_sim::cli::run_reference_cluster_seed(
            &mut arena,
            canonical_seed,
            profile,
            None,
            2,
            1,
            2,
        ) else {
            carbyne_sys::exit(34);
        };

        check(r.digest != 0 && r.trace_digest != 0, 35);
        return;
    }

    let first = SwarmRunner::verify_dual_arena_canary(
        canonical_seed,
        profile,
        5 * 1024 * 1024,
        |arena, s, prof, filt| {
            carbyne_sim::cli::run_reference_cluster_seed(arena, s, prof, filt, 2, 2, 25)
        },
    );

    let Ok(base_run) = first else {
        carbyne_sys::exit(30);
    };

    check(base_run.digest == EXPECTED_CROSS_ISA_DIGEST, 31);
    check(base_run.trace_digest == EXPECTED_CROSS_ISA_TRACE_DIGEST, 31);

    let repeats = 64usize;
    let Ok(mut map) = map_sim_memory(6 * 1024 * 1024) else {
        carbyne_sys::exit(32);
    };

    let Ok(mut scratch) = map.arena().carve_scratch(5 * 1024 * 1024, Align::PAGE_4K) else {
        carbyne_sys::exit(33);
    };

    for _ in 0..repeats {
        let mut scope = scratch.scope();
        let Ok(r) = carbyne_sim::cli::run_reference_cluster_seed(
            &mut scope,
            canonical_seed,
            profile,
            None,
            2,
            2,
            25,
        ) else {
            carbyne_sys::exit(34);
        };

        check(r.digest == base_run.digest, 35);
        check(r.trace_digest == base_run.trace_digest, 36);
    }
}

/// 3. Hard Power-Cord-Pull Crash (`Drop` MUST NEVER RUN!) + Remote TCP `ECONNRESET` + Clean Reboot.
fn test_hard_power_cord_pull_crash_and_reboot() {
    struct MustNeverDropInCrash;
    impl Drop for MustNeverDropInCrash {
        fn drop(&mut self) {
            carbyne_sys::exit(99);
        }
    }

    let Ok(mut map) = map_sim_memory(if cfg!(miri) {
        1024 * 1024
    } else {
        4 * 1024 * 1024
    }) else {
        carbyne_sys::exit(40);
    };

    let mut arena = map.arena();
    let cfg = compact_miri_sim_cfg(SimConfig::new(Seed::from_u64(0xC8A5_4001), 2, 1));
    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        carbyne_sys::exit(41);
    };

    let Ok(peer_saw_rst) = arena.alloc_val(Cell::new(false)) else {
        carbyne_sys::exit(42);
    };

    let Ok(reboot_served) = arena.alloc_val(Cell::new(false)) else {
        carbyne_sys::exit(42);
    };

    let Ok((listener1, addr1)) = sim.bind_tcp_listener(1, 7000) else {
        carbyne_sys::exit(42);
    };

    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
        let _ = sim.spawn_on(1, ShardId::new(0), async move {
            let guard = MustNeverDropInCrash;
            let Ok(conn) = ctx1.accept(&listener1, None).await else {
                core::mem::forget(guard);
                return;
            };

            let Some(buf) = pool1.acquire_one() else {
                core::mem::forget(guard);
                return;
            };

            let _ = ctx1.recv_some(&conn, buf, None).await;
            core::mem::forget(guard);
        });
    }

    let Ok(cli0) = sim.open_tcp_socket(0) else {
        carbyne_sys::exit(43);
    };

    let rst_ref: &_ = peer_saw_rst;
    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            if ctx0.connect(&cli0, addr1, None).await.is_ok()
                && let Some(buf) = pool0.acquire_one()
            {
                let (res, b2) = ctx0.recv_some(&cli0, buf, None).await;
                drop(b2);
                if res.is_err_and(|e| e.kind() == ErrorKind::ConnectionReset) {
                    rst_ref.set(true);
                }
            }

            let _ = ctx0.close_raw(cli0.into_raw(), None).await;
        });
    }

    let _ = sim.run_until(Instant::from_nanos(5_000_000), 10_000);
    sim.crash_node(1);
    check(!sim.is_node_online(1), 44);

    let _ = sim.run_until(Instant::from_nanos(10_000_000), 10_000);
    check(peer_saw_rst.get(), 45);

    check(sim.reboot_node(1).is_ok(), 46);
    check(sim.is_node_online(1), 47);

    let served_ref: &_ = reboot_served;
    let Ok((listener1_new, addr1_new)) = sim.bind_tcp_listener(1, 7000) else {
        carbyne_sys::exit(48);
    };

    if let Some((ctx1_new, _)) = sim.shard_handles(1, ShardId::new(0)) {
        let _ = sim.spawn_on(1, ShardId::new(0), async move {
            if let Ok(c) = ctx1_new.accept(&listener1_new, None).await {
                served_ref.set(true);
                let _ = ctx1_new.close_raw(c.into_raw(), None).await;
            }

            let _ = ctx1_new.close_raw(listener1_new.into_raw(), None).await;
        });
    }

    let Ok(cli0_new) = sim.open_tcp_socket(0) else {
        carbyne_sys::exit(49);
    };

    if let Some((ctx0_new, _)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let _ = ctx0_new.connect(&cli0_new, addr1_new, None).await;
            let _ = ctx0_new.close_raw(cli0_new.into_raw(), None).await;
        });
    }

    let out = sim.run_until(Instant::from_nanos(20_000_000), 10_000);
    check(matches!(out, RunOutcome::Quiescent { .. }), 50);
    check(reboot_served.get(), 51);
}

/// 4. Automatic 4-Shard SPSC + `Semaphore` Deadlock Cycle Detector.
#[cfg(not(miri))]
fn test_deadlock_detector_4_shard_cycle() {
    let dead_seed = Seed::from_u64(0xDEAD_10CC_4444);
    let Ok(mut map) = map_sim_memory(4 * 1024 * 1024) else {
        carbyne_sys::exit(60);
    };

    let mut arena = map.arena();
    let cfg = SimConfig::new(dead_seed, 1, 4);
    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        carbyne_sys::exit(61);
    };

    let Ok(smp_val) = SimSmp::<u32>::new_in(&mut arena, 1, 4, 8) else {
        carbyne_sys::exit(62);
    };

    let Ok(smp) = arena.alloc_val(smp_val) else {
        carbyne_sys::exit(63);
    };

    let Some((ctx0_for_id, _)) = sim.shard_handles(0, ShardId::new(0)) else {
        carbyne_sys::exit(64);
    };

    let sem_id = ctx0_for_id.alloc_sync_id();
    let Ok(sem0_val) =
        carbyne_runtime::sync::Semaphore::new_with_id_in(&mut arena, u64::from(sem_id), 1, 8)
    else {
        carbyne_sys::exit(64);
    };

    let Ok(sem0) = arena.alloc_val(sem0_val) else {
        carbyne_sys::exit(65);
    };

    let smp_ref: &_ = smp;
    let sem_ref: &_ = sem0;

    for s in 0..4u16 {
        let prev_shard = ShardId::new((s + 3) % 4);
        let next_shard = ShardId::new((s + 1) % 4);
        if let Some((ctx, _)) = sim.shard_handles(0, ShardId::new(s)) {
            if s == 0 {
                // Task A acquires `sem0`'s sole permit, then blocks awaiting SPSC reply from Shard 3.
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Ok(_permit) = sem_ref.acquire(ctx, 1, None).await else {
                        return;
                    };

                    let _ = smp_ref.recv(ctx, ShardId::new(3)).await;
                });

                // Task B blocks on `sem0` (`WaitKind::Semaphore`) before sending to Shard 1!
                let _ = sim.spawn_on(0, ShardId::new(0), async move {
                    let Ok(_permit) = sem_ref.acquire(ctx, 1, None).await else {
                        return;
                    };

                    let _ = smp_ref.send(ctx, next_shard, 1).await;
                });
            } else {
                let _ = sim.spawn_on(0, ShardId::new(s), async move {
                    let v = smp_ref.recv(ctx, prev_shard).await;
                    let _ = smp_ref.send(ctx, next_shard, v + 1).await;
                });
            }
        }
    }

    let outcome = sim.run_with_smp_until(smp_ref, Instant::from_nanos(100_000_000), 10_000);
    let RunOutcome::Deadlocked(report) = outcome else {
        carbyne_sys::exit(66);
    };

    check(report.seed == dead_seed, 67);
    check(report.stalled_tasks == 5, 68);
    check(report.edge_len >= 2, 69);

    let mut text_storage = [core::mem::MaybeUninit::uninit(); 1024];
    let mut text = ByteBuf::from_uninit_slice(&mut text_storage);
    report.format_into(&mut text);
    let s = text.as_bytes();
    check(s.starts_with(b"DEADLOCK DETECTED"), 70);
    check(s.windows(5).any(|w| w == b"Seed("), 71);
}

/// Automated Zeller `ddmin` Fault-Schedule Shrinker (Proof S2 Gate C) & DFS Explorer (Proof S5).
#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn test_fault_shrinker_and_dfs_explorer() {
    let Ok(mut map) = map_sim_memory(4 * 1024 * 1024) else {
        carbyne_sys::exit(80);
    };

    let Ok(mut scratch) = map.arena().carve_scratch(2 * 1024 * 1024, Align::PAGE_4K) else {
        carbyne_sys::exit(81);
    };

    let mut prof = SwarmProfile::healthy();
    prof.buggify_ppm = 500_000;
    prof.storage_bitrot_ppm = 450_000;

    let mut failing_seed = Seed::from_u64(0x5481_9999);
    for cand in 0..64u64 {
        let s = Seed::from_u64(0x5481_9999 + cand);
        let mut scope = scratch.scope();
        let Ok(mut fc) = carbyne_sim::FaultController::new_in(&mut scope, s, prof, 128, 32) else {
            carbyne_sys::exit(81);
        };

        let mut hit = false;
        for step in 0..32u64 {
            let _ = fc.eval_buggify(0x1000 + step, Instant::from_nanos(step * 100), 0);
            if fc.decide_ppm(
                FaultKind::StorageBitrot,
                prof.storage_bitrot_ppm,
                step * 100,
                0,
                step * 512,
            ) && step == 8
            {
                hit = true;
            }
        }

        if hit && fc.candidate_fault_count() >= 10 {
            failing_seed = s;
            break;
        }
    }

    let shrink_res = FaultShrinker::shrink(
        &mut scratch,
        failing_seed,
        prof,
        128,
        |arena, s, p, filt: Option<FaultFilter<'_>>, out_rec: &mut [RecordedFault]| {
            let mut fc = carbyne_sim::FaultController::new_in(arena, s, p, 128, 32)?;
            fc.set_filter(filt);
            let mut corrupted = false;

            for step in 0..32u64 {
                let _ = fc.eval_buggify(0x1000 + step, Instant::from_nanos(step * 100), 0);
                if fc.decide_ppm(
                    FaultKind::StorageBitrot,
                    p.storage_bitrot_ppm,
                    step * 100,
                    0,
                    step * 512,
                ) && step == 8
                {
                    corrupted = true;
                }
            }

            let src = fc.recorded_faults();
            let n = src.len().min(out_rec.len());
            out_rec[..n].copy_from_slice(&src[..n]);
            Ok((corrupted, fc.candidate_fault_count(), n))
        },
    );

    let Ok(Some(shrunk)) = shrink_res else {
        carbyne_sys::exit(82);
    };

    check(shrunk.initial_fault_count >= 10, 83);
    check(shrunk.minimal_fault_count == 1, 84);
    check(shrunk.minimal_len == 1, 85);
    let Some(sole_fault) = shrunk.minimal_faults[0] else {
        carbyne_sys::exit(86);
    };

    check(sole_fault.kind == FaultKind::StorageBitrot, 87);
    check(sole_fault.detail == 8 * 512, 88);

    let exp_res = ScheduleExplorer::explore_all(&mut scratch, 256, |arena, cursor| {
        let mut scfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(1));
        scfg.max_tasks = 16;
        scfg.max_scopes = 4;
        scfg.max_timers = 16;
        scfg.max_inflight_io = 16;
        scfg.inline_slabs = carbyne_runtime::InlineSlabConfig::new(16, 4, 2);
        scfg.register_debug_root = false;
        let Ok(mut exec) = arena.carve_shard_executor(scfg) else {
            return Err(89);
        };

        let Ok(pool) = arena.carve_io_pool(carbyne_io::IoPoolConfig::sector_512(4, 512)) else {
            return Err(90);
        };

        let pool_ref: &_ = arena.alloc_val(pool).map_err(|_| 91)?;
        let ctx = exec.ctx();

        let cancel_before_flush = cursor.fork_bool();
        let cqe_wins_race = cursor.fork_bool();
        let deadline_mode = cursor.choose(3);

        let dl = if deadline_mode == 0 {
            None
        } else {
            Deadline::after(ctx.now(), Duration::from_nanos(100))
        };

        let Ok(h) = ctx.spawn(async move {
            let Some(b) = pool_ref.acquire_one() else {
                return;
            };

            let (_, b2) = ctx
                .submit_io(Submission::nop(), DmaResource::ReadBuf(b), dl)
                .await;
            drop(b2.into_io_buf());
        }) else {
            return Err(92);
        };

        let _ = exec.poll_ready_tasks(8);
        if cancel_before_flush {
            let _ = h.cancel();
            let _ = exec.poll_ready_tasks(8);
        }

        let mut flushed_key = None;
        let _ = exec.flush_staged_io(8, |v| flushed_key = Some(v.key));

        if !cancel_before_flush && deadline_mode == 2 {
            let _ = exec.advance_time(Instant::from_nanos(200));
            let _ = exec.poll_ready_tasks(8);
        }

        if let Some(fk) = flushed_key {
            let res = if cqe_wins_race {
                Ok(0)
            } else {
                Err(OsError::from_sim(ErrorKind::Canceled))
            };

            let _ = exec.reap_completions(&[carbyne_io::Completion::for_key(
                fk,
                res,
                CompletionFlags::NONE,
            )]);

            let _ = exec.poll_ready_tasks(8);
        }

        drop(exec);
        if pool_ref.available() != 4 {
            return Err(93);
        }

        Ok(())
    });

    let Ok(summary) = exp_res else {
        carbyne_sys::exit(94);
    };

    check(summary.exhausted_all, 95);
    check(summary.interleavings_explored == 12, 96);
}

/// Capability Path Confinement (`RESOLVE_BENEATH`, `NO_SYMLINKS`), `O_DIRECT`, `Statx`,
/// Multishot `Accept`, Two-Stage `SEND_ZC` (`NOTIF`), UDP, and CLI Parser checks.
#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn test_confinement_multishot_sendzc_and_cli() {
    check(
        parse_u64_dec_or_hex(b"0xdead_beef") == Some(0xdead_beef),
        100,
    );

    check(parse_u64_dec_or_hex(b"12345") == Some(12345), 101);
    check(parse_u64_dec_or_hex(b"0x").is_none(), 102);

    let Ok(parsed) =
        SimCliOptions::parse_slice(&[b"carbyne_sim", b"--seed", b"0x1234", b"--canary"])
    else {
        carbyne_sys::exit(103);
    };

    check(parsed.mode == SimCliMode::Canary, 104);
    check(parsed.seed == Seed::from_u64(0x1234), 105);

    let Ok(mut map) = map_sim_memory(4 * 1024 * 1024) else {
        carbyne_sys::exit(106);
    };

    let mut arena = map.arena();
    let cfg = SimConfig::new(Seed::from_u64(0x7777), 2, 1);
    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        carbyne_sys::exit(107);
    };

    let Ok(root0) = sim.open_node_root_dir(0) else {
        carbyne_sys::exit(108);
    };

    check(
        sim.storage_mut()
            .create_symlink(0, &root0, b"escape_link", b"../secret")
            .is_ok(),
        109,
    );

    sim.net_mut().set_link_state(0, 1, LinkState::Blackhole);
    check(sim.net().link_state(0, 1) == LinkState::Blackhole, 110);
    check(sim.net().link_state(1, 0) == LinkState::Up, 111);
    sim.net_mut().heal_all_links();

    let Ok((ms_listener, ms_addr)) = sim.bind_tcp_listener(0, 8181) else {
        carbyne_sys::exit(112);
    };

    let Ok((udp_srv, udp_srv_addr)) = sim.bind_udp_socket(0, 8282) else {
        carbyne_sys::exit(113);
    };

    let Ok((udp_cli, _)) = sim.bind_udp_socket(1, 0) else {
        carbyne_sys::exit(114);
    };

    let Ok(done_flags) = arena.alloc_val(Cell::new(0u32)) else {
        carbyne_sys::exit(114);
    };

    let flags_ref: &_ = done_flags;

    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let Some(mut buf) = pool0.acquire_one() else {
                return;
            };

            let (esc1, b1) = ctx0
                .open_file_at(
                    &root0,
                    b"../etc/passwd",
                    OpenHow::read_only(),
                    None,
                    buf,
                    None,
                )
                .await;
            buf = b1;
            if esc1.is_err_and(|e| e.kind() == ErrorKind::NotCapable) {
                flags_ref.set(flags_ref.get() | 1);
            }

            let (esc2, b2) = ctx0
                .open_file_at(
                    &root0,
                    b"escape_link",
                    OpenHow::read_only(),
                    None,
                    buf,
                    None,
                )
                .await;
            buf = b2;
            let Ok(no_sym_how) = OpenHow::read_only()
                .with_resolve(ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS)
            else {
                return;
            };

            let (esc3, b3) = ctx0
                .open_file_at(&root0, b"escape_link", no_sym_how, None, buf, None)
                .await;
            buf = b3;
            if esc2.is_err_and(|e| e.kind() == ErrorKind::NotCapable)
                && esc3.is_err_and(|e| e.kind() == ErrorKind::TooManySymlinks)
            {
                flags_ref.set(flags_ref.get() | 2);
            }

            let Ok(direct_how) = OpenHow::create_read_write(FileMode::PRIVATE_FILE).with_direct()
            else {
                return;
            };

            let (f_res, b4) = ctx0
                .open_file_at(
                    &root0,
                    b"direct.bin",
                    direct_how,
                    Some(Align::SECTOR_512),
                    buf,
                    None,
                )
                .await;
            buf = b4;
            if let Ok(dfile) = f_res {
                buf.clear();
                let _ = buf.resize_zeroed(512);
                let (w_res, b5) = ctx0.write_at(&dfile, 0, buf, None).await;
                buf = b5;
                if w_res == Ok(512) {
                    flags_ref.set(flags_ref.get() | 4);
                }

                let _ = ctx0.close_raw(dfile.into_raw(), None).await;
            }

            if let Some(leaf) = carbyne_path::LeafName::from_cstr(c"direct.bin")
                && let Ok(st_sub) = Submission::stat_at(&root0, leaf, &mut buf)
            {
                let (st_res, dma) = ctx0
                    .submit_io(st_sub, DmaResource::ReadBuf(buf), None)
                    .await;
                let Some(rb) = dma.into_io_buf() else {
                    return;
                };

                buf = rb;
                if st_res.is_ok()
                    && let Some(stat) = carbyne_io::FileStat::decode_wire(buf.as_slice())
                    && stat.is_file()
                    && stat.size == 512
                {
                    flags_ref.set(flags_ref.get() | 8);
                }
            }

            let mut ms = ctx0.submit_multishot(Submission::accept(&ms_listener, true));
            if let Some((Ok(raw1), _)) = ms.next(None).await
                && let Some((Ok(raw2), _)) = ms.next(None).await
            {
                let c1 = carbyne_io::TcpConn::from_raw(RawIoHandle::unpack_virtual_u32(raw1));
                let c2 = carbyne_io::TcpConn::from_raw(RawIoHandle::unpack_virtual_u32(raw2));
                let (r1, b6) = ctx0.recv_some(&c1, buf, None).await;
                buf = b6;
                if r1.is_ok() {
                    flags_ref.set(flags_ref.get() | 16);
                }

                let _ = ctx0.close_raw(c1.into_raw(), None).await;
                let _ = ctx0.close_raw(c2.into_raw(), None).await;
            }

            drop(ms);

            let (u_res, b7) = ctx0.recv_from(&udp_srv, buf, None).await;
            buf = b7;
            if u_res == Ok(4) && buf.as_slice().get(..4) == Some(b"PING") {
                flags_ref.set(flags_ref.get() | 32);
            }

            drop(buf);
            let _ = ctx0.close_raw(udp_srv.into_raw(), None).await;
            let _ = ctx0.close_raw(ms_listener.into_raw(), None).await;
            let _ = ctx0.close_raw(root0.into_raw(), None).await;
        });
    }

    let Ok(c_sock1) = sim.open_tcp_socket(1) else {
        carbyne_sys::exit(115);
    };

    let Ok(c_sock2) = sim.open_tcp_socket(1) else {
        carbyne_sys::exit(116);
    };

    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
        let _ = sim.spawn_on(1, ShardId::new(0), async move {
            let Some(mut b) = pool1.acquire_one() else {
                return;
            };

            if ctx1.connect(&c_sock1, ms_addr, None).await.is_ok() {
                b.clear();
                let _ = b.put_slice(b"HELLO_ZC");
                let (zc_res, b_ret) = ctx1.send_some(&c_sock1, b, None, true).await;
                b = b_ret;
                check(zc_res.is_ok(), 117);
                let _ = ctx1.shutdown(&c_sock1, ShutdownHow::Write, None).await;
            }

            let _ = ctx1.connect(&c_sock2, ms_addr, None).await;
            b.clear();
            let _ = b.put_slice(b"PING");
            let (_, b_udp) = ctx1.send_to(&udp_cli, udp_srv_addr, b, None).await;
            drop(b_udp);
            let _ = ctx1.close_raw(udp_cli.into_raw(), None).await;
            let _ = ctx1.close_raw(c_sock1.into_raw(), None).await;
            let _ = ctx1.close_raw(c_sock2.into_raw(), None).await;
        });
    }

    let out = sim.run_until(Instant::from_nanos(50_000_000), 50_000);
    check(matches!(out, RunOutcome::Quiescent { .. }), 118);
    check(done_flags.get() == 0b11_1111, 119);

    let mut vac_cfg = SwarmCampaignConfig::new(Seed::from_u64(0x99), 1);
    vac_cfg.aslr_canary_every = 0;
    vac_cfg.arena_bytes = 2 * 1024 * 1024;

    let vac_res = SwarmRunner::run_campaign(vac_cfg, |_a, _s, _p, _f| {
        Ok(carbyne_sim::SingleSeedRun {
            digest: 1,
            trace_digest: 1,
            watermarks: carbyne_sim::Watermarks::new(),
        })
    });

    check(
        matches!(vac_res, Err(SwarmFailure::VacuousZeroCommits)),
        120,
    );
}

/// Stopping Point #2 Adversarial Review Regressions (`C1`, `C2`, `H1`..`H6`, `M1`..`M7`).
#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn test_adversarial_sp2_regressions() {
    // 1. `C1` + `C2` + `H1` + `M4`: Sector refcount conservation across sync->overwrite->crash->reboot->overwrite->crash,
    //    stale `ShardCtx<'a>` safety across reboot, `SimSmp` crash reset, and multi-task fan-in waiters.
    let Ok(mut map) = map_sim_memory(12 * 1024 * 1024) else {
        carbyne_sys::exit(121);
    };

    let mut arena = map.arena();
    let mut cfg = SimConfig::new(Seed::from_u64(0x5B02_C1C2), 1, 2);
    cfg.io_buf_size = 16_384; // `M7`: > 4 KiB `IoBuf` capacity (`16 KiB`)!
    cfg.profile = SwarmProfile::healthy();
    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        carbyne_sys::exit(122);
    };

    let Ok(smp_val) = SimSmp::<u64>::new_in(&mut arena, 1, 2, 1) else {
        carbyne_sys::exit(122);
    };

    let Ok(smp_mut) = arena.alloc_val(smp_val) else {
        carbyne_sys::exit(122);
    };

    let smp: &_ = smp_mut;

    let Some((stale_ctx, stale_pool)) = sim.shard_handles(0, ShardId::new(0)) else {
        carbyne_sys::exit(123);
    };

    let Some(held_across_crash_buf) = stale_pool.acquire_one() else {
        carbyne_sys::exit(123);
    };

    let Ok(root0) = sim.open_node_root_dir(0) else {
        carbyne_sys::exit(123);
    };

    // Park a task on `SimSmp::recv` on shard 1 before crashing node 0 (`H1`), while shard 0 writes+syncs+overwrites `a.dat` (`C1`).
    if let Some((ctx1, _)) = sim.shard_handles(0, ShardId::new(1)) {
        let _ = sim.spawn_on(0, ShardId::new(1), async move {
            let _ = smp.recv(ctx1, ShardId::new(0)).await;
        });
    }

    let _ = sim.spawn_on(0, ShardId::new(0), async move {
        let Some(mut b) = stale_pool.acquire_one() else {
            return;
        };

        let how = OpenHow::new(
            carbyne_path::OpenFlags::RDWR
                | carbyne_path::OpenFlags::CREAT
                | carbyne_path::OpenFlags::TRUNC,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
        let (f_res, b1) = stale_ctx
            .open_file_at(&root0, b"a.dat", how, None, b, None)
            .await;
        b = b1;
        let Ok(file) = f_res else {
            return;
        };

        let _ = b.resize_zeroed(12_288);
        b.as_mut_slice().fill(0xAA);
        let (w1, b2) = stale_ctx.write_all_at(&file, 0, b, None).await;
        b = b2;
        if w1.is_err() {
            return;
        }

        let _ = stale_ctx.fsync(&file, false, None).await;
        let _ = stale_ctx.fsync_dir(&root0, None).await;
        // Overwrite offset 0 (`rc(A)` drops to 1 while `vs = B`) WITHOUT fsync!
        b.as_mut_slice()[..512].fill(0xBB);
        let (_, b3) = stale_ctx.write_at(&file, 0, b, None).await;
        drop(b3);
    });

    let _ = sim.run_with_smp_until(smp, Instant::from_nanos(5_000_000), 10_000);

    // Crash #1 -> `vol[0]` reverts to `A`; `share_sector(A)` MUST restore `rc(A) == 2` (`C1`)!
    sim.crash_node(0);
    check(sim.storage().verify_sector_refcounts(), 124);
    check(sim.reboot_node(0).is_ok(), 125);

    // `C2`: Using `stale_ctx` or dropping `held_across_crash_buf` after `reboot_node` MUST be 100% memory-safe!
    check(stale_ctx.spawn(async {}).is_err(), 126);
    drop(held_across_crash_buf);

    // Rebooted node: verify `12_288 B` single-call `read_at` (`M7`), overwrite `a.dat` + allocate `b.dat`, and test 2-sender fan-in on `smp` (`H1` + `M4`)!
    let Ok(root_reb) = sim.open_node_root_dir(0) else {
        carbyne_sys::exit(127);
    };

    let Ok(ok_post_reboot) = arena.alloc_val(Cell::new(false)) else {
        carbyne_sys::exit(127);
    };

    let ok_ref: &_ = ok_post_reboot;
    if let Some((rctx1, _)) = sim.shard_handles(0, ShardId::new(1)) {
        let _ = sim.spawn_on(0, ShardId::new(1), async move {
            let v1 = smp.recv(rctx1, ShardId::new(0)).await;
            let v2 = smp.recv(rctx1, ShardId::new(0)).await;
            let v3 = smp.recv(rctx1, ShardId::new(0)).await;
            let _ = smp.send(rctx1, ShardId::new(0), v1 + v2 + v3).await;
        });
    }

    if let Some((rctx0, rpool0)) = sim.shard_handles(0, ShardId::new(0)) {
        // Two concurrent senders on the capacity-1 SPSC channel (`M4` multi-waiter test).
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let _ = smp.send(rctx0, ShardId::new(1), 10).await;
            let _ = smp.send(rctx0, ShardId::new(1), 20).await;
        });

        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let _ = smp.send(rctx0, ShardId::new(1), 30).await;
        });

        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let sum = smp.recv(rctx0, ShardId::new(1)).await;
            if sum != 60 {
                return;
            }

            let Some(mut b) = rpool0.acquire_one() else {
                return;
            };

            let rw_how = OpenHow::new(
                carbyne_path::OpenFlags::RDWR,
                FileMode::ZERO,
                ResolveFlags::BENEATH,
            )
            .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
            let (f_res, b1) = rctx0
                .open_file_at(&root_reb, b"a.dat", rw_how, None, b, None)
                .await;
            b = b1;
            let Ok(file_a) = f_res else {
                return;
            };

            // `M7`: Single `read_at` into `16 KiB` `IoBuf` must return all `12,288` bytes!
            let (r_res, b2) = rctx0.read_at(&file_a, 0, b, None).await;
            b = b2;
            if r_res != Ok(12_288) || !b.as_slice().iter().all(|&x| x == 0xAA) {
                return;
            }

            // Overwrite `a.dat` offset 0 (`EnsureWritable` COW releases 1 ref of `A`), then allocate `b.dat`!
            b.clear();
            let _ = b.resize_zeroed(512);
            b.as_mut_slice().fill(0xCC);
            let (_, b3) = rctx0.write_at(&file_a, 0, b, None).await;
            b = b3;

            let how_c = OpenHow::create_read_write(FileMode::PRIVATE_FILE);
            let (other_open_res, b4) = rctx0
                .open_file_at(&root_reb, b"b.dat", how_c, None, b, None)
                .await;
            b = b4;

            if let Ok(file_b) = other_open_res {
                b.clear();
                let _ = b.resize_zeroed(512);
                b.as_mut_slice().fill(0xDD);
                let (_, b5) = rctx0.write_all_at(&file_b, 0, b, None).await;
                b = b5;
                let _ = rctx0.fsync(&file_b, false, None).await;
                let _ = rctx0.fsync_dir(&root_reb, None).await;
            }

            drop(b);
            ok_ref.set(true);
        });
    }

    let _ = sim.run_with_smp_until(smp, Instant::from_nanos(20_000_000), 20_000);
    check(ok_post_reboot.get(), 128);

    // Crash #2: `a.dat`'s durable bytes MUST STILL be `0xAA` (never overwritten by `b.dat`'s `0xDD`!), and refcounts exact!
    sim.crash_node(0);
    check(sim.storage().verify_sector_refcounts(), 129);
    check(sim.reboot_node(0).is_ok(), 130);
    let Ok(root_reb2) = sim.open_node_root_dir(0) else {
        carbyne_sys::exit(130);
    };

    let Ok(verified_durable) = arena.alloc_val(Cell::new(false)) else {
        carbyne_sys::exit(130);
    };

    let vd_ref: &_ = verified_durable;
    if let Some((ctx_v, pool_v)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let Some(b) = pool_v.acquire_one() else {
                return;
            };

            let (f_res, b1) = ctx_v
                .open_file_at(&root_reb2, b"a.dat", OpenHow::read_only(), None, b, None)
                .await;
            let Ok(fa) = f_res else {
                return;
            };

            let (r_res, b2) = ctx_v.read_at(&fa, 0, b1, None).await;
            if r_res == Ok(12_288) && b2.as_slice().iter().all(|&x| x == 0xAA) {
                vd_ref.set(true);
            }
        });
    }

    let _ = sim.run_until(Instant::from_nanos(10_000_000), 10_000);
    check(
        verified_durable.get() && sim.storage().verify_sector_refcounts(),
        131,
    );

    // 2. `H3` (>16 KiB TCP RX overflow) + `H4` (Blackhole `close` FIN delivery) + `H2` (cancelled Open/SendZc conservation) + `H6` (256-bit CLI seed).
    let derived = Seed::from_u64(0x1234).derive(b"sim.swarm_seed", 17);
    let mut hex_arg = [0u8; 66];
    hex_arg[0] = b'0';
    hex_arg[1] = b'x';

    for (i, &byte) in derived.as_bytes().iter().enumerate() {
        const H: &[u8; 16] = b"0123456789abcdef";
        hex_arg[2 + i * 2] = H[(byte >> 4) as usize];
        hex_arg[2 + i * 2 + 1] = H[(byte & 0x0f) as usize];
    }

    let Ok(cli256) = SimCliOptions::parse_slice(&[b"carbyne_sim", b"--seed", &hex_arg]) else {
        carbyne_sys::exit(132);
    };

    check(cli256.seed == derived, 132);

    let mut ncfg = SimConfig::new(Seed::from_u64(0x5B02_4344), 2, 1);
    ncfg.profile = SwarmProfile::healthy();
    ncfg.storage.max_open_handles = 12;
    let Ok(mut nsim) = SimEngine::new_in(&mut arena, ncfg) else {
        carbyne_sys::exit(133);
    };

    let Ok((lst, saddr)) = nsim.bind_tcp_listener(0, 9300) else {
        carbyne_sys::exit(133);
    };

    let Ok(csock) = nsim.open_tcp_socket(1) else {
        carbyne_sys::exit(133);
    };

    let Ok(nroot) = nsim.open_node_root_dir(0) else {
        carbyne_sys::exit(133);
    };

    let Ok(stream_ok) = arena.alloc_val(Cell::new(false)) else {
        carbyne_sys::exit(133);
    };

    let stream_ok_ref: &_ = stream_ok;

    if let Some((sctx, spool)) = nsim.shard_handles(0, ShardId::new(0)) {
        let _ = nsim.spawn_on(0, ShardId::new(0), async move {
            // `H2`: Cancel 24 `open_file_at` futures on a 12-slot handle table without leaking handles!
            let iters = if cfg!(miri) { 3usize } else { 24usize };
            for _ in 0..iters {
                let Some(b) = spool.acquire_one() else {
                    return;
                };

                drop(sctx.open_file_at(&nroot, b"no.txt", OpenHow::read_only(), None, b, None));
                sctx.yield_now().await;
            }

            let Ok(conn) = sctx.accept(&lst, None).await else {
                return;
            };

            // Wait until sender has stuffed 24 KiB (> 16 KiB `SOCK_RX_BUF_BYTES`) AND closed under Blackhole + healed!
            let _ = sctx.sleep(Duration::from_millis_saturating(20)).await;
            let Some(mut buf) = spool.acquire_one() else {
                return;
            };

            let mut total = 0usize;
            loop {
                let (r, b2) = sctx.recv_some(&conn, buf, None).await;
                buf = b2;
                match r {
                    Ok(0) => break,
                    Ok(n) => {
                        if !buf.as_slice()[..n].iter().all(|&v| v == 0x5A) {
                            return;
                        }

                        total += n;
                    }
                    Err(_) => return,
                }
            }

            drop(buf);
            let _ = sctx.close_raw(conn.into_raw(), None).await;
            let _ = sctx.close_raw(lst.into_raw(), None).await;
            let _ = sctx.close_raw(nroot.into_raw(), None).await;
            if total == 24 * 1024 + 128 {
                stream_ok_ref.set(true);
            }
        });
    }

    if let Some((cctx, cpool)) = nsim.shard_handles(1, ShardId::new(0)) {
        let _ = nsim.spawn_on(1, ShardId::new(0), async move {
            if cctx.connect(&csock, saddr, None).await.is_err() {
                return;
            }

            let Some(mut buf) = cpool.acquire_one() else {
                return;
            };

            let _ = buf.resize_zeroed(4_096);
            buf.as_mut_slice().fill(0x5A);
            for _ in 0..6 {
                let (sr, b2) = cctx.send_all(&csock, buf, None).await;
                buf = b2;
                if sr.is_err() {
                    return;
                }
            }

            // Wait for test harness to enable Blackhole at 5ms, then send 128B + close!
            let _ = cctx.sleep(Duration::from_millis_saturating(8)).await;
            buf.truncate(128);
            let (_, b3) = cctx.send_all(&csock, buf, None).await;
            drop(b3);
            let _ = cctx.close_raw(csock.into_raw(), None).await;
        });
    }

    let _ = nsim.run_until(Instant::from_nanos(5_000_000), 10_000);
    nsim.net_mut().set_link_state(1, 0, LinkState::Blackhole);
    let _ = nsim.run_until(Instant::from_nanos(12_000_000), 10_000);
    nsim.heal_network();
    let _ = nsim.run_until(Instant::from_nanos(50_000_000), 50_000);
    check(stream_ok.get(), 134);
    if let Some((_, spool)) = nsim.shard_handles(0, ShardId::new(0)) {
        check(spool.available() == spool.capacity(), 135);
    }
}

#[cfg(not(miri))]
#[allow(clippy::future_not_send)]
async fn recv_exact_into<'b>(
    ctx: carbyne_runtime::ShardCtx<'b>,
    conn: &carbyne_io::TcpConn,
    mut buf: carbyne_io::IoBuf<'b>,
    dst: &mut [u8],
) -> Option<carbyne_io::IoBuf<'b>> {
    let mut got = 0usize;
    while got < dst.len() {
        buf.clear();
        let (rr, b2) = ctx.recv_some(conn, buf, None).await;
        buf = b2;
        let Ok(n) = rr else { return None };
        if n == 0 {
            return None;
        }

        let take = n.min(dst.len() - got);
        dst[got..got + take].copy_from_slice(&buf.as_slice()[..take]);
        got += take;
    }

    Some(buf)
}

#[cfg(not(miri))]
fn pq_verify_and_encrypt(
    verifying_key: &carbyne_crypto::Ed25519MlDsa65VerifyingKey,
    wire: &[u8],
    rng: &mut SecureRng,
    out: &mut [u8],
) {
    let (pk_bytes, sig_bytes) = wire.split_at(carbyne_crypto::X25519MlKem768PublicKey::LEN);
    let srv_sig = carbyne_crypto::Ed25519MlDsa65Signature::from_bytes(sig_bytes).unwrap();
    verifying_key.verify(pk_bytes, &srv_sig).unwrap();
    let srv_pk = carbyne_crypto::X25519MlKem768PublicKey::from_bytes(pk_bytes).unwrap();
    let (ct, shared) = srv_pk.encapsulate(rng).unwrap();
    let aead_key = shared.derive_key(b"carbyne-sim-pq-v1");
    let aead = carbyne_crypto::Aes256Gcm::new(aead_key.expose_secret());
    let mut payload = *b"post-quantum deterministic msg!!";
    let tag = aead
        .encrypt_in_place_detached(&[0x42u8; 12], b"sim-aad", &mut payload)
        .unwrap();
    out[..1120].copy_from_slice(&ct.to_bytes());
    out[1120..1152].copy_from_slice(&payload);
    out[1152..1168].copy_from_slice(&tag);
}

#[cfg(not(miri))]
fn pq_decrypt_and_hash(
    kem_decaps: &carbyne_crypto::X25519MlKem768SecretKey,
    rx: &[u8],
) -> [u8; 32] {
    let ct = carbyne_crypto::X25519MlKem768Ciphertext::from_bytes(&rx[..1120]).unwrap();
    let aead_key = kem_decaps
        .decapsulate(&ct)
        .unwrap()
        .derive_key(b"carbyne-sim-pq-v1");
    let aead = carbyne_crypto::Aes256Gcm::new(aead_key.expose_secret());
    let mut msg = [0u8; 32];
    let mut tag = [0u8; 16];
    msg.copy_from_slice(&rx[1120..1152]);
    tag.copy_from_slice(&rx[1152..1168]);
    let mut bad_tag = tag;
    bad_tag[0] ^= 1;

    check(
        aead.decrypt_in_place_detached(&[0x42u8; 12], b"sim-aad", &mut msg, &bad_tag)
            == Err(carbyne_crypto::AeadError::AuthenticationFailed),
        140,
    );

    aead.decrypt_in_place_detached(&[0x42u8; 12], b"sim-aad", &mut msg, &tag)
        .unwrap();
    carbyne_crypto::blake3(&msg)
}

/// Gate 5 DST proof: deterministic hybrid PQ (`X25519MlKem768` + `Aes256Gcm` + `Ed25519MlDsa65`)
/// authenticated session over hostile `SimEngine` (`SimNet` adversarial TCP splits, bit-flip
/// detection, and bit-identical replay from a single 64-bit seed).
#[cfg(not(miri))]
fn run_pq_sim_session(seed_val: u64) -> [u8; 32] {
    use carbyne_crypto::{
        Ed25519MlDsa65, Ed25519MlDsa65Signature, X25519MlKem768, X25519MlKem768Ciphertext,
        X25519MlKem768PublicKey,
    };

    let mut map = map_sim_memory(16 * 1024 * 1024).unwrap();
    let mut arena = map.arena();
    let mut cfg = SimConfig::new(Seed::from_u64(seed_val), 2, 1);
    cfg.profile = SwarmProfile::healthy();
    cfg.io_bufs_per_shard = 32;
    cfg.io_buf_size = 4096;
    let mut sim = SimEngine::new_in(&mut arena, cfg).unwrap();

    let (listener, saddr) = sim.bind_tcp_listener(0, 8443).unwrap();
    let client_sock = sim.open_tcp_socket(1).unwrap();

    let mut rng_srv = SecureRng::from_seed(Seed::from_u64(seed_val).derive(b"pq-srv", 0));
    let mut rng_cli = SecureRng::from_seed(Seed::from_u64(seed_val).derive(b"pq-cli", 0));
    let (signing_key, verifying_key_val) = Ed25519MlDsa65::generate(&mut rng_srv);

    let transcript = arena.alloc_val(Cell::new([0u8; 32])).unwrap();
    let transcript_ref: &_ = transcript;
    let mut scratch_srv = arena.carve_scratch(128 * 1024, Align::CACHE_LINE).unwrap();
    let (kem_decaps_val, kem_encaps) = X25519MlKem768::generate(&mut rng_srv);
    let pk_wire: &[_] = arena.alloc_val(kem_encaps.to_bytes()).unwrap();
    let pk_sig = signing_key
        .sign_in(&mut scratch_srv, &mut rng_srv, pk_wire)
        .unwrap();
    let sig_wire: &[_] = arena.alloc_val(pk_sig.to_bytes()).unwrap();
    let kem_decaps: &_ = arena.alloc_val(kem_decaps_val).unwrap();
    let verifying_key: &_ = arena.alloc_val(verifying_key_val).unwrap();
    let srv_rx: &mut [u8] = arena
        .alloc_zeroed::<u8>(X25519MlKem768Ciphertext::LEN + 48)
        .unwrap();
    let cli_wire: &mut [u8] = arena
        .alloc_zeroed::<u8>(X25519MlKem768PublicKey::LEN + Ed25519MlDsa65Signature::LEN)
        .unwrap();

    if let Some((sctx, spool)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let Ok(conn) = sctx.accept(&listener, None).await else {
                carbyne_sys::exit(143);
            };

            let Some(buf) = spool.acquire_one() else {
                carbyne_sys::exit(144);
            };

            // Wait for ClientHello before replying (ensures both halves completed TCP handshake).
            let mut hello = [0u8; 4];
            let Some(mut buf) = recv_exact_into(sctx, &conn, buf, &mut hello).await else {
                carbyne_sys::exit(144);
            };

            check(&hello == b"PQH1", 144);
            buf.clear();
            let _ = buf.resize_zeroed(pk_wire.len());
            buf.as_mut_slice().copy_from_slice(pk_wire);
            let (sr1, mut buf) = sctx.send_all(&conn, buf, None).await;
            buf.clear();
            let _ = buf.resize_zeroed(sig_wire.len());
            buf.as_mut_slice().copy_from_slice(sig_wire);
            let (sr2, buf) = sctx.send_all(&conn, buf, None).await;
            check(sr1.is_ok() && sr2.is_ok(), 145);

            check(
                recv_exact_into(sctx, &conn, buf, srv_rx).await.is_some(),
                146,
            );

            transcript_ref.set(pq_decrypt_and_hash(kem_decaps, srv_rx));
            let _ = sctx.close_raw(conn.into_raw(), None).await;
            let _ = sctx.close_raw(listener.into_raw(), None).await;
        });
    }

    if let Some((cctx, cpool)) = sim.shard_handles(1, ShardId::new(0)) {
        let _ = sim.spawn_on(1, ShardId::new(0), async move {
            check(cctx.connect(&client_sock, saddr, None).await.is_ok(), 147);
            let Some(mut buf) = cpool.acquire_one() else {
                carbyne_sys::exit(148);
            };

            let _ = buf.resize_zeroed(4);
            buf.as_mut_slice().copy_from_slice(b"PQH1");
            let (sh, buf) = cctx.send_all(&client_sock, buf, None).await;
            check(sh.is_ok(), 148);
            let Some(mut buf) = recv_exact_into(cctx, &client_sock, buf, cli_wire).await else {
                carbyne_sys::exit(149);
            };

            buf.clear();
            let _ = buf.resize_zeroed(1120 + 48);
            pq_verify_and_encrypt(verifying_key, cli_wire, &mut rng_cli, buf.as_mut_slice());
            let (sr, _buf) = cctx.send_all(&client_sock, buf, None).await;
            check(sr.is_ok(), 150);
            let _ = cctx.close_raw(client_sock.into_raw(), None).await;
        });
    }

    // Inject a brief blackhole mid-handshake, then heal and verify completion.
    let _ = sim.run_until(Instant::from_nanos(2_000_000), 10_000);
    sim.net_mut().set_link_state(0, 1, LinkState::Blackhole);
    let _ = sim.run_until(Instant::from_nanos(6_000_000), 10_000);
    sim.heal_network();
    let _ = sim.run_until(Instant::from_nanos(80_000_000), 100_000);
    transcript.get()
}

#[cfg(not(miri))]
fn test_deterministic_pq_crypto_over_sim_net() {
    let h1 = run_pq_sim_session(0xDEAD_BEEF_CAFE_0005);
    let h2 = run_pq_sim_session(0xDEAD_BEEF_CAFE_0005);
    check(
        h1 == carbyne_crypto::blake3(b"post-quantum deterministic msg!!"),
        141,
    );

    check(h1 == h2, 142);
}

fn test_sim_udp_peer_bitflip_and_ipv6() {
    let Ok(mut mem) = map_sim_memory(if cfg!(miri) {
        1024 * 1024
    } else {
        4 * 1024 * 1024
    }) else {
        carbyne_sys::exit(151);
    };

    let mut arena = mem.arena();
    let mut cfg = compact_miri_sim_cfg(SimConfig::new(Seed::from_u64(0x600D_0006), 2, 1));
    cfg.profile = SwarmProfile::healthy();
    cfg.profile.net_bitflip_ppm = 1_000_000; // Deterministic 100% single-bit flip check.
    if !cfg!(miri) {
        cfg.io_bufs_per_shard = 8;
    }

    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        carbyne_sys::exit(152);
    };

    sim.set_link_latency(1, 0, Duration::from_nanos(500_000));
    let Ok((udp_srv, _)) = sim.bind_udp_socket(0, 5353) else {
        carbyne_sys::exit(153);
    };

    let Ok((udp_cli, cli_addr)) = sim.bind_udp_socket(1, 0) else {
        carbyne_sys::exit(154);
    };

    let srv_v6_addr = carbyne_sim::SimNet::node_addr_v6(0, 5353);
    let expected_cli_v6 = carbyne_sim::SimNet::node_addr_v6(1, cli_addr.port());
    let ok_flag = arena.alloc_val(Cell::new(0u32)).unwrap();
    let ok_ref: &_ = ok_flag;

    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let Some(buf) = pool0.acquire_one() else {
                return;
            };

            let (res, buf2) = ctx0.recv_from_peer(&udp_srv, buf, None).await;
            if let Ok((16, peer)) = res {
                // Verify IPv6 peer address matches sender AND exactly 1 bit was flipped!
                let orig = b"0123456789abcdef";
                let mut diff_bits = 0u32;
                for (&a, &b) in orig.iter().zip(buf2.as_slice().iter()) {
                    diff_bits += (a ^ b).count_ones();
                }

                if peer == expected_cli_v6 && diff_bits == 1 {
                    ok_ref.set(1);
                }
            }

            drop(buf2);
            let _ = ctx0.close_raw(udp_srv.into_raw(), None).await;
        });
    }

    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
        let _ = sim.spawn_on(1, ShardId::new(0), async move {
            let Some(mut buf) = pool1.acquire_one() else {
                return;
            };

            let _ = buf.put_slice(b"0123456789abcdef");
            let (_res, buf2) = ctx1.send_to(&udp_cli, srv_v6_addr, buf, None).await;
            drop(buf2);
            let _ = ctx1.close_raw(udp_cli.into_raw(), None).await;
        });
    }

    let _ = sim.run_until(Instant::from_nanos(50_000_000), 10_000);
    check(ok_flag.get() == 1, 155);
    check(sim.watermarks().hits(FaultKind::NetBitFlip) >= 1, 156);
}

#[allow(clippy::too_many_lines)]
fn test_sim_net_family_isolation_emsgsize_and_coalesce() {
    let Ok(mut mem) = map_sim_memory(if cfg!(miri) {
        1536 * 1024
    } else {
        6 * 1024 * 1024
    }) else {
        carbyne_sys::exit(157);
    };

    let mut arena = mem.arena();
    let mut cfg = compact_miri_sim_cfg(SimConfig::new(Seed::from_u64(0x600D_0007), 2, 1));
    cfg.profile = SwarmProfile::healthy();
    cfg.profile.tcp_coalesce_ppm = 1_000_000;
    cfg.profile.tcp_split_ppm = 1_000_000; // Coalesce flag must override split on coalesced flight!
    cfg.io_buf_size = 8_192;

    if cfg!(miri) {
        cfg.node_partition_bytes = 192 * 1024;
    } else {
        cfg.io_bufs_per_shard = 8;
    }

    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        carbyne_sys::exit(158);
    };

    // Simultaneous AF_INET (`Some(false)`) and AF_INET6 (`IPV6_V6ONLY`, `Some(true)`) listeners on port 8080!
    let Ok((ln_v4, addr_v4)) = sim.bind_tcp_listener_typed(0, 8080, carbyne_net::IpVersion::V4)
    else {
        carbyne_sys::exit(159);
    };

    let Ok((ln_v6, addr_v6)) = sim.bind_tcp_listener_v6(0, 8080) else {
        carbyne_sys::exit(160);
    };

    // Duplicate same-family bind must fail with AddrInUse, and dual-stack bind must conflict too.
    check(
        sim.bind_tcp_listener_v6(0, 8080)
            .is_err_and(|e| e.kind() == ErrorKind::AddrInUse),
        161,
    );

    check(
        sim.bind_tcp_listener(0, 8080)
            .is_err_and(|e| e.kind() == ErrorKind::AddrInUse),
        162,
    );

    let Ok((udp_v4, _)) = sim.bind_udp_socket_typed(1, 0, carbyne_net::IpVersion::V4) else {
        carbyne_sys::exit(163);
    };

    let Ok((udp_srv_v4, udp_srv_addr4)) =
        sim.bind_udp_socket_typed(0, 5354, carbyne_net::IpVersion::V4)
    else {
        carbyne_sys::exit(164);
    };

    let Ok(cli_v4_bad) = sim.open_tcp_socket_typed(1, carbyne_net::IpVersion::V4) else {
        carbyne_sys::exit(165);
    };

    let Ok(cli_v6_ok) = sim.open_tcp_socket_typed(1, carbyne_net::IpVersion::V6) else {
        carbyne_sys::exit(166);
    };

    let done_mask = arena.alloc_val(Cell::new(0u32)).unwrap();
    let done_ref: &_ = done_mask;

    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let Ok(conn6) = ctx0.accept(&ln_v6, None).await else {
                return;
            };

            // Delay reading so two back-to-back client segments arrive while `had_rx == true` and coalesce!
            let _ = ctx0.sleep(Duration::from_millis_saturating(5)).await;
            if let Some(buf) = pool0.acquire_one() {
                let (r, b2) = ctx0.recv_some(&conn6, buf, None).await;
                if r == Ok(16) && b2.as_slice() == b"AAAABBBBCCCCDDDD" {
                    done_ref.set(done_ref.get() | 1);
                }

                drop(b2);
            }

            let _ = ctx0.close_raw(conn6.into_raw(), None).await;
            let _ = ctx0.close_raw(ln_v6.into_raw(), None).await;
            let _ = ctx0.close_raw(ln_v4.into_raw(), None).await;
            let _ = ctx0.close_raw(udp_srv_v4.into_raw(), None).await;
        });
    }

    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
        let _ = sim.spawn_on(1, ShardId::new(0), async move {
            // 1. AF_INET socket connecting to IPv6 address must fail with Unsupported.
            if ctx1
                .connect(&cli_v4_bad, addr_v6, None)
                .await
                .is_err_and(|e| e.kind() == ErrorKind::Unsupported)
            {
                done_ref.set(done_ref.get() | 2);
            }

            let _ = ctx1.close_raw(cli_v4_bad.into_raw(), None).await;

            // 2. AF_INET UDP socket sending to IPv6 address -> Unsupported; >4096 B UDP datagram -> MessageTooLarge.
            if let Some(mut ubuf) = pool1.acquire_one() {
                let _ = ubuf.put_slice(b"hi");
                let (r_af, mut ubuf) = ctx1.send_to(&udp_v4, addr_v6, ubuf, None).await;
                let _ = ubuf.resize_zeroed(4_097);
                let (r_big, ubuf) = ctx1.send_to(&udp_v4, udp_srv_addr4, ubuf, None).await;
                drop(ubuf);
                if r_af.is_err_and(|e| e.kind() == ErrorKind::Unsupported)
                    && r_big.is_err_and(|e| e.kind() == ErrorKind::MessageTooLarge)
                {
                    done_ref.set(done_ref.get() | 4);
                }
            }

            let _ = ctx1.close_raw(udp_v4.into_raw(), None).await;

            // 3. AF_INET6 socket connecting to IPv4 fails with Unsupported, then connecting to IPv6 succeeds!
            if ctx1
                .connect(&cli_v6_ok, addr_v4, None)
                .await
                .is_err_and(|e| e.kind() == ErrorKind::Unsupported)
                && ctx1.connect(&cli_v6_ok, addr_v6, None).await.is_ok()
                && let Some(mut tbuf) = pool1.acquire_one()
            {
                let _ = tbuf.put_slice(b"AAAABBBB");
                let (_, mut tbuf) = ctx1.send_all(&cli_v6_ok, tbuf, None).await;
                tbuf.clear();
                let _ = tbuf.put_slice(b"CCCCDDDD");
                let (_, tbuf) = ctx1.send_all(&cli_v6_ok, tbuf, None).await;
                drop(tbuf);
                done_ref.set(done_ref.get() | 8);
            }

            let _ = ctx1.close_raw(cli_v6_ok.into_raw(), None).await;
        });
    }

    let _ = sim.run_until(Instant::from_nanos(50_000_000), 10_000);
    check(done_mask.get() == 0b1111, 167);
    check(sim.watermarks().hits(FaultKind::NetTcpCoalesce) >= 1, 168);

    #[cfg(not(miri))]
    {
        // Exercise `run_m6_net_seed` across all 4 `(seed_u64 & 3)` branches (IPv4, IPv6, and A->AAAA Happy-Fallback).
        let Ok(mut m6_mem) = map_sim_memory(24 * 1024 * 1024) else {
            carbyne_sys::exit(169);
        };

        let Ok(mut scratch) = m6_mem
            .arena()
            .carve_scratch(23 * 1024 * 1024, Align::PAGE_4K)
        else {
            carbyne_sys::exit(170);
        };

        for s in 0..8u64 {
            let mut scope = scratch.scope();
            let res = carbyne_sim::run_m6_net_seed(
                &mut scope,
                Seed::from_u64(0x0600_2026_0000 + s),
                SwarmProfile::healthy(),
                None,
            );

            check(res.is_ok(), 171);
        }

        for s in 0..3u64 {
            let mut scope = scratch.scope();
            let res1 = carbyne_sim::run_m6_tls_backpressure_seed(
                &mut scope,
                Seed::from_u64(0xBAC4_2026_0000 + s),
                SwarmProfile::healthy(),
                None,
            );

            check(res1.is_ok(), 172);
            if s == 0 {
                let mut scope2 = scratch.scope();
                let res2 = carbyne_sim::run_m6_tls_backpressure_seed(
                    &mut scope2,
                    Seed::from_u64(0xBAC4_2026_0000),
                    SwarmProfile::healthy(),
                    None,
                );

                check(
                    res1.ok().map(|r| r.digest) == res2.ok().map(|r| r.digest),
                    173,
                );
            }
        }
    }
}

fn run_timer_precision_probe(seed: Seed, precision: carbyne_runtime::TimerPrecision) -> (u64, u64) {
    let mut backing = map_sim_memory(4 * 1024 * 1024).unwrap();
    let mut arena = backing.arena();
    let cfg = SimConfig::new(seed, 1, 1).with_timer_precision(precision);
    let mut sim = SimEngine::new_in(&mut arena, cfg).unwrap();

    let wake_ns = arena.alloc_val(Cell::new(0u64)).unwrap();
    let wake_ref: &_ = wake_ns;
    if let Some((ctx, _)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            let start = ctx.now();
            let _ = ctx.sleep(Duration::from_millis_saturating(5)).await;
            wake_ref.set(ctx.now().as_nanos().saturating_sub(start.as_nanos()));
        });
    }

    let _ = sim.run_until(Instant::from_nanos(100_000_000), 1024);
    (wake_ns.get(), sim.digest())
}

fn test_timer_precision_coalesced() {
    let seed = Seed::from_u64(0x7100_C0A1_E5CE);
    let target_ns = Duration::from_millis_saturating(5).as_nanos();
    let leeway = Duration::from_millis_saturating(12);

    let (precise_dt, _) = run_timer_precision_probe(seed, carbyne_runtime::TimerPrecision::Precise);
    check(precise_dt == target_ns, 174);

    let (coal_dt_a, dig_a) =
        run_timer_precision_probe(seed, carbyne_runtime::TimerPrecision::Coalesced { leeway });
    let (coal_dt_b, dig_b) =
        run_timer_precision_probe(seed, carbyne_runtime::TimerPrecision::Coalesced { leeway });

    check(coal_dt_a == coal_dt_b && dig_a == dig_b, 175);
    check(
        coal_dt_a >= target_ns && coal_dt_a <= target_ns + leeway.as_nanos(),
        176,
    );
    check(coal_dt_a > target_ns, 177);
}

#[cfg(not(miri))]
fn test_parallel_swarm_campaign(page_size: usize) {
    let mut cfg = SwarmCampaignConfig::new(Seed::from_u64(0x9A7A_11E1), 16);
    cfg.arena_bytes = 6 * 1024 * 1024;
    let workload = |arena: &mut carbyne_alloc::Arena<'_>,
                    seed: Seed,
                    profile: SwarmProfile,
                    filter: Option<FaultFilter<'_>>|
     -> Result<carbyne_sim::SingleSeedRun, SwarmFailure> {
        let mut scfg = SimConfig::new(seed, 2, 1);
        scfg.profile = profile;
        let Ok(mut sim) = SimEngine::new_in(arena, scfg) else {
            return Err(SwarmFailure::SafetyViolation { seed, code: 1 });
        };
        sim.set_fault_filter(filter);
        if let Ok(root) = sim.open_node_root_dir(0)
            && let Some((ctx, pool)) = sim.shard_handles(0, ShardId::new(0))
        {
            let _ = sim.spawn_on(0, ShardId::new(0), async move {
                let Some(buf) = pool.acquire_one() else {
                    return;
                };
                let (f_res, mut buf) = ctx
                    .open_file_at(
                        &root,
                        b"par.wal",
                        OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                        None,
                        buf,
                        None,
                    )
                    .await;
                if let Ok(f) = f_res {
                    let _ = buf.resize_zeroed(512);
                    let (_, b2) = ctx.write_at(&f, 0, buf, None).await;
                    buf = b2;
                    let _ = ctx.fsync(&f, false, None).await;
                    let _ = ctx.close_raw(f.into_raw(), None).await;
                }
                drop(buf);
                let _ = ctx.close_raw(root.into_raw(), None).await;
            });
        }
        let _ = sim.run_until(Instant::from_nanos(20_000_000), 1024);
        let mut wm = sim.watermarks();
        wm.committed_ops = wm.committed_ops.saturating_add(1);
        Ok(carbyne_sim::SingleSeedRun {
            digest: sim.digest(),
            trace_digest: sim.trace_digest(),
            watermarks: wm,
        })
    };

    let Ok(seq) = SwarmRunner::run_campaign(cfg, workload) else {
        carbyne_sys::exit(178);
    };
    let Ok(par) = SwarmRunner::run_campaign_parallel(cfg, 4, page_size, workload) else {
        carbyne_sys::exit(179);
    };
    check(seq.seeds_run == 16 && par.seeds_run == 16, 180);
    check(seq.campaign_digest == par.campaign_digest, 181);
}

fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = args;
    test_timer_precision_coalesced();
    #[cfg(not(miri))]
    test_parallel_swarm_campaign(args.page_size());
    test_inductive_event_wheel_oracle();
    #[cfg(not(miri))]
    test_triple_determinism_and_aslr_canary();
    test_hard_power_cord_pull_crash_and_reboot();
    test_sim_udp_peer_bitflip_and_ipv6();
    test_sim_net_family_isolation_emsgsize_and_coalesce();

    #[cfg(not(miri))]
    {
        test_deadlock_detector_4_shard_cycle();
        test_fault_shrinker_and_dfs_explorer();
        test_confinement_multishot_sendzc_and_cli();
        test_adversarial_sp2_regressions();
        test_deterministic_pq_crypto_over_sim_net();
    }

    let _ = carbyne_sys::write_stdout_all(b"sim_suite ok\n");
    0
}

carbyne_sys::entry!(main);
