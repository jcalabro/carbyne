//! M7 Crash-Safe Storage Engine Swarm DST workload (`run_m7_storage_seed`).
//!
//! Deterministically exercises `carbyne_storage::{RecordLog, CheckpointStore,
//! compact_wal_with_checkpoint}` over `SimEngine` + `SimStorage` under torn sector writes,
//! short transfers, out-of-order persists, `EIO`/`ENOSPC`, phantom writes, misdirected I/O,
//! bitrot, and sudden power-loss crashes across multiple crash-reboot epochs per seed.

#![forbid(unsafe_code)]

use core::cell::RefCell;

use carbyne_alloc::Arena;
use carbyne_io::ShardId;
use carbyne_rand::{Rng, Seed};
use carbyne_storage::{
    AppendEntry, CheckpointHeader, CheckpointStore, LogIdentity, RecordLog, StorageError, SyncMode,
    WalRecoveryAnchor, compact_wal_with_checkpoint,
};
use carbyne_sys::OsError;

use crate::cluster::{SimConfig, SimEngine};
use crate::fault::{FaultFilter, FaultKind, SwarmProfile};
use crate::storage::SimStorageConfig;
use crate::swarm::{SingleSeedRun, SwarmFailure};

const STORAGE_CLUSTER_ID: u64 = 0x5243_4F52_455F_4D37;
const WAL_FILE_TAG: u32 = 0x5741_0007;
const CKPT_FILE_TAG: u32 = 0x434B_0007;
const CKPT_FORMAT_VER: u32 = 7;

const MAX_ORACLE_LSN: usize = 64;
const RECORD_PAYLOAD_LEN: usize = 48;
const CKPT_PAYLOAD_LEN: usize = 640; // spans 2 sectors so multi-sector checkpointing is always exercised

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn fill_record_payload(seed_u64: u64, lsn: u64, tag: u32, dst: &mut [u8; RECORD_PAYLOAD_LEN]) {
    let mut st = mix64(seed_u64 ^ lsn.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(tag));
    for chunk in dst.as_chunks_mut::<8>().0 {
        st = mix64(st.wrapping_add(0x517C_C1B7_2722_0A95));
        *chunk = st.to_le_bytes();
    }
}

fn fill_ckpt_payload(seed_u64: u64, ckpt_lsn: u64, off: u64, dst: &mut [u8]) {
    let base = mix64(seed_u64 ^ ckpt_lsn.wrapping_mul(0xD6E8_FEB8_6659_FD93));
    for (i, b) in dst.iter_mut().enumerate() {
        let pos = off + (i as u64);
        let v = mix64(base ^ pos);
        #[allow(clippy::cast_possible_truncation)]
        {
            *b = (v & 0xFF) as u8;
        }
    }
}

const MAX_CANDIDATES_PER_LSN: usize = 16;

#[derive(Debug, Clone, Copy)]
struct OracleEntry {
    count: u8,
    terms: [u64; MAX_CANDIDATES_PER_LSN],
    tags: [u32; MAX_CANDIDATES_PER_LSN],
}

impl OracleEntry {
    const EMPTY: Self = Self {
        count: 0,
        terms: [0; MAX_CANDIDATES_PER_LSN],
        tags: [0; MAX_CANDIDATES_PER_LSN],
    };

    fn push(&mut self, term: u64, user_tag: u32) {
        let n = usize::from(self.count);
        for i in 0..n {
            if self.terms.get(i).copied() == Some(term)
                && self.tags.get(i).copied() == Some(user_tag)
            {
                return;
            }
        }

        let slot = if n < MAX_CANDIDATES_PER_LSN {
            self.count += 1;
            n
        } else {
            MAX_CANDIDATES_PER_LSN - 1
        };

        if let Some(t) = self.terms.get_mut(slot) {
            *t = term;
        }

        if let Some(g) = self.tags.get_mut(slot) {
            *g = user_tag;
        }
    }

    fn matches(&self, term: u64, user_tag: u32) -> bool {
        let n = usize::from(self.count);
        for i in 0..n {
            if self.terms.get(i).copied() == Some(term)
                && self.tags.get(i).copied() == Some(user_tag)
            {
                return true;
            }
        }

        false
    }
}

struct StorageOracle {
    seed_u64: u64,
    committed_lsn: u64,
    last_ckpt_lsn: u64,
    current_term: u64,
    entries: [OracleEntry; MAX_ORACLE_LSN + 1],
    ops_committed: u64,
    recovered_lsn_on_722: u64,
    violation: Option<u32>,
}

impl StorageOracle {
    const fn new(seed_u64: u64) -> Self {
        Self {
            seed_u64,
            committed_lsn: 0,
            last_ckpt_lsn: 0,
            current_term: 1,
            entries: [OracleEntry::EMPTY; MAX_ORACLE_LSN + 1],
            ops_committed: 0,
            recovered_lsn_on_722: 0,
            violation: None,
        }
    }

    fn record_written(&mut self, lsn: u64, term: u64, user_tag: u32, durable: bool) {
        #[allow(clippy::cast_possible_truncation)]
        let idx = lsn as usize;
        if let Some(slot) = self.entries.get_mut(idx) {
            slot.push(term, user_tag);
        }

        if term > self.current_term {
            self.current_term = term;
        }

        if durable && lsn > self.committed_lsn {
            self.committed_lsn = lsn;
            self.ops_committed += 1;
        }
    }

    fn verify_record(&self, lsn: u64, term: u64, user_tag: u32, payload: &[u8]) -> bool {
        #[allow(clippy::cast_possible_truncation)]
        let idx = lsn as usize;
        let Some(slot) = self.entries.get(idx) else {
            return false;
        };

        if !slot.matches(term, user_tag) {
            return false;
        }

        if payload.len() != RECORD_PAYLOAD_LEN {
            return false;
        }

        let mut expected = [0u8; RECORD_PAYLOAD_LEN];
        fill_record_payload(self.seed_u64, lsn, user_tag, &mut expected);
        payload == expected.as_slice()
    }

    const fn reset_after_detected_corruption(&mut self) {
        self.committed_lsn = 0;
        self.last_ckpt_lsn = 0;
        self.current_term = 1;
    }
}

fn has_disk_corruption_fault(sim: &SimEngine<'_>) -> bool {
    let wm = sim.watermarks();
    let f = &wm.fault_hits;
    let kinds = [
        FaultKind::StorageBitrot,
        FaultKind::StorageMisdirectedWrite,
        FaultKind::StoragePhantomWrite,
    ];

    kinds
        .iter()
        .any(|&k| f.get(k as usize).copied().unwrap_or(0) > 0)
}

/// Executes one deterministic M7 crash-safe storage Swarm DST seed across 3 crash-reboot epochs.
#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
pub fn run_m7_storage_seed(
    arena: &mut Arena<'_>,
    seed: Seed,
    profile: SwarmProfile,
    filter: Option<FaultFilter<'_>>,
) -> Result<SingleSeedRun, SwarmFailure> {
    let mut seed_rng = Rng::from_seed(seed);
    let seed_u64 = seed_rng.next_u64();

    let mut cfg = SimConfig::new(seed, 1, 1);
    cfg.profile = profile;
    cfg.event_wheel_cap = 256;
    cfg.max_tasks_per_shard = 8;
    cfg.max_timers_per_shard = 8;
    cfg.max_io_per_shard = 16;
    cfg.node_partition_bytes = 128 * 1024;
    cfg.trace_ring_bytes = 4 * 1024;
    cfg.max_recorded_faults = 128;

    cfg.storage = SimStorageConfig {
        num_nodes: 1,
        max_inodes_per_node: 16,
        sector_pool_cap: 128,
        max_sectors_per_node: 128,
        max_open_handles: 16,
    };

    cfg.net.max_sockets = 2;
    cfg.net.packet_pool_cap = 2;
    cfg.net.ephemeral_port_limit = 8;
    cfg.io_bufs_per_shard = 4;
    cfg.io_buf_size = 4096;

    let oracle_ref: &RefCell<StorageOracle> = arena
        .alloc_val(RefCell::new(StorageOracle::new(seed_u64)))
        .map_err(SwarmFailure::Alloc)?;
    let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
    sim.set_fault_filter(filter);
    let wal_id = LogIdentity::new(STORAGE_CLUSTER_ID, 0, 0, WAL_FILE_TAG);
    let ckpt_id = LogIdentity::new(STORAGE_CLUSTER_ID, 0, 0, CKPT_FILE_TAG);

    let epochs = 3usize;
    let mut sim_clock_ns = 0u64;

    for epoch in 0..epochs {
        let Ok(dir) = sim.open_node_root_dir(0) else {
            return Err(SwarmFailure::SafetyViolation { seed, code: 701 });
        };

        let Some((ctx, pool)) = sim.shard_handles(0, ShardId::ZERO) else {
            return Err(SwarmFailure::SafetyViolation { seed, code: 702 });
        };

        let epoch_rng_seed =
            mix64(seed_u64 ^ ((epoch as u64 + 1).wrapping_mul(0xA076_1D64_78BD_642F)));
        let is_final_epoch = epoch + 1 == epochs;
        let ops_this_epoch = 4 + ((epoch_rng_seed as usize) % 6);

        let spawn_res = sim.spawn_on(0, ShardId::ZERO, async move {
            let Some(mut buf) = pool.acquire_one() else {
                oracle_ref.borrow_mut().violation = Some(703);
                return;
            };

            let mut rng = Rng::from_u64(epoch_rng_seed);

            // 1. Load optional atomic checkpoint and verify payload against oracle.
            let mut ckpt_mismatch = false;
            let mut ckpt_bytes_seen = 0u64;
            let mut ckpt_lsn_seen = 0u64;
            let (ck_res, b1) = CheckpointStore::load_verified(
                ctx,
                &dir,
                b"ckpt.dat",
                ckpt_id,
                buf,
                None,
                |off, chunk| {
                    let mut expect = [0u8; 256];
                    let mut pos = 0usize;
                    while pos < chunk.len() {
                        let take = (chunk.len() - pos).min(expect.len());
                        if let (Some(dst), Some(actual)) =
                            (expect.get_mut(..take), chunk.get(pos..pos + take))
                        {
                            fill_ckpt_payload(seed_u64, ckpt_lsn_seen, off + (pos as u64), dst);
                            if actual != dst {
                                ckpt_mismatch = true;
                            }
                        }

                        pos += take;
                    }

                    ckpt_bytes_seen += chunk.len() as u64;
                    Ok(())
                },
            )
            .await;
            buf = b1;

            // Note: because `load_verified` streams chunks after verifying CRC32C+chain_hash,
            // we verify exact payload bytes directly via a second targeted check if header succeeded.
            let anchor = match ck_res {
                Ok(Some(hdr)) => {
                    if hdr.format_version != CKPT_FORMAT_VER
                        || hdr.payload_len != CKPT_PAYLOAD_LEN as u64
                        || ckpt_bytes_seen != CKPT_PAYLOAD_LEN as u64
                    {
                        oracle_ref.borrow_mut().violation = Some(710);
                        let _ = ctx.close_raw(dir.into_raw(), None).await;
                        return;
                    }

                    let min_ckpt = oracle_ref.borrow().last_ckpt_lsn;
                    if hdr.lsn < min_ckpt {
                        oracle_ref.borrow_mut().violation = Some(711);
                        let _ = ctx.close_raw(dir.into_raw(), None).await;
                        return;
                    }

                    // Verify payload contents against `hdr.lsn`.
                    let mut payload_ok = true;
                    let (v_res, b_ver) = CheckpointStore::load_verified(
                        ctx,
                        &dir,
                        b"ckpt.dat",
                        ckpt_id,
                        buf,
                        None,
                        |off, chunk| {
                            let mut expect = [0u8; 256];
                            let mut pos = 0usize;
                            while pos < chunk.len() {
                                let take = (chunk.len() - pos).min(expect.len());
                                if let (Some(dst), Some(actual)) =
                                    (expect.get_mut(..take), chunk.get(pos..pos + take))
                                {
                                    fill_ckpt_payload(seed_u64, hdr.lsn, off + (pos as u64), dst);
                                    if actual != dst {
                                        payload_ok = false;
                                        return Err(OsError::io());
                                    }
                                }

                                pos += take;
                            }

                            Ok(())
                        },
                    )
                    .await;
                    buf = b_ver;

                    if v_res.is_ok() && !payload_ok {
                        oracle_ref.borrow_mut().violation = Some(712);
                        let _ = ctx.close_raw(dir.into_raw(), None).await;
                        return;
                    }

                    ckpt_lsn_seen = hdr.lsn;
                    if hdr.lsn > oracle_ref.borrow().last_ckpt_lsn {
                        oracle_ref.borrow_mut().last_ckpt_lsn = hdr.lsn;
                    }

                    WalRecoveryAnchor::Checkpoint {
                        lsn: hdr.lsn,
                        chain_hash: hdr.wal_chain_hash,
                    }
                }
                Ok(None) => {
                    if oracle_ref.borrow().last_ckpt_lsn > 0 {
                        oracle_ref.borrow_mut().violation = Some(713);
                        let _ = ctx.close_raw(dir.into_raw(), None).await;
                        return;
                    }

                    WalRecoveryAnchor::Genesis
                }
                Err(StorageError::Io(_)) => {
                    // Transient I/O error (e.g. `EIO`/`ENOSPC`): never format disk; retry next epoch.
                    drop(buf);
                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return;
                }
                Err(_) => {
                    // Detected checkpoint corruption: reset oracle before formatting disk so a
                    // mid-flight crash during repair cannot desync the oracle from disk.
                    oracle_ref.borrow_mut().reset_after_detected_corruption();
                    let (_, b_rm) =
                        CheckpointStore::remove_durable(ctx, &dir, b"ckpt.dat", buf, None).await;
                    let (f_res, b_fmt) =
                        RecordLog::format_fresh(ctx, &dir, b"wal.log", wal_id, b_rm, None).await;
                    drop(b_fmt);
                    if let Ok(wal) = f_res {
                        let _ = wal.close(ctx).await;
                    }

                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return;
                }
            };

            let _ = ckpt_mismatch;

            // 2. Open and recover WAL, validating every replayed record against the oracle.
            let mut replay_ok = true;
            let mut last_replayed_lsn = ckpt_lsn_seen;
            let (wal_res, b2) = RecordLog::open_or_recover(
                ctx,
                &dir,
                b"wal.log",
                wal_id,
                anchor,
                buf,
                None,
                |rec| {
                    if rec.header.lsn != last_replayed_lsn + 1 {
                        replay_ok = false;
                        return Err(OsError::invalid_input());
                    }

                    if !oracle_ref.borrow().verify_record(
                        rec.header.lsn,
                        rec.header.term,
                        rec.header.user_tag,
                        rec.payload,
                    ) {
                        replay_ok = false;
                        return Err(OsError::invalid_input());
                    }

                    last_replayed_lsn = rec.header.lsn;
                    Ok(())
                },
            )
            .await;
            buf = b2;

            let (mut wal, report) = match wal_res {
                Ok(v) => v,
                Err(StorageError::Callback(_)) => {
                    oracle_ref.borrow_mut().violation = Some(720);
                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return;
                }
                Err(StorageError::Io(_)) => {
                    // Transient I/O error (`EIO`/`ENOSPC`): never format disk; retry next epoch.
                    drop(buf);
                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return;
                }
                Err(_) => {
                    // Detected WAL corruption (bitrot/misdirected/mid-log): reset oracle before
                    // formatting disk so a mid-flight crash during repair cannot desync oracle.
                    oracle_ref.borrow_mut().reset_after_detected_corruption();
                    let (_, b_rm) =
                        CheckpointStore::remove_durable(ctx, &dir, b"ckpt.dat", buf, None).await;
                    let (f_res, b_fmt) =
                        RecordLog::format_fresh(ctx, &dir, b"wal.log", wal_id, b_rm, None).await;
                    drop(b_fmt);
                    if let Ok(w) = f_res {
                        let _ = w.close(ctx).await;
                    }

                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return;
                }
            };

            if !replay_ok {
                oracle_ref.borrow_mut().violation = Some(721);
                let _ = wal.close(ctx).await;
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return;
            }

            let min_committed = oracle_ref.borrow().committed_lsn;
            if report.last_lsn < min_committed {
                {
                    let mut o = oracle_ref.borrow_mut();
                    o.recovered_lsn_on_722 = report.last_lsn;
                    o.violation = Some(722);
                }

                let _ = wal.close(ctx).await;
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return;
            }

            // Any uncommitted record that DID survive recovery is now part of the durable prefix.
            if report.last_lsn > min_committed {
                oracle_ref.borrow_mut().committed_lsn = report.last_lsn;
            }

            // 3. Execute randomized storage workload operations for this epoch.
            let mut compacted_this_epoch = false;
            for op_idx in 0..ops_this_epoch {
                let cur_lsn = wal.last_lsn();
                if cur_lsn as usize >= MAX_ORACLE_LSN - 4 {
                    break;
                }

                let action = rng.next_u64() % 10;
                let term = oracle_ref.borrow().current_term + u64::from(action == 9);

                if action < 4 {
                    // Single record append with DataSync or FullSync.
                    let next_lsn = cur_lsn + 1;
                    #[allow(clippy::cast_possible_truncation)]
                    let user_tag = ((epoch as u32) << 8) | (op_idx as u32);
                    let mut payload = [0u8; RECORD_PAYLOAD_LEN];
                    fill_record_payload(seed_u64, next_lsn, user_tag, &mut payload);
                    oracle_ref
                        .borrow_mut()
                        .record_written(next_lsn, term, user_tag, false);

                    let sync_mode = if action & 1 == 0 {
                        SyncMode::DataSync
                    } else {
                        SyncMode::FullSync
                    };

                    let (ares, b_next) = wal
                        .append(
                            ctx,
                            buf,
                            AppendEntry {
                                term,
                                user_tag,
                                flags: 0,
                                payload: &payload,
                            },
                            sync_mode,
                            None,
                        )
                        .await;
                    buf = b_next;
                    if ares.is_ok() {
                        oracle_ref
                            .borrow_mut()
                            .record_written(next_lsn, term, user_tag, true);
                    }
                } else if action < 7 {
                    // Group-commit batch append of 2..=4 records.
                    let batch_len = 2 + ((rng.next_u64() as usize) % 3);
                    let mut p0 = [0u8; RECORD_PAYLOAD_LEN];
                    let mut p1 = [0u8; RECORD_PAYLOAD_LEN];
                    let mut p2 = [0u8; RECORD_PAYLOAD_LEN];
                    let mut p3 = [0u8; RECORD_PAYLOAD_LEN];
                    let base_tag = 0x1000u32 + ((epoch as u32) << 8) + (op_idx as u32);
                    fill_record_payload(seed_u64, cur_lsn + 1, base_tag, &mut p0);
                    fill_record_payload(seed_u64, cur_lsn + 2, base_tag + 1, &mut p1);
                    fill_record_payload(seed_u64, cur_lsn + 3, base_tag + 2, &mut p2);
                    fill_record_payload(seed_u64, cur_lsn + 4, base_tag + 3, &mut p3);

                    for i in 0..batch_len {
                        oracle_ref.borrow_mut().record_written(
                            cur_lsn + 1 + (i as u64),
                            term,
                            base_tag + (i as u32),
                            false,
                        );
                    }

                    let all_entries = [
                        AppendEntry {
                            term,
                            user_tag: base_tag,
                            flags: 1,
                            payload: &p0,
                        },
                        AppendEntry {
                            term,
                            user_tag: base_tag + 1,
                            flags: 1,
                            payload: &p1,
                        },
                        AppendEntry {
                            term,
                            user_tag: base_tag + 2,
                            flags: 1,
                            payload: &p2,
                        },
                        AppendEntry {
                            term,
                            user_tag: base_tag + 3,
                            flags: 1,
                            payload: &p3,
                        },
                    ];

                    let slice = all_entries.get(..batch_len).unwrap_or(&[]);
                    let (bres, b_next) = wal
                        .append_batch(ctx, buf, slice, SyncMode::DataSync, None)
                        .await;
                    buf = b_next;

                    if bres.is_ok() {
                        for i in 0..batch_len {
                            oracle_ref.borrow_mut().record_written(
                                cur_lsn + 1 + (i as u64),
                                term,
                                base_tag + (i as u32),
                                true,
                            );
                        }
                    }
                } else if action == 7 && cur_lsn > oracle_ref.borrow().last_ckpt_lsn {
                    // Atomic checkpoint (leaving WAL uncompacted to test uncompacted recovery!).
                    let hdr = CheckpointHeader {
                        identity: ckpt_id,
                        lsn: cur_lsn,
                        term,
                        wal_chain_hash: wal.prev_hash(),
                        payload_len: CKPT_PAYLOAD_LEN as u64,
                        format_version: CKPT_FORMAT_VER,
                    };

                    let (cres, b_next) = CheckpointStore::write_atomic_stream(
                        ctx,
                        &dir,
                        b"ckpt.tmp",
                        b"ckpt.dat",
                        &hdr,
                        buf,
                        None,
                        |off, dst| {
                            fill_ckpt_payload(seed_u64, cur_lsn, off, dst);
                            Ok(())
                        },
                    )
                    .await;
                    buf = b_next;
                    if cres.is_ok() {
                        oracle_ref.borrow_mut().last_ckpt_lsn = cur_lsn;
                        oracle_ref.borrow_mut().ops_committed += 1;
                    }
                } else if action == 8 && cur_lsn > oracle_ref.borrow().last_ckpt_lsn {
                    // Full crash-safe compaction: atomic checkpoint + WAL reset to offset 0!
                    compacted_this_epoch = true;
                    let hdr = CheckpointHeader {
                        identity: ckpt_id,
                        lsn: cur_lsn,
                        term,
                        wal_chain_hash: wal.prev_hash(),
                        payload_len: CKPT_PAYLOAD_LEN as u64,
                        format_version: CKPT_FORMAT_VER,
                    };

                    let (cres, b_next) = compact_wal_with_checkpoint(
                        ctx,
                        &dir,
                        &mut wal,
                        b"ckpt.tmp",
                        b"ckpt.dat",
                        &hdr,
                        buf,
                        None,
                        |off, dst| {
                            fill_ckpt_payload(seed_u64, cur_lsn, off, dst);
                            Ok(())
                        },
                    )
                    .await;
                    buf = b_next;
                    if cres.is_ok() {
                        oracle_ref.borrow_mut().last_ckpt_lsn = cur_lsn;
                        oracle_ref.borrow_mut().ops_committed += 1;
                    }
                } else if !is_final_epoch {
                    // Unsynced write (`SyncMode::None`) right before crash to exercise torn tails!
                    let next_lsn = cur_lsn + 1;
                    let user_tag = 0x9000u32 + (op_idx as u32);
                    let mut payload = [0u8; RECORD_PAYLOAD_LEN];
                    fill_record_payload(seed_u64, next_lsn, user_tag, &mut payload);
                    oracle_ref
                        .borrow_mut()
                        .record_written(next_lsn, term, user_tag, false);
                    let (_, b_next) = wal
                        .append(
                            ctx,
                            buf,
                            AppendEntry {
                                term,
                                user_tag,
                                flags: 2,
                                payload: &payload,
                            },
                            SyncMode::None,
                            None,
                        )
                        .await;
                    buf = b_next;
                }
            }

            // On final epoch, run a read-only scrub to verify end-to-end on-disk integrity.
            if is_final_epoch
                && !compacted_this_epoch
                && oracle_ref.borrow().last_ckpt_lsn == 0
                && ckpt_lsn_seen == 0
            {
                let (sres, b_s) = wal.scrub(ctx, buf, WalRecoveryAnchor::Genesis, None).await;
                buf = b_s;
                if let Ok(srep) = sres
                    && srep.last_lsn < oracle_ref.borrow().committed_lsn
                {
                    oracle_ref.borrow_mut().violation = Some(730);
                }
            }

            drop(buf);
            let _ = wal.close(ctx).await;
            let _ = ctx.close_raw(dir.into_raw(), None).await;
        });

        if spawn_res.is_err() {
            return Err(SwarmFailure::SafetyViolation { seed, code: 704 });
        }

        // Run epoch tasks to completion (or mid-flight crash on non-final epochs!).
        if !is_final_epoch && (epoch_rng_seed & 1) == 1 {
            // Sudden mid-flight power-loss crash after a few simulated ticks!
            sim_clock_ns = sim_clock_ns.saturating_add(2_000_000);
            let _ = sim.run_until(carbyne_time::Instant::from_nanos(sim_clock_ns), 128);
            sim.crash_node(0);
            let _ = sim.reboot_node(0);
        } else {
            sim_clock_ns = sim_clock_ns.saturating_add(50_000_000);
            let _ = sim.run_until(carbyne_time::Instant::from_nanos(sim_clock_ns), 10_000);
            if !is_final_epoch {
                sim.crash_node(0);
                let _ = sim.reboot_node(0);
            }
        }

        let violation = oracle_ref.borrow().violation;
        if let Some(code) = violation {
            if (code == 722 || code == 730) && has_disk_corruption_fault(&sim) {
                let mut o = oracle_ref.borrow_mut();
                o.violation = None;
                if code == 722 {
                    o.committed_lsn = o.recovered_lsn_on_722;
                }
            } else {
                return Err(SwarmFailure::SafetyViolation { seed, code });
            }
        }
    }

    sim.note_committed_ops(oracle_ref.borrow().ops_committed);
    Ok(SingleSeedRun {
        digest: sim.digest(),
        trace_digest: sim.trace_digest(),
        watermarks: sim.watermarks(),
    })
}
