#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send, clippy::similar_names)]

//! Milestone 8.2 End-to-End User Acceptance, Multi-Core Hardware Flagship Service,
//! Signal-Driven Graceful Drain, Disk Crash-Recovery & Zero-Page-Fault Conservation Suite.

use core::cell::{Cell, RefCell};
use core::fmt::Write as _;

use carbyne_alloc::{Align, Arena, MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
#[cfg(not(miri))]
use carbyne_collections::SlotMap;
use carbyne_io::{ArenaIoExt, IoPoolConfig};
#[cfg(not(miri))]
use carbyne_io::{DirCap, IoBuf, IoPool, RawIoHandle, ShardId, TcpConn, TcpListenerCap};
#[cfg(not(miri))]
use carbyne_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(not(miri))]
use carbyne_path::{DirFd, FileMode, OpenFlags, OpenHow, ResolveFlags};
#[cfg(not(miri))]
use carbyne_rand::Rng;
use carbyne_rand::Seed;
#[cfg(not(miri))]
use carbyne_runtime::signal::{Signal, SignalCap, SignalSet, send_signal_to_calling_thread};
#[cfg(not(miri))]
use carbyne_runtime::sync::{Gate, GateGuard, LocalMutex, Semaphore, SmpLocal};
#[cfg(not(miri))]
use carbyne_runtime::{
    DiskSchedConfig, SchedGroupConfig, SchedGroupId, ShardConfig, ShardCtx, ShardedConfig,
    ShardedError, ShardedMaps, ShardedRuntime, TopologyMap, UringReactor, UringReactorConfig,
    shares,
};
use carbyne_sim::flagship::{
    DecodePoll, GENESIS_CHAIN_SEED, KvKey, KvStateMachine, RpcFrame, RpcOp, RpcStatus, StreamAccum,
    WAL_SECTOR_BYTES, WalOpKind, WalRecord, WalVerifyError, try_decode_http_response,
    try_decode_request_stream,
};
#[cfg(not(miri))]
use carbyne_sim::flagship::{
    FlagshipClient, FlagshipSmpMsg, MAX_VAL_LEN, PendingSmpSlot, ShardWalEngine, route_key_hash,
    run_flagship_seed,
};
#[cfg(not(miri))]
use carbyne_sim::{SwarmCampaignConfig, SwarmProfile, SwarmRunner};
#[cfg(not(miri))]
use carbyne_sys::sys::futex::FutexBarrier;
use carbyne_sys::{Errno, ProcessArgs};
#[cfg(not(miri))]
use carbyne_time::{Deadline, Duration, OsClock};

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"e2e_flagship_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_sys::exit(code);
}

fn make_key(idx: usize) -> KvKey {
    let mut raw = [core::mem::MaybeUninit::uninit(); 24];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw);
    let _ = write!(bb, "acct_{idx:03}");
    let Some(k) = KvKey::from_slice(bb.as_bytes()) else {
        fail(10, b"make_key failed");
    };

    k
}

#[cfg(not(miri))]
fn make_val(idx: usize, round: u32, out: &mut [u8; 32]) -> usize {
    let mut raw = [core::mem::MaybeUninit::uninit(); 32];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw);
    let _ = write!(bb, "bal_{idx:03}_r{round}");
    let n = bb.len().min(32);

    if let Some(d) = out.get_mut(..n)
        && let Some(s) = bb.as_bytes().get(..n)
    {
        d.copy_from_slice(s);
    }

    n
}

// ============================================================================
// Gate 1: Portable & Miri-Clean WAL Sector Integrity, State Machine & 1B Stream Codec
// ============================================================================

fn verify_wal_state_and_codecs(arena: &mut Arena<'_>) {
    let cluster_id = 0xCAFE_BABE_2026_0802u64;
    let k1 = make_key(1);
    let k2 = make_key(2);

    let Some(r1) = WalRecord::new(
        cluster_id,
        0,
        1,
        0,
        3,
        1,
        WalOpKind::Put,
        42,
        100,
        GENESIS_CHAIN_SEED,
        k1,
        b"alpha_val",
    ) else {
        fail(11, b"WalRecord::new failed");
    };

    let mut sec = [0u8; WAL_SECTOR_BYTES];
    let csum1 = r1.encode_into_sector(&mut sec);

    let Ok((dec1, got_csum)) =
        WalRecord::decode_sector(&sec, cluster_id, 0, 1, 0, 1, GENESIS_CHAIN_SEED)
    else {
        fail(12, b"WalRecord::decode_sector valid failed");
    };

    if dec1 != r1 || got_csum != csum1 {
        fail(13, b"WalRecord roundtrip mismatch");
    }

    if WalRecord::decode_sector(&sec, cluster_id, 2, 1, 0, 1, GENESIS_CHAIN_SEED)
        != Err(WalVerifyError::MisdirectedIdentity)
    {
        fail(14, b"expected MisdirectedIdentity on wrong node_id");
    }

    if WalRecord::decode_sector(&sec, cluster_id, 0, 1, 512, 1, GENESIS_CHAIN_SEED)
        != Err(WalVerifyError::MisdirectedOffset)
    {
        fail(15, b"expected MisdirectedOffset on wrong byte_offset");
    }

    if WalRecord::decode_sector(&sec, cluster_id, 0, 1, 0, 2, GENESIS_CHAIN_SEED)
        != Err(WalVerifyError::BrokenHashChain)
    {
        fail(16, b"expected BrokenHashChain on wrong expected_lsn");
    }

    let mut bitrot_sec = sec;
    bitrot_sec[108] ^= 0x01;
    if WalRecord::decode_sector(&bitrot_sec, cluster_id, 0, 1, 0, 1, GENESIS_CHAIN_SEED)
        != Err(WalVerifyError::ChecksumMismatch)
    {
        fail(17, b"expected ChecksumMismatch on 1-bit flip");
    }

    let mut torn_sec = sec;
    torn_sec[448..].fill(0);
    if WalRecord::decode_sector(&torn_sec, cluster_id, 0, 1, 0, 1, GENESIS_CHAIN_SEED)
        != Err(WalVerifyError::ChecksumMismatch)
    {
        fail(18, b"expected ChecksumMismatch on zeroed sub-sector tail");
    }

    let zero_sec = [0u8; WAL_SECTOR_BYTES];
    if WalRecord::decode_sector(&zero_sec, cluster_id, 0, 1, 0, 1, GENESIS_CHAIN_SEED)
        != Err(WalVerifyError::ZeroTail)
    {
        fail(19, b"expected ZeroTail on all-zero sector");
    }

    let Ok(mut sm_a) = KvStateMachine::new_in(arena, 16, 16, 0x1234_5678) else {
        fail(20, b"KvStateMachine A alloc failed");
    };

    let Ok(mut sm_b) = KvStateMachine::new_in(arena, 16, 16, 0x8765_4321) else {
        fail(21, b"KvStateMachine B alloc failed");
    };

    let Some(r2) = WalRecord::new(
        cluster_id,
        0,
        1,
        512,
        3,
        2,
        WalOpKind::Put,
        42,
        101,
        csum1,
        k2,
        b"beta_val",
    ) else {
        fail(22, b"WalRecord r2 failed");
    };

    // Duplicate retry of `(client_id = 42, client_seq = 100)` must return original LSN `1` and not overwrite!
    let Some(r3_dup) = WalRecord::new(
        cluster_id,
        0,
        1,
        1024,
        3,
        3,
        WalOpKind::Put,
        42,
        100,
        csum1,
        k1,
        b"SHOULD_BE_DEDUPED",
    ) else {
        fail(23, b"WalRecord r3_dup failed");
    };

    if sm_a.apply(&r1) != Ok(1) || sm_a.apply(&r2) != Ok(2) || sm_a.apply(&r3_dup) != Ok(1) {
        fail(24, b"KvStateMachine apply / dedup failed");
    }

    if sm_a.get(k1.as_bytes()) != Some((b"alpha_val".as_slice(), 1)) {
        fail(25, b"dedup failed to preserve original value");
    }

    // Non-consecutive LSN gap (`lsn = 5` when `applied_lsn = 3`) must return `Err(Errno::EINVAL)`.
    let Some(r_gap) = WalRecord::new(
        cluster_id,
        0,
        1,
        1536,
        3,
        5,
        WalOpKind::Put,
        42,
        102,
        csum1,
        k1,
        b"gap",
    ) else {
        fail(25, b"WalRecord r_gap failed");
    };

    if sm_a.apply(&r_gap) != Err(Errno::EINVAL) {
        fail(25, b"expected EINVAL on non-consecutive LSN gap");
    }

    let Ok(pool) = arena.carve_io_pool(IoPoolConfig::page_4k(4, 4096)) else {
        fail(26, b"carve_io_pool failed");
    };

    let Some(mut cbuf) = pool.acquire_one() else {
        fail(27, b"acquire cbuf failed");
    };

    if sm_a
        .encode_checkpoint(cluster_id, 0, 1, csum1, &mut cbuf)
        .is_err()
        || !cbuf.len().is_multiple_of(WAL_SECTOR_BYTES)
    {
        fail(28, b"encode_checkpoint failed");
    }

    if sm_b.load_checkpoint(cbuf.as_slice(), cluster_id, 0, 1) != Ok(csum1) {
        fail(29, b"load_checkpoint failed");
    }

    if sm_a.canonical_digest() != sm_b.canonical_digest()
        || sm_b.check_dedup(42, 100) != Some(1)
        || sm_b.applied_term() != 3
    {
        fail(
            30,
            b"canonical_digest or dedup mismatch after checkpoint load",
        );
    }

    // Corrupted checkpoint must fail without clearing existing `sm_b` state.
    let mut bad_ckpt = [0u8; 1024];
    let ck_len = cbuf.len().min(bad_ckpt.len());
    bad_ckpt[..ck_len].copy_from_slice(&cbuf.as_slice()[..ck_len]);
    bad_ckpt[72] ^= 0xFF;

    if sm_b
        .load_checkpoint(&bad_ckpt[..ck_len], cluster_id, 0, 1)
        .is_ok()
        || sm_b.get(k1.as_bytes()) != Some((b"alpha_val".as_slice(), 1))
    {
        fail(30, b"corrupted checkpoint mutated state machine");
    }

    let Some(mut w_frame) = RpcFrame::new_wire_req(RpcOp::Put, 7, 99, k1, b"wire_payload") else {
        fail(31, b"new_wire_req failed");
    };

    w_frame.term = 0x0001_0002_0003_0004;
    let mut coalesced = [0u8; 512];
    cbuf.clear();
    let Ok(w_len) = w_frame.encode_wire(&mut cbuf) else {
        fail(32, b"encode_wire failed");
    };

    coalesced[..w_len].copy_from_slice(cbuf.as_slice());

    let http_raw = b"PUT /kv/acct_002 HTTP/1.1\r\nHost: carbyne\r\nX-Client-Id: 9\r\nX-Request-Id: 55\r\nContent-Length: 12\r\n\r\nhttp_payload";
    coalesced[w_len..w_len + http_raw.len()].copy_from_slice(http_raw);
    let total_stream = w_len + http_raw.len();

    let mut acc = StreamAccum::new();
    let mut decoded_count = 0usize;
    for &byte in &coalesced[..total_stream] {
        if acc.push(&[byte]).is_err() {
            fail(33, b"StreamAccum::push failed");
        }

        while let DecodePoll::Frame { frame, consumed } = try_decode_request_stream(acc.as_bytes())
        {
            acc.consume(consumed);
            decoded_count += 1;
            if decoded_count == 1 {
                if frame.is_http
                    || frame.op != RpcOp::Put
                    || frame.req_id != 99
                    || frame.term != 0x0001_0002_0003_0004
                    || frame.value_bytes() != b"wire_payload"
                {
                    fail(34, b"1B-split wire frame mismatch");
                }
            } else if decoded_count == 2
                && (!frame.is_http
                    || frame.op != RpcOp::Put
                    || frame.req_id != 55
                    || frame.key != k2
                    || frame.value_bytes() != b"http_payload")
            {
                fail(35, b"1B-split HTTP frame mismatch");
            }
        }
    }

    if decoded_count != 2 || !acc.as_bytes().is_empty() {
        fail(36, b"expected exact 2 coalesced frames from 1B stream");
    }

    let mut resp_frame = w_frame;
    resp_frame.is_http = true;
    resp_frame.status = RpcStatus::Created;
    resp_frame.req_id = 777;
    resp_frame.lsn = 19;
    if resp_frame.encode_http_response(3, &mut cbuf).is_err() {
        fail(37, b"encode_http_response failed");
    }

    let mut resp_acc = StreamAccum::new();
    let mut got_resp = None;
    for &b in cbuf.as_slice() {
        let _ = resp_acc.push(&[b]);
        if let Some(r) = try_decode_http_response(resp_acc.as_bytes()) {
            resp_acc.consume(r.consumed);
            got_resp = Some(r);
        }
    }

    let Some(r) = got_resp else {
        fail(38, b"1B HTTP response decode failed");
    };

    if r.status_code != 201 || r.served_shard != 3 || r.req_id != 777 || r.lsn != 19 {
        fail(39, b"HTTP response header metadata mismatch");
    }

    // Verify strict HTTP smuggling defenses (`Content-Length` hex/underscores/duplicates and `Transfer-Encoding`).
    for smuggling in [
        &b"PUT /kv/a HTTP/1.1\r\nContent-Length: 0x4\r\n\r\ntest"[..],
        &b"PUT /kv/a HTTP/1.1\r\nContent-Length: 1_2\r\n\r\n0123456789ab"[..],
        &b"PUT /kv/a HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\ntest"[..],
        &b"PUT /kv/a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
    ] {
        if try_decode_request_stream(smuggling) != DecodePoll::ProtocolError {
            fail(39, b"expected ProtocolError on invalid HTTP framing header");
        }
    }

    drop(cbuf);
}

// ============================================================================
// Gate 2: Portable & Miri-Clean Multi-Node × Multi-Shard Flagship DST Campaign
// ============================================================================

fn verify_recovery_and_conflict_edge_cases(arena: &mut Arena<'_>) {
    use carbyne_io::ShardId;
    use carbyne_path::{FileMode, OpenFlags, OpenHow, ResolveFlags};
    use carbyne_sim::flagship::ShardWalEngine;
    use carbyne_sim::{SimConfig, SimEngine};

    let mut cfg = SimConfig::new(Seed::from_u64(0x8200_ED6E_CA5E), 1, 1);
    cfg.event_wheel_cap = 128;
    cfg.max_tasks_per_shard = 8;
    cfg.max_timers_per_shard = 8;
    cfg.max_io_per_shard = 16;
    cfg.io_buf_size = 4_096;
    cfg.io_bufs_per_shard = 8;
    cfg.node_partition_bytes = 256 * 1024;
    cfg.trace_ring_bytes = 2_048;
    cfg.max_recorded_faults = 32;
    cfg.max_buggify_sites = 16;
    cfg.storage.max_inodes_per_node = 8;
    cfg.storage.max_open_handles = 16;
    cfg.storage.sector_pool_cap = 128;
    cfg.storage.max_sectors_per_node = 128;
    cfg.net.max_sockets = 8;
    cfg.net.packet_pool_cap = 16;
    cfg.net.ephemeral_port_limit = 64;
    let Ok(mut sim) = SimEngine::new_in(arena, cfg) else {
        fail(42, b"SimEngine alloc for edge cases failed");
    };

    let Ok(d1) = sim.open_node_root_dir(0) else {
        fail(42, b"open d1 failed");
    };

    let Ok(d2) = sim.open_node_root_dir(0) else {
        fail(42, b"open d2 failed");
    };

    let Ok(d3) = sim.open_node_root_dir(0) else {
        fail(42, b"open d3 failed");
    };

    let Ok(d4) = sim.open_node_root_dir(0) else {
        fail(42, b"open d4 failed");
    };

    let Ok(w_sub_a) = arena.split(64 * 1024, Align::PAGE_4K) else {
        fail(42, b"split w_sub_a failed");
    };

    let Ok(w_sub_b) = arena.split(64 * 1024, Align::PAGE_4K) else {
        fail(42, b"split w_sub_b failed");
    };

    let Ok(w_sub_c) = arena.split(64 * 1024, Align::PAGE_4K) else {
        fail(42, b"split w_sub_c failed");
    };

    let Ok(c_a) = arena.alloc_val(RefCell::new(w_sub_a)) else {
        fail(42, b"alloc c_a failed");
    };

    let Ok(c_b) = arena.alloc_val(RefCell::new(w_sub_b)) else {
        fail(42, b"alloc c_b failed");
    };

    let Ok(c_c) = arena.alloc_val(RefCell::new(w_sub_c)) else {
        fail(42, b"alloc c_c failed");
    };

    let Ok(edge_done_mut) = arena.alloc_val(Cell::new(false)) else {
        fail(42, b"alloc edge_done failed");
    };

    let edge_done: &_ = edge_done_mut;
    let Some((ctx, pool)) = sim.shard_handles(0, ShardId::ZERO) else {
        fail(42, b"shard_handles failed");
    };

    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        let cluster_id = 0xED6E_CA5E_0001u64;
        // 1. Multi-chunk checkpoint (> 1 KiB IoBuf: 8 keys * 304B > 2.5 KiB) + follower conflict truncation:
        {
            let mut sub = {
                let mut g = c_a.borrow_mut();
                let rem = g.remaining();
                g.split(rem, Align::PAGE_4K)
                    .unwrap_or_else(|_| fail(43, b"split a"))
            };

            let Ok(mut wal) = ShardWalEngine::open_or_recover_in(
                &mut sub, ctx, pool, d1, cluster_id, 0, 0, 32, None,
            )
            .await
            else {
                fail(43, b"open wal a failed");
            };

            let Some(mut buf) = pool.acquire_one() else {
                fail(43, b"acquire buf failed");
            };

            let n_wal_entries = if cfg!(miri) { 3usize } else { 16usize };
            for i in 0..n_wal_entries {
                let k = make_key(i);
                let (r, b2) = wal
                    .append_and_sync(
                        ctx,
                        buf,
                        2,
                        WalOpKind::Put,
                        10,
                        (i as u64) + 1,
                        k,
                        b"committed_v",
                        true,
                        None,
                    )
                    .await;
                buf = b2;
                if r.is_err() {
                    fail(43, b"append committed_v failed");
                }
            }

            let snap_lsn = n_wal_entries as u64;
            let conflict_lsn = snap_lsn + 1;
            // Write checkpoint and compact WAL.
            let (ps, b3) = wal.persist_installed_snapshot(ctx, buf, None).await;
            buf = b3;
            if ps.is_err() {
                fail(43, b"multi-chunk persist_installed_snapshot failed");
            }

            // Prepare uncommitted `conflict_lsn` in term 2, then overwrite with term 3.
            let k_conf = make_key(n_wal_entries + 1);
            let (p_old, b4) = wal
                .append_and_sync(
                    ctx,
                    buf,
                    2,
                    WalOpKind::Put,
                    10,
                    99,
                    k_conf,
                    b"stale_uncommitted",
                    false,
                    None,
                )
                .await;
            buf = b4;
            if p_old.map(|(rec, _)| rec.lsn) != Ok(conflict_lsn) {
                fail(44, b"prepare stale conflict LSN failed");
            }

            let Some(new_rec) = WalRecord::new(
                cluster_id,
                0,
                0,
                0,
                3,
                conflict_lsn,
                WalOpKind::Put,
                11,
                1,
                0,
                k_conf,
                b"new_leader_winner",
            ) else {
                fail(44, b"WalRecord new_rec failed");
            };

            let (ov_res, b5) = wal
                .append_replica_record(ctx, buf, new_rec, false, None)
                .await;
            buf = b5;
            if ov_res != Ok(conflict_lsn) || wal.commit_up_to(3, conflict_lsn) != Ok(conflict_lsn) {
                fail(44, b"conflicting follower suffix overwrite failed");
            }

            if wal.state.get(k_conf.as_bytes())
                != Some((b"new_leader_winner".as_slice(), conflict_lsn))
            {
                fail(44, b"in-memory state did not reflect overwritten LSN");
            }

            // Append `conflict_lsn + 1` so WAL has sectors 0 and 1 after compacted checkpoint:
            let k_next = make_key(n_wal_entries + 2);
            let (p18, b6) = wal
                .append_and_sync(
                    ctx,
                    buf,
                    3,
                    WalOpKind::Put,
                    11,
                    2,
                    k_next,
                    b"lsn18_v",
                    true,
                    None,
                )
                .await;
            drop(b6);
            if p18.is_err() {
                fail(44, b"append next LSN failed");
            }

            wal.close(ctx).await;
        }

        // 2. Recover from checkpoint + compacted WAL:
        {
            let mut sub = {
                let mut g = c_b.borrow_mut();
                let rem = g.remaining();
                g.split(rem, Align::PAGE_4K)
                    .unwrap_or_else(|_| fail(45, b"split b"))
            };

            let Ok(wal) = ShardWalEngine::open_or_recover_in(
                &mut sub, ctx, pool, d2, cluster_id, 0, 0, 32, None,
            )
            .await
            else {
                fail(45, b"recover multi-chunk checkpoint + compacted WAL failed");
            };

            let n_wal_entries = if cfg!(miri) { 3usize } else { 16usize };
            let snap_lsn = n_wal_entries as u64;
            let conflict_lsn = snap_lsn + 1;

            if wal.state.get(make_key(n_wal_entries + 1).as_bytes())
                != Some((b"new_leader_winner".as_slice(), conflict_lsn))
                || wal.state.get(make_key(n_wal_entries - 1).as_bytes())
                    != Some((b"committed_v".as_slice(), snap_lsn))
                || wal.state.check_dedup(10, 1) != Some(1)
                || wal.current_term() != 3
            {
                fail(
                    45,
                    b"recovered state after multi-chunk checkpoint + conflict overwrite mismatch",
                );
            }

            wal.close(ctx).await;
        }

        // 3. Inject mid-log corruption at sector 0 (`LSN 9`) while sector 1 (`LSN 10`) remains valid ->
        // `open_or_recover_in` must return `Err(Errno::EIO)` instead of silently truncating `LSN 10`:
        {
            let Some(mut buf) = pool.acquire_one() else {
                fail(46, b"acquire buf for mid-log corruption failed");
            };

            let how = OpenHow::new(
                OpenFlags::RDWR,
                FileMode::PRIVATE_FILE,
                ResolveFlags::BENEATH,
            )
            .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
            let (fo, b1) = ctx
                .open_file_at(&d3, b"wal_0.log", how, None, buf, None)
                .await;
            buf = b1;
            let Ok(wf) = fo else {
                fail(46, b"open wal_0.log for mid-log corruption failed");
            };

            buf.clear();
            let _ = buf.put_slice(&[0xEE; 16]);
            let (_, b2) = ctx.write_all_at(&wf, 128, buf, None).await;
            drop(b2);
            let _ = ctx.close_raw(wf.into_raw(), None).await;
            let _ = ctx.close_raw(d3.into_raw(), None).await;

            let mut sub = {
                let mut g = c_c.borrow_mut();
                let rem = g.remaining();
                g.split(rem, Align::PAGE_4K)
                    .unwrap_or_else(|_| fail(46, b"split c"))
            };

            if !matches!(
                ShardWalEngine::open_or_recover_in(
                    &mut sub, ctx, pool, d4, cluster_id, 0, 0, 32, None,
                )
                .await,
                Err(Errno::EIO)
            ) {
                fail(
                    46,
                    b"expected Err(EIO) on mid-log corruption before valid higher-LSN sector",
                );
            }
        }

        edge_done.set(true);
    });

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(50_000_000), 10_000);
    if !edge_done.get() {
        fail(
            47,
            b"verify_recovery_and_conflict_edge_cases did not complete",
        );
    }
}

#[cfg(not(miri))]
fn verify_flagship_sim_campaign(quick: bool) {
    let seeds = if cfg!(miri) {
        1
    } else if quick {
        8
    } else {
        24
    };

    let mut cfg = SwarmCampaignConfig::new(Seed::from_u64(0x8200_F1A6_5810_0001), seeds);
    cfg.arena_bytes = if cfg!(miri) {
        4 * 1024 * 1024
    } else {
        8 * 1024 * 1024
    };

    cfg.aslr_canary_every = if cfg!(miri) { 0 } else { 6 };
    let chaos_ms = if cfg!(miri) { 2 } else { 15 };
    let shards_per_node = if cfg!(miri) { 1u16 } else { 2u16 };

    let res = SwarmRunner::run_campaign(cfg, |arena, seed, profile, filter| {
        run_flagship_seed(arena, seed, profile, filter, 3, shards_per_node, chaos_ms)
    });

    if res.is_err() {
        fail(40, b"SwarmRunner flagship 3x2 campaign failed");
    }

    if !cfg!(miri) && !quick {
        let s3 = Seed::from_u64(0x8200_3333_AAAA_BBBB);
        let mut rng = Rng::from_seed(s3);
        let prof = SwarmProfile::from_swarm_rng(&mut rng);

        if SwarmRunner::verify_dual_arena_canary(s3, prof, 10 * 1024 * 1024, |arena, seed, p, f| {
            run_flagship_seed(arena, seed, p, f, 3, 3, 15)
        })
        .is_err()
        {
            fail(41, b"Dual-Arena ASLR Canary on 3x3 Flagship cluster failed");
        }
    }
}

// ============================================================================
// Gate 3 & 4: Live Multi-Core Linux `ShardedRuntime` Flagship Service + Disk Crash Recovery
// ============================================================================

#[cfg(not(miri))]
const HW_CLUSTER_ID: u64 = 0x5243_4F52_455F_4857;

#[cfg(not(miri))]
struct HwShardState<'s> {
    wal_mu: LocalMutex<'s, Option<ShardWalEngine<'s>>>,
    pending: SlotMap<'s, PendingSmpSlot<'s>>,
    rpc_sem: Semaphore<'s>,
    gate: Gate<'s>,
    grp_wal: SchedGroupId,
}

#[cfg(not(miri))]
fn format_tmp_dir(pid: u32, tag: u32, out: &mut [u8; 64]) -> &[u8] {
    let mut mem = [core::mem::MaybeUninit::uninit(); 64];
    let mut bb = ByteBuf::from_uninit_slice(&mut mem);
    let _ = write!(bb, "/tmp/carbyne_flagship_{pid}_{tag}");
    let n = bb.len().min(64);
    out[..n].copy_from_slice(&bb.as_bytes()[..n]);
    &out[..n]
}

#[cfg(not(miri))]
fn cleanup_flagship_dir(dir_path: &[u8], n_shards: u16) {
    if let Ok(dcap) = carbyne_io::open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE)
        && let RawIoHandle::OsFd(raw_fd) = dcap.into_raw()
    {
        let dfd = DirFd::from_fd(raw_fd);
        for s in 0..n_shards {
            for (prefix, suffix) in [("wal", "log"), ("ckpt", "dat"), ("ckpt", "tmp")] {
                let mut nb = [0u8; 32];
                let mut mem = [core::mem::MaybeUninit::uninit(); 32];
                let mut bb = ByteBuf::from_uninit_slice(&mut mem);
                let _ = write!(bb, "{prefix}_{s}.{suffix}");
                let l = bb.len();
                nb[..l].copy_from_slice(bb.as_bytes());
                let _ = carbyne_io::unlink_at_sync(dfd, &nb[..l], carbyne_path::UnlinkFlags::NONE);
            }
        }

        let _ = carbyne_sys::sys::close_fd(raw_fd);
    }

    let _ = carbyne_io::unlink_at_sync(
        DirFd::AT_FDCWD,
        dir_path,
        carbyne_path::UnlinkFlags::REMOVEDIR,
    );
}

#[cfg(not(miri))]
async fn hw_execute_local_op<'s>(
    ctx: ShardCtx<'s>,
    st_cell: &'s RefCell<HwShardState<'s>>,
    frame: &RpcFrame,
    mut buf: IoBuf<'s>,
) -> (RpcStatus, u16, u64, IoBuf<'s>) {
    let served = ctx.shard_id().as_u16();
    let wal_mu = st_cell.borrow().wal_mu;
    let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(2_000));

    match frame.op {
        RpcOp::Get => {
            let Ok(guard) = wal_mu.lock(ctx, dl).await else {
                return (RpcStatus::Overloaded, served, 0, buf);
            };

            buf.clear();
            let found = guard.as_ref().and_then(|wal| {
                let (v, lsn) = wal.state.get(frame.key.as_bytes())?;
                let _ = buf.put_slice(v);
                Some(lsn)
            });

            drop(guard);
            if let Some(lsn) = found {
                (RpcStatus::Ok, served, lsn, buf)
            } else {
                (RpcStatus::NotFound, served, 0, buf)
            }
        }
        RpcOp::Put | RpcOp::Delete => {
            let Ok(mut guard) = wal_mu.lock(ctx, dl).await else {
                return (RpcStatus::Overloaded, served, 0, buf);
            };

            let Some(wal) = guard.as_mut() else {
                return (RpcStatus::Overloaded, served, 0, buf);
            };

            let op_kind = if frame.op == RpcOp::Delete {
                WalOpKind::Delete
            } else {
                WalOpKind::Put
            };

            let term = wal.current_term().max(1);
            let (res, mut b2) = wal
                .append_and_sync(
                    ctx,
                    buf,
                    term,
                    op_kind,
                    frame.client_id,
                    frame.req_id,
                    frame.key,
                    frame.value_bytes(),
                    true,
                    dl,
                )
                .await;
            drop(guard);

            match res {
                Ok((rec, _)) => {
                    b2.clear();
                    let code = if frame.op == RpcOp::Put {
                        RpcStatus::Created
                    } else {
                        RpcStatus::Ok
                    };

                    (code, served, rec.lsn, b2)
                }
                Err(_) => (RpcStatus::InternalError, served, 0, b2),
            }
        }
        _ => {
            buf.clear();
            let _ = buf.put_slice(b"OK");
            (RpcStatus::Ok, served, 0, buf)
        }
    }
}

#[cfg(not(miri))]
async fn hw_dispatch_request<'s>(
    ctx: ShardCtx<'s>,
    pool: &'s IoPool<'s>,
    smp: SmpLocal<'s, 's, 's, FlagshipSmpMsg<'s>>,
    st_cell: &'s RefCell<HwShardState<'s>>,
    n_shards: u16,
    frame: &RpcFrame,
    mut buf: IoBuf<'s>,
) -> (RpcStatus, u16, u64, IoBuf<'s>) {
    if frame.op == RpcOp::Health {
        buf.clear();
        let _ = buf.put_slice(b"OK");
        return (RpcStatus::Ok, ctx.shard_id().as_u16(), 0, buf);
    }

    let owner = if n_shards <= 1 {
        ShardId::ZERO
    } else {
        ctx.topology()
            .shard_for_hash(route_key_hash(frame.key.as_bytes()))
    };

    if owner == ctx.shard_id() {
        return hw_execute_local_op(ctx, st_cell, frame, buf).await;
    }

    let reply_slot_opt = st_cell
        .borrow_mut()
        .pending
        .try_insert(PendingSmpSlot {
            waiter_task: ctx.current_task_key(),
            completed: None,
        })
        .ok();
    let Some(reply_slot) = reply_slot_opt else {
        return (RpcStatus::Overloaded, ctx.shard_id().as_u16(), 0, buf);
    };

    buf.clear();
    let _ = buf.put_slice(frame.value_bytes());
    let msg = FlagshipSmpMsg::ForwardReq {
        origin_shard: ctx.shard_id(),
        reply_slot,
        op: frame.op,
        client_id: frame.client_id,
        req_id: frame.req_id,
        term: frame.term,
        lsn: frame.lsn,
        key: frame.key,
        payload_buf: buf.into_foreign(ctx.shard_id()),
    };

    if smp.send(ctx, owner, msg, None).await.is_err() {
        let _ = st_cell.borrow_mut().pending.remove(reply_slot);
        let Some(fresh) = pool.acquire_one() else {
            fail(50, b"IoPool exhausted after failed SMP send");
        };

        return (RpcStatus::Overloaded, ctx.shard_id().as_u16(), 0, fresh);
    }

    let (status, served, lsn, ret_foreign) = core::future::poll_fn(|_| {
        let mut st = st_cell.borrow_mut();
        if let Some(slot) = st.pending.get_mut(reply_slot) {
            slot.waiter_task = ctx.current_task_key();
            if slot.completed.is_some()
                && let Some(done) = st.pending.remove(reply_slot).and_then(|s| s.completed)
            {
                return core::task::Poll::Ready(done);
            }
        }

        core::task::Poll::Pending
    })
    .await;
    let reclaimed = ret_foreign
        .try_reclaim_into_pool(pool)
        .unwrap_or_else(|_| fail(51, b"ForeignIoBuf reclaim failed"));
    (status, served, lsn, reclaimed)
}

#[cfg(not(miri))]
async fn hw_handle_conn<'s>(
    ctx: ShardCtx<'s>,
    pool: &'s IoPool<'s>,
    smp: SmpLocal<'s, 's, 's, FlagshipSmpMsg<'s>>,
    st_cell: &'s RefCell<HwShardState<'s>>,
    n_shards: u16,
    conn: TcpConn,
    _gate_guard: GateGuard<'s>,
) {
    let sem = st_cell.borrow().rpc_sem;
    let t_2s = Duration::from_millis_saturating(2_000);
    let Ok(_permit) = sem.acquire(ctx, 1, Deadline::after(ctx.now(), t_2s)).await else {
        let _ = ctx.close_raw(conn.into_raw(), None).await;
        return;
    };

    let Some(mut buf) = pool.acquire_one() else {
        let _ = ctx.close_raw(conn.into_raw(), None).await;
        return;
    };

    let mut accum = StreamAccum::new();
    loop {
        while let DecodePoll::Frame { frame, consumed } =
            try_decode_request_stream(accum.as_bytes())
        {
            accum.consume(consumed);
            let (status, served, lsn, val_buf) =
                hw_dispatch_request(ctx, pool, smp, st_cell, n_shards, &frame, buf).await;
            buf = val_buf;

            let mut resp = frame;
            resp.status = status;
            resp.lsn = lsn;

            if status == RpcStatus::Ok && frame.op == RpcOp::Get {
                let vlen = buf.len().min(MAX_VAL_LEN);
                #[allow(clippy::cast_possible_truncation)]
                {
                    resp.val_len = vlen as u16;
                }

                resp.val[..vlen].copy_from_slice(&buf.as_slice()[..vlen]);
            } else if frame.op == RpcOp::Health {
                resp.val_len = 2;
                resp.val[0] = b'O';
                resp.val[1] = b'K';
            } else {
                resp.val_len = 0;
            }

            let ok = if frame.is_http {
                resp.encode_http_response(served, &mut buf).is_ok()
            } else {
                resp.encode_wire(&mut buf).is_ok()
            };

            if !ok {
                drop(buf);
                let _ = ctx.close_raw(conn.into_raw(), None).await;
                return;
            }

            let (s_res, b_next) = ctx
                .send_all(&conn, buf, Deadline::after(ctx.now(), t_2s))
                .await;
            buf = b_next;
            if s_res.is_err() || !frame.keep_alive {
                drop(buf);
                let _ = ctx.close_raw(conn.into_raw(), None).await;
                return;
            }
        }

        buf.clear();
        let (r_res, b_rx) = ctx
            .recv_some(&conn, buf, Deadline::after(ctx.now(), t_2s))
            .await;
        buf = b_rx;

        match r_res {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if accum.push(&buf.as_slice()[..n]).is_err() {
                    break;
                }
            }
        }
    }

    drop(buf);
    let _ = ctx.close_raw(conn.into_raw(), None).await;
}

#[cfg(not(miri))]
async fn hw_smp_router<'s>(
    ctx: ShardCtx<'s>,
    pool: &'s IoPool<'s>,
    smp: SmpLocal<'s, 's, 's, FlagshipSmpMsg<'s>>,
    st_cell: &'s RefCell<HwShardState<'s>>,
    stop_flag: &'s Cell<bool>,
) {
    while let Ok((_peer, msg)) = smp.recv_any(ctx, None).await {
        match msg {
            FlagshipSmpMsg::Shutdown => {
                stop_flag.set(true);
                let (gate, wal_mu) = {
                    let st = st_cell.borrow();
                    (st.gate, st.wal_mu)
                };

                gate.close(ctx).await;
                if let Ok(mut wg) = wal_mu.lock(ctx, None).await
                    && let Some(wal) = wg.take()
                {
                    wal.close(ctx).await;
                }

                break;
            }
            FlagshipSmpMsg::ForwardReq {
                origin_shard,
                reply_slot,
                op,
                client_id,
                req_id,
                term,
                lsn,
                key,
                mut payload_buf,
            } => {
                let grp_wal = st_cell.borrow().grp_wal;
                let _ = grp_wal;
                let Some(local_buf) = pool.acquire_one() else {
                    smp.return_foreign_buf(payload_buf);
                    continue;
                };

                let mut val = [0u8; MAX_VAL_LEN];
                let vlen = payload_buf.len().min(MAX_VAL_LEN);
                val[..vlen].copy_from_slice(&payload_buf.as_slice()[..vlen]);

                #[allow(clippy::cast_possible_truncation)]
                let frame = RpcFrame {
                    is_http: false,
                    keep_alive: true,
                    op,
                    status: RpcStatus::Ok,
                    client_id,
                    req_id,
                    term,
                    lsn,
                    key,
                    val_len: vlen as u16,
                    val,
                };

                let (status, served, out_lsn, out_local) =
                    hw_execute_local_op(ctx, st_cell, &frame, local_buf).await;
                payload_buf.clear();
                let _ = payload_buf.put_slice(out_local.as_slice());
                drop(out_local);
                let _ = smp
                    .send(
                        ctx,
                        origin_shard,
                        FlagshipSmpMsg::ForwardResp {
                            reply_slot,
                            status,
                            served_shard: served,
                            lsn: out_lsn,
                            payload_buf,
                        },
                        None,
                    )
                    .await;
            }
            FlagshipSmpMsg::ForwardResp {
                reply_slot,
                status,
                served_shard,
                lsn,
                payload_buf,
            } => {
                let wake_key = {
                    let mut st = st_cell.borrow_mut();
                    if let Some(slot) = st.pending.get_mut(reply_slot) {
                        slot.completed = Some((status, served_shard, lsn, payload_buf));
                        slot.waiter_task
                    } else {
                        smp.return_foreign_buf(payload_buf);
                        None
                    }
                };

                if let Some(tk) = wake_key {
                    let _ = ctx.wake_task_key(tk);
                }
            }
        }
    }
}

#[cfg(not(miri))]
fn verify_multicore_hardware_flagship_and_crash_recovery(
    args: &ProcessArgs,
    clock: OsClock,
    quick_vm: bool,
    allow_enosys: bool,
) {
    use core::sync::atomic::{AtomicI32, Ordering};

    let page_size = args.page_size();
    let probed = TopologyMap::probe().unwrap_or_else(|_| TopologyMap::uniform(2));
    let n_shards = if quick_vm {
        2u16
    } else {
        probed.num_shards().clamp(2, 4)
    };

    let use_topo = if probed.num_shards() >= n_shards {
        probed
    } else {
        TopologyMap::uniform(n_shards)
    };

    let pin = !quick_vm && probed.num_shards() >= n_shards;

    let pid = carbyne_sys::sys::current_pid();
    let mut dir_buf = [0u8; 64];
    let dir_path = format_tmp_dir(pid, 1, &mut dir_buf);
    cleanup_flagship_dir(dir_path, n_shards);
    if carbyne_io::mkdir_at_sync(DirFd::AT_FDCWD, dir_path, FileMode::PRIVATE_DIR).is_err() {
        fail(60, b"mkdir_at_sync flagship dir failed");
    }

    let mut scfg = ShardedConfig::with_page_size(page_size, Seed::from_u64(0x8200_CAFE_0001))
        .with_topology(use_topo)
        .with_max_shards(n_shards)
        .with_shard_arena_bytes(4 * 1024 * 1024)
        .with_smp_capacity(128)
        .with_io_pool(Some(IoPoolConfig::page_4k(32, 4096)))
        .with_pinning(pin);
    scfg.reactor.disk_sched = DiskSchedConfig::default();

    let Ok(mut maps) = ShardedMaps::new_numa_local(1024 * 1024, &scfg) else {
        cleanup_flagship_dir(dir_path, n_shards);
        fail(61, b"ShardedMaps::new_numa_local failed");
    };

    let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let Ok((listener, srv_addr)) = carbyne_io::bind_tcp_listener(loop_any, 64, false) else {
        cleanup_flagship_dir(dir_path, n_shards);
        fail(62, b"bind_tcp_listener failed");
    };

    let RawIoHandle::OsFd(l_os_fd) = listener.into_raw() else {
        cleanup_flagship_dir(dir_path, n_shards);
        fail(62, b"expected OsFd listener");
    };

    let shared_listener_fd = AtomicI32::new(l_os_fd.as_raw());

    let shared_dir_fds: [AtomicI32; 8] = [const { AtomicI32::new(-1) }; 8];
    for slot in shared_dir_fds.iter().take(n_shards as usize) {
        let Ok(dcap) = carbyne_io::open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE)
        else {
            cleanup_flagship_dir(dir_path, n_shards);
            fail(63, b"open_dir_sync shard dir failed");
        };

        if let RawIoHandle::OsFd(dfd) = dcap.into_raw() {
            slot.store(dfd.as_raw(), Ordering::Release);
        }
    }

    let b_warm_ready = FutexBarrier::new(u32::from(n_shards));
    let b_steady_done = FutexBarrier::new(u32::from(n_shards));

    let num_keys: usize = if quick_vm { 12 } else { 24 };
    let soak_rounds: u32 = if quick_vm { 2 } else { 8 };

    let run_res = ShardedRuntime::run_with_maps::<FlagshipSmpMsg<'_>, u64, _>(
        &mut maps,
        clock,
        &scfg,
        |rt| {
            let sid = rt.shard_id();
            let ctx = rt.ctx();
            let smp = rt.smp();
            let Some(pool) = rt.io_pool() else {
                return Err(Errno::ENOMEM);
            };

            let grp_rpc = ctx
                .create_sched_group(SchedGroupConfig::new("RealtimeRpc", shares::REALTIME))
                .map_err(|_| Errno::ENOMEM)?;
            let grp_wal = ctx
                .create_sched_group(SchedGroupConfig::new("CommitLog", shares::FOREGROUND))
                .map_err(|_| Errno::ENOMEM)?;
            let grp_bg = ctx
                .create_sched_group(SchedGroupConfig::new("BgCompaction", shares::BACKGROUND))
                .map_err(|_| Errno::ENOMEM)?;

            let raw_dfd = shared_dir_fds[sid.as_usize()].swap(-1, Ordering::AcqRel);
            if raw_dfd < 0 {
                return Err(Errno::EBADF);
            }

            let shard_dir = DirCap::from_raw(RawIoHandle::OsFd(carbyne_sys::Fd::from_raw(raw_dfd)));

            let pending = SlotMap::new_in(rt.arena_mut(), 32).map_err(|_| Errno::ENOMEM)?;
            let rpc_sem =
                Semaphore::new_with_id_in(rt.arena_mut(), u64::from(ctx.alloc_sync_id()), 16, 32)
                    .map_err(|_| Errno::ENOMEM)?;
            let gate = Gate::new_with_id_in(rt.arena_mut(), u64::from(ctx.alloc_sync_id()), 8)
                .map_err(|_| Errno::ENOMEM)?;
            let wal_mu = LocalMutex::new_with_id_in(
                rt.arena_mut(),
                u64::from(ctx.alloc_sync_id()),
                None,
                16,
            )
            .map_err(|_| Errno::ENOMEM)?;
            let wal_arena_sub = rt
                .arena_mut()
                .split(64 * 1024, Align::PAGE_4K)
                .map_err(|_| Errno::ENOMEM)?;

            let wal_arena_cell: &_ = rt
                .alloc_local(RefCell::new(wal_arena_sub))
                .map_err(|_| Errno::ENOMEM)?;
            let st_cell: &_ = rt
                .alloc_local(RefCell::new(HwShardState {
                    wal_mu,
                    pending,
                    rpc_sem,
                    gate,
                    grp_wal,
                }))
                .map_err(|_| Errno::ENOMEM)?;
            let stop_flag: &_ = rt
                .alloc_local(Cell::new(false))
                .map_err(|_| Errno::ENOMEM)?;

            // Phase A: Open/recover `ShardWalEngine` on this shard's `UringReactor` BEFORE barrier!
            let _ = ctx.spawn_in_group(grp_wal, async move {
                let mut sub = {
                    let mut g = wal_arena_cell.borrow_mut();
                    let rem = g.remaining();
                    g.split(rem, Align::PAGE_4K)
                        .unwrap_or_else(|_| fail(64, b"wal_arena split failed"))
                };

                let Ok(wal) = ShardWalEngine::open_or_recover_in(
                    &mut sub,
                    ctx,
                    pool,
                    shard_dir,
                    HW_CLUSTER_ID,
                    0,
                    sid.as_u16(),
                    64,
                    Deadline::after(ctx.now(), Duration::from_millis_saturating(2_000)),
                )
                .await
                else {
                    fail(
                        65,
                        b"ShardWalEngine::open_or_recover_in failed on LinuxUring",
                    );
                };

                if let Ok(mut wg) = wal_mu.lock(ctx, None).await {
                    *wg = Some(wal);
                }
            });

            let _ = rt.run_until_done()?;

            // Spawn SMP router on every shard in `RealtimeRpc` group:
            let _ = ctx.spawn_in_group(grp_rpc, hw_smp_router(ctx, pool, smp, st_cell, stop_flag));

            // Spawn periodic background compaction/checkpoint task in low-share `BgCompaction` (`100` shares):
            let _ = ctx.spawn_in_group(grp_bg, async move {
                while !stop_flag.get() {
                    let _ = ctx.sleep(Duration::from_millis_saturating(8)).await;
                    if stop_flag.get() {
                        break;
                    }

                    let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(2_000));
                    let Ok(mut wg) = wal_mu.lock(ctx, dl).await else {
                        continue;
                    };

                    if let Some(wal) = wg.as_mut()
                        && wal.last_lsn() > 0
                        && let Some(buf) = pool.acquire_one()
                    {
                        let (_, b_out) = wal.write_checkpoint_atomic(ctx, buf, dl).await;
                        drop(b_out);
                    }
                }
            });

            if sid == ShardId::ZERO {
                let raw_lfd = shared_listener_fd.swap(-1, Ordering::AcqRel);
                if raw_lfd < 0 {
                    return Err(Errno::EBADF);
                }

                let listener_cap =
                    TcpListenerCap::from_raw(RawIoHandle::OsFd(carbyne_sys::Fd::from_raw(raw_lfd)));
                let mut sig_mask = SignalSet::shutdown_and_reload();
                let _ = sig_mask.insert(Signal::SIGUSR1);
                let (sig_cap, _prev_sigmask) = SignalCap::open_masked(sig_mask)?;

                let cli_wire_sock = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4)?;
                let cli_http_sock = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4)?;

                let _ = ctx.spawn_in_group(grp_rpc, async move {
                    loop {
                        if st_cell.borrow().gate.is_closing() {
                            break;
                        }

                        let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(15));
                        match ctx.accept(&listener_cap, dl).await {
                            Ok(conn) => {
                                let guard_opt = st_cell.borrow().gate.enter().ok();
                                if let Some(guard) = guard_opt {
                                    let _ = ctx.spawn_in_group(
                                        grp_rpc,
                                        hw_handle_conn(
                                            ctx, pool, smp, st_cell, n_shards, conn, guard,
                                        ),
                                    );
                                } else {
                                    let _ = ctx.close_raw(conn.into_raw(), None).await;
                                    break;
                                }
                            }
                            Err(Errno::ETIMEDOUT | Errno::ECANCELED | Errno::EAGAIN) => {}
                            Err(_) => break,
                        }
                    }

                    let _ = ctx.close_raw(listener_cap.into_raw(), None).await;
                });

                let sig_received: &_ = rt
                    .alloc_local(Cell::new(false))
                    .map_err(|_| Errno::ENOMEM)?;
                let _ = ctx.spawn_in_group(grp_rpc, async move {
                    let Some(sbuf) = pool.acquire_one() else {
                        fail(66, b"acquire signal IoBuf failed");
                    };

                    let (sres, sbuf_after) = sig_cap.recv_one(ctx, sbuf, None).await;
                    drop(sbuf_after);
                    let _ = ctx.close_raw(sig_cap.into_raw(), None).await;
                    let Ok(info) = sres else {
                        fail(67, b"SignalCap::recv_one failed on LinuxUring");
                    };

                    if info.signal != Signal::SIGUSR1 && info.signal != Signal::SIGTERM {
                        fail(68, b"unexpected signal delivered to SignalCap");
                    }

                    sig_received.set(true);
                    stop_flag.set(true);

                    let g0 = st_cell.borrow().gate;
                    g0.close(ctx).await;

                    for peer in 1..n_shards {
                        let _ = smp
                            .send(ctx, ShardId::new(peer), FlagshipSmpMsg::Shutdown, None)
                            .await;
                    }

                    let _ = ctx.sleep(Duration::from_millis_saturating(15)).await;

                    if let Ok(mut wg) = wal_mu.lock(ctx, None).await
                        && let Some(w) = wg.take()
                    {
                        w.close(ctx).await;
                    }

                    smp.mesh().request_shutdown();
                });

                let steady_done_ref = &b_steady_done;
                let faults_delta: &_ = rt
                    .alloc_local(Cell::new((0u64, 0u64)))
                    .map_err(|_| Errno::ENOMEM)?;

                let _ = ctx.spawn_in_group(grp_rpc, async move {
                    let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(3_000));
                    if ctx.connect(&cli_wire_sock, srv_addr, dl).await.is_err()
                        || ctx.connect(&cli_http_sock, srv_addr, dl).await.is_err()
                    {
                        fail(69, b"E2E client connect failed");
                    }

                    let mut wire_cli = FlagshipClient::new(cli_wire_sock, 1);
                    let mut http_cli = FlagshipClient::new(cli_http_sock, 2);
                    let Some(mut cbuf) = pool.acquire_one() else {
                        fail(70, b"acquire client IoBuf failed");
                    };

                    let (hz, b1) = http_cli
                        .call_http(ctx, cbuf, "GET", "/healthz", b"", dl)
                        .await;
                    cbuf = b1;
                    if hz.map(|r| r.status_code) != Ok(200) {
                        fail(71, b"HTTP GET /healthz warmup failed");
                    }

                    for warm_i in 0..(n_shards as usize) {
                        let wk = make_key(100 + warm_i);
                        let (wr, b2) = wire_cli
                            .call_wire(ctx, cbuf, RpcOp::Put, wk, b"warm", dl)
                            .await;
                        cbuf = b2;
                        if wr.map(|f| f.status) != Ok(RpcStatus::Created) {
                            fail(72, b"Wire warmup Put failed");
                        }

                        let (dr, b3) = wire_cli
                            .call_wire(ctx, cbuf, RpcOp::Delete, wk, b"", dl)
                            .await;
                        cbuf = b3;
                        if dr.map(|f| f.status) != Ok(RpcStatus::Ok) {
                            fail(73, b"Wire warmup Delete failed");
                        }
                    }

                    let before_pf = carbyne_sys::page_fault_counts()
                        .unwrap_or(carbyne_sys::PageFaults { minor: 0, major: 0 });

                    for round in 1..=soak_rounds {
                        for k_i in 0..num_keys {
                            let key = make_key(k_i);
                            let mut val_buf = [0u8; 32];
                            let vlen = make_val(k_i, round, &mut val_buf);
                            let val_slice = &val_buf[..vlen];

                            if (k_i & 1) == 0 {
                                let (pr, b_p) = wire_cli
                                    .call_wire(ctx, cbuf, RpcOp::Put, key, val_slice, dl)
                                    .await;
                                cbuf = b_p;
                                let Ok(pf) = pr else {
                                    fail(74, b"steady-state Wire Put failed");
                                };

                                if pf.status != RpcStatus::Created || pf.lsn == 0 {
                                    fail(75, b"Wire Put unexpected status");
                                }

                                let (gr, b_g) = wire_cli
                                    .call_wire(ctx, cbuf, RpcOp::Get, key, b"", dl)
                                    .await;
                                cbuf = b_g;
                                let Ok(gf) = gr else {
                                    fail(76, b"steady-state Wire Get failed");
                                };

                                if gf.status != RpcStatus::Ok || gf.value_bytes() != val_slice {
                                    fail(77, b"Wire Get linearizable value mismatch");
                                }
                            } else {
                                let mut pmem = [core::mem::MaybeUninit::uninit(); 32];
                                let mut pbb = ByteBuf::from_uninit_slice(&mut pmem);
                                let _ = write!(
                                    pbb,
                                    "/kv/{}",
                                    core::str::from_utf8(key.as_bytes()).unwrap_or("acct_000")
                                );

                                let mut parr = [0u8; 32];
                                let plen = pbb.len();
                                parr[..plen].copy_from_slice(pbb.as_bytes());
                                let path_str =
                                    core::str::from_utf8(&parr[..plen]).unwrap_or("/kv/x");

                                let (pr, b_p) = http_cli
                                    .call_http(ctx, cbuf, "PUT", path_str, val_slice, dl)
                                    .await;
                                cbuf = b_p;
                                let Ok(ph) = pr else {
                                    fail(78, b"steady-state HTTP PUT failed");
                                };

                                if ph.status_code != 201 || ph.lsn == 0 {
                                    fail(79, b"HTTP PUT expected 201 Created");
                                }

                                let (gr, b_g) = http_cli
                                    .call_http(ctx, cbuf, "GET", path_str, b"", dl)
                                    .await;
                                cbuf = b_g;
                                let Ok(gh) = gr else {
                                    fail(80, b"steady-state HTTP GET failed");
                                };

                                if gh.status_code != 200
                                    || &gh.body[..(gh.body_len as usize)] != val_slice
                                {
                                    fail(81, b"HTTP GET linearizable body mismatch");
                                }
                            }
                        }
                    }

                    let (dp, b_dp) = http_cli
                        .call_http(ctx, cbuf, "PUT", "/kv/ephemeral_k", b"bye", dl)
                        .await;
                    cbuf = b_dp;
                    if dp.map(|r| r.status_code) != Ok(201) {
                        fail(82, b"HTTP PUT ephemeral_k failed");
                    }

                    let (dd, b_dd) = http_cli
                        .call_http(ctx, cbuf, "DELETE", "/kv/ephemeral_k", b"", dl)
                        .await;
                    cbuf = b_dd;
                    if dd.map(|r| r.status_code) != Ok(200) {
                        fail(83, b"HTTP DELETE ephemeral_k failed");
                    }

                    let (dg, b_dg) = http_cli
                        .call_http(ctx, cbuf, "GET", "/kv/ephemeral_k", b"", dl)
                        .await;
                    cbuf = b_dg;
                    if dg.map(|r| r.status_code) != Ok(404) {
                        fail(84, b"HTTP GET after DELETE expected 404");
                    }

                    let after_pf = carbyne_sys::page_fault_counts().unwrap_or(before_pf);
                    faults_delta.set((
                        after_pf.minor.saturating_sub(before_pf.minor),
                        after_pf.major.saturating_sub(before_pf.major),
                    ));

                    drop(cbuf);
                    wire_cli.close(ctx).await;
                    http_cli.close(ctx).await;

                    if send_signal_to_calling_thread(Signal::SIGUSR1).is_err() {
                        fail(85, b"send_signal_to_calling_thread(SIGUSR1) failed");
                    }

                    let _ = steady_done_ref;
                });

                let _ = b_warm_ready.wait();
                let _ = rt.run_until_mesh_shutdown()?;
                let _ = b_steady_done.wait();

                if !sig_received.get() {
                    fail(86, b"SignalCap did not observe SIGUSR1 before shutdown");
                }

                let (d_min, d_maj) = faults_delta.get();
                if d_maj != 0 || (!quick_vm && d_min != 0) {
                    fail(
                        87,
                        b"minor or major page fault occurred during Flagship steady-state soak!",
                    );
                }

                if pool.available() != pool.capacity() || pool.foreign_in_flight() != 0 {
                    fail(
                        88,
                        b"Shard 0 IoPool or ForeignIoBuf leak after graceful drain!",
                    );
                }

                {
                    let st = st_cell.borrow();
                    if st.gate.holders() != 0
                        || st.rpc_sem.available() != st.rpc_sem.total_permits()
                    {
                        fail(89, b"Shard 0 Gate or Semaphore permit leak!");
                    }
                }

                Ok(u64::from(soak_rounds) * (num_keys as u64))
            } else {
                let _ = b_warm_ready.wait();
                let _ = rt.run_until_mesh_shutdown()?;
                let _ = b_steady_done.wait();

                if pool.available() != pool.capacity() || pool.foreign_in_flight() != 0 {
                    fail(
                        90,
                        b"Worker shard IoPool or ForeignIoBuf leak after graceful drain!",
                    );
                }

                {
                    let st = st_cell.borrow();
                    if st.gate.holders() != 0
                        || st.rpc_sem.available() != st.rpc_sem.total_permits()
                    {
                        fail(91, b"Worker shard Gate or Semaphore permit leak!");
                    }
                }

                Ok(1)
            }
        },
    );

    match run_res {
        Ok(_) => {}
        Err(ShardedError::Reactor {
            err: carbyne_runtime::RuntimeError::UnsupportedKernel,
            ..
        }) if allow_enosys => {
            cleanup_flagship_dir(dir_path, n_shards);
            return;
        }
        Err(_) => {
            cleanup_flagship_dir(dir_path, n_shards);
            fail(92, b"ShardedRuntime flagship run failed");
        }
    }

    // ========================================================================
    // Gate 4: Real Linux Disk Crash-Recovery & Torn-Sector Tail Truncation!
    // ========================================================================
    {
        let Ok(mut rec_map) =
            MemoryMap::with_config(2 * 1024 * 1024, MapConfig::for_page_size(page_size))
        else {
            cleanup_flagship_dir(dir_path, n_shards);
            fail(96, b"rec_map failed");
        };

        let mut rec_arena = rec_map.arena();
        let rcfg =
            UringReactorConfig::new(ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x8200_BEEF)));
        let Ok(mut reactor) = UringReactor::new_in(&mut rec_arena, clock, rcfg) else {
            cleanup_flagship_dir(dir_path, n_shards);
            fail(97, b"recovery UringReactor::new_in failed");
        };

        let Ok(pool_val) = IoPool::new_in(&mut rec_arena, IoPoolConfig::page_4k(16, 4096)) else {
            cleanup_flagship_dir(dir_path, n_shards);
            fail(98, b"recovery IoPool failed");
        };

        let Ok(pool_mut) = rec_arena.alloc_val(pool_val) else {
            cleanup_flagship_dir(dir_path, n_shards);
            fail(99, b"alloc recovery IoPool failed");
        };

        let pool: &_ = pool_mut;
        let ctx = reactor.ctx();

        // Append a deliberate 200-byte corrupted partial torn sector onto `wal_0.log` via `UringReactor`:
        {
            let Ok(inj_dir) =
                carbyne_io::open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE)
            else {
                cleanup_flagship_dir(dir_path, n_shards);
                fail(93, b"open inj_dir failed");
            };

            let _ = reactor.spawn(async move {
                let Some(mut buf) = pool.acquire_one() else {
                    fail(94, b"acquire inj buf failed");
                };

                let how = OpenHow::new(
                    OpenFlags::RDWR,
                    FileMode::PRIVATE_FILE,
                    ResolveFlags::BENEATH,
                )
                .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
                let (fo, b1) = ctx
                    .open_file_at(&inj_dir, b"wal_0.log", how, None, buf, None)
                    .await;
                buf = b1;
                let Ok(wf) = fo else {
                    fail(95, b"open wal_0.log for torn injection failed");
                };

                // Find current EOF offset:
                let mut cur_off = 0u64;
                loop {
                    buf.clear();
                    let (rr, b2) = ctx.read_at(&wf, cur_off, buf, None).await;
                    buf = b2;

                    match rr {
                        Ok(0) => break,
                        Ok(n) => cur_off += n as u64,
                        Err(_) => fail(95, b"read wal_0.log EOF failed"),
                    }
                }

                buf.clear();
                let mut torn_garbage = [0xABu8; 200];
                torn_garbage[0..8].copy_from_slice(&0x5243_4F52_4557_4131u64.to_le_bytes());
                let _ = buf.put_slice(&torn_garbage);
                let (wr, b3) = ctx.write_all_at(&wf, cur_off, buf, None).await;
                drop(b3);
                if wr.is_err() {
                    fail(95, b"write 200B torn tail failed");
                }

                let _ = ctx.fsync(&wf, false, None).await;
                let _ = ctx.close_raw(wf.into_raw(), None).await;
                let _ = ctx.close_raw(inj_dir.into_raw(), None).await;
            });

            let _ = reactor.run_until_done();
        }

        for s in 0..n_shards {
            let Ok(dcap) = carbyne_io::open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE)
            else {
                cleanup_flagship_dir(dir_path, n_shards);
                fail(100, b"open recovery shard dir failed");
            };

            let Ok(sub_wal) = rec_arena.split(64 * 1024, Align::PAGE_4K) else {
                cleanup_flagship_dir(dir_path, n_shards);
                fail(101, b"split sub_wal failed");
            };

            let Ok(sub_cell) = rec_arena.alloc_val(RefCell::new(sub_wal)) else {
                cleanup_flagship_dir(dir_path, n_shards);
                fail(102, b"alloc sub_cell failed");
            };

            let use_topo_ref = &use_topo;
            let _ = reactor.spawn(async move {
                let mut w_arena = {
                    let mut g = sub_cell.borrow_mut();
                    let rem = g.remaining();
                    g.split(rem, Align::PAGE_4K)
                        .unwrap_or_else(|_| fail(103, b"split w_arena failed"))
                };

                let Ok(wal) = ShardWalEngine::open_or_recover_in(
                    &mut w_arena,
                    ctx,
                    pool,
                    dcap,
                    HW_CLUSTER_ID,
                    0,
                    s,
                    64,
                    None,
                )
                .await
                else {
                    fail(104, b"crash recovery open_or_recover_in failed");
                };

                if s == 0 && wal.stats.truncated_tail_bytes != 200 {
                    fail(105, b"expected wal_0.log truncated_tail_bytes == 200");
                }

                for k_i in 0..num_keys {
                    let key = make_key(k_i);
                    let owner = use_topo_ref.shard_for_hash(route_key_hash(key.as_bytes()));
                    if owner.as_u16() == s {
                        let mut exp_val = [0u8; 32];
                        let vlen = make_val(k_i, soak_rounds, &mut exp_val);
                        let Some((got_v, got_lsn)) = wal.state.get(key.as_bytes()) else {
                            fail(106, b"committed key missing after disk crash recovery!");
                        };

                        if got_v != &exp_val[..vlen] || got_lsn == 0 {
                            fail(107, b"recovered key value mismatch after crash recovery!");
                        }
                    }
                }

                if wal.state.get(b"ephemeral_k").is_some() {
                    fail(108, b"deleted key resurrected after crash recovery!");
                }

                wal.close(ctx).await;
            });

            if reactor.run_until_done().is_err() {
                cleanup_flagship_dir(dir_path, n_shards);
                fail(109, b"recovery reactor.run_until_done failed");
            }
        }
    }

    cleanup_flagship_dir(dir_path, n_shards);
}

fn main(args: ProcessArgs) -> i32 {
    let mut quick_vm = false;
    let mut allow_enosys = false;
    for arg in args.args().skip(1) {
        if arg == b"--quick-vm" {
            quick_vm = true;
        } else if arg == b"--allow-enosys" {
            allow_enosys = true;
            quick_vm = true;
        }
    }

    let page_size = args.page_size();
    let map_bytes = if cfg!(miri) {
        2 * 1024 * 1024
    } else {
        4 * 1024 * 1024
    };

    let Ok(mut map) = MemoryMap::with_config(map_bytes, MapConfig::for_page_size(page_size)) else {
        fail(1, b"MemoryMap failed");
    };

    let mut arena = map.arena();

    verify_wal_state_and_codecs(&mut arena);
    verify_recovery_and_conflict_edge_cases(&mut arena);
    #[cfg(not(miri))]
    verify_flagship_sim_campaign(quick_vm);

    #[cfg(not(miri))]
    {
        let clock = OsClock::from_args(args);
        verify_multicore_hardware_flagship_and_crash_recovery(&args, clock, quick_vm, allow_enosys);
    }

    #[cfg(miri)]
    let _ = (allow_enosys, quick_vm);

    let _ = carbyne_sys::write_stdout_all(b"e2e_flagship_suite ok\n");
    0
}

carbyne_sys::entry!(main);
