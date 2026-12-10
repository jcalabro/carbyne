#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send, clippy::similar_names)]

//! Milestone 8.2 End-to-End User Acceptance, Multi-Core Hardware Flagship Service,
//! Signal-Driven Graceful Drain, Disk Crash-Recovery & Zero-Page-Fault Conservation Suite.

use core::cell::{Cell, RefCell};
use core::fmt::Write as _;

use carbyne_alloc::{Align, Arena, MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_io::{ArenaIoExt, IoPoolConfig};
#[cfg(not(miri))]
use carbyne_rand::Rng;
use carbyne_rand::Seed;
#[cfg(not(miri))]
use carbyne_sim::flagship::run_flagship_seed;
use carbyne_sim::flagship::{
    DecodePoll, GENESIS_CHAIN_SEED, KvKey, KvStateMachine, RpcFrame, RpcOp, RpcStatus, StreamAccum,
    WAL_SECTOR_BYTES, WalOpKind, WalRecord, WalVerifyError, try_decode_http_response,
    try_decode_request_stream,
};
#[cfg(not(miri))]
use carbyne_sim::{SwarmCampaignConfig, SwarmProfile, SwarmRunner};
use carbyne_sys::{ErrorKind, ProcessArgs};

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"e2e_flagship_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_prop::fail_exit("e2e_flagship_suite", code);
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

    // Non-consecutive LSN gap (`lsn = 5` when `applied_lsn = 3`) must return `ErrorKind::InvalidInput`.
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

    if !sm_a
        .apply(&r_gap)
        .is_err_and(|e| e.kind() == ErrorKind::InvalidInput)
    {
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
        // `open_or_recover_in` must return `ErrorKind::Io` instead of silently truncating `LSN 10`:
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

            if !ShardWalEngine::open_or_recover_in(
                &mut sub, ctx, pool, d4, cluster_id, 0, 0, 32, None,
            )
            .await
            .is_err_and(|e| e.kind() == ErrorKind::Io)
            {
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

fn main(args: ProcessArgs) -> i32 {
    let mut quick_vm = false;
    for arg in args.args().skip(1) {
        if arg == b"--quick-vm" || arg == b"--allow-enosys" {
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
    #[cfg(miri)]
    let _ = quick_vm;

    let _ = carbyne_sys::write_stdout_all(b"e2e_flagship_suite ok\n");
    0
}

carbyne_sys::entry!(main);
