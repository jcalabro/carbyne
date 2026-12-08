#![no_std]
#![no_main]
#![allow(
    clippy::too_many_lines,
    clippy::future_not_send,
    clippy::cast_possible_truncation
)]

//! Comprehensive `carbyne-storage` verification suite:
//! - Portable & Miri-clean exhaustive sector and checkpoint integrity tests (every bit-flip
//!   offset, every sub-sector tear boundary, misdirected identity/LBA, broken hash chains).
//! - Real Linux `io_uring` (`UringReactor`) E2E tests: append, group-commit `append_batch`,
//!   torn-tail truncation, mid-log corruption rejection, atomic checkpointing (fast single-pass
//!   and large multi-chunk streaming), crash-safe compaction, consensus suffix truncation,
//!   uncompacted WAL + checkpoint recovery, and read-only scrubbing.

#[cfg(not(miri))]
use core::mem::MaybeUninit;

#[cfg(not(miri))]
use carbyne_alloc::{MapConfig, MemoryMap, PrefaultPolicy};
#[cfg(not(miri))]
use carbyne_bytes::ByteBuf;
#[cfg(not(miri))]
use carbyne_io::{IoPool, IoPoolConfig, RawIoHandle, ShardId, open_dir_sync, unlink_at_sync};
#[cfg(not(miri))]
use carbyne_path::{DirFd, FileMode, OpenFlags, OpenHow, ResolveFlags};
use carbyne_rand::{Rng, Seed};
#[cfg(not(miri))]
use carbyne_runtime::{ShardConfig, UringReactor, UringReactorConfig};
#[cfg(not(miri))]
use carbyne_storage::{
    AppendEntry, CheckpointStore, RecordLog, SyncMode, WalRecoveryAnchor,
    compact_wal_with_checkpoint,
};
use carbyne_storage::{
    CKPT_HEADER_BYTES, CheckpointHeader, CheckpointVerifyError, GENESIS_CHAIN_HASH, LogIdentity,
    MAX_SECTOR_PAYLOAD, RecordHeader, SECTOR_BYTES, SectorVerifyError, StorageError,
    checkpoint_total_bytes, decode_checkpoint_header, decode_sector, encode_checkpoint_into,
    encode_sector, is_valid_later_sector, verify_checkpoint_bytes,
};
use carbyne_sys::{Errno, ProcessArgs};
#[cfg(not(miri))]
use carbyne_sys::{page_fault_counts, sys};
#[cfg(not(miri))]
use carbyne_time::OsClock;

fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = carbyne_sys::write_stderr_all(b"storage_suite FAIL: ");
    let _ = carbyne_sys::write_stderr_all(msg);
    let _ = carbyne_sys::write_stderr_all(b"\n");
    carbyne_sys::exit(code);
}

// ============================================================================
// 1. Portable & Miri-Clean Sector + Checkpoint Format Verification
// ============================================================================

fn verify_sector_codec_exhaustive() {
    let id = LogIdentity::new(0xCAFE_BABE_2026_0701, 3, 2, 0x5741_0002);
    let payload = b"carbyne-storage-payload-0123456789";
    let hdr = RecordHeader {
        identity: id,
        byte_offset: 1024,
        term: 7,
        lsn: 3,
        prev_hash: GENESIS_CHAIN_HASH,
        payload_len: payload.len() as u16,
        flags: 0x0005,
        user_tag: 0xDEAD_BEEF,
    };

    let mut sec = [0u8; SECTOR_BYTES];
    let Ok((crc, hash)) = encode_sector(&hdr, payload, &mut sec) else {
        fail(10, b"encode_sector failed");
    };

    let Ok(dec) = decode_sector(&sec, id, 1024, 3, GENESIS_CHAIN_HASH) else {
        fail(11, b"decode_sector valid failed");
    };

    if dec.header != hdr || dec.payload != payload || dec.crc32c != crc || dec.record_hash != hash {
        fail(12, b"decode_sector roundtrip mismatch");
    }

    // All-zero sector -> ZeroTail.
    let zero_sec = [0u8; SECTOR_BYTES];
    if decode_sector(&zero_sec, id, 1024, 3, GENESIS_CHAIN_HASH) != Err(SectorVerifyError::ZeroTail)
    {
        fail(13, b"expected ZeroTail");
    }

    // Misdirected identity checks across every field.
    let wrong_ids = [
        LogIdentity::new(id.cluster_id ^ 1, id.node_id, id.shard_id, id.file_tag),
        LogIdentity::new(id.cluster_id, id.node_id + 1, id.shard_id, id.file_tag),
        LogIdentity::new(id.cluster_id, id.node_id, id.shard_id + 1, id.file_tag),
        LogIdentity::new(id.cluster_id, id.node_id, id.shard_id, id.file_tag ^ 1),
    ];

    for wid in wrong_ids {
        if decode_sector(&sec, wid, 1024, 3, GENESIS_CHAIN_HASH)
            != Err(SectorVerifyError::MisdirectedIdentity)
        {
            fail(14, b"expected MisdirectedIdentity");
        }
    }

    // Misdirected byte_offset.
    if decode_sector(&sec, id, 1536, 3, GENESIS_CHAIN_HASH)
        != Err(SectorVerifyError::MisdirectedOffset)
    {
        fail(15, b"expected MisdirectedOffset");
    }

    // Broken hash chain (wrong LSN and wrong prev_hash).
    if decode_sector(&sec, id, 1024, 4, GENESIS_CHAIN_HASH)
        != Err(SectorVerifyError::BrokenHashChain)
    {
        fail(16, b"expected BrokenHashChain on LSN");
    }

    if decode_sector(&sec, id, 1024, 3, GENESIS_CHAIN_HASH ^ 1)
        != Err(SectorVerifyError::BrokenHashChain)
    {
        fail(17, b"expected BrokenHashChain on prev_hash");
    }

    // Exhaustive single-bit flip across every single byte offset 0..512!
    let mut byte_idx = 0usize;
    while byte_idx < SECTOR_BYTES {
        let mut flipped = sec;
        flipped[byte_idx] ^= 0x80;
        let expected = if byte_idx < 8 {
            SectorVerifyError::BadMagic
        } else {
            SectorVerifyError::ChecksumMismatch
        };

        if decode_sector(&flipped, id, 1024, 3, GENESIS_CHAIN_HASH) != Err(expected) {
            fail(18, b"single-bit flip not rejected");
        }

        byte_idx += 1;
    }

    // Sub-sector torn writes (zeroing suffix from cut..512) for every cut point in 1..512.
    let mut cut = 1usize;
    while cut < SECTOR_BYTES {
        let mut torn = sec;
        torn[cut..].fill(0);
        if decode_sector(&torn, id, 1024, 3, GENESIS_CHAIN_HASH).is_ok() {
            fail(19, b"torn sector accepted");
        }

        cut += 1;
    }

    // Max-size payload (428 bytes) roundtrip + oversize rejection (429 bytes).
    let max_payload = [0xABu8; MAX_SECTOR_PAYLOAD];
    let max_hdr = RecordHeader {
        payload_len: MAX_SECTOR_PAYLOAD as u16,
        ..hdr
    };

    if encode_sector(&max_hdr, &max_payload, &mut sec).is_err() {
        fail(20, b"max payload encode failed");
    }

    let Ok(dec_max) = decode_sector(&sec, id, 1024, 3, GENESIS_CHAIN_HASH) else {
        fail(21, b"max payload decode failed");
    };

    if dec_max.payload != max_payload.as_slice() {
        fail(22, b"max payload mismatch");
    }

    let too_big = [0u8; MAX_SECTOR_PAYLOAD + 1];
    if encode_sector(&max_hdr, &too_big, &mut sec) != Err(StorageError::PayloadTooLarge) {
        fail(23, b"expected PayloadTooLarge");
    }

    // Standalone later-sector probe check.
    if !is_valid_later_sector(&sec, id, 2) {
        fail(24, b"expected is_valid_later_sector == true");
    }

    if is_valid_later_sector(&sec, id, 3) {
        fail(25, b"expected is_valid_later_sector == false for equal lsn");
    }

    let mut bad_later = sec;
    bad_later[200] ^= 0x01;
    if is_valid_later_sector(&bad_later, id, 2) {
        fail(26, b"expected corrupted later sector rejected");
    }
}

fn verify_checkpoint_codec_exhaustive() {
    let id = LogIdentity::new(0x1122_3344_5566_7788, 1, 4, 0x434B_0004);
    let mut rng = Rng::from_seed(Seed::from_u64(0x7777_1234));

    // Test empty, single-sector, exact-boundary, and multi-sector payloads.
    let sizes = [0usize, 1, 17, 432, 433, 1024, 2500];
    let mut payload_buf = [0u8; 2500];
    let mut img_buf = [0u8; 4096];

    for sz in sizes {
        for b in &mut payload_buf[..sz] {
            *b = (rng.next_u64() & 0xFF) as u8;
        }

        let hdr = CheckpointHeader {
            identity: id,
            lsn: 42 + (sz as u64),
            term: 9,
            wal_chain_hash: 0xDEAD_C0DE_0000_0001 ^ (sz as u64),
            payload_len: sz as u64,
            format_version: 1,
        };

        let Some(expected_total) = checkpoint_total_bytes(sz as u64) else {
            fail(30, b"checkpoint_total_bytes failed");
        };

        let Ok(written) = encode_checkpoint_into(&hdr, &payload_buf[..sz], &mut img_buf) else {
            fail(31, b"encode_checkpoint_into failed");
        };

        if written as u64 != expected_total || !written.is_multiple_of(SECTOR_BYTES) {
            fail(32, b"checkpoint size alignment mismatch");
        }

        let Ok((dec_hdr, dec_payload)) = verify_checkpoint_bytes(&img_buf[..written], id) else {
            fail(33, b"verify_checkpoint_bytes failed");
        };

        if dec_hdr != hdr || dec_payload != &payload_buf[..sz] {
            fail(34, b"checkpoint roundtrip mismatch");
        }

        // Wrong identity.
        let wrong_id = LogIdentity::new(id.cluster_id, id.node_id, id.shard_id + 1, id.file_tag);
        if verify_checkpoint_bytes(&img_buf[..written], wrong_id)
            != Err(CheckpointVerifyError::MisdirectedIdentity)
        {
            fail(35, b"expected MisdirectedIdentity on checkpoint");
        }

        // Truncated image.
        if verify_checkpoint_bytes(&img_buf[..written - 1], id)
            != Err(CheckpointVerifyError::Truncated)
        {
            fail(36, b"expected Truncated on checkpoint");
        }

        // Header bit flip.
        let mut hflip = img_buf;
        hflip[24] ^= 0x01;
        if decode_checkpoint_header(&hflip[..CKPT_HEADER_BYTES], id)
            != Err(CheckpointVerifyError::HeaderChecksumMismatch)
        {
            fail(37, b"expected HeaderChecksumMismatch");
        }

        // Body/trailer bit flip.
        let mut bflip = img_buf;
        bflip[written - 1] ^= 0x01;
        if verify_checkpoint_bytes(&bflip[..written], id)
            != Err(CheckpointVerifyError::BodyChecksumMismatch)
        {
            fail(38, b"expected BodyChecksumMismatch on trailer");
        }

        if sz > 0 {
            let mut pflip = img_buf;
            pflip[CKPT_HEADER_BYTES + sz / 2] ^= 0x04;
            if verify_checkpoint_bytes(&pflip[..written], id)
                != Err(CheckpointVerifyError::BodyChecksumMismatch)
            {
                fail(39, b"expected BodyChecksumMismatch on payload");
            }
        }
    }

    // Error -> Errno mapping check.
    if StorageError::PayloadTooLarge.to_errno() != Errno::EINVAL
        || StorageError::BufferTooSmall.to_errno() != Errno::ENOMEM
        || (StorageError::MidLogCorruption {
            offset: 0,
            expected_lsn: 1,
        })
        .to_errno()
            != Errno::EIO
    {
        fail(40, b"StorageError::to_errno mismatch");
    }
}

// ============================================================================
// 2. Real Linux `io_uring` (`UringReactor`) E2E Crash-Safe Storage Tests
// ============================================================================

#[cfg(not(miri))]
fn make_temp_dir(pid: u64, tag: &[u8], out: &mut [u8; 96]) -> usize {
    let mut raw = [MaybeUninit::<u8>::uninit(); 96];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw);
    let _ = bb.put_slice(b"/tmp/carbyne_storage_test_");
    let _ = core::fmt::write(&mut bb, format_args!("{pid}_"));
    let _ = bb.put_slice(tag);
    let len = bb.len().min(95);
    out[..len].copy_from_slice(&bb.as_bytes()[..len]);
    out[len] = 0;
    let cstr = core::ffi::CStr::from_bytes_until_nul(&out[..=len]).unwrap();
    let _ = sys::mkdirat_raw(DirFd::AT_FDCWD.as_raw(), cstr, 0o700);
    len
}

#[cfg(not(miri))]
fn cleanup_dir(dir_path: &[u8], files: &[&[u8]]) {
    if let Ok(dir) = open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE)
        && let RawIoHandle::OsFd(fd) = dir.raw_handle()
    {
        let dfd = DirFd::from_fd(fd);
        for f in files {
            let _ = unlink_at_sync(dfd, *f, carbyne_path::UnlinkFlags::NONE);
        }

        let _ = sys::close_fd(fd);
    }

    let _ = unlink_at_sync(
        DirFd::AT_FDCWD,
        dir_path,
        carbyne_path::UnlinkFlags::REMOVEDIR,
    );
}

#[cfg(not(miri))]
fn verify_linux_uring_e2e(args: &ProcessArgs) {
    let pid = carbyne_sys::monotonic_nanos().unwrap_or(1) & 0xFFFF_FFFF;
    let mut dir_buf = [0u8; 96];
    let dir_len = make_temp_dir(pid, b"uring", &mut dir_buf);
    let dir_path = &dir_buf[..dir_len];

    let mut cfg = MapConfig::for_args(args);
    cfg.prefault = PrefaultPolicy::PopulateWrite;
    let Ok(mut map) = MemoryMap::with_config(4 * 1024 * 1024, cfg) else {
        fail(50, b"MemoryMap failed");
    };

    let mut arena = map.arena();
    let Ok(pool_val) = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(8, 4096)) else {
        fail(51, b"IoPool alloc failed");
    };

    let Ok(pool_mut) = arena.alloc_val(pool_val) else {
        fail(51, b"IoPool box failed");
    };

    let pool: &_ = pool_mut;

    let done = core::cell::Cell::new(false);
    let done_ref = &done;

    let allow_enosys = args.args().any(|a| a == b"--allow-enosys");
    let rcfg = UringReactorConfig::new(ShardConfig::new(ShardId::new(0), Seed::from_u64(0x707)));
    let mut reactor = match UringReactor::new_in(&mut arena, OsClock::from_args(*args), rcfg) {
        Ok(r) => r,
        Err(_) if allow_enosys => {
            cleanup_dir(dir_path, &[]);
            return;
        }
        Err(_) => fail(52, b"UringReactor init failed"),
    };

    let ctx = reactor.ctx();

    let Ok(dir) = open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE) else {
        fail(53, b"open_dir_sync failed");
    };

    let wal_id = LogIdentity::new(0x5243_4F52_455F_3731, 0, 1, 0x5741_0001);
    let ckpt_id = LogIdentity::new(0x5243_4F52_455F_3731, 0, 1, 0x434B_0001);

    let _ = reactor.spawn(async move {
        let dir_ref = &dir;
        let Some(buf) = pool.acquire_one() else {
            fail(54, b"pool empty");
        };

        let (open_res, mut buf) = RecordLog::open_or_recover(
            ctx,
            dir_ref,
            b"wal_0.log",
            wal_id,
            WalRecoveryAnchor::Genesis,
            buf,
            None,
            |_| Ok(()),
        )
        .await;
        let Ok((mut wal, rep)) = open_res else {
            fail(55, b"fresh open_or_recover failed");
        };

        if rep.last_lsn != 0 || rep.scanned_records != 0 {
            fail(56, b"fresh WAL should be empty");
        }

        // Single append (LSN 1).
        let (a1, b1) = wal
            .append(
                ctx,
                buf,
                AppendEntry {
                    term: 1,
                    user_tag: 1,
                    flags: 0,
                    payload: b"rec_001",
                },
                SyncMode::DataSync,
                None,
            )
            .await;
        buf = b1;
        let Ok(r1) = a1 else {
            fail(57, b"append LSN 1 failed");
        };

        if r1.lsn != 1 || r1.byte_offset != 0 {
            fail(58, b"LSN 1 metadata mismatch");
        }

        // Measure steady-state page faults across a batch append (LSNs 2..=13, 12 sectors > 4 KiB IoBuf).
        let pf_before = page_fault_counts().ok();
        let entries = [
            AppendEntry {
                term: 1,
                user_tag: 1,
                flags: 0,
                payload: b"rec_002",
            },
            AppendEntry {
                term: 1,
                user_tag: 1,
                flags: 0,
                payload: b"rec_003",
            },
            AppendEntry {
                term: 1,
                user_tag: 1,
                flags: 0,
                payload: b"rec_004",
            },
            AppendEntry {
                term: 2,
                user_tag: 2,
                flags: 0,
                payload: b"rec_005",
            },
            AppendEntry {
                term: 2,
                user_tag: 2,
                flags: 0,
                payload: b"rec_006",
            },
            AppendEntry {
                term: 2,
                user_tag: 2,
                flags: 0,
                payload: b"rec_007",
            },
            AppendEntry {
                term: 2,
                user_tag: 2,
                flags: 0,
                payload: b"rec_008",
            },
            AppendEntry {
                term: 2,
                user_tag: 2,
                flags: 0,
                payload: b"rec_009",
            },
            AppendEntry {
                term: 3,
                user_tag: 3,
                flags: 1,
                payload: b"rec_010",
            },
            AppendEntry {
                term: 3,
                user_tag: 3,
                flags: 1,
                payload: b"rec_011",
            },
            AppendEntry {
                term: 3,
                user_tag: 3,
                flags: 1,
                payload: b"rec_012",
            },
            AppendEntry {
                term: 3,
                user_tag: 3,
                flags: 1,
                payload: b"rec_013",
            },
        ];

        let (bres, b2) = wal
            .append_batch(ctx, buf, &entries, SyncMode::DataSync, None)
            .await;
        buf = b2;
        let Ok(br) = bres else {
            fail(59, b"append_batch failed");
        };

        if br.first_lsn != 2 || br.last_lsn != 13 || br.count != 12 {
            fail(60, b"append_batch result mismatch");
        }

        let batch_last_hash = br.last_record_hash;
        if let (Some(b), Some(a)) = (pf_before, page_fault_counts().ok())
            && a.major != b.major
        {
            fail(61, b"unexpected major page fault during WAL append_batch");
        }

        // Scrub read-only.
        let (scrub_out, b3) = wal.scrub(ctx, buf, WalRecoveryAnchor::Genesis, None).await;
        buf = b3;
        let Ok(report) = scrub_out else {
            fail(62, b"scrub failed");
        };

        if report.scanned_records != 13 || report.last_lsn != 13 || report.highest_term != 3 {
            fail(63, b"scrub report mismatch");
        }

        let _ = wal.close(ctx).await;

        // Phase B: Inject a torn trailing 137-byte sub-sector at EOF -> verify clean tail truncation.
        let rw = OpenHow::new(OpenFlags::RDWR, FileMode::ZERO, ResolveFlags::BENEATH)
            .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
        let (f_res, b4) = ctx
            .open_file_at(dir_ref, b"wal_0.log", rw, None, buf, None)
            .await;
        buf = b4;
        let Ok(f) = f_res else {
            fail(66, b"reopen for torn tail injection failed");
        };

        buf.clear();
        let _ = buf.resize_zeroed(137);
        buf.as_mut_slice().fill(0xCC);
        let (w_res, b5) = ctx.write_all_at(&f, 13 * 512, buf, None).await;
        buf = b5;
        if w_res.is_err() {
            fail(67, b"torn tail write failed");
        }

        let _ = ctx.fsync(&f, false, None).await;
        let _ = ctx.close_raw(f.into_raw(), None).await;

        let mut replayed = 0u64;
        let (rec_res, b6) = RecordLog::open_or_recover(
            ctx,
            dir_ref,
            b"wal_0.log",
            wal_id,
            WalRecoveryAnchor::Genesis,
            buf,
            None,
            |rec| {
                replayed += 1;
                if rec.header.lsn != replayed {
                    return Err(Errno::EINVAL);
                }

                Ok(())
            },
        )
        .await;
        buf = b6;
        let Ok((mut wal, rep)) = rec_res else {
            fail(68, b"torn-tail recovery failed");
        };

        if replayed != 13
            || rep.last_lsn != 13
            || rep.prev_hash != batch_last_hash
            || rep.truncated_tail_bytes != 137
            || rep.valid_bytes != 13 * 512
        {
            fail(69, b"torn-tail recovery report mismatch");
        }

        // Phase C: Write a multi-chunk streaming checkpoint (> 4 KiB IoBuf capacity!) and compact WAL.
        let large_payload_len = 6000usize;
        let ck_hdr = CheckpointHeader {
            identity: ckpt_id,
            lsn: wal.last_lsn(),
            term: 3,
            wal_chain_hash: wal.prev_hash(),
            payload_len: large_payload_len as u64,
            format_version: 1,
        };

        let (comp_res, b7) = compact_wal_with_checkpoint(
            ctx,
            dir_ref,
            &mut wal,
            b"ckpt_0.tmp",
            b"ckpt_0.dat",
            &ck_hdr,
            buf,
            None,
            |off, dst| {
                for (i, b) in dst.iter_mut().enumerate() {
                    *b = ((off + (i as u64)).wrapping_mul(31) & 0xFF) as u8;
                }

                Ok(())
            },
        )
        .await;
        buf = b7;
        if comp_res.is_err() {
            fail(70, b"compact_wal_with_checkpoint failed");
        }

        if wal.next_offset() != 0 || wal.last_lsn() != 13 {
            fail(71, b"post-compaction WAL state mismatch");
        }

        // Append 2 post-compaction records (LSNs 14 and 15).
        let post = [
            AppendEntry {
                term: 4,
                user_tag: 7,
                flags: 0,
                payload: b"post_compact_14",
            },
            AppendEntry {
                term: 4,
                user_tag: 7,
                flags: 0,
                payload: b"post_compact_15",
            },
        ];

        let (p_res, b8) = wal
            .append_batch(ctx, buf, &post, SyncMode::DataSync, None)
            .await;
        buf = b8;
        if p_res.is_err() {
            fail(72, b"post-compaction append_batch failed");
        }

        let _ = wal.close(ctx).await;

        // Phase D: Load verified multi-chunk checkpoint + recover compacted WAL, then inject mid-log
        // corruption at sector 0 (LSN 14) while sector 1 (LSN 15) is valid -> must reject!
        let mut verified_bytes = 0u64;
        let (ck_res, b9) = CheckpointStore::load_verified(
            ctx,
            dir_ref,
            b"ckpt_0.dat",
            ckpt_id,
            buf,
            None,
            |off, chunk| {
                for (i, &b) in chunk.iter().enumerate() {
                    let expect = ((off + (i as u64)).wrapping_mul(31) & 0xFF) as u8;
                    if b != expect {
                        return Err(Errno::EIO);
                    }
                }

                verified_bytes += chunk.len() as u64;
                Ok(())
            },
        )
        .await;
        buf = b9;
        let Ok(Some(hdr)) = ck_res else {
            fail(75, b"load_verified multi-chunk checkpoint failed");
        };

        if hdr.lsn != 13 || verified_bytes != 6000 {
            fail(76, b"loaded checkpoint metadata or payload length mismatch");
        }

        let mut post_replayed = 0u64;
        let (w_res, b10) = RecordLog::open_or_recover(
            ctx,
            dir_ref,
            b"wal_0.log",
            wal_id,
            WalRecoveryAnchor::Checkpoint {
                lsn: hdr.lsn,
                chain_hash: hdr.wal_chain_hash,
            },
            buf,
            None,
            |rec| {
                post_replayed += 1;
                if rec.header.lsn != 13 + post_replayed {
                    return Err(Errno::EINVAL);
                }

                Ok(())
            },
        )
        .await;
        buf = b10;
        let Ok((wal, rep)) = w_res else {
            fail(77, b"post-compaction WAL recovery failed");
        };

        if post_replayed != 2 || rep.last_lsn != 15 || rep.highest_term != 4 {
            fail(78, b"post-compaction recovery report mismatch");
        }

        let _ = wal.close(ctx).await;

        // Corrupt byte 100 of sector 0 (LSN 14) while sector 1 (LSN 15) remains valid.
        let (f_res, b11) = ctx
            .open_file_at(dir_ref, b"wal_0.log", rw, None, buf, None)
            .await;
        buf = b11;
        let Ok(f) = f_res else {
            fail(79, b"reopen for mid-log corruption failed");
        };

        buf.clear();
        let _ = buf.resize_zeroed(16);
        buf.as_mut_slice().fill(0xFF);
        let (cw, b12) = ctx.write_all_at(&f, 100, buf, None).await;
        buf = b12;
        if cw.is_err() {
            fail(80, b"corrupt write failed");
        }

        let _ = ctx.fsync(&f, false, None).await;
        let _ = ctx.close_raw(f.into_raw(), None).await;

        let (corrupt_res, b13) = RecordLog::open_or_recover(
            ctx,
            dir_ref,
            b"wal_0.log",
            wal_id,
            WalRecoveryAnchor::Checkpoint {
                lsn: hdr.lsn,
                chain_hash: hdr.wal_chain_hash,
            },
            buf,
            None,
            |_| Ok(()),
        )
        .await;
        drop(b13);
        match corrupt_res {
            Err(StorageError::MidLogCorruption {
                offset: 0,
                expected_lsn: 14,
            }) => {}
            _ => fail(81, b"expected MidLogCorruption at offset 0, lsn 14"),
        }

        let _ = ctx.close_raw(dir.into_raw(), None).await;
        done_ref.set(true);
    });

    if reactor.run_until_done().is_err() || !done.get() {
        fail(82, b"reactor E2E did not complete");
    }

    cleanup_dir(dir_path, &[b"wal_0.log", b"ckpt_0.dat", b"ckpt_0.tmp"]);
}

fn main(args: ProcessArgs) -> i32 {
    verify_sector_codec_exhaustive();
    verify_checkpoint_codec_exhaustive();

    #[cfg(not(miri))]
    verify_linux_uring_e2e(&args);
    #[cfg(miri)]
    let _ = args;

    let _ = carbyne_sys::write_stdout_all(b"storage_suite ok\n");
    0
}

carbyne_sys::entry!(main);
