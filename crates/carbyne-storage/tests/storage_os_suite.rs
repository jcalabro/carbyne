#![no_std]
#![no_main]
#![allow(
    clippy::too_many_lines,
    clippy::future_not_send,
    clippy::cast_possible_truncation
)]

//! Live OS-reactor `carbyne-storage` E2E verification suite (`storage_os_suite`).

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
carbyne_sys::entry!(main);

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"storage_os_suite skipped\n");
    0
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod os_reactor_tests {
    #[cfg(not(miri))]
    use core::mem::MaybeUninit;

    #[cfg(not(miri))]
    use carbyne_alloc::{MapConfig, MemoryMap, PrefaultPolicy};
    #[cfg(not(miri))]
    use carbyne_bytes::ByteBuf;
    #[cfg(not(miri))]
    use carbyne_io::{
        IoPool, IoPoolConfig, RawIoHandle, ShardId, mkdir_at_sync, open_dir_sync, unlink_at_sync,
    };
    #[cfg(not(miri))]
    use carbyne_path::{DirFd, FileMode, LeafName, OpenFlags, OpenHow, ResolveFlags};
    #[cfg(not(miri))]
    use carbyne_rand::Seed;
    #[cfg(not(miri))]
    use carbyne_runtime::{OsReactor, OsReactorConfig, ShardConfig, TimerPrecision};
    #[cfg(not(miri))]
    use carbyne_storage::{
        AppendEntry, CheckpointHeader, CheckpointStore, LogIdentity, RecordLog, StorageError,
        SyncMode, WalRecoveryAnchor, compact_wal_with_checkpoint,
    };
    use carbyne_sys::ProcessArgs;
    #[cfg(not(miri))]
    use carbyne_sys::{OsError, page_fault_counts};
    #[cfg(not(miri))]
    use carbyne_time::OsClock;

    #[cfg(not(miri))]
    fn fail(code: i32, msg: &[u8]) -> ! {
        let _ = carbyne_sys::write_stderr_all(b"storage_os_suite FAIL: ");
        let _ = carbyne_sys::write_stderr_all(msg);
        let _ = carbyne_sys::write_stderr_all(b"\n");
        carbyne_prop::fail_exit("storage_os_suite", code);
    }

    #[cfg(not(miri))]
    fn make_temp_dir(pid: u64, tag: &[u8], out: &mut [u8; 96]) -> usize {
        let mut raw = [MaybeUninit::<u8>::uninit(); 96];
        let mut bb = ByteBuf::from_uninit_slice(&mut raw);
        let _ = bb.put_slice(b"carbyne_storage_test_");
        let _ = core::fmt::write(&mut bb, format_args!("{pid}_"));
        let _ = bb.put_slice(tag);
        let len = bb.len().min(95);
        out[..len].copy_from_slice(&bb.as_bytes()[..len]);
        out[len] = 0;
        if let Ok(cstr) = core::ffi::CStr::from_bytes_until_nul(&out[..=len])
            && let Some(leaf) = LeafName::from_cstr(cstr)
            && let Ok(tmp) = open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.raw_handle()
        {
            let _ = mkdir_at_sync(DirFd::from_fd(tfd), leaf, FileMode::PRIVATE_DIR);
            let _ = carbyne_sys::os::fs::close(tfd);
        }
        len
    }

    #[cfg(not(miri))]
    fn cleanup_dir(dir_leaf_bytes: &[u8], files: &[&core::ffi::CStr]) {
        if let Ok(tmp) = open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE)
            && let RawIoHandle::OsFd(tfd) = tmp.raw_handle()
        {
            let tmp_dfd = DirFd::from_fd(tfd);
            if let Ok(dir) = open_dir_sync(tmp_dfd, dir_leaf_bytes, ResolveFlags::BENEATH)
                && let RawIoHandle::OsFd(fd) = dir.raw_handle()
            {
                let dfd = DirFd::from_fd(fd);
                for f in files {
                    if let Some(leaf) = LeafName::from_cstr(f) {
                        let _ = unlink_at_sync(dfd, leaf, carbyne_path::UnlinkFlags::NONE);
                    }
                }

                let _ = carbyne_sys::os::fs::close(fd);
            }

            let mut cbuf = [0u8; 96];
            let n = dir_leaf_bytes.len().min(95);
            cbuf[..n].copy_from_slice(&dir_leaf_bytes[..n]);
            if let Ok(cstr) = core::ffi::CStr::from_bytes_until_nul(&cbuf[..=n])
                && let Some(leaf) = LeafName::from_cstr(cstr)
            {
                let _ = unlink_at_sync(tmp_dfd, leaf, carbyne_path::UnlinkFlags::REMOVEDIR);
            }

            let _ = carbyne_sys::os::fs::close(tfd);
        }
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
        let rcfg = OsReactorConfig::new(
            ShardConfig::new(ShardId::new(0), Seed::from_u64(0x707)),
            TimerPrecision::Precise,
        );
        let mut reactor = match OsReactor::new_in(&mut arena, OsClock::from_args(*args), rcfg) {
            Ok(r) => r,
            Err(_) if allow_enosys => {
                cleanup_dir(dir_path, &[]);
                return;
            }
            Err(_) => fail(52, b"OsReactor init failed"),
        };

        let ctx = reactor.ctx();

        let Ok(tmp_dir) = open_dir_sync(DirFd::CWD, b"/tmp", ResolveFlags::NONE) else {
            fail(53, b"open_dir_sync(/tmp) failed");
        };
        let RawIoHandle::OsFd(tmp_fd) = tmp_dir.raw_handle() else {
            fail(53, b"tmp_dir not OsFd");
        };
        let Ok(dir) = open_dir_sync(DirFd::from_fd(tmp_fd), dir_path, ResolveFlags::BENEATH) else {
            let _ = carbyne_sys::os::fs::close(tmp_fd);
            fail(53, b"open_dir_sync failed");
        };
        let _ = carbyne_sys::os::fs::close(tmp_fd);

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
                        return Err(OsError::invalid_input());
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
                            return Err(OsError::io());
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
                        return Err(OsError::invalid_input());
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

        cleanup_dir(dir_path, &[c"wal_0.log", c"ckpt_0.dat", c"ckpt_0.tmp"]);
    }

    fn main(args: ProcessArgs) -> i32 {
        #[cfg(not(miri))]
        verify_linux_uring_e2e(&args);
        #[cfg(miri)]
        let _ = args;

        let _ = carbyne_sys::write_stdout_all(b"storage_os_suite ok\n");
        0
    }

    carbyne_sys::entry!(main);
}
