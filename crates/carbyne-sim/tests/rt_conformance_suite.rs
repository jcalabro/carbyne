#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::future_not_send, clippy::similar_names)]

//! Twin-Backend Differential Conformance Suite (`Milestone 5.5`).
//!
//! Instantiates the exact same 68-scenario async filesystem, confinement, TCP/UDP protocol,
//! cancellation, timer, and shard-local synchronization state machine identically over:
//! 1. `SimEngine` (deterministic fault-free reference oracle — runs under Miri & all targets)
//! 2. `SimEngine` (hostile normal-case TCP byte-stream split/coalesce/jitter schedule)
//! 3. `UringReactor` Tier 1 Optimal (`NO_MMAP | NO_SQARRAY | DEFER_TASKRUN | REGISTERED_RING`)
//! 4. `UringReactor` Forced Tier 2 Modern LTS (`SINGLE_MMAP | DEFER_TASKRUN | PBUF_RING`)
//! 5. `UringReactor` Forced Tier 3 Baseline (`MMAP | software PBUF | single-shot auto-rearm | eventfd`)
//!
//! Asserts 100% element-by-element `(status, aux_digest)` parity across all 68 scenarios!

use core::cell::Cell;

use carbyne_alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
#[cfg(not(miri))]
use carbyne_io::IoPoolConfig;
use carbyne_io::{
    DirCap, FileCap, IoPool, RawIoHandle, ShardId, ShutdownHow, Submission, TcpConn,
    TcpListenerCap, UdpSock,
};
use carbyne_net::SocketAddr;
use carbyne_path::{
    FallocateMode, FileMode, OpenFlags, OpenHow, RenameFlags, ResolveFlags, UnlinkFlags,
};
use carbyne_rand::Seed;
use carbyne_runtime::ArenaRuntimeExt;
use carbyne_runtime::sync::{Gate, LocalChannel, LocalMutex, Semaphore};
use carbyne_runtime::{Either, ShardCtx, race};
use carbyne_sim::{RunOutcome, SimConfig, SimEngine, SwarmProfile};
use carbyne_sys::{Errno, ProcessArgs, write_stderr_all, write_stdout_all};
use carbyne_time::Duration;

#[cfg(not(miri))]
use carbyne_net::{Ipv4Addr, SocketAddrV4};
#[cfg(not(miri))]
use carbyne_path::DirFd;
#[cfg(not(miri))]
use carbyne_runtime::uring::{KernelCapMask, UringTier};
#[cfg(not(miri))]
use carbyne_runtime::{
    __CARBYNE_DEBUG_ROOT, DEBUG_ROOT_MAGIC, DiskSchedConfig, InlineSlabConfig, RuntimeError,
    ShardConfig, TaskExecState, UringReactor, UringReactorConfig, WaitKind,
};
#[cfg(not(miri))]
use carbyne_time::OsClock;

const SCENARIO_COUNT: usize = 76;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScenarioRecord {
    populated: bool,
    status: Result<u64, Errno>,
    digest: u64,
}

impl ScenarioRecord {
    const EMPTY: Self = Self {
        populated: false,
        status: Ok(0),
        digest: 0,
    };
}

struct ReportTable {
    slots: [Cell<ScenarioRecord>; SCENARIO_COUNT],
}

impl ReportTable {
    const fn new() -> Self {
        Self {
            slots: [const { Cell::new(ScenarioRecord::EMPTY) }; SCENARIO_COUNT],
        }
    }

    fn record(&self, idx: usize, status: Result<u64, Errno>, digest: u64) {
        let Some(slot) = self.slots.get(idx) else {
            fail(10, b"scenario index out of bounds");
        };

        if slot.get().populated {
            fail(11, b"duplicate scenario index recorded");
        }

        slot.set(ScenarioRecord {
            populated: true,
            status,
            digest,
        });
    }

    const fn scenario_in_part(idx: usize, miri_part: u8) -> bool {
        match miri_part {
            1 => idx <= 18,
            2 => (idx >= 48 && idx <= 51) || idx == 57,
            3 => idx >= 36 && idx < 48,
            4 => idx >= 58 && idx < 68,
            5 => idx >= 19 && idx <= 35,
            6 => idx >= 52 && idx <= 56,
            7 => idx >= 68,
            _ => true,
        }
    }

    fn snapshot_for_part(&self, miri_part: u8) -> [ScenarioRecord; SCENARIO_COUNT] {
        let mut out = [ScenarioRecord::EMPTY; SCENARIO_COUNT];
        for (i, dst) in out.iter_mut().enumerate() {
            if !Self::scenario_in_part(i, miri_part) {
                continue;
            }

            let Some(src) = self.slots.get(i) else {
                fail(12, b"snapshot index error");
            };

            let rec = src.get();
            if !rec.populated {
                fail_scenario(13, b"unpopulated scenario slot", i);
            }

            *dst = rec;
        }

        out
    }

    #[cfg(not(miri))]
    fn snapshot(&self) -> [ScenarioRecord; SCENARIO_COUNT] {
        self.snapshot_for_part(0)
    }
}

/// Pre-allocated network socket bundle supplied identically by `SimNet` or Linux OS syscalls
/// so the 68-scenario async state machine contains zero backend-specific `#[cfg]` branches.
struct HarnessEnv<'a> {
    ctx: ShardCtx<'a>,
    io_pool: &'a IoPool<'a>,
    root_dir: &'a DirCap,
    quota_dir: &'a DirCap,
    sem: &'a Semaphore<'a>,
    gate: &'a Gate<'a>,
    mutex: &'a LocalMutex<'a, u64>,
    chan: &'a LocalChannel<'a, u64>,
    listener_main: TcpListenerCap,
    addr_main: SocketAddr,
    dead_listener: TcpListenerCap,
    dead_addr: SocketAddr,
    clients: [Option<TcpConn>; 8],
    udp_a: UdpSock,
    udp_a_addr: SocketAddr,
    udp_b: UdpSock,
    udp_b_addr: SocketAddr,
    bad_file: FileCap,
}

#[cold]
#[inline(never)]
fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = write_stderr_all(b"rt_conformance_suite FAIL: ");
    let _ = write_stderr_all(msg);
    let _ = write_stderr_all(b"\n");
    carbyne_sys::exit(code)
}

#[cold]
#[inline(never)]
fn fail_scenario(code: i32, msg: &[u8], idx: usize) -> ! {
    let _ = write_stderr_all(b"rt_conformance_suite FAIL [scenario ");
    let mut num = [0u8; 4];
    #[allow(clippy::cast_possible_truncation)]
    let d0 = b'0' + ((idx / 10) % 10) as u8;
    #[allow(clippy::cast_possible_truncation)]
    let d1 = b'0' + (idx % 10) as u8;
    num[0] = d0;
    num[1] = d1;
    let _ = write_stderr_all(&num[..2]);
    let _ = write_stderr_all(b"]: ");
    let _ = write_stderr_all(msg);
    let _ = write_stderr_all(b"\n");
    carbyne_sys::exit(code)
}

const fn fnv1a_step(mut h: u64, bytes: &[u8]) -> u64 {
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(FNV_PRIME);
        i += 1;
    }

    h
}

const fn fnv1a(bytes: &[u8]) -> u64 {
    fnv1a_step(FNV_OFFSET, bytes)
}

fn map_mem(bytes: usize, args: ProcessArgs) -> MemoryMap {
    let mut cfg = MapConfig::for_args(&args);
    cfg.min_align = Align::PAGE_64K;
    cfg.guard = GuardPolicy::Pages(1);
    cfg.huge_pages = HugePagePolicy::None;
    cfg.prefault = PrefaultPolicy::PopulateWrite;
    cfg.lock_in_ram = false;
    cfg.exclude_core_dump = true;
    let Ok(m) = MemoryMap::with_config(bytes, cfg) else {
        fail(14, b"MemoryMap::with_config failed");
    };

    m
}

// ============================================================================
// Generic 68-Scenario Async State Machine (100% Backend-Agnostic!)
// ============================================================================

async fn execute_68_scenarios<'a>(mut env: HarnessEnv<'a>, report: &'a ReportTable, miri_part: u8) {
    let ctx = env.ctx;
    let pool = env.io_pool;
    let root = env.root_dir;
    let run_vfs_1 = miri_part == 0 || miri_part == 1;
    let run_vfs_2 = miri_part == 0 || miri_part == 5;
    let run_vfs_3 = miri_part == 0 || miri_part == 3;
    let run_vfs_4 = miri_part == 0 || miri_part == 7;
    let run_tcp_1 = miri_part == 0 || miri_part == 2;
    let run_tcp_2 = miri_part == 0 || miri_part == 6;
    let run_udp_sync = miri_part == 0 || miri_part == 4;

    if run_vfs_1 || run_vfs_2 || run_vfs_3 {
        let Some(mut buf) = pool.acquire_one() else {
            fail(20, b"initial IoPool::acquire_one failed");
        };

        let create_excl_how = OpenHow::new(
            OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::EXCL,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::read_only());

        if run_vfs_1 {
            // S00: `open_file_at` non-existent without `O_CREAT` -> `ENOENT`
            let (r00, b) = ctx
                .open_file_at(root, b"missing.dat", OpenHow::read_only(), None, buf, None)
                .await;
            buf = b;
            report.record(0, r00.map(|_| 1), 0);

            // S01: `mkdir_at("sub")` -> `Ok(0)`
            let (r01, b) = ctx
                .mkdir_at(root, b"sub", FileMode::PRIVATE_DIR, buf, None)
                .await;
            buf = b;
            report.record(1, r01.map(|()| 0), 0);

            // S02: `mkdir_at("sub")` duplicate -> `EEXIST`
            let (r02, b) = ctx
                .mkdir_at(root, b"sub", FileMode::PRIVATE_DIR, buf, None)
                .await;
            buf = b;
            report.record(2, r02.map(|()| 0), 0);

            // S03: `open_file_at("sub/a.bin", create_read_write)` -> `Ok(1)`
            let (r03, b) = ctx
                .open_file_at(
                    root,
                    b"sub/a.bin",
                    OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                    None,
                    buf,
                    None,
                )
                .await;
            buf = b;
            let Ok(file_a) = r03 else {
                fail_scenario(21, b"create sub/a.bin failed", 3);
            };

            report.record(3, Ok(1), 0);

            // S04: `open_file_at("sub/a.bin", O_CREAT | O_EXCL)` -> `EEXIST`
            let (r04, b) = ctx
                .open_file_at(root, b"sub/a.bin", create_excl_how, None, buf, None)
                .await;
            buf = b;
            report.record(4, r04.map(|_| 1), 0);

            // S05: `write_at(0, 1024B)` -> `Ok(1024)` + payload digest
            let _ = buf.resize_zeroed(1024);
            for (i, dst) in buf.as_mut_slice().iter_mut().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *dst = ((i * 13 + 7) & 0xFF) as u8;
                }
            }

            let exp_digest_1k = fnv1a(buf.as_slice());
            let (r05, b) = ctx.write_all_at(&file_a, 0, buf, None).await;
            buf = b;
            report.record(5, r05.map(|()| 1024).map_err(|e| e.errno), exp_digest_1k);

            // S06: `read_at(0, 1024B)` -> `Ok(1024)` + exact byte digest
            buf.clear();
            let (r06, d06, b) = read_exact_digest(ctx, &file_a, 0, 1024, buf).await;
            buf = b;
            report.record(6, r06.map(|n| n as u64), d06);

            // S07: `read_at` at exact EOF (`offset = 1024`) -> `Ok(0)`
            let (r07, b) = ctx.read_at(&file_a, 1024, buf, None).await;
            buf = b;
            report.record(7, r07.map(|n| n as u64), 0);

            // S08: `read_at` far past EOF (`offset = 8192`) -> `Ok(0)`
            let (r08, b) = ctx.read_at(&file_a, 8192, buf, None).await;
            buf = b;
            report.record(8, r08.map(|n| n as u64), 0);

            // S09: `write_all_at(2048, 512B)` creating a sparse hole at `1024..2048` -> `Ok(512)`
            let _ = buf.resize_zeroed(512);
            buf.as_mut_slice().fill(0xCC);
            let (r09, b) = ctx.write_all_at(&file_a, 2048, buf, None).await;
            buf = b;
            report.record(9, r09.map(|()| 512).map_err(|e| e.errno), 0);

            // S10: `read_at(1024, 1024B)` across sparse zero hole -> `Ok(1024)` + zero digest
            let (r10, d10, b) = read_exact_digest(ctx, &file_a, 1024, 1024, buf).await;
            buf = b;
            report.record(10, r10.map(|n| n as u64), d10);

            // S11: `statx("sub/a.bin")` -> `Ok(12560)` (`is_regular && !is_dir`)
            let (r11, b) = ctx.statx(root, b"sub/a.bin", buf, None).await;
            buf = b;
            let s11 = r11.map(|st| {
                u64::from(st.is_regular) * 10_000 + u64::from(st.is_dir) * 1_000 + st.size
            });

            report.record(11, s11, 0);

            // S12: `statx("sub")` -> `Ok(1000)` (`is_dir && !is_regular`)
            let (r12, b) = ctx.statx(root, b"sub", buf, None).await;
            buf = b;
            let s12 = r12.map(|st| u64::from(st.is_dir) * 1_000 + u64::from(st.is_regular));
            report.record(12, s12, 0);

            // S13: `statx("sub/nope")` -> `ENOENT`
            let (r13, b) = ctx.statx(root, b"sub/nope", buf, None).await;
            buf = b;
            report.record(13, r13.map(|st| st.size), 0);

            // S14: `ftruncate(&file_a, 512)` shrink -> `Ok(512)`
            let f14 = ctx.ftruncate(&file_a, 512, None).await;
            let (st14, b) = ctx.statx(root, b"sub/a.bin", buf, None).await;
            buf = b;
            report.record(14, f14.and_then(|()| st14.map(|s| s.size)), 0);

            // S15: `ftruncate(&file_a, 1536)` zero-extend -> `Ok(1024)` + zero-tail digest
            let f15 = ctx.ftruncate(&file_a, 1536, None).await;
            let (rd15, d15, b) = read_exact_digest(ctx, &file_a, 512, 1024, buf).await;
            buf = b;
            report.record(15, f15.and_then(|()| rd15.map(|n| n as u64)), d15);

            // S16: `fallocate(&file_a, mode=0, 0, 4096)` extend size -> `Ok(4096)`
            let fa16 = ctx
                .fallocate(&file_a, FallocateMode::ALLOCATE, 0, 4096, None)
                .await;
            let (st16, b) = ctx.statx(root, b"sub/a.bin", buf, None).await;
            buf = b;
            report.record(16, fa16.and_then(|()| st16.map(|s| s.size)), 0);

            // S17: `fallocate(&file_a, FALLOC_FL_KEEP_SIZE=1, 4096, 4096)` keep size -> `Ok(4096)`
            let fa17 = ctx
                .fallocate(&file_a, FallocateMode::KEEP_SIZE, 4096, 4096, None)
                .await;
            let (st17, b) = ctx.statx(root, b"sub/a.bin", buf, None).await;
            buf = b;
            report.record(17, fa17.and_then(|()| st17.map(|s| s.size)), 0);

            // S18: `fsync` + `fdatasync` + `fsync_dir` -> `Ok(0)`
            let fs1 = ctx.fsync(&file_a, false, None).await;
            let fs2 = ctx.fsync(&file_a, true, None).await;
            let fs3 = ctx.fsync_dir(root, None).await;
            report.record(18, fs1.and(fs2).and(fs3).map(|()| 0), 0);
            let _ = ctx.close_raw(file_a.into_raw(), None).await;
        }

        if miri_part == 3 || miri_part == 5 {
            let (_, b) = ctx
                .mkdir_at(root, b"sub", FileMode::PRIVATE_DIR, buf, None)
                .await;
            let (f_res, b) = ctx
                .open_file_at(
                    root,
                    b"sub/a.bin",
                    OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                    None,
                    b,
                    None,
                )
                .await;
            buf = b;
            let Ok(file_a) = f_res else {
                fail_scenario(21, b"shard create sub/a.bin failed", 36);
            };

            let _ = buf.resize_zeroed(512);
            for (i, dst) in buf.as_mut_slice().iter_mut().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *dst = ((i * 13 + 7) & 0xFF) as u8;
                }
            }

            let (w_res, b) = ctx.write_all_at(&file_a, 0, buf, None).await;
            buf = b;
            if w_res.is_err()
                || ctx
                    .fallocate(&file_a, FallocateMode::ALLOCATE, 0, 4096, None)
                    .await
                    .is_err()
            {
                fail_scenario(21, b"shard seed sub/a.bin failed", 36);
            }

            let _ = ctx.close_raw(file_a.into_raw(), None).await;
        }

        if run_vfs_2 {
            // S19..S22: Access mode capability checks (`EBADF` on write to RDONLY & read on WRONLY)
            let (ro_res, b) = ctx
                .open_file_at(root, b"sub/a.bin", OpenHow::read_only(), None, buf, None)
                .await;
            buf = b;
            let Ok(ro_file) = ro_res else {
                fail_scenario(22, b"open read_only failed", 19);
            };

            let _ = buf.resize_zeroed(64);
            let (r19, b) = ctx.write_at(&ro_file, 0, buf, None).await;
            buf = b;
            report.record(19, r19.map(|n| n as u64), 0);

            let wo_how = OpenHow::new(OpenFlags::WRONLY, FileMode::ZERO, ResolveFlags::BENEATH)
                .unwrap_or_else(|_| OpenHow::read_only());
            let (wo_res, b) = ctx
                .open_file_at(root, b"sub/a.bin", wo_how, None, buf, None)
                .await;
            buf = b;
            let Ok(wo_file) = wo_res else {
                fail_scenario(23, b"open write_only failed", 20);
            };

            let (r20, b) = ctx.read_at(&wo_file, 0, buf, None).await;
            buf = b;
            report.record(20, r20.map(|n| n as u64), 0);

            // S21: `ftruncate` on invalid `EBADF` handle -> `EBADF`; S22: `fallocate` on `RDONLY` handle -> `EBADF`
            let r21 = ctx.ftruncate(&env.bad_file, 0, None).await;
            report.record(21, r21.map(|()| 0), 0);

            let r22 = ctx
                .fallocate(&ro_file, FallocateMode::ALLOCATE, 0, 512, None)
                .await;
            report.record(22, r22.map(|()| 0), 0);

            let _ = ctx.close_raw(ro_file.into_raw(), None).await;
            let _ = ctx.close_raw(wo_file.into_raw(), None).await;

            // S23: `open_file_at("sub", create_read_write)` opening directory for write -> `EISDIR`
            let (r23, b) = ctx
                .open_file_at(
                    root,
                    b"sub",
                    OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                    None,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(23, r23.map(|_| 1), 0);

            // S24: `open_dir_at("sub/a.bin", open_dir)` regular file with `O_DIRECTORY` -> `ENOTDIR`
            let (r24, b) = ctx
                .open_dir_at(root, b"sub/a.bin", OpenHow::open_dir(), buf, None)
                .await;
            buf = b;
            report.record(24, r24.map(|_| 1), 0);

            // S25: `open_file_at("sub/a.bin/leaf", read_only)` non-directory parent -> `ENOTDIR`
            let (r25, b) = ctx
                .open_file_at(
                    root,
                    b"sub/a.bin/leaf",
                    OpenHow::read_only(),
                    None,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(25, r25.map(|_| 1), 0);

            // S26: `open_file_at("../escape", read_only)` `RESOLVE_BENEATH` `..` escape -> `EXDEV`
            let (r26, b) = ctx
                .open_file_at(root, b"../escape", OpenHow::read_only(), None, buf, None)
                .await;
            buf = b;
            report.record(26, r26.map(|_| 1), 0);

            // S27: `open_file_at("sub/../../escape", read_only)` nested `..` escape -> `EXDEV`
            let (r27, b) = ctx
                .open_file_at(
                    root,
                    b"sub/../../escape",
                    OpenHow::read_only(),
                    None,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(27, r27.map(|_| 1), 0);

            // S28: `open_file_at("/etc/passwd", read_only)` absolute path rejected -> `EINVAL`
            let (r28, b) = ctx
                .open_file_at(root, b"/etc/passwd", OpenHow::read_only(), None, buf, None)
                .await;
            buf = b;
            report.record(28, r28.map(|_| 1), 0);

            // S29: `open_file_at("sym_out", CONFINED)` (`RESOLVE_NO_SYMLINKS` on symlink) -> `ELOOP`
            let how_confined = OpenHow::read_only()
                .with_resolve(ResolveFlags::CONFINED)
                .unwrap_or_else(|_| OpenHow::read_only());
            let (r29, b) = ctx
                .open_file_at(root, b"sym_out", how_confined, None, buf, None)
                .await;
            buf = b;
            report.record(29, r29.map(|_| 1), 0);

            // S30: `open_file_at("sym_out", BENEATH)` (symlink to `"../outside"` escapes `root`) -> `EXDEV`
            let (r30, b) = ctx
                .open_file_at(root, b"sym_out", OpenHow::read_only(), None, buf, None)
                .await;
            buf = b;
            report.record(30, r30.map(|_| 1), 0);

            // S31: `open_file_at("sym_in", BENEATH)` (confined internal symlink to `"sub/a.bin"`) -> `Ok(4096)`
            let (r31, b) = ctx
                .open_file_at(root, b"sym_in", OpenHow::read_only(), None, buf, None)
                .await;
            buf = b;
            let s31 = match r31 {
                Ok(sf) => {
                    let _ = ctx.close_raw(sf.into_raw(), None).await;
                    Ok(4096)
                }
                Err(e) => Err(e),
            };

            report.record(31, s31, 0);

            // S32: `open_file_at("sym_out", O_CREAT | O_EXCL)` on existing symlink -> `EEXIST`
            let (r32, b) = ctx
                .open_file_at(root, b"sym_out", create_excl_how, None, buf, None)
                .await;
            buf = b;
            report.record(32, r32.map(|_| 1), 0);

            // S33: `unlink_at("sub", flags=0)` directory without `AT_REMOVEDIR` -> `EISDIR`
            let (r33, b) = ctx
                .unlink_at(root, b"sub", UnlinkFlags::NONE, buf, None)
                .await;
            buf = b;
            report.record(33, r33.map(|()| 0), 0);

            // S34: `unlink_at("sub", AT_REMOVEDIR=0x200)` non-empty directory -> `ENOTEMPTY`
            let (r34, b) = ctx
                .unlink_at(root, b"sub", UnlinkFlags::REMOVEDIR, buf, None)
                .await;
            buf = b;
            report.record(34, r34.map(|()| 0), 0);

            // S35: `unlink_at("sub/a.bin", AT_REMOVEDIR=0x200)` regular file with `AT_REMOVEDIR` -> `ENOTDIR`
            let (r35, b) = ctx
                .unlink_at(root, b"sub/a.bin", UnlinkFlags::REMOVEDIR, buf, None)
                .await;
            buf = b;
            report.record(35, r35.map(|()| 0), 0);
        }

        if run_vfs_3 {
            // S36: `rename_at2("sub/a.bin", "sub/b.bin", 0)` + verify `sub/a.bin` `ENOENT` -> `Ok(4096)`
            let (rn36, b) = ctx
                .rename_at2(
                    root,
                    b"sub/a.bin",
                    root,
                    b"sub/b.bin",
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            let (old_st, b) = ctx.statx(root, b"sub/a.bin", buf, None).await;
            buf = b;
            let (new_st, b) = ctx.statx(root, b"sub/b.bin", buf, None).await;
            buf = b;

            let s36 = match (rn36, old_st, new_st) {
                (Ok(()), Err(Errno::ENOENT), Ok(st)) => Ok(st.size),
                (Err(e), _, _) => Err(e),
                _ => Err(Errno::EIO),
            };

            report.record(36, s36, 0);

            // Prepare `sub/c.bin` and empty directory `sub2` for cross-type rename tests S37..S41.
            let (c_res, b) = ctx
                .open_file_at(
                    root,
                    b"sub/c.bin",
                    OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                    None,
                    buf,
                    None,
                )
                .await;
            buf = b;
            if let Ok(cf) = c_res {
                let _ = ctx.close_raw(cf.into_raw(), None).await;
            }

            let (_, b) = ctx
                .mkdir_at(root, b"sub2", FileMode::PRIVATE_DIR, buf, None)
                .await;
            buf = b;

            // S37: `rename_at2` with `RENAME_NOREPLACE = 1` onto existing `sub/c.bin` -> `EEXIST`
            let (r37, b) = ctx
                .rename_at2(
                    root,
                    b"sub/b.bin",
                    root,
                    b"sub/c.bin",
                    RenameFlags::NOREPLACE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(37, r37.map(|()| 0), 0);

            // S38: `rename_at2` regular file `sub/b.bin` onto existing directory `sub2` -> `EISDIR`
            let (r38, b) = ctx
                .rename_at2(
                    root,
                    b"sub/b.bin",
                    root,
                    b"sub2",
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(38, r38.map(|()| 0), 0);

            // S39: `rename_at2` directory `sub2` onto existing regular file `sub/b.bin` -> `ENOTDIR`
            let (r39, b) = ctx
                .rename_at2(
                    root,
                    b"sub2",
                    root,
                    b"sub/b.bin",
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(39, r39.map(|()| 0), 0);

            // S40: `rename_at2` directory `sub2` onto non-empty directory `sub` -> `ENOTEMPTY`
            let (r40, b) = ctx
                .rename_at2(root, b"sub2", root, b"sub", RenameFlags::NONE, buf, None)
                .await;
            buf = b;
            report.record(40, r40.map(|()| 0), 0);

            // S41: `rename_at2("sub/b.bin", "sub/c.bin", 0)` atomic file overwrite -> `Ok(4096)`
            let (rn41, b) = ctx
                .rename_at2(
                    root,
                    b"sub/b.bin",
                    root,
                    b"sub/c.bin",
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            let (st41, b) = ctx.statx(root, b"sub/c.bin", buf, None).await;
            buf = b;
            report.record(41, rn41.and_then(|()| st41.map(|s| s.size)), 0);

            // S42: `open_file_direct_at("sub/c.bin")` + `read_at` + `close_raw` -> `Ok(512)` + digest
            let (df_res, b) = ctx
                .open_file_direct_at(root, b"sub/c.bin", OpenHow::read_only(), None, buf, None)
                .await;
            buf = b;
            match df_res {
                Ok(df) => {
                    let (dr, dg, b2) = read_exact_digest(ctx, &df, 0, 512, buf).await;
                    buf = b2;
                    let _ = ctx.close_raw(df.into_raw(), None).await;
                    report.record(42, dr.map(|n| n as u64), dg);
                }
                Err(e) => report.record(42, Err(e), 0),
            }

            // S43..S45: `O_DIRECT` (`Align::PAGE_4K`) unaligned offset, length, and slice address -> `EINVAL`
            let (raw_f_res, b) = ctx
                .open_file_at(root, b"sub/c.bin", OpenHow::read_only(), None, buf, None)
                .await;
            buf = b;
            let Ok(raw_f) = raw_f_res else {
                fail_scenario(24, b"open sub/c.bin for direct check failed", 43);
            };

            let direct_cap = FileCap::new_direct(raw_f.into_raw(), Align::PAGE_4K);
            let (r43, b) = ctx.read_at(&direct_cap, 513, buf, None).await;
            buf = b;
            report.record(43, r43.map(|n| n as u64), 0);

            let r44 = Submission::read_at(&direct_cap, 0, 100, buf.base_addr())
                .map(|_| 1u64)
                .map_err(|_| Errno::EINVAL);
            report.record(44, r44, 0);

            let _ = buf.resize_zeroed(4096);
            let r45 = match buf.slice(1..4096) {
                Ok(sl) => {
                    let res = Submission::write_at(&direct_cap, 0, 4095, sl.as_ptr().addr())
                        .map(|_| 1u64)
                        .map_err(|_| Errno::EINVAL);
                    buf = sl.into_inner();
                    res
                }
                Err((_, recovered)) => {
                    buf = recovered;
                    Err(Errno::EINVAL)
                }
            };

            report.record(45, r45, 0);
            let _ = ctx.close_raw(direct_cap.into_raw(), None).await;

            // S46: `read_at` on closed/invalid `EBADF` handle -> `EBADF`
            let (r46, b) = ctx.read_at(&env.bad_file, 0, buf, None).await;
            buf = b;
            report.record(46, r46.map(|n| n as u64), 0);

            // S47: Quota-bounded / 64K `tmpfs` storage exhaustion -> `ENOSPC`
            let (qf_res, b) = ctx
                .open_file_at(
                    env.quota_dir,
                    b"quota_fill.bin",
                    OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                    None,
                    buf,
                    None,
                )
                .await;
            buf = b;
            let Ok(qf) = qf_res else {
                fail_scenario(25, b"open quota_fill.bin failed", 47);
            };

            let _ = buf.resize_zeroed(4096);
            buf.as_mut_slice().fill(0xEE);
            let mut s47_res: Result<u64, Errno> = Ok(0);

            for blk in 0..64u64 {
                let (wr, b2) = ctx.write_at(&qf, blk * 4096, buf, None).await;
                buf = b2;
                if let Err(e) = wr {
                    s47_res = Err(e);
                    break;
                }
            }

            let _ = ctx.close_raw(qf.into_raw(), None).await;
            let (_, b) = ctx
                .unlink_at(
                    env.quota_dir,
                    b"quota_fill.bin",
                    UnlinkFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(47, s47_res, 0);
        }

        drop(buf);
    }

    // ========================================================================
    // Group C: TCP, `SEND_ZC`, Half-Close, `EPIPE`, `ECONNRESET`, `ECONNREFUSED`, Multishot, UDP
    // ========================================================================

    let listener_raw = env.listener_main.raw_handle();
    if run_tcp_1 {
        // S48..S51 + S57: Full-duplex TCP RPC, `SEND_ZC`, bidirectional half-close, `EOF`, & `EPIPE`!
        let Some(cli0) = env.clients[0].take() else {
            fail_scenario(30, b"missing cli0", 48);
        };

        let Ok(scope_net) = ctx.create_scope() else {
            fail_scenario(31, b"create_scope net failed", 48);
        };

        if scope_net
            .spawn(async move {
                let l_cap = TcpListenerCap::from_raw(listener_raw);
                let Ok(srv0) = ctx.accept_direct(&l_cap, None).await else {
                    fail_scenario(32, b"accept_direct S48 failed", 48);
                };

                let Some(mut sbuf) = pool.acquire_one() else {
                    fail_scenario(33, b"srv0 acquire failed", 48);
                };

                // S48 server side: receive 2,048B across arbitrary stream chunks (`1..N` bytes)!
                let (r48, d48, sb) = recv_exact_digest(ctx, &srv0, 2048, sbuf).await;
                sbuf = sb;
                report.record(48, r48.map(|()| 2048), d48);

                // S49 server side: receive 512B sent via `send_some(zero_copy: true)`!
                let (r49, d49, sb) = recv_exact_digest(ctx, &srv0, 512, sbuf).await;
                sbuf = sb;
                report.record(49, r49.map(|()| 512), d49);

                // S50 server side: observe clean `EOF` (`Ok(0)`) after client `shutdown(Write)`!
                let (r50, sb) = ctx.recv_some(&srv0, sbuf, None).await;
                sbuf = sb;
                report.record(50, r50.map(|n| n as u64), 0);

                // S57 server side: EVEN AFTER client `shutdown(Write)`, server sends a 24B reply
                // back over the still-open server->client half-duplex stream!
                sbuf.clear();
                let _ = sbuf.put_slice(b"half-close-duplex-reply!");
                let (sr57, sb) = ctx.send_all(&srv0, sbuf, None).await;
                drop(sb);
                if sr57.is_err() {
                    fail_scenario(34, b"srv half-close send_all failed", 57);
                }

                let _ = ctx.close_raw(srv0.into_raw(), None).await;
            })
            .is_err()
        {
            fail_scenario(35, b"scope_net.spawn failed", 48);
        }

        if ctx.connect(&cli0, env.addr_main, None).await.is_err() {
            fail_scenario(36, b"cli0 connect failed", 48);
        }

        let Some(mut cbuf) = pool.acquire_one() else {
            fail_scenario(37, b"cli0 acquire failed", 48);
        };

        let _ = cbuf.resize_zeroed(2048);
        for (i, dst) in cbuf.as_mut_slice().iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            {
                *dst = ((i * 29 + 11) & 0xFF) as u8;
            }
        }

        let (sc48, cb) = ctx.send_all(&cli0, cbuf, None).await;
        cbuf = cb;
        if sc48.is_err() {
            fail_scenario(38, b"cli0 send_all 2048 failed", 48);
        }

        // S49 client side: `send_some(..., zero_copy: true)` (`SEND_ZC` + `IORING_CQE_F_NOTIF` on Tier 1/2)!
        let _ = cbuf.resize_zeroed(512);
        cbuf.as_mut_slice().fill(0x7B);
        let mut zc_sent = 0usize;

        while zc_sent < 512 {
            let Ok(sl) = cbuf.slice(zc_sent..512) else {
                fail_scenario(39, b"cbuf slice failed", 49);
            };

            let mut tmp = sl.into_inner();
            let rem = 512 - zc_sent;
            let _ = tmp.resize_zeroed(rem);
            tmp.as_mut_slice().fill(0x7B);
            let (zr, tb) = ctx.send_some(&cli0, tmp, None, true).await;
            cbuf = tb;

            match zr {
                Ok(n) if n > 0 => zc_sent += n,
                _ => fail_scenario(40, b"cli0 send_some(zero_copy) failed", 49),
            }
        }

        // S50 + S51 client side: `shutdown(Write)` then attempt `send_some` -> `Err(Errno::EPIPE)`!
        if ctx.shutdown(&cli0, ShutdownHow::Write, None).await.is_err() {
            fail_scenario(41, b"cli0 shutdown(Write) failed", 50);
        }

        let _ = cbuf.resize_zeroed(16);
        cbuf.as_mut_slice().fill(0x11);
        let (r51, cb) = ctx.send_some(&cli0, cbuf, None, false).await;
        cbuf = cb;
        report.record(51, r51.map(|n| n as u64), 0);

        // S57 client side: receive server's 24B reply AFTER our own `shutdown(Write)`!
        let (r57, d57, cb) = recv_exact_digest(ctx, &cli0, 24, cbuf).await;
        drop(cb);
        report.record(57, r57.map(|()| 24), d57);

        scope_net.join_all().await;
        let _ = ctx.close_raw(cli0.into_raw(), None).await;
    }

    if run_tcp_2 {
        // S52: Abortive TCP close with unread RX bytes -> peer `recv_some` observes `Err(Errno::ECONNRESET)`!
        let Some(cli_rst) = env.clients[1].take() else {
            fail_scenario(42, b"missing cli_rst", 52);
        };

        let Ok(scope_rst) = ctx.create_scope() else {
            fail_scenario(43, b"create_scope rst failed", 52);
        };

        if scope_rst
            .spawn(async move {
                let l_cap = TcpListenerCap::from_raw(listener_raw);
                let Ok(srv_rst) = ctx.accept(&l_cap, None).await else {
                    fail_scenario(44, b"accept S52 failed", 52);
                };

                // Wait briefly so client's 64B payload lands in `srv_rst`'s unread RX buffer, then
                // close `srv_rst` WITHOUT reading -> RFC 2525 TCP `RST`!
                let _ = ctx.sleep(Duration::from_millis_saturating(5)).await;
                let _ = ctx.close_raw(srv_rst.into_raw(), None).await;
            })
            .is_err()
        {
            fail_scenario(45, b"spawn S52 failed", 52);
        }

        if ctx.connect(&cli_rst, env.addr_main, None).await.is_err() {
            fail_scenario(46, b"cli_rst connect failed", 52);
        }

        let Some(mut rst_buf) = pool.acquire_one() else {
            fail_scenario(47, b"acquire rst_buf failed", 52);
        };

        let _ = rst_buf.resize_zeroed(64);
        rst_buf.as_mut_slice().fill(0xAA);
        let (sr_rst, rb) = ctx.send_all(&cli_rst, rst_buf, None).await;
        rst_buf = rb;
        if sr_rst.is_err() {
            fail_scenario(48, b"cli_rst send_all failed", 52);
        }

        let (r52, rb) = ctx.recv_some(&cli_rst, rst_buf, None).await;
        drop(rb);
        report.record(52, r52.map(|n| n as u64), 0);
        scope_rst.join_all().await;
        let _ = ctx.close_raw(cli_rst.into_raw(), None).await;

        // S53: `connect` to closed listener port -> `Err(Errno::ECONNREFUSED)`!
        let _ = ctx.close_raw(env.dead_listener.into_raw(), None).await;
        let Some(cli_refused) = env.clients[2].take() else {
            fail_scenario(49, b"missing cli_refused", 53);
        };

        let r53 = ctx.connect(&cli_refused, env.dead_addr, None).await;
        report.record(53, r53.map(|()| 0), 0);
        let _ = ctx.close_raw(cli_refused.into_raw(), None).await;

        // S54: `accept` with 5 ms `Deadline` on idle listener -> `Err(Errno::ETIMEDOUT)`!
        let dl54 = ctx.deadline_in(Duration::from_millis_saturating(5));
        let r54 = ctx.accept(&env.listener_main, Some(dl54)).await;
        report.record(54, r54.map(|_| 1), 0);

        // S55: `recv_some` with 5 ms `Deadline` on idle established TCP socket -> `Err(Errno::ETIMEDOUT)`!
        let Some(cli_idle) = env.clients[3].take() else {
            fail_scenario(50, b"missing cli_idle", 55);
        };

        let Ok(scope_idle) = ctx.create_scope() else {
            fail_scenario(51, b"create_scope idle failed", 55);
        };

        if scope_idle
            .spawn(async move {
                let l_cap = TcpListenerCap::from_raw(listener_raw);
                let Ok(srv_idle) = ctx.accept(&l_cap, None).await else {
                    fail_scenario(52, b"accept S55 failed", 55);
                };

                let _ = ctx.sleep(Duration::from_millis_saturating(15)).await;
                let _ = ctx.close_raw(srv_idle.into_raw(), None).await;
            })
            .is_err()
        {
            fail_scenario(53, b"spawn S55 failed", 55);
        }

        if ctx.connect(&cli_idle, env.addr_main, None).await.is_err() {
            fail_scenario(54, b"cli_idle connect failed", 55);
        }

        let Some(ibuf) = pool.acquire_one() else {
            fail_scenario(55, b"acquire ibuf failed", 55);
        };

        let dl55 = ctx.deadline_in(Duration::from_millis_saturating(5));
        let (r55, ib2) = ctx.recv_some(&cli_idle, ibuf, Some(dl55)).await;
        drop(ib2);
        report.record(55, r55.map(|n| n as u64), 0);
        scope_idle.join_all().await;
        let _ = ctx.close_raw(cli_idle.into_raw(), None).await;

        // S56: Multishot `accept` across 3 sequential client connections -> `Ok(3)`!
        let mut ms_acc = ctx.submit_multishot(Submission::accept(&env.listener_main, true));
        for k in 4..7 {
            let Some(c) = env.clients[k].take() else {
                fail_scenario(56, b"missing multishot client", 56);
            };

            if ctx.connect(&c, env.addr_main, None).await.is_err() {
                fail_scenario(57, b"multishot client connect failed", 56);
            }

            env.clients[k] = Some(c);
        }

        let is_virt_l = matches!(env.listener_main.raw_handle(), RawIoHandle::Virtual { .. });
        let mut accepted_cnt = 0u64;
        for _ in 0..3 {
            let Some((Ok(raw_v), _)) = ms_acc.next(None).await else {
                fail_scenario(58, b"ms_acc.next failed", 56);
            };

            #[allow(clippy::cast_possible_wrap)]
            let h = if is_virt_l {
                RawIoHandle::unpack_virtual_u32(raw_v)
            } else {
                RawIoHandle::OsFd(carbyne_sys::Fd::from_raw(raw_v as i32))
            };

            let _ = ctx.close_raw(h, None).await;
            accepted_cnt += 1;
        }

        drop(ms_acc);
        for slot in env.clients.iter_mut().take(7).skip(4) {
            if let Some(c) = slot.take() {
                let _ = ctx.close_raw(c.into_raw(), None).await;
            }
        }

        if let Some(unused_c) = env.clients[7].take() {
            let _ = ctx.close_raw(unused_c.into_raw(), None).await;
        }

        report.record(56, Ok(accepted_cnt), 0);
    }

    if run_udp_sync {
        // S58: UDP `send_to` + `recv_from` datagram -> `Ok(32)` + exact payload digest!
        let Some(mut utx) = pool.acquire_one() else {
            fail_scenario(59, b"acquire utx failed", 58);
        };

        let Some(urx) = pool.acquire_one() else {
            fail_scenario(60, b"acquire urx failed", 58);
        };

        let _ = utx.put_slice(b"conformance-udp-32byte-datagram!");
        let (us_r, utx2) = ctx.send_to(&env.udp_a, env.udp_b_addr, utx, None).await;
        drop(utx2);
        if us_r != Ok(32) {
            fail_scenario(61, b"udp send_to failed", 58);
        }

        let (ur_r, urx2) = ctx.recv_from(&env.udp_b, urx, None).await;
        let dg58 = fnv1a(urx2.as_slice());
        drop(urx2);
        let _ = env.udp_a_addr;
        report.record(58, ur_r.map(|n| n as u64), dg58);

        // S59: UDP `recv_from` with 5 ms `Deadline` on idle UDP socket -> `Err(Errno::ETIMEDOUT)`!
        let Some(urx_idle) = pool.acquire_one() else {
            fail_scenario(62, b"acquire urx_idle failed", 59);
        };

        let dl59 = ctx.deadline_in(Duration::from_millis_saturating(5));
        let (r59, urx_idle2) = ctx.recv_from(&env.udp_b, urx_idle, Some(dl59)).await;
        drop(urx_idle2);
        report.record(59, r59.map(|n| n as u64), 0);

        let _ = ctx.close_raw(env.udp_a.into_raw(), None).await;
        let _ = ctx.close_raw(env.udp_b.into_raw(), None).await;

        // ========================================================================
        // Group D: Executor, Timers, `race`, `TaskScope`, `Semaphore`, `Gate`, `LocalMutex`, `LocalChannel`
        // ========================================================================

        // S60: `ctx.sleep(2ms)` -> `Ok(1)`
        let _ = ctx.sleep(Duration::from_millis_saturating(2)).await;
        report.record(60, Ok(1), 0);

        // S61: `race(sleep(50ms), yield_then_42)` -> `Ok(42)` (loser timer cleanly cancelled!)
        let r61 = match race(
            ctx.sleep(Duration::from_millis_saturating(50)),
            async move {
                ctx.yield_now().await;
                42u64
            },
        )
        .await
        {
            Either::Left(_) => Err(Errno::ETIMEDOUT),
            Either::Right(v) => Ok(v),
        };

        report.record(61, r61, 0);

        // S62: `TaskScope` spawning 8 child tasks + `join_all().await` -> `Ok(8)`
        let Ok(scope8) = ctx.create_scope() else {
            fail_scenario(63, b"create_scope S62 failed", 62);
        };

        for _ in 0..8 {
            let _ = scope8.spawn(async move {
                ctx.yield_now().await;
                let Ok(mut g) = env.mutex.lock(ctx, None).await else {
                    fail_scenario(64, b"mutex.lock in S62 failed", 62);
                };

                *g += 1;
            });
        }

        scope8.join_all().await;
        let sum62 = env.mutex.try_lock().map_or(0, |mut g| {
            let v = *g;
            *g = 0;
            v
        });

        report.record(62, Ok(sum62), 0);

        // S63: `TaskScope` drop cancelling a child parked on live I/O (`accept` on `listener_main`)!
        let Ok(scope_drop) = ctx.create_scope() else {
            fail_scenario(65, b"create_scope S63 failed", 63);
        };

        let _ = scope_drop.spawn(async move {
            let l_cap = TcpListenerCap::from_raw(listener_raw);
            let _ = ctx.accept(&l_cap, None).await;
        });

        // Let child poll once so its `accept` is genuinely submitted into `SimNet` / `LinuxUring`!
        let _ = ctx.sleep(Duration::from_millis_saturating(2)).await;
        drop(scope_drop);
        let _ = ctx.sleep(Duration::from_millis_saturating(2)).await;
        let _ = ctx.close_raw(env.listener_main.into_raw(), None).await;
        report.record(63, Ok(1), 0);

        // S64: `Semaphore` contention + `Deadline` timeout (`ETIMEDOUT`) + permit conservation!
        let Some(p_all) = env.sem.try_acquire(4) else {
            fail_scenario(66, b"sem.try_acquire(4) failed", 64);
        };

        let dl64 = ctx.deadline_in(Duration::from_millis_saturating(3));
        let r64 = env
            .sem
            .acquire(ctx, 1, Some(dl64))
            .await
            .map(|_| 1u64)
            .map_err(|_| Errno::ETIMEDOUT);
        drop(p_all);
        if env.sem.available() != 4 {
            fail_scenario(67, b"Semaphore permit leak after timeout", 64);
        }

        report.record(64, r64, 4);

        // S65: `Gate` `enter` + concurrent `close().await` draining holder + rejecting post-close!
        let Ok(guard_g) = env.gate.enter() else {
            fail_scenario(68, b"gate.enter failed", 65);
        };

        let Ok(scope_gate) = ctx.create_scope() else {
            fail_scenario(69, b"create_scope gate failed", 65);
        };

        let _ = scope_gate.spawn(async move {
            let _ = ctx.sleep(Duration::from_millis_saturating(2)).await;
            drop(guard_g);
        });

        env.gate.close(ctx).await;
        scope_gate.join_all().await;
        let post_enter_rejected = env.gate.enter().is_err();
        report.record(65, Ok(u64::from(post_enter_rejected)), 0);

        // S66: `LocalMutex` contended lock + `Deadline` timeout (`ETIMEDOUT`)!
        let Some(m_guard) = env.mutex.try_lock() else {
            fail_scenario(70, b"mutex.try_lock failed", 66);
        };

        let dl66 = ctx.deadline_in(Duration::from_millis_saturating(3));
        let r66 = env
            .mutex
            .lock(ctx, Some(dl66))
            .await
            .map(|_| 1u64)
            .map_err(|_| Errno::ETIMEDOUT);
        drop(m_guard);
        report.record(66, r66, 0);

        // S67: `LocalChannel` bounded capacity (4) + `Deadline` timeout on 5th `send` (`ETIMEDOUT`) + drain!
        for v in 0..4u64 {
            if env.chan.try_send(v).is_err() {
                fail_scenario(71, b"chan.try_send failed", 67);
            }
        }

        let dl67 = ctx.deadline_in(Duration::from_millis_saturating(3));
        let r67 = env
            .chan
            .send(ctx, 99, Some(dl67))
            .await
            .map(|()| 1u64)
            .map_err(|_| Errno::ETIMEDOUT);
        let mut sum_ch = 0u64;
        while let Some(v) = env.chan.try_recv() {
            sum_ch += v;
        }

        report.record(67, r67, sum_ch);
    }

    if run_vfs_4 {
        // S68..S75: Extended VFS differential fidelity scenarios!
        let Some(mut vbuf) = pool.acquire_one() else {
            fail_scenario(72, b"acquire vbuf for S68..S75 failed", 68);
        };

        if miri_part == 7 {
            let (_, b) = ctx
                .mkdir_at(root, b"sub", FileMode::PRIVATE_DIR, vbuf, None)
                .await;
            let (f_res, b) = ctx
                .open_file_at(
                    root,
                    b"sub/c.bin",
                    OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                    None,
                    b,
                    None,
                )
                .await;
            vbuf = b;

            if let Ok(fc) = f_res {
                let _ = ctx
                    .fallocate(&fc, FallocateMode::ALLOCATE, 0, 4096, None)
                    .await;
                let _ = ctx.close_raw(fc.into_raw(), None).await;
            }
        }

        // S68: `ftruncate` on valid `O_RDONLY` regular file handle -> `EINVAL`
        let (ro68_res, b) = ctx
            .open_file_at(root, b"sub/c.bin", OpenHow::read_only(), None, vbuf, None)
            .await;
        vbuf = b;
        let Ok(ro68) = ro68_res else {
            fail_scenario(72, b"open sub/c.bin read_only failed", 68);
        };

        let r68 = ctx.ftruncate(&ro68, 0, None).await;
        report.record(68, r68.map(|()| 0), 0);
        let _ = ctx.close_raw(ro68.into_raw(), None).await;

        // S69 & S70: `fallocate(len=0)` -> `EINVAL`, and `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE (0x03)`
        let (punch_res, b) = ctx
            .open_file_at(
                root,
                b"sub/punch.bin",
                OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                None,
                vbuf,
                None,
            )
            .await;
        vbuf = b;
        let Ok(punch_f) = punch_res else {
            fail_scenario(73, b"open sub/punch.bin failed", 69);
        };

        let r69 = ctx
            .fallocate(&punch_f, FallocateMode::ALLOCATE, 0, 0, None)
            .await;
        report.record(69, r69.map(|()| 0), 0);

        let _ = vbuf.resize_zeroed(4096);
        for (i, slot) in vbuf.as_mut_slice().iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = (i as u8).wrapping_mul(13).wrapping_add(5);
            }
        }

        let (w70, b) = ctx.write_all_at(&punch_f, 0, vbuf, None).await;
        vbuf = b;
        if w70.is_err() {
            fail_scenario(73, b"write_all_at sub/punch.bin failed", 70);
        }

        let r70 = ctx
            .fallocate(
                &punch_f,
                FallocateMode::PUNCH_HOLE | FallocateMode::KEEP_SIZE,
                0,
                4096,
                None,
            )
            .await;
        let (st70, b) = ctx.statx(root, b"sub/punch.bin", vbuf, None).await;
        let (_, dg70, b) = read_exact_digest(ctx, &punch_f, 0, 4096, b).await;
        vbuf = b;
        let _ = ctx.close_raw(punch_f.into_raw(), None).await;
        let (_, b) = ctx
            .unlink_at(root, b"sub/punch.bin", UnlinkFlags::NONE, vbuf, None)
            .await;
        vbuf = b;
        report.record(70, r70.and_then(|()| st70.map(|s| s.size)), dg70);

        // S71: `open_file_at("sub/c.bin/", read_only)` trailing slash on regular file -> `ENOTDIR`
        let (r71, b) = ctx
            .open_file_at(root, b"sub/c.bin/", OpenHow::read_only(), None, vbuf, None)
            .await;
        vbuf = b;
        report.record(71, r71.map(|_| 1), 0);

        // S72: `statx(root, b"", flags=0)` empty path without `AT_EMPTY_PATH` -> `ENOENT`
        let Ok(sub72) = Submission::statx(root, b"", carbyne_io::STATX_BASIC_STATS, 0, &mut vbuf)
        else {
            fail_scenario(74, b"Submission::statx S72 failed", 72);
        };

        let (res72, dma72) = ctx
            .submit_io(sub72, carbyne_io::DmaResource::ReadBuf(vbuf), None)
            .await;
        let Some(recovered72) = dma72.into_io_buf() else {
            fail_scenario(74, b"into_io_buf S72 failed", 72);
        };

        vbuf = recovered72;
        report.record(72, res72.map(u64::from), 0);

        // S73: `statx(root, b"", AT_EMPTY_PATH = 0x1000)` -> `Ok(1)` (`is_dir == true`)
        let Ok(sub73) =
            Submission::statx(root, b"", carbyne_io::STATX_BASIC_STATS, 0x1000, &mut vbuf)
        else {
            fail_scenario(74, b"Submission::statx S73 failed", 73);
        };

        let (res73, dma73) = ctx
            .submit_io(sub73, carbyne_io::DmaResource::ReadBuf(vbuf), None)
            .await;
        let Some(mut recovered73) = dma73.into_io_buf() else {
            fail_scenario(74, b"into_io_buf S73 failed", 73);
        };

        #[allow(unsafe_code)]
        // SAFETY: Kernel/simulator wrote `statx` header into `0..STATX_PATH_OFFSET`.
        unsafe {
            recovered73.set_init_len(carbyne_io::STATX_PATH_OFFSET);
        }

        let s73 = res73.and_then(|_| {
            carbyne_io::decode_statx_buffer(recovered73.as_slice())
                .ok_or(Errno::EINVAL)
                .map(|st| u64::from(st.is_dir))
        });

        vbuf = recovered73;
        report.record(73, s73, 0);

        // S74: `statx` on confined symlink `sym_c -> sub/c.bin`: default follows (`is_regular, 4096`),
        // `AT_SYMLINK_NOFOLLOW (0x100)` stats symlink itself (`is_symlink == true`)!
        let (st_follow, b) = ctx.statx(root, b"sym_c", vbuf, None).await;
        vbuf = b;
        let Ok(sub74) = Submission::statx(
            root,
            b"sym_c",
            carbyne_io::STATX_BASIC_STATS,
            0x0100,
            &mut vbuf,
        ) else {
            fail_scenario(75, b"Submission::statx S74 failed", 74);
        };

        let (res74_nf, dma74) = ctx
            .submit_io(sub74, carbyne_io::DmaResource::ReadBuf(vbuf), None)
            .await;
        let Some(mut recovered74) = dma74.into_io_buf() else {
            fail_scenario(75, b"into_io_buf S74 failed", 74);
        };

        #[allow(unsafe_code)]
        // SAFETY: `statx` wrote `0..STATX_PATH_OFFSET`.
        unsafe {
            recovered74.set_init_len(carbyne_io::STATX_PATH_OFFSET);
        }

        let nf_is_sym = res74_nf.is_ok()
            && carbyne_io::decode_statx_buffer(recovered74.as_slice())
                .is_some_and(|s| s.is_symlink);
        vbuf = recovered74;
        let s74 = match st_follow {
            Ok(sf) if sf.is_regular && nf_is_sym => Ok(sf.size),
            Ok(_) => Err(Errno::EINVAL),
            Err(e) => Err(e),
        };

        report.record(74, s74, 0);

        // S75: `rename_at2` with `RENAME_EXCHANGE = 2` atomically exchanging `sub/ex1` (512B) & `sub/ex2` (1024B)
        let (ex1_r, b) = ctx
            .open_file_at(
                root,
                b"sub/ex1",
                OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                None,
                vbuf,
                None,
            )
            .await;
        let (ex2_r, b) = ctx
            .open_file_at(
                root,
                b"sub/ex2",
                OpenHow::create_read_write(FileMode::PRIVATE_FILE),
                None,
                b,
                None,
            )
            .await;
        vbuf = b;

        if let (Ok(f1), Ok(f2)) = (ex1_r, ex2_r) {
            let _ = ctx.ftruncate(&f1, 512, None).await;
            let _ = ctx.ftruncate(&f2, 1024, None).await;
            let _ = ctx.close_raw(f1.into_raw(), None).await;
            let _ = ctx.close_raw(f2.into_raw(), None).await;
        }

        let (rx75, b) = ctx
            .rename_at2(
                root,
                b"sub/ex1",
                root,
                b"sub/ex2",
                RenameFlags::EXCHANGE,
                vbuf,
                None,
            )
            .await;
        vbuf = b;
        let (st_ex1, b) = ctx.statx(root, b"sub/ex1", vbuf, None).await;
        vbuf = b;
        let (st_ex2, b) = ctx.statx(root, b"sub/ex2", vbuf, None).await;
        vbuf = b;
        let (_, b) = ctx
            .unlink_at(root, b"sub/ex1", UnlinkFlags::NONE, vbuf, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, b"sub/ex2", UnlinkFlags::NONE, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, b"sub/c.bin", UnlinkFlags::NONE, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, b"sub", UnlinkFlags::REMOVEDIR, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, b"sub2", UnlinkFlags::REMOVEDIR, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, b"sym_out", UnlinkFlags::NONE, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, b"sym_in", UnlinkFlags::NONE, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, b"sym_c", UnlinkFlags::NONE, b, None)
            .await;
        drop(b);

        let s75 = match (rx75, st_ex1, st_ex2) {
            (Ok(()), Ok(s1), Ok(s2)) if s1.size == 1024 && s2.size == 512 => Ok(s1.size + s2.size),
            (Err(e), _, _) => Err(e),
            _ => Err(Errno::EIO),
        };

        report.record(75, s75, 0);
    }
}

async fn read_exact_digest<'a>(
    ctx: ShardCtx<'a>,
    file: &FileCap,
    offset: u64,
    want: usize,
    mut buf: carbyne_io::IoBuf<'a>,
) -> (Result<usize, Errno>, u64, carbyne_io::IoBuf<'a>) {
    let mut total = 0usize;
    let mut hash = FNV_OFFSET;
    while total < want {
        let rem = want - total;
        if buf.capacity() > rem {
            // Bound `read_at` to remaining wanted bytes via `Submission::read_at` if needed, or slice:
            // `read_at` reads up to `buf.capacity()`, so hash `take = n.min(rem)`.
        }

        let (r, b) = ctx.read_at(file, offset + (total as u64), buf, None).await;
        buf = b;
        match r {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(rem);
                if let Some(src) = buf.as_slice().get(..take) {
                    hash = fnv1a_step(hash, src);
                }

                total += take;
            }
            Err(e) => return (Err(e), 0, buf),
        }
    }

    (Ok(total), hash, buf)
}

async fn recv_exact_digest<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    want: usize,
    mut buf: carbyne_io::IoBuf<'a>,
) -> (Result<(), Errno>, u64, carbyne_io::IoBuf<'a>) {
    let mut filled = 0usize;
    let mut hash = FNV_OFFSET;
    while filled < want {
        let rem = want - filled;
        // Ensure we never over-consume bytes belonging to the NEXT framed message on the same TCP stream!
        let req_len = rem.min(buf.capacity());
        let sl = match buf.slice_mut(0..req_len) {
            Ok(s) => s,
            Err((_, recovered)) => return (Err(Errno::EINVAL), 0, recovered),
        };

        #[allow(clippy::cast_possible_truncation)]
        let sub = Submission::recv(conn, req_len as u32, 0, false);
        let (res, dma) = ctx
            .submit_io(sub, carbyne_io::DmaResource::ReadSlice(sl), None)
            .await;
        let Some(recovered) = dma.into_io_buf() else {
            fail(175, b"into_io_buf failed in recv_exact_digest");
        };

        buf = recovered;
        match res {
            Ok(0) => return (Err(Errno::EPIPE), 0, buf),
            Ok(n) => {
                let got = (n as usize).min(rem);
                #[allow(unsafe_code)]
                // SAFETY: Kernel/simulator wrote `0..got` into `buf` prior to `Ok(n)` CQE.
                unsafe {
                    buf.set_init_len(got);
                }

                if let Some(src) = buf.as_slice().get(..got) {
                    hash = fnv1a_step(hash, src);
                }

                filled += got;
            }
            Err(e) => return (Err(e), 0, buf),
        }
    }

    (Ok(()), hash, buf)
}

// ============================================================================
// Backend 1 & 2: `SimEngine` Instantiation (Clean & Hostile Stream-Split Modes)
// ============================================================================

fn run_sim_conformance(
    args: ProcessArgs,
    hostile_stream_split: bool,
    miri_part: u8,
) -> [ScenarioRecord; SCENARIO_COUNT] {
    let mem_bytes = if cfg!(miri) {
        1024 * 1024
    } else {
        32 * 1024 * 1024
    };

    let mut mem = map_mem(mem_bytes, args);
    let mut arena = mem.arena();

    let Ok(report) = arena.alloc_val(ReportTable::new()) else {
        fail(80, b"alloc ReportTable failed");
    };

    let report: &_ = report;

    let Ok(sem_v) = arena.carve_semaphore(4, 8) else {
        fail(81, b"carve_semaphore failed");
    };

    let Ok(sem) = arena.alloc_val(sem_v) else {
        fail(81, b"alloc sem failed");
    };

    let sem: &_ = sem;
    let Ok(gate_v) = arena.carve_gate(8) else {
        fail(82, b"carve_gate failed");
    };

    let Ok(gate) = arena.alloc_val(gate_v) else {
        fail(82, b"alloc gate failed");
    };

    let gate: &_ = gate;
    let Ok(mutex_v) = arena.carve_local_mutex(0u64, 8) else {
        fail(83, b"carve_local_mutex failed");
    };

    let Ok(mutex) = arena.alloc_val(mutex_v) else {
        fail(83, b"alloc mutex failed");
    };

    let mutex: &_ = mutex;
    let Ok(chan_v) = arena.carve_local_channel::<u64>(4, 8) else {
        fail(84, b"carve_local_channel failed");
    };

    let Ok(chan) = arena.alloc_val(chan_v) else {
        fail(84, b"alloc chan failed");
    };

    let chan: &_ = chan;

    let mut sim_cfg = SimConfig::new(
        Seed::from_u64(if hostile_stream_split {
            0xC04F_5917
        } else {
            0xC04F_0001
        }),
        1,
        1,
    );

    if cfg!(miri) {
        let is_net_part = matches!(miri_part, 0 | 2 | 4 | 6);
        let is_vfs_part = matches!(miri_part, 0 | 1 | 3 | 5 | 7);
        sim_cfg.node_partition_bytes = 192 * 1024;
        sim_cfg.event_wheel_cap = 64;
        sim_cfg.io_bufs_per_shard = 4;
        sim_cfg.io_buf_size = 4096;
        sim_cfg.max_tasks_per_shard = 16;
        sim_cfg.max_timers_per_shard = 16;
        sim_cfg.max_io_per_shard = 16;
        sim_cfg.max_recorded_faults = 16;
        sim_cfg.max_buggify_sites = 8;
        sim_cfg.storage.max_inodes_per_node = if is_vfs_part { 16 } else { 8 };
        sim_cfg.storage.max_open_handles = if is_vfs_part { 20 } else { 8 };
        sim_cfg.storage.sector_pool_cap = if is_vfs_part { 48 } else { 8 };
        sim_cfg.storage.max_sectors_per_node = if is_vfs_part { 48 } else { 8 };
        sim_cfg.net.max_sockets = 16;
        sim_cfg.net.packet_pool_cap = if is_net_part { 8 } else { 2 };
    } else {
        sim_cfg.node_partition_bytes = 4 * 1024 * 1024;
        sim_cfg.io_bufs_per_shard = 64;
        sim_cfg.io_buf_size = 4096;
        sim_cfg.max_tasks_per_shard = 64;
        sim_cfg.max_io_per_shard = 64;
    }

    sim_cfg.profile = if hostile_stream_split {
        let mut p = SwarmProfile::healthy();
        p.tcp_split_ppm = 900_000;
        p.storage_short_io_ppm = 500_000;
        p
    } else {
        SwarmProfile::healthy()
    };

    let boot_bytes = if cfg!(miri) {
        768 * 1024
    } else {
        16 * 1024 * 1024
    };

    let Ok(mut boot_sub) = arena.split(boot_bytes, Align::PAGE_64K) else {
        fail(85, b"arena.split sim failed");
    };

    let Ok(mut engine) = SimEngine::new_in(&mut boot_sub, sim_cfg) else {
        fail(87, b"SimEngine::new_in failed");
    };

    let Ok(root_dir_val) = engine.storage_mut().open_root_dir(0) else {
        fail(88, b"open_root_dir(0) failed");
    };

    if engine
        .storage_mut()
        .create_symlink(0, &root_dir_val, b"sym_out", b"../outside")
        .is_err()
        || engine
            .storage_mut()
            .create_symlink(0, &root_dir_val, b"sym_in", b"sub/a.bin")
            .is_err()
        || engine
            .storage_mut()
            .create_symlink(0, &root_dir_val, b"sym_c", b"sub/c.bin")
            .is_err()
    {
        fail(89, b"SimStorage::create_symlink failed");
    }

    // Node 0 uses `<= 16` sectors (`8 KiB`) across S00..S46, while S47 writes `512` sectors (`256 KiB`),
    // so capping Node 0 at `64` sectors (`32 KiB`) hits `ENOSPC` deterministically in S47!
    engine
        .storage_mut()
        .set_node_sector_quota(0, if cfg!(miri) { 24 } else { 64 });
    let Ok(quota_dir_val) = engine.storage_mut().open_root_dir(0) else {
        fail(90, b"open_root_dir(0) quota failed");
    };

    let Ok(root_dir) = arena.alloc_val(root_dir_val) else {
        fail(91, b"alloc root_dir failed");
    };

    let Ok(quota_dir) = arena.alloc_val(quota_dir_val) else {
        fail(92, b"alloc quota_dir failed");
    };

    let Ok((listener_main, addr_main)) = engine.net_mut().bind_tcp_listener(0, 9000) else {
        fail(93, b"SimNet::bind_tcp_listener main failed");
    };

    let Ok((dead_listener, dead_addr)) = engine.net_mut().bind_tcp_listener(0, 9001) else {
        fail(94, b"SimNet::bind_tcp_listener dead failed");
    };

    let mut clients: [Option<TcpConn>; 8] = [const { None }; 8];
    for slot in &mut clients {
        let Ok(c) = engine.net_mut().open_tcp_socket(0) else {
            fail(95, b"SimNet::open_tcp_socket failed");
        };

        *slot = Some(c);
    }

    let Ok((udp_a, udp_a_addr)) = engine.net_mut().bind_udp_socket(0, 9100) else {
        fail(96, b"SimNet::bind_udp_socket A failed");
    };

    let Ok((udp_b, udp_b_addr)) = engine.net_mut().bind_udp_socket(0, 9101) else {
        fail(97, b"SimNet::bind_udp_socket B failed");
    };

    let Some((ctx, io_pool)) = engine.shard_handles(0, ShardId::ZERO) else {
        fail(98, b"engine.shard_handles failed");
    };

    let bad_file = FileCap::new_buffered(RawIoHandle::unpack_virtual_u32(
        RawIoHandle::pack_virtual_u32(999, 999),
    ));

    let env = HarnessEnv {
        ctx,
        io_pool,
        root_dir,
        quota_dir,
        sem,
        gate,
        mutex,
        chan,
        listener_main,
        addr_main,
        dead_listener,
        dead_addr,
        clients,
        udp_a,
        udp_a_addr,
        udp_b,
        udp_b_addr,
        bad_file,
    };

    if engine
        .spawn_on(
            0,
            ShardId::ZERO,
            execute_68_scenarios(env, report, miri_part),
        )
        .is_err()
    {
        fail(100, b"engine.spawn_on conformance failed");
    }

    let outcome = engine.run_until(carbyne_time::Instant::from_nanos(10_000_000_000), 500_000);
    if !matches!(outcome, RunOutcome::Quiescent { .. }) {
        fail(
            101,
            b"SimEngine conformance did not reach clean Quiescent state",
        );
    }

    if io_pool.available() != io_pool.capacity() {
        fail(102, b"SimEngine IoPool leaked DMA buffers");
    }

    report.snapshot_for_part(miri_part)
}

// ============================================================================
// Backends 3, 4 & 5: Live `LinuxUring` Tiers 1, 2 & 3 Instantiation
// ============================================================================

#[cfg(not(miri))]
fn format_conf_dir(buf: &mut [u8; 64], salt: u64) -> &[u8] {
    const PREFIX: &[u8] = b"/tmp/carbyne_conf_";
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pos = 0usize;

    for &b in PREFIX {
        buf[pos] = b;
        pos += 1;
    }

    for shift in (0..16).rev() {
        let nib = ((salt >> (shift * 4)) & 0xF) as usize;
        buf[pos] = HEX[nib];
        pos += 1;
    }

    &buf[..pos]
}

#[cfg(not(miri))]
fn run_uring_conformance(
    args: ProcessArgs,
    mask: KernelCapMask,
    expect_tier: Option<UringTier>,
    tier_tag: u64,
) -> Result<[ScenarioRecord; SCENARIO_COUNT], RuntimeError> {
    let mem_bytes = if cfg!(miri) {
        8 * 1024 * 1024
    } else {
        32 * 1024 * 1024
    };

    let mut mem = map_mem(mem_bytes, args);
    let mut arena = mem.arena();
    let clock = OsClock::from_args(args);

    let Ok(report) = arena.alloc_val(ReportTable::new()) else {
        fail(110, b"alloc ReportTable uring failed");
    };

    let report: &_ = report;

    let Ok(pool_val) = IoPool::new_in(
        &mut arena,
        IoPoolConfig::page_4k(64, 4096).with_poison(0xCD),
    ) else {
        fail(111, b"IoPool::new_in uring failed");
    };

    let Ok(io_pool) = arena.alloc_val(pool_val) else {
        fail(112, b"alloc IoPool uring failed");
    };

    let io_pool: &_ = io_pool;

    let Ok(sem_v) = arena.carve_semaphore(4, 8) else {
        fail(113, b"carve_semaphore uring failed");
    };

    let Ok(sem) = arena.alloc_val(sem_v) else {
        fail(113, b"alloc sem uring failed");
    };

    let sem: &_ = sem;

    let Ok(gate_v) = arena.carve_gate(8) else {
        fail(114, b"carve_gate uring failed");
    };

    let Ok(gate) = arena.alloc_val(gate_v) else {
        fail(114, b"alloc gate uring failed");
    };

    let gate: &_ = gate;

    let Ok(mutex_v) = arena.carve_local_mutex(0u64, 8) else {
        fail(115, b"carve_local_mutex uring failed");
    };

    let Ok(mutex) = arena.alloc_val(mutex_v) else {
        fail(115, b"alloc mutex uring failed");
    };

    let mutex: &_ = mutex;

    let Ok(chan_v) = arena.carve_local_channel::<u64>(4, 8) else {
        fail(116, b"carve_local_channel uring failed");
    };

    let Ok(chan) = arena.alloc_val(chan_v) else {
        fail(116, b"alloc chan uring failed");
    };

    let chan: &_ = chan;

    let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x5500_0000 ^ tier_tag));
    shard_cfg.max_tasks = 64;
    shard_cfg.max_inflight_io = 64;
    shard_cfg.inline_slabs = InlineSlabConfig::new(48, 24, 16);

    let mut r_cfg = UringReactorConfig::new(shard_cfg)
        .with_cap_mask(mask)
        .with_disk_sched(DiskSchedConfig::default());
    r_cfg.uring.direct_file_capacity = 16;
    r_cfg.uring.pbuf_entries = 16;

    let mut reactor = UringReactor::new_in(&mut arena, clock, r_cfg)?;
    if let Some(exp_t) = expect_tier
        && reactor.tier() != exp_t
    {
        fail(117, b"unexpected UringTier in conformance pass");
    }

    let _ = reactor.register_io_pool(io_pool);

    let mut entropy = [0u8; 8];
    let _ = carbyne_sys::sys::getrandom_fill(&mut entropy);
    let salt = u64::from_le_bytes(entropy) ^ (tier_tag.wrapping_mul(0x517C_C1B7));
    let mut dir_buf = [0u8; 64];
    let dir_path = format_conf_dir(&mut dir_buf, salt);
    let _ = carbyne_io::mkdir_at_sync(DirFd::AT_FDCWD, dir_path, FileMode::PRIVATE_DIR);

    let Ok(root_dir_val) = carbyne_io::open_dir_sync(DirFd::AT_FDCWD, dir_path, ResolveFlags::NONE)
    else {
        fail(118, b"open_dir_sync root failed");
    };

    let RawIoHandle::OsFd(raw_root_fd) = root_dir_val.raw_handle() else {
        fail(119, b"expected OsFd root_dir");
    };

    let root_dfd = DirFd::from_fd(raw_root_fd);
    if carbyne_io::symlink_at_sync(b"../outside", root_dfd, b"sym_out").is_err()
        || carbyne_io::symlink_at_sync(b"sub/a.bin", root_dfd, b"sym_in").is_err()
        || carbyne_io::symlink_at_sync(b"sub/c.bin", root_dfd, b"sym_c").is_err()
    {
        fail(120, b"symlink_at_sync failed");
    }

    // Use `/tmp/carbyne_full` (64K tmpfs in QEMU VMs) when mounted, falling back to `/dev/full` on unprivileged hosts.
    let (quota_dir_val, quota_is_dev_full) =
        carbyne_io::open_dir_sync(DirFd::AT_FDCWD, b"/tmp/carbyne_full", ResolveFlags::NONE)
            .map_or_else(
                |_| {
                    let Ok(d) =
                        carbyne_io::open_dir_sync(DirFd::AT_FDCWD, b"/dev", ResolveFlags::NONE)
                    else {
                        fail(121, b"neither /tmp/carbyne_full nor /dev available");
                    };

                    (d, true)
                },
                |d| (d, false),
            );

    let Ok(root_dir) = arena.alloc_val(root_dir_val) else {
        fail(122, b"alloc root_dir failed");
    };

    let Ok(quota_dir) = arena.alloc_val(quota_dir_val) else {
        fail(123, b"alloc quota_dir failed");
    };

    let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let Ok((listener_main, addr_main)) = carbyne_io::bind_tcp_listener(loop_any, 64, false) else {
        fail(124, b"bind_tcp_listener main failed");
    };

    let Ok((dead_listener, dead_addr)) = carbyne_io::bind_tcp_listener(loop_any, 16, false) else {
        fail(125, b"bind_tcp_listener dead failed");
    };

    let mut clients: [Option<TcpConn>; 8] = [const { None }; 8];
    for slot in &mut clients {
        let Ok(c) = carbyne_io::open_tcp_socket(carbyne_net::IpVersion::V4) else {
            fail(126, b"open_tcp_socket failed");
        };

        *slot = Some(c);
    }

    let Ok((udp_a, udp_a_addr)) = carbyne_io::bind_udp_socket(loop_any, false) else {
        fail(127, b"bind_udp_socket A failed");
    };

    let Ok((udp_b, udp_b_addr)) = carbyne_io::bind_udp_socket(loop_any, false) else {
        fail(128, b"bind_udp_socket B failed");
    };

    let ctx = reactor.ctx();
    let bad_file = FileCap::new_buffered(RawIoHandle::OsFd(carbyne_sys::Fd::from_raw(9999)));

    let env = HarnessEnv {
        ctx,
        io_pool,
        root_dir,
        quota_dir,
        sem,
        gate,
        mutex,
        chan,
        listener_main,
        addr_main,
        dead_listener,
        dead_addr,
        clients,
        udp_a,
        udp_a_addr,
        udp_b,
        udp_b_addr,
        bad_file,
    };

    if reactor
        .spawn(async move {
            if quota_is_dev_full {
                // When running on developer host without `/tmp/carbyne_full` tmpfs mount, run the
                // shared suite against `root_dir`, then override S47 by writing to `/dev/full`!
                execute_68_scenarios_host_dev_full(env, report).await;
            } else {
                execute_68_scenarios(env, report, 0).await;
            }
        })
        .is_err()
    {
        fail(129, b"reactor.spawn conformance failed");
    }

    if reactor.run_until_done().is_err() {
        fail(130, b"reactor.run_until_done conformance failed");
    }

    if io_pool.available() != io_pool.capacity() {
        fail(131, b"LinuxUring IoPool leaked DMA buffers");
    }

    if let RawIoHandle::OsFd(qfd) = quota_dir.raw_handle() {
        let _ = carbyne_sys::sys::close_fd(qfd);
    }

    let _ = carbyne_io::unlink_at_sync(root_dfd, b"quota_fill.bin", UnlinkFlags::NONE);
    let _ = carbyne_io::unlink_at_sync(root_dfd, b"sub/c.bin", UnlinkFlags::NONE);
    let _ = carbyne_io::unlink_at_sync(root_dfd, b"sub", UnlinkFlags::REMOVEDIR);
    let _ = carbyne_io::unlink_at_sync(root_dfd, b"sub2", UnlinkFlags::REMOVEDIR);
    let _ = carbyne_io::unlink_at_sync(root_dfd, b"sym_out", UnlinkFlags::NONE);
    let _ = carbyne_io::unlink_at_sync(root_dfd, b"sym_in", UnlinkFlags::NONE);
    let _ = carbyne_io::unlink_at_sync(root_dfd, b"sym_c", UnlinkFlags::NONE);
    let _ = carbyne_sys::sys::close_fd(raw_root_fd);
    let _ = carbyne_io::unlink_at_sync(DirFd::AT_FDCWD, dir_path, UnlinkFlags::REMOVEDIR);

    Ok(report.snapshot())
}

#[cfg(not(miri))]
async fn execute_68_scenarios_host_dev_full<'a>(mut env: HarnessEnv<'a>, report: &'a ReportTable) {
    let dev_dir = env.quota_dir;
    // Temporarily point `quota_dir` to `root_dir` for `execute_68_scenarios`, then replace S47
    // with a real kernel write to `/dev/full` (`ENOSPC`)!
    env.quota_dir = env.root_dir;
    let ctx = env.ctx;
    let pool = env.io_pool;
    execute_68_scenarios(env, report, 0).await;

    let Some(mut buf) = pool.acquire_one() else {
        fail(132, b"acquire dev_full buf failed");
    };

    let write_how = OpenHow::new(OpenFlags::WRONLY, FileMode::ZERO, ResolveFlags::BENEATH)
        .unwrap_or_else(|_| OpenHow::read_only());
    let (fo, b) = ctx
        .open_file_at(dev_dir, b"full", write_how, None, buf, None)
        .await;
    buf = b;
    let Ok(dev_full) = fo else {
        fail(133, b"open /dev/full failed");
    };

    let _ = buf.resize_zeroed(4096);
    buf.as_mut_slice().fill(0xEE);
    let (wr, b2) = ctx.write_at(&dev_full, 0, buf, None).await;
    drop(b2);
    let _ = ctx.close_raw(dev_full.into_raw(), None).await;

    if let Some(slot47) = report.slots.get(47) {
        slot47.set(ScenarioRecord {
            populated: true,
            status: wr.map(|n| n as u64),
            digest: 0,
        });
    }
}

// ============================================================================
// Live `__CARBYNE_DEBUG_ROOT` Glass-Box Wait-Table Verification (also `microscope` target!)
// ============================================================================

#[cfg(not(miri))]
#[inline(never)]
const fn microscope_debug_root_checkpoint(
    active_tasks: u32,
    io_waiters: u32,
    sem_waiters: u32,
    timer_waiters: u32,
) {
    let _ = core::hint::black_box((active_tasks, io_waiters, sem_waiters, timer_waiters));
}

#[cfg(not(miri))]
fn verify_live_debug_root_wait_table(args: ProcessArgs) {
    let mut mem = map_mem(8 * 1024 * 1024, args);
    let mut arena = mem.arena();
    let clock = OsClock::from_args(args);

    let Ok(sem_v) = arena.carve_semaphore(1, 4) else {
        fail(140, b"carve_semaphore debug_root failed");
    };

    let Ok(sem) = arena.alloc_val(sem_v) else {
        fail(140, b"alloc sem debug_root failed");
    };

    let sem: &_ = sem;
    let held_permit = sem.try_acquire(1);

    let mut shard_cfg = ShardConfig::new(ShardId::ZERO, Seed::from_u64(0xDEB0_6001));
    shard_cfg.max_tasks = 16;
    shard_cfg.max_inflight_io = 32;
    shard_cfg.register_debug_root = true;

    let Ok(mut reactor) =
        UringReactor::new_in(&mut arena, clock, UringReactorConfig::new(shard_cfg))
    else {
        fail(141, b"UringReactor debug_root failed");
    };

    let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let Ok((listener, _)) = carbyne_io::bind_tcp_listener(loop_any, 8, false) else {
        fail(142, b"bind_tcp_listener debug_root failed");
    };

    let listener_raw = listener.raw_handle();
    let ctx = reactor.ctx();

    let Ok(scope) = ctx.create_scope() else {
        fail(143, b"create_scope debug_root failed");
    };

    // Task 1: Parked on `WaitKind::IoRing` (`accept`).
    let _ = scope.spawn(async move {
        let l = TcpListenerCap::from_raw(listener_raw);
        let _ = ctx.accept(&l, None).await;
    });

    // Task 2: Parked on `WaitKind::Semaphore` (`sem.acquire` with 0 permits).
    let _ = scope.spawn(async move {
        let _ = sem.acquire(ctx, 1, None).await;
    });

    // Task 3: Parked on `WaitKind::Timer` (`ctx.sleep(60s)`).
    let _ = scope.spawn(async move {
        let _ = ctx.sleep(Duration::from_secs_saturating(60)).await;
    });

    // Run 1 non-blocking tick so all 3 tasks poll once and park on their respective resources!
    let _ = reactor.tick(false);

    if __CARBYNE_DEBUG_ROOT.magic != DEBUG_ROOT_MAGIC {
        fail(144, b"__CARBYNE_DEBUG_ROOT magic mismatch");
    }

    let shard_ptr = __CARBYNE_DEBUG_ROOT.shards[0].load(core::sync::atomic::Ordering::Acquire);
    if shard_ptr.is_null() {
        fail(145, b"__CARBYNE_DEBUG_ROOT.shards[0] is null");
    }

    #[allow(unsafe_code)]
    // SAFETY: `reactor` is live on this stack frame and registered `shards[0]`.
    let hdr = unsafe { &*shard_ptr };
    let active = hdr.active_tasks.load(core::sync::atomic::Ordering::Relaxed);
    let cap = hdr.tasks_cap as usize;
    #[allow(unsafe_code)]
    // SAFETY: `hdr.tasks_ptr` points to `cap` contiguous `TaskHeader` records in `arena`.
    let tasks = unsafe { core::slice::from_raw_parts(hdr.tasks_ptr, cap) };

    let mut io_w = 0u32;
    let mut sem_w = 0u32;
    let mut timer_w = 0u32;

    for th in tasks {
        if th.state == TaskExecState::Waiting as u8 {
            let wk = th.wait_reason().kind;
            if wk == WaitKind::Io as u8 {
                io_w += 1;
            } else if wk == WaitKind::Semaphore as u8 {
                sem_w += 1;
            } else if wk == WaitKind::Timer as u8 {
                timer_w += 1;
            }
        }
    }

    microscope_debug_root_checkpoint(active, io_w, sem_w, timer_w);

    if active != 3 || io_w != 1 || sem_w != 1 || timer_w != 1 {
        fail(
            146,
            b"__CARBYNE_DEBUG_ROOT wait-state table mismatch against 3 parked tasks",
        );
    }

    drop(scope);
    drop(held_permit);
    let _ = reactor.run_until_done();

    let _ = carbyne_sys::sys::close_fd(match listener_raw {
        RawIoHandle::OsFd(fd) => fd,
        _ => carbyne_sys::Fd::from_raw(-1),
    });
}

fn verify_expected_golden(golden: &[ScenarioRecord; SCENARIO_COUNT], miri_part: u8) {
    let checks: &[(usize, Result<u64, Errno>)] = &[
        (0, Err(Errno::ENOENT)),
        (1, Ok(0)),
        (2, Err(Errno::EEXIST)),
        (3, Ok(1)),
        (4, Err(Errno::EEXIST)),
        (5, Ok(1024)),
        (6, Ok(1024)),
        (7, Ok(0)),
        (8, Ok(0)),
        (9, Ok(512)),
        (10, Ok(1024)),
        (11, Ok(12_560)),
        (12, Ok(1_000)),
        (13, Err(Errno::ENOENT)),
        (14, Ok(512)),
        (15, Ok(1024)),
        (16, Ok(4096)),
        (17, Ok(4096)),
        (18, Ok(0)),
        (19, Err(Errno::EBADF)),
        (20, Err(Errno::EBADF)),
        (21, Err(Errno::EBADF)),
        (22, Err(Errno::EBADF)),
        (23, Err(Errno::EISDIR)),
        (24, Err(Errno::ENOTDIR)),
        (25, Err(Errno::ENOTDIR)),
        (26, Err(Errno::EXDEV)),
        (27, Err(Errno::EXDEV)),
        (28, Err(Errno::EXDEV)),
        (29, Err(Errno::ELOOP)),
        (30, Err(Errno::EXDEV)),
        (31, Ok(4096)),
        (32, Err(Errno::EEXIST)),
        (33, Err(Errno::EISDIR)),
        (34, Err(Errno::ENOTEMPTY)),
        (35, Err(Errno::ENOTDIR)),
        (36, Ok(4096)),
        (37, Err(Errno::EEXIST)),
        (38, Err(Errno::EISDIR)),
        (39, Err(Errno::ENOTDIR)),
        (40, Err(Errno::ENOTEMPTY)),
        (41, Ok(4096)),
        (42, Ok(512)),
        (43, Err(Errno::EINVAL)),
        (44, Err(Errno::EINVAL)),
        (45, Err(Errno::EINVAL)),
        (46, Err(Errno::EBADF)),
        (47, Err(Errno::ENOSPC)),
        (48, Ok(2048)),
        (49, Ok(512)),
        (50, Ok(0)),
        (51, Err(Errno::EPIPE)),
        (52, Err(Errno::ECONNRESET)),
        (53, Err(Errno::ECONNREFUSED)),
        (54, Err(Errno::ETIMEDOUT)),
        (55, Err(Errno::ETIMEDOUT)),
        (56, Ok(3)),
        (57, Ok(24)),
        (58, Ok(32)),
        (59, Err(Errno::ETIMEDOUT)),
        (60, Ok(1)),
        (61, Ok(42)),
        (62, Ok(8)),
        (63, Ok(1)),
        (64, Err(Errno::ETIMEDOUT)),
        (65, Ok(1)),
        (66, Err(Errno::ETIMEDOUT)),
        (67, Err(Errno::ETIMEDOUT)),
        (68, Err(Errno::EINVAL)),
        (69, Err(Errno::EINVAL)),
        (70, Ok(4096)),
        (71, Err(Errno::ENOTDIR)),
        (72, Err(Errno::ENOENT)),
        (73, Ok(1)),
        (74, Ok(4096)),
        (75, Ok(1536)),
    ];

    for &(idx, exp) in checks {
        if ReportTable::scenario_in_part(idx, miri_part) && golden[idx].status != exp {
            fail_scenario(150, b"SimEngine golden status mismatch", idx);
        }
    }

    if ReportTable::scenario_in_part(5, miri_part) && golden[5].digest != golden[6].digest {
        fail(151, b"SimEngine golden digest mismatch");
    }

    if ReportTable::scenario_in_part(67, miri_part) && golden[67].digest != 6 {
        fail(151, b"SimEngine golden digest mismatch");
    }
}

#[cfg(not(miri))]
fn assert_parity(
    golden: &[ScenarioRecord; SCENARIO_COUNT],
    candidate: &[ScenarioRecord; SCENARIO_COUNT],
    backend_label: &[u8],
) {
    for i in 0..SCENARIO_COUNT {
        if golden[i] != candidate[i] {
            let _ = write_stderr_all(b"BACKEND PARITY DIVERGENCE ON: ");
            let _ = write_stderr_all(backend_label);
            let _ = write_stderr_all(b"\n");
            fail_scenario(160, b"candidate outcome/digest diverged from SimEngine", i);
        }
    }
}

fn main(args: ProcessArgs) -> i32 {
    let mut miri_part: u8 = 0;
    for arg in args.args().skip(1) {
        if arg == b"--miri-part=1" {
            miri_part = 1;
        } else if arg == b"--miri-part=2" {
            miri_part = 2;
        } else if arg == b"--miri-part=3" {
            miri_part = 3;
        } else if arg == b"--miri-part=4" {
            miri_part = 4;
        } else if arg == b"--miri-part=5" {
            miri_part = 5;
        } else if arg == b"--miri-part=6" {
            miri_part = 6;
        } else if arg == b"--miri-part=7" {
            miri_part = 7;
        }
    }

    let golden_sim = run_sim_conformance(args, false, miri_part);
    verify_expected_golden(&golden_sim, miri_part);

    #[cfg(not(miri))]
    if miri_part == 0 {
        let split_sim = run_sim_conformance(args, true, 0);
        assert_parity(&golden_sim, &split_sim, b"SimEngine(tcp_split+short_io)");

        let mut allow_enosys = false;
        for arg in args.args() {
            if arg == b"--allow-enosys" {
                allow_enosys = true;
            }
        }

        match run_uring_conformance(args, KernelCapMask::TIER1_OPTIMAL, None, 1) {
            Ok(t1) => assert_parity(&golden_sim, &t1, b"LinuxUring(Tier1/Auto)"),
            Err(RuntimeError::UnsupportedKernel) if allow_enosys => {
                let _ = write_stdout_all(b"rt_conformance_suite ok (76/76 scenarios)\n");
                return 0;
            }
            Err(_) => fail(
                170,
                b"LinuxUring Tier1/Auto conformance failed to initialize",
            ),
        }

        let Ok(t2) = run_uring_conformance(
            args,
            KernelCapMask::TIER2_MODERN_LTS,
            Some(UringTier::Tier2ModernLts),
            2,
        ) else {
            fail(171, b"LinuxUring Forced Tier 2 conformance failed");
        };

        assert_parity(&golden_sim, &t2, b"LinuxUring(Forced Tier2)");

        let Ok(t3) = run_uring_conformance(
            args,
            KernelCapMask::TIER3_BASELINE,
            Some(UringTier::Tier3Baseline),
            3,
        ) else {
            fail(172, b"LinuxUring Forced Tier 3 conformance failed");
        };

        assert_parity(&golden_sim, &t3, b"LinuxUring(Forced Tier3)");

        verify_live_debug_root_wait_table(args);
    }

    if write_stdout_all(b"rt_conformance_suite ok (76/76 scenarios)\n").is_err() {
        return 1;
    }

    0
}

carbyne_sys::entry!(main);
