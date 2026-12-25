//! Shared 79-scenario backend-agnostic async conformance state machine and `SimEngine` oracle.

use core::cell::Cell;

use carbyne_alloc::{Align, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
use carbyne_io::{
    DirCap, FileCap, IoPool, RawIoHandle, ShardId, ShutdownHow, Submission, TcpConn,
    TcpListenerCap, UdpSock,
};
use carbyne_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use carbyne_path::{
    FallocateMode, FileMode, LeafName, OpenFlags, OpenHow, RenameFlags, ResolveFlags, UnlinkFlags,
};
use carbyne_rand::Seed;
use carbyne_runtime::ArenaRuntimeExt;
use carbyne_runtime::sync::{Gate, LocalChannel, LocalMutex, Semaphore};
use carbyne_runtime::{Either, ShardCtx, race};
use carbyne_sim::{RunOutcome, SimConfig, SimEngine, SwarmProfile};
use carbyne_sys::{ErrorKind, OsError, ProcessArgs, write_stderr_all};
use carbyne_time::Duration;

fn leaf(s: &core::ffi::CStr) -> LeafName<'_> {
    LeafName::from_cstr(s).unwrap_or_else(|| fail(12, b"invalid leaf name"))
}

pub(crate) const SCENARIO_COUNT: usize = 79;
/// A loopback address where nothing listens.
pub(crate) const CLOSED_UDP_PORT: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1));
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScenarioRecord {
    pub(crate) populated: bool,
    pub(crate) status: Result<u64, ErrorKind>,
    pub(crate) digest: u64,
}

impl ScenarioRecord {
    pub(crate) const EMPTY: Self = Self {
        populated: false,
        status: Ok(0),
        digest: 0,
    };
}

pub(crate) struct ReportTable {
    pub(crate) slots: [Cell<ScenarioRecord>; SCENARIO_COUNT],
}

impl ReportTable {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { Cell::new(ScenarioRecord::EMPTY) }; SCENARIO_COUNT],
        }
    }

    pub(crate) fn record(&self, idx: usize, status: Result<u64, OsError>, digest: u64) {
        let Some(slot) = self.slots.get(idx) else {
            fail(10, b"scenario index out of bounds");
        };

        if slot.get().populated {
            fail(11, b"duplicate scenario index recorded");
        }

        slot.set(ScenarioRecord {
            populated: true,
            status: status.map_err(OsError::kind),
            digest,
        });
    }

    const fn scenario_in_part(idx: usize, miri_part: u8) -> bool {
        match miri_part {
            1 => idx <= 18,
            2 => (idx >= 48 && idx <= 51) || idx == 57,
            3 => idx >= 36 && idx < 48,
            4 => (idx >= 58 && idx < 68) || idx >= 76,
            5 => idx >= 19 && idx <= 35,
            6 => idx >= 52 && idx <= 56,
            7 => idx >= 68 && idx < 76,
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
    pub(crate) fn snapshot(&self) -> [ScenarioRecord; SCENARIO_COUNT] {
        self.snapshot_for_part(0)
    }
}

/// Pre-allocated network socket bundle supplied identically by `SimNet` or Linux OS syscalls
/// so the 68-scenario async state machine contains zero backend-specific `#[cfg]` branches.
pub(crate) struct HarnessEnv<'a> {
    pub(crate) ctx: ShardCtx<'a>,
    pub(crate) io_pool: &'a IoPool<'a>,
    pub(crate) root_dir: &'a DirCap,
    pub(crate) quota_dir: &'a DirCap,
    pub(crate) sem: &'a Semaphore<'a>,
    pub(crate) gate: &'a Gate<'a>,
    pub(crate) mutex: &'a LocalMutex<'a, u64>,
    pub(crate) chan: &'a LocalChannel<'a, u64>,
    pub(crate) listener_main: TcpListenerCap,
    pub(crate) addr_main: SocketAddr,
    pub(crate) dead_listener: TcpListenerCap,
    pub(crate) dead_addr: SocketAddr,
    pub(crate) clients: [Option<TcpConn>; 8],
    pub(crate) udp_a: UdpSock,
    pub(crate) udp_a_addr: SocketAddr,
    pub(crate) udp_b: UdpSock,
    pub(crate) udp_b_addr: SocketAddr,
    /// Connected to `udp_b`.
    pub(crate) udp_conn: UdpSock,
    /// Connected to [`CLOSED_UDP_PORT`].
    pub(crate) udp_refused: UdpSock,
    pub(crate) bad_file: FileCap,
}

#[cold]
#[inline(never)]
pub(crate) fn fail(code: i32, msg: &[u8]) -> ! {
    let _ = write_stderr_all(b"rt_conformance_suite FAIL: ");
    let _ = write_stderr_all(msg);
    let _ = write_stderr_all(b"\n");
    carbyne_prop::fail_exit("rt_conformance_suite", code)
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
    carbyne_prop::fail_exit("rt_conformance_suite", code)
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

pub(crate) fn map_mem(bytes: usize, args: ProcessArgs) -> MemoryMap {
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

pub(crate) async fn execute_68_scenarios<'a>(
    mut env: HarnessEnv<'a>,
    report: &'a ReportTable,
    miri_part: u8,
) {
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
                .mkdir_at(root, leaf(c"sub"), FileMode::PRIVATE_DIR, buf, None)
                .await;
            buf = b;
            report.record(1, r01.map(|()| 0), 0);

            // S02: `mkdir_at("sub")` duplicate -> `AlreadyExists`
            let (r02, b) = ctx
                .mkdir_at(root, leaf(c"sub"), FileMode::PRIVATE_DIR, buf, None)
                .await;
            buf = b;
            report.record(2, r02.map(|()| 0), 0);

            let (sub_res, b) = ctx
                .open_dir_at(root, b"sub", OpenHow::open_dir(), buf, None)
                .await;
            buf = b;
            let Ok(sub_dir) = sub_res else {
                fail_scenario(21, b"open_dir_at sub failed", 3);
            };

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
            report.record(5, r05.map(|()| 1024).map_err(|e| e.err), exp_digest_1k);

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
            report.record(9, r09.map(|()| 512).map_err(|e| e.err), 0);

            // S10: `read_at(1024, 1024B)` across sparse zero hole -> `Ok(1024)` + zero digest
            let (r10, d10, b) = read_exact_digest(ctx, &file_a, 1024, 1024, buf).await;
            buf = b;
            report.record(10, r10.map(|n| n as u64), d10);

            // S11: `stat_at(&sub_dir, "a.bin")` -> `Ok(12560)` (`is_regular() && !is_dir()`)
            let (r11, b) = ctx.stat_at(&sub_dir, leaf(c"a.bin"), buf, None).await;
            buf = b;
            let s11 = r11.map(|st| {
                u64::from(st.is_file()) * 10_000 + u64::from(st.is_dir()) * 1_000 + st.size
            });

            report.record(11, s11, 0);

            // S12: `stat_at(root, "sub")` -> `Ok(1000)` (`is_dir() && !is_regular()`)
            let (r12, b) = ctx.stat_at(root, leaf(c"sub"), buf, None).await;
            buf = b;
            let s12 = r12.map(|st| u64::from(st.is_dir()) * 1_000 + u64::from(st.is_file()));
            report.record(12, s12, 0);

            // S13: `stat_at(&sub_dir, "nope")` -> `NotFound`
            let (r13, b) = ctx.stat_at(&sub_dir, leaf(c"nope"), buf, None).await;
            buf = b;
            report.record(13, r13.map(|st| st.size), 0);

            // S14: `ftruncate(&file_a, 512)` shrink -> `Ok(512)`
            let f14 = ctx.ftruncate(&file_a, 512, None).await;
            let (st14, b) = ctx.stat_at(&sub_dir, leaf(c"a.bin"), buf, None).await;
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
            let (st16, b) = ctx.stat_at(&sub_dir, leaf(c"a.bin"), buf, None).await;
            buf = b;
            report.record(16, fa16.and_then(|()| st16.map(|s| s.size)), 0);

            // S17: `fallocate(&file_a, FALLOC_FL_KEEP_SIZE=1, 4096, 4096)` keep size -> `Ok(4096)`
            let fa17 = ctx
                .fallocate(&file_a, FallocateMode::KEEP_SIZE, 4096, 4096, None)
                .await;
            let (st17, b) = ctx.stat_at(&sub_dir, leaf(c"a.bin"), buf, None).await;
            buf = b;
            report.record(17, fa17.and_then(|()| st17.map(|s| s.size)), 0);

            // S18: `fsync` + `fdatasync` + `fsync_dir` -> `Ok(0)`
            let fs1 = ctx.fsync(&file_a, false, None).await;
            let fs2 = ctx.fsync(&file_a, true, None).await;
            let fs3 = ctx.fsync_dir(root, None).await;
            report.record(18, fs1.and(fs2).and(fs3).map(|()| 0), 0);
            let _ = ctx.close_raw(file_a.into_raw(), None).await;
            let _ = ctx.close_raw(sub_dir.into_raw(), None).await;
        }

        if miri_part == 3 || miri_part == 5 {
            let (_, b) = ctx
                .mkdir_at(root, leaf(c"sub"), FileMode::PRIVATE_DIR, buf, None)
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

            // S33: `unlink_at("sub", flags=0)` directory without `REMOVEDIR` -> `IsADirectory`
            let (r33, b) = ctx
                .unlink_at(root, leaf(c"sub"), UnlinkFlags::NONE, buf, None)
                .await;
            buf = b;
            report.record(33, r33.map(|()| 0), 0);

            // S34: `unlink_at("sub", REMOVEDIR)` non-empty directory -> `DirectoryNotEmpty`
            let (r34, b) = ctx
                .unlink_at(root, leaf(c"sub"), UnlinkFlags::REMOVEDIR, buf, None)
                .await;
            buf = b;
            report.record(34, r34.map(|()| 0), 0);

            // S35: `unlink_at(&sub_dir, "a.bin", REMOVEDIR)` regular file with `REMOVEDIR` -> `NotADirectory`
            let (sub_res2, b) = ctx
                .open_dir_at(root, b"sub", OpenHow::open_dir(), buf, None)
                .await;
            buf = b;
            let Ok(sub_dir2) = sub_res2 else {
                fail_scenario(21, b"open_dir_at sub failed", 35);
            };
            let (r35, b) = ctx
                .unlink_at(&sub_dir2, leaf(c"a.bin"), UnlinkFlags::REMOVEDIR, buf, None)
                .await;
            buf = b;
            let _ = ctx.close_raw(sub_dir2.into_raw(), None).await;
            report.record(35, r35.map(|()| 0), 0);
        }

        if run_vfs_3 {
            let (sub_res3, b) = ctx
                .open_dir_at(root, b"sub", OpenHow::open_dir(), buf, None)
                .await;
            buf = b;
            let Ok(sub_dir3) = sub_res3 else {
                fail_scenario(21, b"open_dir_at sub failed", 36);
            };

            // S36: `rename_at(&sub_dir3, "a.bin", &sub_dir3, "b.bin", NONE)` + verify `a.bin` `NotFound` -> `Ok(4096)`
            let (rn36, b) = ctx
                .rename_at(
                    &sub_dir3,
                    leaf(c"a.bin"),
                    &sub_dir3,
                    leaf(c"b.bin"),
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            let (old_st, b) = ctx.stat_at(&sub_dir3, leaf(c"a.bin"), buf, None).await;
            buf = b;
            let (new_st, b) = ctx.stat_at(&sub_dir3, leaf(c"b.bin"), buf, None).await;
            buf = b;

            let s36 = match (rn36, old_st, new_st) {
                (Ok(()), Err(e), Ok(st)) if e.kind() == ErrorKind::NotFound => Ok(st.size),
                (Err(e), _, _) => Err(e),
                _ => Err(OsError::from_sim(ErrorKind::Io)),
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
                .mkdir_at(root, leaf(c"sub2"), FileMode::PRIVATE_DIR, buf, None)
                .await;
            buf = b;

            // S37: `rename_at` with `NOREPLACE` onto existing `sub/c.bin` -> `AlreadyExists`
            let (r37, b) = ctx
                .rename_at(
                    &sub_dir3,
                    leaf(c"b.bin"),
                    &sub_dir3,
                    leaf(c"c.bin"),
                    RenameFlags::NOREPLACE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(37, r37.map(|()| 0), 0);

            // S38: `rename_at` regular file `sub/b.bin` onto existing directory `sub2` -> `IsADirectory`
            let (r38, b) = ctx
                .rename_at(
                    &sub_dir3,
                    leaf(c"b.bin"),
                    root,
                    leaf(c"sub2"),
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(38, r38.map(|()| 0), 0);

            // S39: `rename_at` directory `sub2` onto existing regular file `sub/b.bin` -> `NotADirectory`
            let (r39, b) = ctx
                .rename_at(
                    root,
                    leaf(c"sub2"),
                    &sub_dir3,
                    leaf(c"b.bin"),
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(39, r39.map(|()| 0), 0);

            // S40: `rename_at` directory `sub2` onto non-empty directory `sub` -> `DirectoryNotEmpty`
            let (r40, b) = ctx
                .rename_at(
                    root,
                    leaf(c"sub2"),
                    root,
                    leaf(c"sub"),
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            report.record(40, r40.map(|()| 0), 0);

            // S41: `rename_at(&sub_dir3, "b.bin", &sub_dir3, "c.bin", NONE)` atomic file overwrite -> `Ok(4096)`
            let (rn41, b) = ctx
                .rename_at(
                    &sub_dir3,
                    leaf(c"b.bin"),
                    &sub_dir3,
                    leaf(c"c.bin"),
                    RenameFlags::NONE,
                    buf,
                    None,
                )
                .await;
            buf = b;
            let (st41, b) = ctx.stat_at(&sub_dir3, leaf(c"c.bin"), buf, None).await;
            buf = b;
            let _ = ctx.close_raw(sub_dir3.into_raw(), None).await;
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
                .map_err(|_| OsError::from_sim(ErrorKind::InvalidInput));
            report.record(44, r44, 0);

            let _ = buf.resize_zeroed(4096);
            let r45 = match buf.slice(1..4096) {
                Ok(sl) => {
                    let res = Submission::write_at(&direct_cap, 0, 4095, sl.as_ptr().addr())
                        .map(|_| 1u64)
                        .map_err(|_| OsError::from_sim(ErrorKind::InvalidInput));
                    buf = sl.into_inner();
                    res
                }
                Err((_, recovered)) => {
                    buf = recovered;
                    Err(OsError::from_sim(ErrorKind::InvalidInput))
                }
            };

            report.record(45, r45, 0);
            let _ = ctx.close_raw(direct_cap.into_raw(), None).await;

            // S46: `read_at` on closed/invalid `BadHandle` handle -> `BadHandle`
            let (r46, b) = ctx.read_at(&env.bad_file, 0, buf, None).await;
            buf = b;
            report.record(46, r46.map(|n| n as u64), 0);

            // S47: Quota-bounded / 64K `tmpfs` storage exhaustion -> `NoSpace`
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
            let mut s47_res: Result<u64, OsError> = Ok(0);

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
                    leaf(c"quota_fill.bin"),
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

        // S50 + S51 client side: `shutdown(Write)` then attempt `send_some` -> `BrokenPipe`.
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
        // S52: Abortive TCP close with unread RX bytes -> peer `recv_some` observes `ConnectionReset`.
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

        // S53: `connect` to closed listener port -> `ConnectionRefused`.
        let _ = ctx.close_raw(env.dead_listener.into_raw(), None).await;
        let Some(cli_refused) = env.clients[2].take() else {
            fail_scenario(49, b"missing cli_refused", 53);
        };

        let r53 = ctx.connect(&cli_refused, env.dead_addr, None).await;
        report.record(53, r53.map(|()| 0), 0);
        let _ = ctx.close_raw(cli_refused.into_raw(), None).await;

        // S54: `accept` with 5 ms `Deadline` on idle listener -> `TimedOut`.
        let dl54 = ctx.deadline_in(Duration::from_millis_saturating(5));
        let r54 = ctx.accept(&env.listener_main, Some(dl54)).await;
        report.record(54, r54.map(|_| 1), 0);

        // S55: `recv_some` with 5 ms `Deadline` on idle established TCP socket -> `TimedOut`.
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

            let h = decode_accepted_handle(is_virt_l, raw_v);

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

        // S59: UDP `recv_from` with 5 ms `Deadline` on idle UDP socket -> `TimedOut`.
        let Some(urx_idle) = pool.acquire_one() else {
            fail_scenario(62, b"acquire urx_idle failed", 59);
        };

        let dl59 = ctx.deadline_in(Duration::from_millis_saturating(5));
        let (r59, urx_idle2) = ctx.recv_from(&env.udp_b, urx_idle, Some(dl59)).await;
        drop(urx_idle2);
        report.record(59, r59.map(|n| n as u64), 0);

        // S76: a connected UDP socket sends without an address, and its peer can answer.
        let (Some(mut b1), Some(b2)) = (pool.acquire_one(), pool.acquire_one()) else {
            fail_scenario(75, b"acquire connected buffers failed", 76);
        };

        let _ = b1.put_slice(b"ping");
        let (sent, b1) = ctx.send_connected(&env.udp_conn, b1, None).await;
        let (got, mut b2) = ctx.recv_from_peer(&env.udp_b, b2, None).await;
        let (Ok(4), Ok((4, conn_addr))) = (sent, got) else {
            fail_scenario(76, b"connected send failed", 76);
        };

        b2.clear();
        let _ = b2.put_slice(b"connected-reply");
        let (_, b2) = ctx.send_to(&env.udp_b, conn_addr, b2, None).await;
        let (r76, b1) = ctx.recv_from_peer(&env.udp_conn, b1, None).await;
        report.record(
            76,
            r76.map(|(n, from)| if from == env.udp_b_addr { n as u64 } else { 0 }),
            fnv1a(b1.as_slice()),
        );

        // S77: it never sees a datagram from anyone else.
        let (sent, b2) = ctx.send_to(&env.udp_a, conn_addr, b2, None).await;
        if sent != Ok(15) {
            fail_scenario(77, b"stranger send failed", 77);
        }

        let dl77 = ctx.deadline_in(Duration::from_millis_saturating(5));
        let (r77, b1) = ctx.recv_from(&env.udp_conn, b1, Some(dl77)).await;
        report.record(77, r77.map(|n| n as u64), 0);

        // S78: a closed port reports back at once.
        let (sent, b2) = ctx.send_connected(&env.udp_refused, b2, None).await;
        if sent != Ok(15) {
            fail_scenario(78, b"send to closed port failed", 78);
        }

        let (r78, b1) = ctx.recv_from(&env.udp_refused, b1, None).await;
        report.record(78, r78.map(|n| n as u64), 0);
        drop((b1, b2));

        let _ = ctx.close_raw(env.udp_conn.into_raw(), None).await;
        let _ = ctx.close_raw(env.udp_refused.into_raw(), None).await;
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
            Either::Left(_) => Err(OsError::from_sim(ErrorKind::TimedOut)),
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
            .map_err(|_| OsError::from_sim(ErrorKind::TimedOut));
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
            .map_err(|_| OsError::from_sim(ErrorKind::TimedOut));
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
            .map_err(|_| OsError::from_sim(ErrorKind::TimedOut));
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
                .mkdir_at(root, leaf(c"sub"), FileMode::PRIVATE_DIR, vbuf, None)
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

        let (sub4_res, b) = ctx
            .open_dir_at(root, b"sub", OpenHow::open_dir(), vbuf, None)
            .await;
        vbuf = b;
        let Ok(sub_dir4) = sub4_res else {
            fail_scenario(72, b"open_dir_at sub for S68..S75 failed", 68);
        };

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
        let (st70, b) = ctx.stat_at(&sub_dir4, leaf(c"punch.bin"), vbuf, None).await;
        let (_, dg70, b) = read_exact_digest(ctx, &punch_f, 0, 4096, b).await;
        vbuf = b;
        let _ = ctx.close_raw(punch_f.into_raw(), None).await;
        let (_, b) = ctx
            .unlink_at(&sub_dir4, leaf(c"punch.bin"), UnlinkFlags::NONE, vbuf, None)
            .await;
        vbuf = b;
        report.record(70, r70.and_then(|()| st70.map(|s| s.size)), dg70);

        // S71: `open_file_at("sub/c.bin/", read_only)` trailing slash on regular file -> `NotADirectory`
        let (r71, b) = ctx
            .open_file_at(root, b"sub/c.bin/", OpenHow::read_only(), None, vbuf, None)
            .await;
        vbuf = b;
        report.record(71, r71.map(|_| 1), 0);

        // S72: `LeafName::new(b"")` rejected at construction + `stat_at(root, "missing_s72")` -> `NotFound`
        if LeafName::from_cstr(c"").is_some() || LeafName::from_cstr(c"a/b").is_some() {
            fail_scenario(74, b"LeafName failed to reject empty or slash path", 72);
        }
        let (res72, b) = ctx.stat_at(root, leaf(c"missing_s72"), vbuf, None).await;
        vbuf = b;
        report.record(72, res72.map(|st| st.size), 0);

        // S73: `fstat_dir(root)` -> `Ok(1)` (`is_dir() == true`)
        let (res73, b) = ctx.fstat_dir(root, vbuf, None).await;
        vbuf = b;
        report.record(73, res73.map(|st| u64::from(st.is_dir())), 0);

        // S74: `stat_at` on confined symlink `sym_c -> sub/c.bin` is always NOFOLLOW (`is_symlink()`),
        // while `open_file_at` + `fstat` follows to regular file (`is_file()`, 4096).
        let (st_nf, b) = ctx.stat_at(root, leaf(c"sym_c"), vbuf, None).await;
        vbuf = b;
        let nf_is_sym = st_nf.is_ok_and(carbyne_io::FileStat::is_symlink);
        let (f_sym, b) = ctx
            .open_file_at(root, b"sym_c", OpenHow::read_only(), None, vbuf, None)
            .await;
        vbuf = b;
        let s74 = match f_sym {
            Ok(f) => {
                let (st_f, b) = ctx.fstat(&f, vbuf, None).await;
                vbuf = b;
                let _ = ctx.close_raw(f.into_raw(), None).await;
                match st_f {
                    Ok(sf) if sf.is_file() && nf_is_sym => Ok(sf.size),
                    Ok(_) => Err(OsError::from_sim(ErrorKind::InvalidInput)),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        };

        report.record(74, s74, 0);

        // S75: `rename_at` with `EXCHANGE` atomically exchanging `sub/ex1` (512B) & `sub/ex2` (1024B)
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
            .rename_at(
                &sub_dir4,
                leaf(c"ex1"),
                &sub_dir4,
                leaf(c"ex2"),
                RenameFlags::EXCHANGE,
                vbuf,
                None,
            )
            .await;
        vbuf = b;
        let (st_ex1, b) = ctx.stat_at(&sub_dir4, leaf(c"ex1"), vbuf, None).await;
        vbuf = b;
        let (st_ex2, b) = ctx.stat_at(&sub_dir4, leaf(c"ex2"), vbuf, None).await;
        vbuf = b;
        let (_, b) = ctx
            .unlink_at(&sub_dir4, leaf(c"ex1"), UnlinkFlags::NONE, vbuf, None)
            .await;
        let (_, b) = ctx
            .unlink_at(&sub_dir4, leaf(c"ex2"), UnlinkFlags::NONE, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(&sub_dir4, leaf(c"c.bin"), UnlinkFlags::NONE, b, None)
            .await;
        let _ = ctx.close_raw(sub_dir4.into_raw(), None).await;
        let (_, b) = ctx
            .unlink_at(root, leaf(c"sub"), UnlinkFlags::REMOVEDIR, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, leaf(c"sub2"), UnlinkFlags::REMOVEDIR, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, leaf(c"sym_out"), UnlinkFlags::NONE, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, leaf(c"sym_in"), UnlinkFlags::NONE, b, None)
            .await;
        let (_, b) = ctx
            .unlink_at(root, leaf(c"sym_c"), UnlinkFlags::NONE, b, None)
            .await;
        drop(b);

        let s75 = match (rx75, st_ex1, st_ex2) {
            (Ok(()), Ok(s1), Ok(s2)) if s1.size == 1024 && s2.size == 512 => Ok(s1.size + s2.size),
            (Err(e), _, _) => Err(e),
            _ => Err(OsError::from_sim(ErrorKind::Io)),
        };

        report.record(75, s75, 0);
    }
}

fn decode_accepted_handle(is_virt: bool, raw_v: u32) -> RawIoHandle {
    if is_virt {
        return RawIoHandle::unpack_virtual_u32(raw_v);
    }
    #[cfg(target_os = "linux")]
    {
        use carbyne_sys::os::linux::FromRawFd;
        #[allow(clippy::cast_possible_wrap)]
        RawIoHandle::OsFd(carbyne_sys::Fd::from_raw_fd(raw_v as i32))
    }
    #[cfg(target_vendor = "apple")]
    {
        use carbyne_sys::os::darwin::FromRawFd;
        #[allow(clippy::cast_possible_wrap)]
        RawIoHandle::OsFd(carbyne_sys::Fd::from_raw_fd(raw_v as i32))
    }
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        RawIoHandle::unpack_virtual_u32(raw_v)
    }
}

async fn read_exact_digest<'a>(
    ctx: ShardCtx<'a>,
    file: &FileCap,
    offset: u64,
    want: usize,
    mut buf: carbyne_io::IoBuf<'a>,
) -> (Result<usize, OsError>, u64, carbyne_io::IoBuf<'a>) {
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
) -> (Result<(), OsError>, u64, carbyne_io::IoBuf<'a>) {
    let mut filled = 0usize;
    let mut hash = FNV_OFFSET;
    while filled < want {
        let rem = want - filled;
        // Ensure we never over-consume bytes belonging to the NEXT framed message on the same TCP stream!
        let req_len = rem.min(buf.capacity());
        let sl = match buf.slice_mut(0..req_len) {
            Ok(s) => s,
            Err((_, recovered)) => {
                return (
                    Err(OsError::from_sim(ErrorKind::InvalidInput)),
                    0,
                    recovered,
                );
            }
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
            Ok(0) => return (Err(OsError::from_sim(ErrorKind::BrokenPipe)), 0, buf),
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

pub(crate) fn run_sim_conformance(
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

    let (Ok(udp_conn), Ok(udp_refused)) = (
        engine.socket_factory(0).connect_udp(udp_b_addr),
        engine.socket_factory(0).connect_udp(CLOSED_UDP_PORT),
    ) else {
        fail(97, b"SimSocketFactory::connect_udp failed");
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
        udp_conn,
        udp_refused,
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

pub(crate) fn verify_expected_golden(golden: &[ScenarioRecord; SCENARIO_COUNT], miri_part: u8) {
    let checks: &[(usize, Result<u64, ErrorKind>)] = &[
        (0, Err(ErrorKind::NotFound)),
        (1, Ok(0)),
        (2, Err(ErrorKind::AlreadyExists)),
        (3, Ok(1)),
        (4, Err(ErrorKind::AlreadyExists)),
        (5, Ok(1024)),
        (6, Ok(1024)),
        (7, Ok(0)),
        (8, Ok(0)),
        (9, Ok(512)),
        (10, Ok(1024)),
        (11, Ok(12_560)),
        (12, Ok(1_000)),
        (13, Err(ErrorKind::NotFound)),
        (14, Ok(512)),
        (15, Ok(1024)),
        (16, Ok(4096)),
        (17, Ok(4096)),
        (18, Ok(0)),
        (19, Err(ErrorKind::BadHandle)),
        (20, Err(ErrorKind::BadHandle)),
        (21, Err(ErrorKind::BadHandle)),
        (22, Err(ErrorKind::BadHandle)),
        (23, Err(ErrorKind::IsADirectory)),
        (24, Err(ErrorKind::NotADirectory)),
        (25, Err(ErrorKind::NotADirectory)),
        (26, Err(ErrorKind::NotCapable)),
        (27, Err(ErrorKind::NotCapable)),
        (28, Err(ErrorKind::NotCapable)),
        (29, Err(ErrorKind::TooManySymlinks)),
        (30, Err(ErrorKind::NotCapable)),
        (31, Ok(4096)),
        (32, Err(ErrorKind::AlreadyExists)),
        (33, Err(ErrorKind::IsADirectory)),
        (34, Err(ErrorKind::DirectoryNotEmpty)),
        (35, Err(ErrorKind::NotADirectory)),
        (36, Ok(4096)),
        (37, Err(ErrorKind::AlreadyExists)),
        (38, Err(ErrorKind::IsADirectory)),
        (39, Err(ErrorKind::NotADirectory)),
        (40, Err(ErrorKind::DirectoryNotEmpty)),
        (41, Ok(4096)),
        (42, Ok(512)),
        (43, Err(ErrorKind::InvalidInput)),
        (44, Err(ErrorKind::InvalidInput)),
        (45, Err(ErrorKind::InvalidInput)),
        (46, Err(ErrorKind::BadHandle)),
        (47, Err(ErrorKind::NoSpace)),
        (48, Ok(2048)),
        (49, Ok(512)),
        (50, Ok(0)),
        (51, Err(ErrorKind::BrokenPipe)),
        (52, Err(ErrorKind::ConnectionReset)),
        (53, Err(ErrorKind::ConnectionRefused)),
        (54, Err(ErrorKind::TimedOut)),
        (55, Err(ErrorKind::TimedOut)),
        (56, Ok(3)),
        (57, Ok(24)),
        (58, Ok(32)),
        (59, Err(ErrorKind::TimedOut)),
        (60, Ok(1)),
        (61, Ok(42)),
        (62, Ok(8)),
        (63, Ok(1)),
        (64, Err(ErrorKind::TimedOut)),
        (65, Ok(1)),
        (66, Err(ErrorKind::TimedOut)),
        (67, Err(ErrorKind::TimedOut)),
        (68, Err(ErrorKind::InvalidInput)),
        (69, Err(ErrorKind::InvalidInput)),
        (70, Ok(4096)),
        (71, Err(ErrorKind::NotADirectory)),
        (72, Err(ErrorKind::NotFound)),
        (73, Ok(1)),
        (74, Ok(4096)),
        (75, Ok(1536)),
        (76, Ok(15)),
        (77, Err(ErrorKind::TimedOut)),
        (78, Err(ErrorKind::ConnectionRefused)),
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
pub(crate) fn assert_parity(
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
