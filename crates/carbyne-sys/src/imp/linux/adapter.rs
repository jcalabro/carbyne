//! Thin adapter exposing Linux raw-syscall primitives through `carbyne_sys::imp::active`.

use core::ffi::CStr;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(not(miri))]
use super::arch::{self, Arg};
use crate::error::{ErrorKind, OsError};
use crate::os::fs::{
    FileKind, FileStat, LeafName, OpenFlags, RenameFlags, ResolveMode, UnlinkFlags,
};
use crate::os::linux::HugePageSize;
use crate::os::mem::{MemAdvice, MemProt};
use crate::os::net::{OsSockAddr, SocketDomain, SocketFlags, SocketProtocol, SocketType};
use crate::os::thread::ThreadStart;
use crate::os::time::ClockId;
use crate::process::ChildExitStatus;
use crate::signal::Signal;
use crate::sys::{Errno, Fd, PageFaults};
use crate::topology::{SINGLE_SHARD_TOPOLOGY, TopologyConfig, TopologyMap};

const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(not(miri))]
const PR_SET_TIMERSLACK: usize = 29;
#[cfg(not(miri))]
const PR_SET_NAME: usize = 15;

#[cfg(not(miri))]
const AT_SYMLINK_NOFOLLOW: usize = 0x100;
#[cfg(not(miri))]
const AT_REMOVEDIR: u32 = 0x200;
#[cfg(not(miri))]
const AT_EMPTY_PATH: usize = 0x1000;
#[cfg(not(miri))]
const STATX_BASIC_STATS: usize = 0x07ff;

#[cfg(not(miri))]
const RENAME_NOREPLACE: usize = 1;
#[cfg(not(miri))]
const RENAME_EXCHANGE: usize = 2;

#[cfg(not(miri))]
const AF_INET: usize = 2;
#[cfg(not(miri))]
const AF_INET6: usize = 10;
#[cfg(not(miri))]
const SOCK_STREAM: usize = 1;
#[cfg(not(miri))]
const SOCK_DGRAM: usize = 2;
#[cfg(not(miri))]
const SOCK_NONBLOCK: usize = 0o4000;
#[cfg(not(miri))]
const SOCK_CLOEXEC: usize = 0o2_000_000;
#[cfg(not(miri))]
const IPPROTO_TCP: usize = 6;
#[cfg(not(miri))]
const IPPROTO_UDP: usize = 17;
#[cfg(not(miri))]
const IPPROTO_IPV6: usize = 41;
#[cfg(not(miri))]
const SOL_SOCKET: usize = 1;
#[cfg(not(miri))]
const SO_REUSEADDR: usize = 2;
#[cfg(not(miri))]
const SO_KEEPALIVE: usize = 9;
#[cfg(not(miri))]
const SO_LINGER: usize = 13;
#[cfg(not(miri))]
const SO_REUSEPORT: usize = 15;
#[cfg(not(miri))]
const IPV6_V6ONLY: usize = 26;
#[cfg(not(miri))]
const TCP_NODELAY: usize = 1;

#[allow(clippy::unnecessary_wraps)]
pub(crate) fn embed_attach() -> Result<(), OsError> {
    let _ = os_page_size();
    crate::cpu::init_from_auxv(0, 0);
    Ok(())
}

pub(crate) const fn mem_budget() -> Option<usize> {
    None
}

pub(crate) fn os_page_size() -> usize {
    let cached = super::CACHED_PAGE_SIZE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }

    #[cfg(all(not(miri), not(target_arch = "x86_64")))]
    {
        for candidate in [4096usize, 16_384, 65_536] {
            if super::ensure_os_page_aligned(candidate).is_ok() {
                super::CACHED_PAGE_SIZE.store(candidate, Ordering::Relaxed);
                return candidate;
            }
        }
    }

    4096
}

#[allow(clippy::missing_const_for_fn)]
pub(crate) fn ensure_page_aligned(page_size: usize) -> Result<(), OsError> {
    if page_size < 4096 || !page_size.is_power_of_two() {
        return Err(OsError::invalid_input());
    }

    #[cfg(all(not(miri), not(target_arch = "x86_64")))]
    {
        super::ensure_os_page_aligned(page_size).map_err(OsError::from)?;
    }

    Ok(())
}

#[cfg(not(miri))]
const fn prot_to_linux(prot: MemProt) -> usize {
    let mut bits = 0usize;
    if prot.contains_read() {
        bits |= super::PROT_READ;
    }

    if prot.contains_write() {
        bits |= super::PROT_WRITE;
    }

    bits
}

pub(crate) fn mem_reserve(len: usize, prot: MemProt) -> Result<NonNull<u8>, OsError> {
    #[cfg(not(miri))]
    {
        super::mmap_anonymous(len, prot_to_linux(prot), 0).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = prot;
        os_miri_map_zeroed(len, 4096)
    }
}

pub(crate) fn mem_reserve_hugetlb(
    len: usize,
    prot: MemProt,
    size: HugePageSize,
) -> Result<NonNull<u8>, OsError> {
    #[cfg(not(miri))]
    {
        let extra = match size {
            HugePageSize::Explicit2Mb => super::MAP_HUGETLB | super::MAP_HUGE_2MB,
            HugePageSize::Explicit1Gb => super::MAP_HUGETLB | super::MAP_HUGE_1GB,
        };
        super::mmap_anonymous(len, prot_to_linux(prot), extra).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (len, prot, size);
        Err(OsError::unsupported())
    }
}

/// # Safety
///
/// Caller upholds mapping ownership and page alignment.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_protect(
    ptr: NonNull<u8>,
    len: usize,
    prot: MemProt,
) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        // SAFETY: Forwarded from caller.
        unsafe { super::mprotect_region(ptr, len, prot_to_linux(prot)) }.map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (ptr, len, prot);
        Ok(())
    }
}

/// # Safety
///
/// Caller upholds mapping ownership and borrow safety.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_advise(
    ptr: NonNull<u8>,
    len: usize,
    advice: MemAdvice,
) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let raw_advice = match advice {
            MemAdvice::TransparentHugePage => super::MADV_HUGEPAGE,
            MemAdvice::DontDump => super::MADV_DONTDUMP,
            MemAdvice::PopulateWrite => super::MADV_POPULATE_WRITE,
        };
        // SAFETY: Forwarded from caller.
        unsafe { super::madvise_region(ptr, len, raw_advice) }.map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (ptr, len, advice);
        Ok(())
    }
}

/// # Safety
///
/// Caller upholds mapping ownership.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_lock(ptr: NonNull<u8>, len: usize, on_fault: bool) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        // SAFETY: Forwarded from caller.
        unsafe { super::mlock_region(ptr, len, on_fault) }.map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (ptr, len, on_fault);
        Ok(())
    }
}

/// # Safety
///
/// Caller upholds exclusive ownership and absence of live references.
#[allow(unsafe_code)]
pub(crate) unsafe fn mem_unmap(ptr: NonNull<u8>, len: usize) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        // SAFETY: Forwarded from caller.
        unsafe { super::munmap_region(ptr, len) }.map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        // SAFETY: Forwarded from caller.
        unsafe { super::miri_unmap(ptr, len, 4096) };
        Ok(())
    }
}

#[cfg(miri)]
pub(crate) fn os_miri_map_zeroed(len: usize, align: usize) -> Result<NonNull<u8>, OsError> {
    super::miri_map_zeroed(len, align).map_err(OsError::from)
}

pub(crate) fn os_page_fault_counts() -> Result<PageFaults, OsError> {
    super::page_fault_counts().map_err(OsError::from)
}

pub(crate) fn clock_now_nanos(clock: ClockId) -> Result<u64, OsError> {
    super::OsClockSource::syscall_only().now_nanos_os(clock)
}

pub(crate) fn clock_wall() -> Result<(i64, u32), OsError> {
    super::realtime_clock().map_err(OsError::from)
}

pub(crate) fn entropy_read(buf: &mut [u8]) -> Result<usize, OsError> {
    super::getrandom(buf).map_err(OsError::from)
}

pub(crate) fn entropy_fill(buf: &mut [u8]) -> Result<(), OsError> {
    super::getrandom_fill(buf).map_err(OsError::from)
}

pub(crate) fn os_write(fd: Fd, buf: &[u8]) -> Result<usize, OsError> {
    super::write(fd, buf).map_err(OsError::from)
}

pub(crate) fn os_write_all(fd: Fd, buf: &[u8]) -> Result<(), OsError> {
    super::write_all(fd, buf).map_err(OsError::from)
}

pub(crate) fn os_exit(code: i32) -> ! {
    super::exit_group(code)
}

pub(crate) fn os_abort() -> ! {
    super::exit_group(101)
}

pub(crate) fn os_close(fd: Fd) -> Result<(), OsError> {
    super::close_fd(fd).map_err(OsError::from)
}

pub(crate) fn os_read(fd: Fd, buf: &mut [u8]) -> Result<usize, OsError> {
    super::read_fd(fd, buf).map_err(OsError::from)
}

pub(crate) fn os_ftruncate(fd: Fd, len: u64) -> Result<(), OsError> {
    super::ftruncate_fd(fd, len).map_err(OsError::from)
}

pub(crate) fn os_open_dev_null() -> Result<Fd, OsError> {
    super::open_dev_null_rdwr().map_err(OsError::from)
}

pub(crate) fn os_pipe_cloexec() -> Result<(Fd, Fd), OsError> {
    super::pipe_cloexec().map_err(OsError::from)
}

pub(crate) fn os_pipe_nonblock() -> Result<(Fd, Fd), OsError> {
    super::pipe_nonblock().map_err(OsError::from)
}

pub(crate) fn openat2_os(
    dir_fd: i32,
    path: &CStr,
    flags: u64,
    mode: u64,
    resolve: u64,
) -> Result<Fd, OsError> {
    #[cfg(not(miri))]
    {
        match super::openat2_raw(dir_fd, path, flags, mode, resolve) {
            Ok(fd) => Ok(fd),
            Err(Errno::EXDEV) if (resolve & RESOLVE_BENEATH) != 0 => {
                // Linux `openat2(RESOLVE_BENEATH)` reports confinement escapes as `EXDEV` (18);
                // normalize to `ErrorKind::NotCapable` to match Darwin `ENOTCAPABLE` (E20).
                Err(OsError::from_linux_with_kind(18, ErrorKind::NotCapable))
            }
            Err(err) => Err(OsError::from(err)),
        }
    }

    #[cfg(miri)]
    {
        let _ = (dir_fd, path, flags, mode, resolve);
        Err(OsError::unsupported())
    }
}

const fn linux_open_flags(flags: OpenFlags) -> u64 {
    #[cfg(target_arch = "aarch64")]
    const O_DIRECTORY: u64 = 0o40_000;
    #[cfg(not(target_arch = "aarch64"))]
    const O_DIRECTORY: u64 = 0o200_000;

    #[cfg(target_arch = "aarch64")]
    const O_NOFOLLOW: u64 = 0o100_000;
    #[cfg(not(target_arch = "aarch64"))]
    const O_NOFOLLOW: u64 = 0o400_000;

    #[cfg(target_arch = "aarch64")]
    const O_DIRECT: u64 = 0o200_000;
    #[cfg(not(target_arch = "aarch64"))]
    const O_DIRECT: u64 = 0o40_000;

    let mut out: u64 = match (
        flags.contains(OpenFlags::READ),
        flags.contains(OpenFlags::WRITE),
    ) {
        (true, true) => 0o2,
        (false, true) => 0o1,
        _ => 0o0,
    };

    if flags.contains(OpenFlags::CREATE) {
        out |= 0o100;
    }

    if flags.contains(OpenFlags::EXCLUSIVE) {
        out |= 0o200;
    }

    if flags.contains(OpenFlags::TRUNCATE) {
        out |= 0o1000;
    }

    if flags.contains(OpenFlags::APPEND) {
        out |= 0o2000;
    }

    if flags.contains(OpenFlags::NONBLOCK) {
        out |= 0o4000;
    }

    if flags.contains(OpenFlags::DSYNC) {
        out |= 0o10_000;
    }

    if flags.contains(OpenFlags::SYNC) {
        out |= 0o4_010_000;
    }

    if flags.contains(OpenFlags::DIRECTORY) {
        out |= O_DIRECTORY;
    }

    if flags.contains(OpenFlags::NOFOLLOW) {
        out |= O_NOFOLLOW;
    }

    if flags.contains(OpenFlags::DIRECT) {
        out |= O_DIRECT;
    }

    if flags.contains(OpenFlags::CLOEXEC) {
        out |= 0o2_000_000;
    }

    out
}

pub(crate) const fn translate_open_flags(
    flags: OpenFlags,
    resolve: ResolveMode,
    fixed_file: bool,
) -> (u64, u64) {
    let mut lf = linux_open_flags(flags);
    if fixed_file {
        lf &= !0o2_000_000u64;
    }

    let mut lr = 0u64;
    if resolve.contains(ResolveMode::BENEATH) {
        lr |= RESOLVE_BENEATH;
    }

    if resolve.contains(ResolveMode::NO_SYMLINKS) {
        lr |= RESOLVE_NO_SYMLINKS;
    }

    (lf, lr)
}

pub(crate) fn os_open_at(
    dir: Option<Fd>,
    path: &CStr,
    flags: OpenFlags,
    resolve: ResolveMode,
    mode: u32,
) -> Result<Fd, OsError> {
    #[cfg(not(miri))]
    {
        let dir_fd = dir.map_or(super::AT_FDCWD_RAW, Fd::raw_inner);
        let linux_flags = linux_open_flags(flags);
        let mut linux_resolve = 0u64;
        if resolve.contains(ResolveMode::BENEATH) {
            linux_resolve |= RESOLVE_BENEATH;
        }

        if resolve.contains(ResolveMode::NO_SYMLINKS) {
            linux_resolve |= RESOLVE_NO_SYMLINKS;
        }

        let eff_mode = if flags.contains(OpenFlags::CREATE) {
            u64::from(mode)
        } else {
            0
        };
        openat2_os(dir_fd, path, linux_flags, eff_mode, linux_resolve)
    }

    #[cfg(miri)]
    {
        let _ = (dir, path, flags, resolve, mode);
        Err(OsError::unsupported())
    }
}

pub(crate) fn os_mkdir_at(dir: Option<Fd>, name: LeafName<'_>, mode: u32) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let dir_fd = dir.map_or(super::AT_FDCWD_RAW, Fd::raw_inner);
        super::mkdirat_raw(dir_fd, name.as_cstr(), mode).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (dir, name, mode);
        Err(OsError::unsupported())
    }
}

pub(crate) fn os_unlink_at(
    dir: Option<Fd>,
    name: LeafName<'_>,
    flags: UnlinkFlags,
) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let dir_fd = dir.map_or(super::AT_FDCWD_RAW, Fd::raw_inner);
        let raw_flags = if flags.contains(UnlinkFlags::REMOVE_DIR) {
            AT_REMOVEDIR
        } else {
            0
        };
        super::unlinkat_raw(dir_fd, name.as_cstr(), raw_flags).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (dir, name, flags);
        Err(OsError::unsupported())
    }
}

#[allow(unsafe_code)]
pub(crate) fn os_rename_at(
    old_dir: Option<Fd>,
    old_name: LeafName<'_>,
    new_dir: Option<Fd>,
    new_name: LeafName<'_>,
    flags: RenameFlags,
) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let old_fd = old_dir.map_or(super::AT_FDCWD_RAW, Fd::raw_inner);
        let new_fd = new_dir.map_or(super::AT_FDCWD_RAW, Fd::raw_inner);
        let mut raw_flags = 0usize;
        if flags.contains(RenameFlags::NO_REPLACE) {
            raw_flags |= RENAME_NOREPLACE;
        }

        if flags.contains(RenameFlags::EXCHANGE) {
            raw_flags |= RENAME_EXCHANGE;
        }

        // SAFETY: Validated NUL-terminated single leaf components passed to `renameat2`.
        let ret = unsafe {
            arch::syscall5(
                arch::SYS_RENAMEAT2,
                Arg::int((old_fd as isize).cast_unsigned()),
                Arg::ptr(old_name.as_cstr().as_ptr()),
                Arg::int((new_fd as isize).cast_unsigned()),
                Arg::ptr(new_name.as_cstr().as_ptr()),
                Arg::int(raw_flags),
            )
        };
        let _ = super::decode(ret).map_err(OsError::from)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        let _ = (old_dir, old_name, new_dir, new_name, flags);
        Err(OsError::unsupported())
    }
}

#[cfg(not(miri))]
#[repr(C)]
#[derive(Clone, Copy)]
struct StatxTimestamp {
    tv_sec: i64,
    tv_nsec: u32,
    _reserved: i32,
}

#[cfg(not(miri))]
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxStatx {
    stx_mask: u32,
    stx_blksize: u32,
    stx_attributes: u64,
    stx_nlink: u32,
    stx_uid: u32,
    stx_gid: u32,
    stx_mode: u16,
    _spare0: u16,
    stx_ino: u64,
    stx_size: u64,
    stx_blocks: u64,
    stx_attributes_mask: u64,
    stx_atime: StatxTimestamp,
    stx_btime: StatxTimestamp,
    stx_ctime: StatxTimestamp,
    stx_mtime: StatxTimestamp,
    stx_rdev_major: u32,
    stx_rdev_minor: u32,
    stx_dev_major: u32,
    stx_dev_minor: u32,
    stx_mnt_id: u64,
    stx_dio_mem_align: u32,
    stx_dio_offset_align: u32,
    _spare3: [u64; 12],
}

#[cfg(not(miri))]
const _: () = {
    assert!(size_of::<LinuxStatx>() == 256);
};

#[cfg(not(miri))]
fn decode_linux_statx(stx: &LinuxStatx) -> FileStat {
    let mode = u32::from(stx.stx_mode);
    let dev = (u64::from(stx.stx_dev_major) << 32) | u64::from(stx.stx_dev_minor);
    FileStat {
        size: stx.stx_size,
        blocks: stx.stx_blocks,
        blksize: stx.stx_blksize,
        mode,
        nlink: stx.stx_nlink,
        uid: stx.stx_uid,
        gid: stx.stx_gid,
        ino: stx.stx_ino,
        dev,
        kind: FileKind::from_posix_mode(mode),
        mtime_sec: stx.stx_mtime.tv_sec,
        mtime_nsec: stx.stx_mtime.tv_nsec,
        atime_sec: stx.stx_atime.tv_sec,
        atime_nsec: stx.stx_atime.tv_nsec,
        ctime_sec: stx.stx_ctime.tv_sec,
        ctime_nsec: stx.stx_ctime.tv_nsec,
    }
}

/// Decodes a raw 256-byte Linux `struct statx` buffer (e.g. from `IORING_OP_STATX`) into
/// portable [`FileStat`].
#[must_use]
#[allow(clippy::similar_names)]
pub(crate) fn decode_linux_statx_bytes(raw: &[u8]) -> Option<FileStat> {
    if raw.len() < 256 {
        return None;
    }

    let read_u16 = |off: usize| -> Option<u16> {
        let s: [u8; 2] = raw.get(off..off + 2)?.try_into().ok()?;
        Some(u16::from_ne_bytes(s))
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let s: [u8; 4] = raw.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_ne_bytes(s))
    };
    let read_i64 = |off: usize| -> Option<i64> {
        let s: [u8; 8] = raw.get(off..off + 8)?.try_into().ok()?;
        Some(i64::from_ne_bytes(s))
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let s: [u8; 8] = raw.get(off..off + 8)?.try_into().ok()?;
        Some(u64::from_ne_bytes(s))
    };

    let blksize = read_u32(4)?;
    let nlink = read_u32(16)?;
    let uid = read_u32(20)?;
    let gid = read_u32(24)?;
    let mode = u32::from(read_u16(28)?);
    let ino = read_u64(32)?;
    let size = read_u64(40)?;
    let blocks = read_u64(48)?;
    let atime_sec = read_i64(64)?;
    let atime_nsec = read_u32(72)?;
    let ctime_sec = read_i64(96)?;
    let ctime_nsec = read_u32(104)?;
    let mtime_sec = read_i64(112)?;
    let mtime_nsec = read_u32(120)?;
    let dev_major = read_u32(136)?;
    let dev_minor = read_u32(140)?;
    let dev = (u64::from(dev_major) << 32) | u64::from(dev_minor);

    Some(FileStat {
        size,
        blocks,
        blksize,
        mode,
        nlink,
        uid,
        gid,
        ino,
        dev,
        kind: FileKind::from_posix_mode(mode),
        mtime_sec,
        mtime_nsec,
        atime_sec,
        atime_nsec,
        ctime_sec,
        ctime_nsec,
    })
}

#[cfg(not(miri))]
#[allow(unsafe_code)]
fn do_statx(dir_fd: i32, path: &CStr, flags: usize) -> Result<FileStat, OsError> {
    let zero_ts = StatxTimestamp {
        tv_sec: 0,
        tv_nsec: 0,
        _reserved: 0,
    };
    let mut stx = LinuxStatx {
        stx_mask: 0,
        stx_blksize: 0,
        stx_attributes: 0,
        stx_nlink: 0,
        stx_uid: 0,
        stx_gid: 0,
        stx_mode: 0,
        _spare0: 0,
        stx_ino: 0,
        stx_size: 0,
        stx_blocks: 0,
        stx_attributes_mask: 0,
        stx_atime: zero_ts,
        stx_btime: zero_ts,
        stx_ctime: zero_ts,
        stx_mtime: zero_ts,
        stx_rdev_major: 0,
        stx_rdev_minor: 0,
        stx_dev_major: 0,
        stx_dev_minor: 0,
        stx_mnt_id: 0,
        stx_dio_mem_align: 0,
        stx_dio_offset_align: 0,
        _spare3: [0; 12],
    };

    // SAFETY: `path` is NUL-terminated and `&raw mut stx` points to a 256-byte `struct statx`.
    let ret = unsafe {
        arch::syscall5(
            arch::SYS_STATX,
            Arg::int((dir_fd as isize).cast_unsigned()),
            Arg::ptr(path.as_ptr()),
            Arg::int(flags),
            Arg::int(STATX_BASIC_STATS),
            Arg::mut_ptr(&raw mut stx),
        )
    };
    let _ = super::decode(ret).map_err(OsError::from)?;
    Ok(decode_linux_statx(&stx))
}

pub(crate) fn os_stat_at(dir: Option<Fd>, name: LeafName<'_>) -> Result<FileStat, OsError> {
    #[cfg(not(miri))]
    {
        let dir_fd = dir.map_or(super::AT_FDCWD_RAW, Fd::raw_inner);
        do_statx(dir_fd, name.as_cstr(), AT_SYMLINK_NOFOLLOW)
    }

    #[cfg(miri)]
    {
        let _ = (dir, name);
        Err(OsError::unsupported())
    }
}

pub(crate) fn os_fstat(fd: Fd) -> Result<FileStat, OsError> {
    #[cfg(not(miri))]
    {
        do_statx(fd.raw_inner(), c"", AT_EMPTY_PATH)
    }

    #[cfg(miri)]
    {
        let _ = fd;
        Err(OsError::unsupported())
    }
}

pub(crate) fn os_symlink_at(
    target: &CStr,
    new_dir: Option<Fd>,
    link: LeafName<'_>,
) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let dir_fd = new_dir.map_or(super::AT_FDCWD_RAW, Fd::raw_inner);
        super::symlinkat_raw(target, dir_fd, link.as_cstr()).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (target, new_dir, link);
        Err(OsError::unsupported())
    }
}

pub(crate) fn temp_dir(buf: &mut [u8]) -> Result<usize, OsError> {
    const TMP: &[u8] = b"/tmp";
    let dst = buf.get_mut(..TMP.len()).ok_or_else(OsError::no_space)?;
    dst.copy_from_slice(TMP);
    Ok(TMP.len())
}

pub(crate) fn cache_dir(buf: &mut [u8]) -> Result<usize, OsError> {
    temp_dir(buf)
}

pub(crate) fn discover_topology(config: TopologyConfig) -> TopologyMap {
    TopologyMap::probe_with_config(config).unwrap_or(SINGLE_SHARD_TOPOLOGY)
}

pub(crate) fn wait_on_u32(
    addr: &AtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
) -> Result<(), OsError> {
    let word = super::futex::FutexWord::from_atomic_ref(addr);
    match word.wait_nanos(expected, timeout_ns) {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(()),
        Err(err) => Err(err),
    }
}

pub(crate) fn wake_one(addr: &AtomicU32) -> Result<usize, OsError> {
    let word = super::futex::FutexWord::from_atomic_ref(addr);
    word.wake_one()
}

pub(crate) fn wake_all(addr: &AtomicU32) -> Result<usize, OsError> {
    let word = super::futex::FutexWord::from_atomic_ref(addr);
    word.wake_all()
}

#[derive(Debug)]
pub(crate) struct OsThreadHandle {
    #[cfg(not(miri))]
    tid_slot: *const AtomicU32,
    #[cfg(miri)]
    native_id: usize,
}

// SAFETY: `tid_slot` points to a caller-pinned `AtomicU32` living until `join` completes.
#[allow(unsafe_code)]
unsafe impl Send for OsThreadHandle {}

impl OsThreadHandle {
    #[allow(unsafe_code)]
    pub(crate) fn join(self) -> Result<(), OsError> {
        #[cfg(not(miri))]
        {
            // SAFETY: Caller guarantees `tid_slot` remains valid until the child exits and zeros it.
            let slot = unsafe { &*self.tid_slot };
            let word = super::futex::FutexWord::from_atomic_ref(slot);
            loop {
                let tid = slot.load(Ordering::Acquire);
                if tid == 0 {
                    return Ok(());
                }

                let _ = word.wait_kernel_cleartid_nanos(tid, None);
            }
        }

        #[cfg(miri)]
        {
            // SAFETY: `native_id` was returned by `miri_spawn_thread` and joined at most once.
            let _ = unsafe { super::clone::miri_join_thread(self.native_id) };
            Ok(())
        }
    }
}

#[cfg(miri)]
#[allow(unsafe_code)]
extern "Rust" fn miri_thread_trampoline(ctx: *mut u8) {
    if !ctx.is_null() {
        // SAFETY: `ctx` points to a valid caller-pinned `ThreadStart`.
        let start = unsafe { *ctx.cast::<ThreadStart>() };
        let _ = (start.entry)(start.arg);
    }
}

/// # Safety
///
/// Caller upholds stack, `tid_slot`, and `start` lifetime invariants.
#[allow(unsafe_code)]
pub(crate) unsafe fn thread_spawn_on_stack(
    stack_base: *mut u8,
    stack_size: usize,
    tid_slot: &AtomicU32,
    start: *const ThreadStart,
) -> Result<OsThreadHandle, OsError> {
    #[cfg(not(miri))]
    {
        let base = NonNull::new(stack_base).ok_or_else(OsError::invalid_input)?;
        // SAFETY: `start` is valid and points to `(entry, arg)`.
        let s = unsafe { *start };
        let word = super::futex::FutexWord::from_atomic_ref(tid_slot);
        // SAFETY: Caller guarantees `[stack_base..stack_base + stack_size)` and `tid_slot` remain
        // valid until `OsThreadHandle::join` completes.
        let _tid =
            unsafe { super::clone::spawn_clone3_thread(base, stack_size, word, s.entry, s.arg) }
                .map_err(OsError::from)?;
        Ok(OsThreadHandle {
            tid_slot: core::ptr::from_ref(tid_slot),
        })
    }

    #[cfg(miri)]
    {
        let _ = (stack_base, stack_size, tid_slot);
        // SAFETY: `miri_thread_trampoline` reads `start` which outlives the thread.
        let native_id = unsafe {
            super::clone::miri_spawn_thread(miri_thread_trampoline, start.cast_mut().cast())
        };
        Ok(OsThreadHandle { native_id })
    }
}

#[allow(unsafe_code)]
pub(crate) fn thread_set_current_name(name: &CStr) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let mut buf = [0u8; 16];
        let src = name.to_bytes();
        let copy_len = src.len().min(15);
        if let Some(dst) = buf.get_mut(..copy_len)
            && let Some(s) = src.get(..copy_len)
        {
            dst.copy_from_slice(s);
        }

        // SAFETY: `PR_SET_NAME` reads a NUL-terminated <= 16-byte string from `buf`.
        let ret = unsafe {
            arch::syscall5(
                arch::SYS_PRCTL,
                Arg::int(PR_SET_NAME),
                Arg::ptr(buf.as_ptr()),
                Arg::int(0),
                Arg::int(0),
                Arg::int(0),
            )
        };
        let _ = super::decode(ret).map_err(OsError::from)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        let _ = name;
        Ok(())
    }
}

pub(crate) fn thread_current_tid() -> u64 {
    u64::from(super::clone::current_tid())
}

#[allow(unsafe_code)]
pub(crate) fn thread_yield_now() {
    #[cfg(not(miri))]
    {
        // SAFETY: `sched_yield` takes no arguments and cannot violate memory safety.
        let _ = unsafe { arch::syscall0(arch::SYS_SCHED_YIELD) };
    }

    #[cfg(miri)]
    {
        super::clone::miri_yield_thread();
    }
}

#[allow(unsafe_code)]
pub(crate) fn prctl_set_timerslack(slack_ns: u64) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let slack = usize::try_from(slack_ns).unwrap_or(usize::MAX);
        // SAFETY: `prctl(PR_SET_TIMERSLACK, slack, 0, 0, 0)` only adjusts current thread timer slack.
        let ret = unsafe {
            arch::syscall5(
                arch::SYS_PRCTL,
                Arg::int(PR_SET_TIMERSLACK),
                Arg::int(slack),
                Arg::int(0),
                Arg::int(0),
                Arg::int(0),
            )
        };
        let _ = super::decode(ret).map_err(OsError::from)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        let _ = slack_ns;
        Ok(())
    }
}

pub(crate) fn net_socket(
    domain: SocketDomain,
    ty: SocketType,
    protocol: SocketProtocol,
    flags: SocketFlags,
) -> Result<Fd, OsError> {
    #[cfg(not(miri))]
    {
        let dom = match domain {
            SocketDomain::Ipv4 => AF_INET,
            SocketDomain::Ipv6 => AF_INET6,
        };
        let mut sock_ty = match ty {
            SocketType::Stream => SOCK_STREAM,
            SocketType::Datagram => SOCK_DGRAM,
        };
        if flags.contains(SocketFlags::NONBLOCK) {
            sock_ty |= SOCK_NONBLOCK;
        }

        if flags.contains(SocketFlags::CLOEXEC) {
            sock_ty |= SOCK_CLOEXEC;
        }

        let proto = match protocol {
            SocketProtocol::Default => 0,
            SocketProtocol::Tcp => IPPROTO_TCP,
            SocketProtocol::Udp => IPPROTO_UDP,
        };
        super::socket_raw(dom, sock_ty, proto).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (domain, ty, protocol, flags);
        Err(OsError::unsupported())
    }
}

#[cfg(not(miri))]
fn set_sockopt_i32(fd: Fd, level: usize, opt: usize, enabled: bool) -> Result<(), OsError> {
    let val = i32::from(enabled).to_ne_bytes();
    super::setsockopt_raw(fd, level, opt, &val).map_err(OsError::from)
}

pub(crate) fn net_set_reuseaddr(fd: Fd, enabled: bool) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, enabled)
    }

    #[cfg(miri)]
    {
        let _ = (fd, enabled);
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_set_reuseport(fd: Fd, enabled: bool) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, enabled)
    }

    #[cfg(miri)]
    {
        let _ = (fd, enabled);
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_set_v6only(fd: Fd, enabled: bool) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        set_sockopt_i32(fd, IPPROTO_IPV6, IPV6_V6ONLY, enabled)
    }

    #[cfg(miri)]
    {
        let _ = (fd, enabled);
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_set_nodelay(fd: Fd, enabled: bool) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        set_sockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, enabled)
    }

    #[cfg(miri)]
    {
        let _ = (fd, enabled);
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_set_keepalive(fd: Fd, enabled: bool) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        set_sockopt_i32(fd, SOL_SOCKET, SO_KEEPALIVE, enabled)
    }

    #[cfg(miri)]
    {
        let _ = (fd, enabled);
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_set_linger(fd: Fd, linger_secs: Option<u16>) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let (onoff, secs) = linger_secs.map_or((0i32, 0i32), |s| (1i32, i32::from(s)));
        let mut raw = [0u8; 8];
        raw[..4].copy_from_slice(&onoff.to_ne_bytes());
        raw[4..8].copy_from_slice(&secs.to_ne_bytes());
        super::setsockopt_raw(fd, SOL_SOCKET, SO_LINGER, &raw).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (fd, linger_secs);
        Err(OsError::unsupported())
    }
}

#[cfg(not(miri))]
fn encode_linux_sockaddr(addr: OsSockAddr, buf: &mut [u8; 28]) -> usize {
    buf.fill(0);
    match addr {
        OsSockAddr::V4 { ip, port } => {
            let [f0, f1] = (2u16).to_ne_bytes();
            let [p0, p1] = port.to_be_bytes();
            if let Some(s) = buf.get_mut(..16) {
                s.copy_from_slice(&[
                    f0, f1, p0, p1, ip[0], ip[1], ip[2], ip[3], 0, 0, 0, 0, 0, 0, 0, 0,
                ]);
            }

            16
        }
        OsSockAddr::V6 {
            ip,
            port,
            flowinfo,
            scope_id,
        } => {
            let [f0, f1] = (10u16).to_ne_bytes();
            let [p0, p1] = port.to_be_bytes();
            let [fl0, fl1, fl2, fl3] = flowinfo.to_be_bytes();
            let [s0, s1, s2, s3] = scope_id.to_ne_bytes();
            if let Some(h) = buf.get_mut(0..8) {
                h.copy_from_slice(&[f0, f1, p0, p1, fl0, fl1, fl2, fl3]);
            }

            if let Some(a) = buf.get_mut(8..24) {
                a.copy_from_slice(&ip);
            }

            if let Some(sc) = buf.get_mut(24..28) {
                sc.copy_from_slice(&[s0, s1, s2, s3]);
            }

            28
        }
    }
}

#[cfg(not(miri))]
fn decode_linux_sockaddr(buf: &[u8], len: u32) -> Result<OsSockAddr, OsError> {
    let slice = buf.get(..len as usize).ok_or_else(OsError::invalid_input)?;
    let f0 = *slice.first().ok_or_else(OsError::invalid_input)?;
    let f1 = *slice.get(1).ok_or_else(OsError::invalid_input)?;
    let family = usize::from(u16::from_ne_bytes([f0, f1]));
    match family {
        AF_INET => {
            let b: [u8; 16] = slice
                .get(..16)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(OsError::invalid_input)?;
            Ok(OsSockAddr::V4 {
                ip: [b[4], b[5], b[6], b[7]],
                port: u16::from_be_bytes([b[2], b[3]]),
            })
        }
        AF_INET6 => {
            let b: [u8; 28] = slice
                .get(..28)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(OsError::invalid_input)?;
            let ip: [u8; 16] = b
                .get(8..24)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(OsError::invalid_input)?;
            Ok(OsSockAddr::V6 {
                ip,
                port: u16::from_be_bytes([b[2], b[3]]),
                flowinfo: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                scope_id: u32::from_ne_bytes([b[24], b[25], b[26], b[27]]),
            })
        }
        _ => Err(OsError::unsupported()),
    }
}

pub(crate) fn net_bind(fd: Fd, addr: OsSockAddr) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        let mut raw = [0u8; 28];
        let len = encode_linux_sockaddr(addr, &mut raw);
        let slice = raw.get(..len).ok_or_else(OsError::invalid_input)?;
        super::bind_raw(fd, slice).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (fd, addr);
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_connect(fd: Fd, addr: OsSockAddr) -> Result<bool, OsError> {
    #[cfg(not(miri))]
    {
        let mut raw = [0u8; 28];
        let len = encode_linux_sockaddr(addr, &mut raw);
        let slice = raw.get(..len).ok_or_else(OsError::invalid_input)?;
        match super::connect_raw(fd, slice) {
            Ok(()) => Ok(true),
            Err(e) if e == Errno::EINPROGRESS => Ok(false),
            Err(e) => Err(OsError::from(e)),
        }
    }

    #[cfg(miri)]
    {
        let _ = (fd, addr);
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_listen(fd: Fd, backlog: u32) -> Result<(), OsError> {
    #[cfg(not(miri))]
    {
        super::listen_raw(fd, backlog).map_err(OsError::from)
    }

    #[cfg(miri)]
    {
        let _ = (fd, backlog);
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_local_addr(fd: Fd) -> Result<OsSockAddr, OsError> {
    #[cfg(not(miri))]
    {
        let mut raw = [0u8; 128];
        let len = super::getsockname_raw(fd, &mut raw).map_err(OsError::from)?;
        decode_linux_sockaddr(&raw, len)
    }

    #[cfg(miri)]
    {
        let _ = fd;
        Err(OsError::unsupported())
    }
}

pub(crate) fn net_peer_addr(fd: Fd) -> Result<OsSockAddr, OsError> {
    #[cfg(not(miri))]
    {
        let mut raw = [0u8; 128];
        let len = super::getpeername_raw(fd, &mut raw).map_err(OsError::from)?;
        decode_linux_sockaddr(&raw, len)
    }

    #[cfg(miri)]
    {
        let _ = fd;
        Err(OsError::unsupported())
    }
}

#[cfg(not(feature = "hosted"))]
pub(crate) fn signal_send_pid(pid: u32, signal: Signal) -> Result<(), OsError> {
    super::send_signal_pid(pid, signal.to_linux_signo()).map_err(OsError::from)
}

#[cfg(not(feature = "hosted"))]
pub(crate) fn signal_send_self(signal: Signal) -> Result<(), OsError> {
    super::send_signal_pid(super::current_pid(), signal.to_linux_signo()).map_err(OsError::from)
}

#[derive(Debug)]
pub(crate) struct ProcessHandleInner {
    pid: u32,
    pidfd: Fd,
    closed: bool,
}

impl ProcessHandleInner {
    #[inline]
    pub(crate) const fn new(pid: u32, pidfd: Fd) -> Self {
        Self {
            pid,
            pidfd,
            closed: false,
        }
    }

    #[inline]
    pub(crate) const fn pid(&self) -> u32 {
        self.pid
    }

    #[inline]
    pub(crate) const fn pidfd(&self) -> Fd {
        self.pidfd
    }

    pub(crate) fn send_signal(&self, signal: Signal) -> Result<(), OsError> {
        super::pidfd_send_signal(self.pidfd, signal.to_linux_signo()).map_err(OsError::from)
    }

    #[allow(clippy::needless_pass_by_ref_mut)]
    pub(crate) fn try_wait(&mut self) -> Result<Option<ChildExitStatus>, OsError> {
        super::waitid_pidfd(self.pidfd, true).map_err(OsError::from)
    }

    #[allow(clippy::needless_pass_by_ref_mut)]
    pub(crate) fn wait(&mut self) -> Result<ChildExitStatus, OsError> {
        loop {
            match super::waitid_pidfd(self.pidfd, false) {
                Ok(Some(status)) => return Ok(status),
                Ok(None) | Err(Errno::EINTR) => {}
                Err(err) => return Err(OsError::from(err)),
            }
        }
    }

    pub(crate) fn close_handle(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = super::close_fd(self.pidfd);
        }
    }
}

pub(crate) fn process_current_pid() -> u32 {
    super::current_pid()
}

pub(crate) fn process_parent_pid() -> u32 {
    super::parent_pid()
}
