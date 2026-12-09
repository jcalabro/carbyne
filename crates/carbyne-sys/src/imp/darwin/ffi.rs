//! Public `libSystem.B.dylib` FFI declarations for Apple platforms (macOS 15.4+ / iOS 18.4+).
//!
//! Variadic C functions (`openat`, `fcntl`) are declared variadic (`...`) because AAPCS64 Darwin
//! passes variadic arguments on the stack rather than in general-purpose registers.

#![allow(unsafe_code)]
#![deny(clashing_extern_declarations)]

use core::ffi::{c_char, c_int, c_uint, c_void};

pub(super) const CLOCK_REALTIME: u32 = 0;
pub(super) const CLOCK_MONOTONIC_RAW: u32 = 4;
pub(super) const CLOCK_UPTIME_RAW: u32 = 8;

pub(super) const RUSAGE_SELF: c_int = 0;

pub(super) const MAP_PRIVATE: c_int = 0x0002;
pub(super) const MAP_ANON: c_int = 0x1000;
pub(super) const MAP_FAILED: *mut c_void = core::ptr::without_provenance_mut(usize::MAX);

pub(super) const AT_FDCWD: c_int = -2;
pub(super) const AT_SYMLINK_NOFOLLOW: c_int = 0x0020;
pub(super) const AT_REMOVEDIR: c_int = 0x0080;

pub(super) const O_RDONLY: c_int = 0x0000;
pub(super) const O_WRONLY: c_int = 0x0001;
pub(super) const O_RDWR: c_int = 0x0002;
pub(super) const O_NONBLOCK: c_int = 0x0004;
pub(super) const O_APPEND: c_int = 0x0008;
pub(super) const O_NOFOLLOW: c_int = 0x0100;
pub(super) const O_CREAT: c_int = 0x0200;
pub(super) const O_TRUNC: c_int = 0x0400;
pub(super) const O_EXCL: c_int = 0x0800;
pub(super) const O_RESOLVE_BENEATH: c_int = 0x1000;
pub(super) const O_DIRECTORY: c_int = 0x0010_0000;
pub(super) const O_CLOEXEC: c_int = 0x0100_0000;
pub(super) const O_NOFOLLOW_ANY: c_int = 0x2000_0000;

pub(super) const F_SETFD: c_int = 2;
pub(super) const F_GETFL: c_int = 3;
pub(super) const F_SETFL: c_int = 4;
pub(super) const F_NOCACHE: c_int = 48;
pub(super) const F_BARRIERFSYNC: c_int = 85;
pub(super) const FD_CLOEXEC: c_int = 1;

pub(super) const RENAME_SWAP: c_uint = 0x0002;
pub(super) const RENAME_EXCL: c_uint = 0x0004;

pub(super) const CS_DARWIN_USER_TEMP_DIR: c_int = 65_537;
pub(super) const CS_DARWIN_USER_CACHE_DIR: c_int = 65_538;

pub(super) const OS_SYNC_WAIT_ON_ADDRESS_NONE: u32 = 0x0;
pub(super) const OS_SYNC_WAKE_BY_ADDRESS_NONE: u32 = 0x0;
pub(super) const OS_CLOCK_MACH_ABSOLUTE_TIME: u32 = 32;

pub(super) const QOS_CLASS_USER_INTERACTIVE: c_uint = 0x21;
pub(super) const QOS_CLASS_USER_INITIATED: c_uint = 0x19;
pub(super) const QOS_CLASS_DEFAULT: c_uint = 0x15;
pub(super) const QOS_CLASS_UTILITY: c_uint = 0x11;
pub(super) const QOS_CLASS_BACKGROUND: c_uint = 0x09;

pub(super) const AF_INET: c_int = 2;
pub(super) const AF_INET6: c_int = 30;
pub(super) const SOCK_STREAM: c_int = 1;
pub(super) const SOCK_DGRAM: c_int = 2;
pub(super) const IPPROTO_TCP: c_int = 6;
pub(super) const IPPROTO_UDP: c_int = 17;
pub(super) const IPPROTO_IPV6: c_int = 41;
pub(super) const SOL_SOCKET: c_int = 0xffff;
pub(super) const SO_REUSEADDR: c_int = 0x0004;
pub(super) const SO_KEEPALIVE: c_int = 0x0008;
pub(super) const SO_REUSEPORT: c_int = 0x0200;
pub(super) const SO_NOSIGPIPE: c_int = 0x1022;
pub(super) const IPV6_V6ONLY: c_int = 27;
pub(super) const TCP_NODELAY: c_int = 1;

#[cfg(not(target_os = "ios"))]
pub(super) const WNOHANG: c_int = 1;

pub(super) const ENOENT: c_int = 2;

pub(super) type PthreadT = *mut c_void;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(super) struct PthreadAttr {
    pub(super) sig: i64,
    pub(super) opaque: [u8; 56],
}

const _: () = {
    assert!(size_of::<PthreadT>() == 8);
    assert!(align_of::<PthreadT>() == 8);
    assert!(size_of::<PthreadAttr>() == 64);
    assert!(align_of::<PthreadAttr>() == 8);
};

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Timespec {
    pub(super) tv_sec: i64,
    pub(super) tv_nsec: i64,
}

const _: () = {
    assert!(size_of::<Timespec>() == 16);
    assert!(core::mem::offset_of!(Timespec, tv_sec) == 0);
    assert!(core::mem::offset_of!(Timespec, tv_nsec) == 8);
};

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Timeval {
    pub(super) tv_sec: i64,
    pub(super) tv_usec: i32,
    pub(super) _pad: i32,
}

const _: () = {
    assert!(size_of::<Timeval>() == 16);
    assert!(core::mem::offset_of!(Timeval, tv_sec) == 0);
    assert!(core::mem::offset_of!(Timeval, tv_usec) == 8);
};

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Rusage {
    pub(super) ru_utime: Timeval,
    pub(super) ru_stime: Timeval,
    pub(super) ru_maxrss: i64,
    pub(super) ru_ixrss: i64,
    pub(super) ru_idrss: i64,
    pub(super) ru_isrss: i64,
    pub(super) ru_minflt: i64,
    pub(super) ru_majflt: i64,
    pub(super) reserved: [i64; 8],
}

const _: () = {
    assert!(size_of::<Rusage>() == 144);
    assert!(core::mem::offset_of!(Rusage, ru_minflt) == 64);
    assert!(core::mem::offset_of!(Rusage, ru_majflt) == 72);
};

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Stat {
    pub(super) st_dev: i32,
    pub(super) st_mode: u16,
    pub(super) st_nlink: u16,
    pub(super) st_ino: u64,
    pub(super) st_uid: u32,
    pub(super) st_gid: u32,
    pub(super) st_rdev: i32,
    pub(super) _pad0: i32,
    pub(super) st_atimespec: Timespec,
    pub(super) st_mtimespec: Timespec,
    pub(super) st_ctimespec: Timespec,
    pub(super) st_birthtimespec: Timespec,
    pub(super) st_size: i64,
    pub(super) st_blocks: i64,
    pub(super) st_blksize: i32,
    pub(super) st_flags: u32,
    pub(super) st_gen: u32,
    pub(super) st_lspare: i32,
    pub(super) st_qspare: [i64; 2],
}

const _: () = {
    assert!(size_of::<Stat>() == 144);
    assert!(align_of::<Stat>() == 8);
    assert!(core::mem::offset_of!(Stat, st_dev) == 0);
    assert!(core::mem::offset_of!(Stat, st_mode) == 4);
    assert!(core::mem::offset_of!(Stat, st_nlink) == 6);
    assert!(core::mem::offset_of!(Stat, st_ino) == 8);
    assert!(core::mem::offset_of!(Stat, st_uid) == 16);
    assert!(core::mem::offset_of!(Stat, st_gid) == 20);
    assert!(core::mem::offset_of!(Stat, st_rdev) == 24);
    assert!(core::mem::offset_of!(Stat, st_atimespec) == 32);
    assert!(core::mem::offset_of!(Stat, st_mtimespec) == 48);
    assert!(core::mem::offset_of!(Stat, st_ctimespec) == 64);
    assert!(core::mem::offset_of!(Stat, st_size) == 96);
    assert!(core::mem::offset_of!(Stat, st_blocks) == 104);
    assert!(core::mem::offset_of!(Stat, st_blksize) == 112);
};

#[link(name = "System", kind = "dylib")]
unsafe extern "C" {
    pub(super) fn _exit(status: c_int) -> !;
    #[cfg(all(not(test), not(feature = "hosted")))]
    pub(super) fn abort() -> !;
    pub(super) fn close(fd: c_int) -> c_int;
    pub(super) fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub(super) fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub(super) fn ftruncate(fd: c_int, length: i64) -> c_int;
    pub(super) fn pipe(fds: *mut c_int) -> c_int;
    pub(super) fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
    pub(super) fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub(super) fn mkdirat(dirfd: c_int, path: *const c_char, mode: u16) -> c_int;
    pub(super) fn unlinkat(dirfd: c_int, path: *const c_char, flag: c_int) -> c_int;
    pub(super) fn renameatx_np(
        fromfd: c_int,
        from: *const c_char,
        tofd: c_int,
        to: *const c_char,
        flags: c_uint,
    ) -> c_int;
    pub(super) fn symlinkat(
        target: *const c_char,
        newdirfd: c_int,
        linkpath: *const c_char,
    ) -> c_int;
    pub(super) fn fstat(fd: c_int, buf: *mut Stat) -> c_int;
    pub(super) fn fstatat(dirfd: c_int, path: *const c_char, buf: *mut Stat, flag: c_int) -> c_int;
    pub(super) fn confstr(name: c_int, buf: *mut c_char, len: usize) -> usize;
    pub(super) fn getpagesize() -> c_int;
    pub(super) fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    pub(super) fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
    pub(super) fn munmap(addr: *mut c_void, len: usize) -> c_int;
    pub(super) fn mlock(addr: *const c_void, len: usize) -> c_int;
    #[allow(dead_code)]
    pub(super) fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int;
    pub(super) fn clock_gettime_nsec_np(clock_id: u32) -> u64;
    pub(super) fn clock_gettime(clock_id: u32, tp: *mut Timespec) -> c_int;
    pub(super) fn getentropy(buf: *mut c_void, buflen: usize) -> c_int;
    pub(super) fn getrusage(who: c_int, usage: *mut Rusage) -> c_int;
    pub(super) fn sysctlbyname(
        name: *const c_char,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *const c_void,
        newlen: usize,
    ) -> c_int;
    pub(super) fn os_sync_wait_on_address(
        addr: *mut c_void,
        value: u64,
        size: usize,
        flags: u32,
    ) -> c_int;
    pub(super) fn os_sync_wait_on_address_with_timeout(
        addr: *mut c_void,
        value: u64,
        size: usize,
        flags: u32,
        clockid: u32,
        timeout_ns: u64,
    ) -> c_int;
    pub(super) fn os_sync_wake_by_address_any(addr: *mut c_void, size: usize, flags: u32) -> c_int;
    pub(super) fn os_sync_wake_by_address_all(addr: *mut c_void, size: usize, flags: u32) -> c_int;
    pub(super) fn pthread_attr_init(attr: *mut PthreadAttr) -> c_int;
    pub(super) fn pthread_attr_destroy(attr: *mut PthreadAttr) -> c_int;
    pub(super) fn pthread_attr_setstack(
        attr: *mut PthreadAttr,
        stackaddr: *mut c_void,
        stacksize: usize,
    ) -> c_int;
    pub(super) fn pthread_attr_set_qos_class_np(
        attr: *mut PthreadAttr,
        qos_class: c_uint,
        relative_priority: c_int,
    ) -> c_int;
    pub(super) fn pthread_set_qos_class_self_np(
        qos_class: c_uint,
        relative_priority: c_int,
    ) -> c_int;
    pub(super) fn pthread_setname_np(name: *const c_char) -> c_int;
    pub(super) fn pthread_threadid_np(thread: PthreadT, thread_id: *mut u64) -> c_int;
    pub(super) fn pthread_create(
        thread: *mut PthreadT,
        attr: *const PthreadAttr,
        start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    pub(super) fn pthread_join(thread: PthreadT, value_ptr: *mut *mut c_void) -> c_int;
    pub(super) fn sched_yield() -> c_int;
    pub(super) fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub(super) fn setsockopt(
        socket: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *const c_void,
        option_len: u32,
    ) -> c_int;
    pub(super) fn bind(socket: c_int, address: *const c_void, address_len: u32) -> c_int;
    pub(super) fn listen(socket: c_int, backlog: c_int) -> c_int;
    pub(super) fn getsockname(socket: c_int, address: *mut c_void, address_len: *mut u32) -> c_int;
    pub(super) fn getpeername(socket: c_int, address: *mut c_void, address_len: *mut u32) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn getpid() -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn getppid() -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn kill(pid: c_int, sig: c_int) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn waitpid(pid: c_int, stat_loc: *mut c_int, options: c_int) -> c_int;
    pub(super) fn __error() -> *mut c_int;
}

/// Snapshot of every Darwin FFI constant and struct layout for `scripts/verify_darwin_abi.py`.
#[allow(clippy::cast_possible_wrap, clippy::too_many_lines)]
pub(crate) const fn abi_probe_entries() -> &'static [(&'static str, i64)] {
    &[
        ("const:CLOCK_REALTIME", CLOCK_REALTIME as i64),
        ("const:CLOCK_MONOTONIC_RAW", CLOCK_MONOTONIC_RAW as i64),
        ("const:CLOCK_UPTIME_RAW", CLOCK_UPTIME_RAW as i64),
        ("const:RUSAGE_SELF", RUSAGE_SELF as i64),
        ("const:MAP_PRIVATE", MAP_PRIVATE as i64),
        ("const:MAP_ANON", MAP_ANON as i64),
        ("const:AT_FDCWD", AT_FDCWD as i64),
        ("const:AT_SYMLINK_NOFOLLOW", AT_SYMLINK_NOFOLLOW as i64),
        ("const:AT_REMOVEDIR", AT_REMOVEDIR as i64),
        ("const:O_RDONLY", O_RDONLY as i64),
        ("const:O_WRONLY", O_WRONLY as i64),
        ("const:O_RDWR", O_RDWR as i64),
        ("const:O_NONBLOCK", O_NONBLOCK as i64),
        ("const:O_APPEND", O_APPEND as i64),
        ("const:O_NOFOLLOW", O_NOFOLLOW as i64),
        ("const:O_CREAT", O_CREAT as i64),
        ("const:O_TRUNC", O_TRUNC as i64),
        ("const:O_EXCL", O_EXCL as i64),
        ("const:O_RESOLVE_BENEATH", O_RESOLVE_BENEATH as i64),
        ("const:O_DIRECTORY", O_DIRECTORY as i64),
        ("const:O_CLOEXEC", O_CLOEXEC as i64),
        ("const:O_NOFOLLOW_ANY", O_NOFOLLOW_ANY as i64),
        ("const:F_SETFD", F_SETFD as i64),
        ("const:F_GETFL", F_GETFL as i64),
        ("const:F_SETFL", F_SETFL as i64),
        ("const:F_NOCACHE", F_NOCACHE as i64),
        ("const:F_BARRIERFSYNC", F_BARRIERFSYNC as i64),
        ("const:FD_CLOEXEC", FD_CLOEXEC as i64),
        ("const:RENAME_SWAP", RENAME_SWAP as i64),
        ("const:RENAME_EXCL", RENAME_EXCL as i64),
        (
            "const:CS_DARWIN_USER_TEMP_DIR",
            CS_DARWIN_USER_TEMP_DIR as i64,
        ),
        (
            "const:CS_DARWIN_USER_CACHE_DIR",
            CS_DARWIN_USER_CACHE_DIR as i64,
        ),
        (
            "const:OS_SYNC_WAIT_ON_ADDRESS_NONE",
            OS_SYNC_WAIT_ON_ADDRESS_NONE as i64,
        ),
        (
            "const:OS_SYNC_WAKE_BY_ADDRESS_NONE",
            OS_SYNC_WAKE_BY_ADDRESS_NONE as i64,
        ),
        (
            "const:OS_CLOCK_MACH_ABSOLUTE_TIME",
            OS_CLOCK_MACH_ABSOLUTE_TIME as i64,
        ),
        (
            "const:QOS_CLASS_USER_INTERACTIVE",
            QOS_CLASS_USER_INTERACTIVE as i64,
        ),
        (
            "const:QOS_CLASS_USER_INITIATED",
            QOS_CLASS_USER_INITIATED as i64,
        ),
        ("const:QOS_CLASS_DEFAULT", QOS_CLASS_DEFAULT as i64),
        ("const:QOS_CLASS_UTILITY", QOS_CLASS_UTILITY as i64),
        ("const:QOS_CLASS_BACKGROUND", QOS_CLASS_BACKGROUND as i64),
        ("const:AF_INET", AF_INET as i64),
        ("const:AF_INET6", AF_INET6 as i64),
        ("const:SOCK_STREAM", SOCK_STREAM as i64),
        ("const:SOCK_DGRAM", SOCK_DGRAM as i64),
        ("const:IPPROTO_TCP", IPPROTO_TCP as i64),
        ("const:IPPROTO_UDP", IPPROTO_UDP as i64),
        ("const:IPPROTO_IPV6", IPPROTO_IPV6 as i64),
        ("const:SOL_SOCKET", SOL_SOCKET as i64),
        ("const:SO_REUSEADDR", SO_REUSEADDR as i64),
        ("const:SO_KEEPALIVE", SO_KEEPALIVE as i64),
        ("const:SO_REUSEPORT", SO_REUSEPORT as i64),
        ("const:SO_NOSIGPIPE", SO_NOSIGPIPE as i64),
        ("const:IPV6_V6ONLY", IPV6_V6ONLY as i64),
        ("const:TCP_NODELAY", TCP_NODELAY as i64),
        #[cfg(not(target_os = "ios"))]
        ("const:WNOHANG", WNOHANG as i64),
        ("const:ENOENT", ENOENT as i64),
        ("const:ENOTCAPABLE", 107),
        ("size:pthread_t", size_of::<PthreadT>() as i64),
        ("align:pthread_t", align_of::<PthreadT>() as i64),
        ("size:pthread_attr_t", size_of::<PthreadAttr>() as i64),
        ("align:pthread_attr_t", align_of::<PthreadAttr>() as i64),
        ("size:timespec", size_of::<Timespec>() as i64),
        ("align:timespec", align_of::<Timespec>() as i64),
        (
            "offset:timespec.tv_sec",
            core::mem::offset_of!(Timespec, tv_sec) as i64,
        ),
        (
            "offset:timespec.tv_nsec",
            core::mem::offset_of!(Timespec, tv_nsec) as i64,
        ),
        ("size:timeval", size_of::<Timeval>() as i64),
        ("align:timeval", align_of::<Timeval>() as i64),
        (
            "offset:timeval.tv_sec",
            core::mem::offset_of!(Timeval, tv_sec) as i64,
        ),
        (
            "offset:timeval.tv_usec",
            core::mem::offset_of!(Timeval, tv_usec) as i64,
        ),
        ("size:rusage", size_of::<Rusage>() as i64),
        ("align:rusage", align_of::<Rusage>() as i64),
        (
            "offset:rusage.ru_minflt",
            core::mem::offset_of!(Rusage, ru_minflt) as i64,
        ),
        (
            "offset:rusage.ru_majflt",
            core::mem::offset_of!(Rusage, ru_majflt) as i64,
        ),
        ("size:stat", size_of::<Stat>() as i64),
        ("align:stat", align_of::<Stat>() as i64),
        (
            "offset:stat.st_dev",
            core::mem::offset_of!(Stat, st_dev) as i64,
        ),
        (
            "offset:stat.st_mode",
            core::mem::offset_of!(Stat, st_mode) as i64,
        ),
        (
            "offset:stat.st_nlink",
            core::mem::offset_of!(Stat, st_nlink) as i64,
        ),
        (
            "offset:stat.st_ino",
            core::mem::offset_of!(Stat, st_ino) as i64,
        ),
        (
            "offset:stat.st_uid",
            core::mem::offset_of!(Stat, st_uid) as i64,
        ),
        (
            "offset:stat.st_gid",
            core::mem::offset_of!(Stat, st_gid) as i64,
        ),
        (
            "offset:stat.st_rdev",
            core::mem::offset_of!(Stat, st_rdev) as i64,
        ),
        (
            "offset:stat.st_atimespec",
            core::mem::offset_of!(Stat, st_atimespec) as i64,
        ),
        (
            "offset:stat.st_mtimespec",
            core::mem::offset_of!(Stat, st_mtimespec) as i64,
        ),
        (
            "offset:stat.st_ctimespec",
            core::mem::offset_of!(Stat, st_ctimespec) as i64,
        ),
        (
            "offset:stat.st_birthtimespec",
            core::mem::offset_of!(Stat, st_birthtimespec) as i64,
        ),
        (
            "offset:stat.st_size",
            core::mem::offset_of!(Stat, st_size) as i64,
        ),
        (
            "offset:stat.st_blocks",
            core::mem::offset_of!(Stat, st_blocks) as i64,
        ),
        (
            "offset:stat.st_blksize",
            core::mem::offset_of!(Stat, st_blksize) as i64,
        ),
    ]
}
