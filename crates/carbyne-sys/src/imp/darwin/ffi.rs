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
pub(super) const O_ACCMODE: c_int = 0x0003;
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
pub(super) const F_PREALLOCATE: c_int = 42;
pub(super) const F_NOCACHE: c_int = 48;
pub(super) const F_FULLFSYNC: c_int = 51;
pub(super) const F_SETNOSIGPIPE: c_int = 73;
pub(super) const F_BARRIERFSYNC: c_int = 85;
pub(super) const F_PUNCHHOLE: c_int = 99;
pub(super) const F_ALLOCATEALL: c_uint = 0x0000_0004;
pub(super) const F_PEOFPOSMODE: c_int = 3;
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

pub(super) const EVFILT_READ: i16 = -1;
pub(super) const EVFILT_WRITE: i16 = -2;
pub(super) const EVFILT_PROC: i16 = -5;
pub(super) const EVFILT_SIGNAL: i16 = -6;
pub(super) const EVFILT_TIMER: i16 = -7;
pub(super) const EVFILT_USER: i16 = -10;

pub(super) const EV_ADD: u16 = 0x0001;
pub(super) const EV_DELETE: u16 = 0x0002;
pub(super) const EV_ENABLE: u16 = 0x0004;
pub(super) const EV_DISABLE: u16 = 0x0008;
pub(super) const EV_ONESHOT: u16 = 0x0010;
pub(super) const EV_CLEAR: u16 = 0x0020;
pub(super) const EV_DISPATCH: u16 = 0x0080;
pub(super) const EV_ERROR: u16 = 0x4000;
pub(super) const EV_EOF: u16 = 0x8000;

pub(super) const KEVENT_FLAG_NONE: c_uint = 0x0000;
pub(super) const KEVENT_FLAG_IMMEDIATE: c_uint = 0x0001;

pub(super) const NOTE_TRIGGER: u32 = 0x0100_0000;
pub(super) const NOTE_NSECONDS: u32 = 0x0000_0004;
pub(super) const NOTE_LEEWAY: u32 = 0x0000_0010;
pub(super) const NOTE_CRITICAL: u32 = 0x0000_0020;
pub(super) const NOTE_EXIT: u32 = 0x8000_0000;
pub(super) const NOTE_EXITSTATUS: u32 = 0x0400_0000;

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
pub(super) const SO_LINGER: c_int = 0x0080;
pub(super) const SO_REUSEPORT: c_int = 0x0200;
pub(super) const SO_ERROR: c_int = 0x1007;
pub(super) const SO_NOSIGPIPE: c_int = 0x1022;
pub(super) const IPV6_V6ONLY: c_int = 27;
pub(super) const TCP_NODELAY: c_int = 1;
pub(super) const MSG_NOSIGNAL: c_int = 0x8_0000;
pub(super) const SHUT_RD: c_int = 0;
pub(super) const SHUT_WR: c_int = 1;
pub(super) const SHUT_RDWR: c_int = 2;

#[cfg(not(target_os = "ios"))]
pub(super) const WNOHANG: c_int = 1;
#[cfg(not(target_os = "ios"))]
pub(super) const PROC_PIDLISTFDS: c_int = 1;
#[cfg(not(target_os = "ios"))]
pub(super) const POSIX_SPAWN_SETSIGDEF: i16 = 0x0004;
#[cfg(not(target_os = "ios"))]
pub(super) const POSIX_SPAWN_SETSIGMASK: i16 = 0x0008;
#[cfg(not(target_os = "ios"))]
pub(super) const POSIX_SPAWN_CLOEXEC_DEFAULT: i16 = 0x4000;
#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
pub(super) const SA_RESTART: c_int = 0x0002;
#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
pub(super) const SIG_DFL: usize = 0;
#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
pub(super) const SIG_IGN: usize = 1;

pub(super) const DNS_SERVICE_ERR_NO_ERROR: i32 = 0;
pub(super) const DNS_SERVICE_ERR_NO_SUCH_RECORD: i32 = -65554;
pub(super) const DNS_SERVICE_ERR_TIMEOUT: i32 = -65568;
pub(super) const DNS_SERVICE_FLAGS_MORE_COMING: u32 = 0x1;
pub(super) const DNS_SERVICE_FLAGS_ADD: u32 = 0x2;
pub(super) const DNS_SERVICE_FLAGS_TIMEOUT: u32 = 0x1_0000;
pub(super) const DNS_SERVICE_PROTOCOL_IPV4: u32 = 0x1;
pub(super) const DNS_SERVICE_PROTOCOL_IPV6: u32 = 0x2;

pub(super) const EPERM: c_int = 1;
pub(super) const ENOENT: c_int = 2;
pub(super) const EINPROGRESS: c_int = 36;

pub(super) type PthreadT = *mut c_void;
#[cfg(not(target_os = "ios"))]
pub(super) type PosixSpawnFileActions = *mut c_void;
#[cfg(not(target_os = "ios"))]
pub(super) type PosixSpawnAttr = *mut c_void;
pub(super) type DnsServiceRef = *mut c_void;
pub(super) type DnsServiceGetAddrInfoReply = unsafe extern "C" fn(
    sd_ref: DnsServiceRef,
    flags: u32,
    interface_index: u32,
    error_code: i32,
    hostname: *const c_char,
    address: *const c_void,
    ttl: u32,
    context: *mut c_void,
);

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
pub(super) struct SigAction {
    pub(super) sa_handler: usize,
    pub(super) sa_mask: u32,
    pub(super) sa_flags: c_int,
}

#[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
const _: () = {
    assert!(size_of::<SigAction>() == 16);
    assert!(align_of::<SigAction>() == 8);
    assert!(core::mem::offset_of!(SigAction, sa_handler) == 0);
    assert!(core::mem::offset_of!(SigAction, sa_mask) == 8);
    assert!(core::mem::offset_of!(SigAction, sa_flags) == 12);
};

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

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kevent64 {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: i64,
    pub udata: u64,
    pub ext: [u64; 2],
}

const _: () = {
    assert!(size_of::<Kevent64>() == 48);
    assert!(align_of::<Kevent64>() == 8);
    assert!(core::mem::offset_of!(Kevent64, ident) == 0);
    assert!(core::mem::offset_of!(Kevent64, filter) == 8);
    assert!(core::mem::offset_of!(Kevent64, flags) == 10);
    assert!(core::mem::offset_of!(Kevent64, fflags) == 12);
    assert!(core::mem::offset_of!(Kevent64, data) == 16);
    assert!(core::mem::offset_of!(Kevent64, udata) == 24);
    assert!(core::mem::offset_of!(Kevent64, ext) == 32);
};

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
pub(super) struct Fstore {
    pub(super) fst_flags: c_uint,
    pub(super) fst_posmode: c_int,
    pub(super) fst_offset: i64,
    pub(super) fst_length: i64,
    pub(super) fst_bytesalloc: i64,
}

const _: () = {
    assert!(size_of::<Fstore>() == 32);
    assert!(align_of::<Fstore>() == 8);
    assert!(core::mem::offset_of!(Fstore, fst_flags) == 0);
    assert!(core::mem::offset_of!(Fstore, fst_posmode) == 4);
    assert!(core::mem::offset_of!(Fstore, fst_offset) == 8);
    assert!(core::mem::offset_of!(Fstore, fst_length) == 16);
    assert!(core::mem::offset_of!(Fstore, fst_bytesalloc) == 24);
};

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Fpunchhole {
    pub(super) fp_flags: c_uint,
    pub(super) reserved: c_uint,
    pub(super) fp_offset: i64,
    pub(super) fp_length: i64,
}

const _: () = {
    assert!(size_of::<Fpunchhole>() == 24);
    assert!(align_of::<Fpunchhole>() == 8);
    assert!(core::mem::offset_of!(Fpunchhole, fp_flags) == 0);
    assert!(core::mem::offset_of!(Fpunchhole, reserved) == 4);
    assert!(core::mem::offset_of!(Fpunchhole, fp_offset) == 8);
    assert!(core::mem::offset_of!(Fpunchhole, fp_length) == 16);
};

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Iovec {
    pub(super) iov_base: *mut c_void,
    pub(super) iov_len: usize,
}

const _: () = {
    assert!(size_of::<Iovec>() == 16);
    assert!(align_of::<Iovec>() == 8);
    assert!(core::mem::offset_of!(Iovec, iov_base) == 0);
    assert!(core::mem::offset_of!(Iovec, iov_len) == 8);
};

#[link(name = "System", kind = "dylib")]
unsafe extern "C" {
    pub(super) fn _exit(status: c_int) -> !;
    pub(super) fn abort() -> !;
    pub(super) fn close(fd: c_int) -> c_int;
    pub(super) fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub(super) fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub(super) fn pread(fd: c_int, buf: *mut c_void, count: usize, offset: i64) -> isize;
    pub(super) fn pwrite(fd: c_int, buf: *const c_void, count: usize, offset: i64) -> isize;
    pub(super) fn preadv(fd: c_int, iov: *const Iovec, iovcnt: c_int, offset: i64) -> isize;
    pub(super) fn pwritev(fd: c_int, iov: *const Iovec, iovcnt: c_int, offset: i64) -> isize;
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
    pub(super) fn kqueue() -> c_int;
    pub(super) fn kevent64(
        kq: c_int,
        changelist: *const Kevent64,
        nchanges: c_int,
        eventlist: *mut Kevent64,
        nevents: c_int,
        flags: c_uint,
        timeout: *const Timespec,
    ) -> c_int;
    pub(super) fn confstr(name: c_int, buf: *mut c_char, len: usize) -> usize;
    pub(super) fn getpagesize() -> c_int;
    #[cfg(target_os = "ios")]
    pub(super) fn os_proc_available_memory() -> usize;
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
    #[cfg(target_os = "macos")]
    pub(super) fn getentropy(buf: *mut c_void, buflen: usize) -> c_int;
    #[cfg(target_os = "ios")]
    pub(super) fn CCRandomGenerateBytes(bytes: *mut c_void, count: usize) -> i32;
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
    pub(super) fn getsockopt(
        socket: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *mut c_void,
        option_len: *mut u32,
    ) -> c_int;
    pub(super) fn bind(socket: c_int, address: *const c_void, address_len: u32) -> c_int;
    pub(super) fn listen(socket: c_int, backlog: c_int) -> c_int;
    pub(super) fn accept(socket: c_int, address: *mut c_void, address_len: *mut u32) -> c_int;
    pub(super) fn connect(socket: c_int, address: *const c_void, address_len: u32) -> c_int;
    pub(super) fn recv(socket: c_int, buffer: *mut c_void, length: usize, flags: c_int) -> isize;
    pub(super) fn send(socket: c_int, buffer: *const c_void, length: usize, flags: c_int) -> isize;
    pub(super) fn recvfrom(
        socket: c_int,
        buffer: *mut c_void,
        length: usize,
        flags: c_int,
        address: *mut c_void,
        address_len: *mut u32,
    ) -> isize;
    pub(super) fn sendto(
        socket: c_int,
        buffer: *const c_void,
        length: usize,
        flags: c_int,
        dest_addr: *const c_void,
        dest_len: u32,
    ) -> isize;
    pub(super) fn shutdown(socket: c_int, how: c_int) -> c_int;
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
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawn(
        pid: *mut c_int,
        path: *const c_char,
        file_actions: *const PosixSpawnFileActions,
        attrp: *const PosixSpawnAttr,
        argv: *const *mut c_char,
        envp: *const *mut c_char,
    ) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawn_file_actions_init(file_actions: *mut PosixSpawnFileActions) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawn_file_actions_destroy(
        file_actions: *mut PosixSpawnFileActions,
    ) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawn_file_actions_adddup2(
        file_actions: *mut PosixSpawnFileActions,
        filedes: c_int,
        newfiledes: c_int,
    ) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawn_file_actions_addinherit_np(
        file_actions: *mut PosixSpawnFileActions,
        filedes: c_int,
    ) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawn_file_actions_addfchdir_np(
        file_actions: *mut PosixSpawnFileActions,
        filedes: c_int,
    ) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawnattr_init(attr: *mut PosixSpawnAttr) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawnattr_destroy(attr: *mut PosixSpawnAttr) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawnattr_setflags(attr: *mut PosixSpawnAttr, flags: i16) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawnattr_setsigmask(
        attr: *mut PosixSpawnAttr,
        sigmask: *const u32,
    ) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn posix_spawnattr_setsigdefault(
        attr: *mut PosixSpawnAttr,
        sigdefault: *const u32,
    ) -> c_int;
    #[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
    pub(super) fn sigaction(sig: c_int, act: *const SigAction, oact: *mut SigAction) -> c_int;
    #[cfg(not(target_os = "ios"))]
    pub(super) fn proc_pidinfo(
        pid: c_int,
        flavor: c_int,
        arg: u64,
        buffer: *mut c_void,
        buffersize: c_int,
    ) -> c_int;
    pub(super) fn DNSServiceGetAddrInfo(
        sd_ref: *mut DnsServiceRef,
        flags: u32,
        interface_index: u32,
        protocol: u32,
        hostname: *const c_char,
        callback: DnsServiceGetAddrInfoReply,
        context: *mut c_void,
    ) -> i32;
    pub(super) fn DNSServiceRefSockFD(sd_ref: DnsServiceRef) -> c_int;
    pub(super) fn DNSServiceProcessResult(sd_ref: DnsServiceRef) -> i32;
    pub(super) fn DNSServiceRefDeallocate(sd_ref: DnsServiceRef);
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
        ("const:O_ACCMODE", O_ACCMODE as i64),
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
        ("const:F_PREALLOCATE", F_PREALLOCATE as i64),
        ("const:F_NOCACHE", F_NOCACHE as i64),
        ("const:F_FULLFSYNC", F_FULLFSYNC as i64),
        ("const:F_SETNOSIGPIPE", F_SETNOSIGPIPE as i64),
        ("const:F_BARRIERFSYNC", F_BARRIERFSYNC as i64),
        ("const:F_PUNCHHOLE", F_PUNCHHOLE as i64),
        ("const:F_ALLOCATEALL", F_ALLOCATEALL as i64),
        ("const:F_PEOFPOSMODE", F_PEOFPOSMODE as i64),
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
        ("const:EVFILT_READ", EVFILT_READ as i64),
        ("const:EVFILT_WRITE", EVFILT_WRITE as i64),
        ("const:EVFILT_PROC", EVFILT_PROC as i64),
        ("const:EVFILT_SIGNAL", EVFILT_SIGNAL as i64),
        ("const:EVFILT_TIMER", EVFILT_TIMER as i64),
        ("const:EVFILT_USER", EVFILT_USER as i64),
        ("const:EV_ADD", EV_ADD as i64),
        ("const:EV_DELETE", EV_DELETE as i64),
        ("const:EV_ENABLE", EV_ENABLE as i64),
        ("const:EV_DISABLE", EV_DISABLE as i64),
        ("const:EV_ONESHOT", EV_ONESHOT as i64),
        ("const:EV_CLEAR", EV_CLEAR as i64),
        ("const:EV_DISPATCH", EV_DISPATCH as i64),
        ("const:EV_ERROR", EV_ERROR as i64),
        ("const:EV_EOF", EV_EOF as i64),
        ("const:KEVENT_FLAG_NONE", KEVENT_FLAG_NONE as i64),
        ("const:KEVENT_FLAG_IMMEDIATE", KEVENT_FLAG_IMMEDIATE as i64),
        ("const:NOTE_TRIGGER", NOTE_TRIGGER as i64),
        ("const:NOTE_NSECONDS", NOTE_NSECONDS as i64),
        ("const:NOTE_CRITICAL", NOTE_CRITICAL as i64),
        ("const:NOTE_LEEWAY", NOTE_LEEWAY as i64),
        ("const:NOTE_EXIT", NOTE_EXIT as i64),
        ("const:NOTE_EXITSTATUS", NOTE_EXITSTATUS as i64),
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
        ("const:SO_LINGER", SO_LINGER as i64),
        ("const:SO_REUSEPORT", SO_REUSEPORT as i64),
        ("const:SO_ERROR", SO_ERROR as i64),
        ("const:SO_NOSIGPIPE", SO_NOSIGPIPE as i64),
        ("const:IPV6_V6ONLY", IPV6_V6ONLY as i64),
        ("const:TCP_NODELAY", TCP_NODELAY as i64),
        ("const:MSG_NOSIGNAL", MSG_NOSIGNAL as i64),
        ("const:SHUT_RD", SHUT_RD as i64),
        ("const:SHUT_WR", SHUT_WR as i64),
        ("const:SHUT_RDWR", SHUT_RDWR as i64),
        #[cfg(not(target_os = "ios"))]
        ("const:WNOHANG", WNOHANG as i64),
        #[cfg(not(target_os = "ios"))]
        ("const:PROC_PIDLISTFDS", PROC_PIDLISTFDS as i64),
        #[cfg(not(target_os = "ios"))]
        ("const:POSIX_SPAWN_SETSIGDEF", POSIX_SPAWN_SETSIGDEF as i64),
        #[cfg(not(target_os = "ios"))]
        (
            "const:POSIX_SPAWN_SETSIGMASK",
            POSIX_SPAWN_SETSIGMASK as i64,
        ),
        #[cfg(not(target_os = "ios"))]
        (
            "const:POSIX_SPAWN_CLOEXEC_DEFAULT",
            POSIX_SPAWN_CLOEXEC_DEFAULT as i64,
        ),
        #[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
        ("const:SA_RESTART", SA_RESTART as i64),
        #[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
        ("const:SIG_DFL", SIG_DFL as i64),
        #[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
        ("const:SIG_IGN", SIG_IGN as i64),
        (
            "const:DNS_SERVICE_ERR_NO_ERROR",
            DNS_SERVICE_ERR_NO_ERROR as i64,
        ),
        (
            "const:DNS_SERVICE_ERR_NO_SUCH_RECORD",
            DNS_SERVICE_ERR_NO_SUCH_RECORD as i64,
        ),
        (
            "const:DNS_SERVICE_ERR_TIMEOUT",
            DNS_SERVICE_ERR_TIMEOUT as i64,
        ),
        (
            "const:DNS_SERVICE_FLAGS_MORE_COMING",
            DNS_SERVICE_FLAGS_MORE_COMING as i64,
        ),
        ("const:DNS_SERVICE_FLAGS_ADD", DNS_SERVICE_FLAGS_ADD as i64),
        (
            "const:DNS_SERVICE_FLAGS_TIMEOUT",
            DNS_SERVICE_FLAGS_TIMEOUT as i64,
        ),
        (
            "const:DNS_SERVICE_PROTOCOL_IPV4",
            DNS_SERVICE_PROTOCOL_IPV4 as i64,
        ),
        (
            "const:DNS_SERVICE_PROTOCOL_IPV6",
            DNS_SERVICE_PROTOCOL_IPV6 as i64,
        ),
        ("const:EPERM", EPERM as i64),
        ("const:ENOENT", ENOENT as i64),
        ("const:EINPROGRESS", EINPROGRESS as i64),
        ("const:ENOTCAPABLE", 107),
        #[cfg(not(target_os = "ios"))]
        (
            "size:posix_spawn_file_actions_t",
            size_of::<PosixSpawnFileActions>() as i64,
        ),
        #[cfg(not(target_os = "ios"))]
        (
            "align:posix_spawn_file_actions_t",
            align_of::<PosixSpawnFileActions>() as i64,
        ),
        #[cfg(not(target_os = "ios"))]
        ("size:posix_spawnattr_t", size_of::<PosixSpawnAttr>() as i64),
        #[cfg(not(target_os = "ios"))]
        (
            "align:posix_spawnattr_t",
            align_of::<PosixSpawnAttr>() as i64,
        ),
        ("size:DNSServiceRef", size_of::<DnsServiceRef>() as i64),
        ("align:DNSServiceRef", align_of::<DnsServiceRef>() as i64),
        (
            "size:DNSServiceGetAddrInfoReply",
            size_of::<DnsServiceGetAddrInfoReply>() as i64,
        ),
        (
            "align:DNSServiceGetAddrInfoReply",
            align_of::<DnsServiceGetAddrInfoReply>() as i64,
        ),
        #[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
        ("size:sigaction", size_of::<SigAction>() as i64),
        #[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
        ("align:sigaction", align_of::<SigAction>() as i64),
        #[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
        (
            "offset:sigaction.sa_mask",
            core::mem::offset_of!(SigAction, sa_mask) as i64,
        ),
        #[cfg(all(not(target_os = "ios"), not(feature = "hosted")))]
        (
            "offset:sigaction.sa_flags",
            core::mem::offset_of!(SigAction, sa_flags) as i64,
        ),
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
        ("size:kevent64_s", size_of::<Kevent64>() as i64),
        ("align:kevent64_s", align_of::<Kevent64>() as i64),
        (
            "offset:kevent64_s.ident",
            core::mem::offset_of!(Kevent64, ident) as i64,
        ),
        (
            "offset:kevent64_s.filter",
            core::mem::offset_of!(Kevent64, filter) as i64,
        ),
        (
            "offset:kevent64_s.flags",
            core::mem::offset_of!(Kevent64, flags) as i64,
        ),
        (
            "offset:kevent64_s.fflags",
            core::mem::offset_of!(Kevent64, fflags) as i64,
        ),
        (
            "offset:kevent64_s.data",
            core::mem::offset_of!(Kevent64, data) as i64,
        ),
        (
            "offset:kevent64_s.udata",
            core::mem::offset_of!(Kevent64, udata) as i64,
        ),
        (
            "offset:kevent64_s.ext",
            core::mem::offset_of!(Kevent64, ext) as i64,
        ),
        ("size:fstore_t", size_of::<Fstore>() as i64),
        ("align:fstore_t", align_of::<Fstore>() as i64),
        (
            "offset:fstore_t.fst_flags",
            core::mem::offset_of!(Fstore, fst_flags) as i64,
        ),
        (
            "offset:fstore_t.fst_posmode",
            core::mem::offset_of!(Fstore, fst_posmode) as i64,
        ),
        (
            "offset:fstore_t.fst_offset",
            core::mem::offset_of!(Fstore, fst_offset) as i64,
        ),
        (
            "offset:fstore_t.fst_length",
            core::mem::offset_of!(Fstore, fst_length) as i64,
        ),
        (
            "offset:fstore_t.fst_bytesalloc",
            core::mem::offset_of!(Fstore, fst_bytesalloc) as i64,
        ),
        ("size:fpunchhole_t", size_of::<Fpunchhole>() as i64),
        ("align:fpunchhole_t", align_of::<Fpunchhole>() as i64),
        (
            "offset:fpunchhole_t.fp_flags",
            core::mem::offset_of!(Fpunchhole, fp_flags) as i64,
        ),
        (
            "offset:fpunchhole_t.fp_offset",
            core::mem::offset_of!(Fpunchhole, fp_offset) as i64,
        ),
        (
            "offset:fpunchhole_t.fp_length",
            core::mem::offset_of!(Fpunchhole, fp_length) as i64,
        ),
        ("size:iovec", size_of::<Iovec>() as i64),
        ("align:iovec", align_of::<Iovec>() as i64),
        (
            "offset:iovec.iov_base",
            core::mem::offset_of!(Iovec, iov_base) as i64,
        ),
        (
            "offset:iovec.iov_len",
            core::mem::offset_of!(Iovec, iov_len) as i64,
        ),
    ]
}
