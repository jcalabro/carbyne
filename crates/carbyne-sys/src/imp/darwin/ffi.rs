//! Minimal public `libSystem.B.dylib` FFI declarations for Apple platforms (macOS 15.4+ / iOS 18.4+).

#![allow(unsafe_code)]

use core::ffi::{c_char, c_int, c_void};

pub(super) const CLOCK_REALTIME: u32 = 0;
pub(super) const CLOCK_UPTIME_RAW: u32 = 8;

pub(super) const RUSAGE_SELF: c_int = 0;

pub(super) const PROT_NONE: usize = 0x0;
pub(super) const PROT_READ: usize = 0x1;
pub(super) const PROT_WRITE: usize = 0x2;

pub(super) const MAP_PRIVATE: c_int = 0x0002;
pub(super) const MAP_ANON: c_int = 0x1000;
pub(super) const MAP_FAILED: *mut c_void = core::ptr::without_provenance_mut(usize::MAX);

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

#[link(name = "System", kind = "dylib")]
unsafe extern "C" {
    pub(super) fn _exit(status: c_int) -> !;
    pub(super) fn abort() -> !;
    pub(super) fn close(fd: c_int) -> c_int;
    pub(super) fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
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
    pub(super) fn __error() -> *mut c_int;
}
