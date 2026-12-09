//! Minimal Apple Darwin backend over public `libSystem.B.dylib` APIs (M0).

mod ffi;

use core::ffi::{CStr, c_int};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::cpu::CpuFeatures;
use crate::sys::{Errno, Fd, PageFaults};

pub const PROT_NONE: usize = ffi::PROT_NONE;
pub const PROT_READ: usize = ffi::PROT_READ;
pub const PROT_WRITE: usize = ffi::PROT_WRITE;

// Explicit Linux-only HugeTLB flags are rejected by `mmap_anonymous` on Darwin with `EOPNOTSUPP`.
pub const MAP_HUGETLB: usize = 0x0004_0000;
pub const MAP_HUGE_2MB: usize = 21 << 26;
pub const MAP_HUGE_1GB: usize = 30 << 26;

// Private sentinel advice constants so Linux-only `madvise` hints never collide with Darwin values.
pub const MADV_HUGEPAGE: usize = 0x0001_0001;
pub const MADV_DONTDUMP: usize = 0x0001_0002;
pub const MADV_POPULATE_WRITE: usize = 0x0001_0003;

static CACHED_PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);

#[inline]
#[allow(unsafe_code)]
fn last_errno() -> Errno {
    // SAFETY: `__error()` returns a valid thread-local pointer to `errno` in `libSystem`.
    let ptr = unsafe { ffi::__error() };
    if ptr.is_null() {
        return Errno::EIO;
    }

    // SAFETY: `ptr` is non-null and points to the calling thread's initialized `c_int` errno.
    let raw = unsafe { *ptr };
    translate_darwin_errno(raw)
}

#[inline]
const fn translate_darwin_errno(code: c_int) -> Errno {
    match code {
        1 => Errno::EPERM,
        2 => Errno::ENOENT,
        3 => Errno::ESRCH,
        4 => Errno::EINTR,
        5 => Errno::EIO,
        6 => Errno::ENXIO,
        7 => Errno::E2BIG,
        8 => Errno::ENOEXEC,
        9 => Errno::EBADF,
        10 => Errno::ECHILD,
        11 => Errno::EDEADLK,
        12 => Errno::ENOMEM,
        13 => Errno::EACCES,
        14 => Errno::EFAULT,
        16 => Errno::EBUSY,
        17 => Errno::EEXIST,
        18 => Errno::EXDEV,
        19 => Errno::ENODEV,
        20 => Errno::ENOTDIR,
        21 => Errno::EISDIR,
        22 => Errno::EINVAL,
        23 => Errno::ENFILE,
        24 => Errno::EMFILE,
        27 => Errno::EFBIG,
        28 => Errno::ENOSPC,
        29 => Errno::ESPIPE,
        30 => Errno::EROFS,
        31 => Errno::EMLINK,
        32 => Errno::EPIPE,
        33 => Errno::EDOM,
        34 => Errno::ERANGE,
        35 => Errno::EAGAIN,
        36 => Errno::EINPROGRESS,
        37 => Errno::EALREADY,
        38 => Errno::ENOTSOCK,
        39 => Errno::EDESTADDRREQ,
        40 => Errno::EMSGSIZE,
        41 => Errno::EPROTOTYPE,
        42 => Errno::ENOPROTOOPT,
        43 => Errno::EPROTONOSUPPORT,
        45 | 102 => Errno::EOPNOTSUPP,
        47 => Errno::EAFNOSUPPORT,
        48 => Errno::EADDRINUSE,
        49 => Errno::EADDRNOTAVAIL,
        50 => Errno::ENETDOWN,
        51 => Errno::ENETUNREACH,
        52 => Errno::ENETRESET,
        53 => Errno::ECONNABORTED,
        54 => Errno::ECONNRESET,
        55 => Errno::ENOBUFS,
        56 => Errno::EISCONN,
        57 => Errno::ENOTCONN,
        58 => Errno::ESHUTDOWN,
        60 => Errno::ETIMEDOUT,
        61 => Errno::ECONNREFUSED,
        62 => Errno::ELOOP,
        63 => Errno::ENAMETOOLONG,
        64 => Errno::EHOSTDOWN,
        65 => Errno::EHOSTUNREACH,
        66 => Errno::ENOTEMPTY,
        70 => Errno::ESTALE,
        78 => Errno::ENOSYS,
        84 => Errno::EOVERFLOW,
        89 => Errno::ECANCELED,
        94 => Errno::EBADMSG,
        100 => Errno::EPROTO,
        101 => Errno::ETIME,
        other => {
            if other > 0 && other <= 65_535 {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                Errno::from_raw(other as u16)
            } else {
                Errno::EIO
            }
        }
    }
}

#[allow(unsafe_code)]
pub(crate) fn os_page_size() -> usize {
    let cached = CACHED_PAGE_SIZE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }

    // SAFETY: `getpagesize` takes no arguments and always returns a positive page size.
    let raw = unsafe { ffi::getpagesize() };
    let pg = usize::try_from(raw)
        .ok()
        .filter(|&sz| sz >= 4096 && sz.is_power_of_two())
        .unwrap_or(16_384);
    CACHED_PAGE_SIZE.store(pg, Ordering::Relaxed);
    pg
}

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
unsafe extern "Rust" {
    fn __carbyne_main(args: crate::ProcessArgs) -> i32;
}

/// Anchor referenced by `carbyne_sys::entry!` so `ld64` pulls this CGU (including C `main`) out
/// of `libcarbyne_sys.rlib` even under `-Wl,-dead_strip`.
///
/// # Safety
///
/// Internal linker anchor only; must never be called directly.
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
pub unsafe extern "C" fn __carbyne_start() -> ! {
    let _ = core::hint::black_box(main as *const () as usize);
    exit(101)
}

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn main(
    arg_count: c_int,
    argv: *const *const u8,
    envp: *const *const u8,
    apple: *const *const u8,
) -> c_int {
    use core::cell::UnsafeCell;
    use core::sync::atomic::AtomicBool;

    struct SyncRandom(UnsafeCell<[u8; 16]>);
    // SAFETY: Written once at startup prior to creating shared `&'static [u8; 16]` borrows.
    unsafe impl Sync for SyncRandom {}

    static RANDOM_INIT: AtomicBool = AtomicBool::new(false);
    static STARTUP_RANDOM: SyncRandom = SyncRandom(UnsafeCell::new([0u8; 16]));

    let page_size = os_page_size();

    let random_ref = if RANDOM_INIT.swap(true, Ordering::SeqCst) {
        None
    } else {
        let mut buf = [0u8; 16];
        if getrandom_fill(&mut buf).is_ok() {
            let dst = STARTUP_RANDOM.0.get();
            // SAFETY: Guarded by `RANDOM_INIT` so this write executes at most once before any borrow.
            unsafe {
                core::ptr::write(dst, buf);
            }

            // SAFETY: `STARTUP_RANDOM` is immutable for the rest of the process lifetime.
            Some(unsafe { &*dst })
        } else {
            None
        }
    };

    let exec_path = if apple.is_null() {
        None
    } else {
        // SAFETY: `dyld` passes a NULL-terminated `apple` pointer array to `main`.
        let first = unsafe { *apple };
        if first.is_null() {
            None
        } else {
            const PREFIX: &[u8] = b"executable_path=";
            // SAFETY: `first` is a NUL-terminated string owned by the dyld startup frame.
            let len = unsafe { crate::mem::c_string_len(first) };
            // SAFETY: `first..first + len` is valid for reads.
            let bytes = unsafe { core::slice::from_raw_parts(first, len) };
            if bytes.starts_with(PREFIX) {
                // SAFETY: `PREFIX.len() <= len`, so advancing stays within the same NUL-terminated string.
                Some(unsafe { first.add(PREFIX.len()) })
            } else {
                Some(first)
            }
        }
    };

    // SAFETY: `dyld` guarantees `argv`, `envp`, and `apple` strings remain immutable for `'static`.
    let proc_args = unsafe {
        crate::ProcessArgs::from_darwin_main(
            arg_count, argv, envp, page_size, random_ref, exec_path,
        )
    };

    crate::cpu::init_from_auxv(0, 0);

    // SAFETY: `__carbyne_main` is defined by `carbyne_sys::entry!` with `extern "Rust"` ABI.
    let code = unsafe { __carbyne_main(proc_args) };
    exit(code)
}

#[allow(unsafe_code)]
pub fn close_fd(fd: Fd) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    // SAFETY: Closing a file descriptor cannot violate Rust memory safety.
    let ret = unsafe { ffi::close(fd.as_raw()) };
    if ret != 0 {
        return Err(last_errno());
    }

    Ok(())
}

#[allow(unsafe_code)]
pub fn write(fd: Fd, buf: &[u8]) -> Result<usize, Errno> {
    // SAFETY: `buf` is valid for reads of `buf.len()` bytes.
    let ret = unsafe { ffi::write(fd.as_raw(), buf.as_ptr().cast(), buf.len()) };
    if ret < 0 {
        return Err(last_errno());
    }

    Ok(ret.cast_unsigned())
}

pub fn write_all(fd: Fd, mut buf: &[u8]) -> Result<(), Errno> {
    while !buf.is_empty() {
        match write(fd, buf) {
            Ok(0) => return Err(Errno::EPIPE),
            Ok(n) => {
                buf = buf.get(n..).ok_or(Errno::EINVAL)?;
            }
            Err(Errno::EINTR) => {}
            Err(err) => return Err(err),
        }
    }

    Ok(())
}

#[allow(unsafe_code)]
pub fn exit(code: i32) -> ! {
    // SAFETY: `_exit` terminates the process immediately without running C `atexit` handlers.
    unsafe { ffi::_exit(code) }
}

pub fn exit_group(code: i32) -> ! {
    exit(code)
}

#[cfg(all(not(test), not(feature = "hosted")))]
#[allow(unsafe_code)]
pub(crate) fn abort() -> ! {
    // SAFETY: Terminates the process via `SIGABRT` so CrashReporter records a crash report.
    unsafe { ffi::abort() }
}

#[cfg(all(not(miri), not(target_arch = "x86_64")))]
pub fn ensure_os_page_aligned(page_size: usize) -> Result<(), Errno> {
    let os_pg = os_page_size();
    if page_size < os_pg || !page_size.is_multiple_of(os_pg) {
        return Err(Errno::EINVAL);
    }

    Ok(())
}

#[allow(unsafe_code)]
pub fn mmap_anonymous(len: usize, prot: usize, extra_flags: usize) -> Result<NonNull<u8>, Errno> {
    if extra_flags != 0 {
        return Err(Errno::EOPNOTSUPP);
    }

    let prot_i32 = c_int::try_from(prot).map_err(|_| Errno::EINVAL)?;
    // SAFETY: Anonymous private `mmap` with `addr = NULL`, `fd = -1`, `offset = 0` creates a
    // fresh disjoint mapping without mutating existing Rust allocations.
    let raw = unsafe {
        ffi::mmap(
            core::ptr::null_mut(),
            len,
            prot_i32,
            ffi::MAP_PRIVATE | ffi::MAP_ANON,
            -1,
            0,
        )
    };

    if raw == ffi::MAP_FAILED {
        return Err(last_errno());
    }

    NonNull::new(raw.cast::<u8>()).ok_or(Errno::ENOMEM)
}

/// # Safety
///
/// `[ptr..ptr + len]` must be page-aligned and belong to a mapping owned by the caller.
#[allow(unsafe_code)]
pub unsafe fn mprotect_region(ptr: NonNull<u8>, len: usize, prot: usize) -> Result<(), Errno> {
    let prot_i32 = c_int::try_from(prot).map_err(|_| Errno::EINVAL)?;
    // SAFETY: Caller guarantees `[ptr..ptr + len]` is a valid owned page-aligned mapping span.
    let ret = unsafe { ffi::mprotect(ptr.as_ptr().cast(), len, prot_i32) };
    if ret != 0 {
        return Err(last_errno());
    }

    Ok(())
}

/// # Safety
///
/// `[ptr..ptr + len]` must belong to a mapping owned by the caller, and `advice` must preserve
/// memory safety of live borrows.
#[allow(unsafe_code)]
pub unsafe fn madvise_region(ptr: NonNull<u8>, len: usize, advice: usize) -> Result<(), Errno> {
    if advice == MADV_POPULATE_WRITE {
        // Darwin has no `MADV_POPULATE_WRITE`; trigger the caller's writable page-touch loop.
        return Err(Errno::EOPNOTSUPP);
    }

    if advice == MADV_HUGEPAGE || advice == MADV_DONTDUMP {
        // Best-effort Linux-only hints are documented no-ops on Darwin.
        return Ok(());
    }

    let adv_i32 = c_int::try_from(advice).map_err(|_| Errno::EINVAL)?;
    // SAFETY: Caller guarantees `[ptr..ptr + len]` is an owned mapping and `advice` is safe.
    let ret = unsafe { ffi::madvise(ptr.as_ptr().cast(), len, adv_i32) };
    if ret != 0 {
        return Err(last_errno());
    }

    Ok(())
}

/// # Safety
///
/// `[ptr..ptr + len]` must belong to a valid mapping owned by the caller.
#[allow(unsafe_code)]
pub unsafe fn mlock_region(ptr: NonNull<u8>, len: usize, _on_fault: bool) -> Result<(), Errno> {
    // SAFETY: `mlock` pins pages into RAM without modifying memory contents.
    let ret = unsafe { ffi::mlock(ptr.as_ptr().cast(), len) };
    if ret != 0 {
        return Err(last_errno());
    }

    Ok(())
}

/// # Safety
///
/// `[ptr..ptr + len]` must be a page-aligned mapping exclusively owned by the caller with no live borrows.
#[allow(unsafe_code)]
pub unsafe fn munmap_region(ptr: NonNull<u8>, len: usize) -> Result<(), Errno> {
    // SAFETY: Caller guarantees exclusive ownership and no live references into `[ptr..ptr + len]`.
    let ret = unsafe { ffi::munmap(ptr.as_ptr().cast(), len) };
    if ret != 0 {
        return Err(last_errno());
    }

    Ok(())
}

/// Darwin clock handle backed by `libSystem` (`clock_gettime_nsec_np` / `clock_gettime`).
#[derive(Debug, Clone, Copy)]
pub struct OsClockSource;

impl OsClockSource {
    #[must_use]
    pub const fn syscall_only() -> Self {
        Self
    }

    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn from_args(_args: crate::ProcessArgs) -> Self {
        Self
    }

    #[must_use]
    pub const fn uses_vdso(self) -> bool {
        false
    }

    #[inline]
    pub fn monotonic_nanos(self) -> Result<u64, Errno> {
        monotonic_nanos()
    }

    #[inline]
    pub fn realtime_clock(self) -> Result<(i64, u32), Errno> {
        realtime_clock()
    }
}

/// Monotonic nanoseconds pausing across system sleep (`CLOCK_UPTIME_RAW`, matching Linux `CLOCK_MONOTONIC`).
#[allow(unsafe_code)]
pub fn monotonic_nanos() -> Result<u64, Errno> {
    // SAFETY: `CLOCK_UPTIME_RAW` is a valid Darwin clock ID; returns `0` and sets `errno` on failure.
    let ns = unsafe { ffi::clock_gettime_nsec_np(ffi::CLOCK_UPTIME_RAW) };
    if ns == 0 {
        return Err(last_errno());
    }

    Ok(ns)
}

/// Wall-clock `(secs, subsec_nanos)` since `1970-01-01T00:00:00Z` via `CLOCK_REALTIME`.
#[allow(unsafe_code)]
pub fn realtime_clock() -> Result<(i64, u32), Errno> {
    let mut ts = ffi::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    // SAFETY: `ts` is a valid writable `struct timespec`.
    let ret = unsafe { ffi::clock_gettime(ffi::CLOCK_REALTIME, &raw mut ts) };
    if ret != 0 {
        return Err(last_errno());
    }

    let nsec = u32::try_from(ts.tv_nsec).map_err(|_| Errno::EINVAL)?;
    if nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }

    Ok((ts.tv_sec, nsec))
}

/// Reads up to `256` bytes of OS cryptographic entropy via `getentropy(2)`.
#[allow(unsafe_code)]
pub fn getrandom(buf: &mut [u8]) -> Result<usize, Errno> {
    const MAX_GETENTROPY_LEN: usize = 256;

    if buf.is_empty() {
        return Ok(0);
    }

    let step = buf.len().min(MAX_GETENTROPY_LEN);
    // SAFETY: `buf` is valid for writes of at least `step` bytes, and `step <= 256`.
    let ret = unsafe { ffi::getentropy(buf.as_mut_ptr().cast(), step) };
    if ret != 0 {
        return Err(last_errno());
    }

    Ok(step)
}

/// Fills the entirety of `buf` with OS entropy via 256-byte chunked `getentropy(2)`.
pub fn getrandom_fill(buf: &mut [u8]) -> Result<(), Errno> {
    for chunk in buf.chunks_mut(256) {
        let _ = getrandom(chunk)?;
    }

    Ok(())
}

/// Queries cumulative minor and major page-fault counts for the calling process (`getrusage`).
#[allow(unsafe_code)]
pub fn page_fault_counts() -> Result<PageFaults, Errno> {
    let mut ru = ffi::Rusage {
        ru_utime: ffi::Timeval {
            tv_sec: 0,
            tv_usec: 0,
            _pad: 0,
        },
        ru_stime: ffi::Timeval {
            tv_sec: 0,
            tv_usec: 0,
            _pad: 0,
        },
        ru_maxrss: 0,
        ru_ixrss: 0,
        ru_idrss: 0,
        ru_isrss: 0,
        ru_minflt: 0,
        ru_majflt: 0,
        reserved: [0; 8],
    };

    // SAFETY: `ru` is a valid writable `struct rusage` matching Darwin arm64 ABI.
    let ret = unsafe { ffi::getrusage(ffi::RUSAGE_SELF, &raw mut ru) };
    if ret != 0 {
        return Err(last_errno());
    }

    let minor = u64::try_from(ru.ru_minflt).map_err(|_| Errno::EINVAL)?;
    let major = u64::try_from(ru.ru_majflt).map_err(|_| Errno::EINVAL)?;
    Ok(PageFaults { minor, major })
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
fn sysctl_flag(name: &CStr) -> bool {
    let mut val: c_int = 0;
    let mut len = size_of::<c_int>();
    // SAFETY: `name` is a NUL-terminated C string; `val` and `len` are valid writable stack locals.
    let ret = unsafe {
        ffi::sysctlbyname(
            name.as_ptr(),
            (&raw mut val).cast(),
            &raw mut len,
            core::ptr::null(),
            0,
        )
    };

    ret == 0 && len == size_of::<c_int>() && val != 0
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn detect_arm64_cpu_features() -> CpuFeatures {
    let mut bits = CpuFeatures::ARM_NEON.bits();

    if sysctl_flag(c"hw.optional.arm.FEAT_AES") {
        bits |= CpuFeatures::ARM_AES.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_PMULL") {
        bits |= CpuFeatures::ARM_PMULL.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_SHA1") {
        bits |= CpuFeatures::ARM_SHA1.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_SHA256") {
        bits |= CpuFeatures::ARM_SHA2.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_CRC32") || sysctl_flag(c"hw.optional.armv8_crc32") {
        bits |= CpuFeatures::ARM_CRC32.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_LSE") || sysctl_flag(c"hw.optional.armv8_1_atomics") {
        bits |= CpuFeatures::ARM_ATOMICS.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_SHA3") || sysctl_flag(c"hw.optional.armv8_2_sha3") {
        bits |= CpuFeatures::ARM_SHA3.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_SHA512") || sysctl_flag(c"hw.optional.armv8_2_sha512") {
        bits |= CpuFeatures::ARM_SHA512.bits();
    }

    if sysctl_flag(c"hw.optional.arm.FEAT_BTI") {
        bits |= CpuFeatures::ARM_BTI.bits();
    }

    CpuFeatures::from_bits(bits)
}
