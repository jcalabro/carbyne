#![allow(clippy::redundant_pub_crate)]

#[cfg(target_arch = "aarch64")]
mod aarch64;
pub mod clone;
pub mod futex;
pub mod topology;
pub mod uring;
mod vdso;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(all(target_arch = "aarch64", not(miri)))]
use aarch64 as arch;
#[cfg(all(target_arch = "x86_64", not(miri)))]
use x86_64 as arch;

use core::ptr::NonNull;

use super::{Errno, Fd, PageFaults};

#[cfg(not(miri))]
pub(crate) const PROT_NONE: usize = 0x0;
#[cfg(not(miri))]
pub(crate) const PROT_READ: usize = 0x1;
#[cfg(not(miri))]
pub(crate) const PROT_WRITE: usize = 0x2;

#[cfg(not(miri))]
const MAP_SHARED: usize = 0x01;
#[cfg(not(miri))]
const MAP_PRIVATE: usize = 0x02;
#[cfg(not(miri))]
const MAP_ANONYMOUS: usize = 0x20;
#[cfg(not(miri))]
const MAP_POPULATE: usize = 0x0000_8000;
#[cfg(not(miri))]
pub(crate) const MAP_HUGETLB: usize = 0x0004_0000;
#[cfg(not(miri))]
pub(crate) const MAP_HUGE_2MB: usize = 21 << 26;
#[cfg(not(miri))]
pub(crate) const MAP_HUGE_1GB: usize = 30 << 26;

#[cfg(not(miri))]
pub(crate) const MADV_HUGEPAGE: usize = 14;
#[cfg(not(miri))]
pub(crate) const MADV_DONTDUMP: usize = 16;
#[cfg(not(miri))]
pub(crate) const MADV_POPULATE_WRITE: usize = 23;

#[cfg(not(miri))]
const MLOCK_ONFAULT: usize = 0x01;
#[cfg(not(miri))]
const CLOCK_REALTIME: usize = 0;
#[cfg(not(miri))]
const CLOCK_MONOTONIC: usize = 1;
#[cfg(not(miri))]
const RUSAGE_SELF: usize = 0;

#[cfg(all(not(test), not(miri)))]
pub use arch::_start as __rcore_start;

#[cfg(all(not(test), not(miri)))]
#[allow(unsafe_code)]
unsafe extern "Rust" {
    fn __rcore_main(args: crate::ProcessArgs) -> i32;
}

#[cfg(all(not(test), not(miri)))]
#[allow(unsafe_code)]
extern "C" fn entry_trampoline(initial_sp: *const usize) -> ! {
    // SAFETY: `initial_sp` is the unmodified stack pointer handed to `_start` by
    // the kernel ELF loader and remains valid for the entire lifetime of the process.
    let args = unsafe { crate::ProcessArgs::from_raw_stack(initial_sp) };

    crate::mem::init_auxv_hwcaps(
        args.aux_value(crate::AuxKey::HWCAP).unwrap_or(0),
        args.aux_value(crate::AuxKey::HWCAP2).unwrap_or(0),
    );

    // SAFETY: `__rcore_main` is defined by `rcore::entry!` with `extern "Rust"` ABI.
    let code = unsafe { __rcore_main(args) };

    exit_group(code)
}

/// Miri entrypoint helper invoked by `rcore::entry!`'s `miri_start`.
/// Synthesizes a valid Linux ELF startup stack frame from Miri's `(argc, argv)` so
/// `ProcessArgs::from_raw_stack` is exercised under Miri with strict provenance.
///
/// # Safety
///
/// Must be called at most once on the initial thread with Miri's valid `(argc, argv)`
/// startup arguments (where `argv` is null or points to `argc` valid NUL-terminated
/// string pointers valid for `'static`).
#[cfg(all(not(test), miri))]
#[allow(unsafe_code)]
pub unsafe fn __rcore_miri_start(
    argc: isize,
    argv: *const *const u8,
    main_fn: fn(crate::ProcessArgs) -> i32,
) -> isize {
    use core::sync::atomic::{AtomicBool, Ordering};

    const MAX_MIRI_ARGS: usize = 32;
    const RANDOM_BYTES: [u8; 16] = *b"rcore-miri-seed!";
    const EXEC_NAME: &[u8] = b"/miri/rcore_bin\0";
    const ENV0: &[u8] = b"RCORE_ENV=miri\0";
    const ENV1: &[u8] = b"TERM=dumb\0";

    #[repr(C, align(16))]
    struct MiriFrame {
        slots: [*const u8; 2 + MAX_MIRI_ARGS + 3 + 8],
    }

    struct SyncFrame(core::cell::UnsafeCell<MiriFrame>);

    // SAFETY: Guarded by `STARTED` so `STARTUP_FRAME` is written at most once before any shared borrow.
    unsafe impl Sync for SyncFrame {}

    static STARTED: AtomicBool = AtomicBool::new(false);
    static STARTUP_FRAME: SyncFrame = SyncFrame(core::cell::UnsafeCell::new(MiriFrame {
        slots: [core::ptr::null(); 2 + MAX_MIRI_ARGS + 3 + 8],
    }));

    if STARTED.swap(true, Ordering::SeqCst) {
        return 101;
    }

    let count = usize::try_from(argc).unwrap_or(0).min(MAX_MIRI_ARGS);
    let mut frame = MiriFrame {
        slots: [core::ptr::null(); 2 + MAX_MIRI_ARGS + 3 + 8],
    };

    let mut idx = 0usize;
    while idx < count && !argv.is_null() {
        // SAFETY: Miri passes `argv` with `argc` valid pointer slots.
        let slot = unsafe { argv.add(idx) };
        // SAFETY: `slot` is readable within `argv`.
        let arg_ptr = unsafe { *slot };

        frame.slots[1 + idx] = arg_ptr;
        idx += 1;
    }

    let actual_argc = idx;
    frame.slots[0] = core::ptr::without_provenance(actual_argc);
    frame.slots[1 + actual_argc] = core::ptr::null();

    let env_base = 2 + actual_argc;
    frame.slots[env_base] = ENV0.as_ptr();
    frame.slots[env_base + 1] = ENV1.as_ptr();
    frame.slots[env_base + 2] = core::ptr::null();

    let aux_base = env_base + 3;
    frame.slots[aux_base] = core::ptr::without_provenance(crate::AuxKey::PAGESZ.as_raw());
    frame.slots[aux_base + 1] = core::ptr::without_provenance(4096);
    frame.slots[aux_base + 2] = core::ptr::without_provenance(crate::AuxKey::RANDOM.as_raw());
    frame.slots[aux_base + 3] = RANDOM_BYTES.as_ptr();
    frame.slots[aux_base + 4] = core::ptr::without_provenance(crate::AuxKey::EXECFN.as_raw());
    frame.slots[aux_base + 5] = EXEC_NAME.as_ptr();
    frame.slots[aux_base + 6] = core::ptr::without_provenance(crate::AuxKey::NULL.as_raw());
    frame.slots[aux_base + 7] = core::ptr::null();

    let dst = STARTUP_FRAME.0.get();

    // SAFETY: `STARTED` guarantees this write runs once prior to creating any `&'static` references.
    unsafe {
        core::ptr::write(dst, frame);
    }

    let sp = dst.cast::<usize>().cast_const();

    // SAFETY: `sp` points to `STARTUP_FRAME`, valid and immutable for `'static`.
    let args = unsafe { crate::ProcessArgs::from_raw_stack(sp) };

    main_fn(args) as isize
}

#[cfg(not(miri))]
#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn decode(ret: isize) -> Result<usize, Errno> {
    // Linux encodes syscall errors in `-4095..=-1` (`-MAX_ERRNO..=-1`); all other
    // values (including high 57-bit LA57 addresses) are successful return values.
    let raw = ret.cast_unsigned();
    if raw >= (-4095isize).cast_unsigned() {
        return Err(Errno::from_raw(ret.wrapping_neg().cast_unsigned() as u16));
    }

    Ok(raw)
}

#[allow(unsafe_code)]
pub fn write(fd: Fd, buf: &[u8]) -> Result<usize, Errno> {
    #[cfg(not(miri))]
    {
        // Zero-extend 32-bit `unsigned int fd` to match Linux syscall ABI and strict seccomp filters.
        let raw_fd = fd.as_raw().cast_unsigned() as usize;

        // SAFETY: `buf` is valid for reads of `buf.len()` bytes with intact provenance.
        let ret = unsafe { arch::syscall_write(raw_fd, buf.as_ptr(), buf.len()) };

        decode(ret)
    }

    #[cfg(miri)]
    {
        unsafe extern "C" {
            #[link_name = "write"]
            fn miri_libc_write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
        }

        let raw_fd = fd.as_raw();
        if raw_fd < 0 {
            return Err(Errno::EBADF);
        }

        // SAFETY: Miri's built-in `write` shim validates initialized bytes in `buf` and handles
        // stdout/stderr even with Miri isolation enabled.
        let ret = unsafe { miri_libc_write(raw_fd, buf.as_ptr().cast(), buf.len()) };
        if ret < 0 {
            return Err(Errno::EPERM);
        }

        Ok(ret.cast_unsigned())
    }
}

/// Writes the entirety of `buf` to `fd`, retrying on `Errno::EINTR` and advancing across partial writes.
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
pub fn exit_group(code: i32) -> ! {
    #[cfg(not(miri))]
    {
        let raw_code = code.cast_unsigned() as usize;

        // Terminate all threads in the process (`exit_group(2)`).
        // SAFETY: `SYS_EXIT_GROUP` takes a single exit status integer.
        let _ = unsafe { arch::syscall1(arch::SYS_EXIT_GROUP, raw_code) };

        // Fall back to single-thread `exit(2)` if a seccomp filter or minimal kernel
        // rejected `exit_group` with `ENOSYS`/`EPERM`.
        exit(code)
    }

    #[cfg(miri)]
    {
        exit(code)
    }
}

#[allow(unsafe_code)]
pub fn exit(code: i32) -> ! {
    #[cfg(not(miri))]
    {
        let raw_code = code.cast_unsigned() as usize;

        // SAFETY: `SYS_EXIT` takes a single exit status integer.
        let _ = unsafe { arch::syscall1(arch::SYS_EXIT, raw_code) };

        // If a hostile seccomp policy prevented even `SYS_EXIT` from terminating the
        // task, trap deterministically (`SIGILL`) rather than invoking `noreturn` UB.
        arch::trap()
    }

    #[cfg(miri)]
    {
        unsafe extern "C" {
            #[link_name = "exit"]
            fn miri_libc_exit(status: i32) -> !;
        }

        // SAFETY: Invokes Miri's process-exit shim directly.
        unsafe { miri_libc_exit(code) }
    }
}

/// Maps `len` bytes of private anonymous virtual memory with `prot` and `extra_flags`.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub(crate) fn mmap_anonymous(
    len: usize,
    prot: usize,
    extra_flags: usize,
) -> Result<NonNull<u8>, Errno> {
    const ALLOWED_EXTRA: usize = MAP_HUGETLB | MAP_HUGE_2MB | MAP_HUGE_1GB;

    if (extra_flags & !ALLOWED_EXTRA) != 0 {
        return Err(Errno::EINVAL);
    }

    let flags = MAP_PRIVATE | MAP_ANONYMOUS | extra_flags;

    // SAFETY: Anonymous `mmap` with `addr = NULL`, `fd = -1`, `offset = 0`, and no `MAP_FIXED`
    // creates a fresh disjoint mapping without mutating existing Rust allocations.
    let raw = unsafe { arch::syscall_mmap(core::ptr::null_mut(), len, prot, flags, -1, 0) };
    let signed_addr = raw.addr().cast_signed();

    if (-4095..0).contains(&signed_addr) {
        let code = u16::try_from(signed_addr.unsigned_abs()).unwrap_or(u16::MAX);
        return Err(Errno::from_raw(code));
    }

    NonNull::new(raw).ok_or(Errno::ENOMEM)
}

/// Verifies on variable-page-size architectures (e.g. 4K/16K/64K `AArch64`) that `page_size`
/// is at least as large as the running kernel's `PAGE_SIZE`, preventing sub-page `mprotect`
/// calls from rounding up and silently overwriting trailing `PROT_NONE` guard pages.
#[cfg(all(not(miri), not(target_arch = "x86_64")))]
#[allow(unsafe_code)]
pub(crate) fn ensure_os_page_aligned(page_size: usize) -> Result<(), Errno> {
    let probe_addr = core::ptr::without_provenance_mut::<u8>(page_size);

    // SAFETY: `mprotect(addr, 0, PROT_NONE)` with `len == 0` performs a pure kernel `PAGE_MASK`
    // alignment check in `do_mprotect_pkey` without modifying any VMA or memory permissions.
    let ret = unsafe { arch::syscall_mprotect(probe_addr, 0, PROT_NONE) };

    match decode(ret) {
        Ok(_) | Err(Errno::ENOSYS | Errno::EPERM | Errno::EACCES) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Updates memory protection flags on `[ptr..ptr + len]`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must be page-aligned and belong to a mapping owned by the caller.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub(crate) unsafe fn mprotect_region(
    ptr: NonNull<u8>,
    len: usize,
    prot: usize,
) -> Result<(), Errno> {
    // SAFETY: Caller guarantees `[ptr..ptr + len]` is a valid owned page-aligned mapping span.
    let ret = unsafe { arch::syscall_mprotect(ptr.as_ptr(), len, prot) };
    let _ = decode(ret)?;
    Ok(())
}

/// Applies `madvise(2)` advice to `[ptr..ptr + len]`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must belong to a mapping owned by the caller, and `advice` must not
/// discard initialized live Rust data (`MADV_DONTNEED`/`MADV_FREE`) while borrowed.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub(crate) unsafe fn madvise_region(
    ptr: NonNull<u8>,
    len: usize,
    advice: usize,
) -> Result<(), Errno> {
    // SAFETY: Caller guarantees `[ptr..ptr + len]` is owned and `advice` preserves memory safety.
    let ret = unsafe { arch::syscall_madvise(ptr.as_ptr(), len, advice) };
    let _ = decode(ret)?;
    Ok(())
}

/// Locks `[ptr..ptr + len]` into physical RAM (`mlock2` with fallback to `mlock`).
/// When `on_fault` is `true`, uses `MLOCK_ONFAULT` so pages lock lazily as they fault.
///
/// # Safety
///
/// `[ptr..ptr + len]` must belong to a valid mapping owned by the caller.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub(crate) unsafe fn mlock_region(
    ptr: NonNull<u8>,
    len: usize,
    on_fault: bool,
) -> Result<(), Errno> {
    let flags = if on_fault { MLOCK_ONFAULT } else { 0 };

    // SAFETY: `mlock2(addr, len, flags)` pins pages without altering memory contents.
    let ret = unsafe { arch::syscall_mlock2(ptr.as_ptr(), len, flags) };

    match decode(ret) {
        Ok(_) => Ok(()),
        Err(Errno::ENOSYS | Errno::EINVAL | Errno::EPERM | Errno::EOPNOTSUPP) => {
            // SAFETY: Fallback `mlock(addr, len)` for pre-4.4 kernels or container seccomp filters.
            let legacy = unsafe { arch::syscall_mlock(ptr.as_ptr(), len) };
            let _ = decode(legacy)?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Unmaps `[ptr..ptr + len]` via `munmap(2)`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must be a page-aligned mapping exclusively owned by the caller, and no
/// references into the unmapped range may be used after this call.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub(crate) unsafe fn munmap_region(ptr: NonNull<u8>, len: usize) -> Result<(), Errno> {
    // SAFETY: Caller guarantees exclusive ownership and no live borrows into `[ptr..ptr + len]`.
    let ret = unsafe { arch::syscall_munmap(ptr.as_ptr(), len) };
    let _ = decode(ret)?;
    Ok(())
}

#[cfg(miri)]
#[allow(unsafe_code)]
unsafe extern "Rust" {
    fn miri_alloc(size: usize, align: usize) -> *mut u8;
    fn miri_dealloc(ptr: *mut u8, size: usize, align: usize);
}

#[cfg(miri)]
#[allow(unsafe_code)]
pub(crate) fn miri_map_zeroed(len: usize, align: usize) -> Result<NonNull<u8>, Errno> {
    if len == 0 || !align.is_power_of_two() {
        return Err(Errno::EINVAL);
    }

    // SAFETY: `len > 0` and `align` is a valid power of two.
    let raw = unsafe { miri_alloc(len, align) };
    let ptr = NonNull::new(raw).ok_or(Errno::ENOMEM)?;

    // Anonymous OS mappings start zero-filled; initialize to `0` so Miri verifies zeroed startup.
    // SAFETY: `ptr` was freshly allocated by `miri_alloc` for `len` bytes.
    unsafe {
        core::ptr::write_bytes(ptr.as_ptr(), 0, len);
    }

    Ok(ptr)
}

/// Releases a Miri-backed mapping created by `miri_map_zeroed`.
///
/// # Safety
///
/// `(ptr, len, align)` must match a live allocation returned by `miri_map_zeroed`.
#[cfg(miri)]
#[allow(unsafe_code)]
pub(crate) unsafe fn miri_unmap(ptr: NonNull<u8>, len: usize, align: usize) {
    // SAFETY: Caller passes the exact `(ptr, len, align)` tuple from `miri_map_zeroed`.
    unsafe {
        miri_dealloc(ptr.as_ptr(), len, align);
    }
}

/// Resets `len` bytes at `ptr` to `Uninit` in Miri's abstract machine so stale reads across
/// arena resets or pool slot returns are flagged immediately as Undefined Behavior.
///
/// # Safety
///
/// `[ptr..ptr + len]` must be valid for writes and have no active references protecting it.
#[cfg(miri)]
#[allow(unsafe_code)]
pub(crate) const unsafe fn miri_mark_uninit(ptr: *mut u8, len: usize) {
    use core::mem::MaybeUninit;

    const CHUNK: usize = 65_536;
    static UNINIT_SLAB: [MaybeUninit<u8>; CHUNK] = [MaybeUninit::uninit(); CHUNK];

    let dst = ptr.cast::<MaybeUninit<u8>>();
    let src = UNINIT_SLAB.as_ptr();
    let mut offset = 0usize;

    while offset < len {
        let rem = len - offset;
        let step = if rem < CHUNK { rem } else { CHUNK };

        // SAFETY: `offset + step <= len` within caller's writable allocation.
        let target = unsafe { dst.add(offset) };
        // SAFETY: `UNINIT_SLAB` and `target` do not overlap and both cover `step` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(src, target, step);
        }

        offset += step;
    }
}

/// Opaque handle to Linux clock reading (vDSO fast path with `SYS_CLOCK_GETTIME` fallback).
#[derive(Clone, Copy)]
pub(crate) struct OsClockSource {
    #[cfg(not(miri))]
    vdso_fn: Option<vdso::VdsoClockGettime>,
}

impl core::fmt::Debug for OsClockSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OsClockSource")
            .field("vdso", &self.uses_vdso())
            .finish()
    }
}

impl OsClockSource {
    #[must_use]
    pub(crate) const fn syscall_only() -> Self {
        Self {
            #[cfg(not(miri))]
            vdso_fn: None,
        }
    }

    #[must_use]
    #[allow(unsafe_code)]
    pub(crate) fn from_args(args: crate::ProcessArgs) -> Self {
        #[cfg(not(miri))]
        {
            let vdso_fn = args.aux_ptr(crate::AuxKey::SYSINFO_EHDR).and_then(|ehdr| {
                // SAFETY: `ProcessArgs` is constructed exclusively from the kernel ELF loader's
                // initial stack, so `AT_SYSINFO_EHDR` points to the kernel's immutable vDSO image.
                unsafe { vdso::resolve_clock_gettime(ehdr) }
            });
            Self { vdso_fn }
        }

        #[cfg(miri)]
        {
            if let Some(ehdr) = args.aux_ptr(crate::AuxKey::SYSINFO_EHDR) {
                // SAFETY: Exercises the full vDSO ELF64 parser under Miri when `AT_SYSINFO_EHDR` is present.
                let _ = unsafe { vdso::resolve_clock_gettime_offset(ehdr, None) };
            }
            Self {}
        }
    }

    #[must_use]
    pub(crate) const fn uses_vdso(self) -> bool {
        #[cfg(not(miri))]
        {
            self.vdso_fn.is_some()
        }

        #[cfg(miri)]
        {
            false
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn monotonic_nanos(self) -> Result<u64, Errno> {
        #[cfg(not(miri))]
        {
            const MAX_SAFE_SECS: u64 = (u64::MAX - 999_999_999) / 1_000_000_000;

            let (secs, nsecs) = read_clock(CLOCK_MONOTONIC, self.vdso_fn)?;
            let secs_u64 = secs.cast_unsigned();
            if secs_u64 <= MAX_SAFE_SECS {
                return Ok(secs_u64
                    .wrapping_mul(1_000_000_000)
                    .wrapping_add(u64::from(nsecs)));
            }
            if secs < 0 {
                return Err(Errno::EINVAL);
            }
            secs_u64
                .checked_mul(1_000_000_000)
                .and_then(|base| base.checked_add(u64::from(nsecs)))
                .ok_or(Errno::EOVERFLOW)
        }

        #[cfg(miri)]
        {
            monotonic_nanos()
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn realtime_clock(self) -> Result<(i64, u32), Errno> {
        #[cfg(not(miri))]
        {
            read_clock(CLOCK_REALTIME, self.vdso_fn)
        }

        #[cfg(miri)]
        {
            realtime_clock()
        }
    }
}

#[cfg(not(miri))]
#[inline]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
fn read_clock(
    clock_id: usize,
    vdso_fn: Option<vdso::VdsoClockGettime>,
) -> Result<(i64, u32), Errno> {
    let mut ts = core::mem::MaybeUninit::<vdso::Timespec>::uninit();
    let ts_ptr = ts.as_mut_ptr();

    let mut used_vdso = false;
    if let Some(f) = vdso_fn {
        let id_i32 = i32::try_from(clock_id).map_err(|_| Errno::EINVAL)?;
        // SAFETY: `f` is the validated kernel vDSO `clock_gettime` function and `ts_ptr` is writable.
        let ret = unsafe { f(id_i32, ts_ptr) };
        if ret == 0 {
            used_vdso = true;
        } else if ret != -i32::from(Errno::ENOSYS.as_raw()) {
            let code = u16::try_from(ret.unsigned_abs()).unwrap_or(u16::MAX);
            return Err(Errno::from_raw(code));
        }
    }

    if !used_vdso {
        // SAFETY: Passes writable `ts_ptr` with intact provenance directly into `asm!`.
        let ret = unsafe { arch::syscall_clock_gettime(clock_id, ts_ptr.cast::<u8>()) };
        let _ = decode(ret)?;
    }

    // SAFETY: Either `f` returned `0` or `syscall_clock_gettime` succeeded, initializing `ts`.
    let ts = unsafe { ts.assume_init() };
    let nsecs_u64 = ts.tv_nsec.cast_unsigned();
    if nsecs_u64 >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }

    Ok((ts.tv_sec, nsecs_u64 as u32))
}

/// Returns monotonic elapsed nanoseconds from `CLOCK_MONOTONIC` (matching `io_uring`, `timerfd`,
/// and `futex` monotonic clock domains).
#[allow(unsafe_code)]
pub fn monotonic_nanos() -> Result<u64, Errno> {
    #[cfg(not(miri))]
    {
        OsClockSource::syscall_only().monotonic_nanos()
    }

    #[cfg(miri)]
    {
        use core::sync::atomic::{AtomicU64, Ordering};

        static MIRI_TICKS: AtomicU64 = AtomicU64::new(1_000);
        Ok(MIRI_TICKS.fetch_add(100, Ordering::Relaxed))
    }
}

/// Returns wall-clock `(secs, subsec_nanos)` since `1970-01-01T00:00:00Z` from `CLOCK_REALTIME`.
#[allow(unsafe_code)]
pub fn realtime_clock() -> Result<(i64, u32), Errno> {
    #[cfg(not(miri))]
    {
        OsClockSource::syscall_only().realtime_clock()
    }

    #[cfg(miri)]
    {
        use core::sync::atomic::{AtomicU64, Ordering};

        static MIRI_WALL: AtomicU64 = AtomicU64::new(1_700_000_000_000_000_000);
        let ns = MIRI_WALL.fetch_add(1_000, Ordering::Relaxed);
        let secs = i64::try_from(ns / 1_000_000_000).unwrap_or(0);
        let subsec = u32::try_from(ns % 1_000_000_000).unwrap_or(0);
        Ok((secs, subsec))
    }
}

/// Reads up to `buf.len()` bytes of OS cryptographic entropy via `getrandom(2)` (`flags = 0`).
#[allow(unsafe_code)]
pub fn getrandom(buf: &mut [u8]) -> Result<usize, Errno> {
    if buf.is_empty() {
        return Ok(0);
    }

    #[cfg(not(miri))]
    {
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes with intact provenance.
        let ret = unsafe { arch::syscall_getrandom(buf.as_mut_ptr(), buf.len(), 0) };
        decode(ret)
    }

    #[cfg(miri)]
    {
        use core::sync::atomic::{AtomicU64, Ordering};

        // Deterministic synthetic entropy under Miri isolation so tests remain reproducible
        // while still verifying initialization and distinctness across successive calls.
        static MIRI_ENTROPY: AtomicU64 = AtomicU64::new(0x243f_6a88_85a3_08d3);

        let mut chunks = buf.chunks_exact_mut(8);
        for chunk in &mut chunks {
            let mut z = MIRI_ENTROPY
                .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
                .wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes());
        }

        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut z = MIRI_ENTROPY
                .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
                .wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            if let Some(src) = bytes.get(..rem.len()) {
                rem.copy_from_slice(src);
            }
        }

        Ok(buf.len())
    }
}

/// Fills the entirety of `buf` with OS entropy via `getrandom(2)`, retrying `EINTR` and partial reads.
pub fn getrandom_fill(mut buf: &mut [u8]) -> Result<(), Errno> {
    while !buf.is_empty() {
        match getrandom(buf) {
            Ok(0) => return Err(Errno::EAGAIN),
            Ok(n) => {
                buf = buf.get_mut(n..).ok_or(Errno::EINVAL)?;
            }
            Err(Errno::EINTR) => {}
            Err(err) => return Err(err),
        }
    }

    Ok(())
}

/// Queries cumulative minor and major page-fault counts for the calling process (`getrusage`).
#[allow(unsafe_code)]
pub fn page_fault_counts() -> Result<PageFaults, Errno> {
    #[cfg(not(miri))]
    {
        #[repr(C)]
        struct Timeval {
            tv_sec: i64,
            tv_usec: i64,
        }

        #[repr(C)]
        struct Rusage {
            ru_utime: Timeval,
            ru_stime: Timeval,
            ru_maxrss: i64,
            ru_ixrss: i64,
            ru_idrss: i64,
            ru_isrss: i64,
            ru_minflt: i64,
            ru_majflt: i64,
            reserved: [i64; 8],
        }

        const _: () = assert!(size_of::<Rusage>() == 144);

        let mut ru = Rusage {
            ru_utime: Timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            ru_stime: Timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            ru_maxrss: 0,
            ru_ixrss: 0,
            ru_idrss: 0,
            ru_isrss: 0,
            ru_minflt: 0,
            ru_majflt: 0,
            reserved: [0; 8],
        };

        // SAFETY: Passes writable `&raw mut ru` with intact provenance directly into `asm!`.
        let ret = unsafe { arch::syscall_getrusage(RUSAGE_SELF, (&raw mut ru).cast::<u8>()) };
        let _ = decode(ret)?;

        let minor = u64::try_from(ru.ru_minflt).map_err(|_| Errno::EINVAL)?;
        let major = u64::try_from(ru.ru_majflt).map_err(|_| Errno::EINVAL)?;

        Ok(PageFaults { minor, major })
    }

    #[cfg(miri)]
    {
        Ok(PageFaults { minor: 0, major: 0 })
    }
}

/// Validates and resolves the `clock_gettime` symbol byte offset inside an in-memory ELF64 vDSO
/// byte slice, exposing the exact production ELF64 parser to deterministic & Miri fuzz suites.
#[must_use]
#[doc(hidden)]
#[allow(unsafe_code)]
pub fn __probe_vdso_elf(image: &[u8]) -> Option<usize> {
    // SAFETY: `Some(image.len())` bounds all initial and `PT_LOAD` reads strictly to `image`.
    unsafe { vdso::resolve_clock_gettime_offset(image.as_ptr(), Some(image.len())) }
}

/// Maps `len` bytes of a kernel ring descriptor `fd` at `offset` with `PROT_READ | PROT_WRITE`
/// and `MAP_SHARED | MAP_POPULATE`.
#[cfg(not(miri))]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub(crate) fn mmap_shared_fd(len: usize, fd: Fd, offset: u64) -> Result<NonNull<u8>, Errno> {
    if fd.as_raw() < 0 || len == 0 {
        return Err(Errno::EBADF);
    }
    let prot = PROT_READ | PROT_WRITE;
    let flags = MAP_SHARED | MAP_POPULATE;
    let fd_isize = fd.as_raw() as isize;
    let off_usize = offset as usize;

    // SAFETY: `MAP_SHARED` without `MAP_FIXED` creates a fresh kernel ring VMA without overlapping
    // existing Rust allocations.
    let raw =
        unsafe { arch::syscall_mmap(core::ptr::null_mut(), len, prot, flags, fd_isize, off_usize) };
    let signed_addr = raw.addr().cast_signed();

    if (-4095..0).contains(&signed_addr) {
        let code = u16::try_from(signed_addr.unsigned_abs()).unwrap_or(u16::MAX);
        return Err(Errno::from_raw(code));
    }

    NonNull::new(raw).ok_or(Errno::ENOMEM)
}

/// Closes an owned OS file descriptor (`SYS_CLOSE`).
///
/// Note: Per POSIX/Linux semantics, never retry `close(2)` on `EINTR` because the kernel fd table
/// slot has already been deallocated before signal delivery.
#[allow(unsafe_code)]
pub fn close_fd(fd: Fd) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }
    #[cfg(not(miri))]
    {
        let raw_fd = fd.as_raw().cast_unsigned() as usize;
        // SAFETY: `SYS_CLOSE` takes a single file descriptor integer.
        let ret = unsafe { arch::syscall1(arch::SYS_CLOSE, raw_fd) };
        match decode(ret) {
            Ok(_) | Err(Errno::EINTR) => Ok(()),
            Err(err) => Err(err),
        }
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Reads up to `buf.len()` bytes from `fd` (`SYS_READ`).
#[allow(unsafe_code)]
pub fn read_fd(fd: Fd, buf: &mut [u8]) -> Result<usize, Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }
    if buf.is_empty() {
        return Ok(0);
    }
    #[cfg(not(miri))]
    {
        let raw_fd = fd.as_raw().cast_unsigned() as usize;
        // SAFETY: `buf` is writable for `buf.len()` bytes with intact provenance.
        let ret = unsafe { arch::syscall_read(raw_fd, buf.as_mut_ptr(), buf.len()) };
        decode(ret)
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Truncates or extends `fd` to `len` bytes (`SYS_FTRUNCATE`).
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn ftruncate_fd(fd: Fd, len: u64) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }
    if len > isize::MAX as u64 {
        return Err(Errno::EFBIG);
    }
    #[cfg(not(miri))]
    {
        let raw_fd = fd.as_raw().cast_unsigned() as usize;
        // SAFETY: `SYS_FTRUNCATE` takes `(fd, length)` integers.
        let ret = unsafe { arch::syscall2(arch::SYS_FTRUNCATE, raw_fd, len as usize) };
        let _ = decode(ret)?;
        Ok(())
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Creates a non-blocking `O_CLOEXEC` kernel `eventfd` (`SYS_EVENTFD2`).
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn eventfd_create() -> Result<Fd, Errno> {
    #[cfg(not(miri))]
    {
        let flags = (crate::path::OpenFlags::CLOEXEC.bits()
            | crate::path::OpenFlags::NONBLOCK.bits()) as usize;
        // SAFETY: `eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK)` takes two integer arguments.
        let ret = unsafe { arch::syscall2(arch::SYS_EVENTFD2, 0, flags) };
        let fd_num = decode(ret)?;
        Ok(Fd::from_raw(fd_num as i32))
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Creates a non-blocking `O_CLOEXEC` unidirectional pipe `(read_fd, write_fd)` (`SYS_PIPE2`).
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn pipe_nonblock() -> Result<(Fd, Fd), Errno> {
    #[cfg(not(miri))]
    {
        let mut fds = [-1i32; 2];
        let flags = (crate::path::OpenFlags::CLOEXEC.bits()
            | crate::path::OpenFlags::NONBLOCK.bits()) as usize;
        // SAFETY: `fds` points to writable `[i32; 2]` on stack.
        let ret = unsafe { arch::syscall_pipe2(fds.as_mut_ptr(), flags) };
        let _ = decode(ret)?;
        Ok((Fd::from_raw(fds[0]), Fd::from_raw(fds[1])))
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Creates a standard `O_CLOEXEC` unidirectional pipe `(read_fd, write_fd)` (`SYS_PIPE2`).
///
/// Omits `O_NONBLOCK` so child processes inherit standard POSIX blocking stdio while `io_uring`
/// uses `IOCB_NOWAIT` + poll natively on the parent end.
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn pipe_cloexec() -> Result<(Fd, Fd), Errno> {
    #[cfg(not(miri))]
    {
        let mut fds = [-1i32; 2];
        let flags = crate::path::OpenFlags::CLOEXEC.bits() as usize;
        // SAFETY: `fds` points to writable `[i32; 2]` on stack.
        let ret = unsafe { arch::syscall_pipe2(fds.as_mut_ptr(), flags) };
        let _ = decode(ret)?;
        Ok((Fd::from_raw(fds[0]), Fd::from_raw(fds[1])))
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Returns the calling process ID (`TGID`) via `SYS_GETPID`.
#[must_use]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn current_pid() -> u32 {
    #[cfg(not(miri))]
    {
        // SAFETY: `SYS_GETPID` takes zero arguments and always succeeds.
        let ret = unsafe { arch::syscall0(arch::SYS_GETPID) };
        ret.cast_unsigned() as u32
    }
    #[cfg(miri)]
    {
        1
    }
}

/// Returns the parent process ID via `SYS_GETPPID`.
#[must_use]
#[allow(unsafe_code, clippy::cast_possible_truncation)]
pub fn parent_pid() -> u32 {
    #[cfg(not(miri))]
    {
        // SAFETY: `SYS_GETPPID` takes zero arguments and always succeeds.
        let ret = unsafe { arch::syscall0(arch::SYS_GETPPID) };
        ret.cast_unsigned() as u32
    }
    #[cfg(miri)]
    {
        0
    }
}

/// Blocks the signals in `set` on the calling thread (`SIG_BLOCK`), returning the previous [`clone::SigSet`].
#[allow(unsafe_code)]
pub fn block_signals(set: clone::SigSet) -> Result<clone::SigSet, Errno> {
    #[cfg(not(miri))]
    {
        const SIG_BLOCK: usize = 0;
        let mut prev = clone::SigSet::empty();
        // SAFETY: `set` and `prev` are 8-byte `kernel_sigset_t` stack buffers.
        let ret = unsafe {
            arch::syscall_rt_sigprocmask(
                SIG_BLOCK,
                (&raw const set).cast::<u8>(),
                (&raw mut prev).cast::<u8>(),
                8,
            )
        };
        let _ = decode(ret)?;
        Ok(prev)
    }
    #[cfg(miri)]
    {
        let _ = set;
        Ok(clone::SigSet::empty())
    }
}

/// Opens a new `SFD_NONBLOCK | SFD_CLOEXEC` `signalfd4` (`existing == None`) or reconfigures an
/// existing `signalfd` in place (`existing == Some(fd)`).
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn signalfd_open_or_update(existing: Option<Fd>, mask: clone::SigSet) -> Result<Fd, Errno> {
    #[cfg(not(miri))]
    {
        let ufd = match existing {
            Some(fd) if fd.as_raw() >= 0 => fd.as_raw().cast_unsigned() as usize,
            Some(_) => return Err(Errno::EBADF),
            None => usize::MAX, // `(unsigned int)-1` / `-1isize as usize`
        };
        let flags = (crate::path::OpenFlags::CLOEXEC.bits()
            | crate::path::OpenFlags::NONBLOCK.bits()) as usize;
        // SAFETY: `mask` is a valid 8-byte `kernel_sigset_t` on stack.
        let ret = unsafe { arch::syscall_signalfd4(ufd, (&raw const mask).cast::<u8>(), 8, flags) };
        let raw = decode(ret)?;
        Ok(Fd::from_raw(raw as i32))
    }
    #[cfg(miri)]
    {
        let _ = (existing, mask);
        Err(Errno::ENOSYS)
    }
}

/// Sends signal `signo` to process `pid` via `SYS_KILL`.
#[allow(unsafe_code)]
pub fn send_signal_pid(pid: u32, signo: u32) -> Result<(), Errno> {
    if pid == 0 || signo == 0 || signo > 64 {
        return Err(Errno::EINVAL);
    }
    #[cfg(not(miri))]
    {
        // SAFETY: `kill(pid, sig)` takes two integer arguments.
        let ret = unsafe { arch::syscall2(arch::SYS_KILL, pid as usize, signo as usize) };
        let _ = decode(ret)?;
        Ok(())
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Sends signal `signo` to `thread_id` inside `group_pid` via `SYS_TGKILL`.
#[allow(unsafe_code)]
pub fn send_signal_thread(group_pid: u32, thread_id: u32, signo: u32) -> Result<(), Errno> {
    if group_pid == 0 || thread_id == 0 || signo == 0 || signo > 64 {
        return Err(Errno::EINVAL);
    }
    #[cfg(not(miri))]
    {
        // SAFETY: `tgkill(tgid, tid, sig)` takes three integer arguments.
        let ret = unsafe {
            arch::syscall3(
                arch::SYS_TGKILL,
                group_pid as usize,
                thread_id as usize,
                signo as usize,
            )
        };
        let _ = decode(ret)?;
        Ok(())
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Sends signal `signo` to the process referenced by `pidfd` via `SYS_PIDFD_SEND_SIGNAL` (race-free
/// against PID wrap/reuse).
#[allow(unsafe_code)]
pub fn pidfd_send_signal(pidfd: Fd, signo: u32) -> Result<(), Errno> {
    if pidfd.as_raw() < 0 || signo == 0 || signo > 64 {
        return Err(Errno::EINVAL);
    }
    #[cfg(not(miri))]
    {
        let raw_fd = pidfd.as_raw().cast_unsigned() as usize;
        // SAFETY: `info = null`, `flags = 0` sends `signo` directly via `pidfd_send_signal(2)`.
        let ret = unsafe {
            arch::syscall_pidfd_send_signal(raw_fd, signo as usize, core::ptr::null(), 0)
        };
        let _ = decode(ret)?;
        Ok(())
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Reaps an exited child process via `waitid(P_PIDFD, pidfd, ..., WEXITED | __WALL)`.
/// When `nohang == true` and the child is still running, returns `Ok(None)`.
#[allow(unsafe_code)]
pub fn waitid_pidfd(pidfd: Fd, nohang: bool) -> Result<Option<clone::ChildExitStatus>, Errno> {
    if pidfd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }
    #[cfg(not(miri))]
    {
        const P_PIDFD: usize = 3;
        const WNOHANG: usize = 1;
        const WEXITED: usize = 4;
        const WALL: usize = 0x4000_0000;
        const CLD_EXITED: i32 = 1;
        const CLD_KILLED: i32 = 2;
        const CLD_DUMPED: i32 = 3;

        #[repr(C, align(8))]
        struct SigInfoBuf([u8; 128]);

        let raw_fd = pidfd.as_raw().cast_unsigned() as usize;
        let opts = WEXITED | WALL | if nohang { WNOHANG } else { 0 };
        let mut siginfo = SigInfoBuf([0u8; 128]);
        loop {
            // SAFETY: `siginfo` is a 128-byte, 8-byte aligned writable `siginfo_t` on stack.
            let ret = unsafe {
                arch::syscall_waitid(
                    P_PIDFD,
                    raw_fd,
                    siginfo.0.as_mut_ptr(),
                    opts,
                    core::ptr::null_mut(),
                )
            };
            match decode(ret) {
                Ok(_) => break,
                Err(Errno::EINTR) => {}
                Err(err) => return Err(err),
            }
        }

        let si_signo = i32::from_ne_bytes([siginfo.0[0], siginfo.0[1], siginfo.0[2], siginfo.0[3]]);
        if si_signo == 0 {
            return Ok(None);
        }
        let si_code =
            i32::from_ne_bytes([siginfo.0[8], siginfo.0[9], siginfo.0[10], siginfo.0[11]]);
        let si_status =
            i32::from_ne_bytes([siginfo.0[24], siginfo.0[25], siginfo.0[26], siginfo.0[27]]);

        if si_code == CLD_EXITED {
            Ok(Some(clone::ChildExitStatus::Exited(si_status)))
        } else if si_code == CLD_KILLED || si_code == CLD_DUMPED {
            Ok(Some(clone::ChildExitStatus::Signaled(si_status)))
        } else {
            Err(Errno::EPROTO)
        }
    }
    #[cfg(miri)]
    {
        let _ = nohang;
        Err(Errno::ENOSYS)
    }
}

/// Reaps an exited child process by PID (`waitid(P_PID, pid, ..., WEXITED | __WALL)`).
#[allow(unsafe_code)]
#[cfg_attr(miri, allow(dead_code))]
pub(crate) fn reap_pid_blocking(pid: u32) {
    #[cfg(not(miri))]
    {
        const P_PID: usize = 1;
        const WEXITED: usize = 4;
        const WALL: usize = 0x4000_0000;

        #[repr(C, align(8))]
        struct SigInfoBuf([u8; 128]);

        let mut siginfo = SigInfoBuf([0u8; 128]);
        loop {
            // SAFETY: `siginfo` is a 128-byte, 8-byte aligned writable `siginfo_t` on stack.
            let ret = unsafe {
                arch::syscall_waitid(
                    P_PID,
                    pid as usize,
                    siginfo.0.as_mut_ptr(),
                    WEXITED | WALL,
                    core::ptr::null_mut(),
                )
            };
            match decode(ret) {
                Err(Errno::EINTR) => {}
                Ok(_) | Err(_) => break,
            }
        }
    }
    #[cfg(miri)]
    {
        let _ = pid;
    }
}

/// Low-level child setup & `execveat` parameters passed to [`spawn_execveat_pidfd`].
#[derive(Clone, Copy)]
#[cfg_attr(miri, allow(dead_code))]
pub(crate) struct RawProcessSpawnSpec<'a> {
    pub exec_dfd: i32,
    pub exec_path_cstr: &'a [u8],
    pub exec_flags: u32,
    pub argv_ptrs: &'a [*const u8],
    pub envp_ptrs: &'a [*const u8],
    pub stdin_fd: Option<Fd>,
    pub stdout_fd: Option<Fd>,
    pub stderr_fd: Option<Fd>,
    pub cwd_fd: Option<Fd>,
    pub child_sigmask: clone::SigSet,
    pub pdeathsig: Option<u32>,
}

/// Spawns an isolated child process via `clone3(CLONE_PIDFD)` (with `SYS_CLONE` + `SYS_PIDFD_OPEN`
/// fallback), applies stdio/cwd/sigmask/`PR_SET_PDEATHSIG` inside the child, calls `execveat`, and
/// returns `(pid, pidfd, exec_err_read_fd)`.
///
/// Reading `exec_err_read_fd` yields `0` bytes (`EOF`) when `execveat` succeeded (`O_CLOEXEC`), or
/// `2` little-endian bytes encoding the child's `Errno` if setup/`execveat` failed.
#[allow(
    unsafe_code,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub(crate) fn spawn_execveat_pidfd(spec: &RawProcessSpawnSpec<'_>) -> Result<(u32, Fd, Fd), Errno> {
    if spec.exec_path_cstr.last().copied() != Some(0) {
        return Err(Errno::EINVAL);
    }
    if spec.argv_ptrs.last().copied() != Some(core::ptr::null())
        || spec.envp_ptrs.last().copied() != Some(core::ptr::null())
    {
        return Err(Errno::EINVAL);
    }

    #[cfg(not(miri))]
    {
        const F_DUPFD_CLOEXEC: usize = 1030;
        const PR_SET_PDEATHSIG: usize = 1;

        let (err_rx, err_tx) = pipe_cloexec()?;
        let expected_ppid = current_pid();
        let mut raw_pidfd: i32 = -1;

        let cl_args = clone::CloneArgs {
            flags: clone::CLONE_PIDFD,
            pidfd: (&raw mut raw_pidfd).addr() as u64,
            exit_signal: 0,
            ..clone::CloneArgs::default()
        };

        // SAFETY: Non-`CLONE_VM` `clone3(CLONE_PIDFD)` forks a COW address-space copy.
        let ret = unsafe {
            arch::syscall_clone3_process(
                (&raw const cl_args).cast::<u8>(),
                clone::CLONE_ARGS_SIZE_VER0,
            )
        };
        let mut used_fallback_no_pidfd = false;
        let child_res = match decode(ret) {
            Ok(pid) => Ok(pid),
            Err(Errno::ENOSYS | Errno::EPERM) => {
                let flags_with_pidfd = usize::try_from(clone::CLONE_PIDFD).unwrap_or(0);
                // SAFETY: Non-`CLONE_VM` `SYS_CLONE` fallback with `CLONE_PIDFD`.
                let fb_ret =
                    unsafe { arch::syscall_clone_process(flags_with_pidfd, &raw mut raw_pidfd) };
                match decode(fb_ret) {
                    Ok(pid) => Ok(pid),
                    Err(Errno::EINVAL | Errno::ENOSYS) => {
                        used_fallback_no_pidfd = true;
                        // SAFETY: Plain `clone(0)` + parent `pidfd_open` fallback.
                        let plain_ret =
                            unsafe { arch::syscall_clone_process(0, core::ptr::null_mut()) };
                        decode(plain_ret)
                    }
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };

        let pid_usize = match child_res {
            Ok(p) => p,
            Err(err) => {
                let _ = close_fd(err_rx);
                let _ = close_fd(err_tx);
                return Err(err);
            }
        };

        if pid_usize == 0 {
            // === Child process (single-threaded COW copy; zero heap, only raw syscalls) ===
            let _ = close_fd(err_rx);
            let mut err_report_fd = err_tx;
            let child_err = (|| -> Errno {
                if let Some(sig) = spec.pdeathsig {
                    // SAFETY: `prctl(PR_SET_PDEATHSIG, sig)` takes integer arguments.
                    let pr =
                        unsafe { arch::syscall2(arch::SYS_PRCTL, PR_SET_PDEATHSIG, sig as usize) };
                    if let Err(e) = decode(pr) {
                        return e;
                    }
                    if parent_pid() != expected_ppid {
                        exit_group(128 + (sig as i32));
                    }
                }

                if let Err(e) = clone::restore_sigmask(spec.child_sigmask) {
                    return e;
                }

                if let Some(cwd) = spec.cwd_fd {
                    if cwd.as_raw() < 0 {
                        return Errno::EBADF;
                    }
                    // SAFETY: `fchdir(fd)` takes one unsigned fd argument.
                    let fc = unsafe {
                        arch::syscall1(arch::SYS_FCHDIR, cwd.as_raw().cast_unsigned() as usize)
                    };
                    if let Err(e) = decode(fc) {
                        return e;
                    }
                }

                // Relocate `err_tx`, `exec_dfd`, and any source stdio fd in `0..=2` above `2`
                // via `F_DUPFD_CLOEXEC(min_fd = 3)` so `dup3` onto `0/1/2` never clobbers a source!
                let dup_above_2 = |fd: i32| -> Result<i32, Errno> {
                    if fd < 0 {
                        return Ok(fd);
                    }
                    if fd >= 3 {
                        return Ok(fd);
                    }
                    // SAFETY: `fcntl(fd, F_DUPFD_CLOEXEC, 3)` takes three integer arguments.
                    let r = unsafe {
                        arch::syscall3(
                            arch::SYS_FCNTL,
                            fd.cast_unsigned() as usize,
                            F_DUPFD_CLOEXEC,
                            3,
                        )
                    };
                    decode(r).map(|v| v as i32)
                };

                let safe_err_tx = match dup_above_2(err_tx.as_raw()) {
                    Ok(fd) => fd,
                    Err(e) => return e,
                };
                err_report_fd = Fd::from_raw(safe_err_tx);
                let safe_exec_dfd = if spec.exec_dfd >= 0 {
                    match dup_above_2(spec.exec_dfd) {
                        Ok(fd) => fd,
                        Err(e) => return e,
                    }
                } else {
                    spec.exec_dfd
                };

                let targets = [
                    (0i32, spec.stdin_fd),
                    (1i32, spec.stdout_fd),
                    (2i32, spec.stderr_fd),
                ];
                let mut safe_sources = [-1i32; 3];
                for (i, &(_target_fd, src_opt)) in targets.iter().enumerate() {
                    if let Some(src_fd) = src_opt {
                        let raw_s = src_fd.as_raw();
                        if raw_s < 0 {
                            return Errno::EBADF;
                        }
                        // Relocate above 2 (also clears `O_CLOEXEC` if `raw_s == target_fd`).
                        let relocated = match dup_above_2(raw_s) {
                            Ok(fd) => fd,
                            Err(e) => return e,
                        };
                        if let Some(slot) = safe_sources.get_mut(i) {
                            *slot = relocated;
                        }
                    }
                }

                for (i, &(target_fd, src_opt)) in targets.iter().enumerate() {
                    if src_opt.is_some() {
                        let src_raw = safe_sources.get(i).copied().unwrap_or(-1);
                        // SAFETY: `dup3(oldfd, newfd, 0)` installs `target_fd` without `O_CLOEXEC`.
                        let dr = unsafe {
                            arch::syscall3(
                                arch::SYS_DUP3,
                                src_raw.cast_unsigned() as usize,
                                target_fd.cast_unsigned() as usize,
                                0,
                            )
                        };
                        if let Err(e) = decode(dr) {
                            return e;
                        }
                    }
                }

                // SAFETY: `execveat` replaces the child process image (or returns `-errno`).
                let ex_ret = unsafe {
                    arch::syscall_execveat(
                        safe_exec_dfd.cast_unsigned() as usize,
                        spec.exec_path_cstr.as_ptr(),
                        spec.argv_ptrs.as_ptr(),
                        spec.envp_ptrs.as_ptr(),
                        spec.exec_flags as usize,
                    )
                };
                match decode(ex_ret) {
                    Ok(_) => Errno::EINVAL,
                    Err(e) => e,
                }
            })();

            let code_bytes = child_err.as_raw().to_le_bytes();
            let _ = write_all(err_report_fd, &code_bytes);
            exit_group(127)
        }

        // === Parent process ===
        let _ = close_fd(err_tx);
        let pid_u32 = pid_usize as u32;
        if used_fallback_no_pidfd || raw_pidfd < 0 {
            // SAFETY: `pidfd_open(pid, 0)` opens a `CLOEXEC` pidfd for `pid_usize`.
            let pf_ret = unsafe { arch::syscall2(arch::SYS_PIDFD_OPEN, pid_usize, 0) };
            match decode(pf_ret) {
                Ok(fd_u) => raw_pidfd = fd_u as i32,
                Err(err) => {
                    let _ = send_signal_pid(pid_u32, 9);
                    let _ = close_fd(err_rx);
                    reap_pid_blocking(pid_u32);
                    return Err(err);
                }
            }
        }

        Ok((pid_u32, Fd::from_raw(raw_pidfd), err_rx))
    }

    #[cfg(miri)]
    {
        let _ = spec;
        Err(Errno::ENOSYS)
    }
}

fn with_stack_c_path<R, F: FnOnce(*const u8) -> Result<R, Errno>>(
    path: &[u8],
    f: F,
) -> Result<R, Errno> {
    if path.is_empty() || path.contains(&0) {
        return Err(Errno::EINVAL);
    }
    if path.len() >= 4096 {
        return Err(Errno::ENAMETOOLONG);
    }
    let mut scratch = [const { core::mem::MaybeUninit::<u8>::uninit() }; 4096];
    let mut pb =
        crate::path::PathBuf::from_uninit_slice(&mut scratch).map_err(|_| Errno::EINVAL)?;
    pb.set_bytes(path).map_err(|_| Errno::EINVAL)?;
    f(pb.as_bytes_with_nul().as_ptr())
}

/// Opens `/dev/null` `O_RDWR | O_CLOEXEC` via `SYS_OPENAT2` for child `StdioSpec::Null` redirection.
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn open_dev_null_rdwr() -> Result<Fd, Errno> {
    #[cfg(not(miri))]
    {
        let zero_mode = crate::path::FileMode::from_bits(0).ok_or(Errno::EINVAL)?;
        let how = crate::path::OpenHow::new(
            crate::path::OpenFlags::RDWR | crate::path::OpenFlags::CLOEXEC,
            zero_mode,
            crate::path::ResolveFlags::NONE,
        )
        .map_err(|_| Errno::EINVAL)?;
        let dfd = crate::path::DirFd::AT_FDCWD.as_raw().cast_unsigned() as usize;
        let path_c = b"/dev/null\0";
        // SAFETY: `path_c` is NUL-terminated and `how` is a valid 24-byte `OpenHow`.
        let ret = unsafe {
            arch::syscall_openat2(
                dfd,
                path_c.as_ptr(),
                (&raw const how).cast::<u8>(),
                crate::path::OpenHow::SIZE,
            )
        };
        let raw = decode(ret)?;
        Ok(Fd::from_raw(raw as i32))
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Synchronously opens a bootstrap [`crate::io::DirCap`] via `SYS_OPENAT2`.
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn open_dir_sync(
    base_dir: crate::path::DirFd,
    path: &[u8],
    resolve: crate::path::ResolveFlags,
) -> Result<crate::io::DirCap, Errno> {
    let how = crate::path::OpenHow::open_dir()
        .with_resolve(resolve)
        .map_err(|_| Errno::EINVAL)?;
    with_stack_c_path(path, |c_ptr| {
        #[cfg(not(miri))]
        {
            let dfd = base_dir.as_raw().cast_unsigned() as usize;
            let how_ptr = (&raw const how).cast::<u8>();
            // SAFETY: `c_ptr` is NUL-terminated and `how` is a valid 24-byte `OpenHow`.
            let ret =
                unsafe { arch::syscall_openat2(dfd, c_ptr, how_ptr, crate::path::OpenHow::SIZE) };
            let raw = decode(ret)?;
            Ok(crate::io::DirCap::from_raw(crate::io::RawIoHandle::OsFd(
                Fd::from_raw(raw as i32),
            )))
        }
        #[cfg(miri)]
        {
            let _ = (base_dir, how, c_ptr);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously creates a directory relative to `base_dir` (`SYS_MKDIRAT`).
#[allow(unsafe_code)]
pub fn mkdir_at_sync(
    base_dir: crate::path::DirFd,
    path: &[u8],
    mode: crate::path::FileMode,
) -> Result<(), Errno> {
    with_stack_c_path(path, |c_ptr| {
        #[cfg(not(miri))]
        {
            let dfd = base_dir.as_raw().cast_unsigned() as usize;
            // SAFETY: `c_ptr` is NUL-terminated.
            let ret = unsafe { arch::syscall_mkdirat(dfd, c_ptr, mode.bits() as usize) };
            let _ = decode(ret)?;
            Ok(())
        }
        #[cfg(miri)]
        {
            let _ = (base_dir, mode, c_ptr);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously unlinks a file or empty directory (`AT_REMOVEDIR = 0x200`) relative to `base_dir`.
#[allow(unsafe_code)]
pub fn unlink_at_sync(base_dir: crate::path::DirFd, path: &[u8], flags: u32) -> Result<(), Errno> {
    with_stack_c_path(path, |c_ptr| {
        #[cfg(not(miri))]
        {
            let dfd = base_dir.as_raw().cast_unsigned() as usize;
            // SAFETY: `c_ptr` is NUL-terminated.
            let ret = unsafe { arch::syscall_unlinkat(dfd, c_ptr, flags as usize) };
            let _ = decode(ret)?;
            Ok(())
        }
        #[cfg(miri)]
        {
            let _ = (base_dir, flags, c_ptr);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously creates a symbolic link `link_path` inside `new_dir` pointing to `target`.
#[allow(unsafe_code)]
pub fn symlink_at_sync(
    target: &[u8],
    new_dir: crate::path::DirFd,
    link_path: &[u8],
) -> Result<(), Errno> {
    with_stack_c_path(target, |target_ptr| {
        with_stack_c_path(link_path, |link_ptr| {
            #[cfg(not(miri))]
            {
                let dfd = new_dir.as_raw().cast_unsigned() as usize;
                // SAFETY: `target_ptr` and `link_ptr` are NUL-terminated stack buffers.
                let ret = unsafe { arch::syscall_symlinkat(target_ptr, dfd, link_ptr) };
                let _ = decode(ret)?;
                Ok(())
            }
            #[cfg(miri)]
            {
                let _ = (new_dir, target_ptr, link_ptr);
                Err(Errno::ENOSYS)
            }
        })
    })
}

/// Queries the bound local [`crate::net::SocketAddr`] of `fd` via `SYS_GETSOCKNAME`.
#[allow(unsafe_code)]
pub fn socket_local_addr(fd: Fd) -> Result<crate::net::SocketAddr, Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }
    #[cfg(not(miri))]
    {
        let mut storage = crate::net::SockAddrStorage::zeroed();
        let mut addrlen = crate::net::SockAddrStorage::SIZE;
        let raw_fd = fd.as_raw().cast_unsigned() as usize;
        // SAFETY: `storage` (128B) and `addrlen` (4B) are writable on stack.
        let ret = unsafe {
            arch::syscall_getsockname(
                raw_fd,
                storage.as_mut_bytes().as_mut_ptr(),
                &raw mut addrlen,
            )
        };
        let _ = decode(ret)?;
        storage.to_socket_addr(addrlen).map_err(|_| Errno::EINVAL)
    }
    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

#[cfg(not(miri))]
#[allow(unsafe_code)]
fn set_sockopt_i32(fd: Fd, level: usize, optname: usize, val: i32) -> Result<(), Errno> {
    let raw_fd = fd.as_raw().cast_unsigned() as usize;
    let bytes = val.to_ne_bytes();
    // SAFETY: `bytes` is a valid 4-byte `i32` option value on stack.
    let ret = unsafe { arch::syscall_setsockopt(raw_fd, level, optname, bytes.as_ptr(), 4) };
    let _ = decode(ret)?;
    Ok(())
}

/// Creates a non-blocking, `O_CLOEXEC`, `TCP_NODELAY` stream socket ready for `ctx.connect(...)`.
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn open_tcp_socket(ipv6: bool) -> Result<crate::io::TcpConn, Errno> {
    #[cfg(not(miri))]
    {
        const SOCK_STREAM: usize = 1;
        const IPPROTO_TCP: usize = 6;
        const TCP_NODELAY: usize = 1;

        let domain = if ipv6 {
            usize::from(crate::net::AF_INET6)
        } else {
            usize::from(crate::net::AF_INET)
        };
        let ty = SOCK_STREAM
            | (crate::path::OpenFlags::NONBLOCK.bits() as usize)
            | (crate::path::OpenFlags::CLOEXEC.bits() as usize);
        // SAFETY: `socket(domain, type, 0)` takes three integer arguments.
        let ret = unsafe { arch::syscall3(arch::SYS_SOCKET, domain, ty, 0) };
        let fd = Fd::from_raw(decode(ret)? as i32);
        if let Err(err) = set_sockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1) {
            let _ = close_fd(fd);
            return Err(err);
        }
        Ok(crate::io::TcpConn::from_raw(crate::io::RawIoHandle::OsFd(
            fd,
        )))
    }
    #[cfg(miri)]
    {
        let _ = ipv6;
        Err(Errno::ENOSYS)
    }
}

/// Binds and listens on a non-blocking `O_CLOEXEC` TCP socket, returning `(TcpListenerCap, bound_addr)`.
/// Passing port `0` allocates an ephemeral port and queries the actual bound address via `getsockname`.
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn bind_tcp_listener(
    addr: crate::net::SocketAddr,
    backlog: u32,
    reuse_port: bool,
) -> Result<(crate::io::TcpListenerCap, crate::net::SocketAddr), Errno> {
    #[cfg(not(miri))]
    {
        const SOCK_STREAM: usize = 1;
        const SOL_SOCKET: usize = 1;
        const SO_REUSEADDR: usize = 2;
        const SO_REUSEPORT: usize = 15;
        const IPPROTO_TCP: usize = 6;
        const TCP_NODELAY: usize = 1;

        let domain = match addr {
            crate::net::SocketAddr::V4(_) => usize::from(crate::net::AF_INET),
            crate::net::SocketAddr::V6(_) => usize::from(crate::net::AF_INET6),
        };
        let ty = SOCK_STREAM
            | (crate::path::OpenFlags::NONBLOCK.bits() as usize)
            | (crate::path::OpenFlags::CLOEXEC.bits() as usize);
        // SAFETY: `socket(domain, type, 0)` takes three integer arguments.
        let ret = unsafe { arch::syscall3(arch::SYS_SOCKET, domain, ty, 0) };
        let fd = Fd::from_raw(decode(ret)? as i32);

        let setup_res = (|| -> Result<crate::net::SocketAddr, Errno> {
            set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
            if reuse_port {
                set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
            }
            set_sockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1)?;

            let (storage, socklen) = addr.to_storage();
            let raw_fd = fd.as_raw().cast_unsigned() as usize;
            // SAFETY: `storage` is readable for `socklen` bytes on stack.
            let b_ret = unsafe {
                arch::syscall_bind(raw_fd, storage.as_bytes().as_ptr(), socklen as usize)
            };
            let _ = decode(b_ret)?;

            // SAFETY: `listen(fd, backlog)` takes two integer arguments.
            let l_ret = unsafe { arch::syscall2(arch::SYS_LISTEN, raw_fd, backlog as usize) };
            let _ = decode(l_ret)?;

            socket_local_addr(fd)
        })();

        match setup_res {
            Ok(bound) => Ok((
                crate::io::TcpListenerCap::from_raw(crate::io::RawIoHandle::OsFd(fd)),
                bound,
            )),
            Err(err) => {
                let _ = close_fd(fd);
                Err(err)
            }
        }
    }
    #[cfg(miri)]
    {
        let _ = (addr, backlog, reuse_port);
        Err(Errno::ENOSYS)
    }
}

/// Binds a non-blocking `O_CLOEXEC` UDP datagram socket, returning `(UdpSock, bound_addr)`.
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn bind_udp_socket(
    addr: crate::net::SocketAddr,
    reuse_port: bool,
) -> Result<(crate::io::UdpSock, crate::net::SocketAddr), Errno> {
    #[cfg(not(miri))]
    {
        const SOCK_DGRAM: usize = 2;
        const SOL_SOCKET: usize = 1;
        const SO_REUSEADDR: usize = 2;
        const SO_REUSEPORT: usize = 15;

        let domain = match addr {
            crate::net::SocketAddr::V4(_) => usize::from(crate::net::AF_INET),
            crate::net::SocketAddr::V6(_) => usize::from(crate::net::AF_INET6),
        };
        let ty = SOCK_DGRAM
            | (crate::path::OpenFlags::NONBLOCK.bits() as usize)
            | (crate::path::OpenFlags::CLOEXEC.bits() as usize);
        // SAFETY: `socket(domain, type, 0)` takes three integer arguments.
        let ret = unsafe { arch::syscall3(arch::SYS_SOCKET, domain, ty, 0) };
        let fd = Fd::from_raw(decode(ret)? as i32);

        let setup_res = (|| -> Result<crate::net::SocketAddr, Errno> {
            set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
            if reuse_port {
                set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
            }
            let (storage, socklen) = addr.to_storage();
            let raw_fd = fd.as_raw().cast_unsigned() as usize;
            // SAFETY: `storage` is readable for `socklen` bytes on stack.
            let b_ret = unsafe {
                arch::syscall_bind(raw_fd, storage.as_bytes().as_ptr(), socklen as usize)
            };
            let _ = decode(b_ret)?;
            socket_local_addr(fd)
        })();

        match setup_res {
            Ok(bound) => Ok((
                crate::io::UdpSock::from_raw(crate::io::RawIoHandle::OsFd(fd)),
                bound,
            )),
            Err(err) => {
                let _ = close_fd(fd);
                Err(err)
            }
        }
    }
    #[cfg(miri)]
    {
        let _ = (addr, reuse_port);
        Err(Errno::ENOSYS)
    }
}
