#![allow(clippy::redundant_pub_crate)]

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use aarch64 as arch;
#[cfg(target_arch = "x86_64")]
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
const MAP_PRIVATE: usize = 0x02;
#[cfg(not(miri))]
const MAP_ANONYMOUS: usize = 0x20;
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
const CLOCK_MONOTONIC: usize = 1;
#[cfg(not(miri))]
const CLOCK_MONOTONIC_RAW: usize = 4;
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

    // SAFETY: Accessed only once on the single initial thread in `__rcore_miri_start`.
    unsafe impl Sync for SyncFrame {}

    static STARTUP_FRAME: SyncFrame = SyncFrame(core::cell::UnsafeCell::new(MiriFrame {
        slots: [core::ptr::null(); 2 + MAX_MIRI_ARGS + 3 + 8],
    }));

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

    // SAFETY: Runs once before user `main`; `STARTUP_FRAME` is never mutated afterward.
    unsafe {
        core::ptr::write(dst, frame);
    }

    let sp = dst.cast::<usize>().cast_const();

    // SAFETY: `sp` points to `STARTUP_FRAME`, valid and immutable for `'static`.
    let args = unsafe { crate::ProcessArgs::from_raw_stack(sp) };

    main_fn(args) as isize
}

fn decode(ret: isize) -> Result<usize, Errno> {
    // Linux encodes syscall errors in `-4095..=-1` (`-MAX_ERRNO..=-1`); all other
    // values (including high 57-bit LA57 addresses) are successful return values.
    if (-4095..0).contains(&ret) {
        let code = u16::try_from(ret.unsigned_abs()).unwrap_or(u16::MAX);
        return Err(Errno::from_raw(code));
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub fn write(fd: Fd, buf: &[u8]) -> Result<usize, Errno> {
    let raw_fd = (fd.as_raw() as isize).cast_unsigned();

    // SAFETY: `buf` is valid for reads of `buf.len()` bytes for the duration of `write(2)`.
    let ret = unsafe { arch::syscall3(arch::SYS_WRITE, raw_fd, buf.as_ptr().addr(), buf.len()) };

    decode(ret)
}

#[allow(unsafe_code)]
pub fn exit_group(code: i32) -> ! {
    let raw_code = (code as isize).cast_unsigned();

    // Terminate all threads in the process (`exit_group(2)`).
    // SAFETY: `SYS_EXIT_GROUP` takes a single exit status integer.
    let _ = unsafe { arch::syscall1(arch::SYS_EXIT_GROUP, raw_code) };

    // Fall back to single-thread `exit(2)` if a seccomp filter or minimal kernel
    // rejected `exit_group` with `ENOSYS`/`EPERM`.
    exit(code)
}

#[allow(unsafe_code)]
pub fn exit(code: i32) -> ! {
    let raw_code = (code as isize).cast_unsigned();

    // SAFETY: `SYS_EXIT` takes a single exit status integer.
    let _ = unsafe { arch::syscall1(arch::SYS_EXIT, raw_code) };

    // If a hostile seccomp policy prevented even `SYS_EXIT` from terminating the
    // task, trap deterministically (`SIGILL`) rather than invoking `noreturn` UB.
    arch::trap()
}

/// Maps `len` bytes of private anonymous virtual memory with `prot` and `extra_flags`.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub(crate) fn mmap_anonymous(
    len: usize,
    prot: usize,
    extra_flags: usize,
) -> Result<NonNull<u8>, Errno> {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | extra_flags;

    // SAFETY: Anonymous `mmap` with `addr = NULL`, `fd = -1`, `offset = 0` creates a fresh
    // disjoint mapping without mutating existing Rust allocations.
    let raw = unsafe { arch::syscall_mmap(core::ptr::null_mut(), len, prot, flags, -1, 0) };
    let signed_addr = raw.addr().cast_signed();

    if (-4095..0).contains(&signed_addr) {
        let code = u16::try_from(signed_addr.unsigned_abs()).unwrap_or(u16::MAX);
        return Err(Errno::from_raw(code));
    }

    NonNull::new(raw).ok_or(Errno::ENOMEM)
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
    let ret = unsafe { arch::syscall3(arch::SYS_MPROTECT, ptr.as_ptr().addr(), len, prot) };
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
    let ret = unsafe { arch::syscall3(arch::SYS_MADVISE, ptr.as_ptr().addr(), len, advice) };
    let _ = decode(ret)?;
    Ok(())
}

/// Locks `[ptr..ptr + len]` into physical RAM (`mlock2` with fallback to `mlock`).
///
/// # Safety
///
/// `[ptr..ptr + len]` must belong to a valid mapping owned by the caller.
#[cfg(not(miri))]
#[allow(unsafe_code)]
pub(crate) unsafe fn mlock_region(ptr: NonNull<u8>, len: usize) -> Result<(), Errno> {
    // SAFETY: `mlock2(addr, len, 0)` pins resident pages without altering memory contents.
    let ret = unsafe { arch::syscall3(arch::SYS_MLOCK2, ptr.as_ptr().addr(), len, 0) };

    match decode(ret) {
        Ok(_) => Ok(()),
        Err(Errno::ENOSYS) => {
            // SAFETY: Fallback `mlock(addr, len)` for kernels prior to Linux 4.4.
            let legacy = unsafe { arch::syscall2(arch::SYS_MLOCK, ptr.as_ptr().addr(), len) };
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
    let ret = unsafe { arch::syscall2(arch::SYS_MUNMAP, ptr.as_ptr().addr(), len) };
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

    const CHUNK: usize = 4096;
    const UNINIT_PAGE: [MaybeUninit<u8>; CHUNK] = [MaybeUninit::uninit(); CHUNK];

    let dst = ptr.cast::<MaybeUninit<u8>>();
    let mut offset = 0usize;

    while offset < len {
        let rem = len - offset;
        let step = if rem < CHUNK { rem } else { CHUNK };

        // SAFETY: `offset + step <= len` within caller's writable allocation.
        let target = unsafe { dst.add(offset) };
        // SAFETY: `UNINIT_PAGE` and `target` do not overlap and both cover `step` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(UNINIT_PAGE.as_ptr(), target, step);
        }

        offset += step;
    }
}

/// Returns monotonic elapsed nanoseconds from `CLOCK_MONOTONIC_RAW` (falling back to
/// `CLOCK_MONOTONIC` if raw hardware clock is unsupported by the kernel/emulator).
#[allow(unsafe_code)]
pub fn monotonic_nanos() -> Result<u64, Errno> {
    #[cfg(not(miri))]
    {
        #[repr(C)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }

        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let ts_addr = (&raw mut ts).addr();

        // SAFETY: `ts` is a valid writable `struct timespec` on the stack.
        let ret = unsafe { arch::syscall2(arch::SYS_CLOCK_GETTIME, CLOCK_MONOTONIC_RAW, ts_addr) };

        if decode(ret).is_err() {
            // SAFETY: Fallback to standard `CLOCK_MONOTONIC` with valid `ts` pointer.
            let fb = unsafe { arch::syscall2(arch::SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, ts_addr) };
            let _ = decode(fb)?;
        }

        let secs = u64::try_from(ts.tv_sec).map_err(|_| Errno::EINVAL)?;
        let nsecs = u64::try_from(ts.tv_nsec).map_err(|_| Errno::EINVAL)?;

        secs.checked_mul(1_000_000_000)
            .and_then(|base| base.checked_add(nsecs))
            .ok_or(Errno::EINVAL)
    }

    #[cfg(miri)]
    {
        use core::sync::atomic::{AtomicU64, Ordering};

        static MIRI_TICKS: AtomicU64 = AtomicU64::new(1_000);
        Ok(MIRI_TICKS.fetch_add(100, Ordering::Relaxed))
    }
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
            reserved: [i64; 10],
        }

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
            reserved: [0; 10],
        };

        // SAFETY: `ru` is a valid writable `struct rusage` buffer on the stack.
        let ret = unsafe { arch::syscall2(arch::SYS_GETRUSAGE, RUSAGE_SELF, (&raw mut ru).addr()) };
        let _ = decode(ret)?;

        Ok(PageFaults {
            minor: u64::try_from(ru.ru_minflt).unwrap_or(0),
            major: u64::try_from(ru.ru_majflt).unwrap_or(0),
        })
    }

    #[cfg(miri)]
    {
        Ok(PageFaults { minor: 0, major: 0 })
    }
}
