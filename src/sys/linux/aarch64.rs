#![allow(unsafe_code)]

#[cfg(not(miri))]
use core::arch::{asm, global_asm};

#[cfg(not(miri))]
pub(super) const SYS_EVENTFD2: usize = 19;
#[cfg(not(miri))]
pub(super) const SYS_DUP3: usize = 24;
#[cfg(not(miri))]
pub(super) const SYS_FCNTL: usize = 25;
#[cfg(not(miri))]
pub(super) const SYS_MKDIRAT: usize = 34;
#[cfg(not(miri))]
pub(super) const SYS_UNLINKAT: usize = 35;
#[cfg(not(miri))]
pub(super) const SYS_SYMLINKAT: usize = 36;
#[cfg(not(miri))]
pub(super) const SYS_FTRUNCATE: usize = 46;
#[cfg(not(miri))]
pub(super) const SYS_FCHDIR: usize = 50;
#[cfg(not(miri))]
pub(super) const SYS_CLOSE: usize = 57;
#[cfg(not(miri))]
pub(super) const SYS_PIPE2: usize = 59;
#[cfg(not(miri))]
pub(super) const SYS_READ: usize = 63;
#[cfg(not(miri))]
pub(super) const SYS_WRITE: usize = 64;
#[cfg(not(miri))]
pub(super) const SYS_SIGNALFD4: usize = 74;
#[cfg(not(miri))]
pub(super) const SYS_EXIT: usize = 93;
#[cfg(not(miri))]
pub(super) const SYS_EXIT_GROUP: usize = 94;
#[cfg(not(miri))]
pub(super) const SYS_WAITID: usize = 95;
#[cfg(not(miri))]
pub(super) const SYS_FUTEX: usize = 98;
#[cfg(not(miri))]
pub(super) const SYS_CLOCK_GETTIME: usize = 113;
#[cfg(not(miri))]
pub(super) const SYS_SCHED_SETAFFINITY: usize = 122;
#[cfg(not(miri))]
pub(super) const SYS_SCHED_GETAFFINITY: usize = 123;
#[cfg(not(miri))]
pub(super) const SYS_KILL: usize = 129;
#[cfg(not(miri))]
pub(super) const SYS_TGKILL: usize = 131;
#[cfg(not(miri))]
pub(super) const SYS_RT_SIGPROCMASK: usize = 135;
#[cfg(not(miri))]
pub(super) const SYS_GETRUSAGE: usize = 165;
#[cfg(not(miri))]
pub(super) const SYS_PRCTL: usize = 167;
#[cfg(not(miri))]
pub(super) const SYS_GETPID: usize = 172;
#[cfg(not(miri))]
pub(super) const SYS_GETPPID: usize = 173;
#[cfg(not(miri))]
pub(super) const SYS_GETTID: usize = 178;
#[cfg(not(miri))]
pub(super) const SYS_SOCKET: usize = 198;
#[cfg(not(miri))]
pub(super) const SYS_BIND: usize = 200;
#[cfg(not(miri))]
pub(super) const SYS_LISTEN: usize = 201;
#[cfg(not(miri))]
pub(super) const SYS_GETSOCKNAME: usize = 204;
#[cfg(not(miri))]
pub(super) const SYS_SETSOCKOPT: usize = 208;
#[cfg(not(miri))]
pub(super) const SYS_MUNMAP: usize = 215;
#[cfg(not(miri))]
pub(super) const SYS_CLONE: usize = 220;
#[cfg(not(miri))]
pub(super) const SYS_MMAP: usize = 222;
#[cfg(not(miri))]
pub(super) const SYS_MPROTECT: usize = 226;
#[cfg(not(miri))]
pub(super) const SYS_MLOCK: usize = 228;
#[cfg(not(miri))]
pub(super) const SYS_MADVISE: usize = 233;
#[cfg(not(miri))]
pub(super) const SYS_GETRANDOM: usize = 278;
#[cfg(not(miri))]
pub(super) const SYS_EXECVEAT: usize = 281;
#[cfg(not(miri))]
pub(super) const SYS_MLOCK2: usize = 284;
#[cfg(not(miri))]
pub(super) const SYS_PIDFD_SEND_SIGNAL: usize = 424;
#[cfg(not(miri))]
pub(super) const SYS_IO_URING_SETUP: usize = 425;
#[cfg(not(miri))]
pub(super) const SYS_IO_URING_ENTER: usize = 426;
#[cfg(not(miri))]
pub(super) const SYS_IO_URING_REGISTER: usize = 427;
#[cfg(not(miri))]
pub(super) const SYS_PIDFD_OPEN: usize = 434;
#[cfg(not(miri))]
pub(super) const SYS_CLONE3: usize = 435;
#[cfg(not(miri))]
pub(super) const SYS_OPENAT2: usize = 437;
#[cfg(not(miri))]
pub(super) const SYS_FUTEX_WAITV: usize = 449;

#[cfg(all(not(test), not(miri)))]
unsafe extern "C" {
    pub fn _start() -> !;
}

// ============================================================================
// Linux AArch64 ELF ABI Note & Process Entrypoint (`_start`)
// ============================================================================
#[cfg(all(not(test), not(miri)))]
global_asm!(
    // ------------------------------------------------------------------------
    // ELF `.note.ABI-tag` (`PT_NOTE`, `NT_GNU_ABI_TAG`)
    // ------------------------------------------------------------------------
    ".section .note.ABI-tag, \"aR\", @note",
    ".p2align 2",
    ".long 4",                  // namesz: sizeof("GNU\0") = 4 bytes
    ".long 16",                 // descsz: 4 * sizeof(u32) = 16 bytes
    ".long 1",                  // type:   NT_GNU_ABI_TAG (1)
    ".asciz \"GNU\"",           // owner:  "GNU\0"
    ".long 0",                  // os:     ELF_NOTE_OS_LINUX (0)
    ".long 3, 7, 0",            // abi:    Linux 3.7.0+

    // ------------------------------------------------------------------------
    // Process Entrypoint (`_start`)
    // ------------------------------------------------------------------------
    ".section .text._start, \"ax\", @progbits",
    ".globl _start",
    ".type _start, @function",
    ".p2align 4",
    "_start:",
    ".cfi_startproc",

    // Mark link register (`x30`) and frame pointer (`x29`) undefined so DWARF
    // unwinders stop cleanly at `_start`.
    ".cfi_undefined x30",
    ".cfi_undefined x29",

    // Armv8.5-A Branch Target Identification (`bti c`, encoded as `hint #34`).
    "hint #34",

    // AAPCS64 §6.4.6: zero frame pointer (`x29`) and link register (`x30`).
    "mov x29, #0",
    "mov x30, #0",

    // Capture unmodified initial `sp` into `x0` before aligning `sp`.
    "mov x0, sp",

    // Align `sp` down to a 16-byte boundary (`x0 & ~0xf`).
    "and sp, x0, #-16",

    // Enter Rust startup code: `entry_trampoline(initial_sp: *const usize) -> !`.
    "bl {entry}",

    // Permanently undefined A64 instruction (`0x00000000` -> `SIGILL`).
    "udf #0",
    ".cfi_endproc",
    ".size _start, . - _start",

    // Explicitly mark stack non-executable (`PT_GNU_STACK` = `RW`) and restore section.
    ".section .note.GNU-stack, \"\", @progbits",
    ".previous",
    entry = sym super::entry_trampoline,
);

/// Raises an immediate architectural undefined-instruction trap (`SIGILL`).
#[cfg(not(miri))]
#[inline]
pub(super) fn trap() -> ! {
    // SAFETY: `udf #0` is permanently undefined in A64 and never advances `pc`.
    unsafe {
        asm!("udf #0", options(noreturn, nostack));
    }
}

// ============================================================================
// Linux AArch64 Raw System Call Wrappers (`svc #0` ABI)
// ============================================================================
//
// Linux `el0_svc` preserves `x1`..`x30` and 128-bit `v0`..`v31`, EXCEPT when SVE
// (`target_feature = "sve"`) is active: per `Documentation/arch/arm64/sve.rst` §3,
// `svc #0` zeroes `z0..z31[VL-1:128]`, `p0..p15`, and `ffr`. Under `+sve`, we add
// `clobber_abi("C")` so LLVM spills/reloads live scalable SVE vectors and predicates
// across syscalls while keeping zero extra register clobbers on baseline Armv8.0-A.

#[cfg(all(not(miri), not(target_feature = "sve")))]
macro_rules! svc_call {
    ($($tokens:tt)*) => {
        asm!("svc #0", $($tokens)*, options(nostack))
    };
}

#[cfg(all(not(miri), target_feature = "sve"))]
macro_rules! svc_call {
    ($($tokens:tt)*) => {
        asm!("svc #0", $($tokens)*, clobber_abi("C"), options(nostack))
    };
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1 => ret
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_write(fd: usize, buf: *const u8, len: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[buf..buf + len]` is readable for the syscall duration.
    #[cfg(not(target_feature = "sve"))]
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_WRITE,
            inlateout("x0") fd => ret,
            in("x1") buf,
            in("x2") len,
            options(nostack, readonly),
        );
    }

    // SAFETY: Same contract, with AAPCS64 SVE clobbers enabled.
    #[cfg(target_feature = "sve")]
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_WRITE,
            inlateout("x0") fd => ret,
            in("x1") buf,
            in("x2") len,
            clobber_abi("C"),
            options(nostack, readonly),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_mmap(
    addr: *mut u8,
    len: usize,
    prot: usize,
    flags: usize,
    fd: isize,
    offset: usize,
) -> *mut u8 {
    let ret: *mut u8;

    // SAFETY: Caller upholds the Linux AArch64 `mmap(2)` syscall contract.
    unsafe {
        svc_call!(
            in("x8") SYS_MMAP,
            inlateout("x0") addr => ret,
            in("x1") len,
            in("x2") prot,
            in("x3") flags,
            in("x4") fd,
            in("x5") offset
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_mprotect(addr: *mut u8, len: usize, prot: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[addr..addr + len]` is a valid page-aligned owned span (or `len == 0`).
    unsafe {
        svc_call!(
            in("x8") SYS_MPROTECT,
            inlateout("x0") addr => ret,
            in("x1") len,
            in("x2") prot
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_munmap(addr: *mut u8, len: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees exclusive ownership and no live references into `[addr..addr + len]`.
    unsafe {
        svc_call!(
            in("x8") SYS_MUNMAP,
            inlateout("x0") addr => ret,
            in("x1") len
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_madvise(addr: *mut u8, len: usize, advice: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[addr..addr + len]` is owned and `advice` is memory-safe.
    unsafe {
        svc_call!(
            in("x8") SYS_MADVISE,
            inlateout("x0") addr => ret,
            in("x1") len,
            in("x2") advice
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_mlock2(addr: *mut u8, len: usize, flags: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[addr..addr + len]` is an owned mapping.
    unsafe {
        svc_call!(
            in("x8") SYS_MLOCK2,
            inlateout("x0") addr => ret,
            in("x1") len,
            in("x2") flags
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_mlock(addr: *mut u8, len: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[addr..addr + len]` is an owned mapping.
    unsafe {
        svc_call!(
            in("x8") SYS_MLOCK,
            inlateout("x0") addr => ret,
            in("x1") len
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_clock_gettime(clock_id: usize, tp: *mut u8) -> isize {
    let ret: isize;

    // SAFETY: Caller passes a valid writable `Timespec` pointer `tp` with intact provenance.
    unsafe {
        svc_call!(
            in("x8") SYS_CLOCK_GETTIME,
            inlateout("x0") clock_id => ret,
            in("x1") tp
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_getrusage(who: usize, usage: *mut u8) -> isize {
    let ret: isize;

    // SAFETY: Caller passes a valid writable `Rusage` pointer `usage` with intact provenance.
    unsafe {
        svc_call!(
            in("x8") SYS_GETRUSAGE,
            inlateout("x0") who => ret,
            in("x1") usage
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_getrandom(buf: *mut u8, len: usize, flags: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[buf..buf + len]` is writable for the syscall duration.
    unsafe {
        svc_call!(
            in("x8") SYS_GETRANDOM,
            inlateout("x0") buf => ret,
            in("x1") len,
            in("x2") flags
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_read(fd: usize, buf: *mut u8, len: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[buf..buf + len]` is writable for the syscall duration.
    unsafe {
        svc_call!(
            in("x8") SYS_READ,
            inlateout("x0") fd => ret,
            in("x1") buf,
            in("x2") len
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall2(nr: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1 => ret,
            in("x1") a2
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_pipe2(fds: *mut i32, flags: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `fds` points to writable `[i32; 2]`.
    unsafe {
        svc_call!(
            in("x8") SYS_PIPE2,
            inlateout("x0") fds => ret,
            in("x1") flags
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_openat2(
    dfd: usize,
    filename: *const u8,
    how: *const u8,
    size: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes NUL-terminated `filename` and valid `OpenHow` of `size` bytes.
    unsafe {
        svc_call!(
            in("x8") SYS_OPENAT2,
            inlateout("x0") dfd => ret,
            in("x1") filename,
            in("x2") how,
            in("x3") size
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_mkdirat(dfd: usize, pathname: *const u8, mode: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller passes NUL-terminated `pathname`.
    unsafe {
        svc_call!(
            in("x8") SYS_MKDIRAT,
            inlateout("x0") dfd => ret,
            in("x1") pathname,
            in("x2") mode
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_unlinkat(dfd: usize, pathname: *const u8, flags: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller passes NUL-terminated `pathname`.
    unsafe {
        svc_call!(
            in("x8") SYS_UNLINKAT,
            inlateout("x0") dfd => ret,
            in("x1") pathname,
            in("x2") flags
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_bind(fd: usize, addr: *const u8, addrlen: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller passes readable `[addr..addr + addrlen]`.
    unsafe {
        svc_call!(
            in("x8") SYS_BIND,
            inlateout("x0") fd => ret,
            in("x1") addr,
            in("x2") addrlen
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_getsockname(fd: usize, addr: *mut u8, addrlen: *mut u32) -> isize {
    let ret: isize;

    // SAFETY: Caller passes writable `addr` and `addrlen`.
    unsafe {
        svc_call!(
            in("x8") SYS_GETSOCKNAME,
            inlateout("x0") fd => ret,
            in("x1") addr,
            in("x2") addrlen
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_setsockopt(
    fd: usize,
    level: usize,
    optname: usize,
    optval: *const u8,
    optlen: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes readable `[optval..optval + optlen]`.
    unsafe {
        svc_call!(
            in("x8") SYS_SETSOCKOPT,
            inlateout("x0") fd => ret,
            in("x1") level,
            in("x2") optname,
            in("x3") optval,
            in("x4") optlen
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_io_uring_setup(entries: usize, params: *mut u8) -> isize {
    let ret: isize;

    // SAFETY: Caller passes writable `IoUringParams` pointer `params` with intact provenance.
    unsafe {
        svc_call!(
            in("x8") SYS_IO_URING_SETUP,
            inlateout("x0") entries => ret,
            in("x1") params
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_io_uring_enter(
    fd: usize,
    to_submit: usize,
    min_complete: usize,
    flags: usize,
    arg: *const u8,
    argsz: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the `io_uring_enter(2)` contract for `fd`, SQ/CQ rings, and `arg`.
    unsafe {
        svc_call!(
            in("x8") SYS_IO_URING_ENTER,
            inlateout("x0") fd => ret,
            in("x1") to_submit,
            in("x2") min_complete,
            in("x3") flags,
            in("x4") arg,
            in("x5") argsz
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_symlinkat(
    target: *const u8,
    newdirfd: usize,
    linkpath: *const u8,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes NUL-terminated `target` and `linkpath` pointers with intact provenance.
    unsafe {
        svc_call!(
            in("x8") SYS_SYMLINKAT,
            inlateout("x0") target => ret,
            in("x1") newdirfd,
            in("x2") linkpath
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_io_uring_register(
    fd: usize,
    opcode: usize,
    arg: *mut u8,
    nr_args: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the `io_uring_register(2)` contract for `opcode` and `(arg, nr_args)`.
    unsafe {
        svc_call!(
            in("x8") SYS_IO_URING_REGISTER,
            inlateout("x0") fd => ret,
            in("x1") opcode,
            in("x2") arg,
            in("x3") nr_args
        );
    }

    ret
}

// ============================================================================
// Phase 6: Freestanding `clone3` Thread Trampoline, `futex`, Signals & Affinity
// ============================================================================

#[cfg(not(miri))]
unsafe extern "C" {
    pub(super) fn __rcore_clone3_spawn(cl_args: *const u8, size: usize) -> isize;
    pub(super) fn __rcore_clone_fallback(
        flags: usize,
        child_sp: *mut u8,
        tid_ptr: *mut u32,
    ) -> isize;
}

#[cfg(not(miri))]
global_asm!(
    ".section .text.__rcore_clone3_spawn, \"ax\", @progbits",
    ".globl __rcore_clone3_spawn",
    ".type __rcore_clone3_spawn, @function",
    ".p2align 2",
    "__rcore_clone3_spawn:",
    ".cfi_startproc",
    "hint #34",     // Armv8.5-A `bti c`
    "mov x8, #435", // SYS_CLONE3 (`x0 = cl_args`, `x1 = size`)
    "svc #0",
    "cbz x0, .Lrcore_clone3_child",
    "ret", // Parent: returns child `tid > 0` or `-errno < 0`
    ".globl __rcore_clone_fallback",
    ".type __rcore_clone_fallback, @function",
    "__rcore_clone_fallback:",
    "hint #34",     // Armv8.5-A `bti c`
    "mov x4, x2",   // `CONFIG_CLONE_BACKWARDS`: `x4 = child_tid`, `x2 = parent_tid`
    "mov x3, #0",   // `x3 = tls` (`0`)
    "mov x8, #220", // SYS_CLONE fallback when seccomp / `qemu-user` returns `ENOSYS` for `clone3`
    "svc #0",
    "cbz x0, .Lrcore_clone3_child",
    "ret",
    ".Lrcore_clone3_child:",
    ".cfi_undefined x30",
    ".cfi_undefined x29",
    "mov x29, #0",           // AAPCS64 outermost FP = 0
    "mov x30, #0",           // AAPCS64 LR = 0
    "ldp x1, x0, [sp], #16", // `x1 = entry_fn`, `x0 = arg`, `sp` advances atomically by 16B
    "blr x1",                // `extern "C" fn(*mut u8) -> i32` with 16-byte aligned `sp`
    "mov x8, #93",           // SYS_EXIT (per-thread exit, triggering `CLONE_CHILD_CLEARTID`)
    "svc #0",
    "udf #0", // Architectural trap if seccomp blocked `SYS_EXIT`
    ".cfi_endproc",
    ".size __rcore_clone3_spawn, . - __rcore_clone3_spawn",
    ".section .note.GNU-stack, \"\", @progbits",
    ".previous",
);

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall0(nr: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 0-argument syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            lateout("x0") ret
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_rt_sigprocmask(
    how: usize,
    set: *const u8,
    oldset: *mut u8,
    sigsetsize: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes valid 8-byte `kernel_sigset_t` pointers (or null).
    unsafe {
        svc_call!(
            in("x8") SYS_RT_SIGPROCMASK,
            inlateout("x0") how => ret,
            in("x1") set,
            in("x2") oldset,
            in("x3") sigsetsize
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_futex(
    uaddr: *const u32,
    futex_op: usize,
    val: u32,
    timeout: *const u8,
    uaddr2: *const u32,
    val3: u32,
) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the `futex(2)` contract for `uaddr`, `futex_op`, and `timeout`.
    unsafe {
        svc_call!(
            in("x8") SYS_FUTEX,
            inlateout("x0") uaddr => ret,
            in("x1") futex_op,
            in("x2") usize::try_from(val).unwrap_or(0),
            in("x3") timeout,
            in("x4") uaddr2,
            in("x5") usize::try_from(val3).unwrap_or(0)
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_futex_waitv(
    waiters: *const u8,
    nr_futexes: usize,
    flags: usize,
    timeout: *const u8,
    clockid: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes valid `FutexWaitv` slice and optional `KernelTimespec`.
    unsafe {
        svc_call!(
            in("x8") SYS_FUTEX_WAITV,
            inlateout("x0") waiters => ret,
            in("x1") nr_futexes,
            in("x2") flags,
            in("x3") timeout,
            in("x4") clockid
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_sched_setaffinity(
    pid: usize,
    cpusetsize: usize,
    mask: *const u8,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes readable `[mask..mask + cpusetsize]`.
    #[cfg(not(target_feature = "sve"))]
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_SCHED_SETAFFINITY,
            inlateout("x0") pid => ret,
            in("x1") cpusetsize,
            in("x2") mask,
            options(nostack, readonly),
        );
    }

    // SAFETY: Same contract with SVE clobbers.
    #[cfg(target_feature = "sve")]
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_SCHED_SETAFFINITY,
            inlateout("x0") pid => ret,
            in("x1") cpusetsize,
            in("x2") mask,
            clobber_abi("C"),
            options(nostack, readonly),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_sched_getaffinity(
    pid: usize,
    cpusetsize: usize,
    mask: *mut u8,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes writable `[mask..mask + cpusetsize]`.
    unsafe {
        svc_call!(
            in("x8") SYS_SCHED_GETAFFINITY,
            inlateout("x0") pid => ret,
            in("x1") cpusetsize,
            in("x2") mask
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_clone3_process(cl_args: *const u8, size: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller passes a non-`CLONE_VM` `CloneArgs` so the child process inherits a COW copy
    // of the current thread stack and may safely return from inline `asm!`.
    unsafe {
        svc_call!(
            in("x8") SYS_CLONE3,
            inlateout("x0") cl_args => ret,
            in("x1") size
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_waitid(
    which: usize,
    upid: usize,
    infop: *mut u8,
    options: usize,
    rusage: *mut u8,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes writable `siginfo_t` (`>= 128` bytes) and optional `Rusage`.
    unsafe {
        svc_call!(
            in("x8") SYS_WAITID,
            inlateout("x0") which => ret,
            in("x1") upid,
            in("x2") infop,
            in("x3") options,
            in("x4") rusage
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_signalfd4(
    ufd: usize,
    user_mask: *const u8,
    sizemask: usize,
    flags: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes a valid 8-byte `kernel_sigset_t` pointer `user_mask`.
    unsafe {
        svc_call!(
            in("x8") SYS_SIGNALFD4,
            inlateout("x0") ufd => ret,
            in("x1") user_mask,
            in("x2") sizemask,
            in("x3") flags
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_execveat(
    dfd: usize,
    filename: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
    flags: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes NUL-terminated `filename`, `argv`, and `envp` pointer arrays.
    unsafe {
        svc_call!(
            in("x8") SYS_EXECVEAT,
            inlateout("x0") dfd => ret,
            in("x1") filename,
            in("x2") argv,
            in("x3") envp,
            in("x4") flags
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_pidfd_send_signal(
    pidfd: usize,
    sig: usize,
    info: *const u8,
    flags: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes valid `pidfd` and optional `siginfo_t`.
    unsafe {
        svc_call!(
            in("x8") SYS_PIDFD_SEND_SIGNAL,
            inlateout("x0") pidfd => ret,
            in("x1") sig,
            in("x2") info,
            in("x3") flags
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_clone_process(flags_and_sig: usize, pidfd_out: *mut i32) -> isize {
    let ret: isize;

    // SAFETY: AArch64 `CONFIG_CLONE_BACKWARDS` `clone(flags_and_sig, 0, pidfd_out, 0, 0)`.
    unsafe {
        svc_call!(
            in("x8") SYS_CLONE,
            inlateout("x0") flags_and_sig => ret,
            in("x1") 0usize,
            in("x2") pidfd_out,
            in("x3") 0usize,
            in("x4") 0usize
        );
    }

    ret
}
