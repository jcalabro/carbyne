#![allow(unsafe_code)]

#[cfg(not(miri))]
use core::arch::asm;
#[cfg(all(not(test), not(miri)))]
use core::arch::global_asm;

#[cfg(not(miri))]
pub(super) const SYS_EVENTFD2: usize = 19;
#[cfg(not(miri))]
pub(super) const SYS_MKDIRAT: usize = 34;
#[cfg(not(miri))]
pub(super) const SYS_UNLINKAT: usize = 35;
#[cfg(not(miri))]
pub(super) const SYS_SYMLINKAT: usize = 36;
#[cfg(not(miri))]
pub(super) const SYS_FTRUNCATE: usize = 46;
#[cfg(not(miri))]
pub(super) const SYS_CLOSE: usize = 57;
#[cfg(not(miri))]
pub(super) const SYS_PIPE2: usize = 59;
#[cfg(not(miri))]
pub(super) const SYS_READ: usize = 63;
#[cfg(not(miri))]
pub(super) const SYS_WRITE: usize = 64;
#[cfg(not(miri))]
pub(super) const SYS_EXIT: usize = 93;
#[cfg(not(miri))]
pub(super) const SYS_EXIT_GROUP: usize = 94;
#[cfg(not(miri))]
pub(super) const SYS_CLOCK_GETTIME: usize = 113;
#[cfg(not(miri))]
pub(super) const SYS_GETRUSAGE: usize = 165;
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
pub(super) const SYS_MLOCK2: usize = 284;
#[cfg(not(miri))]
pub(super) const SYS_IO_URING_SETUP: usize = 425;
#[cfg(not(miri))]
pub(super) const SYS_IO_URING_ENTER: usize = 426;
#[cfg(not(miri))]
pub(super) const SYS_IO_URING_REGISTER: usize = 427;
#[cfg(not(miri))]
pub(super) const SYS_OPENAT2: usize = 437;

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
