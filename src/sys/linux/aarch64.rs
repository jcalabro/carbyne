#![allow(unsafe_code)]

use core::arch::asm;
#[cfg(all(not(test), not(miri)))]
use core::arch::global_asm;

pub(super) const SYS_WRITE: usize = 64;
pub(super) const SYS_EXIT: usize = 93;
pub(super) const SYS_EXIT_GROUP: usize = 94;
#[cfg(not(miri))]
pub(super) const SYS_CLOCK_GETTIME: usize = 113;
#[cfg(not(miri))]
pub(super) const SYS_GETRUSAGE: usize = 165;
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
pub(super) const SYS_MLOCK2: usize = 284;

#[cfg(all(not(test), not(miri)))]
unsafe extern "C" {
    pub fn _start() -> !;
}

// ============================================================================
// Linux AArch64 ELF ABI Note & Process Entrypoint (`_start`)
// ============================================================================
//
// `.note.ABI-tag` and `_start` share a single assembly unit so linking `_start`
// always pulls the Linux ABI note into static `ET_EXEC` binaries.
#[cfg(all(not(test), not(miri)))]
global_asm!(
    // ------------------------------------------------------------------------
    // ELF `.note.ABI-tag` (`PT_NOTE`, `NT_GNU_ABI_TAG`)
    // ------------------------------------------------------------------------
    // Identifies this static binary as targeting Linux 3.7.0+ (the kernel
    // release that introduced mainline AArch64 support).
    ".section .note.ABI-tag, \"a\", @note",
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
    // Kernel handoff state on Linux AArch64 (`fs/binfmt_elf.c`):
    //   - `sp` points to `[argc, argv..., NULL, envp..., NULL, auxv..., AT_NULL]`.
    //   - Hardware enforces 16-byte `sp` alignment (`SCTLR_EL1.SA0`): any stack
    //     load/store with misaligned `sp` raises an immediate `SIGBUS`.
    ".section .text._start, \"ax\", @progbits",
    ".globl _start",
    ".type _start, @function",
    ".p2align 4",
    "_start:",
    ".cfi_startproc",

    // Mark link register (`x30`) and frame pointer (`x29`) undefined so DWARF
    // unwinders stop cleanly at `_start` instead of reading `argc` as a frame.
    ".cfi_undefined x30",
    ".cfi_undefined x29",

    // Armv8.5-A Branch Target Identification (`bti c`, encoded as `hint #34` so
    // it assembles cleanly on baseline Armv8.0-A targets). Executes as an
    // architectural NOP on pre-Armv8.5-A cores and satisfies BTI landing-pad
    // checks when mapped into guarded pages on newer ARMv8.5+/v9 CPUs.
    "hint #34",

    // AAPCS64 §6.4.6: zero frame pointer (`x29`) and link register (`x30`) to
    // terminate frame-pointer chains at the outermost stack frame.
    "mov x29, #0",
    "mov x30, #0",

    // Capture unmodified initial `sp` (pointing to `argc`) into `x0` (1st C ABI
    // argument) before aligning `sp`.
    "mov x0, sp",

    // Align `sp` down to a 16-byte boundary (`x0 & ~0xf`). A64 `and (immediate)`
    // encodes register 31 in the source field as `xzr` rather than `sp`, so we
    // mask from `x0` into destination `sp`.
    "and sp, x0, #-16",

    // Enter Rust startup code: `entry_trampoline(initial_sp: *const usize) -> !`.
    "bl {entry}",

    // Permanently undefined A64 instruction (`0x00000000` -> `SIGILL`) so control
    // can never fall past `_start` if `entry_trampoline` were ever broken.
    "udf #0",
    ".cfi_endproc",
    ".size _start, . - _start",

    // Explicitly mark stack non-executable (`PT_GNU_STACK` = `RW`).
    ".section .note.GNU-stack, \"\", @progbits",
    entry = sym super::entry_trampoline,
);

/// Raises an immediate architectural undefined-instruction trap (`SIGILL`).
#[inline]
pub(super) fn trap() -> ! {
    // SAFETY: `udf #0` is permanently undefined in A64 and never advances `pc`.
    unsafe {
        asm!("udf #0", options(noreturn, nostack),);
    }
}

// ============================================================================
// Linux AArch64 Raw System Call Wrappers (`svc #0` ABI)
// ============================================================================
//
// Linux AArch64 kernel syscall convention (`arch/arm64/kernel/syscall.c`):
//   - Syscall number: `x8`
//   - Arguments 1..6: `x0`, `x1`, `x2`, `x3`, `x4`, `x5`
//   - Return value:   `x0` (`-4095..=-1` indicates `-errno`)
//   - Linux `el0_svc` preserves `x1`..`x30` and `sp` across `svc #0`; condition
//     flags (`NZCV`) are treated as clobbered by Rust `asm!` by default.
//   - AArch64 has no user-space red zone and `svc #0` switches to `SP_EL1`, so
//     `options(nostack)` is sound.

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall0(nr: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,       // x8: syscall number
            lateout("x0") ret, // x0: return value
            options(nostack),
        );
    }

    ret
}

#[inline]
pub(super) unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,                // x8: syscall number
            inlateout("x0") a1 => ret,  // x0: syscall arg 1 in, return value out
            options(nostack),
        );
    }

    ret
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall2(nr: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,                // x8: syscall number
            inlateout("x0") a1 => ret,  // x0: syscall arg 1 in, return value out
            in("x1") a2,                // x1: syscall arg 2
            options(nostack),
        );
    }

    ret
}

#[inline]
pub(super) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,                // x8: syscall number
            inlateout("x0") a1 => ret,  // x0: syscall arg 1 in, return value out
            in("x1") a2,                // x1: syscall arg 2
            in("x2") a3,                // x2: syscall arg 3
            options(nostack),
        );
    }

    ret
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,                // x8: syscall number
            inlateout("x0") a1 => ret,  // x0: syscall arg 1 in, return value out
            in("x1") a2,                // x1: syscall arg 2
            in("x2") a3,                // x2: syscall arg 3
            in("x3") a4,                // x3: syscall arg 4
            options(nostack),
        );
    }

    ret
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall5(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,                // x8: syscall number
            inlateout("x0") a1 => ret,  // x0: syscall arg 1 in, return value out
            in("x1") a2,                // x1: syscall arg 2
            in("x2") a3,                // x2: syscall arg 3
            in("x3") a4,                // x3: syscall arg 4
            in("x4") a5,                // x4: syscall arg 5
            options(nostack),
        );
    }

    ret
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall6(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux AArch64 syscall contract for `nr`.
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,                // x8: syscall number
            inlateout("x0") a1 => ret,  // x0: syscall arg 1 in, return value out
            in("x1") a2,                // x1: syscall arg 2
            in("x2") a3,                // x2: syscall arg 3
            in("x3") a4,                // x3: syscall arg 4
            in("x4") a5,                // x4: syscall arg 5
            in("x5") a6,                // x5: syscall arg 6
            options(nostack),
        );
    }

    ret
}

/// Invokes `SYS_MMAP` and outputs the return register directly as `*mut u8` so pointer
/// provenance originates from `asm!` without integer-to-pointer casts.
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
        asm!(
            "svc #0",
            in("x8") SYS_MMAP,           // x8: syscall number
            inlateout("x0") addr => ret, // x0: addr hint in, mapped pointer or -errno out
            in("x1") len,                // x1: length in bytes
            in("x2") prot,               // x2: protection flags
            in("x3") flags,              // x3: mapping flags
            in("x4") fd,                 // x4: file descriptor (-1 for anonymous)
            in("x5") offset,             // x5: byte offset
            options(nostack),
        );
    }

    ret
}
