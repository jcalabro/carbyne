#![allow(unsafe_code)]

#[cfg(not(miri))]
use core::arch::asm;
#[cfg(all(not(test), not(miri)))]
use core::arch::global_asm;

#[cfg(not(miri))]
pub(super) const SYS_WRITE: usize = 1;
#[cfg(not(miri))]
pub(super) const SYS_MMAP: usize = 9;
#[cfg(not(miri))]
pub(super) const SYS_MPROTECT: usize = 10;
#[cfg(not(miri))]
pub(super) const SYS_MUNMAP: usize = 11;
#[cfg(not(miri))]
pub(super) const SYS_MADVISE: usize = 28;
#[cfg(not(miri))]
pub(super) const SYS_EXIT: usize = 60;
#[cfg(not(miri))]
pub(super) const SYS_GETRUSAGE: usize = 98;
#[cfg(not(miri))]
pub(super) const SYS_MLOCK: usize = 149;
#[cfg(not(miri))]
pub(super) const SYS_CLOCK_GETTIME: usize = 228;
#[cfg(not(miri))]
pub(super) const SYS_EXIT_GROUP: usize = 231;
#[cfg(not(miri))]
pub(super) const SYS_GETRANDOM: usize = 318;
#[cfg(not(miri))]
pub(super) const SYS_MLOCK2: usize = 325;

#[cfg(all(not(test), not(miri)))]
unsafe extern "C" {
    pub fn _start() -> !;
}

// ============================================================================
// Linux x86_64 ELF ABI Note & Process Entrypoint (`_start`)
// ============================================================================
//
// Both `.note.ABI-tag` and `_start` live in the same assembly unit so that
// whenever the linker extracts `_start` from `librcore.rlib`, the ELF Linux
// ABI note is guaranteed to be linked into the executable as well.
#[cfg(all(not(test), not(miri)))]
global_asm!(
    // ------------------------------------------------------------------------
    // ELF `.note.ABI-tag` (`PT_NOTE`, `NT_GNU_ABI_TAG`)
    // ------------------------------------------------------------------------
    // Marks this static `ET_EXEC` binary as targeting the Linux kernel ABI
    // (minimum 2.6.32, baseline x86_64) with `SHF_GNU_RETAIN` (`"aR"`) so
    // `--gc-sections` never discards it.
    ".section .note.ABI-tag, \"aR\", @note",
    ".p2align 2",
    ".long 4",                  // namesz: sizeof("GNU\0") = 4 bytes
    ".long 16",                 // descsz: 4 * sizeof(u32) = 16 bytes
    ".long 1",                  // type:   NT_GNU_ABI_TAG (1)
    ".asciz \"GNU\"",           // owner:  "GNU\0"
    ".long 0",                  // os:     ELF_NOTE_OS_LINUX (0)
    ".long 2, 6, 32",           // abi:    Linux 2.6.32+

    // ------------------------------------------------------------------------
    // Process Entrypoint (`_start`)
    // ------------------------------------------------------------------------
    ".section .text._start, \"ax\", @progbits",
    ".globl _start",
    ".type _start, @function",
    ".p2align 4",
    "_start:",
    ".cfi_startproc",

    // Tell DWARF unwinders (`gdb`, `lldb`, `microscope`, `perf`) that `_start`
    // has no caller: `[rsp]` contains `argc`, not a return address.
    ".cfi_undefined rip",
    ".cfi_undefined rbp",

    // Intel CET Indirect Branch Tracking (IBT) landing pad (`f3 0f 1e fa`);
    // decodes as an architectural hint-NOP on all pre-CET x86_64 processors.
    "endbr64",

    // System V AMD64 psABI §3.4.1: zero `rbp` to mark the outermost frame.
    "xor ebp, ebp",

    // System V AMD64 psABI §3.2.1: clear `RFLAGS.DF` (`DF = 0`) before Rust.
    "cld",

    // Capture unmodified initial `rsp` (pointing to `argc`) into `rdi` (1st C
    // ABI parameter) before aligning `rsp`.
    "mov rdi, rsp",

    // System V AMD64 psABI §3.2.2: align `rsp` down to 16 bytes prior to `call`
    // so `(rsp + 8) % 16 == 0` on entry to `entry_trampoline`.
    "and rsp, -16",

    // Enter Rust startup code: `entry_trampoline(initial_sp: *const usize) -> !`.
    "call {entry}",

    // Architectural `#UD` trap (`0f 0b` -> `SIGILL`).
    "ud2",
    ".cfi_endproc",
    ".size _start, . - _start",

    // Mark stack non-executable (`PT_GNU_STACK` = `RW`, never `RWE`) and
    // restore previous assembler section.
    ".section .note.GNU-stack, \"\", @progbits",
    ".previous",
    entry = sym super::entry_trampoline,
);

/// Raises an immediate architectural undefined-instruction trap (`#UD` -> `SIGILL`).
#[cfg(not(miri))]
#[inline]
pub(super) fn trap() -> ! {
    // SAFETY: `ud2` unconditionally faults in hardware and never advances `rip`.
    unsafe {
        asm!("ud2", options(noreturn, nostack));
    }
}

// ============================================================================
// Linux x86_64 Raw System Call Wrappers (`syscall` ABI)
// ============================================================================
//
// Pointer-accepting syscalls pass raw `*const u8` / `*mut u8` operands directly
// into `asm!` rather than stripping provenance via `.addr()`, preserving Rust
// Strict Provenance and preventing LLVM from dead-store-eliminating or
// constant-folding user buffers across syscalls under LTO.

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_write(fd: usize, buf: *const u8, len: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[buf..buf + len]` is readable for the syscall duration.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_WRITE => ret,
            in("rdi") fd,
            in("rsi") buf,
            in("rdx") len,
            out("rcx") _,
            out("r11") _,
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

    // SAFETY: Caller upholds the Linux x86_64 `mmap(2)` syscall contract.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_MMAP => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") prot,
            in("r10") flags,
            in("r8") fd,
            in("r9") offset,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_mprotect(addr: *mut u8, len: usize, prot: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[addr..addr + len]` is a valid page-aligned owned span.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_MPROTECT => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") prot,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_MUNMAP => ret,
            in("rdi") addr,
            in("rsi") len,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_MADVISE => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") advice,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_MLOCK2 => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") flags,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_MLOCK => ret,
            in("rdi") addr,
            in("rsi") len,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_CLOCK_GETTIME => ret,
            in("rdi") clock_id,
            in("rsi") tp,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_GETRUSAGE => ret,
            in("rdi") who,
            in("rsi") usage,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_GETRANDOM => ret,
            in("rdi") buf,
            in("rsi") len,
            in("rdx") flags,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}
