#![allow(unsafe_code)]

use core::arch::asm;
#[cfg(all(not(test), not(miri)))]
use core::arch::global_asm;

pub(super) const SYS_WRITE: usize = 1;
#[cfg(not(miri))]
pub(super) const SYS_MMAP: usize = 9;
#[cfg(not(miri))]
pub(super) const SYS_MPROTECT: usize = 10;
#[cfg(not(miri))]
pub(super) const SYS_MUNMAP: usize = 11;
#[cfg(not(miri))]
pub(super) const SYS_MADVISE: usize = 28;
pub(super) const SYS_EXIT: usize = 60;
#[cfg(not(miri))]
pub(super) const SYS_GETRUSAGE: usize = 98;
#[cfg(not(miri))]
pub(super) const SYS_MLOCK: usize = 149;
#[cfg(not(miri))]
pub(super) const SYS_CLOCK_GETTIME: usize = 228;
pub(super) const SYS_EXIT_GROUP: usize = 231;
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
    // (minimum 2.6.32, baseline x86_64). Without a `PT_INTERP` header, tools
    // and loaders (`file(1)`, `gdb` OSABI detection, QEMU, and BSD Linux
    // compatibility layers) inspect this 32-byte note to distinguish a raw
    // Linux static binary from generic System V UNIX ELF binaries.
    ".section .note.ABI-tag, \"a\", @note",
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
    // Kernel handoff state from Linux `fs/binfmt_elf.c` + `start_thread`:
    //   - `rsp` points to the initial process stack frame:
    //       [rsp + 0]              = argc (usize)
    //       [rsp + 8]              = argv[0..argc], NULL
    //       [rsp + 8*(argc + 2)]   = envp[0..envc], NULL
    //       [rsp + ...]            = auxv[0..auxc], (AT_NULL, 0)
    //   - General-purpose registers are unspecified across loaders (`rdx` may
    //     be non-zero on non-standard ELF loaders; static binaries have no
    //     dynamic linker and must NOT invoke `rdx` at exit).
    //   - `rsp` is normally 16-byte aligned by modern Linux kernels, and we
    //     explicitly mask it to 16 bytes before `call` to defend against older
    //     emulators or custom user-space ELF loaders.
    ".section .text._start, \"ax\", @progbits",
    ".globl _start",
    ".type _start, @function",
    ".p2align 4",
    "_start:",
    ".cfi_startproc",

    // Tell DWARF unwinders (`gdb`, `lldb`, `perf --call-graph dwarf`) that
    // `_start` has no caller: `[rsp]` contains `argc`, not a return address.
    ".cfi_undefined rip",
    ".cfi_undefined rbp",

    // Intel CET Indirect Branch Tracking (IBT) landing pad (`f3 0f 1e fa`).
    // Required when CET IBT is active on modern Intel (Tiger Lake / Sapphire
    // Rapids+) and AMD CPUs; decodes as an architectural multi-byte hint-NOP
    // on all older x86_64 processors back to 2003 AMD Opteron / Intel Nocona.
    "endbr64",

    // System V AMD64 psABI §3.4.1: set `rbp = 0` to mark the outermost stack
    // frame so frame-pointer stack walkers terminate cleanly. Using 32-bit
    // `xor ebp, ebp` zero-extends into 64-bit `rbp` in 2 bytes with zero
    // false register dependencies.
    "xor ebp, ebp",

    // System V AMD64 psABI §3.2.1: ensure `RFLAGS.DF = 0` (forward string
    // direction) before entering Rust code, where LLVM freely emits `rep movsb`
    // and `rep stosb` assuming `DF = 0`.
    "cld",

    // Capture the unmodified initial `rsp` (pointing to `argc`) into `rdi`,
    // the 1st integer/pointer parameter register in the System V C ABI,
    // BEFORE aligning `rsp` mutates the stack pointer.
    "mov rdi, rsp",

    // System V AMD64 psABI §3.2.2: align `rsp` down to a 16-byte boundary
    // (`rsp & ~0xf`) immediately prior to `call`. The `call` instruction then
    // pushes an 8-byte return address, establishing `(rsp + 8) % 16 == 0` upon
    // entry to `entry_trampoline` (required for aligned XMM/AVX stack spills).
    "and rsp, -16",

    // Enter Rust startup code: `entry_trampoline(initial_sp: *const usize) -> !`.
    "call {entry}",

    // `entry_trampoline` never returns; emit an architectural `#UD` trap
    // (`0f 0b` -> `SIGILL`) so control can never fall through into adjacent
    // functions in `.text`.
    "ud2",
    ".cfi_endproc",
    ".size _start, . - _start",

    // Explicitly mark stack non-executable (`PT_GNU_STACK` = `RW`, never `RWE`)
    // for hardened `W^X` kernels.
    ".section .note.GNU-stack, \"\", @progbits",
    entry = sym super::entry_trampoline,
);

/// Raises an immediate architectural undefined-instruction trap (`#UD` -> `SIGILL`).
#[inline]
pub(super) fn trap() -> ! {
    // SAFETY: `ud2` unconditionally faults in hardware and never advances `rip`.
    unsafe {
        asm!(
            // `0f 0b`: architectural undefined instruction on all x86_64 CPUs.
            "ud2",
            options(noreturn, nostack),
        );
    }
}

// ============================================================================
// Linux x86_64 Raw System Call Wrappers (`syscall` ABI)
// ============================================================================
//
// Linux x86_64 kernel syscall convention (`arch/x86/entry/entry_64.S`):
//   - Syscall number: `rax`
//   - Arguments 1..6: `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`
//     (Note: arg 4 uses `r10`, NOT the System V C ABI's `rcx`, because the
//     `syscall` instruction itself overwrites `rcx`!)
//   - Return value:   `rax` (`-4095..=-1` indicates `-errno`)
//   - Clobbered by `syscall` hardware instruction:
//       * `rcx` <- saved user `rip`
//       * `r11` <- saved user `rflags`
//       * `rflags` <- treated as clobbered by Rust `asm!` (we intentionally
//         omit `preserves_flags` so ptrace/emulator flag quirks cannot cause
//         miscompilation)
//   - All other GPRs (`rbx`, `rbp`, `rsp`, `r12`..`r15`, and input regs) and
//     the 128-byte user red zone (`[rsp - 128 .. rsp]`) are preserved by the
//     kernel (which switches to the kernel stack on `syscall` and subtracts
//     128 bytes in `get_sigframe` before delivering any signal), making
//     `options(nostack)` sound.

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall0(nr: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret, // rax: syscall number in, return value out
            out("rcx") _,               // rcx: clobbered with next rip by `syscall`
            out("r11") _,               // r11: clobbered with rflags by `syscall`
            options(nostack),
        );
    }

    ret
}

#[inline]
pub(super) unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret, // rax: syscall number in, return value out
            in("rdi") a1,               // rdi: syscall arg 1
            out("rcx") _,               // rcx: clobbered with next rip by `syscall`
            out("r11") _,               // r11: clobbered with rflags by `syscall`
            options(nostack),
        );
    }

    ret
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall2(nr: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret, // rax: syscall number in, return value out
            in("rdi") a1,               // rdi: syscall arg 1
            in("rsi") a2,               // rsi: syscall arg 2
            out("rcx") _,               // rcx: clobbered with next rip by `syscall`
            out("r11") _,               // r11: clobbered with rflags by `syscall`
            options(nostack),
        );
    }

    ret
}

#[inline]
pub(super) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret, // rax: syscall number in, return value out
            in("rdi") a1,               // rdi: syscall arg 1
            in("rsi") a2,               // rsi: syscall arg 2
            in("rdx") a3,               // rdx: syscall arg 3
            out("rcx") _,               // rcx: clobbered with next rip by `syscall`
            out("r11") _,               // r11: clobbered with rflags by `syscall`
            options(nostack),
        );
    }

    ret
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret, // rax: syscall number in, return value out
            in("rdi") a1,               // rdi: syscall arg 1
            in("rsi") a2,               // rsi: syscall arg 2
            in("rdx") a3,               // rdx: syscall arg 3
            in("r10") a4,               // r10: syscall arg 4 (replaces C ABI `rcx`)
            out("rcx") _,               // rcx: clobbered with next rip by `syscall`
            out("r11") _,               // r11: clobbered with rflags by `syscall`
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

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret, // rax: syscall number in, return value out
            in("rdi") a1,               // rdi: syscall arg 1
            in("rsi") a2,               // rsi: syscall arg 2
            in("rdx") a3,               // rdx: syscall arg 3
            in("r10") a4,               // r10: syscall arg 4 (replaces C ABI `rcx`)
            in("r8") a5,                // r8:  syscall arg 5
            out("rcx") _,               // rcx: clobbered with next rip by `syscall`
            out("r11") _,               // r11: clobbered with rflags by `syscall`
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

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret, // rax: syscall number in, return value out
            in("rdi") a1,               // rdi: syscall arg 1
            in("rsi") a2,               // rsi: syscall arg 2
            in("rdx") a3,               // rdx: syscall arg 3
            in("r10") a4,               // r10: syscall arg 4 (replaces C ABI `rcx`)
            in("r8") a5,                // r8:  syscall arg 5
            in("r9") a6,                // r9:  syscall arg 6
            out("rcx") _,               // rcx: clobbered with next rip by `syscall`
            out("r11") _,               // r11: clobbered with rflags by `syscall`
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

    // SAFETY: Caller upholds the Linux x86_64 `mmap(2)` syscall contract.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_MMAP => ret, // rax: SYS_MMAP in, mapped pointer or -errno out
            in("rdi") addr,                   // rdi: addr hint
            in("rsi") len,                    // rsi: length in bytes
            in("rdx") prot,                   // rdx: protection flags
            in("r10") flags,                  // r10: mapping flags
            in("r8") fd,                      // r8:  file descriptor (-1 for anonymous)
            in("r9") offset,                  // r9:  byte offset
            out("rcx") _,                     // rcx: clobbered with next rip by `syscall`
            out("r11") _,                     // r11: clobbered with rflags by `syscall`
            options(nostack),
        );
    }

    ret
}
