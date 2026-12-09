#![allow(unsafe_code)]

#[cfg(not(miri))]
use core::arch::{asm, global_asm};
#[cfg(not(miri))]
use core::ptr;

#[cfg(not(miri))]
pub(super) const SYS_READ: usize = 0;

#[cfg(not(miri))]
pub(super) const SYS_WRITE: usize = 1;

#[cfg(not(miri))]
pub(super) const SYS_CLOSE: usize = 3;

#[cfg(not(miri))]
pub(super) const SYS_MMAP: usize = 9;

#[cfg(not(miri))]
pub(super) const SYS_MPROTECT: usize = 10;

#[cfg(not(miri))]
pub(super) const SYS_MUNMAP: usize = 11;

#[cfg(not(miri))]
pub(super) const SYS_RT_SIGPROCMASK: usize = 14;

#[cfg(not(miri))]
pub(super) const SYS_MADVISE: usize = 28;

#[cfg(not(miri))]
pub(super) const SYS_GETPID: usize = 39;

#[cfg(not(miri))]
pub(super) const SYS_SOCKET: usize = 41;

#[cfg(not(miri))]
pub(super) const SYS_CONNECT: usize = 42;

#[cfg(not(miri))]
pub(super) const SYS_BIND: usize = 49;

#[cfg(not(miri))]
pub(super) const SYS_LISTEN: usize = 50;

#[cfg(not(miri))]
pub(super) const SYS_GETSOCKNAME: usize = 51;

#[cfg(not(miri))]
pub(super) const SYS_GETPEERNAME: usize = 52;

#[cfg(not(miri))]
pub(super) const SYS_SETSOCKOPT: usize = 54;

#[cfg(not(miri))]
pub(super) const SYS_CLONE: usize = 56;

#[cfg(not(miri))]
pub(super) const SYS_EXIT: usize = 60;

#[cfg(not(miri))]
pub(super) const SYS_KILL: usize = 62;

#[cfg(not(miri))]
pub(super) const SYS_FCNTL: usize = 72;

#[cfg(not(miri))]
pub(super) const SYS_FTRUNCATE: usize = 77;

#[cfg(not(miri))]
pub(super) const SYS_FCHDIR: usize = 81;

#[cfg(not(miri))]
pub(super) const SYS_GETRUSAGE: usize = 98;

#[cfg(not(miri))]
pub(super) const SYS_GETPPID: usize = 110;

#[cfg(not(miri))]
pub(super) const SYS_MLOCK: usize = 149;

#[cfg(not(miri))]
pub(super) const SYS_PRCTL: usize = 157;

#[cfg(not(miri))]
pub(super) const SYS_GETTID: usize = 186;

#[cfg(not(miri))]
pub(super) const SYS_FUTEX: usize = 202;

#[cfg(not(miri))]
pub(super) const SYS_SCHED_SETAFFINITY: usize = 203;

#[cfg(not(miri))]
pub(super) const SYS_SCHED_GETAFFINITY: usize = 204;

#[cfg(not(miri))]
pub(super) const SYS_CLOCK_GETTIME: usize = 228;

#[cfg(not(miri))]
pub(super) const SYS_EXIT_GROUP: usize = 231;

#[cfg(not(miri))]
pub(super) const SYS_TGKILL: usize = 234;

#[cfg(not(miri))]
pub(super) const SYS_WAITID: usize = 247;

#[cfg(not(miri))]
pub(super) const SYS_MKDIRAT: usize = 258;

#[cfg(not(miri))]
pub(super) const SYS_UNLINKAT: usize = 263;

#[cfg(not(miri))]
pub(super) const SYS_SYMLINKAT: usize = 266;

#[cfg(not(miri))]
pub(super) const SYS_SIGNALFD4: usize = 289;

#[cfg(not(miri))]
pub(super) const SYS_EVENTFD2: usize = 290;

#[cfg(not(miri))]
pub(super) const SYS_DUP3: usize = 292;

#[cfg(not(miri))]
pub(super) const SYS_PIPE2: usize = 293;

#[cfg(not(miri))]
pub(super) const SYS_GETRANDOM: usize = 318;

#[cfg(not(miri))]
pub(super) const SYS_EXECVEAT: usize = 322;

#[cfg(not(miri))]
pub(super) const SYS_MLOCK2: usize = 325;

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
pub(super) const SYS_SCHED_YIELD: usize = 24;

#[cfg(not(miri))]
pub(super) const SYS_RENAMEAT2: usize = 316;

#[cfg(not(miri))]
pub(super) const SYS_STATX: usize = 332;

#[cfg(not(miri))]
pub(super) const SYS_FUTEX_WAITV: usize = 449;

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
unsafe extern "C" {
    pub fn _start() -> !;
}

// ============================================================================
// Linux x86_64 ELF ABI Note & Process Entrypoint (`_start`)
// ============================================================================
//
// Both `.note.ABI-tag` and `_start` live in the same assembly unit so that
// whenever the linker extracts `_start` from `libcarbyne.rlib`, the ELF Linux
// ABI note is guaranteed to be linked into the executable as well.
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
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
// Linux x86_64 Raw System Call Primitives (`syscall` ABI)
// ============================================================================
//
// All pointer arguments pass through `Arg(*const u8)` directly into `asm!`
// rather than stripping provenance via `.addr()`, preserving Rust Strict
// Provenance and preventing LLVM from dead-store-eliminating or constant-
// folding user buffers across syscalls under LTO.

#[cfg(not(miri))]
#[derive(Clone, Copy)]
pub(super) struct Arg(*const u8);

#[cfg(not(miri))]
impl Arg {
    #[inline]
    pub(super) const fn int(v: usize) -> Self {
        Self(ptr::without_provenance(v))
    }

    #[inline]
    pub(super) const fn ptr<T>(p: *const T) -> Self {
        Self(p.cast::<u8>())
    }

    #[inline]
    pub(super) const fn mut_ptr<T>(p: *mut T) -> Self {
        Self(p.cast::<u8>())
    }
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall0(nr: usize) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 0-argument syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall1(nr: usize, a1: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 1-argument syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall2(nr: usize, a1: Arg, a2: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 2-argument syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            in("rsi") a2.0,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall3(nr: usize, a1: Arg, a2: Arg, a3: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 3-argument syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            in("rsi") a2.0,
            in("rdx") a3.0,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall3_ro(nr: usize, a1: Arg, a2: Arg, a3: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 3-argument read-only syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            in("rsi") a2.0,
            in("rdx") a3.0,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall4(nr: usize, a1: Arg, a2: Arg, a3: Arg, a4: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 4-argument syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            in("rsi") a2.0,
            in("rdx") a3.0,
            in("r10") a4.0,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall4_ro(nr: usize, a1: Arg, a2: Arg, a3: Arg, a4: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 4-argument read-only syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            in("rsi") a2.0,
            in("rdx") a3.0,
            in("r10") a4.0,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall5(nr: usize, a1: Arg, a2: Arg, a3: Arg, a4: Arg, a5: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 5-argument syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            in("rsi") a2.0,
            in("rdx") a3.0,
            in("r10") a4.0,
            in("r8") a5.0,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall5_ro(nr: usize, a1: Arg, a2: Arg, a3: Arg, a4: Arg, a5: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 5-argument read-only syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            in("rsi") a2.0,
            in("rdx") a3.0,
            in("r10") a4.0,
            in("r8") a5.0,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn syscall6(
    nr: usize,
    a1: Arg,
    a2: Arg,
    a3: Arg,
    a4: Arg,
    a5: Arg,
    a6: Arg,
) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux x86_64 6-argument syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1.0,
            in("rsi") a2.0,
            in("rdx") a3.0,
            in("r10") a4.0,
            in("r8") a5.0,
            in("r9") a6.0,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
            in("rax") SYS_MMAP,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") prot,
            in("r10") flags,
            in("r8") fd,
            in("r9") offset,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

// ============================================================================
// Freestanding `clone3` Thread Trampoline
// ============================================================================

#[cfg(not(miri))]
unsafe extern "C" {
    pub(super) fn __carbyne_clone3_spawn(cl_args: *const u8, size: usize) -> isize;

    pub(super) fn __carbyne_clone_fallback(
        flags: usize,
        child_sp: *mut u8,
        tid_ptr: *mut u32,
    ) -> isize;
}

#[cfg(not(miri))]
global_asm!(
    ".section .text.__carbyne_clone3_spawn, \"ax\", @progbits",
    ".globl __carbyne_clone3_spawn",
    ".type __carbyne_clone3_spawn, @function",
    ".p2align 4",
    "__carbyne_clone3_spawn:",
    ".cfi_startproc",
    "endbr64",
    "mov eax, 435", // SYS_CLONE3 (`rdi = cl_args`, `rsi = size`)
    "syscall",
    "test rax, rax",
    "jz .Lcarbyne_clone3_child",
    "ret", // Parent: returns child `tid > 0` or `-errno < 0`
    ".globl __carbyne_clone_fallback",
    ".type __carbyne_clone_fallback, @function",
    "__carbyne_clone_fallback:",
    "endbr64",
    "mov r10, rdx", // `child_tid = tid_ptr` (`rdi = flags`, `rsi = child_sp`, `rdx = parent_tid`)
    "xor r8d, r8d", // `tls = 0`
    "mov eax, 56",  // SYS_CLONE fallback when seccomp / emulator blocks `clone3` with `ENOSYS`
    "syscall",
    "test rax, rax",
    "jz .Lcarbyne_clone3_child",
    "ret",
    ".Lcarbyne_clone3_child:",
    ".cfi_undefined rip",
    ".cfi_undefined rbp",
    "xor ebp, ebp", // System V AMD64 outermost frame marker
    "cld",          // System V AMD64 `RFLAGS.DF = 0`
    "pop rsi",      // `entry_fn`: `extern "C" fn(*mut u8) -> i32`
    "pop rdi",      // `arg`: `*mut u8` (`rsp` is now 16-byte aligned!)
    "call rsi",     // `(rsp + 8) % 16 == 0` on entry to `entry_fn`
    "mov edi, eax", // Per-thread exit status
    "mov eax, 60",  // SYS_EXIT (terminates only this thread, triggering `CLONE_CHILD_CLEARTID`)
    "syscall",
    "ud2", // Architectural `#UD` trap if seccomp blocked `SYS_EXIT`
    ".cfi_endproc",
    ".size __carbyne_clone3_spawn, . - __carbyne_clone3_spawn",
    ".section .note.GNU-stack, \"\", @progbits",
    ".previous",
);
