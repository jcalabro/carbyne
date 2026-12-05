#![allow(unsafe_code)]

#[cfg(not(miri))]
use core::arch::{asm, global_asm};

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
pub(super) const SYS_BIND: usize = 49;
#[cfg(not(miri))]
pub(super) const SYS_LISTEN: usize = 50;
#[cfg(not(miri))]
pub(super) const SYS_GETSOCKNAME: usize = 51;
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
pub(super) const SYS_FUTEX_WAITV: usize = 449;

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

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_read(fd: usize, buf: *mut u8, len: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller guarantees `[buf..buf + len]` is writable for the syscall duration.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_READ => ret,
            in("rdi") fd,
            in("rsi") buf,
            in("rdx") len,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall2(nr: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;

    // SAFETY: Caller upholds the Linux x86_64 syscall contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_PIPE2 => ret,
            in("rdi") fds,
            in("rsi") flags,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_OPENAT2 => ret,
            in("rdi") dfd,
            in("rsi") filename,
            in("rdx") how,
            in("r10") size,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_MKDIRAT => ret,
            in("rdi") dfd,
            in("rsi") pathname,
            in("rdx") mode,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_UNLINKAT => ret,
            in("rdi") dfd,
            in("rsi") pathname,
            in("rdx") flags,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_BIND => ret,
            in("rdi") fd,
            in("rsi") addr,
            in("rdx") addrlen,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_GETSOCKNAME => ret,
            in("rdi") fd,
            in("rsi") addr,
            in("rdx") addrlen,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_SETSOCKOPT => ret,
            in("rdi") fd,
            in("rsi") level,
            in("rdx") optname,
            in("r10") optval,
            in("r8") optlen,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_IO_URING_SETUP => ret,
            in("rdi") entries,
            in("rsi") params,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_IO_URING_ENTER => ret,
            in("rdi") fd,
            in("rsi") to_submit,
            in("rdx") min_complete,
            in("r10") flags,
            in("r8") arg,
            in("r9") argsz,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_SYMLINKAT => ret,
            in("rdi") target,
            in("rsi") newdirfd,
            in("rdx") linkpath,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_IO_URING_REGISTER => ret,
            in("rdi") fd,
            in("rsi") opcode,
            in("rdx") arg,
            in("r10") nr_args,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
    ".p2align 4",
    "__rcore_clone3_spawn:",
    ".cfi_startproc",
    "endbr64",
    "mov eax, 435", // SYS_CLONE3 (`rdi = cl_args`, `rsi = size`)
    "syscall",
    "test rax, rax",
    "jz .Lrcore_clone3_child",
    "ret", // Parent: returns child `tid > 0` or `-errno < 0`
    ".globl __rcore_clone_fallback",
    ".type __rcore_clone_fallback, @function",
    "__rcore_clone_fallback:",
    "endbr64",
    "mov r10, rdx", // `child_tid = tid_ptr` (`rdi = flags`, `rsi = child_sp`, `rdx = parent_tid`)
    "xor r8d, r8d", // `tls = 0`
    "mov eax, 56",  // SYS_CLONE fallback when seccomp / emulator blocks `clone3` with `ENOSYS`
    "syscall",
    "test rax, rax",
    "jz .Lrcore_clone3_child",
    "ret",
    ".Lrcore_clone3_child:",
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
    ".size __rcore_clone3_spawn, . - __rcore_clone3_spawn",
    ".section .note.GNU-stack, \"\", @progbits",
    ".previous",
);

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
pub(super) unsafe fn syscall_rt_sigprocmask(
    how: usize,
    set: *const u8,
    oldset: *mut u8,
    sigsetsize: usize,
) -> isize {
    let ret: isize;

    // SAFETY: Caller passes valid 8-byte `kernel_sigset_t` pointers (or null).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_RT_SIGPROCMASK => ret,
            in("rdi") how,
            in("rsi") set,
            in("rdx") oldset,
            in("r10") sigsetsize,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_FUTEX => ret,
            in("rdi") uaddr,
            in("rsi") futex_op,
            in("rdx") usize::try_from(val).unwrap_or(0),
            in("r10") timeout,
            in("r8") uaddr2,
            in("r9") usize::try_from(val3).unwrap_or(0),
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_FUTEX_WAITV => ret,
            in("rdi") waiters,
            in("rsi") nr_futexes,
            in("rdx") flags,
            in("r10") timeout,
            in("r8") clockid,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_SCHED_SETAFFINITY => ret,
            in("rdi") pid,
            in("rsi") cpusetsize,
            in("rdx") mask,
            out("rcx") _,
            out("r11") _,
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
        asm!(
            "syscall",
            inlateout("rax") SYS_SCHED_GETAFFINITY => ret,
            in("rdi") pid,
            in("rsi") cpusetsize,
            in("rdx") mask,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_CLONE3 => ret,
            in("rdi") cl_args,
            in("rsi") size,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_WAITID => ret,
            in("rdi") which,
            in("rsi") upid,
            in("rdx") infop,
            in("r10") options,
            in("r8") rusage,
            out("rcx") _,
            out("r11") _,
            options(nostack),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_SIGNALFD4 => ret,
            in("rdi") ufd,
            in("rsi") user_mask,
            in("rdx") sizemask,
            in("r10") flags,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_EXECVEAT => ret,
            in("rdi") dfd,
            in("rsi") filename,
            in("rdx") argv,
            in("r10") envp,
            in("r8") flags,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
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
        asm!(
            "syscall",
            inlateout("rax") SYS_PIDFD_SEND_SIGNAL => ret,
            in("rdi") pidfd,
            in("rsi") sig,
            in("rdx") info,
            in("r10") flags,
            out("rcx") _,
            out("r11") _,
            options(nostack, readonly),
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall_clone_process(flags_and_sig: usize, pidfd_out: *mut i32) -> isize {
    let ret: isize;

    // SAFETY: Non-`CLONE_VM` `clone(flags_and_sig, 0, pidfd_out, 0, 0)` forks a COW stack copy.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_CLONE => ret,
            in("rdi") flags_and_sig,
            in("rsi") 0usize,
            in("rdx") pidfd_out,
            in("r10") 0usize,
            in("r8") 0usize,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }

    ret
}
