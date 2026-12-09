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

    // Keep the initial `rsp` in callee-saved `rbx` across the relocation call.
    "mov rbx, rdi",

    // A static-pie image has no loader, so apply its relocations before any Rust code
    // runs: until then every stored pointer still holds its link-time value. Non-PIE
    // images have no `_DYNAMIC`, so it resolves to 0 and the call returns at once.
    // Relocating twice would corrupt every pointer, so a flag skips it on re-entry.
    "cmp byte ptr [rip + .Lstart_relocated], 0",
    "jne .Lstart_enter",
    "lea rdi, [rip + __ehdr_start]",
    "lea rsi, [rip + _end]",
    "sub rsi, rdi",
    "lea rdx, [rip + _DYNAMIC]",
    "call __carbyne_relocate",
    "test rax, rax",
    "jnz .Lstart_trap",
    "mov byte ptr [rip + .Lstart_relocated], 1",

    // Enter Rust startup code: `entry_trampoline(initial_sp: *const usize) -> !`.
    ".Lstart_enter:",
    "mov rdi, rbx",
    "call {entry}",

    // Architectural `#UD` trap (`0f 0b` -> `SIGILL`).
    ".Lstart_trap:",
    "ud2",
    ".cfi_endproc",
    ".size _start, . - _start",
    ".weak _DYNAMIC",
    ".section .bss.__carbyne_relocated, \"aw\", @nobits",
    ".Lstart_relocated:",
    ".byte 0",

    // ------------------------------------------------------------------------
    // Self-relocation (`__carbyne_relocate`)
    // ------------------------------------------------------------------------
    // rdi = image base, rsi = image length, rdx = `_DYNAMIC` (or null).
    // Returns 0 on success. Every write is bounds-checked against the image, and
    // anything a static-pie image should never contain is rejected with a nonzero code.
    // Uses no stack and no memory outside the image, and calls nothing.
    ".section .text.__carbyne_relocate, \"ax\", @progbits",
    ".globl __carbyne_relocate",
    ".type __carbyne_relocate, @function",
    ".p2align 4",
    "__carbyne_relocate:",
    ".cfi_startproc",
    "endbr64",
    "xor eax, eax",
    "test rdx, rdx",
    "jz .Lreloc_ret",

    // r8/r9 = RELA offset/size, r10/r11 = RELR offset/size. A missing table keeps
    // offset `!0`, so a size without its table fails the bounds check below.
    "mov r8, -1",
    "xor r9d, r9d",
    "mov r10, -1",
    "xor r11d, r11d",
    ".Lreloc_dyn:",
    "mov rcx, [rdx]",
    "mov rax, [rdx + 8]",
    "add rdx, 16",
    "test rcx, rcx",               // DT_NULL
    "jz .Lreloc_dyn_end",
    "cmp rcx, 7",                  // DT_RELA
    "cmove r8, rax",
    "cmp rcx, 8",                  // DT_RELASZ
    "cmove r9, rax",
    "cmp rcx, 36",                 // DT_RELR
    "cmove r10, rax",
    "cmp rcx, 35",                 // DT_RELRSZ
    "cmove r11, rax",
    "cmp rcx, 9",                  // DT_RELAENT
    "jne .Lreloc_not_relaent",
    "cmp rax, 24",
    "jne .Lreloc_err_ent",
    ".Lreloc_not_relaent:",
    "cmp rcx, 37",                 // DT_RELRENT
    "jne .Lreloc_not_relrent",
    "cmp rax, 8",
    "jne .Lreloc_err_ent",
    ".Lreloc_not_relrent:",
    // Tags that need a dynamic loader: DT_NEEDED, DT_REL, DT_RELSZ, DT_TEXTREL, DT_JMPREL.
    "cmp rcx, 1",
    "je .Lreloc_err_tag",
    "cmp rcx, 17",
    "je .Lreloc_err_tag",
    "cmp rcx, 18",
    "je .Lreloc_err_tag",
    "cmp rcx, 22",
    "je .Lreloc_err_tag",
    "cmp rcx, 23",
    "je .Lreloc_err_tag",
    "jmp .Lreloc_dyn",
    ".Lreloc_dyn_end:",
    "cmp rsi, 8",
    "jb .Lreloc_err_bounds",

    // RELA: `*(base + r_offset) = base + r_addend` for each 24-byte entry.
    "test r9, r9",
    "jz .Lreloc_relr",
    "cmp r9, rsi",
    "ja .Lreloc_err_bounds",
    "mov rax, rsi",
    "sub rax, r9",
    "cmp r8, rax",
    "ja .Lreloc_err_bounds",
    "mov rax, r9",
    "xor edx, edx",
    "mov ecx, 24",
    "div rcx",                     // rax = entry count, rdx = remainder
    "test rdx, rdx",
    "jnz .Lreloc_err_ent",
    "add r8, rdi",                 // r8 = next entry
    "lea r9, [rsi - 8]",           // r9 = highest offset a pointer fits at
    ".Lreloc_rela:",
    "cmp qword ptr [r8 + 8], 8",   // r_info: symbol 0, R_X86_64_RELATIVE
    "jne .Lreloc_err_type",
    "mov rcx, [r8]",
    "cmp rcx, r9",
    "ja .Lreloc_err_target",
    "mov rdx, [r8 + 16]",
    "add rdx, rdi",
    "mov [rdi + rcx], rdx",
    "add r8, 24",
    "dec rax",
    "jnz .Lreloc_rela",

    // RELR: an even entry is an offset to relocate; an odd entry is a bitmap of the
    // 63 words after the last one. Each relocated word gets `base` added in place.
    ".Lreloc_relr:",
    "test r11, r11",
    "jz .Lreloc_ok",
    "test r11, 7",
    "jnz .Lreloc_err_ent",
    "cmp r11, rsi",
    "ja .Lreloc_err_bounds",
    "mov rax, rsi",
    "sub rax, r11",
    "cmp r10, rax",
    "ja .Lreloc_err_bounds",
    "add r10, rdi",                // r10 = next entry
    "add r11, r10",                // r11 = end of entries
    "lea r9, [rsi - 8]",           // r9 = highest offset a pointer fits at
    "xor edx, edx",                // rdx = offset the next bitmap covers
    ".Lreloc_relr_next:",
    "cmp r10, r11",
    "jae .Lreloc_ok",
    "mov rax, [r10]",
    "add r10, 8",
    "test al, 1",
    "jnz .Lreloc_relr_bitmap",
    "cmp rax, r9",
    "ja .Lreloc_err_target",
    "add [rdi + rax], rdi",
    "lea rdx, [rax + 8]",
    "jmp .Lreloc_relr_next",
    ".Lreloc_relr_bitmap:",
    "mov rcx, rdx",
    "shr rax, 1",
    ".Lreloc_relr_bit:",
    "test al, 1",
    "jz .Lreloc_relr_skip",
    "cmp rcx, r9",
    "ja .Lreloc_err_target",
    "add [rdi + rcx], rdi",
    ".Lreloc_relr_skip:",
    "add rcx, 8",
    "shr rax, 1",
    "jnz .Lreloc_relr_bit",
    "add rdx, 504",
    "jmp .Lreloc_relr_next",
    ".Lreloc_ok:",
    "xor eax, eax",
    ".Lreloc_ret:",
    "ret",
    ".Lreloc_err_tag:",
    "mov eax, 1",
    "ret",
    ".Lreloc_err_ent:",
    "mov eax, 2",
    "ret",
    ".Lreloc_err_bounds:",
    "mov eax, 3",
    "ret",
    ".Lreloc_err_type:",
    "mov eax, 4",
    "ret",
    ".Lreloc_err_target:",
    "mov eax, 5",
    "ret",
    ".cfi_endproc",
    ".size __carbyne_relocate, . - __carbyne_relocate",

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
