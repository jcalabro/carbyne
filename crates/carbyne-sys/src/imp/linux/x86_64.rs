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
    // Marks this static binary as targeting the Linux kernel ABI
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

    // Keep the unmodified initial `rsp` (pointing to `argc`) in callee-saved `rbx`
    // before aligning `rsp`.
    "mov rbx, rsp",

    // System V AMD64 psABI §3.2.2: align `rsp` down to 16 bytes prior to `call`
    // so `(rsp + 8) % 16 == 0` on entry to the callee.
    "and rsp, -16",

    // A static-pie image has no loader, so apply its relocations before any Rust code
    // runs: until then every stored pointer still holds its link-time value. Relocating
    // twice would corrupt those pointers, so a re-entered `_start` skips this.
    "cmp byte ptr [rip + {image_ready}], 0",
    "jne .Lstart_enter",
    "lea rdi, [rip + __ehdr_start]",
    "lea rsi, [rip + _end]",
    "sub rsi, rdi",
    "call __carbyne_relocate",
    "test eax, eax",
    "jnz .Lstart_trap",

    // Enter Rust startup code: `entry_trampoline(initial_sp: *const usize) -> !`.
    ".Lstart_enter:",
    "mov rdi, rbx",
    "call {entry}",

    // Architectural `#UD` trap (`0f 0b` -> `SIGILL`).
    ".Lstart_trap:",
    "ud2",
    ".cfi_endproc",
    ".size _start, . - _start",

    // ------------------------------------------------------------------------
    // Self-relocation (`__carbyne_relocate`)
    // ------------------------------------------------------------------------
    // `extern "C" fn(image: *mut u8, len: usize) -> usize`: applies the dynamic
    // relocations of the ELF image mapped at `[image, image + len)` and returns 0, or
    // returns a nonzero code for anything it cannot apply. An image without `PT_DYNAMIC`
    // (non-PIE) has nothing to relocate. Reads only its own instructions and the image,
    // and writes only the image.
    ".section .text.__carbyne_relocate, \"ax\", @progbits",
    ".globl __carbyne_relocate",
    ".type __carbyne_relocate, @function",
    ".p2align 4",
    "__carbyne_relocate:",
    ".cfi_startproc",
    "endbr64",
    "push rbx",
    ".cfi_adjust_cfa_offset 8",
    ".cfi_rel_offset rbx, 0",

    // Program headers: r8 = the `PT_LOAD` that maps the ELF header, r9 = `PT_DYNAMIC`.
    "cmp rsi, 64",
    "jb .Lreloc_err_bounds",
    "mov rax, [rdi + 32]",         // e_phoff
    "movzx ecx, word ptr [rdi + 56]", // e_phnum
    "imul ecx, ecx, 56",           // rcx = size of the headers
    "cmp rax, rsi",
    "ja .Lreloc_err_bounds",
    "mov rdx, rsi",
    "sub rdx, rax",
    "cmp rcx, rdx",
    "ja .Lreloc_err_bounds",
    "add rax, rdi",                // rax = next header
    "add rcx, rax",                // rcx = end of headers
    "xor r8d, r8d",
    "xor r9d, r9d",
    ".Lreloc_phdr:",
    "cmp rax, rcx",
    "jae .Lreloc_phdr_end",
    "mov edx, [rax]",              // p_type
    "cmp edx, 3",                  // PT_INTERP: a dynamic loader already relocated the image
    "je .Lreloc_err_unsupported",
    "cmp edx, 2",                  // PT_DYNAMIC
    "cmove r9, rax",
    "cmp edx, 1",                  // PT_LOAD
    "jne .Lreloc_phdr_next",
    "cmp qword ptr [rax + 8], 0",  // p_offset
    "cmove r8, rax",
    ".Lreloc_phdr_next:",
    "add rax, 56",
    "jmp .Lreloc_phdr",
    ".Lreloc_phdr_end:",
    "test r9, r9",
    "jz .Lreloc_ok",
    "test r8, r8",
    "jz .Lreloc_err_bounds",

    // The image is linked at that `PT_LOAD`'s `p_vaddr` (0 unless the linker was given
    // an image base) and loaded at `image`. From here on:
    //   rdi = load bias: link-time address + rdi = run-time address
    //   rsi = link-time address + rsi = offset into the image
    //   rbx = highest image offset the item being read or written fits at
    "lea rbx, [rsi - 16]",
    "mov rdx, [r9 + 16]",          // rdx = next dynamic entry (`PT_DYNAMIC` p_vaddr)
    "mov rsi, [r8 + 16]",
    "neg rsi",
    "add rdi, rsi",

    // Dynamic table: r8/r9 = RELA address/size, r10/r11 = RELR address/size. A size
    // without its table keeps address `!0`, which fails the bounds check below.
    "mov r8, -1",
    "xor r9d, r9d",
    "mov r10, -1",
    "xor r11d, r11d",
    ".Lreloc_dyn:",
    "lea rax, [rdx + rsi]",
    "cmp rax, rbx",
    "ja .Lreloc_err_bounds",
    "mov rcx, [rdi + rdx]",        // d_tag
    "mov rax, [rdi + rdx + 8]",    // d_val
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
    // Relocation tables this routine does not apply: DT_REL, DT_JMPREL.
    "cmp rcx, 17",
    "je .Lreloc_err_unsupported",
    "cmp rcx, 23",
    "je .Lreloc_err_unsupported",
    "jmp .Lreloc_dyn",
    ".Lreloc_dyn_end:",
    "add rbx, 8",                  // rbx = highest image offset a pointer fits at

    // RELA: `*(bias + r_offset) = bias + r_addend` for each 24-byte entry.
    "test r9, r9",
    "jz .Lreloc_relr",
    "mov rax, r9",
    "xor edx, edx",
    "mov ecx, 24",
    "div rcx",                     // rax = entry count, rdx = remainder
    "test rdx, rdx",
    "jnz .Lreloc_err_ent",
    "lea rcx, [rbx + 8]",          // rcx = image length
    "cmp r9, rcx",
    "ja .Lreloc_err_bounds",
    "sub rcx, r9",
    "lea rdx, [r8 + rsi]",
    "cmp rdx, rcx",
    "ja .Lreloc_err_bounds",
    "add r8, rdi",                 // r8 = next entry
    ".Lreloc_rela:",
    "cmp qword ptr [r8 + 8], 8",   // r_info: symbol 0, R_X86_64_RELATIVE
    "jne .Lreloc_err_type",
    "mov rcx, [r8]",               // r_offset
    "lea rdx, [rcx + rsi]",
    "cmp rdx, rbx",
    "ja .Lreloc_err_target",
    "mov rdx, [r8 + 16]",          // r_addend
    "add rdx, rdi",
    "mov [rdi + rcx], rdx",
    "add r8, 24",
    "dec rax",
    "jnz .Lreloc_rela",

    // RELR: an even entry is the address of a word to relocate; an odd entry is a
    // bitmap of the 63 words after the last one. Each such word gets the bias added.
    ".Lreloc_relr:",
    "test r11, r11",
    "jz .Lreloc_ok",
    "test r11, 7",
    "jnz .Lreloc_err_ent",
    "lea rax, [rbx + 8]",          // rax = image length
    "cmp r11, rax",
    "ja .Lreloc_err_bounds",
    "sub rax, r11",
    "lea rcx, [r10 + rsi]",
    "cmp rcx, rax",
    "ja .Lreloc_err_bounds",
    "add r10, rdi",                // r10 = next entry
    "add r11, r10",                // r11 = end of entries
    // rdx = address the next bitmap starts at: past the image until an address entry sets it.
    "lea rdx, [rbx + 1]",
    "sub rdx, rsi",
    ".Lreloc_relr_next:",
    "cmp r10, r11",
    "jae .Lreloc_ok",
    "mov rax, [r10]",
    "add r10, 8",
    "test al, 1",
    "jnz .Lreloc_relr_bitmap",
    "lea rcx, [rax + rsi]",
    "cmp rcx, rbx",
    "ja .Lreloc_err_target",
    "add [rdi + rax], rdi",
    "lea rdx, [rax + 8]",
    "jmp .Lreloc_relr_next",
    ".Lreloc_relr_bitmap:",
    "mov rcx, rdx",                // rcx = address of the word for the lowest bit
    "shr rax, 1",
    ".Lreloc_relr_bit:",
    "test al, 1",
    "jz .Lreloc_relr_skip",
    "lea r8, [rcx + rsi]",
    "cmp r8, rbx",
    "ja .Lreloc_err_target",
    "add [rdi + rcx], rdi",
    ".Lreloc_relr_skip:",
    "add rcx, 8",
    "shr rax, 1",
    "jnz .Lreloc_relr_bit",
    "add rdx, 504",
    "jmp .Lreloc_relr_next",

    // Needs a dynamic loader, or has a relocation table this routine does not apply.
    ".Lreloc_err_unsupported:",
    "mov eax, 1",
    "jmp .Lreloc_ret",
    // A relocation table's size or entry size is not what this routine expects.
    ".Lreloc_err_ent:",
    "mov eax, 2",
    "jmp .Lreloc_ret",
    // Headers, the dynamic table, or a relocation table lie outside the image.
    ".Lreloc_err_bounds:",
    "mov eax, 3",
    "jmp .Lreloc_ret",
    // A RELA entry is not `R_X86_64_RELATIVE`.
    ".Lreloc_err_type:",
    "mov eax, 4",
    "jmp .Lreloc_ret",
    // A relocation targets memory outside the image.
    ".Lreloc_err_target:",
    "mov eax, 5",
    "jmp .Lreloc_ret",
    ".Lreloc_ok:",
    "xor eax, eax",
    ".Lreloc_ret:",
    "pop rbx",
    ".cfi_adjust_cfa_offset -8",
    ".cfi_restore rbx",
    "ret",
    ".cfi_endproc",
    ".size __carbyne_relocate, . - __carbyne_relocate",

    // Mark stack non-executable (`PT_GNU_STACK` = `RW`, never `RWE`) and
    // restore previous assembler section.
    ".section .note.GNU-stack, \"\", @progbits",
    ".previous",
    entry = sym super::entry_trampoline,
    image_ready = sym super::IMAGE_READY,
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
