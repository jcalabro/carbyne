#![allow(unsafe_code)]

#[cfg(not(miri))]
use core::arch::{asm, global_asm};
#[cfg(not(miri))]
use core::ptr;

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
pub(super) const SYS_CONNECT: usize = 203;

#[cfg(not(miri))]
pub(super) const SYS_GETSOCKNAME: usize = 204;

#[cfg(not(miri))]
pub(super) const SYS_GETPEERNAME: usize = 205;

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
pub(super) const SYS_SCHED_YIELD: usize = 124;

#[cfg(not(miri))]
pub(super) const SYS_RENAMEAT2: usize = 276;

#[cfg(not(miri))]
pub(super) const SYS_STATX: usize = 291;

#[cfg(not(miri))]
pub(super) const SYS_FUTEX_WAITV: usize = 449;

#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
unsafe extern "C" {
    pub fn _start() -> !;
}

// ============================================================================
// Linux AArch64 ELF ABI Note & Process Entrypoint (`_start`)
// ============================================================================
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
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

    // Keep the unmodified initial `sp` in callee-saved `x19` before aligning `sp`.
    "mov x19, sp",

    // Align `sp` down to a 16-byte boundary (`x19 & ~0xf`).
    "and sp, x19, #-16",

    // A static-pie image has no loader, so apply its relocations before any Rust code
    // runs: until then every stored pointer still holds its link-time value. Relocating
    // twice would corrupt those pointers, so a re-entered `_start` skips this.
    "adrp x9, {image_ready}",
    "ldrb w9, [x9, :lo12:{image_ready}]",
    "cbnz w9, .Lstart_enter",
    "adrp x0, __ehdr_start",
    "add x0, x0, :lo12:__ehdr_start",
    "adrp x1, _end",
    "add x1, x1, :lo12:_end",
    "sub x1, x1, x0",
    "bl __carbyne_relocate",
    "cbnz x0, .Lstart_trap",

    // Enter Rust startup code: `entry_trampoline(initial_sp: *const usize) -> !`.
    ".Lstart_enter:",
    "mov x0, x19",
    "bl {entry}",

    // Permanently undefined A64 instruction (`0x00000000` -> `SIGILL`).
    ".Lstart_trap:",
    "udf #0",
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
    "hint #34",

    // Program headers: x3 = the `PT_LOAD` that maps the ELF header, x4 = `PT_DYNAMIC`.
    "cmp x1, #64",
    "b.lo .Lreloc_err_bounds",
    "ldr x9, [x0, #32]",           // e_phoff
    "ldrh w10, [x0, #56]",         // e_phnum
    "mov w11, #56",
    "mul x10, x10, x11",           // x10 = size of the headers
    "cmp x9, x1",
    "b.hi .Lreloc_err_bounds",
    "sub x11, x1, x9",
    "cmp x10, x11",
    "b.hi .Lreloc_err_bounds",
    "add x9, x9, x0",              // x9 = next header
    "add x10, x10, x9",            // x10 = end of headers
    "mov x3, #0",
    "mov x4, #0",
    ".Lreloc_phdr:",
    "cmp x9, x10",
    "b.hs .Lreloc_phdr_end",
    "ldr w11, [x9]",               // p_type
    "cmp w11, #3",                 // PT_INTERP: a dynamic loader already relocated the image
    "b.eq .Lreloc_err_unsupported",
    "cmp w11, #2",                 // PT_DYNAMIC
    "csel x4, x9, x4, eq",
    "cmp w11, #1",                 // PT_LOAD
    "b.ne .Lreloc_phdr_next",
    "ldr x11, [x9, #8]",           // p_offset
    "cmp x11, #0",
    "csel x3, x9, x3, eq",
    ".Lreloc_phdr_next:",
    "add x9, x9, #56",
    "b .Lreloc_phdr",
    ".Lreloc_phdr_end:",
    "cbz x4, .Lreloc_ok",
    "cbz x3, .Lreloc_err_bounds",

    // The image is linked at that `PT_LOAD`'s `p_vaddr` (0 unless the linker was given
    // an image base) and loaded at `image`. From here on:
    //   x0  = load bias: link-time address + x0 = run-time address
    //   x13 = link-time address + x13 = offset into the image
    //   x12 = highest image offset the item being read or written fits at
    "sub x12, x1, #16",
    "ldr x2, [x4, #16]",           // x2 = next dynamic entry (`PT_DYNAMIC` p_vaddr)
    "ldr x13, [x3, #16]",
    "neg x13, x13",
    "add x0, x0, x13",

    // Dynamic table: x3/x4 = RELA address/size, x5/x6 = RELR address/size. A size
    // without its table keeps address `!0`, which fails the bounds check below.
    "mov x3, #-1",
    "mov x4, #0",
    "mov x5, #-1",
    "mov x6, #0",
    ".Lreloc_dyn:",
    "add x9, x2, x13",
    "cmp x9, x12",
    "b.hi .Lreloc_err_bounds",
    "add x9, x0, x2",
    "ldp x7, x8, [x9]",            // d_tag, d_val
    "add x2, x2, #16",
    "cbz x7, .Lreloc_dyn_end",     // DT_NULL
    "cmp x7, #7",                  // DT_RELA
    "csel x3, x8, x3, eq",
    "cmp x7, #8",                  // DT_RELASZ
    "csel x4, x8, x4, eq",
    "cmp x7, #36",                 // DT_RELR
    "csel x5, x8, x5, eq",
    "cmp x7, #35",                 // DT_RELRSZ
    "csel x6, x8, x6, eq",
    "cmp x7, #9",                  // DT_RELAENT
    "b.ne .Lreloc_not_relaent",
    "cmp x8, #24",
    "b.ne .Lreloc_err_ent",
    ".Lreloc_not_relaent:",
    "cmp x7, #37",                 // DT_RELRENT
    "b.ne .Lreloc_not_relrent",
    "cmp x8, #8",
    "b.ne .Lreloc_err_ent",
    ".Lreloc_not_relrent:",
    // Relocation tables this routine does not apply: DT_REL, DT_JMPREL.
    "cmp x7, #17",
    "b.eq .Lreloc_err_unsupported",
    "cmp x7, #23",
    "b.eq .Lreloc_err_unsupported",
    "b .Lreloc_dyn",
    ".Lreloc_dyn_end:",
    "add x12, x12, #8",            // x12 = highest image offset a pointer fits at

    // RELA: `*(bias + r_offset) = bias + r_addend` for each 24-byte entry.
    "cbz x4, .Lreloc_relr",
    "mov x9, #24",
    "udiv x10, x4, x9",            // x10 = entry count
    "msub x11, x10, x9, x4",       // x11 = remainder
    "cbnz x11, .Lreloc_err_ent",
    "cmp x4, x1",
    "b.hi .Lreloc_err_bounds",
    "sub x9, x1, x4",
    "add x11, x3, x13",
    "cmp x11, x9",
    "b.hi .Lreloc_err_bounds",
    "add x3, x3, x0",              // x3 = next entry
    "mov x14, #1027",              // r_info: symbol 0, R_AARCH64_RELATIVE
    ".Lreloc_rela:",
    "ldp x7, x8, [x3]",            // r_offset, r_info
    "cmp x8, x14",
    "b.ne .Lreloc_err_type",
    "add x9, x7, x13",
    "cmp x9, x12",
    "b.hi .Lreloc_err_target",
    "ldr x9, [x3, #16]",           // r_addend
    "add x9, x9, x0",
    "str x9, [x0, x7]",
    "add x3, x3, #24",
    "subs x10, x10, #1",
    "b.ne .Lreloc_rela",

    // RELR: an even entry is the address of a word to relocate; an odd entry is a
    // bitmap of the 63 words after the last one. Each such word gets the bias added.
    ".Lreloc_relr:",
    "cbz x6, .Lreloc_ok",
    "tst x6, #7",
    "b.ne .Lreloc_err_ent",
    "cmp x6, x1",
    "b.hi .Lreloc_err_bounds",
    "sub x9, x1, x6",
    "add x10, x5, x13",
    "cmp x10, x9",
    "b.hi .Lreloc_err_bounds",
    "add x5, x5, x0",              // x5 = next entry
    "add x6, x6, x5",              // x6 = end of entries
    // x10 = address the next bitmap starts at: past the image until an address entry sets it.
    "add x10, x12, #1",
    "sub x10, x10, x13",
    ".Lreloc_relr_next:",
    "cmp x5, x6",
    "b.hs .Lreloc_ok",
    "ldr x7, [x5], #8",
    "tbnz x7, #0, .Lreloc_relr_bitmap",
    "add x9, x7, x13",
    "cmp x9, x12",
    "b.hi .Lreloc_err_target",
    "ldr x8, [x0, x7]",
    "add x8, x8, x0",
    "str x8, [x0, x7]",
    "add x10, x7, #8",
    "b .Lreloc_relr_next",
    ".Lreloc_relr_bitmap:",
    "mov x11, x10",                // x11 = address of the word for the lowest bit
    "lsr x7, x7, #1",
    ".Lreloc_relr_bit:",
    "tbz x7, #0, .Lreloc_relr_skip",
    "add x9, x11, x13",
    "cmp x9, x12",
    "b.hi .Lreloc_err_target",
    "ldr x8, [x0, x11]",
    "add x8, x8, x0",
    "str x8, [x0, x11]",
    ".Lreloc_relr_skip:",
    "add x11, x11, #8",
    "lsr x7, x7, #1",
    "cbnz x7, .Lreloc_relr_bit",
    "add x10, x10, #504",
    "b .Lreloc_relr_next",

    ".Lreloc_ok:",
    "mov x0, #0",
    "ret",
    // Needs a dynamic loader, or has a relocation table this routine does not apply.
    ".Lreloc_err_unsupported:",
    "mov x0, #1",
    "ret",
    // A relocation table's size or entry size is not what this routine expects.
    ".Lreloc_err_ent:",
    "mov x0, #2",
    "ret",
    // Headers, the dynamic table, or a relocation table lie outside the image.
    ".Lreloc_err_bounds:",
    "mov x0, #3",
    "ret",
    // A RELA entry is not `R_AARCH64_RELATIVE`.
    ".Lreloc_err_type:",
    "mov x0, #4",
    "ret",
    // A relocation targets memory outside the image.
    ".Lreloc_err_target:",
    "mov x0, #5",
    "ret",
    ".cfi_endproc",
    ".size __carbyne_relocate, . - __carbyne_relocate",

    // Explicitly mark stack non-executable (`PT_GNU_STACK` = `RW`) and restore section.
    ".section .note.GNU-stack, \"\", @progbits",
    ".previous",
    entry = sym super::entry_trampoline,
    image_ready = sym super::IMAGE_READY,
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
// Linux AArch64 Raw System Call Primitives (`svc #0` ABI)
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

#[cfg(all(not(miri), not(target_feature = "sve")))]
macro_rules! svc_call_ro {
    ($($tokens:tt)*) => {
        asm!("svc #0", $($tokens)*, options(nostack, readonly))
    };
}

#[cfg(all(not(miri), target_feature = "sve"))]
macro_rules! svc_call_ro {
    ($($tokens:tt)*) => {
        asm!("svc #0", $($tokens)*, clobber_abi("C"), options(nostack, readonly))
    };
}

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
pub(super) unsafe fn syscall1(nr: usize, a1: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux AArch64 1-argument syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall2(nr: usize, a1: Arg, a2: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux AArch64 2-argument syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret,
            in("x1") a2.0
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall3(nr: usize, a1: Arg, a2: Arg, a3: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux AArch64 3-argument syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret,
            in("x1") a2.0,
            in("x2") a3.0
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall3_ro(nr: usize, a1: Arg, a2: Arg, a3: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux AArch64 3-argument read-only syscall contract for `nr`.
    unsafe {
        svc_call_ro!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret,
            in("x1") a2.0,
            in("x2") a3.0
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall4(nr: usize, a1: Arg, a2: Arg, a3: Arg, a4: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux AArch64 4-argument syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret,
            in("x1") a2.0,
            in("x2") a3.0,
            in("x3") a4.0
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall4_ro(nr: usize, a1: Arg, a2: Arg, a3: Arg, a4: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux AArch64 4-argument read-only syscall contract for `nr`.
    unsafe {
        svc_call_ro!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret,
            in("x1") a2.0,
            in("x2") a3.0,
            in("x3") a4.0
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall5(nr: usize, a1: Arg, a2: Arg, a3: Arg, a4: Arg, a5: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux AArch64 5-argument syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret,
            in("x1") a2.0,
            in("x2") a3.0,
            in("x3") a4.0,
            in("x4") a5.0
        );
    }

    ret
}

#[cfg(not(miri))]
#[inline]
pub(super) unsafe fn syscall5_ro(nr: usize, a1: Arg, a2: Arg, a3: Arg, a4: Arg, a5: Arg) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux AArch64 5-argument read-only syscall contract for `nr`.
    unsafe {
        svc_call_ro!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret,
            in("x1") a2.0,
            in("x2") a3.0,
            in("x3") a4.0,
            in("x4") a5.0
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
    // SAFETY: Caller upholds the Linux AArch64 6-argument syscall contract for `nr`.
    unsafe {
        svc_call!(
            in("x8") nr,
            inlateout("x0") a1.0 => ret,
            in("x1") a2.0,
            in("x2") a3.0,
            in("x3") a4.0,
            in("x4") a5.0,
            in("x5") a6.0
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
    ".p2align 2",
    "__carbyne_clone3_spawn:",
    ".cfi_startproc",
    "hint #34",     // Armv8.5-A `bti c`
    "mov x8, #435", // SYS_CLONE3 (`x0 = cl_args`, `x1 = size`)
    "svc #0",
    "cbz x0, .Lcarbyne_clone3_child",
    "ret", // Parent: returns child `tid > 0` or `-errno < 0`
    ".globl __carbyne_clone_fallback",
    ".type __carbyne_clone_fallback, @function",
    "__carbyne_clone_fallback:",
    "hint #34",     // Armv8.5-A `bti c`
    "mov x4, x2",   // `CONFIG_CLONE_BACKWARDS`: `x4 = child_tid`, `x2 = parent_tid`
    "mov x3, #0",   // `x3 = tls` (`0`)
    "mov x8, #220", // SYS_CLONE fallback when seccomp / `qemu-user` returns `ENOSYS` for `clone3`
    "svc #0",
    "cbz x0, .Lcarbyne_clone3_child",
    "ret",
    ".Lcarbyne_clone3_child:",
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
    ".size __carbyne_clone3_spawn, . - __carbyne_clone3_spawn",
    ".section .note.GNU-stack, \"\", @progbits",
    ".previous",
);
