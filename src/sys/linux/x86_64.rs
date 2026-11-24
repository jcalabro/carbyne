#![allow(unsafe_code)]

use core::arch::{asm, naked_asm};

pub(super) const SYS_WRITE: usize = 1;
pub(super) const SYS_EXIT_GROUP: usize = 231;

unsafe extern "Rust" {
    fn __rcore_main() -> i32;
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
#[unsafe(naked)]
unsafe extern "C" fn _start() -> ! {
    // System V ABI requires 16-byte stack alignment before `call`.
    naked_asm!(
        "xor rbp, rbp",
        "and rsp, -16",
        "call {entry}",
        entry = sym entry_trampoline,
    )
}

#[cfg(not(test))]
extern "C" fn entry_trampoline() -> ! {
    // SAFETY: `__rcore_main` is provided by the binary via `rcore::entry!`.
    let code = unsafe { __rcore_main() };
    super::exit_group(code)
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall0(nr: usize) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux syscall ABI contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux syscall ABI contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[inline]
pub(super) unsafe fn syscall1_noreturn(nr: usize, a1: usize) -> ! {
    // SAFETY: Caller guarantees `nr` is a non-returning Linux syscall.
    unsafe {
        asm!(
            "syscall",
            in("rax") nr,
            in("rdi") a1,
            options(noreturn, nostack),
        );
    }
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall2(nr: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux syscall ABI contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[inline]
pub(super) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux syscall ABI contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[inline]
#[allow(dead_code)]
pub(super) unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds the Linux syscall ABI contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            lateout("rcx") _,
            lateout("r11") _,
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
    // SAFETY: Caller upholds the Linux syscall ABI contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            lateout("rcx") _,
            lateout("r11") _,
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
    // SAFETY: Caller upholds the Linux syscall ABI contract for `nr`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}
