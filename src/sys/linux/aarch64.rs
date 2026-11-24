#![allow(unsafe_code)]

use core::arch::{asm, naked_asm};

pub(super) const SYS_WRITE: usize = 64;
pub(super) const SYS_EXIT_GROUP: usize = 94;

unsafe extern "Rust" {
    fn __rcore_main() -> i32;
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
#[unsafe(naked)]
unsafe extern "C" fn _start() -> ! {
    naked_asm!(
        "mov x29, #0",
        "bl {entry}",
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
            "svc #0",
            in("x8") nr,
            lateout("x0") ret,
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
            "svc #0",
            in("x8") nr,
            inlateout("x0") a1 => ret,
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
            "svc #0",
            in("x8") nr,
            in("x0") a1,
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
            "svc #0",
            in("x8") nr,
            inlateout("x0") a1 => ret,
            in("x1") a2,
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
            "svc #0",
            in("x8") nr,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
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
            "svc #0",
            in("x8") nr,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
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
            "svc #0",
            in("x8") nr,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
            in("x4") a5,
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
            "svc #0",
            in("x8") nr,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
            in("x4") a5,
            in("x5") a6,
            options(nostack),
        );
    }
    ret
}
