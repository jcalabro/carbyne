//! Always-on `TigerStyle` production invariant checks.
//!
//! Unlike `debug_assert!`, `invariant!` stays active in `--release` builds so internal programmer
//! bugs crash loudly at the exact site of violation instead of silently corrupting state.
//!
//! Never use `invariant!` on untrusted user/wire input, capacity limits, or OS I/O errors; return
//! typed `Result::Err(...)` values for all external/runtime failures.

use crate::sys::{Fd, write_all};

/// Writes a compact diagnostic to `stderr` without `core::fmt` overhead and traps immediately.
///
/// Marked `#[cold] #[inline(never)]` so call sites compile to a single predicted-not-taken branch.
#[cold]
#[inline(never)]
pub fn invariant_failed(expr: &'static str, file: &'static str, line: u32) -> ! {
    let mut buf = [0u8; 320];
    let mut pos = 0usize;

    pos = push_bytes(&mut buf, pos, b"carbyne invariant failed: ");
    pos = push_bytes(&mut buf, pos, expr.as_bytes());
    pos = push_bytes(&mut buf, pos, b" at ");
    pos = push_bytes(&mut buf, pos, file.as_bytes());
    pos = push_bytes(&mut buf, pos, b":");
    pos = push_u32(&mut buf, pos, line);
    pos = push_bytes(&mut buf, pos, b"\n");

    if let Some(msg) = buf.get(..pos) {
        let _ = write_all(Fd::STDERR, msg);
    }

    trap()
}

/// Writes a diagnostic with an explicit message to `stderr` and traps immediately.
#[cold]
#[inline(never)]
pub fn invariant_failed_msg(
    expr: &'static str,
    msg: &'static str,
    file: &'static str,
    line: u32,
) -> ! {
    let mut buf = [0u8; 384];
    let mut pos = 0usize;

    pos = push_bytes(&mut buf, pos, b"carbyne invariant failed: ");
    pos = push_bytes(&mut buf, pos, expr.as_bytes());
    pos = push_bytes(&mut buf, pos, b" (");
    pos = push_bytes(&mut buf, pos, msg.as_bytes());
    pos = push_bytes(&mut buf, pos, b") at ");
    pos = push_bytes(&mut buf, pos, file.as_bytes());
    pos = push_bytes(&mut buf, pos, b":");
    pos = push_u32(&mut buf, pos, line);
    pos = push_bytes(&mut buf, pos, b"\n");

    if let Some(out) = buf.get(..pos) {
        let _ = write_all(Fd::STDERR, out);
    }

    trap()
}

#[inline]
fn push_bytes(buf: &mut [u8], pos: usize, src: &[u8]) -> usize {
    let Some(rem) = buf.get_mut(pos..) else {
        return pos;
    };

    let n = src.len().min(rem.len());
    if let (Some(dst), Some(part)) = (rem.get_mut(..n), src.get(..n)) {
        dst.copy_from_slice(part);
        return pos.saturating_add(n);
    }

    pos
}

#[inline]
fn push_u32(buf: &mut [u8], pos: usize, mut val: u32) -> usize {
    let mut digits = [0u8; 10];
    let mut i = digits.len();
    loop {
        i = i.saturating_sub(1);
        if let Some(slot) = digits.get_mut(i) {
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = b'0' + (val % 10) as u8;
            }
        }

        val /= 10;
        if val == 0 {
            break;
        }
    }

    digits
        .get(i..)
        .map_or(pos, |slice| push_bytes(buf, pos, slice))
}

/// Immediately traps the process so debuggers and `microscope --core` capture the exact frame.
#[cold]
#[inline(never)]
#[allow(unsafe_code)]
pub fn trap() -> ! {
    #[cfg(miri)]
    {
        #[allow(clippy::panic)]
        {
            panic!("carbyne invariant failed");
        }
    }

    #[cfg(all(not(miri), target_arch = "x86_64"))]
    // SAFETY: Intentional unrecoverable trap (`SIGILL`) on broken internal invariant.
    unsafe {
        core::arch::asm!("ud2", options(noreturn, nomem, nostack));
    }

    #[cfg(all(not(miri), target_arch = "aarch64"))]
    // SAFETY: Intentional unrecoverable trap (`SIGTRAP`) on broken internal invariant.
    unsafe {
        core::arch::asm!("brk #0x1", options(noreturn, nomem, nostack));
    }

    #[cfg(all(not(miri), not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        crate::exit(134)
    }
}

/// Asserts an internal programmer invariant in both debug and release/production builds.
#[macro_export]
macro_rules! invariant {
    ($cond:expr $(,)?) => {
        if !($cond) {
            $crate::invariant::invariant_failed(stringify!($cond), file!(), line!());
        }
    };
    ($cond:expr, $msg:expr $(,)?) => {
        if !($cond) {
            $crate::invariant::invariant_failed_msg(stringify!($cond), $msg, file!(), line!());
        }
    };
}

/// Asserts `left == right` as an always-on production invariant.
#[macro_export]
macro_rules! invariant_eq {
    ($left:expr, $right:expr $(,)?) => {
        if !($left == $right) {
            $crate::invariant::invariant_failed(
                concat!(stringify!($left), " == ", stringify!($right)),
                file!(),
                line!(),
            );
        }
    };
    ($left:expr, $right:expr, $msg:expr $(,)?) => {
        if !($left == $right) {
            $crate::invariant::invariant_failed_msg(
                concat!(stringify!($left), " == ", stringify!($right)),
                $msg,
                file!(),
                line!(),
            );
        }
    };
}

/// Asserts `left != right` as an always-on production invariant.
#[macro_export]
macro_rules! invariant_ne {
    ($left:expr, $right:expr $(,)?) => {
        if !($left != $right) {
            $crate::invariant::invariant_failed(
                concat!(stringify!($left), " != ", stringify!($right)),
                file!(),
                line!(),
            );
        }
    };
    ($left:expr, $right:expr, $msg:expr $(,)?) => {
        if !($left != $right) {
            $crate::invariant::invariant_failed_msg(
                concat!(stringify!($left), " != ", stringify!($right)),
                $msg,
                file!(),
                line!(),
            );
        }
    };
}
