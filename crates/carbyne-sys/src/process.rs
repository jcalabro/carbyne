//! OS-neutral process and signal data types shared across portable runtime and simulator layers.

use core::ffi::CStr;
use core::marker::PhantomData;

/// Borrowed NUL-terminated string pointer suitable for `argv` / `envp` ABI tables.
#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
pub struct CStrPtr<'a> {
    ptr: *const u8,
    _borrow: PhantomData<&'a CStr>,
}

impl<'a> CStrPtr<'a> {
    /// NULL sentinel used to terminate `argv` and `envp` pointer tables.
    pub const NULL: Self = Self {
        ptr: core::ptr::null(),
        _borrow: PhantomData,
    };

    /// Wraps a borrowed NUL-terminated [`CStr`] as a raw ABI pointer.
    #[must_use]
    #[inline]
    pub const fn from_cstr(s: &'a CStr) -> Self {
        Self {
            ptr: s.as_ptr().cast::<u8>(),
            _borrow: PhantomData,
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_null(self) -> bool {
        self.ptr.is_null()
    }
}

/// Outcome of an isolated child subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExitStatus {
    /// Child exited normally via `_exit(code)`.
    Exited(i32),

    /// Child was terminated by fatal signal `signo`.
    Signaled(i32),
}

/// Signal numbers (`1..=64`) kept unblocked during async-signal masking so synchronous hardware
/// faults and debugger signals trap immediately rather than being suppressed.
const UNBLOCKED_FAULT_SIGNALS: &[u32] = &[
    4,  // SIGILL
    5,  // SIGTRAP
    6,  // SIGABRT
    7,  // SIGBUS
    8,  // SIGFPE
    9,  // SIGKILL
    11, // SIGSEGV
    19, // SIGSTOP
    31, // SIGSYS
];

/// 64-bit signal bitmask covering signals `1..=64` (matching Linux `kernel_sigset_t`).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigSet {
    bits: u64,
}

const _: () = {
    assert!(size_of::<SigSet>() == 8);
    assert!(align_of::<SigSet>() == 8);
};

impl SigSet {
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    #[must_use]
    #[inline]
    pub const fn from_raw_bits(bits: u64) -> Self {
        Self { bits }
    }

    /// Signal mask blocking every asynchronous POSIX & real-time signal while keeping synchronous
    /// hardware fault and debugger signals unblocked.
    #[must_use]
    pub const fn all_async_signals() -> Self {
        let mut bits = u64::MAX;
        let mut rem = UNBLOCKED_FAULT_SIGNALS;
        while let Some((&sig, tail)) = rem.split_first() {
            if sig >= 1 && sig <= 64 {
                bits &= !(1u64 << (sig - 1));
            }

            rem = tail;
        }

        Self { bits }
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, signo: u32) -> bool {
        if signo == 0 || signo > 64 {
            return false;
        }

        (self.bits & (1u64 << (signo - 1))) != 0
    }

    #[inline]
    pub const fn insert(&mut self, signo: u32) {
        if signo >= 1 && signo <= 64 {
            self.bits |= 1u64 << (signo - 1);
        }
    }

    #[inline]
    pub const fn remove(&mut self, signo: u32) {
        if signo >= 1 && signo <= 64 {
            self.bits &= !(1u64 << (signo - 1));
        }
    }

    #[must_use]
    #[inline]
    pub const fn raw_bits(self) -> u64 {
        self.bits
    }
}
