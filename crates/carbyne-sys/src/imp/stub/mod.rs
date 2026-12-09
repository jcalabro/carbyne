//! Compile-only stub backend for unported targets (Windows, wasm32) in cross-target CI checks.

#![allow(clippy::missing_const_for_fn)]

use core::ptr::NonNull;

use crate::sys::{Errno, Fd, PageFaults};

pub const PROT_NONE: usize = 0x0;
pub const PROT_READ: usize = 0x1;
pub const PROT_WRITE: usize = 0x2;

pub const MAP_HUGETLB: usize = 0x0004_0000;
pub const MAP_HUGE_2MB: usize = 21 << 26;
pub const MAP_HUGE_1GB: usize = 30 << 26;

pub const MADV_HUGEPAGE: usize = 14;
pub const MADV_DONTDUMP: usize = 16;
pub const MADV_POPULATE_WRITE: usize = 23;

/// Compile-only linker anchor for unported targets.
///
/// # Safety
///
/// Internal linker anchor only; must never be called directly.
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[allow(unsafe_code)]
pub unsafe extern "C" fn __carbyne_start() -> ! {
    exit(101)
}

pub fn close_fd(_fd: Fd) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

pub fn write(_fd: Fd, _buf: &[u8]) -> Result<usize, Errno> {
    Err(Errno::ENOSYS)
}

pub fn write_all(_fd: Fd, _buf: &[u8]) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

pub fn exit(_code: i32) -> ! {
    #[cfg(target_arch = "wasm32")]
    {
        core::arch::wasm32::unreachable()
    }

    #[cfg(not(target_arch = "wasm32"))]
    loop {
        core::hint::spin_loop();
    }
}

pub fn exit_group(code: i32) -> ! {
    exit(code)
}

#[cfg(all(not(miri), not(target_arch = "x86_64")))]
pub fn ensure_os_page_aligned(_page_size: usize) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

pub fn mmap_anonymous(
    _len: usize,
    _prot: usize,
    _extra_flags: usize,
) -> Result<NonNull<u8>, Errno> {
    Err(Errno::ENOSYS)
}

/// # Safety
///
/// Stub backend; always returns `ENOSYS`.
#[allow(unsafe_code)]
pub unsafe fn mprotect_region(_ptr: NonNull<u8>, _len: usize, _prot: usize) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

/// # Safety
///
/// Stub backend; always returns `ENOSYS`.
#[allow(unsafe_code)]
pub unsafe fn madvise_region(_ptr: NonNull<u8>, _len: usize, _advice: usize) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

/// # Safety
///
/// Stub backend; always returns `ENOSYS`.
#[allow(unsafe_code)]
pub unsafe fn mlock_region(_ptr: NonNull<u8>, _len: usize, _on_fault: bool) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

/// # Safety
///
/// Stub backend; always returns `ENOSYS`.
#[allow(unsafe_code)]
pub unsafe fn munmap_region(_ptr: NonNull<u8>, _len: usize) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

#[derive(Debug, Clone, Copy)]
pub struct OsClockSource;

impl OsClockSource {
    #[must_use]
    pub const fn syscall_only() -> Self {
        Self
    }

    #[must_use]
    pub fn from_args(_args: crate::ProcessArgs) -> Self {
        Self
    }

    #[must_use]
    pub const fn uses_vdso(self) -> bool {
        false
    }

    pub fn monotonic_nanos(self) -> Result<u64, Errno> {
        Err(Errno::ENOSYS)
    }

    pub fn realtime_clock(self) -> Result<(i64, u32), Errno> {
        Err(Errno::ENOSYS)
    }
}

pub fn monotonic_nanos() -> Result<u64, Errno> {
    Err(Errno::ENOSYS)
}

pub fn realtime_clock() -> Result<(i64, u32), Errno> {
    Err(Errno::ENOSYS)
}

pub fn getrandom(_buf: &mut [u8]) -> Result<usize, Errno> {
    Err(Errno::ENOSYS)
}

pub fn getrandom_fill(_buf: &mut [u8]) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

pub fn page_fault_counts() -> Result<PageFaults, Errno> {
    Err(Errno::ENOSYS)
}
