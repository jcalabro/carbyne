use core::ptr::NonNull;

use crate::error::OsError;
use crate::imp::active;
pub use crate::sys::PageFaults;

/// Portable memory protection flags translated per-OS inside `carbyne-sys::imp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MemProt(u8);

impl MemProt {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const READ_WRITE: Self = Self(3);

    #[must_use]
    #[inline]
    pub const fn contains_read(self) -> bool {
        (self.0 & 1) != 0
    }

    #[must_use]
    #[inline]
    pub const fn contains_write(self) -> bool {
        (self.0 & 2) != 0
    }
}

/// Portable memory advice hints translated per-OS inside `carbyne-sys::imp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemAdvice {
    /// Best-effort transparent huge page hint (`MADV_HUGEPAGE` on Linux; no-op on Darwin).
    TransparentHugePage,
    /// Best-effort core-dump exclusion hint (`MADV_DONTDUMP` on Linux; no-op on Darwin).
    DontDump,
    /// Eager writable prefault hint (`MADV_POPULATE_WRITE` on Linux; `Unsupported` on Darwin
    /// so callers run the page-touch loop).
    PopulateWrite,
}

/// Returns the host OS virtual memory page size in bytes (e.g., `4096` or `16384`).
#[must_use]
#[inline]
pub fn page_size() -> usize {
    active::os_page_size()
}

/// Verifies `size` is a non-zero multiple of the host OS page size.
#[inline]
pub fn ensure_page_aligned(size: usize) -> Result<(), OsError> {
    active::ensure_page_aligned(size)
}

/// Reserves an anonymous private virtual memory region of `len` bytes with `prot`.
#[inline]
pub fn reserve(len: usize, prot: MemProt) -> Result<NonNull<u8>, OsError> {
    active::mem_reserve(len, prot)
}

/// Changes memory protection on `[ptr..ptr + len]`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must be page-aligned and belong to a mapping owned by the caller.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn protect(ptr: NonNull<u8>, len: usize, prot: MemProt) -> Result<(), OsError> {
    // SAFETY: Caller upholds mapping ownership and page alignment.
    unsafe { active::mem_protect(ptr, len, prot) }
}

/// Applies a memory advice hint to `[ptr..ptr + len]`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must belong to a mapping owned by the caller, and `advice` must preserve
/// memory safety of live borrows.
#[inline]
#[allow(unsafe_code, clippy::missing_const_for_fn)]
pub unsafe fn advise(ptr: NonNull<u8>, len: usize, advice: MemAdvice) -> Result<(), OsError> {
    // SAFETY: Caller upholds mapping ownership and borrow safety.
    unsafe { active::mem_advise(ptr, len, advice) }
}

/// Pins `[ptr..ptr + len]` into physical RAM.
///
/// # Safety
///
/// `[ptr..ptr + len]` must belong to a valid mapping owned by the caller.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn lock(ptr: NonNull<u8>, len: usize, on_fault: bool) -> Result<(), OsError> {
    // SAFETY: Caller upholds mapping ownership.
    unsafe { active::mem_lock(ptr, len, on_fault) }
}

/// Unmaps `[ptr..ptr + len]`.
///
/// # Safety
///
/// `[ptr..ptr + len]` must be a page-aligned mapping exclusively owned by the caller with no
/// live borrows.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn unmap(ptr: NonNull<u8>, len: usize) -> Result<(), OsError> {
    // SAFETY: Caller upholds exclusive ownership and absence of live references.
    unsafe { active::mem_unmap(ptr, len) }
}

/// Queries cumulative minor and major page-fault counters for the calling process.
#[inline]
pub fn page_fault_counts() -> Result<PageFaults, OsError> {
    active::os_page_fault_counts()
}

/// Queries the remaining dirty-memory budget before OS jetsam termination, when exposed by the OS.
///
/// Returns `Some(bytes)` via `os_proc_available_memory()` on `target_os = "ios"`, and `None` on
/// macOS, Linux, and targets without a per-process jetsam budget query.
#[must_use]
#[inline]
#[allow(clippy::missing_const_for_fn)]
pub fn budget() -> Option<usize> {
    active::mem_budget()
}

#[cfg(miri)]
#[doc(hidden)]
#[inline]
pub fn miri_map_zeroed(len: usize, align: usize) -> Result<NonNull<u8>, OsError> {
    active::os_miri_map_zeroed(len, align)
}

#[cfg(miri)]
#[doc(hidden)]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn miri_unmap(ptr: NonNull<u8>, len: usize, align: usize) {
    // SAFETY: Forwarded directly to Miri allocator teardown.
    unsafe { active::miri_unmap(ptr, len, align) }
}

#[cfg(miri)]
#[doc(hidden)]
#[inline]
#[allow(unsafe_code)]
pub const unsafe fn miri_mark_uninit(ptr: *mut u8, len: usize) {
    // SAFETY: Forwarded directly to Miri helper.
    unsafe { active::miri_mark_uninit(ptr, len) }
}
