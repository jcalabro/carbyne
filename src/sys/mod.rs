#[cfg(target_os = "linux")]
mod linux;

#[cfg(all(target_os = "linux", not(test), miri))]
#[doc(hidden)]
pub use linux::__rcore_miri_start;

#[cfg(all(target_os = "linux", not(test), not(miri)))]
#[doc(hidden)]
pub use linux::__rcore_start;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use linux::__probe_vdso_elf;
#[cfg(target_os = "linux")]
pub(crate) use linux::OsClockSource;
#[cfg(all(target_os = "linux", not(miri), not(target_arch = "x86_64")))]
pub(crate) use linux::ensure_os_page_aligned;
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) use linux::{
    MADV_DONTDUMP, MADV_HUGEPAGE, MADV_POPULATE_WRITE, MAP_HUGE_1GB, MAP_HUGE_2MB, MAP_HUGETLB,
    PROT_NONE, PROT_READ, PROT_WRITE, madvise_region, mlock_region, mmap_anonymous,
    mprotect_region, munmap_region,
};
#[cfg(target_os = "linux")]
pub use linux::{
    exit, exit_group, getrandom, getrandom_fill, monotonic_nanos, page_fault_counts,
    realtime_clock, write, write_all,
};
#[cfg(all(target_os = "linux", miri))]
pub(crate) use linux::{miri_map_zeroed, miri_mark_uninit, miri_unmap};

/// Cumulative process page-fault counters reported by the OS kernel.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PageFaults {
    pub minor: u64,
    pub major: u64,
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fd(i32);

impl Fd {
    pub const STDIN: Self = Self(0);
    pub const STDOUT: Self = Self(1);
    pub const STDERR: Self = Self(2);

    #[must_use]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Errno(u16);

impl Errno {
    pub const EPERM: Self = Self(1);
    pub const ENOENT: Self = Self(2);
    pub const EINTR: Self = Self(4);
    pub const EIO: Self = Self(5);
    pub const EBADF: Self = Self(9);
    pub const EAGAIN: Self = Self(11);
    pub const ENOMEM: Self = Self(12);
    pub const EACCES: Self = Self(13);
    pub const EFAULT: Self = Self(14);
    pub const EEXIST: Self = Self(17);
    pub const EXDEV: Self = Self(18);
    pub const ENOTDIR: Self = Self(20);
    pub const EISDIR: Self = Self(21);
    pub const EINVAL: Self = Self(22);
    pub const ENOSPC: Self = Self(28);
    pub const EROFS: Self = Self(30);
    pub const EPIPE: Self = Self(32);
    pub const ENAMETOOLONG: Self = Self(36);
    pub const ENOSYS: Self = Self(38);
    pub const ELOOP: Self = Self(40);
    pub const EOVERFLOW: Self = Self(75);
    pub const EOPNOTSUPP: Self = Self(95);

    #[must_use]
    pub const fn from_raw(code: u16) -> Self {
        Self(code)
    }

    #[must_use]
    pub const fn as_raw(self) -> u16 {
        self.0
    }
}
