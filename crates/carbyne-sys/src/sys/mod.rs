#[cfg(target_os = "linux")]
mod linux;

#[cfg(all(target_os = "linux", not(test), miri))]
#[doc(hidden)]
pub use linux::__carbyne_miri_start;

#[cfg(all(target_os = "linux", not(test), not(miri), not(feature = "hosted")))]
#[doc(hidden)]
pub use linux::__carbyne_start;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use linux::__probe_vdso_elf;
#[cfg(target_os = "linux")]
pub use linux::OsClockSource;
#[cfg(all(target_os = "linux", not(miri), not(target_arch = "x86_64")))]
pub use linux::ensure_os_page_aligned;
#[cfg(all(target_os = "linux", not(miri)))]
pub use linux::{
    MADV_DONTDUMP, MADV_HUGEPAGE, MADV_POPULATE_WRITE, MAP_HUGE_1GB, MAP_HUGE_2MB, MAP_HUGETLB,
    PROT_NONE, PROT_READ, PROT_WRITE, bind_raw, getpeername_raw, getsockname_raw,
    io_uring_enter_raw, io_uring_register_raw, io_uring_setup_raw, listen_raw, madvise_region,
    mkdirat_raw, mlock_region, mmap_anonymous, mmap_shared_fd, mprotect_region, munmap_region,
    openat2_raw, setsockopt_raw, socket_raw, symlinkat_raw, unlinkat_raw,
};
#[cfg(target_os = "linux")]
pub use linux::{RawProcessSpawnSpec, spawn_execveat_pidfd};
#[cfg(target_os = "linux")]
pub use linux::{
    block_signals, close_fd, current_pid, eventfd_create, exit, exit_group, ftruncate_fd,
    getrandom, getrandom_fill, monotonic_nanos, open_dev_null_rdwr, page_fault_counts, parent_pid,
    pidfd_send_signal, pipe_cloexec, pipe_nonblock, read_fd, realtime_clock, send_signal_pid,
    send_signal_thread, signalfd_open_or_update, waitid_pidfd, write, write_all,
};
#[cfg(target_os = "linux")]
pub use linux::{clone, futex, topology};
#[cfg(all(target_os = "linux", miri))]
pub use linux::{miri_map_zeroed, miri_mark_uninit, miri_unmap};

pub use crate::process::CStrPtr;

#[cfg(not(target_os = "linux"))]
pub mod clone {
    pub use crate::process::{ChildExitStatus, SigSet};
}

#[cfg(not(target_os = "linux"))]
pub use crate::topology;

#[cfg(all(target_vendor = "apple", not(test), not(miri), not(feature = "hosted")))]
#[doc(hidden)]
pub use crate::imp::darwin::__carbyne_start;

#[cfg(all(target_vendor = "apple", not(miri), not(target_arch = "x86_64")))]
pub use crate::imp::darwin::ensure_os_page_aligned;

#[cfg(target_vendor = "apple")]
pub use crate::imp::darwin::{
    MADV_DONTDUMP, MADV_HUGEPAGE, MADV_POPULATE_WRITE, MAP_HUGE_1GB, MAP_HUGE_2MB, MAP_HUGETLB,
    OsClockSource, PROT_NONE, PROT_READ, PROT_WRITE, close_fd, exit, exit_group, getrandom,
    getrandom_fill, madvise_region, mlock_region, mmap_anonymous, monotonic_nanos, mprotect_region,
    munmap_region, page_fault_counts, realtime_clock, write, write_all,
};

#[cfg(all(
    not(any(target_os = "linux", target_vendor = "apple")),
    not(test),
    not(miri),
    not(feature = "hosted")
))]
#[doc(hidden)]
pub use crate::imp::stub::__carbyne_start;

#[cfg(all(
    not(any(target_os = "linux", target_vendor = "apple")),
    not(miri),
    not(target_arch = "x86_64")
))]
pub use crate::imp::stub::ensure_os_page_aligned;

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
pub use crate::imp::stub::{
    MADV_DONTDUMP, MADV_HUGEPAGE, MADV_POPULATE_WRITE, MAP_HUGE_1GB, MAP_HUGE_2MB, MAP_HUGETLB,
    OsClockSource, PROT_NONE, PROT_READ, PROT_WRITE, close_fd, exit, exit_group, getrandom,
    getrandom_fill, madvise_region, mlock_region, mmap_anonymous, monotonic_nanos, mprotect_region,
    munmap_region, page_fault_counts, realtime_clock, write, write_all,
};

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
    pub const ESRCH: Self = Self(3);
    pub const EINTR: Self = Self(4);
    pub const EIO: Self = Self(5);
    pub const ENXIO: Self = Self(6);
    pub const E2BIG: Self = Self(7);
    pub const ENOEXEC: Self = Self(8);
    pub const EBADF: Self = Self(9);
    pub const ECHILD: Self = Self(10);
    pub const EAGAIN: Self = Self(11);
    pub const EWOULDBLOCK: Self = Self(11);
    pub const ENOMEM: Self = Self(12);
    pub const EACCES: Self = Self(13);
    pub const EFAULT: Self = Self(14);
    pub const EBUSY: Self = Self(16);
    pub const EEXIST: Self = Self(17);
    pub const EXDEV: Self = Self(18);
    pub const ENODEV: Self = Self(19);
    pub const ENOTDIR: Self = Self(20);
    pub const EISDIR: Self = Self(21);
    pub const EINVAL: Self = Self(22);
    pub const ENFILE: Self = Self(23);
    pub const EMFILE: Self = Self(24);
    pub const EFBIG: Self = Self(27);
    pub const ENOSPC: Self = Self(28);
    pub const ESPIPE: Self = Self(29);
    pub const EROFS: Self = Self(30);
    pub const EMLINK: Self = Self(31);
    pub const EPIPE: Self = Self(32);
    pub const EDOM: Self = Self(33);
    pub const ERANGE: Self = Self(34);
    pub const EDEADLK: Self = Self(35);
    pub const ENAMETOOLONG: Self = Self(36);
    pub const ENOSYS: Self = Self(38);
    pub const ENOTEMPTY: Self = Self(39);
    pub const ELOOP: Self = Self(40);
    pub const ETIME: Self = Self(62);
    pub const EPROTO: Self = Self(71);
    pub const EBADMSG: Self = Self(74);
    pub const EOVERFLOW: Self = Self(75);
    pub const ENOTSOCK: Self = Self(88);
    pub const EDESTADDRREQ: Self = Self(89);
    pub const EMSGSIZE: Self = Self(90);
    pub const EPROTOTYPE: Self = Self(91);
    pub const ENOPROTOOPT: Self = Self(92);
    pub const EPROTONOSUPPORT: Self = Self(93);
    pub const EOPNOTSUPP: Self = Self(95);
    pub const EAFNOSUPPORT: Self = Self(97);
    pub const EADDRINUSE: Self = Self(98);
    pub const EADDRNOTAVAIL: Self = Self(99);
    pub const ENETDOWN: Self = Self(100);
    pub const ENETUNREACH: Self = Self(101);
    pub const ENETRESET: Self = Self(102);
    pub const ECONNABORTED: Self = Self(103);
    pub const ECONNRESET: Self = Self(104);
    pub const ENOBUFS: Self = Self(105);
    pub const EISCONN: Self = Self(106);
    pub const ENOTCONN: Self = Self(107);
    pub const ESHUTDOWN: Self = Self(108);
    pub const ETIMEDOUT: Self = Self(110);
    pub const ECONNREFUSED: Self = Self(111);
    pub const EHOSTDOWN: Self = Self(112);
    pub const EHOSTUNREACH: Self = Self(113);
    pub const EALREADY: Self = Self(115 - 1);
    pub const EINPROGRESS: Self = Self(115);
    pub const ESTALE: Self = Self(116);
    pub const ECANCELED: Self = Self(125);

    #[must_use]
    pub const fn from_raw(code: u16) -> Self {
        Self(code)
    }

    #[must_use]
    pub const fn as_raw(self) -> u16 {
        self.0
    }
}

impl core::fmt::Display for Errno {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Errno({})", self.0)
    }
}

impl core::error::Error for Errno {}
