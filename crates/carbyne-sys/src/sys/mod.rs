#[cfg(all(target_os = "linux", not(test), miri))]
#[doc(hidden)]
pub use crate::imp::linux::__carbyne_miri_start;

#[cfg(all(target_os = "linux", not(test), not(miri), not(feature = "hosted")))]
#[doc(hidden)]
pub use crate::imp::linux::__carbyne_start;

#[cfg(all(
    target_vendor = "apple",
    not(test),
    not(miri),
    not(feature = "hosted"),
    not(all(target_os = "ios", not(target_abi = "sim")))
))]
#[doc(hidden)]
pub use crate::imp::darwin::__carbyne_start;

#[cfg(all(
    not(any(target_os = "linux", target_vendor = "apple")),
    not(test),
    not(miri),
    not(feature = "hosted")
))]
#[doc(hidden)]
pub use crate::imp::stub::__carbyne_start;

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
    #[allow(dead_code)]
    pub(crate) const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    #[must_use]
    #[allow(dead_code)]
    pub(crate) const fn as_raw(self) -> i32 {
        self.0
    }

    #[must_use]
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn from_raw_inner(raw: i32) -> Self {
        Self(raw)
    }

    #[must_use]
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn raw_inner(self) -> i32 {
        self.0
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Errno(u16);

#[cfg(target_os = "linux")]
#[allow(dead_code, unreachable_pub)]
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

#[cfg(target_os = "linux")]
impl core::fmt::Display for Errno {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Errno({})", self.0)
    }
}

#[cfg(target_os = "linux")]
impl core::error::Error for Errno {}
