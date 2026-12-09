//! Platform-specific descriptor adapter for `carbyne-io` (sole file permitted to use target `cfg`).

use carbyne_sys::Fd;

#[must_use]
#[inline]
#[allow(clippy::missing_const_for_fn)]
pub(crate) fn fd_debug_id(fd: Fd) -> i32 {
    #[cfg(target_os = "linux")]
    {
        use carbyne_sys::os::linux::AsRawFd;
        fd.as_raw_fd()
    }

    #[cfg(target_vendor = "apple")]
    {
        use carbyne_sys::os::darwin::AsRawFd;
        fd.as_raw_fd()
    }

    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        let _ = fd;
        -1
    }
}
