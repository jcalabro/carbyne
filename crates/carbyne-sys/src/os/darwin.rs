//! Apple Darwin-only OS extensions (`apple[]` startup strings, `QoS` classes, `F_BARRIERFSYNC`,
//! confinement self-test, and raw Unix descriptor conversions).

pub use crate::args::{AppleStrings, StartInfo};
use crate::error::OsError;
use crate::imp::darwin;
use crate::sys::Fd;

/// Apple Darwin thread Quality-of-Service class (`qos_class_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QosClass {
    UserInteractive,
    UserInitiated,
    Default,
    Utility,
    Background,
}

/// Extension trait exposing raw Darwin integer file descriptors for OS-specific adapters.
pub trait AsRawFd {
    fn as_raw_fd(&self) -> i32;
}

/// Extension trait constructing handles from raw Darwin integer file descriptors.
pub trait FromRawFd: Sized {
    fn from_raw_fd(raw: i32) -> Self;
}

impl AsRawFd for Fd {
    #[inline]
    fn as_raw_fd(&self) -> i32 {
        self.raw_inner()
    }
}

impl FromRawFd for Fd {
    #[inline]
    fn from_raw_fd(raw: i32) -> Self {
        Self::from_raw_inner(raw)
    }
}

/// Iterates over the `dyld` `apple[]` startup string vector captured in [`StartInfo`].
#[must_use]
#[inline]
pub fn apple_strings(start: &StartInfo) -> AppleStrings<'static> {
    start.darwin_apple_strings()
}

/// Sets the calling thread's Darwin `QoS` class (`pthread_set_qos_class_self_np`).
#[inline]
pub fn set_qos(qos: QosClass) -> Result<(), OsError> {
    darwin::set_current_qos(qos)
}

/// Issues `fcntl(fd, F_BARRIERFSYNC)` (write ordering barrier without media-cache flush).
#[inline]
pub fn barrier_fsync(fd: Fd) -> Result<(), OsError> {
    darwin::barrier_fsync(fd)
}

/// Verifies that the host XNU kernel enforces `O_RESOLVE_BENEATH` (macOS 15.4+ / iOS 18.4+)
/// by attempting `openat(dir, "..", O_RDONLY | O_RESOLVE_BENEATH)` and requiring
/// [`crate::error::ErrorKind::NotCapable`].
#[inline]
pub fn verify_beneath_confinement() -> Result<(), OsError> {
    darwin::verify_beneath_confinement()
}

/// Internal ABI table consumed by `scripts/verify_darwin_abi.py`.
#[doc(hidden)]
#[must_use]
#[inline]
pub const fn __abi_probe_entries() -> &'static [(&'static str, i64)] {
    darwin::abi_probe_entries()
}
