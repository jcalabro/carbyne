pub use crate::process::{CStrPtr, ChildExitStatus};

use crate::error::{ErrorKind, OsError};
use crate::imp::active;
use crate::signal::Signal;

/// Move-only, single-reap handle to an OS child process.
///
/// Wraps a `pidfd` on Linux and a `(pid, reaped)` state machine on Darwin. Because `try_wait`,
/// `wait`, and `Drop` take `&mut self` and mark the child reaped as soon as it is harvested,
/// `send_signal(&self)` returns [`ErrorKind::NotFound`] once reaped and can never target a
/// recycled PID.
#[derive(Debug)]
pub struct ProcessHandle {
    inner: active::ProcessHandleInner,
    reaped: bool,
}

impl ProcessHandle {
    /// Returns the OS process identifier of the child.
    #[must_use]
    #[inline]
    pub const fn pid(&self) -> u32 {
        self.inner.pid()
    }

    /// Returns `true` if the child process has already been reaped.
    #[must_use]
    #[inline]
    pub const fn is_reaped(&self) -> bool {
        self.reaped
    }

    /// Sends `signal` to the child process if it has not yet been reaped.
    #[inline]
    pub fn send_signal(&self, signal: Signal) -> Result<(), OsError> {
        if self.reaped {
            return Err(OsError::from_carbyne(ErrorKind::NotFound));
        }

        self.inner.send_signal(signal)
    }

    /// Non-blocking poll for child exit. Returns `Ok(Some(status))` once and marks the handle reaped.
    pub fn try_wait(&mut self) -> Result<Option<ChildExitStatus>, OsError> {
        if self.reaped {
            return Err(OsError::from_carbyne(ErrorKind::NotFound));
        }

        match self.inner.try_wait()? {
            Some(status) => {
                self.reaped = true;
                Ok(Some(status))
            }
            None => Ok(None),
        }
    }

    /// Blocks until the child process exits and reaps it once.
    pub fn wait(&mut self) -> Result<ChildExitStatus, OsError> {
        if self.reaped {
            return Err(OsError::from_carbyne(ErrorKind::NotFound));
        }

        let status = self.inner.wait()?;
        self.reaped = true;
        Ok(status)
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    #[inline]
    pub(crate) const fn from_linux(pid: u32, pidfd: crate::sys::Fd) -> Self {
        Self {
            inner: active::ProcessHandleInner::new(pid, pidfd),
            reaped: false,
        }
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    #[inline]
    pub(crate) const fn linux_pidfd(&self) -> crate::sys::Fd {
        self.inner.pidfd()
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.inner.try_wait();
            self.reaped = true;
        }

        self.inner.close_handle();
    }
}

/// Returns the calling process identifier (`getpid`).
#[must_use]
#[inline]
pub fn current_pid() -> u32 {
    active::process_current_pid()
}

/// Returns the parent process identifier (`getppid`).
#[must_use]
#[inline]
pub fn parent_pid() -> u32 {
    active::process_parent_pid()
}
