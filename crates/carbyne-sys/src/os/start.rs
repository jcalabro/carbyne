pub use crate::args::{Args, EnvEntry, Envs, ProcessArgs, StartInfo};

use crate::error::OsError;
use crate::imp::active;
use crate::sys::Fd;

#[inline]
pub fn write_stdout(bytes: &[u8]) -> Result<usize, OsError> {
    active::os_write(Fd::STDOUT, bytes)
}

#[inline]
pub fn write_stderr(bytes: &[u8]) -> Result<usize, OsError> {
    active::os_write(Fd::STDERR, bytes)
}

#[inline]
pub fn write_stdout_all(bytes: &[u8]) -> Result<(), OsError> {
    active::os_write_all(Fd::STDOUT, bytes)
}

#[inline]
pub fn write_stderr_all(bytes: &[u8]) -> Result<(), OsError> {
    active::os_write_all(Fd::STDERR, bytes)
}

#[inline]
pub fn exit(code: i32) -> ! {
    active::os_exit(code)
}

/// Terminates the process abnormally (`abort()` on Darwin for `CrashReporter`; `exit(101)` on Linux).
#[inline]
pub fn abort() -> ! {
    active::os_abort()
}
