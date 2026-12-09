pub use crate::signal::{Signal, SignalInfo, SignalSet};

use crate::error::OsError;
use crate::imp::active;

/// Sends `signal` to process `pid`.
#[inline]
pub fn send_to_process(pid: u32, signal: Signal) -> Result<(), OsError> {
    active::signal_send_pid(pid, signal)
}

/// Sends `signal` to the calling process.
#[inline]
pub fn send_to_self(signal: Signal) -> Result<(), OsError> {
    active::signal_send_self(signal)
}
