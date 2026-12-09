use crate::args::{ProcessArgs, StartInfo};
use crate::error::OsError;
use crate::imp::active;

/// Portable OS clock selector with identical semantics across Linux and Darwin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClockId {
    /// Monotonic nanoseconds pausing across system sleep (`CLOCK_MONOTONIC` on Linux,
    /// `CLOCK_UPTIME_RAW` on Darwin).
    Monotonic,
    /// Monotonic nanoseconds including time spent suspended (`CLOCK_BOOTTIME` on Linux,
    /// `CLOCK_MONOTONIC_RAW` on Darwin).
    Boot,
    /// Unix epoch wall time; may jump across NTP adjustments (`CLOCK_REALTIME`).
    Wall,
}

/// Reads the specified [`ClockId`] as nanoseconds.
#[inline]
pub fn now_nanos(clock: ClockId) -> Result<u64, OsError> {
    active::clock_now_nanos(clock)
}

/// Reads Unix epoch wall-clock `(secs, subsec_nanos)` from [`ClockId::Wall`].
#[inline]
pub fn wall_clock() -> Result<(i64, u32), OsError> {
    active::clock_wall()
}

/// Reusable clock source handle (vDSO-accelerated on Linux, `clock_gettime_nsec_np` on Darwin).
#[derive(Debug, Clone, Copy)]
pub struct OsClockSource {
    inner: active::OsClockSource,
}

impl OsClockSource {
    #[must_use]
    #[inline]
    pub const fn syscall_only() -> Self {
        Self {
            inner: active::OsClockSource::syscall_only(),
        }
    }

    #[must_use]
    #[inline]
    #[allow(clippy::missing_const_for_fn)]
    pub fn from_start_info(start: StartInfo) -> Self {
        Self {
            inner: active::OsClockSource::from_start_info(start),
        }
    }

    #[must_use]
    #[inline]
    pub fn from_args(args: ProcessArgs) -> Self {
        Self::from_start_info(args.start_info())
    }

    #[must_use]
    #[inline]
    pub const fn uses_vdso(self) -> bool {
        self.inner.uses_vdso()
    }

    #[inline]
    pub fn now_nanos(self, clock: ClockId) -> Result<u64, OsError> {
        self.inner.now_nanos_os(clock)
    }

    #[inline]
    pub fn monotonic_nanos(self) -> Result<u64, OsError> {
        self.now_nanos(ClockId::Monotonic)
    }

    #[inline]
    pub fn boot_nanos(self) -> Result<u64, OsError> {
        self.now_nanos(ClockId::Boot)
    }

    #[inline]
    pub fn wall_clock(self) -> Result<(i64, u32), OsError> {
        self.inner.wall_clock_os()
    }
}
