use core::cell::Cell;
use core::fmt;

use carbyne_sys::os::time::{ClockId, OsClockSource};
use carbyne_sys::{OsError, ProcessArgs, StartInfo};

use super::{Duration, Instant, UnixTimestamp};

/// Explicit clock capability passed to timers, protocols, tracers, and runtimes.
///
/// Keeping time behind `Clock` prevents deep library code from reading ambient host clocks,
/// allowing production workloads ([`OsClock`]) and deterministic simulations ([`ManualClock`])
/// to execute identical code paths.
pub trait Clock {
    fn now(&self) -> Instant;
    fn unix_now(&self) -> UnixTimestamp;
}

impl<C: Clock + ?Sized> Clock for &C {
    #[inline]
    fn now(&self) -> Instant {
        (**self).now()
    }

    #[inline]
    fn unix_now(&self) -> UnixTimestamp {
        (**self).unix_now()
    }
}

/// Host operating-system clock backed by Linux vDSO `clock_gettime` (with automatic fallback
/// to direct `SYS_CLOCK_GETTIME` when `AT_SYSINFO_EHDR` is absent).
#[derive(Clone, Copy)]
pub struct OsClock {
    source: OsClockSource,
}

impl fmt::Debug for OsClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsClock")
            .field("uses_vdso", &self.uses_vdso())
            .finish()
    }
}

impl OsClock {
    /// Constructs an `OsClock` from `StartInfo`, enabling the Linux vDSO fast path when available.
    #[must_use]
    pub fn from_start_info(start: StartInfo) -> Self {
        Self {
            source: OsClockSource::from_start_info(start),
        }
    }

    /// Constructs an `OsClock` from `ProcessArgs`, enabling the Linux vDSO fast path
    /// when the kernel provides `AT_SYSINFO_EHDR`.
    #[must_use]
    pub fn from_args(args: ProcessArgs) -> Self {
        Self::from_start_info(args.start_info())
    }

    /// Constructs an `OsClock` that always issues direct OS clock calls without vDSO resolution.
    #[must_use]
    pub const fn syscall_only() -> Self {
        Self {
            source: OsClockSource::syscall_only(),
        }
    }

    /// Returns `true` when this clock resolved the kernel vDSO fast path.
    #[must_use]
    pub const fn uses_vdso(&self) -> bool {
        self.source.uses_vdso()
    }

    /// Reads the specified [`ClockId`] as nanoseconds from its origin epoch.
    pub fn try_now_clock(&self, clock: ClockId) -> Result<Instant, OsError> {
        self.source.now_nanos(clock).map(Instant::from_nanos)
    }

    /// Reads the monotonic host clock (`ClockId::Monotonic`, pausing during suspend).
    pub fn try_now(&self) -> Result<Instant, OsError> {
        self.try_now_clock(ClockId::Monotonic)
    }

    /// Reads the boot monotonic clock (`ClockId::Boot`, advancing during suspend).
    pub fn try_boot_now(&self) -> Result<Instant, OsError> {
        self.try_now_clock(ClockId::Boot)
    }

    /// Reads the wall-clock host time (`ClockId::Wall`), surfacing any kernel error explicitly.
    pub fn try_unix_now(&self) -> Result<UnixTimestamp, OsError> {
        let (secs, subsec_nanos) = self.source.wall_clock()?;
        UnixTimestamp::from_secs_nanos(secs, subsec_nanos).ok_or_else(OsError::invalid_input)
    }
}

impl Clock for OsClock {
    #[inline]
    fn now(&self) -> Instant {
        self.try_now().unwrap_or(Instant::EPOCH)
    }

    #[inline]
    fn unix_now(&self) -> UnixTimestamp {
        self.try_unix_now().unwrap_or(UnixTimestamp::UNIX_EPOCH)
    }
}

/// Deterministic, single-threaded virtual clock for tests and simulation.
///
/// Monotonic time never moves backward; wall-clock time advances alongside monotonic time
/// and may also be stepped independently via [`ManualClock::set_unix_now`] to simulate NTP jumps.
pub struct ManualClock {
    now: Cell<Instant>,
    unix_now: Cell<UnixTimestamp>,
}

impl fmt::Debug for ManualClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualClock")
            .field("now", &self.now.get())
            .field("unix_now", &self.unix_now.get())
            .finish()
    }
}

impl ManualClock {
    #[must_use]
    pub const fn new(start: Instant, unix_start: UnixTimestamp) -> Self {
        Self {
            now: Cell::new(start),
            unix_now: Cell::new(unix_start),
        }
    }

    #[must_use]
    pub const fn at_epoch() -> Self {
        Self::new(Instant::EPOCH, UnixTimestamp::UNIX_EPOCH)
    }

    /// Advances both monotonic and wall-clock time by `delta`.
    /// Returns `None` without mutating either clock if monotonic time would overflow.
    pub fn advance(&self, delta: Duration) -> Option<Instant> {
        let next_mono = self.now.get().checked_add(delta)?;
        let next_unix = self.unix_now.get().checked_add(delta)?;
        self.now.set(next_mono);
        self.unix_now.set(next_unix);
        Some(next_mono)
    }

    /// Advances monotonic time forward to `target`, also advancing wall-clock time by the delta.
    /// Returns `None` without mutating if `target` is earlier than the current monotonic instant
    /// or wall-clock addition would overflow.
    pub fn advance_to(&self, target: Instant) -> Option<Duration> {
        let delta = target.checked_duration_since(self.now.get())?;
        let next_unix = self.unix_now.get().checked_add(delta)?;
        self.now.set(target);
        self.unix_now.set(next_unix);
        Some(delta)
    }

    /// Sets the wall-clock timestamp independently (allowing forward or backward NTP jumps).
    pub fn set_unix_now(&self, ts: UnixTimestamp) {
        self.unix_now.set(ts);
    }
}

impl Clock for ManualClock {
    #[inline]
    fn now(&self) -> Instant {
        self.now.get()
    }

    #[inline]
    fn unix_now(&self) -> UnixTimestamp {
        self.unix_now.get()
    }
}
