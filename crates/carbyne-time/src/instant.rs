use core::fmt;

use super::Duration;

const NANOS_PER_SEC_U32: u32 = 1_000_000_000;
const NANOS_PER_SEC_U64: u64 = 1_000_000_000;
const NANOS_PER_SEC_I128: i128 = 1_000_000_000;

/// Monotonic point in time (`u64` nanoseconds relative to an opaque epoch).
///
/// Never represents wall-clock time and cannot be converted to or from [`UnixTimestamp`].
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant {
    nanos: u64,
}

const _: () = {
    assert!(size_of::<Instant>() == 8);
};

impl fmt::Debug for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Instant").field(&self.nanos).finish()
    }
}

impl Instant {
    pub const EPOCH: Self = Self { nanos: 0 };
    pub const MAX: Self = Self { nanos: u64::MAX };

    #[must_use]
    #[inline]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self { nanos }
    }

    #[must_use]
    #[inline]
    pub const fn as_nanos(self) -> u64 {
        self.nanos
    }

    #[must_use]
    #[inline]
    pub const fn checked_add(self, dur: Duration) -> Option<Self> {
        match self.nanos.checked_add(dur.as_nanos()) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_add(self, dur: Duration) -> Self {
        Self {
            nanos: self.nanos.saturating_add(dur.as_nanos()),
        }
    }

    #[must_use]
    #[inline]
    pub const fn checked_sub(self, dur: Duration) -> Option<Self> {
        match self.nanos.checked_sub(dur.as_nanos()) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_sub(self, dur: Duration) -> Self {
        Self {
            nanos: self.nanos.saturating_sub(dur.as_nanos()),
        }
    }

    #[must_use]
    #[inline]
    pub const fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        match self.nanos.checked_sub(earlier.nanos) {
            Some(nanos) => Some(Duration::from_nanos(nanos)),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.nanos.saturating_sub(earlier.nanos))
    }

    #[must_use]
    #[inline]
    pub const fn abs_diff(self, other: Self) -> Duration {
        Duration::from_nanos(self.nanos.abs_diff(other.nanos))
    }

    #[must_use]
    #[inline]
    pub const fn deadline_after(self, timeout: Duration) -> Option<Deadline> {
        Deadline::after(self, timeout)
    }
}

/// Monotonic point in time by which an operation must complete.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline {
    at: Instant,
}

const _: () = {
    assert!(size_of::<Deadline>() == 8);
};

impl fmt::Debug for Deadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Deadline")
            .field(&self.at.as_nanos())
            .finish()
    }
}

impl Deadline {
    pub const IMMEDIATE: Self = Self { at: Instant::EPOCH };
    pub const NEVER: Self = Self { at: Instant::MAX };

    #[must_use]
    #[inline]
    pub const fn at(instant: Instant) -> Self {
        Self { at: instant }
    }

    #[must_use]
    #[inline]
    pub const fn after(now: Instant, timeout: Duration) -> Option<Self> {
        match now.checked_add(timeout) {
            Some(at) => Some(Self { at }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn after_saturating(now: Instant, timeout: Duration) -> Self {
        Self {
            at: now.saturating_add(timeout),
        }
    }

    #[must_use]
    #[inline]
    pub const fn instant(self) -> Instant {
        self.at
    }

    #[must_use]
    #[inline]
    pub const fn is_expired(self, now: Instant) -> bool {
        now.as_nanos() >= self.at.as_nanos()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(self, now: Instant) -> Duration {
        self.at.saturating_duration_since(now)
    }

    #[must_use]
    #[inline]
    pub const fn checked_remaining(self, now: Instant) -> Option<Duration> {
        self.at.checked_duration_since(now)
    }

    #[must_use]
    #[inline]
    pub const fn overdue(self, now: Instant) -> Duration {
        now.saturating_duration_since(self.at)
    }
}

/// Wall-clock timestamp relative to `1970-01-01T00:00:00Z` for logs, headers, and metadata.
///
/// Always normalized with `0 <= subsec_nanos < 1_000_000_000` where the represented instant is
/// `secs + subsec_nanos * 10^-9` (matching POSIX `timespec` and preserving chronological `Ord`
/// across negative timestamps). Never use `UnixTimestamp` for timeouts or interval arithmetic.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTimestamp {
    secs: i64,
    subsec_nanos: u32,
}

impl fmt::Debug for UnixTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixTimestamp")
            .field("secs", &self.secs)
            .field("subsec_nanos", &self.subsec_nanos)
            .finish()
    }
}

impl UnixTimestamp {
    pub const UNIX_EPOCH: Self = Self {
        secs: 0,
        subsec_nanos: 0,
    };

    #[must_use]
    #[inline]
    pub const fn from_secs(secs: i64) -> Self {
        Self {
            secs,
            subsec_nanos: 0,
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_secs_nanos(secs: i64, subsec_nanos: u32) -> Option<Self> {
        if subsec_nanos >= NANOS_PER_SEC_U32 {
            return None;
        }

        Some(Self { secs, subsec_nanos })
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub const fn from_millis(millis: i64) -> Self {
        let secs = millis.div_euclid(1_000);
        let rem_ms = millis.rem_euclid(1_000) as u32;
        Self {
            secs,
            subsec_nanos: rem_ms * 1_000_000,
        }
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    pub const fn from_unix_nanos(nanos: u64) -> Self {
        let secs = (nanos / NANOS_PER_SEC_U64) as i64;
        let subsec_nanos = (nanos % NANOS_PER_SEC_U64) as u32;
        Self { secs, subsec_nanos }
    }

    #[must_use]
    #[inline]
    pub const fn secs(self) -> i64 {
        self.secs
    }

    #[must_use]
    #[inline]
    pub const fn subsec_nanos(self) -> u32 {
        self.subsec_nanos
    }

    #[must_use]
    #[inline]
    pub const fn as_nanos_i128(self) -> i128 {
        (self.secs as i128) * NANOS_PER_SEC_I128 + (self.subsec_nanos as i128)
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    pub const fn checked_add(self, dur: Duration) -> Option<Self> {
        let add_secs = dur.as_secs() as i64;
        let add_nanos = dur.subsec_nanos();

        let sum_nanos = self.subsec_nanos + add_nanos;
        let (carry, subsec_nanos) = if sum_nanos >= NANOS_PER_SEC_U32 {
            (1i64, sum_nanos - NANOS_PER_SEC_U32)
        } else {
            (0i64, sum_nanos)
        };

        let Some(s1) = self.secs.checked_add(add_secs) else {
            return None;
        };

        let Some(secs) = s1.checked_add(carry) else {
            return None;
        };

        Some(Self { secs, subsec_nanos })
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    pub const fn checked_sub(self, dur: Duration) -> Option<Self> {
        let sub_secs = dur.as_secs() as i64;
        let sub_nanos = dur.subsec_nanos();

        let (borrow, subsec_nanos) = if self.subsec_nanos >= sub_nanos {
            (0i64, self.subsec_nanos - sub_nanos)
        } else {
            (1i64, self.subsec_nanos + NANOS_PER_SEC_U32 - sub_nanos)
        };

        let Some(s1) = self.secs.checked_sub(sub_secs) else {
            return None;
        };

        let Some(secs) = s1.checked_sub(borrow) else {
            return None;
        };

        Some(Self { secs, subsec_nanos })
    }

    #[must_use]
    #[inline]
    pub const fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        let diff = self.as_nanos_i128() - earlier.as_nanos_i128();
        if diff < 0 || diff > (u64::MAX as i128) {
            return None;
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(Duration::from_nanos(diff as u64))
    }
}
