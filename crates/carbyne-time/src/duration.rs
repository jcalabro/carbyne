use core::fmt;

const NANOS_PER_MICRO: u64 = 1_000;
const NANOS_PER_MILLI: u64 = 1_000_000;
const NANOS_PER_SEC: u64 = 1_000_000_000;
const NANOS_PER_MINUTE: u64 = 60 * NANOS_PER_SEC;
const NANOS_PER_HOUR: u64 = 60 * NANOS_PER_MINUTE;
const NANOS_PER_DAY: u64 = 24 * NANOS_PER_HOUR;

/// Non-negative span of time with exact nanosecond resolution (`0..=584.9` years).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Duration {
    nanos: u64,
}

const _: () = {
    assert!(size_of::<Duration>() == 8);
};

impl fmt::Debug for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Duration")
            .field("secs", &self.as_secs())
            .field("subsec_nanos", &self.subsec_nanos())
            .finish()
    }
}

impl Duration {
    pub const ZERO: Self = Self { nanos: 0 };
    pub const MAX: Self = Self { nanos: u64::MAX };
    pub const NANOSECOND: Self = Self { nanos: 1 };

    pub const MICROSECOND: Self = Self {
        nanos: NANOS_PER_MICRO,
    };

    pub const MILLISECOND: Self = Self {
        nanos: NANOS_PER_MILLI,
    };

    pub const SECOND: Self = Self {
        nanos: NANOS_PER_SEC,
    };

    pub const MINUTE: Self = Self {
        nanos: NANOS_PER_MINUTE,
    };

    pub const HOUR: Self = Self {
        nanos: NANOS_PER_HOUR,
    };

    pub const DAY: Self = Self {
        nanos: NANOS_PER_DAY,
    };

    #[must_use]
    #[inline]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self { nanos }
    }

    #[must_use]
    #[inline]
    pub const fn from_micros(micros: u64) -> Option<Self> {
        match micros.checked_mul(NANOS_PER_MICRO) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_micros_saturating(micros: u64) -> Self {
        Self {
            nanos: micros.saturating_mul(NANOS_PER_MICRO),
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_millis(millis: u64) -> Option<Self> {
        match millis.checked_mul(NANOS_PER_MILLI) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_millis_saturating(millis: u64) -> Self {
        Self {
            nanos: millis.saturating_mul(NANOS_PER_MILLI),
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_secs(secs: u64) -> Option<Self> {
        match secs.checked_mul(NANOS_PER_SEC) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_secs_saturating(secs: u64) -> Self {
        Self {
            nanos: secs.saturating_mul(NANOS_PER_SEC),
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_secs_nanos(secs: u64, subsec_nanos: u32) -> Option<Self> {
        let Some(base) = secs.checked_mul(NANOS_PER_SEC) else {
            return None;
        };

        let Some(nanos) = base.checked_add(subsec_nanos as u64) else {
            return None;
        };

        Some(Self { nanos })
    }

    #[must_use]
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.nanos == 0
    }

    #[must_use]
    #[inline]
    pub const fn as_nanos(self) -> u64 {
        self.nanos
    }

    #[must_use]
    #[inline]
    pub const fn as_micros(self) -> u64 {
        self.nanos / NANOS_PER_MICRO
    }

    #[must_use]
    #[inline]
    pub const fn as_millis(self) -> u64 {
        self.nanos / NANOS_PER_MILLI
    }

    #[must_use]
    #[inline]
    pub const fn as_secs(self) -> u64 {
        self.nanos / NANOS_PER_SEC
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn subsec_nanos(self) -> u32 {
        (self.nanos % NANOS_PER_SEC) as u32
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn subsec_micros(self) -> u32 {
        ((self.nanos % NANOS_PER_SEC) / NANOS_PER_MICRO) as u32
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn subsec_millis(self) -> u32 {
        ((self.nanos % NANOS_PER_SEC) / NANOS_PER_MILLI) as u32
    }

    #[must_use]
    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.nanos.checked_add(rhs.nanos) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self {
            nanos: self.nanos.saturating_add(rhs.nanos),
        }
    }

    #[must_use]
    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.nanos.checked_sub(rhs.nanos) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            nanos: self.nanos.saturating_sub(rhs.nanos),
        }
    }

    #[must_use]
    #[inline]
    pub const fn abs_diff(self, other: Self) -> Self {
        Self {
            nanos: self.nanos.abs_diff(other.nanos),
        }
    }

    #[must_use]
    #[inline]
    pub const fn checked_mul(self, rhs: u64) -> Option<Self> {
        match self.nanos.checked_mul(rhs) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn saturating_mul(self, rhs: u64) -> Self {
        Self {
            nanos: self.nanos.saturating_mul(rhs),
        }
    }

    #[must_use]
    #[inline]
    pub const fn checked_div(self, rhs: u64) -> Option<Self> {
        match self.nanos.checked_div(rhs) {
            Some(nanos) => Some(Self { nanos }),
            None => None,
        }
    }
}
