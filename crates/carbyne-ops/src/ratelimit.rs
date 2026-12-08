//! Deterministic rate limiters: [`Gcra`] (Generic Cell Rate Algorithm) and [`TokenBucket`].
//!
//! All methods take an explicit [`Instant`] — zero ambient clocks, 100% deterministic under `carbyne-sim`.

use core::fmt;

use carbyne_sys::invariant;
use carbyne_time::{Duration, Instant};

/// Error returned when constructing a rate limiter with invalid parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitError {
    /// Rate, emission interval, or burst capacity was zero.
    ZeroRateOrBurst,
}

impl fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rate limiter rate/interval and burst capacity must be non-zero")
    }
}

impl core::error::Error for RateLimitError {}

/// Reason a rate-limited request was rejected by [`Gcra`] or [`TokenBucket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LimitRejection {
    /// Request is temporarily throttled; retry after the given duration.
    RetryAfter(Duration),

    /// Request `cost` exceeds the limiter's maximum burst capacity and can never succeed.
    ExceedsBurst,
}

impl LimitRejection {
    /// Returns the retry-after duration if the rejection is transient, or `None` if `ExceedsBurst`.
    #[must_use]
    #[inline]
    pub const fn retry_after(self) -> Option<Duration> {
        match self {
            Self::RetryAfter(d) => Some(d),
            Self::ExceedsBurst => None,
        }
    }
}

impl fmt::Display for LimitRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RetryAfter(d) => write!(f, "rate limited; retry after {}ns", d.as_nanos()),
            Self::ExceedsBurst => f.write_str("request cost exceeds limiter burst capacity"),
        }
    }
}

impl core::error::Error for LimitRejection {}

/// Deterministic Generic Cell Rate Algorithm (GCRA / virtual scheduling leaky bucket).
///
/// Uses exact `u128` nanosecond arithmetic (zero float drift) and returns the exact
/// `retry_after: Duration` whenever a request is throttled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gcra {
    emission_interval_ns: u128,
    burst_tolerance_ns: u128,

    /// Theoretical Arrival Time (`tat`) in nanoseconds from the [`Instant`] epoch.
    tat_ns: u128,

    initialized: bool,
}

impl Gcra {
    /// Creates a [`Gcra`] limiter permitting 1 unit per `emission_interval` with up to `burst`
    /// simultaneous units (`burst >= 1`).
    pub const fn new(emission_interval: Duration, burst: u32) -> Result<Self, RateLimitError> {
        let ei = emission_interval.as_nanos() as u128;
        if ei == 0 || burst == 0 {
            return Err(RateLimitError::ZeroRateOrBurst);
        }

        let dvt = ei.saturating_mul((burst - 1) as u128);
        Ok(Self {
            emission_interval_ns: ei,
            burst_tolerance_ns: dvt,
            tat_ns: 0,
            initialized: false,
        })
    }

    /// Creates a [`Gcra`] limiter from `rate_per_sec` (`>= 1`) and `burst` (`>= 1`).
    pub const fn per_second(rate_per_sec: u64, burst: u32) -> Result<Self, RateLimitError> {
        if rate_per_sec == 0 || burst == 0 {
            return Err(RateLimitError::ZeroRateOrBurst);
        }

        let ei_ns = 1_000_000_000u64 / rate_per_sec;
        let clamped = if ei_ns == 0 { 1 } else { ei_ns };
        Self::new(Duration::from_nanos(clamped), burst)
    }

    /// Checks and consumes 1 unit at `now`. Returns `Err(LimitRejection::RetryAfter(wait))` if throttled.
    #[inline]
    pub fn check_at(&mut self, now: Instant) -> Result<(), LimitRejection> {
        self.check_n_at(now, 1)
    }

    /// Checks and consumes `cost` units at `now`.
    ///
    /// Returns `Err(LimitRejection::ExceedsBurst)` if `cost` exceeds the limiter's burst capacity,
    /// or `Err(LimitRejection::RetryAfter(wait))` if temporarily throttled.
    #[allow(clippy::cast_possible_truncation)]
    pub fn check_n_at(&mut self, now: Instant, cost: u32) -> Result<(), LimitRejection> {
        if cost == 0 {
            return Ok(());
        }

        let now_ns = u128::from(now.as_nanos());
        let increment = self.emission_interval_ns.saturating_mul(u128::from(cost));
        // Max allowed burst window is `burst * emission_interval` (i.e. `dvt + emission_interval`).
        let max_budget = self
            .burst_tolerance_ns
            .saturating_add(self.emission_interval_ns);
        if increment > max_budget {
            return Err(LimitRejection::ExceedsBurst);
        }

        let tat = if self.initialized {
            self.tat_ns.max(now_ns)
        } else {
            now_ns
        };

        let new_tat = tat.saturating_add(increment);
        let allow_at = new_tat.saturating_sub(max_budget);

        if now_ns < allow_at {
            let wait = (allow_at - now_ns).min(u128::from(u64::MAX)) as u64;
            return Err(LimitRejection::RetryAfter(Duration::from_nanos(wait)));
        }

        self.tat_ns = new_tat;
        self.initialized = true;
        invariant!(self.tat_ns >= now_ns);
        Ok(())
    }

    /// Resets the limiter state so a full burst is immediately available.
    #[inline]
    pub const fn reset(&mut self) {
        self.tat_ns = 0;
        self.initialized = false;
    }
}

/// Deterministic integer-exact [`TokenBucket`] rate limiter (explicit [`Instant`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBucket {
    rate_per_sec: u64,
    burst: u64,

    /// Scaled tokens in `10^-9` fractional units (`tokens * 1_000_000_000`).
    tokens_scaled: u128,

    last_refill: Option<Instant>,
}

const TOKEN_SCALE: u128 = 1_000_000_000;

impl TokenBucket {
    /// Creates a full [`TokenBucket`] refilling at `rate_per_sec` up to `burst`.
    pub const fn new(rate_per_sec: u64, burst: u64) -> Result<Self, RateLimitError> {
        if rate_per_sec == 0 || burst == 0 {
            return Err(RateLimitError::ZeroRateOrBurst);
        }

        Ok(Self {
            rate_per_sec,
            burst,
            tokens_scaled: (burst as u128) * TOKEN_SCALE,
            last_refill: None,
        })
    }

    #[inline]
    fn refill(&mut self, now: Instant) {
        let cap_scaled = u128::from(self.burst) * TOKEN_SCALE;
        if let Some(prev) = self.last_refill {
            let dt_ns = u128::from(now.saturating_duration_since(prev).as_nanos());
            // rate_per_sec tokens / 1e9 ns => `dt_ns * rate_per_sec` scaled tokens!
            let added = dt_ns.saturating_mul(u128::from(self.rate_per_sec));
            self.tokens_scaled = self.tokens_scaled.saturating_add(added).min(cap_scaled);
        }

        self.last_refill = Some(now);
        invariant!(self.tokens_scaled <= cap_scaled);
    }

    /// Returns whole tokens currently available at `now`.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn available_at(&mut self, now: Instant) -> u64 {
        self.refill(now);
        (self.tokens_scaled / TOKEN_SCALE) as u64
    }

    /// Attempts to acquire `cost` tokens at `now`.
    ///
    /// Returns `Err(LimitRejection::ExceedsBurst)` if `cost > burst`, or
    /// `Err(LimitRejection::RetryAfter(wait))` if insufficient tokens are currently available.
    #[allow(clippy::cast_possible_truncation)]
    pub fn try_acquire_at(&mut self, now: Instant, cost: u64) -> Result<(), LimitRejection> {
        if cost == 0 {
            return Ok(());
        }

        if cost > self.burst {
            return Err(LimitRejection::ExceedsBurst);
        }

        self.refill(now);
        let need = u128::from(cost).saturating_mul(TOKEN_SCALE);
        if self.tokens_scaled >= need {
            self.tokens_scaled -= need;
            return Ok(());
        }

        let deficit = need - self.tokens_scaled;
        let wait_ns = deficit
            .div_ceil(u128::from(self.rate_per_sec))
            .min(u128::from(u64::MAX)) as u64;
        Err(LimitRejection::RetryAfter(Duration::from_nanos(wait_ns)))
    }

    #[inline]
    pub const fn reset(&mut self) {
        self.tokens_scaled = (self.burst as u128) * TOKEN_SCALE;
        self.last_refill = None;
    }
}
