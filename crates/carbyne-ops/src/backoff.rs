//! Deterministic jittered exponential [`Backoff`] (explicit generator).
//!
//! Implements the exact AWS Architecture Blog jitter strategies (`None`, `Full`, `Equal`,
//! `Decorrelated`) using integer arithmetic — 100% seed-replayable in `carbyne-sim`.

use carbyne_rand::{RngCore, range_inclusive_u64};
use carbyne_sys::invariant;
use carbyne_time::Duration;

/// Jitter algorithm applied to exponential backoff intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum JitterMode {
    /// Deterministic exponential schedule with no randomization.
    None,

    /// Uniform in `[0, cap_delay]`.
    #[default]
    Full,

    /// Uniform in `[cap_delay / 2, cap_delay]`.
    Equal,

    /// Decorrelated jitter: `min(max, uniform(initial, prev_delay * 3))`.
    Decorrelated,
}

/// Configuration for [`Backoff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackoffConfig {
    pub initial: Duration,
    pub max: Duration,

    /// Rational growth multiplier `factor_num / factor_den` (default `2 / 1`).
    pub factor_num: u32,

    pub factor_den: u32,

    /// Optional cap on retry attempts (`None` = unlimited).
    pub max_attempts: Option<u32>,

    pub jitter: JitterMode,
}

impl Default for BackoffConfig {
    fn default() -> Self {
        Self {
            initial: Duration::from_nanos(10_000_000),
            max: Duration::from_nanos(30_000_000_000),
            factor_num: 2,
            factor_den: 1,
            max_attempts: Some(8),
            jitter: JitterMode::Full,
        }
    }
}

/// Stateful deterministic exponential backoff generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    cfg: BackoffConfig,
    attempt: u32,
    cur_cap_ns: u64,
    prev_delay_ns: u64,
}

impl Backoff {
    #[must_use]
    #[inline]
    pub fn new(mut cfg: BackoffConfig) -> Self {
        if cfg.factor_den == 0 {
            cfg.factor_den = 1;
        }

        if cfg.factor_num == 0 {
            cfg.factor_num = 1;
        }

        if cfg.max < cfg.initial {
            cfg.max = cfg.initial;
        }

        let init_ns = cfg.initial.as_nanos();
        Self {
            cfg,
            attempt: 0,
            cur_cap_ns: init_ns,
            prev_delay_ns: init_ns,
        }
    }

    #[must_use]
    #[inline]
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    #[inline]
    pub const fn reset(&mut self) {
        self.attempt = 0;
        self.cur_cap_ns = self.cfg.initial.as_nanos();
        self.prev_delay_ns = self.cfg.initial.as_nanos();
    }

    /// Computes the next backoff delay using explicit `rng`, returning `None` if `max_attempts` is reached.
    #[allow(clippy::cast_possible_truncation)]
    pub fn next_delay<R: RngCore + ?Sized>(&mut self, rng: &mut R) -> Option<Duration> {
        if let Some(limit) = self.cfg.max_attempts
            && self.attempt >= limit
        {
            return None;
        }

        let max_ns = self.cfg.max.as_nanos();
        let init_ns = self.cfg.initial.as_nanos();
        let cap = self.cur_cap_ns.min(max_ns);

        let delay_ns = match self.cfg.jitter {
            JitterMode::None => cap,
            JitterMode::Full => range_inclusive_u64(rng, 0, cap).unwrap_or(0),
            JitterMode::Equal => {
                let half = cap / 2;
                let extra = range_inclusive_u64(rng, 0, cap - half).unwrap_or(0);
                half.saturating_add(extra)
            }
            JitterMode::Decorrelated => {
                let upper = self.prev_delay_ns.saturating_mul(3).max(init_ns);
                let raw = range_inclusive_u64(rng, init_ns, upper).unwrap_or(init_ns);
                raw.min(max_ns)
            }
        };

        invariant!(delay_ns <= max_ns);
        self.prev_delay_ns = delay_ns;
        self.attempt = self.attempt.saturating_add(1);

        // Advance exponential cap for next attempt using u128 to prevent overflow.
        let next_cap = ((u128::from(self.cur_cap_ns) * u128::from(self.cfg.factor_num))
            / u128::from(self.cfg.factor_den))
        .min(u128::from(max_ns)) as u64;
        self.cur_cap_ns = next_cap.max(init_ns);

        Some(Duration::from_nanos(delay_ns))
    }
}
