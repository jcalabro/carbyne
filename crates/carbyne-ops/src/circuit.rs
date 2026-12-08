//! Deterministic 3-state [`CircuitBreaker`] (`Closed` -> `Open` -> `HalfOpen` -> `Closed`).
//!
//! Takes explicit [`Instant`] timestamps on every transition — 100% deterministic under `carbyne-sim`.

use carbyne_sys::invariant;
use carbyne_time::{Duration, Instant};

/// Observable state of a [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CircuitState {
    /// Normal operation; requests pass through.
    Closed,

    /// Tripped; requests are fast-failed until `cooldown` elapses.
    Open,

    /// Recovery probing; up to `half_open_max_probes` concurrent probes allowed.
    HalfOpen,
}

/// Configuration for [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CircuitConfig {
    /// Consecutive failures in `Closed` required to trip `Open` (`>= 1`).
    pub failure_threshold: u32,

    /// Consecutive successes in `HalfOpen` required to return to `Closed` (`>= 1`).
    pub success_threshold: u32,

    /// Duration to remain `Open` before transitioning to `HalfOpen`.
    pub cooldown: Duration,

    /// Maximum in-flight probe calls allowed simultaneously in `HalfOpen` (`>= 1`).
    pub half_open_max_probes: u32,
}

impl Default for CircuitConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            success_threshold: 2,
            cooldown: Duration::from_nanos(10_000_000_000),
            half_open_max_probes: 1,
        }
    }
}

/// Accounting counters for [`CircuitBreaker`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CircuitStats {
    pub allowed: u64,
    pub rejected: u64,
    pub successes: u64,
    pub failures: u64,
    pub trips_open: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InternalState {
    Closed {
        consecutive_failures: u32,
    },

    Open {
        opened_at: Instant,
    },

    HalfOpen {
        probes_in_flight: u32,
        consecutive_successes: u32,
    },
}

/// Deterministic circuit breaker with explicit [`Instant`] transitions.
#[derive(Debug, Clone, Copy)]
pub struct CircuitBreaker {
    cfg: CircuitConfig,
    state: InternalState,
    stats: CircuitStats,
}

impl CircuitBreaker {
    #[must_use]
    #[inline]
    pub fn new(mut cfg: CircuitConfig) -> Self {
        cfg.failure_threshold = cfg.failure_threshold.max(1);
        cfg.success_threshold = cfg.success_threshold.max(1);
        cfg.half_open_max_probes = cfg.half_open_max_probes.max(1);

        Self {
            cfg,
            state: InternalState::Closed {
                consecutive_failures: 0,
            },
            stats: CircuitStats::default(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn stats(&self) -> CircuitStats {
        self.stats
    }

    /// Inspects the logical state at `now` without mutating counters.
    #[must_use]
    #[inline]
    pub fn state_at(&self, now: Instant) -> CircuitState {
        match self.state {
            InternalState::Closed { .. } => CircuitState::Closed,
            InternalState::Open { opened_at } => {
                if now.saturating_duration_since(opened_at) >= self.cfg.cooldown {
                    CircuitState::HalfOpen
                } else {
                    CircuitState::Open
                }
            }
            InternalState::HalfOpen { .. } => CircuitState::HalfOpen,
        }
    }

    /// Checks whether a request is permitted at `now` (consuming a half-open probe slot if needed).
    pub fn allow_at(&mut self, now: Instant) -> bool {
        match self.state {
            InternalState::Closed { .. } => {
                self.stats.allowed = self.stats.allowed.saturating_add(1);
                true
            }
            InternalState::Open { opened_at } => {
                if now.saturating_duration_since(opened_at) >= self.cfg.cooldown {
                    self.state = InternalState::HalfOpen {
                        probes_in_flight: 1,
                        consecutive_successes: 0,
                    };

                    self.stats.allowed = self.stats.allowed.saturating_add(1);
                    true
                } else {
                    self.stats.rejected = self.stats.rejected.saturating_add(1);
                    false
                }
            }
            InternalState::HalfOpen {
                ref mut probes_in_flight,
                ..
            } => {
                if *probes_in_flight < self.cfg.half_open_max_probes {
                    *probes_in_flight += 1;
                    invariant!(*probes_in_flight <= self.cfg.half_open_max_probes);
                    self.stats.allowed = self.stats.allowed.saturating_add(1);
                    true
                } else {
                    self.stats.rejected = self.stats.rejected.saturating_add(1);
                    false
                }
            }
        }
    }

    /// Records a successful call completion at `now`.
    pub const fn record_success_at(&mut self, _now: Instant) {
        self.stats.successes = self.stats.successes.saturating_add(1);
        match self.state {
            InternalState::Closed {
                ref mut consecutive_failures,
            } => {
                *consecutive_failures = 0;
            }
            InternalState::HalfOpen {
                ref mut probes_in_flight,
                ref mut consecutive_successes,
            } => {
                *probes_in_flight = probes_in_flight.saturating_sub(1);
                *consecutive_successes = consecutive_successes.saturating_add(1);
                if *consecutive_successes >= self.cfg.success_threshold {
                    self.state = InternalState::Closed {
                        consecutive_failures: 0,
                    };
                }
            }
            InternalState::Open { .. } => {}
        }
    }

    /// Records a failed call at `now`, tripping the breaker `Open` when thresholds are exceeded.
    pub const fn record_failure_at(&mut self, now: Instant) {
        self.stats.failures = self.stats.failures.saturating_add(1);
        match self.state {
            InternalState::Closed {
                ref mut consecutive_failures,
            } => {
                *consecutive_failures = consecutive_failures.saturating_add(1);
                if *consecutive_failures >= self.cfg.failure_threshold {
                    self.state = InternalState::Open { opened_at: now };
                    self.stats.trips_open = self.stats.trips_open.saturating_add(1);
                }
            }
            InternalState::HalfOpen { .. } => {
                // Any probe failure immediately re-opens the circuit.
                self.state = InternalState::Open { opened_at: now };
                self.stats.trips_open = self.stats.trips_open.saturating_add(1);
            }
            InternalState::Open { .. } => {}
        }
    }

    /// Forces the breaker back into `Closed` state.
    #[inline]
    pub const fn reset(&mut self) {
        self.state = InternalState::Closed {
            consecutive_failures: 0,
        };
    }
}
