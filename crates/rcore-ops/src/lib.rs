#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Deterministic observability and reliability primitives (`#![forbid(unsafe_code)]`).
//!
//! Zero ambient clocks, zero ambient entropy, zero heap allocations:
//! - [`hist`]: Sub-bucketed, mergeable [`HdrHist`] (`O(1)` integer recording, exact quantiles).
//! - [`metrics`]: [`Counter`], [`Gauge`], [`Ewma`], and OpenMetrics/Prometheus text formatter.
//! - [`ratelimit`]: Deterministic [`Gcra`] and [`TokenBucket`] rate limiters (explicit `Instant`).
//! - [`backoff`]: Deterministic jittered exponential [`Backoff`] (explicit `Rng`).
//! - [`circuit`]: Deterministic 3-state [`CircuitBreaker`] (explicit `Instant`).

pub mod backoff;
pub mod circuit;
pub mod hist;
pub mod metrics;
pub mod ratelimit;

pub use backoff::{Backoff, BackoffConfig, JitterMode};
pub use circuit::{CircuitBreaker, CircuitConfig, CircuitState, CircuitStats};
pub use hist::{HdrHist, HistError, RecordedIter};
pub use metrics::{Counter, Ewma, Gauge, MetricsError, OpenMetricsWriter};
pub use ratelimit::{Gcra, RateLimitError, TokenBucket};
