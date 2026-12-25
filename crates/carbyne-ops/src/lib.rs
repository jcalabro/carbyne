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
//! - [`metrics`]: [`Registry`] of per-shard counters, gauges, and histograms.
//! - [`semconv`]: the metrics carbyne's own clients and servers report.
//! - [`exposition`]: Prometheus text and `OpenMetrics` output of a registry.
//! - [`trace`]: W3C trace context, sampling, and per-shard [`SpanRecord`]s.
//! - [`otlp`]: metrics, spans, and log records as OpenTelemetry Protocol requests.
//! - [`hist`]: Sub-bucketed, mergeable [`HdrHist`] (`O(1)` integer recording, exact quantiles).
//! - [`ewma`]: [`Ewma`] moving average.
//! - [`ratelimit`]: Deterministic [`Gcra`] and [`TokenBucket`] rate limiters (explicit `Instant`).
//! - [`backoff`]: Deterministic jittered exponential [`Backoff`] (explicit generator).
//! - [`circuit`]: Deterministic 3-state [`CircuitBreaker`] (explicit `Instant`).

pub mod backoff;
pub mod circuit;
pub mod ewma;
pub mod exposition;
pub mod hist;
pub mod metrics;
pub mod otlp;
mod proto;
pub mod ratelimit;
pub mod semconv;
mod table;
pub mod trace;

pub use backoff::{Backoff, BackoffConfig, JitterMode};
pub use circuit::{CircuitBreaker, CircuitConfig, CircuitState, CircuitStats};
pub use ewma::Ewma;
pub use exposition::{Scrape, TextFormat};
pub use hist::{HdrHist, HistError, RecordedIter};
pub use metrics::{
    Counter, CounterId, Gauge, GaugeId, Histogram, HistogramId, LATENCY_BOUNDS, Label, MAX_SERIES,
    Registry, RegistryConfig, RegistryError, Sample, ShardTelemetry, Telemetry,
};
pub use otlp::{Attributes, LogRecord, LogsRequest, MetricsExport};
pub use ratelimit::{Gcra, LimitRejection, RateLimitError, TokenBucket};
pub use trace::{AttrValue, Sampler, SpanKind, SpanRecord, TraceConfig, TraceContext};

/// Ergonomic extension trait for carving observability structures from [`carbyne_alloc::Arena`].
pub trait ArenaOpsExt<'a> {
    fn carve_hdr_hist(&mut self, max_value: u64, sig_figs: u8) -> Result<HdrHist<'a>, HistError>;
}

impl<'a> ArenaOpsExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn carve_hdr_hist(&mut self, max_value: u64, sig_figs: u8) -> Result<HdrHist<'a>, HistError> {
        HdrHist::new_in(self, max_value, sig_figs)
    }
}
