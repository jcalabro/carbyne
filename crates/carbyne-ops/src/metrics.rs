//! Metrics primitives ([`Counter`], [`Gauge`], [`Ewma`]) and `OpenMetrics` 1.0 / Prometheus
//! text exposition formatter into [`carbyne_bytes::ByteBuf`].

use core::fmt::{self, Write as _};

use carbyne_bytes::ByteBuf;
use carbyne_time::{Duration, Instant};

use crate::hist::HdrHist;

/// Error returned by [`OpenMetricsWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricsError {
    /// Metric name failed Prometheus/OpenMetrics syntax `[a-zA-Z_:][a-zA-Z0-9_:]*`.
    InvalidMetricName,

    /// Label name failed `[a-zA-Z_][a-zA-Z0-9_]*`.
    InvalidLabelName,

    /// Output [`ByteBuf`] lacked capacity.
    OutputTooSmall,
}

impl fmt::Display for MetricsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetricName => f.write_str("invalid OpenMetrics metric name"),
            Self::InvalidLabelName => f.write_str("invalid OpenMetrics label name"),
            Self::OutputTooSmall => f.write_str("output ByteBuf too small for metrics"),
        }
    }
}

/// Monotonic 64-bit unsigned counter.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Counter(u64);

impl Counter {
    #[must_use]
    #[inline]
    pub const fn new(initial: u64) -> Self {
        Self(initial)
    }

    #[inline]
    pub const fn inc(&mut self) {
        self.0 = self.0.saturating_add(1);
    }

    #[inline]
    pub const fn add(&mut self, delta: u64) {
        self.0 = self.0.saturating_add(delta);
    }

    #[must_use]
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn reset(&mut self) {
        self.0 = 0;
    }
}

/// Signed 64-bit point-in-time gauge.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Gauge(i64);

impl Gauge {
    #[must_use]
    #[inline]
    pub const fn new(initial: i64) -> Self {
        Self(initial)
    }

    #[inline]
    pub const fn set(&mut self, val: i64) {
        self.0 = val;
    }

    #[inline]
    pub const fn inc(&mut self) {
        self.0 = self.0.saturating_add(1);
    }

    #[inline]
    pub const fn dec(&mut self) {
        self.0 = self.0.saturating_sub(1);
    }

    #[inline]
    pub const fn add(&mut self, delta: i64) {
        self.0 = self.0.saturating_add(delta);
    }

    #[inline]
    pub const fn sub(&mut self, delta: i64) {
        self.0 = self.0.saturating_sub(delta);
    }

    #[must_use]
    #[inline]
    pub const fn get(self) -> i64 {
        self.0
    }
}

/// Deterministic Exponentially Weighted Moving Average (zero ambient clock).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ewma {
    alpha: f64,
    value: f64,
    initialized: bool,
    last_update: Option<Instant>,
}

impl Ewma {
    /// Creates an [`Ewma`] with fixed smoothing factor `alpha` clamped to `(0.0, 1.0]`.
    ///
    /// Non-finite (`NaN`, `±∞`) or non-positive values are clamped to `0.001`.
    #[must_use]
    #[inline]
    pub const fn new(alpha: f64) -> Self {
        let clamped = if !alpha.is_finite() || alpha <= 0.0 {
            0.001
        } else if alpha > 1.0 {
            1.0
        } else {
            alpha
        };

        Self {
            alpha: clamped,
            value: 0.0,
            initialized: false,
            last_update: None,
        }
    }

    /// Updates with a new fixed-step observation.
    #[inline]
    #[allow(clippy::suboptimal_flops)]
    pub fn update(&mut self, sample: f64) -> f64 {
        if self.initialized {
            self.value = self.alpha * sample + (1.0 - self.alpha) * self.value;
        } else {
            self.value = sample;
            self.initialized = true;
        }

        self.value
    }

    /// Time-aware update using explicit `now` and decay `window` (approximates `1 - exp(-dt/window)`
    /// cleanly via Padé `dt / (dt + window)` without requiring transcendental math).
    #[inline]
    #[allow(clippy::cast_precision_loss, clippy::suboptimal_flops)]
    pub fn update_at(&mut self, sample: f64, now: Instant, window: Duration) -> f64 {
        if !self.initialized {
            self.value = sample;
            self.initialized = true;
            self.last_update = Some(now);
            return self.value;
        }

        let dt_ns = self
            .last_update
            .map_or(0, |prev| now.saturating_duration_since(prev).as_nanos());
        self.last_update = Some(now);
        let win_ns = window.as_nanos().max(1);
        let w = (dt_ns as f64) / ((dt_ns as f64) + (win_ns as f64));
        self.value = w * sample + (1.0 - w) * self.value;
        self.value
    }

    #[must_use]
    #[inline]
    pub const fn get(&self) -> f64 {
        self.value
    }

    #[must_use]
    #[inline]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    #[inline]
    pub const fn reset(&mut self) {
        self.value = 0.0;
        self.initialized = false;
        self.last_update = None;
    }
}

// =============================================================================
// OpenMetrics 1.0 / Prometheus Text Exposition Formatter
// =============================================================================

#[inline]
fn valid_metric_name(name: &str) -> bool {
    let mut iter = name.bytes();
    let Some(first) = iter.next() else {
        return false;
    };

    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return false;
    }

    iter.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

#[inline]
fn valid_label_name(name: &str) -> bool {
    let mut iter = name.bytes();
    let Some(first) = iter.next() else {
        return false;
    };

    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }

    iter.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn write_escaped(out: &mut ByteBuf<'_>, s: &str, escape_quote: bool) -> Result<(), MetricsError> {
    for b in s.bytes() {
        match b {
            b'\\' => {
                let _ = out
                    .put_slice(b"\\\\")
                    .map_err(|_| MetricsError::OutputTooSmall)?;
            }
            b'\n' => {
                let _ = out
                    .put_slice(b"\\n")
                    .map_err(|_| MetricsError::OutputTooSmall)?;
            }
            b'"' if escape_quote => {
                let _ = out
                    .put_slice(b"\\\"")
                    .map_err(|_| MetricsError::OutputTooSmall)?;
            }
            _ => {
                out.put_u8(b).map_err(|_| MetricsError::OutputTooSmall)?;
            }
        }
    }

    Ok(())
}

fn write_labels(
    out: &mut ByteBuf<'_>,
    labels: &[(&str, &str)],
    extra_le: Option<&str>,
) -> Result<(), MetricsError> {
    if labels.is_empty() && extra_le.is_none() {
        return Ok(());
    }

    out.put_u8(b'{').map_err(|_| MetricsError::OutputTooSmall)?;
    let mut first = true;
    for &(k, v) in labels {
        if !valid_label_name(k) {
            return Err(MetricsError::InvalidLabelName);
        }

        if !first {
            out.put_u8(b',').map_err(|_| MetricsError::OutputTooSmall)?;
        }

        first = false;
        let _ = out
            .put_slice(k.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        let _ = out
            .put_slice(b"=\"")
            .map_err(|_| MetricsError::OutputTooSmall)?;
        write_escaped(out, v, true)?;
        out.put_u8(b'"').map_err(|_| MetricsError::OutputTooSmall)?;
    }

    if let Some(le) = extra_le {
        if !first {
            out.put_u8(b',').map_err(|_| MetricsError::OutputTooSmall)?;
        }

        let _ = out
            .put_slice(b"le=\"")
            .map_err(|_| MetricsError::OutputTooSmall)?;
        let _ = out
            .put_slice(le.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        out.put_u8(b'"').map_err(|_| MetricsError::OutputTooSmall)?;
    }

    out.put_u8(b'}').map_err(|_| MetricsError::OutputTooSmall)?;
    Ok(())
}

/// Typed `OpenMetrics` 1.0 / Prometheus metric family type for `# TYPE` headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricType {
    Counter,
    Gauge,
    Histogram,
    Summary,
    Untyped,
}

impl MetricType {
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
            Self::Summary => "summary",
            Self::Untyped => "untyped",
        }
    }
}

/// Zero-allocation `OpenMetrics` 1.0 / Prometheus text exposition writer into [`ByteBuf`].
#[derive(Debug)]
pub struct OpenMetricsWriter<'a, 'b> {
    out: &'a mut ByteBuf<'b>,
}

impl<'a, 'b> OpenMetricsWriter<'a, 'b> {
    #[must_use]
    #[inline]
    pub const fn new(out: &'a mut ByteBuf<'b>) -> Self {
        Self { out }
    }

    /// Emits `# HELP <name> <help>\n# TYPE <name> <ty>\n`.
    pub fn write_header(
        &mut self,
        name: &str,
        ty: MetricType,
        help: &str,
    ) -> Result<(), MetricsError> {
        if !valid_metric_name(name) {
            return Err(MetricsError::InvalidMetricName);
        }

        let _ = self
            .out
            .put_slice(b"# HELP ")
            .map_err(|_| MetricsError::OutputTooSmall)?;
        let _ = self
            .out
            .put_slice(name.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        self.out
            .put_u8(b' ')
            .map_err(|_| MetricsError::OutputTooSmall)?;
        write_escaped(self.out, help, false)?;
        let _ = self
            .out
            .put_slice(b"\n# TYPE ")
            .map_err(|_| MetricsError::OutputTooSmall)?;
        let _ = self
            .out
            .put_slice(name.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        self.out
            .put_u8(b' ')
            .map_err(|_| MetricsError::OutputTooSmall)?;
        let _ = self
            .out
            .put_slice(ty.as_str().as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        self.out
            .put_u8(b'\n')
            .map_err(|_| MetricsError::OutputTooSmall)?;
        Ok(())
    }

    /// Emits a counter sample (`<name>{labels} <value>\n`).
    pub fn write_counter(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        counter: Counter,
    ) -> Result<(), MetricsError> {
        if !valid_metric_name(name) {
            return Err(MetricsError::InvalidMetricName);
        }

        let _ = self
            .out
            .put_slice(name.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        write_labels(self.out, labels, None)?;
        writeln!(self.out, " {}", counter.get()).map_err(|_| MetricsError::OutputTooSmall)
    }

    /// Emits a gauge sample (`<name>{labels} <value>\n`).
    pub fn write_gauge(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        gauge: Gauge,
    ) -> Result<(), MetricsError> {
        if !valid_metric_name(name) {
            return Err(MetricsError::InvalidMetricName);
        }

        let _ = self
            .out
            .put_slice(name.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        write_labels(self.out, labels, None)?;
        writeln!(self.out, " {}", gauge.get()).map_err(|_| MetricsError::OutputTooSmall)
    }

    /// Emits a full `OpenMetrics` histogram family (`_bucket`, `_sum`, `_count`) from an [`HdrHist`].
    ///
    /// When `bucket_bounds` is sorted non-decreasing (the standard `OpenMetrics` convention), cumulative
    /// bucket counts are computed in a single linear `O(buckets + bounds)` sweep rather than rescanning
    /// from bucket 0 for every bound.
    pub fn write_hdr_histogram(
        &mut self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
        hist: &HdrHist<'_>,
        bucket_bounds: &[u64],
    ) -> Result<(), MetricsError> {
        self.write_header(name, MetricType::Histogram, help)?;
        let mut num_buf = [0u8; 24];
        let mut cursor_idx = 0usize;
        let mut cursor_acc = 0u64;
        let mut prev_bound = 0u64;
        let mut monotonic = true;

        for (i, &bound) in bucket_bounds.iter().enumerate() {
            if i > 0 && bound < prev_bound {
                monotonic = false;
            }

            prev_bound = bound;
            let count = if monotonic {
                hist.advance_count_le(bound, &mut cursor_idx, &mut cursor_acc)
            } else {
                hist.count_le(bound)
            };

            let le_str = fmt_u64_stack(bound, &mut num_buf);
            let _ = self
                .out
                .put_slice(name.as_bytes())
                .map_err(|_| MetricsError::OutputTooSmall)?;
            let _ = self
                .out
                .put_slice(b"_bucket")
                .map_err(|_| MetricsError::OutputTooSmall)?;
            write_labels(self.out, labels, Some(le_str))?;
            writeln!(self.out, " {count}").map_err(|_| MetricsError::OutputTooSmall)?;
        }

        // +Inf bucket
        let _ = self
            .out
            .put_slice(name.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        let _ = self
            .out
            .put_slice(b"_bucket")
            .map_err(|_| MetricsError::OutputTooSmall)?;
        write_labels(self.out, labels, Some("+Inf"))?;
        writeln!(self.out, " {}", hist.total_count()).map_err(|_| MetricsError::OutputTooSmall)?;

        // _sum and _count
        let _ = self
            .out
            .put_slice(name.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        let _ = self
            .out
            .put_slice(b"_sum")
            .map_err(|_| MetricsError::OutputTooSmall)?;
        write_labels(self.out, labels, None)?;
        writeln!(self.out, " {}", hist.sum()).map_err(|_| MetricsError::OutputTooSmall)?;

        let _ = self
            .out
            .put_slice(name.as_bytes())
            .map_err(|_| MetricsError::OutputTooSmall)?;
        let _ = self
            .out
            .put_slice(b"_count")
            .map_err(|_| MetricsError::OutputTooSmall)?;
        write_labels(self.out, labels, None)?;
        writeln!(self.out, " {}", hist.total_count()).map_err(|_| MetricsError::OutputTooSmall)
    }

    /// Writes the `OpenMetrics` 1.0 `# EOF\n` terminator.
    pub fn finish(self) -> Result<(), MetricsError> {
        let _ = self
            .out
            .put_slice(b"# EOF\n")
            .map_err(|_| MetricsError::OutputTooSmall)?;
        Ok(())
    }
}

#[allow(clippy::cast_possible_truncation)]
fn fmt_u64_stack(mut v: u64, buf: &mut [u8; 24]) -> &str {
    let mut pos = buf.len();
    loop {
        pos -= 1;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + (v % 10) as u8;
        }

        v /= 10;
        if v == 0 {
            break;
        }
    }

    core::str::from_utf8(buf.get(pos..).unwrap_or(b"0")).unwrap_or("0")
}
