//! Export requests of the OpenTelemetry Protocol, as binary protobuf.
//!
//! This is the encoding alone. `carbyne_http::OtlpExporter` sends the result.

use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;
use carbyne_time::{Instant, UnixTimestamp};

use crate::exposition::{Cursor, VERSION, resource};
use crate::metrics::{Kind, LabelValue, Metric, ShardTelemetry, Telemetry};
use crate::proto::{self, Open};
use crate::semconv::{ErrorType, SPAN_PROCESSOR_PROCESSED};
use crate::table::MAX_TEXT_BYTES;
use crate::trace::AttrValue;

/// Messages that can hold a whole request: up to 256 MiB.
type Large = Open<4>;

const NANOS: f64 = 1e9;

/// Starts a `ResourceSpans` or `ResourceMetrics` with what is known about this process. Writes
/// nothing if it does not fit.
fn open_resource(out: &mut ByteBuf<'_>, tel: &Telemetry<'_>) -> Result<Large, CapError> {
    let start = out.len();
    let mut put = || {
        let whole = Large::new(out, 1)?;
        let open = Large::new(out, 1)?;
        for (key, value) in resource(tel) {
            proto::attribute(out, 1, key, value.into())?;
        }

        open.close(out);
        Ok(whole)
    };
    put().inspect_err(|_| out.truncate(start))
}

/// Starts a `ScopeSpans` or `ScopeMetrics` for what a carbyne crate or the application made.
fn open_scope(
    out: &mut ByteBuf<'_>,
    tel: &Telemetry<'_>,
    builtin: bool,
) -> Result<Large, CapError> {
    let open = Large::new(out, 2)?;
    let (name, version) = if builtin {
        ("carbyne", VERSION)
    } else {
        (tel.service, "")
    };
    proto::message(out, 1, |out| {
        proto::text(out, 1, &[name.as_bytes()])?;
        proto::text(out, 2, &[version.as_bytes()])
    })?;
    Ok(open)
}

impl ShardTelemetry<'_> {
    /// Moves up to `limit` finished spans to `out`, as many as fit, and returns how many. With
    /// what `out` held before, they are the body of a `POST /v1/traces`.
    ///
    /// `now` and `unix_now` are the same moment, on the shard's clock and in the world.
    pub fn take_spans(
        self,
        limit: u32,
        now: Instant,
        unix_now: UnixTimestamp,
        out: &mut ByteBuf<'_>,
    ) -> Result<u32, CapError> {
        let Some(spans) = self.spans else {
            return Ok(0);
        };

        let limit = limit.min(spans.finished());
        if limit == 0 {
            return Ok(0);
        }

        let unix = u64::try_from(unix_now.as_nanos_i128()).unwrap_or(0);
        let epoch = unix.wrapping_sub(now.as_nanos());
        let start = out.len();
        let resource_spans = open_resource(out, self.shared())?;

        let mut taken = 0;
        let mut scope: Option<(bool, Large)> = None;
        while taken < limit {
            let before = out.len();
            let popped = spans.pop(epoch, |builtin, span| {
                if scope.as_ref().is_none_or(|(b, _)| *b != builtin) {
                    let new = open_scope(out, self.shared(), builtin)?;
                    if out.remaining() < span.len() {
                        return Err(CapError);
                    }

                    if let Some((_, old)) = scope.replace((builtin, new)) {
                        // It ends where the new one begins.
                        old.close_at(out, before);
                    }
                }

                put_cells(out, span)
            });
            if popped.is_err() {
                out.truncate(before);
                break;
            }

            taken += 1;
        }

        let Some((_, scope)) = scope else {
            out.truncate(start);
            return Err(CapError);
        };

        scope.close(out);
        resource_spans.close(out);
        self.counter(SPAN_PROCESSOR_PROCESSED, [0, ErrorType::None as u64])
            .add(u64::from(taken));
        Ok(taken)
    }
}

/// Copies a span out of its slot.
fn put_cells(out: &mut ByteBuf<'_>, src: &[core::cell::Cell<u8>]) -> Result<(), CapError> {
    if out.remaining() < src.len() {
        return Err(CapError);
    }

    for chunk in src.chunks(64) {
        let mut raw = [0u8; 64];
        for (dst, src) in raw.iter_mut().zip(chunk) {
            *dst = src.get();
        }

        let _ = out.put_slice(raw.get(..chunk.len()).unwrap_or(&raw))?;
    }

    Ok(())
}

/// The metrics of a registry on their way out, from [`Telemetry::export_metrics`].
///
/// All values are totals since the start (`CUMULATIVE`), so a request that is lost costs nothing
/// but resolution.
pub struct MetricsExport<'a> {
    tel: &'a Telemetry<'a>,
    at: Cursor,
    started: u64,
    now: u64,
}

impl fmt::Debug for MetricsExport<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetricsExport")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

impl<'a> MetricsExport<'a> {
    pub(crate) const fn new(tel: &'a Telemetry<'a>, started: u64, now: u64) -> Self {
        Self {
            tel,
            at: Cursor {
                metric: 0,
                series: 0,
            },
            started,
            now,
        }
    }

    /// Appends the next data points to `out`, as many as fit, and returns how many. With what
    /// `out` held before, they are the body of a `POST /v1/metrics`. Zero means that there are
    /// no more. Fails if not even one fits.
    pub fn fill(&mut self, out: &mut ByteBuf<'_>) -> Result<u32, CapError> {
        let start = out.len();
        let Some(mut metric) = self.at.seek(self.tel) else {
            return Ok(0);
        };

        let resource_metrics = open_resource(out, self.tel)?;
        let mut points = 0;
        let mut fill = || {
            loop {
                let before = out.len();
                let builtin = metric.builtin;
                let scope =
                    open_scope(out, self.tel, builtin).inspect_err(|_| out.truncate(before))?;
                let in_scope = points;
                let more = loop {
                    match self.put_metric(metric, &mut points, out) {
                        Ok(Some(next)) if next.builtin == builtin => metric = next,
                        Ok(next) => break Ok(next),
                        Err(full) => break Err(full),
                    }
                };
                if points == in_scope {
                    out.truncate(before);
                } else {
                    scope.close(out);
                }

                match more? {
                    Some(next) => metric = next,
                    None => return Ok(()),
                }
            }
        };
        // A full buffer is no error if there is something in it.
        let filled: Result<(), CapError> = fill();
        if points == 0 {
            out.truncate(start);
            return filled.and(Err(CapError));
        }

        resource_metrics.close(out);
        Ok(points)
    }

    /// Writes the series of `metric` from the current one on, and returns the next metric that
    /// has any. Fails after the last series that fits.
    fn put_metric(
        &mut self,
        metric: &Metric<'_>,
        points: &mut u32,
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<&'a Metric<'a>>, CapError> {
        const CUMULATIVE: u64 = 2;
        const SUM: u32 = 7;
        const HISTOGRAM: u32 = 9;

        let before = out.len();
        let index = self.at.metric;
        let mut head = || {
            let open = Large::new(out, 2)?;
            proto::text(out, 1, &[metric.name.as_bytes()])?;
            proto::text(out, 2, &[metric.help.as_bytes()])?;
            proto::text(out, 3, &[metric.unit.as_bytes()])?;
            let data = match metric.kind {
                Kind::Histogram => Large::new(out, HISTOGRAM)?,
                Kind::Counter | Kind::Gauge => Large::new(out, SUM)?,
            };
            proto::uint(out, 2, CUMULATIVE)?;
            if metric.kind == Kind::Counter {
                proto::uint(out, 3, 1)?;
            }

            Ok((open, data))
        };
        let (open, data) = match head() {
            Ok(opened) => opened,
            Err(full) => {
                out.truncate(before);
                return Err(full);
            }
        };

        let first = *points;
        let next = loop {
            let mark = out.len();
            if let Err(full) = self.put_point(metric, out) {
                out.truncate(mark);
                break Err(full);
            }

            *points += 1;
            self.at.series += 1;
            let next = self.at.seek(self.tel);
            if self.at.metric != index {
                break Ok(next);
            }
        };
        if *points == first {
            out.truncate(before);
        } else {
            data.close(out);
            open.close(out);
        }

        next
    }

    #[allow(clippy::cast_precision_loss)]
    fn put_point(&self, metric: &Metric<'_>, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let table = self.tel.series(metric.kind);
        let row = table.row_of(metric, self.at.series.checked_sub(1));
        let point = Large::new(out, 1)?;
        proto::fixed64(out, 2, self.started)?;
        proto::fixed64(out, 3, self.now)?;
        if metric.kind == Kind::Histogram {
            self.put_labels(metric, 9, out)?;
            let buckets = metric.bounds.len() + 1;
            let mut count = 0u64;
            proto::packed64(
                out,
                6,
                buckets,
                (1..=buckets).map(|cell| {
                    let bucket = table.across_shards(row, cell).fold(0, u64::wrapping_add);
                    count = count.wrapping_add(bucket);
                    bucket
                }),
            )?;
            proto::fixed64(out, 4, count)?;
            let scale = if metric.nanos { NANOS } else { 1.0 };
            let sum: u128 = table.across_shards(row, 0).map(u128::from).sum();
            proto::double(out, 5, sum as f64 / scale)?;
            let bounds = metric.bounds.iter().map(|&b| (b as f64 / scale).to_bits());
            proto::packed64(out, 7, metric.bounds.len(), bounds)?;
        } else {
            self.put_labels(metric, 7, out)?;
            let total = table.across_shards(row, 0).fold(0, u64::wrapping_add);
            let value = match metric.kind {
                // OTLP has no unsigned values.
                Kind::Counter => total.min(i64::MAX.cast_unsigned()),
                _ => total,
            };
            proto::fixed64(out, 6, value)?;
        }

        point.close(out);
        Ok(())
    }

    fn put_labels(
        &self,
        metric: &Metric<'_>,
        field: u32,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        let Some(slot) = self.at.series.checked_sub(1) else {
            return if metric.fields.is_empty() {
                Ok(())
            } else {
                proto::attribute(out, field, "otel.metric.overflow", true.into())
            };
        };

        let key = self.tel.series(metric.kind).keys.key(slot);
        for label in metric.fields {
            let mut text = [0u8; MAX_TEXT_BYTES];
            let value = match label.value(key) {
                LabelValue::Absent => continue,
                LabelValue::Name(name) => AttrValue::Str(name),
                LabelValue::Flag(flag) => AttrValue::Bool(flag),
                LabelValue::Number(number) => number.into(),
                LabelValue::Text(number) => {
                    AttrValue::Str(self.tel.texts.read(number, &mut text).unwrap_or(""))
                }
                LabelValue::Code(code) => {
                    let mut digits = [const { core::mem::MaybeUninit::uninit() }; 20];
                    let mut digits = ByteBuf::from_uninit_slice(&mut digits);
                    let digits = digits.put_dec_u64(code)?;
                    proto::joined_attribute(out, field, label.label.key, &[digits])?;
                    continue;
                }
            };
            proto::attribute(out, field, label.label.key, value)?;
        }

        Ok(())
    }
}

/// How many spans or data points the collector did not accept, from the body of its response to
/// an export request.
#[must_use]
pub fn rejected(response: &[u8]) -> u64 {
    let field_one = |mut raw| {
        let mut found = (0, &[][..]);
        while let Some((number, value, body, rest)) = proto::next_field(raw) {
            if number == 1 {
                found = (value, body);
            }

            raw = rest;
        }

        found
    };
    let (_, partial_success) = field_one(response);
    let (count, _) = field_one(partial_success);
    count
}
