//! Text that Prometheus scrapes: its own format 0.0.4 and `OpenMetrics` 1.0.
//!
//! Names follow the OpenTelemetry rules for Prometheus: `http.server.request.duration` in
//! seconds becomes `http_server_request_duration_seconds`.

use core::fmt;

use carbyne_bytes::{ByteBuf, FixedStr};
use carbyne_collections::CapError;

use crate::metrics::{Kind, LabelValue, Metric, Telemetry, is_series_of};
use crate::table::MAX_TEXT_BYTES;

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Attributes that carbyne adds to the process itself.
pub(crate) const RESOURCE_KEYS: [&str; 4] = [
    "service.name",
    "telemetry.sdk.language",
    "telemetry.sdk.name",
    "telemetry.sdk.version",
];

/// All attributes of the process.
pub(crate) fn resource<'a>(tel: &Telemetry<'a>) -> impl Iterator<Item = (&'a str, &'a str)> {
    let own = [tel.service, "rust", "carbyne", VERSION];
    RESOURCE_KEYS
        .into_iter()
        .zip(own)
        .chain(tel.resource.iter().copied())
}

/// Position among the series of a registry.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Cursor {
    pub(crate) metric: usize,
    /// Zero for the metric's fixed series, then one more than the slot in the key table.
    pub(crate) series: usize,
}

impl Cursor {
    /// Moves to the first series that has something to show, from the current one on. `None`
    /// after the last.
    pub(crate) fn seek<'a>(&mut self, tel: &'a Telemetry<'a>) -> Option<&'a Metric<'a>> {
        while let Some(metric) = tel.metric(self.metric) {
            let keys = &tel.series(metric.kind).keys;
            let last = if metric.fields.is_empty() {
                0
            } else {
                keys.slot_count()
            };
            while self.series <= last {
                let shown = match self.series.checked_sub(1) {
                    None => metric.row_used(),
                    Some(slot) => {
                        let key = keys.key(slot);
                        is_series_of(self.metric, key)
                            && metric.fields.iter().all(|f| match f.value(key) {
                                LabelValue::Text(n) => tel.texts.is_ready(n),
                                _ => true,
                            })
                    }
                };
                if shown {
                    return Some(metric);
                }

                self.series += 1;
            }

            self.metric += 1;
            self.series = 0;
        }

        None
    }
}

/// Text format of a scrape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextFormat {
    /// Prometheus text format 0.0.4, which every version of Prometheus reads.
    Prometheus,

    /// `OpenMetrics` 1.0.
    OpenMetrics,
}

impl TextFormat {
    /// Value of the `content-type` header. Prometheus 3 rejects a scrape without it.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Prometheus => "text/plain; version=0.0.4; charset=utf-8",
            Self::OpenMetrics => "application/openmetrics-text; version=1.0.0; charset=utf-8",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Target,
    Metrics,
    End,
    Done,
}

/// A scrape in progress, from [`Telemetry::scrape`]. Writes in pieces of any size, so a large
/// page can go out through a small buffer.
pub struct Scrape<'a> {
    tel: &'a Telemetry<'a>,
    format: TextFormat,
    stage: Stage,
    at: Cursor,
    /// Metrics whose header is written, whether they had one or not.
    headed: usize,
    line: usize,
    /// Samples in the buckets already written. Each bucket is read once, so the counts of a
    /// series agree with each other while shards keep recording.
    counted: u64,
}

impl fmt::Debug for Scrape<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrape")
            .field("format", &self.format)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

/// Where a series' labels were written in the output, as `(start, len)`.
type Written = Option<(usize, usize)>;

impl<'a> Scrape<'a> {
    pub(crate) const fn new(tel: &'a Telemetry<'a>, format: TextFormat) -> Self {
        Self {
            tel,
            format,
            stage: Stage::Target,
            at: Cursor {
                metric: 0,
                series: 0,
            },
            headed: 0,
            line: 0,
            counted: 0,
        }
    }

    /// Appends as many whole lines to `out` as fit, and returns whether that was the last of
    /// them. Fails if not even one line fits.
    pub fn fill(&mut self, out: &mut ByteBuf<'_>) -> Result<bool, CapError> {
        let start = out.len();
        let mut labels = None;
        while self.stage != Stage::Done {
            let mark = out.len();
            if self.step(out, &mut labels).is_err() {
                out.truncate(mark);
                return if mark == start {
                    Err(CapError)
                } else {
                    Ok(false)
                };
            }
        }

        Ok(true)
    }

    /// Writes the next line and moves past it. On failure nothing moves.
    fn step(&mut self, out: &mut ByteBuf<'_>, labels: &mut Written) -> Result<(), CapError> {
        match self.stage {
            Stage::Target => {
                self.put_target(out)?;
                self.stage = Stage::Metrics;
            }
            Stage::Metrics => {
                if self.line == 0 && self.at.seek(self.tel).is_none() {
                    self.stage = Stage::End;
                    return Ok(());
                }

                let Some(metric) = self.tel.metric(self.at.metric) else {
                    return Ok(());
                };

                if self.headed > self.at.metric {
                    self.put_line(metric, out, labels)?;
                } else {
                    self.put_header(metric, out)?;
                    self.headed = self.at.metric + 1;
                }
            }
            Stage::End => {
                if self.format == TextFormat::OpenMetrics {
                    put(out, "# EOF\n")?;
                }

                self.stage = Stage::Done;
            }
            Stage::Done => {}
        }

        Ok(())
    }

    fn put_target(&self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        put(
            out,
            match self.format {
                TextFormat::Prometheus => {
                    "# HELP target_info Target metadata\n# TYPE target_info gauge\n"
                }
                TextFormat::OpenMetrics => "# HELP target Target metadata\n# TYPE target info\n",
            },
        )?;
        put(out, "target_info")?;

        let mut sep = b'{';
        for (key, value) in resource(self.tel) {
            put_label(out, &mut sep, key, value)?;
        }

        put(out, "} 1\n")
    }

    fn put_header(&self, metric: &Metric<'_>, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let openmetrics = self.format == TextFormat::OpenMetrics;
        let (kind, suffix) = match metric.kind {
            Kind::Counter if openmetrics => ("counter", ""),
            Kind::Counter => ("counter", "_total"),
            Kind::Gauge => ("gauge", ""),
            Kind::Histogram => ("histogram", ""),
        };

        put(out, "# HELP ")?;
        put(out, metric.prom_name)?;
        put(out, suffix)?;
        put(out, " ")?;
        put_escaped(out, metric.help, openmetrics)?;
        put(out, "\n# TYPE ")?;
        put(out, metric.prom_name)?;
        put(out, suffix)?;
        put(out, " ")?;
        put(out, kind)?;
        put(out, "\n")?;

        if openmetrics && unit_words(metric.unit).next().is_some() {
            put(out, "# UNIT ")?;
            put(out, metric.prom_name)?;
            put(out, " ")?;
            for word in unit_words(metric.unit) {
                put(out, word)?;
            }

            put(out, "\n")?;
        }

        Ok(())
    }

    #[allow(clippy::cast_possible_truncation)]
    fn put_line(
        &mut self,
        metric: &Metric<'_>,
        out: &mut ByteBuf<'_>,
        labels: &mut Written,
    ) -> Result<(), CapError> {
        let table = self.tel.series(metric.kind);
        let row = table.row_of(metric, self.at.series.checked_sub(1));
        let buckets = metric.bounds.len() + 1;
        let is_bucket = metric.kind == Kind::Histogram && self.line < buckets;
        let (suffix, last) = match metric.kind {
            Kind::Counter => ("_total", true),
            Kind::Gauge => ("", true),
            Kind::Histogram if is_bucket => ("_bucket", false),
            Kind::Histogram if self.line == buckets => ("_sum", false),
            Kind::Histogram => ("_count", true),
        };

        put(out, metric.prom_name)?;
        put(out, suffix)?;
        if let Some((at, len)) = *labels {
            out.try_extend_from_within(out.len() - at, len)?;
        } else {
            let at = out.len();
            self.put_labels(metric, out)?;
            *labels = Some((at, out.len() - at));
        }

        if is_bucket {
            put(out, ",le=\"")?;
            match metric.bounds.get(self.line) {
                None => put(out, "+Inf")?,
                Some(&bound) if metric.nanos => put_seconds(out, bound / NANOS, bound % NANOS)?,
                Some(&bound) => {
                    let _ = out.put_dec_u64(bound)?;
                    put(out, ".0")?;
                }
            }

            put(out, "\"")?;
        }

        put(out, "} ")?;
        let mut counted = self.counted;
        match metric.kind {
            Kind::Counter => {
                let total = table.across_shards(row, 0).fold(0, u64::wrapping_add);
                let _ = out.put_dec_u64(total)?;
            }
            Kind::Gauge => {
                let total = table.across_shards(row, 0).fold(0, u64::wrapping_add);
                let _ = out.put_dec_i64(total.cast_signed())?;
            }
            Kind::Histogram if self.line == buckets => {
                let sum: u128 = table.across_shards(row, 0).map(u128::from).sum();
                if metric.nanos {
                    let nanos = u128::from(NANOS);
                    let secs = u64::try_from(sum / nanos).unwrap_or(u64::MAX);
                    put_seconds(out, secs, (sum % nanos) as u64)?;
                } else {
                    let _ = out.put_dec_u64(u64::try_from(sum).unwrap_or(u64::MAX))?;
                }
            }
            Kind::Histogram => {
                if is_bucket {
                    counted = table
                        .across_shards(row, 1 + self.line)
                        .fold(counted, u64::wrapping_add);
                }

                let _ = out.put_dec_u64(counted)?;
            }
        }

        put(out, "\n")?;
        if last {
            self.at.series += 1;
            self.line = 0;
            self.counted = 0;
            *labels = None;
        } else {
            self.line += 1;
            self.counted = counted;
        }

        Ok(())
    }

    /// Writes `{` and every label but `le`, leaving the brace open.
    fn put_labels(&self, metric: &Metric<'_>, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let mut sep = b'{';
        if let Some(slot) = self.at.series.checked_sub(1) {
            let key = self.tel.series(metric.kind).keys.key(slot);
            for field in metric.fields {
                let name = field.label.key;
                match field.value(key) {
                    LabelValue::Absent => {}
                    LabelValue::Name(value) => put_label(out, &mut sep, name, value)?,
                    LabelValue::Flag(value) => {
                        put_label(out, &mut sep, name, if value { "true" } else { "false" })?;
                    }
                    LabelValue::Text(number) => {
                        let mut buf = [0u8; MAX_TEXT_BYTES];
                        let value = self.tel.texts.read(number, &mut buf).unwrap_or("");
                        put_label(out, &mut sep, name, value)?;
                    }
                    LabelValue::Number(value) | LabelValue::Code(value) => {
                        put_label(out, &mut sep, name, "")?;
                        out.truncate(out.len() - 1);
                        let _ = out.put_dec_u64(value)?;
                        put(out, "\"")?;
                    }
                }
            }
        } else if !metric.fields.is_empty() {
            put_label(out, &mut sep, "otel.metric.overflow", "true")?;
        }

        if metric.builtin {
            put_label(out, &mut sep, "otel.scope.name", "carbyne")?;
            put_label(out, &mut sep, "otel.scope.version", VERSION)
        } else {
            put_label(out, &mut sep, "otel.scope.name", self.tel.service)
        }
    }
}

#[inline]
fn put(out: &mut ByteBuf<'_>, text: &str) -> Result<(), CapError> {
    let _ = out.put_slice(text.as_bytes())?;
    Ok(())
}

fn put_label(out: &mut ByteBuf<'_>, sep: &mut u8, key: &str, value: &str) -> Result<(), CapError> {
    out.put_u8(*sep)?;
    *sep = b',';
    for b in normalized(key) {
        out.put_u8(b)?;
    }

    put(out, "=\"")?;
    put_escaped(out, value, true)?;
    put(out, "\"")
}

fn put_escaped(out: &mut ByteBuf<'_>, text: &str, quotes: bool) -> Result<(), CapError> {
    let mut rest = text;
    while let Some(at) = rest.find(|c| c == '\\' || c == '\n' || (quotes && c == '"')) {
        let (plain, special) = rest.split_at(at);
        put(out, plain)?;
        put(
            out,
            match special.as_bytes().first() {
                Some(b'\n') => "\\n",
                Some(b'"') => "\\\"",
                _ => "\\\\",
            },
        )?;
        rest = special.get(1..).unwrap_or("");
    }

    put(out, rest)
}

const NANOS: u64 = 1_000_000_000;

/// Writes seconds with no more digits than needed but at least one after the point: `0.0025`,
/// `1.0`.
#[allow(clippy::cast_possible_truncation)]
fn put_seconds(out: &mut ByteBuf<'_>, secs: u64, nanos: u64) -> Result<(), CapError> {
    let mut frac = nanos as u32;
    let mut digits = [b'0'; 9];
    for digit in digits.iter_mut().rev() {
        *digit = b'0' + (frac % 10) as u8;
        frac /= 10;
    }

    let len = digits.iter().rposition(|&d| d != b'0').map_or(1, |i| i + 1);
    let _ = out.put_dec_u64(secs)?;
    out.put_u8(b'.')?;
    let _ = out.put_slice(digits.get(..len).unwrap_or(&digits))?;
    Ok(())
}

/// Prometheus spelling of an OpenTelemetry name: other characters become `_`, runs of `_` one.
fn normalized(name: &str) -> impl Iterator<Item = u8> {
    let mut last = 0;
    name.bytes()
        .map(|b| if b.is_ascii_alphanumeric() { b } else { b'_' })
        .filter(move |&b| {
            let keep = b != b'_' || last != b'_';
            last = b;
            keep
        })
}

pub(crate) fn same_name(a: &str, b: &str) -> bool {
    normalized(a).eq(normalized(b))
}

/// Labels that the format or [`Scrape`] gives a meaning of its own.
pub(crate) fn is_reserved_label(key: &str) -> bool {
    let scope = b"otel_scope_";
    same_name(key, "le")
        || same_name(key, "otel.metric.overflow")
        || normalized(key).take(scope.len()).eq(scope.iter().copied())
}

pub(crate) fn is_reserved(prom_name: &str) -> bool {
    prom_name == "target" || prom_name == "target_info"
}

/// Whether two metrics would write a line, or a `# TYPE`, under the same name.
pub(crate) fn names_clash(a: (&str, Kind), b: (&str, Kind)) -> bool {
    const fn suffixes(kind: Kind) -> &'static [&'static str] {
        match kind {
            Kind::Counter => &["", "_total"],
            Kind::Gauge => &[""],
            Kind::Histogram => &["", "_bucket", "_sum", "_count"],
        }
    }

    // Suffixes only add to a name, so one name must begin with the other.
    let related = a.0.starts_with(b.0) || b.0.starts_with(a.0);
    related
        && suffixes(a.1).iter().any(|sa| {
            suffixes(b.1).iter().any(|sb| {
                let left = a.0.bytes().chain(sa.bytes());
                left.eq(b.0.bytes().chain(sb.bytes()))
            })
        })
}

/// UCUM units with a Prometheus name, from the OpenTelemetry compatibility table.
const UNITS: [(&str, &str, &str); 25] = [
    ("d", "days", "day"),
    ("h", "hours", "hour"),
    ("min", "minutes", "minute"),
    ("s", "seconds", "second"),
    ("ms", "milliseconds", "millisecond"),
    ("us", "microseconds", "microsecond"),
    ("ns", "nanoseconds", "nanosecond"),
    ("By", "bytes", "byte"),
    ("KiBy", "kibibytes", "kibibyte"),
    ("MiBy", "mebibytes", "mebibyte"),
    ("GiBy", "gibibytes", "gibibyte"),
    ("TiBy", "tebibytes", "tebibyte"),
    ("kBy", "kilobytes", "kilobyte"),
    ("MBy", "megabytes", "megabyte"),
    ("GBy", "gigabytes", "gigabyte"),
    ("TBy", "terabytes", "terabyte"),
    ("m", "meters", "meter"),
    ("V", "volts", "volt"),
    ("A", "amperes", "ampere"),
    ("J", "joules", "joule"),
    ("W", "watts", "watt"),
    ("g", "grams", "gram"),
    ("Cel", "celsius", "celsius"),
    ("Hz", "hertz", "hertz"),
    ("%", "percent", "percent"),
];

/// Pieces of the Prometheus name of `unit`: none for `{order}` or `1`, `seconds` for `s`, and
/// `meters`, `_per_`, `second` for `m/s`. A unit without a Prometheus name gives none.
fn unit_words(unit: &'static str) -> impl Iterator<Item = &'static str> {
    let (over, per) = unit.split_once('/').unwrap_or((unit, ""));
    let find = |u: &str| UNITS.iter().find(move |(ucum, ..)| *ucum == u);
    let top = find(over).map(|&(_, plural, _)| plural);
    let bottom = find(per).map(|&(_, _, singular)| singular);
    let joint = bottom.map(|_| if top.is_some() { "_per_" } else { "per_" });
    [top, joint, bottom].into_iter().flatten()
}

/// Space that [`put_metric_name`] needs at most.
pub(crate) fn name_bytes(name: &str, unit: &'static str) -> usize {
    name.len() + 1 + unit_words(unit).map(str::len).sum::<usize>()
}

/// Writes the Prometheus name of a metric: normalized, ending in its unit, without `_total`.
pub(crate) fn put_metric_name(
    out: &mut FixedStr<'_>,
    name: &str,
    unit: &'static str,
    kind: Kind,
) -> Result<(), CapError> {
    for b in normalized(name) {
        out.try_push_char(char::from(b))?;
    }

    if kind == Kind::Counter && out.as_str().ends_with("_total") {
        let _ = out.truncate(out.len() - "_total".len());
    }

    let mut words = unit_words(unit).peekable();
    if words.peek().is_none() {
        return Ok(());
    }

    let len: usize = unit_words(unit).map(str::len).sum();
    let named = out.len().checked_sub(len + 1).is_some_and(|at| {
        let tail = out.as_bytes().iter().skip(at).copied();
        tail.eq(b"_"
            .iter()
            .copied()
            .chain(unit_words(unit).flat_map(str::bytes)))
    });
    if named {
        return Ok(());
    }

    out.try_push_str("_")?;
    for word in words {
        out.try_push_str(word)?;
    }

    Ok(())
}
