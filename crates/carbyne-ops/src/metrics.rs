//! Counters, gauges, and histograms with one writer per cell.
//!
//! The main thread declares metrics on a [`Registry`], which reserves every cell up front.
//! Each shard claims its own [`ShardTelemetry`] and writes only its own cells, with plain
//! loads and stores. Whoever answers a scrape adds the shards together.
//!
//! Label values are integers, so recording never formats or compares strings. Samples whose
//! series does not fit go to one series per metric labelled `otel.metric.overflow`.

use core::fmt;
use core::marker::PhantomData;
use core::task::{Context, Poll};

use carbyne_alloc::{Align, AllocError, Arena};
use carbyne_bytes::FixedStr;
use carbyne_rand::SecureRng;
use carbyne_sys::ShardId;
use carbyne_sys::invariant::invariant_failed;
use carbyne_sys::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use carbyne_time::{Duration, Instant};

use crate::exposition::{self, Scrape, TextFormat};
use crate::otlp::MetricsExport;
use crate::semconv::{
    BUILTIN, ErrorType, RUNTIME_TICK_DURATION, SPAN_PROCESSOR_PROCESSED, TICK_BOUNDS,
};
use crate::table::{KeyTable, TextTable};
use crate::trace::{SpanKind, SpanRecord, SpanStore, TraceConfig, TraceContext};

/// Default latency buckets: the 14 of the OpenTelemetry HTTP conventions, which start at 5 ms,
/// and six below them.
pub const LATENCY_BOUNDS: [Duration; 20] = [
    Duration::from_nanos(50_000),
    Duration::from_nanos(100_000),
    Duration::from_nanos(250_000),
    Duration::from_nanos(500_000),
    Duration::from_nanos(1_000_000),
    Duration::from_nanos(2_500_000),
    Duration::from_nanos(5_000_000),
    Duration::from_nanos(10_000_000),
    Duration::from_nanos(25_000_000),
    Duration::from_nanos(50_000_000),
    Duration::from_nanos(75_000_000),
    Duration::from_nanos(100_000_000),
    Duration::from_nanos(250_000_000),
    Duration::from_nanos(500_000_000),
    Duration::from_nanos(750_000_000),
    Duration::from_nanos(1_000_000_000),
    Duration::from_nanos(2_500_000_000),
    Duration::from_nanos(5_000_000_000),
    Duration::from_nanos(7_500_000_000),
    Duration::from_nanos(10_000_000_000),
];

/// Largest [`RegistryConfig::max_series`]. The numbers of its strings fit in 14 bits, which is
/// what the other labels of `http.client.request.duration` leave free.
pub const MAX_SERIES: u32 = 13_106;

const _: () = assert!(KeyTable::slots_for(MAX_SERIES).bit_width() == 14);

/// Low bits of a series key that hold its metric's number plus one, so no key is zero.
const METRIC_BITS: u32 = 8;

/// Error returned while declaring metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegistryError {
    /// The arena cannot hold the cells.
    Alloc,

    /// `shards` is zero.
    NoShards,

    /// The registry already holds `max_metrics`.
    TooManyMetrics,

    /// `max_series` is above [`MAX_SERIES`].
    TooManySeries,

    /// A metric name must start with a letter and hold only letters, digits, and `_ . - /`.
    InvalidName,

    /// The Prometheus form of the name is already taken.
    DuplicateName,

    /// A histogram of durations must have the unit `s`.
    InvalidUnit,

    /// Histogram bounds must increase.
    InvalidBounds,

    /// A label name is malformed, reserved, or repeated, or the label has no values.
    InvalidLabel,

    /// The largest values of a metric's labels do not fit in one 56-bit key.
    LabelsTooWide,
}

impl From<AllocError> for RegistryError {
    #[inline]
    fn from(_: AllocError) -> Self {
        Self::Alloc
    }
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Alloc => "arena exhausted allocating metric cells",
            Self::NoShards => "a registry needs at least one shard",
            Self::TooManyMetrics => "registry already holds max_metrics",
            Self::TooManySeries => "max_series is above MAX_SERIES",
            Self::InvalidName => "invalid metric name",
            Self::DuplicateName => "metric name is already taken",
            Self::InvalidUnit => "a histogram of durations must have the unit \"s\"",
            Self::InvalidBounds => "histogram bounds must increase",
            Self::InvalidLabel => "invalid, reserved, or repeated label",
            Self::LabelsTooWide => "label values do not fit in a 56-bit key",
        })
    }
}

impl core::error::Error for RegistryError {}

/// Sizes and identity of a [`Registry`].
#[derive(Debug, Clone, Copy)]
pub struct RegistryConfig<'a> {
    /// Reported as `service.name`.
    pub service: &'a str,

    /// Further attributes of this process, such as `("service.version", "1.4.2")`.
    pub resource: &'a [(&'a str, &'a str)],

    pub shards: u16,

    /// Most metrics the application may declare.
    pub max_metrics: u8,

    /// Most labelled series kept over all counters and gauges, and again over all histograms.
    /// Up to [`MAX_SERIES`].
    pub max_series: u32,

    /// Buckets of the built-in latency histograms, other than [`RUNTIME_TICK_DURATION`].
    /// [`Registry::set_bounds`] changes a single one.
    pub latency_bounds: &'a [Duration],
}

impl<'a> RegistryConfig<'a> {
    #[must_use]
    pub const fn new(service: &'a str, shards: u16) -> Self {
        Self {
            service,
            resource: &[],
            shards,
            max_metrics: 64,
            max_series: 512,
            latency_bounds: &LATENCY_BOUNDS,
        }
    }

    /// Whether [`Self::resource`] may have one more attribute, with this key.
    #[must_use]
    pub fn accepts(&self, key: &str) -> bool {
        let taken = self.resource.iter().map(|(key, _)| *key);
        valid_label(key, taken.chain(exposition::RESOURCE_KEYS))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Counter,
    Gauge,
    Histogram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LabelKind {
    /// Indexes `names`. A larger value is written as its decimal digits.
    Named(&'static [&'static str]),
    Flag,
    Number,
    Text,
}

/// Name of a label and the integers that stand for its values.
#[derive(Debug, Clone, Copy)]
pub struct Label {
    pub(crate) key: &'static str,
    kind: LabelKind,
    max: u64,
}

impl Label {
    /// Label whose value `i` means `names[i]`. An empty name leaves the label out.
    #[must_use]
    pub const fn one_of(key: &'static str, names: &'static [&'static str]) -> Self {
        Self::one_of_or_code(key, names, (names.len() as u64).saturating_sub(1))
    }

    /// Like [`Self::one_of`], but a value past the end of `names` stands for its own digits.
    pub(crate) const fn one_of_or_code(
        key: &'static str,
        names: &'static [&'static str],
        max: u64,
    ) -> Self {
        Self {
            key,
            kind: LabelKind::Named(names),
            max,
        }
    }

    /// `false` for 0 and `true` for 1.
    #[must_use]
    pub const fn flag(key: &'static str) -> Self {
        Self {
            key,
            kind: LabelKind::Flag,
            max: 1,
        }
    }

    /// Integer from 1 to `max`. Zero leaves the label out.
    #[must_use]
    pub const fn number(key: &'static str, max: u64) -> Self {
        Self {
            key,
            kind: LabelKind::Number,
            max,
        }
    }

    /// Any string, passed as the number [`ShardTelemetry::text`] returns for it.
    #[must_use]
    pub const fn text(key: &'static str) -> Self {
        Self {
            key,
            kind: LabelKind::Text,
            max: 0,
        }
    }
}

/// A label's place in the series key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Field {
    pub(crate) label: Label,
    shift: u32,
}

/// Whether `key` names a series of metric `index`.
pub(crate) const fn is_series_of(index: usize, key: u64) -> bool {
    key & ((1 << METRIC_BITS) - 1) == index as u64 + 1
}

/// What a label value stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LabelValue {
    Absent,
    Name(&'static str),
    /// A number that stands where a name could.
    Code(u64),
    Flag(bool),
    Number(u64),
    Text(u64),
}

impl Field {
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) const fn value(&self, key: u64) -> LabelValue {
        let raw = (key >> self.shift) & ((1 << self.label.max.bit_width()) - 1);
        match self.label.kind {
            LabelKind::Named(names) if raw < names.len() as u64 => {
                let (_, rest) = names.split_at(raw as usize);
                match rest.first() {
                    Some(name) if !name.is_empty() => LabelValue::Name(name),
                    _ => LabelValue::Absent,
                }
            }
            LabelKind::Named(_) => LabelValue::Code(raw),
            LabelKind::Flag => LabelValue::Flag(raw != 0),
            _ if raw == 0 => LabelValue::Absent,
            LabelKind::Number => LabelValue::Number(raw),
            LabelKind::Text => LabelValue::Text(raw),
        }
    }
}

pub(crate) struct Metric<'a> {
    pub(crate) name: &'static str,
    pub(crate) help: &'static str,
    /// Prometheus name with its unit, without `_total` or the like.
    pub(crate) prom_name: &'a str,
    pub(crate) unit: &'static str,
    pub(crate) kind: Kind,
    pub(crate) fields: &'a [Field],
    /// Upper bounds in recorded units: nanoseconds if `nanos`.
    pub(crate) bounds: &'a [u64],
    pub(crate) nanos: bool,
    pub(crate) builtin: bool,
    /// Row that is always this metric's: its only series, or the overflow of a labelled one.
    row: usize,
    /// Set once a shard has used `row`.
    row_used: AtomicBool,
}

/// The series of one shape of cell: a key table shared by all shards, and a row of `stride`
/// cells per series in each shard's own memory.
pub(crate) struct SeriesTable<'a> {
    pub(crate) keys: KeyTable<'a>,
    /// Rows before those of the key table, one per metric.
    fixed: usize,
    stride: usize,
    shards: &'a [&'a [AtomicU64]],
}

impl<'a> SeriesTable<'a> {
    fn new_in(
        arena: &mut Arena<'a>,
        cfg: &RegistryConfig<'_>,
        fixed: usize,
        stride: usize,
    ) -> Result<Self, AllocError> {
        let rows = fixed + KeyTable::slots_for(cfg.max_series);
        // Whole cache lines, so no two shards write to the same one.
        let cells = rows
            .checked_mul(stride)
            .and_then(|n| n.checked_next_multiple_of(16))
            .ok_or(AllocError::LayoutOverflow)?;
        let keys = KeyTable::new_in(arena, cfg.max_series)?;
        let shards = arena.alloc_with(usize::from(cfg.shards), |_| -> &'a [AtomicU64] { &[] })?;
        for shard in shards.iter_mut() {
            *shard =
                arena.alloc_with_aligned(cells, Align::CACHE_LINE_128, |_| AtomicU64::new(0))?;
        }

        Ok(Self {
            keys,
            fixed,
            stride,
            shards,
        })
    }

    #[inline]
    fn row(&self, shard: usize, row: usize) -> Option<&'a [AtomicU64]> {
        let at = row * self.stride;
        self.shards.get(shard)?.get(at..at + self.stride)
    }

    /// Row of `metric`'s fixed series, or of the series in `slot`.
    pub(crate) const fn row_of(&self, metric: &Metric<'_>, slot: Option<usize>) -> usize {
        match slot {
            Some(slot) => self.fixed + slot,
            None => metric.row,
        }
    }

    /// One cell's value in every shard.
    pub(crate) fn across_shards(&self, row: usize, cell: usize) -> impl Iterator<Item = u64> {
        let at = row * self.stride + cell;
        self.shards
            .iter()
            .filter_map(move |cells| cells.get(at))
            .map(|c| c.load(Ordering::Relaxed))
    }
}

/// Number of a counter, returned by [`Registry::counter`]. `N` is its number of labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterId<const N: usize = 0>(u8);

/// Number of a gauge, returned by [`Registry::gauge`]. `N` is its number of labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GaugeId<const N: usize = 0>(u8);

/// Number of a histogram of `V`, returned by [`Registry::histogram`]. `N` is its number of labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistogramId<V, const N: usize = 0>(u8, PhantomData<V>);

impl<const N: usize> CounterId<N> {
    pub(crate) const fn at(index: u8) -> Self {
        Self(index)
    }
}

impl<const N: usize> GaugeId<N> {
    pub(crate) const fn at(index: u8) -> Self {
        Self(index)
    }
}

impl<V, const N: usize> HistogramId<V, N> {
    pub(crate) const fn at(index: u8) -> Self {
        Self(index, PhantomData)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for u64 {}
    impl Sealed for carbyne_time::Duration {}
}

/// What a histogram records: a plain `u64`, or a [`Duration`] reported in seconds.
pub trait Sample: Copy + sealed::Sealed {
    #[doc(hidden)]
    const NANOS: bool;

    #[doc(hidden)]
    fn raw(self) -> u64;
}

impl Sample for u64 {
    const NANOS: bool = false;

    #[inline]
    fn raw(self) -> u64 {
        self
    }
}

impl Sample for Duration {
    const NANOS: bool = true;

    #[inline]
    fn raw(self) -> u64 {
        self.as_nanos()
    }
}

/// Declares metrics before the shards start. [`Self::finish`] reserves their cells.
pub struct Registry<'r, 'a> {
    arena: &'r mut Arena<'a>,
    cfg: RegistryConfig<'a>,
    metrics: &'a mut [Option<Metric<'a>>],
    len: usize,
}

impl fmt::Debug for Registry<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("cfg", &self.cfg)
            .field("metrics", &self.len)
            .finish_non_exhaustive()
    }
}

struct Declaration<'d> {
    name: &'static str,
    unit: &'static str,
    help: &'static str,
    kind: Kind,
    labels: &'d [Label],
    nanos: bool,
    builtin: bool,
}

impl<'r, 'a> Registry<'r, 'a> {
    /// Starts a registry that holds the metrics of [`crate::semconv`].
    pub fn new_in(
        arena: &'r mut Arena<'a>,
        cfg: RegistryConfig<'a>,
    ) -> Result<Self, RegistryError> {
        if cfg.shards == 0 {
            return Err(RegistryError::NoShards);
        }

        if cfg.max_series > MAX_SERIES {
            return Err(RegistryError::TooManySeries);
        }

        for (i, (key, _)) in cfg.resource.iter().enumerate() {
            let resource = cfg.resource.get(..i).unwrap_or(&[]);
            if !(RegistryConfig { resource, ..cfg }).accepts(key) {
                return Err(RegistryError::InvalidLabel);
            }
        }

        let capacity = BUILTIN.len() + usize::from(cfg.max_metrics);
        if capacity >= 1 << METRIC_BITS {
            return Err(RegistryError::TooManyMetrics);
        }

        let mut reg = Self {
            metrics: arena.alloc_with(capacity, |_| None)?,
            arena,
            cfg,
            len: 0,
        };

        for metric in &BUILTIN {
            let index = reg.declare(&Declaration {
                name: metric.name,
                unit: metric.unit,
                help: metric.help,
                kind: metric.kind,
                labels: metric.labels,
                nanos: metric.unit == "s",
                builtin: true,
            })?;
            if matches!(metric.kind, Kind::Histogram) {
                reg.put_bounds(index, cfg.latency_bounds)?;
            }
        }

        reg.set_bounds(RUNTIME_TICK_DURATION, &TICK_BOUNDS)?;

        Ok(reg)
    }

    /// Declares a count of events, such as `("orders.placed", "{order}", "Orders accepted", [])`.
    ///
    /// `unit` is a UCUM unit such as `By` or `s`. Braces hold a note that names what is counted.
    pub fn counter<const N: usize>(
        &mut self,
        name: &'static str,
        unit: &'static str,
        help: &'static str,
        labels: [Label; N],
    ) -> Result<CounterId<N>, RegistryError> {
        self.declare_scalar(Kind::Counter, name, unit, help, &labels)
            .map(CounterId)
    }

    /// Declares a value that goes up and down. Its reported value is the sum over all shards.
    pub fn gauge<const N: usize>(
        &mut self,
        name: &'static str,
        unit: &'static str,
        help: &'static str,
        labels: [Label; N],
    ) -> Result<GaugeId<N>, RegistryError> {
        self.declare_scalar(Kind::Gauge, name, unit, help, &labels)
            .map(GaugeId)
    }

    /// Declares a histogram with one bucket up to and including each of `bounds`, and one for
    /// everything larger. It records what `bounds` holds: `u64`, or [`Duration`] with unit `s`.
    pub fn histogram<V: Sample, const N: usize>(
        &mut self,
        name: &'static str,
        unit: &'static str,
        help: &'static str,
        bounds: &[V],
        labels: [Label; N],
    ) -> Result<HistogramId<V, N>, RegistryError> {
        if V::NANOS && unit != "s" {
            return Err(RegistryError::InvalidUnit);
        }

        check_bounds(bounds)?;
        let index = self.declare(&Declaration {
            name,
            unit,
            help,
            kind: Kind::Histogram,
            labels: &labels,
            nanos: V::NANOS,
            builtin: false,
        })?;
        self.put_bounds(index, bounds)?;
        Ok(HistogramId::at(index))
    }

    /// Replaces the buckets of one histogram, such as a metric from [`crate::semconv`].
    pub fn set_bounds<V: Sample, const N: usize>(
        &mut self,
        id: HistogramId<V, N>,
        bounds: &[V],
    ) -> Result<(), RegistryError> {
        self.put_bounds(id.0, bounds)
    }

    fn put_bounds<V: Sample>(&mut self, index: u8, bounds: &[V]) -> Result<(), RegistryError> {
        check_bounds(bounds)?;
        let mut raw = bounds.iter().map(|b| b.raw());
        let copy = self
            .arena
            .alloc_with(bounds.len(), |_| raw.next().unwrap_or(0))?;
        if let Some(Some(metric)) = self.metrics.get_mut(usize::from(index)) {
            metric.bounds = copy;
        }

        Ok(())
    }

    fn declare_scalar(
        &mut self,
        kind: Kind,
        name: &'static str,
        unit: &'static str,
        help: &'static str,
        labels: &[Label],
    ) -> Result<u8, RegistryError> {
        self.declare(&Declaration {
            name,
            unit,
            help,
            kind,
            labels,
            nanos: false,
            builtin: false,
        })
    }

    fn declare(&mut self, new: &Declaration<'_>) -> Result<u8, RegistryError> {
        if self.len == self.metrics.len() {
            return Err(RegistryError::TooManyMetrics);
        }

        let name_ok = new.name.starts_with(|c: char| c.is_ascii_alphabetic())
            && new
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-/".contains(&b));
        if !name_ok {
            return Err(RegistryError::InvalidName);
        }

        let fields = self.lay_out(new.labels)?;
        let mut prom_name =
            FixedStr::new_in(self.arena, exposition::name_bytes(new.name, new.unit))?;
        exposition::put_metric_name(&mut prom_name, new.name, new.unit, new.kind)
            .map_err(|_| RegistryError::InvalidName)?;
        let prom_name: &'a str = prom_name.into_str();

        let mut earlier = self.metrics.iter().flatten();
        if exposition::is_reserved(prom_name)
            || earlier
                .any(|m| exposition::names_clash((m.prom_name, m.kind), (prom_name, new.kind)))
        {
            return Err(RegistryError::DuplicateName);
        }

        let histogram = matches!(new.kind, Kind::Histogram);
        let row = self
            .metrics
            .iter()
            .flatten()
            .filter(|m| matches!(m.kind, Kind::Histogram) == histogram)
            .count();
        let index = self.len;
        let Some(slot) = self.metrics.get_mut(index) else {
            return Err(RegistryError::TooManyMetrics);
        };

        *slot = Some(Metric {
            name: new.name,
            help: new.help,
            prom_name,
            unit: new.unit,
            kind: new.kind,
            fields,
            bounds: &[],
            nanos: new.nanos,
            builtin: new.builtin,
            row,
            row_used: AtomicBool::new(false),
        });
        self.len += 1;
        u8::try_from(index).map_err(|_| RegistryError::TooManyMetrics)
    }

    /// Gives each label its bits in the series key.
    fn lay_out(&mut self, labels: &[Label]) -> Result<&'a [Field], RegistryError> {
        let texts = KeyTable::slots_for(self.cfg.max_series) as u64;
        for (i, label) in labels.iter().enumerate() {
            let earlier = labels.iter().take(i).map(|l| l.key);
            if !valid_label(label.key, earlier) || label.kind == LabelKind::Named(&[]) {
                return Err(RegistryError::InvalidLabel);
            }
        }

        let resolved = |label: &Label| match label.kind {
            LabelKind::Text => texts,
            _ => label.max,
        };
        let total: u32 = labels.iter().map(|l| resolved(l).bit_width()).sum();
        if total > u64::BITS - METRIC_BITS {
            return Err(RegistryError::LabelsTooWide);
        }

        let mut shift = METRIC_BITS;
        let mut rest = labels.iter();
        Ok(self.arena.alloc_with(labels.len(), |_| {
            let mut label = *rest.next().unwrap_or(&Label::number("", 0));
            label.max = resolved(&label);
            let field = Field { label, shift };
            shift += label.max.bit_width();
            field
        })?)
    }

    /// Reserves the cells of every shard and ends the declarations.
    pub fn finish(self) -> Result<&'a Telemetry<'a>, RegistryError> {
        let Self {
            arena,
            cfg,
            metrics,
            ..
        } = self;
        let metrics: &'a [Option<Metric<'a>>] = metrics;
        let histograms = || {
            metrics
                .iter()
                .flatten()
                .filter(|m| matches!(m.kind, Kind::Histogram))
        };
        let fixed_hists = histograms().count();
        let fixed_scalars = metrics.iter().flatten().count() - fixed_hists;
        // The sum, one cell per bound, and one for everything larger.
        let stride = 2 + histograms().map(|m| m.bounds.len()).max().unwrap_or(0);

        arena.section("ops.metrics");
        let telemetry = Telemetry {
            service: cfg.service,
            resource: cfg.resource,
            metrics,
            scalars: SeriesTable::new_in(arena, &cfg, fixed_scalars, 1)?,
            histograms: SeriesTable::new_in(arena, &cfg, fixed_hists, stride)?,
            texts: TextTable::new_in(arena, cfg.max_series)?,
            claimed: arena.alloc_with(usize::from(cfg.shards), |_| AtomicBool::new(false))?,
        };
        Ok(arena.alloc_val(telemetry)?)
    }
}

fn check_bounds<V: Sample>(bounds: &[V]) -> Result<(), RegistryError> {
    let increasing = bounds
        .iter()
        .zip(bounds.iter().skip(1))
        .all(|(a, b)| a.raw() < b.raw());
    if increasing {
        Ok(())
    } else {
        Err(RegistryError::InvalidBounds)
    }
}

fn valid_label<'k>(key: &str, mut taken: impl Iterator<Item = &'k str>) -> bool {
    key.starts_with(|c: char| c.is_ascii_alphabetic())
        && !exposition::is_reserved_label(key)
        && !taken.any(|other| exposition::same_name(key, other))
}

/// Every shard's metrics. Any thread may read them with [`Self::scrape`].
pub struct Telemetry<'a> {
    pub(crate) service: &'a str,
    pub(crate) resource: &'a [(&'a str, &'a str)],
    metrics: &'a [Option<Metric<'a>>],
    scalars: SeriesTable<'a>,
    histograms: SeriesTable<'a>,
    pub(crate) texts: TextTable<'a>,
    claimed: &'a [AtomicBool],
}

impl fmt::Debug for Telemetry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Telemetry")
            .field("service", &self.service)
            .field("shards", &self.claimed.len())
            .field("metrics", &self.metrics.iter().flatten().count())
            .finish_non_exhaustive()
    }
}

impl<'a> Telemetry<'a> {
    /// Hands `shard` its cells. `None` if they were handed out before, or the registry was not
    /// sized for that shard: a second writer would lose counts.
    pub fn claim(&'a self, shard: ShardId) -> Option<ShardTelemetry<'a>> {
        let taken = self
            .claimed
            .get(shard.as_usize())?
            .swap(true, Ordering::Relaxed);
        (!taken).then_some(ShardTelemetry {
            shared: self,
            shard,
            spans: None,
            _one_thread: PhantomData,
        })
    }

    /// Starts writing the current values in `format`.
    #[must_use]
    pub const fn scrape(&'a self, format: TextFormat) -> Scrape<'a> {
        Scrape::new(self, format)
    }

    /// Starts writing the current values as OTLP. `started` is when counting began, and both
    /// times are in nanoseconds since 1970.
    #[must_use]
    pub const fn export_metrics(&'a self, started: u64, now: u64) -> MetricsExport<'a> {
        MetricsExport::new(self, started, now)
    }

    /// Value of a counter series, added up over all shards.
    #[must_use]
    pub fn total<const N: usize>(&'a self, id: CounterId<N>, labels: [u64; N]) -> u64 {
        let (_, row) = self.locate(id.0, Kind::Counter, labels);
        self.scalars
            .across_shards(row, 0)
            .fold(0, u64::wrapping_add)
    }

    /// The metric of an id, and the row of its series with these label values.
    #[inline]
    fn locate<const N: usize>(
        &'a self,
        index: u8,
        kind: Kind,
        labels: [u64; N],
    ) -> (&'a Metric<'a>, usize) {
        let Some(metric) = self
            .metric(usize::from(index))
            .filter(|m| m.kind == kind && m.fields.len() == N)
        else {
            foreign_id()
        };

        let series = self.series(kind);
        let slot = if N == 0 {
            None
        } else {
            metric
                .key(index, &labels)
                .and_then(|key| series.keys.insert(key))
                .map(|(slot, _)| slot)
        };
        if slot.is_none() && !metric.row_used() {
            metric.row_used.store(true, Ordering::Relaxed);
        }

        (metric, series.row_of(metric, slot))
    }

    pub(crate) fn metric(&self, index: usize) -> Option<&'a Metric<'a>> {
        self.metrics.get(index)?.as_ref()
    }

    pub(crate) const fn series(&self, kind: Kind) -> &SeriesTable<'a> {
        match kind {
            Kind::Counter | Kind::Gauge => &self.scalars,
            Kind::Histogram => &self.histograms,
        }
    }
}

impl Metric<'_> {
    /// Key of the series with these label values, or `None` if one is out of range.
    #[inline]
    fn key(&self, index: u8, values: &[u64]) -> Option<u64> {
        let mut key = u64::from(index) + 1;
        for (field, &value) in self.fields.iter().zip(values) {
            if value > field.label.max {
                return None;
            }

            key |= value << field.shift;
        }

        Some(key)
    }

    pub(crate) fn row_used(&self) -> bool {
        self.row_used.load(Ordering::Relaxed)
    }
}

/// Keeps a type on the thread that made it.
type OneThread = PhantomData<*mut ()>;

/// One shard's cells, from [`Telemetry::claim`]. Stays on that shard's thread.
#[derive(Clone, Copy)]
pub struct ShardTelemetry<'a> {
    shared: &'a Telemetry<'a>,
    shard: ShardId,
    pub(crate) spans: Option<&'a SpanStore<'a>>,
    _one_thread: OneThread,
}

impl fmt::Debug for ShardTelemetry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardTelemetry")
            .field("shard", &self.shard)
            .field("traces", &self.traces())
            .finish_non_exhaustive()
    }
}

impl<'a> ShardTelemetry<'a> {
    #[must_use]
    #[inline]
    pub const fn shared(self) -> &'a Telemetry<'a> {
        self.shared
    }

    #[must_use]
    #[inline]
    pub const fn shard_id(self) -> ShardId {
        self.shard
    }

    /// Records traces as well, in memory from the shard's own `arena`. Whatever is told to
    /// observe with the result makes spans; [`Self::take_spans`] gets them out. Their IDs come
    /// from a fork of `rng`.
    pub fn trace_in(
        self,
        arena: &mut Arena<'a>,
        cfg: &TraceConfig,
        rng: &mut SecureRng,
    ) -> Result<Self, AllocError> {
        let queue_full = self.counter(SPAN_PROCESSOR_PROCESSED, [0, ErrorType::QueueFull as u64]);
        Ok(Self {
            spans: Some(SpanStore::new_in(arena, cfg, rng, queue_full)?),
            ..self
        })
    }

    /// Whether this shard records traces.
    #[must_use]
    #[inline]
    pub const fn traces(self) -> bool {
        self.spans.is_some()
    }

    /// Starts a span under `parent`, or a new trace if that is [`TraceContext::NONE`].
    ///
    /// Returns the context to pass on to whatever the span calls, and the span itself if it is
    /// recorded. A shard that does not trace passes `parent` on.
    #[must_use]
    #[inline]
    pub fn start_span<'p>(
        self,
        kind: SpanKind,
        parent: TraceContext<'p>,
        now: Instant,
    ) -> (TraceContext<'p>, Option<SpanRecord<'a>>) {
        self.spans
            .map_or((parent, None), |spans| spans.start(kind, parent, now))
    }

    /// The context to pass on from a place under `parent` that gets no span.
    ///
    /// Under [`TraceContext::NONE`] that is a new trace which is not recorded, and neither is
    /// anything called with it.
    #[must_use]
    pub fn skip_span(self, parent: TraceContext<'_>) -> TraceContext<'_> {
        self.spans.map_or(parent, |spans| spans.skip(parent))
    }

    /// Spans that wait for [`Self::take_spans`].
    #[must_use]
    #[inline]
    pub fn finished_spans(self) -> u32 {
        self.spans.map_or(0, SpanStore::finished)
    }

    /// Ready once `count` spans wait for [`Self::take_spans`], or as many as half of all slots.
    /// One task at a time can wait.
    pub fn poll_spans(self, count: u32, cx: &Context<'_>) -> Poll<()> {
        self.spans
            .map_or(Poll::Pending, |spans| spans.poll_finished(count, cx))
    }

    /// This shard's part of the counter series with label values `labels`.
    ///
    /// Keep the result to record the same series again without looking it up.
    #[must_use]
    #[inline]
    pub fn counter<const N: usize>(self, id: CounterId<N>, labels: [u64; N]) -> Counter<'a> {
        let (_, row) = self.row(id.0, Kind::Counter, labels);
        Counter(only_cell(row), PhantomData)
    }

    /// This shard's part of the gauge series with label values `labels`.
    #[must_use]
    #[inline]
    pub fn gauge<const N: usize>(self, id: GaugeId<N>, labels: [u64; N]) -> Gauge<'a> {
        let (_, row) = self.row(id.0, Kind::Gauge, labels);
        Gauge(only_cell(row), PhantomData)
    }

    /// This shard's part of the histogram series with label values `labels`.
    #[must_use]
    #[inline]
    pub fn histogram<V: Sample, const N: usize>(
        self,
        id: HistogramId<V, N>,
        labels: [u64; N],
    ) -> Histogram<'a, V> {
        let (metric, row) = self.row(id.0, Kind::Histogram, labels);
        Histogram {
            row,
            bounds: metric.bounds,
            _sample: PhantomData,
            _one_thread: PhantomData,
        }
    }

    /// Number that stands for `text` as the value of a [`Label::text`] label.
    ///
    /// Strings are kept forever, `max_series` of them, so pass only text from a small set: route
    /// patterns or upstream hosts, not paths or user names. A string that does not fit, or is
    /// longer than 256 bytes, counts toward the overflow series.
    #[must_use]
    #[inline]
    pub fn text(self, text: &str) -> u64 {
        self.shared.texts.intern(text)
    }

    #[inline]
    fn row<const N: usize>(
        self,
        index: u8,
        kind: Kind,
        labels: [u64; N],
    ) -> (&'a Metric<'a>, &'a [AtomicU64]) {
        let (metric, row) = self.shared.locate(index, kind, labels);
        let Some(cells) = self.shared.series(kind).row(self.shard.as_usize(), row) else {
            foreign_id()
        };

        (metric, cells)
    }
}

#[cold]
#[inline(never)]
fn foreign_id() -> ! {
    invariant_failed("metric id belongs to this registry", file!(), line!())
}

#[inline]
fn only_cell(row: &[AtomicU64]) -> &AtomicU64 {
    match row {
        [cell] => cell,
        _ => invariant_failed("row.len() == 1", file!(), line!()),
    }
}

/// Adds to a cell that only this thread writes.
#[inline]
fn bump(cell: &AtomicU64, delta: u64) {
    cell.store(
        cell.load(Ordering::Relaxed).wrapping_add(delta),
        Ordering::Relaxed,
    );
}

/// One shard's part of a counter series.
#[derive(Debug, Clone, Copy)]
pub struct Counter<'a>(&'a AtomicU64, OneThread);

impl Counter<'_> {
    #[inline]
    pub fn inc(self) {
        self.add(1);
    }

    #[inline]
    pub fn add(self, delta: u64) {
        bump(self.0, delta);
    }
}

/// One shard's part of a gauge series. The reported value is the sum of all parts.
#[derive(Debug, Clone, Copy)]
pub struct Gauge<'a>(&'a AtomicU64, OneThread);

impl Gauge<'_> {
    #[inline]
    pub fn inc(self) {
        self.add(1);
    }

    #[inline]
    pub fn dec(self) {
        self.add(-1);
    }

    #[inline]
    pub fn add(self, delta: i64) {
        bump(self.0, delta.cast_unsigned());
    }

    /// Replaces this shard's part.
    #[inline]
    pub fn set(self, value: i64) {
        self.0.store(value.cast_unsigned(), Ordering::Relaxed);
    }
}

/// One shard's part of a histogram series.
#[derive(Debug, Clone, Copy)]
pub struct Histogram<'a, V> {
    /// The sum, then one count per bucket.
    row: &'a [AtomicU64],
    bounds: &'a [u64],
    _sample: PhantomData<V>,
    _one_thread: OneThread,
}

impl<V: Sample> Histogram<'_, V> {
    #[inline]
    pub fn record(self, value: V) {
        let raw = value.raw();
        let bucket = self.bounds.partition_point(|&bound| bound < raw);
        if let Some((sum, buckets)) = self.row.split_first()
            && let Some(count) = buckets.get(bucket)
        {
            bump(count, 1);
            // A sum that stops growing is a milder error than one that wraps to zero.
            sum.store(
                sum.load(Ordering::Relaxed).saturating_add(raw),
                Ordering::Relaxed,
            );
        }
    }
}
