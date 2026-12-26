//! Trace context, sampling, and the spans one shard records.
//!
//! [`TraceContext`] is what travels between processes, in the W3C `traceparent` and `tracestate`
//! headers. A span that is sampled takes one slot of its shard's memory and is written there as
//! OTLP while it runs, so exporting it is a copy. When all slots are taken, new spans are counted
//! and dropped. Nothing ever waits for an exporter.

use core::cell::{Cell, RefCell};
use core::fmt;
use core::task::{Context, Poll, Waker};

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::CapError;
use carbyne_rand::SecureRng;
use carbyne_sys::invariant;
use carbyne_sys::invariant::invariant_failed;
use carbyne_time::Instant;

use crate::metrics::Counter;
use crate::proto::{self, Sink};

/// Longest `tracestate` that is passed on. The standard asks for at least this much.
const MAX_STATE_BYTES: usize = 512;

/// A span's place in its trace, to pass on to whatever the span calls.
///
/// [`Self::NONE`] stands for "not part of a trace" and is accepted wherever a parent is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext<'a> {
    /// High half and low half. Both are zero in [`Self::NONE`] only. A `u128` would align
    /// whatever holds this to 16 bytes.
    trace_id: [u64; 2],
    span_id: u64,
    state: &'a str,
    sampled: bool,
    remote: bool,
}

impl Default for TraceContext<'_> {
    #[inline]
    fn default() -> Self {
        Self::NONE
    }
}

impl<'a> TraceContext<'a> {
    pub const NONE: Self = Self {
        trace_id: [0; 2],
        span_id: 0,
        state: "",
        sampled: false,
        remote: false,
    };

    /// Reads the values of a caller's `traceparent` and `tracestate` headers. Gives
    /// [`Self::NONE`] if `traceparent` is malformed, as the standard asks.
    ///
    /// A `tracestate` longer than 512 bytes loses entries at its end.
    #[must_use]
    pub fn parse(traceparent: &[u8], tracestate: &'a str) -> Self {
        Self::parse_ids(traceparent).map_or(Self::NONE, |(trace_id, span_id, sampled)| Self {
            trace_id: halves(trace_id),
            span_id,
            state: whole_entries(tracestate),
            sampled,
            remote: true,
        })
    }

    /// The place of the span `span_id` in the trace `trace_id`, such as from a log record. Gives
    /// [`Self::NONE`] if either is zero.
    #[must_use]
    pub const fn new(trace_id: u128, span_id: u64, sampled: bool) -> Self {
        if trace_id == 0 || span_id == 0 {
            return Self::NONE;
        }

        Self {
            trace_id: halves(trace_id),
            span_id,
            sampled,
            ..Self::NONE
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn parse_ids(raw: &[u8]) -> Option<(u128, u64, bool)> {
        let version = hex(raw.get(..2)?)?;
        // Later versions may append fields, but not to version zero.
        let ends_well = match raw.get(55) {
            None => true,
            Some(&next) => version != 0 && next == b'-',
        };
        let dashes = [2, 35, 52].iter().all(|&at| raw.get(at) == Some(&b'-'));
        let trace_id = hex(raw.get(3..35)?)?;
        let span_id = hex(raw.get(36..52)?)? as u64;
        let flags = hex(raw.get(53..55)?)?;
        let ok = version != 0xff && ends_well && dashes && trace_id != 0 && span_id != 0;
        ok.then_some((trace_id, span_id, flags & 1 == 1))
    }

    /// Value of the `traceparent` header that makes this the parent of the next span.
    #[must_use]
    pub fn traceparent(&self) -> [u8; 55] {
        let mut out = *b"00-00000000000000000000000000000000-0000000000000000-00";
        let [high, low] = self.trace_id;
        for (at, id) in [(3, high), (19, low), (36, self.span_id)] {
            if let Some(digits) = out.get_mut(at..at + 16) {
                digits.copy_from_slice(&hex_digits(id));
            }
        }

        out[54] += u8::from(self.sampled);
        out
    }

    /// Value of the `tracestate` header to send along: what other tracing systems left there.
    #[must_use]
    #[inline]
    pub const fn tracestate(&self) -> &'a str {
        self.state
    }

    /// The same place without `tracestate`, so that it can outlive the request it came from.
    ///
    /// Forwarding `tracestate` keeps the traces of other vendors' tools whole. Drop it only if
    /// you have none of those, or if a task that runs on after the request needs the context.
    #[must_use]
    #[inline]
    pub const fn detach(self) -> TraceContext<'static> {
        TraceContext { state: "", ..self }
    }

    #[must_use]
    #[inline]
    pub const fn is_none(&self) -> bool {
        self.trace_id() == 0
    }

    #[must_use]
    #[inline]
    pub const fn trace_id(&self) -> u128 {
        let [high, low] = self.trace_id;
        (high as u128) << 64 | low as u128
    }

    #[must_use]
    #[inline]
    pub const fn span_id(&self) -> u64 {
        self.span_id
    }

    /// Whether the span is recorded.
    #[must_use]
    #[inline]
    pub const fn is_sampled(&self) -> bool {
        self.sampled
    }
}

#[allow(clippy::cast_possible_truncation)]
const fn halves(trace_id: u128) -> [u64; 2] {
    [(trace_id >> 64) as u64, trace_id as u64]
}

/// `value` as 16 lowercase hexadecimal digits, eight of them at a time.
fn hex_digits(value: u64) -> [u8; 16] {
    let eight = |half: u64| {
        // One digit per byte.
        let x = (half << 16 | half) & 0x0000_ffff_0000_ffff;
        let x = (x << 8 | x) & 0x00ff_00ff_00ff_00ff;
        let x = (x << 4 | x) & 0x0f0f_0f0f_0f0f_0f0f;
        // One for each digit over nine, which adding six carries into the upper half.
        let letters = (x + 0x0606_0606_0606_0606) >> 4 & 0x0101_0101_0101_0101;
        x + 0x3030_3030_3030_3030 + letters * u64::from(b'a' - b'0' - 10)
    };
    let digits = u128::from(eight(value >> 32)) << 64 | u128::from(eight(value & 0xffff_ffff));
    digits.to_be_bytes()
}

/// Lowercase hex digits as a number.
fn hex(digits: &[u8]) -> Option<u128> {
    digits.iter().try_fold(0, |value, &digit| {
        let digit = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            _ => return None,
        };
        Some(value << 4 | u128::from(digit))
    })
}

/// The longest start of `state` that is within the limit and does not cut an entry in two.
fn whole_entries(state: &str) -> &str {
    if state.len() <= MAX_STATE_BYTES {
        return state;
    }

    let mut kept = "";
    for (at, _) in state.match_indices(',') {
        match state.get(..at) {
            Some(shorter) if at <= MAX_STATE_BYTES => kept = shorter,
            _ => break,
        }
    }

    kept
}

/// Chooses which traces are recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sampler {
    /// Share of traces to record, out of 2^63.
    share: u64,
    callers: Callers,
}

/// What a caller from elsewhere decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Callers {
    Nothing,
    Trace,
    TraceAndRecording,
}

impl Sampler {
    /// Records `share` (0 to 1) of all requests and starts a new trace at each one that arrives,
    /// linked to the caller's. For servers that strangers can reach: nobody outside can choose
    /// what is recorded.
    #[must_use]
    pub const fn restart(share: f64) -> Self {
        Self::new(share, Callers::Nothing)
    }

    /// Continues the caller's trace, but records `share` (0 to 1) of all traces, whether the
    /// caller does or not. `OpenTelemetry` calls this `traceidratio`.
    #[must_use]
    pub const fn ratio(share: f64) -> Self {
        Self::new(share, Callers::Trace)
    }

    /// Continues the caller's trace and records it if the caller does. Records `share` (0 to 1)
    /// of the traces that start here. For servers that only your own services call.
    #[must_use]
    pub const fn parent_or_ratio(share: f64) -> Self {
        Self::new(share, Callers::TraceAndRecording)
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    const fn new(share: f64, callers: Callers) -> Self {
        const ALL: u64 = 1 << 63;
        // The cast gives zero for negative numbers and NaN.
        let scaled = (share * ALL as f64) as u64;
        Self {
            share: if scaled > ALL { ALL } else { scaled },
            callers,
        }
    }

    /// Other SDKs compare the same bits, so services with the same share agree on a trace.
    #[inline]
    const fn takes(self, trace_id_low: u64) -> bool {
        trace_id_low >> 1 < self.share
    }
}

/// How one shard traces, for [`crate::ShardTelemetry::trace_in`].
#[derive(Debug, Clone, Copy)]
pub struct TraceConfig {
    pub sampler: Sampler,

    /// Spans kept at once, whether they are running or wait to be exported.
    pub max_spans: u32,

    /// Memory for one span. Attributes that do not fit are counted and dropped.
    pub span_bytes: u16,
}

impl TraceConfig {
    /// 2,048 spans of 1 KiB. A usual HTTP span takes 350 bytes.
    #[must_use]
    pub const fn new(sampler: Sampler) -> Self {
        Self {
            sampler,
            max_spans: 2_048,
            span_bytes: 1_024,
        }
    }
}

/// What a span stands for. The numbers are those of OTLP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SpanKind {
    /// Work inside this process.
    Internal = 1,

    /// Handling a request from elsewhere.
    Server = 2,

    /// A request to elsewhere, until its response is here.
    Client = 3,

    /// Handing over a message that is processed later.
    Producer = 4,

    /// Processing a message.
    Consumer = 5,
}

/// Value of an attribute of a span or log record.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AttrValue<'a> {
    Str(&'a str),
    Bytes(&'a [u8]),
    Bool(bool),
    Int(i64),
    Float(f64),
}

impl<'a> From<&'a str> for AttrValue<'a> {
    #[inline]
    fn from(value: &'a str) -> Self {
        Self::Str(value)
    }
}

impl From<bool> for AttrValue<'_> {
    #[inline]
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for AttrValue<'_> {
    #[inline]
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<i32> for AttrValue<'_> {
    #[inline]
    fn from(value: i32) -> Self {
        Self::Int(value.into())
    }
}

impl From<u16> for AttrValue<'_> {
    #[inline]
    fn from(value: u16) -> Self {
        Self::Int(value.into())
    }
}

impl From<u32> for AttrValue<'_> {
    #[inline]
    fn from(value: u32) -> Self {
        Self::Int(value.into())
    }
}

/// OTLP has no unsigned integers, so a value above `i64::MAX` becomes that.
impl From<u64> for AttrValue<'_> {
    #[inline]
    fn from(value: u64) -> Self {
        Self::Int(i64::try_from(value).unwrap_or(i64::MAX))
    }
}

impl From<f64> for AttrValue<'_> {
    #[inline]
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

/// End of a list of slots.
const NIL: u32 = u32::MAX;

/// Which slots are free, and which hold finished spans.
struct SlotLists<'a> {
    /// For each slot, the one after it in its list.
    next: &'a [Cell<u32>],
    free: Cell<u32>,
    oldest: Cell<u32>,
    newest: Cell<u32>,
    finished: Cell<u32>,
    /// Whom to wake once so many spans have finished.
    waiter: Cell<Option<Waker>>,
    wake_at: Cell<usize>,
}

/// Memory for one span.
struct Slot<'a> {
    lists: &'a SlotLists<'a>,
    bytes: &'a [Cell<u8>],
    at: u32,
    len: Cell<u16>,
    /// Attributes that did not fit.
    lost: Cell<u16>,
    named: Cell<bool>,
    failed: Cell<bool>,
    builtin: Cell<bool>,
}

/// Memory for the spans of one shard.
pub(crate) struct SpanStore<'a> {
    pub(crate) sampler: Sampler,
    rng: RefCell<SecureRng>,
    lists: &'a SlotLists<'a>,
    slots: &'a [Slot<'a>],
    /// Counts the spans dropped because every slot was taken.
    queue_full: Counter<'a>,
}

// Every span starts with these fields, each at a fixed place, as part of a `ScopeSpans`.
const START_AT: usize = 4;
const END_AT: usize = 13;
const TRACE_ID_AT: usize = 23;
const SPAN_ID_AT: usize = 41;
/// Where the fields of varying length begin.
const FIXED_BYTES: usize = 57;

/// Kept free for what [`SpanRecord::end`] adds: the status and the number of lost attributes.
const END_BYTES: usize = 8;

/// Kept free until the span has a name. A name often depends on what is known last, such as the
/// route of a request, and what is added after it can use the rest.
const NAME_BYTES: usize = 128;

/// Fewest bytes a span can work with: its fixed part, a parent, a link, and a short name.
const MIN_SPAN_BYTES: u16 = 256;

/// Most bytes of a span, so that its length fits in 14 bits.
const MAX_SPAN_BYTES: u16 = 16_384;

/// Number of the field that holds a span's attributes.
const ATTRIBUTES: u32 = 9;

const HAS_IS_REMOTE: u32 = 0x100;
const IS_REMOTE: u32 = 0x200;

const fn link_flags(to: &TraceContext<'_>) -> u32 {
    to.sampled as u32 | HAS_IS_REMOTE | if to.remote { IS_REMOTE } else { 0 }
}

impl<'a> SpanStore<'a> {
    pub(crate) fn new_in(
        arena: &mut Arena<'a>,
        cfg: &TraceConfig,
        rng: &mut SecureRng,
        queue_full: Counter<'a>,
    ) -> Result<&'a Self, AllocError> {
        let count = cfg.max_spans.min(NIL - 1);
        let span_bytes = usize::from(cfg.span_bytes.clamp(MIN_SPAN_BYTES, MAX_SPAN_BYTES));
        let total = span_bytes
            .checked_mul(count as usize)
            .ok_or(AllocError::LayoutOverflow)?;

        arena.section("ops.spans");
        let next = arena.alloc_with(count as usize, |_| Cell::new(NIL))?;
        let lists: &'a SlotLists<'a> = arena.alloc_val(SlotLists {
            next,
            free: Cell::new(NIL),
            oldest: Cell::new(NIL),
            newest: Cell::new(NIL),
            finished: Cell::new(0),
            waiter: Cell::new(None),
            wake_at: Cell::new(0),
        })?;
        // The first slot ends up on top.
        for at in (0..count).rev() {
            lists.release(at);
        }

        let bytes: &'a [Cell<u8>] = arena.alloc_with(total, |_| Cell::new(0))?;
        let mut parts = (0..).zip(bytes.chunks_exact(span_bytes));
        let slots = arena.alloc_with(count as usize, |_| {
            let (at, bytes) = parts.next().unwrap_or((NIL, &[]));
            Slot {
                lists,
                bytes,
                at,
                len: Cell::new(0),
                lost: Cell::new(0),
                named: Cell::new(false),
                failed: Cell::new(false),
                builtin: Cell::new(false),
            }
        })?;
        Ok(arena.alloc_val(Self {
            sampler: cfg.sampler,
            rng: RefCell::new(rng.fork()),
            lists,
            slots,
            queue_full,
        })?)
    }

    /// Random IDs, none of them zero. Up to four cost no more than one.
    #[inline]
    fn ids<const N: usize>(&self) -> [u64; N] {
        let mut ids = [[0; 8]; N];
        self.rng.borrow_mut().fill_bytes(ids.as_flattened_mut());
        ids.map(|id| u64::from_le_bytes(id).max(1))
    }

    /// The place under which a new span continues a trace, and whether that is recorded. `None`
    /// if the span begins a trace.
    const fn continued<'p>(&self, parent: TraceContext<'p>) -> Option<TraceContext<'p>> {
        if parent.is_none() {
            return None;
        }

        match self.sampler.callers {
            Callers::Nothing if parent.remote => None,
            Callers::Trace if parent.remote => {
                let [_, low] = parent.trace_id;
                let sampled = self.sampler.takes(low);
                Some(TraceContext { sampled, ..parent })
            }
            _ => Some(parent),
        }
    }

    /// What to pass on from a place under `parent` that has no span.
    pub(crate) fn skip<'p>(&self, parent: TraceContext<'p>) -> TraceContext<'p> {
        self.continued(parent).unwrap_or_else(|| self.unrecorded())
    }

    /// The first place in a new trace that is not recorded.
    fn unrecorded(&self) -> TraceContext<'static> {
        let [high, low, span_id] = self.ids();
        TraceContext {
            trace_id: [high, low],
            span_id,
            ..TraceContext::NONE
        }
    }

    pub(crate) fn start<'p>(
        &'a self,
        kind: SpanKind,
        parent: TraceContext<'p>,
        now: Instant,
    ) -> (TraceContext<'p>, Option<SpanRecord<'a>>) {
        if let Some(parent) = self.continued(parent) {
            if !parent.sampled {
                return (parent, None);
            }

            let [span_id] = self.ids();
            let context = TraceContext {
                span_id,
                remote: false,
                ..parent
            };
            // Without room for it, what the span calls belongs to the nearest span there is.
            return self
                .open(kind, &context, &parent, now)
                .map_or((parent, None), |record| (context, Some(record)));
        }

        // Services with the same share agree on a trace by its ID, so it stays the same even if
        // the trace is not recorded.
        let unrecorded = self.unrecorded();
        let [_, low] = unrecorded.trace_id;
        if self.sampler.takes(low) {
            let context = TraceContext {
                sampled: true,
                ..unrecorded
            };
            if let Some(record) = self.open(kind, &context, &TraceContext::NONE, now) {
                if !parent.is_none() {
                    record.link(&parent);
                }

                return (context, Some(record));
            }
        }

        (unrecorded, None)
    }

    fn open(
        &'a self,
        kind: SpanKind,
        context: &TraceContext<'_>,
        parent: &TraceContext<'_>,
        now: Instant,
    ) -> Option<SpanRecord<'a>> {
        let Some(slot) = self.lists.take_free().and_then(|at| self.slot(at)) else {
            self.queue_full.inc();
            return None;
        };

        slot.len.set(0);
        slot.lost.set(0);
        slot.named.set(false);
        slot.failed.set(false);
        slot.builtin.set(false);

        let record = SpanRecord(slot);
        let flags = 1 | if parent.is_none() {
            0
        } else {
            link_flags(parent) & !1
        };
        let written = record.write(|out| {
            // The length of the span itself is filled in at the end.
            out.put(&[0x12, 0, 0])?;
            proto::fixed64(out, 7, now.as_nanos())?;
            proto::fixed64(out, 8, 0)?;
            proto::text(out, 1, &[&context.trace_id().to_be_bytes()])?;
            proto::text(out, 2, &[&context.span_id.to_be_bytes()])?;
            proto::fixed32(out, 16, flags)?;
            proto::uint(out, 6, kind as u64)?;
            invariant!(out.len() == FIXED_BYTES);
            if !parent.is_none() {
                proto::text(out, 4, &[&parent.span_id.to_be_bytes()])?;
            }

            Ok(())
        });
        invariant!(written);
        if !context.state.is_empty() {
            // It is an extra here. What matters is that it is passed on.
            let _ = record.write(|out| proto::text(out, 3, &[context.state.as_bytes()]));
        }

        Some(record)
    }

    fn slot(&self, at: u32) -> Option<&'a Slot<'a>> {
        self.slots.get(at as usize)
    }

    pub(crate) const fn finished(&self) -> u32 {
        self.lists.finished.get()
    }

    pub(crate) fn poll_finished(&self, count: u32, cx: &Context<'_>) -> Poll<()> {
        let count = (count as usize).min(self.slots.len() / 2).max(1);
        if self.finished() as usize >= count {
            return Poll::Ready(());
        }

        self.lists.wake_at.set(count);
        self.lists.waiter.set(Some(cx.waker().clone()));
        Poll::Pending
    }

    /// Takes the span that finished first, if `take` succeeds with whether a carbyne crate made
    /// it and with its bytes. Times are moved forward by `epoch` nanoseconds.
    pub(crate) fn pop(
        &self,
        epoch: u64,
        take: impl FnOnce(bool, &[Cell<u8>]) -> Result<(), CapError>,
    ) -> Result<(), CapError> {
        let Some(slot) = self.slot(self.lists.oldest.get()) else {
            return Ok(());
        };

        let shift = |by: u64| {
            for field in [START_AT, END_AT] {
                let nanos = u64::from_le_bytes(read(slot.bytes, field)).wrapping_add(by);
                overwrite(slot.bytes, field, &nanos.to_le_bytes());
            }
        };
        shift(epoch);
        if let Err(full) = take(slot.builtin.get(), slot.written()) {
            shift(epoch.wrapping_neg());
            return Err(full);
        }

        self.lists.take_oldest();
        self.lists.release(slot.at);
        Ok(())
    }
}

impl SlotLists<'_> {
    fn after(&self, at: u32) -> &Cell<u32> {
        let Some(next) = self.next.get(at as usize) else {
            invariant_failed("span slot exists", file!(), line!())
        };

        next
    }

    fn release(&self, at: u32) {
        self.after(at).set(self.free.replace(at));
    }

    fn take_free(&self) -> Option<u32> {
        let at = self.free.get();
        if at == NIL {
            return None;
        }

        self.free.set(self.after(at).get());
        Some(at)
    }

    fn finish(&self, at: u32) {
        self.after(at).set(NIL);
        match self.newest.replace(at) {
            NIL => self.oldest.set(at),
            last => self.after(last).set(at),
        }

        self.finished.set(self.finished.get() + 1);
        if self.finished.get() as usize == self.wake_at.get()
            && let Some(waiter) = self.waiter.take()
        {
            waiter.wake();
        }
    }

    fn take_oldest(&self) {
        self.oldest.set(self.after(self.oldest.get()).get());
        if self.oldest.get() == NIL {
            self.newest.set(NIL);
        }

        self.finished.set(self.finished.get() - 1);
    }
}

impl<'a> Slot<'a> {
    fn written(&self) -> &'a [Cell<u8>] {
        self.bytes.get(..usize::from(self.len.get())).unwrap_or(&[])
    }
}

fn read<const N: usize>(bytes: &[Cell<u8>], at: usize) -> [u8; N] {
    let mut out = [0; N];
    for (dst, src) in out.iter_mut().zip(bytes.iter().skip(at)) {
        *dst = src.get();
    }

    out
}

#[inline]
fn overwrite(bytes: &[Cell<u8>], at: usize, new: &[u8]) {
    for (dst, &src) in bytes.iter().skip(at).zip(new) {
        dst.set(src);
    }
}

/// Appends to a slot.
struct SlotWriter<'s> {
    bytes: &'s [Cell<u8>],
    len: usize,
}

impl Sink for SlotWriter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn put(&mut self, src: &[u8]) -> Result<(), CapError> {
        let dst = self.bytes.get(self.len..).and_then(|b| b.get(..src.len()));
        for (dst, &src) in dst.ok_or(CapError)?.iter().zip(src) {
            dst.set(src);
        }

        self.len += src.len();
        Ok(())
    }

    #[inline]
    fn patch(&mut self, at: usize, new: &[u8]) {
        overwrite(self.bytes, at, new);
    }
}

/// A sampled span that has not ended, from [`crate::ShardTelemetry::start_span`].
///
/// [`Self::end`] hands it to the exporter. Dropping it instead leaves no trace of it.
#[must_use]
pub struct SpanRecord<'a>(&'a Slot<'a>);

impl fmt::Debug for SpanRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpanRecord")
            .field("context", &self.context(TraceContext::NONE))
            .finish_non_exhaustive()
    }
}

impl SpanRecord<'_> {
    /// Runs `f` on the end of the span. If that does not fit, the span stays as it was.
    fn write(&self, f: impl FnOnce(&mut SlotWriter<'_>) -> Result<(), CapError>) -> bool {
        self.write_within(self.0.bytes.len() - END_BYTES, f)
    }

    /// Adds an attribute, or counts it if it does not fit.
    fn write_attribute(&self, f: impl FnOnce(&mut SlotWriter<'_>) -> Result<(), CapError>) {
        if !self.write_within(self.attribute_limit(), f) {
            let lost = &self.0.lost;
            lost.set(lost.get().saturating_add(1));
        }
    }

    const fn attribute_limit(&self) -> usize {
        let for_name = if self.0.named.get() { 0 } else { NAME_BYTES };
        self.0.bytes.len() - END_BYTES - for_name
    }

    #[allow(clippy::cast_possible_truncation)]
    fn write_within(
        &self,
        limit: usize,
        f: impl FnOnce(&mut SlotWriter<'_>) -> Result<(), CapError>,
    ) -> bool {
        let mut out = SlotWriter {
            bytes: self.0.bytes.get(..limit).unwrap_or(&[]),
            len: usize::from(self.0.len.get()),
        };
        let fits = f(&mut out).is_ok();
        if fits {
            self.0.len.set(out.len as u16);
        }

        fits
    }

    /// The context that came with this span when it was started under `parent`.
    #[must_use]
    pub fn context<'p>(&self, parent: TraceContext<'p>) -> TraceContext<'p> {
        let bytes = self.0.bytes;
        let trace_id = halves(u128::from_be_bytes(read(bytes, TRACE_ID_AT)));
        TraceContext {
            trace_id,
            span_id: u64::from_be_bytes(read(bytes, SPAN_ID_AT)),
            state: if trace_id == parent.trace_id {
                parent.state
            } else {
                ""
            },
            sampled: true,
            remote: false,
        }
    }

    /// Bytes left for attributes. One takes up to 11 bytes besides its key and text. Another 128
    /// bytes are kept free until the span has its name.
    #[must_use]
    pub fn room(&self) -> usize {
        let used = usize::from(self.0.len.get());
        self.attribute_limit().saturating_sub(used)
    }

    /// Says that a carbyne crate made this span, and not the application.
    pub fn mark_builtin(&self) {
        self.0.builtin.set(true);
    }

    /// Names the span, with `parts` joined together. Call it once.
    pub fn name<const N: usize>(&self, parts: [&str; N]) {
        let _ = self.write(|out| proto::text(out, 5, &parts.map(str::as_bytes)));
        self.0.named.set(true);
    }

    /// Adds an attribute under a key that the span does not have yet.
    #[inline]
    pub fn add<'v>(&self, key: &str, value: impl Into<AttrValue<'v>>) {
        let value = value.into();
        self.write_attribute(|out| proto::attribute(out, ATTRIBUTES, key, value));
    }

    /// Like [`Self::add`], for a string that consists of `parts`.
    pub fn add_joined<const N: usize>(&self, key: &str, parts: [&str; N]) {
        let parts = parts.map(str::as_bytes);
        self.write_attribute(|out| proto::joined_attribute(out, ATTRIBUTES, key, &parts));
    }

    /// Adds an attribute, in place of the one that has this key already.
    pub fn set<'v>(&self, key: &str, value: impl Into<AttrValue<'v>>) {
        self.remove(key);
        self.add(key, value);
    }

    #[allow(clippy::cast_possible_truncation)]
    fn remove(&self, key: &str) {
        let bytes = self.0.written();
        let Some((start, end)) = find_attribute(bytes, key) else {
            return;
        };

        for (dst, src) in bytes.iter().skip(start).zip(bytes.iter().skip(end)) {
            dst.set(src.get());
        }

        self.0.len.set((bytes.len() - (end - start)) as u16);
    }

    /// Points to a span in another trace that this one has to do with.
    pub fn link(&self, to: &TraceContext<'_>) {
        let _ = self.write(|out| {
            proto::message(out, 13, |out| {
                proto::text(out, 1, &[&to.trace_id().to_be_bytes()])?;
                proto::text(out, 2, &[&to.span_id.to_be_bytes()])?;
                proto::fixed32(out, 6, link_flags(to))
            })
        });
    }

    /// Marks the span as failed, with the kind of error as its `error.type`.
    pub fn fail(&self, error_type: &str) {
        self.0.failed.set(true);
        self.set("error.type", error_type);
    }

    /// Ends the span at `now` and queues it for export.
    #[allow(clippy::cast_possible_truncation)]
    pub fn end(self, now: Instant) {
        let slot = self.0;
        let written = self.write_within(slot.bytes.len(), |out| {
            if slot.failed.get() {
                // Status { code: ERROR }
                out.put(&[0x7a, 2, 0x18, 2])?;
            }

            if slot.lost.get() > 0 {
                proto::uint(out, 10, u64::from(slot.lost.get()))?;
            }

            Ok(())
        });
        invariant!(written);

        overwrite(slot.bytes, END_AT, &now.as_nanos().to_le_bytes());
        let len = slot.len.get() - 3;
        overwrite(slot.bytes, 1, &[len as u8 | 0x80, (len >> 7) as u8]);

        core::mem::forget(self);
        slot.lists.finish(slot.at);
    }
}

impl Drop for SpanRecord<'_> {
    fn drop(&mut self) {
        self.0.lists.release(self.0.at);
    }
}

/// Where the attribute called `key` begins and ends.
fn find_attribute(bytes: &[Cell<u8>], key: &str) -> Option<(usize, usize)> {
    const ATTRIBUTE: u8 = 9 << 3 | 2;
    const { assert!(ATTRIBUTES == 9) };
    // A length has one or two bytes in a slot.
    let length = |at: usize| {
        let low = bytes.get(at)?.get();
        if low < 0x80 {
            return Some((usize::from(low), at + 1));
        }

        let high = bytes.get(at + 1)?.get();
        Some((usize::from(low & 0x7f) | usize::from(high) << 7, at + 2))
    };

    // Everything past the fixed part has a length: parent, state, name, attributes, links.
    let mut at = FIXED_BYTES;
    loop {
        let field = bytes.get(at)?.get();
        let (len, body) = length(at + 1)?;
        let end = body + len;
        if field == ATTRIBUTE
            && let Some((key_len, key_at)) = length(body + 1)
            && let Some(found) = bytes.get(key_at..key_at + key_len)
            && found.iter().map(Cell::get).eq(key.bytes())
        {
            return Some((at, end));
        }

        at = end;
    }
}
