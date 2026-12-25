use core::fmt;
use core::fmt::Write;
use core::mem::MaybeUninit;
use core::task::{Context, Poll, Waker};

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, RingBuf};
use carbyne_ops::semconv::{ErrorType, LOG_PROCESSOR_PROCESSED};
use carbyne_ops::{AttrValue, Attributes, LogRecord, LogsRequest, ShardTelemetry, TraceContext};
use carbyne_time::Clock;

use super::format::{LogFormat, decode_and_format_with};
use super::record::{
    DecodeError, Field, FieldValue, Level, RECORD_HEADER_LEN, RecordView, compute_frame_len,
    decode_and_format_record, decode_record, encode_field, encode_frame_into_buf,
    make_header_bytes, trace_bytes,
};

/// Behavior when a new trace record does not fit in the remaining ring capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OverflowPolicy {
    /// Reject the incoming event, preserving earlier records (root-cause preservation).
    DropNewest,

    /// Evict whole oldest records from the ring head until the new record fits (flight recorder).
    DropOldest,
}

/// Explicit outcome returned by [`Tracer::emit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmitOutcome {
    /// Record was encoded and appended to the ring buffer.
    Written { bytes: usize, evicted: usize },

    /// Event was below the configured verbosity threshold (`level > max_level`).
    Filtered,

    /// Ring had insufficient space under [`OverflowPolicy::DropNewest`].
    Dropped,

    /// Single record exceeded the ring's total capacity or the 65535-byte frame limit.
    TooLarge,
}

/// Error returned when popping a framed record from a [`Tracer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PopRecordError {
    /// Caller's destination slice was smaller than the next record's `frame_len`.
    BufferTooSmall { needed: usize },

    /// Ring head contained a corrupted or partially consumed frame.
    CorruptFrame,
}

impl fmt::Display for PopRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::BufferTooSmall { .. } => "destination buffer smaller than trace record frame",
            Self::CorruptFrame => "corrupted or partially consumed trace record frame",
        };

        f.pad(msg)
    }
}

impl core::error::Error for PopRecordError {}

/// Accounting counters maintained by [`Tracer`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TracerStats {
    pub written_events: u64,
    pub written_bytes: u64,
    pub filtered_events: u64,
    pub dropped_events: u64,
    pub evicted_events: u64,
}

const WRAP_STACK_BUF_LEN: usize = 128;

/// Allocation-free structured trace sink backed by a power-of-two [`RingBuf`] and explicit [`Clock`].
pub struct Tracer<'a, C> {
    ring: RingBuf<'a, u8>,
    clock: C,
    max_level: Level,
    overflow: OverflowPolicy,
    partial_frame_rem: u16,
    /// Whole records in the ring.
    records: u32,
    stats: TracerStats,
    /// Lost records that [`Self::take_logs`] has reported.
    reported_lost: u64,
    /// Whom to wake once so many records wait.
    waiter: Option<(u32, Waker)>,
}

impl<C: fmt::Debug> fmt::Debug for Tracer<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tracer")
            .field("clock", &self.clock)
            .field("max_level", &self.max_level)
            .field("overflow", &self.overflow)
            .field("buffered_bytes", &self.ring.len())
            .field("capacity_bytes", &self.ring.capacity())
            .field("stats", &self.stats)
            .finish()
    }
}

impl<'a, C: Clock> Tracer<'a, C> {
    /// Wraps a power-of-two backing byte slice (returns `None` if `buf.len()` is not 0 or a power of two).
    #[must_use]
    #[inline]
    pub fn from_uninit_slice(
        buf: &'a mut [MaybeUninit<u8>],
        clock: C,
        max_level: Level,
        overflow: OverflowPolicy,
    ) -> Option<Self> {
        let ring = RingBuf::from_uninit_slice(buf)?;
        Some(Self {
            ring,
            clock,
            max_level,
            overflow,
            partial_frame_rem: 0,
            records: 0,
            stats: TracerStats::default(),
            reported_lost: 0,
            waiter: None,
        })
    }

    /// Allocates a power-of-two ring buffer of at least `min_capacity_bytes` inside `arena`.
    #[inline]
    pub fn new_in(
        arena: &mut Arena<'a>,
        min_capacity_bytes: usize,
        clock: C,
        max_level: Level,
        overflow: OverflowPolicy,
    ) -> Result<Self, AllocError> {
        let ring = RingBuf::new_in(arena, min_capacity_bytes)?;
        Ok(Self {
            ring,
            clock,
            max_level,
            overflow,
            partial_frame_rem: 0,
            records: 0,
            stats: TracerStats::default(),
            reported_lost: 0,
            waiter: None,
        })
    }

    #[must_use]
    #[inline]
    pub const fn clock(&self) -> &C {
        &self.clock
    }

    #[inline]
    pub const fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    #[must_use]
    #[inline]
    pub const fn max_level(&self) -> Level {
        self.max_level
    }

    #[inline]
    pub const fn set_max_level(&mut self, level: Level) {
        self.max_level = level;
    }

    #[must_use]
    #[inline]
    pub const fn overflow_policy(&self) -> OverflowPolicy {
        self.overflow
    }

    #[inline]
    pub const fn set_overflow_policy(&mut self, policy: OverflowPolicy) {
        self.overflow = policy;
    }

    #[must_use]
    #[inline]
    pub const fn stats(&self) -> TracerStats {
        self.stats
    }

    #[must_use]
    #[inline]
    pub const fn len_bytes(&self) -> usize {
        self.ring.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity_bytes(&self) -> usize {
        self.ring.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn remaining_bytes(&self) -> usize {
        self.ring.remaining()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    /// Number of whole records that wait to be read.
    #[must_use]
    #[inline]
    pub const fn records(&self) -> u32 {
        self.records
    }

    #[inline]
    pub fn clear(&mut self) {
        self.ring.clear();
        self.partial_frame_rem = 0;
        self.records = 0;
    }

    /// Consumes the whole record of `frame_len` bytes at the head.
    #[inline]
    fn consume_record(&mut self, frame_len: usize) {
        let _ = self.ring.consume_front(frame_len);
        self.records = self.records.wrapping_sub(1);
    }

    /// Returns the buffered raw binary frames as up to two contiguous slices for zero-copy batch I/O.
    #[must_use]
    #[inline]
    pub const fn peek_raw_slices(&self) -> (&[u8], &[u8]) {
        self.ring.as_slices()
    }

    /// Advances the ring head by `count` bytes after an external batch flush completes,
    /// tracking frame boundaries across partial flushes.
    #[allow(clippy::cast_possible_truncation)]
    pub fn consume_raw_bytes(&mut self, count: usize) -> usize {
        let avail = self.ring.len();
        let to_consume = count.min(avail);
        if to_consume == 0 {
            return 0;
        }

        if to_consume == avail {
            self.clear();
            return avail;
        }

        let mut rem = to_consume;
        if self.partial_frame_rem > 0 {
            let partial = usize::from(self.partial_frame_rem);
            if rem < partial {
                let _ = self.ring.consume_front(rem);
                self.partial_frame_rem = partial.wrapping_sub(rem) as u16;
                return to_consume;
            }

            let _ = self.ring.consume_front(partial);
            rem = rem.wrapping_sub(partial);
            self.partial_frame_rem = 0;
        }

        while rem > 0 {
            if let Some(flen) = self.peek_front_frame_len()
                && flen >= RECORD_HEADER_LEN
                && flen <= self.ring.len()
            {
                if rem >= flen {
                    self.consume_record(flen);
                    rem = rem.wrapping_sub(flen);
                } else {
                    self.consume_record(rem);
                    self.partial_frame_rem = flen.wrapping_sub(rem) as u16;
                    rem = 0;
                }
            } else {
                let _ = self.ring.consume_front(rem);
                self.partial_frame_rem = 0;
                break;
            }
        }

        to_consume
    }

    /// Encodes and appends a structured trace event into the bounded ring buffer. `trace` is the
    /// place in a trace that the event belongs to, or [`TraceContext::NONE`].
    #[allow(clippy::cast_possible_truncation)]
    pub fn emit(
        &mut self,
        level: Level,
        trace: &TraceContext<'_>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        if level > self.max_level {
            self.stats.filtered_events = self.stats.filtered_events.wrapping_add(1);
            return EmitOutcome::Filtered;
        }

        let Some(frame_len) = compute_frame_len(trace, target, message, fields) else {
            self.stats.dropped_events = self.stats.dropped_events.wrapping_add(1);
            return EmitOutcome::TooLarge;
        };

        if frame_len > self.ring.capacity() {
            self.stats.dropped_events = self.stats.dropped_events.wrapping_add(1);
            return EmitOutcome::TooLarge;
        }

        let mut evicted = 0usize;
        if frame_len > self.ring.remaining() {
            match self.overflow {
                OverflowPolicy::DropNewest => {
                    self.stats.dropped_events = self.stats.dropped_events.wrapping_add(1);
                    return EmitOutcome::Dropped;
                }
                OverflowPolicy::DropOldest => {
                    if self.partial_frame_rem > 0 {
                        let _ = self.ring.consume_front(usize::from(self.partial_frame_rem));
                        self.partial_frame_rem = 0;
                        evicted = evicted.wrapping_add(1);
                        self.stats.evicted_events = self.stats.evicted_events.wrapping_add(1);
                    }

                    while frame_len > self.ring.remaining() {
                        if let Some(old_len) = self.peek_front_frame_len()
                            && old_len >= RECORD_HEADER_LEN
                            && old_len <= self.ring.len()
                        {
                            self.consume_record(old_len);
                            evicted = evicted.wrapping_add(1);
                            self.stats.evicted_events = self.stats.evicted_events.wrapping_add(1);
                        } else {
                            self.clear();
                            break;
                        }
                    }
                }
            }
        }

        let ts = self.clock.now().as_nanos();
        let hdr = make_header_bytes(
            frame_len,
            level,
            ts,
            trace,
            target.len(),
            message.len(),
            fields.len(),
        );

        if carbyne_bytes::try_write_ring_contiguous(&mut self.ring, frame_len, |buf| {
            encode_frame_into_buf(buf, hdr, trace_bytes(trace), target, message, fields);
        })
        .is_none()
        {
            self.emit_wrapped_frame(frame_len, hdr, trace, target, message, fields);
        }

        self.records = self.records.wrapping_add(1);
        if let Some((count, _)) = self.waiter
            && self.is_due(count)
            && let Some((_, waker)) = self.waiter.take()
        {
            waker.wake();
        }

        self.stats.written_events = self.stats.written_events.wrapping_add(1);
        self.stats.written_bytes = self.stats.written_bytes.wrapping_add(frame_len as u64);
        EmitOutcome::Written {
            bytes: frame_len,
            evicted,
        }
    }

    fn emit_wrapped_frame(
        &mut self,
        frame_len: usize,
        hdr: [u8; RECORD_HEADER_LEN],
        trace: &TraceContext<'_>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) {
        if frame_len <= WRAP_STACK_BUF_LEN {
            let mut stack = [const { MaybeUninit::<u8>::uninit() }; WRAP_STACK_BUF_LEN];
            let mut buf = ByteBuf::from_uninit_slice(&mut stack);
            encode_frame_into_buf(&mut buf, hdr, trace_bytes(trace), target, message, fields);
            let _ = self.ring.enqueue_copied(buf.as_bytes());
        } else {
            let _ = self.ring.enqueue_copied(&hdr);
            if let Some(trace) = trace_bytes(trace) {
                let _ = self.ring.enqueue_copied(&trace);
            }

            let _ = self.ring.enqueue_copied(target.as_bytes());
            let _ = self.ring.enqueue_copied(message.as_bytes());

            for &field in fields {
                encode_field(field, &mut |chunk| {
                    let _ = self.ring.enqueue_copied(chunk);
                });
            }
        }
    }

    #[inline]
    pub fn error(
        &mut self,
        trace: &TraceContext<'_>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Error, trace, target, message, fields)
    }

    #[inline]
    pub fn warn(
        &mut self,
        trace: &TraceContext<'_>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Warn, trace, target, message, fields)
    }

    #[inline]
    pub fn info(
        &mut self,
        trace: &TraceContext<'_>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Info, trace, target, message, fields)
    }

    #[inline]
    pub fn debug(
        &mut self,
        trace: &TraceContext<'_>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Debug, trace, target, message, fields)
    }

    #[inline]
    pub fn trace(
        &mut self,
        trace: &TraceContext<'_>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Trace, trace, target, message, fields)
    }

    /// Pops the oldest framed binary record into `dst`, returning the populated sub-slice.
    ///
    /// Returns `Ok(None)` when the ring is empty. On `Err(BufferTooSmall { needed })`,
    /// the record remains intact at the head of the ring.
    pub fn pop_record_bytes<'b>(
        &mut self,
        dst: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, PopRecordError> {
        if self.ring.is_empty() {
            return Ok(None);
        }

        if self.partial_frame_rem != 0 {
            return Err(PopRecordError::CorruptFrame);
        }

        let Some(frame_len) = self.peek_front_frame_len() else {
            return Err(PopRecordError::CorruptFrame);
        };

        if frame_len < RECORD_HEADER_LEN || frame_len > self.ring.len() {
            return Err(PopRecordError::CorruptFrame);
        }

        let Some(target) = dst.get_mut(..frame_len) else {
            return Err(PopRecordError::BufferTooSmall { needed: frame_len });
        };

        let copied = self.ring.dequeue_copied(target);
        self.records = self.records.wrapping_sub(1);
        if copied != frame_len {
            return Err(PopRecordError::CorruptFrame);
        }

        Ok(Some(&*target))
    }

    /// Drains records from the ring and formats them as text lines into `out` until empty or full.
    ///
    /// Decodes contiguous frames zero-copy directly from the ring buffer, using `scratch` only
    /// when a frame wraps across the physical end of the ring.
    /// Returns the number of records formatted into `out`.
    pub fn drain_formatted(
        &mut self,
        out: &mut ByteBuf<'_>,
        scratch: &mut [u8],
    ) -> Result<usize, DecodeError> {
        let mut count = 0usize;
        while !self.ring.is_empty() {
            if self.partial_frame_rem != 0 {
                return Err(DecodeError::Truncated);
            }

            let Some(frame_len) = self.peek_front_frame_len() else {
                return Err(DecodeError::Truncated);
            };

            if frame_len < RECORD_HEADER_LEN || frame_len > self.ring.len() {
                return Err(DecodeError::FrameLengthMismatch);
            }

            let fmt_res = {
                let (s1, _) = self.ring.as_slices();
                if s1.len() >= frame_len {
                    decode_and_format_record(s1.split_at(frame_len).0, out)?
                } else if let Some(buf) = scratch.get_mut(..frame_len) {
                    self.copy_front_prefix(buf);
                    decode_and_format_record(buf, out)?
                } else if frame_len <= WRAP_STACK_BUF_LEN {
                    let mut stack = [0u8; WRAP_STACK_BUF_LEN];
                    let buf = stack.split_at_mut(frame_len).0;
                    self.copy_front_prefix(buf);
                    decode_and_format_record(buf, out)?
                } else {
                    break;
                }
            };

            match fmt_res {
                Ok(_) => {
                    self.consume_record(frame_len);
                    count = count.wrapping_add(1);
                }
                Err(CapError) => break,
            }
        }

        Ok(count)
    }

    /// Drains records from the ring using the selected [`LogFormat`] (`Logfmt`, `Json`, or `Console`).
    pub fn drain_with_format(
        &mut self,
        out: &mut ByteBuf<'_>,
        scratch: &mut [u8],
        format: LogFormat,
    ) -> Result<usize, DecodeError> {
        if format == LogFormat::Logfmt {
            return self.drain_formatted(out, scratch);
        }

        let mut count = 0usize;
        while !self.ring.is_empty() {
            if self.partial_frame_rem != 0 {
                return Err(DecodeError::Truncated);
            }

            let Some(frame_len) = self.peek_front_frame_len() else {
                return Err(DecodeError::Truncated);
            };

            if frame_len < RECORD_HEADER_LEN || frame_len > self.ring.len() {
                return Err(DecodeError::FrameLengthMismatch);
            }

            let fmt_res = {
                let (s1, _) = self.ring.as_slices();
                if s1.len() >= frame_len {
                    decode_and_format_with(s1.split_at(frame_len).0, out, format)?
                } else if let Some(buf) = scratch.get_mut(..frame_len) {
                    self.copy_front_prefix(buf);
                    decode_and_format_with(buf, out, format)?
                } else if frame_len <= WRAP_STACK_BUF_LEN {
                    let mut stack = [0u8; WRAP_STACK_BUF_LEN];
                    let buf = stack.split_at_mut(frame_len).0;
                    self.copy_front_prefix(buf);
                    decode_and_format_with(buf, out, format)?
                } else {
                    break;
                }
            };

            match fmt_res {
                Ok(_) => {
                    self.consume_record(frame_len);
                    count = count.wrapping_add(1);
                }
                Err(CapError) => break,
            }
        }

        Ok(count)
    }

    /// Drains records formatted as `slog`-style RFC 8259 JSON lines (NDJSON) into `out`.
    #[inline]
    pub fn drain_json(
        &mut self,
        out: &mut ByteBuf<'_>,
        scratch: &mut [u8],
    ) -> Result<usize, DecodeError> {
        self.drain_with_format(out, scratch, LogFormat::Json)
    }

    /// Drains records formatted as `slog`-style console lines into `out`.
    #[inline]
    pub fn drain_console(
        &mut self,
        out: &mut ByteBuf<'_>,
        scratch: &mut [u8],
        color: bool,
    ) -> Result<usize, DecodeError> {
        self.drain_with_format(out, scratch, LogFormat::Console { color })
    }

    /// Whether whoever wants `count` records should come now. A ring that is half full counts too,
    /// or records could get lost before there are as many.
    fn is_due(&self, count: u32) -> bool {
        self.records >= count.max(1) || self.ring.len() > self.ring.capacity() / 2
    }

    /// Waits until `count` records can be taken, or fewer if the ring fills up before.
    pub fn poll_records(&mut self, count: u32, cx: &Context<'_>) -> Poll<()> {
        if self.is_due(count) {
            return Poll::Ready(());
        }

        self.waiter = Some((count, cx.waker().clone()));
        Poll::Pending
    }

    /// Moves up to `limit` records to `out`, as many as fit, and returns how many. With what
    /// `out` held before, they are the body of an OTLP `POST /v1/logs`. Fails if not even one
    /// fits.
    ///
    /// `scratch` should have room for the largest record: one that lies across the end of the
    /// ring is put together there. This also reports to `tel` how many records were taken, and
    /// how many were lost because the ring was full.
    pub fn take_logs(
        &mut self,
        tel: ShardTelemetry<'_>,
        limit: u32,
        scratch: &mut ByteBuf<'_>,
        out: &mut ByteBuf<'_>,
    ) -> Result<u32, CapError> {
        let processed = |error: ErrorType| tel.counter(LOG_PROCESSOR_PROCESSED, [0, error as u64]);
        let lost = self
            .stats
            .dropped_events
            .wrapping_add(self.stats.evicted_events);
        if lost != self.reported_lost {
            processed(ErrorType::QueueFull).add(lost.wrapping_sub(self.reported_lost));
            self.reported_lost = lost;
        }

        if self.partial_frame_rem > 0 {
            let _ = self.consume_raw_bytes(usize::from(self.partial_frame_rem));
        }

        if limit == 0 || self.ring.is_empty() {
            return Ok(0);
        }

        let unix = u64::try_from(self.clock.unix_now().as_nanos_i128()).unwrap_or(0);
        let epoch = unix.wrapping_sub(self.clock.now().as_nanos());
        let mut request = LogsRequest::new(tel.shared(), out)?;
        let mut taken = 0;
        while taken < limit
            && let Some(frame_len) = self.peek_front_frame_len()
        {
            let (s1, s2) = self.ring.as_slices();
            let frame = if let Some(frame) = s1.get(..frame_len) {
                frame
            } else {
                scratch.clear();
                let rest = s2.get(..frame_len.wrapping_sub(s1.len())).unwrap_or(&[]);
                if scratch.put_slice(s1).is_err() || scratch.put_slice(rest).is_err() {
                    break;
                }

                scratch.as_bytes()
            };

            let Ok(record) = decode_record(frame) else {
                // Only a bug here can cause that, and nothing after it could be found.
                self.clear();
                break;
            };
            if add_record(&mut request, &record, epoch).is_err() {
                break;
            }

            self.consume_record(frame_len);
            taken = taken.wrapping_add(1);
        }

        if request.finish() == 0 {
            return Err(CapError);
        }

        processed(ErrorType::None).add(taken.into());
        Ok(taken)
    }

    #[inline]
    fn peek_front_frame_len(&self) -> Option<usize> {
        let (s1, s2) = self.ring.as_slices();
        let pair = match s1 {
            [b0, b1, ..] => [*b0, *b1],
            [b0] => [*b0, *s2.first()?],
            [] => return None,
        };

        Some(usize::from(u16::from_le_bytes(pair)))
    }

    fn copy_front_prefix(&self, dst: &mut [u8]) {
        let (s1, s2) = self.ring.as_slices();
        let n1 = dst.len().min(s1.len());
        if let (Some(d1), Some(src1)) = (dst.get_mut(..n1), s1.get(..n1)) {
            d1.copy_from_slice(src1);
        }

        let rem = dst.len().saturating_sub(n1);
        if rem > 0
            && let (Some(d2), Some(src2)) = (dst.get_mut(n1..n1 + rem), s2.get(..rem))
        {
            d2.copy_from_slice(src2);
        }
    }
}

fn add_record(
    request: &mut LogsRequest<'_, '_>,
    record: &RecordView<'_>,
    epoch: u64,
) -> Result<(), CapError> {
    let head = LogRecord {
        unix_nanos: record.timestamp.as_nanos().wrapping_add(epoch),
        severity: match record.level {
            Level::Error => 17,
            Level::Warn => 13,
            Level::Info => 9,
            Level::Debug => 5,
            Level::Trace => 1,
        },
        level: record.level.as_str(),
        logger: record.target,
        message: record.message,
        trace: record.trace,
    };
    request.add(&head, |attributes| {
        for field in record.fields().flatten() {
            add_field(attributes, field)?;
        }

        Ok(())
    })
}

/// Adds what a field holds. Units and formats are those of JSON logs.
fn add_field(attributes: &mut Attributes<'_, '_>, field: Field<'_>) -> Result<(), CapError> {
    let mut text = InlineStr::<64>::new();
    let shown = match field.value {
        FieldValue::U64(v) => match i64::try_from(v) {
            Ok(v) => return attributes.add(field.key, v),
            // OTLP has no larger integers.
            Err(_) => write!(text, "{v}"),
        },
        FieldValue::I64(v) => return attributes.add(field.key, v),
        FieldValue::Bool(v) => return attributes.add(field.key, v),
        FieldValue::Str(v) => return attributes.add(field.key, v),
        FieldValue::Bytes(v) => return attributes.add(field.key, AttrValue::Bytes(v)),
        FieldValue::Duration(v) => return attributes.add(field.key, v.as_nanos()),
        FieldValue::OsError(v) => return attributes.add(field.key, v.code()),
        FieldValue::Hex(v) => write!(text, "0x{v:x}"),
        FieldValue::Ipv4(v) => write!(text, "{v}"),
        FieldValue::Ipv6(v) => write!(text, "{v}"),
        FieldValue::SocketAddr(v) => write!(text, "{v}"),
    };
    shown.map_err(|_| CapError)?;
    attributes.add(field.key, text.as_str())
}
