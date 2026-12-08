use core::fmt;
use core::mem::MaybeUninit;

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, RingBuf};
use carbyne_time::Clock;

use super::format::{LogFormat, decode_and_format_with};
use super::record::{
    DecodeError, Field, Level, RECORD_HEADER_LEN, SpanId, compute_frame_len,
    decode_and_format_record, encode_field, encode_frame_into_buf, make_header_bytes,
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
    stats: TracerStats,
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
            stats: TracerStats::default(),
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
            stats: TracerStats::default(),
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

    #[inline]
    pub fn clear(&mut self) {
        self.ring.clear();
        self.partial_frame_rem = 0;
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
            self.ring.clear();
            self.partial_frame_rem = 0;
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
                    let _ = self.ring.consume_front(flen);
                    rem = rem.wrapping_sub(flen);
                } else {
                    let _ = self.ring.consume_front(rem);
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

    /// Encodes and appends a structured trace event into the bounded ring buffer.
    #[allow(clippy::cast_possible_truncation)]
    pub fn emit(
        &mut self,
        level: Level,
        span: Option<SpanId>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        if level > self.max_level {
            self.stats.filtered_events = self.stats.filtered_events.wrapping_add(1);
            return EmitOutcome::Filtered;
        }

        let Some(frame_len) = compute_frame_len(target, message, fields) else {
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
                            let _ = self.ring.consume_front(old_len);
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
        let span_raw = span.map_or(0, SpanId::get);
        let hdr = make_header_bytes(
            frame_len,
            level,
            ts,
            span_raw,
            target.len(),
            message.len(),
            fields.len(),
        );

        if carbyne_bytes::try_write_ring_contiguous(&mut self.ring, frame_len, |buf| {
            encode_frame_into_buf(buf, hdr, target, message, fields);
        })
        .is_none()
        {
            self.emit_wrapped_frame(frame_len, hdr, target, message, fields);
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
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) {
        if frame_len <= WRAP_STACK_BUF_LEN {
            let mut stack = [const { MaybeUninit::<u8>::uninit() }; WRAP_STACK_BUF_LEN];
            let mut buf = ByteBuf::from_uninit_slice(&mut stack);
            encode_frame_into_buf(&mut buf, hdr, target, message, fields);
            let _ = self.ring.enqueue_copied(buf.as_bytes());
        } else {
            let _ = self.ring.enqueue_copied(&hdr);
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
        span: Option<SpanId>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Error, span, target, message, fields)
    }

    #[inline]
    pub fn warn(
        &mut self,
        span: Option<SpanId>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Warn, span, target, message, fields)
    }

    #[inline]
    pub fn info(
        &mut self,
        span: Option<SpanId>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Info, span, target, message, fields)
    }

    #[inline]
    pub fn debug(
        &mut self,
        span: Option<SpanId>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Debug, span, target, message, fields)
    }

    #[inline]
    pub fn trace(
        &mut self,
        span: Option<SpanId>,
        target: &str,
        message: &str,
        fields: &[Field<'_>],
    ) -> EmitOutcome {
        self.emit(Level::Trace, span, target, message, fields)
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
                    let _ = self.ring.consume_front(frame_len);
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
                    let _ = self.ring.consume_front(frame_len);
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
