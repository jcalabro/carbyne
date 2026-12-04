//! Allocation-free, macro-minimal structured tracing into a bounded [`crate::collections::RingBuf`].
//!
//! All timestamps come from an explicit [`crate::time::Clock`] capability so production
//! (`OsClock`) and deterministic simulation (`ManualClock`) produce identical record streams.

#![forbid(unsafe_code)]

mod record;
mod sink;

pub use record::{
    DecodeError, Field, FieldIter, FieldValue, Level, RECORD_HEADER_LEN, RECORD_VERSION,
    RecordView, SpanId, decode_record, format_record_str, format_record_text,
};
pub use sink::{EmitOutcome, OverflowPolicy, PopRecordError, Tracer, TracerStats};
