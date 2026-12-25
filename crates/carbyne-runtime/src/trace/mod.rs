//! Allocation-free, macro-minimal structured tracing into a bounded [`carbyne_collections::RingBuf`].
//!
//! All timestamps come from an explicit [`carbyne_time::Clock`] capability so production
//! (`OsClock`) and deterministic simulation (`ManualClock`) produce identical record streams.

#![forbid(unsafe_code)]

mod format;
mod record;
mod sink;

pub use carbyne_ops::TraceContext;
pub use format::{LogFormat, format_record_console, format_record_json};
pub use record::{
    DecodeError, Field, FieldIter, FieldValue, Level, RECORD_HEADER_LEN, RECORD_VERSION,
    RecordView, decode_record, format_record_str, format_record_text,
};
pub use sink::{EmitOutcome, OverflowPolicy, PopRecordError, Tracer, TracerStats};
