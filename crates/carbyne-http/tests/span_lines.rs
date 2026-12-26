//! Shows spans as lines of text, read back from what the exporter would send.

use core::fmt::Write;

use carbyne_alloc::Arena;
use carbyne_bytes::{ByteBuf, FixedStr};
use carbyne_ops::{Sampler, ShardTelemetry, SpanKind, TraceConfig, TraceContext};
use carbyne_rand::{SecureRng, Seed};
use carbyne_time::{Instant, UnixTimestamp};

use crate::otlp_reader::{Msg, Value};

const UNIX_START: UnixTimestamp = UnixTimestamp::from_secs(1_764_960_000);
pub(crate) const CALLER: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

pub(crate) fn caller() -> TraceContext<'static> {
    TraceContext::parse(CALLER.as_bytes(), "a=1")
}

/// Makes a shard trace, with room for 32 spans. It follows whatever a caller decided.
pub(crate) fn trace<'a>(
    tel: ShardTelemetry<'a>,
    arena: &mut Arena<'a>,
    seed: u64,
) -> Option<ShardTelemetry<'a>> {
    let mut cfg = TraceConfig::new(Sampler::parent_or_ratio(1.0));
    cfg.max_spans = 32;
    let mut rng = SecureRng::from_seed(Seed::from_u64(seed));
    tel.trace_in(arena, &cfg, &mut rng).ok()
}

/// Whether every span has ended or was dropped, and none waits to be taken.
pub(crate) fn all_slots_free(tel: ShardTelemetry<'_>) -> bool {
    let now = Instant::EPOCH;
    let start = |_| {
        let (_, span) = tel.start_span(SpanKind::Internal, TraceContext::NONE, now);
        span
    };
    let all: [_; 32] = core::array::from_fn(start);
    all.iter().all(Option::is_some)
}

/// Takes the spans of `shards` and writes a line for each to `out`:
///
/// `1<0 SERVER GET /users/:id ERROR key=value`
///
/// is span 1, whose parent is span 0. `<caller` is a span below [`caller`], `<?` one below a span
/// that is not here, and a span without either starts a trace.
pub(crate) fn describe<'o>(
    shards: &[ShardTelemetry<'_>],
    body: &mut ByteBuf<'_>,
    out: &'o mut ByteBuf<'_>,
) -> Option<&'o str> {
    body.clear();
    out.clear();
    // Two messages in a row are one, with the repeated fields of both.
    for tel in shards {
        let _ = tel
            .take_spans(u32::MAX, Instant::EPOCH, UNIX_START, body)
            .ok()?;
        if tel.finished_spans() != 0 {
            return None;
        }
    }

    let mut out = FixedStr::from_uninit_slice(out.spare_capacity_mut());
    for (i, span) in spans(body.as_bytes()).enumerate() {
        write_line(&mut out, body.as_bytes(), i, span)?;
    }

    Some(out.into_str())
}

fn spans(body: &[u8]) -> impl Iterator<Item = Msg<'_>> {
    let resources = Msg(body).all(1);
    let scopes = resources.flat_map(|r| Msg(r).all(2));
    scopes.flat_map(|s| Msg(s).all(2)).map(Msg)
}

fn write_line(out: &mut FixedStr<'_>, body: &[u8], i: usize, span: Msg<'_>) -> Option<()> {
    let id = |span: Msg<'_>, number| {
        let bytes = span.all(number).next().unwrap_or(&[]);
        bytes.iter().fold(0, |id, &b| id << 8 | u128::from(b))
    };
    write!(out, "{i}").ok()?;
    let (trace, parent) = (id(span, 1), id(span, 4));
    if parent != 0 {
        let known = spans(body).position(|s| id(s, 2) == parent);
        let caller = caller();
        match known {
            Some(at) if spans(body).nth(at).map(|s| id(s, 1)) == Some(trace) => {
                write!(out, "<{at}").ok()?;
            }
            None if (trace, parent) == (caller.trace_id(), caller.span_id().into()) => {
                out.try_push_str("<caller").ok()?;
            }
            _ => out.try_push_str("<?").ok()?,
        }
    }

    let kind = match span.one(6)? {
        Value::Int(1) => "INTERNAL",
        Value::Int(2) => "SERVER",
        Value::Int(3) => "CLIENT",
        _ => return None,
    };
    write!(out, " {kind} {}", span.text(5)).ok()?;
    if let Some(status) = span.all(15).next()
        && Msg(status).one(3) == Some(Value::Int(2))
    {
        out.try_push_str(" ERROR").ok()?;
    }

    let (Some(Value::Fixed64(start)), Some(Value::Fixed64(end))) = (span.one(7), span.one(8))
    else {
        return None;
    };
    if start > end {
        return None;
    }

    for attribute in span.all(9).map(Msg) {
        let value = attribute.all(2).next()?;
        write!(out, " {}=", attribute.text(1)).ok()?;
        match Msg(value).fields().next()?.ok()? {
            (1, Value::Bytes(text)) => out.try_push_str(core::str::from_utf8(text).ok()?).ok()?,
            (2 | 3, Value::Int(number)) => write!(out, "{number}").ok()?,
            _ => return None,
        }
    }

    if let Some(Value::Int(lost)) = span.one(10) {
        write!(out, " and {lost} lost").ok()?;
    }

    out.try_push_str("\n").ok()
}

/// Compares the lines and shows both if they differ.
pub(crate) fn same_lines(got: &str, want: &[&str], code: i32) -> Result<(), i32> {
    if got.lines().eq(want.iter().copied()) {
        return Ok(());
    }

    let lines = got.lines().map(|line| ("got  ", line));
    for (which, line) in lines.chain(want.iter().map(|line| ("want ", *line))) {
        for part in [which, line, "\n"] {
            let _ = carbyne_sys::write_stderr_all(part.as_bytes());
        }
    }

    Err(code)
}
