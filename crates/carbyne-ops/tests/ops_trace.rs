//! Trace context, the span store, and OTLP. Everything exported is read back with
//! [`crate::otlp_reader`], which shares no code with the encoder.

use core::mem::MaybeUninit;
use core::task::{Context, Waker};

use carbyne_alloc::Arena;
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::InlineVec;
use carbyne_ops::semconv::{ErrorType, SPAN_PROCESSOR_PROCESSED};
use carbyne_ops::{
    AttrValue, Label, Registry, RegistryConfig, Sampler, ShardTelemetry, SpanKind, SpanRecord,
    TraceConfig, TraceContext, otlp,
};
use carbyne_prop::{PropRng, PropRunner};
use carbyne_rand::{SecureRng, Seed};
use carbyne_sys::{ProcessArgs, ShardId};
use carbyne_time::{Clock, Duration, Instant, ManualClock, UnixTimestamp};

use crate::otlp_reader::{Msg, Value};

/// Value of the attribute `key` among the `KeyValue`s in field `number` of `msg`.
fn attribute<'a>(msg: Msg<'a>, number: u64, key: &str) -> Option<(u64, Value<'a>)> {
    let mut found = msg.all(number).filter(|kv| Msg(kv).text(1) == key);
    let value = found.next()?;
    if found.next().is_some() {
        return None;
    }

    match Msg(value).one(2)? {
        Value::Bytes(any) => Msg(any).fields().next()?.ok(),
        _ => None,
    }
}

const SAMPLED: &[u8; 55] = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const TRACE_ID: u128 = 0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736;
const SPAN_ID: u64 = 0x00f0_67aa_0ba9_02b7;

/// The rules of the W3C recommendation, one by one.
pub(crate) fn test_traces(args: ProcessArgs, arena: &mut Arena<'_>) -> Result<(), i32> {
    test_span_model(args, &mut arena.checkpoint()).map_err(|code| 3_000 + code)?;
    // As for metrics, that is enough for Miri.
    if cfg!(miri) {
        return Ok(());
    }

    test_trace_context(args).map_err(|code| 1_000 + code)?;
    test_sampling(&mut arena.checkpoint()).map_err(|code| 2_000 + code)?;
    test_waiting(&mut arena.checkpoint()).map_err(|code| 2_500 + code)?;
    test_otlp_metrics(&mut arena.checkpoint()).map_err(|code| 4_000 + code)?;
    test_rejected(args).map_err(|code| 5_000 + code)
}

fn test_trace_context(args: ProcessArgs) -> Result<(), i32> {
    let context = TraceContext::parse(SAMPLED, "congo=t61rcWkgMzE");
    if (context.trace_id(), context.span_id()) != (TRACE_ID, SPAN_ID) || !context.is_sampled() {
        return Err(1);
    }

    if context.tracestate() != "congo=t61rcWkgMzE" || context.traceparent() != *SAMPLED {
        return Err(2);
    }

    // Unknown flags and versions are read as far as this version knows them.
    for (raw, sampled) in [
        (
            &b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"[..],
            false,
        ),
        (
            b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-fe",
            false,
        ),
        (
            b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09",
            true,
        ),
        (
            b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            true,
        ),
        (
            b"cc-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-what",
            true,
        ),
    ] {
        let context = TraceContext::parse(raw, "");
        if context.trace_id() != TRACE_ID || context.is_sampled() != sampled {
            return Err(3);
        }

        // Only what version zero defines is sent on.
        let sent = context.traceparent();
        if !sent.starts_with(b"00-4bf") || !sent.ends_with(if sampled { b"-01" } else { b"-00" }) {
            return Err(4);
        }
    }

    for (case, raw) in (0..).zip([
        &b""[..],
        b"00",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01.",
        b"cc-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01.what",
        b"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        b"0x-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        b"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A",
        b"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        b"00.4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736.00f067aa0ba902b7-01",
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7.01",
        b"00-4bf92f3577b34da6a3ce929d0e0e473+-00f067aa0ba902b7-01",
        b" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    ]) {
        let context = TraceContext::parse(raw, "a=b");
        if context != TraceContext::NONE || !context.is_none() || !context.tracestate().is_empty() {
            return Err(100 + case);
        }
    }

    // An entry that crosses the 512th byte goes, and all entries before it stay.
    let mut long = InlineStr::<600>::new();
    let _ = long.try_push_str("a=");
    while long.len() < 300 {
        let _ = long.try_push_str("x");
    }

    let _ = long.try_push_str(",b=");
    while long.len() < 512 {
        let _ = long.try_push_str("y");
    }

    if TraceContext::parse(SAMPLED, long.as_str()).tracestate() != long.as_str() {
        return Err(5);
    }

    let whole = long;
    let _ = long.try_push_str(",c=1");
    if TraceContext::parse(SAMPLED, long.as_str()).tracestate() != whole.as_str() {
        return Err(6);
    }

    let mut longer = InlineStr::<600>::new();
    let _ = longer.try_push_str("z");
    let _ = longer.try_push_str(long.as_str());
    if TraceContext::parse(SAMPLED, longer.as_str()).tracestate() != &longer.as_str()[..301] {
        return Err(7);
    }

    if !context.detach().tracestate().is_empty() || context.detach().span_id() != SPAN_ID {
        return Err(8);
    }

    // What is sent can be read, and damage to any byte is noticed or changes the result.
    let mut runner = PropRunner::new(args, "carbyne-ops", "ops_suite");
    let run = runner.check("traceparent_round_trip", 500, 5, |rng| {
        let mut raw = *SAMPLED;
        for at in (3..35).chain(36..52) {
            raw[at] = *rng.choose(b"0123456789abcdef").ok_or(1)?;
        }

        raw[54] = if rng.next_bool() { b'1' } else { b'0' };
        let context = TraceContext::parse(&raw, "");
        if context.is_none() || context.traceparent() != raw {
            return Err(2);
        }

        let mut damaged = raw;
        let at = rng.range_usize(55);
        damaged[at] = rng.next_u64() as u8;
        let again = TraceContext::parse(&damaged, "");
        let harmless = at == 53 || at == 54 || at < 2;
        if damaged != raw && again == context && !harmless {
            return Err(4);
        }

        Ok(())
    });
    run.map_err(|_| 9)
}

fn shard<'a>(
    arena: &mut Arena<'a>,
    sampler: Sampler,
    max_spans: u32,
    span_bytes: u16,
    seed: u64,
) -> Result<ShardTelemetry<'a>, i32> {
    let mut cfg = RegistryConfig::new("shop", 1);
    cfg.resource = &[("service.version", "1.2.3")];
    cfg.max_series = 32;
    let tel = Registry::new_in(arena, cfg)
        .and_then(Registry::finish)
        .map_err(|_| 900)?;
    let mut cfg = TraceConfig::new(sampler);
    cfg.max_spans = max_spans;
    cfg.span_bytes = span_bytes;
    let shard = tel.claim(ShardId::ZERO).ok_or(901)?;
    if shard.traces()
        || shard.finished_spans() != 0
        || !shard.skip_span(TraceContext::NONE).is_none()
    {
        return Err(902);
    }

    let mut rng = SecureRng::from_seed(Seed::from_u64(seed));
    let shard = shard.trace_in(arena, &cfg, &mut rng).map_err(|_| 903)?;
    if shard.traces() { Ok(shard) } else { Err(904) }
}

/// Who decides whether a trace is recorded, and which trace a span ends up in.
fn test_sampling(arena: &mut Arena<'_>) -> Result<(), i32> {
    let now = Instant::from_nanos(5);
    let caller = TraceContext::parse(SAMPLED, "v=1");
    let quiet = TraceContext::parse(
        b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
        "v=1",
    );

    // A server for our own services does what the caller does, whatever the ratio.
    let mut scope = arena.checkpoint();
    let tel = shard(&mut scope, Sampler::parent_or_ratio(0.0), 4, 512, 1)?;
    let (context, span) = tel.start_span(SpanKind::Server, caller, now);
    if span.map(|s| s.context(caller)) != Some(context) || context.trace_id() != TRACE_ID {
        return Err(1);
    }

    if context.span_id() == SPAN_ID || context.tracestate() != "v=1" {
        return Err(2);
    }

    let (context, span) = tel.start_span(SpanKind::Server, quiet, now);
    if span.is_some() || context != quiet {
        return Err(3);
    }

    // Without a caller, a ratio of zero records nothing, and says so to whatever is called next.
    let (context, span) = tel.start_span(SpanKind::Server, TraceContext::NONE, now);
    if span.is_some() || context.is_none() || context.is_sampled() {
        return Err(4);
    }

    let (below, span) = tel.start_span(SpanKind::Client, context, now);
    if span.is_some() || below != context {
        return Err(5);
    }

    // Where there is no span at all, the same rules hold.
    let root = tel.skip_span(TraceContext::NONE);
    if root.is_none() || root.is_sampled() || tel.skip_span(caller) != caller {
        return Err(12);
    }

    // A public server starts over, and strangers cannot make it record.
    let tel = shard(&mut scope, Sampler::restart(0.0), 4, 512, 2)?;
    let (context, span) = tel.start_span(SpanKind::Server, caller, now);
    if span.is_some() || context.is_sampled() || context.trace_id() == TRACE_ID {
        return Err(6);
    }

    let skipped = tel.skip_span(caller);
    if skipped.is_none() || skipped.is_sampled() || skipped.trace_id() == TRACE_ID {
        return Err(13);
    }

    let tel = shard(&mut scope, Sampler::restart(1.0), 4, 512, 3)?;
    let (context, span) = tel.start_span(SpanKind::Server, quiet, now);
    let span = span.ok_or(7)?;
    if context.trace_id() == TRACE_ID || !context.tracestate().is_empty() {
        return Err(8);
    }

    if span.context(quiet) != context {
        return Err(14);
    }

    // Its own spans still belong together.
    let (below, child) = tel.start_span(SpanKind::Client, context, now);
    if child.is_none() || below.trace_id() != context.trace_id() {
        return Err(9);
    }

    drop(child);
    span.end(now);

    // The share alone decides which of the callers' traces are recorded. They stay their traces.
    let tel = shard(&mut scope, Sampler::ratio(0.25), 4, 512, 5)?;
    for (low, records) in [
        (1, true),
        ((1 << 62) - 1, true),
        (1 << 62, false),
        (u64::MAX, false),
    ] {
        for sampled in [true, false] {
            let sent = TraceContext::new(TRACE_ID << 64 | u128::from(low), SPAN_ID, sampled);
            let caller = TraceContext::parse(&sent.traceparent(), "v=1");
            let (context, span) = tel.start_span(SpanKind::Server, caller, now);
            if span.is_some() != records
                || context.is_sampled() != records
                || (context.span_id() == SPAN_ID) == records
                || context.trace_id() != caller.trace_id()
                || context.tracestate() != "v=1"
            {
                return Err(15);
            }

            if span.is_some_and(|span| span.context(caller) != context) {
                return Err(16);
            }

            let (_, below) = tel.start_span(SpanKind::Client, context, now);
            let skipped = tel.skip_span(caller);
            if below.is_some() != records
                || skipped.is_sampled() != records
                || skipped.span_id() != SPAN_ID
            {
                return Err(17);
            }
        }
    }

    // The share is kept, and the same traces are picked by every service with the same share.
    let count = 20_000;
    for (share, low, high) in [
        (0.25, 22, 28),
        (1.0, 100, 100),
        (7.0, 100, 100),
        (-1.0, 0, 0),
        (f64::NAN, 0, 0),
    ] {
        let mut scope = scope.checkpoint();
        let tel = shard(&mut scope, Sampler::ratio(share), 1, 256, 4)?;
        let mut taken = 0;
        for _ in 0..count {
            let (context, span) = tel.start_span(SpanKind::Internal, TraceContext::NONE, now);
            taken += u32::from(span.is_some());
            let low_half = context.trace_id() as u64;
            if span.is_some() && share < 1.0 && low_half >> 1 >= 1 << 61 {
                return Err(10);
            }

            // Nothing below a trace that is not recorded is, here or in a service that it calls.
            if span.is_none() {
                let sent = context.traceparent();
                for parent in [context, TraceContext::parse(&sent, "")] {
                    if tel.start_span(SpanKind::Client, parent, now).1.is_some() {
                        return Err(18);
                    }
                }
            }
        }

        let percent = taken * 100 / count;
        if !(low..=high).contains(&percent) {
            return Err(11);
        }
    }

    // The same goes for a trace whose first span had no room, once there is some again, and for
    // one that was skipped.
    let tel = shard(&mut scope, Sampler::ratio(1.0), 1, 256, 6)?;
    let (_, first) = tel.start_span(SpanKind::Server, TraceContext::NONE, now);
    let (crowded, second) = tel.start_span(SpanKind::Server, TraceContext::NONE, now);
    if first.is_none() || second.is_some() {
        return Err(19);
    }

    drop(first);
    for parent in [crowded, tel.skip_span(TraceContext::NONE)] {
        if tel.start_span(SpanKind::Client, parent, now).1.is_some() {
            return Err(20);
        }
    }

    Ok(())
}

/// How much fits in a span, and when an exporter that waits for spans is told about them.
fn test_waiting(arena: &mut Arena<'_>) -> Result<(), i32> {
    let now = Instant::from_nanos(5);
    let cx = Context::from_waker(Waker::noop());
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);
    let mut scope = arena.checkpoint();
    let tel = shard(&mut scope, Sampler::ratio(1.0), 8, 512, 1)?;
    let start = || {
        tel.start_span(SpanKind::Internal, TraceContext::NONE, now)
            .1
    };
    let span = start().ok_or(1)?;
    // 57 bytes are fixed, 8 are for the end of the span, and 128 for its name.
    if span.room() != 512 - 57 - 8 - 128 {
        return Err(2);
    }

    span.name(["four"]);
    if span.room() != 512 - 57 - 8 - 6 {
        return Err(3);
    }

    span.end(now);
    // Four is half of the slots, so nobody has to wait for more.
    for (finished, want) in [(1, 1), (2, 2), (3, 3), (4, u32::MAX)] {
        if tel.finished_spans() != finished
            || tel.poll_spans(want, &cx).is_pending()
            || finished < 4 && tel.poll_spans(want + 1, &cx).is_ready()
        {
            return Err(4);
        }

        start().ok_or(5)?.end(now);
    }

    let taken = tel.take_spans(u32::MAX, now, UnixTimestamp::from_secs(1), &mut out);
    if taken != Ok(5) || tel.poll_spans(0, &cx).is_ready() {
        return Err(6);
    }

    Ok(())
}

const KEYS: [&str; 5] = ["a", "b.c", "http.request.method", "dd", "error.type"];
const TEXT: &str = "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz\
                    0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz";
const NAMES: [&str; 3] = ["GET /users/:id", "", "x"];

#[derive(Clone, Copy)]
struct Want<'c> {
    context: TraceContext<'c>,
    parent: TraceContext<'c>,
    link: TraceContext<'c>,
    kind: SpanKind,
    name: &'static str,
    named: bool,
    builtin: bool,
    failed: bool,
    start: u64,
    end: u64,
    attrs: [Option<AttrValue<'static>>; KEYS.len()],
    lost: u64,
}

const UNIX_START: u64 = 1_800_000_000_000_000_000;

fn check_span(raw: &[u8], builtin: bool, want: &Want<'_>, mono_start: u64) -> Result<(), i32> {
    let span = Msg(raw);
    if span.fields().any(|f| f.is_err()) {
        return Err(20);
    }

    let id = |msg: Msg<'_>, number, want: &[u8]| matches!(msg.one(number), Some(Value::Bytes(b)) if b == want);
    let unix = |mono: u64| Some(Value::Fixed64(UNIX_START + mono - mono_start));
    if !id(span, 1, &want.context.trace_id().to_be_bytes())
        || !id(span, 2, &want.context.span_id().to_be_bytes())
    {
        return Err(21);
    }

    if want.parent.is_none() {
        if span.one(4).is_some() {
            return Err(22);
        }
    } else if !id(span, 4, &want.parent.span_id().to_be_bytes()) {
        return Err(23);
    }

    if span.text(3) != want.context.tracestate()
        || span.text(5) != want.name
        || span.one(6) != Some(Value::Int(want.kind as u64))
        || span.one(7) != unix(want.start)
        || span.one(8) != unix(want.end)
        || builtin != want.builtin
    {
        return Err(24);
    }

    // Bit 8 says that bit 9 is known, and bit 9 that the parent is in another process.
    let remote = want.parent.span_id() == SPAN_ID;
    let flags = if want.parent.is_none() {
        1
    } else {
        0x101 | u32::from(remote) << 9
    };
    if span.one(16) != Some(Value::Fixed32(flags)) {
        return Err(25);
    }

    let status = span.all(15).next().and_then(|s| Msg(s).one(3));
    if status != want.failed.then_some(Value::Int(2)) {
        return Err(26);
    }

    for (key, value) in KEYS.iter().zip(want.attrs) {
        let got = attribute(span, 9, key);
        let same = match value {
            None => got.is_none() && span.all(9).all(|kv| Msg(kv).text(1) != *key),
            Some(AttrValue::Str(s)) => got == Some((1, Value::Bytes(s.as_bytes()))),
            Some(AttrValue::Bytes(b)) => got == Some((7, Value::Bytes(b))),
            Some(AttrValue::Bool(b)) => got == Some((2, Value::Int(u64::from(b)))),
            Some(AttrValue::Int(i)) => got == Some((3, Value::Int(i.cast_unsigned()))),
            Some(AttrValue::Float(f)) => got == Some((4, Value::Fixed64(f.to_bits()))),
        };
        if !same {
            return Err(27);
        }
    }

    if span.one(10) != (want.lost > 0).then_some(Value::Int(want.lost)) {
        return Err(28);
    }

    match span.all(13).next() {
        None if want.link.is_none() => {}
        Some(link)
            if id(Msg(link), 1, &want.link.trace_id().to_be_bytes())
                && id(Msg(link), 2, &want.link.span_id().to_be_bytes())
                && Msg(link).one(6)
                    == Some(Value::Fixed32(0x300 | u32::from(want.link.is_sampled()))) => {}
        _ => return Err(29),
    }

    Ok(())
}

/// Reads an export request and compares its spans with the first ones in `want`.
fn check_request(raw: &[u8], want: &[Want<'_>], mono_start: u64) -> Result<usize, i32> {
    let resource_spans = Msg(raw).all(1).next().ok_or(10)?;
    let resource = Msg(resource_spans).all(1).next().ok_or(11)?;
    for (key, value) in [
        ("service.name", "shop"),
        ("telemetry.sdk.language", "rust"),
        ("telemetry.sdk.name", "carbyne"),
        ("service.version", "1.2.3"),
    ] {
        if attribute(Msg(resource), 1, key) != Some((1, Value::Bytes(value.as_bytes()))) {
            return Err(12);
        }
    }

    let mut seen = 0;
    for scope_spans in Msg(resource_spans).all(2) {
        let scope = Msg(scope_spans).all(1).next().ok_or(13)?;
        let builtin = match Msg(scope).text(1) {
            "carbyne" => true,
            "shop" => false,
            _ => return Err(14),
        };
        for span in Msg(scope_spans).all(2) {
            check_span(span, builtin, want.get(seen).ok_or(15)?, mono_start)?;
            seen += 1;
        }
    }

    Ok(seen)
}

fn random_value(rng: &mut PropRng) -> AttrValue<'static> {
    let len = rng.range_usize(TEXT.len() + 1);
    match rng.range_u64(7) {
        0 => rng.next_bool().into(),
        3 => AttrValue::Bytes(&TEXT.as_bytes()[..len]),
        1 => rng.next_u64().cast_signed().into(),
        2 => AttrValue::Float(f64::from_bits(rng.next_u64() >> 2)),
        _ => TEXT[..len].into(),
    }
}

/// Bytes that a protobuf `KeyValue` takes, by the rules of the format.
fn attribute_bytes(key: &str, value: &AttrValue<'_>) -> usize {
    let varint = |v: u64| (64 - (v | 1).leading_zeros() as usize).div_ceil(7);
    let value = match value {
        AttrValue::Str(s) => 1 + varint(s.len() as u64) + s.len(),
        AttrValue::Bytes(b) => 1 + varint(b.len() as u64) + b.len(),
        AttrValue::Bool(_) => 2,
        AttrValue::Int(i) => 1 + varint(i.cast_unsigned()),
        AttrValue::Float(_) => 9,
    };
    let any_value = 1 + varint(value as u64) + value;
    let whole = 2 + key.len() + any_value;
    1 + varint(whole as u64) + whole
}

/// Random spans, open side by side, come out in the order they ended with exactly what was put
/// in. Slots are reused, small ones overflow, and requests are cut at any size.
fn test_span_model(args: ProcessArgs, arena: &mut Arena<'_>) -> Result<(), i32> {
    const SLOTS: usize = 6;

    let mut runner = PropRunner::new(args, "carbyne-ops", "ops_suite");
    let run = runner.check("span_store_model", 100, 1, |rng| {
        let mut scope = arena.checkpoint();
        let (sampler, follows) = *rng
            .choose(&[
                (Sampler::parent_or_ratio(1.0), true),
                (Sampler::ratio(1.0), true),
                (Sampler::restart(1.0), false),
            ])
            .ok_or(1)?;
        let span_bytes = 256 + rng.range_u64(300) as u16;
        let tel = shard(
            &mut scope,
            sampler,
            SLOTS as u32,
            span_bytes,
            rng.next_u64(),
        )?;
        let mono_start = rng.range_u64(1 << 40) + 1;
        let clock = ManualClock::new(
            Instant::from_nanos(mono_start),
            UnixTimestamp::from_unix_nanos(UNIX_START),
        );
        let caller = TraceContext::parse(SAMPLED, "v=1");

        let mut open: InlineVec<(SpanRecord<'_>, Want<'_>), SLOTS> = InlineVec::new();
        let mut finished: InlineVec<Want<'_>, SLOTS> = InlineVec::new();
        let (mut full, mut exported) = (0, 0);
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
        let steps = if cfg!(miri) { 40 } else { 300 };
        for step in 0..steps {
            let _ = clock.advance(Duration::from_nanos(rng.range_u64(1_000)));
            let now = clock.now();
            let pick = rng.range_usize(open.len().max(1));
            match rng.range_u64(12) {
                0..=2 => {
                    let parent = match rng.range_u64(3) {
                        0 => TraceContext::NONE,
                        1 => caller,
                        _ => open
                            .as_slice()
                            .get(pick)
                            .map_or(caller, |(_, want)| want.context),
                    };
                    let kind = *rng
                        .choose(&[SpanKind::Internal, SpanKind::Server, SpanKind::Consumer])
                        .ok_or(1)?;
                    let (context, record) = tel.start_span(kind, parent, now);
                    let used = open.len() + finished.len();
                    let Some(record) = record else {
                        full += 1;
                        // Whatever this would have called is told about the parent instead.
                        let fresh = parent.is_none() || parent == caller && !follows;
                        if used != SLOTS || context.is_sampled() == fresh {
                            return Err(2);
                        }

                        continue;
                    };
                    if used == SLOTS || record.context(parent) != context {
                        return Err(3);
                    }

                    let restarts = parent == caller && !follows;
                    let name = *rng.choose(&NAMES).ok_or(4)?;
                    // Attributes never take the room of a name that comes last.
                    let named = !name.is_empty() && rng.next_bool();
                    if named {
                        let (head, tail) = name.split_at(name.len() / 2);
                        record.name([head, "", tail]);
                    }

                    let builtin = rng.next_bool();
                    if builtin {
                        record.mark_builtin();
                    }

                    let want = Want {
                        context,
                        parent: if restarts { TraceContext::NONE } else { parent },
                        link: if restarts { parent } else { TraceContext::NONE },
                        kind,
                        name,
                        named,
                        builtin,
                        failed: false,
                        start: now.as_nanos(),
                        end: 0,
                        attrs: [None; KEYS.len()],
                        lost: 0,
                    };
                    let _ = open.try_push((record, want)).map_err(|_| 5)?;
                }
                3..=7 => {
                    let Some((record, want)) = open.as_mut_slice().get_mut(pick) else {
                        continue;
                    };
                    let at = rng.range_usize(KEYS.len());
                    let mut value = random_value(rng);
                    let before = record.room();
                    let old = want.attrs[at].map_or(0, |v| attribute_bytes(KEYS[at], &v));
                    if KEYS[at] == "error.type" {
                        value = "timeout".into();
                        record.fail("timeout");
                        want.failed = true;
                    } else if old == 0 && rng.next_bool() {
                        match value {
                            AttrValue::Str(s) => {
                                let (head, tail) = s.split_at(s.len() / 3);
                                record.add_joined(KEYS[at], [head, "", tail]);
                            }
                            _ => record.add(KEYS[at], value),
                        }
                    } else {
                        record.set(KEYS[at], value);
                    }

                    let need = attribute_bytes(KEYS[at], &value);
                    let fits = need <= before + old;
                    want.attrs[at] = fits.then_some(value);
                    want.lost += u64::from(!fits);
                    if record.room() != before + old - if fits { need } else { 0 } {
                        return Err(7);
                    }
                }
                8 | 9 => {
                    if let Some((record, mut want)) = open.swap_remove(pick) {
                        want.end = now.as_nanos();
                        if !want.named && !want.name.is_empty() {
                            record.name([want.name]);
                        }

                        record.end(now);
                        let _ = finished.try_push(want).map_err(|_| 8)?;
                    }
                }
                10 => drop(open.swap_remove(pick)),
                _ => {
                    let size = rng.range_usize(raw.len() + 1);
                    let mut out = ByteBuf::from_uninit_slice(&mut raw[..size]);
                    let limit = rng.range_u64(8) as u32;
                    let had = finished.len();
                    match tel.take_spans(limit, clock.now(), clock.unix_now(), &mut out) {
                        Err(_) if out.is_empty() && had > 0 && size < 1024 => {}
                        Ok(taken) => {
                            let taken = taken as usize;
                            let due = had.min(limit as usize);
                            // It stops early only if the next span might not fit.
                            let had_room = out.remaining() >= usize::from(span_bytes) + 64;
                            if taken > due || taken < due && had_room {
                                return Err(30);
                            }

                            if taken > 0 {
                                let got =
                                    check_request(out.as_bytes(), finished.as_slice(), mono_start)?;
                                if got != taken {
                                    return Err(31);
                                }
                            }

                            exported += taken as u64;
                            for _ in 0..taken {
                                let _ = finished.remove(0);
                            }
                        }
                        Err(_) => return Err(32),
                    }
                }
            }

            if tel.finished_spans() as usize != finished.len() {
                return Err(1_000 + step);
            }
        }

        let total = |error: ErrorType| {
            tel.shared()
                .total(SPAN_PROCESSOR_PROCESSED, [0, error as u64])
        };
        if total(ErrorType::QueueFull) != full || total(ErrorType::None) != exported {
            return Err(33);
        }

        Ok(())
    });
    run.map_err(|_| 1)
}

/// Numbers in a `NumberDataPoint` or `HistogramDataPoint` that has the attribute `key`.
fn find_point<'a>(request: &'a [u8], metric: &str, key: Option<&str>) -> Option<(Msg<'a>, u64)> {
    let scopes = Msg(request).all(1).flat_map(|rm| Msg(rm).all(2));
    for m in scopes.flat_map(|sm| Msg(sm).all(2)) {
        if Msg(m).text(1) != metric {
            continue;
        }

        let kind = if Msg(m).one(9).is_some() { 9 } else { 7 };
        let data = Msg(m).all(kind).next()?;
        let field = if kind == 9 { 9 } else { 7 };
        let mut points = Msg(data).all(1);
        return points
            .find(|p| key.is_none_or(|k| attribute(Msg(p), field, k).is_some()))
            .map(|p| (Msg(p), kind));
    }

    None
}

/// Every kind of metric and label, as OTLP. Requests of any size hold the same points.
fn test_otlp_metrics(arena: &mut Arena<'_>) -> Result<(), i32> {
    let mut cfg = RegistryConfig::new("shop", 2);
    cfg.max_series = 8;
    let mut reg = Registry::new_in(arena, cfg).map_err(|_| 1)?;
    let orders = reg
        .counter(
            "orders.placed",
            "{order}",
            "Orders",
            [
                Label::one_of("region", &["us", "eu"]),
                Label::flag("express"),
                Label::number("priority", 9),
                Label::text("shop.name"),
            ],
        )
        .map_err(|_| 2)?;
    let depth = reg
        .gauge("queue.depth", "{job}", "Jobs", [])
        .map_err(|_| 3)?;
    let waits = reg
        .histogram(
            "queue.wait",
            "s",
            "Waits",
            &[
                Duration::from_nanos(50_000),
                Duration::from_nanos(2_500_000),
            ],
            [],
        )
        .map_err(|_| 4)?;
    let sizes = reg
        .histogram("body.size", "By", "Sizes", &[10u64, 1_000], [])
        .map_err(|_| 5)?;
    let tel = reg.finish().map_err(|_| 6)?;
    let one = tel.claim(ShardId::ZERO).ok_or(7)?;
    let two = tel.claim(ShardId::new(1)).ok_or(8)?;

    let mut raw = ByteBuf::new_in(arena, 8 * 1024).map_err(|_| 9)?;
    if tel.export_metrics(3, 4).fill(&mut raw) != Ok(0) || !raw.is_empty() {
        return Err(10);
    }

    let paris = one.text("Paris");
    one.counter(orders, [1, 1, 7, paris]).add(5);
    two.counter(orders, [1, 1, 7, two.text("Paris")]).add(6);
    two.counter(orders, [0, 0, 0, 0]).add(u64::MAX);
    one.counter(orders, [0, 0, 10, 0]).add(2);
    one.gauge(depth, []).add(-3);
    for nanos in [50_000, 50_001, 1_000_000_000] {
        one.histogram(waits, []).record(Duration::from_nanos(nanos));
    }

    two.histogram(sizes, []).record(1_001);
    one.counter(carbyne_ops::semconv::RUNTIME_POLLS, []).inc();
    let error = 503;
    one.counter(carbyne_ops::semconv::SPAN_EXPORTER_EXPORTED, [0, error])
        .inc();

    if tel.export_metrics(3, 4).fill(&mut raw) != Ok(8) {
        return Err(11);
    }

    let page = raw.as_bytes();
    let int = |metric, key| {
        let (point, kind) = find_point(page, metric, key)?;
        let times = (point.one(2), point.one(3));
        if times != (Some(Value::Fixed64(3)), Some(Value::Fixed64(4))) || kind != 7 {
            return None;
        }

        match point.one(6)? {
            Value::Fixed64(v) => Some(v.cast_signed()),
            _ => None,
        }
    };
    // OTLP has no unsigned values, so a counter stops at the largest signed one.
    let mut orders_placed = Msg(page)
        .all(1)
        .flat_map(|rm| Msg(rm).all(2))
        .flat_map(|sm| Msg(sm).all(2))
        .filter(|m| Msg(m).text(1) == "orders.placed")
        .flat_map(|m| Msg(m).all(7))
        .flat_map(|sum| Msg(sum).all(1));
    if !orders_placed.any(|p| Msg(p).one(6) == Some(Value::Fixed64(i64::MAX.cast_unsigned()))) {
        return Err(12);
    }

    let (point, _) = find_point(page, "orders.placed", Some("shop.name")).ok_or(13)?;
    for (key, want) in [
        ("region", (1, Value::Bytes(b"eu"))),
        ("express", (2, Value::Int(1))),
        ("priority", (3, Value::Int(7))),
        ("shop.name", (1, Value::Bytes(b"Paris"))),
    ] {
        if attribute(point, 7, key) != Some(want) {
            return Err(14);
        }
    }

    if point.one(6) != Some(Value::Fixed64(11)) || int("queue.depth", None) != Some(-3) {
        return Err(15);
    }

    let (point, _) = find_point(page, "orders.placed", Some("otel.metric.overflow")).ok_or(16)?;
    if attribute(point, 7, "otel.metric.overflow") != Some((2, Value::Int(1)))
        || point.one(6) != Some(Value::Fixed64(2))
    {
        return Err(17);
    }

    // `error.type` is a string, even if it holds a status code.
    let exported = "otel.sdk.exporter.span.exported";
    let (point, _) = find_point(page, exported, Some("error.type")).ok_or(18)?;
    if attribute(point, 7, "error.type") != Some((1, Value::Bytes(b"503"))) {
        return Err(19);
    }

    let packed = |values: &[u64], got: Option<Value<'_>>| {
        let same = |raw: &[u8]| {
            let mut got = raw
                .chunks(8)
                .map(|c| c.try_into().ok().map(u64::from_le_bytes));
            values.iter().all(|v| got.next() == Some(Some(*v))) && got.next().is_none()
        };
        matches!(got, Some(Value::Bytes(raw)) if same(raw))
    };
    let (point, _) = find_point(page, "queue.wait", None).ok_or(20)?;
    if point.one(4) != Some(Value::Fixed64(3))
        || point.one(5) != Some(Value::Fixed64(1.000_100_001f64.to_bits()))
        || !packed(&[1, 1, 1], point.one(6))
        || !packed(&[0.000_05f64.to_bits(), 0.002_5f64.to_bits()], point.one(7))
    {
        return Err(21);
    }

    let (point, _) = find_point(page, "body.size", None).ok_or(22)?;
    if point.one(5) != Some(Value::Fixed64(1_001f64.to_bits()))
        || !packed(&[0, 0, 1], point.one(6))
        || !packed(&[10f64.to_bits(), 1_000f64.to_bits()], point.one(7))
    {
        return Err(23);
    }

    // The kind, unit, and origin of metrics.
    let metrics = |builtin: bool| {
        let scope = if builtin { "carbyne" } else { "shop" };
        Msg(page)
            .all(1)
            .flat_map(|rm| Msg(rm).all(2))
            .filter(move |sm| {
                Msg(sm)
                    .all(1)
                    .next()
                    .is_some_and(|s| Msg(s).text(1) == scope)
            })
            .flat_map(|sm| Msg(sm).all(2))
            .map(Msg)
    };
    if metrics(true).count() != 2 || metrics(false).count() != 4 {
        return Err(24);
    }

    if Msg(page).all(1).flat_map(|rm| Msg(rm).all(2)).count() != 2 {
        return Err(32);
    }

    for (name, unit, kind, monotonic) in [
        ("orders.placed", "{order}", 7, Some(Value::Int(1))),
        ("queue.depth", "{job}", 7, None),
        ("queue.wait", "s", 9, None),
    ] {
        let metric = metrics(false).find(|m| m.text(1) == name).ok_or(25)?;
        let data = Msg(metric.all(kind).next().ok_or(26)?);
        if metric.text(3) != unit || data.one(2) != Some(Value::Int(2)) || data.one(3) != monotonic
        {
            return Err(27);
        }
    }

    // Smaller requests take more of them, and none repeats or misses a point.
    let mut small = [const { MaybeUninit::<u8>::uninit() }; 2_048];
    let mut split = false;
    for size in (300..2_048).step_by(7) {
        let mut export = tel.export_metrics(3, 4);
        let mut points = 0;
        loop {
            let mut piece = ByteBuf::from_uninit_slice(&mut small[..size]);
            let Ok(count) = export.fill(&mut piece) else {
                // Too small for one point.
                if size > 700 || !piece.is_empty() {
                    return Err(28);
                }

                points = 8;
                break;
            };
            if count == 0 {
                break;
            }

            split |= points > 0;
            points += count;
            let scopes = || Msg(piece.as_bytes()).all(1).flat_map(|rm| Msg(rm).all(2));
            let found: usize = scopes()
                .flat_map(|sm| Msg(sm).all(2))
                .map(|m| {
                    let data = Msg(m).all(7).chain(Msg(m).all(9)).next();
                    data.map_or(100, |d| Msg(d).all(1).count().max(1))
                })
                .sum();
            let whole = scopes().all(|sm| Msg(sm).all(2).next().is_some());
            if found != count as usize || !whole {
                return Err(29);
            }
        }

        if points != 8 {
            return Err(30);
        }
    }

    if !split {
        return Err(31);
    }

    Ok(())
}

/// Responses of a collector, and bytes that only look like one.
fn test_rejected(args: ProcessArgs) -> Result<(), i32> {
    for (raw, want) in [
        (&[][..], 0),
        (&[0x0a, 0], 0),
        (&[0x0a, 3, 0x08, 0xac, 0x02], 300),
        (&[0x0a, 3, 0x08, 0x80, 0x01], 128),
        // The message comes first, and an unknown field of each kind before all else.
        (
            &[
                0x10, 1, 0x1d, 1, 2, 3, 4, 0x21, 1, 2, 3, 4, 5, 6, 7, 8, 0x0a, 6, 0x12, 2, b'n',
                b'o', 0x08, 7,
            ],
            7,
        ),
        (&[0x0a, 9, 0x08, 7], 0),
        (&[0x0a, 2, 0x08, 0x80], 0),
        (&[0x0b, 2, 0x08, 1], 0),
    ] {
        if otlp::rejected(raw) != want {
            return Err(1);
        }
    }

    let mut runner = PropRunner::new(args, "carbyne-ops", "ops_suite");
    let run = runner.check("otlp_response_garbage", 2_000, 20, |rng| {
        let mut raw = [0u8; 24];
        rng.fill_bytes(&mut raw);
        let _ = otlp::rejected(&raw);
        Ok::<(), i32>(())
    });
    run.map_err(|_| 2)
}
