//! Log records as OTLP, read back with a reader that shares no code with the encoder.

use core::mem::MaybeUninit;
use core::task::{Context, Waker};

use carbyne_alloc::MemoryMap;
use carbyne_bytes::ByteBuf;
use carbyne_collections::InlineVec;
use carbyne_net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use carbyne_ops::semconv::{ErrorType, LOG_PROCESSOR_PROCESSED};
use carbyne_ops::{Registry, RegistryConfig};
use carbyne_prop::{PropRng, PropRunner};
use carbyne_runtime::trace::{
    EmitOutcome, Field, FieldValue, Level, OverflowPolicy, TraceContext, Tracer,
};
use carbyne_sys::{OsError, ProcessArgs, ShardId};
use carbyne_time::{Clock, Duration, Instant, ManualClock, UnixTimestamp};

use crate::otlp_reader::{Msg, Value};

const UNIX_START: u64 = 1_800_000_000_000_000_000;
const LOGGERS: [&str; 3] = ["shop.orders", "", "wal"];
const TEXT: &str = "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz\
                    0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz";
const KEYS: [&str; 3] = ["a", "peer.address", "z"];
const LEVELS: [(Level, u64, &str); 5] = [
    (Level::Trace, 1, "TRACE"),
    (Level::Debug, 5, "DEBUG"),
    (Level::Info, 9, "INFO"),
    (Level::Warn, 13, "WARN"),
    (Level::Error, 17, "ERROR"),
];

/// Every kind of field, and the `AnyValue` it becomes: the number of its field, and that.
fn values() -> [(FieldValue<'static>, (u64, Value<'static>)); 15] {
    let v4 = Ipv4Addr::new(10, 0, 0, 5);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let busy = OsError::would_block();
    [
        (FieldValue::U64(7), (3, Value::Int(7))),
        (
            FieldValue::U64(u64::MAX >> 1),
            (3, Value::Int(u64::MAX >> 1)),
        ),
        (
            FieldValue::U64(1 << 63),
            (1, Value::Bytes(b"9223372036854775808")),
        ),
        (FieldValue::I64(-7), (3, Value::Int(u64::MAX - 6))),
        (FieldValue::Bool(true), (2, Value::Int(1))),
        (FieldValue::Bool(false), (2, Value::Int(0))),
        (
            FieldValue::Str("h\u{e9}\n"),
            (1, Value::Bytes(b"h\xc3\xa9\n")),
        ),
        (FieldValue::Bytes(&[0xde, 0]), (7, Value::Bytes(&[0xde, 0]))),
        (FieldValue::Hex(0xbeef), (1, Value::Bytes(b"0xbeef"))),
        (FieldValue::Ipv4(v4), (1, Value::Bytes(b"10.0.0.5"))),
        (FieldValue::Ipv6(v6), (1, Value::Bytes(b"2001:db8::9"))),
        (
            FieldValue::SocketAddr(SocketAddr::V4(SocketAddrV4::new(v4, 8080))),
            (1, Value::Bytes(b"10.0.0.5:8080")),
        ),
        (
            FieldValue::SocketAddr(SocketAddr::V6(SocketAddrV6::new(v6, 443, 0, 0))),
            (1, Value::Bytes(b"[2001:db8::9]:443")),
        ),
        (
            FieldValue::Duration(Duration::from_nanos(250_000)),
            (3, Value::Int(250_000)),
        ),
        (
            FieldValue::OsError(busy),
            (3, Value::Int(busy.code().into())),
        ),
    ]
}

#[derive(Clone, Copy)]
struct Want {
    at: u64,
    level: usize,
    place: TraceContext<'static>,
    logger: &'static str,
    message: &'static str,
    /// Places in [`values`], for the first so many of [`KEYS`].
    fields: [usize; KEYS.len()],
    field_count: usize,
}

fn random_record(rng: &mut PropRng, at: u64) -> Want {
    let ids = (rng.next_u64(), rng.next_u64(), rng.next_u64());
    let place = match rng.range_u64(3) {
        0 => TraceContext::NONE,
        _ => TraceContext::new(
            u128::from(ids.0) << 64 | u128::from(ids.1),
            ids.2,
            ids.0 & 1 == 1,
        ),
    };
    Want {
        at,
        level: rng.range_usize(LEVELS.len()),
        place,
        logger: LOGGERS[rng.range_usize(LOGGERS.len())],
        message: &TEXT[..rng.range_usize(TEXT.len() + 1)],
        fields: core::array::from_fn(|_| rng.range_usize(values().len())),
        field_count: rng.range_usize(KEYS.len() + 1),
    }
}

fn check_record(raw: &[u8], want: &Want, mono_start: u64) -> Result<(), i32> {
    let record = Msg(raw);
    if record.fields().any(|f| f.is_err()) {
        return Err(20);
    }

    let (_, severity, level) = LEVELS[want.level];
    let at = Some(Value::Fixed64(UNIX_START + want.at - mono_start));
    if record.one(1) != at || record.one(11) != at {
        return Err(21);
    }

    if record.one(2) != Some(Value::Int(severity)) || record.text(3) != level {
        return Err(22);
    }

    let body = record.all(5).next().ok_or(23)?;
    if Msg(body).one(1) != Some(Value::Bytes(want.message.as_bytes())) {
        return Err(23);
    }

    let mut attributes = record.all(6).map(Msg);
    for (key, &value) in KEYS.iter().zip(&want.fields).take(want.field_count) {
        let attribute = attributes.next().ok_or(24)?;
        let any = attribute.all(2).next().ok_or(24)?;
        let got = Msg(any).fields().next().and_then(Result::ok);
        if attribute.text(1) != *key || got != Some(values()[value].1) {
            return Err(25);
        }
    }

    if attributes.next().is_some() {
        return Err(26);
    }

    let ids = (record.one(8), record.one(9), record.one(10));
    let trace_id = want.place.trace_id().to_be_bytes();
    let span_id = want.place.span_id().to_be_bytes();
    let want_ids = (
        Some(Value::Fixed32(want.place.is_sampled().into())),
        Some(Value::Bytes(&trace_id)),
        Some(Value::Bytes(&span_id)),
    );
    let none = (None, None, None);
    if ids != if want.place.is_none() { none } else { want_ids } {
        return Err(27);
    }

    Ok(())
}

/// Compares the records of a request with the first ones in `want`, and returns their number.
fn check_request(raw: &[u8], want: &[Want], mono_start: u64) -> Result<usize, i32> {
    let mut resources = Msg(raw).all(1).map(Msg);
    let resource_logs = resources.next().ok_or(10)?;
    let resource = resource_logs.all(1).next().ok_or(11)?;
    if !Msg(resource)
        .all(1)
        .any(|kv| Msg(kv).text(1) == "service.name")
        || resources.next().is_some()
    {
        return Err(12);
    }

    let mut seen = 0;
    let mut last = None;
    for scope_logs in resource_logs.all(2).map(Msg) {
        let logger = Msg(scope_logs.all(1).next().ok_or(13)?).text(1);
        // Records of one logger in a row share a scope.
        if last == Some(logger) || scope_logs.all(2).next().is_none() {
            return Err(14);
        }

        last = Some(logger);
        for record in scope_logs.all(2) {
            let want = want.get(seen).ok_or(15)?;
            if want.logger != logger {
                return Err(16);
            }

            check_record(record, want, mono_start)?;
            seen += 1;
        }
    }

    Ok(seen)
}

/// Random records of every kind go through a small ring with either policy. Requests of any size
/// hold exactly those that were not lost, in order.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn test_logs_as_otlp(args: ProcessArgs) -> Result<(), i32> {
    const MOST: usize = 64;

    let mut map = MemoryMap::new(512 * 1024, &args).map_err(|_| 400)?;
    let mut arena = map.arena();
    let mut runner = PropRunner::new(args, "carbyne-runtime", "domain_suite");
    let run = runner.check("logs_as_otlp", 100, 1, |rng| {
        let mut scope = arena.checkpoint();
        let mut cfg = RegistryConfig::new("shop", 1);
        cfg.max_series = 8;
        let telemetry = Registry::new_in(&mut scope, cfg)
            .and_then(Registry::finish)
            .map_err(|_| 1)?;
        let tel = telemetry.claim(ShardId::ZERO).ok_or(1)?;
        let mono_start = rng.range_u64(1 << 40) + 1;
        let clock = ManualClock::new(
            Instant::from_nanos(mono_start),
            UnixTimestamp::from_unix_nanos(UNIX_START),
        );
        let policy = *rng
            .choose(&[OverflowPolicy::DropNewest, OverflowPolicy::DropOldest])
            .ok_or(1)?;
        let capacity = 512 << rng.range_usize(3);
        let mut log =
            Tracer::new_in(&mut scope, capacity, &clock, Level::Trace, policy).map_err(|_| 1)?;
        let cx = Context::from_waker(Waker::noop());

        let mut want: InlineVec<Want, MOST> = InlineVec::new();
        let mut partial = false;
        let (mut lost, mut taken_total) = (0, 0);
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; 8 * 1024];
        let mut scratch_raw = [const { MaybeUninit::<u8>::uninit() }; 2 * 1024];
        for _ in 0..200 {
            let _ = clock.advance(Duration::from_nanos(rng.range_u64(1_000)));
            match rng.range_u64(12) {
                0..=7 => {
                    let record = random_record(rng, clock.now().as_nanos());
                    let fields: [_; KEYS.len()] =
                        core::array::from_fn(|i| Field::new(KEYS[i], values()[record.fields[i]].0));
                    let fields = &fields[..record.field_count];
                    let (level, ..) = LEVELS[record.level];
                    match log.emit(level, &record.place, record.logger, record.message, fields) {
                        EmitOutcome::Written { evicted, .. } => {
                            lost += evicted as u64;
                            for _ in usize::from(partial && evicted > 0)..evicted {
                                let _ = want.remove(0);
                            }

                            partial &= evicted == 0;
                            let _ = want.try_push(record).map_err(|_| 2)?;
                        }
                        EmitOutcome::Dropped if policy == OverflowPolicy::DropNewest => lost += 1,
                        EmitOutcome::TooLarge if capacity == 512 => lost += 1,
                        _ => return Err(3),
                    }
                }
                8 => {
                    // Someone else reads the raw bytes and stops inside of a record.
                    if !partial && !want.is_empty() && log.consume_raw_bytes(3) == 3 {
                        partial = true;
                        let _ = want.remove(0);
                    }
                }
                _ => {
                    let size = rng.range_usize(raw.len() + 1);
                    let mut out = ByteBuf::from_uninit_slice(&mut raw[..size]);
                    let scratch_size = rng.range_usize(scratch_raw.len() + 1);
                    let mut scratch = ByteBuf::from_uninit_slice(&mut scratch_raw[..scratch_size]);
                    let limit = rng.range_u64(12) as u32;
                    let due = want.len().min(limit as usize);
                    partial = false;
                    // It stops early only if a record might not fit.
                    let small = size < 7 * 1024 || scratch_size < 1_024;
                    match log.take_logs(tel, limit, &mut scratch, &mut out) {
                        Err(_) if out.is_empty() && due > 0 && small => {}
                        Ok(taken) => {
                            let taken = taken as usize;
                            if taken > due || taken < due && !small {
                                return Err(30);
                            }

                            if taken > 0 {
                                let got =
                                    check_request(out.as_bytes(), want.as_slice(), mono_start)?;
                                if got != taken {
                                    return Err(31);
                                }
                            } else if !out.is_empty() {
                                return Err(32);
                            }

                            taken_total += taken as u64;
                            for _ in 0..taken {
                                let _ = want.remove(0);
                            }
                        }
                        Err(_) => return Err(33),
                    }

                    let total = |error: ErrorType| {
                        telemetry.total(LOG_PROCESSOR_PROCESSED, [0, error as u64])
                    };
                    if total(ErrorType::None) != taken_total || total(ErrorType::QueueFull) != lost
                    {
                        return Err(34);
                    }
                }
            }

            if log.records() as usize != want.len() {
                return Err(35);
            }

            let full = log.len_bytes() > log.capacity_bytes() / 2;
            let count = want.len() as u32;
            if log.poll_records(count + 1, &cx).is_ready() != full
                || log.poll_records(count, &cx).is_ready() != (full || count > 0)
            {
                return Err(36);
            }
        }

        Ok(())
    });
    run.map_err(|_| 401)
}
