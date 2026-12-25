//! The OTLP exporters against a collector that fails in every way.

use core::cell::{Cell, RefCell};
use core::fmt::Write;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, Ordering};

use carbyne_alloc::{Align, AllocError, Arena, MemoryMap};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::InlineVec;
use carbyne_compress::deflate::gzip_decompress;
use carbyne_http::{Headers, OtlpConfig, OtlpExporter, PoolIo};
use carbyne_io::{IoPool, ShardId, StreamBuf, TcpListenerCap};
use carbyne_ops::semconv::{
    ErrorType, LOG_EXPORTER_EXPORTED, LOG_PROCESSOR_PROCESSED, METRIC_EXPORTER_EXPORTED,
    SPAN_EXPORTER_EXPORTED, SPAN_PROCESSOR_PROCESSED,
};
use carbyne_ops::{
    Label, Registry, RegistryConfig, Sampler, ShardTelemetry, SpanKind, TraceConfig, TraceContext,
};
use carbyne_rand::{Rng, SecureRng, Seed};
use carbyne_runtime::ShardCtx;
use carbyne_runtime::trace::{Field, Level, OverflowPolicy, Tracer};
use carbyne_sim::{SimConfig, SimEngine};
use carbyne_sys::ProcessArgs;
use carbyne_time::{Clock, Duration, Instant, UnixTimestamp};

use crate::otlp_reader::{Msg, Value};
use crate::{check, raw_send, scrape_page, sum_samples};

const UNIX_START: i64 = 1_764_960_000;

/// Tells the time of a simulated shard.
struct ShardClock<'a>(ShardCtx<'a>);

impl Clock for ShardClock<'_> {
    fn now(&self) -> Instant {
        self.0.now()
    }

    fn unix_now(&self) -> UnixTimestamp {
        UnixTimestamp::from_unix_nanos(UNIX_START as u64 * 1_000_000_000 + self.0.now().as_nanos())
    }
}

#[derive(Clone, Copy)]
enum Reply {
    Head(&'static str),
    /// Says that so many spans or points were not accepted.
    Rejects(u8),
    /// A response body of 20 KB.
    Long,
    HangUp,
    /// Takes the request and never says anything.
    Silence,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Signal {
    #[default]
    Spans,
    Metrics,
    Logs,
}

/// What the collector got.
#[derive(Debug, Clone, Copy, Default)]
struct Seen {
    at_ms: u64,
    conn: u32,
    signal: Signal,
    /// Spans, data points, or log records.
    items: usize,
    /// All span IDs, the values of `jobs`, or the lengths of all log messages, added up.
    sum: u64,
    /// When the values were read, in milliseconds since the process started.
    read_ms: u64,
    gzip: bool,
    head_ok: bool,
}

type Log = RefCell<InlineVec<Seen, 64>>;

const OK: Reply = Reply::Head("200 OK\r\ncontent-length: 0\r\n\r\n");

/// For a request, and for what comes out if it is compressed.
fn buffers_in<'a>(arena: &mut Arena<'a>) -> Result<[ByteBuf<'a>; 2], AllocError> {
    Ok([
        ByteBuf::new_in(arena, 256 * 1024)?,
        ByteBuf::new_in(arena, 256 * 1024)?,
    ])
}

/// Answers one connection at a time, with what `reply` makes of the number of the request and the
/// time in milliseconds.
#[allow(clippy::future_not_send)]
async fn collect<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    ln: &TcpListenerCap,
    reply: impl Fn(usize, u64) -> Reply,
    [body, unzipped]: &mut [ByteBuf<'_>; 2],
    log: &Log,
) {
    let filler = [b'x'; 1000];
    for conn_number in 0.. {
        let Ok(conn) = ctx.accept(ln, None).await else {
            return;
        };
        let Some(buf) = pool.acquire_one() else {
            return;
        };
        let mut stream = StreamBuf::new(buf);
        body.clear();
        while let Ok(1..) = ctx.recv_into_stream(&conn, &mut stream, None).await {
            let _ = body.put_slice(stream.readable());
            stream.clear();
            let Some(mut seen) = parse(body.as_bytes(), unzipped) else {
                continue;
            };

            body.clear();
            seen.at_ms = ctx.now().as_nanos() / 1_000_000;
            seen.conn = conn_number;
            let number = log.borrow().len();
            let _ = log.borrow_mut().try_push(seen);
            let rejects;
            let parts: &[&[u8]] = match reply(number, seen.at_ms) {
                Reply::Head(head) => &[b"HTTP/1.1 ", head.as_bytes()],
                Reply::Rejects(count) => {
                    // partial_success { rejected: count, error_message: "no" }
                    rejects = [0x0a, 6, 8, count, 0x12, 2, b'n', b'o'];
                    &[b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\n", &rejects]
                }
                Reply::Long => &{
                    let mut parts = [&filler[..]; 21];
                    parts[0] = b"HTTP/1.1 200 OK\r\ncontent-length: 20000\r\n\r\n";
                    parts
                },
                Reply::HangUp => break,
                Reply::Silence => continue,
            };
            let soon = ctx.deadline_in(Duration::from_secs_saturating(5));
            if raw_send(ctx, &conn, pool, parts, soon).await.is_none() {
                break;
            }
        }

        let _ = ctx.close_raw(conn.into_raw(), None).await;
    }
}

/// Reads a request once it is complete.
fn parse(request: &[u8], unzipped: &mut ByteBuf<'_>) -> Option<Seen> {
    const START: u64 = UNIX_START as u64 * 1_000_000_000;

    let end = request.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let (head, body) = request.split_at(end);
    let head = core::str::from_utf8(head).ok()?;
    let length = head.split_once("\r\ncontent-length: ")?.1;
    if length.split_once("\r\n")?.0.parse() != Ok(body.len()) {
        return None;
    }

    let has = |line| head.lines().any(|l| l == line);
    let gzip = has("content-encoding: gzip");
    let body = if gzip {
        unzipped.clear();
        let _ = gzip_decompress(body, unzipped, 256 * 1024).ok()?;
        unzipped.as_bytes()
    } else {
        body
    };
    let head_ok = has("content-type: application/x-protobuf")
        && has("x-key: 7")
        && head.contains("\r\nuser-agent: OTel-OTLP-Exporter-Carbyne/")
        && !head.contains("traceparent");
    let signal = match head.lines().next()? {
        "POST /otlp/v1/traces HTTP/1.1" => Signal::Spans,
        "POST /otlp/v1/metrics HTTP/1.1" => Signal::Metrics,
        "POST /in/?key=a/b HTTP/1.1" => Signal::Logs,
        _ => return None,
    };
    let mut seen = Seen {
        signal,
        gzip,
        head_ok,
        ..Seen::default()
    };
    let resources = Msg(body).all(1).map(Msg);
    for scope in resources.flat_map(|r| r.all(2).map(Msg)) {
        for item in scope.all(2).map(Msg) {
            if signal != Signal::Metrics {
                seen.items += 1;
                seen.sum = seen.sum.wrapping_add(if signal == Signal::Spans {
                    u64::from_be_bytes(*item.all(2).next()?.first_chunk()?)
                } else {
                    Msg(item.all(5).next()?).text(1).len() as u64
                });
                continue;
            }

            let data = item.all(7).chain(item.all(9)).flat_map(|d| Msg(d).all(1));
            for point in data.map(Msg) {
                seen.items += 1;
                if let (Some(Value::Fixed64(start)), Some(Value::Fixed64(now))) =
                    (point.one(2), point.one(3))
                    && (START..START + 10_000_000).contains(&start)
                {
                    seen.read_ms = (now - START) / 1_000_000;
                }

                if item.text(1) == "jobs"
                    && let Some(Value::Fixed64(value)) = point.one(6)
                {
                    seen.sum += value;
                }
            }
        }
    }

    Some(seen)
}

fn finish_spans(ctx: ShardCtx<'_>, tel: ShardTelemetry<'_>, count: usize) {
    for _ in 0..count {
        let now = ctx.now();
        let (_, span) = tel.start_span(SpanKind::Internal, TraceContext::NONE, now);
        if let Some(span) = span {
            span.name(["job"]);
            span.end(now);
        }
    }
}

/// Writes a record for each of `lengths`, with a message that long.
fn write_records<C: Clock>(log: &RefCell<Tracer<'_, C>>, lengths: Range<usize>) {
    let text = [b'x'; 128];
    for len in lengths {
        let message = core::str::from_utf8(&text[..len]).unwrap_or("");
        let field = Field::bool("ok", true);
        let place = TraceContext::NONE;
        let _ = log.borrow_mut().info(&place, "test", message, &[field]);
    }
}

/// Exporters of spans, metrics, and logs, for some simulated minutes.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn test_otlp_exporter_dst(args: &ProcessArgs) -> Result<(), i32> {
    // How many spans finish before the collector gets a request, and what it answers.
    const SCRIPT: [(usize, Reply); 11] = [
        (4, OK),
        // The one span waits until its time has come, and then until the collector is well.
        (1, Reply::Head("503 No\r\ncontent-length: 0\r\n\r\n")),
        (
            0,
            Reply::Head(
                "429 No\r\na: 1\r\nb: 1\r\nc: 1\r\nd: 1\r\ne: 1\r\nf: 1\r\ng: 1\r\nh: 1\r\n\
                 content-length: 0\r\nRetry-After: 7\r\n\r\n",
            ),
        ),
        (0, Reply::HangUp),
        (0, Reply::Rejects(1)),
        (4, Reply::Rejects(3)),
        (4, Reply::Head("400 No\r\ncontent-length: 0\r\n\r\n")),
        (4, Reply::Long),
        (
            4,
            // The collector gets the request a minute after the start. This is nine seconds on.
            Reply::Head(
                "502 No\r\ncontent-length: 0\r\n\
                 retry-after: Fri, 05 Dec 2025 18:41:09 GMT\r\n\r\n",
            ),
        ),
        (0, OK),
        (
            4,
            Reply::Head("503 No\r\ncontent-length: 0\r\nretry-after: 100000\r\n\r\n"),
        ),
    ];
    const JOBS: u64 = 1_500;

    let mut map = MemoryMap::new(24 * 1024 * 1024, args).map_err(|_| 1470)?;
    let mut arena = map.arena();
    let mut own = arena
        .split(8 * 1024 * 1024, Align::PAGE_4K)
        .map_err(|_| 1470)?;
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x4F54_4C50), 2, 1);
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    sim_cfg.net.max_sockets = 128;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1471)?;
    let (spans_ln, addr) = sim.bind_tcp_listener(0, 4318).map_err(|_| 1471)?;
    let (metrics_ln, _) = sim.bind_tcp_listener(0, 4319).map_err(|_| 1471)?;
    let (logs_ln, _) = sim.bind_tcp_listener(0, 4321).map_err(|_| 1471)?;
    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1471)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1471)?;

    let mut cfg = RegistryConfig::new("otlp", 1);
    cfg.max_series = JOBS as u32 + 100;
    let mut reg = Registry::new_in(&mut own, cfg).map_err(|_| 1472)?;
    let label = [Label::number("job", JOBS)];
    let jobs = reg
        .counter("jobs", "{item}", "Jobs.", label)
        .map_err(|_| 1472)?;
    let telemetry = reg.finish().map_err(|_| 1472)?;
    let tel = telemetry.claim(ShardId::ZERO).ok_or(1472)?;
    let mut cfg = TraceConfig::new(Seed::from_u64(1), Sampler::ratio(1.0));
    cfg.max_spans = 16;
    let tel = tel.trace_in(&mut own, &cfg).map_err(|_| 1472)?;
    for job in 1..=JOBS {
        tel.counter(jobs, [job]).add(job);
    }

    let logs: &[Log; 3] = own.alloc_val(Default::default()).map_err(|_| 1473)?;
    let sockets: &_ = own.alloc_val(sim.socket_factory(1)).map_err(|_| 1473)?;

    let replies: &_ = own
        .alloc_val(SCRIPT.map(|(_, reply)| reply))
        .map_err(|_| 1473)?;
    let mut spans_bufs = buffers_in(&mut own).map_err(|_| 1473)?;
    let mut metrics_bufs = buffers_in(&mut own).map_err(|_| 1473)?;
    let mut logs_bufs = buffers_in(&mut own).map_err(|_| 1473)?;
    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        let reply = |i, _| replies.get(i).copied().unwrap_or(OK);
        collect(ctx0, pool0, &spans_ln, reply, &mut spans_bufs, &logs[0]).await;
    });
    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        collect(
            ctx0,
            pool0,
            &metrics_ln,
            |_, _| OK,
            &mut metrics_bufs,
            &logs[1],
        )
        .await;
    });
    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        let busy = Reply::Head("503 No\r\nretry-after: 20\r\ncontent-length: 0\r\n\r\n");
        let reply = |i, _| if i == 1 { busy } else { OK };
        collect(ctx0, pool0, &logs_ln, reply, &mut logs_bufs, &logs[2]).await;
    });

    let clock: &_ = own.alloc_val(ShardClock(ctx1)).map_err(|_| 1474)?;
    let io = PoolIo::new(ctx1, pool1, sockets, clock);
    let headers: &_ = own
        .alloc_val({
            let mut headers = Headers::new();
            let _ = headers.append("x-key", "7");
            headers
        })
        .map_err(|_| 1474)?;
    let urls = own
        .alloc_with(4, |_| InlineStr::<48>::new())
        .map_err(|_| 1474)?;
    for (url, end) in urls
        .iter_mut()
        .zip(["4318/otlp/", "4319/otlp/", "4320", "4321/in/?key=a/b"])
    {
        let _ = write!(url, "http://{}:{end}", addr.ip());
    }

    let config = |i: usize| {
        let url = urls.get(i)?.as_str();
        let mut cfg = if i == 3 {
            OtlpConfig::new("http://localhost")?.with_url(url)?
        } else {
            OtlpConfig::new(url)?
        };
        cfg.headers = Some(headers);
        cfg.span_batch = 4;
        cfg.log_batch = 4;
        cfg.request_bytes = 0;
        cfg.gzip = i > 0;
        cfg.timeout = Duration::from_secs_saturating(if i == 2 { 3 } else { 30 });
        Some(cfg)
    };
    let stop: &_ = own.alloc_val(AtomicBool::new(false)).map_err(|_| 1474)?;
    let ended: &_ = own.alloc_val(Cell::new([0; 4])).map_err(|_| 1474)?;
    let policy = OverflowPolicy::DropOldest;
    let log = Tracer::new_in(&mut own, 4_096, clock, Level::Info, policy).map_err(|_| 1474)?;
    let log: &_ = own.alloc_val(RefCell::new(log)).map_err(|_| 1474)?;
    let mut rng = SecureRng::from_seed(Seed::from_u64(3));
    for i in 0..4 {
        let cfg = config(i).ok_or(1475)?;
        let exporter = match i {
            0 => OtlpExporter::spans_in(&mut own, tel, cfg, &mut rng),
            3 => OtlpExporter::logs_in(&mut own, tel, cfg, log, &mut rng),
            _ => OtlpExporter::metrics_in(&mut own, tel, cfg, &mut rng),
        };
        let exporter = exporter.map_err(|_| 1475)?;
        let exporter = own.alloc_val(exporter).map_err(|_| 1475)?;
        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            exporter.run(io, Some(stop)).await;
            let mut at = ended.get();
            at[i] = ctx1.now().as_nanos() / 1_000_000;
            ended.set(at);
        });
    }

    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        let spans = &logs[0];
        for (i, &(count, _)) in SCRIPT.iter().enumerate() {
            if i == 8 {
                // The date in the answer is nine seconds from here.
                let minute = Duration::from_secs_saturating(60);
                let left = Instant::EPOCH.saturating_add(minute);
                let _ = ctx1.sleep(left.saturating_duration_since(ctx1.now())).await;
            }

            finish_spans(ctx1, tel, count);
            while spans.borrow().len() <= i {
                let _ = ctx1.sleep(Duration::from_millis_saturating(10)).await;
            }

            let _ = ctx1.sleep(Duration::from_millis_saturating(20)).await;
        }

        // The collector wants to be left alone for a day and gets five minutes. Sixteen spans
        // wait for it, and there is no room for the last four. The first one goes ahead alone.
        finish_spans(ctx1, tel, 20);
        while spans.borrow().len() < SCRIPT.len() + 5 {
            let _ = ctx1.sleep(Duration::from_millis_saturating(100)).await;
        }

        let _ = ctx1.sleep(Duration::from_millis_saturating(20)).await;
        finish_spans(ctx1, tel, 7);
        write_records(log, 106..112);
        stop.store(true, Ordering::Release);
    });

    // Without any delay, an exporter still lets others run, and stops when told to.
    let quiet = Tracer::new_in(&mut own, 512, clock, Level::Info, policy).map_err(|_| 1474)?;
    let quiet: &_ = own.alloc_val(RefCell::new(quiet)).map_err(|_| 1474)?;
    let quiet_stop: &_ = own.alloc_val(AtomicBool::new(false)).map_err(|_| 1474)?;
    let mut cfg = config(0).ok_or(1475)?;
    cfg.log_delay = Duration::ZERO;
    let exporter = OtlpExporter::logs_in(&mut own, tel, cfg, quiet, &mut rng).map_err(|_| 1475)?;
    let exporter = own.alloc_val(exporter).map_err(|_| 1475)?;
    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        exporter.run(io, Some(quiet_stop)).await;
        quiet_stop.store(false, Ordering::Release);
    });
    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        let _ = ctx1.sleep(Duration::from_millis_saturating(100)).await;
        quiet_stop.store(true, Ordering::Release);
    });

    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        // One record waits for a second, and four go at once. The collector sends those back, and
        // while it wants to be left alone, the oldest of a hundred more make room for the rest.
        for lengths in [1..2, 2..6, 6..106] {
            write_records(log, lengths);
            let _ = ctx1.sleep(Duration::from_secs_saturating(3)).await;
        }
    });

    let _ = sim.run_until(Instant::from_nanos(600_000_000_000), 4_000_000);
    check(
        ended.get().iter().all(|at| (369_000..370_000).contains(at)),
        1477,
    )?;
    check(!quiet_stop.load(Ordering::Acquire), 1476)?;
    check(pool1.in_use() == 0, 1477)?;
    check_requests(&logs[0].borrow(), &logs[1].borrow(), JOBS)?;
    check_logs(&logs[2].borrow())?;

    let spans = |error: u64| telemetry.total(SPAN_EXPORTER_EXPORTED, [0, error]);
    for (i, (error, want)) in (0..).zip([
        (0, 32),
        (ErrorType::Rejected as u64, 4),
        (ErrorType::Capacity as u64, 4),
        (400, 4),
        (503, 4),
    ]) {
        check(spans(error) == want, 1480 + i)?;
    }

    let processed = |error| telemetry.total(SPAN_PROCESSOR_PROCESSED, [0, error as u64]);
    check(processed(ErrorType::None) == 48, 1485)?;
    check(processed(ErrorType::QueueFull) == 4, 1486)?;
    let records = |error| telemetry.total(LOG_PROCESSOR_PROCESSED, [0, error as u64]);
    check(records(ErrorType::None) == 47, 1465)?;
    check(records(ErrorType::QueueFull) == 64, 1466)?;
    check(telemetry.total(LOG_EXPORTER_EXPORTED, [2, 0]) == 47, 1467)?;
    let points = |error| telemetry.total(METRIC_EXPORTER_EXPORTED, [1, error as u64]);
    let arrived: usize = logs[1].borrow().iter().map(|seen| seen.items).sum();
    check(points(ErrorType::None) == arrived as u64, 1487)?;
    check(points(ErrorType::ConnectionRefused) > 6 * JOBS, 1488)?;

    let mut page = ByteBuf::new_in(&mut own, 512 * 1024).map_err(|_| 1489)?;
    let page = scrape_page(telemetry, &mut page).ok_or(1489)?;
    let took = "otel_sdk_exporter_operation_duration_seconds_count";
    check(sum_samples(page, took, &["span_exporter"]) == 14, 1490)?;
    let refused = ["span_exporter", "status_code=\"503\"", "error_type=\"503\""];
    check(sum_samples(page, took, &refused) == 1, 1491)?;
    // Its own requests are not observed.
    check(!page.contains("\nhttp_client_"), 1492)
}

/// What happens while the collector is away, from second 20 to 80.
struct Outage {
    reply: Reply,
    /// [`OtlpConfig::timeout`] and [`OtlpConfig::request_timeout`], in seconds.
    timeouts: (u64, u64),
    /// Second at which the service stops. Until then, it makes twenty spans each second.
    stop_at: u64,
    /// How many spans may get lost.
    lost: Range<u64>,
    /// How many requests the collector may get while it is away.
    requests: Range<usize>,
    /// Longest time in milliseconds from the stop to the end of the exporter.
    ends_in: u64,
    /// Whether the exporter compresses, and whether that makes the requests smaller.
    gzip: Option<bool>,
}

pub(crate) fn test_otlp_outage_dst(args: &ProcessArgs) -> Result<(), i32> {
    let busy = Reply::Head("503 No\r\nretry-after: 100\r\ncontent-length: 0\r\n\r\n");
    let outages = [
        // One batch is lost, and one more span for each time that it is given up.
        Outage {
            reply: Reply::HangUp,
            timeouts: (10, 10),
            stop_at: 100,
            lost: 101..108,
            requests: 20..40,
            ends_in: 300,
            gzip: None,
        },
        Outage {
            reply: Reply::Silence,
            timeouts: (10, 10),
            stop_at: 100,
            lost: 101..108,
            requests: 4..8,
            ends_in: 300,
            gzip: Some(true),
        },
        // With enough patience, nothing is lost. The exporter was about to wait some more when it
        // was told to stop, but it tries once more before it does.
        Outage {
            reply: Reply::HangUp,
            timeouts: (120, 10),
            stop_at: 81,
            lost: 0..1,
            requests: 12..30,
            ends_in: 300,
            gzip: Some(false),
        },
        // It does not take long to stop even if the collector does not answer.
        Outage {
            reply: Reply::Silence,
            timeouts: (120, 3),
            stop_at: 60,
            lost: 780..821,
            requests: 6..14,
            ends_in: 6_300,
            gzip: Some(true),
        },
        // If the collector wants to be left alone, it is.
        Outage {
            reply: busy,
            timeouts: (10, 10),
            stop_at: 60,
            lost: 780..821,
            requests: 1..2,
            ends_in: 100,
            gzip: None,
        },
    ];
    for (code, outage) in (1520..).step_by(10).zip(&outages) {
        run_outage(args, outage).map_err(|step| code + step)?;
    }

    Ok(())
}

fn run_outage(args: &ProcessArgs, outage: &Outage) -> Result<(), i32> {
    let mut map = MemoryMap::new(16 * 1024 * 1024, args).map_err(|_| 0)?;
    let mut arena = map.arena();
    let mut own = arena
        .split(6 * 1024 * 1024, Align::PAGE_4K)
        .map_err(|_| 0)?;
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x4F55_5441), 2, 1);
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    sim_cfg.net.max_sockets = 128;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1)?;
    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1)?;
    let (ln, addr) = sim.bind_tcp_listener(0, 4318).map_err(|_| 1)?;
    let sockets: &_ = own.alloc_val(sim.socket_factory(1)).map_err(|_| 1)?;

    let reg = Registry::new_in(&mut own, RegistryConfig::new("outage", 1)).map_err(|_| 2)?;
    let telemetry = reg.finish().map_err(|_| 2)?;
    let tel = telemetry.claim(ShardId::ZERO).ok_or(2)?;
    let cfg = TraceConfig::new(Seed::from_u64(1), Sampler::ratio(1.0));
    let tel = tel.trace_in(&mut own, &cfg).map_err(|_| 2)?;

    let log: &Log = own.alloc_val(Log::default()).map_err(|_| 3)?;
    let mut buffers = buffers_in(&mut own).map_err(|_| 3)?;
    let reply = outage.reply;
    let away = |at_ms: u64| (20_000..80_000).contains(&at_ms);
    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        let reply = |_, at_ms| if away(at_ms) { reply } else { OK };
        collect(ctx0, pool0, &ln, reply, &mut buffers, log).await;
    });

    let url = own.alloc_val(InlineStr::<48>::new()).map_err(|_| 4)?;
    let _ = write!(url, "http://{}:4318/otlp", addr.ip());
    let mut cfg = OtlpConfig::new(url.as_str()).ok_or(4)?;
    let (timeout, request_timeout) = outage.timeouts;
    cfg.timeout = Duration::from_secs_saturating(timeout);
    cfg.request_timeout = Duration::from_secs_saturating(request_timeout);
    cfg.gzip = outage.gzip.is_some();
    let random = outage.gzip == Some(false);
    if random {
        // So that requests are almost full, and too large when compressed.
        cfg.request_bytes = 0;
    }

    let mut rng = SecureRng::from_seed(Seed::from_u64(3));
    let exporter = OtlpExporter::spans_in(&mut own, tel, cfg, &mut rng).map_err(|_| 4)?;
    let exporter = own.alloc_val(exporter).map_err(|_| 4)?;
    let clock: &_ = own.alloc_val(ShardClock(ctx1)).map_err(|_| 4)?;
    let io = PoolIo::new(ctx1, pool1, sockets, clock);
    let stop: &_ = own.alloc_val(AtomicBool::new(false)).map_err(|_| 4)?;
    let ended_ms: &_ = own.alloc_val(Cell::new(0)).map_err(|_| 4)?;
    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        exporter.run(io, Some(stop)).await;
        ended_ms.set(ctx1.now().as_nanos() / 1_000_000);
    });

    let stop_at = outage.stop_at;
    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        let mut rng = Rng::from_seed(Seed::from_u64(4));
        for tick in 1..=stop_at * 20 {
            let mut text = [0; 800];
            if random {
                rng.fill_bytes(&mut text);
            }

            for byte in &mut text {
                *byte = b' ' + *byte % 94;
            }

            let now = ctx1.now();
            let (_, span) = tel.start_span(SpanKind::Internal, TraceContext::NONE, now);
            if let Some(span) = span {
                span.add("text", core::str::from_utf8(&text).unwrap_or(""));
                span.end(now);
            }

            let next = Instant::EPOCH.saturating_add(Duration::from_millis_saturating(tick * 50));
            let _ = ctx1.sleep(next.saturating_duration_since(ctx1.now())).await;
        }

        stop.store(true, Ordering::Release);
    });
    let _ = sim.run_until(Instant::from_nanos(200_000_000_000), 4_000_000);

    let log = log.borrow();
    let made = stop_at * 20;
    let arrived = telemetry.total(SPAN_EXPORTER_EXPORTED, [0, 0]);
    let requests = log.iter().filter(|seen| away(seen.at_ms)).count();
    let ends_in = ended_ms.get().wrapping_sub(stop_at * 1_000);
    let ok = [
        telemetry.total(SPAN_PROCESSOR_PROCESSED, [0, ErrorType::QueueFull as u64]) == 0,
        outage.lost.contains(&made.wrapping_sub(arrived)),
        outage.requests.contains(&requests),
        ends_in <= outage.ends_in,
        log.iter().all(|seen| {
            // A few random spans still fit when compressed.
            seen.gzip == outage.gzip.is_some_and(|small| small || seen.items < 40)
        }),
    ];
    if ok != [true; 5] {
        let mut line = InlineStr::<128>::new();
        let _ = writeln!(
            line,
            "{arrived} of {made} in {requests}, end in {ends_in}: {ok:?}"
        );
        let _ = carbyne_sys::write_stderr_all(line.as_bytes());
        return Err(5);
    }

    Ok(())
}

/// The message of a record says how long it is, so sums tell which records are in a request.
fn check_logs(logs: &[Seen]) -> Result<(), i32> {
    let sum = |lengths: Range<u64>| (lengths.end - lengths.start, lengths.sum());
    let before = [(1_000, sum(1..2)), (3_000, sum(2..6)), (23_000, sum(2..6))];
    // A record takes 25 bytes and its message, so the last 36 of the hundred fit in the ring.
    let kept = (70..106).step_by(4).map(|at| (23_000, sum(at..at + 4)));
    let last = [(369_000, sum(106..110)), (369_000, sum(110..112))];
    let mut want = before.into_iter().chain(kept).chain(last);
    for seen in logs {
        let (due, (items, lengths)) = want.next().ok_or(1468)?;
        let ok = (due..due + 300).contains(&seen.at_ms)
            && (seen.items as u64, seen.sum) == (items, lengths)
            && seen.head_ok
            && seen.gzip
            && seen.signal == Signal::Logs;
        if !ok {
            let mut line = InlineStr::<128>::new();
            let _ = writeln!(line, "logs: {seen:?}");
            let _ = carbyne_sys::write_stderr_all(line.as_bytes());
            return Err(1469);
        }
    }

    check(want.next().is_none(), 1468)
}

fn check_requests(spans: &[Seen], metrics: &[Seen], jobs: u64) -> Result<(), i32> {
    // Milliseconds since the request before, and the number of spans.
    let want = [
        (0..50, 4),
        (4_990..5_100, 1),
        (500..1_050, 1),
        (7_000..7_100, 1),
        (1_125..2_300, 1),
        (0..100, 4),
        (0..100, 4),
        (0..100, 4),
        (40_000..60_000, 4),
        (8_900..9_100, 4),
        (0..100, 4),
        (300_000..300_300, 1),
        (0..100, 4),
        (0..100, 4),
        (0..100, 4),
        (0..100, 3),
        (0..200, 4),
        (0..100, 3),
    ];
    check(spans.len() == want.len(), 1493)?;
    let mut before = Seen::default();
    for (i, (seen, (after, items))) in spans.iter().zip(want).enumerate() {
        // An attempt that failed for now is repeated as it was.
        let again = matches!(i, 2..=4 | 9);
        let ok = after.contains(&(seen.at_ms - before.at_ms))
            && seen.items == items
            && (seen.sum == before.sum) == again
            && seen.head_ok
            && !seen.gzip
            && seen.signal == Signal::Spans;
        if !ok {
            let mut line = InlineStr::<128>::new();
            let _ = writeln!(line, "request {i}: {seen:?}");
            let _ = carbyne_sys::write_stderr_all(line.as_bytes());
            return Err(1494);
        }

        before = *seen;
    }

    // The connection stays open unless the collector or a long pause ends it.
    check(
        spans
            .iter()
            .map(|s| s.conn)
            .eq([0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3]),
        1495,
    )?;

    // A report every minute and one at the end, each in two requests.
    check(metrics.len() == 14, 1496)?;
    for (i, report) in (1..).zip(metrics.chunks(2)) {
        let due = if i < 7 { i * 60_000 } else { 369_000 };
        let sum: u64 = report.iter().map(|seen| seen.sum).sum();
        check(sum == jobs * (jobs + 1) / 2, 1497)?;
        for seen in report {
            check((due..due + 300).contains(&seen.at_ms), 1498)?;
            check((due..=seen.at_ms).contains(&seen.read_ms), 1498)?;
            let ok = seen.head_ok && seen.gzip && seen.signal == Signal::Metrics;
            check(ok, 1499)?;
        }
    }

    Ok(())
}
