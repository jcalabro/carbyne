#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use core::mem::MaybeUninit;

use carbyne_alloc::{Align, Arena, MemoryMap};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_ops::semconv::{ErrorType, HTTP_SERVER_REQUEST_DURATION};
use carbyne_ops::{
    Backoff, BackoffConfig, CircuitBreaker, CircuitConfig, CircuitState, Ewma, Gcra, HdrHist,
    HistError, JitterMode, Label, LimitRejection, MAX_SERIES, RateLimitError, Registry,
    RegistryConfig, RegistryError, ShardTelemetry, Telemetry, TextFormat, TokenBucket,
};
use carbyne_prop::PropRunner;
use carbyne_rand::{Rng, Seed};
use carbyne_sys::{ErrorKind, ProcessArgs, ShardId};
use carbyne_time::{Duration, Instant};

mod ops_trace;
mod otlp_reader;

carbyne_sys::entry!(main);

const fn ms(n: u64) -> Duration {
    Duration::from_nanos(n * 1_000_000)
}

fn test_hdr_hist(arena: &mut Arena<'_>) -> i32 {
    if HdrHist::required_slots(1000, 0).is_some() || HdrHist::required_slots(1000, 4).is_some() {
        return 1;
    }

    let max_val: u64 = if cfg!(miri) { 10_000 } else { 1_000_000 };
    let sig_figs: u8 = if cfg!(miri) { 2 } else { 3 };
    let sample_n: u64 = if cfg!(miri) { 100 } else { 1_000 };

    let Ok(mut h1) = HdrHist::new_in(arena, max_val, sig_figs) else {
        return 2;
    };

    let Ok(mut h2) = HdrHist::new_in(arena, max_val, sig_figs) else {
        return 3;
    };

    let Ok(h_bad) = HdrHist::new_in(arena, 1_000, if sig_figs == 3 { 2 } else { 1 }) else {
        return 4;
    };

    if h1.record(max_val + 1) != Err(HistError::OutOfRange) {
        return 5;
    }

    if h1.merge(&h_bad) != Err(HistError::IncompatibleGeometry) {
        return 6;
    }

    // Record 1..=sample_n split across two shards (odd in h1, even in h2), then merge
    for v in 1..=sample_n {
        let target = if (v & 1) == 1 { &mut h1 } else { &mut h2 };
        if target.record(v).is_err() {
            return 7;
        }
    }

    if h1.merge(&h2).is_err() {
        return 8;
    }

    let expected_sum = sample_n * (sample_n + 1) / 2;
    if h1.total_count() != sample_n
        || h1.min() != 1
        || h1.max() != sample_n
        || h1.sum() != u128::from(expected_sum)
    {
        return 9;
    }

    // Exactness check within precision tolerance
    let tol = if cfg!(miri) { 3 } else { 2 };
    if h1.p50().abs_diff(sample_n / 2) > tol
        || h1.p95().abs_diff(sample_n * 95 / 100) > tol
        || h1.p99().abs_diff(sample_n * 99 / 100) > tol
        || h1.p999().abs_diff(sample_n) > tol
    {
        return 10;
    }

    // High dynamic range check
    h1.reset();
    let (lo_v, hi_v, lo_tol, hi_tol) = if cfg!(miri) {
        (1_000u64, 9_000u64, 40u64, 200u64)
    } else {
        (100_000u64, 900_000u64, 200u64, 1_000u64)
    };

    let _ = h1.record_n(lo_v, 900);
    let _ = h1.record_n(hi_v, 100);
    if h1.p50().abs_diff(lo_v) > lo_tol || h1.p99().abs_diff(hi_v) > hi_tol {
        return 11;
    }

    // Recorded iterator sums to total_count
    let iter_sum: u64 = h1.iter_recorded().map(|(_, c)| c).sum();
    if iter_sum != h1.total_count() {
        return 12;
    }

    0
}

fn test_ewma() -> i32 {
    let mut ewma = Ewma::new(0.5);
    if ewma.is_initialized() || ewma.get() != 0.0 {
        return 1;
    }

    let _ = ewma.update(100.0);
    let _ = ewma.update(200.0);
    if !ewma.is_initialized() || (ewma.get() - 150.0).abs() > 1e-9 {
        return 2;
    }

    let mut t_ewma = Ewma::new(0.5);
    let t0 = Instant::from_nanos(1_000_000);
    let _ = t_ewma.update_at(100.0, t0, ms(10));
    let tv = t_ewma.update_at(200.0, t0.saturating_add(ms(30)), ms(10));
    if !t_ewma.is_initialized() || (tv - 175.0).abs() > 1e-9 {
        return 3;
    }

    t_ewma.reset();
    if t_ewma.is_initialized() || t_ewma.get() != 0.0 {
        return 4;
    }

    0
}

/// Writes a whole scrape through buffers of `chunk` bytes. `None` if a line does not fit one.
fn scrape_in_chunks<'o>(
    tel: &Telemetry<'_>,
    format: TextFormat,
    chunk: &mut [MaybeUninit<u8>],
    out: &'o mut ByteBuf<'_>,
) -> Option<&'o str> {
    let mut scrape = tel.scrape(format);
    out.clear();
    loop {
        let mut piece = ByteBuf::from_uninit_slice(chunk);
        let done = scrape.fill(&mut piece).ok()?;
        let _ = out.put_slice(piece.as_bytes()).ok()?;
        if done {
            return core::str::from_utf8(out.as_bytes()).ok();
        }
    }
}

const PROMETHEUS_PAGE: &str = concat!(
    "# HELP target_info Target metadata\n",
    "# TYPE target_info gauge\n",
    "target_info{service_name=\"shop\",telemetry_sdk_language=\"rust\",",
    "telemetry_sdk_name=\"carbyne\",telemetry_sdk_version=\"",
    env!("CARGO_PKG_VERSION"),
    "\",service_version=\"1.2.3\"} 1\n",
    "# HELP http_server_request_duration_seconds Duration of HTTP server requests.\n",
    "# TYPE http_server_request_duration_seconds histogram\n",
    "http_server_request_duration_seconds_bucket{HTTP,le=\"0.00005\"} 2\n",
    "http_server_request_duration_seconds_bucket{HTTP,le=\"1.0\"} 4\n",
    "http_server_request_duration_seconds_bucket{HTTP,le=\"7.5\"} 5\n",
    "http_server_request_duration_seconds_bucket{HTTP,le=\"+Inf\"} 5\n",
    "http_server_request_duration_seconds_sum{HTTP} 3.500050001\n",
    "http_server_request_duration_seconds_count{HTTP} 5\n",
    "# HELP orders_placed_total Orders \\\\ \"accepted\"\\nby region\n",
    "# TYPE orders_placed_total counter\n",
    "orders_placed_total{region=\"eu\",otel_scope_name=\"shop\"} 5\n",
    "# HELP queue_depth Jobs waiting\n",
    "# TYPE queue_depth gauge\n",
    "queue_depth{otel_scope_name=\"shop\"} -3\n",
    "# HELP jobs_total Jobs\n",
    "# TYPE jobs_total counter\n",
    "jobs_total{otel_scope_name=\"shop\"} 9\n",
    "# HELP sent_bytes_total Sent\n",
    "# TYPE sent_bytes_total counter\n",
    "sent_bytes_total{otel_scope_name=\"shop\"} 1\n",
    "# HELP disk_speed_bytes_per_second Speed\n",
    "# TYPE disk_speed_bytes_per_second gauge\n",
    "disk_speed_bytes_per_second{otel_scope_name=\"shop\"} 7\n",
    "# HELP upload_size_bytes Body size\n",
    "# TYPE upload_size_bytes histogram\n",
    "upload_size_bytes_bucket{otel_scope_name=\"shop\",le=\"10.0\"} 1\n",
    "upload_size_bytes_bucket{otel_scope_name=\"shop\",le=\"+Inf\"} 2\n",
    "upload_size_bytes_sum{otel_scope_name=\"shop\"} 21\n",
    "upload_size_bytes_count{otel_scope_name=\"shop\"} 2\n",
);

const HTTP_LABELS: &str = concat!(
    "http_request_method=\"GET\",url_scheme=\"https\",network_protocol_version=\"2\",",
    "http_response_status_code=\"503\",http_route=\"/a\\\"b/:id\",error_type=\"503\",",
    "otel_scope_name=\"carbyne\",otel_scope_version=\"",
    env!("CARGO_PKG_VERSION"),
    "\""
);

/// Lines in which `OpenMetrics` differs from the Prometheus page, as `(prometheus, openmetrics)`.
const OPENMETRICS_LINES: [(&str, &str); 11] = [
    (
        "# HELP target_info Target metadata",
        "# HELP target Target metadata",
    ),
    ("# TYPE target_info gauge", "# TYPE target info"),
    (
        "# TYPE http_server_request_duration_seconds histogram",
        "# TYPE http_server_request_duration_seconds histogram\n\
         # UNIT http_server_request_duration_seconds seconds",
    ),
    (
        "# HELP orders_placed_total Orders \\\\ \"accepted\"\\nby region",
        "# HELP orders_placed Orders \\\\ \\\"accepted\\\"\\nby region",
    ),
    (
        "# TYPE orders_placed_total counter",
        "# TYPE orders_placed counter",
    ),
    ("# HELP jobs_total Jobs", "# HELP jobs Jobs"),
    ("# TYPE jobs_total counter", "# TYPE jobs counter"),
    ("# HELP sent_bytes_total Sent", "# HELP sent_bytes Sent"),
    (
        "# TYPE sent_bytes_total counter",
        "# TYPE sent_bytes counter\n# UNIT sent_bytes bytes",
    ),
    (
        "# TYPE disk_speed_bytes_per_second gauge",
        "# TYPE disk_speed_bytes_per_second gauge\n\
         # UNIT disk_speed_bytes_per_second bytes_per_second",
    ),
    (
        "# TYPE upload_size_bytes histogram",
        "# TYPE upload_size_bytes histogram\n# UNIT upload_size_bytes bytes",
    ),
];

fn page_matches(page: &str, format: TextFormat) -> bool {
    let mut got = page.split_inclusive('\n');
    for want in PROMETHEUS_PAGE.lines() {
        let want = match format {
            TextFormat::Prometheus => want,
            TextFormat::OpenMetrics => OPENMETRICS_LINES
                .iter()
                .find(|(from, _)| *from == want)
                .map_or(want, |(_, to)| *to),
        };
        for line in want.split('\n') {
            let Some(got) = got.next().and_then(|l| l.strip_suffix('\n')) else {
                return false;
            };

            let same = match line.split_once("HTTP") {
                Some((head, tail)) if line.contains("{HTTP") => got
                    .strip_prefix(head)
                    .and_then(|rest| rest.strip_prefix(HTTP_LABELS))
                    .is_some_and(|rest| rest == tail),
                _ => got == line,
            };
            if !same {
                let _ = carbyne_sys::write_stderr_all(b"got:  ");
                let _ = carbyne_sys::write_stderr_all(got.as_bytes());
                let _ = carbyne_sys::write_stderr_all(b"\nwant: ");
                let _ = carbyne_sys::write_stderr_all(line.as_bytes());
                let _ = carbyne_sys::write_stderr_all(b"\n");
                return false;
            }
        }
    }

    match format {
        TextFormat::Prometheus => got.next().is_none(),
        TextFormat::OpenMetrics => got.next() == Some("# EOF\n") && got.next().is_none(),
    }
}

/// Two shards record into every kind of metric; both formats match a page written by hand.
fn test_metrics_exposition(arena: &mut Arena<'_>) -> Result<(), i32> {
    const REGION: Label = Label::one_of("region", &["us", "eu"]);

    let mut cfg = RegistryConfig::new("shop", 2);
    cfg.resource = &[("service.version", "1.2.3")];
    cfg.max_series = 4;
    let mut reg = Registry::new_in(arena, cfg).map_err(|_| 1)?;
    let bounds = [Duration::from_nanos(50_000), ms(1_000), ms(7_500)];
    reg.set_bounds(HTTP_SERVER_REQUEST_DURATION, &bounds)
        .map_err(|_| 2)?;
    let help = "Orders \\ \"accepted\"\nby region";
    let orders = reg
        .counter("orders.placed", "{order}", help, [REGION])
        .map_err(|_| 3)?;
    let depth = reg
        .gauge("queue-.depth", "{job}", "Jobs waiting", [])
        .map_err(|_| 4)?;
    // Label values that stand for nothing leave their labels out.
    let blank = [
        Label::number("n", 9),
        Label::one_of("o", &["", "x"]),
        Label::text("t"),
    ];
    let jobs = reg
        .counter("jobs.total", "", "Jobs", blank)
        .map_err(|_| 4)?;
    let sent = reg.counter("sent.total", "By", "Sent", []).map_err(|_| 4)?;
    let speed = reg
        .gauge("disk.speed", "By/s", "Speed", [])
        .map_err(|_| 5)?;
    let size = reg
        .histogram("upload.size.bytes", "By", "Body size", &[10u64], [])
        .map_err(|_| 6)?;
    // Declared but never used, so it stays off the page.
    let _ = reg.counter("unused", "", "Unused", []).map_err(|_| 7)?;
    let tel = reg.finish().map_err(|_| 8)?;

    let a = tel.claim(ShardId::new(0)).ok_or(9)?;
    let b = tel.claim(ShardId::new(1)).ok_or(10)?;
    if tel.claim(ShardId::new(1)).is_some() || tel.claim(ShardId::new(2)).is_some() {
        return Err(11);
    }

    a.counter(orders, [1]).add(2);
    b.counter(orders, [1]).add(3);
    a.gauge(depth, []).add(-5);
    b.gauge(depth, []).set(1);
    b.gauge(depth, []).set(2);
    a.gauge(depth, []).dec();
    b.gauge(depth, []).inc();
    b.counter(jobs, [0, 0, b.text("")]).add(9);
    a.counter(sent, []).inc();
    b.gauge(speed, []).set(7);
    // A bound is part of its bucket; one more is not.
    a.histogram(size, []).record(10);
    b.histogram(size, []).record(11);

    let key = |t: ShardTelemetry<'_>| [1, 1, 3, 503, t.text("/a\"b/:id"), 503];
    if key(a) != key(b) {
        return Err(12);
    }

    let (http_a, http_b) = (
        a.histogram(HTTP_SERVER_REQUEST_DURATION, key(a)),
        b.histogram(HTTP_SERVER_REQUEST_DURATION, key(b)),
    );
    http_a.record(Duration::from_nanos(50_000));
    http_a.record(ms(1_000));
    http_b.record(ms(1_500));
    http_b.record(ms(1_000));
    http_b.record(Duration::from_nanos(1));

    if tel.total(orders, [1]) != 5 || tel.total(sent, []) != 1 {
        return Err(19);
    }

    if TextFormat::Prometheus.content_type() != "text/plain; version=0.0.4; charset=utf-8"
        || TextFormat::OpenMetrics.content_type()
            != "application/openmetrics-text; version=1.0.0; charset=utf-8"
    {
        return Err(18);
    }

    let out = arena.alloc_uninit::<u8>(16 * 1024).map_err(|_| 13)?;
    let mut out = ByteBuf::from_uninit_slice(out);
    let chunk = arena.alloc_uninit::<u8>(8 * 1024).map_err(|_| 14)?;
    for (format, code) in [(TextFormat::Prometheus, 20), (TextFormat::OpenMetrics, 30)] {
        let whole = tel
            .scrape(format)
            .fill(&mut ByteBuf::from_uninit_slice(chunk));
        if whole != Ok(true) {
            return Err(code + 9);
        }

        // The longest line is just over 300 bytes, so small buffers split the page everywhere.
        for (i, len) in (0..).zip([8 * 1024, 401, 512, 777]) {
            let piece = chunk.get_mut(..len).ok_or(15)?;
            let page = scrape_in_chunks(tel, format, piece, &mut out).ok_or(16)?;
            if !page_matches(page, format) {
                return Err(code + i);
            }
        }

        let tiny = chunk.get_mut(..16).ok_or(15)?;
        if scrape_in_chunks(tel, format, tiny, &mut out).is_some() {
            return Err(17);
        }
    }

    Ok(())
}

fn test_registry_errors(arena: &mut Arena<'_>) -> Result<(), i32> {
    const SIDES: Label = Label::one_of("side", &["left", "right"]);

    let config = RegistryConfig::new("shop", 1);
    for (shards, key, want) in [
        (0, "a", RegistryError::NoShards),
        (1, "service.name", RegistryError::InvalidLabel),
        (1, "service_name", RegistryError::InvalidLabel),
        (1, "", RegistryError::InvalidLabel),
    ] {
        let mut scope = arena.checkpoint();
        let resource = [(key, "x")];
        let cfg = RegistryConfig {
            shards,
            resource: &resource,
            ..config
        };
        if Registry::new_in(&mut scope, cfg).err() != Some(want) {
            return Err(1);
        }
    }

    let too_many = RegistryConfig {
        max_series: MAX_SERIES + 1,
        ..config
    };
    if Registry::new_in(arena, too_many).err() != Some(RegistryError::TooManySeries) {
        return Err(13);
    }

    let most = RegistryConfig {
        max_series: MAX_SERIES,
        ..config
    };
    if Registry::new_in(&mut arena.checkpoint(), most).err() == Some(RegistryError::TooManySeries) {
        return Err(14);
    }

    let cfg = RegistryConfig {
        max_metrics: 3,
        max_series: 8,
        ..config
    };
    let mut reg = Registry::new_in(arena, cfg).map_err(|_| 2)?;
    let _ = reg
        .histogram("job.time", "s", "", &[ms(1)], [])
        .map_err(|_| 3)?;
    for name in ["", "9lives", "caf\u{e9}", "a b", "_a"] {
        if reg.counter(name, "", "", []).err() != Some(RegistryError::InvalidName) {
            return Err(4);
        }
    }

    // Each of these would write a line, or a TYPE, that another metric already writes.
    let taken = Some(RegistryError::DuplicateName);
    if reg.gauge("job.time.seconds", "", "", []).err() != taken
        || reg.gauge("job_time", "s", "", []).err() != taken
        || reg.gauge("job.time.seconds.count", "", "", []).err() != taken
        || reg.gauge("target.info", "", "", []).err() != taken
        || reg.counter("http.server.active_requests", "", "", []).err() != taken
    {
        return Err(5);
    }

    let bad = Some(RegistryError::InvalidLabel);
    for key in ["le", "", "1st", "otel.scope.name", "otel.metric.overflow"] {
        if reg.counter("x", "", "", [Label::text(key)]).err() != bad {
            return Err(6);
        }
    }

    if reg.counter("x", "", "", [SIDES, Label::text("side")]).err() != bad
        || reg.counter("x", "", "", [Label::one_of("none", &[])]).err() != bad
    {
        return Err(7);
    }

    if reg.histogram("x", "ms", "", &[ms(1)], []).err() != Some(RegistryError::InvalidUnit)
        || reg.histogram("x", "s", "", &[ms(2), ms(2)], []).err()
            != Some(RegistryError::InvalidBounds)
        || reg.histogram("x", "By", "", &[3u64, 2], []).err() != Some(RegistryError::InvalidBounds)
    {
        return Err(8);
    }

    // Fifty-six bits of labels fit; one more does not.
    let wide = Label::number("wide", (1 << 55) - 1);
    let bit = Label::number("bit", 1);
    if reg.counter("x", "", "", [wide, bit, SIDES]).err() != Some(RegistryError::LabelsTooWide) {
        return Err(9);
    }

    let _ = reg.counter("x", "", "", [wide, bit]).map_err(|_| 10)?;
    let _ = reg.counter("y", "", "", []).map_err(|_| 11)?;
    if reg.counter("z", "", "", []).err() != Some(RegistryError::TooManyMetrics) {
        return Err(12);
    }

    Ok(())
}

fn test_error_types() -> Result<(), i32> {
    for (kind, want) in [
        (ErrorKind::TimedOut, ErrorType::Timeout),
        (ErrorKind::Canceled, ErrorType::Aborted),
        (ErrorKind::ConnectionRefused, ErrorType::ConnectionRefused),
        (ErrorKind::ConnectionReset, ErrorType::ConnectionLost),
        (ErrorKind::ConnectionAborted, ErrorType::ConnectionLost),
        (ErrorKind::BrokenPipe, ErrorType::ConnectionLost),
        (ErrorKind::NotConnected, ErrorType::ConnectionLost),
        (ErrorKind::NetworkUnreachable, ErrorType::Unreachable),
        (ErrorKind::HostUnreachable, ErrorType::Unreachable),
        (ErrorKind::PermissionDenied, ErrorType::Io),
    ] {
        if ErrorType::from_os(kind) != want {
            return Err(1);
        }
    }

    let names = [ErrorType::None, ErrorType::Timeout, ErrorType::Other].map(ErrorType::as_str);
    if names != ["", "timeout", "_OTHER"] {
        return Err(2);
    }

    Ok(())
}

/// Value at the end of the line that starts with `name{` and holds `label`.
fn sample(page: &str, name: &str, label: &str) -> u64 {
    page.lines()
        .find(|l| l.strip_prefix(name).is_some_and(|l| l.starts_with('{')) && l.contains(label))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// Text of 256 bytes is a label value; one byte more counts as overflow.
fn test_longest_text(arena: &mut Arena<'_>) -> Result<(), i32> {
    let mut cfg = RegistryConfig::new("t", 1);
    cfg.max_series = 4;
    let mut reg = Registry::new_in(arena, cfg).map_err(|_| 1)?;
    let hits = reg
        .counter("hits", "", "", [Label::text("t")])
        .map_err(|_| 2)?;
    let tel = reg.finish().map_err(|_| 3)?;
    let shard = tel.claim(ShardId::ZERO).ok_or(4)?;
    let raw = [b'z'; 257];
    let text = core::str::from_utf8(&raw).map_err(|_| 5)?;
    let longest = text.get(..256).ok_or(6)?;
    shard.counter(hits, [shard.text(longest)]).add(2);
    shard.counter(hits, [shard.text(text)]).add(5);

    let mut page = ByteBuf::new_in(arena, 4 * 1024).map_err(|_| 7)?;
    if tel.scrape(TextFormat::Prometheus).fill(&mut page) != Ok(true) {
        return Err(8);
    }

    let page = core::str::from_utf8(page.as_bytes()).map_err(|_| 9)?;
    if sample(page, "hits_total", longest) != 2 {
        return Err(10);
    }

    if sample(page, "hits_total", "otel_metric_overflow=\"true\"") != 5 || page.contains(text) {
        return Err(11);
    }

    Ok(())
}

/// Random increments from three shards over more series than fit. Every series shows its exact
/// total, and what did not fit is in the overflow series, so no increment is ever lost.
fn test_series_model(args: ProcessArgs, arena: &mut Arena<'_>) -> Result<(), i32> {
    const IDS: usize = 40;
    const LIMIT: usize = 16;

    let mut runner = PropRunner::new(args, "carbyne-ops", "ops_suite");
    let run = runner.check("metric_series_model", 50, 2, |rng| {
        let mut scope = arena.checkpoint();
        let mut cfg = RegistryConfig::new("m", 3);
        cfg.max_series = LIMIT as u32;
        let mut reg = Registry::new_in(&mut scope, cfg).map_err(|_| 1)?;
        let hits = reg
            .counter("hits", "", "", [Label::number("id", IDS as u64)])
            .map_err(|_| 2)?;
        let names = reg
            .counter("names", "", "", [Label::text("name")])
            .map_err(|_| 3)?;
        let tel = reg.finish().map_err(|_| 4)?;
        let mut shards = [None; 3];
        for (slot, i) in shards.iter_mut().zip(0..) {
            *slot = tel.claim(ShardId::new(i));
        }

        let mut want = [[0u64; IDS + 1]; 2];
        let mut order = [0usize; LIMIT];
        let mut seen = 0;
        for _ in 0..400 {
            let shard = (*rng.choose(&shards).ok_or(5)?).ok_or(6)?;
            let id = rng.range_inclusive_usize(1, IDS);
            let by = rng.range_u64(1_000);
            let is_name = rng.next_bool();
            let mut text = InlineStr::<8>::new();
            let _ = text.try_push_str("n");
            let _ = text.put_dec_u64(id as u64);
            if is_name {
                shard.counter(names, [shard.text(text.as_str())]).add(by);
            } else {
                shard.counter(hits, [id as u64]).add(by);
            }

            // Both metrics share the table: the first `LIMIT` distinct series get a slot.
            let tag = id + usize::from(is_name) * 100;
            let known = order.iter().take(seen).any(|&t| t == tag);
            if !known && seen < LIMIT {
                order[seen] = tag;
                seen += 1;
            }

            let cell = if known || order.iter().take(seen).any(|&t| t == tag) {
                id
            } else {
                0
            };
            want[usize::from(is_name)][cell] += by;
        }

        // A value past the label's largest is counted as overflow too.
        let one = shards[0].ok_or(7)?;
        one.counter(hits, [IDS as u64 + 1]).inc();
        want[0][0] += 1;

        let out = scope.alloc_uninit::<u8>(16 * 1024).map_err(|_| 8)?;
        let mut out = ByteBuf::from_uninit_slice(out);
        if tel.scrape(TextFormat::Prometheus).fill(&mut out) != Ok(true) {
            return Err(9);
        }

        let page = core::str::from_utf8(out.as_bytes()).map_err(|_| 10)?;
        for (id, (&hit, &named)) in want[0].iter().zip(&want[1]).enumerate() {
            let mut labels = [InlineStr::<40>::new(); 2];
            for (label, prefix) in labels.iter_mut().zip(["{id=\"", "{name=\"n"]) {
                let _ = label.try_push_str(prefix);
                let _ = label.put_dec_u64(id as u64);
                let _ = label.try_push_str("\"");
                if id == 0 {
                    label.clear();
                    let _ = label.try_push_str("otel_metric_overflow=\"true\"");
                }
            }

            if sample(page, "hits_total", labels[0].as_str()) != hit {
                return Err(11);
            }

            if sample(page, "names_total", labels[1].as_str()) != named {
                return Err(12);
            }
        }

        // No series is written twice.
        for line in page.lines().filter(|l| !l.starts_with('#')) {
            let series = line.rsplit_once(' ').map_or(line, |(s, _)| s);
            let same = |l: &&str| l.rsplit_once(' ').is_some_and(|(s, _)| s == series);
            if page.lines().filter(same).count() != 1 {
                return Err(13);
            }
        }

        Ok(())
    });
    run.map_err(|_| 1)
}

fn test_ratelimit_backoff_circuit() -> i32 {
    // 1. GCRA exact burst + retry_after
    if Gcra::per_second(0, 1) != Err(RateLimitError::ZeroRateOrBurst) {
        return 1;
    }

    let Ok(mut gcra) = Gcra::new(ms(100), 3) else {
        return 2;
    };

    let t0 = Instant::from_nanos(1_000_000_000);
    // Burst of 3 succeeds immediately at t0
    if gcra.check_at(t0).is_err() || gcra.check_at(t0).is_err() || gcra.check_at(t0).is_err() {
        return 3;
    }

    // 4th at t0 must wait exactly 100ms
    let Err(LimitRejection::RetryAfter(wait)) = gcra.check_at(t0) else {
        return 4;
    };

    if wait != ms(100) {
        return 5;
    }

    // Cost exceeding burst must return ExceedsBurst (not a finite retry_after).
    if gcra.check_n_at(t0, 4) != Err(LimitRejection::ExceedsBurst) {
        return 55;
    }

    // Advancing by 99ms still fails with 1ms; advancing by 100ms succeeds!
    if gcra.check_at(t0.saturating_add(ms(99))) != Err(LimitRejection::RetryAfter(ms(1)))
        || gcra.check_at(t0.saturating_add(ms(100))).is_err()
    {
        return 6;
    }

    // 2. TokenBucket refill & acquire
    let Ok(mut tb) = TokenBucket::new(10, 5) else {
        return 10;
    };

    if tb.available_at(t0) != 5
        || tb.try_acquire_at(t0, 6) != Err(LimitRejection::ExceedsBurst)
        || tb.try_acquire_at(t0, 5).is_err()
        || tb.try_acquire_at(t0, 1) != Err(LimitRejection::RetryAfter(ms(100)))
        || tb.try_acquire_at(t0.saturating_add(ms(250)), 2).is_err()
    {
        return 11;
    }

    // 2b. Ewma::new(NaN) clamps safely instead of poisoning state
    let mut nan_ewma = Ewma::new(f64::NAN);
    if !nan_ewma.update(10.0).is_finite() || !nan_ewma.update(20.0).is_finite() {
        return 12;
    }

    // 3. Deterministic jittered Backoff
    for &jitter in &[
        JitterMode::None,
        JitterMode::Full,
        JitterMode::Equal,
        JitterMode::Decorrelated,
    ] {
        let cfg = BackoffConfig {
            initial: ms(10),
            max: ms(100),
            factor_num: 2,
            factor_den: 1,
            max_attempts: Some(6),
            jitter,
        };

        let mut b1 = Backoff::new(cfg);
        let mut b2 = Backoff::new(cfg);
        let mut r1 = Rng::from_seed(Seed::from_u64(0x55AA));
        let mut r2 = Rng::from_seed(Seed::from_u64(0x55AA));

        for _ in 0..6 {
            let Some(d1) = b1.next_delay(&mut r1) else {
                return 20;
            };

            let Some(d2) = b2.next_delay(&mut r2) else {
                return 21;
            };

            if d1 != d2 || d1 > cfg.max {
                return 22;
            }
        }

        if b1.next_delay(&mut r1).is_some() {
            return 23;
        }
    }

    // 4. Deterministic CircuitBreaker transitions (Closed -> Open -> HalfOpen -> Open -> HalfOpen -> Closed)
    let mut cb = CircuitBreaker::new(CircuitConfig {
        failure_threshold: 2,
        success_threshold: 2,
        cooldown: ms(500),
        half_open_max_probes: 1,
    });

    if cb.state_at(t0) != CircuitState::Closed || !cb.allow_at(t0) {
        return 30;
    }

    cb.record_failure_at(t0);
    if cb.state_at(t0) != CircuitState::Closed {
        return 31;
    }

    cb.record_failure_at(t0);
    if cb.state_at(t0) != CircuitState::Open || cb.allow_at(t0) {
        return 32;
    }

    let t1 = t0.saturating_add(ms(500));
    if cb.state_at(t1) != CircuitState::HalfOpen || !cb.allow_at(t1) {
        return 33;
    }

    // Second concurrent probe rejected while first is in flight
    if cb.allow_at(t1) {
        return 34;
    }

    // Failure in HalfOpen re-opens immediately
    cb.record_failure_at(t1);
    if cb.state_at(t1) != CircuitState::Open {
        return 35;
    }

    let t2 = t1.saturating_add(ms(500));
    if !cb.allow_at(t2) {
        return 36;
    }

    cb.record_success_at(t2);
    if cb.state_at(t2) != CircuitState::HalfOpen || !cb.allow_at(t2) {
        return 37;
    }

    cb.record_success_at(t2);
    if cb.state_at(t2) != CircuitState::Closed || cb.stats().trips_open != 2 {
        return 38;
    }

    0
}

fn test_hdr_hist_precision_and_stats(arena: &mut Arena<'_>) -> i32 {
    for sf in [1u8, 2u8] {
        let Some(slots) = HdrHist::required_slots(10_000, sf) else {
            return 10;
        };
        let Ok(mut h) = HdrHist::new_in(arena, 10_000, sf) else {
            return 11;
        };
        if h.sig_figs() != sf || h.max_value() != 10_000 || h.len_slots() != slots {
            return 12;
        }
        if h.mean() != 0.0 {
            return 13;
        }
        let _ = h.record(100);
        let _ = h.record(300);
        h.record_clamped(99_999);
        if h.min() != 100 || h.total_count() != 3 {
            return 14;
        }
        if h.mean() < 200.0 {
            return 15;
        }
        if h.value_at_percentile(50.0) < 200 {
            return 16;
        }
        if h.count_le(300) < 2 {
            return 17;
        }
    }
    0
}

fn test_resilience_reset_and_display() -> i32 {
    use core::fmt::Write;

    struct SmallBuf {
        buf: [u8; 128],
        len: usize,
    }
    impl Write for SmallBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let b = s.as_bytes();
            let n = b.len().min(self.buf.len().saturating_sub(self.len));
            self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
            self.len += n;
            Ok(())
        }
    }

    let mut sb = SmallBuf {
        buf: [0; 128],
        len: 0,
    };
    let _ = write!(sb, "{}", HistError::OutOfRange);
    if sb.len == 0 {
        return 1;
    }
    sb.len = 0;
    let _ = write!(sb, "{}", RegistryError::InvalidName);
    if sb.len == 0 {
        return 2;
    }
    sb.len = 0;
    if let Err(err) = Gcra::per_second(0, 1) {
        let _ = write!(sb, "{err}");
    }
    if sb.len == 0 {
        return 3;
    }

    let mut bo = Backoff::new(BackoffConfig {
        initial: ms(100),
        max: ms(10_000),
        factor_num: 2,
        factor_den: 1,
        max_attempts: Some(10),
        jitter: JitterMode::Equal,
    });
    let mut rng = Rng::from_seed(Seed::from_u64(42));
    if bo.attempt() != 0 {
        return 4;
    }
    let _ = bo.next_delay(&mut rng);
    if bo.attempt() != 1 {
        return 5;
    }
    let _ = bo.next_delay(&mut rng);
    if bo.attempt() != 2 {
        return 6;
    }
    bo.reset();
    if bo.attempt() != 0 {
        return 7;
    }

    let cfg = CircuitConfig {
        failure_threshold: 2,
        success_threshold: 2,
        cooldown: ms(5_000),
        half_open_max_probes: 3,
    };
    let mut cb = CircuitBreaker::new(cfg);
    let t0 = Instant::from_nanos(1_000_000_000);
    cb.record_failure_at(t0);
    cb.record_failure_at(t0);
    let t1 = t0.saturating_add(ms(6_000));
    if !cb.allow_at(t1) || !cb.allow_at(t1) || !cb.allow_at(t1) || cb.allow_at(t1) {
        return 8;
    }
    cb.reset();
    if !cb.allow_at(t1) {
        return 9;
    }

    if Gcra::per_second(0, 1).is_ok() {
        return 27;
    }
    let Ok(mut gcra) = Gcra::per_second(10, 2) else {
        return 28;
    };
    if gcra.check_at(t0).is_err() || gcra.check_at(t0).is_err() {
        return 29;
    }
    let Err(rej) = gcra.check_at(t0) else {
        return 30;
    };
    if rej.retry_after().is_none() {
        return 31;
    }
    sb.len = 0;
    let _ = write!(sb, "{rej}");
    if sb.len == 0 {
        return 32;
    }
    gcra.reset();
    if gcra.check_at(t0).is_err() {
        return 33;
    }

    let Ok(mut tb) = TokenBucket::new(10, 2) else {
        return 34;
    };
    if tb.try_acquire_at(t0, 2).is_err() {
        return 35;
    }
    if tb.try_acquire_at(t0, 1).is_ok() {
        return 36;
    }
    tb.reset();
    if tb.try_acquire_at(t0, 2).is_err() {
        return 37;
    }
    let _ = LimitRejection::ExceedsBurst;
    0
}

fn test_metrics(args: ProcessArgs, arena: &mut Arena<'_>) -> Result<(), i32> {
    test_longest_text(&mut arena.checkpoint()).map_err(|code| 4_000 + code)?;
    // This crate has no unsafe code, and Miri needs seconds for each registry.
    if cfg!(miri) {
        return Ok(());
    }

    test_metrics_exposition(&mut arena.checkpoint()).map_err(|code| 1_000 + code)?;
    test_registry_errors(&mut arena.checkpoint()).map_err(|code| 2_000 + code)?;
    test_error_types().map_err(|code| 2_100 + code)?;
    test_series_model(args, &mut arena.checkpoint()).map_err(|code| 3_000 + code)
}

fn main(args: ProcessArgs) -> i32 {
    let map_bytes = if cfg!(miri) { 384 * 1024 } else { 1024 * 1024 };
    let sub_bytes = if cfg!(miri) { 64 * 1024 } else { 512 * 1024 };
    let Ok(mut map) = MemoryMap::new(map_bytes, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let Ok(mut sub) = arena.split(sub_bytes, Align::CACHE_LINE) else {
        return 2;
    };

    let r1 = test_hdr_hist(&mut sub);
    if r1 != 0 {
        let _ = carbyne_sys::write_stderr_all(b"ops_suite: hdr_hist failed\n");
        return r1;
    }

    let r2 = test_ewma();
    if r2 != 0 {
        let _ = carbyne_sys::write_stderr_all(b"ops_suite: ewma failed\n");
        return 50 + r2;
    }

    if let Err(code) = test_metrics(args, &mut arena) {
        return carbyne_prop::fail_status("ops_suite metrics", code);
    }

    if let Err(code) = ops_trace::test_traces(args, &mut arena) {
        return carbyne_prop::fail_status("ops_suite traces", code);
    }

    let r3 = test_ratelimit_backoff_circuit();
    if r3 != 0 {
        let _ = carbyne_sys::write_stderr_all(b"ops_suite: resilience failed\n");
        return 100 + r3;
    }

    let r4 = test_hdr_hist_precision_and_stats(&mut arena);
    if r4 != 0 {
        let _ = carbyne_sys::write_stderr_all(b"ops_suite: hdr_hist_precision failed\n");
        return 150 + r4;
    }

    let r6 = test_resilience_reset_and_display();
    if r6 != 0 {
        let _ = carbyne_sys::write_stderr_all(b"ops_suite: resilience_reset failed\n");
        return 210 + r6;
    }

    let _ = carbyne_sys::write_stdout_all(b"ops_suite ok\n");
    0
}
