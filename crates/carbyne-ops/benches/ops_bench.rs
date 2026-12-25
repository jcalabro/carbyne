#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation)]

use core::hint::black_box;

use carbyne_alloc::MemoryMap;
use carbyne_bytes::ByteBuf;
use carbyne_ops::semconv::HTTP_SERVER_REQUEST_DURATION;
use carbyne_ops::{
    CircuitBreaker, CircuitConfig, Gcra, HdrHist, Registry, RegistryConfig, ShardTelemetry,
    TextFormat,
};
use carbyne_sys::{ProcessArgs, ShardId, monotonic_nanos};
use carbyne_time::{Duration, Instant};

carbyne_sys::entry!(main);

fn write_u64(buf: &mut [u8], pos: &mut usize, mut v: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }

    let slice = &digits[i..];
    let end = (*pos + slice.len()).min(buf.len());
    let take = end - *pos;
    buf[*pos..end].copy_from_slice(&slice[..take]);
    *pos = end;
}

fn write_str(buf: &mut [u8], pos: &mut usize, s: &[u8]) {
    let end = (*pos + s.len()).min(buf.len());
    let take = end - *pos;
    buf[*pos..end].copy_from_slice(&s[..take]);
    *pos = end;
}

fn report(name: &[u8], val: u64, unit: &[u8]) {
    let mut line = [0u8; 128];
    let mut pos = 0usize;
    write_str(&mut line, &mut pos, name);
    write_str(&mut line, &mut pos, b": ");
    write_u64(&mut line, &mut pos, val);
    write_str(&mut line, &mut pos, unit);
    write_str(&mut line, &mut pos, b"\n");
    let _ = carbyne_sys::write_stdout_all(&line[..pos]);
}

const ROUTES: [&str; 4] = [
    "/",
    "/users/:id",
    "/api/v1/orders/:id/items",
    "/files/*rest",
];

/// Records like an HTTP server would, then writes the page. `None` if setup fails.
fn bench_metrics(args: &ProcessArgs, iters: u64, full: bool) -> Option<()> {
    let mut map = MemoryMap::new(8 * 1024 * 1024, args).ok()?;
    let mut arena = map.arena();
    let mut reg = Registry::new_in(&mut arena, RegistryConfig::new("bench", 8)).ok()?;
    let orders = reg.counter("orders", "{order}", "Orders", []).ok()?;
    let telemetry = reg.finish().ok()?;
    let tel = telemetry.claim(ShardId::ZERO)?;
    let line = |name: &[u8], from: u64, ops: u64| {
        let took = monotonic_nanos().unwrap_or(0).saturating_sub(from);
        if full {
            report(name, took * 100 / ops.max(1), b" 0.01ns/op");
        }
    };

    let counter = tel.counter(orders, []);
    let t = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        black_box(counter).inc();
    }

    line(b"metric_counter_inc  ", t, iters);

    let record = |tel: ShardTelemetry<'_>, i: u64| {
        let route = ROUTES[(i & 3) as usize];
        let status = if i.is_multiple_of(64) { 404 } else { 200 };
        let labels = [1 + (i & 1), 0, 2, status, tel.text(black_box(route)), 0];
        tel.histogram(HTTP_SERVER_REQUEST_DURATION, black_box(labels))
            .record(Duration::from_nanos(
                i.wrapping_mul(2_654_435_761) & 0xF_FFFF,
            ));
    };
    let t = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        record(tel, i);
    }

    line(b"metric_http_request ", t, iters);

    let t = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let _ = black_box(tel.text(black_box(ROUTES[(i & 3) as usize])));
    }

    line(b"metric_text         ", t, iters);

    let mut page = ByteBuf::new_in(&mut arena, 256 * 1024).ok()?;
    let pages = (iters / 5_000).max(1);
    let mut lines = 0;
    let t = monotonic_nanos().unwrap_or(0);
    for _ in 0..pages {
        page.clear();
        let done = telemetry
            .scrape(TextFormat::OpenMetrics)
            .fill(&mut page)
            .ok()?;
        lines += u64::from(black_box(done));
    }

    lines *= page.split(|&b| b == b'\n').count() as u64 - 1;
    line(b"metric_scrape_line  ", t, lines);
    Some(())
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let iters: u64 = if full { 5_000_000 } else { 5_000 };

    let Ok(mut map) = MemoryMap::new(1024 * 1024, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let Ok(mut hist) = HdrHist::new_in(&mut arena, 10_000_000, 3) else {
        return 2;
    };

    let t0 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let _ = hist.record(black_box((i.wrapping_mul(2_654_435_761)) & 0x007f_ffff));
    }

    let dt0 = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
    if full {
        report(
            b"hdr_hist_record     ",
            dt0 * 100 / iters.max(1),
            b" 0.01ns/op",
        );
    }

    let Ok(mut gcra) = Gcra::new(Duration::from_nanos(100), 100) else {
        return 3;
    };

    let mut acc = 0u64;
    let t1 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        if gcra
            .check_at(black_box(Instant::from_nanos(i * 100)))
            .is_ok()
        {
            acc += 1;
        }
    }

    let dt1 = monotonic_nanos().unwrap_or(0).saturating_sub(t1);
    if full {
        report(
            b"gcra_check_at       ",
            dt1 * 100 / iters.max(1),
            b" 0.01ns/op",
        );
    }

    let mut cb = CircuitBreaker::new(CircuitConfig::default());
    let t2 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let now = Instant::from_nanos(i * 10);
        if cb.allow_at(black_box(now)) {
            cb.record_success_at(now);
            acc += 1;
        }
    }

    let dt2 = monotonic_nanos().unwrap_or(0).saturating_sub(t2);
    if full {
        report(
            b"circuit_allow_ok    ",
            dt2 * 100 / iters.max(1),
            b" 0.01ns/op",
        );
    }

    let _ = black_box((acc, hist.p99()));
    if bench_metrics(&args, iters, full).is_none() {
        return 4;
    }

    0
}
