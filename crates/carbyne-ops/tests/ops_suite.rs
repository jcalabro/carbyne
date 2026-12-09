#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use carbyne_alloc::{Align, Arena, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_ops::{
    Backoff, BackoffConfig, CircuitBreaker, CircuitConfig, CircuitState, Counter, Ewma, Gauge,
    Gcra, HdrHist, HistError, JitterMode, LimitRejection, MetricType, MetricsError,
    OpenMetricsWriter, RateLimitError, TokenBucket,
};
use carbyne_rand::{Rng, Seed};
use carbyne_sys::ProcessArgs;
use carbyne_time::{Duration, Instant};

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

fn test_metrics(arena: &mut Arena<'_>) -> i32 {
    let mut c = Counter::new(0);
    c.inc();
    c.add(41);
    if c.get() != 42 {
        return 1;
    }

    let mut g = Gauge::new(10);
    g.dec();
    g.sub(15);
    if g.get() != -6 {
        return 2;
    }

    let mut ewma = Ewma::new(0.5);
    let _ = ewma.update(100.0);
    let v2 = ewma.update(200.0);
    if (v2 - 150.0).abs() > 1e-9 {
        return 3;
    }

    let mut t_ewma = Ewma::new(0.5);
    let t0 = Instant::from_nanos(1_000_000);
    let _ = t_ewma.update_at(100.0, t0, ms(10));
    let tv = t_ewma.update_at(200.0, t0.saturating_add(ms(10)), ms(10));
    if (tv - 150.0).abs() > 1e-9 {
        return 4;
    }

    let Ok(mut hist) = HdrHist::new_in(arena, 10_000, 2) else {
        return 5;
    };

    let _ = hist.record(50);
    let _ = hist.record(500);
    let _ = hist.record(5000);

    let Ok(buf_mem) = arena.alloc_uninit::<u8>(4096) else {
        return 6;
    };

    let mut buf = ByteBuf::from_uninit_slice(buf_mem);
    {
        let mut w = OpenMetricsWriter::new(&mut buf);
        if w.write_header("1bad_name", MetricType::Counter, "nope")
            != Err(MetricsError::InvalidMetricName)
        {
            return 7;
        }

        if w.write_counter("http_requests_total", &[("1bad", "v")], c)
            != Err(MetricsError::InvalidLabelName)
        {
            return 8;
        }

        if w.write_header(
            "http_requests_total",
            MetricType::Counter,
            "Total \"HTTP\" requests",
        )
        .is_err()
            || w.write_counter(
                "http_requests_total",
                &[("method", "GET"), ("path", "/a\"b\\c")],
                c,
            )
            .is_err()
            || w.write_gauge("active_conns", &[], g).is_err()
            || w.write_hdr_histogram(
                "req_latency_us",
                "Latency in microseconds",
                &[("shard", "0")],
                &hist,
                &[100, 1000],
            )
            .is_err()
            || w.finish().is_err()
        {
            return 9;
        }
    }

    let text = core::str::from_utf8(buf.as_bytes()).unwrap_or("");
    if !text.contains("http_requests_total{method=\"GET\",path=\"/a\\\"b\\\\c\"} 42\n")
        || !text.contains("req_latency_us_bucket{shard=\"0\",le=\"100\"} 1\n")
        || !text.contains("req_latency_us_bucket{shard=\"0\",le=\"1000\"} 2\n")
        || !text.contains("req_latency_us_bucket{shard=\"0\",le=\"+Inf\"} 3\n")
        || !text.contains("req_latency_us_sum{shard=\"0\"} 5550\n")
        || !text.ends_with("# EOF\n")
    {
        return 10;
    }

    0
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

fn test_metrics_reset_and_gauge_export() -> i32 {
    let t0 = Instant::from_nanos(1_000_000_000);
    let mut ctr = Counter::new(0);
    ctr.inc();
    ctr.reset();
    if ctr.get() != 0 {
        return 18;
    }
    let mut g = Gauge::new(0);
    g.set(10);
    g.inc();
    g.add(5);
    if g.get() != 16 {
        return 19;
    }
    let mut ewma = Ewma::new(0.5);
    if ewma.is_initialized() || ewma.get() != 0.0 {
        return 20;
    }
    let _ = ewma.update_at(50.0, t0, ms(10_000));
    if !ewma.is_initialized() || (ewma.get() - 50.0).abs() > 1e-6 {
        return 21;
    }
    let _ = ewma.update_at(100.0, t0.saturating_add(ms(10_000)), ms(10_000));
    if ewma.get() <= 50.0 || ewma.get() >= 100.0 {
        return 22;
    }
    ewma.reset();
    if ewma.is_initialized() {
        return 23;
    }
    if MetricType::Gauge.as_str() != "gauge" {
        return 24;
    }
    let mut om_raw = [core::mem::MaybeUninit::uninit(); 512];
    let mut om_buf = ByteBuf::from_uninit_slice(&mut om_raw);
    let mut om = OpenMetricsWriter::new(&mut om_buf);
    if om
        .write_gauge("my_metric:ok", &[("lbl_1", "a\nb\"c")], g)
        .is_err()
    {
        return 25;
    }
    if om_buf.is_empty() {
        return 26;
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
    let _ = write!(sb, "{}", MetricsError::InvalidMetricName);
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

fn main(args: ProcessArgs) -> i32 {
    let map_bytes = if cfg!(miri) { 128 * 1024 } else { 1024 * 1024 };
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

    let r2 = test_metrics(&mut arena);
    if r2 != 0 {
        let _ = carbyne_sys::write_stderr_all(b"ops_suite: metrics failed\n");
        return 50 + r2;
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

    let r5 = test_metrics_reset_and_gauge_export();
    if r5 != 0 {
        let _ = carbyne_sys::write_stderr_all(b"ops_suite: metrics_reset failed\n");
        return 180 + r5;
    }

    let r6 = test_resilience_reset_and_display();
    if r6 != 0 {
        let _ = carbyne_sys::write_stderr_all(b"ops_suite: resilience_reset failed\n");
        return 210 + r6;
    }

    let _ = carbyne_sys::write_stdout_all(b"ops_suite ok\n");
    0
}
