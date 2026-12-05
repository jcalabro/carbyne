#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

//! Freestanding `#![no_std]` performance benchmark suite for `rcore_sys::net`, `rcore_sys::path`, and `rcore_sys::trace`.

use core::hint::black_box;
use core::mem::MaybeUninit;

use rcore_bytes::ByteBuf;
use rcore_net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use rcore_path::{PathBuf, PathSlice};
use rcore_runtime::trace::{
    Field, Level, OverflowPolicy, SpanId, Tracer, decode_record, format_record_text,
};
use rcore_sys::ProcessArgs;
use rcore_time::{Clock, Duration, ManualClock, OsClock};

rcore_sys::entry!(main);

struct BenchOut {
    raw: [MaybeUninit<u8>; 256],
}

impl BenchOut {
    const fn new() -> Self {
        Self {
            raw: [const { MaybeUninit::uninit() }; 256],
        }
    }

    fn print_hist_ps(&mut self, label: &[u8], samples_ns: &mut [u64], ops: u64, unit: &[u8]) {
        sort_u64(samples_ns);
        let n = samples_ns.len();
        if n == 0 || ops == 0 {
            return;
        }
        let min = (samples_ns[0] * 1000) / ops;
        let p50 = (samples_ns[n / 2] * 1000) / ops;
        let p99 = (samples_ns[(n * 99) / 100] * 1000) / ops;
        let p999 = (samples_ns[(n * 999) / 1000] * 1000) / ops;
        let max = (samples_ns[n - 1] * 1000) / ops;

        let mut buf = ByteBuf::from_uninit_slice(&mut self.raw);
        let _ = buf.put_slice(label);
        let _ = buf.put_slice(b" | min=");
        push_padded(&mut buf, min, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p50=");
        push_padded(&mut buf, p50, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p99=");
        push_padded(&mut buf, p99, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p99.9=");
        push_padded(&mut buf, p999, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" max=");
        push_padded(&mut buf, max, 6);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b"\n");
        let _ = rcore_sys::write_stdout_all(buf.as_bytes());
    }
}

fn push_padded(buf: &mut ByteBuf<'_>, val: u64, width: usize) {
    let mut tmp_raw = [const { MaybeUninit::<u8>::uninit() }; 24];
    let mut tmp = ByteBuf::from_uninit_slice(&mut tmp_raw);
    let _ = tmp.put_dec_u64(val);
    let digits = tmp.as_bytes();
    for _ in digits.len()..width {
        let _ = buf.put_u8(b' ');
    }
    let _ = buf.put_slice(digits);
}

const fn sort_u64(samples: &mut [u64]) {
    let mut i = 1usize;
    while i < samples.len() {
        let key = samples[i];
        let mut j = i;
        while j > 0 && samples[j - 1] > key {
            samples[j] = samples[j - 1];
            j -= 1;
        }
        samples[j] = key;
        i += 1;
    }
}

fn is_full_mode(args: ProcessArgs) -> bool {
    if args.env(b"RCORE_BENCH") == Some(b"full") {
        return true;
    }
    for arg in args.args() {
        if arg == b"--full" || arg == b"--bench" {
            return true;
        }
    }
    false
}

#[inline(never)]
fn bench_net(clock: OsClock, trials: usize, iters: u64, out: &mut BenchOut) {
    let mut samples = [0u64; 64];
    let mut fmt_raw = [const { MaybeUninit::<u8>::uninit() }; 64];

    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0u32;
        for _ in 0..iters {
            if let Ok(ip) = Ipv4Addr::parse_str(black_box("192.168.100.200")) {
                acc = acc.wrapping_add(ip.to_bits());
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"net::ipv4_parse           ",
        &mut samples[..trials],
        iters,
        b"ps/op",
    );

    let v4_sample = Ipv4Addr::new(192, 168, 100, 200);
    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0usize;
        for _ in 0..iters {
            let mut buf = ByteBuf::from_uninit_slice(&mut fmt_raw);
            if let Ok(n) = black_box(v4_sample).write_to_buf(&mut buf) {
                acc = acc.wrapping_add(n);
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"net::ipv4_fmt             ",
        &mut samples[..trials],
        iters,
        b"ps/op",
    );

    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0usize;
        for _ in 0..iters {
            if let Ok(ip) = Ipv6Addr::parse_str(black_box("2001:db8:0:0:1::ffff:192.0.2.1")) {
                let mut buf = ByteBuf::from_uninit_slice(&mut fmt_raw);
                if let Ok(n) = ip.write_to_buf(&mut buf) {
                    acc = acc.wrapping_add(n);
                }
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"net::ipv6_parse_fmt       ",
        &mut samples[..trials],
        iters,
        b"ps/op",
    );

    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0usize;
        for _ in 0..iters {
            if let Ok(sa) = SocketAddr::parse_str(black_box("[fe80::1%7]:8080")) {
                let mut buf = ByteBuf::from_uninit_slice(&mut fmt_raw);
                if let Ok(n) = sa.write_to_buf(&mut buf) {
                    acc = acc.wrapping_add(n);
                }
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"net::sockaddr_v6_rt       ",
        &mut samples[..trials],
        iters,
        b"ps/op",
    );
}

#[inline(never)]
fn bench_path(clock: OsClock, trials: usize, iters: u64, out: &mut BenchOut) -> Result<(), i32> {
    let mut samples = [0u64; 64];
    let mut path_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let src_path = PathSlice::from_utf8("data/wal/./2026/../seg/00042.log").map_err(|_| 1)?;

    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0usize;
        let mut pb = PathBuf::from_uninit_slice(&mut path_raw).map_err(|_| 2)?;
        for _ in 0..iters {
            if pb.normalize_beneath(black_box(src_path)).is_ok() {
                acc = acc.wrapping_add(pb.as_cstr().to_bytes().len());
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"path::normalize_beneath   ",
        &mut samples[..trials],
        iters,
        b"ps/op",
    );

    let deep_path =
        PathSlice::from_utf8("/var/lib/rcore/shards/007/wal/2026/12/04/segment_00042.log")
            .map_err(|_| 3)?;
    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0usize;
        for _ in 0..iters {
            let p = black_box(deep_path);
            let fn_len = p.file_name().map_or(0, PathSlice::len);
            let par_len = p.parent().map_or(0, PathSlice::len);
            acc = acc.wrapping_add(fn_len.wrapping_add(par_len));
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"path::file_name_parent    ",
        &mut samples[..trials],
        iters,
        b"ps/op",
    );
    Ok(())
}

#[inline(never)]
fn bench_trace_emit_only(
    clock: OsClock,
    trials: usize,
    iters: u64,
    out: &mut BenchOut,
) -> Result<(), i32> {
    let mut samples = [0u64; 64];
    let sim_clock = ManualClock::at_epoch();
    let mut ring_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut tracer = Tracer::from_uninit_slice(
        &mut ring_raw,
        &sim_clock,
        Level::Info,
        OverflowPolicy::DropOldest,
    )
    .ok_or(4)?;
    let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8080, 0, 0));

    for s in &mut samples[..trials] {
        tracer.clear();
        let t0 = clock.now().as_nanos();
        for i in 0..iters {
            let _ = tracer.info(
                SpanId::new(i + 1),
                "bench",
                "req",
                &[
                    Field::u64("id", i),
                    Field::ip("ip", IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    Field::addr("peer", addr),
                ],
            );
        }
        let _ = black_box(tracer.len_bytes());
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"trace::emit_only          ",
        &mut samples[..trials],
        iters,
        b"ps/op",
    );
    Ok(())
}

#[inline(never)]
fn bench_trace_full_rt(
    clock: OsClock,
    trials: usize,
    iters: u64,
    out: &mut BenchOut,
) -> Result<(), i32> {
    let mut samples = [0u64; 64];
    let sim_clock = ManualClock::at_epoch();
    let mut ring_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut tracer = Tracer::from_uninit_slice(
        &mut ring_raw,
        &sim_clock,
        Level::Info,
        OverflowPolicy::DropOldest,
    )
    .ok_or(5)?;
    let mut scratch = [0u8; 256];
    let mut text_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8080, 0, 0));

    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0usize;
        for i in 0..iters {
            let _ = sim_clock.advance(Duration::MICROSECOND);
            let _ = tracer.info(
                SpanId::new(i + 1),
                "bench",
                "req",
                &[
                    Field::u64("id", i),
                    Field::ip("ip", IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    Field::addr("peer", addr),
                ],
            );
            if let Ok(Some(frame)) = tracer.pop_record_bytes(&mut scratch)
                && let Ok(rec) = decode_record(frame)
            {
                let mut tb = ByteBuf::from_uninit_slice(&mut text_raw);
                if let Ok(n) = format_record_text(&rec, &mut tb) {
                    acc = acc.wrapping_add(n);
                }
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"trace::emit_dec_fmt       ",
        &mut samples[..trials],
        iters,
        b"ps/op",
    );
    Ok(())
}

#[inline(never)]
fn bench_trace_drain(
    clock: OsClock,
    trials: usize,
    iters: u64,
    out: &mut BenchOut,
) -> Result<(), i32> {
    let mut samples = [0u64; 64];
    let sim_clock = ManualClock::at_epoch();
    let mut ring_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut tracer = Tracer::from_uninit_slice(
        &mut ring_raw,
        &sim_clock,
        Level::Info,
        OverflowPolicy::DropOldest,
    )
    .ok_or(6)?;
    let mut scratch = [0u8; 256];
    let mut drain_raw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8080, 0, 0));
    let batch_iters = (iters / 8).max(1);

    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0usize;
        for b in 0..batch_iters {
            tracer.clear();
            for j in 0..8u64 {
                let _ = tracer.info(
                    SpanId::new(b * 8 + j + 1),
                    "bench",
                    "req",
                    &[
                        Field::u64("id", j),
                        Field::ip("ip", IpAddr::V4(Ipv4Addr::LOCALHOST)),
                        Field::addr("peer", addr),
                    ],
                );
            }
            let mut out_buf = ByteBuf::from_uninit_slice(&mut drain_raw);
            if let Ok(cnt) = tracer.drain_formatted(&mut out_buf, &mut scratch) {
                acc = acc.wrapping_add(cnt.wrapping_add(out_buf.len()));
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist_ps(
        b"trace::drain_formatted_ev ",
        &mut samples[..trials],
        batch_iters * 8,
        b"ps/op",
    );
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    let full = is_full_mode(args);
    let trials: usize = if full { 64 } else { 4 };
    let iters: u64 = if full { 20_000 } else { 512 };
    let clock = OsClock::from_args(args);
    let mut out = BenchOut::new();

    if full {
        // Bring CPU core up to steady P-state (~25 ms) before timing the first trial.
        let w0 = clock.now().as_nanos();
        let mut warm = 0u64;
        while clock.now().as_nanos().saturating_sub(w0) < 25_000_000 {
            for i in 0..4096u64 {
                warm = warm.wrapping_add(black_box(i));
            }
        }
        let _ = black_box(warm);
    }

    bench_net(clock, trials, iters, &mut out);
    if let Err(c) = bench_path(clock, trials, iters, &mut out) {
        return c;
    }
    if let Err(c) = bench_trace_emit_only(clock, trials, iters, &mut out) {
        return c;
    }
    if let Err(c) = bench_trace_full_rt(clock, trials, iters, &mut out) {
        return c;
    }
    if let Err(c) = bench_trace_drain(clock, trials, iters, &mut out) {
        return c;
    }

    let _ = rcore_sys::write_stdout_all(b"domain_bench ok\n");
    0
}
