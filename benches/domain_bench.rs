#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

//! Freestanding `#![no_std]` performance benchmark suite for `rcore::net`, `rcore::path`, and `rcore::trace`.

use core::hint::black_box;
use core::mem::MaybeUninit;

use rcore::ProcessArgs;
use rcore::bytes::ByteBuf;
use rcore::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use rcore::path::{PathBuf, PathSlice};
use rcore::time::{Clock, Duration, ManualClock, OsClock};
use rcore::trace::{
    Field, Level, OverflowPolicy, SpanId, Tracer, decode_record, format_record_text,
};

rcore::entry!(main);

struct BenchOut {
    raw: [MaybeUninit<u8>; 256],
}

impl BenchOut {
    const fn new() -> Self {
        Self {
            raw: [const { MaybeUninit::uninit() }; 256],
        }
    }

    fn print_hist(&mut self, label: &[u8], samples: &mut [u64], divisor: u64, unit: &[u8]) {
        sort_u64(samples);
        let n = samples.len();
        if n == 0 || divisor == 0 {
            return;
        }
        let min = samples[0] / divisor;
        let p50 = samples[n / 2] / divisor;
        let p99 = samples[(n * 99) / 100] / divisor;
        let max = samples[n - 1] / divisor;

        let mut buf = ByteBuf::from_uninit_slice(&mut self.raw);
        let _ = buf.put_slice(label);
        let _ = buf.put_slice(b" | min=");
        push_padded(&mut buf, min, 5);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p50=");
        push_padded(&mut buf, p50, 5);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" p99=");
        push_padded(&mut buf, p99, 5);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b" max=");
        push_padded(&mut buf, max, 5);
        let _ = buf.put_slice(unit);
        let _ = buf.put_slice(b"\n");
        let _ = rcore::write_stdout_all(buf.as_bytes());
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

fn main(args: ProcessArgs) -> i32 {
    let full = is_full_mode(args);
    let trials: usize = if full { 64 } else { 4 };
    let iters: u64 = if full { 20_000 } else { 512 };
    let clock = OsClock::from_args(args);
    let mut out = BenchOut::new();
    let mut samples = [0u64; 64];

    // 1. IPv4 parse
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
    out.print_hist(
        b"net::ipv4_parse         ",
        &mut samples[..trials],
        iters,
        b"ns/op",
    );

    // 2. IPv6 parse + canonical format
    let mut fmt_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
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
    out.print_hist(
        b"net::ipv6_parse_fmt     ",
        &mut samples[..trials],
        iters,
        b"ns/op",
    );

    // 3. PathBuf normalize_beneath
    let mut path_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let Ok(src_path) = PathSlice::from_utf8("data/wal/./2026/../seg/00042.log") else {
        return 1;
    };
    for s in &mut samples[..trials] {
        let t0 = clock.now().as_nanos();
        let mut acc = 0usize;
        let Ok(mut pb) = PathBuf::from_uninit_slice(&mut path_raw) else {
            return 2;
        };
        for _ in 0..iters {
            if pb.normalize_beneath(black_box(src_path)).is_ok() {
                acc = acc.wrapping_add(pb.as_cstr().to_bytes().len());
            }
        }
        let _ = black_box(acc);
        *s = clock.now().as_nanos().saturating_sub(t0);
    }
    out.print_hist(
        b"path::normalize_beneath ",
        &mut samples[..trials],
        iters,
        b"ns/op",
    );

    // 4. Tracer emit + pop + decode + format
    let sim_clock = ManualClock::at_epoch();
    let mut ring_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let Some(mut tracer) = Tracer::from_uninit_slice(
        &mut ring_raw,
        &sim_clock,
        Level::Info,
        OverflowPolicy::DropOldest,
    ) else {
        return 3;
    };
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
    out.print_hist(
        b"trace::emit_dec_fmt     ",
        &mut samples[..trials],
        iters,
        b"ns/op",
    );

    let _ = rcore::write_stdout_all(b"domain_bench ok\n");
    0
}
