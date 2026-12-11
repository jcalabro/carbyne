#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation)]

use core::hint::black_box;
use core::mem::MaybeUninit;

use carbyne_bytes::ByteBuf;
use carbyne_cli::{
    Align, BorderStyle, ParseOutcome, Version, VersionReq, cli_args, render_table, strip_ansi,
};
use carbyne_collections::InlineVec;
use carbyne_sys::{ProcessArgs, monotonic_nanos};

cli_args! {
    #[derive(Debug)]
    struct BenchCli<'a> {
        #[arg(short = 'p', default = 8080)]
        port: u16,
        #[arg(short = 's', default = 4)]
        shards: u16,
        #[arg(flag)]
        tls: bool,
        #[arg(count, short = 'v')]
        verbose: u8,
        #[arg(repeat)]
        cert: InlineVec<&'a [u8], 4>,
        #[arg(opt)]
        bind: Option<&'a str>,
    }
}

carbyne_sys::entry!(main);

fn write_u64(n: u64, out: &mut ByteBuf<'_>) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let mut v = n;

    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }

    let _ = out.put_slice(&buf[i..]);
}

fn report(name: &[u8], ns: u64, ops: usize) {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = buf.put_slice(name);
    let _ = buf.put_slice(b": ");
    write_u64(ns / (ops.max(1) as u64), &mut buf);
    let _ = buf.put_slice(b" ns/op\n");
    let _ = carbyne_sys::write_stdout_all(buf.as_bytes());
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let iters = if full { 200_000 } else { 2_000 };

    let req = VersionReq::parse(">=1.2.0, <2.0.0").unwrap();
    let t0 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let v = Version::parse(black_box("1.14.2-rc.1+build.998")).unwrap();
        let _ = black_box(req.matches(&v));
    }

    report(
        b"semver_parse_match",
        monotonic_nanos().unwrap_or(0).saturating_sub(t0),
        iters,
    );

    let mut out_raw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut out = ByteBuf::from_uninit_slice(&mut out_raw);
    let ansi_line =
        b"\x1b[1;38;2;255;128;0mWARNING:\x1b[0m latency p99=\x1b[31m42.5ms\x1b[0m host=node-01\n";
    let t1 = monotonic_nanos().unwrap_or(0);

    for _ in 0..iters {
        out.clear();
        let n = strip_ansi(black_box(ansi_line), &mut out).unwrap();
        let _ = black_box(n);
    }

    report(
        b"strip_ansi_line",
        monotonic_nanos().unwrap_or(0).saturating_sub(t1),
        iters,
    );

    let table_iters = if full { 50_000 } else { 500 };
    let headers = ["Crate", "p50", "p99", "Throughput"];
    let r0 = ["\x1b[32mcarbyne-math\x1b[0m", "8ns", "14ns", "125 M/s"];

    let r1 = [
        "\x1b[36mcarbyne-compress\x1b[0m",
        "1.2us",
        "2.1us",
        "3.2 GB/s",
    ];

    let r2 = ["\x1b[33mcarbyne-ops\x1b[0m", "5ns", "9ns", "200 M/s"];
    let rows: [&[&str]; 3] = [&r0, &r1, &r2];
    let aligns = [Align::Left, Align::Right, Align::Right, Align::Right];
    let t2 = monotonic_nanos().unwrap_or(0);

    for _ in 0..table_iters {
        out.clear();
        let n = render_table(&headers, &rows, &aligns, BorderStyle::UnicodeBox, &mut out).unwrap();
        let _ = black_box(n);
    }

    report(
        b"render_table_3x4",
        monotonic_nanos().unwrap_or(0).saturating_sub(t2),
        table_iters,
    );

    let sample_argv: &[&[u8]] = &[
        b"bench_app",
        b"-vv",
        b"-p",
        b"8443",
        b"--shards=8",
        b"--tls",
        b"--cert",
        b"a.pem",
        b"--cert=b.pem",
        b"--bind",
        b"127.0.0.1:8443",
    ];
    let t3 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let Ok(ParseOutcome::Parsed(parsed)) = BenchCli::parse_slice(black_box(sample_argv)) else {
            return 1;
        };
        let _ = black_box(parsed);
    }

    report(
        b"declarative_cli_parse",
        monotonic_nanos().unwrap_or(0).saturating_sub(t3),
        iters,
    );

    0
}
