#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

//! Freestanding `#![no_std]` time, timer-wheel, and PRNG performance benchmark suite.
//!
//! Modes:
//! - Default (`cargo test --tests`): fast smoke benchmark pass (~10 ms).
//! - Full (`RCORE_BENCH=full` or `--full`): multi-trial latency (`min`, `p50`, `p99`, `p99.9`, `max`)
//!   and throughput benchmarks for `OsClock` (vDSO vs syscall), `TimerWheel`, `Rng`, `ChaCha8Rng`,
//!   and `Zipf`.

use core::hint::black_box;
use core::mem::MaybeUninit;

use rcore::ProcessArgs;
use rcore::alloc::MemoryMap;
use rcore::bytes::ByteBuf;
use rcore::rand::{ChaCha8Rng, Rng, Zipf};
use rcore::time::{Clock, Duration, Instant, OsClock, TimerToken};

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
        let p999 = samples[(n * 999) / 1000] / divisor;
        let max = samples[n - 1] / divisor;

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

fn sort_u64(samples: &mut [u64]) {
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
        if arg == b"--full" {
            return true;
        }
    }
    false
}

fn main(args: ProcessArgs) -> i32 {
    let full = is_full_mode(args);
    let trials = if full { 64usize } else { 4usize };
    let clock = OsClock::from_args(args);
    let sys_clock = OsClock::syscall_only();

    let mut samples = [0u64; 64];
    let mut out = BenchOut::new();

    if full {
        let header = if clock.uses_vdso() {
            b"--- rcore determinism_bench (full, vDSO active) ---\n".as_slice()
        } else {
            b"--- rcore determinism_bench (full, syscall fallback) ---\n".as_slice()
        };
        let _ = rcore::write_stdout_all(header);
    }

    // 1. OsClock::now (vDSO) latency
    let clock_iters = if full { 4_096u64 } else { 32u64 };
    for s in samples.iter_mut().take(trials) {
        let t0 = clock.now();
        let mut acc = 0u64;
        for _ in 0..clock_iters {
            acc = acc.wrapping_add(clock.now().as_nanos());
        }
        let _ = black_box(acc);
        *s = clock.now().saturating_duration_since(t0).as_nanos();
    }
    if full {
        out.print_hist(
            b"OsClock::now (vDSO)        ",
            &mut samples[..trials],
            clock_iters,
            b"ns",
        );
    }

    // 2. OsClock::syscall_only latency
    for s in samples.iter_mut().take(trials) {
        let t0 = clock.now();
        let mut acc = 0u64;
        for _ in 0..clock_iters {
            acc = acc.wrapping_add(sys_clock.now().as_nanos());
        }
        let _ = black_box(acc);
        *s = clock.now().saturating_duration_since(t0).as_nanos();
    }
    if full {
        out.print_hist(
            b"OsClock::now (syscall)     ",
            &mut samples[..trials],
            clock_iters,
            b"ns",
        );
    }

    // 3. TimerWheel schedule + batch advance_to
    let Ok(mut map) = MemoryMap::new(2 * 1024 * 1024, &args) else {
        return 10;
    };
    let mut arena = map.arena();
    let Ok(mut wheel) = arena.carve_timer_wheel(4096, Duration::MILLISECOND, Instant::EPOCH) else {
        return 11;
    };
    let batch_timers = if full { 1024usize } else { 32usize };
    let Some(dummy_tok) = TimerToken::from_u64(1u64 << 32) else {
        return 12;
    };
    let mut expired = [dummy_tok; 256];

    for s in samples.iter_mut().take(trials) {
        wheel.clear();
        let base = wheel.now();
        let t0 = clock.now();
        for i in 0..batch_timers {
            let dl = base.saturating_add(Duration::from_millis_saturating((i as u64) + 1));
            let _ = black_box(wheel.schedule(dl));
        }
        let mut drained = 0usize;
        let end = base.saturating_add(Duration::from_millis_saturating((batch_timers as u64) + 10));
        while drained < batch_timers {
            let n = wheel.advance_to(end, &mut expired);
            if n == 0 {
                break;
            }
            drained += n;
        }
        let _ = black_box(drained);
        *s = clock.now().saturating_duration_since(t0).as_nanos();
    }
    if full {
        out.print_hist(
            b"TimerWheel sched+expire    ",
            &mut samples[..trials],
            batch_timers as u64,
            b"ns",
        );
    }

    // 4. Rng::fill_bytes (Xoshiro256++)
    let mut rng = Rng::from_u64(0xfeed_face_dead_beef);
    let mut buf = [0u8; 4096];
    let fill_rounds = if full { 128u64 } else { 4u64 };
    for s in samples.iter_mut().take(trials) {
        let t0 = clock.now();
        for _ in 0..fill_rounds {
            rng.fill_bytes(&mut buf);
            let _ = black_box(buf[0]);
        }
        *s = clock.now().saturating_duration_since(t0).as_nanos();
    }
    if full {
        out.print_hist(
            b"Rng::fill_bytes (4 KiB)    ",
            &mut samples[..trials],
            fill_rounds,
            b"ns",
        );
    }

    // 5. ChaCha8Rng::fill_bytes (4 KiB)
    let mut cc = ChaCha8Rng::from_u64(0xfeed_face_dead_beef);
    for s in samples.iter_mut().take(trials) {
        let t0 = clock.now();
        for _ in 0..fill_rounds {
            cc.fill_bytes(&mut buf);
            let _ = black_box(buf[0]);
        }
        *s = clock.now().saturating_duration_since(t0).as_nanos();
    }
    if full {
        out.print_hist(
            b"ChaCha8Rng::fill (4 KiB)   ",
            &mut samples[..trials],
            fill_rounds,
            b"ns",
        );
    }

    // 6. Zipf(n=1_000_000, s=1.0) sample
    let Ok(zipf) = Zipf::new(1_000_000, 1.0) else {
        return 13;
    };
    let zipf_iters = if full { 4_096u64 } else { 32u64 };
    for s in samples.iter_mut().take(trials) {
        let t0 = clock.now();
        let mut acc = 0u64;
        for _ in 0..zipf_iters {
            acc = acc.wrapping_add(zipf.sample(&mut rng));
        }
        let _ = black_box(acc);
        *s = clock.now().saturating_duration_since(t0).as_nanos();
    }
    if full {
        out.print_hist(
            b"Zipf(1M, 1.0)::sample      ",
            &mut samples[..trials],
            zipf_iters,
            b"ns",
        );
    }

    if rcore::write_stdout_all(b"determinism_bench ok\n").is_err() {
        return 1;
    }

    0
}
