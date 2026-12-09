#![no_std]
#![no_main]
#![allow(
    unsafe_code,
    clippy::cast_precision_loss,
    clippy::too_many_lines,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

//! `carbyne-sys` `memcpy` / `memset` throughput benchmark (and Darwin `libSystem` parity check).

use core::ffi::{c_int, c_void};
use core::fmt::Write;
use core::hint::black_box;

use carbyne_sys::os::mem::{MemProt, reserve, unmap};
use carbyne_sys::os::time::{ClockId, now_nanos};

type CopyFn = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> *mut c_void;
type SetFn = unsafe extern "C" fn(*mut c_void, c_int, usize) -> *mut c_void;

struct Out;

impl Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let _ = carbyne_sys::write_stdout_all(s.as_bytes());
        Ok(())
    }
}

#[inline]
fn now_ns() -> u64 {
    now_nanos(ClockId::Monotonic).unwrap_or(0)
}

#[inline(never)]
unsafe extern "C" fn ours_copy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void {
    unsafe { carbyne_sys::mem::copy_nonoverlapping_bytes(d.cast(), s.cast(), n).cast() }
}

#[inline(never)]
unsafe extern "C" fn ours_set(d: *mut c_void, c: c_int, n: usize) -> *mut c_void {
    unsafe { carbyne_sys::mem::fill_bytes(d.cast(), c, n).cast() }
}

#[inline(never)]
fn bench_copy_one(
    f: CopyFn,
    dst: *mut u8,
    src: *const u8,
    n: usize,
    span: usize,
    iters: usize,
) -> f64 {
    let f = black_box(f);
    let t0 = now_ns();
    let mut off = 0usize;
    for _ in 0..iters {
        let _ = unsafe { black_box(f(dst.add(off).cast(), src.add(off).cast(), n)) };
        off = off.wrapping_add(64) & (span - 1);
    }
    now_ns().saturating_sub(t0) as f64 / iters as f64
}

#[inline(never)]
fn bench_set_one(f: SetFn, dst: *mut u8, n: usize, span: usize, iters: usize) -> f64 {
    let f = black_box(f);
    let t0 = now_ns();
    let mut off = 0usize;
    for _ in 0..iters {
        let _ = unsafe { black_box(f(dst.add(off).cast(), 0x5a, n)) };
        off = off.wrapping_add(64) & (span - 1);
    }
    now_ns().saturating_sub(t0) as f64 / iters as f64
}

fn bench_copy_pair(
    ours: CopyFn,
    sys: Option<CopyFn>,
    dst: *mut u8,
    src: *const u8,
    n: usize,
    span: usize,
    full: bool,
) -> (f64, Option<f64>) {
    let budget = if full { 300_000_000 } else { 40_000_000 };
    let iters = (budget / (n + 48)).clamp(if full { 2_000 } else { 300 }, 20_000_000);
    let rounds = if full { 6 } else { 4 };
    let mut best_o = f64::MAX;
    let mut best_s = f64::MAX;
    for r in 0..rounds {
        if r & 1 == 0 {
            best_o = best_o.min(bench_copy_one(ours, dst, src, n, span, iters));
            if let Some(sf) = sys {
                best_s = best_s.min(bench_copy_one(sf, dst, src, n, span, iters));
            }
        } else {
            if let Some(sf) = sys {
                best_s = best_s.min(bench_copy_one(sf, dst, src, n, span, iters));
            }
            best_o = best_o.min(bench_copy_one(ours, dst, src, n, span, iters));
        }
    }
    (best_o, sys.map(|_| best_s))
}

fn bench_set_pair(
    ours: SetFn,
    sys: Option<SetFn>,
    dst: *mut u8,
    n: usize,
    span: usize,
    full: bool,
) -> (f64, Option<f64>) {
    let budget = if full { 300_000_000 } else { 40_000_000 };
    let iters = (budget / (n + 48)).clamp(if full { 2_000 } else { 300 }, 20_000_000);
    let rounds = if full { 6 } else { 4 };
    let mut best_o = f64::MAX;
    let mut best_s = f64::MAX;
    for r in 0..rounds {
        if r & 1 == 0 {
            best_o = best_o.min(bench_set_one(ours, dst, n, span, iters));
            if let Some(sf) = sys {
                best_s = best_s.min(bench_set_one(sf, dst, n, span, iters));
            }
        } else {
            if let Some(sf) = sys {
                best_s = best_s.min(bench_set_one(sf, dst, n, span, iters));
            }
            best_o = best_o.min(bench_set_one(ours, dst, n, span, iters));
        }
    }
    (best_o, sys.map(|_| best_s))
}

#[cfg(target_vendor = "apple")]
fn lookup_platform_mem() -> Option<(CopyFn, SetFn)> {
    use core::ffi::c_char;

    unsafe extern "C" {
        fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    unsafe {
        let h = dlopen(c"/usr/lib/libSystem.B.dylib".as_ptr(), 2);
        if h.is_null() {
            return None;
        }
        let cp = dlsym(h, c"memcpy".as_ptr());
        let st = dlsym(h, c"memset".as_ptr());
        if cp.is_null() || st.is_null() {
            return None;
        }
        Some((
            core::mem::transmute::<*mut c_void, CopyFn>(cp),
            core::mem::transmute::<*mut c_void, SetFn>(st),
        ))
    }
}

#[cfg(not(target_vendor = "apple"))]
const fn lookup_platform_mem() -> Option<(CopyFn, SetFn)> {
    None
}

fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    const LEN: usize = 8 << 20;
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let strict_gate = args.args().any(|a| a == b"--check-parity");

    let Ok(ptr_a) = reserve(LEN, MemProt::READ_WRITE) else {
        return 1;
    };
    let Ok(ptr_b) = reserve(LEN, MemProt::READ_WRITE) else {
        let _ = unsafe { unmap(ptr_a, LEN) };
        return 2;
    };

    let a = ptr_a.as_ptr();
    let b = ptr_b.as_ptr();
    unsafe {
        let _ = ours_set(a.cast(), 1, LEN);
        let _ = ours_set(b.cast(), 2, LEN);
    }

    let mut o = Out;
    let platform = lookup_platform_mem();
    let sys_copy = platform.map(|p| p.0);
    let sys_set = platform.map(|p| p.1);
    // Warm up P-core frequency before measuring.
    let _ = bench_copy_pair(ours_copy, sys_copy, a, b, 65_536, 1 << 16, false);
    let _ = writeln!(
        o,
        "{:>9} | {:>12} {:>12} {:>8} | {:>12} {:>12} {:>8}",
        "bytes", "copy ours ns", "sys ns", "ours/sys", "fill ours ns", "sys ns", "ours/sys"
    );

    let sizes = [
        8usize,
        16,
        32,
        48,
        64,
        96,
        128,
        256,
        512,
        1024,
        4096,
        16384,
        65536,
        262_144,
        1 << 20,
        4 << 20,
    ];
    let mut worst_copy = 0.0f64;
    let mut worst_set = 0.0f64;

    for &n in &sizes {
        let span = if n >= (1 << 20) { 1 << 12 } else { 1 << 16 };
        let (co, cs) = bench_copy_pair(ours_copy, sys_copy, a, b, n, span, full);
        let (so, ss) = bench_set_pair(ours_set, sys_set, a, n, span, full);
        if let (Some(cs), Some(ss)) = (cs, ss) {
            let cr = co / cs;
            let sr = so / ss;
            if cr > worst_copy {
                worst_copy = cr;
            }
            if sr > worst_set {
                worst_set = sr;
            }
            let _ = writeln!(
                o,
                "{n:>9} | {co:>12.2} {cs:>12.2} {cr:>7.2}x | {so:>12.2} {ss:>12.2} {sr:>7.2}x"
            );
        } else {
            let _ = writeln!(
                o,
                "{n:>9} | {co:>12.2} {:>12} {:>8} | {so:>12.2} {:>12} {:>8}",
                "-", "-", "-", "-"
            );
        }
    }

    let _ = unsafe { unmap(ptr_b, LEN) };
    let _ = unsafe { unmap(ptr_a, LEN) };

    if strict_gate && (worst_copy > 1.10 || worst_set > 1.10) {
        let _ = writeln!(
            o,
            "PARITY FAIL: worst_copy={worst_copy:.3}x worst_set={worst_set:.3}x (limit 1.10x)"
        );
        return 10;
    }

    0
}

carbyne_sys::entry!(main);
