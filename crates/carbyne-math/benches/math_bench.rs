#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::too_many_lines
)]

use core::hint::black_box;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_math::{Decimal, U256, algo, libm};
use carbyne_sys::{ProcessArgs, monotonic_nanos};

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

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let iters: u64 = if full { 2_000_000 } else { 4_000 };

    let Ok(mut map) = MemoryMap::new(4 * 1024 * 1024, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let mut acc_f = 0.0f64;
    let mut acc_u = 0u64;

    // 1. libm::sqrt
    let t0 = monotonic_nanos().unwrap_or(0);
    for i in 1..=iters {
        acc_f += libm::sqrt(black_box(i as f64 * 0.12345));
    }

    let dt0 = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
    if full {
        report(
            b"libm_sqrt           ",
            dt0 * 100 / iters.max(1),
            b" 0.01ns/op",
        );
    }

    // 2. libm::exp + ln
    let t1 = monotonic_nanos().unwrap_or(0);
    for i in 1..=iters {
        let x = ((i & 1023) as f64) * 0.01 + 0.1;
        acc_f += libm::exp(black_box(libm::ln(black_box(x))));
    }

    let dt1 = monotonic_nanos().unwrap_or(0).saturating_sub(t1);
    if full {
        report(
            b"libm_exp_ln         ",
            dt1 * 100 / iters.max(1),
            b" 0.01ns/op",
        );
    }

    // 3. libm::sincos
    let t2 = monotonic_nanos().unwrap_or(0);
    for i in 1..=iters {
        let (s, c) = libm::sincos(black_box((i & 4095) as f64 * 0.01));
        acc_f += s + c;
    }

    let dt2 = monotonic_nanos().unwrap_or(0).saturating_sub(t2);
    if full {
        report(
            b"libm_sincos         ",
            dt2 * 100 / iters.max(1),
            b" 0.01ns/op",
        );
    }

    // 4. U256 widening_mul + div_rem
    let u_iters = iters / 10;
    let mut ua = U256([
        0x1234_5678_9abc_def1,
        0xfedc_ba98_7654_3210,
        0x5555_aaaa,
        0x9999,
    ]);

    let ub = U256([0x0fed_cba9_8765_4321, 0x1111_2222_3333_4444, 7, 0]);
    let t3 = monotonic_nanos().unwrap_or(0);
    for _ in 0..u_iters {
        let w = black_box(ua).widening_mul(black_box(ub));
        let (q, r) = black_box(ua)
            .div_rem(black_box(ub))
            .unwrap_or((U256::ZERO, U256::ZERO));
        acc_u ^= w.0[0] ^ q.0[0] ^ r.0[0];
        ua = ua.wrapping_add(U256::ONE);
    }

    let dt3 = monotonic_nanos().unwrap_or(0).saturating_sub(t3);
    if full {
        report(b"u256_mul_div        ", dt3 / u_iters.max(1), b" ns/op");
    }

    // 5. Decimal mul
    let d1 = Decimal::parse("12345.6789").unwrap_or(Decimal::ONE);
    let d2 = Decimal::parse("0.0825").unwrap_or(Decimal::ONE);
    let t4 = monotonic_nanos().unwrap_or(0);

    for _ in 0..u_iters {
        let p = black_box(d1)
            .checked_mul(black_box(d2))
            .unwrap_or(Decimal::ZERO);
        acc_u ^= p.mantissa_u128() as u64;
    }

    let dt4 = monotonic_nanos().unwrap_or(0).saturating_sub(t4);
    if full {
        report(b"decimal_mul         ", dt4 / u_iters.max(1), b" ns/op");
    }

    // 6. pdqsort vs radix_sort_u64_in on 4096 u64s
    let sort_n = 4096usize;
    let sort_trials = if full { 400u64 } else { 4u64 };
    let Ok(orig) = arena.alloc_zeroed::<u64>(sort_n) else {
        return 2;
    };

    let mut seed = 0x1234_5678_9abc_def0u64;
    for slot in orig.iter_mut() {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        *slot = seed;
    }

    let Ok(work) = arena.alloc_zeroed::<u64>(sort_n) else {
        return 3;
    };

    let t5 = monotonic_nanos().unwrap_or(0);
    for _ in 0..sort_trials {
        work.copy_from_slice(orig);
        algo::pdqsort(black_box(work));
        acc_u ^= work[0] ^ work[sort_n - 1];
    }

    let dt5 = monotonic_nanos().unwrap_or(0).saturating_sub(t5);
    if full {
        report(
            b"pdqsort_4k_u64      ",
            dt5 / sort_trials.max(1) / 1000,
            b" us/sort",
        );
    }

    let Ok(mut rad_scratch) = arena.carve_scratch(128 * 1024, Align::CACHE_LINE) else {
        return 4;
    };

    let t6 = monotonic_nanos().unwrap_or(0);
    for _ in 0..sort_trials {
        let mut sc = rad_scratch.scope();
        work.copy_from_slice(orig);
        let _ = algo::radix_sort_u64_in(black_box(work), &mut sc);
        acc_u ^= work[0] ^ work[sort_n - 1];
    }

    let dt6 = monotonic_nanos().unwrap_or(0).saturating_sub(t6);
    if full {
        report(
            b"radix_4k_u64        ",
            dt6 / sort_trials.max(1) / 1000,
            b" us/sort",
        );
    }

    let _ = black_box((acc_f, acc_u));
    0
}
