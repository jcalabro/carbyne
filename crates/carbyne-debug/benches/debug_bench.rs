#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation)]

use core::hint::black_box;
use core::mem::MaybeUninit;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_debug::{HexdumpOptions, format_hexdump, myers_diff_in, patience_diff_in};
use carbyne_sys::{ProcessArgs, monotonic_nanos};

carbyne_sys::entry!(main);

fn write_u64(n: u64, out: &mut ByteBuf<'_>) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let mut v = n;

    if v == 0 {
        let _ = out.put_u8(b'0');
        return;
    }

    while v > 0 && i > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }

    let _ = out.put_slice(&buf[i..]);
}

fn report(name: &[u8], ns: u64, ops: usize) {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = buf.put_slice(name);
    let _ = buf.put_slice(b": ");
    let per_op = ns / (ops.max(1) as u64);
    write_u64(per_op, &mut buf);
    let _ = buf.put_slice(b" ns/op\n");
    let _ = carbyne_sys::write_stdout_all(buf.as_bytes());
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let hd_iters = if full { 400 } else { 20 };
    let diff_iters = if full { 800 } else { 30 };

    let Ok(mut map) = MemoryMap::new(1024 * 1024, &args) else {
        return 1;
    };

    let mut root = map.arena();
    let Ok(out_raw) = root.alloc_uninit::<u8>(128 * 1024) else {
        return 2;
    };

    let mut out = ByteBuf::from_uninit_slice(out_raw);
    let Ok(mut diff_out) = root.carve_scratch(64 * 1024, Align::of::<u128>()) else {
        return 3;
    };

    let Ok(mut scratch) = root.carve_scratch(256 * 1024, Align::of::<u128>()) else {
        return 4;
    };

    // 1. Hexdump 16 KiB
    let mut payload = [0u8; 16_384];
    for (i, slot) in payload.iter_mut().enumerate() {
        *slot = ((i * 37 + 13) & 0xFF) as u8;
    }

    let t0 = monotonic_nanos().unwrap_or(0);
    for _ in 0..hd_iters {
        out.clear();
        let Ok(n) = format_hexdump(black_box(&payload), HexdumpOptions::canonical(), &mut out)
        else {
            return 5;
        };

        let _ = black_box(n);
    }

    report(
        b"hexdump_16k",
        monotonic_nanos().unwrap_or(0).saturating_sub(t0),
        hd_iters,
    );

    // 2. Myers & Patience diff over 512-line sequences with ~5% edits
    let mut a_seq = [0u32; 512];
    let mut b_seq = [0u32; 512];
    for i in 0..512usize {
        a_seq[i] = i as u32;
        b_seq[i] = if i % 20 == 7 {
            (i as u32) ^ 0x1000
        } else {
            i as u32
        };
    }

    let t1 = monotonic_nanos().unwrap_or(0);
    for _ in 0..diff_iters {
        let mut diff_arena = diff_out.scope();
        let Ok(ops) = myers_diff_in(
            black_box(&a_seq),
            black_box(&b_seq),
            &mut diff_arena,
            &mut scratch,
        ) else {
            return 6;
        };

        let _ = black_box(ops.len());
    }

    report(
        b"myers_512_5pct",
        monotonic_nanos().unwrap_or(0).saturating_sub(t1),
        diff_iters,
    );

    let t2 = monotonic_nanos().unwrap_or(0);
    for _ in 0..diff_iters {
        let mut diff_arena = diff_out.scope();
        let Ok(ops) = patience_diff_in(
            black_box(&a_seq),
            black_box(&b_seq),
            &mut diff_arena,
            &mut scratch,
        ) else {
            return 7;
        };

        let _ = black_box(ops.len());
    }

    report(
        b"patience_512_5pct",
        monotonic_nanos().unwrap_or(0).saturating_sub(t2),
        diff_iters,
    );

    0
}
