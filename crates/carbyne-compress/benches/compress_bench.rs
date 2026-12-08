#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use core::hint::black_box;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_compress::Level;
use carbyne_compress::deflate::{deflate_compress_in, inflate};
use carbyne_compress::lz4::{compress_block_in, decompress_block};
use carbyne_compress::zstd::{zstd_compress_in, zstd_decompress_in};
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

fn report_mbs(name: &[u8], bytes: u64, dt_ns: u64) {
    let mbs = bytes.saturating_mul(1_000).checked_div(dt_ns).unwrap_or(0);
    let mut line = [0u8; 128];
    let mut pos = 0usize;
    write_str(&mut line, &mut pos, name);
    write_str(&mut line, &mut pos, b": ");
    write_u64(&mut line, &mut pos, mbs);
    write_str(&mut line, &mut pos, b" MB/s\n");
    let _ = carbyne_sys::write_stdout_all(&line[..pos]);
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let trials: u64 = if full { 400 } else { 4 };

    let Ok(mut map) = MemoryMap::new(4 * 1024 * 1024, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let payload_len = 32 * 1024usize;
    let Ok(payload) = arena.alloc_zeroed::<u8>(payload_len) else {
        return 2;
    };

    let pattern = b"{\"ts\":1700000000,\"level\":\"INFO\",\"target\":\"carbyne::http\",\"msg\":\"request ok\",\"status\":200,\"bytes\":1024}\n";
    for (i, slot) in payload.iter_mut().enumerate() {
        *slot = pattern[i % pattern.len()] ^ ((i / 256) as u8 & 3);
    }

    let Ok(comp_mem) = arena.alloc_uninit::<u8>(64 * 1024) else {
        return 3;
    };

    let Ok(out_mem) = arena.alloc_uninit::<u8>(64 * 1024) else {
        return 4;
    };

    let Ok(comp_saved) = arena.alloc_zeroed::<u8>(64 * 1024) else {
        return 6;
    };

    let Ok(mut scratch) = arena.carve_scratch(1024 * 1024, Align::CACHE_LINE) else {
        return 5;
    };

    let mut acc = 0usize;

    // 1. LZ4 Block compress & decompress
    let mut lz4_len = 0usize;
    let t0 = monotonic_nanos().unwrap_or(0);
    for _ in 0..trials {
        let mut sc = scratch.scope();
        let mut c = ByteBuf::from_uninit_slice(comp_mem);
        lz4_len = compress_block_in(black_box(payload), &mut c, &mut sc).unwrap_or(0);
        comp_saved[..lz4_len].copy_from_slice(c.as_bytes());
        acc ^= lz4_len;
    }

    let dt0 = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
    if full {
        report_mbs(b"lz4_block_comp      ", (payload_len as u64) * trials, dt0);
    }

    let t1 = monotonic_nanos().unwrap_or(0);
    for _ in 0..(trials * 4) {
        let mut d = ByteBuf::from_uninit_slice(out_mem);
        acc ^=
            decompress_block(black_box(&comp_saved[..lz4_len]), &mut d, payload_len).unwrap_or(0);
    }

    let dt1 = monotonic_nanos().unwrap_or(0).saturating_sub(t1);
    if full {
        report_mbs(
            b"lz4_block_decomp    ",
            (payload_len as u64) * trials * 4,
            dt1,
        );
    }

    // 2. DEFLATE compress & inflate
    let d_trials = (trials / 4).max(2);
    let mut def_len = 0usize;
    let t2 = monotonic_nanos().unwrap_or(0);

    for _ in 0..d_trials {
        let mut sc = scratch.scope();
        let mut c = ByteBuf::from_uninit_slice(comp_mem);
        def_len =
            deflate_compress_in(black_box(payload), &mut c, Level::Default, &mut sc).unwrap_or(0);
        comp_saved[..def_len].copy_from_slice(c.as_bytes());
        acc ^= def_len;
    }

    let dt2 = monotonic_nanos().unwrap_or(0).saturating_sub(t2);
    if full {
        report_mbs(
            b"deflate_comp        ",
            (payload_len as u64) * d_trials,
            dt2,
        );
    }

    let t3 = monotonic_nanos().unwrap_or(0);
    for _ in 0..trials {
        let mut d = ByteBuf::from_uninit_slice(out_mem);
        acc ^= inflate(black_box(&comp_saved[..def_len]), &mut d, payload_len).unwrap_or(0);
    }

    let dt3 = monotonic_nanos().unwrap_or(0).saturating_sub(t3);
    if full {
        report_mbs(b"deflate_inflate     ", (payload_len as u64) * trials, dt3);
    }

    // 3. Zstd compress & decompress
    let mut zstd_len = 0usize;
    let t4 = monotonic_nanos().unwrap_or(0);
    for _ in 0..d_trials {
        let mut sc = scratch.scope();
        let mut c = ByteBuf::from_uninit_slice(comp_mem);
        zstd_len =
            zstd_compress_in(black_box(payload), &mut c, Level::Default, &mut sc).unwrap_or(0);
        comp_saved[..zstd_len].copy_from_slice(c.as_bytes());
        acc ^= zstd_len;
    }

    let dt4 = monotonic_nanos().unwrap_or(0).saturating_sub(t4);
    if full {
        report_mbs(
            b"zstd_comp           ",
            (payload_len as u64) * d_trials,
            dt4,
        );
    }

    let t5 = monotonic_nanos().unwrap_or(0);
    for _ in 0..trials {
        let mut sc = scratch.scope();
        let mut d = ByteBuf::from_uninit_slice(out_mem);
        acc ^= zstd_decompress_in(
            black_box(&comp_saved[..zstd_len]),
            &mut d,
            payload_len,
            &mut sc,
        )
        .unwrap_or(0);
    }

    let dt5 = monotonic_nanos().unwrap_or(0).saturating_sub(t5);
    if full {
        report_mbs(b"zstd_decomp         ", (payload_len as u64) * trials, dt5);
    }

    let _ = black_box(acc);
    0
}
