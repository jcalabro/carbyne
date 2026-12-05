#![no_std]
#![no_main]

use core::hint::black_box;
use core::mem::MaybeUninit;

use rcore_alloc::MemoryMap;
use rcore_bytes::ByteBuf;
use rcore_sys::{ProcessArgs, monotonic_nanos};
use rcore_text::{find_crlf, format_f64, memchr, parse_f64, validate_utf8};

rcore_sys::entry!(main);

fn write_u64(buf: &mut [u8], pos: &mut usize, mut v: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        #[allow(clippy::cast_possible_truncation)]
        {
            digits[i] = b'0' + (v % 10) as u8;
        }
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
    let _ = rcore_sys::write_stdout_all(&line[..pos]);
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"RCORE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");

    let Ok(mut map) = MemoryMap::new(128 * 1024, &args) else {
        return 1;
    };
    let mut arena = map.arena();
    let Ok(data) = arena.alloc_zeroed::<u8>(64 * 1024) else {
        return 2;
    };
    data.fill(b'a');
    data[64 * 1024 - 2] = b'\r';
    data[64 * 1024 - 1] = b'\n';

    let iters: u64 = if full { 40_000 } else { 64 };
    let total_bytes = iters * (data.len() as u64);

    let t0 = monotonic_nanos().unwrap_or(0);
    let mut acc = 0usize;
    for _ in 0..iters {
        acc ^= memchr(black_box(data), b'\n').unwrap_or(0);
    }
    let dt0 = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
    report(
        b"memchr_64k",
        u64::try_from(u128::from(total_bytes) * 1_000 / u128::from(dt0.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let t1 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        acc ^= find_crlf(black_box(data)).unwrap_or(0);
    }
    let dt1 = monotonic_nanos().unwrap_or(0).saturating_sub(t1);
    report(
        b"find_crlf_64k",
        u64::try_from(u128::from(total_bytes) * 1_000 / u128::from(dt1.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let t2 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        acc ^= validate_utf8(black_box(data)).map_or(0, str::len);
    }
    let dt2 = monotonic_nanos().unwrap_or(0).saturating_sub(t2);
    report(
        b"validate_utf8_64k",
        u64::try_from(u128::from(total_bytes) * 1_000 / u128::from(dt2.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let f_iters: u64 = if full { 1_000_000 } else { 1_000 };
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let t3 = monotonic_nanos().unwrap_or(0);
    for i in 0..f_iters {
        let mut out = ByteBuf::from_uninit_slice(&mut raw);
        #[allow(clippy::cast_precision_loss)]
        let _ = format_f64(&mut out, black_box((i as f64) * 0.123_456_789));
        acc ^= out.len();
    }
    let dt3 = monotonic_nanos().unwrap_or(0).saturating_sub(t3);
    report(b"ryu_format_f64", dt3 / f_iters.max(1), b" ns/op");

    let t4 = monotonic_nanos().unwrap_or(0);
    for _ in 0..f_iters {
        let v = parse_f64(black_box(b"3.141592653589793")).unwrap_or(0.0);
        #[allow(clippy::cast_possible_truncation)]
        {
            acc ^= v.to_bits() as usize;
        }
    }
    let dt4 = monotonic_nanos().unwrap_or(0).saturating_sub(t4);
    report(b"eisel_lemire_parse_f64", dt4 / f_iters.max(1), b" ns/op");

    let _ = black_box(acc);
    0
}
