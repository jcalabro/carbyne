#![no_std]
#![no_main]

use core::hint::black_box;

use carbyne_alloc::MemoryMap;
use carbyne_hash::{crc32, crc32c, siphash13, xxh3_64, xxh3_128};
use carbyne_sys::{ProcessArgs, monotonic_nanos};

carbyne_sys::entry!(main);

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

fn report(name: &[u8], bytes_total: u64, elapsed_ns: u64) {
    let mb_per_sec = if elapsed_ns > 0 {
        u64::try_from(u128::from(bytes_total) * 1_000 / u128::from(elapsed_ns)).unwrap_or(u64::MAX)
    } else {
        0
    };

    let mut line = [0u8; 128];
    let mut pos = 0usize;
    write_str(&mut line, &mut pos, name);
    write_str(&mut line, &mut pos, b": ");
    write_u64(&mut line, &mut pos, mb_per_sec);
    write_str(&mut line, &mut pos, b" MB/s\n");
    let _ = carbyne_sys::write_stdout_all(&line[..pos]);
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");

    let Ok(mut map) = MemoryMap::new(128 * 1024, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let Ok(data) = arena.alloc_zeroed::<u8>(64 * 1024) else {
        return 2;
    };

    for (i, b) in data.iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        {
            *b = (i.wrapping_mul(31).wrapping_add(17)) as u8;
        }
    }

    let iters: u64 = if full { 40_000 } else { 64 };
    let total_bytes = iters * (data.len() as u64);

    let t0 = monotonic_nanos().unwrap_or(0);
    let mut acc = 0u64;
    for _ in 0..iters {
        acc ^= u64::from(crc32c(black_box(data)));
    }

    report(
        b"crc32c_64k",
        total_bytes,
        monotonic_nanos().unwrap_or(0).saturating_sub(t0),
    );

    let t1 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        acc ^= u64::from(crc32(black_box(data)));
    }

    report(
        b"crc32_64k",
        total_bytes,
        monotonic_nanos().unwrap_or(0).saturating_sub(t1),
    );

    let t2 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        acc ^= xxh3_64(black_box(data));
    }

    report(
        b"xxh3_64_64k",
        total_bytes,
        monotonic_nanos().unwrap_or(0).saturating_sub(t2),
    );

    let t3 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        #[allow(clippy::cast_possible_truncation)]
        {
            acc ^= xxh3_128(black_box(data)) as u64;
        }
    }

    report(
        b"xxh3_128_64k",
        total_bytes,
        monotonic_nanos().unwrap_or(0).saturating_sub(t3),
    );

    let sip_iters = iters / 4;
    let t4 = monotonic_nanos().unwrap_or(0);
    for _ in 0..sip_iters {
        acc ^= siphash13(1, 2, black_box(data));
    }

    report(
        b"siphash13_64k",
        sip_iters * (data.len() as u64),
        monotonic_nanos().unwrap_or(0).saturating_sub(t4),
    );

    let _ = black_box(acc);
    0
}
