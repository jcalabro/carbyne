#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::hint::black_box;
use core::mem::MaybeUninit;

use rcore_alloc::{Align, MemoryMap};
use rcore_bytes::{ByteBuf, InlineStr};
use rcore_encoding::base64;
use rcore_encoding::json::{
    DEFAULT_MAX_DEPTH, JsonReader, JsonValue, JsonWriter, from_bytes, parse_value_in, to_byte_buf,
};
use rcore_encoding::json_struct;
use rcore_sys::{ProcessArgs, monotonic_nanos};

rcore_sys::entry!(main);

#[derive(Debug, Clone)]
struct BenchOrder {
    id: u64,
    user: InlineStr<32>,
    symbol: InlineStr<16>,
    price: f64,
    qty: u32,
    buy: bool,
}

json_struct!(BenchOrder {
    id: u64,
    user: InlineStr<32>,
    symbol: InlineStr<16>,
    price: f64,
    qty: u32,
    buy: bool,
});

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
    let iters: u64 = if full { 400_000 } else { 2_000 };

    let sample = BenchOrder {
        id: 987_654_321,
        user: InlineStr::try_from_str("trader_alice_01").unwrap_or_default(),
        symbol: InlineStr::try_from_str("BTC-USD").unwrap_or_default(),
        price: 94_250.75,
        qty: 12,
        buy: true,
    };

    let mut json_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut json_buf = ByteBuf::from_uninit_slice(&mut json_raw);
    let _ = to_byte_buf(&sample, &mut json_buf);
    let payload = json_buf.as_bytes();
    let total_bytes = iters * (payload.len() as u64);

    // 1. Layer A hand-written streaming decode
    let mut acc = 0u64;
    let t0 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let mut r = JsonReader::new(black_box(payload));
        let _ = r.begin_object();
        let mut first = true;
        while let Ok(Some(k)) = r.next_object_key(&mut first) {
            match k.as_unescaped() {
                Some("id" | "qty") => acc ^= r.read_u64().unwrap_or(0),
                Some("buy") => acc ^= u64::from(r.read_bool().unwrap_or(false)),
                Some("price") => acc ^= r.read_f64().unwrap_or(0.0).to_bits(),
                _ => {
                    let _ = r.skip_value();
                }
            }
        }
    }
    let dt0 = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
    report(
        b"json_layerA_stream_decode",
        u64::try_from(u128::from(total_bytes) * 1_000 / u128::from(dt0.max(1))).unwrap_or(0),
        b" MB/s",
    );

    // 2. Layer B Arena DOM decode (with scoped scratch reset per doc)
    let Ok(mut map) = MemoryMap::new(128 * 1024, &args) else {
        return 1;
    };
    let mut arena = map.arena();
    let Ok(mut scratch) = arena.split(64 * 1024, Align::CACHE_LINE) else {
        return 2;
    };
    let t1 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let mut doc_sc = arena.checkpoint();
        if let Ok(v) = parse_value_in(
            &mut doc_sc,
            &mut scratch,
            black_box(payload),
            DEFAULT_MAX_DEPTH,
        ) {
            acc ^= v.get("id").and_then(JsonValue::as_u64).unwrap_or(0);
        }
    }
    let dt1 = monotonic_nanos().unwrap_or(0).saturating_sub(t1);
    report(
        b"json_layerB_dom_decode",
        u64::try_from(u128::from(total_bytes) * 1_000 / u128::from(dt1.max(1))).unwrap_or(0),
        b" MB/s",
    );

    // 3. Layer C macro_rules! decode
    let t2 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        if let Ok(o) = from_bytes::<BenchOrder>(black_box(payload)) {
            acc ^= o.id ^ u64::from(o.qty);
        }
    }
    let dt2 = monotonic_nanos().unwrap_or(0).saturating_sub(t2);
    report(
        b"json_layerC_macro_decode",
        u64::try_from(u128::from(total_bytes) * 1_000 / u128::from(dt2.max(1))).unwrap_or(0),
        b" MB/s",
    );

    // 4. Layer C macro_rules! encode
    let mut out_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let t3 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let mut ob = ByteBuf::from_uninit_slice(&mut out_raw);
        let mut w = JsonWriter::new(&mut ob);
        let _ = rcore_encoding::json::JsonEncode::json_encode(black_box(&sample), &mut w);
        acc ^= ob.len() as u64;
    }
    let dt3 = monotonic_nanos().unwrap_or(0).saturating_sub(t3);
    report(
        b"json_layerC_macro_encode",
        u64::try_from(u128::from(total_bytes) * 1_000 / u128::from(dt3.max(1))).unwrap_or(0),
        b" MB/s",
    );

    // 5. Base64 encode/decode throughput (4 KiB)
    let b64_iters = iters / 10;
    let src = [0xA5u8; 4096];
    let mut b64_enc_raw = [const { MaybeUninit::<u8>::uninit() }; 6000];
    let mut b64_dec_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let t4 = monotonic_nanos().unwrap_or(0);
    for _ in 0..b64_iters {
        let mut eb = ByteBuf::from_uninit_slice(&mut b64_enc_raw);
        let mut db = ByteBuf::from_uninit_slice(&mut b64_dec_raw);
        let _ = base64::STANDARD.encode(black_box(&src), &mut eb);
        let _ = base64::STANDARD.decode(eb.as_bytes(), &mut db);
        acc ^= db.len() as u64;
    }
    let dt4 = monotonic_nanos().unwrap_or(0).saturating_sub(t4);
    report(
        b"base64_4k_roundtrip",
        u64::try_from(u128::from(b64_iters * 4096) * 1_000 / u128::from(dt4.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let _ = black_box(acc);
    0
}
