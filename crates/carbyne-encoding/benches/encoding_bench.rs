#![no_std]
#![no_main]
#![allow(clippy::too_many_lines, clippy::similar_names)]

use core::hint::black_box;
use core::mem::MaybeUninit;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_encoding::base32;
use carbyne_encoding::base58;
use carbyne_encoding::base62;
use carbyne_encoding::base64;
use carbyne_encoding::cbor::{self, CborOptions, CborReader, CborValue};
use carbyne_encoding::csv::{self, CsvConfig, CsvReader, CsvWriter};
use carbyne_encoding::json::{
    DEFAULT_MAX_DEPTH, JsonReader, JsonValue, JsonWriter, from_bytes, parse_value_in, to_byte_buf,
};
use carbyne_encoding::toml::{self, TomlValue};
use carbyne_encoding::yaml::{self, YamlLimits, YamlValue};
use carbyne_encoding::{cbor_struct, csv_row, json_struct, toml_struct, yaml_struct};
use carbyne_sys::{ProcessArgs, monotonic_nanos};

carbyne_sys::entry!(main);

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

csv_row!(BenchOrder {
    id: u64,
    user: InlineStr<32>,
    symbol: InlineStr<16>,
    price: f64,
    qty: u32,
    buy: bool,
});

cbor_struct!(BenchOrder {
    id: u64,
    user: InlineStr<32>,
    symbol: InlineStr<16>,
    price: f64,
    qty: u32,
    buy: bool,
});

toml_struct!(BenchOrder {
    id: u64,
    user: InlineStr<32>,
    symbol: InlineStr<16>,
    price: f64,
    qty: u32,
    buy: bool,
});

yaml_struct!(BenchOrder {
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
    let _ = carbyne_sys::write_stdout_all(&line[..pos]);
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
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
        while let Ok(Some(k)) = r.next_object_key() {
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
        let _ = carbyne_encoding::json::JsonEncode::json_encode(black_box(&sample), &mut w);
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

    // 6. Base32 encode/decode throughput (4 KiB)
    let mut b32_enc_raw = [const { MaybeUninit::<u8>::uninit() }; 7000];
    let t5 = monotonic_nanos().unwrap_or(0);
    for _ in 0..b64_iters {
        let mut eb = ByteBuf::from_uninit_slice(&mut b32_enc_raw);
        let mut db = ByteBuf::from_uninit_slice(&mut b64_dec_raw);
        let _ = base32::RFC4648.encode(black_box(&src), &mut eb);
        let _ = base32::RFC4648.decode(eb.as_bytes(), &mut db);
        acc ^= db.len() as u64;
    }

    let dt5 = monotonic_nanos().unwrap_or(0).saturating_sub(t5);
    report(
        b"base32_4k_roundtrip",
        u64::try_from(u128::from(b64_iters * 4096) * 1_000 / u128::from(dt5.max(1))).unwrap_or(0),
        b" MB/s",
    );

    // 7. Base58 & Base62 (32-byte key / hash round-trip)
    let key32 = [0x5Au8; 32];
    let mut small_enc = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut small_dec = [const { MaybeUninit::<u8>::uninit() }; 64];
    let k_iters = iters / 4;
    let t6 = monotonic_nanos().unwrap_or(0);

    for _ in 0..k_iters {
        let mut eb = ByteBuf::from_uninit_slice(&mut small_enc);
        let mut db = ByteBuf::from_uninit_slice(&mut small_dec);
        let _ = base58::BITCOIN.encode(black_box(&key32), &mut eb);
        let _ = base58::BITCOIN.decode(eb.as_bytes(), &mut db);
        acc ^= db.len() as u64;
    }

    let dt6 = monotonic_nanos().unwrap_or(0).saturating_sub(t6);
    report(b"base58_32b_roundtrip", dt6 / k_iters.max(1), b" ns/op");

    let t7 = monotonic_nanos().unwrap_or(0);
    for i in 0..iters {
        let mut eb = ByteBuf::from_uninit_slice(&mut small_enc);
        let _ = base62::encode_u64(black_box(i.wrapping_mul(0x9E37_79B9_7F4A_7C15)), &mut eb);
        acc ^= base62::decode_u64(eb.as_bytes()).unwrap_or(0);
    }

    let dt7 = monotonic_nanos().unwrap_or(0).saturating_sub(t7);
    report(b"base62_u64_roundtrip", dt7 / iters.max(1), b" ns/op");

    // 8. CSV Layer A / B / C
    let mut csv_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut csv_buf = ByteBuf::from_uninit_slice(&mut csv_raw);
    {
        let mut cw = CsvWriter::new(&mut csv_buf);
        let _ = csv::CsvEncodeRow::csv_encode_row(&sample, &mut cw);
    }

    let csv_bytes = csv_buf.as_bytes();
    let csv_total = iters * (csv_bytes.len() as u64);
    let t8 = monotonic_nanos().unwrap_or(0);

    for _ in 0..iters {
        let mut r = CsvReader::new(black_box(csv_bytes));
        if r.next_row().unwrap_or(false)
            && let Ok(o) = <BenchOrder as csv::CsvDecodeRow>::csv_decode_row(&mut r)
        {
            acc ^= o.id ^ u64::from(o.qty);
        }
    }

    let dt8 = monotonic_nanos().unwrap_or(0).saturating_sub(t8);
    report(
        b"csv_layerC_macro_decode",
        u64::try_from(u128::from(csv_total) * 1_000 / u128::from(dt8.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let t8b = monotonic_nanos().unwrap_or(0);
    for _ in 0..(iters / 2) {
        let mut doc_sc = arena.checkpoint();
        if let Ok(tbl) = csv::parse_table_in(
            &mut doc_sc,
            &mut scratch,
            black_box(csv_bytes),
            CsvConfig::RFC4180,
            false,
        ) {
            acc ^= tbl.row_count() as u64;
        }
    }

    let dt8b = monotonic_nanos().unwrap_or(0).saturating_sub(t8b);
    report(
        b"csv_layerB_table_decode",
        u64::try_from(
            u128::from((iters / 2) * (csv_bytes.len() as u64)) * 1_000 / u128::from(dt8b.max(1)),
        )
        .unwrap_or(0),
        b" MB/s",
    );

    // 9. CBOR Layer A / B / C
    let mut cbor_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut cbor_buf = ByteBuf::from_uninit_slice(&mut cbor_raw);
    let _ = cbor::to_byte_buf(&sample, &mut cbor_buf);
    let cbor_bytes = cbor_buf.as_bytes();
    let cbor_total = iters * (cbor_bytes.len() as u64);

    let t9a = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let mut r = CborReader::new(black_box(cbor_bytes));
        if let Ok(Some(len)) = r.begin_map() {
            for _ in 0..len {
                match r.read_text() {
                    Ok("id" | "qty") => acc ^= r.read_u64().unwrap_or(0),
                    Ok("buy") => acc ^= u64::from(r.read_bool().unwrap_or(false)),
                    Ok("price") => acc ^= r.read_f64().unwrap_or(0.0).to_bits(),
                    _ => {
                        let _ = r.skip_value();
                    }
                }
            }
        }
    }

    let dt9a = monotonic_nanos().unwrap_or(0).saturating_sub(t9a);
    report(
        b"cbor_layerA_stream_decode",
        u64::try_from(u128::from(cbor_total) * 1_000 / u128::from(dt9a.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let t9b = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let mut doc_sc = arena.checkpoint();
        if let Ok(v) = cbor::parse_value_in(
            &mut doc_sc,
            &mut scratch,
            black_box(cbor_bytes),
            CborOptions::DEFAULT,
        ) {
            acc ^= v.get_text("id").and_then(CborValue::as_u64).unwrap_or(0);
        }
    }

    let dt9b = monotonic_nanos().unwrap_or(0).saturating_sub(t9b);
    report(
        b"cbor_layerB_dom_decode",
        u64::try_from(u128::from(cbor_total) * 1_000 / u128::from(dt9b.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let t9c = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        if let Ok(o) = cbor::from_bytes::<BenchOrder>(black_box(cbor_bytes)) {
            acc ^= o.id ^ u64::from(o.qty);
        }
    }

    let dt9c = monotonic_nanos().unwrap_or(0).saturating_sub(t9c);
    report(
        b"cbor_layerC_macro_decode",
        u64::try_from(u128::from(cbor_total) * 1_000 / u128::from(dt9c.max(1))).unwrap_or(0),
        b" MB/s",
    );

    // 10. TOML Layer B & C
    let mut toml_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut toml_buf = ByteBuf::from_uninit_slice(&mut toml_raw);
    let _ = toml::to_byte_buf(&sample, &mut toml_buf);
    let toml_bytes = toml_buf.as_bytes();
    let struct_iters = iters / 4;
    let toml_total = struct_iters * (toml_bytes.len() as u64);

    let t10 = monotonic_nanos().unwrap_or(0);
    for _ in 0..struct_iters {
        let mut doc_sc = arena.checkpoint();
        if let Ok(v) = toml::parse_document_in(&mut doc_sc, &mut scratch, black_box(toml_bytes)) {
            acc ^= v.get("id").and_then(TomlValue::as_u64).unwrap_or(0);
        }
    }

    let dt10 = monotonic_nanos().unwrap_or(0).saturating_sub(t10);
    report(
        b"toml_layerB_dom_decode",
        u64::try_from(u128::from(toml_total) * 1_000 / u128::from(dt10.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let t10c = monotonic_nanos().unwrap_or(0);
    for _ in 0..struct_iters {
        let mut doc_sc = arena.checkpoint();
        if let Ok(o) =
            toml::from_bytes_in::<BenchOrder>(&mut doc_sc, &mut scratch, black_box(toml_bytes))
        {
            acc ^= o.id ^ u64::from(o.qty);
        }
    }

    let dt10c = monotonic_nanos().unwrap_or(0).saturating_sub(t10c);
    report(
        b"toml_layerC_macro_decode",
        u64::try_from(u128::from(toml_total) * 1_000 / u128::from(dt10c.max(1))).unwrap_or(0),
        b" MB/s",
    );

    // 11. YAML Layer B & C
    let mut yaml_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut yaml_buf = ByteBuf::from_uninit_slice(&mut yaml_raw);
    let _ = yaml::to_byte_buf(&sample, &mut yaml_buf);
    let yaml_bytes = yaml_buf.as_bytes();
    let yaml_total = struct_iters * (yaml_bytes.len() as u64);

    let t11 = monotonic_nanos().unwrap_or(0);
    for _ in 0..struct_iters {
        let mut doc_sc = arena.checkpoint();
        if let Ok(v) = yaml::parse_document_in(
            &mut doc_sc,
            &mut scratch,
            black_box(yaml_bytes),
            YamlLimits::DEFAULT,
        ) {
            acc ^= v.get("id").and_then(YamlValue::as_u64).unwrap_or(0);
        }
    }

    let dt11 = monotonic_nanos().unwrap_or(0).saturating_sub(t11);
    report(
        b"yaml_layerB_dom_decode",
        u64::try_from(u128::from(yaml_total) * 1_000 / u128::from(dt11.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let t11c = monotonic_nanos().unwrap_or(0);
    for _ in 0..struct_iters {
        let mut doc_sc = arena.checkpoint();
        if let Ok(o) = yaml::from_bytes_in::<BenchOrder>(
            &mut doc_sc,
            &mut scratch,
            black_box(yaml_bytes),
            YamlLimits::DEFAULT,
        ) {
            acc ^= o.id ^ u64::from(o.qty);
        }
    }

    let dt11c = monotonic_nanos().unwrap_or(0).saturating_sub(t11c);
    report(
        b"yaml_layerC_macro_decode",
        u64::try_from(u128::from(yaml_total) * 1_000 / u128::from(dt11c.max(1))).unwrap_or(0),
        b" MB/s",
    );

    let _ = black_box(acc);
    0
}
