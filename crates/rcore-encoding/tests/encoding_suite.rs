#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::mem::MaybeUninit;

use rcore_alloc::{Align, MemoryMap};
use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::InlineVec;
use rcore_encoding::base64::{self, Base64Error};
use rcore_encoding::hex::{self, HexDecodeError};
use rcore_encoding::json::{
    DEFAULT_MAX_DEPTH, JsonErrorKind, JsonReader, JsonValue, JsonWriter, from_bytes,
    parse_value_in, to_byte_buf,
};
use rcore_encoding::json_struct;
use rcore_encoding::percent::{self, PercentDecodeError};
use rcore_encoding::varint::{
    VarintError, decode_prefix_varint, decode_sleb128, decode_uleb128, encode_prefix_varint,
    encode_sleb128, encode_uleb128, zigzag_decode_i32, zigzag_decode_i64, zigzag_encode_i32,
    zigzag_encode_i64,
};
use rcore_sys::ProcessArgs;

rcore_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

#[derive(Debug, Clone, PartialEq)]
struct UserRecord {
    id: u64,
    name: InlineStr<32>,
    active: bool,
    score: f64,
    note: Option<InlineStr<32>>,
    tags: InlineVec<InlineStr<16>, 8>,
}

json_struct!(UserRecord {
    id: u64,
    name: InlineStr<32>,
    active: bool,
    score: f64,
    note: Option<InlineStr<32>>,
    tags: InlineVec<InlineStr<16>, 8>,
});

fn test_hex_base64_percent_varint() -> Result<(), i32> {
    let mut raw1 = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut raw2 = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut enc = ByteBuf::from_uninit_slice(&mut raw1);
    let mut dec = ByteBuf::from_uninit_slice(&mut raw2);

    // 1. Hex
    hex::encode_lower(b"\xDE\xAD\xBE\xEF\x00\x09", &mut enc).map_err(|_| 100)?;
    check(enc.as_bytes() == b"deadbeef0009", 101)?;
    let n = hex::decode(enc.as_bytes(), &mut dec).map_err(|_| 102)?;
    check(n == 6 && dec.as_bytes() == b"\xDE\xAD\xBE\xEF\x00\x09", 103)?;
    check(
        hex::decode(b"abc", &mut dec) == Err(HexDecodeError::OddLength),
        104,
    )?;
    check(
        hex::decode(b"0g", &mut dec) == Err(HexDecodeError::InvalidChar { offset: 1 }),
        105,
    )?;

    // 2. Base64 RFC 4648 test vectors + canonical trailing bits
    let b64_vectors: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"f", b"Zg=="),
        (b"fo", b"Zm8="),
        (b"foo", b"Zm9v"),
        (b"foob", b"Zm9vYg=="),
        (b"fooba", b"Zm9vYmE="),
        (b"foobar", b"Zm9vYmFy"),
    ];
    for &(plain, expected) in b64_vectors {
        enc.clear();
        dec.clear();
        let _ = base64::STANDARD.encode(plain, &mut enc).map_err(|_| 110)?;
        check(enc.as_bytes() == expected, 111)?;
        let _ = base64::STANDARD
            .decode(enc.as_bytes(), &mut dec)
            .map_err(|_| 112)?;
        check(dec.as_bytes() == plain, 113)?;

        enc.clear();
        dec.clear();
        let _ = base64::URL_SAFE_NO_PAD
            .encode(plain, &mut enc)
            .map_err(|_| 114)?;
        let _ = base64::URL_SAFE_NO_PAD
            .decode(enc.as_bytes(), &mut dec)
            .map_err(|_| 115)?;
        check(dec.as_bytes() == plain, 116)?;
    }
    // Non-canonical trailing bits must be rejected (RFC 4648 §3.5)
    dec.clear();
    check(
        base64::STANDARD.decode(b"Zh==", &mut dec) == Err(Base64Error::NonCanonicalTrailingBits),
        117,
    )?;
    check(
        base64::URL_SAFE_NO_PAD.decode(b"Zg==", &mut dec) == Err(Base64Error::InvalidPadding),
        118,
    )?;

    // 3. Percent encoding
    enc.clear();
    dec.clear();
    let _ = percent::encode(b"hello world/a?b=1&c=100%", percent::COMPONENT, &mut enc)
        .map_err(|_| 120)?;
    check(
        enc.as_bytes() == b"hello%20world%2Fa%3Fb%3D1%26c%3D100%25",
        121,
    )?;
    let _ = percent::decode(enc.as_bytes(), &mut dec).map_err(|_| 122)?;
    check(dec.as_bytes() == b"hello world/a?b=1&c=100%", 123)?;
    dec.clear();
    let _ = percent::decode_form(b"a+b%20c", &mut dec).map_err(|_| 124)?;
    check(dec.as_bytes() == b"a b c", 125)?;
    check(
        percent::decode(b"bad%2", &mut dec) == Err(PercentDecodeError::InvalidEscape { offset: 3 }),
        126,
    )?;

    // 4. Varints: ULEB128, SLEB128, ZigZag, PrefixVarint
    let u_vals: &[u64] = &[
        0,
        1,
        127,
        128,
        16_383,
        16_384,
        u64::from(u32::MAX),
        u64::MAX,
    ];
    for &v in u_vals {
        enc.clear();
        let n_u = encode_uleb128(v, &mut enc).map_err(|_| 130)?;
        let (got, used) = decode_uleb128(enc.as_bytes()).map_err(|_| 131)?;
        check(got == v && used == n_u, 132)?;

        enc.clear();
        let n_p = encode_prefix_varint(v, &mut enc).map_err(|_| 133)?;
        let (got_p, used_p) = decode_prefix_varint(enc.as_bytes()).map_err(|_| 134)?;
        check(got_p == v && used_p == n_p, 135)?;
    }
    check(
        decode_uleb128(&[0x80; 10]) == Err(VarintError::Overflow),
        136,
    )?;
    check(decode_uleb128(&[0x80]) == Err(VarintError::Truncated), 137)?;

    let i_vals: &[i64] = &[0, -1, 1, -64, 63, -65, 64, i64::MIN, i64::MAX];
    for &v in i_vals {
        check(zigzag_decode_i64(zigzag_encode_i64(v)) == v, 138)?;
        enc.clear();
        let n_s = encode_sleb128(v, &mut enc).map_err(|_| 139)?;
        let (got, used) = decode_sleb128(enc.as_bytes()).map_err(|_| 140)?;
        check(got == v && used == n_s, 141)?;
    }
    check(
        zigzag_decode_i32(zigzag_encode_i32(i32::MIN)) == i32::MIN,
        142,
    )?;
    let _ = zigzag_encode_i32(0);

    Ok(())
}

fn test_json_layers_abc(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(128 * 1024, args).map_err(|_| 200)?;
    let mut arena = map.arena();
    let mut scratch = arena.split(64 * 1024, Align::CACHE_LINE).map_err(|_| 201)?;

    // 1. Layer C round-trip + Layer A vs Layer B vs Layer C exact equivalence
    let mut tags = InlineVec::new();
    let _ = tags.try_push(InlineStr::try_from_str("rust").map_err(|_| 202)?);
    let _ = tags.try_push(InlineStr::try_from_str("no_std").map_err(|_| 203)?);
    let user = UserRecord {
        id: 42,
        name: InlineStr::try_from_str("Alice \"A\"\n🦀").map_err(|_| 204)?,
        active: true,
        score: 99.5,
        note: None,
        tags,
    };

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);
    to_byte_buf(&user, &mut out).map_err(|_| 205)?;

    // Layer C decode
    let decoded_c: UserRecord = from_bytes(out.as_bytes()).map_err(|_| 206)?;
    check(decoded_c == user, 207)?;

    // Layer C unknown field skipping + missing Option default + escaped key match
    let extra_json = br#"{"unknown":[1,{"x":true},null],"id":7,"n\u0061me":"Bob","active":false,"score":-3.25,"tags":["ok"]}"#;
    let decoded_extra: UserRecord = from_bytes(extra_json).map_err(|_| 208)?;
    check(
        decoded_extra.id == 7
            && decoded_extra.name == "Bob"
            && !decoded_extra.active
            && decoded_extra.note.is_none()
            && decoded_extra.tags.len() == 1,
        209,
    )?;

    // Layer B Arena DOM parse + lookup + re-emit == original Layer C output
    let dom = parse_value_in(&mut arena, &mut scratch, out.as_bytes(), DEFAULT_MAX_DEPTH)
        .map_err(|_| 210)?;
    check(dom.get("id").and_then(JsonValue::as_u64) == Some(42), 211)?;
    check(
        dom.get("name").and_then(JsonValue::as_str) == Some("Alice \"A\"\n🦀"),
        212,
    )?;
    check(
        dom.get("active").and_then(JsonValue::as_bool) == Some(true),
        213,
    )?;
    check(dom.get("note").is_some_and(JsonValue::is_null), 214)?;
    check(
        dom.get("tags")
            .and_then(|v| v.index(1))
            .and_then(JsonValue::as_str)
            == Some("no_std"),
        215,
    )?;

    let mut raw2 = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut out2 = ByteBuf::from_uninit_slice(&mut raw2);
    {
        let mut w = JsonWriter::new(&mut out2);
        dom.write_to(&mut w).map_err(|_| 216)?;
    }
    check(out2.as_bytes() == out.as_bytes(), 217)?;

    // 2. UTF-16 surrogate pair unescaping (`\uD83E\uDD80` == 🦀)
    let mut r = JsonReader::new(br#""\uD83E\uDD80""#);
    out2.clear();
    let _ = r.read_str_into(&mut out2).map_err(|_| 218)?;
    check(out2.as_bytes() == "🦀".as_bytes(), 219)?;

    // 3. Large array (>16 elements, exercises DOM scratch spill & growth)
    let mut big_raw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut big_json = ByteBuf::from_uninit_slice(&mut big_raw);
    {
        let mut w = JsonWriter::new(&mut big_json);
        w.begin_array().map_err(|_| 220)?;
        for i in 0..80u64 {
            w.write_u64(i).map_err(|_| 221)?;
        }
        w.end_array().map_err(|_| 222)?;
    }
    let big_dom = parse_value_in(
        &mut arena,
        &mut scratch,
        big_json.as_bytes(),
        DEFAULT_MAX_DEPTH,
    )
    .map_err(|_| 223)?;
    let arr = big_dom.as_array().ok_or(224)?;
    check(arr.len() == 80 && arr[79].as_u64() == Some(79), 225)?;

    // 4. Hostile RFC 8259 rejection suite
    let hostile: &[(&[u8], JsonErrorKind)] = &[
        (b"", JsonErrorKind::UnexpectedEof),
        (b"01", JsonErrorKind::InvalidNumber),
        (b"+1", JsonErrorKind::UnexpectedByte),
        (b".5", JsonErrorKind::UnexpectedByte),
        (b"1.", JsonErrorKind::InvalidNumber),
        (b"1e", JsonErrorKind::InvalidNumber),
        (b"[1,]", JsonErrorKind::UnexpectedByte),
        (b"{\"a\":1,}", JsonErrorKind::UnexpectedByte),
        (b"\"raw\nnewline\"", JsonErrorKind::ControlCharInString),
        (b"\"\\uD800\"", JsonErrorKind::InvalidSurrogate),
        (b"\"\\uDC00\"", JsonErrorKind::InvalidSurrogate),
        (b"\"\\x41\"", JsonErrorKind::InvalidEscape),
        (b"true false", JsonErrorKind::TrailingCharacters),
        (b"[[[[[1]]]]]", JsonErrorKind::MaxDepthExceeded),
    ];
    for &(bad, want) in hostile {
        let max_d = if want == JsonErrorKind::MaxDepthExceeded {
            4
        } else {
            DEFAULT_MAX_DEPTH
        };
        let mut rd = JsonReader::with_max_depth(bad, max_d);
        let res = rd.skip_value().and_then(|()| rd.finish());
        match res {
            Err(err) => check(err.kind == want, 230)?,
            Ok(()) => return Err(231),
        }
    }

    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_hex_base64_percent_varint()?;
    test_json_layers_abc(args)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = rcore_sys::write_stdout_all(b"encoding_suite ok\n");
            0
        }
        Err(code) => {
            let _ = rcore_sys::write_stderr_all(b"encoding_suite fail\n");
            code
        }
    }
}
