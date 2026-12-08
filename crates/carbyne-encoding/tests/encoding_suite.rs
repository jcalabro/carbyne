#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::mem::MaybeUninit;

use carbyne_alloc::{Align, Arena, MemoryMap};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, InlineVec};
use carbyne_encoding::base32::{self, Base32Error};
use carbyne_encoding::base58::{self, Base58Error};
use carbyne_encoding::base62::{self, Base62Error};
use carbyne_encoding::base64::{self, Base64Config, Base64Error};
use carbyne_encoding::cbor::{self, CborErrorKind, CborOptions, CborReader, CborValue, CborWriter};
use carbyne_encoding::csv::{self, CsvConfig, CsvErrorKind, CsvReader, CsvWriter};
use carbyne_encoding::hex::{self, HexDecodeError};
use carbyne_encoding::json::{
    DEFAULT_MAX_DEPTH, DuplicateKeyPolicy, JsonErrorKind, JsonNumber, JsonRawStr, JsonReader,
    JsonValue, JsonWriter, MAX_ALLOWED_DEPTH, from_bytes, from_bytes_with_max_depth,
    parse_value_in, parse_value_in_with_policy, to_byte_buf,
};
use carbyne_encoding::percent::{self, EncodeSet, PercentDecodeError};
use carbyne_encoding::toml::{self, TomlDatetime, TomlErrorKind, TomlReader, TomlValue};
use carbyne_encoding::varint::{
    VarintError, decode_prefix_varint, decode_sleb128, decode_sleb128_i32, decode_uleb128,
    decode_uleb128_u32, encode_prefix_varint, encode_sleb128, encode_uleb128, zigzag_decode_i32,
    zigzag_decode_i64, zigzag_encode_i32, zigzag_encode_i64,
};
use carbyne_encoding::yaml::{self, YamlErrorKind, YamlEvent, YamlLimits, YamlReader, YamlValue};
use carbyne_encoding::{cbor_struct, csv_row, json_struct, toml_struct, yaml_struct};
use carbyne_sys::ProcessArgs;
use carbyne_time::civil::{Date, DateTime, TimeOfDay, UtcOffset};

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn next_range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct RenamedRecord<'a> {
    user_id: u64,
    kind: JsonRawStr<'a>,
    amount: JsonNumber<'a>,
    opt: Option<u32>,
}

json_struct!(RenamedRecord<'a> {
    user_id: u64 => "user-id",
    kind: JsonRawStr<'a> => "type",
    amount: JsonNumber<'a>,
    opt: Option<u32> => "opt_val",
});

fn test_hex_and_percent() -> Result<(), i32> {
    let mut raw1 = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut raw2 = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut enc = ByteBuf::from_uninit_slice(&mut raw1);
    let mut dec = ByteBuf::from_uninit_slice(&mut raw2);

    // 1. Hex lower, upper, encoded_len, capacity rollback, errors
    check(hex::encoded_len(0) == Some(0), 100)?;
    check(hex::encoded_len(6) == Some(12), 101)?;
    check(hex::encoded_len(usize::MAX).is_none(), 102)?;
    let n = hex::encode_lower(b"\xDE\xAD\xBE\xEF\x00\x09", &mut enc).map_err(|_| 103)?;
    check(n == 12 && enc.as_bytes() == b"deadbeef0009", 104)?;
    let d = hex::decode(enc.as_bytes(), &mut dec).map_err(|_| 105)?;
    check(d == 6 && dec.as_bytes() == b"\xDE\xAD\xBE\xEF\x00\x09", 106)?;
    enc.clear();
    let n2 = hex::encode_upper(b"\xDE\xAD\x0A\xFF", &mut enc).map_err(|_| 107)?;
    check(n2 == 8 && enc.as_bytes() == b"DEAD0AFF", 108)?;
    dec.clear();
    let _ = hex::decode(enc.as_bytes(), &mut dec).map_err(|_| 109)?;
    check(dec.as_bytes() == b"\xDE\xAD\x0A\xFF", 110)?;

    let mut tight_raw = [const { MaybeUninit::<u8>::uninit() }; 5];
    let mut tight = ByteBuf::from_uninit_slice(&mut tight_raw);
    tight.put_u8(b'X').map_err(|_| 111)?;

    check(
        hex::encode_lower(b"\x01\x02\x03", &mut tight) == Err(CapError) && tight.as_bytes() == b"X",
        112,
    )?;

    check(
        hex::decode(b"abc", &mut dec) == Err(HexDecodeError::OddLength),
        113,
    )?;

    check(
        hex::decode(b"0g", &mut dec) == Err(HexDecodeError::InvalidChar { offset: 1 }),
        114,
    )?;

    check(
        hex::decode(b"z0", &mut dec) == Err(HexDecodeError::InvalidChar { offset: 0 }),
        115,
    )?;

    // 2. Percent encoding, QUERY_VALUE, `%` masking in EncodeSet::new, form codec
    let bad_set = EncodeSet::new(b"%+/");
    check(!bad_set.is_unencoded(b'%'), 120)?;
    check(
        bad_set.is_unencoded(b'+') && bad_set.is_unencoded(b'/'),
        121,
    )?;

    check(!percent::QUERY_VALUE.is_unencoded(b'&'), 122)?;
    check(!percent::QUERY_VALUE.is_unencoded(b'='), 123)?;
    check(!percent::QUERY_VALUE.is_unencoded(b'+'), 124)?;

    enc.clear();
    dec.clear();
    let _ = percent::encode(b"hello world/a?b=1&c=100%", percent::COMPONENT, &mut enc)
        .map_err(|_| 125)?;

    check(
        enc.as_bytes() == b"hello%20world%2Fa%3Fb%3D1%26c%3D100%25",
        126,
    )?;

    let _ = percent::decode(enc.as_bytes(), &mut dec).map_err(|_| 127)?;
    check(dec.as_bytes() == b"hello world/a?b=1&c=100%", 128)?;

    enc.clear();
    dec.clear();
    let _ = percent::encode(b"a&b=c+d%e/f?g", percent::QUERY_VALUE, &mut enc).map_err(|_| 129)?;
    check(enc.as_bytes() == b"a%26b%3Dc%2Bd%25e/f?g", 130)?;
    let _ = percent::decode(enc.as_bytes(), &mut dec).map_err(|_| 131)?;
    check(dec.as_bytes() == b"a&b=c+d%e/f?g", 132)?;

    enc.clear();
    dec.clear();
    let _ = percent::encode_form(b"hello world + 100% *-_.", &mut enc).map_err(|_| 133)?;
    check(enc.as_bytes() == b"hello+world+%2B+100%25+*-_.", 134)?;
    let _ = percent::decode_form(enc.as_bytes(), &mut dec).map_err(|_| 135)?;
    check(dec.as_bytes() == b"hello world + 100% *-_.", 136)?;

    check(
        percent::decode(b"bad%2", &mut dec) == Err(PercentDecodeError::InvalidEscape { offset: 3 }),
        137,
    )?;

    check(
        percent::decode(b"bad%2G", &mut dec)
            == Err(PercentDecodeError::InvalidEscape { offset: 3 }),
        138,
    )?;

    Ok(())
}

fn test_base64_exhaustive() -> Result<(), i32> {
    let mut raw1 = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut raw2 = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut enc = ByteBuf::from_uninit_slice(&mut raw1);
    let mut dec = ByteBuf::from_uninit_slice(&mut raw2);

    // RFC 4648 test vectors across all 4 configs
    let vectors: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"f", b"Zg=="),
        (b"fo", b"Zm8="),
        (b"foo", b"Zm9v"),
        (b"foob", b"Zm9vYg=="),
        (b"fooba", b"Zm9vYmE="),
        (b"foobar", b"Zm9vYmFy"),
    ];

    let configs: [Base64Config; 4] = [
        base64::STANDARD,
        base64::STANDARD_NO_PAD,
        base64::URL_SAFE,
        base64::URL_SAFE_NO_PAD,
    ];

    for &(plain, expected_std) in vectors {
        for (ci, cfg) in configs.iter().enumerate() {
            enc.clear();
            dec.clear();
            let elen = cfg.encode(plain, &mut enc).map_err(|_| 150)?;
            check(cfg.encoded_len(plain.len()) == Some(elen), 151)?;
            check(cfg.decoded_len_upper_bound(elen) >= plain.len(), 152)?;
            if ci == 0 {
                check(enc.as_bytes() == expected_std, 153)?;
            }

            let dlen = cfg.decode(enc.as_bytes(), &mut dec).map_err(|_| 154)?;
            check(dlen == plain.len() && dec.as_bytes() == plain, 155)?;
        }
    }

    // Exhaustive 2-char and 3-char tail canonical-bits verification
    let std_alph = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let url_alph = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let cfg_alphs: &[(Base64Config, &[u8; 64], bool)] = &[
        (base64::STANDARD, std_alph, true),
        (base64::STANDARD_NO_PAD, std_alph, false),
        (base64::URL_SAFE, url_alph, true),
        (base64::URL_SAFE_NO_PAD, url_alph, false),
    ];

    for &(cfg, alph, padded) in cfg_alphs {
        // 2-char tail: low 4 bits of c1 must be 0
        for v1 in 0u8..64 {
            let c0 = alph[19];
            let c1 = alph[usize::from(v1)];
            let buf_pad = [c0, c1, b'=', b'='];
            let input: &[u8] = if padded { &buf_pad } else { &buf_pad[..2] };
            dec.clear();
            let res = cfg.decode(input, &mut dec);

            if v1.trailing_zeros() >= 4 {
                check(
                    res == Ok(1) && dec.as_bytes() == [(19u8 << 2) | (v1 >> 4)],
                    160,
                )?;
            } else {
                check(res == Err(Base64Error::NonCanonicalTrailingBits), 161)?;
            }
        }

        // 3-char tail: low 2 bits of c2 must be 0
        for v2 in 0u8..64 {
            let c0 = alph[5];
            let c1 = alph[42];
            let c2 = alph[usize::from(v2)];
            let buf_pad = [c0, c1, c2, b'='];
            let input: &[u8] = if padded { &buf_pad } else { &buf_pad[..3] };
            dec.clear();
            let res = cfg.decode(input, &mut dec);

            if v2.trailing_zeros() >= 2 {
                let b0 = (5u8 << 2) | (42u8 >> 4);
                let b1 = (42u8 << 4) | (v2 >> 2);
                check(res == Ok(2) && dec.as_bytes() == [b0, b1], 162)?;
            } else {
                check(res == Err(Base64Error::NonCanonicalTrailingBits), 163)?;
            }
        }
    }

    // Invalid padding / length / char checks
    dec.clear();
    check(
        base64::URL_SAFE_NO_PAD.decode(b"Zg==", &mut dec) == Err(Base64Error::InvalidPadding),
        164,
    )?;

    check(
        base64::STANDARD.decode(b"Zg", &mut dec) == Err(Base64Error::InvalidLength),
        165,
    )?;

    check(
        base64::STANDARD_NO_PAD.decode(b"A", &mut dec) == Err(Base64Error::InvalidLength),
        166,
    )?;

    check(
        base64::STANDARD.decode(b"Zm9!", &mut dec) == Err(Base64Error::InvalidChar { offset: 3 }),
        167,
    )?;

    Ok(())
}

fn test_varints_exhaustive() -> Result<(), i32> {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut enc = ByteBuf::from_uninit_slice(&mut raw);

    // 1. Canonical ULEB128 u64 + u32 round-trips
    let u_vals: &[u64] = &[
        0,
        1,
        127,
        128,
        16_383,
        16_384,
        (1u64 << 28) - 1,
        1u64 << 28,
        u64::from(u32::MAX),
        u64::from(u32::MAX) + 1,
        (1u64 << 56) - 1,
        1u64 << 56,
        (1u64 << 63) - 1,
        1u64 << 63,
        u64::MAX,
    ];

    for &v in u_vals {
        enc.clear();
        let n_u = encode_uleb128(v, &mut enc).map_err(|_| 170)?;
        let (got, used) = decode_uleb128(enc.as_bytes()).map_err(|_| 171)?;
        check(got == v && used == n_u, 172)?;

        if let Ok(v32) = u32::try_from(v) {
            let (got32, used32) = decode_uleb128_u32(enc.as_bytes()).map_err(|_| 173)?;
            check(got32 == v32 && used32 == n_u, 174)?;
        } else {
            check(
                decode_uleb128_u32(enc.as_bytes()) == Err(VarintError::Overflow),
                175,
            )?;
        }

        enc.clear();
        let n_p = encode_prefix_varint(v, &mut enc).map_err(|_| 176)?;
        let (got_p, used_p) = decode_prefix_varint(enc.as_bytes()).map_err(|_| 177)?;
        check(got_p == v && used_p == n_p, 178)?;
    }

    // Non-canonical ULEB128 (trailing 0x00 at every length 2..=10)
    for len in 2..=10usize {
        let mut buf = [0x80u8; 10];
        buf[0] = 0x81;
        buf[len - 1] = 0x00;

        check(
            decode_uleb128(&buf[..len]) == Err(VarintError::NonCanonical),
            180,
        )?;

        if len <= 5 {
            check(
                decode_uleb128_u32(&buf[..len]) == Err(VarintError::NonCanonical),
                181,
            )?;
        }
    }

    check(
        decode_uleb128(&[0x80; 10]) == Err(VarintError::Overflow),
        182,
    )?;

    check(
        decode_uleb128(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02])
            == Err(VarintError::Overflow),
        183,
    )?;

    check(decode_uleb128(&[0x80]) == Err(VarintError::Truncated), 184)?;
    check(decode_uleb128(&[]) == Err(VarintError::Truncated), 185)?;
    check(
        decode_uleb128_u32(&[0x80; 5]) == Err(VarintError::Overflow),
        186,
    )?;

    check(
        decode_uleb128_u32(&[0x80, 0x80, 0x80, 0x80, 0x10]) == Err(VarintError::Overflow),
        187,
    )?;

    check(
        decode_uleb128_u32(&[0x80]) == Err(VarintError::Truncated),
        188,
    )?;

    // 2. Canonical SLEB128 i64 + i32 round-trips
    let i_vals: &[i64] = &[
        0,
        -1,
        1,
        -64,
        63,
        -65,
        64,
        -8192,
        8191,
        -(1i64 << 27),
        (1i64 << 27) - 1,
        -(1i64 << 27) - 1,
        1i64 << 27,
        i64::from(i32::MIN),
        i64::from(i32::MAX),
        i64::from(i32::MIN) - 1,
        i64::from(i32::MAX) + 1,
        -(1i64 << 62),
        (1i64 << 62) - 1,
        -(1i64 << 62) - 1,
        1i64 << 62,
        i64::MIN,
        i64::MAX,
    ];

    for &v in i_vals {
        check(zigzag_decode_i64(zigzag_encode_i64(v)) == v, 190)?;
        enc.clear();
        let n_s = encode_sleb128(v, &mut enc).map_err(|_| 191)?;
        let (got, used) = decode_sleb128(enc.as_bytes()).map_err(|_| 192)?;
        check(got == v && used == n_s, 193)?;

        if let Ok(v32) = i32::try_from(v) {
            check(zigzag_decode_i32(zigzag_encode_i32(v32)) == v32, 194)?;
            let (got32, used32) = decode_sleb128_i32(enc.as_bytes()).map_err(|_| 195)?;
            check(got32 == v32 && used32 == n_s, 196)?;
        } else {
            check(
                decode_sleb128_i32(enc.as_bytes()) == Err(VarintError::Overflow),
                197,
            )?;
        }
    }

    // Non-canonical SLEB128: redundant 0x00 (prev bit6=0) and 0x7F (prev bit6=1) at lengths 2..=10
    for len in 2..=10usize {
        let mut pos_nc = [0x80u8; 10];
        pos_nc[len - 2] = 0x81; // bit6 = 0
        pos_nc[len - 1] = 0x00;

        check(
            decode_sleb128(&pos_nc[..len]) == Err(VarintError::NonCanonical),
            200,
        )?;

        if len <= 5 {
            check(
                decode_sleb128_i32(&pos_nc[..len]) == Err(VarintError::NonCanonical),
                201,
            )?;
        }

        let mut neg_nc = [0xFFu8; 10];
        neg_nc[len - 2] = 0xFE; // bit6 = 1
        neg_nc[len - 1] = 0x7F;

        check(
            decode_sleb128(&neg_nc[..len]) == Err(VarintError::NonCanonical),
            202,
        )?;

        if len <= 5 {
            check(
                decode_sleb128_i32(&neg_nc[..len]) == Err(VarintError::NonCanonical),
                203,
            )?;
        }
    }

    check(
        decode_sleb128(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01])
            == Err(VarintError::Overflow),
        204,
    )?;

    check(
        decode_sleb128(&[0x80; 10]) == Err(VarintError::Overflow),
        205,
    )?;

    check(
        decode_sleb128_i32(&[0x80, 0x80, 0x80, 0x80, 0x08]) == Err(VarintError::Overflow),
        206,
    )?;

    check(
        decode_sleb128_i32(&[0xFF, 0xFF, 0xFF, 0xFF, 0x77]) == Err(VarintError::Overflow),
        207,
    )?;

    check(
        decode_sleb128_i32(&[0x80; 5]) == Err(VarintError::Overflow),
        208,
    )?;

    // 3. Exhaustive non-canonical PrefixVarint rejection for every overlong total 2..=9
    for total in 2..=9usize {
        let extra = total - 1;
        let max_shorter = (1u64 << (7 * extra)) - 1;
        for &val in &[0u64, 1, max_shorter] {
            let mut buf = [0u8; 9];
            if total == 9 {
                buf[0] = 0;
                buf[1..9].copy_from_slice(&val.to_le_bytes());
            } else {
                let encoded = ((val << total) | (1u64 << extra)).to_le_bytes();
                buf[..total].copy_from_slice(&encoded[..total]);
            }

            check(
                decode_prefix_varint(&buf[..total]) == Err(VarintError::NonCanonical),
                210,
            )?;
        }

        // Minimum valid value for this length MUST decode cleanly
        let min_valid = 1u64 << (7 * extra);
        enc.clear();
        let n = encode_prefix_varint(min_valid, &mut enc).map_err(|_| 211)?;
        check(n == total, 212)?;
        let (got, used) = decode_prefix_varint(enc.as_bytes()).map_err(|_| 213)?;
        check(got == min_valid && used == total, 214)?;
    }

    check(
        decode_prefix_varint(&[]) == Err(VarintError::Truncated),
        215,
    )?;

    check(
        decode_prefix_varint(&[0x00, 1, 2, 3]) == Err(VarintError::Truncated),
        216,
    )?;

    Ok(())
}

fn test_json_layers_and_features(
    arena: &mut Arena<'_>,
    scratch: &mut Arena<'_>,
) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut scratch = scratch.checkpoint();

    // 1. Layer C round-trip + Layer B DOM exact equivalence
    let mut tags = InlineVec::new();
    let _ = tags.try_push(InlineStr::try_from_str("rust").map_err(|_| 302)?);
    let _ = tags.try_push(InlineStr::try_from_str("no_std").map_err(|_| 303)?);

    let user = UserRecord {
        id: 42,
        name: InlineStr::try_from_str("Alice \"A\"\n🦀").map_err(|_| 304)?,
        active: true,
        score: 99.5,
        note: None,
        tags,
    };

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);
    to_byte_buf(&user, &mut out).map_err(|_| 305)?;

    let decoded_c: UserRecord = from_bytes(out.as_bytes()).map_err(|_| 306)?;
    check(decoded_c == user, 307)?;

    // Unknown field skipping + missing Option default + escaped key match
    let extra_json = br#"{"unknown":[1,{"x":true},null],"id":7,"n\u0061me":"Bob","active":false,"score":-3.25,"tags":["ok"]}"#;
    let decoded_extra: UserRecord = from_bytes(extra_json).map_err(|_| 308)?;
    check(
        decoded_extra.id == 7
            && decoded_extra.name == "Bob"
            && !decoded_extra.active
            && decoded_extra.note.is_none()
            && decoded_extra.tags.len() == 1,
        309,
    )?;

    // Layer B DOM parse + lookup + re-emit == Layer C output
    let dom = parse_value_in(&mut arena, &mut scratch, out.as_bytes(), DEFAULT_MAX_DEPTH)
        .map_err(|_| 310)?;
    check(dom.get("id").and_then(JsonValue::as_u64) == Some(42), 311)?;
    check(
        dom.get("name").and_then(JsonValue::as_str) == Some("Alice \"A\"\n🦀"),
        312,
    )?;

    check(
        dom.get("active").and_then(JsonValue::as_bool) == Some(true),
        313,
    )?;

    check(dom.get("note").is_some_and(JsonValue::is_null), 314)?;
    check(
        dom.get("tags")
            .and_then(|v| v.index(1))
            .and_then(JsonValue::as_str)
            == Some("no_std"),
        315,
    )?;

    let mut raw2 = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut out2 = ByteBuf::from_uninit_slice(&mut raw2);
    {
        let mut w = JsonWriter::new(&mut out2);
        dom.write_to(&mut w).map_err(|_| 316)?;
        w.finish().map_err(|_| 317)?;
    }

    check(out2.as_bytes() == out.as_bytes(), 318)?;

    // 2. Borrowed struct with `JsonRawStr`, `JsonNumber`, and field renames
    let ren_in = br#"{"user-id":99,"type":"buy\nnow","amount":123.45,"opt_val":7}"#;
    let ren: RenamedRecord<'_> = from_bytes(ren_in).map_err(|_| 320)?;
    check(
        ren.user_id == 99
            && ren.kind.eq_str("buy\nnow")
            && ren.amount.as_str() == "123.45"
            && ren.opt == Some(7),
        321,
    )?;

    out2.clear();
    to_byte_buf(&ren, &mut out2).map_err(|_| 322)?;
    check(out2.as_bytes() == ren_in, 323)?;

    // Duplicate key rejection in `json_struct!` (plain, escaped, renamed, and Option null)
    let dup_plain = br#"{"user-id":1,"user-id":2,"type":"x","amount":1}"#;
    check(
        from_bytes::<RenamedRecord<'_>>(dup_plain)
            .is_err_and(|e| e.kind == JsonErrorKind::DuplicateKey),
        324,
    )?;

    let dup_esc = br#"{"user-id":1,"user\u002did":2,"type":"x","amount":1}"#;
    check(
        from_bytes::<RenamedRecord<'_>>(dup_esc)
            .is_err_and(|e| e.kind == JsonErrorKind::DuplicateKey),
        325,
    )?;

    let dup_opt = br#"{"user-id":1,"type":"x","amount":1,"opt_val":null,"opt_val":3}"#;
    check(
        from_bytes::<RenamedRecord<'_>>(dup_opt)
            .is_err_and(|e| e.kind == JsonErrorKind::DuplicateKey),
        326,
    )?;

    let missing_req = br#"{"user-id":1,"amount":1}"#;
    check(
        from_bytes::<RenamedRecord<'_>>(missing_req)
            .is_err_and(|e| e.kind == JsonErrorKind::MissingField),
        327,
    )?;

    // 3. `DuplicateKeyPolicy` (Reject, LastWins, KeepAll) — inline and spilled (>4 keys)
    let dup_obj = br#"{"a":1,"b":2,"c":3,"d":4,"e":5,"a":99,"\u0062":88}"#;
    check(
        parse_value_in(&mut arena, &mut scratch, dup_obj, DEFAULT_MAX_DEPTH)
            .is_err_and(|e| e.kind == JsonErrorKind::DuplicateKey),
        330,
    )?;

    let lw = parse_value_in_with_policy(
        &mut arena,
        &mut scratch,
        dup_obj,
        DEFAULT_MAX_DEPTH,
        DuplicateKeyPolicy::LastWins,
    )
    .map_err(|_| 331)?;
    check(
        lw.as_object().is_some_and(|o| o.len() == 5)
            && lw.get("a").and_then(JsonValue::as_u64) == Some(99)
            && lw.get("b").and_then(JsonValue::as_u64) == Some(88),
        332,
    )?;

    let ka = parse_value_in_with_policy(
        &mut arena,
        &mut scratch,
        dup_obj,
        DEFAULT_MAX_DEPTH,
        DuplicateKeyPolicy::KeepAll,
    )
    .map_err(|_| 333)?;
    check(
        ka.as_object().is_some_and(|o| o.len() == 7)
            && ka.get("a").and_then(JsonValue::as_u64) == Some(99)
            && ka.get("b").and_then(JsonValue::as_u64) == Some(88),
        334,
    )?;

    // 4. `JsonNumber` validation + non-finite float filtering
    check(
        JsonNumber::parse("0").map(JsonNumber::as_i64) == Ok(Some(0)),
        340,
    )?;

    check(
        JsonNumber::parse("1e400").is_ok_and(|n| n.as_f64().is_none()),
        341,
    )?;

    for (idx, &bad_num) in [
        "", " 1", "1 ", "01", "-01", "+1", "-", "1.", "1e", "1e+", "1a", "NaN", "Infinity",
    ]
    .iter()
    .enumerate()
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let code = 342 + idx as i32;
        check(
            JsonNumber::parse(bad_num).is_err_and(|e| e.kind == JsonErrorKind::InvalidNumber),
            code,
        )?;
    }

    // 5. Long escaped string (> 256 bytes) in `JsonRawStr::eq_str` and exact arena allocation
    let mut long_json_raw = [const { MaybeUninit::<u8>::uninit() }; 1024];
    let mut long_target_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut long_json = ByteBuf::from_uninit_slice(&mut long_json_raw);
    let mut long_target = ByteBuf::from_uninit_slice(&mut long_target_raw);
    long_json.put_u8(b'"').map_err(|_| 360)?;
    let deep_n = if cfg!(miri) { 65 } else { 80 };

    for _ in 0..deep_n {
        let _ = long_json.put_slice(b"abc\\u0041").map_err(|_| 361)?;
        let _ = long_target.put_slice(b"abcA").map_err(|_| 362)?;
    }

    let _ = long_json.put_slice(b"\\uD83E\\uDD80\"").map_err(|_| 363)?;
    let _ = long_target.put_slice("🦀".as_bytes()).map_err(|_| 364)?;
    let target_str = core::str::from_utf8(long_target.as_bytes()).map_err(|_| 365)?;
    let mut lr = JsonReader::new(long_json.as_bytes());
    let lraw = lr.read_raw_str().map_err(|_| 366)?;
    check(lraw.unescaped_len() == target_str.len(), 367)?;
    check(lraw.eq_str(target_str), 368)?;
    check(!lraw.eq_str("different"), 369)?;
    let rem_before = arena.remaining();
    let unesc = lraw.into_str_in(&mut arena).map_err(|_| 370)?;
    let used_delta = rem_before - arena.remaining();
    check(unesc == target_str && used_delta == target_str.len(), 371)?;

    // 6. Error span/offset unification after leading whitespace (`read_i64`, `read_u64`, `read_f64`)
    let mut ri = JsonReader::new(b"   1.5");
    let ei = ri.read_i64().err().ok_or(375)?;
    check(
        ei.kind == JsonErrorKind::InvalidNumber && ei.span.offset == 3 && ei.span.len == 3,
        376,
    )?;

    let mut ru = JsonReader::new(b"   1.5");
    let eu = ru.read_u64().err().ok_or(377)?;
    check(
        eu.kind == JsonErrorKind::InvalidNumber
            && eu.span.offset == 3
            && eu.span.len == 3
            && ru.position() == ri.position(),
        378,
    )?;

    let mut ru_neg = JsonReader::new(b"  -42");
    let eu_neg = ru_neg.read_u64().err().ok_or(379)?;
    check(
        eu_neg.kind == JsonErrorKind::InvalidNumber
            && eu_neg.span.offset == 2
            && eu_neg.span.len == 3,
        380,
    )?;

    let mut rf = JsonReader::new(b"  1e400");
    let ef = rf.read_f64().err().ok_or(381)?;
    check(
        ef.kind == JsonErrorKind::NonFiniteFloat && ef.span.offset == 2 && ef.span.len == 5,
        382,
    )?;

    // 7. Large array (>4 elements -> spill & growth)
    let mut big_raw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut big_json = ByteBuf::from_uninit_slice(&mut big_raw);
    let arr_n: u64 = if cfg!(miri) { 16 } else { 80 };

    {
        let mut w = JsonWriter::new(&mut big_json);
        w.begin_array().map_err(|_| 385)?;
        for i in 0..arr_n {
            w.write_u64(i).map_err(|_| 386)?;
        }

        w.end_array().map_err(|_| 387)?;
        w.finish().map_err(|_| 388)?;
    }

    let big_dom = parse_value_in(
        &mut arena,
        &mut scratch,
        big_json.as_bytes(),
        DEFAULT_MAX_DEPTH,
    )
    .map_err(|_| 389)?;
    let arr = big_dom.as_array().ok_or(390)?;
    #[allow(clippy::cast_possible_truncation)]
    let expected_len = arr_n as usize;

    check(
        arr.len() == expected_len && arr[expected_len - 1].as_u64() == Some(arr_n - 1),
        391,
    )?;

    Ok(())
}

fn test_json_corpus_and_state_machines(
    arena: &mut Arena<'_>,
    scratch: &mut Arena<'_>,
) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut scratch = scratch.checkpoint();

    // 1. Valid RFC 8259 edge corpus
    let valid_corpus: &[&[u8]] = &[
        b"null",
        b"true",
        b"false",
        b"0",
        b"-0",
        b"-9223372036854775808",
        b"18446744073709551615",
        b"0.0",
        b"-0.0",
        b"1e0",
        b"1E+0",
        b"1e-0",
        b"3.141592653589793",
        b"1e400",
        b"\"\"",
        b"\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"",
        b"\"\\u0000\\u001f\\u007f\\u0080\\u07ff\\u0800\\uffff\"",
        b"\"\\uD800\\uDC00\\uDBFF\\uDFFF\\uD83E\\uDD80\"",
        b"[]",
        b"{}",
        b" \t\r\n { \t \"k\" : [ 1 , true , false , null , {} , [] ] } \r\n ",
    ];

    for (i, &doc) in valid_corpus.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let base = 410 + (i as i32) * 2;
        let mut r = JsonReader::new(doc);
        r.skip_value().and_then(|()| r.finish()).map_err(|_| base)?;
        let mut ac = arena.checkpoint();
        let _ =
            parse_value_in(&mut ac, &mut scratch, doc, DEFAULT_MAX_DEPTH).map_err(|_| base + 1)?;
    }

    // 2. Hostile RFC 8259 negative corpus — distinct error code per case!
    let hostile: &[(&[u8], JsonErrorKind, i32)] = &[
        (b"", JsonErrorKind::UnexpectedEof, 500),
        (b"   \t\r\n", JsonErrorKind::UnexpectedEof, 501),
        (b"n", JsonErrorKind::UnexpectedEof, 502),
        (b"nul", JsonErrorKind::UnexpectedEof, 503),
        (b"nope", JsonErrorKind::UnexpectedByte, 504),
        (b"tru", JsonErrorKind::UnexpectedEof, 505),
        (b"trux", JsonErrorKind::UnexpectedByte, 506),
        (b"fals", JsonErrorKind::UnexpectedEof, 507),
        (b"falsx", JsonErrorKind::UnexpectedByte, 508),
        (b"01", JsonErrorKind::InvalidNumber, 509),
        (b"-01", JsonErrorKind::InvalidNumber, 510),
        (b"00", JsonErrorKind::InvalidNumber, 511),
        (b"-", JsonErrorKind::UnexpectedEof, 512),
        (b"+1", JsonErrorKind::UnexpectedByte, 513),
        (b".5", JsonErrorKind::UnexpectedByte, 514),
        (b"1.", JsonErrorKind::InvalidNumber, 515),
        (b"1e", JsonErrorKind::InvalidNumber, 516),
        (b"1e+", JsonErrorKind::InvalidNumber, 517),
        (b"1e-", JsonErrorKind::InvalidNumber, 518),
        (b"NaN", JsonErrorKind::UnexpectedByte, 519),
        (b"Infinity", JsonErrorKind::UnexpectedByte, 520),
        (b"[1,]", JsonErrorKind::UnexpectedByte, 521),
        (b"[,]", JsonErrorKind::UnexpectedByte, 522),
        (b"[1 2]", JsonErrorKind::UnexpectedByte, 523),
        (b"[1", JsonErrorKind::UnexpectedEof, 524),
        (b"[}", JsonErrorKind::UnexpectedByte, 525),
        (b"{\"a\":1,}", JsonErrorKind::UnexpectedByte, 526),
        (b"{,}", JsonErrorKind::TypeMismatch, 527),
        (b"{\"a\" 1}", JsonErrorKind::UnexpectedByte, 528),
        (b"{1:2}", JsonErrorKind::TypeMismatch, 529),
        (b"{\"a\":1", JsonErrorKind::UnexpectedEof, 530),
        (b"{]", JsonErrorKind::TypeMismatch, 531),
        (b"\"raw\nnewline\"", JsonErrorKind::ControlCharInString, 532),
        (b"\"raw\ttab\"", JsonErrorKind::ControlCharInString, 533),
        (b"\"raw\x00nul\"", JsonErrorKind::ControlCharInString, 534),
        (b"\"unterminated", JsonErrorKind::UnexpectedEof, 535),
        (b"\"trail\\", JsonErrorKind::UnexpectedEof, 536),
        (b"\"\xFF\"", JsonErrorKind::InvalidUtf8, 537),
        (b"\"\\x41\"", JsonErrorKind::InvalidEscape, 538),
        (b"\"\\u123\"", JsonErrorKind::InvalidEscape, 539),
        (b"\"\\u12\"}", JsonErrorKind::InvalidEscape, 540),
        (b"\"\\uGGGG\"", JsonErrorKind::InvalidEscape, 541),
        (b"\"\\uD800\"", JsonErrorKind::InvalidSurrogate, 542),
        (b"\"\\uDC00\"", JsonErrorKind::InvalidSurrogate, 543),
        (b"\"\\uD800\\u0041\"", JsonErrorKind::InvalidSurrogate, 544),
        (b"\"\\uD800\\uD800\"", JsonErrorKind::InvalidSurrogate, 545),
        (b"\"\\uD800abc\"", JsonErrorKind::InvalidSurrogate, 546),
        (b"\"\\uD800\\uZZZZ\"", JsonErrorKind::InvalidEscape, 547),
        (b"true false", JsonErrorKind::TrailingCharacters, 548),
        (b"{}[]", JsonErrorKind::TrailingCharacters, 549),
    ];

    for &(bad, want, code) in hostile {
        let mut rd = JsonReader::new(bad);
        let res = rd.skip_value().and_then(|()| rd.finish());
        match res {
            Err(err) => check(err.kind == want, code)?,
            Ok(()) => return Err(code + 100),
        }
    }

    // 3. `JsonWriter` state machine enforcement (all misuse paths -> `InvalidWriterState`)
    let mut wraw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut wbuf = ByteBuf::from_uninit_slice(&mut wraw);
    {
        let mut w = JsonWriter::new(&mut wbuf);
        check(
            w.finish()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            650,
        )?;

        check(
            w.key("a")
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            651,
        )?;

        check(
            w.end_object()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            652,
        )?;

        check(
            w.end_array()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            653,
        )?;

        w.write_null().map_err(|_| 654)?;
        check(
            w.write_bool(true)
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            655,
        )?;

        w.finish().map_err(|_| 656)?;
    }

    wbuf.clear();
    {
        let mut w = JsonWriter::new(&mut wbuf);
        w.begin_object().map_err(|_| 660)?;
        check(
            w.write_u64(1)
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            661,
        )?;

        check(
            w.begin_array()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            662,
        )?;

        check(
            w.end_array()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            663,
        )?;

        w.key("k").map_err(|_| 664)?;
        check(
            w.key("k2")
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            665,
        )?;

        check(
            w.end_object()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            666,
        )?;

        check(
            w.finish()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            667,
        )?;

        w.begin_array().map_err(|_| 668)?;
        check(
            w.key("bad")
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            669,
        )?;

        check(
            w.end_object()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            670,
        )?;

        check(
            w.write_f64(f64::NAN)
                .is_err_and(|e| e.kind == JsonErrorKind::NonFiniteFloat),
            671,
        )?;

        check(
            w.write_f64(f64::INFINITY)
                .is_err_and(|e| e.kind == JsonErrorKind::NonFiniteFloat),
            672,
        )?;

        w.write_i64(-5).map_err(|_| 673)?;
        w.end_array().map_err(|_| 674)?;
        w.end_object().map_err(|_| 675)?;

        check(
            w.begin_object()
                .is_err_and(|e| e.kind == JsonErrorKind::InvalidWriterState),
            676,
        )?;

        w.finish().map_err(|_| 677)?;
    }

    check(wbuf.as_bytes() == br#"{"k":[-5]}"#, 678)?;

    // 4. `JsonReader` mismatched containers + unclosed `finish()` (no panics!)
    let mut rm = JsonReader::new(b"[1,2]");
    check(
        rm.next_object_key()
            .is_err_and(|e| e.kind == JsonErrorKind::TypeMismatch),
        680,
    )?;

    check(
        rm.next_array_item()
            .is_err_and(|e| e.kind == JsonErrorKind::TypeMismatch),
        681,
    )?;

    rm.begin_array().map_err(|_| 682)?;
    check(
        rm.next_object_key()
            .is_err_and(|e| e.kind == JsonErrorKind::TypeMismatch),
        683,
    )?;

    check(
        rm.finish()
            .is_err_and(|e| e.kind == JsonErrorKind::UnexpectedEof),
        684,
    )?;

    let mut ro = JsonReader::new(br#"{"a":1}"#);
    ro.begin_object().map_err(|_| 685)?;
    check(
        ro.next_array_item()
            .is_err_and(|e| e.kind == JsonErrorKind::TypeMismatch),
        686,
    )?;

    check(
        ro.finish()
            .is_err_and(|e| e.kind == JsonErrorKind::UnexpectedEof),
        687,
    )?;

    // Exceeding `MAX_ALLOWED_DEPTH` rejected explicitly (no silent clamping)
    check(
        JsonReader::with_max_depth(b"1", MAX_ALLOWED_DEPTH + 1)
            .is_err_and(|e| e.kind == JsonErrorKind::MaxDepthExceeded),
        690,
    )?;

    check(
        JsonWriter::with_max_depth(&mut wbuf, MAX_ALLOWED_DEPTH + 1)
            .is_err_and(|e| e.kind == JsonErrorKind::MaxDepthExceeded),
        691,
    )?;

    check(
        parse_value_in(&mut arena, &mut scratch, b"1", MAX_ALLOWED_DEPTH + 1)
            .is_err_and(|e| e.kind == JsonErrorKind::MaxDepthExceeded),
        692,
    )?;

    check(
        from_bytes_with_max_depth::<u64>(b"1", MAX_ALLOWED_DEPTH + 1)
            .is_err_and(|e| e.kind == JsonErrorKind::MaxDepthExceeded),
        693,
    )?;

    Ok(())
}

fn test_json_depth_boundaries(arena: &mut Arena<'_>, scratch: &mut Arena<'_>) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut scratch = scratch.checkpoint();

    let mut doc_raw = [const { MaybeUninit::<u8>::uninit() }; 1024];
    let mut w_raw = [const { MaybeUninit::<u8>::uninit() }; 1024];

    // Exact depth == max_depth succeeds, depth == max_depth + 1 fails for reader, writer, DOM
    #[cfg(miri)]
    let dom_max_tested: usize = 8;
    #[cfg(not(miri))]
    let dom_max_tested: usize = MAX_ALLOWED_DEPTH;

    #[cfg(miri)]
    let limits: &[usize] = &[0, 1, 8];
    #[cfg(not(miri))]
    let limits: &[usize] = &[0, 1, 4, 64, 128, MAX_ALLOWED_DEPTH];

    for &limit in limits {
        // Build `[[...1...]]` of depth `limit` using `JsonWriter::with_max_depth`
        let mut doc = ByteBuf::from_uninit_slice(&mut doc_raw);
        {
            let mut w = JsonWriter::with_max_depth(&mut doc, limit).map_err(|_| 702)?;
            for _ in 0..limit {
                w.begin_array().map_err(|_| 703)?;
            }

            w.write_u64(1).map_err(|_| 704)?;
            for _ in 0..limit {
                w.end_array().map_err(|_| 705)?;
            }

            w.finish().map_err(|_| 706)?;
        }

        // Reader at exact limit: OK
        let mut r = JsonReader::with_max_depth(doc.as_bytes(), limit).map_err(|_| 707)?;
        r.skip_value().and_then(|()| r.finish()).map_err(|_| 708)?;

        // DOM at exact limit: OK
        if limit <= dom_max_tested {
            let mut ac = arena.checkpoint();
            let _ =
                parse_value_in(&mut ac, &mut scratch, doc.as_bytes(), limit).map_err(|_| 709)?;
        }

        // Writer at limit + 1: MaxDepthExceeded
        let mut wbuf = ByteBuf::from_uninit_slice(&mut w_raw);
        {
            let mut w = JsonWriter::with_max_depth(&mut wbuf, limit).map_err(|_| 710)?;
            for _ in 0..limit {
                w.begin_array().map_err(|_| 711)?;
            }

            check(
                w.begin_array()
                    .is_err_and(|e| e.kind == JsonErrorKind::MaxDepthExceeded),
                712,
            )?;
        }

        // Build depth `limit + 1` raw bytes for reader + DOM rejection
        wbuf.clear();
        for _ in 0..=limit {
            wbuf.put_u8(b'[').map_err(|_| 713)?;
        }

        wbuf.put_u8(b'1').map_err(|_| 714)?;
        for _ in 0..=limit {
            wbuf.put_u8(b']').map_err(|_| 715)?;
        }

        let mut r2 = JsonReader::with_max_depth(wbuf.as_bytes(), limit).map_err(|_| 716)?;
        check(
            r2.skip_value()
                .is_err_and(|e| e.kind == JsonErrorKind::MaxDepthExceeded),
            717,
        )?;

        if limit <= dom_max_tested {
            let mut ac = arena.checkpoint();
            check(
                parse_value_in(&mut ac, &mut scratch, wbuf.as_bytes(), limit)
                    .is_err_and(|e| e.kind == JsonErrorKind::MaxDepthExceeded),
                718,
            )?;
        }
    }

    Ok(())
}

fn gen_random_json(
    rng: &mut Rng,
    w: &mut JsonWriter<'_, '_>,
    depth: usize,
    max_depth: usize,
    max_branch: usize,
) -> Result<(), i32> {
    let choice = if depth >= max_depth {
        rng.next_range(5)
    } else {
        rng.next_range(7)
    };

    match choice {
        0 => w.write_null().map_err(|_| 800),
        1 => w.write_bool((rng.next_u8() & 1) != 0).map_err(|_| 801),
        2 => {
            #[allow(clippy::cast_possible_wrap)]
            let v = (rng.next_u64() as i64) >> (rng.next_range(48) + 1);
            w.write_i64(v).map_err(|_| 802)
        }
        3 => {
            let v = rng.next_u64() >> rng.next_range(48);
            w.write_u64(v).map_err(|_| 803)
        }
        4 => {
            let samples = ["", "abc", "a\"b\\c\n\t", "🦀", "\x01\x1f", "key/val"];
            let s = samples[rng.next_range(samples.len())];
            w.write_str(s).map_err(|_| 804)
        }
        5 => {
            w.begin_array().map_err(|_| 805)?;
            let n = rng.next_range(max_branch);
            for _ in 0..n {
                gen_random_json(rng, w, depth + 1, max_depth, max_branch)?;
            }

            w.end_array().map_err(|_| 806)
        }
        _ => {
            w.begin_object().map_err(|_| 807)?;
            let keys = ["k0", "k1", "k2", "k3", "k4", "k\"5", "k\n6"];
            let n = rng.next_range(max_branch);

            for k in keys.iter().take(n) {
                w.key(k).map_err(|_| 808)?;
                gen_random_json(rng, w, depth + 1, max_depth, max_branch)?;
            }

            w.end_object().map_err(|_| 809)
        }
    }
}

fn test_differential_and_properties(
    arena: &mut Arena<'_>,
    scratch: &mut Arena<'_>,
) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut scratch = scratch.checkpoint();
    let mut rng = Rng::new(0xC0DE_5EED_CAFE_BABE);

    #[cfg(miri)]
    let (prop_iters, max_src_len, gen_depth, gen_branch) = (2usize, 16usize, 2usize, 2usize);
    #[cfg(not(miri))]
    let (prop_iters, max_src_len, gen_depth, gen_branch) = (256usize, 96usize, 4usize, 6usize);

    // 1. Randomized round-trip properties for hex, base64, percent, varint
    let mut src_buf = [0u8; 96];
    let mut raw1 = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut raw2 = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut enc = ByteBuf::from_uninit_slice(&mut raw1);
    let mut dec = ByteBuf::from_uninit_slice(&mut raw2);

    let b64_cfgs = [
        base64::STANDARD,
        base64::STANDARD_NO_PAD,
        base64::URL_SAFE,
        base64::URL_SAFE_NO_PAD,
    ];

    let pct_sets = [
        percent::COMPONENT,
        percent::PATH_SEGMENT,
        percent::PATH,
        percent::QUERY,
        percent::QUERY_VALUE,
    ];

    for _ in 0..prop_iters {
        let len = rng.next_range(max_src_len + 1);
        for b in &mut src_buf[..len] {
            *b = rng.next_u8();
        }

        let src = &src_buf[..len];

        // Hex lower & upper
        enc.clear();
        dec.clear();
        let hl = hex::encode_lower(src, &mut enc).map_err(|_| 820)?;
        check(hex::encoded_len(len) == Some(hl), 821)?;
        let hd = hex::decode(enc.as_bytes(), &mut dec).map_err(|_| 822)?;
        check(hd == len && dec.as_bytes() == src, 823)?;

        enc.clear();
        dec.clear();
        let _ = hex::encode_upper(src, &mut enc).map_err(|_| 824)?;
        let _ = hex::decode(enc.as_bytes(), &mut dec).map_err(|_| 825)?;
        check(dec.as_bytes() == src, 826)?;

        // Base64 (all 4 configs)
        for cfg in b64_cfgs {
            enc.clear();
            dec.clear();
            let el = cfg.encode(src, &mut enc).map_err(|_| 827)?;
            check(cfg.encoded_len(len) == Some(el), 828)?;
            check(cfg.decoded_len_upper_bound(el) >= len, 829)?;
            let dl = cfg.decode(enc.as_bytes(), &mut dec).map_err(|_| 830)?;
            check(dl == len && dec.as_bytes() == src, 831)?;
        }

        // Percent (all sets + form)
        for set in pct_sets {
            enc.clear();
            dec.clear();
            let _ = percent::encode(src, set, &mut enc).map_err(|_| 832)?;
            let _ = percent::decode(enc.as_bytes(), &mut dec).map_err(|_| 833)?;
            check(dec.as_bytes() == src, 834)?;
        }

        enc.clear();
        dec.clear();
        let _ = percent::encode_form(src, &mut enc).map_err(|_| 835)?;
        let _ = percent::decode_form(enc.as_bytes(), &mut dec).map_err(|_| 836)?;
        check(dec.as_bytes() == src, 837)?;

        // Varints
        let shift = rng.next_range(64);
        let uv = rng.next_u64() >> shift;
        enc.clear();
        let nu = encode_uleb128(uv, &mut enc).map_err(|_| 838)?;
        check(decode_uleb128(enc.as_bytes()) == Ok((uv, nu)), 839)?;

        enc.clear();
        let np = encode_prefix_varint(uv, &mut enc).map_err(|_| 840)?;
        check(decode_prefix_varint(enc.as_bytes()) == Ok((uv, np)), 841)?;

        #[allow(clippy::cast_possible_wrap)]
        let iv = (rng.next_u64() as i64) >> shift;
        enc.clear();
        let ns = encode_sleb128(iv, &mut enc).map_err(|_| 842)?;
        check(decode_sleb128(enc.as_bytes()) == Ok((iv, ns)), 843)?;
        check(zigzag_decode_i64(zigzag_encode_i64(iv)) == iv, 844)?;
    }

    // 2. JSON Writer -> Reader + DOM idempotence + Differential fuzz (`skip_value` vs `parse_value_in`)
    let mut jraw1 = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut jraw2 = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut mut_buf = [0u8; 2048];

    for _ in 0..prop_iters {
        let mut jb1 = ByteBuf::from_uninit_slice(&mut jraw1);
        {
            let mut w = JsonWriter::new(&mut jb1);
            gen_random_json(&mut rng, &mut w, 0, gen_depth, gen_branch)?;
            w.finish().map_err(|_| 850)?;
        }

        let bytes = jb1.as_bytes();

        // `skip_value` + DOM round-trip idempotence
        let mut r = JsonReader::new(bytes);
        r.skip_value().and_then(|()| r.finish()).map_err(|_| 851)?;

        let mut ac = arena.checkpoint();
        let dom1 =
            parse_value_in(&mut ac, &mut scratch, bytes, DEFAULT_MAX_DEPTH).map_err(|_| 852)?;
        let mut jb2 = ByteBuf::from_uninit_slice(&mut jraw2);

        {
            let mut w = JsonWriter::new(&mut jb2);
            dom1.write_to(&mut w).map_err(|_| 853)?;
            w.finish().map_err(|_| 854)?;
        }

        check(jb2.as_bytes() == bytes, 855)?;
        let dom2 = parse_value_in(&mut ac, &mut scratch, jb2.as_bytes(), DEFAULT_MAX_DEPTH)
            .map_err(|_| 856)?;
        check(dom1 == dom2, 857)?;

        // Mutate generated JSON and verify `skip_value` == `parse_value_in_with_policy(KeepAll)`
        let n = bytes.len();
        mut_buf[..n].copy_from_slice(bytes);
        let mutations = 1 + rng.next_range(3);
        let mut cur_len = n;

        for _ in 0..mutations {
            if cur_len == 0 {
                break;
            }

            match rng.next_range(3) {
                0 => {
                    let pos = rng.next_range(cur_len);
                    let specials = b"\"\\{}[],: \n01-e.+uD8\x00\xFF";
                    mut_buf[pos] = specials[rng.next_range(specials.len())];
                }
                1 => {
                    // Truncate
                    cur_len = rng.next_range(cur_len);
                }
                _ => {
                    let pos = rng.next_range(cur_len);
                    mut_buf[pos] = rng.next_u8();
                }
            }
        }

        let mutated = &mut_buf[..cur_len];
        let mut rd = JsonReader::new(mutated);
        let skip_ok = rd.skip_value().and_then(|()| rd.finish()).is_ok();
        let mut ac2 = arena.checkpoint();
        let dom_ok = parse_value_in_with_policy(
            &mut ac2,
            &mut scratch,
            mutated,
            DEFAULT_MAX_DEPTH,
            DuplicateKeyPolicy::KeepAll,
        )
        .is_ok();
        check(skip_ok == dom_ok, 860)?;
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
struct CsvTrade {
    id: u64,
    symbol: InlineStr<16>,
    price: f64,
    active: bool,
    note: Option<InlineStr<32>>,
}

csv_row!(CsvTrade {
    id: u64,
    symbol: InlineStr<16>,
    price: f64,
    active: bool,
    note: Option<InlineStr<32>>,
});

#[derive(Debug, Clone, PartialEq)]
struct CborPacket {
    id: u64,
    delta: i64,
    name: InlineStr<32>,
    ratio: f64,
    flag: bool,
    opt: Option<u32>,
}

cbor_struct!(CborPacket {
    id: u64,
    delta: i64,
    name: InlineStr<32> => "n",
    ratio: f64,
    flag: bool,
    opt: Option<u32>,
});

#[derive(Debug, Clone, PartialEq)]
struct TomlSub {
    port: u32,
    tls: bool,
}

toml_struct!(TomlSub {
    port: u32,
    tls: bool,
});

#[derive(Debug, Clone, PartialEq)]
struct TomlCfg {
    title: InlineStr<32>,
    workers: u64,
    ratio: f64,
    enabled: bool,
    server: TomlSub,
    note: Option<InlineStr<32>>,
}

toml_struct!(TomlCfg {
    title: InlineStr<32>,
    workers: u64,
    ratio: f64,
    enabled: bool,
    server: TomlSub,
    note: Option<InlineStr<32>>,
});

#[derive(Debug, Clone, PartialEq)]
struct YamlSub {
    host: InlineStr<32>,
    port: u32,
}

yaml_struct!(YamlSub {
    host: InlineStr<32>,
    port: u32,
});

#[derive(Debug, Clone, PartialEq)]
struct YamlCfg {
    service: InlineStr<32>,
    replicas: u64,
    ratio: f64,
    debug: bool,
    endpoint: YamlSub,
    tag: Option<InlineStr<16>>,
}

yaml_struct!(YamlCfg {
    service: InlineStr<32> => "svc",
    replicas: u64,
    ratio: f64,
    debug: bool,
    endpoint: YamlSub,
    tag: Option<InlineStr<16>>,
});

fn test_base32_base58_base62() -> Result<(), i32> {
    let mut raw1 = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut raw2 = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut enc = ByteBuf::from_uninit_slice(&mut raw1);
    let mut dec = ByteBuf::from_uninit_slice(&mut raw2);

    // 1. RFC 4648 §10 Base32 Standard & Base32Hex test vectors
    let rfc_std: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"f", b"MY======"),
        (b"fo", b"MZXQ===="),
        (b"foo", b"MZXW6==="),
        (b"foob", b"MZXW6YQ="),
        (b"fooba", b"MZXW6YTB"),
        (b"foobar", b"MZXW6YTBOI======"),
    ];

    let rfc_hex: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"f", b"CO======"),
        (b"fo", b"CPNG===="),
        (b"foo", b"CPNMU==="),
        (b"foob", b"CPNMUOG="),
        (b"fooba", b"CPNMUOJ1"),
        (b"foobar", b"CPNMUOJ1E8======"),
    ];

    for (&(plain, exp_std), &(_, exp_hex)) in rfc_std.iter().zip(rfc_hex.iter()) {
        for &(cfg, expected) in &[
            (base32::RFC4648, Some(exp_std)),
            (base32::RFC4648_NO_PAD, None),
            (base32::RFC4648_HEX, Some(exp_hex)),
            (base32::RFC4648_HEX_NO_PAD, None),
            (base32::CROCKFORD, None),
        ] {
            enc.clear();
            dec.clear();
            let elen = cfg.encode(plain, &mut enc).map_err(|_| 1000)?;
            check(cfg.encoded_len(plain.len()) == Some(elen), 1001)?;
            check(cfg.decoded_len_upper_bound(elen) >= plain.len(), 1002)?;
            if let Some(exp) = expected {
                check(enc.as_bytes() == exp, 1003)?;
            }

            let dlen = cfg.decode(enc.as_bytes(), &mut dec).map_err(|_| 1004)?;
            check(dlen == plain.len() && dec.as_bytes() == plain, 1005)?;
        }
    }

    // Crockford normalization: case-insensitive, I/i/L/l -> 1, O/o -> 0, hyphens ignored
    enc.clear();
    let _ = base32::CROCKFORD
        .encode(b"\x08\x42\x10\x84\x21", &mut enc)
        .map_err(|_| 1006)?;
    dec.clear();
    let _ = base32::CROCKFORD
        .decode(b"1010-1010", &mut dec)
        .map_err(|_| 1007)?;
    let mut dec2_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut dec2 = ByteBuf::from_uninit_slice(&mut dec2_raw);
    let _ = base32::CROCKFORD
        .decode(b"iOlO-Io1o", &mut dec2)
        .map_err(|_| 1008)?;
    check(dec.as_bytes() == dec2.as_bytes() && dec.len() == 5, 1009)?;

    check(
        base32::CROCKFORD.decode(b"MY======", &mut dec) == Err(Base32Error::InvalidPadding),
        1010,
    )?;

    // Non-canonical trailing bits rejection (e.g. "MZ======" has trailing bit 1 set)
    dec.clear();
    check(
        base32::RFC4648.decode(b"MZ======", &mut dec) == Err(Base32Error::NonCanonicalTrailingBits),
        1011,
    )?;

    check(
        base32::RFC4648_NO_PAD.decode(b"MZ", &mut dec)
            == Err(Base32Error::NonCanonicalTrailingBits),
        1012,
    )?;

    check(
        base32::RFC4648.decode(b"MZXR====", &mut dec) == Err(Base32Error::NonCanonicalTrailingBits),
        1013,
    )?;

    check(
        base32::RFC4648_NO_PAD.decode(b"A", &mut dec) == Err(Base32Error::InvalidLength),
        1014,
    )?;

    check(
        base32::RFC4648_NO_PAD.decode(b"AAA", &mut dec) == Err(Base32Error::InvalidLength),
        1015,
    )?;

    check(
        base32::RFC4648_NO_PAD.decode(b"AAAAAA", &mut dec) == Err(Base32Error::InvalidLength),
        1016,
    )?;

    check(
        base32::RFC4648.decode(b"MY===!===", &mut dec) == Err(Base32Error::InvalidLength),
        1017,
    )?;

    check(
        base32::RFC4648.decode(b"MZXW6!==", &mut dec) == Err(Base32Error::InvalidPadding),
        1018,
    )?;

    check(
        base32::RFC4648.decode(b"MZXW!===", &mut dec)
            == Err(Base32Error::InvalidChar { offset: 4 }),
        1019,
    )?;

    // 2. Base58 Bitcoin & Ripple official test vectors
    let b58_btc: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"\x00", b"1"),
        (b"\x00\x00\x00", b"111"),
        (b"Hello World!", b"2NEpo7TZRRrLZSi2U"),
        (
            b"The quick brown fox jumps over the lazy dog.",
            b"USm3fpXnKG5EUBx2ndxBDMPVciP5hGey2Jh4NDv6gmeo1LkMeiKrLJUUBk6Z",
        ),
        (b"\x00\x00\x28\x7f\xb4\xcd", b"11233QC4"),
    ];

    for &(plain, expected) in b58_btc {
        enc.clear();
        dec.clear();
        let n = base58::BITCOIN.encode(plain, &mut enc).map_err(|_| 1020)?;
        check(n == expected.len() && enc.as_bytes() == expected, 1021)?;
        let d = base58::BITCOIN
            .decode(enc.as_bytes(), &mut dec)
            .map_err(|_| 1022)?;
        check(d == plain.len() && dec.as_bytes() == plain, 1023)?;

        // Ripple alphabet round-trip
        enc.clear();
        dec.clear();
        let _ = base58::RIPPLE.encode(plain, &mut enc).map_err(|_| 1024)?;
        let d2 = base58::RIPPLE
            .decode(enc.as_bytes(), &mut dec)
            .map_err(|_| 1025)?;
        check(d2 == plain.len() && dec.as_bytes() == plain, 1026)?;
    }

    // Bitcoin '0', 'O', 'I', 'l' are invalid
    check(
        base58::BITCOIN.decode(b"1230", &mut dec) == Err(Base58Error::InvalidChar { offset: 3 }),
        1027,
    )?;

    check(
        base58::BITCOIN.decode(b"1O2", &mut dec) == Err(Base58Error::InvalidChar { offset: 1 }),
        1028,
    )?;

    // 3. Base62 u64, u128, and byte slices
    for &v in &[0u64, 1, 9, 10, 35, 36, 61, 62, 63, 3843, 3844, u64::MAX] {
        enc.clear();
        let n = base62::encode_u64(v, &mut enc).map_err(|_| 1030)?;
        check(n == enc.len(), 1031)?;
        let got = base62::decode_u64(enc.as_bytes()).map_err(|_| 1032)?;
        check(got == v, 1033)?;
    }

    check(
        base62::decode_u64(b"ZZZZZZZZZZZZ") == Err(Base62Error::Overflow),
        1034,
    )?;

    check(base62::decode_u64(b"") == Err(Base62Error::Empty), 1035)?;
    check(
        base62::decode_u64(b"12!3") == Err(Base62Error::InvalidChar { offset: 2 }),
        1036,
    )?;

    for &v in &[0u128, 1, 61, 62, u128::from(u64::MAX), u128::MAX] {
        enc.clear();
        let _ = base62::encode_u128(v, &mut enc).map_err(|_| 1037)?;
        let got = base62::decode_u128(enc.as_bytes()).map_err(|_| 1038)?;
        check(got == v, 1039)?;
    }

    check(
        base62::decode_u128(b"ZZZZZZZZZZZZZZZZZZZZZZZZ") == Err(Base62Error::Overflow),
        1040,
    )?;

    // Random byte-slice round-trips for Base32, Base58, Base62
    let mut rng = Rng::new(0xB325_8620);
    let rounds = if cfg!(miri) { 12 } else { 64 };
    for _ in 0..rounds {
        let len = rng.next_range(48);
        let mut msg = [0u8; 48];
        for b in &mut msg[..len] {
            *b = rng.next_u8();
        }

        let s = &msg[..len];
        for cfg in [base32::RFC4648, base32::CROCKFORD] {
            enc.clear();
            dec.clear();
            let _ = cfg.encode(s, &mut enc).map_err(|_| 1041)?;
            let _ = cfg.decode(enc.as_bytes(), &mut dec).map_err(|_| 1042)?;
            check(dec.as_bytes() == s, 1043)?;
        }

        enc.clear();
        dec.clear();
        let _ = base58::BITCOIN.encode(s, &mut enc).map_err(|_| 1044)?;
        let _ = base58::BITCOIN
            .decode(enc.as_bytes(), &mut dec)
            .map_err(|_| 1045)?;
        check(dec.as_bytes() == s, 1046)?;

        enc.clear();
        dec.clear();
        let _ = base62::encode_bytes(s, &mut enc).map_err(|_| 1047)?;
        let _ = base62::decode_bytes(enc.as_bytes(), &mut dec).map_err(|_| 1048)?;
        check(dec.as_bytes() == s, 1049)?;
    }

    Ok(())
}

fn test_csv_rfc4180(arena: &mut Arena<'_>, scratch: &mut Arena<'_>) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut scratch = scratch.checkpoint();

    // 1. RFC 4180 edge cases: quoted commas, doubled quotes, embedded CRLF, trailing empty field
    let sample = b"a,\"b,c\",\"d\"\"e\",\"line1\r\nline2\",\r\n1,2,3,4,5\n";
    let mut r = CsvReader::new(sample);
    check(r.next_row().map_err(|_| 1199)?, 1200)?;
    let f0 = r.next_field().map_err(|_| 1201)?.ok_or(1202)?;
    let f1 = r.next_field().map_err(|_| 1203)?.ok_or(1204)?;
    let f2 = r.next_field().map_err(|_| 1205)?.ok_or(1206)?;
    let f3 = r.next_field().map_err(|_| 1207)?.ok_or(1208)?;
    let f4 = r.next_field().map_err(|_| 1209)?.ok_or(1210)?;
    check(r.next_field().map_err(|_| 1211)?.is_none(), 1212)?;
    check(f0.as_unescaped() == Some("a"), 1213)?;
    check(f1.as_unescaped() == Some("b,c"), 1214)?;
    let mut f2_raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut f2_buf = ByteBuf::from_uninit_slice(&mut f2_raw);
    let _ = f2.unescape_into(&mut f2_buf).map_err(|_| 1215)?;

    check(
        f2.as_unescaped().is_none() && f2_buf.as_bytes() == b"d\"e",
        1216,
    )?;

    check(f3.as_unescaped() == Some("line1\r\nline2"), 1217)?;
    check(f4.as_unescaped() == Some(""), 1218)?;

    // Layer B CsvTable
    let table = csv::parse_table_in(&mut arena, &mut scratch, sample, CsvConfig::RFC4180, false)
        .map_err(|_| 1219)?;
    check(table.row_count() == 2, 1220)?;
    check(table.get(0, 2) == Some("d\"e"), 1221)?;
    check(table.get(0, 4) == Some(""), 1222)?;
    check(table.get(1, 4) == Some("5"), 1223)?;

    // Rejections: unclosed quote, unexpected quote, column mismatch
    check(
        csv::parse_table_in(
            &mut arena,
            &mut scratch,
            b"a,\"unclosed",
            CsvConfig::RFC4180,
            false,
        )
        .is_err_and(|e| e.kind == CsvErrorKind::UnclosedQuote),
        1224,
    )?;

    check(
        csv::parse_table_in(
            &mut arena,
            &mut scratch,
            b"a,b\"c,d\n",
            CsvConfig::RFC4180,
            false,
        )
        .is_err_and(|e| e.kind == CsvErrorKind::UnexpectedQuote),
        1225,
    )?;

    check(
        csv::parse_table_in(
            &mut arena,
            &mut scratch,
            b"a,b\n1,2,3\n",
            CsvConfig::RFC4180,
            false,
        )
        .is_err_and(|e| e.kind == CsvErrorKind::ColumnCountMismatch),
        1226,
    )?;

    // Layer C `csv_row!` round-trip with quoting & Option<T>
    let t1 = CsvTrade {
        id: 77,
        symbol: InlineStr::try_from_str("BTC,USD").map_err(|_| 1230)?,
        price: 94_125.5,
        active: true,
        note: Some(InlineStr::try_from_str("say \"hi\"").map_err(|_| 1231)?),
    };

    let t2 = CsvTrade {
        id: 78,
        symbol: InlineStr::try_from_str("ETH").map_err(|_| 1232)?,
        price: 3100.25,
        active: false,
        note: None,
    };

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    {
        let mut w = CsvWriter::new(&mut buf);
        csv::CsvEncodeRow::csv_encode_row(&t1, &mut w).map_err(|_| 1233)?;
        csv::CsvEncodeRow::csv_encode_row(&t2, &mut w).map_err(|_| 1234)?;
    }

    let mut rr = CsvReader::new(buf.as_bytes());
    check(rr.next_row().map_err(|_| 1234)?, 1235)?;
    let got1: CsvTrade = csv::CsvDecodeRow::csv_decode_row(&mut rr).map_err(|_| 1236)?;
    check(got1 == t1, 1237)?;
    check(rr.next_row().map_err(|_| 1237)?, 1238)?;
    let got2: CsvTrade = csv::CsvDecodeRow::csv_decode_row(&mut rr).map_err(|_| 1239)?;
    check(got2 == t2, 1240)?;
    check(!rr.next_row().map_err(|_| 1240)?, 1241)?;

    // TSV custom delimiter + header lookup
    let tsv = b"x\ty\tz\n1\t2\t3\n";
    let tsv_tbl = csv::parse_table_in(&mut arena, &mut scratch, tsv, CsvConfig::TSV, true)
        .map_err(|_| 1242)?;
    check(
        tsv_tbl.row_count() == 1 && tsv_tbl.get_by_header(0, "z") == Some("3"),
        1243,
    )?;

    Ok(())
}

fn test_cbor_rfc8949(arena: &mut Arena<'_>, scratch: &mut Arena<'_>) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut scratch = scratch.checkpoint();
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);

    // 1. Official RFC 8949 Appendix A integer vectors
    let u_vecs: &[(u64, &[u8])] = &[
        (0, &[0x00]),
        (1, &[0x01]),
        (10, &[0x0a]),
        (23, &[0x17]),
        (24, &[0x18, 0x18]),
        (25, &[0x18, 0x19]),
        (100, &[0x18, 0x64]),
        (1000, &[0x19, 0x03, 0xe8]),
        (1_000_000, &[0x1a, 0x00, 0x0f, 0x42, 0x40]),
        (
            1_000_000_000_000,
            &[0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00],
        ),
        (
            u64::MAX,
            &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];

    for &(val, wire) in u_vecs {
        out.clear();
        CborWriter::new(&mut out).write_u64(val).map_err(|_| 1300)?;
        check(out.as_bytes() == wire, 1301)?;
        let mut r = CborReader::with_options(wire, CborOptions::DETERMINISTIC);
        check(r.read_u64().map_err(|_| 1302)? == val, 1303)?;
        r.finish().map_err(|_| 1304)?;
    }

    let i_vecs: &[(i64, &[u8])] = &[
        (-1, &[0x20]),
        (-10, &[0x29]),
        (-100, &[0x38, 0x63]),
        (-1000, &[0x39, 0x03, 0xe7]),
        (
            i64::MIN,
            &[0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];

    for &(val, wire) in i_vecs {
        out.clear();
        CborWriter::new(&mut out).write_i64(val).map_err(|_| 1305)?;
        check(out.as_bytes() == wire, 1306)?;
        let mut r = CborReader::with_options(wire, CborOptions::DETERMINISTIC);
        check(r.read_i64().map_err(|_| 1307)? == val, 1308)?;
        r.finish().map_err(|_| 1309)?;
    }

    // -2^64 (Negative(u64::MAX)) via read_i128 and DOM
    let neg_max = &[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let mut r_neg = CborReader::new(neg_max);
    check(
        r_neg.read_i128().map_err(|_| 1310)? == -18_446_744_073_709_551_616i128,
        1311,
    )?;

    // 2. Official RFC 8949 Appendix A IEEE 754 binary16/32/64 float vectors & preferred encoding
    let f16_vecs: &[(u16, f64)] = &[
        (0x0000, 0.0),
        (0x8000, -0.0),
        (0x3c00, 1.0),
        (0x3e00, 1.5),
        (0x7bff, 65_504.0),
        (0x0001, 5.960_464_477_539_063e-8),
        (0x0400, 0.000_061_035_156_25),
        (0xc400, -4.0),
        (0x7c00, f64::INFINITY),
        (0xfc00, f64::NEG_INFINITY),
    ];

    for &(bits16, val) in f16_vecs {
        let got = cbor::f16_to_f64(bits16);
        check(got.to_bits() == val.to_bits(), 1312)?;
        check(cbor::f64_to_f16_exact(val) == Some(bits16), 1313)?;
        out.clear();
        CborWriter::new(&mut out)
            .write_f64_preferred(val)
            .map_err(|_| 1314)?;
        let [hi, lo] = bits16.to_be_bytes();
        let expected_wire = [0xf9, hi, lo];
        check(out.as_bytes() == expected_wire, 1315)?;
        let mut r = CborReader::with_options(out.as_bytes(), CborOptions::DETERMINISTIC);

        check(
            r.read_f64().map_err(|_| 1316)?.to_bits() == val.to_bits(),
            1317,
        )?;
    }

    check(cbor::f16_to_f64(0x7e00).is_nan(), 1318)?;
    out.clear();
    CborWriter::new(&mut out)
        .write_f64_preferred(100_000.0)
        .map_err(|_| 1319)?;
    check(out.as_bytes() == [0xfa, 0x47, 0xc3, 0x50, 0x00], 1320)?;
    out.clear();
    CborWriter::new(&mut out)
        .write_f64_preferred(1.1)
        .map_err(|_| 1321)?;

    check(
        out.as_bytes() == [0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a],
        1322,
    )?;

    // 3. Indefinite-length byte string, text string, array, map + tags
    let indef_bytes = &[0x5f, 0x42, 0x01, 0x02, 0x43, 0x03, 0x04, 0x05, 0xff];
    let val_indef_b =
        cbor::parse_value_in(&mut arena, &mut scratch, indef_bytes, CborOptions::DEFAULT)
            .map_err(|_| 1325)?;
    check(val_indef_b == CborValue::Bytes(&[1, 2, 3, 4, 5]), 1326)?;

    let indef_text = &[
        0x7f, 0x65, b's', b't', b'r', b'e', b'a', 0x64, b'm', b'i', b'n', b'g', 0xff,
    ];

    let val_indef_t =
        cbor::parse_value_in(&mut arena, &mut scratch, indef_text, CborOptions::DEFAULT)
            .map_err(|_| 1327)?;
    check(val_indef_t == CborValue::Text("streaming"), 1328)?;

    let indef_arr = &[0x9f, 0x01, 0x9f, 0x02, 0x03, 0xff, 0x82, 0x04, 0x05, 0xff];
    let val_indef_a =
        cbor::parse_value_in(&mut arena, &mut scratch, indef_arr, CborOptions::DEFAULT)
            .map_err(|_| 1329)?;
    check(val_indef_a.as_array().is_some_and(|a| a.len() == 3), 1330)?;

    // Deterministic mode rejections (non-canonical int, indefinite, unsorted map keys)
    check(
        cbor::parse_value_in(
            &mut arena,
            &mut scratch,
            &[0x18, 0x00],
            CborOptions::DETERMINISTIC,
        )
        .is_err_and(|e| e.kind == CborErrorKind::NonCanonical),
        1331,
    )?;

    check(
        cbor::parse_value_in(
            &mut arena,
            &mut scratch,
            indef_arr,
            CborOptions::DETERMINISTIC,
        )
        .is_err_and(|e| e.kind == CborErrorKind::IndefiniteNotAllowed),
        1332,
    )?;

    // Unsorted map {2: 0, 1: 0} -> rejected in deterministic mode, accepted in default
    let unsorted_map = &[0xa2, 0x02, 0x00, 0x01, 0x00];
    check(
        cbor::parse_value_in(
            &mut arena,
            &mut scratch,
            unsorted_map,
            CborOptions::DETERMINISTIC,
        )
        .is_err_and(|e| e.kind == CborErrorKind::NonCanonical),
        1333,
    )?;

    let parsed_u =
        cbor::parse_value_in(&mut arena, &mut scratch, unsorted_map, CborOptions::DEFAULT)
            .map_err(|_| 1334)?;
    out.clear();
    cbor::write_value_deterministic(&parsed_u, &mut out, &mut scratch).map_err(|_| 1335)?;
    check(out.as_bytes() == [0xa2, 0x01, 0x00, 0x02, 0x00], 1336)?;

    // 4. Layer C `cbor_struct!` round-trip + Layer B DOM equivalence
    let pkt = CborPacket {
        id: 42_000,
        delta: -999,
        name: InlineStr::try_from_str("hello-cbor").map_err(|_| 1340)?,
        ratio: 1.5,
        flag: true,
        opt: Some(7),
    };

    out.clear();
    cbor::to_byte_buf(&pkt, &mut out).map_err(|_| 1341)?;
    let got_pkt: CborPacket = cbor::from_bytes(out.as_bytes()).map_err(|_| 1342)?;
    check(got_pkt == pkt, 1343)?;
    let dom = cbor::parse_value_in(
        &mut arena,
        &mut scratch,
        out.as_bytes(),
        CborOptions::DEFAULT,
    )
    .map_err(|_| 1344)?;

    check(
        dom.get_text("n").and_then(CborValue::as_str) == Some("hello-cbor"),
        1345,
    )?;

    check(
        dom.get_text("delta").and_then(CborValue::as_i64) == Some(-999),
        1346,
    )?;

    // Mutation differential test: Layer A skip_value vs Layer B parse_value_in
    let mut rng = Rng::new(0xCB04_2026);
    let fuzz_n = if cfg!(miri) { 24 } else { 200 };
    let mut mut_buf = [0u8; 128];
    let base_len = out.len().min(128);

    for _ in 0..fuzz_n {
        mut_buf[..base_len].copy_from_slice(&out.as_bytes()[..base_len]);
        let mut cur_len = base_len;
        for _ in 0..rng.next_range(5) {
            if cur_len == 0 {
                break;
            }

            if rng.next_range(3) == 0 {
                cur_len = rng.next_range(cur_len);
            } else {
                mut_buf[rng.next_range(cur_len)] = rng.next_u8();
            }
        }

        let mutated = &mut_buf[..cur_len];
        let mut rd = CborReader::new(mutated);
        let skip_ok = rd.skip_value().and_then(|()| rd.finish()).is_ok();
        let mut ac = arena.checkpoint();
        let dom_ok =
            cbor::parse_value_in(&mut ac, &mut scratch, mutated, CborOptions::DEFAULT).is_ok();
        check(skip_ok == dom_ok, 1350)?;
    }

    Ok(())
}

fn test_toml_v100(arena: &mut Arena<'_>, scratch: &mut Arena<'_>) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut scratch = scratch.checkpoint();

    let doc_src = br#"
# TOML v1.0.0 comprehensive test
title = "TOML \"Example\" \u0041 \U0001F980"
literal = 'C:\Users\nodejs\templates'
multi_basic = """
The quick brown \
  fox jumps."""
multi_lit = '''
raw\nline'''
dec_int = +1_000_000
neg_min = -9223372036854775808
hex_int = 0xdead_beef
oct_int = 0o755
bin_int = 0b1101_0110
flt = 3.14_15
exp = 5e+22
pos_inf = inf
neg_inf = -inf
nan_val = nan
flag = true
odt = 1979-05-27T07:32:00Z
odt_space = 1979-05-27 00:32:00.999999-07:00
ldt = 1979-05-27T07:32:00
ld = 1979-05-27
lt = 07:32:00.5
inline_nested = { a.b = 1, a.c = 2, "x y" = [10, 20] }

[owner.info]
name = "Tom"

[[products]]
name = "Hammer"
sku = 738594937

[[products]]
name = "Nail"
sku = 284758393
"#;

    let doc = toml::parse_document_in(&mut arena, &mut scratch, doc_src).map_err(|_| 1500)?;
    check(
        doc.get("title").and_then(TomlValue::as_str) == Some("TOML \"Example\" A 🦀"),
        1501,
    )?;

    check(
        doc.get("literal").and_then(TomlValue::as_str) == Some(r"C:\Users\nodejs\templates"),
        1502,
    )?;

    check(
        doc.get("multi_basic").and_then(TomlValue::as_str) == Some("The quick brown fox jumps."),
        1503,
    )?;

    check(
        doc.get("multi_lit").and_then(TomlValue::as_str) == Some(r"raw\nline"),
        1504,
    )?;

    check(
        doc.get("dec_int").and_then(TomlValue::as_i64) == Some(1_000_000),
        1505,
    )?;

    check(
        doc.get("neg_min").and_then(TomlValue::as_i64) == Some(i64::MIN),
        1506,
    )?;

    check(
        doc.get("hex_int").and_then(TomlValue::as_i64) == Some(0xdead_beef),
        1507,
    )?;

    check(
        doc.get("oct_int").and_then(TomlValue::as_i64) == Some(0o755),
        1508,
    )?;

    check(
        doc.get("bin_int").and_then(TomlValue::as_i64) == Some(0b1101_0110),
        1509,
    )?;

    check(
        doc.get("pos_inf").and_then(TomlValue::as_f64) == Some(f64::INFINITY),
        1510,
    )?;

    check(
        doc.get("neg_inf").and_then(TomlValue::as_f64) == Some(f64::NEG_INFINITY),
        1511,
    )?;

    check(
        doc.get("nan_val")
            .and_then(TomlValue::as_f64)
            .is_some_and(f64::is_nan),
        1512,
    )?;

    check(
        doc.get("odt").and_then(TomlValue::as_datetime)
            == Some(TomlDatetime::OffsetDateTime(DateTime {
                date: Date::new(1979, 5, 27).ok_or(1513)?,
                time: TimeOfDay::new(7, 32, 0, 0).ok_or(1514)?,
                offset: UtcOffset::UTC,
            })),
        1515,
    )?;

    check(
        doc.get("odt_space").and_then(TomlValue::as_datetime)
            == Some(TomlDatetime::OffsetDateTime(DateTime {
                date: Date::new(1979, 5, 27).ok_or(1516)?,
                time: TimeOfDay::new(0, 32, 0, 999_999_000).ok_or(1517)?,
                offset: UtcOffset::from_hm(true, 7, 0).ok_or(1518)?,
            })),
        1519,
    )?;

    check(
        doc.get("ld").and_then(TomlValue::as_datetime)
            == Some(TomlDatetime::LocalDate(Date::new(1979, 5, 27).ok_or(1520)?)),
        1521,
    )?;

    check(
        doc.get("lt").and_then(TomlValue::as_datetime)
            == Some(TomlDatetime::LocalTime(
                TimeOfDay::new(7, 32, 0, 500_000_000).ok_or(1522)?,
            )),
        1523,
    )?;

    check(
        doc.get("inline_nested")
            .and_then(|t| t.get("a"))
            .and_then(|t| t.get("c"))
            .and_then(TomlValue::as_i64)
            == Some(2),
        1524,
    )?;

    check(
        doc.get("owner")
            .and_then(|t| t.get("info"))
            .and_then(|t| t.get("name"))
            .and_then(TomlValue::as_str)
            == Some("Tom"),
        1525,
    )?;

    let prods = doc
        .get("products")
        .and_then(TomlValue::as_array)
        .ok_or(1526)?;
    check(
        prods.len() == 2 && prods[1].get("name").and_then(TomlValue::as_str) == Some("Nail"),
        1527,
    )?;

    // Layer A streaming reader sanity
    let mut tr = TomlReader::new(b"a = 1\n[b]\nc = 2\n").map_err(|_| 1528)?;
    let mut ev_count = 0usize;
    while tr
        .next_event(&mut arena, &mut scratch)
        .map_err(|_| 1529)?
        .is_some()
    {
        ev_count += 1;
    }

    check(ev_count == 3, 1530)?;

    // Invalid TOML v1.0.0 rejections
    let bad_toml: &[(&[u8], TomlErrorKind)] = &[
        (b"a = 1\na = 2\n", TomlErrorKind::DuplicateKey),
        (b"[a]\nx = 1\n[a]\ny = 2\n", TomlErrorKind::TableRedefined),
        (b"a = { b = 1 }\na.c = 2\n", TomlErrorKind::TableRedefined),
        (b"a = { b = 1, }\n", TomlErrorKind::InvalidInlineTable),
        (b"x = 01\n", TomlErrorKind::InvalidNumber),
        (b"x = 1__0\n", TomlErrorKind::InvalidNumber),
        (b"x = \"\\uD800\"\n", TomlErrorKind::InvalidEscape),
        (b"x = \"line1\nline2\"\n", TomlErrorKind::InvalidString),
        (b"d = 2024-02-30\n", TomlErrorKind::InvalidDatetime),
    ];

    for (idx, &(src, kind)) in bad_toml.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let code = 1540 + idx as i32;
        check(
            toml::parse_document_in(&mut arena, &mut scratch, src).is_err_and(|e| e.kind == kind),
            code,
        )?;
    }

    // Layer C `toml_struct!` round-trip (with nested table & Option<T>)
    let cfg = TomlCfg {
        title: InlineStr::try_from_str("carbyne-node").map_err(|_| 1560)?,
        workers: 16,
        ratio: 0.75,
        enabled: true,
        server: TomlSub {
            port: 8443,
            tls: true,
        },
        note: None,
    };

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    toml::to_byte_buf(&cfg, &mut buf).map_err(|_| 1561)?;
    let got: TomlCfg =
        toml::from_bytes_in(&mut arena, &mut scratch, buf.as_bytes()).map_err(|_| 1562)?;
    check(got == cfg, 1563)?;

    Ok(())
}

fn test_yaml_12_core(arena: &mut Arena<'_>, scratch: &mut Arena<'_>) -> Result<(), i32> {
    let mut arena = arena.checkpoint();
    let mut scratch = scratch.checkpoint();

    // 1. Strict YAML 1.2 Core Schema: NO YAML 1.1 sexagesimal/booleans/octal-010 quirks!
    for &not_bool in &["yes", "no", "on", "off", "y", "n", "Yes", "NO", "ON", "OFF"] {
        check(
            yaml::resolve_core_scalar(not_bool) == YamlValue::Str(not_bool),
            1700,
        )?;
    }

    check(
        yaml::resolve_core_scalar("true") == YamlValue::Bool(true),
        1701,
    )?;

    check(
        yaml::resolve_core_scalar("True") == YamlValue::Bool(true),
        1702,
    )?;

    check(
        yaml::resolve_core_scalar("FALSE") == YamlValue::Bool(false),
        1703,
    )?;

    check(yaml::resolve_core_scalar("null") == YamlValue::Null, 1704)?;
    check(yaml::resolve_core_scalar("~") == YamlValue::Null, 1705)?;
    check(yaml::resolve_core_scalar("010") == YamlValue::Int(10), 1706)?;
    check(yaml::resolve_core_scalar("0o10") == YamlValue::Int(8), 1707)?;

    check(
        yaml::resolve_core_scalar("0x10") == YamlValue::Int(16),
        1708,
    )?;

    check(
        yaml::resolve_core_scalar(".inf").as_f64() == Some(f64::INFINITY),
        1709,
    )?;

    check(
        yaml::resolve_core_scalar("-.Inf").as_f64() == Some(f64::NEG_INFINITY),
        1710,
    )?;

    check(
        yaml::resolve_core_scalar(".NaN")
            .as_f64()
            .is_some_and(f64::is_nan),
        1711,
    )?;

    // 2. Comprehensive YAML 1.2 document: markers, anchors, aliases, block scalars, flow, compact seq-of-maps
    let doc_src = br#"---
country: NO
dec_not_oct: 010
oct: 0o755
hex: 0xFF
defaults: &def
  timeout: 30
  retries: 3
prod: *def
items:
- name: alpha
  count: 1
- name: beta
  count: 2
flow_map: {k1: [1, 2, true], k2: "hi\n\"there\""}
lit_strip: |-
  line1
  line2
fold_clip: >
  hello
  world
...
"#;
    let doc = yaml::parse_document_in(&mut arena, &mut scratch, doc_src, YamlLimits::DEFAULT)
        .map_err(|_| 1720)?;
    check(
        doc.get("country").and_then(YamlValue::as_str) == Some("NO"),
        1721,
    )?;

    check(
        doc.get("dec_not_oct").and_then(YamlValue::as_i64) == Some(10),
        1722,
    )?;

    check(
        doc.get("oct").and_then(YamlValue::as_i64) == Some(0o755),
        1723,
    )?;

    check(
        doc.get("hex").and_then(YamlValue::as_i64) == Some(255),
        1724,
    )?;

    check(
        doc.get("prod")
            .and_then(|m| m.get("timeout"))
            .and_then(YamlValue::as_i64)
            == Some(30),
        1725,
    )?;

    let items = doc.get("items").and_then(YamlValue::as_seq).ok_or(1726)?;
    check(
        items.len() == 2 && items[1].get("name").and_then(YamlValue::as_str) == Some("beta"),
        1727,
    )?;

    check(
        doc.get("flow_map")
            .and_then(|m| m.get("k2"))
            .and_then(YamlValue::as_str)
            == Some("hi\n\"there\""),
        1728,
    )?;

    check(
        doc.get("lit_strip").and_then(YamlValue::as_str) == Some("line1\nline2"),
        1729,
    )?;

    check(
        doc.get("fold_clip").and_then(YamlValue::as_str) == Some("hello world\n"),
        1730,
    )?;

    // Layer A streaming event reader
    {
        let mut yr_sc = arena.checkpoint();
        let mut yr = YamlReader::new_in(&mut yr_sc, &mut scratch, doc_src, YamlLimits::DEFAULT)
            .map_err(|_| 1730)?;
        check(yr.next_event() == Some(YamlEvent::MapStart), 1731)?;
        let mut events = 1usize;
        while yr.next_event().is_some() {
            events += 1;
        }

        check(events > 20, 1732)?;
    }

    // 3. Adversarial Billion Laughs anchor bomb MUST be stopped by MaxExpandedNodesExceeded
    let bomb = br#"
a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
"#;
    check(
        yaml::parse_document_in(&mut arena, &mut scratch, bomb, YamlLimits::DEFAULT)
            .is_err_and(|e| e.kind == YamlErrorKind::MaxExpandedNodesExceeded),
        1740,
    )?;

    // Other strict rejections: unknown alias, tab indentation, duplicate key
    check(
        yaml::parse_document_in(
            &mut arena,
            &mut scratch,
            b"x: *missing\n",
            YamlLimits::DEFAULT,
        )
        .is_err_and(|e| e.kind == YamlErrorKind::UnknownAlias),
        1741,
    )?;

    check(
        yaml::parse_document_in(
            &mut arena,
            &mut scratch,
            b"a:\n\tb: 1\n",
            YamlLimits::DEFAULT,
        )
        .is_err_and(|e| e.kind == YamlErrorKind::TabIndentation),
        1742,
    )?;

    check(
        yaml::parse_document_in(
            &mut arena,
            &mut scratch,
            b"a: 1\na: 2\n",
            YamlLimits::DEFAULT,
        )
        .is_err_and(|e| e.kind == YamlErrorKind::DuplicateKey),
        1743,
    )?;

    // 4. Layer C `yaml_struct!` round-trip (nested struct, rename, Option<T>)
    let ycfg = YamlCfg {
        service: InlineStr::try_from_str("edge-proxy").map_err(|_| 1750)?,
        replicas: 4,
        ratio: 0.25,
        debug: false,
        endpoint: YamlSub {
            host: InlineStr::try_from_str("127.0.0.1").map_err(|_| 1751)?,
            port: 9090,
        },
        tag: Some(InlineStr::try_from_str("v1").map_err(|_| 1752)?),
    };

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    yaml::to_byte_buf(&ycfg, &mut buf).map_err(|_| 1753)?;
    let mut ycfg_sc = arena.checkpoint();
    let got: YamlCfg = yaml::from_bytes_in(
        &mut ycfg_sc,
        &mut scratch,
        buf.as_bytes(),
        YamlLimits::DEFAULT,
    )
    .map_err(|_| 1754)?;
    check(got == ycfg, 1755)?;

    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_hex_and_percent()?;
    test_base64_exhaustive()?;
    test_base32_base58_base62()?;
    test_varints_exhaustive()?;
    #[cfg(miri)]
    let (map_bytes, scratch_bytes) = (64 * 1024, 32 * 1024);
    #[cfg(not(miri))]
    let (map_bytes, scratch_bytes) = (512 * 1024, 256 * 1024);
    let mut map = MemoryMap::new(map_bytes, args).map_err(|_| 300)?;
    let mut arena = map.arena();
    let mut scratch = arena
        .split(scratch_bytes, Align::CACHE_LINE)
        .map_err(|_| 301)?;
    test_json_layers_and_features(&mut arena, &mut scratch)?;
    test_json_corpus_and_state_machines(&mut arena, &mut scratch)?;
    test_json_depth_boundaries(&mut arena, &mut scratch)?;
    test_differential_and_properties(&mut arena, &mut scratch)?;
    test_csv_rfc4180(&mut arena, &mut scratch)?;
    test_cbor_rfc8949(&mut arena, &mut scratch)?;
    test_toml_v100(&mut arena, &mut scratch)?;
    test_yaml_12_core(&mut arena, &mut scratch)?;
    Ok(())
}

fn write_code_err(code: i32) {
    let mut buf = [0u8; 48];
    let prefix = b"encoding_suite fail code=";
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut v = code.unsigned_abs();
    let mut digits = [0u8; 10];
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
    buf[pos..pos + slice.len()].copy_from_slice(slice);
    pos += slice.len();
    buf[pos] = b'\n';
    pos += 1;
    let _ = carbyne_sys::write_stderr_all(&buf[..pos]);
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"encoding_suite ok\n");
            0
        }
        Err(code) => {
            write_code_err(code);
            1
        }
    }
}
