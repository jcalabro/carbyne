#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::mem::MaybeUninit;

use carbyne_alloc::MemoryMap;
#[cfg(not(miri))]
use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, PrefaultPolicy};
use carbyne_bytes::ByteBuf;
use carbyne_sys::{CpuFeatures, ProcessArgs};
use carbyne_text::enc::{
    self, Bom, EncError, char_display_width, detect_bom, str_display_width, strip_bom,
};
use carbyne_text::glob::{glob_match, glob_match_path};
use carbyne_text::regex::{Regex, RegexError};
use carbyne_text::search::{memchr_with_features, memchr2_with_features, memchr3_with_features};
use carbyne_text::{
    FloatParseError, IntParseError, LineCol, SourceSpan, ceil_char_boundary, cut, cut_last,
    eq_ignore_ascii_case, find_crlf, floor_char_boundary, format_byte_size, format_diagnostic,
    format_duration_ns, format_f32, format_f64, is_ascii, join_into, lines_crlf, memchr, memchr2,
    memchr3, memmem, memrchr, parse_f32, parse_f64, parse_hex_u64_ascii, parse_i64_ascii,
    parse_u64_ascii, repeat_into, replace_into, resolve_line_col, rmemmem, trim_ascii_ws,
    truncate_char_boundary, validate_utf8,
};

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

#[cfg(not(miri))]
struct XorShift(u64);

#[cfg(not(miri))]
impl XorShift {
    const fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn test_search_and_utf8() -> Result<(), i32> {
    let cached = CpuFeatures::cached();
    let mut buf = [0u8; 256];
    for (i, slot) in buf.iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        {
            *slot = (i % 251) as u8;
        }
    }

    // Dual-ISA memchr/memchr2/memchr3 + naive oracle
    #[cfg(miri)]
    let lens: &[usize] = &[0, 1, 7, 15, 16, 31, 32, 33];
    #[cfg(not(miri))]
    let lens_range = 0..=buf.len();
    #[cfg(miri)]
    let lens_iter = lens.iter().copied();
    #[cfg(not(miri))]
    let lens_iter = lens_range;

    for len in lens_iter {
        let hay = &buf[..len];
        for &needle in &[0u8, 15, 31, 63, 127, 250, 255] {
            let exp = hay.iter().position(|&b| b == needle);
            check(
                memchr_with_features(hay, needle, CpuFeatures::BASELINE) == exp,
                100,
            )?;

            check(memchr_with_features(hay, needle, cached) == exp, 101)?;
            check(memchr(hay, needle) == exp, 102)?;

            let exp_r = hay.iter().rposition(|&b| b == needle);
            check(memrchr(hay, needle) == exp_r, 103)?;
        }

        let exp2 = hay.iter().position(|&b| b == 17 || b == 99);
        check(
            memchr2_with_features(hay, 17, 99, CpuFeatures::BASELINE) == exp2,
            104,
        )?;

        check(memchr2_with_features(hay, 17, 99, cached) == exp2, 105)?;
        check(memchr2(hay, 17, 99) == exp2, 106)?;

        let exp3 = hay.iter().position(|&b| b == 19 || b == 88 || b == 200);
        check(
            memchr3_with_features(hay, 19, 88, 200, CpuFeatures::BASELINE) == exp3,
            107,
        )?;

        check(memchr3_with_features(hay, 19, 88, 200, cached) == exp3, 108)?;
        check(memchr3(hay, 19, 88, 200) == exp3, 109)?;
    }

    // memmem & rmemmem including pathological periodic needle (triggers Two-Way fallback)
    check(memmem(b"hello world", b"") == Some(0), 110)?;
    check(rmemmem(b"hello world", b"") == Some(11), 111)?;
    check(memmem(b"hello world hello", b"hello") == Some(0), 112)?;
    check(rmemmem(b"hello world hello", b"hello") == Some(12), 113)?;
    check(memmem(b"short", b"longer needle").is_none(), 114)?;

    let mut patho = [b'a'; 200];
    patho[195] = b'b';
    let mut needle = [b'a'; 10];
    needle[9] = b'b';
    check(memmem(&patho, &needle) == Some(186), 115)?;
    check(rmemmem(&patho, &needle) == Some(186), 116)?;

    // Periodic needle without match (tests Two-Way non-match path)
    let mut p_hay = [0u8; 160];
    for (i, slot) in p_hay.iter_mut().enumerate() {
        *slot = if i % 2 == 0 { b'a' } else { b'b' };
    }

    check(memmem(&p_hay, b"abababababx").is_none(), 117)?;
    p_hay[150] = b'x';
    check(memmem(&p_hay, b"abababababx") == Some(140), 118)?;

    // Review #1 C2 regression: `memmem` after 32 mismatches must not underflow when `rem < needle`.
    check(memmem(&[b'a'; 34], b"aba").is_none(), 130)?;
    check(memmem(&[b'a'; 35], b"aaaa").is_some(), 131)?;

    // Review #1 H3 regression: `rmemmem` linear-time Two-Way fallback on pathological reverse inputs.
    let mut rev_patho = [b'a'; 200];
    rev_patho[5] = b'b';
    let mut rev_needle = [b'a'; 10];
    rev_needle[0] = b'b';
    check(rmemmem(&rev_patho, &rev_needle) == Some(5), 132)?;
    rev_patho[5] = b'a';
    check(rmemmem(&rev_patho, &rev_needle).is_none(), 133)?;
    check(rmemmem(&p_hay, b"xababababab").is_none(), 134)?;
    check(rmemmem(&[b'a'; 34], b"aba").is_none(), 135)?;

    // find_crlf
    check(find_crlf(b"GET / HTTP/1.1\r\nHost: a\r\n") == Some(14), 119)?;
    check(find_crlf(b"no\rcrlf\nhere\r").is_none(), 120)?;
    check(
        eq_ignore_ascii_case(b"Content-Length", b"content-length"),
        121,
    )?;

    // UTF-8 validation vs core::str::from_utf8
    check(is_ascii(b"hello world 0123456789!"), 122)?;
    check(!is_ascii("hello 🦀".as_bytes()), 123)?;
    check(
        validate_utf8("hello 🦀 café 日本語".as_bytes()).is_ok(),
        124,
    )?;

    // Hostile UTF-8 edge cases (overlongs, surrogates, >U+10FFFF, truncated)
    let bad_cases: &[&[u8]] = &[
        &[0x80],
        &[0xC0, 0xAF],
        &[0xC1, 0xBF],
        &[0xE0, 0x80, 0xAF],
        &[0xED, 0xA0, 0x80], // U+D800 surrogate
        &[0xED, 0xBF, 0xBF], // U+DFFF surrogate
        &[0xF0, 0x80, 0x80, 0x80],
        &[0xF4, 0x90, 0x80, 0x80], // > U+10FFFF
        &[0xC2],                   // truncated 2-byte
        &[0xE2, 0x82],             // truncated 3-byte
        &[0xF0, 0x9F, 0xA6],       // truncated 4-byte
        b"0123456789abcdef\xFF",
    ];

    for &case in bad_cases {
        let ours = validate_utf8(case);
        let std_res = core::str::from_utf8(case);
        check(ours.is_err() && std_res.is_err(), 125)?;

        if let (Err(e1), Err(e2)) = (ours, std_res) {
            check(e1.valid_up_to == e2.valid_up_to(), 126)?;
            check(e1.error_len.map(usize::from) == e2.error_len(), 127)?;
        }
    }

    Ok(())
}

fn test_strings_units_span() -> Result<(), i32> {
    check(cut("a:b:c", ":") == Some(("a", "b:c")), 200)?;
    check(cut_last("a:b:c", ":") == Some(("a:b", "c")), 201)?;
    check(cut("abc", ":").is_none(), 202)?;
    check(trim_ascii_ws(b" \t hello \t ") == b"hello", 203)?;

    let s = "a🦀b";
    check(floor_char_boundary(s, 3) == 1, 204)?;
    check(ceil_char_boundary(s, 3) == 5, 205)?;
    check(truncate_char_boundary(s, 4) == "a", 206)?;
    check(truncate_char_boundary(s, 5) == "a🦀", 207)?;

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);
    let n = replace_into("foo-bar-foo", "foo", "baz", &mut out).map_err(|_| 208)?;
    check(n == 2 && out.as_bytes() == b"baz-bar-baz", 209)?;

    out.clear();
    join_into(&["x", "yy", "zzz"], ",", &mut out).map_err(|_| 210)?;
    check(out.as_bytes() == b"x,yy,zzz", 211)?;

    out.clear();
    repeat_into("ab", 3, &mut out).map_err(|_| 212)?;
    check(out.as_bytes() == b"ababab", 213)?;

    let mut lines = lines_crlf("one\r\ntwo\nthree");
    check(lines.next() == Some("one"), 214)?;
    check(lines.next() == Some("two"), 215)?;
    check(lines.next() == Some("three"), 216)?;
    check(lines.next().is_none(), 217)?;

    // Integer & unit helpers
    check(
        parse_u64_ascii(b"18446744073709551615") == Ok(u64::MAX),
        220,
    )?;

    check(
        parse_u64_ascii(b"18446744073709551616") == Err(IntParseError::Overflow),
        221,
    )?;

    check(
        parse_i64_ascii(b"-9223372036854775808") == Ok(i64::MIN),
        222,
    )?;

    check(parse_hex_u64_ascii(b"deadBEEF") == Ok(0xDEAD_BEEF), 223)?;

    out.clear();
    format_byte_size(1536, &mut out).map_err(|_| 224)?;
    check(out.as_bytes() == b"1.50 KiB", 225)?;

    out.clear();
    format_duration_ns(1_500_000, &mut out).map_err(|_| 226)?;
    check(out.as_bytes() == b"1.50 ms", 227)?;

    // SourceSpan & diagnostic snapshot
    let src = "line1\n{\"a\": [1, ]}\nline3";
    let span = SourceSpan::new(16, 1);
    let lc = resolve_line_col(src, span.start());
    check(lc == LineCol { line: 2, col: 11 }, 230)?;
    out.clear();
    format_diagnostic(src, span, "unexpected token", &mut out).map_err(|_| 231)?;

    check(
        out.as_bytes() == b"error[2:11]: unexpected token\n 2 | {\"a\": [1, ]}\n   |           ^\n",
        232,
    )?;

    Ok(())
}

fn check_f64_roundtrip(val: f64, code: i32) -> Result<(), i32> {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);
    format_f64(val, &mut out).map_err(|_| code)?;
    let parsed = parse_f64(out.as_bytes()).map_err(|_| code + 1)?;

    if val.is_nan() {
        check(parsed.is_nan(), code + 2)?;
    } else {
        check(parsed.to_bits() == val.to_bits(), code + 3)?;
    }

    Ok(())
}

fn check_f32_roundtrip(val: f32, code: i32) -> Result<(), i32> {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);
    format_f32(val, &mut out).map_err(|_| code)?;
    let parsed = parse_f32(out.as_bytes()).map_err(|_| code + 1)?;

    if val.is_nan() {
        check(parsed.is_nan(), code + 2)?;
    } else {
        check(parsed.to_bits() == val.to_bits(), code + 3)?;
    }

    Ok(())
}

fn test_floats() -> Result<(), i32> {
    // Special & extreme f64 values (Miri uses a lean subset since `float.rs` is `forbid(unsafe_code)`)
    let specials: &[f64] = if cfg!(miri) {
        &[
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.1,
            core::f64::consts::PI,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ]
    } else {
        &[
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.1,
            0.2,
            0.3,
            core::f64::consts::PI,
            1e-4,
            1e-5,
            1e15,
            1e16,
            1e-308,
            f64::MIN_POSITIVE,
            f64::MAX,
            f64::MIN,
            f64::from_bits(1),                     // min subnormal (5e-324)
            f64::from_bits(0x000F_FFFF_FFFF_FFFF), // max subnormal
            f64::from_bits(0x0010_0000_0000_0000), // min normal
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ]
    };

    for &v in specials {
        check_f64_roundtrip(v, 300)?;
    }

    // Hard decimal-to-binary midpoint ties & boundary cases compared bit-for-bit against Rust core
    let hard_cases: &[&str] = if cfg!(miri) {
        &["0", "-0", "1.0", "0.1", "9007199254740993"]
    } else {
        &[
            "0",
            "-0",
            "0.0",
            "1.0",
            "0.1",
            "2.2250738585072011e-308", // subnormal/normal boundary
            "2.2250738585072012e-308",
            "2.2250738585072014e-308",
            "1.7976931348623157e308",
            "1.7976931348623159e308",
            "5e-324",
            "2.5e-324",
            "2.4999999999999999e-324",
            "2.5000000000000001e-324",
            "7.5e-324",
            "1e-325",
            "1e400",
            "-1e400",
            "9007199254740992",
            "9007199254740993",
            "9007199254740994",
            "9007199254740995",
            "18014398509481984.5",
            "36028797018963968.0",
            "1.00000000000000011102230246251565404236316680908203125",
            "1.00000000000000011102230246251565404236316680908203126",
            "0.0000000000000000000000000000000000000000000000000123456789",
        ]
    };

    for &s in hard_cases {
        let ours = parse_f64(s.as_bytes()).map_err(|_| 310)?;
        let core_val: f64 = s.parse().map_err(|_| 311)?;
        check(ours.to_bits() == core_val.to_bits(), 312)?;

        let ours32 = parse_f32(s.as_bytes()).map_err(|_| 313)?;
        let core32: f32 = s.parse().map_err(|_| 314)?;
        check(ours32.to_bits() == core32.to_bits(), 315)?;
    }

    // Syntax error rejection
    check(parse_f64(b"") == Err(FloatParseError::Empty), 316)?;
    check(
        parse_f64(b"abc") == Err(FloatParseError::InvalidSyntax),
        317,
    )?;

    check(
        parse_f64(b"1.2e") == Err(FloatParseError::InvalidSyntax),
        318,
    )?;

    check(parse_f64(b".") == Err(FloatParseError::InvalidSyntax), 319)?;

    // Randomized round-trip across f64 & f32 bit patterns (float.rs is `#![forbid(unsafe_code)]`;
    // extreme random exponents hit arbitrary-precision fallback which is slow under Miri).
    #[cfg(not(miri))]
    {
        let mut rng = XorShift::new(0x1234_5678_9ABC_DEF0);
        for _ in 0..20_000 {
            let bits = rng.next_u64();
            check_f64_roundtrip(f64::from_bits(bits), 320)?;
        }

        for _ in 0..10_000 {
            #[allow(clippy::cast_possible_truncation)]
            let bits = rng.next_u64() as u32;
            check_f32_roundtrip(f32::from_bits(bits), 330)?;
        }
    }

    // Review #1 H2 & L5 regressions: `format_f32` exact shortest decimals (small subnormals/powers of 2)
    // and `-nan` sign handling.
    let f32_regressions: &[f32] = if cfg!(miri) {
        &[0.1, 1.0, f32::MAX]
    } else {
        &[
            0.1,
            0.2,
            0.3,
            1.0,
            1e-10,
            1e-30,
            1e-38,
            f32::MIN_POSITIVE,
            f32::from_bits(1),
            f32::from_bits(0x0000_00FF),
            f32::MAX,
        ]
    };

    let mut fmt_raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    for &v in f32_regressions {
        check_f32_roundtrip(v, 335)?;
        let mut fbuf = ByteBuf::from_uninit_slice(&mut fmt_raw);
        format_f32(v, &mut fbuf).map_err(|_| 336)?;
        check(fbuf.len() <= 16, 337)?;
    }

    let neg_nan = parse_f64(b"-nan").map_err(|_| 338)?;
    check(neg_nan.is_nan() && neg_nan.is_sign_negative(), 339)?;
    let neg_nan32 = parse_f32(b"-NaN").map_err(|_| 340)?;
    check(neg_nan32.is_nan() && neg_nan32.is_sign_negative(), 341)?;

    // Review #1 L6 regression: `format_diagnostic` on mid-UTF-8 byte offsets must never panic.
    {
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; 256];
        let mut buf = ByteBuf::from_uninit_slice(&mut raw);
        let src = "hello 🦀 world\n";
        let mid_emoji = SourceSpan::new(7, 8);
        format_diagnostic(src, mid_emoji, "bad", &mut buf).map_err(|_| 342)?;
        check(!buf.is_empty(), 343)?;
    }

    Ok(())
}

#[cfg(not(miri))]
fn test_simd_guard_pages(args: &ProcessArgs) -> Result<(), i32> {
    let mut cfg = MapConfig::for_args(args);
    cfg.guard = GuardPolicy::Pages(1);
    cfg.huge_pages = HugePagePolicy::None;
    cfg.prefault = PrefaultPolicy::PopulateWrite;
    let mut map = MemoryMap::with_config(cfg.page_size, cfg).map_err(|_| 400)?;
    let mut arena = map.arena();
    let total = arena.remaining();
    let bytes = arena.alloc_zeroed::<u8>(total).map_err(|_| 401)?;
    bytes.fill(b'A');

    for len in 0..=129usize {
        let tail = &bytes[total - len..total];
        check(memchr(tail, b'Z').is_none(), 402)?;
        check(memchr2(tail, b'Y', b'Z').is_none(), 403)?;
        check(memchr3(tail, b'X', b'Y', b'Z').is_none(), 404)?;
        check(memrchr(tail, b'Z').is_none(), 405)?;
        check(memmem(tail, b"ZZ").is_none(), 406)?;
        check(find_crlf(tail).is_none(), 407)?;
        check(is_ascii(tail), 408)?;
        check(validate_utf8(tail).is_ok(), 409)?;
    }

    Ok(())
}

fn test_encodings_glob_and_regex(args: &ProcessArgs) -> Result<(), i32> {
    // 1. BOM detection & stripping (including UTF-32LE vs UTF-16LE prefix ambiguity)
    check(
        detect_bom(&[0xEF, 0xBB, 0xBF, b'a']) == Some(Bom::Utf8),
        500,
    )?;

    check(
        detect_bom(&[0xFF, 0xFE, 0x00, 0x00, 1]) == Some(Bom::Utf32Le),
        501,
    )?;

    check(
        detect_bom(&[0x00, 0x00, 0xFE, 0xFF]) == Some(Bom::Utf32Be),
        502,
    )?;

    check(
        detect_bom(&[0xFF, 0xFE, b'a', 0]) == Some(Bom::Utf16Le),
        503,
    )?;

    check(
        detect_bom(&[0xFE, 0xFF, 0, b'a']) == Some(Bom::Utf16Be),
        504,
    )?;

    check(
        strip_bom(b"\xEF\xBB\xBFhello") == (Some(Bom::Utf8), b"hello".as_slice()),
        505,
    )?;

    // 2. UTF-8 <-> UTF-16LE/BE strict + WTF-8 unpaired-surrogate round-trip
    let sample = "Hello, 世界 🦀 €!";
    let mut raw1 = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut raw2 = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut b1 = ByteBuf::from_uninit_slice(&mut raw1);
    let mut b2 = ByteBuf::from_uninit_slice(&mut raw2);
    let _ = enc::utf8_to_utf16le(sample, &mut b1).map_err(|_| 510)?;
    let _ = enc::utf16le_to_utf8(b1.as_bytes(), &mut b2).map_err(|_| 511)?;
    check(b2.as_bytes() == sample.as_bytes(), 512)?;

    b1.clear();
    b2.clear();
    let _ = enc::utf8_to_utf16be(sample, &mut b1).map_err(|_| 513)?;
    let _ = enc::utf16be_to_utf8(b1.as_bytes(), &mut b2).map_err(|_| 514)?;
    check(b2.as_bytes() == sample.as_bytes(), 515)?;

    // Strict rejects lone surrogate & odd length
    check(
        enc::utf16le_to_utf8(&[0x00, 0xD8], &mut b2)
            == Err(EncError::InvalidSurrogate { offset: 0 }),
        516,
    )?;

    check(
        enc::utf16le_to_utf8(&[0x41], &mut b2) == Err(EncError::OddLength),
        517,
    )?;

    // WTF-8 preserves lone high + lone low surrogates separated by ASCII, while combining valid pairs
    let odd_utf16 = [
        0x41u8, 0x00, // 'A'
        0x00, 0xD8, // lone high surrogate U+D800
        0x42, 0x00, // 'B'
        0x00, 0xDC, // lone low surrogate U+DC00
        0x3D, 0xD8, 0x80, 0xDD, // valid surrogate pair U+1F580
    ];

    b1.clear();
    b2.clear();
    let _ = enc::utf16le_to_wtf8(&odd_utf16, &mut b1).map_err(|_| 518)?;
    let _ = enc::wtf8_to_utf16le(b1.as_bytes(), &mut b2).map_err(|_| 519)?;
    check(b2.as_bytes() == odd_utf16, 520)?;
    // Non-canonical WTF-8 (adjacent high + low 3-byte surrogates) MUST be rejected
    let bad_wtf8 = [0xED, 0xA0, 0x80, 0xED, 0xB0, 0x80];

    check(
        enc::wtf8_to_utf16le(&bad_wtf8, &mut b2) == Err(EncError::InvalidSurrogate { offset: 3 }),
        521,
    )?;

    // 3. UTF-32LE / UTF-32BE round-trip + invalid code point rejection
    b1.clear();
    b2.clear();
    let _ = enc::utf8_to_utf32le(sample, &mut b1).map_err(|_| 522)?;
    let _ = enc::utf32le_to_utf8(b1.as_bytes(), &mut b2).map_err(|_| 523)?;
    check(b2.as_bytes() == sample.as_bytes(), 524)?;

    check(
        enc::utf32le_to_utf8(&[0x00, 0xD8, 0x00, 0x00], &mut b2)
            == Err(EncError::InvalidCodePoint { offset: 0 }),
        525,
    )?;

    // 4. Latin-1 & Windows-1252 (exact WHATWG vectors)
    let latin1_in = b"ASCII-long-prefix-1234567890!\xE9\xFF";
    b1.clear();
    b2.clear();
    let _ = enc::latin1_to_utf8(latin1_in, &mut b1).map_err(|_| 530)?;

    check(
        b1.as_bytes() == "ASCII-long-prefix-1234567890!éÿ".as_bytes(),
        531,
    )?;

    let s1 = core::str::from_utf8(b1.as_bytes()).map_err(|_| 532)?;
    let _ = enc::utf8_to_latin1(s1, &mut b2).map_err(|_| 533)?;
    check(b2.as_bytes() == latin1_in, 534)?;

    check(
        enc::utf8_to_latin1("€", &mut b2) == Err(EncError::Unmappable { offset: 0 }),
        535,
    )?;

    // Win-1252: 0x80 = €, 0x93/0x94 = smart quotes “”, 0x99 = ™, 0x9F = Ÿ
    let win_in = b"Price: \x80100 \x93ok\x94\x99 \x9F";
    b1.clear();
    b2.clear();
    let _ = enc::win1252_to_utf8(win_in, &mut b1).map_err(|_| 536)?;
    check(b1.as_bytes() == "Price: €100 “ok”™ Ÿ".as_bytes(), 537)?;
    let s2 = core::str::from_utf8(b1.as_bytes()).map_err(|_| 538)?;
    let _ = enc::utf8_to_win1252(s2, &mut b2).map_err(|_| 539)?;
    check(b2.as_bytes() == win_in, 540)?;

    // 5. Lossy UTF-8 (Unicode Chapter 3 §3.9 Table 3-8/3-9/3-10 maximal subpart vectors!)
    // `F0 90 80` (truncated 4-byte valid prefix) -> SINGLE U+FFFD!
    // `C0 AF` (overlong 2-byte) -> TWO U+FFFD!
    // `E0 80 AF` (overlong 3-byte) -> THREE U+FFFD!
    b1.clear();
    let _ = enc::utf8_lossy_into(b"a\xF0\x90\x80b", &mut b1).map_err(|_| 541)?;
    check(b1.as_bytes() == "a\u{FFFD}b".as_bytes(), 542)?;
    b1.clear();
    let _ = enc::utf8_lossy_into(b"\xC0\xAF", &mut b1).map_err(|_| 543)?;
    check(b1.as_bytes() == "\u{FFFD}\u{FFFD}".as_bytes(), 544)?;
    b1.clear();
    let _ = enc::utf8_lossy_into(b"\xE0\x80\xAF", &mut b1).map_err(|_| 545)?;
    check(b1.as_bytes() == "\u{FFFD}\u{FFFD}\u{FFFD}".as_bytes(), 546)?;

    // 6. CRLF <-> LF normalization
    b1.clear();
    let _ = enc::normalize_lf_into(b"a\r\nb\rc\nd", &mut b1).map_err(|_| 547)?;
    check(b1.as_bytes() == b"a\nb\nc\nd", 548)?;
    b2.clear();
    let _ = enc::normalize_crlf_into(b"a\r\nb\nc\rd", &mut b2).map_err(|_| 549)?;
    check(b2.as_bytes() == b"a\r\nb\r\nc\r\nd", 550)?;

    // 7. Compact Unicode char_display_width & str_display_width
    check(char_display_width('A') == Some(1), 551)?;
    check(char_display_width('\0') == Some(0), 552)?;
    check(char_display_width('\x07').is_none(), 553)?;
    check(char_display_width('\u{0301}') == Some(0), 554)?; // combining acute accent
    check(char_display_width('界') == Some(2), 555)?;
    check(char_display_width('🦀') == Some(2), 556)?;
    check(str_display_width("e\u{0301}界🦀!") == 1 + 2 + 2 + 1, 557)?;

    // 8. Glob matching (flat + path mode + pathological ReDoS-proof stress)
    check(
        glob_match("*.rs", "main.rs") && !glob_match("*.rs", "main.txt"),
        560,
    )?;

    check(
        glob_match("a?c[0-9][!a-z]", "aXc7Z") && !glob_match("a?c[0-9][!a-z]", "aXc7a"),
        561,
    )?;

    check(
        glob_match(r"foo\*bar", "foo*bar") && !glob_match(r"foo\*bar", "fooxbar"),
        562,
    )?;

    check(glob_match_path("src/**/*.rs", "src/lib.rs"), 563)?;
    check(glob_match_path("src/**/*.rs", "src/a/b/c/mod.rs"), 564)?;
    check(!glob_match_path("src/*.rs", "src/a/mod.rs"), 565)?;

    // Pathological backtracking trap completes instantly in O(n*m):
    check(
        !glob_match(
            "*a*a*a*a*a*a*a*a*a*a*b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        566,
    )?;

    // 9. Linear-time Thompson NFA & PikeVM Regex
    let mut map = MemoryMap::new(512 * 1024, args).map_err(|_| 570)?;
    let mut arena = map.arena();

    // Captures + leftmost-first alternation + quantifiers + flags + anchors + word boundaries
    let re_date = Regex::compile_in(&mut arena, r"(\d{4})-(\d{2})-(\d{2})").map_err(|_| 571)?;
    let caps = re_date.captures("ts=2026-12-06T00:00Z").ok_or(572)?;
    check(caps.len() == 4, 573)?;
    check(caps.get(0).map(|m| m.as_str()) == Some("2026-12-06"), 574)?;
    check(caps.get(1).map(|m| m.as_str()) == Some("2026"), 575)?;
    check(caps.get(2).map(|m| m.as_str()) == Some("12"), 576)?;
    check(caps.get(3).map(|m| m.as_str()) == Some("06"), 577)?;

    // Greedy vs non-greedy + leftmost-first semantics
    let re_greedy = Regex::compile_in(&mut arena, "<.+>").map_err(|_| 578)?;
    let re_lazy = Regex::compile_in(&mut arena, "<.+?>").map_err(|_| 579)?;
    check(
        re_greedy.find("<a><b>").map(|m| m.as_str()) == Some("<a><b>"),
        580,
    )?;

    check(
        re_lazy.find("<a><b>").map(|m| m.as_str()) == Some("<a>"),
        581,
    )?;

    let re_alt = Regex::compile_in(&mut arena, "a|ab").map_err(|_| 582)?;
    check(re_alt.find("ab").map(|m| m.as_str()) == Some("a"), 583)?;
    let re_alt2 = Regex::compile_in(&mut arena, "ab|a").map_err(|_| 584)?;
    check(re_alt2.find("ab").map(|m| m.as_str()) == Some("ab"), 585)?;

    // Case-insensitive + multiline + word boundaries + Unicode
    let re_ci = Regex::compile_in(&mut arena, r"(?i)\bhello\b").map_err(|_| 586)?;
    check(
        re_ci.is_match("say HeLLo world") && !re_ci.is_match("say helloworld"),
        587,
    )?;

    let re_ml = Regex::compile_in(&mut arena, r"(?m)^line\d+$").map_err(|_| 588)?;
    check(
        re_ml.find("foo\nline42\nbar").map(|m| m.as_str()) == Some("line42"),
        589,
    )?;

    let re_uni = Regex::compile_in(&mut arena, r"[α-ω]+").map_err(|_| 590)?;
    check(
        re_uni.find("123βγδ456").map(|m| m.as_str()) == Some("βγδ"),
        591,
    )?;

    // find_iter & replace_all_into
    let re_num = Regex::compile_in(&mut arena, r"\d+").map_err(|_| 592)?;
    let mut sum = 0usize;
    for m in re_num.find_iter("a10b20c30") {
        sum += m.as_str().len();
    }

    check(sum == 6, 593)?;
    b1.clear();
    let _ = re_num
        .replace_all_into("a10b20c", "#", &mut b1)
        .map_err(|_| 594)?;
    check(b1.as_bytes() == b"a#b#c", 595)?;

    // ReDoS linear-time proof: `a?^24 a^24` & `(a+)+b` complete in microseconds (would hang backtracking engines!)
    let re_redos1 = Regex::compile_in(&mut arena, "(a+)+b").map_err(|_| 596)?;
    check(
        !re_redos1.is_match("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac"),
        597,
    )?;

    let re_redos2 = Regex::compile_in(
        &mut arena,
        "a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?aaaaaaaaaaaaaaaaaaaa",
    )
    .map_err(|_| 598)?;
    check(re_redos2.is_match("aaaaaaaaaaaaaaaaaaaa"), 599)?;

    // Bounded repeat rejection
    check(
        matches!(
            Regex::compile_in(&mut arena, "a{999999}"),
            Err(RegexError::InvalidRepeat { .. })
        ),
        600,
    )?;

    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_search_and_utf8()?;
    test_strings_units_span()?;
    test_floats()?;
    test_encodings_glob_and_regex(args)?;
    #[cfg(not(miri))]
    test_simd_guard_pages(args)?;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"text_suite ok\n");
            0
        }
        Err(code) => {
            let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
            let mut b = ByteBuf::from_uninit_slice(&mut raw);
            let _ = b.put_slice(b"text_suite fail code=");
            let _ = b.put_dec_i64(i64::from(code));
            let _ = b.put_slice(b"\n");
            let _ = carbyne_sys::write_stderr_all(b.as_bytes());
            code
        }
    }
}
