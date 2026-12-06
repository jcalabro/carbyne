#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::mem::MaybeUninit;

#[cfg(not(miri))]
use rcore_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
use rcore_bytes::ByteBuf;
use rcore_sys::{CpuFeatures, ProcessArgs};
use rcore_text::search::{memchr_with_features, memchr2_with_features, memchr3_with_features};
use rcore_text::{
    FloatParseError, IntParseError, LineCol, SourceSpan, ceil_char_boundary, cut, cut_last,
    eq_ignore_ascii_case, find_crlf, floor_char_boundary, format_byte_size, format_diagnostic,
    format_duration_ns, format_f32, format_f64, is_ascii, join_into, lines_crlf, memchr, memchr2,
    memchr3, memmem, memrchr, parse_f32, parse_f64, parse_hex_u64_ascii, parse_i64_ascii,
    parse_u64_ascii, repeat_into, replace_into, resolve_line_col, rmemmem, trim_ascii_ws,
    truncate_char_boundary, validate_utf8,
};

rcore_sys::entry!(main);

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
    let n = replace_into(&mut out, "foo-bar-foo", "foo", "baz").map_err(|_| 208)?;
    check(n == 2 && out.as_bytes() == b"baz-bar-baz", 209)?;

    out.clear();
    join_into(&mut out, &["x", "yy", "zzz"], ",").map_err(|_| 210)?;
    check(out.as_bytes() == b"x,yy,zzz", 211)?;

    out.clear();
    repeat_into(&mut out, "ab", 3).map_err(|_| 212)?;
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
    format_byte_size(&mut out, 1536).map_err(|_| 224)?;
    check(out.as_bytes() == b"1.50 KiB", 225)?;

    out.clear();
    format_duration_ns(&mut out, 1_500_000).map_err(|_| 226)?;
    check(out.as_bytes() == b"1.50 ms", 227)?;

    // SourceSpan & diagnostic snapshot
    let src = "line1\n{\"a\": [1, ]}\nline3";
    let span = SourceSpan::new(16, 1);
    let lc = resolve_line_col(src, span.start());
    check(lc == LineCol { line: 2, col: 11 }, 230)?;
    out.clear();
    format_diagnostic(&mut out, src, span, "unexpected token").map_err(|_| 231)?;
    check(
        out.as_bytes() == b"error[2:11]: unexpected token\n 2 | {\"a\": [1, ]}\n   |           ^\n",
        232,
    )?;

    Ok(())
}

fn check_f64_roundtrip(val: f64, code: i32) -> Result<(), i32> {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);
    format_f64(&mut out, val).map_err(|_| code)?;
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
    format_f32(&mut out, val).map_err(|_| code)?;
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
        format_f32(&mut fbuf, v).map_err(|_| 336)?;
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
        format_diagnostic(&mut buf, src, mid_emoji, "bad").map_err(|_| 342)?;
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

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_search_and_utf8()?;
    test_strings_units_span()?;
    test_floats()?;
    #[cfg(not(miri))]
    test_simd_guard_pages(args)?;
    let _ = args;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = rcore_sys::write_stdout_all(b"text_suite ok\n");
            0
        }
        Err(code) => {
            let _ = rcore_sys::write_stderr_all(b"text_suite fail\n");
            code
        }
    }
}
