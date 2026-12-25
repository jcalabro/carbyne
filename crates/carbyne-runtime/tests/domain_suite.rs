#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

use core::fmt::Write as _;
use core::mem::MaybeUninit;

use carbyne_alloc::MemoryMap;
use carbyne_bytes::{ByteBuf, FixedStr};
use carbyne_collections::CapError;
use carbyne_net::{
    AF_INET, AF_INET6, AddrParseError, IpAddr, IpNet, Ipv4Addr, Ipv4Net, Ipv6Addr, Ipv6Net,
    PrefixLenError, RawSockAddrError, SockAddrIn, SockAddrIn6, SockAddrStorage, SocketAddr,
    SocketAddrV4, SocketAddrV6,
};
use carbyne_ops::TraceContext;
use carbyne_path::ArenaPathExt;
use carbyne_path::{
    Component, DirFd, FileMode, FilePath, OpenFlags, OpenHow, OpenHowError, PathBuf, PathError,
    PathSlice, ResolveFlags,
};
use carbyne_rand::{Rng, Seed};
use carbyne_runtime::ArenaRuntimeExt;
use carbyne_runtime::trace::{
    DecodeError, EmitOutcome, Field, Level, OverflowPolicy, PopRecordError, RECORD_HEADER_LEN,
    RECORD_VERSION, Tracer, decode_record, format_record_str, format_record_text,
};
use carbyne_sys::{OsError, ProcessArgs};
use carbyne_time::{Duration, Instant, ManualClock};

mod domain_logs;
#[path = "../../carbyne-ops/tests/otlp_reader.rs"]
mod otlp_reader;

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

fn test_ipv4() -> Result<(), i32> {
    check(Ipv4Addr::UNSPECIFIED.is_unspecified(), 10)?;
    check(Ipv4Addr::LOCALHOST.is_loopback(), 11)?;
    check(Ipv4Addr::BROADCAST.is_broadcast(), 12)?;
    check(Ipv4Addr::new(10, 0, 0, 1).is_private(), 13)?;
    check(Ipv4Addr::new(172, 16, 0, 1).is_private(), 14)?;
    check(Ipv4Addr::new(172, 31, 255, 255).is_private(), 15)?;
    check(!Ipv4Addr::new(172, 32, 0, 1).is_private(), 16)?;
    check(Ipv4Addr::new(192, 168, 1, 1).is_private(), 17)?;
    check(Ipv4Addr::new(169, 254, 1, 2).is_link_local(), 18)?;
    check(Ipv4Addr::new(224, 0, 0, 1).is_multicast(), 19)?;
    check(Ipv4Addr::new(239, 255, 255, 255).is_multicast(), 20)?;
    check(Ipv4Addr::new(192, 0, 2, 1).is_documentation(), 21)?;
    check(Ipv4Addr::new(198, 51, 100, 7).is_documentation(), 22)?;
    check(Ipv4Addr::new(203, 0, 113, 9).is_documentation(), 23)?;

    let ip = Ipv4Addr::new(192, 168, 0, 42);
    check(Ipv4Addr::from_bits(ip.to_bits()) == ip, 24)?;
    check(ip.to_ipv6_mapped().to_ipv4_mapped() == Some(ip), 25)?;
    check(ip.formatted_len() == 12, 26)?;

    let valid_cases: [(&str, Ipv4Addr); 6] = [
        ("0.0.0.0", Ipv4Addr::UNSPECIFIED),
        ("127.0.0.1", Ipv4Addr::LOCALHOST),
        ("255.255.255.255", Ipv4Addr::BROADCAST),
        ("1.2.3.4", Ipv4Addr::new(1, 2, 3, 4)),
        ("10.20.30.40", Ipv4Addr::new(10, 20, 30, 40)),
        ("192.168.100.200", Ipv4Addr::new(192, 168, 100, 200)),
    ];

    let mut raw_buf = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut raw_str = [const { MaybeUninit::<u8>::uninit() }; 32];
    for (text, expected) in valid_cases {
        let parsed = Ipv4Addr::parse_str(text).map_err(|_| 27)?;
        check(parsed == expected, 28)?;
        check(IpAddr::parse_str(text) == Ok(IpAddr::V4(expected)), 29)?;

        let mut buf = ByteBuf::from_uninit_slice(&mut raw_buf);
        let written = parsed.write_to_buf(&mut buf).map_err(|_| 30)?;
        check(
            written == text.len() && buf.as_bytes() == text.as_bytes(),
            31,
        )?;

        let mut fstr = FixedStr::from_uninit_slice(&mut raw_str);
        let written_s = parsed.write_to_str(&mut fstr).map_err(|_| 32)?;
        check(written_s == text.len() && fstr.as_str() == text, 33)?;
    }

    // Exact capacity boundary and 1-byte-short error.
    let mut tight = [const { MaybeUninit::<u8>::uninit() }; 14];
    let mut tight_buf = ByteBuf::from_uninit_slice(&mut tight);
    check(
        Ipv4Addr::BROADCAST.write_to_buf(&mut tight_buf) == Err(CapError),
        34,
    )?;

    check(tight_buf.is_empty(), 35)?;

    // Invalid IPv4 cases.
    let invalid_cases: [(&str, AddrParseError); 13] = [
        ("", AddrParseError::Empty),
        ("01.2.3.4", AddrParseError::LeadingZero),
        ("1.00.3.4", AddrParseError::LeadingZero),
        ("1.2.3.04", AddrParseError::LeadingZero),
        ("256.0.0.1", AddrParseError::ValueOverflow),
        ("1.2.3.999", AddrParseError::ValueOverflow),
        ("1.2.3.1000", AddrParseError::ValueOverflow),
        ("1.2.3", AddrParseError::InvalidSyntax),
        ("1.2.3.4.5", AddrParseError::TrailingData),
        ("1.2.3.4 ", AddrParseError::TrailingData),
        (" 1.2.3.4", AddrParseError::InvalidSyntax),
        ("-1.2.3.4", AddrParseError::InvalidSyntax),
        ("1.2.3.", AddrParseError::InvalidSyntax),
    ];

    for (text, expected_err) in invalid_cases {
        check(Ipv4Addr::parse_str(text) == Err(expected_err), 36)?;
    }

    Ok(())
}

fn test_ipv6() -> Result<(), i32> {
    check(Ipv6Addr::UNSPECIFIED.is_unspecified(), 40)?;
    check(Ipv6Addr::LOCALHOST.is_loopback(), 41)?;
    check(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).is_unicast_link_local(),
        42,
    )?;

    check(
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1).is_unique_local(),
        43,
    )?;

    check(
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).is_multicast(),
        44,
    )?;

    check(
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).is_documentation(),
        45,
    )?;

    // RFC 5952 canonical formatting and RFC 4291 parsing equivalence.
    let canonical_cases: [(&str, &str); 13] = [
        ("0:0:0:0:0:0:0:0", "::"),
        ("::", "::"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("::1", "::1"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        // Single zero hextet MUST NOT be compressed (RFC 5952 §4.2.2).
        ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
        // Tie-breaker: first run of equal length wins (RFC 5952 §4.2.3).
        ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
        // Longer run later wins.
        ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
        // Trailing zeros compressed.
        ("fe80:0:0:0:0:0:0:0", "fe80::"),
        // Leading zeros compressed.
        ("0:0:0:0:0:0:1:2", "::1:2"),
        // Full 8 non-zero segments.
        ("FFFF:ffff:1:2:3:4:5:6", "ffff:ffff:1:2:3:4:5:6"),
        // IPv4-mapped canonical rendering.
        ("0:0:0:0:0:ffff:192.0.2.128", "::ffff:192.0.2.128"),
        ("::ffff:c000:0280", "::ffff:192.0.2.128"),
    ];

    let mut raw_buf = [const { MaybeUninit::<u8>::uninit() }; 64];
    for (input, expected_canon) in canonical_cases {
        let parsed = Ipv6Addr::parse_str(input).map_err(|_| 46)?;
        let mut buf = ByteBuf::from_uninit_slice(&mut raw_buf);
        let _ = parsed.write_to_buf(&mut buf).map_err(|_| 47)?;
        check(buf.as_bytes() == expected_canon.as_bytes(), 48)?;

        // Re-parsing canonical form yields identical address.
        let reparsed = Ipv6Addr::parse_bytes(buf.as_bytes()).map_err(|_| 49)?;
        check(reparsed == parsed, 50)?;
        check(IpAddr::parse_str(input) == Ok(IpAddr::V6(parsed)), 51)?;
    }

    // Embedded IPv4 in general IPv6 prefix.
    let nat64 = Ipv6Addr::parse_str("64:ff9b::192.0.2.33").map_err(|_| 52)?;
    check(
        nat64 == Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0xc000, 0x0221),
        53,
    )?;

    // Invalid IPv6 inputs.
    let invalid_v6: [&str; 16] = [
        "",
        ":",
        ":::",
        "1::2::3",
        "1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7:8::",
        "::1:2:3:4:5:6:7:8",
        "10000::1",
        "1::g",
        "1:2:",
        ":1:2",
        "::ffff:256.0.0.1",
        "::ffff:01.0.0.1",
        "::192.0.2.1:5",
        "2001:db8::1 ",
    ];

    for bad in invalid_v6 {
        check(Ipv6Addr::parse_str(bad).is_err(), 54)?;
    }

    Ok(())
}

fn test_socket_addr_and_cidr_and_raw() -> Result<(), i32> {
    // SocketAddrV4 / V6 / SocketAddr parse & format.
    let sa4 = SocketAddrV4::parse_str("127.0.0.1:8080").map_err(|_| 60)?;
    check(sa4.ip() == Ipv4Addr::LOCALHOST && sa4.port() == 8080, 61)?;
    check(
        SocketAddr::parse_str("127.0.0.1:8080") == Ok(SocketAddr::V4(sa4)),
        62,
    )?;

    let sa6 = SocketAddrV6::parse_str("[2001:db8::1]:443").map_err(|_| 63)?;
    check(sa6.port() == 443 && sa6.scope_id() == 0, 64)?;
    check(
        SocketAddr::parse_str("[2001:db8::1]:443") == Ok(SocketAddr::V6(sa6)),
        65,
    )?;

    let sa6_scoped = SocketAddrV6::parse_str("[fe80::1%7]:5353").map_err(|_| 66)?;
    check(sa6_scoped.scope_id() == 7 && sa6_scoped.port() == 5353, 67)?;

    let mut raw_buf = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw_buf);
    let _ = SocketAddr::V6(sa6_scoped)
        .write_to_buf(&mut buf)
        .map_err(|_| 68)?;
    check(buf.as_bytes() == b"[fe80::1%7]:5353", 69)?;

    // Atomic rollback on CapError.
    let mut tiny = [const { MaybeUninit::<u8>::uninit() }; 8];
    let mut tiny_buf = ByteBuf::from_uninit_slice(&mut tiny);
    let _ = tiny_buf.put_slice(b"ok");
    check(sa4.write_to_buf(&mut tiny_buf) == Err(CapError), 70)?;
    check(tiny_buf.as_bytes() == b"ok", 71)?;

    // Invalid socket addresses.
    for bad in [
        "",
        "127.0.0.1",
        "127.0.0.1:",
        "127.0.0.1:65536",
        "127.0.0.1:080",
        "[::1]",
        "[::1]:",
        "::1:80",
        "[fe80::1%]:80",
        "[fe80::1%eth0]:80",
        "[fe80::1%01]:80",
    ] {
        check(SocketAddr::parse_str(bad).is_err(), 72)?;
    }

    // CIDR prefix matching (IPv4 & IPv6).
    let n4 = Ipv4Net::parse_str("10.20.30.40/16").map_err(|_| 73)?;
    check(n4.network() == Ipv4Addr::new(10, 20, 0, 0), 74)?;
    check(n4.broadcast() == Ipv4Addr::new(10, 20, 255, 255), 75)?;
    check(n4.netmask() == Ipv4Addr::new(255, 255, 0, 0), 76)?;
    check(n4.hostmask() == Ipv4Addr::new(0, 0, 255, 255), 77)?;
    check(n4.contains(Ipv4Addr::new(10, 20, 99, 1)), 78)?;
    check(!n4.contains(Ipv4Addr::new(10, 21, 0, 1)), 79)?;
    let n4_sub = Ipv4Net::parse_str("10.20.5.0/24").map_err(|_| 80)?;

    check(
        n4.contains_net(n4_sub) && n4.overlaps(n4_sub) && !n4_sub.contains_net(n4),
        81,
    )?;

    check(
        Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
            .map_err(|_| 82)?
            .contains(Ipv4Addr::BROADCAST),
        83,
    )?;

    check(
        Ipv4Net::new(Ipv4Addr::LOCALHOST, 33) == Err(PrefixLenError),
        84,
    )?;

    check(
        Ipv4Net::parse_str("10.0.0.0/33") == Err(AddrParseError::InvalidPrefixLen),
        85,
    )?;

    let n6 = Ipv6Net::parse_str("2001:db8:abcd::1/48").map_err(|_| 86)?;
    check(
        n6.network() == Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0, 0, 0, 0, 0),
        87,
    )?;

    check(
        n6.contains(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0xffff, 1, 2, 3, 4)),
        88,
    )?;

    check(
        !n6.contains(Ipv6Addr::new(0x2001, 0x0db8, 0xabce, 0, 0, 0, 0, 1)),
        89,
    )?;

    check(
        Ipv6Net::new(Ipv6Addr::LOCALHOST, 129) == Err(PrefixLenError),
        90,
    )?;

    check(
        IpNet::parse_str("2001:db8::/32")
            .map_err(|_| 91)?
            .contains(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 2, 3, 4, 5, 6))),
        92,
    )?;

    // Raw kernel sockaddr bijective conversions.
    let raw4 = sa4.to_raw();
    check(raw4.sin_family == AF_INET, 93)?;
    check(raw4.sin_port_be == 8080u16.to_be(), 94)?;
    check(raw4.sin_addr == [127, 0, 0, 1], 95)?;
    check(raw4.sin_zero == [0; 8], 96)?;
    check(SocketAddrV4::from_raw(raw4) == Ok(sa4), 97)?;
    check(SockAddrIn::from_bytes(raw4.to_bytes()) == raw4, 98)?;

    let sa6_full = SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0x1234, 0x5678, 0x9abc, 0xdef0),
        9001,
        0x000a_bcde,
        12,
    );

    let raw6 = sa6_full.to_raw();
    check(raw6.sin6_family == AF_INET6, 99)?;
    check(raw6.sin6_port_be == 9001u16.to_be(), 100)?;
    check(raw6.sin6_flowinfo_be == 0x000a_bcde_u32.to_be(), 101)?;
    check(raw6.sin6_scope_id == 12, 102)?;
    check(SocketAddrV6::from_raw(raw6) == Ok(sa6_full), 103)?;
    check(SockAddrIn6::from_bytes(raw6.to_bytes()) == raw6, 104)?;

    let (st4, len4) = SocketAddr::V4(sa4).to_storage();
    check(len4 == SockAddrIn::SIZE, 105)?;
    check(
        SocketAddr::from_storage(&st4, len4) == Ok(SocketAddr::V4(sa4)),
        106,
    )?;

    check(
        SocketAddr::from_storage(&st4, 15) == Err(RawSockAddrError::LengthTooSmall),
        107,
    )?;

    check(
        SocketAddr::from_storage(&st4, 129) == Err(RawSockAddrError::LengthTooLarge),
        108,
    )?;

    let (st6, len6) = SocketAddr::V6(sa6_full).to_storage();
    check(len6 == SockAddrIn6::SIZE, 109)?;
    check(
        SocketAddr::from_storage(&st6, len6) == Ok(SocketAddr::V6(sa6_full)),
        110,
    )?;

    check(
        SocketAddr::from_storage(&st6, 27) == Err(RawSockAddrError::LengthTooSmall),
        111,
    )?;

    let zero_st = SockAddrStorage::zeroed();
    check(
        SocketAddr::from_storage(&zero_st, 16) == Err(RawSockAddrError::UnsupportedFamily(0)),
        112,
    )?;

    Ok(())
}

fn test_path_and_capabilities() -> Result<(), i32> {
    // PathSlice validation and component inspection.
    check(
        PathSlice::from_bytes(b"abc\0def") == Err(PathError::InteriorNul),
        120,
    )?;

    check(
        PathSlice::from_utf8("foo\0") == Err(PathError::InteriorNul),
        121,
    )?;

    let fp = FilePath::from_cstr(c"/var/log/app.tar.gz");
    let ps = fp.as_slice();
    check(ps.is_absolute() && !ps.is_relative(), 122)?;

    check(
        ps.file_name().map(PathSlice::as_bytes) == Some(b"app.tar.gz".as_slice()),
        123,
    )?;

    check(
        ps.file_stem().map(PathSlice::as_bytes) == Some(b"app.tar".as_slice()),
        124,
    )?;

    check(
        ps.extension().map(PathSlice::as_bytes) == Some(b"gz".as_slice()),
        125,
    )?;

    check(
        ps.parent().map(PathSlice::as_bytes) == Some(b"/var/log".as_slice()),
        126,
    )?;

    let dotfile = PathSlice::from_utf8(".bashrc").map_err(|_| 127)?;
    check(
        dotfile.file_stem().map(PathSlice::as_bytes) == Some(b".bashrc".as_slice()),
        128,
    )?;

    check(dotfile.extension().is_none(), 129)?;

    check(PathSlice::ROOT.parent().is_none(), 130)?;
    check(PathSlice::ROOT.file_name().is_none(), 131)?;

    // Component iteration.
    let messy = PathSlice::from_utf8("///a//b/./c/../d/").map_err(|_| 132)?;
    let mut comps = messy.components();
    check(comps.next() == Some(Component::RootDir), 133)?;

    check(
        matches!(comps.next(), Some(Component::Normal(n)) if n.as_bytes() == b"a"),
        134,
    )?;

    check(
        matches!(comps.next(), Some(Component::Normal(n)) if n.as_bytes() == b"b"),
        135,
    )?;

    check(
        matches!(comps.next(), Some(Component::Normal(n)) if n.as_bytes() == b"c"),
        136,
    )?;

    check(comps.next() == Some(Component::ParentDir), 137)?;
    check(
        matches!(comps.next(), Some(Component::Normal(n)) if n.as_bytes() == b"d"),
        138,
    )?;

    check(comps.next().is_none(), 139)?;

    // Capability confinement predicate.
    check(
        PathSlice::from_utf8("data/wal/001.seg")
            .map_err(|_| 140)?
            .is_lexically_beneath(),
        141,
    )?;

    check(
        PathSlice::from_utf8("a/b/../c")
            .map_err(|_| 142)?
            .is_lexically_beneath(),
        143,
    )?;

    check(
        !PathSlice::from_utf8("../escape")
            .map_err(|_| 144)?
            .is_lexically_beneath(),
        145,
    )?;

    check(
        !PathSlice::from_utf8("a/../../escape")
            .map_err(|_| 146)?
            .is_lexically_beneath(),
        147,
    )?;

    check(!PathSlice::ROOT.is_lexically_beneath(), 148)?;

    // PathBuf inline trailing NUL invariant & operations.
    let mut empty_backing: [MaybeUninit<u8>; 0] = [];
    check(PathBuf::from_uninit_slice(&mut empty_backing).is_err(), 149)?;

    let mut one_byte = [const { MaybeUninit::<u8>::uninit() }; 1];
    let p_zero = PathBuf::from_uninit_slice(&mut one_byte).map_err(|_| 150)?;
    check(p_zero.capacity() == 0 && p_zero.as_cstr() == c"", 151)?;

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut pb = PathBuf::from_uninit_slice(&mut raw).map_err(|_| 152)?;
    check(pb.is_empty() && pb.as_bytes_with_nul() == b"\0", 153)?;

    pb.push_bytes(b"/var").map_err(|_| 154)?;
    pb.push_component(PathSlice::from_utf8("lib").map_err(|_| 155)?)
        .map_err(|_| 156)?;
    pb.push_component(PathSlice::from_utf8("carbyne.db").map_err(|_| 157)?)
        .map_err(|_| 158)?;
    check(pb == "/var/lib/carbyne.db", 159)?;
    check(pb.as_cstr() == c"/var/lib/carbyne.db", 160)?;
    check(pb.as_file_path().as_cstr() == c"/var/lib/carbyne.db", 161)?;

    // push_component rejects separators and traversal.
    for bad in ["", ".", "..", "a/b", "/"] {
        let s = PathSlice::from_utf8(bad).map_err(|_| 162)?;
        check(
            pb.push_component(s) == Err(PathError::InvalidComponent),
            163,
        )?;
    }

    // Pop preserves inline trailing NUL.
    check(pb.pop(), 164)?;
    check(pb == "/var/lib" && pb.as_cstr() == c"/var/lib", 165)?;
    check(pb.pop(), 166)?;
    check(pb == "/var" && pb.as_cstr() == c"/var", 167)?;
    check(pb.pop(), 168)?;
    check(pb == "/" && pb.as_cstr() == c"/", 169)?;
    check(!pb.pop(), 170)?;

    // Normalization.
    let norm_cases: [(&str, &str); 8] = [
        ("/../../a//b/./c/..", "/a/b"),
        ("///", "/"),
        ("", ""),
        (".", "."),
        ("./a/..", "."),
        ("a/../../b", "../b"),
        ("a/b/c/../../d", "a/d"),
        ("../../x/./y/../z", "../../x/z"),
    ];

    for (src, expected) in norm_cases {
        let s = PathSlice::from_utf8(src).map_err(|_| 171)?;
        pb.normalize_from(s).map_err(|_| 172)?;
        check(pb == expected, 173)?;
        check(pb.as_bytes_with_nul().last() == Some(&0), 174)?;
        check(pb.as_cstr().to_bytes() == expected.as_bytes(), 175)?;
    }

    // normalize_beneath confinement.
    pb.normalize_beneath(PathSlice::from_utf8("dir/sub/../file.bin").map_err(|_| 176)?)
        .map_err(|_| 177)?;
    check(pb == "dir/file.bin", 178)?;
    check(
        pb.normalize_beneath(PathSlice::from_utf8("/etc/passwd").map_err(|_| 179)?)
            == Err(PathError::EscapesRoot),
        180,
    )?;

    check(
        pb.normalize_beneath(PathSlice::from_utf8("a/../../etc/passwd").map_err(|_| 181)?)
            == Err(PathError::EscapesRoot),
        182,
    )?;

    // Capability FS types.
    check(DirFd::CWD.is_cwd() && DirFd::CWD.as_fd().is_none(), 183)?;

    check(
        FileMode::from_bits(0o644) == Some(FileMode::STANDARD_FILE),
        185,
    )?;

    check(FileMode::from_bits(0o7777).is_some(), 186)?;
    check(FileMode::from_bits(0o10000).is_none(), 187)?;

    check(ResolveFlags::default() == ResolveFlags::BENEATH, 188)?;
    check(ResolveFlags::CONFINED.contains(ResolveFlags::BENEATH), 189)?;
    check(
        ResolveFlags::CONFINED.contains(ResolveFlags::NO_SYMLINKS),
        190,
    )?;

    check(ResolveFlags::from_bits(0x40).is_none(), 192)?;

    let ro = OpenHow::read_only();
    check(ro.open_flags().contains(OpenFlags::CLOEXEC), 193)?;
    check(ro.resolve_flags() == ResolveFlags::BENEATH, 194)?;
    check(ro.file_mode() == FileMode::ZERO, 195)?;

    let cw = OpenHow::create_read_write(FileMode::PRIVATE_FILE)
        .with_direct()
        .map_err(|_| 196)?;
    check(cw.open_flags().contains(OpenFlags::DIRECT), 196)?;
    check(cw.file_mode() == FileMode::PRIVATE_FILE, 197)?;

    check(
        OpenHow::new(OpenFlags::ACCMODE, FileMode::ZERO, ResolveFlags::BENEATH)
            == Err(OpenHowError::InvalidAccessMode),
        198,
    )?;

    check(
        OpenHow::new(
            OpenFlags::RDONLY,
            FileMode::STANDARD_FILE,
            ResolveFlags::BENEATH,
        ) == Err(OpenHowError::UnexpectedMode),
        199,
    )?;

    check(
        OpenHow::new(
            OpenFlags::RDONLY,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        ) == Err(OpenHowError::UnexpectedMode),
        200,
    )?;

    Ok(())
}

fn test_trace_sink() -> Result<(), i32> {
    let clock = ManualClock::at_epoch();
    let _ = clock.advance(Duration::from_millis(123).ok_or(210)?);

    let mut ring_backing = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut tracer = Tracer::from_uninit_slice(
        &mut ring_backing,
        &clock,
        Level::Info,
        OverflowPolicy::DropNewest,
    )
    .ok_or(211)?;

    // Level filtering.
    check(
        tracer.debug(&TraceContext::NONE, "net", "ignored", &[]) == EmitOutcome::Filtered,
        212,
    )?;

    check(
        tracer.trace(&TraceContext::NONE, "net", "ignored2", &[]) == EmitOutcome::Filtered,
        213,
    )?;

    check(
        tracer.is_empty() && tracer.stats().filtered_events == 2,
        214,
    )?;

    // Emit a rich event exercising every FieldValue variant.
    let place = TraceContext::new(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736, 42, true);
    let v4 = Ipv4Addr::new(10, 0, 0, 5);
    let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 9);
    let sa4 = SocketAddr::V4(SocketAddrV4::new(v4, 8080));
    let sa6 = SocketAddr::V6(SocketAddrV6::new(v6, 443, 0x1234, 3));

    let fields = [
        Field::u64("u", 99),
        Field::i64("i", -7),
        Field::bool("ok", true),
        Field::str("s", "hi \"carbyne\"\n"),
        Field::bytes("b", &[0xde, 0xad]),
        Field::hex("h", 0xbeef),
        Field::ip("ip4", IpAddr::V4(v4)),
        Field::ip("ip6", IpAddr::V6(v6)),
        Field::addr("sa4", sa4),
        Field::addr("sa6", sa6),
        Field::duration("lat", Duration::from_micros(250).ok_or(215)?),
        Field::os_error("err", OsError::would_block()),
    ];

    let out = tracer.info(&place, "sim.net", "packet recv", &fields);
    check(
        matches!(out, EmitOutcome::Written { bytes, evicted: 0 } if bytes > RECORD_HEADER_LEN),
        216,
    )?;

    // Pop and decode binary record losslessly.
    let mut scratch = [0u8; 512];
    check(
        matches!(
            tracer.pop_record_bytes(&mut scratch[..8]),
            Err(PopRecordError::BufferTooSmall { .. })
        ),
        217,
    )?;

    let frame = tracer
        .pop_record_bytes(&mut scratch)
        .map_err(|_| 218)?
        .ok_or(219)?;
    let rec = decode_record(frame).map_err(|_| 220)?;
    check(rec.level == Level::Info, 221)?;
    check(rec.timestamp == Instant::from_nanos(123_000_000), 222)?;
    check(rec.trace == place, 223)?;
    check(rec.target == "sim.net" && rec.message == "packet recv", 224)?;
    check(rec.field_count() == fields.len(), 225)?;

    let mut idx = 0usize;
    for item in rec.fields() {
        let decoded = item.map_err(|_| 226)?;
        check(decoded == fields[idx], 227)?;
        idx += 1;
    }

    check(idx == fields.len(), 228)?;

    // Format text into ByteBuf and FixedStr, verify identical output.
    let mut text_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut text_buf = ByteBuf::from_uninit_slice(&mut text_raw);
    let n1 = format_record_text(&rec, &mut text_buf).map_err(|_| 229)?;

    let mut str_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut text_str = FixedStr::from_uninit_slice(&mut str_raw);
    let n2 = format_record_str(&rec, &mut text_str).map_err(|_| 230)?;
    check(n1 == n2 && text_buf.as_bytes() == text_str.as_bytes(), 231)?;

    check(
        text_str.as_str().starts_with(
            "ts=123000000 level=INFO trace_id=4bf92f3577b34da6a3ce929d0e0e4736 \
                 span_id=000000000000002a trace_flags=01 target=sim.net msg=\"packet recv\" ",
        ),
        232,
    )?;

    // DropNewest policy when full.
    let mut filled = 0u64;
    let mut dropped = false;
    for seq in 0u64..100 {
        let _ = clock.advance(Duration::NANOSECOND);
        match tracer.error(&TraceContext::NONE, "t", "m", &[Field::u64("seq", seq)]) {
            EmitOutcome::Written { .. } => filled += 1,
            EmitOutcome::Dropped => {
                dropped = true;
                break;
            }
            _ => return Err(233),
        }
    }

    check(dropped && filled > 0, 234)?;

    // Switch to DropOldest (flight recorder) and emit 50 more events, forcing wraparound evictions.
    tracer.set_overflow_policy(OverflowPolicy::DropOldest);
    let mut total_evicted = 0usize;
    for seq in 100u64..150 {
        let _ = clock.advance(Duration::NANOSECOND);
        match tracer.warn(&TraceContext::NONE, "t", "evict", &[Field::u64("seq", seq)]) {
            EmitOutcome::Written { evicted, .. } => total_evicted += evicted,
            _ => return Err(235),
        }
    }

    check(total_evicted > 0, 236)?;

    // Every remaining record in the ring must decode cleanly and have monotonically increasing seq.
    let mut prev_ts = 0u64;
    let mut remaining_count = 0usize;
    while let Some(f) = tracer.pop_record_bytes(&mut scratch).map_err(|_| 237)? {
        let r = decode_record(f).map_err(|_| 238)?;
        check(r.timestamp.as_nanos() > prev_ts, 239)?;
        prev_ts = r.timestamp.as_nanos();
        remaining_count += 1;
    }

    check(remaining_count > 0 && tracer.is_empty(), 240)?;

    // TooLarge event.
    let big_msg = [b'x'; 600];
    let big_str = core::str::from_utf8(&big_msg).map_err(|_| 241)?;
    check(
        tracer.error(&TraceContext::NONE, "t", big_str, &[]) == EmitOutcome::TooLarge,
        242,
    )?;

    // drain_formatted partial flush without losing records.
    for i in 0u64..6 {
        let _ = tracer.info(&TraceContext::NONE, "d", "line", &[Field::u64("i", i)]);
    }

    let mut small_out_raw = [const { MaybeUninit::<u8>::uninit() }; 90];
    let mut small_out = ByteBuf::from_uninit_slice(&mut small_out_raw);
    let drained1 = tracer
        .drain_formatted(&mut small_out, &mut scratch)
        .map_err(|_| 243)?;
    check((1..6).contains(&drained1) && !tracer.is_empty(), 244)?;
    let mut rest_out_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut rest_out = ByteBuf::from_uninit_slice(&mut rest_out_raw);
    let drained2 = tracer
        .drain_formatted(&mut rest_out, &mut scratch)
        .map_err(|_| 245)?;
    check(drained1 + drained2 == 6 && tracer.is_empty(), 246)?;

    // DecodeError negative checks.
    check(decode_record(&[]) == Err(DecodeError::Truncated), 247)?;
    let mut bad_ver = [0u8; RECORD_HEADER_LEN];
    bad_ver[0] = u8::try_from(RECORD_HEADER_LEN).map_err(|_| 248)?;
    bad_ver[2] = RECORD_VERSION + 1;
    bad_ver[3] = Level::Info as u8;

    check(
        decode_record(&bad_ver) == Err(DecodeError::UnsupportedVersion(RECORD_VERSION + 1)),
        248,
    )?;

    bad_ver[2] = RECORD_VERSION;
    bad_ver[3] = 99;
    check(
        decode_record(&bad_ver) == Err(DecodeError::InvalidLevel(99)),
        249,
    )?;

    Ok(())
}

fn test_deterministic_fuzz() -> Result<(), i32> {
    let mut rng = Rng::from_seed(Seed::from_u64(0x0404_cafe_babe_1337));
    let iters: usize = if cfg!(miri) { 12 } else { 4_000 };

    let mut fmt_raw = [const { MaybeUninit::<u8>::uninit() }; 128];

    // 1. Round-trip random IPv4, IPv6, SocketAddr, CIDR, and SockAddrStorage.
    for _ in 0..iters {
        let v4 = Ipv4Addr::from_bits(rng.next_u32());
        let mut buf = ByteBuf::from_uninit_slice(&mut fmt_raw);
        let _ = v4.write_to_buf(&mut buf).map_err(|_| 260)?;
        check(Ipv4Addr::parse_bytes(buf.as_bytes()) == Ok(v4), 261)?;

        let hi = u128::from(rng.next_u64());
        let lo = u128::from(rng.next_u64());
        // Bias some zero segments to heavily exercise RFC 5952 compression.
        let bits = if rng.next_u32().trailing_zeros() >= 2 {
            (hi & 0xffff_0000_0000_ffff) << 64 | (lo & 0x0000_ffff_0000_ffff)
        } else {
            (hi << 64) | lo
        };

        let v6 = Ipv6Addr::from_bits(bits);
        buf.clear();
        let _ = v6.write_to_buf(&mut buf).map_err(|_| 262)?;
        check(Ipv6Addr::parse_bytes(buf.as_bytes()) == Ok(v6), 263)?;

        #[allow(clippy::cast_possible_truncation)]
        let port = rng.next_u32() as u16;
        let sa = if (rng.next_u32() & 1) == 0 {
            SocketAddr::V4(SocketAddrV4::new(v4, port))
        } else {
            SocketAddr::V6(SocketAddrV6::new(v6, port, 0, rng.next_u32() & 0xff))
        };

        buf.clear();
        let _ = sa.write_to_buf(&mut buf).map_err(|_| 264)?;
        check(SocketAddr::parse_bytes(buf.as_bytes()) == Ok(sa), 265)?;

        let (storage, socklen) = sa.to_storage();
        check(SocketAddr::from_storage(&storage, socklen) == Ok(sa), 266)?;
    }

    // 2. Adversarial random byte fuzzing of parsers and binary trace decoder.
    let alphabet = b"0123456789abcdefABCDEF.:[]/% \0xyz";
    let mut fuzz_buf = [0u8; 48];
    for _ in 0..iters {
        let len = (rng.next_u32() as usize) % fuzz_buf.len();
        for b in &mut fuzz_buf[..len] {
            let pick = (rng.next_u32() as usize) % alphabet.len();
            *b = alphabet[pick];
        }

        let sample = &fuzz_buf[..len];
        if let Ok(ip) = IpAddr::parse_bytes(sample) {
            let mut out = ByteBuf::from_uninit_slice(&mut fmt_raw);
            let _ = ip.write_to_buf(&mut out).map_err(|_| 267)?;
            check(IpAddr::parse_bytes(out.as_bytes()) == Ok(ip), 268)?;
        }

        if let Ok(sa) = SocketAddr::parse_bytes(sample) {
            let mut out = ByteBuf::from_uninit_slice(&mut fmt_raw);
            let _ = sa.write_to_buf(&mut out).map_err(|_| 269)?;
            check(SocketAddr::parse_bytes(out.as_bytes()) == Ok(sa), 270)?;
        }

        let _ = IpNet::parse_bytes(sample);
        let _ = decode_record(sample);
    }

    // 3. PathBuf normalization idempotence fuzzing.
    let tokens: [&[u8]; 7] = [b"/", b".", b"..", b"a", b"bb", b"/", b"c"];
    let mut p_in_raw = [const { MaybeUninit::<u8>::uninit() }; 96];
    let mut p1_raw = [const { MaybeUninit::<u8>::uninit() }; 96];
    let mut p2_raw = [const { MaybeUninit::<u8>::uninit() }; 96];

    for _ in 0..(iters / 2) {
        let mut p_in = ByteBuf::from_uninit_slice(&mut p_in_raw);
        let segs = 1 + ((rng.next_u32() as usize) % 10);
        for s in 0..segs {
            if s > 0 && (rng.next_u32() & 1) == 0 {
                let _ = p_in.put_u8(b'/');
            }

            let tok = tokens[(rng.next_u32() as usize) % tokens.len()];
            let _ = p_in.put_slice(tok);
        }

        let slice = PathSlice::from_bytes(p_in.as_bytes()).map_err(|_| 271)?;
        let mut p1 = PathBuf::from_uninit_slice(&mut p1_raw).map_err(|_| 272)?;
        let mut p2 = PathBuf::from_uninit_slice(&mut p2_raw).map_err(|_| 273)?;
        p1.normalize_from(slice).map_err(|_| 274)?;
        p2.normalize_from(p1.as_path_slice()).map_err(|_| 275)?;
        check(p1 == p2, 276)?;
        check(p1.as_bytes_with_nul().last() == Some(&0), 277)?;
    }

    // 4. Tracer flight-recorder accounting fuzz across many wraparounds.
    let clock = ManualClock::at_epoch();
    let mut ring_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut tracer = Tracer::from_uninit_slice(
        &mut ring_raw,
        &clock,
        Level::Trace,
        OverflowPolicy::DropOldest,
    )
    .ok_or(278)?;
    let mut popped = 0u64;
    let mut scratch = [0u8; 256];

    for step in 0..(iters / 2) {
        let _ = clock.advance(Duration::NANOSECOND);
        let _ = tracer.info(
            &TraceContext::new(1, step as u64 + 1, true),
            "fz",
            "ev",
            &[Field::u64("k", rng.next_u64())],
        );

        if rng.next_u32().trailing_zeros() >= 2
            && let Some(frame) = tracer.pop_record_bytes(&mut scratch).map_err(|_| 279)?
        {
            let _ = decode_record(frame).map_err(|_| 280)?;
            popped += 1;
        }
    }

    while let Some(frame) = tracer.pop_record_bytes(&mut scratch).map_err(|_| 281)? {
        let _ = decode_record(frame).map_err(|_| 282)?;
        popped += 1;
    }

    let stats = tracer.stats();
    check(stats.written_events == popped + stats.evicted_events, 283)?;

    Ok(())
}

#[cfg(not(miri))]
#[inline(never)]
fn run_prefaulted_tracer_pass(
    tracer: &mut Tracer<'_, &ManualClock>,
    clock: &ManualClock,
    scratch: &mut [u8; 256],
) -> Result<(), i32> {
    for i in 0u64..1000 {
        let _ = clock.advance(Duration::MICROSECOND);
        let _ = tracer.info(
            &TraceContext::new(1, i + 1, true),
            "pf",
            "steady",
            &[
                Field::u64("i", i),
                Field::ip("ip", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ],
        );

        if let Some(frame) = tracer.pop_record_bytes(scratch).map_err(|_| 301)? {
            let _ = decode_record(frame).map_err(|_| 302)?;
        }
    }

    Ok(())
}

#[cfg(not(miri))]
fn test_guard_page_boundaries(args: &ProcessArgs) -> Result<(), i32> {
    // Allocate a guard-paged MemoryMap (`PROT_NONE` pages on both ends).
    let mut map = MemoryMap::new(4096, args).map_err(|_| 290)?;
    let mut arena = map.arena();
    let page_len = arena.remaining();
    let page = arena.alloc_zeroed::<u8>(page_len).map_err(|_| 290)?;

    // Place input slices flush against BOTH lower and upper `PROT_NONE` guard pages.
    let samples: [&[u8]; 4] = [
        b"255.255.255.255",
        b"2001:db8::ffff:192.0.2.128",
        b"[fe80::1%42]:65535",
        b"/var/lib/carbyne/wal/0001.seg",
    ];

    for sample in samples {
        page[..sample.len()].copy_from_slice(sample);
        let head_ro: &[u8] = &page[..sample.len()];
        let _ = carbyne_sys::mem::rfind_byte(head_ro, b'/');
        let _ = carbyne_sys::mem::rfind_byte(head_ro, b'x');

        let start = page_len - sample.len();
        page[start..].copy_from_slice(sample);
        // Slice ending at the exact last byte before the PROT_NONE guard page.
        let tail_ro: &[u8] = &page[start..];
        let _ = IpAddr::parse_bytes(tail_ro);
        let _ = SocketAddr::parse_bytes(tail_ro);
        let _ = carbyne_sys::mem::rfind_byte(tail_ro, b'/');
        let _ = carbyne_sys::mem::rfind_byte(tail_ro, b'x');
        let ps = PathSlice::from_bytes(tail_ro).map_err(|_| 291)?;
        check(ps.len() == sample.len(), 292)?;
    }

    // Place PathBuf backing slice flush against the upper guard page with exact-fit capacity.
    let mut map2 = MemoryMap::new(4096, args).map_err(|_| 293)?;
    let mut arena2 = map2.arena();
    let p2_len = arena2.remaining();
    let p2_buf = arena2.alloc_uninit::<u8>(p2_len).map_err(|_| 293)?;
    let pb_slice = &mut p2_buf[p2_len - 16..];
    let mut pb = PathBuf::from_uninit_slice(pb_slice).map_err(|_| 294)?;
    // Capacity is 15 bytes (+ 1 NUL at the very last byte before PROT_NONE).
    pb.set_bytes(b"0123456789abcde").map_err(|_| 295)?;
    check(pb.as_cstr() == c"0123456789abcde", 296)?;

    check(
        pb.set_bytes(b"0123456789abcdef") == Err(PathError::CapacityExceeded),
        297,
    )?;

    // Place Arena-backed Tracer inside pre-faulted MemoryMap and verify zero page faults in steady state.
    let mut map3 = MemoryMap::new(65536, args).map_err(|_| 298)?;
    let mut arena3 = map3.arena();
    let clock = ManualClock::at_epoch();
    let mut tracer = Tracer::new_in(
        &mut arena3,
        4096,
        &clock,
        Level::Info,
        OverflowPolicy::DropOldest,
    )
    .map_err(|_| 299)?;

    let mut scratch = [0u8; 256];
    // Warm up one full pass (`#[inline(never)]`) so user-mode emulators (QEMU TCG) finish
    // JIT-translating the loop's basic blocks before measuring steady-state page faults.
    run_prefaulted_tracer_pass(&mut tracer, &clock, &mut scratch)?;

    let pf_before = carbyne_sys::page_fault_counts().map_err(|_| 300)?;
    run_prefaulted_tracer_pass(&mut tracer, &clock, &mut scratch)?;
    let pf_after = carbyne_sys::page_fault_counts().map_err(|_| 303)?;
    let minor_delta = pf_after.minor.saturating_sub(pf_before.minor);
    let major_delta = pf_after.major.saturating_sub(pf_before.major);
    check(minor_delta <= 2 && major_delta == 0, 304)?;

    Ok(())
}

#[cfg(miri)]
fn test_guard_page_boundaries(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(4096, args).map_err(|_| 290)?;
    let mut arena = map.arena();
    let mut pb = PathBuf::new_in(&mut arena, 32).map_err(|_| 291)?;
    pb.set_bytes(b"miri/path").map_err(|_| 292)?;
    check(pb.as_cstr() == c"miri/path", 293)?;

    let clock = ManualClock::at_epoch();
    let mut tracer = Tracer::new_in(
        &mut arena,
        512,
        &clock,
        Level::Info,
        OverflowPolicy::DropOldest,
    )
    .map_err(|_| 294)?;
    let _ = tracer.info(&TraceContext::NONE, "miri", "ok", &[Field::u64("x", 7)]);
    let mut scratch = [0u8; 128];
    let f = tracer
        .pop_record_bytes(&mut scratch)
        .map_err(|_| 295)?
        .ok_or(296)?;
    let _ = decode_record(f).map_err(|_| 297)?;
    Ok(())
}

fn test_audit_regressions(args: &ProcessArgs) -> Result<(), i32> {
    // 1. Display padding/alignment/fill formatting across net, path, and trace types.
    let mut pad_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut fs = FixedStr::from_uninit_slice(&mut pad_raw);
    write!(&mut fs, "{:>13}", Ipv4Addr::LOCALHOST).map_err(|_| 310)?;
    check(fs.as_str() == "    127.0.0.1", 310)?;
    fs.clear();
    write!(&mut fs, "{:<7}", Ipv6Addr::LOCALHOST).map_err(|_| 311)?;
    check(fs.as_str() == "::1    ", 311)?;
    fs.clear();
    write!(
        &mut fs,
        "{:>16}",
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80)
    )
    .map_err(|_| 312)?;
    check(fs.as_str() == "    127.0.0.1:80", 312)?;
    fs.clear();
    write!(
        &mut fs,
        "{:>12}",
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 80, 0, 0)
    )
    .map_err(|_| 313)?;
    check(fs.as_str() == "    [::1]:80", 313)?;
    fs.clear();
    let net4 = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).map_err(|_| 314)?;
    write!(&mut fs, "{net4:>14}").map_err(|_| 314)?;
    check(fs.as_str() == "    10.0.0.0/8", 314)?;
    fs.clear();
    let net6 = Ipv6Net::new(Ipv6Addr::LOCALHOST, 128).map_err(|_| 315)?;
    write!(&mut fs, "{net6:>10}").map_err(|_| 315)?;
    check(fs.as_str() == "   ::1/128", 315)?;
    fs.clear();
    write!(&mut fs, "{:>8}", Level::Info).map_err(|_| 316)?;
    check(fs.as_str() == "    INFO", 316)?;
    fs.clear();
    write!(&mut fs, "{:>28}", PathError::EscapesRoot).map_err(|_| 317)?;
    check(fs.as_str() == "path escapes capability root", 317)?;

    // 2. Error classification at numeric/delimiter boundaries.
    check(
        Ipv4Net::parse_str("10.0.0.0/65536") == Err(AddrParseError::InvalidPrefixLen),
        318,
    )?;

    check(
        Ipv6Net::parse_str("::1/65536") == Err(AddrParseError::InvalidPrefixLen),
        319,
    )?;

    check(
        SocketAddrV4::parse_str("1.2.3.4bad:80") == Err(AddrParseError::InvalidSyntax),
        320,
    )?;

    check(
        SocketAddrV6::parse_str("[::1/64]:80") == Err(AddrParseError::InvalidSyntax),
        321,
    )?;

    // 3. PathSlice::parent, file_name, ends_with, DoubleEndedIterator, and PathBuf::pop parity.
    let parent_cases: [(&str, Option<&[u8]>); 9] = [
        ("", None),
        ("/", None),
        ("///.", None),
        ("/.", None),
        (".", Some(b"")),
        ("./.", Some(b"")),
        ("a/.", Some(b"")),
        ("/a/.", Some(b"/")),
        ("f.tar.gz/.././x.", Some(b"f.tar.gz/..")),
    ];

    for (inp, exp) in parent_cases {
        let p = PathSlice::from_utf8(inp).map_err(|_| 322)?;
        check(p.parent().map(PathSlice::as_bytes) == exp, 323)?;
    }

    let p_dot_trail = PathSlice::from_utf8("dir/sub/.").map_err(|_| 324)?;
    check(
        p_dot_trail.file_name().map(PathSlice::as_bytes) == Some(b"sub".as_slice()),
        324,
    )?;

    check(
        p_dot_trail.ends_with(PathSlice::from_utf8("sub").map_err(|_| 325)?),
        325,
    )?;

    let mut comps = PathSlice::from_utf8("/alpha/./beta//gamma/")
        .map_err(|_| 326)?
        .components();
    check(
        comps.next_back().map(Component::as_slice)
            == Some(PathSlice::from_utf8("gamma").map_err(|_| 326)?),
        326,
    )?;

    check(comps.as_path().as_bytes() == b"/alpha/./beta", 327)?;
    check(comps.next() == Some(Component::RootDir), 328)?;
    check(comps.as_path().as_bytes() == b"alpha/./beta", 329)?;

    let mut pb_raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut pb = PathBuf::from_uninit_slice(&mut pb_raw).map_err(|_| 330)?;
    pb.set_bytes(b"/.").map_err(|_| 330)?;
    check(!pb.pop() && pb == "/.", 331)?;
    pb.set_bytes(b"a/.").map_err(|_| 332)?;
    check(pb.pop() && pb.is_empty() && pb.as_cstr() == c"", 332)?;

    // 4. PathBuf::normalize_from & normalize_beneath atomicity, cancelled long segments, and >512B path.
    let mut tiny_raw = [const { MaybeUninit::<u8>::uninit() }; 9]; // usable capacity = 8 bytes
    let mut tiny_pb = PathBuf::from_uninit_slice(&mut tiny_raw).map_err(|_| 333)?;
    tiny_pb.set_bytes(b"keep").map_err(|_| 333)?;

    check(
        tiny_pb.normalize_beneath(PathSlice::from_utf8("../escape").map_err(|_| 334)?)
            == Err(PathError::EscapesRoot),
        334,
    )?;

    check(tiny_pb == "keep" && tiny_pb.as_cstr() == c"keep", 335)?;
    check(
        tiny_pb.normalize_from(PathSlice::from_utf8("0123456789").map_err(|_| 336)?)
            == Err(PathError::CapacityExceeded),
        336,
    )?;

    check(tiny_pb == "keep" && tiny_pb.as_cstr() == c"keep", 337)?;
    // Long segment cancelled by `..` fits inside 8-byte PathBuf!
    tiny_pb
        .normalize_beneath(
            PathSlice::from_utf8("0123456789abcdef/../ok/./sub/..").map_err(|_| 338)?,
        )
        .map_err(|_| 338)?;
    check(tiny_pb == "ok" && tiny_pb.as_cstr() == c"ok", 339)?;

    // >512B input exercising 2-pass large normalizer.
    let mut long_in_raw = [const { MaybeUninit::<u8>::uninit() }; 700];
    let mut long_in = ByteBuf::from_uninit_slice(&mut long_in_raw);
    for _ in 0..36 {
        let _ = long_in.put_slice(b"segment_abcdefgh/./cancel_me/../");
    }

    let _ = long_in.put_slice(b"leaf.wal");
    check(long_in.len() > 512, 340)?;
    let mut long_out_raw = [const { MaybeUninit::<u8>::uninit() }; 700];
    let mut long_pb = PathBuf::from_uninit_slice(&mut long_out_raw).map_err(|_| 341)?;
    long_pb
        .normalize_beneath(PathSlice::from_bytes(long_in.as_bytes()).map_err(|_| 341)?)
        .map_err(|_| 341)?;

    check(
        long_pb
            .as_path_slice()
            .ends_with(PathSlice::from_utf8("segment_abcdefgh/leaf.wal").map_err(|_| 342)?),
        342,
    )?;

    // 5. OpenFlags access-mode helpers & OpenHow Linux SYS_OPENAT2 flag validation.
    check(
        OpenFlags::RDONLY.is_read_only()
            && !OpenFlags::WRONLY.is_read_only()
            && OpenFlags::WRONLY.is_write_only()
            && OpenFlags::RDWR.is_read_write()
            && (OpenFlags::RDWR | OpenFlags::CREAT).access_mode() == OpenFlags::RDWR,
        343,
    )?;

    check(
        OpenHow::new(
            OpenFlags::from_bits(1u32 << 20),
            FileMode::ZERO,
            ResolveFlags::BENEATH,
        ) == Err(OpenHowError::InvalidFlags),
        349,
    )?;

    // 6. Logfmt control-byte / ANSI / newline injection escaping & key/target quoting.
    let clock = ManualClock::at_epoch();
    let mut map = MemoryMap::new(16384, args).map_err(|_| 350)?;
    let mut arena = map.arena();
    let mut arena_pb = arena.carve_path_buf(64).map_err(|_| 350)?;
    arena_pb.set_bytes(b"carved/ok").map_err(|_| 350)?;
    check(arena_pb.as_cstr() == c"carved/ok", 350)?;

    let mut tracer = arena
        .carve_tracer(2048, &clock, Level::Trace, OverflowPolicy::DropOldest)
        .map_err(|_| 351)?;
    let _ = tracer.info(
        &TraceContext::new(9, 9, false),
        "bad target\nforged=1",
        "nul=\x00 ansi=\x1b[31m del=\x7f utf8=λ",
        &[Field::str("bad key=x\n", "v\x0b\x0c"), Field::u64("", 1)],
    );

    let mut scratch = [0u8; 256];
    let frame = tracer
        .pop_record_bytes(&mut scratch)
        .map_err(|_| 352)?
        .ok_or(352)?;
    let rec = decode_record(frame).map_err(|_| 353)?;
    let mut buf_backing = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut tb = ByteBuf::from_uninit_slice(&mut buf_backing);
    let mut str_backing = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut ts = FixedStr::from_uninit_slice(&mut str_backing);
    let len_bytes = format_record_text(&rec, &mut tb).map_err(|_| 354)?;
    let len_str = format_record_str(&rec, &mut ts).map_err(|_| 355)?;
    check(len_bytes == len_str && tb.as_bytes() == ts.as_bytes(), 356)?;
    let line = tb.as_bytes();
    check(line.last() == Some(&b'\n'), 357)?;
    let body = &line[..line.len() - 1];
    check(!body.iter().any(|&b| b < 0x20 || b == 0x7f), 358)?;

    // 7. Tracer::consume_raw_bytes partial-flush resynchronization & zero-scratch drain_formatted.
    let mut ring_backing2 = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut sm_tr = Tracer::from_uninit_slice(
        &mut ring_backing2,
        &clock,
        Level::Info,
        OverflowPolicy::DropOldest,
    )
    .ok_or(359)?;
    let EmitOutcome::Written { bytes: flen1, .. } = sm_tr.info(
        &TraceContext::NONE,
        "a",
        "fake_\x18\x00\x01\x03_hdr",
        &[Field::u64("k", 1)],
    ) else {
        return Err(360);
    };

    let _ = sm_tr.info(
        &TraceContext::NONE,
        "b",
        "second_frame",
        &[Field::u64("k", 2)],
    );
    // Consume 1 byte (splitting the u16 header!) then 10 more bytes of frame 1.
    check(sm_tr.consume_raw_bytes(1) == 1, 361)?;
    check(sm_tr.consume_raw_bytes(10) == 10, 361)?;

    check(
        sm_tr.pop_record_bytes(&mut scratch) == Err(PopRecordError::CorruptFrame),
        362,
    )?;

    // Finish consuming frame 1 -> ring head must now align cleanly on frame 2!
    let rem1 = flen1 - 11;
    check(sm_tr.consume_raw_bytes(rem1) == rem1, 363)?;
    tb.clear();
    let drained = sm_tr.drain_formatted(&mut tb, &mut []).map_err(|_| 364)?;
    check(drained == 1 && sm_tr.is_empty(), 365)?;

    // Also test DropOldest while a partial frame is at head:
    let _ = sm_tr.info(
        &TraceContext::NONE,
        "a",
        "partial_victim",
        &[Field::u64("k", 10)],
    );
    let _ = sm_tr.consume_raw_bytes(7);
    for seq in 0..8u64 {
        let _ = sm_tr.info(
            &TraceContext::NONE,
            "b",
            "wrap_survivor",
            &[Field::u64("k", seq)],
        );
    }

    tb.clear();
    let mut big_out_raw = [const { MaybeUninit::<u8>::uninit() }; 1024];
    let mut big_out = ByteBuf::from_uninit_slice(&mut big_out_raw);
    let drained_after_evict = sm_tr
        .drain_formatted(&mut big_out, &mut [])
        .map_err(|_| 366)?;
    check(drained_after_evict > 0 && sm_tr.is_empty(), 367)?;

    // 8. SIMD rfind_byte verification across alignments and lengths (Miri + x86_64 + aarch64).
    let mut rb = [b'.'; 160];
    let lens: [usize; 10] = [0, 1, 15, 16, 17, 31, 32, 63, 64, 133];
    for align in 0..8usize {
        for &len in &lens {
            let sub = &mut rb[align..align + len];
            check(carbyne_sys::mem::rfind_byte(sub, b'/').is_none(), 368)?;
            if len > 0 {
                sub[0] = b'/';
                sub[len - 1] = b'/';
                check(
                    carbyne_sys::mem::rfind_byte(sub, b'/') == Some(len - 1),
                    369,
                )?;

                if len > 1 {
                    sub[len - 1] = b'.';
                    check(carbyne_sys::mem::rfind_byte(sub, b'/') == Some(0), 370)?;
                }

                sub[0] = b'.';
            }
        }
    }

    Ok(())
}

fn test_slog_json_and_console() -> Result<(), i32> {
    let clock = ManualClock::at_epoch();
    let _ = clock.advance(Duration::from_nanos(42_000));
    let mut ring_raw = [const { MaybeUninit::<u8>::uninit() }; 1024];
    let mut tr = Tracer::from_uninit_slice(
        &mut ring_raw,
        &clock,
        Level::Trace,
        OverflowPolicy::DropNewest,
    )
    .ok_or(380)?;

    let _ = tr.warn(
        &TraceContext::new(7, 0xab, false),
        "carbyne::http",
        "bad \"quote\"\\line\n\x01",
        &[
            Field::u64("status", 503),
            Field::bool("retry", true),
            Field::str("path", "/api/v1"),
        ],
    );

    let mut out_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut out = ByteBuf::from_uninit_slice(&mut out_raw);
    let n_json = tr.drain_json(&mut out, &mut []).map_err(|_| 381)?;
    check(n_json == 1 && tr.is_empty(), 382)?;
    let js = core::str::from_utf8(out.as_bytes()).map_err(|_| 383)?;

    check(
        js == "{\"ts_ns\":42000,\"level\":\"WARN\",\"trace_id\":\"00000000000000000000000000000007\",\"span_id\":\"00000000000000ab\",\"trace_flags\":\"00\",\"target\":\"carbyne::http\",\"msg\":\"bad \\\"quote\\\"\\\\line\\n\\u0001\",\"status\":503,\"retry\":true,\"path\":\"/api/v1\"}\n",
        384,
    )?;

    // Console plain & ANSI
    let _ = tr.info(
        &TraceContext::NONE,
        "net",
        "ready",
        &[Field::u64("port", 8080), Field::str("mode", "h2c")],
    );

    out.clear();
    let n_con = tr
        .drain_console(&mut out, &mut [], false)
        .map_err(|_| 385)?;
    check(n_con == 1, 386)?;
    let plain = core::str::from_utf8(out.as_bytes()).map_err(|_| 387)?;

    check(
        plain == "42000ns INFO  net: ready port=8080 mode=h2c\n",
        388,
    )?;

    let _ = tr.error(
        &TraceContext::NONE,
        "wal",
        "corrupt",
        &[Field::i64("code", -5)],
    );
    out.clear();
    let n_ansi = tr.drain_console(&mut out, &mut [], true).map_err(|_| 389)?;
    check(n_ansi == 1, 390)?;
    let colored = core::str::from_utf8(out.as_bytes()).map_err(|_| 391)?;

    check(
        colored.contains("\x1b[1;31mERROR\x1b[0m") && colored.contains("\x1b[36mcode\x1b[0m=-5"),
        392,
    )?;

    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    if let Err(code) = test_ipv4() {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    if let Err(code) = test_ipv6() {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    if let Err(code) = test_socket_addr_and_cidr_and_raw() {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    if let Err(code) = test_path_and_capabilities() {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    if let Err(code) = test_trace_sink() {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    if let Err(code) = test_slog_json_and_console() {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    // Miri would take half a minute for this, and the log has no unsafe code.
    if !cfg!(miri)
        && let Err(code) = domain_logs::test_logs_as_otlp(args)
    {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    if let Err(code) = test_deterministic_fuzz() {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    if let Err(code) = test_guard_page_boundaries(&args) {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    if let Err(code) = test_audit_regressions(&args) {
        return carbyne_prop::fail_status("domain_suite", code);
    }

    let _ = carbyne_sys::write_stdout_all(b"domain_suite ok\n");
    0
}
