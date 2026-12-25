#![no_std]
#![no_main]
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use core::mem::MaybeUninit;

use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, InlineVec};
use carbyne_net::{
    ArenaNetExt, DEFAULT_EDNS_UDP_SIZE, DNS_PORT, DnsClass, DnsHeader, DnsMessage, DnsName,
    DnsOpcode, DnsRcode, DnsRdata, DnsRecord, DnsRecordType, DnsWireError, Host, IpAddr, IpNet,
    Ipv4Addr, Ipv4Net, Ipv6Addr, Ipv6Net, ResolvConfig, SocketAddr, SocketAddrV4, SocketAddrV6,
    TxtIter, Uri, UriError, decode_dns_tcp_frame, encode_dns_message, encode_dns_query,
    encode_dns_tcp_frame, lookup_hosts, lookup_hosts_with,
};
use carbyne_prop::PropRunner;

fn check(cond: bool, code: i32) {
    if !cond {
        carbyne_prop::fail_exit("net_suite", code);
    }
}

fn map_test_mem(size: usize, page_size: usize) -> MemoryMap {
    let mut cfg = MapConfig::for_page_size(page_size);
    cfg.guard = GuardPolicy::None;
    cfg.huge_pages = HugePagePolicy::None;
    cfg.prefault = PrefaultPolicy::Lazy;
    cfg.exclude_core_dump = false;
    let Ok(m) = MemoryMap::with_config(size, cfg) else {
        carbyne_sys::exit(9);
    };

    m
}

#[derive(Debug, Clone, Copy)]
enum LpmV4Op {
    Insert(Ipv4Net, u32),
    Remove(usize),
    Lookup(Ipv4Addr),
    LookupNear(usize, u32),
}

#[derive(Debug, Clone, Copy)]
enum LpmV6Op {
    Insert(Ipv6Net, u16),
    Remove(usize),
    Lookup(Ipv6Addr),
    LookupNear(usize, u128),
}

fn test_lpm_ipv4_differential_oracle(page_size: usize, runner: &mut PropRunner) {
    let mut map = map_test_mem(128 * 1024, page_size);
    let max_ops = if cfg!(miri) { 32usize } else { 160usize };
    let default_net = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).unwrap();

    let res = runner.check_ops::<LpmV4Op, 160, i32, _, _>(
        "lpm_ipv4_model",
        64,
        4,
        LpmV4Op::Lookup(Ipv4Addr::UNSPECIFIED),
        |rng, buf| {
            let len = rng.range_usize(max_ops) + 1;
            for (step, slot) in buf.iter_mut().take(len).enumerate() {
                let raw_ip = rng.next_u32();
                let plen = if rng.range_u32(8) == 0 {
                    match rng.range_u32(4) {
                        0 => 0,
                        1 => 8,
                        2 => 24,
                        _ => 32,
                    }
                } else {
                    rng.range_u32(33) as u8
                };
                let net = Ipv4Net::new(Ipv4Addr::from_bits(raw_ip), plen)
                    .unwrap()
                    .trunc();
                *slot = match rng.range_u32(10) {
                    0..=3 => {
                        let val = (step as u32).wrapping_mul(2_654_435_761) ^ 0xA5A5;
                        LpmV4Op::Insert(net, val)
                    }
                    4..=5 => LpmV4Op::Remove(rng.range_usize(128)),
                    6..=7 => LpmV4Op::LookupNear(rng.range_usize(128), raw_ip),
                    _ => LpmV4Op::Lookup(Ipv4Addr::from_bits(raw_ip)),
                };
            }
            len
        },
        |ops| {
            let mut arena = map.arena();
            let mut trie = arena.carve_ipv4_trie::<u32>(512).unwrap();
            let mut oracle: [(Ipv4Net, u32); 128] = [(default_net, 0); 128];
            if trie.insert(default_net, 1).unwrap().is_some() {
                return Err(10);
            }
            oracle[0] = (default_net, 1);
            let mut oracle_len = 1usize;

            for &op in ops {
                match op {
                    LpmV4Op::Insert(net, val) => {
                        if oracle_len < 120 {
                            let got = trie.insert(net, val).unwrap();
                            let mut prev = None;
                            for entry in oracle.iter_mut().take(oracle_len) {
                                if entry.0 == net {
                                    prev = Some(entry.1);
                                    entry.1 = val;
                                    break;
                                }
                            }
                            if prev.is_none() {
                                oracle[oracle_len] = (net, val);
                                oracle_len += 1;
                            }
                            if got != prev {
                                return Err(11);
                            }
                        }
                    }
                    LpmV4Op::Remove(pick_raw) => {
                        if oracle_len > 0 {
                            let pick = pick_raw % oracle_len;
                            let victim = oracle[pick].0;
                            let expected = oracle[pick].1;
                            if trie.remove(victim) != Some(expected) {
                                return Err(12);
                            }
                            oracle[pick] = oracle[oracle_len - 1];
                            oracle_len -= 1;
                        }
                    }
                    LpmV4Op::Lookup(probe) => {
                        let mut best: Option<(Ipv4Net, u32)> = None;
                        for &(o_net, o_val) in oracle.iter().take(oracle_len) {
                            if o_net.contains(probe)
                                && best.is_none_or(|(b_net, _)| {
                                    o_net.prefix_len() > b_net.prefix_len()
                                })
                            {
                                best = Some((o_net, o_val));
                            }
                        }
                        let got = trie.longest_match(probe).map(|(n, &v)| (n, v));
                        if got != best {
                            return Err(13);
                        }
                    }
                    LpmV4Op::LookupNear(pick_raw, raw_ip) => {
                        let probe = if oracle_len > 0 {
                            let pick = pick_raw % oracle_len;
                            let base = oracle[pick].0.addr().to_bits();
                            let jitter = raw_ip & !oracle[pick].0.netmask_bits();
                            Ipv4Addr::from_bits(base | jitter)
                        } else {
                            Ipv4Addr::from_bits(raw_ip)
                        };
                        let mut best: Option<(Ipv4Net, u32)> = None;
                        for &(o_net, o_val) in oracle.iter().take(oracle_len) {
                            if o_net.contains(probe)
                                && best.is_none_or(|(b_net, _)| {
                                    o_net.prefix_len() > b_net.prefix_len()
                                })
                            {
                                best = Some((o_net, o_val));
                            }
                        }
                        let got = trie.longest_match(probe).map(|(n, &v)| (n, v));
                        if got != best {
                            return Err(13);
                        }
                    }
                }
                if trie.len() != oracle_len {
                    return Err(14);
                }
                if trie.active_nodes() > oracle_len.saturating_mul(2) {
                    return Err(15);
                }
            }

            while oracle_len > 0 {
                oracle_len -= 1;
                let (net, val) = oracle[oracle_len];
                if trie.remove(net) != Some(val) {
                    return Err(16);
                }
            }
            if !trie.is_empty() {
                return Err(17);
            }
            if trie.active_nodes() != 0 {
                return Err(18);
            }
            Ok(())
        },
    );
    check(res.is_ok(), 18);

    // Atomic CapError test.
    let mut arena = map.arena();
    let mut tiny = arena.carve_ipv4_trie::<u32>(2).unwrap();
    let n1 = Ipv4Net::parse_str("10.0.0.0/24").unwrap();
    let n2 = Ipv4Net::parse_str("192.168.1.0/24").unwrap();
    check(tiny.insert(n1, 100).unwrap().is_none(), 19);
    check(tiny.insert(n2, 200) == Err(CapError), 20);
    check(tiny.len() == 1, 21);
    check(tiny.active_nodes() == 1, 22);
    check(tiny.get_exact(n1) == Some(&100), 23);
}

fn test_lpm_ipv6_and_dual_stack(page_size: usize, runner: &mut PropRunner) {
    let mut map = map_test_mem(128 * 1024, page_size);
    let max_ops = if cfg!(miri) { 24usize } else { 128usize };
    let default_v6 = Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).unwrap();

    let res = runner.check_ops::<LpmV6Op, 128, i32, _, _>(
        "lpm_ipv6_model",
        48,
        3,
        LpmV6Op::Lookup(Ipv6Addr::UNSPECIFIED),
        |rng, buf| {
            let len = rng.range_usize(max_ops) + 1;
            for (step, slot) in buf.iter_mut().take(len).enumerate() {
                let hi = u128::from(rng.next_u64());
                let lo = u128::from(rng.next_u64());
                let bits = (hi << 64) | lo;
                let plen = rng.range_u32(129) as u8;
                let net = Ipv6Net::new(Ipv6Addr::from_bits(bits), plen)
                    .unwrap()
                    .trunc();
                *slot = match rng.range_u32(10) {
                    0..=3 => LpmV6Op::Insert(net, (step as u16) ^ 0x1337),
                    4..=5 => LpmV6Op::Remove(rng.range_usize(64)),
                    6..=7 => LpmV6Op::LookupNear(rng.range_usize(64), bits),
                    _ => LpmV6Op::Lookup(Ipv6Addr::from_bits(bits)),
                };
            }
            len
        },
        |ops| {
            let mut arena = map.arena();
            let mut trie = arena.carve_ip_trie::<u16>(64, 256).unwrap();
            let mut oracle: [(Ipv6Net, u16); 64] = [(default_v6, 0); 64];
            let mut oracle_len = 0usize;

            for &op in ops {
                match op {
                    LpmV6Op::Insert(net, val) => {
                        if oracle_len < 60 {
                            let got = trie.insert(IpNet::V6(net), val).unwrap();
                            let mut prev = None;
                            for entry in oracle.iter_mut().take(oracle_len) {
                                if entry.0 == net {
                                    prev = Some(entry.1);
                                    entry.1 = val;
                                    break;
                                }
                            }
                            if prev.is_none() {
                                oracle[oracle_len] = (net, val);
                                oracle_len += 1;
                            }
                            if got != prev {
                                return Err(30);
                            }
                        }
                    }
                    LpmV6Op::Remove(pick_raw) => {
                        if oracle_len > 0 {
                            let pick = pick_raw % oracle_len;
                            let victim = oracle[pick].0;
                            let expected = oracle[pick].1;
                            if trie.remove(IpNet::V6(victim)) != Some(expected) {
                                return Err(31);
                            }
                            oracle[pick] = oracle[oracle_len - 1];
                            oracle_len -= 1;
                        }
                    }
                    LpmV6Op::Lookup(probe) => {
                        let mut best: Option<(IpNet, u16)> = None;
                        for &(o_net, o_val) in oracle.iter().take(oracle_len) {
                            if o_net.contains(probe) {
                                let better = match best {
                                    Some((IpNet::V6(b_net), _)) => {
                                        o_net.prefix_len() > b_net.prefix_len()
                                    }
                                    None | Some((IpNet::V4(_), _)) => true,
                                };
                                if better {
                                    best = Some((IpNet::V6(o_net), o_val));
                                }
                            }
                        }
                        let got = trie.longest_match(IpAddr::V6(probe)).map(|(n, &v)| (n, v));
                        if got != best {
                            return Err(32);
                        }
                    }
                    LpmV6Op::LookupNear(pick_raw, bits) => {
                        let probe = if oracle_len > 0 {
                            let pick = pick_raw % oracle_len;
                            let base = oracle[pick].0.addr().to_bits();
                            let jitter = bits & !oracle[pick].0.netmask_bits();
                            Ipv6Addr::from_bits(base | jitter)
                        } else {
                            Ipv6Addr::from_bits(bits)
                        };
                        let mut best: Option<(IpNet, u16)> = None;
                        for &(o_net, o_val) in oracle.iter().take(oracle_len) {
                            if o_net.contains(probe) {
                                let better = match best {
                                    Some((IpNet::V6(b_net), _)) => {
                                        o_net.prefix_len() > b_net.prefix_len()
                                    }
                                    None | Some((IpNet::V4(_), _)) => true,
                                };
                                if better {
                                    best = Some((IpNet::V6(o_net), o_val));
                                }
                            }
                        }
                        let got = trie.longest_match(IpAddr::V6(probe)).map(|(n, &v)| (n, v));
                        if got != best {
                            return Err(32);
                        }
                    }
                }
                if trie.v6().len() != oracle_len {
                    return Err(33);
                }
                if trie.v6().active_nodes() > oracle_len.saturating_mul(2) {
                    return Err(34);
                }
            }
            Ok(())
        },
    );
    check(res.is_ok(), 34);

    let mut arena = map.arena();
    let mut trie = arena.carve_ip_trie::<u16>(64, 256).unwrap();
    let oracle_len = 0usize;

    let mut visited = 0usize;
    trie.v6().for_each_prefix(|_, _| visited += 1);
    check(visited == oracle_len, 35);
    trie.clear();
    check(trie.is_empty(), 36);

    // Atomic `carve_ip_trie` failure leaves arena cursor completely unmodified.
    let rem_before = arena.remaining();
    check(arena.carve_ip_trie::<u64>(64, 1_000_000).is_err(), 37);
    check(arena.remaining() == rem_before, 38);

    // `IpAddr::to_canonical` and `IpNet` helpers.
    let v4 = Ipv4Addr::new(192, 0, 2, 10);
    let mapped = IpAddr::V6(v4.to_ipv6_mapped());
    check(mapped.to_canonical() == IpAddr::V4(v4), 39);
    let super_net = IpNet::parse_str("10.0.0.0/16").unwrap();
    let sub_net = IpNet::parse_str("10.0.5.9/24").unwrap().trunc();

    check(
        sub_net.network() == IpAddr::V4(Ipv4Addr::new(10, 0, 5, 0)),
        39,
    );

    check(
        super_net.contains_net(sub_net) && super_net.overlaps(sub_net),
        39,
    );
}

fn test_dns_wire_roundtrip_and_hostile() {
    let mut raw = [MaybeUninit::<u8>::uninit(); 1024];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let qname = DnsName::parse("api.example.com.").unwrap();
    check(qname.as_str() == "api.example.com", 40);
    check(qname == DnsName::parse("API.Example.COM").unwrap(), 41);

    let qlen = encode_dns_query(
        0xABCD,
        &qname,
        DnsRecordType::A,
        true,
        Some(DEFAULT_EDNS_UDP_SIZE),
        &mut buf,
    )
    .unwrap();
    let msg = DnsMessage::parse(&buf.as_bytes()[..qlen]).unwrap();
    check(msg.header().id == 0xABCD, 42);
    check(!msg.header().is_response, 43);
    check(msg.header().recursion_desired, 44);
    check(msg.header().qdcount == 1 && msg.header().arcount == 1, 45);
    let q = msg.questions().next().unwrap();

    check(
        q.name == qname && q.qtype == DnsRecordType::A && q.qclass == DnsClass::In,
        46,
    );

    let opt = msg.additionals().next().unwrap();
    check(
        matches!(
            opt.rdata,
            DnsRdata::Opt {
                udp_payload_size: 1232,
                ..
            }
        ),
        47,
    );

    let target = DnsName::parse("svc.example.com").unwrap();
    let ns_name = DnsName::parse("ns1.example.com").unwrap();
    let rname = DnsName::parse("hostmaster.example.com").unwrap();
    let txt_raw = b"\x05hello\x05world";

    let answers = [
        DnsRecord {
            name: qname,
            rtype: DnsRecordType::Cname,
            class: DnsClass::In,
            ttl: 60,
            rdata: DnsRdata::Cname(target),
        },
        DnsRecord {
            name: target,
            rtype: DnsRecordType::A,
            class: DnsClass::In,
            ttl: 300,
            rdata: DnsRdata::A(Ipv4Addr::new(10, 0, 0, 42)),
        },
        DnsRecord {
            name: target,
            rtype: DnsRecordType::Aaaa,
            class: DnsClass::In,
            ttl: 300,
            rdata: DnsRdata::Aaaa(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 42)),
        },
        DnsRecord {
            name: target,
            rtype: DnsRecordType::Mx,
            class: DnsClass::In,
            ttl: 120,
            rdata: DnsRdata::Mx {
                preference: 10,
                exchange: ns_name,
            },
        },
        DnsRecord {
            name: target,
            rtype: DnsRecordType::Txt,
            class: DnsClass::In,
            ttl: 90,
            rdata: DnsRdata::Txt(txt_raw),
        },
        DnsRecord {
            name: target,
            rtype: DnsRecordType::Srv,
            class: DnsClass::In,
            ttl: 45,
            rdata: DnsRdata::Srv {
                priority: 1,
                weight: 5,
                port: 8443,
                target: ns_name,
            },
        },
    ];

    let auths = [DnsRecord {
        name: target,
        rtype: DnsRecordType::Soa,
        class: DnsClass::In,
        ttl: 3600,
        rdata: DnsRdata::Soa {
            mname: ns_name,
            rname,
            serial: 20_261_207,
            refresh: 7200,
            retry: 900,
            expire: 1_209_600,
            minimum: 300,
        },
    }];

    let resp_hdr = DnsHeader {
        id: 0xABCD,
        is_response: true,
        opcode: DnsOpcode::Query,
        authoritative: true,
        truncated: false,
        recursion_desired: true,
        recursion_available: true,
        authentic_data: false,
        checking_disabled: false,
        rcode: DnsRcode::NoError,
        qdcount: 0,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    };

    buf.clear();
    let rlen = encode_dns_message(resp_hdr, &[q], &answers, &auths, &[], &mut buf).unwrap();
    let rmsg = DnsMessage::parse(&buf.as_bytes()[..rlen]).unwrap();
    check(rmsg.answers().count() == answers.len(), 48);
    check(rmsg.authorities().count() == 1, 49);

    for (got, want) in rmsg.answers().zip(answers.iter()) {
        check(got == *want, 50);
        if let DnsRdata::Txt(raw_txt) = got.rdata {
            let mut it = TxtIter::new(raw_txt);
            check(it.next() == Some(Ok(b"hello".as_slice())), 51);
            check(it.next() == Some(Ok(b"world".as_slice())), 52);
            check(it.next().is_none(), 53);
        }
    }

    let mut tcp_raw = [MaybeUninit::<u8>::uninit(); 1024];
    let mut tcp_buf = ByteBuf::from_uninit_slice(&mut tcp_raw);
    let flen = encode_dns_tcp_frame(&buf.as_bytes()[..rlen], &mut tcp_buf).unwrap();

    check(
        decode_dns_tcp_frame(&tcp_buf.as_bytes()[..1])
            .unwrap()
            .is_none(),
        54,
    );

    check(
        decode_dns_tcp_frame(&tcp_buf.as_bytes()[..flen - 1])
            .unwrap()
            .is_none(),
        55,
    );

    let (frame, consumed) = decode_dns_tcp_frame(&tcp_buf.as_bytes()[..flen])
        .unwrap()
        .unwrap();
    check(consumed == flen && frame == &buf.as_bytes()[..rlen], 56);

    let compressed_pkt: [u8; 45] = [
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0xC0,
        0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34,
    ];

    let cmsg = DnsMessage::parse(&compressed_pkt).unwrap();
    let ans = cmsg.answers().next().unwrap();
    check(ans.name.as_str() == "example.com", 57);

    check(
        ans.rdata == DnsRdata::A(Ipv4Addr::new(93, 184, 216, 34)),
        58,
    );

    let self_loop = [
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00,
        0x01, 0x00, 0x01,
    ];

    check(
        DnsMessage::parse(&self_loop) == Err(DnsWireError::CompressionLoop),
        59,
    );

    let mutual_loop = [
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0E, 0xC0,
        0x0C, 0x00, 0x01, 0x00, 0x01,
    ];

    check(
        DnsMessage::parse(&mutual_loop) == Err(DnsWireError::CompressionLoop),
        60,
    );

    let header_ptr = [
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x04, 0x00,
        0x01, 0x00, 0x01,
    ];

    check(
        DnsMessage::parse(&header_ptr) == Err(DnsWireError::PointerOutOfBounds),
        61,
    );

    let bad_tag = [
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00,
        0x01, 0x00, 0x01,
    ];

    check(
        DnsMessage::parse(&bad_tag) == Err(DnsWireError::InvalidLabelTag),
        62,
    );

    let huge_counts = [
        0x00, 0x01, 0x81, 0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    ];

    check(
        DnsMessage::parse(&huge_counts) == Err(DnsWireError::TooManyRecords),
        63,
    );

    // Strict RFC 1123 / RFC 3696 hostname validation (`parse_hostname` vs `is_query_domain`).
    check(DnsName::parse_hostname("api-1.example.com.").is_ok(), 64);
    check(DnsName::parse_hostname("-bad.example.com").is_err(), 65);
    check(DnsName::parse_hostname("10.0.0.999").is_err(), 65);
    check(DnsName::parse_hostname("host:443").is_err(), 65);
    check(DnsName::parse_hostname("*.example.com").is_err(), 65);
    check(DnsName::parse_hostname("_srv.example.com").is_err(), 65);

    check(
        DnsName::parse("_https._tcp.example.com")
            .unwrap()
            .is_query_domain(),
        65,
    );

    // RFC 1035 §8 SOA RNAME with embedded literal dot inside the first mailbox wire label.
    let mut soa_pkt_raw = [MaybeUninit::<u8>::uninit(); 128];
    let mut sb = ByteBuf::from_uninit_slice(&mut soa_pkt_raw);
    let _ = sb.put_slice(&[
        0x55, 0x66, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x06, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x25, 0x02, b'n', b's', 0xC0, 0x0C, 0x09, b'h', b'o',
        b's', b't', b'.', b'n', b'a', b'm', b'e', 0xC0, 0x0C, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3,
        0, 0, 0, 4, 0, 0, 0, 45,
    ]);

    let soa_msg = DnsMessage::parse(sb.as_bytes()).unwrap();
    let auth_rr = soa_msg.authorities().next().unwrap();
    check(
        matches!(auth_rr.rdata, DnsRdata::Soa { rname, minimum: 45, .. } if rname.as_str() == "host.name.example"),
        66,
    );

    // RFC 6891 §6.1.1 OPT record validation (`InvalidOptRecord` on non-root owner or duplicate OPT).
    let opt_valid = DnsRecord {
        name: DnsName::root(),
        rtype: DnsRecordType::Opt,
        class: DnsClass::Other(1232),
        ttl: 0,
        rdata: DnsRdata::Opt {
            udp_payload_size: 1232,
            extended_rcode: 1, // BADVERS (1 << 4 | 0 = 16)
            version: 0,
            dnssec_ok: false,
            data: &[],
        },
    };

    buf.clear();
    let olen = encode_dns_message(resp_hdr, &[q], &[], &[], &[opt_valid], &mut buf).unwrap();
    let omsg = DnsMessage::parse(&buf.as_bytes()[..olen]).unwrap();
    check(omsg.opt().is_some() && omsg.extended_rcode() == 16, 67);

    buf.clear();
    let dup_len =
        encode_dns_message(resp_hdr, &[q], &[], &[], &[opt_valid, opt_valid], &mut buf).unwrap();
    check(
        DnsMessage::parse(&buf.as_bytes()[..dup_len]) == Err(DnsWireError::InvalidOptRecord),
        68,
    );

    let mut opt_bad_owner = opt_valid;
    opt_bad_owner.name = qname;
    buf.clear();
    let bad_owner_len =
        encode_dns_message(resp_hdr, &[q], &[], &[], &[opt_bad_owner], &mut buf).unwrap();

    check(
        DnsMessage::parse(&buf.as_bytes()[..bad_owner_len]) == Err(DnsWireError::InvalidOptRecord),
        69,
    );

    // RFC 3986 §3.1/§4.2 URI scheme & empty-authority checks.
    check(
        Uri::parse("1http://evil.com") == Err(UriError::InvalidScheme),
        69,
    );

    check(
        Uri::parse("http_bad://evil.com") == Err(UriError::InvalidScheme),
        69,
    );

    check(
        Uri::parse("127.0.0.1:8080/api") == Err(UriError::InvalidScheme),
        69,
    );

    let file_uri = Uri::parse("file:///etc/hosts").unwrap();
    check(
        file_uri.scheme() == Some("file")
            && file_uri.authority().map(|a| a.host()) == Some(Host::RegName(""))
            && file_uri.path() == "/etc/hosts",
        69,
    );

    check(
        Uri::parse_http_target("http:///etc/passwd") == Err(UriError::InvalidHost),
        69,
    );
}

fn test_hosts_and_resolv_parsers() {
    let hosts = b"\
# Comment line
127.0.0.1\tlocalhost localhost.localdomain # inline comment
::1        localhost ip6-localhost\r\n
fe80::1%eth0 linklocal.internal
10.0.0.5   app.internal APP.INTERNAL api.internal
invalid_ip  ignored.host
10.0.0.5   app.internal
";
    let mut ips: InlineVec<IpAddr, 8> = InlineVec::new();
    let n = lookup_hosts(hosts, "LOCALHOST.", &mut ips);
    check(n == 2, 70);
    check(ips.as_slice()[0] == IpAddr::V4(Ipv4Addr::LOCALHOST), 71);
    check(ips.as_slice()[1] == IpAddr::V6(Ipv6Addr::LOCALHOST), 72);

    ips.clear();
    let n2 = lookup_hosts(hosts, "app.internal", &mut ips);
    check(n2 == 1, 73);

    check(
        ips.as_slice()[0] == IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        74,
    );

    ips.clear();
    check(lookup_hosts(hosts, "linklocal.internal", &mut ips) == 1, 75);
    // `%zone` is forbidden on IPv4 in `/etc/hosts`.
    ips.clear();

    check(
        lookup_hosts(b"127.0.0.1%eth0 badv4.local\n", "badv4.local", &mut ips) == 0,
        75,
    );

    let resolv = b"\
# generated resolv.conf
; semicolon comment
domain old.example
search corp.internal prod.internal.
nameserver 10.0.0.53
nameserver [2001:4860:4860::8888]:5353
nameserver 2001:4860:4860::8844%7
nameserver 10.0.0.54%eth0
nameserver not-an-ip
options ndots:3 timeout:2 attempts:4 rotate edns0 tcp single-request
";
    let cfg = ResolvConfig::parse(resolv);
    check(cfg.nameservers.len() == 3, 76);

    check(
        cfg.nameservers.as_slice()[0]
            == SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 53), DNS_PORT)),
        77,
    );

    check(cfg.nameservers.as_slice()[1].port() == 5353, 78);
    check(
        cfg.nameservers.as_slice()[2]
            == SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::parse_str("2001:4860:4860::8844").unwrap(),
                DNS_PORT,
                0,
                7,
            )),
        79,
    );

    check(cfg.search.len() == 2, 80);
    check(cfg.search.as_slice()[0].as_str() == "corp.internal", 81);
    check(cfg.search.as_slice()[1].as_str() == "prod.internal", 82);

    check(
        cfg.ndots == 3 && cfg.timeout_secs == 2 && cfg.attempts == 4,
        83,
    );

    check(
        cfg.rotate && cfg.edns0 && cfg.use_vc && cfg.single_request,
        84,
    );

    let zoned = b"nameserver fe80::1%eth0\nnameserver fe80::1%9\nnameserver fe80::1%nope\n";
    let zone_index = |name: &str| (name == "eth0").then_some(3);
    let zoned = ResolvConfig::parse_with_zones(zoned, zone_index);
    let scopes = zoned.nameservers.as_slice().iter().map(|ns| match ns {
        SocketAddr::V6(v6) => v6.scope_id(),
        SocketAddr::V4(_) => u32::MAX,
    });
    check(scopes.eq([3, 9, 0]), 86);

    let empty = ResolvConfig::parse(b"").with_default_nameserver();
    check(empty.nameservers.len() == 1, 85);
}

fn test_dns_name_zones() {
    let within = |name: &str, zone: &str| {
        let zone = DnsName::parse(zone).unwrap();
        DnsName::parse(name).unwrap().is_within(&zone)
    };

    check(within("example.com", "example.com"), 91);
    check(within("a.b.Example.COM", "eXample.com."), 91);
    check(within("com", "."), 91);
    check(!within("badexample.com", "example.com"), 92);
    check(!within("com", "example.com"), 92);
    check(!within("example.com.evil", "example.com"), 92);

    let is_query = |name: &str| DnsName::parse(name).unwrap().is_query_domain();
    check(is_query("my_service") && is_query("_sip._tcp.test"), 93);
    check(!is_query("host.my_tld") && !is_query("10.0.0.300"), 93);
}

/// Reading a hosts file in pieces finds what a scan of each line that fits the buffer finds.
fn test_hosts_in_pieces(runner: &mut PropRunner) {
    let res = runner.check("hosts_in_pieces", 2_000, 0, |rng| {
        let mut file = [0u8; 600];
        let mut len = 0usize;
        let mut buf = [0u8; 80];
        let buf = &mut buf[..24 + rng.range_usize(57)];

        // Padding puts lines on both sides of the buffer size, with the text at either end.
        while len < 480 {
            let line: &[u8] = match rng.range_u32(5) {
                0 => b"10.0.0.1 app",
                1 => b"10.0.0.2\tother app",
                2 => b"::1 app # app",
                3 => b"10.0.0.3 other",
                _ => b"",
            };
            let pad = if rng.next_bool() {
                rng.range_usize(90)
            } else {
                0
            };
            let end = len + pad + line.len();
            file[len..end].fill(b' ');
            let at = if rng.next_bool() { len } else { len + pad };
            file[at..at + line.len()].copy_from_slice(line);
            file[end] = b'\n';
            len = end + 1;
        }

        // Sometimes the last line has no newline.
        let file = &file[..len - rng.range_usize(2)];
        let mut want: InlineVec<IpAddr, 8> = InlineVec::new();
        for line in file.split(|&b| b == b'\n').filter(|l| l.len() < buf.len()) {
            let _ = lookup_hosts(line, "app", &mut want);
        }

        let mut rest = file;
        let mut got: InlineVec<IpAddr, 8> = InlineVec::new();
        let read = |out: &mut [u8]| {
            let n = rest.len().min(out.len()).min(1 + rng.range_usize(100));
            let (now, later) = rest.split_at(n);
            out[..n].copy_from_slice(now);
            rest = later;
            n
        };
        let added = lookup_hosts_with(read, buf, "app", &mut got);
        if got.as_slice() == want.as_slice() && added == want.len() {
            Ok(())
        } else {
            Err(94i32)
        }
    });
    check(res.is_ok(), 94);
}

fn test_fuzz_dns_and_guard_pages(page_size: usize, runner: &mut PropRunner) {
    let mut pkt = [0u8; 256];

    let res = runner.check("dns_hosts_resolv_fuzz", 4_000, 64, |rng| {
        let len = rng.range_usize(pkt.len() + 1);
        rng.fill_bytes(&mut pkt[..len]);
        if len >= 14 && rng.range_u32(3) == 0 {
            pkt[4] = 0;
            pkt[5] = 1;
            pkt[6] = 0;
            pkt[7] = rng.next_u8() & 3;
            pkt[8] = 0;
            pkt[9] = 0;
            pkt[10] = 0;
            pkt[11] = 0;
        }

        if let Ok(msg) = DnsMessage::parse(&pkt[..len]) {
            if msg.wire_len() > len {
                return Err(89i32);
            }
            let _ = msg.questions().count();
            let _ = msg.answers().count();
            let _ = msg.authorities().count();
            let _ = msg.additionals().count();
        }

        let _ = decode_dns_tcp_frame(&pkt[..len]);
        let _ = ResolvConfig::parse(&pkt[..len]);
        let mut out: InlineVec<IpAddr, 4> = InlineVec::new();
        let _ = lookup_hosts(&pkt[..len], "example.com", &mut out);
        Ok(())
    });
    check(res.is_ok(), 89);

    // Hardware PROT_NONE guard-page boundary test.
    #[cfg(not(miri))]
    {
        let mut rng = runner.rng_for("dns_guard_pages");
        let mut cfg = MapConfig::for_page_size(page_size);
        cfg.guard = GuardPolicy::Pages(1);
        cfg.huge_pages = HugePagePolicy::None;
        let Ok(mut map) = MemoryMap::with_config(page_size, cfg) else {
            carbyne_sys::exit(90);
        };

        let mut arena = map.arena();
        let slice = arena.alloc_zeroed::<u8>(page_size).unwrap();
        let end = slice.len();

        for tail_len in 0..=64usize {
            let start = end - tail_len;
            rng.fill_bytes(&mut slice[start..end]);
            let _ = DnsMessage::parse(&slice[start..end]);
            let _ = ResolvConfig::parse(&slice[start..end]);
            let mut out: InlineVec<IpAddr, 4> = InlineVec::new();
            let _ = lookup_hosts(&slice[start..end], "localhost", &mut out);
        }
    }
    #[cfg(miri)]
    let _ = page_size;
}

fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    let page_size = args.page_size();
    let mut runner = PropRunner::new(args, "carbyne-net", "net_suite");
    test_lpm_ipv4_differential_oracle(page_size, &mut runner);
    test_lpm_ipv6_and_dual_stack(page_size, &mut runner);
    test_dns_wire_roundtrip_and_hostile();
    test_hosts_and_resolv_parsers();
    test_dns_name_zones();
    test_hosts_in_pieces(&mut runner);
    test_fuzz_dns_and_guard_pages(page_size, &mut runner);
    let _ = carbyne_sys::write_stdout_all(b"net_suite ok\n");
    0
}

carbyne_sys::entry!(main);
