#![no_std]
#![no_main]

use core::hint::black_box;
use core::mem::MaybeUninit;

use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_net::{
    ArenaNetExt, DEFAULT_EDNS_UDP_SIZE, DnsClass, DnsHeader, DnsMessage, DnsName, DnsOpcode,
    DnsQuestion, DnsRcode, DnsRdata, DnsRecord, DnsRecordType, Ipv4Addr, Ipv4Net, Ipv6Addr,
    Ipv6Net, ResolvConfig, encode_dns_message, encode_dns_query,
};
use carbyne_rand::{Rng, Seed};
use carbyne_sys::{ProcessArgs, monotonic_nanos, write_stdout_all};

fn emit_metric(name: &[u8], ops: u64, elapsed_ns: u64) {
    let mut raw = [MaybeUninit::<u8>::uninit(); 160];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = buf.put_slice(b"bench ");
    let _ = buf.put_slice(name);
    let _ = buf.put_slice(b": ");
    let ns_per_op_x100 = elapsed_ns.saturating_mul(100).checked_div(ops).unwrap_or(0);

    let _ = core::fmt::write(
        &mut buf,
        format_args!(
            "{}.{:02} ns/op ({} ops in {} ms)\n",
            ns_per_op_x100 / 100,
            ns_per_op_x100 % 100,
            ops,
            elapsed_ns / 1_000_000
        ),
    );

    let _ = write_stdout_all(buf.as_bytes());
}

fn now_ns() -> u64 {
    monotonic_nanos().unwrap_or(0)
}

#[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let lpm_iters: u64 = if full { 2_000_000 } else { 20_000 };
    let dns_iters: u64 = if full { 500_000 } else { 5_000 };

    let mut cfg = MapConfig::for_args(&args);
    cfg.guard = GuardPolicy::Pages(1);
    cfg.huge_pages = HugePagePolicy::None;
    let Ok(mut map) = MemoryMap::with_config(512 * 1024, cfg) else {
        return 1;
    };

    let mut arena = map.arena();
    let mut trie4 = arena.carve_ipv4_trie::<u32>(3072).unwrap();
    let mut trie6 = arena.carve_ipv6_trie::<u32>(3072).unwrap();
    let mut rng = Rng::from_seed(Seed::from_u64(0x6E65_745F_6265_6E63));

    let _ = trie4.insert(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).unwrap(), 0);
    for i in 1..=1024u32 {
        let ip = Ipv4Addr::from_bits(rng.next_u32());
        let plen = 8 + (rng.range_u64(25).unwrap_or(0) as u8);
        let _ = trie4.insert(Ipv4Net::new(ip, plen).unwrap().trunc(), i);

        let v6_bits = (u128::from(rng.next_u64()) << 64) | u128::from(rng.next_u64());
        let plen6 = 16 + (rng.range_u64(49).unwrap_or(0) as u8);
        let _ = trie6.insert(
            Ipv6Net::new(Ipv6Addr::from_bits(v6_bits), plen6)
                .unwrap()
                .trunc(),
            i,
        );
    }

    let mut probes4 = [Ipv4Addr::UNSPECIFIED; 256];
    let mut probes6 = [Ipv6Addr::UNSPECIFIED; 256];
    for p in &mut probes4 {
        *p = Ipv4Addr::from_bits(rng.next_u32());
    }

    for p in &mut probes6 {
        let bits = (u128::from(rng.next_u64()) << 64) | u128::from(rng.next_u64());
        *p = Ipv6Addr::from_bits(bits);
    }

    let t0 = now_ns();
    let mut acc = 0u64;
    for i in 0..lpm_iters {
        let ip = probes4[(i as usize) & 255];
        if let Some((_, &v)) = trie4.longest_match(black_box(ip)) {
            acc = acc.wrapping_add(u64::from(v));
        }
    }

    let dt4 = now_ns().saturating_sub(t0);
    let _ = black_box(acc);
    emit_metric(b"lpm_v4_1k_lookup", lpm_iters, dt4);

    let t1 = now_ns();
    let mut acc6 = 0u64;
    for i in 0..lpm_iters {
        let ip = probes6[(i as usize) & 255];
        if let Some((_, &v)) = trie6.longest_match(black_box(ip)) {
            acc6 = acc6.wrapping_add(u64::from(v));
        }
    }

    let dt6 = now_ns().saturating_sub(t1);
    let _ = black_box(acc6);
    emit_metric(b"lpm_v6_1k_lookup", lpm_iters, dt6);

    let qname = DnsName::parse("api.service.example.com").unwrap();
    let mut qraw = [MaybeUninit::<u8>::uninit(); 256];
    let t2 = now_ns();
    let mut qsum = 0usize;

    for i in 0..dns_iters {
        let mut qbuf = ByteBuf::from_uninit_slice(&mut qraw);
        let n = encode_dns_query(
            i as u16,
            black_box(&qname),
            DnsRecordType::A,
            true,
            Some(DEFAULT_EDNS_UDP_SIZE),
            &mut qbuf,
        )
        .unwrap();
        qsum = qsum.wrapping_add(n);
    }

    let dt_enc = now_ns().saturating_sub(t2);
    let _ = black_box(qsum);
    emit_metric(b"dns_encode_query", dns_iters, dt_enc);

    let mut rraw = [MaybeUninit::<u8>::uninit(); 512];
    let mut rbuf = ByteBuf::from_uninit_slice(&mut rraw);
    let q = DnsQuestion {
        name: qname,
        qtype: DnsRecordType::A,
        qclass: DnsClass::In,
    };

    let ans = [
        DnsRecord {
            name: qname,
            rtype: DnsRecordType::A,
            class: DnsClass::In,
            ttl: 300,
            rdata: DnsRdata::A(Ipv4Addr::new(10, 0, 1, 1)),
        },
        DnsRecord {
            name: qname,
            rtype: DnsRecordType::A,
            class: DnsClass::In,
            ttl: 300,
            rdata: DnsRdata::A(Ipv4Addr::new(10, 0, 1, 2)),
        },
    ];

    let hdr = DnsHeader {
        id: 0x1234,
        is_response: true,
        opcode: DnsOpcode::Query,
        authoritative: true,
        truncated: false,
        recursion_desired: true,
        recursion_available: true,
        authentic_data: false,
        checking_disabled: false,
        rcode: DnsRcode::NoError,
        qdcount: 1,
        ancount: 2,
        nscount: 0,
        arcount: 0,
    };

    let rlen = encode_dns_message(hdr, &[q], &ans, &[], &[], &mut rbuf).unwrap();
    let resp_slice = &rbuf.as_bytes()[..rlen];

    let t3 = now_ns();
    let mut rsum = 0usize;
    for _ in 0..dns_iters {
        let msg = DnsMessage::parse(black_box(resp_slice)).unwrap();
        for rr in msg.answers() {
            rsum = rsum.wrapping_add(rr.ttl as usize);
        }
    }

    let dt_dec = now_ns().saturating_sub(t3);
    let _ = black_box(rsum);
    emit_metric(b"dns_parse_2a_resp", dns_iters, dt_dec);

    let resolv_sample = b"search svc.cluster.local cluster.local\nnameserver 10.96.0.10\noptions ndots:5 timeout:2 attempts:2 edns0\n";
    let t4 = now_ns();
    let mut resolv_sum = 0usize;

    for _ in 0..(dns_iters / 2) {
        let c = ResolvConfig::parse(black_box(resolv_sample));
        resolv_sum = resolv_sum.wrapping_add(c.nameservers.len());
    }

    let dt_rc = now_ns().saturating_sub(t4);
    let _ = black_box(resolv_sum);
    emit_metric(b"resolv_conf_parse", dns_iters / 2, dt_rc);

    0
}

carbyne_sys::entry!(main);
