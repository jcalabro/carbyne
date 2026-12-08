#![no_std]
#![no_main]
#![allow(clippy::cast_possible_truncation)]

use core::hint::black_box;
use core::mem::MaybeUninit;

use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_collections::InlineVec;
use carbyne_dns::{ArenaDnsExt, CachedOutcome, MAX_CACHED_IPS, StaticDnsZone};
use carbyne_net::{
    DEFAULT_EDNS_UDP_SIZE, DnsName, DnsRecordType, IpAddr, Ipv4Addr, encode_dns_query,
};
use carbyne_sys::{ProcessArgs, monotonic_nanos, write_stdout_all};
use carbyne_time::Instant;

fn now_ns() -> u64 {
    monotonic_nanos().unwrap_or(0)
}

fn emit_metric(name: &[u8], ops: u64, elapsed_ns: u64) {
    let mut raw = [MaybeUninit::<u8>::uninit(); 160];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = buf.put_slice(b"bench ");
    let _ = buf.put_slice(name);
    let _ = buf.put_slice(b": ");
    let ns_x100 = elapsed_ns.saturating_mul(100).checked_div(ops).unwrap_or(0);

    let _ = core::fmt::write(
        &mut buf,
        format_args!(
            "{}.{:02} ns/op ({} ops in {} ms)\n",
            ns_x100 / 100,
            ns_x100 % 100,
            ops,
            elapsed_ns / 1_000_000
        ),
    );

    let _ = write_stdout_all(buf.as_bytes());
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let cache_iters: u64 = if full { 1_000_000 } else { 10_000 };
    let zone_iters: u64 = if full { 200_000 } else { 2_000 };

    let mut cfg = MapConfig::for_args(&args);
    cfg.guard = GuardPolicy::Pages(1);
    cfg.huge_pages = HugePagePolicy::None;
    let Ok(mut map) = MemoryMap::with_config(512 * 1024, cfg) else {
        return 1;
    };

    let mut arena = map.arena();
    let mut cache = arena
        .carve_dns_cache(256, 0xAAAA_BBBB, 0xCCCC_DDDD)
        .unwrap();
    let t0 = Instant::from_nanos(1_000_000_000);
    let host = DnsName::parse("api.service.example.com").unwrap();
    let mut ips: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
    let _ = ips.try_push(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 7)));

    cache.put(
        &host,
        DnsRecordType::A,
        CachedOutcome::Addresses(ips),
        300,
        t0,
    );

    let s0 = now_ns();
    let mut hits = 0u64;
    let mut out_ips: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();

    for _ in 0..cache_iters {
        out_ips.clear();
        if cache
            .lookup_into(black_box(&host), DnsRecordType::A, t0, &mut out_ips)
            .is_some()
        {
            hits = hits.wrapping_add(1);
        }
    }

    let dt_hit = now_ns().saturating_sub(s0);
    let _ = black_box(hits);
    emit_metric(b"dns_cache_hit", cache_iters, dt_hit);

    let mut zone = StaticDnsZone::<16>::new();
    let _ = zone.add_a(host, 300, Ipv4Addr::new(10, 0, 1, 7));
    let mut qraw = [MaybeUninit::<u8>::uninit(); 256];
    let mut qbuf = ByteBuf::from_uninit_slice(&mut qraw);
    let qlen = encode_dns_query(
        0x4242,
        &host,
        DnsRecordType::A,
        true,
        Some(DEFAULT_EDNS_UDP_SIZE),
        &mut qbuf,
    )
    .unwrap();
    let query_bytes = &qbuf.as_bytes()[..qlen];

    let mut resp_raw = [MaybeUninit::<u8>::uninit(); 512];
    let s1 = now_ns();
    let mut bytes = 0usize;

    for _ in 0..zone_iters {
        let mut rbuf = ByteBuf::from_uninit_slice(&mut resp_raw);
        if let Some(n) = zone.answer_query(black_box(query_bytes), false, &mut rbuf) {
            bytes = bytes.wrapping_add(n);
        }
    }

    let dt_zone = now_ns().saturating_sub(s1);
    let _ = black_box(bytes);
    emit_metric(b"dns_zone_answer", zone_iters, dt_zone);

    0
}

carbyne_sys::entry!(main);
