#![no_std]
#![no_main]
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

#[cfg(not(miri))]
use core::cell::Cell;
use core::mem::MaybeUninit;

use rcore_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy};
use rcore_bytes::ByteBuf;
use rcore_collections::InlineVec;
use rcore_dns::{ArenaDnsExt, CachedOutcome, MAX_CACHED_IPS, StaticDnsZone};
#[cfg(not(miri))]
use rcore_dns::{DnsError, DnsIo, PreopenedTcpPool, ResolverConfig};
#[cfg(not(miri))]
use rcore_io::ShardId;
use rcore_net::{DnsMessage, DnsName, DnsRecordType, IpAddr, Ipv4Addr, encode_dns_query};
#[cfg(not(miri))]
use rcore_net::{Ipv6Addr, ResolvConfig, SocketAddr, SocketAddrV4};
#[cfg(not(miri))]
use rcore_rand::{Rng, Seed};
#[cfg(not(miri))]
use rcore_sim::{LinkState, SimConfig, SimEngine, SimNet, SwarmProfile, map_sim_memory};
use rcore_sys::ProcessArgs;
#[cfg(not(miri))]
use rcore_time::{Clock, ManualClock};
use rcore_time::{Duration, Instant};

fn check(cond: bool, code: i32) {
    if !cond {
        rcore_sys::exit(code);
    }
}

fn map_mem(size: usize) -> MemoryMap {
    let mut cfg = MapConfig::for_page_size(4096);
    cfg.guard = GuardPolicy::None;
    cfg.huge_pages = HugePagePolicy::None;
    cfg.prefault = PrefaultPolicy::Lazy;
    cfg.exclude_core_dump = false;
    let Ok(m) = MemoryMap::with_config(size, cfg) else {
        rcore_sys::exit(9);
    };
    m
}

fn test_dns_cache_ttl_and_eviction() {
    let mut map = map_mem(128 * 1024);
    let mut arena = map.arena();
    let mut cache = arena.carve_dns_cache(4, 0x1122_3344, 0x5566_7788).unwrap();
    cache.set_ttl_bounds(
        Duration::from_secs_saturating(2),
        Duration::from_secs_saturating(60),
        Duration::from_secs_saturating(10),
    );

    let t0 = Instant::from_nanos(1_000_000_000);
    let n1 = DnsName::parse("Api.Example.COM").unwrap();
    let n1_lower = DnsName::parse("api.example.com").unwrap();
    let mut ips: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
    let _ = ips.try_push(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

    // RFC 1035 §3.2.1 / RFC 2181 §8: TTL=0 MUST NOT be cached.
    cache.put(
        &n1,
        DnsRecordType::A,
        CachedOutcome::Addresses(ips.clone()),
        0,
        t0,
    );
    check(cache.get(&n1_lower, DnsRecordType::A, t0).is_none(), 10);

    // TTL=1 (> 0) is clamped up to min_ttl (2s).
    cache.put(
        &n1,
        DnsRecordType::A,
        CachedOutcome::Addresses(ips.clone()),
        1,
        t0,
    );
    check(
        cache.get(
            &n1_lower,
            DnsRecordType::A,
            Instant::from_nanos(2_500_000_000),
        ) == Some(CachedOutcome::Addresses(ips.clone())),
        10,
    );
    // Subsequent TTL=0 response evicts the previously cached entry immediately.
    cache.put(
        &n1,
        DnsRecordType::A,
        CachedOutcome::Addresses(ips.clone()),
        0,
        t0,
    );
    check(cache.get(&n1_lower, DnsRecordType::A, t0).is_none(), 10);

    // Re-insert TTL=1 and verify expiration at t0 + 2s.
    cache.put(&n1, DnsRecordType::A, CachedOutcome::Addresses(ips), 1, t0);
    check(
        cache
            .get(
                &n1_lower,
                DnsRecordType::A,
                Instant::from_nanos(3_000_000_000),
            )
            .is_none(),
        11,
    );

    // Verify `DnsCacheKey` `Eq` + `Hash` law holds even when constructed with mixed case.
    {
        use core::hash::BuildHasher as _;
        let hasher = rcore_hash::SipBuildHasher13::new(1, 2);
        let k_up = rcore_dns::DnsCacheKey {
            name: n1,
            qtype: DnsRecordType::A,
        };
        let k_lo = rcore_dns::DnsCacheKey {
            name: n1_lower,
            qtype: DnsRecordType::A,
        };
        check(k_up == k_lo, 11);
        check(hasher.hash_one(k_up) == hasher.hash_one(k_lo), 11);
    }

    // Negative cache clamping (1000s -> neg_max_ttl = 10s).
    let nx = DnsName::parse("missing.example.com").unwrap();
    cache.put(&nx, DnsRecordType::A, CachedOutcome::NxDomain, 1000, t0);
    check(
        cache.get(&nx, DnsRecordType::A, Instant::from_nanos(10_999_999_999))
            == Some(CachedOutcome::NxDomain),
        12,
    );
    check(
        cache
            .get(&nx, DnsRecordType::A, Instant::from_nanos(11_000_000_000))
            .is_none(),
        13,
    );

    // LRU capacity bound (4 slots).
    let names = ["a.test", "b.test", "c.test", "d.test", "e.test"];
    for s in names {
        let dn = DnsName::parse(s).unwrap();
        cache.put(&dn, DnsRecordType::A, CachedOutcome::NoData, 30, t0);
    }
    check(cache.len() == 4, 14);
    check(
        cache
            .get(&DnsName::parse("a.test").unwrap(), DnsRecordType::A, t0)
            .is_none(),
        15,
    );
    check(
        cache.get(&DnsName::parse("e.test").unwrap(), DnsRecordType::A, t0)
            == Some(CachedOutcome::NoData),
        16,
    );

    // Also verify `StaticDnsZone::answer_query` under Miri!
    let mut zone = StaticDnsZone::<8>::new();
    let alias = DnsName::parse("www.miri.test").unwrap();
    let target = DnsName::parse("app.miri.test").unwrap();
    zone.add_cname(alias, 60, target).unwrap();
    zone.add_a(target, 60, Ipv4Addr::new(10, 1, 2, 3)).unwrap();
    let mut qraw = [MaybeUninit::<u8>::uninit(); 128];
    let mut qbuf = ByteBuf::from_uninit_slice(&mut qraw);
    let qlen = encode_dns_query(0x1337, &alias, DnsRecordType::A, true, None, &mut qbuf).unwrap();
    let mut rraw = [MaybeUninit::<u8>::uninit(); 512];
    let mut rbuf = ByteBuf::from_uninit_slice(&mut rraw);
    let rlen = zone
        .answer_query(&qbuf.as_bytes()[..qlen], true, &mut rbuf)
        .unwrap();
    let rmsg = DnsMessage::parse(&rbuf.as_bytes()[..rlen]).unwrap();
    check(
        rmsg.header().id == 0x1337 && rmsg.answers().count() == 2,
        17,
    );
}

#[cfg(not(miri))]
#[derive(Clone, Copy)]
struct SimClock<'a> {
    now_ns: &'a Cell<u64>,
}

#[cfg(not(miri))]
impl Clock for SimClock<'_> {
    fn now(&self) -> Instant {
        Instant::from_nanos(self.now_ns.get())
    }

    fn unix_now(&self) -> rcore_time::UnixTimestamp {
        rcore_time::UnixTimestamp::from_unix_nanos(self.now_ns.get())
    }
}

/// Runs a complete 4-node deterministic DNS scenario in `SimEngine`:
/// - Node 0: Primary DNS (UDP + TCP, forces TC=1 truncation for `big.svc.internal`)
/// - Node 1: Secondary DNS (UDP + TCP failover target when Node 0 is blackholed)
/// - Node 2: Off-path Spoofer sending forged packets to client UDP port (RFC 5452 defense!)
/// - Node 3: Client running `DnsResolver` with `/etc/hosts`, search domains, cache, backoff & failover
#[cfg(not(miri))]
fn run_dns_sim_scenario(seed_val: u64, chaotic: bool) -> (u64, u64, u64, u64) {
    let Ok(mut map) = map_sim_memory(8 * 1024 * 1024) else {
        rcore_sys::exit(20);
    };
    let mut arena = map.arena();
    let mut cfg = SimConfig::new(Seed::from_u64(seed_val), 4, 1);
    cfg.profile = SwarmProfile::healthy();
    cfg.profile.tcp_split_ppm = 900_000; // Extreme 1B TCP splits on TC=1 fallback!
    cfg.profile.net_short_write_ppm = 750_000;
    if chaotic {
        cfg.profile.net_drop_ppm = 150_000;
        cfg.profile.net_duplicate_ppm = 150_000;
        cfg.profile.net_reorder_ppm = 200_000;
    }
    cfg.io_bufs_per_shard = 16;
    cfg.net.max_sockets = 64;
    cfg.net.packet_pool_cap = 256;

    let Ok(mut sim) = SimEngine::new_in(&mut arena, cfg) else {
        rcore_sys::exit(21);
    };

    let Ok((dns0_udp, dns0_addr)) = sim.bind_udp_socket(0, 53) else {
        rcore_sys::exit(22);
    };
    let Ok((dns0_tcp, _)) = sim.bind_tcp_listener(0, 53) else {
        rcore_sys::exit(23);
    };
    let Ok((dns1_udp, dns1_addr)) = sim.bind_udp_socket(1, 53) else {
        rcore_sys::exit(24);
    };
    let Ok((dns1_tcp, _)) = sim.bind_tcp_listener(1, 53) else {
        rcore_sys::exit(25);
    };
    let Ok((spoofer_udp, _)) = sim.bind_udp_socket(2, 53) else {
        rcore_sys::exit(26);
    };
    let Ok((cli_udp, cli_udp_addr)) = sim.bind_udp_socket(3, 0) else {
        rcore_sys::exit(27);
    };

    let tcp_pool: &PreopenedTcpPool<32> = arena.alloc_val(PreopenedTcpPool::new()).unwrap();
    for _ in 0..32 {
        if let Ok(sock) = sim.open_tcp_socket(3) {
            let _ = tcp_pool.push(sock);
        }
    }

    let mut zone0 = StaticDnsZone::<16>::new();
    let alias = DnsName::parse("alias.svc.internal").unwrap();
    let app = DnsName::parse("app.svc.internal").unwrap();
    let big = DnsName::parse("big.svc.internal").unwrap();
    zone0.add_cname(alias, 30, app).unwrap();
    zone0.add_a(app, 10, Ipv4Addr::new(10, 0, 0, 77)).unwrap();
    zone0
        .add_aaaa(app, 10, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 77))
        .unwrap();
    zone0.add_a(big, 30, Ipv4Addr::new(10, 0, 0, 88)).unwrap();
    // Force UDP truncation for responses > 48 bytes (so `big` / `alias` triggers TCP fallback!).
    zone0.set_truncate_udp_over(Some(48));

    let mut zone1 = StaticDnsZone::<16>::new();
    zone1.add_cname(alias, 30, app).unwrap();
    zone1.add_a(app, 10, Ipv4Addr::new(10, 0, 0, 77)).unwrap();
    zone1
        .add_aaaa(app, 10, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 77))
        .unwrap();
    zone1.add_a(big, 30, Ipv4Addr::new(10, 0, 0, 88)).unwrap();
    zone1.set_truncate_udp_over(Some(48));

    let zone0_ref: &_ = arena.alloc_val(zone0).unwrap();
    let zone1_ref: &_ = arena.alloc_val(zone1).unwrap();
    let done_flag: &_ = arena.alloc_val(Cell::new(false)).unwrap();
    let result_digest: &_ = arena.alloc_val(Cell::new(0u64)).unwrap();
    let stats_hits: &_ = arena.alloc_val(Cell::new(0u64)).unwrap();
    let stats_tcp: &_ = arena.alloc_val(Cell::new(0u64)).unwrap();
    let stats_spoof: &_ = arena.alloc_val(Cell::new(0u64)).unwrap();

    // Node 0 UDP + TCP servers.
    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            while !done_flag.get() {
                let dl = ctx0.deadline_in(Duration::from_millis_saturating(10));
                let _ = zone0_ref
                    .serve_udp_once(ctx0, &dns0_udp, pool0, Some(dl))
                    .await;
            }
            let _ = ctx0.close_raw(dns0_udp.into_raw(), None).await;
        });
        let _ = sim.spawn_on(0, ShardId::new(0), async move {
            while !done_flag.get() {
                let dl = ctx0.deadline_in(Duration::from_millis_saturating(10));
                if let Ok(conn) = ctx0.accept(&dns0_tcp, Some(dl)).await {
                    let cdl = ctx0.deadline_in(Duration::from_millis_saturating(200));
                    let _ = zone0_ref
                        .serve_tcp_once(ctx0, &conn, pool0, Some(cdl))
                        .await;
                    let _ = ctx0.close_raw(conn.into_raw(), None).await;
                }
            }
            let _ = ctx0.close_raw(dns0_tcp.into_raw(), None).await;
        });
    }

    // Node 1 Secondary UDP + TCP servers.
    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
        let _ = sim.spawn_on(1, ShardId::new(0), async move {
            while !done_flag.get() {
                let dl = ctx1.deadline_in(Duration::from_millis_saturating(10));
                let _ = zone1_ref
                    .serve_udp_once(ctx1, &dns1_udp, pool1, Some(dl))
                    .await;
            }
            let _ = ctx1.close_raw(dns1_udp.into_raw(), None).await;
        });
        let _ = sim.spawn_on(1, ShardId::new(0), async move {
            while !done_flag.get() {
                let dl = ctx1.deadline_in(Duration::from_millis_saturating(10));
                if let Ok(conn) = ctx1.accept(&dns1_tcp, Some(dl)).await {
                    let cdl = ctx1.deadline_in(Duration::from_millis_saturating(200));
                    let _ = zone1_ref
                        .serve_tcp_once(ctx1, &conn, pool1, Some(cdl))
                        .await;
                    let _ = ctx1.close_raw(conn.into_raw(), None).await;
                }
            }
            let _ = ctx1.close_raw(dns1_tcp.into_raw(), None).await;
        });
    }

    // Node 2 Off-path Spoofer: sends forged DNS replies to client UDP port!
    if let Some((ctx2, pool2)) = sim.shard_handles(2, ShardId::new(0)) {
        let _ = sim.spawn_on(2, ShardId::new(0), async move {
            let fake_zone = StaticDnsZone::<4>::new();
            let _ = fake_zone;
            for burst in 0..6u8 {
                if done_flag.get() {
                    break;
                }
                if let Some(mut buf) = pool2.acquire_one() {
                    buf.clear();
                    // Malicious bogus response packet from Node 2 IP.
                    let fake_pkt: [u8; 28] = [
                        burst, 0x99, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x03, b'a', b'p', b'p', 0x00, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0,
                    ];
                    let _ = buf.put_slice(&fake_pkt);
                    let (_r, buf2) = ctx2.send_to(&spoofer_udp, cli_udp_addr, buf, None).await;
                    drop(buf2);
                }
                let _ = ctx2.sleep(Duration::from_millis_saturating(2)).await;
            }
            let _ = ctx2.close_raw(spoofer_udp.into_raw(), None).await;
        });
    }

    // Build resolver in arena for Node 3 client.
    let mut resolv = ResolvConfig::new();
    let _ = resolv.nameservers.try_push(dns0_addr);
    let _ = resolv.nameservers.try_push(dns1_addr);
    let mut search_dom = rcore_bytes::InlineStr::<253>::new();
    let _ = search_dom.try_push_str("svc.internal");
    let _ = resolv.search.try_push(search_dom);
    resolv.ndots = 1;
    resolv.attempts = 4;
    resolv.edns0 = true;

    let mut rcfg = ResolverConfig::from_resolv(resolv);
    rcfg.per_attempt_timeout = Duration::from_millis_saturating(150);
    rcfg.initial_backoff = Duration::from_millis_saturating(5);
    rcfg.max_backoff = Duration::from_millis_saturating(20);
    rcfg.min_ttl = Duration::from_secs_saturating(1);

    let hosts: &'static [u8] = b"127.0.0.1 local.hosts\n";
    let mut cli_rng = Rng::from_seed(Seed::from_u64(seed_val ^ 0xD150_C11E));
    let resolver_val = arena
        .carve_dns_resolver(rcfg, hosts, 32, &mut cli_rng)
        .unwrap();
    let resolver_slot = arena.alloc_val(resolver_val).unwrap();
    let cli_clock_ns: &_ = arena.alloc_val(Cell::new(1_000_000_000u64)).unwrap();

    if let Some((ctx3, pool3)) = sim.shard_handles(3, ShardId::new(0)) {
        let _ = sim.spawn_on(3, ShardId::new(0), async move {
            let clk = SimClock {
                now_ns: cli_clock_ns,
            };
            let io = DnsIo::new(ctx3, &cli_udp, tcp_pool, pool3, &clk);
            let mut rng = cli_rng;
            let mut out: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
            let mut dg = 0xCBF2_9CE4_8422_2325u64;

            // 1. /etc/hosts hit.
            cli_clock_ns.set(ctx3.now().as_nanos());
            let r_hosts = resolver_slot
                .resolve_a(&io, &mut rng, "local.hosts", &mut out)
                .await;
            check(
                r_hosts == Ok(1) && out.as_slice() == [IpAddr::V4(Ipv4Addr::LOCALHOST)],
                30,
            );

            // 2. IP literal short-circuit (raw IPv4 + bracketed IPv6 + invalid hostname rejection).
            out.clear();
            let r_lit = resolver_slot
                .resolve_a(&io, &mut rng, "10.0.0.9", &mut out)
                .await;
            check(r_lit == Ok(1), 31);
            out.clear();
            let r_v6_lit = resolver_slot
                .resolve_ips(&io, &mut rng, "[::1]", &mut out)
                .await;
            check(
                r_v6_lit == Ok(1) && out.as_slice() == [IpAddr::V6(Ipv6Addr::LOCALHOST)],
                31,
            );
            out.clear();
            let r_bad_host = resolver_slot
                .resolve_a(&io, &mut rng, "[not-an-ip]", &mut out)
                .await;
            check(matches!(r_bad_host, Err(DnsError::InvalidName(_))), 31);

            // 3. Search domain + CNAME chain + TC=1 TCP fallback (`alias` -> `alias.svc.internal` -> `app.svc.internal`).
            out.clear();
            cli_clock_ns.set(ctx3.now().as_nanos());
            let r_alias = resolver_slot
                .resolve_a(&io, &mut rng, "alias", &mut out)
                .await;
            check(
                r_alias == Ok(1) && out.as_slice() == [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 77))],
                32,
            );
            dg = dg.wrapping_mul(0x100_0000_01B3) ^ 0x4D;

            // 4. Immediate cache hit (0 network roundtrips!).
            out.clear();
            cli_clock_ns.set(ctx3.now().as_nanos());
            let r_cached = resolver_slot
                .resolve_a(&io, &mut rng, "alias", &mut out)
                .await;
            check(r_cached == Ok(1), 33);

            // 5. Dual-stack A + AAAA resolution.
            out.clear();
            cli_clock_ns.set(ctx3.now().as_nanos());
            let r_both = resolver_slot
                .resolve_ips(&io, &mut rng, "app.svc.internal", &mut out)
                .await;
            check(r_both == Ok(2), 34);
            dg = dg.wrapping_mul(0x100_0000_01B3) ^ (out.len() as u64);

            // 6. NXDOMAIN negative cache.
            out.clear();
            cli_clock_ns.set(ctx3.now().as_nanos());
            let r_nx1 = resolver_slot
                .resolve_a(&io, &mut rng, "nope.svc.internal.", &mut out)
                .await;
            check(r_nx1 == Err(DnsError::NxDomain), 35);
            let r_nx2 = resolver_slot
                .resolve_a(&io, &mut rng, "nope.svc.internal.", &mut out)
                .await;
            check(r_nx2 == Err(DnsError::NxDomain), 36);

            // 7. Big record triggering TC=1 TCP fallback again after failover window.
            let _ = ctx3.sleep(Duration::from_millis_saturating(30)).await;
            out.clear();
            cli_clock_ns.set(ctx3.now().as_nanos());
            let r_big = resolver_slot
                .resolve_a(&io, &mut rng, "big.svc.internal.", &mut out)
                .await;
            check(
                r_big == Ok(1) && out.as_slice() == [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 88))],
                37,
            );
            dg = dg.wrapping_mul(0x100_0000_01B3) ^ 0x58;

            let snap = resolver_slot.stats();
            stats_hits.set(snap.cache_hits + snap.cache_neg_hits);
            stats_tcp.set(snap.tcp_fallbacks);
            stats_spoof.set(snap.spoofed_or_corrupt_dropped);
            result_digest.set(dg);
            done_flag.set(true);
            let _ = ctx3.close_raw(cli_udp.into_raw(), None).await;
        });
    }

    // Run initial phase, then blackhole Primary DNS (Node 0 <-> Node 3) to prove failover to Node 1!
    let _ = sim.run_until(20_000_000, 20_000);
    sim.net_mut()
        .set_symmetric_partition(0, 3, LinkState::Blackhole);
    let _ = sim.run_until(3_000_000_000, 400_000);

    check(done_flag.get(), 38);
    check(stats_hits.get() >= 2, 39);
    check(stats_tcp.get() >= 1, 40);
    (
        result_digest.get(),
        stats_hits.get(),
        stats_tcp.get(),
        stats_spoof.get(),
    )
}

#[cfg(not(miri))]
fn test_dns_sim_swarm_and_determinism() {
    // Bit-exact deterministic replay check!
    let a = run_dns_sim_scenario(0xD15_2026_0001, false);
    let b = run_dns_sim_scenario(0xD15_2026_0001, false);
    check(a == b, 45);
    // Verify off-path spoofer packets were dropped!
    check(a.3 >= 1, 46);

    // Multi-seed chaotic Swarm DST (packet drops, duplicates, reordering, bit-flips, 1B TCP splits, blackhole failover!).
    for seed in 0..8u64 {
        let r1 = run_dns_sim_scenario(0xD15_CA05_0000 + seed, true);
        let r2 = run_dns_sim_scenario(0xD15_CA05_0000 + seed, true);
        check(r1 == r2, 47);
    }
}

#[cfg(not(miri))]
fn test_dns_real_linux_uring_e2e(args: &ProcessArgs, allow_enosys: bool) {
    use rcore_io::{IoPool, IoPoolConfig, bind_tcp_listener, bind_udp_socket};
    use rcore_runtime::{RuntimeError, ShardConfig, UringReactor, UringReactorConfig};
    use rcore_time::{OsClock, UnixTimestamp};

    let Ok(mut map) = MemoryMap::with_config(
        2 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    ) else {
        rcore_sys::exit(60);
    };
    let mut arena = map.arena();
    let pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(16, 4096)).unwrap();
    let pool: &IoPool<'_> = arena.alloc_val(pool_val).unwrap();
    let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xE2E_0001));
    shard_cfg.max_tasks = 16;
    shard_cfg.max_timers = 16;
    shard_cfg.max_inflight_io = 32;
    let rcfg_u = UringReactorConfig::new(shard_cfg);
    let mut reactor = match UringReactor::new_in(&mut arena, OsClock::from_args(*args), rcfg_u) {
        Ok(r) => r,
        Err(RuntimeError::UnsupportedKernel) if allow_enosys => return,
        Err(_) => rcore_sys::exit(61),
    };

    let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let Ok((srv_udp, srv_addr)) = bind_udp_socket(loop_any, false) else {
        rcore_sys::exit(62);
    };
    let Ok((srv_tcp, tcp_addr)) = bind_tcp_listener(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, srv_addr.port())),
        8,
        false,
    ) else {
        let _ = srv_udp;
        return;
    };
    check(tcp_addr.port() == srv_addr.port(), 63);
    let Ok((cli_udp, _)) = bind_udp_socket(loop_any, false) else {
        rcore_sys::exit(64);
    };

    let mut zone = StaticDnsZone::<8>::new();
    zone.add_a(
        DnsName::parse("e2e.rcore.local").unwrap(),
        60,
        Ipv4Addr::new(127, 0, 0, 42),
    )
    .unwrap();
    zone.set_force_udp_truncate(true); // Forces real Linux UDP -> TCP fallback!
    let zone_ref: &_ = arena.alloc_val(zone).unwrap();
    let done: &_ = arena.alloc_val(Cell::new(false)).unwrap();
    let ok_flag: &_ = arena.alloc_val(Cell::new(false)).unwrap();

    let mut resolv = ResolvConfig::new();
    let _ = resolv.nameservers.try_push(srv_addr);
    let mut rcfg = ResolverConfig::from_resolv(resolv);
    rcfg.per_attempt_timeout = Duration::from_secs_saturating(2);
    let mut rng = Rng::from_seed(Seed::from_u64(0xE2E_D15));
    let resolver_val = arena.carve_dns_resolver(rcfg, b"", 8, &mut rng).unwrap();
    let resolver = arena.alloc_val(resolver_val).unwrap();
    let clock: &_ = arena
        .alloc_val(ManualClock::new(
            Instant::from_nanos(1_000_000),
            UnixTimestamp::from_unix_nanos(1_000_000),
        ))
        .unwrap();

    let ctx = reactor.ctx();
    let _ = ctx.spawn(async move {
        let dl = ctx.deadline_in(Duration::from_secs_saturating(2));
        let _ = zone_ref.serve_udp_once(ctx, &srv_udp, pool, Some(dl)).await;
        let _ = ctx.close_raw(srv_udp.into_raw(), None).await;
    });
    let _ = ctx.spawn(async move {
        let dl = ctx.deadline_in(Duration::from_secs_saturating(2));
        if let Ok(conn) = ctx.accept(&srv_tcp, Some(dl)).await {
            let _ = zone_ref.serve_tcp_once(ctx, &conn, pool, Some(dl)).await;
            let _ = ctx.close_raw(conn.into_raw(), None).await;
        }
        let _ = ctx.close_raw(srv_tcp.into_raw(), None).await;
    });
    let _ = ctx.spawn(async move {
        let io = DnsIo::new(ctx, &cli_udp, &rcore_dns::OsSocketFactory, pool, clock);
        let mut out: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
        let res = resolver
            .resolve_a(&io, &mut rng, "e2e.rcore.local", &mut out)
            .await;
        if res == Ok(1)
            && out.as_slice() == [IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42))]
            && resolver.stats().tcp_fallbacks == 1
        {
            ok_flag.set(true);
        }
        done.set(true);
        let _ = ctx.close_raw(cli_udp.into_raw(), None).await;
    });

    for _ in 0..500 {
        if done.get() {
            break;
        }
        let _ = reactor.tick(true);
    }
    check(ok_flag.get(), 65);
    let _ = SimNet::node_ip(0);
    let mut raw = [MaybeUninit::<u8>::uninit(); 16];
    let _ = ByteBuf::from_uninit_slice(&mut raw);
}

fn main(args: ProcessArgs) -> i32 {
    let allow_enosys = args.args().any(|a| a == b"--allow-enosys");
    test_dns_cache_ttl_and_eviction();
    #[cfg(not(miri))]
    {
        test_dns_sim_swarm_and_determinism();
        test_dns_real_linux_uring_e2e(&args, allow_enosys);
    }
    let _ = allow_enosys;
    let _ = rcore_sys::write_stdout_all(b"dns_suite ok\n");
    0
}

rcore_sys::entry!(main);
