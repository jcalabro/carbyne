//! M6 Networking Swarm DST workload (`run_m6_net_seed`).
//!
//! Deterministic 3-node cluster exercising `rcore-net::IpPrefixTrie`, `rcore-dns`, `rcore-tls`
//! (PQ `X25519MLKEM768`), and `rcore-http` (`HttpServer::new_tls_in` + `ConnPool::send_h2_batch`)
//! under Swarm fault injection.

#![forbid(unsafe_code)]

use core::cell::Cell;
use core::mem::MaybeUninit;

use rcore_alloc::Arena;
use rcore_bytes::ByteBuf;
use rcore_crypto::Ed25519SigningKey;
use rcore_dns::{ArenaDnsExt, DnsIo, DnsResolver, PreopenedTcpPool, ResolverConfig, StaticDnsZone};
use rcore_http::{
    ArenaHttpExt, ClientRequest, ConnPool, ConnPoolConfig, Origin, Request, ResponseBuilder,
    ServerConfig, StatusCode,
};
use rcore_io::ShardId;
use rcore_net::{
    DnsName, IpAddr, IpNet, IpPrefixTrie, Ipv4Addr, Ipv4Net, Ipv6Addr, Ipv6Net, ResolvConfig,
};
use rcore_rand::{Rng, Seed};
use rcore_time::{Clock, Duration, Instant, UnixTimestamp};
use rcore_tls::{
    CertBuilderParams, ClientConfig as TlsClientConfig, ServerConfig as TlsServerConfig,
    TlsIdentity, TlsSigningKey, TrustStore, build_cert_der,
};

use crate::cluster::{SimConfig, SimEngine};
use crate::fault::{FaultFilter, SwarmProfile};
use crate::swarm::{SingleSeedRun, SwarmFailure};

const NOW_S: i64 = 1_750_000_000;

struct SimMonoClock<'a> {
    mono_ns: &'a Cell<u64>,
}

impl Clock for SimMonoClock<'_> {
    fn now(&self) -> Instant {
        Instant::from_nanos(self.mono_ns.get())
    }
    fn unix_now(&self) -> UnixTimestamp {
        UnixTimestamp::from_secs(NOW_S)
    }
}

/// Executes one deterministic M6 networking Swarm seed:
/// - `IpPrefixTrie` LPM allow/deny validation
/// - Node 0: `StaticDnsZone` authoritative UDP DNS server
/// - Node 1: PQ-first `X25519MLKEM768` ALPN `h2` `HttpServer`
/// - Node 2: `DnsResolver` + `ConnPool::send_h2_batch` (4 concurrent HTTP/2 streams)
///
/// Runs under hostile TCP splits, short writes, and UDP loss/reorder injected by `profile`.
#[allow(clippy::too_many_lines)]
pub fn run_m6_net_seed(
    arena: &mut Arena<'_>,
    seed: Seed,
    profile: SwarmProfile,
    filter: Option<FaultFilter<'_>>,
) -> Result<SingleSeedRun, SwarmFailure> {
    let mut seed_rng = Rng::from_seed(seed);
    let seed_u64 = seed_rng.next_u64();

    // 1. Verify `IpPrefixTrie` LPM routing invariant (IPv4 + IPv6) inside the seed arena.
    let mut trie = IpPrefixTrie::<bool>::new_in(arena, 32, 32).map_err(SwarmFailure::Alloc)?;
    let Ok(allow_net) = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 2 });
    };
    let Ok(allow_net6) = Ipv6Net::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 64) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 2 });
    };
    if trie.insert(IpNet::V4(allow_net), true).is_err()
        || trie.insert(IpNet::V6(allow_net6), true).is_err()
        || !trie.contains_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        || !trie.contains_ip(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)))
        || trie.contains_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    {
        return Err(SwarmFailure::SafetyViolation { seed, code: 3 });
    }

    let use_ipv6 = (seed_u64 & 1) != 0;
    let test_happy_fallback = (seed_u64 & 3) == 3;

    // 2. Build 3-node deterministic cluster with hostile TCP splits, coalescing, short writes, and UDP drops.
    let mut sim_cfg = SimConfig::new(seed, 3, 1);
    let mut net_prof = SwarmProfile::healthy();
    net_prof.tcp_split_ppm = profile.tcp_split_ppm.max(500_000);
    net_prof.tcp_coalesce_ppm = profile.tcp_coalesce_ppm.max(250_000);
    net_prof.net_short_write_ppm = profile.net_short_write_ppm.max(300_000);
    net_prof.net_drop_ppm = profile.net_drop_ppm.min(150_000);
    net_prof.net_reorder_ppm = profile.net_reorder_ppm.min(250_000);
    sim_cfg.profile = net_prof;
    sim_cfg.io_bufs_per_shard = 32;
    sim_cfg.net.max_sockets = 48;
    sim_cfg.net.packet_pool_cap = 256;

    let mut sim = SimEngine::new_in(arena, sim_cfg).map_err(SwarmFailure::Alloc)?;
    sim.set_fault_filter(filter);

    let Ok((dns_udp, dns_addr)) = (if use_ipv6 {
        sim.bind_udp_socket_v6(0, 53)
    } else {
        sim.bind_udp_socket(0, 53)
    }) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 5 });
    };
    let Ok((https_ln, https_addr)) = (if use_ipv6 {
        sim.bind_tcp_listener_v6(1, 8443)
    } else {
        sim.bind_tcp_listener(1, 8443)
    }) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 6 });
    };
    let Ok((cli_udp, _)) = sim.bind_udp_socket(2, 0) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 7 });
    };
    let tcp_pool = arena
        .alloc_val(PreopenedTcpPool::<8>::new())
        .map_err(SwarmFailure::Alloc)?;
    for _ in 0..8 {
        if let Ok(s) = sim.open_tcp_socket(2) {
            let _ = tcp_pool.push(s);
        }
    }

    // 3. Mint deterministic Ed25519 Root CA -> Leaf cert for `svc.rcore.sim`.
    let mut krng = Rng::from_seed(Seed::from_u64(seed_u64 ^ 0x000A_11CE_0006));
    let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
    let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));

    let mut root_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut root_bb = ByteBuf::from_uninit_slice(&mut root_raw);
    let Ok(rlen) = build_cert_der(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "m6-swarm-ca",
            issuer_cn: "m6-swarm-ca",
            not_before: UnixTimestamp::from_secs(NOW_S - 3600),
            not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
            is_ca: true,
            path_len: Some(0),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &root_k,
        &root_k,
        &mut krng,
        &mut root_bb,
    ) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 9 });
    };
    let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut leaf_bb = ByteBuf::from_uninit_slice(&mut leaf_raw);
    let Ok(llen) = build_cert_der(
        &CertBuilderParams {
            serial: 2,
            subject_cn: "svc.rcore.sim",
            issuer_cn: "m6-swarm-ca",
            not_before: UnixTimestamp::from_secs(NOW_S - 3600),
            not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["svc.rcore.sim"],
            san_ips: &[https_addr.ip()],
        },
        &leaf_k,
        &root_k,
        &mut krng,
        &mut leaf_bb,
    ) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 10 });
    };

    let root_der = arena.alloc_copied(rlen, 0u8).map_err(SwarmFailure::Alloc)?;
    if let Some(src) = root_bb.as_bytes().get(..rlen) {
        root_der.copy_from_slice(src);
    }
    let leaf_der = arena.alloc_copied(llen, 0u8).map_err(SwarmFailure::Alloc)?;
    if let Some(src) = leaf_bb.as_bytes().get(..llen) {
        leaf_der.copy_from_slice(src);
    }
    let leaf_k_ref = arena.alloc_val(leaf_k).map_err(SwarmFailure::Alloc)?;
    let Ok(srv_id_val) = TlsIdentity::new(&[leaf_der], leaf_k_ref) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 14 });
    };
    let srv_id = arena.alloc_val(srv_id_val).map_err(SwarmFailure::Alloc)?;
    let tls_srv_cfg = arena
        .alloc_val(TlsServerConfig::new(srv_id).with_alpn(&["h2", "http/1.1"]))
        .map_err(SwarmFailure::Alloc)?;
    let mut trust_val = TrustStore::new();
    if trust_val.add_der(root_der).is_err() {
        return Err(SwarmFailure::SafetyViolation { seed, code: 17 });
    }
    let trust = arena.alloc_val(trust_val).map_err(SwarmFailure::Alloc)?;
    let tls_cli_cfg = arena
        .alloc_val(TlsClientConfig::new(trust).with_alpn(&["h2", "http/1.1"]))
        .map_err(SwarmFailure::Alloc)?;

    let mut zone = StaticDnsZone::<4>::new();
    let Ok(svc_name) = DnsName::parse("svc.rcore.sim") else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 21 });
    };
    match https_addr.ip() {
        IpAddr::V4(node1_v4) => {
            if zone.add_a(svc_name, 300, node1_v4).is_err() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 22 });
            }
        }
        IpAddr::V6(node1_v6) => {
            if test_happy_fallback {
                // Node 1's listener is IPv6-only (`IPV6_V6ONLY`), so `10.0.0.2:8443` refuses and `ConnPool` falls back to `AAAA`!
                if zone
                    .add_a(svc_name, 300, Ipv4Addr::new(10, 0, 0, 2))
                    .is_err()
                {
                    return Err(SwarmFailure::SafetyViolation { seed, code: 22 });
                }
            }
            if zone.add_aaaa(svc_name, 300, node1_v6).is_err() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 22 });
            }
        }
    }
    let zone_ref = arena.alloc_val(zone).map_err(SwarmFailure::Alloc)?;
    let done_flag: &_ = arena
        .alloc_val(Cell::new(false))
        .map_err(SwarmFailure::Alloc)?;
    let ok_flag: &_ = arena
        .alloc_val(Cell::new(false))
        .map_err(SwarmFailure::Alloc)?;
    let mono_ns: &_ = arena
        .alloc_val(Cell::new(0u64))
        .map_err(SwarmFailure::Alloc)?;

    // Node 0: UDP DNS server.
    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            let mut rraw = [MaybeUninit::<u8>::uninit(); 512];
            while !done_flag.get() {
                let Some(rx_buf) = pool0.acquire_one() else {
                    break;
                };
                let dl = ctx0.deadline_in(Duration::from_millis_saturating(25));
                let (rres, rx_ret) = ctx0.recv_from_peer(&dns_udp, rx_buf, Some(dl)).await;
                if let Ok((n, peer)) = rres {
                    let mut rbb = ByteBuf::from_uninit_slice(&mut rraw);
                    if let Some(resp_len) = zone_ref.answer_query(
                        rx_ret.as_slice().get(..n).unwrap_or(&[]),
                        false,
                        &mut rbb,
                    ) && let Some(mut tx_buf) = pool0.acquire_one()
                    {
                        let _ = tx_buf.put_slice(rbb.as_bytes().get(..resp_len).unwrap_or(&[]));
                        let (_, tx_ret) = ctx0.send_to(&dns_udp, peer, tx_buf, None).await;
                        drop(tx_ret);
                    }
                }
                drop(rx_ret);
            }
            let _ = ctx0.close_raw(dns_udp.into_raw(), None).await;
        });
    }

    // Node 1: PQ-first `X25519MLKEM768` ALPN `h2` HTTPS server.
    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
        let srv_val = arena
            .carve_https_server(pool1, ServerConfig::STANDARD, 4, 4)
            .map_err(SwarmFailure::Alloc)?;
        let srv = arena.alloc_val(srv_val).map_err(SwarmFailure::Alloc)?;
        let srv_clock = arena
            .alloc_val(SimMonoClock { mono_ns })
            .map_err(SwarmFailure::Alloc)?;
        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut srng = Rng::from_seed(Seed::from_u64(seed_u64 ^ 0x5E20));
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(4));
            if let Ok(conn) = ctx1.accept(&https_ln, Some(dl)).await {
                let _ = srv
                    .serve_tls_connection(
                        ctx1,
                        conn,
                        tls_srv_cfg,
                        srv_clock,
                        &mut srng,
                        &mut |req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                            if req.path == "/echo"
                                && req.scheme == Some("https")
                                && req.host().is_some_and(|h| h.starts_with("svc.rcore.sim"))
                            {
                                res.set_status(StatusCode::OK);
                                let _ = res.write_body(req.body);
                            } else {
                                res.empty(StatusCode::NOT_FOUND);
                            }
                        },
                    )
                    .await;
            }
            let _ = ctx1.close_raw(https_ln.into_raw(), None).await;
        });
    }

    // Node 2: DNS stub resolver + ConnPool 4-stream concurrent HTTP/2 batch over PQ TLS 1.3!
    if let Some((ctx2, pool2)) = sim.shard_handles(2, ShardId::ZERO) {
        let mut resolv = ResolvConfig::new();
        let _ = resolv.nameservers.try_push(dns_addr);
        resolv.attempts = 6;
        let mut dcfg = ResolverConfig::from_resolv(resolv);
        dcfg.per_attempt_timeout = Duration::from_millis_saturating(150);
        let mut drng = Rng::from_seed(Seed::from_u64(seed_u64 ^ 0xD15));
        let resolver_val = arena
            .carve_dns_resolver(dcfg, b"", 8, &mut drng)
            .map_err(SwarmFailure::Alloc)?;
        let resolver = arena.alloc_val(resolver_val).map_err(SwarmFailure::Alloc)?;
        let cp_val = arena
            .carve_conn_pool(ConnPoolConfig::default())
            .map_err(SwarmFailure::Alloc)?;
        let conn_pool = arena.alloc_val(cp_val).map_err(SwarmFailure::Alloc)?;
        let cli_clock = arena
            .alloc_val(SimMonoClock { mono_ns })
            .map_err(SwarmFailure::Alloc)?;
        let b0 = arena.alloc_uninit::<u8>(64).map_err(SwarmFailure::Alloc)?;
        let b1 = arena.alloc_uninit::<u8>(64).map_err(SwarmFailure::Alloc)?;
        let b2 = arena.alloc_uninit::<u8>(64).map_err(SwarmFailure::Alloc)?;
        let b3 = arena.alloc_uninit::<u8>(64).map_err(SwarmFailure::Alloc)?;
        let resolver_ref: &mut DnsResolver<'_> = resolver;
        let pool_ref: &mut ConnPool<'_> = conn_pool;

        let _ = sim.spawn_on(2, ShardId::ZERO, async move {
            let mut crng = Rng::from_seed(Seed::from_u64(seed_u64 ^ 0xC11E));
            let dns_io = DnsIo::new(ctx2, &cli_udp, tcp_pool, pool2, cli_clock);
            let origin = Origin::https("svc.rcore.sim", 8443);
            let reqs = [
                ClientRequest::post("/echo", b"pq-s0"),
                ClientRequest::post("/echo", b"pq-s1").host("svc.rcore.sim"),
                ClientRequest::post("/echo", b"pq-s2"),
                ClientRequest::post("/echo", b"pq-s3").host("svc.rcore.sim:8443"),
            ];
            let mut statuses = [StatusCode::INTERNAL_SERVER_ERROR; 4];
            let mut bodies = [
                ByteBuf::from_uninit_slice(b0),
                ByteBuf::from_uninit_slice(b1),
                ByteBuf::from_uninit_slice(b2),
                ByteBuf::from_uninit_slice(b3),
            ];
            mono_ns.set(ctx2.now().as_nanos());
            if pool_ref
                .send_h2_batch(
                    ctx2,
                    pool2,
                    tcp_pool,
                    Some((resolver_ref, &dns_io)),
                    Some(tls_cli_cfg),
                    cli_clock,
                    &mut crng,
                    origin,
                    &reqs,
                    &mut statuses,
                    &mut bodies,
                )
                .await
                == Ok(4)
            {
                let match_ok = statuses.iter().all(|&s| s == StatusCode::OK)
                    && bodies.first().is_some_and(|b| b.as_bytes() == b"pq-s0")
                    && bodies.get(1).is_some_and(|b| b.as_bytes() == b"pq-s1")
                    && bodies.get(2).is_some_and(|b| b.as_bytes() == b"pq-s2")
                    && bodies.get(3).is_some_and(|b| b.as_bytes() == b"pq-s3");
                if match_ok && pool_ref.stats().tls_handshakes == 1 {
                    ok_flag.set(true);
                }
            }
            pool_ref.close_all_idle(ctx2, pool2).await;
            let _ = ctx2.close_raw(cli_udp.into_raw(), None).await;
            done_flag.set(true);
        });
    }

    let _ = sim.run_until(4_000_000_000, 400_000);
    if !ok_flag.get() {
        return Err(SwarmFailure::SafetyViolation { seed, code: 99 });
    }
    sim.note_committed_ops(4);
    Ok(SingleSeedRun {
        digest: sim.digest(),
        trace_digest: sim.trace_digest(),
        watermarks: sim.watermarks(),
    })
}
