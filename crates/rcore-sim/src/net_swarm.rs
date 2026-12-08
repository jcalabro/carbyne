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
    ArenaTlsExt, CertBuilderParams, ClientConfig as TlsClientConfig, KeyExchangePolicy,
    ServerConfig as TlsServerConfig, ServerName, TlsIdentity, TlsSigningKey, TlsStream,
    TlsStreamError, TrustStore, build_cert_der,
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
        if let Ok(s) = sim.open_tcp_socket_typed(2, rcore_net::IpVersion::V4) {
            let _ = tcp_pool.push(s);
        }
        if let Ok(s) = sim.open_tcp_socket_typed(2, rcore_net::IpVersion::V6) {
            let _ = tcp_pool.push_v6(s);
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
    let mut srv_opt = None;
    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
        let srv_val = arena
            .carve_https_server(pool1, ServerConfig::STANDARD, 4, 4)
            .map_err(SwarmFailure::Alloc)?;
        let srv: &_ = arena.alloc_val(srv_val).map_err(SwarmFailure::Alloc)?;
        srv_opt = Some(srv);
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
    if let Some(srv) = srv_opt
        && let Some(tp) = srv.tls_pools()
        && (tp.sessions.in_use() != 0 || tp.handshakes.in_use() != 0 || tp.rx_scratch.in_use() != 0)
    {
        return Err(SwarmFailure::SafetyViolation { seed, code: 100 });
    }
    for node_id in 0..3u16 {
        if let Some((_, io_pool)) = sim.shard_handles(node_id, ShardId::ZERO)
            && io_pool.available() != io_pool.capacity()
        {
            return Err(SwarmFailure::SafetyViolation { seed, code: 101 });
        }
    }
    sim.note_committed_ops(4);
    Ok(SingleSeedRun {
        digest: sim.digest(),
        trace_digest: sim.trace_digest(),
        watermarks: sim.watermarks(),
    })
}

/// Executes a deterministic TLS 1.3 handshake-backpressure Swarm seed (`max_handshakes = 2`).
///
/// Exercises 16 concurrent clients under 1-byte TCP segmentation, packet loss, and post-handshake
/// `KeyUpdate`, verifying 100% `IoPool` + `TlsPools` lease conservation on quiescence.
#[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
pub fn run_m6_tls_backpressure_seed(
    arena: &mut Arena<'_>,
    seed: Seed,
    profile: SwarmProfile,
    filter: Option<FaultFilter<'_>>,
) -> Result<SingleSeedRun, SwarmFailure> {
    let mut seed_rng = Rng::from_seed(seed);
    let seed_u64 = seed_rng.next_u64();

    let mut sim_cfg = SimConfig::new(seed, 2, 1);
    let mut net_prof = SwarmProfile::healthy();
    net_prof.tcp_split_ppm = profile.tcp_split_ppm.max(850_000);
    net_prof.net_short_write_ppm = profile.net_short_write_ppm.max(600_000);
    net_prof.net_drop_ppm = profile.net_drop_ppm.clamp(25_000, 120_000);
    sim_cfg.profile = net_prof;
    sim_cfg.io_bufs_per_shard = 48;
    sim_cfg.node_partition_bytes = 1_280 * 1024;
    sim_cfg.storage.sector_pool_cap = 64;
    sim_cfg.storage.max_sectors_per_node = 32;
    sim_cfg.net.max_sockets = 256;
    sim_cfg.net.packet_pool_cap = 128;

    let mut sim = SimEngine::new_in(arena, sim_cfg).map_err(SwarmFailure::Alloc)?;
    sim.set_fault_filter(filter);

    let Ok((ln, addr)) = sim.bind_tcp_listener(0, 8443) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 201 });
    };

    let mut krng = Rng::from_seed(Seed::from_u64(seed_u64 ^ 0xBAC4_0001));
    let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
    let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));

    let mut root_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut root_bb = ByteBuf::from_uninit_slice(&mut root_raw);
    let Ok(rlen) = build_cert_der(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "bp-swarm-ca",
            issuer_cn: "bp-swarm-ca",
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
        return Err(SwarmFailure::SafetyViolation { seed, code: 202 });
    };
    let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut leaf_bb = ByteBuf::from_uninit_slice(&mut leaf_raw);
    let Ok(llen) = build_cert_der(
        &CertBuilderParams {
            serial: 2,
            subject_cn: "bp.rcore.sim",
            issuer_cn: "bp-swarm-ca",
            not_before: UnixTimestamp::from_secs(NOW_S - 3600),
            not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["bp.rcore.sim"],
            san_ips: &[],
        },
        &leaf_k,
        &root_k,
        &mut krng,
        &mut leaf_bb,
    ) else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 203 });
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
        return Err(SwarmFailure::SafetyViolation { seed, code: 204 });
    };
    let srv_id: &_ = arena.alloc_val(srv_id_val).map_err(SwarmFailure::Alloc)?;
    let scfg: &_ = arena
        .alloc_val(TlsServerConfig::new(srv_id).with_kex(KeyExchangePolicy::X25519Only))
        .map_err(SwarmFailure::Alloc)?;
    let mut trust_val = TrustStore::new();
    if trust_val.add_der(root_der).is_err() {
        return Err(SwarmFailure::SafetyViolation { seed, code: 205 });
    }
    let trust: &_ = arena.alloc_val(trust_val).map_err(SwarmFailure::Alloc)?;
    let ccfg: &_ = arena
        .alloc_val(TlsClientConfig::new(trust).with_kex(KeyExchangePolicy::X25519Only))
        .map_err(SwarmFailure::Alloc)?;
    let Ok(sni_val) = ServerName::parse("bp.rcore.sim") else {
        return Err(SwarmFailure::SafetyViolation { seed, code: 206 });
    };
    let sni: &_ = arena.alloc_val(sni_val).map_err(SwarmFailure::Alloc)?;

    let srv_pools_val = arena
        .carve_tls_pools(20, 2, 8)
        .map_err(SwarmFailure::Alloc)?;
    let srv_pools: &_ = arena
        .alloc_val(srv_pools_val)
        .map_err(SwarmFailure::Alloc)?;
    let cli_pools_val = arena
        .carve_tls_pools(20, 16, 16)
        .map_err(SwarmFailure::Alloc)?;
    let cli_pools: &_ = arena
        .alloc_val(cli_pools_val)
        .map_err(SwarmFailure::Alloc)?;

    let completed: &_ = arena
        .alloc_val(Cell::new(0u32))
        .map_err(SwarmFailure::Alloc)?;
    let shed_count: &_ = arena
        .alloc_val(Cell::new(0u32))
        .map_err(SwarmFailure::Alloc)?;
    let sock_slots: &_ = arena
        .alloc_with(192, |_| Cell::new(sim.open_tcp_socket(1).ok()))
        .map_err(SwarmFailure::Alloc)?;
    let next_sock: &_ = arena
        .alloc_val(Cell::new(0usize))
        .map_err(SwarmFailure::Alloc)?;
    let now = UnixTimestamp::from_secs(NOW_S);

    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            while completed.get() < 16 {
                let Ok(conn) = ctx0
                    .accept(
                        &ln,
                        Some(ctx0.deadline_in(Duration::from_millis_saturating(250))),
                    )
                    .await
                else {
                    continue;
                };
                let raw_handle = conn.raw_handle();
                let spawned = ctx0.spawn(async move {
                    let Some(mut sess) = srv_pools.acquire_session() else {
                        let _ = ctx0.close_raw(conn.into_raw(), None).await;
                        return;
                    };
                    let mut srng = Rng::from_seed(Seed::from_u64(
                        seed_u64 ^ 0x5E20 ^ u64::from(completed.get()),
                    ));
                    let dl = Some(ctx0.deadline_in(Duration::from_millis_saturating(600)));
                    let mut tls = match TlsStream::accept_pooled(
                        ctx0,
                        pool0,
                        conn,
                        &mut sess,
                        &srv_pools.handshakes,
                        &srv_pools.rx_scratch,
                        scfg,
                        now,
                        &mut srng,
                        dl,
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(TlsStreamError::HandshakePoolExhausted) => {
                            shed_count.set(shed_count.get() + 1);
                            return;
                        }
                        Err(_) => return,
                    };
                    let mut buf = [0u8; 32];
                    if let Ok(n) = tls.read_some(ctx0, pool0, &mut buf, dl).await
                        && n > 0
                    {
                        let _ = tls.key_update(ctx0, pool0, true, dl).await;
                        if let Some(echo) = buf.get(..n) {
                            let _ = tls.write_all(ctx0, pool0, echo, dl).await;
                        }
                    }
                    let _ = tls.shutdown(ctx0, pool0, dl).await;
                    let (raw, _) = tls.into_inner();
                    let _ = ctx0.close_raw(raw.into_raw(), None).await;
                });
                if spawned.is_err() {
                    let _ = ctx0.close_raw(raw_handle, None).await;
                }
            }
            let _ = ctx0.close_raw(ln.into_raw(), None).await;
        });
    }

    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
        for idx in 0..16u32 {
            let spawned = sim.spawn_on(1, ShardId::ZERO, async move {
                for attempt in 0..16u32 {
                    let si = next_sock.get();
                    next_sock.set(si + 1);
                    let Some(sock) = sock_slots.get(si).and_then(Cell::take) else {
                        return;
                    };
                    let dl = Some(ctx1.deadline_in(Duration::from_millis_saturating(600)));
                    if ctx1.connect(&sock, addr, dl).await.is_err() {
                        let _ = ctx1.close_raw(sock.into_raw(), None).await;
                        let _ = ctx1.sleep(Duration::from_millis_saturating(10)).await;
                        continue;
                    }
                    let Some(mut sess) = cli_pools.acquire_session() else {
                        let _ = ctx1.close_raw(sock.into_raw(), None).await;
                        let _ = ctx1.sleep(Duration::from_millis_saturating(10)).await;
                        continue;
                    };
                    let mut crng = Rng::from_seed(Seed::from_u64(
                        seed_u64 ^ 0xC11E ^ (u64::from(idx) << 8) ^ u64::from(attempt),
                    ));
                    let Ok(mut tls) = TlsStream::connect_pooled(
                        ctx1,
                        pool1,
                        sock,
                        &mut sess,
                        &cli_pools.handshakes,
                        &cli_pools.rx_scratch,
                        ccfg,
                        sni,
                        now,
                        &mut crng,
                        dl,
                    )
                    .await
                    else {
                        let backoff_ms = (15 + u64::from(idx) * 3) << attempt.min(4);
                        let _ = ctx1
                            .sleep(Duration::from_millis_saturating(backoff_ms))
                            .await;
                        continue;
                    };
                    let msg = [b'S', (idx & 0xFF) as u8, b'K', b'U'];
                    if tls.write_all(ctx1, pool1, &msg, dl).await.is_err() {
                        let (raw, _) = tls.into_inner();
                        let _ = ctx1.close_raw(raw.into_raw(), None).await;
                        let _ = ctx1.sleep(Duration::from_millis_saturating(10)).await;
                        continue;
                    }
                    let mut out = [0u8; 16];
                    if let Ok(n) = tls.read_some(ctx1, pool1, &mut out, dl).await
                        && n == msg.len()
                        && out.get(..4) == Some(msg.as_slice())
                    {
                        let _ = tls.shutdown(ctx1, pool1, dl).await;
                        let (raw, _) = tls.into_inner();
                        let _ = ctx1.close_raw(raw.into_raw(), None).await;
                        completed.set(completed.get() + 1);
                        return;
                    }
                    let (raw, _) = tls.into_inner();
                    let _ = ctx1.close_raw(raw.into_raw(), None).await;
                    let _ = ctx1.sleep(Duration::from_millis_saturating(10)).await;
                }
            });
            if spawned.is_err() {
                return Err(SwarmFailure::SafetyViolation { seed, code: 207 });
            }
        }
    }

    let _ = sim.run_until(8_000_000_000, 800_000);
    if let Some((ctx1, _)) = sim.shard_handles(1, ShardId::ZERO) {
        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            for cell in sock_slots {
                if let Some(s) = cell.take() {
                    let _ = ctx1.close_raw(s.into_raw(), None).await;
                }
            }
        });
        let _ = sim.run_until(8_100_000_000, 15_000);
    }

    if completed.get() != 16 || shed_count.get() == 0 {
        return Err(SwarmFailure::SafetyViolation { seed, code: 208 });
    }
    if srv_pools.sessions.available() != srv_pools.sessions.capacity()
        || srv_pools.handshakes.available() != srv_pools.handshakes.capacity()
        || srv_pools.rx_scratch.available() != srv_pools.rx_scratch.capacity()
        || cli_pools.sessions.available() != cli_pools.sessions.capacity()
        || cli_pools.handshakes.available() != cli_pools.handshakes.capacity()
        || cli_pools.rx_scratch.available() != cli_pools.rx_scratch.capacity()
    {
        return Err(SwarmFailure::SafetyViolation { seed, code: 209 });
    }
    for node_id in 0..2u16 {
        if let Some((_, io_pool)) = sim.shard_handles(node_id, ShardId::ZERO)
            && io_pool.available() != io_pool.capacity()
        {
            return Err(SwarmFailure::SafetyViolation { seed, code: 210 });
        }
    }

    sim.note_committed_ops(16);
    Ok(SingleSeedRun {
        digest: sim.digest(),
        trace_digest: sim.trace_digest(),
        watermarks: sim.watermarks(),
    })
}
