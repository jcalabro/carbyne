//! Freestanding live DNS interop driver (`--serve` for `dig` & `--query` for external DNS oracles).

#![no_std]
#![no_main]
#![allow(
    clippy::too_many_lines,
    clippy::future_not_send,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod os_driver {
    use core::cell::Cell;
    use core::fmt::Write;
    use core::mem::MaybeUninit;

    use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
    use carbyne_bytes::ByteBuf;
    use carbyne_collections::InlineVec;
    use carbyne_dns::{
        DnsIo, DnsResolver, MAX_CACHED_IPS, OsSocketFactory, ResolverConfig, StaticDnsZone,
    };
    use carbyne_io::{IoPool, IoPoolConfig, bind_tcp_listener, bind_udp_socket};
    use carbyne_net::{
        DnsName, DnsRecordType, IpAddr, Ipv4Addr, Ipv6Addr, ResolvConfig, SocketAddr,
    };
    use carbyne_rand::{Rng, Seed};
    use carbyne_runtime::{OsReactor, OsReactorConfig, ShardConfig, TimerPrecision};
    use carbyne_sys::{ProcessArgs, ShardId, write_stderr_all, write_stdout_all};
    use carbyne_time::{Duration, OsClock};

    fn die(msg: &str) -> ! {
        let _ = write_stderr_all(msg.as_bytes());
        let _ = write_stderr_all(b"\n");
        carbyne_sys::exit(1)
    }

    fn parse_u16(s: &str) -> Option<u16> {
        let mut val = 0u32;
        if s.is_empty() {
            return None;
        }

        for &b in s.as_bytes() {
            if !b.is_ascii_digit() {
                return None;
            }

            val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
            if val > u32::from(u16::MAX) {
                return None;
            }
        }

        Some(val as u16)
    }

    fn map_arena_mem(size: usize, page_size: usize) -> MemoryMap {
        let mut cfg = MapConfig::for_page_size(page_size);
        cfg.guard = GuardPolicy::None;
        cfg.huge_pages = HugePagePolicy::None;
        cfg.exclude_core_dump = false;
        MemoryMap::with_config(size, cfg).unwrap_or_else(|_| die("mmap failed"))
    }

    fn build_zone() -> StaticDnsZone<32> {
        let mut zone = StaticDnsZone::<32>::new();
        zone.set_truncate_udp_over(Some(96));
        let api = DnsName::parse("api.carbyne.test").unwrap();
        let alias = DnsName::parse("alias.carbyne.test").unwrap();
        let big = DnsName::parse("big.carbyne.test").unwrap();
        zone.add_a(api, 120, Ipv4Addr::new(198, 51, 100, 42))
            .unwrap();
        zone.add_aaaa(api, 120, Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x42))
            .unwrap();
        zone.add_cname(alias, 120, api).unwrap();

        for last in 1u8..=6u8 {
            zone.add_a(big, 120, Ipv4Addr::new(198, 51, 100, last))
                .unwrap();
        }

        zone
    }

    fn run_serve(args: ProcessArgs, req_port: u16) -> i32 {
        let mut bound_pair = None;
        for _ in 0..16 {
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), req_port);
            let Ok((udp, actual)) = bind_udp_socket(bind_addr, false) else {
                continue;
            };

            if let Ok((tcp, _)) = bind_tcp_listener(actual, 64, false) {
                bound_pair = Some((udp, tcp, actual));
                break;
            }
        }

        let Some((udp, tcp, listen_addr)) = bound_pair else {
            die("failed to bind matching UDP+TCP port");
        };

        let mut line_raw = [MaybeUninit::<u8>::uninit(); 128];
        let mut line = ByteBuf::from_uninit_slice(&mut line_raw);
        let _ = writeln!(line, "LISTEN {listen_addr}");
        let _ = write_stdout_all(line.as_bytes());

        let mut map = map_arena_mem(2 * 1024 * 1024, args.page_size());
        let mut arena = map.arena();
        let pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(64, 4096)).unwrap();
        let pool: &IoPool<'_> = arena.alloc_val(pool_val).unwrap();
        let zone: &StaticDnsZone<32> = arena.alloc_val(build_zone()).unwrap();
        let udp_ref: &_ = arena.alloc_val(udp).unwrap();
        let tcp_ref: &_ = arena.alloc_val(tcp).unwrap();

        let clock = OsClock::from_args(args);
        let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xD15E_5E00));
        shard_cfg.max_tasks = 16;
        shard_cfg.max_timers = 16;
        shard_cfg.max_inflight_io = 64;
        let mut reactor = OsReactor::new_in(
            &mut arena,
            clock,
            OsReactorConfig::new(shard_cfg, TimerPrecision::Precise),
        )
        .unwrap();

        let ctx = reactor.ctx();
        let _ = ctx.spawn(async move {
            loop {
                let _ = zone.serve_udp_once(ctx, udp_ref, pool, None).await;
            }
        });

        let _ = ctx.spawn(async move {
            loop {
                if let Ok(accepted) = ctx.accept(tcp_ref, None).await {
                    let _ = zone.serve_tcp_once(ctx, &accepted, pool, None).await;
                    let _ = ctx.close_raw(accepted.into_raw(), None).await;
                }
            }
        });

        let _ = reactor.run_until_done();
        0
    }

    fn run_query(
        args: ProcessArgs,
        host: &str,
        ns: Option<SocketAddr>,
        aaaa: bool,
        force_tcp: bool,
    ) -> i32 {
        let mut map = map_arena_mem(2 * 1024 * 1024, args.page_size());
        let mut arena = map.arena();
        let pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(32, 4096)).unwrap();
        let pool: &IoPool<'_> = arena.alloc_val(pool_val).unwrap();
        let (udp, _) =
            bind_udp_socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), false).unwrap();
        let udp_ref: &_ = arena.alloc_val(udp).unwrap();

        let mut rcfg = ns.map_or_else(ResolverConfig::system, |ns_addr| {
            let mut resolv = ResolvConfig::new();
            let _ = resolv.nameservers.try_push(ns_addr).unwrap();
            resolv.attempts = 2;
            resolv.timeout_secs = 2;
            resolv.use_vc = force_tcp;
            ResolverConfig::from_resolv(resolv)
        });
        rcfg.per_attempt_timeout = Duration::from_secs_saturating(2);
        let mut rng = Rng::from_seed(Seed::from_u64(0xD15E_0001));
        let resolver_val = DnsResolver::new_in(&mut arena, rcfg, &[], 32, &mut rng).unwrap();
        let resolver = arena.alloc_val(resolver_val).unwrap();

        let clock = OsClock::from_args(args);
        let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xD15E_0002));
        shard_cfg.max_tasks = 8;
        shard_cfg.max_timers = 16;
        shard_cfg.max_inflight_io = 32;
        let mut reactor = OsReactor::new_in(
            &mut arena,
            clock,
            OsReactorConfig::new(shard_cfg, TimerPrecision::Precise),
        )
        .unwrap();

        let ok_flag: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let host_bytes = arena.alloc_copied(host.len(), 0u8).unwrap();
        host_bytes.copy_from_slice(host.as_bytes());
        let host_ref: &str = core::str::from_utf8(host_bytes).unwrap();

        let ctx = reactor.ctx();
        let qtype = if aaaa {
            DnsRecordType::Aaaa
        } else {
            DnsRecordType::A
        };

        let _ = ctx.spawn(async move {
            let factory = OsSocketFactory;
            let io = DnsIo::new(ctx, udp_ref, &factory, pool);
            let mut first_ips: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
            let mut second_ips: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();

            for round in 0..2u8 {
                let dst = if round == 0 {
                    &mut first_ips
                } else {
                    &mut second_ips
                };

                if resolver
                    .resolve_typed(&io, &mut rng, host_ref, qtype, dst)
                    .await
                    .is_err()
                {
                    return;
                }
            }

            if first_ips.as_slice() == second_ips.as_slice() {
                let stats = resolver.stats();
                let mut out_raw = [MaybeUninit::<u8>::uninit(); 512];
                let mut out = ByteBuf::from_uninit_slice(&mut out_raw);
                let _ = write!(out, "OK ips=");

                for (idx, ip) in first_ips.as_slice().iter().enumerate() {
                    if idx > 0 {
                        let _ = write!(out, ",");
                    }

                    let _ = write!(out, "{ip}");
                }

                let _ = writeln!(
                    out,
                    " udp={} tcp_fallbacks={} cache_hits={}",
                    stats.udp_queries, stats.tcp_fallbacks, stats.cache_hits
                );

                let _ = write_stdout_all(out.as_bytes());
                ok_flag.set(true);
            }
        });

        let _ = reactor.run_until_done();

        if !ok_flag.get() {
            die("dns resolution failed");
        }

        0
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        let mut cli_args = InlineVec::<&[u8], 32>::new();
        for a in args.args() {
            let _ = cli_args.try_push(a);
        }

        let slice = cli_args.as_slice();
        let mut serve = false;
        let mut port = 0u16;
        let mut query_host: Option<&str> = None;
        let mut ns_addr: Option<SocketAddr> = None;
        let mut use_system = false;
        let mut aaaa = false;
        let mut force_tcp = false;

        let mut i = 1usize;
        while i < slice.len() {
            let arg = core::str::from_utf8(slice[i]).unwrap_or("");
            match arg {
                "--serve" => serve = true,
                "--port" => {
                    i += 1;
                    let s = slice
                        .get(i)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .unwrap_or("");
                    port = parse_u16(s).unwrap_or_else(|| die("bad --port"));
                }
                "--query" => {
                    i += 1;
                    let s = slice
                        .get(i)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .unwrap_or_else(|| die("missing --query"));
                    query_host = Some(s);
                }
                "--ns" => {
                    i += 1;
                    let s = slice
                        .get(i)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .unwrap_or_else(|| die("missing --ns"));
                    ns_addr = Some(SocketAddr::parse_str(s).unwrap_or_else(|_| die("bad --ns")));
                }
                "--system" => use_system = true,
                "--aaaa" => aaaa = true,
                "--tcp" => force_tcp = true,
                _ => die("unknown argument"),
            }

            i += 1;
        }

        if serve {
            return run_serve(args, port);
        }

        if let Some(host) = query_host {
            if use_system {
                return run_query(args, host, None, aaaa, force_tcp);
            }
            if let Some(ns) = ns_addr {
                return run_query(args, host, Some(ns), aaaa, force_tcp);
            }
        }

        die(
            "usage: dns_interop (--serve [--port N] | --query HOST (--ns IP:PORT | --system) [--aaaa] [--tcp])",
        )
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    os_driver::run(args)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stderr_all(b"dns_interop requires Linux or Darwin\n");
    1
}

carbyne_sys::entry!(main);
