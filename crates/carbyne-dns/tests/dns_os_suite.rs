#![no_std]
#![no_main]
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
carbyne_sys::entry!(main);

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"dns_os_suite skipped\n");
    0
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod os_reactor_tests {
    #[cfg(not(miri))]
    use core::cell::Cell;
    #[cfg(not(miri))]
    use core::mem::MaybeUninit;

    #[cfg(not(miri))]
    use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
    #[cfg(not(miri))]
    use carbyne_bytes::ByteBuf;
    #[cfg(not(miri))]
    use carbyne_collections::InlineVec;
    #[cfg(not(miri))]
    use carbyne_dns::{ArenaDnsExt, DnsIo, MAX_CACHED_IPS, ResolverConfig, StaticDnsZone};
    #[cfg(not(miri))]
    use carbyne_io::{IoPool, IoPoolConfig, ShardId, bind_tcp_listener, bind_udp_socket};
    #[cfg(not(miri))]
    use carbyne_net::{DnsName, IpAddr, Ipv4Addr, ResolvConfig, SocketAddr, SocketAddrV4};
    #[cfg(not(miri))]
    use carbyne_rand::{Rng, Seed};
    #[cfg(not(miri))]
    use carbyne_runtime::{OsReactor, OsReactorConfig, RuntimeError, ShardConfig, TimerPrecision};
    #[cfg(not(miri))]
    use carbyne_sim::SimNet;
    use carbyne_sys::ProcessArgs;
    #[cfg(not(miri))]
    use carbyne_time::{Duration, OsClock};

    #[cfg(not(miri))]
    fn check(cond: bool, code: i32) {
        if !cond {
            carbyne_sys::exit(code);
        }
    }

    #[cfg(not(miri))]
    fn test_dns_real_linux_uring_e2e(args: &ProcessArgs, allow_enosys: bool) {
        let Ok(mut map) = MemoryMap::with_config(
            2 * 1024 * 1024,
            MapConfig {
                guard: GuardPolicy::None,
                huge_pages: HugePagePolicy::None,
                ..MapConfig::for_page_size(args.page_size())
            },
        ) else {
            carbyne_sys::exit(60);
        };

        let mut arena = map.arena();
        let pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(16, 4096)).unwrap();
        let pool: &IoPool<'_> = arena.alloc_val(pool_val).unwrap();
        let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xE2E_0001));
        shard_cfg.max_tasks = 16;
        shard_cfg.max_timers = 16;
        shard_cfg.max_inflight_io = 32;
        let rcfg_u = OsReactorConfig::new(shard_cfg, TimerPrecision::Precise);

        let mut reactor = match OsReactor::new_in(&mut arena, OsClock::from_args(*args), rcfg_u) {
            Ok(r) => r,
            Err(RuntimeError::UnsupportedKernel) if allow_enosys => return,
            Err(_) => carbyne_sys::exit(61),
        };

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let Ok((srv_udp, srv_addr)) = bind_udp_socket(loop_any, false) else {
            carbyne_sys::exit(62);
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
            carbyne_sys::exit(64);
        };

        let mut zone = StaticDnsZone::<8>::new();
        zone.add_a(
            DnsName::parse("e2e.carbyne.local").unwrap(),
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
        let resolver: &_ = arena.alloc_val(resolver_val).unwrap();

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
            let io = DnsIo::new(ctx, &cli_udp, &carbyne_dns::OsSocketFactory, pool);
            let mut out: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
            let res = resolver
                .resolve_a(&io, &mut rng, "e2e.carbyne.local", &mut out)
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
        #[cfg(not(miri))]
        test_dns_real_linux_uring_e2e(&args, allow_enosys);
        let _ = allow_enosys;
        let _ = carbyne_sys::write_stdout_all(b"dns_os_suite ok\n");
        0
    }

    carbyne_sys::entry!(main);
}
