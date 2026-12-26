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
    use core::cell::{Cell, RefCell};
    #[cfg(not(miri))]
    use core::future::{Future, poll_fn};
    #[cfg(not(miri))]
    use core::mem::MaybeUninit;
    #[cfg(not(miri))]
    use core::pin::pin;
    #[cfg(not(miri))]
    use core::task::Poll;

    #[cfg(not(miri))]
    use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
    #[cfg(not(miri))]
    use carbyne_bytes::ByteBuf;
    #[cfg(not(miri))]
    use carbyne_collections::InlineVec;
    #[cfg(not(miri))]
    use carbyne_dns::{
        ArenaDnsExt, DnsError, DnsIo, MAX_CACHED_IPS, ResolverConfig, StaticDnsZone,
    };
    #[cfg(not(miri))]
    use carbyne_io::{
        IoPool, IoPoolConfig, RawIoHandle, ShardId, bind_tcp_listener, bind_udp_socket,
    };
    #[cfg(all(not(miri), target_vendor = "apple"))]
    use carbyne_net::Ipv6Addr;
    #[cfg(not(miri))]
    use carbyne_net::{DnsName, IpAddr, Ipv4Addr, ResolvConfig, SocketAddr, SocketAddrV4};
    #[cfg(not(miri))]
    use carbyne_rand::{SecureRng, Seed};
    #[cfg(not(miri))]
    use carbyne_runtime::{OsReactor, OsReactorConfig, RuntimeError, ShardConfig, TimerPrecision};
    #[cfg(not(miri))]
    use carbyne_sim::SimNet;
    use carbyne_sys::{ErrorKind, ProcessArgs};
    #[cfg(not(miri))]
    use carbyne_time::{Duration, OsClock};

    #[cfg(not(miri))]
    fn check(cond: bool, code: i32) {
        if !cond {
            carbyne_prop::fail_exit("dns_os_suite", code);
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
        let mut rng = SecureRng::from_seed(Seed::from_u64(0xE2E_D15));
        let resolver_val = arena.carve_dns_resolver(rcfg, b"", 8, &mut rng).unwrap();
        let resolver: &_ = arena.alloc_val(resolver_val).unwrap();
        #[cfg(target_os = "linux")]
        let (listed, system, fixed) = {
            let listed = listed_nameservers();
            let mut system = ResolverConfig::system();
            check(
                servers(&system.resolv) == servers(&listed.clone().with_default_nameserver()),
                67,
            );
            // The first lookup finds that `/etc/resolv.conf` names others, unless told not to look.
            system.resolv.nameservers.clear();
            let _ = system.resolv.nameservers.try_push(srv_addr);
            let mut fixed = system.clone();
            fixed.reload_interval = None;
            let system = arena.carve_dns_resolver(system, b"", 8, &mut rng).unwrap();
            let fixed = arena.carve_dns_resolver(fixed, b"", 8, &mut rng).unwrap();
            let system: &_ = arena.alloc_val(system).unwrap();
            let fixed: &_ = arena.alloc_val(fixed).unwrap();
            (listed, system, fixed)
        };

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
            let io = DnsIo::new(ctx, &carbyne_dns::OsSocketFactory, pool);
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

            // On Linux, system mode looks up names that are not in `/etc/hosts` by itself.
            #[cfg(target_os = "linux")]
            {
                for resolver in [system, fixed] {
                    let res = resolver
                        .resolve_ips(&io, &mut rng, "gone.invalid", &mut out)
                        .await;
                    check(res == Err(DnsError::NxDomain), 66);
                }

                let ours = fixed.config().resolv;
                check(ours.nameservers.as_slice() == [srv_addr], 68);
                // A file without nameservers changes nothing.
                let used = system.config().resolv;
                let expected = if listed.nameservers.is_empty() {
                    ours
                } else {
                    listed
                };
                check(servers(&used) == servers(&expected), 69);
            }
            done.set(true);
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

    /// Addresses of the nameservers, without the zones of link-local ones.
    #[cfg(all(not(miri), target_os = "linux"))]
    fn servers(resolv: &ResolvConfig) -> InlineVec<IpAddr, 8> {
        let mut ips = InlineVec::new();
        for server in resolv.nameservers.as_slice() {
            let _ = ips.try_push(server.ip()).unwrap();
        }

        ips
    }

    /// What `/etc/resolv.conf` says, read without the resolver's help.
    #[cfg(all(not(miri), target_os = "linux"))]
    fn listed_nameservers() -> ResolvConfig {
        use carbyne_sys::os::fs;

        let mut buf = [0u8; 8192];
        let mut len = 0;
        let flags = fs::OpenFlags::READ.union(fs::OpenFlags::CLOEXEC);
        let path = c"/etc/resolv.conf";
        if let Ok(fd) = fs::open_at(None, path, flags, fs::ResolveMode::NONE, 0) {
            len = fs::read(fd, &mut buf).unwrap();
            fs::close(fd).unwrap();
        }

        ResolvConfig::parse(&buf[..len])
    }

    /// Lowest free descriptor number, which rises when descriptors leak.
    #[cfg(not(miri))]
    fn lowest_free_fd() -> i32 {
        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let (probe, _) = bind_udp_socket(loop_any, false).unwrap();
        let RawIoHandle::OsFd(fd) = probe.into_raw() else {
            carbyne_sys::exit(80);
        };

        carbyne_sys::os::fs::close(fd).unwrap();
        RawIoHandle::OsFd(fd).debug_id()
    }

    /// Four lookups at once get their own answers and source ports, and lookups dropped midway
    /// close their sockets.
    #[cfg(not(miri))]
    fn test_dns_concurrent_and_cancelled(args: &ProcessArgs, allow_enosys: bool) {
        const HOSTS: [&str; 4] = ["h1.test", "h2.test", "h3.test", "h4.test"];

        let mut map = MemoryMap::with_config(
            4 * 1024 * 1024,
            MapConfig {
                guard: GuardPolicy::None,
                huge_pages: HugePagePolicy::None,
                ..MapConfig::for_page_size(args.page_size())
            },
        )
        .unwrap();
        let mut arena = map.arena();
        let pool = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(32, 4096)).unwrap();
        let pool: &IoPool<'_> = arena.alloc_val(pool).unwrap();
        let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xE2E_0002));
        shard_cfg.max_tasks = 16;
        shard_cfg.max_timers = 32;
        shard_cfg.max_inflight_io = 32;
        let os_cfg = OsReactorConfig::new(shard_cfg, TimerPrecision::Precise);
        let mut reactor = match OsReactor::new_in(&mut arena, OsClock::from_args(*args), os_cfg) {
            Ok(r) => r,
            Err(RuntimeError::UnsupportedKernel) if allow_enosys => return,
            Err(_) => carbyne_sys::exit(81),
        };

        let loop_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let (srv_udp, srv_addr) = bind_udp_socket(loop_any, false).unwrap();
        // Never answers over UDP or TCP.
        let (_mute_udp, mute_addr) = bind_udp_socket(loop_any, false).unwrap();
        let (_mute_tcp, _) = bind_tcp_listener(mute_addr, 128, false).unwrap();

        let mut zone = StaticDnsZone::<8>::new();
        for (host, last) in HOSTS.into_iter().zip(1u8..) {
            let ip = Ipv4Addr::new(10, 0, 0, last);
            zone.add_a(DnsName::parse(host).unwrap(), 60, ip).unwrap();
        }

        let zone: &_ = arena.alloc_val(zone).unwrap();
        let ports: &RefCell<InlineVec<u16, 4>> =
            arena.alloc_val(RefCell::new(InlineVec::new())).unwrap();
        let finished: &_ = arena.alloc_val(Cell::new(0usize)).unwrap();
        let mut rng = SecureRng::from_seed(Seed::from_u64(0xE2E_D16));
        let mut rcfg = ResolverConfig::nameservers(&[srv_addr]);
        rcfg.per_attempt_timeout = Duration::from_millis_saturating(500);
        let resolver = arena.carve_dns_resolver(rcfg, b"", 8, &mut rng).unwrap();
        let resolver: &_ = arena.alloc_val(resolver).unwrap();

        let ctx = reactor.ctx();
        ctx.spawn(async move {
            // Answer in reverse order, so replies cannot match lookups by luck.
            let mut queries: InlineVec<_, 4> = InlineVec::new();
            while queries.len() < HOSTS.len() {
                let rx = pool.acquire_one().unwrap();
                let dl = Some(ctx.deadline_in(Duration::from_secs_saturating(2)));
                let (res, rx) = ctx.recv_from_peer(&srv_udp, rx, dl).await;
                let Ok((_, peer)) = res else { break };
                let _ = ports.borrow_mut().try_push(peer.port());
                let _ = queries.try_push((peer, rx));
            }

            while let Some((peer, rx)) = queries.pop() {
                let mut tx = pool.acquire_one().unwrap();
                tx.clear();
                let _ = tx.write_with(|out| zone.answer_query(rx.as_slice(), false, out));
                let _ = ctx.send_to(&srv_udp, peer, tx, None).await;
            }

            let _ = ctx.close_raw(srv_udp.into_raw(), None).await;
        })
        .map_err(|_| ())
        .unwrap()
        .detach();

        for (host, last) in HOSTS.into_iter().zip(1u8..) {
            let mut rng = rng.fork();
            ctx.spawn(async move {
                let io = DnsIo::new(ctx, &carbyne_dns::OsSocketFactory, pool);
                let mut out: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
                let _ = resolver.resolve_a(&io, &mut rng, host, &mut out).await;
                check(
                    out.as_slice() == [IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))],
                    82,
                );
                finished.set(finished.get() + 1);
            })
            .map_err(|_| ())
            .unwrap()
            .detach();
        }

        while finished.get() < HOSTS.len() {
            let _ = reactor.tick(true);
        }

        check(resolver.stats().retries == 0, 83);
        let mut seen = ports.borrow().clone();
        seen.as_mut_slice().sort_unstable();
        check(
            seen.len() == 4 && seen.as_slice().windows(2).all(|w| w[0] != w[1]),
            84,
        );

        // Nothing listens on port 1, and the kernel says so long before the timeout.
        let refused = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1));
        let mut rcfg = ResolverConfig::nameservers(&[refused]);
        rcfg.per_attempt_timeout = Duration::from_secs_saturating(30);
        let resolver = arena.carve_dns_resolver(rcfg, b"", 8, &mut rng).unwrap();
        let resolver: &_ = arena.alloc_val(resolver).unwrap();
        let mut refused_rng = rng.fork();
        finished.set(0);
        ctx.spawn(async move {
            let io = DnsIo::new(ctx, &carbyne_dns::OsSocketFactory, pool);
            let mut out: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
            let res = resolver
                .resolve_a(&io, &mut refused_rng, "a.test", &mut out)
                .await;
            let is_refused =
                matches!(res, Err(DnsError::Io(e)) if e.kind() == ErrorKind::ConnectionRefused);
            check(is_refused, 88);
            finished.set(1);
        })
        .map_err(|_| ())
        .unwrap()
        .detach();
        while finished.get() == 0 {
            let _ = reactor.tick(true);
        }

        for (use_vc, code) in [(false, 85), (true, 86)] {
            let mut resolv = ResolvConfig::new();
            let _ = resolv.nameservers.try_push(mute_addr);
            resolv.use_vc = use_vc;
            let rcfg = ResolverConfig::from_resolv(resolv);
            let resolver = arena.carve_dns_resolver(rcfg, b"", 8, &mut rng).unwrap();
            let resolver: &_ = arena.alloc_val(resolver).unwrap();
            let mut rng = rng.fork();
            for _ in 0..8 {
                let _ = reactor.tick(false);
            }

            let before = lowest_free_fd();
            finished.set(0);
            ctx.spawn(async move {
                let io = DnsIo::new(ctx, &carbyne_dns::OsSocketFactory, pool);
                for _ in 0..32 {
                    let mut out: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
                    let mut lookup = pin!(resolver.resolve_a(&io, &mut rng, "a.test", &mut out));
                    // Far enough to be waiting for the reply.
                    for _ in 0..4 {
                        poll_fn(|cx| {
                            let _ = lookup.as_mut().poll(cx);
                            Poll::Ready(())
                        })
                        .await;
                        let _ = ctx.sleep(Duration::from_millis_saturating(1)).await;
                    }
                }

                finished.set(1);
            })
            .map_err(|_| ())
            .unwrap()
            .detach();
            while finished.get() == 0 {
                let _ = reactor.tick(true);
            }

            for _ in 0..8 {
                let _ = reactor.tick(false);
            }

            check(lowest_free_fd() == before, code);
            check(pool.available() == pool.capacity(), 87);
        }
    }

    #[cfg(all(not(miri), target_vendor = "apple"))]
    fn test_dns_system_resolver_and_cancel_1000(args: &ProcessArgs) {
        use core::future::Future;
        use core::pin::Pin;
        use core::task::{Context, Poll};

        struct PollOnceThenCancel<F> {
            inner: Option<F>,
            polled_once: bool,
        }

        impl<F: Future> Future for PollOnceThenCancel<F> {
            type Output = ();

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                // SAFETY: `PollOnceThenCancel` is only polled pinned; we project `inner` pinned
                // and drop it in place before returning `Ready`.
                #[allow(unsafe_code)]
                let this = unsafe { self.get_unchecked_mut() };
                if !this.polled_once {
                    this.polled_once = true;
                    if let Some(fut) = this.inner.as_mut() {
                        // SAFETY: `this` is pinned so `inner` never moves while alive.
                        #[allow(unsafe_code)]
                        let pinned = unsafe { Pin::new_unchecked(fut) };
                        let _ = pinned.poll(cx);
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }

                // Drop the in-flight query mid-flight (triggers `IoFuture::drop` + `DNSServiceRefDeallocate`).
                this.inner = None;
                Poll::Ready(())
            }
        }

        let Ok(mut map) = MemoryMap::with_config(
            2 * 1024 * 1024,
            MapConfig {
                guard: GuardPolicy::None,
                huge_pages: HugePagePolicy::None,
                ..MapConfig::for_page_size(args.page_size())
            },
        ) else {
            carbyne_sys::exit(70);
        };

        let mut arena = map.arena();
        let pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(16, 4096)).unwrap();
        let pool: &IoPool<'_> = arena.alloc_val(pool_val).unwrap();
        let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xD15_5757));
        shard_cfg.max_tasks = 32;
        shard_cfg.max_timers = 32;
        shard_cfg.max_inflight_io = 64;
        let rcfg_u = OsReactorConfig::new(shard_cfg, TimerPrecision::Precise);
        let mut reactor = OsReactor::new_in(&mut arena, OsClock::from_args(*args), rcfg_u).unwrap();

        let mut rcfg = ResolverConfig::system();
        rcfg.per_attempt_timeout = Duration::from_secs_saturating(3);
        let mut rng = SecureRng::from_seed(Seed::from_u64(0xD15_5758));
        let resolver_val = arena.carve_dns_resolver(rcfg, b"", 16, &mut rng).unwrap();
        let resolver: &_ = arena.alloc_val(resolver_val).unwrap();

        // Warmup mDNSResponder IPC once before recording the open fd baseline so any
        // libSystem internal lazy fd (if any) is accounted for.
        let done_warm: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let ok_sys: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let ctx = reactor.ctx();
        let _ = ctx.spawn(async move {
            let io = DnsIo::new(ctx, &carbyne_dns::OsSocketFactory, pool);
            let mut out1: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
            let r1 = resolver
                .resolve_a(&io, &mut rng, "localhost", &mut out1)
                .await;
            let s1 = resolver.stats();
            let mut out2: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
            let r2 = resolver
                .resolve_a(&io, &mut rng, "localhost", &mut out2)
                .await;
            let s2 = resolver.stats();
            let has_lo = out1.as_slice().contains(&IpAddr::V4(Ipv4Addr::LOCALHOST));
            if r1.is_ok()
                && r2.is_ok()
                && has_lo
                && out1.as_slice() == out2.as_slice()
                && s1.cache_misses == 1
                && s1.cache_hits == 0
                && s2.cache_hits == 1
            {
                ok_sys.set(true);
            }
            done_warm.set(true);
        });

        for _ in 0..500 {
            if done_warm.get() {
                break;
            }
            let _ = reactor.tick(true);
        }
        check(ok_sys.get(), 71);

        // Drain any remaining synthetic completions before capturing fd baseline.
        for _ in 0..4 {
            let _ = reactor.tick(false);
        }
        #[cfg(target_os = "macos")]
        let baseline_fds = carbyne_sys::os::darwin::open_fd_count().unwrap();

        // Cancel 1,000 in-flight `ResolverConfig::system()` queries mid-flight and verify
        // zero descriptor leaks and full IoPool conservation.
        let cancel_done: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let cancelled_count: &_ = arena.alloc_val(Cell::new(0u32)).unwrap();
        let mut cancel_rng = SecureRng::from_seed(Seed::from_u64(0xCA1C_E100));
        let _ = ctx.spawn(async move {
            let io = DnsIo::new(ctx, &carbyne_dns::OsSocketFactory, pool);
            for _ in 0..1_000u32 {
                let mut out: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
                let fut = resolver.resolve_a(
                    &io,
                    &mut cancel_rng,
                    "cancel-inflight.carbyne.invalid",
                    &mut out,
                );
                PollOnceThenCancel {
                    inner: Some(fut),
                    polled_once: false,
                }
                .await;
                cancelled_count.set(cancelled_count.get() + 1);
            }
            cancel_done.set(true);
        });

        for _ in 0..5_000 {
            if cancel_done.get() {
                break;
            }
            let _ = reactor.tick(false);
        }
        check(cancel_done.get(), 72);
        check(cancelled_count.get() == 1_000, 73);

        // Flush any queued EV_DELETE changes and verify exact fd & pool conservation.
        for _ in 0..8 {
            let _ = reactor.tick(false);
        }
        #[cfg(target_os = "macos")]
        {
            let after_fds = carbyne_sys::os::darwin::open_fd_count().unwrap();
            check(after_fds == baseline_fds, 74);
        }
        check(pool.available() == pool.capacity(), 75);

        // Two overlapping lookups ask the system once for each record type.
        let mut rng = SecureRng::from_seed(Seed::from_u64(0xD15_5759));
        let resolver = arena
            .carve_dns_resolver(ResolverConfig::system(), b"", 16, &mut rng)
            .unwrap();
        let resolver: &_ = arena.alloc_val(resolver).unwrap();
        let answered: &_ = arena.alloc_val(Cell::new(0u32)).unwrap();
        for _ in 0..2 {
            let mut rng = rng.fork();
            ctx.spawn(async move {
                let io = DnsIo::new(ctx, &carbyne_dns::OsSocketFactory, pool);
                let mut out: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
                let _ = resolver
                    .resolve_ips(&io, &mut rng, "localhost", &mut out)
                    .await;
                let loopback = [
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ];
                check(out.as_slice() == loopback, 76);
                answered.set(answered.get() + 1);
            })
            .map_err(|_| ())
            .unwrap()
            .detach();
        }

        while answered.get() < 2 {
            let _ = reactor.tick(true);
        }

        let stats = resolver.stats();
        check(stats.cache_misses == 2 && stats.merged_lookups == 2, 77);
    }

    fn main(args: ProcessArgs) -> i32 {
        let allow_enosys = args.args().any(|a| a == b"--allow-enosys");
        #[cfg(not(miri))]
        {
            test_dns_real_linux_uring_e2e(&args, allow_enosys);
            test_dns_concurrent_and_cancelled(&args, allow_enosys);
        }
        #[cfg(all(not(miri), target_vendor = "apple"))]
        test_dns_system_resolver_and_cancel_1000(&args);
        let _ = allow_enosys;
        let _ = carbyne_sys::write_stdout_all(b"dns_os_suite ok\n");
        0
    }

    carbyne_sys::entry!(main);
}
