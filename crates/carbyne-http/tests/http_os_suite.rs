//! OS-reactor loopback HTTP/1.1, HTTP/2, and PQ HTTPS E2E tests.

#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[path = "../../carbyne-ops/tests/otlp_reader.rs"]
mod otlp_reader;
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[expect(dead_code, reason = "http_suite uses the rest")]
mod span_lines;

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod os_reactor_tests {
    use core::cell::Cell;
    use core::fmt::Write;
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicBool, Ordering};

    use carbyne_alloc::MemoryMap;
    use carbyne_bytes::{ByteBuf, InlineStr};
    use carbyne_crypto::Ed25519SigningKey;
    use carbyne_dns::OsSocketFactory;
    use carbyne_http::{
        ClientRequest, ConnPool, ConnPoolConfig, H2Connection, H2Role, HttpLimits, HttpServer,
        Origin, OtlpConfig, OtlpExporter, PoolIo, RadixRouter, Request, ResponseBuilder,
        ServerConfig, ServerPools, StatusCode, Version, http1_request, http2_request,
    };
    use carbyne_io::{IoPoolConfig, bind_tcp_listener, open_tcp_socket};
    use carbyne_net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use carbyne_ops::semconv::METRIC_EXPORTER_EXPORTED;
    use carbyne_ops::{Registry, RegistryConfig, TextFormat};
    use carbyne_rand::{SecureRng, Seed};
    use carbyne_runtime::{InlineSlabConfig, ShardedConfig, ShardedRuntime, TimerPrecision};
    use carbyne_sys::{OsError, ProcessArgs};
    use carbyne_time::{Clock, Duration, Instant, OsClock, UnixTimestamp};
    use carbyne_tls::{
        CertBuilderParams, ClientConfig as TlsClientConfig, ServerConfig as TlsServerConfig,
        TlsIdentity, TlsSigningKey, TrustPolicy, TrustStore, build_cert_der,
    };

    use crate::span_lines;

    fn test_real_linux_uring_e2e(args: &ProcessArgs) -> Result<(), i32> {
        static E2E_SHUTDOWN: AtomicBool = AtomicBool::new(false);
        E2E_SHUTDOWN.store(false, Ordering::Release);

        let clock = OsClock::from_args(*args);
        let mut cfg = ShardedConfig::for_args(
            args,
            1,
            Seed::from_u64(0xE2E0_2026),
            TimerPrecision::Precise,
        );
        cfg.shard_arena_bytes = 8 * 1024 * 1024;
        cfg.io_pool = Some(IoPoolConfig::page_4k(64, 16 * 1024));
        #[cfg(target_os = "linux")]
        {
            cfg.reactor.uring.sq_entries = 128;
        }
        cfg.reactor.shard.max_inflight_io = 128;
        cfg.reactor.shard.max_tasks = 64;
        cfg.reactor.shard.inline_slabs = InlineSlabConfig::new(32, 32, 16);

        let mut out_map = MemoryMap::new(64 * 1024, args).map_err(|_| 600)?;
        let mut out_arena = out_map.arena();

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let res = ShardedRuntime::run::<u64, u64, _>(&mut out_arena, clock, cfg, move |shard| {
            let Some(io_pool) = shard.io_pool() else {
                return Err(OsError::out_of_memory());
            };

            let (listener, bound) = bind_tcp_listener(bind_addr, 64, true)?;
            let server_val =
                HttpServer::new_in(shard.arena_mut(), io_pool, ServerConfig::STANDARD, 8)
                    .map_err(|_| OsError::out_of_memory())?;
            let server: &_ = shard
                .arena_mut()
                .alloc_val(server_val)
                .map_err(|_| OsError::out_of_memory())?;
            let mut r = RadixRouter::<u8, 8>::new();
            let _ = r.get("/users/:id", 1);
            let _ = r.post("/echo", 2);
            let router: &_ = shard
                .arena_mut()
                .alloc_val(r)
                .map_err(|_| OsError::out_of_memory())?;
            let clock_ref: &_ = shard
                .arena_mut()
                .alloc_val(clock)
                .map_err(|_| OsError::out_of_memory())?;
            let handler: &_ = shard
                .arena_mut()
                .alloc_val(|req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                    router.dispatch(req, res, |route, params, req, res| match route {
                        1 => {
                            res.set_status(StatusCode::OK);
                            let _ = res.write_body(params.get("id").unwrap_or("?").as_bytes());
                        }
                        2 => {
                            res.set_status(StatusCode::OK);
                            let _ = res.write_body(req.body);
                        }
                        _ => res.empty(StatusCode::NOT_FOUND),
                    });
                })
                .map_err(|_| OsError::out_of_memory())?;
            let h2_cli: &mut _ = shard
                .arena_mut()
                .alloc_val(H2Connection::new(H2Role::Client, HttpLimits::STANDARD))
                .map_err(|_| OsError::out_of_memory())?;
            let client_ok: &_ = shard
                .arena_mut()
                .alloc_val(Cell::new(false))
                .map_err(|_| OsError::out_of_memory())?;

            let ctx = shard.reactor().ctx();

            let _ = shard.spawn(async move {
                server
                    .serve_listener(
                        ctx,
                        &listener,
                        clock_ref,
                        Some(&E2E_SHUTDOWN),
                        None,
                        handler,
                    )
                    .await;
            });

            let _ = shard.spawn(async move {
                let mut ok = false;
                if let Ok(c1) = open_tcp_socket(carbyne_net::IpVersion::V4)
                    && ctx.connect(&c1, bound, None).await.is_ok()
                {
                    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
                    let mut body = ByteBuf::from_uninit_slice(&mut raw);
                    let r1 = http1_request(
                        ctx,
                        &c1,
                        io_pool,
                        &ClientRequest::get("/users/42").host("127.0.0.1"),
                        &mut body,
                    )
                    .await;
                    let ok1 =
                        r1.is_ok_and(|r| r.status == StatusCode::OK) && body.as_bytes() == b"42";

                    body.clear();
                    let r2 = http1_request(
                        ctx,
                        &c1,
                        io_pool,
                        &ClientRequest::post("/echo", b"kernel-h1").host("127.0.0.1"),
                        &mut body,
                    )
                    .await;
                    let ok2 = r2.is_ok_and(|r| r.status == StatusCode::OK)
                        && body.as_bytes() == b"kernel-h1";
                    let _ = ctx.close_raw(c1.raw_handle(), None).await;

                    if ok1
                        && ok2
                        && let Ok(c2) = open_tcp_socket(carbyne_net::IpVersion::V4)
                        && ctx.connect(&c2, bound, None).await.is_ok()
                    {
                        body.clear();
                        let h2_r1 = http2_request(
                            ctx,
                            &c2,
                            io_pool,
                            h2_cli,
                            &ClientRequest::get("/users/99").host("127.0.0.1"),
                            &mut body,
                        )
                        .await;
                        let ok3 = h2_r1.is_ok_and(|r| {
                            r.status == StatusCode::OK && r.version == Version::Http2
                        }) && body.as_bytes() == b"99";

                        body.clear();
                        let h2_r2 = http2_request(
                            ctx,
                            &c2,
                            io_pool,
                            h2_cli,
                            &ClientRequest::post("/echo", b"kernel-h2").host("127.0.0.1"),
                            &mut body,
                        )
                        .await;
                        let ok4 = h2_r2.is_ok_and(|r| r.status == StatusCode::OK)
                            && body.as_bytes() == b"kernel-h2";
                        let _ = ctx.close_raw(c2.raw_handle(), None).await;
                        ok = ok3 && ok4;
                    }
                }

                client_ok.set(ok);
                E2E_SHUTDOWN.store(true, Ordering::Release);
            });

            let _ = shard.run_until_done()?;
            if !client_ok.get()
                || server.active_connections() != 0
                || server.active_h2_connections() != 0
                || io_pool.in_use() != 0
            {
                return Err(OsError::io());
            }

            Ok(1)
        });

        let allow_enosys = args.args().skip(1).any(|a| a == b"--allow-enosys");
        match res {
            Ok(_) => Ok(()),
            Err(carbyne_runtime::ShardedError::Reactor {
                err: carbyne_runtime::RuntimeError::UnsupportedKernel,
                ..
            }) if allow_enosys => Ok(()),
            Err(_) => Err(601),
        }
    }

    fn test_real_linux_uring_https_e2e(args: &ProcessArgs) -> Result<(), i32> {
        const NOW_S: i64 = 1_750_000_000;
        struct FixedWallClock(OsClock);
        impl Clock for FixedWallClock {
            fn now(&self) -> Instant {
                self.0.now()
            }

            fn unix_now(&self) -> UnixTimestamp {
                UnixTimestamp::from_secs(NOW_S)
            }
        }

        let os_clock = OsClock::from_args(*args);
        let mut cfg = ShardedConfig::for_args(
            args,
            1,
            Seed::from_u64(0xE2E0_8443),
            TimerPrecision::Precise,
        );
        cfg.shard_arena_bytes = 8 * 1024 * 1024;
        cfg.io_pool = Some(IoPoolConfig::page_4k(64, 16 * 1024));
        #[cfg(target_os = "linux")]
        {
            cfg.reactor.uring.sq_entries = 128;
        }
        cfg.reactor.shard.max_inflight_io = 128;
        cfg.reactor.shard.max_tasks = 32;
        cfg.reactor.shard.inline_slabs = InlineSlabConfig::new(16, 16, 16);

        let mut out_map = MemoryMap::new(64 * 1024, args).map_err(|_| 850)?;
        let mut out_arena = out_map.arena();

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let res = ShardedRuntime::run::<u64, u64, _>(&mut out_arena, os_clock, cfg, move |shard| {
            let Some(io_pool) = shard.io_pool() else {
                return Err(OsError::out_of_memory());
            };

            let (listener, bound) = bind_tcp_listener(bind_addr, 32, true)?;
            let local_port = bound.port();

            let mut krng = SecureRng::from_seed(Seed::from_u64(0xE2E0_8443));
            let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
            let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
            let mut root_raw = [MaybeUninit::<u8>::uninit(); 2048];
            let mut root_bb = ByteBuf::from_uninit_slice(&mut root_raw);
            let rlen = build_cert_der(
                &CertBuilderParams {
                    serial: 1,
                    subject_cn: "carbyne-e2e-ca",
                    issuer_cn: "carbyne-e2e-ca",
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
            )
            .map_err(|_| OsError::io())?;
            let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 2048];
            let mut leaf_bb = ByteBuf::from_uninit_slice(&mut leaf_raw);
            let llen = build_cert_der(
                &CertBuilderParams {
                    serial: 2,
                    subject_cn: "127.0.0.1",
                    issuer_cn: "carbyne-e2e-ca",
                    not_before: UnixTimestamp::from_secs(NOW_S - 3600),
                    not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
                    is_ca: false,
                    path_len: None,
                    server_auth: true,
                    client_auth: false,
                    san_dns: &["localhost"],
                    san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                },
                &leaf_k,
                &root_k,
                &mut krng,
                &mut leaf_bb,
            )
            .map_err(|_| OsError::io())?;

            let root_der = shard
                .arena_mut()
                .alloc_copied(rlen, 0u8)
                .map_err(|_| OsError::out_of_memory())?;
            root_der.copy_from_slice(&root_bb.as_bytes()[..rlen]);
            let leaf_der = shard
                .arena_mut()
                .alloc_copied(llen, 0u8)
                .map_err(|_| OsError::out_of_memory())?;
            leaf_der.copy_from_slice(&leaf_bb.as_bytes()[..llen]);
            let leaf_k_ref: &_ = shard
                .arena_mut()
                .alloc_val(leaf_k)
                .map_err(|_| OsError::out_of_memory())?;
            let srv_id: &_ = shard
                .arena_mut()
                .alloc_val(TlsIdentity::new(&[leaf_der], leaf_k_ref).map_err(|_| OsError::io())?)
                .map_err(|_| OsError::out_of_memory())?;
            let tls_srv_cfg: &_ = shard
                .arena_mut()
                .alloc_val(TlsServerConfig::new(srv_id).with_alpn(&["h2", "http/1.1"]))
                .map_err(|_| OsError::out_of_memory())?;
            let mut trust_val = TrustStore::new();
            trust_val.add_der(root_der).map_err(|_| OsError::io())?;
            let trust: &_ = shard
                .arena_mut()
                .alloc_val(trust_val)
                .map_err(|_| OsError::out_of_memory())?;
            let tls_cli_cfg: &_ = shard
                .arena_mut()
                .alloc_val(
                    TlsClientConfig::new(TrustPolicy::Custom(trust)).with_alpn(&["h2", "http/1.1"]),
                )
                .map_err(|_| OsError::out_of_memory())?;

            let srv_val = HttpServer::new_with_pools_in(
                shard.arena_mut(),
                io_pool,
                ServerConfig::STANDARD,
                ServerPools::for_connections(4, true),
            )
            .map_err(|_| OsError::out_of_memory())?;
            let srv: &_ = shard
                .arena_mut()
                .alloc_val(srv_val)
                .map_err(|_| OsError::out_of_memory())?;
            let cp_val = ConnPool::new_in(shard.arena_mut(), ConnPoolConfig::default())
                .map_err(|_| OsError::out_of_memory())?;
            let telemetry = Registry::new_in(shard.arena_mut(), RegistryConfig::new("os", 1))
                .and_then(Registry::finish)
                .map_err(|_| OsError::out_of_memory())?;
            let tel = telemetry.claim(shard.shard_id()).ok_or_else(OsError::io)?;
            let tel = span_lines::trace(tel, shard.arena_mut(), 1).ok_or_else(OsError::io)?;
            srv.observe(tel);
            cp_val.observe(tel);
            shard.reactor().ctx().observe(tel);
            let conn_pool: &ConnPool<'_> = shard
                .arena_mut()
                .alloc_val(cp_val)
                .map_err(|_| OsError::out_of_memory())?;
            let clock_ref: &_ = shard
                .arena_mut()
                .alloc_val(FixedWallClock(os_clock))
                .map_err(|_| OsError::out_of_memory())?;
            let body_backing = shard
                .arena_mut()
                .alloc_uninit::<u8>(256)
                .map_err(|_| OsError::out_of_memory())?;
            let b0 = shard
                .arena_mut()
                .alloc_uninit::<u8>(64)
                .map_err(|_| OsError::out_of_memory())?;
            let b1 = shard
                .arena_mut()
                .alloc_uninit::<u8>(64)
                .map_err(|_| OsError::out_of_memory())?;
            let b2 = shard
                .arena_mut()
                .alloc_uninit::<u8>(64)
                .map_err(|_| OsError::out_of_memory())?;
            let b3 = shard
                .arena_mut()
                .alloc_uninit::<u8>(64)
                .map_err(|_| OsError::out_of_memory())?;
            let client_ok: &_ = shard
                .arena_mut()
                .alloc_val(Cell::new(false))
                .map_err(|_| OsError::out_of_memory())?;

            let mut url = InlineStr::<32>::new();
            let _ = write!(url, "https://127.0.0.1:{local_port}");
            let url: &_ = shard
                .arena_mut()
                .alloc_val(url)
                .map_err(|_| OsError::out_of_memory())?;
            let otlp_cfg = OtlpConfig::new(url.as_str());
            let otlp_cfg = otlp_cfg.ok_or_else(OsError::io)?;
            let mut rng = SecureRng::from_seed(Seed::from_u64(0xE2E3));
            let exporter = OtlpExporter::metrics_in(shard.arena_mut(), tel, otlp_cfg, &mut rng)
                .and_then(|e| shard.arena_mut().alloc_val(e))
                .map_err(|_| OsError::out_of_memory())?;

            let ctx = shard.reactor().ctx();

            let _ = shard.spawn(async move {
                let mut srng = SecureRng::from_seed(Seed::from_u64(0xE2E1));
                let dl = ctx.deadline_in(Duration::from_secs_saturating(3));
                // The client and the exporter have a connection each.
                for _ in 0..2 {
                    let Ok(conn) = ctx.accept(&listener, Some(dl)).await else {
                        break;
                    };
                    let _ = srv
                        .serve_tls_connection(
                            ctx,
                            conn,
                            tls_srv_cfg,
                            clock_ref,
                            &mut srng,
                            &mut |req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                                if req.path == "/uring" {
                                    res.set_status(StatusCode::OK);
                                    let _ = res.write_body(b"pq-uring-h2");
                                } else if req.path == "/echo" {
                                    res.set_status(StatusCode::OK);
                                    let _ = res.write_body(req.body);
                                } else if req.path == "/v1/metrics" && req.version == Version::Http2
                                {
                                    res.empty(StatusCode::OK);
                                } else {
                                    res.empty(StatusCode::NOT_FOUND);
                                }
                            },
                        )
                        .await;
                }

                let _ = ctx.close_raw(listener.into_raw(), None).await;
            });

            let _ = shard.spawn(async move {
                let mut crng = SecureRng::from_seed(Seed::from_u64(0xE2E2));
                let mut body = ByteBuf::from_uninit_slice(body_backing);
                let pool_io =
                    PoolIo::new(ctx, io_pool, &OsSocketFactory, clock_ref).with_tls(tls_cli_cfg);
                let origin = Origin::https("127.0.0.1", local_port);
                let req = ClientRequest::get("/uring").host("127.0.0.1");
                let mut all_ok = true;

                for _ in 0..2 {
                    body.clear();
                    match conn_pool
                        .send(&pool_io, &mut crng, origin, &req, &mut body)
                        .await
                    {
                        Ok(r)
                            if r.status == StatusCode::OK
                                && r.version == Version::Http2
                                && body.as_bytes() == b"pq-uring-h2" => {}
                        _ => {
                            all_ok = false;
                            break;
                        }
                    }
                }

                let batch_reqs = [
                    ClientRequest::post("/echo", b"m0").host("127.0.0.1"),
                    ClientRequest::post("/echo", b"m1").host("127.0.0.1"),
                    ClientRequest::post("/echo", b"m2").host("127.0.0.1"),
                    ClientRequest::post("/echo", b"m3").host("127.0.0.1"),
                ];

                let mut statuses = [StatusCode::INTERNAL_SERVER_ERROR; 4];
                let mut bodies = [
                    ByteBuf::from_uninit_slice(b0),
                    ByteBuf::from_uninit_slice(b1),
                    ByteBuf::from_uninit_slice(b2),
                    ByteBuf::from_uninit_slice(b3),
                ];

                let batch_ok = matches!(
                    conn_pool
                        .send_h2_batch(
                            &pool_io,
                            &mut crng,
                            origin,
                            &batch_reqs,
                            &mut statuses,
                            &mut bodies,
                        )
                        .await,
                    Ok(4)
                ) && statuses.iter().all(|&s| s == StatusCode::OK)
                    && bodies[0].as_bytes() == b"m0"
                    && bodies[1].as_bytes() == b"m1"
                    && bodies[2].as_bytes() == b"m2"
                    && bodies[3].as_bytes() == b"m3";

                let st = conn_pool.stats();
                conn_pool.close_all_idle(ctx, io_pool).await;
                if all_ok && batch_ok && st.hits == 2 && st.misses == 1 && st.tls_handshakes == 1 {
                    client_ok.set(true);
                }
            });

            // The only report is the last one.
            let _ = shard.spawn(async move {
                let io =
                    PoolIo::new(ctx, io_pool, &OsSocketFactory, clock_ref).with_tls(tls_cli_cfg);
                exporter.run(io, Some(&AtomicBool::new(true))).await;
            });

            let _ = shard.run_until_done()?;
            if !client_ok.get() || io_pool.in_use() != 0 {
                return Err(OsError::io());
            }

            if telemetry.total(METRIC_EXPORTER_EXPORTED, [1, 0]) == 0 {
                return Err(OsError::io());
            }

            let mut page = ByteBuf::new_in(shard.arena_mut(), 64 * 1024)
                .map_err(|_| OsError::out_of_memory())?;
            let _ = telemetry.scrape(TextFormat::Prometheus).fill(&mut page);
            let page = core::str::from_utf8(page.as_bytes()).unwrap_or("");
            let counted = |method: &str, count: &str| {
                page.lines().any(|l| {
                    l.starts_with("http_client_request_duration_seconds_count")
                        && l.contains(method)
                        && l.ends_with(count)
                })
            };
            if !counted("\"GET\"", "} 2") || !counted("\"POST\"", "} 4") {
                return Err(OsError::io());
            }

            // The reactor's own clock timed its ticks, and it knows its buffers.
            let value = |name: &str| {
                let line = page.lines().find(|l| l.starts_with(name));
                line.and_then(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
                    .unwrap_or(0.0)
            };
            if value("carbyne_runtime_tick_duration_seconds_sum") <= 0.0
                || value("carbyne_runtime_polls_total") < 6.0
                || value("carbyne_io_buffers{carbyne_io_buffer_state=\"idle\"") <= 0.0
            {
                return Err(OsError::io());
            }

            // Real sockets have addresses. The spans on both sides know the other's. The
            // exporter has none on its side.
            let mut spans = ByteBuf::new_in(shard.arena_mut(), 16 * 1024)
                .map_err(|_| OsError::out_of_memory())?;
            let mut text = ByteBuf::new_in(shard.arena_mut(), 16 * 1024)
                .map_err(|_| OsError::out_of_memory())?;
            let lines =
                span_lines::describe(&[tel], &mut spans, &mut text).ok_or_else(OsError::io)?;
            let mut server = InlineStr::<64>::new();
            let _ = write!(
                server,
                " network.peer.address=127.0.0.1 network.peer.port={local_port} "
            );
            let with = |kind: &str, what: &str| {
                let lines = lines.lines();
                lines
                    .filter(|l| l.contains(kind) && l.contains(what))
                    .count()
            };
            let from = " client.address=127.0.0.1 url.path=/";
            if with(" CLIENT ", server.as_str()) != 6
                || with(" SERVER ", "0.0.1 network.peer.port=") != 7
                || with(" SERVER ", server.as_str()) != 0
                || with(" SERVER ", from) != 7
                || with(" INTERNAL TLS handshake", "") != 1
                || with("", "") != 14
                || !span_lines::all_slots_free(tel)
            {
                return Err(OsError::io());
            }

            Ok(1)
        });

        let allow_enosys = args.args().skip(1).any(|a| a == b"--allow-enosys");
        match res {
            Ok(_) => Ok(()),
            Err(carbyne_runtime::ShardedError::Reactor {
                err: carbyne_runtime::RuntimeError::UnsupportedKernel,
                ..
            }) if allow_enosys => Ok(()),
            Err(_) => Err(876),
        }
    }

    pub(crate) fn run(args: &ProcessArgs) -> i32 {
        #[cfg(not(miri))]
        if let Err(code) =
            test_real_linux_uring_e2e(args).and_then(|()| test_real_linux_uring_https_e2e(args))
        {
            return carbyne_prop::fail_status("http_os_suite", code);
        }

        #[cfg(miri)]
        let _ = args;

        let _ = carbyne_sys::write_stdout_all(b"http_os_suite ok\n");
        0
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    os_reactor_tests::run(&args)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"http_os_suite skipped\n");
    0
}

carbyne_sys::entry!(main);
