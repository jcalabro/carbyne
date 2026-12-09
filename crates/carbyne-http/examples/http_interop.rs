//! Freestanding live HTTP/1.1, PQ HTTP/2, and RFC 6455 WebSocket client interop driver.
//!
//! Invoked by `scripts/verify_interop.py` to test `carbyne-http` (`ConnPool` & `WsStream`) as a
//! live client against external Node.js 24, Go 1.27, and Python 3.14 servers.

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
    use core::ffi::CStr;
    use core::fmt::Write;
    use core::mem::MaybeUninit;

    use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
    use carbyne_bytes::ByteBuf;
    use carbyne_collections::InlineVec;
    use carbyne_dns::{ArenaDnsExt, DnsIo, OsSocketFactory, ResolverConfig};
    use carbyne_http::{
        ArenaHttpExt, ClientRequest, ConnPoolConfig, Origin, PoolIo, StatusCode, WsCloseCode,
        WsLimits, WsMessageKind, WsStream,
    };
    use carbyne_io::{IoPool, IoPoolConfig, bind_udp_socket, open_tcp_socket};
    use carbyne_net::{IpAddr, Ipv4Addr, ResolvConfig, SocketAddr};
    use carbyne_rand::{Rng, Seed};
    use carbyne_runtime::{OsReactor, OsReactorConfig, ShardConfig, TimerPrecision};
    use carbyne_sys::os::entropy::fill as getrandom_fill;
    use carbyne_sys::os::fs::{
        OpenFlags, ResolveMode, close as close_fd, open_at, read as read_fd,
    };
    use carbyne_sys::{ProcessArgs, ShardId, write_stderr_all, write_stdout_all};
    use carbyne_time::{Clock, Duration, OsClock};
    use carbyne_tls::{
        ArenaTlsExt, ClientConfig as TlsClientConfig, ServerName, TlsStream, TrustStore,
        parse_pem_block,
    };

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

    fn read_file_bytes(path: &[u8], out: &mut [u8]) -> Result<usize, ()> {
        let mut cbuf = [0u8; 512];
        if path.len() >= cbuf.len() {
            return Err(());
        }

        cbuf[..path.len()].copy_from_slice(path);
        cbuf[path.len()] = 0;
        let cstr = CStr::from_bytes_until_nul(&cbuf).map_err(|_| ())?;
        let fd = open_at(None, cstr, OpenFlags::READ, ResolveMode::NONE, 0).map_err(|_| ())?;
        let mut total = 0usize;

        while total < out.len() {
            match read_fd(fd, &mut out[total..]) {
                Ok(0) => {
                    let _ = close_fd(fd);
                    return Ok(total);
                }
                Ok(n) => total += n,
                Err(_) => {
                    let _ = close_fd(fd);
                    return Err(());
                }
            }
        }

        let mut extra = [0u8; 1];
        let eof = matches!(read_fd(fd, &mut extra), Ok(0));
        let _ = close_fd(fd);
        if eof { Ok(total) } else { Err(()) }
    }

    fn os_rng() -> Rng {
        let mut seed = [0u8; 32];
        if getrandom_fill(&mut seed).is_err() {
            die("getrandom failed");
        }

        Rng::from_seed(Seed::from_bytes(seed))
    }

    fn load_ca_der<'a>(arena: &mut carbyne_alloc::Arena<'a>, ca_path: &[u8]) -> &'a [u8] {
        let pem_buf = arena.alloc_zeroed::<u8>(32 * 1024).unwrap();
        let pem_len =
            read_file_bytes(ca_path, pem_buf).unwrap_or_else(|()| die("failed to read --ca"));
        let der_buf = arena.alloc_uninit::<u8>(16 * 1024).unwrap();
        let mut der_bb = ByteBuf::from_uninit_slice(der_buf);
        let (der_len, _) = parse_pem_block(&pem_buf[..pem_len], "CERTIFICATE", &mut der_bb)
            .unwrap_or_else(|_| die("bad CA PEM"));
        let out = arena.alloc_copied(der_len, 0u8).unwrap();
        out.copy_from_slice(&der_bb.as_bytes()[..der_len]);
        out
    }

    fn run_h1_or_h2(
        args: ProcessArgs,
        is_h2: bool,
        port: u16,
        ca_path: Option<&[u8]>,
        system_dns: bool,
        system_trust: bool,
    ) -> i32 {
        let mut mem = map_arena_mem(24 * 1024 * 1024, args.page_size());
        let mut arena = mem.arena();

        let alpn: &'static [&'static str] = if is_h2 {
            &["h2", "http/1.1"]
        } else {
            &["http/1.1"]
        };

        let tls_cfg_opt = if system_trust {
            Some(
                &*arena
                    .alloc_val(
                        TlsClientConfig::new(carbyne_tls::TrustPolicy::System).with_alpn(alpn),
                    )
                    .unwrap(),
            )
        } else {
            ca_path.map(|p| {
                let ca_der = load_ca_der(&mut arena, p);
                let mut ts = TrustStore::new();
                ts.add_der(ca_der).unwrap_or_else(|_| die("bad CA DER"));
                let ts_ref = &*arena.alloc_val(ts).unwrap();
                &*arena
                    .alloc_val(
                        TlsClientConfig::new(carbyne_tls::TrustPolicy::Custom(ts_ref))
                            .with_alpn(alpn),
                    )
                    .unwrap()
            })
        };

        let clock = arena.alloc_val(OsClock::from_args(args)).unwrap();
        let mut rng = os_rng();
        let (dcfg, hosts_bytes): (ResolverConfig, &[u8]) = if system_dns {
            (ResolverConfig::system(), b"")
        } else {
            let mut resolv = ResolvConfig::new();
            let _ = resolv
                .nameservers
                .try_push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53));
            (
                ResolverConfig::from_resolv(resolv),
                b"127.0.0.1 localhost\n",
            )
        };
        let resolver_val = arena
            .carve_dns_resolver(dcfg, hosts_bytes, 8, &mut rng)
            .unwrap();
        let resolver = arena.alloc_val(resolver_val).unwrap();
        let cp_val = arena.carve_conn_pool(ConnPoolConfig::default()).unwrap();
        let conn_pool = arena.alloc_val(cp_val).unwrap();

        let (udp_sock, _) =
            bind_udp_socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), false).unwrap();
        let udp_ref = arena.alloc_val(udp_sock).unwrap();
        let sock_factory = arena.alloc_val(OsSocketFactory).unwrap();

        let io_pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(64, 4096)).unwrap();
        let io_pool: &_ = arena.alloc_val(io_pool_val).unwrap();
        let mut reactor = OsReactor::new_in(
            &mut arena,
            OsClock::from_args(args),
            OsReactorConfig::new(
                ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x4854_5450)),
                TimerPrecision::Precise,
            ),
        )
        .unwrap();
        let ctx = reactor.ctx();
        let ok_flag: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let b0 = arena.alloc_uninit::<u8>(256).unwrap();
        let b1 = arena.alloc_uninit::<u8>(256).unwrap();
        let b2 = arena.alloc_uninit::<u8>(256).unwrap();
        let b3 = arena.alloc_uninit::<u8>(256).unwrap();
        let b4 = arena.alloc_uninit::<u8>(256).unwrap();
        let h2_reqs: &_ = arena
            .alloc_val([
                ClientRequest::get("/health"),
                ClientRequest::post("/echo", b"carbyne-h2-stream-1"),
                ClientRequest::post("/echo", b"carbyne-h2-stream-2"),
                ClientRequest::post("/echo", b"carbyne-h2-stream-3"),
            ])
            .unwrap();
        let h2_bodies = arena
            .alloc_val([
                ByteBuf::from_uninit_slice(b0),
                ByteBuf::from_uninit_slice(b1),
                ByteBuf::from_uninit_slice(b2),
                ByteBuf::from_uninit_slice(b3),
            ])
            .unwrap();
        let h2_follow_req: &_ = arena
            .alloc_val(ClientRequest::post("/echo", b"carbyne-h2-reuse"))
            .unwrap();
        let h1_r0: &_ = arena.alloc_val(ClientRequest::get("/health")).unwrap();
        let h1_r1: &_ = arena
            .alloc_val(ClientRequest::post("/echo", b"carbyne-h1-keepalive"))
            .unwrap();

        if is_h2 {
            let _ = reactor.spawn(async move {
                let mut crng = os_rng();
                let dns_io = DnsIo::new(ctx, udp_ref, sock_factory, io_pool);
                let mut pool_io =
                    PoolIo::new(ctx, io_pool, sock_factory, clock).with_dns(resolver, &dns_io);
                if let Some(tcfg) = tls_cfg_opt {
                    pool_io = pool_io.with_tls(tcfg);
                }

                let origin = Origin::https("localhost", port);
                let mut statuses = [StatusCode::INTERNAL_SERVER_ERROR; 4];
                if conn_pool
                    .send_h2_batch(
                        &pool_io,
                        &mut crng,
                        origin,
                        h2_reqs,
                        &mut statuses,
                        h2_bodies,
                    )
                    .await
                    != Ok(4)
                {
                    return;
                }

                if !statuses.iter().all(|&s| s == StatusCode::OK)
                    || h2_bodies[1].as_bytes() != b"carbyne-h2-stream-1"
                    || h2_bodies[2].as_bytes() != b"carbyne-h2-stream-2"
                    || h2_bodies[3].as_bytes() != b"carbyne-h2-stream-3"
                {
                    return;
                }

                let mut follow_bb = ByteBuf::from_uninit_slice(b4);
                let Ok(resp) = conn_pool
                    .send(&pool_io, &mut crng, origin, h2_follow_req, &mut follow_bb)
                    .await
                else {
                    return;
                };

                let st = conn_pool.stats();
                if resp.status == StatusCode::OK
                    && follow_bb.as_bytes() == b"carbyne-h2-reuse"
                    && st.tls_handshakes == 1
                    && st.hits >= 1
                {
                    let mut out_raw = [MaybeUninit::<u8>::uninit(); 128];
                    let mut out = ByteBuf::from_uninit_slice(&mut out_raw);
                    let _ = writeln!(
                        out,
                        "HTTP_INTEROP_OK mode=h2 hits={} tls_hs={}",
                        st.hits, st.tls_handshakes
                    );

                    let _ = write_stdout_all(out.as_bytes());
                    ok_flag.set(true);
                }

                conn_pool.close_all_idle(ctx, io_pool).await;
            });
        } else {
            let _ = reactor.spawn(async move {
                let mut crng = os_rng();
                let dns_io = DnsIo::new(ctx, udp_ref, sock_factory, io_pool);
                let mut pool_io =
                    PoolIo::new(ctx, io_pool, sock_factory, clock).with_dns(resolver, &dns_io);
                if let Some(tcfg) = tls_cfg_opt {
                    pool_io = pool_io.with_tls(tcfg);
                }

                let origin = if tls_cfg_opt.is_some() {
                    Origin::https("localhost", port)
                } else {
                    Origin::http("localhost", port)
                };

                h2_bodies[0].clear();
                let status0 = conn_pool
                    .send(&pool_io, &mut crng, origin, h1_r0, &mut h2_bodies[0])
                    .await
                    .map(|r| r.status);
                if status0 != Ok(StatusCode::OK) {
                    return;
                }

                h2_bodies[1].clear();
                let status1 = conn_pool
                    .send(&pool_io, &mut crng, origin, h1_r1, &mut h2_bodies[1])
                    .await
                    .map(|r| r.status);
                let st = conn_pool.stats();

                if status1 == Ok(StatusCode::OK)
                    && h2_bodies[1].as_bytes() == b"carbyne-h1-keepalive"
                    && st.hits == 1
                {
                    let mut out_raw = [MaybeUninit::<u8>::uninit(); 128];
                    let mut out = ByteBuf::from_uninit_slice(&mut out_raw);
                    let _ = writeln!(out, "HTTP_INTEROP_OK mode=h1 hits={}", st.hits);
                    let _ = write_stdout_all(out.as_bytes());
                    ok_flag.set(true);
                }

                conn_pool.close_all_idle(ctx, io_pool).await;
            });
        }

        let _ = reactor.run_until_done();
        i32::from(!ok_flag.get())
    }

    fn run_ws(
        args: ProcessArgs,
        port: u16,
        ca_path: Option<&[u8]>,
        subproto: Option<&'static str>,
    ) -> i32 {
        let mut mem = map_arena_mem(16 * 1024 * 1024, args.page_size());
        let mut arena = mem.arena();

        let tls_cfg_opt = ca_path.map(|p| {
            let ca_der = load_ca_der(&mut arena, p);
            let mut ts = TrustStore::new();
            ts.add_der(ca_der).unwrap_or_else(|_| die("bad CA DER"));
            let ts_ref = &*arena.alloc_val(ts).unwrap();
            &*arena
                .alloc_val(
                    TlsClientConfig::new(carbyne_tls::TrustPolicy::Custom(ts_ref))
                        .with_alpn(&["http/1.1"]),
                )
                .unwrap()
        });

        let (tls_slot, tls_hs, tls_rx) = arena.carve_tls_workspace().unwrap();
        let clock = arena.alloc_val(OsClock::from_args(args)).unwrap();

        let io_pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(32, 4096)).unwrap();
        let io_pool: &_ = arena.alloc_val(io_pool_val).unwrap();
        let mut reactor = OsReactor::new_in(
            &mut arena,
            OsClock::from_args(args),
            OsReactorConfig::new(
                ShardConfig::new(ShardId::ZERO, Seed::from_u64(0x5753_5F43)),
                TimerPrecision::Precise,
            ),
        )
        .unwrap();
        let ctx = reactor.ctx();
        let ok_flag: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let big_tx = arena.alloc_zeroed::<u8>(20 * 1024).unwrap();
        for (i, b) in big_tx.iter_mut().enumerate() {
            *b = (i.wrapping_mul(37) ^ 0x5A) as u8;
        }

        let rx_storage = arena.alloc_uninit::<u8>(32 * 1024).unwrap();

        let _ = reactor.spawn(async move {
            let mut rng = os_rng();
            let dl = Some(ctx.deadline_in(Duration::from_secs_saturating(5)));
            let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let Ok(tcp) = open_tcp_socket(carbyne_net::IpVersion::V4) else {
                return;
            };

            if ctx.connect(&tcp, peer, dl).await.is_err() {
                let _ = ctx.close_raw(tcp.into_raw(), None).await;
                return;
            }

            let ws_res = if let Some(tcfg) = tls_cfg_opt {
                let sni = ServerName::parse("localhost").unwrap();
                let Ok(tls_stream) = TlsStream::connect(
                    ctx,
                    io_pool,
                    tcp,
                    tls_slot,
                    tls_hs,
                    tls_rx,
                    tcfg,
                    &sni,
                    clock.unix_now(),
                    &mut rng,
                    dl,
                )
                .await
                else {
                    return;
                };

                WsStream::connect_tls(
                    ctx,
                    io_pool,
                    tls_stream,
                    "localhost",
                    "/ws",
                    subproto,
                    WsLimits::STANDARD,
                    &mut rng,
                    dl,
                )
                .await
            } else {
                WsStream::connect_plain(
                    ctx,
                    io_pool,
                    tcp,
                    "localhost",
                    "/ws",
                    subproto,
                    WsLimits::STANDARD,
                    &mut rng,
                    dl,
                )
                .await
            };

            let Ok(mut ws) = ws_res else {
                return;
            };

            // 1. Ping -> Pong payload verification.
            if ws
                .send_ping(ctx, io_pool, b"cli-ping", &mut rng, dl)
                .await
                .is_err()
            {
                return;
            }

            let mut bb = ByteBuf::from_uninit_slice(rx_storage);
            let Ok((WsMessageKind::Pong, _)) =
                ws.recv_message(ctx, io_pool, &mut bb, &mut rng, dl).await
            else {
                return;
            };

            if bb.as_bytes() != b"cli-ping" {
                return;
            }

            // 2. Text frame round-trip.
            if ws
                .send_text(ctx, io_pool, "hello-from-carbyne-ws-client", &mut rng, dl)
                .await
                .is_err()
            {
                return;
            }

            bb.clear();
            let Ok((WsMessageKind::Text, _)) =
                ws.recv_message(ctx, io_pool, &mut bb, &mut rng, dl).await
            else {
                return;
            };

            if bb.as_bytes() != b"hello-from-carbyne-ws-client" {
                return;
            }

            // 3. 20 KiB streaming Binary frame round-trip across 4 KiB IoPool chunks.
            if ws
                .send_binary(ctx, io_pool, big_tx, &mut rng, dl)
                .await
                .is_err()
            {
                return;
            }

            bb.clear();
            let Ok((WsMessageKind::Binary, _)) =
                ws.recv_message(ctx, io_pool, &mut bb, &mut rng, dl).await
            else {
                return;
            };

            if bb.as_bytes() != &*big_tx {
                return;
            }

            // 4. Clean Close handshake.
            if ws
                .send_close(ctx, io_pool, WsCloseCode::Normal, "done", &mut rng, dl)
                .await
                .is_err()
            {
                return;
            }

            bb.clear();
            let Ok((WsMessageKind::Close(Some(1000)), _)) =
                ws.recv_message(ctx, io_pool, &mut bb, &mut rng, dl).await
            else {
                return;
            };

            ws.close(ctx, io_pool, dl).await;

            let _ = write_stdout_all(b"HTTP_INTEROP_OK mode=ws\n");
            ok_flag.set(true);
        });

        let _ = reactor.run_until_done();
        i32::from(!ok_flag.get())
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        let mut cli_args = InlineVec::<&[u8], 32>::new();
        for a in args.args() {
            let _ = cli_args.try_push(a);
        }

        let slice = cli_args.as_slice();
        let mut mode: Option<&str> = None;
        let mut port: Option<u16> = None;
        let mut ca_path: Option<&[u8]> = None;
        let mut subproto: Option<&'static str> = None;
        let mut system_dns = false;
        let mut system_trust = false;

        let mut i = 1usize;
        while i < slice.len() {
            let arg = core::str::from_utf8(slice[i]).unwrap_or("");
            match arg {
                "--mode" => {
                    i += 1;
                    mode = slice.get(i).and_then(|b| core::str::from_utf8(b).ok());
                }
                "--port" => {
                    i += 1;
                    let s = slice
                        .get(i)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .unwrap_or("");
                    port = parse_u16(s);
                }
                "--ca" => {
                    i += 1;
                    ca_path = slice.get(i).copied();
                }
                "--subproto" => {
                    i += 1;
                    subproto = slice.get(i).and_then(|b| core::str::from_utf8(b).ok());
                }
                "--system-dns" => system_dns = true,
                "--system-trust" => system_trust = true,
                _ => die("unknown argument"),
            }

            i += 1;
        }

        let Some(p) = port else {
            die("missing --port");
        };

        match mode {
            Some("h1") => run_h1_or_h2(args, false, p, ca_path, system_dns, system_trust),
            Some("h2") => run_h1_or_h2(args, true, p, ca_path, system_dns, system_trust),
            Some("ws") => run_ws(args, p, ca_path, subproto),
            _ => die(
                "usage: http_interop --mode (h1|h2|ws) --port PORT [--ca CA_PEM] [--system-dns] [--system-trust] [--subproto P]",
            ),
        }
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    os_driver::run(args)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stderr_all(b"http_interop requires Linux or Darwin\n");
    1
}

carbyne_sys::entry!(main);
