//! Linux `io_uring` loopback PQ-first TLS 1.3 (`X25519MLKEM768` + ML-DSA-65) E2E test.

#![no_std]
#![no_main]
#![allow(
    clippy::too_many_lines,
    clippy::large_stack_arrays,
    clippy::future_not_send,
    clippy::similar_names,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

#[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
mod os_reactor_tests {
    use core::cell::Cell;
    use core::mem::MaybeUninit;

    use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
    use carbyne_bytes::ByteBuf;
    use carbyne_crypto::mldsa::MlDsa65SigningKey;
    use carbyne_io::{IoPool, IoPoolConfig, bind_tcp_listener, open_tcp_socket};
    use carbyne_net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use carbyne_rand::{SecureRng, Seed};
    use carbyne_runtime::{OsReactor, OsReactorConfig, RuntimeError, ShardConfig, TimerPrecision};
    use carbyne_sys::{ProcessArgs, ShardId, invariant, invariant_eq, write_stdout_all};
    use carbyne_time::{OsClock, UnixTimestamp};
    use carbyne_tls::{
        ArenaTlsExt, CertBuilderParams, CipherSuite, ClientConfig, NamedGroup, ServerConfig,
        ServerName, TlsIdentity, TlsSigningKey, TlsStream, TrustPolicy, TrustStore, build_cert_der,
    };

    const NOW_UNIX: i64 = 1_760_000_000;
    const NOT_BEFORE: i64 = NOW_UNIX - 86_400;
    const NOT_AFTER: i64 = NOW_UNIX + 30 * 86_400;

    const fn now_ts() -> UnixTimestamp {
        UnixTimestamp::from_secs(NOW_UNIX)
    }

    const fn rng_u64(s: u64) -> SecureRng {
        SecureRng::from_seed(Seed::from_u64(s))
    }

    fn build_cert_into(
        params: &CertBuilderParams<'_>,
        subject_key: &TlsSigningKey,
        issuer_key: &TlsSigningKey,
        rng: &mut SecureRng,
        out: &mut [u8],
    ) -> usize {
        let mut backing = [MaybeUninit::<u8>::uninit(); 8192];
        let mut buf = ByteBuf::from_uninit_slice(&mut backing);
        let len = build_cert_der(params, subject_key, issuer_key, rng, &mut buf).expect("cert");
        out[..len].copy_from_slice(&buf.as_bytes()[..len]);
        len
    }

    fn test_linux_uring_e2e(args: &ProcessArgs, allow_enosys: bool) {
        let mut map = MemoryMap::with_config(
            4 * 1024 * 1024,
            MapConfig {
                guard: GuardPolicy::None,
                huge_pages: HugePagePolicy::None,
                ..MapConfig::for_args(args)
            },
        )
        .expect("uring map");
        let mut arena = map.arena();
        let pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(16, 4096)).expect("pool");
        let pool: &IoPool<'_> = arena.alloc_val(pool_val).expect("pool ref");
        let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xE2E_7150));
        shard_cfg.max_tasks = 16;
        shard_cfg.max_timers = 16;
        shard_cfg.max_inflight_io = 32;
        let rcfg_u = OsReactorConfig::new(shard_cfg, TimerPrecision::Precise);

        let mut reactor = match OsReactor::new_in(&mut arena, OsClock::from_args(*args), rcfg_u) {
            Ok(r) => r,
            Err(RuntimeError::UnsupportedKernel) if allow_enosys => return,
            Err(_) => carbyne_sys::exit(201),
        };

        let mut rng = rng_u64(0xE2E0_7150);
        let root_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
        let leaf_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
        let mut root_der = [0u8; 8192];
        let mut leaf_der = [0u8; 8192];

        let rlen = build_cert_into(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "uring-root",
                issuer_cn: "uring-root",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: true,
                path_len: Some(0),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &root_k,
            &root_k,
            &mut rng,
            &mut root_der,
        );

        let llen = build_cert_into(
            &CertBuilderParams {
                serial: 2,
                subject_cn: "uring-leaf",
                issuer_cn: "uring-root",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["localhost"],
                san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            },
            &leaf_k,
            &root_k,
            &mut rng,
            &mut leaf_der,
        );

        let (listener, listen_addr) = bind_tcp_listener(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            16,
            false,
        )
        .expect("bind");
        let cli_sock = open_tcp_socket(carbyne_net::IpVersion::V4).expect("cli sock");

        let (cli_tls, cli_hs, cli_rx) = arena.carve_tls_workspace().expect("cli tls");
        let (srv_tls, srv_hs, srv_rx) = arena.carve_tls_workspace().expect("srv tls");
        let root_slice = arena.alloc_copied(rlen, 0u8).expect("rs");
        root_slice.copy_from_slice(&root_der[..rlen]);
        let leaf_slice = arena.alloc_copied(llen, 0u8).expect("ls");
        leaf_slice.copy_from_slice(&leaf_der[..llen]);
        let leaf_k_ref: &_ = arena.alloc_val(leaf_k).expect("lk");
        let srv_id: &_ = arena
            .alloc_val(TlsIdentity::new(&[leaf_slice], leaf_k_ref).expect("srv_id"))
            .expect("sid");
        let scfg: &_ = arena
            .alloc_val(ServerConfig::new(srv_id).with_alpn(&["h2"]))
            .expect("scfg");
        let mut trust_val = TrustStore::new();
        trust_val.add_der(root_slice).expect("trust");
        let trust: &_ = arena.alloc_val(trust_val).expect("t");
        let ccfg: &_ = arena
            .alloc_val(ClientConfig::new(TrustPolicy::Custom(trust)).with_alpn(&["h2"]))
            .expect("ccfg");
        let ok_flag: &_ = arena.alloc_val(Cell::new(false)).expect("ok");

        let ctx = reactor.ctx();
        let _ = ctx.spawn(async move {
            let mut srng = rng_u64(0xE2E1);
            let conn = ctx.accept(&listener, None).await.expect("accept");
            let mut tls = TlsStream::accept(
                ctx,
                pool,
                conn,
                srv_tls,
                srv_hs,
                srv_rx,
                scfg,
                now_ts(),
                &mut srng,
                None,
            )
            .await
            .expect("tls accept");
            let mut buf = [0u8; 64];
            let n = tls
                .read_some(ctx, pool, &mut buf, None)
                .await
                .expect("read");
            tls.write_all(ctx, pool, &buf[..n], None)
                .await
                .expect("write");
            tls.shutdown(ctx, pool, None).await.expect("shutdown");
            let (conn, _) = tls.into_inner();
            let _ = ctx.close_raw(conn.into_raw(), None).await;
            let _ = ctx.close_raw(listener.into_raw(), None).await;
        });

        let _ = ctx.spawn(async move {
            let mut crng = rng_u64(0xE2E2);
            ctx.connect(&cli_sock, listen_addr, None)
                .await
                .expect("connect");
            let sni = ServerName::parse("localhost").expect("sni");
            let mut tls = TlsStream::connect(
                ctx,
                pool,
                cli_sock,
                cli_tls,
                cli_hs,
                cli_rx,
                ccfg,
                &sni,
                now_ts(),
                &mut crng,
                None,
            )
            .await
            .expect("tls connect");
            let info = tls.handshake_info().expect("info");
            invariant_eq!(info.named_group, NamedGroup::X25519MlKem768);
            invariant_eq!(info.cipher_suite, CipherSuite::TlsAes256GcmSha384);
            tls.write_all(ctx, pool, b"io_uring pq tls 1.3!", None)
                .await
                .expect("w");
            let mut buf = [0u8; 64];
            let n = tls.read_some(ctx, pool, &mut buf, None).await.expect("r");
            invariant_eq!(&buf[..n], b"io_uring pq tls 1.3!");
            tls.shutdown(ctx, pool, None).await.expect("sd");
            let (conn, _) = tls.into_inner();
            let _ = ctx.close_raw(conn.into_raw(), None).await;
            ok_flag.set(true);
        });

        let _ = reactor.run_until_done();
        invariant!(ok_flag.get());
    }

    #[cfg(target_vendor = "apple")]
    fn test_darwin_system_trust_and_cancel_1000(args: &ProcessArgs) {
        use core::future::Future;
        use core::pin::Pin;
        use core::task::{Context, Poll};

        use carbyne_crypto::EcdsaP256SigningKey;
        use carbyne_time::Duration;
        use carbyne_tls::{KeyExchangePolicy, TlsConn, TlsError, TlsStreamError, X509Error};

        struct CancelMidHandshake<F> {
            inner: Option<F>,
            polls: u8,
            cancel_at: u8,
        }

        impl<F: Future> Future for CancelMidHandshake<F> {
            type Output = ();

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                // SAFETY: `CancelMidHandshake` is pinned; we project `inner` pinned and drop it
                // in place when `polls >= cancel_at`.
                #[allow(unsafe_code)]
                let this = unsafe { self.get_unchecked_mut() };
                if this.polls >= this.cancel_at {
                    this.inner = None;
                    return Poll::Ready(());
                }
                this.polls += 1;
                if let Some(fut) = this.inner.as_mut() {
                    // SAFETY: `this` is pinned so `inner` never moves while alive.
                    #[allow(unsafe_code)]
                    let pinned = unsafe { Pin::new_unchecked(fut) };
                    if pinned.poll(cx).is_ready() {
                        this.inner = None;
                        return Poll::Ready(());
                    }
                }
                Poll::Pending
            }
        }

        invariant!(size_of::<TlsConn>() <= 1024);

        let mut map = MemoryMap::with_config(
            16 * 1024 * 1024,
            MapConfig {
                guard: GuardPolicy::None,
                huge_pages: HugePagePolicy::None,
                ..MapConfig::for_args(args)
            },
        )
        .expect("darwin sys trust map");
        let mut arena = map.arena();
        let pool_val =
            IoPool::new_in(&mut arena, IoPoolConfig::page_4k(32, 16 * 1024)).expect("16k io pool");
        let pool: &IoPool<'_> = arena.alloc_val(pool_val).expect("pool ref");
        let pools_val = arena.carve_tls_pools(4, 4, 4).expect("tls pools");
        let pools: &_ = arena.alloc_val(pools_val).expect("tls pools ref");

        let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0xDA71_7150));
        shard_cfg.max_tasks = 64;
        shard_cfg.max_timers = 64;
        shard_cfg.max_inflight_io = 128;
        let rcfg_u = OsReactorConfig::new(shard_cfg, TimerPrecision::Precise);
        let mut reactor =
            OsReactor::new_in(&mut arena, OsClock::from_args(*args), rcfg_u).expect("reactor");

        let mut rng = rng_u64(0xDA71_5757);
        let root_k = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));
        let leaf_k_valid = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));
        let leaf_k_expired = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));
        let leaf_k_wrongsan = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));

        let mut der_valid = [0u8; 4096];
        let len_valid = build_cert_into(
            &CertBuilderParams {
                serial: 10,
                subject_cn: "ephemeral-valid",
                issuer_cn: "ephemeral-root",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["localhost"],
                san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            },
            &leaf_k_valid,
            &root_k,
            &mut rng,
            &mut der_valid,
        );

        let mut der_expired = [0u8; 4096];
        let len_expired = build_cert_into(
            &CertBuilderParams {
                serial: 11,
                subject_cn: "ephemeral-expired",
                issuer_cn: "ephemeral-root",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE - 10 * 86_400),
                not_after: UnixTimestamp::from_secs(NOW_UNIX - 3_600),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["localhost"],
                san_ips: &[],
            },
            &leaf_k_expired,
            &root_k,
            &mut rng,
            &mut der_expired,
        );

        let mut der_wrongsan = [0u8; 4096];
        let len_wrongsan = build_cert_into(
            &CertBuilderParams {
                serial: 12,
                subject_cn: "ephemeral-wrongsan",
                issuer_cn: "ephemeral-root",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["other.example.invalid"],
                san_ips: &[],
            },
            &leaf_k_wrongsan,
            &root_k,
            &mut rng,
            &mut der_wrongsan,
        );

        let s_valid = arena.alloc_copied(len_valid, 0u8).expect("sv");
        s_valid.copy_from_slice(&der_valid[..len_valid]);
        let s_expired = arena.alloc_copied(len_expired, 0u8).expect("se");
        s_expired.copy_from_slice(&der_expired[..len_expired]);
        let s_wrongsan = arena.alloc_copied(len_wrongsan, 0u8).expect("sw");
        s_wrongsan.copy_from_slice(&der_wrongsan[..len_wrongsan]);

        let k_valid: &_ = arena.alloc_val(leaf_k_valid).expect("kv");
        let k_expired: &_ = arena.alloc_val(leaf_k_expired).expect("ke");
        let k_wrongsan: &_ = arena.alloc_val(leaf_k_wrongsan).expect("kw");

        let id_valid: &_ = arena
            .alloc_val(TlsIdentity::new(&[s_valid], k_valid).expect("idv"))
            .expect("idvr");
        let id_expired: &_ = arena
            .alloc_val(TlsIdentity::new(&[s_expired], k_expired).expect("ide"))
            .expect("ider");
        let id_wrongsan: &_ = arena
            .alloc_val(TlsIdentity::new(&[s_wrongsan], k_wrongsan).expect("idw"))
            .expect("idwr");

        let scfg_valid: &_ = arena.alloc_val(ServerConfig::new(id_valid)).expect("scfgv");
        let scfg_expired: &_ = arena
            .alloc_val(ServerConfig::new(id_expired))
            .expect("scfge");
        let scfg_wrongsan: &_ = arena
            .alloc_val(ServerConfig::new(id_wrongsan))
            .expect("scfgw");

        let mut ccfg_val = ClientConfig::new(TrustPolicy::System);
        ccfg_val.kex = KeyExchangePolicy::X25519Only;
        let ccfg: &_ = arena.alloc_val(ccfg_val).expect("ccfg");

        let (listener, listen_addr) = bind_tcp_listener(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            128,
            false,
        )
        .expect("bind");
        let listener_ref: &_ = arena.alloc_val(listener).expect("lref");

        // 1. Negative cases: untrusted root, expired cert, mismatched SAN.
        let neg_done: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let neg_ok: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let ctx = reactor.ctx();
        let _ = ctx.spawn(async move {
            let mut srng = rng_u64(0x1001);
            let cfgs = [scfg_valid, scfg_expired, scfg_wrongsan];
            for scfg in cfgs {
                let conn = ctx.accept(listener_ref, None).await.expect("accept neg");
                let mut srv_tls = pools.acquire_session().expect("srv sess");
                let res = TlsStream::accept_pooled(
                    ctx,
                    pool,
                    conn,
                    &mut srv_tls,
                    pools,
                    scfg,
                    now_ts(),
                    &mut srng,
                    Some(ctx.deadline_in(Duration::from_secs_saturating(5))),
                )
                .await;
                if let Ok(stream) = res {
                    let (c, _) = stream.into_inner();
                    let _ = ctx.close_raw(c.into_raw(), None).await;
                }
            }
        });

        let _ = ctx.spawn(async move {
            let mut crng = rng_u64(0x2002);
            let sni = ServerName::parse("localhost").expect("sni");
            let expected = [
                X509Error::UnknownIssuer,
                X509Error::Expired,
                X509Error::HostnameMismatch,
            ];
            let mut all_matched = true;
            for want in expected {
                let sock = open_tcp_socket(carbyne_net::IpVersion::V4).expect("cli sock");
                ctx.connect(&sock, listen_addr, None)
                    .await
                    .expect("connect");
                let mut cli_tls = pools.acquire_session().expect("cli sess");
                let res = TlsStream::connect_pooled(
                    ctx,
                    pool,
                    sock,
                    &mut cli_tls,
                    pools,
                    ccfg,
                    &sni,
                    now_ts(),
                    &mut crng,
                    Some(ctx.deadline_in(Duration::from_secs_saturating(5))),
                )
                .await;
                if !matches!(res, Err(TlsStreamError::Tls(TlsError::X509(e))) if e == want) {
                    all_matched = false;
                }
            }
            neg_ok.set(all_matched);
            neg_done.set(true);
        });

        for _ in 0..5_000 {
            if neg_done.get() {
                break;
            }
            let _ = reactor.tick(true);
        }
        invariant!(neg_done.get());
        invariant!(neg_ok.get());

        // Drain any remaining completions before capturing the open fd baseline (this also
        // warms up Security.framework / trustd XPC channels so lazy system fds are baseline).
        for _ in 0..16 {
            let _ = reactor.tick(false);
        }
        #[cfg(target_os = "macos")]
        let baseline_fds = carbyne_sys::os::darwin::open_fd_count().expect("fd count");

        // 2. Cancel 1,000 in-flight `TrustPolicy::System` handshakes mid-flight and assert
        // zero descriptor leaks, zero leaked `IoBuf`s, and zero leaked `TlsHandshakeScratch`.
        let cancel_srv_done: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let cancel_cli_done: &_ = arena.alloc_val(Cell::new(false)).unwrap();
        let cancelled_total: &_ = arena.alloc_val(Cell::new(0u32)).unwrap();

        let _ = ctx.spawn(async move {
            let mut srng = rng_u64(0x3003);
            for _ in 0..1_000u32 {
                let Ok(conn) = ctx
                    .accept(
                        listener_ref,
                        Some(ctx.deadline_in(Duration::from_secs_saturating(10))),
                    )
                    .await
                else {
                    break;
                };
                let mut srv_tls = pools.acquire_session().expect("srv sess");
                let res = TlsStream::accept_pooled(
                    ctx,
                    pool,
                    conn,
                    &mut srv_tls,
                    pools,
                    scfg_valid,
                    now_ts(),
                    &mut srng,
                    Some(ctx.deadline_in(Duration::from_secs_saturating(2))),
                )
                .await;
                if let Ok(stream) = res {
                    let (c, _) = stream.into_inner();
                    let _ = ctx.close_raw(c.into_raw(), None).await;
                }
            }
            cancel_srv_done.set(true);
        });

        let _ = ctx.spawn(async move {
            let mut crng = rng_u64(0x4004);
            let sni = ServerName::parse("localhost").expect("sni");
            for i in 0..1_000u32 {
                let sock = open_tcp_socket(carbyne_net::IpVersion::V4).expect("cli sock");
                if ctx
                    .connect(
                        &sock,
                        listen_addr,
                        Some(ctx.deadline_in(Duration::from_secs_saturating(5))),
                    )
                    .await
                    .is_err()
                {
                    let _ = ctx.close_raw(sock.into_raw(), None).await;
                    break;
                }
                let mut cli_tls = pools.acquire_session().expect("cli sess");
                let cancel_at = u8::try_from((i % 4) + 1).unwrap_or(1);
                let fut = TlsStream::connect_pooled(
                    ctx,
                    pool,
                    sock,
                    &mut cli_tls,
                    pools,
                    ccfg,
                    &sni,
                    now_ts(),
                    &mut crng,
                    Some(ctx.deadline_in(Duration::from_secs_saturating(2))),
                );
                CancelMidHandshake {
                    inner: Some(fut),
                    polls: 0,
                    cancel_at,
                }
                .await;
                cancelled_total.set(cancelled_total.get() + 1);
            }
            cancel_cli_done.set(true);
        });

        for _ in 0..50_000 {
            if cancel_srv_done.get() && cancel_cli_done.get() {
                break;
            }
            let _ = reactor.tick(true);
        }
        invariant!(cancel_cli_done.get());
        invariant!(cancel_srv_done.get());
        invariant_eq!(cancelled_total.get(), 1_000);

        // Wait for any Zombie `Offload` worker ops and detached closes to drain completely.
        for _ in 0..500 {
            let fds_ok = {
                #[cfg(target_os = "macos")]
                {
                    carbyne_sys::os::darwin::open_fd_count().unwrap_or(usize::MAX) == baseline_fds
                }
                #[cfg(not(target_os = "macos"))]
                {
                    true
                }
            };
            if pool.available() == pool.capacity()
                && pools.handshakes.available() == pools.handshakes.capacity()
                && pools.sessions.available() == pools.sessions.capacity()
                && fds_ok
            {
                break;
            }
            let _ = reactor.tick(false);
        }

        invariant_eq!(pool.available(), pool.capacity());
        invariant_eq!(pools.handshakes.available(), pools.handshakes.capacity());
        invariant_eq!(pools.sessions.available(), pools.sessions.capacity());
        #[cfg(target_os = "macos")]
        {
            let after_fds = carbyne_sys::os::darwin::open_fd_count().expect("fd count after");
            invariant_eq!(after_fds, baseline_fds);
        }

        let _ = carbyne_sys::os::fs::close(match listener_ref.raw_handle() {
            carbyne_io::RawIoHandle::OsFd(fd) => fd,
            _ => carbyne_sys::exit(209),
        });
    }

    pub(crate) fn run(args: &ProcessArgs) -> i32 {
        let allow_enosys = args.args().any(|a| a == b"--allow-enosys");
        test_linux_uring_e2e(args, allow_enosys);
        #[cfg(target_vendor = "apple")]
        test_darwin_system_trust_and_cancel_1000(args);
        let _ = write_stdout_all(b"tls_os_suite ok\n");
        0
    }
}

#[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    os_reactor_tests::run(&args)
}

#[cfg(not(all(any(target_os = "linux", target_vendor = "apple"), not(miri))))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"tls_os_suite skipped\n");
    0
}

carbyne_sys::entry!(main);
