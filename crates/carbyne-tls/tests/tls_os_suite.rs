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
    use carbyne_rand::{Rng, Seed};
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

    const fn rng_u64(s: u64) -> Rng {
        Rng::from_seed(Seed::from_u64(s))
    }

    fn build_cert_into(
        params: &CertBuilderParams<'_>,
        subject_key: &TlsSigningKey,
        issuer_key: &TlsSigningKey,
        rng: &mut Rng,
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

    pub(crate) fn run(args: &ProcessArgs) -> i32 {
        let allow_enosys = args.args().any(|a| a == b"--allow-enosys");
        test_linux_uring_e2e(args, allow_enosys);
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
