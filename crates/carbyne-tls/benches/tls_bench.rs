#![no_std]
#![no_main]
#![allow(
    clippy::cast_possible_truncation,
    clippy::large_stack_arrays,
    clippy::too_many_lines,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use core::hint::black_box;
use core::mem::MaybeUninit;

use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_crypto::ed25519::Ed25519SigningKey;
use carbyne_crypto::mldsa::MlDsa65SigningKey;
use carbyne_rand::{SecureRng, Seed};
use carbyne_sys::{ProcessArgs, monotonic_nanos, write_stdout_all};
use carbyne_time::UnixTimestamp;
use carbyne_tls::{
    ArenaTlsExt, CertBuilderParams, CipherPolicy, CipherSuite, ClientConfig, ContentType,
    HashSecret, KeyExchangePolicy, RecordCipher, ServerConfig, ServerName, TlsConn,
    TlsHandshakeScratch, TlsIdentity, TlsSigningKey, TrafficKeyMaterial, TrustPolicy, TrustStore,
    VerifyPurpose, build_cert_der, verify_cert_chain,
};

carbyne_sys::entry!(main);

const NOW_UNIX: i64 = 1_760_000_000;

fn now_ns() -> u64 {
    monotonic_nanos().unwrap_or(0)
}

fn emit_metric(name: &[u8], ops: u64, elapsed_ns: u64) {
    let mut raw = [MaybeUninit::<u8>::uninit(); 160];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = buf.put_slice(b"bench ");
    let _ = buf.put_slice(name);
    let _ = buf.put_slice(b": ");
    let ns_x100 = elapsed_ns.saturating_mul(100).checked_div(ops).unwrap_or(0);

    let _ = core::fmt::write(
        &mut buf,
        format_args!(
            "{}.{:02} ns/op ({} ops in {} ms)\n",
            ns_x100 / 100,
            ns_x100 % 100,
            ops,
            elapsed_ns / 1_000_000
        ),
    );

    let _ = write_stdout_all(buf.as_bytes());
}

fn emit_throughput(name: &[u8], bytes: u64, elapsed_ns: u64) {
    let mut raw = [MaybeUninit::<u8>::uninit(); 160];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = buf.put_slice(b"bench ");
    let _ = buf.put_slice(name);
    let _ = buf.put_slice(b": ");
    // MB/s = bytes * 1000 / elapsed_ns (decimal MB/s * 100)
    let mb_x100 = bytes
        .saturating_mul(100_000)
        .checked_div(elapsed_ns)
        .unwrap_or(0);

    let _ = core::fmt::write(
        &mut buf,
        format_args!(
            "{}.{:02} MB/s ({} MiB in {} ms)\n",
            mb_x100 / 100,
            mb_x100 % 100,
            bytes / (1024 * 1024),
            elapsed_ns / 1_000_000
        ),
    );

    let _ = write_stdout_all(buf.as_bytes());
}

#[allow(clippy::too_many_arguments)]
fn drive_hs(
    cli: &mut TlsConn,
    cli_hs: &mut TlsHandshakeScratch,
    srv: &mut TlsConn,
    srv_hs: &mut TlsHandshakeScratch,
    ccfg: &ClientConfig<'_>,
    scfg: &ServerConfig<'_>,
    sni: &ServerName,
    now: UnixTimestamp,
    rng: &mut SecureRng,
) {
    let _ = cli.reset_client(cli_hs, ccfg, sni, rng);
    srv.reset_server(srv_hs, scfg);
    let mut tmp = [0u8; 8192];

    while !cli.is_connected() || !srv.is_connected() {
        while !cli_hs.pending_tx().is_empty() {
            let n = cli_hs.pending_tx().len().min(tmp.len());
            tmp[..n].copy_from_slice(&cli_hs.pending_tx()[..n]);
            cli_hs.advance_tx(n);
            let _ = srv.feed_server(srv_hs, &tmp[..n], scfg, now, rng);
        }

        while !srv_hs.pending_tx().is_empty() {
            let n = srv_hs.pending_tx().len().min(tmp.len());
            tmp[..n].copy_from_slice(&srv_hs.pending_tx()[..n]);
            srv_hs.advance_tx(n);
            let _ = cli.feed_client(cli_hs, &tmp[..n], ccfg, now, rng);
        }
    }
}

fn bench_record_cipher(name: &[u8], suite: CipherSuite, iters: u64) {
    let mut secret = HashSecret::zeroed(suite.hash_len());
    secret.as_mut_bytes().fill(0x5A);
    let mat = TrafficKeyMaterial::derive(suite, &secret);
    let mut sealer = RecordCipher::new(&mat);
    let mut opener = RecordCipher::new(&mat);
    let mut wire = [0u8; 16_384 + 32];
    wire[5..5 + 16_384].fill(0xA5);

    // Warm CPU frequency governor + caches before timed window.
    for _ in 0..512 {
        if let Ok(wlen) =
            sealer.seal_in_place(ContentType::ApplicationData, black_box(&mut wire), 16_384)
        {
            let _ = opener.open_in_place(black_box(&mut wire[..wlen]));
        }
    }

    let s0 = now_ns();
    let mut acc = 0usize;
    for _ in 0..iters {
        let Ok(wlen) =
            sealer.seal_in_place(ContentType::ApplicationData, black_box(&mut wire), 16_384)
        else {
            break;
        };

        if let Ok((_, pt)) = opener.open_in_place(black_box(&mut wire[..wlen])) {
            acc = acc.wrapping_add(pt.len());
        }
    }

    let dt = now_ns().saturating_sub(s0);
    let _ = black_box(acc);
    emit_throughput(name, iters * 16_384, dt);
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let rec_iters: u64 = if full { 8_192 } else { 256 };
    let hs_iters: u64 = if full { 100 } else { 10 };
    let x509_iters: u64 = if full { 1_000 } else { 50 };

    let mut cfg = MapConfig::for_args(&args);
    cfg.guard = GuardPolicy::Pages(1);
    cfg.huge_pages = HugePagePolicy::None;
    let Ok(mut map) = MemoryMap::with_config(2 * 1024 * 1024, cfg) else {
        return 1;
    };

    let mut arena = map.arena();
    let Ok((cli, cli_hs, _)) = arena.carve_tls_workspace() else {
        return 1;
    };

    let Ok((srv, srv_hs, _)) = arena.carve_tls_workspace() else {
        return 1;
    };

    // Ramp CPU P-state governor out of idle before the first short timed window.
    let warm_start = now_ns();
    let mut warm_acc = 1u64;
    while now_ns().saturating_sub(warm_start) < 25_000_000 {
        for _ in 0..4096 {
            warm_acc = black_box(
                warm_acc
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1),
            );
        }
    }

    let _ = black_box(warm_acc);

    // 1. Record AEAD round-trip (seal + open 16 KiB records)
    bench_record_cipher(
        b"tls_rec_aes256_gcm_16k_rt",
        CipherSuite::TlsAes256GcmSha384,
        rec_iters,
    );

    bench_record_cipher(
        b"tls_rec_aes128_gcm_16k_rt",
        CipherSuite::TlsAes128GcmSha256,
        rec_iters,
    );

    bench_record_cipher(
        b"tls_rec_chacha20_16k_rt",
        CipherSuite::TlsChaCha20Poly1305Sha256,
        rec_iters,
    );

    // 2. Handshakes & X.509 verification
    let mut rng = SecureRng::from_seed(Seed::from_u64(0xBE4C_7150));
    let now = UnixTimestamp::from_secs(NOW_UNIX);
    let sni = ServerName::parse("bench.carbyne.internal").unwrap();

    // Ed25519 + X25519MLKEM768
    let ed_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let mut ed_raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut ed_buf = ByteBuf::from_uninit_slice(&mut ed_raw);
    let ed_len = build_cert_der(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "bench-ed",
            issuer_cn: "bench-ed",
            not_before: UnixTimestamp::from_secs(NOW_UNIX - 3600),
            not_after: UnixTimestamp::from_secs(NOW_UNIX + 86_400),
            is_ca: true,
            path_len: Some(0),
            server_auth: true,
            client_auth: false,
            san_dns: &["bench.carbyne.internal"],
            san_ips: &[],
        },
        &ed_k,
        &ed_k,
        &mut rng,
        &mut ed_buf,
    )
    .unwrap();
    let ed_cert = &ed_buf.as_bytes()[..ed_len];
    let mut ed_trust = TrustStore::new();
    let _ = ed_trust.add_der(ed_cert);
    let ed_id = TlsIdentity::new(&[ed_cert], &ed_k).unwrap();

    let s_x509 = now_ns();
    for _ in 0..x509_iters {
        let _ = black_box(verify_cert_chain(
            &[ed_cert],
            &ed_trust,
            now,
            VerifyPurpose::ServerAuth(&sni),
        ));
    }

    emit_metric(
        b"tls_x509_verify_ed25519",
        x509_iters,
        now_ns().saturating_sub(s_x509),
    );

    // 150-root indexed TrustStore O(1) lookup benchmark (2-tier leaf -> root #147 of 150).
    {
        let root_slots = arena.alloc_copied(150, &[][..]).unwrap();
        let mut target_root_sk = None;
        for (idx, slot) in root_slots.iter_mut().enumerate() {
            let rk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
            let mut cn_raw = [MaybeUninit::<u8>::uninit(); 48];
            let mut cn_bb = ByteBuf::from_uninit_slice(&mut cn_raw);
            let _ = core::fmt::write(&mut cn_bb, format_args!("Bench System Root #{idx}"));
            let cn_s = core::str::from_utf8(cn_bb.as_bytes()).unwrap();
            let mut der_raw = [MaybeUninit::<u8>::uninit(); 2048];
            let mut der_bb = ByteBuf::from_uninit_slice(&mut der_raw);
            let c_len = build_cert_der(
                &CertBuilderParams {
                    serial: 10_000 + idx as u64,
                    subject_cn: cn_s,
                    issuer_cn: cn_s,
                    not_before: UnixTimestamp::from_secs(NOW_UNIX - 3600),
                    not_after: UnixTimestamp::from_secs(NOW_UNIX + 86_400),
                    is_ca: true,
                    path_len: None,
                    server_auth: false,
                    client_auth: false,
                    san_dns: &[],
                    san_ips: &[],
                },
                &rk,
                &rk,
                &mut rng,
                &mut der_bb,
            )
            .unwrap();
            let stored = arena.alloc_copied(c_len, 0u8).unwrap();
            stored.copy_from_slice(&der_bb.as_bytes()[..c_len]);
            *slot = stored;
            if idx == 147 {
                target_root_sk = Some(rk);
            }
        }

        let target_rk = target_root_sk.unwrap();
        let leaf_150_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let mut l_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut l_bb = ByteBuf::from_uninit_slice(&mut l_raw);
        let l_len = build_cert_der(
            &CertBuilderParams {
                serial: 20_001,
                subject_cn: "bench.carbyne.internal",
                issuer_cn: "Bench System Root #147",
                not_before: UnixTimestamp::from_secs(NOW_UNIX - 3600),
                not_after: UnixTimestamp::from_secs(NOW_UNIX + 86_400),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["bench.carbyne.internal"],
                san_ips: &[],
            },
            &leaf_150_sk,
            &target_rk,
            &mut rng,
            &mut l_bb,
        )
        .unwrap();
        let leaf_150 = &l_bb.as_bytes()[..l_len];

        let one_root_slice = arena.alloc_copied(1, root_slots[147]).unwrap();
        let one_store = TrustStore::from_der_slice_in(&mut arena, one_root_slice).unwrap();
        let store_150 = TrustStore::from_der_slice_in(&mut arena, root_slots).unwrap();

        let s_1 = now_ns();
        for _ in 0..x509_iters {
            let _ = black_box(verify_cert_chain(
                &[leaf_150],
                &one_store,
                now,
                VerifyPurpose::ServerAuth(&sni),
            ));
        }

        emit_metric(
            b"tls_x509_verify_2tier_1root_indexed",
            x509_iters,
            now_ns().saturating_sub(s_1),
        );

        let s_150 = now_ns();
        for _ in 0..x509_iters {
            let _ = black_box(verify_cert_chain(
                &[leaf_150],
                &store_150,
                now,
                VerifyPurpose::ServerAuth(&sni),
            ));
        }

        emit_metric(
            b"tls_x509_verify_2tier_150roots_indexed",
            x509_iters,
            now_ns().saturating_sub(s_150),
        );

        // Direct 150-root TrustStore lookup overhead (isolated from Ed25519 scalar-mul cost):
        let unindexed_150 = TrustStore::from_der_slice(root_slots).unwrap();
        let unknown_issuer_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let mut u_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut u_bb = ByteBuf::from_uninit_slice(&mut u_raw);
        let u_len = build_cert_der(
            &CertBuilderParams {
                serial: 20_999,
                subject_cn: "bench.carbyne.internal",
                issuer_cn: "Unlisted Root CA",
                not_before: UnixTimestamp::from_secs(NOW_UNIX - 3600),
                not_after: UnixTimestamp::from_secs(NOW_UNIX + 86_400),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["bench.carbyne.internal"],
                san_ips: &[],
            },
            &leaf_150_sk,
            &unknown_issuer_sk,
            &mut rng,
            &mut u_bb,
        )
        .unwrap();
        let unknown_leaf = &u_bb.as_bytes()[..u_len];
        let lookup_iters = x509_iters * 10;

        let s_lin = now_ns();
        for _ in 0..lookup_iters {
            let _ = black_box(verify_cert_chain(
                &[unknown_leaf],
                &unindexed_150,
                now,
                VerifyPurpose::ServerAuth(&sni),
            ));
        }

        emit_metric(
            b"tls_trust_lookup_150roots_linear",
            lookup_iters,
            now_ns().saturating_sub(s_lin),
        );

        let s_idx = now_ns();
        for _ in 0..lookup_iters {
            let _ = black_box(verify_cert_chain(
                &[unknown_leaf],
                &store_150,
                now,
                VerifyPurpose::ServerAuth(&sni),
            ));
        }

        emit_metric(
            b"tls_trust_lookup_150roots_indexed",
            lookup_iters,
            now_ns().saturating_sub(s_idx),
        );
    }

    let ccfg_pq = ClientConfig::new(TrustPolicy::Custom(&ed_trust));
    let scfg_pq = ServerConfig::new(&ed_id);
    let s_pq = now_ns();

    for _ in 0..hs_iters {
        drive_hs(
            cli, cli_hs, srv, srv_hs, &ccfg_pq, &scfg_pq, &sni, now, &mut rng,
        );
    }

    emit_metric(
        b"tls_hs_x25519mlkem768_ed25519",
        hs_iters,
        now_ns().saturating_sub(s_pq),
    );

    let ccfg_x =
        ClientConfig::new(TrustPolicy::Custom(&ed_trust)).with_kex(KeyExchangePolicy::X25519Only);
    let scfg_x = ServerConfig::new(&ed_id).with_kex(KeyExchangePolicy::X25519Only);
    let s_x = now_ns();

    for _ in 0..hs_iters {
        drive_hs(
            cli, cli_hs, srv, srv_hs, &ccfg_x, &scfg_x, &sni, now, &mut rng,
        );
    }

    emit_metric(
        b"tls_hs_x25519_ed25519",
        hs_iters,
        now_ns().saturating_sub(s_x),
    );

    // Full PQ: X25519MLKEM768 + ML-DSA-65 + AES-256-GCM-SHA384
    let pq_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
    let mut pq_raw = [MaybeUninit::<u8>::uninit(); 8192];
    let mut pq_buf = ByteBuf::from_uninit_slice(&mut pq_raw);
    let pq_len = build_cert_der(
        &CertBuilderParams {
            serial: 2,
            subject_cn: "bench-pq",
            issuer_cn: "bench-pq",
            not_before: UnixTimestamp::from_secs(NOW_UNIX - 3600),
            not_after: UnixTimestamp::from_secs(NOW_UNIX + 86_400),
            is_ca: true,
            path_len: Some(0),
            server_auth: true,
            client_auth: false,
            san_dns: &["bench.carbyne.internal"],
            san_ips: &[],
        },
        &pq_k,
        &pq_k,
        &mut rng,
        &mut pq_buf,
    )
    .unwrap();
    let pq_cert = &pq_buf.as_bytes()[..pq_len];
    let mut pq_trust = TrustStore::new();
    let _ = pq_trust.add_der(pq_cert);
    let pq_id = TlsIdentity::new(&[pq_cert], &pq_k).unwrap();
    let ccfg_full_pq =
        ClientConfig::new(TrustPolicy::Custom(&pq_trust)).with_ciphers(CipherPolicy::Aes256Only);
    let scfg_full_pq = ServerConfig::new(&pq_id).with_ciphers(CipherPolicy::Aes256Only);
    let s_full = now_ns();

    for _ in 0..hs_iters {
        drive_hs(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg_full_pq,
            &scfg_full_pq,
            &sni,
            now,
            &mut rng,
        );
    }

    emit_metric(
        b"tls_hs_x25519mlkem768_mldsa65",
        hs_iters,
        now_ns().saturating_sub(s_full),
    );

    0
}
