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

use rcore_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
use rcore_bytes::ByteBuf;
use rcore_crypto::ed25519::Ed25519SigningKey;
use rcore_crypto::mldsa::MlDsa65SigningKey;
use rcore_rand::{Rng, Seed};
use rcore_sys::{ProcessArgs, monotonic_nanos, write_stdout_all};
use rcore_time::UnixTimestamp;
use rcore_tls::{
    ArenaTlsExt, CertBuilderParams, CipherPolicy, CipherSuite, ClientConfig, ContentType,
    HashSecret, KeyExchangePolicy, RecordCipher, ServerConfig, ServerName, TlsConn, TlsIdentity,
    TlsSigningKey, TrafficKeyMaterial, TrustStore, VerifyPurpose, build_cert_der,
    verify_cert_chain,
};

rcore_sys::entry!(main);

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

fn drive_hs(
    cli: &mut TlsConn,
    srv: &mut TlsConn,
    ccfg: &ClientConfig<'_>,
    scfg: &ServerConfig<'_>,
    sni: &ServerName,
    now: UnixTimestamp,
    rng: &mut Rng,
) {
    let _ = cli.reset_client(ccfg, sni, rng);
    srv.reset_server(scfg);
    let mut tmp = [0u8; 8192];
    while !cli.is_connected() || !srv.is_connected() {
        while !cli.pending_tx().is_empty() {
            let n = cli.pending_tx().len().min(tmp.len());
            tmp[..n].copy_from_slice(&cli.pending_tx()[..n]);
            cli.advance_tx(n);
            let _ = srv.feed_server(&tmp[..n], scfg, now, rng);
        }
        while !srv.pending_tx().is_empty() {
            let n = srv.pending_tx().len().min(tmp.len());
            tmp[..n].copy_from_slice(&srv.pending_tx()[..n]);
            srv.advance_tx(n);
            let _ = cli.feed_client(&tmp[..n], ccfg, sni, now, rng);
        }
    }
}

fn bench_record_cipher(name: &[u8], suite: CipherSuite, iters: u64) {
    let mut secret = HashSecret::zeroed(suite.hash_len());
    secret.as_mut_bytes().fill(0x5A);
    let mat = TrafficKeyMaterial::derive(suite, &secret);
    let mut sealer = RecordCipher::new(&mat);
    let mut opener = RecordCipher::new(&mat);
    let pt = [0xA5u8; 16_384];
    let mut wire = [0u8; 16_384 + 32];

    let s0 = now_ns();
    let mut acc = 0usize;
    for _ in 0..iters {
        let Ok(wlen) = sealer.seal_record(ContentType::ApplicationData, black_box(&pt), &mut wire)
        else {
            break;
        };
        let hdr: [u8; 5] = [wire[0], wire[1], wire[2], wire[3], wire[4]];
        if let Ok((_, plen)) = opener.open_record_in_place(&hdr, &mut wire[5..wlen]) {
            acc = acc.wrapping_add(plen);
        }
    }
    let dt = now_ns().saturating_sub(s0);
    let _ = black_box(acc);
    emit_throughput(name, iters * 16_384, dt);
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"RCORE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let rec_iters: u64 = if full { 8_192 } else { 256 };
    let hs_iters: u64 = if full { 100 } else { 10 };
    let x509_iters: u64 = if full { 1_000 } else { 50 };

    let mut cfg = MapConfig::for_args(&args);
    cfg.guard = GuardPolicy::Pages(1);
    cfg.huge_pages = HugePagePolicy::None;
    let Ok(mut map) = MemoryMap::with_config(512 * 1024, cfg) else {
        return 1;
    };
    let mut arena = map.arena();
    let Ok(cli) = arena.carve_tls_conn() else {
        return 1;
    };
    let Ok(srv) = arena.carve_tls_conn() else {
        return 1;
    };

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
    let mut rng = Rng::from_seed(Seed::from_u64(0xBE4C_7150));
    let now = UnixTimestamp::from_secs(NOW_UNIX);
    let sni = ServerName::parse("bench.rcore.internal").unwrap();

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
            san_dns: &["bench.rcore.internal"],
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
            VerifyPurpose::ServerAuth,
            Some(&sni),
        ));
    }
    emit_metric(
        b"tls_x509_verify_ed25519",
        x509_iters,
        now_ns().saturating_sub(s_x509),
    );

    let ccfg_pq = ClientConfig::new(&ed_trust);
    let scfg_pq = ServerConfig::new(&ed_id);
    let s_pq = now_ns();
    for _ in 0..hs_iters {
        drive_hs(cli, srv, &ccfg_pq, &scfg_pq, &sni, now, &mut rng);
    }
    emit_metric(
        b"tls_hs_x25519mlkem768_ed25519",
        hs_iters,
        now_ns().saturating_sub(s_pq),
    );

    let ccfg_x = ClientConfig::new(&ed_trust).with_kex(KeyExchangePolicy::X25519Only);
    let scfg_x = ServerConfig::new(&ed_id).with_kex(KeyExchangePolicy::X25519Only);
    let s_x = now_ns();
    for _ in 0..hs_iters {
        drive_hs(cli, srv, &ccfg_x, &scfg_x, &sni, now, &mut rng);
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
            san_dns: &["bench.rcore.internal"],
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
    let ccfg_full_pq = ClientConfig::new(&pq_trust).with_ciphers(CipherPolicy::Aes256Only);
    let scfg_full_pq = ServerConfig::new(&pq_id).with_ciphers(CipherPolicy::Aes256Only);
    let s_full = now_ns();
    for _ in 0..hs_iters {
        drive_hs(cli, srv, &ccfg_full_pq, &scfg_full_pq, &sni, now, &mut rng);
    }
    emit_metric(
        b"tls_hs_x25519mlkem768_mldsa65",
        hs_iters,
        now_ns().saturating_sub(s_full),
    );

    0
}
