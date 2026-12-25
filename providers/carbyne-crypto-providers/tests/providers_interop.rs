//! Cross-provider TLS 1.3 integration tests verifying interoperability between `NativeCrypto`
//! and each external [`CryptoProvider`] (`aws-lc-rs`, `boring`, `openssl`, `rustcrypto`)
//! across PQ-first (`X25519MLKEM768`, `MLKEM1024`, `ML-DSA-65`) and classical suites.

use core::mem::MaybeUninit;

use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_crypto::ed25519::Ed25519SigningKey;
use carbyne_crypto::mldsa::MlDsa65SigningKey;
use carbyne_crypto::provider::CryptoProvider;
use carbyne_crypto::{NativeCrypto, TlsSigner};
use carbyne_rand::{SecureRng, Seed};
use carbyne_time::UnixTimestamp;
use carbyne_tls::{
    ArenaTlsExt as _, CertBuilderParams, CipherPolicy, CipherSuite, ClientConfig, ConnectedRecord,
    KeyExchangePolicy, NamedGroup, ServerConfigWith, ServerName, TlsConnWith,
    TlsHandshakeScratchWith, TlsIdentity, TlsSigningKey, TrustPolicy, TrustStore, build_cert_der,
};

const NOT_BEFORE: i64 = 1_700_000_000;
const NOW: i64 = 1_750_000_000;
const NOT_AFTER: i64 = 1_900_000_000;

fn build_cert_pair(use_pq: bool, rng: &mut SecureRng) -> (Vec<u8>, Vec<u8>, TlsSigningKey) {
    let (root_k, srv_k) = if use_pq {
        (
            TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(rng).0),
            TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(rng).0),
        )
    } else {
        (
            TlsSigningKey::Ed25519(Ed25519SigningKey::generate(rng)),
            TlsSigningKey::Ed25519(Ed25519SigningKey::generate(rng)),
        )
    };

    let mut root_raw = [MaybeUninit::<u8>::uninit(); 8192];
    let mut root_buf = ByteBuf::from_uninit_slice(&mut root_raw);
    let rlen = build_cert_der(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "providers-root.carbyne.internal",
            issuer_cn: "providers-root.carbyne.internal",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: true,
            path_len: Some(1),
            server_auth: true,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &root_k,
        &root_k,
        rng,
        &mut root_buf,
    )
    .expect("build root cert");
    let root_der = root_buf.as_bytes()[..rlen].to_vec();

    let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 8192];
    let mut leaf_buf = ByteBuf::from_uninit_slice(&mut leaf_raw);
    let llen = build_cert_der(
        &CertBuilderParams {
            serial: 2,
            subject_cn: "providers.carbyne.internal",
            issuer_cn: "providers-root.carbyne.internal",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["providers.carbyne.internal"],
            san_ips: &[],
        },
        &srv_k,
        &root_k,
        rng,
        &mut leaf_buf,
    )
    .expect("build leaf cert");
    let leaf_der = leaf_buf.as_bytes()[..llen].to_vec();

    (root_der, leaf_der, srv_k)
}

fn run_handshake<C: CryptoProvider, S: CryptoProvider>(
    root_der: &[u8],
    leaf_der: &[u8],
    signer: &dyn TlsSigner,
    kex: KeyExchangePolicy,
    ciphers: CipherPolicy,
    expected_group: NamedGroup,
    expected_suite: CipherSuite,
) {
    let mut map = MemoryMap::with_config(
        2 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    )
    .expect("2 MiB map");
    let mut arena = map.arena();
    let mut rng = SecureRng::from_seed(Seed::from_u64(0x42));
    let now = UnixTimestamp::from_secs(NOW);

    let mut roots = TrustStore::new();
    roots.add_der(root_der).expect("add root");
    let identity = TlsIdentity::new(&[leaf_der], signer).expect("identity");
    let sni = ServerName::parse("providers.carbyne.internal").expect("sni");

    let mut ccfg = ClientConfig::new(TrustPolicy::Custom(&roots));
    ccfg.kex = kex;
    ccfg.ciphers = ciphers;

    let mut scfg = ServerConfigWith::<S>::new(&identity);
    scfg.kex = kex;
    scfg.ciphers = ciphers;

    let cli: &mut TlsConnWith<C> = arena.carve_tls_conn_with().expect("cli");
    let cli_hs: &mut TlsHandshakeScratchWith<C> =
        arena.carve_tls_handshake_scratch_with().expect("cli_hs");
    let srv: &mut TlsConnWith<S> = arena.carve_tls_conn_with().expect("srv");
    let srv_hs: &mut TlsHandshakeScratchWith<S> =
        arena.carve_tls_handshake_scratch_with().expect("srv_hs");

    cli.reset_client(cli_hs, &ccfg, &sni, &mut rng)
        .expect("reset client");
    srv.reset_server(srv_hs, &scfg);

    for _ in 0..16 {
        if !cli_hs.pending_tx().is_empty() {
            let tx = cli_hs.pending_tx().to_vec();
            cli_hs.advance_tx(tx.len());
            let _ = srv
                .feed_server(srv_hs, &tx, &scfg, now, &mut rng)
                .expect("srv feed");
        }

        if !srv_hs.pending_tx().is_empty() {
            let tx = srv_hs.pending_tx().to_vec();
            srv_hs.advance_tx(tx.len());
            let _ = cli
                .feed_client(cli_hs, &tx, &ccfg, now, &mut rng)
                .expect("cli feed");
        }

        if cli.is_connected() && srv.is_connected() {
            break;
        }
    }

    assert!(cli.is_connected(), "client failed to connect");
    assert!(srv.is_connected(), "server failed to connect");
    let info = cli.handshake_info().expect("handshake info");
    assert_eq!(info.named_group, expected_group);
    assert_eq!(info.cipher_suite, expected_suite);

    // Bidirectional encrypted application data + KeyUpdate verification.
    let mut wire = [0u8; 512];
    let msg = b"carbyne cross-provider TLS 1.3 payload";
    let (consumed, wlen) = cli.seal_app_data(msg, &mut wire).expect("cli seal");
    assert_eq!(consumed, msg.len());

    match srv
        .open_connected_record(&mut wire[..wlen])
        .expect("srv open")
    {
        ConnectedRecord::AppData(pt) => assert_eq!(pt, msg),
        other => panic!("unexpected record: {other:?}"),
    }

    let reply = b"ack from server";
    let (consumed, wlen) = srv.seal_app_data(reply, &mut wire).expect("srv seal");
    assert_eq!(consumed, reply.len());

    match cli
        .open_connected_record(&mut wire[..wlen])
        .expect("cli open")
    {
        ConnectedRecord::AppData(pt) => assert_eq!(pt, reply),
        other => panic!("unexpected record: {other:?}"),
    }

    cli.initiate_key_update(true).expect("ku req");
    let ku_len = cli.seal_pending_control(&mut wire).expect("seal ku");
    assert_eq!(
        srv.open_connected_record(&mut wire[..ku_len])
            .expect("open ku"),
        ConnectedRecord::Control
    );

    let ack_len = srv.seal_pending_control(&mut wire).expect("seal ack");
    assert_eq!(
        cli.open_connected_record(&mut wire[..ack_len])
            .expect("open ack"),
        ConnectedRecord::Control
    );

    let post_ku = b"post-key-update secret";
    let (_, wlen) = cli.seal_app_data(post_ku, &mut wire).expect("post ku seal");
    match srv
        .open_connected_record(&mut wire[..wlen])
        .expect("post ku open")
    {
        ConnectedRecord::AppData(pt) => assert_eq!(pt, post_ku),
        other => panic!("unexpected record: {other:?}"),
    }
}

fn exercise_provider_matrix<P: CryptoProvider>(name: &str) {
    let mut rng = SecureRng::from_seed(Seed::from_u64(0x77));
    let (pq_root, pq_leaf, pq_sk) = build_cert_pair(true, &mut rng);
    let (ed_root, ed_leaf, ed_sk) = build_cert_pair(false, &mut rng);

    // 1. PQ-first X25519MLKEM768 + ML-DSA-65 + AES-256-GCM-SHA384:
    //    P <-> Native, Native <-> P, P <-> P
    run_handshake::<P, NativeCrypto>(
        &pq_root,
        &pq_leaf,
        &pq_sk,
        KeyExchangePolicy::PqFirst,
        CipherPolicy::Default,
        NamedGroup::X25519MlKem768,
        CipherSuite::TlsAes256GcmSha384,
    );

    run_handshake::<NativeCrypto, P>(
        &pq_root,
        &pq_leaf,
        &pq_sk,
        KeyExchangePolicy::PqFirst,
        CipherPolicy::Default,
        NamedGroup::X25519MlKem768,
        CipherSuite::TlsAes256GcmSha384,
    );

    run_handshake::<P, P>(
        &pq_root,
        &pq_leaf,
        &pq_sk,
        KeyExchangePolicy::PqFirst,
        CipherPolicy::Default,
        NamedGroup::X25519MlKem768,
        CipherSuite::TlsAes256GcmSha384,
    );

    // 2. Pure PQ CNSA 2.0 ML-KEM-1024 + ML-DSA-65 + AES-256-GCM-SHA384
    run_handshake::<P, NativeCrypto>(
        &pq_root,
        &pq_leaf,
        &pq_sk,
        KeyExchangePolicy::Cnsa20,
        CipherPolicy::Aes256Only,
        NamedGroup::MlKem1024,
        CipherSuite::TlsAes256GcmSha384,
    );

    // 3. Classical X25519 + Ed25519 + ChaCha20-Poly1305-SHA256
    run_handshake::<P, NativeCrypto>(
        &ed_root,
        &ed_leaf,
        &ed_sk,
        KeyExchangePolicy::X25519Only,
        CipherPolicy::ChaCha20Only,
        NamedGroup::X25519,
        CipherSuite::TlsChaCha20Poly1305Sha256,
    );

    // 4. Classical Secp256r1 + Ed25519 + AES-128-GCM-SHA256
    run_handshake::<P, NativeCrypto>(
        &ed_root,
        &ed_leaf,
        &ed_sk,
        KeyExchangePolicy::Secp256r1Only,
        CipherPolicy::Aes128Only,
        NamedGroup::Secp256r1,
        CipherSuite::TlsAes128GcmSha256,
    );

    // 5. Classical Secp384r1 + Ed25519 + AES-256-GCM-SHA384
    run_handshake::<P, NativeCrypto>(
        &ed_root,
        &ed_leaf,
        &ed_sk,
        KeyExchangePolicy::Secp384r1Only,
        CipherPolicy::Aes256Only,
        NamedGroup::Secp384r1,
        CipherSuite::TlsAes256GcmSha384,
    );

    println!("{name}: all 7 PQ + classical cross-provider TLS 1.3 matrices passed");
}

#[cfg(feature = "aws-lc")]
#[test]
fn test_aws_lc_provider() {
    exercise_provider_matrix::<carbyne_crypto_providers::AwsLcCrypto>("aws-lc-rs");
}

#[cfg(feature = "boring")]
#[test]
fn test_boring_provider() {
    exercise_provider_matrix::<carbyne_crypto_providers::BoringCrypto>("boring");
}

#[cfg(feature = "openssl")]
#[test]
fn test_openssl_provider() {
    exercise_provider_matrix::<carbyne_crypto_providers::OpenSslCrypto>("openssl");
}

#[cfg(feature = "rustcrypto")]
#[test]
fn test_rustcrypto_provider() {
    exercise_provider_matrix::<carbyne_crypto_providers::RustCryptoProvider>("rustcrypto");
}
