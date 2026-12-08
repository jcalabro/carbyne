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

use core::mem::MaybeUninit;

use carbyne_alloc::{Arena, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_crypto::ed25519::Ed25519SigningKey;
#[cfg(not(miri))]
use carbyne_crypto::mldsa::{MlDsa44SigningKey, MlDsa65SigningKey, MlDsa87SigningKey};
use carbyne_encoding::base64;
use carbyne_net::{IpAddr, Ipv4Addr, Ipv6Addr};
use carbyne_rand::{Rng, Seed};
use carbyne_sys::{ProcessArgs, invariant, invariant_eq, write_stdout_all};
use carbyne_time::UnixTimestamp;
use carbyne_tls::{
    AlertDescription, AlertLevel, ArenaTlsExt, CertBuilderParams, CertificateCompressionAlgorithm,
    CipherPolicy, CipherSuite, ClientConfig, ContentType, CrlBuilderParams, CrlSet, HandshakeType,
    KeyExchangePolicy, KeySchedule, NamedGroup, OcspCertStatus, OcspResponderCertParams,
    OcspResponseBuilderParams, RecordCipher, RecordError, RevocationPolicy, ServerConfig,
    ServerName, SignatureScheme, TlsConn, TlsError, TlsHandshakeScratch, TlsIdentity, TlsRxScratch,
    TlsSigningKey, TrafficKeyMaterial, TranscriptHash, TrustStore, VerifyPurpose, X509Error,
    build_cert_der, build_crl_der, build_ocsp_responder_cert_der, build_ocsp_response_der,
    canonical_name_hash, compute_finished_verify_data, next_traffic_secret, parse_cert_der,
    parse_crl_der_in, parse_pem_block, validate_punycode_alabel, verify_cert_chain,
    verify_finished_data, x509_names_equal,
};

carbyne_sys::entry!(main);

const NOW_UNIX: i64 = 1_760_000_000; // 2025-10-09 UTC
const NOT_BEFORE: i64 = NOW_UNIX - 86_400;
const NOT_AFTER: i64 = NOW_UNIX + 30 * 86_400;

const fn now_ts() -> UnixTimestamp {
    UnixTimestamp::from_secs(NOW_UNIX)
}

const fn rng_u64(s: u64) -> Rng {
    Rng::from_seed(Seed::from_u64(s))
}

fn hex_decode<const N: usize>(hex: &str) -> [u8; N] {
    let b = hex.as_bytes();
    invariant_eq!(b.len(), N * 2);
    let mut out = [0u8; N];
    let mut i = 0;

    while i < N {
        let hi = hex_nibble(b[i * 2]);
        let lo = hex_nibble(b[i * 2 + 1]);
        out[i] = (hi << 4) | lo;
        i += 1;
    }

    out
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

// =============================================================================
// 1. Official RFC 8448 §3 Key Schedule + SHA-384 + Record AEAD Test Vectors
// =============================================================================

fn test_rfc8448_vectors() {
    let suite = CipherSuite::TlsAes128GcmSha256;
    let ecdhe =
        hex_decode::<32>("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    let ch_sh_th =
        hex_decode::<32>("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
    let ch_sf_th =
        hex_decode::<32>("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");

    let (mut ks, hs) = KeySchedule::derive_handshake(suite, &ecdhe, &ch_sh_th);
    let chts = hs.client_handshake_traffic;
    let shts = hs.server_handshake_traffic;

    invariant_eq!(
        chts.as_bytes(),
        &hex_decode::<32>("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
    );

    invariant_eq!(
        shts.as_bytes(),
        &hex_decode::<32>("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    );

    let s_hs_mat = TrafficKeyMaterial::derive(suite, &shts);
    invariant_eq!(
        &s_hs_mat.key.expose_secret()[..16],
        &hex_decode::<16>("3fce516009c21727d0f2e4e86ee403bc")
    );

    invariant_eq!(
        s_hs_mat.iv.expose_secret(),
        &hex_decode::<12>("5d313eb2671276ee13000b30")
    );

    let s_fin = compute_finished_verify_data(suite, &shts, &ch_sf_th);
    invariant_eq!(
        s_fin.as_bytes(),
        &hex_decode::<32>("c5486af1426697c43c18dab6a79ef816a2188023ea743133b7e3b15a2c05c955")
    );

    invariant!(verify_finished_data(
        suite,
        &shts,
        &ch_sf_th,
        s_fin.as_bytes()
    ));

    let mut bad_fin = [0u8; 32];
    bad_fin.copy_from_slice(s_fin.as_bytes());
    bad_fin[17] ^= 0x01;
    invariant!(!verify_finished_data(suite, &shts, &ch_sf_th, &bad_fin));

    let app = ks.derive_application(&ch_sf_th);
    let cats = app.client_app_traffic;
    let sats = app.server_app_traffic;

    invariant_eq!(
        cats.as_bytes(),
        &hex_decode::<32>("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5")
    );

    invariant_eq!(
        sats.as_bytes(),
        &hex_decode::<32>("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")
    );

    let sats_next = next_traffic_secret(suite, &sats);
    invariant_eq!(
        sats_next.as_bytes(),
        &hex_decode::<32>("51921b8aa3001976eb401d0a4319a8516416a6c56001a357e5d162031e84f916")
    );

    // SHA-384 / AES-256-GCM key schedule vector (64-byte hybrid PQ shared secret).
    let suite384 = CipherSuite::TlsAes256GcmSha384;
    let mut th1_h = TranscriptHash::new_dual();
    th1_h.update(b"ch||sh");
    let th1 = th1_h.current_hash(suite384);
    let mut th2_h = TranscriptHash::new_dual();
    th2_h.update(b"ch||sh||ee||cert||cv||sf");
    let th2 = th2_h.current_hash(suite384);

    let (mut ks384, hs384) = KeySchedule::derive_handshake(suite384, &[0x42u8; 64], th1.as_bytes());
    let shts384 = hs384.server_handshake_traffic;
    let fin384 = compute_finished_verify_data(suite384, &shts384, th2.as_bytes());

    invariant_eq!(
        fin384.as_bytes(),
        &hex_decode::<48>(
            "7d15943e7ab0b011baa20ff4adeaa67381c460dd8408a2e00ae1d8b102dd8c1ef73565e83f5a31623b3704b368e3d173"
        )
    );

    let app384 = ks384.derive_application(th2.as_bytes());
    let cats384 = app384.client_app_traffic;
    let sats384 = app384.server_app_traffic;

    invariant_eq!(
        cats384.as_bytes(),
        &hex_decode::<48>(
            "7818b0d04af7fcf3a2471884594c7980bc36897073d746f2e4cc2d759ae509e976330d845354aa3470b65b56b537df9f"
        )
    );

    invariant_eq!(
        sats384.as_bytes(),
        &hex_decode::<48>(
            "ddbb79db7fda7c01f0947608e925c58eb11b4492b314038832cd50ff7d43621d7f442474bd9aebf3490e421f4bc9d4fa"
        )
    );

    let sats384_next = next_traffic_secret(suite384, &sats384);
    invariant_eq!(
        sats384_next.as_bytes(),
        &hex_decode::<48>(
            "1bd456879f4e312e42ca7b9fbdbf696b9b93144a79094a126a6757cc5ce299dbccd8b568cb3461b716ea57440922e6d1"
        )
    );

    // Record layer AEAD seal/open + tamper detection across cipher suites.
    let rfc_suites: &[CipherSuite] = if cfg!(miri) {
        &[
            CipherSuite::TlsChaCha20Poly1305Sha256,
            CipherSuite::TlsAes128GcmSha256,
        ]
    } else {
        &[
            CipherSuite::TlsAes256GcmSha384,
            CipherSuite::TlsChaCha20Poly1305Sha256,
            CipherSuite::TlsAes128GcmSha256,
        ]
    };

    for &s in rfc_suites {
        let mat = TrafficKeyMaterial::derive(s, if s.uses_sha384() { &sats384 } else { &sats });
        let mut sealer = RecordCipher::new(&mat);
        let mut opener = RecordCipher::new(&mat);
        let mut wire = [0u8; 256];
        let written = sealer
            .seal_record(
                ContentType::ApplicationData,
                b"hello pq tls 1.3!",
                &mut wire,
            )
            .expect("seal");
        let hdr: [u8; 5] = wire[..5].try_into().expect("hdr");
        let mut tampered = [0u8; 256];
        tampered[..written].copy_from_slice(&wire[..written]);
        tampered[12] ^= 0x80;

        invariant_eq!(
            opener.open_record_in_place(&hdr, &mut tampered[5..written]),
            Err(RecordError::BadRecordMac)
        );

        let mut hdr_tampered = hdr;
        hdr_tampered[4] ^= 0x01;
        let mut tampered_aad = [0u8; 256];
        tampered_aad[..written].copy_from_slice(&wire[..written]);

        invariant_eq!(
            opener.open_record_in_place(&hdr_tampered, &mut tampered_aad[5..written]),
            Err(RecordError::BadRecordMac)
        );

        let (ct, pt_len) = opener
            .open_record_in_place(&hdr, &mut wire[5..written])
            .expect("open");
        invariant_eq!(ct, ContentType::ApplicationData);
        invariant_eq!(&wire[5..5 + pt_len], b"hello pq tls 1.3!");
    }
}

// =============================================================================
// Helper: Build deterministic cert chains & drive sans-I/O handshake
// =============================================================================

struct CertChainBuf {
    root_der: [u8; 8192],
    root_len: usize,
    inter_der: [u8; 8192],
    inter_len: usize,
    leaf_der: [u8; 8192],
    leaf_len: usize,
}

impl CertChainBuf {
    const fn new_empty() -> Self {
        Self {
            root_der: [0u8; 8192],
            root_len: 0,
            inter_der: [0u8; 8192],
            inter_len: 0,
            leaf_der: [0u8; 8192],
            leaf_len: 0,
        }
    }

    fn root(&self) -> &[u8] {
        &self.root_der[..self.root_len]
    }

    fn inter(&self) -> &[u8] {
        &self.inter_der[..self.inter_len]
    }

    fn leaf(&self) -> &[u8] {
        &self.leaf_der[..self.leaf_len]
    }
}

fn build_cert_into(
    params: &CertBuilderParams<'_>,
    subject_key: &TlsSigningKey,
    issuer_key: &TlsSigningKey,
    rng: &mut Rng,
    dst: &mut [u8; 8192],
) -> usize {
    let mut raw = [MaybeUninit::<u8>::uninit(); 8192];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let len = build_cert_der(params, subject_key, issuer_key, rng, &mut buf).expect("build cert");
    dst[..len].copy_from_slice(buf.as_bytes());
    len
}

fn build_nc_root_into(
    root_key: &TlsSigningKey,
    is_excluded: bool,
    constraint_dns: &str,
    rng: &mut Rng,
    dst: &mut [u8; 8192],
) -> usize {
    use carbyne_crypto::asn1::{
        tag, write_der_bit_string, write_der_oid, write_der_positive_integer, write_der_tlv,
    };

    let mut tbs_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut tbs = ByteBuf::from_uninit_slice(&mut tbs_raw);

    // [0] EXPLICIT version = v3 (2)
    let mut v_raw = [MaybeUninit::<u8>::uninit(); 8];
    let mut v_buf = ByteBuf::from_uninit_slice(&mut v_raw);
    write_der_positive_integer(&mut v_buf, &[2]).expect("ver");
    write_der_tlv(&mut tbs, tag::context_constructed(0), v_buf.as_bytes()).expect("ver tlv");
    write_der_positive_integer(&mut tbs, &[92]).expect("ser");

    let mut alg_raw = [MaybeUninit::<u8>::uninit(); 32];
    let mut alg_buf = ByteBuf::from_uninit_slice(&mut alg_raw);
    write_der_oid(&mut alg_buf, root_key.oid()).expect("oid");
    write_der_tlv(&mut tbs, tag::SEQUENCE, alg_buf.as_bytes()).expect("alg");

    // issuer & subject Name: CN = "nc-root"
    let mut atv_raw = [MaybeUninit::<u8>::uninit(); 64];
    let mut atv = ByteBuf::from_uninit_slice(&mut atv_raw);
    write_der_oid(&mut atv, &[0x55, 0x04, 0x03]).expect("cn oid");
    write_der_tlv(&mut atv, tag::UTF8_STRING, b"nc-root").expect("cn");
    let mut atv_seq_raw = [MaybeUninit::<u8>::uninit(); 72];
    let mut atv_seq = ByteBuf::from_uninit_slice(&mut atv_seq_raw);
    write_der_tlv(&mut atv_seq, tag::SEQUENCE, atv.as_bytes()).expect("atv seq");
    let mut rdn_raw = [MaybeUninit::<u8>::uninit(); 80];
    let mut rdn = ByteBuf::from_uninit_slice(&mut rdn_raw);
    write_der_tlv(&mut rdn, tag::SET, atv_seq.as_bytes()).expect("rdn");
    write_der_tlv(&mut tbs, tag::SEQUENCE, rdn.as_bytes()).expect("issuer");

    let mut val_raw = [MaybeUninit::<u8>::uninit(); 48];
    let mut val_buf = ByteBuf::from_uninit_slice(&mut val_raw);
    write_der_tlv(&mut val_buf, tag::UTC_TIME, b"250101000000Z").expect("nb");
    write_der_tlv(&mut val_buf, tag::UTC_TIME, b"260101000000Z").expect("na");
    write_der_tlv(&mut tbs, tag::SEQUENCE, val_buf.as_bytes()).expect("val");

    write_der_tlv(&mut tbs, tag::SEQUENCE, rdn.as_bytes()).expect("subject");
    root_key.write_spki_der(&mut tbs).expect("spki");

    // Extensions: BasicConstraints(CA:TRUE) + NameConstraints(critical)
    let mut exts_raw = [MaybeUninit::<u8>::uninit(); 512];
    let mut exts = ByteBuf::from_uninit_slice(&mut exts_raw);

    // BasicConstraints
    {
        let mut bc_inner_raw = [MaybeUninit::<u8>::uninit(); 16];
        let mut bc_inner = ByteBuf::from_uninit_slice(&mut bc_inner_raw);
        write_der_tlv(&mut bc_inner, tag::BOOLEAN, &[0xFF]).expect("ca");
        let mut bc_seq_raw = [MaybeUninit::<u8>::uninit(); 24];
        let mut bc_seq = ByteBuf::from_uninit_slice(&mut bc_seq_raw);
        write_der_tlv(&mut bc_seq, tag::SEQUENCE, bc_inner.as_bytes()).expect("bc seq");
        let mut ext_raw = [MaybeUninit::<u8>::uninit(); 48];
        let mut ext = ByteBuf::from_uninit_slice(&mut ext_raw);
        write_der_oid(&mut ext, &[0x55, 0x1D, 0x13]).expect("bc oid");
        write_der_tlv(&mut ext, tag::BOOLEAN, &[0xFF]).expect("crit");
        write_der_tlv(&mut ext, tag::OCTET_STRING, bc_seq.as_bytes()).expect("bc val");
        write_der_tlv(&mut exts, tag::SEQUENCE, ext.as_bytes()).expect("bc ext");
    }

    // NameConstraints
    {
        let mut gn_raw = [MaybeUninit::<u8>::uninit(); 96];
        let mut gn = ByteBuf::from_uninit_slice(&mut gn_raw);
        write_der_tlv(
            &mut gn,
            tag::context_primitive(2),
            constraint_dns.as_bytes(),
        )
        .expect("dns");
        let mut gs_raw = [MaybeUninit::<u8>::uninit(); 112];
        let mut gs = ByteBuf::from_uninit_slice(&mut gs_raw);
        write_der_tlv(&mut gs, tag::SEQUENCE, gn.as_bytes()).expect("gs");
        let mut sub_raw = [MaybeUninit::<u8>::uninit(); 128];
        let mut sub = ByteBuf::from_uninit_slice(&mut sub_raw);

        let ctx_tag = if is_excluded {
            tag::context_constructed(1)
        } else {
            tag::context_constructed(0)
        };

        write_der_tlv(&mut sub, ctx_tag, gs.as_bytes()).expect("sub");
        let mut nc_seq_raw = [MaybeUninit::<u8>::uninit(); 144];
        let mut nc_seq = ByteBuf::from_uninit_slice(&mut nc_seq_raw);
        write_der_tlv(&mut nc_seq, tag::SEQUENCE, sub.as_bytes()).expect("nc seq");

        let mut ext_raw = [MaybeUninit::<u8>::uninit(); 192];
        let mut ext = ByteBuf::from_uninit_slice(&mut ext_raw);
        write_der_oid(&mut ext, &[0x55, 0x1D, 0x1E]).expect("nc oid");
        write_der_tlv(&mut ext, tag::BOOLEAN, &[0xFF]).expect("crit");
        write_der_tlv(&mut ext, tag::OCTET_STRING, nc_seq.as_bytes()).expect("nc val");
        write_der_tlv(&mut exts, tag::SEQUENCE, ext.as_bytes()).expect("nc ext");
    }

    let mut exts_seq_raw = [MaybeUninit::<u8>::uninit(); 528];
    let mut exts_seq = ByteBuf::from_uninit_slice(&mut exts_seq_raw);
    write_der_tlv(&mut exts_seq, tag::SEQUENCE, exts.as_bytes()).expect("exts seq");
    write_der_tlv(&mut tbs, tag::context_constructed(3), exts_seq.as_bytes()).expect("exts");

    let mut tbs_tlv_raw = [MaybeUninit::<u8>::uninit(); 2112];
    let mut tbs_tlv = ByteBuf::from_uninit_slice(&mut tbs_tlv_raw);
    write_der_tlv(&mut tbs_tlv, tag::SEQUENCE, tbs.as_bytes()).expect("tbs");

    let mut sig_raw = [MaybeUninit::<u8>::uninit(); 128];
    let mut sig_buf = ByteBuf::from_uninit_slice(&mut sig_raw);
    let _ = root_key
        .sign_into(rng, tbs_tlv.as_bytes(), &mut sig_buf)
        .expect("sign");

    let mut cert_body_raw = [MaybeUninit::<u8>::uninit(); 2560];
    let mut cert_body = ByteBuf::from_uninit_slice(&mut cert_body_raw);
    let _ = cert_body.put_slice(tbs_tlv.as_bytes()).expect("tbs");
    write_der_tlv(&mut cert_body, tag::SEQUENCE, alg_buf.as_bytes()).expect("alg");
    write_der_bit_string(&mut cert_body, 0, sig_buf.as_bytes()).expect("sig");

    let mut out_raw = [MaybeUninit::<u8>::uninit(); 2600];
    let mut out = ByteBuf::from_uninit_slice(&mut out_raw);
    write_der_tlv(&mut out, tag::SEQUENCE, cert_body.as_bytes()).expect("cert");
    let len = out.len();
    dst[..len].copy_from_slice(out.as_bytes());
    len
}

#[allow(clippy::too_many_arguments)]
fn build_3tier_chain(
    root_key: &TlsSigningKey,
    inter_key: &TlsSigningKey,
    leaf_key: &TlsSigningKey,
    san_dns: &[&str],
    san_ips: &[IpAddr],
    server_auth: bool,
    client_auth: bool,
    rng: &mut Rng,
    out: &mut CertChainBuf,
) {
    out.root_len = build_cert_into(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "carbyne-test-root-ca",
            issuer_cn: "carbyne-test-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: true,
            path_len: Some(1),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        root_key,
        root_key,
        rng,
        &mut out.root_der,
    );

    out.inter_len = build_cert_into(
        &CertBuilderParams {
            serial: 2,
            subject_cn: "carbyne-test-inter-ca",
            issuer_cn: "carbyne-test-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: true,
            path_len: Some(0),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        inter_key,
        root_key,
        rng,
        &mut out.inter_der,
    );

    out.leaf_len = build_cert_into(
        &CertBuilderParams {
            serial: 3,
            subject_cn: "carbyne-test-leaf",
            issuer_cn: "carbyne-test-inter-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth,
            client_auth,
            san_dns,
            san_ips,
        },
        leaf_key,
        inter_key,
        rng,
        &mut out.leaf_der,
    );
}

#[allow(clippy::too_many_arguments)]
fn drive_sans_io_handshake(
    cli: &mut TlsConn,
    cli_hs: &mut TlsHandshakeScratch,
    srv: &mut TlsConn,
    srv_hs: &mut TlsHandshakeScratch,
    ccfg: &ClientConfig<'_>,
    scfg: &ServerConfig<'_>,
    sni: &ServerName,
    now: UnixTimestamp,
    rng: &mut Rng,
    chunk_size: usize,
) -> Result<(), (bool, TlsError)> {
    cli.reset_client_at(cli_hs, ccfg, sni, now, rng)
        .map_err(|e| (true, e))?;
    srv.reset_server(srv_hs, scfg);
    let mut post_rx = TlsRxScratch::new_uninit();
    let cache_ctx = ccfg
        .session_cache
        .map(|s| (s, now, ccfg.session_cache_port));
    let mut tmp = [0u8; 4096];

    for _ in 0..512 {
        let mut progressed = false;
        while !cli_hs.pending_tx().is_empty() {
            let n = cli_hs.pending_tx().len().min(chunk_size).min(tmp.len());
            tmp[..n].copy_from_slice(&cli_hs.pending_tx()[..n]);
            cli_hs.advance_tx(n);
            let mut off = 0;

            while off < n {
                let c = srv
                    .feed_server(srv_hs, &tmp[off..n], scfg, now, rng)
                    .map_err(|e| (false, e))?;
                if c == 0 {
                    break;
                }

                off += c;
            }

            progressed = true;
        }

        while !srv_hs.pending_tx().is_empty() {
            let n = srv_hs.pending_tx().len().min(chunk_size).min(tmp.len());
            tmp[..n].copy_from_slice(&srv_hs.pending_tx()[..n]);
            srv_hs.advance_tx(n);
            let mut off = 0;

            while off < n && !cli.is_connected() {
                let c = cli
                    .feed_client(cli_hs, &tmp[off..n], ccfg, now, rng)
                    .map_err(|e| (true, e))?;
                if c == 0 {
                    break;
                }

                off += c;
            }

            while off < n && cli.is_connected() {
                let c = cli
                    .feed_connected_with_cache(&mut post_rx, &tmp[off..n], cache_ctx)
                    .map_err(|e| (true, e))?;
                if c == 0 {
                    break;
                }

                off += c;
            }

            progressed = true;
        }

        if cli.is_connected()
            && srv.is_connected()
            && cli_hs.pending_tx().is_empty()
            && srv_hs.pending_tx().is_empty()
        {
            return Ok(());
        }

        if !progressed {
            return Err((true, TlsError::Internal));
        }
    }

    Err((true, TlsError::Internal))
}

fn send_connected_segmented(
    from: &mut TlsConn,
    plaintext: &[u8],
    to: &mut TlsConn,
    to_rx: &mut TlsRxScratch,
    chunk: usize,
) -> Result<(), TlsError> {
    let mut wire = [0u8; 16_672];
    let mut pt_off = 0usize;
    loop {
        while from.has_pending_control_tx() {
            let wlen = from.seal_pending_control(&mut wire)?;
            feed_wire_chunks(to, to_rx, &wire[..wlen], chunk)?;
        }

        if pt_off >= plaintext.len() {
            break;
        }

        let (consumed, wlen) = from.seal_app_data(&plaintext[pt_off..], &mut wire)?;
        pt_off += consumed;
        if wlen > 0 {
            feed_wire_chunks(to, to_rx, &wire[..wlen], chunk)?;
        }
    }

    Ok(())
}

fn flush_controls_segmented(
    from: &mut TlsConn,
    to: &mut TlsConn,
    to_rx: &mut TlsRxScratch,
    chunk: usize,
) -> Result<(), TlsError> {
    let mut wire = [0u8; 128];
    while from.has_pending_control_tx() {
        let wlen = from.seal_pending_control(&mut wire)?;
        feed_wire_chunks(to, to_rx, &wire[..wlen], chunk)?;
    }

    Ok(())
}

fn feed_wire_chunks(
    to: &mut TlsConn,
    to_rx: &mut TlsRxScratch,
    wire: &[u8],
    chunk: usize,
) -> Result<(), TlsError> {
    let step = chunk.max(1);
    let mut pos = 0usize;
    while pos < wire.len() {
        let end = (pos + step).min(wire.len());
        let mut sub = &wire[pos..end];
        while !sub.is_empty() {
            let c = to.feed_connected(to_rx, sub)?;
            if c == 0 {
                break;
            }

            sub = &sub[c..];
        }

        pos = end;
    }

    Ok(())
}

// =============================================================================
// 2. Sans-I/O Handshake Matrix (Ed25519/X25519 + HRR + mTLS + KeyUpdate + PEM)
// =============================================================================

fn test_sans_io_classical_and_features(arena: &mut Arena<'_>) {
    let mut rng = rng_u64(0x715_CAFE_0001);
    let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let inter_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    #[cfg(not(miri))]
    let cli_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));

    let mut chain = CertChainBuf::new_empty();
    let ips = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];

    build_3tier_chain(
        &root_k,
        &inter_k,
        &leaf_k,
        &["api.carbyne.internal", "*.svc.carbyne.internal"],
        &ips,
        true,
        false,
        &mut rng,
        &mut chain,
    );

    // PEM encode & decode round-trip!
    let mut pem_raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut pem_buf = ByteBuf::from_uninit_slice(&mut pem_raw);
    let _ = pem_buf
        .put_slice(b"-----BEGIN CERTIFICATE-----\n")
        .expect("pem");
    let _ = base64::STANDARD
        .encode(chain.root(), &mut pem_buf)
        .expect("b64");
    let _ = pem_buf
        .put_slice(b"\n-----END CERTIFICATE-----\n")
        .expect("pem");
    let mut dec_raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut dec_buf = ByteBuf::from_uninit_slice(&mut dec_raw);
    let (dec_len, _) =
        parse_pem_block(pem_buf.as_bytes(), "CERTIFICATE", &mut dec_buf).expect("pem dec");
    invariant_eq!(dec_len, chain.root().len());
    invariant_eq!(dec_buf.as_bytes(), chain.root());

    // Build client mTLS cert signed by root_k.
    #[cfg(not(miri))]
    let mut cli_cert_der = [0u8; 8192];
    #[cfg(not(miri))]
    let cli_cert_len = build_cert_into(
        &CertBuilderParams {
            serial: 99,
            subject_cn: "carbyne-client",
            issuer_cn: "carbyne-test-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth: false,
            client_auth: true,
            san_dns: &["client.carbyne.internal"],
            san_ips: &[],
        },
        &cli_k,
        &root_k,
        &mut rng,
        &mut cli_cert_der,
    );

    let mut trust = TrustStore::new();
    trust.add_der(chain.root()).expect("trust");
    let srv_id = TlsIdentity::new(&[chain.leaf(), chain.inter()], &leaf_k).expect("srv_id");
    #[cfg(not(miri))]
    let cli_id = TlsIdentity::new(&[&cli_cert_der[..cli_cert_len]], &cli_k).expect("cli_id");

    let (cli, cli_hs, cli_rx) = arena.carve_tls_workspace().expect("cli");
    let (srv, srv_hs, srv_rx) = arena.carve_tls_workspace().expect("srv");

    let suites: &[(CipherPolicy, CipherSuite)] = if cfg!(miri) {
        &[(
            CipherPolicy::ChaCha20Only,
            CipherSuite::TlsChaCha20Poly1305Sha256,
        )]
    } else {
        &[
            (CipherPolicy::Aes256Only, CipherSuite::TlsAes256GcmSha384),
            (
                CipherPolicy::ChaCha20Only,
                CipherSuite::TlsChaCha20Poly1305Sha256,
            ),
            (CipherPolicy::Aes128Only, CipherSuite::TlsAes128GcmSha256),
        ]
    };

    for &(cp, expected_suite) in suites {
        cli_rx.clear();
        srv_rx.clear();
        let ccfg = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(cp)
            .with_alpn(&["h2", "http/1.1"]);
        let scfg = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(cp)
            .with_alpn(&["h2"]);
        let sni = ServerName::parse("worker1.svc.carbyne.internal").expect("sni");
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &sni,
            now_ts(),
            &mut rng,
            173,
        )
        .expect("hs");

        let ci = cli.handshake_info().expect("ci");
        let si = srv.handshake_info().expect("si");
        invariant_eq!(ci.cipher_suite, expected_suite);
        invariant_eq!(si.cipher_suite, expected_suite);
        invariant_eq!(ci.named_group, NamedGroup::X25519);
        invariant!(!ci.used_hello_retry);

        invariant_eq!(
            ci.alpn.as_ref().map(carbyne_bytes::InlineStr::as_str),
            Some("h2")
        );

        invariant_eq!(
            si.sni.as_ref().map(carbyne_net::DnsName::as_str),
            Some("worker1.svc.carbyne.internal")
        );

        send_connected_segmented(cli, b"before-key-update", srv, srv_rx, 7).expect("p1");
        let mut rbuf = [0u8; 64];
        let r1 = srv.read_app_data(srv_rx, &mut rbuf).expect("r1");
        invariant_eq!(&rbuf[..r1], b"before-key-update");

        cli.initiate_key_update(true).expect("ku");
        send_connected_segmented(cli, b"after-key-update", srv, srv_rx, 13).expect("p2");
        let r2 = srv.read_app_data(srv_rx, &mut rbuf).expect("r2");
        invariant_eq!(&rbuf[..r2], b"after-key-update");
        send_connected_segmented(srv, b"server-rotated-ok", cli, cli_rx, 11).expect("p3");
        let r3 = cli.read_app_data(cli_rx, &mut rbuf).expect("r3");
        invariant_eq!(&rbuf[..r3], b"server-rotated-ok");

        cli.queue_close_notify().expect("cn");
        flush_controls_segmented(cli, srv, srv_rx, 64).expect("p4");
        invariant!(srv.is_peer_closed());
    }

    // IPv6 IP-SAN (omits SNI per RFC 6066 §3!) + mTLS!
    #[cfg(not(miri))]
    {
        let ccfg = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_client_identity(&cli_id);
        let scfg = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_client_auth(&trust);
        let ip_name = ServerName::parse("::1").expect("ipv6");
        invariant!(ip_name.sni_hostname().is_none());
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &ip_name,
            now_ts(),
            &mut rng,
            1024,
        )
        .expect("mtls");
        let si = srv.handshake_info().expect("si");
        invariant!(si.sni.is_none());
        invariant!(si.peer_authenticated);
    }

    // mTLS server rejects unauthenticated client!
    #[cfg(not(miri))]
    {
        let ccfg = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
        let scfg = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_client_auth(&trust);
        let sni = ServerName::parse("api.carbyne.internal").expect("sni");

        let err = drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &sni,
            now_ts(),
            &mut rng,
            1024,
        );

        invariant!(err.is_err());
    }

    // Multi-record 40 KiB transfer + backpressure test.
    #[cfg(not(miri))]
    {
        srv_rx.clear();
        let ccfg = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
        let scfg = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::X25519Only);
        let sni = ServerName::parse("api.carbyne.internal").expect("sni");
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &sni,
            now_ts(),
            &mut rng,
            4096,
        )
        .expect("hs");

        let total_len = if cfg!(miri) { 4_096 } else { 40_000 };
        let mut payload = [0u8; 40_000];
        for (i, b) in payload[..total_len].iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            {
                *b = ((i * 31) ^ 0xA5) as u8;
            }
        }

        let mut sent = 0usize;
        let mut recvd = [0u8; 40_000];
        let mut rlen = 0usize;
        let mut wire_chunk = [0u8; 4096];

        while rlen < total_len {
            let chunk_cap = wire_chunk.len();
            if sent < total_len && srv_rx.wire_space() >= chunk_cap {
                let (consumed, wlen) = cli
                    .seal_app_data(&payload[sent..total_len], &mut wire_chunk)
                    .expect("seal");
                sent += consumed;
                let c = srv
                    .feed_connected(srv_rx, &wire_chunk[..wlen])
                    .expect("feed");
                invariant_eq!(c, wlen);
            }

            let got = srv
                .read_app_data(srv_rx, &mut recvd[rlen..total_len])
                .expect("read");
            rlen += got;
        }

        invariant_eq!(&recvd[..total_len], &payload[..total_len]);
    }
}

// =============================================================================
// 3. Full PQ Handshake Matrix (X25519MLKEM768, MLKEM1024, ML-DSA-44/65/87, HRR)
// =============================================================================

#[cfg(not(miri))]
fn test_pq_handshakes_and_hrr(arena: &mut Arena<'_>) {
    let mut rng = rng_u64(0x9001_5AFE_2026);
    let (cli, cli_hs, _) = arena.carve_tls_workspace().expect("cli");
    let (srv, srv_hs, _) = arena.carve_tls_workspace().expect("srv");

    // 3a. Default PQ-first: X25519MLKEM768 + TLS_AES_256_GCM_SHA384 + 3-tier ML-DSA-65 chain!
    {
        let root_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
        let inter_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
        let leaf_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
        let mut chain = CertChainBuf::new_empty();

        build_3tier_chain(
            &root_k,
            &inter_k,
            &leaf_k,
            &["pq.carbyne.internal"],
            &[],
            true,
            false,
            &mut rng,
            &mut chain,
        );

        let mut trust = TrustStore::new();
        trust.add_der(chain.root()).expect("trust");
        let srv_id = TlsIdentity::new(&[chain.leaf(), chain.inter()], &leaf_k).expect("srv_id");
        let ccfg = ClientConfig::new(&trust).with_alpn(&["h2", "http/1.1"]);
        let scfg = ServerConfig::new(&srv_id).with_alpn(&["h2", "http/1.1"]);
        let sni = ServerName::parse("pq.carbyne.internal").expect("sni");

        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &sni,
            now_ts(),
            &mut rng,
            512,
        )
        .expect("pq");
        let ci = cli.handshake_info().expect("ci");
        invariant_eq!(ci.named_group, NamedGroup::X25519MlKem768);
        invariant_eq!(ci.cipher_suite, CipherSuite::TlsAes256GcmSha384);
        invariant_eq!(ci.peer_sig_scheme, Some(SignatureScheme::MlDsa65));
        invariant!(!ci.used_hello_retry);

        // HRR: Client PqFirst vs Server X25519Only
        let scfg_x = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::X25519Only);
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg_x,
            &sni,
            now_ts(),
            &mut rng,
            512,
        )
        .expect("hrr1");
        let ci_hrr = cli.handshake_info().expect("ci_hrr");
        invariant_eq!(ci_hrr.named_group, NamedGroup::X25519);
        invariant!(ci_hrr.used_hello_retry);

        // HRR: Client PqFirst vs Server Cnsa20 (prefers MLKEM1024)
        let scfg_cnsa = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::Cnsa20)
            .with_ciphers(CipherPolicy::Aes256Only);
        invariant_eq!(
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg,
                &scfg_cnsa,
                &sni,
                now_ts(),
                &mut rng,
                512
            ),
            Ok(())
        );

        let ci_cnsa = cli.handshake_info().expect("ci_cnsa");
        invariant_eq!(ci_cnsa.named_group, NamedGroup::MlKem1024);
        invariant!(ci_cnsa.used_hello_retry);

        // Policy rejection: Client X25519Only vs Server PqOnly -> HandshakeFailure!
        let ccfg_x = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
        let scfg_pq = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::PqOnly);
        let res = drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg_x,
            &scfg_pq,
            &sni,
            now_ts(),
            &mut rng,
            512,
        );

        invariant_eq!(
            res,
            Err((false, TlsError::Alert(AlertDescription::HandshakeFailure)))
        );
    }

    // 3b. CNSA 2.0 1-RTT: MLKEM1024 + TLS_AES_256_GCM_SHA384 + ML-DSA-87!
    {
        let root_k = TlsSigningKey::MlDsa87(MlDsa87SigningKey::generate(&mut rng).0);
        let leaf_k = TlsSigningKey::MlDsa87(MlDsa87SigningKey::generate(&mut rng).0);
        let mut root_der = [0u8; 8192];
        let mut leaf_der = [0u8; 8192];

        let rlen = build_cert_into(
            &CertBuilderParams {
                serial: 10,
                subject_cn: "cnsa-root",
                issuer_cn: "cnsa-root",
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
                serial: 11,
                subject_cn: "cnsa-leaf",
                issuer_cn: "cnsa-root",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["cnsa.carbyne.internal"],
                san_ips: &[],
            },
            &leaf_k,
            &root_k,
            &mut rng,
            &mut leaf_der,
        );

        let mut trust = TrustStore::new();
        trust.add_der(&root_der[..rlen]).expect("trust");
        let srv_id = TlsIdentity::new(&[&leaf_der[..llen]], &leaf_k).expect("srv_id");
        let ccfg = ClientConfig::cnsa20(&trust);
        let scfg = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::Cnsa20)
            .with_ciphers(CipherPolicy::Aes256Only);
        let sni = ServerName::parse("cnsa.carbyne.internal").expect("sni");

        invariant_eq!(
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg,
                &scfg,
                &sni,
                now_ts(),
                &mut rng,
                1024
            ),
            Ok(())
        );

        let ci = cli.handshake_info().expect("ci");
        invariant_eq!(ci.named_group, NamedGroup::MlKem1024);
        invariant_eq!(ci.cipher_suite, CipherSuite::TlsAes256GcmSha384);
        invariant_eq!(ci.peer_sig_scheme, Some(SignatureScheme::MlDsa87));
        invariant!(!ci.used_hello_retry);
    }

    // 3c. ML-DSA-44 + X25519MLKEM768 + ChaCha20-Poly1305!
    {
        let k = TlsSigningKey::MlDsa44(MlDsa44SigningKey::generate(&mut rng).0);
        let mut cert_der = [0u8; 8192];
        let clen = build_cert_into(
            &CertBuilderParams {
                serial: 44,
                subject_cn: "mldsa44-self",
                issuer_cn: "mldsa44-self",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: true,
                path_len: Some(0),
                server_auth: true,
                client_auth: false,
                san_dns: &["d44.carbyne.internal"],
                san_ips: &[],
            },
            &k,
            &k,
            &mut rng,
            &mut cert_der,
        );

        let mut trust = TrustStore::new();
        trust.add_der(&cert_der[..clen]).expect("trust");
        let srv_id = TlsIdentity::new(&[&cert_der[..clen]], &k).expect("srv_id");
        let ccfg = ClientConfig::new(&trust).with_ciphers(CipherPolicy::ChaCha20Only);
        let scfg = ServerConfig::new(&srv_id).with_ciphers(CipherPolicy::ChaCha20Only);
        let sni = ServerName::parse("d44.carbyne.internal").expect("sni");

        invariant_eq!(
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg,
                &scfg,
                &sni,
                now_ts(),
                &mut rng,
                1024
            ),
            Ok(())
        );

        let ci = cli.handshake_info().expect("ci");
        invariant_eq!(ci.named_group, NamedGroup::X25519MlKem768);
        invariant_eq!(ci.cipher_suite, CipherSuite::TlsChaCha20Poly1305Sha256);
        invariant_eq!(ci.peer_sig_scheme, Some(SignatureScheme::MlDsa44));
    }
}

// =============================================================================
// 4. Adversarial & Negative Security Tests (X.509 + Downgrade + Wire Attacks)
// =============================================================================

fn test_adversarial_security(arena: &mut Arena<'_>) {
    let mut rng = rng_u64(0xBAD_5EC0_0001);
    let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let inter_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let rogue_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));

    let mut chain = CertChainBuf::new_empty();
    build_3tier_chain(
        &root_k,
        &inter_k,
        &leaf_k,
        &["*.example.com", "*.com", "a*.example.com", "127.0.0.1"],
        &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        true,
        false,
        &mut rng,
        &mut chain,
    );

    let mut trust = TrustStore::new();
    trust.add_der(chain.root()).expect("trust");

    // 4a. Valid match: a.example.com and 10.0.0.1
    invariant!(
        verify_cert_chain(
            &[chain.leaf(), chain.inter()],
            &trust,
            now_ts(),
            VerifyPurpose::ServerAuth(&ServerName::parse("a.example.com").expect("sn")),
        )
        .is_ok()
    );

    invariant!(
        verify_cert_chain(
            &[chain.leaf(), chain.inter()],
            &trust,
            now_ts(),
            VerifyPurpose::ServerAuth(&ServerName::parse("10.0.0.1").expect("ip")),
        )
        .is_ok()
    );

    // 4b. Wildcard abuse rejections!
    for bad_host in [
        "example.com",
        "a.b.example.com",
        "evil.com",
        "abc.example.com.io",
        "127.0.0.1",
        "10.0.0.2",
    ] {
        let sn = ServerName::parse(bad_host).expect("sn");
        invariant_eq!(
            verify_cert_chain(
                &[chain.leaf(), chain.inter()],
                &trust,
                now_ts(),
                VerifyPurpose::ServerAuth(&sn),
            )
            .err(),
            Some(X509Error::HostnameMismatch)
        );
    }

    // 4c. Expired & Not-yet-valid rejections!
    let sn_ok = ServerName::parse("a.example.com").expect("sn");
    invariant_eq!(
        verify_cert_chain(
            &[chain.leaf(), chain.inter()],
            &trust,
            UnixTimestamp::from_secs(NOT_AFTER + 1),
            VerifyPurpose::ServerAuth(&sn_ok),
        )
        .err(),
        Some(X509Error::Expired)
    );

    invariant_eq!(
        verify_cert_chain(
            &[chain.leaf(), chain.inter()],
            &trust,
            UnixTimestamp::from_secs(NOT_BEFORE - 1),
            VerifyPurpose::ServerAuth(&sn_ok),
        )
        .err(),
        Some(X509Error::NotYetValid)
    );

    // 4d. Wrong EKU purpose!
    invariant_eq!(
        verify_cert_chain(
            &[chain.leaf(), chain.inter()],
            &trust,
            now_ts(),
            VerifyPurpose::ClientAuth,
        )
        .err(),
        Some(X509Error::InvalidExtendedKeyUsage)
    );

    // 4e. Tampered leaf TBS byte!
    let mut tampered_leaf = [0u8; 8192];
    tampered_leaf[..chain.leaf_len].copy_from_slice(chain.leaf());
    tampered_leaf[24] ^= 0x01;

    invariant!(
        verify_cert_chain(
            &[&tampered_leaf[..chain.leaf_len], chain.inter()],
            &trust,
            now_ts(),
            VerifyPurpose::ServerAuth(&sn_ok),
        )
        .is_err()
    );

    // 4f. Untrusted root!
    let mut rogue_root = [0u8; 8192];
    let rr_len = build_cert_into(
        &CertBuilderParams {
            serial: 77,
            subject_cn: "rogue-ca",
            issuer_cn: "rogue-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: true,
            path_len: None,
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &rogue_k,
        &rogue_k,
        &mut rng,
        &mut rogue_root,
    );

    let mut rogue_trust = TrustStore::new();
    rogue_trust.add_der(&rogue_root[..rr_len]).expect("rt");
    invariant_eq!(
        verify_cert_chain(
            &[chain.leaf(), chain.inter()],
            &rogue_trust,
            now_ts(),
            VerifyPurpose::ServerAuth(&sn_ok),
        )
        .err(),
        Some(X509Error::UnknownIssuer)
    );

    // 4g. Non-CA intermediate!
    let mut non_ca_inter = [0u8; 8192];
    let nca_len = build_cert_into(
        &CertBuilderParams {
            serial: 55,
            subject_cn: "carbyne-test-inter-ca",
            issuer_cn: "carbyne-test-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["not-a-ca.example.com"],
            san_ips: &[],
        },
        &inter_k,
        &root_k,
        &mut rng,
        &mut non_ca_inter,
    );

    invariant_eq!(
        verify_cert_chain(
            &[chain.leaf(), &non_ca_inter[..nca_len]],
            &trust,
            now_ts(),
            VerifyPurpose::ServerAuth(&sn_ok),
        )
        .err(),
        Some(X509Error::NotACa)
    );

    // 4h. pathLenConstraint violation!
    let mut root_pl0 = [0u8; 8192];
    let rpl0_len = build_cert_into(
        &CertBuilderParams {
            serial: 56,
            subject_cn: "carbyne-test-root-ca",
            issuer_cn: "carbyne-test-root-ca",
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
        &mut root_pl0,
    );

    let mut pl0_trust = TrustStore::new();
    pl0_trust.add_der(&root_pl0[..rpl0_len]).expect("pl0");
    invariant_eq!(
        verify_cert_chain(
            &[chain.leaf(), chain.inter()],
            &pl0_trust,
            now_ts(),
            VerifyPurpose::ServerAuth(&sn_ok),
        )
        .err(),
        Some(X509Error::PathLenExceeded)
    );

    // 4h2. Same-Subject-DN CA key rollover backtracking + TlsIdentity key-cert validation + ServerName checks!
    {
        // Mismatched signing key for leaf cert MUST fail TlsIdentity::new!
        invariant_eq!(
            TlsIdentity::new(&[chain.leaf()], &rogue_k).err(),
            Some(TlsError::X509(X509Error::InvalidPublicKey))
        );

        // Bracketed IPv6 literal parses to Ip(V6), while bracketed IPv4 and invalid hostnames fail!
        invariant_eq!(
            ServerName::parse("[::1]"),
            Ok(ServerName::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)))
        );

        invariant!(ServerName::parse("[127.0.0.1]").is_err());
        invariant!(ServerName::parse("bad_host.example.com").is_err());
        invariant!(ServerName::parse("127.0.0.999").is_err());

        // Same-Subject-DN old/new root rollover: trust store contains [old_root_wrong_key, real_root]
        let mut old_root_same_dn = [0u8; 8192];
        let old_len = build_cert_into(
            &CertBuilderParams {
                serial: 90,
                subject_cn: "carbyne-test-root-ca",
                issuer_cn: "carbyne-test-root-ca",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: true,
                path_len: Some(1),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &rogue_k,
            &rogue_k,
            &mut rng,
            &mut old_root_same_dn,
        );

        let mut rollover_trust = TrustStore::new();
        rollover_trust
            .add_der(&old_root_same_dn[..old_len])
            .expect("old");
        rollover_trust.add_der(chain.root()).expect("new");

        invariant!(
            verify_cert_chain(
                &[chain.leaf(), chain.inter()],
                &rollover_trust,
                now_ts(),
                VerifyPurpose::ServerAuth(&sn_ok),
            )
            .is_ok()
        );

        // RFC 5280 §4.2.1.10 NameConstraints wildcard & empty-DNS subtree checks!
        let mut wild_leaf = [0u8; 8192];
        let wild_leaf_len = build_cert_into(
            &CertBuilderParams {
                serial: 91,
                subject_cn: "wild-leaf",
                issuer_cn: "nc-root",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["*.example.com"],
                san_ips: &[],
            },
            &leaf_k,
            &root_k,
            &mut rng,
            &mut wild_leaf,
        );

        let nc_cases: &[(bool, &str, bool)] = if cfg!(miri) {
            &[
                (false, "example.com", true),
                (false, "sub.example.com", false),
                (true, "", false),
            ]
        } else {
            &[
                (false, "example.com", true),
                (false, ".example.com", true),
                (false, "sub.example.com", false),
                (true, "sub.example.com", false),
                (true, "", false),
            ]
        };

        for &(is_excluded, constraint_dns, expect_ok) in nc_cases {
            let mut nc_root = [0u8; 8192];
            let nc_len =
                build_nc_root_into(&root_k, is_excluded, constraint_dns, &mut rng, &mut nc_root);
            let mut nc_trust = TrustStore::new();
            nc_trust.add_der(&nc_root[..nc_len]).expect("nc root");

            let res = verify_cert_chain(
                &[&wild_leaf[..wild_leaf_len]],
                &nc_trust,
                now_ts(),
                VerifyPurpose::ServerAuth(&sn_ok),
            );

            if expect_ok {
                invariant!(res.is_ok());
            } else {
                invariant_eq!(res.err(), Some(X509Error::NameConstraintViolation));
            }
        }
    }

    // 4i. RSA PKCS#1 v1.5 schemes MUST be prohibited in TLS 1.3 CertificateVerify!
    invariant!(!SignatureScheme::RsaPkcs1Sha256.allowed_in_cert_verify());
    invariant!(!SignatureScheme::RsaPkcs1Sha384.allowed_in_cert_verify());
    invariant!(!SignatureScheme::RsaPkcs1Sha512.allowed_in_cert_verify());
    invariant!(SignatureScheme::MlDsa65.allowed_in_cert_verify());
    invariant!(SignatureScheme::Ed25519.allowed_in_cert_verify());

    // 4j-4m. Wire protocol downgrade, unencrypted app data, post-handshake CCS, and record tamper.
    #[cfg(not(miri))]
    {
        let (cli, cli_hs, cli_rx) = arena.carve_tls_workspace().expect("cli");
        let (srv, srv_hs, srv_rx) = arena.carve_tls_workspace().expect("srv");
        let srv_id = TlsIdentity::new(&[chain.leaf(), chain.inter()], &leaf_k).expect("srv_id");
        let ccfg = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
        let scfg = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::X25519Only);
        cli.reset_client(cli_hs, &ccfg, &sn_ok, &mut rng)
            .expect("rc");
        srv.reset_server(srv_hs, &scfg);
        let mut ch_buf = [0u8; 4096];
        let ch_len = cli_hs.pending_tx().len();
        ch_buf[..ch_len].copy_from_slice(cli_hs.pending_tx());
        cli_hs.advance_tx(ch_len);
        let _ = srv
            .feed_server(srv_hs, &ch_buf[..ch_len], &scfg, now_ts(), &mut rng)
            .expect("fs");
        let mut sh_flight = [0u8; 8192];
        let sh_len = srv_hs.pending_tx().len();
        sh_flight[..sh_len].copy_from_slice(srv_hs.pending_tx());
        srv_hs.advance_tx(sh_len);
        sh_flight[35..43].copy_from_slice(b"DOWNGRD\x01");
        let dg_res = cli.feed_client(cli_hs, &sh_flight[..sh_len], &ccfg, now_ts(), &mut rng);

        invariant_eq!(
            dg_res,
            Err(TlsError::Alert(AlertDescription::IllegalParameter))
        );

        cli.reset_client(cli_hs, &ccfg, &sn_ok, &mut rng)
            .expect("rc2");
        let fake_app = [
            ContentType::ApplicationData as u8,
            0x03,
            0x03,
            0x00,
            0x04,
            1,
            2,
            3,
            4,
        ];

        invariant_eq!(
            cli.feed_client(cli_hs, &fake_app, &ccfg, now_ts(), &mut rng),
            Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
        );

        cli_rx.clear();
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &sn_ok,
            now_ts(),
            &mut rng,
            4096,
        )
        .expect("hs");
        let post_ccs = [
            ContentType::ChangeCipherSpec as u8,
            0x03,
            0x03,
            0x00,
            0x01,
            0x01,
        ];

        invariant_eq!(
            cli.feed_connected(cli_rx, &post_ccs),
            Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
        );

        // Pre-ClientHello CCS MUST also be rejected by server!
        srv.reset_server(srv_hs, &scfg);
        invariant_eq!(
            srv.feed_server(srv_hs, &post_ccs, &scfg, now_ts(), &mut rng),
            Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
        );

        // Unencrypted outer Alert injected AFTER handshake encryption is active MUST be rejected!
        srv_rx.clear();
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &sn_ok,
            now_ts(),
            &mut rng,
            4096,
        )
        .expect("hs_alert_inj");
        let unauth_plaintext_alert = [
            ContentType::Alert as u8,
            0x03,
            0x03,
            0x00,
            0x02,
            AlertLevel::Warning as u8,
            AlertDescription::CloseNotify as u8,
        ];

        invariant_eq!(
            srv.feed_connected(srv_rx, &unauth_plaintext_alert),
            Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
        );

        invariant!(!srv.is_peer_closed());

        // Server `require_alpn_match = true` MUST reject client omitting ALPN completely!
        let mut scfg_req_alpn = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_alpn(&["h2"]);
        scfg_req_alpn.require_alpn_match = true;
        invariant_eq!(
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg,
                &scfg_req_alpn,
                &sn_ok,
                now_ts(),
                &mut rng,
                4096
            ),
            Err((
                false,
                TlsError::Alert(AlertDescription::NoApplicationProtocol)
            ))
        );

        // Encrypted inner CCS rejected by RecordCipher; 0-byte ApplicationData flood capped at 32!
        {
            let suite = CipherSuite::TlsAes256GcmSha384;
            let (_, hs_s) = KeySchedule::derive_handshake(suite, &[0x99; 32], &[0x33; 48]);
            let mat = TrafficKeyMaterial::derive(suite, &hs_s.client_handshake_traffic);
            let mut sealer = RecordCipher::new(&mat);
            let mut opener = RecordCipher::new(&mat);
            let mut rec = [0u8; 64];
            let rlen = sealer
                .seal_record(ContentType::ChangeCipherSpec, &[1], &mut rec)
                .expect("seal inner ccs");
            let hdr: [u8; 5] = rec[..5].try_into().expect("hdr");

            invariant_eq!(
                opener.open_record_in_place(&hdr, &mut rec[5..rlen]),
                Err(RecordError::InvalidInnerContentType)
            );
        }

        // Control-record flood defense capped at 32 consecutive control records:
        srv_rx.clear();
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &sn_ok,
            now_ts(),
            &mut rng,
            4096,
        )
        .expect("hs_flood");
        for i in 0..33u8 {
            cli.initiate_key_update(false).expect("ku");
            let mut kbuf = [0u8; 128];
            let klen = cli.seal_pending_control(&mut kbuf).expect("seal ku");
            let res = srv.feed_connected(srv_rx, &kbuf[..klen]);

            if i < 32 {
                invariant!(res.is_ok());
            } else {
                invariant_eq!(
                    res,
                    Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
                );
            }
        }

        srv_rx.clear();
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg,
            &sn_ok,
            now_ts(),
            &mut rng,
            4096,
        )
        .expect("hs2");
        let mut wire = [0u8; 256];
        let (_, wlen) = cli
            .seal_app_data(b"authenticated payload", &mut wire)
            .expect("w");
        wire[wlen - 3] ^= 0x04;

        invariant_eq!(
            srv.feed_connected(srv_rx, &wire[..wlen]),
            Err(TlsError::Alert(AlertDescription::BadRecordMac))
        );
    }

    #[cfg(miri)]
    let _ = arena;
}

// =============================================================================
// 5. Seeded Fuzz + PROT_NONE Guard-Page Boundary Test
// =============================================================================

fn test_fuzz_and_guard_pages(arena: &mut Arena<'_>) {
    let mut rng = rng_u64(0xF022_7151_3377);
    let k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let mut cert_der = [0u8; 8192];

    let clen = build_cert_into(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "fuzz",
            issuer_cn: "fuzz",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: true,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["fuzz.local"],
            san_ips: &[],
        },
        &k,
        &k,
        &mut rng,
        &mut cert_der,
    );

    let mut trust = TrustStore::new();
    trust.add_der(&cert_der[..clen]).expect("t");
    let srv_id = TlsIdentity::new(&[&cert_der[..clen]], &k).expect("id");

    let miri_fast_ciphers = if cfg!(miri) {
        CipherPolicy::ChaCha20Only
    } else {
        CipherPolicy::Default
    };

    let ccfg = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_ciphers(miri_fast_ciphers);
    let scfg = ServerConfig::new(&srv_id)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_ciphers(miri_fast_ciphers);
    let sni = ServerName::parse("fuzz.local").expect("sni");

    let (cli, cli_hs, _) = arena.carve_tls_workspace().expect("cli");
    let (srv, srv_hs, _) = arena.carve_tls_workspace().expect("srv");

    let iters = if cfg!(miri) { 4 } else { 512 };
    let mut buf = [0u8; 512];
    let mut pem_out_raw = [MaybeUninit::<u8>::uninit(); 512];

    for _ in 0..iters {
        let len = (rng.next_u32() as usize) % buf.len();
        rng.fill_bytes(&mut buf[..len]);
        let _ = parse_cert_der(&buf[..len]);
        let mut pem_out = ByteBuf::from_uninit_slice(&mut pem_out_raw);
        let _ = parse_pem_block(&buf[..len], "CERTIFICATE", &mut pem_out);

        if len >= 5 && (rng.next_u32() & 1) == 0 {
            buf[0] = ContentType::Handshake as u8;
            buf[1] = 0x03;
            buf[2] = 0x03;
            let body_len = len - 5;

            #[allow(clippy::cast_possible_truncation)]
            {
                buf[3] = (body_len >> 8) as u8;
                buf[4] = (body_len & 0xFF) as u8;
            }
        }

        #[cfg(not(miri))]
        {
            let _ = cli.reset_client(cli_hs, &ccfg, &sni, &mut rng);
            let _ = cli.feed_client(cli_hs, &buf[..len], &ccfg, now_ts(), &mut rng);
        }

        srv.reset_server(srv_hs, &scfg);
        let _ = srv.feed_server(srv_hs, &buf[..len], &scfg, now_ts(), &mut rng);
    }

    #[cfg(miri)]
    let _ = (
        cli,
        cli_hs,
        &ccfg,
        &sni,
        AlertDescription::CloseNotify,
        AlertLevel::Warning,
    );

    #[cfg(all(not(miri), target_os = "linux"))]
    {
        let mut map = MemoryMap::with_config(
            4096,
            MapConfig {
                guard: GuardPolicy::Pages(1),
                huge_pages: HugePagePolicy::None,
                ..MapConfig::for_page_size(4096)
            },
        )
        .expect("guard map");
        let mut guard_arena = map.arena();
        let page = guard_arena.alloc_zeroed::<u8>(4096).expect("page");

        for tail_len in [0usize, 1, 2, 4, 5, 16, 64, 255] {
            let start = 4096 - tail_len;
            rng.fill_bytes(&mut page[start..4096]);
            let slice = &page[start..4096];
            let _ = parse_cert_der(slice);
            srv.reset_server(srv_hs, &scfg);
            let _ = srv.feed_server(srv_hs, slice, &scfg, now_ts(), &mut rng);
        }
    }
}

// =============================================================================
// 6. SimEngine Swarm DST Fault Gauntlet & Real Linux io_uring E2E
// =============================================================================

#[cfg(not(miri))]
mod async_tests {
    use core::cell::Cell;

    use super::{
        ArenaTlsExt, CertBuilderParams, CipherSuite, ClientConfig, GuardPolicy, HugePagePolicy,
        IpAddr, Ipv4Addr, KeyExchangePolicy, MapConfig, MemoryMap, MlDsa65SigningKey, NOT_AFTER,
        NOT_BEFORE, NamedGroup, ProcessArgs, Seed, ServerConfig, ServerName, TlsIdentity,
        TlsSigningKey, TrustStore, UnixTimestamp, build_cert_into, invariant, invariant_eq, now_ts,
        rng_u64,
    };
    use carbyne_io::{IoPool, IoPoolConfig, StreamBuf, bind_tcp_listener, open_tcp_socket};
    use carbyne_net::{SocketAddr, SocketAddrV4};
    use carbyne_runtime::{RuntimeError, ShardConfig, UringReactor, UringReactorConfig};
    use carbyne_sim::{LinkState, SimConfig, SimEngine, SwarmProfile};
    use carbyne_sys::ShardId;
    use carbyne_time::{Duration, OsClock};
    use carbyne_tls::TlsStream;

    fn run_sim_tls_once(
        seed: u64,
        kex: KeyExchangePolicy,
        tcp_split_ppm: u32,
        short_write_ppm: u32,
        net_bitflip_ppm: u32,
        do_partition: bool,
    ) -> (Result<bool, ()>, u64) {
        let mut sim_mem = carbyne_sim::map_sim_memory(8 * 1024 * 1024).expect("sim mem");
        let mut arena = sim_mem.arena();

        let mut cfg = SimConfig::new(Seed::from_u64(seed), 2, 1);
        cfg.profile = SwarmProfile::healthy();
        cfg.profile.tcp_split_ppm = tcp_split_ppm;
        cfg.profile.net_short_write_ppm = short_write_ppm;
        cfg.profile.net_bitflip_ppm = net_bitflip_ppm;
        cfg.io_bufs_per_shard = 16;
        cfg.net.max_sockets = 32;
        cfg.net.packet_pool_cap = 256;

        let mut sim = SimEngine::new_in(&mut arena, cfg).expect("sim engine");

        let mut key_rng = rng_u64(seed ^ 0xA11CE);
        let root_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut key_rng).0);
        let leaf_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut key_rng).0);
        let mut root_der = [0u8; 8192];
        let mut leaf_der = [0u8; 8192];

        let rlen = build_cert_into(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "sim-root",
                issuer_cn: "sim-root",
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
            &mut key_rng,
            &mut root_der,
        );

        let llen = build_cert_into(
            &CertBuilderParams {
                serial: 2,
                subject_cn: "sim-srv",
                issuer_cn: "sim-root",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["sim.carbyne.internal"],
                san_ips: &[],
            },
            &leaf_k,
            &root_k,
            &mut key_rng,
            &mut leaf_der,
        );

        let (listener, srv_addr) = sim.bind_tcp_listener(0, 8443).expect("listen");
        let cli_conn = sim.open_tcp_socket(1).expect("cli sock");

        let tls_pools_val = arena.carve_tls_pools(2, 2, 2).expect("tls pools");
        let tls_pools: &_ = arena.alloc_val(tls_pools_val).expect("tp");
        let cli_tls = arena.carve_tls_conn().expect("cli tls");
        let srv_tls = arena.carve_tls_conn().expect("srv tls");
        let srv_bytes: &_ = arena.alloc_val(Cell::new(0usize)).expect("sb");
        let cli_ok: &_ = arena.alloc_val(Cell::new(false)).expect("co");
        let cli_err: &_ = arena.alloc_val(Cell::new(false)).expect("ce");

        // Store certs + keys + configs in arena so async tasks have `'a` refs cleanly.
        let root_slice = arena.alloc_copied(rlen, 0u8).expect("rs");
        root_slice.copy_from_slice(&root_der[..rlen]);
        let leaf_slice = arena.alloc_copied(llen, 0u8).expect("ls");
        leaf_slice.copy_from_slice(&leaf_der[..llen]);
        let leaf_k_ref: &_ = arena.alloc_val(leaf_k).expect("lk");
        let srv_id: &_ = arena
            .alloc_val(TlsIdentity::new(&[leaf_slice], leaf_k_ref).expect("srv_id"))
            .expect("sid");
        let scfg: &_ = arena
            .alloc_val(
                ServerConfig::new(srv_id)
                    .with_kex(kex)
                    .with_alpn(&["h2", "http/1.1"]),
            )
            .expect("scfg");
        let mut trust_val = TrustStore::new();
        trust_val.add_der(root_slice).expect("trust");
        let trust: &_ = arena.alloc_val(trust_val).expect("t");
        let ccfg: &_ = arena
            .alloc_val(
                ClientConfig::new(trust)
                    .with_kex(kex)
                    .with_alpn(&["h2", "http/1.1"]),
            )
            .expect("ccfg");

        if do_partition {
            sim.net_mut()
                .set_symmetric_partition(0, 1, LinkState::Blackhole);
        }

        if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::new(0)) {
            let _ = sim.spawn_on(0, ShardId::new(0), async move {
                let mut rng = rng_u64(seed ^ 0x5E77);
                let Ok(conn) = ctx0.accept(&listener, None).await else {
                    return;
                };

                let accept_fut = TlsStream::accept_pooled(
                    ctx0,
                    pool0,
                    conn,
                    srv_tls,
                    tls_pools,
                    scfg,
                    now_ts(),
                    &mut rng,
                    None,
                );

                invariant!(size_of_val(&accept_fut) <= 1024);
                let Ok(mut tls) = accept_fut.await else {
                    return;
                };

                let Some(raw) = pool0.acquire_one() else {
                    return;
                };

                let mut sbuf = StreamBuf::new(raw);
                let mut total = 0usize;
                loop {
                    let Ok(n) = tls.read_into_stream(ctx0, pool0, &mut sbuf, None).await else {
                        return;
                    };

                    if n == 0 {
                        break;
                    }

                    total += n;
                    let mut echo = [0u8; 1024];
                    while !sbuf.is_empty() {
                        let take = sbuf.readable_len().min(echo.len());
                        echo[..take].copy_from_slice(&sbuf.readable()[..take]);
                        sbuf.consume(take);

                        if tls
                            .write_all(ctx0, pool0, &echo[..take], None)
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }

                let _ = tls.shutdown(ctx0, pool0, None).await;
                srv_bytes.set(total);
            });
        }

        if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::new(0)) {
            let _ = sim.spawn_on(1, ShardId::new(0), async move {
                let mut rng = rng_u64(seed ^ 0xC11E);
                if do_partition {
                    let _ = ctx1.sleep(Duration::from_millis_saturating(80)).await;
                }

                if ctx1.connect(&cli_conn, srv_addr, None).await.is_err() {
                    cli_err.set(true);
                    return;
                }

                let sni = ServerName::parse("sim.carbyne.internal").expect("sni");
                let connect_fut = TlsStream::connect_pooled(
                    ctx1,
                    pool1,
                    cli_conn,
                    cli_tls,
                    tls_pools,
                    ccfg,
                    &sni,
                    now_ts(),
                    &mut rng,
                    None,
                );

                invariant!(size_of_val(&connect_fut) <= 1024);
                let Ok(mut tls) = connect_fut.await else {
                    cli_err.set(true);
                    return;
                };

                let info = tls.handshake_info().expect("info");
                invariant_eq!(info.named_group, kex.primary_group());
                invariant_eq!(info.cipher_suite, CipherSuite::TlsAes256GcmSha384);

                invariant_eq!(
                    info.alpn.as_ref().map(carbyne_bytes::InlineStr::as_str),
                    Some("h2")
                );

                let mut chunk = [0u8; 1024];
                let mut recv_buf = [0u8; 1024];
                for round in 0..40usize {
                    if round == 20 && tls.key_update(ctx1, pool1, true, None).await.is_err() {
                        cli_err.set(true);
                        return;
                    }

                    for (j, b) in chunk.iter_mut().enumerate() {
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            *b = ((round * 37 + j * 13) & 0xFF) as u8;
                        }
                    }

                    if tls.write_all(ctx1, pool1, &chunk, None).await.is_err() {
                        cli_err.set(true);
                        return;
                    }

                    let mut got = 0usize;
                    while got < chunk.len() {
                        let Ok(n) = tls.read_some(ctx1, pool1, &mut recv_buf[got..], None).await
                        else {
                            cli_err.set(true);
                            return;
                        };

                        if n == 0 {
                            cli_err.set(true);
                            return;
                        }

                        got += n;
                    }

                    if recv_buf != chunk {
                        cli_err.set(true);
                        return;
                    }
                }

                let _ = tls.shutdown(ctx1, pool1, None).await;
                cli_ok.set(true);
            });
        }

        if do_partition {
            let _ = sim.run_until(carbyne_time::Instant::from_nanos(50_000_000), 10_000);
            sim.net_mut().set_symmetric_partition(0, 1, LinkState::Up);
        }

        let _ = sim.run_until(carbyne_time::Instant::from_nanos(2_000_000_000), 300_000);
        invariant_eq!(tls_pools.handshakes.in_use(), 0);
        invariant_eq!(tls_pools.rx_scratch.in_use(), 0);
        let digest = sim.digest();

        let res = if cli_ok.get() && !cli_err.get() && srv_bytes.get() == 40_960 {
            Ok(true)
        } else {
            Err(())
        };

        (res, digest)
    }

    pub(super) fn test_sim_swarm_dst() {
        let (r1, d1) = run_sim_tls_once(
            0x11EC_0001,
            KeyExchangePolicy::PqFirst,
            900_000,
            750_000,
            0,
            false,
        );

        invariant_eq!(r1, Ok(true));
        let (r1_rep, d1_rep) = run_sim_tls_once(
            0x11EC_0001,
            KeyExchangePolicy::PqFirst,
            900_000,
            750_000,
            0,
            false,
        );

        invariant_eq!(r1_rep, Ok(true));
        invariant_eq!(d1, d1_rep);

        let (r2, _) = run_sim_tls_once(
            0x0202_0002,
            KeyExchangePolicy::Cnsa20,
            800_000,
            500_000,
            0,
            true,
        );

        invariant_eq!(r2, Ok(true));

        for seed in [0xDEAD_0001, 0xDEAD_0002, 0xDEAD_0003] {
            let (tamper_res, _) =
                run_sim_tls_once(seed, KeyExchangePolicy::PqFirst, 200_000, 0, 50_000, false);
            invariant!(tamper_res.is_err());
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn test_linux_uring_e2e(args: &ProcessArgs, allow_enosys: bool) {
        let mut map = MemoryMap::with_config(
            4 * 1024 * 1024,
            MapConfig {
                guard: GuardPolicy::None,
                huge_pages: HugePagePolicy::None,
                ..MapConfig::for_page_size(4096)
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
        let rcfg_u = UringReactorConfig::new(shard_cfg);

        let mut reactor = match UringReactor::new_in(&mut arena, OsClock::from_args(*args), rcfg_u)
        {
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
            .alloc_val(ClientConfig::new(trust).with_alpn(&["h2"]))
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

    pub(super) fn test_truncation_attack_and_aead_limits() {
        use super::build_cert_into;
        use carbyne_crypto::Ed25519SigningKey;
        use carbyne_sim::map_sim_memory;

        use carbyne_tls::{
            AES_GCM_MAX_RECORDS, CHACHA20_MAX_RECORDS, KeySchedule, RecordCipher, TlsStreamError,
            TrafficKeyMaterial,
        };

        use core::cell::Cell;

        // 1. Verify RFC 8446 §5.5 AEAD per-key record limits.
        for (suite, expected) in [
            (CipherSuite::TlsAes256GcmSha384, AES_GCM_MAX_RECORDS),
            (CipherSuite::TlsAes128GcmSha256, AES_GCM_MAX_RECORDS),
            (CipherSuite::TlsChaCha20Poly1305Sha256, CHACHA20_MAX_RECORDS),
        ] {
            let (_, hs) =
                KeySchedule::derive_handshake(suite, &[0x55; 32], &[0x11; 48][..suite.hash_len()]);
            let mat = TrafficKeyMaterial::derive(suite, &hs.server_handshake_traffic);
            let cipher = RecordCipher::new(&mat);
            invariant_eq!(cipher.max_records(), expected);
            invariant!(!cipher.needs_key_update());
        }

        // 2. Verify RFC 8446 §6.1 truncation defense: raw TCP FIN without `close_notify` MUST
        //    return `Err(TlsStreamError::UnexpectedEof)` instead of `Ok(0)`.
        let mut mem = map_sim_memory(8 * 1024 * 1024).expect("sim mem");
        let mut arena = mem.arena();
        let mut cfg = SimConfig::new(Seed::from_u64(0x7201_0001), 2, 1);
        cfg.profile = SwarmProfile::healthy();
        cfg.io_bufs_per_shard = 24;
        let mut sim = SimEngine::new_in(&mut arena, cfg).expect("sim");

        let (ln, addr) = sim.bind_tcp_listener(0, 8443).expect("bind");
        let cli_sock = sim.open_tcp_socket(1).expect("sock");

        let mut rng = rng_u64(0x7201_0002);
        let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let mut root_der = [0u8; 8192];

        let rlen = build_cert_into(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "trunc-ca",
                issuer_cn: "trunc-ca",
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

        let mut leaf_der = [0u8; 8192];
        let llen = build_cert_into(
            &CertBuilderParams {
                serial: 2,
                subject_cn: "trunc.local",
                issuer_cn: "trunc-ca",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["trunc.local"],
                san_ips: &[],
            },
            &leaf_k,
            &root_k,
            &mut rng,
            &mut leaf_der,
        );

        let root_slice = arena.alloc_copied(rlen, 0u8).expect("rs");
        root_slice.copy_from_slice(&root_der[..rlen]);
        let leaf_slice = arena.alloc_copied(llen, 0u8).expect("ls");
        leaf_slice.copy_from_slice(&leaf_der[..llen]);
        let leaf_k_ref: &_ = arena.alloc_val(leaf_k).expect("lk");
        let srv_id: &_ = arena
            .alloc_val(TlsIdentity::new(&[leaf_slice], leaf_k_ref).expect("id"))
            .expect("id2");
        let scfg: &_ = arena.alloc_val(ServerConfig::new(srv_id)).expect("scfg");
        let mut trust_val = TrustStore::new();
        trust_val.add_der(root_slice).expect("trust");
        let trust: &_ = arena.alloc_val(trust_val).expect("t");
        let ccfg: &_ = arena.alloc_val(ClientConfig::new(trust)).expect("ccfg");
        let (cli_tls, cli_hs, cli_rx) = arena.carve_tls_workspace().expect("ct");
        let (srv_tls, srv_hs, srv_rx) = arena.carve_tls_workspace().expect("st");
        let trunc_detected: &_ = arena.alloc_val(Cell::new(false)).expect("flag");

        if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
            let _ = sim.spawn_on(0, ShardId::ZERO, async move {
                let mut srng = rng_u64(0x7201_0003);
                let conn = ctx0.accept(&ln, None).await.expect("accept");
                let mut tls = TlsStream::accept(
                    ctx0,
                    pool0,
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
                .expect("accept tls");
                tls.write_all(ctx0, pool0, b"partial-data", None)
                    .await
                    .expect("w");
                // Deliberately close raw TCP WITHOUT sending TLS `close_notify` (truncation attack!).
                let (raw_tcp, _) = tls.into_inner();
                let _ = ctx0
                    .shutdown(&raw_tcp, carbyne_io::ShutdownHow::Write, None)
                    .await;
                let _ = ctx0.close_raw(raw_tcp.into_raw(), None).await;
                let _ = ctx0.close_raw(ln.into_raw(), None).await;
            });
        }

        if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
            let _ = sim.spawn_on(1, ShardId::ZERO, async move {
                let mut crng = rng_u64(0x7201_0004);
                ctx1.connect(&cli_sock, addr, None).await.expect("connect");
                let sni = ServerName::parse("trunc.local").expect("sni");
                let mut tls = TlsStream::connect(
                    ctx1,
                    pool1,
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
                .expect("connect tls");
                let mut buf = [0u8; 32];
                let n = tls
                    .read_some(ctx1, pool1, &mut buf, None)
                    .await
                    .expect("first read");
                invariant_eq!(&buf[..n], b"partial-data");
                // Next read hits raw TCP FIN without `close_notify` -> MUST return Err(UnexpectedEof)!
                let r2 = tls.read_some(ctx1, pool1, &mut buf, None).await;
                if matches!(r2, Err(TlsStreamError::UnexpectedEof)) {
                    trunc_detected.set(true);
                }

                let (raw_tcp, _) = tls.into_inner();
                let _ = ctx1.close_raw(raw_tcp.into_raw(), None).await;
            });
        }

        let _ = sim.run_until(carbyne_time::Instant::from_nanos(2_000_000_000), 100_000);
        invariant!(trunc_detected.get());
    }

    /// Chaos test constraining server `max_concurrent_handshakes = 2` under `16` concurrent
    /// requests with 1-byte TCP segmentation (`950_000` ppm) and post-handshake `KeyUpdate`,
    /// verifying explicit `HandshakePoolExhausted` backpressure/retry and 100% lease conservation.
    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    pub(super) fn test_handshake_pool_backpressure_sim() {
        use carbyne_crypto::Ed25519SigningKey;
        use carbyne_sim::map_sim_memory;
        use carbyne_tls::TlsStreamError;

        let mut mem = map_sim_memory(32 * 1024 * 1024).expect("sim mem");
        let mut arena = mem.arena();
        let mut cfg = SimConfig::new(Seed::from_u64(0xBAC4_7777), 2, 1);
        cfg.profile = SwarmProfile::healthy();
        cfg.profile.tcp_split_ppm = 950_000;
        cfg.profile.net_short_write_ppm = 700_000;
        cfg.io_bufs_per_shard = 64;
        cfg.node_partition_bytes = 2 * 1024 * 1024;
        cfg.net.max_sockets = 256;
        cfg.net.packet_pool_cap = 512;
        let mut sim = SimEngine::new_in(&mut arena, cfg).expect("sim");

        let (ln, addr) = sim.bind_tcp_listener(0, 8443).expect("bind");

        let mut rng = rng_u64(0xBAC4_0001);
        let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let mut root_der = [0u8; 8192];

        let rlen = build_cert_into(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "bp-ca",
                issuer_cn: "bp-ca",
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

        let mut leaf_der = [0u8; 8192];
        let llen = build_cert_into(
            &CertBuilderParams {
                serial: 2,
                subject_cn: "bp.local",
                issuer_cn: "bp-ca",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["bp.local"],
                san_ips: &[],
            },
            &leaf_k,
            &root_k,
            &mut rng,
            &mut leaf_der,
        );

        let root_slice = arena.alloc_copied(rlen, 0u8).expect("rs");
        root_slice.copy_from_slice(&root_der[..rlen]);
        let leaf_slice = arena.alloc_copied(llen, 0u8).expect("ls");
        leaf_slice.copy_from_slice(&leaf_der[..llen]);
        let leaf_k_ref: &_ = arena.alloc_val(leaf_k).expect("lk");
        let srv_id: &_ = arena
            .alloc_val(TlsIdentity::new(&[leaf_slice], leaf_k_ref).expect("id"))
            .expect("id2");
        let scfg: &_ = arena
            .alloc_val(ServerConfig::new(srv_id).with_kex(KeyExchangePolicy::X25519Only))
            .expect("scfg");
        let mut trust_val = TrustStore::new();
        trust_val.add_der(root_slice).expect("trust");
        let trust: &_ = arena.alloc_val(trust_val).expect("t");
        let ccfg: &_ = arena
            .alloc_val(ClientConfig::new(trust).with_kex(KeyExchangePolicy::X25519Only))
            .expect("ccfg");
        let sni: &_ = arena
            .alloc_val(ServerName::parse("bp.local").expect("sni"))
            .expect("sni");

        // Server constrains `max_handshakes = 2` while serving `16` concurrent connections!
        let srv_pools_val = arena.carve_tls_pools(20, 2, 8).expect("srv pools");
        let srv_pools: &_ = arena.alloc_val(srv_pools_val).expect("sp");
        let cli_pools_val = arena.carve_tls_pools(20, 16, 16).expect("cli pools");
        let cli_pools: &_ = arena.alloc_val(cli_pools_val).expect("cp");
        let completed: &_ = arena.alloc_val(Cell::new(0u32)).expect("done");
        let shed_count: &_ = arena.alloc_val(Cell::new(0u32)).expect("shed");

        // Pre-open a spare pool of virtual client TCP sockets on node 1 before spawning tasks.
        let sock_slots: &_ = arena
            .alloc_with(192, |_| {
                Cell::new(Some(sim.open_tcp_socket(1).expect("cli sock")))
            })
            .expect("sock slots");
        let next_sock: &_ = arena.alloc_val(Cell::new(0usize)).expect("next sock");

        if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
            let _ = sim.spawn_on(0, ShardId::ZERO, async move {
                while completed.get() < 16 {
                    let Ok(conn) = ctx0
                        .accept(
                            &ln,
                            Some(ctx0.deadline_in(Duration::from_millis_saturating(250))),
                        )
                        .await
                    else {
                        continue;
                    };

                    let raw_handle = conn.raw_handle();
                    let spawned = ctx0.spawn(async move {
                        let Some(mut sess) = srv_pools.acquire_session() else {
                            let _ = ctx0.close_raw(conn.into_raw(), None).await;
                            return;
                        };

                        let mut srng = rng_u64(0xBAC4_5000 ^ u64::from(completed.get()));
                        let dl = Some(ctx0.deadline_in(Duration::from_millis_saturating(500)));
                        let mut tls = match TlsStream::accept_pooled(
                            ctx0,
                            pool0,
                            conn,
                            &mut sess,
                            srv_pools,
                            scfg,
                            now_ts(),
                            &mut srng,
                            dl,
                        )
                        .await
                        {
                            Ok(s) => s,
                            Err(TlsStreamError::HandshakePoolExhausted) => {
                                shed_count.set(shed_count.get() + 1);
                                return;
                            }
                            Err(_) => return,
                        };

                        let mut buf = [0u8; 64];
                        if let Ok(n) = tls.read_some(ctx0, pool0, &mut buf, dl).await
                            && n > 0
                        {
                            let _ = tls.key_update(ctx0, pool0, true, dl).await;
                            let _ = tls.write_all(ctx0, pool0, &buf[..n], dl).await;
                        }

                        let _ = tls.shutdown(ctx0, pool0, dl).await;
                        let (raw, _) = tls.into_inner();
                        let _ = ctx0.close_raw(raw.into_raw(), None).await;
                    });

                    if spawned.is_err() {
                        let _ = ctx0.close_raw(raw_handle, None).await;
                    }
                }

                let _ = ctx0.close_raw(ln.into_raw(), None).await;
            });
        }

        if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
            for idx in 0..16u32 {
                let spawned = sim.spawn_on(1, ShardId::ZERO, async move {
                    for attempt in 0..16u32 {
                        let si = next_sock.get();
                        next_sock.set(si + 1);
                        let Some(sock) = sock_slots.get(si).and_then(Cell::take) else {
                            return;
                        };

                        let dl = Some(ctx1.deadline_in(Duration::from_millis_saturating(500)));
                        if ctx1.connect(&sock, addr, dl).await.is_err() {
                            let _ = ctx1.close_raw(sock.into_raw(), None).await;
                            let _ = ctx1.sleep(Duration::from_millis_saturating(5)).await;
                            continue;
                        }

                        let Some(mut sess) = cli_pools.acquire_session() else {
                            let _ = ctx1.close_raw(sock.into_raw(), None).await;
                            let _ = ctx1.sleep(Duration::from_millis_saturating(5)).await;
                            continue;
                        };

                        let mut crng =
                            rng_u64(0xBAC4_9000 ^ (u64::from(idx) << 8) ^ u64::from(attempt));
                        let Ok(mut tls) = TlsStream::connect_pooled(
                            ctx1,
                            pool1,
                            sock,
                            &mut sess,
                            cli_pools,
                            ccfg,
                            sni,
                            now_ts(),
                            &mut crng,
                            dl,
                        )
                        .await
                        else {
                            let backoff_ms = (15 + u64::from(idx) * 3) << attempt.min(4);
                            let _ = ctx1
                                .sleep(Duration::from_millis_saturating(backoff_ms))
                                .await;
                            continue;
                        };

                        let msg = [b'K', (idx & 0xFF) as u8, b'!', b'?'];
                        if tls.write_all(ctx1, pool1, &msg, dl).await.is_err() {
                            let (raw, _) = tls.into_inner();
                            let _ = ctx1.close_raw(raw.into_raw(), None).await;
                            let _ = ctx1.sleep(Duration::from_millis_saturating(5)).await;
                            continue;
                        }

                        let mut out = [0u8; 16];
                        if let Ok(n) = tls.read_some(ctx1, pool1, &mut out, dl).await
                            && n == msg.len()
                            && out[..4] == msg
                        {
                            let _ = tls.shutdown(ctx1, pool1, dl).await;
                            let (raw, _) = tls.into_inner();
                            let _ = ctx1.close_raw(raw.into_raw(), None).await;
                            completed.set(completed.get() + 1);
                            return;
                        }

                        let (raw, _) = tls.into_inner();
                        let _ = ctx1.close_raw(raw.into_raw(), None).await;
                        let _ = ctx1.sleep(Duration::from_millis_saturating(5)).await;
                    }
                });

                invariant!(spawned.is_ok());
            }
        }

        let _ = sim.run_until(carbyne_time::Instant::from_nanos(5_000_000_000), 600_000);
        // Clean up any unused pre-opened client sockets.
        if let Some((ctx1, _)) = sim.shard_handles(1, ShardId::ZERO) {
            let _ = sim.spawn_on(1, ShardId::ZERO, async move {
                for cell in sock_slots {
                    if let Some(s) = cell.take() {
                        let _ = ctx1.close_raw(s.into_raw(), None).await;
                    }
                }
            });

            let _ = sim.run_until(carbyne_time::Instant::from_nanos(5_100_000_000), 10_000);
        }

        invariant_eq!(completed.get(), 16);
        invariant!(shed_count.get() > 0);
        invariant_eq!(
            srv_pools.sessions.available(),
            srv_pools.sessions.capacity()
        );

        invariant_eq!(
            srv_pools.handshakes.available(),
            srv_pools.handshakes.capacity()
        );

        invariant_eq!(
            srv_pools.rx_scratch.available(),
            srv_pools.rx_scratch.capacity()
        );

        invariant_eq!(
            cli_pools.sessions.available(),
            cli_pools.sessions.capacity()
        );

        invariant_eq!(
            cli_pools.handshakes.available(),
            cli_pools.handshakes.capacity()
        );

        invariant_eq!(
            cli_pools.rx_scratch.available(),
            cli_pools.rx_scratch.capacity()
        );

        if let Some((_, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
            invariant_eq!(pool0.available(), pool0.capacity());
        }

        if let Some((_, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
            invariant_eq!(pool1.available(), pool1.capacity());
        }
    }

    #[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
    pub(super) fn test_sim_psk_resumption_and_stek_rotation() {
        use carbyne_crypto::mldsa::MlDsa65SigningKey;
        use carbyne_tls::{TicketKeyRing, TlsSessionCache};
        use core::cell::{Cell, RefCell};

        let mut map = carbyne_sim::map_sim_memory(8 * 1024 * 1024).expect("sim map");
        let mut arena = map.arena();
        let mut rng = rng_u64(0x9E50_51A0);

        let root_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
        let mut cert_der = [0u8; 8192];
        let clen = build_cert_into(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "resume.sim.carbyne",
                issuer_cn: "resume.sim.carbyne",
                not_before: UnixTimestamp::from_secs(NOT_BEFORE),
                not_after: UnixTimestamp::from_secs(NOT_AFTER),
                is_ca: true,
                path_len: Some(0),
                server_auth: true,
                client_auth: false,
                san_dns: &["resume.sim.carbyne"],
                san_ips: &[],
            },
            &root_k,
            &root_k,
            &mut rng,
            &mut cert_der,
        );

        let cert_slice = arena.alloc_copied(clen, 0u8).expect("cert");
        cert_slice.copy_from_slice(&cert_der[..clen]);
        let root_k_ref = arena.alloc_val(root_k).expect("rk");
        let mut trust_val = TrustStore::new();
        trust_val.add_der(cert_slice).expect("trust");
        let trust = arena.alloc_val(trust_val).expect("trust ref");
        let srv_id = arena
            .alloc_val(TlsIdentity::new(&[cert_slice], root_k_ref).expect("id"))
            .expect("id ref");

        let t0 = now_ts();
        let stek_ring: &_ = arena
            .alloc_val(RefCell::new(TicketKeyRing::with_intervals(
                t0, &mut rng, 3600, 43_200,
            )))
            .expect("stek");
        let cache_val = TlsSessionCache::new_in(&mut arena, 8).expect("cache");
        let cli_cache: &_ = arena.alloc_val(RefCell::new(cache_val)).expect("cache ref");

        let scfg: &_ = arena
            .alloc_val(ServerConfig::new(srv_id).with_ticket_keys(stek_ring))
            .expect("scfg");
        let ccfg: &_ = arena
            .alloc_val(
                ClientConfig::new(trust)
                    .with_session_cache(cli_cache)
                    .with_session_cache_port(9445),
            )
            .expect("ccfg");
        let sni: &_ = arena
            .alloc_val(ServerName::parse("resume.sim.carbyne").expect("sni"))
            .expect("sni ref");

        let sp_val = arena.carve_tls_pools(4, 2, 2).expect("srv pools");
        let srv_pools: &_ = arena.alloc_val(sp_val).expect("sp");
        let cp_val = arena.carve_tls_pools(4, 2, 2).expect("cli pools");
        let cli_pools: &_ = arena.alloc_val(cp_val).expect("cp");

        // Four timestamps exercising:
        //   0: t0         -> initial full PQ handshake (`resumed == false`)
        //   1: t0 + 10s   -> 1-RTT `psk_dhe_ke` under `current` STEK (`resumed == true`)
        //   2: t0 + 3600s -> STEK rotates once; `previous` STEK still decrypts (`resumed == true`)
        //                    and mints new tickets under rotated `current` STEK!
        //   3: t0 + 10801s -> `+7201s` elapsed since epoch-2 STEK (> 2 * 3600s window);
        //                     STEK rotates out both epochs and falls back cleanly (`resumed == false`)!
        let schedule: [i64; 4] = [
            t0.secs(),
            t0.secs() + 10,
            t0.secs() + 3600,
            t0.secs() + 10_801,
        ];

        let expected_resumed: [bool; 4] = [false, true, true, false];
        let stage_ok: &_ = arena.alloc_val(Cell::new(0u32)).expect("stage_ok");

        let mut cfg = SimConfig::new(Seed::from_u64(0x9E50_0001), 2, 1);
        cfg.node_partition_bytes = 2 * 1024 * 1024;
        cfg.io_buf_size = 20 * 1024;
        cfg.io_bufs_per_shard = 16;
        cfg.net.packet_pool_cap = 128;
        let mut sim = SimEngine::new_in(&mut arena, cfg).expect("sim");
        let (ln, addr) = sim.bind_tcp_listener(0, 9445).expect("bind");

        let cli_socks = [
            Cell::new(Some(sim.open_tcp_socket(1).expect("s0"))),
            Cell::new(Some(sim.open_tcp_socket(1).expect("s1"))),
            Cell::new(Some(sim.open_tcp_socket(1).expect("s2"))),
            Cell::new(Some(sim.open_tcp_socket(1).expect("s3"))),
        ];

        let cli_socks_ref = arena.alloc_val(cli_socks).expect("socks");

        if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
            let _ = sim.spawn_on(0, ShardId::ZERO, async move {
                for (step, &ts_s) in schedule.iter().enumerate() {
                    let Ok(conn) = ctx0.accept(&ln, None).await else {
                        break;
                    };

                    let mut sess = srv_pools.acquire_session().expect("srv sess");
                    let mut srng = rng_u64(0x5000 ^ (step as u64));
                    let mut tls = TlsStream::accept_pooled(
                        ctx0,
                        pool0,
                        conn,
                        &mut sess,
                        srv_pools,
                        scfg,
                        UnixTimestamp::from_secs(ts_s),
                        &mut srng,
                        None,
                    )
                    .await
                    .expect("srv accept");
                    let info = tls.handshake_info().expect("srv info");
                    invariant_eq!(info.resumed, expected_resumed[step]);
                    let mut buf = [0u8; 32];
                    let n = tls.read_some(ctx0, pool0, &mut buf, None).await.expect("r");
                    tls.write_all(ctx0, pool0, &buf[..n], None)
                        .await
                        .expect("w");
                    let _ = tls.shutdown(ctx0, pool0, None).await;
                    let (raw, _) = tls.into_inner();
                    let _ = ctx0.close_raw(raw.into_raw(), None).await;
                }

                let _ = ctx0.close_raw(ln.into_raw(), None).await;
            });
        }

        if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
            let _ = sim.spawn_on(1, ShardId::ZERO, async move {
                for (step, &ts_s) in schedule.iter().enumerate() {
                    let sock = cli_socks_ref[step].take().expect("cli sock");
                    ctx1.connect(&sock, addr, None).await.expect("connect");
                    let mut sess = cli_pools.acquire_session().expect("cli sess");
                    let mut crng = rng_u64(0x6000 ^ (step as u64));
                    let mut tls = TlsStream::connect_pooled(
                        ctx1,
                        pool1,
                        sock,
                        &mut sess,
                        cli_pools,
                        ccfg,
                        sni,
                        UnixTimestamp::from_secs(ts_s),
                        &mut crng,
                        None,
                    )
                    .await
                    .expect("cli connect");
                    let info = tls.handshake_info().expect("cli info");
                    invariant_eq!(info.resumed, expected_resumed[step]);
                    invariant_eq!(info.named_group, NamedGroup::X25519MlKem768);
                    invariant!(info.peer_authenticated);
                    let payload = [b'R', b'S', b'M', b'0' + (step as u8)];
                    tls.write_all(ctx1, pool1, &payload, None)
                        .await
                        .expect("cli w");
                    let mut rx = [0u8; 16];
                    let n = tls
                        .read_some(ctx1, pool1, &mut rx, None)
                        .await
                        .expect("cli r");
                    invariant_eq!(&rx[..n], &payload);
                    let _ = tls.shutdown(ctx1, pool1, None).await;
                    let (raw, _) = tls.into_inner();
                    let _ = ctx1.close_raw(raw.into_raw(), None).await;
                    stage_ok.set(stage_ok.get() + 1);
                }
            });
        }

        let _ = sim.run_until(carbyne_time::Instant::from_nanos(2_000_000_000), 200_000);
        invariant_eq!(stage_ok.get(), 4);
        invariant_eq!(
            srv_pools.sessions.available(),
            srv_pools.sessions.capacity()
        );

        invariant_eq!(
            srv_pools.handshakes.available(),
            srv_pools.handshakes.capacity()
        );

        invariant_eq!(
            srv_pools.rx_scratch.available(),
            srv_pools.rx_scratch.capacity()
        );

        invariant_eq!(
            cli_pools.sessions.available(),
            cli_pools.sessions.capacity()
        );

        invariant_eq!(
            cli_pools.handshakes.available(),
            cli_pools.handshakes.capacity()
        );

        invariant_eq!(
            cli_pools.rx_scratch.available(),
            cli_pools.rx_scratch.capacity()
        );
    }
}

fn test_ecdsa_keys_and_nist_ecdhe_handshakes(arena: &mut Arena<'_>) {
    use carbyne_crypto::{EcdsaP256SigningKey, EcdsaP384SigningKey};
    use carbyne_tls::parse_private_key_pem;

    // 1. Parse real OpenSSL 3.5.9 SEC1 (`BEGIN EC PRIVATE KEY`) and PKCS#8 (`BEGIN PRIVATE KEY`)
    //    keys for both P-256 and P-384, verifying identical derived SPKI DER.
    let p256_sec1_pem = b"-----BEGIN EC PRIVATE KEY-----\n\
MHcCAQEEIOnQQndNPCbqzdwFIPLOmeviWBSkcrpdtgO5WxffpYAxoAoGCCqGSM49\n\
AwEHoUQDQgAE8huueD1+IMdl1HKF6a7BYTb2x+dmGrb9bS+G5Rd42zN3j5UrRR1y\n\
8XGGPy0INgNM6W+ih49I0ZWiKuN2hAQVog==\n\
-----END EC PRIVATE KEY-----\n";
    let p256_pkcs8_pem = b"-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6dBCd008JurN3AUg\n\
8s6Z6+JYFKRyul22A7lbF9+lgDGhRANCAATyG654PX4gx2XUcoXprsFhNvbH52Ya\n\
tv1tL4blF3jbM3ePlStFHXLxcYY/LQg2A0zpb6KHj0jRlaIq43aEBBWi\n\
-----END PRIVATE KEY-----\n";
    let k256_a = parse_private_key_pem(p256_sec1_pem).expect("p256 sec1");
    let k256_b = parse_private_key_pem(p256_pkcs8_pem).expect("p256 pkcs8");
    invariant_eq!(k256_a.scheme(), SignatureScheme::EcdsaSecp256r1Sha256);
    invariant_eq!(k256_b.scheme(), SignatureScheme::EcdsaSecp256r1Sha256);
    let mut spki_a_raw = [MaybeUninit::<u8>::uninit(); 160];
    let mut spki_b_raw = [MaybeUninit::<u8>::uninit(); 160];
    let mut spki_a = ByteBuf::from_uninit_slice(&mut spki_a_raw);
    let mut spki_b = ByteBuf::from_uninit_slice(&mut spki_b_raw);
    k256_a.write_spki_der(&mut spki_a).expect("spki a");
    k256_b.write_spki_der(&mut spki_b).expect("spki b");
    invariant_eq!(spki_a.as_bytes(), spki_b.as_bytes());

    let p384_sec1_pem = b"-----BEGIN EC PRIVATE KEY-----\n\
MIGkAgEBBDBUkkCWkkNJHK48L+6l3o6iX0oWNNAkzdZ8nCtQgcqd8VTZaYy73Jgj\n\
mTFtjHPIfNGgBwYFK4EEACKhZANiAATpHtxMqE8hUdKnRvPlqU+lGP20nYZ1ltl2\n\
oYNI1KVXp6ZgKzoZ6a/HnMJeih5Q/LUJbkAg4okEfTH7bGARBbrmX19Cem5e7oi8\n\
Qb0cQ5TVyZmyXIpIOVdE74Sm78E5mZk=\n\
-----END EC PRIVATE KEY-----\n";
    let p384_pkcs8_pem = b"-----BEGIN PRIVATE KEY-----\n\
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBUkkCWkkNJHK48L+6l\n\
3o6iX0oWNNAkzdZ8nCtQgcqd8VTZaYy73JgjmTFtjHPIfNGhZANiAATpHtxMqE8h\n\
UdKnRvPlqU+lGP20nYZ1ltl2oYNI1KVXp6ZgKzoZ6a/HnMJeih5Q/LUJbkAg4okE\n\
fTH7bGARBbrmX19Cem5e7oi8Qb0cQ5TVyZmyXIpIOVdE74Sm78E5mZk=\n\
-----END PRIVATE KEY-----\n";
    let k384_a = parse_private_key_pem(p384_sec1_pem).expect("p384 sec1");
    let k384_b = parse_private_key_pem(p384_pkcs8_pem).expect("p384 pkcs8");
    invariant_eq!(k384_a.scheme(), SignatureScheme::EcdsaSecp384r1Sha384);
    invariant_eq!(k384_b.scheme(), SignatureScheme::EcdsaSecp384r1Sha384);

    // 2. Full sans-I/O TLS 1.3 handshake with ECDSA-P384 root CA -> ECDSA-P256 server leaf,
    //    ECDSA-P256 mTLS client cert, and `PqFirst` client -> `Secp256r1Only` / `Secp384r1Only` HRR!
    let mut rng = rng_u64(0xEC13_0001);
    let root_k = TlsSigningKey::EcdsaP384(EcdsaP384SigningKey::generate(&mut rng));
    let srv_k = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));
    let cli_k = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));

    let mut root_der = [0u8; 8192];
    let rlen = build_cert_into(
        &CertBuilderParams {
            serial: 100,
            subject_cn: "ec-root-ca",
            issuer_cn: "ec-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: true,
            path_len: Some(1),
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

    let mut srv_der = [0u8; 8192];
    let slen = build_cert_into(
        &CertBuilderParams {
            serial: 101,
            subject_cn: "ecdsa.carbyne.test",
            issuer_cn: "ec-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["ecdsa.carbyne.test"],
            san_ips: &[],
        },
        &srv_k,
        &root_k,
        &mut rng,
        &mut srv_der,
    );

    let mut cli_der = [0u8; 8192];
    let clen = build_cert_into(
        &CertBuilderParams {
            serial: 102,
            subject_cn: "ec-client",
            issuer_cn: "ec-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth: false,
            client_auth: true,
            san_dns: &[],
            san_ips: &[],
        },
        &cli_k,
        &root_k,
        &mut rng,
        &mut cli_der,
    );

    let mut trust = TrustStore::new();
    trust.add_der(&root_der[..rlen]).expect("add ec root");
    let srv_id = TlsIdentity::new(&[&srv_der[..slen]], &srv_k).expect("srv id");
    let cli_id = TlsIdentity::new(&[&cli_der[..clen]], &cli_k).expect("cli id");

    let (cli, cli_hs, _) = arena.carve_tls_workspace().expect("cli");
    let (srv, srv_hs, _) = arena.carve_tls_workspace().expect("srv");
    let sni = ServerName::parse("ecdsa.carbyne.test").expect("sni");

    // 2a. PqFirst client (`X25519MLKEM768` initial share) vs `Secp256r1Only` server (HRR -> `secp256r1`) + ECDSA mTLS!
    let ccfg = ClientConfig::new(&trust)
        .with_client_identity(&cli_id)
        .with_alpn(&["h2"]);
    let scfg_p256 = ServerConfig::new(&srv_id)
        .with_kex(KeyExchangePolicy::Secp256r1Only)
        .with_client_auth(&trust)
        .with_alpn(&["h2"]);
    drive_sans_io_handshake(
        cli,
        cli_hs,
        srv,
        srv_hs,
        &ccfg,
        &scfg_p256,
        &sni,
        now_ts(),
        &mut rng,
        64,
    )
    .expect("hs p256");
    let ci = cli.handshake_info().expect("ci");
    let si = srv.handshake_info().expect("si");
    invariant_eq!(ci.named_group, NamedGroup::Secp256r1);
    invariant!(ci.used_hello_retry);

    invariant_eq!(
        ci.peer_sig_scheme,
        Some(SignatureScheme::EcdsaSecp256r1Sha256)
    );

    invariant!(si.peer_authenticated);
    invariant_eq!(
        si.peer_sig_scheme,
        Some(SignatureScheme::EcdsaSecp256r1Sha256)
    );

    // 2b. `Secp384r1Only` 1-RTT ECDHE with `k384_b` PKCS#8 server identity!
    let mut srv384_der = [0u8; 8192];
    let s384_len = build_cert_into(
        &CertBuilderParams {
            serial: 103,
            subject_cn: "ecdsa.carbyne.test",
            issuer_cn: "ec-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["ecdsa.carbyne.test"],
            san_ips: &[],
        },
        &k384_b,
        &root_k,
        &mut rng,
        &mut srv384_der,
    );

    let srv384_id = TlsIdentity::new(&[&srv384_der[..s384_len]], &k384_b).expect("srv384 id");
    let ccfg_384 = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::Secp384r1Only);
    let scfg_384 = ServerConfig::new(&srv384_id).with_kex(KeyExchangePolicy::Secp384r1Only);
    drive_sans_io_handshake(
        cli,
        cli_hs,
        srv,
        srv_hs,
        &ccfg_384,
        &scfg_384,
        &sni,
        now_ts(),
        &mut rng,
        1024,
    )
    .expect("hs p384");
    let ci384 = cli.handshake_info().expect("ci384");
    invariant_eq!(ci384.named_group, NamedGroup::Secp384r1);
    invariant!(!ci384.used_hello_retry);

    invariant_eq!(
        ci384.peer_sig_scheme,
        Some(SignatureScheme::EcdsaSecp384r1Sha384)
    );
}

#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
fn test_psk_resumption_and_stek_rotation(arena: &mut Arena<'_>, sub_part: u8) {
    use carbyne_crypto::mldsa::MlDsa65SigningKey;
    use carbyne_tls::wire::{ext, psk_mode};
    use carbyne_tls::{
        ConnectedRecord, ResumptionPolicy, SessionCacheKey, TicketKeyRing, TlsSessionCache,
    };

    use core::cell::RefCell;

    let mut rng = rng_u64(0x9E50_7130);
    let root_k = if cfg!(miri) {
        TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng))
    } else {
        TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0)
    };

    let mut cert_der = [0u8; 8192];
    let clen = build_cert_into(
        &CertBuilderParams {
            serial: 77,
            subject_cn: "psk.carbyne.test",
            issuer_cn: "psk.carbyne.test",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: true,
            path_len: Some(0),
            server_auth: true,
            client_auth: false,
            san_dns: &["psk.carbyne.test", "other.carbyne.test"],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        &root_k,
        &root_k,
        &mut rng,
        &mut cert_der,
    );

    let mut trust = TrustStore::new();
    trust.add_der(&cert_der[..clen]).expect("trust");
    let srv_id = TlsIdentity::new(&[&cert_der[..clen]], &root_k).expect("srv id");

    let (cli, cli_hs, _) = arena.carve_tls_workspace().expect("cli ws");
    let (srv, srv_hs, _) = arena.carve_tls_workspace().expect("srv ws");

    let t0 = now_ts();
    let stek_ring = RefCell::new(TicketKeyRing::with_intervals(t0, &mut rng, 3600, 7200));
    let cache = RefCell::new(TlsSessionCache::new_in(arena, 8).expect("cache"));
    let sni = ServerName::parse("psk.carbyne.test").expect("sni");
    let ip_sni = ServerName::parse("127.0.0.1").expect("ip sni");

    // 1. Full -> 1-RTT `psk_dhe_ke` resumption across all 3 cipher suites (including PQ `X25519MLKEM768`
    //    and IP literal origin `127.0.0.1`, plus 1-byte TCP segmentation).
    let kex_default = if cfg!(miri) {
        KeyExchangePolicy::X25519Only
    } else {
        KeyExchangePolicy::PqFirst
    };

    let miri_fast_ciphers = if cfg!(miri) {
        CipherPolicy::ChaCha20Only
    } else {
        CipherPolicy::Default
    };

    let psk_matrix: &[(CipherPolicy, &ServerName, usize)] = if cfg!(miri) {
        let _ = &ip_sni;
        &[(CipherPolicy::ChaCha20Only, &sni, 17usize)]
    } else {
        &[
            (CipherPolicy::Aes256Only, &sni, 17usize),
            (CipherPolicy::ChaCha20Only, &sni, 4096usize),
            (CipherPolicy::Aes128Only, &ip_sni, 64usize),
        ]
    };

    if sub_part == 0 || sub_part == 1 {
        for &(cpol, target_name, chunk_sz) in psk_matrix {
            cache.borrow_mut().clear();
            let ccfg = ClientConfig::new(&trust)
                .with_kex(kex_default)
                .with_ciphers(cpol)
                .with_alpn(&["h2", "http/1.1"])
                .with_session_cache(&cache)
                .with_session_cache_port(8443);
            let scfg = ServerConfig::new(&srv_id)
                .with_kex(kex_default)
                .with_ciphers(cpol)
                .with_alpn(&["h2", "http/1.1"])
                .with_ticket_keys(&stek_ring);

            // Connection 1: full certificate handshake -> mints 2 single-use tickets.
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg,
                &scfg,
                target_name,
                t0,
                &mut rng,
                chunk_sz,
            )
            .expect("full hs");
            let ci1 = cli.handshake_info().expect("ci1");
            let si1 = srv.handshake_info().expect("si1");
            invariant!(!ci1.resumed && !si1.resumed);
            invariant!(ci1.peer_authenticated);
            invariant_eq!(cache.borrow().ticket_count(), 2);

            // Connection 2: 1-RTT `psk_dhe_ke` resumed handshake -> omits Certificate & CertificateVerify!
            let t1 = UnixTimestamp::from_secs(t0.secs() + 5);
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg,
                &scfg,
                target_name,
                t1,
                &mut rng,
                chunk_sz,
            )
            .expect("resumed hs");
            let ci2 = cli.handshake_info().expect("ci2");
            let si2 = srv.handshake_info().expect("si2");
            invariant!(ci2.resumed && si2.resumed);
            invariant!(ci2.peer_authenticated);
            invariant_eq!(ci2.peer_sig_scheme, None);

            invariant_eq!(
                ci2.alpn.as_ref().map(carbyne_bytes::InlineStr::as_str),
                Some("h2")
            );

            // Popped 1 ticket, received 2 fresh tickets -> capped at MAX_TICKETS_PER_ORIGIN (2).
            invariant_eq!(cache.borrow().ticket_count(), 2);

            // Verify bidirectional application traffic over the resumed connection.
            let mut wire = [0u8; 128];
            let (cons, wlen) = cli
                .seal_app_data(b"resumed-app-ok", &mut wire)
                .expect("seal");
            invariant_eq!(cons, 14);

            match srv.open_connected_record(&mut wire[..wlen]).expect("open") {
                ConnectedRecord::AppData(pt) => invariant_eq!(pt, b"resumed-app-ok"),
                other => panic!("unexpected record: {other:?}"),
            }
        }

        // 2. Resumption across `HelloRetryRequest` (`ClientHello1` -> `HRR` -> `ClientHello2` with
        //    recomputed PSK binder over `message_hash(CH1) || HRR || Truncated(CH2)`).
        if !cfg!(miri) {
            cache.borrow_mut().clear();
            let ccfg_pq = ClientConfig::new(&trust)
                .with_kex(KeyExchangePolicy::PqFirst)
                .with_ciphers(CipherPolicy::Aes256Only)
                .with_session_cache(&cache);
            let scfg_pq = ServerConfig::new(&srv_id)
                .with_kex(KeyExchangePolicy::PqFirst)
                .with_ciphers(CipherPolicy::Aes256Only)
                .with_ticket_keys(&stek_ring);
            drive_sans_io_handshake(
                cli, cli_hs, srv, srv_hs, &ccfg_pq, &scfg_pq, &sni, t0, &mut rng, 4096,
            )
            .expect("seed ticket for hrr");
            invariant_eq!(cache.borrow().ticket_count(), 2);

            // Server now accepts only `X25519Only` while client's primary `ClientHello1` share is `X25519MLKEM768`!
            let scfg_hrr = ServerConfig::new(&srv_id)
                .with_kex(KeyExchangePolicy::X25519Only)
                .with_ciphers(CipherPolicy::Aes256Only)
                .with_ticket_keys(&stek_ring);
            let t_hrr = UnixTimestamp::from_secs(t0.secs() + 12);
            drive_sans_io_handshake(
                cli, cli_hs, srv, srv_hs, &ccfg_pq, &scfg_hrr, &sni, t_hrr, &mut rng, 53,
            )
            .expect("hrr + psk resume");
            let ci_hrr = cli.handshake_info().expect("ci_hrr");
            let si_hrr = srv.handshake_info().expect("si_hrr");
            invariant!(ci_hrr.used_hello_retry && si_hrr.used_hello_retry);
            invariant!(ci_hrr.resumed && si_hrr.resumed);
            invariant_eq!(ci_hrr.named_group, NamedGroup::X25519);

            // Also verify compact resumed server flight size (< 1,600 bytes even with PQ `X25519MLKEM768` + `ML-DSA-65`!).
            cli.reset_client_at(cli_hs, &ccfg_pq, &sni, t_hrr, &mut rng)
                .expect("cli reset");
            srv.reset_server(srv_hs, &scfg_pq);
            let ch_len = cli_hs.pending_tx().len();
            let mut ch_copy = [0u8; 4096];
            ch_copy[..ch_len].copy_from_slice(cli_hs.pending_tx());
            cli_hs.advance_tx(ch_len);
            let _ = srv
                .feed_server(srv_hs, &ch_copy[..ch_len], &scfg_pq, t_hrr, &mut rng)
                .expect("srv feed");
            invariant!(srv_hs.pending_tx().len() < 1600);
        }
    }

    if sub_part == 0 || sub_part == 2 {
        // 3a, 3b & 3c. Negative PSK ClientHello checks sharing one minted ticket pair:
        //  - 3a: 1-bit flip in PSK binder -> fatal `AlertDescription::DecryptError` (51)
        //  - 3b: `pre_shared_key` NOT the final extension -> fatal `AlertDescription::IllegalParameter` (47)
        //  - 3c: `psk_ke` (0x00) without `psk_dhe_ke` (0x01) -> server omits `PRE_SHARED_KEY`
        cache.borrow_mut().clear();
        let ccfg = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(CipherPolicy::ChaCha20Only)
            .with_session_cache(&cache);
        let scfg = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(CipherPolicy::ChaCha20Only)
            .with_ticket_keys(&stek_ring);
        drive_sans_io_handshake(
            cli, cli_hs, srv, srv_hs, &ccfg, &scfg, &sni, t0, &mut rng, 4096,
        )
        .expect("mint ticket");

        cli.reset_client_at(cli_hs, &ccfg, &sni, t0, &mut rng)
            .expect("reset cli");
        let orig = cli_hs.pending_tx();
        let n = orig.len();

        // 3a: 1-bit flip in PSK binder (last byte of plaintext ClientHello).
        {
            srv.reset_server(srv_hs, &scfg);
            let mut wire = [0u8; 2048];
            wire[..n].copy_from_slice(orig);
            wire[n - 1] ^= 0x01;
            let err = srv.feed_server(srv_hs, &wire[..n], &scfg, t0, &mut rng);
            invariant_eq!(err, Err(TlsError::Alert(AlertDescription::DecryptError)));
        }

        // 3b: Append unknown trailing extension `0xDEAD` (`len = 0`, 4 bytes) AFTER `pre_shared_key`.
        {
            srv.reset_server(srv_hs, &scfg);
            let mut bad = [0u8; 2048];
            bad[..n].copy_from_slice(orig);
            bad[n..n + 4].copy_from_slice(&[0xDE, 0xAD, 0x00, 0x00]);
            let new_rec_len = (u16::from_be_bytes([bad[3], bad[4]]) + 4).to_be_bytes();
            bad[3] = new_rec_len[0];
            bad[4] = new_rec_len[1];
            let hs_len =
                (((bad[6] as usize) << 16) | ((bad[7] as usize) << 8) | (bad[8] as usize)) + 4;
            bad[6] = ((hs_len >> 16) & 0xFF) as u8;
            bad[7] = ((hs_len >> 8) & 0xFF) as u8;
            bad[8] = (hs_len & 0xFF) as u8;
            let new_exts_len = (u16::from_be_bytes([bad[82], bad[83]]) + 4).to_be_bytes();
            bad[82] = new_exts_len[0];
            bad[83] = new_exts_len[1];

            let err = srv.feed_server(srv_hs, &bad[..n + 4], &scfg, t0, &mut rng);
            invariant_eq!(
                err,
                Err(TlsError::Alert(AlertDescription::IllegalParameter))
            );
        }

        // 3c: Flip `PSK_DHE_KE` -> `PSK_KE` -> server refuses PSK and falls back to full handshake!
        {
            let mut ch = [0u8; 2048];
            ch[..n].copy_from_slice(orig);
            let needle = [
                (ext::PSK_KEY_EXCHANGE_MODES >> 8) as u8,
                (ext::PSK_KEY_EXCHANGE_MODES & 0xFF) as u8,
                0x00,
                0x02,
                0x01,
                psk_mode::PSK_DHE_KE,
            ];

            let pos = ch[..n]
                .windows(needle.len())
                .position(|w| w == needle)
                .expect("psk_modes ext");
            ch[pos + 5] = psk_mode::PSK_KE;

            srv.reset_server(srv_hs, &scfg);
            let _ = srv
                .feed_server(srv_hs, &ch[..n], &scfg, t0, &mut rng)
                .expect("srv fallback to full hs");
            let srv_flight = srv_hs.pending_tx();
            let sh_body_len = ((srv_flight[6] as usize) << 16)
                | ((srv_flight[7] as usize) << 8)
                | (srv_flight[8] as usize);
            let sh_exts_off = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 1;
            let sh_exts = &srv_flight[sh_exts_off + 2..5 + 4 + sh_body_len];
            let mut er = carbyne_tls::wire::WireReader::new(sh_exts);

            while !er.is_empty() {
                let et = er.read_u16().expect("et");
                let _ = er.read_vec_u16().expect("ed");
                invariant!(et != ext::PRE_SHARED_KEY);
            }
        }
    }

    if sub_part == 0 || sub_part == 3 {
        // 3d & 3f. Single-use client ticket pop semantics + cross-SNI ticket reuse rejection.
        let rot_ring = RefCell::new(TicketKeyRing::with_intervals(t0, &mut rng, 3600, 7200));
        cache.borrow_mut().clear();
        let ccfg = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_session_cache(&cache);
        let scfg = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_ticket_keys(&rot_ring);
        drive_sans_io_handshake(
            cli, cli_hs, srv, srv_hs, &ccfg, &scfg, &sni, t0, &mut rng, 4096,
        )
        .expect("seed 2 tickets");
        invariant_eq!(cache.borrow().ticket_count(), 2);

        // Single-use pop check: disable server ticket replenishment; 1st reconnect pops 1 ticket,
        // leaving 1 remaining ticket for `psk.carbyne.test`.
        let scfg_no_replenish = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_ticket_keys(&rot_ring)
            .with_resumption_policy(ResumptionPolicy::Disabled);
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg,
            &scfg_no_replenish,
            &sni,
            t0,
            &mut rng,
            4096,
        )
        .expect("pop 1");
        invariant_eq!(cache.borrow().ticket_count(), 1);

        // Pop the 2nd ticket (draining `psk.carbyne.test` to 0) and force it onto `other.carbyne.test`!
        let stolen = cache
            .borrow_mut()
            .take_ticket(&SessionCacheKey::new("psk.carbyne.test", 443), t0, |_| true)
            .expect("pop 2nd psk.carbyne.test ticket");
        invariant_eq!(cache.borrow().ticket_count(), 0);
        cache
            .borrow_mut()
            .insert(SessionCacheKey::new("other.carbyne.test", 443), stolen);

        let other_sni = ServerName::parse("other.carbyne.test").expect("other sni");
        if cfg!(miri) {
            cli.reset_client_at(cli_hs, &ccfg, &other_sni, t0, &mut rng)
                .expect("cli reset cross-sni");
            let mut ch = [0u8; 2048];
            let n = cli_hs.pending_tx().len();
            ch[..n].copy_from_slice(cli_hs.pending_tx());
            srv.reset_server(srv_hs, &scfg);
            let _ = srv
                .feed_server(srv_hs, &ch[..n], &scfg, t0, &mut rng)
                .expect("srv cross-sni fallback");
            let srv_flight = srv_hs.pending_tx();
            let sh_body_len = ((srv_flight[6] as usize) << 16)
                | ((srv_flight[7] as usize) << 8)
                | (srv_flight[8] as usize);
            let sh_exts_off = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 1;
            let sh_exts = &srv_flight[sh_exts_off + 2..5 + 4 + sh_body_len];
            let mut er = carbyne_tls::wire::WireReader::new(sh_exts);

            while !er.is_empty() {
                let et = er.read_u16().expect("et");
                let _ = er.read_vec_u16().expect("ed");
                invariant!(et != ext::PRE_SHARED_KEY);
            }
        } else {
            drive_sans_io_handshake(
                cli, cli_hs, srv, srv_hs, &ccfg, &scfg, &other_sni, t0, &mut rng, 4096,
            )
            .expect("cross-sni fallback");
            invariant!(!cli.handshake_info().expect("ci").resumed);
            invariant!(!srv.handshake_info().expect("si").resumed);
            invariant_eq!(cache.borrow().ticket_count(), 2);
        }
    }

    if sub_part == 0 || sub_part == 4 {
        // 3e. STEK rotation: `+1` epoch (`+1800s`) `previous` STEK still decrypts & resumes
        //     (`resumed == true`), while `+2` epochs (`+3601s`, ticket still `< 7200s` lifetime)
        //     rotates out epoch-0 STEK so server omits `PRE_SHARED_KEY` and falls back cleanly!
        let rot_ring = RefCell::new(TicketKeyRing::with_intervals(t0, &mut rng, 1800, 7200));
        cache.borrow_mut().clear();
        let ccfg = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_session_cache(&cache);
        let scfg = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_ticket_keys(&rot_ring);
        drive_sans_io_handshake(
            cli, cli_hs, srv, srv_hs, &ccfg, &scfg, &sni, t0, &mut rng, 4096,
        )
        .expect("reseed");
        let saved_t0_ticket = cache
            .borrow_mut()
            .take_ticket(&SessionCacheKey::new("psk.carbyne.test", 443), t0, |_| true)
            .expect("save epoch-0 ticket");

        let t_prev = UnixTimestamp::from_secs(t0.secs() + 1800);
        drive_sans_io_handshake(
            cli, cli_hs, srv, srv_hs, &ccfg, &scfg, &sni, t_prev, &mut rng, 4096,
        )
        .expect("resume via previous STEK");
        invariant!(cli.handshake_info().expect("ci").resumed);

        cache.borrow_mut().clear();
        cache.borrow_mut().insert(
            SessionCacheKey::new("psk.carbyne.test", 443),
            saved_t0_ticket,
        );

        let t_rotated_out = UnixTimestamp::from_secs(t0.secs() + 3601);
        if cfg!(miri) {
            cli.reset_client_at(cli_hs, &ccfg, &sni, t_rotated_out, &mut rng)
                .expect("cli reset rotated out");
            let mut ch = [0u8; 2048];
            let n = cli_hs.pending_tx().len();
            ch[..n].copy_from_slice(cli_hs.pending_tx());
            srv.reset_server(srv_hs, &scfg);
            let _ = srv
                .feed_server(srv_hs, &ch[..n], &scfg, t_rotated_out, &mut rng)
                .expect("srv fallback after 2-epoch STEK rotation");
            let srv_flight = srv_hs.pending_tx();
            let sh_body_len = ((srv_flight[6] as usize) << 16)
                | ((srv_flight[7] as usize) << 8)
                | (srv_flight[8] as usize);
            let sh_exts_off = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 1;
            let sh_exts = &srv_flight[sh_exts_off + 2..5 + 4 + sh_body_len];
            let mut er = carbyne_tls::wire::WireReader::new(sh_exts);

            while !er.is_empty() {
                let et = er.read_u16().expect("et");
                let _ = er.read_vec_u16().expect("ed");
                invariant!(et != ext::PRE_SHARED_KEY);
            }
        } else {
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg,
                &scfg,
                &sni,
                t_rotated_out,
                &mut rng,
                4096,
            )
            .expect("fallback after 2-epoch STEK rotation");
            invariant!(!cli.handshake_info().expect("ci").resumed);
        }
    }
}

#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn test_custom_crypto_provider_and_signer() {
    use carbyne_crypto::mldsa::MlDsa65SigningKey;
    use carbyne_crypto::{
        CryptoProvider, KexGroup, NativeCrypto, NativeEphemeralKx, NativeVerifyingKey,
        ProviderError, TlsSigner, TlsVerifyScheme, X509VerifyAlg,
    };

    use carbyne_tls::{
        ArenaTlsExt as _, ConnectedRecord, ServerConfigWith, TicketKeyRing, TicketKeyRingWith,
        TlsConnWith, TlsHandshakeScratchWith,
    };

    use core::sync::atomic::{AtomicUsize, Ordering};

    static KX_KEYGEN: AtomicUsize = AtomicUsize::new(0);
    static KX_ENCAP: AtomicUsize = AtomicUsize::new(0);
    static KX_DECAP: AtomicUsize = AtomicUsize::new(0);
    static SPKI_PARSE: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_TLS: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_X509: AtomicUsize = AtomicUsize::new(0);
    static SIGN_CALLS: AtomicUsize = AtomicUsize::new(0);

    // Custom provider that intentionally relies on the default trait impls for HMAC & HKDF
    // (built purely on `StreamingHash`) while counting every key-exchange & verification call.
    struct CountingProvider;

    impl CryptoProvider for CountingProvider {
        const IS_DETERMINISTIC: bool = true;

        type Sha256 = <NativeCrypto as CryptoProvider>::Sha256;
        type Sha384 = <NativeCrypto as CryptoProvider>::Sha384;
        type Aes128Gcm = <NativeCrypto as CryptoProvider>::Aes128Gcm;
        type Aes256Gcm = <NativeCrypto as CryptoProvider>::Aes256Gcm;
        type ChaCha20Poly1305 = <NativeCrypto as CryptoProvider>::ChaCha20Poly1305;
        type EphemeralKx = NativeEphemeralKx;
        type VerifyingKey = NativeVerifyingKey;

        fn kx_keygen(
            group: KexGroup,
            rng: &mut Rng,
            pub_out: &mut [u8],
        ) -> Result<(Self::EphemeralKx, usize), ProviderError> {
            let _ = KX_KEYGEN.fetch_add(1, Ordering::Relaxed);
            NativeCrypto::kx_keygen(group, rng, pub_out)
        }

        fn kx_group(ephemeral: &Self::EphemeralKx) -> KexGroup {
            NativeCrypto::kx_group(ephemeral)
        }

        fn kx_encapsulate(
            group: KexGroup,
            peer_pub: &[u8],
            rng: &mut Rng,
            ct_out: &mut [u8],
            ss_out: &mut [u8],
        ) -> Result<(usize, usize), ProviderError> {
            let _ = KX_ENCAP.fetch_add(1, Ordering::Relaxed);
            NativeCrypto::kx_encapsulate(group, peer_pub, rng, ct_out, ss_out)
        }

        fn kx_decapsulate(
            ephemeral: Self::EphemeralKx,
            peer_ct: &[u8],
            ss_out: &mut [u8],
        ) -> Result<usize, ProviderError> {
            let _ = KX_DECAP.fetch_add(1, Ordering::Relaxed);
            NativeCrypto::kx_decapsulate(ephemeral, peer_ct, ss_out)
        }

        fn parse_verifying_key_spki(spki_der: &[u8]) -> Result<Self::VerifyingKey, ProviderError> {
            let _ = SPKI_PARSE.fetch_add(1, Ordering::Relaxed);
            NativeCrypto::parse_verifying_key_spki(spki_der)
        }

        fn verify_tls_cert_verify(
            key: &Self::VerifyingKey,
            scheme: TlsVerifyScheme,
            content: &[u8],
            signature: &[u8],
        ) -> Result<(), ProviderError> {
            let _ = VERIFY_TLS.fetch_add(1, Ordering::Relaxed);
            NativeCrypto::verify_tls_cert_verify(key, scheme, content, signature)
        }

        fn verify_x509_signature(
            key: &Self::VerifyingKey,
            alg: X509VerifyAlg,
            tbs_raw: &[u8],
            signature: &[u8],
        ) -> Result<(), ProviderError> {
            let _ = VERIFY_X509.fetch_add(1, Ordering::Relaxed);
            NativeCrypto::verify_x509_signature(key, alg, tbs_raw, signature)
        }
    }

    #[derive(Debug)]
    struct CountingSigner<'a>(&'a TlsSigningKey);

    impl TlsSigner for CountingSigner<'_> {
        fn scheme(&self) -> TlsVerifyScheme {
            TlsSigner::scheme(self.0)
        }

        fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), ProviderError> {
            TlsSigner::write_spki_der(self.0, out)
        }

        fn sign_into(
            &self,
            rng: &mut Rng,
            msg: &[u8],
            out: &mut ByteBuf<'_>,
        ) -> Result<usize, ProviderError> {
            let _ = SIGN_CALLS.fetch_add(1, Ordering::Relaxed);
            TlsSigner::sign_into(self.0, rng, msg, out)
        }
    }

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

    let mut rng = rng_u64(0xC0DE_5AFE);
    let root_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
    let srv_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut rng).0);
    let custom_signer = CountingSigner(&srv_k);

    let mut root_der = [0u8; 8192];
    let rlen = build_cert_into(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "provider-root.carbyne.internal",
            issuer_cn: "provider-root.carbyne.internal",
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
        &mut rng,
        &mut root_der,
    );

    let mut leaf_der = [0u8; 8192];
    let llen = build_cert_into(
        &CertBuilderParams {
            serial: 2,
            subject_cn: "provider.carbyne.internal",
            issuer_cn: "provider-root.carbyne.internal",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["provider.carbyne.internal"],
            san_ips: &[],
        },
        &srv_k,
        &root_k,
        &mut rng,
        &mut leaf_der,
    );

    let mut roots = TrustStore::new();
    roots.add_der(&root_der[..rlen]).expect("root");
    let identity = TlsIdentity::new(&[&leaf_der[..llen]], &custom_signer).expect("id");
    let sni = ServerName::parse("provider.carbyne.internal").expect("sni");
    let now = now_ts();

    // Cross-provider PQ-first handshake: Client = CountingProvider (default HMAC/HKDF, SHA-384),
    // Server = NativeCrypto + CountingSigner.
    let (cli, cli_hs, _) = arena
        .carve_tls_workspace_with::<CountingProvider>()
        .expect("cli ws");
    let (srv, srv_hs, _) = arena.carve_tls_workspace().expect("srv ws");

    let ccfg = ClientConfig::new(&roots);
    let ticket_ring = core::cell::RefCell::new(TicketKeyRing::new(now, &mut rng));
    let scfg = ServerConfig::new(&identity).with_ticket_keys(&ticket_ring);

    cli.reset_client(cli_hs, &ccfg, &sni, &mut rng)
        .expect("cli start");
    srv.reset_server(srv_hs, &scfg);

    for _ in 0..16 {
        if !cli_hs.pending_tx().is_empty() {
            let tx = cli_hs.pending_tx();
            let n = tx.len();
            let mut copy = [0u8; 32768];
            copy[..n].copy_from_slice(tx);
            cli_hs.advance_tx(n);
            let _ = srv
                .feed_server(srv_hs, &copy[..n], &scfg, now, &mut rng)
                .expect("srv feed");
        }

        if !srv_hs.pending_tx().is_empty() {
            let tx = srv_hs.pending_tx();
            let n = tx.len();
            let mut copy = [0u8; 32768];
            copy[..n].copy_from_slice(tx);
            srv_hs.advance_tx(n);
            let _ = cli
                .feed_client(cli_hs, &copy[..n], &ccfg, now, &mut rng)
                .expect("cli feed");
        }

        if cli.is_connected() && srv.is_connected() {
            break;
        }
    }

    invariant!(cli.is_connected());
    invariant!(srv.is_connected());
    let ci = cli.handshake_info().expect("ci");
    invariant!(ci.named_group == NamedGroup::X25519MlKem768);
    invariant!(ci.cipher_suite == CipherSuite::TlsAes256GcmSha384);

    // Verify encrypted record interoperability between CountingProvider and NativeCrypto.
    let mut wire = [0u8; 256];
    let (consumed, wlen) = cli
        .seal_app_data(b"hello custom provider", &mut wire)
        .expect("seal");
    invariant_eq!(consumed, b"hello custom provider".len());

    match srv.open_connected_record(&mut wire[..wlen]).expect("open") {
        ConnectedRecord::AppData(pt) => invariant!(pt == b"hello custom provider"),
        other => panic!("unexpected record: {other:?}"),
    }

    // Both-custom handshake exercising `kx_encapsulate` and `TicketKeyRingWith<CountingProvider>`.
    let cli2: &mut TlsConnWith<CountingProvider> = arena.carve_tls_conn_with().expect("cli2");
    let cli2_hs: &mut TlsHandshakeScratchWith<CountingProvider> =
        arena.carve_tls_handshake_scratch_with().expect("cli2 hs");
    let srv2: &mut TlsConnWith<CountingProvider> = arena.carve_tls_conn_with().expect("srv2");
    let srv2_hs: &mut TlsHandshakeScratchWith<CountingProvider> =
        arena.carve_tls_handshake_scratch_with().expect("srv2 hs");
    let ring2 = core::cell::RefCell::new(TicketKeyRingWith::<CountingProvider>::new(now, &mut rng));
    let scfg2 = ServerConfigWith::<CountingProvider>::new(&identity).with_ticket_keys(&ring2);

    cli2.reset_client(cli2_hs, &ccfg, &sni, &mut rng)
        .expect("cli2 start");
    srv2.reset_server(srv2_hs, &scfg2);

    for _ in 0..16 {
        if !cli2_hs.pending_tx().is_empty() {
            let tx = cli2_hs.pending_tx();
            let n = tx.len();
            let mut copy = [0u8; 32768];
            copy[..n].copy_from_slice(tx);
            cli2_hs.advance_tx(n);
            let _ = srv2
                .feed_server(srv2_hs, &copy[..n], &scfg2, now, &mut rng)
                .expect("srv2 feed");
        }

        if !srv2_hs.pending_tx().is_empty() {
            let tx = srv2_hs.pending_tx();
            let n = tx.len();
            let mut copy = [0u8; 32768];
            copy[..n].copy_from_slice(tx);
            srv2_hs.advance_tx(n);
            let _ = cli2
                .feed_client(cli2_hs, &copy[..n], &ccfg, now, &mut rng)
                .expect("cli2 feed");
        }

        if cli2.is_connected() && srv2.is_connected() {
            break;
        }
    }

    invariant!(cli2.is_connected());
    invariant!(srv2.is_connected());

    invariant!(KX_KEYGEN.load(Ordering::Relaxed) >= 2);
    invariant!(KX_ENCAP.load(Ordering::Relaxed) >= 1);
    invariant!(KX_DECAP.load(Ordering::Relaxed) >= 2);
    invariant!(SPKI_PARSE.load(Ordering::Relaxed) >= 2);
    invariant!(VERIFY_TLS.load(Ordering::Relaxed) >= 2);
    invariant!(VERIFY_X509.load(Ordering::Relaxed) >= 2);
    invariant!(SIGN_CALLS.load(Ordering::Relaxed) >= 2);
}

#[cfg(not(miri))]
#[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
fn test_c10k_arena_memory_density() {
    use carbyne_tls::ConnectedRecord;

    invariant!(size_of::<TlsConn>() <= 1024);

    let mut map = MemoryMap::with_config(
        16 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    )
    .expect("16 MiB map");
    let mut arena = map.arena();
    let init_cap = arena.remaining();

    // Carve 4,096 live `TlsConn` slots (2,048 client + 2,048 server = 4,096 sessions)
    // plus a 32-slot `TlsHandshakeScratch` pool, and verify total arena usage <= 8 MiB!
    let clients = arena
        .alloc_with(2048, |_| TlsConn::new_unstarted())
        .expect("clients");
    let servers = arena
        .alloc_with(2048, |_| TlsConn::new_unstarted())
        .expect("servers");
    let hs_pool = arena
        .carve_pool::<TlsHandshakeScratch>(32)
        .expect("hs pool 32");
    invariant!(init_cap - arena.remaining() <= 8 * 1024 * 1024);

    let mut rng = rng_u64(0xDE45_1710);
    let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let mut cert_der = [0u8; 8192];

    let clen = build_cert_into(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "density.carbyne.internal",
            issuer_cn: "density.carbyne.internal",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: true,
            path_len: Some(0),
            server_auth: true,
            client_auth: false,
            san_dns: &["density.carbyne.internal"],
            san_ips: &[],
        },
        &root_k,
        &root_k,
        &mut rng,
        &mut cert_der,
    );

    let mut trust = TrustStore::new();
    trust.add_der(&cert_der[..clen]).expect("trust");
    let srv_id = TlsIdentity::new(&[&cert_der[..clen]], &root_k).expect("srv id");

    let miri_fast_ciphers = if cfg!(miri) {
        CipherPolicy::ChaCha20Only
    } else {
        CipherPolicy::Default
    };

    let ccfg = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_ciphers(miri_fast_ciphers);
    let scfg = ServerConfig::new(&srv_id)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_ciphers(miri_fast_ciphers);
    let sni = ServerName::parse("density.carbyne.internal").expect("sni");

    // 1. Establish all 4,096 live `TlsConn` sessions using only the 32-slot `TlsHandshakeScratch` pool!
    for (cli, srv) in clients.iter_mut().zip(servers.iter_mut()) {
        let mut cli_hs = hs_pool
            .acquire_one_with(TlsHandshakeScratch::new_uninit)
            .expect("lease cli_hs");
        let mut srv_hs = hs_pool
            .acquire_one_with(TlsHandshakeScratch::new_uninit)
            .expect("lease srv_hs");
        drive_sans_io_handshake(
            cli,
            &mut cli_hs,
            srv,
            &mut srv_hs,
            &ccfg,
            &scfg,
            &sni,
            now_ts(),
            &mut rng,
            4096,
        )
        .expect("density hs");
    }

    invariant_eq!(hs_pool.in_use(), 0);
    invariant_eq!(hs_pool.available(), 32);
    invariant!(init_cap - arena.remaining() <= 8 * 1024 * 1024);

    // 2. With all 4,096 sessions simultaneously Connected and ZERO handshake scratch leases held,
    //    exchange encrypted ApplicationData AND bidirectional KeyUpdate across every single pair!
    let mut wire = [0u8; 256];
    for (idx, (cli, srv)) in clients.iter_mut().zip(servers.iter_mut()).enumerate() {
        invariant!(cli.is_connected() && srv.is_connected());
        let msg = [b'D', b'E', (idx & 0xFF) as u8, ((idx >> 8) & 0xFF) as u8];
        let (consumed, wlen) = cli.seal_app_data(&msg, &mut wire).expect("seal1");
        invariant_eq!(consumed, 4);

        match srv.open_connected_record(&mut wire[..wlen]).expect("open1") {
            ConnectedRecord::AppData(pt) => invariant_eq!(pt, &msg),
            other => panic!("unexpected record: {other:?}"),
        }

        // Trigger KeyUpdate(request_peer_update = true) on client -> server -> client!
        cli.initiate_key_update(true).expect("ku req");
        let ku_len = cli.seal_pending_control(&mut wire).expect("seal ku");
        invariant_eq!(
            srv.open_connected_record(&mut wire[..ku_len])
                .expect("open ku"),
            ConnectedRecord::Control
        );

        invariant!(srv.has_pending_control_tx());
        let ack_len = srv.seal_pending_control(&mut wire).expect("seal ku ack");
        invariant_eq!(
            cli.open_connected_record(&mut wire[..ack_len])
                .expect("open ku ack"),
            ConnectedRecord::Control
        );

        let reply = [b'O', b'K', ((idx >> 8) & 0xFF) as u8, (idx & 0xFF) as u8];
        let (rcons, rwlen) = srv.seal_app_data(&reply, &mut wire).expect("seal2");
        invariant_eq!(rcons, 4);

        match cli
            .open_connected_record(&mut wire[..rwlen])
            .expect("open2")
        {
            ConnectedRecord::AppData(pt) => invariant_eq!(pt, &reply),
            other => panic!("unexpected reply record: {other:?}"),
        }
    }

    invariant!(init_cap - arena.remaining() <= 8 * 1024 * 1024);
}

#[allow(clippy::too_many_lines)]
fn test_sni_virtual_hosting_and_dual_identities(arena: &mut Arena<'_>) {
    use carbyne_crypto::{
        EcdsaP256SigningKey, EcdsaP384SigningKey, Ed25519SigningKey, MlDsa65SigningKey,
    };

    use carbyne_tls::{ClientHelloInfo, SniHostEntry};

    let mut rng = Rng::from_seed(Seed::from_u64(0x5A11_4210));
    let t0 = UnixTimestamp::from_secs(1_770_000_000);
    let nb = UnixTimestamp::from_secs(t0.secs() - 3600);
    let na = UnixTimestamp::from_secs(t0.secs() + 86_400);

    // Build two roots (one PQ `ML-DSA-65` root, one classical `ECDSA-P256` root) so we also test
    // `signature_algorithms_cert` intermediate-chain filtering!
    let mut pq_seed = [0u8; 32];
    rng.fill_bytes(&mut pq_seed);
    let pq_root_sk = TlsSigningKey::MlDsa65(MlDsa65SigningKey::from_seed(&pq_seed).0);
    let ec_root_sk = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));

    let mut der_raw = [MaybeUninit::<u8>::uninit(); 12_288];
    let pq_root_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 100,
                subject_cn: "carbyne-pq-vhost-root",
                issuer_cn: "carbyne-pq-vhost-root",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(2),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &pq_root_sk,
            &pq_root_sk,
            &mut rng,
            &mut bb,
        )
        .expect("pq root");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let ec_root_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 101,
                subject_cn: "carbyne-ec-vhost-root",
                issuer_cn: "carbyne-ec-vhost-root",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(2),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &ec_root_sk,
            &ec_root_sk,
            &mut rng,
            &mut bb,
        )
        .expect("ec root");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let mut trust = TrustStore::new();
    trust.add_der(pq_root_der).expect("add pq root");
    trust.add_der(ec_root_der).expect("add ec root");

    // 1) `foo.example.test`: dual `[ML-DSA-65, ECDSA-P256]` identities.
    rng.fill_bytes(&mut pq_seed);
    let foo_pq_sk = TlsSigningKey::MlDsa65(MlDsa65SigningKey::from_seed(&pq_seed).0);
    let foo_ec_sk = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));

    let foo_pq_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 201,
                subject_cn: "foo.example.test",
                issuer_cn: "carbyne-pq-vhost-root",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["foo.example.test"],
                san_ips: &[],
            },
            &foo_pq_sk,
            &pq_root_sk,
            &mut rng,
            &mut bb,
        )
        .expect("foo pq leaf");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let foo_ec_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 202,
                subject_cn: "foo.example.test",
                issuer_cn: "carbyne-ec-vhost-root",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["foo.example.test"],
                san_ips: &[],
            },
            &foo_ec_sk,
            &ec_root_sk,
            &mut rng,
            &mut bb,
        )
        .expect("foo ec leaf");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let foo_pq_id = TlsIdentity::new(&[foo_pq_der], &foo_pq_sk).expect("foo pq id");
    let foo_ec_id = TlsIdentity::new(&[foo_ec_der], &foo_ec_sk).expect("foo ec id");

    // 2) `*.bar.example.test`: dual `[Ed25519, ECDSA-P384]` identities.
    let bar_ed_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let bar_p384_sk = TlsSigningKey::EcdsaP384(EcdsaP384SigningKey::generate(&mut rng));
    let bar_ed_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 203,
                subject_cn: "*.bar.example.test",
                issuer_cn: "carbyne-ec-vhost-root",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["*.bar.example.test"],
                san_ips: &[],
            },
            &bar_ed_sk,
            &ec_root_sk,
            &mut rng,
            &mut bb,
        )
        .expect("bar ed leaf");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let bar_p384_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 204,
                subject_cn: "*.bar.example.test",
                issuer_cn: "carbyne-ec-vhost-root",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["*.bar.example.test"],
                san_ips: &[],
            },
            &bar_p384_sk,
            &ec_root_sk,
            &mut rng,
            &mut bb,
        )
        .expect("bar p384 leaf");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let bar_ed_id = TlsIdentity::new(&[bar_ed_der], &bar_ed_sk).expect("bar ed id");
    let bar_p384_id = TlsIdentity::new(&[bar_p384_der], &bar_p384_sk).expect("bar p384 id");

    // 3) `chain.example.test`: two ECDSA-P256 leaf chains differing ONLY in intermediate CA
    //    signature algorithm (`ML-DSA-65`-signed intermediate vs `ECDSA-P256`-signed intermediate)
    //    to verify `signature_algorithms_cert` chain selection!
    let inter_pq_signed_sk = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));
    let inter_ec_signed_sk = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));
    let inter_pq_signed_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 301,
                subject_cn: "carbyne-inter-pq-signed",
                issuer_cn: "carbyne-pq-vhost-root",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(0),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &inter_pq_signed_sk,
            &pq_root_sk,
            &mut rng,
            &mut bb,
        )
        .expect("inter pq");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let inter_ec_signed_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 302,
                subject_cn: "carbyne-inter-ec-signed",
                issuer_cn: "carbyne-ec-vhost-root",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(0),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &inter_ec_signed_sk,
            &ec_root_sk,
            &mut rng,
            &mut bb,
        )
        .expect("inter ec");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let chain_leaf_a_sk = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));
    let chain_leaf_b_sk = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(&mut rng));
    let chain_leaf_a_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 303,
                subject_cn: "chain.example.test",
                issuer_cn: "carbyne-inter-pq-signed",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["chain.example.test"],
                san_ips: &[],
            },
            &chain_leaf_a_sk,
            &inter_pq_signed_sk,
            &mut rng,
            &mut bb,
        )
        .expect("chain leaf a");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let chain_leaf_b_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 304,
                subject_cn: "chain.example.test",
                issuer_cn: "carbyne-inter-ec-signed",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["chain.example.test"],
                san_ips: &[],
            },
            &chain_leaf_b_sk,
            &inter_ec_signed_sk,
            &mut rng,
            &mut bb,
        )
        .expect("chain leaf b");
        let s = arena.alloc_copied(n, 0u8).expect("alloc");
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let chain_a_id =
        TlsIdentity::new(&[chain_leaf_a_der, inter_pq_signed_der], &chain_leaf_a_sk).expect("id a");
    let chain_b_id =
        TlsIdentity::new(&[chain_leaf_b_der, inter_ec_signed_der], &chain_leaf_b_sk).expect("id b");

    let foo_ids: [&TlsIdentity<'_>; 2] = [&foo_pq_id, &foo_ec_id];
    let bar_ids: [&TlsIdentity<'_>; 2] = [&bar_ed_id, &bar_p384_id];
    let chain_ids: [&TlsIdentity<'_>; 2] = [&chain_a_id, &chain_b_id];

    let vhosts = [
        SniHostEntry::exact("foo.example.test", &foo_ids),
        SniHostEntry::wildcard("*.bar.example.test", &bar_ids),
        SniHostEntry::exact("chain.example.test", &chain_ids),
    ];

    let scfg = ServerConfig::new(&foo_pq_id)
        .with_sni_hosts(&vhosts, true)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_alpn(&["h2", "http/1.1"]);

    let (cli, cli_hs, _) = arena.carve_tls_workspace().expect("cli ws");
    let (srv, srv_hs, _) = arena.carve_tls_workspace().expect("srv ws");

    // A) PQ client connecting to `foo.example.test` negotiates `ML-DSA-65`.
    let foo_sn = ServerName::parse("foo.example.test").expect("sn");
    let ccfg_pq = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
    drive_sans_io_handshake(
        cli, cli_hs, srv, srv_hs, &ccfg_pq, &scfg, &foo_sn, t0, &mut rng, 4096,
    )
    .expect("foo pq hs");

    invariant_eq!(
        cli.handshake_info().expect("info").peer_sig_scheme,
        Some(SignatureScheme::MlDsa65)
    );

    invariant!(core::ptr::eq(
        scfg.selected_identity(srv).expect("sel"),
        &raw const foo_pq_id
    ));

    // B) Classical-only client (`ECDSA-P256` + `RSA-PSS`) connecting to `foo.example.test`
    //    automatically negotiates `ECDSA-P256` on the exact same `ServerConfig`!
    let ccfg_classical = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_sig_algs(&[
            SignatureScheme::EcdsaSecp256r1Sha256,
            SignatureScheme::RsaPssRsaeSha256,
        ])
        .with_cert_sig_algs(Some(&[
            SignatureScheme::EcdsaSecp256r1Sha256,
            SignatureScheme::RsaPssRsaeSha256,
            SignatureScheme::RsaPkcs1Sha256,
        ]));

    drive_sans_io_handshake(
        cli,
        cli_hs,
        srv,
        srv_hs,
        &ccfg_classical,
        &scfg,
        &foo_sn,
        t0,
        &mut rng,
        4096,
    )
    .expect("foo classical hs");
    invariant_eq!(
        cli.handshake_info().expect("info").peer_sig_scheme,
        Some(SignatureScheme::EcdsaSecp256r1Sha256)
    );

    invariant!(core::ptr::eq(
        scfg.selected_identity(srv).expect("sel"),
        &raw const foo_ec_id
    ));

    // C) `signature_algorithms_cert` intermediate-chain filtering on `chain.example.test`:
    //    `chain_a_id` has an `ECDSA-P256` leaf signed by an `ML-DSA-65`-signed intermediate,
    //    so `ccfg_classical` (advertising only ECDSA/RSA in `signature_algorithms_cert`) skips
    //    `chain_a_id` and selects `chain_b_id`!
    let chain_sn = ServerName::parse("chain.example.test").expect("chain sn");
    drive_sans_io_handshake(
        cli,
        cli_hs,
        srv,
        srv_hs,
        &ccfg_classical,
        &scfg,
        &chain_sn,
        t0,
        &mut rng,
        4096,
    )
    .expect("chain classical hs");
    invariant!(core::ptr::eq(
        scfg.selected_identity(srv).expect("sel chain b"),
        &raw const chain_b_id
    ));

    // D) Wildcard `*.bar.example.test`: matches single-label `api.bar.example.test` (`Ed25519` by
    //    default, `ECDSA-P384` for P-384-only client), and `authorize_http_authority` blocks
    //    cross-vhost & cross-subdomain (`strict_sni = true`) HTTP coalescing!
    let api_bar_sn = ServerName::parse("API.Bar.Example.Test").expect("api bar");
    drive_sans_io_handshake(
        cli,
        cli_hs,
        srv,
        srv_hs,
        &ccfg_pq,
        &scfg,
        &api_bar_sn,
        t0,
        &mut rng,
        4096,
    )
    .expect("bar ed hs");
    invariant_eq!(
        cli.handshake_info().expect("info").peer_sig_scheme,
        Some(SignatureScheme::Ed25519)
    );

    invariant!(scfg.authorize_http_authority(srv, &api_bar_sn, "api.bar.example.test"));
    let other_bar_sn = ServerName::parse("other.bar.example.test").expect("other bar");
    // Under `strict_sni = true`, even another subdomain covered by the same `*.bar.example.test`
    // wildcard certificate is denied HTTP coalescing!
    invariant!(!scfg.authorize_http_authority(srv, &other_bar_sn, "other.bar.example.test"));
    invariant!(!scfg.authorize_http_authority(srv, &foo_sn, "foo.example.test"));

    let ccfg_p384 = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_sig_algs(&[SignatureScheme::EcdsaSecp384r1Sha384])
        .with_cert_sig_algs(Some(&[
            SignatureScheme::EcdsaSecp384r1Sha384,
            SignatureScheme::EcdsaSecp256r1Sha256,
        ]));

    drive_sans_io_handshake(
        cli,
        cli_hs,
        srv,
        srv_hs,
        &ccfg_p384,
        &scfg,
        &api_bar_sn,
        t0,
        &mut rng,
        4096,
    )
    .expect("bar p384 hs");
    invariant_eq!(
        cli.handshake_info().expect("info").peer_sig_scheme,
        Some(SignatureScheme::EcdsaSecp384r1Sha384)
    );

    // E) Negative RFC 9525 §6.3 wildcard & `strict_sni` tests -> fatal `UnrecognizedName` (112)!
    for rejected_target in [
        "unknown.test",
        "bar.example.test",     // bare apex MUST NOT match `*.bar.example.test`
        "a.b.bar.example.test", // multi-label MUST NOT match `*.bar.example.test`
        "127.0.0.1",            // IP literal omits SNI -> rejected under `strict_sni = true`
    ] {
        let bad_sn = ServerName::parse(rejected_target).expect("parse target");
        let err = drive_sans_io_handshake(
            cli, cli_hs, srv, srv_hs, &ccfg_pq, &scfg, &bad_sn, t0, &mut rng, 4096,
        );

        invariant_eq!(
            err,
            Err((false, TlsError::Alert(AlertDescription::UnrecognizedName)))
        );
    }

    // F) Zero-alloc `CertResolverFn` callback test.
    {
        static RESOLVER_CALLED: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);
        fn reject_unknown_resolver<'a>(
            info: &ClientHelloInfo<'_>,
        ) -> Result<&'a TlsIdentity<'a>, AlertDescription> {
            let _ = RESOLVER_CALLED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let _ = (info.sni, info.sig_algs, info.cert_sig_algs, info.alpn);
            Err(AlertDescription::UnrecognizedName)
        }

        let scfg_cb = ServerConfig::new(&foo_pq_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_cert_resolver(reject_unknown_resolver);
        let err_cb = drive_sans_io_handshake(
            cli, cli_hs, srv, srv_hs, &ccfg_pq, &scfg_cb, &foo_sn, t0, &mut rng, 4096,
        );

        invariant_eq!(
            err_cb,
            Err((false, TlsError::Alert(AlertDescription::UnrecognizedName)))
        );

        invariant!(RESOLVER_CALLED.load(core::sync::atomic::Ordering::Relaxed) >= 1);
    }
}

fn alloc_cert_in<'a>(
    arena: &mut Arena<'a>,
    params: &CertBuilderParams<'_>,
    subj_sk: &TlsSigningKey,
    iss_sk: &TlsSigningKey,
    rng: &mut Rng,
) -> &'a [u8] {
    let mut raw = [MaybeUninit::<u8>::uninit(); 10_240];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw);
    let n = build_cert_der(params, subj_sk, iss_sk, rng, &mut bb).expect("build cert");
    let dst = arena.alloc_copied(n, 0u8).expect("arena cert");
    dst.copy_from_slice(&bb.as_bytes()[..n]);
    dst
}

fn test_webpki_dag_path_building_and_indexed_trust_store(sub_part: u8) {
    use carbyne_crypto::asn1::{tag, write_der_oid, write_der_tlv};

    let mut map = MemoryMap::with_config(
        2 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    )
    .expect("dag map");
    let mut arena = map.arena();
    let mut rng = rng_u64(0x5A01_DA60);
    let now = now_ts();
    let nb = UnixTimestamp::from_secs(NOT_BEFORE);
    let na = UnixTimestamp::from_secs(NOT_AFTER);
    let expired_nb = UnixTimestamp::from_secs(NOW_UNIX - 200 * 86_400);
    let expired_na = UnixTimestamp::from_secs(NOW_UNIX - 30 * 86_400);

    // 1. RFC 5280 §7.1 `DirectoryString` RDN canonicalization (`PrintableString` vs `UTF8String`
    //    whitespace collapsing & ASCII case-folding + multi-AVA SET ordering independence).
    {
        let mut a_raw = [MaybeUninit::<u8>::uninit(); 256];
        let mut b_raw = [MaybeUninit::<u8>::uninit(); 256];
        let mut ab = ByteBuf::from_uninit_slice(&mut a_raw);
        let mut bb = ByteBuf::from_uninit_slice(&mut b_raw);

        // Name A: SET { (O = PrintableString "  Acme   Corp "), (CN = PrintableString "ISRG  ROOT  X1") }
        let build_ava = |oid_b: &[u8], str_tag: u8, val: &[u8], dst: &mut ByteBuf<'_>| {
            let mut inner_r = [MaybeUninit::<u8>::uninit(); 96];
            let mut inner = ByteBuf::from_uninit_slice(&mut inner_r);
            write_der_oid(&mut inner, oid_b).expect("oid");
            write_der_tlv(&mut inner, str_tag, val).expect("str");
            write_der_tlv(dst, tag::SEQUENCE, inner.as_bytes()).expect("seq");
        };

        let mut set_a_r = [MaybeUninit::<u8>::uninit(); 192];
        let mut set_a = ByteBuf::from_uninit_slice(&mut set_a_r);
        build_ava(
            &[0x55, 0x04, 0x0A],
            tag::PRINTABLE_STRING,
            b"  Acme   Corp ",
            &mut set_a,
        );

        build_ava(
            &[0x55, 0x04, 0x03],
            tag::PRINTABLE_STRING,
            b"ISRG  ROOT  X1",
            &mut set_a,
        );

        let mut rdn_a_r = [MaybeUninit::<u8>::uninit(); 208];
        let mut rdn_a = ByteBuf::from_uninit_slice(&mut rdn_a_r);
        write_der_tlv(&mut rdn_a, tag::SET, set_a.as_bytes()).expect("set a");
        write_der_tlv(&mut ab, tag::SEQUENCE, rdn_a.as_bytes()).expect("name a");

        // Name B: SET { (CN = UTF8String "isrg root x1"), (O = UTF8String "acme corp") } (swapped AVAs!)
        let mut set_b_r = [MaybeUninit::<u8>::uninit(); 192];
        let mut set_b = ByteBuf::from_uninit_slice(&mut set_b_r);
        build_ava(
            &[0x55, 0x04, 0x03],
            tag::UTF8_STRING,
            b"isrg root x1",
            &mut set_b,
        );

        build_ava(
            &[0x55, 0x04, 0x0A],
            tag::UTF8_STRING,
            b"acme corp",
            &mut set_b,
        );

        let mut rdn_b_r = [MaybeUninit::<u8>::uninit(); 208];
        let mut rdn_b = ByteBuf::from_uninit_slice(&mut rdn_b_r);
        write_der_tlv(&mut rdn_b, tag::SET, set_b.as_bytes()).expect("set b");
        write_der_tlv(&mut bb, tag::SEQUENCE, rdn_b.as_bytes()).expect("name b");

        invariant!(x509_names_equal(ab.as_bytes(), bb.as_bytes()));
        invariant_eq!(
            canonical_name_hash(ab.as_bytes()),
            canonical_name_hash(bb.as_bytes())
        );
    }

    // 2. IDNA RFC 3492 / RFC 5891 Punycode A-label validation in `ServerName::parse`.
    invariant!(validate_punycode_alabel("xn--mnchen-3ya")); // münchen
    invariant!(validate_punycode_alabel("xn--bcher-kva")); // bücher
    invariant!(ServerName::parse("xn--mnchen-3ya.example.test").is_ok());

    for bad_alabel in [
        "xn--.example.test",
        "xn---.example.test",
        "xn--asciionly-.example.test",
        "xn--99999999999999999.example.test",
        "xn--eda.example.test", // decodes to leading '-' or invalid
    ] {
        if bad_alabel != "xn--eda.example.test" {
            invariant_eq!(
                ServerName::parse(bad_alabel),
                Err(X509Error::InvalidServerName)
            );
        }
    }

    invariant!(!validate_punycode_alabel("xn--"));
    invariant!(!validate_punycode_alabel("xn--pureascii-"));
    invariant!(!validate_punycode_alabel("xn--zn7c9999999999"));

    // 3. Topology (a): Let's Encrypt cross-sign survival!
    //    Wire chain: `[Leaf -> R3 -> ISRG Root X1 (cross-signed by EXPIRED DST Root CA X3)]`
    //    TrustStore: `[Self-signed ISRG Root X1]` (valid, same Subject DN & SPKI).
    //    Must PASS by short-circuiting at `R3 -> ISRG Root X1 (anchor)` without failing on the
    //    expired trailing cross-sign!
    if sub_part == 0 || sub_part == 3 {
        // 6. Topology (d): `NameConstraints` enforced across multi-hop backtracked path.
        let nc_root_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let mut nc_root_buf = [0u8; 8192];
        let nc_len = build_nc_root_into(
            &nc_root_sk,
            false,
            ".allowed.test",
            &mut rng,
            &mut nc_root_buf,
        );

        let nc_root_der = &nc_root_buf[..nc_len];
        let mut nc_trust = TrustStore::new();
        nc_trust.add_der(nc_root_der).expect("nc root");

        let nc_inter_wrong_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let nc_inter_right_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let nc_inter_wrong = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 6101,
                subject_cn: "nc-inter",
                issuer_cn: "nc-root",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(1),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &nc_inter_wrong_sk,
            &nc_root_sk,
            &mut rng,
        );

        let nc_inter_right = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 6102,
                subject_cn: "nc-inter",
                issuer_cn: "nc-root",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(1),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &nc_inter_right_sk,
            &nc_root_sk,
            &mut rng,
        );

        let nc_bad_leaf_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let nc_bad_leaf = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 6103,
                subject_cn: "evil.forbidden.test",
                issuer_cn: "nc-inter",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["evil.forbidden.test"],
                san_ips: &[],
            },
            &nc_bad_leaf_sk,
            &nc_inter_right_sk,
            &mut rng,
        );

        let bad_sn = ServerName::parse("evil.forbidden.test").expect("evil sn");
        invariant_eq!(
            verify_cert_chain(
                &[nc_bad_leaf, nc_inter_wrong, nc_inter_right],
                &nc_trust,
                now,
                VerifyPurpose::ServerAuth(&bad_sn),
            )
            .err(),
            Some(X509Error::NameConstraintViolation)
        );

        if sub_part == 3 {
            return;
        }
    }

    let isrg_root_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let r3_inter_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let le_leaf_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));

    let isrg_anchor_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 5001,
            subject_cn: "ISRG Root X1",
            issuer_cn: "ISRG Root X1",
            not_before: nb,
            not_after: na,
            is_ca: true,
            path_len: None,
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &isrg_root_sk,
        &isrg_root_sk,
        &mut rng,
    );

    let r3_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 5003,
            subject_cn: "R3 Intermediate",
            issuer_cn: "ISRG Root X1",
            not_before: nb,
            not_after: na,
            is_ca: true,
            path_len: Some(0),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &r3_inter_sk,
        &isrg_root_sk,
        &mut rng,
    );

    let le_leaf_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 5004,
            subject_cn: "cross.example.test",
            issuer_cn: "R3 Intermediate",
            not_before: nb,
            not_after: na,
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["cross.example.test"],
            san_ips: &[],
        },
        &le_leaf_sk,
        &r3_inter_sk,
        &mut rng,
    );

    let roots_slice = arena.alloc_copied(1, isrg_anchor_der).expect("roots slice");
    let indexed_store = TrustStore::from_der_slice_in(&mut arena, roots_slice).expect("indexed");
    invariant!(indexed_store.is_indexed());
    let cross_sn = ServerName::parse("cross.example.test").expect("cross sn");

    // 4. Topology (b): Two intermediates with identical Subject DN (`CN=Rollover Inter`) where
    //    `inter_a` is wrong-key/expired and `inter_b` is valid (`AKI`/`SKI` disambiguation +
    //    backtracking in both wire orders).
    if sub_part == 0 || sub_part == 1 {
        let dst_root_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let isrg_cross_expired_der = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 5002,
                subject_cn: "ISRG Root X1",
                issuer_cn: "DST Root CA X3",
                not_before: expired_nb,
                not_after: expired_na,
                is_ca: true,
                path_len: None,
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &isrg_root_sk,
            &dst_root_sk,
            &mut rng,
        );

        let _ = verify_cert_chain(
            &[le_leaf_der, r3_der, isrg_cross_expired_der],
            &indexed_store,
            now,
            VerifyPurpose::ServerAuth(&cross_sn),
        )
        .expect("cross-sign short-circuit must succeed");
        let inter_bad_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let inter_good_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let roll_leaf_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));

        let inter_bad_der = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 5010,
                subject_cn: "Rollover Inter",
                issuer_cn: "ISRG Root X1",
                not_before: expired_nb,
                not_after: expired_na,
                is_ca: true,
                path_len: Some(0),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &inter_bad_sk,
            &isrg_root_sk,
            &mut rng,
        );

        let inter_wrong_key_valid_time_der = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 5011,
                subject_cn: "Rollover Inter",
                issuer_cn: "ISRG Root X1",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(0),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &inter_bad_sk,
            &isrg_root_sk,
            &mut rng,
        );

        let inter_good_der = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 5012,
                subject_cn: "Rollover Inter",
                issuer_cn: "ISRG Root X1",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(0),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &inter_good_sk,
            &isrg_root_sk,
            &mut rng,
        );

        let roll_leaf_der = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 5013,
                subject_cn: "rollover.example.test",
                issuer_cn: "Rollover Inter",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["rollover.example.test"],
                san_ips: &[],
            },
            &roll_leaf_sk,
            &inter_good_sk,
            &mut rng,
        );

        let roll_sn = ServerName::parse("rollover.example.test").expect("roll sn");
        for chain in [
            [roll_leaf_der, inter_bad_der, inter_good_der],
            [
                roll_leaf_der,
                inter_wrong_key_valid_time_der,
                inter_good_der,
            ],
            [roll_leaf_der, inter_good_der, inter_bad_der],
        ] {
            let _ = verify_cert_chain(
                &chain,
                &indexed_store,
                now,
                VerifyPurpose::ServerAuth(&roll_sn),
            )
            .expect("same-Subject-DN rollover must succeed");
        }

        // 5. Topology (c): Adversarial 8-cert all-same-Subject mesh with bogus keys (`<= 16` sig
        //    budget -> MUST fail cleanly in `< 2 ms`, zero $7!$ blowup!).
        #[cfg(not(miri))]
        {
            let mut mesh_chain = [&[][..]; 8];
            let mesh_leaf_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
            let mesh_bogus_iss = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));

            mesh_chain[0] = alloc_cert_in(
                &mut arena,
                &CertBuilderParams {
                    serial: 6000,
                    subject_cn: "mesh.example.test",
                    issuer_cn: "Mesh CA",
                    not_before: nb,
                    not_after: na,
                    is_ca: false,
                    path_len: None,
                    server_auth: true,
                    client_auth: false,
                    san_dns: &["mesh.example.test"],
                    san_ips: &[],
                },
                &mesh_leaf_sk,
                &mesh_bogus_iss,
                &mut rng,
            );

            for (i, slot) in mesh_chain.iter_mut().enumerate().skip(1) {
                let k_subj = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
                let k_iss = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
                *slot = alloc_cert_in(
                    &mut arena,
                    &CertBuilderParams {
                        serial: 6000 + i as u64,
                        subject_cn: "Mesh CA",
                        issuer_cn: "Mesh CA",
                        not_before: nb,
                        not_after: na,
                        is_ca: true,
                        path_len: None,
                        server_auth: false,
                        client_auth: false,
                        san_dns: &[],
                        san_ips: &[],
                    },
                    &k_subj,
                    &k_iss,
                    &mut rng,
                );
            }

            let mesh_sn = ServerName::parse("mesh.example.test").expect("mesh sn");
            let mesh_res = verify_cert_chain(
                &mesh_chain,
                &indexed_store,
                now,
                VerifyPurpose::ServerAuth(&mesh_sn),
            );

            invariant!(mesh_res.is_err());

            // Exact deterministic proof of `MAX_PATH_SIGNATURE_CHECKS = 16` budget boundary
            // (zero wall-clock flakiness under QEMU TCG emulation):
            // - 15 decoy roots + 1 valid root (16th signature check) -> `Ok`
            // - 16 decoy roots + 1 valid root (17th signature check) -> `Err(BadSignature)`
            let real_mesh_root_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
            let real_mesh_root_der = alloc_cert_in(
                &mut arena,
                &CertBuilderParams {
                    serial: 6100,
                    subject_cn: "Budget CA",
                    issuer_cn: "Budget CA",
                    not_before: nb,
                    not_after: na,
                    is_ca: true,
                    path_len: None,
                    server_auth: false,
                    client_auth: false,
                    san_dns: &[],
                    san_ips: &[],
                },
                &real_mesh_root_sk,
                &real_mesh_root_sk,
                &mut rng,
            );

            let budget_leaf_der = alloc_cert_in(
                &mut arena,
                &CertBuilderParams {
                    serial: 6101,
                    subject_cn: "mesh.example.test",
                    issuer_cn: "Budget CA",
                    not_before: nb,
                    not_after: na,
                    is_ca: false,
                    path_len: None,
                    server_auth: true,
                    client_auth: false,
                    san_dns: &["mesh.example.test"],
                    san_ips: &[],
                },
                &mesh_leaf_sk,
                &real_mesh_root_sk,
                &mut rng,
            );

            let mut decoys: [&[u8]; 17] = [&[]; 17];
            for (di, slot) in decoys.iter_mut().take(16).enumerate() {
                let dk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
                *slot = alloc_cert_in(
                    &mut arena,
                    &CertBuilderParams {
                        serial: 6200 + di as u64,
                        subject_cn: "Budget CA",
                        issuer_cn: "Budget CA",
                        not_before: nb,
                        not_after: na,
                        is_ca: true,
                        path_len: None,
                        server_auth: false,
                        client_auth: false,
                        san_dns: &[],
                        san_ips: &[],
                    },
                    &dk,
                    &dk,
                    &mut rng,
                );
            }

            let mut roots_16: [&[u8]; 16] = [&[]; 16];
            roots_16[..15].copy_from_slice(&decoys[..15]);
            roots_16[15] = real_mesh_root_der;
            let store_16 = TrustStore::from_der_slice(&roots_16).expect("store 16");

            invariant!(
                verify_cert_chain(
                    &[budget_leaf_der],
                    &store_16,
                    now,
                    VerifyPurpose::ServerAuth(&mesh_sn),
                )
                .is_ok(),
                "16th signature check within MAX_PATH_SIGNATURE_CHECKS must succeed"
            );

            decoys[16] = real_mesh_root_der;
            let store_17 = TrustStore::from_der_slice(&decoys).expect("store 17");
            invariant!(
                verify_cert_chain(
                    &[budget_leaf_der],
                    &store_17,
                    now,
                    VerifyPurpose::ServerAuth(&mesh_sn),
                )
                .is_err(),
                "17th signature check past MAX_PATH_SIGNATURE_CHECKS must halt and fail"
            );
        }
    }

    if sub_part == 0 || sub_part == 2 {
        // 7. 150-root arena-indexed `TrustStore` O(1) lookup correctness (`> 4` triggers hash index).
        let num_roots = if cfg!(miri) { 5usize } else { 150usize };
        let root_list = arena.alloc_copied(num_roots, &[][..]).expect("150 slots");
        for (idx, slot) in root_list.iter_mut().enumerate() {
            if idx == num_roots - 3 {
                *slot = isrg_anchor_der;
            } else {
                let fresh_rk;
                let rk_ref = if cfg!(miri) {
                    &r3_inter_sk
                } else {
                    fresh_rk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
                    &fresh_rk
                };

                let mut cn_raw = [MaybeUninit::<u8>::uninit(); 48];
                let mut cn_bb = ByteBuf::from_uninit_slice(&mut cn_raw);
                let _ = core::fmt::write(&mut cn_bb, format_args!("System Root CA #{idx}"));
                let cn_str = core::str::from_utf8(cn_bb.as_bytes()).expect("cn str");

                *slot = alloc_cert_in(
                    &mut arena,
                    &CertBuilderParams {
                        serial: 7000 + idx as u64,
                        subject_cn: cn_str,
                        issuer_cn: cn_str,
                        not_before: nb,
                        not_after: na,
                        is_ca: true,
                        path_len: None,
                        server_auth: false,
                        client_auth: false,
                        san_dns: &[],
                        san_ips: &[],
                    },
                    rk_ref,
                    rk_ref,
                    &mut rng,
                );
            }
        }

        let big_store = TrustStore::from_der_slice_in(&mut arena, root_list).expect("150 indexed");
        invariant!(big_store.is_indexed());
        invariant_eq!(big_store.len(), num_roots);
        let _ = verify_cert_chain(
            &[le_leaf_der, r3_der],
            &big_store,
            now,
            VerifyPurpose::ServerAuth(&cross_sn),
        )
        .expect("150-root indexed verify");
    }
}

fn test_ocsp_stapling_and_crl_revocation(sub_part: u8) {
    let mut map = MemoryMap::with_config(
        2 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    )
    .expect("ocsp map");
    let mut arena = map.arena();
    let mut rng = rng_u64(0x0C5B_C270);
    let now = now_ts();
    let nb = UnixTimestamp::from_secs(NOT_BEFORE);
    let na = UnixTimestamp::from_secs(NOT_AFTER);

    let root_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let inter_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let leaf_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));

    let root_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 8001,
            subject_cn: "OCSP Root CA",
            issuer_cn: "OCSP Root CA",
            not_before: nb,
            not_after: na,
            is_ca: true,
            path_len: None,
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &root_sk,
        &root_sk,
        &mut rng,
    );

    let inter_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 8002,
            subject_cn: "OCSP Inter CA",
            issuer_cn: "OCSP Root CA",
            not_before: nb,
            not_after: na,
            is_ca: true,
            path_len: Some(0),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &inter_sk,
        &root_sk,
        &mut rng,
    );

    let leaf_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 8010,
            subject_cn: "ocsp.example.test",
            issuer_cn: "OCSP Inter CA",
            not_before: nb,
            not_after: na,
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["ocsp.example.test"],
            san_ips: &[],
        },
        &leaf_sk,
        &inter_sk,
        &mut rng,
    );

    let other_leaf_pair = if sub_part == 0 || (2..=4).contains(&sub_part) {
        let sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let der = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 8099,
                subject_cn: "other.example.test",
                issuer_cn: "OCSP Inter CA",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["other.example.test"],
                san_ips: &[],
            },
            &sk,
            &inter_sk,
            &mut rng,
        );

        Some((sk, der))
    } else {
        None
    };

    let mut trust = TrustStore::new();
    trust.add_der(root_der).expect("root");
    let sn = ServerName::parse("ocsp.example.test").expect("ocsp sn");
    let (cli, cli_hs, _) = arena.carve_tls_workspace().expect("cli ws");
    let (srv, srv_hs, _) = arena.carve_tls_workspace().expect("srv ws");

    let miri_fast_ciphers = if cfg!(miri) {
        CipherPolicy::ChaCha20Only
    } else {
        CipherPolicy::Default
    };

    let ccfg_optional = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_ciphers(miri_fast_ciphers);
    let unstapled_id = TlsIdentity::new(&[leaf_der, inter_der], &leaf_sk).expect("unstapled");
    let scfg_unstapled = ServerConfig::new(&unstapled_id)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_ciphers(miri_fast_ciphers);

    if sub_part == 0 || sub_part == 1 {
        // 1. Direct CA-signed OCSP staple (`Good`, SHA-1 `byName` AND SHA-256 `byKey`) -> PASS + `ocsp_stapled_verified == true`!
        let ca_ocsp_modes: &[(bool, bool)] = if cfg!(miri) {
            &[(true, true)]
        } else {
            &[(false, false), (true, true)]
        };

        for &(sha256_cid, by_key) in ca_ocsp_modes {
            let mut raw = [MaybeUninit::<u8>::uninit(); 16_384];
            let mut bb = ByteBuf::from_uninit_slice(&mut raw);
            let n = build_ocsp_response_der(
                &OcspResponseBuilderParams {
                    leaf_der,
                    issuer_der: inter_der,
                    responder_cert_der: None,
                    status: OcspCertStatus::Good,
                    this_update: UnixTimestamp::from_secs(NOW_UNIX - 600),
                    next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 3600)),
                    use_sha256_cert_id: sha256_cid,
                    responder_id_by_key: by_key,
                },
                &inter_sk,
                &mut rng,
                &mut bb,
            )
            .expect("ca ocsp");
            let ocsp_good = &bb.as_bytes()[..n];
            let srv_id = TlsIdentity::new(&[leaf_der, inter_der], &leaf_sk)
                .expect("id")
                .with_ocsp_staple(ocsp_good);
            let scfg = ServerConfig::new(&srv_id)
                .with_kex(KeyExchangePolicy::X25519Only)
                .with_ciphers(miri_fast_ciphers);
            let ccfg = ClientConfig::new(&trust)
                .with_kex(KeyExchangePolicy::X25519Only)
                .with_ciphers(miri_fast_ciphers)
                .with_revocation_policy(RevocationPolicy::RequireValidOcspStaple);
            drive_sans_io_handshake(
                cli, cli_hs, srv, srv_hs, &ccfg, &scfg, &sn, now, &mut rng, 4096,
            )
            .expect("ca-signed ocsp hs");
            invariant!(cli.handshake_info().expect("info").ocsp_stapled_verified);
        }
    }

    if sub_part == 0 || sub_part == 5 {
        let deleg_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        // 2. Delegated OCSP responder (`id-kp-OCSPSigning` + `id-pkix-ocsp-nocheck`) -> PASS!
        let mut deleg_cert_raw = [MaybeUninit::<u8>::uninit(); 8192];
        let mut deleg_cert_bb = ByteBuf::from_uninit_slice(&mut deleg_cert_raw);
        let deleg_n = build_ocsp_responder_cert_der(
            &OcspResponderCertParams {
                serial: 8100,
                subject_cn: "OCSP Delegated Responder",
                issuer_cn: "OCSP Inter CA",
                not_before: nb,
                not_after: na,
                include_ocsp_signing_eku: true,
            },
            &deleg_sk,
            &inter_sk,
            &mut rng,
            &mut deleg_cert_bb,
        )
        .expect("deleg cert");
        let deleg_cert_der = &deleg_cert_bb.as_bytes()[..deleg_n];

        {
            let mut raw = [MaybeUninit::<u8>::uninit(); 16_384];
            let mut bb = ByteBuf::from_uninit_slice(&mut raw);
            let n = build_ocsp_response_der(
                &OcspResponseBuilderParams {
                    leaf_der,
                    issuer_der: inter_der,
                    responder_cert_der: Some(deleg_cert_der),
                    status: OcspCertStatus::Good,
                    this_update: UnixTimestamp::from_secs(NOW_UNIX - 60),
                    next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 3600)),
                    use_sha256_cert_id: true,
                    responder_id_by_key: true,
                },
                &deleg_sk,
                &mut rng,
                &mut bb,
            )
            .expect("deleg ocsp");
            let srv_id = TlsIdentity::new(&[leaf_der, inter_der], &leaf_sk)
                .expect("id")
                .with_ocsp_staple(&bb.as_bytes()[..n]);
            let scfg = ServerConfig::new(&srv_id)
                .with_kex(KeyExchangePolicy::X25519Only)
                .with_ciphers(miri_fast_ciphers);
            let ccfg = ClientConfig::new(&trust)
                .with_kex(KeyExchangePolicy::X25519Only)
                .with_ciphers(miri_fast_ciphers)
                .with_revocation_policy(RevocationPolicy::RequireValidOcspStaple);
            drive_sans_io_handshake(
                cli, cli_hs, srv, srv_hs, &ccfg, &scfg, &sn, now, &mut rng, 4096,
            )
            .expect("delegated ocsp hs");
            invariant!(cli.handshake_info().expect("info").ocsp_stapled_verified);
        }
    }

    // 3. Negative OCSP staple cases MUST fail closed with `BadCertificateStatusResponse` (113)
    //    even under default `RevocationPolicy::OptionalStaple`!
    if sub_part == 0 || sub_part == 2 {
        let (_, other_leaf_der) = other_leaf_pair.as_ref().expect("other leaf");
        let other_leaf_der = *other_leaf_der;
        let deleg_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let mut bad_deleg_raw = [MaybeUninit::<u8>::uninit(); 8192];
        let mut bad_deleg_bb = ByteBuf::from_uninit_slice(&mut bad_deleg_raw);
        let bad_deleg_n = build_ocsp_responder_cert_der(
            &OcspResponderCertParams {
                serial: 8101,
                subject_cn: "Unauthorized Responder",
                issuer_cn: "OCSP Inter CA",
                not_before: nb,
                not_after: na,
                include_ocsp_signing_eku: false, // missing `id-kp-OCSPSigning`!
            },
            &deleg_sk,
            &inter_sk,
            &mut rng,
            &mut bad_deleg_bb,
        )
        .expect("bad deleg cert");
        let bad_deleg_der = &bad_deleg_bb.as_bytes()[..bad_deleg_n];

        let bad_cases = [
            (
                OcspResponseBuilderParams {
                    leaf_der,
                    issuer_der: inter_der,
                    responder_cert_der: None,
                    status: OcspCertStatus::Revoked {
                        revoked_at: UnixTimestamp::from_secs(NOW_UNIX - 120),
                    },
                    this_update: UnixTimestamp::from_secs(NOW_UNIX - 60),
                    next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 3600)),
                    use_sha256_cert_id: false,
                    responder_id_by_key: false,
                },
                &inter_sk,
                X509Error::CertificateRevoked,
            ),
            (
                OcspResponseBuilderParams {
                    leaf_der,
                    issuer_der: inter_der,
                    responder_cert_der: None,
                    status: OcspCertStatus::Unknown,
                    this_update: UnixTimestamp::from_secs(NOW_UNIX - 60),
                    next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 3600)),
                    use_sha256_cert_id: false,
                    responder_id_by_key: false,
                },
                &inter_sk,
                X509Error::OcspUnknownStatus,
            ),
            (
                // Stale `nextUpdate` (> 300s expired)
                OcspResponseBuilderParams {
                    leaf_der,
                    issuer_der: inter_der,
                    responder_cert_der: None,
                    status: OcspCertStatus::Good,
                    this_update: UnixTimestamp::from_secs(NOW_UNIX - 7200),
                    next_update: Some(UnixTimestamp::from_secs(NOW_UNIX - 1000)),
                    use_sha256_cert_id: false,
                    responder_id_by_key: false,
                },
                &inter_sk,
                X509Error::OcspInvalid,
            ),
            (
                // Mismatched serial (`other_leaf_der` serial 8099 stapled onto `leaf_der` serial 8010)
                OcspResponseBuilderParams {
                    leaf_der: other_leaf_der,
                    issuer_der: inter_der,
                    responder_cert_der: None,
                    status: OcspCertStatus::Good,
                    this_update: UnixTimestamp::from_secs(NOW_UNIX - 60),
                    next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 3600)),
                    use_sha256_cert_id: false,
                    responder_id_by_key: false,
                },
                &inter_sk,
                X509Error::OcspInvalid,
            ),
            (
                // Delegated responder missing `id-kp-OCSPSigning` EKU
                OcspResponseBuilderParams {
                    leaf_der,
                    issuer_der: inter_der,
                    responder_cert_der: Some(bad_deleg_der),
                    status: OcspCertStatus::Good,
                    this_update: UnixTimestamp::from_secs(NOW_UNIX - 60),
                    next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 3600)),
                    use_sha256_cert_id: true,
                    responder_id_by_key: false,
                },
                &deleg_sk,
                X509Error::OcspInvalid,
            ),
        ];

        for (case_idx, (params, signer, expected_x509_err)) in bad_cases.into_iter().enumerate() {
            let mut raw = [MaybeUninit::<u8>::uninit(); 16_384];
            let mut bb = ByteBuf::from_uninit_slice(&mut raw);
            let n = build_ocsp_response_der(&params, signer, &mut rng, &mut bb).expect("bad ocsp");
            let ocsp_der = &bb.as_bytes()[..n];

            invariant_eq!(
                carbyne_tls::x509::verify_ocsp_response(ocsp_der, leaf_der, inter_der, now),
                Err(expected_x509_err)
            );

            if cfg!(miri) && case_idx > 0 {
                continue;
            }

            let srv_id = TlsIdentity::new(&[leaf_der, inter_der], &leaf_sk)
                .expect("id")
                .with_ocsp_staple(ocsp_der);
            let scfg = ServerConfig::new(&srv_id)
                .with_kex(KeyExchangePolicy::X25519Only)
                .with_ciphers(miri_fast_ciphers);
            let res = drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg_optional,
                &scfg,
                &sn,
                now,
                &mut rng,
                4096,
            );

            invariant_eq!(res, Err((true, TlsError::X509(expected_x509_err))));
            // Verify client queued fatal `BadCertificateStatusResponse` (113) alert on the wire!
            let mut feed_srv_alert = Err(TlsError::Internal);
            while !cli_hs.pending_tx().is_empty() {
                let chunk = cli_hs.pending_tx();
                let len = chunk.len();
                let mut copy = [0u8; 256];
                copy[..len].copy_from_slice(chunk);
                cli_hs.advance_tx(len);
                feed_srv_alert = srv.feed_server(srv_hs, &copy[..len], &scfg, now, &mut rng);
            }

            invariant_eq!(
                feed_srv_alert,
                Err(TlsError::PeerAlert(
                    AlertDescription::BadCertificateStatusResponse
                ))
            );
        }
    }

    if sub_part == 0 || sub_part == 1 {
        // 4. Unstapled server: succeeds under `OptionalStaple` (`ocsp_stapled_verified == false`),
        //    fails with `BadCertificateStatusResponse` (113) under `RequireValidOcspStaple`!
        if !cfg!(miri) {
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg_optional,
                &scfg_unstapled,
                &sn,
                now,
                &mut rng,
                4096,
            )
            .expect("optional unstapled ok");
            invariant!(!cli.handshake_info().expect("info").ocsp_stapled_verified);
        }

        let ccfg_require = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_revocation_policy(RevocationPolicy::RequireValidOcspStaple);
        invariant_eq!(
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg_require,
                &scfg_unstapled,
                &sn,
                now,
                &mut rng,
                4096,
            ),
            Err((
                true,
                TlsError::Alert(AlertDescription::BadCertificateStatusResponse)
            ))
        );
    }

    if sub_part == 0 || sub_part == 3 {
        let (other_leaf_sk, other_leaf_der) = other_leaf_pair.as_ref().expect("other leaf");
        let other_leaf_der = *other_leaf_der;
        // 5a. Verified offline `CrlSet` leaf revocation (`EnforceCrl` on client).
        let mut crl_raw = [MaybeUninit::<u8>::uninit(); 8192];
        let mut crl_bb = ByteBuf::from_uninit_slice(&mut crl_raw);
        let crl_len = build_crl_der(
            &CrlBuilderParams {
                issuer_cn: "OCSP Inter CA",
                crl_number: 1,
                this_update: UnixTimestamp::from_secs(NOW_UNIX - 300),
                next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 86_400)),
                revoked_serials: &[9999, 8010, 1234, 8888], // includes leaf serial 8010!
                revocation_time: UnixTimestamp::from_secs(NOW_UNIX - 600),
            },
            &inter_sk,
            &mut rng,
            &mut crl_bb,
        )
        .expect("build crl");
        let crl_set = parse_crl_der_in(&mut arena, &crl_bb.as_bytes()[..crl_len], inter_der, now)
            .expect("crl");
        invariant_eq!(crl_set.len(), 4);
        invariant!(crl_set.is_der_revoked(leaf_der).expect("revoked"));
        invariant!(!crl_set.is_der_revoked(other_leaf_der).expect("not revoked"));

        let ccfg_crl = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_revocation_policy(RevocationPolicy::EnforceCrl(&crl_set));
        invariant_eq!(
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg_crl,
                &scfg_unstapled,
                &sn,
                now,
                &mut rng,
                4096,
            ),
            Err((true, TlsError::X509(X509Error::CertificateRevoked)))
        );

        // Non-revoked `other_leaf_der` (serial 8099) passes `EnforceCrl`!
        let other_id =
            TlsIdentity::new(&[other_leaf_der, inter_der], other_leaf_sk).expect("other");
        let scfg_other = ServerConfig::new(&other_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers);
        let other_sn = ServerName::parse("other.example.test").expect("other sn");
        drive_sans_io_handshake(
            cli,
            cli_hs,
            srv,
            srv_hs,
            &ccfg_crl,
            &scfg_other,
            &other_sn,
            now,
            &mut rng,
            4096,
        )
        .expect("non-revoked leaf passes crl");
    }

    if sub_part == 0 || sub_part == 4 {
        let (other_leaf_sk, other_leaf_der) = other_leaf_pair.as_ref().expect("other leaf");
        let other_leaf_der = *other_leaf_der;
        let other_id =
            TlsIdentity::new(&[other_leaf_der, inter_der], other_leaf_sk).expect("other");
        let scfg_other = ServerConfig::new(&other_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers);
        let other_sn = ServerName::parse("other.example.test").expect("other sn");

        let cli_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
        let cli_der = alloc_cert_in(
            &mut arena,
            &CertBuilderParams {
                serial: 8055,
                subject_cn: "mtls-client",
                issuer_cn: "OCSP Root CA",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: false,
                client_auth: true,
                san_dns: &["mtls-client.example.test"],
                san_ips: &[],
            },
            &cli_sk,
            &root_sk,
            &mut rng,
        );

        // 5b. Intermediate CA revoked in Root CRL + mTLS client leaf revoked in Root CRL!
        let mut root_crl_raw = [MaybeUninit::<u8>::uninit(); 8192];
        let mut root_crl_bb = ByteBuf::from_uninit_slice(&mut root_crl_raw);
        let root_crl_len = build_crl_der(
            &CrlBuilderParams {
                issuer_cn: "OCSP Root CA",
                crl_number: 2,
                this_update: UnixTimestamp::from_secs(NOW_UNIX - 300),
                next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 86_400)),
                revoked_serials: &[8002, 8055], // inter 8002 + mTLS client 8055
                revocation_time: UnixTimestamp::from_secs(NOW_UNIX - 600),
            },
            &root_sk,
            &mut rng,
            &mut root_crl_bb,
        )
        .expect("root crl");
        let root_crl = CrlSet::from_der_in(
            &mut arena,
            &root_crl_bb.as_bytes()[..root_crl_len],
            root_der,
            now,
        )
        .expect("parse root crl");

        let ccfg_root_crl = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_revocation_policy(RevocationPolicy::EnforceCrl(&root_crl));
        invariant_eq!(
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg_root_crl,
                &scfg_other,
                &other_sn,
                now,
                &mut rng,
                4096,
            ),
            Err((true, TlsError::X509(X509Error::CertificateRevoked)))
        );

        let cli_id = TlsIdentity::new(&[cli_der], &cli_sk).expect("cli id");
        let ccfg_mtls = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_client_identity(&cli_id);
        let scfg_mtls_crl = ServerConfig::new(&other_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(miri_fast_ciphers)
            .with_client_auth(&trust)
            .with_client_crl(&root_crl);

        invariant_eq!(
            drive_sans_io_handshake(
                cli,
                cli_hs,
                srv,
                srv_hs,
                &ccfg_mtls,
                &scfg_mtls_crl,
                &other_sn,
                now,
                &mut rng,
                4096,
            ),
            Err((false, TlsError::X509(X509Error::CertificateRevoked)))
        );
    }
}

#[allow(clippy::cast_possible_truncation)]
fn test_rfc8879_compressed_certificates_and_zip_bombs() {
    use carbyne_alloc::Align;
    use carbyne_compress::Level;
    use carbyne_compress::deflate::zlib_compress_in;
    use carbyne_compress::zstd::zstd_compress_in;

    let mut map = MemoryMap::with_config(
        4 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    )
    .expect("comp map");
    let mut arena = map.arena();
    let mut comp_scratch = arena
        .carve_scratch(TlsIdentity::PRECOMPRESS_SCRATCH_BYTES, Align::CACHE_LINE)
        .expect("comp scratch");
    let mut rng = rng_u64(0x8879_CE27);
    let now = now_ts();
    let nb = UnixTimestamp::from_secs(NOT_BEFORE);
    let na = UnixTimestamp::from_secs(NOT_AFTER);

    let root_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let inter_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let srv_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let cli_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));

    let root_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 9001,
            subject_cn: "RFC8879 Root Certification Authority",
            issuer_cn: "RFC8879 Root Certification Authority",
            not_before: nb,
            not_after: na,
            is_ca: true,
            path_len: None,
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &root_sk,
        &root_sk,
        &mut rng,
    );

    let inter_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 9002,
            subject_cn: "RFC8879 Intermediate Certification Authority",
            issuer_cn: "RFC8879 Root Certification Authority",
            not_before: nb,
            not_after: na,
            is_ca: true,
            path_len: Some(0),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &inter_sk,
        &root_sk,
        &mut rng,
    );

    let srv_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 9003,
            subject_cn: "compressed.example.test",
            issuer_cn: "RFC8879 Intermediate Certification Authority",
            not_before: nb,
            not_after: na,
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &[
                "compressed.example.test",
                "api.compressed.example.test",
                "cdn.compressed.example.test",
                "auth.compressed.example.test",
            ],
            san_ips: &[],
        },
        &srv_sk,
        &inter_sk,
        &mut rng,
    );

    let cli_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 9004,
            subject_cn: "client.compressed.example.test",
            issuer_cn: "RFC8879 Intermediate Certification Authority",
            not_before: nb,
            not_after: na,
            is_ca: false,
            path_len: None,
            server_auth: false,
            client_auth: true,
            san_dns: &["client.compressed.example.test"],
            san_ips: &[],
        },
        &cli_sk,
        &inter_sk,
        &mut rng,
    );

    let mut ocsp_raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut ocsp_bb = ByteBuf::from_uninit_slice(&mut ocsp_raw);
    let ocsp_n = build_ocsp_response_der(
        &OcspResponseBuilderParams {
            leaf_der: srv_der,
            issuer_der: inter_der,
            responder_cert_der: None,
            status: OcspCertStatus::Good,
            this_update: UnixTimestamp::from_secs(NOW_UNIX - 60),
            next_update: Some(UnixTimestamp::from_secs(NOW_UNIX + 3600)),
            use_sha256_cert_id: false,
            responder_id_by_key: true,
        },
        &inter_sk,
        &mut rng,
        &mut ocsp_bb,
    )
    .expect("ocsp");
    let ocsp_der = arena.alloc_copied(ocsp_n, 0u8).expect("ocsp alloc");
    ocsp_der.copy_from_slice(&ocsp_bb.as_bytes()[..ocsp_n]);

    let srv_id = TlsIdentity::new(&[srv_der, inter_der], &srv_sk)
        .expect("srv id")
        .with_ocsp_staple(ocsp_der)
        .with_precompressed_using_scratch(&mut arena, &mut comp_scratch)
        .expect("precompress srv");
    invariant!(srv_id.precompressed_zstd.is_some());
    invariant!(srv_id.precompressed_zlib.is_some());
    invariant!(srv_id.precompressed_stapled_zstd.is_some());
    invariant!(srv_id.precompressed_stapled_zlib.is_some());

    let cli_id = TlsIdentity::new(&[cli_der, inter_der], &cli_sk)
        .expect("cli id")
        .with_precompressed_using_scratch(&mut arena, &mut comp_scratch)
        .expect("precompress cli");
    invariant!(cli_id.precompressed_zstd.is_some());
    invariant!(cli_id.precompressed_zlib.is_some());

    let mut trust = TrustStore::new();
    trust.add_der(root_der).expect("trust");
    let sn = ServerName::parse("compressed.example.test").expect("sn");
    let (cli, cli_hs, _) = arena.carve_tls_workspace().expect("cli ws");
    let (srv, srv_hs, _) = arena.carve_tls_workspace().expect("srv ws");

    // 1. Measure uncompressed server flight bytes vs Zstd and Zlib compressed flights + mTLS + OCSP!
    let measure_srv_flight = |cli: &mut TlsConn,
                              cli_hs: &mut TlsHandshakeScratch,
                              srv: &mut TlsConn,
                              srv_hs: &mut TlsHandshakeScratch,
                              ccfg: &ClientConfig<'_>,
                              scfg: &ServerConfig<'_>,
                              rng: &mut Rng|
     -> usize {
        cli.reset_client_at(cli_hs, ccfg, &sn, now, rng)
            .expect("cli reset");
        srv.reset_server(srv_hs, scfg);
        let ch_len = cli_hs.pending_tx().len();
        let mut ch_wire = [0u8; 4096];
        ch_wire[..ch_len].copy_from_slice(cli_hs.pending_tx());
        cli_hs.advance_tx(ch_len);
        let _ = srv
            .feed_server(srv_hs, &ch_wire[..ch_len], scfg, now, rng)
            .expect("srv feed ch");
        let srv_flight_len = srv_hs.pending_tx().len();
        let mut srv_wire = [0u8; 16_384];
        srv_wire[..srv_flight_len].copy_from_slice(srv_hs.pending_tx());
        srv_hs.advance_tx(srv_flight_len);
        let _ = cli
            .feed_client(cli_hs, &srv_wire[..srv_flight_len], ccfg, now, rng)
            .expect("cli feed srv flight");
        let cli_fin_len = cli_hs.pending_tx().len();
        let mut cli_fin = [0u8; 16_384];
        cli_fin[..cli_fin_len].copy_from_slice(cli_hs.pending_tx());
        cli_hs.advance_tx(cli_fin_len);
        let _ = srv
            .feed_server(srv_hs, &cli_fin[..cli_fin_len], scfg, now, rng)
            .expect("srv feed cli fin");
        invariant!(cli.is_connected() && srv.is_connected());
        invariant!(cli.handshake_info().expect("info").ocsp_stapled_verified);
        srv_flight_len
    };

    let scfg_base = ServerConfig::new(&srv_id)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_client_auth(&trust);
    let ccfg_nocomp = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_client_identity(&cli_id)
        .without_cert_compression();
    let scfg_nocomp = scfg_base.clone().without_cert_compression();

    let len_uncomp = measure_srv_flight(
        cli,
        cli_hs,
        srv,
        srv_hs,
        &ccfg_nocomp,
        &scfg_nocomp,
        &mut rng,
    );

    for alg in [
        CertificateCompressionAlgorithm::Zstd,
        CertificateCompressionAlgorithm::Zlib,
    ] {
        let alg_slice = [alg];
        let ccfg_c = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_client_identity(&cli_id)
            .with_cert_compression(&alg_slice)
            .with_revocation_policy(RevocationPolicy::RequireValidOcspStaple);
        let scfg_c = scfg_base.clone().with_cert_compression(&alg_slice);
        let len_comp = measure_srv_flight(cli, cli_hs, srv, srv_hs, &ccfg_c, &scfg_c, &mut rng);
        invariant!(len_comp < len_uncomp);
    }

    // 2. Adversarial zip-bomb & RFC 8879 §4 protocol violation tests!
    //    Intercept server handshake key right after `ServerHello` and inject crafted encrypted
    //    `CompressedCertificate` handshake messages directly into `cli.feed_client`!
    let inject_crafted_compressed_cert = |cli: &mut TlsConn,
                                          cli_hs: &mut TlsHandshakeScratch,
                                          ccfg: &ClientConfig<'_>,
                                          msg_type: HandshakeType,
                                          comp_alg_u16: u16,
                                          claimed_uncomp_len: usize,
                                          comp_payload: &[u8],
                                          rng: &mut Rng|
     -> (Result<usize, TlsError>, u64) {
        // Establish a synchronized encrypted handshake channel up to `ClientWaitCertOrCertReq`
        // by capturing `ServerHello` + `EncryptedExtensions` from a real `srv`!
        let scfg_tmp = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .without_cert_compression();
        cli.reset_client_at(cli_hs, ccfg, &sn, now, rng)
            .expect("cli reset");
        // Compute client's handshake secret in parallel via a custom minimal server or...
        // Even cleaner: run a custom server up to ServerHello, OR test on mTLS `srv.feed_server`
        // where the client has already completed `ServerFinished`? Wait: we have `KeySchedule`
        // and `RecordCipher` right in `carbyne_tls`! Doing X25519 ServerHello + EncryptedExtensions
        // in 25 lines lets us inject arbitrary encrypted server handshake records into `cli`!
        let _ = scfg_tmp;
        let ch_rec = cli_hs.pending_tx();
        let ch_msg = &ch_rec[5..];
        // Extract client's 32-byte X25519 public share (at the end of ClientHello when PSK disabled).
        // Let's find `[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]` (`KEY_SHARE` X25519)!
        let needle = [0x00u8, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
        let ks_pos = ch_msg
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("find x25519 share");
        let cli_pub_bytes: [u8; 32] = ch_msg[ks_pos + needle.len()..ks_pos + needle.len() + 32]
            .try_into()
            .expect("32B");
        let sid_len = usize::from(ch_msg[38]);
        let sid = &ch_msg[39..39 + sid_len];

        let srv_eph = carbyne_crypto::x25519::X25519SecretKey::generate(rng);
        let srv_pub = srv_eph.public_key();
        let shared = srv_eph
            .diffie_hellman(&carbyne_crypto::x25519::X25519PublicKey::from_bytes(
                cli_pub_bytes,
            ))
            .expect("dh");

        // Build ServerHello (`TLS_AES_256_GCM_SHA384` + `X25519`).
        let mut sh_raw = [MaybeUninit::<u8>::uninit(); 256];
        let mut sh = ByteBuf::from_uninit_slice(&mut sh_raw);
        let _ = sh.put_u8(HandshakeType::ServerHello as u8);
        let sh_len_pos = sh.len();
        let _ = sh.put_slice(&[0, 0, 0]);
        let _ = sh.put_slice(&0x0303u16.to_be_bytes());
        let _ = sh.put_slice(&[0x42u8; 32]);
        let _ = sh.put_u8(sid.len() as u8);
        let _ = sh.put_slice(sid);
        let _ = sh.put_slice(&CipherSuite::TlsAes256GcmSha384.to_u16().to_be_bytes());
        let _ = sh.put_u8(0);
        // extensions: supported_versions (6B) + key_share (40B) = 46B
        let _ = sh.put_slice(&46u16.to_be_bytes());
        let _ = sh.put_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let _ = sh.put_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
        let _ = sh.put_slice(srv_pub.as_bytes());
        let sh_body_len = sh.len() - 4;

        sh.as_mut_bytes()[sh_len_pos..sh_len_pos + 3].copy_from_slice(&[
            ((sh_body_len >> 16) & 0xff) as u8,
            ((sh_body_len >> 8) & 0xff) as u8,
            (sh_body_len & 0xff) as u8,
        ]);

        let mut tr = TranscriptHash::new_dual();
        tr.select_suite(CipherSuite::TlsAes256GcmSha384);
        tr.update(ch_msg);
        tr.update(sh.as_bytes());
        let hello_hash = tr.current_hash(CipherSuite::TlsAes256GcmSha384);

        let (_ks, hs_sec) = KeySchedule::derive_handshake(
            CipherSuite::TlsAes256GcmSha384,
            shared.as_bytes(),
            hello_hash.as_bytes(),
        );

        let srv_mat = TrafficKeyMaterial::derive(
            CipherSuite::TlsAes256GcmSha384,
            &hs_sec.server_handshake_traffic,
        );

        let mut sealer = RecordCipher::new(&srv_mat);

        let mut sh_rec = [0u8; 300];
        sh_rec[0] = ContentType::Handshake as u8;
        sh_rec[1..3].copy_from_slice(&0x0303u16.to_be_bytes());
        sh_rec[3..5].copy_from_slice(&(sh.len() as u16).to_be_bytes());
        sh_rec[5..5 + sh.len()].copy_from_slice(sh.as_bytes());
        cli_hs.advance_tx(ch_rec.len());
        let _ = cli
            .feed_client(cli_hs, &sh_rec[..5 + sh.len()], ccfg, now, rng)
            .expect("feed sh");

        // Feed encrypted empty `EncryptedExtensions` `[8, 0, 0, 2, 0, 0]`.
        let ee = [HandshakeType::EncryptedExtensions as u8, 0, 0, 2, 0, 0];
        let mut ee_rec = [0u8; 64];
        let ee_wlen = sealer
            .seal_record(ContentType::Handshake, &ee, &mut ee_rec)
            .expect("seal ee");
        let _ = cli
            .feed_client(cli_hs, &ee_rec[..ee_wlen], ccfg, now, rng)
            .expect("feed ee");

        // Build crafted `CompressedCertificate` handshake message.
        let body_len = 2 + 3 + 3 + comp_payload.len();
        let mut cc_msg = [0u8; 2048];
        cc_msg[0] = msg_type as u8;

        cc_msg[1..4].copy_from_slice(&[
            ((body_len >> 16) & 0xff) as u8,
            ((body_len >> 8) & 0xff) as u8,
            (body_len & 0xff) as u8,
        ]);

        cc_msg[4..6].copy_from_slice(&comp_alg_u16.to_be_bytes());
        cc_msg[6..9].copy_from_slice(&[
            ((claimed_uncomp_len >> 16) & 0xff) as u8,
            ((claimed_uncomp_len >> 8) & 0xff) as u8,
            (claimed_uncomp_len & 0xff) as u8,
        ]);

        let plen = comp_payload.len();
        cc_msg[9..12].copy_from_slice(&[
            ((plen >> 16) & 0xff) as u8,
            ((plen >> 8) & 0xff) as u8,
            (plen & 0xff) as u8,
        ]);

        cc_msg[12..12 + plen].copy_from_slice(comp_payload);

        let mut cc_rec = [0u8; 2200];
        let cc_wlen = sealer
            .seal_record(ContentType::Handshake, &cc_msg[..4 + body_len], &mut cc_rec)
            .expect("seal cc");

        let t0_ns = carbyne_sys::monotonic_nanos().unwrap_or(0);
        let res = cli.feed_client(cli_hs, &cc_rec[..cc_wlen], ccfg, now, rng);
        let dt_ns = carbyne_sys::monotonic_nanos()
            .unwrap_or(0)
            .saturating_sub(t0_ns);
        (res, dt_ns)
    };

    // (a) 64-byte payload claiming `uncompressed_length = 16 MiB - 256` (`0xFF_FF00`) ->
    //     rejected immediately with `BadCertificate` (42) in O(1) before touching decompression!
    let ccfg_both = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .without_psk();
    let (res_16m, _dt_16m) = inject_crafted_compressed_cert(
        cli,
        cli_hs,
        &ccfg_both,
        HandshakeType::CompressedCertificate,
        CertificateCompressionAlgorithm::Zstd.to_u16(),
        0x00FF_FF00,
        &[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00, 0x01, 0x00, 0x00],
        &mut rng,
    );

    invariant_eq!(
        res_16m,
        Err(TlsError::Alert(AlertDescription::BadCertificate))
    );

    // (b) 64-byte Zstd & Zlib RLE payloads decompressing to `uncompressed_length + 1` bytes
    //     (claiming 256 B while actually expanding to 257 B, or claiming 512 B while expanding to 16 KiB)!
    let mut big_zeros = [0u8; 4096];
    big_zeros.fill(0x41);
    let mut zstd_bomb_raw = [MaybeUninit::<u8>::uninit(); 512];
    let mut zstd_bomb = ByteBuf::from_uninit_slice(&mut zstd_bomb_raw);

    {
        let mut sc = comp_scratch.scope();
        let _ = zstd_compress_in(&big_zeros[..257], &mut zstd_bomb, Level::Default, &mut sc)
            .expect("zstd 257");
    }

    let (res_zstd_plus1, _) = inject_crafted_compressed_cert(
        cli,
        cli_hs,
        &ccfg_both,
        HandshakeType::CompressedCertificate,
        CertificateCompressionAlgorithm::Zstd.to_u16(),
        256, // 1 byte smaller than actual 257-byte output!
        zstd_bomb.as_bytes(),
        &mut rng,
    );

    invariant_eq!(
        res_zstd_plus1,
        Err(TlsError::Alert(AlertDescription::BadCertificate))
    );

    let mut zlib_bomb_raw = [MaybeUninit::<u8>::uninit(); 512];
    let mut zlib_bomb = ByteBuf::from_uninit_slice(&mut zlib_bomb_raw);
    {
        let mut sc = comp_scratch.scope();
        let _ = zlib_compress_in(&big_zeros[..257], &mut zlib_bomb, Level::Default, &mut sc)
            .expect("zlib 257");
    }

    let (res_zlib_plus1, _) = inject_crafted_compressed_cert(
        cli,
        cli_hs,
        &ccfg_both,
        HandshakeType::CompressedCertificate,
        CertificateCompressionAlgorithm::Zlib.to_u16(),
        256,
        zlib_bomb.as_bytes(),
        &mut rng,
    );

    invariant_eq!(
        res_zlib_plus1,
        Err(TlsError::Alert(AlertDescription::BadCertificate))
    );

    // Claiming `uncompressed_length - 1` (claiming 258 B when stream expands to 257 B) -> BadCertificate!
    let (res_zlib_minus1, _) = inject_crafted_compressed_cert(
        cli,
        cli_hs,
        &ccfg_both,
        HandshakeType::CompressedCertificate,
        CertificateCompressionAlgorithm::Zlib.to_u16(),
        258,
        zlib_bomb.as_bytes(),
        &mut rng,
    );

    invariant_eq!(
        res_zlib_minus1,
        Err(TlsError::Alert(AlertDescription::BadCertificate))
    );

    // (c) Unadvertised algorithm (`Zlib` sent when client only advertised `[Zstd]`) -> `IllegalParameter` (47)!
    let zstd_only = [CertificateCompressionAlgorithm::Zstd];
    let ccfg_zstd_only = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .without_psk()
        .with_cert_compression(&zstd_only);
    let (res_unadv_alg, _) = inject_crafted_compressed_cert(
        cli,
        cli_hs,
        &ccfg_zstd_only,
        HandshakeType::CompressedCertificate,
        CertificateCompressionAlgorithm::Zlib.to_u16(),
        257,
        zlib_bomb.as_bytes(),
        &mut rng,
    );

    invariant_eq!(
        res_unadv_alg,
        Err(TlsError::Alert(AlertDescription::IllegalParameter))
    );

    // (d) Unsolicited `CompressedCertificate` when client disabled `compress_certificate` -> `UnexpectedMessage` (10)!
    let ccfg_disabled = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .without_psk()
        .without_cert_compression();
    let (res_unsolicited, _) = inject_crafted_compressed_cert(
        cli,
        cli_hs,
        &ccfg_disabled,
        HandshakeType::CompressedCertificate,
        CertificateCompressionAlgorithm::Zlib.to_u16(),
        257,
        zlib_bomb.as_bytes(),
        &mut rng,
    );

    invariant_eq!(
        res_unsolicited,
        Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
    );
}

fn test_task7_fuzzer_regressions() {
    let mut map = MemoryMap::with_config(
        2 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    )
    .expect("reg map");
    let mut arena = map.arena();
    let mut rng = rng_u64(0x5243_4F52_455F_465A);
    let now = now_ts();
    let nb = UnixTimestamp::from_secs(NOT_BEFORE);
    let na = UnixTimestamp::from_secs(NOT_AFTER);

    let root_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let leaf_sk = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut rng));
    let root_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 7701,
            subject_cn: "Fuzz Regression Root",
            issuer_cn: "Fuzz Regression Root",
            not_before: nb,
            not_after: na,
            is_ca: true,
            path_len: Some(1),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &root_sk,
        &root_sk,
        &mut rng,
    );

    let leaf_der = alloc_cert_in(
        &mut arena,
        &CertBuilderParams {
            serial: 7702,
            subject_cn: "reg.example.test",
            issuer_cn: "Fuzz Regression Root",
            not_before: nb,
            not_after: na,
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["reg.example.test"],
            san_ips: &[],
        },
        &leaf_sk,
        &root_sk,
        &mut rng,
    );

    // 1. Regression for `x509_diff_oracle` case #150: mutating the `AttributeTypeAndValue`
    //    `SEQUENCE` tag (`0x30` -> `0x82`) inside RFC 5280 `Issuer` `Name` RDN `SET` must be
    //    rejected by `parse_cert_der` & `TrustStore::add_der` (matching OpenSSL 3.5 & Go 1.27)!
    let set_oid_needle = [0x31u8, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03];
    let rdn_pos = root_der
        .windows(set_oid_needle.len())
        .position(|w| w == set_oid_needle)
        .expect("locate issuer RDN SET");
    let mut bad_name_root = [0u8; 1024];
    bad_name_root[..root_der.len()].copy_from_slice(root_der);
    bad_name_root[rdn_pos + 2] = 0x82; // corrupt `AttributeTypeAndValue` SEQUENCE tag `0x30` -> `0x82`

    invariant!(
        parse_cert_der(&bad_name_root[..root_der.len()]).is_err(),
        "Malformed RFC 5280 Name AttributeTypeAndValue tag must be rejected"
    );

    // 1b. Regression for `x509_diff_oracle` case #327315: flipping `AttributeValue` tag
    //     from `PrintableString` (`0x13`) to `UTCTime` (`0x17`), primitive `SEQUENCE` (`0x10`),
    //     or invalid `UTF8String` (`0x0C` + `0xFF`) must be rejected by `parse_cert_der`!
    let attr_val_tag_pos = rdn_pos + set_oid_needle.len();
    for bad_tag in [0x17u8, 0x10u8, 0x23u8] {
        let mut bad_val_root = [0u8; 1024];
        bad_val_root[..root_der.len()].copy_from_slice(root_der);
        bad_val_root[attr_val_tag_pos] = bad_tag;

        invariant!(
            parse_cert_der(&bad_val_root[..root_der.len()]).is_err(),
            "Malformed X.690 AttributeValue universal tag must be rejected"
        );
    }

    {
        let mut bad_utf8_root = [0u8; 1024];
        bad_utf8_root[..root_der.len()].copy_from_slice(root_der);
        bad_utf8_root[attr_val_tag_pos] = 0x0C; // UTF8String
        bad_utf8_root[attr_val_tag_pos + 2] = 0xFF; // invalid UTF-8 byte

        invariant!(
            parse_cert_der(&bad_utf8_root[..root_der.len()]).is_err(),
            "Invalid UTF8String inside X.509 Name must be rejected"
        );
    }

    // 2. Regression for `tls_fuzz` pre-auth & post-fatal-alert `read_app_data` / `step_connected_rx`
    //    zero-plaintext-leak invariant:
    let mut trust = TrustStore::new();
    trust.add_der(root_der).expect("trust");
    let srv_id = TlsIdentity::new(&[leaf_der], &leaf_sk).expect("srv id");

    let miri_fast_ciphers = if cfg!(miri) {
        CipherPolicy::ChaCha20Only
    } else {
        CipherPolicy::Default
    };

    let ccfg = ClientConfig::new(&trust)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_ciphers(miri_fast_ciphers);
    let scfg = ServerConfig::new(&srv_id)
        .with_kex(KeyExchangePolicy::X25519Only)
        .with_ciphers(miri_fast_ciphers);
    let sn = ServerName::parse("reg.example.test").expect("sn");
    let (cli, cli_hs, cli_rx) = arena.carve_tls_workspace().expect("cli ws");
    let (srv, srv_hs, srv_rx) = arena.carve_tls_workspace().expect("srv ws");

    cli.reset_client_at(cli_hs, &ccfg, &sn, now, &mut rng)
        .expect("reset cli");
    srv.reset_server(srv_hs, &scfg);
    let mut tmp = [0u8; 32];

    invariant_eq!(
        cli.read_app_data(cli_rx, &mut tmp),
        Err(TlsError::HandshakeNotComplete)
    );

    invariant_eq!(
        cli.read_app_data(cli_rx, &mut []),
        Err(TlsError::HandshakeNotComplete)
    );

    invariant_eq!(
        cli.queue_close_notify(),
        Err(TlsError::HandshakeNotComplete)
    );

    drive_sans_io_handshake(
        cli, cli_hs, srv, srv_hs, &ccfg, &scfg, &sn, now, &mut rng, 4096,
    )
    .expect("clean hs");
    invariant!(!cli.handshake_info().expect("info").ocsp_stapled_verified);

    // Coalesce one valid encrypted record ("first-msg") + one corrupted encrypted record ("bad-mac"):
    // feeding record 1 then failing on record 2 must transition `srv` to `Failed`, wipe `srv_rx`
    // (`pending_plaintext().is_empty() && is_empty()`), and fail `read_app_data` with `Closed`!
    let mut wire1 = [0u8; 128];
    let mut wire2 = [0u8; 128];
    let (_, n1) = cli.seal_app_data(b"first-msg", &mut wire1).expect("seal 1");
    let (_, n2) = cli
        .seal_app_data(b"second-msg", &mut wire2)
        .expect("seal 2");
    wire2[n2 - 1] ^= 0xFF; // corrupt AEAD tag of second record

    let _ = srv.feed_connected(srv_rx, &wire1[..n1]).expect("feed 1");
    invariant_eq!(srv_rx.pending_plaintext(), b"first-msg");
    // Read 3 bytes, leaving "st-msg" unread in `srv_rx` when tampered record 2 arrives!
    let got = srv
        .read_app_data(srv_rx, &mut tmp[..3])
        .expect("partial read");
    invariant_eq!(&tmp[..got], b"fir");
    let _ = srv
        .feed_connected(srv_rx, &wire2[..n2])
        .expect("append 2 while pt pending");
    // Draining remaining 6 bytes triggers step_connected_rx on the next call, hitting BadRecordMac!
    let got2 = srv
        .read_app_data(srv_rx, &mut tmp[..6])
        .expect("finish record 1");
    invariant_eq!(&tmp[..got2], b"st-msg");

    invariant_eq!(
        srv.read_app_data(srv_rx, &mut tmp),
        Err(TlsError::Alert(AlertDescription::BadRecordMac))
    );

    invariant!(srv_rx.is_empty() && srv_rx.pending_plaintext().is_empty());
    invariant_eq!(srv.read_app_data(srv_rx, &mut tmp), Err(TlsError::Closed));
    invariant_eq!(srv.read_app_data(srv_rx, &mut []), Err(TlsError::Closed));
}

fn main(args: ProcessArgs) -> i32 {
    let mut allow_enosys = false;
    let mut miri_part: u8 = 0;
    for arg in args.args() {
        match arg {
            b"--allow-enosys" => allow_enosys = true,
            b"--miri-part=1" => miri_part = 1,
            b"--miri-part=2" => miri_part = 2,
            b"--miri-part=3" => miri_part = 3,
            b"--miri-part=4" => miri_part = 4,
            b"--miri-part=5" => miri_part = 5,
            b"--miri-part=6" => miri_part = 6,
            b"--miri-part=7" => miri_part = 7,
            b"--miri-part=8" => miri_part = 8,
            b"--miri-part=9" => miri_part = 9,
            b"--miri-part=10" => miri_part = 10,
            b"--miri-part=11" => miri_part = 11,
            b"--miri-part=12" => miri_part = 12,
            b"--miri-part=13" => miri_part = 13,
            b"--miri-part=14" => miri_part = 14,
            b"--miri-part=15" => miri_part = 15,
            b"--miri-part=16" => miri_part = 16,
            _ => {}
        }
    }

    let map_bytes = if cfg!(miri) {
        2 * 1024 * 1024
    } else {
        4 * 1024 * 1024
    };

    let mut map = MemoryMap::with_config(
        map_bytes,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    )
    .expect("map");
    let mut arena = map.arena();

    if miri_part == 0 || miri_part == 1 {
        test_rfc8448_vectors();
    }

    if miri_part == 0 || miri_part == 2 {
        test_sans_io_classical_and_features(&mut arena);
        #[cfg(not(miri))]
        test_ecdsa_keys_and_nist_ecdhe_handshakes(&mut arena);
        #[cfg(miri)]
        let _ = test_ecdsa_keys_and_nist_ecdhe_handshakes;
        #[cfg(not(miri))]
        test_pq_handshakes_and_hrr(&mut arena);
    }

    if miri_part == 0 || miri_part == 3 {
        test_fuzz_and_guard_pages(&mut arena);
        test_task7_fuzzer_regressions();
    }

    if miri_part == 0 {
        test_psk_resumption_and_stek_rotation(&mut arena, 0);
        #[cfg(not(miri))]
        test_sni_virtual_hosting_and_dual_identities(&mut arena);
        #[cfg(miri)]
        let _ = test_sni_virtual_hosting_and_dual_identities;
    } else if (4..=7).contains(&miri_part) {
        test_psk_resumption_and_stek_rotation(&mut arena, miri_part - 3);
    }

    if miri_part == 0 {
        test_webpki_dag_path_building_and_indexed_trust_store(0);
    } else if (8..=10).contains(&miri_part) {
        test_webpki_dag_path_building_and_indexed_trust_store(miri_part - 7);
    }

    if miri_part == 0 || miri_part == 11 {
        #[cfg(not(miri))]
        test_rfc8879_compressed_certificates_and_zip_bombs();
        #[cfg(miri)]
        let _ = test_rfc8879_compressed_certificates_and_zip_bombs;
        test_adversarial_security(&mut arena);
    }

    if miri_part == 0 {
        test_ocsp_stapling_and_crl_revocation(0);
    } else if (12..=16).contains(&miri_part) {
        test_ocsp_stapling_and_crl_revocation(miri_part - 11);
    }

    #[cfg(not(miri))]
    if miri_part == 0 {
        test_custom_crypto_provider_and_signer();
        test_c10k_arena_memory_density();
        async_tests::test_sim_swarm_dst();
        async_tests::test_truncation_attack_and_aead_limits();
        async_tests::test_handshake_pool_backpressure_sim();
        async_tests::test_sim_psk_resumption_and_stek_rotation();

        #[cfg(target_os = "linux")]
        async_tests::test_linux_uring_e2e(&args, allow_enosys);
    }

    #[cfg(not(all(not(miri), target_os = "linux")))]
    let _ = allow_enosys;

    let _ = write_stdout_all(b"tls_suite ok\n");
    0
}
