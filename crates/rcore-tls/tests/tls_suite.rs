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

use rcore_alloc::{Arena, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
use rcore_bytes::ByteBuf;
use rcore_crypto::ed25519::Ed25519SigningKey;
#[cfg(not(miri))]
use rcore_crypto::mldsa::{MlDsa44SigningKey, MlDsa65SigningKey, MlDsa87SigningKey};
use rcore_encoding::base64;
use rcore_net::{IpAddr, Ipv4Addr, Ipv6Addr};
use rcore_rand::{Rng, Seed};
use rcore_sys::{ProcessArgs, invariant, invariant_eq, write_stdout_all};
use rcore_time::UnixTimestamp;
use rcore_tls::{
    AlertDescription, AlertLevel, ArenaTlsExt, CertBuilderParams, CipherPolicy, CipherSuite,
    ClientConfig, ContentType, KeyExchangePolicy, KeySchedule, NamedGroup, RecordCipher,
    RecordError, ServerConfig, ServerName, SignatureScheme, TlsConn, TlsError, TlsIdentity,
    TlsSigningKey, TrafficKeyMaterial, TranscriptHash, TrustStore, VerifyPurpose, X509Error,
    build_cert_der, compute_finished_verify_data, next_traffic_secret, parse_cert_der,
    parse_pem_block, verify_cert_chain, verify_finished_data,
};

rcore_sys::entry!(main);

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

    let (ks, hs) = KeySchedule::derive_handshake(suite, &ecdhe, &ch_sh_th);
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

    let (ks384, hs384) = KeySchedule::derive_handshake(suite384, &[0x42u8; 64], th1.as_bytes());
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

    // Record layer AEAD seal/open + tamper detection across all 3 cipher suites.
    for s in [
        CipherSuite::TlsAes256GcmSha384,
        CipherSuite::TlsChaCha20Poly1305Sha256,
        CipherSuite::TlsAes128GcmSha256,
    ] {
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
    use rcore_crypto::asn1::{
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
            subject_cn: "rcore-test-root-ca",
            issuer_cn: "rcore-test-root-ca",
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
            subject_cn: "rcore-test-inter-ca",
            issuer_cn: "rcore-test-root-ca",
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
            subject_cn: "rcore-test-leaf",
            issuer_cn: "rcore-test-inter-ca",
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
    srv: &mut TlsConn,
    ccfg: &ClientConfig<'_>,
    scfg: &ServerConfig<'_>,
    sni: &ServerName,
    now: UnixTimestamp,
    rng: &mut Rng,
    chunk_size: usize,
) -> Result<(), (bool, TlsError)> {
    cli.reset_client(ccfg, sni, rng).map_err(|e| (true, e))?;
    srv.reset_server(scfg);
    let mut tmp = [0u8; 4096];
    for _ in 0..512 {
        let mut progressed = false;
        while !cli.pending_tx().is_empty() {
            let n = cli.pending_tx().len().min(chunk_size).min(tmp.len());
            tmp[..n].copy_from_slice(&cli.pending_tx()[..n]);
            cli.advance_tx(n);
            let mut off = 0;
            while off < n {
                let c = srv
                    .feed_server(&tmp[off..n], scfg, now, rng)
                    .map_err(|e| (false, e))?;
                if c == 0 {
                    break;
                }
                off += c;
            }
            progressed = true;
        }
        while !srv.pending_tx().is_empty() {
            let n = srv.pending_tx().len().min(chunk_size).min(tmp.len());
            tmp[..n].copy_from_slice(&srv.pending_tx()[..n]);
            srv.advance_tx(n);
            let mut off = 0;
            while off < n {
                let c = cli
                    .feed_client(&tmp[off..n], ccfg, now, rng)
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
            && cli.pending_tx().is_empty()
            && srv.pending_tx().is_empty()
        {
            return Ok(());
        }
        if !progressed {
            return Err((true, TlsError::Internal));
        }
    }
    Err((true, TlsError::Internal))
}

fn pump_connected(from: &mut TlsConn, to: &mut TlsConn, chunk: usize) -> Result<(), TlsError> {
    let mut tmp = [0u8; 4096];
    while !from.pending_tx().is_empty() {
        let n = from.pending_tx().len().min(chunk).min(tmp.len());
        tmp[..n].copy_from_slice(&from.pending_tx()[..n]);
        from.advance_tx(n);
        let mut off = 0;
        while off < n {
            let c = to.feed_connected(&tmp[off..n])?;
            if c == 0 {
                break;
            }
            off += c;
        }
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
        &["api.rcore.internal", "*.svc.rcore.internal"],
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
    let mut cli_cert_der = [0u8; 8192];
    let cli_cert_len = build_cert_into(
        &CertBuilderParams {
            serial: 99,
            subject_cn: "rcore-client",
            issuer_cn: "rcore-test-root-ca",
            not_before: UnixTimestamp::from_secs(NOT_BEFORE),
            not_after: UnixTimestamp::from_secs(NOT_AFTER),
            is_ca: false,
            path_len: None,
            server_auth: false,
            client_auth: true,
            san_dns: &["client.rcore.internal"],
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
    let cli_id = TlsIdentity::new(&[&cli_cert_der[..cli_cert_len]], &cli_k).expect("cli_id");
    #[cfg(miri)]
    let _ = cli_id;

    let cli = arena.carve_tls_conn().expect("cli");
    let srv = arena.carve_tls_conn().expect("srv");

    let suites: &[(CipherPolicy, CipherSuite)] = if cfg!(miri) {
        &[(CipherPolicy::Aes256Only, CipherSuite::TlsAes256GcmSha384)]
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
        let ccfg = ClientConfig::new(&trust)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(cp)
            .with_alpn(&["h2", "http/1.1"]);
        let scfg = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::X25519Only)
            .with_ciphers(cp)
            .with_alpn(&["h2"]);
        let sni = ServerName::parse("worker1.svc.rcore.internal").expect("sni");
        drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sni, now_ts(), &mut rng, 173).expect("hs");

        let ci = cli.handshake_info().expect("ci");
        let si = srv.handshake_info().expect("si");
        invariant_eq!(ci.cipher_suite, expected_suite);
        invariant_eq!(si.cipher_suite, expected_suite);
        invariant_eq!(ci.named_group, NamedGroup::X25519);
        invariant!(!ci.used_hello_retry);
        invariant_eq!(
            ci.alpn.as_ref().map(rcore_bytes::InlineStr::as_str),
            Some("h2")
        );
        invariant_eq!(
            si.sni.as_ref().map(rcore_bytes::InlineStr::as_str),
            Some("worker1.svc.rcore.internal")
        );

        let n1 = cli.write_app_data(b"before-key-update").expect("w1");
        invariant_eq!(n1, 17);
        pump_connected(cli, srv, 7).expect("p1");
        let mut rbuf = [0u8; 64];
        let r1 = srv.read_app_data(&mut rbuf);
        invariant_eq!(&rbuf[..r1], b"before-key-update");

        cli.initiate_key_update(true).expect("ku");
        let n2 = cli.write_app_data(b"after-key-update").expect("w2");
        invariant_eq!(n2, 16);
        pump_connected(cli, srv, 13).expect("p2");
        let r2 = srv.read_app_data(&mut rbuf);
        invariant_eq!(&rbuf[..r2], b"after-key-update");
        let n3 = srv.write_app_data(b"server-rotated-ok").expect("w3");
        invariant_eq!(n3, 17);
        pump_connected(srv, cli, 11).expect("p3");
        let r3 = cli.read_app_data(&mut rbuf);
        invariant_eq!(&rbuf[..r3], b"server-rotated-ok");

        cli.queue_close_notify().expect("cn");
        pump_connected(cli, srv, 64).expect("p4");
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
        drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &ip_name, now_ts(), &mut rng, 1024)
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
        let sni = ServerName::parse("api.rcore.internal").expect("sni");
        let err = drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sni, now_ts(), &mut rng, 1024);
        invariant!(err.is_err());
    }

    // Multi-record 40 KiB transfer + backpressure test.
    #[cfg(not(miri))]
    {
        let ccfg = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
        let scfg = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::X25519Only);
        let sni = ServerName::parse("api.rcore.internal").expect("sni");
        drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sni, now_ts(), &mut rng, 4096)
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
        while rlen < total_len {
            if sent < total_len {
                let w = cli
                    .write_app_data(&payload[sent..total_len])
                    .expect("write");
                sent += w;
            }
            while !cli.pending_tx().is_empty() && srv.rx_wire_space() > 0 {
                let take = cli.pending_tx().len().min(srv.rx_wire_space()).min(2048);
                let mut wire = [0u8; 2048];
                wire[..take].copy_from_slice(&cli.pending_tx()[..take]);
                cli.advance_tx(take);
                let c = srv.feed_connected(&wire[..take]).expect("feed");
                invariant_eq!(c, take);
            }
            let _ = srv.feed_connected(&[]).expect("drain");
            let got = srv.read_app_data(&mut recvd[rlen..total_len]);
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
    let cli = arena.carve_tls_conn().expect("cli");
    let srv = arena.carve_tls_conn().expect("srv");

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
            &["pq.rcore.internal"],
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
        let sni = ServerName::parse("pq.rcore.internal").expect("sni");

        drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sni, now_ts(), &mut rng, 512).expect("pq");
        let ci = cli.handshake_info().expect("ci");
        invariant_eq!(ci.named_group, NamedGroup::X25519MlKem768);
        invariant_eq!(ci.cipher_suite, CipherSuite::TlsAes256GcmSha384);
        invariant_eq!(ci.peer_sig_scheme, Some(SignatureScheme::MlDsa65));
        invariant!(!ci.used_hello_retry);

        // HRR: Client PqFirst vs Server X25519Only
        let scfg_x = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::X25519Only);
        drive_sans_io_handshake(cli, srv, &ccfg, &scfg_x, &sni, now_ts(), &mut rng, 512)
            .expect("hrr1");
        let ci_hrr = cli.handshake_info().expect("ci_hrr");
        invariant_eq!(ci_hrr.named_group, NamedGroup::X25519);
        invariant!(ci_hrr.used_hello_retry);

        // HRR: Client PqFirst vs Server Cnsa20 (prefers MLKEM1024)
        let scfg_cnsa = ServerConfig::new(&srv_id)
            .with_kex(KeyExchangePolicy::Cnsa20)
            .with_ciphers(CipherPolicy::Aes256Only);
        invariant_eq!(
            drive_sans_io_handshake(cli, srv, &ccfg, &scfg_cnsa, &sni, now_ts(), &mut rng, 512),
            Ok(())
        );
        let ci_cnsa = cli.handshake_info().expect("ci_cnsa");
        invariant_eq!(ci_cnsa.named_group, NamedGroup::MlKem1024);
        invariant!(ci_cnsa.used_hello_retry);

        // Policy rejection: Client X25519Only vs Server PqOnly -> HandshakeFailure!
        let ccfg_x = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
        let scfg_pq = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::PqOnly);
        let res =
            drive_sans_io_handshake(cli, srv, &ccfg_x, &scfg_pq, &sni, now_ts(), &mut rng, 512);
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
                san_dns: &["cnsa.rcore.internal"],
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
        let sni = ServerName::parse("cnsa.rcore.internal").expect("sni");
        invariant_eq!(
            drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sni, now_ts(), &mut rng, 1024),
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
                san_dns: &["d44.rcore.internal"],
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
        let sni = ServerName::parse("d44.rcore.internal").expect("sni");
        invariant_eq!(
            drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sni, now_ts(), &mut rng, 1024),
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
            subject_cn: "rcore-test-inter-ca",
            issuer_cn: "rcore-test-root-ca",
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
            subject_cn: "rcore-test-root-ca",
            issuer_cn: "rcore-test-root-ca",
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
                subject_cn: "rcore-test-root-ca",
                issuer_cn: "rcore-test-root-ca",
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
        for (is_excluded, constraint_dns, expect_ok) in [
            (false, "example.com", true),
            (false, ".example.com", true),
            (false, "sub.example.com", false),
            (true, "sub.example.com", false),
            (true, "", false),
        ] {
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
        let cli = arena.carve_tls_conn().expect("cli");
        let srv = arena.carve_tls_conn().expect("srv");
        let srv_id = TlsIdentity::new(&[chain.leaf(), chain.inter()], &leaf_k).expect("srv_id");
        let ccfg = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
        let scfg = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::X25519Only);
        cli.reset_client(&ccfg, &sn_ok, &mut rng).expect("rc");
        srv.reset_server(&scfg);
        let mut ch_buf = [0u8; 4096];
        let ch_len = cli.pending_tx().len();
        ch_buf[..ch_len].copy_from_slice(cli.pending_tx());
        cli.advance_tx(ch_len);
        let _ = srv
            .feed_server(&ch_buf[..ch_len], &scfg, now_ts(), &mut rng)
            .expect("fs");
        let mut sh_flight = [0u8; 8192];
        let sh_len = srv.pending_tx().len();
        sh_flight[..sh_len].copy_from_slice(srv.pending_tx());
        srv.advance_tx(sh_len);
        sh_flight[35..43].copy_from_slice(b"DOWNGRD\x01");
        let dg_res = cli.feed_client(&sh_flight[..sh_len], &ccfg, now_ts(), &mut rng);
        invariant_eq!(
            dg_res,
            Err(TlsError::Alert(AlertDescription::IllegalParameter))
        );

        cli.reset_client(&ccfg, &sn_ok, &mut rng).expect("rc2");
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
            cli.feed_client(&fake_app, &ccfg, now_ts(), &mut rng),
            Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
        );

        drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sn_ok, now_ts(), &mut rng, 4096)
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
            cli.feed_connected(&post_ccs),
            Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
        );

        // Pre-ClientHello CCS MUST also be rejected by server!
        srv.reset_server(&scfg);
        invariant_eq!(
            srv.feed_server(&post_ccs, &scfg, now_ts(), &mut rng),
            Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
        );

        // Unencrypted outer Alert injected AFTER handshake encryption is active MUST be rejected!
        drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sn_ok, now_ts(), &mut rng, 4096)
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
            srv.feed_connected(&unauth_plaintext_alert),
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
                srv,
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

        // 0-byte ApplicationData control-record flood defense + UserCanceled warning handling:
        drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sn_ok, now_ts(), &mut rng, 4096)
            .expect("hs_flood");
        for i in 0..33u8 {
            let _ = cli.write_app_data(&[]);
            // Manually emit a 0-byte ApplicationData record via initiate_key_update(false) to test control cap!
            cli.initiate_key_update(false).expect("ku");
            let mut kbuf = [0u8; 128];
            let klen = cli.pending_tx().len();
            kbuf[..klen].copy_from_slice(cli.pending_tx());
            cli.advance_tx(klen);
            let res = srv.feed_connected(&kbuf[..klen]);
            if i < 32 {
                invariant!(res.is_ok());
            } else {
                invariant_eq!(
                    res,
                    Err(TlsError::Alert(AlertDescription::UnexpectedMessage))
                );
            }
        }

        drive_sans_io_handshake(cli, srv, &ccfg, &scfg, &sn_ok, now_ts(), &mut rng, 4096)
            .expect("hs2");
        let _ = cli.write_app_data(b"authenticated payload").expect("w");
        let mut wire = [0u8; 256];
        let wlen = cli.pending_tx().len();
        wire[..wlen].copy_from_slice(cli.pending_tx());
        cli.advance_tx(wlen);
        wire[wlen - 3] ^= 0x04;
        invariant_eq!(
            srv.feed_connected(&wire[..wlen]),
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
    let ccfg = ClientConfig::new(&trust).with_kex(KeyExchangePolicy::X25519Only);
    let scfg = ServerConfig::new(&srv_id).with_kex(KeyExchangePolicy::X25519Only);
    let sni = ServerName::parse("fuzz.local").expect("sni");

    let cli = arena.carve_tls_conn().expect("cli");
    let srv = arena.carve_tls_conn().expect("srv");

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
            let _ = cli.reset_client(&ccfg, &sni, &mut rng);
            let _ = cli.feed_client(&buf[..len], &ccfg, now_ts(), &mut rng);
        }
        srv.reset_server(&scfg);
        let _ = srv.feed_server(&buf[..len], &scfg, now_ts(), &mut rng);
    }
    #[cfg(miri)]
    let _ = (
        cli,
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
            srv.reset_server(&scfg);
            let _ = srv.feed_server(slice, &scfg, now_ts(), &mut rng);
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
    use rcore_io::{IoPool, IoPoolConfig, StreamBuf, bind_tcp_listener, open_tcp_socket};
    use rcore_net::{SocketAddr, SocketAddrV4};
    use rcore_runtime::{RuntimeError, ShardConfig, UringReactor, UringReactorConfig};
    use rcore_sim::{LinkState, SimConfig, SimEngine, SwarmProfile};
    use rcore_sys::ShardId;
    use rcore_time::{Duration, OsClock};
    use rcore_tls::TlsStream;

    fn run_sim_tls_once(
        seed: u64,
        kex: KeyExchangePolicy,
        tcp_split_ppm: u32,
        short_write_ppm: u32,
        net_bitflip_ppm: u32,
        do_partition: bool,
    ) -> (Result<bool, ()>, u64) {
        let mut sim_mem = rcore_sim::map_sim_memory(8 * 1024 * 1024).expect("sim mem");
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
                san_dns: &["sim.rcore.internal"],
                san_ips: &[],
            },
            &leaf_k,
            &root_k,
            &mut key_rng,
            &mut leaf_der,
        );

        let (listener, srv_addr) = sim.bind_tcp_listener(0, 8443).expect("listen");
        let cli_conn = sim.open_tcp_socket(1).expect("cli sock");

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
                let accept_fut =
                    TlsStream::accept(ctx0, pool0, conn, srv_tls, scfg, now_ts(), &mut rng, None);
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
                let sni = ServerName::parse("sim.rcore.internal").expect("sni");
                let connect_fut = TlsStream::connect(
                    ctx1,
                    pool1,
                    cli_conn,
                    cli_tls,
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
                    info.alpn.as_ref().map(rcore_bytes::InlineStr::as_str),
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
            let _ = sim.run_until(50_000_000, 10_000);
            sim.net_mut().set_symmetric_partition(0, 1, LinkState::Up);
        }
        let _ = sim.run_until(2_000_000_000, 300_000);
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
            Err(_) => rcore_sys::exit(201),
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
        let cli_sock = open_tcp_socket(false).expect("cli sock");

        let cli_tls = arena.carve_tls_conn().expect("cli tls");
        let srv_tls = arena.carve_tls_conn().expect("srv tls");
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
            let mut tls =
                TlsStream::accept(ctx, pool, conn, srv_tls, scfg, now_ts(), &mut srng, None)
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
        use core::cell::Cell;
        use rcore_crypto::Ed25519SigningKey;
        use rcore_sim::map_sim_memory;
        use rcore_tls::{
            AES_GCM_MAX_RECORDS, CHACHA20_MAX_RECORDS, KeySchedule, RecordCipher, TlsStreamError,
            TrafficKeyMaterial,
        };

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
        let cli_tls = arena.carve_tls_conn().expect("ct");
        let srv_tls = arena.carve_tls_conn().expect("st");
        let trunc_detected: &_ = arena.alloc_val(Cell::new(false)).expect("flag");

        if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
            let _ = sim.spawn_on(0, ShardId::ZERO, async move {
                let mut srng = rng_u64(0x7201_0003);
                let conn = ctx0.accept(&ln, None).await.expect("accept");
                let mut tls =
                    TlsStream::accept(ctx0, pool0, conn, srv_tls, scfg, now_ts(), &mut srng, None)
                        .await
                        .expect("accept tls");
                tls.write_all(ctx0, pool0, b"partial-data", None)
                    .await
                    .expect("w");
                // Deliberately close raw TCP WITHOUT sending TLS `close_notify` (truncation attack!).
                let (raw_tcp, _) = tls.into_inner();
                let _ = ctx0
                    .shutdown(&raw_tcp, rcore_io::ShutdownHow::Write, None)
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

        let _ = sim.run_until(2_000_000_000, 100_000);
        invariant!(trunc_detected.get());
    }
}

fn main(args: ProcessArgs) -> i32 {
    let mut allow_enosys = false;
    for arg in args.args() {
        if arg == b"--allow-enosys" {
            allow_enosys = true;
        }
    }

    let mut map = MemoryMap::with_config(
        4 * 1024 * 1024,
        MapConfig {
            guard: GuardPolicy::None,
            huge_pages: HugePagePolicy::None,
            ..MapConfig::for_page_size(4096)
        },
    )
    .expect("map");
    let mut arena = map.arena();

    test_rfc8448_vectors();
    test_sans_io_classical_and_features(&mut arena);
    #[cfg(not(miri))]
    test_pq_handshakes_and_hrr(&mut arena);
    test_adversarial_security(&mut arena);
    test_fuzz_and_guard_pages(&mut arena);

    #[cfg(not(miri))]
    async_tests::test_sim_swarm_dst();
    #[cfg(not(miri))]
    async_tests::test_truncation_attack_and_aead_limits();

    #[cfg(all(not(miri), target_os = "linux"))]
    async_tests::test_linux_uring_e2e(&args, allow_enosys);
    #[cfg(not(all(not(miri), target_os = "linux")))]
    let _ = allow_enosys;

    let _ = write_stdout_all(b"tls_suite ok\n");
    0
}
