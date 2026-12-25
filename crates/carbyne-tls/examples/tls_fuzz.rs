//! Freestanding `#![no_std]` `#![no_main]` stateful sans-I/O TLS 1.3 transcript & record fuzzer.
//!
//! Exercises client & server state machines across full 1-RTT, HRR 2-RTT, mTLS, PSK 1-RTT
//! resumption, RFC 8879 `zlib`/`zstd` `CompressedCertificate`, OCSP stapling, `KeyUpdate`,
//! `NewSessionTicket`, and `close_notify` under adversarial record splicing, fragmentation,
//! content-type interleaving, state-order skips, duplicate extensions, length overflows, and
//! cryptographic/AEAD tampering.
//!
//! Usage: `tls_fuzz [--seed <u64>] [--iters <N>]`

#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::similar_names
)]

use core::cell::RefCell;
use core::mem::MaybeUninit;

use carbyne_alloc::{Align, Arena, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_collections::InlineVec;
use carbyne_crypto::ed25519::Ed25519SigningKey;
use carbyne_crypto::mldsa::MlDsa65;
use carbyne_crypto::p256::EcdsaP256SigningKey;
use carbyne_rand::{SecureRng, Seed};
use carbyne_sys::{ProcessArgs, invariant, invariant_eq, write_stderr_all, write_stdout_all};
use carbyne_time::UnixTimestamp;
use carbyne_tls::{
    AlertDescription, AlertLevel, ArenaTlsExt, CertBuilderParams, CertificateCompressionAlgorithm,
    CipherPolicy, ClientConfig, ConnectedRecord, ContentType, KeyExchangePolicy, OcspCertStatus,
    OcspResponseBuilderParams, RevocationPolicy, ServerConfig, ServerName, SessionTicketStore,
    TicketKey, TicketKeyRing, TlsConn, TlsError, TlsHandshakeScratch, TlsIdentity, TlsPools,
    TlsRxScratch, TlsSessionCache, TlsSigningKey, TrustStore, build_cert_der,
    build_ocsp_response_der,
};

carbyne_sys::entry!(main);

const NOW_SECS: i64 = 1_750_000_000;
const FLIGHT_CAP: usize = 65_536;

fn parse_u64_arg(bytes: &[u8]) -> Option<u64> {
    if let Some(hex) = bytes
        .strip_prefix(b"0x")
        .or_else(|| bytes.strip_prefix(b"0X"))
    {
        if hex.is_empty() {
            return None;
        }

        let mut acc = 0u64;
        for &b in hex {
            let nib = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };

            acc = acc.checked_mul(16)?.checked_add(u64::from(nib))?;
        }

        Some(acc)
    } else {
        if bytes.is_empty() {
            return None;
        }

        let mut acc = 0u64;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }

            acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        }

        Some(acc)
    }
}

fn write_u64_dec(buf: &mut [u8], pos: &mut usize, mut v: u64) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }

    let s = &tmp[i..];
    buf[*pos..*pos + s.len()].copy_from_slice(s);
    *pos += s.len();
}

fn write_u64_hex(buf: &mut [u8], pos: &mut usize, v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    buf[*pos..*pos + 2].copy_from_slice(b"0x");
    *pos += 2;

    for shift in (0..16).rev() {
        let nib = ((v >> (shift * 4)) & 0xF) as usize;
        buf[*pos] = HEX[nib];
        *pos += 1;
    }
}

fn alloc_cert<'a>(
    arena: &mut Arena<'a>,
    params: &CertBuilderParams<'_>,
    subj_key: &TlsSigningKey,
    iss_key: &TlsSigningKey,
    rng: &mut SecureRng,
) -> &'a [u8] {
    let mut raw = [MaybeUninit::<u8>::uninit(); 12_288];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw);
    let _ = build_cert_der(params, subj_key, iss_key, rng, &mut bb).unwrap();
    let out = arena.alloc_copied(bb.len(), 0u8).unwrap();
    out.copy_from_slice(bb.as_bytes());
    out
}

fn drain_hs_tx(hs: &mut TlsHandshakeScratch, out: &mut InlineVec<u8, FLIGHT_CAP>) {
    out.clear();
    let pending = hs.pending_tx();
    let take = pending.len().min(out.remaining());
    let _ = out.try_extend_copied(&pending[..take]);
    hs.advance_tx(take);
}

struct SharedFixtures<'a> {
    trust_store: TrustStore<'a>,
    client_trust_store: TrustStore<'a>,
    server_ed_id: TlsIdentity<'a>,
    server_p256_ocsp_id: TlsIdentity<'a>,
    server_pq_comp_id: TlsIdentity<'a>,
    client_mtls_id: TlsIdentity<'a>,
    server_name: ServerName,
}

struct WorkerWorkspace<'a> {
    pools: TlsPools<'a>,
    flight_a: &'a mut InlineVec<u8, FLIGHT_CAP>,
    flight_b: &'a mut InlineVec<u8, FLIGHT_CAP>,
    app_wire: &'a mut [u8],
    stek_ring: RefCell<TicketKeyRing>,
    session_cache: RefCell<TlsSessionCache<'a>>,
}

fn build_fixtures<'a>(arena: &mut Arena<'a>, rng: &mut SecureRng) -> SharedFixtures<'a> {
    let not_before = UnixTimestamp::from_secs(NOW_SECS - 86_400);
    let not_after = UnixTimestamp::from_secs(NOW_SECS + 86_400 * 30);

    // 1. Ed25519 Root + Server Leaf
    let ed_ca_key = TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(&[0x11u8; 32]));
    let ed_leaf_key = TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(&[0x12u8; 32]));
    let ed_ca_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 1,
            subject_cn: "Fuzz Ed25519 Root",
            issuer_cn: "Fuzz Ed25519 Root",
            not_before,
            not_after,
            is_ca: true,
            path_len: Some(2),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &ed_ca_key,
        &ed_ca_key,
        rng,
    );

    let ed_leaf_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 2,
            subject_cn: "fuzz.example.test",
            issuer_cn: "Fuzz Ed25519 Root",
            not_before,
            not_after,
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["fuzz.example.test", "*.fuzz.example.test"],
            san_ips: &[],
        },
        &ed_leaf_key,
        &ed_ca_key,
        rng,
    );

    // 2. ECDSA-P256 Root -> Intermediate -> Leaf + Valid OCSP Staple
    let p256_root_key = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(rng));
    let p256_inter_key = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(rng));
    let p256_leaf_key = TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(rng));

    let p256_root_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 10,
            subject_cn: "Fuzz P256 Root",
            issuer_cn: "Fuzz P256 Root",
            not_before,
            not_after,
            is_ca: true,
            path_len: Some(2),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &p256_root_key,
        &p256_root_key,
        rng,
    );

    let p256_inter_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 11,
            subject_cn: "Fuzz P256 Inter",
            issuer_cn: "Fuzz P256 Root",
            not_before,
            not_after,
            is_ca: true,
            path_len: Some(0),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &p256_inter_key,
        &p256_root_key,
        rng,
    );

    let p256_leaf_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 12,
            subject_cn: "fuzz.example.test",
            issuer_cn: "Fuzz P256 Inter",
            not_before,
            not_after,
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["fuzz.example.test"],
            san_ips: &[],
        },
        &p256_leaf_key,
        &p256_inter_key,
        rng,
    );

    let mut ocsp_raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut ocsp_bb = ByteBuf::from_uninit_slice(&mut ocsp_raw);
    let _ = build_ocsp_response_der(
        &OcspResponseBuilderParams {
            leaf_der: p256_leaf_der,
            issuer_der: p256_inter_der,
            responder_cert_der: None,
            status: OcspCertStatus::Good,
            this_update: UnixTimestamp::from_secs(NOW_SECS - 60),
            next_update: Some(UnixTimestamp::from_secs(NOW_SECS + 3600)),
            use_sha256_cert_id: true,
            responder_id_by_key: true,
        },
        &p256_inter_key,
        rng,
        &mut ocsp_bb,
    )
    .unwrap();
    let ocsp_der = arena.alloc_copied(ocsp_bb.len(), 0u8).unwrap();
    ocsp_der.copy_from_slice(ocsp_bb.as_bytes());

    // 3. ML-DSA-65 Root + Precompressed (`zlib` + `zstd`) Server Leaf
    let (pq_ca_sk, _) = MlDsa65::from_seed(&[0x31u8; 32]);
    let (pq_leaf_sk, _) = MlDsa65::from_seed(&[0x32u8; 32]);
    let pq_ca_key = TlsSigningKey::MlDsa65(pq_ca_sk);
    let pq_leaf_key = TlsSigningKey::MlDsa65(pq_leaf_sk);

    let pq_ca_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 20,
            subject_cn: "Fuzz MLDSA65 Root",
            issuer_cn: "Fuzz MLDSA65 Root",
            not_before,
            not_after,
            is_ca: true,
            path_len: Some(1),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &pq_ca_key,
        &pq_ca_key,
        rng,
    );

    let pq_leaf_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 21,
            subject_cn: "fuzz.example.test",
            issuer_cn: "Fuzz MLDSA65 Root",
            not_before,
            not_after,
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["fuzz.example.test"],
            san_ips: &[],
        },
        &pq_leaf_key,
        &pq_ca_key,
        rng,
    );

    // 4. mTLS Client Root + Client Leaf
    let cli_ca_key = TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(&[0x41u8; 32]));
    let cli_leaf_key = TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(&[0x42u8; 32]));
    let cli_ca_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 30,
            subject_cn: "Fuzz Client CA",
            issuer_cn: "Fuzz Client CA",
            not_before,
            not_after,
            is_ca: true,
            path_len: Some(1),
            server_auth: false,
            client_auth: false,
            san_dns: &[],
            san_ips: &[],
        },
        &cli_ca_key,
        &cli_ca_key,
        rng,
    );

    let cli_leaf_der = alloc_cert(
        arena,
        &CertBuilderParams {
            serial: 31,
            subject_cn: "client.fuzz.example.test",
            issuer_cn: "Fuzz Client CA",
            not_before,
            not_after,
            is_ca: false,
            path_len: None,
            server_auth: false,
            client_auth: true,
            san_dns: &["client.fuzz.example.test"],
            san_ips: &[],
        },
        &cli_leaf_key,
        &cli_ca_key,
        rng,
    );

    let roots = arena.alloc_copied(3, &[][..]).unwrap();
    roots[0] = ed_ca_der;
    roots[1] = p256_root_der;
    roots[2] = pq_ca_der;
    let trust_store = TrustStore::from_der_slice_in(arena, roots).unwrap();

    let cli_roots = arena.alloc_copied(1, &[][..]).unwrap();
    cli_roots[0] = cli_ca_der;
    let client_trust_store = TrustStore::from_der_slice_in(arena, cli_roots).unwrap();

    let ed_key_ref = arena.alloc_val(ed_leaf_key).unwrap();
    let ed_chain = arena.alloc_copied(1, &[][..]).unwrap();
    ed_chain[0] = ed_leaf_der;
    let server_ed_id = TlsIdentity::new(ed_chain, ed_key_ref).unwrap();

    let p256_key_ref = arena.alloc_val(p256_leaf_key).unwrap();
    let p256_chain = arena.alloc_copied(2, &[][..]).unwrap();
    p256_chain[0] = p256_leaf_der;
    p256_chain[1] = p256_inter_der;
    let server_p256_ocsp_id = TlsIdentity::new(p256_chain, p256_key_ref)
        .unwrap()
        .with_ocsp_staple(ocsp_der);

    let pq_key_ref = arena.alloc_val(pq_leaf_key).unwrap();
    let pq_chain = arena.alloc_copied(1, &[][..]).unwrap();
    pq_chain[0] = pq_leaf_der;
    let mut precompress_scratch = arena
        .carve_scratch(TlsIdentity::PRECOMPRESS_SCRATCH_BYTES, Align::CACHE_LINE)
        .unwrap();
    let server_pq_comp_id = TlsIdentity::new(pq_chain, pq_key_ref)
        .unwrap()
        .with_precompressed_using_scratch(arena, &mut precompress_scratch)
        .unwrap();

    let cli_key_ref = arena.alloc_val(cli_leaf_key).unwrap();
    let cli_chain = arena.alloc_copied(1, &[][..]).unwrap();
    cli_chain[0] = cli_leaf_der;
    let client_mtls_id = TlsIdentity::new(cli_chain, cli_key_ref).unwrap();

    SharedFixtures {
        trust_store,
        client_trust_store,
        server_ed_id,
        server_p256_ocsp_id,
        server_pq_comp_id,
        client_mtls_id,
        server_name: ServerName::parse("fuzz.example.test").unwrap(),
    }
}

/// Feeds `wire` into `feed_fn` in randomized fragment chunks (`1..=max_chunk` bytes), returning
/// `Ok(total_consumed)` or the first `Err(TlsError)`.
fn feed_fragmented<F>(
    wire: &[u8],
    rng: &mut SecureRng,
    max_chunk: usize,
    mut feed_fn: F,
) -> Result<usize, TlsError>
where
    F: FnMut(&[u8], &mut SecureRng) -> Result<usize, TlsError>,
{
    let mut off = 0usize;
    while off < wire.len() {
        let rem = wire.len() - off;
        let cap = max_chunk.max(1);
        let step = (1 + (rng.next_u32() as usize % cap)).min(rem);
        let consumed = feed_fn(&wire[off..off + step], rng)?;

        if consumed == 0 {
            // Handshake completed mid-slice; caller handles remaining post-handshake bytes!
            return Ok(off);
        }

        off += consumed;
        if consumed < step {
            return Ok(off);
        }
    }

    Ok(off)
}

/// Mutates a TLS wire buffer according to 12 structure-aware TLS 1.3 record/transcript operators.
/// Returns `true` if the mutation invalidated authentication / transcript integrity (so a clean
/// unauthenticated `is_connected()` MUST NOT occur on the peer receiving this mutated flight).
fn mutate_wire_flight(buf: &mut InlineVec<u8, FLIGHT_CAP>, rng: &mut SecureRng, op: u32) -> bool {
    if buf.len() < 6 {
        return false;
    }

    match op % 12 {
        0 => {
            // Bit-flip a random payload byte (corrupts ClientHello/ServerHello/Cert/Verify/Finished/AEAD tag).
            let idx = 5 + (rng.next_u32() as usize % (buf.len() - 5));
            let bit = 1u8 << (rng.next_u32() & 7);
            buf.as_mut_slice()[idx] ^= bit;
            true
        }
        1 => {
            // Corrupt outer TLS record ContentType (`0x14..0x18` or invalid `0xFF`/`0x00`).
            const BAD_CTS: [u8; 6] = [0x00, 0x14, 0x15, 0x16, 0x17, 0xFF];
            let cur = buf.as_slice()[0];
            let mut idx = rng.next_u32() as usize % BAD_CTS.len();
            if BAD_CTS[idx] == cur {
                idx = (idx + 1) % BAD_CTS.len();
            }

            buf.as_mut_slice()[0] = BAD_CTS[idx];
            true
        }
        2 => {
            // Corrupt outer TLS `legacy_record_version` (`0x0300`, `0x0304`, `0x0200`, `0xFFFF`).
            const BAD_VERS: [[u8; 2]; 4] = [[0x03, 0x00], [0x03, 0x04], [0x02, 0x00], [0xFF, 0xFF]];
            let v = BAD_VERS[rng.next_u32() as usize % BAD_VERS.len()];
            buf.as_mut_slice()[1] = v[0];
            buf.as_mut_slice()[2] = v[1];
            true
        }
        3 => {
            // Oversized outer record length (`> 16640`, triggering `RecordOverflow`).
            let len: u16 = 16_641 + (rng.next_u32() as u16 % 4000);
            let [l0, l1] = len.to_be_bytes();
            buf.as_mut_slice()[3] = l0;
            buf.as_mut_slice()[4] = l1;
            true
        }
        4 => {
            // Zero-length outer TLS record prepended (`[ct, 0x03, 0x03, 0x00, 0x00]`).
            const CTS: [u8; 4] = [0x14, 0x15, 0x16, 0x17];
            let ct = CTS[rng.next_u32() as usize % CTS.len()];
            let hdr = [ct, 0x03, 0x03, 0x00, 0x00];

            if buf.remaining() >= 5 {
                let old_len = buf.len();
                let _ = buf.try_extend_zeroed(5);
                buf.as_mut_slice().copy_within(0..old_len, 5);
                buf.as_mut_slice()[..5].copy_from_slice(&hdr);
                true
            } else {
                false
            }
        }
        5 => {
            // Truncate flight at a random mid-record offset!
            let cut = 1 + (rng.next_u32() as usize % (buf.len() - 1));
            buf.truncate(cut);
            true
        }
        6 => {
            // Corrupt 24-bit Handshake message length or `HandshakeType` in plaintext flight!
            if buf.len() >= 9 {
                if (rng.next_u32() & 1) == 0 {
                    // Oversized 24-bit handshake body length (`> 49,152` -> `DecodeError`).
                    buf.as_mut_slice()[6] = 0x01;
                    buf.as_mut_slice()[7] = 0x00;
                    buf.as_mut_slice()[8] = 0x00;
                } else {
                    // Out-of-order / bogus `HandshakeType` (`Finished = 20`, `KeyUpdate = 24`, `0xFE`).
                    const HTS: [u8; 5] = [2, 11, 15, 20, 0xFE];
                    let cur = buf.as_slice()[5];
                    let mut idx = rng.next_u32() as usize % HTS.len();
                    if HTS[idx] == cur {
                        idx = (idx + 1) % HTS.len();
                    }

                    buf.as_mut_slice()[5] = HTS[idx];
                }

                true
            } else {
                false
            }
        }
        7 => {
            // Prepend a plaintext fatal or warning Alert record (`[21, 3, 3, 0, 2, level, desc]`).
            let level = if (rng.next_u32() & 1) == 0 {
                AlertLevel::Fatal as u8
            } else {
                AlertLevel::Warning as u8
            };

            let desc = (rng.next_u32() & 0x7F) as u8;
            let alert_rec = [
                ContentType::Alert as u8,
                0x03,
                0x03,
                0x00,
                0x02,
                level,
                desc,
            ];

            if buf.remaining() >= 7 {
                let old_len = buf.len();
                let _ = buf.try_extend_zeroed(7);
                buf.as_mut_slice().copy_within(0..old_len, 7);
                buf.as_mut_slice()[..7].copy_from_slice(&alert_rec);
                !(level == AlertLevel::Warning as u8
                    && desc == AlertDescription::UserCanceled as u8)
            } else {
                false
            }
        }
        8 => {
            // Split the first outer TLS record into two legitimate smaller outer TLS records
            // (valid for plaintext `ClientHello` / `ServerHello`, invalid for AEAD records!).
            let rec_len = usize::from(u16::from_be_bytes([buf.as_slice()[3], buf.as_slice()[4]]));
            if rec_len >= 4 && 5 + rec_len <= buf.len() && buf.remaining() >= 5 {
                let split = 1 + (rng.next_u32() as usize % (rec_len - 1));
                let second_len = rec_len - split;
                let ct = buf.as_slice()[0];
                let old_len = buf.len();
                let _ = buf.try_extend_zeroed(5);
                buf.as_mut_slice()
                    .copy_within(5 + split..old_len, 10 + split);
                let [a0, a1] = (split as u16).to_be_bytes();
                buf.as_mut_slice()[3] = a0;
                buf.as_mut_slice()[4] = a1;
                let [b0, b1] = (second_len as u16).to_be_bytes();
                buf.as_mut_slice()[5 + split..10 + split]
                    .copy_from_slice(&[ct, 0x03, 0x03, b0, b1]);
                ct == ContentType::ApplicationData as u8
            } else {
                let last_idx = buf.len() - 1;
                buf.as_mut_slice()[last_idx] ^= 0x80;
                true
            }
        }
        9 => {
            // Duplicate extension / trailing garbage inside `ClientHello` or `ServerHello`.
            let rec_len = usize::from(u16::from_be_bytes([buf.as_slice()[3], buf.as_slice()[4]]));
            if buf.as_slice()[0] == ContentType::Handshake as u8
                && rec_len >= 12
                && 5 + rec_len == buf.len()
                && buf.remaining() >= 4
            {
                // Append 4 zero bytes (`ext_type = server_name 0x0000, len = 0x0000`) to outer
                // record + handshake message + extensions vector!
                let new_rec = (rec_len + 4) as u16;
                let [r0, r1] = new_rec.to_be_bytes();
                buf.as_mut_slice()[3] = r0;
                buf.as_mut_slice()[4] = r1;
                let hs_len = ((buf.as_slice()[6] as usize) << 16)
                    | ((buf.as_slice()[7] as usize) << 8)
                    | (buf.as_slice()[8] as usize);
                let new_hs = hs_len + 4;
                buf.as_mut_slice()[6] = ((new_hs >> 16) & 0xFF) as u8;
                buf.as_mut_slice()[7] = ((new_hs >> 8) & 0xFF) as u8;
                buf.as_mut_slice()[8] = (new_hs & 0xFF) as u8;
                let _ = buf.try_extend_copied(&[0x00, 0x00, 0x00, 0x00]);
            } else {
                let last_idx = buf.len() - 1;
                buf.as_mut_slice()[last_idx] ^= 0x01;
            }

            true
        }
        10 => {
            // Flood 40 consecutive `ChangeCipherSpec` records (`[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]`).
            buf.clear();
            for _ in 0..40 {
                let _ = buf.try_extend_copied(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            }

            true
        }
        _ => {
            // Corrupt the last byte (typically AEAD tag / PSK binder / Finished MAC).
            let last = buf.len() - 1;
            buf.as_mut_slice()[last] ^= 0x55;
            true
        }
    }
}

fn assert_post_error_closed(conn: &mut TlsConn, rx: &mut TlsRxScratch) {
    let mut tmp = [0u8; 64];
    invariant!(
        conn.seal_app_data(b"must-fail", &mut tmp).is_err(),
        "TlsConn must reject seal_app_data when unauthenticated or failed"
    );

    if !conn.is_connected() {
        invariant!(conn.handshake_info().is_none());
        invariant!(conn.read_app_data(rx, &mut tmp).is_err());
    }
}

fn run_one_fuzz_iteration(
    iter_idx: usize,
    fixtures: &SharedFixtures<'_>,
    ws: &mut WorkerWorkspace<'_>,
    rng: &mut SecureRng,
) {
    let WorkerWorkspace {
        pools,
        flight_a,
        flight_b,
        app_wire,
        stek_ring,
        session_cache,
    } = ws;

    let flight_a: &mut InlineVec<u8, FLIGHT_CAP> = flight_a;
    let flight_b: &mut InlineVec<u8, FLIGHT_CAP> = flight_b;
    let app_wire: &mut [u8] = app_wire;
    let now = UnixTimestamp::from_secs(NOW_SECS + i64::try_from(iter_idx % 600).unwrap_or(0));
    let profile = (rng.next_u32() as usize) % 6;

    // Choose mutation target:
    // - 0: clean golden execution with randomized 1..37B fragmentation + KeyUpdate + NST + close_notify!
    // - 1: mutate ClientHello flight -> server
    // - 2: mutate Server flight (ServerHello..Finished or HRR) -> client
    // - 3: mutate Client second flight (CH2 / ClientCert / ClientFinished) -> server
    // - 4: complete clean handshake, then mutate post-handshake encrypted records (`KeyUpdate`,
    //      `NewSessionTicket`, `ApplicationData`, `close_notify`, 0-byte control flood, trailing bytes)
    let fault_stage = match rng.next_u32() % 8 {
        0 => 0u8,
        1 | 2 => 1,
        3 | 4 => 2,
        5 => 3,
        _ => 4,
    };

    let comp_algs: &[CertificateCompressionAlgorithm] = &[
        CertificateCompressionAlgorithm::Zstd,
        CertificateCompressionAlgorithm::Zlib,
    ];

    let mut c_cfg = ClientConfig::new(carbyne_tls::TrustPolicy::Custom(&fixtures.trust_store));
    let mut s_cfg = match profile {
        0 => ServerConfig::new(&fixtures.server_ed_id),
        1 => {
            // ECDSA-P256 + required OCSP stapling
            c_cfg = c_cfg.with_revocation_policy(RevocationPolicy::RequireValidOcspStaple);
            ServerConfig::new(&fixtures.server_p256_ocsp_id)
        }
        2 => {
            // ML-DSA-65 + RFC 8879 Zstd/Zlib CompressedCertificate
            c_cfg = c_cfg.with_cert_compression(comp_algs);
            ServerConfig::new(&fixtures.server_pq_comp_id).with_cert_compression(comp_algs)
        }
        3 => {
            // mTLS + compressed client/server certs
            c_cfg = c_cfg
                .with_client_identity(&fixtures.client_mtls_id)
                .with_cert_compression(comp_algs);
            ServerConfig::new(&fixtures.server_ed_id)
                .with_client_auth(&fixtures.client_trust_store)
                .with_cert_compression(comp_algs)
        }
        4 => {
            // Force HelloRetryRequest: client sends `X25519MlKem768` primary share (`PqFirst`),
            // while server requires `X25519Only` -> triggers HRR!
            c_cfg = c_cfg.with_kex(KeyExchangePolicy::PqFirst);
            ServerConfig::new(&fixtures.server_ed_id).with_kex(KeyExchangePolicy::X25519Only)
        }
        _ => {
            // 1-RTT PSK session resumption (`psk_dhe_ke`) via `TicketKeyRing` + `TlsSessionCache`!
            c_cfg = c_cfg.with_session_cache(&*session_cache);
            ServerConfig::new(&fixtures.server_ed_id).with_ticket_keys(&*stek_ring)
        }
    };

    if rng.next_u32().is_multiple_of(4) {
        c_cfg = c_cfg.with_ciphers(CipherPolicy::ChaCha20Only);
        s_cfg = s_cfg.with_ciphers(CipherPolicy::ChaCha20Only);
    }

    let mut cli = pools.acquire_session().unwrap();
    let mut srv = pools.acquire_session().unwrap();
    let mut cli_hs = pools
        .handshakes
        .acquire_one_with(TlsHandshakeScratch::new_uninit)
        .unwrap();
    let mut srv_hs = pools
        .handshakes
        .acquire_one_with(TlsHandshakeScratch::new_uninit)
        .unwrap();
    let mut cli_rx = pools
        .rx_scratch
        .acquire_one_with(TlsRxScratch::new_uninit)
        .unwrap();
    let mut srv_rx = pools
        .rx_scratch
        .acquire_one_with(TlsRxScratch::new_uninit)
        .unwrap();

    cli.reset_client_at(&mut cli_hs, &c_cfg, &fixtures.server_name, now, rng)
        .unwrap();
    srv.reset_server(&mut srv_hs, &s_cfg);

    // Pre-connection invariant: neither side is connected or allowed to seal app data!
    invariant!(!cli.is_connected() && !srv.is_connected());
    assert_post_error_closed(&mut cli, &mut cli_rx);
    assert_post_error_closed(&mut srv, &mut srv_rx);

    let max_frag = 1 + (rng.next_u32() as usize % 48);

    // Flight 1: ClientHello -> Server
    drain_hs_tx(&mut cli_hs, flight_a);
    if fault_stage == 1 {
        let op = rng.next_u32();
        let _tampered = mutate_wire_flight(flight_a, rng, op);
        let res = feed_fragmented(flight_a.as_slice(), rng, max_frag, |chunk, r| {
            srv.feed_server(&mut srv_hs, chunk, &s_cfg, now, r)
        });

        invariant!(
            !srv.is_connected(),
            "Server connected after single ClientHello flight!"
        );

        if res.is_err() {
            assert_post_error_closed(&mut srv, &mut srv_rx);
        }

        return;
    }

    if feed_fragmented(flight_a.as_slice(), rng, max_frag, |chunk, r| {
        srv.feed_server(&mut srv_hs, chunk, &s_cfg, now, r)
    })
    .is_err()
    {
        assert_post_error_closed(&mut srv, &mut srv_rx);
        return;
    }

    // Flight 2: ServerHello (or HRR) .. ServerFinished -> Client
    drain_hs_tx(&mut srv_hs, flight_b);
    if fault_stage == 2 {
        let op = rng.next_u32();
        let tampered_crypto = mutate_wire_flight(flight_b, rng, op);
        let res = feed_fragmented(flight_b.as_slice(), rng, max_frag, |chunk, r| {
            cli.feed_client(&mut cli_hs, chunk, &c_cfg, now, r)
        });

        if tampered_crypto && (op % 12) != 8 {
            // Every mutation except pure plaintext record splitting (`op % 12 == 8` on HRR)
            // corrupts framing, transcript, signature, or AEAD tag and MUST NOT authenticate!
            invariant!(
                res.is_err() || !cli.is_connected(),
                "Client transitioned to is_connected() on tampered server flight!"
            );
        }

        if res.is_err() {
            invariant!(!cli.is_connected());
            assert_post_error_closed(&mut cli, &mut cli_rx);
        }

        return;
    }

    if feed_fragmented(flight_b.as_slice(), rng, max_frag, |chunk, r| {
        cli.feed_client(&mut cli_hs, chunk, &c_cfg, now, r)
    })
    .is_err()
    {
        assert_post_error_closed(&mut cli, &mut cli_rx);
        return;
    }

    // Optional HRR roundtrip if client hasn't connected yet (`ClientHello2` -> `ServerHello..Finished`).
    if !cli.is_connected() {
        drain_hs_tx(&mut cli_hs, flight_a);
        if feed_fragmented(flight_a.as_slice(), rng, max_frag, |chunk, r| {
            srv.feed_server(&mut srv_hs, chunk, &s_cfg, now, r)
        })
        .is_err()
        {
            return;
        }

        drain_hs_tx(&mut srv_hs, flight_b);
        if feed_fragmented(flight_b.as_slice(), rng, max_frag, |chunk, r| {
            cli.feed_client(&mut cli_hs, chunk, &c_cfg, now, r)
        })
        .is_err()
        {
            return;
        }
    }

    invariant!(
        cli.is_connected(),
        "Clean client handshake must reach Connected"
    );

    // Final client flight (`[CompressedCertificate + CertificateVerify +] Finished`) -> Server
    drain_hs_tx(&mut cli_hs, flight_a);
    if fault_stage == 3 {
        let op = rng.next_u32();
        let tampered_crypto = mutate_wire_flight(flight_a, rng, op);
        let res = feed_fragmented(flight_a.as_slice(), rng, max_frag, |chunk, r| {
            srv.feed_server(&mut srv_hs, chunk, &s_cfg, now, r)
        });

        if tampered_crypto {
            invariant!(
                res.is_err() || !srv.is_connected(),
                "Server transitioned to is_connected() on tampered ClientFinished/ClientCert flight!"
            );
        }

        if res.is_err() {
            assert_post_error_closed(&mut srv, &mut srv_rx);
        }

        return;
    }

    let consumed_srv = feed_fragmented(flight_a.as_slice(), rng, max_frag, |chunk, r| {
        srv.feed_server(&mut srv_hs, chunk, &s_cfg, now, r)
    })
    .unwrap();
    invariant!(
        srv.is_connected(),
        "Clean server handshake must reach Connected"
    );

    // Release transient `TlsHandshakeScratch` leases immediately upon `is_connected()`,
    // mirroring steady-state `TlsStream` / `HttpServer` high-density operation!
    let srv_post_hs_tx_len = {
        let trailing = srv_hs.pending_tx();
        let n = trailing.len().min(app_wire.len());
        app_wire[..n].copy_from_slice(&trailing[..n]);
        srv_hs.advance_tx(n);
        n
    };

    let _ = consumed_srv;
    drop(cli_hs);
    drop(srv_hs);

    invariant_eq!(
        pools.handshakes.available(),
        pools.handshakes.capacity(),
        "Handshake scratch leases must return immediately once connected"
    );

    let c_info = cli.handshake_info().unwrap();
    let s_info = srv.handshake_info().unwrap();
    invariant_eq!(c_info.cipher_suite, s_info.cipher_suite);
    invariant_eq!(c_info.resumed, s_info.resumed);
    if profile == 1 && !c_info.resumed {
        invariant!(c_info.ocsp_stapled_verified);
    }

    if profile == 3 && !s_info.resumed {
        invariant!(s_info.peer_authenticated);
    }

    // Deliver any post-handshake `NewSessionTicket` emitted by server upon ClientFinished!
    if srv_post_hs_tx_len > 0 {
        let store_dyn: &dyn SessionTicketStore = &*session_cache;
        let cache_ctx = Some((store_dyn, now, 443u16));
        if fault_stage == 4 && rng.next_u32().is_multiple_of(4) {
            // Bit-flip encrypted post-handshake NST record -> MUST fail with BadRecordMac!
            app_wire[srv_post_hs_tx_len - 1] ^= 0x01;
            invariant!(
                cli.feed_connected_with_cache(
                    &mut cli_rx,
                    &app_wire[..srv_post_hs_tx_len],
                    cache_ctx
                )
                .is_err()
            );

            assert_post_error_closed(&mut cli, &mut cli_rx);
            return;
        }

        let _ = cli
            .feed_connected_with_cache(&mut cli_rx, &app_wire[..srv_post_hs_tx_len], cache_ctx)
            .unwrap();
    }

    if fault_stage == 0 {
        // Golden post-handshake exercise: `KeyUpdate` + bidirectional application data + `close_notify`!
        cli.initiate_key_update((iter_idx & 1) == 0).unwrap();
        let (_, ku_plus_app_len) = cli.seal_app_data(b"ping-after-ku", app_wire).unwrap();
        let _ = feed_fragmented(&app_wire[..ku_plus_app_len], rng, max_frag, |chunk, _| {
            srv.feed_connected(&mut srv_rx, chunk)
        })
        .unwrap();
        let mut out_pt = [0u8; 32];
        let got = srv.read_app_data(&mut srv_rx, &mut out_pt).unwrap();
        invariant_eq!(&out_pt[..got], b"ping-after-ku");

        let (_, srv_reply_len) = srv.seal_app_data(b"pong-after-ku", app_wire).unwrap();
        let _ = cli
            .feed_connected(&mut cli_rx, &app_wire[..srv_reply_len])
            .unwrap();
        let got_cli = cli.read_app_data(&mut cli_rx, &mut out_pt).unwrap();
        invariant_eq!(&out_pt[..got_cli], b"pong-after-ku");

        cli.queue_close_notify().unwrap();
        let cn_len = cli.seal_pending_control(app_wire).unwrap();
        invariant!(matches!(
            srv.open_connected_record(&mut app_wire[..cn_len]).unwrap(),
            ConnectedRecord::CloseNotify
        ));

        invariant!(srv.is_peer_closed());
    } else {
        // `fault_stage == 4`: Adversarial post-handshake record & control-plane attacks!
        match rng.next_u32() % 5 {
            0 => {
                // Corrupted AEAD ApplicationData tag -> must fail with `BadRecordMac` and emit 0 plaintext!
                let (_, n) = cli.seal_app_data(b"secret-payload", app_wire).unwrap();
                let flip = 5 + (rng.next_u32() as usize % (n - 5));
                app_wire[flip] ^= 0x40;
                invariant!(srv.open_connected_record(&mut app_wire[..n]).is_err());
                let mut leak = [0u8; 32];
                invariant!(srv.read_app_data(&mut srv_rx, &mut leak).is_err());
                invariant_eq!(leak, [0u8; 32]);
            }
            1 => {
                // Unencrypted outer `Handshake` or `Alert` record injected into `Connected` session!
                let bogus = [
                    ContentType::Handshake as u8,
                    0x03,
                    0x03,
                    0x00,
                    0x04,
                    24,
                    0,
                    0,
                    0,
                ];

                app_wire[..bogus.len()].copy_from_slice(&bogus);
                invariant!(
                    srv.open_connected_record(&mut app_wire[..bogus.len()])
                        .is_err()
                );

                assert_post_error_closed(&mut srv, &mut srv_rx);
            }
            2 => {
                // Trailing record injected AFTER `close_notify` -> must fail closed!
                cli.queue_close_notify().unwrap();
                let cn_len = cli.seal_pending_control(app_wire).unwrap();
                let (_, extra_len) = srv.seal_app_data(b"x", &mut app_wire[cn_len..]).unwrap();
                let _ = extra_len;
                let _ = srv
                    .feed_connected(&mut srv_rx, &app_wire[..cn_len])
                    .unwrap();
                invariant!(srv.is_peer_closed());

                invariant!(
                    srv.feed_connected(&mut srv_rx, &[0x17, 0x03, 0x03, 0x00, 0x11])
                        .is_err()
                );
            }
            3 => {
                // 34 consecutive 0-byte encrypted ApplicationData records -> DoS guard trips!
                let mut tripped = false;
                for _ in 0..35 {
                    let n = cli.seal_app_data_in_place(&mut app_wire[..22], 0).unwrap();
                    if srv.open_connected_record(&mut app_wire[..n]).is_err() {
                        tripped = true;
                        break;
                    }
                }

                invariant!(
                    tripped,
                    "Consecutive empty ApplicationData record DoS guard must trip"
                );
            }
            _ => {
                // Truncated / malformed post-handshake `HandshakeType::ClientHello` inside AEAD!
                // Replay record #1 onto record #2 (wrong implicit AEAD sequence nonce -> BadRecordMac!).
                let (_, n1) = cli.seal_app_data(b"msg-1", app_wire).unwrap();
                let mut saved = [0u8; 64];
                saved[..n1].copy_from_slice(&app_wire[..n1]);
                let _ = srv.open_connected_record(&mut app_wire[..n1]).unwrap();

                invariant!(
                    srv.open_connected_record(&mut saved[..n1]).is_err(),
                    "Replayed TLS 1.3 record must fail AEAD sequence number check"
                );
            }
        }
    }
}

fn run_worker_chunk(
    worker_id: usize,
    start_iter: usize,
    end_iter: usize,
    base_seed: u64,
    fixtures: &SharedFixtures<'_>,
    ws: &mut WorkerWorkspace<'_>,
) {
    let mut rng = SecureRng::from_seed(Seed::from_u64(
        base_seed ^ (worker_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03,
    ));

    for i in start_iter..end_iter {
        run_one_fuzz_iteration(i, fixtures, ws, &mut rng);
        invariant_eq!(
            ws.pools.sessions.available(),
            ws.pools.sessions.capacity(),
            "TlsConn session lease leaked"
        );

        invariant_eq!(
            ws.pools.handshakes.available(),
            ws.pools.handshakes.capacity(),
            "TlsHandshakeScratch lease leaked"
        );

        invariant_eq!(
            ws.pools.rx_scratch.available(),
            ws.pools.rx_scratch.capacity(),
            "TlsRxScratch lease leaked"
        );
    }
}

fn main(args: ProcessArgs) -> i32 {
    const MAX_WORKERS: usize = 16;
    let mut seed: u64 = 0x5243_4F52_455F_544C;
    let mut iters: usize = 25_000;
    let mut threads_override: Option<usize> = None;

    let mut it = args.args();
    while let Some(arg) = it.next() {
        if arg == b"--seed" {
            let Some(val) = it.next().and_then(parse_u64_arg) else {
                let _ = write_stderr_all(b"tls_fuzz: invalid --seed\n");
                return 2;
            };

            seed = val;
        } else if arg == b"--iters" {
            let Some(val) = it.next().and_then(parse_u64_arg) else {
                let _ = write_stderr_all(b"tls_fuzz: invalid --iters\n");
                return 2;
            };

            iters = val as usize;
        } else if arg == b"--threads" {
            let Some(val) = it.next().and_then(parse_u64_arg) else {
                let _ = write_stderr_all(b"tls_fuzz: invalid --threads\n");
                return 2;
            };

            threads_override = Some((val as usize).clamp(1, MAX_WORKERS));
        }
    }

    #[cfg(target_os = "linux")]
    let detected_cpus = carbyne_sys::os::linux::get_thread_affinity()
        .map_or(4, |mask| (mask.count() as usize).clamp(1, MAX_WORKERS));
    #[cfg(not(target_os = "linux"))]
    let detected_cpus = 1usize;
    let num_workers = if cfg!(target_os = "linux") {
        threads_override
            .unwrap_or(detected_cpus)
            .min(iters.max(1))
            .clamp(1, MAX_WORKERS)
    } else {
        let _ = threads_override;
        1
    };

    let Ok(mut map) = MemoryMap::new(48 * 1024 * 1024, &args) else {
        let _ = write_stderr_all(b"tls_fuzz: mmap failed\n");
        return 1;
    };

    let page_size = map.page_size();
    let mut arena = map.arena();
    let mut init_rng = SecureRng::from_seed(Seed::from_u64(seed));
    let fixtures = build_fixtures(&mut arena, &mut init_rng);

    let mut workspaces: InlineVec<WorkerWorkspace<'_>, MAX_WORKERS> = InlineVec::new();
    for _ in 0..num_workers {
        let pools = arena.carve_tls_pools(4, 2, 2).unwrap();
        let flight_a = arena
            .alloc_val_with(InlineVec::<u8, FLIGHT_CAP>::new)
            .unwrap();
        let flight_b = arena
            .alloc_val_with(InlineVec::<u8, FLIGHT_CAP>::new)
            .unwrap();
        let app_wire = arena
            .alloc_zeroed_aligned::<u8>(FLIGHT_CAP, Align::CACHE_LINE)
            .unwrap();

        let stek_ring = RefCell::new(TicketKeyRing::from_single_key(
            TicketKey::generate(UnixTimestamp::from_secs(NOW_SECS), &mut init_rng),
            3600,
            7200,
        ));

        let session_cache = RefCell::new(TlsSessionCache::new_in(&mut arena, 16).unwrap());
        let _ = workspaces.try_push(WorkerWorkspace {
            pools,
            flight_a,
            flight_b,
            app_wire,
            stek_ring,
            session_cache,
        });
    }

    #[cfg(target_os = "linux")]
    if num_workers > 1 {
        let mut stacks: InlineVec<carbyne_runtime::thread::ThreadStack, MAX_WORKERS> =
            InlineVec::new();
        for _ in 1..num_workers {
            let st = carbyne_runtime::thread::ThreadStack::new(512 * 1024, page_size).unwrap();
            let _ = stacks.try_push(st);
        }

        let ws_slice = workspaces.as_mut_slice();
        let (ws0, other_ws) = ws_slice.split_first_mut().unwrap();
        let chunk = iters.div_ceil(num_workers);

        let fixtures_ref = &fixtures;
        carbyne_runtime::thread::scope(|s| {
            let mut handles: InlineVec<
                carbyne_runtime::thread::ScopeJoinHandle<'_, ()>,
                MAX_WORKERS,
            > = InlineVec::new();
            for (idx, (ws_worker, st_worker)) in other_ws
                .iter_mut()
                .zip(stacks.as_mut_slice().iter_mut())
                .enumerate()
            {
                let worker_id = idx + 1;
                let start = (worker_id * chunk).min(iters);
                let end = ((worker_id + 1) * chunk).min(iters);
                let h = s
                    .spawn(
                        st_worker,
                        carbyne_runtime::thread::ThreadConfig::new(),
                        move || {
                            run_worker_chunk(worker_id, start, end, seed, fixtures_ref, ws_worker);
                        },
                    )
                    .map_err(|(e, _)| e)
                    .unwrap();
                let _ = handles.try_push(h);
            }

            run_worker_chunk(0, 0, chunk.min(iters), seed, fixtures_ref, ws0);
            while let Some(h) = handles.pop() {
                h.join().unwrap();
            }
        });
    } else {
        run_worker_chunk(
            0,
            0,
            iters,
            seed,
            &fixtures,
            &mut workspaces.as_mut_slice()[0],
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = page_size;
        run_worker_chunk(
            0,
            0,
            iters,
            seed,
            &fixtures,
            &mut workspaces.as_mut_slice()[0],
        );
    }

    let mut line = [0u8; 128];
    let mut pos = 0usize;
    let prefix = b"tls_fuzz ok: iters=";
    line[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    write_u64_dec(&mut line, &mut pos, iters as u64);
    let mid = b" seed=";
    line[pos..pos + mid.len()].copy_from_slice(mid);
    pos += mid.len();
    write_u64_hex(&mut line, &mut pos, seed);
    line[pos] = b'\n';
    pos += 1;
    let _ = write_stdout_all(&line[..pos]);
    0
}
