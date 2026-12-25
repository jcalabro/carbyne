#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::similar_names
)]

use core::hint::black_box;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_crypto::{
    Aes128Gcm, Aes256Gcm, Argon2Params, Argon2Variant, Blake3, ChaCha20Poly1305,
    EcdsaP256VerifyingKey, EcdsaP384VerifyingKey, Ed25519MlDsa65, Ed25519SigningKey, MlDsa65,
    MlKem768, RsaHash, RsaPublicKey, Sha3_256, Sha256, Sha512, X25519MlKem768, X25519SecretKey,
    argon2id_in, blake2b_512,
};
use carbyne_rand::{SecureRng, Seed};
use carbyne_sys::{CpuFeatures, ProcessArgs, monotonic_nanos};

carbyne_sys::entry!(main);

fn write_u64(buf: &mut [u8], pos: &mut usize, mut v: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }

    let slice = &digits[i..];
    let end = (*pos + slice.len()).min(buf.len());
    let take = end - *pos;
    buf[*pos..end].copy_from_slice(&slice[..take]);
    *pos = end;
}

fn write_str(buf: &mut [u8], pos: &mut usize, s: &[u8]) {
    let end = (*pos + s.len()).min(buf.len());
    let take = end - *pos;
    buf[*pos..end].copy_from_slice(&s[..take]);
    *pos = end;
}

fn report_mbs(name: &[u8], bytes: u64, dt_ns: u64) {
    let mbs = bytes.saturating_mul(1_000).checked_div(dt_ns).unwrap_or(0);
    let mut line = [0u8; 128];
    let mut pos = 0usize;
    write_str(&mut line, &mut pos, name);
    write_str(&mut line, &mut pos, b": ");
    write_u64(&mut line, &mut pos, mbs);
    write_str(&mut line, &mut pos, b" MB/s\n");
    let _ = carbyne_sys::write_stdout_all(&line[..pos]);
}

fn report_us(name: &[u8], ops: u64, dt_ns: u64) {
    // Report with 0.1 us resolution (`tenths_us`).
    let tenths_us = dt_ns.checked_div(ops.saturating_mul(100)).unwrap_or(0);
    let mut line = [0u8; 128];
    let mut pos = 0usize;
    write_str(&mut line, &mut pos, name);
    write_str(&mut line, &mut pos, b": ");
    write_u64(&mut line, &mut pos, tenths_us / 10);
    write_str(&mut line, &mut pos, b".");
    write_u64(&mut line, &mut pos, tenths_us % 10);
    write_str(&mut line, &mut pos, b" us/op\n");
    let _ = carbyne_sys::write_stdout_all(&line[..pos]);
}

fn wants(filter: Option<&[u8]>, name: &[u8]) -> bool {
    let Some(prefix) = filter else {
        return true;
    };

    name.starts_with(prefix)
}

fn decode_hex<const N: usize>(hex: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        let hi = hex_nibble(hex[2 * i]);
        let lo = hex_nibble(hex[2 * i + 1]);
        out[i] = (hi << 4) | lo;
        i += 1;
    }

    out
}

const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"CARBYNE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    if args.args().any(|a| a == b"--baseline") {
        let _ = CpuFeatures::restrict_cached(CpuFeatures::BASELINE);
    }

    let mut filter: Option<&[u8]> = None;
    let mut arg_iter = args.args();
    while let Some(a) = arg_iter.next() {
        if a == b"--filter" {
            filter = arg_iter.next();
            break;
        }
    }

    let Ok(mut map) = MemoryMap::new(4 * 1024 * 1024, &args) else {
        return 1;
    };

    let mut arena = map.arena();
    let buf_len = 64 * 1024usize;
    let Ok(buf) = arena.alloc_zeroed::<u8>(buf_len) else {
        return 2;
    };

    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = (i.wrapping_mul(31) ^ (i >> 3)) as u8;
    }

    let Ok(mut scratch) = arena.carve_scratch(256 * 1024, Align::CACHE_LINE) else {
        return 3;
    };

    let stream_iters: u64 = if full { 2_000 } else { 4 };
    let sym_soft_iters: u64 = if full { 150 } else { 2 };
    let asym_iters: u64 = if full { 1_000 } else { 4 };
    let pq_iters: u64 = if full { 500 } else { 2 };

    // Wake CPU core to sustained boost frequency before first timed benchmark.
    if full {
        for _ in 0..32 {
            let mut h = Sha256::new();
            h.update(black_box(buf));
            let _ = black_box(h.finalize());
        }
    }

    // 1. Hashes
    if wants(filter, b"sha256") {
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..stream_iters {
            let mut h = Sha256::new();
            h.update(black_box(buf));
            let _ = black_box(h.finalize());
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"sha256_hw           ", (buf_len as u64) * stream_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..sym_soft_iters {
            let mut h = Sha256::with_features(CpuFeatures::BASELINE);
            h.update(black_box(buf));
            let _ = black_box(h.finalize());
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(
                b"sha256_soft         ",
                (buf_len as u64) * sym_soft_iters,
                dt,
            );
        }
    }

    if wants(filter, b"sha512") {
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..stream_iters {
            let mut h = Sha512::new();
            h.update(black_box(buf));
            let _ = black_box(h.finalize());
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"sha512              ", (buf_len as u64) * stream_iters, dt);
        }
    }

    if wants(filter, b"sha3") {
        let iters = if full { 600 } else { 2 };
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..iters {
            let mut h = Sha3_256::new();
            h.update(black_box(buf));
            let _ = black_box(h.finalize());
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"sha3_256            ", (buf_len as u64) * iters, dt);
        }
    }

    if wants(filter, b"blake2") {
        let iters = if full { 1_500 } else { 2 };
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..iters {
            let _ = black_box(blake2b_512(black_box(buf)));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"blake2b_512         ", (buf_len as u64) * iters, dt);
        }
    }

    if wants(filter, b"blake3") {
        let iters = if full { 4_000 } else { 4 };
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..iters {
            let mut h = Blake3::new();
            h.update(black_box(buf));
            let _ = black_box(h.finalize());
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"blake3_simd         ", (buf_len as u64) * iters, dt);
        }
    }

    if wants(filter, b"argon2") {
        let params = Argon2Params::new(Argon2Variant::Argon2id, 64, 2, 1, 32).unwrap();
        let iters = if full { 200 } else { 1 };
        let mut out = [0u8; 32];
        let t0 = monotonic_nanos().unwrap_or(0);

        for _ in 0..iters {
            argon2id_in(
                &mut scratch,
                params,
                b"bench-pw",
                b"bench-salt-16byt",
                &mut out,
            )
            .unwrap();
            let _ = black_box(out);
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"argon2id_64k_t2     ", iters, dt);
        }
    }

    // 2. AEADs
    if wants(filter, b"aes128_gcm") {
        let gcm128 = Aes128Gcm::new(&[0x24u8; 16]);
        let nonce = [0x11u8; 12];
        let iters = if full { 4_000 } else { 4 };
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..iters {
            let _ = black_box(gcm128.encrypt_in_place_detached(&nonce, b"bench-aad", buf));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"aes128_gcm_hw       ", (buf_len as u64) * iters, dt);
        }
    }

    if wants(filter, b"aes256_gcm") {
        let gcm_hw = Aes256Gcm::new(&[0x42u8; 32]);
        let nonce = [0x11u8; 12];
        let iters = if full { 4_000 } else { 4 };
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..iters {
            let _ = black_box(gcm_hw.encrypt_in_place_detached(&nonce, b"bench-aad", buf));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"aes256_gcm_hw       ", (buf_len as u64) * iters, dt);
        }

        let gcm_sw = Aes256Gcm::with_features(&[0x42u8; 32], CpuFeatures::BASELINE);
        let sw_iters = if full { 40 } else { 1 };
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..sw_iters {
            let _ = black_box(gcm_sw.encrypt_in_place_detached(&nonce, b"bench-aad", buf));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"aes256_gcm_soft     ", (buf_len as u64) * sw_iters, dt);
        }
    }

    if wants(filter, b"chacha20") {
        let cc = ChaCha20Poly1305::new(&[0x33u8; 32]);
        let nonce = [0x22u8; 12];
        let iters = if full { 2_500 } else { 4 };
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..iters {
            let _ = black_box(cc.encrypt_in_place_detached(&nonce, b"bench-aad", buf));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_mbs(b"chacha20_poly1305   ", (buf_len as u64) * iters, dt);
        }
    }

    // 3. Classical Asymmetric
    if wants(filter, b"x25519") {
        let sk = X25519SecretKey::from_bytes([0x5Au8; 32]);
        let peer = X25519SecretKey::from_bytes([0xA5u8; 32]).public_key();
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..asym_iters {
            let _ = black_box(sk.diffie_hellman(black_box(&peer)));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"x25519_dh           ", asym_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..asym_iters {
            let _ = black_box(black_box(&sk).public_key());
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"x25519_keygen       ", asym_iters, dt);
        }
    }

    if wants(filter, b"ed25519") {
        let sk = Ed25519SigningKey::from_bytes(&[0x77u8; 32]);
        let vk = sk.verifying_key();
        let sig = sk.sign(b"bench message payload");
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..asym_iters {
            let _ = black_box(sk.sign(black_box(b"bench message payload")));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"ed25519_sign        ", asym_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..asym_iters {
            let _ = black_box(vk.verify_strict(black_box(b"bench message payload"), &sig));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"ed25519_verify      ", asym_iters, dt);
        }
    }

    if wants(filter, b"ecdsa") {
        let ec_spki = decode_hex::<91>(
            b"3059301306072a8648ce3d020106082a8648ce3d03010703420004179b7dbfba04b3c480d679492e09729fd7f2eda508dd4876b3678ab283171d11b80f1f07d20527b7aaae41c769ba8c96d569d969f5ed5139c17d6067d6a472b4",
        );

        let ec_sig = decode_hex::<71>(
            b"304502200e59aac22f74a86bd6be89b2fef34885563decf64f9d6b32fd4d5c4b96af72250221008ebdf0d8b9e91569b50f49b7e4ce2e687f670dd6423ce8226a988a461cb757d7",
        );

        let vk = EcdsaP256VerifyingKey::from_spki_der(&ec_spki).unwrap();
        let iters = if full { 400 } else { 2 };
        let t0 = monotonic_nanos().unwrap_or(0);

        for _ in 0..iters {
            let _ =
                black_box(vk.verify_der_sha256(b"carbyne M5 verification test message", &ec_sig));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"ecdsa_p256_verify   ", iters, dt);
        }

        let ec384_spki = decode_hex::<120>(
            b"3076301006072a8648ce3d020106052b8104002203620004e6a61cf50fca9bada1e124137c01ca851ff87eb74a29c304305330ba5a2226afce1bce17505c07f6e6684bf96469da820c147bfc332b837192349ea49fd840b0eb4e4b2bc4acaaa6ab7ddb320c9ebb9526fd23500de9bf6827f4b8e5ce6c1cca",
        );

        let ec384_sig = decode_hex::<104>(
            b"3066023100ff7c5e2e55242e94b8eabb6e43d5f29f30961076789e3a91481b1595eeac39264a72920b4d3e931a68112910e485a4a60231009f3d790c62f2d6b5a2d7c00123a1ed831bf359cc25b203417939f76de593593444ce8206d1f5c276cefae99c49e08006",
        );

        let vk384 = EcdsaP384VerifyingKey::from_spki_der(&ec384_spki).unwrap();
        let iters384 = if full { 250 } else { 2 };
        let t0 = monotonic_nanos().unwrap_or(0);

        for _ in 0..iters384 {
            let _ = black_box(
                vk384.verify_der_sha384(b"carbyne M5 verification test message", &ec384_sig),
            );
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"ecdsa_p384_verify   ", iters384, dt);
        }
    }

    if wants(filter, b"rsa") {
        let rsa_spki = decode_hex::<294>(
            b"30820122300d06092a864886f70d01010105000382010f003082010a0282010100a870b7bbf67e5f8bd1bce8dcbb523115e00134c65fb75fce00f5144f9d10e7623ebc93e21e91b789ded57e7b72036c6eee50bc2fc71a48141e2c7c9bb84ec211d7b778929911d3e932dbbd790138c2c0cdea9eab5031b8f5cd7cc8d2ea52bb5a63087e951acf7c2de6eb76d0859ae1fa71bb5e1202ba33f45c106ef0e995d137db4f5c3767fc0e5d22c8cf8430e9deba2bd1f51b85f9c18b19436021c9239a75036b7a1f5a704ed6297d85a06c8816bd9f5a4ce800ef1470c41577ebf46cfc69807b600ee2f7f622acca9379d6fc5ef07fec96da96f81c9de60ee33cac4f693b8ef4b31998e69846000d4e59c64941574b87cd4536998150c22d19c997899b970203010001",
        );

        let rsa_pss = decode_hex::<256>(
            b"29bf060d82f85aeb00110e91caacf41c6e62849b31d7cb1de27bdbee30e9fc135de0c6c57d94c25b285c48f0f12e19e8df3c04fc764e6f6ace7b7fc6c762d55f757d6705840d621ac6188a6cf498e0e6274493c0cda13cb5ca96aca4e800d76f3baf41a89e8c8fb5be29b7c40127bd8593eed61e4a73f4260079301f07d298ca4080f4db4891e81ed46667b6fbde761fe49e4de262d6c593379b3791ab9f4c9fd2825122ecfe6227b90369cc525236d70b9bb93aa01be4a6dd89daef6ff6f113c221fba5084d62f4e6125c52f6b2e286452e2bf53e7af210c62431952dd01d3f90f755fbc34cd305d20e6c64d1f694e607efe4a9643c70276f922fe0fbd5dfe9",
        );

        let pk = RsaPublicKey::from_spki_der(&rsa_spki).unwrap();
        let iters = if full { 500 } else { 2 };
        let t0 = monotonic_nanos().unwrap_or(0);

        for _ in 0..iters {
            let _ = black_box(pk.verify_pss(
                RsaHash::Sha256,
                b"carbyne M5 verification test message",
                &rsa_pss,
            ));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"rsa2048_pss_verify  ", iters, dt);
        }
    }

    // 4. Post-Quantum & Hybrid
    let mut rng = SecureRng::from_seed(Seed::from_u64(0xBE0C_4001));
    if wants(filter, b"mlkem") {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let (dk, ek) = MlKem768::from_seed(&d, &z);
        let (ct, _) = ek.encapsulate(&mut rng);

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..pq_iters {
            let _ = black_box(MlKem768::from_seed(black_box(&d), black_box(&z)));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"mlkem768_keygen     ", pq_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..pq_iters {
            let _ = black_box(ek.encapsulate(&mut rng));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"mlkem768_encaps     ", pq_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..pq_iters {
            let _ = black_box(dk.decapsulate(black_box(&ct)));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"mlkem768_decaps     ", pq_iters, dt);
        }

        let (h_sk, h_pk) = X25519MlKem768::generate(&mut rng);
        let (h_ct, _) = h_pk.encapsulate(&mut rng).unwrap();
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..pq_iters {
            let _ = black_box(h_pk.encapsulate(&mut rng));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"x25519_mlkem768_enc ", pq_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..pq_iters {
            let _ = black_box(h_sk.decapsulate(black_box(&h_ct)));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"x25519_mlkem768_dec ", pq_iters, dt);
        }
    }

    if wants(filter, b"mldsa") {
        let seed = [0x33u8; 32];
        let (sk, vk) = MlDsa65::from_seed(&seed);
        let sig = sk.sign_in(&mut scratch, &mut rng, b"bench pq msg").unwrap();
        let dsa_iters = if full { 150 } else { 2 };

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..dsa_iters {
            let _ = black_box(MlDsa65::from_seed(black_box(&seed)));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"mldsa65_keygen      ", dsa_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..dsa_iters {
            let _ = black_box(sk.sign_in(&mut scratch, &mut rng, b"bench pq msg"));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"mldsa65_sign_scratch", dsa_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..dsa_iters {
            let _ = black_box(vk.verify(b"bench pq msg", &sig));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"mldsa65_verify      ", dsa_iters, dt);
        }

        let (hs, hv) = Ed25519MlDsa65::generate(&mut rng);
        let hsig = hs.sign_in(&mut scratch, &mut rng, b"bench pq msg").unwrap();
        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..dsa_iters {
            let _ = black_box(hs.sign_in(&mut scratch, &mut rng, b"bench pq msg"));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"ed25519_mldsa65_sign", dsa_iters, dt);
        }

        let t0 = monotonic_nanos().unwrap_or(0);
        for _ in 0..dsa_iters {
            let _ = black_box(hv.verify(b"bench pq msg", &hsig));
        }

        let dt = monotonic_nanos().unwrap_or(0).saturating_sub(t0);
        if full {
            report_us(b"ed25519_mldsa65_ver ", dsa_iters, dt);
        }
    }

    0
}
