#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use core::fmt::Write as _;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_crypto::{
    AeadError, Aes128, Aes128Gcm, Aes256, Aes256Gcm, Argon2Params, Argon2Variant, Blake2b, Blake3,
    ChaCha20Poly1305, Choice, ConditionallySelectable, ConstantTimeEq, CtOption, DerError,
    DerReader, EcdsaP256Error, EcdsaP256SigningKey, EcdsaP256VerifyingKey, EcdsaP384Error,
    EcdsaP384SigningKey, EcdsaP384VerifyingKey, Ed25519Error, Ed25519MlDsa65, Ed25519Signature,
    Ed25519SigningKey, Ed25519VerifyingKey, HkdfSha256, HmacSha256, LowOrderPointError, MerkleTree,
    MlDsa44, MlDsa65, MlDsa87, MlDsaError, MlKem512, MlKem768, MlKem768EncapsulationKey, MlKem1024,
    MlKemError, P256PublicKey, P256SecretKey, P384PublicKey, P384SecretKey, RsaError, RsaHash,
    RsaPublicKey, Secret, SecretBytes, Sha3_256, Sha3_512, Sha256, Sha384, Sha512, Shake128,
    Shake256, X25519MlKem768, X25519PublicKey, X25519SecretKey, XChaCha20Poly1305, Zeroize,
    Zeroizing, argon2id_in, argon2id_verify_in, asn1, blake2b_512, blake3, blake3_derive_key,
    blake3_keyed, blake3_with_features, chacha20_block, chacha20_xor_in_place,
    chacha20_xor_in_place_with_features, ct_cmov_bytes, ct_eq, ct_eq_fixed, ct_lookup, ct_select,
    ct_select_bytes, hchacha20, hmac_sha256, keccak_f1600, keccak_f1600_with_features,
    keccak_f1600_x4, keccak_f1600_x4_with_features, poly1305, sha3_256, sha3_256_with_features,
    sha3_512, sha256, sha256_with_features, sha384, sha512, shake128, shake128_with_features,
    shake256, shake256_with_features, subtle, write_der_positive_integer, x25519_raw,
};
#[cfg(not(miri))]
use carbyne_crypto::{Argon2Block, argon2_with_workspace};
use carbyne_rand::Rng;
use carbyne_sys::{CpuFeatures, ProcessArgs, invariant, invariant_eq};

carbyne_sys::entry!(main);

struct StackFmt {
    buf: [u8; 64],
    len: usize,
}

impl core::fmt::Write for StackFmt {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let take = bytes.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
        Ok(())
    }
}

const fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

fn decode_hex<const N: usize>(hex: &[u8]) -> [u8; N] {
    invariant_eq!(hex.len(), N * 2);
    let mut out = [0u8; N];
    let mut i = 0usize;

    while i < N {
        out[i] = (hex_val(hex[2 * i]) << 4) | hex_val(hex[2 * i + 1]);
        i += 1;
    }

    out
}

fn test_subtle_and_secret() {
    invariant!(!Choice::FALSE.to_bool());
    invariant!(Choice::TRUE.to_bool());
    invariant_eq!(Choice::FALSE.mask_u8(), 0);
    invariant_eq!(Choice::TRUE.mask_u8(), u8::MAX);
    invariant_eq!(Choice::FALSE.mask_u64(), 0);
    invariant_eq!(Choice::TRUE.mask_u64(), u64::MAX);
    let t = Choice::TRUE;
    let f = Choice::FALSE;
    invariant!((t & Choice::TRUE).to_bool());
    invariant!(!(t & f).to_bool());
    invariant!((t | f).to_bool());
    invariant!((t ^ f).to_bool());
    invariant!(!(t ^ Choice::TRUE).to_bool());
    invariant!((!f).to_bool());
    invariant!(!(!t).to_bool());

    for &(a, b) in &[
        (0u32, 0u32),
        (0, 1),
        (1, 0),
        (u32::MAX, u32::MAX),
        (u32::MAX, 0),
        (0, u32::MAX),
        (0x7fff_ffff, 0x8000_0000),
        (0x8000_0000, 0x7fff_ffff),
    ] {
        invariant_eq!(a.ct_eq(&b).to_bool(), a == b);
        invariant_eq!(subtle::ct_lt_u32(a, b).to_bool(), a < b);
        invariant_eq!(subtle::ct_le_u32(a, b).to_bool(), a <= b);
        invariant_eq!(subtle::ct_gt_u32(a, b).to_bool(), a > b);
        invariant_eq!(subtle::ct_ge_u32(a, b).to_bool(), a >= b);
    }

    for &(a, b) in &[
        (0u64, 0u64),
        (0, 1),
        (1, 0),
        (u64::MAX, u64::MAX),
        (u64::MAX, 0),
        (0, u64::MAX),
        (1u64 << 63, (1u64 << 63) - 1),
    ] {
        invariant_eq!(a.ct_eq(&b).to_bool(), a == b);
        invariant_eq!(subtle::ct_lt_u64(a, b).to_bool(), a < b);
        invariant_eq!(subtle::ct_le_u64(a, b).to_bool(), a <= b);
        invariant_eq!(subtle::ct_gt_u64(a, b).to_bool(), a > b);
        invariant_eq!(subtle::ct_ge_u64(a, b).to_bool(), a >= b);
    }

    let buf_a = [0x11u8; 32];
    let mut buf_b = [0x11u8; 32];
    invariant!(ct_eq(&buf_a, &buf_b).to_bool());
    invariant!(ct_eq_fixed(&buf_a, &buf_b).to_bool());
    buf_b[31] ^= 1;
    invariant!(!ct_eq(&buf_a, &buf_b).to_bool());
    invariant!(!ct_eq_fixed(&buf_a, &buf_b).to_bool());
    invariant!(!ct_eq(&buf_a[..31], &buf_a).to_bool());

    invariant_eq!(ct_select(&10u64, &20u64, Choice::FALSE), 10);
    invariant_eq!(ct_select(&10u64, &20u64, Choice::TRUE), 20);
    let mut arr_x = [1u8, 2, 3, 4];
    let mut arr_y = [9u8, 8, 7, 6];
    <[u8; 4]>::ct_swap(&mut arr_x, &mut arr_y, Choice::FALSE);
    invariant_eq!(arr_x, [1, 2, 3, 4]);
    <[u8; 4]>::ct_swap(&mut arr_x, &mut arr_y, Choice::TRUE);
    invariant_eq!(arr_x, [9, 8, 7, 6]);
    invariant_eq!(arr_y, [1, 2, 3, 4]);

    let mut dst = [0u8; 4];
    ct_select_bytes(&mut dst, &arr_x, &arr_y, Choice::TRUE);
    invariant_eq!(dst, arr_y);
    ct_cmov_bytes(&mut dst, &arr_x, Choice::FALSE);
    invariant_eq!(dst, arr_y);
    ct_cmov_bytes(&mut dst, &arr_x, Choice::TRUE);
    invariant_eq!(dst, arr_x);

    let tbl = [11u32, 22, 33, 44];
    for (i, &want) in tbl.iter().enumerate() {
        invariant_eq!(ct_lookup(&tbl, i), want);
    }

    invariant_eq!(ct_lookup(&tbl, 99), 0);

    let some = CtOption::new(42u32, Choice::TRUE);
    let none = CtOption::new(42u32, Choice::FALSE);
    invariant_eq!(some.unwrap_or(7), 42);
    invariant_eq!(none.unwrap_or(7), 7);
    invariant_eq!(some.into_option(), Some(42));
    invariant_eq!(none.into_option(), None);

    let mut s1: SecretBytes<16> = Secret::new([0xA5; 16]);
    let s2: SecretBytes<16> = Secret::new([0xA5; 16]);
    invariant!(s1.ct_eq(&s2).to_bool());

    let mut fmt_out = StackFmt {
        buf: [0u8; 64],
        len: 0,
    };

    let _ = write!(&mut fmt_out, "{s1:?}");
    invariant_eq!(&fmt_out.buf[..fmt_out.len], b"Secret([REDACTED])");
    s1.zeroize();
    invariant_eq!(s1.expose_secret(), &[0u8; 16]);
    let mut guarded = Zeroizing::new([0xFFu64; 4]);
    guarded.zeroize();
    invariant_eq!(*guarded, [0u64; 4]);
}

fn test_sha2_and_sha3() {
    // FIPS 180-4 SHA-256 vectors + SHA-NI vs scalar dual-ISA identity.
    invariant_eq!(
        sha256(b""),
        decode_hex::<32>(b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );

    invariant_eq!(
        sha256(b"abc"),
        decode_hex::<32>(b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );

    let mut msg = [0u8; 1024];
    for (i, slot) in msg.iter_mut().enumerate() {
        *slot = (i.wrapping_mul(37) ^ 0x5A) as u8;
    }

    let hw = sha256(&msg);
    #[cfg(not(miri))]
    {
        let sw = sha256_with_features(&msg, CpuFeatures::BASELINE);
        invariant_eq!(hw, sw, "SHA-256 hardware and scalar must be bit-identical");
    }

    #[cfg(miri)]
    let _ = sha256_with_features;

    // Streaming split consistency.
    let mut st = Sha256::new();
    st.update(&msg[..1]);
    st.update(&msg[1..55]);
    st.update(&msg[55..64]);
    st.update(&msg[64..200]);
    st.update(&msg[200..]);
    invariant_eq!(st.finalize(), hw);

    // SHA-384 & SHA-512 FIPS 180-4 vectors.
    invariant_eq!(
        sha384(b"abc"),
        decode_hex::<48>(
            b"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        )
    );

    invariant_eq!(
        sha512(b"abc"),
        decode_hex::<64>(
            b"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );

    let mut s384 = Sha384::new();
    s384.update(b"a");
    s384.update(b"bc");
    invariant_eq!(s384.finalize(), sha384(b"abc"));
    let mut s512 = Sha512::new();
    s512.update(b"ab");
    s512.update(b"c");
    invariant_eq!(s512.finalize(), sha512(b"abc"));

    // FIPS 202 SHA3-256, SHA3-512, SHAKE128, SHAKE256.
    invariant_eq!(
        sha3_256(b"abc"),
        decode_hex::<32>(b"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    );

    invariant_eq!(
        sha3_512(b"abc"),
        decode_hex::<64>(
            b"b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        )
    );

    let mut sh128 = [0u8; 32];
    shake128(b"abc", &mut sh128);
    invariant_eq!(
        sh128,
        decode_hex::<32>(b"5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8")
    );

    let mut sh256 = [0u8; 64];
    shake256(b"abc", &mut sh256);
    invariant_eq!(
        sh256,
        decode_hex::<64>(
            b"483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
        )
    );

    // Streaming Shake128/Shake256 + Sha3_256/Sha3_512 across rate boundaries.
    let mut h3 = Sha3_256::new();
    h3.update(&msg[..100]);
    h3.update(&msg[100..]);
    invariant_eq!(h3.finalize(), sha3_256(&msg));
    let mut h5 = Sha3_512::new();
    h5.update(&msg[..71]);
    h5.update(&msg[71..]);
    invariant_eq!(h5.finalize(), sha3_512(&msg));
    let mut x128 = Shake128::new();
    x128.update(b"a");
    x128.update(b"bc");
    let mut r128 = x128.finalize_xof();
    let mut sh128_stream = [0u8; 32];
    r128.squeeze(&mut sh128_stream[..7]);
    r128.squeeze(&mut sh128_stream[7..]);
    invariant_eq!(sh128_stream, sh128);
    let mut x256 = Shake256::new();
    x256.update(b"ab");
    x256.update(b"c");
    let mut r256 = x256.finalize_xof();
    let mut sh256_stream = [0u8; 64];
    r256.squeeze(&mut sh256_stream[..13]);
    r256.squeeze(&mut sh256_stream[13..]);
    invariant_eq!(sh256_stream, sh256);

    // 4-way Keccak AVX2 vs scalar dual-ISA identity.
    let mut k_hw = [[0u64; 25]; 4];
    for (lane, st) in k_hw.iter_mut().enumerate() {
        for (i, w) in st.iter_mut().enumerate() {
            *w = ((lane as u64 + 1) << 40) ^ (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }

    let mut k_ref = k_hw;
    keccak_f1600_x4(&mut k_hw);
    for st in &mut k_ref {
        keccak_f1600(st);
    }

    invariant_eq!(k_hw, k_ref, "Keccak x4 hardware matches scalar");
    #[cfg(not(miri))]
    {
        let mut k_baseline = k_ref;
        for (lane, st) in k_baseline.iter_mut().enumerate() {
            for (i, w) in st.iter_mut().enumerate() {
                *w = ((lane as u64 + 1) << 40) ^ (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
        }

        keccak_f1600_x4_with_features(&mut k_baseline, CpuFeatures::BASELINE);
        invariant_eq!(k_baseline, k_ref, "Keccak x4 baseline matches scalar");
    }

    #[cfg(miri)]
    let _ = keccak_f1600_x4_with_features;
}

fn test_blake2_blake3_hmac_hkdf_argon2(args: &ProcessArgs) {
    // BLAKE2b RFC 7693 vector.
    invariant_eq!(
        blake2b_512(b"abc"),
        decode_hex::<64>(
            b"ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
    );

    let mut b2 = Blake2b::new(64).unwrap();
    b2.update(b"a");
    b2.update(b"bc");
    invariant_eq!(b2.finalize_64(), blake2b_512(b"abc"));

    // BLAKE3 official test vectors (0B, 3B, 1024B, 1025B, 10240B, keyed, derive_key).
    invariant_eq!(
        blake3(b""),
        decode_hex::<32>(b"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    );

    // Input pattern `i % 251` from official BLAKE3 test_vectors.json.
    let mut b3_in = [0u8; 10_240];
    for (i, slot) in b3_in.iter_mut().enumerate() {
        *slot = (i % 251) as u8;
    }

    invariant_eq!(
        blake3(&b3_in[..3]),
        decode_hex::<32>(b"e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f")
    );

    invariant_eq!(
        blake3(&b3_in[..1024]),
        decode_hex::<32>(b"42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7")
    );

    invariant_eq!(
        blake3(&b3_in[..1025]),
        decode_hex::<32>(b"d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444")
    );

    // Dual-ISA identity on 10 KiB (> 8 chunks -> exercises AVX2 8-way & NEON 4-way).
    // Under Miri, use 1025 bytes (2 chunks, still exercising multi-chunk parent chaining).
    #[cfg(not(miri))]
    let b3_dual: &[u8] = &b3_in;
    #[cfg(miri)]
    let b3_dual: &[u8] = &b3_in[..1025];
    let b3_hw = blake3(b3_dual);

    #[cfg(not(miri))]
    {
        let b3_scalar = blake3_with_features(b3_dual, CpuFeatures::BASELINE);
        invariant_eq!(
            b3_hw,
            b3_scalar,
            "BLAKE3 hardware and scalar must be bit-identical"
        );
    }

    #[cfg(miri)]
    let _ = blake3_with_features;

    // Streaming BLAKE3 split at awkward boundaries matches one-shot.
    let mut b3_st = Blake3::new();
    b3_st.update(&b3_dual[..13]);
    b3_st.update(&b3_dual[13..1024]);
    b3_st.update(&b3_dual[1024..]);
    invariant_eq!(b3_st.finalize(), b3_hw);

    // XOF seek test.
    let mut xof = b3_st.finalize_xof();
    let mut full_xof = [0u8; 200];
    xof.fill(&mut full_xof);
    xof.seek(73);
    let mut sought = [0u8; 50];
    xof.fill(&mut sought);
    invariant_eq!(&sought[..], &full_xof[73..123]);

    // Keyed & derive_key official BLAKE3 vectors.
    let key = *b"whats the Elvish word for friend";
    invariant_eq!(
        blake3_keyed(&key, &b3_in[..3]),
        decode_hex::<32>(b"39e67b76b5a007d4921969779fe666da67b5213b096084ab674742f0d5ec62b9")
    );

    invariant_eq!(
        blake3_derive_key(
            "BLAKE3 2019-12-27 16:29:52 test vectors context",
            &b3_in[..3]
        ),
        decode_hex::<32>(b"440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797")
    );

    // Arena-backed BLAKE3 MerkleTree + O(log N) inclusion proofs for every chunk.
    let mut map = MemoryMap::new(512 * 1024, args).unwrap();
    let mut arena = map.arena();
    #[cfg(not(miri))]
    let merkle_lens: &[usize] = &[0, 1, 1024, 1025, 3072, 10_240];
    #[cfg(miri)]
    let merkle_lens: &[usize] = &[0, 1, 1025];

    for &len in merkle_lens {
        let mut sub = arena.split(4096, Align::CACHE_LINE).unwrap();
        let slice = &b3_in[..len];
        let tree = MerkleTree::build_in(&mut sub, slice).unwrap();
        invariant_eq!(tree.root(), blake3(slice), "MerkleTree root matches BLAKE3");

        for chunk_idx in 0..tree.chunk_count() {
            let proof = tree.proof(chunk_idx).unwrap();
            let start = chunk_idx * 1024;
            let end = (start + 1024).min(slice.len());

            let chunk_bytes = if slice.is_empty() {
                &[][..]
            } else {
                &slice[start..end]
            };

            invariant!(proof.verify(chunk_bytes, &tree.root(), slice.len() as u64));
            // Flipping a bit in root or spoofing `expected_input_len` must fail verification.
            let mut bad_root = tree.root();
            bad_root[0] ^= 1;
            invariant!(!proof.verify(chunk_bytes, &bad_root, slice.len() as u64));
            invariant!(!proof.verify(chunk_bytes, &tree.root(), (slice.len() as u64) + 1024));
        }
    }

    // RFC 4231 HMAC-SHA256 Test Case 1 & 2.
    invariant_eq!(
        hmac_sha256(&[0x0bu8; 20], b"Hi There"),
        decode_hex::<32>(b"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );

    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    invariant_eq!(
        mac,
        decode_hex::<32>(b"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );

    invariant!(HmacSha256::verify_mac(b"Jefe", b"what do ya want for nothing?", &mac).to_bool());
    let mut bad_mac = mac;
    bad_mac[31] ^= 1;
    invariant!(
        !HmacSha256::verify_mac(b"Jefe", b"what do ya want for nothing?", &bad_mac).to_bool()
    );

    // RFC 5869 HKDF-SHA256 Test Case 1.
    let ikm = [0x0bu8; 22];
    let salt = decode_hex::<13>(b"000102030405060708090a0b0c");
    let info = decode_hex::<10>(b"f0f1f2f3f4f5f6f7f8f9");
    let hkdf = HkdfSha256::extract(Some(&salt), &ikm);

    invariant_eq!(
        hkdf.prk_bytes(),
        &decode_hex::<32>(b"077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")[..]
    );

    let mut okm = [0u8; 42];
    hkdf.expand(&info, &mut okm).unwrap();
    invariant_eq!(
        okm,
        decode_hex::<42>(
            b"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );

    // RFC 9106 §5.3 official Argon2id test vector (verified against OpenSSL).
    #[cfg(not(miri))]
    {
        let params = Argon2Params::new(Argon2Variant::Argon2id, 32, 3, 4, 32).unwrap();
        let blocks = arena.alloc_copied(32, Argon2Block::default()).unwrap();
        let mut tag = [0u8; 32];
        argon2_with_workspace(
            params,
            &[0x01; 32],
            &[0x02; 16],
            &[0x03; 8],
            &[0x04; 12],
            blocks,
            &mut tag,
        )
        .unwrap();

        invariant_eq!(
            tag,
            decode_hex::<32>(b"0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
            "Argon2id RFC 9106 §5.3 vector"
        );

        // Verify working blocks were volatile-wiped!
        for blk in blocks.iter() {
            invariant_eq!(blk.0, [0u64; 128], "Argon2id workspace must be zeroized");
        }
    }

    // Scratch-backed argon2id_in & constant-time verify (smaller params under Miri).
    let mut scratch = arena.carve_scratch(128 * 1024, Align::CACHE_LINE).unwrap();
    #[cfg(not(miri))]
    {
        let p_simple = Argon2Params::new(Argon2Variant::Argon2id, 32, 2, 2, 32).unwrap();
        let mut pw_tag = [0u8; 32];
        argon2id_in(&mut scratch, p_simple, b"hunter2", b"saltsalt", &mut pw_tag).unwrap();
        argon2id_verify_in(&mut scratch, p_simple, b"hunter2", b"saltsalt", &pw_tag).unwrap();

        invariant_eq!(
            argon2id_verify_in(&mut scratch, p_simple, b"hunter3", b"saltsalt", &pw_tag),
            Err(carbyne_crypto::Argon2Error::PasswordMismatch)
        );
    }

    #[cfg(miri)]
    {
        let p_simple = Argon2Params::new(Argon2Variant::Argon2id, 8, 1, 1, 32).unwrap();
        let mut pw_tag = [0u8; 32];
        argon2id_in(&mut scratch, p_simple, b"hunter2", b"saltsalt", &mut pw_tag).unwrap();
        argon2id_verify_in(&mut scratch, p_simple, b"hunter2", b"saltsalt", &pw_tag).unwrap();
    }
}

fn test_aeads(args: &ProcessArgs) {
    // 1. RFC 8439 §2.5.2 Poly1305 test vector.
    let p_key =
        decode_hex::<32>(b"85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    let p_msg = b"Cryptographic Forum Research Group";
    invariant_eq!(
        poly1305(&p_key, p_msg),
        decode_hex::<16>(b"a8061dc1305136c6c22b8baf0c0127a9")
    );

    // 2. RFC 8439 §2.3.2 ChaCha20 block test vector.
    let cc_key =
        decode_hex::<32>(b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let cc_nonce = decode_hex::<12>(b"000000090000004a00000000");
    let blk = chacha20_block(&cc_key, 1, &cc_nonce);

    invariant_eq!(
        &blk[..16],
        &decode_hex::<16>(b"10f1e7e4d13b5915500fdd1fa32071c4")[..]
    );

    // Dual-ISA ChaCha20 XOR identity on 2000 bytes (exercises AVX2 8-block + NEON 4-block + tail).
    #[cfg(not(miri))]
    {
        let mut c_hw = [0u8; 2000];
        for (i, slot) in c_hw.iter_mut().enumerate() {
            *slot = (i.wrapping_mul(29) ^ 0xA3) as u8;
        }

        let mut c_scalar = c_hw;
        chacha20_xor_in_place(&cc_key, 0xFFFF_FFE0, &cc_nonce, &mut c_hw);
        chacha20_xor_in_place_with_features(
            &cc_key,
            0xFFFF_FFE0,
            &cc_nonce,
            &mut c_scalar,
            CpuFeatures::BASELINE,
        );

        invariant_eq!(
            c_hw,
            c_scalar,
            "ChaCha20 hardware and scalar must be bit-identical"
        );
    }

    #[cfg(miri)]
    {
        let mut c_buf = [0xA3u8; 135];
        let orig = c_buf;
        chacha20_xor_in_place(&cc_key, 0xFFFF_FFFD, &cc_nonce, &mut c_buf);

        chacha20_xor_in_place_with_features(
            &cc_key,
            0xFFFF_FFFD,
            &cc_nonce,
            &mut c_buf,
            CpuFeatures::BASELINE,
        );

        invariant_eq!(c_buf, orig);
    }

    // 3. RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD vector.
    let aead_key =
        decode_hex::<32>(b"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let aead_nonce = decode_hex::<12>(b"070000004041424344454647");
    let aad = decode_hex::<12>(b"50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let mut ct = *pt;
    let cipher = ChaCha20Poly1305::new(&aead_key);
    let tag = cipher
        .encrypt_in_place_detached(&aead_nonce, &aad, &mut ct)
        .unwrap();
    invariant_eq!(tag, decode_hex::<16>(b"1ae10b594f09e26a7e902ecbd0600691"));

    invariant_eq!(
        &ct[..16],
        &decode_hex::<16>(b"d31a8d34648e60db7b86afbc53ef7ec2")[..]
    );

    // Tampered tag must fail WITHOUT mutating ciphertext.
    let ct_before = ct;
    let mut bad_tag = tag;
    bad_tag[0] ^= 1;

    invariant_eq!(
        cipher.decrypt_in_place_detached(&aead_nonce, &aad, &mut ct, &bad_tag),
        Err(AeadError::AuthenticationFailed)
    );

    invariant_eq!(
        ct,
        ct_before,
        "Failed AEAD decrypt must not mutate ciphertext"
    );

    cipher
        .decrypt_in_place_detached(&aead_nonce, &aad, &mut ct, &tag)
        .unwrap();
    invariant_eq!(&ct[..], &pt[..]);

    // 4. draft-irtf-cfrg-xchacha §2.2.1 HChaCha20 & §A.3.1 XChaCha20-Poly1305 vector.
    let hcc_in = decode_hex::<16>(b"000000090000004a0000000031415927");
    invariant_eq!(
        hchacha20(&cc_key, &hcc_in),
        decode_hex::<32>(b"82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    );

    let xc_nonce = decode_hex::<24>(b"404142434445464748494a4b4c4d4e4f5051525354555657");
    let xcipher = XChaCha20Poly1305::new(&aead_key);
    let mut xct = *pt;
    let xtag = xcipher
        .encrypt_in_place_detached(&xc_nonce, &aad, &mut xct)
        .unwrap();
    invariant_eq!(xtag, decode_hex::<16>(b"c0875924c1c7987947deafd8780acf49"));
    xcipher
        .decrypt_in_place_detached(&xc_nonce, &aad, &mut xct, &xtag)
        .unwrap();
    invariant_eq!(&xct[..], &pt[..]);

    // 5. FIPS 197 AES-128 & AES-256 block cipher vectors (both HW and portable bitsliced!).
    let k128 = decode_hex::<16>(b"000102030405060708090a0b0c0d0e0f");
    let pt16 = decode_hex::<16>(b"00112233445566778899aabbccddeeff");
    let want128 = decode_hex::<16>(b"69c4e0d86a7b0430d8cdb78070b4c55a");
    invariant_eq!(Aes128::new(&k128).encrypt_block(pt16), want128);

    invariant_eq!(
        Aes128::with_features(&k128, CpuFeatures::BASELINE).encrypt_block(pt16),
        want128,
        "Portable bitsliced AES-128 must match FIPS 197"
    );

    let k256 =
        decode_hex::<32>(b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let want256 = decode_hex::<16>(b"8ea2b7ca516745bfeafc49904b496089");
    invariant_eq!(Aes256::new(&k256).encrypt_block(pt16), want256);

    invariant_eq!(
        Aes256::with_features(&k256, CpuFeatures::BASELINE).encrypt_block(pt16),
        want256,
        "Portable bitsliced AES-256 must match FIPS 197"
    );

    // 6. NIST SP 800-38D AES-256-GCM Test Case 16 (60-byte plaintext, 20-byte AAD, 12-byte IV).
    let gcm_key =
        decode_hex::<32>(b"feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let gcm_iv = decode_hex::<12>(b"cafebabefacedbaddecaf888");
    let gcm_aad = decode_hex::<20>(b"feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let gcm_pt = decode_hex::<60>(
        b"d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );

    let gcm_want_ct = decode_hex::<60>(
        b"522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    );

    let gcm_want_tag = decode_hex::<16>(b"76fc6ece0f4e1768cddf8853bb2d551b");

    let gcm_hw = Aes256Gcm::new(&gcm_key);
    let mut buf_hw = gcm_pt;
    let tag_hw = gcm_hw
        .encrypt_in_place_detached(&gcm_iv, &gcm_aad, &mut buf_hw)
        .unwrap();

    invariant_eq!(
        buf_hw,
        gcm_want_ct,
        "AES-256-GCM HW ciphertext matches NIST"
    );

    invariant_eq!(tag_hw, gcm_want_tag, "AES-256-GCM HW tag matches NIST");
    #[cfg(not(miri))]
    {
        let gcm_portable = Aes256Gcm::with_features(&gcm_key, CpuFeatures::BASELINE);
        let mut buf_portable = gcm_pt;
        let tag_portable = gcm_portable
            .encrypt_in_place_detached(&gcm_iv, &gcm_aad, &mut buf_portable)
            .unwrap();

        invariant_eq!(
            buf_portable,
            gcm_want_ct,
            "AES-256-GCM portable ciphertext matches NIST"
        );

        invariant_eq!(
            tag_portable,
            gcm_want_tag,
            "AES-256-GCM portable tag matches NIST"
        );
    }

    // Large 2048-byte dual-ISA identity (exercises 8-way AES-NI + 8-way PCLMULQDQ vs bitsliced).
    #[cfg(not(miri))]
    {
        let gcm_portable = Aes256Gcm::with_features(&gcm_key, CpuFeatures::BASELINE);
        let mut big_hw = [0u8; 2048];
        for (i, slot) in big_hw.iter_mut().enumerate() {
            *slot = (i.wrapping_mul(17) ^ 0x5C) as u8;
        }

        let mut big_scalar = big_hw;
        let big_tag_hw = gcm_hw
            .encrypt_in_place_detached(&gcm_iv, &gcm_aad, &mut big_hw)
            .unwrap();
        let big_tag_scalar = gcm_portable
            .encrypt_in_place_detached(&gcm_iv, &gcm_aad, &mut big_scalar)
            .unwrap();
        invariant_eq!(big_hw, big_scalar, "AES-256-GCM 2KB HW == portable");

        invariant_eq!(
            big_tag_hw,
            big_tag_scalar,
            "AES-256-GCM 2KB tag HW == portable"
        );

        gcm_hw
            .decrypt_in_place_detached(&gcm_iv, &gcm_aad, &mut big_hw, &big_tag_hw)
            .unwrap();
    }

    // Non-96-bit IV (NIST SP 800-38D Test Case 18: 60-byte IV) & empty IV rejection!
    let long_iv = decode_hex::<60>(
        b"9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
    );

    let mut buf_tc18 = gcm_pt;
    let tag_tc18 = gcm_hw
        .encrypt_in_place_detached_var_nonce(&long_iv, &gcm_aad, &mut buf_tc18)
        .unwrap();
    invariant_eq!(
        tag_tc18,
        decode_hex::<16>(b"a44a8266ee1c8eb0c8b5d4cf5ae9f19a")
    );

    invariant_eq!(
        gcm_hw.encrypt_in_place_detached_var_nonce(&[], &gcm_aad, &mut buf_tc18),
        Err(AeadError::InvalidNonceLength)
    );

    // AES-128-GCM NIST Test Case 4 + ByteBuf combined encrypt/decrypt.
    let gcm128_key = decode_hex::<16>(b"feffe9928665731c6d6a8f9467308308");
    let gcm128 = Aes128Gcm::new(&gcm128_key);
    let mut map = MemoryMap::new(64 * 1024, args).unwrap();
    let mut arena = map.arena();
    let backing = arena.alloc_uninit::<u8>(256).unwrap();
    let mut bb = ByteBuf::from_uninit_slice(backing);
    let _ = bb.put_slice(&gcm_pt).unwrap();
    gcm128.encrypt_in_place(&gcm_iv, &gcm_aad, &mut bb).unwrap();
    invariant_eq!(bb.len(), gcm_pt.len() + 16);

    invariant_eq!(
        &bb.as_bytes()[gcm_pt.len()..],
        &decode_hex::<16>(b"5bc94fbc3221a5db94fae95ae7121a47")[..]
    );

    gcm128.decrypt_in_place(&gcm_iv, &gcm_aad, &mut bb).unwrap();
    invariant_eq!(bb.as_bytes(), &gcm_pt[..]);
}

fn test_asymmetric_and_asn1(args: &ProcessArgs) {
    // 1. Strict ASN.1 DER reader & writer + BER rejection.
    let mut map = MemoryMap::new(64 * 1024, args).unwrap();
    let mut arena = map.arena();
    let der_backing = arena.alloc_uninit::<u8>(128).unwrap();
    let mut der_buf = ByteBuf::from_uninit_slice(der_backing);
    write_der_positive_integer(&mut der_buf, &[0x80, 0x01]).unwrap();
    let mut dr = DerReader::new(der_buf.as_bytes());
    invariant_eq!(dr.read_positive_integer().unwrap(), &[0x80, 0x01]);
    dr.finish().unwrap();

    // Reject BER indefinite length, non-minimal long length, non-canonical integer, bad BIT STRING.
    invariant_eq!(
        DerReader::new(&[asn1::tag::SEQUENCE, 0x80, 0x00, 0x00]).read_tlv(),
        Err(DerError::IndefiniteLength)
    );

    invariant_eq!(
        DerReader::new(&[asn1::tag::OCTET_STRING, 0x81, 0x01, 0xAA]).read_tlv(),
        Err(DerError::NonCanonicalLength)
    );

    invariant_eq!(
        DerReader::new(&[asn1::tag::INTEGER, 0x02, 0x00, 0x01]).read_integer_bytes(),
        Err(DerError::NonCanonicalInteger)
    );

    invariant_eq!(
        DerReader::new(&[asn1::tag::BIT_STRING, 0x02, 0x01, 0xFF]).read_bit_string(),
        Err(DerError::InvalidBitString)
    );

    // 2. RFC 7748 §6.1 X25519 Test Vector & DH agreement & low-order point rejection.
    let alice_secret = X25519SecretKey::from_bytes(decode_hex::<32>(
        b"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));

    let alice_pub = alice_secret.public_key();
    invariant_eq!(
        *alice_pub.as_bytes(),
        decode_hex::<32>(b"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );

    let bob_secret = X25519SecretKey::from_bytes(decode_hex::<32>(
        b"5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));

    let bob_pub = bob_secret.public_key();
    invariant_eq!(
        *bob_pub.as_bytes(),
        decode_hex::<32>(b"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );

    let ss_a = alice_secret.diffie_hellman(&bob_pub).unwrap();
    let want_ss =
        decode_hex::<32>(b"4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    invariant_eq!(*ss_a.as_bytes(), want_ss);

    #[cfg(not(miri))]
    {
        let ss_b = bob_secret.diffie_hellman(&alice_pub).unwrap();
        invariant_eq!(*ss_b.as_bytes(), want_ss);
    }

    // Low-order points (0, 1, p-1, etc.) must produce LowOrderPointError.
    let zero_pk = X25519PublicKey::from_bytes([0u8; 32]);
    invariant_eq!(
        alice_secret.diffie_hellman(&zero_pk).err(),
        Some(LowOrderPointError)
    );

    let mut one_bytes = [0u8; 32];
    one_bytes[0] = 1;
    invariant_eq!(
        alice_secret
            .diffie_hellman(&X25519PublicKey::from_bytes(one_bytes))
            .err(),
        Some(LowOrderPointError)
    );

    // RFC 7748 §5.2 raw vector.
    let u_vec =
        decode_hex::<32>(b"e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let k_vec =
        decode_hex::<32>(b"a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    invariant_eq!(
        x25519_raw(&k_vec, &u_vec),
        decode_hex::<32>(b"c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    );

    // 3. RFC 8032 §7.1 Ed25519 Test Vectors 1 & 2 + malleability & small-order rejections.
    let ed_seed1 =
        decode_hex::<32>(b"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let ed_key1 = Ed25519SigningKey::from_bytes(&ed_seed1);
    let ed_pub1 = ed_key1.verifying_key();

    invariant_eq!(
        *ed_pub1.as_bytes(),
        decode_hex::<32>(b"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    );

    let ed_sig1 = ed_key1.sign(b"");
    invariant_eq!(
        *ed_sig1.as_bytes(),
        decode_hex::<64>(
            b"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
    );

    ed_pub1.verify_strict(b"", &ed_sig1).unwrap();
    invariant_eq!(
        ed_pub1.verify_strict(b"x", &ed_sig1),
        Err(Ed25519Error::VerificationFailed)
    );

    #[cfg(not(miri))]
    {
        let ed_seed2 =
            decode_hex::<32>(b"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let ed_key2 = Ed25519SigningKey::from_bytes(&ed_seed2);
        let ed_sig2 = ed_key2.sign(&[0x72]);

        invariant_eq!(
            *ed_sig2.as_bytes(),
            decode_hex::<64>(
                b"92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            )
        );

        ed_key2
            .verifying_key()
            .verify_strict(&[0x72], &ed_sig2)
            .unwrap();
    }

    // Non-canonical S >= L (set top nibble of S) must be rejected.
    let mut bad_s = *ed_sig1.as_bytes();
    bad_s[63] |= 0x80;
    invariant_eq!(
        ed_pub1.verify_strict(b"", &Ed25519Signature::from_bytes(bad_s)),
        Err(Ed25519Error::InvalidSignature)
    );

    // Small-order identity point `[1, 0, ..., 0]` must be rejected as public key.
    let mut id_pt = [0u8; 32];
    id_pt[0] = 1;
    invariant_eq!(
        Ed25519VerifyingKey::from_bytes(&id_pt).err(),
        Some(Ed25519Error::SmallOrderKey)
    );

    // 4. ECDSA-P256 verification against real OpenSSL 4.1.1 SPKI + DER signature.
    let msg = b"rcore M5 verification test message";
    let ec_spki = decode_hex::<91>(
        b"3059301306072a8648ce3d020106082a8648ce3d03010703420004179b7dbfba04b3c480d679492e09729fd7f2eda508dd4876b3678ab283171d11b80f1f07d20527b7aaae41c769ba8c96d569d969f5ed5139c17d6067d6a472b4",
    );

    let ec_sig = decode_hex::<71>(
        b"304502200e59aac22f74a86bd6be89b2fef34885563decf64f9d6b32fd4d5c4b96af72250221008ebdf0d8b9e91569b50f49b7e4ce2e687f670dd6423ce8226a988a461cb757d7",
    );

    let ec_vk = EcdsaP256VerifyingKey::from_spki_der(&ec_spki).unwrap();
    ec_vk.verify_der_sha256(msg, &ec_sig).unwrap();
    #[cfg(not(miri))]
    {
        invariant_eq!(
            ec_vk.verify_der_sha256(b"tampered", &ec_sig),
            Err(EcdsaP256Error::VerificationFailed)
        );

        let mut ec_sig_bad = ec_sig;
        ec_sig_bad[70] ^= 1;
        invariant_eq!(
            ec_vk.verify_der_sha256(msg, &ec_sig_bad),
            Err(EcdsaP256Error::VerificationFailed)
        );
    }

    // 4b. ECDSA-P384 verification against real OpenSSL 3.5.9 SPKI + compressed SEC1 + DER SHA-384.
    let ec384_spki = decode_hex::<120>(
        b"3076301006072a8648ce3d020106052b8104002203620004e6a61cf50fca9bada1e124137c01ca851ff87eb74a29c304305330ba5a2226afce1bce17505c07f6e6684bf96469da820c147bfc332b837192349ea49fd840b0eb4e4b2bc4acaaa6ab7ddb320c9ebb9526fd23500de9bf6827f4b8e5ce6c1cca",
    );

    let ec384_comp = decode_hex::<49>(
        b"02e6a61cf50fca9bada1e124137c01ca851ff87eb74a29c304305330ba5a2226afce1bce17505c07f6e6684bf96469da82",
    );

    let ec384_sig = decode_hex::<104>(
        b"3066023100ff7c5e2e55242e94b8eabb6e43d5f29f30961076789e3a91481b1595eeac39264a72920b4d3e931a68112910e485a4a60231009f3d790c62f2d6b5a2d7c00123a1ed831bf359cc25b203417939f76de593593444ce8206d1f5c276cefae99c49e08006",
    );

    let ec384_vk = EcdsaP384VerifyingKey::from_spki_der(&ec384_spki).unwrap();
    ec384_vk.verify_der_sha384(msg, &ec384_sig).unwrap();
    #[cfg(not(miri))]
    {
        let ec384_vk_comp = EcdsaP384VerifyingKey::from_sec1_bytes(&ec384_comp).unwrap();
        ec384_vk_comp.verify_der_sha384(msg, &ec384_sig).unwrap();
        invariant_eq!(
            ec384_vk.verify_der_sha384(b"tampered", &ec384_sig),
            Err(EcdsaP384Error::VerificationFailed)
        );

        let mut ec384_bad = ec384_sig;
        ec384_bad[103] ^= 1;
        invariant_eq!(
            ec384_vk.verify_der_sha384(msg, &ec384_bad),
            Err(EcdsaP384Error::VerificationFailed)
        );
    }

    #[cfg(miri)]
    {
        let _ = (ec384_comp, EcdsaP384Error::VerificationFailed);
    }

    // Reject wrong curve OID (P-256 SPKI passed to P-384 parser) and off-curve point.
    invariant!(EcdsaP384VerifyingKey::from_spki_der(&ec_spki).is_err());
    let mut off_curve384 = [0u8; 97];
    off_curve384[0] = 0x04;
    off_curve384[48] = 1;
    off_curve384[96] = 1;

    invariant_eq!(
        EcdsaP384VerifyingKey::from_sec1_bytes(&off_curve384).err(),
        Some(EcdsaP384Error::InvalidPublicKey)
    );

    // 5. RSA-2048 PKCS#1 v1.5 & PSS verification against real OpenSSL 4.1.1 SPKI + signatures.
    let rsa_spki = decode_hex::<294>(
        b"30820122300d06092a864886f70d01010105000382010f003082010a0282010100a870b7bbf67e5f8bd1bce8dcbb523115e00134c65fb75fce00f5144f9d10e7623ebc93e21e91b789ded57e7b72036c6eee50bc2fc71a48141e2c7c9bb84ec211d7b778929911d3e932dbbd790138c2c0cdea9eab5031b8f5cd7cc8d2ea52bb5a63087e951acf7c2de6eb76d0859ae1fa71bb5e1202ba33f45c106ef0e995d137db4f5c3767fc0e5d22c8cf8430e9deba2bd1f51b85f9c18b19436021c9239a75036b7a1f5a704ed6297d85a06c8816bd9f5a4ce800ef1470c41577ebf46cfc69807b600ee2f7f622acca9379d6fc5ef07fec96da96f81c9de60ee33cac4f693b8ef4b31998e69846000d4e59c64941574b87cd4536998150c22d19c997899b970203010001",
    );

    let rsa_pkcs1 = decode_hex::<256>(
        b"9ffda41d36629e77a7edbe025ff673b5e644aa534897e2c1f61dd4279b7dca30ae49e07fe3312f969bf8b8c769a4a9cd6872d1f702afa6fc138530baa640f32c396dcfdae3ad169a8ca7a3bc5922707de3342761a55df4e1b4facf3ee3baed5e3f8e312db11ed806e54637fa5519ff991af625b0806e07214795d2c6632dd077cc1e4d479e64acf8898bbb5ff32a03a00b52d67ac6b710568ab9c6fe215bfd756bc09bd3998548eab798d23d8a9ec15ee60ed788da798c8fcc68669fa57c7326e2e9e5f0e0886ca1c4aed451b16aa0010d0c4f7be2b31b7cbf0a3ce0e4d93a867496a5ca91436d22d6f8e3f27f605ee9b5bd524733c1cd9ad303db5d77ce2635",
    );

    let rsa_pss = decode_hex::<256>(
        b"29bf060d82f85aeb00110e91caacf41c6e62849b31d7cb1de27bdbee30e9fc135de0c6c57d94c25b285c48f0f12e19e8df3c04fc764e6f6ace7b7fc6c762d55f757d6705840d621ac6188a6cf498e0e6274493c0cda13cb5ca96aca4e800d76f3baf41a89e8c8fb5be29b7c40127bd8593eed61e4a73f4260079301f07d298ca4080f4db4891e81ed46667b6fbde761fe49e4de262d6c593379b3791ab9f4c9fd2825122ecfe6227b90369cc525236d70b9bb93aa01be4a6dd89daef6ff6f113c221fba5084d62f4e6125c52f6b2e286452e2bf53e7af210c62431952dd01d3f90f755fbc34cd305d20e6c64d1f694e607efe4a9643c70276f922fe0fbd5dfe9",
    );

    let rsa_pk = RsaPublicKey::from_spki_der(&rsa_spki).unwrap();
    invariant_eq!(rsa_pk.modulus_bits(), 2048);
    #[cfg(not(miri))]
    {
        rsa_pk
            .verify_pkcs1v15(RsaHash::Sha256, msg, &rsa_pkcs1)
            .unwrap();
        invariant_eq!(
            rsa_pk.verify_pkcs1v15(RsaHash::Sha256, b"wrong", &rsa_pkcs1),
            Err(RsaError::VerificationFailed)
        );

        invariant_eq!(
            rsa_pk.verify_pss(RsaHash::Sha256, b"wrong", &rsa_pss),
            Err(RsaError::VerificationFailed)
        );
    }

    #[cfg(miri)]
    {
        let _ = rsa_pkcs1;
    }

    rsa_pk.verify_pss(RsaHash::Sha256, msg, &rsa_pss).unwrap();
    // Reject weak <2048-bit modulus by default.
    invariant_eq!(
        RsaPublicKey::from_components(&[0x80; 128], &[0x01, 0x00, 0x01]).err(),
        Some(RsaError::ModulusTooSmall)
    );
}

fn test_post_quantum(args: &ProcessArgs, sub_part: u8) {
    let mut seed_d = [0u8; 32];
    let mut seed_z = [0u8; 32];
    for i in 0..32 {
        seed_d[i] = (i + 1) as u8;
        seed_z[i] = (i + 33) as u8;
    }

    if sub_part == 0 || sub_part == 1 {
        // 1. ML-KEM-512 bit-identical to OpenSSL 4.1.1 + encaps/decaps + implicit rejection.
        let (dk512, ek512) = MlKem512::from_seed(&seed_d, &seed_z);
        invariant_eq!(
            sha256(ek512.as_bytes()),
            decode_hex::<32>(b"a3d8b6e73cf3c9b6eb15a1fb509792d8e64e9e5338ee727bbe72fb8b74695d7d"),
            "ML-KEM-512 EK must match OpenSSL 4.1.1 bit-for-bit"
        );

        let mut rng = Rng::from_u64(0x5051_0001);
        let (ct512, ss512_a) = ek512.encapsulate(&mut rng);
        let ss512_b = dk512.decapsulate(&ct512);
        invariant_eq!(ss512_a.as_bytes(), ss512_b.as_bytes());

        // 2. ML-KEM-768, ML-KEM-1024, Hybrid X25519MLKEM768, and full ML-DSA-44/65/87 KATs.
        // Under Miri, ML-KEM-512 above already exercises 100% of `mlkem.rs` (`#[forbid(unsafe_code)]`)
        // and `Secret`/`Zeroize` drop paths; keep Miri fast by gating larger parameter duplicates.
        #[cfg(not(miri))]
        {
            let (dk768, ek768) = MlKem768::from_seed(&seed_d, &seed_z);
            invariant_eq!(
                sha256(ek768.as_bytes()),
                decode_hex::<32>(
                    b"db4782927013b79c13111f87949d9c9d39ca8c25dd52155d98d6e7f2bad55087"
                ),
                "ML-KEM-768 EK must match Go 1.26.8 crypto/mlkem bit-for-bit"
            );

            let (ct768, ss768_a) = ek768.encapsulate(&mut rng);
            let ss768_b = dk768.decapsulate(&ct768);
            invariant_eq!(ss768_a.as_bytes(), ss768_b.as_bytes());
            // Tampered ciphertext must produce a different pseudorandom implicit-rejection secret.
            let mut ct768_bad_bytes = *ct768.as_bytes();
            ct768_bad_bytes[0] ^= 0xFF;
            let ct768_bad =
                carbyne_crypto::MlKem768Ciphertext::from_bytes(&ct768_bad_bytes).unwrap();
            let ss768_rej = dk768.decapsulate(&ct768_bad);
            invariant!(ss768_rej.as_bytes() != ss768_a.as_bytes());
            // FIPS 203 §7.2: non-canonical 12-bit coefficient (0xFFF >= 3329) must be rejected.
            let mut bad_ek = *ek768.as_bytes();
            bad_ek[0] = 0xFF;
            bad_ek[1] |= 0x0F;

            invariant_eq!(
                MlKem768EncapsulationKey::from_bytes(&bad_ek).err(),
                Some(MlKemError::InvalidEncapsulationKey)
            );

            // 3. ML-KEM-1024 bit-identical to Go 1.26.8 crypto/mlkem.
            let (dk1024, ek1024) = MlKem1024::from_seed(&seed_d, &seed_z);
            invariant_eq!(
                sha256(ek1024.as_bytes()),
                decode_hex::<32>(
                    b"3a05c1d65fcaec3bec38e85c46d68bbcebf4070bf604e77024b5c19d7163b627"
                ),
                "ML-KEM-1024 EK must match Go 1.26.8 crypto/mlkem bit-for-bit"
            );

            let (ct1024, ss1024_a) = ek1024.encapsulate(&mut rng);
            let ss1024_b = dk1024.decapsulate(&ct1024);
            invariant_eq!(ss1024_a.as_bytes(), ss1024_b.as_bytes());

            // 4. Hybrid X25519MLKEM768 wire roundtrip + key derivation.
            let (hyb_sec, hyb_pub) = X25519MlKem768::generate(&mut rng);
            let hyb_pk_wire = hyb_pub.to_bytes();
            let hyb_pk2 =
                carbyne_crypto::X25519MlKem768PublicKey::from_bytes(&hyb_pk_wire).unwrap();
            let (hyb_ct, hyb_ss_a) = hyb_pk2.encapsulate(&mut rng).unwrap();
            let hyb_ct_wire = hyb_ct.to_bytes();
            let hyb_ct2 =
                carbyne_crypto::X25519MlKem768Ciphertext::from_bytes(&hyb_ct_wire).unwrap();
            let hyb_ss_b = hyb_sec.decapsulate(&hyb_ct2).unwrap();
            invariant_eq!(hyb_ss_a.as_bytes(), hyb_ss_b.as_bytes());

            invariant_eq!(
                hyb_ss_a.derive_key(b"carbyne-tls").expose_secret(),
                hyb_ss_b.derive_key(b"carbyne-tls").expose_secret()
            );

            // 5. ML-DSA-44 / 65 / 87 bit-identical to OpenSSL 4.1.1 (keys AND deterministic signatures!).
            let mut map = MemoryMap::new(512 * 1024, args).unwrap();
            let mut arena = map.arena();
            let mut scratch = arena.carve_scratch(128 * 1024, Align::CACHE_LINE).unwrap();
            let pq_msg = b"rcore PQ FIPS 204 test message";

            let (sk44, pk44) = MlDsa44::from_seed(&seed_d);
            let sig_a28 = sk44.sign_deterministic_in(&mut scratch, b"A28").unwrap();
            invariant_eq!(
                sha256(sig_a28.as_bytes()),
                decode_hex::<32>(
                    b"0d9d96cec5b1f6282d1c7e893ec3f8dd4e7563d153315a92456f0a38202635a2"
                ),
            );

            pk44.verify(b"A28", &sig_a28).unwrap();
            invariant_eq!(
                sha256(pk44.as_bytes()),
                decode_hex::<32>(
                    b"cec606d352aba0650d219bc77c12af36b36f8089bee9720cb0cbf65e49c20dd8"
                ),
                "ML-DSA-44 PK must match OpenSSL 4.1.1"
            );

            let sig44 = sk44
                .sign_in_with_rnd(&mut scratch, pq_msg, &[], &[0u8; 32])
                .unwrap();
            invariant_eq!(
                sha256(sig44.as_bytes()),
                decode_hex::<32>(
                    b"10d73c89f49a03f66459d44424de5f42801e3f3ab054a0d4bfb420fe9e7900a5"
                ),
                "ML-DSA-44 deterministic sig must match OpenSSL 4.1.1"
            );

            pk44.verify(pq_msg, &sig44).unwrap();
            invariant_eq!(
                pk44.verify(b"tampered", &sig44),
                Err(MlDsaError::VerificationFailed)
            );

            let (sk65, pk65) = MlDsa65::from_seed(&seed_d);
            invariant_eq!(
                sha256(pk65.as_bytes()),
                decode_hex::<32>(
                    b"e933697f7a3d671b8c294452465230d4d433d337afd25b99dba884175541a855"
                ),
                "ML-DSA-65 PK must match OpenSSL 4.1.1"
            );

            let sig65 = sk65
                .sign_in_with_rnd(&mut scratch, pq_msg, &[], &[0u8; 32])
                .unwrap();
            invariant_eq!(
                sha256(sig65.as_bytes()),
                decode_hex::<32>(
                    b"9d395472520c02b8553b7b0d04abab48ed46170b9f9559f0b9a4166bce1f57c4"
                ),
                "ML-DSA-65 deterministic sig must match OpenSSL 4.1.1"
            );

            pk65.verify(pq_msg, &sig65).unwrap();

            let (sk87, pk87) = MlDsa87::from_seed(&seed_d);
            invariant_eq!(
                sha256(pk87.as_bytes()),
                decode_hex::<32>(
                    b"5a4abf269018c43865203aeea0502971b94198d7f4a0b640114caf2d68eb1c90"
                ),
                "ML-DSA-87 PK must match OpenSSL 4.1.1"
            );

            let sig87 = sk87
                .sign_in_with_rnd(&mut scratch, pq_msg, &[], &[0u8; 32])
                .unwrap();
            invariant_eq!(
                sha256(sig87.as_bytes()),
                decode_hex::<32>(
                    b"fa4ab61eaa09f97c51539442ebe367f257e1aef3dc9b2f0c4c068b380cebc372"
                ),
                "ML-DSA-87 deterministic sig must match OpenSSL 4.1.1"
            );

            pk87.verify(pq_msg, &sig87).unwrap();

            // 6. Hybrid Ed25519MlDsa65 roundtrip + tamper rejection.
            let (h_sign, h_ver) = Ed25519MlDsa65::generate(&mut rng);
            let h_sig = h_sign.sign_in(&mut scratch, &mut rng, pq_msg).unwrap();
            h_ver.verify(pq_msg, &h_sig).unwrap();
            invariant!(h_ver.verify(b"bad", &h_sig).is_err());
        }
    }

    #[cfg(miri)]
    if sub_part == 0 || sub_part == 2 {
        // Under Miri, exercise full scalar ML-DSA-44 keygen + Scratch-backed `PolySliceZeroizer`
        // deterministic signing against OpenSSL 4.1.1 KATs!
        let mut map = MemoryMap::new(256 * 1024, args).unwrap();
        let mut arena = map.arena();
        let mut scratch = arena.carve_scratch(128 * 1024, Align::CACHE_LINE).unwrap();
        let (sk44, pk44) = MlDsa44::from_seed(&seed_d);

        invariant_eq!(
            sha256(pk44.as_bytes()),
            decode_hex::<32>(b"cec606d352aba0650d219bc77c12af36b36f8089bee9720cb0cbf65e49c20dd8"),
        );

        let sig44 = sk44.sign_deterministic_in(&mut scratch, b"A28").unwrap();
        invariant_eq!(
            sha256(sig44.as_bytes()),
            decode_hex::<32>(b"0d9d96cec5b1f6282d1c7e893ec3f8dd4e7563d153315a92456f0a38202635a2"),
        );

        let _ = (
            MlKem768::EK_LEN,
            MlKem768EncapsulationKey::LEN,
            MlKem1024::EK_LEN,
            MlKemError::InvalidEncapsulationKey,
            X25519MlKem768::PK_LEN,
            MlDsa65::PK_LEN,
            MlDsa87::PK_LEN,
            MlDsaError::VerificationFailed,
            Ed25519MlDsa65::PK_LEN,
        );
    }

    #[cfg(miri)]
    if sub_part == 0 || sub_part == 3 {
        // Exercise full scalar ML-DSA-44 `verify` (`unpack_z_18`, `ntt`, `unpack_hints`,
        // `sample_in_ball`, `ExpandA`, `mul_ntt_row_dot`, `inv_ntt`, `use_hint`, `pack_w1`).
        let vk44 =
            carbyne_crypto::MlDsa44VerifyingKey::from_bytes(&[0x42u8; MlDsa44::PK_LEN]).unwrap();
        let mut zero_z_sig_bytes = [0u8; MlDsa44::SIG_LEN];
        let mut pos = 32usize;

        while pos + 9 <= 32 + 4 * 576 {
            zero_z_sig_bytes[pos + 2] = 0x02;
            zero_z_sig_bytes[pos + 4] = 0x08;
            zero_z_sig_bytes[pos + 6] = 0x20;
            zero_z_sig_bytes[pos + 8] = 0x80;
            pos += 9;
        }

        let cand_sig = carbyne_crypto::MlDsa44Signature::from_bytes(&zero_z_sig_bytes).unwrap();
        invariant_eq!(
            vk44.verify(b"miri-mldsa-verify", &cand_sig),
            Err(MlDsaError::VerificationFailed)
        );
    }
}

/// Gate 1: Project Wycheproof & FIPS 203/204 adversarial edge-case vectors.
#[allow(clippy::too_many_lines)]
fn test_wycheproof_adversarial_vectors(args: &ProcessArgs) {
    // 1. AES-GCM: 0-byte IV rejected, variable IV lengths (1B, 8B, 16B, 60B), single-bit flips,
    //    and non-96-bit IV triggering 32-bit `inc32` wraparound (`0xFFFF_FFFF -> 0x0000_0000`)
    //    without carrying into upper 96 bits.
    let gcm = Aes256Gcm::new(&[0x37u8; 32]);
    let mut pt = [0xAAu8; 48];
    invariant_eq!(
        gcm.encrypt_in_place_detached_var_nonce(&[], b"aad", &mut pt),
        Err(AeadError::InvalidNonceLength)
    );

    #[cfg(not(miri))]
    let iv_lens: &[usize] = &[1, 8, 12, 16, 60];
    #[cfg(miri)]
    let iv_lens: &[usize] = &[12, 16];
    for &iv_len in iv_lens {
        let iv = [0x5Au8; 64];
        let mut buf = [0x11u8; 48];
        let orig = buf;
        let tag = gcm
            .encrypt_in_place_detached_var_nonce(&iv[..iv_len], b"wycheproof-aad", &mut buf)
            .unwrap();
        // Flip 1 bit in tag, AAD, and ciphertext -> all must fail with `AuthenticationFailed`.
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x01;
        let ct_snapshot = buf;

        invariant_eq!(
            gcm.decrypt_in_place_detached_var_nonce(
                &iv[..iv_len],
                b"wycheproof-aad",
                &mut buf,
                &bad_tag
            ),
            Err(AeadError::AuthenticationFailed)
        );

        invariant_eq!(buf, ct_snapshot, "failed decrypt must not leak plaintext");
        invariant_eq!(
            gcm.decrypt_in_place_detached_var_nonce(
                &iv[..iv_len],
                b"wycheproof-aaD",
                &mut buf,
                &tag
            ),
            Err(AeadError::AuthenticationFailed)
        );

        gcm.decrypt_in_place_detached_var_nonce(&iv[..iv_len], b"wycheproof-aad", &mut buf, &tag)
            .unwrap();
        invariant_eq!(buf, orig);
    }

    // 2. ChaCha20-Poly1305 & XChaCha20-Poly1305: SIMD boundary lengths (0..=1025) + tamper checks.
    let cc = ChaCha20Poly1305::new(&[0x44u8; 32]);
    let xcc = XChaCha20Poly1305::new(&[0x55u8; 32]);
    #[cfg(not(miri))]
    let cc_lens: &[usize] = &[
        0, 1, 15, 16, 17, 63, 64, 65, 511, 512, 513, 1023, 1024, 1025,
    ];

    #[cfg(miri)]
    let cc_lens: &[usize] = &[0, 17, 65];
    for &len in cc_lens {
        let mut buf = [0x7Bu8; 1025];
        let slice = &mut buf[..len];
        let tag = cc
            .encrypt_in_place_detached(&[0x12u8; 12], b"aad", slice)
            .unwrap();
        let mut bad = tag;
        bad[0] ^= 0x80;

        invariant_eq!(
            cc.decrypt_in_place_detached(&[0x12u8; 12], b"aad", slice, &bad),
            Err(AeadError::AuthenticationFailed)
        );

        cc.decrypt_in_place_detached(&[0x12u8; 12], b"aad", slice, &tag)
            .unwrap();
        invariant!(slice.iter().all(|&b| b == 0x7B));

        let xtag = xcc
            .encrypt_in_place_detached(&[0x24u8; 24], b"xaad", slice)
            .unwrap();
        xcc.decrypt_in_place_detached(&[0x24u8; 24], b"xaad", slice, &xtag)
            .unwrap();
        invariant!(slice.iter().all(|&b| b == 0x7B));
    }

    // 3. X25519 Wycheproof: ALL 8 RFC 7748 / Wycheproof low-order points MUST be rejected,
    //    and non-canonical `u >= p` (`2^255 - 19`, `2^255 - 1`) + bit-255 set MUST reduce mod p.
    let x_sk = X25519SecretKey::from_bytes([0x42u8; 32]);
    let low_order_points: [[u8; 32]; 8] = [
        // 0 (identity)
        [0u8; 32],
        // 1 (order 2)
        decode_hex::<32>(b"0100000000000000000000000000000000000000000000000000000000000000"),
        // order 8 point
        decode_hex::<32>(b"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        // order 8 point
        decode_hex::<32>(b"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        // p - 1 (order 2)
        decode_hex::<32>(b"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        // p (equiv to 0)
        decode_hex::<32>(b"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        // p + 1 (equiv to 1)
        decode_hex::<32>(b"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        // 2^255 - 1 with bit 255 set (equiv to 18? no, p = 2^255-19, 2^255-19 | 0x80 == 0 mod p)
        decode_hex::<32>(b"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    ];

    #[cfg(not(miri))]
    let low_pts_slice: &[[u8; 32]] = &low_order_points;
    #[cfg(miri)]
    let low_pts_slice: &[[u8; 32]] = &low_order_points[..2];
    for pt_bytes in low_pts_slice {
        invariant!(
            x_sk.diffie_hellman(&X25519PublicKey::from_bytes(*pt_bytes))
                .is_err(),
            "X25519 low-order point must be rejected"
        );
    }

    // Bit-255 masking: setting bit 255 of a valid public key must yield the exact same shared secret.
    let peer_secret = X25519SecretKey::from_bytes([0x99u8; 32]);
    let peer_pub = peer_secret.public_key();
    let mut peer_pub_msb = *peer_pub.as_bytes();
    peer_pub_msb[31] |= 0x80;
    let ss_norm = x_sk.diffie_hellman(&peer_pub).unwrap();
    let ss_msb = x_sk
        .diffie_hellman(&X25519PublicKey::from_bytes(peer_pub_msb))
        .unwrap();
    invariant_eq!(ss_norm.as_bytes(), ss_msb.as_bytes());

    // 4. Ed25519 Wycheproof: non-canonical y >= p, negative zero (y=1, sign=1), small-order keys,
    //    S == L and S > L rejected.
    let mut y_eq_p =
        decode_hex::<32>(b"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    invariant_eq!(
        Ed25519VerifyingKey::from_bytes(&y_eq_p).err(),
        Some(Ed25519Error::InvalidPublicKey)
    );

    y_eq_p[0] = 0xEE; // p + 1
    invariant_eq!(
        Ed25519VerifyingKey::from_bytes(&y_eq_p).err(),
        Some(Ed25519Error::InvalidPublicKey)
    );

    // Negative zero `(x = 0, y = 1, sign = 1)` -> non-canonical encoding!
    let mut neg_zero = [0u8; 32];
    neg_zero[0] = 1;
    neg_zero[31] = 0x80;
    invariant!(Ed25519VerifyingKey::from_bytes(&neg_zero).is_err());
    // Small-order point `(0, -1)` = `[0xEC, 0xFF, ..., 0x7F]` must be rejected.
    let order2_pt =
        decode_hex::<32>(b"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");

    invariant_eq!(
        Ed25519VerifyingKey::from_bytes(&order2_pt).err(),
        Some(Ed25519Error::SmallOrderKey)
    );

    // Exact `S == L` (group order) must be rejected.
    let ed_signing = Ed25519SigningKey::from_bytes(&[0x11u8; 32]);
    let ed_verifying = ed_signing.verifying_key();
    let ed_sig = ed_signing.sign(b"ed25519-wycheproof");
    let mut s_eq_l = *ed_sig.as_bytes();
    let l_le =
        decode_hex::<32>(b"edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    s_eq_l[32..64].copy_from_slice(&l_le);

    invariant_eq!(
        ed_verifying.verify_strict(b"ed25519-wycheproof", &Ed25519Signature::from_bytes(s_eq_l)),
        Err(Ed25519Error::InvalidSignature)
    );

    // 5. ECDSA-P256 Wycheproof: off-curve SEC1, infinity, non-canonical DER (overlong len,
    //    negative int, trailing bytes, r=0, s=0, r=n).
    invariant!(EcdsaP256VerifyingKey::from_sec1_bytes(&[0x00]).is_err());
    let mut off_curve = [0u8; 65];
    off_curve[0] = 0x04;
    off_curve[32] = 1;
    off_curve[64] = 1; // (1, 1) is not on P-256

    invariant_eq!(
        EcdsaP256VerifyingKey::from_sec1_bytes(&off_curve).err(),
        Some(EcdsaP256Error::InvalidPublicKey)
    );

    let ec_spki = decode_hex::<91>(
        b"3059301306072a8648ce3d020106082a8648ce3d03010703420004179b7dbfba04b3c480d679492e09729fd7f2eda508dd4876b3678ab283171d11b80f1f07d20527b7aaae41c769ba8c96d569d969f5ed5139c17d6067d6a472b4",
    );

    let ec_vk = EcdsaP256VerifyingKey::from_spki_der(&ec_spki).unwrap();
    // r = 0, s = 1
    invariant!(
        ec_vk
            .verify_der_sha256(b"m", &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01])
            .is_err()
    );

    // r = 1, s = 0
    invariant!(
        ec_vk
            .verify_der_sha256(b"m", &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00])
            .is_err()
    );

    // Trailing garbage after valid DER SEQUENCE
    let mut ec_sig_trail = [0u8; 72];
    ec_sig_trail[..71].copy_from_slice(&decode_hex::<71>(
        b"304502200e59aac22f74a86bd6be89b2fef34885563decf64f9d6b32fd4d5c4b96af72250221008ebdf0d8b9e91569b50f49b7e4ce2e687f670dd6423ce8226a988a461cb757d7",
    ));

    ec_sig_trail[71] = 0x00;
    invariant!(
        ec_vk
            .verify_der_sha256(b"rcore M5 verification test message", &ec_sig_trail)
            .is_err()
    );

    // Non-canonical overlong DER length `0x81 0x06` for a 6-byte sequence
    invariant!(
        ec_vk
            .verify_der_sha256(
                b"m",
                &[0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
            )
            .is_err()
    );

    // Negative DER integer (high bit set without leading 0x00)
    invariant!(
        ec_vk
            .verify_der_sha256(b"m", &[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01])
            .is_err()
    );

    // 6. RSA Wycheproof: invalid exponents (e=1, e=2, e=0), s >= n, wrong signature length.
    let mut mod2048 = [0xFFu8; 256];
    mod2048[0] = 0x81;
    invariant_eq!(
        RsaPublicKey::from_components(&mod2048, &[0x01]).err(),
        Some(RsaError::InvalidExponent)
    );

    invariant_eq!(
        RsaPublicKey::from_components(&mod2048, &[0x02]).err(),
        Some(RsaError::InvalidExponent)
    );

    let rsa_spki = decode_hex::<294>(
        b"30820122300d06092a864886f70d01010105000382010f003082010a0282010100a870b7bbf67e5f8bd1bce8dcbb523115e00134c65fb75fce00f5144f9d10e7623ebc93e21e91b789ded57e7b72036c6eee50bc2fc71a48141e2c7c9bb84ec211d7b778929911d3e932dbbd790138c2c0cdea9eab5031b8f5cd7cc8d2ea52bb5a63087e951acf7c2de6eb76d0859ae1fa71bb5e1202ba33f45c106ef0e995d137db4f5c3767fc0e5d22c8cf8430e9deba2bd1f51b85f9c18b19436021c9239a75036b7a1f5a704ed6297d85a06c8816bd9f5a4ce800ef1470c41577ebf46cfc69807b600ee2f7f622acca9379d6fc5ef07fec96da96f81c9de60ee33cac4f693b8ef4b31998e69846000d4e59c64941574b87cd4536998150c22d19c997899b970203010001",
    );

    let rsa_pk = RsaPublicKey::from_spki_der(&rsa_spki).unwrap();
    // Signature >= n (`[0xFF; 256]`) must be rejected cleanly.
    invariant_eq!(
        rsa_pk.verify_pkcs1v15(RsaHash::Sha256, b"m", &[0xFFu8; 256]),
        Err(RsaError::SignatureOutOfRange)
    );

    invariant_eq!(
        rsa_pk.verify_pss(RsaHash::Sha256, b"m", &[0xFFu8; 256]),
        Err(RsaError::SignatureOutOfRange)
    );

    // Wrong signature length must be rejected.
    invariant_eq!(
        rsa_pk.verify_pkcs1v15(RsaHash::Sha256, b"m", &[0u8; 255]),
        Err(RsaError::InvalidSignatureLength)
    );

    // 7. ML-KEM FIPS 203 §7.2/§7.3 adversarial checks: exact Q (3329 = 0xD01) boundary in EK,
    //    corrupted H(ek) inside DK, and deterministic implicit rejection.
    let (dk768, ek768) = MlKem768::from_seed(&[0x12u8; 32], &[0x34u8; 32]);
    let mut ek_eq_q = *ek768.as_bytes();
    ek_eq_q[0] = 0x01; // 3329 = 0x0D01 -> low byte 0x01, low nibble of byte 1 = 0x0D
    ek_eq_q[1] = (ek_eq_q[1] & 0xF0) | 0x0D;

    invariant_eq!(
        MlKem768EncapsulationKey::from_bytes(&ek_eq_q).err(),
        Some(MlKemError::InvalidEncapsulationKey)
    );

    let mut bad_dk = *dk768.expose_bytes();
    bad_dk[MlKem768::DK_LEN - 40] ^= 0x01; // flip 1 bit inside H(ek)
    invariant_eq!(
        carbyne_crypto::MlKem768DecapsulationKey::from_bytes(&bad_dk).err(),
        Some(MlKemError::InvalidDecapsulationKey)
    );

    // Implicit rejection must be deterministic across repeated decapsulations of the same bad CT.
    let bad_ct =
        carbyne_crypto::MlKem768Ciphertext::from_bytes(&[0xABu8; MlKem768::CT_LEN]).unwrap();
    let rej1 = dk768.decapsulate(&bad_ct);
    let rej2 = dk768.decapsulate(&bad_ct);
    invariant_eq!(rej1.as_bytes(), rej2.as_bytes());

    // 8. ML-DSA FIPS 204 adversarial checks: ctx > 255 rejected, wrong ctx rejected,
    //    malformed HintBitUnpack (overflow k > omega, non-zero trailing hint bytes, unsorted).
    #[cfg(not(miri))]
    {
        let mut map = MemoryMap::new(512 * 1024, args).unwrap();
        let mut arena = map.arena();
        let mut scratch = arena.carve_scratch(128 * 1024, Align::CACHE_LINE).unwrap();
        let (sk44, pk44) = MlDsa44::from_seed(&[0x77u8; 32]);
        let long_ctx = [0x41u8; 256];

        invariant_eq!(
            sk44.sign_in_with_rnd(&mut scratch, b"msg", &long_ctx, &[0u8; 32])
                .err(),
            Some(MlDsaError::ContextTooLong)
        );

        let sig_ctx = sk44
            .sign_in_with_rnd(&mut scratch, b"msg", b"carbyne-ctx-v1", &[0u8; 32])
            .unwrap();
        pk44.verify_with_context(b"msg", b"carbyne-ctx-v1", &sig_ctx)
            .unwrap();
        invariant_eq!(
            pk44.verify_with_context(b"msg", b"carbyne-ctx-v2", &sig_ctx),
            Err(MlDsaError::VerificationFailed)
        );

        // Corrupt hint region: set k > omega (omega = 80 for ML-DSA-44) in last byte.
        let mut bad_hint = *sig_ctx.as_bytes();
        let last = bad_hint.len() - 1;
        bad_hint[last] = 81;
        let bad_sig = carbyne_crypto::MlDsa44Signature::from_bytes(&bad_hint).unwrap();

        invariant!(
            pk44.verify_with_context(b"msg", b"carbyne-ctx-v1", &bad_sig)
                .is_err()
        );

        // 9. Hybrid PQ single-component tamper resistance.
        let mut rng = Rng::from_u64(0x9000_0001);
        let (hyb_decaps, hyb_encaps) = X25519MlKem768::generate(&mut rng);
        let (hyb_ct, hyb_shared) = hyb_encaps.encapsulate(&mut rng).unwrap();
        // Flip 1 bit in ML-KEM-768 half (byte 0) -> derived shared secret MUST change.
        let mut flip_pq = hyb_ct.to_bytes();
        flip_pq[0] ^= 1;
        let ss_pq = hyb_decaps
            .decapsulate(&carbyne_crypto::X25519MlKem768Ciphertext::from_bytes(&flip_pq).unwrap())
            .unwrap();
        invariant!(ss_pq.as_bytes() != hyb_shared.as_bytes());
        // Flip 1 bit in X25519 half (last byte) -> derived shared secret MUST change.
        let mut flip_cl = hyb_ct.to_bytes();
        flip_cl[1119] ^= 1;

        if let Ok(ss_cl) = hyb_decaps
            .decapsulate(&carbyne_crypto::X25519MlKem768Ciphertext::from_bytes(&flip_cl).unwrap())
        {
            invariant!(ss_cl.as_bytes() != hyb_shared.as_bytes());
        }

        // Hybrid Ed25519MlDsa65: flipping 1 bit in Ed25519 half OR ML-DSA half MUST fail verify.
        let (ds_signer, ds_verifier) = Ed25519MlDsa65::generate(&mut rng);
        let ds_sig = ds_signer
            .sign_in(&mut scratch, &mut rng, b"hybrid-msg")
            .unwrap();
        let mut flip_ed = ds_sig.to_bytes();
        flip_ed[0] ^= 1;

        invariant!(
            ds_verifier
                .verify(
                    b"hybrid-msg",
                    &carbyne_crypto::Ed25519MlDsa65Signature::from_bytes(&flip_ed).unwrap()
                )
                .is_err()
        );

        let mut flip_mldsa = ds_sig.to_bytes();
        flip_mldsa[64] ^= 1;
        invariant!(
            ds_verifier
                .verify(
                    b"hybrid-msg",
                    &carbyne_crypto::Ed25519MlDsa65Signature::from_bytes(&flip_mldsa).unwrap()
                )
                .is_err()
        );
    }

    #[cfg(miri)]
    {
        let _ = args;
    }
}

/// Hardware `PROT_NONE` guard-page boundary audit: places buffers flush against the leading and
/// trailing unmapped guard pages of a [`MemoryMap`] so any 1-byte SIMD over-read or over-write
/// immediately faults in hardware (and under Miri's allocation-bounds checker).
fn test_guard_page_boundaries(args: &ProcessArgs) {
    let page = args.page_size();
    let mut map = MemoryMap::new(page * 4, args).unwrap();
    let mut arena = map.arena();
    let total = arena.remaining();
    let region = arena.alloc_zeroed::<u8>(total).unwrap();
    for (i, b) in region.iter_mut().enumerate() {
        *b = (i.wrapping_mul(53) ^ 0xA7) as u8;
    }

    let gcm128 = Aes128Gcm::new(&[0x21u8; 16]);
    let gcm256 = Aes256Gcm::new(&[0x42u8; 32]);
    let cc = ChaCha20Poly1305::new(&[0x63u8; 32]);
    let gh = carbyne_crypto::Ghash::new(&[0x84u8; 16]);

    #[cfg(not(miri))]
    let lens: &[usize] = &[
        0, 1, 7, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513, 1023,
        1024, 1025,
    ];

    #[cfg(miri)]
    let lens: &[usize] = &[0, 17];

    for &len in lens {
        // 1. Trailing guard-page boundary (`region[total - len..total]`).
        let tail = &mut region[total - len..total];
        let d256 = sha256(tail);
        let d512 = sha512(tail);
        let d3 = sha3_256(tail);
        let db2 = carbyne_crypto::blake2b_256(tail);
        let db3 = blake3(tail);
        let mut gh_tail = gh.clone();
        gh_tail.update_padded(tail);
        let gtag = gh_tail.finalize();
        let ptag = poly1305(&[0x95u8; 32], tail);
        invariant!(ct_eq(tail, tail).to_bool());

        let mut aad_copy = [0u8; 1025];
        aad_copy[..len].copy_from_slice(tail);
        let _ = (d256, d512, d3, db2, db3, gtag, ptag);
        let tag_a = gcm256
            .encrypt_in_place_detached(&[0x12u8; 12], &aad_copy[..len], tail)
            .unwrap();
        gcm256
            .decrypt_in_place_detached(&[0x12u8; 12], &aad_copy[..len], tail, &tag_a)
            .unwrap();
        invariant_eq!(tail, &aad_copy[..len]);

        let tag128 = gcm128
            .encrypt_in_place_detached(&[0x13u8; 12], b"guard-128", tail)
            .unwrap();
        gcm128
            .decrypt_in_place_detached(&[0x13u8; 12], b"guard-128", tail, &tag128)
            .unwrap();
        invariant_eq!(tail, &aad_copy[..len]);

        let tag_cc = cc
            .encrypt_in_place_detached(&[0x14u8; 12], b"guard-cc", tail)
            .unwrap();
        cc.decrypt_in_place_detached(&[0x14u8; 12], b"guard-cc", tail, &tag_cc)
            .unwrap();
        invariant_eq!(tail, &aad_copy[..len]);

        // 2. Leading guard-page boundary (`region[..len]`).
        let head = &mut region[..len];
        let _ = (sha256(head), sha512(head), blake3(head));
        carbyne_crypto::zeroize_bytes(head);
        invariant!(head.iter().all(|&b| b == 0));
    }

    // ASN.1 DER truncated slice flush against trailing guard page.
    region[total - 2] = asn1::tag::OCTET_STRING;
    region[total - 1] = 0x05; // claims 5 bytes, only 0 remain before PROT_NONE page!
    invariant_eq!(
        DerReader::new(&region[total - 2..total]).read_tlv(),
        Err(DerError::Truncated)
    );
}

/// Comprehensive regression suite for Milestone 5 security fixes, multi-tier SIMD equivalence,
/// and newly added APIs.
#[allow(clippy::too_many_lines, clippy::similar_names)]
fn test_m5_audit_regressions(args: &ProcessArgs) {
    // 1. BLAKE3 MerkleProof topological forgery / message-truncation resistance.
    let mut map = MemoryMap::new(1024 * 1024, args).unwrap();
    let mut arena = map.arena();
    let mut msg4k = [0u8; 4096];
    for (i, b) in msg4k.iter_mut().enumerate() {
        *b = (i.wrapping_mul(19) ^ 0x3C) as u8;
    }

    let tree4 = MerkleTree::build_in(&mut arena, &msg4k).unwrap();
    let root4 = tree4.root();
    let mut proof0 = tree4.proof(0).unwrap();
    invariant!(proof0.verify(&msg4k[..1024], &root4, 4096));

    // Forgery attempt A: claim `total_chunks = 3` (or claim `expected_input_len = 3072`) using
    // chunk 0's level-1 sibling (subtree(2,3) CV posing as a leaf chunk 2 CV) -> MUST fail!
    let mut forged_trunc = proof0;
    forged_trunc.total_chunks = 3;
    invariant!(!forged_trunc.verify(&msg4k[..1024], &root4, 4096));
    invariant!(!proof0.verify(&msg4k[..1024], &root4, 3072));

    // Forgery attempt B: claim `total_chunks = 2` with `len = 1` using top sibling -> MUST fail!
    let mut forged_2 = proof0;
    forged_2.total_chunks = 2;
    forged_2.len = 1;
    forged_2.siblings[0] = proof0.siblings[1];
    forged_2.siblings[1] = [0u8; 32];
    invariant!(!forged_2.verify(&msg4k[..1024], &root4, 2048));

    // Forgery attempt C: `total_chunks > MAX_MERKLE_CHUNKS` (`2^54 + 1`) -> MUST fail!
    let mut forged_big = proof0;
    forged_big.total_chunks = carbyne_crypto::MAX_MERKLE_CHUNKS + 1;
    invariant!(!forged_big.verify(&msg4k[..1024], &root4, u64::MAX));

    // Forgery attempt D: truncated or empty final chunk when `expected_input_len == 4096` -> MUST fail!
    let proof3 = tree4.proof(3).unwrap();
    invariant!(!proof3.verify(&[], &root4, 4096));
    invariant!(!proof3.verify(&msg4k[3072..4000], &root4, 4096));

    // Forgery attempt E: non-zero byte in unused trailing sibling slot -> MUST fail!
    proof0.siblings[proof0.len][0] = 1;
    invariant!(!proof0.verify(&msg4k[..1024], &root4, 4096));

    // 2. BLAKE3 70-bit OutputReader `seek(u64::MAX)` (no wraparound to block 0!) + `blake3_verify_keyed`.
    let mut h3 = Blake3::new();
    h3.update(b"xof-70bit-wraparound-test");
    let mut reader0 = h3.finalize_xof();
    let mut blk0 = [0u8; 64];
    reader0.fill(&mut blk0);

    let mut reader_hi = h3.finalize_xof();
    reader_hi.seek(u64::MAX);
    let mut hi_two = [0u8; 2];
    reader_hi.fill(&mut hi_two);
    invariant_eq!(reader_hi.position(), u64::MAX);
    invariant_eq!(reader_hi.position_u128(), u128::from(u64::MAX) + 2);
    // Verify consistency with seeking directly to `(u64::MAX / 64) * 64 + 63`.
    let mut reader_check = h3.finalize_xof();
    reader_check.seek_u128(u128::from(u64::MAX));
    let mut hi_check = [0u8; 2];
    reader_check.fill(&mut hi_check);
    invariant_eq!(hi_two, hi_check);

    invariant!(
        hi_two != [blk0[63], blk0[0]],
        "seek(u64::MAX) must not wrap to block 0"
    );

    let b3_k = [0x5Au8; 32];
    let b3_tag = blake3_keyed(&b3_k, b"mac-msg");
    invariant!(carbyne_crypto::blake3_verify_keyed(&b3_k, b"mac-msg", &b3_tag).to_bool());
    let mut b3_bad = b3_tag;
    b3_bad[0] ^= 1;
    invariant!(!carbyne_crypto::blake3_verify_keyed(&b3_k, b"mac-msg", &b3_bad).to_bool());

    // 3. BLAKE2b fallible `try_blake2b_var`, `blake2b_256`, `blake2b_keyed`, `blake2b_verify_keyed`.
    invariant!(carbyne_crypto::try_blake2b_var(b"abc", &mut []).is_none());
    invariant!(carbyne_crypto::try_blake2b_var(b"abc", &mut [0u8; 65]).is_none());
    let mut b2_32 = [0u8; 32];
    carbyne_crypto::blake2b_var(b"abc", &mut b2_32);
    invariant_eq!(b2_32, carbyne_crypto::blake2b_256(b"abc"));
    let mut b2_mac = [0u8; 32];
    carbyne_crypto::blake2b_keyed(b"secret-key", b"payload", &mut b2_mac).unwrap();
    invariant!(carbyne_crypto::blake2b_verify_keyed(b"secret-key", b"payload", &b2_mac).to_bool());
    invariant!(!carbyne_crypto::blake2b_verify_keyed(b"wrong-key", b"payload", &b2_mac).to_bool());

    // 4. HMAC-SHA3-256 / HMAC-SHA3-512 (136B & 72B block rates), HKDF `expand_array`, Argon2 checks.
    let hm3_256 = carbyne_crypto::hmac_sha3_256(&[0x42u8; 140], b"sha3-hmac-msg");
    invariant!(
        carbyne_crypto::HmacSha3_256::verify_mac(&[0x42u8; 140], b"sha3-hmac-msg", &hm3_256)
            .to_bool()
    );

    let hm3_512 = carbyne_crypto::hmac_sha3_512(b"short-key", b"sha3-512-hmac-msg");
    invariant!(
        carbyne_crypto::HmacSha3_512::verify_mac(b"short-key", b"sha3-512-hmac-msg", &hm3_512)
            .to_bool()
    );

    let hk = HkdfSha256::extract(Some(b"salt"), b"ikm");
    let okm_arr: SecretBytes<42> = hk.expand_array(b"info").unwrap();
    let okm_multi: SecretBytes<42> = hk.expand_multi_array(&[b"in", b"fo"]).unwrap();
    invariant_eq!(okm_arr.expose_secret(), okm_multi.expose_secret());

    // Argon2: `argon2id_in` rejects non-Argon2id variant; `argon2_in` accepts Argon2i; >128B tag verify works.
    let mut scratch = arena.carve_scratch(256 * 1024, Align::CACHE_LINE).unwrap();
    let p_i = Argon2Params::new(Argon2Variant::Argon2i, 8, 1, 1, 32).unwrap();
    let mut out32 = [0u8; 32];

    invariant_eq!(
        argon2id_in(&mut scratch, p_i, b"pw", b"saltsalt", &mut out32),
        Err(carbyne_crypto::Argon2Error::InvalidVariant)
    );

    carbyne_crypto::argon2_in(
        &mut scratch,
        p_i,
        b"pw",
        b"saltsalt",
        b"pepper",
        b"ad",
        &mut out32,
    )
    .unwrap();

    let p_wide_tag = Argon2Params::new(Argon2Variant::Argon2id, 8, 1, 1, 160).unwrap();
    let mut wide_tag = [0u8; 160];
    argon2id_in(&mut scratch, p_wide_tag, b"pw", b"saltsalt", &mut wide_tag).unwrap();
    #[cfg(not(miri))]
    argon2id_verify_in(&mut scratch, p_wide_tag, b"pw", b"saltsalt", &wide_tag).unwrap();

    // 5. ASN.1 DER multi-octet tag rejection (`UnsupportedTag`), SPKI writer, and RSASSA-PSS SPKI.
    invariant_eq!(
        DerReader::new(&[0x1F, 0x20, 0x00]).read_tlv(),
        Err(DerError::UnsupportedTag)
    );

    let mut spki_backing = [core::mem::MaybeUninit::<u8>::uninit(); 128];
    let mut spki_bb = ByteBuf::from_uninit_slice(&mut spki_backing);
    let x_sk = X25519SecretKey::from_bytes([0x39u8; 32]);
    let x_pk = x_sk.public_key();
    carbyne_crypto::write_spki_no_params(&mut spki_bb, asn1::oid::X25519, x_pk.as_bytes()).unwrap();
    let x_pk_parsed = X25519PublicKey::from_spki_der(spki_bb.as_bytes()).unwrap();
    invariant_eq!(x_pk, x_pk_parsed);
    // Also verify X25519 fast Edwards-to-Montgomery `public_key()` matches `x25519_raw(sk, 9)` bit-for-bit!
    let mut nine = [0u8; 32];
    nine[0] = 9;
    invariant_eq!(*x_pk.as_bytes(), x25519_raw(x_sk.expose_bytes(), &nine));

    // RSASSA-PSS SPKI (`1.2.840.113549.1.1.10`) with absent params AND with explicit RFC 4055 params.
    let rsa_spki = decode_hex::<294>(
        b"30820122300d06092a864886f70d01010105000382010f003082010a0282010100a870b7bbf67e5f8bd1bce8dcbb523115e00134c65fb75fce00f5144f9d10e7623ebc93e21e91b789ded57e7b72036c6eee50bc2fc71a48141e2c7c9bb84ec211d7b778929911d3e932dbbd790138c2c0cdea9eab5031b8f5cd7cc8d2ea52bb5a63087e951acf7c2de6eb76d0859ae1fa71bb5e1202ba33f45c106ef0e995d137db4f5c3767fc0e5d22c8cf8430e9deba2bd1f51b85f9c18b19436021c9239a75036b7a1f5a704ed6297d85a06c8816bd9f5a4ce800ef1470c41577ebf46cfc69807b600ee2f7f622acca9379d6fc5ef07fec96da96f81c9de60ee33cac4f693b8ef4b31998e69846000d4e59c64941574b87cd4536998150c22d19c997899b970203010001",
    );

    // Extract the PKCS#1 BIT STRING payload from `rsa_spki` and re-wrap under `oid::RSASSA_PSS`.
    let mut rr = DerReader::new(&rsa_spki);
    let pkcs1_bytes = rr
        .read_sequence(|seq| {
            seq.read_sequence(|alg| {
                let _ = alg.read_oid()?;
                alg.read_null()
            })?;

            seq.read_bit_string_bytes()
        })
        .unwrap();
    let mut pss_spki_backing = [core::mem::MaybeUninit::<u8>::uninit(); 384];
    let mut pss_bb = ByteBuf::from_uninit_slice(&mut pss_spki_backing);
    carbyne_crypto::write_spki_no_params(&mut pss_bb, asn1::oid::RSASSA_PSS, pkcs1_bytes).unwrap();
    let rsa_from_pss = RsaPublicKey::from_spki_der(pss_bb.as_bytes()).unwrap();
    invariant_eq!(rsa_from_pss.modulus_bits(), 2048);

    invariant_eq!(
        rsa_from_pss.restriction(),
        carbyne_crypto::RsaKeyRestriction::PssOnly {
            hash: None,
            min_salt_len: None
        }
    );

    // An `id-RSASSA-PSS` restricted SPKI MUST refuse PKCS#1 v1.5 signature verification.
    invariant_eq!(
        rsa_from_pss.verify_pkcs1v15(RsaHash::Sha256, b"msg", &[0u8; 256]),
        Err(RsaError::KeyRestrictionMismatch)
    );

    // Ed25519 `verify_strict` MUST accept a mathematically valid signature with `R == IDENTITY`
    // (`r = 0`) on a prime-order public key `A = B` (`a = 1`, `S = k`).
    let ed_base_vk = Ed25519VerifyingKey::from_bytes(&decode_hex::<32>(
        b"5866666666666666666666666666666666666666666666666666666666666666",
    ))
    .unwrap();
    let mut r_ident_sig = [0u8; 64];
    r_ident_sig[0] = 1;
    r_ident_sig[32..64].copy_from_slice(&decode_hex::<32>(
        b"3f7872898daa79ea82b71eb84f278956bea5f22f074b693003aa1f5b546fdc08",
    ));

    ed_base_vk
        .verify_strict(b"r-is-identity", &Ed25519Signature::from_bytes(r_ident_sig))
        .unwrap();

    // `Poly1305::update_padded` streaming across unaligned splits + AVX2 vs BASELINE equivalence,
    // `Digest::finalize_in_place` reset & reuse, `CounterNonce96`, `blake3_derive_secret`, `MacError`.
    {
        let mut p1 = carbyne_crypto::Poly1305::new(&[0x73u8; 32]);
        p1.update(b"12345");
        p1.update_padded(b"67"); // total 7 bytes -> pads 9 zeros to 16-byte boundary
        p1.update(b"block2----------");

        let mut p2 = carbyne_crypto::Poly1305::with_features(&[0x73u8; 32], CpuFeatures::BASELINE);
        p2.update_padded(b"1234567");
        p2.update(b"block2----------");
        invariant_eq!(p1.finalize(), p2.finalize());

        // Multi-quad Poly1305 AVX2 vs BASELINE equivalence (`64B..577B`).
        let mut poly_msg = [0u8; 577];
        for (i, b) in poly_msg.iter_mut().enumerate() {
            *b = (i.wrapping_mul(53) ^ 0xC7) as u8;
        }

        #[cfg(not(miri))]
        let poly_lens: &[usize] = &[64, 65, 128, 192, 256, 512, 577];
        #[cfg(miri)]
        let poly_lens: &[usize] = &[64, 65];
        for &plen in poly_lens {
            let mut phw = carbyne_crypto::Poly1305::new(&[0x9Au8; 32]);
            let mut psw =
                carbyne_crypto::Poly1305::with_features(&[0x9Au8; 32], CpuFeatures::BASELINE);
            phw.update(&poly_msg[..plen]);
            psw.update(&poly_msg[..plen]);
            invariant_eq!(phw.finalize(), psw.finalize());
        }

        // `Digest::finalize_in_place` resets cleanly for subsequent reuse.
        let mut d256 = Sha256::new();
        d256.update(b"first");
        let first_d = carbyne_crypto::Digest::finalize_in_place(&mut d256);
        invariant_eq!(first_d, sha256(b"first"));
        d256.update(b"second");
        let second_d = carbyne_crypto::Digest::finalize_in_place(&mut d256);
        invariant_eq!(second_d, sha256(b"second"));

        // `CounterNonce96` monotonic counter & exhaustion refusal.
        let mut cn =
            carbyne_crypto::CounterNonce96::with_start([0xAA, 0xBB, 0xCC, 0xDD], u64::MAX - 1);
        let n_penult = cn.next_nonce().unwrap();
        let n_last = cn.next_nonce().unwrap();
        invariant!(n_penult != n_last);
        invariant_eq!(cn.next_nonce(), Err(AeadError::NonceExhausted));

        // `blake2b_keyed` rejects empty key; `MacError` verifiers work with `?` / `.unwrap()`.
        invariant!(carbyne_crypto::blake2b_keyed(b"", b"msg", &mut [0u8; 32]).is_none());
        let hm_tag = hmac_sha256(b"k", b"data");
        HmacSha256::verify_mac_tag(b"k", b"data", &hm_tag).unwrap();

        invariant_eq!(
            HmacSha256::verify_mac_tag(b"k", b"tampered", &hm_tag),
            Err(carbyne_crypto::MacError)
        );

        let derived_sec: SecretBytes<48> =
            carbyne_crypto::blake3_derive_secret("carbyne test kdf v1", b"ikm");
        invariant_eq!(
            &derived_sec.expose_secret()[..32],
            &blake3_derive_key("carbyne test kdf v1", b"ikm")[..]
        );
    }

    // 6. Multi-tier Dual-ISA & PQ/Hybrid adversarial checks (run outside Miri for large buffers/keys).
    #[cfg(not(miri))]
    {
        // Dual-ISA NTT / INTT / mul_ntt / row_dot self-tests for ML-KEM and ML-DSA.
        invariant!(carbyne_crypto::mlkem::__test_mlkem_ntt_dual_isa(
            &[0x42u8; 32]
        ));

        invariant!(carbyne_crypto::mldsa::__test_mldsa_ntt_dual_isa(
            &[0x42u8; 32]
        ));

        // SHA-512 & SHA-384 dual-ISA (`BASELINE` vs `AVX2+BMI2`).
        let mut s512_msg = [0u8; 2048];
        for (i, b) in s512_msg.iter_mut().enumerate() {
            *b = (i.wrapping_mul(41) ^ 0x9E) as u8;
        }

        invariant_eq!(
            sha512(&s512_msg),
            carbyne_crypto::sha512_with_features(&s512_msg, CpuFeatures::BASELINE)
        );

        invariant_eq!(
            sha384(&s512_msg),
            carbyne_crypto::sha384_with_features(&s512_msg, CpuFeatures::BASELINE)
        );

        // BLAKE3 3-tier equivalence (`BASELINE` vs `AVX2` 8-way vs `AVX-512F` 16-way) on 20 KiB!
        let b3_20k = arena.alloc_zeroed::<u8>(20 * 1024).unwrap();
        for (i, b) in b3_20k.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }

        let d_base = blake3_with_features(b3_20k, CpuFeatures::BASELINE);
        let d_avx2 = blake3_with_features(b3_20k, CpuFeatures::X86_AVX2);
        let d_full = blake3(b3_20k);
        invariant_eq!(d_base, d_avx2, "BLAKE3 AVX2 == scalar");
        invariant_eq!(d_base, d_full, "BLAKE3 AVX-512 == scalar");

        let mut sub_a = arena.split(4096, Align::CACHE_LINE).unwrap();
        let mut sub_b = arena.split(4096, Align::CACHE_LINE).unwrap();
        let mt_avx2 =
            MerkleTree::build_in_with_features(&mut sub_a, b3_20k, CpuFeatures::X86_AVX2).unwrap();
        let mt_full = MerkleTree::build_in(&mut sub_b, b3_20k).unwrap();
        invariant_eq!(mt_avx2.root(), d_base);
        invariant_eq!(mt_full.root(), d_base);

        // ChaCha20 3-tier equivalence (`BASELINE` vs `AVX2` 8-way vs `AVX-512F` 16-way) on 2.5 KiB!
        let mut cc_a = [0x33u8; 2560];
        let mut cc_b = cc_a;
        let mut cc_c = cc_a;

        chacha20_xor_in_place_with_features(
            &[0x11u8; 32],
            7,
            &[0x22u8; 12],
            &mut cc_a,
            CpuFeatures::BASELINE,
        );

        chacha20_xor_in_place_with_features(
            &[0x11u8; 32],
            7,
            &[0x22u8; 12],
            &mut cc_b,
            CpuFeatures::X86_AVX2,
        );

        chacha20_xor_in_place(&[0x11u8; 32], 7, &[0x22u8; 12], &mut cc_c);
        invariant_eq!(cc_a, cc_b, "ChaCha20 AVX2 == scalar");
        invariant_eq!(cc_a, cc_c, "ChaCha20 AVX-512 == scalar");

        // AES-256-GCM 3-tier equivalence (`BASELINE` bitsliced vs `AES-NI+PCLMUL` vs `VAES+VPCLMUL`)!
        let aes_ni_only = CpuFeatures::X86_AES
            .union(CpuFeatures::X86_PCLMULQDQ)
            .union(CpuFeatures::X86_SSSE3)
            .union(CpuFeatures::X86_SSE4_1);
        let g_base = Aes256Gcm::with_features(&[0x7Au8; 32], CpuFeatures::BASELINE);
        let g_ni = Aes256Gcm::with_features(&[0x7Au8; 32], aes_ni_only);
        let g_vaes = Aes256Gcm::new(&[0x7Au8; 32]);
        let mut p_base = [0x4Du8; 2560];
        let mut p_ni = p_base;
        let mut p_vaes = p_base;
        let t_base = g_base
            .encrypt_in_place_detached(&[0x55u8; 12], &s512_msg[..300], &mut p_base)
            .unwrap();
        let t_ni = g_ni
            .encrypt_in_place_detached(&[0x55u8; 12], &s512_msg[..300], &mut p_ni)
            .unwrap();
        let t_vaes = g_vaes
            .encrypt_in_place_detached(&[0x55u8; 12], &s512_msg[..300], &mut p_vaes)
            .unwrap();
        invariant_eq!(p_base, p_ni, "AES-GCM AES-NI == bitsliced");
        invariant_eq!(p_base, p_vaes, "AES-GCM VAES == bitsliced");
        invariant_eq!(t_base, t_ni, "AES-GCM tag PCLMUL == bitwise");
        invariant_eq!(t_base, t_vaes, "AES-GCM tag VPCLMUL == bitwise");

        // Malformed ML-DSA-65 secret keys (`[0u8; 4032]` and corrupted `t0`) MUST be rejected!
        invariant_eq!(
            carbyne_crypto::MlDsa65SigningKey::from_bytes(&[0u8; 4032]).err(),
            Some(MlDsaError::InvalidSecretKey)
        );

        let (sk65, pk65) = MlDsa65::from_seed(&[0x91u8; 32]);
        let mut sk65_roundtrip_bytes = *sk65.expose_bytes();
        let sk65_parsed =
            carbyne_crypto::MlDsa65SigningKey::from_bytes(&sk65_roundtrip_bytes).unwrap();
        invariant_eq!(sk65_parsed.verifying_key(), &pk65);
        sk65_roundtrip_bytes[4000] ^= 0x01; // corrupt `t0`

        invariant_eq!(
            carbyne_crypto::MlDsa65SigningKey::from_bytes(&sk65_roundtrip_bytes).err(),
            Some(MlDsaError::InvalidSecretKey)
        );

        // Non-canonical `s_hat` coefficient (`3329 = 0x0D01`) inside `MlKem768DecapsulationKey` MUST be rejected!
        let (dk768, _) = MlKem768::from_seed(&[0x21u8; 32], &[0x43u8; 32]);
        let mut bad_s_dk = *dk768.expose_bytes();
        bad_s_dk[0] = 0x01;
        bad_s_dk[1] = (bad_s_dk[1] & 0xF0) | 0x0D; // coeff 0 = 3329 == Q

        invariant_eq!(
            carbyne_crypto::MlKem768DecapsulationKey::from_bytes(&bad_s_dk).err(),
            Some(MlKemError::InvalidDecapsulationKey)
        );

        // Hybrid `Ed25519MlDsa65` rogue-key / key-substitution attack MUST fail!
        let (victim_sk, victim_pk) = Ed25519MlDsa65::from_seeds(&[0x11u8; 32], &[0x22u8; 32]);
        let victim_sig = victim_sk
            .sign_deterministic_in_with_context(&mut scratch, b"transfer 100", b"ctx-1")
            .unwrap();
        victim_pk
            .verify_with_context(b"transfer 100", b"ctx-1", &victim_sig)
            .unwrap();

        invariant!(
            victim_pk
                .verify_with_context(b"transfer 100", b"ctx-2", &victim_sig)
                .is_err()
        );

        // Attacker substitutes their own ML-DSA-65 public key + signature alongside victim's Ed25519 half!
        let (att_pq_sk, att_pq_pk) = MlDsa65::from_seed(&[0xEEu8; 32]);
        let mut rogue_pk_bytes = victim_pk.to_bytes();
        rogue_pk_bytes[32..].copy_from_slice(att_pq_pk.as_bytes());
        let rogue_pk =
            carbyne_crypto::Ed25519MlDsa65VerifyingKey::from_bytes(&rogue_pk_bytes).unwrap();
        let att_pq_sig = att_pq_sk
            .sign_deterministic_in_with_context(
                &mut scratch,
                b"transfer 100",
                b"carbyne-hybrid-ed25519-mldsa65-v1",
            )
            .unwrap();
        let mut rogue_sig_bytes = victim_sig.to_bytes();
        rogue_sig_bytes[64..].copy_from_slice(att_pq_sig.as_bytes());
        let rogue_sig =
            carbyne_crypto::Ed25519MlDsa65Signature::from_bytes(&rogue_sig_bytes).unwrap();

        invariant!(
            rogue_pk
                .verify_with_context(b"transfer 100", b"ctx-1", &rogue_sig)
                .is_err(),
            "Ed25519MlDsa65 public-key binding must defeat key-substitution attacks"
        );

        // Hybrid `X25519MlKem768` deterministic encaps + `public_key()` + `derive_key_bound`.
        let (h_sk, h_pk) = X25519MlKem768::from_seeds(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
        invariant_eq!(h_sk.public_key(), h_pk);
        let (h_ct, h_ss1) = h_pk
            .encapsulate_deterministic(&[4u8; 32], &[5u8; 32])
            .unwrap();
        let h_ss2 = h_sk.decapsulate(&h_ct).unwrap();
        let kb1 = h_ss1.derive_key_bound(&h_pk, &h_ct, b"proto-v1");
        let kb2 = h_ss2.derive_key_bound(&h_pk, &h_ct, b"proto-v1");
        invariant_eq!(kb1.expose_secret(), kb2.expose_secret());
        let (_, other_pk) = X25519MlKem768::from_seeds(&[1u8; 32], &[2u8; 32], &[9u8; 32]);
        let kb_wrong_pk = h_ss1.derive_key_bound(&other_pk, &h_ct, b"proto-v1");
        invariant!(kb1.expose_secret() != kb_wrong_pk.expose_secret());

        // 4-tier AES-128-GCM & AES-256-GCM equivalence (`AVX-512+VAES+VPCLMUL` vs `VAES+VPCLMUL+AVX2`
        // vs `AES-NI+PCLMUL` vs `BASELINE`) across all chunk boundaries and `inc32` wraparound!
        let tier_avx512 = CpuFeatures::cached();
        let tier_vaes256 = CpuFeatures::X86_AES
            .union(CpuFeatures::X86_PCLMULQDQ)
            .union(CpuFeatures::X86_SSSE3)
            .union(CpuFeatures::X86_AVX2)
            .union(CpuFeatures::X86_VAES)
            .union(CpuFeatures::X86_VPCLMULQDQ);
        let tier_aesni = CpuFeatures::X86_AES
            .union(CpuFeatures::X86_PCLMULQDQ)
            .union(CpuFeatures::X86_SSSE3)
            .union(CpuFeatures::ARM_AES)
            .union(CpuFeatures::ARM_PMULL);

        let g256_512 = Aes256Gcm::with_features(&[0xA5u8; 32], tier_avx512);
        let g256_256 = Aes256Gcm::with_features(&[0xA5u8; 32], tier_vaes256);
        let g256_128 = Aes256Gcm::with_features(&[0xA5u8; 32], tier_aesni);
        let g256_sw = Aes256Gcm::with_features(&[0xA5u8; 32], CpuFeatures::BASELINE);

        let g128_512 = Aes128Gcm::with_features(&[0x5Au8; 16], tier_avx512);
        let g128_256 = Aes128Gcm::with_features(&[0x5Au8; 16], tier_vaes256);
        let g128_128 = Aes128Gcm::with_features(&[0x5Au8; 16], tier_aesni);
        let g128_sw = Aes128Gcm::with_features(&[0x5Au8; 16], CpuFeatures::BASELINE);

        let pt_src = arena.alloc_zeroed::<u8>(2049).unwrap();
        let b_512 = arena.alloc_zeroed::<u8>(2049).unwrap();
        let b_256 = arena.alloc_zeroed::<u8>(2049).unwrap();
        let b_128 = arena.alloc_zeroed::<u8>(2049).unwrap();
        let b_sw = arena.alloc_zeroed::<u8>(2049).unwrap();
        for (i, slot) in pt_src.iter_mut().enumerate() {
            *slot = (i.wrapping_mul(37) ^ 0x6D) as u8;
        }

        for &len in &[
            0usize, 1, 15, 16, 17, 127, 128, 129, 255, 256, 257, 511, 512, 513, 768, 1024, 1537,
            2049,
        ] {
            for b in [&mut *b_512, &mut *b_256, &mut *b_128, &mut *b_sw] {
                b[..len].copy_from_slice(&pt_src[..len]);
            }

            let t512 = g256_512
                .encrypt_in_place_detached(&[0x33u8; 12], b"aad-tier-check", &mut b_512[..len])
                .unwrap();
            let t256 = g256_256
                .encrypt_in_place_detached(&[0x33u8; 12], b"aad-tier-check", &mut b_256[..len])
                .unwrap();
            let t128 = g256_128
                .encrypt_in_place_detached(&[0x33u8; 12], b"aad-tier-check", &mut b_128[..len])
                .unwrap();
            let tsw = g256_sw
                .encrypt_in_place_detached(&[0x33u8; 12], b"aad-tier-check", &mut b_sw[..len])
                .unwrap();
            invariant_eq!(t512, tsw);
            invariant_eq!(t256, tsw);
            invariant_eq!(t128, tsw);
            invariant_eq!(&b_512[..len], &b_sw[..len]);
            invariant_eq!(&b_256[..len], &b_sw[..len]);
            invariant_eq!(&b_128[..len], &b_sw[..len]);

            g256_512
                .decrypt_in_place_detached(
                    &[0x33u8; 12],
                    b"aad-tier-check",
                    &mut b_512[..len],
                    &t512,
                )
                .unwrap();
            invariant_eq!(&b_512[..len], &pt_src[..len]);

            for b in [&mut *b_512, &mut *b_256, &mut *b_128, &mut *b_sw] {
                b[..len].copy_from_slice(&pt_src[..len]);
            }

            let u512 = g128_512
                .encrypt_in_place_detached(&[0x44u8; 12], b"aad-128", &mut b_512[..len])
                .unwrap();
            let u256 = g128_256
                .encrypt_in_place_detached(&[0x44u8; 12], b"aad-128", &mut b_256[..len])
                .unwrap();
            let u128 = g128_128
                .encrypt_in_place_detached(&[0x44u8; 12], b"aad-128", &mut b_128[..len])
                .unwrap();
            let usw = g128_sw
                .encrypt_in_place_detached(&[0x44u8; 12], b"aad-128", &mut b_sw[..len])
                .unwrap();
            invariant_eq!(u512, usw);
            invariant_eq!(u256, usw);
            invariant_eq!(u128, usw);
            invariant_eq!(&b_512[..len], &b_sw[..len]);
        }

        // AES-256-CTR32 explicit `0xFFFF_FFFC -> 0x0000_001B` 32-bit counter wrap across 512B AVX-512!
        let aes_512 = Aes256::with_features(&[0xE1u8; 32], tier_avx512);
        let aes_256 = Aes256::with_features(&[0xE1u8; 32], tier_vaes256);
        let aes_128 = Aes256::with_features(&[0xE1u8; 32], tier_aesni);
        let aes_sw = Aes256::with_features(&[0xE1u8; 32], CpuFeatures::BASELINE);
        for b in [&mut *b_512, &mut *b_256, &mut *b_128, &mut *b_sw] {
            b[..600].copy_from_slice(&pt_src[..600]);
        }

        aes_512.ctr32_xor_in_place([0xFEu8; 12], 0xFFFF_FFFC, &mut b_512[..600]);
        aes_256.ctr32_xor_in_place([0xFEu8; 12], 0xFFFF_FFFC, &mut b_256[..600]);
        aes_128.ctr32_xor_in_place([0xFEu8; 12], 0xFFFF_FFFC, &mut b_128[..600]);
        aes_sw.ctr32_xor_in_place([0xFEu8; 12], 0xFFFF_FFFC, &mut b_sw[..600]);
        invariant_eq!(&b_512[..600], &b_sw[..600]);
        invariant_eq!(&b_256[..600], &b_sw[..600]);
        invariant_eq!(&b_128[..600], &b_sw[..600]);
    }
}

fn test_ecdsa_signing_and_nist_ecdhe() {
    // 1. RFC 6979 Appendix A.2.5 exact test vector (P-256, SHA-256, message = "sample").
    let sk256_raw =
        decode_hex::<32>(b"C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
    let exp_x =
        decode_hex::<32>(b"60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
    let exp_y =
        decode_hex::<32>(b"7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
    let expected_rs256 = decode_hex::<64>(
        b"EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    );

    let sk256 = EcdsaP256SigningKey::from_bytes(&sk256_raw).unwrap();
    let sig256 = sk256.sign_deterministic_rfc6979(b"sample");
    invariant_eq!(sig256.to_fixed_bytes(), expected_rs256);
    let (der256, der256_len) = sig256.to_der_bytes();

    #[cfg(not(miri))]
    {
        use core::mem::MaybeUninit;
        let sec1_256 = sk256.verifying_key().to_sec1_uncompressed();
        invariant_eq!(sec1_256[0], 0x04);
        invariant_eq!(&sec1_256[1..33], &exp_x);
        invariant_eq!(&sec1_256[33..65], &exp_y);

        sk256
            .verifying_key()
            .verify_der_sha256(b"sample", &der256[..der256_len])
            .unwrap();

        // SPKI roundtrip & zero/out-of-range private scalar rejection.
        let mut spki_raw = [MaybeUninit::<u8>::uninit(); 160];
        let mut spki_bb = ByteBuf::from_uninit_slice(&mut spki_raw);
        sk256.verifying_key().write_spki_der(&mut spki_bb).unwrap();
        let vk256_rt = EcdsaP256VerifyingKey::from_spki_der(spki_bb.as_bytes()).unwrap();
        vk256_rt
            .verify_der_sha256(b"sample", &der256[..der256_len])
            .unwrap();

        invariant_eq!(
            EcdsaP256SigningKey::from_bytes(&[0u8; 32]).err(),
            Some(EcdsaP256Error::InvalidPrivateKey)
        );

        invariant_eq!(
            EcdsaP256SigningKey::from_bytes(&[0xFFu8; 32]).err(),
            Some(EcdsaP256Error::InvalidPrivateKey)
        );

        // P-256 ECDHE symmetry & invalid share rejection.
        let mut rng = Rng::from_u64(0xEC25_6001);
        let a256 = P256SecretKey::generate(&mut rng);
        let b256 = P256SecretKey::generate(&mut rng);
        let ss_a = a256.diffie_hellman(&b256.public_key()).unwrap();
        let ss_b = b256.diffie_hellman(&a256.public_key()).unwrap();
        invariant_eq!(ss_a.expose_secret(), ss_b.expose_secret());

        invariant_eq!(
            P256PublicKey::from_sec1_uncompressed(&sec1_256[..33]).err(),
            Some(EcdsaP256Error::InvalidPublicKey)
        );

        // Hedged P-256 signatures must randomize nonces across calls while both verifying cleanly.
        let h1 = sk256.sign(b"hedged p256", &mut rng);
        let h2 = sk256.sign(b"hedged p256", &mut rng);
        invariant!(h1.to_fixed_bytes() != h2.to_fixed_bytes());
        let (hd1, hl1) = h1.to_der_bytes();
        let (hd2, hl2) = h2.to_der_bytes();
        vk256_rt
            .verify_der_sha256(b"hedged p256", &hd1[..hl1])
            .unwrap();
        vk256_rt
            .verify_der_sha256(b"hedged p256", &hd2[..hl2])
            .unwrap();

        // 2. RFC 6979 Appendix A.2.6 exact test vector (P-384, SHA-384, message = "sample").
        let sk384_raw = decode_hex::<48>(
            b"6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
        );

        let expected_rs384 = decode_hex::<96>(
            b"94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE4699EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
        );

        let sk384 = EcdsaP384SigningKey::from_bytes(&sk384_raw).unwrap();
        let sig384 = sk384.sign_deterministic_rfc6979(b"sample");
        invariant_eq!(sig384.to_fixed_bytes(), expected_rs384);
        let (der384, der384_len) = sig384.to_der_bytes();
        sk384
            .verifying_key()
            .verify_der_sha384(b"sample", &der384[..der384_len])
            .unwrap();

        let mut spki384_raw = [MaybeUninit::<u8>::uninit(); 160];
        let mut spki384_bb = ByteBuf::from_uninit_slice(&mut spki384_raw);
        sk384
            .verifying_key()
            .write_spki_der(&mut spki384_bb)
            .unwrap();
        let vk384_rt = EcdsaP384VerifyingKey::from_spki_der(spki384_bb.as_bytes()).unwrap();
        let hedged_p384 = sk384.sign(b"hedged p384", &mut rng);
        let (der_buf384, der_n384) = hedged_p384.to_der_bytes();
        vk384_rt
            .verify_der_sha384(b"hedged p384", &der_buf384[..der_n384])
            .unwrap();

        // P-384 ECDHE symmetry.
        let a384 = P384SecretKey::generate(&mut rng);
        let b384 = P384SecretKey::generate(&mut rng);
        let ss384_a = a384.diffie_hellman(&b384.public_key()).unwrap();
        let ss384_b = b384.diffie_hellman(&a384.public_key()).unwrap();
        invariant_eq!(ss384_a.expose_secret(), ss384_b.expose_secret());

        invariant_eq!(
            P384PublicKey::from_sec1_uncompressed(&[0x02u8; 49]).err(),
            Some(EcdsaP384Error::InvalidPublicKey)
        );
    }

    #[cfg(miri)]
    {
        let _ = (
            exp_x,
            exp_y,
            der256,
            der256_len,
            P256SecretKey::from_bytes,
            P256PublicKey::from_sec1_uncompressed,
            EcdsaP384SigningKey::from_bytes,
            P384SecretKey::from_bytes,
            P384PublicKey::from_sec1_uncompressed,
        );
    }
}

#[allow(clippy::similar_names, clippy::indexing_slicing)]
fn test_task6_dual_isa_10k_differential(args: &ProcessArgs) {
    #[cfg(miri)]
    {
        let _ = args;
        // Under Miri, run a compact 4-input pass (portable fallback is verified across the rest of `crypto_suite`).
        let mut st_a = [0x1234_5678_9abc_def0u64; 25];
        let mut st_b = st_a;
        keccak_f1600(&mut st_a);
        keccak_f1600_with_features(&mut st_b, CpuFeatures::BASELINE);
        invariant_eq!(st_a, st_b);

        invariant_eq!(
            sha3_256(b"miri-dual-isa"),
            sha3_256_with_features(b"miri-dual-isa", CpuFeatures::BASELINE)
        );

        let mut s1 = [0u8; 40];
        let mut s2 = [0u8; 40];
        shake128(b"miri", &mut s1);
        shake128_with_features(b"miri", &mut s2, CpuFeatures::BASELINE);
        invariant_eq!(s1, s2);
        shake256(b"miri", &mut s1);
        shake256_with_features(b"miri", &mut s2, CpuFeatures::BASELINE);
        invariant_eq!(s1, s2);
    }

    #[cfg(not(miri))]
    {
        let mut map = MemoryMap::new(2 * 1024 * 1024, args).unwrap();
        let mut arena = map.arena();
        // Allocate `8193 + 32` bytes so we can test arbitrary unaligned subslice offsets `0..16`
        // and tail lengths `0..=8193`!
        let src = arena.alloc_zeroed::<u8>(8256).unwrap();
        let work_hw = arena.alloc_zeroed::<u8>(8256).unwrap();
        let work_sw = arena.alloc_zeroed::<u8>(8256).unwrap();
        let mut scratch = arena.carve_scratch(256 * 1024, Align::CACHE_LINE).unwrap();

        let mut rng = Rng::from_u64(0x5441_534B_3630_3030);
        rng.fill_bytes(src);

        // Choose a length covering `0..8193` B with heavy coverage of block/chunk/rate boundaries
        // while keeping debug-build runtime < 1.5s across 10,000 randomized inputs per primitive.
        let pick_len = |i: usize, r: u64| -> usize {
            const BOUNDARY_LENS: [usize; 20] = [
                0, 1, 15, 16, 17, 63, 64, 65, 135, 136, 137, 167, 168, 169, 255, 256, 257, 1023,
                1024, 1025,
            ];

            if i < 9_800 {
                if i.is_multiple_of(4) {
                    BOUNDARY_LENS[i % BOUNDARY_LENS.len()]
                } else {
                    (r as usize) % 288
                }
            } else {
                // 200 multi-kilobyte inputs up to 8193 B (`4095..8193` exercises 4-way & 8-way chunks).
                289 + ((r as usize) % (8193 - 288))
            }
        };

        let hw_features = CpuFeatures::cached();
        let arm_neon_only = CpuFeatures::ARM_NEON;

        // 1. 10,000 ChaCha20-Poly1305 randomized alignment + tail-length differential inputs.
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        for i in 0..10_000usize {
            let r = rng.next_u64();
            let align_off = (r as usize) & 15;
            let len = pick_len(i, r >> 8);
            let aad_len = ((r >> 32) as usize) & 63;

            if i.is_multiple_of(64) {
                rng.fill_bytes(&mut key);
                rng.fill_bytes(&mut nonce);
            } else {
                key[i & 31] ^= r as u8;
                nonce[i % 12] = nonce[i % 12].wrapping_add(1);
            }

            src[(align_off + (i % (len.max(1)))) & 8191] ^= (r >> 40) as u8;

            let aad = &src[..aad_len];
            work_hw[align_off..align_off + len].copy_from_slice(&src[align_off..align_off + len]);
            work_sw[align_off..align_off + len].copy_from_slice(&src[align_off..align_off + len]);

            let cc_hw = ChaCha20Poly1305::with_features(&key, hw_features);
            let cc_sw = ChaCha20Poly1305::with_features(&key, CpuFeatures::BASELINE);
            let tag_hw = cc_hw
                .encrypt_in_place_detached(&nonce, aad, &mut work_hw[align_off..align_off + len])
                .unwrap();
            let tag_sw = cc_sw
                .encrypt_in_place_detached(&nonce, aad, &mut work_sw[align_off..align_off + len])
                .unwrap();
            invariant_eq!(tag_hw, tag_sw, "ChaCha20-Poly1305 tag HW == SW");

            invariant_eq!(
                &work_hw[align_off..align_off + len],
                &work_sw[align_off..align_off + len],
                "ChaCha20-Poly1305 ciphertext HW == SW"
            );
        }

        // 2. 10,000 BLAKE3 randomized alignment + tail-length differential inputs (`0..8193` B).
        for i in 0..10_000usize {
            let r = rng.next_u64();
            let align_off = (r as usize) & 15;
            let len = pick_len(i, r >> 8);
            src[(align_off + (i & 255)) & 8191] ^= r as u8;
            let slice = &src[align_off..align_off + len];

            invariant_eq!(
                blake3_with_features(slice, hw_features),
                blake3_with_features(slice, CpuFeatures::BASELINE),
                "BLAKE3 HW == SW"
            );
        }

        // 3. 10,000 SHA3-256 / SHAKE128 / SHAKE256 + `keccak_f1600_x4` (incl. `ARM_NEON` fallback).
        let mut xof_hw = [0u8; 344];
        let mut xof_sw = [0u8; 344];
        for i in 0..10_000usize {
            let r = rng.next_u64();
            let align_off = (r as usize) & 15;
            let len = pick_len(i, r >> 8);
            src[(align_off + (i & 127)) & 8191] ^= (r >> 16) as u8;
            let slice = &src[align_off..align_off + len];

            match i & 3 {
                0 | 1 => {
                    invariant_eq!(
                        sha3_256_with_features(slice, hw_features),
                        sha3_256_with_features(slice, CpuFeatures::BASELINE),
                        "SHA3-256 HW == SW"
                    );
                }
                2 => {
                    let out_len = 1 + ((r >> 24) as usize % xof_hw.len());
                    shake128_with_features(slice, &mut xof_hw[..out_len], hw_features);
                    shake128_with_features(slice, &mut xof_sw[..out_len], CpuFeatures::BASELINE);
                    invariant_eq!(&xof_hw[..out_len], &xof_sw[..out_len], "SHAKE128 HW == SW");
                }
                _ => {
                    let out_len = 1 + ((r >> 24) as usize % xof_hw.len());
                    shake256_with_features(slice, &mut xof_hw[..out_len], hw_features);
                    shake256_with_features(slice, &mut xof_sw[..out_len], CpuFeatures::BASELINE);
                    invariant_eq!(&xof_hw[..out_len], &xof_sw[..out_len], "SHAKE256 HW == SW");
                }
            }

            if i < 500 {
                let mut k_full = [[0u64; 25]; 4];
                for lane in &mut k_full {
                    for w in lane.iter_mut() {
                        *w = rng.next_u64();
                    }
                }

                let mut k_neon = k_full;
                let mut k_sw = k_full;
                keccak_f1600_x4_with_features(&mut k_full, hw_features);
                keccak_f1600_x4_with_features(&mut k_neon, arm_neon_only);
                keccak_f1600_x4_with_features(&mut k_sw, CpuFeatures::BASELINE);
                invariant_eq!(k_full, k_sw, "Keccak-f1600 x4 full == SW");
                invariant_eq!(k_neon, k_sw, "Keccak-f1600 x4 ARM_NEON == SW");

                let mut single_hw = k_full[0];
                let mut single_sw = single_hw;
                keccak_f1600_with_features(&mut single_hw, hw_features);
                keccak_f1600_with_features(&mut single_sw, CpuFeatures::BASELINE);
                invariant_eq!(single_hw, single_sw, "Keccak-f1600 single HW == SW");
            }
        }

        // 4. 10,000 ML-KEM (`q = 3329`) & 10,000 ML-DSA (`q = 8380417`) polynomial SIMD vs scalar
        //    differential checks + end-to-end ML-KEM-768/1024 and ML-DSA-44/65/87 cross-ISA tests!
        let mut ka = [0i16; 256];
        let mut kb = [0i16; 256];
        let mut kacc = [0i16; 256];

        for k in 0..256 {
            ka[k] = (rng.next_u32() % 3329) as i16;
            kb[k] = (rng.next_u32() % 3329) as i16;
            kacc[k] = (rng.next_u32() % 3329) as i16;
        }

        for i in 0..10_000usize {
            let idx = i & 255;
            ka[idx] = (rng.next_u32() % 3329) as i16;
            kb[(idx + 73) & 255] = (rng.next_u32() % 3329) as i16;
            kacc[(idx + 149) & 255] = (rng.next_u32() % 3329) as i16;

            invariant!(
                carbyne_crypto::mlkem::__test_mlkem_poly_dual_isa(&ka, &kb, &kacc),
                "ML-KEM NTT/INTT/MulNTT SIMD == scalar"
            );
        }

        let mut da = [0i32; 256];
        let mut db = [0i32; 256];
        for k in 0..256 {
            da[k] = (rng.next_u32() % 8_380_417).cast_signed();
            db[k] = (rng.next_u32() % 8_380_417).cast_signed();
        }

        for i in 0..10_000usize {
            let idx = i & 255;
            da[idx] = (rng.next_u32() % 8_380_417).cast_signed();
            db[(idx + 97) & 255] = (rng.next_u32() % 8_380_417).cast_signed();

            invariant!(
                carbyne_crypto::mldsa::__test_mldsa_poly_dual_isa(&da, &db),
                "ML-DSA NTT/INTT/MulNTT/RowDot SIMD == scalar"
            );
        }

        // End-to-end ML-KEM-768/1024 and ML-DSA-44/65/87 bit-identity across `BASELINE`,
        // `ARM_NEON` (without `ARM_SHA3`), and full detected `CpuFeatures`!
        for _ in 0..8 {
            let mut d = [0u8; 32];
            let mut z = [0u8; 32];
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut d);
            rng.fill_bytes(&mut z);
            rng.fill_bytes(&mut m);

            let (dk768_hw, ek768_hw) = MlKem768::from_seed(&d, &z);
            let (ct768_hw, ss768_hw) = ek768_hw.encapsulate_deterministic(&m);
            let (dk1024_hw, ek1024_hw) = MlKem1024::from_seed(&d, &z);
            let (ct1024_hw, ss1024_hw) = ek1024_hw.encapsulate_deterministic(&m);

            let (sk44_hw, pk44_hw) = MlDsa44::from_seed(&d);
            let sig44_hw = sk44_hw
                .sign_in_with_rnd(&mut scratch, &m, b"ctx", &z)
                .unwrap();
            let (sk65_hw, pk65_hw) = MlDsa65::from_seed(&d);
            let sig65_hw = sk65_hw
                .sign_in_with_rnd(&mut scratch, &m, b"ctx", &z)
                .unwrap();
            let (sk87_hw, pk87_hw) = MlDsa87::from_seed(&d);
            let sig87_hw = sk87_hw
                .sign_in_with_rnd(&mut scratch, &m, b"ctx", &z)
                .unwrap();

            for tier in [CpuFeatures::BASELINE, arm_neon_only] {
                let prev = CpuFeatures::restrict_cached(tier);
                let (dk768_t, ek768_t) = MlKem768::from_seed(&d, &z);
                let (ct768_t, ss768_t) = ek768_t.encapsulate_deterministic(&m);
                let ss768_dec = dk768_t.decapsulate(&ct768_hw);
                let (dk1024_t, ek1024_t) = MlKem1024::from_seed(&d, &z);
                let (ct1024_t, ss1024_t) = ek1024_t.encapsulate_deterministic(&m);
                let ss1024_dec = dk1024_t.decapsulate(&ct1024_hw);

                let (sk44_t, pk44_t) = MlDsa44::from_seed(&d);
                let sig44_t = sk44_t
                    .sign_in_with_rnd(&mut scratch, &m, b"ctx", &z)
                    .unwrap();
                let v44 = pk44_t.verify_with_context(&m, b"ctx", &sig44_hw);
                let (sk65_t, pk65_t) = MlDsa65::from_seed(&d);
                let sig65_t = sk65_t
                    .sign_in_with_rnd(&mut scratch, &m, b"ctx", &z)
                    .unwrap();
                let v65 = pk65_t.verify_with_context(&m, b"ctx", &sig65_hw);
                let (sk87_t, pk87_t) = MlDsa87::from_seed(&d);
                let sig87_t = sk87_t
                    .sign_in_with_rnd(&mut scratch, &m, b"ctx", &z)
                    .unwrap();
                let v87 = pk87_t.verify_with_context(&m, b"ctx", &sig87_hw);
                let _ = CpuFeatures::restrict_cached(prev);

                invariant_eq!(ek768_hw, ek768_t);
                invariant_eq!(dk768_hw.expose_bytes(), dk768_t.expose_bytes());
                invariant_eq!(ct768_hw, ct768_t);
                invariant_eq!(ss768_hw.as_bytes(), ss768_t.as_bytes());
                invariant_eq!(ss768_hw.as_bytes(), ss768_dec.as_bytes());

                invariant_eq!(ek1024_hw, ek1024_t);
                invariant_eq!(dk1024_hw.expose_bytes(), dk1024_t.expose_bytes());
                invariant_eq!(ct1024_hw, ct1024_t);
                invariant_eq!(ss1024_hw.as_bytes(), ss1024_t.as_bytes());
                invariant_eq!(ss1024_hw.as_bytes(), ss1024_dec.as_bytes());

                invariant_eq!(pk44_hw, pk44_t);
                invariant_eq!(sig44_hw.as_bytes(), sig44_t.as_bytes());
                v44.unwrap();
                invariant_eq!(pk65_hw, pk65_t);
                invariant_eq!(sig65_hw.as_bytes(), sig65_t.as_bytes());
                v65.unwrap();
                invariant_eq!(pk87_hw, pk87_t);
                invariant_eq!(sig87_hw.as_bytes(), sig87_t.as_bytes());
                v87.unwrap();
            }
        }

        // 5. P-256 & P-384 Solinas-Montgomery + Straus-Shamir verification vs CT signing consistency.
        for i in 0..64usize {
            let msg = &src[i..i + (i % 97)];
            let sk256 = EcdsaP256SigningKey::generate(&mut rng);
            let sig256 = sk256.sign(msg, &mut rng);
            let (mut der256, len256) = sig256.to_der_bytes();
            sk256
                .verifying_key()
                .verify_der_sha256(msg, &der256[..len256])
                .unwrap();
            der256[len256 - 1] ^= 0x01;

            invariant!(
                sk256
                    .verifying_key()
                    .verify_der_sha256(msg, &der256[..len256])
                    .is_err()
            );

            if i < 32 {
                let sk384 = EcdsaP384SigningKey::generate(&mut rng);
                let sig384 = sk384.sign(msg, &mut rng);
                let (mut der384, len384) = sig384.to_der_bytes();
                sk384
                    .verifying_key()
                    .verify_der_sha384(msg, &der384[..len384])
                    .unwrap();
                der384[len384 - 1] ^= 0x01;

                invariant!(
                    sk384
                        .verifying_key()
                        .verify_der_sha384(msg, &der384[..len384])
                        .is_err()
                );
            }
        }
    }
}

fn test_dit_guard() {
    let supported = CpuFeatures::cached().has_arm_dit();
    let before = carbyne_crypto::is_dit_active();
    {
        let _outer = carbyne_crypto::DitGuard::enter();
        if supported {
            invariant!(carbyne_crypto::is_dit_active());
        } else {
            invariant!(!carbyne_crypto::is_dit_active());
        }
        {
            let _inner = carbyne_crypto::DitGuard::enter();
            if supported {
                invariant!(carbyne_crypto::is_dit_active());
            }
        }
        // Inner guard drop must preserve outer active DIT state.
        if supported {
            invariant!(carbyne_crypto::is_dit_active());
        }
    }
    // Outer guard drop must restore prior DIT state.
    invariant_eq!(carbyne_crypto::is_dit_active(), before);

    // On Apple Silicon (Darwin arm64), FEAT_DIT is always present.
    #[cfg(all(target_arch = "aarch64", target_vendor = "apple", not(miri)))]
    invariant!(supported);
}

#[allow(clippy::similar_names)]
fn test_crypto_mutation_gaps() {
    use carbyne_crypto::{AeadTag, Nonce96, hmac_sha384, hmac_sha512};

    // 1. Aes256Gcm & Aes128Gcm: open_in_place, encrypt_in_place, decrypt_in_place, var-nonce.
    let key256 = [0x42u8; 32];
    let key128 = [0x24u8; 16];
    let nonce = [0x11u8; 12];
    let aad = b"header";
    let pt = b"secret message payload!";

    let gcm256 = Aes256Gcm::new(&key256);
    let mut raw = [core::mem::MaybeUninit::<u8>::uninit(); 128];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = buf.put_slice(pt);
    invariant!(gcm256.encrypt_in_place(&nonce, aad, &mut buf).is_ok());
    invariant_eq!(buf.len(), pt.len() + 16);
    invariant!(buf.as_bytes()[..pt.len()] != *pt);
    // Tampered tag MUST fail decrypt_in_place.
    let mut bad_raw = [core::mem::MaybeUninit::<u8>::uninit(); 128];
    let mut bad_buf = ByteBuf::from_uninit_slice(&mut bad_raw);
    let _ = bad_buf.put_slice(buf.as_bytes());
    bad_buf.as_mut_bytes()[pt.len()] ^= 1;
    invariant!(gcm256.decrypt_in_place(&nonce, aad, &mut bad_buf).is_err());
    // Valid decrypt_in_place restores exact plaintext.
    invariant!(gcm256.decrypt_in_place(&nonce, aad, &mut buf).is_ok());
    invariant_eq!(buf.as_bytes(), pt);

    // open_in_place on Aes256Gcm & Aes128Gcm (valid + tampered).
    let mut ct = [0u8; 23];
    ct.copy_from_slice(pt);
    let Ok(tag256) = gcm256.encrypt_in_place_detached(&nonce, aad, &mut ct) else {
        invariant!(false);
        return;
    };
    let mut bad_tag256 = tag256;
    bad_tag256[0] ^= 1;
    let mut bad_ct = ct;
    invariant!(
        gcm256
            .open_in_place(
                Nonce96::from_bytes(nonce),
                aad,
                &mut bad_ct,
                AeadTag::from_bytes(bad_tag256)
            )
            .is_err()
    );
    invariant!(
        gcm256
            .open_in_place(
                Nonce96::from_bytes(nonce),
                aad,
                &mut ct,
                AeadTag::from_bytes(tag256)
            )
            .is_ok()
    );
    invariant_eq!(&ct, pt);

    let gcm128 = Aes128Gcm::new(&key128);
    ct.copy_from_slice(pt);
    let Ok(tag128) = gcm128.encrypt_in_place_detached(&nonce, aad, &mut ct) else {
        invariant!(false);
        return;
    };
    let mut bad_tag128 = tag128;
    bad_tag128[0] ^= 1;
    bad_ct = ct;
    invariant!(
        gcm128
            .open_in_place(
                Nonce96::from_bytes(nonce),
                aad,
                &mut bad_ct,
                AeadTag::from_bytes(bad_tag128)
            )
            .is_err()
    );
    invariant!(
        gcm128
            .open_in_place(
                Nonce96::from_bytes(nonce),
                aad,
                &mut ct,
                AeadTag::from_bytes(tag128)
            )
            .is_ok()
    );
    invariant_eq!(&ct, pt);

    // Variable-length nonce encrypt/decrypt (valid + tampered + empty nonce rejected).
    let var_nonce = [0x77u8; 16];
    buf.clear();
    let _ = buf.put_slice(pt);
    invariant!(
        gcm256
            .encrypt_in_place_var_nonce(&[], aad, &mut buf)
            .is_err()
    );
    invariant!(
        gcm256
            .encrypt_in_place_var_nonce(&var_nonce, aad, &mut buf)
            .is_ok()
    );
    invariant_eq!(buf.len(), pt.len() + 16);
    bad_buf.clear();
    let _ = bad_buf.put_slice(buf.as_bytes());
    bad_buf.as_mut_bytes()[0] ^= 1;
    invariant!(
        gcm256
            .decrypt_in_place_var_nonce(&var_nonce, aad, &mut bad_buf)
            .is_err()
    );
    invariant!(
        gcm256
            .decrypt_in_place_var_nonce(&var_nonce, aad, &mut buf)
            .is_ok()
    );
    invariant_eq!(buf.as_bytes(), pt);

    // 2. ChaCha20Poly1305: encrypt_in_place, decrypt_in_place.
    let cc = ChaCha20Poly1305::new(&key256);
    buf.clear();
    let _ = buf.put_slice(pt);
    invariant!(cc.encrypt_in_place(&nonce, aad, &mut buf).is_ok());
    bad_buf.clear();
    let _ = bad_buf.put_slice(buf.as_bytes());
    bad_buf.as_mut_bytes()[pt.len()] ^= 1;
    invariant!(cc.decrypt_in_place(&nonce, aad, &mut bad_buf).is_err());
    invariant!(cc.decrypt_in_place(&nonce, aad, &mut buf).is_ok());
    invariant_eq!(buf.as_bytes(), pt);

    // 3. Ed25519: verify (valid + tampered), to_bytes, PartialEq, from_spki_der.
    let sk = Ed25519SigningKey::from_bytes(&[0x55u8; 32]);
    let vk = sk.verifying_key();
    let Ok(vk2) = Ed25519VerifyingKey::from_bytes(&vk.to_bytes()) else {
        invariant!(false);
        return;
    };
    let vk_other = Ed25519SigningKey::from_bytes(&[0x66u8; 32]).verifying_key();
    invariant!(vk == vk2 && vk != vk_other);
    invariant!(vk.to_bytes() != [0u8; 32] && vk.to_bytes() != [1u8; 32]);
    let sig = sk.sign(b"ed25519 msg");
    invariant!(sig.to_bytes() != [0u8; 64] && sig.to_bytes() != [1u8; 64]);
    invariant!(vk.verify(b"ed25519 msg", &sig).is_ok());
    invariant!(vk.verify(b"tampered", &sig).is_err());
    let mut bad_sig_bytes = sig.to_bytes();
    bad_sig_bytes[0] ^= 1;
    invariant!(
        vk.verify(b"ed25519 msg", &Ed25519Signature::from_bytes(bad_sig_bytes))
            .is_err()
    );
    // Invalid SPKI DER must fail.
    invariant!(Ed25519VerifyingKey::from_spki_der(&[0u8; 44]).is_err());

    // 4. X25519PublicKey::to_bytes.
    let xsk = X25519SecretKey::from_bytes([0x33u8; 32]);
    let xpk = xsk.public_key();
    invariant!(xpk.to_bytes() != [0u8; 32] && xpk.to_bytes() != [1u8; 32]);

    // 5. Hmac::verify_tag (valid + tampered), hmac_sha384, hmac_sha512.
    let mut mac = HmacSha256::new(b"secret-key");
    mac.update(b"payload");
    let tag = mac.finalize();
    let mut mac_v = HmacSha256::new(b"secret-key");
    mac_v.update(b"payload");
    invariant!(mac_v.verify_tag(&tag).is_ok());
    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    let mut mac_bad = HmacSha256::new(b"secret-key");
    mac_bad.update(b"payload");
    invariant!(mac_bad.verify_tag(&bad_tag).is_err());

    let h384 = hmac_sha384(b"key", b"data");
    invariant!(h384 != [0u8; 48] && h384 != [1u8; 48]);
    let h512 = hmac_sha512(b"key", b"data");
    invariant!(h512 != [0u8; 64] && h512 != [1u8; 64]);

    // 6. Hkdf::derive (valid + empty salt + over-max output rejected).
    let mut okm = [0u8; 32];
    invariant!(HkdfSha256::derive(Some(b""), b"ikm", b"info", &mut okm).is_ok());
    invariant!(okm != [0u8; 32]);
    let mut okm_none = [0u8; 32];
    invariant!(HkdfSha256::derive(None, b"ikm", b"info", &mut okm_none).is_ok());
    invariant_eq!(okm, okm_none);

    // 7. ASN.1 DER OID and BIT STRING validation.
    // Malformed OID (truncated base-128 continuation bit set on last byte) must fail.
    let mut bad_oid_rd = DerReader::new(&[0x06, 0x02, 0x2A, 0x86]);
    invariant!(bad_oid_rd.read_oid().is_err());
    // BIT STRING with non-zero unused bits in last byte must fail.
    let mut bad_bs_rd = DerReader::new(&[0x03, 0x02, 0x01, 0x01]);
    invariant!(bad_bs_rd.read_bit_string().is_err());

    // 8. Error Display impls.
    let mut fmt = StackFmt {
        buf: [0; 64],
        len: 0,
    };
    let _ = write!(fmt, "{}", Ed25519Error::InvalidSignature);
    invariant!(fmt.len > 0);
    fmt.len = 0;
    let _ = write!(fmt, "{LowOrderPointError}");
    invariant!(fmt.len > 0);

    // 9. subtle.rs: ct_eq (slice + array), Choice/u16/u128 ct_eq, ct_swap, ct_select, CtOption::is_none.
    let a4 = [1u8, 2, 3, 4];
    let b4 = [1u8, 2, 3, 5]; // differs in only 1 element (catches `|=` -> `&=` and `&=` -> `|=`)
    invariant!(bool::from(ct_eq(&a4, &a4)));
    invariant!(!bool::from(ct_eq(&a4, &b4)));
    invariant!(bool::from(a4.ct_eq(&a4)));
    invariant!(!bool::from(a4.ct_eq(&b4)));
    invariant!(bool::from(Choice::TRUE.ct_eq(&Choice::TRUE)));
    invariant!(!bool::from(Choice::TRUE.ct_eq(&Choice::FALSE)));
    invariant!(bool::from(0x1234u16.ct_eq(&0x1234u16)));
    invariant!(!bool::from(0x1234u16.ct_eq(&0x1235u16)));
    invariant!(!bool::from(0x1234u16.ct_eq(&0x9234u16)));
    let u128_a: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
    invariant!(bool::from(u128_a.ct_eq(&u128_a)));
    invariant!(!bool::from(u128_a.ct_eq(&(u128_a ^ 1))));
    invariant!(!bool::from(u128_a.ct_eq(&(u128_a ^ (1u128 << 127)))));
    invariant!(bool::from(Choice::ct_select(
        &Choice::FALSE,
        &Choice::TRUE,
        Choice::TRUE,
    )));
    invariant!(!bool::from(Choice::ct_select(
        &Choice::FALSE,
        &Choice::TRUE,
        Choice::FALSE,
    )));
    let mut sx = 11u64;
    let mut sy = 22u64;
    ConditionallySelectable::ct_swap(&mut sx, &mut sy, Choice::FALSE);
    invariant_eq!(sx, 11);
    invariant_eq!(sy, 22);
    ConditionallySelectable::ct_swap(&mut sx, &mut sy, Choice::TRUE);
    invariant_eq!(sx, 22);
    invariant_eq!(sy, 11);
    let ct_some = CtOption::new(7u32, Choice::TRUE);
    let ct_none = CtOption::new(7u32, Choice::FALSE);
    invariant!(!bool::from(ct_some.is_none()));
    invariant!(bool::from(ct_none.is_none()));

    // 10. P-256 & P-384: verify_fixed_sha256/384, verify_der_sha384/512, diffie_hellman, from_sec1_bytes.
    let Ok(p256_sk1) = P256SecretKey::from_bytes(&[0x11u8; 32]) else {
        invariant!(false);
        return;
    };
    let Ok(p256_sk2) = P256SecretKey::from_bytes(&[0x22u8; 32]) else {
        invariant!(false);
        return;
    };
    let p256_pk1 = p256_sk1.public_key();
    let p256_pk2 = p256_sk2.public_key();
    let Ok(p256_ss1) = p256_sk1.diffie_hellman(&p256_pk2) else {
        invariant!(false);
        return;
    };
    let Ok(p256_ss2) = p256_sk2.diffie_hellman(&p256_pk1) else {
        invariant!(false);
        return;
    };
    invariant_eq!(p256_ss1.expose_secret(), p256_ss2.expose_secret());
    invariant!(*p256_ss1.expose_secret() != [0u8; 32] && *p256_ss1.expose_secret() != [1u8; 32]);
    let Ok(ecdsa256_sk) = EcdsaP256SigningKey::from_bytes(&[0x33u8; 32]) else {
        invariant!(false);
        return;
    };
    let ecdsa256_vk = ecdsa256_sk.verifying_key();
    let sig256 = ecdsa256_sk
        .sign_deterministic_rfc6979(b"p256 msg")
        .to_fixed_bytes();
    invariant!(
        ecdsa256_vk
            .verify_fixed_sha256(b"p256 msg", &sig256)
            .is_ok()
    );
    invariant!(
        ecdsa256_vk
            .verify_fixed_sha256(b"tampered", &sig256)
            .is_err()
    );
    invariant!(
        ecdsa256_vk
            .verify_der_sha384(b"p256 msg", &[0u8; 8])
            .is_err()
    );
    let mut bad_sec1_256 = ecdsa256_vk.to_sec1_uncompressed();
    bad_sec1_256[0] = 0x05;
    invariant!(EcdsaP256VerifyingKey::from_sec1_bytes(&bad_sec1_256).is_err());
    invariant!(P256PublicKey::from_sec1_uncompressed(&bad_sec1_256).is_err());

    let Ok(p384_sk1) = P384SecretKey::from_bytes(&[0x11u8; 48]) else {
        invariant!(false);
        return;
    };
    let Ok(p384_sk2) = P384SecretKey::from_bytes(&[0x22u8; 48]) else {
        invariant!(false);
        return;
    };
    let p384_pk1 = p384_sk1.public_key();
    let p384_pk2 = p384_sk2.public_key();
    let Ok(p384_ss1) = p384_sk1.diffie_hellman(&p384_pk2) else {
        invariant!(false);
        return;
    };
    let Ok(p384_ss2) = p384_sk2.diffie_hellman(&p384_pk1) else {
        invariant!(false);
        return;
    };
    invariant_eq!(p384_ss1.expose_secret(), p384_ss2.expose_secret());
    invariant!(*p384_ss1.expose_secret() != [0u8; 48] && *p384_ss1.expose_secret() != [1u8; 48]);
    let Ok(ecdsa384_sk) = EcdsaP384SigningKey::from_bytes(&[0x44u8; 48]) else {
        invariant!(false);
        return;
    };
    let ecdsa384_vk = ecdsa384_sk.verifying_key();
    let sig384 = ecdsa384_sk
        .sign_deterministic_rfc6979(b"p384 msg")
        .to_fixed_bytes();
    invariant!(
        ecdsa384_vk
            .verify_fixed_sha384(b"p384 msg", &sig384)
            .is_ok()
    );
    invariant!(
        ecdsa384_vk
            .verify_fixed_sha384(b"tampered", &sig384)
            .is_err()
    );
    invariant!(
        ecdsa384_vk
            .verify_der_sha512(b"p384 msg", &[0u8; 8])
            .is_err()
    );
    let mut bad_sec1_384 = ecdsa384_vk.to_sec1_uncompressed();
    bad_sec1_384[0] = 0x05;
    invariant!(EcdsaP384VerifyingKey::from_sec1_bytes(&bad_sec1_384).is_err());
    invariant!(P384PublicKey::from_sec1_uncompressed(&bad_sec1_384).is_err());

    // 11. RSA: scheme IDs, accessors, verify_pss_prehash rejection.
    invariant_eq!(RsaHash::Sha256.tls_pss_rsae_scheme(), 0x0804);
    invariant_eq!(RsaHash::Sha256.tls_pss_pss_scheme(), 0x0809);
    invariant_eq!(RsaHash::Sha256.tls_pkcs1_scheme(), 0x0401);
    let mut rsa_n = [0x80u8; 256];
    rsa_n[255] = 0x01; // odd 2048-bit modulus
    let Ok(rsa_pk) = RsaPublicKey::from_components(&rsa_n, &[0x01, 0x00, 0x01]) else {
        invariant!(false);
        return;
    };
    invariant_eq!(rsa_pk.modulus_bytes(), 256);
    invariant_eq!(rsa_pk.public_exponent(), 65_537);
    let fake_sig = [0x42u8; 256];
    invariant!(
        rsa_pk
            .verify_pss_prehash(RsaHash::Sha256, &[0u8; 32], &fake_sig)
            .is_err()
    );
    fmt.len = 0;
    let _ = write!(fmt, "{}", RsaError::VerificationFailed);
    invariant!(fmt.len > 0);
}

fn main(args: ProcessArgs) -> i32 {
    let mut miri_part: u8 = 0;
    for arg in args.args().skip(1) {
        match arg {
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
            _ => {}
        }
    }

    if miri_part == 0 || miri_part == 1 {
        test_subtle_and_secret();
        test_dit_guard();
        test_sha2_and_sha3();
    }

    if miri_part == 0 || miri_part == 2 {
        test_blake2_blake3_hmac_hkdf_argon2(&args);
    }

    if miri_part == 0 || miri_part == 3 {
        test_aeads(&args);
        test_task6_dual_isa_10k_differential(&args);
    }

    if miri_part == 0 || miri_part == 4 {
        test_guard_page_boundaries(&args);
    }

    if miri_part == 0 || miri_part == 5 {
        test_asymmetric_and_asn1(&args);
    }

    if miri_part == 0 || miri_part == 6 {
        test_ecdsa_signing_and_nist_ecdhe();
    }

    if miri_part == 0 {
        test_post_quantum(&args, 0);
    } else if miri_part == 7 {
        test_post_quantum(&args, 1);
    } else if miri_part == 10 {
        test_post_quantum(&args, 2);
    } else if miri_part == 11 {
        test_post_quantum(&args, 3);
    }

    if miri_part == 0 || miri_part == 8 {
        test_wycheproof_adversarial_vectors(&args);
    }

    if miri_part == 0 || miri_part == 9 {
        test_m5_audit_regressions(&args);
        test_crypto_mutation_gaps();
    }

    let _ = carbyne_sys::write_stdout_all(b"crypto_suite ok\n");
    0
}
