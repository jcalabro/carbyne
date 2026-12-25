//! Freestanding 5-gate verification oracle & constant-time audit driver for `carbyne-crypto`.
//!
//! Invoked by `scripts/verify_crypto.py` with one of:
//! - `--oracle`         : binary stdin/stdout differential oracle (Gate 2 vs OpenSSL/Go/Python)
//! - `--ctgrind`        : Valgrind `MAKE_MEM_UNDEFINED` tainting audit (Gate 3)
//! - `--ctgrind-canary` : positive self-test proving Valgrind catches secret-dependent branches
//! - `--dudect`         : Welch's t-test statistical timing audit (Gate 4)
//! - `--zeroize`        : volatile memory scrubbing check (Gate 5)

#![no_std]
#![no_main]
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod oracle_impl {
    use core::hint::black_box;
    use core::mem::MaybeUninit;

    use carbyne_alloc::{Align, MemoryMap, Scratch};
    use carbyne_bytes::ByteBuf;
    use carbyne_crypto::{
        Aes128Gcm, Aes256Gcm, Argon2Params, Argon2Variant, Blake2b, Blake3, ChaCha20Poly1305,
        EcdsaP256SigningKey, EcdsaP256VerifyingKey, EcdsaP384SigningKey, EcdsaP384VerifyingKey,
        Ed25519SigningKey, Ed25519VerifyingKey, HkdfSha256, HmacSha256, MlDsa44, MlDsa44Signature,
        MlDsa44VerifyingKey, MlDsa65, MlDsa65Signature, MlDsa65VerifyingKey, MlDsa87,
        MlDsa87Signature, MlDsa87VerifyingKey, MlKem512, MlKem512Ciphertext, MlKem768,
        MlKem768Ciphertext, MlKem1024, MlKem1024Ciphertext, P256PublicKey, P256SecretKey,
        P384PublicKey, P384SecretKey, Poly1305, RsaHash, RsaPublicKey, SecretBytes, Sha3_256,
        Sha3_512, Sha256, Sha384, Sha512, Shake128, Shake256, X25519MlKem768,
        X25519MlKem768Ciphertext, X25519MlKem768PublicKey, X25519PublicKey, X25519SecretKey,
        XChaCha20Poly1305, argon2id_in, chacha20_xor_in_place, ct_cmov_bytes, ct_eq, ct_lookup,
        ct_select, hchacha20, zeroize_bytes,
    };
    use carbyne_rand::{SecureRng, Seed};
    #[cfg(not(target_arch = "x86_64"))]
    use carbyne_sys::monotonic_nanos;
    use carbyne_sys::os::fs::read as read_fd;
    use carbyne_sys::{CpuFeatures, Fd, ProcessArgs, write_stdout_all};

    // =============================================================================
    // Gate 4 / Gate 5 Disassembly Audit Anchors
    // =============================================================================

    #[inline(never)]
    fn carbyne_audit_ct_eq(a: &[u8; 32], b: &[u8; 32]) -> u8 {
        ct_eq(a, b).unwrap_u8()
    }

    #[inline(never)]
    fn carbyne_audit_ct_select_u64(choice: u8, a: u64, b: u64) -> u64 {
        let c = carbyne_crypto::Choice::from_u8(choice & 1);
        ct_select(&a, &b, c)
    }

    #[inline(never)]
    fn carbyne_audit_ct_cmov_32(choice: u8, dst: &mut [u8; 32], src: &[u8; 32]) {
        let c = carbyne_crypto::Choice::from_u8(choice & 1);
        ct_cmov_bytes(dst, src, c);
    }

    #[inline(never)]
    fn carbyne_audit_ct_lookup_16(table: &[[u8; 16]; 16], idx: usize) -> [u8; 16] {
        ct_lookup(table, idx)
    }

    #[inline(never)]
    fn carbyne_audit_zeroize_64(buf: &mut [u8; 64]) {
        zeroize_bytes(buf);
    }

    #[inline(never)]
    fn carbyne_audit_secret_drop_32(secret: SecretBytes<32>) {
        drop(secret);
    }

    #[inline(never)]
    fn carbyne_audit_secure_rng_drop(rng: SecureRng) {
        drop(rng);
    }

    #[inline(never)]
    fn carbyne_audit_mlkem_poly(a: &mut [i16; 256], b: &[i16; 256]) {
        carbyne_crypto::mlkem::__audit_mlkem_poly_ops(a, b);
    }

    #[inline(never)]
    fn carbyne_audit_mldsa_poly(a: &mut [i32; 256], b: &[i32; 256]) -> u8 {
        carbyne_crypto::mldsa::__audit_mldsa_poly_ops(a, b)
    }

    #[inline(never)]
    fn carbyne_audit_p256_sign(sk: &[u8; 32], dig: &[u8; 32], k: &[u8; 32]) -> (u8, [u8; 64]) {
        let (ok, sig) = carbyne_crypto::p256::__audit_p256_sign_ct(sk, dig, k);
        (ok.unwrap_u8(), sig)
    }

    #[inline(never)]
    fn carbyne_audit_p384_sign(sk: &[u8; 48], dig: &[u8; 48], k: &[u8; 48]) -> (u8, [u8; 96]) {
        let (ok, sig) = carbyne_crypto::p384::__audit_p384_sign_ct(sk, dig, k);
        (ok.unwrap_u8(), sig)
    }

    #[inline(never)]
    fn carbyne_audit_ecdsa_p256_zeroize(sk: &mut EcdsaP256SigningKey) {
        use carbyne_crypto::Zeroize as _;
        sk.zeroize();
    }

    #[inline(never)]
    fn carbyne_audit_poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
        let mut poly = Poly1305::new(key);
        poly.update(msg);
        poly.finalize()
    }

    #[inline(never)]
    fn carbyne_audit_x25519_dh(sk: &[u8; 32], peer: &[u8; 32]) -> Option<[u8; 32]> {
        X25519SecretKey::from_bytes(*sk)
            .diffie_hellman(&X25519PublicKey::from_bytes(*peer))
            .ok()
            .map(|s| *s.as_bytes())
    }

    #[inline(never)]
    fn carbyne_audit_rsa_verify(pk: &RsaPublicKey, msg: &[u8], sig: &[u8]) -> bool {
        pk.verify_pss(RsaHash::Sha256, msg, sig).is_ok()
    }

    // =============================================================================
    // Gate 3: Valgrind Memcheck Client Requests (x86_64)
    // =============================================================================

    #[cfg(target_arch = "x86_64")]
    #[allow(unsafe_code)]
    fn valgrind_make_mem_undefined(buf: &[u8]) {
        const VG_USERREQ_MAKE_MEM_UNDEFINED: usize = 0x4D43_0001;
        let args: [usize; 6] = [
            VG_USERREQ_MAKE_MEM_UNDEFINED,
            buf.as_ptr() as usize,
            buf.len(),
            0,
            0,
            0,
        ];

        // SAFETY: Valgrind x86-64 client-request sequence; architecturally a pure NOP outside Valgrind.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                ".byte 0x48, 0x87, 0xdb", // xchg rbx, rbx (no-op magic trap for Valgrind)
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => _,
                options(nostack),
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[allow(unsafe_code)]
    fn valgrind_make_mem_defined(buf: &[u8]) {
        const VG_USERREQ_MAKE_MEM_DEFINED: usize = 0x4D43_0002;
        let args: [usize; 6] = [
            VG_USERREQ_MAKE_MEM_DEFINED,
            buf.as_ptr() as usize,
            buf.len(),
            0,
            0,
            0,
        ];

        // SAFETY: Valgrind x86-64 client-request sequence; architecturally a pure NOP outside Valgrind.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                ".byte 0x48, 0x87, 0xdb",
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => _,
                options(nostack),
            );
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[allow(unsafe_code)]
    fn valgrind_make_mem_undefined(buf: &[u8]) {
        const VG_USERREQ_MAKE_MEM_UNDEFINED: usize = 0x4D43_0001;
        let args: [usize; 6] = [
            VG_USERREQ_MAKE_MEM_UNDEFINED,
            buf.as_ptr() as usize,
            buf.len(),
            0,
            0,
            0,
        ];

        // SAFETY: Valgrind AArch64 client-request sequence; architecturally a pure NOP outside Valgrind.
        unsafe {
            core::arch::asm!(
                "ror x12, x12, #3",
                "ror x12, x12, #13",
                "ror x12, x12, #51",
                "ror x12, x12, #61",
                "orr x10, x10, x10",
                inout("x3") 0usize => _,
                in("x4") args.as_ptr(),
                options(nostack),
            );
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[allow(unsafe_code)]
    fn valgrind_make_mem_defined(buf: &[u8]) {
        const VG_USERREQ_MAKE_MEM_DEFINED: usize = 0x4D43_0002;
        let args: [usize; 6] = [
            VG_USERREQ_MAKE_MEM_DEFINED,
            buf.as_ptr() as usize,
            buf.len(),
            0,
            0,
            0,
        ];

        // SAFETY: Valgrind AArch64 client-request sequence; architecturally a pure NOP outside Valgrind.
        unsafe {
            core::arch::asm!(
                "ror x12, x12, #3",
                "ror x12, x12, #13",
                "ror x12, x12, #51",
                "ror x12, x12, #61",
                "orr x10, x10, x10",
                inout("x3") 0usize => _,
                in("x4") args.as_ptr(),
                options(nostack),
            );
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const fn valgrind_make_mem_undefined(_buf: &[u8]) {}

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const fn valgrind_make_mem_defined(_buf: &[u8]) {}

    fn run_ctgrind_canary() -> i32 {
        let secret = black_box([0x42u8; 32]);
        valgrind_make_mem_undefined(&secret);
        // Intentional secret-dependent branch: MUST trigger Valgrind Memcheck error (exit 99)!
        if black_box(secret[0]) == 0x42 {
            let _ = write_stdout_all(b"canary-branch-taken\n");
        }

        0
    }

    fn run_ctgrind_audit() -> i32 {
        // 1. subtle primitives: ct_eq, ct_select, ct_cmov_bytes, ct_lookup
        let s1 = [0xA5u8; 32];
        let s2 = [0xA5u8; 32];
        let s3 = [0x5Au8; 32];
        valgrind_make_mem_undefined(&s1);
        valgrind_make_mem_undefined(&s2);
        valgrind_make_mem_undefined(&s3);
        let c_eq = ct_eq(&s1, &s2);
        let c_ne = ct_eq(&s1, &s3);
        let mut dst = [0u8; 32];
        ct_cmov_bytes(&mut dst, &s1, c_eq);
        ct_cmov_bytes(&mut dst, &s3, c_ne);
        let idx_secret = (s1[0] & 0x0F) as usize;
        let table = [[0x11u8; 16]; 16];
        let picked = ct_lookup(&table, idx_secret);
        valgrind_make_mem_defined(&dst);
        valgrind_make_mem_defined(&picked);
        let _ = black_box((dst, picked));

        // 2. Poly1305 & ChaCha20 (soft, AVX2 >= 512B, and AVX-512 >= 1024B) & ChaCha20-Poly1305
        let cc_key = [0x13u8; 32];
        let cc_nonce = [0x24u8; 12];
        let mut cc_buf = [0x55u8; 1280];
        valgrind_make_mem_undefined(&cc_key);
        valgrind_make_mem_undefined(&cc_buf);
        chacha20_xor_in_place(&cc_key, 1, &cc_nonce, &mut cc_buf);
        let mut poly = Poly1305::new(&cc_key);
        poly.update(&cc_buf);
        let poly_tag = poly.finalize();
        let cc = ChaCha20Poly1305::new(&cc_key);
        let cc_tag = cc
            .encrypt_in_place_detached(&cc_nonce, b"ctgrind-aad", &mut cc_buf)
            .unwrap();
        valgrind_make_mem_defined(&poly_tag);
        valgrind_make_mem_defined(&cc_tag);
        valgrind_make_mem_defined(&cc_buf);
        let _ = black_box((poly_tag, cc_tag, cc_buf[0]));

        // 3. AES-256-GCM: portable bitsliced (`CpuFeatures::BASELINE`) AND hardware AES/VAES/PCLMULQDQ!
        let aes_key = [0x77u8; 32];
        let aes_nonce = [0x88u8; 12];
        for features in [CpuFeatures::BASELINE, CpuFeatures::cached()] {
            let mut pt = [0x99u8; 600];
            valgrind_make_mem_undefined(&aes_key);
            valgrind_make_mem_undefined(&pt);
            let gcm = Aes256Gcm::with_features(&aes_key, features);
            let tag = gcm
                .encrypt_in_place_detached(&aes_nonce, b"aad-ctgrind", &mut pt)
                .unwrap();
            valgrind_make_mem_defined(&tag);
            valgrind_make_mem_defined(&pt);
            let _ = black_box((tag, pt[0]));
        }

        // 4. X25519 scalar multiplication & Edwards-to-Montgomery `public_key()` with tainted secret key
        let x_scalar = [0x3Au8; 32];
        let peer_pk = X25519SecretKey::from_bytes([0x5Cu8; 32]).public_key();
        valgrind_make_mem_undefined(&x_scalar);
        let x_raw = carbyne_crypto::x25519_raw(&x_scalar, peer_pk.as_bytes());
        let x_sk_tainted = X25519SecretKey::from_bytes(x_scalar);
        let x_pk_tainted = x_sk_tainted.public_key();
        valgrind_make_mem_defined(&x_raw);
        valgrind_make_mem_defined(x_pk_tainted.as_bytes());
        let _ = black_box((x_raw[0], x_pk_tainted.as_bytes()[0]));

        // 5. Ed25519 signing with tainted 32-byte seed & tainted message
        let ed_seed = [0x61u8; 32];
        let ed_msg = [0x44u8; 64];
        valgrind_make_mem_undefined(&ed_seed);
        valgrind_make_mem_undefined(&ed_msg);
        let ed_sk = Ed25519SigningKey::from_bytes(&ed_seed);
        let ed_sig = ed_sk.sign(&ed_msg);
        valgrind_make_mem_defined(ed_sig.as_bytes());
        let _ = black_box(ed_sig.as_bytes()[0]);

        // 6. ML-KEM-768 decapsulation (both matching AND tampered ciphertext) with tainted dk!
        //    Note: `ek` and `ct` are public; the secret parts of `dk` (`s`, `z`) are tainted!
        let (dk768, ek768) = MlKem768::from_seed(&[0x12u8; 32], &[0x34u8; 32]);
        let mut rng = SecureRng::from_seed(Seed::from_u64(0xC760_0001));
        let (ct_ok, _ss_ok) = ek768.encapsulate(&mut rng);
        let mut ct_bad_bytes = *ct_ok.as_bytes();
        ct_bad_bytes[0] ^= 0xFF;
        let ct_bad = MlKem768Ciphertext::from_bytes(&ct_bad_bytes).unwrap();
        // Taint the secret polynomial vector `s` (first 1152 bytes) and implicit-reject seed `z` (last 32 bytes).
        let dk_bytes = dk768.expose_bytes();
        valgrind_make_mem_undefined(&dk_bytes[..1152]);
        valgrind_make_mem_undefined(&dk_bytes[dk_bytes.len() - 32..]);
        let ss1 = dk768.decapsulate(&ct_ok);
        let ss2 = dk768.decapsulate(&ct_bad);
        valgrind_make_mem_defined(ss1.as_bytes());
        valgrind_make_mem_defined(ss2.as_bytes());
        valgrind_make_mem_defined(dk_bytes);
        let _ = black_box((ss1.as_bytes()[0], ss2.as_bytes()[0]));

        // 7. ML-KEM-768 encapsulation with tainted 32-byte secret coin `m`!
        let m_coin = [0x7Eu8; 32];
        valgrind_make_mem_undefined(&m_coin);
        let (ct_enc, ss_enc) = ek768.encapsulate_deterministic(&m_coin);
        valgrind_make_mem_defined(ct_enc.as_bytes());
        valgrind_make_mem_defined(ss_enc.as_bytes());
        let _ = black_box((ct_enc.as_bytes()[0], ss_enc.as_bytes()[0]));

        // 8. ML-DSA-65 candidate signing evaluation (`__audit_mldsa65_ct_candidate`) with the ENTIRE
        //    3,904-byte secret key tail (`s1 || s2 || t0`) and `y_seed` tainted!
        let (sk65, _) = MlDsa65::from_seed(&[0x59u8; 32]);
        let mut sk65_tail = [0u8; MlDsa65::SK_LEN - 128];
        sk65_tail.copy_from_slice(&sk65.expose_bytes()[128..]);
        let y_seed = [0xA3u8; 64];
        let c_tilde = [0x3Cu8; 48];
        let mut z_packed = [0u8; 5 * 640];
        valgrind_make_mem_undefined(&sk65_tail);
        valgrind_make_mem_undefined(&y_seed);

        let cand_choice = carbyne_crypto::mldsa::__audit_mldsa65_ct_candidate(
            &sk65_tail,
            &c_tilde,
            &y_seed,
            &mut z_packed,
        );

        let cand_u8 = cand_choice.unwrap_u8();
        valgrind_make_mem_defined(core::slice::from_ref(&cand_u8));
        valgrind_make_mem_defined(&z_packed);
        valgrind_make_mem_defined(&sk65_tail);
        let _ = black_box((cand_u8, z_packed[0]));

        // 9. Keyed MACs & KDFs (`HmacSha256`, `HkdfSha256`, `Blake2b::new_keyed`, `blake3_keyed`) with tainted keys!
        let mac_key = [0x9Bu8; 32];
        valgrind_make_mem_undefined(&mac_key);
        let mut hmac = HmacSha256::new(&mac_key);
        hmac.update(b"ctgrind-hmac-msg");
        let hmac_tag = hmac.finalize();
        let hkdf = HkdfSha256::extract(Some(&mac_key), &mac_key);
        let mut okm = [0u8; 48];
        hkdf.expand(b"ctgrind-hkdf", &mut okm).unwrap();
        let mut b2_keyed = Blake2b::new_keyed(&mac_key, 32).unwrap();
        b2_keyed.update(b"ctgrind-b2");
        let mut b2_tag = [0u8; 32];
        b2_keyed.finalize_into(&mut b2_tag);
        let b3_tag = carbyne_crypto::blake3_keyed(&mac_key, b"ctgrind-b3");
        valgrind_make_mem_defined(&hmac_tag);
        valgrind_make_mem_defined(&okm);
        valgrind_make_mem_defined(&b2_tag);
        valgrind_make_mem_defined(&b3_tag);
        let _ = black_box((hmac_tag[0], okm[0], b2_tag[0], b3_tag[0]));

        // 10. ECDSA-P256 & ECDSA-P384 candidate signing + P-256/P-384 ECDHE with tainted private scalars & nonces!
        {
            let mut rng_ec = SecureRng::from_seed(Seed::from_u64(0xEC00_C761));
            let peer256 = P256SecretKey::generate(&mut rng_ec).public_key();
            let peer384 = P384SecretKey::generate(&mut rng_ec).public_key();

            let sk256_bytes = [0x42u8; 32];
            let dig256 = [0x19u8; 32];
            let k256_bytes = [0x73u8; 32];
            let ecdh256 = P256SecretKey::from_bytes(&sk256_bytes).unwrap();
            valgrind_make_mem_undefined(&sk256_bytes);
            valgrind_make_mem_undefined(&k256_bytes);
            let (ok256, rs256) =
                carbyne_crypto::p256::__audit_p256_sign_ct(&sk256_bytes, &dig256, &k256_bytes);
            let ok256_u8 = ok256.unwrap_u8();
            valgrind_make_mem_defined(core::slice::from_ref(&ok256_u8));
            valgrind_make_mem_defined(&rs256);

            let ecdh256_ptr = (&raw const ecdh256).cast::<u8>();
            // SAFETY: `P256SecretKey` is 32 bytes (`[u64; 4]`) on the stack; marking it undefined tests branchless ECDH.
            #[allow(unsafe_code)]
            let ecdh256_raw = unsafe { core::slice::from_raw_parts(ecdh256_ptr, 32) };
            valgrind_make_mem_undefined(ecdh256_raw);
            let (dh256_ok, dh256_ss) = ecdh256.diffie_hellman_ct(&peer256);
            let dh256_u8 = dh256_ok.unwrap_u8();
            valgrind_make_mem_defined(core::slice::from_ref(&dh256_u8));
            valgrind_make_mem_defined(dh256_ss.expose_secret());
            valgrind_make_mem_defined(ecdh256_raw);
            let _ = black_box((ok256_u8, rs256[0], dh256_u8, dh256_ss.expose_secret()[0]));

            let sk384_bytes = [0x37u8; 48];
            let dig384 = [0x5Au8; 48];
            let k384_bytes = [0x6Cu8; 48];
            let ecdh384 = P384SecretKey::from_bytes(&sk384_bytes).unwrap();
            valgrind_make_mem_undefined(&sk384_bytes);
            valgrind_make_mem_undefined(&k384_bytes);
            let (ok384, rs384) =
                carbyne_crypto::p384::__audit_p384_sign_ct(&sk384_bytes, &dig384, &k384_bytes);
            let ok384_u8 = ok384.unwrap_u8();
            valgrind_make_mem_defined(core::slice::from_ref(&ok384_u8));
            valgrind_make_mem_defined(&rs384);

            let ecdh384_ptr = (&raw const ecdh384).cast::<u8>();
            // SAFETY: `P384SecretKey` is 48 bytes (`[u64; 6]`) on the stack; marking it undefined tests branchless ECDH.
            #[allow(unsafe_code)]
            let ecdh384_raw = unsafe { core::slice::from_raw_parts(ecdh384_ptr, 48) };
            valgrind_make_mem_undefined(ecdh384_raw);
            let (dh384_ok, dh384_ss) = ecdh384.diffie_hellman_ct(&peer384);
            let dh384_u8 = dh384_ok.unwrap_u8();
            valgrind_make_mem_defined(core::slice::from_ref(&dh384_u8));
            valgrind_make_mem_defined(dh384_ss.expose_secret());
            valgrind_make_mem_defined(ecdh384_raw);
            let _ = black_box((ok384_u8, rs384[0], dh384_u8, dh384_ss.expose_secret()[0]));
        }

        // 11. SecureRng output, rekeying, and forking under a tainted key
        {
            let rng_key = [0x5Eu8; 32];
            valgrind_make_mem_undefined(&rng_key);
            let mut rng = SecureRng::from_seed(Seed::from_bytes(rng_key));
            let mut out = [0u8; 100];
            rng.fork().fill_bytes(&mut out);
            valgrind_make_mem_defined(&out);
            let _ = black_box(out[0]);
        }

        let _ = write_stdout_all(b"ctgrind ok\n");
        0
    }

    // =============================================================================
    // Gate 4: Dudect Statistical Timing Audit (Welch's t-test)
    // =============================================================================

    /// Online Welford mean/variance accumulator in `f64`.
    struct WelchClass {
        n: f64,
        mean: f64,
        m2: f64,
    }

    impl WelchClass {
        const fn new() -> Self {
            Self {
                n: 0.0,
                mean: 0.0,
                m2: 0.0,
            }
        }

        fn push(&mut self, x: f64) {
            self.n += 1.0;
            let delta = x - self.mean;
            self.mean += delta / self.n;
            let delta2 = x - self.mean;
            self.m2 += delta * delta2;
        }

        fn variance(&self) -> f64 {
            if self.n < 2.0 {
                0.0
            } else {
                self.m2 / (self.n - 1.0)
            }
        }
    }

    fn welch_t(a: &WelchClass, b: &WelchClass) -> f64 {
        let denom = carbyne_math::libm::sqrt(a.variance() / a.n + b.variance() / b.n);
        if denom == 0.0 {
            0.0
        } else {
            (a.mean - b.mean) / denom
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[inline]
    #[allow(unsafe_code)]
    fn drain_before_measure() {
        // SAFETY: `mfence` is baseline SSE2 on x86_64; drains `prepare` stores before timing starts.
        unsafe {
            core::arch::x86_64::_mm_mfence();
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    #[inline]
    fn drain_before_measure() {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(target_arch = "x86_64")]
    #[inline]
    #[allow(unsafe_code)]
    fn read_ticks() -> u64 {
        // SAFETY: `lfence` (baseline SSE2) serializes prior instructions before reading `TSC`.
        unsafe { core::arch::x86_64::_mm_lfence() };
        // SAFETY: `rdtsc` is a baseline x86_64 instruction.
        let t = unsafe { core::arch::x86_64::_rdtsc() };
        // SAFETY: `lfence` prevents subsequent instructions from speculating before `rdtsc`.
        unsafe { core::arch::x86_64::_mm_lfence() };
        t
    }

    #[cfg(not(target_arch = "x86_64"))]
    #[inline]
    fn read_ticks() -> u64 {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let t = monotonic_nanos().unwrap_or(0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        t
    }

    /// Cache-line-aligned wrapper to prevent false sharing between adjacent Dudect state fields.
    #[repr(align(64))]
    struct CacheAligned<T>(T);

    fn write_u64_dec(mut v: u64) {
        let mut buf = [0u8; 24];
        let mut pos = buf.len();
        if v == 0 {
            pos -= 1;
            buf[pos] = b'0';
        } else {
            while v > 0 {
                pos -= 1;
                #[allow(clippy::cast_possible_truncation)]
                {
                    buf[pos] = b'0' + (v % 10) as u8;
                }

                v /= 10;
            }
        }

        let _ = write_stdout_all(&buf[pos..]);
    }

    fn report_dudect(name: &[u8], t_abs: f64) -> bool {
        // Print `dudect <name> |t|=<int>.<2dec> PASS/FAIL`
        let _ = write_stdout_all(b"dudect ");
        let _ = write_stdout_all(name);
        let _ = write_stdout_all(b" |t|=");
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let hundredths = (t_abs * 100.0) as u64;
        write_u64_dec(hundredths / 100);
        let _ = write_stdout_all(b".");
        let frac = hundredths % 100;
        if frac < 10 {
            let _ = write_stdout_all(b"0");
        }

        write_u64_dec(frac);
        // Standard Dudect conservative threshold for 10k-50k samples: |t| < 4.5 (or < 10.0 on noisy VM).
        let pass = t_abs < 4.5;
        let _ = write_stdout_all(if pass { b" PASS\n" } else { b" WARN\n" });
        pass
    }

    fn run_dudect_check<S, P, M>(
        name: &[u8],
        samples: usize,
        rng: &mut SecureRng,
        state: &mut S,
        mut prepare: P,
        mut measure: M,
    ) -> bool
    where
        P: FnMut(bool, &mut S, &mut SecureRng),
        M: FnMut(&mut S),
    {
        // Untimed warmup so I-cache, BTB, and CPU P-state settle before estimating the outlier cutoff.
        for _ in 0..128 {
            let cls = (rng.next_u64() & 1) != 0;
            prepare(cls, state, rng);
            let s = black_box(&mut *state);
            measure(s);
        }

        // Estimate 90th-percentile latency cutoff to crop OS scheduler / IRQ outliers.
        let mut warmup_times = [0u64; 512];
        for slot in &mut warmup_times {
            let cls = (rng.next_u64() & 1) != 0;
            prepare(cls, state, rng);
            let s = black_box(&mut *state);
            drain_before_measure();
            let t0 = read_ticks();
            measure(s);
            let t1 = read_ticks();
            *slot = t1.wrapping_sub(t0);
        }

        carbyne_math::algo::pdqsort(&mut warmup_times);
        let cutoff = warmup_times[460]
            .saturating_mul(2)
            .max(warmup_times[256].saturating_mul(3));

        let mut c0 = WelchClass::new();
        let mut c1 = WelchClass::new();
        for _ in 0..samples {
            let cls = (rng.next_u64() & 1) != 0;
            prepare(cls, state, rng);
            let s = black_box(&mut *state);
            drain_before_measure();
            let t0 = read_ticks();
            measure(s);
            let t1 = read_ticks();
            let dt = t1.wrapping_sub(t0);

            if dt <= cutoff {
                #[allow(clippy::cast_precision_loss)]
                let x = dt as f64;
                if cls {
                    c1.push(x);
                } else {
                    c0.push(x);
                }
            }
        }

        let t = welch_t(&c0, &c1).abs();
        report_dudect(name, t)
    }

    fn run_dudect_suite() -> i32 {
        let mut rng = SecureRng::from_seed(Seed::from_u64(0xD0DE_C701));
        let mut all_ok = true;

        // 1. ct_eq: identical 32B vs differs-at-byte-0 32B (written into one fixed slot)
        {
            let a = CacheAligned([0xAAu8; 32]);
            let b_same = [0xAAu8; 32];
            let mut b_diff0 = [0xAAu8; 32];
            b_diff0[0] = 0x00;
            let mut rhs = CacheAligned([0u8; 32]);

            all_ok &= run_dudect_check(
                b"ct_eq_32B",
                40_000,
                &mut rng,
                &mut rhs,
                |cls, slot, _| {
                    slot.0 = if cls { b_same } else { b_diff0 };
                },
                |slot| {
                    let _ = black_box(ct_eq(black_box(&a.0), black_box(&slot.0)));
                },
            );
        }

        // 2. X25519: all-zero scalar vs all-ones scalar
        {
            let peer = X25519SecretKey::from_bytes([0x55u8; 32]).public_key();
            let mut sk = CacheAligned(X25519SecretKey::from_bytes([0x00u8; 32]));
            all_ok &= run_dudect_check(
                b"x25519",
                4_000,
                &mut rng,
                &mut sk,
                |cls, slot, _| {
                    let raw = if cls { [0x00u8; 32] } else { [0xFFu8; 32] };
                    slot.0 = X25519SecretKey::from_bytes(raw);
                },
                |slot| {
                    let _ = black_box(slot.0.diffie_hellman(black_box(&peer)));
                },
            );
        }

        // 3. Ed25519::sign: zero seed vs all-ones seed
        {
            let mut sk = CacheAligned(Ed25519SigningKey::from_bytes(&[0x00u8; 32]));
            all_ok &= run_dudect_check(
                b"ed25519_sign",
                4_000,
                &mut rng,
                &mut sk,
                |cls, slot, _| {
                    let seed = if cls { [0x00u8; 32] } else { [0xFFu8; 32] };
                    slot.0 = Ed25519SigningKey::from_bytes(&seed);
                },
                |slot| {
                    let _ = black_box(slot.0.sign(black_box(b"dudect-ed25519-msg")));
                },
            );
        }

        // 4. AES-256-GCM (HW + portable soft): zero key/pt vs 0xFF key / 0xA5 pt
        {
            let mut state = (
                CacheAligned(Aes256Gcm::new(&[0u8; 32])),
                CacheAligned([0u8; 256]),
            );

            all_ok &= run_dudect_check(
                b"aes256_gcm_hw",
                20_000,
                &mut rng,
                &mut state,
                |cls, (g, buf), _| {
                    let key = if cls { [0u8; 32] } else { [0xFFu8; 32] };
                    g.0 = Aes256Gcm::new(&key);
                    buf.0.fill(if cls { 0u8 } else { 0xA5u8 });
                },
                |(g, buf)| {
                    let _ =
                        black_box(g.0.encrypt_in_place_detached(&[0x11u8; 12], b"aad", &mut buf.0));
                },
            );
        }

        {
            let mut state = (
                CacheAligned(Aes256Gcm::with_features(&[0u8; 32], CpuFeatures::BASELINE)),
                CacheAligned([0u8; 64]),
            );

            all_ok &= run_dudect_check(
                b"aes256_gcm_soft",
                6_000,
                &mut rng,
                &mut state,
                |cls, (g, buf), _| {
                    let key = if cls { [0u8; 32] } else { [0xFFu8; 32] };
                    g.0 = Aes256Gcm::with_features(&key, CpuFeatures::BASELINE);
                    buf.0.fill(if cls { 0u8 } else { 0xA5u8 });
                },
                |(g, buf)| {
                    let _ =
                        black_box(g.0.encrypt_in_place_detached(&[0x11u8; 12], b"aad", &mut buf.0));
                },
            );
        }

        // 5. ChaCha20-Poly1305: zero key/pt vs 0xFF key / 0x5A pt
        {
            let mut state = (
                CacheAligned(ChaCha20Poly1305::new(&[0u8; 32])),
                CacheAligned([0u8; 512]),
            );

            all_ok &= run_dudect_check(
                b"chacha20_poly1305",
                20_000,
                &mut rng,
                &mut state,
                |cls, (c, buf), _| {
                    let key = if cls { [0u8; 32] } else { [0xFFu8; 32] };
                    c.0 = ChaCha20Poly1305::new(&key);
                    buf.0.fill(if cls { 0u8 } else { 0x5Au8 });
                },
                |(c, buf)| {
                    let _ =
                        black_box(c.0.encrypt_in_place_detached(&[0x22u8; 12], b"aad", &mut buf.0));
                },
            );
        }

        // 6. ML-KEM-768 decapsulate: valid ciphertext vs tampered ciphertext (implicit rejection)
        {
            let (dk768, ek768) = MlKem768::from_seed(&[0x12u8; 32], &[0x34u8; 32]);
            let (ct_valid, _) = ek768.encapsulate(&mut rng);
            let ct_valid_b = *ct_valid.as_bytes();
            let mut ct_bad_b = ct_valid_b;
            ct_bad_b[0] ^= 0xFF;
            let mut ct = CacheAligned(ct_valid);

            all_ok &= run_dudect_check(
                b"mlkem768_decaps_valid_vs_reject",
                4_000,
                &mut rng,
                &mut ct,
                |cls, slot, _| {
                    let raw = if cls { &ct_valid_b } else { &ct_bad_b };
                    slot.0 = MlKem768Ciphertext::from_bytes(raw).unwrap();
                },
                |slot| {
                    let _ = black_box(dk768.decapsulate(black_box(&slot.0)));
                },
            );
        }

        // 7. AEAD tag verification: mismatch at byte 0 vs mismatch at byte 15
        {
            let gcm_hw0 = Aes256Gcm::new(&[0u8; 32]);
            let mut gcm_ct = [0x42u8; 256];
            let gcm_tag = gcm_hw0
                .encrypt_in_place_detached(&[0x11u8; 12], b"aad", &mut gcm_ct)
                .unwrap();
            let mut gcm_bad0 = gcm_tag;
            gcm_bad0[0] ^= 0x01;
            let mut gcm_bad15 = gcm_tag;
            gcm_bad15[15] ^= 0x80;
            let mut state = (CacheAligned(gcm_bad0), CacheAligned(gcm_ct));

            all_ok &= run_dudect_check(
                b"aes256_gcm_tag_verify_pos0_vs_pos15",
                10_000,
                &mut rng,
                &mut state,
                |cls, (tag, work), _| {
                    tag.0 = if cls { gcm_bad0 } else { gcm_bad15 };
                    work.0.copy_from_slice(&gcm_ct);
                },
                |(tag, work)| {
                    let _ = black_box(gcm_hw0.decrypt_in_place_detached(
                        &[0x11u8; 12],
                        b"aad",
                        &mut work.0,
                        &tag.0,
                    ));
                },
            );
        }

        {
            let cc0 = ChaCha20Poly1305::new(&[0u8; 32]);
            let mut cc_ct = [0x24u8; 256];
            let cc_valid_tag = cc0
                .encrypt_in_place_detached(&[0x22u8; 12], b"aad", &mut cc_ct)
                .unwrap();
            let mut cc_bad0 = cc_valid_tag;
            cc_bad0[0] ^= 0x01;
            let mut cc_bad15 = cc_valid_tag;
            cc_bad15[15] ^= 0x80;
            let mut state = (CacheAligned(cc_bad0), CacheAligned(cc_ct));

            all_ok &= run_dudect_check(
                b"chacha20_poly1305_tag_pos0_vs_pos15",
                10_000,
                &mut rng,
                &mut state,
                |cls, (tag, work), _| {
                    tag.0 = if cls { cc_bad0 } else { cc_bad15 };
                    work.0.copy_from_slice(&cc_ct);
                },
                |(tag, work)| {
                    let _ = black_box(cc0.decrypt_in_place_detached(
                        &[0x22u8; 12],
                        b"aad",
                        &mut work.0,
                        &tag.0,
                    ));
                },
            );
        }

        // 10. ECDSA-P256 candidate signing: low-weight scalar/nonce (`0x01..`) vs high-weight (`0x7F..`)
        {
            let mut state = (CacheAligned([0x01u8; 32]), CacheAligned([0x01u8; 32]));
            let dig = [0x42u8; 32];
            all_ok &= run_dudect_check(
                b"ecdsa_p256_sign",
                2_500,
                &mut rng,
                &mut state,
                |cls, (sk_slot, k_slot), _| {
                    sk_slot.0 = if cls { [0x01u8; 32] } else { [0x7Fu8; 32] };
                    k_slot.0 = if cls { [0x02u8; 32] } else { [0x7Eu8; 32] };
                },
                |(sk_slot, k_slot)| {
                    let _ = black_box(carbyne_crypto::p256::__audit_p256_sign_ct(
                        black_box(&sk_slot.0),
                        black_box(&dig),
                        black_box(&k_slot.0),
                    ));
                },
            );
        }

        let _ = write_stdout_all(if all_ok {
            b"dudect ok\n"
        } else {
            b"dudect failed\n"
        });

        i32::from(!all_ok)
    }

    fn run_zeroize_check() -> i32 {
        let mut buf = [0xABu8; 64];
        carbyne_audit_zeroize_64(&mut buf);
        if !buf.iter().all(|&b| b == 0) {
            return 1;
        }

        carbyne_audit_secret_drop_32(SecretBytes::new([0xCDu8; 32]));
        carbyne_audit_secure_rng_drop(SecureRng::from_seed(Seed::from_bytes([0xCDu8; 32])));
        let mut ec_sk = EcdsaP256SigningKey::from_bytes(&[0x42u8; 32]).unwrap();
        carbyne_audit_ecdsa_p256_zeroize(&mut ec_sk);
        let _ = write_stdout_all(b"zeroize ok\n");
        0
    }

    // =============================================================================
    // Gate 2: Binary Stdin/Stdout Differential Oracle
    // =============================================================================

    fn read_exact_stdin(dst: &mut [u8]) -> bool {
        let mut got = 0usize;
        while got < dst.len() {
            match read_fd(Fd::STDIN, &mut dst[got..]) {
                Ok(0) | Err(_) => return false,
                Ok(n) => got += n,
            }
        }

        true
    }

    fn read_u32_le(src: &[u8], off: &mut usize) -> Option<usize> {
        let slice = src.get(*off..*off + 4)?;
        *off += 4;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize)
    }

    fn write_reply(status: u8, payload: &[u8]) {
        let mut hdr = [0u8; 5];
        hdr[0] = status;
        #[allow(clippy::cast_possible_truncation)]
        let len_le = (payload.len() as u32).to_le_bytes();
        hdr[1..5].copy_from_slice(&len_le);
        let _ = write_stdout_all(&hdr);
        if !payload.is_empty() {
            let _ = write_stdout_all(payload);
        }
    }

    fn run_oracle(args: &ProcessArgs) -> i32 {
        let mut map = MemoryMap::new(16 * 1024 * 1024, args).unwrap();
        let mut arena = map.arena();
        let in_buf: &mut [u8] = arena.alloc_zeroed::<u8>(256 * 1024).unwrap();
        let out_buf: &mut [u8] = arena.alloc_zeroed::<u8>(256 * 1024).unwrap();
        let mut scratch: Scratch<'_> = arena
            .carve_scratch(8 * 1024 * 1024, Align::CACHE_LINE)
            .unwrap();

        loop {
            let mut hdr = [0u8; 5];
            if !read_exact_stdin(&mut hdr) {
                return 0;
            }

            let op = hdr[0];
            let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            if len > in_buf.len() || !read_exact_stdin(&mut in_buf[..len]) {
                write_reply(1, b"bad-req");
                return 2;
            }

            let req = &in_buf[..len];
            handle_op(op, req, out_buf, &mut scratch);
        }
    }

    fn handle_op(op: u8, req: &[u8], out: &mut [u8], scratch: &mut Scratch<'_>) {
        let mut off = 0usize;
        match op {
            1 => {
                // SHA-256 (dual-ISA check: HW == SW!)
                let mut h_hw = Sha256::new();
                h_hw.update(req);
                let d_hw = h_hw.finalize();
                let mut h_sw = Sha256::with_features(CpuFeatures::BASELINE);
                h_sw.update(req);
                let d_sw = h_sw.finalize();

                if d_hw != d_sw {
                    write_reply(2, b"sha256-isa-mismatch");
                    return;
                }

                write_reply(0, &d_hw);
            }
            2 => {
                let mut h = Sha384::new();
                h.update(req);
                write_reply(0, &h.finalize());
            }
            3 => {
                let mut h = Sha512::new();
                h.update(req);
                write_reply(0, &h.finalize());
            }
            4 => {
                let mut h = Sha3_256::new();
                h.update(req);
                write_reply(0, &h.finalize());
            }
            5 => {
                let mut h = Sha3_512::new();
                h.update(req);
                write_reply(0, &h.finalize());
            }
            6 => {
                let out_len = read_u32_le(req, &mut off).unwrap();
                let mut xof = Shake128::new();
                xof.update(&req[off..]);
                xof.finalize_xof().squeeze(&mut out[..out_len]);
                write_reply(0, &out[..out_len]);
            }
            7 => {
                let out_len = read_u32_le(req, &mut off).unwrap();
                let mut xof = Shake256::new();
                xof.update(&req[off..]);
                xof.finalize_xof().squeeze(&mut out[..out_len]);
                write_reply(0, &out[..out_len]);
            }
            8 => {
                let out_len = req[0] as usize;
                let key_len = req[1] as usize;
                let key = &req[2..2 + key_len];
                let data = &req[2 + key_len..];
                let mut h = Blake2b::new_keyed(key, out_len).unwrap();
                h.update(data);
                h.finalize_into(&mut out[..out_len]);
                write_reply(0, &out[..out_len]);
            }
            9 => {
                // BLAKE3 (dual-ISA check: AVX2 == scalar!)
                let mode = req[0];
                let (d_hw, d_sw) = match mode {
                    0 => {
                        let mut h1 = Blake3::new();
                        h1.update(&req[1..]);
                        let mut h2 = Blake3::with_features(CpuFeatures::BASELINE);
                        h2.update(&req[1..]);
                        (h1.finalize(), h2.finalize())
                    }
                    1 => {
                        let key: &[u8; 32] = req[1..33].try_into().unwrap();
                        let mut h = Blake3::new_keyed(key);
                        h.update(&req[33..]);
                        let d = h.finalize();
                        (d, d)
                    }
                    _ => {
                        let clen = req[1] as usize;
                        let ctx = core::str::from_utf8(&req[2..2 + clen]).unwrap();
                        let mut h = Blake3::new_derive_key(ctx);
                        h.update(&req[2 + clen..]);
                        let d = h.finalize();
                        (d, d)
                    }
                };

                if d_hw != d_sw {
                    write_reply(2, b"blake3-isa-mismatch");
                    return;
                }

                write_reply(0, &d_hw);
            }
            10 => {
                let klen = read_u32_le(req, &mut off).unwrap();
                let key = &req[off..off + klen];
                off += klen;
                let mut mac = HmacSha256::new(key);
                mac.update(&req[off..]);
                write_reply(0, &mac.finalize());
            }
            11 => {
                let out_len = read_u32_le(req, &mut off).unwrap();
                let slen = read_u32_le(req, &mut off).unwrap();
                let salt = &req[off..off + slen];
                off += slen;
                let ilen = read_u32_le(req, &mut off).unwrap();
                let ikm = &req[off..off + ilen];
                off += ilen;
                let info = &req[off..];
                let salt_opt = if salt.is_empty() { None } else { Some(salt) };
                HkdfSha256::derive(salt_opt, ikm, info, &mut out[..out_len]).unwrap();
                write_reply(0, &out[..out_len]);
            }
            12 => {
                #[allow(clippy::cast_possible_truncation)]
                let t_cost = read_u32_le(req, &mut off).unwrap() as u32;
                #[allow(clippy::cast_possible_truncation)]
                let m_cost = read_u32_le(req, &mut off).unwrap() as u32;
                #[allow(clippy::cast_possible_truncation)]
                let p_cost = read_u32_le(req, &mut off).unwrap() as u32;
                let out_len = read_u32_le(req, &mut off).unwrap();
                let plen = read_u32_le(req, &mut off).unwrap();
                let pwd = &req[off..off + plen];
                off += plen;
                let salt = &req[off..];

                #[allow(clippy::cast_possible_truncation)]
                let params = Argon2Params {
                    variant: Argon2Variant::Argon2id,
                    t_cost,
                    m_cost_kib: m_cost,
                    lanes: p_cost,
                    tag_len: out_len as u32,
                };

                argon2id_in(scratch, params, pwd, salt, &mut out[..out_len]).unwrap();
                write_reply(0, &out[..out_len]);
            }
            13 => {
                // ChaCha20-Poly1305 (dual-ISA check: AVX-512/AVX2 == portable BASELINE!)
                let key: &[u8; 32] = req[0..32].try_into().unwrap();
                let nonce: &[u8; 12] = req[32..44].try_into().unwrap();
                off = 44;
                let aad_len = read_u32_le(req, &mut off).unwrap();
                let aad = &req[off..off + aad_len];
                off += aad_len;
                let pt = &req[off..];
                out[..pt.len()].copy_from_slice(pt);
                let cc = ChaCha20Poly1305::new(key);
                let tag = cc
                    .encrypt_in_place_detached(nonce, aad, &mut out[..pt.len()])
                    .unwrap();
                let mut scope = scratch.scope();
                let sw_buf = scope.alloc_copied(pt.len(), 0u8).unwrap();
                sw_buf.copy_from_slice(pt);
                let cc_sw = ChaCha20Poly1305::with_features(key, CpuFeatures::BASELINE);
                let tag_sw = cc_sw.encrypt_in_place_detached(nonce, aad, sw_buf).unwrap();

                if tag != tag_sw || sw_buf != &out[..pt.len()] {
                    write_reply(2, b"chacha20poly1305-isa-mismatch");
                    return;
                }

                out[pt.len()..pt.len() + 16].copy_from_slice(&tag);
                write_reply(0, &out[..pt.len() + 16]);
            }
            14 => {
                // AES-256-GCM (dual-ISA check: AES-NI/PCLMULQDQ == portable bitsliced!)
                let key: &[u8; 32] = req[0..32].try_into().unwrap();
                off = 32;
                let iv_len = read_u32_le(req, &mut off).unwrap();
                let iv = &req[off..off + iv_len];
                off += iv_len;
                let aad_len = read_u32_le(req, &mut off).unwrap();
                let aad = &req[off..off + aad_len];
                off += aad_len;
                let pt = &req[off..];
                out[..pt.len()].copy_from_slice(pt);
                let g_hw = Aes256Gcm::new(key);
                let tag_hw = g_hw
                    .encrypt_in_place_detached_var_nonce(iv, aad, &mut out[..pt.len()])
                    .unwrap();
                // Compare against portable software path on every single differential call!
                let mut scope = scratch.scope();
                let sw_buf = scope.alloc_copied(pt.len(), 0u8).unwrap();
                sw_buf.copy_from_slice(pt);
                let g_sw = Aes256Gcm::with_features(key, CpuFeatures::BASELINE);
                let tag_sw = g_sw
                    .encrypt_in_place_detached_var_nonce(iv, aad, sw_buf)
                    .unwrap();

                if tag_hw != tag_sw || sw_buf != &out[..pt.len()] {
                    write_reply(2, b"aes256gcm-isa-mismatch");
                    return;
                }

                out[pt.len()..pt.len() + 16].copy_from_slice(&tag_hw);
                write_reply(0, &out[..pt.len() + 16]);
            }
            15 => {
                // AES-128-GCM (dual-ISA check!)
                let key: &[u8; 16] = req[0..16].try_into().unwrap();
                off = 16;
                let iv_len = read_u32_le(req, &mut off).unwrap();
                let iv = &req[off..off + iv_len];
                off += iv_len;
                let aad_len = read_u32_le(req, &mut off).unwrap();
                let aad = &req[off..off + aad_len];
                off += aad_len;
                let pt = &req[off..];
                out[..pt.len()].copy_from_slice(pt);
                let g_hw = Aes128Gcm::new(key);
                let tag_hw = g_hw
                    .encrypt_in_place_detached_var_nonce(iv, aad, &mut out[..pt.len()])
                    .unwrap();
                let mut scope = scratch.scope();
                let sw_buf = scope.alloc_copied(pt.len(), 0u8).unwrap();
                sw_buf.copy_from_slice(pt);
                let g_sw = Aes128Gcm::with_features(key, CpuFeatures::BASELINE);
                let tag_sw = g_sw
                    .encrypt_in_place_detached_var_nonce(iv, aad, sw_buf)
                    .unwrap();

                if tag_hw != tag_sw || sw_buf != &out[..pt.len()] {
                    write_reply(2, b"aes128gcm-isa-mismatch");
                    return;
                }

                out[pt.len()..pt.len() + 16].copy_from_slice(&tag_hw);
                write_reply(0, &out[..pt.len() + 16]);
            }
            16 => {
                // X25519
                let scalar: [u8; 32] = req[0..32].try_into().unwrap();
                let peer: [u8; 32] = req[32..64].try_into().unwrap();
                let sk = X25519SecretKey::from_bytes(scalar);

                match sk.diffie_hellman(&X25519PublicKey::from_bytes(peer)) {
                    Ok(ss) => write_reply(0, ss.as_bytes()),
                    Err(_) => write_reply(1, b"low-order"),
                }
            }
            17 => {
                // Ed25519 sign + verify
                let seed: &[u8; 32] = req[0..32].try_into().unwrap();
                let msg = &req[32..];
                let sk = Ed25519SigningKey::from_bytes(seed);
                let vk = sk.verifying_key();
                let sig = sk.sign(msg);
                vk.verify_strict(msg, &sig).unwrap();
                out[..32].copy_from_slice(vk.as_bytes());
                out[32..96].copy_from_slice(sig.as_bytes());
                write_reply(0, &out[..96]);
            }
            18 => {
                // ECDSA-P256 verify (external SPKI + DER sig)
                let spki_len = read_u32_le(req, &mut off).unwrap();
                let spki = &req[off..off + spki_len];
                off += spki_len;
                let sig_len = read_u32_le(req, &mut off).unwrap();
                let sig = &req[off..off + sig_len];
                off += sig_len;
                let msg = &req[off..];
                let ok = EcdsaP256VerifyingKey::from_spki_der(spki)
                    .and_then(|vk| vk.verify_der_sha256(msg, sig))
                    .is_ok();
                write_reply(u8::from(!ok), &[]);
            }
            19 => {
                // RSA verify (low nibble: 0 = PKCS1v15, 1 = PSS; high nibble: 0 = SHA256, 1 = SHA384, 2 = SHA512)
                let mode = req[0];
                let pad = mode & 0x0F;
                let hash = match (mode >> 4) & 0x0F {
                    1 => RsaHash::Sha384,
                    2 => RsaHash::Sha512,
                    _ => RsaHash::Sha256,
                };

                off = 1;
                let spki_len = read_u32_le(req, &mut off).unwrap();
                let spki = &req[off..off + spki_len];
                off += spki_len;
                let sig_len = read_u32_le(req, &mut off).unwrap();
                let sig = &req[off..off + sig_len];
                off += sig_len;
                let msg = &req[off..];
                let ok = RsaPublicKey::from_spki_der(spki)
                    .and_then(|pk| {
                        if pad == 0 {
                            pk.verify_pkcs1v15(hash, msg, sig)
                        } else {
                            pk.verify_pss(hash, msg, sig)
                        }
                    })
                    .is_ok();
                write_reply(u8::from(!ok), &[]);
            }
            20 => {
                // ML-KEM deterministic keygen + encaps + decaps
                let variant = req[0];
                let d: &[u8; 32] = req[1..33].try_into().unwrap();
                let z: &[u8; 32] = req[33..65].try_into().unwrap();
                let m: &[u8; 32] = req[65..97].try_into().unwrap();

                match variant {
                    0 => {
                        let (dk, ek) = MlKem512::from_seed(d, z);
                        let (ct, ss) = ek.encapsulate_deterministic(m);
                        let ss2 = dk.decapsulate(&ct);

                        if ss.as_bytes() != ss2.as_bytes() {
                            write_reply(2, b"mlkem512-self");
                            return;
                        }

                        let ek_b = ek.as_bytes();
                        let ct_b = ct.as_bytes();
                        out[..ek_b.len()].copy_from_slice(ek_b);
                        out[ek_b.len()..ek_b.len() + ct_b.len()].copy_from_slice(ct_b);
                        out[ek_b.len() + ct_b.len()..ek_b.len() + ct_b.len() + 32]
                            .copy_from_slice(ss.as_bytes());
                        write_reply(0, &out[..ek_b.len() + ct_b.len() + 32]);
                    }
                    1 => {
                        let (dk, ek) = MlKem768::from_seed(d, z);
                        let (ct, ss) = ek.encapsulate_deterministic(m);
                        let ss2 = dk.decapsulate(&ct);

                        if ss.as_bytes() != ss2.as_bytes() {
                            write_reply(2, b"mlkem768-self");
                            return;
                        }

                        let ek_b = ek.as_bytes();
                        let ct_b = ct.as_bytes();
                        out[..ek_b.len()].copy_from_slice(ek_b);
                        out[ek_b.len()..ek_b.len() + ct_b.len()].copy_from_slice(ct_b);
                        out[ek_b.len() + ct_b.len()..ek_b.len() + ct_b.len() + 32]
                            .copy_from_slice(ss.as_bytes());
                        write_reply(0, &out[..ek_b.len() + ct_b.len() + 32]);
                    }
                    _ => {
                        let (dk, ek) = MlKem1024::from_seed(d, z);
                        let (ct, ss) = ek.encapsulate_deterministic(m);
                        let ss2 = dk.decapsulate(&ct);

                        if ss.as_bytes() != ss2.as_bytes() {
                            write_reply(2, b"mlkem1024-self");
                            return;
                        }

                        let ek_b = ek.as_bytes();
                        let ct_b = ct.as_bytes();
                        out[..ek_b.len()].copy_from_slice(ek_b);
                        out[ek_b.len()..ek_b.len() + ct_b.len()].copy_from_slice(ct_b);
                        out[ek_b.len() + ct_b.len()..ek_b.len() + ct_b.len() + 32]
                            .copy_from_slice(ss.as_bytes());
                        write_reply(0, &out[..ek_b.len() + ct_b.len() + 32]);
                    }
                }
            }
            21 => {
                // ML-KEM decapsulate external ciphertext (cross-impl OpenSSL/Go -> carbyne)
                let variant = req[0];
                let d: &[u8; 32] = req[1..33].try_into().unwrap();
                let z: &[u8; 32] = req[33..65].try_into().unwrap();
                let ct_bytes = &req[65..];

                let ss = match variant {
                    0 => MlKem512::from_seed(d, z)
                        .0
                        .decapsulate(&MlKem512Ciphertext::from_bytes(ct_bytes).unwrap()),
                    1 => MlKem768::from_seed(d, z)
                        .0
                        .decapsulate(&MlKem768Ciphertext::from_bytes(ct_bytes).unwrap()),
                    _ => MlKem1024::from_seed(d, z)
                        .0
                        .decapsulate(&MlKem1024Ciphertext::from_bytes(ct_bytes).unwrap()),
                };

                write_reply(0, ss.as_bytes());
            }
            22 => {
                // ML-DSA keygen + sign
                let variant = req[0];
                let seed: &[u8; 32] = req[1..33].try_into().unwrap();
                let rnd: &[u8; 32] = req[33..65].try_into().unwrap();
                off = 65;
                let ctx_len = read_u32_le(req, &mut off).unwrap();
                let ctx = &req[off..off + ctx_len];
                off += ctx_len;
                let msg = &req[off..];

                match variant {
                    0 => {
                        let (sk, pk) = MlDsa44::from_seed(seed);
                        let sig = sk.sign_in_with_rnd(scratch, msg, ctx, rnd).unwrap();
                        pk.verify_with_context(msg, ctx, &sig).unwrap();
                        let pk_b = pk.as_bytes();
                        let sig_b = sig.as_bytes();
                        out[..pk_b.len()].copy_from_slice(pk_b);
                        out[pk_b.len()..pk_b.len() + sig_b.len()].copy_from_slice(sig_b);
                        write_reply(0, &out[..pk_b.len() + sig_b.len()]);
                    }
                    1 => {
                        let (sk, pk) = MlDsa65::from_seed(seed);
                        let sig = sk.sign_in_with_rnd(scratch, msg, ctx, rnd).unwrap();
                        pk.verify_with_context(msg, ctx, &sig).unwrap();
                        let pk_b = pk.as_bytes();
                        let sig_b = sig.as_bytes();
                        out[..pk_b.len()].copy_from_slice(pk_b);
                        out[pk_b.len()..pk_b.len() + sig_b.len()].copy_from_slice(sig_b);
                        write_reply(0, &out[..pk_b.len() + sig_b.len()]);
                    }
                    _ => {
                        let (sk, pk) = MlDsa87::from_seed(seed);
                        let sig = sk.sign_in_with_rnd(scratch, msg, ctx, rnd).unwrap();
                        pk.verify_with_context(msg, ctx, &sig).unwrap();
                        let pk_b = pk.as_bytes();
                        let sig_b = sig.as_bytes();
                        out[..pk_b.len()].copy_from_slice(pk_b);
                        out[pk_b.len()..pk_b.len() + sig_b.len()].copy_from_slice(sig_b);
                        write_reply(0, &out[..pk_b.len() + sig_b.len()]);
                    }
                }
            }
            23 => {
                // ML-DSA verify external PK + sig (cross-impl OpenSSL -> carbyne)
                let variant = req[0];
                off = 1;
                let pk_len = read_u32_le(req, &mut off).unwrap();
                let pk_b = &req[off..off + pk_len];
                off += pk_len;
                let sig_len = read_u32_le(req, &mut off).unwrap();
                let sig_b = &req[off..off + sig_len];
                off += sig_len;
                let ctx_len = read_u32_le(req, &mut off).unwrap();
                let ctx = &req[off..off + ctx_len];
                off += ctx_len;
                let msg = &req[off..];

                let ok = match variant {
                    0 => MlDsa44VerifyingKey::from_bytes(pk_b)
                        .and_then(|pk| {
                            let sig = MlDsa44Signature::from_bytes(sig_b)?;
                            pk.verify_with_context(msg, ctx, &sig)
                        })
                        .is_ok(),
                    1 => MlDsa65VerifyingKey::from_bytes(pk_b)
                        .and_then(|pk| {
                            let sig = MlDsa65Signature::from_bytes(sig_b)?;
                            pk.verify_with_context(msg, ctx, &sig)
                        })
                        .is_ok(),
                    _ => MlDsa87VerifyingKey::from_bytes(pk_b)
                        .and_then(|pk| {
                            let sig = MlDsa87Signature::from_bytes(sig_b)?;
                            pk.verify_with_context(msg, ctx, &sig)
                        })
                        .is_ok(),
                };

                write_reply(u8::from(!ok), &[]);
            }
            24 => {
                // X25519MLKEM768 (RFC 10024, 0x11EC): keygen from 96B seeds -> 1216B PK,
                // or if 96B seeds + 1120B CT -> decapsulate -> 64B SS.
                let d: &[u8; 32] = req[0..32].try_into().unwrap();
                let z: &[u8; 32] = req[32..64].try_into().unwrap();
                let x: &[u8; 32] = req[64..96].try_into().unwrap();
                let (sk, pk) = X25519MlKem768::from_seeds(d, z, x);

                if req.len() == 96 {
                    let wire_pk = pk.to_bytes();
                    write_reply(0, &wire_pk);
                } else {
                    let ct = X25519MlKem768Ciphertext::from_bytes(&req[96..]).unwrap();
                    let ss = sk.decapsulate(&ct).unwrap();
                    write_reply(0, ss.as_bytes());
                }
            }
            25 => {
                // X25519MLKEM768 encapsulate to external 1216B wire PK (req = 8B rng_seed || 1216B pk)
                let seed = u64::from_le_bytes(req[0..8].try_into().unwrap());
                let mut rng = SecureRng::from_seed(Seed::from_u64(seed));
                let pk = X25519MlKem768PublicKey::from_bytes(&req[8..]).unwrap();
                let (ct, ss) = pk.encapsulate(&mut rng).unwrap();
                let ct_b = ct.to_bytes();
                out[..ct_b.len()].copy_from_slice(&ct_b);
                out[ct_b.len()..ct_b.len() + 64].copy_from_slice(ss.as_bytes());
                write_reply(0, &out[..ct_b.len() + 64]);
            }
            26 => {
                // Parse X.509 SPKI DER for Ed25519 (0) or ML-DSA-44/65/87 (1/2/3) -> raw key bytes.
                let alg = req[0];
                let spki = &req[1..];
                match alg {
                    0 => match Ed25519VerifyingKey::from_spki_der(spki) {
                        Ok(vk) => write_reply(0, vk.as_bytes()),
                        Err(_) => write_reply(1, &[]),
                    },
                    1 => match MlDsa44VerifyingKey::from_spki_der(spki) {
                        Ok(vk) => write_reply(0, vk.as_bytes()),
                        Err(_) => write_reply(1, &[]),
                    },
                    2 => match MlDsa65VerifyingKey::from_spki_der(spki) {
                        Ok(vk) => write_reply(0, vk.as_bytes()),
                        Err(_) => write_reply(1, &[]),
                    },
                    _ => match MlDsa87VerifyingKey::from_spki_der(spki) {
                        Ok(vk) => write_reply(0, vk.as_bytes()),
                        Err(_) => write_reply(1, &[]),
                    },
                }
            }
            27 => {
                // ECDSA-P384 SPKI + DER SHA-384 verify (req = spki_len || spki || sig_len || sig || msg)
                let spki_len = read_u32_le(req, &mut off).unwrap();
                let spki = &req[off..off + spki_len];
                off += spki_len;
                let sig_len = read_u32_le(req, &mut off).unwrap();
                let sig = &req[off..off + sig_len];
                off += sig_len;
                let msg = &req[off..];
                let ok = EcdsaP384VerifyingKey::from_spki_der(spki)
                    .and_then(|vk| vk.verify_der_sha384(msg, sig))
                    .is_ok();
                write_reply(u8::from(!ok), &[]);
            }
            28 => {
                // ECDSA-P256 + ECDHE P-256 (req = 32B sk || 65B peer_sec1 || 8B rng_seed || msg)
                // Returns: u32 spki_len || spki || 65B my_sec1 || 32B ecdh_shared || u32 der_sig_len || der_sig
                let sk_b: &[u8; 32] = req[0..32].try_into().unwrap();
                let peer_b = &req[32..97];
                let seed = u64::from_le_bytes(req[97..105].try_into().unwrap());
                let msg = &req[105..];
                let sk = EcdsaP256SigningKey::from_bytes(sk_b).unwrap();
                let dh_sk = P256SecretKey::from_bytes(sk_b).unwrap();
                let peer_pk = P256PublicKey::from_sec1_uncompressed(peer_b).unwrap();
                let shared = dh_sk.diffie_hellman(&peer_pk).unwrap();
                let mut rng = SecureRng::from_seed(Seed::from_u64(seed));
                let sig = sk.sign(msg, &mut rng);
                let (der_sig, der_len) = sig.to_der_bytes();
                let mut spki_raw = [MaybeUninit::<u8>::uninit(); 160];
                let mut spki_bb = ByteBuf::from_uninit_slice(&mut spki_raw);
                sk.verifying_key().write_spki_der(&mut spki_bb).unwrap();
                let spki = spki_bb.as_bytes();
                let my_sec1 = sk.verifying_key().to_sec1_uncompressed();
                let mut pos = 0usize;
                #[allow(clippy::cast_possible_truncation)]
                out[pos..pos + 4].copy_from_slice(&(spki.len() as u32).to_le_bytes());
                pos += 4;
                out[pos..pos + spki.len()].copy_from_slice(spki);
                pos += spki.len();
                out[pos..pos + 65].copy_from_slice(&my_sec1);
                pos += 65;
                out[pos..pos + 32].copy_from_slice(shared.expose_secret());
                pos += 32;
                #[allow(clippy::cast_possible_truncation)]
                out[pos..pos + 4].copy_from_slice(&(der_len as u32).to_le_bytes());
                pos += 4;
                out[pos..pos + der_len].copy_from_slice(&der_sig[..der_len]);
                pos += der_len;
                write_reply(0, &out[..pos]);
            }
            30 => {
                // ECDSA-P384 + ECDHE P-384 (req = 48B sk || 97B peer_sec1 || 8B rng_seed || msg)
                // Returns: u32 spki_len || spki || 97B my_sec1 || 48B ecdh_shared || u32 der_sig_len || der_sig
                let sk_b: &[u8; 48] = req[0..48].try_into().unwrap();
                let peer_b = &req[48..145];
                let seed = u64::from_le_bytes(req[145..153].try_into().unwrap());
                let msg = &req[153..];
                let sk = EcdsaP384SigningKey::from_bytes(sk_b).unwrap();
                let dh_sk = P384SecretKey::from_bytes(sk_b).unwrap();
                let peer_pk = P384PublicKey::from_sec1_uncompressed(peer_b).unwrap();
                let shared = dh_sk.diffie_hellman(&peer_pk).unwrap();
                let mut rng = SecureRng::from_seed(Seed::from_u64(seed));
                let sig = sk.sign(msg, &mut rng);
                let (der_sig, der_len) = sig.to_der_bytes();
                let mut spki_raw = [MaybeUninit::<u8>::uninit(); 192];
                let mut spki_bb = ByteBuf::from_uninit_slice(&mut spki_raw);
                sk.verifying_key().write_spki_der(&mut spki_bb).unwrap();
                let spki = spki_bb.as_bytes();
                let my_sec1 = sk.verifying_key().to_sec1_uncompressed();
                let mut pos = 0usize;
                #[allow(clippy::cast_possible_truncation)]
                out[pos..pos + 4].copy_from_slice(&(spki.len() as u32).to_le_bytes());
                pos += 4;
                out[pos..pos + spki.len()].copy_from_slice(spki);
                pos += spki.len();
                out[pos..pos + 97].copy_from_slice(&my_sec1);
                pos += 97;
                out[pos..pos + 48].copy_from_slice(shared.expose_secret());
                pos += 48;
                #[allow(clippy::cast_possible_truncation)]
                out[pos..pos + 4].copy_from_slice(&(der_len as u32).to_le_bytes());
                pos += 4;
                out[pos..pos + der_len].copy_from_slice(&der_sig[..der_len]);
                pos += der_len;
                write_reply(0, &out[..pos]);
            }
            29 => {
                // XChaCha20-Poly1305 (req = 32B key || 24B nonce || u32 aad_len || aad || pt)
                // Returns 32B HChaCha20 subkey || ct || 16B tag (and verifies roundtrip decrypt!).
                let key: &[u8; 32] = req[0..32].try_into().unwrap();
                let nonce: &[u8; 24] = req[32..56].try_into().unwrap();
                let n16: &[u8; 16] = req[32..48].try_into().unwrap();
                off = 56;
                let aad_len = read_u32_le(req, &mut off).unwrap();
                let aad = &req[off..off + aad_len];
                off += aad_len;
                let pt = &req[off..];
                let subkey = hchacha20(key, n16);
                out[..32].copy_from_slice(&subkey);
                out[32..32 + pt.len()].copy_from_slice(pt);
                let xcc = XChaCha20Poly1305::new(key);
                let tag = xcc
                    .encrypt_in_place_detached(nonce, aad, &mut out[32..32 + pt.len()])
                    .unwrap();
                let mut scope = scratch.scope();
                let dec_chk = scope.alloc_copied(pt.len(), 0u8).unwrap();
                dec_chk.copy_from_slice(&out[32..32 + pt.len()]);
                xcc.decrypt_in_place_detached(nonce, aad, dec_chk, &tag)
                    .unwrap();

                if dec_chk != pt {
                    write_reply(2, b"xchacha20-roundtrip");
                    return;
                }

                out[32 + pt.len()..48 + pt.len()].copy_from_slice(&tag);
                write_reply(0, &out[..48 + pt.len()]);
            }
            _ => write_reply(1, b"unknown-op"),
        }
    }

    fn run_dit_check() -> i32 {
        let supported = CpuFeatures::cached().has_arm_dit();
        let before = carbyne_crypto::is_dit_active();
        {
            let _outer = carbyne_crypto::DitGuard::enter();
            if supported && !carbyne_crypto::is_dit_active() {
                return 31;
            }
            {
                let _inner = carbyne_crypto::DitGuard::enter();
                if supported && !carbyne_crypto::is_dit_active() {
                    return 32;
                }
            }
            if supported && !carbyne_crypto::is_dit_active() {
                return 33;
            }
        }
        if carbyne_crypto::is_dit_active() != before {
            return 34;
        }
        #[cfg(all(target_arch = "aarch64", target_vendor = "apple"))]
        if !supported {
            return 35;
        }
        let _ = write_stdout_all(b"dit ok\n");
        0
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        // Keep audit anchors live against GC/LTO so `llvm-objdump` always finds them.
        let _ = black_box([
            carbyne_audit_ct_eq as *const () as usize,
            carbyne_audit_ct_select_u64 as *const () as usize,
            carbyne_audit_ct_cmov_32 as *const () as usize,
            carbyne_audit_ct_lookup_16 as *const () as usize,
            carbyne_audit_zeroize_64 as *const () as usize,
            carbyne_audit_secret_drop_32 as *const () as usize,
            carbyne_audit_secure_rng_drop as *const () as usize,
            carbyne_audit_ecdsa_p256_zeroize as *const () as usize,
            carbyne_audit_mlkem_poly as *const () as usize,
            carbyne_audit_mldsa_poly as *const () as usize,
            carbyne_audit_p256_sign as *const () as usize,
            carbyne_audit_p384_sign as *const () as usize,
            carbyne_audit_poly1305_mac as *const () as usize,
            carbyne_audit_x25519_dh as *const () as usize,
            carbyne_audit_rsa_verify as *const () as usize,
        ]);

        match args.arg(1) {
            Some(b"--oracle") => run_oracle(&args),
            Some(b"--ctgrind") => run_ctgrind_audit(),
            Some(b"--ctgrind-canary") => run_ctgrind_canary(),
            Some(b"--dudect") => run_dudect_suite(),
            Some(b"--zeroize") => run_zeroize_check(),
            Some(b"--dit") => run_dit_check(),
            _ => {
                let _ = write_stdout_all(
                    b"usage: crypto_oracle [--oracle|--ctgrind|--ctgrind-canary|--dudect|--zeroize|--dit]\n",
                );

                1
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    oracle_impl::run(args)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stderr_all(b"crypto_oracle requires linux or darwin\n");
    1
}

carbyne_sys::entry!(main);
