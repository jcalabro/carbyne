//! Freestanding live TLS 1.3 multi-oracle interop & Valgrind `ctgrind` constant-time audit driver.
//!
//! Invoked by `scripts/verify_tls.py` against OpenSSL 3.5.9, Go 1.27.3, Python 3.14.10, and Valgrind.

#![no_std]
#![no_main]
#![allow(
    clippy::too_many_lines,
    clippy::large_stack_arrays,
    clippy::future_not_send,
    clippy::similar_names,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod os_driver {
    use core::cell::{Cell, RefCell};
    use core::ffi::CStr;
    use core::fmt::Write;
    use core::hint::black_box;
    use core::mem::MaybeUninit;

    use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
    use carbyne_bytes::ByteBuf;
    use carbyne_collections::InlineVec;
    use carbyne_crypto::ed25519::Ed25519SigningKey;
    use carbyne_crypto::mldsa::{MlDsa44SigningKey, MlDsa65SigningKey, MlDsa87SigningKey};
    use carbyne_encoding::base64;
    use carbyne_io::{IoPool, IoPoolConfig, bind_tcp_listener, open_tcp_socket};
    use carbyne_net::{IpAddr, Ipv4Addr, SocketAddr};
    use carbyne_rand::{Rng, Seed};
    use carbyne_runtime::{OsReactor, OsReactorConfig, ShardConfig, TimerPrecision};
    use carbyne_sys::os::fs::{
        OpenFlags, ResolveMode, close as close_fd, open_at, read as read_fd, write as write_fd,
    };
    use carbyne_sys::{ProcessArgs, ShardId, write_stderr_all, write_stdout_all};
    use carbyne_time::{Clock, Duration, OsClock, UnixTimestamp};
    use carbyne_tls::key_schedule::{
        derive_early_secret, derive_psk_from_resumption_master, derive_resumption_binder_key,
    };
    use carbyne_tls::{
        ArenaTlsExt, CertBuilderParams, CertificateCompressionAlgorithm, CipherPolicy, CipherSuite,
        ClientConfig, ContentType, HandshakeInfo, KeyExchangePolicy, KeySchedule, NamedGroup,
        RecordCipher, RevocationPolicy, STATELESS_TICKET_WIRE_LEN, ServerConfig, ServerName,
        TicketKey, TicketKeyRing, TlsIdentity, TlsSessionCache, TlsSigningKey, TlsStream,
        TrafficKeyMaterial, TrustPolicy, TrustStore, build_cert_der, compute_finished_verify_data,
        next_traffic_secret, parse_pem_block, parse_private_key_pem, verify_finished_data,
    };

    // =============================================================================
    // Valgrind ctgrind client requests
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
                ".byte 0x48, 0x87, 0xdb",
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
        if black_box(secret[0]) == 0x42 {
            let _ = write_stdout_all(b"canary-branch-taken\n");
        }

        0
    }

    fn run_ctgrind_audit() -> i32 {
        for suite in [
            CipherSuite::TlsAes256GcmSha384,
            CipherSuite::TlsChaCha20Poly1305Sha256,
            CipherSuite::TlsAes128GcmSha256,
        ] {
            // 1. Taint shared secret & run full TLS 1.3 key schedule + Finished MAC + CT verify + KeyUpdate.
            let shared_secret = [0x3Cu8; 64];
            let th_len = suite.hash_len();
            let th1 = [0x11u8; 48];
            let th2 = [0x22u8; 48];
            valgrind_make_mem_undefined(&shared_secret);

            let (mut ks, hs) = KeySchedule::derive_handshake(suite, &shared_secret, &th1[..th_len]);
            let fin_ok =
                compute_finished_verify_data(suite, &hs.server_handshake_traffic, &th2[..th_len]);
            let mut fin_bad = [0u8; 48];
            fin_bad[..th_len].copy_from_slice(fin_ok.as_bytes());
            fin_bad[7] ^= 0x01;
            valgrind_make_mem_undefined(&fin_bad[..th_len]);

            // Constant-time Finished comparison must NOT branch on secret bytes.
            let eq1 = verify_finished_data(
                suite,
                &hs.server_handshake_traffic,
                &th2[..th_len],
                fin_ok.as_bytes(),
            );

            let eq2 = verify_finished_data(
                suite,
                &hs.server_handshake_traffic,
                &th2[..th_len],
                &fin_bad[..th_len],
            );

            let eq_u8 = u8::from(eq1) | (u8::from(eq2) << 1);
            valgrind_make_mem_defined(core::slice::from_ref(&eq_u8));
            let _ = black_box(eq_u8);

            let app = ks.derive_application(&th2[..th_len]);
            let res_master = ks.derive_resumption_master_secret(&th1[..th_len]);
            let app_next = next_traffic_secret(suite, &app.server_app_traffic);
            let mat = TrafficKeyMaterial::derive(suite, &app_next);

            // 2. PSK resumption schedule + binder verification + stateless STEK sealing under taint.
            let psk = derive_psk_from_resumption_master(suite, res_master.as_bytes(), &[0u8]);
            let early_psk = derive_early_secret(suite, Some(psk.as_bytes()));
            let binder_key = derive_resumption_binder_key(suite, &early_psk);
            let binder_ok = compute_finished_verify_data(suite, &binder_key, &th1[..th_len]);
            let mut binder_bad = [0u8; 48];
            binder_bad[..th_len].copy_from_slice(binder_ok.as_bytes());
            binder_bad[3] ^= 0x80;
            valgrind_make_mem_undefined(&binder_bad[..th_len]);

            let beq1 =
                verify_finished_data(suite, &binder_key, &th1[..th_len], binder_ok.as_bytes());
            let beq2 =
                verify_finished_data(suite, &binder_key, &th1[..th_len], &binder_bad[..th_len]);
            let beq_u8 = u8::from(beq1) | (u8::from(beq2) << 1);
            valgrind_make_mem_defined(core::slice::from_ref(&beq_u8));
            let _ = black_box(beq_u8);

            let stek_raw_key = [0xA5u8; 32];
            let stek_nonce_base = [0x5Au8; 12];
            let stek_name = [0x11u8; 16];
            valgrind_make_mem_undefined(&stek_raw_key);
            valgrind_make_mem_undefined(&stek_nonce_base);
            let ts = UnixTimestamp::from_secs(1_775_000_000);
            let mut stek_rng = Rng::from_seed(Seed::from_u64(0x57EC_0001));

            let mut stek_ring = TicketKeyRing::from_single_key(
                TicketKey::from_raw_parts(stek_name, &stek_raw_key, stek_nonce_base, ts),
                3600,
                43_200,
            );

            let mut wire_ticket = [0u8; STATELESS_TICKET_WIRE_LEN];
            let life = stek_ring
                .seal_ticket(
                    suite,
                    &psk,
                    ts,
                    0x1234_5678,
                    Some("localhost"),
                    true,
                    &mut stek_rng,
                    &mut wire_ticket,
                )
                .expect("seal ticket");
            // Declassify public wire ticket + verify round-trip STEK decryption.
            valgrind_make_mem_defined(&wire_ticket);
            valgrind_make_mem_defined(&stek_raw_key);
            valgrind_make_mem_defined(&stek_nonce_base);

            let verify_ring = TicketKeyRing::from_single_key(
                TicketKey::from_raw_parts(stek_name, &stek_raw_key, stek_nonce_base, ts),
                3600,
                43_200,
            );

            let opened = verify_ring
                .open_ticket(&wire_ticket, ts, Some("localhost"))
                .expect("open ticket");
            let _ = black_box((life, opened.suite));

            // 3. RecordCipher seal with tainted traffic keys AND tainted plaintext (zero secret branches!).
            let mut sealer = RecordCipher::new(&mat);
            let pt = [0x7Au8; 512];
            valgrind_make_mem_undefined(&pt);
            let mut wire = [0u8; 1024];
            let wlen = sealer
                .seal_record(ContentType::ApplicationData, &pt, &mut wire)
                .expect("seal");
            // Ciphertext and tag become public on the wire; verify round-trip open with declassified key.
            valgrind_make_mem_defined(&wire[..wlen]);
            valgrind_make_mem_defined(mat.key.expose_secret());
            valgrind_make_mem_defined(mat.iv.expose_secret());
            let mut opener = RecordCipher::new(&mat);
            let hdr: [u8; 5] = wire[..5].try_into().expect("hdr");
            let (ct, plen) = opener
                .open_record_in_place(&hdr, &mut wire[5..wlen])
                .expect("open");
            valgrind_make_mem_defined(&pt);
            valgrind_make_mem_defined(&shared_secret);
            let _ = black_box((ct, plen, wire[5]));
        }

        let _ = write_stdout_all(b"tls ctgrind ok\n");
        0
    }

    // =============================================================================
    // Raw Linux file I/O & PEM helpers (no_std, zero libc)
    // =============================================================================

    fn read_file_bytes(path: &[u8], out: &mut [u8]) -> Result<usize, ()> {
        let mut cbuf = [0u8; 512];
        if path.len() >= cbuf.len() {
            return Err(());
        }

        cbuf[..path.len()].copy_from_slice(path);
        cbuf[path.len()] = 0;
        let cstr = CStr::from_bytes_until_nul(&cbuf).map_err(|_| ())?;
        let fd = open_at(None, cstr, OpenFlags::READ, ResolveMode::NONE, 0).map_err(|_| ())?;
        let mut total = 0usize;

        loop {
            if total >= out.len() {
                let _ = close_fd(fd);
                return Err(());
            }

            match read_fd(fd, &mut out[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => {
                    let _ = close_fd(fd);
                    return Err(());
                }
            }
        }

        let _ = close_fd(fd);
        Ok(total)
    }

    fn write_file_bytes(path: &[u8], data: &[u8]) -> Result<(), ()> {
        let mut cbuf = [0u8; 512];
        if path.len() >= cbuf.len() {
            return Err(());
        }

        cbuf[..path.len()].copy_from_slice(path);
        cbuf[path.len()] = 0;
        let cstr = CStr::from_bytes_until_nul(&cbuf).map_err(|_| ())?;
        let write_flags = OpenFlags::WRITE
            .union(OpenFlags::CREATE)
            .union(OpenFlags::TRUNCATE);
        let fd = open_at(None, cstr, write_flags, ResolveMode::NONE, 0o644).map_err(|_| ())?;
        let mut off = 0usize;
        let mut res = Ok(());
        while off < data.len() {
            match write_fd(fd, &data[off..]) {
                Ok(0) | Err(_) => {
                    res = Err(());
                    break;
                }
                Ok(n) => off += n,
            }
        }
        let _ = close_fd(fd);
        res
    }

    fn encode_pem_cert(der: &[u8], out: &mut ByteBuf<'_>) -> Result<(), ()> {
        let _ = out
            .put_slice(b"-----BEGIN CERTIFICATE-----\n")
            .map_err(|_| ())?;
        let mut b64_raw = [MaybeUninit::<u8>::uninit(); 16_384];
        let mut b64 = ByteBuf::from_uninit_slice(&mut b64_raw);
        let _ = base64::STANDARD.encode(der, &mut b64).map_err(|_| ())?;

        for chunk in b64.as_bytes().chunks(64) {
            let _ = out.put_slice(chunk).map_err(|_| ())?;
            out.put_u8(b'\n').map_err(|_| ())?;
        }

        let _ = out
            .put_slice(b"-----END CERTIFICATE-----\n")
            .map_err(|_| ())?;
        Ok(())
    }

    fn gen_key(alg: &[u8], seed: u64) -> Result<TlsSigningKey, ()> {
        let mut rng = Rng::from_seed(Seed::from_u64(seed));
        match alg {
            b"ed25519" => Ok(TlsSigningKey::Ed25519(Ed25519SigningKey::generate(
                &mut rng,
            ))),
            b"mldsa44" => Ok(TlsSigningKey::MlDsa44(
                MlDsa44SigningKey::generate(&mut rng).0,
            )),
            b"mldsa65" => Ok(TlsSigningKey::MlDsa65(
                MlDsa65SigningKey::generate(&mut rng).0,
            )),
            b"mldsa87" => Ok(TlsSigningKey::MlDsa87(
                MlDsa87SigningKey::generate(&mut rng).0,
            )),
            _ => Err(()),
        }
    }

    const fn parse_kex(s: &[u8]) -> KeyExchangePolicy {
        match s {
            b"cnsa20" => KeyExchangePolicy::Cnsa20,
            b"pqonly" => KeyExchangePolicy::PqOnly,
            b"x25519" => KeyExchangePolicy::X25519Only,
            b"p256" => KeyExchangePolicy::Secp256r1Only,
            b"p384" => KeyExchangePolicy::Secp384r1Only,
            _ => KeyExchangePolicy::PqFirst,
        }
    }

    const fn parse_cipher(s: &[u8]) -> CipherPolicy {
        match s {
            b"aes256" => CipherPolicy::Aes256Only,
            b"chacha20" => CipherPolicy::ChaCha20Only,
            b"aes128" => CipherPolicy::Aes128Only,
            _ => CipherPolicy::Default,
        }
    }

    const fn parse_cert_comp(s: &[u8]) -> &'static [CertificateCompressionAlgorithm] {
        const ZSTD_ONLY: [CertificateCompressionAlgorithm; 1] =
            [CertificateCompressionAlgorithm::Zstd];
        const ZLIB_ONLY: [CertificateCompressionAlgorithm; 1] =
            [CertificateCompressionAlgorithm::Zlib];
        match s {
            b"zstd" => &ZSTD_ONLY,
            b"zlib" => &ZLIB_ONLY,
            b"none" => &[],
            _ => &CertificateCompressionAlgorithm::DEFAULTS,
        }
    }

    fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
        let st = core::str::from_utf8(s).ok()?;
        st.parse::<u64>().ok()
    }

    fn parse_alpn_csv<'a>(csv: &'a str, out: &mut InlineVec<&'a str, 4>) {
        for part in csv.split(',') {
            if !part.is_empty() {
                let _ = out.try_push(part);
            }
        }
    }

    const fn format_group(g: NamedGroup) -> &'static str {
        match g {
            NamedGroup::X25519MlKem768 => "X25519MLKEM768",
            NamedGroup::MlKem1024 => "MLKEM1024",
            NamedGroup::X25519 => "X25519",
            NamedGroup::Secp256r1 => "secp256r1",
            NamedGroup::Secp384r1 => "secp384r1",
        }
    }

    const fn format_cipher(c: CipherSuite) -> &'static str {
        match c {
            CipherSuite::TlsAes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            CipherSuite::TlsChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
            CipherSuite::TlsAes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
        }
    }

    fn emit_handshake_line(info: &HandshakeInfo) {
        let mut raw = [MaybeUninit::<u8>::uninit(); 256];
        let mut buf = ByteBuf::from_uninit_slice(&mut raw);
        let alpn = info
            .alpn
            .as_ref()
            .map_or("none", carbyne_bytes::InlineStr::as_str);

        let _ = writeln!(
            buf,
            "HANDSHAKE group={} cipher={} alpn={} hrr={} auth={} resumed={} ocsp={}",
            format_group(info.named_group),
            format_cipher(info.cipher_suite),
            alpn,
            u8::from(info.used_hello_retry),
            u8::from(info.peer_authenticated),
            u8::from(info.resumed),
            u8::from(info.ocsp_stapled_verified),
        );

        let _ = write_stdout_all(buf.as_bytes());
    }

    fn load_pem_certs_into_arena<'a>(
        path: &[u8],
        arena: &mut carbyne_alloc::Arena<'a>,
    ) -> Result<InlineVec<&'a [u8], 8>, ()> {
        let mut pem_buf = [0u8; 65_536];
        let n = read_file_bytes(path, &mut pem_buf)?;
        let mut rest = &pem_buf[..n];
        let mut certs = InlineVec::new();
        let mut der_raw = [MaybeUninit::<u8>::uninit(); 16_384];

        while !rest.is_empty() {
            let mut der_buf = ByteBuf::from_uninit_slice(&mut der_raw);
            let Ok((dlen, next)) = parse_pem_block(rest, "CERTIFICATE", &mut der_buf) else {
                break;
            };

            let slot = arena.alloc_copied(dlen, 0u8).map_err(|_| ())?;
            slot.copy_from_slice(&der_buf.as_bytes()[..dlen]);
            let _ = certs.try_push(&*slot);
            rest = next;
        }

        if certs.is_empty() {
            return Err(());
        }

        Ok(certs)
    }

    fn mint_self_signed_chain<'a>(
        alg: &[u8],
        san_host: &str,
        now: UnixTimestamp,
        seed: u64,
        server_auth: bool,
        client_auth: bool,
        arena: &mut carbyne_alloc::Arena<'a>,
    ) -> Result<(&'a [u8], &'a [u8], &'a TlsSigningKey), ()> {
        let root_k = gen_key(alg, seed)?;
        let leaf_k = gen_key(alg, seed ^ 0x5555_AAAA)?;
        let mut rng = Rng::from_seed(Seed::from_u64(seed ^ 0x1234_5678));
        let nb = UnixTimestamp::from_secs(now.secs() - 3600);
        let na = UnixTimestamp::from_secs(now.secs() + 86_400 * 7);

        let mut root_raw = [MaybeUninit::<u8>::uninit(); 12_288];
        let mut root_buf = ByteBuf::from_uninit_slice(&mut root_raw);
        let rlen = build_cert_der(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "carbyne-interop-root-ca",
                issuer_cn: "carbyne-interop-root-ca",
                not_before: nb,
                not_after: na,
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
            &mut root_buf,
        )
        .map_err(|_| ())?;

        let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 12_288];
        let mut leaf_buf = ByteBuf::from_uninit_slice(&mut leaf_raw);
        let san_ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let llen = build_cert_der(
            &CertBuilderParams {
                serial: 2,
                subject_cn: san_host,
                issuer_cn: "carbyne-interop-root-ca",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth,
                client_auth,
                san_dns: &[san_host],
                san_ips: &san_ips,
            },
            &leaf_k,
            &root_k,
            &mut rng,
            &mut leaf_buf,
        )
        .map_err(|_| ())?;

        let root_slice = arena.alloc_copied(rlen, 0u8).map_err(|_| ())?;
        root_slice.copy_from_slice(&root_buf.as_bytes()[..rlen]);
        let leaf_slice = arena.alloc_copied(llen, 0u8).map_err(|_| ())?;
        leaf_slice.copy_from_slice(&leaf_buf.as_bytes()[..llen]);
        let leaf_k_ref = arena.alloc_val(leaf_k).map_err(|_| ())?;
        Ok((root_slice, leaf_slice, leaf_k_ref))
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        let mut argv = InlineVec::<&[u8], 32>::new();
        for a in args.args() {
            let _ = argv.try_push(a);
        }

        let slice = argv.as_slice();

        if slice.contains(&b"--ctgrind-canary".as_slice()) {
            return run_ctgrind_canary();
        }

        if slice.contains(&b"--ctgrind".as_slice()) {
            return run_ctgrind_audit();
        }

        let get_opt = |flag: &[u8]| -> Option<&[u8]> {
            let pos = slice.iter().position(|&x| x == flag)?;
            slice.get(pos + 1).copied()
        };

        let has_flag = |flag: &[u8]| -> bool { slice.contains(&flag) };

        let mut map = MemoryMap::with_config(
            8 * 1024 * 1024,
            MapConfig {
                guard: GuardPolicy::None,
                huge_pages: HugePagePolicy::None,
                ..MapConfig::for_page_size(args.page_size())
            },
        )
        .expect("map");
        let mut arena = map.arena();
        let clock = OsClock::from_args(args);
        let now = clock.unix_now();

        // Optional --mint-mtls <alg> <ca_pem_out> <leaf_pem_out> <seed>
        if let Some(alg) = get_opt(b"--mint-mtls") {
            let ca_out = get_opt(b"--ca-out").expect("ca-out");
            let leaf_out = get_opt(b"--leaf-out").expect("leaf-out");
            let seed = get_opt(b"--seed")
                .and_then(parse_u64_ascii)
                .unwrap_or(0xA11CE);

            let Ok((root_der, leaf_der, _)) = mint_self_signed_chain(
                alg,
                "client.carbyne.local",
                now,
                seed,
                false,
                true,
                &mut arena,
            ) else {
                return 2;
            };

            let mut pem_raw = [MaybeUninit::<u8>::uninit(); 24_576];
            let mut pem = ByteBuf::from_uninit_slice(&mut pem_raw);
            if encode_pem_cert(root_der, &mut pem).is_err()
                || write_file_bytes(ca_out, pem.as_bytes()).is_err()
            {
                return 3;
            }

            pem.clear();
            if encode_pem_cert(leaf_der, &mut pem).is_err()
                || write_file_bytes(leaf_out, pem.as_bytes()).is_err()
            {
                return 4;
            }

            return 0;
        }

        let kex = get_opt(b"--kex").map_or(KeyExchangePolicy::PqFirst, parse_kex);
        let ciphers = get_opt(b"--cipher").map_or(CipherPolicy::Default, parse_cipher);
        let mut alpn_list = InlineVec::<&str, 4>::new();
        if let Some(a) = get_opt(b"--alpn").and_then(|b| core::str::from_utf8(b).ok()) {
            parse_alpn_csv(a, &mut alpn_list);
        }

        let do_key_update = has_flag(b"--key-update");

        let pool_val = IoPool::new_in(&mut arena, IoPoolConfig::page_4k(16, 4096)).expect("pool");
        let pool: &IoPool<'_> = arena.alloc_val(pool_val).expect("pool ref");
        let mut shard_cfg = ShardConfig::new(ShardId::new(0), Seed::from_u64(0x147E_7150));
        shard_cfg.max_tasks = 8;
        shard_cfg.max_timers = 8;
        shard_cfg.max_inflight_io = 16;
        let mut reactor = OsReactor::new_in(
            &mut arena,
            clock,
            OsReactorConfig::new(shard_cfg, TimerPrecision::Precise),
        )
        .expect("uring");

        // -------------------------------------------------------------------------
        // Client Mode
        // -------------------------------------------------------------------------
        if let Some(addr_bytes) = get_opt(b"--client") {
            let addr_str = core::str::from_utf8(addr_bytes).expect("addr");
            let addr = SocketAddr::parse_str(addr_str).expect("sockaddr");
            let sni_str =
                core::str::from_utf8(get_opt(b"--sni").unwrap_or(b"localhost")).expect("sni");
            let sni = ServerName::parse(sni_str).expect("server name");
            let use_system_trust = has_flag(b"--system-trust");
            let trust_policy = if use_system_trust {
                TrustPolicy::System
            } else {
                let ca_path = get_opt(b"--ca").expect("--ca or --system-trust required");

                let Ok(ca_certs) = load_pem_certs_into_arena(ca_path, &mut arena) else {
                    let _ = write_stderr_all(b"failed to load --ca\n");
                    return 10;
                };

                let mut trust_val = TrustStore::new();
                for &c in ca_certs.as_slice() {
                    if trust_val.add_der(c).is_err() {
                        let _ = write_stderr_all(b"invalid CA cert\n");
                        return 11;
                    }
                }

                let trust: &_ = arena.alloc_val(trust_val).expect("trust");
                TrustPolicy::Custom(trust)
            };

            let do_resume = has_flag(b"--resume");
            let sess_cache_val = TlsSessionCache::new_in(&mut arena, 8).expect("sess_cache");
            let sess_cache: &_ = arena.alloc_val(RefCell::new(sess_cache_val)).expect("sc");

            let mut ccfg_val = ClientConfig::new(trust_policy)
                .with_kex(kex)
                .with_ciphers(ciphers)
                .with_alpn(alpn_list.as_slice());
            if has_flag(b"--require-ocsp") {
                ccfg_val =
                    ccfg_val.with_revocation_policy(RevocationPolicy::RequireValidOcspStaple);
            }

            if let Some(comp_opt) = get_opt(b"--cert-comp") {
                ccfg_val = ccfg_val.with_cert_compression(parse_cert_comp(comp_opt));
            }

            if do_resume {
                ccfg_val = ccfg_val
                    .with_session_cache(sess_cache)
                    .with_session_cache_port(addr.port());
            }

            if let Some(cert_path) = get_opt(b"--client-cert") {
                let key_alg = get_opt(b"--client-key-alg").unwrap_or(b"ed25519");
                let seed = get_opt(b"--client-seed")
                    .and_then(parse_u64_ascii)
                    .unwrap_or(0xA11CE);
                let Ok(certs) = load_pem_certs_into_arena(cert_path, &mut arena) else {
                    return 12;
                };

                let sk = if let Some(key_path) = get_opt(b"--client-key") {
                    let mut kbuf = [0u8; 32_768];
                    let Ok(klen) = read_file_bytes(key_path, &mut kbuf) else {
                        return 13;
                    };

                    let Ok(parsed) = parse_private_key_pem(&kbuf[..klen]) else {
                        return 13;
                    };

                    parsed
                } else {
                    let Ok(minted) = gen_key(key_alg, seed ^ 0x5555_AAAA) else {
                        return 13;
                    };

                    minted
                };

                let sk_ref: &_ = arena.alloc_val(sk).expect("sk");
                let mut precompress_scratch = arena
                    .carve_scratch(
                        TlsIdentity::PRECOMPRESS_SCRATCH_BYTES,
                        carbyne_alloc::Align::CACHE_LINE,
                    )
                    .expect("precompress scratch");
                let cid_val = TlsIdentity::new(certs.as_slice(), sk_ref)
                    .expect("cid")
                    .with_precompressed_using_scratch(&mut arena, &mut precompress_scratch)
                    .expect("precomp cid");
                let id: &_ = arena.alloc_val(cid_val).expect("id");
                ccfg_val = ccfg_val.with_client_identity(id);
            }

            let ccfg: &_ = arena.alloc_val(ccfg_val).expect("ccfg");
            let (tls_conn, tls_hs, tls_rx) = arena.carve_tls_workspace().expect("tls");
            let send_bytes = get_opt(b"--send-bytes")
                .and_then(parse_u64_ascii)
                .unwrap_or(32) as usize;
            let attempts = if do_resume { 2usize } else { 1usize };
            let exit_code: &_ = arena.alloc_val(Cell::new(1i32)).expect("rc");

            let ctx = reactor.ctx();
            let _ = ctx.spawn(async move {
                for attempt in 0..attempts {
                    let Ok(sock) = open_tcp_socket(addr.version()) else {
                        let _ = write_stderr_all(b"socket failed\n");
                        return;
                    };

                    let dl = ctx.deadline_in(Duration::from_secs_saturating(10));
                    if ctx.connect(&sock, addr, Some(dl)).await.is_err() {
                        let _ = write_stderr_all(b"connect failed\n");
                        let _ = ctx.close_raw(sock.into_raw(), None).await;
                        return;
                    }

                    let mut rng = Rng::from_seed(Seed::from_u64(
                        0xC11E_7150 ^ now.secs().cast_unsigned() ^ (attempt as u64),
                    ));

                    let mut tls = match TlsStream::connect(
                        ctx,
                        pool,
                        sock,
                        tls_conn,
                        tls_hs,
                        tls_rx,
                        ccfg,
                        &sni,
                        now,
                        &mut rng,
                        Some(dl),
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            let mut raw = [MaybeUninit::<u8>::uninit(); 128];
                            let mut buf = ByteBuf::from_uninit_slice(&mut raw);
                            let _ = writeln!(buf, "TLS_ERROR {e}");
                            let _ = write_stderr_all(buf.as_bytes());
                            exit_code.set(20);
                            return;
                        }
                    };

                    if let Some(info) = tls.handshake_info() {
                        emit_handshake_line(&info);
                        if do_resume && attempt == 1 && !info.resumed {
                            let _ = write_stderr_all(b"expected resumed=1 on second connection\n");
                            let (sock_back, _) = tls.into_inner();
                            let _ = ctx.close_raw(sock_back.into_raw(), None).await;
                            exit_code.set(30);
                            return;
                        }
                    }

                    // Write deterministic payload (chunked up to 1024B) + optional KeyUpdate, verify exact echo.
                    let mut tx = [0u8; 1024];
                    let mut rx = [0u8; 1024];
                    let mut rem = send_bytes;
                    let mut offset = 0usize;

                    while rem > 0 {
                        if do_key_update
                            && offset == 1024
                            && tls.key_update(ctx, pool, true, Some(dl)).await.is_err()
                        {
                            let _ = write_stderr_all(b"key_update failed\n");
                            exit_code.set(21);
                            return;
                        }

                        let take = rem.min(tx.len());
                        for (i, b) in tx[..take].iter_mut().enumerate() {
                            *b = b'A' + (((offset + i) % 26) as u8);
                        }

                        if tls
                            .write_all(ctx, pool, &tx[..take], Some(dl))
                            .await
                            .is_err()
                        {
                            let _ = write_stderr_all(b"write failed\n");
                            exit_code.set(22);
                            return;
                        }

                        let mut got = 0usize;
                        while got < take {
                            match tls.read_some(ctx, pool, &mut rx[got..take], Some(dl)).await {
                                Ok(0) => {
                                    let _ = write_stderr_all(b"unexpected eof\n");
                                    exit_code.set(23);
                                    return;
                                }
                                Ok(n) => got += n,
                                Err(_) => {
                                    let _ = write_stderr_all(b"read failed\n");
                                    exit_code.set(24);
                                    return;
                                }
                            }
                        }

                        if rx[..take] != tx[..take] {
                            let _ = write_stderr_all(b"echo mismatch\n");
                            exit_code.set(25);
                            return;
                        }

                        offset += take;
                        rem -= take;
                    }

                    if do_key_update && send_bytes <= 1024 {
                        if tls.key_update(ctx, pool, true, Some(dl)).await.is_err() {
                            exit_code.set(26);
                            return;
                        }

                        if tls
                            .write_all(ctx, pool, b"AFTER-KU", Some(dl))
                            .await
                            .is_err()
                        {
                            exit_code.set(27);
                            return;
                        }

                        let mut got = 0usize;
                        while got < 8 {
                            let Ok(n) = tls.read_some(ctx, pool, &mut rx[got..8], Some(dl)).await
                            else {
                                exit_code.set(28);
                                return;
                            };

                            if n == 0 {
                                exit_code.set(28);
                                return;
                            }

                            got += n;
                        }

                        if &rx[..8] != b"AFTER-KU" {
                            exit_code.set(29);
                            return;
                        }
                    }

                    let _ = tls.shutdown(ctx, pool, Some(dl)).await;
                    let (sock, _) = tls.into_inner();
                    let _ = ctx.close_raw(sock.into_raw(), None).await;
                }

                let _ = write_stdout_all(b"CLIENT_OK\n");
                exit_code.set(0);
            });

            let _ = reactor.run_until_done();
            return exit_code.get();
        }

        // -------------------------------------------------------------------------
        // Server Mode
        // -------------------------------------------------------------------------
        if let Some(addr_bytes) = get_opt(b"--server") {
            let addr_str = core::str::from_utf8(addr_bytes).expect("addr");
            let addr = SocketAddr::parse_str(addr_str).expect("sockaddr");
            let key_alg = get_opt(b"--key-alg").unwrap_or(b"ed25519");
            let san_host =
                core::str::from_utf8(get_opt(b"--san").unwrap_or(b"localhost")).expect("san");

            let mut id_val = if let (Some(cert_path), Some(key_path)) =
                (get_opt(b"--cert"), get_opt(b"--key"))
            {
                let Ok(certs) = load_pem_certs_into_arena(cert_path, &mut arena) else {
                    let _ = write_stderr_all(b"load --cert failed\n");
                    return 30;
                };

                let mut kbuf = [0u8; 32_768];
                let Ok(klen) = read_file_bytes(key_path, &mut kbuf) else {
                    let _ = write_stderr_all(b"load --key failed\n");
                    return 30;
                };

                let Ok(sk) = parse_private_key_pem(&kbuf[..klen]) else {
                    let _ = write_stderr_all(b"parse --key failed\n");
                    return 30;
                };

                let sk_ref: &_ = arena.alloc_val(sk).expect("srv_sk");
                TlsIdentity::new(certs.as_slice(), sk_ref).expect("srv_id")
            } else {
                let ca_out = get_opt(b"--ca-out").expect("--ca-out required");
                let Ok((root_der, leaf_der, leaf_k)) = mint_self_signed_chain(
                    key_alg,
                    san_host,
                    now,
                    0x5E77_0001,
                    true,
                    false,
                    &mut arena,
                ) else {
                    let _ = write_stderr_all(b"mint cert failed\n");
                    return 30;
                };

                let mut pem_raw = [MaybeUninit::<u8>::uninit(); 24_576];
                let mut pem = ByteBuf::from_uninit_slice(&mut pem_raw);
                if encode_pem_cert(root_der, &mut pem).is_err()
                    || write_file_bytes(ca_out, pem.as_bytes()).is_err()
                {
                    let _ = write_stderr_all(b"write ca-out failed\n");
                    return 31;
                }

                TlsIdentity::new(&[leaf_der], leaf_k).expect("srv_id")
            };

            if let Some(ocsp_path) = get_opt(b"--ocsp-staple") {
                let mut obuf = [0u8; 32_768];
                let Ok(olen) = read_file_bytes(ocsp_path, &mut obuf) else {
                    let _ = write_stderr_all(b"load --ocsp-staple failed\n");
                    return 31;
                };

                let oslice = arena.alloc_copied(olen, 0u8).expect("ocsp slice");
                oslice.copy_from_slice(&obuf[..olen]);
                id_val = id_val.with_ocsp_staple(oslice);
            }

            let mut precompress_scratch = arena
                .carve_scratch(
                    TlsIdentity::PRECOMPRESS_SCRATCH_BYTES,
                    carbyne_alloc::Align::CACHE_LINE,
                )
                .expect("precompress scratch");
            id_val = id_val
                .with_precompressed_using_scratch(&mut arena, &mut precompress_scratch)
                .expect("precompress srv_id");

            let srv_id: &_ = arena.alloc_val(id_val).expect("sid");
            let mut stek_rng =
                Rng::from_seed(Seed::from_u64(0x57EC_9999 ^ now.secs().cast_unsigned()));
            let stek_ring: &_ = arena
                .alloc_val(RefCell::new(TicketKeyRing::new(now, &mut stek_rng)))
                .expect("stek");
            let mut scfg_val = ServerConfig::new(srv_id)
                .with_kex(kex)
                .with_ciphers(ciphers)
                .with_alpn(alpn_list.as_slice())
                .with_ticket_keys(stek_ring);
            if let Some(comp_opt) = get_opt(b"--cert-comp") {
                scfg_val = scfg_val.with_cert_compression(parse_cert_comp(comp_opt));
            }

            if let Some(mtls_ca) = get_opt(b"--mtls-ca") {
                let Ok(ca_certs) = load_pem_certs_into_arena(mtls_ca, &mut arena) else {
                    let _ = write_stderr_all(b"load mtls-ca failed\n");
                    return 32;
                };

                let mut ctrust = TrustStore::new();
                for &c in ca_certs.as_slice() {
                    let _ = ctrust.add_der(c);
                }

                let ctrust_ref: &_ = arena.alloc_val(ctrust).expect("ctrust");
                scfg_val = scfg_val.with_client_auth(ctrust_ref);
            }

            let scfg: &_ = arena.alloc_val(scfg_val).expect("scfg");
            let (listener, bound) = bind_tcp_listener(addr, 16, true).expect("bind");
            let mut lraw = [MaybeUninit::<u8>::uninit(); 128];
            let mut lbuf = ByteBuf::from_uninit_slice(&mut lraw);
            let _ = writeln!(lbuf, "LISTEN {bound}");
            let _ = write_stdout_all(lbuf.as_bytes());

            let (tls_conn, tls_hs, tls_rx) = arena.carve_tls_workspace().expect("tls");
            let echo_limit = get_opt(b"--echo-bytes")
                .and_then(parse_u64_ascii)
                .map(|v| v as usize);
            let accept_count = get_opt(b"--accept-count")
                .and_then(parse_u64_ascii)
                .unwrap_or(1) as usize;
            let exit_code: &_ = arena.alloc_val(Cell::new(1i32)).expect("rc");

            let ctx = reactor.ctx();
            let _ = ctx.spawn(async move {
                for idx in 0..accept_count {
                    let dl = ctx.deadline_in(Duration::from_secs_saturating(15));
                    let Ok(conn) = ctx.accept(&listener, Some(dl)).await else {
                        let _ = write_stderr_all(b"accept failed\n");
                        return;
                    };

                    let mut rng = Rng::from_seed(Seed::from_u64(
                        0x5E77_7150 ^ now.secs().cast_unsigned() ^ (idx as u64),
                    ));

                    let mut tls = match TlsStream::accept(
                        ctx,
                        pool,
                        conn,
                        tls_conn,
                        tls_hs,
                        tls_rx,
                        scfg,
                        now,
                        &mut rng,
                        Some(dl),
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            let mut raw = [MaybeUninit::<u8>::uninit(); 128];
                            let mut buf = ByteBuf::from_uninit_slice(&mut raw);
                            let _ = writeln!(buf, "TLS_ERROR {e}");
                            let _ = write_stderr_all(buf.as_bytes());
                            exit_code.set(40);
                            return;
                        }
                    };

                    if let Some(info) = tls.handshake_info() {
                        emit_handshake_line(&info);
                    }

                    let mut buf = [0u8; 1024];
                    let mut ku_done = false;
                    let mut echoed = 0usize;

                    loop {
                        match tls.read_some(ctx, pool, &mut buf, Some(dl)).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if do_key_update && !ku_done {
                                    ku_done = true;
                                    let _ = tls.key_update(ctx, pool, true, Some(dl)).await;
                                }

                                if tls.write_all(ctx, pool, &buf[..n], Some(dl)).await.is_err() {
                                    exit_code.set(41);
                                    return;
                                }

                                echoed += n;
                                if echo_limit.is_some_and(|lim| echoed >= lim) {
                                    break;
                                }
                            }
                            Err(_) => {
                                exit_code.set(42);
                                return;
                            }
                        }
                    }

                    let _ = tls.shutdown(ctx, pool, Some(dl)).await;
                    let (sock, _) = tls.into_inner();
                    let _ = ctx.close_raw(sock.into_raw(), None).await;
                }

                let _ = ctx.close_raw(listener.into_raw(), None).await;
                let _ = write_stdout_all(b"SERVER_OK\n");
                exit_code.set(0);
            });

            let _ = reactor.run_until_done();
            return exit_code.get();
        }

        let _ =
            write_stderr_all(b"usage: tls_interop --client|--server|--ctgrind|--ctgrind-canary\n");
        2
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    os_driver::run(args)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stderr_all(b"tls_interop requires Linux or Darwin\n");
    1
}

carbyne_sys::entry!(main);
