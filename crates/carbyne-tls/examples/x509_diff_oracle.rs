//! Freestanding `#![no_std]` `#![no_main]` batch X.509 differential verification oracle.
//!
//! Reads length-prefixed `(now_unix, purpose, server_name, anchors[], chain[])` batches from
//! `stdin`, verifies every chain against both linear and hash-indexed [`TrustStore`], and writes
//! 1-byte status codes (`0` = `Ok`, `1..=28` = [`X509Error`]) to `stdout`.

#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_truncation
)]

#[cfg(target_os = "linux")]
mod linux_only {
    use core::mem::MaybeUninit;

    use carbyne_alloc::{Align, MemoryMap};
    use carbyne_bytes::ByteBuf;
    use carbyne_crypto::ed25519::Ed25519SigningKey;
    use carbyne_rand::{SecureRng, Seed};
    use carbyne_sys::os::fs::read as read_fd;
    use carbyne_sys::{Fd, ProcessArgs, invariant_eq, write_stderr_all, write_stdout_all};
    use carbyne_time::UnixTimestamp;
    use carbyne_tls::{
        CertBuilderParams, ServerName, TlsSigningKey, TrustStore, VerifyPurpose, X509Error,
        build_cert_der, verify_cert_chain,
    };

    const MAX_ANCHORS_PER_CASE: usize = 16;
    const MAX_CHAIN_PER_CASE: usize = 12;

    const fn error_code(res: Result<(), X509Error>) -> u8 {
        match res {
            Ok(()) => 0,
            Err(X509Error::Der(_)) => 1,
            Err(X509Error::InvalidVersion) => 2,
            Err(X509Error::AlgorithmMismatch) => 3,
            Err(X509Error::UnsupportedAlgorithm) => 4,
            Err(X509Error::InvalidTime) => 5,
            Err(X509Error::NotYetValid) => 6,
            Err(X509Error::Expired) => 7,
            Err(X509Error::InvalidExtension) => 8,
            Err(X509Error::DuplicateExtension) => 9,
            Err(X509Error::UnknownCriticalExtension) => 10,
            Err(X509Error::NotACa) => 11,
            Err(X509Error::PathLenExceeded) => 12,
            Err(X509Error::InvalidKeyUsage) => 13,
            Err(X509Error::InvalidExtendedKeyUsage) => 14,
            Err(X509Error::HostnameMismatch) => 15,
            Err(X509Error::NameConstraintViolation) => 16,
            Err(X509Error::InvalidPublicKey) => 17,
            Err(X509Error::BadSignature) => 18,
            Err(X509Error::UnknownIssuer) => 19,
            Err(X509Error::ChainTooLong) => 20,
            Err(X509Error::EmptyChain) => 21,
            Err(X509Error::InvalidServerName) => 22,
            Err(X509Error::CertificateRevoked) => 23,
            Err(X509Error::OcspInvalid) => 24,
            Err(X509Error::OcspUnknownStatus) => 25,
            Err(X509Error::PemFormat) => 26,
            Err(X509Error::BufferTooSmall) => 27,
            Err(X509Error::FileUnreadable) => 28,
            Err(X509Error::IncompleteIdentity) => 29,
        }
    }

    fn read_exact_stdin(dst: &mut [u8]) -> Result<bool, ()> {
        let mut off = 0usize;
        while off < dst.len() {
            let n = read_fd(Fd::STDIN, &mut dst[off..]).map_err(|_| ())?;
            if n == 0 {
                return if off == 0 { Ok(false) } else { Err(()) };
            }

            off += n;
        }

        Ok(true)
    }

    struct Reader<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> Reader<'a> {
        const fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }

        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let end = self.pos.checked_add(n)?;
            let out = self.buf.get(self.pos..end)?;
            self.pos = end;
            Some(out)
        }

        fn read_u8(&mut self) -> Option<u8> {
            let b = self.take(1)?;
            Some(b[0])
        }

        fn read_u16(&mut self) -> Option<u16> {
            let b = self.take(2)?;
            Some(u16::from_le_bytes([b[0], b[1]]))
        }

        fn read_u32(&mut self) -> Option<u32> {
            let b = self.take(4)?;
            Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }

        fn read_i64(&mut self) -> Option<i64> {
            let b = self.take(8)?;
            Some(i64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
    }

    fn eval_one_case(r: &mut Reader<'_>, index_map: &mut MemoryMap) -> Option<u8> {
        let now_secs = r.read_i64()?;
        let purpose_kind = r.read_u8()?;
        let sn_len = usize::from(r.read_u16()?);
        let sn_bytes = r.take(sn_len)?;

        let anchor_count = usize::from(r.read_u16()?);
        if anchor_count > MAX_ANCHORS_PER_CASE {
            return None;
        }

        let mut anchors: [&[u8]; MAX_ANCHORS_PER_CASE] = [&[]; MAX_ANCHORS_PER_CASE];
        for slot in anchors.iter_mut().take(anchor_count) {
            let len = r.read_u32()? as usize;
            *slot = r.take(len)?;
        }

        let chain_count = usize::from(r.read_u16()?);
        if chain_count > MAX_CHAIN_PER_CASE {
            return None;
        }

        let mut chain: [&[u8]; MAX_CHAIN_PER_CASE] = [&[]; MAX_CHAIN_PER_CASE];
        for slot in chain.iter_mut().take(chain_count) {
            let len = r.read_u32()? as usize;
            *slot = r.take(len)?;
        }

        let now = UnixTimestamp::from_secs(now_secs);
        let parsed_sn = if purpose_kind == 0 {
            let Ok(s) = core::str::from_utf8(sn_bytes) else {
                return Some(error_code(Err(X509Error::InvalidServerName)));
            };

            match ServerName::parse(s) {
                Ok(sn) => Some(sn),
                Err(e) => return Some(error_code(Err(e))),
            }
        } else {
            None
        };

        let purpose = match (&parsed_sn, purpose_kind) {
            (Some(sn), 0) => VerifyPurpose::ServerAuth(sn),
            (_, 1) => VerifyPurpose::ClientAuth,
            _ => return None,
        };

        let linear_store = match TrustStore::from_der_slice(&anchors[..anchor_count]) {
            Ok(store) => store,
            Err(e) => return Some(error_code(Err(e))),
        };

        let res_linear =
            verify_cert_chain(&chain[..chain_count], &linear_store, now, purpose).map(drop);

        // Cross-check indexed `TrustStore` against linear `TrustStore` on every case!
        let mut case_arena = index_map.arena();
        if let Ok(indexed_store) =
            TrustStore::from_der_slice_in(&mut case_arena, &anchors[..anchor_count])
        {
            let res_indexed =
                verify_cert_chain(&chain[..chain_count], &indexed_store, now, purpose).map(drop);
            invariant_eq!(
                res_indexed.is_ok(),
                res_linear.is_ok(),
                "Indexed TrustStore and Linear TrustStore disagreed on X.509 chain verification"
            );
        }

        Some(error_code(res_linear))
    }

    fn run_self_test() -> i32 {
        let mut rng = SecureRng::from_seed(Seed::from_u64(0x5835_3039_4F52_4143));
        let ca_key = TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(&[0x11u8; 32]));
        let leaf_key = TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(&[0x22u8; 32]));
        let now = UnixTimestamp::from_secs(1_750_000_000);

        let mut ca_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut ca_bb = ByteBuf::from_uninit_slice(&mut ca_raw);
        let _ = build_cert_der(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "Diff Root CA",
                issuer_cn: "Diff Root CA",
                not_before: UnixTimestamp::from_secs(1_700_000_000),
                not_after: UnixTimestamp::from_secs(1_800_000_000),
                is_ca: true,
                path_len: Some(1),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &ca_key,
            &ca_key,
            &mut rng,
            &mut ca_bb,
        );

        let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut leaf_bb = ByteBuf::from_uninit_slice(&mut leaf_raw);
        let _ = build_cert_der(
            &CertBuilderParams {
                serial: 2,
                subject_cn: "app.example.test",
                issuer_cn: "Diff Root CA",
                not_before: UnixTimestamp::from_secs(1_700_000_000),
                not_after: UnixTimestamp::from_secs(1_800_000_000),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["app.example.test"],
                san_ips: &[],
            },
            &leaf_key,
            &ca_key,
            &mut rng,
            &mut leaf_bb,
        );

        let Ok(sn) = ServerName::parse("app.example.test") else {
            return 1;
        };

        let anchors = [ca_bb.as_bytes()];
        let chain = [leaf_bb.as_bytes()];
        let Ok(store) = TrustStore::from_der_slice(&anchors) else {
            return 2;
        };

        if verify_cert_chain(&chain, &store, now, VerifyPurpose::ServerAuth(&sn)).is_err() {
            return 3;
        }

        let _ = write_stdout_all(b"x509_diff_oracle self-test ok\n");
        0
    }

    pub(crate) fn run(args: ProcessArgs) -> i32 {
        if args.args().any(|a| a == b"--self-test") {
            return run_self_test();
        }

        let Ok(mut map) = MemoryMap::new(16 * 1024 * 1024, &args) else {
            let _ = write_stderr_all(b"x509_diff_oracle: mmap failed\n");
            return 1;
        };

        let mut arena = map.arena();
        let Ok(in_buf) = arena.alloc_zeroed_aligned::<u8>(8 * 1024 * 1024, Align::CACHE_LINE)
        else {
            return 2;
        };

        let Ok(out_buf) = arena.alloc_zeroed_aligned::<u8>(256 * 1024, Align::CACHE_LINE) else {
            return 2;
        };

        let Ok(mut index_map) = MemoryMap::new(512 * 1024, &args) else {
            return 2;
        };

        loop {
            let mut hdr = [0u8; 4];
            match read_exact_stdin(&mut hdr) {
                Ok(false) => return 0,
                Ok(true) => {}
                Err(()) => {
                    let _ = write_stderr_all(b"x509_diff_oracle: truncated batch header\n");
                    return 3;
                }
            }

            let batch_len = u32::from_le_bytes(hdr) as usize;
            if batch_len == 0 {
                return 0;
            }

            if batch_len > in_buf.len() {
                let _ = write_stderr_all(b"x509_diff_oracle: batch exceeds 8 MiB buffer\n");
                return 4;
            }

            if read_exact_stdin(&mut in_buf[..batch_len]) != Ok(true) {
                let _ = write_stderr_all(b"x509_diff_oracle: truncated batch payload\n");
                return 5;
            }

            let mut reader = Reader::new(&in_buf[..batch_len]);
            let Some(case_count_u32) = reader.read_u32() else {
                return 6;
            };

            let case_count = case_count_u32 as usize;
            if 4 + case_count > out_buf.len() {
                return 7;
            }

            out_buf[..4].copy_from_slice(&case_count_u32.to_le_bytes());
            for i in 0..case_count {
                let Some(code) = eval_one_case(&mut reader, &mut index_map) else {
                    let _ = write_stderr_all(b"x509_diff_oracle: malformed case encoding\n");
                    return 8;
                };

                out_buf[4 + i] = code;
            }

            if write_stdout_all(&out_buf[..4 + case_count]).is_err() {
                return 9;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    linux_only::run(args)
}

#[cfg(not(target_os = "linux"))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stderr_all(b"x509_diff_oracle requires linux\n");
    1
}

carbyne_sys::entry!(main);
