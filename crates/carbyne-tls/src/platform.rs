//! Target-specific TLS trust store loading (PEM file & Linux system CA bundle).

use core::ffi::CStr;

/// PEM files that say whom a TLS client trusts, and who it is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientPemFiles<'a> {
    /// Certificates of the authorities to trust, instead of those of the system.
    pub roots: Option<&'a CStr>,

    /// The client's own certificate, with any intermediate ones behind it, for servers that ask
    /// for one. Needs [`Self::key`].
    pub cert: Option<&'a CStr>,

    /// Private key of [`Self::cert`].
    pub key: Option<&'a CStr>,
}

#[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
mod os_pem {
    use core::ffi::CStr;

    use carbyne_alloc::Arena;
    use carbyne_sys::os::fs::{OpenFlags, ResolveMode, close, open_at, read};

    use crate::x509::{TrustStore, X509Error};

    /// The contents of the file at `path`, which have to fit in `out`.
    fn read_file<'s>(path: &CStr, out: &'s mut [u8]) -> Result<&'s [u8], X509Error> {
        let fd = open_at(
            None,
            path,
            OpenFlags::READ.union(OpenFlags::CLOEXEC),
            ResolveMode::NONE,
            0,
        )
        .map_err(|_| X509Error::FileUnreadable)?;
        let mut total = 0usize;
        let mut reached_eof = false;

        while total < out.len() {
            let Some(dst) = out.get_mut(total..) else {
                break;
            };

            match read(fd, dst) {
                Ok(0) => {
                    reached_eof = true;
                    break;
                }
                Ok(n) => total += n,
                Err(_) => {
                    let _ = close(fd);
                    return Err(X509Error::FileUnreadable);
                }
            }
        }

        if reached_eof {
            let _ = close(fd);
        } else {
            let mut probe = [0u8; 1];
            let more = read(fd, &mut probe);
            let _ = close(fd);

            match more {
                Ok(0) => {}
                Ok(_) => return Err(X509Error::BufferTooSmall),
                Err(_) => return Err(X509Error::FileUnreadable),
            }
        }

        Ok(out.get(..total).unwrap_or(&[]))
    }

    impl<'a> TrustStore<'a> {
        /// Loads a PEM CA bundle file at `path` into an indexed [`TrustStore`] (up to `max_roots`).
        ///
        /// `file_scratch` is a caller-provided buffer (e.g. 512 KiB from an arena or `MemoryMap`)
        /// used to read the raw PEM file with zero hidden heap allocation.
        pub fn load_pem_file_in(
            arena: &mut Arena<'a>,
            path: &CStr,
            max_roots: usize,
            file_scratch: &mut [u8],
        ) -> Result<Self, X509Error> {
            let pem = read_file(path, file_scratch)?;
            Self::from_pem_bundle_in(arena, pem, max_roots)
        }
    }

    #[cfg(feature = "native-crypto")]
    mod client {
        use carbyne_alloc::Arena;
        use carbyne_crypto::zeroize_bytes;

        use super::read_file;
        use crate::handshake::{ClientConfig, TlsError, TlsIdentity, TrustPolicy};
        use crate::platform::ClientPemFiles;
        use crate::x509::{TrustStore, X509Error, parse_cert_chain_pem_in, parse_private_key_pem};

        /// Most authorities that [`ClientConfig::load_in`] takes from a file.
        const MAX_ROOTS: usize = 256;

        impl<'a> TlsIdentity<'a> {
            /// Loads a certificate chain and its private key from PEM files. `file_scratch` has
            /// to have room for either, and is wiped.
            pub fn load_pem_files_in(
                arena: &mut Arena<'a>,
                cert: &core::ffi::CStr,
                key: &core::ffi::CStr,
                file_scratch: &mut [u8],
            ) -> Result<Self, TlsError> {
                let chain = parse_cert_chain_pem_in(arena, read_file(cert, file_scratch)?)?;
                let key = read_file(key, file_scratch).and_then(parse_private_key_pem);
                zeroize_bytes(file_scratch);
                let key = arena
                    .alloc_val(key?)
                    .map_err(|_| X509Error::BufferTooSmall)?;
                Self::new(chain, key)
            }
        }

        impl<'a> ClientConfig<'a> {
            /// A configuration by what `files` say. Fails if one of them is missing or no good, or
            /// if there is a certificate without a key or the other way round.
            ///
            /// This is for the start of a program, since it blocks the thread. `file_scratch` has
            /// to have room for the largest file. The authorities of a Linux system want 512 KiB.
            pub fn load_in(
                arena: &mut Arena<'a>,
                files: ClientPemFiles<'_>,
                file_scratch: &mut [u8],
            ) -> Result<Self, TlsError> {
                let roots = match files.roots {
                    Some(path) => Some(TrustStore::load_pem_file_in(
                        arena,
                        path,
                        MAX_ROOTS,
                        file_scratch,
                    )?),
                    #[cfg(target_os = "linux")]
                    None => Some(TrustStore::load_system_roots_in(arena, file_scratch)?),
                    #[cfg(not(target_os = "linux"))]
                    None => None,
                };
                let policy = match roots {
                    Some(roots) => TrustPolicy::Custom(
                        arena
                            .alloc_val(roots)
                            .map_err(|_| X509Error::BufferTooSmall)?,
                    ),
                    None => TrustPolicy::System,
                };
                let cfg = Self::new(policy);
                match (files.cert, files.key) {
                    (Some(cert), Some(key)) => {
                        let id = TlsIdentity::load_pem_files_in(arena, cert, key, file_scratch)?;
                        let id = arena.alloc_val(id).map_err(|_| X509Error::BufferTooSmall)?;
                        Ok(cfg.with_client_identity(id))
                    }
                    (None, None) => Ok(cfg),
                    _ => Err(X509Error::IncompleteIdentity.into()),
                }
            }
        }
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
mod linux_roots {
    use core::ffi::CStr;

    use carbyne_alloc::Arena;

    use crate::x509::{TrustStore, X509Error};

    impl<'a> TrustStore<'a> {
        /// Loads standard Linux system root CA certificates into an indexed [`TrustStore`].
        ///
        /// Probes `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
        /// `/etc/ssl/ca-bundle.pem`, and `/etc/ssl/cert.pem` using `file_scratch` (recommend >= 512 KiB).
        pub fn load_system_roots_in(
            arena: &mut Arena<'a>,
            file_scratch: &mut [u8],
        ) -> Result<Self, X509Error> {
            const SYSTEM_CA_PATHS: &[&CStr] = &[
                c"/etc/ssl/certs/ca-certificates.crt",
                c"/etc/pki/tls/certs/ca-bundle.crt",
                c"/etc/ssl/ca-bundle.pem",
                c"/etc/ssl/cert.pem",
            ];

            let mut error = X509Error::FileUnreadable;
            for &path in SYSTEM_CA_PATHS {
                match Self::load_pem_file_in(arena, path, 256, file_scratch) {
                    Ok(store) => return Ok(store),
                    // Most systems have only one of them. What is wrong with that one matters.
                    Err(X509Error::FileUnreadable) => {}
                    Err(e) => error = e,
                }
            }

            Err(error)
        }
    }
}

/// Closes an OS descriptor when a handshake future is dropped and the reactor task pool is full.
#[allow(clippy::missing_const_for_fn)]
#[inline]
pub(crate) fn close_os_fd_fallback(raw: carbyne_io::RawIoHandle) {
    #[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
    if let carbyne_io::RawIoHandle::OsFd(fd) = raw {
        let _ = carbyne_sys::os::fs::close(fd);
    }
    #[cfg(not(all(any(target_os = "linux", target_vendor = "apple"), not(miri))))]
    let _ = raw;
}

/// Platform dispatch step for `TrustPolicy::System` certificate chain verification.
#[allow(dead_code)]
pub(crate) enum SystemTrustDispatch<'rt> {
    /// Submit encoded chain payload to the runtime blocking worker pool (`SecTrustEvaluateWithError`).
    Offload(carbyne_io::BlockingWorkFn, carbyne_io::IoBuf<'rt>),
    /// Synchronously completed (e.g., Linux system CA bundle loaded via `TrustStore`).
    Done(Result<(), crate::x509::X509Error>),
}

/// Prepares (or synchronously completes on Linux) a `TrustPolicy::System` verification step.
#[allow(
    clippy::extra_unused_type_parameters,
    clippy::missing_const_for_fn,
    clippy::unnecessary_wraps
)]
#[inline(never)]
pub(crate) fn prepare_system_trust<'rt, C: carbyne_crypto::provider::CryptoProvider>(
    chain: &[&[u8]],
    io_pool: &'rt carbyne_io::IoPool<'rt>,
    cfg: &crate::handshake::ClientConfig<'_>,
    server_name: &crate::x509::ServerName,
    now: carbyne_time::UnixTimestamp,
) -> Result<SystemTrustDispatch<'rt>, crate::stream::TlsStreamError> {
    #[cfg(all(target_vendor = "apple", not(miri)))]
    {
        let Some(eval_fn) = cfg.system_eval else {
            return Err(crate::stream::TlsStreamError::Tls(
                crate::handshake::TlsError::UnsupportedSystemTrust,
            ));
        };

        let mut buf = io_pool
            .acquire_one()
            .ok_or(crate::stream::TlsStreamError::PoolExhausted)?;
        let cap = buf.capacity();
        if buf.resize_zeroed(cap).is_err() {
            return Err(crate::stream::TlsStreamError::BufferFull);
        }
        let Some(encoded_len) =
            apple_trust::encode_request(chain, server_name, now, buf.as_mut_slice())
        else {
            return Err(crate::stream::TlsStreamError::BufferFull);
        };
        buf.truncate(encoded_len);
        Ok(SystemTrustDispatch::Offload(eval_fn, buf))
    }
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        let _ = io_pool;
        let res =
            linux_trust::verify_system_chain_linux::<C>(chain, server_name, now, cfg.revocation);
        Ok(SystemTrustDispatch::Done(res))
    }
    #[cfg(not(all(any(target_vendor = "apple", target_os = "linux"), not(miri))))]
    {
        let _ = (chain, io_pool, cfg, server_name, now);
        Err(crate::stream::TlsStreamError::Tls(
            crate::handshake::TlsError::UnsupportedSystemTrust,
        ))
    }
}

/// Classifies the worker-pool offload status code from [`SystemTrustDispatch::Offload`].
#[allow(clippy::missing_const_for_fn)]
#[inline(never)]
pub(crate) fn classify_system_trust_offload(
    rc: u32,
    leaf_der: &[u8],
    server_name: &crate::x509::ServerName,
    now: carbyne_time::UnixTimestamp,
) -> Result<(), crate::x509::X509Error> {
    #[cfg(all(target_vendor = "apple", not(miri)))]
    {
        apple_trust::classify_result(rc, leaf_der, server_name, now)
    }
    #[cfg(not(all(target_vendor = "apple", not(miri))))]
    {
        let _ = (rc, leaf_der, server_name, now);
        Err(crate::x509::X509Error::UnknownIssuer)
    }
}

/// Returns the worker-pool evaluator callback for `TrustPolicy::System` on Apple platforms.
///
/// Called ONLY from `#[inline(always)]` `ClientConfig::new` / `ClientConfig::cnsa20` inside the
/// `TrustPolicy::System` arm so `-Wl,-dead_strip,-dead_strip_dylibs` omits `Security.framework`
/// and `CoreFoundation.framework` completely when `TrustPolicy::System` is unused.
#[must_use]
#[allow(clippy::inline_always, clippy::unnecessary_wraps)]
#[inline(always)]
pub(crate) const fn system_trust_eval_fn() -> Option<carbyne_io::BlockingWorkFn> {
    #[cfg(all(target_vendor = "apple", not(miri)))]
    {
        Some(carbyne_io::BlockingWorkFn(
            carbyne_sys::os::darwin::eval_system_tls_chain_buf,
        ))
    }
    #[cfg(not(all(target_vendor = "apple", not(miri))))]
    {
        None
    }
}

#[cfg(all(target_vendor = "apple", not(miri)))]
pub(crate) mod apple_trust {
    use core::fmt::Write as _;

    use carbyne_bytes::InlineStr;
    use carbyne_sys::os::darwin::{SystemTrustError, encode_system_trust_request};
    use carbyne_time::UnixTimestamp;

    use crate::x509::{ServerName, X509Error, cert_matches_server_name, parse_cert_der};

    /// Encodes a peer certificate chain, server name, and verification timestamp into `dst`
    /// for worker-pool `SecTrustEvaluateWithError` execution.
    pub(crate) fn encode_request(
        chain_ders: &[&[u8]],
        server_name: &ServerName,
        now: UnixTimestamp,
        dst: &mut [u8],
    ) -> Option<usize> {
        let mut name_buf: InlineStr<256> = InlineStr::new();
        match server_name {
            ServerName::Dns(dns) => {
                name_buf.try_push_str(dns.as_str()).ok()?;
            }
            ServerName::Ip(ip) => {
                write!(name_buf, "{ip}").ok()?;
            }
        }
        encode_system_trust_request(chain_ders, name_buf.as_str(), now.secs(), dst)
    }

    /// Maps the worker-pool `SecTrustEvaluateWithError` status code to a precise [`X509Error`]
    /// (classifying expired and mismatched-SAN failures against the leaf for accurate TLS alerts).
    pub(crate) fn classify_result(
        rc: u32,
        leaf_der: &[u8],
        server_name: &ServerName,
        now: UnixTimestamp,
    ) -> Result<(), X509Error> {
        match SystemTrustError::from_status_code(rc) {
            Ok(()) => {
                // Defense-in-depth: ensure our strict RFC 5280/9525 leaf checks agree with Apple.
                let leaf = parse_cert_der(leaf_der)?;
                if now.secs() < leaf.not_before.secs() {
                    return Err(X509Error::NotYetValid);
                }
                if now.secs() > leaf.not_after.secs() {
                    return Err(X509Error::Expired);
                }
                if !cert_matches_server_name(leaf_der, server_name) {
                    return Err(X509Error::HostnameMismatch);
                }
                Ok(())
            }
            Err(SystemTrustError::BadEncoding) => Err(X509Error::BadSignature),
            Err(SystemTrustError::Internal) => Err(X509Error::UnknownIssuer),
            Err(SystemTrustError::Untrusted) => {
                if let Ok(leaf) = parse_cert_der(leaf_der) {
                    if now.secs() < leaf.not_before.secs() {
                        return Err(X509Error::NotYetValid);
                    }
                    if now.secs() > leaf.not_after.secs() {
                        return Err(X509Error::Expired);
                    }
                    if !cert_matches_server_name(leaf_der, server_name) {
                        return Err(X509Error::HostnameMismatch);
                    }
                }
                Err(X509Error::UnknownIssuer)
            }
        }
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) mod linux_trust {
    use carbyne_alloc::{GuardPolicy, HugePagePolicy, MapConfig, MemoryMap};
    use carbyne_crypto::provider::CryptoProvider;
    use carbyne_time::UnixTimestamp;

    use crate::handshake::RevocationPolicy;
    use crate::x509::{
        ServerName, TrustStore, VerifyPurpose, X509Error, verify_cert_chain_full_with,
    };

    /// Verifies `chain_ders` against Linux system root CA bundles via [`TrustStore::load_system_roots_in`].
    pub(crate) fn verify_system_chain_linux<C: CryptoProvider>(
        chain_ders: &[&[u8]],
        server_name: &ServerName,
        now: UnixTimestamp,
        revocation: RevocationPolicy<'_>,
    ) -> Result<(), X509Error> {
        let mut cfg = MapConfig::for_page_size(carbyne_sys::os::mem::page_size());
        cfg.guard = GuardPolicy::None;
        cfg.huge_pages = HugePagePolicy::None;
        let mut map =
            MemoryMap::with_config(2 * 1024 * 1024, cfg).map_err(|_| X509Error::BufferTooSmall)?;
        let mut arena = map.arena();
        let scratch = arena
            .alloc_zeroed::<u8>(512 * 1024)
            .map_err(|_| X509Error::BufferTooSmall)?;
        let store = TrustStore::load_system_roots_in(&mut arena, scratch)?;
        let crl_opt = match revocation {
            RevocationPolicy::EnforceCrl(crl) => Some(crl),
            RevocationPolicy::OptionalStaple | RevocationPolicy::RequireValidOcspStaple => None,
        };
        verify_cert_chain_full_with::<C>(
            chain_ders,
            &store,
            now,
            VerifyPurpose::ServerAuth(server_name),
            crl_opt,
        )
        .map(|_| ())
    }
}
