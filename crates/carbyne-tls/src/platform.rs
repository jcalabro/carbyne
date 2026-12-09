//! Target-specific TLS trust store loading (PEM file & Linux system CA bundle).

#[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
mod os_pem {
    use core::ffi::CStr;

    use carbyne_alloc::Arena;
    use carbyne_sys::os::fs::{OpenFlags, ResolveMode, close, open_at, read};

    use crate::x509::{TrustStore, X509Error};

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
            let fd = open_at(
                None,
                path,
                OpenFlags::READ.union(OpenFlags::CLOEXEC),
                ResolveMode::NONE,
                0,
            )
            .map_err(|_| X509Error::PemFormat)?;
            let mut total = 0usize;
            let mut reached_eof = false;

            while total < file_scratch.len() {
                let Some(dst) = file_scratch.get_mut(total..) else {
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
                        return Err(X509Error::PemFormat);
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
                    Err(_) => return Err(X509Error::PemFormat),
                }
            }

            let pem = file_scratch.get(..total).unwrap_or(&[]);
            Self::from_pem_bundle_in(arena, pem, max_roots)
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

            for &path in SYSTEM_CA_PATHS {
                if let Ok(store) = Self::load_pem_file_in(arena, path, 256, file_scratch) {
                    return Ok(store);
                }
            }

            Err(X509Error::PemFormat)
        }
    }
}
