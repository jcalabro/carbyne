//! What only works where there are files.

#[cfg(all(any(target_os = "linux", target_vendor = "apple"), not(miri)))]
mod otlp_files {
    use carbyne_alloc::Arena;
    use carbyne_tls::{ClientConfig, TlsError, X509Error};

    use crate::otlp::OtlpConfig;

    impl<'a> OtlpConfig<'a> {
        /// For [`PoolIo::tls_cfg`](crate::PoolIo::tls_cfg): whom to trust and who we are, by
        /// [`Self::tls_files`]. `None` if the collector does not use `https`. See
        /// [`ClientConfig::load_in`].
        pub fn tls_in(
            &self,
            arena: &mut Arena<'a>,
            file_scratch: &mut [u8],
        ) -> Result<Option<&'a ClientConfig<'a>>, TlsError> {
            if !self.origin.tls {
                return Ok(None);
            }

            let cfg = ClientConfig::load_in(arena, self.tls_files, file_scratch)?;
            let cfg = arena
                .alloc_val(cfg)
                .map_err(|_| X509Error::BufferTooSmall)?;
            Ok(Some(cfg))
        }
    }
}
