//! 100% in-house, zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` PQ-first TLS 1.3
//! (RFC 8446 + RFC 10024 `X25519MLKEM768` + CNSA 2.0 `MLKEM1024` + RFC 9881 `ML-DSA`) and
//! strict RFC 5280 / 6125 / 9525 X.509 certificate verifier.
//!
//! Built cleanly in two layers:
//! - Sans-I/O state machine ([`TlsConn`], `<= 1,024` bytes) separated from transient handshake
//!   workspace ([`TlsHandshakeScratch`]) and on-demand split-record scratch ([`TlsRxScratch`]).
//! - Async stream ([`TlsStream`]) over `carbyne-io::TcpConn` + `carbyne-runtime::ShardCtx`,
//!   encrypting and decrypting directly in-place over [`carbyne_io::IoPool`] DMA buffers.
//!
//! ## Security Notice
//!
//! This crate and its default `NativeCrypto` backend are thoroughly tested, but have **not** been
//! audited by a third party. Use at your own risk, or supply an audited backend via
//! [`CryptoProvider`].

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]
#![allow(clippy::future_not_send)]

pub mod handshake;
pub mod key_schedule;
pub mod platform;
pub mod record;
pub mod resumption;
pub mod stream;
pub mod wire;
pub mod x509;

use carbyne_alloc::{Align, AllocError, Arena, Pool};
#[cfg(feature = "native-crypto")]
use carbyne_crypto::NativeCrypto;
use carbyne_crypto::provider::CryptoProvider;

pub use crate::handshake::{
    APP_RX_CAP, CertResolverFn, CipherPolicy, ClientConfig, ClientHelloInfo, ConnectedRecord,
    HandshakeInfo, KeyExchangePolicy, MAX_ALPN_LEN, MAX_ALPN_PROTOCOLS, MAX_IDENTITY_CERTS,
    PrecompressedCert, RX_WIRE_CAP, RevocationPolicy, ServerConfigWith, SniHostEntry, SniRule,
    TX_WIRE_CAP, TlsConnWith, TlsError, TlsHandshakeScratchWith, TlsIdentity, TlsRxScratch,
    TrustPolicy,
};
#[cfg(feature = "native-crypto")]
pub use crate::handshake::{ServerConfig, TlsConn, TlsHandshakeScratch};
pub use crate::key_schedule::{
    HashSecret, KeySchedule, TrafficKeyMaterial, TranscriptHashWith,
    compute_finished_verify_data_with, derive_secret_with, hkdf_expand_label_with,
    next_traffic_secret_with, verify_finished_data_with,
};
#[cfg(feature = "native-crypto")]
pub use crate::key_schedule::{
    TranscriptHash, compute_finished_verify_data, derive_secret, hkdf_expand_label,
    next_traffic_secret, verify_finished_data,
};
pub use crate::platform::ClientPemFiles;
#[cfg(feature = "native-crypto")]
pub use crate::record::RecordCipher;
pub use crate::record::{
    AES_GCM_MAX_RECORDS, CHACHA20_MAX_RECORDS, KEY_UPDATE_HEADROOM, RecordCipherWith, RecordError,
};
pub use crate::resumption::{
    CachedSessionTicket, DEFAULT_STEK_ROTATION_SECS, DEFAULT_TICKET_LIFETIME_SECS,
    MAX_SESSION_TICKET_LEN, MAX_TICKET_LIFETIME_SECS, MAX_TICKETS_PER_ORIGIN, OpenedTicket,
    ResumptionPolicy, STATELESS_TICKET_WIRE_LEN, STEK_KEY_NAME_LEN, SessionCacheKey,
    SessionTicketStore, TicketKeyRingWith, TicketKeyWith, TlsSessionCache,
};
#[cfg(feature = "native-crypto")]
pub use crate::resumption::{TicketKey, TicketKeyRing};
#[cfg(feature = "native-crypto")]
pub use crate::stream::TlsStream;
pub use crate::stream::{HandshakeTimer, TlsStreamError, TlsStreamWith};
pub use crate::wire::{
    AlertDescription, AlertLevel, CertificateCompressionAlgorithm, CipherSuite, ContentType,
    HandshakeType, NamedGroup, SignatureScheme,
};
pub use crate::x509::{
    CertBuilderParams, CertPublicKeyWith, CertSigAlg, CrlBuilderParams, CrlSet, MAX_CHAIN_DEPTH,
    MAX_PATH_SIGNATURE_CHECKS, OCSP_CLOCK_SKEW_SECS, OcspCertStatus, OcspResponderCertParams,
    OcspResponseBuilderParams, ParsedCert, ServerName, TrustStore, VerifiedLeafIssuer,
    VerifyPurpose, X509Error, canonical_name_hash, cert_matches_server_name, dns_san_matches,
    parse_cert_chain_pem_in, parse_cert_der, parse_crl_der_in_with, parse_pem_block,
    validate_punycode_alabel, verify_cert_chain_full_with, verify_cert_chain_with,
    verify_ocsp_response_with, x509_names_equal,
};
#[cfg(feature = "native-crypto")]
pub use crate::x509::{
    CertPublicKey, TlsSigningKey, build_cert_der, build_crl_der, build_ocsp_responder_cert_der,
    build_ocsp_response_der, parse_crl_der_in, parse_pkcs8_private_key_der, parse_private_key_pem,
    parse_sec1_private_key_der, verify_cert_chain, verify_cert_chain_full, verify_ocsp_response,
};

/// Bundle of decoupled shard-local pools for high-density TLS 1.3 serving / pooling,
/// parameterized by [`CryptoProvider`]:
/// - `sessions`: steady-state [`TlsConnWith`] slots (`max_sessions`)
/// - `handshakes`: transient [`TlsHandshakeScratchWith`] slots (`max_handshakes`)
/// - `rx_scratch`: on-demand [`TlsRxScratch`] slots (`max_rx_scratch`)
#[derive(Debug)]
pub struct TlsPoolsWith<'a, C: CryptoProvider> {
    pub sessions: Pool<'a, TlsConnWith<C>>,
    pub handshakes: Pool<'a, TlsHandshakeScratchWith<C>>,
    pub rx_scratch: Pool<'a, TlsRxScratch>,
}

/// Default decoupled TLS 1.3 pools backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type TlsPools<'a> = TlsPoolsWith<'a, NativeCrypto>;

impl<'a, C: CryptoProvider> TlsPoolsWith<'a, C> {
    /// Acquires one compact [`TlsConnWith`] lease without inlining construction into async futures.
    #[must_use]
    #[inline(never)]
    pub fn acquire_session(&'a self) -> Option<carbyne_alloc::Lease<'a, TlsConnWith<C>>> {
        self.sessions
            .acquire_one_with(TlsConnWith::<C>::new_unstarted)
    }
}

/// Arena extension trait for carving pre-allocated TLS connections, workspaces, and pools.
pub trait ArenaTlsExt<'a> {
    /// Carves a single compact unstarted [`TlsConnWith`] from the arena using provider `C`.
    fn carve_tls_conn_with<C: CryptoProvider>(
        &mut self,
    ) -> Result<&'a mut TlsConnWith<C>, AllocError>;

    /// Carves a single transient [`TlsHandshakeScratchWith`] workspace using provider `C`.
    fn carve_tls_handshake_scratch_with<C: CryptoProvider>(
        &mut self,
    ) -> Result<&'a mut TlsHandshakeScratchWith<C>, AllocError>;

    /// Carves a single [`TlsRxScratch`] workspace from the arena.
    fn carve_tls_rx_scratch(&mut self) -> Result<&'a mut TlsRxScratch, AllocError>;

    /// Carves a standalone `(TlsConnWith<C>, TlsHandshakeScratchWith<C>, TlsRxScratch)` triple.
    #[allow(clippy::type_complexity)]
    fn carve_tls_workspace_with<C: CryptoProvider>(
        &mut self,
    ) -> Result<
        (
            &'a mut TlsConnWith<C>,
            &'a mut TlsHandshakeScratchWith<C>,
            &'a mut TlsRxScratch,
        ),
        AllocError,
    >;

    /// Carves a fixed-capacity [`Pool`] of `capacity` [`TlsConnWith`] slots using provider `C`.
    fn carve_tls_pool_with<C: CryptoProvider>(
        &mut self,
        capacity: u32,
    ) -> Result<Pool<'a, TlsConnWith<C>>, AllocError>;

    /// Carves decoupled `(sessions, handshakes, rx_scratch)` pools using provider `C`.
    fn carve_tls_pools_with<C: CryptoProvider>(
        &mut self,
        max_sessions: u32,
        max_handshakes: u32,
        max_rx_scratch: u32,
    ) -> Result<TlsPoolsWith<'a, C>, AllocError>;

    /// Carves a single compact unstarted [`TlsConn`] (`<= 1,024` bytes) using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    fn carve_tls_conn(&mut self) -> Result<&'a mut TlsConn, AllocError>;

    /// Carves a single transient [`TlsHandshakeScratch`] workspace using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    fn carve_tls_handshake_scratch(&mut self) -> Result<&'a mut TlsHandshakeScratch, AllocError>;

    /// Carves a standalone `(TlsConn, TlsHandshakeScratch, TlsRxScratch)` triple using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    fn carve_tls_workspace(
        &mut self,
    ) -> Result<
        (
            &'a mut TlsConn,
            &'a mut TlsHandshakeScratch,
            &'a mut TlsRxScratch,
        ),
        AllocError,
    >;

    /// Carves a fixed-capacity [`Pool`] of `capacity` compact [`TlsConn`] slots using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    fn carve_tls_pool(&mut self, capacity: u32) -> Result<Pool<'a, TlsConn>, AllocError>;

    /// Carves decoupled `(sessions, handshakes, rx_scratch)` pools using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    fn carve_tls_pools(
        &mut self,
        max_sessions: u32,
        max_handshakes: u32,
        max_rx_scratch: u32,
    ) -> Result<TlsPools<'a>, AllocError>;
}

impl<'a> ArenaTlsExt<'a> for Arena<'a> {
    fn carve_tls_conn_with<C: CryptoProvider>(
        &mut self,
    ) -> Result<&'a mut TlsConnWith<C>, AllocError> {
        self.alloc_val_with(TlsConnWith::<C>::new_unstarted)
    }

    fn carve_tls_handshake_scratch_with<C: CryptoProvider>(
        &mut self,
    ) -> Result<&'a mut TlsHandshakeScratchWith<C>, AllocError> {
        self.alloc_val_with(TlsHandshakeScratchWith::<C>::new_uninit)
    }

    fn carve_tls_rx_scratch(&mut self) -> Result<&'a mut TlsRxScratch, AllocError> {
        self.alloc_val_with(TlsRxScratch::new_uninit)
    }

    fn carve_tls_workspace_with<C: CryptoProvider>(
        &mut self,
    ) -> Result<
        (
            &'a mut TlsConnWith<C>,
            &'a mut TlsHandshakeScratchWith<C>,
            &'a mut TlsRxScratch,
        ),
        AllocError,
    > {
        let conn = self.carve_tls_conn_with::<C>()?;
        let hs = self.carve_tls_handshake_scratch_with::<C>()?;
        let rx = self.carve_tls_rx_scratch()?;
        Ok((conn, hs, rx))
    }

    fn carve_tls_pool_with<C: CryptoProvider>(
        &mut self,
        capacity: u32,
    ) -> Result<Pool<'a, TlsConnWith<C>>, AllocError> {
        self.carve_pool_aligned::<TlsConnWith<C>>(capacity, Align::CACHE_LINE)
    }

    fn carve_tls_pools_with<C: CryptoProvider>(
        &mut self,
        max_sessions: u32,
        max_handshakes: u32,
        max_rx_scratch: u32,
    ) -> Result<TlsPoolsWith<'a, C>, AllocError> {
        let sessions = self
            .carve_pool_aligned::<TlsConnWith<C>>(max_sessions, Align::CACHE_LINE)?
            .tagged("tls_sessions");
        let handshakes = self
            .carve_pool_aligned::<TlsHandshakeScratchWith<C>>(max_handshakes, Align::CACHE_LINE)?
            .tagged("tls_handshakes");
        let rx_scratch = self
            .carve_pool_aligned::<TlsRxScratch>(max_rx_scratch, Align::CACHE_LINE)?
            .tagged("tls_rx_scratch");

        Ok(TlsPoolsWith {
            sessions,
            handshakes,
            rx_scratch,
        })
    }

    #[cfg(feature = "native-crypto")]
    fn carve_tls_conn(&mut self) -> Result<&'a mut TlsConn, AllocError> {
        self.carve_tls_conn_with::<NativeCrypto>()
    }

    #[cfg(feature = "native-crypto")]
    fn carve_tls_handshake_scratch(&mut self) -> Result<&'a mut TlsHandshakeScratch, AllocError> {
        self.carve_tls_handshake_scratch_with::<NativeCrypto>()
    }

    #[cfg(feature = "native-crypto")]
    fn carve_tls_workspace(
        &mut self,
    ) -> Result<
        (
            &'a mut TlsConn,
            &'a mut TlsHandshakeScratch,
            &'a mut TlsRxScratch,
        ),
        AllocError,
    > {
        self.carve_tls_workspace_with::<NativeCrypto>()
    }

    #[cfg(feature = "native-crypto")]
    fn carve_tls_pool(&mut self, capacity: u32) -> Result<Pool<'a, TlsConn>, AllocError> {
        self.carve_tls_pool_with::<NativeCrypto>(capacity)
    }

    #[cfg(feature = "native-crypto")]
    fn carve_tls_pools(
        &mut self,
        max_sessions: u32,
        max_handshakes: u32,
        max_rx_scratch: u32,
    ) -> Result<TlsPools<'a>, AllocError> {
        self.carve_tls_pools_with::<NativeCrypto>(max_sessions, max_handshakes, max_rx_scratch)
    }
}
