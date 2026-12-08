//! 100% in-house, zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` PQ-first TLS 1.3
//! (RFC 8446 + RFC 10024 `X25519MLKEM768` + CNSA 2.0 `MLKEM1024` + RFC 9881 `ML-DSA`) and
//! strict RFC 5280 / 6125 / 9525 X.509 certificate verifier.
//!
//! Built cleanly in two layers:
//! - Sans-I/O state machine ([`TlsConn`], `<= 1,024` bytes) separated from transient handshake
//!   workspace ([`TlsHandshakeScratch`]) and on-demand split-record scratch ([`TlsRxScratch`]).
//! - Async stream ([`TlsStream`]) over `rcore-io::TcpConn` + `rcore-runtime::ShardCtx`,
//!   encrypting and decrypting directly in-place over [`rcore_io::IoPool`] DMA buffers.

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
pub mod record;
pub mod resumption;
pub mod stream;
pub mod wire;
pub mod x509;

use rcore_alloc::{Align, AllocError, Arena, Pool};

pub use crate::handshake::{
    APP_RX_CAP, CertResolverFn, CipherPolicy, ClientConfig, ClientHelloInfo, ConnectedRecord,
    HandshakeInfo, KeyExchangePolicy, MAX_ALPN_LEN, MAX_ALPN_PROTOCOLS, MAX_IDENTITY_CERTS,
    PrecompressedCert, RX_WIRE_CAP, RevocationPolicy, ServerConfig, SniHostEntry, SniRule,
    TX_WIRE_CAP, TlsConn, TlsError, TlsHandshakeScratch, TlsIdentity, TlsRxScratch,
};
pub use crate::key_schedule::{
    HashSecret, KeySchedule, TrafficKeyMaterial, TranscriptHash, compute_finished_verify_data,
    derive_secret, hkdf_expand_label, next_traffic_secret, verify_finished_data,
};
pub use crate::record::{
    AES_GCM_MAX_RECORDS, CHACHA20_MAX_RECORDS, KEY_UPDATE_HEADROOM, RecordCipher, RecordError,
};
pub use crate::resumption::{
    CachedSessionTicket, DEFAULT_STEK_ROTATION_SECS, DEFAULT_TICKET_LIFETIME_SECS,
    MAX_SESSION_TICKET_LEN, MAX_TICKET_LIFETIME_SECS, MAX_TICKETS_PER_ORIGIN, OpenedTicket,
    ResumptionPolicy, STATELESS_TICKET_WIRE_LEN, STEK_KEY_NAME_LEN, SessionCacheKey,
    SessionTicketStore, TicketKey, TicketKeyRing, TlsSessionCache,
};
pub use crate::stream::{TlsStream, TlsStreamError};
pub use crate::wire::{
    AlertDescription, AlertLevel, CertificateCompressionAlgorithm, CipherSuite, ContentType,
    HandshakeType, NamedGroup, SignatureScheme,
};
pub use crate::x509::{
    CertBuilderParams, CertPublicKey, CertSigAlg, CrlBuilderParams, CrlSet, MAX_CHAIN_DEPTH,
    MAX_PATH_SIGNATURE_CHECKS, OCSP_CLOCK_SKEW_SECS, OcspCertStatus, OcspResponderCertParams,
    OcspResponseBuilderParams, ParsedCert, ServerName, TlsSigningKey, TrustStore,
    VerifiedLeafIssuer, VerifyPurpose, X509Error, build_cert_der, build_crl_der,
    build_ocsp_responder_cert_der, build_ocsp_response_der, canonical_name_hash,
    cert_matches_server_name, dns_san_matches, parse_cert_chain_pem_in, parse_cert_der,
    parse_crl_der_in, parse_pem_block, parse_pkcs8_private_key_der, parse_private_key_pem,
    parse_sec1_private_key_der, validate_punycode_alabel, verify_cert_chain,
    verify_cert_chain_full, verify_ocsp_response, x509_names_equal,
};

/// Bundle of decoupled shard-local pools for high-density TLS 1.3 serving / pooling:
/// - `sessions`: `<= 1,024`-byte steady-state [`TlsConn`] slots (`max_sessions`)
/// - `handshakes`: transient [`TlsHandshakeScratch`] slots (`max_handshakes`, leased only during handshakes)
/// - `rx_scratch`: on-demand [`TlsRxScratch`] slots (`max_rx_scratch`, leased only for split/unread records)
#[derive(Debug)]
pub struct TlsPools<'a> {
    pub sessions: Pool<'a, TlsConn>,
    pub handshakes: Pool<'a, TlsHandshakeScratch>,
    pub rx_scratch: Pool<'a, TlsRxScratch>,
}

impl<'a> TlsPools<'a> {
    /// Acquires one compact [`TlsConn`] lease without inlining `TlsConn` construction into async futures.
    #[must_use]
    #[inline(never)]
    pub fn acquire_session(&'a self) -> Option<rcore_alloc::Lease<'a, TlsConn>> {
        self.sessions.acquire_one_with(TlsConn::new_unstarted)
    }
}

/// Arena extension trait for carving pre-allocated [`TlsConn`] instances, workspaces, and pools.
pub trait ArenaTlsExt<'a> {
    /// Carves a single compact unstarted [`TlsConn`] (`<= 1,024` bytes) from the arena.
    fn carve_tls_conn(&mut self) -> Result<&'a mut TlsConn, AllocError>;

    /// Carves a single transient [`TlsHandshakeScratch`] workspace from the arena.
    fn carve_tls_handshake_scratch(&mut self) -> Result<&'a mut TlsHandshakeScratch, AllocError>;

    /// Carves a single [`TlsRxScratch`] workspace from the arena.
    fn carve_tls_rx_scratch(&mut self) -> Result<&'a mut TlsRxScratch, AllocError>;

    /// Carves a standalone `(TlsConn, TlsHandshakeScratch, TlsRxScratch)` triple for single-connection tools/tests.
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

    /// Carves a fixed-capacity [`Pool`] of `capacity` compact [`TlsConn`] slots.
    fn carve_tls_pool(&mut self, capacity: u32) -> Result<Pool<'a, TlsConn>, AllocError>;

    /// Carves decoupled `(sessions, handshakes, rx_scratch)` pools for high-density TLS 1.3 shards.
    fn carve_tls_pools(
        &mut self,
        max_sessions: u32,
        max_handshakes: u32,
        max_rx_scratch: u32,
    ) -> Result<TlsPools<'a>, AllocError>;
}

impl<'a> ArenaTlsExt<'a> for Arena<'a> {
    fn carve_tls_conn(&mut self) -> Result<&'a mut TlsConn, AllocError> {
        self.alloc_val_with(TlsConn::new_unstarted)
    }

    fn carve_tls_handshake_scratch(&mut self) -> Result<&'a mut TlsHandshakeScratch, AllocError> {
        self.alloc_val_with(TlsHandshakeScratch::new_uninit)
    }

    fn carve_tls_rx_scratch(&mut self) -> Result<&'a mut TlsRxScratch, AllocError> {
        self.alloc_val_with(TlsRxScratch::new_uninit)
    }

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
        let conn = self.carve_tls_conn()?;
        let hs = self.carve_tls_handshake_scratch()?;
        let rx = self.carve_tls_rx_scratch()?;
        Ok((conn, hs, rx))
    }

    fn carve_tls_pool(&mut self, capacity: u32) -> Result<Pool<'a, TlsConn>, AllocError> {
        self.carve_pool_aligned::<TlsConn>(capacity, Align::CACHE_LINE)
    }

    fn carve_tls_pools(
        &mut self,
        max_sessions: u32,
        max_handshakes: u32,
        max_rx_scratch: u32,
    ) -> Result<TlsPools<'a>, AllocError> {
        let sessions = self.carve_pool_aligned::<TlsConn>(max_sessions, Align::CACHE_LINE)?;
        let handshakes =
            self.carve_pool_aligned::<TlsHandshakeScratch>(max_handshakes, Align::CACHE_LINE)?;
        let rx_scratch =
            self.carve_pool_aligned::<TlsRxScratch>(max_rx_scratch, Align::CACHE_LINE)?;
        Ok(TlsPools {
            sessions,
            handshakes,
            rx_scratch,
        })
    }
}
