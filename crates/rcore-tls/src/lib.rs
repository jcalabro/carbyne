//! 100% in-house, zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` PQ-first TLS 1.3
//! (RFC 8446 + RFC 10024 `X25519MLKEM768` + CNSA 2.0 `MLKEM1024` + RFC 9881 `ML-DSA`) and
//! strict RFC 5280 / 6125 / 9525 X.509 certificate verifier.
//!
//! Built cleanly in two layers:
//! - Sans-I/O state machine ([`TlsConn`]) with zero allocations, explicit `Clock` & `Rng`,
//!   immediate ephemeral key zeroization, HRR, ALPN, SNI, mTLS, and `KeyUpdate`.
//! - Async stream ([`TlsStream`]) over `rcore-io::TcpConn` + `rcore-runtime::ShardCtx`,
//!   working identically on real Linux `io_uring` and `rcore-sim::SimEngine`.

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
pub mod stream;
pub mod wire;
pub mod x509;

use rcore_alloc::{AllocError, Arena, Pool};

pub use crate::handshake::{
    APP_RX_CAP, CipherPolicy, ClientConfig, HandshakeInfo, KeyExchangePolicy, MAX_ALPN_LEN,
    MAX_ALPN_PROTOCOLS, MAX_IDENTITY_CERTS, RX_WIRE_CAP, ServerConfig, TX_WIRE_CAP, TlsConn,
    TlsError, TlsIdentity,
};
pub use crate::key_schedule::{
    HashSecret, KeySchedule, TrafficKeyMaterial, TranscriptHash, compute_finished_verify_data,
    derive_secret, hkdf_expand_label, next_traffic_secret, verify_finished_data,
};
pub use crate::record::{
    AES_GCM_MAX_RECORDS, CHACHA20_MAX_RECORDS, KEY_UPDATE_HEADROOM, RecordCipher, RecordError,
};
pub use crate::stream::{TlsStream, TlsStreamError};
pub use crate::wire::{
    AlertDescription, AlertLevel, CipherSuite, ContentType, HandshakeType, NamedGroup,
    SignatureScheme,
};
pub use crate::x509::{
    CertBuilderParams, CertPublicKey, MAX_CHAIN_DEPTH, ParsedCert, ServerName, TlsSigningKey,
    TrustStore, VerifyPurpose, X509Error, build_cert_der, parse_cert_chain_pem_in, parse_cert_der,
    parse_pem_block, parse_pkcs8_private_key_der, parse_private_key_pem, verify_cert_chain,
};

/// Arena extension trait for carving pre-allocated [`TlsConn`] instances and pools.
pub trait ArenaTlsExt<'a> {
    /// Carves a single unstarted [`TlsConn`] from the arena.
    fn carve_tls_conn(&mut self) -> Result<&'a mut TlsConn, AllocError>;

    /// Carves a fixed-capacity [`Pool`] of `capacity` reusable [`TlsConn`] slots.
    fn carve_tls_pool(&mut self, capacity: u32) -> Result<Pool<'a, TlsConn>, AllocError>;
}

impl<'a> ArenaTlsExt<'a> for Arena<'a> {
    fn carve_tls_conn(&mut self) -> Result<&'a mut TlsConn, AllocError> {
        self.alloc_val_with(TlsConn::new_client_unstarted)
    }

    fn carve_tls_pool(&mut self, capacity: u32) -> Result<Pool<'a, TlsConn>, AllocError> {
        self.carve_pool::<TlsConn>(capacity)
    }
}
