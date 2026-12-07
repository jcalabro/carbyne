//! Sans-I/O PQ-first TLS 1.3 (RFC 8446 + RFC 10024 + RFC 9881) Client & Server state machine.
//!
//! 100% `#![forbid(unsafe_code)]`, zero heap allocations, explicit `Clock` & `Rng`, constant-time
//! `Finished` verification, immediate ephemeral-key zeroization, HRR, ALPN, SNI, mTLS, and `KeyUpdate`.

use core::fmt;
use core::mem::MaybeUninit;

use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::{CapError, InlineVec};
use rcore_crypto::mlkem::{
    MlKem1024, MlKem1024Ciphertext, MlKem1024DecapsulationKey, MlKem1024EncapsulationKey,
};
use rcore_crypto::pq::{
    X25519MlKem768, X25519MlKem768Ciphertext, X25519MlKem768PublicKey, X25519MlKem768SecretKey,
};
use rcore_crypto::secret::{Secret, Zeroize};
use rcore_crypto::x25519::{X25519PublicKey, X25519SecretKey};
use rcore_net::{DnsName, IpAddr};
use rcore_rand::Rng;
use rcore_sys::invariant;
use rcore_time::UnixTimestamp;

use crate::key_schedule::{
    HashSecret, KeySchedule, MAX_HASH_LEN, TrafficKeyMaterial, TranscriptHash,
    build_cert_verify_content, compute_finished_verify_data, next_traffic_secret,
    verify_finished_data,
};
use crate::record::{RecordCipher, RecordError};
use crate::wire::{
    AEAD_TAG_LEN, AlertDescription, AlertLevel, CipherSuite, ContentType, DOWNGRADE_SENTINEL_TLS11,
    DOWNGRADE_SENTINEL_TLS12, HELLO_RETRY_REQUEST_RANDOM, HandshakeType, LEGACY_VERSION_TLS10,
    LEGACY_VERSION_TLS12, MAX_CIPHERTEXT_LEN, MAX_HANDSHAKE_MSG_LEN, MAX_PLAINTEXT_LEN,
    MAX_RECORD_WIRE_LEN, NamedGroup, RECORD_HEADER_LEN, SignatureScheme, TLS_VERSION_13,
    WireReader, ext, patch_u16_len, patch_u24_len, put_slice, put_u8, put_u16, put_u24,
};
use crate::x509::{
    CertPublicKey, MAX_CHAIN_DEPTH, ServerName, TlsSigningKey, TrustStore, VerifyPurpose,
    X509Error, parse_cert_der, verify_cert_chain,
};

/// Maximum ALPN protocols advertised or supported.
pub const MAX_ALPN_PROTOCOLS: usize = 4;
/// Maximum length of a single ALPN protocol identifier (e.g. `"h2"`, `"http/1.1"`).
pub const MAX_ALPN_LEN: usize = 32;
/// Maximum certificate chain length held in a [`TlsIdentity`].
pub const MAX_IDENTITY_CERTS: usize = 4;
/// Outgoing TLS wire buffer capacity inside [`TlsConn`] (holds full multi-cert ML-DSA-87 flight).
pub const TX_WIRE_CAP: usize = 56 * 1024;
/// Incoming TLS ciphertext buffer capacity inside [`TlsConn`].
pub const RX_WIRE_CAP: usize = MAX_RECORD_WIRE_LEN + 2048;
/// Decrypted application plaintext buffer capacity inside [`TlsConn`].
pub const APP_RX_CAP: usize = MAX_PLAINTEXT_LEN + 1024;
/// Maximum consecutive non-progress control records (0-byte `AppData`, CCS, `KeyUpdate`, NST) tolerated.
const MAX_CONSECUTIVE_CONTROL_RECORDS: u8 = 32;

/// Key-exchange group preference policy (defaults to PQ-first RFC 10024 `X25519MLKEM768`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyExchangePolicy {
    /// PQ-first default: `X25519MLKEM768` (0x11EC) -> `MLKEM1024` (0x0202) -> `X25519` (0x001D).
    #[default]
    PqFirst,
    /// Strict CNSA 2.0 / pure-PQ: `MLKEM1024` (0x0202) only, refuses downgrade.
    Cnsa20,
    /// Post-quantum only: `X25519MLKEM768` -> `MLKEM1024`, refuses classical-only peers.
    PqOnly,
    /// Classical `X25519` only (for interop / HRR testing).
    X25519Only,
}

impl KeyExchangePolicy {
    #[must_use]
    pub const fn groups(self) -> &'static [NamedGroup] {
        match self {
            Self::PqFirst => &[
                NamedGroup::X25519MlKem768,
                NamedGroup::MlKem1024,
                NamedGroup::X25519,
            ],
            Self::Cnsa20 => &[NamedGroup::MlKem1024],
            Self::PqOnly => &[NamedGroup::X25519MlKem768, NamedGroup::MlKem1024],
            Self::X25519Only => &[NamedGroup::X25519],
        }
    }

    #[must_use]
    pub const fn primary_group(self) -> NamedGroup {
        match self {
            Self::PqFirst | Self::PqOnly => NamedGroup::X25519MlKem768,
            Self::Cnsa20 => NamedGroup::MlKem1024,
            Self::X25519Only => NamedGroup::X25519,
        }
    }

    #[must_use]
    pub fn allows(self, g: NamedGroup) -> bool {
        self.groups().contains(&g)
    }
}

/// Cipher suite preference policy (defaults to `TLS_AES_256_GCM_SHA384` first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CipherPolicy {
    /// `[TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256]`.
    #[default]
    Default,
    /// `TLS_AES_256_GCM_SHA384` only (CNSA 2.0).
    Aes256Only,
    /// `TLS_CHACHA20_POLY1305_SHA256` only.
    ChaCha20Only,
    /// `TLS_AES_128_GCM_SHA256` only.
    Aes128Only,
}

impl CipherPolicy {
    #[must_use]
    pub const fn suites(self) -> &'static [CipherSuite] {
        match self {
            Self::Default => &[
                CipherSuite::TlsAes256GcmSha384,
                CipherSuite::TlsChaCha20Poly1305Sha256,
                CipherSuite::TlsAes128GcmSha256,
            ],
            Self::Aes256Only => &[CipherSuite::TlsAes256GcmSha384],
            Self::ChaCha20Only => &[CipherSuite::TlsChaCha20Poly1305Sha256],
            Self::Aes128Only => &[CipherSuite::TlsAes128GcmSha256],
        }
    }

    #[must_use]
    pub fn allows(self, s: CipherSuite) -> bool {
        self.suites().contains(&s)
    }
}

/// Negotiated connection metadata available once the TLS 1.3 handshake completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeInfo {
    pub cipher_suite: CipherSuite,
    pub named_group: NamedGroup,
    pub peer_sig_scheme: Option<SignatureScheme>,
    pub alpn: Option<InlineStr<MAX_ALPN_LEN>>,
    pub sni: Option<InlineStr<253>>,
    pub used_hello_retry: bool,
    pub peer_authenticated: bool,
}

/// Errors produced by the TLS 1.3 sans-I/O state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    Alert(AlertDescription),
    PeerAlert(AlertDescription),
    Record(RecordError),
    X509(X509Error),
    KeyExchangeFailed,
    HandshakeNotComplete,
    Closed,
    BufferFull,
    Internal,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alert(d) => write!(f, "local TLS fatal alert: {d:?}"),
            Self::PeerAlert(d) => write!(f, "peer TLS fatal alert: {d:?}"),
            Self::Record(e) => write!(f, "TLS record error: {e}"),
            Self::X509(e) => write!(f, "TLS certificate verification error: {e}"),
            Self::KeyExchangeFailed => f.write_str("TLS key exchange failed"),
            Self::HandshakeNotComplete => f.write_str("TLS handshake is not complete"),
            Self::Closed => f.write_str("TLS connection is closed"),
            Self::BufferFull => f.write_str("TLS connection buffer is full"),
            Self::Internal => f.write_str("internal TLS state error"),
        }
    }
}

impl core::error::Error for TlsError {}

/// Borrowed certificate chain + signing key identity for a TLS server (or mTLS client).
#[derive(Debug)]
pub struct TlsIdentity<'a> {
    pub cert_chain_der: InlineVec<&'a [u8], MAX_IDENTITY_CERTS>,
    pub signing_key: &'a TlsSigningKey,
}

impl<'a> TlsIdentity<'a> {
    /// Creates a validated identity from a DER certificate chain (`[leaf, intermediate...]`) and
    /// matching signing key (verifying that the leaf's `SubjectPublicKeyInfo` matches `signing_key`).
    pub fn new(certs: &[&'a [u8]], signing_key: &'a TlsSigningKey) -> Result<Self, TlsError> {
        if certs.is_empty() || certs.len() > MAX_IDENTITY_CERTS {
            return Err(TlsError::X509(X509Error::EmptyChain));
        }
        let mut expected_spki_raw = [MaybeUninit::<u8>::uninit(); 3072];
        let mut expected_spki = ByteBuf::from_uninit_slice(&mut expected_spki_raw);
        signing_key
            .write_spki_der(&mut expected_spki)
            .map_err(TlsError::X509)?;

        let mut cert_chain_der = InlineVec::new();
        for (idx, &c) in certs.iter().enumerate() {
            let parsed = parse_cert_der(c).map_err(TlsError::X509)?;
            if idx == 0 && parsed.spki_raw != expected_spki.as_bytes() {
                return Err(TlsError::X509(X509Error::InvalidPublicKey));
            }
            let _ = cert_chain_der.try_push(c);
        }
        Ok(Self {
            cert_chain_der,
            signing_key,
        })
    }
}

/// Correct-by-construction TLS 1.3 client configuration.
///
/// Always requires a [`TrustStore`] so certificate verification can never be silently omitted.
#[derive(Debug)]
pub struct ClientConfig<'a> {
    pub trust_store: &'a TrustStore<'a>,
    pub kex: KeyExchangePolicy,
    pub ciphers: CipherPolicy,
    pub alpn: InlineVec<&'a str, MAX_ALPN_PROTOCOLS>,
    pub client_identity: Option<&'a TlsIdentity<'a>>,
}

impl<'a> ClientConfig<'a> {
    #[must_use]
    pub const fn new(trust_store: &'a TrustStore<'a>) -> Self {
        Self {
            trust_store,
            kex: KeyExchangePolicy::PqFirst,
            ciphers: CipherPolicy::Default,
            alpn: InlineVec::new(),
            client_identity: None,
        }
    }

    /// Creates a strict CNSA 2.0 configuration (`MLKEM1024` + `TLS_AES_256_GCM_SHA384`).
    #[must_use]
    pub const fn cnsa20(trust_store: &'a TrustStore<'a>) -> Self {
        Self {
            trust_store,
            kex: KeyExchangePolicy::Cnsa20,
            ciphers: CipherPolicy::Aes256Only,
            alpn: InlineVec::new(),
            client_identity: None,
        }
    }

    #[must_use]
    pub fn with_alpn(mut self, protos: &[&'a str]) -> Self {
        self.alpn.clear();
        for &p in protos {
            if !p.is_empty() && p.len() <= MAX_ALPN_LEN {
                let _ = self.alpn.try_push(p);
            }
        }
        self
    }

    #[must_use]
    pub const fn with_kex(mut self, kex: KeyExchangePolicy) -> Self {
        self.kex = kex;
        self
    }

    #[must_use]
    pub const fn with_ciphers(mut self, ciphers: CipherPolicy) -> Self {
        self.ciphers = ciphers;
        self
    }

    #[must_use]
    pub const fn with_client_identity(mut self, id: &'a TlsIdentity<'a>) -> Self {
        self.client_identity = Some(id);
        self
    }
}

/// Correct-by-construction TLS 1.3 server configuration.
#[derive(Debug)]
pub struct ServerConfig<'a> {
    pub identity: &'a TlsIdentity<'a>,
    pub kex: KeyExchangePolicy,
    pub ciphers: CipherPolicy,
    pub alpn: InlineVec<&'a str, MAX_ALPN_PROTOCOLS>,
    pub require_alpn_match: bool,
    pub client_trust_store: Option<&'a TrustStore<'a>>,
}

impl<'a> ServerConfig<'a> {
    #[must_use]
    pub const fn new(identity: &'a TlsIdentity<'a>) -> Self {
        Self {
            identity,
            kex: KeyExchangePolicy::PqFirst,
            ciphers: CipherPolicy::Default,
            alpn: InlineVec::new(),
            require_alpn_match: false,
            client_trust_store: None,
        }
    }

    #[must_use]
    pub fn with_alpn(mut self, protos: &[&'a str]) -> Self {
        self.alpn.clear();
        for &p in protos {
            if !p.is_empty() && p.len() <= MAX_ALPN_LEN {
                let _ = self.alpn.try_push(p);
            }
        }
        self
    }

    #[must_use]
    pub const fn with_kex(mut self, kex: KeyExchangePolicy) -> Self {
        self.kex = kex;
        self
    }

    #[must_use]
    pub const fn with_ciphers(mut self, ciphers: CipherPolicy) -> Self {
        self.ciphers = ciphers;
        self
    }

    #[must_use]
    pub const fn with_client_auth(mut self, trust_store: &'a TrustStore<'a>) -> Self {
        self.client_trust_store = Some(trust_store);
        self
    }
}

/// Ephemeral client key-share secret key — immediately dropped & zeroized after `ServerHello`.
#[allow(clippy::large_enum_variant)]
enum EphemeralSecret {
    X25519MlKem768(X25519MlKem768SecretKey),
    MlKem1024(MlKem1024DecapsulationKey),
    X25519(X25519SecretKey),
}

impl EphemeralSecret {
    const fn group(&self) -> NamedGroup {
        match self {
            Self::X25519MlKem768(_) => NamedGroup::X25519MlKem768,
            Self::MlKem1024(_) => NamedGroup::MlKem1024,
            Self::X25519(_) => NamedGroup::X25519,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    ClientStart,
    ClientWaitServerHello,
    ClientWaitEncryptedExtensions,
    ClientWaitCertOrCertReq,
    ClientWaitCertificate,
    ClientWaitCertVerify,
    ClientWaitFinished,
    ServerWaitClientHello,
    ServerWaitClientHello2,
    ServerWaitClientCert,
    ServerWaitClientCertVerify,
    ServerWaitClientFinished,
    Connected,
    Failed,
}

/// Sans-I/O PQ-first TLS 1.3 connection state machine (both Client & Server).
///
/// Designed to be carved in an [`rcore_alloc::Arena`] or leased from a [`rcore_alloc::Pool`] so
/// async task frames stay compact (`<= 1 KiB`).
#[allow(clippy::struct_excessive_bools)]
pub struct TlsConn {
    role: Role,
    phase: Phase,
    // Handshake negotiation state
    kex_policy: KeyExchangePolicy,
    cipher_policy: CipherPolicy,
    expected_server_name: Option<ServerName>,
    client_random: [u8; 32],
    legacy_session_id: [u8; 32],
    legacy_session_id_len: usize,
    got_hrr: bool,
    sent_ccs: bool,
    suite: Option<CipherSuite>,
    group: Option<NamedGroup>,
    peer_sig_scheme: Option<SignatureScheme>,
    negotiated_alpn: Option<InlineStr<MAX_ALPN_LEN>>,
    sni: Option<InlineStr<253>>,
    offered_alpn: InlineVec<InlineStr<MAX_ALPN_LEN>, MAX_ALPN_PROTOCOLS>,
    server_require_alpn: bool,
    client_auth_requested: bool,
    cert_req_context: InlineVec<u8, 64>,
    peer_authenticated: bool,
    // Ephemeral & cryptographic state (wiped on handshake completion / Drop)
    transcript: TranscriptHash,
    ephemeral: Option<EphemeralSecret>,
    key_schedule: Option<KeySchedule>,
    client_hs_secret: Option<HashSecret>,
    server_hs_secret: Option<HashSecret>,
    client_app_secret: Option<HashSecret>,
    server_app_secret: Option<HashSecret>,
    peer_pub_key: Option<CertPublicKey>,
    read_cipher: Option<RecordCipher>,
    write_cipher: Option<RecordCipher>,
    // Peer close / control-frame / error tracking
    peer_closed: bool,
    local_closed: bool,
    pending_key_update_ack: bool,
    requested_peer_key_update: bool,
    consecutive_control_records: u8,
    // Uninitialized-until-written inline buffers (zero `memset` on construction)
    rx_wire: InlineVec<u8, RX_WIRE_CAP>,
    rx_wire_pos: usize,
    tx_wire: InlineVec<u8, TX_WIRE_CAP>,
    tx_wire_pos: usize,
    hs_buf: InlineVec<u8, MAX_HANDSHAKE_MSG_LEN>,
    hs_hi: usize,
    app_rx: InlineVec<u8, APP_RX_CAP>,
    app_rx_pos: usize,
    app_rx_hi: usize,
}

impl fmt::Debug for TlsConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConn")
            .field("role", &self.role)
            .field("phase", &self.phase)
            .field("suite", &self.suite)
            .field("group", &self.group)
            .field("peer_closed", &self.peer_closed)
            .finish_non_exhaustive()
    }
}

impl Drop for TlsConn {
    fn drop(&mut self) {
        self.ephemeral = None;
        self.key_schedule = None;
        self.client_hs_secret = None;
        self.server_hs_secret = None;
        self.client_app_secret = None;
        self.server_app_secret = None;
        self.read_cipher = None;
        self.write_cipher = None;
        self.client_random.zeroize();
        self.legacy_session_id.zeroize();
        self.scrub_sensitive_buffers();
    }
}

impl TlsConn {
    /// Initializes an unstarted [`TlsConn`] with uninitialized backing buffers (zero `memset` overhead).
    #[must_use]
    #[allow(clippy::large_stack_arrays)]
    pub fn new_client_unstarted() -> Self {
        Self {
            role: Role::Client,
            phase: Phase::ClientStart,
            kex_policy: KeyExchangePolicy::PqFirst,
            cipher_policy: CipherPolicy::Default,
            expected_server_name: None,
            client_random: [0u8; 32],
            legacy_session_id: [0u8; 32],
            legacy_session_id_len: 0,
            got_hrr: false,
            sent_ccs: false,
            suite: None,
            group: None,
            peer_sig_scheme: None,
            negotiated_alpn: None,
            sni: None,
            offered_alpn: InlineVec::new(),
            server_require_alpn: false,
            client_auth_requested: false,
            cert_req_context: InlineVec::new(),
            peer_authenticated: false,
            transcript: TranscriptHash::new_dual(),
            ephemeral: None,
            key_schedule: None,
            client_hs_secret: None,
            server_hs_secret: None,
            client_app_secret: None,
            server_app_secret: None,
            peer_pub_key: None,
            read_cipher: None,
            write_cipher: None,
            peer_closed: false,
            local_closed: false,
            pending_key_update_ack: false,
            requested_peer_key_update: false,
            consecutive_control_records: 0,
            rx_wire: InlineVec::new(),
            rx_wire_pos: 0,
            tx_wire: InlineVec::new(),
            tx_wire_pos: 0,
            hs_buf: InlineVec::new(),
            hs_hi: 0,
            app_rx: InlineVec::new(),
            app_rx_pos: 0,
            app_rx_hi: 0,
        }
    }

    fn scrub_sensitive_buffers(&mut self) {
        if self.app_rx_hi > self.app_rx.len() {
            let _ = self
                .app_rx
                .try_extend_zeroed(self.app_rx_hi - self.app_rx.len());
        }
        self.app_rx.as_mut_slice().zeroize();
        self.app_rx.clear();
        self.app_rx_pos = 0;
        self.app_rx_hi = 0;

        if self.hs_hi > self.hs_buf.len() {
            let _ = self
                .hs_buf
                .try_extend_zeroed(self.hs_hi - self.hs_buf.len());
        }
        self.hs_buf.as_mut_slice().zeroize();
        self.hs_buf.clear();
        self.hs_hi = 0;
    }

    /// Resets this [`TlsConn`] for a new client handshake bound to `server_name` and emits `ClientHello`.
    pub fn reset_client(
        &mut self,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        self.clear_common(Role::Client, Phase::ClientStart, cfg.kex, cfg.ciphers);
        self.expected_server_name = Some(*server_name);
        for &p in cfg.alpn.as_slice() {
            let mut s = InlineStr::<MAX_ALPN_LEN>::new();
            if s.try_push_str(p).is_ok() {
                let _ = self.offered_alpn.try_push(s);
            }
        }
        if let Some(host) = server_name.sni_hostname() {
            let mut s = InlineStr::<253>::new();
            if s.try_push_str(host).is_ok() {
                self.sni = Some(s);
            }
        }
        rng.fill_bytes(&mut self.client_random);
        rng.fill_bytes(&mut self.legacy_session_id);
        self.legacy_session_id_len = 32;

        let primary = cfg.kex.primary_group();
        self.emit_client_hello(primary, None, rng)?;
        self.phase = Phase::ClientWaitServerHello;
        Ok(())
    }

    /// Resets this [`TlsConn`] for a new server handshake awaiting `ClientHello`.
    pub fn reset_server(&mut self, cfg: &ServerConfig<'_>) {
        self.clear_common(
            Role::Server,
            Phase::ServerWaitClientHello,
            cfg.kex,
            cfg.ciphers,
        );
        for &p in cfg.alpn.as_slice() {
            let mut s = InlineStr::<MAX_ALPN_LEN>::new();
            if s.try_push_str(p).is_ok() {
                let _ = self.offered_alpn.try_push(s);
            }
        }
        self.server_require_alpn = cfg.require_alpn_match;
        self.client_auth_requested = cfg.client_trust_store.is_some();
    }

    fn clear_common(
        &mut self,
        role: Role,
        phase: Phase,
        kex_policy: KeyExchangePolicy,
        cipher_policy: CipherPolicy,
    ) {
        self.role = role;
        self.phase = phase;
        self.kex_policy = kex_policy;
        self.cipher_policy = cipher_policy;
        self.expected_server_name = None;
        self.client_random.zeroize();
        self.legacy_session_id.zeroize();
        self.legacy_session_id_len = 0;
        self.got_hrr = false;
        self.sent_ccs = false;
        self.suite = None;
        self.group = None;
        self.peer_sig_scheme = None;
        self.negotiated_alpn = None;
        self.sni = None;
        self.offered_alpn.clear();
        self.server_require_alpn = false;
        self.client_auth_requested = false;
        self.cert_req_context.clear();
        self.peer_authenticated = false;
        self.transcript = TranscriptHash::new_dual();
        self.ephemeral = None;
        self.key_schedule = None;
        self.client_hs_secret = None;
        self.server_hs_secret = None;
        self.client_app_secret = None;
        self.server_app_secret = None;
        self.peer_pub_key = None;
        self.read_cipher = None;
        self.write_cipher = None;
        self.peer_closed = false;
        self.local_closed = false;
        self.pending_key_update_ack = false;
        self.requested_peer_key_update = false;
        self.consecutive_control_records = 0;
        self.rx_wire.clear();
        self.rx_wire_pos = 0;
        self.tx_wire.clear();
        self.tx_wire_pos = 0;
        self.scrub_sensitive_buffers();
    }

    #[must_use]
    #[inline]
    pub const fn is_connected(&self) -> bool {
        matches!(self.phase, Phase::Connected)
    }

    #[must_use]
    #[inline]
    pub const fn is_peer_closed(&self) -> bool {
        self.peer_closed
    }

    #[must_use]
    #[inline]
    pub fn handshake_info(&self) -> Option<HandshakeInfo> {
        if !self.is_connected() {
            return None;
        }
        Some(HandshakeInfo {
            cipher_suite: self.suite?,
            named_group: self.group?,
            peer_sig_scheme: self.peer_sig_scheme,
            alpn: self.negotiated_alpn,
            sni: self.sni,
            used_hello_retry: self.got_hrr,
            peer_authenticated: self.peer_authenticated,
        })
    }

    /// Pending encrypted/handshake wire bytes ready to be sent to the peer socket.
    #[must_use]
    #[inline]
    pub fn pending_tx(&self) -> &[u8] {
        self.tx_wire
            .as_slice()
            .get(self.tx_wire_pos..)
            .unwrap_or(&[])
    }

    /// Marks `n` bytes of [`Self::pending_tx`] as transmitted on the wire.
    #[inline]
    pub fn advance_tx(&mut self, n: usize) {
        let avail = self.tx_wire.len().saturating_sub(self.tx_wire_pos);
        let take = n.min(avail);
        self.tx_wire_pos += take;
        if self.tx_wire_pos >= self.tx_wire.len() {
            self.tx_wire_pos = 0;
            self.tx_wire.clear();
        }
        let _ = self.try_flush_pending_key_update_ack();
    }

    /// Decrypted application plaintext bytes available for reading.
    #[must_use]
    #[inline]
    pub fn pending_app_rx(&self) -> &[u8] {
        self.app_rx.as_slice().get(self.app_rx_pos..).unwrap_or(&[])
    }

    /// Consumes `n` bytes from [`Self::pending_app_rx`].
    #[inline]
    pub fn consume_app_rx(&mut self, n: usize) {
        let avail = self.app_rx.len().saturating_sub(self.app_rx_pos);
        let take = n.min(avail);
        self.app_rx_pos += take;
        if self.app_rx_pos >= self.app_rx.len() {
            self.app_rx_pos = 0;
            self.app_rx.clear();
        }
    }

    /// Copies up to `dst.len()` decrypted application bytes out of the internal buffer.
    pub fn read_app_data(&mut self, dst: &mut [u8]) -> usize {
        let avail = self.pending_app_rx();
        let n = avail.len().min(dst.len());
        if n > 0
            && let (Some(src), Some(out)) = (avail.get(..n), dst.get_mut(..n))
        {
            out.copy_from_slice(src);
            self.consume_app_rx(n);
        }
        n
    }

    /// Feeds incoming raw TCP wire bytes into the client state machine and processes all complete records.
    ///
    /// Uses the [`ServerName`] bound during [`Self::reset_client`]. Returns bytes consumed from `wire_in`.
    pub fn feed_client(
        &mut self,
        wire_in: &[u8],
        cfg: &ClientConfig<'_>,
        now: UnixTimestamp,
        rng: &mut Rng,
    ) -> Result<usize, TlsError> {
        invariant!(self.role == Role::Client);
        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }
        if self.peer_closed && !wire_in.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
        }
        let Some(server_name) = self.expected_server_name else {
            return Err(TlsError::HandshakeNotComplete);
        };
        let consumed = self.append_rx_wire(wire_in);
        self.process_records_client(cfg, &server_name, now, rng)?;
        Ok(consumed)
    }

    /// Feeds incoming raw TCP wire bytes into the server state machine and processes all complete records.
    ///
    /// Returns the number of bytes consumed from `wire_in`.
    pub fn feed_server(
        &mut self,
        wire_in: &[u8],
        cfg: &ServerConfig<'_>,
        now: UnixTimestamp,
        rng: &mut Rng,
    ) -> Result<usize, TlsError> {
        invariant!(self.role == Role::Server);
        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }
        if self.peer_closed && !wire_in.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
        }
        let consumed = self.append_rx_wire(wire_in);
        self.process_records_server(cfg, now, rng)?;
        Ok(consumed)
    }

    /// Feeds incoming raw TCP wire bytes once the TLS 1.3 handshake has completed.
    ///
    /// Processes encrypted application data, post-handshake `KeyUpdate`/`NewSessionTicket`,
    /// and TLS alerts without requiring handshake configuration or RNG.
    pub fn feed_connected(&mut self, wire_in: &[u8]) -> Result<usize, TlsError> {
        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }
        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }
        if self.peer_closed && !wire_in.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
        }
        let consumed = self.append_rx_wire(wire_in);
        self.process_records_connected()?;
        Ok(consumed)
    }

    #[inline]
    const fn rx_wire_unread(&self) -> usize {
        self.rx_wire.len().saturating_sub(self.rx_wire_pos)
    }

    #[inline]
    fn rx_wire_slice(&self) -> &[u8] {
        self.rx_wire
            .as_slice()
            .get(self.rx_wire_pos..)
            .unwrap_or(&[])
    }

    /// Remaining capacity in `rx_wire` (after automatic cursor compaction) before needing to drain.
    #[must_use]
    #[inline]
    pub const fn rx_wire_space(&self) -> usize {
        RX_WIRE_CAP.saturating_sub(self.rx_wire_unread())
    }

    /// Returns true if buffered encrypted wire bytes await processing.
    #[must_use]
    #[inline]
    pub const fn has_pending_rx_wire(&self) -> bool {
        self.rx_wire_unread() > 0
    }

    #[inline]
    fn can_accept_next_connected_record(&self) -> bool {
        let Some(hdr) = self
            .rx_wire_slice()
            .first_chunk::<RECORD_HEADER_LEN>()
            .copied()
        else {
            return false;
        };
        let [_, _, _, l0, l1] = hdr;
        let rec_len = usize::from(u16::from_be_bytes([l0, l1]));
        if rec_len > MAX_CIPHERTEXT_LEN {
            return true;
        }
        let max_pt = rec_len.saturating_sub(AEAD_TAG_LEN + 1);
        let unread_app = self.app_rx.len().saturating_sub(self.app_rx_pos);
        APP_RX_CAP.saturating_sub(unread_app) >= max_pt
    }

    fn note_control_record(&mut self) -> Result<(), TlsError> {
        self.consecutive_control_records = self.consecutive_control_records.saturating_add(1);
        if self.consecutive_control_records > MAX_CONSECUTIVE_CONTROL_RECORDS {
            return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn process_records_connected(&mut self) -> Result<(), TlsError> {
        while self.can_accept_next_connected_record() {
            let Some((ct, len, total_rec)) = self.decrypt_next_record_in_place()? else {
                break;
            };
            let res = self.dispatch_connected_record(ct, len);
            self.consume_rx_wire(total_rec);
            res?;
            if self.peer_closed {
                if self.has_pending_rx_wire() {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                return Ok(());
            }
        }
        Ok(())
    }

    #[allow(clippy::large_stack_arrays)]
    fn dispatch_connected_record(&mut self, ct: ContentType, len: usize) -> Result<(), TlsError> {
        match ct {
            ContentType::ApplicationData => {
                if !self.hs_buf.is_empty() {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                if len == 0 {
                    return self.note_control_record();
                }
                self.consecutive_control_records = 0;
                self.copy_rx_payload_to_app(len)
            }
            ContentType::Alert => {
                if !self.hs_buf.is_empty() {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                self.handle_rx_alert(len)
            }
            ContentType::Handshake => {
                self.append_rx_payload_to_hs(len)?;
                loop {
                    let next_hs = match self.peek_complete_handshake() {
                        Ok(v) => v,
                        Err(TlsError::Alert(desc)) => {
                            return Err(self.queue_fatal_alert(desc));
                        }
                        Err(e) => return Err(e),
                    };
                    let Some((hs_type, total)) = next_hs else {
                        break;
                    };
                    let mut msg_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
                    let mut msg_buf = ByteBuf::from_uninit_slice(&mut msg_raw);
                    if let Some(src) = self.hs_buf.as_slice().get(..total) {
                        let _ = msg_buf.put_slice(src);
                    }
                    self.pop_handshake_bytes(total);
                    let body = msg_buf.as_bytes().get(4..total).unwrap_or(&[]);
                    match hs_type {
                        HandshakeType::NewSessionTicket if self.role == Role::Client => {
                            self.note_control_record()?;
                            self.validate_new_session_ticket(body)?;
                        }
                        HandshakeType::KeyUpdate => {
                            if !self.hs_buf.is_empty() {
                                return Err(
                                    self.queue_fatal_alert(AlertDescription::UnexpectedMessage)
                                );
                            }
                            self.note_control_record()?;
                            self.on_key_update(body)?;
                        }
                        _ => {
                            return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                        }
                    }
                }
                Ok(())
            }
            ContentType::ChangeCipherSpec => {
                Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage))
            }
        }
    }

    fn validate_new_session_ticket(&mut self, body: &[u8]) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let _lifetime = r
            .read_bytes(4)
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        let _age_add = r
            .read_bytes(4)
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        let _nonce = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        let ticket = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if ticket.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        let exts = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        check_no_duplicate_extensions(exts).map_err(|desc| self.queue_fatal_alert(desc))
    }

    fn copy_rx_payload_to_app(&mut self, len: usize) -> Result<(), TlsError> {
        self.compact_app_rx();
        if self.app_rx.remaining() < len {
            return Err(TlsError::BufferFull);
        }
        let start = self.rx_wire_pos + RECORD_HEADER_LEN;
        let Some(src) = self.rx_wire.as_slice().get(start..start + len) else {
            return Err(TlsError::Internal);
        };
        if self.app_rx.try_extend_copied(src).is_err() {
            return Err(TlsError::BufferFull);
        }
        if self.app_rx.len() > self.app_rx_hi {
            self.app_rx_hi = self.app_rx.len();
        }
        Ok(())
    }

    fn append_rx_payload_to_hs(&mut self, len: usize) -> Result<(), TlsError> {
        if self.hs_buf.remaining() < len {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        let start = self.rx_wire_pos + RECORD_HEADER_LEN;
        let Some(src) = self.rx_wire.as_slice().get(start..start + len) else {
            return Err(TlsError::Internal);
        };
        if self.hs_buf.try_extend_copied(src).is_err() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        if self.hs_buf.len() > self.hs_hi {
            self.hs_hi = self.hs_buf.len();
        }
        Ok(())
    }

    fn handle_rx_alert(&mut self, len: usize) -> Result<(), TlsError> {
        if len != 2 {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        let start = self.rx_wire_pos + RECORD_HEADER_LEN;
        let Some(&[level_raw, desc_raw]) = self
            .rx_wire
            .as_slice()
            .get(start..start + 2)
            .and_then(|s| s.first_chunk::<2>())
        else {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        };
        let Some(level) = AlertLevel::from_u8(level_raw) else {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        };
        if desc_raw == AlertDescription::CloseNotify as u8 {
            if !self.hs_buf.is_empty() {
                return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
            }
            self.peer_closed = true;
            return Ok(());
        }
        // RFC 8446 §6.1: `user_canceled` is a benign warning notification; ignore without closing.
        if desc_raw == AlertDescription::UserCanceled as u8 && level == AlertLevel::Warning {
            return self.note_control_record();
        }
        let desc = AlertDescription::from_u8(desc_raw).unwrap_or(AlertDescription::InternalError);
        self.phase = Phase::Failed;
        Err(TlsError::PeerAlert(desc))
    }

    fn consume_rx_wire(&mut self, total_rec: usize) {
        let avail = self.rx_wire_unread();
        let take = total_rec.min(avail);
        self.rx_wire_pos += take;
        if self.rx_wire_pos >= self.rx_wire.len() {
            self.rx_wire.clear();
            self.rx_wire_pos = 0;
        }
    }

    /// Encrypts application data into one or more TLS 1.3 records queued in [`Self::pending_tx`].
    ///
    /// Returns the number of plaintext bytes accepted (may be less than `plaintext.len()` if `tx_wire` fills).
    pub fn write_app_data(&mut self, plaintext: &[u8]) -> Result<usize, TlsError> {
        if self.phase == Phase::Failed || self.local_closed {
            return Err(TlsError::Closed);
        }
        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }
        self.compact_tx();
        let _ = self.try_flush_pending_key_update_ack();
        // RFC 8446 §5.5: proactively rotate traffic keys before hitting AEAD confidentiality limit.
        if self
            .write_cipher
            .as_ref()
            .is_some_and(RecordCipher::needs_key_update)
        {
            self.initiate_key_update(false)?;
        }
        let mut written = 0usize;
        while written < plaintext.len() {
            let space = self.tx_wire.remaining();
            let overhead = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN;
            if space <= overhead {
                break;
            }
            let max_chunk = (space - overhead).min(MAX_PLAINTEXT_LEN);
            let rem = plaintext.len() - written;
            let take = rem.min(max_chunk);
            let Some(chunk) = plaintext.get(written..written + take) else {
                break;
            };
            self.seal_into_tx(ContentType::ApplicationData, chunk)?;
            written += take;
        }
        Ok(written)
    }

    /// Initiates an RFC 8446 §4.6.3 `KeyUpdate`, rotating our outbound traffic key immediately.
    pub fn initiate_key_update(&mut self, request_peer_update: bool) -> Result<(), TlsError> {
        if self.phase == Phase::Failed || self.local_closed {
            return Err(TlsError::Closed);
        }
        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }
        self.pending_key_update_ack = false;
        let msg = [
            HandshakeType::KeyUpdate as u8,
            0,
            0,
            1,
            u8::from(request_peer_update),
        ];
        self.seal_into_tx(ContentType::Handshake, &msg)?;
        if request_peer_update {
            self.requested_peer_key_update = true;
        }
        self.rotate_write_key()
    }

    fn try_flush_pending_key_update_ack(&mut self) -> Result<(), TlsError> {
        if !self.pending_key_update_ack || !self.is_connected() || self.local_closed {
            return Ok(());
        }
        self.compact_tx();
        let needed = RECORD_HEADER_LEN + 5 + 1 + AEAD_TAG_LEN;
        if self.tx_wire.remaining() < needed {
            return Ok(());
        }
        self.pending_key_update_ack = false;
        let reply = [HandshakeType::KeyUpdate as u8, 0, 0, 1, 0];
        self.seal_into_tx(ContentType::Handshake, &reply)?;
        self.rotate_write_key()
    }

    /// Queues an encrypted TLS `close_notify` alert for clean shutdown.
    pub fn queue_close_notify(&mut self) -> Result<(), TlsError> {
        if self.local_closed {
            return Ok(());
        }
        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }
        let _ = self.try_flush_pending_key_update_ack();
        self.local_closed = true;
        let alert = [
            AlertLevel::Warning as u8,
            AlertDescription::CloseNotify as u8,
        ];
        if self.write_cipher.is_some() {
            self.seal_into_tx(ContentType::Alert, &alert)
        } else {
            self.write_plaintext_record(ContentType::Alert, &alert)
        }
    }

    // -------------------------------------------------------------------------
    // Internal buffer & record helpers
    // -------------------------------------------------------------------------

    fn compact_rx_wire(&mut self) {
        if self.rx_wire_pos > 0 {
            let rem = self.rx_wire.len().saturating_sub(self.rx_wire_pos);
            if rem > 0 {
                self.rx_wire
                    .as_mut_slice()
                    .copy_within(self.rx_wire_pos..self.rx_wire_pos + rem, 0);
            }
            self.rx_wire.truncate(rem);
            self.rx_wire_pos = 0;
        }
    }

    fn append_rx_wire(&mut self, wire_in: &[u8]) -> usize {
        if wire_in.is_empty() {
            return 0;
        }
        if self.rx_wire.remaining() < wire_in.len() {
            self.compact_rx_wire();
        }
        self.rx_wire.extend_copied(wire_in)
    }

    fn compact_tx(&mut self) {
        if self.tx_wire_pos > 0 {
            let rem = self.tx_wire.len().saturating_sub(self.tx_wire_pos);
            if rem > 0 {
                self.tx_wire
                    .as_mut_slice()
                    .copy_within(self.tx_wire_pos..self.tx_wire_pos + rem, 0);
            }
            self.tx_wire_pos = 0;
            self.tx_wire.truncate(rem);
        }
    }

    fn compact_app_rx(&mut self) {
        if self.app_rx_pos > 0 {
            let rem = self.app_rx.len().saturating_sub(self.app_rx_pos);
            if rem > 0 {
                self.app_rx
                    .as_mut_slice()
                    .copy_within(self.app_rx_pos..self.app_rx_pos + rem, 0);
            }
            self.app_rx_pos = 0;
            self.app_rx.truncate(rem);
        }
    }

    fn write_plaintext_record(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
    ) -> Result<(), TlsError> {
        self.write_plaintext_record_with_version(content_type, LEGACY_VERSION_TLS12, payload)
    }

    fn write_plaintext_record_with_version(
        &mut self,
        content_type: ContentType,
        legacy_ver: u16,
        payload: &[u8],
    ) -> Result<(), TlsError> {
        self.compact_tx();
        let mut offset = 0usize;
        while offset < payload.len() {
            let chunk_len = (payload.len() - offset).min(MAX_PLAINTEXT_LEN);
            let total = RECORD_HEADER_LEN + chunk_len;
            if self.tx_wire.remaining() < total {
                return Err(TlsError::BufferFull);
            }
            let [v0, v1] = legacy_ver.to_be_bytes();
            #[allow(clippy::cast_possible_truncation)]
            let [l0, l1] = (chunk_len as u16).to_be_bytes();
            let hdr = [content_type as u8, v0, v1, l0, l1];
            let Some(src) = payload.get(offset..offset + chunk_len) else {
                return Err(TlsError::Internal);
            };
            let start = self.tx_wire.len();
            if self.tx_wire.try_extend_copied(&hdr).is_err()
                || self.tx_wire.try_extend_copied(src).is_err()
            {
                self.tx_wire.truncate(start);
                return Err(TlsError::BufferFull);
            }
            offset += chunk_len;
        }
        Ok(())
    }

    fn seal_into_tx(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
    ) -> Result<(), TlsError> {
        self.compact_tx();
        let mut offset = 0usize;
        while offset < plaintext.len() || (plaintext.is_empty() && offset == 0) {
            let take = (plaintext.len() - offset).min(MAX_PLAINTEXT_LEN);
            let Some(chunk) = plaintext.get(offset..offset + take) else {
                return Err(TlsError::Internal);
            };
            let Some(cipher) = self.write_cipher.as_mut() else {
                return Err(TlsError::Internal);
            };
            let _ = cipher
                .seal_record_into_vec(content_type, chunk, &mut self.tx_wire)
                .map_err(|e| match e {
                    RecordError::BufferTooSmall => TlsError::BufferFull,
                    other => TlsError::Record(other),
                })?;
            offset += take;
            if plaintext.is_empty() {
                break;
            }
        }
        Ok(())
    }

    fn queue_fatal_alert(&mut self, desc: AlertDescription) -> TlsError {
        self.phase = Phase::Failed;
        let alert = [AlertLevel::Fatal as u8, desc as u8];
        if self.write_cipher.is_some() {
            let _ = self.seal_into_tx(ContentType::Alert, &alert);
        } else {
            let _ = self.write_plaintext_record(ContentType::Alert, &alert);
        }
        TlsError::Alert(desc)
    }

    fn emit_middlebox_ccs(&mut self) -> Result<(), TlsError> {
        if !self.sent_ccs {
            self.sent_ccs = true;
            self.write_plaintext_record(ContentType::ChangeCipherSpec, &[1u8])?;
        }
        Ok(())
    }

    fn rotate_read_key(&mut self) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let secret_slot = match self.role {
            Role::Client => &mut self.server_app_secret,
            Role::Server => &mut self.client_app_secret,
        };
        let Some(cur) = secret_slot.as_ref() else {
            return Err(TlsError::Internal);
        };
        let next = next_traffic_secret(suite, cur);
        let mat = TrafficKeyMaterial::derive(suite, &next);
        self.read_cipher = Some(RecordCipher::new(&mat));
        *secret_slot = Some(next);
        self.requested_peer_key_update = false;
        Ok(())
    }

    fn rotate_write_key(&mut self) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let secret_slot = match self.role {
            Role::Client => &mut self.client_app_secret,
            Role::Server => &mut self.server_app_secret,
        };
        let Some(cur) = secret_slot.as_ref() else {
            return Err(TlsError::Internal);
        };
        let next = next_traffic_secret(suite, cur);
        let mat = TrafficKeyMaterial::derive(suite, &next);
        self.write_cipher = Some(RecordCipher::new(&mat));
        *secret_slot = Some(next);
        Ok(())
    }

    /// Decrypts the next complete TLS record in place inside `rx_wire[rx_wire_pos + RECORD_HEADER_LEN..]`.
    ///
    /// Returns `Ok(Some((content_type, payload_len, total_rec_bytes)))` with decrypted payload at
    /// `self.rx_wire[rx_wire_pos + RECORD_HEADER_LEN..rx_wire_pos + RECORD_HEADER_LEN + payload_len]`,
    /// or `Ok(None)` if incomplete. Caller MUST call `self.consume_rx_wire(total_rec_bytes)`.
    fn decrypt_next_record_in_place(
        &mut self,
    ) -> Result<Option<(ContentType, usize, usize)>, TlsError> {
        if self.rx_wire_unread() < RECORD_HEADER_LEN {
            return Ok(None);
        }
        let Some(hdr_arr) = self
            .rx_wire_slice()
            .first_chunk::<RECORD_HEADER_LEN>()
            .copied()
        else {
            return Ok(None);
        };
        let [ct_raw, v0, v1, l0, l1] = hdr_arr;
        let Some(outer_ct) = ContentType::from_u8(ct_raw) else {
            return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
        };
        let legacy_ver = u16::from_be_bytes([v0, v1]);
        let rec_len = usize::from(u16::from_be_bytes([l0, l1]));

        let encrypted = self.read_cipher.is_some();
        let max_len = if encrypted {
            MAX_CIPHERTEXT_LEN
        } else {
            MAX_PLAINTEXT_LEN
        };
        if rec_len > max_len {
            return Err(self.queue_fatal_alert(AlertDescription::RecordOverflow));
        }

        // RFC 8446 §5.1 version check: tolerate 0x0301 on initial ClientHello, else require 0x0303.
        let allow_v301 = !encrypted && self.phase == Phase::ServerWaitClientHello;
        if legacy_ver != LEGACY_VERSION_TLS12 && !(allow_v301 && legacy_ver == LEGACY_VERSION_TLS10)
        {
            return Err(self.queue_fatal_alert(AlertDescription::ProtocolVersion));
        }

        let total_rec = RECORD_HEADER_LEN + rec_len;
        if self.rx_wire_unread() < total_rec {
            return Ok(None);
        }

        // Handle middlebox compatibility ChangeCipherSpec (RFC 8446 §5 & Appendix D.4):
        // ONLY valid after the first ClientHello has been sent/received and before Connected.
        if outer_ct == ContentType::ChangeCipherSpec {
            if self.is_connected()
                || self.phase == Phase::ServerWaitClientHello
                || rec_len != 1
                || self.rx_wire_slice().get(RECORD_HEADER_LEN) != Some(&1)
                || !self.hs_buf.is_empty()
            {
                return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
            }
            return Ok(Some((ContentType::ChangeCipherSpec, 1, total_rec)));
        }

        if encrypted {
            // Once read keys are active, every TLS 1.3 record (except middlebox CCS during handshake)
            // MUST have outer ContentType::ApplicationData (RFC 8446 §5.1/§6).
            if outer_ct != ContentType::ApplicationData {
                return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
            }
            let start = self.rx_wire_pos + RECORD_HEADER_LEN;
            let end = self.rx_wire_pos + total_rec;
            let Some(cipher) = self.read_cipher.as_mut() else {
                return Err(TlsError::Internal);
            };
            let Some(payload_mut) = self.rx_wire.as_mut_slice().get_mut(start..end) else {
                return Err(TlsError::Internal);
            };
            let (inner_ct, pt_len) = match cipher.open_record_in_place(&hdr_arr, payload_mut) {
                Ok(v) => v,
                Err(RecordError::RecordOverflow) => {
                    return Err(self.queue_fatal_alert(AlertDescription::RecordOverflow));
                }
                Err(RecordError::InvalidInnerContentType | RecordError::UnexpectedZeroLength) => {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                Err(_) => {
                    return Err(self.queue_fatal_alert(AlertDescription::BadRecordMac));
                }
            };
            let ask_peer_ku = self.is_connected()
                && !self.requested_peer_key_update
                && !self.local_closed
                && self
                    .read_cipher
                    .as_ref()
                    .is_some_and(RecordCipher::needs_key_update);
            if ask_peer_ku {
                let _ = self.initiate_key_update(true);
            }
            Ok(Some((inner_ct, pt_len, total_rec)))
        } else {
            if outer_ct == ContentType::ApplicationData {
                return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
            }
            if rec_len == 0 && matches!(outer_ct, ContentType::Handshake | ContentType::Alert) {
                return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
            }
            Ok(Some((outer_ct, rec_len, total_rec)))
        }
    }

    /// Checks if `hs_buf` contains a complete 4-byte-prefixed handshake message and returns `(type, total_len)`.
    const fn peek_complete_handshake(&self) -> Result<Option<(HandshakeType, usize)>, TlsError> {
        if self.hs_buf.len() < 4 {
            return Ok(None);
        }
        let Some(&[ht_raw, b0, b1, b2]) = self.hs_buf.as_slice().first_chunk::<4>() else {
            return Ok(None);
        };
        let body_len = ((b0 as usize) << 16) | ((b1 as usize) << 8) | (b2 as usize);
        let total = 4usize.saturating_add(body_len);
        if total > MAX_HANDSHAKE_MSG_LEN {
            return Err(TlsError::Alert(AlertDescription::DecodeError));
        }
        if self.hs_buf.len() < total {
            return Ok(None);
        }
        let Some(hs_type) = HandshakeType::from_u8(ht_raw) else {
            return Err(TlsError::Alert(AlertDescription::UnexpectedMessage));
        };
        Ok(Some((hs_type, total)))
    }

    fn pop_handshake_bytes(&mut self, total: usize) {
        let cur_len = self.hs_buf.len();
        let rem = cur_len.saturating_sub(total);
        if rem > 0 {
            self.hs_buf.as_mut_slice().copy_within(total..cur_len, 0);
        }
        self.hs_buf.truncate(rem);
    }

    // -------------------------------------------------------------------------
    // Client Handshake
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn emit_client_hello(
        &mut self,
        share_group: NamedGroup,
        cookie: Option<&[u8]>,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        // Generate ephemeral key share for `share_group`.
        let mut share_raw = [0u8; 1600];
        let share_len = match share_group {
            NamedGroup::X25519MlKem768 => {
                let (sk, pk) = X25519MlKem768::generate(rng);
                let bytes = pk.to_bytes();
                if let Some(dst) = share_raw.get_mut(..bytes.len()) {
                    dst.copy_from_slice(&bytes);
                }
                self.ephemeral = Some(EphemeralSecret::X25519MlKem768(sk));
                bytes.len()
            }
            NamedGroup::MlKem1024 => {
                let (dk, ek) = MlKem1024::generate(rng);
                let bytes = ek.as_bytes();
                if let Some(dst) = share_raw.get_mut(..bytes.len()) {
                    dst.copy_from_slice(bytes);
                }
                self.ephemeral = Some(EphemeralSecret::MlKem1024(dk));
                bytes.len()
            }
            NamedGroup::X25519 => {
                let sk = X25519SecretKey::generate(rng);
                let pk = sk.public_key();
                let bytes = pk.as_bytes();
                if let Some(dst) = share_raw.get_mut(..32) {
                    dst.copy_from_slice(bytes);
                }
                self.ephemeral = Some(EphemeralSecret::X25519(sk));
                32
            }
        };

        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 3072];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::ClientHello as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;

            // legacy_version = 0x0303, random (32B), legacy_session_id (32B)
            put_u16(&mut buf, LEGACY_VERSION_TLS12)?;
            put_slice(&mut buf, &self.client_random)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u8(&mut buf, self.legacy_session_id_len as u8)?;
            put_slice(
                &mut buf,
                self.legacy_session_id
                    .get(..self.legacy_session_id_len)
                    .unwrap_or(&[]),
            )?;

            // cipher_suites
            let suites = self.cipher_policy.suites();
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (suites.len() * 2) as u16)?;
            for &s in suites {
                put_u16(&mut buf, s.to_u16())?;
            }

            // legacy_compression_methods = [0]
            put_u8(&mut buf, 1)?;
            put_u8(&mut buf, 0)?;

            // extensions
            let exts_len_pos = buf.len();
            put_u16(&mut buf, 0)?;

            // 1. SNI (only for DNS hostnames, never IP literals per RFC 6066 §3)
            if let Some(sni) = self.sni {
                let h = sni.as_bytes();
                put_u16(&mut buf, ext::SERVER_NAME)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (h.len() + 5) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (h.len() + 3) as u16)?;
                put_u8(&mut buf, 0)?; // host_name
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, h.len() as u16)?;
                put_slice(&mut buf, h)?;
            }

            // 2. supported_versions = [0x0304]
            put_u16(&mut buf, ext::SUPPORTED_VERSIONS)?;
            put_u16(&mut buf, 3)?;
            put_u8(&mut buf, 2)?;
            put_u16(&mut buf, TLS_VERSION_13)?;

            // 3. supported_groups
            let groups = self.kex_policy.groups();
            put_u16(&mut buf, ext::SUPPORTED_GROUPS)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (groups.len() * 2 + 2) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (groups.len() * 2) as u16)?;
            for &g in groups {
                put_u16(&mut buf, g.to_u16())?;
            }

            // 4. signature_algorithms
            let hs_sigs = SignatureScheme::HANDSHAKE_DEFAULTS;
            put_u16(&mut buf, ext::SIGNATURE_ALGORITHMS)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (hs_sigs.len() * 2 + 2) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (hs_sigs.len() * 2) as u16)?;
            for s in hs_sigs {
                put_u16(&mut buf, s.to_u16())?;
            }

            // 5. signature_algorithms_cert
            let cert_sigs = SignatureScheme::CERT_DEFAULTS;
            put_u16(&mut buf, ext::SIGNATURE_ALGORITHMS_CERT)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (cert_sigs.len() * 2 + 2) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (cert_sigs.len() * 2) as u16)?;
            for s in cert_sigs {
                put_u16(&mut buf, s.to_u16())?;
            }

            // 6. ALPN (if configured)
            if !self.offered_alpn.is_empty() {
                put_u16(&mut buf, ext::ALPN)?;
                let alpn_ext_len_pos = buf.len();
                put_u16(&mut buf, 0)?;
                let alpn_list_len_pos = buf.len();
                put_u16(&mut buf, 0)?;
                for proto in self.offered_alpn.as_slice() {
                    let b = proto.as_bytes();
                    #[allow(clippy::cast_possible_truncation)]
                    put_u8(&mut buf, b.len() as u8)?;
                    put_slice(&mut buf, b)?;
                }
                patch_u16_len(&mut buf, alpn_list_len_pos)?;
                patch_u16_len(&mut buf, alpn_ext_len_pos)?;
            }

            // 7. HRR cookie echo (RFC 8446 §4.2.2) if present
            if let Some(ck) = cookie {
                put_u16(&mut buf, ext::COOKIE)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (ck.len() + 2) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, ck.len() as u16)?;
                put_slice(&mut buf, ck)?;
            }

            // 8. key_share
            put_u16(&mut buf, ext::KEY_SHARE)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (share_len + 6) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (share_len + 4) as u16)?;
            put_u16(&mut buf, share_group.to_u16())?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, share_len as u16)?;
            put_slice(&mut buf, share_raw.get(..share_len).unwrap_or(&[]))?;

            patch_u16_len(&mut buf, exts_len_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();
        if res.is_err() {
            return Err(TlsError::BufferFull);
        }

        let ch_bytes = buf.as_bytes();
        self.transcript.update(ch_bytes);
        let ver = if self.got_hrr {
            LEGACY_VERSION_TLS12
        } else {
            LEGACY_VERSION_TLS10
        };
        self.write_plaintext_record_with_version(ContentType::Handshake, ver, ch_bytes)
    }

    fn process_records_client(
        &mut self,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        while !self.is_connected() || self.can_accept_next_connected_record() {
            let Some((ct, len, total_rec)) = self.decrypt_next_record_in_place()? else {
                break;
            };
            match ct {
                ContentType::ChangeCipherSpec => {
                    self.consume_rx_wire(total_rec);
                    self.note_control_record()?;
                }
                ContentType::Alert => {
                    if !self.hs_buf.is_empty() {
                        self.consume_rx_wire(total_rec);
                        return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                    }
                    let res = self.handle_rx_alert(len);
                    self.consume_rx_wire(total_rec);
                    res?;
                    if self.peer_closed {
                        if self.has_pending_rx_wire() {
                            return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                        }
                        return Ok(());
                    }
                }
                ContentType::ApplicationData => {
                    if !self.is_connected() || !self.hs_buf.is_empty() {
                        self.consume_rx_wire(total_rec);
                        return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                    }
                    if len == 0 {
                        self.consume_rx_wire(total_rec);
                        self.note_control_record()?;
                    } else {
                        self.consecutive_control_records = 0;
                        let res = self.copy_rx_payload_to_app(len);
                        self.consume_rx_wire(total_rec);
                        res?;
                    }
                }
                ContentType::Handshake => {
                    let res = self.append_rx_payload_to_hs(len);
                    self.consume_rx_wire(total_rec);
                    res?;
                    loop {
                        let next_hs = match self.peek_complete_handshake() {
                            Ok(v) => v,
                            Err(TlsError::Alert(desc)) => {
                                return Err(self.queue_fatal_alert(desc));
                            }
                            Err(e) => return Err(e),
                        };
                        let Some((hs_type, total)) = next_hs else {
                            break;
                        };
                        self.handle_client_handshake_msg(
                            hs_type,
                            total,
                            cfg,
                            server_name,
                            now,
                            rng,
                        )?;
                        self.pop_handshake_bytes(total);
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::large_stack_arrays)]
    fn handle_client_handshake_msg(
        &mut self,
        hs_type: HandshakeType,
        total: usize,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
        let mut msg_buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        if let Some(src) = self.hs_buf.as_slice().get(..total) {
            let _ = msg_buf.put_slice(src);
        }
        let full_msg = msg_buf.as_bytes();
        let body = full_msg.get(4..).unwrap_or(&[]);

        match (self.phase, hs_type) {
            (Phase::ClientWaitServerHello, HandshakeType::ServerHello) => {
                // RFC 8446 §5.1: key change must occur on a record boundary (no trailing hs bytes).
                if self.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                self.consecutive_control_records = 0;
                self.client_on_server_hello(full_msg, body, rng)
            }
            (Phase::ClientWaitEncryptedExtensions, HandshakeType::EncryptedExtensions) => {
                self.consecutive_control_records = 0;
                self.client_on_encrypted_extensions(body)?;
                self.transcript.update(full_msg);
                self.phase = Phase::ClientWaitCertOrCertReq;
                Ok(())
            }
            (Phase::ClientWaitCertOrCertReq, HandshakeType::CertificateRequest) => {
                self.consecutive_control_records = 0;
                self.client_on_cert_request(body)?;
                self.transcript.update(full_msg);
                self.phase = Phase::ClientWaitCertificate;
                Ok(())
            }
            (
                Phase::ClientWaitCertOrCertReq | Phase::ClientWaitCertificate,
                HandshakeType::Certificate,
            ) => {
                self.consecutive_control_records = 0;
                let pk = self.client_on_certificate(body, cfg, server_name, now)?;
                self.peer_pub_key = Some(pk);
                self.transcript.update(full_msg);
                self.phase = Phase::ClientWaitCertVerify;
                Ok(())
            }
            (Phase::ClientWaitCertVerify, HandshakeType::CertificateVerify) => {
                self.consecutive_control_records = 0;
                self.verify_peer_cert_verify(true, body)?;
                self.transcript.update(full_msg);
                self.phase = Phase::ClientWaitFinished;
                Ok(())
            }
            (Phase::ClientWaitFinished, HandshakeType::Finished) => {
                if self.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                self.consecutive_control_records = 0;
                self.client_on_server_finished(full_msg, body, cfg, rng)
            }
            (Phase::Connected, HandshakeType::NewSessionTicket) => {
                self.note_control_record()?;
                self.validate_new_session_ticket(body)
            }
            (Phase::Connected, HandshakeType::KeyUpdate) => {
                if self.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                self.note_control_record()?;
                self.on_key_update(body)
            }
            _ => Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage)),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn client_on_server_hello(
        &mut self,
        full_msg: &[u8],
        body: &[u8],
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let ver = r
            .read_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if ver != LEGACY_VERSION_TLS12 {
            return Err(self.queue_fatal_alert(AlertDescription::ProtocolVersion));
        }
        let rnd = r
            .read_bytes(32)
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        let sid = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if sid
            != self
                .legacy_session_id
                .get(..self.legacy_session_id_len)
                .unwrap_or(&[])
        {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        let suite_raw = r
            .read_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        let Some(suite) = CipherSuite::from_u16(suite_raw) else {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        };
        if !self.cipher_policy.allows(suite) {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        let comp = r
            .read_u8()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if comp != 0 {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        let exts_bytes = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }

        let is_hrr = rnd == HELLO_RETRY_REQUEST_RANDOM;
        if !is_hrr {
            // RFC 8446 §4.1.3 downgrade protection check.
            let tail8 = rnd.get(24..32).unwrap_or(&[]);
            if tail8 == DOWNGRADE_SENTINEL_TLS12 || tail8 == DOWNGRADE_SENTINEL_TLS11 {
                return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
            }
        }

        check_no_duplicate_extensions(exts_bytes).map_err(|desc| self.queue_fatal_alert(desc))?;

        let mut er = WireReader::new(exts_bytes);
        let mut got_sv = false;
        let mut hrr_group: Option<NamedGroup> = None;
        let mut sh_share: Option<(NamedGroup, &[u8])> = None;
        let mut cookie: Option<&[u8]> = None;

        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
            let ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;

            match et {
                ext::SUPPORTED_VERSIONS => {
                    if ed != TLS_VERSION_13.to_be_bytes() {
                        return Err(self.queue_fatal_alert(AlertDescription::ProtocolVersion));
                    }
                    got_sv = true;
                }
                ext::KEY_SHARE => {
                    let mut kr = WireReader::new(ed);
                    let g_raw = kr
                        .read_u16()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    let Some(g) = NamedGroup::from_u16(g_raw) else {
                        return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
                    };
                    if is_hrr {
                        if !kr.is_empty() {
                            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                        }
                        hrr_group = Some(g);
                    } else {
                        let kex_bytes = kr
                            .read_vec_u16()
                            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                        if !kr.is_empty() {
                            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                        }
                        sh_share = Some((g, kex_bytes));
                    }
                }
                ext::COOKIE if is_hrr => {
                    let mut cr = WireReader::new(ed);
                    let ck = cr
                        .read_vec_u16()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !cr.is_empty() || ck.is_empty() {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    cookie = Some(ck);
                }
                _ => {
                    return Err(self.queue_fatal_alert(AlertDescription::UnsupportedExtension));
                }
            }
        }
        if !got_sv {
            return Err(self.queue_fatal_alert(AlertDescription::MissingExtension));
        }

        if is_hrr {
            if self.got_hrr {
                return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
            }
            // RFC 8446 §4.1.4: HRR MUST change ClientHello (either new key_share group or cookie).
            let sel_group = if let Some(g) = hrr_group {
                if !self.kex_policy.allows(g) {
                    return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
                }
                if self.ephemeral.as_ref().is_some_and(|e| e.group() == g) {
                    return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
                }
                g
            } else if cookie.is_some() {
                let Some(cur_group) = self.ephemeral.as_ref().map(EphemeralSecret::group) else {
                    return Err(self.queue_fatal_alert(AlertDescription::InternalError));
                };
                cur_group
            } else {
                return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
            };
            self.got_hrr = true;
            self.suite = Some(suite);
            self.group = Some(sel_group);
            self.transcript.replace_with_message_hash(suite);
            self.transcript.update(full_msg);
            self.emit_middlebox_ccs()?;
            self.emit_client_hello(sel_group, cookie, rng)?;
            return Ok(());
        }

        // Real ServerHello.
        if self.got_hrr && self.suite != Some(suite) {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        let Some((sh_group, server_share)) = sh_share else {
            return Err(self.queue_fatal_alert(AlertDescription::MissingExtension));
        };
        if self.got_hrr && self.group != Some(sh_group) {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }

        // Decapsulate / DH using our ephemeral secret and IMMEDIATELY drop & zeroize it!
        let Some(ephemeral) = self.ephemeral.take() else {
            return Err(self.queue_fatal_alert(AlertDescription::InternalError));
        };
        if ephemeral.group() != sh_group {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }

        let mut shared_buf = Secret::<[u8; 64]>::zeroed();
        let shared_len = match ephemeral {
            EphemeralSecret::X25519MlKem768(sk) => {
                let ct = X25519MlKem768Ciphertext::from_bytes(server_share)
                    .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                let ss = sk
                    .decapsulate(&ct)
                    .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                shared_buf
                    .expose_secret_mut()
                    .copy_from_slice(ss.as_bytes());
                64
            }
            EphemeralSecret::MlKem1024(dk) => {
                let ct = MlKem1024Ciphertext::from_bytes(server_share)
                    .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                let ss = dk.decapsulate(&ct);
                if let Some(dst) = shared_buf.expose_secret_mut().get_mut(..32) {
                    dst.copy_from_slice(ss.as_bytes());
                }
                32
            }
            EphemeralSecret::X25519(sk) => {
                let Some(arr) = server_share.first_chunk::<32>() else {
                    return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
                };
                if server_share.len() != 32 {
                    return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
                }
                let ss = sk
                    .diffie_hellman(&X25519PublicKey::from_bytes(*arr))
                    .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                if let Some(dst) = shared_buf.expose_secret_mut().get_mut(..32) {
                    dst.copy_from_slice(ss.as_bytes());
                }
                32
            }
        };

        self.suite = Some(suite);
        self.group = Some(sh_group);
        self.transcript.select_suite(suite);
        self.transcript.update(full_msg);

        let hello_hash = self.transcript.current_hash(suite);
        let (ks, hs) = KeySchedule::derive_handshake(
            suite,
            shared_buf.expose_secret().get(..shared_len).unwrap_or(&[]),
            hello_hash.as_bytes(),
        );
        let srv_mat = TrafficKeyMaterial::derive(suite, &hs.server_handshake_traffic);
        let cli_mat = TrafficKeyMaterial::derive(suite, &hs.client_handshake_traffic);
        self.read_cipher = Some(RecordCipher::new(&srv_mat));
        self.write_cipher = Some(RecordCipher::new(&cli_mat));
        self.key_schedule = Some(ks);
        self.server_hs_secret = Some(hs.server_handshake_traffic);
        self.client_hs_secret = Some(hs.client_handshake_traffic);
        self.phase = Phase::ClientWaitEncryptedExtensions;
        Ok(())
    }

    fn client_on_encrypted_extensions(&mut self, body: &[u8]) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let exts_bytes = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        check_no_duplicate_extensions(exts_bytes).map_err(|desc| self.queue_fatal_alert(desc))?;
        let mut er = WireReader::new(exts_bytes);
        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
            let ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
            match et {
                ext::SERVER_NAME => {
                    if self.sni.is_none() || !ed.is_empty() {
                        return Err(self.queue_fatal_alert(AlertDescription::UnsupportedExtension));
                    }
                }
                ext::ALPN => {
                    if self.offered_alpn.is_empty() {
                        return Err(self.queue_fatal_alert(AlertDescription::UnsupportedExtension));
                    }
                    let mut ar = WireReader::new(ed);
                    let list = ar
                        .read_vec_u16()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !ar.is_empty() {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    let mut lr = WireReader::new(list);
                    let proto_b = lr
                        .read_vec_u8()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !lr.is_empty() || proto_b.is_empty() {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    let proto_s = core::str::from_utf8(proto_b)
                        .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                    if !self
                        .offered_alpn
                        .as_slice()
                        .iter()
                        .any(|o| o.as_str() == proto_s)
                    {
                        return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
                    }
                    let mut chosen = InlineStr::<MAX_ALPN_LEN>::new();
                    chosen
                        .try_push_str(proto_s)
                        .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                    self.negotiated_alpn = Some(chosen);
                }
                ext::SUPPORTED_GROUPS => {
                    // RFC 8446 §4.2.7: server may optionally send its supported_groups in EE.
                }
                _ => {
                    return Err(self.queue_fatal_alert(AlertDescription::UnsupportedExtension));
                }
            }
        }
        Ok(())
    }

    fn client_on_cert_request(&mut self, body: &[u8]) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let ctx_b = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        let exts_b = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        // RFC 8446 §4.3.2: signature_algorithms extension is mandatory in CertificateRequest.
        check_no_duplicate_extensions(exts_b).map_err(|desc| self.queue_fatal_alert(desc))?;
        let mut er = WireReader::new(exts_b);
        let mut has_sig_alg = false;
        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
            let _ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
            match et {
                ext::SIGNATURE_ALGORITHMS => has_sig_alg = true,
                ext::SIGNATURE_ALGORITHMS_CERT
                | ext::STATUS_REQUEST
                | ext::SIGNED_CERTIFICATE_TIMESTAMP
                | ext::CERTIFICATE_AUTHORITIES
                | ext::OID_FILTERS => {}
                _ => {
                    return Err(self.queue_fatal_alert(AlertDescription::UnsupportedExtension));
                }
            }
        }
        if !has_sig_alg {
            return Err(self.queue_fatal_alert(AlertDescription::MissingExtension));
        }
        self.client_auth_requested = true;
        self.cert_req_context.clear();
        if self.cert_req_context.try_extend_copied(ctx_b).is_err() {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        Ok(())
    }

    fn client_on_certificate(
        &mut self,
        body: &[u8],
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
    ) -> Result<CertPublicKey, TlsError> {
        let mut chain: InlineVec<&[u8], MAX_CHAIN_DEPTH> = InlineVec::new();
        parse_certificate_msg(body, &[], &mut chain)
            .map_err(|desc| self.queue_fatal_alert(desc))?;
        match verify_cert_chain(
            chain.as_slice(),
            cfg.trust_store,
            now,
            VerifyPurpose::ServerAuth(server_name),
        ) {
            Ok(pk) => {
                self.peer_authenticated = true;
                Ok(pk)
            }
            Err(e) => {
                let alert = x509_error_to_alert(e);
                let _ = self.queue_fatal_alert(alert);
                Err(TlsError::X509(e))
            }
        }
    }

    fn verify_peer_cert_verify(
        &mut self,
        peer_is_server: bool,
        body: &[u8],
    ) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let mut r = WireReader::new(body);
        let scheme_raw = r
            .read_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        let sig = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if !r.is_empty() || sig.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        let Some(scheme) = SignatureScheme::from_u16(scheme_raw) else {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        };
        if !scheme.allowed_in_cert_verify() {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        let Some(pk) = self.peer_pub_key.as_ref() else {
            return Err(self.queue_fatal_alert(AlertDescription::InternalError));
        };
        let th = self.transcript.current_hash(suite);
        let mut content = [0u8; 160];
        let clen = build_cert_verify_content(peer_is_server, th.as_bytes(), &mut content);
        if pk
            .verify_tls_cert_verify(scheme, content.get(..clen).unwrap_or(&[]), sig)
            .is_err()
        {
            return Err(self.queue_fatal_alert(AlertDescription::DecryptError));
        }
        self.peer_sig_scheme = Some(scheme);
        Ok(())
    }

    fn client_on_server_finished(
        &mut self,
        full_msg: &[u8],
        body: &[u8],
        cfg: &ClientConfig<'_>,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        if body.len() != suite.hash_len() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        let th_before = self.transcript.current_hash(suite);
        let Some(srv_hs) = self.server_hs_secret.as_ref() else {
            return Err(TlsError::Internal);
        };
        if !verify_finished_data(suite, srv_hs, th_before.as_bytes(), body) {
            return Err(self.queue_fatal_alert(AlertDescription::DecryptError));
        }
        self.transcript.update(full_msg);

        // Derive application traffic secrets after server Finished.
        let th_srv_fin = self.transcript.current_hash(suite);
        let Some(ks) = self.key_schedule.take() else {
            return Err(TlsError::Internal);
        };
        let app_secrets = ks.derive_application(th_srv_fin.as_bytes());
        let srv_app_mat = TrafficKeyMaterial::derive(suite, &app_secrets.server_app_traffic);
        let cli_app_mat = TrafficKeyMaterial::derive(suite, &app_secrets.client_app_traffic);

        // Switch inbound cipher immediately to server application traffic keys.
        self.read_cipher = Some(RecordCipher::new(&srv_app_mat));
        self.server_app_secret = Some(app_secrets.server_app_traffic);
        self.client_app_secret = Some(app_secrets.client_app_traffic);

        // Emit middlebox compatibility ChangeCipherSpec before encrypted client flight.
        self.emit_middlebox_ccs()?;

        // Optional mTLS client Certificate + CertificateVerify.
        if self.client_auth_requested {
            let ctx_copy = self.cert_req_context.clone();
            if let Some(id) = cfg.client_identity {
                self.emit_certificate_msg(ctx_copy.as_slice(), id.cert_chain_der.as_slice())?;
                self.emit_cert_verify_msg(false, id.signing_key, rng)?;
            } else {
                self.emit_certificate_msg(ctx_copy.as_slice(), &[])?;
            }
        }

        // Emit client Finished encrypted with client handshake key.
        let th_cli = self.transcript.current_hash(suite);
        let Some(cli_hs) = self.client_hs_secret.as_ref() else {
            return Err(TlsError::Internal);
        };
        let fin_mac = compute_finished_verify_data(suite, cli_hs, th_cli.as_bytes());
        #[allow(clippy::cast_possible_truncation)]
        let fin_hdr = [HandshakeType::Finished as u8, 0, 0, fin_mac.len() as u8];
        let mut fin_raw = [MaybeUninit::<u8>::uninit(); 4 + MAX_HASH_LEN];
        let mut fin_buf = ByteBuf::from_uninit_slice(&mut fin_raw);
        let _ = fin_buf.put_slice(&fin_hdr);
        let _ = fin_buf.put_slice(fin_mac.as_bytes());
        let fin_slice = fin_buf.as_bytes();
        self.transcript.update(fin_slice);
        self.seal_into_tx(ContentType::Handshake, fin_slice)?;

        // Switch outbound cipher to client application traffic keys and wipe handshake secrets!
        self.write_cipher = Some(RecordCipher::new(&cli_app_mat));
        self.client_hs_secret = None;
        self.server_hs_secret = None;
        self.phase = Phase::Connected;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Server Handshake
    // -------------------------------------------------------------------------

    fn process_records_server(
        &mut self,
        cfg: &ServerConfig<'_>,
        now: UnixTimestamp,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        while !self.is_connected() || self.can_accept_next_connected_record() {
            let Some((ct, len, total_rec)) = self.decrypt_next_record_in_place()? else {
                break;
            };
            match ct {
                ContentType::ChangeCipherSpec => {
                    self.consume_rx_wire(total_rec);
                    self.note_control_record()?;
                }
                ContentType::Alert => {
                    if !self.hs_buf.is_empty() {
                        self.consume_rx_wire(total_rec);
                        return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                    }
                    let res = self.handle_rx_alert(len);
                    self.consume_rx_wire(total_rec);
                    res?;
                    if self.peer_closed {
                        if self.has_pending_rx_wire() {
                            return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                        }
                        return Ok(());
                    }
                }
                ContentType::ApplicationData => {
                    if !self.is_connected() || !self.hs_buf.is_empty() {
                        self.consume_rx_wire(total_rec);
                        return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                    }
                    if len == 0 {
                        self.consume_rx_wire(total_rec);
                        self.note_control_record()?;
                    } else {
                        self.consecutive_control_records = 0;
                        let res = self.copy_rx_payload_to_app(len);
                        self.consume_rx_wire(total_rec);
                        res?;
                    }
                }
                ContentType::Handshake => {
                    let res = self.append_rx_payload_to_hs(len);
                    self.consume_rx_wire(total_rec);
                    res?;
                    loop {
                        let next_hs = match self.peek_complete_handshake() {
                            Ok(v) => v,
                            Err(TlsError::Alert(desc)) => {
                                return Err(self.queue_fatal_alert(desc));
                            }
                            Err(e) => return Err(e),
                        };
                        let Some((hs_type, total)) = next_hs else {
                            break;
                        };
                        self.handle_server_handshake_msg(hs_type, total, cfg, now, rng)?;
                        self.pop_handshake_bytes(total);
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::large_stack_arrays)]
    fn handle_server_handshake_msg(
        &mut self,
        hs_type: HandshakeType,
        total: usize,
        cfg: &ServerConfig<'_>,
        now: UnixTimestamp,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
        let mut msg_buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        if let Some(src) = self.hs_buf.as_slice().get(..total) {
            let _ = msg_buf.put_slice(src);
        }
        let full_msg = msg_buf.as_bytes();
        let body = full_msg.get(4..).unwrap_or(&[]);

        match (self.phase, hs_type) {
            (
                Phase::ServerWaitClientHello | Phase::ServerWaitClientHello2,
                HandshakeType::ClientHello,
            ) => {
                if self.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                self.consecutive_control_records = 0;
                self.server_on_client_hello(full_msg, body, cfg, rng)
            }
            (Phase::ServerWaitClientCert, HandshakeType::Certificate) => {
                self.consecutive_control_records = 0;
                let Some(trust) = cfg.client_trust_store else {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                };
                let mut chain: InlineVec<&[u8], MAX_CHAIN_DEPTH> = InlineVec::new();
                parse_certificate_msg(body, self.cert_req_context.as_slice(), &mut chain)
                    .map_err(|desc| self.queue_fatal_alert(desc))?;
                if chain.is_empty() {
                    return Err(self.queue_fatal_alert(AlertDescription::CertificateRequired));
                }
                match verify_cert_chain(chain.as_slice(), trust, now, VerifyPurpose::ClientAuth) {
                    Ok(pk) => {
                        self.peer_pub_key = Some(pk);
                        self.peer_authenticated = true;
                    }
                    Err(e) => {
                        let _ = self.queue_fatal_alert(x509_error_to_alert(e));
                        return Err(TlsError::X509(e));
                    }
                }
                self.transcript.update(full_msg);
                self.phase = Phase::ServerWaitClientCertVerify;
                Ok(())
            }
            (Phase::ServerWaitClientCertVerify, HandshakeType::CertificateVerify) => {
                self.consecutive_control_records = 0;
                self.verify_peer_cert_verify(false, body)?;
                self.transcript.update(full_msg);
                self.phase = Phase::ServerWaitClientFinished;
                Ok(())
            }
            (Phase::ServerWaitClientFinished, HandshakeType::Finished) => {
                if self.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                self.consecutive_control_records = 0;
                self.server_on_client_finished(body)
            }
            (Phase::Connected, HandshakeType::KeyUpdate) => {
                if self.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage));
                }
                self.note_control_record()?;
                self.on_key_update(body)
            }
            _ => Err(self.queue_fatal_alert(AlertDescription::UnexpectedMessage)),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn server_on_client_hello(
        &mut self,
        full_msg: &[u8],
        body: &[u8],
        cfg: &ServerConfig<'_>,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let ver = r
            .read_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if ver != LEGACY_VERSION_TLS12 {
            return Err(self.queue_fatal_alert(AlertDescription::ProtocolVersion));
        }
        let cli_rnd = r
            .read_bytes(32)
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        let sid = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if sid.len() > 32 {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        if self.got_hrr {
            let prev_sid = self
                .legacy_session_id
                .get(..self.legacy_session_id_len)
                .unwrap_or(&[]);
            if cli_rnd != self.client_random || sid != prev_sid {
                return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
            }
        } else {
            self.client_random.copy_from_slice(cli_rnd);
            if let Some(dst) = self.legacy_session_id.get_mut(..sid.len()) {
                dst.copy_from_slice(sid);
            }
            self.legacy_session_id_len = sid.len();
        }
        let suites_raw = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if suites_raw.is_empty() || !suites_raw.len().is_multiple_of(2) {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        let comp = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        // RFC 8446 §4.1.2: legacy_compression_methods MUST be `[0]`.
        if comp != [0] {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        let exts_bytes = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        check_no_duplicate_extensions(exts_bytes).map_err(|desc| self.queue_fatal_alert(desc))?;

        // Negotiate cipher suite in server preference order.
        let mut chosen_suite: Option<CipherSuite> = None;
        for &pref in self.cipher_policy.suites() {
            let mut sr = WireReader::new(suites_raw);
            while let Some(c) = sr.read_u16() {
                if c == pref.to_u16() {
                    chosen_suite = Some(pref);
                    break;
                }
            }
            if chosen_suite.is_some() {
                break;
            }
        }
        let Some(suite) = chosen_suite else {
            return Err(self.queue_fatal_alert(AlertDescription::HandshakeFailure));
        };
        if self.got_hrr && self.suite != Some(suite) {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }

        // Parse ClientHello extensions.
        let mut er = WireReader::new(exts_bytes);
        let mut supports_tls13 = false;
        let mut has_supported_groups = false;
        let mut has_key_share = false;
        let mut has_sig_algs = false;
        let mut raw_key_share_count = 0usize;
        let mut cli_groups: InlineVec<NamedGroup, 8> = InlineVec::new();
        let mut cli_shares: InlineVec<(NamedGroup, &[u8]), 8> = InlineVec::new();
        let mut cli_sig_match = false;
        let my_sig = cfg.identity.signing_key.scheme();
        let mut cli_alpn: InlineVec<&str, 16> = InlineVec::new();
        let mut cli_sni: Option<&str> = None;

        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
            let ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;

            match et {
                ext::SUPPORTED_VERSIONS => {
                    let mut vr = WireReader::new(ed);
                    let list = vr
                        .read_vec_u8()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !vr.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    let mut lr = WireReader::new(list);
                    while let Some(v) = lr.read_u16() {
                        if v == TLS_VERSION_13 {
                            supports_tls13 = true;
                        }
                    }
                }
                ext::SUPPORTED_GROUPS => {
                    has_supported_groups = true;
                    let mut gr = WireReader::new(ed);
                    let list = gr
                        .read_vec_u16()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !gr.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    let mut lr = WireReader::new(list);
                    while let Some(g_raw) = lr.read_u16() {
                        if let Some(g) = NamedGroup::from_u16(g_raw)
                            && !cli_groups.as_slice().contains(&g)
                        {
                            let _ = cli_groups.try_push(g);
                        }
                    }
                }
                ext::KEY_SHARE => {
                    has_key_share = true;
                    let mut kr = WireReader::new(ed);
                    let list = kr
                        .read_vec_u16()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !kr.is_empty() {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    let mut lr = WireReader::new(list);
                    while !lr.is_empty() {
                        let g_raw = lr
                            .read_u16()
                            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                        let bytes = lr
                            .read_vec_u16()
                            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                        if bytes.is_empty() {
                            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                        }
                        raw_key_share_count += 1;
                        if let Some(g) = NamedGroup::from_u16(g_raw) {
                            if !cli_groups.is_empty() && !cli_groups.as_slice().contains(&g) {
                                // Checked after loop once SUPPORTED_GROUPS is known too.
                            }
                            if cli_shares.as_slice().iter().any(|(eg, _)| *eg == g) {
                                return Err(
                                    self.queue_fatal_alert(AlertDescription::IllegalParameter)
                                );
                            }
                            let _ = cli_shares.try_push((g, bytes));
                        }
                    }
                }
                ext::SIGNATURE_ALGORITHMS => {
                    has_sig_algs = true;
                    let mut sr = WireReader::new(ed);
                    let list = sr
                        .read_vec_u16()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !sr.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    let mut lr = WireReader::new(list);
                    while let Some(s_raw) = lr.read_u16() {
                        if s_raw == my_sig.to_u16() {
                            cli_sig_match = true;
                        }
                    }
                }
                ext::SERVER_NAME => {
                    let mut nr = WireReader::new(ed);
                    let list = nr
                        .read_vec_u16()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !nr.is_empty() || list.is_empty() {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    let mut lr = WireReader::new(list);
                    while !lr.is_empty() {
                        let name_type = lr
                            .read_u8()
                            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                        let name_b = lr
                            .read_vec_u16()
                            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                        if name_type == 0 {
                            if cli_sni.is_some() {
                                return Err(
                                    self.queue_fatal_alert(AlertDescription::IllegalParameter)
                                );
                            }
                            let Ok(s) = core::str::from_utf8(name_b) else {
                                return Err(
                                    self.queue_fatal_alert(AlertDescription::IllegalParameter)
                                );
                            };
                            // RFC 6066 §3: SNI MUST be a valid DNS hostname, never an IP literal or trailing dot.
                            if s.is_empty()
                                || s.ends_with('.')
                                || IpAddr::parse_str(s).is_ok()
                                || DnsName::parse_hostname(s).is_err()
                            {
                                return Err(
                                    self.queue_fatal_alert(AlertDescription::IllegalParameter)
                                );
                            }
                            cli_sni = Some(s);
                        }
                    }
                }
                ext::ALPN => {
                    let mut ar = WireReader::new(ed);
                    let list = ar
                        .read_vec_u16()
                        .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                    if !ar.is_empty() || list.is_empty() {
                        return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                    }
                    let mut lr = WireReader::new(list);
                    while !lr.is_empty() {
                        let pb = lr
                            .read_vec_u8()
                            .ok_or_else(|| self.queue_fatal_alert(AlertDescription::DecodeError))?;
                        if pb.is_empty() {
                            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
                        }
                        if let Ok(ps) = core::str::from_utf8(pb) {
                            let _ = cli_alpn.try_push(ps);
                        }
                    }
                }
                _ => {}
            }
        }

        if !supports_tls13 {
            return Err(self.queue_fatal_alert(AlertDescription::ProtocolVersion));
        }
        if !has_sig_algs || !has_supported_groups || !has_key_share {
            return Err(self.queue_fatal_alert(AlertDescription::MissingExtension));
        }
        // RFC 8446 §4.2.8: every KeyShareEntry MUST name a group listed in `supported_groups`.
        for &(g, _) in cli_shares.as_slice() {
            if !cli_groups.as_slice().contains(&g) {
                return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
            }
        }
        if self.got_hrr && (raw_key_share_count != 1 || cli_shares.len() != 1) {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        if !cli_sig_match {
            return Err(self.queue_fatal_alert(AlertDescription::HandshakeFailure));
        }

        // Negotiate ALPN in server preference order.
        self.negotiated_alpn = None;
        if !self.offered_alpn.is_empty() {
            if !cli_alpn.is_empty() {
                for srv_p in self.offered_alpn.as_slice() {
                    if cli_alpn.as_slice().contains(&srv_p.as_str()) {
                        self.negotiated_alpn = Some(*srv_p);
                        break;
                    }
                }
            }
            if self.negotiated_alpn.is_none() && self.server_require_alpn {
                return Err(self.queue_fatal_alert(AlertDescription::NoApplicationProtocol));
            }
        }
        self.sni = None;
        if let Some(host) = cli_sni {
            let mut s = InlineStr::<253>::new();
            if s.try_push_str(host).is_ok() {
                self.sni = Some(s);
            }
        }

        // Select key exchange group (preferring server policy order with ready share, else HRR!).
        let mut ready_share: Option<(NamedGroup, &[u8])> = None;
        for &pref in self.kex_policy.groups() {
            if let Some(&(g, bytes)) = cli_shares.as_slice().iter().find(|(g, _)| *g == pref) {
                ready_share = Some((g, bytes));
                break;
            }
        }

        if ready_share.is_none() {
            if self.got_hrr {
                return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
            }
            // Pick best mutually supported group for HelloRetryRequest!
            let mut hrr_pick: Option<NamedGroup> = None;
            for &pref in self.kex_policy.groups() {
                if cli_groups.as_slice().contains(&pref) {
                    hrr_pick = Some(pref);
                    break;
                }
            }
            let Some(sel_group) = hrr_pick else {
                return Err(self.queue_fatal_alert(AlertDescription::HandshakeFailure));
            };
            self.got_hrr = true;
            self.suite = Some(suite);
            self.group = Some(sel_group);
            if let Some(dst) = self.legacy_session_id.get_mut(..sid.len()) {
                dst.copy_from_slice(sid);
            }
            self.legacy_session_id_len = sid.len();

            self.transcript.select_suite(suite);
            self.transcript.update(full_msg);
            self.transcript.replace_with_message_hash(suite);
            self.emit_server_hello_or_hrr(suite, sel_group, sid, None, rng)?;
            self.emit_middlebox_ccs()?;
            self.phase = Phase::ServerWaitClientHello2;
            return Ok(());
        }

        let Some((sel_group, client_share)) = ready_share else {
            return Err(TlsError::Internal);
        };
        if self.got_hrr && self.group != Some(sel_group) {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }

        // Perform KEM encapsulation / X25519 DH against client's key share.
        let mut srv_share_raw = [0u8; 1600];
        let mut shared_buf = Secret::<[u8; 64]>::zeroed();
        let (srv_share_len, shared_len) = match sel_group {
            NamedGroup::X25519MlKem768 => {
                let pk = X25519MlKem768PublicKey::from_bytes(client_share)
                    .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                let (ct, ss) = pk
                    .encapsulate(rng)
                    .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                let ctb = ct.to_bytes();
                if let Some(dst) = srv_share_raw.get_mut(..ctb.len()) {
                    dst.copy_from_slice(&ctb);
                }
                shared_buf
                    .expose_secret_mut()
                    .copy_from_slice(ss.as_bytes());
                (ctb.len(), 64)
            }
            NamedGroup::MlKem1024 => {
                let ek = MlKem1024EncapsulationKey::from_bytes(client_share)
                    .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                let (ct, ss) = ek.encapsulate(rng);
                let ctb = ct.as_bytes();
                if let Some(dst) = srv_share_raw.get_mut(..ctb.len()) {
                    dst.copy_from_slice(ctb);
                }
                if let Some(dst) = shared_buf.expose_secret_mut().get_mut(..32) {
                    dst.copy_from_slice(ss.as_bytes());
                }
                (ctb.len(), 32)
            }
            NamedGroup::X25519 => {
                let Some(arr) = client_share.first_chunk::<32>() else {
                    return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
                };
                if client_share.len() != 32 {
                    return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
                }
                let sk = X25519SecretKey::generate(rng);
                let pk = sk.public_key();
                let ss = sk
                    .diffie_hellman(&X25519PublicKey::from_bytes(*arr))
                    .map_err(|_| self.queue_fatal_alert(AlertDescription::IllegalParameter))?;
                if let Some(dst) = srv_share_raw.get_mut(..32) {
                    dst.copy_from_slice(pk.as_bytes());
                }
                if let Some(dst) = shared_buf.expose_secret_mut().get_mut(..32) {
                    dst.copy_from_slice(ss.as_bytes());
                }
                (32, 32)
            }
        };

        self.suite = Some(suite);
        self.group = Some(sel_group);
        self.transcript.select_suite(suite);
        self.transcript.update(full_msg);

        // 1. Emit plaintext ServerHello + middlebox ChangeCipherSpec.
        self.emit_server_hello_or_hrr(
            suite,
            sel_group,
            sid,
            Some(srv_share_raw.get(..srv_share_len).unwrap_or(&[])),
            rng,
        )?;
        self.emit_middlebox_ccs()?;

        // 2. Derive Handshake keys and activate encryption!
        let hello_hash = self.transcript.current_hash(suite);
        let (ks, hs) = KeySchedule::derive_handshake(
            suite,
            shared_buf.expose_secret().get(..shared_len).unwrap_or(&[]),
            hello_hash.as_bytes(),
        );
        let srv_hs_mat = TrafficKeyMaterial::derive(suite, &hs.server_handshake_traffic);
        let cli_hs_mat = TrafficKeyMaterial::derive(suite, &hs.client_handshake_traffic);
        self.write_cipher = Some(RecordCipher::new(&srv_hs_mat));
        self.read_cipher = Some(RecordCipher::new(&cli_hs_mat));
        self.server_hs_secret = Some(hs.server_handshake_traffic);
        self.client_hs_secret = Some(hs.client_handshake_traffic);

        // 3. EncryptedExtensions
        self.emit_encrypted_extensions()?;

        // 4. Optional CertificateRequest (mTLS)
        if cfg.client_trust_store.is_some() {
            self.emit_cert_request()?;
        }

        // 5. Certificate
        self.emit_certificate_msg(&[], cfg.identity.cert_chain_der.as_slice())?;

        // 6. CertificateVerify
        self.emit_cert_verify_msg(true, cfg.identity.signing_key, rng)?;

        // 7. Server Finished
        let th_before_fin = self.transcript.current_hash(suite);
        let Some(srv_hs) = self.server_hs_secret.as_ref() else {
            return Err(TlsError::Internal);
        };
        let fin_mac = compute_finished_verify_data(suite, srv_hs, th_before_fin.as_bytes());
        #[allow(clippy::cast_possible_truncation)]
        let fin_hdr = [HandshakeType::Finished as u8, 0, 0, fin_mac.len() as u8];
        let mut fin_raw = [MaybeUninit::<u8>::uninit(); 4 + MAX_HASH_LEN];
        let mut fin_buf = ByteBuf::from_uninit_slice(&mut fin_raw);
        let _ = fin_buf.put_slice(&fin_hdr);
        let _ = fin_buf.put_slice(fin_mac.as_bytes());
        let fin_slice = fin_buf.as_bytes();
        self.transcript.update(fin_slice);
        self.seal_into_tx(ContentType::Handshake, fin_slice)?;

        // 8. Derive application keys; switch write cipher to server_app_traffic immediately!
        let th_srv_fin = self.transcript.current_hash(suite);
        let app_secrets = ks.derive_application(th_srv_fin.as_bytes());
        let srv_app_mat = TrafficKeyMaterial::derive(suite, &app_secrets.server_app_traffic);
        self.write_cipher = Some(RecordCipher::new(&srv_app_mat));
        self.server_app_secret = Some(app_secrets.server_app_traffic);
        self.client_app_secret = Some(app_secrets.client_app_traffic);

        self.phase = if cfg.client_trust_store.is_some() {
            Phase::ServerWaitClientCert
        } else {
            Phase::ServerWaitClientFinished
        };
        Ok(())
    }

    fn emit_server_hello_or_hrr(
        &mut self,
        suite: CipherSuite,
        group: NamedGroup,
        sid: &[u8],
        server_share: Option<&[u8]>,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let random = if server_share.is_some() {
            let mut r = [0u8; 32];
            rng.fill_bytes(&mut r);
            r
        } else {
            HELLO_RETRY_REQUEST_RANDOM
        };

        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::ServerHello as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
            put_u16(&mut buf, LEGACY_VERSION_TLS12)?;
            put_slice(&mut buf, &random)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u8(&mut buf, sid.len() as u8)?;
            put_slice(&mut buf, sid)?;
            put_u16(&mut buf, suite.to_u16())?;
            put_u8(&mut buf, 0)?;

            let exts_pos = buf.len();
            put_u16(&mut buf, 0)?;

            // supported_versions = 0x0304
            put_u16(&mut buf, ext::SUPPORTED_VERSIONS)?;
            put_u16(&mut buf, 2)?;
            put_u16(&mut buf, TLS_VERSION_13)?;

            // key_share (either full server share or 2-byte HRR selected group)
            put_u16(&mut buf, ext::KEY_SHARE)?;
            if let Some(share) = server_share {
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (share.len() + 4) as u16)?;
                put_u16(&mut buf, group.to_u16())?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, share.len() as u16)?;
                put_slice(&mut buf, share)?;
            } else {
                put_u16(&mut buf, 2)?;
                put_u16(&mut buf, group.to_u16())?;
            }

            patch_u16_len(&mut buf, exts_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();
        if res.is_err() {
            return Err(TlsError::BufferFull);
        }
        let sh_bytes = buf.as_bytes();
        self.transcript.update(sh_bytes);
        self.write_plaintext_record(ContentType::Handshake, sh_bytes)
    }

    fn emit_encrypted_extensions(&mut self) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 128];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::EncryptedExtensions as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
            let exts_pos = buf.len();
            put_u16(&mut buf, 0)?;
            if let Some(alpn) = self.negotiated_alpn {
                let pb = alpn.as_bytes();
                put_u16(&mut buf, ext::ALPN)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (pb.len() + 3) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (pb.len() + 1) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u8(&mut buf, pb.len() as u8)?;
                put_slice(&mut buf, pb)?;
            }
            patch_u16_len(&mut buf, exts_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();
        if res.is_err() {
            return Err(TlsError::BufferFull);
        }
        let msg = buf.as_bytes();
        self.transcript.update(msg);
        self.seal_into_tx(ContentType::Handshake, msg)
    }

    fn emit_cert_request(&mut self) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 160];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::CertificateRequest as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
            // Empty certificate_request_context
            put_u8(&mut buf, 0)?;
            let exts_pos = buf.len();
            put_u16(&mut buf, 0)?;

            let hs_sigs = SignatureScheme::HANDSHAKE_DEFAULTS;
            put_u16(&mut buf, ext::SIGNATURE_ALGORITHMS)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (hs_sigs.len() * 2 + 2) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (hs_sigs.len() * 2) as u16)?;
            for s in hs_sigs {
                put_u16(&mut buf, s.to_u16())?;
            }

            let cert_sigs = SignatureScheme::CERT_DEFAULTS;
            put_u16(&mut buf, ext::SIGNATURE_ALGORITHMS_CERT)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (cert_sigs.len() * 2 + 2) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (cert_sigs.len() * 2) as u16)?;
            for s in cert_sigs {
                put_u16(&mut buf, s.to_u16())?;
            }

            patch_u16_len(&mut buf, exts_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();
        if res.is_err() {
            return Err(TlsError::BufferFull);
        }
        let msg = buf.as_bytes();
        self.transcript.update(msg);
        self.seal_into_tx(ContentType::Handshake, msg)
    }

    #[allow(clippy::large_stack_arrays)]
    fn emit_certificate_msg(&mut self, ctx_bytes: &[u8], certs: &[&[u8]]) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::Certificate as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u8(&mut buf, ctx_bytes.len() as u8)?;
            put_slice(&mut buf, ctx_bytes)?;
            let list_pos = buf.len();
            put_u24(&mut buf, 0)?;
            for &cert_der in certs {
                put_u24(&mut buf, cert_der.len())?;
                put_slice(&mut buf, cert_der)?;
                put_u16(&mut buf, 0)?; // empty per-cert extensions
            }
            patch_u24_len(&mut buf, list_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();
        if res.is_err() {
            return Err(TlsError::BufferFull);
        }
        let msg = buf.as_bytes();
        self.transcript.update(msg);
        self.seal_into_tx(ContentType::Handshake, msg)
    }

    fn emit_cert_verify_msg(
        &mut self,
        is_server: bool,
        signing_key: &TlsSigningKey,
        rng: &mut Rng,
    ) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let th = self.transcript.current_hash(suite);
        let mut content = [0u8; 160];
        let clen = build_cert_verify_content(is_server, th.as_bytes(), &mut content);

        let mut sig_raw = [MaybeUninit::<u8>::uninit(); 4700];
        let mut sig_buf = ByteBuf::from_uninit_slice(&mut sig_raw);
        let _ = signing_key
            .sign_into(rng, content.get(..clen).unwrap_or(&[]), &mut sig_buf)
            .map_err(TlsError::X509)?;
        let sig_bytes = sig_buf.as_bytes();

        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 4736];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::CertificateVerify as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
            put_u16(&mut buf, signing_key.scheme().to_u16())?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, sig_bytes.len() as u16)?;
            put_slice(&mut buf, sig_bytes)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();
        if res.is_err() {
            return Err(TlsError::BufferFull);
        }
        let msg = buf.as_bytes();
        self.transcript.update(msg);
        self.seal_into_tx(ContentType::Handshake, msg)
    }

    fn server_on_client_finished(&mut self, body: &[u8]) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        if body.len() != suite.hash_len() {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        let th = self.transcript.current_hash(suite);
        let Some(cli_hs) = self.client_hs_secret.as_ref() else {
            return Err(TlsError::Internal);
        };
        if !verify_finished_data(suite, cli_hs, th.as_bytes(), body) {
            return Err(self.queue_fatal_alert(AlertDescription::DecryptError));
        }
        // Switch inbound cipher to client application traffic keys and wipe handshake secrets!
        let Some(cli_app) = self.client_app_secret.as_ref() else {
            return Err(TlsError::Internal);
        };
        let cli_app_mat = TrafficKeyMaterial::derive(suite, cli_app);
        self.read_cipher = Some(RecordCipher::new(&cli_app_mat));
        self.client_hs_secret = None;
        self.server_hs_secret = None;
        self.phase = Phase::Connected;
        Ok(())
    }

    fn on_key_update(&mut self, body: &[u8]) -> Result<(), TlsError> {
        if body.len() != 1 {
            return Err(self.queue_fatal_alert(AlertDescription::DecodeError));
        }
        let req = body.first().copied().unwrap_or(255);
        if req > 1 {
            return Err(self.queue_fatal_alert(AlertDescription::IllegalParameter));
        }
        self.rotate_read_key()?;
        if req == 1 {
            // RFC 8446 §4.6.3: coalesce multiple pending KeyUpdate(1) requests if tx_wire is full.
            self.pending_key_update_ack = true;
            self.try_flush_pending_key_update_ack()?;
        }
        Ok(())
    }
}

/// Validates extension framing (`(type: u16, data: vec_u16)*`) and rejects duplicate extension types
/// without any fixed-capacity `InlineVec` truncation limit.
fn check_no_duplicate_extensions(exts_bytes: &[u8]) -> Result<(), AlertDescription> {
    let mut outer = WireReader::new(exts_bytes);
    let mut idx = 0usize;
    while !outer.is_empty() {
        let et = outer.read_u16().ok_or(AlertDescription::DecodeError)?;
        let _ed = outer.read_vec_u16().ok_or(AlertDescription::DecodeError)?;

        let mut inner = WireReader::new(exts_bytes);
        for _ in 0..idx {
            let prev_et = inner.read_u16().ok_or(AlertDescription::DecodeError)?;
            let _prev_ed = inner.read_vec_u16().ok_or(AlertDescription::DecodeError)?;
            if prev_et == et {
                return Err(AlertDescription::IllegalParameter);
            }
        }
        idx += 1;
    }
    Ok(())
}

fn parse_certificate_msg<'a>(
    body: &'a [u8],
    expected_ctx: &[u8],
    out: &mut InlineVec<&'a [u8], MAX_CHAIN_DEPTH>,
) -> Result<(), AlertDescription> {
    let mut r = WireReader::new(body);
    let ctx = r.read_vec_u8().ok_or(AlertDescription::DecodeError)?;
    if ctx != expected_ctx {
        return Err(AlertDescription::IllegalParameter);
    }
    let list = r.read_vec_u24().ok_or(AlertDescription::DecodeError)?;
    if !r.is_empty() {
        return Err(AlertDescription::DecodeError);
    }
    let mut lr = WireReader::new(list);
    while !lr.is_empty() {
        let cert_der = lr.read_vec_u24().ok_or(AlertDescription::DecodeError)?;
        let cert_exts = lr.read_vec_u16().ok_or(AlertDescription::DecodeError)?;
        if cert_der.is_empty() {
            return Err(AlertDescription::DecodeError);
        }
        check_no_duplicate_extensions(cert_exts)?;
        let mut er = WireReader::new(cert_exts);
        while !er.is_empty() {
            let et = er.read_u16().ok_or(AlertDescription::DecodeError)?;
            let _ed = er.read_vec_u16().ok_or(AlertDescription::DecodeError)?;
            // RFC 8446 §4.4.2: only `status_request` (OCSP) and `signed_certificate_timestamp` (CT)
            // may appear on CertificateEntry when unsolicited/supported.
            if et != ext::STATUS_REQUEST && et != ext::SIGNED_CERTIFICATE_TIMESTAMP {
                return Err(AlertDescription::UnsupportedExtension);
            }
        }
        let _ = out
            .try_push(cert_der)
            .map_err(|_| AlertDescription::BadCertificate)?;
    }
    Ok(())
}

const fn x509_error_to_alert(e: X509Error) -> AlertDescription {
    match e {
        X509Error::Expired | X509Error::NotYetValid => AlertDescription::CertificateExpired,
        X509Error::UnknownIssuer => AlertDescription::UnknownCa,
        X509Error::UnsupportedAlgorithm | X509Error::UnknownCriticalExtension => {
            AlertDescription::UnsupportedCertificate
        }
        _ => AlertDescription::BadCertificate,
    }
}
