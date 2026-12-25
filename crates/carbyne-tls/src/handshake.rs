//! Sans-I/O PQ-first TLS 1.3 (RFC 8446 + RFC 10024 + RFC 9881) Client & Server state machine.
//!
//! Separates steady-state encrypted connection state ([`TlsConn`], `<= 1,024` bytes) from
//! transient handshake scratch ([`TlsHandshakeScratch`], leased only while handshaking) and
//! optional split-record RX reassembly scratch ([`TlsRxScratch`], leased only while partial
//! ciphertext or unread decrypted bytes remain buffered).
//!
//! 100% `#![forbid(unsafe_code)]`, zero heap allocations, explicit `Clock` & `SecureRng`, constant-time
//! `Finished` verification, immediate ephemeral-key zeroization, HRR, ALPN, SNI, mTLS, and `KeyUpdate`.

use core::fmt;
use core::mem::MaybeUninit;

use carbyne_alloc::{Arena, Scratch};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, InlineVec};
use carbyne_compress::Level as CompressLevel;
use carbyne_compress::deflate::{zlib_compress_in, zlib_decompress};
use carbyne_compress::zstd::{zstd_compress_in, zstd_decompress_with_scratch};
#[cfg(feature = "native-crypto")]
use carbyne_crypto::NativeCrypto;
use carbyne_crypto::provider::{CryptoProvider, KexGroup, StreamingHash, TlsSigner};
use carbyne_crypto::secret::{Secret, Zeroize};
use carbyne_net::{DnsName, IpAddr};
use carbyne_ops::semconv::ErrorType;
use carbyne_rand::SecureRng;
use carbyne_sys::invariant;
use carbyne_time::UnixTimestamp;

use crate::key_schedule::{
    HashSecret, KeySchedule, MAX_HASH_LEN, TrafficKeyMaterial, TranscriptHashWith,
    build_cert_verify_content, compute_finished_verify_data_with, derive_early_secret_with,
    derive_psk_from_resumption_master_with, derive_resumption_binder_key_with,
    next_traffic_secret_with, verify_finished_data_with,
};
use crate::record::{RecordCipherWith, RecordError};
use crate::resumption::{
    CachedSessionTicket, MAX_SESSION_TICKET_LEN, MAX_TICKET_LIFETIME_SECS, ResumptionPolicy,
    STATELESS_TICKET_WIRE_LEN, SessionCacheKey, SessionTicketStore, TicketKeyRingWith,
};
use crate::wire::{
    AEAD_TAG_LEN, AlertDescription, AlertLevel, CertificateCompressionAlgorithm, CipherSuite,
    ContentType, DOWNGRADE_SENTINEL_TLS11, DOWNGRADE_SENTINEL_TLS12, HELLO_RETRY_REQUEST_RANDOM,
    HandshakeType, LEGACY_VERSION_TLS10, LEGACY_VERSION_TLS12, MAX_CIPHERTEXT_LEN,
    MAX_HANDSHAKE_MSG_LEN, MAX_PLAINTEXT_LEN, MAX_RECORD_WIRE_LEN, NamedGroup, RECORD_HEADER_LEN,
    SignatureScheme, TLS_VERSION_13, WireReader, ext, patch_u16_len, patch_u24_len, psk_mode,
    put_slice, put_u8, put_u16, put_u24,
};
use crate::x509::{
    CertPublicKeyWith, CertSigAlg, CrlSet, MAX_CHAIN_DEPTH, ServerName, TrustStore, VerifyPurpose,
    X509Error, cert_matches_server_name, dns_san_matches, parse_cert_der,
    signature_scheme_from_provider, verify_cert_chain_full_with, verify_ocsp_response_with,
};

const fn named_group_to_kex(group: NamedGroup) -> KexGroup {
    match group {
        NamedGroup::X25519MlKem768 => KexGroup::X25519MlKem768,
        NamedGroup::MlKem1024 => KexGroup::MlKem1024,
        NamedGroup::X25519 => KexGroup::X25519,
        NamedGroup::Secp256r1 => KexGroup::Secp256r1,
        NamedGroup::Secp384r1 => KexGroup::Secp384r1,
    }
}

const fn kex_to_named_group(group: KexGroup) -> NamedGroup {
    match group {
        KexGroup::X25519MlKem768 => NamedGroup::X25519MlKem768,
        KexGroup::MlKem1024 => NamedGroup::MlKem1024,
        KexGroup::X25519 => NamedGroup::X25519,
        KexGroup::Secp256r1 => NamedGroup::Secp256r1,
        KexGroup::Secp384r1 => NamedGroup::Secp384r1,
    }
}

/// Maximum ALPN protocols advertised or supported.
pub const MAX_ALPN_PROTOCOLS: usize = 4;

/// Maximum length of a single ALPN protocol identifier (e.g. `"h2"`, `"http/1.1"`).
pub const MAX_ALPN_LEN: usize = 32;

/// Inline ALPN storage inside compact [`TlsConn`] (`<= 1,024` B).
const INLINE_ALPN_CAP: usize = 20;

/// Inline SNI prefix always present on [`TlsConn`] (servers extend this by `+48` bytes to `64` B).
const INLINE_SNI_HEAD_CAP: usize = 16;

/// Maximum certificate chain length held in a [`TlsIdentity`].
pub const MAX_IDENTITY_CERTS: usize = 4;

/// Outgoing TLS handshake flight buffer capacity inside [`TlsHandshakeScratch`] (multi-cert ML-DSA-87).
pub const TX_WIRE_CAP: usize = 48 * 1024;

/// Incoming TLS ciphertext buffer capacity inside [`TlsHandshakeScratch`] and [`TlsRxScratch`].
pub const RX_WIRE_CAP: usize = MAX_RECORD_WIRE_LEN + 2048;

/// Legacy constant retained for API compatibility (decrypted plaintext now lives in-place).
pub const APP_RX_CAP: usize = MAX_PLAINTEXT_LEN + 1024;

/// Maximum consecutive non-progress control records (0-byte `AppData`, CCS, `KeyUpdate`, NST) tolerated.
const MAX_CONSECUTIVE_CONTROL_RECORDS: u8 = 32;

/// Key-exchange group preference policy (defaults to PQ-first RFC 10024 `X25519MLKEM768`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyExchangePolicy {
    /// PQ-first default: `X25519MLKEM768` -> `MLKEM1024` -> `X25519` -> `secp256r1` -> `secp384r1`.
    #[default]
    PqFirst,

    /// Strict CNSA 2.0 / pure-PQ: `MLKEM1024` (0x0202) only, refuses downgrade.
    Cnsa20,

    /// Post-quantum only: `X25519MLKEM768` -> `MLKEM1024`, refuses classical-only peers.
    PqOnly,

    /// Classical `X25519` only (for interop / HRR testing).
    X25519Only,

    /// Classical NIST `secp256r1` (`0x0017`) only (for FIPS / HRR testing).
    Secp256r1Only,

    /// Classical NIST `secp384r1` (`0x0018`) only (for FIPS / CNSA classical testing).
    Secp384r1Only,
}

impl KeyExchangePolicy {
    #[must_use]
    pub const fn groups(self) -> &'static [NamedGroup] {
        match self {
            Self::PqFirst => &[
                NamedGroup::X25519MlKem768,
                NamedGroup::MlKem1024,
                NamedGroup::X25519,
                NamedGroup::Secp256r1,
                NamedGroup::Secp384r1,
            ],
            Self::Cnsa20 => &[NamedGroup::MlKem1024],
            Self::PqOnly => &[NamedGroup::X25519MlKem768, NamedGroup::MlKem1024],
            Self::X25519Only => &[NamedGroup::X25519],
            Self::Secp256r1Only => &[NamedGroup::Secp256r1],
            Self::Secp384r1Only => &[NamedGroup::Secp384r1],
        }
    }

    #[must_use]
    pub const fn primary_group(self) -> NamedGroup {
        match self {
            Self::PqFirst | Self::PqOnly => NamedGroup::X25519MlKem768,
            Self::Cnsa20 => NamedGroup::MlKem1024,
            Self::X25519Only => NamedGroup::X25519,
            Self::Secp256r1Only => NamedGroup::Secp256r1,
            Self::Secp384r1Only => NamedGroup::Secp384r1,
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
#[allow(clippy::struct_excessive_bools)]
pub struct HandshakeInfo {
    pub cipher_suite: CipherSuite,
    pub named_group: NamedGroup,
    pub peer_sig_scheme: Option<SignatureScheme>,
    pub alpn: Option<InlineStr<MAX_ALPN_LEN>>,
    pub sni: Option<DnsName>,
    pub used_hello_retry: bool,
    pub peer_authenticated: bool,
    pub resumed: bool,
    pub ocsp_stapled_verified: bool,
}

/// Deterministic, zero-network-I/O certificate revocation policy for [`ClientConfig`].
#[derive(Debug, Clone, Copy, Default)]
pub enum RevocationPolicy<'a> {
    /// Request OCSP stapling (`status_request`) and strictly verify any stapled response if sent
    /// by the server (failing closed with `bad_certificate_status_response` `113` on `Revoked`,
    /// `Unknown`, stale, or malformed staples), while allowing connections without a staple.
    #[default]
    OptionalStaple,

    /// Require a valid, fresh `CertStatus::Good` stapled RFC 6960 OCSP response on the leaf
    /// certificate (`bad_certificate_status_response` `113` if absent or invalid).
    RequireValidOcspStaple,

    /// Enforce a verified offline [`CrlSet`] against the certificate chain (in addition to
    /// validating any stapled OCSP response if present).
    EnforceCrl(&'a CrlSet<'a>),
}

/// Pre-compressed RFC 8879 `Certificate` message body slice held inside [`TlsIdentity`].
#[derive(Debug, Clone, Copy)]
pub struct PrecompressedCert<'a> {
    pub uncompressed_len: u32,
    pub compressed: &'a [u8],
}

/// Result of decrypting a single complete TLS 1.3 record in-place on an established [`TlsConn`].
#[derive(Debug, PartialEq, Eq)]
pub enum ConnectedRecord<'b> {
    /// Non-empty decrypted application plaintext slice inside the caller's record buffer.
    AppData(&'b [u8]),

    /// Post-handshake control record (`KeyUpdate`, `NewSessionTicket`, 0-byte `AppData`, or warning `user_canceled`).
    Control,

    /// Authenticated peer `close_notify` alert (`is_peer_closed()` is now `true`).
    CloseNotify,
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
    UnsupportedSystemTrust,
    Internal,
}

impl From<X509Error> for TlsError {
    #[inline]
    fn from(e: X509Error) -> Self {
        Self::X509(e)
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alert(d) => write!(f, "local TLS fatal alert: {d:?}"),
            Self::PeerAlert(d) => write!(f, "peer TLS fatal alert: {d:?}"),
            Self::Record(e) => write!(f, "TLS record error: {e}"),
            Self::X509(e) => write!(f, "TLS certificate error: {e}"),
            Self::KeyExchangeFailed => f.write_str("TLS key exchange failed"),
            Self::HandshakeNotComplete => f.write_str("TLS handshake is not complete"),
            Self::Closed => f.write_str("TLS connection is closed"),
            Self::BufferFull => f.write_str("TLS connection buffer is full"),
            Self::UnsupportedSystemTrust => {
                f.write_str("system trust policy is unsupported in this configuration")
            }
            Self::Internal => f.write_str("internal TLS state error"),
        }
    }
}

impl core::error::Error for TlsError {}

impl TlsError {
    /// What a metric reports for this error.
    #[must_use]
    pub const fn error_type(&self) -> ErrorType {
        match self {
            Self::X509(_) | Self::UnsupportedSystemTrust => ErrorType::Certificate,
            Self::Alert(alert) | Self::PeerAlert(alert) if alert.is_about_certificate() => {
                ErrorType::Certificate
            }
            Self::Alert(_) | Self::PeerAlert(_) | Self::Record(_) | Self::KeyExchangeFailed => {
                ErrorType::Protocol
            }
            Self::Closed => ErrorType::ConnectionLost,
            Self::BufferFull => ErrorType::Capacity,
            Self::HandshakeNotComplete | Self::Internal => ErrorType::Other,
        }
    }
}

/// Borrowed certificate chain + signing key identity for a TLS server (or mTLS client),
/// with pre-parsed leaf signature scheme and subordinate chain signature algorithms.
#[derive(Debug)]
pub struct TlsIdentity<'a> {
    pub cert_chain_der: InlineVec<&'a [u8], MAX_IDENTITY_CERTS>,
    pub signing_key: &'a dyn TlsSigner,
    pub leaf_sig_scheme: SignatureScheme,
    pub chain_sig_algs: InlineVec<CertSigAlg, MAX_IDENTITY_CERTS>,
    pub ocsp_staple_der: Option<&'a [u8]>,
    pub precompressed_zstd: Option<PrecompressedCert<'a>>,
    pub precompressed_zlib: Option<PrecompressedCert<'a>>,
    pub precompressed_stapled_zstd: Option<PrecompressedCert<'a>>,
    pub precompressed_stapled_zlib: Option<PrecompressedCert<'a>>,
}

impl<'a> TlsIdentity<'a> {
    /// Scratch workspace bytes required by [`Self::with_precompressed_in`] (`720 KiB` covers both
    /// Zstd and Deflate encoders in `carbyne-compress`).
    pub const PRECOMPRESS_SCRATCH_BYTES: usize = 720 * 1024;

    /// Creates a validated identity from a DER certificate chain (`[leaf, intermediate...]`) and
    /// matching signing key (verifying that the leaf's `SubjectPublicKeyInfo` matches `signing_key`).
    pub fn new(certs: &[&'a [u8]], signing_key: &'a dyn TlsSigner) -> Result<Self, TlsError> {
        if certs.is_empty() || certs.len() > MAX_IDENTITY_CERTS {
            return Err(TlsError::X509(X509Error::EmptyChain));
        }

        let mut expected_spki_raw = [MaybeUninit::<u8>::uninit(); 3072];
        let mut expected_spki = ByteBuf::from_uninit_slice(&mut expected_spki_raw);
        signing_key
            .write_spki_der(&mut expected_spki)
            .map_err(|_| TlsError::X509(X509Error::BufferTooSmall))?;

        let mut cert_chain_der = InlineVec::new();
        let mut chain_sig_algs = InlineVec::new();
        for (idx, &c) in certs.iter().enumerate() {
            let parsed = parse_cert_der(c).map_err(TlsError::X509)?;
            if idx == 0 && parsed.spki_raw != expected_spki.as_bytes() {
                return Err(TlsError::X509(X509Error::InvalidPublicKey));
            }

            // RFC 8446 §4.2.3: check intermediate certificate signatures against
            // `signature_algorithms_cert`, skipping any trailing self-issued root CA.
            if idx > 0 && !(parsed.is_ca && parsed.issuer_raw == parsed.subject_raw) {
                let _ = chain_sig_algs.try_push(parsed.sig_alg);
            }

            let _ = cert_chain_der.try_push(c);
        }

        Ok(Self {
            cert_chain_der,
            signing_key,
            leaf_sig_scheme: signature_scheme_from_provider(signing_key.scheme()),
            chain_sig_algs,
            ocsp_staple_der: None,
            precompressed_zstd: None,
            precompressed_zlib: None,
            precompressed_stapled_zstd: None,
            precompressed_stapled_zlib: None,
        })
    }

    /// Attaches a DER-encoded RFC 6960 `OCSPResponse` to staple on the leaf `CertificateEntry`
    /// whenever a client advertises `status_request` (`0x0005`).
    #[must_use]
    pub const fn with_ocsp_staple(mut self, ocsp_der: &'a [u8]) -> Self {
        self.ocsp_staple_der = Some(ocsp_der);
        self.precompressed_stapled_zstd = None;
        self.precompressed_stapled_zlib = None;
        self
    }

    /// Pre-compresses this identity's TLS 1.3 `Certificate` payload (`Zstd` + `Zlib`, plus
    /// OCSP-stapled variants if [`Self::with_ocsp_staple`] was set) into `out_arena` once at
    /// startup so handshakes pay no compression CPU.
    ///
    /// `scratch` (`>= Self::PRECOMPRESS_SCRATCH_BYTES`) is only needed during this call, so
    /// carve it from a startup-only map rather than a long-lived arena.
    #[allow(clippy::large_stack_arrays)]
    pub fn with_precompressed_using_scratch(
        mut self,
        out_arena: &mut Arena<'a>,
        scratch: &mut Scratch<'_>,
    ) -> Result<Self, TlsError> {
        let (zstd_plain, zlib_plain) =
            precompress_cert_body_pair(self.cert_chain_der.as_slice(), None, out_arena, scratch)?;
        self.precompressed_zstd = zstd_plain;
        self.precompressed_zlib = zlib_plain;

        if let Some(ocsp) = self.ocsp_staple_der {
            let (zstd_st, zlib_st) = precompress_cert_body_pair(
                self.cert_chain_der.as_slice(),
                Some(ocsp),
                out_arena,
                scratch,
            )?;

            self.precompressed_stapled_zstd = zstd_st;
            self.precompressed_stapled_zlib = zlib_st;
        }

        Ok(self)
    }

    #[must_use]
    pub const fn precompressed_for(
        &self,
        alg: CertificateCompressionAlgorithm,
        with_ocsp_staple: bool,
    ) -> Option<PrecompressedCert<'a>> {
        match (alg, with_ocsp_staple) {
            (CertificateCompressionAlgorithm::Zstd, false) => self.precompressed_zstd,
            (CertificateCompressionAlgorithm::Zlib, false) => self.precompressed_zlib,
            (CertificateCompressionAlgorithm::Zstd, true) => self.precompressed_stapled_zstd,
            (CertificateCompressionAlgorithm::Zlib, true) => self.precompressed_stapled_zlib,
        }
    }

    /// Returns the raw DER slice of the end-entity leaf certificate (`certs[0]`).
    #[must_use]
    #[inline]
    pub fn leaf_der(&self) -> &'a [u8] {
        self.cert_chain_der
            .as_slice()
            .first()
            .copied()
            .unwrap_or(&[])
    }

    /// Returns `true` if `hs_sig_algs` (`signature_algorithms`) permits this identity's leaf
    /// `CertificateVerify` scheme AND `cert_sig_algs` (`signature_algorithms_cert`, or fallback
    /// `signature_algorithms`) permits every subordinate CA signature in `cert_chain_der[1..]`.
    #[must_use]
    pub fn supports_client_sig_algs(
        &self,
        hs_sig_algs: &[SignatureScheme],
        cert_sig_algs: &[SignatureScheme],
    ) -> bool {
        hs_sig_algs.contains(&self.leaf_sig_scheme)
            && self
                .chain_sig_algs
                .as_slice()
                .iter()
                .all(|alg| alg.matches_any_tls_cert_scheme(cert_sig_algs))
    }
}

/// Server Name Indication (SNI) virtual-host matching rule (RFC 6066 §3 / RFC 9525 §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniRule<'a> {
    /// Exact ASCII case-insensitive DNS hostname match (e.g. `"api.example.com"`).
    Exact(&'a str),

    /// Single-label leftmost wildcard (`"*.example.com"` with `>= 2` suffix labels): matches
    /// `"foo.example.com"`, never bare `"example.com"` or multi-label `"a.b.example.com"`.
    Wildcard(&'a str),
}

impl SniRule<'_> {
    #[must_use]
    pub fn matches(self, hostname: &str) -> bool {
        let host = hostname.strip_suffix('.').unwrap_or(hostname);
        if host.is_empty() || IpAddr::parse_str(host).is_ok() {
            return false;
        }

        match self {
            Self::Exact(domain) => {
                let d = domain.strip_suffix('.').unwrap_or(domain);
                !d.is_empty() && !d.as_bytes().contains(&b'*') && d.eq_ignore_ascii_case(host)
            }
            Self::Wildcard(pattern) => {
                if pattern.starts_with("*.") {
                    dns_san_matches(pattern, host)
                } else {
                    false
                }
            }
        }
    }
}

/// Virtual-host entry mapping an [`SniRule`] to an ordered preference list of identities
/// (e.g. `[&mldsa65_identity, &ecdsa_p256_identity, &ed25519_identity]`).
#[derive(Debug, Clone, Copy)]
pub struct SniHostEntry<'a> {
    pub rule: SniRule<'a>,
    pub identities: &'a [&'a TlsIdentity<'a>],
}

impl<'a> SniHostEntry<'a> {
    #[must_use]
    pub const fn new(rule: SniRule<'a>, identities: &'a [&'a TlsIdentity<'a>]) -> Self {
        Self { rule, identities }
    }

    #[must_use]
    pub const fn exact(domain: &'a str, identities: &'a [&'a TlsIdentity<'a>]) -> Self {
        Self {
            rule: SniRule::Exact(domain),
            identities,
        }
    }

    #[must_use]
    pub const fn wildcard(pattern: &'a str, identities: &'a [&'a TlsIdentity<'a>]) -> Self {
        Self {
            rule: SniRule::Wildcard(pattern),
            identities,
        }
    }
}

/// Zero-copy view of parsed `ClientHello` parameters passed to a custom [`CertResolverFn`].
#[derive(Debug, Clone, Copy)]
pub struct ClientHelloInfo<'a> {
    pub sni: Option<&'a str>,
    pub sig_algs: &'a [SignatureScheme],
    pub cert_sig_algs: &'a [SignatureScheme],
    pub alpn: &'a [&'a str],
}

/// Custom zero-allocation server certificate resolver callback.
pub type CertResolverFn<'a> =
    fn(&ClientHelloInfo<'_>) -> Result<&'a TlsIdentity<'a>, AlertDescription>;

/// Explicit certificate trust verification policy for [`ClientConfig`] (no hidden default).
#[derive(Debug, Clone, Copy)]
pub enum TrustPolicy<'a> {
    /// Zero-allocation verification against an explicit caller-provided [`TrustStore`].
    Custom(&'a TrustStore<'a>),
    /// Verify against OS system trust anchors (`SecTrustEvaluateWithError` on Apple platforms in
    /// Milestone 3; caller-loaded system roots on Linux).
    System,
}

/// Correct-by-construction TLS 1.3 client configuration.
///
/// Always requires an explicit [`TrustPolicy`] so certificate verification can never be silently omitted.
#[derive(Debug, Clone)]
pub struct ClientConfig<'a> {
    pub trust_policy: TrustPolicy<'a>,
    pub kex: KeyExchangePolicy,
    pub ciphers: CipherPolicy,
    pub sig_algs: &'a [SignatureScheme],
    pub cert_sig_algs: Option<&'a [SignatureScheme]>,
    pub alpn: InlineVec<&'a str, MAX_ALPN_PROTOCOLS>,
    pub client_identity: Option<&'a TlsIdentity<'a>>,
    pub session_cache: Option<&'a dyn SessionTicketStore>,
    pub session_cache_port: u16,
    pub enable_psk: bool,
    pub revocation: RevocationPolicy<'a>,
    pub request_ocsp_staple: bool,
    pub cert_compression: &'a [CertificateCompressionAlgorithm],
    #[allow(dead_code)]
    pub(crate) system_eval: Option<carbyne_io::BlockingWorkFn>,
}

impl<'a> ClientConfig<'a> {
    #[allow(clippy::inline_always)]
    #[inline(always)]
    #[must_use]
    pub const fn new(trust_policy: TrustPolicy<'a>) -> Self {
        let system_eval = match trust_policy {
            TrustPolicy::Custom(_) => None,
            TrustPolicy::System => crate::platform::system_trust_eval_fn(),
        };

        Self {
            trust_policy,
            kex: KeyExchangePolicy::PqFirst,
            ciphers: CipherPolicy::Default,
            sig_algs: &SignatureScheme::HANDSHAKE_DEFAULTS,
            cert_sig_algs: Some(&SignatureScheme::CERT_DEFAULTS),
            alpn: InlineVec::new(),
            client_identity: None,
            session_cache: None,
            session_cache_port: 443,
            enable_psk: true,
            revocation: RevocationPolicy::OptionalStaple,
            request_ocsp_staple: true,
            cert_compression: &CertificateCompressionAlgorithm::DEFAULTS,
            system_eval,
        }
    }

    /// Creates a strict CNSA 2.0 configuration (`MLKEM1024` + `TLS_AES_256_GCM_SHA384`).
    #[allow(clippy::inline_always)]
    #[inline(always)]
    #[must_use]
    pub const fn cnsa20(trust_policy: TrustPolicy<'a>) -> Self {
        let system_eval = match trust_policy {
            TrustPolicy::Custom(_) => None,
            TrustPolicy::System => crate::platform::system_trust_eval_fn(),
        };

        Self {
            trust_policy,
            kex: KeyExchangePolicy::Cnsa20,
            ciphers: CipherPolicy::Aes256Only,
            sig_algs: &SignatureScheme::HANDSHAKE_DEFAULTS,
            cert_sig_algs: Some(&SignatureScheme::CERT_DEFAULTS),
            alpn: InlineVec::new(),
            client_identity: None,
            session_cache: None,
            session_cache_port: 443,
            enable_psk: true,
            revocation: RevocationPolicy::OptionalStaple,
            request_ocsp_staple: true,
            cert_compression: &CertificateCompressionAlgorithm::DEFAULTS,
            system_eval,
        }
    }

    /// Sets the certificate revocation checking policy (`OptionalStaple`, `RequireValidOcspStaple`, or `EnforceCrl`).
    #[must_use]
    pub const fn with_revocation_policy(mut self, policy: RevocationPolicy<'a>) -> Self {
        self.revocation = policy;
        self
    }

    /// Disables emitting `status_request` (`0x0005`) in `ClientHello`.
    #[must_use]
    pub const fn without_ocsp_staple(mut self) -> Self {
        self.request_ocsp_staple = false;
        self
    }

    /// Sets RFC 8879 `compress_certificate` (`0x001b`) algorithms advertised in `ClientHello`.
    #[must_use]
    pub const fn with_cert_compression(
        mut self,
        algs: &'a [CertificateCompressionAlgorithm],
    ) -> Self {
        self.cert_compression = algs;
        self
    }

    /// Disables RFC 8879 `compress_certificate` (`0x001b`) advertisement on this client.
    #[must_use]
    pub const fn without_cert_compression(mut self) -> Self {
        self.cert_compression = &[];
        self
    }

    /// Overrides the handshake `signature_algorithms` (`0x000d`) advertised in `ClientHello`.
    #[must_use]
    pub const fn with_sig_algs(mut self, schemes: &'a [SignatureScheme]) -> Self {
        self.sig_algs = schemes;
        self
    }

    /// Overrides `signature_algorithms_cert` (`0x0032`) advertised in `ClientHello` (`None` omits
    /// the extension so peers fall back to `signature_algorithms` per RFC 8446 §4.2.3).
    #[must_use]
    pub const fn with_cert_sig_algs(mut self, schemes: Option<&'a [SignatureScheme]>) -> Self {
        self.cert_sig_algs = schemes;
        self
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

    /// Attaches a bounded single-use session ticket cache (e.g. `&RefCell<TlsSessionCache<'_>>`)
    /// for RFC 8446 `psk_dhe_ke` 1-RTT forward-secret session resumption.
    #[must_use]
    pub fn with_session_cache<S: SessionTicketStore>(mut self, cache: &'a S) -> Self {
        self.session_cache = Some(cache);
        self
    }

    /// Attaches a dynamic [`SessionTicketStore`] reference directly.
    #[must_use]
    pub const fn with_session_cache_dyn(mut self, cache: &'a dyn SessionTicketStore) -> Self {
        self.session_cache = Some(cache);
        self
    }

    /// Sets the target origin TCP port used to scope [`SessionCacheKey`] entries (default `443`).
    #[must_use]
    pub const fn with_session_cache_port(mut self, port: u16) -> Self {
        self.session_cache_port = port;
        self
    }

    /// Disables `psk_key_exchange_modes` and `pre_shared_key` resumption offers on this client.
    #[must_use]
    pub const fn without_psk(mut self) -> Self {
        self.enable_psk = false;
        self
    }
}

/// Correct-by-construction TLS 1.3 server configuration, parameterized by [`CryptoProvider`].
#[derive(Debug)]
pub struct ServerConfigWith<'a, C: CryptoProvider> {
    pub identity: &'a TlsIdentity<'a>,
    pub fallback_identities: &'a [&'a TlsIdentity<'a>],
    pub sni_hosts: &'a [SniHostEntry<'a>],
    pub strict_sni: bool,
    pub cert_resolver: Option<CertResolverFn<'a>>,
    pub kex: KeyExchangePolicy,
    pub ciphers: CipherPolicy,
    pub alpn: InlineVec<&'a str, MAX_ALPN_PROTOCOLS>,
    pub require_alpn_match: bool,
    pub client_trust_store: Option<&'a TrustStore<'a>>,
    pub client_crl: Option<&'a CrlSet<'a>>,
    pub ticket_keys: Option<&'a core::cell::RefCell<TicketKeyRingWith<C>>>,
    pub resumption_policy: ResumptionPolicy,
    pub cert_compression: &'a [CertificateCompressionAlgorithm],
}

/// Default TLS 1.3 server configuration backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type ServerConfig<'a> = ServerConfigWith<'a, NativeCrypto>;

impl<C: CryptoProvider> Clone for ServerConfigWith<'_, C> {
    fn clone(&self) -> Self {
        Self {
            identity: self.identity,
            fallback_identities: self.fallback_identities,
            sni_hosts: self.sni_hosts,
            strict_sni: self.strict_sni,
            cert_resolver: self.cert_resolver,
            kex: self.kex,
            ciphers: self.ciphers,
            alpn: self.alpn.clone(),
            require_alpn_match: self.require_alpn_match,
            client_trust_store: self.client_trust_store,
            client_crl: self.client_crl,
            ticket_keys: self.ticket_keys,
            resumption_policy: self.resumption_policy,
            cert_compression: self.cert_compression,
        }
    }
}

impl<'a, C: CryptoProvider> ServerConfigWith<'a, C> {
    #[must_use]
    pub const fn new(identity: &'a TlsIdentity<'a>) -> Self {
        Self {
            identity,
            fallback_identities: &[],
            sni_hosts: &[],
            strict_sni: false,
            cert_resolver: None,
            kex: KeyExchangePolicy::PqFirst,
            ciphers: CipherPolicy::Default,
            alpn: InlineVec::new(),
            require_alpn_match: false,
            client_trust_store: None,
            client_crl: None,
            ticket_keys: None,
            resumption_policy: ResumptionPolicy::ServerAuthOnly,
            cert_compression: &CertificateCompressionAlgorithm::DEFAULTS,
        }
    }

    /// Attaches a verified offline [`CrlSet`] for mTLS client certificate revocation enforcement.
    #[must_use]
    pub const fn with_client_crl(mut self, crl: &'a CrlSet<'a>) -> Self {
        self.client_crl = Some(crl);
        self
    }

    /// Sets RFC 8879 `compress_certificate` (`0x001b`) algorithms supported by this server.
    #[must_use]
    pub const fn with_cert_compression(
        mut self,
        algs: &'a [CertificateCompressionAlgorithm],
    ) -> Self {
        self.cert_compression = algs;
        self
    }

    /// Disables RFC 8879 `compress_certificate` (`0x001b`) negotiation on this server.
    #[must_use]
    pub const fn without_cert_compression(mut self) -> Self {
        self.cert_compression = &[];
        self
    }

    /// Configures an ordered list of fallback identities for the default host
    /// (e.g. `[&mldsa65_identity, &ecdsa_p256_identity]` on a single-domain server).
    #[must_use]
    pub const fn with_identities(mut self, identities: &'a [&'a TlsIdentity<'a>]) -> Self {
        self.fallback_identities = identities;
        if let Some(&first) = identities.first() {
            self.identity = first;
        }

        self
    }

    /// Registers SNI virtual-host entries (`Exact` matched before single-label `Wildcard`) and
    /// configures whether unrecognized/missing SNI aborts with fatal `unrecognized_name` (`112`).
    #[must_use]
    pub const fn with_sni_hosts(mut self, hosts: &'a [SniHostEntry<'a>], strict_sni: bool) -> Self {
        self.sni_hosts = hosts;
        self.strict_sni = strict_sni;
        self
    }

    /// Sets `strict_sni` policy independently (rejecting missing or unmatched SNI with `112`).
    #[must_use]
    pub const fn with_strict_sni(mut self, strict_sni: bool) -> Self {
        self.strict_sni = strict_sni;
        self
    }

    /// Attaches a custom zero-allocation certificate resolver callback.
    #[must_use]
    pub const fn with_cert_resolver(mut self, resolver: CertResolverFn<'a>) -> Self {
        self.cert_resolver = Some(resolver);
        self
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

    /// Enables stateless AEAD `psk_dhe_ke` session tickets using an explicit [`TicketKeyRingWith`].
    #[must_use]
    pub const fn with_ticket_keys(
        mut self,
        ticket_keys: &'a core::cell::RefCell<TicketKeyRingWith<C>>,
    ) -> Self {
        self.ticket_keys = Some(ticket_keys);
        self
    }

    /// Configures ticket issuance / acceptance policy (defaults to [`ResumptionPolicy::ServerAuthOnly`]).
    #[must_use]
    pub const fn with_resumption_policy(mut self, policy: ResumptionPolicy) -> Self {
        self.resumption_policy = policy;
        self
    }

    /// Returns `true` if stateless `psk_dhe_ke` resumption is active for this server configuration.
    #[must_use]
    #[inline]
    pub const fn resumption_enabled(&self) -> bool {
        self.ticket_keys.is_some()
            && self
                .resumption_policy
                .allows_resumption(self.client_trust_store.is_some())
    }

    fn match_sni_host_index(&self, sni: Option<&str>) -> Option<usize> {
        let host = sni?;
        // 1. Exact domain rules take precedence over wildcards.
        for (idx, entry) in self.sni_hosts.iter().enumerate() {
            if matches!(entry.rule, SniRule::Exact(_)) && entry.rule.matches(host) {
                return Some(idx);
            }
        }

        // 2. Single-label RFC 9525 §6.3 wildcard rules second.
        for (idx, entry) in self.sni_hosts.iter().enumerate() {
            if matches!(entry.rule, SniRule::Wildcard(_)) && entry.rule.matches(host) {
                return Some(idx);
            }
        }

        None
    }

    fn vhost_base_flat_index(&self, vhost_idx: usize) -> u16 {
        let mut base = 1usize.saturating_add(self.fallback_identities.len());
        for entry in self.sni_hosts.iter().take(vhost_idx) {
            base = base.saturating_add(entry.identities.len());
        }

        u16::try_from(base).unwrap_or(u16::MAX)
    }

    fn flat_index_for_ptr(&self, target: &'a TlsIdentity<'a>) -> u16 {
        if core::ptr::eq(target, self.identity) {
            return 0;
        }

        for (i, &id) in self.fallback_identities.iter().enumerate() {
            if core::ptr::eq(target, id) {
                return u16::try_from(1 + i).unwrap_or(u16::MAX);
            }
        }

        let mut cursor = 1usize.saturating_add(self.fallback_identities.len());
        for entry in self.sni_hosts {
            for &id in entry.identities {
                if core::ptr::eq(target, id) {
                    return u16::try_from(cursor).unwrap_or(u16::MAX);
                }

                cursor = cursor.saturating_add(1);
            }
        }

        u16::MAX
    }

    /// Validates `sni` against `strict_sni` and returns the primary identity index for virtual-host
    /// scoping (used before HRR / PSK acceptance and on resumed connections).
    fn resolve_sni_host_default_idx(&self, sni: Option<&str>) -> Result<u16, AlertDescription> {
        if let Some(vh_idx) = self.match_sni_host_index(sni) {
            let Some(entry) = self.sni_hosts.get(vh_idx) else {
                return Err(AlertDescription::HandshakeFailure);
            };

            if entry.identities.is_empty() {
                return Err(AlertDescription::HandshakeFailure);
            }

            return Ok(self.vhost_base_flat_index(vh_idx));
        }

        if self.strict_sni && self.cert_resolver.is_none() {
            // When `sni_hosts` is empty, `strict_sni` checks the default host's leaf SANs.
            if self.sni_hosts.is_empty()
                && let Some(host) = sni
                && let Ok(sn) = ServerName::parse(host)
            {
                let matched_default = if self.fallback_identities.is_empty() {
                    cert_matches_server_name(self.identity.leaf_der(), &sn)
                } else {
                    self.fallback_identities
                        .iter()
                        .any(|id| cert_matches_server_name(id.leaf_der(), &sn))
                };

                if matched_default {
                    return Ok(u16::from(!self.fallback_identities.is_empty()));
                }
            }

            return Err(AlertDescription::UnrecognizedName);
        }

        Ok(u16::from(!self.fallback_identities.is_empty()))
    }

    /// Resolves the best [`TlsIdentity`] and compact `u16` index for `info` according to SNI
    /// routing (`Exact` -> `Wildcard` -> default / `strict_sni`) and algorithm compatibility
    /// (`signature_algorithms` + `signature_algorithms_cert`).
    pub fn resolve_identity(
        &self,
        info: &ClientHelloInfo<'_>,
    ) -> Result<(&'a TlsIdentity<'a>, u16), AlertDescription> {
        if let Some(resolver) = self.cert_resolver {
            let id = resolver(info)?;
            if !id.supports_client_sig_algs(info.sig_algs, info.cert_sig_algs) {
                return Err(AlertDescription::HandshakeFailure);
            }

            return Ok((id, self.flat_index_for_ptr(id)));
        }

        if let Some(vh_idx) = self.match_sni_host_index(info.sni) {
            let Some(entry) = self.sni_hosts.get(vh_idx) else {
                return Err(AlertDescription::HandshakeFailure);
            };

            let base = self.vhost_base_flat_index(vh_idx);
            for (offset, &id) in entry.identities.iter().enumerate() {
                if id.supports_client_sig_algs(info.sig_algs, info.cert_sig_algs) {
                    let flat =
                        u16::try_from(usize::from(base).saturating_add(offset)).unwrap_or(u16::MAX);
                    return Ok((id, flat));
                }
            }

            return Err(AlertDescription::HandshakeFailure);
        }

        let _ = self.resolve_sni_host_default_idx(info.sni)?;

        if !self.fallback_identities.is_empty() {
            for (i, &id) in self.fallback_identities.iter().enumerate() {
                if id.supports_client_sig_algs(info.sig_algs, info.cert_sig_algs) {
                    let flat = u16::try_from(1 + i).unwrap_or(u16::MAX);
                    return Ok((id, flat));
                }
            }

            return Err(AlertDescription::HandshakeFailure);
        }

        if self
            .identity
            .supports_client_sig_algs(info.sig_algs, info.cert_sig_algs)
        {
            Ok((self.identity, 0))
        } else {
            Err(AlertDescription::HandshakeFailure)
        }
    }

    /// Returns the [`TlsIdentity`] selected during `tls`'s server handshake (`None` if resolved
    /// dynamically outside the registered identity slices).
    #[must_use]
    pub fn selected_identity(&self, tls: &TlsConnWith<C>) -> Option<&'a TlsIdentity<'a>> {
        let idx = usize::from(tls.selected_identity_index());
        if idx == 0 {
            return Some(self.identity);
        }

        if idx == usize::from(u16::MAX) {
            return None;
        }

        let fb_off = idx - 1;
        if let Some(&id) = self.fallback_identities.get(fb_off) {
            return Some(id);
        }

        let mut rem = fb_off - self.fallback_identities.len();
        for entry in self.sni_hosts {
            if let Some(&id) = entry.identities.get(rem) {
                return Some(id);
            }

            rem -= entry.identities.len();
        }

        None
    }

    /// Returns the selected leaf certificate DER bytes for `tls`.
    #[must_use]
    #[inline]
    pub fn selected_leaf_der(&self, tls: &TlsConnWith<C>) -> Option<&'a [u8]> {
        self.selected_identity(tls).map(TlsIdentity::leaf_der)
    }

    fn selected_vhost_index(&self, tls: &TlsConnWith<C>) -> Option<usize> {
        let idx = usize::from(tls.selected_identity_index());
        let fb_end = 1usize.saturating_add(self.fallback_identities.len());
        if idx < fb_end || idx == usize::from(u16::MAX) {
            return None;
        }

        let mut rem = idx - fb_end;
        for (vh_idx, entry) in self.sni_hosts.iter().enumerate() {
            if rem < entry.identities.len() {
                return Some(vh_idx);
            }

            rem -= entry.identities.len();
        }

        None
    }

    /// Enforces RFC 9110 §15.5.20 / RFC 9113 §9.1.1 TLS SNI-to-HTTP authority binding:
    /// - Under `strict_sni`, requires exact case-insensitive match with negotiated SNI.
    /// - Across virtual hosts (`sni_hosts`), forbids coalescing across distinct virtual-host entries.
    /// - Always verifies that `req_name` matches the selected leaf certificate's `SubjectAltName`s.
    #[must_use]
    pub fn authorize_http_authority(
        &self,
        tls: &TlsConnWith<C>,
        req_name: &ServerName,
        raw_host: &str,
    ) -> bool {
        let clean_host = raw_host.strip_suffix('.').unwrap_or(raw_host);
        if self.strict_sni && (!tls.has_negotiated_sni() || !tls.sni_matches_host(clean_host)) {
            return false;
        }

        if !self.sni_hosts.is_empty() && self.cert_resolver.is_none() {
            let conn_vh = self.selected_vhost_index(tls);
            let req_vh = self.match_sni_host_index(req_name.sni_hostname());
            if conn_vh != req_vh {
                return false;
            }
        }

        self.selected_leaf_der(tls).map_or_else(
            || tls.has_negotiated_sni() && tls.sni_matches_host(clean_host),
            |leaf_der| cert_matches_server_name(leaf_der, req_name),
        )
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Client = 0,
    Server = 1,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    ClientStart = 0,
    ClientWaitServerHello = 1,
    ClientWaitEncryptedExtensions = 2,
    ClientWaitCertOrCertReq = 3,
    ClientWaitCertificate = 4,
    ClientWaitCertVerify = 5,
    ClientWaitFinished = 6,
    ServerWaitClientHello = 7,
    ServerWaitClientHello2 = 8,
    ServerWaitClientCert = 9,
    ServerWaitClientCertVerify = 10,
    ServerWaitClientFinished = 11,
    Connected = 12,
    Failed = 13,
    ClientWaitSystemTrust = 14,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKeyUpdate {
    None = 0,
    SendNoReq = 1,
    SendWithReq = 2,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostHsStage {
    Idle = 0,
    Header = 1,
    KeyUpdateBody = 2,
    SkipNstBody = 3,
}

const FLAG_GOT_HRR: u16 = 1 << 0;
const FLAG_PEER_AUTHENTICATED: u16 = 1 << 1;
const FLAG_PEER_CLOSED: u16 = 1 << 2;
const FLAG_LOCAL_CLOSED: u16 = 1 << 3;
const FLAG_REQUESTED_PEER_KU: u16 = 1 << 4;
const FLAG_RESUMED: u16 = 1 << 5;
const FLAG_HAS_RES_MASTER: u16 = 1 << 6;
const FLAG_OCSP_STAPLED_VERIFIED: u16 = 1 << 7;

/// Single-use client PSK offer held inside [`TlsHandshakeScratch`] until `ServerHello` resolves.
struct OfferedPsk {
    ticket: CachedSessionTicket,
    binder_key: HashSecret,
    now: UnixTimestamp,
}

impl Zeroize for OfferedPsk {
    fn zeroize(&mut self) {
        self.ticket.zeroize();
        self.binder_key.zeroize();
    }
}

impl Drop for OfferedPsk {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Transient handshake workspace leased from a bounded [`carbyne_alloc::Pool`] only while a TLS 1.3
/// handshake is actively in progress, then zeroized and returned immediately on `is_connected()`.
#[allow(clippy::struct_excessive_bools)]
pub struct TlsHandshakeScratchWith<C: CryptoProvider> {
    kex_policy: KeyExchangePolicy,
    cipher_policy: CipherPolicy,
    expected_server_name: Option<ServerName>,
    sni_full: Option<InlineStr<253>>,
    offered_alpn: InlineVec<InlineStr<MAX_ALPN_LEN>, MAX_ALPN_PROTOCOLS>,
    client_sig_algs: InlineVec<SignatureScheme, 16>,
    client_cert_sig_algs: InlineVec<SignatureScheme, 16>,
    local_cert_comp_algs: InlineVec<CertificateCompressionAlgorithm, 4>,
    peer_cert_comp_algs: InlineVec<CertificateCompressionAlgorithm, 4>,
    client_emit_cert_sig_algs: bool,
    client_request_ocsp: bool,
    server_require_alpn: bool,
    client_auth_requested: bool,
    client_enable_psk: bool,
    sent_ccs: bool,
    /// When `true`, `tx_wire` temporarily stages the peer's DER certificate chain (whose element
    /// lengths are in `pending_system_cert_lens`) awaiting out-of-band `TrustPolicy::System`
    /// verification; `pending_tx()` returns `&[]` until cleared.
    pending_system_trust_needed: bool,
    client_random: [u8; 32],
    legacy_session_id: [u8; 32],
    legacy_session_id_len: usize,
    cert_req_context: InlineVec<u8, 64>,
    transcript: TranscriptHashWith<C>,
    ephemeral: Option<C::EphemeralKx>,
    offered_psk: Option<OfferedPsk>,
    key_schedule: Option<KeySchedule>,
    client_hs_secret: Option<HashSecret>,
    server_hs_secret: Option<HashSecret>,
    peer_pub_key: Option<CertPublicKeyWith<C>>,
    rx_wire: InlineVec<u8, RX_WIRE_CAP>,
    rx_wire_pos: usize,
    tx_wire: InlineVec<u8, TX_WIRE_CAP>,
    tx_wire_pos: usize,
    hs_buf: InlineVec<u8, MAX_HANDSHAKE_MSG_LEN>,
    hs_hi: usize,
    pending_system_cert_lens: InlineVec<u32, MAX_CHAIN_DEPTH>,
}

/// Default transient handshake workspace backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type TlsHandshakeScratch = TlsHandshakeScratchWith<NativeCrypto>;

impl<C: CryptoProvider> fmt::Debug for TlsHandshakeScratchWith<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsHandshakeScratch")
            .field("pending_tx_len", &self.pending_tx().len())
            .field("rx_wire_unread", &self.rx_wire_unread())
            .finish_non_exhaustive()
    }
}

impl<C: CryptoProvider> Zeroize for TlsHandshakeScratchWith<C> {
    fn zeroize(&mut self) {
        if let Some(eph) = self.ephemeral.as_mut() {
            eph.zeroize();
        }

        self.ephemeral = None;
        self.offered_psk = None;
        self.key_schedule = None;
        self.client_hs_secret = None;
        self.server_hs_secret = None;
        self.peer_pub_key = None;
        self.transcript = TranscriptHashWith::<C>::new_dual();
        self.client_random.zeroize();
        self.legacy_session_id.zeroize();
        self.legacy_session_id_len = 0;
        self.cert_req_context.as_mut_slice().zeroize();
        self.cert_req_context.clear();

        if self.hs_hi > self.hs_buf.len() {
            let _ = self
                .hs_buf
                .try_extend_zeroed(self.hs_hi - self.hs_buf.len());
        }

        self.hs_buf.as_mut_slice().zeroize();
        self.hs_buf.clear();
        self.hs_hi = 0;
        self.rx_wire.clear();
        self.rx_wire_pos = 0;
        self.tx_wire.clear();
        self.tx_wire_pos = 0;
        self.expected_server_name = None;
        self.sni_full = None;
        self.offered_alpn.clear();
        self.client_sig_algs.clear();
        self.client_cert_sig_algs.clear();
        self.local_cert_comp_algs.clear();
        self.peer_cert_comp_algs.clear();
        self.client_emit_cert_sig_algs = false;
        self.client_request_ocsp = false;
        self.server_require_alpn = false;
        self.client_auth_requested = false;
        self.client_enable_psk = false;
        self.sent_ccs = false;
        self.pending_system_trust_needed = false;
        self.pending_system_cert_lens.clear();
    }
}

impl<C: CryptoProvider> Drop for TlsHandshakeScratchWith<C> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<C: CryptoProvider> TlsHandshakeScratchWith<C> {
    /// Initializes an unstarted [`TlsHandshakeScratchWith`] without zero-filling backing arrays.
    #[must_use]
    #[allow(clippy::large_stack_arrays)]
    pub fn new_uninit() -> Self {
        Self {
            kex_policy: KeyExchangePolicy::PqFirst,
            cipher_policy: CipherPolicy::Default,
            expected_server_name: None,
            sni_full: None,
            offered_alpn: InlineVec::new(),
            client_sig_algs: InlineVec::new(),
            client_cert_sig_algs: InlineVec::new(),
            local_cert_comp_algs: InlineVec::new(),
            peer_cert_comp_algs: InlineVec::new(),
            client_emit_cert_sig_algs: false,
            client_request_ocsp: false,
            server_require_alpn: false,
            client_auth_requested: false,
            client_enable_psk: false,
            sent_ccs: false,
            pending_system_trust_needed: false,
            client_random: [0u8; 32],
            legacy_session_id: [0u8; 32],
            legacy_session_id_len: 0,
            cert_req_context: InlineVec::new(),
            transcript: TranscriptHashWith::<C>::new_dual(),
            ephemeral: None,
            offered_psk: None,
            key_schedule: None,
            client_hs_secret: None,
            server_hs_secret: None,
            peer_pub_key: None,
            rx_wire: InlineVec::new(),
            rx_wire_pos: 0,
            tx_wire: InlineVec::new(),
            tx_wire_pos: 0,
            hs_buf: InlineVec::new(),
            hs_hi: 0,
            pending_system_cert_lens: InlineVec::new(),
        }
    }

    fn clear_pending_system_certs(&mut self) {
        if self.pending_system_trust_needed {
            self.pending_system_trust_needed = false;
            self.pending_system_cert_lens.clear();
            self.tx_wire.clear();
            self.tx_wire_pos = 0;
        }
    }

    /// Populates `out` with zero-copy slices to each staged peer DER certificate (`[leaf, ...]`)
    /// awaiting async `TrustPolicy::System` verification, returning the certificate count.
    #[must_use]
    pub fn pending_system_cert_slices<'s>(
        &'s self,
        out: &mut [&'s [u8]; MAX_CHAIN_DEPTH],
    ) -> usize {
        if !self.pending_system_trust_needed {
            return 0;
        }
        let mut off = 0usize;
        let mut count = 0usize;
        let raw = self.tx_wire.as_slice();
        for &len_u32 in self.pending_system_cert_lens.as_slice() {
            let len = len_u32 as usize;
            let Some(end) = off.checked_add(len) else {
                break;
            };
            let Some(der) = raw.get(off..end) else {
                break;
            };
            if let Some(slot) = out.get_mut(count) {
                *slot = der;
                count += 1;
            }
            off = end;
        }
        count
    }

    /// Pending handshake / alert wire bytes ready to transmit to the peer socket.
    #[must_use]
    #[inline]
    pub fn pending_tx(&self) -> &[u8] {
        if self.pending_system_trust_needed {
            return &[];
        }
        self.tx_wire
            .as_slice()
            .get(self.tx_wire_pos..)
            .unwrap_or(&[])
    }

    /// Marks `n` bytes of [`Self::pending_tx`] as transmitted on the wire.
    #[inline]
    pub fn advance_tx(&mut self, n: usize) {
        if self.pending_system_trust_needed {
            return;
        }
        let avail = self.tx_wire.len().saturating_sub(self.tx_wire_pos);
        let take = n.min(avail);
        self.tx_wire_pos += take;

        if self.tx_wire_pos >= self.tx_wire.len() {
            self.tx_wire_pos = 0;
            self.tx_wire.clear();
        }
    }

    /// Remaining wire capacity in `rx_wire` during handshake.
    #[must_use]
    #[inline]
    pub const fn rx_wire_space(&self) -> usize {
        RX_WIRE_CAP.saturating_sub(self.rx_wire_unread())
    }

    #[must_use]
    #[inline]
    pub const fn has_pending_rx_wire(&self) -> bool {
        self.rx_wire_unread() > 0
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

    /// Appends bytes for at most **one** complete TLS record into `rx_wire`, guaranteeing that
    /// post-handshake `ApplicationData` / `NewSessionTicket` bytes coalesced in the same TCP read
    /// are never swallowed into transient handshake scratch.
    fn fill_next_record(&mut self, wire_in: &[u8]) -> usize {
        if wire_in.is_empty() {
            return 0;
        }

        let mut copied = 0usize;
        if self.rx_wire_unread() < RECORD_HEADER_LEN {
            let need_hdr = (RECORD_HEADER_LEN - self.rx_wire_unread()).min(wire_in.len());
            if self.rx_wire.remaining() < need_hdr {
                self.compact_rx_wire();
            }

            if let Some(src) = wire_in.get(..need_hdr) {
                copied += self.rx_wire.extend_copied(src);
            }

            if self.rx_wire_unread() < RECORD_HEADER_LEN {
                return copied;
            }
        }

        let Some(hdr) = self
            .rx_wire_slice()
            .first_chunk::<RECORD_HEADER_LEN>()
            .copied()
        else {
            return copied;
        };

        let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if rec_len > MAX_CIPHERTEXT_LEN {
            // Let record processing reject with `RecordOverflow` immediately on the 5-byte header.
            return copied;
        }

        let total_rec = RECORD_HEADER_LEN + rec_len;
        let need_body = total_rec
            .saturating_sub(self.rx_wire_unread())
            .min(wire_in.len().saturating_sub(copied));
        if need_body > 0 {
            if self.rx_wire.remaining() < need_body {
                self.compact_rx_wire();
            }

            if let Some(src) = wire_in.get(copied..copied + need_body) {
                copied += self.rx_wire.extend_copied(src);
            }
        }

        copied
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

    fn append_rx_payload_to_hs(&mut self, len: usize) -> Result<(), AlertDescription> {
        if self.hs_buf.remaining() < len {
            return Err(AlertDescription::DecodeError);
        }

        let start = self.rx_wire_pos + RECORD_HEADER_LEN;
        let Some(src) = self.rx_wire.as_slice().get(start..start + len) else {
            return Err(AlertDescription::InternalError);
        };

        if self.hs_buf.try_extend_copied(src).is_err() {
            return Err(AlertDescription::DecodeError);
        }

        if self.hs_buf.len() > self.hs_hi {
            self.hs_hi = self.hs_buf.len();
        }

        Ok(())
    }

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
}

/// Compact single-buffer in-place RX reassembly scratch (`~18.3 KiB`), leased from a pool only
/// while a split ciphertext record or partially-drained decrypted plaintext slice exists.
pub struct TlsRxScratch {
    buf: InlineVec<u8, RX_WIRE_CAP>,
    pt_pos: usize,
    pt_end: usize,
    wire_pos: usize,
    hi: usize,
}

impl fmt::Debug for TlsRxScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsRxScratch")
            .field("pending_plaintext", &self.pending_plaintext().len())
            .field("pending_wire", &self.pending_wire_len())
            .finish_non_exhaustive()
    }
}

impl Zeroize for TlsRxScratch {
    fn zeroize(&mut self) {
        if self.hi > self.buf.len() {
            let _ = self.buf.try_extend_zeroed(self.hi - self.buf.len());
        }

        self.buf.as_mut_slice().zeroize();
        self.buf.clear();
        self.pt_pos = 0;
        self.pt_end = 0;
        self.wire_pos = 0;
        self.hi = 0;
    }
}

impl Drop for TlsRxScratch {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl TlsRxScratch {
    /// Initializes an empty [`TlsRxScratch`] without zero-filling backing capacity.
    #[must_use]
    #[allow(clippy::large_stack_arrays)]
    pub const fn new_uninit() -> Self {
        Self {
            buf: InlineVec::new(),
            pt_pos: 0,
            pt_end: 0,
            wire_pos: 0,
            hi: 0,
        }
    }

    /// Resets cursors and wipes any touched bytes.
    pub fn clear(&mut self) {
        self.zeroize();
    }

    /// Returns `true` when neither unread decrypted plaintext nor partial wire bytes remain.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pt_pos >= self.pt_end && self.wire_pos >= self.buf.len()
    }

    /// Unread decrypted application plaintext slice currently held in-place.
    #[must_use]
    #[inline]
    pub fn pending_plaintext(&self) -> &[u8] {
        self.buf
            .as_slice()
            .get(self.pt_pos..self.pt_end)
            .unwrap_or(&[])
    }

    /// Advances the unread plaintext cursor by up to `n` bytes.
    #[inline]
    pub fn consume_plaintext(&mut self, n: usize) {
        let avail = self.pt_end.saturating_sub(self.pt_pos);
        self.pt_pos += n.min(avail);
        if self.pt_pos >= self.pt_end {
            self.pt_pos = 0;
            self.pt_end = 0;
            if self.wire_pos >= self.buf.len() {
                self.wire_pos = 0;
                self.buf.clear();
            }
        }
    }

    #[must_use]
    #[inline]
    pub const fn has_pending_wire(&self) -> bool {
        self.buf.len() > self.wire_pos
    }

    #[must_use]
    #[inline]
    pub const fn pending_wire_len(&self) -> usize {
        self.buf.len().saturating_sub(self.wire_pos)
    }

    /// Available space for appending incoming encrypted wire bytes (after compaction).
    #[must_use]
    #[inline]
    pub const fn wire_space(&self) -> usize {
        let active = self
            .pt_end
            .saturating_sub(self.pt_pos)
            .saturating_add(self.buf.len().saturating_sub(self.wire_pos));
        RX_WIRE_CAP.saturating_sub(active)
    }

    fn compact(&mut self) {
        let pt_len = self.pt_end.saturating_sub(self.pt_pos);
        let wire_len = self.buf.len().saturating_sub(self.wire_pos);
        if pt_len == 0 {
            if self.wire_pos > 0 && wire_len > 0 {
                self.buf
                    .as_mut_slice()
                    .copy_within(self.wire_pos..self.wire_pos + wire_len, 0);
            }

            self.pt_pos = 0;
            self.pt_end = 0;
            self.wire_pos = 0;
            self.buf.truncate(wire_len);
        } else {
            if self.pt_pos > 0 {
                self.buf
                    .as_mut_slice()
                    .copy_within(self.pt_pos..self.pt_end, 0);
            }

            if self.wire_pos > pt_len && wire_len > 0 {
                self.buf
                    .as_mut_slice()
                    .copy_within(self.wire_pos..self.wire_pos + wire_len, pt_len);
            }

            self.pt_pos = 0;
            self.pt_end = pt_len;
            self.wire_pos = pt_len;
            self.buf.truncate(pt_len + wire_len);
        }
    }

    /// Buffersalready-decrypted leftover plaintext bytes (e.g. when caller `dst` was smaller than
    /// an in-place decrypted `IoBuf` record).
    pub fn store_unread_plaintext(&mut self, plaintext: &[u8]) -> Result<(), TlsError> {
        if plaintext.is_empty() {
            return Ok(());
        }

        invariant!(self.is_empty());
        if self.buf.try_extend_copied(plaintext).is_err() {
            return Err(TlsError::BufferFull);
        }

        self.pt_pos = 0;
        self.pt_end = plaintext.len();
        self.wire_pos = plaintext.len();
        if self.buf.len() > self.hi {
            self.hi = self.buf.len();
        }

        Ok(())
    }

    /// Appends encrypted wire bytes into the tail of `buf`, returning bytes accepted.
    pub fn append_wire(&mut self, wire_in: &[u8]) -> usize {
        if wire_in.is_empty() {
            return 0;
        }

        if self.buf.remaining() < wire_in.len() {
            self.compact();
        }

        let n = self.buf.extend_copied(wire_in);
        if self.buf.len() > self.hi {
            self.hi = self.buf.len();
        }

        n
    }
}

/// Steady-state sans-I/O PQ-first TLS 1.3 connection (`<= 1,024` bytes).
///
/// Holds only directional [`RecordCipher`]s, traffic ratchet secrets, and compact negotiated
/// metadata so `100,000` idle keep-alive/HTTP/2/WebSocket connections fit in `<= 100 MiB`.
/// Compact steady-state TLS 1.3 connection (`<= 1,024` bytes for [`NativeCrypto`]),
/// parameterized by [`CryptoProvider`].
pub struct TlsConnWith<C: CryptoProvider> {
    read_cipher: Option<RecordCipherWith<C>>,
    write_cipher: Option<RecordCipherWith<C>>,
    read_app_secret: Secret<[u8; MAX_HASH_LEN]>,
    write_app_secret: Secret<[u8; MAX_HASH_LEN]>,
    // On Client: `resumption_master_secret` (48B); on Server: `sni[16..64]` tail bytes (48B).
    role_secret_or_sni_tail: Secret<[u8; MAX_HASH_LEN]>,
    sni_blake3_128: [u8; 16],
    sni_head: [u8; INLINE_SNI_HEAD_CAP],
    alpn_buf: [u8; INLINE_ALPN_CAP],
    post_hs_hdr: [u8; 4],
    post_hs_rem: u16,
    flags: u16,
    selected_identity_idx: u16,
    peer_sig_scheme: Option<SignatureScheme>,
    suite: Option<CipherSuite>,
    group: Option<NamedGroup>,
    pending_alert: Option<(AlertLevel, AlertDescription)>,
    role: Role,
    phase: Phase,
    pending_ku: PendingKeyUpdate,
    post_hs_stage: PostHsStage,
    post_hs_len: u8,
    consecutive_control_records: u8,
    sni_len: u8,
    alpn_len: u8,
}

/// Default compact steady-state TLS 1.3 connection (`<= 1,024` bytes) backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type TlsConn = TlsConnWith<NativeCrypto>;

#[cfg(feature = "native-crypto")]
const _: () = assert!(size_of::<TlsConn>() <= 1024);

impl<C: CryptoProvider> fmt::Debug for TlsConnWith<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConn")
            .field("role", &self.role)
            .field("phase", &self.phase)
            .field("suite", &self.suite)
            .field("group", &self.group)
            .field("peer_closed", &self.is_peer_closed())
            .finish_non_exhaustive()
    }
}

impl<C: CryptoProvider> Drop for TlsConnWith<C> {
    fn drop(&mut self) {
        self.read_cipher = None;
        self.write_cipher = None;
        self.read_app_secret.zeroize();
        self.write_app_secret.zeroize();
        self.role_secret_or_sni_tail.zeroize();
        self.sni_blake3_128.zeroize();
        self.sni_head.zeroize();
        self.alpn_buf.zeroize();
        self.post_hs_hdr.zeroize();
    }
}

fn canonical_sni_blake3_128<C: CryptoProvider>(host: &str) -> [u8; 16] {
    let mut lower = [0u8; 256];
    let n = host.len().min(lower.len());
    for (dst, &b) in lower.iter_mut().zip(host.as_bytes().iter()) {
        *dst = b.to_ascii_lowercase();
    }

    let digest = C::Sha256::digest(lower.get(..n).unwrap_or(&[]));
    let mut out = [0u8; 16];
    if let Some(src) = digest.get(..16) {
        out.copy_from_slice(src);
    }

    out
}

impl<C: CryptoProvider> TlsConnWith<C> {
    /// Initializes an unstarted compact [`TlsConn`] (`<= 1,024` bytes).
    #[must_use]
    pub const fn new_unstarted() -> Self {
        Self {
            read_cipher: None,
            write_cipher: None,
            read_app_secret: Secret::new([0u8; MAX_HASH_LEN]),
            write_app_secret: Secret::new([0u8; MAX_HASH_LEN]),
            role_secret_or_sni_tail: Secret::new([0u8; MAX_HASH_LEN]),
            sni_blake3_128: [0u8; 16],
            sni_head: [0u8; INLINE_SNI_HEAD_CAP],
            alpn_buf: [0u8; INLINE_ALPN_CAP],
            post_hs_hdr: [0u8; 4],
            post_hs_rem: 0,
            flags: 0,
            selected_identity_idx: 0,
            peer_sig_scheme: None,
            suite: None,
            group: None,
            pending_alert: None,
            role: Role::Client,
            phase: Phase::ClientStart,
            pending_ku: PendingKeyUpdate::None,
            post_hs_stage: PostHsStage::Idle,
            post_hs_len: 0,
            consecutive_control_records: 0,
            sni_len: 0,
            alpn_len: 0,
        }
    }

    /// Alias for [`Self::new_unstarted`] retained for pool initializer ergonomics.
    #[must_use]
    #[inline]
    pub const fn new_client_unstarted() -> Self {
        Self::new_unstarted()
    }

    #[inline]
    const fn has_flag(&self, bit: u16) -> bool {
        (self.flags & bit) != 0
    }

    #[inline]
    const fn set_flag(&mut self, bit: u16, val: bool) {
        if val {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }

    fn set_sni_str(&mut self, host: Option<&str>) {
        self.sni_head.zeroize();
        if self.role == Role::Server {
            self.role_secret_or_sni_tail.zeroize();
        }

        self.sni_blake3_128 = [0u8; 16];
        self.sni_len = 0;
        let Some(h) = host else {
            return;
        };

        if h.is_empty() || h.len() > 253 {
            return;
        }

        #[allow(clippy::cast_possible_truncation)]
        {
            self.sni_len = h.len() as u8;
        }

        self.sni_blake3_128 = canonical_sni_blake3_128::<C>(h);
        let hb = h.as_bytes();
        let head_n = hb.len().min(INLINE_SNI_HEAD_CAP);
        if let (Some(dst), Some(src)) = (self.sni_head.get_mut(..head_n), hb.get(..head_n)) {
            dst.copy_from_slice(src);
        }

        if self.role == Role::Server && hb.len() > INLINE_SNI_HEAD_CAP {
            let tail_n = (hb.len() - INLINE_SNI_HEAD_CAP).min(MAX_HASH_LEN);
            if let (Some(dst), Some(src)) = (
                self.role_secret_or_sni_tail
                    .expose_secret_mut()
                    .get_mut(..tail_n),
                hb.get(INLINE_SNI_HEAD_CAP..INLINE_SNI_HEAD_CAP + tail_n),
            ) {
                dst.copy_from_slice(src);
            }
        }
    }

    fn reconstruct_sni(&self) -> Option<DnsName> {
        if self.sni_len == 0 {
            return None;
        }

        let total = usize::from(self.sni_len);
        let mut s = InlineStr::<253>::new();
        let head_n = total.min(INLINE_SNI_HEAD_CAP);
        let head_s = core::str::from_utf8(self.sni_head.get(..head_n).unwrap_or(&[])).ok()?;
        s.try_push_str(head_s).ok()?;

        if self.role == Role::Server && total > INLINE_SNI_HEAD_CAP {
            let tail_n = (total - INLINE_SNI_HEAD_CAP).min(MAX_HASH_LEN);
            let tail_b = self
                .role_secret_or_sni_tail
                .expose_secret()
                .get(..tail_n)
                .unwrap_or(&[]);
            let tail_s = core::str::from_utf8(tail_b).ok()?;
            s.try_push_str(tail_s).ok()?;
        }

        DnsName::parse(s.as_str()).ok()
    }

    fn set_alpn_str(&mut self, proto: Option<&str>) {
        self.alpn_buf.zeroize();
        self.alpn_len = 0;
        if let Some(p) = proto
            && !p.is_empty()
            && p.len() <= INLINE_ALPN_CAP
        {
            if let Some(dst) = self.alpn_buf.get_mut(..p.len()) {
                dst.copy_from_slice(p.as_bytes());
            }

            #[allow(clippy::cast_possible_truncation)]
            {
                self.alpn_len = p.len() as u8;
            }
        }
    }

    fn reconstruct_alpn(&self) -> Option<InlineStr<MAX_ALPN_LEN>> {
        if self.alpn_len == 0 {
            return None;
        }

        let b = self.alpn_buf.get(..usize::from(self.alpn_len))?;
        let ps = core::str::from_utf8(b).ok()?;
        let mut out = InlineStr::<MAX_ALPN_LEN>::new();
        out.try_push_str(ps).ok()?;
        Some(out)
    }

    /// Returns `true` if `candidate_host` matches the SNI negotiated on this connection
    /// (case-insensitive exact match up to 253 bytes via inline bytes + 128-bit BLAKE3 digest).
    #[must_use]
    pub fn sni_matches_host(&self, candidate_host: &str) -> bool {
        if self.sni_len == 0 || candidate_host.len() != usize::from(self.sni_len) {
            return false;
        }

        let inline_cap = if self.role == Role::Server {
            INLINE_SNI_HEAD_CAP + MAX_HASH_LEN
        } else {
            INLINE_SNI_HEAD_CAP
        };

        if candidate_host.len() <= inline_cap
            && let Some(sni) = self.reconstruct_sni()
        {
            return sni.as_str().eq_ignore_ascii_case(candidate_host);
        }

        canonical_sni_blake3_128::<C>(candidate_host) == self.sni_blake3_128
    }

    #[must_use]
    #[inline]
    pub const fn has_negotiated_sni(&self) -> bool {
        self.sni_len > 0
    }

    #[must_use]
    #[inline]
    pub const fn selected_identity_index(&self) -> u16 {
        self.selected_identity_idx
    }

    #[inline]
    const fn client_cache_key(&self, port: u16) -> Option<SessionCacheKey> {
        if !matches!(self.role, Role::Client) {
            return None;
        }

        let host_len = if self.sni_len > 0 {
            self.sni_len
        } else {
            self.sni_head[0]
        };

        if host_len == 0 {
            return None;
        }

        Some(SessionCacheKey::from_precomputed(
            self.sni_blake3_128,
            host_len,
            port,
        ))
    }

    fn clear_common(&mut self, hs: &mut TlsHandshakeScratchWith<C>, role: Role, phase: Phase) {
        self.read_cipher = None;
        self.write_cipher = None;
        self.read_app_secret.zeroize();
        self.write_app_secret.zeroize();
        self.role_secret_or_sni_tail.zeroize();
        self.sni_blake3_128 = [0u8; 16];
        self.sni_head = [0u8; INLINE_SNI_HEAD_CAP];
        self.alpn_buf = [0u8; INLINE_ALPN_CAP];
        self.post_hs_hdr = [0u8; 4];
        self.post_hs_rem = 0;
        self.flags = 0;
        self.selected_identity_idx = 0;
        self.peer_sig_scheme = None;
        self.suite = None;
        self.group = None;
        self.pending_alert = None;
        self.role = role;
        self.phase = phase;
        self.pending_ku = PendingKeyUpdate::None;
        self.post_hs_stage = PostHsStage::Idle;
        self.post_hs_len = 0;
        self.consecutive_control_records = 0;
        self.sni_len = 0;
        self.alpn_len = 0;
        hs.zeroize();
    }

    /// Resets this [`TlsConn`] + [`TlsHandshakeScratch`] for a new client handshake and emits `ClientHello`.
    pub fn reset_client(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        self.reset_client_at(hs, cfg, server_name, UnixTimestamp::from_secs(0), rng)
    }

    /// Resets this [`TlsConn`] + [`TlsHandshakeScratch`] at explicit timestamp `now` (used to pop
    /// an unexpired single-use [`CachedSessionTicket`] and compute `obfuscated_ticket_age`) and
    /// emits `ClientHello`.
    pub fn reset_client_at(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        self.clear_common(hs, Role::Client, Phase::ClientStart);
        hs.kex_policy = cfg.kex;
        hs.cipher_policy = cfg.ciphers;
        hs.expected_server_name = Some(*server_name);
        hs.client_enable_psk = cfg.enable_psk;
        hs.client_request_ocsp = cfg.request_ocsp_staple
            || matches!(cfg.revocation, RevocationPolicy::RequireValidOcspStaple);

        for &alg in cfg.cert_compression {
            if !hs.local_cert_comp_algs.as_slice().contains(&alg) {
                let _ = hs.local_cert_comp_algs.try_push(alg);
            }
        }

        for &s in cfg.sig_algs {
            if s.allowed_in_cert_verify() {
                let _ = hs.client_sig_algs.try_push(s);
            }
        }

        if hs.client_sig_algs.is_empty() {
            return Err(TlsError::Alert(AlertDescription::HandshakeFailure));
        }

        if let Some(csigs) = cfg.cert_sig_algs {
            hs.client_emit_cert_sig_algs = !csigs.is_empty();
            for &s in csigs {
                let _ = hs.client_cert_sig_algs.try_push(s);
            }
        }

        for &p in cfg.alpn.as_slice() {
            let mut s = InlineStr::<MAX_ALPN_LEN>::new();
            if s.try_push_str(p).is_ok() {
                let _ = hs.offered_alpn.try_push(s);
            }
        }

        let cache_key =
            SessionCacheKey::from_server_name_with::<C>(server_name, cfg.session_cache_port);
        if let Some(host) = server_name.sni_hostname() {
            let mut s = InlineStr::<253>::new();
            if s.try_push_str(host).is_ok() {
                hs.sni_full = Some(s);
            }

            self.set_sni_str(Some(host));
        } else {
            self.sni_blake3_128 = cache_key.host_tag();
            self.sni_head[0] = cache_key.host_len();
        }

        if cfg.enable_psk
            && let Some(cache) = cfg.session_cache
            && let Some(ticket) = cache.take_valid_ticket(&cache_key, now, cfg.ciphers)
        {
            let early = derive_early_secret_with::<C>(ticket.suite, Some(ticket.psk.as_bytes()));
            let binder_key = derive_resumption_binder_key_with::<C>(ticket.suite, &early);
            hs.offered_psk = Some(OfferedPsk {
                ticket,
                binder_key,
                now,
            });
        }

        rng.fill_bytes(&mut hs.client_random);
        rng.fill_bytes(&mut hs.legacy_session_id);
        hs.legacy_session_id_len = 32;

        let primary = cfg.kex.primary_group();
        self.emit_client_hello(hs, primary, None, rng)?;
        self.phase = Phase::ClientWaitServerHello;
        Ok(())
    }

    /// Resets this [`TlsConn`] + [`TlsHandshakeScratch`] for a new server handshake awaiting `ClientHello`.
    pub fn reset_server(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        cfg: &ServerConfigWith<'_, C>,
    ) {
        self.clear_common(hs, Role::Server, Phase::ServerWaitClientHello);
        hs.kex_policy = cfg.kex;
        hs.cipher_policy = cfg.ciphers;

        for &p in cfg.alpn.as_slice() {
            let mut s = InlineStr::<MAX_ALPN_LEN>::new();
            if s.try_push_str(p).is_ok() {
                let _ = hs.offered_alpn.try_push(s);
            }
        }

        hs.server_require_alpn = cfg.require_alpn_match;
        hs.client_auth_requested = cfg.client_trust_store.is_some();
        if cfg.client_trust_store.is_some() {
            for &alg in cfg.cert_compression {
                if !hs.local_cert_comp_algs.as_slice().contains(&alg) {
                    let _ = hs.local_cert_comp_algs.try_push(alg);
                }
            }
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_connected(&self) -> bool {
        matches!(self.phase, Phase::Connected)
    }

    #[must_use]
    #[inline]
    pub const fn is_peer_closed(&self) -> bool {
        self.has_flag(FLAG_PEER_CLOSED)
    }

    #[must_use]
    #[inline]
    pub const fn is_local_closed(&self) -> bool {
        self.has_flag(FLAG_LOCAL_CLOSED)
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
            alpn: self.reconstruct_alpn(),
            sni: self.reconstruct_sni(),
            used_hello_retry: self.has_flag(FLAG_GOT_HRR),
            peer_authenticated: self.has_flag(FLAG_PEER_AUTHENTICATED),
            resumed: self.has_flag(FLAG_RESUMED),
            ocsp_stapled_verified: self.has_flag(FLAG_OCSP_STAPLED_VERIFIED),
        })
    }

    /// Feeds incoming raw TCP wire bytes into the client handshake state machine.
    ///
    /// Stops at the exact TLS record boundary where `is_connected()` becomes `true`, returning
    /// Returns `true` when the client handshake has verified the peer's `CertificateVerify` and
    /// `Finished` messages and is waiting for an out-of-band `TrustPolicy::System` evaluation
    /// before emitting client `Finished` and transitioning to [`Self::is_connected`].
    #[must_use]
    #[inline]
    pub const fn needs_system_trust_verify(&self) -> bool {
        matches!(self.phase, Phase::ClientWaitSystemTrust)
    }

    /// Completes a pending `TrustPolicy::System` certificate verification step.
    ///
    /// On `Ok(())`, marks the peer authenticated, derives application traffic keys, emits client
    /// `Finished`, and transitions to [`Self::is_connected`]. On `Err(err)`, queues the matching
    /// encrypted fatal TLS alert into `hs.pending_tx()`, marks the connection failed, and returns
    /// `Err(TlsError::X509(err))`.
    pub fn complete_system_trust_verify(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        result: Result<(), X509Error>,
        cfg: &ClientConfig<'_>,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        if self.phase != Phase::ClientWaitSystemTrust {
            return Err(TlsError::Internal);
        }

        hs.clear_pending_system_certs();

        if let Err(err) = result {
            let alert = x509_error_to_alert(err);
            let _ = self.queue_fatal_alert_hs(hs, alert);
            return Err(TlsError::X509(err));
        }

        self.set_flag(FLAG_PEER_AUTHENTICATED, true);
        self.client_finish_after_trust(hs, cfg, rng)
    }

    /// Feeds incoming raw TCP wire bytes into the client handshake state machine.
    ///
    /// Stops at the exact TLS record boundary where `is_connected()` or
    /// `needs_system_trust_verify()` becomes `true`, returning the number of bytes consumed so
    /// any coalesced post-handshake records can be processed by [`Self::open_connected_record`]
    /// or [`Self::feed_connected`] after releasing `hs`.
    pub fn feed_client(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        wire_in: &[u8],
        cfg: &ClientConfig<'_>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<usize, TlsError> {
        invariant!(self.role == Role::Client);
        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }

        if self.needs_system_trust_verify() {
            return Err(TlsError::UnsupportedSystemTrust);
        }

        let Some(server_name) = hs.expected_server_name else {
            return Err(TlsError::HandshakeNotComplete);
        };

        let mut consumed = 0usize;
        while !self.is_connected() && !self.needs_system_trust_verify() {
            let step = hs.fill_next_record(wire_in.get(consumed..).unwrap_or(&[]));
            consumed += step;
            let progressed = self.step_one_client_record(hs, cfg, &server_name, now, rng)?;
            if !progressed {
                break;
            }
        }

        Ok(consumed)
    }

    /// Feeds incoming raw TCP wire bytes into the server handshake state machine.
    ///
    /// Stops at the exact TLS record boundary where `is_connected()` becomes `true`, returning
    /// the number of bytes consumed so any coalesced post-handshake `ApplicationData` bytes can
    /// be processed in steady state after releasing `hs`.
    pub fn feed_server(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        wire_in: &[u8],
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<usize, TlsError> {
        invariant!(self.role == Role::Server);
        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }

        let mut consumed = 0usize;
        while !self.is_connected() {
            let step = hs.fill_next_record(wire_in.get(consumed..).unwrap_or(&[]));
            consumed += step;
            let progressed = self.step_one_server_record(hs, cfg, now, rng)?;
            if !progressed {
                break;
            }
        }

        Ok(consumed)
    }

    // -------------------------------------------------------------------------
    // Zero-Scratch Steady-State Connected APIs
    // -------------------------------------------------------------------------

    /// Returns `true` when an outbound control record (`KeyUpdate` or `Alert`) awaits transmission.
    #[must_use]
    #[inline]
    pub const fn has_pending_control_tx(&self) -> bool {
        !matches!(self.pending_ku, PendingKeyUpdate::None) || self.pending_alert.is_some()
    }

    /// Seals one pending outbound control record (`KeyUpdate` or `Alert`) into `dst`, returning
    /// wire bytes written (`0` if none pending).
    pub fn seal_pending_control(&mut self, dst: &mut [u8]) -> Result<usize, TlsError> {
        if self.pending_ku != PendingKeyUpdate::None
            && self.is_connected()
            && !self.is_local_closed()
        {
            let req = matches!(self.pending_ku, PendingKeyUpdate::SendWithReq);
            let msg = [HandshakeType::KeyUpdate as u8, 0, 0, 1, u8::from(req)];
            let Some(cipher) = self.write_cipher.as_mut() else {
                return Err(TlsError::Internal);
            };

            let n = cipher
                .seal_record(ContentType::Handshake, &msg, dst)
                .map_err(|e| match e {
                    RecordError::BufferTooSmall => TlsError::BufferFull,
                    other => TlsError::Record(other),
                })?;

            self.pending_ku = PendingKeyUpdate::None;
            if req {
                self.set_flag(FLAG_REQUESTED_PEER_KU, true);
            }

            self.rotate_write_key()?;
            return Ok(n);
        }

        if let Some((level, desc)) = self.pending_alert {
            let alert = [level as u8, desc as u8];
            if let Some(cipher) = self.write_cipher.as_mut() {
                let n = cipher
                    .seal_record(ContentType::Alert, &alert, dst)
                    .map_err(|e| match e {
                        RecordError::BufferTooSmall => TlsError::BufferFull,
                        other => TlsError::Record(other),
                    })?;

                self.pending_alert = None;
                return Ok(n);
            }

            if dst.len() < RECORD_HEADER_LEN + 2 {
                return Err(TlsError::BufferFull);
            }

            let [v0, v1] = LEGACY_VERSION_TLS12.to_be_bytes();
            let raw = [ContentType::Alert as u8, v0, v1, 0, 2, alert[0], alert[1]];
            if let Some(out) = dst.get_mut(..7) {
                out.copy_from_slice(&raw);
            }

            self.pending_alert = None;
            return Ok(7);
        }

        Ok(0)
    }

    /// Encrypts `plaintext_len` bytes already placed at `buf[5..5 + plaintext_len]` in-place
    /// into a single TLS 1.3 `ApplicationData` record, returning total wire bytes (`5 + plaintext_len + 17`).
    ///
    /// Caller must flush [`Self::has_pending_control_tx`] via [`Self::seal_pending_control`] first.
    pub fn seal_app_data_in_place(
        &mut self,
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, TlsError> {
        if self.phase == Phase::Failed || self.is_local_closed() {
            return Err(TlsError::Closed);
        }

        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }

        if self
            .write_cipher
            .as_ref()
            .is_some_and(RecordCipherWith::<C>::needs_key_update)
            && self.pending_ku == PendingKeyUpdate::None
        {
            self.pending_ku = PendingKeyUpdate::SendNoReq;
        }

        if self.has_pending_control_tx() {
            return Err(TlsError::BufferFull);
        }

        let Some(cipher) = self.write_cipher.as_mut() else {
            return Err(TlsError::Internal);
        };

        cipher
            .seal_in_place(ContentType::ApplicationData, buf, plaintext_len)
            .map_err(|e| match e {
                RecordError::BufferTooSmall => TlsError::BufferFull,
                other => TlsError::Record(other),
            })
    }

    /// Seals as much of `plaintext` as fits into `dst` (flushing any pending `KeyUpdate` first),
    /// returning `(plaintext_bytes_consumed, wire_bytes_written)`.
    pub fn seal_app_data(
        &mut self,
        plaintext: &[u8],
        dst: &mut [u8],
    ) -> Result<(usize, usize), TlsError> {
        if self.phase == Phase::Failed || self.is_local_closed() {
            return Err(TlsError::Closed);
        }

        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }

        if self
            .write_cipher
            .as_ref()
            .is_some_and(RecordCipherWith::<C>::needs_key_update)
            && self.pending_ku == PendingKeyUpdate::None
        {
            self.pending_ku = PendingKeyUpdate::SendNoReq;
        }

        let mut wire_written = 0usize;
        while self.has_pending_control_tx() {
            let Some(rem_dst) = dst.get_mut(wire_written..) else {
                break;
            };

            match self.seal_pending_control(rem_dst) {
                Ok(n) => wire_written += n,
                Err(TlsError::BufferFull) if wire_written > 0 => return Ok((0, wire_written)),
                Err(e) => return Err(e),
            }
        }

        let mut pt_consumed = 0usize;
        let overhead = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN;
        while pt_consumed < plaintext.len() {
            let space = dst.len().saturating_sub(wire_written);
            if space <= overhead {
                break;
            }

            let take = (plaintext.len() - pt_consumed)
                .min(space - overhead)
                .min(MAX_PLAINTEXT_LEN);
            let (Some(src), Some(out_slice)) = (
                plaintext.get(pt_consumed..pt_consumed + take),
                dst.get_mut(wire_written..wire_written + overhead + take),
            ) else {
                break;
            };

            if let Some(pt_dst) = out_slice.get_mut(RECORD_HEADER_LEN..RECORD_HEADER_LEN + take) {
                pt_dst.copy_from_slice(src);
            }

            let rec_wire = self.seal_app_data_in_place(out_slice, take)?;
            pt_consumed += take;
            wire_written += rec_wire;

            if self
                .write_cipher
                .as_ref()
                .is_some_and(RecordCipherWith::<C>::needs_key_update)
            {
                self.pending_ku = PendingKeyUpdate::SendNoReq;
                break;
            }
        }

        Ok((pt_consumed, wire_written))
    }

    /// Schedules an RFC 8446 §4.6.3 `KeyUpdate` control record to be emitted on the next TX flush.
    pub fn initiate_key_update(&mut self, request_peer_update: bool) -> Result<(), TlsError> {
        if self.phase == Phase::Failed || self.is_local_closed() {
            return Err(TlsError::Closed);
        }

        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }

        self.pending_ku = if request_peer_update || self.pending_ku == PendingKeyUpdate::SendWithReq
        {
            PendingKeyUpdate::SendWithReq
        } else {
            PendingKeyUpdate::SendNoReq
        };

        Ok(())
    }

    /// Schedules an encrypted TLS `close_notify` alert for clean shutdown.
    pub fn queue_close_notify(&mut self) -> Result<(), TlsError> {
        if self.is_local_closed() {
            return Ok(());
        }

        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }

        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }

        self.set_flag(FLAG_LOCAL_CLOSED, true);
        self.pending_alert = Some((AlertLevel::Warning, AlertDescription::CloseNotify));
        Ok(())
    }

    /// Inspects `wire` for the next encrypted TLS 1.3 record header on an established connection.
    ///
    /// Returns `Ok(Some(5 + rec_len))` when a complete record is present in `wire`, `Ok(None)` if
    /// more bytes are needed, or queues a fatal alert on invalid outer header framing.
    pub fn next_connected_record_len(&mut self, wire: &[u8]) -> Result<Option<usize>, TlsError> {
        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }

        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }

        if self.is_peer_closed() && !wire.is_empty() {
            return Err(self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage));
        }

        let Some(&[ct_raw, v0, v1, l0, l1]) = wire.first_chunk::<RECORD_HEADER_LEN>() else {
            return Ok(None);
        };

        let Some(outer_ct) = ContentType::from_u8(ct_raw) else {
            return Err(self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage));
        };

        let rec_len = usize::from(u16::from_be_bytes([l0, l1]));
        if rec_len > MAX_CIPHERTEXT_LEN {
            return Err(self.queue_fatal_alert_connected(AlertDescription::RecordOverflow));
        }

        if u16::from_be_bytes([v0, v1]) != LEGACY_VERSION_TLS12 {
            return Err(self.queue_fatal_alert_connected(AlertDescription::ProtocolVersion));
        }

        if outer_ct != ContentType::ApplicationData {
            return Err(self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage));
        }

        let total = RECORD_HEADER_LEN + rec_len;
        if wire.len() < total {
            return Ok(None);
        }

        Ok(Some(total))
    }

    /// Decrypts and dispatches a single complete TLS 1.3 record `record_wire[..5 + rec_len]`
    /// **in-place** with zero scratch buffers and zero plaintext copies.
    pub fn open_connected_record<'b>(
        &mut self,
        record_wire: &'b mut [u8],
    ) -> Result<ConnectedRecord<'b>, TlsError> {
        self.open_connected_record_with_cache(record_wire, None)
    }

    /// Decrypts and dispatches a single complete TLS 1.3 record `record_wire[..5 + rec_len]`
    /// in-place, depositing any post-handshake `NewSessionTicket` messages into `cache_ctx`.
    pub fn open_connected_record_with_cache<'b>(
        &mut self,
        record_wire: &'b mut [u8],
        cache_ctx: Option<(&dyn SessionTicketStore, UnixTimestamp, u16)>,
    ) -> Result<ConnectedRecord<'b>, TlsError> {
        let Some(total) = self.next_connected_record_len(record_wire)? else {
            return Err(TlsError::BufferFull);
        };

        if record_wire.len() != total {
            return Err(TlsError::Internal);
        }

        let Some(hdr_arr) = record_wire.first_chunk::<RECORD_HEADER_LEN>().copied() else {
            return Err(TlsError::Internal);
        };

        let Some(cipher) = self.read_cipher.as_mut() else {
            return Err(TlsError::Internal);
        };

        let Some(payload_mut) = record_wire.get_mut(RECORD_HEADER_LEN..total) else {
            return Err(TlsError::Internal);
        };

        let (inner_ct, pt_len) = match cipher.open_record_in_place(&hdr_arr, payload_mut) {
            Ok(v) => v,
            Err(RecordError::RecordOverflow) => {
                return Err(self.queue_fatal_alert_connected(AlertDescription::RecordOverflow));
            }
            Err(RecordError::InvalidInnerContentType | RecordError::UnexpectedZeroLength) => {
                return Err(self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage));
            }
            Err(_) => {
                return Err(self.queue_fatal_alert_connected(AlertDescription::BadRecordMac));
            }
        };

        if !self.has_flag(FLAG_REQUESTED_PEER_KU)
            && !self.is_local_closed()
            && self
                .read_cipher
                .as_ref()
                .is_some_and(RecordCipherWith::<C>::needs_key_update)
        {
            let _ = self.initiate_key_update(true);
        }

        match inner_ct {
            ContentType::ApplicationData => {
                if self.post_hs_stage != PostHsStage::Idle {
                    return Err(
                        self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage)
                    );
                }

                if pt_len == 0 {
                    self.note_control_record_connected()?;
                    return Ok(ConnectedRecord::Control);
                }

                self.consecutive_control_records = 0;
                let pt = record_wire
                    .get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + pt_len)
                    .ok_or(TlsError::Internal)?;
                Ok(ConnectedRecord::AppData(pt))
            }
            ContentType::Alert => {
                if self.post_hs_stage != PostHsStage::Idle {
                    return Err(
                        self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage)
                    );
                }

                let alert_bytes = record_wire
                    .get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + pt_len)
                    .ok_or(TlsError::Internal)?;
                self.handle_connected_alert(alert_bytes)
            }
            ContentType::Handshake => {
                let hs_bytes = record_wire
                    .get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + pt_len)
                    .ok_or(TlsError::Internal)?;
                self.handle_connected_post_handshake(hs_bytes, cache_ctx)?;
                Ok(ConnectedRecord::Control)
            }
            ContentType::ChangeCipherSpec => {
                Err(self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage))
            }
        }
    }

    /// Feeds incoming encrypted wire bytes using a pooled [`TlsRxScratch`] and steps in-place decryption.
    pub fn feed_connected(
        &mut self,
        rx: &mut TlsRxScratch,
        wire_in: &[u8],
    ) -> Result<usize, TlsError> {
        self.feed_connected_with_cache(rx, wire_in, None)
    }

    /// Feeds incoming encrypted wire bytes using `rx`, caching any post-handshake `NewSessionTicket`s
    /// into `cache_ctx`.
    pub fn feed_connected_with_cache(
        &mut self,
        rx: &mut TlsRxScratch,
        wire_in: &[u8],
        cache_ctx: Option<(&dyn SessionTicketStore, UnixTimestamp, u16)>,
    ) -> Result<usize, TlsError> {
        if self.phase == Phase::Failed {
            return Err(TlsError::Closed);
        }

        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }

        if self.is_peer_closed() && !wire_in.is_empty() {
            return Err(self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage));
        }

        let consumed = rx.append_wire(wire_in);
        self.step_connected_rx_with_cache(rx, cache_ctx)?;
        Ok(consumed)
    }

    /// Decrypts buffered records inside `rx` until either decrypted `ApplicationData` is ready to
    /// read in `rx.pending_plaintext()` or more wire bytes are required.
    pub fn step_connected_rx(&mut self, rx: &mut TlsRxScratch) -> Result<(), TlsError> {
        self.step_connected_rx_with_cache(rx, None)
    }

    /// Decrypts buffered records inside `rx`, caching any post-handshake `NewSessionTicket`s into `cache_ctx`.
    pub fn step_connected_rx_with_cache(
        &mut self,
        rx: &mut TlsRxScratch,
        cache_ctx: Option<(&dyn SessionTicketStore, UnixTimestamp, u16)>,
    ) -> Result<(), TlsError> {
        if self.phase == Phase::Failed {
            rx.clear();
            return Err(TlsError::Closed);
        }

        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }

        while rx.pending_plaintext().is_empty() && rx.has_pending_wire() {
            let wire_slice = rx.buf.as_slice().get(rx.wire_pos..).unwrap_or(&[]);
            let total = match self.next_connected_record_len(wire_slice) {
                Ok(Some(total)) => total,
                Ok(None) => break,
                Err(e) => {
                    if self.phase == Phase::Failed {
                        rx.clear();
                    }

                    return Err(e);
                }
            };

            let start = rx.wire_pos;
            let end = start + total;
            let Some(rec_mut) = rx.buf.as_mut_slice().get_mut(start..end) else {
                return Err(TlsError::Internal);
            };

            let opened = match self.open_connected_record_with_cache(rec_mut, cache_ctx) {
                Ok(opened) => opened,
                Err(e) => {
                    if self.phase == Phase::Failed {
                        rx.clear();
                    }

                    return Err(e);
                }
            };

            match opened {
                ConnectedRecord::AppData(pt) => {
                    let pt_len = pt.len();
                    rx.pt_pos = start + RECORD_HEADER_LEN;
                    rx.pt_end = rx.pt_pos + pt_len;
                    rx.wire_pos = end;
                    break;
                }
                ConnectedRecord::Control => {
                    rx.wire_pos = end;
                    if rx.wire_pos >= rx.buf.len() {
                        rx.wire_pos = 0;
                        rx.buf.clear();
                    }
                }
                ConnectedRecord::CloseNotify => {
                    rx.wire_pos = end;
                    if rx.has_pending_wire() {
                        let err =
                            self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage);
                        rx.clear();
                        return Err(err);
                    }

                    rx.wire_pos = 0;
                    rx.buf.clear();
                    return Ok(());
                }
            }
        }

        Ok(())
    }

    /// Copies up to `dst.len()` decrypted application bytes out of `rx`, automatically decrypting
    /// subsequent buffered records in `rx` as needed.
    pub fn read_app_data(
        &mut self,
        rx: &mut TlsRxScratch,
        dst: &mut [u8],
    ) -> Result<usize, TlsError> {
        self.read_app_data_with_cache(rx, dst, None)
    }

    /// Copies up to `dst.len()` decrypted application bytes out of `rx`, caching any post-handshake
    /// `NewSessionTicket`s into `cache_ctx`.
    pub fn read_app_data_with_cache(
        &mut self,
        rx: &mut TlsRxScratch,
        dst: &mut [u8],
        cache_ctx: Option<(&dyn SessionTicketStore, UnixTimestamp, u16)>,
    ) -> Result<usize, TlsError> {
        if self.phase == Phase::Failed {
            rx.clear();
            return Err(TlsError::Closed);
        }

        if !self.is_connected() {
            return Err(TlsError::HandshakeNotComplete);
        }

        if dst.is_empty() {
            return Ok(0);
        }

        self.step_connected_rx_with_cache(rx, cache_ctx)?;
        let avail = rx.pending_plaintext();
        let n = avail.len().min(dst.len());

        if n > 0
            && let (Some(src), Some(out)) = (avail.get(..n), dst.get_mut(..n))
        {
            out.copy_from_slice(src);
            rx.consume_plaintext(n);
        }

        Ok(n)
    }

    // -------------------------------------------------------------------------
    // Post-Handshake Control Helpers (8-byte state, zero `hs_buf` allocation)
    // -------------------------------------------------------------------------

    const fn note_control_record_connected(&mut self) -> Result<(), TlsError> {
        self.consecutive_control_records = self.consecutive_control_records.saturating_add(1);
        if self.consecutive_control_records > MAX_CONSECUTIVE_CONTROL_RECORDS {
            return Err(self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage));
        }

        Ok(())
    }

    const fn queue_fatal_alert_connected(&mut self, desc: AlertDescription) -> TlsError {
        self.phase = Phase::Failed;
        self.pending_alert = Some((AlertLevel::Fatal, desc));
        TlsError::Alert(desc)
    }

    fn handle_connected_alert(
        &mut self,
        alert_bytes: &[u8],
    ) -> Result<ConnectedRecord<'static>, TlsError> {
        let Some(&[level_raw, desc_raw]) = alert_bytes.first_chunk::<2>() else {
            return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
        };

        if alert_bytes.len() != 2 {
            return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
        }

        let Some(level) = AlertLevel::from_u8(level_raw) else {
            return Err(self.queue_fatal_alert_connected(AlertDescription::IllegalParameter));
        };

        if desc_raw == AlertDescription::CloseNotify as u8 {
            self.set_flag(FLAG_PEER_CLOSED, true);
            return Ok(ConnectedRecord::CloseNotify);
        }

        if desc_raw == AlertDescription::UserCanceled as u8 && level == AlertLevel::Warning {
            self.note_control_record_connected()?;
            return Ok(ConnectedRecord::Control);
        }

        let desc = AlertDescription::from_u8(desc_raw).unwrap_or(AlertDescription::InternalError);
        self.phase = Phase::Failed;
        Err(TlsError::PeerAlert(desc))
    }

    #[allow(clippy::too_many_lines)]
    fn handle_connected_post_handshake(
        &mut self,
        mut slice: &[u8],
        cache_ctx: Option<(&dyn SessionTicketStore, UnixTimestamp, u16)>,
    ) -> Result<(), TlsError> {
        while !slice.is_empty() {
            match self.post_hs_stage {
                PostHsStage::Idle => {
                    if let Some(&[ht_raw, b0, b1, b2]) = slice.first_chunk::<4>() {
                        let body_len = ((b0 as usize) << 16) | ((b1 as usize) << 8) | (b2 as usize);
                        if 4usize.saturating_add(body_len) > MAX_HANDSHAKE_MSG_LEN {
                            return Err(
                                self.queue_fatal_alert_connected(AlertDescription::DecodeError)
                            );
                        }

                        let Some(ht) = HandshakeType::from_u8(ht_raw) else {
                            return Err(self
                                .queue_fatal_alert_connected(AlertDescription::UnexpectedMessage));
                        };

                        match ht {
                            HandshakeType::KeyUpdate => {
                                if body_len != 1 {
                                    return Err(self.queue_fatal_alert_connected(
                                        AlertDescription::DecodeError,
                                    ));
                                }

                                if slice.len() >= 5 {
                                    // RFC 8446 §5.1: key change must end on record boundary.
                                    if slice.len() != 5 {
                                        return Err(self.queue_fatal_alert_connected(
                                            AlertDescription::UnexpectedMessage,
                                        ));
                                    }

                                    self.note_control_record_connected()?;
                                    self.on_key_update_connected(slice.get(4..5).unwrap_or(&[]))?;
                                    return Ok(());
                                }

                                self.post_hs_stage = PostHsStage::KeyUpdateBody;
                                self.post_hs_rem = 1;
                                return Ok(());
                            }
                            HandshakeType::NewSessionTicket if self.role == Role::Client => {
                                self.note_control_record_connected()?;
                                if slice.len() >= 4 + body_len {
                                    let body = slice.get(4..4 + body_len).unwrap_or(&[]);
                                    self.validate_new_session_ticket_connected(body, cache_ctx)?;
                                    slice = slice.get(4 + body_len..).unwrap_or(&[]);
                                } else {
                                    let avail_body = slice.len() - 4;
                                    #[allow(clippy::cast_possible_truncation)]
                                    {
                                        self.post_hs_rem = (body_len - avail_body) as u16;
                                    }

                                    self.post_hs_stage = PostHsStage::SkipNstBody;
                                    return Ok(());
                                }
                            }
                            _ => {
                                return Err(self.queue_fatal_alert_connected(
                                    AlertDescription::UnexpectedMessage,
                                ));
                            }
                        }
                    } else {
                        if let Some(dst) = self.post_hs_hdr.get_mut(..slice.len()) {
                            dst.copy_from_slice(slice);
                        }

                        #[allow(clippy::cast_possible_truncation)]
                        {
                            self.post_hs_len = slice.len() as u8;
                        }

                        self.post_hs_stage = PostHsStage::Header;
                        return Ok(());
                    }
                }
                PostHsStage::Header => {
                    let cur = usize::from(self.post_hs_len);
                    let need = (4 - cur).min(slice.len());
                    if let (Some(dst), Some(src)) =
                        (self.post_hs_hdr.get_mut(cur..cur + need), slice.get(..need))
                    {
                        dst.copy_from_slice(src);
                    }

                    #[allow(clippy::cast_possible_truncation)]
                    {
                        self.post_hs_len = (cur + need) as u8;
                    }

                    slice = slice.get(need..).unwrap_or(&[]);
                    if self.post_hs_len < 4 {
                        return Ok(());
                    }

                    let [ht_raw, b0, b1, b2] = self.post_hs_hdr;
                    self.post_hs_len = 0;
                    let body_len = ((b0 as usize) << 16) | ((b1 as usize) << 8) | (b2 as usize);
                    if 4usize.saturating_add(body_len) > MAX_HANDSHAKE_MSG_LEN {
                        return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
                    }

                    match HandshakeType::from_u8(ht_raw) {
                        Some(HandshakeType::KeyUpdate) => {
                            if body_len != 1 {
                                return Err(
                                    self.queue_fatal_alert_connected(AlertDescription::DecodeError)
                                );
                            }

                            self.post_hs_stage = PostHsStage::KeyUpdateBody;
                            self.post_hs_rem = 1;
                        }
                        Some(HandshakeType::NewSessionTicket) if self.role == Role::Client => {
                            self.note_control_record_connected()?;
                            if body_len == 0 {
                                return Err(
                                    self.queue_fatal_alert_connected(AlertDescription::DecodeError)
                                );
                            }

                            #[allow(clippy::cast_possible_truncation)]
                            {
                                self.post_hs_rem = body_len as u16;
                            }

                            self.post_hs_stage = PostHsStage::SkipNstBody;
                        }
                        _ => {
                            return Err(self
                                .queue_fatal_alert_connected(AlertDescription::UnexpectedMessage));
                        }
                    }
                }
                PostHsStage::KeyUpdateBody => {
                    if slice.len() != 1 {
                        return Err(
                            self.queue_fatal_alert_connected(AlertDescription::UnexpectedMessage)
                        );
                    }

                    self.post_hs_stage = PostHsStage::Idle;
                    self.post_hs_rem = 0;
                    self.note_control_record_connected()?;
                    self.on_key_update_connected(slice)?;
                    return Ok(());
                }
                PostHsStage::SkipNstBody => {
                    let take = usize::from(self.post_hs_rem).min(slice.len());
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        self.post_hs_rem -= take as u16;
                    }

                    slice = slice.get(take..).unwrap_or(&[]);
                    if self.post_hs_rem == 0 {
                        self.post_hs_stage = PostHsStage::Idle;
                    }
                }
            }
        }

        Ok(())
    }

    fn validate_new_session_ticket_connected(
        &mut self,
        body: &[u8],
        cache_ctx: Option<(&dyn SessionTicketStore, UnixTimestamp, u16)>,
    ) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let Some(lifetime_b) = r.read_bytes(4).and_then(|b| b.first_chunk::<4>()) else {
            return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
        };

        let Some(age_add_b) = r.read_bytes(4).and_then(|b| b.first_chunk::<4>()) else {
            return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
        };

        let lifetime = u32::from_be_bytes(*lifetime_b);
        let age_add = u32::from_be_bytes(*age_add_b);
        let nonce = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert_connected(AlertDescription::DecodeError))?;
        let ticket = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert_connected(AlertDescription::DecodeError))?;
        if ticket.is_empty() {
            return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
        }

        let exts = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert_connected(AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
        }

        check_no_duplicate_extensions(exts)
            .map_err(|desc| self.queue_fatal_alert_connected(desc))?;
        let mut er = WireReader::new(exts);
        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert_connected(AlertDescription::DecodeError))?;
            let ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert_connected(AlertDescription::DecodeError))?;
            if et == ext::EARLY_DATA && ed.len() != 4 {
                return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
            }
        }

        if let Some((store, now, port)) = cache_ctx
            && lifetime > 0
            && ticket.len() <= MAX_SESSION_TICKET_LEN
            && self.has_flag(FLAG_HAS_RES_MASTER)
            && let (Some(suite), Some(key)) = (self.suite, self.client_cache_key(port))
        {
            let res_master = self
                .role_secret_or_sni_tail
                .expose_secret()
                .get(..suite.hash_len())
                .unwrap_or(&[]);
            if res_master.len() == suite.hash_len() {
                let mut ticket_vec = InlineVec::<u8, MAX_SESSION_TICKET_LEN>::new();
                if ticket_vec.try_extend_copied(ticket).is_ok() {
                    let psk = derive_psk_from_resumption_master_with::<C>(suite, res_master, nonce);
                    store.insert_ticket(
                        key,
                        CachedSessionTicket {
                            suite,
                            psk,
                            ticket: ticket_vec,
                            ticket_age_add: age_add,
                            received_at: now,
                            lifetime_secs: lifetime.min(MAX_TICKET_LIFETIME_SECS),
                        },
                    );
                }
            }
        }

        Ok(())
    }

    fn on_key_update_connected(&mut self, body: &[u8]) -> Result<(), TlsError> {
        if body.len() != 1 {
            return Err(self.queue_fatal_alert_connected(AlertDescription::DecodeError));
        }

        let req = body.first().copied().unwrap_or(255);
        if req > 1 {
            return Err(self.queue_fatal_alert_connected(AlertDescription::IllegalParameter));
        }

        self.rotate_read_key()?;
        if req == 1 && !self.is_local_closed() && self.pending_ku == PendingKeyUpdate::None {
            self.pending_ku = PendingKeyUpdate::SendNoReq;
        }

        Ok(())
    }

    fn rotate_read_key(&mut self) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let cur = HashSecret::from_slice(
            self.read_app_secret
                .expose_secret()
                .get(..suite.hash_len())
                .unwrap_or(&[]),
        );

        let next = next_traffic_secret_with::<C>(suite, &cur);
        let mat = TrafficKeyMaterial::derive_with::<C>(suite, &next);
        self.read_cipher = Some(RecordCipherWith::<C>::new(&mat));
        self.read_app_secret.zeroize();

        if let Some(dst) = self
            .read_app_secret
            .expose_secret_mut()
            .get_mut(..next.len())
        {
            dst.copy_from_slice(next.as_bytes());
        }

        self.set_flag(FLAG_REQUESTED_PEER_KU, false);
        Ok(())
    }

    fn rotate_write_key(&mut self) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let cur = HashSecret::from_slice(
            self.write_app_secret
                .expose_secret()
                .get(..suite.hash_len())
                .unwrap_or(&[]),
        );

        let next = next_traffic_secret_with::<C>(suite, &cur);
        let mat = TrafficKeyMaterial::derive_with::<C>(suite, &next);
        self.write_cipher = Some(RecordCipherWith::<C>::new(&mat));
        self.write_app_secret.zeroize();

        if let Some(dst) = self
            .write_app_secret
            .expose_secret_mut()
            .get_mut(..next.len())
        {
            dst.copy_from_slice(next.as_bytes());
        }

        Ok(())
    }

    fn install_app_secrets(&mut self, client_app: &HashSecret, server_app: &HashSecret) {
        self.read_app_secret.zeroize();
        self.write_app_secret.zeroize();
        let (rd, wr) = match self.role {
            Role::Client => (server_app, client_app),
            Role::Server => (client_app, server_app),
        };

        if let Some(dst) = self.read_app_secret.expose_secret_mut().get_mut(..rd.len()) {
            dst.copy_from_slice(rd.as_bytes());
        }

        if let Some(dst) = self
            .write_app_secret
            .expose_secret_mut()
            .get_mut(..wr.len())
        {
            dst.copy_from_slice(wr.as_bytes());
        }
    }

    // -------------------------------------------------------------------------
    // Handshake Record Framing & Alerts (operates on `TlsHandshakeScratch`)
    // -------------------------------------------------------------------------

    fn note_control_record_hs(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
    ) -> Result<(), TlsError> {
        self.consecutive_control_records = self.consecutive_control_records.saturating_add(1);
        if self.consecutive_control_records > MAX_CONSECUTIVE_CONTROL_RECORDS {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
        }

        Ok(())
    }

    fn seal_into_hs_tx(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        content_type: ContentType,
        plaintext: &[u8],
    ) -> Result<(), TlsError> {
        hs.compact_tx();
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
                .seal_record_into_vec(content_type, chunk, &mut hs.tx_wire)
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

    fn queue_fatal_alert_hs(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        desc: AlertDescription,
    ) -> TlsError {
        hs.clear_pending_system_certs();
        self.phase = Phase::Failed;
        let alert = [AlertLevel::Fatal as u8, desc as u8];
        if self.write_cipher.is_some() {
            let _ = self.seal_into_hs_tx(hs, ContentType::Alert, &alert);
        } else {
            let _ = hs.write_plaintext_record(ContentType::Alert, &alert);
        }

        TlsError::Alert(desc)
    }

    fn emit_middlebox_ccs(hs: &mut TlsHandshakeScratchWith<C>) -> Result<(), TlsError> {
        if !hs.sent_ccs {
            hs.sent_ccs = true;
            hs.write_plaintext_record(ContentType::ChangeCipherSpec, &[1u8])?;
        }

        Ok(())
    }

    fn handle_hs_rx_alert(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        len: usize,
    ) -> Result<(), TlsError> {
        if len != 2 {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        let start = hs.rx_wire_pos + RECORD_HEADER_LEN;
        let Some(&[level_raw, desc_raw]) = hs
            .rx_wire
            .as_slice()
            .get(start..start + 2)
            .and_then(|s| s.first_chunk::<2>())
        else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        };

        let Some(level) = AlertLevel::from_u8(level_raw) else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        };

        if desc_raw == AlertDescription::CloseNotify as u8 {
            if !hs.hs_buf.is_empty() {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
            }

            self.set_flag(FLAG_PEER_CLOSED, true);
            self.phase = Phase::Failed;
            return Err(TlsError::Closed);
        }

        if desc_raw == AlertDescription::UserCanceled as u8 && level == AlertLevel::Warning {
            return self.note_control_record_hs(hs);
        }

        let desc = AlertDescription::from_u8(desc_raw).unwrap_or(AlertDescription::InternalError);
        self.phase = Phase::Failed;
        Err(TlsError::PeerAlert(desc))
    }

    fn decrypt_next_hs_record_in_place(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
    ) -> Result<Option<(ContentType, usize, usize)>, TlsError> {
        if hs.rx_wire_unread() < RECORD_HEADER_LEN {
            return Ok(None);
        }

        let Some(hdr_arr) = hs
            .rx_wire_slice()
            .first_chunk::<RECORD_HEADER_LEN>()
            .copied()
        else {
            return Ok(None);
        };

        let [ct_raw, v0, v1, l0, l1] = hdr_arr;
        let Some(outer_ct) = ContentType::from_u8(ct_raw) else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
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
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::RecordOverflow));
        }

        let allow_v301 = !encrypted && self.phase == Phase::ServerWaitClientHello;
        if legacy_ver != LEGACY_VERSION_TLS12 && !(allow_v301 && legacy_ver == LEGACY_VERSION_TLS10)
        {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::ProtocolVersion));
        }

        let total_rec = RECORD_HEADER_LEN + rec_len;
        if hs.rx_wire_unread() < total_rec {
            return Ok(None);
        }

        if outer_ct == ContentType::ChangeCipherSpec {
            if self.is_connected()
                || self.phase == Phase::ServerWaitClientHello
                || rec_len != 1
                || hs.rx_wire_slice().get(RECORD_HEADER_LEN) != Some(&1)
                || !hs.hs_buf.is_empty()
            {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
            }

            return Ok(Some((ContentType::ChangeCipherSpec, 1, total_rec)));
        }

        if encrypted {
            if outer_ct != ContentType::ApplicationData {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
            }

            let start = hs.rx_wire_pos + RECORD_HEADER_LEN;
            let end = hs.rx_wire_pos + total_rec;
            let Some(cipher) = self.read_cipher.as_mut() else {
                return Err(TlsError::Internal);
            };

            let Some(payload_mut) = hs.rx_wire.as_mut_slice().get_mut(start..end) else {
                return Err(TlsError::Internal);
            };

            let (inner_ct, pt_len) = match cipher.open_record_in_place(&hdr_arr, payload_mut) {
                Ok(v) => v,
                Err(RecordError::RecordOverflow) => {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::RecordOverflow));
                }
                Err(RecordError::InvalidInnerContentType | RecordError::UnexpectedZeroLength) => {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
                }
                Err(_) => {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::BadRecordMac));
                }
            };

            Ok(Some((inner_ct, pt_len, total_rec)))
        } else {
            if outer_ct == ContentType::ApplicationData {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
            }

            if rec_len == 0 && matches!(outer_ct, ContentType::Handshake | ContentType::Alert) {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
            }

            Ok(Some((outer_ct, rec_len, total_rec)))
        }
    }

    // -------------------------------------------------------------------------
    // Client Handshake
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn emit_client_hello(
        &self,
        hs: &mut TlsHandshakeScratchWith<C>,
        share_group: NamedGroup,
        cookie: Option<&[u8]>,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let mut share_raw = [0u8; 1600];
        let (eph, share_len) = C::kx_keygen(named_group_to_kex(share_group), rng, &mut share_raw)
            .map_err(|_| TlsError::Internal)?;
        hs.ephemeral = Some(eph);

        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 4096];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let mut psk_binder_patch: Option<(usize, usize)> = None;

        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::ClientHello as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;

            put_u16(&mut buf, LEGACY_VERSION_TLS12)?;
            put_slice(&mut buf, &hs.client_random)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u8(&mut buf, hs.legacy_session_id_len as u8)?;

            put_slice(
                &mut buf,
                hs.legacy_session_id
                    .get(..hs.legacy_session_id_len)
                    .unwrap_or(&[]),
            )?;

            let suites = hs.cipher_policy.suites();
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (suites.len() * 2) as u16)?;
            for &s in suites {
                put_u16(&mut buf, s.to_u16())?;
            }

            put_u8(&mut buf, 1)?;
            put_u8(&mut buf, 0)?;

            let exts_len_pos = buf.len();
            put_u16(&mut buf, 0)?;

            if let Some(sni) = hs.sni_full {
                let h = sni.as_bytes();
                put_u16(&mut buf, ext::SERVER_NAME)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (h.len() + 5) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (h.len() + 3) as u16)?;
                put_u8(&mut buf, 0)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, h.len() as u16)?;
                put_slice(&mut buf, h)?;
            }

            put_u16(&mut buf, ext::SUPPORTED_VERSIONS)?;
            put_u16(&mut buf, 3)?;
            put_u8(&mut buf, 2)?;
            put_u16(&mut buf, TLS_VERSION_13)?;

            let groups = hs.kex_policy.groups();
            put_u16(&mut buf, ext::SUPPORTED_GROUPS)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (groups.len() * 2 + 2) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (groups.len() * 2) as u16)?;
            for &g in groups {
                put_u16(&mut buf, g.to_u16())?;
            }

            let hs_sigs = hs.client_sig_algs.as_slice();
            put_u16(&mut buf, ext::SIGNATURE_ALGORITHMS)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (hs_sigs.len() * 2 + 2) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (hs_sigs.len() * 2) as u16)?;
            for &s in hs_sigs {
                put_u16(&mut buf, s.to_u16())?;
            }

            if hs.client_emit_cert_sig_algs && !hs.client_cert_sig_algs.is_empty() {
                let cert_sigs = hs.client_cert_sig_algs.as_slice();
                put_u16(&mut buf, ext::SIGNATURE_ALGORITHMS_CERT)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (cert_sigs.len() * 2 + 2) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (cert_sigs.len() * 2) as u16)?;
                for &s in cert_sigs {
                    put_u16(&mut buf, s.to_u16())?;
                }
            }

            if hs.client_request_ocsp {
                put_u16(&mut buf, ext::STATUS_REQUEST)?;
                put_u16(&mut buf, 5)?;
                put_slice(&mut buf, &[0x01, 0x00, 0x00, 0x00, 0x00])?;
            }

            if !hs.local_cert_comp_algs.is_empty() {
                let comp_algs = hs.local_cert_comp_algs.as_slice();
                put_u16(&mut buf, ext::COMPRESS_CERTIFICATE)?;
                #[allow(clippy::cast_possible_truncation)]
                {
                    put_u16(&mut buf, (1 + comp_algs.len() * 2) as u16)?;
                    put_u8(&mut buf, (comp_algs.len() * 2) as u8)?;
                }

                for &alg in comp_algs {
                    put_u16(&mut buf, alg.to_u16())?;
                }
            }

            if !hs.offered_alpn.is_empty() {
                put_u16(&mut buf, ext::ALPN)?;
                let alpn_ext_len_pos = buf.len();
                put_u16(&mut buf, 0)?;
                let alpn_list_len_pos = buf.len();
                put_u16(&mut buf, 0)?;

                for proto in hs.offered_alpn.as_slice() {
                    let b = proto.as_bytes();
                    #[allow(clippy::cast_possible_truncation)]
                    put_u8(&mut buf, b.len() as u8)?;
                    put_slice(&mut buf, b)?;
                }

                patch_u16_len(&mut buf, alpn_list_len_pos)?;
                patch_u16_len(&mut buf, alpn_ext_len_pos)?;
            }

            if let Some(ck) = cookie {
                put_u16(&mut buf, ext::COOKIE)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (ck.len() + 2) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, ck.len() as u16)?;
                put_slice(&mut buf, ck)?;
            }

            put_u16(&mut buf, ext::KEY_SHARE)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (share_len + 6) as u16)?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, (share_len + 4) as u16)?;
            put_u16(&mut buf, share_group.to_u16())?;
            #[allow(clippy::cast_possible_truncation)]
            put_u16(&mut buf, share_len as u16)?;
            put_slice(&mut buf, share_raw.get(..share_len).unwrap_or(&[]))?;

            if hs.client_enable_psk {
                put_u16(&mut buf, ext::PSK_KEY_EXCHANGE_MODES)?;
                put_u16(&mut buf, 2)?;
                put_u8(&mut buf, 1)?;
                put_u8(&mut buf, psk_mode::PSK_DHE_KE)?;
            }

            // RFC 8446 §4.2.11: `pre_shared_key` MUST be the final extension in `ClientHello`.
            if let Some(offered) = hs.offered_psk.as_ref() {
                let hash_len = offered.ticket.suite.hash_len();
                let t_bytes = offered.ticket.ticket.as_slice();
                let obf_age = offered.ticket.obfuscated_ticket_age(offered.now);
                put_u16(&mut buf, ext::PRE_SHARED_KEY)?;
                let psk_ext_len_pos = buf.len();
                put_u16(&mut buf, 0)?;
                let ids_len_pos = buf.len();
                put_u16(&mut buf, 0)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, t_bytes.len() as u16)?;
                put_slice(&mut buf, t_bytes)?;
                put_slice(&mut buf, &obf_age.to_be_bytes())?;
                patch_u16_len(&mut buf, ids_len_pos)?;

                let truncated_len = buf.len();
                #[allow(clippy::cast_possible_truncation)]
                {
                    put_u16(&mut buf, (1 + hash_len) as u16)?;
                    put_u8(&mut buf, hash_len as u8)?;
                }

                put_slice(&mut buf, [0u8; MAX_HASH_LEN].get(..hash_len).unwrap_or(&[]))?;
                patch_u16_len(&mut buf, psk_ext_len_pos)?;
                psk_binder_patch = Some((truncated_len, hash_len));
            }

            patch_u16_len(&mut buf, exts_len_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();

        if res.is_err() {
            return Err(TlsError::BufferFull);
        }

        if let (Some((truncated_len, hash_len)), Some(offered)) =
            (psk_binder_patch, hs.offered_psk.as_ref())
        {
            let mut tr = hs.transcript.clone();
            tr.update(buf.as_bytes().get(..truncated_len).unwrap_or(&[]));
            let th = tr.current_hash(offered.ticket.suite);

            let binder = compute_finished_verify_data_with::<C>(
                offered.ticket.suite,
                &offered.binder_key,
                th.as_bytes(),
            );

            let Some(dst) = buf
                .as_mut_bytes()
                .get_mut(truncated_len + 3..truncated_len + 3 + hash_len)
            else {
                return Err(TlsError::Internal);
            };

            dst.copy_from_slice(binder.as_bytes());
        }

        let ch_bytes = buf.as_bytes();
        hs.transcript.update(ch_bytes);
        let ver = if self.has_flag(FLAG_GOT_HRR) {
            LEGACY_VERSION_TLS12
        } else {
            LEGACY_VERSION_TLS10
        };

        hs.write_plaintext_record_with_version(ContentType::Handshake, ver, ch_bytes)
    }

    fn step_one_client_record(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<bool, TlsError> {
        let Some((ct, len, total_rec)) = self.decrypt_next_hs_record_in_place(hs)? else {
            return Ok(false);
        };

        match ct {
            ContentType::ChangeCipherSpec => {
                hs.consume_rx_wire(total_rec);
                self.note_control_record_hs(hs)?;
            }
            ContentType::Alert => {
                if !hs.hs_buf.is_empty() {
                    hs.consume_rx_wire(total_rec);
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
                }

                let res = self.handle_hs_rx_alert(hs, len);
                hs.consume_rx_wire(total_rec);
                res?;
            }
            ContentType::ApplicationData => {
                hs.consume_rx_wire(total_rec);
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
            }
            ContentType::Handshake => {
                let res = hs.append_rx_payload_to_hs(len);
                hs.consume_rx_wire(total_rec);
                if let Err(desc) = res {
                    return Err(self.queue_fatal_alert_hs(hs, desc));
                }

                loop {
                    let next_hs = match hs.peek_complete_handshake() {
                        Ok(v) => v,
                        Err(TlsError::Alert(desc)) => {
                            return Err(self.queue_fatal_alert_hs(hs, desc));
                        }
                        Err(e) => return Err(e),
                    };

                    let Some((hs_type, total)) = next_hs else {
                        break;
                    };

                    self.handle_client_handshake_msg(
                        hs,
                        hs_type,
                        total,
                        cfg,
                        server_name,
                        now,
                        rng,
                    )?;

                    hs.pop_handshake_bytes(total);
                }
            }
        }

        Ok(true)
    }

    #[allow(
        clippy::too_many_lines,
        clippy::large_stack_arrays,
        clippy::too_many_arguments
    )]
    fn handle_client_handshake_msg(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        hs_type: HandshakeType,
        total: usize,
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
        let mut msg_buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        if let Some(src) = hs.hs_buf.as_slice().get(..total) {
            let _ = msg_buf.put_slice(src);
        }

        let full_msg = msg_buf.as_bytes();
        let body = full_msg.get(4..).unwrap_or(&[]);

        match (self.phase, hs_type) {
            (Phase::ClientWaitServerHello, HandshakeType::ServerHello) => {
                if hs.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
                }

                self.consecutive_control_records = 0;
                self.client_on_server_hello(hs, full_msg, body, rng)
            }
            (Phase::ClientWaitEncryptedExtensions, HandshakeType::EncryptedExtensions) => {
                self.consecutive_control_records = 0;
                self.client_on_encrypted_extensions(hs, body)?;
                hs.transcript.update(full_msg);

                self.phase = if self.has_flag(FLAG_RESUMED) {
                    Phase::ClientWaitFinished
                } else {
                    Phase::ClientWaitCertOrCertReq
                };

                Ok(())
            }
            (Phase::ClientWaitCertOrCertReq, HandshakeType::CertificateRequest) => {
                self.consecutive_control_records = 0;
                self.client_on_cert_request(hs, body)?;
                hs.transcript.update(full_msg);
                self.phase = Phase::ClientWaitCertificate;
                Ok(())
            }
            (
                Phase::ClientWaitCertOrCertReq | Phase::ClientWaitCertificate,
                HandshakeType::Certificate,
            ) => {
                self.consecutive_control_records = 0;
                let pk = self.client_on_certificate(hs, body, cfg, server_name, now)?;
                hs.peer_pub_key = Some(pk);
                hs.transcript.update(full_msg);
                self.phase = Phase::ClientWaitCertVerify;
                Ok(())
            }
            (
                Phase::ClientWaitCertOrCertReq | Phase::ClientWaitCertificate,
                HandshakeType::CompressedCertificate,
            ) => {
                self.consecutive_control_records = 0;
                let pk = self.client_on_compressed_certificate(hs, body, cfg, server_name, now)?;
                hs.peer_pub_key = Some(pk);
                hs.transcript.update(full_msg);
                self.phase = Phase::ClientWaitCertVerify;
                Ok(())
            }
            (Phase::ClientWaitCertVerify, HandshakeType::CertificateVerify) => {
                self.consecutive_control_records = 0;
                self.verify_peer_cert_verify(hs, true, body)?;
                hs.transcript.update(full_msg);
                self.phase = Phase::ClientWaitFinished;
                Ok(())
            }
            (Phase::ClientWaitFinished, HandshakeType::Finished) => {
                if hs.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
                }

                self.consecutive_control_records = 0;
                self.client_on_server_finished(hs, full_msg, body, cfg, rng)
            }
            _ => Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage)),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn client_on_server_hello(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        full_msg: &[u8],
        body: &[u8],
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let ver = r
            .read_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if ver != LEGACY_VERSION_TLS12 {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::ProtocolVersion));
        }

        let rnd = r
            .read_bytes(32)
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        let sid = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if sid
            != hs
                .legacy_session_id
                .get(..hs.legacy_session_id_len)
                .unwrap_or(&[])
        {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let suite_raw = r
            .read_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        let Some(suite) = CipherSuite::from_u16(suite_raw) else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        };

        if !hs.cipher_policy.allows(suite) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let comp = r
            .read_u8()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if comp != 0 {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let exts_bytes = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        let is_hrr = rnd == HELLO_RETRY_REQUEST_RANDOM;
        if !is_hrr {
            let tail8 = rnd.get(24..32).unwrap_or(&[]);
            if tail8 == DOWNGRADE_SENTINEL_TLS12 || tail8 == DOWNGRADE_SENTINEL_TLS11 {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
            }
        }

        check_no_duplicate_extensions(exts_bytes)
            .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;

        let mut er = WireReader::new(exts_bytes);
        let mut got_sv = false;
        let mut got_psk = false;
        let mut hrr_group: Option<NamedGroup> = None;
        let mut sh_share: Option<(NamedGroup, &[u8])> = None;
        let mut cookie: Option<&[u8]> = None;

        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
            let ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;

            match et {
                ext::SUPPORTED_VERSIONS => {
                    if ed != TLS_VERSION_13.to_be_bytes() {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::ProtocolVersion)
                        );
                    }

                    got_sv = true;
                }
                ext::KEY_SHARE => {
                    let mut kr = WireReader::new(ed);
                    let g_raw = kr.read_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    let Some(g) = NamedGroup::from_u16(g_raw) else {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter)
                        );
                    };

                    if is_hrr {
                        if !kr.is_empty() {
                            return Err(
                                self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                            );
                        }

                        hrr_group = Some(g);
                    } else {
                        let kex_bytes = kr.read_vec_u16().ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        if !kr.is_empty() {
                            return Err(
                                self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                            );
                        }

                        sh_share = Some((g, kex_bytes));
                    }
                }
                ext::COOKIE if is_hrr => {
                    let mut cr = WireReader::new(ed);
                    let ck = cr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !cr.is_empty() || ck.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    cookie = Some(ck);
                }
                ext::PRE_SHARED_KEY if !is_hrr => {
                    let Some(offered_suite) = hs.offered_psk.as_ref().map(|o| o.ticket.suite)
                    else {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::UnsupportedExtension)
                        );
                    };

                    let mut pr = WireReader::new(ed);
                    let sel_id = pr.read_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !pr.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    if sel_id != 0 || offered_suite.uses_sha384() != suite.uses_sha384() {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter)
                        );
                    }

                    got_psk = true;
                }
                _ => {
                    return Err(
                        self.queue_fatal_alert_hs(hs, AlertDescription::UnsupportedExtension)
                    );
                }
            }
        }

        if !got_sv {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::MissingExtension));
        }

        if is_hrr {
            if self.has_flag(FLAG_GOT_HRR) {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
            }

            let sel_group = if let Some(g) = hrr_group {
                if !hs.kex_policy.allows(g) {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
                }

                if hs
                    .ephemeral
                    .as_ref()
                    .is_some_and(|e| kex_to_named_group(C::kx_group(e)) == g)
                {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
                }

                g
            } else if cookie.is_some() {
                let Some(cur_group) = hs
                    .ephemeral
                    .as_ref()
                    .map(|e| kex_to_named_group(C::kx_group(e)))
                else {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::InternalError));
                };

                cur_group
            } else {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
            };

            // RFC 8446 §4.1.2 / §4.2.11: drop PSK in CH2 if HRR picked a mismatched KDF hash.
            if hs
                .offered_psk
                .as_ref()
                .is_some_and(|o| o.ticket.suite.uses_sha384() != suite.uses_sha384())
            {
                hs.offered_psk = None;
            }

            self.set_flag(FLAG_GOT_HRR, true);
            self.suite = Some(suite);
            self.group = Some(sel_group);
            hs.transcript.replace_with_message_hash(suite);
            hs.transcript.update(full_msg);
            Self::emit_middlebox_ccs(hs)?;
            self.emit_client_hello(hs, sel_group, cookie, rng)?;
            return Ok(());
        }

        if self.has_flag(FLAG_GOT_HRR) && self.suite != Some(suite) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let Some((sh_group, server_share)) = sh_share else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::MissingExtension));
        };

        if self.has_flag(FLAG_GOT_HRR) && self.group != Some(sh_group) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let Some(ephemeral) = hs.ephemeral.take() else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::InternalError));
        };

        if kex_to_named_group(C::kx_group(&ephemeral)) != sh_group {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let mut shared_buf = Secret::<[u8; 64]>::zeroed();
        let shared_len = C::kx_decapsulate(ephemeral, server_share, shared_buf.expose_secret_mut())
            .map_err(|_| self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter))?;

        self.suite = Some(suite);
        self.group = Some(sh_group);
        hs.transcript.select_suite(suite);
        hs.transcript.update(full_msg);

        let hello_hash = hs.transcript.current_hash(suite);
        let offered = hs.offered_psk.take();
        let (ks, hs_secrets) = if got_psk {
            let Some(mut off) = offered else {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::InternalError));
            };

            self.set_flag(FLAG_RESUMED, true);
            self.set_flag(FLAG_PEER_AUTHENTICATED, true);
            let pair = KeySchedule::derive_handshake_with_psk_and_provider::<C>(
                suite,
                Some(off.ticket.psk.as_bytes()),
                shared_buf.expose_secret().get(..shared_len).unwrap_or(&[]),
                hello_hash.as_bytes(),
            );

            off.zeroize();
            pair
        } else {
            drop(offered);
            KeySchedule::derive_handshake_with::<C>(
                suite,
                shared_buf.expose_secret().get(..shared_len).unwrap_or(&[]),
                hello_hash.as_bytes(),
            )
        };

        let srv_mat =
            TrafficKeyMaterial::derive_with::<C>(suite, &hs_secrets.server_handshake_traffic);
        let cli_mat =
            TrafficKeyMaterial::derive_with::<C>(suite, &hs_secrets.client_handshake_traffic);
        self.read_cipher = Some(RecordCipherWith::<C>::new(&srv_mat));
        self.write_cipher = Some(RecordCipherWith::<C>::new(&cli_mat));
        hs.key_schedule = Some(ks);
        hs.server_hs_secret = Some(hs_secrets.server_handshake_traffic);
        hs.client_hs_secret = Some(hs_secrets.client_handshake_traffic);
        self.phase = Phase::ClientWaitEncryptedExtensions;
        Ok(())
    }

    fn client_on_encrypted_extensions(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        body: &[u8],
    ) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let exts_bytes = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        check_no_duplicate_extensions(exts_bytes)
            .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
        let mut er = WireReader::new(exts_bytes);
        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
            let ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
            match et {
                ext::SERVER_NAME => {
                    if hs.sni_full.is_none() || !ed.is_empty() {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::UnsupportedExtension)
                        );
                    }
                }
                ext::ALPN => {
                    if hs.offered_alpn.is_empty() {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::UnsupportedExtension)
                        );
                    }

                    let mut ar = WireReader::new(ed);
                    let list = ar.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !ar.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    let mut lr = WireReader::new(list);
                    let proto_b = lr.read_vec_u8().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !lr.is_empty() || proto_b.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    let proto_s = core::str::from_utf8(proto_b).map_err(|_| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter)
                    })?;

                    if !hs
                        .offered_alpn
                        .as_slice()
                        .iter()
                        .any(|o| o.as_str() == proto_s)
                        || proto_s.len() > INLINE_ALPN_CAP
                    {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter)
                        );
                    }

                    self.set_alpn_str(Some(proto_s));
                }
                ext::SUPPORTED_GROUPS => {}
                _ => {
                    return Err(
                        self.queue_fatal_alert_hs(hs, AlertDescription::UnsupportedExtension)
                    );
                }
            }
        }

        Ok(())
    }

    fn client_on_cert_request(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        body: &[u8],
    ) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let ctx_b = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        let exts_b = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        check_no_duplicate_extensions(exts_b)
            .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
        let mut er = WireReader::new(exts_b);
        let mut has_sig_alg = false;

        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
            let ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
            match et {
                ext::SIGNATURE_ALGORITHMS => has_sig_alg = true,
                ext::COMPRESS_CERTIFICATE => {
                    hs.peer_cert_comp_algs.clear();
                    parse_compress_cert_ext(ed, &mut hs.peer_cert_comp_algs)
                        .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
                }
                ext::SIGNATURE_ALGORITHMS_CERT
                | ext::STATUS_REQUEST
                | ext::SIGNED_CERTIFICATE_TIMESTAMP
                | ext::CERTIFICATE_AUTHORITIES
                | ext::OID_FILTERS => {}
                _ => {
                    return Err(
                        self.queue_fatal_alert_hs(hs, AlertDescription::UnsupportedExtension)
                    );
                }
            }
        }

        if !has_sig_alg {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::MissingExtension));
        }

        hs.client_auth_requested = true;
        hs.cert_req_context.clear();
        if hs.cert_req_context.try_extend_copied(ctx_b).is_err() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        Ok(())
    }

    /// Not inlined, or every other message would need the stack for this buffer as well.
    #[inline(never)]
    #[allow(clippy::large_stack_arrays)]
    fn client_on_compressed_certificate(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        body: &[u8],
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
    ) -> Result<CertPublicKeyWith<C>, TlsError> {
        let mut decomp_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
        let mut decomp = ByteBuf::from_uninit_slice(&mut decomp_raw);
        if let Err(desc) =
            decompress_compressed_cert_body(body, hs.local_cert_comp_algs.as_slice(), &mut decomp)
        {
            return Err(self.queue_fatal_alert_hs(hs, desc));
        }

        self.client_on_certificate(hs, decomp.as_bytes(), cfg, server_name, now)
    }

    #[allow(clippy::too_many_lines)]
    fn client_on_certificate(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        body: &[u8],
        cfg: &ClientConfig<'_>,
        server_name: &ServerName,
        now: UnixTimestamp,
    ) -> Result<CertPublicKeyWith<C>, TlsError> {
        let mut chain: InlineVec<&[u8], MAX_CHAIN_DEPTH> = InlineVec::new();
        let leaf_ocsp = parse_certificate_msg(body, &[], hs.client_request_ocsp, &mut chain)
            .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
        if chain.is_empty() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        let crl_opt = match cfg.revocation {
            RevocationPolicy::EnforceCrl(crl) => Some(crl),
            RevocationPolicy::OptionalStaple | RevocationPolicy::RequireValidOcspStaple => None,
        };

        let trust_store = match cfg.trust_policy {
            TrustPolicy::Custom(store) => store,
            TrustPolicy::System => {
                // Enforce configured revocation policy before offloading OS trust evaluation so
                // neither CRLs nor `RequireValidOcspStaple` can be bypassed under `TrustPolicy::System`.
                if let Some(crl) = crl_opt {
                    for &der in chain.as_slice() {
                        match crl.is_der_revoked(der) {
                            Ok(true) => {
                                let _ = self
                                    .queue_fatal_alert_hs(hs, AlertDescription::CertificateRevoked);
                                return Err(TlsError::X509(X509Error::CertificateRevoked));
                            }
                            Ok(false) => {}
                            Err(e) => {
                                let alert = x509_error_to_alert(e);
                                let _ = self.queue_fatal_alert_hs(hs, alert);
                                return Err(TlsError::X509(e));
                            }
                        }
                    }
                }

                let leaf_der = chain.as_slice().first().copied().unwrap_or(&[]);
                if let Some(ocsp_der) = leaf_ocsp {
                    if let Some(&issuer_der) = chain.as_slice().get(1) {
                        if let Err(e) =
                            verify_ocsp_response_with::<C>(ocsp_der, leaf_der, issuer_der, now)
                        {
                            let _ = self.queue_fatal_alert_hs(
                                hs,
                                AlertDescription::BadCertificateStatusResponse,
                            );
                            return Err(TlsError::X509(e));
                        }
                        self.set_flag(FLAG_OCSP_STAPLED_VERIFIED, true);
                    } else if matches!(cfg.revocation, RevocationPolicy::RequireValidOcspStaple) {
                        // Fail closed: cannot cryptographically verify the OCSP staple without
                        // an issuer certificate in the peer chain.
                        let _ = self.queue_fatal_alert_hs(
                            hs,
                            AlertDescription::BadCertificateStatusResponse,
                        );
                        return Err(TlsError::X509(X509Error::OcspInvalid));
                    }
                } else if matches!(cfg.revocation, RevocationPolicy::RequireValidOcspStaple) {
                    return Err(self
                        .queue_fatal_alert_hs(hs, AlertDescription::BadCertificateStatusResponse));
                }

                let leaf = match parse_cert_der(leaf_der) {
                    Ok(cert) => cert,
                    Err(e) => {
                        let alert = x509_error_to_alert(e);
                        let _ = self.queue_fatal_alert_hs(hs, alert);
                        return Err(TlsError::X509(e));
                    }
                };
                let pk = match CertPublicKeyWith::<C>::from_spki_der(leaf.spki_raw) {
                    Ok(pk) => pk,
                    Err(e) => {
                        let alert = x509_error_to_alert(e);
                        let _ = self.queue_fatal_alert_hs(hs, alert);
                        return Err(TlsError::X509(e));
                    }
                };

                if !hs.tx_wire.is_empty() {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::InternalError));
                }
                hs.tx_wire_pos = 0;
                hs.pending_system_cert_lens.clear();
                for &der in chain.as_slice() {
                    let Ok(dlen) = u32::try_from(der.len()) else {
                        hs.tx_wire.clear();
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::BadCertificate));
                    };
                    if hs.tx_wire.try_extend_copied(der).is_err()
                        || hs.pending_system_cert_lens.try_push(dlen).is_err()
                    {
                        hs.tx_wire.clear();
                        hs.pending_system_cert_lens.clear();
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::BadCertificate));
                    }
                }
                hs.pending_system_trust_needed = true;
                return Ok(pk);
            }
        };

        let (pk, leaf_issuer) = match verify_cert_chain_full_with::<C>(
            chain.as_slice(),
            trust_store,
            now,
            VerifyPurpose::ServerAuth(server_name),
            crl_opt,
        ) {
            Ok(v) => v,
            Err(e) => {
                let alert = x509_error_to_alert(e);
                let _ = self.queue_fatal_alert_hs(hs, alert);
                return Err(TlsError::X509(e));
            }
        };

        if let Some(ocsp_der) = leaf_ocsp {
            let leaf_der = chain.as_slice().first().copied().unwrap_or(&[]);
            if let Err(e) =
                verify_ocsp_response_with::<C>(ocsp_der, leaf_der, leaf_issuer.der(), now)
            {
                let _ =
                    self.queue_fatal_alert_hs(hs, AlertDescription::BadCertificateStatusResponse);
                return Err(TlsError::X509(e));
            }

            self.set_flag(FLAG_OCSP_STAPLED_VERIFIED, true);
        } else if matches!(cfg.revocation, RevocationPolicy::RequireValidOcspStaple) {
            return Err(
                self.queue_fatal_alert_hs(hs, AlertDescription::BadCertificateStatusResponse)
            );
        }

        self.set_flag(FLAG_PEER_AUTHENTICATED, true);
        Ok(pk)
    }

    fn verify_peer_cert_verify(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        peer_is_server: bool,
        body: &[u8],
    ) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let mut r = WireReader::new(body);
        let scheme_raw = r
            .read_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        let sig = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if !r.is_empty() || sig.is_empty() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        let Some(scheme) = SignatureScheme::from_u16(scheme_raw) else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        };

        if !scheme.allowed_in_cert_verify() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        if peer_is_server
            && !hs.client_sig_algs.is_empty()
            && !hs.client_sig_algs.as_slice().contains(&scheme)
        {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let Some(pk) = hs.peer_pub_key.as_ref() else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::InternalError));
        };

        let th = hs.transcript.current_hash(suite);
        let mut content = [0u8; 160];
        let clen = build_cert_verify_content(peer_is_server, th.as_bytes(), &mut content);

        if pk
            .verify_tls_cert_verify(scheme, content.get(..clen).unwrap_or(&[]), sig)
            .is_err()
        {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecryptError));
        }

        self.peer_sig_scheme = Some(scheme);
        Ok(())
    }

    fn client_on_server_finished(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        full_msg: &[u8],
        body: &[u8],
        cfg: &ClientConfig<'_>,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        if body.len() != suite.hash_len() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        let th_before = hs.transcript.current_hash(suite);
        let Some(srv_hs) = hs.server_hs_secret.as_ref() else {
            return Err(TlsError::Internal);
        };

        if !verify_finished_data_with::<C>(suite, srv_hs, th_before.as_bytes(), body) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecryptError));
        }

        hs.transcript.update(full_msg);

        if hs.pending_system_trust_needed {
            self.phase = Phase::ClientWaitSystemTrust;
            return Ok(());
        }

        self.client_finish_after_trust(hs, cfg, rng)
    }

    fn client_finish_after_trust(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        cfg: &ClientConfig<'_>,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let th_srv_fin = hs.transcript.current_hash(suite);
        let Some(mut ks) = hs.key_schedule.take() else {
            return Err(TlsError::Internal);
        };

        let app_secrets = ks.derive_application_with::<C>(th_srv_fin.as_bytes());
        let srv_app_mat =
            TrafficKeyMaterial::derive_with::<C>(suite, &app_secrets.server_app_traffic);
        let cli_app_mat =
            TrafficKeyMaterial::derive_with::<C>(suite, &app_secrets.client_app_traffic);

        self.read_cipher = Some(RecordCipherWith::<C>::new(&srv_app_mat));
        self.install_app_secrets(
            &app_secrets.client_app_traffic,
            &app_secrets.server_app_traffic,
        );

        Self::emit_middlebox_ccs(hs)?;

        if hs.client_auth_requested {
            let ctx_copy = hs.cert_req_context.clone();
            if let Some(id) = cfg.client_identity {
                let mut sent_compressed = false;
                if ctx_copy.is_empty() {
                    for &alg in hs.peer_cert_comp_algs.as_slice() {
                        if let Some(precomp) = id.precompressed_for(alg, false) {
                            self.emit_compressed_certificate_msg(hs, alg, precomp)?;
                            sent_compressed = true;
                            break;
                        }
                    }
                }

                if !sent_compressed {
                    self.emit_certificate_msg(
                        hs,
                        ctx_copy.as_slice(),
                        id.cert_chain_der.as_slice(),
                        None,
                    )?;
                }

                self.emit_cert_verify_msg(hs, false, id.signing_key, rng)?;
            } else {
                self.emit_certificate_msg(hs, ctx_copy.as_slice(), &[], None)?;
            }
        }

        let th_cli = hs.transcript.current_hash(suite);
        let Some(cli_hs) = hs.client_hs_secret.as_ref() else {
            return Err(TlsError::Internal);
        };

        let fin_mac = compute_finished_verify_data_with::<C>(suite, cli_hs, th_cli.as_bytes());
        #[allow(clippy::cast_possible_truncation)]
        let fin_hdr = [HandshakeType::Finished as u8, 0, 0, fin_mac.len() as u8];
        let mut fin_raw = [MaybeUninit::<u8>::uninit(); 4 + MAX_HASH_LEN];
        let mut fin_buf = ByteBuf::from_uninit_slice(&mut fin_raw);
        let _ = fin_buf.put_slice(&fin_hdr);
        let _ = fin_buf.put_slice(fin_mac.as_bytes());
        let fin_slice = fin_buf.as_bytes();
        hs.transcript.update(fin_slice);
        self.seal_into_hs_tx(hs, ContentType::Handshake, fin_slice)?;

        let th_cli_fin = hs.transcript.current_hash(suite);
        let res_master = ks.derive_resumption_master_secret_with::<C>(th_cli_fin.as_bytes());
        self.role_secret_or_sni_tail.zeroize();

        if let Some(dst) = self
            .role_secret_or_sni_tail
            .expose_secret_mut()
            .get_mut(..res_master.len())
        {
            dst.copy_from_slice(res_master.as_bytes());
            self.set_flag(FLAG_HAS_RES_MASTER, true);
        }

        self.write_cipher = Some(RecordCipherWith::<C>::new(&cli_app_mat));
        hs.client_hs_secret = None;
        hs.server_hs_secret = None;
        hs.peer_pub_key = None;
        self.phase = Phase::Connected;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Server Handshake
    // -------------------------------------------------------------------------

    fn step_one_server_record(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<bool, TlsError> {
        let Some((ct, len, total_rec)) = self.decrypt_next_hs_record_in_place(hs)? else {
            return Ok(false);
        };

        match ct {
            ContentType::ChangeCipherSpec => {
                hs.consume_rx_wire(total_rec);
                self.note_control_record_hs(hs)?;
            }
            ContentType::Alert => {
                if !hs.hs_buf.is_empty() {
                    hs.consume_rx_wire(total_rec);
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
                }

                let res = self.handle_hs_rx_alert(hs, len);
                hs.consume_rx_wire(total_rec);
                res?;
            }
            ContentType::ApplicationData => {
                hs.consume_rx_wire(total_rec);
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
            }
            ContentType::Handshake => {
                let res = hs.append_rx_payload_to_hs(len);
                hs.consume_rx_wire(total_rec);
                if let Err(desc) = res {
                    return Err(self.queue_fatal_alert_hs(hs, desc));
                }

                loop {
                    let next_hs = match hs.peek_complete_handshake() {
                        Ok(v) => v,
                        Err(TlsError::Alert(desc)) => {
                            return Err(self.queue_fatal_alert_hs(hs, desc));
                        }
                        Err(e) => return Err(e),
                    };

                    let Some((hs_type, total)) = next_hs else {
                        break;
                    };

                    self.handle_server_handshake_msg(hs, hs_type, total, cfg, now, rng)?;
                    hs.pop_handshake_bytes(total);
                }
            }
        }

        Ok(true)
    }

    #[allow(clippy::large_stack_arrays)]
    fn handle_server_handshake_msg(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        hs_type: HandshakeType,
        total: usize,
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
        let mut msg_buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        if let Some(src) = hs.hs_buf.as_slice().get(..total) {
            let _ = msg_buf.put_slice(src);
        }

        let full_msg = msg_buf.as_bytes();
        let body = full_msg.get(4..).unwrap_or(&[]);

        match (self.phase, hs_type) {
            (
                Phase::ServerWaitClientHello | Phase::ServerWaitClientHello2,
                HandshakeType::ClientHello,
            ) => {
                if hs.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
                }

                self.consecutive_control_records = 0;
                self.server_on_client_hello(hs, full_msg, body, cfg, now, rng)
            }
            (Phase::ServerWaitClientCert, HandshakeType::Certificate) => {
                self.consecutive_control_records = 0;
                self.server_verify_client_cert_body(hs, body, cfg, now)?;
                hs.transcript.update(full_msg);
                self.phase = Phase::ServerWaitClientCertVerify;
                Ok(())
            }
            (Phase::ServerWaitClientCert, HandshakeType::CompressedCertificate) => {
                self.consecutive_control_records = 0;
                let mut decomp_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
                let mut decomp = ByteBuf::from_uninit_slice(&mut decomp_raw);

                if let Err(desc) = decompress_compressed_cert_body(
                    body,
                    hs.local_cert_comp_algs.as_slice(),
                    &mut decomp,
                ) {
                    return Err(self.queue_fatal_alert_hs(hs, desc));
                }

                self.server_verify_client_cert_body(hs, decomp.as_bytes(), cfg, now)?;
                hs.transcript.update(full_msg);
                self.phase = Phase::ServerWaitClientCertVerify;
                Ok(())
            }
            (Phase::ServerWaitClientCertVerify, HandshakeType::CertificateVerify) => {
                self.consecutive_control_records = 0;
                self.verify_peer_cert_verify(hs, false, body)?;
                hs.transcript.update(full_msg);
                self.phase = Phase::ServerWaitClientFinished;
                Ok(())
            }
            (Phase::ServerWaitClientFinished, HandshakeType::Finished) => {
                if hs.hs_buf.len() != total {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
                }

                self.consecutive_control_records = 0;
                self.server_on_client_finished(hs, full_msg, body, cfg, now, rng)
            }
            _ => Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage)),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn server_on_client_hello(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        full_msg: &[u8],
        body: &[u8],
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let mut r = WireReader::new(body);
        let ver = r
            .read_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if ver != LEGACY_VERSION_TLS12 {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::ProtocolVersion));
        }

        let cli_rnd = r
            .read_bytes(32)
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        let sid = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if sid.len() > 32 {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        if self.has_flag(FLAG_GOT_HRR) {
            let prev_sid = hs
                .legacy_session_id
                .get(..hs.legacy_session_id_len)
                .unwrap_or(&[]);
            if cli_rnd != hs.client_random || sid != prev_sid {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
            }
        } else {
            hs.client_random.copy_from_slice(cli_rnd);
            if let Some(dst) = hs.legacy_session_id.get_mut(..sid.len()) {
                dst.copy_from_slice(sid);
            }

            hs.legacy_session_id_len = sid.len();
        }

        let suites_raw = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if suites_raw.is_empty() || !suites_raw.len().is_multiple_of(2) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        let comp = r
            .read_vec_u8()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if comp != [0] {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let exts_bytes = r
            .read_vec_u16()
            .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
        if !r.is_empty() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        check_no_duplicate_extensions(exts_bytes)
            .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;

        let mut chosen_suite: Option<CipherSuite> = None;
        for &pref in hs.cipher_policy.suites() {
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
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::HandshakeFailure));
        };

        if self.has_flag(FLAG_GOT_HRR) && self.suite != Some(suite) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let mut er = WireReader::new(exts_bytes);
        let mut supports_tls13 = false;
        let mut has_supported_groups = false;
        let mut has_key_share = false;
        let mut has_sig_algs = false;
        let mut has_cert_sig_algs = false;
        let mut saw_psk_modes = false;
        let mut cli_allows_psk_dhe = false;
        let mut cli_wants_ocsp_staple = false;
        let mut saw_early_data = false;
        hs.peer_cert_comp_algs.clear();
        let mut offered_psk_raw: Option<(&[u8], &[u8], usize)> = None;
        let mut raw_key_share_count = 0usize;
        let mut cli_groups: InlineVec<NamedGroup, 8> = InlineVec::new();
        let mut cli_shares: InlineVec<(NamedGroup, &[u8]), 8> = InlineVec::new();
        let mut cli_sig_algs: InlineVec<SignatureScheme, 32> = InlineVec::new();
        let mut cli_cert_sig_algs: InlineVec<SignatureScheme, 32> = InlineVec::new();
        let mut cli_alpn: InlineVec<&str, 16> = InlineVec::new();
        let mut cli_sni: Option<&str> = None;

        while !er.is_empty() {
            let et = er
                .read_u16()
                .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;
            let ed = er
                .read_vec_u16()
                .ok_or_else(|| self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError))?;

            match et {
                ext::SUPPORTED_VERSIONS => {
                    let mut vr = WireReader::new(ed);
                    let list = vr.read_vec_u8().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !vr.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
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
                    let list = gr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !gr.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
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
                    let list = kr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !kr.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    let mut lr = WireReader::new(list);
                    while !lr.is_empty() {
                        let g_raw = lr.read_u16().ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        let bytes = lr.read_vec_u16().ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        if bytes.is_empty() {
                            return Err(
                                self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                            );
                        }

                        raw_key_share_count += 1;
                        if let Some(g) = NamedGroup::from_u16(g_raw) {
                            if cli_shares.as_slice().iter().any(|(eg, _)| *eg == g) {
                                return Err(self
                                    .queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
                            }

                            let _ = cli_shares.try_push((g, bytes));
                        }
                    }
                }
                ext::SIGNATURE_ALGORITHMS => {
                    has_sig_algs = true;
                    let mut sr = WireReader::new(ed);
                    let list = sr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !sr.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    let mut lr = WireReader::new(list);
                    while let Some(s_raw) = lr.read_u16() {
                        if let Some(scheme) = SignatureScheme::from_u16(s_raw)
                            && scheme.allowed_in_cert_verify()
                            && !cli_sig_algs.as_slice().contains(&scheme)
                        {
                            let _ = cli_sig_algs.try_push(scheme);
                        }
                    }
                }
                ext::SIGNATURE_ALGORITHMS_CERT => {
                    has_cert_sig_algs = true;
                    let mut sr = WireReader::new(ed);
                    let list = sr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !sr.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    let mut lr = WireReader::new(list);
                    while let Some(s_raw) = lr.read_u16() {
                        if let Some(scheme) = SignatureScheme::from_u16(s_raw)
                            && !cli_cert_sig_algs.as_slice().contains(&scheme)
                        {
                            let _ = cli_cert_sig_algs.try_push(scheme);
                        }
                    }
                }
                ext::SERVER_NAME => {
                    let mut nr = WireReader::new(ed);
                    let list = nr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !nr.is_empty() || list.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    let mut lr = WireReader::new(list);
                    while !lr.is_empty() {
                        let name_type = lr.read_u8().ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        let name_b = lr.read_vec_u16().ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        if name_type == 0 {
                            if cli_sni.is_some() {
                                return Err(self
                                    .queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
                            }

                            let Ok(s) = core::str::from_utf8(name_b) else {
                                return Err(self
                                    .queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
                            };

                            if s.is_empty()
                                || s.ends_with('.')
                                || IpAddr::parse_str(s).is_ok()
                                || DnsName::parse_hostname(s).is_err()
                            {
                                return Err(self
                                    .queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
                            }

                            cli_sni = Some(s);
                        }
                    }
                }
                ext::ALPN => {
                    let mut ar = WireReader::new(ed);
                    let list = ar.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !ar.is_empty() || list.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    let mut lr = WireReader::new(list);
                    while !lr.is_empty() {
                        let pb = lr.read_vec_u8().ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        if pb.is_empty() {
                            return Err(
                                self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                            );
                        }

                        if let Ok(ps) = core::str::from_utf8(pb) {
                            let _ = cli_alpn.try_push(ps);
                        }
                    }
                }
                ext::PSK_KEY_EXCHANGE_MODES => {
                    saw_psk_modes = true;
                    let mut mr = WireReader::new(ed);
                    let modes = mr.read_vec_u8().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !mr.is_empty() || modes.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    if modes.contains(&psk_mode::PSK_DHE_KE) {
                        cli_allows_psk_dhe = true;
                    }
                }
                ext::EARLY_DATA => {
                    if !ed.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    saw_early_data = true;
                }
                ext::STATUS_REQUEST => {
                    let mut sr = WireReader::new(ed);
                    let st_type = sr.read_u8().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    let _resp_ids = sr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    let _req_exts = sr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !sr.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    if st_type == 1 {
                        cli_wants_ocsp_staple = true;
                    }
                }
                ext::COMPRESS_CERTIFICATE => {
                    parse_compress_cert_ext(ed, &mut hs.peer_cert_comp_algs)
                        .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
                }
                ext::PRE_SHARED_KEY => {
                    // RFC 8446 §4.2.11: `pre_shared_key` MUST be the last extension in `ClientHello`.
                    if !er.is_empty() {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter)
                        );
                    }

                    let mut pr = WireReader::new(ed);
                    let ids_raw = pr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    let binders_wire_len = pr.remaining();
                    let binders_raw = pr.read_vec_u16().ok_or_else(|| {
                        self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                    })?;

                    if !pr.is_empty() || ids_raw.is_empty() || binders_raw.is_empty() {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    }

                    let mut ir = WireReader::new(ids_raw);
                    let mut id_count = 0usize;
                    while !ir.is_empty() {
                        let id_b = ir.read_vec_u16().ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        let _age = ir.read_bytes(4).ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        if id_b.is_empty() {
                            return Err(
                                self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                            );
                        }

                        id_count += 1;
                    }

                    let mut br = WireReader::new(binders_raw);
                    let mut binder_count = 0usize;
                    while !br.is_empty() {
                        let b_b = br.read_vec_u8().ok_or_else(|| {
                            self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                        })?;

                        if b_b.len() < 32 {
                            return Err(
                                self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError)
                            );
                        }

                        binder_count += 1;
                    }

                    if id_count == 0 || id_count != binder_count || id_count > usize::from(u16::MAX)
                    {
                        return Err(
                            self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter)
                        );
                    }

                    let Some(truncated_len) = full_msg.len().checked_sub(binders_wire_len) else {
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
                    };

                    offered_psk_raw = Some((ids_raw, binders_raw, truncated_len));
                }
                _ => {}
            }
        }

        if !supports_tls13 {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::ProtocolVersion));
        }

        if offered_psk_raw.is_some() && !saw_psk_modes {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::MissingExtension));
        }

        if saw_early_data && offered_psk_raw.is_none() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        if !has_supported_groups || !has_key_share {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::MissingExtension));
        }

        for &(g, _) in cli_shares.as_slice() {
            if !cli_groups.as_slice().contains(&g) {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
            }
        }

        if self.has_flag(FLAG_GOT_HRR) && (raw_key_share_count != 1 || cli_shares.len() != 1) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        self.set_alpn_str(None);
        if !hs.offered_alpn.is_empty() {
            let mut matched_alpn: Option<&str> = None;
            if !cli_alpn.is_empty() {
                for srv_p in hs.offered_alpn.as_slice() {
                    if cli_alpn.as_slice().contains(&srv_p.as_str()) {
                        matched_alpn = Some(srv_p.as_str());
                        break;
                    }
                }
            }

            if matched_alpn.is_none() && hs.server_require_alpn {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::NoApplicationProtocol));
            }

            self.set_alpn_str(matched_alpn);
        }

        hs.sni_full = None;
        if let Some(host) = cli_sni {
            let mut s = InlineStr::<253>::new();
            if s.try_push_str(host).is_ok() {
                hs.sni_full = Some(s);
            }
        }

        self.set_sni_str(cli_sni);

        // Enforce `strict_sni` virtual-host routing up front before HRR or PSK acceptance.
        let default_vhost_idx = cfg
            .resolve_sni_host_default_idx(cli_sni)
            .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
        let effective_cert_sigs = if has_cert_sig_algs {
            cli_cert_sig_algs.as_slice()
        } else {
            cli_sig_algs.as_slice()
        };

        let ch_info = ClientHelloInfo {
            sni: cli_sni,
            sig_algs: cli_sig_algs.as_slice(),
            cert_sig_algs: effective_cert_sigs,
            alpn: cli_alpn.as_slice(),
        };

        let mut ready_share: Option<(NamedGroup, &[u8])> = None;
        for &pref in hs.kex_policy.groups() {
            if let Some(&(g, bytes)) = cli_shares.as_slice().iter().find(|(g, _)| *g == pref) {
                ready_share = Some((g, bytes));
                break;
            }
        }

        if ready_share.is_none() {
            if self.has_flag(FLAG_GOT_HRR) {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
            }

            if !(offered_psk_raw.is_some() && cli_allows_psk_dhe && cfg.resumption_enabled()) {
                if !has_sig_algs {
                    return Err(self.queue_fatal_alert_hs(hs, AlertDescription::MissingExtension));
                }

                let _ = cfg
                    .resolve_identity(&ch_info)
                    .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
            }

            let mut hrr_pick: Option<NamedGroup> = None;
            for &pref in hs.kex_policy.groups() {
                if cli_groups.as_slice().contains(&pref) {
                    hrr_pick = Some(pref);
                    break;
                }
            }

            let Some(sel_group) = hrr_pick else {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::HandshakeFailure));
            };

            self.set_flag(FLAG_GOT_HRR, true);
            self.suite = Some(suite);
            self.group = Some(sel_group);
            if let Some(dst) = hs.legacy_session_id.get_mut(..sid.len()) {
                dst.copy_from_slice(sid);
            }

            hs.legacy_session_id_len = sid.len();

            hs.transcript.select_suite(suite);
            hs.transcript.update(full_msg);
            hs.transcript.replace_with_message_hash(suite);
            Self::emit_server_hello_or_hrr(hs, suite, sel_group, sid, None, None, rng)?;
            Self::emit_middlebox_ccs(hs)?;
            self.phase = Phase::ServerWaitClientHello2;
            return Ok(());
        }

        let mut accepted_psk: Option<(u16, HashSecret, bool)> = None;
        if let (Some((ids_raw, binders_raw, truncated_len)), true, true, Some(ring_cell)) = (
            offered_psk_raw,
            cli_allows_psk_dhe,
            cfg.resumption_enabled(),
            cfg.ticket_keys,
        ) {
            let truncated_ch = full_msg.get(..truncated_len).unwrap_or(&[]);
            let mut stek_ring = ring_cell.borrow_mut();
            let _ = stek_ring.rotate_if_due(now, rng);
            let mut ir = WireReader::new(ids_raw);
            let mut br = WireReader::new(binders_raw);
            let mut idx = 0u16;

            while let (Some(id_b), Some(_age), Some(binder_b)) =
                (ir.read_vec_u16(), ir.read_bytes(4), br.read_vec_u8())
            {
                if let Some(opened) = stek_ring.open_ticket(id_b, now, cli_sni)
                    && opened.suite.uses_sha384() == suite.uses_sha384()
                {
                    let early = derive_early_secret_with::<C>(suite, Some(opened.psk.as_bytes()));
                    let binder_key = derive_resumption_binder_key_with::<C>(suite, &early);
                    let mut tr = hs.transcript.clone();
                    tr.select_suite(suite);
                    tr.update(truncated_ch);
                    let th = tr.current_hash(suite);

                    // RFC 8446 §4.2.11: matched ticket with invalid binder MUST abort handshake!
                    if !verify_finished_data_with::<C>(suite, &binder_key, th.as_bytes(), binder_b)
                    {
                        drop(stek_ring);
                        return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecryptError));
                    }

                    accepted_psk = Some((idx, opened.psk, opened.peer_authenticated));
                    break;
                }

                idx = idx.saturating_add(1);
            }
        }

        let chosen_identity = if accepted_psk.is_none() {
            if !has_sig_algs {
                return Err(self.queue_fatal_alert_hs(hs, AlertDescription::MissingExtension));
            }

            let (sel_id, sel_idx) = cfg
                .resolve_identity(&ch_info)
                .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
            self.selected_identity_idx = sel_idx;
            Some(sel_id)
        } else {
            self.selected_identity_idx = default_vhost_idx;
            None
        };

        let Some((sel_group, client_share)) = ready_share else {
            return Err(TlsError::Internal);
        };

        if self.has_flag(FLAG_GOT_HRR) && self.group != Some(sel_group) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter));
        }

        let mut srv_share_raw = [0u8; 1600];
        let mut shared_buf = Secret::<[u8; 64]>::zeroed();
        let (srv_share_len, shared_len) = C::kx_encapsulate(
            named_group_to_kex(sel_group),
            client_share,
            rng,
            &mut srv_share_raw,
            shared_buf.expose_secret_mut(),
        )
        .map_err(|_| self.queue_fatal_alert_hs(hs, AlertDescription::IllegalParameter))?;

        self.suite = Some(suite);
        self.group = Some(sel_group);
        hs.transcript.select_suite(suite);
        hs.transcript.update(full_msg);

        let sel_psk_idx = accepted_psk.as_ref().map(|(idx, _, _)| *idx);
        Self::emit_server_hello_or_hrr(
            hs,
            suite,
            sel_group,
            sid,
            Some(srv_share_raw.get(..srv_share_len).unwrap_or(&[])),
            sel_psk_idx,
            rng,
        )?;

        Self::emit_middlebox_ccs(hs)?;

        let hello_hash = hs.transcript.current_hash(suite);
        let (mut ks, hs_secrets) = if let Some((_, mut psk_secret, was_peer_auth)) = accepted_psk {
            self.set_flag(FLAG_RESUMED, true);
            self.set_flag(FLAG_PEER_AUTHENTICATED, was_peer_auth);
            let pair = KeySchedule::derive_handshake_with_psk_and_provider::<C>(
                suite,
                Some(psk_secret.as_bytes()),
                shared_buf.expose_secret().get(..shared_len).unwrap_or(&[]),
                hello_hash.as_bytes(),
            );

            psk_secret.zeroize();
            pair
        } else {
            KeySchedule::derive_handshake_with::<C>(
                suite,
                shared_buf.expose_secret().get(..shared_len).unwrap_or(&[]),
                hello_hash.as_bytes(),
            )
        };

        let srv_hs_mat =
            TrafficKeyMaterial::derive_with::<C>(suite, &hs_secrets.server_handshake_traffic);
        let cli_hs_mat =
            TrafficKeyMaterial::derive_with::<C>(suite, &hs_secrets.client_handshake_traffic);
        self.write_cipher = Some(RecordCipherWith::<C>::new(&srv_hs_mat));
        self.read_cipher = Some(RecordCipherWith::<C>::new(&cli_hs_mat));
        hs.server_hs_secret = Some(hs_secrets.server_handshake_traffic);
        hs.client_hs_secret = Some(hs_secrets.client_handshake_traffic);

        self.emit_encrypted_extensions(hs)?;

        if let Some(active_id) = chosen_identity {
            if cfg.client_trust_store.is_some() {
                self.emit_cert_request(hs)?;
            }

            let send_staple = cli_wants_ocsp_staple && active_id.ocsp_staple_der.is_some();
            let mut chosen_comp: Option<(CertificateCompressionAlgorithm, PrecompressedCert<'_>)> =
                None;
            for &srv_alg in cfg.cert_compression {
                if hs.peer_cert_comp_algs.as_slice().contains(&srv_alg)
                    && let Some(precomp) = active_id.precompressed_for(srv_alg, send_staple)
                {
                    chosen_comp = Some((srv_alg, precomp));
                    break;
                }
            }

            if let Some((alg, precomp)) = chosen_comp {
                self.emit_compressed_certificate_msg(hs, alg, precomp)?;
            } else {
                let staple_opt = if send_staple {
                    active_id.ocsp_staple_der
                } else {
                    None
                };

                self.emit_certificate_msg(
                    hs,
                    &[],
                    active_id.cert_chain_der.as_slice(),
                    staple_opt,
                )?;
            }

            self.emit_cert_verify_msg(hs, true, active_id.signing_key, rng)?;
        }

        let th_before_fin = hs.transcript.current_hash(suite);
        let Some(srv_hs) = hs.server_hs_secret.as_ref() else {
            return Err(TlsError::Internal);
        };

        let fin_mac =
            compute_finished_verify_data_with::<C>(suite, srv_hs, th_before_fin.as_bytes());
        #[allow(clippy::cast_possible_truncation)]
        let fin_hdr = [HandshakeType::Finished as u8, 0, 0, fin_mac.len() as u8];
        let mut fin_raw = [MaybeUninit::<u8>::uninit(); 4 + MAX_HASH_LEN];
        let mut fin_buf = ByteBuf::from_uninit_slice(&mut fin_raw);
        let _ = fin_buf.put_slice(&fin_hdr);
        let _ = fin_buf.put_slice(fin_mac.as_bytes());
        let fin_slice = fin_buf.as_bytes();
        hs.transcript.update(fin_slice);
        self.seal_into_hs_tx(hs, ContentType::Handshake, fin_slice)?;

        let th_srv_fin = hs.transcript.current_hash(suite);
        let app_secrets = ks.derive_application_with::<C>(th_srv_fin.as_bytes());
        hs.key_schedule = Some(ks);
        let srv_app_mat =
            TrafficKeyMaterial::derive_with::<C>(suite, &app_secrets.server_app_traffic);
        self.write_cipher = Some(RecordCipherWith::<C>::new(&srv_app_mat));

        self.install_app_secrets(
            &app_secrets.client_app_traffic,
            &app_secrets.server_app_traffic,
        );

        self.phase = if !self.has_flag(FLAG_RESUMED) && cfg.client_trust_store.is_some() {
            Phase::ServerWaitClientCert
        } else {
            Phase::ServerWaitClientFinished
        };

        Ok(())
    }

    fn emit_server_hello_or_hrr(
        hs: &mut TlsHandshakeScratchWith<C>,
        suite: CipherSuite,
        group: NamedGroup,
        sid: &[u8],
        server_share: Option<&[u8]>,
        selected_psk: Option<u16>,
        rng: &mut SecureRng,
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

            put_u16(&mut buf, ext::SUPPORTED_VERSIONS)?;
            put_u16(&mut buf, 2)?;
            put_u16(&mut buf, TLS_VERSION_13)?;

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

            if let Some(psk_idx) = selected_psk {
                put_u16(&mut buf, ext::PRE_SHARED_KEY)?;
                put_u16(&mut buf, 2)?;
                put_u16(&mut buf, psk_idx)?;
            }

            patch_u16_len(&mut buf, exts_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();

        if res.is_err() {
            return Err(TlsError::BufferFull);
        }

        let sh_bytes = buf.as_bytes();
        hs.transcript.update(sh_bytes);
        hs.write_plaintext_record(ContentType::Handshake, sh_bytes)
    }

    fn emit_encrypted_extensions(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
    ) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 128];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let alpn_b = self
            .alpn_buf
            .get(..usize::from(self.alpn_len))
            .unwrap_or(&[]);

        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::EncryptedExtensions as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
            let exts_pos = buf.len();
            put_u16(&mut buf, 0)?;

            if !alpn_b.is_empty() {
                put_u16(&mut buf, ext::ALPN)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (alpn_b.len() + 3) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u16(&mut buf, (alpn_b.len() + 1) as u16)?;
                #[allow(clippy::cast_possible_truncation)]
                put_u8(&mut buf, alpn_b.len() as u8)?;
                put_slice(&mut buf, alpn_b)?;
            }

            patch_u16_len(&mut buf, exts_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();

        if res.is_err() {
            return Err(TlsError::BufferFull);
        }

        let msg = buf.as_bytes();
        hs.transcript.update(msg);
        self.seal_into_hs_tx(hs, ContentType::Handshake, msg)
    }

    fn server_verify_client_cert_body(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        body: &[u8],
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
    ) -> Result<(), TlsError> {
        let Some(trust) = cfg.client_trust_store else {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::UnexpectedMessage));
        };

        let mut chain: InlineVec<&[u8], MAX_CHAIN_DEPTH> = InlineVec::new();
        let _ = parse_certificate_msg(body, hs.cert_req_context.as_slice(), false, &mut chain)
            .map_err(|desc| self.queue_fatal_alert_hs(hs, desc))?;
        if chain.is_empty() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::CertificateRequired));
        }

        match verify_cert_chain_full_with::<C>(
            chain.as_slice(),
            trust,
            now,
            VerifyPurpose::ClientAuth,
            cfg.client_crl,
        ) {
            Ok((pk, _)) => {
                hs.peer_pub_key = Some(pk);
                self.set_flag(FLAG_PEER_AUTHENTICATED, true);
                Ok(())
            }
            Err(e) => {
                let _ = self.queue_fatal_alert_hs(hs, x509_error_to_alert(e));
                Err(TlsError::X509(e))
            }
        }
    }

    fn emit_cert_request(&mut self, hs: &mut TlsHandshakeScratchWith<C>) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 192];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::CertificateRequest as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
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

            if !hs.local_cert_comp_algs.is_empty() {
                let comp_algs = hs.local_cert_comp_algs.as_slice();
                put_u16(&mut buf, ext::COMPRESS_CERTIFICATE)?;
                #[allow(clippy::cast_possible_truncation)]
                {
                    put_u16(&mut buf, (1 + comp_algs.len() * 2) as u16)?;
                    put_u8(&mut buf, (comp_algs.len() * 2) as u8)?;
                }

                for &alg in comp_algs {
                    put_u16(&mut buf, alg.to_u16())?;
                }
            }

            patch_u16_len(&mut buf, exts_pos)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();

        if res.is_err() {
            return Err(TlsError::BufferFull);
        }

        let msg = buf.as_bytes();
        hs.transcript.update(msg);
        self.seal_into_hs_tx(hs, ContentType::Handshake, msg)
    }

    #[allow(clippy::large_stack_arrays)]
    fn emit_certificate_msg(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        ctx_bytes: &[u8],
        certs: &[&[u8]],
        leaf_ocsp_staple: Option<&[u8]>,
    ) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::Certificate as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
            encode_certificate_body(ctx_bytes, certs, leaf_ocsp_staple, &mut buf)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();

        if res.is_err() {
            return Err(TlsError::BufferFull);
        }

        let msg = buf.as_bytes();
        hs.transcript.update(msg);
        self.seal_into_hs_tx(hs, ContentType::Handshake, msg)
    }

    #[allow(clippy::large_stack_arrays)]
    fn emit_compressed_certificate_msg(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        alg: CertificateCompressionAlgorithm,
        precomp: PrecompressedCert<'_>,
    ) -> Result<(), TlsError> {
        let mut msg_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::CompressedCertificate as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;
            put_u16(&mut buf, alg.to_u16())?;
            put_u24(&mut buf, precomp.uncompressed_len as usize)?;
            put_u24(&mut buf, precomp.compressed.len())?;
            put_slice(&mut buf, precomp.compressed)?;
            patch_u24_len(&mut buf, hs_len_pos)?;
            Ok(())
        })();

        if res.is_err() {
            return Err(TlsError::BufferFull);
        }

        let msg = buf.as_bytes();
        hs.transcript.update(msg);
        self.seal_into_hs_tx(hs, ContentType::Handshake, msg)
    }

    fn emit_cert_verify_msg(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        is_server: bool,
        signing_key: &dyn TlsSigner,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        let th = hs.transcript.current_hash(suite);
        let mut content = [0u8; 160];
        let clen = build_cert_verify_content(is_server, th.as_bytes(), &mut content);

        let mut sig_raw = [MaybeUninit::<u8>::uninit(); 4700];
        let mut sig_buf = ByteBuf::from_uninit_slice(&mut sig_raw);
        let _ = signing_key
            .sign_into(rng, content.get(..clen).unwrap_or(&[]), &mut sig_buf)
            .map_err(|_| TlsError::X509(X509Error::BadSignature))?;
        let sig_bytes = sig_buf.as_bytes();

        let mut msg_raw = [MaybeUninit::<u8>::uninit(); 4736];
        let mut buf = ByteBuf::from_uninit_slice(&mut msg_raw);
        let res = (|| -> Result<(), CapError> {
            put_u8(&mut buf, HandshakeType::CertificateVerify as u8)?;
            let hs_len_pos = buf.len();
            put_u24(&mut buf, 0)?;

            put_u16(
                &mut buf,
                signature_scheme_from_provider(signing_key.scheme()).to_u16(),
            )?;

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
        hs.transcript.update(msg);
        self.seal_into_hs_tx(hs, ContentType::Handshake, msg)
    }

    fn server_on_client_finished(
        &mut self,
        hs: &mut TlsHandshakeScratchWith<C>,
        full_msg: &[u8],
        body: &[u8],
        cfg: &ServerConfigWith<'_, C>,
        now: UnixTimestamp,
        rng: &mut SecureRng,
    ) -> Result<(), TlsError> {
        let suite = self.suite.ok_or(TlsError::Internal)?;
        if body.len() != suite.hash_len() {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecodeError));
        }

        let th = hs.transcript.current_hash(suite);
        let Some(cli_hs) = hs.client_hs_secret.as_ref() else {
            return Err(TlsError::Internal);
        };

        if !verify_finished_data_with::<C>(suite, cli_hs, th.as_bytes(), body) {
            return Err(self.queue_fatal_alert_hs(hs, AlertDescription::DecryptError));
        }

        hs.transcript.update(full_msg);

        let cli_app = HashSecret::from_slice(
            self.read_app_secret
                .expose_secret()
                .get(..suite.hash_len())
                .unwrap_or(&[]),
        );

        let cli_app_mat = TrafficKeyMaterial::derive_with::<C>(suite, &cli_app);
        self.read_cipher = Some(RecordCipherWith::<C>::new(&cli_app_mat));
        hs.client_hs_secret = None;
        hs.server_hs_secret = None;
        hs.peer_pub_key = None;
        self.phase = Phase::Connected;

        if let (true, Some(ring_cell), Some(ks)) = (
            cfg.resumption_enabled(),
            cfg.ticket_keys,
            hs.key_schedule.take(),
        ) {
            let th_cli_fin = hs.transcript.current_hash(suite);
            let res_master = ks.derive_resumption_master_secret_with::<C>(th_cli_fin.as_bytes());
            let sni_copy = hs.sni_full;
            let sni_str = sni_copy.as_ref().map(InlineStr::as_str);
            let peer_auth = self.has_flag(FLAG_PEER_AUTHENTICATED);
            let mut stek_ring = ring_cell.borrow_mut();
            let mut wire_ticket = [0u8; STATELESS_TICKET_WIRE_LEN];

            for nonce_byte in [0u8, 1u8] {
                let nonce = [nonce_byte];
                let age_add = rng.next_u32();
                let psk = derive_psk_from_resumption_master_with::<C>(
                    suite,
                    res_master.as_bytes(),
                    &nonce,
                );

                if let Some(lifetime_secs) = stek_ring.seal_ticket(
                    suite,
                    &psk,
                    now,
                    age_add,
                    sni_str,
                    peer_auth,
                    rng,
                    &mut wire_ticket,
                ) {
                    let mut nst_raw =
                        [MaybeUninit::<u8>::uninit(); 4 + 16 + STATELESS_TICKET_WIRE_LEN];
                    let mut nst_buf = ByteBuf::from_uninit_slice(&mut nst_raw);
                    let ok = (|| -> Result<(), CapError> {
                        put_u8(&mut nst_buf, HandshakeType::NewSessionTicket as u8)?;
                        let len_pos = nst_buf.len();
                        put_u24(&mut nst_buf, 0)?;
                        put_slice(&mut nst_buf, &lifetime_secs.to_be_bytes())?;
                        put_slice(&mut nst_buf, &age_add.to_be_bytes())?;
                        put_u8(&mut nst_buf, 1)?;
                        put_u8(&mut nst_buf, nonce_byte)?;
                        #[allow(clippy::cast_possible_truncation)]
                        put_u16(&mut nst_buf, wire_ticket.len() as u16)?;
                        put_slice(&mut nst_buf, &wire_ticket)?;
                        put_u16(&mut nst_buf, 0)?;
                        patch_u24_len(&mut nst_buf, len_pos)?;
                        Ok(())
                    })();

                    if ok.is_ok() {
                        self.seal_into_hs_tx(hs, ContentType::Handshake, nst_buf.as_bytes())?;
                    }
                }
            }

            wire_ticket.zeroize();
        } else {
            hs.key_schedule = None;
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

fn encode_certificate_body(
    ctx_bytes: &[u8],
    certs: &[&[u8]],
    leaf_ocsp_staple: Option<&[u8]>,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    #[allow(clippy::cast_possible_truncation)]
    put_u8(out, ctx_bytes.len() as u8)?;
    put_slice(out, ctx_bytes)?;
    let list_pos = out.len();
    put_u24(out, 0)?;

    for (idx, &cert_der) in certs.iter().enumerate() {
        put_u24(out, cert_der.len())?;
        put_slice(out, cert_der)?;
        if idx == 0
            && let Some(ocsp) = leaf_ocsp_staple
        {
            let exts_pos = out.len();
            put_u16(out, 0)?;
            put_u16(out, ext::STATUS_REQUEST)?;
            let ed_pos = out.len();
            put_u16(out, 0)?;
            put_u8(out, 1)?;
            put_u24(out, ocsp.len())?;
            put_slice(out, ocsp)?;
            patch_u16_len(out, ed_pos)?;
            patch_u16_len(out, exts_pos)?;
        } else {
            put_u16(out, 0)?;
        }
    }

    patch_u24_len(out, list_pos)?;
    Ok(())
}

#[allow(clippy::large_stack_arrays)]
fn precompress_cert_body_pair<'a>(
    certs: &[&[u8]],
    leaf_ocsp_staple: Option<&[u8]>,
    out_arena: &mut Arena<'a>,
    scratch: &mut Scratch<'_>,
) -> Result<(Option<PrecompressedCert<'a>>, Option<PrecompressedCert<'a>>), TlsError> {
    let mut body_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN - 4];
    let mut body_buf = ByteBuf::from_uninit_slice(&mut body_raw);
    encode_certificate_body(&[], certs, leaf_ocsp_staple, &mut body_buf)
        .map_err(|_| TlsError::BufferFull)?;
    let raw_body = body_buf.as_bytes();
    let Ok(uncompressed_len) = u32::try_from(raw_body.len()) else {
        return Err(TlsError::BufferFull);
    };

    let mut comp_raw = [MaybeUninit::<u8>::uninit(); MAX_HANDSHAKE_MSG_LEN];

    let zstd_opt = {
        let mut comp_buf = ByteBuf::from_uninit_slice(&mut comp_raw);
        let mut sc = scratch.scope();
        let n = zstd_compress_in(raw_body, &mut comp_buf, CompressLevel::Default, &mut sc)
            .map_err(|_| TlsError::BufferFull)?;

        if n > 0 && n < raw_body.len() {
            let stored = out_arena
                .alloc_copied(n, 0u8)
                .map_err(|_| TlsError::BufferFull)?;
            stored.copy_from_slice(comp_buf.as_bytes().get(..n).unwrap_or(&[]));
            Some(PrecompressedCert {
                uncompressed_len,
                compressed: stored,
            })
        } else {
            None
        }
    };

    let zlib_opt = {
        let mut comp_buf = ByteBuf::from_uninit_slice(&mut comp_raw);
        let mut sc = scratch.scope();
        let n = zlib_compress_in(raw_body, &mut comp_buf, CompressLevel::Default, &mut sc)
            .map_err(|_| TlsError::BufferFull)?;

        if n > 0 && n < raw_body.len() {
            let stored = out_arena
                .alloc_copied(n, 0u8)
                .map_err(|_| TlsError::BufferFull)?;
            stored.copy_from_slice(comp_buf.as_bytes().get(..n).unwrap_or(&[]));
            Some(PrecompressedCert {
                uncompressed_len,
                compressed: stored,
            })
        } else {
            None
        }
    };

    Ok((zstd_opt, zlib_opt))
}

fn parse_compress_cert_ext(
    ed: &[u8],
    out: &mut InlineVec<CertificateCompressionAlgorithm, 4>,
) -> Result<(), AlertDescription> {
    let mut r = WireReader::new(ed);
    let list = r.read_vec_u8().ok_or(AlertDescription::DecodeError)?;
    if !r.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
        return Err(AlertDescription::DecodeError);
    }

    let mut lr = WireReader::new(list);
    while let Some(code) = lr.read_u16() {
        if let Some(alg) = CertificateCompressionAlgorithm::from_u16(code)
            && !out.as_slice().contains(&alg)
        {
            let _ = out.try_push(alg);
        }
    }

    Ok(())
}

#[inline(never)]
#[allow(clippy::large_stack_arrays)]
fn zstd_decompress_cert_bounded(
    src: &[u8],
    out: &mut ByteBuf<'_>,
    exact_len: usize,
) -> Result<usize, AlertDescription> {
    let mut lit_scratch = [0u8; MAX_HANDSHAKE_MSG_LEN - 4];
    let slice = lit_scratch.get_mut(..exact_len).unwrap_or(&mut []);
    zstd_decompress_with_scratch(src, out, exact_len, slice)
        .map_err(|_| AlertDescription::BadCertificate)
}

fn decompress_compressed_cert_body(
    body: &[u8],
    advertised_algs: &[CertificateCompressionAlgorithm],
    out: &mut ByteBuf<'_>,
) -> Result<(), AlertDescription> {
    if advertised_algs.is_empty() {
        return Err(AlertDescription::UnexpectedMessage);
    }

    let mut r = WireReader::new(body);
    let alg_raw = r.read_u16().ok_or(AlertDescription::DecodeError)?;
    let uncomp_len = r.read_u24().ok_or(AlertDescription::DecodeError)?;
    let comp_data = r.read_vec_u24().ok_or(AlertDescription::DecodeError)?;
    if !r.is_empty() || comp_data.is_empty() {
        return Err(AlertDescription::DecodeError);
    }

    let Some(alg) = CertificateCompressionAlgorithm::from_u16(alg_raw) else {
        return Err(AlertDescription::IllegalParameter);
    };

    if !advertised_algs.contains(&alg) {
        return Err(AlertDescription::IllegalParameter);
    }

    if uncomp_len == 0 || uncomp_len > MAX_HANDSHAKE_MSG_LEN - 4 {
        return Err(AlertDescription::BadCertificate);
    }

    let written = match alg {
        CertificateCompressionAlgorithm::Zlib => zlib_decompress(comp_data, out, uncomp_len)
            .map_err(|_| AlertDescription::BadCertificate)?,
        CertificateCompressionAlgorithm::Zstd => {
            zstd_decompress_cert_bounded(comp_data, out, uncomp_len)?
        }
    };

    if written != uncomp_len {
        return Err(AlertDescription::BadCertificate);
    }

    Ok(())
}

fn parse_certificate_msg<'a>(
    body: &'a [u8],
    expected_ctx: &[u8],
    allow_status_request: bool,
    out: &mut InlineVec<&'a [u8], MAX_CHAIN_DEPTH>,
) -> Result<Option<&'a [u8]>, AlertDescription> {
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
    let mut leaf_ocsp: Option<&'a [u8]> = None;
    let mut cert_idx = 0usize;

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
            let ed = er.read_vec_u16().ok_or(AlertDescription::DecodeError)?;
            if et == ext::STATUS_REQUEST {
                if !allow_status_request {
                    return Err(AlertDescription::UnsupportedExtension);
                }

                let mut sr = WireReader::new(ed);
                let st_type = sr.read_u8().ok_or(AlertDescription::DecodeError)?;
                if st_type != 1 {
                    return Err(AlertDescription::IllegalParameter);
                }

                let ocsp_der = sr.read_vec_u24().ok_or(AlertDescription::DecodeError)?;
                if !sr.is_empty() || ocsp_der.is_empty() {
                    return Err(AlertDescription::DecodeError);
                }

                if cert_idx == 0 {
                    leaf_ocsp = Some(ocsp_der);
                }
            } else if et != ext::SIGNED_CERTIFICATE_TIMESTAMP {
                return Err(AlertDescription::UnsupportedExtension);
            }
        }

        let _ = out
            .try_push(cert_der)
            .map_err(|_| AlertDescription::BadCertificate)?;
        cert_idx += 1;
    }

    Ok(leaf_ocsp)
}

const fn x509_error_to_alert(e: X509Error) -> AlertDescription {
    match e {
        X509Error::Expired | X509Error::NotYetValid => AlertDescription::CertificateExpired,
        X509Error::CertificateRevoked => AlertDescription::CertificateRevoked,
        X509Error::OcspInvalid | X509Error::OcspUnknownStatus => {
            AlertDescription::BadCertificateStatusResponse
        }
        X509Error::UnknownIssuer => AlertDescription::UnknownCa,
        X509Error::UnsupportedAlgorithm | X509Error::UnknownCriticalExtension => {
            AlertDescription::UnsupportedCertificate
        }
        _ => AlertDescription::BadCertificate,
    }
}
