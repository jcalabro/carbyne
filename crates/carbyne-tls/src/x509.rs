//! Strict RFC 5280 / 6125 / 9525 / 9881 X.509 v3 DER parser, chain verifier, PEM decoder,
//! and deterministic DER certificate builder (Ed25519 + ML-DSA-44/65/87).

#[cfg(all(target_os = "linux", not(miri)))]
use core::ffi::CStr;
use core::fmt;
use core::hash::Hasher as _;
use core::mem::MaybeUninit;

use carbyne_alloc::Arena;
use carbyne_bytes::ByteBuf;
#[cfg(feature = "native-crypto")]
use carbyne_bytes::InlineStr;
use carbyne_collections::InlineVec;
#[cfg(feature = "native-crypto")]
use carbyne_crypto::NativeCrypto;
#[cfg(feature = "native-crypto")]
use carbyne_crypto::asn1::{
    self, write_der_bit_string, write_der_null, write_der_oid, write_der_positive_integer,
    write_der_tlv, write_spki_no_params,
};
use carbyne_crypto::asn1::{DerError, DerReader, oid, tag};
#[cfg(feature = "native-crypto")]
use carbyne_crypto::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
#[cfg(feature = "native-crypto")]
use carbyne_crypto::mldsa::{MlDsa44SigningKey, MlDsa65SigningKey, MlDsa87SigningKey};
#[cfg(feature = "native-crypto")]
use carbyne_crypto::p256::{EcdsaP256SigningKey, EcdsaP256VerifyingKey};
#[cfg(feature = "native-crypto")]
use carbyne_crypto::p384::{EcdsaP384SigningKey, EcdsaP384VerifyingKey};
use carbyne_crypto::provider::{
    CryptoProvider, ProviderError, ProviderRsaHash, StreamingHash, TlsVerifyScheme, X509VerifyAlg,
    parse_rsassa_pss_params,
};
use carbyne_crypto::secret::Zeroize;
#[cfg(feature = "native-crypto")]
use carbyne_crypto::sha2::Sha256;
#[cfg(feature = "native-crypto")]
use carbyne_crypto::subtle::ct_eq;
use carbyne_encoding::base64;
use carbyne_hash::SipHasher13;
use carbyne_net::{DnsName, IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(feature = "native-crypto")]
use carbyne_rand::Rng;
use carbyne_time::UnixTimestamp;
#[cfg(feature = "native-crypto")]
use carbyne_time::civil::DateTime;
use carbyne_time::civil::{Date, TimeOfDay};

use crate::wire::SignatureScheme;

/// Maximum certificate chain depth verified (leaf + intermediates + root).
pub const MAX_CHAIN_DEPTH: usize = 8;

/// Maximum cryptographic signature verifications allowed across all DFS path-building attempts
/// on a single `verify_cert_chain` call (bounds adversarial cross-sign graph amplification).
pub const MAX_PATH_SIGNATURE_CHECKS: u8 = 16;

/// Default clock-skew tolerance applied to OCSP `thisUpdate` / `nextUpdate` freshness checks (`5m`).
pub const OCSP_CLOCK_SKEW_SECS: i64 = 300;

/// Maximum age allowed for an OCSP `SingleResponse` that omits `nextUpdate` (`7d`).
const OCSP_MAX_AGE_WITHOUT_NEXT_UPDATE_SECS: i64 = 7 * 86_400;

/// Maximum extensions inspected per X.509 certificate.
const MAX_EXTENSIONS: usize = 32;

/// Maximum permitted/excluded subtrees per `NameConstraints` extension.
const MAX_CONSTRAINTS: usize = 16;

// X.509 extension, EKU, & OCSP OID DER values (raw content without tag/length).
const OID_EXT_SKI: &[u8] = &[0x55, 0x1D, 0x0E]; // 2.5.29.14
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15
const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19
const OID_EXT_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x1E]; // 2.5.29.30
const OID_EXT_CRL_DP: &[u8] = &[0x55, 0x1D, 0x1F]; // 2.5.29.31
const OID_EXT_CERT_POLICIES: &[u8] = &[0x55, 0x1D, 0x20]; // 2.5.29.32
const OID_EXT_POLICY_MAPPINGS: &[u8] = &[0x55, 0x1D, 0x21]; // 2.5.29.33
const OID_EXT_AKI: &[u8] = &[0x55, 0x1D, 0x23]; // 2.5.29.35
const OID_EXT_POLICY_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x24]; // 2.5.29.36
const OID_EXT_EKU: &[u8] = &[0x55, 0x1D, 0x25]; // 2.5.29.37
const OID_EXT_INHIBIT_ANY_POLICY: &[u8] = &[0x55, 0x1D, 0x36]; // 2.5.29.54
const OID_EXT_AIA: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]; // 1.3.6.1.5.5.7.1.1

const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const OID_EKU_OCSP_SIGNING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
const OID_EKU_ANY: &[u8] = &[0x55, 0x1D, 0x25, 0x00];
const OID_OCSP_BASIC: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OID_EXT_OCSP_NOCHECK: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05];
const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A]; // 1.3.14.3.2.26 (`id-sha1`)

#[cfg(feature = "native-crypto")]
const OID_ATTR_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3

/// Purpose for which an end-entity X.509 certificate is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyPurpose<'a> {
    /// TLS server authentication — always binds verification to a validated [`ServerName`].
    ServerAuth(&'a ServerName),

    /// TLS mTLS client authentication.
    ClientAuth,
}

/// Validated TLS peer identity (DNS hostname or IP address).
///
/// Enforces RFC 6066 §3 automatically: DNS hostnames are sent in SNI and matched against `dNSName`
/// SANs; IP literals are NEVER sent in SNI and are matched strictly against `iPAddress` SANs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ServerName {
    Dns(DnsName),
    Ip(IpAddr),
}

impl ServerName {
    /// Parses either an IPv4/IPv6 literal (including bracketed `"[::1]"`) or a validated RFC 1123/3696 DNS hostname.
    pub fn parse(input: &str) -> Result<Self, X509Error> {
        if let Some(bracketed) = input.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let ip = IpAddr::parse_str(bracketed).map_err(|_| X509Error::InvalidServerName)?;
            if !matches!(ip, IpAddr::V6(_)) {
                return Err(X509Error::InvalidServerName);
            }

            return Ok(Self::Ip(ip));
        }

        if let Ok(ip) = IpAddr::parse_str(input) {
            return Ok(Self::Ip(ip));
        }

        let name = DnsName::parse_hostname(input).map_err(|_| X509Error::InvalidServerName)?;
        for label in name.as_str().split('.') {
            if label.len() >= 4
                && label
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case("xn--"))
                && !validate_punycode_alabel(label)
            {
                return Err(X509Error::InvalidServerName);
            }
        }

        Ok(Self::Dns(name))
    }

    #[must_use]
    #[inline]
    pub const fn from_ip(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }

    /// Returns the DNS hostname bytes to emit in TLS SNI (`None` for IP addresses per RFC 6066 §3).
    #[must_use]
    #[inline]
    pub const fn sni_hostname(&self) -> Option<&str> {
        match self {
            Self::Dns(name) => Some(name.as_str()),
            Self::Ip(_) => None,
        }
    }
}

/// Errors produced by X.509 parsing, PEM decoding, or chain verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Error {
    Der(DerError),
    InvalidVersion,
    AlgorithmMismatch,
    UnsupportedAlgorithm,
    InvalidTime,
    NotYetValid,
    Expired,
    InvalidExtension,
    DuplicateExtension,
    UnknownCriticalExtension,
    NotACa,
    PathLenExceeded,
    InvalidKeyUsage,
    InvalidExtendedKeyUsage,
    HostnameMismatch,
    NameConstraintViolation,
    InvalidPublicKey,
    BadSignature,
    UnknownIssuer,
    ChainTooLong,
    EmptyChain,
    InvalidServerName,
    CertificateRevoked,
    OcspInvalid,
    OcspUnknownStatus,
    PemFormat,
    BufferTooSmall,
}

impl From<DerError> for X509Error {
    #[inline]
    fn from(e: DerError) -> Self {
        Self::Der(e)
    }
}

impl fmt::Display for X509Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(e) => write!(f, "ASN.1 DER error: {e}"),
            Self::InvalidVersion => f.write_str("invalid X.509 certificate version"),
            Self::AlgorithmMismatch => {
                f.write_str("X.509 outer and TBS signature algorithms differ")
            }
            Self::UnsupportedAlgorithm => f.write_str("unsupported X.509 algorithm"),
            Self::InvalidTime => f.write_str("invalid X.509 validity timestamp"),
            Self::NotYetValid => f.write_str("X.509 certificate is not yet valid"),
            Self::Expired => f.write_str("X.509 certificate has expired"),
            Self::InvalidExtension => f.write_str("malformed X.509 extension"),
            Self::DuplicateExtension => f.write_str("duplicate X.509 extension OID"),
            Self::UnknownCriticalExtension => f.write_str("unrecognized critical X.509 extension"),
            Self::NotACa => f.write_str("issuer certificate is not a CA"),
            Self::PathLenExceeded => {
                f.write_str("X.509 BasicConstraints pathLenConstraint exceeded")
            }
            Self::InvalidKeyUsage => f.write_str("X.509 KeyUsage forbids operation"),
            Self::InvalidExtendedKeyUsage => {
                f.write_str("X.509 ExtendedKeyUsage forbids verification purpose")
            }
            Self::HostnameMismatch => {
                f.write_str("X.509 SubjectAltName does not match target server name")
            }
            Self::NameConstraintViolation => f.write_str("X.509 NameConstraints violation"),
            Self::InvalidPublicKey => f.write_str("invalid X.509 SubjectPublicKeyInfo or key"),
            Self::BadSignature => f.write_str("X.509 cryptographic signature verification failed"),
            Self::UnknownIssuer => f.write_str("no trusted X.509 issuer found in TrustStore"),
            Self::ChainTooLong => f.write_str("X.509 certificate chain exceeds MAX_CHAIN_DEPTH"),
            Self::EmptyChain => f.write_str("empty X.509 certificate chain"),
            Self::InvalidServerName => f.write_str("invalid TLS server name"),
            Self::CertificateRevoked => f.write_str("X.509 certificate has been revoked"),
            Self::OcspInvalid => f.write_str("invalid or stale RFC 6960 OCSP response"),
            Self::OcspUnknownStatus => {
                f.write_str("OCSP responder reported unknown certificate status")
            }
            Self::PemFormat => f.write_str("malformed RFC 7468 PEM input"),
            Self::BufferTooSmall => f.write_str("X.509 output or arena buffer too small"),
        }
    }
}

impl core::error::Error for X509Error {}

/// Signature algorithm identified in an X.509 `AlgorithmIdentifier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertSigAlg {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Ed25519,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    RsaPkcs1(ProviderRsaHash),

    RsaPss {
        hash: ProviderRsaHash,
        salt_len: usize,
    },
}

impl CertSigAlg {
    const fn to_provider_alg(self) -> X509VerifyAlg {
        match self {
            Self::MlDsa44 => X509VerifyAlg::MlDsa44,
            Self::MlDsa65 => X509VerifyAlg::MlDsa65,
            Self::MlDsa87 => X509VerifyAlg::MlDsa87,
            Self::Ed25519 => X509VerifyAlg::Ed25519,
            Self::EcdsaSha256 => X509VerifyAlg::EcdsaSha256,
            Self::EcdsaSha384 => X509VerifyAlg::EcdsaSha384,
            Self::EcdsaSha512 => X509VerifyAlg::EcdsaSha512,
            Self::RsaPkcs1(h) => X509VerifyAlg::RsaPkcs1(h),
            Self::RsaPss { hash, salt_len } => X509VerifyAlg::RsaPss { hash, salt_len },
        }
    }

    /// Returns `true` if this X.509 certificate signature algorithm is accepted by at least one
    /// TLS 1.3 `SignatureScheme` in `schemes` (`signature_algorithms_cert` or fallback
    /// `signature_algorithms`, RFC 8446 §4.2.3).
    #[must_use]
    pub fn matches_any_tls_cert_scheme(self, schemes: &[SignatureScheme]) -> bool {
        match self {
            Self::MlDsa44 => schemes.contains(&SignatureScheme::MlDsa44),
            Self::MlDsa65 => schemes.contains(&SignatureScheme::MlDsa65),
            Self::MlDsa87 => schemes.contains(&SignatureScheme::MlDsa87),
            Self::Ed25519 => schemes.contains(&SignatureScheme::Ed25519),
            Self::EcdsaSha256 => schemes.contains(&SignatureScheme::EcdsaSecp256r1Sha256),
            Self::EcdsaSha384 => schemes.contains(&SignatureScheme::EcdsaSecp384r1Sha384),
            Self::EcdsaSha512 => false,
            Self::RsaPkcs1(ProviderRsaHash::Sha256) => {
                schemes.contains(&SignatureScheme::RsaPkcs1Sha256)
            }
            Self::RsaPkcs1(ProviderRsaHash::Sha384) => {
                schemes.contains(&SignatureScheme::RsaPkcs1Sha384)
            }
            Self::RsaPkcs1(ProviderRsaHash::Sha512) => {
                schemes.contains(&SignatureScheme::RsaPkcs1Sha512)
            }
            Self::RsaPss {
                hash: ProviderRsaHash::Sha256,
                ..
            } => {
                schemes.contains(&SignatureScheme::RsaPssRsaeSha256)
                    || schemes.contains(&SignatureScheme::RsaPssPssSha256)
            }
            Self::RsaPss {
                hash: ProviderRsaHash::Sha384,
                ..
            } => {
                schemes.contains(&SignatureScheme::RsaPssRsaeSha384)
                    || schemes.contains(&SignatureScheme::RsaPssPssSha384)
            }
            Self::RsaPss {
                hash: ProviderRsaHash::Sha512,
                ..
            } => {
                schemes.contains(&SignatureScheme::RsaPssRsaeSha512)
                    || schemes.contains(&SignatureScheme::RsaPssPssSha512)
            }
        }
    }
}

/// Parsed X.509 v3 certificate view (zero-copy over DER slice).
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub struct ParsedCert<'a> {
    pub raw_der: &'a [u8],
    pub tbs_raw: &'a [u8],
    pub sig_alg: CertSigAlg,
    pub signature: &'a [u8],
    pub version: u8,
    pub serial_raw: &'a [u8],
    pub issuer_raw: &'a [u8],
    pub subject_raw: &'a [u8],
    pub not_before: UnixTimestamp,
    pub not_after: UnixTimestamp,
    pub spki_raw: &'a [u8],
    pub ski: Option<&'a [u8]>,
    pub aki: Option<&'a [u8]>,
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
    pub has_key_usage: bool,
    pub ku_digital_signature: bool,
    pub ku_key_cert_sign: bool,
    pub ku_crl_sign: bool,
    pub has_eku: bool,
    pub eku_server_auth: bool,
    pub eku_client_auth: bool,
    pub eku_ocsp_signing: bool,
    pub has_ocsp_nocheck: bool,
    pub san_raw: Option<&'a [u8]>,
    pub name_constraints_raw: Option<&'a [u8]>,
}

const fn map_tls_scheme(scheme: SignatureScheme) -> Option<TlsVerifyScheme> {
    match scheme {
        SignatureScheme::MlDsa44 => Some(TlsVerifyScheme::MlDsa44),
        SignatureScheme::MlDsa65 => Some(TlsVerifyScheme::MlDsa65),
        SignatureScheme::MlDsa87 => Some(TlsVerifyScheme::MlDsa87),
        SignatureScheme::Ed25519 => Some(TlsVerifyScheme::Ed25519),
        SignatureScheme::EcdsaSecp256r1Sha256 => Some(TlsVerifyScheme::EcdsaSecp256r1Sha256),
        SignatureScheme::EcdsaSecp384r1Sha384 => Some(TlsVerifyScheme::EcdsaSecp384r1Sha384),
        SignatureScheme::RsaPssRsaeSha256 => Some(TlsVerifyScheme::RsaPssRsaeSha256),
        SignatureScheme::RsaPssRsaeSha384 => Some(TlsVerifyScheme::RsaPssRsaeSha384),
        SignatureScheme::RsaPssRsaeSha512 => Some(TlsVerifyScheme::RsaPssRsaeSha512),
        SignatureScheme::RsaPssPssSha256 => Some(TlsVerifyScheme::RsaPssPssSha256),
        SignatureScheme::RsaPssPssSha384 => Some(TlsVerifyScheme::RsaPssPssSha384),
        SignatureScheme::RsaPssPssSha512 => Some(TlsVerifyScheme::RsaPssPssSha512),
        SignatureScheme::RsaPkcs1Sha256
        | SignatureScheme::RsaPkcs1Sha384
        | SignatureScheme::RsaPkcs1Sha512 => None,
    }
}

pub(crate) const fn signature_scheme_from_provider(scheme: TlsVerifyScheme) -> SignatureScheme {
    match scheme {
        TlsVerifyScheme::MlDsa44 => SignatureScheme::MlDsa44,
        TlsVerifyScheme::MlDsa65 => SignatureScheme::MlDsa65,
        TlsVerifyScheme::MlDsa87 => SignatureScheme::MlDsa87,
        TlsVerifyScheme::Ed25519 => SignatureScheme::Ed25519,
        TlsVerifyScheme::EcdsaSecp256r1Sha256 => SignatureScheme::EcdsaSecp256r1Sha256,
        TlsVerifyScheme::EcdsaSecp384r1Sha384 => SignatureScheme::EcdsaSecp384r1Sha384,
        TlsVerifyScheme::RsaPssRsaeSha256 => SignatureScheme::RsaPssRsaeSha256,
        TlsVerifyScheme::RsaPssRsaeSha384 => SignatureScheme::RsaPssRsaeSha384,
        TlsVerifyScheme::RsaPssRsaeSha512 => SignatureScheme::RsaPssRsaeSha512,
        TlsVerifyScheme::RsaPssPssSha256 => SignatureScheme::RsaPssPssSha256,
        TlsVerifyScheme::RsaPssPssSha384 => SignatureScheme::RsaPssPssSha384,
        TlsVerifyScheme::RsaPssPssSha512 => SignatureScheme::RsaPssPssSha512,
    }
}

const fn map_provider_verify_err(err: ProviderError) -> X509Error {
    match err {
        ProviderError::UnsupportedAlgorithm => X509Error::UnsupportedAlgorithm,
        ProviderError::InvalidKey => X509Error::InvalidPublicKey,
        _ => X509Error::BadSignature,
    }
}

/// Parsed verified public key extracted from an X.509 `SubjectPublicKeyInfo`,
/// parameterized by [`CryptoProvider`].
pub struct CertPublicKeyWith<C: CryptoProvider>(C::VerifyingKey);

/// Default parsed verified public key backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type CertPublicKey = CertPublicKeyWith<NativeCrypto>;

impl<C: CryptoProvider> fmt::Debug for CertPublicKeyWith<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CertPublicKey").field(&self.0).finish()
    }
}

impl<C: CryptoProvider> CertPublicKeyWith<C> {
    /// Parses a supported public key from raw X.509 `SubjectPublicKeyInfo` DER bytes.
    pub fn from_spki_der(spki: &[u8]) -> Result<Self, X509Error> {
        C::parse_verifying_key_spki(spki)
            .map(Self)
            .map_err(|e| match e {
                ProviderError::UnsupportedAlgorithm => X509Error::UnsupportedAlgorithm,
                _ => X509Error::InvalidPublicKey,
            })
    }

    /// Verifies a TLS 1.3 `CertificateVerify` signature per RFC 8446 §4.4.3.
    ///
    /// Strictly rejects RSA PKCS#1 v1.5 schemes and mismatched key/scheme combinations.
    pub fn verify_tls_cert_verify(
        &self,
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), X509Error> {
        if !scheme.allowed_in_cert_verify() {
            return Err(X509Error::UnsupportedAlgorithm);
        }

        let Some(p_scheme) = map_tls_scheme(scheme) else {
            return Err(X509Error::UnsupportedAlgorithm);
        };

        C::verify_tls_cert_verify(&self.0, p_scheme, content, signature)
            .map_err(map_provider_verify_err)
    }

    /// Verifies an X.509 certificate signature (`tbs_raw` signed under `alg`).
    pub fn verify_cert_signature(
        &self,
        alg: CertSigAlg,
        tbs_raw: &[u8],
        signature: &[u8],
    ) -> Result<(), X509Error> {
        C::verify_x509_signature(&self.0, alg.to_provider_alg(), tbs_raw, signature)
            .map_err(|_| X509Error::BadSignature)
    }
}

/// Parses an X.509 certificate in strict ITU-T X.690 DER format.
#[allow(clippy::too_many_lines)]
pub fn parse_cert_der(raw_der: &[u8]) -> Result<ParsedCert<'_>, X509Error> {
    let mut top = DerReader::new(raw_der);
    let cert_body = top.read_tagged(tag::SEQUENCE)?;
    top.finish()?;

    let mut cr = DerReader::new(cert_body);
    // Capture exact TBS DER TLV bytes (tag + length + content) for signature verification.
    let tbs_start_rem = cr.remaining();
    let tbs_body = cr.read_tagged(tag::SEQUENCE)?;
    let tbs_consumed = tbs_start_rem.len().saturating_sub(cr.remaining().len());
    let tbs_raw = tbs_start_rem
        .get(..tbs_consumed)
        .ok_or(X509Error::Der(DerError::Truncated))?;

    let outer_alg_rem = cr.remaining();
    let outer_alg_body = cr.read_tagged(tag::SEQUENCE)?;
    let outer_alg_len = outer_alg_rem.len().saturating_sub(cr.remaining().len());
    let outer_alg_raw = outer_alg_rem
        .get(..outer_alg_len)
        .ok_or(X509Error::Der(DerError::Truncated))?;

    let signature = cr.read_bit_string_bytes()?;
    cr.finish()?;

    let mut tr = DerReader::new(tbs_body);
    // Optional [0] EXPLICIT Version (DEFAULT v1 = 0).
    let version = if tr.peek_tag() == Some(tag::context_constructed(0)) {
        let v_bytes = tr.read_nested(tag::context_constructed(0), DerReader::read_integer_bytes)?;
        if v_bytes.len() != 1 {
            return Err(X509Error::InvalidVersion);
        }

        let v = v_bytes.first().copied().unwrap_or(0);
        if v > 2 {
            return Err(X509Error::InvalidVersion);
        }

        v
    } else {
        0
    };

    // serialNumber (INTEGER — allow any non-empty DER integer; some legacy CAs emit 0 or negative).
    let serial_raw = tr.read_integer_bytes()?;

    // tbs.signature AlgorithmIdentifier MUST match outer signatureAlgorithm byte-for-byte!
    let inner_alg_rem = tr.remaining();
    let _inner_alg_body = tr.read_tagged(tag::SEQUENCE)?;
    let inner_alg_len = inner_alg_rem.len().saturating_sub(tr.remaining().len());
    let inner_alg_raw = inner_alg_rem
        .get(..inner_alg_len)
        .ok_or(X509Error::Der(DerError::Truncated))?;
    if inner_alg_raw != outer_alg_raw {
        return Err(X509Error::AlgorithmMismatch);
    }

    // issuer Name (keep raw TLV for exact byte comparison in chain building).
    let issuer_rem = tr.remaining();
    let issuer_body = tr.read_tagged(tag::SEQUENCE)?;
    validate_x509_name_body(issuer_body, false)?;
    let issuer_raw = issuer_rem
        .get(..issuer_rem.len().saturating_sub(tr.remaining().len()))
        .ok_or(X509Error::Der(DerError::Truncated))?;

    // validity SEQUENCE { notBefore Time, notAfter Time }
    let (not_before, not_after) = tr.read_sequence(|vr| {
        let nb = parse_x509_time(vr)?;
        let na = parse_x509_time(vr)?;
        Ok((nb, na))
    })?;

    if not_before > not_after {
        return Err(X509Error::InvalidTime);
    }

    // subject Name (keep raw TLV).
    let subject_rem = tr.remaining();
    let subject_body = tr.read_tagged(tag::SEQUENCE)?;
    validate_x509_name_body(subject_body, true)?;
    let subject_raw = subject_rem
        .get(..subject_rem.len().saturating_sub(tr.remaining().len()))
        .ok_or(X509Error::Der(DerError::Truncated))?;

    // subjectPublicKeyInfo (keep raw TLV, eagerly validating outer SPKI DER layout).
    let spki_rem = tr.remaining();
    let spki_body = tr.read_tagged(tag::SEQUENCE)?;
    validate_spki_body(spki_body)?;
    let spki_raw = spki_rem
        .get(..spki_rem.len().saturating_sub(tr.remaining().len()))
        .ok_or(X509Error::Der(DerError::Truncated))?;

    // Optional issuerUniqueID [1] IMPLICIT BIT STRING, subjectUniqueID [2] IMPLICIT BIT STRING.
    if tr.peek_tag() == Some(tag::context_primitive(1)) {
        if version == 0 {
            return Err(X509Error::InvalidVersion);
        }

        let uid = tr.read_tagged(tag::context_primitive(1))?;
        validate_implicit_bit_string(uid)?;
    }

    if tr.peek_tag() == Some(tag::context_primitive(2)) {
        if version == 0 {
            return Err(X509Error::InvalidVersion);
        }

        let uid = tr.read_tagged(tag::context_primitive(2))?;
        validate_implicit_bit_string(uid)?;
    }

    // Optional extensions [3] EXPLICIT SEQUENCE OF Extension (v3 only).
    let mut ski: Option<&[u8]> = None;
    let mut aki: Option<&[u8]> = None;
    let mut is_ca = false;
    let mut path_len_constraint: Option<u32> = None;
    let mut has_key_usage = false;
    let mut ku_digital_signature = false;
    let mut ku_key_cert_sign = false;
    let mut ku_crl_sign = false;
    let mut has_eku = false;
    let mut eku_server_auth = false;
    let mut eku_client_auth = false;
    let mut eku_ocsp_signing = false;
    let mut has_ocsp_nocheck = false;
    let mut san_raw: Option<&[u8]> = None;
    let mut san_critical = false;
    let mut name_constraints_raw: Option<&[u8]> = None;

    if tr.peek_tag() == Some(tag::context_constructed(3)) {
        if version != 2 {
            return Err(X509Error::InvalidVersion);
        }

        let ext_seq = tr.read_nested(tag::context_constructed(3), |er| {
            er.read_tagged(tag::SEQUENCE)
        })?;

        if ext_seq.is_empty() {
            return Err(X509Error::InvalidExtension);
        }

        let mut er = DerReader::new(ext_seq);
        let mut seen_oids: InlineVec<&[u8], MAX_EXTENSIONS> = InlineVec::new();
        while !er.is_empty() {
            let ext_body = er.read_tagged(tag::SEQUENCE)?;
            let mut xr = DerReader::new(ext_body);
            let ext_oid = xr.read_oid()?;
            if seen_oids.as_slice().contains(&ext_oid) {
                return Err(X509Error::DuplicateExtension);
            }

            if seen_oids.try_push(ext_oid).is_err() {
                return Err(X509Error::InvalidExtension);
            }

            let critical = if xr.peek_tag() == Some(tag::BOOLEAN) {
                let c = xr.read_bool()?;
                // DER default value (false) must not be explicitly encoded; still tolerate non-critical?
                // Strict RFC 5280 DER rejects default `false`, so enforce `c == true`!
                if !c {
                    return Err(X509Error::InvalidExtension);
                }

                true
            } else {
                false
            };

            let val = xr.read_octet_string()?;
            xr.finish()?;

            if ext_oid == OID_EXT_BASIC_CONSTRAINTS {
                let (ca, plen) = parse_basic_constraints(val)?;
                is_ca = ca;
                path_len_constraint = plen;
            } else if ext_oid == OID_EXT_KEY_USAGE {
                let (ds, kcs, crls) = parse_key_usage(val)?;
                has_key_usage = true;
                ku_digital_signature = ds;
                ku_key_cert_sign = kcs;
                ku_crl_sign = crls;
            } else if ext_oid == OID_EXT_EKU {
                let (sa, ca, ocsp_sig) = parse_eku(val)?;
                has_eku = true;
                eku_server_auth = sa;
                eku_client_auth = ca;
                eku_ocsp_signing = ocsp_sig;
            } else if ext_oid == OID_EXT_SKI {
                if critical {
                    return Err(X509Error::InvalidExtension);
                }

                ski = Some(parse_ski_der(val)?);
            } else if ext_oid == OID_EXT_AKI {
                if critical {
                    return Err(X509Error::InvalidExtension);
                }

                aki = parse_aki_der(val)?;
            } else if ext_oid == OID_EXT_OCSP_NOCHECK {
                if !val.is_empty() {
                    let mut nr = DerReader::new(val);
                    nr.read_null()?;
                    nr.finish()?;
                }

                has_ocsp_nocheck = true;
            } else if ext_oid == OID_EXT_SAN {
                // Validate SAN SEQUENCE structure eagerly.
                validate_san_der(val)?;
                san_raw = Some(val);
                san_critical = critical;
            } else if ext_oid == OID_EXT_NAME_CONSTRAINTS {
                validate_name_constraints_der(val)?;
                name_constraints_raw = Some(val);
            } else if ext_oid == OID_EXT_AIA {
                if critical {
                    return Err(X509Error::InvalidExtension);
                }

                validate_aia_der(val)?;
            } else if ext_oid == OID_EXT_CRL_DP {
                if critical {
                    return Err(X509Error::UnknownCriticalExtension);
                }

                validate_crl_dp_der(val)?;
            } else if ext_oid == OID_EXT_CERT_POLICIES {
                if critical {
                    return Err(X509Error::UnknownCriticalExtension);
                }

                validate_cert_policies_der(val)?;
            } else if ext_oid == OID_EXT_POLICY_MAPPINGS {
                if critical {
                    return Err(X509Error::UnknownCriticalExtension);
                }

                validate_policy_mappings_der(val)?;
            } else if ext_oid == OID_EXT_POLICY_CONSTRAINTS {
                if critical {
                    return Err(X509Error::UnknownCriticalExtension);
                }

                validate_policy_constraints_der(val)?;
            } else if ext_oid == OID_EXT_INHIBIT_ANY_POLICY {
                if critical {
                    return Err(X509Error::UnknownCriticalExtension);
                }

                let mut ir = DerReader::new(val);
                let _ = ir.read_positive_integer()?;
                ir.finish()?;
            } else if critical {
                return Err(X509Error::UnknownCriticalExtension);
            }
        }
    }

    tr.finish()?;

    // RFC 5280 §4.1.2.6 / §4.2.1.6: if `subject` is empty, `cA` must be false and `SAN` must be critical.
    if subject_body.is_empty() && (is_ca || san_raw.is_none() || !san_critical) {
        return Err(X509Error::InvalidExtension);
    }

    let sig_alg = parse_sig_alg(outer_alg_body, spki_raw)?;

    Ok(ParsedCert {
        raw_der,
        tbs_raw,
        sig_alg,
        signature,
        version,
        serial_raw,
        issuer_raw,
        subject_raw,
        not_before,
        not_after,
        spki_raw,
        ski,
        aki,
        is_ca,
        path_len_constraint,
        has_key_usage,
        ku_digital_signature,
        ku_key_cert_sign,
        ku_crl_sign,
        has_eku,
        eku_server_auth,
        eku_client_auth,
        eku_ocsp_signing,
        has_ocsp_nocheck,
        san_raw,
        name_constraints_raw,
    })
}

fn validate_x509_name_body(name_body: &[u8], allow_empty: bool) -> Result<(), DerError> {
    if name_body.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err(DerError::UnsupportedTag)
        };
    }

    let mut nr = DerReader::new(name_body);
    while !nr.is_empty() {
        let rdn_set = nr.read_tagged(tag::SET)?;
        if rdn_set.is_empty() {
            return Err(DerError::UnsupportedTag);
        }

        let mut sr = DerReader::new(rdn_set);
        while !sr.is_empty() {
            let atv = sr.read_tagged(tag::SEQUENCE)?;
            let mut ar = DerReader::new(atv);
            let _attr_oid = ar.read_oid()?;
            let val_raw = ar.remaining();
            let _ = ar.read_tlv()?;
            ar.finish()?;
            validate_x509_any_tlv(val_raw, 0)?;
        }
    }

    Ok(())
}

#[inline]
const fn is_x509_printable_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b' ' | b'\''
                | b'('
                | b')'
                | b'+'
                | b','
                | b'-'
                | b'.'
                | b'/'
                | b':'
                | b'='
                | b'?'
                | b'*'
                | b'&'
        )
}

const fn validate_implicit_integer(body: &[u8]) -> Result<(), DerError> {
    let Some((&b0, rest)) = body.split_first() else {
        return Err(DerError::NonCanonicalInteger);
    };

    if let Some((&b1, _)) = rest.split_first()
        && ((b0 == 0x00 && (b1 & 0x80) == 0) || (b0 == 0xFF && (b1 & 0x80) != 0))
    {
        return Err(DerError::NonCanonicalInteger);
    }

    Ok(())
}

const fn validate_implicit_oid(body: &[u8]) -> Result<(), DerError> {
    let Some((_, mut rest)) = body.split_first() else {
        return Err(DerError::InvalidOid);
    };

    let Some(&last) = body.last() else {
        return Err(DerError::InvalidOid);
    };

    if (last & 0x80) != 0 {
        return Err(DerError::InvalidOid);
    }

    let mut at_arc_start = true;
    while let Some((&b, next)) = rest.split_first() {
        rest = next;
        if at_arc_start && b == 0x80 {
            return Err(DerError::InvalidOid);
        }

        at_arc_start = (b & 0x80) == 0;
    }

    Ok(())
}

fn validate_der_children(body: &[u8], depth: u8) -> Result<(), DerError> {
    if depth > 8 {
        return Err(DerError::LengthOverflow);
    }

    let mut cr = DerReader::new(body);
    while !cr.is_empty() {
        let start = cr.remaining();
        let _ = cr.read_tlv()?;
        let consumed = start.len().saturating_sub(cr.remaining().len());
        let child_raw = start.get(..consumed).ok_or(DerError::Truncated)?;
        validate_x509_any_tlv(child_raw, depth + 1)?;
    }

    Ok(())
}

fn validate_x509_any_tlv(raw_tlv: &[u8], depth: u8) -> Result<(), DerError> {
    if depth > 8 {
        return Err(DerError::LengthOverflow);
    }

    let mut r = DerReader::new(raw_tlv);
    let (t, v) = r.read_tlv()?;
    r.finish()?;

    if (t & 0xC0) != 0x00 {
        if (t & 0x20) != 0 {
            validate_der_children(v, depth)?;
        }

        return Ok(());
    }

    if (t & 0x20) != 0 {
        if t != tag::SEQUENCE && t != tag::SET {
            return Err(DerError::UnsupportedTag);
        }

        return validate_der_children(v, depth);
    }

    match t {
        tag::BOOLEAN => {
            let _ = DerReader::new(raw_tlv).read_bool()?;
        }
        tag::INTEGER | 0x0A => validate_implicit_integer(v)?,
        tag::BIT_STRING => validate_implicit_bit_string(v)?,
        tag::OCTET_STRING | 0x14 => {}
        tag::NULL => {
            if !v.is_empty() {
                return Err(DerError::InvalidNull);
            }
        }
        tag::OID => {
            let _ = DerReader::new(raw_tlv).read_oid()?;
        }
        tag::UTF8_STRING => {
            if core::str::from_utf8(v).is_err() {
                return Err(DerError::UnsupportedTag);
            }
        }
        0x12 => {
            if !v.iter().all(|&b| b.is_ascii_digit() || b == b' ') {
                return Err(DerError::UnsupportedTag);
            }
        }
        tag::PRINTABLE_STRING => {
            if !v.iter().copied().all(is_x509_printable_byte) {
                return Err(DerError::UnsupportedTag);
            }
        }
        tag::IA5_STRING => {
            if !v.iter().all(u8::is_ascii) {
                return Err(DerError::UnsupportedTag);
            }
        }
        0x1A => {
            if !v.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                return Err(DerError::UnsupportedTag);
            }
        }
        tag::UTC_TIME | tag::GENERALIZED_TIME => {
            let _ = parse_x509_time(&mut DerReader::new(raw_tlv))?;
        }
        0x1C => {
            let (chunks, rem) = v.as_chunks::<4>();
            if !rem.is_empty() {
                return Err(DerError::UnsupportedTag);
            }

            for &chunk in chunks {
                let cp = u32::from_be_bytes(chunk);
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    return Err(DerError::UnsupportedTag);
                }
            }
        }
        0x1E => {
            let (chunks, rem) = v.as_chunks::<2>();
            if !rem.is_empty() {
                return Err(DerError::UnsupportedTag);
            }

            for &chunk in chunks {
                let cp = u16::from_be_bytes(chunk);
                if (0xD800..=0xDFFF).contains(&cp)
                    || (0xFDD0..=0xFDEF).contains(&cp)
                    || cp == 0xFFFE
                    || cp == 0xFFFF
                {
                    return Err(DerError::UnsupportedTag);
                }
            }
        }
        _ => return Err(DerError::UnsupportedTag),
    }

    Ok(())
}

fn validate_spki_body(spki_body: &[u8]) -> Result<(), X509Error> {
    let mut sr = DerReader::new(spki_body);
    let alg_body = sr.read_tagged(tag::SEQUENCE)?;
    let mut ar = DerReader::new(alg_body);
    let alg_oid = ar.read_oid()?;
    let pk_bytes = sr.read_bit_string_bytes()?;
    sr.finish()?;

    if alg_oid == oid::RSA_ENCRYPTION {
        ar.read_null()?;
        ar.finish()?;
        validate_rsa_pkcs1_pubkey_der(pk_bytes)?;
    } else if alg_oid == oid::RSASSA_PSS {
        if !ar.is_empty() {
            let _ = parse_rsassa_pss_params(&mut ar).map_err(|_| X509Error::InvalidPublicKey)?;
            ar.finish()?;
        }

        validate_rsa_pkcs1_pubkey_der(pk_bytes)?;
    } else if alg_oid == oid::EC_PUBLIC_KEY {
        let curve_oid = ar.read_oid()?;
        ar.finish()?;
        if curve_oid == oid::SECP256R1 {
            #[cfg(feature = "native-crypto")]
            let _ = EcdsaP256VerifyingKey::from_sec1_bytes(pk_bytes)
                .map_err(|_| X509Error::InvalidPublicKey)?;
            #[cfg(not(feature = "native-crypto"))]
            {
                let valid_sec1 = matches!(
                    (pk_bytes.len(), pk_bytes.first().copied()),
                    (65, Some(0x04)) | (33, Some(0x02 | 0x03))
                );

                if !valid_sec1 {
                    return Err(X509Error::InvalidPublicKey);
                }
            }
        } else if curve_oid == oid::SECP384R1 {
            #[cfg(feature = "native-crypto")]
            let _ = EcdsaP384VerifyingKey::from_sec1_bytes(pk_bytes)
                .map_err(|_| X509Error::InvalidPublicKey)?;
            #[cfg(not(feature = "native-crypto"))]
            {
                let valid_sec1 = matches!(
                    (pk_bytes.len(), pk_bytes.first().copied()),
                    (97, Some(0x04)) | (49, Some(0x02 | 0x03))
                );

                if !valid_sec1 {
                    return Err(X509Error::InvalidPublicKey);
                }
            }
        } else {
            return Err(X509Error::UnsupportedAlgorithm);
        }
    } else if alg_oid == oid::ED25519 {
        ar.finish()?;
        let arr: &[u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| X509Error::InvalidPublicKey)?;
        #[cfg(feature = "native-crypto")]
        let _ = Ed25519VerifyingKey::from_bytes(arr).map_err(|_| X509Error::InvalidPublicKey)?;
        #[cfg(not(feature = "native-crypto"))]
        let _ = arr;
    } else if alg_oid == oid::ML_DSA_44 {
        ar.finish()?;
        if pk_bytes.len() != 1312 {
            return Err(X509Error::InvalidPublicKey);
        }
    } else if alg_oid == oid::ML_DSA_65 {
        ar.finish()?;
        if pk_bytes.len() != 1952 {
            return Err(X509Error::InvalidPublicKey);
        }
    } else if alg_oid == oid::ML_DSA_87 {
        ar.finish()?;
        if pk_bytes.len() != 2592 {
            return Err(X509Error::InvalidPublicKey);
        }
    } else {
        return Err(X509Error::UnsupportedAlgorithm);
    }

    Ok(())
}

fn validate_rsa_pkcs1_pubkey_der(pk_bytes: &[u8]) -> Result<(), X509Error> {
    let mut pr = DerReader::new(pk_bytes);
    let (n, e) = pr
        .read_sequence(|seq| {
            let n = seq.read_positive_integer()?;
            let e = seq.read_positive_integer()?;
            Ok((n, e))
        })
        .map_err(|_| X509Error::InvalidPublicKey)?;
    pr.finish().map_err(|_| X509Error::InvalidPublicKey)?;
    if n.is_empty() || e.is_empty() || n.first() == Some(&0) || e.first() == Some(&0) {
        return Err(X509Error::InvalidPublicKey);
    }

    Ok(())
}

const fn validate_implicit_bit_string(body: &[u8]) -> Result<(), DerError> {
    let Some(&unused) = body.first() else {
        return Err(DerError::Truncated);
    };

    if unused > 7 || (body.len() == 1 && unused != 0) {
        return Err(DerError::InvalidBitString);
    }

    if unused > 0
        && let Some(&last) = body.last()
        && (last & ((1u8 << unused) - 1)) != 0
    {
        return Err(DerError::InvalidBitString);
    }

    Ok(())
}

fn parse_sig_alg(alg_body: &[u8], _subject_spki: &[u8]) -> Result<CertSigAlg, X509Error> {
    let mut r = DerReader::new(alg_body);
    let alg_oid = r.read_oid()?;

    if alg_oid == oid::ML_DSA_44 {
        r.finish()?;
        Ok(CertSigAlg::MlDsa44)
    } else if alg_oid == oid::ML_DSA_65 {
        r.finish()?;
        Ok(CertSigAlg::MlDsa65)
    } else if alg_oid == oid::ML_DSA_87 {
        r.finish()?;
        Ok(CertSigAlg::MlDsa87)
    } else if alg_oid == oid::ED25519 {
        r.finish()?;
        Ok(CertSigAlg::Ed25519)
    } else if alg_oid == oid::ECDSA_WITH_SHA256 {
        r.finish()?;
        Ok(CertSigAlg::EcdsaSha256)
    } else if alg_oid == oid::ECDSA_WITH_SHA384 {
        r.finish()?;
        Ok(CertSigAlg::EcdsaSha384)
    } else if alg_oid == oid::ECDSA_WITH_SHA512 {
        r.finish()?;
        Ok(CertSigAlg::EcdsaSha512)
    } else if alg_oid == oid::SHA256_WITH_RSA_ENCRYPTION {
        if !r.is_empty() {
            r.read_null()?;
        }

        r.finish()?;
        Ok(CertSigAlg::RsaPkcs1(ProviderRsaHash::Sha256))
    } else if alg_oid == oid::SHA384_WITH_RSA_ENCRYPTION {
        if !r.is_empty() {
            r.read_null()?;
        }

        r.finish()?;
        Ok(CertSigAlg::RsaPkcs1(ProviderRsaHash::Sha384))
    } else if alg_oid == oid::SHA512_WITH_RSA_ENCRYPTION {
        if !r.is_empty() {
            r.read_null()?;
        }

        r.finish()?;
        Ok(CertSigAlg::RsaPkcs1(ProviderRsaHash::Sha512))
    } else if alg_oid == oid::RSASSA_PSS {
        let (hash, salt_len) =
            parse_rsassa_pss_params(&mut r).map_err(|_| X509Error::UnsupportedAlgorithm)?;
        r.finish()?;
        Ok(CertSigAlg::RsaPss { hash, salt_len })
    } else {
        Err(X509Error::UnsupportedAlgorithm)
    }
}

fn parse_small_uint(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }

    let mut v = 0u32;
    for &b in bytes {
        v = (v << 8) | u32::from(b);
    }

    Some(v)
}

fn parse_x509_time(r: &mut DerReader<'_>) -> Result<UnixTimestamp, DerError> {
    let (t, bytes) = r.read_tlv()?;
    let (year, rest) = match t {
        tag::UTC_TIME => {
            if bytes.len() != 13 || bytes.get(12) != Some(&b'Z') {
                return Err(DerError::UnsupportedTag);
            }

            let yy = parse_2digits(bytes.get(0..2).ok_or(DerError::Truncated)?)?;
            let year = if yy >= 50 {
                1900i32 + i32::from(yy)
            } else {
                2000i32 + i32::from(yy)
            };

            (year, bytes.get(2..12).ok_or(DerError::Truncated)?)
        }
        tag::GENERALIZED_TIME => {
            if bytes.len() != 15 || bytes.get(14) != Some(&b'Z') {
                return Err(DerError::UnsupportedTag);
            }

            let hi = parse_2digits(bytes.get(0..2).ok_or(DerError::Truncated)?)?;
            let lo = parse_2digits(bytes.get(2..4).ok_or(DerError::Truncated)?)?;
            let year = i32::from(hi) * 100 + i32::from(lo);
            (year, bytes.get(4..14).ok_or(DerError::Truncated)?)
        }
        _ => {
            return Err(DerError::UnexpectedTag {
                expected: tag::UTC_TIME,
                actual: t,
            });
        }
    };

    let month = parse_2digits(rest.get(0..2).ok_or(DerError::Truncated)?)?;
    let day = parse_2digits(rest.get(2..4).ok_or(DerError::Truncated)?)?;
    let hour = parse_2digits(rest.get(4..6).ok_or(DerError::Truncated)?)?;
    let min = parse_2digits(rest.get(6..8).ok_or(DerError::Truncated)?)?;
    let sec = parse_2digits(rest.get(8..10).ok_or(DerError::Truncated)?)?;

    let date = Date::new(year, month, day).ok_or(DerError::UnsupportedTag)?;
    let tod = TimeOfDay::new(hour, min, sec, 0).ok_or(DerError::UnsupportedTag)?;
    let days = date.days_since_unix_epoch();
    let secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(i64::from(tod.seconds_since_midnight())))
        .ok_or(DerError::LengthOverflow)?;
    Ok(UnixTimestamp::from_secs(secs))
}

const fn parse_2digits(s: &[u8]) -> Result<u8, DerError> {
    let Some(&[a, b]) = s.first_chunk::<2>() else {
        return Err(DerError::Truncated);
    };

    if !a.is_ascii_digit() || !b.is_ascii_digit() {
        return Err(DerError::UnsupportedTag);
    }

    Ok((a - b'0') * 10 + (b - b'0'))
}

fn parse_basic_constraints(val: &[u8]) -> Result<(bool, Option<u32>), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    let mut br = DerReader::new(body);

    let is_ca = if br.peek_tag() == Some(tag::BOOLEAN) {
        br.read_bool()?
    } else {
        false
    };

    let path_len = if br.peek_tag() == Some(tag::INTEGER) {
        if !is_ca {
            return Err(X509Error::InvalidExtension);
        }

        let int_b = br.read_positive_integer()?;
        Some(parse_small_uint(int_b).ok_or(X509Error::InvalidExtension)?)
    } else {
        None
    };

    br.finish()?;
    Ok((is_ca, path_len))
}

fn parse_key_usage(val: &[u8]) -> Result<(bool, bool, bool), X509Error> {
    let mut r = DerReader::new(val);
    let (_unused, bytes) = r.read_bit_string()?;
    r.finish()?;
    if bytes.is_empty() {
        return Err(X509Error::InvalidKeyUsage);
    }

    let first = bytes.first().copied().unwrap_or(0);
    let digital_signature = (first & 0x80) != 0;
    let key_cert_sign = (first & 0x04) != 0;
    let crl_sign = (first & 0x02) != 0;
    Ok((digital_signature, key_cert_sign, crl_sign))
}

fn parse_eku(val: &[u8]) -> Result<(bool, bool, bool), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    if body.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut er = DerReader::new(body);
    let mut server_auth = false;
    let mut client_auth = false;
    let mut ocsp_signing = false;

    while !er.is_empty() {
        let o = er.read_oid()?;
        if o == OID_EKU_SERVER_AUTH || o == OID_EKU_ANY {
            server_auth = true;
        }

        if o == OID_EKU_CLIENT_AUTH || o == OID_EKU_ANY {
            client_auth = true;
        }

        if o == OID_EKU_OCSP_SIGNING {
            ocsp_signing = true;
        }
    }

    Ok((server_auth, client_auth, ocsp_signing))
}

fn parse_ski_der(val: &[u8]) -> Result<&[u8], X509Error> {
    let mut r = DerReader::new(val);
    let id = r.read_octet_string()?;
    r.finish()?;
    if id.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    Ok(id)
}

fn parse_aki_der(val: &[u8]) -> Result<Option<&[u8]>, X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    let mut ar = DerReader::new(body);

    let key_id = if ar.peek_tag() == Some(tag::context_primitive(0)) {
        let id = ar.read_tagged(tag::context_primitive(0))?;
        if id.is_empty() {
            return Err(X509Error::InvalidExtension);
        }

        Some(id)
    } else {
        None
    };

    let has_issuer = if ar.peek_tag() == Some(tag::context_constructed(1)) {
        let iss = ar.read_tagged(tag::context_constructed(1))?;
        validate_general_names_body(iss, false)?;
        true
    } else {
        false
    };

    let has_serial = if ar.peek_tag() == Some(tag::context_primitive(2)) {
        let ser = ar.read_tagged(tag::context_primitive(2))?;
        validate_implicit_integer(ser).map_err(|_| X509Error::InvalidExtension)?;
        true
    } else {
        false
    };

    if has_issuer != has_serial {
        return Err(X509Error::InvalidExtension);
    }

    ar.finish()?;
    Ok(key_id)
}

/// Validates an IDNA RFC 3492 / RFC 5891 Punycode A-label (`xn--...`, ASCII case-insensitive).
///
/// Rejects empty payloads, integer overflow, invalid base-36 digits, UTF-16 surrogates,
/// out-of-range code points (`> 0x10FFFF`), pure-ASCII fake A-labels, and leading/trailing `-`.
#[must_use]
#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
pub fn validate_punycode_alabel(label: &str) -> bool {
    if label.len() <= 4 || label.len() > 63 {
        return false;
    }

    let Some(payload) = label.get(4..) else {
        return false;
    };

    let pbytes = payload.as_bytes();
    let mut decoded = [0u32; 64];
    let mut out_len = 0usize;

    let delim_pos = pbytes.iter().rposition(|&b| b == b'-');
    let code_start = if let Some(dpos) = delim_pos {
        for &b in pbytes.get(..dpos).unwrap_or(&[]) {
            if !(b.is_ascii_alphanumeric() || b == b'-') {
                return false;
            }

            let Some(slot) = decoded.get_mut(out_len) else {
                return false;
            };

            *slot = u32::from(b.to_ascii_lowercase());
            out_len += 1;
        }

        dpos + 1
    } else {
        0
    };

    let enc = pbytes.get(code_start..).unwrap_or(&[]);
    if enc.is_empty() {
        return false;
    }

    let mut n: u32 = 0x80;
    let mut i: u32 = 0;
    let mut bias: u32 = 72;
    let mut pos = 0usize;
    let mut saw_non_ascii = false;

    while pos < enc.len() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k: u32 = 36;

        loop {
            let Some(&b) = enc.get(pos) else {
                return false;
            };

            pos += 1;
            let digit: u32 = match b {
                b'a'..=b'z' => u32::from(b - b'a'),
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'0'..=b'9' => 26 + u32::from(b - b'0'),
                _ => return false,
            };

            let Some(prod) = digit.checked_mul(w) else {
                return false;
            };

            let Some(next_i) = i.checked_add(prod) else {
                return false;
            };

            i = next_i;
            let t = if k <= bias {
                1
            } else if k >= bias.saturating_add(26) {
                26
            } else {
                k - bias
            };

            if digit < t {
                break;
            }

            let Some(next_w) = w.checked_mul(36 - t) else {
                return false;
            };

            w = next_w;
            k = k.saturating_add(36);
        }

        let Ok(out_plus_1) = u32::try_from(out_len + 1) else {
            return false;
        };

        if out_len >= 63 {
            return false;
        }

        let mut delta = if old_i == 0 {
            (i - old_i) / 700
        } else {
            (i - old_i) / 2
        };

        delta = delta.saturating_add(delta / out_plus_1);
        let mut bk: u32 = 0;
        while delta > ((36 - 1) * 26) / 2 {
            delta /= 36 - 1;
            bk = bk.saturating_add(36);
        }

        bias = bk.saturating_add((36 * delta) / (delta + 38));

        let Some(next_n) = n.checked_add(i / out_plus_1) else {
            return false;
        };

        n = next_n;
        if !(0x80..=0x10_FFFF).contains(&n) || (0xD800..=0xDFFF).contains(&n) {
            return false;
        }

        saw_non_ascii = true;
        let ins = (i % out_plus_1) as usize;
        let mut s = out_len;

        while s > ins {
            let prev = decoded.get(s - 1).copied().unwrap_or(0);
            if let Some(dst) = decoded.get_mut(s) {
                *dst = prev;
            }

            s -= 1;
        }

        if let Some(dst) = decoded.get_mut(ins) {
            *dst = n;
        }

        out_len += 1;
        i += 1;
    }

    if !saw_non_ascii || out_len == 0 {
        return false;
    }

    if decoded.first() == Some(&u32::from(b'-'))
        || decoded.get(out_len - 1) == Some(&u32::from(b'-'))
    {
        return false;
    }

    true
}

// =============================================================================
// RFC 5280 §7.1 Distinguished Name Canonicalization & SipHash-1-3 Indexing
// =============================================================================

#[inline]
const fn is_x509_foldable_string_tag(t: u8) -> bool {
    matches!(
        t,
        tag::UTF8_STRING | tag::PRINTABLE_STRING | tag::IA5_STRING
    )
}

struct CanonicalStrIter<'a> {
    bytes: &'a [u8],
    idx: usize,
    pending_space: bool,
}

impl<'a> CanonicalStrIter<'a> {
    fn new(raw: &'a [u8]) -> Self {
        let mut start = 0usize;
        while raw.get(start) == Some(&b' ') {
            start += 1;
        }

        let mut end = raw.len();
        while end > start && raw.get(end - 1) == Some(&b' ') {
            end -= 1;
        }

        Self {
            bytes: raw.get(start..end).unwrap_or(&[]),
            idx: 0,
            pending_space: false,
        }
    }
}

impl Iterator for CanonicalStrIter<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        while let Some(&b) = self.bytes.get(self.idx) {
            self.idx += 1;
            if b == b' ' {
                self.pending_space = true;
                continue;
            }

            if self.pending_space {
                self.pending_space = false;
                self.idx -= 1;
                return Some(b' ');
            }

            return Some(b.to_ascii_lowercase());
        }

        None
    }
}

fn atv_equal(a_atv: &[u8], b_atv: &[u8]) -> bool {
    if a_atv == b_atv {
        return true;
    }

    let (mut ra, mut rb) = (DerReader::new(a_atv), DerReader::new(b_atv));
    let (Ok(oid_a), Ok(oid_b)) = (ra.read_oid(), rb.read_oid()) else {
        return false;
    };

    if oid_a != oid_b {
        return false;
    }

    let (Ok((ta, va)), Ok((tb, vb))) = (ra.read_tlv(), rb.read_tlv()) else {
        return false;
    };

    if !ra.is_empty() || !rb.is_empty() {
        return false;
    }

    if is_x509_foldable_string_tag(ta) && is_x509_foldable_string_tag(tb) {
        CanonicalStrIter::new(va).eq(CanonicalStrIter::new(vb))
    } else {
        ta == tb && va == vb
    }
}

#[allow(clippy::cast_possible_truncation)]
fn hash_canonical_atv(atv: &[u8]) -> u64 {
    let mut h = SipHasher13::new_with_keys(0x5835_3039_4154_5631, 0x5244_4E5F_4E4F_524D);
    let mut r = DerReader::new(atv);
    if let (Ok(o), Ok((t, v))) = (r.read_oid(), r.read_tlv())
        && r.is_empty()
    {
        h.write(&(o.len() as u32).to_le_bytes());
        h.write(o);
        if is_x509_foldable_string_tag(t) {
            h.write(&[0xFF]);
            for cb in CanonicalStrIter::new(v) {
                h.write(&[cb]);
            }
        } else {
            h.write(&[t]);
            h.write(v);
        }
    } else {
        h.write(atv);
    }

    h.finish()
}

/// Computes an RFC 5280 §7.1 canonical `u64` hash over an X.509 `Name` DER TLV slice.
#[must_use]
pub fn canonical_name_hash(name_raw: &[u8]) -> u64 {
    let mut outer = SipHasher13::new_with_keys(0x5835_3039_4E41_4D45, 0x5452_5553_545F_4958);
    let mut r = DerReader::new(name_raw);
    let Ok(seq) = r.read_tagged(tag::SEQUENCE) else {
        outer.write(name_raw);
        return outer.finish();
    };

    if !r.is_empty() {
        outer.write(name_raw);
        return outer.finish();
    }

    let mut sr = DerReader::new(seq);
    while !sr.is_empty() {
        let Ok(rdn_set) = sr.read_tagged(tag::SET) else {
            outer.write(name_raw);
            return outer.finish();
        };

        let mut rr = DerReader::new(rdn_set);
        let mut set_sum = 0u64;
        let mut set_xor = 0u64;
        let mut count = 0u32;

        while !rr.is_empty() {
            let Ok(atv) = rr.read_tagged(tag::SEQUENCE) else {
                outer.write(name_raw);
                return outer.finish();
            };

            let ah = hash_canonical_atv(atv);
            set_sum = set_sum.wrapping_add(ah);
            set_xor ^= ah.rotate_left(17);
            count = count.wrapping_add(1);
        }

        outer.write(&count.to_le_bytes());
        outer.write(&set_sum.to_le_bytes());
        outer.write(&set_xor.to_le_bytes());
    }

    outer.finish()
}

/// Compares two X.509 `Name` DER TLV slices under RFC 5280 §7.1 `DirectoryString` matching rules.
#[must_use]
pub fn x509_names_equal(a_raw: &[u8], b_raw: &[u8]) -> bool {
    if a_raw == b_raw {
        return true;
    }

    let (mut ra, mut rb) = (DerReader::new(a_raw), DerReader::new(b_raw));
    let (Ok(seq_a), Ok(seq_b)) = (ra.read_tagged(tag::SEQUENCE), rb.read_tagged(tag::SEQUENCE))
    else {
        return false;
    };

    if !ra.is_empty() || !rb.is_empty() {
        return false;
    }

    let (mut sra, mut srb) = (DerReader::new(seq_a), DerReader::new(seq_b));
    while !sra.is_empty() && !srb.is_empty() {
        let (Ok(rdn_a), Ok(rdn_b)) = (sra.read_tagged(tag::SET), srb.read_tagged(tag::SET)) else {
            return false;
        };

        let mut atvs_a: InlineVec<&[u8], 8> = InlineVec::new();
        let mut atvs_b: InlineVec<&[u8], 8> = InlineVec::new();
        let (mut rra, mut rrb) = (DerReader::new(rdn_a), DerReader::new(rdn_b));

        while !rra.is_empty() {
            let Ok(atv) = rra.read_tagged(tag::SEQUENCE) else {
                return false;
            };

            if atvs_a.try_push(atv).is_err() {
                return false;
            }
        }

        while !rrb.is_empty() {
            let Ok(atv) = rrb.read_tagged(tag::SEQUENCE) else {
                return false;
            };

            if atvs_b.try_push(atv).is_err() {
                return false;
            }
        }

        if atvs_a.len() != atvs_b.len() {
            return false;
        }

        let mut matched_b = 0u8;
        for &a_atv in atvs_a.as_slice() {
            let mut found = false;
            for (bi, &b_atv) in atvs_b.as_slice().iter().enumerate() {
                let bit = 1u8 << bi;
                if (matched_b & bit) == 0 && atv_equal(a_atv, b_atv) {
                    matched_b |= bit;
                    found = true;
                    break;
                }
            }

            if !found {
                return false;
            }
        }
    }

    sra.is_empty() && srb.is_empty()
}

#[inline]
const fn is_ipv4_mapped_ipv6(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, _, _, _, _, ..]
    )
}

const fn is_valid_cidr_mask(mut mask: &[u8]) -> bool {
    let mut seen_zero = false;
    while let Some((&b, next)) = mask.split_first() {
        mask = next;
        if seen_zero {
            if b != 0 {
                return false;
            }
        } else {
            match b {
                0xFF => {}
                0x00 | 0x80 | 0xC0 | 0xE0 | 0xF0 | 0xF8 | 0xFC | 0xFE => seen_zero = true,
                _ => return false,
            }
        }
    }

    true
}

fn validate_general_name(t: u8, v: &[u8], is_constraint: bool) -> Result<(), X509Error> {
    match t {
        0xA0 => {
            let mut or = DerReader::new(v);
            let _ = or.read_oid().map_err(|_| X509Error::InvalidExtension)?;
            let inner = or
                .read_tagged(tag::context_constructed(0))
                .map_err(|_| X509Error::InvalidExtension)?;
            or.finish().map_err(|_| X509Error::InvalidExtension)?;
            validate_x509_any_tlv(inner, 0).map_err(|_| X509Error::InvalidExtension)?;
        }
        0x81 | 0x82 | 0x86 => {
            if !v.iter().all(|&b| b.is_ascii() && b != 0) {
                return Err(X509Error::InvalidExtension);
            }
        }
        0xA3 | 0xA5 => {
            validate_der_children(v, 0).map_err(|_| X509Error::InvalidExtension)?;
        }
        0xA4 => {
            let mut dr = DerReader::new(v);
            let name_body = dr
                .read_tagged(tag::SEQUENCE)
                .map_err(|_| X509Error::InvalidExtension)?;
            dr.finish().map_err(|_| X509Error::InvalidExtension)?;
            validate_x509_name_body(name_body, true).map_err(|_| X509Error::InvalidExtension)?;
        }
        0x87 => {
            if is_constraint {
                let mask = match v.len() {
                    8 => v.get(4..8).ok_or(X509Error::InvalidExtension)?,
                    32 => {
                        if is_ipv4_mapped_ipv6(v) {
                            return Err(X509Error::InvalidExtension);
                        }

                        v.get(16..32).ok_or(X509Error::InvalidExtension)?
                    }
                    _ => return Err(X509Error::InvalidExtension),
                };

                if !is_valid_cidr_mask(mask) {
                    return Err(X509Error::InvalidExtension);
                }
            } else if v.len() == 16 {
                if is_ipv4_mapped_ipv6(v) {
                    return Err(X509Error::InvalidExtension);
                }
            } else if v.len() != 4 {
                return Err(X509Error::InvalidExtension);
            }
        }
        0x88 => {
            validate_implicit_oid(v).map_err(|_| X509Error::InvalidExtension)?;
        }
        _ => return Err(X509Error::InvalidExtension),
    }

    Ok(())
}

fn validate_general_names_body(body: &[u8], is_constraint: bool) -> Result<(), X509Error> {
    if body.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut sr = DerReader::new(body);
    while !sr.is_empty() {
        let (t, v) = sr.read_tlv()?;
        validate_general_name(t, v, is_constraint)?;
    }

    Ok(())
}

fn validate_san_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    validate_general_names_body(body, false)
}

fn validate_aia_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    if body.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut sr = DerReader::new(body);
    while !sr.is_empty() {
        let ad = sr.read_tagged(tag::SEQUENCE)?;
        let mut ar = DerReader::new(ad);
        let _method = ar.read_oid()?;
        let (loc_t, loc_v) = ar.read_tlv()?;
        ar.finish()?;
        validate_general_name(loc_t, loc_v, false)?;
    }

    Ok(())
}

fn validate_crl_dp_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    if body.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut sr = DerReader::new(body);
    while !sr.is_empty() {
        let dp = sr.read_tagged(tag::SEQUENCE)?;
        validate_der_children(dp, 0).map_err(|_| X509Error::InvalidExtension)?;
    }

    Ok(())
}

fn validate_cert_policies_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    if body.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut seen: InlineVec<&[u8], MAX_EXTENSIONS> = InlineVec::new();
    let mut sr = DerReader::new(body);
    while !sr.is_empty() {
        let pi = sr.read_tagged(tag::SEQUENCE)?;
        let mut pr = DerReader::new(pi);
        let p_oid = pr.read_oid()?;
        if seen.as_slice().contains(&p_oid) || seen.try_push(p_oid).is_err() {
            return Err(X509Error::InvalidExtension);
        }

        if !pr.is_empty() {
            let quals = pr.read_tagged(tag::SEQUENCE)?;
            validate_der_children(quals, 0).map_err(|_| X509Error::InvalidExtension)?;
            pr.finish()?;
        }
    }

    Ok(())
}

fn validate_policy_mappings_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    if body.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut sr = DerReader::new(body);
    while !sr.is_empty() {
        let pm = sr.read_tagged(tag::SEQUENCE)?;
        let mut pr = DerReader::new(pm);
        let _ = pr.read_oid()?;
        let _ = pr.read_oid()?;
        pr.finish()?;
    }

    Ok(())
}

fn validate_policy_constraints_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    if body.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut pr = DerReader::new(body);
    if pr.peek_tag() == Some(tag::context_primitive(0)) {
        let v = pr.read_tagged(tag::context_primitive(0))?;
        validate_implicit_integer(v).map_err(|_| X509Error::InvalidExtension)?;
        if v.first().is_some_and(|&b| (b & 0x80) != 0) {
            return Err(X509Error::InvalidExtension);
        }
    }

    if pr.peek_tag() == Some(tag::context_primitive(1)) {
        let v = pr.read_tagged(tag::context_primitive(1))?;
        validate_implicit_integer(v).map_err(|_| X509Error::InvalidExtension)?;
        if v.first().is_some_and(|&b| (b & 0x80) != 0) {
            return Err(X509Error::InvalidExtension);
        }
    }

    pr.finish()?;
    Ok(())
}

fn validate_name_constraints_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    if body.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut nr = DerReader::new(body);
    if nr.peek_tag() == Some(tag::context_constructed(0)) {
        let sub = nr.read_tagged(tag::context_constructed(0))?;
        validate_subtrees(sub)?;
    }

    if nr.peek_tag() == Some(tag::context_constructed(1)) {
        let sub = nr.read_tagged(tag::context_constructed(1))?;
        validate_subtrees(sub)?;
    }

    nr.finish()?;
    Ok(())
}

fn validate_subtrees(bytes: &[u8]) -> Result<(), X509Error> {
    if bytes.is_empty() {
        return Err(X509Error::InvalidExtension);
    }

    let mut r = DerReader::new(bytes);
    while !r.is_empty() {
        let seq = r.read_tagged(tag::SEQUENCE)?;
        let mut sr = DerReader::new(seq);
        let (t, v) = sr.read_tlv()?;
        // RFC 5280 §4.2.1.10: `minimum` MUST be 0 (omitted in DER) and `maximum` MUST be absent.
        if !sr.is_empty() {
            return Err(X509Error::InvalidExtension);
        }

        validate_general_name(t, v, true)?;
    }

    Ok(())
}

/// Checks whether `cert_der` parses cleanly and its `SubjectAltName` matches `target`
/// (RFC 6125 / 9525, zero CN fallback).
#[must_use]
pub fn cert_matches_server_name(cert_der: &[u8], target: &ServerName) -> bool {
    parse_cert_der(cert_der)
        .and_then(|c| verify_cert_name(&c, target))
        .is_ok()
}

/// Checks whether `cert`'s `SubjectAltName` matches `target` (RFC 6125 / 9525, zero CN fallback).
pub fn verify_cert_name(cert: &ParsedCert<'_>, target: &ServerName) -> Result<(), X509Error> {
    let Some(san_der) = cert.san_raw else {
        return Err(X509Error::HostnameMismatch);
    };

    let mut r = DerReader::new(san_der);
    let body = r.read_tagged(tag::SEQUENCE)?;
    let mut sr = DerReader::new(body);

    while !sr.is_empty() {
        let (t, v) = sr.read_tlv()?;
        match (target, t) {
            (ServerName::Dns(host), 0x82) => {
                // dNSName [2] IMPLICIT IA5String
                if let Ok(pattern) = core::str::from_utf8(v)
                    && dns_san_matches(pattern, host.as_str())
                {
                    return Ok(());
                }
            }
            (ServerName::Ip(IpAddr::V4(want)), 0x87) if v.len() == 4 => {
                if let Some(oct) = v.first_chunk::<4>()
                    && Ipv4Addr::from_octets(*oct) == *want
                {
                    return Ok(());
                }
            }
            (ServerName::Ip(IpAddr::V6(want)), 0x87) if v.len() == 16 => {
                if let Some(oct) = v.first_chunk::<16>()
                    && Ipv6Addr::from_octets(*oct) == *want
                {
                    return Ok(());
                }
            }
            _ => {}
        }
    }

    Err(X509Error::HostnameMismatch)
}

/// Strict RFC 6125 / 9525 DNS SAN matching:
/// - Exact ASCII case-insensitive match, OR
/// - Single leftmost full-label wildcard (`*.example.com`) with >= 2 suffix labels (`example.com`),
///   matching exactly one non-empty leftmost label (`foo.example.com`), never matching wildcards on
///   IP addresses, multi-wildcards, partial-label wildcards (`a*.example.com`), or bare apexes.
#[must_use]
pub fn dns_san_matches(pattern: &str, hostname: &str) -> bool {
    let pat = pattern.strip_suffix('.').unwrap_or(pattern);
    let host = hostname.strip_suffix('.').unwrap_or(hostname);
    if pat.is_empty() || host.is_empty() {
        return false;
    }

    // Never match IP literals against DNS SANs.
    if IpAddr::parse_str(host).is_ok() {
        return false;
    }

    // Reject non-ASCII / control / whitespace characters in pattern.
    for &b in pat.as_bytes() {
        if b <= 0x20 || b >= 0x7F {
            return false;
        }
    }

    if !pat.as_bytes().contains(&b'*') {
        return pat.eq_ignore_ascii_case(host);
    }

    // Wildcard MUST be strictly `*.<suffix>` with no other `*` and at least two labels in `<suffix>`.
    let Some(suffix) = pat.strip_prefix("*.") else {
        return false;
    };

    if suffix.as_bytes().contains(&b'*') || !suffix.as_bytes().contains(&b'.') {
        return false;
    }

    // Split host into leftmost label and remaining suffix.
    let Some(dot_pos) = host.as_bytes().iter().position(|&b| b == b'.') else {
        return false;
    };

    if dot_pos == 0 {
        return false;
    }

    let Some(host_suffix) = host.get(dot_pos + 1..) else {
        return false;
    };

    suffix.eq_ignore_ascii_case(host_suffix)
}

fn check_name_constraints(
    ca_cert: &ParsedCert<'_>,
    cert: &ParsedCert<'_>,
    is_leaf: bool,
) -> Result<(), X509Error> {
    let Some(nc_der) = ca_cert.name_constraints_raw else {
        return Ok(());
    };

    let mut permitted_dns: InlineVec<&str, MAX_CONSTRAINTS> = InlineVec::new();
    let mut excluded_dns: InlineVec<&str, MAX_CONSTRAINTS> = InlineVec::new();
    let mut permitted_ip: InlineVec<&[u8], MAX_CONSTRAINTS> = InlineVec::new();
    let mut excluded_ip: InlineVec<&[u8], MAX_CONSTRAINTS> = InlineVec::new();
    let mut permitted_other: InlineVec<u8, MAX_CONSTRAINTS> = InlineVec::new();
    let mut excluded_other: InlineVec<u8, MAX_CONSTRAINTS> = InlineVec::new();

    let mut r = DerReader::new(nc_der);
    let body = r.read_tagged(tag::SEQUENCE)?;
    let mut nr = DerReader::new(body);

    if nr.peek_tag() == Some(tag::context_constructed(0)) {
        let sub = nr.read_tagged(tag::context_constructed(0))?;
        collect_subtrees(
            sub,
            &mut permitted_dns,
            &mut permitted_ip,
            &mut permitted_other,
        )?;
    }

    if nr.peek_tag() == Some(tag::context_constructed(1)) {
        let sub = nr.read_tagged(tag::context_constructed(1))?;
        collect_subtrees(
            sub,
            &mut excluded_dns,
            &mut excluded_ip,
            &mut excluded_other,
        )?;
    }

    // Fail closed if `directoryName [4]` (0xA4) constraints exist and subordinate `subject` is non-empty.
    if (permitted_other.as_slice().contains(&0xA4) || excluded_other.as_slice().contains(&0xA4))
        && cert.subject_raw.len() > 2
    {
        return Err(X509Error::NameConstraintViolation);
    }

    let Some(san_der) = cert.san_raw else {
        if is_leaf && (!permitted_dns.is_empty() || !permitted_ip.is_empty()) {
            return Err(X509Error::NameConstraintViolation);
        }

        return Ok(());
    };

    let mut sr = DerReader::new(DerReader::new(san_der).read_tagged(tag::SEQUENCE)?);
    while !sr.is_empty() {
        let (t, v) = sr.read_tlv()?;
        if t == 0x82 {
            let dns = core::str::from_utf8(v).map_err(|_| X509Error::NameConstraintViolation)?;
            if excluded_dns
                .as_slice()
                .iter()
                .any(|ex| dns_matches_excluded(dns, ex))
            {
                return Err(X509Error::NameConstraintViolation);
            }

            if !permitted_dns.is_empty()
                && !permitted_dns
                    .as_slice()
                    .iter()
                    .any(|p| dns_matches_permitted(dns, p))
            {
                return Err(X509Error::NameConstraintViolation);
            }
        } else if t == 0x87 {
            if v.len() != 4 && v.len() != 16 {
                return Err(X509Error::NameConstraintViolation);
            }

            if excluded_ip
                .as_slice()
                .iter()
                .any(|ex| ip_in_constraint(v, ex))
            {
                return Err(X509Error::NameConstraintViolation);
            }

            if !permitted_ip.is_empty()
                && !permitted_ip
                    .as_slice()
                    .iter()
                    .any(|p| ip_in_constraint(v, p))
            {
                return Err(X509Error::NameConstraintViolation);
            }
        } else if permitted_other.as_slice().contains(&t) || excluded_other.as_slice().contains(&t)
        {
            return Err(X509Error::NameConstraintViolation);
        }
    }

    Ok(())
}

fn collect_subtrees<'a>(
    bytes: &'a [u8],
    dns_out: &mut InlineVec<&'a str, MAX_CONSTRAINTS>,
    ip_out: &mut InlineVec<&'a [u8], MAX_CONSTRAINTS>,
    other_out: &mut InlineVec<u8, MAX_CONSTRAINTS>,
) -> Result<(), X509Error> {
    let mut r = DerReader::new(bytes);
    while !r.is_empty() {
        let seq = r.read_tagged(tag::SEQUENCE)?;
        let mut sr = DerReader::new(seq);
        let (t, v) = sr.read_tlv()?;
        if !sr.is_empty() {
            return Err(X509Error::InvalidExtension);
        }

        if t == 0x82 {
            let s = core::str::from_utf8(v).map_err(|_| X509Error::InvalidExtension)?;
            let _ = dns_out
                .try_push(s)
                .map_err(|_| X509Error::InvalidExtension)?;
        } else if t == 0x87 {
            if v.len() != 8 && v.len() != 32 {
                return Err(X509Error::InvalidExtension);
            }

            let _ = ip_out
                .try_push(v)
                .map_err(|_| X509Error::InvalidExtension)?;
        } else if !other_out.as_slice().contains(&t) {
            let _ = other_out
                .try_push(t)
                .map_err(|_| X509Error::InvalidExtension)?;
        }
    }

    Ok(())
}

fn dns_is_strict_subdomain(child: &str, parent: &str) -> bool {
    if child.len() <= parent.len() {
        return false;
    }

    let split = child.len() - parent.len();
    child.as_bytes().get(split - 1) == Some(&b'.')
        && child
            .get(split..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(parent))
}

fn dns_is_equal_or_subdomain(child: &str, parent: &str) -> bool {
    child.eq_ignore_ascii_case(parent) || dns_is_strict_subdomain(child, parent)
}

fn dns_matches_permitted(san: &str, permitted: &str) -> bool {
    let san_clean = san.strip_suffix('.').unwrap_or(san);
    let c_clean = permitted.strip_suffix('.').unwrap_or(permitted);
    if san_clean.is_empty() {
        return false;
    }

    // RFC 5280 §4.2.1.10: empty dNSName constraint matches every DNS name.
    if c_clean.is_empty() {
        return true;
    }

    let (is_wild, san_base) = san_clean
        .strip_prefix("*.")
        .map_or((false, san_clean), |base| (true, base));
    if san_base.is_empty() || san_base.as_bytes().contains(&b'*') {
        return false;
    }

    if let Some(sub_only) = c_clean.strip_prefix('.') {
        if sub_only.is_empty() {
            return true;
        }

        if is_wild {
            dns_is_equal_or_subdomain(san_base, sub_only)
        } else {
            dns_is_strict_subdomain(san_base, sub_only)
        }
    } else {
        dns_is_equal_or_subdomain(san_base, c_clean)
    }
}

fn dns_matches_excluded(san: &str, excluded: &str) -> bool {
    let san_clean = san.strip_suffix('.').unwrap_or(san);
    let c_clean = excluded.strip_suffix('.').unwrap_or(excluded);
    if san_clean.is_empty() || c_clean.is_empty() {
        return true;
    }

    let (is_wild, san_base) = san_clean
        .strip_prefix("*.")
        .map_or((false, san_clean), |base| (true, base));
    if san_base.is_empty() || san_base.as_bytes().contains(&b'*') {
        return true;
    }

    if let Some(sub_only) = c_clean.strip_prefix('.') {
        if sub_only.is_empty() {
            return true;
        }

        if is_wild {
            dns_is_equal_or_subdomain(san_base, sub_only)
                || dns_is_strict_subdomain(sub_only, san_base)
        } else {
            dns_is_strict_subdomain(san_base, sub_only)
        }
    } else if is_wild {
        dns_is_equal_or_subdomain(san_base, c_clean) || dns_is_strict_subdomain(c_clean, san_base)
    } else {
        dns_is_equal_or_subdomain(san_base, c_clean)
    }
}

fn ip_in_constraint(ip: &[u8], constraint: &[u8]) -> bool {
    if ip.len() == 4 && constraint.len() == 8 {
        for i in 0..4 {
            let a = ip.get(i).copied().unwrap_or(0);
            let net = constraint.get(i).copied().unwrap_or(0);
            let mask = constraint.get(i + 4).copied().unwrap_or(0);
            if (a & mask) != (net & mask) {
                return false;
            }
        }

        return true;
    }

    if ip.len() == 16 && constraint.len() == 32 {
        for i in 0..16 {
            let a = ip.get(i).copied().unwrap_or(0);
            let net = constraint.get(i).copied().unwrap_or(0);
            let mask = constraint.get(i + 16).copied().unwrap_or(0);
            if (a & mask) != (net & mask) {
                return false;
            }
        }

        return true;
    }

    false
}

#[derive(Debug, Clone, Copy)]
struct TrustAnchorEntry<'a> {
    subject_norm_hash: u64,
    parsed: ParsedCert<'a>,
}

/// Backing storage for [`TrustStore`]: small inline store (up to 16 roots), unindexed slice,
/// or pre-parsed `SipHash-1-3` open-addressed hash table in an [`Arena`].
///
/// Covariant over `'a` and zero-`Drop` so `ClientConfig<'a>`/`ServerConfig<'a>` never hit dropck
/// or lifetime invariance.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum TrustRoots<'a> {
    Inline(InlineVec<&'a [u8], 16>),
    Arena(&'a [&'a [u8]]),

    Indexed {
        roots: &'a [&'a [u8]],
        entries: &'a [TrustAnchorEntry<'a>],
        buckets: &'a [u32],
    },
}

/// Collection of trusted root CA DER certificates (zero heap allocation).
#[derive(Debug, Clone)]
pub struct TrustStore<'a> {
    roots: TrustRoots<'a>,
}

impl Default for TrustStore<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> TrustStore<'a> {
    /// Creates an inline trust store holding up to 16 root CA DER certificates.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            roots: TrustRoots::Inline(InlineVec::new()),
        }
    }

    /// Creates a trust store referencing an already-validated arena-backed slice of root DERs.
    pub fn from_der_slice(roots: &'a [&'a [u8]]) -> Result<Self, X509Error> {
        for &der in roots {
            let _ = parse_cert_der(der)?;
        }

        Ok(Self {
            roots: TrustRoots::Arena(roots),
        })
    }

    /// Builds a pre-parsed, `SipHash-1-3` subject-indexed [`TrustStore`] in `arena` (`O(1)` lookup).
    #[allow(clippy::cast_possible_truncation)]
    pub fn from_der_slice_in(
        arena: &mut Arena<'a>,
        roots: &'a [&'a [u8]],
    ) -> Result<Self, X509Error> {
        if roots.is_empty() {
            return Ok(Self {
                roots: TrustRoots::Arena(roots),
            });
        }

        let dummy_parsed = parse_cert_der(roots.first().copied().unwrap_or(&[]))?;
        let entries = arena
            .alloc_copied(
                roots.len(),
                TrustAnchorEntry {
                    subject_norm_hash: 0,
                    parsed: dummy_parsed,
                },
            )
            .map_err(|_| X509Error::BufferTooSmall)?;

        let table_len = roots
            .len()
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .ok_or(X509Error::BufferTooSmall)?
            .max(4);
        let buckets = arena
            .alloc_copied(table_len, u32::MAX)
            .map_err(|_| X509Error::BufferTooSmall)?;
        let mask = table_len - 1;

        for (idx, &der) in roots.iter().enumerate() {
            let parsed = if idx == 0 {
                dummy_parsed
            } else {
                parse_cert_der(der)?
            };

            let h = canonical_name_hash(parsed.subject_raw);
            if let Some(dst) = entries.get_mut(idx) {
                *dst = TrustAnchorEntry {
                    subject_norm_hash: h,
                    parsed,
                };
            }

            let idx_u32 = u32::try_from(idx).map_err(|_| X509Error::BufferTooSmall)?;
            let start = (h as usize) & mask;
            for step in 0..table_len {
                let b_idx = (start + step) & mask;
                if let Some(slot) = buckets.get_mut(b_idx)
                    && *slot == u32::MAX
                {
                    *slot = idx_u32;
                    break;
                }
            }
        }

        Ok(Self {
            roots: TrustRoots::Indexed {
                roots,
                entries,
                buckets,
            },
        })
    }

    /// Adds a single DER-encoded root CA certificate after strict X.509 parsing validation.
    pub fn add_der(&mut self, cert_der: &'a [u8]) -> Result<(), X509Error> {
        let _ = parse_cert_der(cert_der)?;
        match &mut self.roots {
            TrustRoots::Inline(v) => v
                .try_push(cert_der)
                .map(|_| ())
                .map_err(|_| X509Error::BufferTooSmall),
            TrustRoots::Arena(_) | TrustRoots::Indexed { .. } => Err(X509Error::BufferTooSmall),
        }
    }

    /// Parses every `-----BEGIN CERTIFICATE-----` block in `pem` into an indexed [`TrustStore`].
    ///
    /// Legacy certificates with unsupported signature/key algorithms (e.g. DSA/MD5) in system bundles
    /// are skipped; returns `Err(X509Error::PemFormat)` if zero valid roots are found.
    pub fn from_pem_bundle_in(
        arena: &mut Arena<'a>,
        mut pem: &[u8],
        max_roots: usize,
    ) -> Result<Self, X509Error> {
        let slots = arena
            .alloc_copied(max_roots, &[][..])
            .map_err(|_| X509Error::BufferTooSmall)?;
        let mut added = 0usize;
        let mut der_raw = [MaybeUninit::<u8>::uninit(); 12_288];

        loop {
            let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
            let Ok((n, rest)) = parse_pem_block(pem, "CERTIFICATE", &mut bb) else {
                break;
            };

            pem = rest;
            let bytes = bb.as_bytes().get(..n).unwrap_or(&[]);
            if parse_cert_der(bytes).is_err() {
                continue;
            }

            let Some(slot) = slots.get_mut(added) else {
                break;
            };

            let stored = arena
                .alloc_copied(n, 0u8)
                .map_err(|_| X509Error::BufferTooSmall)?;
            stored.copy_from_slice(bytes);
            *slot = stored;
            added += 1;
        }

        if added == 0 {
            return Err(X509Error::PemFormat);
        }

        let frozen: &'a [&'a [u8]] = slots.get(..added).unwrap_or(&[]);
        Self::from_der_slice_in(arena, frozen)
    }

    /// Loads a PEM CA bundle file at `path` into an indexed [`TrustStore`] (up to `max_roots`).
    ///
    /// `file_scratch` is a caller-provided buffer (e.g. 512 KiB from an arena or `MemoryMap`) used
    /// to read the raw PEM file with zero hidden heap allocation.
    #[cfg(all(target_os = "linux", not(miri)))]
    pub fn load_pem_file_in(
        arena: &mut Arena<'a>,
        path: &CStr,
        max_roots: usize,
        file_scratch: &mut [u8],
    ) -> Result<Self, X509Error> {
        const AT_FDCWD: i32 = -100;
        const O_RDONLY: u64 = 0;
        let fd = carbyne_sys::sys::openat2_raw(AT_FDCWD, path, O_RDONLY, 0, 0)
            .map_err(|_| X509Error::PemFormat)?;
        let mut total = 0usize;
        let mut reached_eof = false;

        while total < file_scratch.len() {
            let Some(dst) = file_scratch.get_mut(total..) else {
                break;
            };

            match carbyne_sys::sys::read_fd(fd, dst) {
                Ok(0) => {
                    reached_eof = true;
                    break;
                }
                Ok(n) => total += n,
                Err(_) => {
                    let _ = carbyne_sys::sys::close_fd(fd);
                    return Err(X509Error::PemFormat);
                }
            }
        }

        if reached_eof {
            let _ = carbyne_sys::sys::close_fd(fd);
        } else {
            let mut probe = [0u8; 1];
            let more = carbyne_sys::sys::read_fd(fd, &mut probe);
            let _ = carbyne_sys::sys::close_fd(fd);

            match more {
                Ok(0) => {}
                Ok(_) => return Err(X509Error::BufferTooSmall),
                Err(_) => return Err(X509Error::PemFormat),
            }
        }

        let pem = file_scratch.get(..total).unwrap_or(&[]);
        Self::from_pem_bundle_in(arena, pem, max_roots)
    }

    /// Loads standard Linux system root CA certificates into an indexed [`TrustStore`].
    ///
    /// Probes `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
    /// `/etc/ssl/ca-bundle.pem`, and `/etc/ssl/cert.pem` using `file_scratch` (recommend >= 512 KiB).
    #[cfg(all(target_os = "linux", not(miri)))]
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

    #[must_use]
    pub const fn len(&self) -> usize {
        match &self.roots {
            TrustRoots::Inline(v) => v.len(),
            TrustRoots::Arena(s) => s.len(),
            TrustRoots::Indexed { roots, .. } => roots.len(),
        }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub const fn is_indexed(&self) -> bool {
        matches!(self.roots, TrustRoots::Indexed { .. })
    }

    #[must_use]
    pub const fn roots(&self) -> &[&'a [u8]] {
        match &self.roots {
            TrustRoots::Inline(v) => v.as_slice(),
            TrustRoots::Arena(s) => s,
            TrustRoots::Indexed { roots, .. } => roots,
        }
    }

    fn is_pinned_der(&self, leaf_der: &[u8], leaf_subject_hash: u64) -> bool {
        match &self.roots {
            TrustRoots::Inline(v) => v.as_slice().contains(&leaf_der),
            TrustRoots::Arena(s) => s.contains(&leaf_der),
            TrustRoots::Indexed {
                entries, buckets, ..
            } => {
                if buckets.is_empty() {
                    return false;
                }

                let mask = buckets.len() - 1;
                #[allow(clippy::cast_possible_truncation)]
                let start = (leaf_subject_hash as usize) & mask;
                for step in 0..buckets.len() {
                    let slot = buckets
                        .get((start + step) & mask)
                        .copied()
                        .unwrap_or(u32::MAX);
                    if slot == u32::MAX {
                        return false;
                    }

                    if let Some(e) = entries.get(slot as usize)
                        && e.subject_norm_hash == leaf_subject_hash
                        && e.parsed.raw_der == leaf_der
                    {
                        return true;
                    }
                }

                false
            }
        }
    }

    fn collect_matching_anchors(
        &self,
        issuer_raw: &[u8],
        issuer_hash: u64,
        child_aki: Option<&[u8]>,
        now: UnixTimestamp,
        out: &mut InlineVec<ParsedCert<'a>, 16>,
    ) {
        match &self.roots {
            TrustRoots::Inline(v) => {
                for &der in v.as_slice() {
                    if let Ok(root) = parse_cert_der(der)
                        && x509_names_equal(root.subject_raw, issuer_raw)
                    {
                        insert_ranked_cert(out, root, child_aki, now);
                    }
                }
            }
            TrustRoots::Arena(s) => {
                for &der in *s {
                    if let Ok(root) = parse_cert_der(der)
                        && x509_names_equal(root.subject_raw, issuer_raw)
                    {
                        insert_ranked_cert(out, root, child_aki, now);
                    }
                }
            }
            TrustRoots::Indexed {
                entries, buckets, ..
            } => {
                if buckets.is_empty() {
                    return;
                }

                let mask = buckets.len() - 1;
                #[allow(clippy::cast_possible_truncation)]
                let start = (issuer_hash as usize) & mask;
                for step in 0..buckets.len() {
                    let slot = buckets
                        .get((start + step) & mask)
                        .copied()
                        .unwrap_or(u32::MAX);
                    if slot == u32::MAX {
                        break;
                    }

                    if let Some(e) = entries.get(slot as usize)
                        && e.subject_norm_hash == issuer_hash
                        && x509_names_equal(e.parsed.subject_raw, issuer_raw)
                    {
                        insert_ranked_cert(out, e.parsed, child_aki, now);
                    }
                }
            }
        }
    }
}

fn candidate_priority_score(
    cand: &ParsedCert<'_>,
    child_aki: Option<&[u8]>,
    now: UnixTimestamp,
) -> u8 {
    let aki_match = u8::from(child_aki.is_some() && child_aki == cand.ski) << 2;
    let time_valid = u8::from(now >= cand.not_before && now <= cand.not_after) << 1;
    let ca_flag = u8::from(cand.version == 0 || cand.is_ca);
    aki_match | time_valid | ca_flag
}

fn insert_ranked_cert<'a, const CAP: usize>(
    list: &mut InlineVec<ParsedCert<'a>, CAP>,
    cand: ParsedCert<'a>,
    child_aki: Option<&[u8]>,
    now: UnixTimestamp,
) {
    if list.len() >= CAP {
        return;
    }

    let cand_score = candidate_priority_score(&cand, child_aki, now);
    let _ = list.try_push(cand);
    let mut pos = list.len().saturating_sub(1);

    while pos > 0 {
        let prev_score = list
            .as_slice()
            .get(pos - 1)
            .map_or(0, |p| candidate_priority_score(p, child_aki, now));
        if cand_score <= prev_score {
            break;
        }

        let slice = list.as_mut_slice();
        slice.swap(pos - 1, pos);
        pos -= 1;
    }
}

/// Identifies the direct verified issuer DER slice of the leaf certificate without unifying
/// the transient wire chain lifetime `'c` with the long-lived [`TrustStore`] lifetime `'t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedLeafIssuer<'c, 't> {
    /// Leaf certificate was directly pinned in [`TrustStore`] (self-signed).
    PinnedLeaf(&'c [u8]),

    /// Leaf certificate was signed by an intermediate certificate in `chain_der`.
    Intermediate(&'c [u8]),

    /// Leaf certificate was signed directly by a root anchor in [`TrustStore`].
    TrustAnchor(&'t [u8]),
}

impl VerifiedLeafIssuer<'_, '_> {
    /// Returns the raw X.509 DER bytes of the certificate that directly issued the leaf.
    #[must_use]
    #[allow(clippy::match_same_arms)]
    pub const fn der(&self) -> &[u8] {
        match self {
            Self::PinnedLeaf(d) => d,
            Self::Intermediate(d) => d,
            Self::TrustAnchor(d) => d,
        }
    }
}

/// Verifies an X.509 certificate chain `[leaf, intermediate_1, ...]` against `trust_store`
/// at explicit time `now` for `purpose`.
///
/// Returns the leaf's verified [`CertPublicKeyWith`] on success using provider `C`.
pub fn verify_cert_chain_with<C: CryptoProvider>(
    chain_der: &[&[u8]],
    trust_store: &TrustStore<'_>,
    now: UnixTimestamp,
    purpose: VerifyPurpose<'_>,
) -> Result<CertPublicKeyWith<C>, X509Error> {
    verify_cert_chain_full_with::<C>(chain_der, trust_store, now, purpose, None).map(|(pk, _)| pk)
}

/// Returns the leaf's verified [`CertPublicKey`] on success using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub fn verify_cert_chain(
    chain_der: &[&[u8]],
    trust_store: &TrustStore<'_>,
    now: UnixTimestamp,
    purpose: VerifyPurpose<'_>,
) -> Result<CertPublicKey, X509Error> {
    verify_cert_chain_with::<NativeCrypto>(chain_der, trust_store, now, purpose)
}

/// Verifies an X.509 certificate chain against `trust_store` with optional [`CrlSet`] checks
/// using provider `C`.
#[allow(clippy::too_many_lines)]
pub fn verify_cert_chain_full_with<'c, 't, C: CryptoProvider>(
    chain_der: &[&'c [u8]],
    trust_store: &TrustStore<'t>,
    now: UnixTimestamp,
    purpose: VerifyPurpose<'_>,
    crl: Option<&CrlSet<'_>>,
) -> Result<(CertPublicKeyWith<C>, VerifiedLeafIssuer<'c, 't>), X509Error> {
    if chain_der.is_empty() {
        return Err(X509Error::EmptyChain);
    }

    if chain_der.len() > MAX_CHAIN_DEPTH {
        return Err(X509Error::ChainTooLong);
    }

    let mut parsed: InlineVec<ParsedCert<'c>, MAX_CHAIN_DEPTH> = InlineVec::new();
    let mut subject_hashes = [0u64; MAX_CHAIN_DEPTH];
    for (idx, &der) in chain_der.iter().enumerate() {
        let c = parse_cert_der(der)?;
        if let Some(sh) = subject_hashes.get_mut(idx) {
            *sh = canonical_name_hash(c.subject_raw);
        }

        let _ = parsed.try_push(c).map_err(|_| X509Error::ChainTooLong)?;
    }

    let Some(leaf) = parsed.as_slice().first().copied() else {
        return Err(X509Error::EmptyChain);
    };

    // 1. Validate leaf validity window, KeyUsage, EKU, SAN hostname/IP, and optional CRL.
    check_validity(&leaf, now)?;
    if leaf.has_key_usage && !leaf.ku_digital_signature {
        return Err(X509Error::InvalidKeyUsage);
    }

    check_eku_purpose(&leaf, purpose)?;
    if let VerifyPurpose::ServerAuth(target) = purpose {
        verify_cert_name(&leaf, target)?;
    }

    if let Some(crl_set) = crl
        && crl_set.is_cert_revoked(&leaf)
    {
        return Err(X509Error::CertificateRevoked);
    }

    // 2. Check if the leaf itself is pinned directly as a trusted root (e.g. self-signed cert).
    let leaf_subj_hash = subject_hashes.first().copied().unwrap_or(0);
    if trust_store.is_pinned_der(leaf.raw_der, leaf_subj_hash) {
        let leaf_pk = CertPublicKeyWith::<C>::from_spki_der(leaf.spki_raw)?;
        verify_link_signature(&leaf_pk, &leaf)?;
        return Ok((leaf_pk, VerifiedLeafIssuer::PinnedLeaf(leaf.raw_der)));
    }

    // Non-pinned end-entity TLS certificates must not be CA certificates.
    if leaf.is_ca {
        return Err(X509Error::InvalidExtension);
    }

    // 3. Work-budgeted, AKI/SKI-prioritized DFS walk from leaf upward through intermediates to a
    //    trust anchor (short-circuiting unverified trailing cross-signs at every depth).
    let mut chain_path: InlineVec<ParsedCert<'c>, MAX_CHAIN_DEPTH> = InlineVec::new();
    let _ = chain_path.try_push(leaf);
    let mut sig_budget = MAX_PATH_SIGNATURE_CHECKS;

    let mut dfs_ctx = ChainDfsCtx {
        parsed: parsed.as_slice(),
        subject_hashes: &subject_hashes,
        trust_store,
        now,
        purpose,
        crl,
        sig_budget: &mut sig_budget,
    };

    let winning_issuer = verify_chain_dfs::<C>(&mut dfs_ctx, &mut chain_path, 1u32, 0u32)?;
    let leaf_pk = CertPublicKeyWith::<C>::from_spki_der(leaf.spki_raw)?;
    Ok((leaf_pk, winning_issuer))
}

/// Verifies an X.509 certificate chain against `trust_store` using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub fn verify_cert_chain_full<'c, 't>(
    chain_der: &[&'c [u8]],
    trust_store: &TrustStore<'t>,
    now: UnixTimestamp,
    purpose: VerifyPurpose<'_>,
    crl: Option<&CrlSet<'_>>,
) -> Result<(CertPublicKey, VerifiedLeafIssuer<'c, 't>), X509Error> {
    verify_cert_chain_full_with::<NativeCrypto>(chain_der, trust_store, now, purpose, crl)
}

struct ChainDfsCtx<'p, 'c, 't, 'r> {
    parsed: &'p [ParsedCert<'c>],
    subject_hashes: &'p [u64; MAX_CHAIN_DEPTH],
    trust_store: &'p TrustStore<'t>,
    now: UnixTimestamp,
    purpose: VerifyPurpose<'p>,
    crl: Option<&'r CrlSet<'r>>,
    sig_budget: &'p mut u8,
}

const fn check_eku_purpose(
    cert: &ParsedCert<'_>,
    purpose: VerifyPurpose<'_>,
) -> Result<(), X509Error> {
    if cert.has_eku {
        match purpose {
            VerifyPurpose::ServerAuth(_) if !cert.eku_server_auth => {
                return Err(X509Error::InvalidExtendedKeyUsage);
            }
            VerifyPurpose::ClientAuth if !cert.eku_client_auth => {
                return Err(X509Error::InvalidExtendedKeyUsage);
            }
            _ => {}
        }
    }

    Ok(())
}

fn check_ca_constraints_on_subordinates(
    ca: &ParsedCert<'_>,
    subordinates: &[ParsedCert<'_>],
) -> Result<(), X509Error> {
    for (idx, sub) in subordinates.iter().enumerate() {
        check_name_constraints(ca, sub, idx == 0)?;
    }

    Ok(())
}

const fn x509_error_specificity(err: X509Error) -> u8 {
    match err {
        X509Error::CertificateRevoked => 10,
        X509Error::NameConstraintViolation
        | X509Error::PathLenExceeded
        | X509Error::NotACa
        | X509Error::InvalidKeyUsage
        | X509Error::InvalidExtendedKeyUsage => 9,
        X509Error::Expired | X509Error::NotYetValid => 8,
        X509Error::UnknownCriticalExtension | X509Error::UnsupportedAlgorithm => 7,
        X509Error::BadSignature => 5,
        X509Error::ChainTooLong => 3,
        X509Error::UnknownIssuer => 1,
        _ => 4,
    }
}

fn record_best_err(best: &mut Option<X509Error>, err: X509Error) {
    if best.is_none_or(|prev| x509_error_specificity(err) > x509_error_specificity(prev)) {
        *best = Some(err);
    }
}

#[allow(clippy::too_many_lines)]
fn verify_chain_dfs<'c, 't, C: CryptoProvider>(
    ctx: &mut ChainDfsCtx<'_, 'c, 't, '_>,
    chain_path: &mut InlineVec<ParsedCert<'c>, MAX_CHAIN_DEPTH>,
    used_mask: u32,
    intermediates_below: u32,
) -> Result<VerifiedLeafIssuer<'c, 't>, X509Error> {
    let Some(&cur) = chain_path.as_slice().last() else {
        return Err(X509Error::EmptyChain);
    };

    let issuer_hash = canonical_name_hash(cur.issuer_raw);
    let mut best_err: Option<X509Error> = None;

    // 1. Short-circuit at any matching trust anchor in `trust_store` (ranked by AKI==SKI & validity).
    let mut anchors: InlineVec<ParsedCert<'t>, 16> = InlineVec::new();
    ctx.trust_store.collect_matching_anchors(
        cur.issuer_raw,
        issuer_hash,
        cur.aki,
        ctx.now,
        &mut anchors,
    );

    for root in anchors.as_slice() {
        let pre_check = (|| -> Result<CertPublicKeyWith<C>, X509Error> {
            check_validity(root, ctx.now)?;
            // Allow X.509 v1 (`version == 0`) trust anchors in system root stores; v2/v3 require `CA:TRUE`.
            if root.version != 0 && !root.is_ca {
                return Err(X509Error::NotACa);
            }

            if root.has_key_usage && !root.ku_key_cert_sign {
                return Err(X509Error::InvalidKeyUsage);
            }

            check_eku_purpose(root, ctx.purpose)?;
            if let Some(max_pl) = root.path_len_constraint
                && intermediates_below > max_pl
            {
                return Err(X509Error::PathLenExceeded);
            }

            check_ca_constraints_on_subordinates(root, chain_path.as_slice())?;
            CertPublicKeyWith::<C>::from_spki_der(root.spki_raw)
        })();

        let root_pk = match pre_check {
            Ok(pk) => pk,
            Err(e) => {
                record_best_err(&mut best_err, e);
                continue;
            }
        };

        if *ctx.sig_budget == 0 {
            return Err(best_err.unwrap_or(X509Error::BadSignature));
        }

        *ctx.sig_budget -= 1;
        match verify_link_signature(&root_pk, &cur) {
            Ok(()) => {
                let leaf_issuer = chain_path
                    .as_slice()
                    .get(1)
                    .map_or(VerifiedLeafIssuer::TrustAnchor(root.raw_der), |first_int| {
                        VerifiedLeafIssuer::Intermediate(first_int.raw_der)
                    });

                return Ok(leaf_issuer);
            }
            Err(e) => record_best_err(&mut best_err, e),
        }
    }

    if chain_path.len() >= MAX_CHAIN_DEPTH {
        return Err(best_err.unwrap_or(X509Error::ChainTooLong));
    }

    // 2. Rank unused wire intermediates matching `cur.issuer` by AKI==SKI & validity.
    let mut cands: InlineVec<(usize, ParsedCert<'c>), MAX_CHAIN_DEPTH> = InlineVec::new();
    for (idx, &cand) in ctx.parsed.iter().enumerate().skip(1) {
        let bit = 1u32 << idx;
        if (used_mask & bit) != 0 {
            continue;
        }

        let cand_hash = ctx.subject_hashes.get(idx).copied().unwrap_or(0);
        if cand_hash != issuer_hash || !x509_names_equal(cand.subject_raw, cur.issuer_raw) {
            continue;
        }

        let cand_score = candidate_priority_score(&cand, cur.aki, ctx.now);
        let _ = cands.try_push((idx, cand));
        let mut pos = cands.len().saturating_sub(1);

        while pos > 0 {
            let prev_score = cands
                .as_slice()
                .get(pos - 1)
                .map_or(0, |(_, p)| candidate_priority_score(p, cur.aki, ctx.now));
            if cand_score <= prev_score {
                break;
            }

            cands.as_mut_slice().swap(pos - 1, pos);
            pos -= 1;
        }
    }

    for &(idx, cand) in cands.as_slice() {
        let bit = 1u32 << idx;
        let pre_check = (|| -> Result<CertPublicKeyWith<C>, X509Error> {
            check_validity(&cand, ctx.now)?;
            if !cand.is_ca {
                return Err(X509Error::NotACa);
            }

            if cand.has_key_usage && !cand.ku_key_cert_sign {
                return Err(X509Error::InvalidKeyUsage);
            }

            check_eku_purpose(&cand, ctx.purpose)?;
            if let Some(max_pl) = cand.path_len_constraint
                && intermediates_below > max_pl
            {
                return Err(X509Error::PathLenExceeded);
            }

            if let Some(crl_set) = ctx.crl
                && crl_set.is_cert_revoked(&cand)
            {
                return Err(X509Error::CertificateRevoked);
            }

            check_ca_constraints_on_subordinates(&cand, chain_path.as_slice())?;
            CertPublicKeyWith::<C>::from_spki_der(cand.spki_raw)
        })();

        let cand_pk = match pre_check {
            Ok(pk) => pk,
            Err(e) => {
                record_best_err(&mut best_err, e);
                continue;
            }
        };

        if *ctx.sig_budget == 0 {
            return Err(best_err.unwrap_or(X509Error::BadSignature));
        }

        *ctx.sig_budget -= 1;
        match verify_link_signature(&cand_pk, &cur) {
            Ok(()) => {
                // RFC 5280 §6.1.4(l): self-issued intermediates do not increment pathLen count.
                let next_below = if x509_names_equal(cand.subject_raw, cand.issuer_raw) {
                    intermediates_below
                } else {
                    intermediates_below.saturating_add(1)
                };

                if chain_path.try_push(cand).is_err() {
                    return Err(X509Error::ChainTooLong);
                }

                let res = verify_chain_dfs::<C>(ctx, chain_path, used_mask | bit, next_below);
                let _ = chain_path.pop();
                match res {
                    Ok(winning) => return Ok(winning),
                    Err(e) => record_best_err(&mut best_err, e),
                }
            }
            Err(e) => record_best_err(&mut best_err, e),
        }
    }

    Err(best_err.unwrap_or(X509Error::UnknownIssuer))
}

fn check_validity(cert: &ParsedCert<'_>, now: UnixTimestamp) -> Result<(), X509Error> {
    if now < cert.not_before {
        return Err(X509Error::NotYetValid);
    }

    if now > cert.not_after {
        return Err(X509Error::Expired);
    }

    Ok(())
}

fn verify_link_signature<C: CryptoProvider>(
    issuer_pk: &CertPublicKeyWith<C>,
    child: &ParsedCert<'_>,
) -> Result<(), X509Error> {
    issuer_pk.verify_cert_signature(child.sig_alg, child.tbs_raw, child.signature)
}

// =============================================================================
// Strict RFC 7468 PEM Decoder (dogfooding `carbyne-encoding::base64`)
// =============================================================================

/// Decodes the first PEM block with the exact `label` (e.g. `"CERTIFICATE"`) from `pem` into `out`.
///
/// Returns `(decoded_len, remaining_input)` so callers can iterate multi-cert PEM bundles.
pub fn parse_pem_block<'a>(
    pem: &'a [u8],
    label: &str,
    out: &mut ByteBuf<'_>,
) -> Result<(usize, &'a [u8]), X509Error> {
    let mut begin_raw = [MaybeUninit::<u8>::uninit(); 96];
    let mut begin = ByteBuf::from_uninit_slice(&mut begin_raw);
    let _ = begin
        .put_slice(b"-----BEGIN ")
        .map_err(|_| X509Error::PemFormat)?;
    let _ = begin
        .put_slice(label.as_bytes())
        .map_err(|_| X509Error::PemFormat)?;
    let _ = begin
        .put_slice(b"-----")
        .map_err(|_| X509Error::PemFormat)?;

    let mut end_raw = [MaybeUninit::<u8>::uninit(); 96];
    let mut end = ByteBuf::from_uninit_slice(&mut end_raw);
    let _ = end
        .put_slice(b"-----END ")
        .map_err(|_| X509Error::PemFormat)?;
    let _ = end
        .put_slice(label.as_bytes())
        .map_err(|_| X509Error::PemFormat)?;
    let _ = end.put_slice(b"-----").map_err(|_| X509Error::PemFormat)?;

    let b_needle = begin.as_bytes();
    let e_needle = end.as_bytes();

    let start_pos = find_subslice(pem, b_needle).ok_or(X509Error::PemFormat)?;
    let after_begin = pem
        .get(start_pos + b_needle.len()..)
        .ok_or(X509Error::PemFormat)?;
    let end_rel = find_subslice(after_begin, e_needle).ok_or(X509Error::PemFormat)?;
    let body = after_begin.get(..end_rel).ok_or(X509Error::PemFormat)?;
    let rest = after_begin.get(end_rel + e_needle.len()..).unwrap_or(&[]);

    // Strip ASCII whitespace (`\r`, `\n`, `' '`, `\t`) into a compact base64 buffer.
    let mut b64_raw = [MaybeUninit::<u8>::uninit(); 16_384];
    let mut b64_buf = ByteBuf::from_uninit_slice(&mut b64_raw);
    for &b in body {
        if matches!(b, b'\r' | b'\n' | b' ' | b'\t') {
            continue;
        }

        if b64_buf.put_u8(b).is_err() {
            b64_buf.as_mut_bytes().zeroize();
            return Err(X509Error::BufferTooSmall);
        }
    }

    let res = base64::STANDARD
        .decode(b64_buf.as_bytes(), out)
        .map_err(|_| X509Error::PemFormat);
    b64_buf.as_mut_bytes().zeroize();
    let written = res?;
    Ok((written, rest))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }

    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decodes a PEM certificate chain (`1..=MAX_CHAIN_DEPTH` `-----BEGIN CERTIFICATE-----` blocks)
/// into `arena`, validating every certificate's ASN.1 DER structure.
pub fn parse_cert_chain_pem_in<'a>(
    arena: &mut Arena<'a>,
    mut pem: &[u8],
) -> Result<&'a [&'a [u8]], X509Error> {
    let mut slices: InlineVec<&'a [u8], MAX_CHAIN_DEPTH> = InlineVec::new();
    let mut der_raw = [MaybeUninit::<u8>::uninit(); 12_288];
    loop {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let Ok((n, rest)) = parse_pem_block(pem, "CERTIFICATE", &mut bb) else {
            break;
        };

        pem = rest;
        let bytes = bb.as_bytes().get(..n).unwrap_or(&[]);
        let _ = parse_cert_der(bytes)?;
        let stored = arena
            .alloc_copied(n, 0u8)
            .map_err(|_| X509Error::BufferTooSmall)?;
        stored.copy_from_slice(bytes);
        let _ = slices
            .try_push(stored)
            .map_err(|_| X509Error::ChainTooLong)?;
    }

    if slices.is_empty() || find_subslice(pem, b"-----BEGIN CERTIFICATE-----").is_some() {
        return Err(X509Error::PemFormat);
    }

    let out = arena
        .alloc_copied(slices.len(), &[][..])
        .map_err(|_| X509Error::BufferTooSmall)?;
    out.copy_from_slice(slices.as_slice());
    Ok(out)
}

/// Parses an RFC 5958 PKCS#8 `PrivateKeyInfo` DER for Ed25519 (RFC 8410), ECDSA-P256/P384
/// (`id-ecPublicKey`, RFC 5480 / RFC 5915), or ML-DSA-44/65/87 (RFC 9881).
#[cfg(feature = "native-crypto")]
pub fn parse_pkcs8_private_key_der(der: &[u8]) -> Result<TlsSigningKey, X509Error> {
    let mut outer = DerReader::new(der);
    let (alg_oid, alg_param_oid, priv_octet) = outer.read_sequence(|seq| {
        let (ver_tag, ver_bytes) = seq.read_tlv()?;
        if ver_tag != tag::INTEGER || (ver_bytes != [0] && ver_bytes != [1]) {
            return Err(DerError::UnexpectedTag {
                expected: tag::INTEGER,
                actual: ver_tag,
            });
        }

        let (alg_oid, alg_param_oid) = seq.read_sequence(|alg| {
            let o = alg.read_oid()?;
            let param = if o == oid::EC_PUBLIC_KEY {
                Some(alg.read_oid()?)
            } else {
                None
            };

            if !alg.is_empty() {
                return Err(DerError::TrailingBytes);
            }

            Ok((o, param))
        })?;

        let priv_octet = seq.read_octet_string()?;
        // RFC 5958 §2: optional `[0] IMPLICIT Attributes` and (for v2) `[1] IMPLICIT PublicKey`.
        if seq.peek_tag() == Some(tag::context_constructed(0)) {
            let _ = seq.read_tagged(tag::context_constructed(0))?;
        }

        if seq.peek_tag() == Some(tag::context_primitive(1)) {
            if ver_bytes != [1] {
                return Err(DerError::UnsupportedTag);
            }

            let _ = seq.read_tagged(tag::context_primitive(1))?;
        }

        Ok((alg_oid, alg_param_oid, priv_octet))
    })?;

    if !outer.is_empty() {
        return Err(X509Error::Der(DerError::TrailingBytes));
    }

    if alg_oid == oid::EC_PUBLIC_KEY {
        return parse_sec1_ec_private_key_inner(priv_octet, alg_param_oid);
    }

    if alg_oid == oid::ED25519 {
        // RFC 8410 §7: CurvePrivateKey ::= OCTET STRING (32-byte seed) wrapped in privateKey OCTET STRING.
        let mut kr = DerReader::new(priv_octet);
        let seed_bytes = kr.read_octet_string()?;
        if !kr.is_empty() || seed_bytes.len() != 32 {
            return Err(X509Error::InvalidPublicKey);
        }

        let Some(seed) = seed_bytes.first_chunk::<32>() else {
            return Err(X509Error::InvalidPublicKey);
        };

        return Ok(TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(seed)));
    }

    if alg_oid == oid::ML_DSA_44 {
        return parse_mldsa_pkcs8_payload(
            priv_octet,
            MlDsa44SigningKey::LEN,
            |seed| MlDsa44SigningKey::from_seed(seed).0,
            |sk| sk.expose_bytes().as_slice(),
            MlDsa44SigningKey::from_bytes,
            TlsSigningKey::MlDsa44,
        );
    }

    if alg_oid == oid::ML_DSA_65 {
        return parse_mldsa_pkcs8_payload(
            priv_octet,
            MlDsa65SigningKey::LEN,
            |seed| MlDsa65SigningKey::from_seed(seed).0,
            |sk| sk.expose_bytes().as_slice(),
            MlDsa65SigningKey::from_bytes,
            TlsSigningKey::MlDsa65,
        );
    }

    if alg_oid == oid::ML_DSA_87 {
        return parse_mldsa_pkcs8_payload(
            priv_octet,
            MlDsa87SigningKey::LEN,
            |seed| MlDsa87SigningKey::from_seed(seed).0,
            |sk| sk.expose_bytes().as_slice(),
            MlDsa87SigningKey::from_bytes,
            TlsSigningKey::MlDsa87,
        );
    }

    Err(X509Error::UnsupportedAlgorithm)
}

/// Parses a standalone RFC 5915 SEC1 `ECPrivateKey` DER (`secp256r1` or `secp384r1`).
#[cfg(feature = "native-crypto")]
pub fn parse_sec1_private_key_der(der: &[u8]) -> Result<TlsSigningKey, X509Error> {
    parse_sec1_ec_private_key_inner(der, None)
}

#[cfg(feature = "native-crypto")]
fn parse_sec1_ec_private_key_inner(
    der: &[u8],
    outer_curve_oid: Option<&[u8]>,
) -> Result<TlsSigningKey, X509Error> {
    let mut r = DerReader::new(der);
    let (priv_scalar, inner_curve_oid, pub_sec1) = r.read_sequence(|seq| {
        let (ver_tag, ver_bytes) = seq.read_tlv()?;
        if ver_tag != tag::INTEGER || ver_bytes != [1] {
            return Err(DerError::UnexpectedTag {
                expected: tag::INTEGER,
                actual: ver_tag,
            });
        }

        let priv_scalar = seq.read_octet_string()?;
        let inner_curve = if seq.peek_tag() == Some(tag::context_constructed(0)) {
            Some(seq.read_nested(tag::context_constructed(0), DerReader::read_oid)?)
        } else {
            None
        };

        let pub_bits = if seq.peek_tag() == Some(tag::context_constructed(1)) {
            Some(seq.read_nested(
                tag::context_constructed(1),
                DerReader::read_bit_string_bytes,
            )?)
        } else {
            None
        };

        Ok((priv_scalar, inner_curve, pub_bits))
    })?;

    r.finish()?;

    if let (Some(outer_c), Some(inner_c)) = (outer_curve_oid, inner_curve_oid)
        && outer_c != inner_c
    {
        return Err(X509Error::InvalidPublicKey);
    }

    let curve_oid = outer_curve_oid
        .or(inner_curve_oid)
        .ok_or(X509Error::UnsupportedAlgorithm)?;

    if curve_oid == oid::SECP256R1 {
        if priv_scalar.len() != 32 {
            return Err(X509Error::InvalidPublicKey);
        }

        let Some(arr) = priv_scalar.first_chunk::<32>() else {
            return Err(X509Error::InvalidPublicKey);
        };

        let sk = EcdsaP256SigningKey::from_bytes(arr).map_err(|_| X509Error::InvalidPublicKey)?;
        if let Some(pub_bytes) = pub_sec1 {
            let parsed_vk = EcdsaP256VerifyingKey::from_sec1_bytes(pub_bytes)
                .map_err(|_| X509Error::InvalidPublicKey)?;
            if !ct_eq(
                &parsed_vk.to_sec1_uncompressed(),
                &sk.verifying_key().to_sec1_uncompressed(),
            )
            .to_bool()
            {
                return Err(X509Error::InvalidPublicKey);
            }
        }

        return Ok(TlsSigningKey::EcdsaP256(sk));
    }

    if curve_oid == oid::SECP384R1 {
        if priv_scalar.len() != 48 {
            return Err(X509Error::InvalidPublicKey);
        }

        let Some(arr) = priv_scalar.first_chunk::<48>() else {
            return Err(X509Error::InvalidPublicKey);
        };

        let sk = EcdsaP384SigningKey::from_bytes(arr).map_err(|_| X509Error::InvalidPublicKey)?;
        if let Some(pub_bytes) = pub_sec1 {
            let parsed_vk = EcdsaP384VerifyingKey::from_sec1_bytes(pub_bytes)
                .map_err(|_| X509Error::InvalidPublicKey)?;
            if !ct_eq(
                &parsed_vk.to_sec1_uncompressed(),
                &sk.verifying_key().to_sec1_uncompressed(),
            )
            .to_bool()
            {
                return Err(X509Error::InvalidPublicKey);
            }
        }

        return Ok(TlsSigningKey::EcdsaP384(sk));
    }

    Err(X509Error::UnsupportedAlgorithm)
}

#[cfg(feature = "native-crypto")]
fn parse_mldsa_pkcs8_payload<K, E>(
    priv_octet: &[u8],
    expanded_len: usize,
    from_seed: impl FnOnce(&[u8; 32]) -> K,
    expose_expanded: impl FnOnce(&K) -> &[u8],
    from_expanded: impl FnOnce(&[u8]) -> Result<K, E>,
    wrap: impl FnOnce(K) -> TlsSigningKey,
) -> Result<TlsSigningKey, X509Error> {
    if let Some(seed) = priv_octet.first_chunk::<32>()
        && priv_octet.len() == 32
    {
        return Ok(wrap(from_seed(seed)));
    }

    if priv_octet.len() == expanded_len {
        return from_expanded(priv_octet)
            .map(wrap)
            .map_err(|_| X509Error::InvalidPublicKey);
    }

    let mut r = DerReader::new(priv_octet);
    let (t, v) = r.read_tlv().map_err(|_| X509Error::InvalidPublicKey)?;
    if !r.is_empty() {
        return Err(X509Error::InvalidPublicKey);
    }

    // RFC 9881: `seed [0] IMPLICIT OCTET STRING (32)` or `OCTET STRING (32 | expanded_len)`.
    if t == 0x80 {
        let Some(seed) = v.first_chunk::<32>() else {
            return Err(X509Error::InvalidPublicKey);
        };

        if v.len() != 32 {
            return Err(X509Error::InvalidPublicKey);
        }

        return Ok(wrap(from_seed(seed)));
    }

    if t == tag::OCTET_STRING {
        if let Some(seed) = v.first_chunk::<32>()
            && v.len() == 32
        {
            return Ok(wrap(from_seed(seed)));
        }

        if v.len() == expanded_len {
            return from_expanded(v)
                .map(wrap)
                .map_err(|_| X509Error::InvalidPublicKey);
        }

        return Err(X509Error::InvalidPublicKey);
    }

    // RFC 9881 `both`: `SEQUENCE { seed OCTET STRING(32), expandedKey OCTET STRING }`.
    if t == tag::SEQUENCE {
        let mut inner = DerReader::new(v);
        let seed_bytes = inner
            .read_octet_string()
            .map_err(|_| X509Error::InvalidPublicKey)?;
        let exp_bytes = inner
            .read_octet_string()
            .map_err(|_| X509Error::InvalidPublicKey)?;
        if !inner.is_empty() || seed_bytes.len() != 32 || exp_bytes.len() != expanded_len {
            return Err(X509Error::InvalidPublicKey);
        }

        let Some(seed) = seed_bytes.first_chunk::<32>() else {
            return Err(X509Error::InvalidPublicKey);
        };

        let sk = from_seed(seed);
        if !ct_eq(expose_expanded(&sk), exp_bytes).to_bool() {
            return Err(X509Error::InvalidPublicKey);
        }

        return Ok(wrap(sk));
    }

    Err(X509Error::InvalidPublicKey)
}

/// Parses an RFC 7468 `-----BEGIN PRIVATE KEY-----` (PKCS#8) or `-----BEGIN EC PRIVATE KEY-----`
/// (RFC 5915 SEC1) PEM into a [`TlsSigningKey`] (`Ed25519`, `ECDSA-P256`, `ECDSA-P384`, or `ML-DSA-44/65/87`).
#[cfg(feature = "native-crypto")]
pub fn parse_private_key_pem(pem: &[u8]) -> Result<TlsSigningKey, X509Error> {
    let mut der_raw = [MaybeUninit::<u8>::uninit(); 8192];
    let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
    if let Ok((n, _)) = parse_pem_block(pem, "PRIVATE KEY", &mut bb) {
        let res = parse_pkcs8_private_key_der(bb.as_bytes().get(..n).unwrap_or(&[]));
        bb.as_mut_bytes().zeroize();
        return res;
    }

    bb.as_mut_bytes().zeroize();
    bb.clear();
    let (n, _) = match parse_pem_block(pem, "EC PRIVATE KEY", &mut bb) {
        Ok(v) => v,
        Err(e) => {
            bb.as_mut_bytes().zeroize();
            return Err(e);
        }
    };

    let res = parse_sec1_private_key_der(bb.as_bytes().get(..n).unwrap_or(&[]));
    bb.as_mut_bytes().zeroize();
    res
}

// =============================================================================
// Deterministic X.509 v3 DER Certificate Builder (Ed25519, ECDSA-P256/P384, & ML-DSA-44/65/87)
// =============================================================================

/// Signing key supported by `carbyne-tls` for server/client `CertificateVerify` and cert issuance.
#[cfg(feature = "native-crypto")]
#[allow(clippy::large_enum_variant)]
pub enum TlsSigningKey {
    Ed25519(Ed25519SigningKey),
    EcdsaP256(EcdsaP256SigningKey),
    EcdsaP384(EcdsaP384SigningKey),
    MlDsa44(MlDsa44SigningKey),
    MlDsa65(MlDsa65SigningKey),
    MlDsa87(MlDsa87SigningKey),
}

#[cfg(feature = "native-crypto")]
impl fmt::Debug for TlsSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(_) => f.write_str("TlsSigningKey::Ed25519([REDACTED])"),
            Self::EcdsaP256(_) => f.write_str("TlsSigningKey::EcdsaP256([REDACTED])"),
            Self::EcdsaP384(_) => f.write_str("TlsSigningKey::EcdsaP384([REDACTED])"),
            Self::MlDsa44(_) => f.write_str("TlsSigningKey::MlDsa44([REDACTED])"),
            Self::MlDsa65(_) => f.write_str("TlsSigningKey::MlDsa65([REDACTED])"),
            Self::MlDsa87(_) => f.write_str("TlsSigningKey::MlDsa87([REDACTED])"),
        }
    }
}

#[cfg(feature = "native-crypto")]
impl carbyne_crypto::TlsSigner for TlsSigningKey {
    fn scheme(&self) -> TlsVerifyScheme {
        match self {
            Self::Ed25519(_) => TlsVerifyScheme::Ed25519,
            Self::EcdsaP256(_) => TlsVerifyScheme::EcdsaSecp256r1Sha256,
            Self::EcdsaP384(_) => TlsVerifyScheme::EcdsaSecp384r1Sha384,
            Self::MlDsa44(_) => TlsVerifyScheme::MlDsa44,
            Self::MlDsa65(_) => TlsVerifyScheme::MlDsa65,
            Self::MlDsa87(_) => TlsVerifyScheme::MlDsa87,
        }
    }

    fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), ProviderError> {
        Self::write_spki_der(self, out).map_err(|_| ProviderError::BufferTooSmall)
    }

    fn sign_into(
        &self,
        rng: &mut Rng,
        msg: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<usize, ProviderError> {
        Self::sign_into(self, rng, msg, out).map_err(|e| match e {
            X509Error::BufferTooSmall => ProviderError::BufferTooSmall,
            _ => ProviderError::InternalError,
        })
    }
}

#[cfg(feature = "native-crypto")]
impl TlsSigningKey {
    #[must_use]
    #[inline]
    pub const fn scheme(&self) -> SignatureScheme {
        match self {
            Self::Ed25519(_) => SignatureScheme::Ed25519,
            Self::EcdsaP256(_) => SignatureScheme::EcdsaSecp256r1Sha256,
            Self::EcdsaP384(_) => SignatureScheme::EcdsaSecp384r1Sha384,
            Self::MlDsa44(_) => SignatureScheme::MlDsa44,
            Self::MlDsa65(_) => SignatureScheme::MlDsa65,
            Self::MlDsa87(_) => SignatureScheme::MlDsa87,
        }
    }

    #[must_use]
    #[inline]
    pub const fn oid(&self) -> &'static [u8] {
        match self {
            Self::Ed25519(_) => oid::ED25519,
            Self::EcdsaP256(_) => oid::ECDSA_WITH_SHA256,
            Self::EcdsaP384(_) => oid::ECDSA_WITH_SHA384,
            Self::MlDsa44(_) => oid::ML_DSA_44,
            Self::MlDsa65(_) => oid::ML_DSA_65,
            Self::MlDsa87(_) => oid::ML_DSA_87,
        }
    }

    fn key_id_20(&self) -> [u8; 20] {
        let hash = match self {
            Self::Ed25519(sk) => Sha256::digest(sk.verifying_key().as_bytes()),
            Self::EcdsaP256(sk) => Sha256::digest(&sk.verifying_key().to_sec1_uncompressed()),
            Self::EcdsaP384(sk) => Sha256::digest(&sk.verifying_key().to_sec1_uncompressed()),
            Self::MlDsa44(sk) => Sha256::digest(sk.verifying_key().as_bytes()),
            Self::MlDsa65(sk) => Sha256::digest(sk.verifying_key().as_bytes()),
            Self::MlDsa87(sk) => Sha256::digest(sk.verifying_key().as_bytes()),
        };

        let mut id = [0u8; 20];
        if let Some(src) = hash.first_chunk::<20>() {
            id.copy_from_slice(src);
        }

        id
    }

    /// Writes `SubjectPublicKeyInfo` DER (RFC 8410 / RFC 5480 / RFC 9881) into `out`.
    pub fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), X509Error> {
        match self {
            Self::Ed25519(sk) => {
                let vk = sk.verifying_key();
                write_spki_no_params(out, oid::ED25519, vk.as_bytes())?;
            }
            Self::EcdsaP256(sk) => {
                sk.verifying_key().write_spki_der(out)?;
            }
            Self::EcdsaP384(sk) => {
                sk.verifying_key().write_spki_der(out)?;
            }
            Self::MlDsa44(sk) => {
                write_spki_no_params(out, oid::ML_DSA_44, sk.verifying_key().as_bytes())?;
            }
            Self::MlDsa65(sk) => {
                write_spki_no_params(out, oid::ML_DSA_65, sk.verifying_key().as_bytes())?;
            }
            Self::MlDsa87(sk) => {
                write_spki_no_params(out, oid::ML_DSA_87, sk.verifying_key().as_bytes())?;
            }
        }

        Ok(())
    }

    /// Signs `msg` deterministically (`Ed25519`) or hedged via `rng` (`ECDSA-P256`/`P384`, `ML-DSA`),
    /// writing the wire/DER signature into `out`.
    pub fn sign_into(
        &self,
        rng: &mut Rng,
        msg: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<usize, X509Error> {
        let start = out.len();
        match self {
            Self::Ed25519(sk) => {
                let sig = sk.sign(msg);
                let _ = out
                    .put_slice(sig.as_bytes())
                    .map_err(|_| X509Error::BufferTooSmall)?;
            }
            Self::EcdsaP256(sk) => {
                let sig = sk.sign(msg, rng);
                let _ = sig.write_der(out).map_err(|_| X509Error::BufferTooSmall)?;
            }
            Self::EcdsaP384(sk) => {
                let sig = sk.sign(msg, rng);
                let _ = sig.write_der(out).map_err(|_| X509Error::BufferTooSmall)?;
            }
            Self::MlDsa44(sk) => {
                let sig = sk.sign(rng, msg).map_err(|_| X509Error::BadSignature)?;
                let _ = out
                    .put_slice(sig.as_bytes())
                    .map_err(|_| X509Error::BufferTooSmall)?;
            }
            Self::MlDsa65(sk) => {
                let sig = sk.sign(rng, msg).map_err(|_| X509Error::BadSignature)?;
                let _ = out
                    .put_slice(sig.as_bytes())
                    .map_err(|_| X509Error::BufferTooSmall)?;
            }
            Self::MlDsa87(sk) => {
                let sig = sk.sign(rng, msg).map_err(|_| X509Error::BadSignature)?;
                let _ = out
                    .put_slice(sig.as_bytes())
                    .map_err(|_| X509Error::BufferTooSmall)?;
            }
        }

        Ok(out.len().saturating_sub(start))
    }
}

/// Parameters for building a deterministic RFC 5280 v3 X.509 certificate.
#[derive(Debug, Clone)]
pub struct CertBuilderParams<'a> {
    pub serial: u64,
    pub subject_cn: &'a str,
    pub issuer_cn: &'a str,
    pub not_before: UnixTimestamp,
    pub not_after: UnixTimestamp,
    pub is_ca: bool,
    pub path_len: Option<u32>,
    pub server_auth: bool,
    pub client_auth: bool,
    pub san_dns: &'a [&'a str],
    pub san_ips: &'a [IpAddr],
}

/// Builds and signs a valid RFC 5280 / RFC 9881 X.509 v3 DER certificate into `out`.
///
/// Supports Ed25519 and ML-DSA-44/65/87 (producing OpenSSL 3.5 / Go / RFC 9881 compliant certs).
#[cfg(feature = "native-crypto")]
#[allow(clippy::too_many_lines)]
pub fn build_cert_der(
    params: &CertBuilderParams<'_>,
    subject_key: &TlsSigningKey,
    issuer_key: &TlsSigningKey,
    rng: &mut Rng,
    out: &mut ByteBuf<'_>,
) -> Result<usize, X509Error> {
    let mut tbs_raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut tbs = ByteBuf::from_uninit_slice(&mut tbs_raw);

    // [0] EXPLICIT version = v3 (2)
    let mut v_raw = [MaybeUninit::<u8>::uninit(); 8];
    let mut v_buf = ByteBuf::from_uninit_slice(&mut v_raw);
    write_der_positive_integer(&mut v_buf, &[2])?;
    write_der_tlv(&mut tbs, tag::context_constructed(0), v_buf.as_bytes())?;

    // serialNumber (positive non-zero integer)
    let ser = params.serial.max(1).to_be_bytes();
    let first_nz = ser.iter().position(|&b| b != 0).unwrap_or(7);
    write_der_positive_integer(&mut tbs, ser.get(first_nz..).unwrap_or(&[1]))?;

    // signature AlgorithmIdentifier (no params for Ed25519 / ML-DSA)
    let mut alg_raw = [MaybeUninit::<u8>::uninit(); 32];
    let mut alg_buf = ByteBuf::from_uninit_slice(&mut alg_raw);
    write_der_oid(&mut alg_buf, issuer_key.oid())?;
    write_der_tlv(&mut tbs, tag::SEQUENCE, alg_buf.as_bytes())?;

    // issuer Name
    write_cn_name(&mut tbs, params.issuer_cn)?;

    // validity SEQUENCE
    let mut val_raw = [MaybeUninit::<u8>::uninit(); 48];
    let mut val_buf = ByteBuf::from_uninit_slice(&mut val_raw);
    write_x509_time(&mut val_buf, params.not_before)?;
    write_x509_time(&mut val_buf, params.not_after)?;
    write_der_tlv(&mut tbs, tag::SEQUENCE, val_buf.as_bytes())?;

    // subject Name
    write_cn_name(&mut tbs, params.subject_cn)?;

    // subjectPublicKeyInfo
    subject_key.write_spki_der(&mut tbs)?;

    // [3] EXPLICIT extensions SEQUENCE
    let mut exts_raw = [MaybeUninit::<u8>::uninit(); 1024];
    let mut exts = ByteBuf::from_uninit_slice(&mut exts_raw);

    // BasicConstraints (critical = true)
    {
        let mut bc_body_raw = [MaybeUninit::<u8>::uninit(); 24];
        let mut bc_body = ByteBuf::from_uninit_slice(&mut bc_body_raw);
        if params.is_ca {
            write_der_tlv(&mut bc_body, tag::BOOLEAN, &[0xFF])?;
            if let Some(pl) = params.path_len {
                let b = pl.to_be_bytes();
                let nz = b.iter().position(|&x| x != 0).unwrap_or(3);
                write_der_positive_integer(&mut bc_body, b.get(nz..).unwrap_or(&[0]))?;
            }
        }

        let mut bc_seq_raw = [MaybeUninit::<u8>::uninit(); 32];
        let mut bc_seq = ByteBuf::from_uninit_slice(&mut bc_seq_raw);
        write_der_tlv(&mut bc_seq, tag::SEQUENCE, bc_body.as_bytes())?;

        write_extension(
            &mut exts,
            OID_EXT_BASIC_CONSTRAINTS,
            true,
            bc_seq.as_bytes(),
        )?;
    }

    // KeyUsage (critical = true)
    {
        let (ku_byte, unused) = if params.is_ca && (params.server_auth || params.client_auth) {
            (0x86u8, 1u8) // digitalSignature (bit 0) + keyCertSign (bit 5) + cRLSign (bit 6)
        } else if params.is_ca {
            (0x06u8, 1u8) // keyCertSign (bit 5) + cRLSign (bit 6)
        } else {
            (0x80u8, 7u8) // digitalSignature (bit 0)
        };

        let mut ku_raw = [MaybeUninit::<u8>::uninit(); 8];
        let mut ku = ByteBuf::from_uninit_slice(&mut ku_raw);
        write_der_bit_string(&mut ku, unused, &[ku_byte])?;
        write_extension(&mut exts, OID_EXT_KEY_USAGE, true, ku.as_bytes())?;
    }

    // SubjectKeyIdentifier (RFC 5280 §4.2.1.2, required by strict X.509 validators like Python 3.14)
    {
        let ski = subject_key.key_id_20();
        let mut ski_raw = [MaybeUninit::<u8>::uninit(); 32];
        let mut ski_buf = ByteBuf::from_uninit_slice(&mut ski_raw);
        write_der_tlv(&mut ski_buf, tag::OCTET_STRING, &ski)?;
        write_extension(&mut exts, OID_EXT_SKI, false, ski_buf.as_bytes())?;
    }

    // AuthorityKeyIdentifier (RFC 5280 §4.2.1.1, required on non-self-signed certs)
    {
        let aki = issuer_key.key_id_20();
        let mut aki_inner_raw = [MaybeUninit::<u8>::uninit(); 32];
        let mut aki_inner = ByteBuf::from_uninit_slice(&mut aki_inner_raw);
        write_der_tlv(&mut aki_inner, tag::context_primitive(0), &aki)?;
        let mut aki_seq_raw = [MaybeUninit::<u8>::uninit(); 40];
        let mut aki_seq = ByteBuf::from_uninit_slice(&mut aki_seq_raw);
        write_der_tlv(&mut aki_seq, tag::SEQUENCE, aki_inner.as_bytes())?;
        write_extension(&mut exts, OID_EXT_AKI, false, aki_seq.as_bytes())?;
    }

    // ExtendedKeyUsage (if server_auth or client_auth)
    if !params.is_ca && (params.server_auth || params.client_auth) {
        let mut eku_inner_raw = [MaybeUninit::<u8>::uninit(); 32];
        let mut eku_inner = ByteBuf::from_uninit_slice(&mut eku_inner_raw);
        if params.server_auth {
            write_der_oid(&mut eku_inner, OID_EKU_SERVER_AUTH)?;
        }

        if params.client_auth {
            write_der_oid(&mut eku_inner, OID_EKU_CLIENT_AUTH)?;
        }

        let mut eku_seq_raw = [MaybeUninit::<u8>::uninit(); 40];
        let mut eku_seq = ByteBuf::from_uninit_slice(&mut eku_seq_raw);
        write_der_tlv(&mut eku_seq, tag::SEQUENCE, eku_inner.as_bytes())?;
        write_extension(&mut exts, OID_EXT_EKU, false, eku_seq.as_bytes())?;
    }

    // SubjectAltName (if any DNS or IP entries)
    if !params.san_dns.is_empty() || !params.san_ips.is_empty() {
        let mut san_inner_raw = [MaybeUninit::<u8>::uninit(); 512];
        let mut san_inner = ByteBuf::from_uninit_slice(&mut san_inner_raw);
        for &dns in params.san_dns {
            write_der_tlv(&mut san_inner, tag::context_primitive(2), dns.as_bytes())?;
        }

        for &ip in params.san_ips {
            match ip {
                IpAddr::V4(v4) => {
                    write_der_tlv(&mut san_inner, tag::context_primitive(7), &v4.octets())?;
                }
                IpAddr::V6(v6) => {
                    write_der_tlv(&mut san_inner, tag::context_primitive(7), &v6.octets())?;
                }
            }
        }

        let mut san_seq_raw = [MaybeUninit::<u8>::uninit(); 528];
        let mut san_seq = ByteBuf::from_uninit_slice(&mut san_seq_raw);
        write_der_tlv(&mut san_seq, tag::SEQUENCE, san_inner.as_bytes())?;
        write_extension(&mut exts, OID_EXT_SAN, false, san_seq.as_bytes())?;
    }

    let mut exts_seq_raw = [MaybeUninit::<u8>::uninit(); 1048];
    let mut exts_seq = ByteBuf::from_uninit_slice(&mut exts_seq_raw);
    write_der_tlv(&mut exts_seq, tag::SEQUENCE, exts.as_bytes())?;
    write_der_tlv(&mut tbs, tag::context_constructed(3), exts_seq.as_bytes())?;

    // Wrap TBS in SEQUENCE TLV so we have exact TBS bytes to sign.
    let mut tbs_tlv_raw = [MaybeUninit::<u8>::uninit(); 4128];
    let mut tbs_tlv = ByteBuf::from_uninit_slice(&mut tbs_tlv_raw);
    write_der_tlv(&mut tbs_tlv, tag::SEQUENCE, tbs.as_bytes())?;

    // Sign TBS with issuer_key.
    let mut sig_raw = [MaybeUninit::<u8>::uninit(); 4700];
    let mut sig_buf = ByteBuf::from_uninit_slice(&mut sig_raw);
    let _ = issuer_key.sign_into(rng, tbs_tlv.as_bytes(), &mut sig_buf)?;

    // Assemble outer Certificate ::= SEQUENCE { tbs, sigAlg, sigValue }
    let mut cert_body_raw = [MaybeUninit::<u8>::uninit(); 9216];
    let mut cert_body = ByteBuf::from_uninit_slice(&mut cert_body_raw);
    let _ = cert_body
        .put_slice(tbs_tlv.as_bytes())
        .map_err(|_| X509Error::BufferTooSmall)?;
    write_der_tlv(&mut cert_body, tag::SEQUENCE, alg_buf.as_bytes())?;
    write_der_bit_string(&mut cert_body, 0, sig_buf.as_bytes())?;

    let start = out.len();
    write_der_tlv(out, tag::SEQUENCE, cert_body.as_bytes())?;
    let _ = write_der_null;
    let _ = asn1::der_tlv_size;
    let _ = InlineStr::<1>::new();
    Ok(out.len().saturating_sub(start))
}

#[cfg(feature = "native-crypto")]
fn write_cn_name(out: &mut ByteBuf<'_>, cn: &str) -> Result<(), X509Error> {
    let mut atv_raw = [MaybeUninit::<u8>::uninit(); 128];
    let mut atv = ByteBuf::from_uninit_slice(&mut atv_raw);
    write_der_oid(&mut atv, OID_ATTR_CN)?;
    write_der_tlv(&mut atv, tag::UTF8_STRING, cn.as_bytes())?;

    let mut atv_seq_raw = [MaybeUninit::<u8>::uninit(); 136];
    let mut atv_seq = ByteBuf::from_uninit_slice(&mut atv_seq_raw);
    write_der_tlv(&mut atv_seq, tag::SEQUENCE, atv.as_bytes())?;

    let mut rdn_raw = [MaybeUninit::<u8>::uninit(); 144];
    let mut rdn = ByteBuf::from_uninit_slice(&mut rdn_raw);
    write_der_tlv(&mut rdn, tag::SET, atv_seq.as_bytes())?;

    write_der_tlv(out, tag::SEQUENCE, rdn.as_bytes())?;
    Ok(())
}

#[cfg(feature = "native-crypto")]
fn write_extension(
    out: &mut ByteBuf<'_>,
    ext_oid: &[u8],
    critical: bool,
    value_der: &[u8],
) -> Result<(), X509Error> {
    let mut body_raw = [MaybeUninit::<u8>::uninit(); 560];
    let mut body = ByteBuf::from_uninit_slice(&mut body_raw);
    write_der_oid(&mut body, ext_oid)?;
    if critical {
        write_der_tlv(&mut body, tag::BOOLEAN, &[0xFF])?;
    }

    write_der_tlv(&mut body, tag::OCTET_STRING, value_der)?;
    write_der_tlv(out, tag::SEQUENCE, body.as_bytes())?;
    Ok(())
}

#[cfg(feature = "native-crypto")]
fn write_x509_time(out: &mut ByteBuf<'_>, ts: UnixTimestamp) -> Result<(), X509Error> {
    let dt = DateTime::from_unix_utc(ts).ok_or(X509Error::InvalidTime)?;
    let year = dt.date.year();
    let month = dt.date.month();
    let day = dt.date.day();
    let hour = dt.time.hour();
    let min = dt.time.minute();
    let sec = dt.time.second();

    if (1950..=2049).contains(&year) {
        let yy = (year % 100).unsigned_abs();
        #[allow(clippy::cast_possible_truncation)]
        let buf = [
            b'0' + (yy / 10) as u8,
            b'0' + (yy % 10) as u8,
            b'0' + (month / 10),
            b'0' + (month % 10),
            b'0' + (day / 10),
            b'0' + (day % 10),
            b'0' + (hour / 10),
            b'0' + (hour % 10),
            b'0' + (min / 10),
            b'0' + (min % 10),
            b'0' + (sec / 10),
            b'0' + (sec % 10),
            b'Z',
        ];

        write_der_tlv(out, tag::UTC_TIME, &buf)?;
    } else {
        let year_u = year.unsigned_abs();
        #[allow(clippy::cast_possible_truncation)]
        let buf = [
            b'0' + ((year_u / 1000) % 10) as u8,
            b'0' + ((year_u / 100) % 10) as u8,
            b'0' + ((year_u / 10) % 10) as u8,
            b'0' + (year_u % 10) as u8,
            b'0' + (month / 10),
            b'0' + (month % 10),
            b'0' + (day / 10),
            b'0' + (day % 10),
            b'0' + (hour / 10),
            b'0' + (hour % 10),
            b'0' + (min / 10),
            b'0' + (min % 10),
            b'0' + (sec / 10),
            b'0' + (sec % 10),
            b'Z',
        ];

        write_der_tlv(out, tag::GENERALIZED_TIME, &buf)?;
    }

    Ok(())
}

#[cfg(feature = "native-crypto")]
fn write_generalized_time(out: &mut ByteBuf<'_>, ts: UnixTimestamp) -> Result<(), X509Error> {
    let dt = DateTime::from_unix_utc(ts).ok_or(X509Error::InvalidTime)?;
    let year_u = dt.date.year().unsigned_abs();
    let month = dt.date.month();
    let day = dt.date.day();
    let hour = dt.time.hour();
    let min = dt.time.minute();
    let sec = dt.time.second();

    #[allow(clippy::cast_possible_truncation)]
    let buf = [
        b'0' + ((year_u / 1000) % 10) as u8,
        b'0' + ((year_u / 100) % 10) as u8,
        b'0' + ((year_u / 10) % 10) as u8,
        b'0' + (year_u % 10) as u8,
        b'0' + (month / 10),
        b'0' + (month % 10),
        b'0' + (day / 10),
        b'0' + (day % 10),
        b'0' + (hour / 10),
        b'0' + (hour % 10),
        b'0' + (min / 10),
        b'0' + (min % 10),
        b'0' + (sec / 10),
        b'0' + (sec % 10),
        b'Z',
    ];

    write_der_tlv(out, tag::GENERALIZED_TIME, &buf)?;
    Ok(())
}

// =============================================================================
// Zero-Alloc RFC 6960 OCSP Stapling Verifier & Deterministic Builder
// =============================================================================

const TAG_ENUMERATED: u8 = 0x0A;
const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14]; // 2.5.29.20
const OID_CRL_REASON: &[u8] = &[0x55, 0x1D, 0x15]; // 2.5.29.21

/// Computes a non-signature RFC 3174 SHA-1 digest used exclusively for RFC 5019 / RFC 6960
/// `CertID` (`issuerNameHash`, `issuerKeyHash`) and `ResponderID::byKey` identifier matching.
///
/// SHA-1 cryptographic signatures are NEVER accepted anywhere in `carbyne-tls`.
#[allow(clippy::many_single_char_names)]
fn sha1_identifier_digest(data: &[u8]) -> [u8; 20] {
    fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            let off = i * 4;
            let b0 = u32::from(block.get(off).copied().unwrap_or(0));
            let b1 = u32::from(block.get(off + 1).copied().unwrap_or(0));
            let b2 = u32::from(block.get(off + 2).copied().unwrap_or(0));
            let b3 = u32::from(block.get(off + 3).copied().unwrap_or(0));
            if let Some(dst) = w.get_mut(i) {
                *dst = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
            }
        }

        for t in 16..80 {
            let v = w.get(t - 3).copied().unwrap_or(0)
                ^ w.get(t - 8).copied().unwrap_or(0)
                ^ w.get(t - 14).copied().unwrap_or(0)
                ^ w.get(t - 16).copied().unwrap_or(0);
            if let Some(dst) = w.get_mut(t) {
                *dst = v.rotate_left(1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e] = *state;
        for (t, &wt) in w.iter().enumerate() {
            let (f, k) = if t < 20 {
                ((b & c) | ((!b) & d), 0x5A82_7999u32)
            } else if t < 40 {
                (b ^ c ^ d, 0x6ED9_EBA1u32)
            } else if t < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32)
            } else {
                (b ^ c ^ d, 0xCA62_C1D6u32)
            };

            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wt);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        let [s0, s1, s2, s3, s4] = *state;
        *state = [
            s0.wrapping_add(a),
            s1.wrapping_add(b),
            s2.wrapping_add(c),
            s3.wrapping_add(d),
            s4.wrapping_add(e),
        ];
    }

    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let (blocks, rem) = data.as_chunks::<64>();
    for blk in blocks {
        compress(&mut state, blk);
    }

    let mut pad = [0u8; 128];
    if let Some(dst) = pad.get_mut(..rem.len()) {
        dst.copy_from_slice(rem);
    }

    if let Some(b) = pad.get_mut(rem.len()) {
        *b = 0x80;
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let total_pad = if rem.len() < 56 { 64 } else { 128 };
    if let Some(len_dst) = pad.get_mut(total_pad - 8..total_pad) {
        len_dst.copy_from_slice(&bit_len.to_be_bytes());
    }

    if let Some(first) = pad.first_chunk::<64>() {
        compress(&mut state, first);
    }

    if total_pad == 128
        && let Some(second) = pad.get(64..128).and_then(|s| s.first_chunk::<64>())
    {
        compress(&mut state, second);
    }

    let mut out = [0u8; 20];
    for (i, &word) in state.iter().enumerate() {
        if let Some(dst) = out.get_mut(i * 4..i * 4 + 4) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
    }

    out
}

fn extract_spki_public_key_bytes(spki_raw: &[u8]) -> Result<&[u8], X509Error> {
    let mut r = DerReader::new(spki_raw);
    let key_bytes = r.read_sequence(|seq| {
        let _ = seq.read_tagged(tag::SEQUENCE)?;
        seq.read_bit_string_bytes()
    })?;

    r.finish()?;
    Ok(key_bytes)
}

fn parse_ocsp_generalized_time(r: &mut DerReader<'_>) -> Result<UnixTimestamp, X509Error> {
    if r.peek_tag() != Some(tag::GENERALIZED_TIME) {
        return Err(X509Error::OcspInvalid);
    }

    parse_x509_time(r).map_err(|_| X509Error::OcspInvalid)
}

fn check_ocsp_extensions_non_critical(ext_seq: &[u8]) -> Result<(), X509Error> {
    let mut er = DerReader::new(ext_seq);
    let mut seen: InlineVec<&[u8], MAX_EXTENSIONS> = InlineVec::new();
    while !er.is_empty() {
        let body = er
            .read_tagged(tag::SEQUENCE)
            .map_err(|_| X509Error::OcspInvalid)?;
        let mut xr = DerReader::new(body);
        let ext_oid = xr.read_oid().map_err(|_| X509Error::OcspInvalid)?;
        if seen.as_slice().contains(&ext_oid) || seen.try_push(ext_oid).is_err() {
            return Err(X509Error::OcspInvalid);
        }

        let critical = if xr.peek_tag() == Some(tag::BOOLEAN) {
            let c = xr.read_bool().map_err(|_| X509Error::OcspInvalid)?;
            if !c {
                return Err(X509Error::OcspInvalid);
            }

            true
        } else {
            false
        };

        let _ = xr.read_octet_string().map_err(|_| X509Error::OcspInvalid)?;
        xr.finish().map_err(|_| X509Error::OcspInvalid)?;
        if critical {
            return Err(X509Error::OcspInvalid);
        }
    }

    Ok(())
}

#[derive(Clone, Copy)]
enum ResponderIdRef<'a> {
    ByName(&'a [u8]),
    ByKey(&'a [u8]),
}

impl ResponderIdRef<'_> {
    fn matches_cert(self, cert: &ParsedCert<'_>) -> Result<bool, X509Error> {
        match self {
            Self::ByName(name_tlv) => Ok(x509_names_equal(name_tlv, cert.subject_raw)),
            Self::ByKey(kh) => {
                let spki_bits = extract_spki_public_key_bytes(cert.spki_raw)?;
                let digest = sha1_identifier_digest(spki_bits);
                Ok(kh == digest.as_slice())
            }
        }
    }
}

/// Certificate status carried in an RFC 6960 `SingleResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspCertStatus {
    Good,
    Revoked { revoked_at: UnixTimestamp },
    Unknown,
}

/// Verifies a DER-encoded RFC 6960 `OCSPResponse` for `leaf_der` issued by `issuer_der` at `now`
/// using provider `C`.
#[allow(clippy::too_many_lines)]
pub fn verify_ocsp_response_with<C: CryptoProvider>(
    ocsp_der: &[u8],
    leaf_der: &[u8],
    issuer_der: &[u8],
    now: UnixTimestamp,
) -> Result<(), X509Error> {
    let leaf = parse_cert_der(leaf_der)?;
    let issuer = parse_cert_der(issuer_der)?;
    let issuer_spki_bits = extract_spki_public_key_bytes(issuer.spki_raw)?;
    let issuer_pk = CertPublicKeyWith::<C>::from_spki_der(issuer.spki_raw)?;

    // 1. OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0] EXPLICIT ResponseBytes }
    let mut top = DerReader::new(ocsp_der);
    let basic_der = top
        .read_sequence(|seq| {
            let (st_tag, st_val) = seq.read_tlv()?;
            if st_tag != TAG_ENUMERATED || st_val != [0x00] {
                return Err(DerError::UnsupportedTag);
            }

            seq.read_nested(tag::context_constructed(0), |rb| {
                rb.read_sequence(|rbs| {
                    let rtype = rbs.read_oid()?;
                    if rtype != OID_OCSP_BASIC {
                        return Err(DerError::UnsupportedTag);
                    }

                    rbs.read_octet_string()
                })
            })
        })
        .map_err(|_| X509Error::OcspInvalid)?;
    top.finish().map_err(|_| X509Error::OcspInvalid)?;

    // 2. BasicOCSPResponse ::= SEQUENCE { tbsResponseData, signatureAlgorithm, signature, certs [0] OPTIONAL }
    let mut br = DerReader::new(basic_der);
    let basic_body = br
        .read_tagged(tag::SEQUENCE)
        .map_err(|_| X509Error::OcspInvalid)?;
    br.finish().map_err(|_| X509Error::OcspInvalid)?;

    let mut bseq = DerReader::new(basic_body);
    let tbs_rem = bseq.remaining();
    let tbs_body = bseq
        .read_tagged(tag::SEQUENCE)
        .map_err(|_| X509Error::OcspInvalid)?;
    let tbs_len = tbs_rem.len().saturating_sub(bseq.remaining().len());
    let tbs_raw = tbs_rem.get(..tbs_len).ok_or(X509Error::OcspInvalid)?;

    let sig_alg_body = bseq
        .read_tagged(tag::SEQUENCE)
        .map_err(|_| X509Error::OcspInvalid)?;
    let sig_alg = parse_sig_alg(sig_alg_body, &[]).map_err(|_| X509Error::OcspInvalid)?;
    let sig_bytes = bseq
        .read_bit_string_bytes()
        .map_err(|_| X509Error::OcspInvalid)?;

    let certs_seq_opt = if bseq.peek_tag() == Some(tag::context_constructed(0)) {
        Some(
            bseq.read_nested(tag::context_constructed(0), |cr| {
                cr.read_tagged(tag::SEQUENCE)
            })
            .map_err(|_| X509Error::OcspInvalid)?,
        )
    } else {
        None
    };

    bseq.finish().map_err(|_| X509Error::OcspInvalid)?;

    // 3. ResponseData ::= SEQUENCE { version [0] OPTIONAL, responderID, producedAt, responses, responseExtensions [1] OPTIONAL }
    let mut rd = DerReader::new(tbs_body);
    if rd.peek_tag() == Some(tag::context_constructed(0)) {
        let v = rd
            .read_nested(tag::context_constructed(0), DerReader::read_integer_bytes)
            .map_err(|_| X509Error::OcspInvalid)?;
        if v != [0x00] {
            return Err(X509Error::OcspInvalid);
        }
    }

    let responder_id = if rd.peek_tag() == Some(tag::context_constructed(1)) {
        let name_outer = rd
            .read_tagged(tag::context_constructed(1))
            .map_err(|_| X509Error::OcspInvalid)?;
        let mut nr = DerReader::new(name_outer);
        let _ = nr
            .read_tagged(tag::SEQUENCE)
            .map_err(|_| X509Error::OcspInvalid)?;
        nr.finish().map_err(|_| X509Error::OcspInvalid)?;
        ResponderIdRef::ByName(name_outer)
    } else if rd.peek_tag() == Some(tag::context_constructed(2)) {
        let kh = rd
            .read_nested(tag::context_constructed(2), DerReader::read_octet_string)
            .map_err(|_| X509Error::OcspInvalid)?;
        if kh.len() != 20 {
            return Err(X509Error::OcspInvalid);
        }

        ResponderIdRef::ByKey(kh)
    } else {
        return Err(X509Error::OcspInvalid);
    };

    let produced_at = parse_ocsp_generalized_time(&mut rd)?;
    if produced_at.secs() > now.secs().saturating_add(OCSP_CLOCK_SKEW_SECS) {
        return Err(X509Error::OcspInvalid);
    }

    let responses_body = rd
        .read_tagged(tag::SEQUENCE)
        .map_err(|_| X509Error::OcspInvalid)?;
    if responses_body.is_empty() {
        return Err(X509Error::OcspInvalid);
    }

    if rd.peek_tag() == Some(tag::context_constructed(1)) {
        let ext_seq = rd
            .read_nested(tag::context_constructed(1), |er| {
                er.read_tagged(tag::SEQUENCE)
            })
            .map_err(|_| X509Error::OcspInvalid)?;
        check_ocsp_extensions_non_critical(ext_seq)?;
    }

    rd.finish().map_err(|_| X509Error::OcspInvalid)?;

    // 4. Authenticate OCSP responder signature (direct CA OR CA-issued id-kp-OCSPSigning responder).
    let mut sig_authenticated = responder_id.matches_cert(&issuer)?
        && issuer_pk
            .verify_cert_signature(sig_alg, tbs_raw, sig_bytes)
            .is_ok();
    if !sig_authenticated && let Some(certs_seq) = certs_seq_opt {
        let mut cr = DerReader::new(certs_seq);
        let mut count = 0usize;
        while !cr.is_empty() {
            if count >= MAX_CHAIN_DEPTH {
                return Err(X509Error::OcspInvalid);
            }

            count += 1;
            let c_rem = cr.remaining();
            let _ = cr
                .read_tagged(tag::SEQUENCE)
                .map_err(|_| X509Error::OcspInvalid)?;
            let c_len = c_rem.len().saturating_sub(cr.remaining().len());
            let cert_der = c_rem.get(..c_len).ok_or(X509Error::OcspInvalid)?;
            let Ok(resp_cert) = parse_cert_der(cert_der) else {
                continue;
            };

            if !responder_id.matches_cert(&resp_cert)? {
                continue;
            }

            // RFC 6960 §4.2.2.2: Delegated responder MUST be issued directly by the CA that
            // issued the target certificate and carry `id-kp-OCSPSigning` in ExtendedKeyUsage.
            if !x509_names_equal(resp_cert.issuer_raw, issuer.subject_raw) {
                continue;
            }

            if resp_cert.is_ca || !resp_cert.has_eku || !resp_cert.eku_ocsp_signing {
                continue;
            }

            if resp_cert.has_key_usage && !resp_cert.ku_digital_signature {
                continue;
            }

            if check_validity(&resp_cert, now).is_err() {
                continue;
            }

            if verify_link_signature(&issuer_pk, &resp_cert).is_err() {
                continue;
            }

            let Ok(resp_pk) = CertPublicKeyWith::<C>::from_spki_der(resp_cert.spki_raw) else {
                continue;
            };

            if resp_pk
                .verify_cert_signature(sig_alg, tbs_raw, sig_bytes)
                .is_ok()
            {
                sig_authenticated = true;
                break;
            }
        }
    }

    if !sig_authenticated {
        return Err(X509Error::OcspInvalid);
    }

    // 5. Scan SingleResponse entries for the exact `CertID` of `(leaf, issuer)`.
    let mut sr_list = DerReader::new(responses_body);
    let mut matched_status: Option<(OcspCertStatus, UnixTimestamp, Option<UnixTimestamp>)> = None;
    while !sr_list.is_empty() {
        let single_body = sr_list
            .read_tagged(tag::SEQUENCE)
            .map_err(|_| X509Error::OcspInvalid)?;
        let mut sr = DerReader::new(single_body);
        let id_matches = sr
            .read_sequence(|cid| {
                let hash_oid = cid.read_sequence(|halg| {
                    let o = halg.read_oid()?;
                    if !halg.is_empty() {
                        halg.read_null()?;
                    }

                    if !halg.is_empty() {
                        return Err(DerError::TrailingBytes);
                    }

                    Ok(o)
                })?;

                let name_hash = cid.read_octet_string()?;
                let key_hash = cid.read_octet_string()?;
                let serial = cid.read_integer_bytes()?;
                Ok((hash_oid, name_hash, key_hash, serial))
            })
            .map_err(|_| X509Error::OcspInvalid)
            .and_then(|(hash_oid, name_hash, key_hash, serial)| {
                if serial != leaf.serial_raw {
                    return Ok(false);
                }

                if hash_oid == OID_SHA1 {
                    let exp_n = sha1_identifier_digest(issuer.subject_raw);
                    let exp_k = sha1_identifier_digest(issuer_spki_bits);
                    Ok(name_hash == exp_n.as_slice() && key_hash == exp_k.as_slice())
                } else if hash_oid == oid::SHA256 {
                    let exp_n = C::Sha256::digest(issuer.subject_raw);
                    let exp_k = C::Sha256::digest(issuer_spki_bits);
                    Ok(name_hash == exp_n.as_slice() && key_hash == exp_k.as_slice())
                } else if hash_oid == oid::SHA384 {
                    let exp_n = C::Sha384::digest(issuer.subject_raw);
                    let exp_k = C::Sha384::digest(issuer_spki_bits);
                    Ok(name_hash == exp_n.as_slice() && key_hash == exp_k.as_slice())
                } else {
                    Err(X509Error::OcspInvalid)
                }
            })?;

        let (st_tag, st_body) = sr.read_tlv().map_err(|_| X509Error::OcspInvalid)?;
        let status = if st_tag == tag::context_primitive(0) {
            if !st_body.is_empty() {
                return Err(X509Error::OcspInvalid);
            }

            OcspCertStatus::Good
        } else if st_tag == tag::context_constructed(1) {
            let mut rvr = DerReader::new(st_body);
            let rev_time = parse_ocsp_generalized_time(&mut rvr)?;
            if rvr.peek_tag() == Some(tag::context_constructed(0)) {
                rvr.read_nested(tag::context_constructed(0), |er| {
                    let (et, ev) = er.read_tlv()?;
                    if et != TAG_ENUMERATED || ev.len() != 1 {
                        return Err(DerError::UnsupportedTag);
                    }

                    Ok(())
                })
                .map_err(|_| X509Error::OcspInvalid)?;
            }

            rvr.finish().map_err(|_| X509Error::OcspInvalid)?;
            OcspCertStatus::Revoked {
                revoked_at: rev_time,
            }
        } else if st_tag == tag::context_primitive(2) {
            if !st_body.is_empty() {
                return Err(X509Error::OcspInvalid);
            }

            OcspCertStatus::Unknown
        } else {
            return Err(X509Error::OcspInvalid);
        };

        let this_update = parse_ocsp_generalized_time(&mut sr)?;
        let next_update = if sr.peek_tag() == Some(tag::context_constructed(0)) {
            let nu_outer = sr
                .read_tagged(tag::context_constructed(0))
                .map_err(|_| X509Error::OcspInvalid)?;
            let mut nur = DerReader::new(nu_outer);
            let nu = parse_ocsp_generalized_time(&mut nur)?;
            nur.finish().map_err(|_| X509Error::OcspInvalid)?;
            Some(nu)
        } else {
            None
        };

        if sr.peek_tag() == Some(tag::context_constructed(1)) {
            let sext = sr
                .read_nested(tag::context_constructed(1), |er| {
                    er.read_tagged(tag::SEQUENCE)
                })
                .map_err(|_| X509Error::OcspInvalid)?;
            check_ocsp_extensions_non_critical(sext)?;
        }

        sr.finish().map_err(|_| X509Error::OcspInvalid)?;

        if id_matches {
            if matched_status.is_some() {
                return Err(X509Error::OcspInvalid);
            }

            matched_status = Some((status, this_update, next_update));
        }
    }

    let Some((status, this_update, next_update)) = matched_status else {
        return Err(X509Error::OcspInvalid);
    };

    let now_s = now.secs();
    let this_s = this_update.secs();
    if this_s > now_s.saturating_add(OCSP_CLOCK_SKEW_SECS) {
        return Err(X509Error::OcspInvalid);
    }

    if let Some(nu) = next_update {
        let next_s = nu.secs();
        if next_s < this_s || now_s > next_s.saturating_add(OCSP_CLOCK_SKEW_SECS) {
            return Err(X509Error::OcspInvalid);
        }
    } else if now_s.saturating_sub(this_s) > OCSP_MAX_AGE_WITHOUT_NEXT_UPDATE_SECS {
        return Err(X509Error::OcspInvalid);
    }

    match status {
        OcspCertStatus::Good => Ok(()),
        OcspCertStatus::Revoked { .. } => Err(X509Error::CertificateRevoked),
        OcspCertStatus::Unknown => Err(X509Error::OcspUnknownStatus),
    }
}

/// Verifies a DER-encoded RFC 6960 `OCSPResponse` using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub fn verify_ocsp_response(
    ocsp_der: &[u8],
    leaf_der: &[u8],
    issuer_der: &[u8],
    now: UnixTimestamp,
) -> Result<(), X509Error> {
    verify_ocsp_response_with::<NativeCrypto>(ocsp_der, leaf_der, issuer_der, now)
}

/// Parameters for building a delegated RFC 6960 OCSP responder certificate.
#[derive(Debug, Clone)]
pub struct OcspResponderCertParams<'a> {
    pub serial: u64,
    pub subject_cn: &'a str,
    pub issuer_cn: &'a str,
    pub not_before: UnixTimestamp,
    pub not_after: UnixTimestamp,
    pub include_ocsp_signing_eku: bool,
}

/// Builds a delegated RFC 6960 OCSP responder X.509 v3 certificate DER (`id-kp-OCSPSigning` +
/// `id-pkix-ocsp-nocheck`) signed by `issuer_key`.
#[cfg(feature = "native-crypto")]
pub fn build_ocsp_responder_cert_der(
    params: &OcspResponderCertParams<'_>,
    responder_key: &TlsSigningKey,
    issuer_key: &TlsSigningKey,
    rng: &mut Rng,
    out: &mut ByteBuf<'_>,
) -> Result<usize, X509Error> {
    let mut tbs_raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut tbs = ByteBuf::from_uninit_slice(&mut tbs_raw);

    let mut v_raw = [MaybeUninit::<u8>::uninit(); 8];
    let mut v_buf = ByteBuf::from_uninit_slice(&mut v_raw);
    write_der_positive_integer(&mut v_buf, &[2])?;
    write_der_tlv(&mut tbs, tag::context_constructed(0), v_buf.as_bytes())?;

    let ser = params.serial.max(1).to_be_bytes();
    let first_nz = ser.iter().position(|&b| b != 0).unwrap_or(7);
    write_der_positive_integer(&mut tbs, ser.get(first_nz..).unwrap_or(&[1]))?;

    let mut alg_raw = [MaybeUninit::<u8>::uninit(); 32];
    let mut alg_buf = ByteBuf::from_uninit_slice(&mut alg_raw);
    write_der_oid(&mut alg_buf, issuer_key.oid())?;
    write_der_tlv(&mut tbs, tag::SEQUENCE, alg_buf.as_bytes())?;

    write_cn_name(&mut tbs, params.issuer_cn)?;

    let mut val_raw = [MaybeUninit::<u8>::uninit(); 48];
    let mut val_buf = ByteBuf::from_uninit_slice(&mut val_raw);
    write_x509_time(&mut val_buf, params.not_before)?;
    write_x509_time(&mut val_buf, params.not_after)?;
    write_der_tlv(&mut tbs, tag::SEQUENCE, val_buf.as_bytes())?;

    write_cn_name(&mut tbs, params.subject_cn)?;
    responder_key.write_spki_der(&mut tbs)?;

    let mut exts_raw = [MaybeUninit::<u8>::uninit(); 512];
    let mut exts = ByteBuf::from_uninit_slice(&mut exts_raw);

    // BasicConstraints: CA:FALSE
    let mut bc_seq_raw = [MaybeUninit::<u8>::uninit(); 16];
    let mut bc_seq = ByteBuf::from_uninit_slice(&mut bc_seq_raw);
    write_der_tlv(&mut bc_seq, tag::SEQUENCE, &[])?;

    write_extension(
        &mut exts,
        OID_EXT_BASIC_CONSTRAINTS,
        true,
        bc_seq.as_bytes(),
    )?;

    // KeyUsage: digitalSignature
    let mut ku_raw = [MaybeUninit::<u8>::uninit(); 8];
    let mut ku = ByteBuf::from_uninit_slice(&mut ku_raw);
    write_der_bit_string(&mut ku, 7, &[0x80])?;
    write_extension(&mut exts, OID_EXT_KEY_USAGE, true, ku.as_bytes())?;

    if params.include_ocsp_signing_eku {
        let mut eku_inner_raw = [MaybeUninit::<u8>::uninit(); 24];
        let mut eku_inner = ByteBuf::from_uninit_slice(&mut eku_inner_raw);
        write_der_oid(&mut eku_inner, OID_EKU_OCSP_SIGNING)?;
        let mut eku_seq_raw = [MaybeUninit::<u8>::uninit(); 32];
        let mut eku_seq = ByteBuf::from_uninit_slice(&mut eku_seq_raw);
        write_der_tlv(&mut eku_seq, tag::SEQUENCE, eku_inner.as_bytes())?;
        write_extension(&mut exts, OID_EXT_EKU, false, eku_seq.as_bytes())?;
    }

    // id-pkix-ocsp-nocheck (RFC 6960 §4.2.2.2.1): extnValue is DER NULL (`05 00`).
    let mut nc_raw = [MaybeUninit::<u8>::uninit(); 8];
    let mut nc = ByteBuf::from_uninit_slice(&mut nc_raw);
    write_der_null(&mut nc)?;
    write_extension(&mut exts, OID_EXT_OCSP_NOCHECK, false, nc.as_bytes())?;

    let mut exts_seq_raw = [MaybeUninit::<u8>::uninit(); 544];
    let mut exts_seq = ByteBuf::from_uninit_slice(&mut exts_seq_raw);
    write_der_tlv(&mut exts_seq, tag::SEQUENCE, exts.as_bytes())?;
    write_der_tlv(&mut tbs, tag::context_constructed(3), exts_seq.as_bytes())?;

    let mut tbs_tlv_raw = [MaybeUninit::<u8>::uninit(); 4128];
    let mut tbs_tlv = ByteBuf::from_uninit_slice(&mut tbs_tlv_raw);
    write_der_tlv(&mut tbs_tlv, tag::SEQUENCE, tbs.as_bytes())?;

    let mut sig_raw = [MaybeUninit::<u8>::uninit(); 4700];
    let mut sig_buf = ByteBuf::from_uninit_slice(&mut sig_raw);
    let _ = issuer_key.sign_into(rng, tbs_tlv.as_bytes(), &mut sig_buf)?;

    let mut cert_body_raw = [MaybeUninit::<u8>::uninit(); 9216];
    let mut cert_body = ByteBuf::from_uninit_slice(&mut cert_body_raw);
    let _ = cert_body
        .put_slice(tbs_tlv.as_bytes())
        .map_err(|_| X509Error::BufferTooSmall)?;
    write_der_tlv(&mut cert_body, tag::SEQUENCE, alg_buf.as_bytes())?;
    write_der_bit_string(&mut cert_body, 0, sig_buf.as_bytes())?;

    let start = out.len();
    write_der_tlv(out, tag::SEQUENCE, cert_body.as_bytes())?;
    Ok(out.len().saturating_sub(start))
}

/// Parameters for building a deterministic RFC 6960 `OCSPResponse` DER payload.
#[derive(Debug, Clone, Copy)]
pub struct OcspResponseBuilderParams<'a> {
    pub leaf_der: &'a [u8],
    pub issuer_der: &'a [u8],

    /// `None` when `signer_key` is the issuing CA itself; `Some(responder_cert_der)` for a
    /// delegated OCSP responder included in `BasicOCSPResponse.certs`.
    pub responder_cert_der: Option<&'a [u8]>,

    pub status: OcspCertStatus,
    pub this_update: UnixTimestamp,
    pub next_update: Option<UnixTimestamp>,
    pub use_sha256_cert_id: bool,
    pub responder_id_by_key: bool,
}

/// Builds and signs a valid RFC 6960 `OCSPResponse` DER into `out`.
#[cfg(feature = "native-crypto")]
#[allow(clippy::too_many_lines)]
pub fn build_ocsp_response_der(
    params: &OcspResponseBuilderParams<'_>,
    signer_key: &TlsSigningKey,
    rng: &mut Rng,
    out: &mut ByteBuf<'_>,
) -> Result<usize, X509Error> {
    let leaf = parse_cert_der(params.leaf_der)?;
    let issuer = parse_cert_der(params.issuer_der)?;
    let issuer_spki_bits = extract_spki_public_key_bytes(issuer.spki_raw)?;

    let responder_cert = match params.responder_cert_der {
        Some(d) => parse_cert_der(d)?,
        None => issuer,
    };

    // CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }
    let mut cid_body_raw = [MaybeUninit::<u8>::uninit(); 256];
    let mut cid_body = ByteBuf::from_uninit_slice(&mut cid_body_raw);
    let mut halg_raw = [MaybeUninit::<u8>::uninit(); 32];
    let mut halg = ByteBuf::from_uninit_slice(&mut halg_raw);

    if params.use_sha256_cert_id {
        write_der_oid(&mut halg, oid::SHA256)?;
        write_der_null(&mut halg)?;
        write_der_tlv(&mut cid_body, tag::SEQUENCE, halg.as_bytes())?;
        let nh = Sha256::digest(issuer.subject_raw);
        let kh = Sha256::digest(issuer_spki_bits);
        write_der_tlv(&mut cid_body, tag::OCTET_STRING, &nh)?;
        write_der_tlv(&mut cid_body, tag::OCTET_STRING, &kh)?;
    } else {
        write_der_oid(&mut halg, OID_SHA1)?;
        write_der_null(&mut halg)?;
        write_der_tlv(&mut cid_body, tag::SEQUENCE, halg.as_bytes())?;
        let nh = sha1_identifier_digest(issuer.subject_raw);
        let kh = sha1_identifier_digest(issuer_spki_bits);
        write_der_tlv(&mut cid_body, tag::OCTET_STRING, &nh)?;
        write_der_tlv(&mut cid_body, tag::OCTET_STRING, &kh)?;
    }

    write_der_tlv(&mut cid_body, tag::INTEGER, leaf.serial_raw)?;

    let mut sr_body_raw = [MaybeUninit::<u8>::uninit(); 384];
    let mut sr_body = ByteBuf::from_uninit_slice(&mut sr_body_raw);
    write_der_tlv(&mut sr_body, tag::SEQUENCE, cid_body.as_bytes())?;

    match params.status {
        OcspCertStatus::Good => {
            write_der_tlv(&mut sr_body, tag::context_primitive(0), &[])?;
        }
        OcspCertStatus::Revoked { revoked_at } => {
            let mut rev_raw = [MaybeUninit::<u8>::uninit(); 32];
            let mut rev_buf = ByteBuf::from_uninit_slice(&mut rev_raw);
            write_generalized_time(&mut rev_buf, revoked_at)?;

            write_der_tlv(
                &mut sr_body,
                tag::context_constructed(1),
                rev_buf.as_bytes(),
            )?;
        }
        OcspCertStatus::Unknown => {
            write_der_tlv(&mut sr_body, tag::context_primitive(2), &[])?;
        }
    }

    write_generalized_time(&mut sr_body, params.this_update)?;
    if let Some(nu) = params.next_update {
        let mut nu_raw = [MaybeUninit::<u8>::uninit(); 32];
        let mut nu_buf = ByteBuf::from_uninit_slice(&mut nu_raw);
        write_generalized_time(&mut nu_buf, nu)?;
        write_der_tlv(&mut sr_body, tag::context_constructed(0), nu_buf.as_bytes())?;
    }

    let mut responses_raw = [MaybeUninit::<u8>::uninit(); 416];
    let mut responses = ByteBuf::from_uninit_slice(&mut responses_raw);
    write_der_tlv(&mut responses, tag::SEQUENCE, sr_body.as_bytes())?;

    // ResponseData ::= SEQUENCE { responderID, producedAt, responses }
    let mut rd_body_raw = [MaybeUninit::<u8>::uninit(); 1024];
    let mut rd_body = ByteBuf::from_uninit_slice(&mut rd_body_raw);
    if params.responder_id_by_key {
        let resp_spki_bits = extract_spki_public_key_bytes(responder_cert.spki_raw)?;
        let kh = sha1_identifier_digest(resp_spki_bits);
        let mut kh_tlv_raw = [MaybeUninit::<u8>::uninit(); 32];
        let mut kh_tlv = ByteBuf::from_uninit_slice(&mut kh_tlv_raw);
        write_der_tlv(&mut kh_tlv, tag::OCTET_STRING, &kh)?;
        write_der_tlv(&mut rd_body, tag::context_constructed(2), kh_tlv.as_bytes())?;
    } else {
        write_der_tlv(
            &mut rd_body,
            tag::context_constructed(1),
            responder_cert.subject_raw,
        )?;
    }

    write_generalized_time(&mut rd_body, params.this_update)?;
    write_der_tlv(&mut rd_body, tag::SEQUENCE, responses.as_bytes())?;

    let mut tbs_tlv_raw = [MaybeUninit::<u8>::uninit(); 1088];
    let mut tbs_tlv = ByteBuf::from_uninit_slice(&mut tbs_tlv_raw);
    write_der_tlv(&mut tbs_tlv, tag::SEQUENCE, rd_body.as_bytes())?;

    let mut sig_alg_raw = [MaybeUninit::<u8>::uninit(); 32];
    let mut sig_alg = ByteBuf::from_uninit_slice(&mut sig_alg_raw);
    write_der_oid(&mut sig_alg, signer_key.oid())?;

    let mut sig_raw = [MaybeUninit::<u8>::uninit(); 4700];
    let mut sig_buf = ByteBuf::from_uninit_slice(&mut sig_raw);
    let _ = signer_key.sign_into(rng, tbs_tlv.as_bytes(), &mut sig_buf)?;

    let mut basic_body_raw = [MaybeUninit::<u8>::uninit(); 14_336];
    let mut basic_body = ByteBuf::from_uninit_slice(&mut basic_body_raw);
    let _ = basic_body
        .put_slice(tbs_tlv.as_bytes())
        .map_err(|_| X509Error::BufferTooSmall)?;
    write_der_tlv(&mut basic_body, tag::SEQUENCE, sig_alg.as_bytes())?;
    write_der_bit_string(&mut basic_body, 0, sig_buf.as_bytes())?;

    if let Some(rc_der) = params.responder_cert_der {
        let mut certs_seq_raw = [MaybeUninit::<u8>::uninit(); 8192];
        let mut certs_seq = ByteBuf::from_uninit_slice(&mut certs_seq_raw);
        write_der_tlv(&mut certs_seq, tag::SEQUENCE, rc_der)?;

        write_der_tlv(
            &mut basic_body,
            tag::context_constructed(0),
            certs_seq.as_bytes(),
        )?;
    }

    let mut basic_tlv_raw = [MaybeUninit::<u8>::uninit(); 14_400];
    let mut basic_tlv = ByteBuf::from_uninit_slice(&mut basic_tlv_raw);
    write_der_tlv(&mut basic_tlv, tag::SEQUENCE, basic_body.as_bytes())?;

    let mut resp_bytes_body_raw = [MaybeUninit::<u8>::uninit(); 14_464];
    let mut resp_bytes_body = ByteBuf::from_uninit_slice(&mut resp_bytes_body_raw);
    write_der_oid(&mut resp_bytes_body, OID_OCSP_BASIC)?;

    write_der_tlv(
        &mut resp_bytes_body,
        tag::OCTET_STRING,
        basic_tlv.as_bytes(),
    )?;

    let mut resp_bytes_seq_raw = [MaybeUninit::<u8>::uninit(); 14_496];
    let mut resp_bytes_seq = ByteBuf::from_uninit_slice(&mut resp_bytes_seq_raw);
    write_der_tlv(
        &mut resp_bytes_seq,
        tag::SEQUENCE,
        resp_bytes_body.as_bytes(),
    )?;

    let mut outer_body_raw = [MaybeUninit::<u8>::uninit(); 14_528];
    let mut outer_body = ByteBuf::from_uninit_slice(&mut outer_body_raw);
    write_der_tlv(&mut outer_body, TAG_ENUMERATED, &[0x00])?;

    write_der_tlv(
        &mut outer_body,
        tag::context_constructed(0),
        resp_bytes_seq.as_bytes(),
    )?;

    let start = out.len();
    write_der_tlv(out, tag::SEQUENCE, outer_body.as_bytes())?;
    Ok(out.len().saturating_sub(start))
}

// =============================================================================
// Arena-Backed RFC 5280 Certificate Revocation List (`CrlSet`) Verifier & Builder
// =============================================================================

#[derive(Debug, Clone, Copy)]
struct CrlRevokedEntry<'a> {
    issuer_norm_hash: u64,
    issuer_raw: &'a [u8],
    serial_raw: &'a [u8],
}

/// Verified, sorted, binary-searchable RFC 5280 Certificate Revocation List set in an [`Arena`].
///
/// Covariant over `'a` and zero-`Drop` so it embeds directly into `ClientConfig<'a>` /
/// `ServerConfig<'a>` for offline / air-gapped TLS and mTLS revocation enforcement.
#[derive(Debug, Clone, Copy)]
pub struct CrlSet<'a> {
    entries: &'a [CrlRevokedEntry<'a>],
}

impl<'a> CrlSet<'a> {
    /// Parses, cryptographically verifies, and indexes a single DER-encoded RFC 5280 `CertificateList`
    /// signed by `issuer_cert_der` at explicit time `now`, using provider `C`.
    pub fn from_der_in_with<C: CryptoProvider>(
        arena: &mut Arena<'a>,
        crl_der: &[u8],
        issuer_cert_der: &[u8],
        now: UnixTimestamp,
    ) -> Result<Self, X509Error> {
        Self::from_ders_in_with::<C>(arena, &[(crl_der, issuer_cert_der)], now)
    }

    /// Parses, cryptographically verifies, and indexes a single DER-encoded RFC 5280 `CertificateList`
    /// using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    pub fn from_der_in(
        arena: &mut Arena<'a>,
        crl_der: &[u8],
        issuer_cert_der: &[u8],
        now: UnixTimestamp,
    ) -> Result<Self, X509Error> {
        Self::from_der_in_with::<NativeCrypto>(arena, crl_der, issuer_cert_der, now)
    }

    /// Parses, verifies, and indexes one or more `(crl_der, issuer_cert_der)` pairs into a single
    /// sorted [`CrlSet`] using provider `C`.
    #[allow(clippy::too_many_lines)]
    pub fn from_ders_in_with<C: CryptoProvider>(
        arena: &mut Arena<'a>,
        crls_and_issuers: &[(&[u8], &[u8])],
        now: UnixTimestamp,
    ) -> Result<Self, X509Error> {
        let mut total_entries = 0usize;
        for &(crl_der, issuer_der) in crls_and_issuers {
            total_entries = total_entries
                .checked_add(validate_and_count_crl_der::<C>(crl_der, issuer_der, now)?)
                .ok_or(X509Error::BufferTooSmall)?;
        }

        if total_entries == 0 {
            return Ok(Self { entries: &[] });
        }

        let entries = arena
            .alloc_copied(
                total_entries,
                CrlRevokedEntry {
                    issuer_norm_hash: 0,
                    issuer_raw: &[],
                    serial_raw: &[],
                },
            )
            .map_err(|_| X509Error::BufferTooSmall)?;

        let mut cursor = 0usize;
        for &(crl_der, _) in crls_and_issuers {
            let mut top = DerReader::new(crl_der);
            let body = top.read_tagged(tag::SEQUENCE)?;
            let mut cr = DerReader::new(body);
            let tbs_body = cr.read_tagged(tag::SEQUENCE)?;
            let mut tr = DerReader::new(tbs_body);
            if tr.peek_tag() == Some(tag::INTEGER) {
                let _ = tr.read_integer_bytes()?;
            }

            let _ = tr.read_tagged(tag::SEQUENCE)?; // signature alg
            let iss_rem = tr.remaining();
            let _ = tr.read_tagged(tag::SEQUENCE)?;
            let iss_len = iss_rem.len().saturating_sub(tr.remaining().len());
            let iss_slice = iss_rem.get(..iss_len).unwrap_or(&[]);
            let stored_issuer = arena
                .alloc_copied(iss_slice.len(), 0u8)
                .map_err(|_| X509Error::BufferTooSmall)?;
            stored_issuer.copy_from_slice(iss_slice);
            let iss_hash = canonical_name_hash(stored_issuer);

            let _ = parse_x509_time(&mut tr)?;
            if matches!(tr.peek_tag(), Some(tag::UTC_TIME | tag::GENERALIZED_TIME)) {
                let _ = parse_x509_time(&mut tr)?;
            }

            if tr.peek_tag() == Some(tag::SEQUENCE) {
                let rev_seq = tr.read_tagged(tag::SEQUENCE)?;
                let mut rr = DerReader::new(rev_seq);
                while !rr.is_empty() {
                    let item = rr.read_tagged(tag::SEQUENCE)?;
                    let mut ir = DerReader::new(item);
                    let ser = ir.read_integer_bytes()?;
                    let stored_ser = arena
                        .alloc_copied(ser.len(), 0u8)
                        .map_err(|_| X509Error::BufferTooSmall)?;
                    stored_ser.copy_from_slice(ser);

                    if let Some(dst) = entries.get_mut(cursor) {
                        *dst = CrlRevokedEntry {
                            issuer_norm_hash: iss_hash,
                            issuer_raw: stored_issuer,
                            serial_raw: stored_ser,
                        };
                    }

                    cursor += 1;
                }
            }
        }

        // In-place Shell sort by `(issuer_norm_hash, serial_raw)` (zero recursion, zero extra alloc).
        let n = entries.len();
        let mut gap = n / 2;
        while gap > 0 {
            for i in gap..n {
                let Some(cur) = entries.get(i).copied() else {
                    continue;
                };

                let mut j = i;
                while j >= gap {
                    let Some(prev) = entries.get(j - gap).copied() else {
                        break;
                    };

                    if (prev.issuer_norm_hash, prev.serial_raw)
                        <= (cur.issuer_norm_hash, cur.serial_raw)
                    {
                        break;
                    }

                    if let Some(dst) = entries.get_mut(j) {
                        *dst = prev;
                    }

                    j -= gap;
                }

                if let Some(dst) = entries.get_mut(j) {
                    *dst = cur;
                }
            }

            gap /= 2;
        }

        Ok(Self { entries })
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` in `O(log N)` if `cert` appears in this [`CrlSet`] under its issuing CA.
    #[must_use]
    pub fn is_cert_revoked(&self, cert: &ParsedCert<'_>) -> bool {
        if self.entries.is_empty() {
            return false;
        }

        let target_hash = canonical_name_hash(cert.issuer_raw);
        let key = (target_hash, cert.serial_raw);
        let mut idx = self
            .entries
            .partition_point(|e| (e.issuer_norm_hash, e.serial_raw) < key);

        while let Some(e) = self.entries.get(idx) {
            if (e.issuer_norm_hash, e.serial_raw) != key {
                break;
            }

            if x509_names_equal(e.issuer_raw, cert.issuer_raw) {
                return true;
            }

            idx += 1;
        }

        false
    }

    /// Parses `cert_der` and checks whether its serial number is revoked in `O(log N)`.
    pub fn is_der_revoked(&self, cert_der: &[u8]) -> Result<bool, X509Error> {
        let cert = parse_cert_der(cert_der)?;
        Ok(self.is_cert_revoked(&cert))
    }

    /// Parses, verifies, and indexes one or more `(crl_der, issuer_cert_der)` pairs using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    pub fn from_ders_in(
        arena: &mut Arena<'a>,
        crls_and_issuers: &[(&[u8], &[u8])],
        now: UnixTimestamp,
    ) -> Result<Self, X509Error> {
        Self::from_ders_in_with::<NativeCrypto>(arena, crls_and_issuers, now)
    }
}

/// Convenience wrapper for [`CrlSet::from_der_in_with`].
pub fn parse_crl_der_in_with<'a, C: CryptoProvider>(
    arena: &mut Arena<'a>,
    crl_der: &[u8],
    issuer_cert_der: &[u8],
    now: UnixTimestamp,
) -> Result<CrlSet<'a>, X509Error> {
    CrlSet::from_der_in_with::<C>(arena, crl_der, issuer_cert_der, now)
}

/// Convenience wrapper for [`CrlSet::from_der_in`].
#[cfg(feature = "native-crypto")]
pub fn parse_crl_der_in<'a>(
    arena: &mut Arena<'a>,
    crl_der: &[u8],
    issuer_cert_der: &[u8],
    now: UnixTimestamp,
) -> Result<CrlSet<'a>, X509Error> {
    CrlSet::from_der_in(arena, crl_der, issuer_cert_der, now)
}

#[allow(clippy::too_many_lines)]
fn validate_and_count_crl_der<C: CryptoProvider>(
    crl_der: &[u8],
    issuer_cert_der: &[u8],
    now: UnixTimestamp,
) -> Result<usize, X509Error> {
    let issuer = parse_cert_der(issuer_cert_der)?;
    check_validity(&issuer, now)?;
    if issuer.version != 0 && !issuer.is_ca {
        return Err(X509Error::NotACa);
    }

    if issuer.has_key_usage && !issuer.ku_crl_sign {
        return Err(X509Error::InvalidKeyUsage);
    }

    let mut top = DerReader::new(crl_der);
    let body = top.read_tagged(tag::SEQUENCE)?;
    top.finish()?;

    let mut cr = DerReader::new(body);
    let tbs_rem = cr.remaining();
    let tbs_body = cr.read_tagged(tag::SEQUENCE)?;
    let tbs_len = tbs_rem.len().saturating_sub(cr.remaining().len());
    let tbs_raw = tbs_rem
        .get(..tbs_len)
        .ok_or(X509Error::Der(DerError::Truncated))?;

    let outer_alg_rem = cr.remaining();
    let outer_alg_body = cr.read_tagged(tag::SEQUENCE)?;
    let outer_alg_len = outer_alg_rem.len().saturating_sub(cr.remaining().len());
    let outer_alg_raw = outer_alg_rem
        .get(..outer_alg_len)
        .ok_or(X509Error::Der(DerError::Truncated))?;

    let sig_bytes = cr.read_bit_string_bytes()?;
    cr.finish()?;

    let mut tr = DerReader::new(tbs_body);
    let version = if tr.peek_tag() == Some(tag::INTEGER) {
        let vb = tr.read_integer_bytes()?;
        if vb != [0x01] {
            return Err(X509Error::InvalidVersion);
        }

        1u8
    } else {
        0u8
    };

    let inner_alg_rem = tr.remaining();
    let _ = tr.read_tagged(tag::SEQUENCE)?;
    let inner_alg_len = inner_alg_rem.len().saturating_sub(tr.remaining().len());
    let inner_alg_raw = inner_alg_rem
        .get(..inner_alg_len)
        .ok_or(X509Error::Der(DerError::Truncated))?;
    if inner_alg_raw != outer_alg_raw {
        return Err(X509Error::AlgorithmMismatch);
    }

    let crl_issuer_rem = tr.remaining();
    let crl_issuer_body = tr.read_tagged(tag::SEQUENCE)?;
    validate_x509_name_body(crl_issuer_body, false)?;
    let crl_issuer_len = crl_issuer_rem.len().saturating_sub(tr.remaining().len());
    let crl_issuer_raw = crl_issuer_rem
        .get(..crl_issuer_len)
        .ok_or(X509Error::Der(DerError::Truncated))?;
    if !x509_names_equal(crl_issuer_raw, issuer.subject_raw) {
        return Err(X509Error::UnknownIssuer);
    }

    let this_update = parse_x509_time(&mut tr)?;
    if now < this_update {
        return Err(X509Error::NotYetValid);
    }

    if matches!(tr.peek_tag(), Some(tag::UTC_TIME | tag::GENERALIZED_TIME)) {
        let next_update = parse_x509_time(&mut tr)?;
        if next_update < this_update {
            return Err(X509Error::InvalidTime);
        }

        if now > next_update {
            return Err(X509Error::Expired);
        }
    }

    let mut count = 0usize;
    if tr.peek_tag() == Some(tag::SEQUENCE) {
        let rev_seq = tr.read_tagged(tag::SEQUENCE)?;
        if rev_seq.is_empty() {
            return Err(X509Error::InvalidExtension);
        }

        let mut rr = DerReader::new(rev_seq);
        while !rr.is_empty() {
            let item = rr.read_tagged(tag::SEQUENCE)?;
            let mut ir = DerReader::new(item);
            let _serial = ir.read_integer_bytes()?;
            let _rev_date = parse_x509_time(&mut ir)?;

            if ir.peek_tag() == Some(tag::SEQUENCE) {
                if version != 1 {
                    return Err(X509Error::InvalidVersion);
                }

                let entry_exts = ir.read_tagged(tag::SEQUENCE)?;
                let mut er = DerReader::new(entry_exts);
                while !er.is_empty() {
                    let eb = er.read_tagged(tag::SEQUENCE)?;
                    let mut xr = DerReader::new(eb);
                    let eoid = xr.read_oid()?;

                    let crit = if xr.peek_tag() == Some(tag::BOOLEAN) {
                        let c = xr.read_bool()?;
                        if !c {
                            return Err(X509Error::InvalidExtension);
                        }

                        true
                    } else {
                        false
                    };

                    let _ = xr.read_octet_string()?;
                    xr.finish()?;
                    if crit && eoid != OID_CRL_REASON {
                        return Err(X509Error::UnknownCriticalExtension);
                    }
                }
            }

            ir.finish()?;
            count += 1;
        }
    }

    if tr.peek_tag() == Some(tag::context_constructed(0)) {
        if version != 1 {
            return Err(X509Error::InvalidVersion);
        }

        let crl_exts = tr.read_nested(tag::context_constructed(0), |er| {
            er.read_tagged(tag::SEQUENCE)
        })?;

        let mut er = DerReader::new(crl_exts);
        let mut seen: InlineVec<&[u8], MAX_EXTENSIONS> = InlineVec::new();
        while !er.is_empty() {
            let eb = er.read_tagged(tag::SEQUENCE)?;
            let mut xr = DerReader::new(eb);
            let eoid = xr.read_oid()?;
            if seen.as_slice().contains(&eoid) || seen.try_push(eoid).is_err() {
                return Err(X509Error::DuplicateExtension);
            }

            let crit = if xr.peek_tag() == Some(tag::BOOLEAN) {
                let c = xr.read_bool()?;
                if !c {
                    return Err(X509Error::InvalidExtension);
                }

                true
            } else {
                false
            };

            let _ = xr.read_octet_string()?;
            xr.finish()?;
            if crit && eoid != OID_EXT_AKI && eoid != OID_CRL_NUMBER {
                return Err(X509Error::UnknownCriticalExtension);
            }
        }
    }

    tr.finish()?;

    let sig_alg = parse_sig_alg(outer_alg_body, issuer.spki_raw)?;
    let issuer_pk = CertPublicKeyWith::<C>::from_spki_der(issuer.spki_raw)?;
    issuer_pk.verify_cert_signature(sig_alg, tbs_raw, sig_bytes)?;

    Ok(count)
}

/// Parameters for building a deterministic RFC 5280 v2 `CertificateList` (CRL) DER payload.
#[derive(Debug, Clone, Copy)]
pub struct CrlBuilderParams<'a> {
    pub issuer_cn: &'a str,
    pub crl_number: u64,
    pub this_update: UnixTimestamp,
    pub next_update: Option<UnixTimestamp>,
    pub revoked_serials: &'a [u64],
    pub revocation_time: UnixTimestamp,
}

/// Builds and signs a valid RFC 5280 v2 `CertificateList` (CRL) DER into `out`.
#[cfg(feature = "native-crypto")]
pub fn build_crl_der(
    params: &CrlBuilderParams<'_>,
    issuer_key: &TlsSigningKey,
    rng: &mut Rng,
    out: &mut ByteBuf<'_>,
) -> Result<usize, X509Error> {
    let mut tbs_raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut tbs = ByteBuf::from_uninit_slice(&mut tbs_raw);

    // version = v2 (1)
    write_der_positive_integer(&mut tbs, &[1])?;

    let mut alg_raw = [MaybeUninit::<u8>::uninit(); 32];
    let mut alg_buf = ByteBuf::from_uninit_slice(&mut alg_raw);
    write_der_oid(&mut alg_buf, issuer_key.oid())?;
    write_der_tlv(&mut tbs, tag::SEQUENCE, alg_buf.as_bytes())?;

    write_cn_name(&mut tbs, params.issuer_cn)?;
    write_x509_time(&mut tbs, params.this_update)?;
    if let Some(nu) = params.next_update {
        write_x509_time(&mut tbs, nu)?;
    }

    if !params.revoked_serials.is_empty() {
        let mut rev_list_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut rev_list = ByteBuf::from_uninit_slice(&mut rev_list_raw);
        for &serial in params.revoked_serials {
            let mut item_raw = [MaybeUninit::<u8>::uninit(); 48];
            let mut item = ByteBuf::from_uninit_slice(&mut item_raw);
            let ser = serial.max(1).to_be_bytes();
            let first_nz = ser.iter().position(|&b| b != 0).unwrap_or(7);
            write_der_positive_integer(&mut item, ser.get(first_nz..).unwrap_or(&[1]))?;
            write_x509_time(&mut item, params.revocation_time)?;
            write_der_tlv(&mut rev_list, tag::SEQUENCE, item.as_bytes())?;
        }

        write_der_tlv(&mut tbs, tag::SEQUENCE, rev_list.as_bytes())?;
    }

    // crlExtensions [0] EXPLICIT: AKI + cRLNumber
    let mut exts_raw = [MaybeUninit::<u8>::uninit(); 160];
    let mut exts = ByteBuf::from_uninit_slice(&mut exts_raw);
    {
        let aki = issuer_key.key_id_20();
        let mut aki_inner_raw = [MaybeUninit::<u8>::uninit(); 32];
        let mut aki_inner = ByteBuf::from_uninit_slice(&mut aki_inner_raw);
        write_der_tlv(&mut aki_inner, tag::context_primitive(0), &aki)?;
        let mut aki_seq_raw = [MaybeUninit::<u8>::uninit(); 40];
        let mut aki_seq = ByteBuf::from_uninit_slice(&mut aki_seq_raw);
        write_der_tlv(&mut aki_seq, tag::SEQUENCE, aki_inner.as_bytes())?;
        write_extension(&mut exts, OID_EXT_AKI, false, aki_seq.as_bytes())?;
    }

    {
        let num = params.crl_number.max(1).to_be_bytes();
        let first_nz = num.iter().position(|&b| b != 0).unwrap_or(7);
        let mut num_raw = [MaybeUninit::<u8>::uninit(); 16];
        let mut num_buf = ByteBuf::from_uninit_slice(&mut num_raw);
        write_der_positive_integer(&mut num_buf, num.get(first_nz..).unwrap_or(&[1]))?;
        write_extension(&mut exts, OID_CRL_NUMBER, false, num_buf.as_bytes())?;
    }

    let mut exts_seq_raw = [MaybeUninit::<u8>::uninit(); 192];
    let mut exts_seq = ByteBuf::from_uninit_slice(&mut exts_seq_raw);
    write_der_tlv(&mut exts_seq, tag::SEQUENCE, exts.as_bytes())?;
    write_der_tlv(&mut tbs, tag::context_constructed(0), exts_seq.as_bytes())?;

    let mut tbs_tlv_raw = [MaybeUninit::<u8>::uninit(); 4128];
    let mut tbs_tlv = ByteBuf::from_uninit_slice(&mut tbs_tlv_raw);
    write_der_tlv(&mut tbs_tlv, tag::SEQUENCE, tbs.as_bytes())?;

    let mut sig_raw = [MaybeUninit::<u8>::uninit(); 4700];
    let mut sig_buf = ByteBuf::from_uninit_slice(&mut sig_raw);
    let _ = issuer_key.sign_into(rng, tbs_tlv.as_bytes(), &mut sig_buf)?;

    let mut crl_body_raw = [MaybeUninit::<u8>::uninit(); 9216];
    let mut crl_body = ByteBuf::from_uninit_slice(&mut crl_body_raw);
    let _ = crl_body
        .put_slice(tbs_tlv.as_bytes())
        .map_err(|_| X509Error::BufferTooSmall)?;
    write_der_tlv(&mut crl_body, tag::SEQUENCE, alg_buf.as_bytes())?;
    write_der_bit_string(&mut crl_body, 0, sig_buf.as_bytes())?;

    let start = out.len();
    write_der_tlv(out, tag::SEQUENCE, crl_body.as_bytes())?;
    Ok(out.len().saturating_sub(start))
}
