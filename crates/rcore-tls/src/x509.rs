//! Strict RFC 5280 / 6125 / 9525 / 9881 X.509 v3 DER parser, chain verifier, PEM decoder,
//! and deterministic DER certificate builder (Ed25519 + ML-DSA-44/65/87).

#[cfg(all(target_os = "linux", not(miri)))]
use core::ffi::CStr;
use core::mem::MaybeUninit;

use rcore_alloc::Arena;
use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::InlineVec;
use rcore_crypto::Digest as _;
use rcore_crypto::asn1::{
    self, DerError, DerReader, oid, tag, write_der_bit_string, write_der_null, write_der_oid,
    write_der_positive_integer, write_der_tlv, write_spki_no_params,
};
use rcore_crypto::ed25519::{Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey};
use rcore_crypto::mldsa::{
    MlDsa44Signature, MlDsa44SigningKey, MlDsa44VerifyingKey, MlDsa65Signature, MlDsa65SigningKey,
    MlDsa65VerifyingKey, MlDsa87Signature, MlDsa87SigningKey, MlDsa87VerifyingKey,
};
use rcore_crypto::p256::EcdsaP256VerifyingKey;
use rcore_crypto::p384::EcdsaP384VerifyingKey;
use rcore_crypto::rsa::{RsaHash, RsaPublicKey};
use rcore_crypto::sha2::Sha256;
use rcore_encoding::base64;
use rcore_net::{DnsName, IpAddr, Ipv4Addr, Ipv6Addr};
use rcore_rand::Rng;
use rcore_time::UnixTimestamp;
use rcore_time::civil::{Date, DateTime, TimeOfDay};

use crate::wire::SignatureScheme;

/// Maximum certificate chain depth verified (leaf + intermediates + root).
pub const MAX_CHAIN_DEPTH: usize = 8;
/// Maximum extensions inspected per X.509 certificate.
const MAX_EXTENSIONS: usize = 32;
/// Maximum permitted/excluded subtrees per `NameConstraints` extension.
const MAX_CONSTRAINTS: usize = 16;

// X.509 extension & EKU OID DER values (raw content without tag/length).
const OID_EXT_SKI: &[u8] = &[0x55, 0x1D, 0x0E]; // 2.5.29.14
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15
const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19
const OID_EXT_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x1E]; // 2.5.29.30
const OID_EXT_AKI: &[u8] = &[0x55, 0x1D, 0x23]; // 2.5.29.35
const OID_EXT_EKU: &[u8] = &[0x55, 0x1D, 0x25]; // 2.5.29.37

const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const OID_EKU_ANY: &[u8] = &[0x55, 0x1D, 0x25, 0x00];
const OID_ATTR_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3

/// Purpose for which an end-entity X.509 certificate is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyPurpose {
    ServerAuth,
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
    /// Parses either an IPv4/IPv6 literal or a validated DNS hostname.
    pub fn parse(input: &str) -> Result<Self, X509Error> {
        if let Ok(ip) = IpAddr::parse_str(input) {
            return Ok(Self::Ip(ip));
        }
        let name = DnsName::parse(input).map_err(|_| X509Error::InvalidServerName)?;
        if name.is_root() {
            return Err(X509Error::InvalidServerName);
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
    PemFormat,
    BufferTooSmall,
}

impl From<DerError> for X509Error {
    #[inline]
    fn from(e: DerError) -> Self {
        Self::Der(e)
    }
}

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
    RsaPkcs1(RsaHash),
    RsaPss { hash: RsaHash, salt_len: usize },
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
    pub issuer_raw: &'a [u8],
    pub subject_raw: &'a [u8],
    pub not_before: UnixTimestamp,
    pub not_after: UnixTimestamp,
    pub spki_raw: &'a [u8],
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
    pub has_key_usage: bool,
    pub ku_digital_signature: bool,
    pub ku_key_cert_sign: bool,
    pub has_eku: bool,
    pub eku_server_auth: bool,
    pub eku_client_auth: bool,
    pub san_raw: Option<&'a [u8]>,
    pub name_constraints_raw: Option<&'a [u8]>,
}

/// Parsed verified public key extracted from an X.509 `SubjectPublicKeyInfo`.
#[allow(clippy::large_enum_variant)]
pub enum CertPublicKey {
    MlDsa44(MlDsa44VerifyingKey),
    MlDsa65(MlDsa65VerifyingKey),
    MlDsa87(MlDsa87VerifyingKey),
    Ed25519(Ed25519VerifyingKey),
    EcdsaP256(EcdsaP256VerifyingKey),
    EcdsaP384(EcdsaP384VerifyingKey),
    Rsa(RsaPublicKey),
}

impl core::fmt::Debug for CertPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MlDsa44(_) => f.write_str("CertPublicKey::MlDsa44"),
            Self::MlDsa65(_) => f.write_str("CertPublicKey::MlDsa65"),
            Self::MlDsa87(_) => f.write_str("CertPublicKey::MlDsa87"),
            Self::Ed25519(_) => f.write_str("CertPublicKey::Ed25519"),
            Self::EcdsaP256(_) => f.write_str("CertPublicKey::EcdsaP256"),
            Self::EcdsaP384(_) => f.write_str("CertPublicKey::EcdsaP384"),
            Self::Rsa(_) => f.write_str("CertPublicKey::Rsa"),
        }
    }
}

impl CertPublicKey {
    /// Parses a supported public key from raw X.509 `SubjectPublicKeyInfo` DER bytes.
    pub fn from_spki_der(spki: &[u8]) -> Result<Self, X509Error> {
        let mut r = DerReader::new(spki);
        let alg_oid = r.read_sequence(|seq| {
            let alg_oid = seq.read_sequence(|alg| {
                let o = alg.read_oid()?;
                // Consume optional parameters without interpreting them here.
                while !alg.is_empty() {
                    let _ = alg.read_tlv()?;
                }
                Ok(o)
            })?;
            let _ = seq.read_bit_string()?;
            Ok(alg_oid)
        })?;
        r.finish()?;

        if alg_oid == oid::ML_DSA_44 {
            MlDsa44VerifyingKey::from_spki_der(spki)
                .map(Self::MlDsa44)
                .map_err(|_| X509Error::InvalidPublicKey)
        } else if alg_oid == oid::ML_DSA_65 {
            MlDsa65VerifyingKey::from_spki_der(spki)
                .map(Self::MlDsa65)
                .map_err(|_| X509Error::InvalidPublicKey)
        } else if alg_oid == oid::ML_DSA_87 {
            MlDsa87VerifyingKey::from_spki_der(spki)
                .map(Self::MlDsa87)
                .map_err(|_| X509Error::InvalidPublicKey)
        } else if alg_oid == oid::ED25519 {
            Ed25519VerifyingKey::from_spki_der(spki)
                .map(Self::Ed25519)
                .map_err(|_| X509Error::InvalidPublicKey)
        } else if alg_oid == oid::RSA_ENCRYPTION || alg_oid == oid::RSASSA_PSS {
            RsaPublicKey::from_spki_der(spki)
                .map(Self::Rsa)
                .map_err(|_| X509Error::InvalidPublicKey)
        } else if alg_oid == oid::EC_PUBLIC_KEY {
            EcdsaP256VerifyingKey::from_spki_der(spki).map_or_else(
                |_| {
                    EcdsaP384VerifyingKey::from_spki_der(spki)
                        .map(Self::EcdsaP384)
                        .map_err(|_| X509Error::UnsupportedAlgorithm)
                },
                |k| Ok(Self::EcdsaP256(k)),
            )
        } else {
            Err(X509Error::UnsupportedAlgorithm)
        }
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
        match (self, scheme) {
            (Self::MlDsa44(k), SignatureScheme::MlDsa44) => {
                let sig =
                    MlDsa44Signature::from_bytes(signature).map_err(|_| X509Error::BadSignature)?;
                k.verify(content, &sig).map_err(|_| X509Error::BadSignature)
            }
            (Self::MlDsa65(k), SignatureScheme::MlDsa65) => {
                let sig =
                    MlDsa65Signature::from_bytes(signature).map_err(|_| X509Error::BadSignature)?;
                k.verify(content, &sig).map_err(|_| X509Error::BadSignature)
            }
            (Self::MlDsa87(k), SignatureScheme::MlDsa87) => {
                let sig =
                    MlDsa87Signature::from_bytes(signature).map_err(|_| X509Error::BadSignature)?;
                k.verify(content, &sig).map_err(|_| X509Error::BadSignature)
            }
            (Self::Ed25519(k), SignatureScheme::Ed25519) => {
                let Some(arr) = signature.first_chunk::<64>() else {
                    return Err(X509Error::BadSignature);
                };
                if signature.len() != 64 {
                    return Err(X509Error::BadSignature);
                }
                k.verify_strict(content, &Ed25519Signature::from_bytes(*arr))
                    .map_err(|_| X509Error::BadSignature)
            }
            (Self::EcdsaP256(k), SignatureScheme::EcdsaSecp256r1Sha256) => k
                .verify_der_sha256(content, signature)
                .map_err(|_| X509Error::BadSignature),
            (Self::EcdsaP384(k), SignatureScheme::EcdsaSecp384r1Sha384) => k
                .verify_der_sha384(content, signature)
                .map_err(|_| X509Error::BadSignature),
            (
                Self::Rsa(k),
                SignatureScheme::RsaPssRsaeSha256 | SignatureScheme::RsaPssPssSha256,
            ) => k
                .verify_pss(RsaHash::Sha256, content, signature)
                .map_err(|_| X509Error::BadSignature),
            (
                Self::Rsa(k),
                SignatureScheme::RsaPssRsaeSha384 | SignatureScheme::RsaPssPssSha384,
            ) => k
                .verify_pss(RsaHash::Sha384, content, signature)
                .map_err(|_| X509Error::BadSignature),
            (
                Self::Rsa(k),
                SignatureScheme::RsaPssRsaeSha512 | SignatureScheme::RsaPssPssSha512,
            ) => k
                .verify_pss(RsaHash::Sha512, content, signature)
                .map_err(|_| X509Error::BadSignature),
            _ => Err(X509Error::UnsupportedAlgorithm),
        }
    }

    /// Verifies an X.509 certificate signature (`tbs_raw` signed under `alg`).
    pub fn verify_cert_signature(
        &self,
        alg: CertSigAlg,
        tbs_raw: &[u8],
        signature: &[u8],
    ) -> Result<(), X509Error> {
        match (self, alg) {
            (Self::MlDsa44(k), CertSigAlg::MlDsa44) => {
                let sig =
                    MlDsa44Signature::from_bytes(signature).map_err(|_| X509Error::BadSignature)?;
                k.verify(tbs_raw, &sig).map_err(|_| X509Error::BadSignature)
            }
            (Self::MlDsa65(k), CertSigAlg::MlDsa65) => {
                let sig =
                    MlDsa65Signature::from_bytes(signature).map_err(|_| X509Error::BadSignature)?;
                k.verify(tbs_raw, &sig).map_err(|_| X509Error::BadSignature)
            }
            (Self::MlDsa87(k), CertSigAlg::MlDsa87) => {
                let sig =
                    MlDsa87Signature::from_bytes(signature).map_err(|_| X509Error::BadSignature)?;
                k.verify(tbs_raw, &sig).map_err(|_| X509Error::BadSignature)
            }
            (Self::Ed25519(k), CertSigAlg::Ed25519) => {
                let Some(arr) = signature.first_chunk::<64>() else {
                    return Err(X509Error::BadSignature);
                };
                if signature.len() != 64 {
                    return Err(X509Error::BadSignature);
                }
                k.verify_strict(tbs_raw, &Ed25519Signature::from_bytes(*arr))
                    .map_err(|_| X509Error::BadSignature)
            }
            (Self::EcdsaP256(k), CertSigAlg::EcdsaSha256) => k
                .verify_der_sha256(tbs_raw, signature)
                .map_err(|_| X509Error::BadSignature),
            (Self::EcdsaP256(k), CertSigAlg::EcdsaSha384) => k
                .verify_der_sha384(tbs_raw, signature)
                .map_err(|_| X509Error::BadSignature),
            (Self::EcdsaP384(k), CertSigAlg::EcdsaSha256) => {
                let d = Sha256::digest(tbs_raw);
                k.verify_prehash_der(&d, signature)
                    .map_err(|_| X509Error::BadSignature)
            }
            (Self::EcdsaP384(k), CertSigAlg::EcdsaSha384) => k
                .verify_der_sha384(tbs_raw, signature)
                .map_err(|_| X509Error::BadSignature),
            (Self::EcdsaP384(k), CertSigAlg::EcdsaSha512) => k
                .verify_der_sha512(tbs_raw, signature)
                .map_err(|_| X509Error::BadSignature),
            (Self::Rsa(k), CertSigAlg::RsaPkcs1(hash)) => k
                .verify_pkcs1v15(hash, tbs_raw, signature)
                .map_err(|_| X509Error::BadSignature),
            (Self::Rsa(k), CertSigAlg::RsaPss { hash, salt_len }) => k
                .verify_pss_with_salt_len(hash, tbs_raw, signature, Some(salt_len))
                .map_err(|_| X509Error::BadSignature),
            _ => Err(X509Error::BadSignature),
        }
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
    let _serial = tr.read_integer_bytes()?;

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
    let _ = tr.read_tagged(tag::SEQUENCE)?;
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
    let _ = tr.read_tagged(tag::SEQUENCE)?;
    let subject_raw = subject_rem
        .get(..subject_rem.len().saturating_sub(tr.remaining().len()))
        .ok_or(X509Error::Der(DerError::Truncated))?;

    // subjectPublicKeyInfo (keep raw TLV).
    let spki_rem = tr.remaining();
    let _ = tr.read_tagged(tag::SEQUENCE)?;
    let spki_raw = spki_rem
        .get(..spki_rem.len().saturating_sub(tr.remaining().len()))
        .ok_or(X509Error::Der(DerError::Truncated))?;

    // Optional issuerUniqueID [1] IMPLICIT BIT STRING, subjectUniqueID [2] IMPLICIT BIT STRING.
    if tr.peek_tag() == Some(tag::context_primitive(1)) {
        if version == 0 {
            return Err(X509Error::InvalidVersion);
        }
        let _ = tr.read_tagged(tag::context_primitive(1))?;
    }
    if tr.peek_tag() == Some(tag::context_primitive(2)) {
        if version == 0 {
            return Err(X509Error::InvalidVersion);
        }
        let _ = tr.read_tagged(tag::context_primitive(2))?;
    }

    // Optional extensions [3] EXPLICIT SEQUENCE OF Extension (v3 only).
    let mut is_ca = false;
    let mut path_len_constraint: Option<u32> = None;
    let mut has_key_usage = false;
    let mut ku_digital_signature = false;
    let mut ku_key_cert_sign = false;
    let mut has_eku = false;
    let mut eku_server_auth = false;
    let mut eku_client_auth = false;
    let mut san_raw: Option<&[u8]> = None;
    let mut name_constraints_raw: Option<&[u8]> = None;

    if tr.peek_tag() == Some(tag::context_constructed(3)) {
        if version != 2 {
            return Err(X509Error::InvalidVersion);
        }
        let ext_seq = tr.read_nested(tag::context_constructed(3), |er| {
            er.read_tagged(tag::SEQUENCE)
        })?;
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
                let (ds, kcs) = parse_key_usage(val)?;
                has_key_usage = true;
                ku_digital_signature = ds;
                ku_key_cert_sign = kcs;
            } else if ext_oid == OID_EXT_EKU {
                let (sa, ca) = parse_eku(val)?;
                has_eku = true;
                eku_server_auth = sa;
                eku_client_auth = ca;
            } else if ext_oid == OID_EXT_SAN {
                // Validate SAN SEQUENCE structure eagerly.
                validate_san_der(val)?;
                san_raw = Some(val);
            } else if ext_oid == OID_EXT_NAME_CONSTRAINTS {
                validate_name_constraints_der(val)?;
                name_constraints_raw = Some(val);
            } else if critical {
                return Err(X509Error::UnknownCriticalExtension);
            }
        }
    }
    tr.finish()?;

    let sig_alg = parse_sig_alg(outer_alg_body, spki_raw)?;

    Ok(ParsedCert {
        raw_der,
        tbs_raw,
        sig_alg,
        signature,
        version,
        issuer_raw,
        subject_raw,
        not_before,
        not_after,
        spki_raw,
        is_ca,
        path_len_constraint,
        has_key_usage,
        ku_digital_signature,
        ku_key_cert_sign,
        has_eku,
        eku_server_auth,
        eku_client_auth,
        san_raw,
        name_constraints_raw,
    })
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
        Ok(CertSigAlg::RsaPkcs1(RsaHash::Sha256))
    } else if alg_oid == oid::SHA384_WITH_RSA_ENCRYPTION {
        if !r.is_empty() {
            r.read_null()?;
        }
        r.finish()?;
        Ok(CertSigAlg::RsaPkcs1(RsaHash::Sha384))
    } else if alg_oid == oid::SHA512_WITH_RSA_ENCRYPTION {
        if !r.is_empty() {
            r.read_null()?;
        }
        r.finish()?;
        Ok(CertSigAlg::RsaPkcs1(RsaHash::Sha512))
    } else if alg_oid == oid::RSASSA_PSS {
        let (hash, salt_len) = parse_rsa_pss_params(&mut r)?;
        r.finish()?;
        Ok(CertSigAlg::RsaPss { hash, salt_len })
    } else {
        Err(X509Error::UnsupportedAlgorithm)
    }
}

fn parse_rsa_pss_params(r: &mut DerReader<'_>) -> Result<(RsaHash, usize), X509Error> {
    let params_body = r.read_tagged(tag::SEQUENCE)?;
    let mut pr = DerReader::new(params_body);
    let mut hash: Option<RsaHash> = None;
    let mut mgf_hash: Option<RsaHash> = None;
    let mut salt_len: Option<usize> = None;

    // [0] hashAlgorithm
    if pr.peek_tag() == Some(tag::context_constructed(0)) {
        let h_oid = pr.read_nested(tag::context_constructed(0), |hr| {
            hr.read_sequence(|sr| {
                let o = sr.read_oid()?;
                if !sr.is_empty() {
                    sr.read_null()?;
                }
                Ok(o)
            })
        })?;
        hash = Some(oid_to_rsa_hash(h_oid)?);
    }
    // [1] maskGenAlgorithm (must be MGF1 with matching hash)
    if pr.peek_tag() == Some(tag::context_constructed(1)) {
        let m_hash = pr.read_nested(tag::context_constructed(1), |mr| {
            mr.read_sequence(|sr| {
                let mo = sr.read_oid()?;
                if mo != oid::MGF1 {
                    return Err(DerError::InvalidOid);
                }
                sr.read_sequence(|hr| {
                    let ho = hr.read_oid()?;
                    if !hr.is_empty() {
                        hr.read_null()?;
                    }
                    Ok(ho)
                })
            })
        })?;
        mgf_hash = Some(oid_to_rsa_hash(m_hash)?);
    }
    // [2] saltLength
    if pr.peek_tag() == Some(tag::context_constructed(2)) {
        let sl_bytes = pr.read_nested(
            tag::context_constructed(2),
            DerReader::read_positive_integer,
        )?;
        let sl = parse_small_uint(sl_bytes).ok_or(X509Error::InvalidExtension)?;
        salt_len = Some(sl as usize);
    }
    // [3] trailerField (must be 1 if present)
    if pr.peek_tag() == Some(tag::context_constructed(3)) {
        let tf_bytes = pr.read_nested(
            tag::context_constructed(3),
            DerReader::read_positive_integer,
        )?;
        if tf_bytes != [1] {
            return Err(X509Error::InvalidExtension);
        }
    }
    pr.finish()?;

    let h = hash.ok_or(X509Error::UnsupportedAlgorithm)?;
    if let Some(mh) = mgf_hash
        && mh != h
    {
        return Err(X509Error::UnsupportedAlgorithm);
    }
    let sl = salt_len.unwrap_or_else(|| h.digest_len());
    Ok((h, sl))
}

fn oid_to_rsa_hash(o: &[u8]) -> Result<RsaHash, X509Error> {
    if o == oid::SHA256 {
        Ok(RsaHash::Sha256)
    } else if o == oid::SHA384 {
        Ok(RsaHash::Sha384)
    } else if o == oid::SHA512 {
        Ok(RsaHash::Sha512)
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

fn parse_key_usage(val: &[u8]) -> Result<(bool, bool), X509Error> {
    let mut r = DerReader::new(val);
    let (_unused, bytes) = r.read_bit_string()?;
    r.finish()?;
    if bytes.is_empty() {
        return Err(X509Error::InvalidKeyUsage);
    }
    let first = bytes.first().copied().unwrap_or(0);
    let digital_signature = (first & 0x80) != 0;
    let key_cert_sign = (first & 0x04) != 0;
    Ok((digital_signature, key_cert_sign))
}

fn parse_eku(val: &[u8]) -> Result<(bool, bool), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    let mut er = DerReader::new(body);
    let mut server_auth = false;
    let mut client_auth = false;
    while !er.is_empty() {
        let o = er.read_oid()?;
        if o == OID_EKU_SERVER_AUTH || o == OID_EKU_ANY {
            server_auth = true;
        }
        if o == OID_EKU_CLIENT_AUTH || o == OID_EKU_ANY {
            client_auth = true;
        }
    }
    Ok((server_auth, client_auth))
}

fn validate_san_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
    let mut sr = DerReader::new(body);
    while !sr.is_empty() {
        let _ = sr.read_tlv()?;
    }
    Ok(())
}

fn validate_name_constraints_der(val: &[u8]) -> Result<(), X509Error> {
    let mut r = DerReader::new(val);
    let body = r.read_tagged(tag::SEQUENCE)?;
    r.finish()?;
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
    let mut r = DerReader::new(bytes);
    while !r.is_empty() {
        let seq = r.read_tagged(tag::SEQUENCE)?;
        let mut sr = DerReader::new(seq);
        let _ = sr.read_tlv()?;
        while !sr.is_empty() {
            let _ = sr.read_tlv()?;
        }
    }
    Ok(())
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

fn check_name_constraints_on_leaf(
    ca_cert: &ParsedCert<'_>,
    leaf: &ParsedCert<'_>,
) -> Result<(), X509Error> {
    let Some(nc_der) = ca_cert.name_constraints_raw else {
        return Ok(());
    };
    let Some(san_der) = leaf.san_raw else {
        return Ok(());
    };

    let mut permitted_dns: InlineVec<&str, MAX_CONSTRAINTS> = InlineVec::new();
    let mut excluded_dns: InlineVec<&str, MAX_CONSTRAINTS> = InlineVec::new();
    let mut permitted_ip: InlineVec<&[u8], MAX_CONSTRAINTS> = InlineVec::new();
    let mut excluded_ip: InlineVec<&[u8], MAX_CONSTRAINTS> = InlineVec::new();

    let mut r = DerReader::new(nc_der);
    let body = r.read_tagged(tag::SEQUENCE)?;
    let mut nr = DerReader::new(body);
    if nr.peek_tag() == Some(tag::context_constructed(0)) {
        let sub = nr.read_tagged(tag::context_constructed(0))?;
        collect_subtrees(sub, &mut permitted_dns, &mut permitted_ip)?;
    }
    if nr.peek_tag() == Some(tag::context_constructed(1)) {
        let sub = nr.read_tagged(tag::context_constructed(1))?;
        collect_subtrees(sub, &mut excluded_dns, &mut excluded_ip)?;
    }

    let mut sr = DerReader::new(DerReader::new(san_der).read_tagged(tag::SEQUENCE)?);
    while !sr.is_empty() {
        let (t, v) = sr.read_tlv()?;
        if t == 0x82 {
            let dns = core::str::from_utf8(v).map_err(|_| X509Error::NameConstraintViolation)?;
            if excluded_dns
                .as_slice()
                .iter()
                .any(|ex| dns_in_subtree(dns, ex))
            {
                return Err(X509Error::NameConstraintViolation);
            }
            if !permitted_dns.is_empty()
                && !permitted_dns
                    .as_slice()
                    .iter()
                    .any(|p| dns_in_subtree(dns, p))
            {
                return Err(X509Error::NameConstraintViolation);
            }
        } else if t == 0x87 {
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
        }
    }
    Ok(())
}

fn collect_subtrees<'a>(
    bytes: &'a [u8],
    dns_out: &mut InlineVec<&'a str, MAX_CONSTRAINTS>,
    ip_out: &mut InlineVec<&'a [u8], MAX_CONSTRAINTS>,
) -> Result<(), X509Error> {
    let mut r = DerReader::new(bytes);
    while !r.is_empty() {
        let seq = r.read_tagged(tag::SEQUENCE)?;
        let mut sr = DerReader::new(seq);
        let (t, v) = sr.read_tlv()?;
        if t == 0x82 {
            let s = core::str::from_utf8(v).map_err(|_| X509Error::InvalidExtension)?;
            let _ = dns_out
                .try_push(s)
                .map_err(|_| X509Error::InvalidExtension)?;
        } else if t == 0x87 {
            let _ = ip_out
                .try_push(v)
                .map_err(|_| X509Error::InvalidExtension)?;
        }
    }
    Ok(())
}

fn dns_in_subtree(name: &str, constraint: &str) -> bool {
    let n = name.strip_prefix("*.").unwrap_or(name);
    let c = constraint.strip_prefix('.').unwrap_or(constraint);
    if n.eq_ignore_ascii_case(c) {
        return true;
    }
    if n.len() > c.len() {
        let split = n.len() - c.len();
        if n.as_bytes().get(split - 1) == Some(&b'.')
            && let Some(tail) = n.get(split..)
        {
            return tail.eq_ignore_ascii_case(c);
        }
    }
    false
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

/// Backing storage for [`TrustStore`]: small inline store (up to 16 roots) or arena-backed slice.
///
/// Covariant over `'a` and zero-`Drop` so `ClientConfig<'a>`/`ServerConfig<'a>` never hit dropck
/// or lifetime invariance.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum TrustRoots<'a> {
    Inline(InlineVec<&'a [u8], 16>),
    Arena(&'a [&'a [u8]]),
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

    /// Adds a single DER-encoded root CA certificate after strict X.509 parsing validation.
    pub fn add_der(&mut self, cert_der: &'a [u8]) -> Result<(), X509Error> {
        let _ = parse_cert_der(cert_der)?;
        match &mut self.roots {
            TrustRoots::Inline(v) => v
                .try_push(cert_der)
                .map(|_| ())
                .map_err(|_| X509Error::BufferTooSmall),
            TrustRoots::Arena(_) => Err(X509Error::BufferTooSmall),
        }
    }

    /// Parses every `-----BEGIN CERTIFICATE-----` block in `pem` into an arena-backed [`TrustStore`].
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
        Ok(Self {
            roots: TrustRoots::Arena(frozen),
        })
    }

    /// Loads a PEM CA bundle file at `path` into an arena-backed [`TrustStore`] (up to `max_roots`).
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
        let fd = rcore_sys::sys::openat2_raw(AT_FDCWD, path, O_RDONLY, 0, 0)
            .map_err(|_| X509Error::PemFormat)?;
        let mut total = 0usize;
        while total < file_scratch.len() {
            let Some(dst) = file_scratch.get_mut(total..) else {
                break;
            };
            match rcore_sys::sys::read_fd(fd, dst) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => {
                    let _ = rcore_sys::sys::close_fd(fd);
                    return Err(X509Error::PemFormat);
                }
            }
        }
        let _ = rcore_sys::sys::close_fd(fd);
        let pem = file_scratch.get(..total).unwrap_or(&[]);
        Self::from_pem_bundle_in(arena, pem, max_roots)
    }

    /// Loads standard Linux system root CA certificates into an arena-backed [`TrustStore`].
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
        }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub const fn roots(&self) -> &[&'a [u8]] {
        match &self.roots {
            TrustRoots::Inline(v) => v.as_slice(),
            TrustRoots::Arena(s) => s,
        }
    }
}

/// Verifies an X.509 certificate chain `[leaf, intermediate_1, ...]` against `trust_store`
/// at explicit time `now` for `purpose` and optional `server_name`.
///
/// Returns the leaf's verified [`CertPublicKey`] on success.
#[allow(clippy::too_many_lines)]
pub fn verify_cert_chain(
    chain_der: &[&[u8]],
    trust_store: &TrustStore<'_>,
    now: UnixTimestamp,
    purpose: VerifyPurpose,
    server_name: Option<&ServerName>,
) -> Result<CertPublicKey, X509Error> {
    if chain_der.is_empty() {
        return Err(X509Error::EmptyChain);
    }
    if chain_der.len() > MAX_CHAIN_DEPTH {
        return Err(X509Error::ChainTooLong);
    }

    let mut parsed: InlineVec<ParsedCert<'_>, MAX_CHAIN_DEPTH> = InlineVec::new();
    for &der in chain_der {
        let c = parse_cert_der(der)?;
        let _ = parsed.try_push(c).map_err(|_| X509Error::ChainTooLong)?;
    }

    let Some(leaf) = parsed.as_slice().first().copied() else {
        return Err(X509Error::EmptyChain);
    };

    // 1. Validate leaf validity window, KeyUsage, EKU, and SAN hostname/IP.
    check_validity(&leaf, now)?;
    if leaf.has_key_usage && !leaf.ku_digital_signature {
        return Err(X509Error::InvalidKeyUsage);
    }
    if leaf.has_eku {
        match purpose {
            VerifyPurpose::ServerAuth if !leaf.eku_server_auth => {
                return Err(X509Error::InvalidExtendedKeyUsage);
            }
            VerifyPurpose::ClientAuth if !leaf.eku_client_auth => {
                return Err(X509Error::InvalidExtendedKeyUsage);
            }
            _ => {}
        }
    }
    if let Some(target) = server_name {
        verify_cert_name(&leaf, target)?;
    }
    let leaf_pk = CertPublicKey::from_spki_der(leaf.spki_raw)?;

    // 2. Check if the leaf itself is pinned directly as a trusted root (e.g. self-signed cert).
    for &root_der in trust_store.roots() {
        if root_der == leaf.raw_der {
            let root_pk = CertPublicKey::from_spki_der(leaf.spki_raw)?;
            verify_link_signature(&root_pk, &leaf)?;
            return Ok(leaf_pk);
        }
    }

    // 3. Walk chain from leaf upward through intermediates to a trusted root.
    let mut cur = leaf;
    let mut used_mask: u32 = 1; // bit 0 = leaf
    let mut intermediates_below: u32 = 0;

    for _depth in 0..MAX_CHAIN_DEPTH {
        // First check if `cur` is directly signed by any trusted root in `trust_store`.
        for &root_der in trust_store.roots() {
            let Ok(root) = parse_cert_der(root_der) else {
                continue;
            };
            if root.subject_raw != cur.issuer_raw {
                continue;
            }
            if check_validity(&root, now).is_err() {
                continue;
            }
            if !root.is_ca {
                return Err(X509Error::NotACa);
            }
            if root.has_key_usage && !root.ku_key_cert_sign {
                return Err(X509Error::InvalidKeyUsage);
            }
            if let Some(max_pl) = root.path_len_constraint
                && intermediates_below > max_pl
            {
                return Err(X509Error::PathLenExceeded);
            }
            check_name_constraints_on_leaf(&root, &leaf)?;
            let root_pk = CertPublicKey::from_spki_der(root.spki_raw)?;
            if verify_link_signature(&root_pk, &cur).is_ok() {
                return Ok(leaf_pk);
            }
        }

        // Otherwise find an unused intermediate in `parsed` whose subject == cur.issuer.
        let mut found_next: Option<ParsedCert<'_>> = None;
        for (idx, &cand) in parsed.as_slice().iter().enumerate().skip(1) {
            let bit = 1u32 << idx;
            if (used_mask & bit) != 0 {
                continue;
            }
            if cand.subject_raw != cur.issuer_raw {
                continue;
            }
            check_validity(&cand, now)?;
            if !cand.is_ca {
                return Err(X509Error::NotACa);
            }
            if cand.has_key_usage && !cand.ku_key_cert_sign {
                return Err(X509Error::InvalidKeyUsage);
            }
            if let Some(max_pl) = cand.path_len_constraint
                && intermediates_below > max_pl
            {
                return Err(X509Error::PathLenExceeded);
            }
            check_name_constraints_on_leaf(&cand, &leaf)?;
            let cand_pk = CertPublicKey::from_spki_der(cand.spki_raw)?;
            verify_link_signature(&cand_pk, &cur)?;
            used_mask |= bit;
            intermediates_below = intermediates_below.saturating_add(1);
            found_next = Some(cand);
            break;
        }

        let Some(next_issuer) = found_next else {
            return Err(X509Error::UnknownIssuer);
        };
        cur = next_issuer;
    }

    Err(X509Error::ChainTooLong)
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

fn verify_link_signature(
    issuer_pk: &CertPublicKey,
    child: &ParsedCert<'_>,
) -> Result<(), X509Error> {
    issuer_pk.verify_cert_signature(child.sig_alg, child.tbs_raw, child.signature)
}

// =============================================================================
// Strict RFC 7468 PEM Decoder (dogfooding `rcore-encoding::base64`)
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
    let mut b64_buf = [0u8; 16_384];
    let mut b64_len = 0usize;
    for &b in body {
        if matches!(b, b'\r' | b'\n' | b' ' | b'\t') {
            continue;
        }
        let Some(slot) = b64_buf.get_mut(b64_len) else {
            return Err(X509Error::BufferTooSmall);
        };
        *slot = b;
        b64_len += 1;
    }
    let clean = b64_buf.get(..b64_len).unwrap_or(&[]);
    let written = base64::STANDARD
        .decode(clean, out)
        .map_err(|_| X509Error::PemFormat)?;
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
    if slices.is_empty() {
        return Err(X509Error::PemFormat);
    }
    let out = arena
        .alloc_copied(slices.len(), &[][..])
        .map_err(|_| X509Error::BufferTooSmall)?;
    out.copy_from_slice(slices.as_slice());
    Ok(out)
}

/// Parses an RFC 5958 PKCS#8 `PrivateKeyInfo` DER for Ed25519 (RFC 8410) or ML-DSA-44/65/87 (RFC 9881).
pub fn parse_pkcs8_private_key_der(der: &[u8]) -> Result<TlsSigningKey, X509Error> {
    let mut outer = DerReader::new(der);
    let (alg_oid, priv_octet) = outer.read_sequence(|seq| {
        let (ver_tag, ver_bytes) = seq.read_tlv()?;
        if ver_tag != tag::INTEGER || (ver_bytes != [0] && ver_bytes != [1]) {
            return Err(DerError::UnexpectedTag {
                expected: tag::INTEGER,
                actual: ver_tag,
            });
        }
        let alg_oid = seq.read_sequence(DerReader::read_oid)?;
        let priv_octet = seq.read_octet_string()?;
        Ok((alg_oid, priv_octet))
    })?;
    if !outer.is_empty() {
        return Err(X509Error::Der(DerError::TrailingBytes));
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

    if alg_oid == oid::ML_DSA_44 || alg_oid == oid::ML_DSA_65 || alg_oid == oid::ML_DSA_87 {
        let seed_opt = extract_mldsa_seed_from_pkcs8(priv_octet);
        if alg_oid == oid::ML_DSA_44 {
            if let Some(seed) = seed_opt {
                return Ok(TlsSigningKey::MlDsa44(
                    MlDsa44SigningKey::from_seed(&seed).0,
                ));
            }
            let sk = MlDsa44SigningKey::from_bytes(priv_octet)
                .map_err(|_| X509Error::InvalidPublicKey)?;
            return Ok(TlsSigningKey::MlDsa44(sk));
        }
        if alg_oid == oid::ML_DSA_65 {
            if let Some(seed) = seed_opt {
                return Ok(TlsSigningKey::MlDsa65(
                    MlDsa65SigningKey::from_seed(&seed).0,
                ));
            }
            let sk = MlDsa65SigningKey::from_bytes(priv_octet)
                .map_err(|_| X509Error::InvalidPublicKey)?;
            return Ok(TlsSigningKey::MlDsa65(sk));
        }
        if let Some(seed) = seed_opt {
            return Ok(TlsSigningKey::MlDsa87(
                MlDsa87SigningKey::from_seed(&seed).0,
            ));
        }
        let sk =
            MlDsa87SigningKey::from_bytes(priv_octet).map_err(|_| X509Error::InvalidPublicKey)?;
        return Ok(TlsSigningKey::MlDsa87(sk));
    }

    Err(X509Error::UnsupportedAlgorithm)
}

fn extract_mldsa_seed_from_pkcs8(priv_octet: &[u8]) -> Option<[u8; 32]> {
    // Raw 32-byte seed.
    if priv_octet.len() == 32 {
        return priv_octet.first_chunk::<32>().copied();
    }
    let mut r = DerReader::new(priv_octet);
    let (t, v) = r.read_tlv().ok()?;
    // RFC 9881: [0] IMPLICIT OCTET STRING (0x80) or OCTET STRING (0x04) holding 32-byte seed.
    if (t == 0x80 || t == tag::OCTET_STRING) && v.len() == 32 {
        return v.first_chunk::<32>().copied();
    }
    // RFC 9881 `both`: SEQUENCE { seed OCTET STRING(32), expandedKey OCTET STRING }.
    if t == tag::SEQUENCE {
        let mut inner = DerReader::new(v);
        if let Ok(seed_bytes) = inner.read_octet_string()
            && seed_bytes.len() == 32
        {
            return seed_bytes.first_chunk::<32>().copied();
        }
    }
    None
}

/// Parses an RFC 7468 `-----BEGIN PRIVATE KEY-----` PEM into a [`TlsSigningKey`] (Ed25519 or ML-DSA-44/65/87).
pub fn parse_private_key_pem(pem: &[u8]) -> Result<TlsSigningKey, X509Error> {
    let mut der_raw = [MaybeUninit::<u8>::uninit(); 8192];
    let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
    let (n, _) = parse_pem_block(pem, "PRIVATE KEY", &mut bb)?;
    let der = bb.as_bytes().get(..n).unwrap_or(&[]);
    parse_pkcs8_private_key_der(der)
}

// =============================================================================
// Deterministic X.509 v3 DER Certificate Builder (Ed25519 & ML-DSA-44/65/87)
// =============================================================================

/// Signing key supported by `rcore-tls` for server/client `CertificateVerify` and cert issuance.
#[allow(clippy::large_enum_variant)]
pub enum TlsSigningKey {
    Ed25519(Ed25519SigningKey),
    MlDsa44(MlDsa44SigningKey),
    MlDsa65(MlDsa65SigningKey),
    MlDsa87(MlDsa87SigningKey),
}

impl core::fmt::Debug for TlsSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ed25519(_) => f.write_str("TlsSigningKey::Ed25519([REDACTED])"),
            Self::MlDsa44(_) => f.write_str("TlsSigningKey::MlDsa44([REDACTED])"),
            Self::MlDsa65(_) => f.write_str("TlsSigningKey::MlDsa65([REDACTED])"),
            Self::MlDsa87(_) => f.write_str("TlsSigningKey::MlDsa87([REDACTED])"),
        }
    }
}

impl TlsSigningKey {
    #[must_use]
    #[inline]
    pub const fn scheme(&self) -> SignatureScheme {
        match self {
            Self::Ed25519(_) => SignatureScheme::Ed25519,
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
            Self::MlDsa44(_) => oid::ML_DSA_44,
            Self::MlDsa65(_) => oid::ML_DSA_65,
            Self::MlDsa87(_) => oid::ML_DSA_87,
        }
    }

    fn key_id_20(&self) -> [u8; 20] {
        let hash = match self {
            Self::Ed25519(sk) => Sha256::digest(sk.verifying_key().as_bytes()),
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

    /// Writes `SubjectPublicKeyInfo` DER (RFC 8410 / RFC 9881, absent parameters) into `out`.
    pub fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), X509Error> {
        match self {
            Self::Ed25519(sk) => {
                let vk = sk.verifying_key();
                write_spki_no_params(out, oid::ED25519, vk.as_bytes())?;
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

    /// Signs `msg` deterministically (Ed25519) or hedged via `rng` (ML-DSA), writing signature into `out`.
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
            (0x84u8, 2u8) // digitalSignature (bit 0) + keyCertSign (bit 5)
        } else if params.is_ca {
            (0x04u8, 2u8) // keyCertSign (bit 5)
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
