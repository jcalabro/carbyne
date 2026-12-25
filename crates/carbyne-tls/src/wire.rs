//! RFC 8446 / RFC 10024 / RFC 9881 TLS 1.3 wire constants, framing helpers, and error types.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

/// TLS 1.3 record header length (`type: u8, legacy_version: u16, length: u16`).
pub const RECORD_HEADER_LEN: usize = 5;

/// Maximum TLS 1.3 plaintext fragment length (RFC 8446 §5.1).
pub const MAX_PLAINTEXT_LEN: usize = 16_384;

/// Maximum TLS 1.3 inner plaintext overhead (1B content type + up to 255B padding, RFC 8446 §5.2).
pub const MAX_INNER_OVERHEAD: usize = 256;

/// AEAD authentication tag length for all TLS 1.3 cipher suites.
pub const AEAD_TAG_LEN: usize = 16;

/// Maximum TLS 1.3 ciphertext record payload (`2^14 + 256`, RFC 8446 §5.2).
pub const MAX_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + MAX_INNER_OVERHEAD;

/// Maximum total encrypted record size on the wire (`5 + 16_640`).
pub const MAX_RECORD_WIRE_LEN: usize = RECORD_HEADER_LEN + MAX_CIPHERTEXT_LEN;

/// Maximum reassembled handshake message size (48 KiB, fits multi-cert ML-DSA-87 chains).
pub const MAX_HANDSHAKE_MSG_LEN: usize = 49_152;

/// Legacy TLS record version `0x0303` (TLS 1.2) used in TLS 1.3 record headers.
pub const LEGACY_VERSION_TLS12: u16 = 0x0303;

/// Legacy TLS 1.0 record version `0x0301` permitted on initial `ClientHello` record (RFC 8446 §5.1).
pub const LEGACY_VERSION_TLS10: u16 = 0x0301;

/// TLS 1.3 protocol version in `supported_versions` extension (`0x0304`).
pub const TLS_VERSION_13: u16 = 0x0304;

/// Special `ServerHello.random` identifying a `HelloRetryRequest` (RFC 8446 §4.1.3).
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// RFC 8446 §4.1.3 TLS 1.2 downgrade protection sentinel in `ServerHello.random[24..32]`.
pub const DOWNGRADE_SENTINEL_TLS12: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];

/// RFC 8446 §4.1.3 TLS 1.1/1.0 downgrade protection sentinel in `ServerHello.random[24..32]`.
pub const DOWNGRADE_SENTINEL_TLS11: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00];

/// TLS record content types (RFC 8446 §5.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentType {
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}

impl ContentType {
    #[must_use]
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            20 => Some(Self::ChangeCipherSpec),
            21 => Some(Self::Alert),
            22 => Some(Self::Handshake),
            23 => Some(Self::ApplicationData),
            _ => None,
        }
    }
}

/// TLS 1.3 handshake message types (RFC 8446 §4).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandshakeType {
    ClientHello = 1,
    ServerHello = 2,
    NewSessionTicket = 4,
    EncryptedExtensions = 8,
    Certificate = 11,
    CertificateRequest = 13,
    CertificateVerify = 15,
    Finished = 20,
    KeyUpdate = 24,
    CompressedCertificate = 25,
    MessageHash = 254,
}

impl HandshakeType {
    #[must_use]
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ClientHello),
            2 => Some(Self::ServerHello),
            4 => Some(Self::NewSessionTicket),
            8 => Some(Self::EncryptedExtensions),
            11 => Some(Self::Certificate),
            13 => Some(Self::CertificateRequest),
            15 => Some(Self::CertificateVerify),
            20 => Some(Self::Finished),
            24 => Some(Self::KeyUpdate),
            25 => Some(Self::CompressedCertificate),
            254 => Some(Self::MessageHash),
            _ => None,
        }
    }
}

/// TLS alert levels (RFC 8446 §6).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlertLevel {
    Warning = 1,
    Fatal = 2,
}

impl AlertLevel {
    #[must_use]
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Warning),
            2 => Some(Self::Fatal),
            _ => None,
        }
    }
}

/// TLS 1.3 alert descriptions (RFC 8446 §6).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlertDescription {
    CloseNotify = 0,
    UnexpectedMessage = 10,
    BadRecordMac = 20,
    RecordOverflow = 22,
    HandshakeFailure = 40,
    BadCertificate = 42,
    UnsupportedCertificate = 43,
    CertificateRevoked = 44,
    CertificateExpired = 45,
    CertificateUnknown = 46,
    IllegalParameter = 47,
    UnknownCa = 48,
    DecodeError = 50,
    DecryptError = 51,
    ProtocolVersion = 70,
    InsufficientSecurity = 71,
    InternalError = 80,
    UserCanceled = 90,
    MissingExtension = 109,
    UnsupportedExtension = 110,
    UnrecognizedName = 112,
    BadCertificateStatusResponse = 113,
    CertificateRequired = 116,
    NoApplicationProtocol = 120,
}

impl AlertDescription {
    pub(crate) const fn is_about_certificate(self) -> bool {
        matches!(
            self,
            Self::BadCertificate
                | Self::UnsupportedCertificate
                | Self::CertificateRevoked
                | Self::CertificateExpired
                | Self::CertificateUnknown
                | Self::UnknownCa
                | Self::BadCertificateStatusResponse
                | Self::CertificateRequired
        )
    }

    #[must_use]
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::CloseNotify),
            10 => Some(Self::UnexpectedMessage),
            20 => Some(Self::BadRecordMac),
            22 => Some(Self::RecordOverflow),
            40 => Some(Self::HandshakeFailure),
            42 => Some(Self::BadCertificate),
            43 => Some(Self::UnsupportedCertificate),
            44 => Some(Self::CertificateRevoked),
            45 => Some(Self::CertificateExpired),
            46 => Some(Self::CertificateUnknown),
            47 => Some(Self::IllegalParameter),
            48 => Some(Self::UnknownCa),
            50 => Some(Self::DecodeError),
            51 => Some(Self::DecryptError),
            70 => Some(Self::ProtocolVersion),
            71 => Some(Self::InsufficientSecurity),
            80 => Some(Self::InternalError),
            90 => Some(Self::UserCanceled),
            109 => Some(Self::MissingExtension),
            110 => Some(Self::UnsupportedExtension),
            112 => Some(Self::UnrecognizedName),
            113 => Some(Self::BadCertificateStatusResponse),
            116 => Some(Self::CertificateRequired),
            120 => Some(Self::NoApplicationProtocol),
            _ => None,
        }
    }
}

/// Supported TLS 1.3 AEAD + HKDF cipher suites (RFC 8446 §B.4).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    /// `TLS_AES_256_GCM_SHA384` (0x1302) — default first (CNSA 2.0 + 256-bit PQ symmetric).
    TlsAes256GcmSha384 = 0x1302,

    /// `TLS_CHACHA20_POLY1305_SHA256` (0x1303).
    TlsChaCha20Poly1305Sha256 = 0x1303,

    /// `TLS_AES_128_GCM_SHA256` (0x1301).
    TlsAes128GcmSha256 = 0x1301,
}

impl CipherSuite {
    #[must_use]
    #[inline]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x1302 => Some(Self::TlsAes256GcmSha384),
            0x1303 => Some(Self::TlsChaCha20Poly1305Sha256),
            0x1301 => Some(Self::TlsAes128GcmSha256),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    #[must_use]
    #[inline]
    pub const fn hash_len(self) -> usize {
        match self {
            Self::TlsAes256GcmSha384 => 48,
            Self::TlsChaCha20Poly1305Sha256 | Self::TlsAes128GcmSha256 => 32,
        }
    }

    #[must_use]
    #[inline]
    pub const fn key_len(self) -> usize {
        match self {
            Self::TlsAes256GcmSha384 | Self::TlsChaCha20Poly1305Sha256 => 32,
            Self::TlsAes128GcmSha256 => 16,
        }
    }

    #[must_use]
    #[inline]
    pub const fn uses_sha384(self) -> bool {
        matches!(self, Self::TlsAes256GcmSha384)
    }

    #[must_use]
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TlsAes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::TlsChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
            Self::TlsAes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
        }
    }
}

/// Supported TLS 1.3 key-exchange named groups (PQ-first: RFC 10024 + CNSA 2.0 + X25519 + NIST ECDHE).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NamedGroup {
    /// Hybrid X25519 + ML-KEM-768 (`0x11EC`, RFC 10024 — default).
    X25519MlKem768 = 0x11EC,

    /// Pure post-quantum ML-KEM-1024 (`0x0202`, CNSA 2.0 / FIPS 203).
    MlKem1024 = 0x0202,

    /// Classical X25519 (`0x001D`, RFC 8446).
    X25519 = 0x001D,

    /// Classical NIST P-256 / `secp256r1` (`0x0017`, RFC 8446).
    Secp256r1 = 0x0017,

    /// Classical NIST P-384 / `secp384r1` (`0x0018`, RFC 8446).
    Secp384r1 = 0x0018,
}

impl NamedGroup {
    #[must_use]
    #[inline]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x11EC => Some(Self::X25519MlKem768),
            0x0202 => Some(Self::MlKem1024),
            0x001D => Some(Self::X25519),
            0x0017 => Some(Self::Secp256r1),
            0x0018 => Some(Self::Secp384r1),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    #[must_use]
    #[inline]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::X25519MlKem768 | Self::MlKem1024)
    }

    #[must_use]
    #[inline]
    pub const fn client_share_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => carbyne_crypto::KexGroup::X25519MlKem768.public_key_len(),
            Self::MlKem1024 => carbyne_crypto::KexGroup::MlKem1024.public_key_len(),
            Self::X25519 => 32,
            Self::Secp256r1 => 65,
            Self::Secp384r1 => 97,
        }
    }

    #[must_use]
    #[inline]
    pub const fn server_share_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => carbyne_crypto::KexGroup::X25519MlKem768.ciphertext_len(),
            Self::MlKem1024 => carbyne_crypto::KexGroup::MlKem1024.ciphertext_len(),
            Self::X25519 => 32,
            Self::Secp256r1 => 65,
            Self::Secp384r1 => 97,
        }
    }

    #[must_use]
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
            Self::X25519 => "X25519",
            Self::Secp256r1 => "secp256r1",
            Self::Secp384r1 => "secp384r1",
        }
    }
}

/// Supported TLS 1.3 signature schemes (RFC 8446 §4.2.3 + RFC 9881 ML-DSA).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureScheme {
    MlDsa44 = 0x0904,
    MlDsa65 = 0x0905,
    MlDsa87 = 0x0906,
    Ed25519 = 0x0807,
    EcdsaSecp256r1Sha256 = 0x0403,
    EcdsaSecp384r1Sha384 = 0x0503,
    RsaPssRsaeSha256 = 0x0804,
    RsaPssRsaeSha384 = 0x0805,
    RsaPssRsaeSha512 = 0x0806,
    RsaPssPssSha256 = 0x0809,
    RsaPssPssSha384 = 0x080A,
    RsaPssPssSha512 = 0x080B,

    /// Allowed ONLY in `signature_algorithms_cert` (X.509 chains), FORBIDDEN in `CertificateVerify`.
    RsaPkcs1Sha256 = 0x0401,

    RsaPkcs1Sha384 = 0x0501,
    RsaPkcs1Sha512 = 0x0601,
}

impl SignatureScheme {
    /// Default schemes advertised for TLS 1.3 `CertificateVerify` (no PKCS#1 v1.5 per RFC 8446 §4.2.3).
    pub const HANDSHAKE_DEFAULTS: [Self; 12] = [
        Self::MlDsa65,
        Self::MlDsa87,
        Self::MlDsa44,
        Self::Ed25519,
        Self::EcdsaSecp256r1Sha256,
        Self::EcdsaSecp384r1Sha384,
        Self::RsaPssRsaeSha256,
        Self::RsaPssRsaeSha384,
        Self::RsaPssRsaeSha512,
        Self::RsaPssPssSha256,
        Self::RsaPssPssSha384,
        Self::RsaPssPssSha512,
    ];

    /// Schemes advertised in `signature_algorithms_cert` (adds RSA PKCS#1 v1.5 for X.509 CA chains).
    pub const CERT_DEFAULTS: [Self; 15] = [
        Self::MlDsa65,
        Self::MlDsa87,
        Self::MlDsa44,
        Self::Ed25519,
        Self::EcdsaSecp256r1Sha256,
        Self::EcdsaSecp384r1Sha384,
        Self::RsaPssRsaeSha256,
        Self::RsaPssRsaeSha384,
        Self::RsaPssRsaeSha512,
        Self::RsaPssPssSha256,
        Self::RsaPssPssSha384,
        Self::RsaPssPssSha512,
        Self::RsaPkcs1Sha256,
        Self::RsaPkcs1Sha384,
        Self::RsaPkcs1Sha512,
    ];

    #[must_use]
    #[inline]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0904 => Some(Self::MlDsa44),
            0x0905 => Some(Self::MlDsa65),
            0x0906 => Some(Self::MlDsa87),
            0x0807 => Some(Self::Ed25519),
            0x0403 => Some(Self::EcdsaSecp256r1Sha256),
            0x0503 => Some(Self::EcdsaSecp384r1Sha384),
            0x0804 => Some(Self::RsaPssRsaeSha256),
            0x0805 => Some(Self::RsaPssRsaeSha384),
            0x0806 => Some(Self::RsaPssRsaeSha512),
            0x0809 => Some(Self::RsaPssPssSha256),
            0x080A => Some(Self::RsaPssPssSha384),
            0x080B => Some(Self::RsaPssPssSha512),
            0x0401 => Some(Self::RsaPkcs1Sha256),
            0x0501 => Some(Self::RsaPkcs1Sha384),
            0x0601 => Some(Self::RsaPkcs1Sha512),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Returns `true` if legal in TLS 1.3 `CertificateVerify` (RFC 8446 §4.2.3 forbids PKCS#1 v1.5).
    #[must_use]
    #[inline]
    pub const fn allowed_in_cert_verify(self) -> bool {
        !matches!(
            self,
            Self::RsaPkcs1Sha256 | Self::RsaPkcs1Sha384 | Self::RsaPkcs1Sha512
        )
    }
}

/// RFC 8879 TLS 1.3 Certificate Compression Algorithms (`compress_certificate` `0x001b`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificateCompressionAlgorithm {
    /// RFC 1950 Zlib (`0x0001`).
    Zlib = 0x0001,

    /// RFC 8878 Zstandard (`0x0003`).
    Zstd = 0x0003,
}

impl CertificateCompressionAlgorithm {
    pub const DEFAULTS: [Self; 2] = [Self::Zstd, Self::Zlib];

    #[must_use]
    #[inline]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0001 => Some(Self::Zlib),
            0x0003 => Some(Self::Zstd),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }
}

/// TLS 1.3 `PskKeyExchangeMode` values (RFC 8446 §4.2.9).
pub mod psk_mode {
    /// PSK-only key establishment (no ephemeral DH/KEM — NOT accepted by `carbyne-tls`).
    pub const PSK_KE: u8 = 0;

    /// PSK with (EC)DHE / PQ-KEM key establishment (forward-secret; mandatory in `carbyne-tls`).
    pub const PSK_DHE_KE: u8 = 1;
}

/// TLS 1.3 extension type constants.
pub mod ext {
    pub const SERVER_NAME: u16 = 0;
    pub const STATUS_REQUEST: u16 = 5;
    pub const SUPPORTED_GROUPS: u16 = 10;
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    pub const ALPN: u16 = 16;
    pub const SIGNED_CERTIFICATE_TIMESTAMP: u16 = 18;
    pub const COMPRESS_CERTIFICATE: u16 = 27;
    pub const PRE_SHARED_KEY: u16 = 41;
    pub const EARLY_DATA: u16 = 42;
    pub const SUPPORTED_VERSIONS: u16 = 43;
    pub const COOKIE: u16 = 44;
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 45;
    pub const CERTIFICATE_AUTHORITIES: u16 = 47;
    pub const OID_FILTERS: u16 = 48;
    pub const SIGNATURE_ALGORITHMS_CERT: u16 = 50;
    pub const KEY_SHARE: u16 = 51;
}

/// Zero-copy big-endian TLS wire reader.
#[derive(Debug, Clone)]
pub struct WireReader<'a> {
    rem: &'a [u8],
}

impl<'a> WireReader<'a> {
    #[must_use]
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rem: bytes }
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.rem.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.rem.len()
    }

    #[inline]
    pub const fn read_u8(&mut self) -> Option<u8> {
        let Some((&b, rest)) = self.rem.split_first() else {
            return None;
        };

        self.rem = rest;
        Some(b)
    }

    #[inline]
    pub const fn read_u16(&mut self) -> Option<u16> {
        let Some((chunk, rest)) = self.rem.split_first_chunk::<2>() else {
            return None;
        };

        self.rem = rest;
        Some(u16::from_be_bytes(*chunk))
    }

    #[inline]
    pub const fn read_u24(&mut self) -> Option<usize> {
        let Some((&[b0, b1, b2], rest)) = self.rem.split_first_chunk::<3>() else {
            return None;
        };

        self.rem = rest;
        Some(((b0 as usize) << 16) | ((b1 as usize) << 8) | (b2 as usize))
    }

    #[inline]
    pub const fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let Some((head, tail)) = self.rem.split_at_checked(len) else {
            return None;
        };

        self.rem = tail;
        Some(head)
    }

    #[inline]
    pub const fn read_vec_u8(&mut self) -> Option<&'a [u8]> {
        let Some(len) = self.read_u8() else {
            return None;
        };

        self.read_bytes(len as usize)
    }

    #[inline]
    pub const fn read_vec_u16(&mut self) -> Option<&'a [u8]> {
        let Some(len) = self.read_u16() else {
            return None;
        };

        self.read_bytes(len as usize)
    }

    #[inline]
    pub const fn read_vec_u24(&mut self) -> Option<&'a [u8]> {
        let Some(len) = self.read_u24() else {
            return None;
        };

        self.read_bytes(len)
    }
}

#[inline]
pub fn put_u8(buf: &mut ByteBuf<'_>, v: u8) -> Result<(), CapError> {
    buf.put_u8(v)
}

#[inline]
pub fn put_u16(buf: &mut ByteBuf<'_>, v: u16) -> Result<(), CapError> {
    buf.put_slice(&v.to_be_bytes()).map(|_| ())
}

#[inline]
pub fn put_u24(buf: &mut ByteBuf<'_>, v: usize) -> Result<(), CapError> {
    if v > 0x00FF_FFFF {
        return Err(CapError);
    }

    #[allow(clippy::cast_possible_truncation)]
    let b = [
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    ];

    buf.put_slice(&b).map(|_| ())
}

#[inline]
pub fn put_slice(buf: &mut ByteBuf<'_>, data: &[u8]) -> Result<(), CapError> {
    buf.put_slice(data).map(|_| ())
}

/// Patches a 2-byte big-endian length prefix at `pos` covering `pos + 2..buf.len()`.
pub fn patch_u16_len(buf: &mut ByteBuf<'_>, pos: usize) -> Result<(), CapError> {
    let body_len = buf.len().checked_sub(pos + 2).ok_or(CapError)?;
    let len_u16 = u16::try_from(body_len).map_err(|_| CapError)?;
    let slot = buf.as_mut_bytes().get_mut(pos..pos + 2).ok_or(CapError)?;
    slot.copy_from_slice(&len_u16.to_be_bytes());
    Ok(())
}

/// Patches a 3-byte big-endian length prefix at `pos` covering `pos + 3..buf.len()`.
pub fn patch_u24_len(buf: &mut ByteBuf<'_>, pos: usize) -> Result<(), CapError> {
    let body_len = buf.len().checked_sub(pos + 3).ok_or(CapError)?;
    if body_len > 0x00FF_FFFF {
        return Err(CapError);
    }

    #[allow(clippy::cast_possible_truncation)]
    let b = [
        ((body_len >> 16) & 0xFF) as u8,
        ((body_len >> 8) & 0xFF) as u8,
        (body_len & 0xFF) as u8,
    ];

    let slot = buf.as_mut_bytes().get_mut(pos..pos + 3).ok_or(CapError)?;
    slot.copy_from_slice(&b);
    Ok(())
}
