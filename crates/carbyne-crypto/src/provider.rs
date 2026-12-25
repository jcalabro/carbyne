//! Pluggable cryptographic provider traits (`CryptoProvider`, `AeadCipher`, `StreamingHash`,
//! `TlsSigner`) and the default pure-Rust [`NativeCrypto`] implementation (feature `native`).
//!
//! `carbyne-crypto` compiles with `default-features = false` (no native algorithm code) so
//! downstream crates like `carbyne-tls` can be instantiated over an external vetted provider
//! (such as `aws-lc-rs`, `BoringSSL`, OpenSSL, `RustCrypto`, or an HSM/KMS signer) while keeping
//! the core `carbyne` workspace strictly zero-dependency and `#![no_std]`.

use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_rand::SecureRng;

use crate::secret::Zeroize;

/// Errors returned by [`CryptoProvider`] and [`TlsSigner`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderError {
    /// AEAD authentication tag verification failed.
    AuthenticationFailed,

    /// Digital signature verification failed.
    BadSignature,

    /// Key material or SPKI DER is malformed or invalid.
    InvalidKey,

    /// Input ciphertext, public key, or parameter length is invalid.
    InvalidInput,

    /// Algorithm, curve, or scheme is not supported by this provider.
    UnsupportedAlgorithm,

    /// Caller-supplied output buffer is too small.
    BufferTooSmall,

    /// Provider-internal failure (e.g. FFI / HSM error).
    InternalError,
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed => f.write_str("AEAD authentication failed"),
            Self::BadSignature => f.write_str("signature verification failed"),
            Self::InvalidKey => f.write_str("invalid cryptographic key"),
            Self::InvalidInput => f.write_str("invalid cryptographic input"),
            Self::UnsupportedAlgorithm => f.write_str("unsupported cryptographic algorithm"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
            Self::InternalError => f.write_str("crypto provider internal error"),
        }
    }
}

impl core::error::Error for ProviderError {}

/// Key-exchange group identifier across providers (PQ hybrid, pure PQ, and classical ECDH).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KexGroup {
    X25519MlKem768,
    MlKem1024,
    X25519,
    Secp256r1,
    Secp384r1,
}

impl KexGroup {
    /// Wire length of the client key-share / public key in bytes.
    #[must_use]
    #[inline]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 1216,
            Self::MlKem1024 => 1568,
            Self::X25519 => 32,
            Self::Secp256r1 => 65,
            Self::Secp384r1 => 97,
        }
    }

    /// Wire length of the server key-share / ciphertext in bytes.
    #[must_use]
    #[inline]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 1120,
            Self::MlKem1024 => 1568,
            Self::X25519 => 32,
            Self::Secp256r1 => 65,
            Self::Secp384r1 => 97,
        }
    }

    /// Shared secret output length in bytes.
    #[must_use]
    #[inline]
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 64,
            Self::MlKem1024 | Self::X25519 | Self::Secp256r1 => 32,
            Self::Secp384r1 => 48,
        }
    }
}

/// Hash algorithm selector for RSA signature verification across providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderRsaHash {
    Sha256,
    Sha384,
    Sha512,
}

/// Parses RFC 4055 §3.1 `RSASSA-PSS-params` DER, rejecting SHA-1 defaults and non-canonical
/// encodings, and returning `(hash, salt_len)`.
pub fn parse_rsassa_pss_params(
    alg: &mut crate::asn1::DerReader<'_>,
) -> Result<(ProviderRsaHash, usize), crate::asn1::DerError> {
    use crate::asn1::{DerError, oid, tag};

    let map_hash_oid = |h_oid: &[u8]| -> Result<ProviderRsaHash, DerError> {
        if h_oid == oid::SHA256 {
            Ok(ProviderRsaHash::Sha256)
        } else if h_oid == oid::SHA384 {
            Ok(ProviderRsaHash::Sha384)
        } else if h_oid == oid::SHA512 {
            Ok(ProviderRsaHash::Sha512)
        } else {
            Err(DerError::InvalidOid)
        }
    };

    alg.read_sequence(|params| {
        if params.peek_tag() != Some(tag::context_constructed(0)) {
            return Err(DerError::InvalidOid);
        }

        let hash = params.read_nested(tag::context_constructed(0), |inner| {
            inner.read_sequence(|hash_alg| {
                let h = map_hash_oid(hash_alg.read_oid()?)?;
                if !hash_alg.is_empty() {
                    hash_alg.read_null()?;
                }

                Ok(h)
            })
        })?;

        if params.peek_tag() != Some(tag::context_constructed(1)) {
            return Err(DerError::InvalidOid);
        }

        let mgf_hash = params.read_nested(tag::context_constructed(1), |inner| {
            inner.read_sequence(|mgf_alg| {
                let mgf_oid = mgf_alg.read_oid()?;
                if mgf_oid != oid::MGF1 {
                    return Err(DerError::InvalidOid);
                }

                mgf_alg.read_sequence(|mgf_h| {
                    let h = map_hash_oid(mgf_h.read_oid()?)?;
                    if !mgf_h.is_empty() {
                        mgf_h.read_null()?;
                    }

                    Ok(h)
                })
            })
        })?;

        if mgf_hash != hash {
            return Err(DerError::InvalidOid);
        }

        let salt_len = if params.peek_tag() == Some(tag::context_constructed(2)) {
            params.read_nested(tag::context_constructed(2), |inner| {
                let raw = inner.read_positive_integer()?;
                if raw.len() > 2 {
                    return Err(DerError::NonCanonicalInteger);
                }

                let mut val = 0usize;
                for &b in raw {
                    val = (val << 8) | usize::from(b);
                }

                if val == 20 {
                    return Err(DerError::NonCanonicalInteger);
                }

                Ok(val)
            })?
        } else {
            20usize
        };

        if params.peek_tag() == Some(tag::context_constructed(3)) {
            return Err(DerError::NonCanonicalInteger);
        }

        Ok((hash, salt_len))
    })
}

/// TLS 1.3 `CertificateVerify` signature scheme identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsVerifyScheme {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Ed25519,
    EcdsaSecp256r1Sha256,
    EcdsaSecp384r1Sha384,
    RsaPssRsaeSha256,
    RsaPssRsaeSha384,
    RsaPssRsaeSha512,
    RsaPssPssSha256,
    RsaPssPssSha384,
    RsaPssPssSha512,
}

/// X.509 certificate, CRL, and OCSP signature algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum X509VerifyAlg {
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

/// Streaming cryptographic hash function producing a fixed `N`-byte digest.
pub trait StreamingHash<const N: usize>: Clone + fmt::Debug {
    /// Creates a fresh hash state.
    fn new() -> Self;

    /// Absorbs `data` into the running hash state.
    fn update(&mut self, data: &[u8]);

    /// Consumes the state and returns the `N`-byte digest.
    fn finalize(self) -> [u8; N];

    /// One-shot digest helper.
    #[must_use]
    #[inline]
    fn digest(data: &[u8]) -> [u8; N] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// In-place AEAD cipher with `KEY_LEN`-byte key, 96-bit nonce, and 128-bit detached tag.
pub trait AeadCipher<const KEY_LEN: usize>: Zeroize + fmt::Debug {
    /// Initializes the AEAD key schedule from `key`.
    fn new(key: &[u8; KEY_LEN]) -> Self;

    /// Encrypts `buffer` in-place under `nonce` and `aad`, returning the 16-byte tag.
    fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], ProviderError>;

    /// Authenticates `tag` in constant time and decrypts `buffer` in-place.
    fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), ProviderError>;
}

/// Object-safe TLS 1.3 private-key signer (supports software keys, external crypto libraries,
/// and hardware-backed HSM/KMS signers where key material never enters process memory).
pub trait TlsSigner: fmt::Debug + Send + Sync {
    /// Signature scheme produced by this key for TLS 1.3 `CertificateVerify`.
    fn scheme(&self) -> TlsVerifyScheme;

    /// Encodes the corresponding `SubjectPublicKeyInfo` DER into `out`.
    fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), ProviderError>;

    /// Signs `msg`, writing the wire/DER signature into `out` and returning the byte length.
    fn sign_into(
        &self,
        rng: &mut SecureRng,
        msg: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<usize, ProviderError>;
}

/// Pluggable cryptographic backend for protocol crates (such as `carbyne-tls`).
///
/// Static-dispatch with associated types so `carbyne-tls` remains `#![no_std]`, zero-alloc,
/// and `#![forbid(unsafe_code)]`, while allowing applications to swap out [`NativeCrypto`]
/// for an externally audited / FIPS-validated library (e.g. `aws-lc-rs`, `BoringSSL`, OpenSSL).
pub trait CryptoProvider: 'static {
    /// `true` when keygen/encapsulation/signing deterministically consume the caller-supplied
    /// [`SecureRng`] (required for seed-deterministic `carbyne-sim` testing).
    const IS_DETERMINISTIC: bool = false;

    type Sha256: StreamingHash<32>;
    type Sha384: StreamingHash<48>;

    type Aes128Gcm: AeadCipher<16>;
    type Aes256Gcm: AeadCipher<32>;
    type ChaCha20Poly1305: AeadCipher<32>;

    /// Ephemeral key-exchange state held transiently during a handshake and zeroized on drop.
    type EphemeralKx: Zeroize;

    /// Parsed public key extracted from an X.509 `SubjectPublicKeyInfo` DER structure.
    type VerifyingKey: fmt::Debug;

    /// Generates an ephemeral key-share for `group`, writing the client public key into `pub_out`.
    fn kx_keygen(
        group: KexGroup,
        rng: &mut SecureRng,
        pub_out: &mut [u8],
    ) -> Result<(Self::EphemeralKx, usize), ProviderError>;

    /// Returns the [`KexGroup`] associated with an [`Self::EphemeralKx`].
    fn kx_group(ephemeral: &Self::EphemeralKx) -> KexGroup;

    /// Server-side encapsulation / ECDH against `peer_pub`, writing ciphertext into `ct_out`
    /// and shared secret into `ss_out`. Returns `(ct_len, ss_len)`.
    fn kx_encapsulate(
        group: KexGroup,
        peer_pub: &[u8],
        rng: &mut SecureRng,
        ct_out: &mut [u8],
        ss_out: &mut [u8],
    ) -> Result<(usize, usize), ProviderError>;

    /// Client-side decapsulation / ECDH consuming `ephemeral` against `peer_ct`, writing
    /// the shared secret into `ss_out`. Returns `ss_len`.
    fn kx_decapsulate(
        ephemeral: Self::EphemeralKx,
        peer_ct: &[u8],
        ss_out: &mut [u8],
    ) -> Result<usize, ProviderError>;

    /// Parses and validates a public key from raw X.509 `SubjectPublicKeyInfo` DER bytes.
    fn parse_verifying_key_spki(spki_der: &[u8]) -> Result<Self::VerifyingKey, ProviderError>;

    /// Verifies a TLS 1.3 `CertificateVerify` signature (RFC 8446 §4.4.3).
    fn verify_tls_cert_verify(
        key: &Self::VerifyingKey,
        scheme: TlsVerifyScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), ProviderError>;

    /// Verifies an X.509 certificate, CRL, or OCSP signature.
    fn verify_x509_signature(
        key: &Self::VerifyingKey,
        alg: X509VerifyAlg,
        tbs_raw: &[u8],
        signature: &[u8],
    ) -> Result<(), ProviderError>;

    /// Computes HMAC-SHA-256(key, data). Overridable by FIPS providers.
    #[must_use]
    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        hmac_generic::<Self::Sha256, 32, 64>(key, &[data])
    }

    /// Computes HMAC-SHA-384(key, data). Overridable by FIPS providers.
    #[must_use]
    fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
        hmac_generic::<Self::Sha384, 48, 128>(key, &[data])
    }

    /// Computes HKDF-Extract-SHA-256(salt, ikm). Overridable by FIPS providers.
    #[must_use]
    fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
        if salt.is_empty() {
            let zeros = [0u8; 32];
            Self::hmac_sha256(&zeros, ikm)
        } else {
            Self::hmac_sha256(salt, ikm)
        }
    }

    /// Computes HKDF-Extract-SHA-384(salt, ikm). Overridable by FIPS providers.
    #[must_use]
    fn hkdf_extract_sha384(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
        if salt.is_empty() {
            let zeros = [0u8; 48];
            Self::hmac_sha384(&zeros, ikm)
        } else {
            Self::hmac_sha384(salt, ikm)
        }
    }

    /// Computes HKDF-Expand-SHA-256(prk, `concat(info_parts)`, out). Overridable by FIPS providers.
    fn hkdf_expand_sha256(
        prk: &[u8; 32],
        info_parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        hkdf_expand_generic::<Self::Sha256, 32, 64>(prk, info_parts, out)
    }

    /// Computes HKDF-Expand-SHA-384(prk, `concat(info_parts)`, out). Overridable by FIPS providers.
    fn hkdf_expand_sha384(
        prk: &[u8; 48],
        info_parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        hkdf_expand_generic::<Self::Sha384, 48, 128>(prk, info_parts, out)
    }
}

fn hmac_generic<H: StreamingHash<N>, const N: usize, const BLOCK: usize>(
    key: &[u8],
    parts: &[&[u8]],
) -> [u8; N] {
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = H::digest(key);
        if let Some(dst) = k_block.get_mut(..N) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = k_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        if let (Some(ip), Some(op), Some(&kb)) = (ipad.get_mut(i), opad.get_mut(i), k_block.get(i))
        {
            *ip ^= kb;
            *op ^= kb;
        }
    }

    let mut inner = H::new();
    inner.update(&ipad);
    for &p in parts {
        inner.update(p);
    }

    let mut inner_hash = inner.finalize();

    let mut outer = H::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();

    k_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_hash.zeroize();
    out
}

fn hkdf_expand_generic<H: StreamingHash<N>, const N: usize, const BLOCK: usize>(
    prk: &[u8; N],
    info_parts: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ProviderError> {
    if out.len() > 255 * N {
        return Err(ProviderError::InvalidInput);
    }

    let mut prev = [0u8; N];
    let mut has_prev = false;
    let mut counter: u8 = 1;
    let mut offset = 0usize;

    while offset < out.len() {
        let mut parts_buf: [&[u8]; 10] = [&[]; 10];
        let mut count = 0usize;
        if has_prev && let Some(slot) = parts_buf.get_mut(count) {
            *slot = &prev;
            count += 1;
        }

        for &p in info_parts {
            if let Some(slot) = parts_buf.get_mut(count) {
                *slot = p;
                count += 1;
            } else {
                prev.zeroize();
                return Err(ProviderError::InvalidInput);
            }
        }

        let ctr = [counter];
        if let Some(slot) = parts_buf.get_mut(count) {
            *slot = &ctr;
            count += 1;
        } else {
            prev.zeroize();
            return Err(ProviderError::InvalidInput);
        }

        prev = hmac_generic::<H, N, BLOCK>(prk, parts_buf.get(..count).unwrap_or(&[]));
        has_prev = true;

        let take = (out.len() - offset).min(N);
        if let (Some(dst), Some(src)) = (out.get_mut(offset..offset + take), prev.get(..take)) {
            dst.copy_from_slice(src);
        }

        offset += take;
        counter = counter.wrapping_add(1);
    }

    prev.zeroize();
    Ok(())
}

// ============================================================================
// Pure-Rust `NativeCrypto` implementation (gated behind `feature = "native"`)
// ============================================================================

#[cfg(feature = "native")]
mod native_impl {
    use core::fmt;

    use carbyne_rand::SecureRng;

    use super::{
        AeadCipher, CryptoProvider, KexGroup, ProviderError, ProviderRsaHash, StreamingHash,
        TlsVerifyScheme, X509VerifyAlg,
    };
    use crate::aes_gcm::{Aes128Gcm, Aes256Gcm};
    use crate::asn1::{DerReader, oid};
    use crate::chacha20poly1305::{AeadError, ChaCha20Poly1305};
    use crate::ed25519::{Ed25519Signature, Ed25519VerifyingKey};
    use crate::hkdf::{HkdfSha256, HkdfSha384};
    use crate::hmac::{HmacSha256, HmacSha384};
    use crate::mldsa::{
        MlDsa44Signature, MlDsa44VerifyingKey, MlDsa65Signature, MlDsa65VerifyingKey,
        MlDsa87Signature, MlDsa87VerifyingKey,
    };
    use crate::mlkem::{
        MlKem1024, MlKem1024Ciphertext, MlKem1024DecapsulationKey, MlKem1024EncapsulationKey,
    };
    use crate::p256::{EcdsaP256VerifyingKey, P256PublicKey, P256SecretKey};
    use crate::p384::{EcdsaP384VerifyingKey, P384PublicKey, P384SecretKey};
    use crate::pq::{
        X25519MlKem768, X25519MlKem768Ciphertext, X25519MlKem768PublicKey, X25519MlKem768SecretKey,
    };
    use crate::rsa::{RsaHash, RsaKeyRestriction, RsaPublicKey};
    use crate::secret::Zeroize;
    use crate::sha2::{Sha256, Sha384};
    use crate::x25519::{X25519PublicKey, X25519SecretKey};

    const fn map_aead_err(e: AeadError) -> ProviderError {
        match e {
            AeadError::AuthenticationFailed => ProviderError::AuthenticationFailed,
            AeadError::MessageTooLong
            | AeadError::InvalidNonceLength
            | AeadError::CiphertextTooShort
            | AeadError::NonceExhausted => ProviderError::InvalidInput,
            AeadError::BufferTooSmall => ProviderError::BufferTooSmall,
        }
    }

    const fn map_rsa_hash(h: ProviderRsaHash) -> RsaHash {
        match h {
            ProviderRsaHash::Sha256 => RsaHash::Sha256,
            ProviderRsaHash::Sha384 => RsaHash::Sha384,
            ProviderRsaHash::Sha512 => RsaHash::Sha512,
        }
    }

    impl StreamingHash<32> for Sha256 {
        #[inline]
        fn new() -> Self {
            Self::new()
        }

        #[inline]
        fn update(&mut self, data: &[u8]) {
            Self::update(self, data);
        }

        #[inline]
        fn finalize(self) -> [u8; 32] {
            Self::finalize(self)
        }
    }

    impl StreamingHash<48> for Sha384 {
        #[inline]
        fn new() -> Self {
            Self::new()
        }

        #[inline]
        fn update(&mut self, data: &[u8]) {
            Self::update(self, data);
        }

        #[inline]
        fn finalize(self) -> [u8; 48] {
            Self::finalize(self)
        }
    }

    impl AeadCipher<16> for Aes128Gcm {
        #[inline]
        fn new(key: &[u8; 16]) -> Self {
            Self::new(key)
        }

        #[inline]
        fn encrypt_in_place_detached(
            &self,
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> Result<[u8; 16], ProviderError> {
            self.encrypt_in_place_detached(nonce, aad, buffer)
                .map_err(map_aead_err)
        }

        #[inline]
        fn decrypt_in_place_detached(
            &self,
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
            tag: &[u8; 16],
        ) -> Result<(), ProviderError> {
            self.decrypt_in_place_detached(nonce, aad, buffer, tag)
                .map_err(map_aead_err)
        }
    }

    impl AeadCipher<32> for Aes256Gcm {
        #[inline]
        fn new(key: &[u8; 32]) -> Self {
            Self::new(key)
        }

        #[inline]
        fn encrypt_in_place_detached(
            &self,
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> Result<[u8; 16], ProviderError> {
            self.encrypt_in_place_detached(nonce, aad, buffer)
                .map_err(map_aead_err)
        }

        #[inline]
        fn decrypt_in_place_detached(
            &self,
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
            tag: &[u8; 16],
        ) -> Result<(), ProviderError> {
            self.decrypt_in_place_detached(nonce, aad, buffer, tag)
                .map_err(map_aead_err)
        }
    }

    impl AeadCipher<32> for ChaCha20Poly1305 {
        #[inline]
        fn new(key: &[u8; 32]) -> Self {
            Self::new(key)
        }

        #[inline]
        fn encrypt_in_place_detached(
            &self,
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> Result<[u8; 16], ProviderError> {
            self.encrypt_in_place_detached(nonce, aad, buffer)
                .map_err(map_aead_err)
        }

        #[inline]
        fn decrypt_in_place_detached(
            &self,
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
            tag: &[u8; 16],
        ) -> Result<(), ProviderError> {
            self.decrypt_in_place_detached(nonce, aad, buffer, tag)
                .map_err(map_aead_err)
        }
    }

    /// Ephemeral key-exchange state for [`NativeCrypto`].
    #[allow(clippy::large_enum_variant)]
    pub enum NativeEphemeralKx {
        X25519MlKem768(X25519MlKem768SecretKey),
        MlKem1024(MlKem1024DecapsulationKey),
        X25519(X25519SecretKey),
        Secp256r1(P256SecretKey),
        Secp384r1(P384SecretKey),
    }

    impl fmt::Debug for NativeEphemeralKx {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::X25519MlKem768(_) => f.write_str("NativeEphemeralKx::X25519MlKem768"),
                Self::MlKem1024(_) => f.write_str("NativeEphemeralKx::MlKem1024"),
                Self::X25519(_) => f.write_str("NativeEphemeralKx::X25519"),
                Self::Secp256r1(_) => f.write_str("NativeEphemeralKx::Secp256r1"),
                Self::Secp384r1(_) => f.write_str("NativeEphemeralKx::Secp384r1"),
            }
        }
    }

    impl Zeroize for NativeEphemeralKx {
        fn zeroize(&mut self) {
            match self {
                Self::X25519MlKem768(k) => k.zeroize(),
                Self::MlKem1024(k) => k.zeroize(),
                Self::X25519(k) => k.zeroize(),
                Self::Secp256r1(k) => k.zeroize(),
                Self::Secp384r1(k) => k.zeroize(),
            }
        }
    }

    /// Parsed SPKI verifying key for [`NativeCrypto`].
    #[allow(clippy::large_enum_variant)]
    pub enum NativeVerifyingKey {
        MlDsa44(MlDsa44VerifyingKey),
        MlDsa65(MlDsa65VerifyingKey),
        MlDsa87(MlDsa87VerifyingKey),
        Ed25519(Ed25519VerifyingKey),
        EcdsaP256(EcdsaP256VerifyingKey),
        EcdsaP384(EcdsaP384VerifyingKey),
        Rsa(RsaPublicKey),
    }

    impl fmt::Debug for NativeVerifyingKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::MlDsa44(_) => f.write_str("NativeVerifyingKey::MlDsa44"),
                Self::MlDsa65(_) => f.write_str("NativeVerifyingKey::MlDsa65"),
                Self::MlDsa87(_) => f.write_str("NativeVerifyingKey::MlDsa87"),
                Self::Ed25519(_) => f.write_str("NativeVerifyingKey::Ed25519"),
                Self::EcdsaP256(_) => f.write_str("NativeVerifyingKey::EcdsaP256"),
                Self::EcdsaP384(_) => f.write_str("NativeVerifyingKey::EcdsaP384"),
                Self::Rsa(_) => f.write_str("NativeVerifyingKey::Rsa"),
            }
        }
    }

    /// Default pure-Rust, zero-dependency, constant-time, deterministic [`CryptoProvider`].
    #[derive(Debug, Clone, Copy, Default)]
    pub struct NativeCrypto;

    impl CryptoProvider for NativeCrypto {
        const IS_DETERMINISTIC: bool = true;

        type Sha256 = Sha256;
        type Sha384 = Sha384;

        type Aes128Gcm = Aes128Gcm;
        type Aes256Gcm = Aes256Gcm;
        type ChaCha20Poly1305 = ChaCha20Poly1305;

        type EphemeralKx = NativeEphemeralKx;
        type VerifyingKey = NativeVerifyingKey;

        fn kx_keygen(
            group: KexGroup,
            rng: &mut SecureRng,
            pub_out: &mut [u8],
        ) -> Result<(Self::EphemeralKx, usize), ProviderError> {
            let need = group.public_key_len();
            let dst = pub_out
                .get_mut(..need)
                .ok_or(ProviderError::BufferTooSmall)?;
            match group {
                KexGroup::X25519MlKem768 => {
                    let (sk, pk) = X25519MlKem768::generate(rng);
                    dst.copy_from_slice(&pk.to_bytes());
                    Ok((NativeEphemeralKx::X25519MlKem768(sk), need))
                }
                KexGroup::MlKem1024 => {
                    let (dk, ek) = MlKem1024::generate(rng);
                    dst.copy_from_slice(ek.as_bytes());
                    Ok((NativeEphemeralKx::MlKem1024(dk), need))
                }
                KexGroup::X25519 => {
                    let sk = X25519SecretKey::generate(rng);
                    let pk = sk.public_key();
                    dst.copy_from_slice(pk.as_bytes());
                    Ok((NativeEphemeralKx::X25519(sk), need))
                }
                KexGroup::Secp256r1 => {
                    let sk = P256SecretKey::generate(rng);
                    let pk = sk.public_key();
                    dst.copy_from_slice(pk.as_bytes());
                    Ok((NativeEphemeralKx::Secp256r1(sk), need))
                }
                KexGroup::Secp384r1 => {
                    let sk = P384SecretKey::generate(rng);
                    let pk = sk.public_key();
                    dst.copy_from_slice(pk.as_bytes());
                    Ok((NativeEphemeralKx::Secp384r1(sk), need))
                }
            }
        }

        #[inline]
        fn kx_group(ephemeral: &Self::EphemeralKx) -> KexGroup {
            match ephemeral {
                NativeEphemeralKx::X25519MlKem768(_) => KexGroup::X25519MlKem768,
                NativeEphemeralKx::MlKem1024(_) => KexGroup::MlKem1024,
                NativeEphemeralKx::X25519(_) => KexGroup::X25519,
                NativeEphemeralKx::Secp256r1(_) => KexGroup::Secp256r1,
                NativeEphemeralKx::Secp384r1(_) => KexGroup::Secp384r1,
            }
        }

        fn kx_encapsulate(
            group: KexGroup,
            peer_pub: &[u8],
            rng: &mut SecureRng,
            ct_out: &mut [u8],
            ss_out: &mut [u8],
        ) -> Result<(usize, usize), ProviderError> {
            let ct_len = group.ciphertext_len();
            let ss_len = group.shared_secret_len();
            let ct_dst = ct_out
                .get_mut(..ct_len)
                .ok_or(ProviderError::BufferTooSmall)?;
            let ss_dst = ss_out
                .get_mut(..ss_len)
                .ok_or(ProviderError::BufferTooSmall)?;

            match group {
                KexGroup::X25519MlKem768 => {
                    let pk = X25519MlKem768PublicKey::from_bytes(peer_pub)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    let (ct, ss) = pk
                        .encapsulate(rng)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    ct_dst.copy_from_slice(&ct.to_bytes());
                    ss_dst.copy_from_slice(ss.as_bytes());
                    Ok((ct_len, ss_len))
                }
                KexGroup::MlKem1024 => {
                    let ek = MlKem1024EncapsulationKey::from_bytes(peer_pub)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    let (ct, ss) = ek.encapsulate(rng);
                    ct_dst.copy_from_slice(ct.as_bytes());
                    ss_dst.copy_from_slice(ss.as_bytes());
                    Ok((ct_len, ss_len))
                }
                KexGroup::X25519 => {
                    let arr = peer_pub
                        .first_chunk::<32>()
                        .filter(|_| peer_pub.len() == 32)
                        .ok_or(ProviderError::InvalidInput)?;
                    let peer = X25519PublicKey::from_bytes(*arr);
                    let sk = X25519SecretKey::generate(rng);
                    let pk = sk.public_key();
                    let ss = sk
                        .diffie_hellman(&peer)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    ct_dst.copy_from_slice(pk.as_bytes());
                    ss_dst.copy_from_slice(ss.as_bytes());
                    Ok((ct_len, ss_len))
                }
                KexGroup::Secp256r1 => {
                    let peer = P256PublicKey::from_sec1_uncompressed(peer_pub)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    let sk = P256SecretKey::generate(rng);
                    let pk = sk.public_key();
                    let ss = sk
                        .diffie_hellman(&peer)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    ct_dst.copy_from_slice(pk.as_bytes());
                    ss_dst.copy_from_slice(ss.expose_secret());
                    Ok((ct_len, ss_len))
                }
                KexGroup::Secp384r1 => {
                    let peer = P384PublicKey::from_sec1_uncompressed(peer_pub)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    let sk = P384SecretKey::generate(rng);
                    let pk = sk.public_key();
                    let ss = sk
                        .diffie_hellman(&peer)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    ct_dst.copy_from_slice(pk.as_bytes());
                    ss_dst.copy_from_slice(ss.expose_secret());
                    Ok((ct_len, ss_len))
                }
            }
        }

        fn kx_decapsulate(
            ephemeral: Self::EphemeralKx,
            peer_ct: &[u8],
            ss_out: &mut [u8],
        ) -> Result<usize, ProviderError> {
            let ss_len = Self::kx_group(&ephemeral).shared_secret_len();
            let ss_dst = ss_out
                .get_mut(..ss_len)
                .ok_or(ProviderError::BufferTooSmall)?;
            match ephemeral {
                NativeEphemeralKx::X25519MlKem768(sk) => {
                    let ct = X25519MlKem768Ciphertext::from_bytes(peer_ct)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    let ss = sk
                        .decapsulate(&ct)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    ss_dst.copy_from_slice(ss.as_bytes());
                    Ok(ss_len)
                }
                NativeEphemeralKx::MlKem1024(dk) => {
                    let ct = MlKem1024Ciphertext::from_bytes(peer_ct)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    let ss = dk.decapsulate(&ct);
                    ss_dst.copy_from_slice(ss.as_bytes());
                    Ok(ss_len)
                }
                NativeEphemeralKx::X25519(sk) => {
                    let arr = peer_ct
                        .first_chunk::<32>()
                        .filter(|_| peer_ct.len() == 32)
                        .ok_or(ProviderError::InvalidInput)?;
                    let peer = X25519PublicKey::from_bytes(*arr);
                    let ss = sk
                        .diffie_hellman(&peer)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    ss_dst.copy_from_slice(ss.as_bytes());
                    Ok(ss_len)
                }
                NativeEphemeralKx::Secp256r1(sk) => {
                    let peer = P256PublicKey::from_sec1_uncompressed(peer_ct)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    let ss = sk
                        .diffie_hellman(&peer)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    ss_dst.copy_from_slice(ss.expose_secret());
                    Ok(ss_len)
                }
                NativeEphemeralKx::Secp384r1(sk) => {
                    let peer = P384PublicKey::from_sec1_uncompressed(peer_ct)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    let ss = sk
                        .diffie_hellman(&peer)
                        .map_err(|_| ProviderError::InvalidInput)?;
                    ss_dst.copy_from_slice(ss.expose_secret());
                    Ok(ss_len)
                }
            }
        }

        fn parse_verifying_key_spki(spki: &[u8]) -> Result<Self::VerifyingKey, ProviderError> {
            let mut r = DerReader::new(spki);
            let alg_oid = r
                .read_sequence(|seq| {
                    let alg_oid = seq.read_sequence(|alg| {
                        let o = alg.read_oid()?;
                        while !alg.is_empty() {
                            let _ = alg.read_tlv()?;
                        }

                        Ok(o)
                    })?;

                    let _ = seq.read_bit_string()?;
                    Ok(alg_oid)
                })
                .map_err(|_| ProviderError::InvalidKey)?;
            r.finish().map_err(|_| ProviderError::InvalidKey)?;

            if alg_oid == oid::ML_DSA_44 {
                MlDsa44VerifyingKey::from_spki_der(spki)
                    .map(NativeVerifyingKey::MlDsa44)
                    .map_err(|_| ProviderError::InvalidKey)
            } else if alg_oid == oid::ML_DSA_65 {
                MlDsa65VerifyingKey::from_spki_der(spki)
                    .map(NativeVerifyingKey::MlDsa65)
                    .map_err(|_| ProviderError::InvalidKey)
            } else if alg_oid == oid::ML_DSA_87 {
                MlDsa87VerifyingKey::from_spki_der(spki)
                    .map(NativeVerifyingKey::MlDsa87)
                    .map_err(|_| ProviderError::InvalidKey)
            } else if alg_oid == oid::ED25519 {
                Ed25519VerifyingKey::from_spki_der(spki)
                    .map(NativeVerifyingKey::Ed25519)
                    .map_err(|_| ProviderError::InvalidKey)
            } else if alg_oid == oid::RSA_ENCRYPTION || alg_oid == oid::RSASSA_PSS {
                RsaPublicKey::from_spki_der(spki)
                    .map(NativeVerifyingKey::Rsa)
                    .map_err(|_| ProviderError::InvalidKey)
            } else if alg_oid == oid::EC_PUBLIC_KEY {
                EcdsaP256VerifyingKey::from_spki_der(spki).map_or_else(
                    |_| {
                        EcdsaP384VerifyingKey::from_spki_der(spki)
                            .map(NativeVerifyingKey::EcdsaP384)
                            .map_err(|_| ProviderError::UnsupportedAlgorithm)
                    },
                    |k| Ok(NativeVerifyingKey::EcdsaP256(k)),
                )
            } else {
                Err(ProviderError::UnsupportedAlgorithm)
            }
        }

        fn verify_tls_cert_verify(
            key: &Self::VerifyingKey,
            scheme: TlsVerifyScheme,
            content: &[u8],
            signature: &[u8],
        ) -> Result<(), ProviderError> {
            match (key, scheme) {
                (NativeVerifyingKey::MlDsa44(k), TlsVerifyScheme::MlDsa44) => {
                    let sig = MlDsa44Signature::from_bytes(signature)
                        .map_err(|_| ProviderError::BadSignature)?;
                    k.verify(content, &sig)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::MlDsa65(k), TlsVerifyScheme::MlDsa65) => {
                    let sig = MlDsa65Signature::from_bytes(signature)
                        .map_err(|_| ProviderError::BadSignature)?;
                    k.verify(content, &sig)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::MlDsa87(k), TlsVerifyScheme::MlDsa87) => {
                    let sig = MlDsa87Signature::from_bytes(signature)
                        .map_err(|_| ProviderError::BadSignature)?;
                    k.verify(content, &sig)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::Ed25519(k), TlsVerifyScheme::Ed25519) => {
                    let arr = signature
                        .first_chunk::<64>()
                        .filter(|_| signature.len() == 64)
                        .ok_or(ProviderError::BadSignature)?;
                    k.verify_strict(content, &Ed25519Signature::from_bytes(*arr))
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::EcdsaP256(k), TlsVerifyScheme::EcdsaSecp256r1Sha256) => k
                    .verify_der_sha256(content, signature)
                    .map_err(|_| ProviderError::BadSignature),
                (NativeVerifyingKey::EcdsaP384(k), TlsVerifyScheme::EcdsaSecp384r1Sha384) => k
                    .verify_der_sha384(content, signature)
                    .map_err(|_| ProviderError::BadSignature),
                (NativeVerifyingKey::Rsa(k), TlsVerifyScheme::RsaPssRsaeSha256) => {
                    if k.restriction() != RsaKeyRestriction::RsaEncryption {
                        return Err(ProviderError::UnsupportedAlgorithm);
                    }

                    k.verify_pss(RsaHash::Sha256, content, signature)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::Rsa(k), TlsVerifyScheme::RsaPssRsaeSha384) => {
                    if k.restriction() != RsaKeyRestriction::RsaEncryption {
                        return Err(ProviderError::UnsupportedAlgorithm);
                    }

                    k.verify_pss(RsaHash::Sha384, content, signature)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::Rsa(k), TlsVerifyScheme::RsaPssRsaeSha512) => {
                    if k.restriction() != RsaKeyRestriction::RsaEncryption {
                        return Err(ProviderError::UnsupportedAlgorithm);
                    }

                    k.verify_pss(RsaHash::Sha512, content, signature)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::Rsa(k), TlsVerifyScheme::RsaPssPssSha256) => {
                    if !matches!(k.restriction(), RsaKeyRestriction::PssOnly { .. }) {
                        return Err(ProviderError::UnsupportedAlgorithm);
                    }

                    k.verify_pss(RsaHash::Sha256, content, signature)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::Rsa(k), TlsVerifyScheme::RsaPssPssSha384) => {
                    if !matches!(k.restriction(), RsaKeyRestriction::PssOnly { .. }) {
                        return Err(ProviderError::UnsupportedAlgorithm);
                    }

                    k.verify_pss(RsaHash::Sha384, content, signature)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::Rsa(k), TlsVerifyScheme::RsaPssPssSha512) => {
                    if !matches!(k.restriction(), RsaKeyRestriction::PssOnly { .. }) {
                        return Err(ProviderError::UnsupportedAlgorithm);
                    }

                    k.verify_pss(RsaHash::Sha512, content, signature)
                        .map_err(|_| ProviderError::BadSignature)
                }
                _ => Err(ProviderError::UnsupportedAlgorithm),
            }
        }

        fn verify_x509_signature(
            key: &Self::VerifyingKey,
            alg: X509VerifyAlg,
            tbs_raw: &[u8],
            signature: &[u8],
        ) -> Result<(), ProviderError> {
            match (key, alg) {
                (NativeVerifyingKey::MlDsa44(k), X509VerifyAlg::MlDsa44) => {
                    let sig = MlDsa44Signature::from_bytes(signature)
                        .map_err(|_| ProviderError::BadSignature)?;
                    k.verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::MlDsa65(k), X509VerifyAlg::MlDsa65) => {
                    let sig = MlDsa65Signature::from_bytes(signature)
                        .map_err(|_| ProviderError::BadSignature)?;
                    k.verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::MlDsa87(k), X509VerifyAlg::MlDsa87) => {
                    let sig = MlDsa87Signature::from_bytes(signature)
                        .map_err(|_| ProviderError::BadSignature)?;
                    k.verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::Ed25519(k), X509VerifyAlg::Ed25519) => {
                    let arr = signature
                        .first_chunk::<64>()
                        .filter(|_| signature.len() == 64)
                        .ok_or(ProviderError::BadSignature)?;
                    k.verify_strict(tbs_raw, &Ed25519Signature::from_bytes(*arr))
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::EcdsaP256(k), X509VerifyAlg::EcdsaSha256) => k
                    .verify_der_sha256(tbs_raw, signature)
                    .map_err(|_| ProviderError::BadSignature),
                (NativeVerifyingKey::EcdsaP256(k), X509VerifyAlg::EcdsaSha384) => k
                    .verify_der_sha384(tbs_raw, signature)
                    .map_err(|_| ProviderError::BadSignature),
                (NativeVerifyingKey::EcdsaP384(k), X509VerifyAlg::EcdsaSha256) => {
                    let d = <Sha256 as crate::sha2::Digest>::digest(tbs_raw);
                    k.verify_prehash_der(&d, signature)
                        .map_err(|_| ProviderError::BadSignature)
                }
                (NativeVerifyingKey::EcdsaP384(k), X509VerifyAlg::EcdsaSha384) => k
                    .verify_der_sha384(tbs_raw, signature)
                    .map_err(|_| ProviderError::BadSignature),
                (NativeVerifyingKey::EcdsaP384(k), X509VerifyAlg::EcdsaSha512) => k
                    .verify_der_sha512(tbs_raw, signature)
                    .map_err(|_| ProviderError::BadSignature),
                (NativeVerifyingKey::Rsa(k), X509VerifyAlg::RsaPkcs1(hash)) => k
                    .verify_pkcs1v15(map_rsa_hash(hash), tbs_raw, signature)
                    .map_err(|_| ProviderError::BadSignature),
                (NativeVerifyingKey::Rsa(k), X509VerifyAlg::RsaPss { hash, salt_len }) => k
                    .verify_pss_with_salt_len(
                        map_rsa_hash(hash),
                        tbs_raw,
                        signature,
                        Some(salt_len),
                    )
                    .map_err(|_| ProviderError::BadSignature),
                _ => Err(ProviderError::UnsupportedAlgorithm),
            }
        }

        #[inline]
        fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
            HmacSha256::mac(key, data)
        }

        #[inline]
        fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
            HmacSha384::mac(key, data)
        }

        #[inline]
        fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
            let hkdf = HkdfSha256::extract(Some(salt), ikm);
            let mut out = [0u8; 32];
            out.copy_from_slice(hkdf.prk_bytes());
            out
        }

        #[inline]
        fn hkdf_extract_sha384(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
            let hkdf = HkdfSha384::extract(Some(salt), ikm);
            let mut out = [0u8; 48];
            out.copy_from_slice(hkdf.prk_bytes());
            out
        }

        #[inline]
        fn hkdf_expand_sha256(
            prk: &[u8; 32],
            info_parts: &[&[u8]],
            out: &mut [u8],
        ) -> Result<(), ProviderError> {
            HkdfSha256::from_prk(*prk)
                .expand_multi(info_parts, out)
                .map_err(|_| ProviderError::InvalidInput)
        }

        #[inline]
        fn hkdf_expand_sha384(
            prk: &[u8; 48],
            info_parts: &[&[u8]],
            out: &mut [u8],
        ) -> Result<(), ProviderError> {
            HkdfSha384::from_prk(*prk)
                .expand_multi(info_parts, out)
                .map_err(|_| ProviderError::InvalidInput)
        }
    }
}

#[cfg(feature = "native")]
pub use native_impl::{NativeCrypto, NativeEphemeralKx, NativeVerifyingKey};
