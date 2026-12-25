//! OpenSSL 3.5+ [`CryptoProvider`] and [`TlsSigner`] implementation via the `openssl` crate.
//!
//! Supports full PQ-first (`X25519MLKEM768`, `ML-KEM-1024`, `ML-DSA-44/65/87`) and classical
//! (`X25519`, `P-256`, `P-384`, `Ed25519`, `RSA-PSS`, `RSA-PKCS#1 v1.5`, `AES-128/256-GCM`,
//! `ChaCha20-Poly1305`, `SHA-256/384`) TLS 1.3 and X.509 operations.

use core::ffi::c_char;
use core::fmt;
use core::ptr;

use carbyne_bytes::ByteBuf;
use carbyne_crypto::asn1::oid;
use carbyne_crypto::provider::{
    AeadCipher, CryptoProvider, KexGroup, ProviderError, ProviderRsaHash, StreamingHash, TlsSigner,
    TlsVerifyScheme, X509VerifyAlg,
};
use carbyne_crypto::secret::Zeroize;
use carbyne_rand::SecureRng;
use foreign_types_shared::ForeignType;
use openssl::bn::BigNumContext;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::hash::{Hasher, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};

use crate::split_spki_der;

// ---------------------------------------------------------------------------
// Streaming Hashes
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct OpenSslSha256(Hasher);

impl fmt::Debug for OpenSslSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenSslSha256")
    }
}

impl StreamingHash<32> for OpenSslSha256 {
    fn new() -> Self {
        Self(Hasher::new(MessageDigest::sha256()).expect("SHA-256"))
    }

    fn update(&mut self, data: &[u8]) {
        let _ = self.0.update(data);
    }

    fn finalize(mut self) -> [u8; 32] {
        let d = self.0.finish().expect("SHA-256 finish");
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }
}

#[derive(Clone)]
pub struct OpenSslSha384(Hasher);

impl fmt::Debug for OpenSslSha384 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenSslSha384")
    }
}

impl StreamingHash<48> for OpenSslSha384 {
    fn new() -> Self {
        Self(Hasher::new(MessageDigest::sha384()).expect("SHA-384"))
    }

    fn update(&mut self, data: &[u8]) {
        let _ = self.0.update(data);
    }

    fn finalize(mut self) -> [u8; 48] {
        let d = self.0.finish().expect("SHA-384 finish");
        let mut out = [0u8; 48];
        out.copy_from_slice(&d);
        out
    }
}

// ---------------------------------------------------------------------------
// AEAD Ciphers
// ---------------------------------------------------------------------------

macro_rules! impl_openssl_aead {
    ($name:ident, $cipher_fn:expr, $key_len:literal) => {
        pub struct $name([u8; $key_len]);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))
            }
        }

        impl Zeroize for $name {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.zeroize();
            }
        }

        impl AeadCipher<$key_len> for $name {
            fn new(key: &[u8; $key_len]) -> Self {
                Self(*key)
            }

            fn encrypt_in_place_detached(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<[u8; 16], ProviderError> {
                let mut tag = [0u8; 16];
                let ct = encrypt_aead($cipher_fn, &self.0, Some(nonce), aad, buffer, &mut tag)
                    .map_err(|_| ProviderError::InternalError)?;
                if ct.len() != buffer.len() {
                    return Err(ProviderError::InternalError);
                }
                buffer.copy_from_slice(&ct);
                Ok(tag)
            }

            fn decrypt_in_place_detached(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                buffer: &mut [u8],
                tag: &[u8; 16],
            ) -> Result<(), ProviderError> {
                let pt = decrypt_aead($cipher_fn, &self.0, Some(nonce), aad, buffer, tag)
                    .map_err(|_| ProviderError::AuthenticationFailed)?;
                if pt.len() != buffer.len() {
                    return Err(ProviderError::AuthenticationFailed);
                }
                buffer.copy_from_slice(&pt);
                Ok(())
            }
        }
    };
}

impl_openssl_aead!(OpenSslAes128Gcm, Cipher::aes_128_gcm(), 16);
impl_openssl_aead!(OpenSslAes256Gcm, Cipher::aes_256_gcm(), 32);
impl_openssl_aead!(OpenSslChaCha20Poly1305, Cipher::chacha20_poly1305(), 32);

// ---------------------------------------------------------------------------
// OpenSSL 3.5 EVP_PKEY ML-KEM FFI helpers
// ---------------------------------------------------------------------------

fn ossl_keygen_by_name(name: &core::ffi::CStr) -> Result<PKey<Private>, ProviderError> {
    unsafe {
        let pkey = openssl_sys::EVP_PKEY_Q_keygen(ptr::null_mut(), ptr::null_mut(), name.as_ptr());
        if pkey.is_null() {
            return Err(ProviderError::UnsupportedAlgorithm);
        }

        Ok(PKey::from_ptr(pkey))
    }
}

fn ossl_mlkem_pub_from_raw(
    name: &core::ffi::CStr,
    raw: &[u8],
) -> Result<PKey<Public>, ProviderError> {
    unsafe {
        let pkey = openssl_sys::EVP_PKEY_new_raw_public_key_ex(
            ptr::null_mut(),
            name.as_ptr(),
            ptr::null_mut(),
            raw.as_ptr(),
            raw.len(),
        );

        if pkey.is_null() {
            return Err(ProviderError::InvalidInput);
        }

        Ok(PKey::from_ptr(pkey))
    }
}

fn ossl_kem_encapsulate(
    peer: &PKey<Public>,
    ct_dst: &mut [u8],
    ss_dst: &mut [u8],
) -> Result<(usize, usize), ProviderError> {
    unsafe {
        let ctx = openssl_sys::EVP_PKEY_CTX_new(peer.as_ptr(), ptr::null_mut());
        if ctx.is_null() {
            return Err(ProviderError::InternalError);
        }

        let init_ok = openssl_sys::EVP_PKEY_encapsulate_init(ctx, ptr::null());
        if init_ok <= 0 {
            openssl_sys::EVP_PKEY_CTX_free(ctx);
            return Err(ProviderError::UnsupportedAlgorithm);
        }

        let mut ct_len = ct_dst.len();
        let mut ss_len = ss_dst.len();
        let rc = openssl_sys::EVP_PKEY_encapsulate(
            ctx,
            ct_dst.as_mut_ptr(),
            &mut ct_len,
            ss_dst.as_mut_ptr(),
            &mut ss_len,
        );

        openssl_sys::EVP_PKEY_CTX_free(ctx);
        if rc <= 0 {
            return Err(ProviderError::InternalError);
        }

        Ok((ct_len, ss_len))
    }
}

fn ossl_kem_decapsulate(
    sk: &PKey<Private>,
    ct: &[u8],
    ss_dst: &mut [u8],
) -> Result<usize, ProviderError> {
    unsafe {
        let ctx = openssl_sys::EVP_PKEY_CTX_new(sk.as_ptr(), ptr::null_mut());
        if ctx.is_null() {
            return Err(ProviderError::InternalError);
        }

        let init_ok = openssl_sys::EVP_PKEY_decapsulate_init(ctx, ptr::null());
        if init_ok <= 0 {
            openssl_sys::EVP_PKEY_CTX_free(ctx);
            return Err(ProviderError::UnsupportedAlgorithm);
        }

        let mut ss_len = ss_dst.len();
        let rc = openssl_sys::EVP_PKEY_decapsulate(
            ctx,
            ss_dst.as_mut_ptr(),
            &mut ss_len,
            ct.as_ptr(),
            ct.len(),
        );

        openssl_sys::EVP_PKEY_CTX_free(ctx);
        if rc <= 0 {
            return Err(ProviderError::InvalidInput);
        }

        Ok(ss_len)
    }
}

fn ossl_ec_keygen_and_pub(nid: Nid, dst: &mut [u8]) -> Result<PKey<Private>, ProviderError> {
    let group = EcGroup::from_curve_name(nid).map_err(|_| ProviderError::InternalError)?;
    let ec = EcKey::generate(&group).map_err(|_| ProviderError::InternalError)?;
    let mut ctx = BigNumContext::new().map_err(|_| ProviderError::InternalError)?;
    let bytes = ec
        .public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .map_err(|_| ProviderError::InternalError)?;
    if bytes.len() != dst.len() {
        return Err(ProviderError::BufferTooSmall);
    }

    dst.copy_from_slice(&bytes);
    PKey::from_ec_key(ec).map_err(|_| ProviderError::InternalError)
}

fn ossl_ec_pub_from_sec1(nid: Nid, bytes: &[u8]) -> Result<PKey<Public>, ProviderError> {
    let group = EcGroup::from_curve_name(nid).map_err(|_| ProviderError::InternalError)?;
    let mut ctx = BigNumContext::new().map_err(|_| ProviderError::InternalError)?;
    let point =
        EcPoint::from_bytes(&group, bytes, &mut ctx).map_err(|_| ProviderError::InvalidInput)?;
    let ec = EcKey::from_public_key(&group, &point).map_err(|_| ProviderError::InvalidInput)?;
    PKey::from_ec_key(ec).map_err(|_| ProviderError::InvalidInput)
}

fn ossl_ecdh(
    sk: &PKey<Private>,
    peer: &PKey<Public>,
    ss_dst: &mut [u8],
) -> Result<(), ProviderError> {
    let mut deriver = Deriver::new(sk).map_err(|_| ProviderError::InternalError)?;
    deriver
        .set_peer(peer)
        .map_err(|_| ProviderError::InvalidInput)?;
    let ss = deriver
        .derive_to_vec()
        .map_err(|_| ProviderError::InvalidInput)?;
    if ss.len() != ss_dst.len() {
        return Err(ProviderError::InvalidInput);
    }

    ss_dst.copy_from_slice(&ss);
    Ok(())
}

// ---------------------------------------------------------------------------
// Ephemeral Key Exchange
// ---------------------------------------------------------------------------

pub enum OpenSslEphemeralKx {
    X25519MlKem768 {
        mlkem: Option<PKey<Private>>,
        x25519: Option<PKey<Private>>,
    },

    MlKem1024(Option<PKey<Private>>),
    X25519(Option<PKey<Private>>),
    Secp256r1(Option<PKey<Private>>),
    Secp384r1(Option<PKey<Private>>),
}

impl Zeroize for OpenSslEphemeralKx {
    fn zeroize(&mut self) {
        match self {
            Self::X25519MlKem768 { mlkem, x25519 } => {
                *mlkem = None;
                *x25519 = None;
            }
            Self::MlKem1024(k) | Self::X25519(k) | Self::Secp256r1(k) | Self::Secp384r1(k) => {
                *k = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Verifying Key
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum OpenSslKeyKind {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    RsaEncryption,
    RsaPssOnly,
}

pub struct OpenSslVerifyingKey {
    kind: OpenSslKeyKind,
    pkey: PKey<Public>,
}

impl fmt::Debug for OpenSslVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenSslVerifyingKey")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

/// OpenSSL 3.5+ [`CryptoProvider`].
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenSslCrypto;

impl CryptoProvider for OpenSslCrypto {
    const IS_DETERMINISTIC: bool = false;

    type Sha256 = OpenSslSha256;
    type Sha384 = OpenSslSha384;

    type Aes128Gcm = OpenSslAes128Gcm;
    type Aes256Gcm = OpenSslAes256Gcm;
    type ChaCha20Poly1305 = OpenSslChaCha20Poly1305;

    type EphemeralKx = OpenSslEphemeralKx;
    type VerifyingKey = OpenSslVerifyingKey;

    fn kx_keygen(
        group: KexGroup,
        _rng: &mut SecureRng,
        pub_out: &mut [u8],
    ) -> Result<(Self::EphemeralKx, usize), ProviderError> {
        let need = group.public_key_len();
        let dst = pub_out
            .get_mut(..need)
            .ok_or(ProviderError::BufferTooSmall)?;

        match group {
            KexGroup::X25519MlKem768 => {
                let ml_sk = ossl_keygen_by_name(c"ML-KEM-768")?;
                let ml_pk = ml_sk
                    .raw_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                let x_sk = PKey::generate_x25519().map_err(|_| ProviderError::InternalError)?;
                let x_pk = x_sk
                    .raw_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                dst[..1184].copy_from_slice(&ml_pk);
                dst[1184..1216].copy_from_slice(&x_pk);

                Ok((
                    OpenSslEphemeralKx::X25519MlKem768 {
                        mlkem: Some(ml_sk),
                        x25519: Some(x_sk),
                    },
                    need,
                ))
            }
            KexGroup::MlKem1024 => {
                let sk = ossl_keygen_by_name(c"ML-KEM-1024")?;
                let pk = sk
                    .raw_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                dst.copy_from_slice(&pk);
                Ok((OpenSslEphemeralKx::MlKem1024(Some(sk)), need))
            }
            KexGroup::X25519 => {
                let sk = PKey::generate_x25519().map_err(|_| ProviderError::InternalError)?;
                let pk = sk
                    .raw_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                dst.copy_from_slice(&pk);
                Ok((OpenSslEphemeralKx::X25519(Some(sk)), need))
            }
            KexGroup::Secp256r1 => {
                let sk = ossl_ec_keygen_and_pub(Nid::X9_62_PRIME256V1, dst)?;
                Ok((OpenSslEphemeralKx::Secp256r1(Some(sk)), need))
            }
            KexGroup::Secp384r1 => {
                let sk = ossl_ec_keygen_and_pub(Nid::SECP384R1, dst)?;
                Ok((OpenSslEphemeralKx::Secp384r1(Some(sk)), need))
            }
        }
    }

    fn kx_group(ephemeral: &Self::EphemeralKx) -> KexGroup {
        match ephemeral {
            OpenSslEphemeralKx::X25519MlKem768 { .. } => KexGroup::X25519MlKem768,
            OpenSslEphemeralKx::MlKem1024(_) => KexGroup::MlKem1024,
            OpenSslEphemeralKx::X25519(_) => KexGroup::X25519,
            OpenSslEphemeralKx::Secp256r1(_) => KexGroup::Secp256r1,
            OpenSslEphemeralKx::Secp384r1(_) => KexGroup::Secp384r1,
        }
    }

    fn kx_encapsulate(
        group: KexGroup,
        peer_pub: &[u8],
        _rng: &mut SecureRng,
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
                if peer_pub.len() != 1216 {
                    return Err(ProviderError::InvalidInput);
                }

                let ml_peer = ossl_mlkem_pub_from_raw(c"ML-KEM-768", &peer_pub[..1184])?;
                let _ = ossl_kem_encapsulate(&ml_peer, &mut ct_dst[..1088], &mut ss_dst[..32])?;

                let x_peer = PKey::public_key_from_raw_bytes(&peer_pub[1184..1216], Id::X25519)
                    .map_err(|_| ProviderError::InvalidInput)?;
                let x_sk = PKey::generate_x25519().map_err(|_| ProviderError::InternalError)?;
                let x_pk = x_sk
                    .raw_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                ossl_ecdh(&x_sk, &x_peer, &mut ss_dst[32..64])?;
                ct_dst[1088..1120].copy_from_slice(&x_pk);
                Ok((ct_len, ss_len))
            }
            KexGroup::MlKem1024 => {
                let peer = ossl_mlkem_pub_from_raw(c"ML-KEM-1024", peer_pub)?;
                ossl_kem_encapsulate(&peer, ct_dst, ss_dst)
            }
            KexGroup::X25519 => {
                let peer = PKey::public_key_from_raw_bytes(peer_pub, Id::X25519)
                    .map_err(|_| ProviderError::InvalidInput)?;
                let sk = PKey::generate_x25519().map_err(|_| ProviderError::InternalError)?;
                let pk = sk
                    .raw_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                ossl_ecdh(&sk, &peer, ss_dst)?;
                ct_dst.copy_from_slice(&pk);
                Ok((ct_len, ss_len))
            }
            KexGroup::Secp256r1 => {
                let peer = ossl_ec_pub_from_sec1(Nid::X9_62_PRIME256V1, peer_pub)?;
                let sk = ossl_ec_keygen_and_pub(Nid::X9_62_PRIME256V1, ct_dst)?;
                ossl_ecdh(&sk, &peer, ss_dst)?;
                Ok((ct_len, ss_len))
            }
            KexGroup::Secp384r1 => {
                let peer = ossl_ec_pub_from_sec1(Nid::SECP384R1, peer_pub)?;
                let sk = ossl_ec_keygen_and_pub(Nid::SECP384R1, ct_dst)?;
                ossl_ecdh(&sk, &peer, ss_dst)?;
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
            OpenSslEphemeralKx::X25519MlKem768 { mlkem, x25519 } => {
                if peer_ct.len() != 1120 {
                    return Err(ProviderError::InvalidInput);
                }

                let ml_sk = mlkem.ok_or(ProviderError::InternalError)?;
                let x_sk = x25519.ok_or(ProviderError::InternalError)?;
                let _ = ossl_kem_decapsulate(&ml_sk, &peer_ct[..1088], &mut ss_dst[..32])?;
                let x_peer = PKey::public_key_from_raw_bytes(&peer_ct[1088..1120], Id::X25519)
                    .map_err(|_| ProviderError::InvalidInput)?;
                ossl_ecdh(&x_sk, &x_peer, &mut ss_dst[32..64])?;
                Ok(ss_len)
            }
            OpenSslEphemeralKx::MlKem1024(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                ossl_kem_decapsulate(&sk, peer_ct, ss_dst)
            }
            OpenSslEphemeralKx::X25519(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer = PKey::public_key_from_raw_bytes(peer_ct, Id::X25519)
                    .map_err(|_| ProviderError::InvalidInput)?;
                ossl_ecdh(&sk, &peer, ss_dst)?;
                Ok(ss_len)
            }
            OpenSslEphemeralKx::Secp256r1(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer = ossl_ec_pub_from_sec1(Nid::X9_62_PRIME256V1, peer_ct)?;
                ossl_ecdh(&sk, &peer, ss_dst)?;
                Ok(ss_len)
            }
            OpenSslEphemeralKx::Secp384r1(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer = ossl_ec_pub_from_sec1(Nid::SECP384R1, peer_ct)?;
                ossl_ecdh(&sk, &peer, ss_dst)?;
                Ok(ss_len)
            }
        }
    }

    fn parse_verifying_key_spki(spki_der: &[u8]) -> Result<Self::VerifyingKey, ProviderError> {
        let (alg_oid, param_raw, _) = split_spki_der(spki_der)?;
        let kind = if alg_oid == oid::ML_DSA_44 {
            OpenSslKeyKind::MlDsa44
        } else if alg_oid == oid::ML_DSA_65 {
            OpenSslKeyKind::MlDsa65
        } else if alg_oid == oid::ML_DSA_87 {
            OpenSslKeyKind::MlDsa87
        } else if alg_oid == oid::ED25519 {
            OpenSslKeyKind::Ed25519
        } else if alg_oid == oid::RSA_ENCRYPTION {
            OpenSslKeyKind::RsaEncryption
        } else if alg_oid == oid::RSASSA_PSS {
            OpenSslKeyKind::RsaPssOnly
        } else if alg_oid == oid::EC_PUBLIC_KEY {
            let p = param_raw.ok_or(ProviderError::InvalidKey)?;
            let mut pr = carbyne_crypto::asn1::DerReader::new(p);
            let curve = pr.read_oid().map_err(|_| ProviderError::InvalidKey)?;

            if curve == oid::SECP256R1 {
                OpenSslKeyKind::EcdsaP256
            } else if curve == oid::SECP384R1 {
                OpenSslKeyKind::EcdsaP384
            } else {
                return Err(ProviderError::UnsupportedAlgorithm);
            }
        } else {
            return Err(ProviderError::UnsupportedAlgorithm);
        };

        let pkey = PKey::public_key_from_der(spki_der).map_err(|_| ProviderError::InvalidKey)?;
        Ok(OpenSslVerifyingKey { kind, pkey })
    }

    fn verify_tls_cert_verify(
        key: &Self::VerifyingKey,
        scheme: TlsVerifyScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), ProviderError> {
        let ok = match (&key.kind, scheme) {
            (OpenSslKeyKind::MlDsa44, TlsVerifyScheme::MlDsa44)
            | (OpenSslKeyKind::MlDsa65, TlsVerifyScheme::MlDsa65)
            | (OpenSslKeyKind::MlDsa87, TlsVerifyScheme::MlDsa87)
            | (OpenSslKeyKind::Ed25519, TlsVerifyScheme::Ed25519) => {
                let mut v = Verifier::new_without_digest(&key.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                v.verify_oneshot(signature, content)
                    .map_err(|_| ProviderError::BadSignature)?
            }
            (OpenSslKeyKind::EcdsaP256, TlsVerifyScheme::EcdsaSecp256r1Sha256) => {
                let mut v = Verifier::new(MessageDigest::sha256(), &key.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                v.verify_oneshot(signature, content)
                    .map_err(|_| ProviderError::BadSignature)?
            }
            (OpenSslKeyKind::EcdsaP384, TlsVerifyScheme::EcdsaSecp384r1Sha384) => {
                let mut v = Verifier::new(MessageDigest::sha384(), &key.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                v.verify_oneshot(signature, content)
                    .map_err(|_| ProviderError::BadSignature)?
            }
            (OpenSslKeyKind::RsaEncryption, TlsVerifyScheme::RsaPssRsaeSha256)
            | (OpenSslKeyKind::RsaPssOnly, TlsVerifyScheme::RsaPssPssSha256) => {
                verify_rsa_pss(&key.pkey, MessageDigest::sha256(), content, signature)?
            }
            (OpenSslKeyKind::RsaEncryption, TlsVerifyScheme::RsaPssRsaeSha384)
            | (OpenSslKeyKind::RsaPssOnly, TlsVerifyScheme::RsaPssPssSha384) => {
                verify_rsa_pss(&key.pkey, MessageDigest::sha384(), content, signature)?
            }
            (OpenSslKeyKind::RsaEncryption, TlsVerifyScheme::RsaPssRsaeSha512)
            | (OpenSslKeyKind::RsaPssOnly, TlsVerifyScheme::RsaPssPssSha512) => {
                verify_rsa_pss(&key.pkey, MessageDigest::sha512(), content, signature)?
            }
            _ => return Err(ProviderError::UnsupportedAlgorithm),
        };

        if ok {
            Ok(())
        } else {
            Err(ProviderError::BadSignature)
        }
    }

    fn verify_x509_signature(
        key: &Self::VerifyingKey,
        alg: X509VerifyAlg,
        tbs_raw: &[u8],
        signature: &[u8],
    ) -> Result<(), ProviderError> {
        let ok = match (&key.kind, alg) {
            (OpenSslKeyKind::MlDsa44, X509VerifyAlg::MlDsa44)
            | (OpenSslKeyKind::MlDsa65, X509VerifyAlg::MlDsa65)
            | (OpenSslKeyKind::MlDsa87, X509VerifyAlg::MlDsa87)
            | (OpenSslKeyKind::Ed25519, X509VerifyAlg::Ed25519) => {
                let mut v = Verifier::new_without_digest(&key.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
            }
            (OpenSslKeyKind::EcdsaP256 | OpenSslKeyKind::EcdsaP384, X509VerifyAlg::EcdsaSha256) => {
                let mut v = Verifier::new(MessageDigest::sha256(), &key.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
            }
            (OpenSslKeyKind::EcdsaP256 | OpenSslKeyKind::EcdsaP384, X509VerifyAlg::EcdsaSha384) => {
                let mut v = Verifier::new(MessageDigest::sha384(), &key.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
            }
            (OpenSslKeyKind::EcdsaP384, X509VerifyAlg::EcdsaSha512) => {
                let mut v = Verifier::new(MessageDigest::sha512(), &key.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
            }
            (OpenSslKeyKind::RsaEncryption, X509VerifyAlg::RsaPkcs1(hash)) => {
                let md = map_md(hash);
                let mut v =
                    Verifier::new(md, &key.pkey).map_err(|_| ProviderError::InternalError)?;
                v.set_rsa_padding(Padding::PKCS1)
                    .map_err(|_| ProviderError::InternalError)?;
                v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
            }
            (
                OpenSslKeyKind::RsaEncryption | OpenSslKeyKind::RsaPssOnly,
                X509VerifyAlg::RsaPss { hash, .. },
            ) => verify_rsa_pss(&key.pkey, map_md(hash), tbs_raw, signature)?,
            _ => return Err(ProviderError::UnsupportedAlgorithm),
        };

        if ok {
            Ok(())
        } else {
            Err(ProviderError::BadSignature)
        }
    }
}

fn map_md(h: ProviderRsaHash) -> MessageDigest {
    match h {
        ProviderRsaHash::Sha256 => MessageDigest::sha256(),
        ProviderRsaHash::Sha384 => MessageDigest::sha384(),
        ProviderRsaHash::Sha512 => MessageDigest::sha512(),
    }
}

fn verify_rsa_pss(
    pkey: &PKey<Public>,
    md: MessageDigest,
    msg: &[u8],
    sig: &[u8],
) -> Result<bool, ProviderError> {
    let mut v = Verifier::new(md, pkey).map_err(|_| ProviderError::InternalError)?;
    v.set_rsa_padding(Padding::PKCS1_PSS)
        .map_err(|_| ProviderError::InternalError)?;
    v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
        .map_err(|_| ProviderError::InternalError)?;
    v.set_rsa_mgf1_md(md)
        .map_err(|_| ProviderError::InternalError)?;
    v.verify_oneshot(sig, msg)
        .map_err(|_| ProviderError::BadSignature)
}

// ---------------------------------------------------------------------------
// Signer
// ---------------------------------------------------------------------------

/// OpenSSL 3.5+ [`TlsSigner`].
pub struct OpenSslSigner {
    scheme: TlsVerifyScheme,
    pkey: PKey<Private>,
}

// SAFETY: OpenSSL `EVP_PKEY` is reference-counted and immutable for signing via fresh `EVP_MD_CTX`.
unsafe impl Sync for OpenSslSigner {}

impl fmt::Debug for OpenSslSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenSslSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl OpenSslSigner {
    pub fn from_pkcs8(der: &[u8], scheme: TlsVerifyScheme) -> Result<Self, ProviderError> {
        let pkey = PKey::private_key_from_pkcs8(der).map_err(|_| ProviderError::InvalidKey)?;
        Ok(Self { scheme, pkey })
    }

    pub fn generate_mldsa65() -> Result<Self, ProviderError> {
        let pkey = ossl_keygen_by_name(c"ML-DSA-65")?;
        Ok(Self {
            scheme: TlsVerifyScheme::MlDsa65,
            pkey,
        })
    }

    pub fn generate_ed25519() -> Result<Self, ProviderError> {
        let pkey = PKey::generate_ed25519().map_err(|_| ProviderError::InternalError)?;
        Ok(Self {
            scheme: TlsVerifyScheme::Ed25519,
            pkey,
        })
    }
}

impl TlsSigner for OpenSslSigner {
    fn scheme(&self) -> TlsVerifyScheme {
        self.scheme
    }

    fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), ProviderError> {
        let der = self
            .pkey
            .public_key_to_der()
            .map_err(|_| ProviderError::InternalError)?;
        out.put_slice(&der)
            .map_err(|_| ProviderError::BufferTooSmall)?;
        Ok(())
    }

    fn sign_into(
        &self,
        _rng: &mut SecureRng,
        msg: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<usize, ProviderError> {
        let sig = match self.scheme {
            TlsVerifyScheme::MlDsa44
            | TlsVerifyScheme::MlDsa65
            | TlsVerifyScheme::MlDsa87
            | TlsVerifyScheme::Ed25519 => {
                let mut s = Signer::new_without_digest(&self.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                s.sign_oneshot_to_vec(msg)
                    .map_err(|_| ProviderError::InternalError)?
            }
            TlsVerifyScheme::EcdsaSecp256r1Sha256 => {
                let mut s = Signer::new(MessageDigest::sha256(), &self.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                s.sign_oneshot_to_vec(msg)
                    .map_err(|_| ProviderError::InternalError)?
            }
            TlsVerifyScheme::EcdsaSecp384r1Sha384 => {
                let mut s = Signer::new(MessageDigest::sha384(), &self.pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                s.sign_oneshot_to_vec(msg)
                    .map_err(|_| ProviderError::InternalError)?
            }
            _ => return Err(ProviderError::UnsupportedAlgorithm),
        };

        let n = sig.len();
        out.put_slice(&sig)
            .map_err(|_| ProviderError::BufferTooSmall)?;
        Ok(n)
    }
}

#[allow(dead_code)]
const _: *const c_char = ptr::null();
