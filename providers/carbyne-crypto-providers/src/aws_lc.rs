//! `aws-lc-rs` [`CryptoProvider`] and [`TlsSigner`] implementation.
//!
//! Supports full PQ-first (`X25519MLKEM768`, `ML-KEM-1024`, `ML-DSA-44/65/87`) and classical
//! (`X25519`, `P-256`, `P-384`, `Ed25519`, `RSA-PSS`, `RSA-PKCS#1 v1.5`, `AES-128/256-GCM`,
//! `ChaCha20-Poly1305`, `SHA-256/384`, `HMAC`, `HKDF`) TLS 1.3 and X.509 operations.

use core::fmt;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey as AgreementPubKey};
use aws_lc_rs::digest::{self, Context};
use aws_lc_rs::hkdf::{self, KeyType};
use aws_lc_rs::hmac;
use aws_lc_rs::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey,
};
use carbyne_bytes::ByteBuf;
use carbyne_crypto::asn1::{oid, write_spki_no_params, write_spki_oid_param};
use carbyne_crypto::provider::{
    AeadCipher, CryptoProvider, KexGroup, ProviderError, ProviderRsaHash, StreamingHash, TlsSigner,
    TlsVerifyScheme, X509VerifyAlg,
};
use carbyne_crypto::secret::Zeroize;
use carbyne_rand::SecureRng;

use crate::split_spki_der;

// ---------------------------------------------------------------------------
// Streaming Hashes
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AwsLcSha256(Context);

impl fmt::Debug for AwsLcSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsLcSha256")
    }
}

impl StreamingHash<32> for AwsLcSha256 {
    fn new() -> Self {
        Self(Context::new(&digest::SHA256))
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 32] {
        let d = self.0.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

#[derive(Clone)]
pub struct AwsLcSha384(Context);

impl fmt::Debug for AwsLcSha384 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsLcSha384")
    }
}

impl StreamingHash<48> for AwsLcSha384 {
    fn new() -> Self {
        Self(Context::new(&digest::SHA384))
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 48] {
        let d = self.0.finish();
        let mut out = [0u8; 48];
        out.copy_from_slice(d.as_ref());
        out
    }
}

// ---------------------------------------------------------------------------
// AEAD Ciphers
// ---------------------------------------------------------------------------

macro_rules! impl_aws_lc_aead {
    ($name:ident, $alg:expr, $key_len:literal) => {
        pub struct $name(Option<LessSafeKey>);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))
            }
        }

        impl Zeroize for $name {
            fn zeroize(&mut self) {
                self.0 = None;
            }
        }

        impl AeadCipher<$key_len> for $name {
            fn new(key: &[u8; $key_len]) -> Self {
                let unbound = UnboundKey::new($alg, key).ok();
                Self(unbound.map(LessSafeKey::new))
            }

            fn encrypt_in_place_detached(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<[u8; 16], ProviderError> {
                let key = self.0.as_ref().ok_or(ProviderError::InvalidKey)?;
                let tag = key
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(*nonce),
                        Aad::from(aad),
                        buffer,
                    )
                    .map_err(|_| ProviderError::InternalError)?;
                let mut out = [0u8; 16];
                out.copy_from_slice(tag.as_ref());
                Ok(out)
            }

            fn decrypt_in_place_detached(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                buffer: &mut [u8],
                tag: &[u8; 16],
            ) -> Result<(), ProviderError> {
                let key = self.0.as_ref().ok_or(ProviderError::InvalidKey)?;
                key.open_in_place_separate_tag(
                    Nonce::assume_unique_for_key(*nonce),
                    Aad::from(aad),
                    tag,
                    buffer,
                )
                .map_err(|_| ProviderError::AuthenticationFailed)?;
                Ok(())
            }
        }
    };
}

impl_aws_lc_aead!(AwsLcAes128Gcm, &aws_lc_rs::aead::AES_128_GCM, 16);
impl_aws_lc_aead!(AwsLcAes256Gcm, &aws_lc_rs::aead::AES_256_GCM, 32);

impl_aws_lc_aead!(
    AwsLcChaCha20Poly1305,
    &aws_lc_rs::aead::CHACHA20_POLY1305,
    32
);

// ---------------------------------------------------------------------------
// Ephemeral Key Exchange
// ---------------------------------------------------------------------------

pub enum AwsLcEphemeralKx {
    X25519MlKem768 {
        mlkem: Option<DecapsulationKey>,
        x25519: Option<EphemeralPrivateKey>,
    },

    MlKem1024(Option<DecapsulationKey>),
    X25519(Option<EphemeralPrivateKey>),
    Secp256r1(Option<EphemeralPrivateKey>),
    Secp384r1(Option<EphemeralPrivateKey>),
}

impl Zeroize for AwsLcEphemeralKx {
    fn zeroize(&mut self) {
        match self {
            Self::X25519MlKem768 { mlkem, x25519 } => {
                *mlkem = None;
                *x25519 = None;
            }
            Self::MlKem1024(k) => *k = None,
            Self::X25519(k) | Self::Secp256r1(k) | Self::Secp384r1(k) => *k = None,
        }
    }
}

// ---------------------------------------------------------------------------
// Verifying Key
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum AwsLcKeyKind {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    RsaEncryption,
    RsaPssOnly,
}

#[derive(Debug)]
pub struct AwsLcVerifyingKey {
    kind: AwsLcKeyKind,
    key_bytes: Vec<u8>,
}

// ---------------------------------------------------------------------------
// HKDF Length helper
// ---------------------------------------------------------------------------

struct RawLen(usize);

impl KeyType for RawLen {
    fn len(&self) -> usize {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

/// `aws-lc-rs`-backed [`CryptoProvider`].
///
/// Uses `aws-lc-rs`'s internal CSPRNG (`IS_DETERMINISTIC = false`).
#[derive(Debug, Clone, Copy, Default)]
pub struct AwsLcCrypto;

impl CryptoProvider for AwsLcCrypto {
    const IS_DETERMINISTIC: bool = false;

    type Sha256 = AwsLcSha256;
    type Sha384 = AwsLcSha384;

    type Aes128Gcm = AwsLcAes128Gcm;
    type Aes256Gcm = AwsLcAes256Gcm;
    type ChaCha20Poly1305 = AwsLcChaCha20Poly1305;

    type EphemeralKx = AwsLcEphemeralKx;
    type VerifyingKey = AwsLcVerifyingKey;

    fn kx_keygen(
        group: KexGroup,
        _rng: &mut SecureRng,
        pub_out: &mut [u8],
    ) -> Result<(Self::EphemeralKx, usize), ProviderError> {
        let need = group.public_key_len();
        let dst = pub_out
            .get_mut(..need)
            .ok_or(ProviderError::BufferTooSmall)?;
        let sys_rng = SystemRandom::new();

        match group {
            KexGroup::X25519MlKem768 => {
                let dk = DecapsulationKey::generate(&kem::ML_KEM_768)
                    .map_err(|_| ProviderError::InternalError)?;
                let ek = dk
                    .encapsulation_key()
                    .map_err(|_| ProviderError::InternalError)?;
                let ek_bytes = ek.key_bytes().map_err(|_| ProviderError::InternalError)?;

                let x_sk = EphemeralPrivateKey::generate(&agreement::X25519, &sys_rng)
                    .map_err(|_| ProviderError::InternalError)?;
                let x_pk = x_sk
                    .compute_public_key()
                    .map_err(|_| ProviderError::InternalError)?;

                dst[..1184].copy_from_slice(ek_bytes.as_ref());
                dst[1184..1216].copy_from_slice(x_pk.as_ref());
                Ok((
                    AwsLcEphemeralKx::X25519MlKem768 {
                        mlkem: Some(dk),
                        x25519: Some(x_sk),
                    },
                    need,
                ))
            }
            KexGroup::MlKem1024 => {
                let dk = DecapsulationKey::generate(&kem::ML_KEM_1024)
                    .map_err(|_| ProviderError::InternalError)?;
                let ek = dk
                    .encapsulation_key()
                    .map_err(|_| ProviderError::InternalError)?;
                let ek_bytes = ek.key_bytes().map_err(|_| ProviderError::InternalError)?;
                dst.copy_from_slice(ek_bytes.as_ref());
                Ok((AwsLcEphemeralKx::MlKem1024(Some(dk)), need))
            }
            KexGroup::X25519 => {
                let sk = EphemeralPrivateKey::generate(&agreement::X25519, &sys_rng)
                    .map_err(|_| ProviderError::InternalError)?;
                let pk = sk
                    .compute_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                dst.copy_from_slice(pk.as_ref());
                Ok((AwsLcEphemeralKx::X25519(Some(sk)), need))
            }
            KexGroup::Secp256r1 => {
                let sk = EphemeralPrivateKey::generate(&agreement::ECDH_P256, &sys_rng)
                    .map_err(|_| ProviderError::InternalError)?;
                let pk = sk
                    .compute_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                dst.copy_from_slice(pk.as_ref());
                Ok((AwsLcEphemeralKx::Secp256r1(Some(sk)), need))
            }
            KexGroup::Secp384r1 => {
                let sk = EphemeralPrivateKey::generate(&agreement::ECDH_P384, &sys_rng)
                    .map_err(|_| ProviderError::InternalError)?;
                let pk = sk
                    .compute_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                dst.copy_from_slice(pk.as_ref());
                Ok((AwsLcEphemeralKx::Secp384r1(Some(sk)), need))
            }
        }
    }

    fn kx_group(ephemeral: &Self::EphemeralKx) -> KexGroup {
        match ephemeral {
            AwsLcEphemeralKx::X25519MlKem768 { .. } => KexGroup::X25519MlKem768,
            AwsLcEphemeralKx::MlKem1024(_) => KexGroup::MlKem1024,
            AwsLcEphemeralKx::X25519(_) => KexGroup::X25519,
            AwsLcEphemeralKx::Secp256r1(_) => KexGroup::Secp256r1,
            AwsLcEphemeralKx::Secp384r1(_) => KexGroup::Secp384r1,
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
        let sys_rng = SystemRandom::new();

        match group {
            KexGroup::X25519MlKem768 => {
                if peer_pub.len() != 1216 {
                    return Err(ProviderError::InvalidInput);
                }

                let ek = EncapsulationKey::new(&kem::ML_KEM_768, &peer_pub[..1184])
                    .map_err(|_| ProviderError::InvalidInput)?;
                let (ct, ml_ss) = ek.encapsulate().map_err(|_| ProviderError::InternalError)?;

                let x_sk = EphemeralPrivateKey::generate(&agreement::X25519, &sys_rng)
                    .map_err(|_| ProviderError::InternalError)?;
                let x_pk = x_sk
                    .compute_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                let x_ss = agreement::agree_ephemeral(
                    x_sk,
                    AgreementPubKey::new(&agreement::X25519, &peer_pub[1184..1216]),
                    ProviderError::InvalidInput,
                    |k| {
                        let mut b = [0u8; 32];
                        b.copy_from_slice(k);
                        Ok(b)
                    },
                )?;

                ct_dst[..1088].copy_from_slice(ct.as_ref());
                ct_dst[1088..1120].copy_from_slice(x_pk.as_ref());
                ss_dst[..32].copy_from_slice(ml_ss.as_ref());
                ss_dst[32..64].copy_from_slice(&x_ss);
                Ok((ct_len, ss_len))
            }
            KexGroup::MlKem1024 => {
                let ek = EncapsulationKey::new(&kem::ML_KEM_1024, peer_pub)
                    .map_err(|_| ProviderError::InvalidInput)?;
                let (ct, ss) = ek.encapsulate().map_err(|_| ProviderError::InternalError)?;
                ct_dst.copy_from_slice(ct.as_ref());
                ss_dst.copy_from_slice(ss.as_ref());
                Ok((ct_len, ss_len))
            }
            KexGroup::X25519 => {
                let sk = EphemeralPrivateKey::generate(&agreement::X25519, &sys_rng)
                    .map_err(|_| ProviderError::InternalError)?;
                let pk = sk
                    .compute_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                agreement::agree_ephemeral(
                    sk,
                    AgreementPubKey::new(&agreement::X25519, peer_pub),
                    ProviderError::InvalidInput,
                    |k| {
                        ss_dst.copy_from_slice(k);
                        Ok(())
                    },
                )?;

                ct_dst.copy_from_slice(pk.as_ref());
                Ok((ct_len, ss_len))
            }
            KexGroup::Secp256r1 => {
                let sk = EphemeralPrivateKey::generate(&agreement::ECDH_P256, &sys_rng)
                    .map_err(|_| ProviderError::InternalError)?;
                let pk = sk
                    .compute_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                agreement::agree_ephemeral(
                    sk,
                    AgreementPubKey::new(&agreement::ECDH_P256, peer_pub),
                    ProviderError::InvalidInput,
                    |k| {
                        ss_dst.copy_from_slice(k);
                        Ok(())
                    },
                )?;

                ct_dst.copy_from_slice(pk.as_ref());
                Ok((ct_len, ss_len))
            }
            KexGroup::Secp384r1 => {
                let sk = EphemeralPrivateKey::generate(&agreement::ECDH_P384, &sys_rng)
                    .map_err(|_| ProviderError::InternalError)?;
                let pk = sk
                    .compute_public_key()
                    .map_err(|_| ProviderError::InternalError)?;
                agreement::agree_ephemeral(
                    sk,
                    AgreementPubKey::new(&agreement::ECDH_P384, peer_pub),
                    ProviderError::InvalidInput,
                    |k| {
                        ss_dst.copy_from_slice(k);
                        Ok(())
                    },
                )?;

                ct_dst.copy_from_slice(pk.as_ref());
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
            AwsLcEphemeralKx::X25519MlKem768 { mlkem, x25519 } => {
                if peer_ct.len() != 1120 {
                    return Err(ProviderError::InvalidInput);
                }

                let dk = mlkem.ok_or(ProviderError::InternalError)?;
                let x_sk = x25519.ok_or(ProviderError::InternalError)?;
                let ml_ss = dk
                    .decapsulate(Ciphertext::from(&peer_ct[..1088]))
                    .map_err(|_| ProviderError::InvalidInput)?;

                let x_ss = agreement::agree_ephemeral(
                    x_sk,
                    AgreementPubKey::new(&agreement::X25519, &peer_ct[1088..1120]),
                    ProviderError::InvalidInput,
                    |k| {
                        let mut b = [0u8; 32];
                        b.copy_from_slice(k);
                        Ok(b)
                    },
                )?;

                ss_dst[..32].copy_from_slice(ml_ss.as_ref());
                ss_dst[32..64].copy_from_slice(&x_ss);
                Ok(ss_len)
            }
            AwsLcEphemeralKx::MlKem1024(dk) => {
                let dk = dk.ok_or(ProviderError::InternalError)?;
                let ss = dk
                    .decapsulate(Ciphertext::from(peer_ct))
                    .map_err(|_| ProviderError::InvalidInput)?;
                ss_dst.copy_from_slice(ss.as_ref());
                Ok(ss_len)
            }
            AwsLcEphemeralKx::X25519(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                agreement::agree_ephemeral(
                    sk,
                    AgreementPubKey::new(&agreement::X25519, peer_ct),
                    ProviderError::InvalidInput,
                    |k| {
                        ss_dst.copy_from_slice(k);
                        Ok(())
                    },
                )?;

                Ok(ss_len)
            }
            AwsLcEphemeralKx::Secp256r1(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                agreement::agree_ephemeral(
                    sk,
                    AgreementPubKey::new(&agreement::ECDH_P256, peer_ct),
                    ProviderError::InvalidInput,
                    |k| {
                        ss_dst.copy_from_slice(k);
                        Ok(())
                    },
                )?;

                Ok(ss_len)
            }
            AwsLcEphemeralKx::Secp384r1(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                agreement::agree_ephemeral(
                    sk,
                    AgreementPubKey::new(&agreement::ECDH_P384, peer_ct),
                    ProviderError::InvalidInput,
                    |k| {
                        ss_dst.copy_from_slice(k);
                        Ok(())
                    },
                )?;

                Ok(ss_len)
            }
        }
    }

    fn parse_verifying_key_spki(spki_der: &[u8]) -> Result<Self::VerifyingKey, ProviderError> {
        let (alg_oid, param_raw, key_bytes) = split_spki_der(spki_der)?;
        let kind = if alg_oid == oid::ML_DSA_44 {
            AwsLcKeyKind::MlDsa44
        } else if alg_oid == oid::ML_DSA_65 {
            AwsLcKeyKind::MlDsa65
        } else if alg_oid == oid::ML_DSA_87 {
            AwsLcKeyKind::MlDsa87
        } else if alg_oid == oid::ED25519 {
            AwsLcKeyKind::Ed25519
        } else if alg_oid == oid::RSA_ENCRYPTION {
            AwsLcKeyKind::RsaEncryption
        } else if alg_oid == oid::RSASSA_PSS {
            AwsLcKeyKind::RsaPssOnly
        } else if alg_oid == oid::EC_PUBLIC_KEY {
            let p = param_raw.ok_or(ProviderError::InvalidKey)?;
            let mut pr = carbyne_crypto::asn1::DerReader::new(p);
            let curve = pr.read_oid().map_err(|_| ProviderError::InvalidKey)?;

            if curve == oid::SECP256R1 {
                AwsLcKeyKind::EcdsaP256
            } else if curve == oid::SECP384R1 {
                AwsLcKeyKind::EcdsaP384
            } else {
                return Err(ProviderError::UnsupportedAlgorithm);
            }
        } else {
            return Err(ProviderError::UnsupportedAlgorithm);
        };

        Ok(AwsLcVerifyingKey {
            kind,
            key_bytes: key_bytes.to_vec(),
        })
    }

    fn verify_tls_cert_verify(
        key: &Self::VerifyingKey,
        scheme: TlsVerifyScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), ProviderError> {
        let alg: &dyn signature::VerificationAlgorithm = match (&key.kind, scheme) {
            (AwsLcKeyKind::MlDsa44, TlsVerifyScheme::MlDsa44) => &signature::ML_DSA_44,
            (AwsLcKeyKind::MlDsa65, TlsVerifyScheme::MlDsa65) => &signature::ML_DSA_65,
            (AwsLcKeyKind::MlDsa87, TlsVerifyScheme::MlDsa87) => &signature::ML_DSA_87,
            (AwsLcKeyKind::Ed25519, TlsVerifyScheme::Ed25519) => &signature::ED25519,
            (AwsLcKeyKind::EcdsaP256, TlsVerifyScheme::EcdsaSecp256r1Sha256) => {
                &signature::ECDSA_P256_SHA256_ASN1
            }
            (AwsLcKeyKind::EcdsaP384, TlsVerifyScheme::EcdsaSecp384r1Sha384) => {
                &signature::ECDSA_P384_SHA384_ASN1
            }
            (AwsLcKeyKind::RsaEncryption, TlsVerifyScheme::RsaPssRsaeSha256)
            | (AwsLcKeyKind::RsaPssOnly, TlsVerifyScheme::RsaPssPssSha256) => {
                &signature::RSA_PSS_2048_8192_SHA256
            }
            (AwsLcKeyKind::RsaEncryption, TlsVerifyScheme::RsaPssRsaeSha384)
            | (AwsLcKeyKind::RsaPssOnly, TlsVerifyScheme::RsaPssPssSha384) => {
                &signature::RSA_PSS_2048_8192_SHA384
            }
            (AwsLcKeyKind::RsaEncryption, TlsVerifyScheme::RsaPssRsaeSha512)
            | (AwsLcKeyKind::RsaPssOnly, TlsVerifyScheme::RsaPssPssSha512) => {
                &signature::RSA_PSS_2048_8192_SHA512
            }
            _ => return Err(ProviderError::UnsupportedAlgorithm),
        };

        UnparsedPublicKey::new(alg, &key.key_bytes)
            .verify(content, signature)
            .map_err(|_| ProviderError::BadSignature)
    }

    fn verify_x509_signature(
        key: &Self::VerifyingKey,
        alg: X509VerifyAlg,
        tbs_raw: &[u8],
        signature: &[u8],
    ) -> Result<(), ProviderError> {
        let v_alg: &dyn signature::VerificationAlgorithm = match (&key.kind, alg) {
            (AwsLcKeyKind::MlDsa44, X509VerifyAlg::MlDsa44) => &signature::ML_DSA_44,
            (AwsLcKeyKind::MlDsa65, X509VerifyAlg::MlDsa65) => &signature::ML_DSA_65,
            (AwsLcKeyKind::MlDsa87, X509VerifyAlg::MlDsa87) => &signature::ML_DSA_87,
            (AwsLcKeyKind::Ed25519, X509VerifyAlg::Ed25519) => &signature::ED25519,
            (AwsLcKeyKind::EcdsaP256, X509VerifyAlg::EcdsaSha256) => {
                &signature::ECDSA_P256_SHA256_ASN1
            }
            (AwsLcKeyKind::EcdsaP256, X509VerifyAlg::EcdsaSha384) => {
                &signature::ECDSA_P256_SHA384_ASN1
            }
            (AwsLcKeyKind::EcdsaP384, X509VerifyAlg::EcdsaSha384) => {
                &signature::ECDSA_P384_SHA384_ASN1
            }
            (AwsLcKeyKind::RsaEncryption, X509VerifyAlg::RsaPkcs1(ProviderRsaHash::Sha256)) => {
                &signature::RSA_PKCS1_2048_8192_SHA256
            }
            (AwsLcKeyKind::RsaEncryption, X509VerifyAlg::RsaPkcs1(ProviderRsaHash::Sha384)) => {
                &signature::RSA_PKCS1_2048_8192_SHA384
            }
            (AwsLcKeyKind::RsaEncryption, X509VerifyAlg::RsaPkcs1(ProviderRsaHash::Sha512)) => {
                &signature::RSA_PKCS1_2048_8192_SHA512
            }
            (
                AwsLcKeyKind::RsaEncryption | AwsLcKeyKind::RsaPssOnly,
                X509VerifyAlg::RsaPss {
                    hash: ProviderRsaHash::Sha256,
                    ..
                },
            ) => &signature::RSA_PSS_2048_8192_SHA256,
            (
                AwsLcKeyKind::RsaEncryption | AwsLcKeyKind::RsaPssOnly,
                X509VerifyAlg::RsaPss {
                    hash: ProviderRsaHash::Sha384,
                    ..
                },
            ) => &signature::RSA_PSS_2048_8192_SHA384,
            (
                AwsLcKeyKind::RsaEncryption | AwsLcKeyKind::RsaPssOnly,
                X509VerifyAlg::RsaPss {
                    hash: ProviderRsaHash::Sha512,
                    ..
                },
            ) => &signature::RSA_PSS_2048_8192_SHA512,
            _ => return Err(ProviderError::UnsupportedAlgorithm),
        };

        UnparsedPublicKey::new(v_alg, &key.key_bytes)
            .verify(tbs_raw, signature)
            .map_err(|_| ProviderError::BadSignature)
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let k = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tag = hmac::sign(&k, data);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
        let k = hmac::Key::new(hmac::HMAC_SHA384, key);
        let tag = hmac::sign(&k, data);
        let mut out = [0u8; 48];
        out.copy_from_slice(tag.as_ref());
        out
    }

    fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
        let s = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
        let prk = s.extract(ikm);
        let mut out = [0u8; 32];
        // Note: `aws-lc-rs::hkdf::Prk` does not expose raw PRK bytes; HMAC-SHA-256(salt, ikm)
        // is RFC 5869 §2.2 HKDF-Extract using AWS-LC's FIPS HMAC.
        let _ = prk;

        let effective_salt = if salt.is_empty() {
            &[0u8; 32][..]
        } else {
            salt
        };

        out.copy_from_slice(&Self::hmac_sha256(effective_salt, ikm));
        out
    }

    fn hkdf_extract_sha384(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
        let effective_salt = if salt.is_empty() {
            &[0u8; 48][..]
        } else {
            salt
        };

        Self::hmac_sha384(effective_salt, ikm)
    }

    fn hkdf_expand_sha256(
        prk: &[u8; 32],
        info_parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk);
        let okm = prk
            .expand(info_parts, RawLen(out.len()))
            .map_err(|_| ProviderError::InvalidInput)?;
        okm.fill(out).map_err(|_| ProviderError::InvalidInput)
    }

    fn hkdf_expand_sha384(
        prk: &[u8; 48],
        info_parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA384, prk);
        let okm = prk
            .expand(info_parts, RawLen(out.len()))
            .map_err(|_| ProviderError::InvalidInput)?;
        okm.fill(out).map_err(|_| ProviderError::InvalidInput)
    }
}

// ---------------------------------------------------------------------------
// Signer
// ---------------------------------------------------------------------------

/// `aws-lc-rs`-backed [`TlsSigner`] supporting `Ed25519`, `ECDSA-P256`, `ECDSA-P384`,
/// and `ML-DSA-44/65/87`.
pub enum AwsLcSigner {
    Ed25519(Ed25519KeyPair),
    EcdsaP256(EcdsaKeyPair),
    EcdsaP384(EcdsaKeyPair),
    MlDsa44(PqdsaKeyPair),
    MlDsa65(PqdsaKeyPair),
    MlDsa87(PqdsaKeyPair),
}

impl fmt::Debug for AwsLcSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(_) => f.write_str("AwsLcSigner::Ed25519([REDACTED])"),
            Self::EcdsaP256(_) => f.write_str("AwsLcSigner::EcdsaP256([REDACTED])"),
            Self::EcdsaP384(_) => f.write_str("AwsLcSigner::EcdsaP384([REDACTED])"),
            Self::MlDsa44(_) => f.write_str("AwsLcSigner::MlDsa44([REDACTED])"),
            Self::MlDsa65(_) => f.write_str("AwsLcSigner::MlDsa65([REDACTED])"),
            Self::MlDsa87(_) => f.write_str("AwsLcSigner::MlDsa87([REDACTED])"),
        }
    }
}

impl AwsLcSigner {
    pub fn from_ed25519_pkcs8(der: &[u8]) -> Result<Self, ProviderError> {
        Ed25519KeyPair::from_pkcs8(der)
            .map(Self::Ed25519)
            .map_err(|_| ProviderError::InvalidKey)
    }

    pub fn from_p256_pkcs8(der: &[u8]) -> Result<Self, ProviderError> {
        EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der)
            .map(Self::EcdsaP256)
            .map_err(|_| ProviderError::InvalidKey)
    }

    pub fn from_p384_pkcs8(der: &[u8]) -> Result<Self, ProviderError> {
        EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, der)
            .map(Self::EcdsaP384)
            .map_err(|_| ProviderError::InvalidKey)
    }

    pub fn from_mldsa65_pkcs8(der: &[u8]) -> Result<Self, ProviderError> {
        PqdsaKeyPair::from_pkcs8(&signature::ML_DSA_65_SIGNING, der)
            .map(Self::MlDsa65)
            .map_err(|_| ProviderError::InvalidKey)
    }

    pub fn generate_mldsa65() -> Result<Self, ProviderError> {
        PqdsaKeyPair::generate(&signature::ML_DSA_65_SIGNING)
            .map(Self::MlDsa65)
            .map_err(|_| ProviderError::InternalError)
    }
}

impl TlsSigner for AwsLcSigner {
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
        match self {
            Self::Ed25519(kp) => write_spki_no_params(out, oid::ED25519, kp.public_key().as_ref()),
            Self::EcdsaP256(kp) => write_spki_oid_param(
                out,
                oid::EC_PUBLIC_KEY,
                oid::SECP256R1,
                kp.public_key().as_ref(),
            ),
            Self::EcdsaP384(kp) => write_spki_oid_param(
                out,
                oid::EC_PUBLIC_KEY,
                oid::SECP384R1,
                kp.public_key().as_ref(),
            ),
            Self::MlDsa44(kp) => {
                write_spki_no_params(out, oid::ML_DSA_44, kp.public_key().as_ref())
            }
            Self::MlDsa65(kp) => {
                write_spki_no_params(out, oid::ML_DSA_65, kp.public_key().as_ref())
            }
            Self::MlDsa87(kp) => {
                write_spki_no_params(out, oid::ML_DSA_87, kp.public_key().as_ref())
            }
        }
        .map_err(|_| ProviderError::BufferTooSmall)
    }

    fn sign_into(
        &self,
        _rng: &mut SecureRng,
        msg: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<usize, ProviderError> {
        let sys_rng = SystemRandom::new();
        let start = out.len();
        match self {
            Self::Ed25519(kp) => {
                let sig = kp.sign(msg);
                out.put_slice(sig.as_ref())
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
            Self::EcdsaP256(kp) | Self::EcdsaP384(kp) => {
                let sig = kp
                    .sign(&sys_rng, msg)
                    .map_err(|_| ProviderError::InternalError)?;
                out.put_slice(sig.as_ref())
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
            Self::MlDsa44(kp) | Self::MlDsa65(kp) | Self::MlDsa87(kp) => {
                let mut sig_buf = vec![0u8; kp.algorithm().signature_len()];
                let n = kp
                    .sign(msg, &mut sig_buf)
                    .map_err(|_| ProviderError::InternalError)?;
                out.put_slice(&sig_buf[..n])
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
        }

        Ok(out.len().saturating_sub(start))
    }
}
