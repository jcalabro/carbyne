//! RustCrypto + dalek [`CryptoProvider`] and [`TlsSigner`] implementation.
//!
//! Uses `aes-gcm`, `chacha20poly1305`, `sha2`, `hmac`, `hkdf`, `p256`, `p384`,
//! `ed25519-dalek`, `x25519-dalek`, `ml-kem`, `ml-dsa`, and `rsa`.
//! Honors the caller-supplied [`carbyne_rand::SecureRng`] (`IS_DETERMINISTIC = true`).

use core::fmt;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use carbyne_bytes::ByteBuf;
use carbyne_crypto::asn1::{oid, write_spki_no_params, write_spki_oid_param};
use carbyne_crypto::provider::{
    AeadCipher, CryptoProvider, KexGroup, ProviderError, ProviderRsaHash, StreamingHash, TlsSigner,
    TlsVerifyScheme, X509VerifyAlg,
};
use carbyne_crypto::secret::Zeroize;
use carbyne_rand::SecureRng;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::{
    KeyExport as _, Keypair as _, MlDsa44, MlDsa65, MlDsa87, Signer as MlDsaSigner,
    Verifier as MlDsaVerifier,
};
use ml_kem::{Decapsulate as _, MlKem768, MlKem1024};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::VerifyingKey as RsaPkcs1Vk;
use rsa::pss::VerifyingKey as RsaPssVk;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use signature::Verifier as _;

use crate::split_spki_der;

// ---------------------------------------------------------------------------
// Rng adapters for `rand_core` 0.6 and 0.9
// ---------------------------------------------------------------------------

struct Rng06<'a>(&'a mut SecureRng);

impl rand_core::RngCore for Rng06<'_> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for Rng06<'_> {}

// ---------------------------------------------------------------------------
// Streaming Hashes
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct RcSha256(Sha256);

impl StreamingHash<32> for RcSha256 {
    fn new() -> Self {
        Self(Sha256::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

#[derive(Clone, Debug)]
pub struct RcSha384(Sha384);

impl StreamingHash<48> for RcSha384 {
    fn new() -> Self {
        Self(Sha384::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 48] {
        self.0.finalize().into()
    }
}

// ---------------------------------------------------------------------------
// AEAD Ciphers
// ---------------------------------------------------------------------------

macro_rules! impl_rc_aead {
    ($name:ident, $inner:ty, $key_len:literal) => {
        pub struct $name(Option<$inner>);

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
                Self(Some(<$inner as KeyInit>::new(key.into())))
            }

            fn encrypt_in_place_detached(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<[u8; 16], ProviderError> {
                let cipher = self.0.as_ref().ok_or(ProviderError::InvalidKey)?;
                let tag = cipher
                    .encrypt_in_place_detached(nonce.into(), aad, buffer)
                    .map_err(|_| ProviderError::InternalError)?;
                Ok(tag.into())
            }

            fn decrypt_in_place_detached(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                buffer: &mut [u8],
                tag: &[u8; 16],
            ) -> Result<(), ProviderError> {
                let cipher = self.0.as_ref().ok_or(ProviderError::InvalidKey)?;
                cipher
                    .decrypt_in_place_detached(nonce.into(), aad, buffer, tag.into())
                    .map_err(|_| ProviderError::AuthenticationFailed)
            }
        }
    };
}

impl_rc_aead!(RcAes128Gcm, Aes128Gcm, 16);
impl_rc_aead!(RcAes256Gcm, Aes256Gcm, 32);
impl_rc_aead!(RcChaCha20Poly1305, ChaCha20Poly1305, 32);

// ---------------------------------------------------------------------------
// Ephemeral Key Exchange
// ---------------------------------------------------------------------------

pub enum RcEphemeralKx {
    X25519MlKem768 {
        mlkem: Option<Box<ml_kem::DecapsulationKey<MlKem768>>>,
        x25519: Option<x25519_dalek::StaticSecret>,
    },

    MlKem1024(Option<Box<ml_kem::DecapsulationKey<MlKem1024>>>),
    X25519(Option<x25519_dalek::StaticSecret>),
    Secp256r1(Option<p256::ecdh::EphemeralSecret>),
    Secp384r1(Option<p384::ecdh::EphemeralSecret>),
}

impl Zeroize for RcEphemeralKx {
    fn zeroize(&mut self) {
        match self {
            Self::X25519MlKem768 { mlkem, x25519 } => {
                *mlkem = None;
                *x25519 = None;
            }
            Self::MlKem1024(k) => *k = None,
            Self::X25519(k) => *k = None,
            Self::Secp256r1(k) => *k = None,
            Self::Secp384r1(k) => *k = None,
        }
    }
}

// ---------------------------------------------------------------------------
// Verifying Key
// ---------------------------------------------------------------------------

pub enum RcVerifyingKey {
    MlDsa44(Box<ml_dsa::VerifyingKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::VerifyingKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::VerifyingKey<MlDsa87>>),
    Ed25519(ed25519_dalek::VerifyingKey),
    EcdsaP256(p256::ecdsa::VerifyingKey),
    EcdsaP384(p384::ecdsa::VerifyingKey),

    Rsa {
        key: rsa::RsaPublicKey,
        pss_only: bool,
    },
}

impl fmt::Debug for RcVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlDsa44(_) => f.write_str("RcVerifyingKey::MlDsa44"),
            Self::MlDsa65(_) => f.write_str("RcVerifyingKey::MlDsa65"),
            Self::MlDsa87(_) => f.write_str("RcVerifyingKey::MlDsa87"),
            Self::Ed25519(_) => f.write_str("RcVerifyingKey::Ed25519"),
            Self::EcdsaP256(_) => f.write_str("RcVerifyingKey::EcdsaP256"),
            Self::EcdsaP384(_) => f.write_str("RcVerifyingKey::EcdsaP384"),
            Self::Rsa { .. } => f.write_str("RcVerifyingKey::Rsa"),
        }
    }
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

/// RustCrypto + dalek [`CryptoProvider`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCryptoProvider;

impl CryptoProvider for RustCryptoProvider {
    const IS_DETERMINISTIC: bool = true;

    type Sha256 = RcSha256;
    type Sha384 = RcSha384;

    type Aes128Gcm = RcAes128Gcm;
    type Aes256Gcm = RcAes256Gcm;
    type ChaCha20Poly1305 = RcChaCha20Poly1305;

    type EphemeralKx = RcEphemeralKx;
    type VerifyingKey = RcVerifyingKey;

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
                let mut ml_seed = [0u8; 64];
                rng.fill_bytes(&mut ml_seed);
                let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(ml_seed.into());
                ml_seed.zeroize();
                let ek = dk.encapsulation_key();
                let mut x_seed = [0u8; 32];
                rng.fill_bytes(&mut x_seed);
                let x_sk = x25519_dalek::StaticSecret::from(x_seed);
                x_seed.zeroize();
                let x_pk = x25519_dalek::PublicKey::from(&x_sk);

                dst[..1184].copy_from_slice(&ek.to_bytes());
                dst[1184..1216].copy_from_slice(x_pk.as_bytes());
                Ok((
                    RcEphemeralKx::X25519MlKem768 {
                        mlkem: Some(Box::new(dk)),
                        x25519: Some(x_sk),
                    },
                    need,
                ))
            }
            KexGroup::MlKem1024 => {
                let mut ml_seed = [0u8; 64];
                rng.fill_bytes(&mut ml_seed);
                let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(ml_seed.into());
                ml_seed.zeroize();
                dst.copy_from_slice(&dk.encapsulation_key().to_bytes());
                Ok((RcEphemeralKx::MlKem1024(Some(Box::new(dk))), need))
            }
            KexGroup::X25519 => {
                let mut x_seed = [0u8; 32];
                rng.fill_bytes(&mut x_seed);
                let x_sk = x25519_dalek::StaticSecret::from(x_seed);
                x_seed.zeroize();
                let x_pk = x25519_dalek::PublicKey::from(&x_sk);
                dst.copy_from_slice(x_pk.as_bytes());
                Ok((RcEphemeralKx::X25519(Some(x_sk)), need))
            }
            KexGroup::Secp256r1 => {
                let sk = p256::ecdh::EphemeralSecret::random(&mut Rng06(rng));
                let pk = p256::EncodedPoint::from(sk.public_key());
                dst.copy_from_slice(pk.as_bytes());
                Ok((RcEphemeralKx::Secp256r1(Some(sk)), need))
            }
            KexGroup::Secp384r1 => {
                let sk = p384::ecdh::EphemeralSecret::random(&mut Rng06(rng));
                let pk = p384::EncodedPoint::from(sk.public_key());
                dst.copy_from_slice(pk.as_bytes());
                Ok((RcEphemeralKx::Secp384r1(Some(sk)), need))
            }
        }
    }

    fn kx_group(ephemeral: &Self::EphemeralKx) -> KexGroup {
        match ephemeral {
            RcEphemeralKx::X25519MlKem768 { .. } => KexGroup::X25519MlKem768,
            RcEphemeralKx::MlKem1024(_) => KexGroup::MlKem1024,
            RcEphemeralKx::X25519(_) => KexGroup::X25519,
            RcEphemeralKx::Secp256r1(_) => KexGroup::Secp256r1,
            RcEphemeralKx::Secp384r1(_) => KexGroup::Secp384r1,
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
                if peer_pub.len() != 1216 {
                    return Err(ProviderError::InvalidInput);
                }

                let ek = ml_kem::EncapsulationKey::<MlKem768>::new(
                    peer_pub[..1184]
                        .try_into()
                        .map_err(|_| ProviderError::InvalidInput)?,
                )
                .map_err(|_| ProviderError::InvalidInput)?;
                let mut m = [0u8; 32];
                rng.fill_bytes(&mut m);
                let (ct, ml_ss) = ek.encapsulate_deterministic(&m.into());
                m.zeroize();

                let peer_x: [u8; 32] = peer_pub[1184..1216]
                    .try_into()
                    .map_err(|_| ProviderError::InvalidInput)?;
                let mut x_seed = [0u8; 32];
                rng.fill_bytes(&mut x_seed);
                let x_sk = x25519_dalek::StaticSecret::from(x_seed);
                x_seed.zeroize();
                let x_pk = x25519_dalek::PublicKey::from(&x_sk);
                let x_ss = x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
                if !x_ss.was_contributory() {
                    return Err(ProviderError::InvalidInput);
                }

                ct_dst[..1088].copy_from_slice(&ct);
                ct_dst[1088..1120].copy_from_slice(x_pk.as_bytes());
                ss_dst[..32].copy_from_slice(&ml_ss);
                ss_dst[32..64].copy_from_slice(x_ss.as_bytes());
                Ok((ct_len, ss_len))
            }
            KexGroup::MlKem1024 => {
                let ek = ml_kem::EncapsulationKey::<MlKem1024>::new(
                    peer_pub
                        .try_into()
                        .map_err(|_| ProviderError::InvalidInput)?,
                )
                .map_err(|_| ProviderError::InvalidInput)?;
                let mut m = [0u8; 32];
                rng.fill_bytes(&mut m);
                let (ct, ss) = ek.encapsulate_deterministic(&m.into());
                m.zeroize();
                ct_dst.copy_from_slice(&ct);
                ss_dst.copy_from_slice(&ss);
                Ok((ct_len, ss_len))
            }
            KexGroup::X25519 => {
                let peer_x: [u8; 32] = peer_pub
                    .try_into()
                    .map_err(|_| ProviderError::InvalidInput)?;
                let mut x_seed = [0u8; 32];
                rng.fill_bytes(&mut x_seed);
                let x_sk = x25519_dalek::StaticSecret::from(x_seed);
                x_seed.zeroize();
                let x_pk = x25519_dalek::PublicKey::from(&x_sk);
                let x_ss = x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
                if !x_ss.was_contributory() {
                    return Err(ProviderError::InvalidInput);
                }

                ct_dst.copy_from_slice(x_pk.as_bytes());
                ss_dst.copy_from_slice(x_ss.as_bytes());
                Ok((ct_len, ss_len))
            }
            KexGroup::Secp256r1 => {
                let peer = p256::PublicKey::from_sec1_bytes(peer_pub)
                    .map_err(|_| ProviderError::InvalidInput)?;
                let sk = p256::ecdh::EphemeralSecret::random(&mut Rng06(rng));
                let pk = p256::EncodedPoint::from(sk.public_key());
                let ss = sk.diffie_hellman(&peer);
                ct_dst.copy_from_slice(pk.as_bytes());
                ss_dst.copy_from_slice(ss.raw_secret_bytes());
                Ok((ct_len, ss_len))
            }
            KexGroup::Secp384r1 => {
                let peer = p384::PublicKey::from_sec1_bytes(peer_pub)
                    .map_err(|_| ProviderError::InvalidInput)?;
                let sk = p384::ecdh::EphemeralSecret::random(&mut Rng06(rng));
                let pk = p384::EncodedPoint::from(sk.public_key());
                let ss = sk.diffie_hellman(&peer);
                ct_dst.copy_from_slice(pk.as_bytes());
                ss_dst.copy_from_slice(ss.raw_secret_bytes());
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
            RcEphemeralKx::X25519MlKem768 { mlkem, x25519 } => {
                if peer_ct.len() != 1120 {
                    return Err(ProviderError::InvalidInput);
                }

                let dk = mlkem.ok_or(ProviderError::InternalError)?;
                let x_sk = x25519.ok_or(ProviderError::InternalError)?;
                let ml_ct = peer_ct[..1088]
                    .try_into()
                    .map_err(|_| ProviderError::InvalidInput)?;
                let ml_ss = dk.decapsulate(ml_ct);
                let peer_x: [u8; 32] = peer_ct[1088..1120]
                    .try_into()
                    .map_err(|_| ProviderError::InvalidInput)?;
                let x_ss = x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
                if !x_ss.was_contributory() {
                    return Err(ProviderError::InvalidInput);
                }

                ss_dst[..32].copy_from_slice(&ml_ss);
                ss_dst[32..64].copy_from_slice(x_ss.as_bytes());
                Ok(ss_len)
            }
            RcEphemeralKx::MlKem1024(dk) => {
                let dk = dk.ok_or(ProviderError::InternalError)?;
                let ct = peer_ct
                    .try_into()
                    .map_err(|_| ProviderError::InvalidInput)?;
                let ss = dk.decapsulate(ct);
                ss_dst.copy_from_slice(&ss);
                Ok(ss_len)
            }
            RcEphemeralKx::X25519(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer_x: [u8; 32] = peer_ct
                    .try_into()
                    .map_err(|_| ProviderError::InvalidInput)?;
                let ss = sk.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
                if !ss.was_contributory() {
                    return Err(ProviderError::InvalidInput);
                }

                ss_dst.copy_from_slice(ss.as_bytes());
                Ok(ss_len)
            }
            RcEphemeralKx::Secp256r1(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer = p256::PublicKey::from_sec1_bytes(peer_ct)
                    .map_err(|_| ProviderError::InvalidInput)?;
                let ss = sk.diffie_hellman(&peer);
                ss_dst.copy_from_slice(ss.raw_secret_bytes());
                Ok(ss_len)
            }
            RcEphemeralKx::Secp384r1(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer = p384::PublicKey::from_sec1_bytes(peer_ct)
                    .map_err(|_| ProviderError::InvalidInput)?;
                let ss = sk.diffie_hellman(&peer);
                ss_dst.copy_from_slice(ss.raw_secret_bytes());
                Ok(ss_len)
            }
        }
    }

    fn parse_verifying_key_spki(spki_der: &[u8]) -> Result<Self::VerifyingKey, ProviderError> {
        let (alg_oid, param_raw, key_bytes) = split_spki_der(spki_der)?;
        if alg_oid == oid::ML_DSA_44 {
            let enc = key_bytes
                .try_into()
                .map_err(|_| ProviderError::InvalidKey)?;
            Ok(RcVerifyingKey::MlDsa44(Box::new(ml_dsa::VerifyingKey::<
                MlDsa44,
            >::decode(enc))))
        } else if alg_oid == oid::ML_DSA_65 {
            let enc = key_bytes
                .try_into()
                .map_err(|_| ProviderError::InvalidKey)?;
            Ok(RcVerifyingKey::MlDsa65(Box::new(ml_dsa::VerifyingKey::<
                MlDsa65,
            >::decode(enc))))
        } else if alg_oid == oid::ML_DSA_87 {
            let enc = key_bytes
                .try_into()
                .map_err(|_| ProviderError::InvalidKey)?;
            Ok(RcVerifyingKey::MlDsa87(Box::new(ml_dsa::VerifyingKey::<
                MlDsa87,
            >::decode(enc))))
        } else if alg_oid == oid::ED25519 {
            let arr: &[u8; 32] = key_bytes
                .try_into()
                .map_err(|_| ProviderError::InvalidKey)?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(arr)
                .map_err(|_| ProviderError::InvalidKey)?;
            Ok(RcVerifyingKey::Ed25519(vk))
        } else if alg_oid == oid::RSA_ENCRYPTION || alg_oid == oid::RSASSA_PSS {
            let key = rsa::RsaPublicKey::from_pkcs1_der(key_bytes)
                .map_err(|_| ProviderError::InvalidKey)?;
            Ok(RcVerifyingKey::Rsa {
                key,
                pss_only: alg_oid == oid::RSASSA_PSS,
            })
        } else if alg_oid == oid::EC_PUBLIC_KEY {
            let p = param_raw.ok_or(ProviderError::InvalidKey)?;
            let mut pr = carbyne_crypto::asn1::DerReader::new(p);
            let curve = pr.read_oid().map_err(|_| ProviderError::InvalidKey)?;

            if curve == oid::SECP256R1 {
                let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
                    .map_err(|_| ProviderError::InvalidKey)?;
                Ok(RcVerifyingKey::EcdsaP256(vk))
            } else if curve == oid::SECP384R1 {
                let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
                    .map_err(|_| ProviderError::InvalidKey)?;
                Ok(RcVerifyingKey::EcdsaP384(vk))
            } else {
                Err(ProviderError::UnsupportedAlgorithm)
            }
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
            (RcVerifyingKey::MlDsa44(vk), TlsVerifyScheme::MlDsa44) => {
                let enc = signature
                    .try_into()
                    .map_err(|_| ProviderError::BadSignature)?;
                let sig =
                    ml_dsa::Signature::<MlDsa44>::decode(enc).ok_or(ProviderError::BadSignature)?;
                MlDsaVerifier::verify(vk.as_ref(), content, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::MlDsa65(vk), TlsVerifyScheme::MlDsa65) => {
                let enc = signature
                    .try_into()
                    .map_err(|_| ProviderError::BadSignature)?;
                let sig =
                    ml_dsa::Signature::<MlDsa65>::decode(enc).ok_or(ProviderError::BadSignature)?;
                MlDsaVerifier::verify(vk.as_ref(), content, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::MlDsa87(vk), TlsVerifyScheme::MlDsa87) => {
                let enc = signature
                    .try_into()
                    .map_err(|_| ProviderError::BadSignature)?;
                let sig =
                    ml_dsa::Signature::<MlDsa87>::decode(enc).ok_or(ProviderError::BadSignature)?;
                MlDsaVerifier::verify(vk.as_ref(), content, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::Ed25519(vk), TlsVerifyScheme::Ed25519) => {
                let sig = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                vk.verify_strict(content, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::EcdsaP256(vk), TlsVerifyScheme::EcdsaSecp256r1Sha256) => {
                let sig = p256::ecdsa::DerSignature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                vk.verify(content, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::EcdsaP384(vk), TlsVerifyScheme::EcdsaSecp384r1Sha384) => {
                let sig = p384::ecdsa::DerSignature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                vk.verify(content, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (
                RcVerifyingKey::Rsa {
                    key,
                    pss_only: false,
                },
                TlsVerifyScheme::RsaPssRsaeSha256,
            )
            | (
                RcVerifyingKey::Rsa {
                    key,
                    pss_only: true,
                },
                TlsVerifyScheme::RsaPssPssSha256,
            ) => {
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                RsaPssVk::<Sha256>::new(key.clone())
                    .verify(content, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (
                RcVerifyingKey::Rsa {
                    key,
                    pss_only: false,
                },
                TlsVerifyScheme::RsaPssRsaeSha384,
            )
            | (
                RcVerifyingKey::Rsa {
                    key,
                    pss_only: true,
                },
                TlsVerifyScheme::RsaPssPssSha384,
            ) => {
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                RsaPssVk::<Sha384>::new(key.clone())
                    .verify(content, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (
                RcVerifyingKey::Rsa {
                    key,
                    pss_only: false,
                },
                TlsVerifyScheme::RsaPssRsaeSha512,
            )
            | (
                RcVerifyingKey::Rsa {
                    key,
                    pss_only: true,
                },
                TlsVerifyScheme::RsaPssPssSha512,
            ) => {
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                RsaPssVk::<Sha512>::new(key.clone())
                    .verify(content, &sig)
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
            (RcVerifyingKey::MlDsa44(vk), X509VerifyAlg::MlDsa44) => {
                let enc = signature
                    .try_into()
                    .map_err(|_| ProviderError::BadSignature)?;
                let sig =
                    ml_dsa::Signature::<MlDsa44>::decode(enc).ok_or(ProviderError::BadSignature)?;
                MlDsaVerifier::verify(vk.as_ref(), tbs_raw, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::MlDsa65(vk), X509VerifyAlg::MlDsa65) => {
                let enc = signature
                    .try_into()
                    .map_err(|_| ProviderError::BadSignature)?;
                let sig =
                    ml_dsa::Signature::<MlDsa65>::decode(enc).ok_or(ProviderError::BadSignature)?;
                MlDsaVerifier::verify(vk.as_ref(), tbs_raw, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::MlDsa87(vk), X509VerifyAlg::MlDsa87) => {
                let enc = signature
                    .try_into()
                    .map_err(|_| ProviderError::BadSignature)?;
                let sig =
                    ml_dsa::Signature::<MlDsa87>::decode(enc).ok_or(ProviderError::BadSignature)?;
                MlDsaVerifier::verify(vk.as_ref(), tbs_raw, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::Ed25519(vk), X509VerifyAlg::Ed25519) => {
                let sig = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                vk.verify_strict(tbs_raw, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::EcdsaP256(vk), X509VerifyAlg::EcdsaSha256) => {
                let sig = p256::ecdsa::DerSignature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                vk.verify(tbs_raw, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (RcVerifyingKey::EcdsaP384(vk), X509VerifyAlg::EcdsaSha384) => {
                let sig = p384::ecdsa::DerSignature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                vk.verify(tbs_raw, &sig)
                    .map_err(|_| ProviderError::BadSignature)
            }
            (
                RcVerifyingKey::Rsa {
                    key,
                    pss_only: false,
                },
                X509VerifyAlg::RsaPkcs1(hash),
            ) => {
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                match hash {
                    ProviderRsaHash::Sha256 => RsaPkcs1Vk::<Sha256>::new(key.clone())
                        .verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature),
                    ProviderRsaHash::Sha384 => RsaPkcs1Vk::<Sha384>::new(key.clone())
                        .verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature),
                    ProviderRsaHash::Sha512 => RsaPkcs1Vk::<Sha512>::new(key.clone())
                        .verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature),
                }
            }
            (RcVerifyingKey::Rsa { key, .. }, X509VerifyAlg::RsaPss { hash, .. }) => {
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|_| ProviderError::BadSignature)?;
                match hash {
                    ProviderRsaHash::Sha256 => RsaPssVk::<Sha256>::new(key.clone())
                        .verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature),
                    ProviderRsaHash::Sha384 => RsaPssVk::<Sha384>::new(key.clone())
                        .verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature),
                    ProviderRsaHash::Sha512 => RsaPssVk::<Sha512>::new(key.clone())
                        .verify(tbs_raw, &sig)
                        .map_err(|_| ProviderError::BadSignature),
                }
            }
            _ => Err(ProviderError::UnsupportedAlgorithm),
        }
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key");
        mac.update(data);
        mac.finalize().into_bytes().into()
    }

    fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("HMAC key");
        mac.update(data);
        mac.finalize().into_bytes().into()
    }

    fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        prk.into()
    }

    fn hkdf_extract_sha384(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        prk.into()
    }

    fn hkdf_expand_sha256(
        prk: &[u8; 32],
        info_parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| ProviderError::InvalidInput)?;
        hkdf.expand_multi_info(info_parts, out)
            .map_err(|_| ProviderError::InvalidInput)
    }

    fn hkdf_expand_sha384(
        prk: &[u8; 48],
        info_parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        let hkdf = Hkdf::<Sha384>::from_prk(prk).map_err(|_| ProviderError::InvalidInput)?;
        hkdf.expand_multi_info(info_parts, out)
            .map_err(|_| ProviderError::InvalidInput)
    }
}

// ---------------------------------------------------------------------------
// Signer
// ---------------------------------------------------------------------------

/// RustCrypto + dalek [`TlsSigner`].
pub enum RustCryptoSigner {
    Ed25519(ed25519_dalek::SigningKey),
    EcdsaP256(p256::ecdsa::SigningKey),
    EcdsaP384(p384::ecdsa::SigningKey),
    MlDsa44(Box<ml_dsa::SigningKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>),
}

impl fmt::Debug for RustCryptoSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(_) => f.write_str("RustCryptoSigner::Ed25519([REDACTED])"),
            Self::EcdsaP256(_) => f.write_str("RustCryptoSigner::EcdsaP256([REDACTED])"),
            Self::EcdsaP384(_) => f.write_str("RustCryptoSigner::EcdsaP384([REDACTED])"),
            Self::MlDsa44(_) => f.write_str("RustCryptoSigner::MlDsa44([REDACTED])"),
            Self::MlDsa65(_) => f.write_str("RustCryptoSigner::MlDsa65([REDACTED])"),
            Self::MlDsa87(_) => f.write_str("RustCryptoSigner::MlDsa87([REDACTED])"),
        }
    }
}

impl RustCryptoSigner {
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    pub fn from_mldsa65_seed(seed: [u8; 32]) -> Self {
        Self::MlDsa65(Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(
            &seed.into(),
        )))
    }
}

impl TlsSigner for RustCryptoSigner {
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
            Self::Ed25519(sk) => {
                write_spki_no_params(out, oid::ED25519, sk.verifying_key().as_bytes())
            }
            Self::EcdsaP256(sk) => {
                let ep = sk.verifying_key().to_encoded_point(false);
                write_spki_oid_param(out, oid::EC_PUBLIC_KEY, oid::SECP256R1, ep.as_bytes())
            }
            Self::EcdsaP384(sk) => {
                let ep = sk.verifying_key().to_encoded_point(false);
                write_spki_oid_param(out, oid::EC_PUBLIC_KEY, oid::SECP384R1, ep.as_bytes())
            }
            Self::MlDsa44(kp) => {
                write_spki_no_params(out, oid::ML_DSA_44, &kp.verifying_key().encode())
            }
            Self::MlDsa65(kp) => {
                write_spki_no_params(out, oid::ML_DSA_65, &kp.verifying_key().encode())
            }
            Self::MlDsa87(kp) => {
                write_spki_no_params(out, oid::ML_DSA_87, &kp.verifying_key().encode())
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
        use signature::Signer as _;
        let start = out.len();
        match self {
            Self::Ed25519(sk) => {
                let sig = sk.sign(msg);
                out.put_slice(&sig.to_bytes())
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
            Self::EcdsaP256(sk) => {
                let sig: p256::ecdsa::DerSignature = sk.sign(msg);
                out.put_slice(sig.as_bytes())
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
            Self::EcdsaP384(sk) => {
                let sig: p384::ecdsa::DerSignature = sk.sign(msg);
                out.put_slice(sig.as_bytes())
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
            Self::MlDsa44(sk) => {
                let sig = MlDsaSigner::sign(sk.as_ref(), msg);
                out.put_slice(&sig.encode())
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
            Self::MlDsa65(sk) => {
                let sig = MlDsaSigner::sign(sk.as_ref(), msg);
                out.put_slice(&sig.encode())
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
            Self::MlDsa87(sk) => {
                let sig = MlDsaSigner::sign(sk.as_ref(), msg);
                out.put_slice(&sig.encode())
                    .map_err(|_| ProviderError::BufferTooSmall)?;
            }
        }

        Ok(out.len().saturating_sub(start))
    }
}
