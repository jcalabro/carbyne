//! BoringSSL [`CryptoProvider`] and [`TlsSigner`] implementation via the `boring` crate (v5).
//!
//! Supports full PQ-first (`X25519MLKEM768`, `ML-KEM-1024`, `ML-DSA-44/65/87`) and classical
//! (`X25519`, `P-256`, `P-384`, `Ed25519`, `RSA-PSS`, `RSA-PKCS#1 v1.5`, `AES-128/256-GCM`,
//! `ChaCha20-Poly1305`, `SHA-256/384`) TLS 1.3 and X.509 operations.

use core::fmt;

use boring::aead::{AeadCtx, Algorithm as AeadAlg};
use boring::bn::BigNumContext;
use boring::derive::Deriver;
use boring::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use boring::hash::{Hasher, MessageDigest};
use boring::mldsa::{Algorithm as MlDsaAlg, MlDsaPrivateKey, MlDsaPublicKey};
use boring::mlkem::{Algorithm as MlKemAlg, MlKemPrivateKey, MlKemPublicKey};
use boring::nid::Nid;
use boring::pkey::{Id, PKey, Private, Public};
use boring::rsa::Padding;
use boring::sign::{RsaPssSaltlen, Signer, Verifier};
use carbyne_bytes::ByteBuf;
use carbyne_crypto::asn1::{oid, write_spki_no_params};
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
pub struct BoringSha256(Hasher);

impl fmt::Debug for BoringSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoringSha256")
    }
}

impl StreamingHash<32> for BoringSha256 {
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
pub struct BoringSha384(Hasher);

impl fmt::Debug for BoringSha384 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoringSha384")
    }
}

impl StreamingHash<48> for BoringSha384 {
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

macro_rules! impl_boring_aead {
    ($name:ident, $alg_fn:expr, $key_len:literal) => {
        pub struct $name(Option<AeadCtx>);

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
                Self(AeadCtx::new_default_tag(&$alg_fn, key).ok())
            }

            fn encrypt_in_place_detached(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<[u8; 16], ProviderError> {
                let ctx = self.0.as_ref().ok_or(ProviderError::InvalidKey)?;
                let mut tag = [0u8; 16];
                #[allow(deprecated)]
                let written = ctx
                    .seal_scatter(nonce, buffer, &mut tag, None, aad)
                    .map_err(|_| ProviderError::InternalError)?;
                if written.len() != 16 {
                    return Err(ProviderError::InternalError);
                }
                Ok(tag)
            }

            fn decrypt_in_place_detached(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                buffer: &mut [u8],
                tag: &[u8; 16],
            ) -> Result<(), ProviderError> {
                let ctx = self.0.as_ref().ok_or(ProviderError::InvalidKey)?;
                #[allow(deprecated)]
                ctx.open_gather(nonce, buffer, tag, aad)
                    .map_err(|_| ProviderError::AuthenticationFailed)
            }
        }
    };
}

impl_boring_aead!(BoringAes128Gcm, AeadAlg::aes_128_gcm(), 16);
impl_boring_aead!(BoringAes256Gcm, AeadAlg::aes_256_gcm(), 32);
impl_boring_aead!(BoringChaCha20Poly1305, AeadAlg::chacha20_poly1305(), 32);

// ---------------------------------------------------------------------------
// EC Helpers
// ---------------------------------------------------------------------------

fn boring_x25519_pub_from_raw(raw: &[u8]) -> Result<PKey<Public>, ProviderError> {
    if raw.len() != 32 {
        return Err(ProviderError::InvalidInput);
    }

    let mut spki_raw = [core::mem::MaybeUninit::<u8>::uninit(); 64];
    let mut spki = ByteBuf::from_uninit_slice(&mut spki_raw);
    write_spki_no_params(&mut spki, oid::X25519, raw).map_err(|_| ProviderError::InvalidInput)?;
    PKey::public_key_from_der(spki.as_bytes()).map_err(|_| ProviderError::InvalidInput)
}

fn boring_ec_keygen_and_pub(nid: Nid, dst: &mut [u8]) -> Result<PKey<Private>, ProviderError> {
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

fn boring_ec_pub_from_sec1(nid: Nid, bytes: &[u8]) -> Result<PKey<Public>, ProviderError> {
    let group = EcGroup::from_curve_name(nid).map_err(|_| ProviderError::InternalError)?;
    let mut ctx = BigNumContext::new().map_err(|_| ProviderError::InternalError)?;
    let point =
        EcPoint::from_bytes(&group, bytes, &mut ctx).map_err(|_| ProviderError::InvalidInput)?;
    let ec = EcKey::from_public_key(&group, &point).map_err(|_| ProviderError::InvalidInput)?;
    PKey::from_ec_key(ec).map_err(|_| ProviderError::InvalidInput)
}

fn boring_ecdh(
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

pub enum BoringEphemeralKx {
    X25519MlKem768 {
        mlkem: Option<MlKemPrivateKey>,
        x25519: Option<PKey<Private>>,
    },

    MlKem1024(Option<MlKemPrivateKey>),
    X25519(Option<PKey<Private>>),
    Secp256r1(Option<PKey<Private>>),
    Secp384r1(Option<PKey<Private>>),
}

impl Zeroize for BoringEphemeralKx {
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

pub enum BoringVerifyingKey {
    MlDsa44(MlDsaPublicKey),
    MlDsa65(MlDsaPublicKey),
    MlDsa87(MlDsaPublicKey),
    Ed25519(PKey<Public>),
    EcdsaP256(PKey<Public>),
    EcdsaP384(PKey<Public>),
    Rsa { pkey: PKey<Public>, pss_only: bool },
}

impl fmt::Debug for BoringVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlDsa44(_) => f.write_str("BoringVerifyingKey::MlDsa44"),
            Self::MlDsa65(_) => f.write_str("BoringVerifyingKey::MlDsa65"),
            Self::MlDsa87(_) => f.write_str("BoringVerifyingKey::MlDsa87"),
            Self::Ed25519(_) => f.write_str("BoringVerifyingKey::Ed25519"),
            Self::EcdsaP256(_) => f.write_str("BoringVerifyingKey::EcdsaP256"),
            Self::EcdsaP384(_) => f.write_str("BoringVerifyingKey::EcdsaP384"),
            Self::Rsa { .. } => f.write_str("BoringVerifyingKey::Rsa"),
        }
    }
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

/// BoringSSL (`boring` v5) [`CryptoProvider`].
#[derive(Debug, Clone, Copy, Default)]
pub struct BoringCrypto;

impl CryptoProvider for BoringCrypto {
    const IS_DETERMINISTIC: bool = false;

    type Sha256 = BoringSha256;
    type Sha384 = BoringSha384;

    type Aes128Gcm = BoringAes128Gcm;
    type Aes256Gcm = BoringAes256Gcm;
    type ChaCha20Poly1305 = BoringChaCha20Poly1305;

    type EphemeralKx = BoringEphemeralKx;
    type VerifyingKey = BoringVerifyingKey;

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
                let (ml_pk, ml_sk) = MlKemPrivateKey::generate(MlKemAlg::MlKem768)
                    .map_err(|_| ProviderError::InternalError)?;
                let x_sk = PKey::generate(Id::X25519).map_err(|_| ProviderError::InternalError)?;
                let mut x_pk = [0u8; 32];
                let _ = x_sk
                    .raw_public_key(&mut x_pk)
                    .map_err(|_| ProviderError::InternalError)?;
                dst[..1184].copy_from_slice(ml_pk.as_bytes());
                dst[1184..1216].copy_from_slice(&x_pk);

                Ok((
                    BoringEphemeralKx::X25519MlKem768 {
                        mlkem: Some(ml_sk),
                        x25519: Some(x_sk),
                    },
                    need,
                ))
            }
            KexGroup::MlKem1024 => {
                let (pk, sk) = MlKemPrivateKey::generate(MlKemAlg::MlKem1024)
                    .map_err(|_| ProviderError::InternalError)?;
                dst.copy_from_slice(pk.as_bytes());
                Ok((BoringEphemeralKx::MlKem1024(Some(sk)), need))
            }
            KexGroup::X25519 => {
                let sk = PKey::generate(Id::X25519).map_err(|_| ProviderError::InternalError)?;
                let mut pk = [0u8; 32];
                let _ = sk
                    .raw_public_key(&mut pk)
                    .map_err(|_| ProviderError::InternalError)?;
                dst.copy_from_slice(&pk);
                Ok((BoringEphemeralKx::X25519(Some(sk)), need))
            }
            KexGroup::Secp256r1 => {
                let sk = boring_ec_keygen_and_pub(Nid::X9_62_PRIME256V1, dst)?;
                Ok((BoringEphemeralKx::Secp256r1(Some(sk)), need))
            }
            KexGroup::Secp384r1 => {
                let sk = boring_ec_keygen_and_pub(Nid::SECP384R1, dst)?;
                Ok((BoringEphemeralKx::Secp384r1(Some(sk)), need))
            }
        }
    }

    fn kx_group(ephemeral: &Self::EphemeralKx) -> KexGroup {
        match ephemeral {
            BoringEphemeralKx::X25519MlKem768 { .. } => KexGroup::X25519MlKem768,
            BoringEphemeralKx::MlKem1024(_) => KexGroup::MlKem1024,
            BoringEphemeralKx::X25519(_) => KexGroup::X25519,
            BoringEphemeralKx::Secp256r1(_) => KexGroup::Secp256r1,
            BoringEphemeralKx::Secp384r1(_) => KexGroup::Secp384r1,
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

                let ml_pk = MlKemPublicKey::from_slice(MlKemAlg::MlKem768, &peer_pub[..1184])
                    .map_err(|_| ProviderError::InvalidInput)?;
                let (ml_ct, ml_ss) = ml_pk
                    .encapsulate()
                    .map_err(|_| ProviderError::InternalError)?;

                let x_peer = boring_x25519_pub_from_raw(&peer_pub[1184..1216])?;
                let x_sk = PKey::generate(Id::X25519).map_err(|_| ProviderError::InternalError)?;
                let mut x_pk = [0u8; 32];
                let _ = x_sk
                    .raw_public_key(&mut x_pk)
                    .map_err(|_| ProviderError::InternalError)?;
                boring_ecdh(&x_sk, &x_peer, &mut ss_dst[32..64])?;

                ct_dst[..1088].copy_from_slice(&ml_ct);
                ct_dst[1088..1120].copy_from_slice(&x_pk);
                ss_dst[..32].copy_from_slice(ml_ss.as_ref());
                Ok((ct_len, ss_len))
            }
            KexGroup::MlKem1024 => {
                let pk = MlKemPublicKey::from_slice(MlKemAlg::MlKem1024, peer_pub)
                    .map_err(|_| ProviderError::InvalidInput)?;
                let (ct, ss) = pk.encapsulate().map_err(|_| ProviderError::InternalError)?;
                ct_dst.copy_from_slice(&ct);
                ss_dst.copy_from_slice(ss.as_ref());
                Ok((ct_len, ss_len))
            }
            KexGroup::X25519 => {
                let peer = boring_x25519_pub_from_raw(peer_pub)?;
                let sk = PKey::generate(Id::X25519).map_err(|_| ProviderError::InternalError)?;
                let mut pk = [0u8; 32];
                let _ = sk
                    .raw_public_key(&mut pk)
                    .map_err(|_| ProviderError::InternalError)?;
                boring_ecdh(&sk, &peer, ss_dst)?;
                ct_dst.copy_from_slice(&pk);
                Ok((ct_len, ss_len))
            }
            KexGroup::Secp256r1 => {
                let peer = boring_ec_pub_from_sec1(Nid::X9_62_PRIME256V1, peer_pub)?;
                let sk = boring_ec_keygen_and_pub(Nid::X9_62_PRIME256V1, ct_dst)?;
                boring_ecdh(&sk, &peer, ss_dst)?;
                Ok((ct_len, ss_len))
            }
            KexGroup::Secp384r1 => {
                let peer = boring_ec_pub_from_sec1(Nid::SECP384R1, peer_pub)?;
                let sk = boring_ec_keygen_and_pub(Nid::SECP384R1, ct_dst)?;
                boring_ecdh(&sk, &peer, ss_dst)?;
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
            BoringEphemeralKx::X25519MlKem768 { mlkem, x25519 } => {
                if peer_ct.len() != 1120 {
                    return Err(ProviderError::InvalidInput);
                }

                let ml_sk = mlkem.ok_or(ProviderError::InternalError)?;
                let x_sk = x25519.ok_or(ProviderError::InternalError)?;
                let ml_ss = ml_sk
                    .decapsulate(&peer_ct[..1088])
                    .map_err(|_| ProviderError::InvalidInput)?;
                let x_peer = boring_x25519_pub_from_raw(&peer_ct[1088..1120])?;
                boring_ecdh(&x_sk, &x_peer, &mut ss_dst[32..64])?;
                ss_dst[..32].copy_from_slice(ml_ss.as_ref());
                Ok(ss_len)
            }
            BoringEphemeralKx::MlKem1024(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let ss = sk
                    .decapsulate(peer_ct)
                    .map_err(|_| ProviderError::InvalidInput)?;
                ss_dst.copy_from_slice(ss.as_ref());
                Ok(ss_len)
            }
            BoringEphemeralKx::X25519(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer = boring_x25519_pub_from_raw(peer_ct)?;
                boring_ecdh(&sk, &peer, ss_dst)?;
                Ok(ss_len)
            }
            BoringEphemeralKx::Secp256r1(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer = boring_ec_pub_from_sec1(Nid::X9_62_PRIME256V1, peer_ct)?;
                boring_ecdh(&sk, &peer, ss_dst)?;
                Ok(ss_len)
            }
            BoringEphemeralKx::Secp384r1(sk) => {
                let sk = sk.ok_or(ProviderError::InternalError)?;
                let peer = boring_ec_pub_from_sec1(Nid::SECP384R1, peer_ct)?;
                boring_ecdh(&sk, &peer, ss_dst)?;
                Ok(ss_len)
            }
        }
    }

    fn parse_verifying_key_spki(spki_der: &[u8]) -> Result<Self::VerifyingKey, ProviderError> {
        let (alg_oid, param_raw, key_bytes) = split_spki_der(spki_der)?;
        if alg_oid == oid::ML_DSA_44 {
            MlDsaPublicKey::from_slice(MlDsaAlg::MlDsa44, key_bytes)
                .map(BoringVerifyingKey::MlDsa44)
                .map_err(|_| ProviderError::InvalidKey)
        } else if alg_oid == oid::ML_DSA_65 {
            MlDsaPublicKey::from_slice(MlDsaAlg::MlDsa65, key_bytes)
                .map(BoringVerifyingKey::MlDsa65)
                .map_err(|_| ProviderError::InvalidKey)
        } else if alg_oid == oid::ML_DSA_87 {
            MlDsaPublicKey::from_slice(MlDsaAlg::MlDsa87, key_bytes)
                .map(BoringVerifyingKey::MlDsa87)
                .map_err(|_| ProviderError::InvalidKey)
        } else if alg_oid == oid::ED25519 {
            let pkey =
                PKey::public_key_from_der(spki_der).map_err(|_| ProviderError::InvalidKey)?;
            Ok(BoringVerifyingKey::Ed25519(pkey))
        } else if alg_oid == oid::RSA_ENCRYPTION || alg_oid == oid::RSASSA_PSS {
            let pkey =
                PKey::public_key_from_der(spki_der).map_err(|_| ProviderError::InvalidKey)?;
            Ok(BoringVerifyingKey::Rsa {
                pkey,
                pss_only: alg_oid == oid::RSASSA_PSS,
            })
        } else if alg_oid == oid::EC_PUBLIC_KEY {
            let p = param_raw.ok_or(ProviderError::InvalidKey)?;
            let mut pr = carbyne_crypto::asn1::DerReader::new(p);
            let curve = pr.read_oid().map_err(|_| ProviderError::InvalidKey)?;
            let pkey =
                PKey::public_key_from_der(spki_der).map_err(|_| ProviderError::InvalidKey)?;

            if curve == oid::SECP256R1 {
                Ok(BoringVerifyingKey::EcdsaP256(pkey))
            } else if curve == oid::SECP384R1 {
                Ok(BoringVerifyingKey::EcdsaP384(pkey))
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
            (BoringVerifyingKey::MlDsa44(pk), TlsVerifyScheme::MlDsa44)
            | (BoringVerifyingKey::MlDsa65(pk), TlsVerifyScheme::MlDsa65)
            | (BoringVerifyingKey::MlDsa87(pk), TlsVerifyScheme::MlDsa87) => pk
                .verify(content, signature)
                .map_err(|_| ProviderError::BadSignature),
            (BoringVerifyingKey::Ed25519(pkey), TlsVerifyScheme::Ed25519) => {
                let mut v =
                    Verifier::new_without_digest(pkey).map_err(|_| ProviderError::InternalError)?;
                if v.verify_oneshot(signature, content)
                    .map_err(|_| ProviderError::BadSignature)?
                {
                    Ok(())
                } else {
                    Err(ProviderError::BadSignature)
                }
            }
            (BoringVerifyingKey::EcdsaP256(pkey), TlsVerifyScheme::EcdsaSecp256r1Sha256) => {
                let mut v = Verifier::new(MessageDigest::sha256(), pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                if v.verify_oneshot(signature, content)
                    .map_err(|_| ProviderError::BadSignature)?
                {
                    Ok(())
                } else {
                    Err(ProviderError::BadSignature)
                }
            }
            (BoringVerifyingKey::EcdsaP384(pkey), TlsVerifyScheme::EcdsaSecp384r1Sha384) => {
                let mut v = Verifier::new(MessageDigest::sha384(), pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                if v.verify_oneshot(signature, content)
                    .map_err(|_| ProviderError::BadSignature)?
                {
                    Ok(())
                } else {
                    Err(ProviderError::BadSignature)
                }
            }
            (
                BoringVerifyingKey::Rsa {
                    pkey,
                    pss_only: false,
                },
                TlsVerifyScheme::RsaPssRsaeSha256,
            )
            | (
                BoringVerifyingKey::Rsa {
                    pkey,
                    pss_only: true,
                },
                TlsVerifyScheme::RsaPssPssSha256,
            ) => verify_boring_rsa_pss(pkey, MessageDigest::sha256(), content, signature),
            (
                BoringVerifyingKey::Rsa {
                    pkey,
                    pss_only: false,
                },
                TlsVerifyScheme::RsaPssRsaeSha384,
            )
            | (
                BoringVerifyingKey::Rsa {
                    pkey,
                    pss_only: true,
                },
                TlsVerifyScheme::RsaPssPssSha384,
            ) => verify_boring_rsa_pss(pkey, MessageDigest::sha384(), content, signature),
            (
                BoringVerifyingKey::Rsa {
                    pkey,
                    pss_only: false,
                },
                TlsVerifyScheme::RsaPssRsaeSha512,
            )
            | (
                BoringVerifyingKey::Rsa {
                    pkey,
                    pss_only: true,
                },
                TlsVerifyScheme::RsaPssPssSha512,
            ) => verify_boring_rsa_pss(pkey, MessageDigest::sha512(), content, signature),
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
            (BoringVerifyingKey::MlDsa44(pk), X509VerifyAlg::MlDsa44)
            | (BoringVerifyingKey::MlDsa65(pk), X509VerifyAlg::MlDsa65)
            | (BoringVerifyingKey::MlDsa87(pk), X509VerifyAlg::MlDsa87) => pk
                .verify(tbs_raw, signature)
                .map_err(|_| ProviderError::BadSignature),
            (BoringVerifyingKey::Ed25519(pkey), X509VerifyAlg::Ed25519) => {
                let mut v =
                    Verifier::new_without_digest(pkey).map_err(|_| ProviderError::InternalError)?;
                if v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
                {
                    Ok(())
                } else {
                    Err(ProviderError::BadSignature)
                }
            }
            (
                BoringVerifyingKey::EcdsaP256(pkey) | BoringVerifyingKey::EcdsaP384(pkey),
                X509VerifyAlg::EcdsaSha256,
            ) => {
                let mut v = Verifier::new(MessageDigest::sha256(), pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                if v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
                {
                    Ok(())
                } else {
                    Err(ProviderError::BadSignature)
                }
            }
            (
                BoringVerifyingKey::EcdsaP256(pkey) | BoringVerifyingKey::EcdsaP384(pkey),
                X509VerifyAlg::EcdsaSha384,
            ) => {
                let mut v = Verifier::new(MessageDigest::sha384(), pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                if v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
                {
                    Ok(())
                } else {
                    Err(ProviderError::BadSignature)
                }
            }
            (BoringVerifyingKey::EcdsaP384(pkey), X509VerifyAlg::EcdsaSha512) => {
                let mut v = Verifier::new(MessageDigest::sha512(), pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                if v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
                {
                    Ok(())
                } else {
                    Err(ProviderError::BadSignature)
                }
            }
            (
                BoringVerifyingKey::Rsa {
                    pkey,
                    pss_only: false,
                },
                X509VerifyAlg::RsaPkcs1(hash),
            ) => {
                let mut v = Verifier::new(map_boring_md(hash), pkey)
                    .map_err(|_| ProviderError::InternalError)?;
                v.set_rsa_padding(Padding::PKCS1)
                    .map_err(|_| ProviderError::InternalError)?;
                if v.verify_oneshot(signature, tbs_raw)
                    .map_err(|_| ProviderError::BadSignature)?
                {
                    Ok(())
                } else {
                    Err(ProviderError::BadSignature)
                }
            }
            (BoringVerifyingKey::Rsa { pkey, .. }, X509VerifyAlg::RsaPss { hash, .. }) => {
                verify_boring_rsa_pss(pkey, map_boring_md(hash), tbs_raw, signature)
            }
            _ => Err(ProviderError::UnsupportedAlgorithm),
        }
    }
}

fn map_boring_md(h: ProviderRsaHash) -> MessageDigest {
    match h {
        ProviderRsaHash::Sha256 => MessageDigest::sha256(),
        ProviderRsaHash::Sha384 => MessageDigest::sha384(),
        ProviderRsaHash::Sha512 => MessageDigest::sha512(),
    }
}

fn verify_boring_rsa_pss(
    pkey: &PKey<Public>,
    md: MessageDigest,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), ProviderError> {
    let mut v = Verifier::new(md, pkey).map_err(|_| ProviderError::InternalError)?;
    v.set_rsa_padding(Padding::PKCS1_PSS)
        .map_err(|_| ProviderError::InternalError)?;
    v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
        .map_err(|_| ProviderError::InternalError)?;
    v.set_rsa_mgf1_md(md)
        .map_err(|_| ProviderError::InternalError)?;

    if v.verify_oneshot(sig, msg)
        .map_err(|_| ProviderError::BadSignature)?
    {
        Ok(())
    } else {
        Err(ProviderError::BadSignature)
    }
}

// ---------------------------------------------------------------------------
// Signer
// ---------------------------------------------------------------------------

/// BoringSSL [`TlsSigner`].
pub enum BoringSigner {
    MlDsa {
        scheme: TlsVerifyScheme,
        key: MlDsaPrivateKey,
    },

    PKey {
        scheme: TlsVerifyScheme,
        pkey: PKey<Private>,
    },
}

// SAFETY: BoringSSL `EVP_PKEY` and `MlDsaPrivateKey` are immutable for signing.
unsafe impl Send for BoringSigner {}
unsafe impl Sync for BoringSigner {}

impl fmt::Debug for BoringSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoringSigner")
            .field("scheme", &self.scheme())
            .finish_non_exhaustive()
    }
}

impl BoringSigner {
    pub fn generate_mldsa65() -> Result<Self, ProviderError> {
        let (_, key) = MlDsaPrivateKey::generate(MlDsaAlg::MlDsa65)
            .map_err(|_| ProviderError::InternalError)?;
        Ok(Self::MlDsa {
            scheme: TlsVerifyScheme::MlDsa65,
            key,
        })
    }

    pub fn from_mldsa65_seed(seed: &[u8; 32]) -> Result<Self, ProviderError> {
        let key = MlDsaPrivateKey::from_seed(MlDsaAlg::MlDsa65, seed)
            .map_err(|_| ProviderError::InvalidKey)?;
        Ok(Self::MlDsa {
            scheme: TlsVerifyScheme::MlDsa65,
            key,
        })
    }

    pub fn generate_ed25519() -> Result<Self, ProviderError> {
        let pkey = PKey::generate(Id::ED25519).map_err(|_| ProviderError::InternalError)?;
        Ok(Self::PKey {
            scheme: TlsVerifyScheme::Ed25519,
            pkey,
        })
    }
}

impl TlsSigner for BoringSigner {
    fn scheme(&self) -> TlsVerifyScheme {
        match self {
            Self::MlDsa { scheme, .. } | Self::PKey { scheme, .. } => *scheme,
        }
    }

    fn write_spki_der(&self, out: &mut ByteBuf<'_>) -> Result<(), ProviderError> {
        match self {
            Self::MlDsa { scheme, key } => {
                let pk = key.public_key().map_err(|_| ProviderError::InternalError)?;
                let raw = pk.to_bytes().map_err(|_| ProviderError::InternalError)?;
                let oid_bytes = match scheme {
                    TlsVerifyScheme::MlDsa44 => oid::ML_DSA_44,
                    TlsVerifyScheme::MlDsa65 => oid::ML_DSA_65,
                    TlsVerifyScheme::MlDsa87 => oid::ML_DSA_87,
                    _ => return Err(ProviderError::UnsupportedAlgorithm),
                };

                write_spki_no_params(out, oid_bytes, &raw)
                    .map_err(|_| ProviderError::BufferTooSmall)?;
                Ok(())
            }
            Self::PKey { pkey, .. } => {
                let der = pkey
                    .public_key_to_der()
                    .map_err(|_| ProviderError::InternalError)?;
                out.put_slice(&der)
                    .map_err(|_| ProviderError::BufferTooSmall)?;
                Ok(())
            }
        }
    }

    fn sign_into(
        &self,
        _rng: &mut SecureRng,
        msg: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<usize, ProviderError> {
        let sig = match self {
            Self::MlDsa { key, .. } => key.sign(msg).map_err(|_| ProviderError::InternalError)?,
            Self::PKey { scheme, pkey } => match scheme {
                TlsVerifyScheme::Ed25519 => {
                    let mut s = Signer::new_without_digest(pkey)
                        .map_err(|_| ProviderError::InternalError)?;
                    s.sign_oneshot_to_vec(msg)
                        .map_err(|_| ProviderError::InternalError)?
                }
                TlsVerifyScheme::EcdsaSecp256r1Sha256 => {
                    let mut s = Signer::new(MessageDigest::sha256(), pkey)
                        .map_err(|_| ProviderError::InternalError)?;
                    s.sign_oneshot_to_vec(msg)
                        .map_err(|_| ProviderError::InternalError)?
                }
                TlsVerifyScheme::EcdsaSecp384r1Sha384 => {
                    let mut s = Signer::new(MessageDigest::sha384(), pkey)
                        .map_err(|_| ProviderError::InternalError)?;
                    s.sign_oneshot_to_vec(msg)
                        .map_err(|_| ProviderError::InternalError)?
                }
                _ => return Err(ProviderError::UnsupportedAlgorithm),
            },
        };

        let n = sig.len();
        out.put_slice(&sig)
            .map_err(|_| ProviderError::BufferTooSmall)?;
        Ok(n)
    }
}
