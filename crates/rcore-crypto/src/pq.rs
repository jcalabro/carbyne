//! Post-Quantum Hybrid Constructions (`X25519MlKem768`, `Ed25519MlDsa65`) and PQ-first defaults.
//!
//! Following NSA/CISA CNSA 2.0 and the Rust Foundation's post-quantum transition guidance, new
//! protocols should adopt hybrid or pure post-quantum primitives **immediately** to prevent
//! Harvest-Now-Decrypt-Later (HNDL) attacks against classical key exchanges:
//!
//! - **Key Exchange (default):** [`X25519MlKem768`] (IETF TLS 1.3 `X25519MLKEM768` wire format)
//!   or pure [`crate::mlkem::MlKem768`] / [`crate::mlkem::MlKem1024`].
//! - **Digital Signatures (default):** [`Ed25519MlDsa65`] (composite hybrid) or pure
//!   [`crate::mldsa::MlDsa65`] / [`crate::mldsa::MlDsa87`].
//! - **Symmetric AEAD (default):** [`crate::aes_gcm::Aes256Gcm`] or
//!   [`crate::chacha20poly1305::XChaCha20Poly1305`] (256-bit keys retain 128-bit PQ security
//!   against Grover's algorithm).
//!
//! 100% `#![forbid(unsafe_code)]`.

use core::fmt;

use rcore_alloc::Scratch;
use rcore_rand::RngCore;

use crate::ed25519::{Ed25519Error, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey};
use crate::mldsa::{MlDsa65Signature, MlDsa65SigningKey, MlDsa65VerifyingKey, MlDsaError};
use crate::mlkem::{
    MlKem768Ciphertext, MlKem768DecapsulationKey, MlKem768EncapsulationKey, MlKemError,
};
use crate::secret::{SecretBytes, Zeroize};
use crate::sha3::Sha3_256;
use crate::x25519::{LowOrderPointError, X25519PublicKey, X25519SecretKey};

// =============================================================================
// X25519MLKEM768 Hybrid Post-Quantum Key Exchange (IETF draft-ietf-tls-ecdhe-mlkem)
// =============================================================================

/// Error returned by [`X25519MlKem768`] parsing, encapsulation, or decapsulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HybridKemError {
    MlKem(MlKemError),
    LowOrderX25519(LowOrderPointError),
    InvalidPublicKeyLength,
    InvalidCiphertextLength,
}

impl fmt::Display for HybridKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlKem(e) => write!(f, "hybrid KEM ML-KEM error: {e}"),
            Self::LowOrderX25519(e) => write!(f, "hybrid KEM X25519 error: {e}"),
            Self::InvalidPublicKeyLength => {
                f.write_str("X25519MLKEM768 encapsulation key must be 1216 bytes")
            }
            Self::InvalidCiphertextLength => {
                f.write_str("X25519MLKEM768 ciphertext must be 1120 bytes")
            }
        }
    }
}

/// 64-byte `X25519MLKEM768` combined shared secret (`ss_mlkem768 || ss_x25519`), zeroized on drop.
///
/// Matches the exact IETF `X25519MLKEM768` / OpenSSL 4.1.1 / Rustls wire concatenation.
/// Call [`Self::derive_key`] to extract a domain-separated 32-byte symmetric key via SHA3-256.
pub struct X25519MlKem768SharedSecret(SecretBytes<64>);

impl fmt::Debug for X25519MlKem768SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519MlKem768SharedSecret([REDACTED])")
    }
}

impl Zeroize for X25519MlKem768SharedSecret {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl X25519MlKem768SharedSecret {
    pub const LEN: usize = 64;

    /// Returns the raw 64-byte IETF `ss_mlkem768 || ss_x25519` shared secret (e.g. for TLS 1.3 HKDF).
    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        self.0.expose_secret()
    }

    /// Derives a 32-byte domain-separated symmetric key via `SHA3-256(context || ss)`.
    #[must_use]
    pub fn derive_key(&self, context: &[u8]) -> SecretBytes<32> {
        let mut h = Sha3_256::new();
        h.update(context);
        h.update(self.0.expose_secret());
        let mut k = h.finalize();
        let secret = SecretBytes::new(k);
        k.zeroize();
        secret
    }
}

/// 1216-byte `X25519MLKEM768` encapsulation (public) key: `ek_mlkem768 (1184 B) || pk_x25519 (32 B)`.
#[derive(Clone, PartialEq, Eq)]
pub struct X25519MlKem768PublicKey {
    mlkem: MlKem768EncapsulationKey,
    x25519: X25519PublicKey,
}

impl fmt::Debug for X25519MlKem768PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519MlKem768PublicKey")
            .field("len", &Self::LEN)
            .finish_non_exhaustive()
    }
}

impl X25519MlKem768PublicKey {
    pub const LEN: usize = MlKem768EncapsulationKey::LEN + X25519PublicKey::LEN; // 1216

    /// Parses and validates a 1216-byte `X25519MLKEM768` wire public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridKemError> {
        if bytes.len() != Self::LEN {
            return Err(HybridKemError::InvalidPublicKeyLength);
        }
        let mlkem_bytes = bytes
            .get(..MlKem768EncapsulationKey::LEN)
            .ok_or(HybridKemError::InvalidPublicKeyLength)?;
        let x_slice = bytes
            .get(MlKem768EncapsulationKey::LEN..)
            .ok_or(HybridKemError::InvalidPublicKeyLength)?;
        let mlkem =
            MlKem768EncapsulationKey::from_bytes(mlkem_bytes).map_err(HybridKemError::MlKem)?;
        let mut x_arr = [0u8; 32];
        x_arr.copy_from_slice(x_slice);
        Ok(Self {
            mlkem,
            x25519: X25519PublicKey::from_bytes(x_arr),
        })
    }

    /// Serializes to the 1216-byte IETF `X25519MLKEM768` wire format.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..MlKem768EncapsulationKey::LEN].copy_from_slice(self.mlkem.as_bytes());
        out[MlKem768EncapsulationKey::LEN..].copy_from_slice(self.x25519.as_bytes());
        out
    }

    /// Encapsulates a hybrid post-quantum + classical shared secret using explicit `rng`.
    pub fn encapsulate<R: RngCore + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(X25519MlKem768Ciphertext, X25519MlKem768SharedSecret), HybridKemError> {
        let (ct_pq, ss_pq) = self.mlkem.encapsulate(rng);
        let eph_secret = X25519SecretKey::generate(rng);
        let eph_pub = eph_secret.public_key();
        let ss_x = eph_secret
            .diffie_hellman(&self.x25519)
            .map_err(HybridKemError::LowOrderX25519)?;

        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(ss_pq.as_bytes());
        combined[32..64].copy_from_slice(ss_x.as_bytes());
        let secret = X25519MlKem768SharedSecret(SecretBytes::new(combined));
        combined.zeroize();

        Ok((
            X25519MlKem768Ciphertext {
                mlkem: ct_pq,
                x25519: eph_pub,
            },
            secret,
        ))
    }
}

/// 1120-byte `X25519MLKEM768` ciphertext: `ct_mlkem768 (1088 B) || pk_x25519 (32 B)`.
#[derive(Clone, PartialEq, Eq)]
pub struct X25519MlKem768Ciphertext {
    mlkem: MlKem768Ciphertext,
    x25519: X25519PublicKey,
}

impl fmt::Debug for X25519MlKem768Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519MlKem768Ciphertext")
            .field("len", &Self::LEN)
            .finish_non_exhaustive()
    }
}

impl X25519MlKem768Ciphertext {
    pub const LEN: usize = MlKem768Ciphertext::LEN + X25519PublicKey::LEN; // 1120

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridKemError> {
        if bytes.len() != Self::LEN {
            return Err(HybridKemError::InvalidCiphertextLength);
        }
        let ct_bytes = bytes
            .get(..MlKem768Ciphertext::LEN)
            .ok_or(HybridKemError::InvalidCiphertextLength)?;
        let x_slice = bytes
            .get(MlKem768Ciphertext::LEN..)
            .ok_or(HybridKemError::InvalidCiphertextLength)?;
        let mlkem = MlKem768Ciphertext::from_bytes(ct_bytes).map_err(HybridKemError::MlKem)?;
        let mut x_arr = [0u8; 32];
        x_arr.copy_from_slice(x_slice);
        Ok(Self {
            mlkem,
            x25519: X25519PublicKey::from_bytes(x_arr),
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..MlKem768Ciphertext::LEN].copy_from_slice(self.mlkem.as_bytes());
        out[MlKem768Ciphertext::LEN..].copy_from_slice(self.x25519.as_bytes());
        out
    }
}

/// `X25519MLKEM768` private decapsulation keypair (volatile-zeroized on [`Drop`]).
pub struct X25519MlKem768SecretKey {
    mlkem: MlKem768DecapsulationKey,
    x25519: X25519SecretKey,
}

impl fmt::Debug for X25519MlKem768SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519MlKem768SecretKey([REDACTED])")
    }
}

impl Zeroize for X25519MlKem768SecretKey {
    #[inline]
    fn zeroize(&mut self) {
        self.mlkem.zeroize();
        self.x25519.zeroize();
    }
}

impl X25519MlKem768SecretKey {
    /// Generates a fresh hybrid `X25519MLKEM768` keypair from `rng`.
    #[must_use]
    pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> (Self, X25519MlKem768PublicKey) {
        let (dk_pq, ek_pq) = MlKem768DecapsulationKey::generate(rng);
        let sk_x = X25519SecretKey::generate(rng);
        let pk_x = sk_x.public_key();
        (
            Self {
                mlkem: dk_pq,
                x25519: sk_x,
            },
            X25519MlKem768PublicKey {
                mlkem: ek_pq,
                x25519: pk_x,
            },
        )
    }

    /// Generates an `X25519MLKEM768` keypair deterministically from `(d, z, x25519_seed)`.
    #[must_use]
    pub fn from_seeds(
        mlkem_d: &[u8; 32],
        mlkem_z: &[u8; 32],
        x25519_seed: &[u8; 32],
    ) -> (Self, X25519MlKem768PublicKey) {
        let (dk_pq, ek_pq) = MlKem768DecapsulationKey::from_seed(mlkem_d, mlkem_z);
        let sk_x = X25519SecretKey::from_bytes(*x25519_seed);
        let pk_x = sk_x.public_key();
        (
            Self {
                mlkem: dk_pq,
                x25519: sk_x,
            },
            X25519MlKem768PublicKey {
                mlkem: ek_pq,
                x25519: pk_x,
            },
        )
    }

    /// Decapsulates an `X25519MLKEM768` ciphertext, rejecting low-order X25519 peer keys.
    pub fn decapsulate(
        &self,
        ct: &X25519MlKem768Ciphertext,
    ) -> Result<X25519MlKem768SharedSecret, HybridKemError> {
        let ss_pq = self.mlkem.decapsulate(&ct.mlkem);
        let ss_x = self
            .x25519
            .diffie_hellman(&ct.x25519)
            .map_err(HybridKemError::LowOrderX25519)?;
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(ss_pq.as_bytes());
        combined[32..64].copy_from_slice(ss_x.as_bytes());
        let secret = X25519MlKem768SharedSecret(SecretBytes::new(combined));
        combined.zeroize();
        Ok(secret)
    }
}

/// Recommended hybrid Post-Quantum + Classical Key Exchange (`X25519MLKEM768`).
#[derive(Debug, Clone, Copy)]
pub struct X25519MlKem768;

impl X25519MlKem768 {
    /// IANA TLS 1.3 `NamedGroup` codepoint for `X25519MLKEM768` (RFC 10024).
    pub const TLS_NAMED_GROUP: u16 = 0x11EC;
    pub const PK_LEN: usize = X25519MlKem768PublicKey::LEN;
    pub const CT_LEN: usize = X25519MlKem768Ciphertext::LEN;
    pub const SS_LEN: usize = X25519MlKem768SharedSecret::LEN;

    #[must_use]
    #[inline]
    pub fn generate<R: RngCore + ?Sized>(
        rng: &mut R,
    ) -> (X25519MlKem768SecretKey, X25519MlKem768PublicKey) {
        X25519MlKem768SecretKey::generate(rng)
    }

    #[must_use]
    #[inline]
    pub fn from_seeds(
        mlkem_d: &[u8; 32],
        mlkem_z: &[u8; 32],
        x25519_seed: &[u8; 32],
    ) -> (X25519MlKem768SecretKey, X25519MlKem768PublicKey) {
        X25519MlKem768SecretKey::from_seeds(mlkem_d, mlkem_z, x25519_seed)
    }
}

// =============================================================================
// Ed25519MlDsa65 Composite Hybrid Post-Quantum Signature
// =============================================================================

const HYBRID_SIG_DOMAIN: &[u8] = b"rcore-hybrid-ed25519-mldsa65-v1";

/// Error returned by [`Ed25519MlDsa65`] signing or verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HybridSigError {
    Ed25519(Ed25519Error),
    MlDsa(MlDsaError),
    InvalidLength,
}

impl fmt::Display for HybridSigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(e) => write!(f, "hybrid signature Ed25519 error: {e}"),
            Self::MlDsa(e) => write!(f, "hybrid signature ML-DSA-65 error: {e}"),
            Self::InvalidLength => f.write_str("invalid Ed25519MlDsa65 key or signature length"),
        }
    }
}

/// Composite hybrid verifying key (`Ed25519 || ML-DSA-65`, 1984 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Ed25519MlDsa65VerifyingKey {
    ed25519: Ed25519VerifyingKey,
    mldsa: MlDsa65VerifyingKey,
}

impl fmt::Debug for Ed25519MlDsa65VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519MlDsa65VerifyingKey")
            .field("len", &Self::LEN)
            .finish_non_exhaustive()
    }
}

impl Ed25519MlDsa65VerifyingKey {
    pub const LEN: usize = Ed25519VerifyingKey::LEN + MlDsa65VerifyingKey::LEN; // 1984

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridSigError> {
        if bytes.len() != Self::LEN {
            return Err(HybridSigError::InvalidLength);
        }
        let mut ed_arr = [0u8; 32];
        ed_arr.copy_from_slice(bytes.get(..32).ok_or(HybridSigError::InvalidLength)?);
        let ed25519 = Ed25519VerifyingKey::from_bytes(&ed_arr).map_err(HybridSigError::Ed25519)?;
        let mldsa =
            MlDsa65VerifyingKey::from_bytes(bytes.get(32..).ok_or(HybridSigError::InvalidLength)?)
                .map_err(HybridSigError::MlDsa)?;
        Ok(Self { ed25519, mldsa })
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..32].copy_from_slice(self.ed25519.as_bytes());
        out[32..].copy_from_slice(self.mldsa.as_bytes());
        out
    }

    /// Verifies BOTH the Ed25519 signature and the ML-DSA-65 signature over domain-separated digest.
    pub fn verify(
        &self,
        message: &[u8],
        sig: &Ed25519MlDsa65Signature,
    ) -> Result<(), HybridSigError> {
        let digest = hybrid_sig_prehash(message);
        self.ed25519
            .verify_strict(&digest, &sig.ed25519)
            .map_err(HybridSigError::Ed25519)?;
        self.mldsa
            .verify_with_context(&digest, HYBRID_SIG_DOMAIN, &sig.mldsa)
            .map_err(HybridSigError::MlDsa)?;
        Ok(())
    }
}

/// Composite hybrid signature (`Ed25519 || ML-DSA-65`, 3373 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Ed25519MlDsa65Signature {
    ed25519: Ed25519Signature,
    mldsa: MlDsa65Signature,
}

impl fmt::Debug for Ed25519MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519MlDsa65Signature")
            .field("len", &Self::LEN)
            .finish_non_exhaustive()
    }
}

impl Ed25519MlDsa65Signature {
    pub const LEN: usize = Ed25519Signature::LEN + MlDsa65Signature::LEN; // 3373

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridSigError> {
        if bytes.len() != Self::LEN {
            return Err(HybridSigError::InvalidLength);
        }
        let mut ed_arr = [0u8; 64];
        ed_arr.copy_from_slice(bytes.get(..64).ok_or(HybridSigError::InvalidLength)?);
        let mldsa =
            MlDsa65Signature::from_bytes(bytes.get(64..).ok_or(HybridSigError::InvalidLength)?)
                .map_err(HybridSigError::MlDsa)?;
        Ok(Self {
            ed25519: Ed25519Signature::from_bytes(ed_arr),
            mldsa,
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..64].copy_from_slice(self.ed25519.as_bytes());
        out[64..].copy_from_slice(self.mldsa.as_bytes());
        out
    }
}

/// Composite hybrid signing keypair (volatile-zeroized on [`Drop`]).
pub struct Ed25519MlDsa65SigningKey {
    ed25519: Ed25519SigningKey,
    mldsa: MlDsa65SigningKey,
}

impl fmt::Debug for Ed25519MlDsa65SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519MlDsa65SigningKey([REDACTED])")
    }
}

impl Zeroize for Ed25519MlDsa65SigningKey {
    #[inline]
    fn zeroize(&mut self) {
        self.ed25519.zeroize();
        self.mldsa.zeroize();
    }
}

impl Ed25519MlDsa65SigningKey {
    #[must_use]
    pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> (Self, Ed25519MlDsa65VerifyingKey) {
        let ed_sign = Ed25519SigningKey::generate(rng);
        let ed_pub = ed_sign.verifying_key();
        let (dsa_sign, dsa_pub) = MlDsa65SigningKey::generate(rng);
        (
            Self {
                ed25519: ed_sign,
                mldsa: dsa_sign,
            },
            Ed25519MlDsa65VerifyingKey {
                ed25519: ed_pub,
                mldsa: dsa_pub,
            },
        )
    }

    /// Signs `message` with BOTH Ed25519 and ML-DSA-65 (hedged, scratch-accelerated).
    pub fn sign_in<R: RngCore + ?Sized>(
        &self,
        scratch: &mut Scratch<'_>,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Ed25519MlDsa65Signature, HybridSigError> {
        let digest = hybrid_sig_prehash(message);
        let ed_sig = self.ed25519.sign(&digest);
        let dsa_sig = self
            .mldsa
            .sign_in(scratch, rng, &digest, HYBRID_SIG_DOMAIN)
            .map_err(HybridSigError::MlDsa)?;
        Ok(Ed25519MlDsa65Signature {
            ed25519: ed_sig,
            mldsa: dsa_sig,
        })
    }
}

/// Recommended composite hybrid Post-Quantum + Classical Digital Signature (`Ed25519 + ML-DSA-65`).
#[derive(Debug, Clone, Copy)]
pub struct Ed25519MlDsa65;

impl Ed25519MlDsa65 {
    pub const PK_LEN: usize = Ed25519MlDsa65VerifyingKey::LEN;
    pub const SIG_LEN: usize = Ed25519MlDsa65Signature::LEN;

    #[must_use]
    #[inline]
    pub fn generate<R: RngCore + ?Sized>(
        rng: &mut R,
    ) -> (Ed25519MlDsa65SigningKey, Ed25519MlDsa65VerifyingKey) {
        Ed25519MlDsa65SigningKey::generate(rng)
    }
}

fn hybrid_sig_prehash(message: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(HYBRID_SIG_DOMAIN);
    h.update(&(message.len() as u64).to_le_bytes());
    h.update(message);
    h.finalize()
}

/// Post-Quantum-first recommended defaults for new `rcore` protocols and applications.
///
/// Import `rcore_crypto::recommended::*` to get vetted, quantum-resistant defaults for every
/// cryptographic primitive class.
pub mod recommended {
    /// Recommended Hybrid Digital Signature: `Ed25519 + ML-DSA-65`.
    pub use super::Ed25519MlDsa65 as HybridSignature;
    /// Recommended Key Exchange: hybrid `X25519MLKEM768` (protects against HNDL today).
    pub use super::X25519MlKem768 as KeyExchange;
    /// Recommended AEAD (256-bit key = 128-bit PQ security): `AES-256-GCM`.
    pub use crate::aes_gcm::Aes256Gcm as Aead;
    /// Recommended password KDF: `Argon2id`.
    pub use crate::argon2::Argon2Params as PasswordKdfParams;
    /// Recommended fast cryptographic hash & Merkle tree: `BLAKE3`.
    pub use crate::blake3::Blake3 as Hash;
    /// Recommended AEAD for random nonces (256-bit key, 192-bit nonce): `XChaCha20-Poly1305`.
    pub use crate::chacha20poly1305::XChaCha20Poly1305 as AeadRandomNonce;
    /// Recommended Pure PQ Digital Signature (NIST Category 3): `ML-DSA-65`.
    pub use crate::mldsa::MlDsa65 as Signature;
    /// High-security CNSA 2.0 PQ Digital Signature (NIST Category 5): `ML-DSA-87`.
    pub use crate::mldsa::MlDsa87 as SignatureHighSecurity;
    /// Recommended Pure PQ KEM (NIST Category 3): `ML-KEM-768`.
    pub use crate::mlkem::MlKem768 as Kem;
    /// High-security CNSA 2.0 PQ KEM (NIST Category 5): `ML-KEM-1024`.
    pub use crate::mlkem::MlKem1024 as KemHighSecurity;
}
