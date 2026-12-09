//! RFC 8032 Ed25519 digital signatures with constant-time signing and strict canonical verification.
//!
//! > **Post-Quantum Notice:** Standalone Ed25519 is classical-only. For new protocols and
//! > long-lived identities, prefer [`crate::mldsa::MlDsa65`] / [`crate::mldsa::MlDsa87`] or the
//! > hybrid [`crate::pq::Ed25519MlDsa65`].
//!
//! 100% `#![forbid(unsafe_code)]`. Strict verification rejects non-canonical encodings, `S >= L`,
//! and small-order keys/signatures to prevent signature malleability.

use core::fmt;
use core::hash::{Hash, Hasher};

use carbyne_rand::RngCore;

use crate::curve25519::{EdwardsPoint, scalar_is_canonical, scalar_mul_add, scalar_reduce_wide};
use crate::secret::{SecretBytes, Zeroize};
use crate::sha2::{Digest, Sha512};

/// Error returned when Ed25519 key decoding or signature verification fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ed25519Error {
    InvalidPublicKey,
    SmallOrderKey,
    InvalidSignature,
    VerificationFailed,
}

impl fmt::Display for Ed25519Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidPublicKey => "invalid or non-canonical Ed25519 public key",
            Self::SmallOrderKey => "Ed25519 public key has small order",
            Self::InvalidSignature => "invalid or non-canonical Ed25519 signature",
            Self::VerificationFailed => "Ed25519 signature verification failed",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for Ed25519Error {}

/// 64-byte RFC 8032 Ed25519 signature (`R || S`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519Signature([u8; 64]);

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ed25519Signature").field(&self.0).finish()
    }
}

impl Ed25519Signature {
    pub const LEN: usize = 64;

    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 64] {
        self.0
    }
}

/// 32-byte RFC 8032 Ed25519 verifying (public) key.
#[derive(Clone, Copy)]
pub struct Ed25519VerifyingKey {
    bytes: [u8; 32],
    point: EdwardsPoint,
}

impl fmt::Debug for Ed25519VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ed25519VerifyingKey")
            .field(&self.bytes)
            .finish()
    }
}

impl PartialEq for Ed25519VerifyingKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Ed25519VerifyingKey {}

impl Hash for Ed25519VerifyingKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl Ed25519VerifyingKey {
    /// IANA TLS 1.3 `SignatureScheme` codepoint for `ed25519` (RFC 8446).
    pub const TLS_SIGNATURE_SCHEME: u16 = 0x0807;

    pub const LEN: usize = 32;

    /// Decodes a canonical 32-byte Ed25519 public key, rejecting non-canonical encodings and
    /// small-order points.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Ed25519Error> {
        let point = EdwardsPoint::decompress(bytes).ok_or(Ed25519Error::InvalidPublicKey)?;
        if point.is_small_order().to_bool() {
            return Err(Ed25519Error::SmallOrderKey);
        }

        Ok(Self {
            bytes: *bytes,
            point,
        })
    }

    /// Parses an X.509 `SubjectPublicKeyInfo` DER containing an Ed25519 key (RFC 8410,
    /// OID `1.3.101.112` with absent parameters).
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, Ed25519Error> {
        let key_bytes = crate::asn1::parse_spki_no_params(spki_der, crate::asn1::oid::ED25519)
            .map_err(|_| Ed25519Error::InvalidPublicKey)?;
        if key_bytes.len() != Self::LEN {
            return Err(Ed25519Error::InvalidPublicKey);
        }

        let mut arr = [0u8; 32];
        arr.copy_from_slice(key_bytes);
        Self::from_bytes(&arr)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.bytes
    }

    /// Strict canonical Ed25519 signature verification (prevents malleability and cofactor
    /// ambiguity: requires canonical `R`, `S < L`, non-small-order public key `A`, and `[S]B == R + [k]A`).
    pub fn verify_strict(
        &self,
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), Ed25519Error> {
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&signature.0[..32]);
        s_bytes.copy_from_slice(&signature.0[32..64]);

        if !scalar_is_canonical(&s_bytes).to_bool() {
            return Err(Ed25519Error::InvalidSignature);
        }

        let r_point = EdwardsPoint::decompress(&r_bytes).ok_or(Ed25519Error::InvalidSignature)?;

        // k = SHA-512(R || A || M) mod L
        let mut h = Sha512::new();
        h.update(&r_bytes);
        h.update(&self.bytes);
        h.update(message);
        let k = scalar_reduce_wide(&h.finalize());

        // Check `S * B - k * A == R` (strict un-cofactored equation).
        let neg_a = self.point.neg();
        let expected_r = EdwardsPoint::vartime_double_scalar_mul(&s_bytes, &k, &neg_a);
        if expected_r.ct_eq(&r_point).to_bool() {
            Ok(())
        } else {
            Err(Ed25519Error::VerificationFailed)
        }
    }

    /// Verifies an Ed25519 signature using [`Self::verify_strict`] by default.
    #[inline]
    pub fn verify(&self, message: &[u8], signature: &Ed25519Signature) -> Result<(), Ed25519Error> {
        self.verify_strict(message, signature)
    }
}

/// 32-byte RFC 8032 Ed25519 signing (private) key seed (volatile-zeroized on [`Drop`]).
pub struct Ed25519SigningKey {
    seed: SecretBytes<32>,
    scalar: SecretBytes<32>,
    prefix: SecretBytes<32>,
    public: Ed25519VerifyingKey,
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Zeroize for Ed25519SigningKey {
    #[inline]
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.scalar.zeroize();
        self.prefix.zeroize();
    }
}

impl Drop for Ed25519SigningKey {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Ed25519SigningKey {
    pub const LEN: usize = 32;

    /// Generates an Ed25519 signing key from an explicit [`RngCore`].
    #[must_use]
    pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> Self {
        let mut raw = [0u8; 32];
        rng.fill_bytes(&mut raw);
        let sk = Self::from_bytes(&raw);
        raw.zeroize();
        sk
    }

    /// Expands a 32-byte RFC 8032 Ed25519 private seed into a signing keypair.
    #[must_use]
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        let _dit = crate::dit::DitGuard::enter();
        let mut h = Sha512::new();
        h.update(seed);
        let mut digest = Digest::finalize_in_place(&mut h);
        h.zeroize();

        let mut scalar = SecretBytes::<32>::zeroed();
        let mut prefix = SecretBytes::<32>::zeroed();
        scalar.expose_secret_mut().copy_from_slice(&digest[..32]);
        prefix.expose_secret_mut().copy_from_slice(&digest[32..64]);
        digest.zeroize();

        // RFC 8032 §5.1.5 clamping.
        let sc = scalar.expose_secret_mut();
        sc[0] &= 0xF8;
        sc[31] &= 0x3F;
        sc[31] |= 0x40;

        let pub_point = EdwardsPoint::scalar_mul_base(scalar.expose_secret());
        let pub_bytes = pub_point.compress();
        let public = Ed25519VerifyingKey {
            bytes: pub_bytes,
            point: pub_point,
        };

        let mut seed_secret = SecretBytes::<32>::zeroed();
        *seed_secret.expose_secret_mut() = *seed;

        Self {
            seed: seed_secret,
            scalar,
            prefix,
            public,
        }
    }

    /// Returns the corresponding [`Ed25519VerifyingKey`].
    #[must_use]
    #[inline]
    pub const fn verifying_key(&self) -> Ed25519VerifyingKey {
        self.public
    }

    /// Exposes the 32-byte seed.
    #[must_use]
    #[inline]
    pub const fn expose_seed(&self) -> &[u8; 32] {
        self.seed.expose_secret()
    }

    /// Deterministically signs `message` per RFC 8032 §5.1.6 in constant time.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let _dit = crate::dit::DitGuard::enter();
        // r = SHA-512(prefix || message) mod L
        let mut h_r = Sha512::new();
        h_r.update(self.prefix.expose_secret());
        h_r.update(message);
        let mut r_wide = Digest::finalize_in_place(&mut h_r);
        h_r.zeroize();
        let mut r = scalar_reduce_wide(&r_wide);
        r_wide.zeroize();

        let mut r_point = EdwardsPoint::scalar_mul_base(&r);
        let r_bytes = r_point.compress();
        r_point.zeroize();

        // k = SHA-512(R || A || message) mod L
        let mut h_k = Sha512::new();
        h_k.update(&r_bytes);
        h_k.update(&self.public.bytes);
        h_k.update(message);
        let k = scalar_reduce_wide(&h_k.finalize());

        // S = (r + k * a) mod L
        let s_bytes = scalar_mul_add(&k, self.scalar.expose_secret(), &r);
        r.zeroize();

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..64].copy_from_slice(&s_bytes);
        Ed25519Signature(sig)
    }
}
