//! RFC 7748 X25519 Elliptic-Curve Diffie-Hellman (constant-time Montgomery ladder).
//!
//! > **Post-Quantum Notice:** Standalone X25519 is vulnerable to Harvest-Now-Decrypt-Later
//! > (HNDL) quantum attacks via Shor's algorithm. For new protocols and TLS key exchange, prefer
//! > [`crate::pq::X25519MlKem768`] (hybrid PQ + classical) or [`crate::mlkem::MlKem768`].
//!
//! 100% `#![forbid(unsafe_code)]`, constant-time scalar multiplication, and explicit rejection of
//! all-zero shared secrets from low-order/small-order peer public keys (RFC 7748 §6.1).

use core::fmt;

use carbyne_rand::RngCore;

use crate::asn1::DerError;
use crate::curve25519::{EdwardsPoint, Fe};
use crate::secret::{SecretBytes, Zeroize};
use crate::subtle::{Choice, ct_eq_fixed};

/// Error returned when X25519 Diffie-Hellman yields the all-zero low-order shared secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LowOrderPointError;

impl fmt::Display for LowOrderPointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519 peer public key produced an all-zero low-order shared secret")
    }
}

impl core::error::Error for LowOrderPointError {}

/// RFC 7748 X25519 public key (32 bytes, Montgomery u-coordinate).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct X25519PublicKey([u8; 32]);

impl fmt::Debug for X25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("X25519PublicKey").field(&self.0).finish()
    }
}

impl X25519PublicKey {
    /// IANA TLS 1.3 `NamedGroup` codepoint for `x25519` (RFC 8446).
    pub const TLS_NAMED_GROUP: u16 = 0x001D;

    pub const LEN: usize = 32;

    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses an X.509 `SubjectPublicKeyInfo` DER containing an X25519 public key (RFC 8410,
    /// OID `1.3.101.110` with absent parameters).
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, DerError> {
        let key_bytes = crate::asn1::parse_spki_no_params(spki_der, crate::asn1::oid::X25519)?;
        if key_bytes.len() != Self::LEN {
            return Err(DerError::InvalidBitString);
        }

        let mut arr = [0u8; 32];
        arr.copy_from_slice(key_bytes);
        Ok(Self(arr))
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// RFC 7748 X25519 shared secret (32 bytes, volatile-zeroized on [`Drop`]).
pub struct X25519SharedSecret(SecretBytes<32>);

impl fmt::Debug for X25519SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519SharedSecret([REDACTED])")
    }
}

impl Zeroize for X25519SharedSecret {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl crate::subtle::ConstantTimeEq for X25519SharedSecret {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_fixed(self.0.expose_secret(), other.0.expose_secret())
    }
}

impl X25519SharedSecret {
    pub const LEN: usize = 32;

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

/// RFC 7748 X25519 secret scalar (32 bytes, volatile-zeroized on [`Drop`]).
pub struct X25519SecretKey(SecretBytes<32>);

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519SecretKey([REDACTED])")
    }
}

impl Zeroize for X25519SecretKey {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for X25519SecretKey {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl X25519SecretKey {
    pub const LEN: usize = 32;

    /// Generates an X25519 secret key from an explicit [`RngCore`].
    #[must_use]
    pub fn generate<R: RngCore + ?Sized>(rng: &mut R) -> Self {
        let mut secret = SecretBytes::<32>::zeroed();
        rng.fill_bytes(secret.expose_secret_mut());
        Self(secret)
    }

    /// Constructs a secret key from 32 raw bytes (clamping is applied during scalar mult).
    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// Exposes the raw 32-byte secret key material.
    #[must_use]
    #[inline]
    pub const fn expose_bytes(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }

    /// Derives the corresponding X25519 public key (`X25519(self, 9)`) using the precomputed
    /// fixed-base Edwards table + RFC 7748 §4.1 birational map `u = (Z + Y)/(Z - Y) mod p`.
    #[must_use]
    pub fn public_key(&self) -> X25519PublicKey {
        let _dit = crate::dit::DitGuard::enter();
        let mut k = *self.0.expose_secret();
        k[0] &= 0xF8;
        k[31] &= 0x7F;
        k[31] |= 0x40;
        let mut pt = EdwardsPoint::scalar_mul_base(&k);
        k.zeroize();
        let u = pt.montgomery_u();
        pt.zeroize();
        X25519PublicKey(u)
    }

    /// Performs X25519 Diffie-Hellman with `peer`, returning `Err(LowOrderPointError)` if the
    /// result is the all-zero point (RFC 7748 §6.1).
    pub fn diffie_hellman(
        &self,
        peer: &X25519PublicKey,
    ) -> Result<X25519SharedSecret, LowOrderPointError> {
        let mut secret = SecretBytes::<32>::zeroed();
        *secret.expose_secret_mut() = x25519_raw(self.0.expose_secret(), &peer.0);
        let is_zero = ct_eq_fixed(secret.expose_secret(), &[0u8; 32]);
        if is_zero.to_bool() {
            return Err(LowOrderPointError);
        }

        Ok(X25519SharedSecret(secret))
    }
}

/// Low-level RFC 7748 `X25519(k, u)` Montgomery ladder (constant-time, returns raw 32 bytes).
///
/// Prefer [`X25519SecretKey::diffie_hellman`], which enforces the all-zero low-order check.
#[must_use]
#[allow(clippy::indexing_slicing, clippy::many_single_char_names)]
pub fn x25519_raw(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let _dit = crate::dit::DitGuard::enter();
    let mut k = *scalar;
    // RFC 7748 §5 clamping.
    k[0] &= 0xF8;
    k[31] &= 0x7F;
    k[31] |= 0x40;

    // Bit 255 of `u` is cleared by `Fe::from_bytes`.
    let x_1 = Fe::from_bytes(u_bytes);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;

    let mut swap = 0u8;

    for t in (0..255usize).rev() {
        let k_t = (k[t >> 3] >> (t & 7)) & 1;
        let do_swap = Choice::from_u8(swap ^ k_t);
        Fe::ct_swap_pair(&mut x_2, &mut x_3, &mut z_2, &mut z_3, do_swap);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.square();
        let b = x_2.sub_unreduced(z_2);
        let bb = b.square();
        let e = aa.sub_unreduced(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub_unreduced(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);

        x_3 = da.add(cb).square();
        z_3 = x_1.mul(da.sub_unreduced(cb).square());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_small(121_665)));
    }

    Fe::ct_swap_pair(
        &mut x_2,
        &mut x_3,
        &mut z_2,
        &mut z_3,
        Choice::from_u8(swap),
    );

    swap.zeroize();

    let out = x_2.mul(z_2.invert()).to_bytes();
    k.zeroize();
    x_2.zeroize();
    z_2.zeroize();
    x_3.zeroize();
    z_3.zeroize();
    out
}
