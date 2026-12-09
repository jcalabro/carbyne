//! RFC 2104 HMAC (`Hmac<D>`, `HmacSha256`, `HmacSha384`, `HmacSha512`, `HmacSha3_256`).
//!
//! 100% `#![forbid(unsafe_code)]`, constant-time tag verification via [`crate::subtle::ct_eq`],
//! and volatile zeroization of padded key states on [`Drop`].

use core::fmt;

use crate::secret::Zeroize;
use crate::sha2::{Digest, Sha256, Sha384, Sha512};
use crate::sha3::{Sha3_256, Sha3_512};
use crate::subtle::{Choice, ct_eq};

/// Error returned when constant-time MAC authentication fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacError;

impl fmt::Display for MacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MAC authentication tag mismatch")
    }
}

impl core::error::Error for MacError {}

/// Maximum supported hash block size for stack-allocated HMAC key pads (`SHA3-224` = 144 bytes).
const MAX_BLOCK_LEN: usize = 144;

/// Streaming RFC 2104 HMAC parameterized over any [`Digest`].
#[derive(Clone)]
pub struct Hmac<D: Digest> {
    inner: D,
    outer: D,
}

impl<D: Digest> fmt::Debug for Hmac<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hmac").finish_non_exhaustive()
    }
}

impl<D: Digest> Zeroize for Hmac<D> {
    #[inline]
    fn zeroize(&mut self) {
        self.inner.zeroize();
        self.outer.zeroize();
    }
}

impl<D: Digest> Drop for Hmac<D> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<D: Digest> Hmac<D> {
    /// Initializes an HMAC state from an arbitrary-length `key`.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        const {
            assert!(D::BLOCK_LEN <= MAX_BLOCK_LEN);
            assert!(D::OUTPUT_LEN <= MAX_BLOCK_LEN);
        }

        let _dit = crate::dit::DitGuard::enter();
        let mut key_block = [0u8; MAX_BLOCK_LEN];
        let block_len = D::BLOCK_LEN;

        if key.len() > block_len {
            let mut hashed = D::digest(key);
            let h_bytes = hashed.as_ref();
            if let Some(dst) = key_block.get_mut(..h_bytes.len()) {
                dst.copy_from_slice(h_bytes);
            }

            hashed.zeroize();
        } else if let Some(dst) = key_block.get_mut(..key.len()) {
            dst.copy_from_slice(key);
        }

        let mut ipad = [0x36u8; MAX_BLOCK_LEN];
        let mut opad = [0x5Cu8; MAX_BLOCK_LEN];
        for i in 0..block_len {
            if let (Some(k), Some(ip), Some(op)) =
                (key_block.get(i), ipad.get_mut(i), opad.get_mut(i))
            {
                *ip ^= *k;
                *op ^= *k;
            }
        }

        let mut inner = D::new();
        let mut outer = D::new();
        if let Some(ip) = ipad.get(..block_len) {
            inner.update(ip);
        }

        if let Some(op) = opad.get(..block_len) {
            outer.update(op);
        }

        key_block.zeroize();
        ipad.zeroize();
        opad.zeroize();

        Self { inner, outer }
    }

    /// Absorbs `data` into the HMAC.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn finalize_in_place(&mut self) -> D::Output {
        let _dit = crate::dit::DitGuard::enter();
        let mut inner_hash = self.inner.finalize_in_place();
        self.outer.update(inner_hash.as_ref());
        inner_hash.zeroize();
        self.outer.finalize_in_place()
    }

    /// Finalizes and returns the authentication tag.
    #[must_use]
    #[inline]
    pub fn finalize(mut self) -> D::Output {
        self.finalize_in_place()
    }

    /// Computes the tag and compares it against `expected_tag` in constant time.
    pub fn verify(self, expected_tag: &[u8]) -> Choice {
        let mut actual = self.finalize();
        let eq = ct_eq(actual.as_ref(), expected_tag);
        actual.zeroize();
        eq
    }

    /// Computes the tag and verifies `expected_tag` in constant time, returning `Err(MacError)` on mismatch.
    pub fn verify_tag(self, expected_tag: &[u8]) -> Result<(), MacError> {
        if self.verify(expected_tag).to_bool() {
            Ok(())
        } else {
            Err(MacError)
        }
    }

    /// One-shot HMAC computation.
    #[must_use]
    #[inline]
    pub fn mac(key: &[u8], data: &[u8]) -> D::Output {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize()
    }

    /// One-shot constant-time HMAC verification returning [`Choice`].
    #[inline]
    pub fn verify_mac(key: &[u8], data: &[u8], expected_tag: &[u8]) -> Choice {
        let mut h = Self::new(key);
        h.update(data);
        h.verify(expected_tag)
    }

    /// One-shot constant-time HMAC verification returning `Result<(), MacError>`.
    #[inline]
    pub fn verify_mac_tag(key: &[u8], data: &[u8], expected_tag: &[u8]) -> Result<(), MacError> {
        if Self::verify_mac(key, data, expected_tag).to_bool() {
            Ok(())
        } else {
            Err(MacError)
        }
    }
}

/// HMAC-SHA256 (RFC 2104 + FIPS 180-4).
pub type HmacSha256 = Hmac<Sha256>;

/// HMAC-SHA384 (RFC 2104 + FIPS 180-4).
pub type HmacSha384 = Hmac<Sha384>;

/// HMAC-SHA512 (RFC 2104 + FIPS 180-4).
pub type HmacSha512 = Hmac<Sha512>;

/// HMAC-SHA3-256 (RFC 2104 + FIPS 202).
pub type HmacSha3_256 = Hmac<Sha3_256>;

/// HMAC-SHA3-512 (RFC 2104 + FIPS 202).
pub type HmacSha3_512 = Hmac<Sha3_512>;

/// One-shot HMAC-SHA256.
#[must_use]
#[inline]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    HmacSha256::mac(key, data)
}

/// One-shot HMAC-SHA384.
#[must_use]
#[inline]
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    HmacSha384::mac(key, data)
}

/// One-shot HMAC-SHA512.
#[must_use]
#[inline]
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    HmacSha512::mac(key, data)
}

/// One-shot HMAC-SHA3-256.
#[must_use]
#[inline]
pub fn hmac_sha3_256(key: &[u8], data: &[u8]) -> [u8; 32] {
    HmacSha3_256::mac(key, data)
}

/// One-shot HMAC-SHA3-512.
#[must_use]
#[inline]
pub fn hmac_sha3_512(key: &[u8], data: &[u8]) -> [u8; 64] {
    HmacSha3_512::mac(key, data)
}
