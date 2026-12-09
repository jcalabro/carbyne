//! RFC 5869 HKDF (HMAC-based Extract-and-Expand Key Derivation Function).
//!
//! 100% `#![forbid(unsafe_code)]`, zero heap allocation, and volatile zeroization of extracted
//! pseudorandom keys (`Hkdf<D>`) on [`Drop`].

use core::fmt;

use crate::hmac::Hmac;
use crate::secret::Zeroize;
use crate::sha2::{Digest, Sha256, Sha384, Sha512};

/// Error returned when HKDF output length exceeds `255 * HashLen` (RFC 5869 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HkdfLengthError;

impl fmt::Display for HkdfLengthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HKDF output length exceeds 255 * HashLen")
    }
}

impl core::error::Error for HkdfLengthError {}

/// Extracted HKDF pseudorandom key (`PRK`) parameterized over a [`Digest`].
///
/// Automatically volatile-zeroizes its PRK bytes on [`Drop`].
pub struct Hkdf<D: Digest> {
    prk: D::Output,
}

impl<D: Digest> fmt::Debug for Hkdf<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hkdf").finish_non_exhaustive()
    }
}

impl<D: Digest> Zeroize for Hkdf<D> {
    #[inline]
    fn zeroize(&mut self) {
        self.prk.zeroize();
    }
}

impl<D: Digest> Drop for Hkdf<D> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<D: Digest> Hkdf<D> {
    /// Runs `HKDF-Extract(salt, ikm)`.
    ///
    /// Per RFC 5869 §2.2, passing `None` or an empty salt uses `HashLen` zero bytes.
    #[must_use]
    pub fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> Self {
        let prk = match salt {
            Some(s) if !s.is_empty() => Hmac::<D>::mac(s, ikm),
            _ => Hmac::<D>::mac(D::ZERO_OUTPUT.as_ref(), ikm),
        };

        Self { prk }
    }

    /// Constructs an [`Hkdf`] directly from a pre-extracted pseudorandom key (`PRK`).
    #[must_use]
    #[inline]
    pub const fn from_prk(prk: D::Output) -> Self {
        Self { prk }
    }

    /// Exposes the extracted `PRK` bytes (e.g. for TLS 1.3 key schedule handoffs).
    #[must_use]
    #[inline]
    pub fn prk_bytes(&self) -> &[u8] {
        self.prk.as_ref()
    }

    /// Runs `HKDF-Expand(PRK, info, okm.len())` into `okm`.
    pub fn expand(&self, info: &[u8], okm: &mut [u8]) -> Result<(), HkdfLengthError> {
        self.expand_multi(&[info], okm)
    }

    /// Runs `HKDF-Expand` with multiple concatenated `info` slices (zero intermediate copies).
    pub fn expand_multi(&self, infos: &[&[u8]], okm: &mut [u8]) -> Result<(), HkdfLengthError> {
        let max_len = 255usize.saturating_mul(D::OUTPUT_LEN);
        if okm.len() > max_len {
            return Err(HkdfLengthError);
        }

        if okm.is_empty() {
            return Ok(());
        }

        let _dit = crate::dit::DitGuard::enter();
        let base_mac = Hmac::<D>::new(self.prk.as_ref());
        let mut prev = D::ZERO_OUTPUT;
        let mut has_prev = false;
        let mut counter: u8 = 1;
        let mut written = 0usize;

        while written < okm.len() {
            let mut mac = base_mac.clone();
            if has_prev {
                mac.update(prev.as_ref());
            }

            for &part in infos {
                mac.update(part);
            }

            mac.update(&[counter]);
            prev = mac.finalize();

            let take = D::OUTPUT_LEN.min(okm.len() - written);
            if let (Some(dst), Some(src)) = (
                okm.get_mut(written..written + take),
                prev.as_ref().get(..take),
            ) {
                dst.copy_from_slice(src);
            }

            has_prev = true;
            written += take;
            counter = counter.wrapping_add(1);
        }

        prev.zeroize();
        Ok(())
    }

    /// Runs `HKDF-Expand` in-place into a zeroize-on-drop [`SecretBytes<N>`].
    pub fn expand_array<const N: usize>(
        &self,
        info: &[u8],
    ) -> Result<crate::secret::SecretBytes<N>, HkdfLengthError> {
        let mut out = crate::secret::SecretBytes::<N>::zeroed();
        self.expand(info, out.expose_secret_mut())?;
        Ok(out)
    }

    /// Runs `HKDF-Expand` over multiple `info` slices in-place into a zeroize-on-drop [`SecretBytes<N>`].
    pub fn expand_multi_array<const N: usize>(
        &self,
        infos: &[&[u8]],
    ) -> Result<crate::secret::SecretBytes<N>, HkdfLengthError> {
        let mut out = crate::secret::SecretBytes::<N>::zeroed();
        self.expand_multi(infos, out.expose_secret_mut())?;
        Ok(out)
    }

    /// One-shot `HKDF-Extract` followed by `HKDF-Expand`.
    pub fn derive(
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        okm: &mut [u8],
    ) -> Result<(), HkdfLengthError> {
        let hkdf = Self::extract(salt, ikm);
        hkdf.expand(info, okm)
    }
}

/// HKDF-SHA256 (RFC 5869 + FIPS 180-4).
pub type HkdfSha256 = Hkdf<Sha256>;

/// HKDF-SHA384 (RFC 5869 + FIPS 180-4).
pub type HkdfSha384 = Hkdf<Sha384>;

/// HKDF-SHA512 (RFC 5869 + FIPS 180-4).
pub type HkdfSha512 = Hkdf<Sha512>;
