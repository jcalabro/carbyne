//! RFC 8439 `ChaCha20Poly1305` and draft-irtf-cfrg-xchacha `XChaCha20Poly1305` in-place AEADs.
//!
//! 100% `#![forbid(unsafe_code)]`, zero heap allocation, constant-time tag verification before
//! decryption, and volatile zeroization of keys and Poly1305 one-time keys on [`Drop`].

use core::fmt;

use rcore_bytes::ByteBuf;
use rcore_sys::CpuFeatures;

use crate::chacha20::{chacha20_block, chacha20_xor_in_place_with_features, hchacha20};
use crate::poly1305::Poly1305;
use crate::secret::{SecretBytes, Zeroize};
use crate::subtle::ct_eq_fixed;

/// AEAD encryption/decryption error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AeadError {
    /// Authentication tag verification failed (plaintext was not decrypted or was wiped).
    AuthenticationFailed,
    /// Input exceeds the cipher's maximum safe message length (counter overflow protection).
    MessageTooLong,
    /// Nonce length is invalid for the selected AEAD mode (e.g. empty nonce in GCM).
    InvalidNonceLength,
    /// Destination buffer does not have enough capacity to append the 16-byte tag.
    BufferTooSmall,
    /// Input ciphertext is shorter than the 16-byte authentication tag.
    CiphertextTooShort,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::AuthenticationFailed => "AEAD authentication tag mismatch",
            Self::MessageTooLong => "AEAD message exceeds maximum safe length",
            Self::InvalidNonceLength => "invalid AEAD nonce length",
            Self::BufferTooSmall => "buffer capacity insufficient for AEAD tag",
            Self::CiphertextTooShort => "ciphertext shorter than 16-byte authentication tag",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for AeadError {}

/// RFC 8439 maximum plaintext length: `(2^32 - 1) * 64` bytes (counter starts at 1).
const MAX_CHACHA_PLAINTEXT: u64 = ((1u64 << 32) - 1) * 64;

/// RFC 8439 ChaCha20-Poly1305 AEAD (256-bit key, 96-bit nonce, 128-bit tag).
///
/// For random nonces, prefer [`XChaCha20Poly1305`] (192-bit nonce) to eliminate birthday-bound
/// nonce collision risk.
pub struct ChaCha20Poly1305 {
    key: SecretBytes<32>,
    features: CpuFeatures,
}

impl fmt::Debug for ChaCha20Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaCha20Poly1305").finish_non_exhaustive()
    }
}

impl Zeroize for ChaCha20Poly1305 {
    #[inline]
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for ChaCha20Poly1305 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ChaCha20Poly1305 {
    pub const KEY_LEN: usize = 32;
    pub const NONCE_LEN: usize = 12;
    pub const TAG_LEN: usize = 16;

    /// Constructs a [`ChaCha20Poly1305`] cipher from a 32-byte key.
    #[must_use]
    #[inline]
    pub fn new(key: &[u8; 32]) -> Self {
        Self::with_features(key, CpuFeatures::cached())
    }

    /// Constructs a [`ChaCha20Poly1305`] cipher with an explicit [`CpuFeatures`] mask.
    #[must_use]
    #[inline]
    pub fn with_features(key: &[u8; 32], features: CpuFeatures) -> Self {
        let mut sk = SecretBytes::<32>::zeroed();
        sk.expose_secret_mut().copy_from_slice(key);
        Self {
            key: sk,
            features: features.intersection(CpuFeatures::cached()),
        }
    }

    /// Encrypts `buffer` in-place and returns the detached 16-byte authentication tag.
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        if (buffer.len() as u64) > MAX_CHACHA_PLAINTEXT {
            return Err(AeadError::MessageTooLong);
        }
        let key = self.key.expose_secret();
        let mut otk_block = chacha20_block(key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&otk_block[..32]);
        otk_block.zeroize();

        chacha20_xor_in_place_with_features(key, 1, nonce, buffer, self.features);

        let tag = compute_poly1305_tag(&otk, aad, buffer);
        otk.zeroize();
        Ok(tag)
    }

    /// Verifies `tag` in constant time and decrypts `buffer` in-place only if authentic.
    ///
    /// On authentication failure, `buffer` is NOT decrypted (preventing unauthenticated plaintext
    /// release).
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        if (buffer.len() as u64) > MAX_CHACHA_PLAINTEXT {
            return Err(AeadError::MessageTooLong);
        }
        let key = self.key.expose_secret();
        let mut otk_block = chacha20_block(key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&otk_block[..32]);
        otk_block.zeroize();

        let mut expected = compute_poly1305_tag(&otk, aad, buffer);
        otk.zeroize();
        let ok = ct_eq_fixed(&expected, tag).to_bool();
        expected.zeroize();
        if !ok {
            return Err(AeadError::AuthenticationFailed);
        }

        chacha20_xor_in_place_with_features(key, 1, nonce, buffer, self.features);
        Ok(())
    }

    /// Encrypts `buf` in-place and appends the 16-byte authentication tag.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        if buf.remaining() < Self::TAG_LEN {
            return Err(AeadError::BufferTooSmall);
        }
        let tag = self.encrypt_in_place_detached(nonce, aad, buf.as_mut_bytes())?;
        let _ = buf.put_slice(&tag).map_err(|_| AeadError::BufferTooSmall)?;
        Ok(())
    }

    /// Verifies and strips the trailing 16-byte tag, decrypting `buf` in-place on success.
    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        let total = buf.len();
        if total < Self::TAG_LEN {
            return Err(AeadError::CiphertextTooShort);
        }
        let ct_len = total - Self::TAG_LEN;
        let mut tag = [0u8; 16];
        if let Some(t) = buf.as_bytes().get(ct_len..) {
            tag.copy_from_slice(t);
        }
        let ct_slice = buf
            .as_mut_bytes()
            .get_mut(..ct_len)
            .ok_or(AeadError::CiphertextTooShort)?;
        self.decrypt_in_place_detached(nonce, aad, ct_slice, &tag)?;
        buf.truncate(ct_len);
        Ok(())
    }
}

/// Extended-nonce XChaCha20-Poly1305 AEAD (256-bit key, 192-bit nonce, 128-bit tag).
///
/// Recommended for applications generating random nonces per message (256-bit key provides
/// 128-bit post-quantum security against Grover's algorithm).
pub struct XChaCha20Poly1305 {
    key: SecretBytes<32>,
    features: CpuFeatures,
}

impl fmt::Debug for XChaCha20Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XChaCha20Poly1305").finish_non_exhaustive()
    }
}

impl Zeroize for XChaCha20Poly1305 {
    #[inline]
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for XChaCha20Poly1305 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl XChaCha20Poly1305 {
    pub const KEY_LEN: usize = 32;
    pub const NONCE_LEN: usize = 24;
    pub const TAG_LEN: usize = 16;

    /// Constructs an [`XChaCha20Poly1305`] cipher from a 32-byte key.
    #[must_use]
    #[inline]
    pub fn new(key: &[u8; 32]) -> Self {
        Self::with_features(key, CpuFeatures::cached())
    }

    /// Constructs an [`XChaCha20Poly1305`] cipher with an explicit [`CpuFeatures`] mask.
    #[must_use]
    #[inline]
    pub fn with_features(key: &[u8; 32], features: CpuFeatures) -> Self {
        let mut sk = SecretBytes::<32>::zeroed();
        sk.expose_secret_mut().copy_from_slice(key);
        Self {
            key: sk,
            features: features.intersection(CpuFeatures::cached()),
        }
    }

    fn derive_sub(&self, nonce: &[u8; 24]) -> (ChaCha20Poly1305, [u8; 12]) {
        let mut n16 = [0u8; 16];
        n16.copy_from_slice(&nonce[..16]);
        let mut subkey = hchacha20(self.key.expose_secret(), &n16);
        let mut subnonce = [0u8; 12];
        subnonce[4..12].copy_from_slice(&nonce[16..24]);
        let inner = ChaCha20Poly1305::with_features(&subkey, self.features);
        subkey.zeroize();
        (inner, subnonce)
    }

    /// Encrypts `buffer` in-place with a 24-byte nonce and returns the detached 16-byte tag.
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        let (inner, subnonce) = self.derive_sub(nonce);
        inner.encrypt_in_place_detached(&subnonce, aad, buffer)
    }

    /// Verifies `tag` in constant time and decrypts `buffer` in-place only if authentic.
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        let (inner, subnonce) = self.derive_sub(nonce);
        inner.decrypt_in_place_detached(&subnonce, aad, buffer, tag)
    }

    /// Encrypts `buf` in-place and appends the 16-byte authentication tag.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        let (inner, subnonce) = self.derive_sub(nonce);
        inner.encrypt_in_place(&subnonce, aad, buf)
    }

    /// Verifies and strips the trailing 16-byte tag, decrypting `buf` in-place on success.
    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        let (inner, subnonce) = self.derive_sub(nonce);
        inner.decrypt_in_place(&subnonce, aad, buf)
    }
}

fn compute_poly1305_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update_padded(aad);
    mac.update_padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(&lens);
    mac.finalize()
}
