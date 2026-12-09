//! NIST SP 800-38D `Aes256Gcm` and `Aes128Gcm` in-place authenticated encryption.
//!
//! - Prefer [`Aes256Gcm`] (256-bit key = 128-bit post-quantum security against Grover's algorithm).
//! - [`Aes128Gcm`] is provided for TLS 1.3 (`TLS_AES_128_GCM_SHA256`) interoperability.
//! - Supports both standard 96-bit nonces and arbitrary non-empty nonces (`*_var_nonce`), handles
//!   32-bit `inc32(J0)` counter wrap cleanly, verifies tags in constant time BEFORE decrypting,
//!   and volatile-zeroizes all key schedules and GHASH powers on [`Drop`].
//!
//! 100% `#![forbid(unsafe_code)]`.

use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_sys::CpuFeatures;

use crate::aes::{Aes128, Aes256};
pub use crate::chacha20poly1305::{
    AeadError, AeadKey128, AeadKey256, AeadTag, CounterNonce96, Nonce96,
};
use crate::ghash::GhashTable;
use crate::secret::Zeroize;
use crate::subtle::ct_eq_fixed;

/// NIST SP 800-38D §5.2.1.1 maximum plaintext length: `(2^39 - 256) / 8 = 2^36 - 32` bytes.
const MAX_GCM_PLAINTEXT: u64 = (1u64 << 36) - 32;

/// NIST SP 800-38D §5.2.1.1 maximum AAD or IV length: `(2^64 - 1) / 8 = 2^61 - 1` bytes.
const MAX_GCM_AAD_OR_IV: u64 = (1u64 << 61) - 1;

/// NIST SP 800-38D AES-256-GCM AEAD (256-bit key, 96-bit standard nonce, 128-bit tag).
pub struct Aes256Gcm {
    cipher: Aes256,
    ghash_proto: GhashTable,
}

const _: () = assert!(size_of::<Aes256Gcm>() <= 384);

impl fmt::Debug for Aes256Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes256Gcm").finish_non_exhaustive()
    }
}

impl Zeroize for Aes256Gcm {
    #[inline]
    fn zeroize(&mut self) {
        self.cipher.zeroize();
        self.ghash_proto.zeroize();
    }
}

impl Drop for Aes256Gcm {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Aes256Gcm {
    pub const KEY_LEN: usize = 32;
    pub const NONCE_LEN: usize = 12;
    pub const TAG_LEN: usize = 16;

    /// Constructs an [`Aes256Gcm`] instance from a typed auto-zeroizing [`AeadKey256`].
    #[must_use]
    #[inline]
    pub fn from_key(key: &AeadKey256) -> Self {
        Self::new(key.expose_secret())
    }

    /// Encrypts `buffer` in-place using typed [`Nonce96`] and returns a constant-time [`AeadTag`].
    #[inline]
    pub fn seal_in_place(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadError> {
        self.encrypt_in_place_detached(nonce.as_bytes(), aad, buffer)
            .map(AeadTag::from_bytes)
    }

    /// Authenticates `tag` in constant time and decrypts `buffer` in-place using typed [`Nonce96`].
    #[inline]
    pub fn open_in_place(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
        tag: AeadTag,
    ) -> Result<(), AeadError> {
        self.decrypt_in_place_detached(nonce.as_bytes(), aad, buffer, tag.as_bytes())
    }

    /// Constructs an [`Aes256Gcm`] instance using the best detected CPU ISA.
    #[must_use]
    #[inline]
    pub fn new(key: &[u8; 32]) -> Self {
        Self::with_features(key, CpuFeatures::cached())
    }

    /// Constructs an [`Aes256Gcm`] instance with an explicit [`CpuFeatures`] mask.
    #[must_use]
    pub fn with_features(key: &[u8; 32], features: CpuFeatures) -> Self {
        let _dit = crate::dit::DitGuard::enter();
        let features = features.intersection(CpuFeatures::cached());
        let cipher = Aes256::with_features(key, features);
        let mut h = cipher.encrypt_block([0u8; 16]);
        let ghash_proto = GhashTable::new(&h);
        h.zeroize();

        Self {
            cipher,
            ghash_proto,
        }
    }

    /// Encrypts `buffer` in-place with a 96-bit nonce and returns the 16-byte tag.
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        self.encrypt_in_place_detached_var_nonce(nonce, aad, buffer)
    }

    /// Verifies `tag` in constant time and decrypts `buffer` in-place only if authentic.
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        self.decrypt_in_place_detached_var_nonce(nonce, aad, buffer, tag)
    }

    /// Encrypts `buffer` in-place with any valid non-empty nonce (`1 <= nonce.len() <= 2^61 - 1`).
    pub fn encrypt_in_place_detached_var_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        if nonce.is_empty() || (nonce.len() as u64) > MAX_GCM_AAD_OR_IV {
            return Err(AeadError::InvalidNonceLength);
        }

        if (buffer.len() as u64) > MAX_GCM_PLAINTEXT || (aad.len() as u64) > MAX_GCM_AAD_OR_IV {
            return Err(AeadError::MessageTooLong);
        }

        let _dit = crate::dit::DitGuard::enter();
        let mut j0 = compute_j0(&self.ghash_proto, self.cipher.features(), nonce);
        let (mut iv_prefix, mut j0_ctr) = split_j0(&j0);
        let mut tag_mask = self.cipher.encrypt_block(j0);
        j0.zeroize();

        let mut tag = self.cipher.ctr32_ghash_encrypt_in_place(
            &self.ghash_proto,
            iv_prefix,
            j0_ctr.wrapping_add(1),
            aad,
            buffer,
        );

        iv_prefix.zeroize();
        j0_ctr.zeroize();

        for (t, &m) in tag.iter_mut().zip(tag_mask.iter()) {
            *t ^= m;
        }

        tag_mask.zeroize();
        Ok(tag)
    }

    /// Verifies `tag` in constant time and decrypts `buffer` in-place with any non-empty nonce.
    pub fn decrypt_in_place_detached_var_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        if nonce.is_empty() || (nonce.len() as u64) > MAX_GCM_AAD_OR_IV {
            return Err(AeadError::InvalidNonceLength);
        }

        if (buffer.len() as u64) > MAX_GCM_PLAINTEXT || (aad.len() as u64) > MAX_GCM_AAD_OR_IV {
            return Err(AeadError::MessageTooLong);
        }

        let _dit = crate::dit::DitGuard::enter();
        let mut j0 = compute_j0(&self.ghash_proto, self.cipher.features(), nonce);
        let (mut iv_prefix, mut j0_ctr) = split_j0(&j0);
        let mut tag_mask = self.cipher.encrypt_block(j0);
        j0.zeroize();

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if let Some(mut expected) = self.cipher.ctr32_ghash_decrypt_in_place_hw(
            &self.ghash_proto,
            iv_prefix,
            j0_ctr.wrapping_add(1),
            aad,
            buffer,
        ) {
            for (t, &m) in expected.iter_mut().zip(tag_mask.iter()) {
                *t ^= m;
            }

            tag_mask.zeroize();
            let ok = ct_eq_fixed(&expected, tag).to_bool();
            expected.zeroize();

            if !ok {
                self.cipher
                    .ctr32_xor_in_place(iv_prefix, j0_ctr.wrapping_add(1), buffer);
                iv_prefix.zeroize();
                j0_ctr.zeroize();
                return Err(AeadError::AuthenticationFailed);
            }

            iv_prefix.zeroize();
            j0_ctr.zeroize();
            return Ok(());
        }

        let mut expected = compute_gcm_tag(
            &self.ghash_proto,
            self.cipher.features(),
            aad,
            buffer,
            &tag_mask,
        );

        tag_mask.zeroize();
        let ok = ct_eq_fixed(&expected, tag).to_bool();
        expected.zeroize();

        if !ok {
            iv_prefix.zeroize();
            j0_ctr.zeroize();
            return Err(AeadError::AuthenticationFailed);
        }

        self.cipher
            .ctr32_xor_in_place(iv_prefix, j0_ctr.wrapping_add(1), buffer);
        iv_prefix.zeroize();
        j0_ctr.zeroize();
        Ok(())
    }

    /// Encrypts `buf` in-place and appends the 16-byte authentication tag.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        self.encrypt_in_place_var_nonce(nonce, aad, buf)
    }

    /// Encrypts `buf` in-place with a variable-length nonce and appends the 16-byte tag.
    pub fn encrypt_in_place_var_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        if buf.remaining() < Self::TAG_LEN {
            return Err(AeadError::BufferTooSmall);
        }

        let tag = self.encrypt_in_place_detached_var_nonce(nonce, aad, buf.as_mut_bytes())?;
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
        self.decrypt_in_place_var_nonce(nonce, aad, buf)
    }

    /// Verifies and strips the trailing 16-byte tag with a variable-length nonce.
    pub fn decrypt_in_place_var_nonce(
        &self,
        nonce: &[u8],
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
        self.decrypt_in_place_detached_var_nonce(nonce, aad, ct_slice, &tag)?;
        buf.truncate(ct_len);
        Ok(())
    }
}

/// NIST SP 800-38D AES-128-GCM AEAD (128-bit key, 96-bit standard nonce, 128-bit tag).
///
/// Provided for TLS 1.3 (`TLS_AES_128_GCM_SHA256`) compatibility. For new applications, prefer
/// [`Aes256Gcm`] for 128-bit post-quantum security margin.
pub struct Aes128Gcm {
    cipher: Aes128,
    ghash_proto: GhashTable,
}

impl fmt::Debug for Aes128Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes128Gcm").finish_non_exhaustive()
    }
}

impl Zeroize for Aes128Gcm {
    #[inline]
    fn zeroize(&mut self) {
        self.cipher.zeroize();
        self.ghash_proto.zeroize();
    }
}

impl Drop for Aes128Gcm {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Aes128Gcm {
    pub const KEY_LEN: usize = 16;
    pub const NONCE_LEN: usize = 12;
    pub const TAG_LEN: usize = 16;

    /// Constructs an [`Aes128Gcm`] instance from a typed auto-zeroizing [`AeadKey128`].
    #[must_use]
    #[inline]
    pub fn from_key(key: &AeadKey128) -> Self {
        Self::new(key.expose_secret())
    }

    /// Encrypts `buffer` in-place using typed [`Nonce96`] and returns a constant-time [`AeadTag`].
    #[inline]
    pub fn seal_in_place(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadError> {
        self.encrypt_in_place_detached(nonce.as_bytes(), aad, buffer)
            .map(AeadTag::from_bytes)
    }

    /// Authenticates `tag` in constant time and decrypts `buffer` in-place using typed [`Nonce96`].
    #[inline]
    pub fn open_in_place(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
        tag: AeadTag,
    ) -> Result<(), AeadError> {
        self.decrypt_in_place_detached(nonce.as_bytes(), aad, buffer, tag.as_bytes())
    }

    #[must_use]
    #[inline]
    pub fn new(key: &[u8; 16]) -> Self {
        Self::with_features(key, CpuFeatures::cached())
    }

    #[must_use]
    pub fn with_features(key: &[u8; 16], features: CpuFeatures) -> Self {
        let _dit = crate::dit::DitGuard::enter();
        let features = features.intersection(CpuFeatures::cached());
        let cipher = Aes128::with_features(key, features);
        let mut h = cipher.encrypt_block([0u8; 16]);
        let ghash_proto = GhashTable::new(&h);
        h.zeroize();

        Self {
            cipher,
            ghash_proto,
        }
    }

    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        self.encrypt_in_place_detached_var_nonce(nonce, aad, buffer)
    }

    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        self.decrypt_in_place_detached_var_nonce(nonce, aad, buffer, tag)
    }

    pub fn encrypt_in_place_detached_var_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        if nonce.is_empty() || (nonce.len() as u64) > MAX_GCM_AAD_OR_IV {
            return Err(AeadError::InvalidNonceLength);
        }

        if (buffer.len() as u64) > MAX_GCM_PLAINTEXT || (aad.len() as u64) > MAX_GCM_AAD_OR_IV {
            return Err(AeadError::MessageTooLong);
        }

        let _dit = crate::dit::DitGuard::enter();
        let mut j0 = compute_j0(&self.ghash_proto, self.cipher.features(), nonce);
        let (mut iv_prefix, mut j0_ctr) = split_j0(&j0);
        let mut tag_mask = self.cipher.encrypt_block(j0);
        j0.zeroize();

        let mut tag = self.cipher.ctr32_ghash_encrypt_in_place(
            &self.ghash_proto,
            iv_prefix,
            j0_ctr.wrapping_add(1),
            aad,
            buffer,
        );

        iv_prefix.zeroize();
        j0_ctr.zeroize();

        for (t, &m) in tag.iter_mut().zip(tag_mask.iter()) {
            *t ^= m;
        }

        tag_mask.zeroize();
        Ok(tag)
    }

    pub fn decrypt_in_place_detached_var_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        if nonce.is_empty() || (nonce.len() as u64) > MAX_GCM_AAD_OR_IV {
            return Err(AeadError::InvalidNonceLength);
        }

        if (buffer.len() as u64) > MAX_GCM_PLAINTEXT || (aad.len() as u64) > MAX_GCM_AAD_OR_IV {
            return Err(AeadError::MessageTooLong);
        }

        let _dit = crate::dit::DitGuard::enter();
        let mut j0 = compute_j0(&self.ghash_proto, self.cipher.features(), nonce);
        let (mut iv_prefix, mut j0_ctr) = split_j0(&j0);
        let mut tag_mask = self.cipher.encrypt_block(j0);
        j0.zeroize();

        #[cfg(all(not(miri), target_arch = "x86_64"))]
        if let Some(mut expected) = self.cipher.ctr32_ghash_decrypt_in_place_hw(
            &self.ghash_proto,
            iv_prefix,
            j0_ctr.wrapping_add(1),
            aad,
            buffer,
        ) {
            for (t, &m) in expected.iter_mut().zip(tag_mask.iter()) {
                *t ^= m;
            }

            tag_mask.zeroize();
            let ok = ct_eq_fixed(&expected, tag).to_bool();
            expected.zeroize();

            if !ok {
                self.cipher
                    .ctr32_xor_in_place(iv_prefix, j0_ctr.wrapping_add(1), buffer);
                iv_prefix.zeroize();
                j0_ctr.zeroize();
                return Err(AeadError::AuthenticationFailed);
            }

            iv_prefix.zeroize();
            j0_ctr.zeroize();
            return Ok(());
        }

        let mut expected = compute_gcm_tag(
            &self.ghash_proto,
            self.cipher.features(),
            aad,
            buffer,
            &tag_mask,
        );

        tag_mask.zeroize();
        let ok = ct_eq_fixed(&expected, tag).to_bool();
        expected.zeroize();

        if !ok {
            iv_prefix.zeroize();
            j0_ctr.zeroize();
            return Err(AeadError::AuthenticationFailed);
        }

        self.cipher
            .ctr32_xor_in_place(iv_prefix, j0_ctr.wrapping_add(1), buffer);
        iv_prefix.zeroize();
        j0_ctr.zeroize();
        Ok(())
    }

    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        self.encrypt_in_place_var_nonce(nonce, aad, buf)
    }

    pub fn encrypt_in_place_var_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        if buf.remaining() < Self::TAG_LEN {
            return Err(AeadError::BufferTooSmall);
        }

        let tag = self.encrypt_in_place_detached_var_nonce(nonce, aad, buf.as_mut_bytes())?;
        let _ = buf.put_slice(&tag).map_err(|_| AeadError::BufferTooSmall)?;
        Ok(())
    }

    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<(), AeadError> {
        self.decrypt_in_place_var_nonce(nonce, aad, buf)
    }

    pub fn decrypt_in_place_var_nonce(
        &self,
        nonce: &[u8],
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
        self.decrypt_in_place_detached_var_nonce(nonce, aad, ct_slice, &tag)?;
        buf.truncate(ct_len);
        Ok(())
    }
}

#[inline]
fn compute_j0(ghash_proto: &GhashTable, features: CpuFeatures, nonce: &[u8]) -> [u8; 16] {
    if nonce.len() == 12 {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        return j0;
    }

    ghash_proto.hash_gcm_iv(features, nonce)
}

#[inline]
fn split_j0(j0: &[u8; 16]) -> ([u8; 12], u32) {
    let mut prefix = [0u8; 12];
    prefix.copy_from_slice(&j0[..12]);
    let ctr = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
    (prefix, ctr)
}

#[inline]
fn compute_gcm_tag(
    ghash_proto: &GhashTable,
    features: CpuFeatures,
    aad: &[u8],
    ct: &[u8],
    tag_mask: &[u8; 16],
) -> [u8; 16] {
    let mut tag = ghash_proto.hash_gcm_aead(features, aad, ct);
    for (t, &m) in tag.iter_mut().zip(tag_mask.iter()) {
        *t ^= m;
    }

    tag
}
