//! RFC 8439 `ChaCha20Poly1305` and draft-irtf-cfrg-xchacha `XChaCha20Poly1305` in-place AEADs.
//!
//! 100% `#![forbid(unsafe_code)]`, zero heap allocation, constant-time tag verification before
//! decryption, and volatile zeroization of keys and Poly1305 one-time keys on [`Drop`].

use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_rand::RngCore;
use carbyne_sys::CpuFeatures;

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

    /// Monotonic [`CounterNonce96`] sequence exhausted all `2^64` counter values.
    NonceExhausted,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::AuthenticationFailed => "AEAD authentication tag mismatch",
            Self::MessageTooLong => "AEAD message exceeds maximum safe length",
            Self::InvalidNonceLength => "invalid AEAD nonce length",
            Self::BufferTooSmall => "buffer capacity insufficient for AEAD tag",
            Self::CiphertextTooShort => "ciphertext shorter than 16-byte authentication tag",
            Self::NonceExhausted => "96-bit AEAD counter nonce sequence exhausted",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for AeadError {}

/// Auto-zeroizing 128-bit symmetric AEAD key newtype (e.g. for [`crate::aes_gcm::Aes128Gcm`]).
pub struct AeadKey128(SecretBytes<16>);

impl fmt::Debug for AeadKey128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadKey128([REDACTED])")
    }
}

impl Zeroize for AeadKey128 {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for AeadKey128 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl AeadKey128 {
    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    #[must_use]
    #[inline]
    pub const fn expose_secret(&self) -> &[u8; 16] {
        self.0.expose_secret()
    }
}

/// Auto-zeroizing 256-bit symmetric AEAD key newtype (for [`crate::aes_gcm::Aes256Gcm`],
/// [`ChaCha20Poly1305`], and [`XChaCha20Poly1305`]).
pub struct AeadKey256(SecretBytes<32>);

impl fmt::Debug for AeadKey256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadKey256([REDACTED])")
    }
}

impl Zeroize for AeadKey256 {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for AeadKey256 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl AeadKey256 {
    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    #[must_use]
    #[inline]
    pub const fn expose_secret(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

/// Typed 96-bit AEAD nonce (`12` bytes).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nonce96([u8; 12]);

impl Nonce96 {
    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 12]) -> Self {
        Self(bytes)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 12] {
        &self.0
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 12] {
        self.0
    }
}

impl From<[u8; 12]> for Nonce96 {
    #[inline]
    fn from(bytes: [u8; 12]) -> Self {
        Self(bytes)
    }
}

/// Typed 192-bit extended AEAD nonce (`24` bytes, for [`XChaCha20Poly1305`]).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nonce192([u8; 24]);

impl Nonce192 {
    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 24]) -> Self {
        Self(bytes)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 24] {
        &self.0
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 24] {
        self.0
    }
}

impl From<[u8; 24]> for Nonce192 {
    #[inline]
    fn from(bytes: [u8; 24]) -> Self {
        Self(bytes)
    }
}

/// Typed 128-bit AEAD authentication tag (`16` bytes) with constant-time equality.
#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
pub struct AeadTag([u8; 16]);

impl AeadTag {
    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl PartialEq for AeadTag {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_fixed(&self.0, &other.0).unwrap_u8() == 1
    }
}

impl Eq for AeadTag {}

impl From<[u8; 16]> for AeadTag {
    #[inline]
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

/// Misuse-resistant monotonic 96-bit AEAD nonce generator (32-bit fixed prefix + 64-bit big-endian
/// counter, NIST SP 800-38D §8.2.1 deterministic construction).
///
/// Refuses to wrap after `2^64` messages (`Err(AeadError::NonceExhausted)`), eliminating accidental
/// nonce reuse with [`crate::aes_gcm::Aes256Gcm`] and [`ChaCha20Poly1305`].
///
/// Intentionally does NOT implement `Clone` or `Copy`: cloning a nonce counter duplicates its
/// state and causes catastrophic AEAD nonce reuse.
#[derive(Debug)]
pub struct CounterNonce96 {
    prefix: [u8; 4],
    counter: u64,
    exhausted: bool,
}

impl Zeroize for CounterNonce96 {
    #[inline]
    fn zeroize(&mut self) {
        self.prefix.zeroize();
        self.counter.zeroize();
        self.exhausted.zeroize();
    }
}

impl Drop for CounterNonce96 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl CounterNonce96 {
    /// Creates a monotonic 96-bit nonce generator starting at counter `0` with `prefix`.
    #[must_use]
    #[inline]
    pub const fn new(prefix: [u8; 4]) -> Self {
        Self::with_start(prefix, 0)
    }

    /// Creates a monotonic 96-bit nonce generator starting at `initial_counter`.
    #[must_use]
    #[inline]
    pub const fn with_start(prefix: [u8; 4], initial_counter: u64) -> Self {
        Self {
            prefix,
            counter: initial_counter,
            exhausted: false,
        }
    }

    /// Returns the number of nonces emitted (or current counter value).
    #[must_use]
    #[inline]
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Emits the next unique 12-byte nonce, returning `Err(AeadError::NonceExhausted)` after `u64::MAX`.
    pub fn next_nonce(&mut self) -> Result<[u8; 12], AeadError> {
        if self.exhausted {
            return Err(AeadError::NonceExhausted);
        }

        let cur = self.counter;
        match cur.checked_add(1) {
            Some(next) => self.counter = next,
            None => self.exhausted = true,
        }

        let mut out = [0u8; 12];
        out[..4].copy_from_slice(&self.prefix);
        out[4..12].copy_from_slice(&cur.to_be_bytes());
        Ok(out)
    }

    /// Emits the next unique typed [`Nonce96`], returning `Err(AeadError::NonceExhausted)` after `u64::MAX`.
    #[inline]
    pub fn next_nonce_typed(&mut self) -> Result<Nonce96, AeadError> {
        self.next_nonce().map(Nonce96::from_bytes)
    }
}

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

    /// Constructs a [`ChaCha20Poly1305`] cipher from a typed auto-zeroizing [`AeadKey256`].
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

        let _dit = crate::dit::DitGuard::enter();
        let key = self.key.expose_secret();
        let mut otk_block = chacha20_block(key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&otk_block[..32]);
        otk_block.zeroize();

        chacha20_xor_in_place_with_features(key, 1, nonce, buffer, self.features);

        let tag = compute_poly1305_tag(&otk, aad, buffer, self.features);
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

        let _dit = crate::dit::DitGuard::enter();
        let key = self.key.expose_secret();
        let mut otk_block = chacha20_block(key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&otk_block[..32]);
        otk_block.zeroize();

        let mut expected = compute_poly1305_tag(&otk, aad, buffer, self.features);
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

    /// Constructs an [`XChaCha20Poly1305`] cipher from a typed auto-zeroizing [`AeadKey256`].
    #[must_use]
    #[inline]
    pub fn from_key(key: &AeadKey256) -> Self {
        Self::new(key.expose_secret())
    }

    /// Encrypts `buffer` in-place using typed [`Nonce192`] and returns a constant-time [`AeadTag`].
    #[inline]
    pub fn seal_in_place(
        &self,
        nonce: Nonce192,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadError> {
        self.encrypt_in_place_detached(nonce.as_bytes(), aad, buffer)
            .map(AeadTag::from_bytes)
    }

    /// Authenticates `tag` in constant time and decrypts `buffer` in-place using typed [`Nonce192`].
    #[inline]
    pub fn open_in_place(
        &self,
        nonce: Nonce192,
        aad: &[u8],
        buffer: &mut [u8],
        tag: AeadTag,
    ) -> Result<(), AeadError> {
        self.decrypt_in_place_detached(nonce.as_bytes(), aad, buffer, tag.as_bytes())
    }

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

    /// Generates a fresh 192-bit random nonce from `rng`, encrypts `buffer` in-place, and returns
    /// `(nonce, tag)`.
    pub fn encrypt_in_place_detached_random_nonce<R: RngCore + ?Sized>(
        &self,
        rng: &mut R,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<([u8; 24], [u8; 16]), AeadError> {
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);
        let tag = self.encrypt_in_place_detached(&nonce, aad, buffer)?;
        Ok((nonce, tag))
    }

    /// Generates a fresh 192-bit random nonce from `rng`, encrypts `buf` in-place, appends the
    /// 16-byte tag, and returns the generated 24-byte `nonce`.
    pub fn encrypt_in_place_random_nonce<R: RngCore + ?Sized>(
        &self,
        rng: &mut R,
        aad: &[u8],
        buf: &mut ByteBuf<'_>,
    ) -> Result<[u8; 24], AeadError> {
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);
        self.encrypt_in_place(&nonce, aad, buf)?;
        Ok(nonce)
    }
}

fn compute_poly1305_tag(
    otk: &[u8; 32],
    aad: &[u8],
    ciphertext: &[u8],
    features: CpuFeatures,
) -> [u8; 16] {
    let mut mac = Poly1305::with_features(otk, features);
    mac.update_padded(aad);
    mac.update_padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(&lens);
    mac.finalize()
}
