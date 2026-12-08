//! RFC 8446 §5 TLS 1.3 AEAD Record Protection (`RecordCipher`).
//!
//! Operates in-place over caller-supplied buffers with zero heap allocation, strict
//! `2^64 - 1` sequence-number anti-wrap, constant-time tag verification before decryption,
//! and strict RFC 8446 §5.2/§5.4 inner-plaintext scanning.

use core::fmt;

use carbyne_collections::InlineVec;
#[cfg(feature = "native-crypto")]
use carbyne_crypto::NativeCrypto;
use carbyne_crypto::provider::{AeadCipher, CryptoProvider};
use carbyne_crypto::secret::Zeroize;
use carbyne_sys::invariant;

use crate::key_schedule::{IV_LEN, TrafficKeyMaterial};
use crate::wire::{
    AEAD_TAG_LEN, CipherSuite, ContentType, LEGACY_VERSION_TLS12, MAX_CIPHERTEXT_LEN,
    MAX_PLAINTEXT_LEN, RECORD_HEADER_LEN,
};

/// Errors produced by TLS 1.3 record encryption or decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    BadRecordMac,
    RecordOverflow,
    SequenceExhausted,
    InvalidInnerContentType,
    UnexpectedZeroLength,
    BufferTooSmall,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRecordMac => f.write_str("bad record MAC"),
            Self::RecordOverflow => f.write_str("TLS record overflow"),
            Self::SequenceExhausted => f.write_str("TLS record sequence number exhausted"),
            Self::InvalidInnerContentType => f.write_str("invalid TLS 1.3 inner content type"),
            Self::UnexpectedZeroLength => f.write_str("unexpected zero-length TLS record fragment"),
            Self::BufferTooSmall => f.write_str("TLS record output buffer too small"),
        }
    }
}

impl core::error::Error for RecordError {}

#[allow(clippy::large_enum_variant)]
enum AeadInstance<C: CryptoProvider> {
    Aes256Gcm {
        aead: C::Aes256Gcm,
        iv: [u8; IV_LEN],
    },

    Aes128Gcm {
        aead: C::Aes128Gcm,
        iv: [u8; IV_LEN],
    },

    ChaCha20Poly1305 {
        aead: C::ChaCha20Poly1305,
        iv: [u8; IV_LEN],
    },
}

impl<C: CryptoProvider> Zeroize for AeadInstance<C> {
    fn zeroize(&mut self) {
        match self {
            Self::Aes256Gcm { aead, iv } => {
                aead.zeroize();
                iv.zeroize();
            }
            Self::Aes128Gcm { aead, iv } => {
                aead.zeroize();
                iv.zeroize();
            }
            Self::ChaCha20Poly1305 { aead, iv } => {
                aead.zeroize();
                iv.zeroize();
            }
        }
    }
}

/// RFC 8446 §5.5 conservative per-key record limit for AES-GCM (`2^24` records, well under `2^24.5`).
pub const AES_GCM_MAX_RECORDS: u64 = 1u64 << 24;

/// Conservative per-key record limit for ChaCha20-Poly1305 (`2^36` records).
pub const CHACHA20_MAX_RECORDS: u64 = 1u64 << 36;

/// Headroom reserved before `max_records()` so `TlsConn` proactively rotates keys via `KeyUpdate`.
pub const KEY_UPDATE_HEADROOM: u64 = 1024;

/// One directional TLS 1.3 record protector (either read or write), parameterized by [`CryptoProvider`].
pub struct RecordCipherWith<C: CryptoProvider> {
    aead: AeadInstance<C>,
    seq: u64,
}

/// Default directional TLS 1.3 record protector backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type RecordCipher = RecordCipherWith<NativeCrypto>;

#[cfg(feature = "native-crypto")]
const _: () = {
    assert!(size_of::<RecordCipher>() <= 400);
    assert!(size_of::<Option<RecordCipher>>() <= 400);
};

impl<C: CryptoProvider> fmt::Debug for RecordCipherWith<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordCipher")
            .field("suite", &self.suite())
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl<C: CryptoProvider> Drop for RecordCipherWith<C> {
    fn drop(&mut self) {
        self.aead.zeroize();
        self.seq = 0;
    }
}

impl<C: CryptoProvider> RecordCipherWith<C> {
    /// Initializes a directional record cipher from derived [`TrafficKeyMaterial`] (`seq = 0`).
    #[must_use]
    pub fn new(mat: &TrafficKeyMaterial) -> Self {
        let raw_key = mat.key.expose_secret();
        let iv = *mat.iv.expose_secret();
        let aead = match mat.suite {
            CipherSuite::TlsAes256GcmSha384 => AeadInstance::Aes256Gcm {
                aead: C::Aes256Gcm::new(raw_key),
                iv,
            },
            CipherSuite::TlsAes128GcmSha256 => {
                let mut k16 = [0u8; 16];
                if let Some(src) = raw_key.get(..16) {
                    k16.copy_from_slice(src);
                }

                let c = C::Aes128Gcm::new(&k16);
                k16.zeroize();
                AeadInstance::Aes128Gcm { aead: c, iv }
            }
            CipherSuite::TlsChaCha20Poly1305Sha256 => AeadInstance::ChaCha20Poly1305 {
                aead: C::ChaCha20Poly1305::new(raw_key),
                iv,
            },
        };

        Self { aead, seq: 0 }
    }

    #[must_use]
    #[inline]
    pub const fn suite(&self) -> CipherSuite {
        match self.aead {
            AeadInstance::Aes256Gcm { .. } => CipherSuite::TlsAes256GcmSha384,
            AeadInstance::Aes128Gcm { .. } => CipherSuite::TlsAes128GcmSha256,
            AeadInstance::ChaCha20Poly1305 { .. } => CipherSuite::TlsChaCha20Poly1305Sha256,
        }
    }

    #[must_use]
    #[inline]
    pub const fn sequence_number(&self) -> u64 {
        self.seq
    }

    #[inline]
    const fn iv_bytes(&self) -> &[u8; IV_LEN] {
        match &self.aead {
            AeadInstance::Aes256Gcm { iv, .. }
            | AeadInstance::Aes128Gcm { iv, .. }
            | AeadInstance::ChaCha20Poly1305 { iv, .. } => iv,
        }
    }

    /// Computes per-record nonce `iv ^ (0x00000000 || seq_be64)` per RFC 8446 §5.3.
    #[inline]
    fn record_nonce(&self) -> [u8; IV_LEN] {
        let mut nonce = *self.iv_bytes();
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            if let (Some(dst), Some(&s)) = (nonce.get_mut(4 + i), seq_be.get(i)) {
                *dst ^= s;
            }
        }

        nonce
    }

    /// Maximum number of records allowed under this traffic key per RFC 8446 §5.5.
    #[must_use]
    #[inline]
    pub const fn max_records(&self) -> u64 {
        match self.aead {
            AeadInstance::Aes256Gcm { .. } | AeadInstance::Aes128Gcm { .. } => AES_GCM_MAX_RECORDS,
            AeadInstance::ChaCha20Poly1305 { .. } => CHACHA20_MAX_RECORDS,
        }
    }

    /// Returns `true` when this traffic key is within [`KEY_UPDATE_HEADROOM`] records of its
    /// RFC 8446 §5.5 confidentiality limit and should rotate via `KeyUpdate`.
    #[must_use]
    #[inline]
    pub const fn needs_key_update(&self) -> bool {
        self.seq >= self.max_records().saturating_sub(KEY_UPDATE_HEADROOM)
    }

    /// Encrypts `plaintext_len` bytes already placed at `buf[5..5 + plaintext_len]` in-place,
    /// writing the 5-byte TLS 1.3 outer header at `buf[0..5]` and `[inner_type] || tag` at
    /// `buf[5 + plaintext_len..5 + plaintext_len + 17]` with zero intermediate copies.
    pub fn seal_in_place(
        &mut self,
        inner_type: ContentType,
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, RecordError> {
        if plaintext_len > MAX_PLAINTEXT_LEN {
            return Err(RecordError::RecordOverflow);
        }

        if self.seq >= self.max_records() {
            return Err(RecordError::SequenceExhausted);
        }

        let inner_len = plaintext_len + 1;
        let encrypted_len = inner_len + AEAD_TAG_LEN;
        if encrypted_len > MAX_CIPHERTEXT_LEN {
            return Err(RecordError::RecordOverflow);
        }

        let total_wire = RECORD_HEADER_LEN + encrypted_len;
        if buf.len() < total_wire {
            return Err(RecordError::BufferTooSmall);
        }

        #[allow(clippy::cast_possible_truncation)]
        let enc_u16 = encrypted_len as u16;
        let [len0, len1] = enc_u16.to_be_bytes();
        let [ver0, ver1] = LEGACY_VERSION_TLS12.to_be_bytes();
        let aad = [ContentType::ApplicationData as u8, ver0, ver1, len0, len1];
        if let Some(hdr) = buf.get_mut(..RECORD_HEADER_LEN) {
            hdr.copy_from_slice(&aad);
        }

        let ct_pos = RECORD_HEADER_LEN + plaintext_len;
        let tag_pos = ct_pos + 1;
        if let Some(slot) = buf.get_mut(ct_pos) {
            *slot = inner_type as u8;
        }

        let mut nonce = self.record_nonce();
        let Some(cipher_slice) = buf.get_mut(RECORD_HEADER_LEN..tag_pos) else {
            nonce.zeroize();
            return Err(RecordError::BufferTooSmall);
        };

        let tag_res = match &self.aead {
            AeadInstance::Aes256Gcm { aead, .. } => {
                aead.encrypt_in_place_detached(&nonce, &aad, cipher_slice)
            }
            AeadInstance::Aes128Gcm { aead, .. } => {
                aead.encrypt_in_place_detached(&nonce, &aad, cipher_slice)
            }
            AeadInstance::ChaCha20Poly1305 { aead, .. } => {
                aead.encrypt_in_place_detached(&nonce, &aad, cipher_slice)
            }
        };

        nonce.zeroize();
        let tag = tag_res.map_err(|_| RecordError::RecordOverflow)?;
        if let Some(tag_dst) = buf.get_mut(tag_pos..total_wire) {
            tag_dst.copy_from_slice(&tag);
        }

        self.seq = self.seq.wrapping_add(1);
        invariant!(total_wire == RECORD_HEADER_LEN + plaintext_len + 1 + AEAD_TAG_LEN);
        Ok(total_wire)
    }

    /// Encrypts `plaintext` with inner `content_type` into a complete TLS 1.3 wire record in `dst`.
    ///
    /// Returns the total wire bytes written (`5 + plaintext.len() + 1 + 16`).
    pub fn seal_record(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, RecordError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(RecordError::RecordOverflow);
        }

        let total_wire = RECORD_HEADER_LEN + plaintext.len() + 1 + AEAD_TAG_LEN;
        if dst.len() < total_wire {
            return Err(RecordError::BufferTooSmall);
        }

        if let Some(out_pt) = dst.get_mut(RECORD_HEADER_LEN..RECORD_HEADER_LEN + plaintext.len()) {
            out_pt.copy_from_slice(plaintext);
        }

        self.seal_in_place(content_type, dst, plaintext.len())
    }

    /// Encrypts `plaintext` with inner `content_type` directly onto the uninitialized tail of `out`
    /// without pre-zeroing unused wire buffer capacity.
    pub fn seal_record_into_vec<const N: usize>(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
        out: &mut InlineVec<u8, N>,
    ) -> Result<usize, RecordError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(RecordError::RecordOverflow);
        }

        if self.seq >= self.max_records() {
            return Err(RecordError::SequenceExhausted);
        }

        let inner_len = plaintext.len() + 1;
        let encrypted_len = inner_len + AEAD_TAG_LEN;
        if encrypted_len > MAX_CIPHERTEXT_LEN {
            return Err(RecordError::RecordOverflow);
        }

        let total_wire = RECORD_HEADER_LEN + encrypted_len;
        if out.remaining() < total_wire {
            return Err(RecordError::BufferTooSmall);
        }

        let start = out.len();
        #[allow(clippy::cast_possible_truncation)]
        let enc_u16 = encrypted_len as u16;
        let [len0, len1] = enc_u16.to_be_bytes();
        let [ver0, ver1] = LEGACY_VERSION_TLS12.to_be_bytes();
        let aad = [ContentType::ApplicationData as u8, ver0, ver1, len0, len1];
        if out.try_extend_copied(&aad).is_err() {
            return Err(RecordError::BufferTooSmall);
        }

        let body_start = out.len();
        if out.try_extend_copied(plaintext).is_err() || out.try_push(content_type as u8).is_err() {
            out.truncate(start);
            return Err(RecordError::BufferTooSmall);
        }

        let tag_pos = out.len();
        let mut nonce = self.record_nonce();
        let Some(cipher_slice) = out.as_mut_slice().get_mut(body_start..tag_pos) else {
            nonce.zeroize();
            out.truncate(start);
            return Err(RecordError::BufferTooSmall);
        };

        let tag_res = match &self.aead {
            AeadInstance::Aes256Gcm { aead, .. } => {
                aead.encrypt_in_place_detached(&nonce, &aad, cipher_slice)
            }
            AeadInstance::Aes128Gcm { aead, .. } => {
                aead.encrypt_in_place_detached(&nonce, &aad, cipher_slice)
            }
            AeadInstance::ChaCha20Poly1305 { aead, .. } => {
                aead.encrypt_in_place_detached(&nonce, &aad, cipher_slice)
            }
        };

        nonce.zeroize();
        let Ok(tag) = tag_res else {
            out.truncate(start);
            return Err(RecordError::RecordOverflow);
        };

        if out.try_extend_copied(&tag).is_err() {
            out.truncate(start);
            return Err(RecordError::BufferTooSmall);
        }

        self.seq = self.seq.wrapping_add(1);
        invariant!(out.len() == start + total_wire);
        Ok(total_wire)
    }

    /// Decrypts a TLS 1.3 ciphertext record payload **in place**, returning `(inner_content_type, plaintext_len)`.
    ///
    /// `aad` is the exact 5-byte outer record header; `payload` is the ciphertext + 16-byte tag.
    pub fn open_record_in_place(
        &mut self,
        aad: &[u8; RECORD_HEADER_LEN],
        payload: &mut [u8],
    ) -> Result<(ContentType, usize), RecordError> {
        if payload.len() > MAX_CIPHERTEXT_LEN {
            return Err(RecordError::RecordOverflow);
        }

        if payload.len() < AEAD_TAG_LEN + 1 {
            return Err(RecordError::BadRecordMac);
        }

        if self.seq >= self.max_records() {
            return Err(RecordError::SequenceExhausted);
        }

        let ct_len = payload.len() - AEAD_TAG_LEN;
        let (cipher_slice, tag_slice) = payload.split_at_mut(ct_len);
        let Some(tag) = tag_slice.first_chunk::<AEAD_TAG_LEN>() else {
            return Err(RecordError::BadRecordMac);
        };

        let mut nonce = self.record_nonce();

        let res = match &self.aead {
            AeadInstance::Aes256Gcm { aead, .. } => {
                aead.decrypt_in_place_detached(&nonce, aad, cipher_slice, tag)
            }
            AeadInstance::Aes128Gcm { aead, .. } => {
                aead.decrypt_in_place_detached(&nonce, aad, cipher_slice, tag)
            }
            AeadInstance::ChaCha20Poly1305 { aead, .. } => {
                aead.decrypt_in_place_detached(&nonce, aad, cipher_slice, tag)
            }
        };

        nonce.zeroize();
        if res.is_err() {
            return Err(RecordError::BadRecordMac);
        }

        self.seq = self.seq.wrapping_add(1);

        // RFC 8446 §5.4: strip trailing zero padding bytes to find inner ContentType.
        let mut idx = ct_len;
        while idx > 0 {
            idx = idx.wrapping_sub(1);
            let b = cipher_slice.get(idx).copied().unwrap_or(0);
            if b != 0 {
                let Some(ct) = ContentType::from_u8(b) else {
                    return Err(RecordError::InvalidInnerContentType);
                };

                if ct == ContentType::ChangeCipherSpec {
                    return Err(RecordError::InvalidInnerContentType);
                }

                if idx > MAX_PLAINTEXT_LEN {
                    return Err(RecordError::RecordOverflow);
                }

                // RFC 8446 §5.1: zero-length Handshake / Alert fragments are forbidden.
                if idx == 0 && matches!(ct, ContentType::Handshake | ContentType::Alert) {
                    return Err(RecordError::UnexpectedZeroLength);
                }

                return Ok((ct, idx));
            }
        }

        Err(RecordError::InvalidInnerContentType)
    }

    /// Decrypts a complete TLS 1.3 wire record (`5`-byte header + ciphertext + `16`-byte tag)
    /// in place and returns `(inner_content_type, plaintext_slice)`.
    pub fn open_in_place<'b>(
        &mut self,
        record: &'b mut [u8],
    ) -> Result<(ContentType, &'b [u8]), RecordError> {
        let Some(hdr) = record.first_chunk::<RECORD_HEADER_LEN>().copied() else {
            return Err(RecordError::BadRecordMac);
        };

        let [ct_raw, v0, v1, l0, l1] = hdr;
        if ct_raw != ContentType::ApplicationData as u8
            || u16::from_be_bytes([v0, v1]) != LEGACY_VERSION_TLS12
        {
            return Err(RecordError::InvalidInnerContentType);
        }

        let rec_len = usize::from(u16::from_be_bytes([l0, l1]));
        if rec_len > MAX_CIPHERTEXT_LEN {
            return Err(RecordError::RecordOverflow);
        }

        let total = RECORD_HEADER_LEN + rec_len;
        if record.len() != total {
            return Err(RecordError::BadRecordMac);
        }

        let Some(payload) = record.get_mut(RECORD_HEADER_LEN..total) else {
            return Err(RecordError::BadRecordMac);
        };

        let (ct, pt_len) = self.open_record_in_place(&hdr, payload)?;
        let pt = record
            .get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + pt_len)
            .ok_or(RecordError::RecordOverflow)?;
        Ok((ct, pt))
    }
}
