//! RFC 8446 §7.1–§7.3 TLS 1.3 Key Schedule, Transcript Hash, HKDF-Expand-Label, and Finished MAC.
//!
//! All intermediate secrets are zeroized on drop via `carbyne-crypto::Secret` / `Zeroize`, and
//! `Finished` verification uses constant-time `carbyne_crypto::subtle::ct_eq`.

use core::fmt;

#[cfg(feature = "native-crypto")]
use carbyne_crypto::NativeCrypto;
use carbyne_crypto::provider::{CryptoProvider, StreamingHash};
use carbyne_crypto::secret::{Secret, Zeroize};
use carbyne_crypto::subtle::ct_eq;
use carbyne_sys::invariant;

use crate::wire::{CipherSuite, HandshakeType};

/// Maximum hash digest length across supported TLS 1.3 suites (SHA-384 = 48 bytes).
pub const MAX_HASH_LEN: usize = 48;

/// Maximum AEAD key length (AES-256 / `ChaCha20` = 32 bytes).
pub const MAX_KEY_LEN: usize = 32;

/// TLS 1.3 AEAD IV length (12 bytes for all suites).
pub const IV_LEN: usize = 12;

/// Fixed-size secret buffer holding a 32-byte (SHA-256) or 48-byte (SHA-384) TLS secret.
#[derive(Clone)]
pub struct HashSecret {
    buf: Secret<[u8; MAX_HASH_LEN]>,
    len: usize,
}

impl fmt::Debug for HashSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashSecret")
            .field("len", &self.len)
            .field("buf", &"[REDACTED]")
            .finish()
    }
}

impl HashSecret {
    #[must_use]
    pub const fn zeroed(len: usize) -> Self {
        Self {
            buf: Secret::zeroed(),
            len,
        }
    }

    #[must_use]
    pub fn from_slice(src: &[u8]) -> Self {
        let take = src.len().min(MAX_HASH_LEN);
        let mut out = Self::zeroed(take);
        out.as_mut_bytes()
            .copy_from_slice(src.get(..take).unwrap_or(&[]));
        out
    }

    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.expose_secret().get(..self.len).unwrap_or(&[])
    }

    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.buf
            .expose_secret_mut()
            .get_mut(..self.len)
            .unwrap_or(&mut [])
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Zeroize for HashSecret {
    fn zeroize(&mut self) {
        self.buf.expose_secret_mut().zeroize();
        self.len = 0;
    }
}

/// Public digest output (32 bytes for SHA-256 or 48 bytes for SHA-384).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestBuf {
    bytes: [u8; MAX_HASH_LEN],
    len: usize,
}

impl DigestBuf {
    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Running handshake transcript hash supporting both SHA-256 and SHA-384 (plus HRR `message_hash`).
///
/// Before `ServerHello` selects the cipher suite, the client hashes `ClientHello` into BOTH
/// SHA-256 and SHA-384 simultaneously (`Dual`) so zero raw `ClientHello` bytes need to be buffered!
pub enum TranscriptHashWith<C: CryptoProvider> {
    Dual {
        sha256: C::Sha256,
        sha384: C::Sha384,
    },

    Sha256(C::Sha256),
    Sha384(C::Sha384),
}

/// Default handshake transcript hash backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type TranscriptHash = TranscriptHashWith<NativeCrypto>;

impl<C: CryptoProvider> Clone for TranscriptHashWith<C> {
    fn clone(&self) -> Self {
        match self {
            Self::Dual { sha256, sha384 } => Self::Dual {
                sha256: sha256.clone(),
                sha384: sha384.clone(),
            },
            Self::Sha256(h) => Self::Sha256(h.clone()),
            Self::Sha384(h) => Self::Sha384(h.clone()),
        }
    }
}

impl<C: CryptoProvider> fmt::Debug for TranscriptHashWith<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dual { .. } => f.write_str("TranscriptHash::Dual"),
            Self::Sha256(_) => f.write_str("TranscriptHash::Sha256"),
            Self::Sha384(_) => f.write_str("TranscriptHash::Sha384"),
        }
    }
}

impl<C: CryptoProvider> TranscriptHashWith<C> {
    /// Starts a dual SHA-256 + SHA-384 transcript prior to cipher suite selection.
    #[must_use]
    pub fn new_dual() -> Self {
        Self::Dual {
            sha256: C::Sha256::new(),
            sha384: C::Sha384::new(),
        }
    }

    #[must_use]
    pub fn new_for_suite(suite: CipherSuite) -> Self {
        if suite.uses_sha384() {
            Self::Sha384(C::Sha384::new())
        } else {
            Self::Sha256(C::Sha256::new())
        }
    }

    /// Commits to the negotiated cipher suite, dropping the unused hash state.
    pub fn select_suite(&mut self, suite: CipherSuite) {
        if let Self::Dual { sha256, sha384 } = self {
            *self = if suite.uses_sha384() {
                Self::Sha384(sha384.clone())
            } else {
                Self::Sha256(sha256.clone())
            };
        }
    }

    /// Feeds handshake message bytes (4-byte header + body) into the transcript.
    pub fn update(&mut self, msg: &[u8]) {
        match self {
            Self::Dual { sha256, sha384 } => {
                sha256.update(msg);
                sha384.update(msg);
            }
            Self::Sha256(h) => h.update(msg),
            Self::Sha384(h) => h.update(msg),
        }
    }

    /// Transforms the transcript for `HelloRetryRequest` per RFC 8446 §4.4.1:
    /// `Transcript-Hash(ClientHello1) -> message_hash(254) || 0x00 0x00 HashLen || Hash(ClientHello1)`.
    pub fn replace_with_message_hash(&mut self, suite: CipherSuite) {
        self.select_suite(suite);
        let ch1_hash = self.current_hash(suite);
        #[allow(clippy::cast_possible_truncation)]
        let hdr = [HandshakeType::MessageHash as u8, 0, 0, ch1_hash.len() as u8];
        *self = Self::new_for_suite(suite);
        self.update(&hdr);
        self.update(ch1_hash.as_bytes());
    }

    /// Snapshots the current transcript digest without mutating the running hash state.
    #[must_use]
    pub fn current_hash(&self, suite: CipherSuite) -> DigestBuf {
        let mut bytes = [0u8; MAX_HASH_LEN];
        match (self, suite.uses_sha384()) {
            (Self::Sha384(h) | Self::Dual { sha384: h, .. }, true) => {
                let d = h.clone().finalize();
                bytes.copy_from_slice(&d);
                DigestBuf { bytes, len: 48 }
            }
            (Self::Sha256(h) | Self::Dual { sha256: h, .. }, false) => {
                let d = h.clone().finalize();
                if let Some(dst) = bytes.get_mut(..32) {
                    dst.copy_from_slice(&d);
                }

                DigestBuf { bytes, len: 32 }
            }
            _ => {
                invariant!(false);
                DigestBuf { bytes, len: 0 }
            }
        }
    }
}

/// Computes `Hash("")` for the cipher suite's hash function using provider `C`.
#[must_use]
pub fn empty_hash_with<C: CryptoProvider>(suite: CipherSuite) -> DigestBuf {
    let mut bytes = [0u8; MAX_HASH_LEN];
    if suite.uses_sha384() {
        let d = C::Sha384::new().finalize();
        bytes.copy_from_slice(&d);
        DigestBuf { bytes, len: 48 }
    } else {
        let d = C::Sha256::new().finalize();
        if let Some(dst) = bytes.get_mut(..32) {
            dst.copy_from_slice(&d);
        }

        DigestBuf { bytes, len: 32 }
    }
}

/// Computes `Hash("")` for the cipher suite's hash function using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn empty_hash(suite: CipherSuite) -> DigestBuf {
    empty_hash_with::<NativeCrypto>(suite)
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)` using provider `C`.
pub fn hkdf_expand_label_with<C: CryptoProvider>(
    suite: CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> bool {
    let Ok(out_len_u16) = u16::try_from(out.len()) else {
        return false;
    };

    let full_label_len = 6usize.saturating_add(label.len());
    let Ok(label_len_u8) = u8::try_from(full_label_len) else {
        return false;
    };

    let Ok(ctx_len_u8) = u8::try_from(context.len()) else {
        return false;
    };

    let len_be = out_len_u16.to_be_bytes();
    let label_hdr = [label_len_u8];
    let ctx_hdr = [ctx_len_u8];
    let infos: [&[u8]; 6] = [&len_be, &label_hdr, b"tls13 ", label, &ctx_hdr, context];

    if suite.uses_sha384() {
        let Some(prk) = secret.first_chunk::<48>() else {
            return false;
        };

        C::hkdf_expand_sha384(prk, &infos, out).is_ok()
    } else {
        let Some(prk) = secret.first_chunk::<32>() else {
            return false;
        };

        C::hkdf_expand_sha256(prk, &infos, out).is_ok()
    }
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)` using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub fn hkdf_expand_label(
    suite: CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> bool {
    hkdf_expand_label_with::<NativeCrypto>(suite, secret, label, context, out)
}

/// RFC 8446 §7.1 `Derive-Secret(Secret, Label, TranscriptHash)` using provider `C`.
#[must_use]
pub fn derive_secret_with<C: CryptoProvider>(
    suite: CipherSuite,
    secret: &HashSecret,
    label: &[u8],
    transcript_hash: &[u8],
) -> HashSecret {
    let mut out = HashSecret::zeroed(suite.hash_len());
    let ok = hkdf_expand_label_with::<C>(
        suite,
        secret.as_bytes(),
        label,
        transcript_hash,
        out.as_mut_bytes(),
    );

    invariant!(ok);
    out
}

/// RFC 8446 §7.1 `Derive-Secret(Secret, Label, TranscriptHash)` using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn derive_secret(
    suite: CipherSuite,
    secret: &HashSecret,
    label: &[u8],
    transcript_hash: &[u8],
) -> HashSecret {
    derive_secret_with::<NativeCrypto>(suite, secret, label, transcript_hash)
}

/// HKDF-Extract(salt, ikm) for the cipher suite's hash using provider `C`.
#[must_use]
pub fn hkdf_extract_with<C: CryptoProvider>(
    suite: CipherSuite,
    salt: &[u8],
    ikm: &[u8],
) -> HashSecret {
    let mut out = HashSecret::zeroed(suite.hash_len());
    if suite.uses_sha384() {
        let prk = C::hkdf_extract_sha384(salt, ikm);
        out.as_mut_bytes().copy_from_slice(&prk);
    } else {
        let prk = C::hkdf_extract_sha256(salt, ikm);
        out.as_mut_bytes().copy_from_slice(&prk);
    }

    out
}

/// HKDF-Extract(salt, ikm) for the cipher suite's hash using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn hkdf_extract(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> HashSecret {
    hkdf_extract_with::<NativeCrypto>(suite, salt, ikm)
}

/// Derived AEAD key + 12-byte IV for one traffic direction (RFC 8446 §7.3).
pub struct TrafficKeyMaterial {
    pub suite: CipherSuite,
    pub key: Secret<[u8; MAX_KEY_LEN]>,
    pub iv: Secret<[u8; IV_LEN]>,
}

impl fmt::Debug for TrafficKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficKeyMaterial")
            .field("suite", &self.suite)
            .field("key", &"[REDACTED]")
            .field("iv", &"[REDACTED]")
            .finish()
    }
}

impl TrafficKeyMaterial {
    /// Derives `(key, iv)` from a TLS 1.3 traffic secret using provider `C`.
    #[must_use]
    pub fn derive_with<C: CryptoProvider>(suite: CipherSuite, traffic_secret: &HashSecret) -> Self {
        let mut key = Secret::<[u8; MAX_KEY_LEN]>::zeroed();
        let mut iv = Secret::<[u8; IV_LEN]>::zeroed();
        let key_len = suite.key_len();

        let ok_k = hkdf_expand_label_with::<C>(
            suite,
            traffic_secret.as_bytes(),
            b"key",
            &[],
            key.expose_secret_mut()
                .get_mut(..key_len)
                .unwrap_or(&mut []),
        );

        let ok_iv = hkdf_expand_label_with::<C>(
            suite,
            traffic_secret.as_bytes(),
            b"iv",
            &[],
            iv.expose_secret_mut(),
        );

        invariant!(ok_k && ok_iv);
        Self { suite, key, iv }
    }

    /// Derives `(key, iv)` from a TLS 1.3 traffic secret using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    #[must_use]
    pub fn derive(suite: CipherSuite, traffic_secret: &HashSecret) -> Self {
        Self::derive_with::<NativeCrypto>(suite, traffic_secret)
    }
}

/// Derives the next traffic secret for RFC 8446 §7.2 `KeyUpdate` using provider `C`.
#[must_use]
pub fn next_traffic_secret_with<C: CryptoProvider>(
    suite: CipherSuite,
    current: &HashSecret,
) -> HashSecret {
    let mut next = HashSecret::zeroed(suite.hash_len());
    let ok = hkdf_expand_label_with::<C>(
        suite,
        current.as_bytes(),
        b"traffic upd",
        &[],
        next.as_mut_bytes(),
    );

    invariant!(ok);
    next
}

/// Derives the next traffic secret for RFC 8446 §7.2 `KeyUpdate` using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn next_traffic_secret(suite: CipherSuite, current: &HashSecret) -> HashSecret {
    next_traffic_secret_with::<NativeCrypto>(suite, current)
}

/// Computes `Finished.verify_data` per RFC 8446 §4.4.4 using provider `C`.
#[must_use]
pub fn compute_finished_verify_data_with<C: CryptoProvider>(
    suite: CipherSuite,
    base_key: &HashSecret,
    transcript_hash: &[u8],
) -> DigestBuf {
    let mut finished_key = HashSecret::zeroed(suite.hash_len());
    let ok = hkdf_expand_label_with::<C>(
        suite,
        base_key.as_bytes(),
        b"finished",
        &[],
        finished_key.as_mut_bytes(),
    );

    invariant!(ok);

    let mut bytes = [0u8; MAX_HASH_LEN];
    if suite.uses_sha384() {
        let mac = C::hmac_sha384(finished_key.as_bytes(), transcript_hash);
        bytes.copy_from_slice(&mac);
        DigestBuf { bytes, len: 48 }
    } else {
        let mac = C::hmac_sha256(finished_key.as_bytes(), transcript_hash);
        if let Some(dst) = bytes.get_mut(..32) {
            dst.copy_from_slice(&mac);
        }

        DigestBuf { bytes, len: 32 }
    }
}

/// Computes `Finished.verify_data` per RFC 8446 §4.4.4 using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn compute_finished_verify_data(
    suite: CipherSuite,
    base_key: &HashSecret,
    transcript_hash: &[u8],
) -> DigestBuf {
    compute_finished_verify_data_with::<NativeCrypto>(suite, base_key, transcript_hash)
}

/// Constant-time verification of peer `Finished.verify_data` using provider `C`.
#[must_use]
pub fn verify_finished_data_with<C: CryptoProvider>(
    suite: CipherSuite,
    base_key: &HashSecret,
    transcript_hash: &[u8],
    peer_verify_data: &[u8],
) -> bool {
    let expected = compute_finished_verify_data_with::<C>(suite, base_key, transcript_hash);
    ct_eq(expected.as_bytes(), peer_verify_data).to_bool()
}

/// Constant-time verification of peer `Finished.verify_data` using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn verify_finished_data(
    suite: CipherSuite,
    base_key: &HashSecret,
    transcript_hash: &[u8],
    peer_verify_data: &[u8],
) -> bool {
    verify_finished_data_with::<NativeCrypto>(suite, base_key, transcript_hash, peer_verify_data)
}

/// Builds the RFC 8446 §4.4.3 `CertificateVerify` signing payload:
/// `64 * 0x20 || context_string || 0x00 || transcript_hash`.
///
/// Returns the filled slice length inside `out` (`out` must be at least `64 + 34 + 48 = 146` bytes).
#[must_use]
pub fn build_cert_verify_content(
    is_server: bool,
    transcript_hash: &[u8],
    out: &mut [u8; 160],
) -> usize {
    let ctx: &[u8] = if is_server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    };

    let mut pos = out.get_mut(0..64).map_or(0, |pad| {
        pad.fill(0x20);
        64
    });

    if let Some(dst) = out.get_mut(pos..pos + ctx.len()) {
        dst.copy_from_slice(ctx);
        pos += ctx.len();
    }

    if let Some(sep) = out.get_mut(pos) {
        *sep = 0x00;
        pos += 1;
    }

    if let Some(dst) = out.get_mut(pos..pos + transcript_hash.len()) {
        dst.copy_from_slice(transcript_hash);
        pos += transcript_hash.len();
    }

    pos
}

/// Full RFC 8446 §7.1 TLS 1.3 Key Schedule state machine.
pub struct KeySchedule {
    suite: CipherSuite,
    secret: HashSecret,
}

impl fmt::Debug for KeySchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySchedule")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// Handshake traffic secrets derived after `ServerHello`.
#[derive(Debug)]
pub struct HandshakeSecrets {
    pub client_handshake_traffic: HashSecret,
    pub server_handshake_traffic: HashSecret,
}

/// Application traffic secrets derived after server `Finished`.
#[derive(Debug)]
pub struct ApplicationSecrets {
    pub client_app_traffic: HashSecret,
    pub server_app_traffic: HashSecret,
}

/// Derives the TLS 1.3 Early Secret `HKDF-Extract(0, PSK | 0)` using provider `C`.
#[must_use]
pub fn derive_early_secret_with<C: CryptoProvider>(
    suite: CipherSuite,
    psk: Option<&[u8]>,
) -> HashSecret {
    let zeros = [0u8; MAX_HASH_LEN];
    let z = zeros.get(..suite.hash_len()).unwrap_or(&[]);
    let ikm = psk.unwrap_or(z);
    hkdf_extract_with::<C>(suite, z, ikm)
}

/// Derives the TLS 1.3 Early Secret `HKDF-Extract(0, PSK | 0)` using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn derive_early_secret(suite: CipherSuite, psk: Option<&[u8]>) -> HashSecret {
    derive_early_secret_with::<NativeCrypto>(suite, psk)
}

/// Derives `binder_key = Derive-Secret(Early Secret, "res binder", "")` using provider `C`.
#[must_use]
pub fn derive_resumption_binder_key_with<C: CryptoProvider>(
    suite: CipherSuite,
    early_secret: &HashSecret,
) -> HashSecret {
    let eh = empty_hash_with::<C>(suite);
    derive_secret_with::<C>(suite, early_secret, b"res binder", eh.as_bytes())
}

/// Derives `binder_key = Derive-Secret(Early Secret, "res binder", "")` using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn derive_resumption_binder_key(suite: CipherSuite, early_secret: &HashSecret) -> HashSecret {
    derive_resumption_binder_key_with::<NativeCrypto>(suite, early_secret)
}

/// Derives a per-ticket PSK using provider `C`.
#[must_use]
pub fn derive_psk_from_resumption_master_with<C: CryptoProvider>(
    suite: CipherSuite,
    resumption_master_secret: &[u8],
    ticket_nonce: &[u8],
) -> HashSecret {
    let mut out = HashSecret::zeroed(suite.hash_len());
    let ok = hkdf_expand_label_with::<C>(
        suite,
        resumption_master_secret,
        b"resumption",
        ticket_nonce,
        out.as_mut_bytes(),
    );

    invariant!(ok);
    out
}

/// Derives a per-ticket PSK using [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
#[must_use]
pub fn derive_psk_from_resumption_master(
    suite: CipherSuite,
    resumption_master_secret: &[u8],
    ticket_nonce: &[u8],
) -> HashSecret {
    derive_psk_from_resumption_master_with::<NativeCrypto>(
        suite,
        resumption_master_secret,
        ticket_nonce,
    )
}

impl KeySchedule {
    /// Initializes Early Secret and advances to Handshake Secret using provider `C`.
    #[must_use]
    pub fn derive_handshake_with<C: CryptoProvider>(
        suite: CipherSuite,
        shared_secret: &[u8],
        hello_transcript_hash: &[u8],
    ) -> (Self, HandshakeSecrets) {
        Self::derive_handshake_with_psk_and_provider::<C>(
            suite,
            None,
            shared_secret,
            hello_transcript_hash,
        )
    }

    /// Initializes Early Secret and advances to Handshake Secret using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    #[must_use]
    pub fn derive_handshake(
        suite: CipherSuite,
        shared_secret: &[u8],
        hello_transcript_hash: &[u8],
    ) -> (Self, HandshakeSecrets) {
        Self::derive_handshake_with::<NativeCrypto>(suite, shared_secret, hello_transcript_hash)
    }

    /// Initializes Early Secret from an optional resumption `psk` and advances to Handshake Secret
    /// using provider `C`.
    #[must_use]
    pub fn derive_handshake_with_psk_and_provider<C: CryptoProvider>(
        suite: CipherSuite,
        psk: Option<&[u8]>,
        shared_secret: &[u8],
        hello_transcript_hash: &[u8],
    ) -> (Self, HandshakeSecrets) {
        let eh = empty_hash_with::<C>(suite);
        let early = derive_early_secret_with::<C>(suite, psk);
        let derived1 = derive_secret_with::<C>(suite, &early, b"derived", eh.as_bytes());
        let handshake = hkdf_extract_with::<C>(suite, derived1.as_bytes(), shared_secret);

        let client_handshake_traffic =
            derive_secret_with::<C>(suite, &handshake, b"c hs traffic", hello_transcript_hash);
        let server_handshake_traffic =
            derive_secret_with::<C>(suite, &handshake, b"s hs traffic", hello_transcript_hash);

        (
            Self {
                suite,
                secret: handshake,
            },
            HandshakeSecrets {
                client_handshake_traffic,
                server_handshake_traffic,
            },
        )
    }

    /// Initializes Early Secret from an optional resumption `psk` using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    #[must_use]
    pub fn derive_handshake_with_psk(
        suite: CipherSuite,
        psk: Option<&[u8]>,
        shared_secret: &[u8],
        hello_transcript_hash: &[u8],
    ) -> (Self, HandshakeSecrets) {
        Self::derive_handshake_with_psk_and_provider::<NativeCrypto>(
            suite,
            psk,
            shared_secret,
            hello_transcript_hash,
        )
    }

    /// Advances from Handshake Secret to Master Secret in-place using provider `C`.
    #[must_use]
    pub fn derive_application_with<C: CryptoProvider>(
        &mut self,
        server_finished_hash: &[u8],
    ) -> ApplicationSecrets {
        let zeros = [0u8; MAX_HASH_LEN];
        let z = zeros.get(..self.suite.hash_len()).unwrap_or(&[]);
        let eh = empty_hash_with::<C>(self.suite);

        let derived2 = derive_secret_with::<C>(self.suite, &self.secret, b"derived", eh.as_bytes());
        let master = hkdf_extract_with::<C>(self.suite, derived2.as_bytes(), z);

        let client_app_traffic =
            derive_secret_with::<C>(self.suite, &master, b"c ap traffic", server_finished_hash);
        let server_app_traffic =
            derive_secret_with::<C>(self.suite, &master, b"s ap traffic", server_finished_hash);

        self.secret.zeroize();
        self.secret = master;

        ApplicationSecrets {
            client_app_traffic,
            server_app_traffic,
        }
    }

    /// Advances from Handshake Secret to Master Secret in-place using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    #[must_use]
    pub fn derive_application(&mut self, server_finished_hash: &[u8]) -> ApplicationSecrets {
        self.derive_application_with::<NativeCrypto>(server_finished_hash)
    }

    /// Consumes `Master Secret` to derive `resumption_master_secret` using provider `C`.
    #[must_use]
    pub fn derive_resumption_master_secret_with<C: CryptoProvider>(
        mut self,
        client_finished_hash: &[u8],
    ) -> HashSecret {
        let res = derive_secret_with::<C>(
            self.suite,
            &self.secret,
            b"res master",
            client_finished_hash,
        );

        self.secret.zeroize();
        res
    }

    /// Consumes `Master Secret` to derive `resumption_master_secret` using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    #[must_use]
    pub fn derive_resumption_master_secret(self, client_finished_hash: &[u8]) -> HashSecret {
        self.derive_resumption_master_secret_with::<NativeCrypto>(client_finished_hash)
    }
}
