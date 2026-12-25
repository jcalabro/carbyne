//! RFC 8446 §2.2 / §4.2.11 / §4.6.1 TLS 1.3 `psk_dhe_ke` Session Resumption:
//! - Stateless AEAD Server Ticket Encryption Keys ([`TicketKeyRing`]) with explicit `Clock` + `SecureRng`
//!   rotation and immediate volatile zeroization of retired keys.
//! - Arena-allocated bounded single-use client ticket cache ([`TlsSessionCache`], RFC 8446 App. C.4).

use core::fmt;

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::InlineVec;
#[cfg(feature = "native-crypto")]
use carbyne_crypto::NativeCrypto;
use carbyne_crypto::provider::{AeadCipher, CryptoProvider, StreamingHash};
use carbyne_crypto::secret::{Secret, Zeroize};
use carbyne_crypto::subtle::ct_eq_fixed;
use carbyne_rand::SecureRng;
use carbyne_time::UnixTimestamp;

use crate::handshake::CipherPolicy;
use crate::key_schedule::{HashSecret, MAX_HASH_LEN};
use crate::record::AES_GCM_MAX_RECORDS;
use crate::wire::CipherSuite;
use crate::x509::ServerName;
use carbyne_net::IpAddr;

/// RFC 8446 §4.6.1 hard maximum ticket lifetime (7 days in seconds).
pub const MAX_TICKET_LIFETIME_SECS: u32 = 604_800;

/// Default [`TicketKeyRing`] STEK rotation interval (`3,600` seconds = 1 hour).
pub const DEFAULT_STEK_ROTATION_SECS: u32 = 3_600;

/// Default issued session ticket lifetime (`43,200` seconds = 12 hours).
pub const DEFAULT_TICKET_LIFETIME_SECS: u32 = 43_200;

/// Public STEK identifier length (`16` bytes, bound as AEAD AAD).
pub const STEK_KEY_NAME_LEN: usize = 16;

/// Maximum serialized opaque ticket size stored by [`TlsSessionCache`] (`1,024` bytes).
pub const MAX_SESSION_TICKET_LEN: usize = 1024;

/// Maximum single-use tickets queued per origin inside one [`TlsSessionCache`] slot.
pub const MAX_TICKETS_PER_ORIGIN: usize = 2;

const TICKET_FORMAT_VERSION: u8 = 1;
const TICKET_PLAINTEXT_LEN: usize = 88;

/// Total wire length of an `carbyne-tls` stateless ticket (`16` `key_name` + `12` nonce + `88` ct + `16` tag).
pub const STATELESS_TICKET_WIRE_LEN: usize = STEK_KEY_NAME_LEN + 12 + TICKET_PLAINTEXT_LEN + 16;

const TICKET_FLAG_PEER_AUTH: u8 = 1 << 0;
const TICKET_FLAG_HAS_SNI: u8 = 1 << 1;

/// Server policy governing TLS 1.3 `psk_dhe_ke` ticket issuance and resumption acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResumptionPolicy {
    /// Disable session ticket issuance and PSK resumption completely.
    Disabled,

    /// Enable `psk_dhe_ke` resumption only when mTLS client certificates are NOT required (default).
    #[default]
    ServerAuthOnly,

    /// Explicitly allow `psk_dhe_ke` resumption even when `ServerConfig::client_trust_store` is configured,
    /// carrying the `peer_authenticated` bit across the STEK-authenticated ticket.
    AllowMtlsResumption,
}

impl ResumptionPolicy {
    #[must_use]
    #[inline]
    pub const fn allows_resumption(self, mtls_configured: bool) -> bool {
        match self {
            Self::Disabled => false,
            Self::ServerAuthOnly => !mtls_configured,
            Self::AllowMtlsResumption => true,
        }
    }
}

/// Computes a canonical 128-bit case-folded SHA-256 domain/origin tag using provider `C`.
#[must_use]
pub(crate) fn canonical_host_tag_128_with<C: CryptoProvider>(host: &str) -> [u8; 16] {
    let mut lower = [0u8; 256];
    let n = host.len().min(lower.len());
    for (dst, &b) in lower.iter_mut().zip(host.as_bytes().iter()) {
        *dst = b.to_ascii_lowercase();
    }

    let digest = C::Sha256::digest(lower.get(..n).unwrap_or(&[]));
    let mut out = [0u8; 16];
    if let Some(src) = digest.get(..16) {
        out.copy_from_slice(src);
    }

    out
}

/// Single Server Ticket Encryption Key (STEK) generation, parameterized by [`CryptoProvider`].
/// Zeroized on [`Drop`].
pub struct TicketKeyWith<C: CryptoProvider> {
    key_name: [u8; STEK_KEY_NAME_LEN],
    aead: C::Aes256Gcm,
    nonce_base: Secret<[u8; 12]>,
    next_counter: u64,
    created_at: UnixTimestamp,
}

/// Default STEK backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type TicketKey = TicketKeyWith<NativeCrypto>;

impl<C: CryptoProvider> fmt::Debug for TicketKeyWith<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketKey")
            .field("key_name", &self.key_name)
            .field("next_counter", &self.next_counter)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl<C: CryptoProvider> Zeroize for TicketKeyWith<C> {
    fn zeroize(&mut self) {
        self.key_name.zeroize();
        self.aead.zeroize();
        self.nonce_base.zeroize();
        self.next_counter = 0;
    }
}

impl<C: CryptoProvider> Drop for TicketKeyWith<C> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<C: CryptoProvider> TicketKeyWith<C> {
    /// Generates a fresh 256-bit AES-GCM STEK with random `key_name` and `nonce_base`.
    #[must_use]
    pub fn generate(now: UnixTimestamp, rng: &mut SecureRng) -> Self {
        let mut key_name = [0u8; STEK_KEY_NAME_LEN];
        let mut raw_key = Secret::<[u8; 32]>::zeroed();
        let mut nonce_base = Secret::<[u8; 12]>::zeroed();
        rng.fill_bytes(&mut key_name);
        rng.fill_bytes(raw_key.expose_secret_mut());
        rng.fill_bytes(nonce_base.expose_secret_mut());
        let aead = C::Aes256Gcm::new(raw_key.expose_secret());

        Self {
            key_name,
            aead,
            nonce_base,
            next_counter: 0,
            created_at: now,
        }
    }

    /// Constructs a STEK from explicit material (for deterministic `ctgrind` / RFC vector tests).
    #[must_use]
    pub fn from_raw_parts(
        key_name: [u8; STEK_KEY_NAME_LEN],
        aes256_key: &[u8; 32],
        nonce_base: [u8; 12],
        created_at: UnixTimestamp,
    ) -> Self {
        Self {
            key_name,
            aead: C::Aes256Gcm::new(aes256_key),
            nonce_base: Secret::new(nonce_base),
            next_counter: 0,
            created_at,
        }
    }

    #[must_use]
    #[inline]
    pub const fn key_name(&self) -> &[u8; STEK_KEY_NAME_LEN] {
        &self.key_name
    }
}

/// Validated session parameters recovered by [`TicketKeyRing::open_ticket`].
pub struct OpenedTicket {
    pub suite: CipherSuite,
    pub psk: HashSecret,
    pub issued_at: UnixTimestamp,
    pub lifetime_secs: u32,
    pub ticket_age_add: u32,
    pub peer_authenticated: bool,
}

impl fmt::Debug for OpenedTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedTicket")
            .field("suite", &self.suite)
            .field("issued_at", &self.issued_at)
            .field("lifetime_secs", &self.lifetime_secs)
            .field("peer_authenticated", &self.peer_authenticated)
            .finish_non_exhaustive()
    }
}

/// Explicit, zero-storage STEK ring holding `current` and optional `previous` keys,
/// parameterized by [`CryptoProvider`].
///
/// Rotation is driven deterministically via [`Self::rotate_if_due`] with explicit `UnixTimestamp`
/// and `&mut SecureRng`; retired keys are volatile-zeroized immediately upon rotation.
#[derive(Debug)]
pub struct TicketKeyRingWith<C: CryptoProvider> {
    current: TicketKeyWith<C>,
    previous: Option<TicketKeyWith<C>>,
    rotation_interval_secs: u32,
    ticket_lifetime_secs: u32,
}

/// Default STEK ring backed by [`NativeCrypto`].
#[cfg(feature = "native-crypto")]
pub type TicketKeyRing = TicketKeyRingWith<NativeCrypto>;

impl<C: CryptoProvider> Zeroize for TicketKeyRingWith<C> {
    fn zeroize(&mut self) {
        self.current.zeroize();
        if let Some(prev) = self.previous.as_mut() {
            prev.zeroize();
        }

        self.previous = None;
    }
}

impl<C: CryptoProvider> Drop for TicketKeyRingWith<C> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<C: CryptoProvider> TicketKeyRingWith<C> {
    /// Creates a new STEK ring with default 1-hour rotation and 12-hour ticket lifetime.
    #[must_use]
    pub fn new(now: UnixTimestamp, rng: &mut SecureRng) -> Self {
        Self::with_intervals(
            now,
            rng,
            DEFAULT_STEK_ROTATION_SECS,
            DEFAULT_TICKET_LIFETIME_SECS,
        )
    }

    /// Creates a new STEK ring with explicit STEK rotation interval and ticket lifetime.
    #[must_use]
    pub fn with_intervals(
        now: UnixTimestamp,
        rng: &mut SecureRng,
        rotation_interval_secs: u32,
        ticket_lifetime_secs: u32,
    ) -> Self {
        let rot = rotation_interval_secs.max(1);
        let life = ticket_lifetime_secs.clamp(1, MAX_TICKET_LIFETIME_SECS);
        Self {
            current: TicketKeyWith::<C>::generate(now, rng),
            previous: None,
            rotation_interval_secs: rot,
            ticket_lifetime_secs: life,
        }
    }

    /// Creates a STEK ring from an explicit initial [`TicketKeyWith`] (for `ctgrind` / unit tests).
    #[must_use]
    pub fn from_single_key(
        key: TicketKeyWith<C>,
        rotation_interval_secs: u32,
        ticket_lifetime_secs: u32,
    ) -> Self {
        Self {
            current: key,
            previous: None,
            rotation_interval_secs: rotation_interval_secs.max(1),
            ticket_lifetime_secs: ticket_lifetime_secs.clamp(1, MAX_TICKET_LIFETIME_SECS),
        }
    }

    #[must_use]
    #[inline]
    pub const fn ticket_lifetime_secs(&self) -> u32 {
        self.ticket_lifetime_secs
    }

    #[must_use]
    #[inline]
    pub const fn rotation_interval_secs(&self) -> u32 {
        self.rotation_interval_secs
    }

    #[must_use]
    #[inline]
    pub const fn current_key_name(&self) -> &[u8; STEK_KEY_NAME_LEN] {
        self.current.key_name()
    }

    /// Rotates STEKs if `now - current.created_at >= rotation_interval_secs` (or if `current`
    /// approached the AES-GCM `2^24` record wear-out bound), volatile-zeroizing any retired key.
    ///
    /// If `now - current.created_at >= 2 * rotation_interval_secs`, both `previous` and `current`
    /// have aged past the 2-epoch forward-secrecy window, so `previous` is cleared and zeroized.
    pub fn rotate_if_due(&mut self, now: UnixTimestamp, rng: &mut SecureRng) -> bool {
        let rot = i64::from(self.rotation_interval_secs);
        let elapsed = now.secs().saturating_sub(self.current.created_at.secs());
        let worn_out = self.current.next_counter >= AES_GCM_MAX_RECORDS;
        if elapsed < rot && !worn_out {
            return false;
        }

        let mut next_key = TicketKeyWith::<C>::generate(now, rng);
        while next_key.key_name == self.current.key_name {
            rng.fill_bytes(&mut next_key.key_name);
        }

        if elapsed >= rot.saturating_mul(2) {
            self.previous = None;
            self.current = next_key;
        } else {
            let old_current = core::mem::replace(&mut self.current, next_key);
            self.previous = Some(old_current);
        }

        true
    }

    /// Seals a stateless `psk_dhe_ke` session ticket into `out` (`STATELESS_TICKET_WIRE_LEN` = 132 B),
    /// returning the effective ticket lifetime in seconds.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn seal_ticket(
        &mut self,
        suite: CipherSuite,
        psk: &HashSecret,
        now: UnixTimestamp,
        ticket_age_add: u32,
        sni: Option<&str>,
        peer_authenticated: bool,
        rng: &mut SecureRng,
        out: &mut [u8; STATELESS_TICKET_WIRE_LEN],
    ) -> Option<u32> {
        let _ = self.rotate_if_due(now, rng);
        if self.current.next_counter >= AES_GCM_MAX_RECORDS {
            return None;
        }

        let ctr = self.current.next_counter;
        self.current.next_counter = ctr.wrapping_add(1);

        let mut hedge4 = [0u8; 4];
        rng.fill_bytes(&mut hedge4);
        let mut nonce = *self.current.nonce_base.expose_secret();

        for i in 0..4 {
            if let (Some(d), Some(&h)) = (nonce.get_mut(i), hedge4.get(i)) {
                *d ^= h;
            }
        }

        let ctr_be = ctr.to_be_bytes();
        for i in 0..8 {
            if let (Some(d), Some(&c)) = (nonce.get_mut(4 + i), ctr_be.get(i)) {
                *d ^= c;
            }
        }

        hedge4.zeroize();

        let max_key_window = i64::from(self.rotation_interval_secs)
            .saturating_mul(2)
            .saturating_sub(now.secs().saturating_sub(self.current.created_at.secs()))
            .max(1);
        let max_win_u32 = u32::try_from(max_key_window).unwrap_or(MAX_TICKET_LIFETIME_SECS);
        let effective_lifetime = self.ticket_lifetime_secs.min(max_win_u32);

        let mut pt = [0u8; TICKET_PLAINTEXT_LEN];
        pt[0] = TICKET_FORMAT_VERSION;
        let suite_be = suite.to_u16().to_be_bytes();
        pt[1] = suite_be[0];
        pt[2] = suite_be[1];

        #[allow(clippy::cast_possible_truncation)]
        {
            pt[3] = psk.len() as u8;
        }

        if let Some(dst) = pt.get_mut(4..4 + psk.len()) {
            dst.copy_from_slice(psk.as_bytes());
        }

        if let Some(dst) = pt.get_mut(52..60) {
            dst.copy_from_slice(&now.secs().to_be_bytes());
        }

        if let Some(dst) = pt.get_mut(60..64) {
            dst.copy_from_slice(&effective_lifetime.to_be_bytes());
        }

        if let Some(dst) = pt.get_mut(64..68) {
            dst.copy_from_slice(&ticket_age_add.to_be_bytes());
        }

        let mut flags = 0u8;
        if peer_authenticated {
            flags |= TICKET_FLAG_PEER_AUTH;
        }

        if let Some(host) = sni {
            flags |= TICKET_FLAG_HAS_SNI;
            let tag = canonical_host_tag_128_with::<C>(host);
            if let Some(dst) = pt.get_mut(68..84) {
                dst.copy_from_slice(&tag);
            }
        }

        pt[84] = flags;

        let tag_res =
            self.current
                .aead
                .encrypt_in_place_detached(&nonce, &self.current.key_name, &mut pt);
        let Ok(tag) = tag_res else {
            pt.zeroize();
            nonce.zeroize();
            return None;
        };

        if let Some(dst) = out.get_mut(0..16) {
            dst.copy_from_slice(&self.current.key_name);
        }

        if let Some(dst) = out.get_mut(16..28) {
            dst.copy_from_slice(&nonce);
        }

        if let Some(dst) = out.get_mut(28..28 + TICKET_PLAINTEXT_LEN) {
            dst.copy_from_slice(&pt);
        }

        if let Some(dst) = out.get_mut(28 + TICKET_PLAINTEXT_LEN..STATELESS_TICKET_WIRE_LEN) {
            dst.copy_from_slice(&tag);
        }

        pt.zeroize();
        nonce.zeroize();
        Some(effective_lifetime)
    }

    /// Attempts to authenticate, decrypt, and validate an incoming wire ticket against `current`
    /// or `previous` STEK, `now`, and the `ClientHello` `sni` domain binding.
    ///
    /// Returns `None` on any unrecognized `key_name`, AEAD failure, expiration, or SNI mismatch
    /// so the server falls back seamlessly to a full certificate handshake.
    #[must_use]
    pub fn open_ticket(
        &self,
        wire: &[u8],
        now: UnixTimestamp,
        client_hello_sni: Option<&str>,
    ) -> Option<OpenedTicket> {
        if wire.len() != STATELESS_TICKET_WIRE_LEN {
            return None;
        }

        let key_name = wire.first_chunk::<STEK_KEY_NAME_LEN>()?;
        let nonce = wire.get(16..28)?.first_chunk::<12>()?;
        let ct_src = wire.get(28..28 + TICKET_PLAINTEXT_LEN)?;
        let tag = wire
            .get(28 + TICKET_PLAINTEXT_LEN..STATELESS_TICKET_WIRE_LEN)?
            .first_chunk::<16>()?;

        let key = if ct_eq_fixed(&self.current.key_name, key_name).to_bool() {
            &self.current
        } else if let Some(prev) = self.previous.as_ref()
            && ct_eq_fixed(&prev.key_name, key_name).to_bool()
        {
            prev
        } else {
            return None;
        };

        // Enforce strict 2-epoch STEK forward-secrecy window even if `rotate_if_due` wasn't called yet.
        let max_stek_age = i64::from(self.rotation_interval_secs).saturating_mul(2);
        if now.secs() < key.created_at.secs()
            || now.secs().saturating_sub(key.created_at.secs()) > max_stek_age
        {
            return None;
        }

        let mut buf = [0u8; TICKET_PLAINTEXT_LEN];
        buf.copy_from_slice(ct_src);
        if key
            .aead
            .decrypt_in_place_detached(nonce, key_name, &mut buf, tag)
            .is_err()
        {
            buf.zeroize();
            return None;
        }

        let parsed = (|| -> Option<OpenedTicket> {
            if buf[0] != TICKET_FORMAT_VERSION {
                return None;
            }

            let suite = CipherSuite::from_u16(u16::from_be_bytes([buf[1], buf[2]]))?;
            let psk_len = usize::from(buf[3]);
            if psk_len != suite.hash_len() || psk_len > MAX_HASH_LEN {
                return None;
            }

            let issued_secs = i64::from_be_bytes(*buf.get(52..60)?.first_chunk::<8>()?);
            let lifetime_secs = u32::from_be_bytes(*buf.get(60..64)?.first_chunk::<4>()?);
            if lifetime_secs == 0 || lifetime_secs > MAX_TICKET_LIFETIME_SECS {
                return None;
            }

            if now.secs() < issued_secs
                || now.secs().saturating_sub(issued_secs) > i64::from(lifetime_secs)
            {
                return None;
            }

            let ticket_age_add = u32::from_be_bytes(*buf.get(64..68)?.first_chunk::<4>()?);
            let sni_tag = buf.get(68..84)?.first_chunk::<16>()?;
            let flags = buf[84];
            let ticket_has_sni = (flags & TICKET_FLAG_HAS_SNI) != 0;

            match (ticket_has_sni, client_hello_sni) {
                (true, Some(s)) => {
                    let expected_tag = canonical_host_tag_128_with::<C>(s);
                    if !ct_eq_fixed(sni_tag, &expected_tag).to_bool() {
                        return None;
                    }
                }
                (false, None) => {}
                _ => return None,
            }

            let psk = HashSecret::from_slice(buf.get(4..4 + psk_len)?);
            Some(OpenedTicket {
                suite,
                psk,
                issued_at: UnixTimestamp::from_secs(issued_secs),
                lifetime_secs,
                ticket_age_add,
                peer_authenticated: (flags & TICKET_FLAG_PEER_AUTH) != 0,
            })
        })();

        buf.zeroize();
        parsed
    }
}

/// Compact, collision-resistant origin cache key `(canonical_host_sha256_128, host_len, port)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionCacheKey {
    host_tag: [u8; 16],
    host_len: u8,
    port: u16,
}

impl SessionCacheKey {
    /// Builds a canonical origin key from a hostname or IP literal using provider `C`.
    #[must_use]
    pub fn new_with<C: CryptoProvider>(host: &str, port: u16) -> Self {
        if let Ok(sn) = ServerName::parse(host) {
            return Self::from_server_name_with::<C>(&sn, port);
        }

        #[allow(clippy::cast_possible_truncation)]
        let host_len = host.len().min(253) as u8;
        Self {
            host_tag: canonical_host_tag_128_with::<C>(host),
            host_len,
            port,
        }
    }

    /// Builds a canonical origin key from a hostname or IP literal using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    #[must_use]
    pub fn new(host: &str, port: u16) -> Self {
        Self::new_with::<NativeCrypto>(host, port)
    }

    /// Builds a collision-free origin key from a parsed [`ServerName`] using provider `C`.
    #[must_use]
    pub fn from_server_name_with<C: CryptoProvider>(name: &ServerName, port: u16) -> Self {
        match name {
            ServerName::Dns(d) => {
                let s = d.as_str();
                #[allow(clippy::cast_possible_truncation)]
                let host_len = s.len().min(253) as u8;
                Self {
                    host_tag: canonical_host_tag_128_with::<C>(s),
                    host_len,
                    port,
                }
            }
            ServerName::Ip(IpAddr::V4(v4)) => {
                let mut host_tag = [0u8; 16];
                host_tag[..4].copy_from_slice(&v4.octets());
                Self {
                    host_tag,
                    host_len: 254,
                    port,
                }
            }
            ServerName::Ip(IpAddr::V6(v6)) => Self {
                host_tag: v6.octets(),
                host_len: 255,
                port,
            },
        }
    }

    /// Builds a collision-free origin key from a parsed [`ServerName`] using [`NativeCrypto`].
    #[cfg(feature = "native-crypto")]
    #[must_use]
    pub fn from_server_name(name: &ServerName, port: u16) -> Self {
        Self::from_server_name_with::<NativeCrypto>(name, port)
    }

    #[must_use]
    #[inline]
    pub(crate) const fn host_tag(&self) -> [u8; 16] {
        self.host_tag
    }

    #[must_use]
    #[inline]
    pub(crate) const fn host_len(&self) -> u8 {
        self.host_len
    }

    #[must_use]
    #[inline]
    pub(crate) const fn from_precomputed(host_tag: [u8; 16], host_len: u8, port: u16) -> Self {
        Self {
            host_tag,
            host_len,
            port,
        }
    }
}

/// Single client session ticket entry with pre-derived resumption PSK. Zeroized on [`Drop`].
#[derive(Clone)]
pub struct CachedSessionTicket {
    pub suite: CipherSuite,
    pub psk: HashSecret,
    pub ticket: InlineVec<u8, MAX_SESSION_TICKET_LEN>,
    pub ticket_age_add: u32,
    pub received_at: UnixTimestamp,
    pub lifetime_secs: u32,
}

impl fmt::Debug for CachedSessionTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedSessionTicket")
            .field("suite", &self.suite)
            .field("ticket_len", &self.ticket.len())
            .field("lifetime_secs", &self.lifetime_secs)
            .finish_non_exhaustive()
    }
}

impl Zeroize for CachedSessionTicket {
    fn zeroize(&mut self) {
        self.psk.zeroize();
        self.ticket.as_mut_slice().zeroize();
        self.ticket.clear();
        self.ticket_age_add = 0;
        self.lifetime_secs = 0;
    }
}

impl Drop for CachedSessionTicket {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl CachedSessionTicket {
    #[must_use]
    #[inline]
    pub const fn is_valid_at(&self, now: UnixTimestamp) -> bool {
        if self.lifetime_secs == 0 || self.ticket.is_empty() {
            return false;
        }

        let age = now.secs().saturating_sub(self.received_at.secs());
        now.secs() >= self.received_at.secs() && age <= (self.lifetime_secs as i64)
    }

    /// Computes RFC 8446 §4.2.11.1 `obfuscated_ticket_age` in milliseconds (`wrapping_add`).
    #[must_use]
    #[inline]
    pub const fn obfuscated_ticket_age(&self, now: UnixTimestamp) -> u32 {
        let raw = now.secs().saturating_sub(self.received_at.secs());
        let elapsed_s = if raw > 0 { raw.cast_unsigned() } else { 0 };
        #[allow(clippy::cast_possible_truncation)]
        let age_ms = (elapsed_s.wrapping_mul(1000)) as u32;
        age_ms.wrapping_add(self.ticket_age_add)
    }
}

struct OriginTicketSlot {
    key: SessionCacheKey,
    last_touch_gen: u64,
    tickets: [Option<CachedSessionTicket>; MAX_TICKETS_PER_ORIGIN],
}

impl OriginTicketSlot {
    const fn empty() -> Self {
        Self {
            key: SessionCacheKey {
                host_tag: [0u8; 16],
                host_len: 0,
                port: 0,
            },
            last_touch_gen: 0,
            tickets: [None, None],
        }
    }

    const fn is_empty(&self) -> bool {
        self.tickets[0].is_none() && self.tickets[1].is_none()
    }
}

/// Arena-allocated bounded LRU client session ticket cache enforcing **single-use pop semantics**
/// (RFC 8446 Appendix C.4 client tracking / linkability defense).
pub struct TlsSessionCache<'a> {
    slots: &'a mut [Option<OriginTicketSlot>],
    clock_gen: u64,
}

impl fmt::Debug for TlsSessionCache<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSessionCache")
            .field("capacity_origins", &self.slots.len())
            .field("cached_tickets", &self.ticket_count())
            .finish()
    }
}

impl Drop for TlsSessionCache<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<'a> TlsSessionCache<'a> {
    /// Allocates a bounded [`TlsSessionCache`] for up to `max_origins` distinct origins in `arena`
    /// (up to [`MAX_TICKETS_PER_ORIGIN`] single-use tickets retained per origin).
    pub fn new_in(arena: &mut Arena<'a>, max_origins: usize) -> Result<Self, AllocError> {
        let cap = max_origins.max(1);
        let slots = arena.alloc_with(cap, |_| None)?;
        Ok(Self {
            slots,
            clock_gen: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Total number of buffered single-use tickets currently stored across all origins.
    #[must_use]
    pub fn ticket_count(&self) -> usize {
        let mut n = 0usize;
        for slot in self.slots.iter().flatten() {
            for t in &slot.tickets {
                if t.is_some() {
                    n += 1;
                }
            }
        }

        n
    }

    /// Volatile-zeroizes and drops all cached tickets.
    pub fn clear(&mut self) {
        for slot_opt in self.slots.iter_mut() {
            *slot_opt = None;
        }
    }

    /// Stores a newly received single-use [`CachedSessionTicket`] under `key`, evicting the
    /// least-recently-touched origin if the cache is full.
    pub fn insert(&mut self, key: SessionCacheKey, mut ticket: CachedSessionTicket) {
        if ticket.lifetime_secs == 0 || ticket.ticket.is_empty() {
            ticket.zeroize();
            return;
        }

        ticket.lifetime_secs = ticket.lifetime_secs.min(MAX_TICKET_LIFETIME_SECS);
        self.clock_gen = self.clock_gen.wrapping_add(1);
        let touch = self.clock_gen;

        // 1. Existing origin slot: append or replace oldest ticket in FIFO order.
        for slot_opt in self.slots.iter_mut() {
            if let Some(slot) = slot_opt
                && slot.key == key
            {
                slot.last_touch_gen = touch;
                if slot.tickets[0].is_none() {
                    slot.tickets[0] = Some(ticket);
                } else if slot.tickets[1].is_none() {
                    slot.tickets[1] = Some(ticket);
                } else {
                    slot.tickets[0] = slot.tickets[1].take();
                    slot.tickets[1] = Some(ticket);
                }

                return;
            }
        }

        // 2. Empty origin slot, or evict least-recently-touched origin slot.
        let mut target_idx = 0usize;
        let mut min_gen = u64::MAX;
        for (idx, slot_opt) in self.slots.iter().enumerate() {
            match slot_opt {
                None => {
                    target_idx = idx;
                    break;
                }
                Some(s) if s.is_empty() => {
                    target_idx = idx;
                    break;
                }
                Some(s) if s.last_touch_gen < min_gen => {
                    min_gen = s.last_touch_gen;
                    target_idx = idx;
                }
                Some(_) => {}
            }
        }

        if let Some(dst) = self.slots.get_mut(target_idx) {
            let mut new_slot = OriginTicketSlot::empty();
            new_slot.key = key;
            new_slot.last_touch_gen = touch;
            new_slot.tickets[0] = Some(ticket);
            *dst = Some(new_slot);
        }
    }

    /// Pops at most **one** valid, unexpired ticket for `key` whose cipher suite is permitted by
    /// `cipher_predicate` (RFC 8446 Appendix C.4 single-use semantics).
    ///
    /// Expired tickets encountered on `key` are immediately evicted and zeroized.
    pub fn take_ticket<F>(
        &mut self,
        key: &SessionCacheKey,
        now: UnixTimestamp,
        mut cipher_predicate: F,
    ) -> Option<CachedSessionTicket>
    where
        F: FnMut(CipherSuite) -> bool,
    {
        self.clock_gen = self.clock_gen.wrapping_add(1);
        let touch = self.clock_gen;

        for slot_opt in self.slots.iter_mut() {
            let Some(slot) = slot_opt.as_mut() else {
                continue;
            };

            if &slot.key != key {
                continue;
            }

            slot.last_touch_gen = touch;
            let mut picked: Option<CachedSessionTicket> = None;
            for entry in &mut slot.tickets {
                let is_expired = entry.as_ref().is_some_and(|t| !t.is_valid_at(now));
                if is_expired {
                    *entry = None;
                    continue;
                }

                if picked.is_none() && entry.as_ref().is_some_and(|t| cipher_predicate(t.suite)) {
                    picked = entry.take();
                }
            }

            if slot.tickets[0].is_none() && slot.tickets[1].is_some() {
                slot.tickets[0] = slot.tickets[1].take();
            }

            if slot.is_empty() {
                *slot_opt = None;
            }

            return picked;
        }

        None
    }
}

/// Interior-mutable session ticket store abstraction allowing [`crate::ClientConfig`] and
/// [`crate::TlsStream`] to remain covariant over arena lifetimes without heap allocation.
pub trait SessionTicketStore: fmt::Debug {
    /// Inserts a newly received single-use [`CachedSessionTicket`] under `key`.
    fn insert_ticket(&self, key: SessionCacheKey, ticket: CachedSessionTicket);

    /// Pops at most one unexpired ticket for `key` permitted by `ciphers` (single-use semantics).
    fn take_valid_ticket(
        &self,
        key: &SessionCacheKey,
        now: UnixTimestamp,
        ciphers: CipherPolicy,
    ) -> Option<CachedSessionTicket>;
}

impl SessionTicketStore for core::cell::RefCell<TlsSessionCache<'_>> {
    fn insert_ticket(&self, key: SessionCacheKey, ticket: CachedSessionTicket) {
        if let Ok(mut guard) = self.try_borrow_mut() {
            guard.insert(key, ticket);
        }
    }

    fn take_valid_ticket(
        &self,
        key: &SessionCacheKey,
        now: UnixTimestamp,
        ciphers: CipherPolicy,
    ) -> Option<CachedSessionTicket> {
        let Ok(mut guard) = self.try_borrow_mut() else {
            return None;
        };

        guard.take_ticket(key, now, |suite| ciphers.allows(suite))
    }
}
