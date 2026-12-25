//! Bounded HashDoS-resistant LRU DNS cache with RFC 2308 positive and negative TTL entries.

use core::fmt;
use core::hash::{Hash, Hasher};

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{InlineVec, LruCache};
use carbyne_hash::SipBuildHasher13;
use carbyne_net::{DnsName, DnsRecordType, IpAddr, MAX_DNS_TEXT_NAME_LEN};
use carbyne_time::{Duration, Instant};

/// Maximum IP addresses cached per `(name, qtype)` entry.
pub const MAX_CACHED_IPS: usize = 16;

/// Type under which NXDOMAIN is stored, because it covers every type of a name (RFC 2308 §5).
/// Type 0 is reserved, so no query uses it.
const ANY_TYPE: DnsRecordType = DnsRecordType::Other(0);

/// Canonical lowercased DNS cache key `(name, qtype)`.
#[derive(Debug, Clone, Copy, Eq)]
pub struct DnsCacheKey {
    pub name: DnsName,
    pub qtype: DnsRecordType,
}

impl DnsCacheKey {
    #[must_use]
    pub fn new(name: &DnsName, qtype: DnsRecordType) -> Self {
        Self {
            name: name.to_ascii_lowercase(),
            qtype,
        }
    }
}

impl PartialEq for DnsCacheKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.qtype == other.qtype && self.name == other.name
    }
}

impl Hash for DnsCacheKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_dns_key_parts(self.name.as_str(), self.qtype, state);
    }
}

/// Returns non-zero if any lane in `x` is an ASCII uppercase byte (`'A'..='Z'`).
#[inline]
const fn swar_upper_mask_u64(x: u64) -> u64 {
    const HI: u64 = 0x8080_8080_8080_8080;
    const GE_A: u64 = 0x3F3F_3F3F_3F3F_3F3F; // 0x80 - b'A'
    const GE_Z1: u64 = 0x2525_2525_2525_2525; // 0x80 - (b'Z' + 1)
    let no_hi = x & !HI;
    let ascii_7bit = !x & HI;
    let ge_a = no_hi.wrapping_add(GE_A) & HI;
    let lt_z1 = !(no_hi.wrapping_add(GE_Z1)) & HI;
    ge_a & lt_z1 & ascii_7bit
}

#[inline]
fn has_ascii_uppercase_fast(bytes: &[u8]) -> bool {
    let mut off = 0usize;
    let mut mask = 0u64;
    while let Some(chunk) = bytes.get(off..).and_then(|s| s.first_chunk::<8>()) {
        mask |= swar_upper_mask_u64(u64::from_ne_bytes(*chunk));
        off += 8;
    }

    if mask != 0 {
        return true;
    }

    if let Some(rem) = bytes.get(off..) {
        for &b in rem {
            if b.is_ascii_uppercase() {
                return true;
            }
        }
    }

    false
}

#[inline]
fn hash_dns_key_parts<H: Hasher>(name: &str, qtype: DnsRecordType, state: &mut H) {
    let bytes = name.as_bytes();
    let len = bytes.len();
    state.write_usize(len);

    // Zero-copy fast path when already lowercase (99% of lookups: zero stack writes or stalls).
    if !has_ascii_uppercase_fast(bytes) {
        state.write(bytes);
        state.write_u16(qtype.to_u16());
        return;
    }

    if len <= MAX_DNS_TEXT_NAME_LEN {
        let mut folded = [core::mem::MaybeUninit::<u8>::uninit(); 256];
        let mut bb = carbyne_bytes::ByteBuf::from_uninit_slice(&mut folded);
        let mut off = 0usize;

        while let Some(chunk) = bytes.get(off..).and_then(|s| s.first_chunk::<8>()) {
            let x = u64::from_ne_bytes(*chunk);
            let low = (x | (swar_upper_mask_u64(x) >> 2)).to_ne_bytes();
            let _ = bb.put_slice(&low);
            off += 8;
        }

        if let Some(rem) = bytes.get(off..) {
            for &b in rem {
                let _ = bb.put_u8(b.to_ascii_lowercase());
            }
        }

        state.write(bb.as_bytes());
    } else {
        for &b in bytes {
            state.write_u8(b.to_ascii_lowercase());
        }
    }

    state.write_u16(qtype.to_u16());
}

#[inline]
fn compute_dns_key_hash(hasher: &SipBuildHasher13, name: &DnsName, qtype: DnsRecordType) -> u64 {
    use core::hash::BuildHasher as _;
    let mut h = hasher.build_hasher();
    hash_dns_key_parts(name.as_str(), qtype, &mut h);
    h.finish()
}

/// Compact register-sized result returned by [`DnsCache::lookup_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsCacheHit {
    Addresses(usize),
    NxDomain,
    NoData,
}

/// Cached DNS resolution result (positive answers or RFC 2308 negative cache).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum CachedOutcome {
    Addresses(InlineVec<IpAddr, MAX_CACHED_IPS>),
    NxDomain,
    NoData,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    outcome: CachedOutcome,
    expires_at: Instant,
}

/// Arena-backed bounded LRU DNS cache keyed with SipHash-1-3 (HashDoS-resistant, deterministic).
pub struct DnsCache<'a> {
    lru: LruCache<'a, DnsCacheKey, CacheEntry, SipBuildHasher13>,
    min_ttl: Duration,
    max_ttl: Duration,
    neg_max_ttl: Duration,
}

impl fmt::Debug for DnsCache<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsCache")
            .field("len", &self.lru.len())
            .field("capacity", &self.lru.capacity())
            .finish()
    }
}

impl<'a> DnsCache<'a> {
    /// Carves a bounded DNS LRU cache inside `arena` using explicit `SipHash` keys `(k0, k1)`.
    pub fn new_in(
        arena: &mut Arena<'a>,
        capacity: usize,
        k0: u64,
        k1: u64,
    ) -> Result<Self, AllocError> {
        let lru = LruCache::new_in_with_hasher(arena, capacity, SipBuildHasher13::new(k0, k1))?;
        Ok(Self {
            lru,
            min_ttl: Duration::from_secs_saturating(1),
            max_ttl: Duration::from_secs_saturating(3_600),
            neg_max_ttl: Duration::from_secs_saturating(300),
        })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.lru.len()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.lru.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.lru.is_empty()
    }

    /// Bounds how long entries live. A maximum wins over a larger `min_ttl`, and a maximum of zero
    /// turns that kind of caching off.
    #[inline]
    pub const fn set_ttl_bounds(
        &mut self,
        min_ttl: Duration,
        max_ttl: Duration,
        neg_max_ttl: Duration,
    ) {
        self.min_ttl = min_ttl;
        self.max_ttl = max_ttl;
        self.neg_max_ttl = neg_max_ttl;
    }

    #[inline]
    pub fn clear(&mut self) {
        self.lru.clear();
    }

    /// Reads the entry stored under exactly `(name, qtype)`, evicting it if it has expired.
    #[inline]
    fn read<R>(
        &mut self,
        name: &DnsName,
        qtype: DnsRecordType,
        now: Instant,
        read: impl FnOnce(&CachedOutcome) -> R,
    ) -> Option<R> {
        let hash = compute_dns_key_hash(self.lru.hasher(), name, qtype);
        let is_key = |k: &DnsCacheKey| k.qtype == qtype && k.name == *name;
        match self.lru.get_by_hash(hash, is_key) {
            Some(entry) if now < entry.expires_at => return Some(read(&entry.outcome)),
            Some(_) => {}
            None => return None,
        }

        let _ = self.lru.remove_by_hash(hash, is_key);
        None
    }

    /// Whether a live NXDOMAIN covers every type of `name`. Kept out of line so that hits stay fast.
    #[inline(never)]
    fn covering_nxdomain(&mut self, name: &DnsName, now: Instant) -> bool {
        self.read(name, ANY_TYPE, now, |_| ()).is_some()
    }

    fn remove(&mut self, name: &DnsName, qtype: DnsRecordType) {
        let hash = compute_dns_key_hash(self.lru.hasher(), name, qtype);
        let _ = self
            .lru
            .remove_by_hash(hash, |k| k.qtype == qtype && k.name == *name);
    }

    /// Looks up `(name, qtype)` at explicit monotonic time `now`, writing positive IPs directly
    /// into `out` without copying the 256-byte key or full [`CachedOutcome`] container.
    #[inline]
    pub fn lookup_into(
        &mut self,
        name: &DnsName,
        qtype: DnsRecordType,
        now: Instant,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Option<DnsCacheHit> {
        let hit = self.read(name, qtype, now, |outcome| match outcome {
            CachedOutcome::Addresses(ips) => {
                let mut added = 0usize;
                for &ip in ips.as_slice() {
                    if !out.as_slice().contains(&ip) && out.try_push(ip).is_ok() {
                        added += 1;
                    }
                }

                DnsCacheHit::Addresses(added)
            }
            CachedOutcome::NxDomain => DnsCacheHit::NxDomain,
            CachedOutcome::NoData => DnsCacheHit::NoData,
        });
        if hit.is_some() {
            return hit;
        }

        self.covering_nxdomain(name, now)
            .then_some(DnsCacheHit::NxDomain)
    }

    /// Looks up `(name, qtype)` at explicit monotonic time `now`. Expired entries are evicted.
    pub fn get(
        &mut self,
        name: &DnsName,
        qtype: DnsRecordType,
        now: Instant,
    ) -> Option<CachedOutcome> {
        let hit = self.read(name, qtype, now, CachedOutcome::clone);
        if hit.is_some() {
            return hit;
        }

        self.covering_nxdomain(name, now)
            .then_some(CachedOutcome::NxDomain)
    }

    /// Inserts a positive or negative DNS entry with explicit monotonic time `now` and wire TTL
    /// seconds, replacing what was known about `(name, qtype)`. NXDOMAIN answers for every type
    /// that has no live entry of its own (RFC 2308 §5).
    ///
    /// Per RFC 1035 §3.2.1, RFC 2181 §8, and RFC 2308 §5, `ttl_secs == 0` is never cached.
    pub fn put(
        &mut self,
        name: &DnsName,
        qtype: DnsRecordType,
        outcome: CachedOutcome,
        ttl_secs: u32,
        now: Instant,
    ) {
        if self.lru.capacity() == 0 {
            return;
        }

        let (stored_type, replaced_type, cap_ttl) = match outcome {
            CachedOutcome::Addresses(_) => (qtype, ANY_TYPE, self.max_ttl),
            CachedOutcome::NoData => (qtype, ANY_TYPE, self.neg_max_ttl),
            CachedOutcome::NxDomain => (ANY_TYPE, qtype, self.neg_max_ttl),
        };

        self.remove(name, replaced_type);
        let ttl = Duration::from_secs_saturating(u64::from(ttl_secs))
            .max(self.min_ttl)
            .min(cap_ttl);
        if ttl_secs == 0 || ttl.is_zero() {
            self.remove(name, stored_type);
            return;
        }

        let expires_at = Instant::from_nanos(now.as_nanos().saturating_add(ttl.as_nanos()));
        let _ = self.lru.put(
            DnsCacheKey::new(name, stored_type),
            CacheEntry {
                outcome,
                expires_at,
            },
        );
    }
}
