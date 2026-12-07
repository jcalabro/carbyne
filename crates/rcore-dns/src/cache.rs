//! Bounded HashDoS-resistant LRU DNS cache with RFC 2308 positive and negative TTL entries.

use core::fmt;
use core::hash::{Hash, Hasher};

use rcore_alloc::{AllocError, Arena};
use rcore_collections::{InlineVec, LruCache};
use rcore_hash::SipBuildHasher13;
use rcore_net::{DnsName, DnsRecordType, IpAddr};
use rcore_time::{Duration, Instant};

/// Maximum IP addresses cached per `(name, qtype)` entry.
pub const MAX_CACHED_IPS: usize = 16;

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
        self.qtype == other.qtype && self.name.as_str() == other.name.as_str()
    }
}

impl Hash for DnsCacheKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.as_str().as_bytes().hash(state);
        self.qtype.to_u16().hash(state);
    }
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

    /// Looks up `(name, qtype)` at explicit monotonic time `now`. Expired entries are evicted.
    pub fn get(
        &mut self,
        name: &DnsName,
        qtype: DnsRecordType,
        now: Instant,
    ) -> Option<CachedOutcome> {
        let key = DnsCacheKey::new(name, qtype);
        let entry = self.lru.get(&key)?.clone();
        if now >= entry.expires_at {
            let _ = self.lru.remove(&key);
            return None;
        }
        Some(entry.outcome)
    }

    /// Inserts a positive or negative DNS entry with explicit monotonic time `now` and wire TTL seconds.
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
        let raw_ttl = Duration::from_secs_saturating(u64::from(ttl_secs));
        let cap_ttl = match outcome {
            CachedOutcome::Addresses(_) => self.max_ttl,
            CachedOutcome::NxDomain | CachedOutcome::NoData => self.neg_max_ttl,
        };
        let clamped = if raw_ttl < self.min_ttl {
            self.min_ttl
        } else if raw_ttl > cap_ttl {
            cap_ttl
        } else {
            raw_ttl
        };
        let expires_at = Instant::from_nanos(now.as_nanos().saturating_add(clamped.as_nanos()));
        let key = DnsCacheKey::new(name, qtype);
        let _ = self.lru.put(
            key,
            CacheEntry {
                outcome,
                expires_at,
            },
        );
    }
}
