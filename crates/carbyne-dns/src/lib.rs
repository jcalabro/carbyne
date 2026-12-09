#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::future_not_send)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Zero-allocation async cached DNS stub resolver (`carbyne-dns`).
//!
//! Runs identically over Linux `io_uring` and `carbyne-sim` (`SimEngine`), enforcing RFC 5452
//! source-address + TXID + question verification, automatic TC-bit TCP fallback, CNAME chain
//! loop detection, `/etc/hosts` & `/etc/resolv.conf` support, and bounded SipHash-1-3 LRU caching.

pub mod cache;
pub mod platform;
pub mod resolver;
pub mod server;

pub use cache::{CachedOutcome, DnsCache, DnsCacheHit, DnsCacheKey, MAX_CACHED_IPS};
#[allow(unused_imports, unreachable_pub)]
pub use platform::*;
pub use resolver::{
    ArenaDnsExt, DnsError, DnsIo, DnsResolver, DnsSocketFactory, DnsStats, DnsStatsSnapshot,
    MAX_CNAME_DEPTH, MAX_TCP_DNS_RESPONSE_BYTES, PreopenedTcpPool, ResolverConfig, ResolverMode,
};
pub use server::{StaticDnsZone, StaticZoneRdata};
