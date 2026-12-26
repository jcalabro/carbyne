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
//! Runs identically over Linux `io_uring`, Darwin `kqueue`, and `carbyne-sim` (`SimEngine`).
//!
//! - Forged replies: a connected socket and source port per query, and checks of the sender, TXID,
//!   and question. A query that keeps drawing mismatched replies moves to TCP (RFC 5452).
//! - Transport: A and AAAA queries at once, EDNS with a fallback to plain DNS (RFC 6891), TCP when a
//!   reply is truncated, and failover across nameservers with jittered backoff.
//! - Cache: a bounded SipHash-1-3 LRU. Negative answers need an SOA, and an NXDOMAIN covers every
//!   type of its name (RFC 2308). Identical lookups that overlap share one query.
//! - Failures: a name that no nameserver could resolve is not asked about again for 1 to 30 seconds,
//!   longer with each failure in a row (RFC 9520).
//! - System configuration: `/etc/resolv.conf` and `/etc/hosts` on Linux, following their changes, and
//!   `mDNSResponder` on Darwin. [`DnsResolver::set_resolv`] switches nameservers by hand.
//! - `localhost`, `.invalid`, and `.onion` never reach a nameserver (RFC 6761, RFC 7686).
//! - Metrics: [`DnsResolver::observe`] reports lookups, queries per nameserver, and the cache.
//!
//! It does not validate DNSSEC. [`ResolverConfig`] holds every tunable.

pub mod cache;
mod merge;
pub mod platform;
pub mod resolver;
pub mod server;

pub use cache::{CachedOutcome, DnsCache, DnsCacheHit, DnsCacheKey, MAX_CACHED_IPS};
#[allow(unused_imports, unreachable_pub)]
pub use platform::*;
pub use resolver::{
    ArenaDnsExt, DnsError, DnsIo, DnsResolver, DnsSocketFactory, DnsStats, MAX_CNAME_DEPTH,
    MAX_TCP_DNS_RESPONSE_BYTES, ResolverConfig, ResolverMode,
};
pub use server::{StaticDnsZone, StaticZoneRdata};
