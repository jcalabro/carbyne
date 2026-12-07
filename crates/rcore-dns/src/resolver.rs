//! Async zero-allocation cached DNS stub resolver (UDP + TCP fallback on TC bit).
//!
//! Works identically over Linux `io_uring` and `rcore-sim` (`SimEngine`), using explicit
//! `Clock`, `Rng`, `IoPool`, and `DnsSocketFactory` — zero global state, zero implicit syscalls.

use core::cell::RefCell;
use core::mem::MaybeUninit;

use rcore_alloc::{AllocError, Arena};
use rcore_bytes::ByteBuf;
use rcore_collections::InlineVec;
use rcore_io::{IoPool, StreamBuf, TcpConn, UdpSock};
use rcore_net::{
    DEFAULT_EDNS_UDP_SIZE, DnsClass, DnsMessage, DnsName, DnsRcode, DnsRdata, DnsRecordType,
    DnsWireError, IpAddr, ResolvConfig, SocketAddr, decode_dns_tcp_frame, encode_dns_query,
    encode_dns_tcp_frame, lookup_hosts,
};
use rcore_ops::{Backoff, BackoffConfig, Counter, JitterMode};
use rcore_rand::Rng;
use rcore_runtime::ShardCtx;
use rcore_sys::Errno;
use rcore_time::{Clock, Duration, Instant};

use crate::cache::{CachedOutcome, DnsCache, MAX_CACHED_IPS};

/// Maximum CNAME chain hops followed when extracting answers.
pub const MAX_CNAME_DEPTH: usize = 8;
/// Maximum UDP packets drained while awaiting a matching RFC 5452 response per attempt.
const MAX_SPOOFED_DRAIN_PER_ATTEMPT: usize = 16;

/// Error returned by [`DnsResolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    InvalidName(DnsWireError),
    NoNameservers,
    NxDomain,
    NoRecords,
    ServerFailure(DnsRcode),
    CnameLoop,
    Timeout,
    Io(Errno),
    PoolExhausted,
    Wire(DnsWireError),
}

/// Telemetry counters recorded by [`DnsResolver`] (dogfooding `rcore-ops::Counter`).
#[derive(Debug, Default)]
pub struct DnsStats {
    pub hosts_hits: Counter,
    pub cache_hits: Counter,
    pub cache_neg_hits: Counter,
    pub cache_misses: Counter,
    pub udp_queries: Counter,
    pub tcp_fallbacks: Counter,
    pub retries: Counter,
    pub spoofed_or_corrupt_dropped: Counter,
}

/// Snapshot of [`DnsStats`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DnsStatsSnapshot {
    pub hosts_hits: u64,
    pub cache_hits: u64,
    pub cache_neg_hits: u64,
    pub cache_misses: u64,
    pub udp_queries: u64,
    pub tcp_fallbacks: u64,
    pub retries: u64,
    pub spoofed_or_corrupt_dropped: u64,
}

impl DnsStats {
    #[must_use]
    pub const fn snapshot(&self) -> DnsStatsSnapshot {
        DnsStatsSnapshot {
            hosts_hits: self.hosts_hits.get(),
            cache_hits: self.cache_hits.get(),
            cache_neg_hits: self.cache_neg_hits.get(),
            cache_misses: self.cache_misses.get(),
            udp_queries: self.udp_queries.get(),
            tcp_fallbacks: self.tcp_fallbacks.get(),
            retries: self.retries.get(),
            spoofed_or_corrupt_dropped: self.spoofed_or_corrupt_dropped.get(),
        }
    }
}

/// Socket factory seam for on-demand TCP fallback sockets (and optional UDP sockets).
///
/// Production Linux callers use [`OsSocketFactory`]; `rcore-sim` callers pass
/// [`PreopenedTcpPool`] populated via `sim.open_tcp_socket(node_id)`.
pub trait DnsSocketFactory {
    fn open_tcp(&self, ipv6: bool) -> Result<TcpConn, Errno>;
}

/// Linux OS socket factory opening non-blocking `SOCK_CLOEXEC` TCP sockets on demand.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsSocketFactory;

impl DnsSocketFactory for OsSocketFactory {
    #[inline]
    fn open_tcp(&self, ipv6: bool) -> Result<TcpConn, Errno> {
        rcore_io::open_tcp_socket(ipv6)
    }
}

/// Deterministic pre-opened `TcpConn` pool for `rcore-sim` TCP DNS fallback.
#[derive(Debug)]
pub struct PreopenedTcpPool<const N: usize = 8> {
    sockets: RefCell<InlineVec<TcpConn, N>>,
}

impl<const N: usize> Default for PreopenedTcpPool<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PreopenedTcpPool<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sockets: RefCell::new(InlineVec::new()),
        }
    }

    pub fn push(&self, conn: TcpConn) -> Result<(), TcpConn> {
        self.sockets
            .borrow_mut()
            .try_push(conn)
            .map(|_| ())
            .map_err(|e| e.0)
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.sockets.borrow().len()
    }
}

impl<const N: usize> DnsSocketFactory for PreopenedTcpPool<N> {
    fn open_tcp(&self, _ipv6: bool) -> Result<TcpConn, Errno> {
        self.sockets.borrow_mut().pop().ok_or(Errno::EMFILE)
    }
}

/// Explicit I/O and time capabilities passed to [`DnsResolver`] queries.
///
/// Bundling these explicit capabilities keeps every query method concise while guaranteeing
/// zero hidden syscalls, zero ambient clocks, and 100% deterministic replay in `rcore-sim`.
pub struct DnsIo<'rt, 'c, C: Clock + ?Sized, F: DnsSocketFactory + ?Sized> {
    pub ctx: ShardCtx<'rt>,
    pub udp: &'c UdpSock,
    pub tcp_factory: &'c F,
    pub pool: &'rt IoPool<'rt>,
    pub clock: &'c C,
}

impl<C: Clock + ?Sized, F: DnsSocketFactory + ?Sized> core::fmt::Debug for DnsIo<'_, '_, C, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DnsIo").finish_non_exhaustive()
    }
}

/// Configuration for [`DnsResolver`].
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    pub resolv: ResolvConfig,
    pub per_attempt_timeout: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub edns_udp_size: Option<u16>,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub neg_max_ttl: Duration,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self::from_resolv(ResolvConfig::new().with_default_nameserver())
    }
}

impl ResolverConfig {
    #[must_use]
    pub fn from_resolv(resolv: ResolvConfig) -> Self {
        let timeout_secs = u64::from(resolv.timeout_secs.max(1));
        let edns_udp_size = if resolv.edns0 {
            Some(DEFAULT_EDNS_UDP_SIZE)
        } else {
            None
        };
        Self {
            resolv,
            per_attempt_timeout: Duration::from_secs_saturating(timeout_secs),
            initial_backoff: Duration::from_millis_saturating(20),
            max_backoff: Duration::from_millis_saturating(500),
            edns_udp_size,
            min_ttl: Duration::from_secs_saturating(1),
            max_ttl: Duration::from_secs_saturating(3_600),
            neg_max_ttl: Duration::from_secs_saturating(300),
        }
    }
}

/// Async cached DNS stub resolver operating over a persistent bound `UdpSock` + TCP fallback.
#[derive(Debug)]
pub struct DnsResolver<'a> {
    cfg: ResolverConfig,
    hosts_bytes: &'a [u8],
    cache: DnsCache<'a>,
    stats: DnsStats,
    ns_cursor: usize,
}

impl<'a> DnsResolver<'a> {
    /// Carves a [`DnsResolver`] with a bounded `cache_cap`-entry SipHash-1-3 LRU cache in `arena`.
    pub fn new_in(
        arena: &mut Arena<'a>,
        cfg: ResolverConfig,
        hosts_bytes: &'a [u8],
        cache_cap: usize,
        rng: &mut Rng,
    ) -> Result<Self, AllocError> {
        let k0 = rng.next_u64();
        let k1 = rng.next_u64();
        let mut cache = DnsCache::new_in(arena, cache_cap, k0, k1)?;
        cache.set_ttl_bounds(cfg.min_ttl, cfg.max_ttl, cfg.neg_max_ttl);
        Ok(Self {
            cfg,
            hosts_bytes,
            cache,
            stats: DnsStats::default(),
            ns_cursor: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn config(&self) -> &ResolverConfig {
        &self.cfg
    }

    #[must_use]
    #[inline]
    pub const fn stats(&self) -> DnsStatsSnapshot {
        self.stats.snapshot()
    }

    #[must_use]
    #[inline]
    pub const fn cache_len(&self) -> usize {
        self.cache.len()
    }

    #[inline]
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    /// Resolves `hostname` for IPv4 (`A`) records into `out`, checking IP literals, `/etc/hosts`,
    /// bounded LRU cache, search domains, and upstream nameservers (UDP + TCP fallback on TC=1).
    pub async fn resolve_a<C: Clock + ?Sized, F: DnsSocketFactory + ?Sized>(
        &mut self,
        io: &DnsIo<'_, '_, C, F>,
        rng: &mut Rng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        self.resolve_typed(io, rng, hostname, DnsRecordType::A, out)
            .await
    }

    /// Resolves `hostname` for IPv6 (`AAAA`) records into `out`.
    pub async fn resolve_aaaa<C: Clock + ?Sized, F: DnsSocketFactory + ?Sized>(
        &mut self,
        io: &DnsIo<'_, '_, C, F>,
        rng: &mut Rng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        self.resolve_typed(io, rng, hostname, DnsRecordType::Aaaa, out)
            .await
    }

    /// Resolves both `A` and `AAAA` records for `hostname` into `out` (succeeds if either yields IPs).
    pub async fn resolve_ips<C: Clock + ?Sized, F: DnsSocketFactory + ?Sized>(
        &mut self,
        io: &DnsIo<'_, '_, C, F>,
        rng: &mut Rng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        if let Ok(ip) = IpAddr::parse_str(hostname) {
            let _ = out.try_push(ip);
            return Ok(1);
        }
        let start = out.len();
        if !self.hosts_bytes.is_empty() {
            let added = lookup_hosts(self.hosts_bytes, hostname, out);
            if added > 0 {
                self.stats.hosts_hits.inc();
                return Ok(added);
            }
        }
        let r4 = self
            .resolve_typed(io, rng, hostname, DnsRecordType::A, out)
            .await;
        let r6 = self
            .resolve_typed(io, rng, hostname, DnsRecordType::Aaaa, out)
            .await;
        let total = out.len().saturating_sub(start);
        if total > 0 {
            return Ok(total);
        }
        match (r4, r6) {
            (Err(e), _) | (_, Err(e)) => Err(e),
            (Ok(_), Ok(_)) => Err(DnsError::NoRecords),
        }
    }

    async fn resolve_typed<C: Clock + ?Sized, F: DnsSocketFactory + ?Sized>(
        &mut self,
        io: &DnsIo<'_, '_, C, F>,
        rng: &mut Rng,
        hostname: &str,
        qtype: DnsRecordType,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        // 1. IP literal short-circuit (zero network I/O).
        if let Ok(ip) = IpAddr::parse_str(hostname) {
            let matches = matches!(
                (ip, qtype),
                (IpAddr::V4(_), DnsRecordType::A) | (IpAddr::V6(_), DnsRecordType::Aaaa)
            );
            if matches {
                if !out.as_slice().contains(&ip) {
                    let _ = out.try_push(ip);
                    return Ok(1);
                }
                return Ok(0);
            }
            return Err(DnsError::NoRecords);
        }

        // 2. `/etc/hosts` short-circuit (zero network I/O).
        if !self.hosts_bytes.is_empty() {
            let mut tmp: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
            let _ = lookup_hosts(self.hosts_bytes, hostname, &mut tmp);
            let mut added = 0usize;
            for &ip in tmp.as_slice() {
                let matches = matches!(
                    (ip, qtype),
                    (IpAddr::V4(_), DnsRecordType::A) | (IpAddr::V6(_), DnsRecordType::Aaaa)
                );
                if matches && !out.as_slice().contains(&ip) && out.try_push(ip).is_ok() {
                    added += 1;
                }
            }
            if added > 0 {
                self.stats.hosts_hits.inc();
                return Ok(added);
            }
        }

        // 3. Iterate search candidates lazily (keeps async future state tiny — zero 2 KiB array!).
        let total_candidates = self.search_candidate_count(hostname)?;
        let mut last_err = DnsError::NxDomain;
        for cand_idx in 0..total_candidates {
            let Some(cand) = self.search_candidate_at(hostname, cand_idx) else {
                continue;
            };
            match self.query_single_name(io, rng, &cand, qtype, out).await {
                Ok(added) => return Ok(added),
                Err(DnsError::NxDomain) => {
                    last_err = DnsError::NxDomain;
                }
                Err(e) => {
                    last_err = e;
                    if !matches!(e, DnsError::NoRecords) {
                        return Err(e);
                    }
                }
            }
        }
        Err(last_err)
    }

    fn search_candidate_count(&self, hostname: &str) -> Result<usize, DnsError> {
        let _ = DnsName::parse(hostname).map_err(DnsError::InvalidName)?;
        if hostname.ends_with('.') || self.cfg.resolv.search.is_empty() {
            Ok(1)
        } else {
            Ok(1 + self.cfg.resolv.search.len())
        }
    }

    fn search_candidate_at(&self, hostname: &str, idx: usize) -> Option<DnsName> {
        let base = DnsName::parse(hostname).ok()?;
        let search = self.cfg.resolv.search.as_slice();
        if hostname.ends_with('.') || search.is_empty() {
            return if idx == 0 { Some(base) } else { None };
        }
        let dot_count = hostname.bytes().filter(|&b| b == b'.').count();
        let try_as_is_first = dot_count >= usize::from(self.cfg.resolv.ndots);
        let suffix_idx = if try_as_is_first {
            if idx == 0 {
                return Some(base);
            }
            idx - 1
        } else {
            if idx == search.len() {
                return Some(base);
            }
            idx
        };
        let suffix = search.get(suffix_idx)?;
        let mut raw = [MaybeUninit::<u8>::uninit(); 260];
        let mut joined = ByteBuf::from_uninit_slice(&mut raw);
        let _ = joined.put_slice(base.as_str().as_bytes()).ok()?;
        joined.put_u8(b'.').ok()?;
        let _ = joined.put_slice(suffix.as_bytes()).ok()?;
        let s = core::str::from_utf8(joined.as_bytes()).ok()?;
        DnsName::parse(s).ok()
    }

    #[allow(clippy::too_many_lines)]
    async fn query_single_name<C: Clock + ?Sized, F: DnsSocketFactory + ?Sized>(
        &mut self,
        io: &DnsIo<'_, '_, C, F>,
        rng: &mut Rng,
        name: &DnsName,
        qtype: DnsRecordType,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        let now = io.clock.now();
        if let Some(cached) = self.cache.get(name, qtype, now) {
            return match cached {
                CachedOutcome::Addresses(ips) => {
                    self.stats.cache_hits.inc();
                    let mut added = 0usize;
                    for &ip in ips.as_slice() {
                        if !out.as_slice().contains(&ip) && out.try_push(ip).is_ok() {
                            added += 1;
                        }
                    }
                    Ok(added)
                }
                CachedOutcome::NxDomain => {
                    self.stats.cache_neg_hits.inc();
                    Err(DnsError::NxDomain)
                }
                CachedOutcome::NoData => {
                    self.stats.cache_neg_hits.inc();
                    Err(DnsError::NoRecords)
                }
            };
        }
        self.stats.cache_misses.inc();

        let ns_count = self.cfg.resolv.nameservers.len();
        if ns_count == 0 {
            return Err(DnsError::NoNameservers);
        }

        let start_ns = if self.cfg.resolv.rotate {
            let cur = self.ns_cursor % ns_count;
            self.ns_cursor = self.ns_cursor.wrapping_add(1);
            cur
        } else {
            0
        };
        let attempts = usize::from(self.cfg.resolv.attempts.max(1));
        let mut backoff = Backoff::new(BackoffConfig {
            initial: self.cfg.initial_backoff,
            max: self.cfg.max_backoff,
            factor_num: 2,
            factor_den: 1,
            max_attempts: None,
            jitter: JitterMode::Full,
        });

        let mut last_err = DnsError::Timeout;
        for attempt in 0..attempts {
            for ns_off in 0..ns_count {
                let ns_idx = (start_ns + ns_off) % ns_count;
                let Some(&ns_addr) = self.cfg.resolv.nameservers.as_slice().get(ns_idx) else {
                    continue;
                };
                if attempt > 0 || ns_off > 0 {
                    self.stats.retries.inc();
                }

                #[allow(clippy::cast_possible_truncation)]
                let txid = rng.next_u32() as u16;
                let res = if self.cfg.resolv.use_vc {
                    self.exchange_tcp(io.ctx, io.tcp_factory, io.pool, ns_addr, txid, name, qtype)
                        .await
                } else {
                    match self
                        .exchange_udp(io.ctx, io.udp, io.pool, ns_addr, txid, name, qtype)
                        .await
                    {
                        Ok(ExchangeOutcome::Parsed(parsed)) => Ok(parsed),
                        Ok(ExchangeOutcome::Truncated) => {
                            self.stats.tcp_fallbacks.inc();
                            #[allow(clippy::cast_possible_truncation)]
                            let tcp_txid = rng.next_u32() as u16;
                            self.exchange_tcp(
                                io.ctx,
                                io.tcp_factory,
                                io.pool,
                                ns_addr,
                                tcp_txid,
                                name,
                                qtype,
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    }
                };

                match res {
                    Ok(parsed) => {
                        let done_now = io.clock.now();
                        return self.apply_parsed_response(name, qtype, parsed, done_now, out);
                    }
                    Err(e) => {
                        last_err = e;
                    }
                }
            }
            if attempt + 1 < attempts
                && let Some(delay) = backoff.next_delay(rng)
                && delay.as_nanos() > 0
            {
                let _ = io.ctx.sleep(delay).await;
            }
        }
        Err(last_err)
    }

    fn apply_parsed_response(
        &mut self,
        name: &DnsName,
        qtype: DnsRecordType,
        parsed: ParsedAnswer,
        now: Instant,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        match parsed.rcode {
            DnsRcode::NoError => {
                if parsed.ips.is_empty() {
                    self.cache
                        .put(name, qtype, CachedOutcome::NoData, parsed.min_ttl, now);
                    Err(DnsError::NoRecords)
                } else {
                    let mut added = 0usize;
                    for &ip in parsed.ips.as_slice() {
                        if !out.as_slice().contains(&ip) && out.try_push(ip).is_ok() {
                            added += 1;
                        }
                    }
                    self.cache.put(
                        name,
                        qtype,
                        CachedOutcome::Addresses(parsed.ips),
                        parsed.min_ttl,
                        now,
                    );
                    Ok(added)
                }
            }
            DnsRcode::NxDomain => {
                self.cache
                    .put(name, qtype, CachedOutcome::NxDomain, parsed.min_ttl, now);
                Err(DnsError::NxDomain)
            }
            other => Err(DnsError::ServerFailure(other)),
        }
    }

    fn encode_udp_query_into_iobuf(
        &self,
        txid: u16,
        name: &DnsName,
        qtype: DnsRecordType,
        tx_buf: &mut rcore_io::IoBuf<'_>,
    ) -> Result<(), DnsError> {
        tx_buf.clear();
        tx_buf.write_with(|out| {
            encode_dns_query(txid, name, qtype, true, self.cfg.edns_udp_size, out)
                .map(|_| ())
                .map_err(DnsError::Wire)
        })
    }

    fn encode_tcp_query_into_iobuf(
        &self,
        txid: u16,
        name: &DnsName,
        qtype: DnsRecordType,
        tx_buf: &mut rcore_io::IoBuf<'_>,
    ) -> Result<(), DnsError> {
        let mut qraw = [MaybeUninit::<u8>::uninit(); 512];
        let mut qbuf = ByteBuf::from_uninit_slice(&mut qraw);
        let qlen = encode_dns_query(txid, name, qtype, true, self.cfg.edns_udp_size, &mut qbuf)
            .map_err(DnsError::Wire)?;
        tx_buf.clear();
        tx_buf.write_with(|out| {
            encode_dns_tcp_frame(qbuf.as_bytes().get(..qlen).unwrap_or(&[]), out)
                .map(|_| ())
                .map_err(DnsError::Wire)
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_udp<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        udp_sock: &UdpSock,
        pool: &'rt IoPool<'rt>,
        ns_addr: SocketAddr,
        txid: u16,
        name: &DnsName,
        qtype: DnsRecordType,
    ) -> Result<ExchangeOutcome, DnsError> {
        self.stats.udp_queries.inc();
        let Some(mut tx_buf) = pool.acquire_one() else {
            return Err(DnsError::PoolExhausted);
        };
        self.encode_udp_query_into_iobuf(txid, name, qtype, &mut tx_buf)?;

        let deadline = ctx.deadline_in(self.cfg.per_attempt_timeout);
        let (sres, tx_ret) = ctx.send_to(udp_sock, ns_addr, tx_buf, Some(deadline)).await;
        drop(tx_ret);
        if let Err(e) = sres {
            return Err(if e == Errno::ETIMEDOUT {
                DnsError::Timeout
            } else {
                DnsError::Io(e)
            });
        }

        let Some(mut rx_buf) = pool.acquire_one() else {
            return Err(DnsError::PoolExhausted);
        };

        // Drain spoofed/stale/corrupt datagrams until valid RFC 5452 response or deadline!
        for _ in 0..MAX_SPOOFED_DRAIN_PER_ATTEMPT {
            rx_buf.clear();
            let (rres, rx_ret) = ctx.recv_from_peer(udp_sock, rx_buf, Some(deadline)).await;
            rx_buf = rx_ret;
            let (n, peer) = match rres {
                Ok(v) => v,
                Err(Errno::ETIMEDOUT) => return Err(DnsError::Timeout),
                Err(e) => return Err(DnsError::Io(e)),
            };
            // RFC 5452: reject off-path responses from unexpected IP or port.
            if peer != ns_addr {
                self.stats.spoofed_or_corrupt_dropped.inc();
                continue;
            }
            let payload = rx_buf.as_slice().get(..n).unwrap_or(&[]);
            let Ok(msg) = DnsMessage::parse(payload) else {
                self.stats.spoofed_or_corrupt_dropped.inc();
                continue;
            };
            if !response_matches_query(&msg, txid, name, qtype) {
                self.stats.spoofed_or_corrupt_dropped.inc();
                continue;
            }
            if msg.header().truncated {
                return Ok(ExchangeOutcome::Truncated);
            }
            let parsed = extract_answers(&msg, name, qtype)?;
            return Ok(ExchangeOutcome::Parsed(parsed));
        }

        Err(DnsError::Timeout)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_tcp<'rt, F: DnsSocketFactory + ?Sized>(
        &self,
        ctx: ShardCtx<'rt>,
        tcp_factory: &F,
        pool: &'rt IoPool<'rt>,
        ns_addr: SocketAddr,
        txid: u16,
        name: &DnsName,
        qtype: DnsRecordType,
    ) -> Result<ParsedAnswer, DnsError> {
        let conn = tcp_factory
            .open_tcp(ns_addr.is_ipv6())
            .map_err(DnsError::Io)?;
        let deadline = ctx.deadline_in(self.cfg.per_attempt_timeout);

        let res = self
            .exchange_tcp_on_conn(ctx, &conn, pool, ns_addr, txid, name, qtype, deadline)
            .await;
        let _ = ctx.close_raw(conn.into_raw(), None).await;
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_tcp_on_conn<'rt>(
        &self,
        ctx: ShardCtx<'rt>,
        conn: &TcpConn,
        pool: &'rt IoPool<'rt>,
        ns_addr: SocketAddr,
        txid: u16,
        name: &DnsName,
        qtype: DnsRecordType,
        deadline: rcore_time::Deadline,
    ) -> Result<ParsedAnswer, DnsError> {
        ctx.connect(conn, ns_addr, Some(deadline))
            .await
            .map_err(|e| {
                if e == Errno::ETIMEDOUT {
                    DnsError::Timeout
                } else {
                    DnsError::Io(e)
                }
            })?;

        let Some(mut tx_buf) = pool.acquire_one() else {
            return Err(DnsError::PoolExhausted);
        };
        self.encode_tcp_query_into_iobuf(txid, name, qtype, &mut tx_buf)?;

        let (sres, tx_ret) = ctx.send_all(conn, tx_buf, Some(deadline)).await;
        drop(tx_ret);
        if let Err(err) = sres {
            return Err(if err.errno == Errno::ETIMEDOUT {
                DnsError::Timeout
            } else {
                DnsError::Io(err.errno)
            });
        }

        let Some(raw_rx) = pool.acquire_one() else {
            return Err(DnsError::PoolExhausted);
        };
        let mut stream = StreamBuf::new(raw_rx);
        loop {
            match decode_dns_tcp_frame(stream.readable()) {
                Ok(Some((frame, _consumed))) => {
                    let msg = DnsMessage::parse(frame).map_err(DnsError::Wire)?;
                    if !response_matches_query(&msg, txid, name, qtype) {
                        return Err(DnsError::Wire(DnsWireError::InvalidRdataLength));
                    }
                    return extract_answers(&msg, name, qtype);
                }
                Ok(None) => {
                    let n = ctx
                        .recv_into_stream(conn, &mut stream, Some(deadline))
                        .await
                        .map_err(|e| {
                            if e == Errno::ETIMEDOUT {
                                DnsError::Timeout
                            } else {
                                DnsError::Io(e)
                            }
                        })?;
                    if n == 0 {
                        return Err(DnsError::Wire(DnsWireError::Truncated));
                    }
                }
                Err(w) => return Err(DnsError::Wire(w)),
            }
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum ExchangeOutcome {
    Parsed(ParsedAnswer),
    Truncated,
}

struct ParsedAnswer {
    rcode: DnsRcode,
    ips: InlineVec<IpAddr, MAX_CACHED_IPS>,
    min_ttl: u32,
}

fn response_matches_query(
    msg: &DnsMessage<'_>,
    txid: u16,
    name: &DnsName,
    qtype: DnsRecordType,
) -> bool {
    let hdr = msg.header();
    if !hdr.is_response || hdr.id != txid || hdr.qdcount != 1 {
        return false;
    }
    let Some(q) = msg.questions().next() else {
        return false;
    };
    q.qtype == qtype && q.qclass == DnsClass::In && q.name.eq_ignore_ascii_case(name)
}

fn extract_answers(
    msg: &DnsMessage<'_>,
    initial_name: &DnsName,
    qtype: DnsRecordType,
) -> Result<ParsedAnswer, DnsError> {
    let rcode = msg.header().rcode;
    let mut ips: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
    let mut min_ttl = u32::MAX;

    if rcode == DnsRcode::NoError {
        let mut target = *initial_name;
        let mut visited: InlineVec<DnsName, MAX_CNAME_DEPTH> = InlineVec::new();
        let _ = visited.try_push(target);

        for _ in 0..=MAX_CNAME_DEPTH {
            let mut found_ip = false;
            let mut next_cname: Option<DnsName> = None;

            for rr in msg.answers() {
                if rr.class != DnsClass::In || !rr.name.eq_ignore_ascii_case(&target) {
                    continue;
                }
                match (qtype, rr.rdata) {
                    (DnsRecordType::A, DnsRdata::A(v4)) => {
                        let ip = IpAddr::V4(v4);
                        if !ips.as_slice().contains(&ip) {
                            let _ = ips.try_push(ip);
                        }
                        min_ttl = min_ttl.min(rr.ttl);
                        found_ip = true;
                    }
                    (DnsRecordType::Aaaa, DnsRdata::Aaaa(v6)) => {
                        let ip = IpAddr::V6(v6);
                        if !ips.as_slice().contains(&ip) {
                            let _ = ips.try_push(ip);
                        }
                        min_ttl = min_ttl.min(rr.ttl);
                        found_ip = true;
                    }
                    (_, DnsRdata::Cname(cname_target)) => {
                        min_ttl = min_ttl.min(rr.ttl);
                        next_cname = Some(cname_target);
                    }
                    _ => {}
                }
            }

            if found_ip {
                break;
            }
            if let Some(cname_target) = next_cname {
                if visited
                    .as_slice()
                    .iter()
                    .any(|prev| prev.eq_ignore_ascii_case(&cname_target))
                {
                    return Err(DnsError::CnameLoop);
                }
                if visited.try_push(cname_target).is_err() {
                    return Err(DnsError::CnameLoop);
                }
                target = cname_target;
            } else {
                break;
            }
        }
    }

    if ips.is_empty() {
        // Extract negative TTL from SOA authority record per RFC 2308 §5.
        for rr in msg.authorities() {
            if let DnsRdata::Soa { minimum, .. } = rr.rdata {
                min_ttl = min_ttl.min(rr.ttl).min(minimum);
            }
        }
    }
    if min_ttl == u32::MAX {
        min_ttl = 0;
    }

    Ok(ParsedAnswer {
        rcode,
        ips,
        min_ttl,
    })
}

/// Extension trait for carving a [`DnsResolver`] or [`DnsCache`] from an [`Arena`].
pub trait ArenaDnsExt<'a> {
    fn carve_dns_cache(
        &mut self,
        capacity: usize,
        k0: u64,
        k1: u64,
    ) -> Result<DnsCache<'a>, AllocError>;

    fn carve_dns_resolver(
        &mut self,
        cfg: ResolverConfig,
        hosts_bytes: &'a [u8],
        cache_cap: usize,
        rng: &mut Rng,
    ) -> Result<DnsResolver<'a>, AllocError>;
}

impl<'a> ArenaDnsExt<'a> for Arena<'a> {
    fn carve_dns_cache(
        &mut self,
        capacity: usize,
        k0: u64,
        k1: u64,
    ) -> Result<DnsCache<'a>, AllocError> {
        DnsCache::new_in(self, capacity, k0, k1)
    }

    fn carve_dns_resolver(
        &mut self,
        cfg: ResolverConfig,
        hosts_bytes: &'a [u8],
        cache_cap: usize,
        rng: &mut Rng,
    ) -> Result<DnsResolver<'a>, AllocError> {
        DnsResolver::new_in(self, cfg, hosts_bytes, cache_cap, rng)
    }
}
