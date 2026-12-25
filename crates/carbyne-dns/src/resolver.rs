//! Async zero-allocation cached DNS stub resolver (UDP + TCP fallback on TC bit).
//!
//! Works identically over Linux `io_uring`, Darwin `kqueue`, and `carbyne-sim` (`SimEngine`), using
//! explicit `Clock`, `Rng`, `IoPool`, and `DnsSocketFactory` — zero global state, zero implicit
//! syscalls.

use core::cell::{Cell, RefCell};
use core::fmt;
use core::future::poll_fn;
use core::mem::MaybeUninit;
use core::task::{Context, Poll, Waker};

use carbyne_alloc::{AllocError, Arena, Pool};
use carbyne_bytes::ByteBuf;
use carbyne_collections::InlineVec;
use carbyne_io::{IoPool, RawIoHandle, StreamBuf, TcpConn, UdpSock};
use carbyne_net::{
    CLASSIC_UDP_PAYLOAD_SIZE, DEFAULT_EDNS_UDP_SIZE, DNS_HEADER_LEN, DnsClass, DnsMessage, DnsName,
    DnsOpcode, DnsRcode, DnsRdata, DnsRecordType, DnsWireError, IpAddr, IpVersion, Ipv4Addr,
    Ipv6Addr, ResolvConfig, SockAddrStorage, SocketAddr, decode_dns_tcp_frame, encode_dns_query,
    encode_dns_tcp_frame, lookup_hosts,
};
use carbyne_ops::{Backoff, BackoffConfig, Counter, JitterMode};
use carbyne_rand::Rng;
use carbyne_runtime::{ShardCtx, with_deadline};
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::{Deadline, Duration, Instant};

use crate::cache::{CachedOutcome, DnsCache, DnsCacheHit, MAX_CACHED_IPS};

/// Maximum CNAME chain hops followed when extracting answers.
pub const MAX_CNAME_DEPTH: usize = 8;

/// Mismatched datagrams tolerated per attempt before the query moves to TCP, which an off-path
/// attacker cannot forge (RFC 5452 §9.3).
const MAX_SPOOFED_DRAIN_PER_ATTEMPT: usize = 16;

/// How long to remember that the OS found no record. It does not say how long that holds.
const SYSTEM_NEGATIVE_TTL_SECS: u32 = 30;

/// RFC 6891 §6.1.3 12-bit extended RCODE for `BADVERS`.
const EDNS_RCODE_BADVERS: u16 = 16;

/// Maximum RFC 1035 §4.2.2 16-bit TCP DNS payload length.
pub const MAX_TCP_DNS_RESPONSE_BYTES: usize = u16::MAX as usize;

/// Error returned by [`DnsResolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    InvalidName(DnsWireError),
    NoNameservers,
    NxDomain,
    NoRecords,
    ServerFailure(DnsRcode),
    /// The TCP reply does not answer the query that was sent.
    MismatchedResponse,
    /// Only `A` and `AAAA` lookups produce IP addresses.
    UnsupportedType(DnsRecordType),
    CnameLoop,
    Timeout,
    Io(OsError),
    PoolExhausted,
    Wire(DnsWireError),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName(e) => write!(f, "invalid DNS query name: {e}"),
            Self::NoNameservers => f.pad("no DNS nameservers configured"),
            Self::NxDomain => f.pad("DNS domain does not exist (NXDOMAIN)"),
            Self::NoRecords => f.pad("no matching DNS records (NODATA)"),
            Self::ServerFailure(rc) => write!(f, "DNS server failure ({rc:?})"),
            Self::MismatchedResponse => f.pad("DNS response does not match the query"),
            Self::UnsupportedType(t) => write!(f, "{t:?} records are not IP addresses"),
            Self::CnameLoop => f.pad("DNS CNAME chain loop or depth limit exceeded"),
            Self::Timeout => f.pad("DNS query timed out"),
            Self::Io(e) => write!(f, "DNS transport I/O error ({e:?})"),
            Self::PoolExhausted => f.pad("DMA IoPool buffer exhausted during DNS query"),
            Self::Wire(e) => write!(f, "DNS wire protocol error: {e}"),
        }
    }
}

impl core::error::Error for DnsError {}

/// Telemetry counters recorded by [`DnsResolver`] (dogfooding `carbyne-ops::Counter`).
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

/// Socket factory seam for the sockets a resolver opens on demand.
///
/// Production Linux/Darwin callers use `OsSocketFactory`; `carbyne-sim` callers pass
/// [`PreopenedTcpPool`] populated via `sim.open_tcp_socket(node_id)`.
pub trait DnsSocketFactory {
    fn open_tcp(&self, version: IpVersion) -> Result<TcpConn, OsError>;

    /// Opens a non-blocking UDP socket on an unpredictable port, connected to `server`, for one
    /// query.
    ///
    /// RFC 5452 §9.2 requires overlapping queries to use different ports, so that a forged reply
    /// has to guess the port as well as the ID. Connecting hides the port from scans by other hosts
    /// and reports a server that is down at once instead of after a timeout.
    ///
    /// Factories that return `ErrorKind::Unsupported`, as this default does, send lookups to the
    /// shared `DnsIo` sockets, one at a time.
    fn open_udp(&self, server: SocketAddr) -> Result<UdpSock, OsError> {
        let _ = server;
        Err(OsError::unsupported())
    }
}

/// Deterministic pre-opened `TcpConn` pool for `carbyne-sim` TCP DNS fallback.
#[derive(Debug)]
pub struct PreopenedTcpPool<const N: usize = 8> {
    v4_sockets: RefCell<InlineVec<TcpConn, N>>,
    v6_sockets: RefCell<InlineVec<TcpConn, N>>,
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
            v4_sockets: RefCell::new(InlineVec::new()),
            v6_sockets: RefCell::new(InlineVec::new()),
        }
    }

    pub fn push(&self, conn: TcpConn) -> Result<(), TcpConn> {
        self.v4_sockets
            .borrow_mut()
            .try_push(conn)
            .map(|_| ())
            .map_err(|e| e.0)
    }

    pub fn push_v6(&self, conn: TcpConn) -> Result<(), TcpConn> {
        self.v6_sockets
            .borrow_mut()
            .try_push(conn)
            .map(|_| ())
            .map_err(|e| e.0)
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.v4_sockets
            .borrow()
            .len()
            .saturating_add(self.v6_sockets.borrow().len())
    }
}

impl<const N: usize> DnsSocketFactory for PreopenedTcpPool<N> {
    fn open_tcp(&self, version: IpVersion) -> Result<TcpConn, OsError> {
        match version {
            IpVersion::V6 => self
                .v6_sockets
                .borrow_mut()
                .pop()
                .ok_or_else(|| OsError::from_carbyne(ErrorKind::TooManyOpenFiles)),
            IpVersion::V4 => self
                .v4_sockets
                .borrow_mut()
                .pop()
                .ok_or_else(|| OsError::from_carbyne(ErrorKind::TooManyOpenFiles)),
        }
    }
}

/// Explicit I/O capabilities passed to [`DnsResolver`] queries.
///
/// Monotonic time is read directly from `ctx.now()`, keeping every query concise while
/// guaranteeing zero hidden syscalls, zero ambient clocks, and 100% deterministic replay in `carbyne-sim`.
pub struct DnsIo<'rt, 'c, F: DnsSocketFactory + ?Sized> {
    pub ctx: ShardCtx<'rt>,
    /// Shared socket, used only when `tcp_factory` cannot open UDP sockets.
    pub udp: &'c UdpSock,
    /// Shared socket for IPv6 nameservers, when `udp` is not dual-stack.
    pub udp_v6: Option<&'c UdpSock>,
    pub tcp_factory: &'c F,
    pub pool: &'rt IoPool<'rt>,
}

impl<'rt, 'c, F: DnsSocketFactory + ?Sized> DnsIo<'rt, 'c, F> {
    #[must_use]
    #[inline]
    pub const fn new(
        ctx: ShardCtx<'rt>,
        udp: &'c UdpSock,
        tcp_factory: &'c F,
        pool: &'rt IoPool<'rt>,
    ) -> Self {
        Self {
            ctx,
            udp,
            udp_v6: None,
            tcp_factory,
            pool,
        }
    }

    #[must_use]
    #[inline]
    pub const fn with_udp_v6(mut self, udp_v6: &'c UdpSock) -> Self {
        self.udp_v6 = Some(udp_v6);
        self
    }
}

impl<F: DnsSocketFactory + ?Sized> fmt::Debug for DnsIo<'_, '_, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsIo").finish_non_exhaustive()
    }
}

/// Explicit DNS resolution backend mode (no hidden default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolverMode {
    /// Zero-allocation UDP/TCP stub resolver talking to explicit configured nameservers.
    Explicit,
    /// Delegate to OS system DNS configuration (`DNSServiceGetAddrInfo` on Darwin;
    /// `/etc/resolv.conf` and, unless hosts bytes were supplied, `/etc/hosts` on Linux).
    System,
}

/// Explicit configuration for [`DnsResolver`] (no `Default`; callers must choose explicit
/// nameservers or [`Self::system`]).
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    pub mode: ResolverMode,
    pub resolv: ResolvConfig,
    /// Limit on one exchange with one nameserver over one transport.
    pub per_attempt_timeout: Duration,
    /// Limit on a whole lookup, across search domains, nameservers, retries, aliases, and record
    /// types. Without one, only the product of the other limits bounds a lookup.
    pub total_timeout: Option<Duration>,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub edns_udp_size: Option<u16>,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub neg_max_ttl: Duration,
    pub max_tcp_response_bytes: usize,
    pub max_concurrent_queries: u32,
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
            mode: ResolverMode::Explicit,
            resolv,
            per_attempt_timeout: Duration::from_secs_saturating(timeout_secs),
            total_timeout: None,
            initial_backoff: Duration::from_millis_saturating(20),
            max_backoff: Duration::from_millis_saturating(500),
            edns_udp_size,
            min_ttl: Duration::from_secs_saturating(1),
            max_ttl: Duration::from_secs_saturating(3_600),
            neg_max_ttl: Duration::from_secs_saturating(300),
            max_tcp_response_bytes: MAX_TCP_DNS_RESPONSE_BYTES,
            max_concurrent_queries: 4,
        }
    }

    /// Explicit zero-allocation resolver targeting `servers` (up to `ResolvConfig` capacity).
    #[must_use]
    pub fn nameservers(servers: &[SocketAddr]) -> Self {
        let mut resolv = ResolvConfig::new();
        for &ns in servers {
            let _ = resolv.nameservers.try_push(ns);
        }

        Self::from_resolv(resolv)
    }

    /// Explicit opt-in to OS system DNS resolution (`DNSServiceGetAddrInfo` on Darwin;
    /// `/etc/resolv.conf` + `/etc/hosts` on Linux).
    #[must_use]
    pub fn system() -> Self {
        let resolv = crate::platform::linux_sys_dns::load_system_resolv_config();
        let mut cfg = Self::from_resolv(resolv);
        cfg.mode = ResolverMode::System;
        cfg
    }
}

type IpList = InlineVec<IpAddr, MAX_CACHED_IPS>;

#[derive(Debug)]
struct QueryScratch {
    cname_visited: InlineVec<DnsName, { MAX_CNAME_DEPTH + 1 }>,
    cname_current: DnsName,
    dangling_cname: Option<DnsName>,
    answer_ips: IpList,
    /// When the whole lookup must end.
    lookup_deadline: Option<Deadline>,
}

impl QueryScratch {
    const fn new() -> Self {
        Self {
            cname_visited: InlineVec::new(),
            cname_current: DnsName::root(),
            dangling_cname: None,
            answer_ips: InlineVec::new(),
            lookup_deadline: None,
        }
    }

    fn lookup_expired(&self, now: Instant) -> bool {
        self.lookup_deadline.is_some_and(|dl| dl.is_expired(now))
    }

    /// Shortens `duration` to what is left of the lookup.
    fn within_lookup(&self, now: Instant, duration: Duration) -> Duration {
        self.lookup_deadline
            .map_or(duration, |dl| dl.remaining(now).min(duration))
    }
}

/// A socket opened for one exchange.
///
/// Dropping it closes an OS descriptor at once, so a cancelled lookup leaks nothing. Other handles
/// can only be closed through their reactor, by [`Self::close`].
struct ExchangeSock<S> {
    sock: S,
    handle: RawIoHandle,
}

impl<S> ExchangeSock<S> {
    async fn close(self, ctx: ShardCtx<'_>) {
        if !matches!(self.handle, RawIoHandle::OsFd(_)) {
            let _ = ctx.close_raw(self.handle, None).await;
        }
    }
}

impl<S> Drop for ExchangeSock<S> {
    fn drop(&mut self) {
        if let RawIoHandle::OsFd(fd) = self.handle {
            let _ = carbyne_sys::os::fs::close(fd);
        }
    }
}

/// A lookup's place in line for a shared UDP socket.
struct UdpTurn {
    sock: RawIoHandle,
    active: bool,
    waker: Option<Waker>,
}

/// Holds a [`UdpTurn`] and gives it up on drop, so a cancelled lookup never blocks the others.
struct UdpTurnGuard<'r, 'a> {
    turns: &'r RefCell<&'a mut [Option<UdpTurn>]>,
    idx: usize,
}

impl<'r, 'a> UdpTurnGuard<'r, 'a> {
    /// Waits until no other lookup is using `sock`. Two lookups reading one socket would take each
    /// other's replies.
    async fn acquire(
        turns: &'r RefCell<&'a mut [Option<UdpTurn>]>,
        sock: RawIoHandle,
    ) -> Result<Self, DnsError> {
        let guard = {
            let mut slots = turns.borrow_mut();
            let free = slots.iter().position(Option::is_none);
            let idx = free.ok_or(DnsError::PoolExhausted)?;
            if let Some(slot) = slots.get_mut(idx) {
                *slot = Some(UdpTurn {
                    sock,
                    active: false,
                    waker: None,
                });
            }

            Self { turns, idx }
        };

        poll_fn(|cx| guard.poll_active(sock, cx)).await;
        Ok(guard)
    }

    fn poll_active(&self, sock: RawIoHandle, cx: &Context<'_>) -> Poll<()> {
        let mut slots = self.turns.borrow_mut();
        let busy = slots.iter().flatten().any(|t| t.active && t.sock == sock);
        if let Some(Some(turn)) = slots.get_mut(self.idx) {
            turn.active = !busy;
            turn.waker = busy.then(|| cx.waker().clone());
        }

        if busy { Poll::Pending } else { Poll::Ready(()) }
    }
}

impl Drop for UdpTurnGuard<'_, '_> {
    fn drop(&mut self) {
        let mut slots = self.turns.borrow_mut();
        let freed = slots.get_mut(self.idx).and_then(Option::take);
        if freed.is_some_and(|t| t.active) {
            for turn in slots.iter_mut().flatten() {
                if let Some(waker) = turn.waker.take() {
                    waker.wake();
                }
            }
        }
    }
}

struct TcpScratchGuard<'s, 'a> {
    slot: &'s RefCell<Option<&'a mut [u8]>>,
    buf: Option<&'a mut [u8]>,
}

impl<'s, 'a> TcpScratchGuard<'s, 'a> {
    fn acquire(slot: &'s RefCell<Option<&'a mut [u8]>>) -> Option<Self> {
        let buf = slot.borrow_mut().take()?;
        Some(Self {
            slot,
            buf: Some(buf),
        })
    }

    fn as_slice(&self) -> &[u8] {
        self.buf.as_deref().unwrap_or(&[])
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_deref_mut().unwrap_or(&mut [])
    }
}

impl Drop for TcpScratchGuard<'_, '_> {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            *self.slot.borrow_mut() = Some(buf);
        }
    }
}

/// Async cached DNS stub resolver over UDP with TCP fallback.
///
/// Query methods take `&self`, allowing multiple concurrent lookups on a single shard. Up to
/// `ResolverConfig::max_concurrent_queries` can be waiting on nameservers; cached answers are not
/// limited. Dropping a lookup midway releases its buffers and sockets.
pub struct DnsResolver<'a> {
    cfg: ResolverConfig,
    hosts_bytes: &'a [u8],
    cache: RefCell<DnsCache<'a>>,
    tcp_scratch: RefCell<Option<&'a mut [u8]>>,
    query_pool: &'a Pool<'a, QueryScratch>,
    /// One slot per query, since only a query waits for a shared socket.
    udp_turns: RefCell<&'a mut [Option<UdpTurn>]>,
    stats: RefCell<DnsStats>,
    ns_cursor: Cell<usize>,
}

impl fmt::Debug for DnsResolver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsResolver")
            .field("cache_len", &self.cache_len())
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

#[inline]
fn parse_ip_literal(hostname: &str) -> Option<IpAddr> {
    if let Ok(ip) = IpAddr::parse_str(hostname) {
        return Some(ip);
    }

    let inner = hostname.strip_prefix('[')?.strip_suffix(']')?;
    Ipv6Addr::parse_str(inner).ok().map(IpAddr::V6)
}

/// Appends `ip` unless it is already in `out` or `out` is full. Returns how many were added.
fn push_unique(out: &mut IpList, ip: IpAddr) -> usize {
    usize::from(!out.as_slice().contains(&ip) && out.try_push(ip).is_ok())
}

const fn is_of_type(ip: IpAddr, qtype: DnsRecordType) -> bool {
    matches!(
        (ip, qtype),
        (IpAddr::V4(_), DnsRecordType::A) | (IpAddr::V6(_), DnsRecordType::Aaaa)
    )
}

fn transport_error(err: OsError) -> DnsError {
    if err.kind() == ErrorKind::TimedOut {
        DnsError::Timeout
    } else {
        DnsError::Io(err)
    }
}

/// Reports `outcome` to the caller, appending its addresses to `out`.
fn settle(outcome: &CachedOutcome, out: &mut IpList) -> Result<usize, DnsError> {
    match outcome {
        CachedOutcome::Addresses(ips) => {
            Ok(ips.as_slice().iter().map(|&ip| push_unique(out, ip)).sum())
        }
        CachedOutcome::NxDomain => Err(DnsError::NxDomain),
        CachedOutcome::NoData => Err(DnsError::NoRecords),
    }
}

/// Answers names that must not be sent to a nameserver: `localhost` (RFC 6761 §6.3), `.invalid`
/// (RFC 6761 §6.4), and `.onion` (RFC 7686 §2).
fn resolve_special_use(
    name: &DnsName,
    qtype: DnsRecordType,
    out: &mut IpList,
) -> Option<Result<usize, DnsError>> {
    let (below, top) = name
        .as_str()
        .rsplit_once('.')
        .unwrap_or(("", name.as_str()));
    if top.eq_ignore_ascii_case("localhost") {
        let ip = if qtype == DnsRecordType::Aaaa {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        return Some(Ok(push_unique(out, ip)));
    }

    // A lone label may still name a host in a search domain.
    let is_unresolvable = top.eq_ignore_ascii_case("invalid") || top.eq_ignore_ascii_case("onion");
    (is_unresolvable && !below.is_empty()).then_some(Err(DnsError::NxDomain))
}

impl<'a> DnsResolver<'a> {
    /// Carves a [`DnsResolver`] with a bounded `cache_cap`-entry SipHash-1-3 LRU cache and
    /// multi-chunk TCP DNS reassembly buffer inside `arena`.
    pub fn new_in(
        arena: &mut Arena<'a>,
        cfg: ResolverConfig,
        hosts_bytes: &'a [u8],
        cache_cap: usize,
        rng: &mut Rng,
    ) -> Result<Self, AllocError> {
        let tcp_cap = cfg
            .max_tcp_response_bytes
            .clamp(512, MAX_TCP_DNS_RESPONSE_BYTES);
        let max_q = cfg.max_concurrent_queries.max(1);
        let k0 = rng.next_u64();
        let k1 = rng.next_u64();
        let mut cache = DnsCache::new_in(arena, cache_cap, k0, k1)?;
        cache.set_ttl_bounds(cfg.min_ttl, cfg.max_ttl, cfg.neg_max_ttl);
        let tcp_scratch = arena.alloc_zeroed::<u8>(tcp_cap)?;
        let qpool_val = arena.carve_pool::<QueryScratch>(max_q)?;
        let query_pool: &'a Pool<'a, QueryScratch> = arena.alloc_val(qpool_val)?;
        let udp_turns = arena.alloc_with(max_q as usize, |_| None)?;

        Ok(Self {
            cfg,
            hosts_bytes,
            cache: RefCell::new(cache),
            tcp_scratch: RefCell::new(Some(tcp_scratch)),
            query_pool,
            udp_turns: RefCell::new(udp_turns),
            stats: RefCell::new(DnsStats::default()),
            ns_cursor: Cell::new(0),
        })
    }

    #[must_use]
    #[inline]
    pub const fn config(&self) -> &ResolverConfig {
        &self.cfg
    }

    #[must_use]
    #[inline]
    pub fn stats(&self) -> DnsStatsSnapshot {
        self.stats.borrow().snapshot()
    }

    #[must_use]
    #[inline]
    pub fn cache_len(&self) -> usize {
        self.cache.borrow().len()
    }

    #[inline]
    pub fn clear_cache(&self) {
        self.cache.borrow_mut().clear();
    }

    /// Resolves `hostname` for IPv4 (`A`) records into `out`, checking IP literals, `/etc/hosts`,
    /// bounded LRU cache, search domains, and upstream nameservers (UDP + TCP fallback on TC=1).
    pub async fn resolve_a<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut Rng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        self.resolve_typed(io, rng, hostname, DnsRecordType::A, out)
            .await
    }

    /// Resolves `hostname` for IPv6 (`AAAA`) records into `out`.
    pub async fn resolve_aaaa<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut Rng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        self.resolve_typed(io, rng, hostname, DnsRecordType::Aaaa, out)
            .await
    }

    /// Resolves both `A` and `AAAA` records for `hostname` into `out` (succeeds if either yields IPs).
    pub async fn resolve_ips<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut Rng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        if let Some(ip) = parse_ip_literal(hostname) {
            return Ok(push_unique(out, ip));
        }

        if let Some(added) = self.lookup_hosts_file(hostname, None, out) {
            return Ok(added);
        }

        let start = out.len();
        let deadline = self.lookup_deadline(io.ctx);
        let mut first_err: Option<DnsError> = None;
        for qtype in [DnsRecordType::A, DnsRecordType::Aaaa] {
            match self
                .resolve_name(io, rng, hostname, qtype, deadline, out)
                .await
            {
                Ok(_) => {}
                // If `A` returned authoritative `NxDomain`, the name does not exist at all;
                // skip redundant `AAAA` query.
                Err(DnsError::NxDomain) if out.len() == start => {
                    return Err(DnsError::NxDomain);
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }

        let total = out.len().saturating_sub(start);
        if total > 0 {
            return Ok(total);
        }

        first_err.map_or(Ok(0), Err)
    }

    /// Resolves a specific DNS record type (`A` or `AAAA`) for `hostname` into `out`.
    pub async fn resolve_typed<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut Rng,
        hostname: &str,
        qtype: DnsRecordType,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<usize, DnsError> {
        if !matches!(qtype, DnsRecordType::A | DnsRecordType::Aaaa) {
            return Err(DnsError::UnsupportedType(qtype));
        }

        // IP literals (raw or bracketed `[::1]`) and hosts files need no network I/O.
        if let Some(ip) = parse_ip_literal(hostname) {
            return if is_of_type(ip, qtype) {
                Ok(push_unique(out, ip))
            } else {
                Err(DnsError::NoRecords)
            };
        }

        if let Some(added) = self.lookup_hosts_file(hostname, Some(qtype), out) {
            return Ok(added);
        }

        let deadline = self.lookup_deadline(io.ctx);
        self.resolve_name(io, rng, hostname, qtype, deadline, out)
            .await
    }

    fn lookup_deadline(&self, ctx: ShardCtx<'_>) -> Option<Deadline> {
        self.cfg.total_timeout.map(|limit| ctx.deadline_in(limit))
    }

    /// Appends the hosts-file addresses of `hostname`, of either family when `qtype` is `None`.
    /// Returns `None` when the file has none.
    fn lookup_hosts_file(
        &self,
        hostname: &str,
        qtype: Option<DnsRecordType>,
        out: &mut IpList,
    ) -> Option<usize> {
        let mut found = IpList::new();
        if !self.hosts_bytes.is_empty() {
            let _ = lookup_hosts(self.hosts_bytes, hostname, &mut found);
        } else if self.cfg.mode == ResolverMode::System {
            crate::platform::linux_sys_dns::lookup_system_hosts(hostname, &mut found);
        }

        let mut added = None;
        for &ip in found.as_slice() {
            if qtype.is_none_or(|t| is_of_type(ip, t)) {
                added = Some(added.unwrap_or(0) + push_unique(out, ip));
            }
        }

        if added.is_some() {
            self.stats.borrow_mut().hosts_hits.inc();
        }

        added
    }

    /// Resolves a name that is neither an IP literal nor in a hosts file.
    async fn resolve_name<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut Rng,
        hostname: &str,
        qtype: DnsRecordType,
        deadline: Option<Deadline>,
        out: &mut IpList,
    ) -> Result<usize, DnsError> {
        if self.cfg.mode == ResolverMode::System {
            if crate::platform::HAS_ASYNC_SYSTEM_DNS {
                return self
                    .resolve_system_async(io, hostname, qtype, deadline, out)
                    .await;
            }

            if !crate::platform::HAS_LINUX_SYSTEM_DNS {
                return Err(DnsError::Io(OsError::unsupported()));
            }
        }

        // Iterate search candidates lazily; stop on `NoRecords` (`NODATA`) so `A` and `AAAA`
        // never resolve across two different search domains when a name exists with only `A`.
        let total_candidates = {
            let name = parse_query_name(hostname)?;
            if let Some(res) = resolve_special_use(&name, qtype, out) {
                return res;
            }

            self.search_candidate_count(hostname)
        };

        // Cached answers need no query slot, so one is taken only when a query must be sent.
        let mut slot = None;
        for cand_idx in 0..total_candidates {
            {
                let Some(cand) = self.search_candidate_at(hostname, cand_idx) else {
                    continue;
                };

                match self.take_cached(&cand, qtype, io.ctx.now(), out) {
                    Some(Err(DnsError::NxDomain)) => continue,
                    Some(res) => return res,
                    None => {}
                }

                if slot.is_none() {
                    slot = self.query_pool.acquire_one_with(QueryScratch::new);
                }

                let scratch = slot.as_mut().ok_or(DnsError::PoolExhausted)?;
                scratch.cname_current = cand;
                scratch.lookup_deadline = deadline;
            }

            let scratch = slot.as_mut().ok_or(DnsError::PoolExhausted)?;
            match self
                .query_name_with_cname_chase(scratch, io, rng, qtype, out)
                .await
            {
                Err(DnsError::NxDomain) => {}
                res => return res,
            }
        }

        Err(DnsError::NxDomain)
    }

    /// Answers from the cache, if it knows `name`.
    fn take_cached(
        &self,
        name: &DnsName,
        qtype: DnsRecordType,
        now: Instant,
        out: &mut IpList,
    ) -> Option<Result<usize, DnsError>> {
        let hit = self.cache.borrow_mut().lookup_into(name, qtype, now, out)?;
        let mut stats = self.stats.borrow_mut();
        Some(match hit {
            DnsCacheHit::Addresses(added) => {
                stats.cache_hits.inc();
                Ok(added)
            }
            DnsCacheHit::NxDomain => {
                stats.cache_neg_hits.inc();
                Err(DnsError::NxDomain)
            }
            DnsCacheHit::NoData => {
                stats.cache_neg_hits.inc();
                Err(DnsError::NoRecords)
            }
        })
    }

    async fn resolve_system_async<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        hostname: &str,
        qtype: DnsRecordType,
        deadline: Option<Deadline>,
        out: &mut IpList,
    ) -> Result<usize, DnsError> {
        let now = io.ctx.now();
        {
            let name = parse_query_name(hostname)?;
            if let Some(res) = self.take_cached(&name, qtype, now, out) {
                return res;
            }
        }

        self.stats.borrow_mut().cache_misses.inc();
        let limit = self.cfg.per_attempt_timeout;
        let limit = deadline.map_or(limit, |dl| dl.remaining(now).min(limit));
        let res =
            crate::platform::sys_dns::resolve_system_record(io.ctx, hostname, qtype, limit).await;

        self.record_system_dns_outcome(hostname, qtype, io.ctx.now(), res, out)
    }

    #[inline(never)]
    fn record_system_dns_outcome(
        &self,
        hostname: &str,
        qtype: DnsRecordType,
        done_now: Instant,
        res: Result<(IpList, u32), DnsError>,
        out: &mut IpList,
    ) -> Result<usize, DnsError> {
        let (outcome, ttl) = match res {
            Ok((ips, ttl)) => (CachedOutcome::Addresses(ips), ttl),
            Err(DnsError::NoRecords) => (CachedOutcome::NoData, SYSTEM_NEGATIVE_TTL_SECS),
            Err(err) => return Err(err),
        };

        let name = parse_query_name(hostname)?;
        let added = settle(&outcome, out);
        self.cache
            .borrow_mut()
            .put(&name, qtype, outcome, ttl, done_now);
        added
    }

    const fn search_candidate_count(&self, hostname: &str) -> usize {
        if let [.., b'.'] = hostname.as_bytes() {
            1
        } else {
            1 + self.cfg.resolv.search.len()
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
        let cand = DnsName::parse(s).ok()?;
        cand.is_query_domain().then_some(cand)
    }

    /// Queries `scratch.cname_current`, following aliases whose target the server left out.
    async fn query_name_with_cname_chase<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        io: &DnsIo<'_, '_, F>,
        rng: &mut Rng,
        qtype: DnsRecordType,
        out: &mut IpList,
    ) -> Result<usize, DnsError> {
        self.stats.borrow_mut().cache_misses.inc();
        scratch.cname_visited.clear();
        let _ = scratch.cname_visited.try_push(scratch.cname_current);
        // Lowest TTL among the aliases followed so far.
        let mut alias_ttl = u32::MAX;

        for hop in 0..=MAX_CNAME_DEPTH {
            if hop > 0
                && let Some(res) =
                    self.take_cached(&scratch.cname_current, qtype, io.ctx.now(), out)
            {
                return res;
            }

            let parsed = self
                .exchange_across_nameservers(scratch, io, rng, qtype)
                .await?;

            if let Some(next_cname) = scratch.dangling_cname.take() {
                if hop == MAX_CNAME_DEPTH
                    || scratch.cname_visited.as_slice().contains(&next_cname)
                    || scratch.cname_visited.try_push(next_cname).is_err()
                {
                    return Err(DnsError::CnameLoop);
                }

                alias_ttl = alias_ttl.min(parsed.cname_ttl);
                scratch.cname_current = next_cname;
                continue;
            }

            return self.conclude(scratch, &parsed, alias_ttl, qtype, io.ctx.now(), out);
        }

        Err(DnsError::CnameLoop)
    }

    /// Caches and reports a final answer.
    #[inline(never)]
    fn conclude(
        &self,
        scratch: &QueryScratch,
        parsed: &ParsedAnswer,
        alias_ttl: u32,
        qtype: DnsRecordType,
        now: Instant,
        out: &mut IpList,
    ) -> Result<usize, DnsError> {
        let (outcome, ttl) = if parsed.rcode == DnsRcode::NxDomain {
            (CachedOutcome::NxDomain, parsed.neg_ttl)
        } else if scratch.answer_ips.is_empty() {
            (CachedOutcome::NoData, parsed.neg_ttl)
        } else {
            let ips = scratch.answer_ips.clone();
            (CachedOutcome::Addresses(ips), Some(parsed.min_ttl))
        };

        let res = settle(&outcome, out);
        if let Some(ttl) = ttl {
            let mut cache = self.cache.borrow_mut();
            // After a chase, the name first asked for has the same answer while its aliases last.
            if let Some(first) = scratch.cname_visited.as_slice().first()
                && *first != scratch.cname_current
            {
                cache.put(first, qtype, outcome.clone(), ttl.min(alias_ttl), now);
            }

            cache.put(&scratch.cname_current, qtype, outcome, ttl, now);
        }

        res
    }

    #[allow(clippy::too_many_lines)]
    async fn exchange_across_nameservers<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        io: &DnsIo<'_, '_, F>,
        rng: &mut Rng,
        qtype: DnsRecordType,
    ) -> Result<ParsedAnswer, DnsError> {
        let ns_count = self.cfg.resolv.nameservers.len();
        if ns_count == 0 {
            return Err(DnsError::NoNameservers);
        }

        let start_ns = if self.cfg.resolv.rotate {
            let cur = self.ns_cursor.get() % ns_count;
            self.ns_cursor.set(self.ns_cursor.get().wrapping_add(1));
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

        // `recv_from_peer` keeps the sender's address in the same buffer as the datagram.
        let udp_room = io
            .pool
            .buf_size()
            .saturating_sub(SockAddrStorage::SIZE as usize);
        let udp_room = u16::try_from(udp_room).unwrap_or(u16::MAX);
        let default_edns = self
            .cfg
            .edns_udp_size
            .map(|sz| sz.min(udp_room).max(CLASSIC_UDP_PAYLOAD_SIZE));
        // Servers may send this much unasked, so smaller buffers would cut replies short.
        let tcp_only = self.cfg.resolv.use_vc || udp_room < CLASSIC_UDP_PAYLOAD_SIZE;

        let mut last_err = DnsError::Timeout;
        for attempt in 0..attempts {
            for ns_off in 0..ns_count {
                if scratch.lookup_expired(io.ctx.now()) {
                    return Err(last_err);
                }

                let ns_idx = (start_ns + ns_off) % ns_count;
                let Some(&ns_addr) = self.cfg.resolv.nameservers.as_slice().get(ns_idx) else {
                    continue;
                };

                if attempt > 0 || ns_off > 0 {
                    self.stats.borrow_mut().retries.inc();
                }

                let mut edns_opt = default_edns;
                for edns_try in 0..2u8 {
                    #[allow(clippy::cast_possible_truncation)]
                    let mut txid = rng.next_u32() as u16;
                    let mut need_tcp = tcp_only;
                    let mut res: Result<ParsedAnswer, DnsError> = Err(DnsError::Timeout);

                    if !need_tcp {
                        match self
                            .exchange_udp(scratch, io, ns_addr, txid, qtype, edns_opt)
                            .await
                        {
                            Ok(ExchangeOutcome::Parsed(parsed)) => res = Ok(parsed),
                            Ok(ExchangeOutcome::NeedsTcp) => {
                                self.stats.borrow_mut().tcp_fallbacks.inc();
                                #[allow(clippy::cast_possible_truncation)]
                                {
                                    txid = rng.next_u32() as u16;
                                }

                                need_tcp = true;
                            }
                            Err(e) => res = Err(e),
                        }
                    }

                    if need_tcp {
                        res = self
                            .exchange_tcp(scratch, io, ns_addr, txid, qtype, edns_opt)
                            .await;
                    }

                    match res {
                        Ok(parsed) => {
                            // RFC 6891 §6.2.2 / §7: if server rejects EDNS0 (`BADVERS`, `FORMERR`,
                            // `NOTIMP`), retry once against the same server without EDNS0.
                            let edns_rejected = edns_opt.is_some()
                                && edns_try == 0
                                && (parsed.ext_rcode == EDNS_RCODE_BADVERS
                                    || matches!(
                                        parsed.rcode,
                                        DnsRcode::FormErr | DnsRcode::NotImp
                                    ));

                            if edns_rejected {
                                edns_opt = None;
                                continue;
                            }

                            let answered = parsed.ext_rcode < 16
                                && matches!(parsed.rcode, DnsRcode::NoError | DnsRcode::NxDomain);
                            if answered && !parsed.lame {
                                return Ok(parsed);
                            }

                            // Server failure (`SERVFAIL`, `REFUSED`, `FORMERR`, `NOTIMP`, etc.)
                            // or a server that does not recurse: fail over to the next one.
                            last_err = if answered {
                                DnsError::NoRecords
                            } else if parsed.ext_rcode < 16 {
                                DnsError::ServerFailure(parsed.rcode)
                            } else {
                                let ext = u8::try_from(parsed.ext_rcode).unwrap_or(u8::MAX);
                                DnsError::ServerFailure(DnsRcode::Other(ext))
                            };
                            break;
                        }
                        Err(e) => {
                            last_err = e;
                            break;
                        }
                    }
                }
            }

            if attempt + 1 < attempts
                && let Some(delay) = backoff.next_delay(rng)
            {
                let delay = scratch.within_lookup(io.ctx.now(), delay);
                if !delay.is_zero() {
                    let _ = io.ctx.sleep(delay).await;
                }
            }
        }

        Err(last_err)
    }

    fn encode_udp_query_into_iobuf(
        txid: u16,
        name: &DnsName,
        qtype: DnsRecordType,
        edns_udp_size: Option<u16>,
        tx_buf: &mut carbyne_io::IoBuf<'_>,
    ) -> Result<(), DnsError> {
        tx_buf.clear();
        tx_buf.write_with(|out| {
            encode_dns_query(txid, name, qtype, true, edns_udp_size, out)
                .map(|_| ())
                .map_err(DnsError::Wire)
        })
    }

    fn encode_tcp_query_into_iobuf(
        txid: u16,
        name: &DnsName,
        qtype: DnsRecordType,
        edns_udp_size: Option<u16>,
        tx_buf: &mut carbyne_io::IoBuf<'_>,
    ) -> Result<(), DnsError> {
        let mut qraw = [MaybeUninit::<u8>::uninit(); 512];
        let mut qbuf = ByteBuf::from_uninit_slice(&mut qraw);
        let qlen = encode_dns_query(txid, name, qtype, true, edns_udp_size, &mut qbuf)
            .map_err(DnsError::Wire)?;
        tx_buf.clear();

        tx_buf.write_with(|out| {
            encode_dns_tcp_frame(qbuf.as_bytes().get(..qlen).unwrap_or(&[]), out)
                .map(|_| ())
                .map_err(DnsError::Wire)
        })
    }

    fn attempt_deadline(&self, scratch: &QueryScratch, ctx: ShardCtx<'_>) -> Deadline {
        ctx.deadline_in(scratch.within_lookup(ctx.now(), self.cfg.per_attempt_timeout))
    }

    async fn exchange_udp<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        io: &DnsIo<'_, '_, F>,
        ns_addr: SocketAddr,
        txid: u16,
        qtype: DnsRecordType,
        edns_udp_size: Option<u16>,
    ) -> Result<ExchangeOutcome, DnsError> {
        self.stats.borrow_mut().udp_queries.inc();
        match io.tcp_factory.open_udp(ns_addr) {
            Ok(sock) => {
                let own = ExchangeSock {
                    handle: sock.raw_handle(),
                    sock,
                };
                let res = self
                    .exchange_udp_on(
                        scratch,
                        io,
                        &own.sock,
                        true,
                        ns_addr,
                        txid,
                        qtype,
                        edns_udp_size,
                    )
                    .await;
                own.close(io.ctx).await;
                res
            }
            Err(e) if e.kind() == ErrorKind::Unsupported => {
                let shared = if ns_addr.is_ipv6() {
                    io.udp_v6.unwrap_or(io.udp)
                } else {
                    io.udp
                };
                let turn = UdpTurnGuard::acquire(&self.udp_turns, shared.raw_handle());
                let _turn = with_deadline(io.ctx, scratch.lookup_deadline, turn)
                    .await
                    .map_err(transport_error)??;
                self.exchange_udp_on(
                    scratch,
                    io,
                    shared,
                    false,
                    ns_addr,
                    txid,
                    qtype,
                    edns_udp_size,
                )
                .await
            }
            Err(e) => Err(DnsError::Io(e)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_udp_on<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        io: &DnsIo<'_, '_, F>,
        sock: &UdpSock,
        is_connected: bool,
        ns_addr: SocketAddr,
        txid: u16,
        qtype: DnsRecordType,
        edns_udp_size: Option<u16>,
    ) -> Result<ExchangeOutcome, DnsError> {
        let Some(mut tx_buf) = io.pool.acquire_one() else {
            return Err(DnsError::PoolExhausted);
        };

        Self::encode_udp_query_into_iobuf(
            txid,
            &scratch.cname_current,
            qtype,
            edns_udp_size,
            &mut tx_buf,
        )?;

        let deadline = self.attempt_deadline(scratch, io.ctx);
        let (sres, tx_ret) = if is_connected {
            io.ctx.send_connected(sock, tx_buf, Some(deadline)).await
        } else {
            io.ctx.send_to(sock, ns_addr, tx_buf, Some(deadline)).await
        };
        drop(tx_ret);
        let _ = sres.map_err(transport_error)?;

        self.recv_udp_response(
            scratch, io.ctx, sock, io.pool, ns_addr, txid, qtype, deadline,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn recv_udp_response<'rt>(
        &self,
        scratch: &mut QueryScratch,
        ctx: ShardCtx<'rt>,
        udp_sock: &UdpSock,
        pool: &'rt IoPool<'rt>,
        ns_addr: SocketAddr,
        txid: u16,
        qtype: DnsRecordType,
        deadline: Deadline,
    ) -> Result<ExchangeOutcome, DnsError> {
        let Some(mut rx_buf) = pool.acquire_one() else {
            return Err(DnsError::PoolExhausted);
        };

        // Drain spoofed/stale/corrupt datagrams until valid RFC 5452 response or deadline.
        for _ in 0..MAX_SPOOFED_DRAIN_PER_ATTEMPT {
            rx_buf.clear();
            let (rres, rx_ret) = ctx.recv_from_peer(udp_sock, rx_buf, Some(deadline)).await;
            rx_buf = rx_ret;

            let (n, peer) = rres.map_err(transport_error)?;

            // RFC 5452: reject off-path responses from unexpected IP or port.
            if peer.port() != ns_addr.port()
                || peer.ip().to_canonical() != ns_addr.ip().to_canonical()
            {
                self.stats.borrow_mut().spoofed_or_corrupt_dropped.inc();
                continue;
            }

            let payload = rx_buf.as_slice().get(..n).unwrap_or(&[]);
            let Ok(msg) = DnsMessage::parse(payload) else {
                self.stats.borrow_mut().spoofed_or_corrupt_dropped.inc();
                continue;
            };

            if !response_matches_query(&msg, txid, &scratch.cname_current, qtype) {
                self.stats.borrow_mut().spoofed_or_corrupt_dropped.inc();
                continue;
            }

            if msg.header().truncated {
                return Ok(ExchangeOutcome::NeedsTcp);
            }

            let parsed = extract_answers_into_scratch(scratch, &msg, qtype)?;
            return Ok(ExchangeOutcome::Parsed(parsed));
        }

        Ok(ExchangeOutcome::NeedsTcp)
    }

    async fn exchange_tcp<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        io: &DnsIo<'_, '_, F>,
        ns_addr: SocketAddr,
        txid: u16,
        qtype: DnsRecordType,
        edns_udp_size: Option<u16>,
    ) -> Result<ParsedAnswer, DnsError> {
        let sock = io
            .tcp_factory
            .open_tcp(ns_addr.version())
            .map_err(DnsError::Io)?;
        let conn = ExchangeSock {
            handle: sock.raw_handle(),
            sock,
        };
        let deadline = self.attempt_deadline(scratch, io.ctx);

        let res = self
            .exchange_tcp_on_conn(
                scratch,
                io.ctx,
                &conn.sock,
                io.pool,
                ns_addr,
                txid,
                qtype,
                edns_udp_size,
                deadline,
            )
            .await;
        conn.close(io.ctx).await;
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_tcp_on_conn<'rt>(
        &self,
        scratch: &mut QueryScratch,
        ctx: ShardCtx<'rt>,
        conn: &TcpConn,
        pool: &'rt IoPool<'rt>,
        ns_addr: SocketAddr,
        txid: u16,
        qtype: DnsRecordType,
        edns_udp_size: Option<u16>,
        deadline: Deadline,
    ) -> Result<ParsedAnswer, DnsError> {
        ctx.connect(conn, ns_addr, Some(deadline))
            .await
            .map_err(transport_error)?;

        let Some(mut tx_buf) = pool.acquire_one() else {
            return Err(DnsError::PoolExhausted);
        };

        Self::encode_tcp_query_into_iobuf(
            txid,
            &scratch.cname_current,
            qtype,
            edns_udp_size,
            &mut tx_buf,
        )?;

        let (sres, tx_ret) = ctx.send_all(conn, tx_buf, Some(deadline)).await;
        drop(tx_ret);
        sres.map_err(|e| transport_error(e.err))?;

        let Some(raw_rx) = pool.acquire_one() else {
            return Err(DnsError::PoolExhausted);
        };

        let mut stream = StreamBuf::new(raw_rx);

        // Read at least the 2-byte RFC 1035 §4.2.2 TCP frame length prefix.
        while stream.readable_len() < 2 {
            let n = recv_dns_tcp_chunk(ctx, conn, &mut stream, deadline).await?;
            if n == 0 {
                return Err(DnsError::Wire(DnsWireError::Truncated));
            }
        }

        let Some(hdr_bytes) = stream.readable().first_chunk::<2>() else {
            return Err(DnsError::Wire(DnsWireError::Truncated));
        };

        let frame_len = usize::from(u16::from_be_bytes(*hdr_bytes));
        if frame_len < DNS_HEADER_LEN {
            return Err(DnsError::Wire(DnsWireError::Truncated));
        }

        // Fast path: full `2 + frame_len` fits inside a single `StreamBuf` (`IoBuf`).
        if 2 + frame_len <= stream.capacity() {
            loop {
                match decode_dns_tcp_frame(stream.readable()) {
                    Ok(Some((frame, _consumed))) => {
                        return extract_tcp_answers(scratch, frame, txid, qtype);
                    }
                    Ok(None) => {
                        let n = recv_dns_tcp_chunk(ctx, conn, &mut stream, deadline).await?;
                        if n == 0 {
                            return Err(DnsError::Wire(DnsWireError::Truncated));
                        }
                    }
                    Err(w) => return Err(DnsError::Wire(w)),
                }
            }
        }

        // Large TCP DNS message (`> IoBuf` capacity, up to `max_tcp_response_bytes`):
        // stream across multiple `recv` chunks into the pre-allocated arena `tcp_scratch`.
        let mut tcp_buf =
            TcpScratchGuard::acquire(&self.tcp_scratch).ok_or(DnsError::PoolExhausted)?;
        if frame_len > tcp_buf.as_slice().len() {
            return Err(DnsError::Wire(DnsWireError::BufferTooSmall));
        }

        stream.consume(2);
        let mut copied = 0usize;
        while copied < frame_len {
            let avail = stream.readable();
            if !avail.is_empty() {
                let take = avail.len().min(frame_len - copied);
                if let (Some(dst), Some(src)) = (
                    tcp_buf.as_mut_slice().get_mut(copied..copied + take),
                    avail.get(..take),
                ) {
                    dst.copy_from_slice(src);
                }

                stream.consume(take);
                copied += take;
                if copied == frame_len {
                    break;
                }
            }

            let n = recv_dns_tcp_chunk(ctx, conn, &mut stream, deadline).await?;
            if n == 0 {
                return Err(DnsError::Wire(DnsWireError::Truncated));
            }
        }

        let payload = tcp_buf
            .as_slice()
            .get(..frame_len)
            .ok_or(DnsError::Wire(DnsWireError::Truncated))?;
        extract_tcp_answers(scratch, payload, txid, qtype)
    }
}

/// Parses `hostname`, rejecting names that cannot be looked up.
fn parse_query_name(hostname: &str) -> Result<DnsName, DnsError> {
    let name = DnsName::parse(hostname).map_err(DnsError::InvalidName)?;
    if !name.is_query_domain() {
        return Err(DnsError::InvalidName(DnsWireError::InvalidNameChar));
    }

    Ok(name)
}

fn extract_tcp_answers(
    scratch: &mut QueryScratch,
    payload: &[u8],
    txid: u16,
    qtype: DnsRecordType,
) -> Result<ParsedAnswer, DnsError> {
    let msg = DnsMessage::parse(payload).map_err(DnsError::Wire)?;
    if !response_matches_query(&msg, txid, &scratch.cname_current, qtype) {
        return Err(DnsError::MismatchedResponse);
    }

    extract_answers_into_scratch(scratch, &msg, qtype)
}

fn extract_answers_into_scratch(
    scratch: &mut QueryScratch,
    msg: &DnsMessage<'_>,
    qtype: DnsRecordType,
) -> Result<ParsedAnswer, DnsError> {
    let initial = scratch.cname_current;
    scratch.answer_ips.clear();
    scratch.dangling_cname = None;

    extract_answers(
        msg,
        &initial,
        qtype,
        &mut scratch.answer_ips,
        &mut scratch.dangling_cname,
    )
}

async fn recv_dns_tcp_chunk<'rt>(
    ctx: ShardCtx<'rt>,
    conn: &TcpConn,
    stream: &mut StreamBuf<'rt>,
    deadline: Deadline,
) -> Result<usize, DnsError> {
    ctx.recv_into_stream(conn, stream, Some(deadline))
        .await
        .map_err(transport_error)
}

enum ExchangeOutcome {
    Parsed(ParsedAnswer),
    /// The reply was truncated, or too many forged ones arrived.
    NeedsTcp,
}

#[derive(Clone, Copy)]
struct ParsedAnswer {
    rcode: DnsRcode,
    ext_rcode: u16,
    min_ttl: u32,
    neg_ttl: Option<u32>,
    cname_ttl: u32,
    /// The server does not recurse and knows nothing about the name.
    lame: bool,
}

fn response_matches_query(
    msg: &DnsMessage<'_>,
    txid: u16,
    name: &DnsName,
    qtype: DnsRecordType,
) -> bool {
    let hdr = msg.header();
    if !hdr.is_response || hdr.opcode != DnsOpcode::Query || hdr.id != txid {
        return false;
    }

    // A server that cannot parse the query, such as one that predates EDNS, may answer with a
    // bare header.
    if hdr.qdcount == 0 {
        return matches!(hdr.rcode, DnsRcode::FormErr | DnsRcode::NotImp);
    }

    hdr.qdcount == 1
        && msg.questions().next().is_some_and(|q| {
            q.qtype == qtype && q.qclass == DnsClass::In && q.name.eq_ignore_ascii_case(name)
        })
}

fn extract_answers(
    msg: &DnsMessage<'_>,
    initial_name: &DnsName,
    qtype: DnsRecordType,
    ips: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    dangling_cname: &mut Option<DnsName>,
) -> Result<ParsedAnswer, DnsError> {
    let rcode = msg.header().rcode;
    let ext_rcode = msg.extended_rcode();
    let mut min_ttl = u32::MAX;
    let mut cname_ttl = u32::MAX;
    let mut target = *initial_name;

    // With NXDOMAIN, it is the last alias target that does not exist (RFC 6604 §3).
    if matches!(rcode, DnsRcode::NoError | DnsRcode::NxDomain) {
        let mut visited: InlineVec<DnsName, { MAX_CNAME_DEPTH + 1 }> = InlineVec::new();
        let _ = visited.try_push(target);

        for hop in 0..=MAX_CNAME_DEPTH {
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
                        cname_ttl = cname_ttl.min(rr.ttl);
                        next_cname = Some(cname_target);
                    }
                    _ => {}
                }
            }

            if found_ip {
                *dangling_cname = None;
                break;
            }

            if let Some(cname_target) = next_cname {
                if hop == MAX_CNAME_DEPTH
                    || visited
                        .as_slice()
                        .iter()
                        .any(|prev| prev.eq_ignore_ascii_case(&cname_target))
                    || visited.try_push(cname_target).is_err()
                {
                    return Err(DnsError::CnameLoop);
                }

                *dangling_cname = Some(cname_target);
                target = cname_target;
            } else {
                break;
            }
        }
    }

    let mut neg_ttl: Option<u32> = None;
    if ips.is_empty() || rcode == DnsRcode::NxDomain {
        // RFC 2308 §5: only negatively cache NXDOMAIN/NODATA when the AUTHORITY section has the
        // SOA record of the zone the name is in, using `min(soa_rr.ttl, soa.minimum)`.
        for rr in msg.authorities() {
            if let DnsRdata::Soa { minimum, .. } = rr.rdata
                && target.is_within(&rr.name)
            {
                let cand = rr.ttl.min(minimum).min(cname_ttl);
                neg_ttl = Some(neg_ttl.map_or(cand, |prev| prev.min(cand)));
            }
        }

        // RFC 2308 §2.2: with that SOA, an alias without an answer is NODATA for the whole chain.
        if neg_ttl.is_some() || rcode == DnsRcode::NxDomain {
            *dangling_cname = None;
        }
    }

    let hdr = msg.header();
    let lame = rcode == DnsRcode::NoError
        && ips.is_empty()
        && dangling_cname.is_none()
        && neg_ttl.is_none()
        && !hdr.authoritative
        && !hdr.recursion_available;

    if min_ttl == u32::MAX {
        min_ttl = 0;
    }

    if cname_ttl == u32::MAX {
        cname_ttl = 0;
    }

    Ok(ParsedAnswer {
        rcode,
        ext_rcode,
        min_ttl,
        neg_ttl,
        cname_ttl,
        lame,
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
