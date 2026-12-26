//! Async zero-allocation cached DNS stub resolver (UDP + TCP fallback on TC bit).
//!
//! Works identically over Linux `io_uring`, Darwin `kqueue`, and `carbyne-sim` (`SimEngine`), using
//! explicit `Clock`, `SecureRng`, `IoPool`, and `DnsSocketFactory` — zero global state, zero
//! implicit syscalls.

// An `async fn` keeps its arguments twice, and a task that looks a name up must stay small.
#![allow(clippy::manual_async_fn)]

use core::cell::{Cell, OnceCell, Ref, RefCell};
use core::fmt::{self, Write};
use core::future::{Future, poll_fn};
use core::mem::MaybeUninit;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};

use carbyne_alloc::{AllocError, Arena, Pool};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{InlineVec, SlotKey, SlotMap};
use carbyne_io::{IoBuf, IoPool, RawIoHandle, StreamBuf, TcpConn, UdpSock};
use carbyne_net::{
    CLASSIC_UDP_PAYLOAD_SIZE, DEFAULT_EDNS_UDP_SIZE, DNS_HEADER_LEN, DnsClass, DnsMessage, DnsName,
    DnsOpcode, DnsRcode, DnsRdata, DnsRecordType, DnsWireError, IpAddr, IpVersion, Ipv4Addr,
    Ipv6Addr, MAX_DNS_TEXT_NAME_LEN, ResolvConfig, SockAddrStorage, SocketAddr, SocketAddrV4,
    decode_dns_tcp_frame, encode_dns_query, encode_dns_tcp_frame, lookup_hosts,
};
use carbyne_ops::semconv::{
    DNS_CACHE_LOOKUPS, DNS_DROPPED_REPLIES, DNS_LOOKUP_DURATION, DNS_QUERY_DURATION, ErrorType,
};
use carbyne_ops::{Backoff, BackoffConfig, JitterMode, ShardTelemetry};
use carbyne_rand::SecureRng;
use carbyne_runtime::{ShardCtx, send_all_on_conn, with_deadline};
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::{Deadline, Duration, Instant};

use crate::cache::{CachedOutcome, DnsCache, DnsCacheHit, MAX_CACHED_IPS};
use crate::merge::{Answer, Flights, Lead, Role};
use crate::platform::sys_dns::resolve_system_record;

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

impl DnsError {
    /// Kind of error to report in a metric.
    #[must_use]
    pub const fn error_type(&self) -> ErrorType {
        match self {
            Self::NxDomain => ErrorType::HostNotFound,
            Self::NoRecords => ErrorType::NoData,
            Self::ServerFailure(_) => ErrorType::ServerFailure,
            Self::Timeout => ErrorType::Timeout,
            Self::Io(err) => ErrorType::from_os(err.kind()),
            Self::PoolExhausted => ErrorType::Capacity,
            Self::MismatchedResponse | Self::CnameLoop | Self::Wire(_) => ErrorType::Protocol,
            Self::InvalidName(_) | Self::NoNameservers | Self::UnsupportedType(_) => {
                ErrorType::Other
            }
        }
    }

    /// Whether a nameserver failed, rather than this host.
    const fn is_server_fault(self) -> bool {
        match self {
            Self::ServerFailure(_)
            | Self::MismatchedResponse
            | Self::NoRecords
            | Self::CnameLoop
            | Self::Timeout
            | Self::Wire(_) => true,
            Self::Io(err) => matches!(
                err.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
            ),
            _ => false,
        }
    }

    /// Whether this host has no route to the nameserver, so nothing was sent.
    const fn is_unreachable(self) -> bool {
        match self {
            Self::Io(err) => matches!(
                err.kind(),
                ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::AddrNotAvailable
            ),
            _ => false,
        }
    }
}

/// Events counted by a [`DnsResolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DnsStats {
    pub hosts_hits: u64,
    pub cache_hits: u64,
    pub cache_neg_hits: u64,
    /// Lookups that failed at once because every nameserver had just failed.
    pub cache_fail_hits: u64,
    pub cache_misses: u64,
    /// Lookups answered by an identical one that was already under way.
    pub merged_lookups: u64,
    pub udp_queries: u64,
    pub tcp_fallbacks: u64,
    pub retries: u64,
    pub spoofed_or_corrupt_dropped: u64,
}

/// Places in [`carbyne_ops::semconv::DNS_CACHE_RESULTS`].
#[derive(Clone, Copy)]
enum CacheResult {
    Miss,
    Hit,
    NegativeHit,
    Merged,
    FailureHit,
}

/// Opens the sockets that lookups need.
///
/// OS callers use `OsSocketFactory`, and simulated ones use `SimEngine::socket_factory`.
pub trait DnsSocketFactory {
    fn open_tcp(&self, version: IpVersion) -> Result<TcpConn, OsError>;

    /// Opens a non-blocking UDP socket on an unpredictable port, connected to `server`, for one
    /// query.
    ///
    /// RFC 5452 §9.2 requires overlapping queries to use different ports, so that a forged reply
    /// has to guess the port as well as the ID. Connecting hides the port from scans by other hosts
    /// and reports a server that is down at once instead of after a timeout.
    fn open_udp(&self, server: SocketAddr) -> Result<UdpSock, OsError>;
}

/// Explicit I/O capabilities passed to [`DnsResolver`] queries.
///
/// Monotonic time is read directly from `ctx.now()`, keeping every query concise while
/// guaranteeing zero hidden syscalls, zero ambient clocks, and 100% deterministic replay in `carbyne-sim`.
pub struct DnsIo<'rt, 'c, F: DnsSocketFactory + ?Sized> {
    pub ctx: ShardCtx<'rt>,
    pub sockets: &'c F,
    pub pool: &'rt IoPool<'rt>,
}

impl<'rt, 'c, F: DnsSocketFactory + ?Sized> DnsIo<'rt, 'c, F> {
    #[must_use]
    #[inline]
    pub const fn new(ctx: ShardCtx<'rt>, sockets: &'c F, pool: &'rt IoPool<'rt>) -> Self {
        Self { ctx, sockets, pool }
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
    /// How long to hold back queries for a name after every nameserver failed to resolve it. This
    /// doubles with each failure in a row, up to `fail_max_ttl`. Zero turns it off, but RFC 9520
    /// §3.2 asks for at least one second.
    ///
    /// A lookup cut short by `total_timeout` counts if every nameserver had a full attempt. Trouble
    /// on this host, such as a missing route or a lack of buffers, does not count. On Darwin,
    /// [`ResolverMode::System`] leaves this to `mDNSResponder`.
    pub fail_min_ttl: Duration,
    /// RFC 9520 §3.2 allows at most five minutes, so a longer time means that.
    pub fail_max_ttl: Duration,
    /// Size of the one buffer in which large TCP replies are put together, in turn.
    pub max_tcp_response_bytes: usize,
    /// Names that nameservers can be asked about at once, counting A and AAAA separately.
    pub max_concurrent_queries: u32,
    /// Lookups that can wait at once for an identical one under way instead of sending their own
    /// queries. Zero turns merging off.
    pub max_merged_lookups: u32,
    /// How often lookups in [`ResolverMode::System`] check `/etc/resolv.conf` for other nameservers
    /// and search domains on Linux. `None` never does. Either way, the options in the file only
    /// count when [`Self::system`] reads them, so callers can tune them after that.
    pub reload_interval: Option<Duration>,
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
            fail_min_ttl: Duration::from_secs_saturating(1),
            fail_max_ttl: Duration::from_secs_saturating(30),
            max_tcp_response_bytes: MAX_TCP_DNS_RESPONSE_BYTES,
            max_concurrent_queries: 8,
            max_merged_lookups: 64,
            reload_interval: Some(Duration::from_secs_saturating(5)),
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
    /// `/etc/resolv.conf` + `/etc/hosts` on Linux). Without a `nameserver` line, the first one names
    /// the local host, as resolv.conf(5) specifies.
    #[must_use]
    pub fn system() -> Self {
        let resolv =
            crate::platform::linux_sys_dns::load_system_resolv_config().with_default_nameserver();
        let mut cfg = Self::from_resolv(resolv);
        cfg.mode = ResolverMode::System;
        cfg
    }
}

type IpList = InlineVec<IpAddr, MAX_CACHED_IPS>;

/// What the caller asked for. Lookups of both record types share it.
struct Request<'q, 'rt, 'c, F: DnsSocketFactory + ?Sized> {
    io: &'q DnsIo<'rt, 'c, F>,
    rng: RefCell<&'q mut SecureRng>,
    hostname: &'q str,
    /// Which nameservers it asks: those that [`DnsResolver::generation`] counted this far.
    generation: u32,
    /// Which name to try, counting the search domains and the name as given.
    candidate: usize,
    /// When the whole lookup must end.
    deadline: Option<Deadline>,
    /// `None` if nobody observes the lookup.
    tel: Option<&'q ShardTelemetry<'q>>,
    started: Instant,
    /// Why the lookup fails, if it ends now.
    error: ErrorType,
    /// Whether queries still under way no longer matter.
    settled: Cell<bool>,
}

impl<'q, 'rt, 'c, F: DnsSocketFactory + ?Sized> Request<'q, 'rt, 'c, F> {
    fn time_query(&self, server: SocketAddr, tcp: bool) -> QueryTimer<'_, 'q, 'rt, 'c, F> {
        let host = self.tel.map_or(0, |tel| {
            let mut ip = InlineStr::<48>::new();
            let _ = write!(ip, "{}", server.ip());
            tel.text(ip.as_str())
        });
        QueryTimer {
            req: self,
            started: self.io.ctx.now(),
            host: u32::try_from(host).unwrap_or(u32::MAX),
            port: server.port(),
            tcp,
            error: ErrorType::Aborted,
        }
    }

    fn is_expired(&self) -> bool {
        self.deadline
            .is_some_and(|dl| dl.is_expired(self.io.ctx.now()))
    }

    /// Shortens `duration` to what is left of the lookup.
    fn within(&self, duration: Duration) -> Duration {
        self.deadline
            .map_or(duration, |dl| dl.remaining(self.io.ctx.now()).min(duration))
    }
}

impl<F: DnsSocketFactory + ?Sized> Drop for Request<'_, '_, '_, F> {
    fn drop(&mut self) {
        if let Some(tel) = self.tel {
            let labels = [tel.text(self.hostname), self.error as u64];
            tel.histogram(DNS_LOOKUP_DURATION, labels)
                .record(self.io.ctx.now().saturating_duration_since(self.started));
        }
    }
}

/// One query under way. Reports it when dropped.
struct QueryTimer<'r, 'q, 'rt, 'c, F: DnsSocketFactory + ?Sized> {
    req: &'r Request<'q, 'rt, 'c, F>,
    started: Instant,
    /// Address of the nameserver as the value of a text label.
    host: u32,
    port: u16,
    tcp: bool,
    error: ErrorType,
}

impl<F: DnsSocketFactory + ?Sized> QueryTimer<'_, '_, '_, '_, F> {
    fn end(mut self, err: Option<DnsError>) {
        self.error = error_type(err);
    }
}

impl<F: DnsSocketFactory + ?Sized> Drop for QueryTimer<'_, '_, '_, '_, F> {
    fn drop(&mut self) {
        if let Some(tel) = self.req.tel
            && !self.req.settled.get()
        {
            let labels = [
                u64::from(self.host),
                u64::from(self.port),
                u64::from(self.tcp),
                self.error as u64,
            ];
            tel.histogram(DNS_QUERY_DURATION, labels).record(
                self.req
                    .io
                    .ctx
                    .now()
                    .saturating_duration_since(self.started),
            );
        }
    }
}

fn error_type(err: Option<DnsError>) -> ErrorType {
    err.map_or(ErrorType::None, |err| err.error_type())
}

/// State of one lookup. It lives in the arena to keep lookup futures small.
#[derive(Debug)]
struct QueryScratch {
    qtype: DnsRecordType,
    cname_visited: InlineVec<DnsName, { MAX_CNAME_DEPTH + 1 }>,
    cname_current: DnsName,
    dangling_cname: Option<DnsName>,
    /// Lowest TTL among the aliases followed so far.
    alias_ttl: u32,
    answer_ips: IpList,
    /// Delays between attempts at every nameserver.
    backoff: Backoff,
    exchange: Exchange,
}

/// One query sent to one nameserver over one transport.
#[derive(Debug, Clone, Copy)]
struct Exchange {
    server: SocketAddr,
    txid: u16,
    edns_udp_size: Option<u16>,
    deadline: Deadline,
}

impl Exchange {
    const fn has_edns(&self) -> bool {
        self.edns_udp_size.is_some()
    }
}

impl QueryScratch {
    const fn new(name: &DnsName, qtype: DnsRecordType, backoff: Backoff) -> Self {
        Self {
            qtype,
            cname_visited: InlineVec::new(),
            cname_current: *name,
            dangling_cname: None,
            alias_ttl: u32::MAX,
            answer_ips: InlineVec::new(),
            backoff,
            exchange: Exchange {
                server: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                txid: 0,
                edns_udp_size: None,
                deadline: Deadline::at(Instant::from_nanos(0)),
            },
        }
    }

    fn encode_query(&self, out: &mut ByteBuf<'_>) -> Result<usize, DnsError> {
        let Exchange {
            txid,
            edns_udp_size,
            ..
        } = self.exchange;
        encode_dns_query(
            txid,
            &self.cname_current,
            self.qtype,
            true,
            edns_udp_size,
            out,
        )
        .map_err(DnsError::Wire)
    }

    fn encode_udp_query(&self, tx_buf: &mut IoBuf<'_>) -> Result<(), DnsError> {
        tx_buf.clear();
        tx_buf.write_with(|out| self.encode_query(out).map(|_| ()))
    }

    fn encode_tcp_query(&self, tx_buf: &mut IoBuf<'_>) -> Result<(), DnsError> {
        let mut raw = [MaybeUninit::<u8>::uninit(); 512];
        let mut query = ByteBuf::from_uninit_slice(&mut raw);
        let _ = self.encode_query(&mut query)?;
        tx_buf.clear();
        tx_buf.write_with(|out| {
            encode_dns_tcp_frame(query.as_bytes(), out)
                .map(|_| ())
                .map_err(DnsError::Wire)
        })
    }

    fn is_answered_by(&self, msg: &DnsMessage<'_>) -> bool {
        let hdr = msg.header();
        if !hdr.is_response || hdr.opcode != DnsOpcode::Query || hdr.id != self.exchange.txid {
            return false;
        }

        // A server that cannot parse the query, such as one that predates EDNS, may answer with a
        // bare header.
        if hdr.qdcount == 0 {
            return matches!(hdr.rcode, DnsRcode::FormErr | DnsRcode::NotImp);
        }

        hdr.qdcount == 1
            && msg.questions().next().is_some_and(|q| {
                q.qtype == self.qtype
                    && q.qclass == DnsClass::In
                    && q.name.eq_ignore_ascii_case(&self.cname_current)
            })
    }

    fn extract(&mut self, msg: &DnsMessage<'_>) -> Result<ParsedAnswer, DnsError> {
        self.answer_ips.clear();
        self.dangling_cname = None;
        extract_answers(
            msg,
            &self.cname_current,
            self.qtype,
            &mut self.answer_ips,
            &mut self.dangling_cname,
        )
    }

    fn extract_tcp(&mut self, payload: &[u8]) -> Result<ParsedAnswer, DnsError> {
        let msg = DnsMessage::parse(payload).map_err(DnsError::Wire)?;
        if !self.is_answered_by(&msg) {
            return Err(DnsError::MismatchedResponse);
        }

        self.extract(&msg)
    }
}

/// A socket opened for one exchange. Dropping it closes it, so a cancelled lookup leaks nothing.
struct ExchangeSock<'rt, S> {
    ctx: ShardCtx<'rt>,
    handle: RawIoHandle,
    sock: S,
}

impl<'rt> ExchangeSock<'rt, UdpSock> {
    const fn udp(ctx: ShardCtx<'rt>, sock: UdpSock) -> Self {
        let handle = sock.raw_handle();
        Self { ctx, handle, sock }
    }
}

impl<'rt> ExchangeSock<'rt, TcpConn> {
    const fn tcp(ctx: ShardCtx<'rt>, sock: TcpConn) -> Self {
        let handle = sock.raw_handle();
        Self { ctx, handle, sock }
    }
}

impl<S> Drop for ExchangeSock<'_, S> {
    fn drop(&mut self) {
        self.ctx.close_detached(self.handle);
    }
}

/// The buffer in which TCP replies are put together that do not fit in an [`IoBuf`]. One lookup
/// has it at a time, and others wait.
struct TcpScratch<'a> {
    buf: RefCell<Option<&'a mut [u8]>>,
    waiters: RefCell<SlotMap<'a, Waker>>,
}

impl<'a> TcpScratch<'a> {
    fn new_in(arena: &mut Arena<'a>, len: usize, max_waiters: u32) -> Result<Self, AllocError> {
        let buf = arena.alloc_zeroed::<u8>(len)?;
        Ok(Self {
            buf: RefCell::new(Some(buf)),
            waiters: RefCell::new(SlotMap::new_in(arena, max_waiters)?),
        })
    }

    const fn acquire(&self) -> TcpScratchWait<'_, 'a> {
        TcpScratchWait {
            scratch: self,
            slot: None,
        }
    }
}

struct TcpScratchWait<'s, 'a> {
    scratch: &'s TcpScratch<'a>,
    slot: Option<SlotKey>,
}

impl<'s, 'a> Future for TcpScratchWait<'s, 'a> {
    type Output = TcpScratchGuard<'s, 'a>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let scratch = self.scratch;
        let buf = scratch.buf.borrow_mut().take();
        if buf.is_some() {
            return Poll::Ready(TcpScratchGuard { scratch, buf });
        }

        let mut waiters = scratch.waiters.borrow_mut();
        if let Some(waker) = self.slot.and_then(|slot| waiters.get_mut(slot)) {
            waker.clone_from(cx.waker());
        } else {
            // There is room for every lookup that holds a query slot.
            self.slot = waiters.try_insert(cx.waker().clone()).ok();
        }

        Poll::Pending
    }
}

impl Drop for TcpScratchWait<'_, '_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            let _ = self.scratch.waiters.borrow_mut().remove(slot);
        }
    }
}

struct TcpScratchGuard<'s, 'a> {
    scratch: &'s TcpScratch<'a>,
    buf: Option<&'a mut [u8]>,
}

impl TcpScratchGuard<'_, '_> {
    fn as_slice(&self) -> &[u8] {
        self.buf.as_deref().unwrap_or(&[])
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_deref_mut().unwrap_or(&mut [])
    }
}

impl Drop for TcpScratchGuard<'_, '_> {
    fn drop(&mut self) {
        *self.scratch.buf.borrow_mut() = self.buf.take();
        // Wakes them all, because the next in line may be dropped before it runs.
        for (_, waker) in &*self.scratch.waiters.borrow() {
            waker.wake_by_ref();
        }
    }
}

/// Async cached DNS stub resolver over UDP with TCP fallback.
///
/// Query methods take `&self`, allowing multiple concurrent lookups on a single shard. Identical
/// ones share a query. Up to `ResolverConfig::max_concurrent_queries` can be waiting on
/// nameservers; cached and shared answers are not limited. Dropping a lookup midway releases its
/// buffers and sockets.
pub struct DnsResolver<'a> {
    cfg: RefCell<ResolverConfig>,
    /// Counts changes of the nameservers.
    generation: Cell<u32>,
    /// When to read `/etc/resolv.conf` again, if ever.
    reload_at: Cell<Option<Instant>>,
    hosts_bytes: &'a [u8],
    cache: RefCell<DnsCache<'a>>,
    tcp_scratch: TcpScratch<'a>,
    query_pool: &'a Pool<'a, QueryScratch>,
    flights: Flights<'a>,
    stats: RefCell<DnsStats>,
    tel: OnceCell<ShardTelemetry<'a>>,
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

/// Reports `answer` to the caller, appending its addresses to `out`.
fn settle(answer: Answer, out: &mut IpList) -> Result<usize, DnsError> {
    answer.map(|ips| ips.as_slice().iter().map(|&ip| push_unique(out, ip)).sum())
}

/// How [`DnsResolver::share`] ends.
enum Shared<'t, 'a> {
    Answered(Result<usize, DnsError>),
    /// The caller must look the name up and hand this to [`DnsResolver::finish`].
    Lead(Lead<'t, 'a>),
}

/// Answers names that must not be sent to a nameserver: `localhost` (RFC 6761 §6.3), `.invalid`
/// (RFC 6761 §6.4), and `.onion` (RFC 7686 §2).
fn resolve_special_use(
    name: &DnsName,
    qtype: Option<DnsRecordType>,
    out: &mut IpList,
) -> Option<Result<usize, DnsError>> {
    let (below, top) = name
        .as_str()
        .rsplit_once('.')
        .unwrap_or(("", name.as_str()));
    if top.eq_ignore_ascii_case("localhost") {
        let loopback = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        let wanted = |ip: &IpAddr| qtype.is_none_or(|t| is_of_type(*ip, t));
        let ips = loopback.into_iter().filter(wanted);
        return Some(Ok(ips.map(|ip| push_unique(out, ip)).sum()));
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
        rng: &mut SecureRng,
    ) -> Result<Self, AllocError> {
        let tcp_cap = cfg
            .max_tcp_response_bytes
            .clamp(512, MAX_TCP_DNS_RESPONSE_BYTES);
        let max_q = cfg.max_concurrent_queries.max(1);
        let k0 = rng.next_u64();
        let k1 = rng.next_u64();
        let mut cache = DnsCache::new_in(arena, cache_cap, k0, k1)?;
        cache.set_ttl_bounds(cfg.min_ttl, cfg.max_ttl, cfg.neg_max_ttl);
        cache.set_fail_ttl_bounds(cfg.fail_min_ttl, cfg.fail_max_ttl);
        let tcp_scratch = TcpScratch::new_in(arena, tcp_cap, max_q)?;
        let qpool_val = arena.carve_pool::<QueryScratch>(max_q)?;
        let query_pool: &'a Pool<'a, QueryScratch> = arena.alloc_val(qpool_val)?;
        let flights = Flights::new_in(arena, max_q, cfg.max_merged_lookups)?;
        let reloads = cfg.mode == ResolverMode::System
            && crate::platform::HAS_LINUX_SYSTEM_DNS
            && cfg.reload_interval.is_some();

        Ok(Self {
            cfg: RefCell::new(cfg),
            generation: Cell::new(0),
            reload_at: Cell::new(reloads.then_some(Instant::from_nanos(0))),
            hosts_bytes,
            cache: RefCell::new(cache),
            tcp_scratch,
            query_pool,
            flights,
            stats: RefCell::new(DnsStats::default()),
            tel: OnceCell::new(),
            ns_cursor: Cell::new(0),
        })
    }

    /// Reports lookups as `dns.lookup.duration`, and queries and the cache as further metrics of
    /// [`carbyne_ops::semconv`]. Call it before the first lookup; a second call does nothing.
    ///
    /// Each name looked up becomes the value of a label. `RegistryConfig::max_series` limits how
    /// many of those all metrics keep together, so if strangers choose the names, they can crowd
    /// out other metrics' labels.
    pub fn observe(&self, tel: ShardTelemetry<'a>) {
        let _ = self.tel.set(tel);
    }

    fn count_search(&self, result: CacheResult) {
        let mut stats = self.stats.borrow_mut();
        let count = match result {
            CacheResult::Miss => &mut stats.cache_misses,
            CacheResult::Hit => &mut stats.cache_hits,
            CacheResult::NegativeHit => &mut stats.cache_neg_hits,
            CacheResult::Merged => &mut stats.merged_lookups,
            CacheResult::FailureHit => &mut stats.cache_fail_hits,
        };
        *count += 1;
        if let Some(tel) = self.tel.get() {
            tel.counter(DNS_CACHE_LOOKUPS, [result as u64]).inc();
        }
    }

    /// The configuration in use, with the latest nameservers.
    #[must_use]
    pub fn config(&self) -> ResolverConfig {
        self.cfg.borrow().clone()
    }

    /// Switches to the nameservers, search domains, and options in `resolv`, and forgets what the
    /// old nameservers answered. Does nothing if `resolv` is the same as before.
    ///
    /// Lookups under way finish the query they are waiting for. If that fails, they start over with
    /// the new nameservers.
    ///
    /// In [`ResolverMode::System`], the next check of `/etc/resolv.conf` undoes this, unless
    /// `ResolverConfig::reload_interval` is `None`.
    pub fn set_resolv(&self, resolv: &ResolvConfig) {
        {
            let mut cfg = self.cfg.borrow_mut();
            if cfg.resolv == *resolv {
                return;
            }

            cfg.resolv.clone_from(resolv);
        }

        self.generation.set(self.generation.get().wrapping_add(1));
        self.clear_cache();
    }

    /// Follows `/etc/resolv.conf` if it is time to check it.
    #[inline]
    fn follow_system(&self, now: Instant) {
        if self.reload_at.get().is_some_and(|at| now >= at) {
            self.reload(now);
        }
    }

    #[inline(never)]
    fn reload(&self, now: Instant) {
        let interval = self.cfg.borrow().reload_interval;
        self.reload_at.set(interval.map(|interval| {
            Instant::from_nanos(now.as_nanos().saturating_add(interval.as_nanos()))
        }));

        // A file without nameservers may be one that is being rewritten.
        let found = crate::platform::linux_sys_dns::load_system_resolv_config();
        if !found.nameservers.is_empty() {
            let mut resolv = self.cfg.borrow().resolv.clone();
            resolv.nameservers = found.nameservers;
            resolv.search = found.search;
            self.set_resolv(&resolv);
        }
    }

    #[must_use]
    #[inline]
    pub fn stats(&self) -> DnsStats {
        *self.stats.borrow()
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
    pub fn resolve_a<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut SecureRng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> impl Future<Output = Result<usize, DnsError>> {
        self.resolve_typed(io, rng, hostname, DnsRecordType::A, out)
    }

    /// Resolves `hostname` for IPv6 (`AAAA`) records into `out`.
    pub fn resolve_aaaa<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut SecureRng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> impl Future<Output = Result<usize, DnsError>> {
        self.resolve_typed(io, rng, hostname, DnsRecordType::Aaaa, out)
    }

    /// Resolves both `A` and `AAAA` records for `hostname` into `out`, IPv4 addresses first.
    /// Succeeds if either exists.
    ///
    /// Asks for both at once, which takes two of `ResolverConfig::max_concurrent_queries`. If only
    /// one is free, or `ResolvConfig::single_request` is set, asks for one after the other.
    pub fn resolve_ips<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut SecureRng,
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> impl Future<Output = Result<usize, DnsError>> {
        async move {
            let mut req = self.request(io, rng, hostname);
            let res = match self.answer_locally(hostname, None, out).transpose() {
                Some(res) => res,
                None => loop {
                    match self.lookup_both(&req, out).await {
                        Err(err) if self.goes_on(&mut req, err) => {}
                        res => break res,
                    }
                },
            };
            req.error = error_type(res.err());
            res
        }
    }

    /// Resolves a specific DNS record type (`A` or `AAAA`) for `hostname` into `out`.
    pub fn resolve_typed<F: DnsSocketFactory + ?Sized>(
        &self,
        io: &DnsIo<'_, '_, F>,
        rng: &mut SecureRng,
        hostname: &str,
        qtype: DnsRecordType,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> impl Future<Output = Result<usize, DnsError>> {
        async move {
            if !matches!(qtype, DnsRecordType::A | DnsRecordType::Aaaa) {
                return Err(DnsError::UnsupportedType(qtype));
            }

            let mut req = self.request(io, rng, hostname);
            let res = match self.answer_locally(hostname, Some(qtype), out).transpose() {
                Some(res) => res,
                None => loop {
                    match self.lookup(&req, qtype, out).await {
                        Err(err) if self.goes_on(&mut req, err) => {}
                        res => break res,
                    }
                },
            };
            req.error = error_type(res.err());
            res
        }
    }

    /// Whether a lookup that failed goes on: from the start if the nameservers changed meanwhile, or
    /// with the next search domain if the name does not exist in this one.
    fn goes_on<F: DnsSocketFactory + ?Sized>(
        &self,
        req: &mut Request<'_, '_, '_, F>,
        err: DnsError,
    ) -> bool {
        self.follow_system(req.io.ctx.now());
        if !self.is_current(req) {
            req.generation = self.generation.get();
            req.candidate = 0;
            return true;
        }

        let more = err == DnsError::NxDomain
            && req.candidate + 1 < self.search_candidate_count(req.hostname);
        req.candidate += usize::from(more);
        more
    }

    /// Whether the nameservers are still those that `req` started with.
    const fn is_current<F: DnsSocketFactory + ?Sized>(&self, req: &Request<'_, '_, '_, F>) -> bool {
        req.generation == self.generation.get()
    }

    /// Answers IP literals, names in a hosts file, and special-use names. Both families are wanted
    /// when `qtype` is `None`. Returns `None` for any other name.
    fn answer_locally(
        &self,
        hostname: &str,
        qtype: Option<DnsRecordType>,
        out: &mut IpList,
    ) -> Result<Option<usize>, DnsError> {
        if let Some(ip) = parse_ip_literal(hostname) {
            return if qtype.is_none_or(|t| is_of_type(ip, t)) {
                Ok(Some(push_unique(out, ip)))
            } else {
                Err(DnsError::NoRecords)
            };
        }

        if let Some(added) = self.lookup_hosts_file(hostname, qtype, out) {
            return Ok(Some(added));
        }

        if self.cfg.borrow().mode == ResolverMode::System
            && !crate::platform::HAS_ASYNC_SYSTEM_DNS
            && !crate::platform::HAS_LINUX_SYSTEM_DNS
        {
            return Err(DnsError::Io(OsError::unsupported()));
        }

        let name = parse_query_name(hostname)?;
        if self.asks_system() {
            return Ok(None);
        }

        resolve_special_use(&name, qtype, out).transpose()
    }

    /// Whether the OS looks names up, with its own search list and special-use names.
    fn asks_system(&self) -> bool {
        crate::platform::HAS_ASYNC_SYSTEM_DNS && self.cfg.borrow().mode == ResolverMode::System
    }

    fn request<'q, 'rt, 'c, F: DnsSocketFactory + ?Sized>(
        &'q self,
        io: &'q DnsIo<'rt, 'c, F>,
        rng: &'q mut SecureRng,
        hostname: &'q str,
    ) -> Request<'q, 'rt, 'c, F> {
        self.follow_system(io.ctx.now());
        let limit = self.cfg.borrow().total_timeout;
        Request {
            io,
            rng: RefCell::new(rng),
            hostname,
            generation: self.generation.get(),
            candidate: 0,
            deadline: limit.map(|limit| io.ctx.deadline_in(limit)),
            // An IP address is no name to look up.
            tel: self
                .tel
                .get()
                .filter(|_| parse_ip_literal(hostname).is_none()),
            started: io.ctx.now(),
            error: ErrorType::Aborted,
            settled: Cell::new(false),
        }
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
        } else if self.cfg.borrow().mode == ResolverMode::System {
            crate::platform::linux_sys_dns::lookup_system_hosts(hostname, &mut found);
        }

        let mut added = None;
        for &ip in found.as_slice() {
            if qtype.is_none_or(|t| is_of_type(ip, t)) {
                added = Some(added.unwrap_or(0) + push_unique(out, ip));
            }
        }

        if added.is_some() {
            self.stats.borrow_mut().hosts_hits += 1;
        }

        added
    }

    /// Looks up both record types of one search candidate.
    ///
    /// They move on to the next candidate together, so their addresses never come from different
    /// search domains.
    fn lookup_both<F: DnsSocketFactory + ?Sized>(
        &self,
        req: &Request<'_, '_, '_, F>,
        out: &mut IpList,
    ) -> impl Future<Output = Result<usize, DnsError>> {
        async move {
            const A: DnsRecordType = DnsRecordType::A;
            const AAAA: DnsRecordType = DnsRecordType::Aaaa;

            req.settled.set(false);
            let mut v6_ips = IpList::new();
            let (v4, v6) = if self.cfg.borrow().resolv.single_request {
                (None, None)
            } else {
                let mut a = pin!(self.lookup(req, A, out));
                let mut aaaa = pin!(self.lookup(req, AAAA, &mut v6_ips));
                let (mut v4, mut v6) = (None, None);
                poll_fn(move |cx| {
                    if v4.is_none()
                        && let Poll::Ready(res) = a.as_mut().poll(cx)
                    {
                        v4 = Some(res);
                    }

                    // A name that does not exist has no AAAA records either.
                    if v4 == Some(Err(DnsError::NxDomain)) {
                        req.settled.set(true);
                        return Poll::Ready((v4, v6));
                    }

                    if v6.is_none()
                        && let Poll::Ready(res) = aaaa.as_mut().poll(cx)
                    {
                        v6 = Some(res);
                    }

                    if v4.is_some() && v6.is_some() {
                        Poll::Ready((v4, v6))
                    } else {
                        Poll::Pending
                    }
                })
                .await
            };

            // Ask for one after the other if told to, or if there was no room for both at once.
            let v4 = match v4 {
                None | Some(Err(DnsError::PoolExhausted)) => self.lookup(req, A, out).await,
                Some(res) => res,
            };
            if v4 == Err(DnsError::NxDomain) {
                return v4;
            }

            let v6 = match v6 {
                None | Some(Err(DnsError::PoolExhausted)) => {
                    self.lookup(req, AAAA, &mut v6_ips).await
                }
                Some(res) => res,
            };

            let v6_added = v6_ips.as_slice().iter().map(|&ip| push_unique(out, ip));
            let v6_added: usize = v6_added.sum();
            match (v4, v6) {
                (Ok(v4_added), _) => Ok(v4_added + v6_added),
                (Err(_), Ok(_)) => Ok(v6_added),
                // A failure matters more than a missing record. NXDOMAIN is no failure here: some
                // servers wrongly send it for names without AAAA records (RFC 4074 §4.2).
                (Err(DnsError::NoRecords), Err(err)) if err != DnsError::NxDomain => Err(err),
                (Err(err), Err(_)) => Err(err),
            }
        }
    }

    /// Looks up one record type of one search candidate.
    fn lookup<F: DnsSocketFactory + ?Sized>(
        &self,
        req: &Request<'_, '_, '_, F>,
        qtype: DnsRecordType,
        out: &mut IpList,
    ) -> impl Future<Output = Result<usize, DnsError>> {
        async move {
            let (lead, slot) = {
                // A name that is too long with this search domain does not exist in it.
                let Some(name) = self.search_candidate_at(req.hostname, req.candidate) else {
                    return Err(DnsError::NxDomain);
                };

                // Known answers need no query slot, so one is taken only when a query must be sent.
                let lead = match self.share(req, &name, qtype, out).await {
                    Shared::Answered(res) => return res,
                    Shared::Lead(lead) => lead,
                };

                if self.asks_system() {
                    (lead, None)
                } else {
                    let new = || QueryScratch::new(&name, qtype, self.new_backoff());
                    let slot = self.query_pool.acquire_one_with(new);
                    (lead, Some(slot.ok_or(DnsError::PoolExhausted)?))
                }
            };

            self.count_search(CacheResult::Miss);
            let answer = if let Some(mut scratch) = slot {
                self.query_name_with_cname_chase(&mut scratch, req)
                    .await
                    .map(|()| scratch.answer_ips.clone())
            } else {
                let ctx = req.io.ctx;
                let limit = req.within(self.cfg.borrow().per_attempt_timeout);
                let res = resolve_system_record(ctx, req.hostname, qtype, limit).await;
                self.record_system_answer(req.hostname, qtype, ctx.now(), res)
            };

            Self::finish(lead, answer, req.deadline, req.io.ctx.now(), out)
        }
    }

    /// Answers from the cache, or from an identical lookup already under way.
    fn share<F: DnsSocketFactory + ?Sized>(
        &self,
        req: &Request<'_, '_, '_, F>,
        name: &DnsName,
        qtype: DnsRecordType,
        out: &mut IpList,
    ) -> impl Future<Output = Shared<'_, 'a>> {
        async move {
            let ctx = req.io.ctx;
            let deadline = req.deadline;
            // A failure only answers lookups that start after it. One that has been waiting may
            // still have time to do better.
            let mut take_failures = true;
            loop {
                let known = self.take_cached(name, qtype, ctx.now(), take_failures, out);
                if let Some(res) = known {
                    return Shared::Answered(res);
                }

                take_failures = false;

                let follow = match self.flights.join(name, qtype, req.generation) {
                    Role::Lead(lead) => return Shared::Lead(lead),
                    Role::Follow(follow) => follow,
                };

                // The leader stalls if its task stops polling it, so wait only about as long as a
                // query of our own could take.
                let patience = ctx.deadline_in(self.query_time_limit());
                let until = deadline.map_or(patience, |dl| dl.min(patience));
                match with_deadline(ctx, Some(until), follow).await {
                    Ok(Some(answer)) => {
                        self.count_search(CacheResult::Merged);
                        return Shared::Answered(settle(answer, out));
                    }
                    // The leader was dropped, so look again.
                    Ok(None) => {}
                    Err(e)
                        if e.kind() == ErrorKind::TimedOut
                            && deadline.is_none_or(|dl| !dl.is_expired(ctx.now())) =>
                    {
                        return Shared::Lead(self.flights.alone());
                    }
                    Err(e) => return Shared::Answered(Err(transport_error(e))),
                }
            }
        }
    }

    /// How long every attempt at every nameserver takes if none of them answers.
    fn query_time_limit(&self) -> Duration {
        let turns = u64::try_from(self.max_turns().max(1)).unwrap_or(u64::MAX);
        self.cfg.borrow().per_attempt_timeout.saturating_mul(turns)
    }

    /// Reports `answer` to the caller and to the lookups that followed it.
    fn finish(
        lead: Lead<'_, '_>,
        answer: Answer,
        deadline: Option<Deadline>,
        now: Instant,
        out: &mut IpList,
    ) -> Result<usize, DnsError> {
        // If this lookup ran out of time, a follower that started later may still have some. Then
        // dropping `lead` makes one of them take over.
        if answer.is_ok() || deadline.is_none_or(|dl| !dl.is_expired(now)) {
            lead.land(&answer);
        }

        settle(answer, out)
    }

    /// Answers from the cache, if it knows `name`.
    fn take_cached(
        &self,
        name: &DnsName,
        qtype: DnsRecordType,
        now: Instant,
        take_failures: bool,
        out: &mut IpList,
    ) -> Option<Result<usize, DnsError>> {
        let hit = self.cache.borrow_mut().lookup_into(name, qtype, now, out)?;
        let (result, answer) = match hit {
            DnsCacheHit::Addresses(added) => (CacheResult::Hit, Ok(added)),
            DnsCacheHit::NxDomain => (CacheResult::NegativeHit, Err(DnsError::NxDomain)),
            DnsCacheHit::NoData => (CacheResult::NegativeHit, Err(DnsError::NoRecords)),
            DnsCacheHit::Failed(_) if !take_failures => return None,
            DnsCacheHit::Failed(err) => (CacheResult::FailureHit, Err(err)),
        };
        self.count_search(result);
        Some(answer)
    }

    /// Caches what the OS answered.
    #[inline(never)]
    fn record_system_answer(
        &self,
        hostname: &str,
        qtype: DnsRecordType,
        now: Instant,
        res: Result<(IpList, u32), DnsError>,
    ) -> Answer {
        let (outcome, ttl) = match &res {
            Ok((ips, ttl)) => (CachedOutcome::Addresses(ips.clone()), *ttl),
            Err(DnsError::NoRecords) => (CachedOutcome::NoData, SYSTEM_NEGATIVE_TTL_SECS),
            Err(err) => return Err(*err),
        };

        let name = parse_query_name(hostname)?;
        self.cache.borrow_mut().put(&name, qtype, outcome, ttl, now);
        res.map(|(ips, _)| ips)
    }

    fn search_list(&self) -> Ref<'_, [InlineStr<MAX_DNS_TEXT_NAME_LEN>]> {
        let asks_system = self.asks_system();
        Ref::map(self.cfg.borrow(), |cfg| {
            let search = cfg.resolv.search.as_slice();
            if asks_system { [].as_slice() } else { search }
        })
    }

    fn search_candidate_count(&self, hostname: &str) -> usize {
        if hostname.ends_with('.') {
            1
        } else {
            1 + self.search_list().len()
        }
    }

    fn search_candidate_at(&self, hostname: &str, idx: usize) -> Option<DnsName> {
        let base = DnsName::parse(hostname).ok()?;
        let search = self.search_list();
        if hostname.ends_with('.') || search.is_empty() {
            return if idx == 0 { Some(base) } else { None };
        }

        let dot_count = hostname.bytes().filter(|&b| b == b'.').count();
        let try_as_is_first = dot_count >= usize::from(self.cfg.borrow().resolv.ndots);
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

    /// Queries `scratch.cname_current`, following aliases whose target the server left out. Leaves
    /// the addresses in `scratch.answer_ips`.
    fn query_name_with_cname_chase<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        req: &Request<'_, '_, '_, F>,
    ) -> impl Future<Output = Result<(), DnsError>> {
        async move {
            scratch.cname_visited.clear();
            let _ = scratch.cname_visited.try_push(scratch.cname_current);

            loop {
                let parsed = self.exchange_across_nameservers(scratch, req).await?;
                let Some(next_cname) = scratch.dangling_cname.take() else {
                    return self.conclude(scratch, &parsed, req);
                };

                // The list is full once `MAX_CNAME_DEPTH` aliases were followed.
                if scratch.cname_visited.as_slice().contains(&next_cname)
                    || scratch.cname_visited.try_push(next_cname).is_err()
                {
                    let err = DnsError::CnameLoop;
                    if let Some(first) = scratch.cname_visited.as_slice().first() {
                        self.record_failure(first, scratch.qtype, err, req);
                    }

                    return Err(err);
                }

                scratch.alias_ttl = scratch.alias_ttl.min(parsed.cname_ttl);
                scratch.cname_current = next_cname;

                let QueryScratch {
                    qtype,
                    cname_current,
                    answer_ips,
                    ..
                } = scratch;
                answer_ips.clear();
                let now = req.io.ctx.now();
                if let Some(res) = self.take_cached(cname_current, *qtype, now, true, answer_ips) {
                    return res.map(|_| ());
                }
            }
        }
    }

    /// Caches and reports a final answer.
    #[inline(never)]
    fn conclude<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &QueryScratch,
        parsed: &ParsedAnswer,
        req: &Request<'_, '_, '_, F>,
    ) -> Result<(), DnsError> {
        let (outcome, ttl, res) = if parsed.rcode == DnsRcode::NxDomain {
            let res = Err(DnsError::NxDomain);
            (CachedOutcome::NxDomain, parsed.neg_ttl, res)
        } else if scratch.answer_ips.is_empty() {
            let res = Err(DnsError::NoRecords);
            (CachedOutcome::NoData, parsed.neg_ttl, res)
        } else {
            let ips = scratch.answer_ips.clone();
            (CachedOutcome::Addresses(ips), Some(parsed.min_ttl), Ok(()))
        };

        // The new nameservers may know better.
        if !self.is_current(req) {
            return res;
        }

        // An answer that must not be cached still ends a run of failures.
        let ttl = ttl.unwrap_or(0);
        let now = req.io.ctx.now();
        let mut cache = self.cache.borrow_mut();
        // After a chase, the name first asked for has the same answer while its aliases last.
        if let Some(first) = scratch.cname_visited.as_slice().first()
            && *first != scratch.cname_current
        {
            let ttl = ttl.min(scratch.alias_ttl);
            cache.put(first, scratch.qtype, outcome.clone(), ttl, now);
        }

        cache.put(&scratch.cname_current, scratch.qtype, outcome, ttl, now);
        res
    }

    /// Caches that no nameserver could resolve `name`.
    #[inline(never)]
    fn record_failure<F: DnsSocketFactory + ?Sized>(
        &self,
        name: &DnsName,
        qtype: DnsRecordType,
        err: DnsError,
        req: &Request<'_, '_, '_, F>,
    ) {
        if self.is_current(req) {
            let mut cache = self.cache.borrow_mut();
            cache.put_failure(name, qtype, err, req.io.ctx.now());
        }
    }

    /// Asks each nameserver in turn, for as many rounds as configured, until one gives a usable
    /// answer. Stops early if the nameservers change.
    fn exchange_across_nameservers<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        req: &Request<'_, '_, '_, F>,
    ) -> impl Future<Output = Result<ParsedAnswer, DnsError>> {
        async move {
            let ns_count = self.cfg.borrow().resolv.nameservers.len();
            if ns_count == 0 {
                return Err(DnsError::NoNameservers);
            }

            let start_ns = if self.cfg.borrow().resolv.rotate {
                let cur = self.ns_cursor.get() % ns_count;
                self.ns_cursor.set(self.ns_cursor.get().wrapping_add(1));
                cur
            } else {
                0
            };

            scratch.backoff = self.new_backoff();
            let mut last_err = DnsError::Timeout;
            // One bit for each nameserver that had a full attempt, or that cannot be reached.
            let (mut failed, mut unreachable) = (0u32, 0u32);
            for turn in 0..self.max_turns() {
                if turn > 0 && turn.is_multiple_of(ns_count) {
                    let delay = scratch.backoff.next_delay(&mut **req.rng.borrow_mut());
                    let delay = req.within(delay.unwrap_or(Duration::ZERO));
                    if !delay.is_zero() {
                        let _ = req.io.ctx.sleep(delay).await;
                    }
                }

                if req.is_expired() || !self.is_current(req) {
                    break;
                }

                if turn > 0 {
                    self.stats.borrow_mut().retries += 1;
                }

                let place = (start_ns + turn) % ns_count;
                let Some(server) = self.nameserver_at(place) else {
                    continue;
                };
                scratch.exchange.server = server;
                scratch.exchange.edns_udp_size = self.edns_udp_size(req.io.pool);

                last_err = loop {
                    let mut need_tcp = self.is_tcp_only(req.io.pool);
                    let mut res = Err(DnsError::Timeout);
                    if !need_tcp {
                        self.start_exchange(scratch, req);
                        let timer = req.time_query(scratch.exchange.server, false);
                        match self.exchange_udp(scratch, req.io).await {
                            Ok(ExchangeOutcome::Parsed(parsed)) => res = Ok(parsed),
                            Ok(ExchangeOutcome::NeedsTcp) => {
                                self.stats.borrow_mut().tcp_fallbacks += 1;
                                need_tcp = true;
                            }
                            Err(err) => res = Err(err),
                        }
                        timer.end(if need_tcp { None } else { failure_of(res) });
                    }

                    if need_tcp {
                        self.start_exchange(scratch, req);
                        let timer = req.time_query(scratch.exchange.server, true);
                        res = self.exchange_tcp(scratch, req.io).await;
                        timer.end(failure_of(res));
                    }

                    match res {
                        // RFC 6891 §6.2.2 and §7: ask the same server again without EDNS.
                        Ok(parsed) if parsed.rejects_edns() && scratch.exchange.has_edns() => {
                            scratch.exchange.edns_udp_size = None;
                        }
                        Ok(parsed) => match parsed.failure() {
                            Some(err) => break err,
                            None => return Ok(parsed),
                        },
                        Err(err) => break err,
                    }
                };
                if last_err.is_unreachable() {
                    unreachable |= 1 << place;
                } else if last_err.is_server_fault() && !req.is_expired() {
                    failed |= 1 << place;
                }
            }

            if failed != 0 && (failed | unreachable).count_ones() as usize == ns_count {
                self.record_failure(&scratch.cname_current, scratch.qtype, last_err, req);
                // So does the alias that led to it.
                if let Some(first) = scratch.cname_visited.as_slice().first() {
                    self.record_failure(first, scratch.qtype, last_err, req);
                }
            }

            Err(last_err)
        }
    }

    fn nameserver_at(&self, place: usize) -> Option<SocketAddr> {
        let cfg = self.cfg.borrow();
        cfg.resolv.nameservers.as_slice().get(place).copied()
    }

    /// How often a query can be sent, counting every nameserver.
    fn max_turns(&self) -> usize {
        let resolv = &self.cfg.borrow().resolv;
        resolv.nameservers.len() * usize::from(resolv.attempts.max(1))
    }

    fn edns_udp_size(&self, pool: &IoPool<'_>) -> Option<u16> {
        let size = self.cfg.borrow().edns_udp_size?;
        Some(size.min(udp_room(pool)).max(CLASSIC_UDP_PAYLOAD_SIZE))
    }

    fn is_tcp_only(&self, pool: &IoPool<'_>) -> bool {
        // Servers may send this much unasked, so smaller buffers would cut replies short.
        self.cfg.borrow().resolv.use_vc || udp_room(pool) < CLASSIC_UDP_PAYLOAD_SIZE
    }

    fn new_backoff(&self) -> Backoff {
        let cfg = self.cfg.borrow();
        Backoff::new(BackoffConfig {
            initial: cfg.initial_backoff,
            max: cfg.max_backoff,
            factor_num: 2,
            factor_den: 1,
            max_attempts: None,
            jitter: JitterMode::Full,
        })
    }

    fn start_exchange<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        req: &Request<'_, '_, '_, F>,
    ) {
        let limit = req.within(self.cfg.borrow().per_attempt_timeout);
        scratch.exchange.deadline = req.io.ctx.deadline_in(limit);
        #[allow(clippy::cast_possible_truncation)]
        {
            scratch.exchange.txid = req.rng.borrow_mut().next_u32() as u16;
        }
    }

    fn exchange_udp<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        io: &DnsIo<'_, '_, F>,
    ) -> impl Future<Output = Result<ExchangeOutcome, DnsError>> {
        async move {
            self.stats.borrow_mut().udp_queries += 1;
            let sock = io.sockets.open_udp(scratch.exchange.server);
            let own = ExchangeSock::udp(io.ctx, sock.map_err(DnsError::Io)?);
            let mut buf = io.pool.acquire_one().ok_or(DnsError::PoolExhausted)?;
            scratch.encode_udp_query(&mut buf)?;
            let deadline = Some(scratch.exchange.deadline);
            let sent;
            (sent, buf) = io.ctx.send_connected(&own.sock, buf, deadline).await;
            let _ = sent.map_err(transport_error)?;

            // Drain spoofed/stale/corrupt datagrams until valid RFC 5452 response or deadline.
            for _ in 0..MAX_SPOOFED_DRAIN_PER_ATTEMPT {
                buf.clear();
                let received;
                (received, buf) = io.ctx.recv_from_peer(&own.sock, buf, deadline).await;
                let (n, peer) = received.map_err(transport_error)?;
                let payload = buf.as_slice().get(..n).unwrap_or(&[]);

                // RFC 5452: reject off-path responses from unexpected IP or port. Some may have arrived
                // while the socket was being connected.
                let server = scratch.exchange.server;
                let is_server = peer.port() == server.port()
                    && peer.ip().to_canonical() == server.ip().to_canonical();
                let msg = DnsMessage::parse(payload).ok();
                let Some(msg) = msg.filter(|msg| is_server && scratch.is_answered_by(msg)) else {
                    self.stats.borrow_mut().spoofed_or_corrupt_dropped += 1;
                    if let Some(tel) = self.tel.get() {
                        tel.counter(DNS_DROPPED_REPLIES, []).inc();
                    }

                    continue;
                };

                if msg.header().truncated {
                    return Ok(ExchangeOutcome::NeedsTcp);
                }

                return scratch.extract(&msg).map(ExchangeOutcome::Parsed);
            }

            Ok(ExchangeOutcome::NeedsTcp)
        }
    }

    fn exchange_tcp<F: DnsSocketFactory + ?Sized>(
        &self,
        scratch: &mut QueryScratch,
        io: &DnsIo<'_, '_, F>,
    ) -> impl Future<Output = Result<ParsedAnswer, DnsError>> {
        async move {
            let Exchange {
                server, deadline, ..
            } = scratch.exchange;
            let sock = io.sockets.open_tcp(server.version());
            let own = ExchangeSock::tcp(io.ctx, sock.map_err(DnsError::Io)?);
            io.ctx
                .connect(&own.sock, server, Some(deadline))
                .await
                .map_err(transport_error)?;

            let mut buf = io.pool.acquire_one().ok_or(DnsError::PoolExhausted)?;
            scratch.encode_tcp_query(&mut buf)?;
            let sent;
            (sent, buf) = send_all_on_conn(io.ctx, &own.sock, buf, Some(deadline), false).await;
            sent.map_err(|e| transport_error(e.err))?;

            buf.clear();
            let mut stream = StreamBuf::new(buf);

            // Read at least the 2-byte RFC 1035 §4.2.2 TCP frame length prefix.
            while stream.readable_len() < 2 {
                let received = io
                    .ctx
                    .recv_into_stream(&own.sock, &mut stream, Some(deadline))
                    .await;
                let n = received.map_err(transport_error)?;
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
                            return scratch.extract_tcp(frame);
                        }
                        Ok(None) => {
                            let received = io
                                .ctx
                                .recv_into_stream(&own.sock, &mut stream, Some(deadline))
                                .await;
                            let n = received.map_err(transport_error)?;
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
            let wait = with_deadline(io.ctx, Some(deadline), self.tcp_scratch.acquire());
            let mut tcp_buf = wait.await.map_err(|_| DnsError::PoolExhausted)?;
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

                let received = io
                    .ctx
                    .recv_into_stream(&own.sock, &mut stream, Some(deadline))
                    .await;
                let n = received.map_err(transport_error)?;
                if n == 0 {
                    return Err(DnsError::Wire(DnsWireError::Truncated));
                }
            }

            let payload = tcp_buf
                .as_slice()
                .get(..frame_len)
                .ok_or(DnsError::Wire(DnsWireError::Truncated))?;
            scratch.extract_tcp(payload)
        }
    }
}

/// Largest datagram that fits in one buffer. `recv_from_peer` keeps the sender's address there too.
fn udp_room(pool: &IoPool<'_>) -> u16 {
    let room = pool
        .buf_size()
        .saturating_sub(SockAddrStorage::SIZE as usize);
    u16::try_from(room).unwrap_or(u16::MAX)
}

/// Parses `hostname`, rejecting names that cannot be looked up.
fn parse_query_name(hostname: &str) -> Result<DnsName, DnsError> {
    let name = DnsName::parse(hostname).map_err(DnsError::InvalidName)?;
    if !name.is_query_domain() {
        return Err(DnsError::InvalidName(DnsWireError::InvalidNameChar));
    }

    Ok(name)
}

/// Why the nameserver that was asked is of no use.
fn failure_of(res: Result<ParsedAnswer, DnsError>) -> Option<DnsError> {
    match res {
        Ok(parsed) => parsed.failure(),
        Err(err) => Some(err),
    }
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

impl ParsedAnswer {
    const fn rejects_edns(&self) -> bool {
        self.ext_rcode == EDNS_RCODE_BADVERS
            || matches!(self.rcode, DnsRcode::FormErr | DnsRcode::NotImp)
    }

    /// Why another nameserver should be asked instead.
    fn failure(&self) -> Option<DnsError> {
        if self.ext_rcode >= 16 {
            let ext = u8::try_from(self.ext_rcode).unwrap_or(u8::MAX);
            return Some(DnsError::ServerFailure(DnsRcode::Other(ext)));
        }

        if !matches!(self.rcode, DnsRcode::NoError | DnsRcode::NxDomain) {
            return Some(DnsError::ServerFailure(self.rcode));
        }

        self.lame.then_some(DnsError::NoRecords)
    }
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
        rng: &mut SecureRng,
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
        rng: &mut SecureRng,
    ) -> Result<DnsResolver<'a>, AllocError> {
        DnsResolver::new_in(self, cfg, hosts_bytes, cache_cap, rng)
    }
}
