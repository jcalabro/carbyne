//! Unified `#![forbid(unsafe_code)]` async HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2c` prior-knowledge
//! and `Upgrade: h2c`) server running identically over `LinuxUring` (`ShardedRuntime`) and
//! `carbyne-sim` (`SimEngine`).
//!
//! Zero heap allocations in steady state: [`HttpServer`] reserves its shard-local scratch and
//! optional HTTP/2 session pool once at startup from an [`Arena`]. HTTP/1.x connections consume
//! zero protocol-state slots beyond their leased DMA [`IoBuf`]s, keeping connection futures
//! compact (`<= 1 KiB`) inside the runtime's medium inline task slabs.

use core::cell::{Cell, RefCell};
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

use carbyne_alloc::{Align, AllocError, Arena, Lease, Pool};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, InlineVec};
use carbyne_io::{
    Interest, IoBuf, IoPool, IoPoolConfig, IoPoolError, IoRole, RawIoHandle, ShutdownHow,
    StreamBuf, TcpConn, TcpListenerCap, socket_peer_addr,
};
use carbyne_net::{Authority, SocketAddr, Uri, normalize_path};
use carbyne_ops::{ShardTelemetry, SpanRecord, TraceContext};
use carbyne_rand::SecureRng;
use carbyne_runtime::sync::Semaphore;
use carbyne_runtime::{ArenaRuntimeExt, MEDIUM_TASK_BYTES, ShardCtx, TcpAccept};
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::{Clock, Deadline, Duration, Instant, UnixTimestamp, format_http_date};
use carbyne_tls::{
    ArenaTlsExt, HandshakeTimer, ServerConfig as TlsServerConfig, ServerName as TlsServerName,
    TlsConn, TlsHandshakeScratch, TlsPools, TlsRxScratch, TlsStream,
};

use crate::h1::{
    BodyFraming, ChunkStep, ChunkedDecoder, H1Error, H1ParseStatus, decode_http2_settings_header,
    encode_response_head, parse_request_head_into,
};
use crate::h2::{
    FrameHeader, H2Connection, H2ErrorCode, H2Event, H2RequestHeaders, H2Role, H2Span,
    H2StoredHeader, H2StoredName,
};
use crate::observe::{Exchange, ServerObserver};
use crate::router::MethodMask;
use crate::trace::{Received, STATE_BUF, caller};
use crate::transport::HttpTransport;
use crate::types::{
    DEFAULT_MAX_HEADERS, HeaderError, HeaderName, HeaderValue, Headers, HttpLimits, Method,
    StatusCode, Version, WellKnownHeader,
};
use crate::ws::{WsError, WsLimits, WsStream, validate_ws_upgrade_request};

/// Default shard-local synchronous response body scratch size (`16 KiB`).
const DEFAULT_RESP_SCRATCH_BYTES: usize = 16_384;

/// Cached 29-byte RFC 9110 IMF-fixdate header updated at most once per second.
#[derive(Debug, Clone, Copy)]
pub struct DateCache {
    last_mono_sec: u64,
    last_unix_sec: i64,
    formatted: [u8; 29],
    valid: bool,
}

impl Default for DateCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DateCache {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            last_mono_sec: u64::MAX,
            last_unix_sec: i64::MIN,
            formatted: [0u8; 29],
            valid: false,
        }
    }

    /// Returns the cached 29-byte IMF-fixdate for `now`, formatting only when the Unix second ticks.
    #[inline]
    pub fn get(&mut self, now: UnixTimestamp) -> Option<&[u8; 29]> {
        let sec = now.secs();
        if !self.valid || self.last_unix_sec != sec {
            let fmt = format_http_date(now)?;
            self.formatted = fmt;
            self.last_unix_sec = sec;
            self.valid = true;
        }

        Some(&self.formatted)
    }

    /// Returns the cached 29-byte IMF-fixdate keyed by monotonic second `mono_now`, avoiding
    /// per-request `CLOCK_REALTIME` vDSO calls on the hot path.
    #[inline]
    pub fn get_for_instant<C: Clock + ?Sized>(
        &mut self,
        mono_now: Instant,
        clock: &C,
    ) -> Option<[u8; 29]> {
        let mono_sec = mono_now.as_nanos() / 1_000_000_000;
        if self.valid && self.last_mono_sec == mono_sec {
            return Some(self.formatted);
        }

        let unix_now = clock.unix_now();
        let unix_sec = unix_now.secs();
        if !self.valid || self.last_unix_sec != unix_sec {
            let fmt = format_http_date(unix_now)?;
            self.formatted = fmt;
            self.last_unix_sec = unix_sec;
            self.valid = true;
        }

        self.last_mono_sec = mono_sec;
        Some(self.formatted)
    }
}

/// Server timeouts, protocol limits, and connection lifecycle settings.
#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    pub limits: HttpLimits,

    /// Deadline for reading a complete request head (Slowloris defense -> `408 Request Timeout`).
    pub header_read_timeout: Duration,

    /// Idle keep-alive timeout between requests on persistent connections.
    pub idle_keepalive_timeout: Duration,

    /// Deadline for flushing a response buffer.
    pub write_timeout: Duration,

    /// Maximum requests served per HTTP/1.1 connection (`0` = unlimited).
    pub max_requests_per_conn: u32,

    /// Automatically emit RFC 9110 `date:` response header from explicit [`Clock`].
    pub emit_date_header: bool,

    /// Maximum buffered response body bytes in [`ResponseBuilder`] (`16 KiB` default).
    pub max_response_body_bytes: usize,

    /// Idle connections keep their read and write buffers only while at least this share of
    /// the I/O pool is free; below it they give both back and wait for readability instead.
    ///
    /// `0` always keeps them (one fewer operation per request, two buffers per connection).
    /// `101` or more never keeps them (buffers scale with requests in progress).
    pub idle_hold_min_free_pct: u8,

    /// Idle connections also give their buffers back while more than this many admissions
    /// wait on their shard. A request arriving then waits its turn long enough for anything
    /// the connection held to leave the cache, so holding buys nothing and costs a buffer.
    ///
    /// `u32::MAX` never gives them back for this reason.
    pub idle_hold_max_backlog: u32,

    /// How long a request in progress waits for an I/O buffer when the pool is empty before
    /// its connection is dropped. Zero drops at once.
    pub buf_wait_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self::STANDARD
    }
}

impl ServerConfig {
    pub const STANDARD: Self = Self {
        limits: HttpLimits::STANDARD,
        header_read_timeout: Duration::from_nanos(10_000_000_000),
        idle_keepalive_timeout: Duration::from_nanos(60_000_000_000),
        write_timeout: Duration::from_nanos(10_000_000_000),
        max_requests_per_conn: 0,
        emit_date_header: true,
        max_response_body_bytes: DEFAULT_RESP_SCRATCH_BYTES,
        idle_hold_min_free_pct: 50,
        idle_hold_max_backlog: 384,
        buf_wait_timeout: Duration::from_nanos(1_000_000_000),
    };
}

/// Unified HTTP request view passed to application handlers across HTTP/1.0, HTTP/1.1, and HTTP/2.
#[derive(Debug)]
pub struct Request<'a> {
    pub version: Version,
    pub method: Method<'a>,
    pub scheme: Option<&'a str>,
    pub authority: Option<&'a str>,
    pub target: Uri<'a>,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a Headers<'a, DEFAULT_MAX_HEADERS>,
    pub body: &'a [u8],
    pub(crate) peer_handle: RawIoHandle,
    pub(crate) trace: TraceContext<'a>,
    pub(crate) span: Option<&'a SpanRecord<'a>>,
}

impl<'a> Request<'a> {
    /// Returns the request authority (`:authority` on HTTP/2, or `Host` / target authority on HTTP/1.x).
    #[must_use]
    #[inline]
    pub fn host(&self) -> Option<&'a str> {
        self.authority.or_else(|| {
            self.headers
                .get_known(WellKnownHeader::Host)
                .and_then(HeaderValue::as_str)
        })
    }

    /// Queries the connected remote TCP [`SocketAddr`] on demand (`None` on virtual simulation sockets).
    #[must_use]
    #[inline]
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        handle_peer_addr(self.peer_handle)
    }

    /// This request's place in its trace. Pass it to [`crate::ClientRequest::parent`] for every
    /// request made because of this one.
    ///
    /// On a server that does not trace, that is the caller's place.
    #[must_use]
    #[inline]
    pub const fn trace(&self) -> &TraceContext<'a> {
        &self.trace
    }

    /// This request's span, to add attributes to. `None` if the request is not recorded.
    #[must_use]
    #[inline]
    pub const fn span(&self) -> Option<&'a SpanRecord<'a>> {
        self.span
    }
}

/// Zero-heap response builder passed to application handlers.
#[derive(Debug)]
pub struct ResponseBuilder<'a> {
    status: StatusCode,
    headers: Headers<'a, 32>,
    body: ByteBuf<'a>,
    static_body: Option<&'a [u8]>,
    allow_mask: Option<MethodMask>,
    route: &'static str,
}

impl<'a> ResponseBuilder<'a> {
    /// Creates a new `200 OK` response builder backed by caller-provided uninitialized scratch.
    #[must_use]
    #[inline]
    pub const fn new(body_backing: &'a mut [MaybeUninit<u8>]) -> Self {
        Self {
            status: StatusCode::OK,
            headers: Headers::new(),
            body: ByteBuf::from_uninit_slice(body_backing),
            static_body: None,
            allow_mask: None,
            route: "",
        }
    }

    #[inline]
    pub const fn set_status(&mut self, status: StatusCode) {
        self.status = status;
    }

    #[must_use]
    #[inline]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Names the route that serves this request, such as `/users/:id`. An observed server
    /// reports it as `http.route`. [`crate::RadixRouter::dispatch`] sets it for you.
    #[inline]
    pub const fn set_route(&mut self, pattern: &'static str) {
        self.route = pattern;
    }

    /// Appends a validated `(name, value)` response header.
    /// Rejects transport-managed framing/hop-by-hop headers (`HeaderError::ServerManaged`).
    #[inline]
    pub fn header(&mut self, name: &'a str, value: &'a str) -> Result<(), HeaderError> {
        let hn = HeaderName::parse(name.as_bytes())?;
        if hn
            .as_known()
            .is_some_and(WellKnownHeader::is_transport_managed)
        {
            return Err(HeaderError::ServerManaged);
        }

        let hv = HeaderValue::from_str_checked(value)?;
        self.headers.push(hn, hv)?;
        Ok(())
    }

    /// Appends a well-known response header.
    /// Rejects transport-managed framing/hop-by-hop headers (`HeaderError::ServerManaged`).
    #[inline]
    pub fn header_known(
        &mut self,
        name: WellKnownHeader,
        value: &'a str,
    ) -> Result<(), HeaderError> {
        if name.is_transport_managed() {
            return Err(HeaderError::ServerManaged);
        }

        self.headers.append_known(name, value)
    }

    /// Sets (replaces or appends) a well-known response header.
    /// Rejects transport-managed framing/hop-by-hop headers (`HeaderError::ServerManaged`).
    #[inline]
    pub fn set_header_known(
        &mut self,
        name: WellKnownHeader,
        value: &'a str,
    ) -> Result<(), HeaderError> {
        if name.is_transport_managed() {
            return Err(HeaderError::ServerManaged);
        }

        self.headers.set_known(name, value)
    }

    /// Mutable access to the body [`ByteBuf`] for streaming writers (e.g. `JsonWriter`, `SseEvent`).
    #[inline]
    pub const fn body_buf(&mut self) -> &mut ByteBuf<'a> {
        self.static_body = None;
        &mut self.body
    }

    /// Sets status and writes a `text/plain; charset=utf-8` body (zero-copy for static strings).
    #[inline]
    pub fn text(&mut self, status: StatusCode, text: &'a str) {
        self.status = status;
        let _ = self
            .headers
            .set_known(WellKnownHeader::ContentType, "text/plain; charset=utf-8");
        self.body.clear();
        self.static_body = Some(text.as_bytes());
    }

    /// Sets status and writes an `application/json` body (zero-copy for static bytes).
    #[inline]
    pub fn json_bytes(&mut self, status: StatusCode, json: &'a [u8]) {
        self.status = status;
        let _ = self
            .headers
            .set_known(WellKnownHeader::ContentType, "application/json");
        self.body.clear();
        self.static_body = Some(json);
    }

    /// Sets status with an empty body.
    #[inline]
    pub fn empty(&mut self, status: StatusCode) {
        self.status = status;
        self.body.clear();
        self.static_body = Some(&[]);
    }

    /// Sets `405 Method Not Allowed` with an RFC 9110 `Allow` header built from `allowed`.
    #[inline]
    pub fn method_not_allowed(&mut self, allowed: MethodMask) {
        self.status = StatusCode::METHOD_NOT_ALLOWED;
        self.allow_mask = Some(allowed);
        self.body.clear();
        self.static_body = Some(&[]);
    }

    /// Writes `bytes` into the response body buffer.
    #[inline]
    pub fn write_body(&mut self, bytes: &[u8]) -> Result<(), CapError> {
        self.static_body = None;
        let _ = self.body.put_slice(bytes)?;
        Ok(())
    }

    #[must_use]
    #[inline]
    pub fn body_bytes(&self) -> &[u8] {
        self.static_body.unwrap_or_else(|| self.body.as_bytes())
    }

    #[must_use]
    #[inline]
    pub const fn headers(&self) -> &Headers<'a, 32> {
        &self.headers
    }
}

/// Statistics returned when a connection finishes cleanly or terminates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnStats {
    pub requests_served: u64,
    pub upgraded_to_h2: bool,
    pub protocol_errors: u32,
}

/// Pending HTTP/2 request awaiting remaining `DATA` frames before handler dispatch.
///
/// Header strings live at `buf[..body_start]` and accumulated `DATA` payload at `buf[body_start..]`,
/// so each slot holds only a leased [`IoBuf`] + compact spans (zero 4 KiB inline body arrays).
struct PendingH2Req<'a> {
    stream_id: u32,
    method: H2Span,
    scheme: H2Span,
    authority: H2Span,
    path: H2Span,
    headers: InlineVec<H2StoredHeader, DEFAULT_MAX_HEADERS>,
    body_start: usize,
    buf: IoBuf<'a>,
    ex: Exchange<'a>,
}

/// Pending HTTP/2 response body awaiting peer flow-control window or output buffer space.
struct PendingH2Resp<'a> {
    stream_id: u32,
    sent: usize,
    body: IoBuf<'a>,
    ex: Exchange<'a>,
}

/// Queue length for I/O buffers when the caller does not choose one.
const DEFAULT_BUF_WAITERS: u32 = 1024;

/// Pool capacities for one shard's [`HttpServer`].
///
/// Every capacity is the caller's choice and is used as given. Size them from measured peaks
/// (the `mem-ledger` feature reports peak and failed acquires per pool) and expected load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServerPools {
    /// Concurrent HTTP/2 connections (`0` reserves no HTTP/2 memory).
    pub h2_sessions: u32,

    /// Concurrent TLS connections (`0` reserves no TLS memory).
    pub tls_sessions: u32,

    /// Concurrent TLS handshakes. A slot is held only until its handshake completes, so this
    /// can be far smaller than `tls_sessions`.
    pub tls_handshakes: u32,

    /// TLS receive scratch slots, held only while a connection reassembles a record.
    pub tls_rx_scratch: u32,

    /// Large buffers, leased only while a request body or a response does not fit in one I/O
    /// buffer (`0` carves none, which caps both at the I/O buffer size).
    pub large_bufs: u16,

    /// Size of each large buffer, rounded up to 4 KiB. A buffered request body can be at most
    /// this long whatever `HttpLimits::max_body_bytes` says.
    pub large_buf_bytes: u32,

    /// Connections that may queue for I/O buffers at once; one more is dropped instead.
    pub buf_waiters: u32,
}

impl ServerPools {
    /// Cleartext server with room for `h2_sessions` HTTP/2 connections.
    #[must_use]
    pub const fn cleartext(h2_sessions: u32) -> Self {
        Self {
            h2_sessions,
            tls_sessions: 0,
            tls_handshakes: 0,
            tls_rx_scratch: 0,
            large_bufs: 0,
            large_buf_bytes: 0,
            buf_waiters: DEFAULT_BUF_WAITERS,
        }
    }

    /// Worst-case starting point for `max_conns` concurrent connections: every connection may
    /// speak HTTP/2 and, with `tls`, hold a session, a handshake, and receive scratch at once.
    /// Trim the fields once a ledger shows the real peaks.
    #[must_use]
    pub const fn for_connections(max_conns: u32, tls: bool) -> Self {
        let tls_slots = if tls { max_conns } else { 0 };
        Self {
            h2_sessions: max_conns,
            tls_sessions: tls_slots,
            tls_handshakes: tls_slots,
            tls_rx_scratch: tls_slots,
            large_bufs: 0,
            large_buf_bytes: 0,
            buf_waiters: max_conns,
        }
    }

    /// Adds `count` large buffers of `bytes` each for bodies bigger than one I/O buffer.
    #[must_use]
    pub const fn with_large_bufs(mut self, count: u16, bytes: u32) -> Self {
        self.large_bufs = count;
        self.large_buf_bytes = bytes;
        self
    }

    const fn large_pool_config(&self) -> Option<IoPoolConfig> {
        if self.large_bufs == 0 || self.large_buf_bytes == 0 {
            return None;
        }

        let bytes = self.large_buf_bytes.saturating_add(4095) & !4095;
        Some(IoPoolConfig::page_4k(self.large_bufs, bytes))
    }

    /// Upper bound on the arena bytes [`HttpServer::new_with_pools_in`] carves for these pools
    /// and `cfg`, for budgeting a shard arena.
    #[must_use]
    pub const fn arena_bytes(&self, cfg: &ServerConfig) -> usize {
        let scratch = if cfg.max_response_body_bytes > 512 {
            cfg.max_response_body_bytes
        } else {
            512
        };

        let mut total = scratch
            .saturating_add(pool_bytes::<H2Session<'_>>(self.h2_sessions))
            .saturating_add(Semaphore::arena_bytes(self.buf_waiters));
        if self.tls_sessions > 0 {
            total = total
                .saturating_add(pool_bytes::<TlsConn>(self.tls_sessions))
                .saturating_add(pool_bytes::<TlsHandshakeScratch>(self.tls_handshakes))
                .saturating_add(pool_bytes::<TlsRxScratch>(self.tls_rx_scratch))
                .saturating_add(Semaphore::arena_bytes(self.tls_sessions));
        }

        if let Some(large) = self.large_pool_config() {
            total = total
                .saturating_add(large.arena_bytes())
                .saturating_add(size_of::<IoPool<'_>>() + align_of::<IoPool<'_>>());
        }

        total
    }
}

/// Worst-case bytes of one cache-line-aligned `Pool<T>`: slots, free stack, and lead padding.
const fn pool_bytes<T>(capacity: u32) -> usize {
    if capacity == 0 {
        return 0;
    }

    let line = Align::CACHE_LINE.as_usize();
    let align = if align_of::<T>() > line {
        align_of::<T>()
    } else {
        line
    };
    let stride = size_of::<T>().saturating_add(align - 1) & !(align - 1);
    (capacity as usize)
        .saturating_mul(stride.saturating_add(size_of::<usize>()))
        .saturating_add(align)
        .saturating_add(size_of::<usize>())
}

/// The I/O pool plus the optional pool of large buffers for what does not fit in an I/O buffer.
#[derive(Clone, Copy)]
struct BufPools<'a> {
    io: &'a IoPool<'a>,
    large: Option<&'a IoPool<'a>>,
}

impl<'a> BufPools<'a> {
    /// Largest contiguous buffer either pool can lease.
    fn max_buf_bytes(&self) -> usize {
        self.io
            .buf_size()
            .max(self.large.map_or(0, IoPool::buf_size))
    }

    /// Leases the smallest buffer that holds `need` bytes.
    fn acquire(&self, need: usize) -> Option<IoBuf<'a>> {
        if need <= self.io.buf_size() {
            return self.io.acquire_one();
        }

        self.large
            .filter(|pool| need <= pool.buf_size())
            .and_then(IoPool::acquire_one)
    }

    /// Moves `buf`'s bytes into a large buffer; `false` if none is bigger or the pool is empty.
    fn grow(&self, buf: &mut IoBuf<'a>) -> bool {
        let Some(mut big) = self
            .large
            .filter(|pool| pool.buf_size() > buf.capacity())
            .and_then(IoPool::acquire_one)
        else {
            return false;
        };

        if big.put_slice(buf.as_slice()).is_err() {
            return false;
        }

        *buf = big;
        true
    }
}

/// Per-HTTP/2-connection state leased from [`HttpServer`]'s optional `h2_pool` only when a
/// connection actually speaks HTTP/2 (`h2c` prior knowledge or `Upgrade: h2c`).
struct H2Session<'a> {
    conn: H2Connection,
    pending_reqs: InlineVec<PendingH2Req<'a>, 4>,
    pending_resps: InlineVec<PendingH2Resp<'a>, 4>,
    /// Observed requests whose response is complete but still in the write buffer.
    unsent: InlineVec<Exchange<'a>, 64>,
}

impl H2Session<'_> {
    fn new(limits: HttpLimits) -> Self {
        Self {
            conn: H2Connection::new(H2Role::Server, limits),
            pending_reqs: InlineVec::new(),
            pending_resps: InlineVec::new(),
            unsent: InlineVec::new(),
        }
    }
}

impl<'a> H2Session<'a> {
    /// The server is done with a stream, whose request is recorded once the write buffer is
    /// flushed. `whole` is false if the client did not get a complete response.
    #[inline]
    fn end_stream(&mut self, mut ex: Exchange<'a>, whole: bool) {
        if ex.is_active() {
            if !whole {
                ex.fail();
            }

            let _ = self.unsent.try_push(ex);
        }
    }
}

/// Shard-local HTTP/1.0 + HTTP/1.1 + HTTP/2 (`h2c`) server runtime.
///
/// Pre-allocates its synchronous response scratch and optional HTTP/2 session pool once from
/// an [`Arena`]. Shared across all connections on a single shard with zero locks and zero `unsafe`.
pub struct HttpServer<'a> {
    cfg: ServerConfig,
    io_pool: &'a IoPool<'a>,
    h2_pool: Option<Pool<'a, H2Session<'a>>>,
    tls_pools: Option<TlsPools<'a>>,
    date_cache: Cell<DateCache>,
    resp_scratch: RefCell<&'a mut [MaybeUninit<u8>]>,
    active_conns: Cell<u32>,
    refused_conns: Cell<u64>,
    observer: ServerObserver<'a>,
    /// Free-buffer count below which idle connections park without buffers.
    idle_reserve: usize,
    bufs: BufPools<'a>,
    /// Turnstile for requests that find too few free buffers: they take their set one at a
    /// time in arrival order, so a request that needs several is not starved by others.
    buf_gate: Semaphore<'a>,
    /// One permit per TLS handshake slot; connections queue here for their turn.
    hs_gate: Option<Semaphore<'a>>,
}

impl core::fmt::Debug for HttpServer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpServer")
            .field("active_conns", &self.active_conns.get())
            .field("h2_in_use", &self.active_h2_connections())
            .field("h2_capacity", &self.h2_capacity())
            .finish_non_exhaustive()
    }
}

/// Fails the build if `task` outgrows the runtime's 1 KiB task slots. Servers size that slab
/// for their connection count, so a larger task would compete for the few 4 KiB slots instead.
const fn fits_medium_slot<T>(task: T) -> T {
    const {
        assert!(size_of::<T>() <= MEDIUM_TASK_BYTES);
    }

    task
}

/// Counts a connection as open while it lives.
struct ActiveConnGuard<'s, 'a> {
    server: &'s HttpServer<'a>,
}

impl Drop for ActiveConnGuard<'_, '_> {
    #[inline]
    fn drop(&mut self) {
        let open = &self.server.active_conns;
        open.set(open.get().saturating_sub(1));
        self.server.observer.connection_closed();
    }
}

impl<'a> HttpServer<'a> {
    /// Carves a shard-local `HttpServer` from `arena`.
    ///
    /// Pass `max_h2_conns = 0` for HTTP/1.x-only servers (zero HTTP/2 memory reserved), or the
    /// maximum number of concurrent HTTP/2 connections to support on this shard.
    pub fn new_in(
        arena: &mut Arena<'a>,
        io_pool: &'a IoPool<'a>,
        cfg: ServerConfig,
        max_h2_conns: u32,
    ) -> Result<Self, AllocError> {
        Self::build_in(arena, io_pool, cfg, max_h2_conns, DEFAULT_BUF_WAITERS)
    }

    fn build_in(
        arena: &mut Arena<'a>,
        io_pool: &'a IoPool<'a>,
        cfg: ServerConfig,
        max_h2_conns: u32,
        buf_waiters: u32,
    ) -> Result<Self, AllocError> {
        let scratch_len = cfg.max_response_body_bytes.max(512);
        arena.section("http.resp_scratch");
        let resp_scratch = arena.alloc_uninit::<u8>(scratch_len)?;
        arena.section("http.h2_sessions");
        let h2_pool = if max_h2_conns > 0 {
            Some(
                arena
                    .carve_pool_aligned::<H2Session<'a>>(max_h2_conns, Align::CACHE_LINE)?
                    .tagged("h2_sessions"),
            )
        } else {
            None
        };

        arena.section("http.queues");
        let buf_gate = arena.carve_semaphore(1, buf_waiters)?;

        Ok(Self {
            cfg,
            io_pool,
            h2_pool,
            tls_pools: None,
            date_cache: Cell::new(DateCache::new()),
            resp_scratch: RefCell::new(resp_scratch),
            active_conns: Cell::new(0),
            refused_conns: Cell::new(0),
            observer: ServerObserver::default(),
            idle_reserve: io_pool
                .capacity()
                .saturating_mul(usize::from(cfg.idle_hold_min_free_pct))
                .div_ceil(100),
            bufs: BufPools {
                io: io_pool,
                large: None,
            },
            buf_gate,
            hs_gate: None,
        })
    }

    /// Carves a shard-local `HttpServer` with exactly the pool capacities in `pools`.
    ///
    /// With `pools.tls_sessions > 0` the handshake and receive-scratch pools hold at least one
    /// slot each, since TLS cannot run without them.
    pub fn new_with_pools_in(
        arena: &mut Arena<'a>,
        io_pool: &'a IoPool<'a>,
        cfg: ServerConfig,
        pools: ServerPools,
    ) -> Result<Self, AllocError> {
        let mut srv = Self::build_in(arena, io_pool, cfg, pools.h2_sessions, pools.buf_waiters)?;
        if pools.tls_sessions > 0 {
            arena.section("http.tls_pools");
            srv.tls_pools = Some(arena.carve_tls_pools(
                pools.tls_sessions,
                pools.tls_handshakes.max(1),
                pools.tls_rx_scratch.max(1),
            )?);
            // Every connection that can wait already holds a session.
            srv.hs_gate =
                Some(arena.carve_semaphore(pools.tls_handshakes.max(1), pools.tls_sessions)?);
        }

        if let Some(large_cfg) = pools.large_pool_config() {
            arena.section("http.large_bufs");
            let pool =
                IoPool::new_tagged_in(arena, large_cfg, "large_bufs").map_err(|err| match err {
                    IoPoolError::Alloc(alloc_err) => alloc_err,
                    _ => AllocError::LayoutOverflow,
                })?;
            srv.bufs.large = Some(arena.alloc_val(pool)?);
        }

        Ok(srv)
    }

    #[must_use]
    #[inline]
    pub const fn tls_pools(&self) -> Option<&TlsPools<'a>> {
        self.tls_pools.as_ref()
    }

    #[must_use]
    #[inline]
    pub const fn config(&self) -> &ServerConfig {
        &self.cfg
    }

    #[must_use]
    #[inline]
    pub const fn io_pool(&self) -> &'a IoPool<'a> {
        self.io_pool
    }

    #[must_use]
    #[inline]
    pub const fn active_connections(&self) -> u32 {
        self.active_conns.get()
    }

    /// Reports this server's requests, connections, and TLS handshakes as the metrics of
    /// [`carbyne_ops::semconv`], and requests as spans if the shard traces. Call it before
    /// serving; a second call does nothing.
    ///
    /// A request's time runs from its first byte until the kernel has taken its whole response,
    /// in steps of one reactor tick.
    #[inline]
    pub fn observe(&self, tel: ShardTelemetry<'a>) {
        self.observer.set(tel);
    }

    #[inline]
    fn open_connection(&self) -> ActiveConnGuard<'_, 'a> {
        self.active_conns
            .set(self.active_conns.get().saturating_add(1));
        self.observer.connection_opened();
        ActiveConnGuard { server: self }
    }

    /// Connections a listener closed because the shard had no task slot left for them.
    #[must_use]
    #[inline]
    pub const fn refused_connections(&self) -> u64 {
        self.refused_conns.get()
    }

    #[must_use]
    #[inline]
    pub fn active_h2_connections(&self) -> usize {
        self.h2_pool.as_ref().map_or(0, Pool::in_use)
    }

    #[must_use]
    #[inline]
    pub fn h2_capacity(&self) -> usize {
        self.h2_pool.as_ref().map_or(0, Pool::capacity)
    }

    #[inline]
    fn cached_date<C: Clock + ?Sized>(&self, mono_now: Instant, clock: &C) -> Option<[u8; 29]> {
        if !self.cfg.emit_date_header {
            return None;
        }

        let mut cache = self.date_cache.get();
        let out = cache.get_for_instant(mono_now, clock);
        self.date_cache.set(cache);
        out
    }

    /// Accepts and serves connections on `listener` until `shutdown` becomes `true` (if provided)
    /// or `max_conns` connections have been accepted (if provided).
    ///
    /// Handles transient `accept` errors, `EMFILE` backoff, spawn-failure FD cleanup, and
    /// graceful drain of active connections before returning.
    ///
    /// Every connection borrows `handler`, so what it captures does not add to a connection's
    /// memory. Carve a capturing handler from the shard arena with `alloc_val`.
    pub async fn serve_listener<C, F>(
        &'a self,
        ctx: ShardCtx<'a>,
        listener: &TcpListenerCap,
        clock: &'a C,
        shutdown: Option<&AtomicBool>,
        max_conns: Option<u64>,
        handler: &'a F,
    ) where
        C: Clock + ?Sized,
        F: Fn(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let mut accepted = 0u64;
        let mut incoming = ctx.accept_stream(listener);
        while max_conns.is_none_or(|limit| accepted < limit)
            && let Some(conn) = next_conn(ctx, &mut incoming, shutdown).await
        {
            accepted += 1;
            let raw_handle = conn.raw_handle();
            let task = async move {
                let mut h = handler;
                let _ = self.serve_connection(ctx, conn, clock, &mut h).await;
            };

            if ctx.spawn(fits_medium_slot(task)).is_err() {
                self.refuse(ctx, raw_handle).await;
            }
        }

        if shutdown.is_some() {
            self.drain_connections(ctx).await;
        }
    }

    /// Closes a connection that the shard has no task slot for.
    async fn refuse(&self, ctx: ShardCtx<'a>, conn: RawIoHandle) {
        self.refused_conns.set(self.refused_conns.get() + 1);
        self.observer.connection_refused();
        let _ = ctx.close_raw(conn, None).await;
    }

    /// Gives open connections a second to finish.
    async fn drain_connections(&self, ctx: ShardCtx<'a>) {
        for _ in 0..40 {
            if self.active_connections() == 0 {
                break;
            }

            let _ = ctx.sleep(Duration::from_nanos(25_000_000)).await;
        }
    }

    /// Serves a single accepted [`TcpConn`] through its full lifetime across HTTP/1.0, HTTP/1.1,
    /// HTTP/2 prior-knowledge (`h2c`), and HTTP/1.1 `Upgrade: h2c`.
    #[allow(clippy::too_many_lines)]
    pub async fn serve_connection<C, F>(
        &self,
        ctx: ShardCtx<'a>,
        conn: TcpConn,
        clock: &C,
        handler: &mut F,
    ) -> ConnStats
    where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let _active_guard = self.open_connection();

        let mut stats = ConnStats::default();
        let mut tx = TxSlot::new(self.io_pool);
        let mut stream = StreamBuf::empty();
        let mut ex;

        'conn: loop {
            ex = Exchange::new(ctx.now());
            let mut is_first_bytes = stream.is_empty();
            let mut read_deadline = Deadline::after(
                ctx.now(),
                if stats.requests_served == 0 {
                    self.cfg.header_read_timeout
                } else {
                    self.cfg.idle_keepalive_timeout
                },
            );

            // 1. Wait until a complete HTTP/1.x head, HTTP/2 preface, or parse error arrives.
            let step = loop {
                if !stream.is_empty() {
                    self.await_bufs(ctx, tx.missing()).await;
                    let act = self.try_step_h1_head(
                        &stream,
                        &mut tx,
                        None,
                        conn.raw_handle(),
                        ctx.now(),
                        clock,
                        stats.requests_served,
                        &mut ex,
                        handler,
                    );

                    if let Some(action) = act {
                        break action;
                    }
                }

                let role = match self
                    .ready_read_buf(
                        ctx,
                        conn.raw_handle(),
                        &mut stream,
                        &mut tx,
                        true,
                        true,
                        false,
                        read_deadline,
                    )
                    .await
                {
                    ReadBuf::Ready(role) => role,
                    ReadBuf::TimedOut | ReadBuf::Exhausted => break H1HeadAction::Close,
                };

                match ctx
                    .recv_into_stream_as(&conn, &mut stream, role, read_deadline)
                    .await
                {
                    Ok(0) => break H1HeadAction::Close,
                    Ok(_) => {
                        if is_first_bytes {
                            is_first_bytes = false;
                            ex = Exchange::new(ctx.now());
                            read_deadline =
                                Deadline::after(ctx.now(), self.cfg.header_read_timeout);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::OutOfMemory => {
                        break H1HeadAction::Error(H1Error::HeadersTooLarge);
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Canceled) => {
                        if !is_first_bytes {
                            self.send_simple_error(
                                ctx,
                                &conn,
                                &mut tx,
                                &mut ex,
                                Version::Http11,
                                StatusCode::REQUEST_TIMEOUT,
                            )
                            .await;
                        }

                        break H1HeadAction::Close;
                    }
                    Err(_) => break H1HeadAction::Close,
                }
            };

            match step {
                H1HeadAction::Close => break 'conn,
                H1HeadAction::H2PriorKnowledge => {
                    let Some(pool) = &self.h2_pool else {
                        break 'conn;
                    };

                    let Some(mut session) =
                        pool.acquire_one_with(|| H2Session::new(self.cfg.limits))
                    else {
                        break 'conn;
                    };

                    stats.upgraded_to_h2 = true;
                    self.serve_h2_loop(
                        ctx,
                        &conn,
                        &mut stream,
                        &mut tx,
                        clock,
                        &mut session,
                        true,
                        &mut stats,
                        handler,
                    )
                    .await;
                    self.abort_streams(&mut session, ctx.now());
                    break 'conn;
                }
                H1HeadAction::Error(err) => {
                    stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                    self.send_simple_error(
                        ctx,
                        &conn,
                        &mut tx,
                        &mut ex,
                        Version::Http11,
                        err.status_code(),
                    )
                    .await;
                    break 'conn;
                }
                H1HeadAction::StatusClose(err_code) => {
                    stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                    self.send_simple_error(ctx, &conn, &mut tx, &mut ex, Version::Http11, err_code)
                        .await;
                    break 'conn;
                }
                H1HeadAction::UpgradeH2c {
                    head_len,
                    mut session,
                } => {
                    stream.consume(head_len);
                    let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                    if !tx.flush_current(ctx, &conn, wdl).await {
                        self.abort_streams(&mut session, ctx.now());
                        break 'conn;
                    }

                    self.end_unsent(&mut session, ctx.now());
                    stats.requests_served += 1;
                    stats.upgraded_to_h2 = true;
                    self.serve_h2_loop(
                        ctx,
                        &conn,
                        &mut stream,
                        &mut tx,
                        clock,
                        &mut session,
                        false,
                        &mut stats,
                        handler,
                    )
                    .await;
                    self.abort_streams(&mut session, ctx.now());
                    break 'conn;
                }
                H1HeadAction::SendDirect {
                    consume_len,
                    expect_continue,
                    keep_alive,
                    overflow,
                } => {
                    stream.consume(consume_len);
                    let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                    if expect_continue {
                        // Send `100 Continue` using a temporary buffer if needed, or before response.
                        // (Note: expect_continue on bodyless requests is rare; handle cleanly.)
                        if !tx
                            .send_prefix_then_current(
                                ctx,
                                &conn,
                                b"HTTP/1.1 100 Continue\r\n\r\n",
                                self.io_pool,
                                wdl,
                            )
                            .await
                        {
                            break 'conn;
                        }
                    } else if !tx.flush_current(ctx, &conn, wdl).await {
                        break 'conn;
                    }

                    if let Some(extra) = overflow
                        && !tx.send_owned(ctx, &conn, extra, wdl).await
                    {
                        break 'conn;
                    }

                    self.observer.end(&mut ex, ctx.now(), true);
                    stats.requests_served += 1;
                    if !keep_alive {
                        break 'conn;
                    }
                }
                H1HeadAction::ReadBody {
                    head_len,
                    version,
                    is_head_req,
                    framing,
                    keep_alive,
                    expect_continue,
                } => {
                    if let BodyFraming::ContentLength(total) = framing
                        && (total > self.cfg.limits.max_body_bytes
                            || total > (self.bufs.max_buf_bytes() as u64))
                    {
                        stream.consume(head_len);
                        stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                        self.send_simple_error(
                            ctx,
                            &conn,
                            &mut tx,
                            &mut ex,
                            version,
                            StatusCode::CONTENT_TOO_LARGE,
                        )
                        .await;
                        break 'conn;
                    }

                    self.await_bufs(ctx, 2).await;
                    let Some(mut head_buf) = self.io_pool.acquire_one() else {
                        break 'conn;
                    };

                    if head_buf
                        .put_slice(stream.readable().get(..head_len).unwrap_or(&[]))
                        .is_err()
                    {
                        stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                        self.send_simple_error(
                            ctx,
                            &conn,
                            &mut tx,
                            &mut ex,
                            version,
                            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                        )
                        .await;
                        break 'conn;
                    }

                    stream.consume(head_len);

                    if expect_continue {
                        let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                        if let Some(tb) = tx.buf_mut() {
                            tb.clear();
                            let _ = tb.put_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        }

                        if !tx.flush_current(ctx, &conn, wdl).await {
                            break 'conn;
                        }
                    }

                    let body_need = match framing {
                        BodyFraming::ContentLength(total) => {
                            usize::try_from(total).unwrap_or(usize::MAX)
                        }
                        _ => 0,
                    };
                    let Some(mut body_buf) = self.bufs.acquire(body_need) else {
                        break 'conn;
                    };

                    let body_res = read_h1_body(
                        ctx,
                        &conn,
                        &mut stream,
                        framing,
                        self.cfg.limits.max_body_bytes,
                        self.cfg.header_read_timeout,
                        self.bufs,
                        &mut body_buf,
                    )
                    .await;
                    match body_res {
                        Ok(()) => {
                            let Ok(overflow) = self.dispatch_h1_with_body(
                                head_buf.as_slice(),
                                body_buf.as_slice(),
                                version,
                                false,
                                conn.raw_handle(),
                                is_head_req,
                                keep_alive,
                                ctx.now(),
                                clock,
                                &mut tx,
                                &ex,
                                handler,
                            ) else {
                                break 'conn;
                            };

                            drop(body_buf);
                            drop(head_buf);
                            let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                            if !tx.flush_current(ctx, &conn, wdl).await {
                                break 'conn;
                            }

                            if let Some(extra) = overflow
                                && !tx.send_owned(ctx, &conn, extra, wdl).await
                            {
                                break 'conn;
                            }

                            self.observer.end(&mut ex, ctx.now(), true);
                            stats.requests_served += 1;
                            if !keep_alive {
                                break 'conn;
                            }
                        }
                        Err(err_status) => {
                            drop(body_buf);
                            drop(head_buf);
                            stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                            self.send_simple_error(
                                ctx, &conn, &mut tx, &mut ex, version, err_status,
                            )
                            .await;
                            break 'conn;
                        }
                    }
                }
            }
        }

        self.observer.end(&mut ex, ctx.now(), false);
        let _ = ctx.shutdown(&conn, ShutdownHow::Write, None).await;
        let _ = ctx.close_raw(conn.raw_handle(), None).await;
        stats
    }

    /// Accepts and serves PQ-first HTTPS connections (TLS 1.3 + ALPN `h2` / `http/1.1`) on `listener`.
    ///
    /// Each connection gets its own generator, forked from `rng`.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_tls_listener<C, F>(
        &'a self,
        ctx: ShardCtx<'a>,
        listener: &TcpListenerCap,
        tls_cfg: &'a TlsServerConfig<'a>,
        clock: &'a C,
        rng: &mut SecureRng,
        shutdown: Option<&AtomicBool>,
        max_conns: Option<u64>,
        handler: &'a F,
    ) where
        C: Clock + ?Sized,
        F: Fn(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let mut accepted = 0u64;
        let mut incoming = ctx.accept_stream(listener);
        while max_conns.is_none_or(|limit| accepted < limit)
            && let Some(conn) = next_conn(ctx, &mut incoming, shutdown).await
        {
            accepted += 1;
            let raw_handle = conn.raw_handle();
            let mut conn_rng = rng.fork();
            let spawned = ctx.spawn(async move {
                let mut h = handler;
                let _ = self
                    .serve_tls_connection(ctx, conn, tls_cfg, clock, &mut conn_rng, &mut h)
                    .await;
            });

            if spawned.is_err() {
                self.refuse(ctx, raw_handle).await;
            }
        }

        if shutdown.is_some() {
            self.drain_connections(ctx).await;
        }
    }

    /// Serves a single accepted [`TcpConn`] over PQ-first TLS 1.3 (`X25519MLKEM768` default),
    /// dispatching directly to HTTP/2 when ALPN negotiates `"h2"` or HTTP/1.1 otherwise.
    ///
    /// Strictly disables `h2c` upgrade and cleartext H2 prior-knowledge over TLS (RFC 9113 §3.2/§3.3).
    #[allow(clippy::too_many_lines)]
    pub async fn serve_tls_connection<C, F>(
        &self,
        ctx: ShardCtx<'a>,
        conn: TcpConn,
        tls_cfg: &TlsServerConfig<'_>,
        clock: &C,
        rng: &mut SecureRng,
        handler: &mut F,
    ) -> ConnStats
    where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let _active_guard = self.open_connection();

        let mut stats = ConnStats::default();
        let Some(tls_pools) = &self.tls_pools else {
            let _ = ctx.close_raw(conn.into_raw(), None).await;
            return stats;
        };

        let Some(mut tls_lease) = tls_pools.acquire_session() else {
            let _ = ctx.close_raw(conn.into_raw(), None).await;
            return stats;
        };

        // Waiting for a handshake slot counts against the handshake deadline.
        let timer = self
            .observer
            .telemetry()
            .map(|tel| HandshakeTimer::server(ctx, tel));
        let hs_dl = Deadline::after(ctx.now(), self.cfg.header_read_timeout);
        let hs_permit = match &self.hs_gate {
            Some(gate) => gate.acquire(ctx, 1, hs_dl).await.ok(),
            None => None,
        };

        if hs_permit.is_none() {
            let _ = ctx.close_raw(conn.into_raw(), None).await;
            return stats;
        }

        let accepted = TlsStream::accept_pooled(
            ctx,
            self.io_pool,
            conn,
            &mut tls_lease,
            tls_pools,
            tls_cfg,
            clock.unix_now(),
            rng,
            hs_dl,
        )
        .await;
        if let Some(timer) = timer {
            timer.finish(&accepted);
        }

        let Ok(mut tls) = accepted else {
            return stats;
        };

        drop(hs_permit);
        let alpn_h2 = tls
            .handshake_info()
            .and_then(|i| i.alpn)
            .is_some_and(|a| a.as_str() == "h2");

        let mut tx = TxSlot::new(self.io_pool);
        let mut stream = StreamBuf::empty();

        if alpn_h2 {
            if let Some(pool) = &self.h2_pool
                && let Some(mut session) = pool.acquire_one_with(|| H2Session::new(self.cfg.limits))
            {
                stats.upgraded_to_h2 = true;
                self.serve_tls_h2_loop(
                    ctx,
                    &mut tls,
                    tls_cfg,
                    &mut stream,
                    &mut tx,
                    clock,
                    &mut session,
                    &mut stats,
                    handler,
                )
                .await;
                self.abort_streams(&mut session, ctx.now());
            }
        } else {
            self.serve_tls_h1_loop(
                ctx,
                &mut tls,
                tls_cfg,
                &mut stream,
                &mut tx,
                clock,
                &mut stats,
                handler,
            )
            .await;
        }

        let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
        let _ = tls.shutdown(ctx, self.io_pool, wdl).await;
        let (tcp, _) = tls.into_inner();
        let _ = ctx.shutdown(&tcp, ShutdownHow::Write, None).await;
        let _ = ctx.close_raw(tcp.into_raw(), None).await;
        stats
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn serve_tls_h1_loop<C, F>(
        &self,
        ctx: ShardCtx<'a>,
        tls: &mut TlsStream<'_>,
        tls_cfg: &TlsServerConfig<'_>,
        stream: &mut StreamBuf<'a>,
        tx: &mut TxSlot<'a>,
        clock: &C,
        stats: &mut ConnStats,
        handler: &mut F,
    ) where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let mut ex;
        'conn: loop {
            ex = Exchange::new(ctx.now());
            let mut is_first_bytes = stream.is_empty();
            let mut read_deadline = Deadline::after(
                ctx.now(),
                if stats.requests_served == 0 {
                    self.cfg.header_read_timeout
                } else {
                    self.cfg.idle_keepalive_timeout
                },
            );

            let step = loop {
                if !stream.is_empty() {
                    self.await_bufs(ctx, tx.missing()).await;
                    let act = self.try_step_h1_head(
                        stream,
                        tx,
                        Some((tls_cfg, tls.tls_conn())),
                        tls.tcp().raw_handle(),
                        ctx.now(),
                        clock,
                        stats.requests_served,
                        &mut ex,
                        handler,
                    );

                    if let Some(action) = act {
                        break action;
                    }
                }

                let role = match self
                    .ready_read_buf(
                        ctx,
                        tls.tcp().raw_handle(),
                        stream,
                        tx,
                        !tls.has_buffered_input(),
                        true,
                        true,
                        read_deadline,
                    )
                    .await
                {
                    ReadBuf::Ready(role) => role,
                    ReadBuf::TimedOut | ReadBuf::Exhausted => break H1HeadAction::Close,
                };

                self.await_bufs(ctx, 1).await;
                match tls
                    .read_into_stream_as(ctx, self.io_pool, stream, role, read_deadline)
                    .await
                {
                    Ok(0) => break H1HeadAction::Close,
                    Ok(_) => {
                        if is_first_bytes {
                            is_first_bytes = false;
                            ex = Exchange::new(ctx.now());
                            read_deadline =
                                Deadline::after(ctx.now(), self.cfg.header_read_timeout);
                        }
                    }
                    Err(carbyne_tls::TlsStreamError::BufferFull) => {
                        break H1HeadAction::Error(H1Error::HeadersTooLarge);
                    }
                    Err(carbyne_tls::TlsStreamError::Io(e))
                        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Canceled) =>
                    {
                        if !is_first_bytes {
                            self.send_tls_simple_error(
                                ctx,
                                tls,
                                tx,
                                &mut ex,
                                Version::Http11,
                                StatusCode::REQUEST_TIMEOUT,
                            )
                            .await;
                        }

                        break H1HeadAction::Close;
                    }
                    Err(_) => break H1HeadAction::Close,
                }
            };

            match step {
                H1HeadAction::Close => break 'conn,
                H1HeadAction::H2PriorKnowledge | H1HeadAction::UpgradeH2c { .. } => {
                    // RFC 9113 §3.2/§3.3: h2c MUST NOT be used over TLS.
                    stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                    self.send_tls_simple_error(
                        ctx,
                        tls,
                        tx,
                        &mut ex,
                        Version::Http11,
                        StatusCode::BAD_REQUEST,
                    )
                    .await;
                    break 'conn;
                }
                H1HeadAction::Error(err) => {
                    stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                    self.send_tls_simple_error(
                        ctx,
                        tls,
                        tx,
                        &mut ex,
                        Version::Http11,
                        err.status_code(),
                    )
                    .await;
                    break 'conn;
                }
                H1HeadAction::StatusClose(err_code) => {
                    stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                    self.send_tls_simple_error(ctx, tls, tx, &mut ex, Version::Http11, err_code)
                        .await;
                    break 'conn;
                }
                H1HeadAction::SendDirect {
                    consume_len,
                    expect_continue,
                    keep_alive,
                    overflow,
                } => {
                    stream.consume(consume_len);
                    let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                    if expect_continue
                        && tls
                            .write_all(ctx, self.io_pool, b"HTTP/1.1 100 Continue\r\n\r\n", wdl)
                            .await
                            .is_err()
                    {
                        break 'conn;
                    }

                    if !self.flush_tx_tls(ctx, tls, tx, wdl).await {
                        break 'conn;
                    }

                    if let Some(extra) = overflow
                        && tls
                            .write_all(ctx, self.io_pool, extra.as_slice(), wdl)
                            .await
                            .is_err()
                    {
                        break 'conn;
                    }

                    self.observer.end(&mut ex, ctx.now(), true);
                    stats.requests_served += 1;
                    if !keep_alive {
                        break 'conn;
                    }
                }
                H1HeadAction::ReadBody {
                    head_len,
                    version,
                    framing,
                    is_head_req,
                    keep_alive,
                    expect_continue,
                } => {
                    if let BodyFraming::ContentLength(total) = framing
                        && (total > self.cfg.limits.max_body_bytes
                            || total > (self.bufs.max_buf_bytes() as u64))
                    {
                        stream.consume(head_len);
                        stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                        self.send_tls_simple_error(
                            ctx,
                            tls,
                            tx,
                            &mut ex,
                            version,
                            StatusCode::CONTENT_TOO_LARGE,
                        )
                        .await;
                        break 'conn;
                    }

                    self.await_bufs(ctx, 2).await;
                    let Some(mut head_buf) = self.io_pool.acquire_one() else {
                        break 'conn;
                    };

                    if head_buf
                        .put_slice(stream.readable().get(..head_len).unwrap_or(&[]))
                        .is_err()
                    {
                        stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                        self.send_tls_simple_error(
                            ctx,
                            tls,
                            tx,
                            &mut ex,
                            version,
                            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                        )
                        .await;
                        break 'conn;
                    }

                    stream.consume(head_len);
                    if expect_continue {
                        let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                        if tls
                            .write_all(ctx, self.io_pool, b"HTTP/1.1 100 Continue\r\n\r\n", wdl)
                            .await
                            .is_err()
                        {
                            break 'conn;
                        }
                    }

                    let body_need = match framing {
                        BodyFraming::ContentLength(total) => {
                            usize::try_from(total).unwrap_or(usize::MAX)
                        }
                        _ => 0,
                    };
                    let Some(mut body_buf) = self.bufs.acquire(body_need) else {
                        break 'conn;
                    };

                    let body_res = read_h1_body_tls(
                        ctx,
                        self.io_pool,
                        tls,
                        stream,
                        framing,
                        self.cfg.limits.max_body_bytes,
                        self.cfg.header_read_timeout,
                        self.bufs,
                        &mut body_buf,
                    )
                    .await;
                    match body_res {
                        Ok(()) => {
                            let Ok(overflow) = self.dispatch_h1_with_body(
                                head_buf.as_slice(),
                                body_buf.as_slice(),
                                version,
                                true,
                                tls.tcp().raw_handle(),
                                is_head_req,
                                keep_alive,
                                ctx.now(),
                                clock,
                                tx,
                                &ex,
                                handler,
                            ) else {
                                break 'conn;
                            };

                            drop(body_buf);
                            drop(head_buf);
                            let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                            if !self.flush_tx_tls(ctx, tls, tx, wdl).await {
                                break 'conn;
                            }

                            if let Some(extra) = overflow
                                && tls
                                    .write_all(ctx, self.io_pool, extra.as_slice(), wdl)
                                    .await
                                    .is_err()
                            {
                                break 'conn;
                            }

                            self.observer.end(&mut ex, ctx.now(), true);
                            stats.requests_served += 1;
                            if !keep_alive {
                                break 'conn;
                            }
                        }
                        Err(err_status) => {
                            drop(body_buf);
                            drop(head_buf);
                            stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                            self.send_tls_simple_error(ctx, tls, tx, &mut ex, version, err_status)
                                .await;
                            break 'conn;
                        }
                    }
                }
            }
        }

        self.observer.end(&mut ex, ctx.now(), false);
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_tls_h2_loop<C, F>(
        &self,
        ctx: ShardCtx<'a>,
        tls: &mut TlsStream<'_>,
        tls_cfg: &TlsServerConfig<'_>,
        stream: &mut StreamBuf<'a>,
        tx: &mut TxSlot<'a>,
        clock: &C,
        session: &mut H2Session<'a>,
        stats: &mut ConnStats,
        handler: &mut F,
    ) where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let ok = tx.buf_mut().is_some_and(|tb| {
            tb.clear();
            tb.write_with(|out| session.conn.encode_local_settings(out))
                .is_ok()
        });

        if ok {
            let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
            if !self.flush_tx_tls(ctx, tls, tx, wdl).await {
                return;
            }
        }

        loop {
            self.await_bufs(ctx, tx.missing()).await;
            let (has_out, conn_closed, more_pending_send) = self.drain_h2_batch(
                stream,
                tx,
                Some((tls_cfg, tls.tls_conn())),
                tls.tcp().raw_handle(),
                ctx.now(),
                clock,
                session,
                stats,
                handler,
            );

            if has_out {
                let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                if !self.flush_tx_tls(ctx, tls, tx, wdl).await {
                    return;
                }
            }

            self.end_unsent(session, ctx.now());
            if conn_closed {
                return;
            }

            if more_pending_send {
                continue;
            }

            if stream.readable_len() >= 9
                && let Some(fh) = FrameHeader::decode(stream.readable())
                && stream.readable_len() >= 9 + (fh.length as usize)
            {
                continue;
            }

            let rdl = Deadline::after(ctx.now(), self.cfg.idle_keepalive_timeout);
            let may_park = !tls.has_buffered_input();
            let handle = tls.tcp().raw_handle();
            let fresh = session.conn.open_stream_count() == 0;
            let ReadBuf::Ready(role) = self
                .ready_read_buf(ctx, handle, stream, tx, may_park, fresh, true, rdl)
                .await
            else {
                return;
            };

            self.await_bufs(ctx, 1).await;
            match tls
                .read_into_stream_as(ctx, self.io_pool, stream, role, rdl)
                .await
            {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }

    async fn flush_tx_tls(
        &self,
        ctx: ShardCtx<'a>,
        tls: &mut TlsStream<'_>,
        tx: &mut TxSlot<'a>,
        deadline: Option<Deadline>,
    ) -> bool {
        // The record layer leases one more buffer for the ciphertext.
        self.await_bufs(ctx, tx.missing() + 1).await;
        let Some(tb) = tx.buf_mut() else {
            return false;
        };

        if tb.is_empty() {
            return true;
        }

        let ok = tls
            .write_all(ctx, self.io_pool, tb.as_slice(), deadline)
            .await
            .is_ok();
        tb.clear();
        ok
    }

    async fn send_tls_simple_error(
        &self,
        ctx: ShardCtx<'a>,
        tls: &mut TlsStream<'_>,
        tx: &mut TxSlot<'a>,
        ex: &mut Exchange<'a>,
        version: Version,
        status: StatusCode,
    ) {
        self.respond_error(ex, version, true, status);
        let ok = tx.buf_mut().is_some_and(|tb| {
            tb.clear();
            let empty = Headers::<DEFAULT_MAX_HEADERS>::new();
            tb.write_with(|out| {
                encode_response_head(version, status, &empty, Some(0), false, false, None, out)
            })
            .is_ok()
        });

        if ok {
            let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
            let sent = self.flush_tx_tls(ctx, tls, tx, wdl).await;
            self.observer.end(ex, ctx.now(), sent);
        }
    }

    /// Accepts an RFC 6455 WebSocket upgrade request on either a plain TCP (`ws://`) or
    /// PQ-first TLS 1.3 (`wss://`) [`HttpTransport`], returning `(request_path, WsStream)`.
    pub async fn accept_websocket<'t>(
        &self,
        ctx: ShardCtx<'a>,
        mut transport: HttpTransport<'t>,
        subprotocol: Option<&str>,
        ws_limits: WsLimits,
    ) -> Result<(InlineStr<128>, WsStream<'t, 'a>), WsError> {
        let Some(read_buf) = self.io_pool.acquire_one() else {
            transport.shutdown_and_close(ctx, self.io_pool, None).await;
            return Err(WsError::Transport(
                crate::transport::TransportError::PoolExhausted,
            ));
        };

        let mut stream = StreamBuf::new(read_buf);
        let deadline = Deadline::after(ctx.now(), self.cfg.header_read_timeout);

        let (head_len, path, accept_key) = loop {
            if !stream.is_empty() {
                match parse_ws_upgrade_head_sync(stream.readable(), &self.cfg.limits) {
                    Ok(Some(parsed)) => break parsed,
                    Ok(None) => {}
                    Err(e) => {
                        transport.shutdown_and_close(ctx, self.io_pool, None).await;
                        return Err(e);
                    }
                }
            }

            match transport
                .recv_into_stream(ctx, self.io_pool, &mut stream, deadline)
                .await
            {
                Ok(0) => {
                    transport.shutdown_and_close(ctx, self.io_pool, None).await;
                    return Err(WsError::InvalidHandshake);
                }
                Ok(_) => {}
                Err(e) => {
                    transport.shutdown_and_close(ctx, self.io_pool, None).await;
                    return Err(e.into());
                }
            }
        };

        stream.consume(head_len);
        let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
        let mut ws = WsStream::accept_upgraded(
            ctx,
            self.io_pool,
            transport,
            stream,
            accept_key.as_str(),
            subprotocol,
            ws_limits,
            wdl,
        )
        .await?;
        if let Some(tel) = self.observer.telemetry() {
            ws.observe(tel);
        }

        Ok((path, ws))
    }

    /// Synchronous HTTP/1.x head parser + fast-path zero-copy response encoder.
    /// Kept non-async so `Headers<64>` and `ResponseBuilder` are never captured in the `Future`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn try_step_h1_head<'s, C, F>(
        &'s self,
        stream: &StreamBuf<'a>,
        tx: &mut TxSlot<'a>,
        tls_guard: Option<(&TlsServerConfig<'_>, &TlsConn)>,
        peer_handle: RawIoHandle,
        mono_now: Instant,
        clock: &C,
        requests_served: u64,
        ex: &mut Exchange<'a>,
        handler: &mut F,
    ) -> Option<H1HeadAction<'s, 'a>>
    where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let is_tls = tls_guard.is_some();
        let readable = stream.readable();
        let mut req_headers = Headers::<DEFAULT_MAX_HEADERS>::new();

        match parse_request_head_into(readable, &mut req_headers, &self.cfg.limits) {
            Ok(H1ParseStatus::NeedMore) => None,
            Ok(H1ParseStatus::H2PriorKnowledge) => Some(H1HeadAction::H2PriorKnowledge),
            Err(err) => {
                // The parser gives no head back, but its method is still worth reporting.
                let method = readable.split(|&b| b == b' ').next().unwrap_or(&[]);
                let method = Method::parse(method).ok();
                let _ = self
                    .observer
                    .begin(ex, method, Version::Http11, is_tls, None);
                Some(H1HeadAction::Error(err))
            }
            Ok(H1ParseStatus::Complete { head, head_len }) => {
                let authority = head.host.map(|a| a.as_str()).or_else(|| {
                    req_headers
                        .get_known(WellKnownHeader::Host)
                        .and_then(HeaderValue::as_str)
                });
                let mut joined = STATE_BUF;
                let received = Received {
                    parent: caller(&req_headers, &mut joined),
                    authority,
                    path: head.target.path(),
                    query: head.target.query(),
                    headers: &req_headers,
                    peer: peer_handle,
                };
                let trace = self.observer.begin(
                    ex,
                    Some(head.method),
                    head.version,
                    is_tls,
                    Some(&received),
                );
                if head.h2c_upgrade {
                    if is_tls {
                        return Some(H1HeadAction::Error(H1Error::InvalidH2cUpgrade));
                    }

                    if head.framing == BodyFraming::None
                        && let Some(session) = self.try_prepare_h2c_upgrade(
                            &req_headers,
                            head.method,
                            head.target,
                            authority,
                            trace,
                            peer_handle,
                            mono_now,
                            clock,
                            tx,
                            ex,
                            handler,
                        )
                    {
                        return Some(H1HeadAction::UpgradeH2c { head_len, session });
                    }
                }

                let version = head.version;
                let is_head_req = head.method == Method::Head;
                let framing = head.framing;
                let expect_continue = head.expect_continue && framing != BodyFraming::None;
                let keep_alive = head.keep_alive
                    && (self.cfg.max_requests_per_conn == 0
                        || requests_served + 1 < u64::from(self.cfg.max_requests_per_conn));

                if let Some((tls_cfg, tls_conn)) = tls_guard {
                    match verify_tls_http_authority(tls_cfg, tls_conn, authority, None) {
                        TlsHostCheck::Allowed => {}
                        TlsHostCheck::BadRequest => {
                            return Some(H1HeadAction::Error(H1Error::InvalidHost));
                        }
                        TlsHostCheck::Misdirected => {
                            if framing == BodyFraming::None {
                                let date_hdr = self.cached_date(mono_now, clock);
                                if let Some(tb) = tx.buf_mut() {
                                    tb.clear();
                                    let empty = Headers::<1>::new();
                                    if tb
                                        .write_with(|out| {
                                            encode_response_head(
                                                version,
                                                StatusCode::MISDIRECTED_REQUEST,
                                                &empty,
                                                Some(0),
                                                false,
                                                keep_alive,
                                                date_hdr.as_ref(),
                                                out,
                                            )
                                        })
                                        .is_ok()
                                    {
                                        self.observer.respond(
                                            ex,
                                            StatusCode::MISDIRECTED_REQUEST,
                                            "",
                                        );
                                        return Some(H1HeadAction::SendDirect {
                                            consume_len: head_len,
                                            expect_continue: false,
                                            keep_alive,
                                            overflow: None,
                                        });
                                    }
                                }
                            }

                            return Some(H1HeadAction::StatusClose(
                                StatusCode::MISDIRECTED_REQUEST,
                            ));
                        }
                    }
                }

                // Fast path: bodyless OR complete Content-Length body already resident in `stream`.
                let inline_body_len = match framing {
                    BodyFraming::None => Some(0usize),
                    BodyFraming::ContentLength(n) if !expect_continue => usize::try_from(n)
                        .ok()
                        .filter(|&bl| readable.len() >= head_len.saturating_add(bl)),
                    _ => None,
                };

                if let Some(body_len) = inline_body_len {
                    let mut norm_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
                    let Some(clean_path) =
                        normalize_request_path(head.target.path(), &mut norm_raw)
                    else {
                        return Some(H1HeadAction::Error(H1Error::InvalidTarget));
                    };

                    let body = readable.get(head_len..head_len + body_len).unwrap_or(&[]);
                    let scheme = if is_tls {
                        Some("https")
                    } else {
                        head.target.scheme().or(Some("http"))
                    };

                    let req = Request {
                        version,
                        method: head.method,
                        scheme,
                        authority,
                        target: head.target,
                        path: clean_path,
                        query: head.target.query(),
                        headers: &req_headers,
                        body,
                        peer_handle,
                        trace,
                        span: ex.span(),
                    };

                    let Ok(overflow) = self.encode_h1_response_direct(
                        version,
                        is_head_req,
                        keep_alive,
                        mono_now,
                        clock,
                        tx,
                        &req,
                        ex,
                        handler,
                    ) else {
                        return Some(H1HeadAction::Close);
                    };

                    return Some(H1HeadAction::SendDirect {
                        consume_len: head_len + body_len,
                        expect_continue: false,
                        keep_alive,
                        overflow,
                    });
                }

                Some(H1HeadAction::ReadBody {
                    head_len,
                    version,
                    is_head_req,
                    framing,
                    keep_alive,
                    expect_continue,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_prepare_h2c_upgrade<'s, C, F>(
        &'s self,
        headers: &Headers<'_, DEFAULT_MAX_HEADERS>,
        method: Method<'_>,
        target: Uri<'_>,
        authority: Option<&str>,
        trace: TraceContext<'_>,
        peer_handle: RawIoHandle,
        mono_now: Instant,
        clock: &C,
        tx: &mut TxSlot<'a>,
        ex: &mut Exchange<'a>,
        handler: &mut F,
    ) -> Option<Lease<'s, H2Session<'a>>>
    where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let h2_pool = self.h2_pool.as_ref()?;
        let mut settings_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
        let mut settings_buf = ByteBuf::from_uninit_slice(&mut settings_raw);
        let _ = decode_http2_settings_header(headers, &mut settings_buf).ok()?;

        let limits = self.cfg.limits;
        let mut session = h2_pool.acquire_one_with(|| H2Session::new(limits))?;
        session
            .conn
            .apply_upgrade_settings(settings_buf.as_bytes())
            .ok()?;
        session.conn.open_upgraded_stream_1().ok()?;

        let mut norm_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
        let clean_path = normalize_request_path(target.path(), &mut norm_raw)?;

        let tx_buf = tx.buf_mut()?;
        tx_buf.clear();

        let date_hdr = self.cached_date(mono_now, clock);
        let mut scratch_guard = self.resp_scratch.borrow_mut();
        let mut resp_b = ResponseBuilder::new(&mut scratch_guard);

        let req = Request {
            version: Version::Http11,
            method,
            scheme: target.scheme().or(Some("http")),
            authority,
            target,
            path: clean_path,
            query: target.query(),
            headers,
            body: &[],
            peer_handle,
            trace,
            span: ex.span(),
        };

        handler(&req, &mut resp_b);
        self.observer.respond(ex, resp_b.status(), resp_b.route);

        let ok = tx_buf.write_with(|out| {
            if out
                .put_slice(
                    b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: h2c\r\n\r\n",
                )
                .is_err()
                || session.conn.encode_local_settings(out).is_err()
            {
                return false;
            }

            let _ = finish_h2_response_into(
                &mut session,
                self.bufs,
                1,
                method == Method::Head,
                date_hdr.as_ref(),
                &resp_b,
                ex.take(),
                out,
            );

            true
        });

        if !ok {
            tx_buf.clear();
            return None;
        }

        Some(session)
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_h1_response_direct<C, F>(
        &self,
        version: Version,
        is_head_req: bool,
        keep_alive: bool,
        mono_now: Instant,
        clock: &C,
        tx: &mut TxSlot<'a>,
        req: &Request<'_>,
        ex: &Exchange<'a>,
        handler: &mut F,
    ) -> Result<Option<IoBuf<'a>>, ()>
    where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let mut scratch_guard = self.resp_scratch.borrow_mut();
        let mut resp_b = ResponseBuilder::new(&mut scratch_guard);
        handler(req, &mut resp_b);
        self.observer.respond(ex, resp_b.status(), resp_b.route);

        let body_bytes = resp_b.body_bytes();
        let body_len = body_bytes.len();
        let emit_body = !is_head_req && !resp_b.status().forbids_body() && body_len > 0;
        let date_hdr = self.cached_date(mono_now, clock);

        let tx_buf = tx.buf_mut().ok_or(())?;
        tx_buf.clear();

        let head_res = tx_buf.write_with(|out| {
            with_response_headers(&resp_b, |hdrs| {
                encode_response_head(
                    version,
                    resp_b.status(),
                    hdrs,
                    Some(body_len as u64),
                    false,
                    keep_alive,
                    date_hdr.as_ref(),
                    out,
                )
            })
        });

        if head_res.is_err() {
            return Err(());
        }

        if !emit_body {
            return Ok(None);
        }

        if body_bytes.len() <= tx_buf.remaining() {
            let _ = tx_buf.put_slice(body_bytes);
            return Ok(None);
        }

        // Body exceeds single `tx_buf`: fill `tx_buf` and stage remainder in one leased `IoBuf`.
        let fit = tx_buf.remaining();
        let _ = tx_buf.put_slice(body_bytes.get(..fit).unwrap_or(&[]));
        let tail = body_bytes.get(fit..).unwrap_or(&[]);
        let mut extra = self.bufs.acquire(tail.len()).ok_or(())?;
        extra.put_slice(tail).map_err(|_| ())?;
        Ok(Some(extra))
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_h1_with_body<C, F>(
        &self,
        raw_head: &[u8],
        body_slice: &[u8],
        version: Version,
        is_tls: bool,
        peer_handle: RawIoHandle,
        is_head_req: bool,
        keep_alive: bool,
        mono_now: Instant,
        clock: &C,
        tx: &mut TxSlot<'a>,
        ex: &Exchange<'a>,
        handler: &mut F,
    ) -> Result<Option<IoBuf<'a>>, ()>
    where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let mut req_headers = Headers::<DEFAULT_MAX_HEADERS>::new();
        let Ok(H1ParseStatus::Complete { head, .. }) =
            parse_request_head_into(raw_head, &mut req_headers, &self.cfg.limits)
        else {
            return Err(());
        };

        let mut norm_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
        let clean_path = normalize_request_path(head.target.path(), &mut norm_raw).ok_or(())?;
        let scheme = if is_tls {
            Some("https")
        } else {
            head.target.scheme().or(Some("http"))
        };

        let authority = head.host.map(|a| a.as_str()).or_else(|| {
            req_headers
                .get_known(WellKnownHeader::Host)
                .and_then(HeaderValue::as_str)
        });

        let mut joined = STATE_BUF;
        let caller = caller(&req_headers, &mut joined);
        let req = Request {
            version,
            method: head.method,
            scheme,
            authority,
            target: head.target,
            path: clean_path,
            query: head.target.query(),
            headers: &req_headers,
            body: body_slice,
            peer_handle,
            trace: self.observer.place(ex, caller),
            span: ex.span(),
        };

        self.encode_h1_response_direct(
            version,
            is_head_req,
            keep_alive,
            mono_now,
            clock,
            tx,
            &req,
            ex,
            handler,
        )
    }

    /// Waits for `need` free buffers beyond a connection's reservation (a body or an oversized
    /// response), letting other tasks run meanwhile. Gives up after `buf_wait_timeout`; the
    /// lease that follows then fails.
    async fn await_bufs(&self, ctx: ShardCtx<'a>, need: usize) {
        if self.io_pool.available_local() >= need {
            return;
        }

        let deadline = Deadline::after(ctx.now(), self.cfg.buf_wait_timeout);
        while self.io_pool.available() < need
            && deadline.is_some_and(|dl| !dl.is_expired(ctx.now()))
        {
            ctx.yield_now().await;
        }
    }

    /// Whether a request may lease its read buffer (and `tx_missing` write buffers) with
    /// `free` buffers left in the pool.
    ///
    /// A TLS request also needs a ciphertext buffer for each read and write. It is admitted
    /// only while every request holding buffers could get one at once, so none can end up
    /// waiting on another.
    const fn admits(&self, free: usize, tx_missing: usize, tls: bool) -> bool {
        let want = 1 + tx_missing;
        if !tls {
            return free >= want;
        }

        let held_after = self.io_pool.capacity().saturating_sub(free) + want;
        free >= want + held_after.div_ceil(2)
    }

    /// Gets `stream` ready for the next receive: parks an idle connection, leases a buffer if
    /// it has none, and makes room when the buffer is full. Returns the role of that receive.
    ///
    /// A connection with nothing buffered gives both of its buffers back and waits for the
    /// socket to become readable when the pool is short (fewer than `idle_reserve` buffers
    /// free) or the shard is backlogged (see `idle_hold_max_backlog`). Otherwise it keeps its
    /// read buffer and skips the extra readiness wait.
    ///
    /// `fresh` says the connection has no request in progress, so whatever arrives next is
    /// new work. The wait for it is then an admission: the readiness wait if the connection
    /// parks, the receive itself if it does not.
    #[allow(clippy::too_many_arguments)]
    async fn ready_read_buf(
        &self,
        ctx: ShardCtx<'a>,
        handle: RawIoHandle,
        stream: &mut StreamBuf<'a>,
        tx: &mut TxSlot<'a>,
        may_park: bool,
        fresh: bool,
        tls: bool,
        deadline: Option<Deadline>,
    ) -> ReadBuf {
        let idle = may_park && stream.is_empty();
        let mut role = if idle && fresh {
            IoRole::Admit
        } else {
            IoRole::Continue
        };
        let backlogged = role == IoRole::Admit
            && ctx.admission_backlog() > self.cfg.idle_hold_max_backlog as usize;

        // Between requests a cleartext connection keeps only its read buffer. Its write buffer
        // goes back, so the next response on the shard reuses one that is still cached.
        if idle && !tls {
            tx.release();
        }

        if idle && (backlogged || self.io_pool.available_local() < self.idle_reserve) {
            tx.release();
            drop(stream.take_buf());

            // Any other outcome is left for the receive that follows to report.
            let waited = ctx
                .poll_ready_as(handle, Interest::READABLE, role, deadline)
                .await;
            if let Err(e) = waited
                && matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Canceled)
            {
                return ReadBuf::TimedOut;
            }

            // The readiness wait was the admission; the receive continues it.
            role = IoRole::Continue;
        }

        // A large buffer goes back as soon as what needed it has been consumed.
        if stream.is_empty() && stream.capacity() > self.io_pool.buf_size() {
            drop(stream.take_buf());
        }

        if !stream.has_buf() {
            // The read and write buffers are leased together: taking one and waiting for the
            // next would let connections starve each other with the pool split between them.
            let _turn = if self.buf_gate.available() > 0
                && self.admits(self.io_pool.available_local(), tx.missing(), tls)
            {
                None
            } else {
                let gate_dl = Deadline::after(ctx.now(), self.cfg.buf_wait_timeout);
                let Ok(turn) = self.buf_gate.acquire(ctx, 1, gate_dl).await else {
                    return ReadBuf::Exhausted;
                };

                while !self.admits(self.io_pool.available(), tx.missing(), tls) {
                    if gate_dl.is_none_or(|dl| dl.is_expired(ctx.now())) {
                        return ReadBuf::Exhausted;
                    }

                    ctx.yield_now().await;
                }

                Some(turn)
            };

            let Some(buf) = self.io_pool.acquire_one() else {
                return ReadBuf::Exhausted;
            };

            stream.restore_buf(buf);
            if tx.buf_mut().is_none() {
                return ReadBuf::Exhausted;
            }
        }

        // A head or frame that fills the buffer continues in a large one. Without one the
        // receive that follows reports the buffer as full.
        if stream.spare_tail() == 0 {
            stream.compact();
        }

        if stream.spare_tail() == 0
            && let Some(mut buf) = stream.take_buf()
        {
            let _ = self.bufs.grow(&mut buf);
            stream.restore_buf(buf);
        }

        ReadBuf::Ready(role)
    }

    async fn send_simple_error(
        &self,
        ctx: ShardCtx<'a>,
        conn: &TcpConn,
        tx: &mut TxSlot<'a>,
        ex: &mut Exchange<'a>,
        version: Version,
        status: StatusCode,
    ) {
        self.respond_error(ex, version, false, status);
        let ok = tx.buf_mut().is_some_and(|tx_buf| {
            tx_buf.clear();
            let empty_hdrs = Headers::<1>::new();
            tx_buf
                .write_with(|out| {
                    encode_response_head(
                        version,
                        status,
                        &empty_hdrs,
                        Some(0),
                        false,
                        false,
                        None,
                        out,
                    )
                })
                .is_ok()
        });

        if ok {
            let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
            let sent = tx.flush_current(ctx, conn, wdl).await;
            self.observer.end(ex, ctx.now(), sent);
        }
    }

    /// Notes a response that no handler wrote, perhaps to a request whose head never parsed.
    fn respond_error(
        &self,
        ex: &mut Exchange<'a>,
        version: Version,
        tls: bool,
        status: StatusCode,
    ) {
        if !ex.is_active() {
            let _ = self.observer.begin(ex, None, version, tls, None);
        }

        self.observer.respond(ex, status, "");
    }

    /// Records the HTTP/2 requests whose responses have left the write buffer.
    fn end_unsent(&self, session: &mut H2Session<'a>, now: Instant) {
        for ex in session.unsent.as_mut_slice() {
            self.observer.end(ex, now, true);
        }

        session.unsent.clear();
    }

    /// Records every request still open on an HTTP/2 connection that has ended.
    fn abort_streams(&self, session: &mut H2Session<'a>, now: Instant) {
        let unsent = session.unsent.as_mut_slice().iter_mut();
        let reqs = session.pending_reqs.as_mut_slice().iter_mut();
        let resps = session.pending_resps.as_mut_slice().iter_mut();
        for ex in unsent
            .chain(reqs.map(|r| &mut r.ex))
            .chain(resps.map(|r| &mut r.ex))
        {
            self.observer.end(ex, now, false);
        }
    }

    #[inline]
    fn begin_h2(
        &self,
        ex: &mut Exchange<'a>,
        head: &H2RequestHeaders,
        tls: bool,
        peer: RawIoHandle,
    ) {
        let method = || Method::parse(head.method().as_bytes()).ok();
        if self.observer.traces() {
            let mut headers = Headers::new();
            head.populate_headers(&mut headers);
            let mut joined = STATE_BUF;
            let (path, query) = match head.path().split_once('?') {
                Some((path, query)) => (path, Some(query)),
                None => (head.path(), None),
            };
            let received = Received {
                parent: caller(&headers, &mut joined),
                authority: h2_authority(head.authority(), &headers),
                path,
                query,
                headers: &headers,
                peer,
            };
            let _ = self
                .observer
                .begin(ex, method(), Version::Http2, tls, Some(&received));
        } else if self.observer.is_set() {
            let _ = self.observer.begin(ex, method(), Version::Http2, tls, None);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_h2_loop<C, F>(
        &self,
        ctx: ShardCtx<'a>,
        conn: &TcpConn,
        stream: &mut StreamBuf<'a>,
        tx: &mut TxSlot<'a>,
        clock: &C,
        session: &mut H2Session<'a>,
        send_initial_settings: bool,
        stats: &mut ConnStats,
        handler: &mut F,
    ) where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        if send_initial_settings {
            let ok = tx.buf_mut().is_some_and(|tb| {
                tb.clear();
                tb.write_with(|out| session.conn.encode_local_settings(out))
                    .is_ok()
            });

            if ok {
                let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                if !tx.flush_current(ctx, conn, wdl).await {
                    return;
                }
            }
        }

        loop {
            self.await_bufs(ctx, tx.missing()).await;
            let (has_out, conn_closed, more_pending_send) = self.drain_h2_batch(
                stream,
                tx,
                None,
                conn.raw_handle(),
                ctx.now(),
                clock,
                session,
                stats,
                handler,
            );

            if has_out {
                let wdl = Deadline::after(ctx.now(), self.cfg.write_timeout);
                if !tx.flush_current(ctx, conn, wdl).await {
                    return;
                }
            }

            self.end_unsent(session, ctx.now());
            if conn_closed {
                return;
            }

            if more_pending_send {
                continue;
            }

            if stream.readable_len() >= 9
                && let Some(fh) = FrameHeader::decode(stream.readable())
                && stream.readable_len() >= 9 + (fh.length as usize)
            {
                continue;
            }

            let rdl = Deadline::after(ctx.now(), self.cfg.idle_keepalive_timeout);
            let fresh = session.conn.open_stream_count() == 0;
            let ReadBuf::Ready(role) = self
                .ready_read_buf(ctx, conn.raw_handle(), stream, tx, true, fresh, false, rdl)
                .await
            else {
                return;
            };

            match ctx.recv_into_stream_as(conn, stream, role, rdl).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn drain_h2_batch<C, F>(
        &self,
        stream: &mut StreamBuf<'a>,
        tx: &mut TxSlot<'a>,
        tls_guard: Option<(&TlsServerConfig<'_>, &TlsConn)>,
        peer_handle: RawIoHandle,
        mono_now: Instant,
        clock: &C,
        session: &mut H2Session<'a>,
        stats: &mut ConnStats,
        handler: &mut F,
    ) -> (bool, bool, bool)
    where
        C: Clock + ?Sized,
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let Some(tx_buf) = tx.buf_mut() else {
            return (false, true, false);
        };

        tx_buf.clear();
        let is_tls = tls_guard.is_some();

        let (conn_closed, more_pending) = tx_buf.write_with(|out_buf| {
            let mut conn_closed = false;
            let mut more_pending = flush_pending_h2_resps(session, out_buf);

            loop {
                let Ok((consumed, event)) = session.conn.step(stream.readable(), out_buf) else {
                    stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                    conn_closed = true;
                    break;
                };

                match event {
                    Some(H2Event::Data {
                        stream_id,
                        offset,
                        len,
                        end_stream,
                    }) => {
                        if let Some(pos) = session
                            .pending_reqs
                            .as_slice()
                            .iter()
                            .position(|p| p.stream_id == stream_id)
                        {
                            let data = stream
                                .readable()
                                .get(offset..offset.saturating_add(len))
                                .unwrap_or(&[]);
                            let mut overflow = false;
                            if let Some(entry) = session.pending_reqs.as_mut_slice().get_mut(pos) {
                                let cur_body = entry.buf.len().saturating_sub(entry.body_start);
                                if (cur_body.saturating_add(data.len()) as u64)
                                    > self.cfg.limits.max_body_bytes
                                    || (entry.buf.put_slice(data).is_err()
                                        && !(self.bufs.grow(&mut entry.buf)
                                            && entry.buf.put_slice(data).is_ok()))
                                {
                                    overflow = true;
                                }
                            }

                            if consumed > 0 {
                                stream.consume(consumed);
                            }

                            if overflow {
                                if let Some(req) = session.pending_reqs.swap_remove(pos) {
                                    session.end_stream(req.ex, false);
                                }

                                let _ = session.conn.send_rst_stream(
                                    stream_id,
                                    H2ErrorCode::EnhanceYourCalm,
                                    out_buf,
                                );
                            } else if end_stream
                                && let Some(mut done) = session.pending_reqs.swap_remove(pos)
                            {
                                let date_hdr = self.cached_date(mono_now, clock);
                                if !self.dispatch_h2_pending(
                                    session,
                                    &mut done,
                                    peer_handle,
                                    date_hdr.as_ref(),
                                    out_buf,
                                    handler,
                                ) {
                                    conn_closed = true;
                                    break;
                                }

                                stats.requests_served += 1;
                            }
                        } else if consumed > 0 {
                            stream.consume(consumed);
                        }
                    }
                    other => {
                        if consumed > 0 {
                            stream.consume(consumed);
                        }

                        match other {
                            Some(H2Event::RequestHeaders {
                                stream_id,
                                end_stream,
                            }) => {
                                let mut ex = Exchange::new(mono_now);
                                if let Some(head) = session.conn.last_request_headers() {
                                    self.begin_h2(&mut ex, head, is_tls, peer_handle);
                                }

                                if let Some((tls_cfg, tls_conn)) = tls_guard
                                    && let Some(err_status) =
                                        check_h2_tls_authority(session, tls_cfg, tls_conn)
                                {
                                    self.observer.respond(&ex, err_status, "");
                                    session.end_stream(ex, true);
                                    let date_hdr = self.cached_date(mono_now, clock);
                                    let empty = Headers::<1>::new();
                                    if session
                                        .conn
                                        .send_response_headers(
                                            stream_id,
                                            err_status,
                                            &empty,
                                            date_hdr.as_ref(),
                                            Some(0),
                                            true,
                                            out_buf,
                                        )
                                        .is_err()
                                    {
                                        conn_closed = true;
                                        break;
                                    }

                                    if !end_stream {
                                        let _ = session.conn.send_rst_stream(
                                            stream_id,
                                            H2ErrorCode::NoError,
                                            out_buf,
                                        );
                                    }

                                    stats.requests_served += 1;
                                } else if end_stream {
                                    let date_hdr = self.cached_date(mono_now, clock);
                                    if !self.dispatch_h2_last_request(
                                        session,
                                        peer_handle,
                                        date_hdr.as_ref(),
                                        out_buf,
                                        ex,
                                        handler,
                                    ) {
                                        conn_closed = true;
                                        break;
                                    }

                                    stats.requests_served += 1;
                                } else if let Err(ex) =
                                    self.queue_pending_h2_req(session, stream_id, ex)
                                {
                                    session.end_stream(ex, false);
                                    let _ = session.conn.send_rst_stream(
                                        stream_id,
                                        H2ErrorCode::RefusedStream,
                                        out_buf,
                                    );
                                }
                            }
                            Some(H2Event::Trailers { stream_id }) => {
                                if let Some(pos) = session
                                    .pending_reqs
                                    .as_slice()
                                    .iter()
                                    .position(|p| p.stream_id == stream_id)
                                    && let Some(mut done) = session.pending_reqs.swap_remove(pos)
                                {
                                    let date_hdr = self.cached_date(mono_now, clock);
                                    if !self.dispatch_h2_pending(
                                        session,
                                        &mut done,
                                        peer_handle,
                                        date_hdr.as_ref(),
                                        out_buf,
                                        handler,
                                    ) {
                                        conn_closed = true;
                                        break;
                                    }

                                    stats.requests_served += 1;
                                }
                            }
                            Some(H2Event::StreamReset { stream_id, .. }) => {
                                if let Some(pos) = session
                                    .pending_reqs
                                    .as_slice()
                                    .iter()
                                    .position(|p| p.stream_id == stream_id)
                                    && let Some(req) = session.pending_reqs.swap_remove(pos)
                                {
                                    session.end_stream(req.ex, false);
                                }

                                if let Some(pos) = session
                                    .pending_resps
                                    .as_slice()
                                    .iter()
                                    .position(|p| p.stream_id == stream_id)
                                    && let Some(resp) = session.pending_resps.swap_remove(pos)
                                {
                                    session.end_stream(resp.ex, false);
                                }
                            }
                            Some(H2Event::GoAway { .. }) => {
                                conn_closed = true;
                                break;
                            }
                            Some(
                                H2Event::SettingsApplied
                                | H2Event::PingAck(_)
                                | H2Event::ResponseHeaders { .. },
                            ) => {
                                if !session.pending_resps.is_empty() {
                                    more_pending |= flush_pending_h2_resps(session, out_buf);
                                }
                            }
                            Some(H2Event::Data { .. }) => {}
                            None => {
                                if consumed > 0 && !session.pending_resps.is_empty() {
                                    more_pending |= flush_pending_h2_resps(session, out_buf);
                                }

                                if consumed == 0 {
                                    break;
                                }
                            }
                        }
                    }
                }

                // One event ends at most four streams.
                if out_buf.remaining() < 4096
                    || session.unsent.len() + 4 > session.unsent.capacity()
                {
                    more_pending |= !session.pending_resps.is_empty();
                    break;
                }
            }

            (conn_closed, more_pending)
        });

        (!tx_buf.is_empty(), conn_closed, more_pending)
    }

    /// Keeps a request until its body has arrived. Gives `ex` back if there is no room.
    fn queue_pending_h2_req(
        &self,
        session: &mut H2Session<'a>,
        stream_id: u32,
        ex: Exchange<'a>,
    ) -> Result<(), Exchange<'a>> {
        if session.pending_reqs.is_full() {
            return Err(ex);
        }

        let Some(req_hdrs) = session.conn.last_request_headers() else {
            return Err(ex);
        };

        let Some(mut buf) = self.io_pool.acquire_one() else {
            return Err(ex);
        };

        if buf.put_slice(req_hdrs.storage.as_slice()).is_err() {
            return Err(ex);
        }

        let body_start = buf.len();
        let entry = PendingH2Req {
            stream_id,
            method: req_hdrs.method,
            scheme: req_hdrs.scheme,
            authority: req_hdrs.authority,
            path: req_hdrs.path,
            headers: req_hdrs.headers.clone(),
            body_start,
            buf,
            ex,
        };

        let _ = session.pending_reqs.try_push(entry);
        Ok(())
    }

    fn dispatch_h2_last_request<F>(
        &self,
        session: &mut H2Session<'a>,
        peer_handle: RawIoHandle,
        date_hdr: Option<&[u8; 29]>,
        out_buf: &mut ByteBuf<'_>,
        ex: Exchange<'a>,
        handler: &mut F,
    ) -> bool
    where
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let mut scratch_guard = self.resp_scratch.borrow_mut();
        let mut resp_b = ResponseBuilder::new(&mut scratch_guard);
        let (stream_id, is_head) = {
            let Some(req_hdrs) = session.conn.last_request_headers() else {
                return false;
            };

            let sid = req_hdrs.stream_id;
            let ran = {
                let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
                req_hdrs.populate_headers(&mut hdrs);
                run_h2_handler(
                    req_hdrs.method().as_bytes(),
                    req_hdrs.scheme(),
                    req_hdrs.authority(),
                    req_hdrs.path(),
                    &hdrs,
                    &[],
                    peer_handle,
                    &self.observer,
                    &ex,
                    &mut resp_b,
                    handler,
                )
            };

            let Some(is_head) = ran else {
                let _ = session
                    .conn
                    .send_rst_stream(sid, H2ErrorCode::ProtocolError, out_buf);
                session.end_stream(ex, false);
                return true;
            };

            (sid, is_head)
        };

        self.observer.respond(&ex, resp_b.status(), resp_b.route);
        finish_h2_response_into(
            session, self.bufs, stream_id, is_head, date_hdr, &resp_b, ex, out_buf,
        )
    }

    fn dispatch_h2_pending<F>(
        &self,
        session: &mut H2Session<'a>,
        done: &mut PendingH2Req<'a>,
        peer_handle: RawIoHandle,
        date_hdr: Option<&[u8; 29]>,
        out_buf: &mut ByteBuf<'_>,
        handler: &mut F,
    ) -> bool
    where
        F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
    {
        let raw = done.buf.as_slice();
        let hdr_bytes = raw.get(..done.body_start).unwrap_or(&[]);
        let body = raw.get(done.body_start..).unwrap_or(&[]);
        let m_bytes = span_bytes(hdr_bytes, done.method);
        let scheme_str = core::str::from_utf8(span_bytes(hdr_bytes, done.scheme)).unwrap_or("");
        let auth_str = core::str::from_utf8(span_bytes(hdr_bytes, done.authority)).unwrap_or("");

        let ex = done.ex.take();
        let Ok(path_str) = core::str::from_utf8(span_bytes(hdr_bytes, done.path)) else {
            let _ =
                session
                    .conn
                    .send_rst_stream(done.stream_id, H2ErrorCode::ProtocolError, out_buf);
            session.end_stream(ex, false);
            return true;
        };

        let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
        for h in done.headers.as_slice() {
            let name = match h.name {
                H2StoredName::Known(k) => HeaderName::Known(k),
                H2StoredName::Custom(s) => HeaderName::from_validated_custom(
                    core::str::from_utf8(span_bytes(hdr_bytes, s)).unwrap_or(""),
                ),
            };

            let _ = hdrs.push(
                name,
                HeaderValue::from_validated_bytes(span_bytes(hdr_bytes, h.value)),
            );
        }

        let mut scratch_guard = self.resp_scratch.borrow_mut();
        let mut resp_b = ResponseBuilder::new(&mut scratch_guard);
        let Some(is_head) = run_h2_handler(
            m_bytes,
            scheme_str,
            auth_str,
            path_str,
            &hdrs,
            body,
            peer_handle,
            &self.observer,
            &ex,
            &mut resp_b,
            handler,
        ) else {
            let _ =
                session
                    .conn
                    .send_rst_stream(done.stream_id, H2ErrorCode::ProtocolError, out_buf);
            session.end_stream(ex, false);
            return true;
        };

        self.observer.respond(&ex, resp_b.status(), resp_b.route);
        finish_h2_response_into(
            session,
            self.bufs,
            done.stream_id,
            is_head,
            date_hdr,
            &resp_b,
            ex,
            out_buf,
        )
    }
}

/// Accepts the next connection. `None` once `shutdown` is set or the listener has failed.
pub(crate) async fn next_conn(
    ctx: ShardCtx<'_>,
    incoming: &mut TcpAccept<'_, '_>,
    shutdown: Option<&AtomicBool>,
) -> Option<TcpConn> {
    while !shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
        let deadline = shutdown.map(|_| ctx.deadline_in(Duration::from_nanos(50_000_000)));
        match incoming.next(deadline).await.map_err(OsError::kind) {
            Ok(conn) => return Some(conn),
            Err(
                ErrorKind::WouldBlock
                | ErrorKind::Interrupted
                | ErrorKind::ConnectionAborted
                | ErrorKind::TimedOut
                | ErrorKind::Canceled,
            ) => {}
            Err(ErrorKind::TooManyOpenFiles | ErrorKind::OutOfMemory | ErrorKind::Protocol) => {
                let _ = ctx.sleep(Duration::from_nanos(10_000_000)).await;
            }
            Err(_) => break,
        }
    }

    None
}

enum H1HeadAction<'s, 'a> {
    Close,
    H2PriorKnowledge,
    Error(H1Error),
    StatusClose(StatusCode),

    UpgradeH2c {
        head_len: usize,
        session: Lease<'s, H2Session<'a>>,
    },

    SendDirect {
        consume_len: usize,
        expect_continue: bool,
        keep_alive: bool,
        overflow: Option<IoBuf<'a>>,
    },

    ReadBody {
        head_len: usize,
        version: Version,
        is_head_req: bool,
        framing: BodyFraming,
        keep_alive: bool,
        expect_continue: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsHostCheck {
    Allowed,
    BadRequest,
    Misdirected,
}

#[inline(never)]
fn verify_tls_http_authority(
    tls_cfg: &TlsServerConfig<'_>,
    tls_conn: &TlsConn,
    authority_opt: Option<&str>,
    extra_host_hdr: Option<&str>,
) -> TlsHostCheck {
    let Some(auth_raw) = authority_opt else {
        return TlsHostCheck::BadRequest;
    };

    if let Some(host_hdr) = extra_host_hdr
        && !host_hdr.eq_ignore_ascii_case(auth_raw)
    {
        return TlsHostCheck::BadRequest;
    }

    let Ok(parsed_auth) = Authority::parse_http_host(auth_raw) else {
        return TlsHostCheck::BadRequest;
    };

    let host_str = parsed_auth.host_str();
    let clean = if host_str.starts_with('[') {
        host_str
    } else {
        host_str.strip_suffix('.').unwrap_or(host_str)
    };

    let Ok(req_sn) = TlsServerName::parse(clean) else {
        return TlsHostCheck::BadRequest;
    };

    if tls_cfg.authorize_http_authority(tls_conn, &req_sn, clean) {
        TlsHostCheck::Allowed
    } else {
        TlsHostCheck::Misdirected
    }
}

#[inline(never)]
fn check_h2_tls_authority(
    session: &H2Session<'_>,
    tls_cfg: &TlsServerConfig<'_>,
    tls_conn: &TlsConn,
) -> Option<StatusCode> {
    let req_hdrs = session.conn.last_request_headers()?;
    let raw_storage = req_hdrs.storage.as_slice();
    let mut host_hdr: Option<&str> = None;

    for h in req_hdrs.headers.as_slice() {
        if matches!(h.name, H2StoredName::Known(WellKnownHeader::Host)) {
            host_hdr = core::str::from_utf8(span_bytes(raw_storage, h.value)).ok();
            break;
        }
    }

    let (auth_opt, extra_host) = if req_hdrs.authority().is_empty() {
        (host_hdr, None)
    } else {
        (Some(req_hdrs.authority()), host_hdr)
    };

    match verify_tls_http_authority(tls_cfg, tls_conn, auth_opt, extra_host) {
        TlsHostCheck::Allowed => None,
        TlsHostCheck::BadRequest => Some(StatusCode::BAD_REQUEST),
        TlsHostCheck::Misdirected => Some(StatusCode::MISDIRECTED_REQUEST),
    }
}

/// Outcome of [`HttpServer::ready_read_buf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadBuf {
    /// The buffer is ready for a receive in this role.
    Ready(IoRole),
    /// The idle wait reached its deadline.
    TimedOut,
    /// The I/O pool had no buffer for an active connection.
    Exhausted,
}

/// A connection's write buffer, leased from the pool on first use and given back when the
/// connection parks idle.
pub(crate) struct TxSlot<'a> {
    pool: &'a IoPool<'a>,
    buf: Option<IoBuf<'a>>,
}

impl<'a> TxSlot<'a> {
    const fn new(pool: &'a IoPool<'a>) -> Self {
        Self { pool, buf: None }
    }

    pub(crate) const fn holding(pool: &'a IoPool<'a>, buf: IoBuf<'a>) -> Self {
        Self {
            pool,
            buf: Some(buf),
        }
    }

    /// `None` when the pool is exhausted.
    #[inline]
    pub(crate) fn buf_mut(&mut self) -> Option<&mut IoBuf<'a>> {
        if self.buf.is_none() {
            self.buf = self.pool.acquire_one();
        }

        self.buf.as_mut()
    }

    #[inline]
    fn release(&mut self) {
        self.buf = None;
    }

    /// Buffers the next `buf_mut` has to lease.
    #[inline]
    const fn missing(&self) -> usize {
        if self.buf.is_some() { 0 } else { 1 }
    }

    pub(crate) async fn flush_current(
        &mut self,
        ctx: ShardCtx<'a>,
        conn: &TcpConn,
        deadline: Option<Deadline>,
    ) -> bool {
        let Some(buf) = self.buf.take() else {
            return false;
        };

        if buf.is_empty() {
            self.buf = Some(buf);
            return true;
        }

        let (res, returned) = ctx.send_all(conn, buf, deadline).await;
        self.buf = Some(returned);
        res.is_ok()
    }

    async fn send_prefix_then_current(
        &mut self,
        ctx: ShardCtx<'a>,
        conn: &TcpConn,
        prefix: &[u8],
        io_pool: &'a IoPool<'a>,
        deadline: Option<Deadline>,
    ) -> bool {
        let Some(mut tmp) = io_pool.acquire_one() else {
            return false;
        };

        if tmp.put_slice(prefix).is_err() {
            return false;
        }

        let (res, _ret) = ctx.send_all(conn, tmp, deadline).await;
        if res.is_err() {
            return false;
        }

        self.flush_current(ctx, conn, deadline).await
    }

    async fn send_owned(
        &self,
        ctx: ShardCtx<'a>,
        conn: &TcpConn,
        buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> bool {
        let (res, _ret) = ctx.send_all(conn, buf, deadline).await;
        res.is_ok()
    }
}

#[inline]
fn span_bytes(buf: &[u8], span: H2Span) -> &[u8] {
    let s = usize::from(span.start);
    buf.get(s..s.saturating_add(usize::from(span.len)))
        .unwrap_or(&[])
}

fn with_response_headers<R, F>(resp_b: &ResponseBuilder<'_>, f: F) -> R
where
    F: FnOnce(&Headers<'_, 32>) -> R,
{
    let mut allow_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut allow_buf = ByteBuf::from_uninit_slice(&mut allow_raw);
    if let Some(mask) = resp_b.allow_mask
        && mask.format_allow(&mut allow_buf).is_ok()
        && let Ok(allow_str) = core::str::from_utf8(allow_buf.as_bytes())
    {
        let mut with_allow = resp_b.headers().clone();
        let _ = with_allow.append_known(WellKnownHeader::Allow, allow_str);
        f(&with_allow)
    } else {
        f(resp_b.headers())
    }
}

#[inline]
pub(crate) fn handle_peer_addr(handle: RawIoHandle) -> Option<SocketAddr> {
    match handle {
        RawIoHandle::OsFd(fd) => socket_peer_addr(fd).ok(),
        _ => None,
    }
}

#[inline]
fn normalize_request_path<'p>(
    raw_path: &'p str,
    scratch: &'p mut [MaybeUninit<u8>; 2_048],
) -> Option<&'p str> {
    if raw_path == "*"
        || !crate::router::has_unnormalized_dot_segment(
            raw_path.strip_prefix('/').unwrap_or(raw_path),
        )
    {
        return Some(raw_path);
    }

    let mut bb = ByteBuf::from_uninit_slice(scratch);
    let _ = normalize_path(raw_path, &mut bb).ok()?;
    core::str::from_utf8(bb.into_slice()).ok()
}

/// The `:authority` of a request, or its `Host` if it has none.
fn h2_authority<'h>(
    authority: &'h str,
    headers: &Headers<'h, DEFAULT_MAX_HEADERS>,
) -> Option<&'h str> {
    if authority.is_empty() {
        headers
            .get_known(WellKnownHeader::Host)
            .and_then(HeaderValue::as_str)
    } else {
        Some(authority)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_h2_handler<'a, F>(
    method_bytes: &[u8],
    scheme_str: &str,
    authority_str: &str,
    path_str: &str,
    hdrs: &Headers<'_, DEFAULT_MAX_HEADERS>,
    body: &[u8],
    peer_handle: RawIoHandle,
    observer: &ServerObserver<'a>,
    ex: &Exchange<'a>,
    resp_b: &mut ResponseBuilder<'_>,
    handler: &mut F,
) -> Option<bool>
where
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let method = Method::parse(method_bytes).ok()?;
    let (target, _) = if method == Method::Connect {
        (
            Uri::parse(authority_str).ok()?,
            carbyne_net::UriForm::Authority,
        )
    } else {
        Uri::parse_http_target(path_str).ok()?
    };

    let mut norm_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
    let clean_path = if method == Method::Connect {
        ""
    } else {
        normalize_request_path(target.path(), &mut norm_raw)?
    };

    let scheme = (!scheme_str.is_empty()).then_some(scheme_str);
    let mut joined = STATE_BUF;
    let caller = caller(hdrs, &mut joined);
    let req = Request {
        version: Version::Http2,
        method,
        scheme,
        authority: h2_authority(authority_str, hdrs),
        target,
        path: clean_path,
        query: target.query(),
        headers: hdrs,
        body,
        peer_handle,
        trace: observer.place(ex, caller),
        span: ex.span(),
    };

    handler(&req, resp_b);
    Some(method == Method::Head)
}

#[allow(clippy::too_many_arguments)]
fn finish_h2_response_into<'a>(
    session: &mut H2Session<'a>,
    bufs: BufPools<'a>,
    stream_id: u32,
    is_head: bool,
    date_hdr: Option<&[u8; 29]>,
    resp_b: &ResponseBuilder<'_>,
    ex: Exchange<'a>,
    out_buf: &mut ByteBuf<'_>,
) -> bool {
    let resp_body = resp_b.body_bytes();
    let emit_body = !is_head && !resp_b.status().forbids_body();
    let end_stream = !emit_body || resp_body.is_empty();

    let hdr_res = with_response_headers(resp_b, |hdrs| {
        session.conn.send_response_headers(
            stream_id,
            resp_b.status(),
            hdrs,
            date_hdr,
            Some(resp_body.len() as u64),
            end_stream,
            out_buf,
        )
    });

    if hdr_res.is_err() {
        let _ = session.conn.send_goaway(
            session.conn.last_peer_stream_id(),
            H2ErrorCode::InternalError,
            out_buf,
        );
        session.end_stream(ex, false);
        return false;
    }

    if !end_stream {
        let sent = session
            .conn
            .send_data(stream_id, resp_body, true, out_buf)
            .unwrap_or(0);
        if let Some(rest) = resp_body.get(sent..)
            && !rest.is_empty()
        {
            queue_pending_h2_resp(session, bufs, stream_id, rest, ex, out_buf);
            return true;
        }
    }

    session.end_stream(ex, true);
    true
}

fn queue_pending_h2_resp<'a>(
    session: &mut H2Session<'a>,
    bufs: BufPools<'a>,
    stream_id: u32,
    rem: &[u8],
    ex: Exchange<'a>,
    out_buf: &mut ByteBuf<'_>,
) {
    if !session.pending_resps.is_full()
        && let Some(mut body) = bufs.acquire(rem.len())
        && body.put_slice(rem).is_ok()
    {
        let _ = session.pending_resps.try_push(PendingH2Resp {
            stream_id,
            sent: 0,
            body,
            ex,
        });
    } else {
        session.end_stream(ex, false);
        let _ = session
            .conn
            .send_rst_stream(stream_id, H2ErrorCode::InternalError, out_buf);
    }
}

fn flush_pending_h2_resps(session: &mut H2Session<'_>, out_buf: &mut ByteBuf<'_>) -> bool {
    let mut idx = 0usize;
    let mut needs_more_out = false;
    while idx < session.pending_resps.len() {
        let mut finished = false;
        let mut remove = false;
        if let Some(entry) = session.pending_resps.as_mut_slice().get_mut(idx) {
            let h2 = &mut session.conn;
            let rem = entry.body.as_slice().get(entry.sent..).unwrap_or(&[]);
            if rem.is_empty() {
                finished = true;
            } else {
                match h2.send_data(entry.stream_id, rem, true, out_buf) {
                    Ok(n) => {
                        entry.sent += n;
                        if entry.sent >= entry.body.len() {
                            finished = true;
                        } else if n > 0 && h2.stream_send_window(entry.stream_id) > 0 {
                            needs_more_out = true;
                        }
                    }
                    Err(_) => {
                        remove = true;
                    }
                }
            }
        }

        if finished || remove {
            if let Some(done) = session.pending_resps.swap_remove(idx) {
                session.end_stream(done.ex, finished);
            }
        } else {
            idx += 1;
        }

        if out_buf.remaining() < 512 {
            break;
        }
    }

    needs_more_out
}

#[allow(clippy::too_many_arguments)]
async fn read_h1_body<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    stream: &mut StreamBuf<'a>,
    framing: BodyFraming,
    max_body_bytes: u64,
    timeout: Duration,
    bufs: BufPools<'a>,
    out: &mut IoBuf<'a>,
) -> Result<(), StatusCode> {
    let deadline = Deadline::after(ctx.now(), timeout);
    match framing {
        BodyFraming::None | BodyFraming::CloseDelimited | BodyFraming::Tunnel => Ok(()),
        BodyFraming::ContentLength(total) => {
            if total > max_body_bytes || total > (out.remaining() as u64) {
                return Err(StatusCode::CONTENT_TOO_LARGE);
            }

            let target = usize::try_from(total).map_err(|_| StatusCode::CONTENT_TOO_LARGE)?;
            while out.len() < target {
                if !stream.is_empty() {
                    let take = (target - out.len()).min(stream.readable_len());
                    out.put_slice(stream.readable().get(..take).unwrap_or(&[]))
                        .map_err(|_| StatusCode::CONTENT_TOO_LARGE)?;
                    stream.consume(take);
                    continue;
                }

                match ctx.recv_into_stream(conn, stream, deadline).await {
                    Ok(0) => return Err(StatusCode::BAD_REQUEST),
                    Ok(_) => {}
                    Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Canceled) => {
                        return Err(StatusCode::REQUEST_TIMEOUT);
                    }
                    Err(_) => return Err(StatusCode::BAD_REQUEST),
                }
            }

            Ok(())
        }
        BodyFraming::Chunked => {
            let mut dec = ChunkedDecoder::new(max_body_bytes);
            loop {
                let step = out.write_with(|bb| dec.decode(stream.readable(), bb));
                match step {
                    Ok(ChunkStep::Done { consumed, .. }) => {
                        stream.consume(consumed);
                        return Ok(());
                    }
                    Ok(ChunkStep::Progress { consumed, .. }) => {
                        stream.consume(consumed);
                    }
                    Ok(ChunkStep::NeedMore) => {
                        match ctx.recv_into_stream(conn, stream, deadline).await {
                            Ok(0) => return Err(StatusCode::BAD_REQUEST),
                            Ok(_) => {}
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    ErrorKind::TimedOut | ErrorKind::Canceled
                                ) =>
                            {
                                return Err(StatusCode::REQUEST_TIMEOUT);
                            }
                            Err(_) => return Err(StatusCode::BAD_REQUEST),
                        }
                    }
                    Ok(ChunkStep::OutputFull) => {
                        if !bufs.grow(out) {
                            return Err(StatusCode::CONTENT_TOO_LARGE);
                        }
                    }
                    Err(H1Error::BodyTooLarge | H1Error::Capacity) => {
                        return Err(StatusCode::CONTENT_TOO_LARGE);
                    }
                    Err(_) => return Err(StatusCode::BAD_REQUEST),
                }
            }
        }
    }
}

fn parse_ws_upgrade_head_sync(
    readable: &[u8],
    limits: &HttpLimits,
) -> Result<Option<(usize, InlineStr<128>, InlineStr<28>)>, WsError> {
    let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    match parse_request_head_into(readable, &mut hdrs, limits) {
        Ok(H1ParseStatus::NeedMore) => Ok(None),
        Ok(H1ParseStatus::Complete { head, head_len }) => {
            let accept = validate_ws_upgrade_request(head.method, &hdrs)?;
            let mut path = InlineStr::<128>::new();
            path.try_push_str(head.target.as_str())
                .map_err(|_| WsError::BufferFull)?;
            Ok(Some((head_len, path, accept)))
        }
        Ok(H1ParseStatus::H2PriorKnowledge) | Err(_) => Err(WsError::InvalidHandshake),
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_h1_body_tls<'a>(
    ctx: ShardCtx<'a>,
    io_pool: &'a IoPool<'a>,
    tls: &mut TlsStream<'_>,
    stream: &mut StreamBuf<'a>,
    framing: BodyFraming,
    max_body_bytes: u64,
    timeout: Duration,
    bufs: BufPools<'a>,
    out: &mut IoBuf<'a>,
) -> Result<(), StatusCode> {
    let deadline = Deadline::after(ctx.now(), timeout);
    match framing {
        BodyFraming::None | BodyFraming::CloseDelimited | BodyFraming::Tunnel => Ok(()),
        BodyFraming::ContentLength(total) => {
            if total > max_body_bytes || total > (out.remaining() as u64) {
                return Err(StatusCode::CONTENT_TOO_LARGE);
            }

            let target = usize::try_from(total).map_err(|_| StatusCode::CONTENT_TOO_LARGE)?;
            while out.len() < target {
                if !stream.is_empty() {
                    let take = (target - out.len()).min(stream.readable_len());
                    out.put_slice(stream.readable().get(..take).unwrap_or(&[]))
                        .map_err(|_| StatusCode::CONTENT_TOO_LARGE)?;
                    stream.consume(take);
                    continue;
                }

                match tls.read_into_stream(ctx, io_pool, stream, deadline).await {
                    Ok(0) => return Err(StatusCode::BAD_REQUEST),
                    Ok(_) => {}
                    Err(carbyne_tls::TlsStreamError::Io(e))
                        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Canceled) =>
                    {
                        return Err(StatusCode::REQUEST_TIMEOUT);
                    }
                    Err(_) => return Err(StatusCode::BAD_REQUEST),
                }
            }

            Ok(())
        }
        BodyFraming::Chunked => {
            let mut dec = ChunkedDecoder::new(max_body_bytes);
            loop {
                let step = out.write_with(|bb| dec.decode(stream.readable(), bb));
                match step {
                    Ok(ChunkStep::Done { consumed, .. }) => {
                        stream.consume(consumed);
                        return Ok(());
                    }
                    Ok(ChunkStep::Progress { consumed, .. }) => {
                        stream.consume(consumed);
                    }
                    Ok(ChunkStep::NeedMore) => {
                        match tls.read_into_stream(ctx, io_pool, stream, deadline).await {
                            Ok(0) => return Err(StatusCode::BAD_REQUEST),
                            Ok(_) => {}
                            Err(carbyne_tls::TlsStreamError::Io(e))
                                if matches!(
                                    e.kind(),
                                    ErrorKind::TimedOut | ErrorKind::Canceled
                                ) =>
                            {
                                return Err(StatusCode::REQUEST_TIMEOUT);
                            }
                            Err(_) => return Err(StatusCode::BAD_REQUEST),
                        }
                    }
                    Ok(ChunkStep::OutputFull) => {
                        if !bufs.grow(out) {
                            return Err(StatusCode::CONTENT_TOO_LARGE);
                        }
                    }
                    Err(H1Error::BodyTooLarge | H1Error::Capacity) => {
                        return Err(StatusCode::CONTENT_TOO_LARGE);
                    }
                    Err(_) => return Err(StatusCode::BAD_REQUEST),
                }
            }
        }
    }
}
