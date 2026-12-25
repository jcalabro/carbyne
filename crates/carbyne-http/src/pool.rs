//! Shard-local, arena-backed, bounded HTTP/1.1 + HTTPS + HTTP/2 connection pool (`ConnPool`).
//!
//! Integrates directly with `carbyne-dns` (async stub resolver + `DnsSocketFactory`),
//! `carbyne-tls` (PQ-first `X25519MLKEM768` + ALPN `h2`/`http/1.1`), `carbyne-ops` counters,
//! and explicit `Clock` + `SecureRng` for 100% deterministic simulation under `carbyne-sim`.

// An `async fn` keeps its arguments twice, and these futures are large already.
#![allow(clippy::manual_async_fn)]

use core::cell::{OnceCell, RefCell};
use core::slice;

use carbyne_alloc::{AllocError, Arena, Lease, Pool};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::InlineVec;
use carbyne_dns::{DnsIo, DnsResolver, DnsSocketFactory, MAX_CACHED_IPS};
use carbyne_io::{IoPool, ShutdownHow, TcpConn};
use carbyne_net::{IpAddr, SocketAddr};
use carbyne_ops::semconv::{HTTP_CLIENT_POOL_CLOSED_CONNECTIONS, HTTP_CLIENT_POOL_LOOKUPS};
use carbyne_ops::{ShardTelemetry, SpanRecord, TraceContext};
use carbyne_rand::SecureRng;
use carbyne_runtime::ShardCtx;
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::{Clock, Deadline, Duration, Instant, UnixTimestamp};
use carbyne_tls::{
    ArenaTlsExt, ClientConfig as TlsClientConfig, HandshakeTimer, ServerName, SessionTicketStore,
    TlsConn, TlsError, TlsPools, TlsRxScratch, TlsSessionCache, TlsStream,
};

use crate::client::{
    CapturedRespHeaders, ClientError, ClientRequest, ClientResponse, MAX_H2_BATCH_STREAMS,
    TransportRef, h1_request_transport_inner, h2_request_transport_inner,
    https2_request_batch_inner,
};
use crate::h2::{H2Connection, H2Role};
use crate::observe::{Attempts, OpenConnection};
use crate::trace::place;
use crate::types::{HttpLimits, Method, StatusCode, Version};

/// Configuration for [`ConnPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnPoolConfig {
    /// Maximum idle connections retained across all origins.
    pub max_idle_conns: u32,

    /// Idle TTL after which cached keep-alive/H2 connections are evicted.
    pub idle_ttl: Duration,

    /// Connect + TLS handshake timeout when dialing a new origin connection.
    pub dial_timeout: Duration,

    /// HTTP/2 limits used for ALPN-negotiated `h2` connections.
    pub h2_limits: HttpLimits,

    /// Whether to carve TLS 1.3 session/handshake/RX pools and session cache from the arena.
    pub enable_tls: bool,

    /// Whether to carve an HTTP/2 connection pool from the arena (requires `enable_tls`).
    pub enable_h2: bool,
}

impl Default for ConnPoolConfig {
    fn default() -> Self {
        Self {
            max_idle_conns: 8,
            idle_ttl: Duration::from_secs_saturating(30),
            dial_timeout: Duration::from_secs_saturating(5),
            h2_limits: HttpLimits::STANDARD,
            enable_tls: true,
            enable_h2: true,
        }
    }
}

impl ConnPoolConfig {
    /// Lightweight cleartext HTTP/1.1-only pool configuration that skips carving TLS and HTTP/2
    /// pools from the arena.
    #[must_use]
    #[inline]
    pub const fn cleartext_http1(max_idle_conns: u32) -> Self {
        Self {
            max_idle_conns,
            idle_ttl: Duration::from_secs_saturating(30),
            dial_timeout: Duration::from_secs_saturating(5),
            h2_limits: HttpLimits::STANDARD,
            enable_tls: false,
            enable_h2: false,
        }
    }
}

/// Explicit I/O, DNS, TLS, and wall-clock capabilities passed to [`ConnPool`] requests.
///
/// Monotonic time is read from `ctx.now()`; `clock` provides wall-clock [`UnixTimestamp`] for
/// TLS certificate validity and session ticket expiration.
pub struct PoolIo<'rt, 'c, 'a, F: DnsSocketFactory + ?Sized, C: Clock + ?Sized> {
    pub ctx: ShardCtx<'rt>,
    pub io_pool: &'rt IoPool<'rt>,
    pub socket_factory: &'c F,
    pub clock: &'c C,
    pub dns: Option<(&'c DnsResolver<'a>, &'c DnsIo<'rt, 'c, F>)>,
    pub tls_cfg: Option<&'c TlsClientConfig<'c>>,
}

impl<F: DnsSocketFactory + ?Sized, C: Clock + ?Sized> Clone for PoolIo<'_, '_, '_, F, C> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<F: DnsSocketFactory + ?Sized, C: Clock + ?Sized> Copy for PoolIo<'_, '_, '_, F, C> {}

impl<F: DnsSocketFactory + ?Sized, C: Clock + ?Sized> core::fmt::Debug
    for PoolIo<'_, '_, '_, F, C>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PoolIo")
            .field("has_dns", &self.dns.is_some())
            .field("has_tls", &self.tls_cfg.is_some())
            .finish_non_exhaustive()
    }
}

impl<'rt, 'c, 'a, F: DnsSocketFactory + ?Sized, C: Clock + ?Sized> PoolIo<'rt, 'c, 'a, F, C> {
    #[must_use]
    #[inline]
    pub const fn new(
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        socket_factory: &'c F,
        clock: &'c C,
    ) -> Self {
        Self {
            ctx,
            io_pool,
            socket_factory,
            clock,
            dns: None,
            tls_cfg: None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn with_dns(
        mut self,
        resolver: &'c DnsResolver<'a>,
        dns_io: &'c DnsIo<'rt, 'c, F>,
    ) -> Self {
        self.dns = Some((resolver, dns_io));
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_tls(mut self, tls_cfg: &'c TlsClientConfig<'c>) -> Self {
        self.tls_cfg = Some(tls_cfg);
        self
    }
}

/// Snapshot of [`ConnPool`] observability counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnPoolStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub stale_drops: u64,
    pub tls_handshakes: u64,
    pub tls_resumptions: u64,
    pub idle_conns: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PoolKey {
    is_tls: bool,
    port: u16,
    host: InlineStr<253>,
}

impl PoolKey {
    fn build(is_tls: bool, host: &str, port: u16) -> Result<Self, ClientError> {
        let mut h = InlineStr::<253>::new();
        h.try_push_str(host).map_err(|_| ClientError::Capacity)?;
        h.make_ascii_lowercase();

        Ok(Self {
            is_tls,
            port,
            host: h,
        })
    }
}

struct PooledSlot<'a> {
    key: PoolKey,
    tcp: Option<TcpConn>,
    tls: Option<Lease<'a, TlsConn>>,
    h2: Option<Lease<'a, H2Connection>>,
    last_used: Instant,
    open: Option<OpenConnection<'a>>,
}

impl<'a> PooledSlot<'a> {
    #[inline]
    fn into_close_parts(self) -> (Option<TcpConn>, Option<Lease<'a, TlsConn>>) {
        let Self {
            key: _,
            tcp,
            tls,
            h2: _,
            last_used: _,
            open: _,
        } = self;

        (tcp, tls)
    }
}

impl core::fmt::Debug for PooledSlot<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PooledSlot")
            .field("key", &self.key)
            .field("is_tls", &self.tls.is_some())
            .field("is_h2", &self.h2.is_some())
            .field("last_used", &self.last_used)
            .finish_non_exhaustive()
    }
}

/// Target origin specification for [`ConnPool::send`].
#[derive(Debug, Clone, Copy)]
pub struct Origin<'a> {
    pub host: &'a str,
    pub port: u16,
    pub tls: bool,
}

impl<'a> Origin<'a> {
    #[must_use]
    #[inline]
    pub const fn http(host: &'a str, port: u16) -> Self {
        Self {
            host,
            port,
            tls: false,
        }
    }

    #[must_use]
    #[inline]
    pub const fn https(host: &'a str, port: u16) -> Self {
        Self {
            host,
            port,
            tls: true,
        }
    }

    /// Constructs an [`Origin`] directly from a parsed [`carbyne_net::Authority`] and TLS flag,
    /// applying default HTTP (`80`) or HTTPS (`443`) port when omitted.
    #[must_use]
    #[inline]
    pub const fn from_authority(auth: &carbyne_net::Authority<'a>, tls: bool) -> Self {
        let port = match auth.port() {
            Some(p) => p,
            None if tls => 443,
            None => 80,
        };

        Self {
            host: auth.host_str(),
            port,
            tls,
        }
    }

    /// Constructs an [`Origin`] directly from a parsed absolute [`carbyne_net::Uri`] (`http://` or `https://`).
    #[must_use]
    pub fn from_uri(uri: &carbyne_net::Uri<'a>) -> Option<Self> {
        let scheme = uri.scheme()?;
        let tls = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return None;
        };

        let auth = uri.authority()?;
        Some(Self::from_authority(&auth, tls))
    }
}

/// Why an idle connection was closed, as a place in
/// [`carbyne_ops::semconv::POOL_CLOSE_REASONS`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseReason {
    Idle,
    Full,
    Stale,
}

#[derive(Default)]
struct ConnPoolCounters {
    hits: u64,
    misses: u64,
    evictions: u64,
    stale_drops: u64,
    tls_handshakes: u64,
    tls_resumptions: u64,
}

/// Shard-local bounded HTTP/1.1, HTTPS, and HTTP/2 connection pool backed by an [`Arena`].
///
/// Request methods take `&self`, enabling multiple concurrent in-flight requests on a shard.
pub struct ConnPool<'a> {
    cfg: ConnPoolConfig,
    slots: RefCell<&'a mut [Option<PooledSlot<'a>>]>,
    tls_pools: Option<&'a TlsPools<'a>>,
    tls_session_cache: Option<&'a RefCell<TlsSessionCache<'a>>>,
    h2_pool: Option<&'a Pool<'a, H2Connection>>,
    counters: RefCell<ConnPoolCounters>,
    tel: OnceCell<ShardTelemetry<'a>>,
}

impl core::fmt::Debug for ConnPool<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnPool")
            .field("capacity", &self.slots.borrow().len())
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl<'a> ConnPool<'a> {
    /// Carves a bounded [`ConnPool`] from `arena`, skipping TLS and HTTP/2 pool carving when
    /// disabled in [`ConnPoolConfig`].
    pub fn new_in(arena: &mut Arena<'a>, cfg: ConnPoolConfig) -> Result<Self, AllocError> {
        let cap = cfg.max_idle_conns.max(1);
        let slots = arena.alloc_with(cap as usize, |_| None)?;
        // +1 headroom so an in-flight request can dial even when all idle slots are occupied.
        let max_sess = cap.saturating_add(1);

        let (tls_pools, tls_session_cache) = if cfg.enable_tls {
            let max_hs = cap.min(16).saturating_add(1);
            let max_rx = cap.min(16).saturating_add(1);
            let tls_pools_val = arena.carve_tls_pools(max_sess, max_hs, max_rx)?;
            let sess_cache_val =
                TlsSessionCache::new_in(arena, (cap as usize).saturating_mul(2).max(8))?;
            let tp: &'a TlsPools<'a> = arena.alloc_val(tls_pools_val)?;
            let sc: &'a RefCell<TlsSessionCache<'a>> =
                arena.alloc_val(RefCell::new(sess_cache_val))?;
            (Some(tp), Some(sc))
        } else {
            (None, None)
        };

        let h2_pool = if cfg.enable_tls && cfg.enable_h2 {
            let h2_pool_val = arena.carve_pool::<H2Connection>(max_sess)?;
            let hp: &'a Pool<'a, H2Connection> = arena.alloc_val(h2_pool_val)?;
            Some(hp)
        } else {
            None
        };

        Ok(Self {
            cfg,
            slots: RefCell::new(slots),
            tls_pools,
            tls_session_cache,
            h2_pool,
            counters: RefCell::new(ConnPoolCounters::default()),
            tel: OnceCell::new(),
        })
    }

    /// Reports requests as `http.client.request.duration`, and the pool's connections and TLS
    /// handshakes as further metrics of [`carbyne_ops::semconv`]. If the shard traces, requests
    /// and handshakes get spans. Call it before the first request; a second call does nothing.
    ///
    /// A request that is sent again on a new connection counts as two. Both end when the whole
    /// response is here.
    ///
    /// The resolver in [`PoolIo`] is observed on its own, with [`DnsResolver::observe`].
    pub fn observe(&self, tel: ShardTelemetry<'a>) {
        let _ = self.tel.set(tel);
    }

    #[inline]
    fn start<'t, 'rt, const N: usize>(
        &'t self,
        ctx: ShardCtx<'rt>,
        origin: Origin<'_>,
        reqs: &'t [ClientRequest<'t>],
        resends: u32,
    ) -> Attempts<'t, 'rt, N> {
        Attempts::start(ctx, self.tel.get(), origin, reqs, resends)
    }

    fn count_lookup(&self, hit: bool) {
        let mut counters = self.counters.borrow_mut();
        if hit {
            counters.hits += 1;
        } else {
            counters.misses += 1;
        }

        if let Some(tel) = self.tel.get() {
            tel.counter(HTTP_CLIENT_POOL_LOOKUPS, [u64::from(hit)])
                .inc();
        }
    }

    fn count_closed(&self, reason: CloseReason) {
        let mut counters = self.counters.borrow_mut();
        if reason == CloseReason::Stale {
            counters.stale_drops += 1;
        } else {
            counters.evictions += 1;
        }

        if let Some(tel) = self.tel.get() {
            tel.counter(HTTP_CLIENT_POOL_CLOSED_CONNECTIONS, [reason as u64])
                .inc();
        }
    }

    /// Returns a snapshot of pool hit/miss/eviction/TLS metrics.
    #[must_use]
    pub fn stats(&self) -> ConnPoolStats {
        let idle_conns = self.slots.borrow().iter().filter(|s| s.is_some()).count();
        let c = self.counters.borrow();
        ConnPoolStats {
            hits: c.hits,
            misses: c.misses,
            evictions: c.evictions,
            stale_drops: c.stale_drops,
            tls_handshakes: c.tls_handshakes,
            tls_resumptions: c.tls_resumptions,
            idle_conns,
        }
    }

    /// Evicts any idle connection whose `last_used + idle_ttl <= now`.
    pub async fn evict_expired<'rt>(
        &self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        now: Instant,
    ) {
        let ttl_ns = self.cfg.idle_ttl.as_nanos();
        while let Some(slot) = self.take_one_expired(now, ttl_ns) {
            self.count_closed(CloseReason::Idle);
            let (tcp, tls) = slot.into_close_parts();
            close_conn_parts(ctx, io_pool, tcp, tls).await;
        }
    }

    /// Cleanly shuts down and closes every idle connection currently retained in the pool.
    pub async fn close_all_idle<'rt>(&self, ctx: ShardCtx<'rt>, io_pool: &'rt IoPool<'rt>) {
        while let Some(slot) = self.take_one_idle() {
            let (tcp, tls) = slot.into_close_parts();
            close_conn_parts(ctx, io_pool, tcp, tls).await;
        }
    }

    /// Sends an HTTP/HTTPS request using a pooled idle connection if available, otherwise dials
    /// via `io.dns` (or IP literal) + `io.socket_factory` + PQ-first `carbyne-tls` (with ALPN `h2`/`http/1.1`).
    ///
    /// Automatically drops and re-dials once if a reused idle connection was closed/RST by the peer
    /// on an idempotent HTTP method (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`).
    #[allow(clippy::too_many_lines)]
    pub fn send<F, C>(
        &self,
        io: &PoolIo<'_, '_, '_, F, C>,
        rng: &mut SecureRng,
        origin: Origin<'_>,
        req: &ClientRequest<'_>,
        resp_body_out: &mut ByteBuf<'_>,
    ) -> impl Future<Output = Result<ClientResponse, ClientError>>
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        async move {
            let now_mono = io.ctx.now();
            self.evict_expired(io.ctx, io.io_pool, now_mono).await;
            validate_origin_host(origin)?;

            let mut try_reuse = true;
            loop {
                let resends = u32::from(!try_reuse);
                let mut attempt = self.start::<1>(io.ctx, origin, slice::from_ref(req), resends);
                let (mut slot, is_fresh) = if try_reuse
                    && let Some(s) = self.take_matching(origin.tls, origin.host, origin.port)
                {
                    self.count_lookup(true);
                    (s, false)
                } else {
                    if try_reuse {
                        self.count_lookup(false);
                    }

                    let s = self
                        .resolve_and_dial(io, rng, origin, attempt.span(0))
                        .await
                        .inspect_err(|&err| attempt.fail(err))?;
                    (s, true)
                };
                attempt.connected(slot.tcp.as_ref());

                let saved_body_len = resp_body_out.len();
                let tls_exec = self.tls_pools.zip(self.tls_session_cache).map(|(tp, sc)| {
                    let store: &dyn SessionTicketStore =
                        io.tls_cfg.and_then(|c| c.session_cache).unwrap_or(sc);
                    (&tp.rx_scratch, store, io.clock.unix_now())
                });

                match execute_on_slot(
                    io.ctx,
                    io.io_pool,
                    tls_exec,
                    &mut slot,
                    is_fresh,
                    origin,
                    req,
                    attempt.span(0),
                    self.tel.get(),
                    resp_body_out,
                )
                .await
                {
                    Ok(resp) => {
                        attempt.finish(0, resp.version, resp.status);
                        let to_close = if resp.keep_alive {
                            slot.last_used = io.ctx.now();
                            self.put_slot_sync(slot)
                        } else {
                            Some(slot)
                        };

                        if let Some(victim) = to_close {
                            let (tcp, tls) = victim.into_close_parts();
                            close_conn_parts(io.ctx, io.io_pool, tcp, tls).await;
                        }

                        return Ok(resp);
                    }
                    Err(err) => {
                        attempt.fail(err);
                        let (tcp, tls) = slot.into_close_parts();
                        close_conn_parts(io.ctx, io.io_pool, tcp, tls).await;
                        let is_stale = matches!(err, ClientError::UnexpectedEof)
                            || matches!(
                                err,
                                ClientError::Io(e)
                                    if matches!(
                                        e.kind(),
                                        ErrorKind::ConnectionReset
                                            | ErrorKind::BrokenPipe
                                            | ErrorKind::NotConnected
                                    )
                            );

                        if !is_fresh
                            && is_stale
                            && is_idempotent(req.method)
                            && resp_body_out.len() == saved_body_len
                        {
                            self.count_closed(CloseReason::Stale);
                            try_reuse = false;
                            continue;
                        }

                        return Err(err);
                    }
                }
            }
        }
    }

    /// Sends a batch of HTTP/HTTPS requests to `origin`, multiplexing them concurrently as
    /// parallel HTTP/2 streams on a single pooled PQ-first TLS 1.3 connection when ALPN `h2`
    /// is negotiated (falling back sequentially over the pooled connection for HTTP/1.1).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn send_h2_batch<F, C>(
        &self,
        io: &PoolIo<'_, '_, '_, F, C>,
        rng: &mut SecureRng,
        origin: Origin<'_>,
        reqs: &[ClientRequest<'_>],
        statuses_out: &mut [StatusCode],
        bodies_out: &mut [ByteBuf<'_>],
    ) -> impl Future<Output = Result<usize, ClientError>>
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        async move {
            if reqs.is_empty() {
                return Ok(0);
            }

            self.evict_expired(io.ctx, io.io_pool, io.ctx.now()).await;
            validate_origin_host(origin)?;

            let mut slot_opt: Option<PooledSlot<'a>> = None;
            let mut is_fresh = false;
            let mut next_idx = 0usize;
            let mut batch_err: Option<ClientError> = None;

            let mut attempts = self.start::<MAX_H2_BATCH_STREAMS>(io.ctx, origin, reqs, 0);

            while next_idx < reqs.len() {
                if slot_opt.is_none() {
                    if next_idx == 0
                        && let Some(s) = self.take_matching(origin.tls, origin.host, origin.port)
                    {
                        self.count_lookup(true);
                        slot_opt = Some(s);
                        is_fresh = false;
                    } else {
                        self.count_lookup(false);
                        let dialed = self
                            .resolve_and_dial(io, rng, origin, attempts.span(0))
                            .await;
                        match dialed {
                            Ok(s) => {
                                slot_opt = Some(s);
                                is_fresh = true;
                            }
                            Err(e) => {
                                batch_err = Some(e);
                                break;
                            }
                        }
                    }
                }

                if next_idx == 0
                    && slot_opt
                        .as_ref()
                        .is_some_and(|s| s.tls.is_some() && s.h2.is_some())
                {
                    let Some(slot_ref) = slot_opt.as_mut() else {
                        batch_err = Some(ClientError::UnexpectedEof);
                        break;
                    };

                    attempts.connected(slot_ref.tcp.as_ref());
                    let Some(tcp_tmp) = slot_ref.tcp.take() else {
                        batch_err = Some(ClientError::UnexpectedEof);
                        break;
                    };

                    let (Some(tls_lease), Some(h2), Some(tls_pools), Some(sess_cache)) = (
                        slot_ref.tls.as_mut(),
                        slot_ref.h2.as_mut(),
                        self.tls_pools,
                        self.tls_session_cache,
                    ) else {
                        batch_err = Some(ClientError::UnexpectedEof);
                        break;
                    };

                    let mut tls_stream = match TlsStream::from_established_pooled(
                        tcp_tmp,
                        tls_lease,
                        &tls_pools.rx_scratch,
                    ) {
                        Ok(ts) => ts,
                        Err(e) => {
                            batch_err = Some(e.into());
                            break;
                        }
                    };

                    let ticket_store: &dyn SessionTicketStore = io
                        .tls_cfg
                        .and_then(|c| c.session_cache)
                        .unwrap_or(sess_cache);
                    tls_stream.set_ticket_sink(ticket_store, io.clock.unix_now(), origin.port);
                    let r = https2_request_batch_inner(
                        io.ctx,
                        &mut tls_stream,
                        io.io_pool,
                        h2,
                        is_fresh,
                        Some(origin),
                        reqs,
                        &mut attempts,
                        statuses_out,
                        bodies_out,
                    )
                    .await;
                    let (tcp_back, _) = tls_stream.into_inner();
                    slot_ref.tcp = Some(tcp_back);

                    match r {
                        Ok(_) => next_idx = reqs.len(),
                        Err(e) => batch_err = Some(e),
                    }

                    break;
                }

                // This connection takes one request at a time.
                if next_idx == 0 {
                    attempts.keep_first();
                } else {
                    let rest = reqs.get(next_idx..=next_idx).unwrap_or(&[]);
                    attempts = self.start(io.ctx, origin, rest, 0);
                }

                let (Some(req), Some(body), Some(slot_ref)) = (
                    reqs.get(next_idx),
                    bodies_out.get_mut(next_idx),
                    slot_opt.as_mut(),
                ) else {
                    batch_err = Some(ClientError::Capacity);
                    break;
                };
                attempts.connected(slot_ref.tcp.as_ref());

                let tls_exec = self.tls_pools.zip(self.tls_session_cache).map(|(tp, sc)| {
                    let store: &dyn SessionTicketStore =
                        io.tls_cfg.and_then(|c| c.session_cache).unwrap_or(sc);
                    (&tp.rx_scratch, store, io.clock.unix_now())
                });

                let sent = execute_inner_on_slot(
                    io.ctx,
                    io.io_pool,
                    tls_exec,
                    slot_ref,
                    is_fresh,
                    origin,
                    req,
                    attempts.span(0),
                    self.tel.get(),
                    None,
                    body,
                )
                .await;
                match sent {
                    Ok((version, status, _, keep_alive)) => {
                        attempts.finish(0, version, status);
                        is_fresh = false;
                        if let Some(st) = statuses_out.get_mut(next_idx) {
                            *st = status;
                        }

                        next_idx += 1;
                        if !keep_alive && let Some(closed) = slot_opt.take() {
                            let (tcp, tls) = closed.into_close_parts();
                            close_conn_parts(io.ctx, io.io_pool, tcp, tls).await;
                        }
                    }
                    Err(e) => {
                        batch_err = Some(e);
                        break;
                    }
                }
            }

            if let Some(err) = batch_err {
                attempts.fail(err);
                if let Some(s) = slot_opt {
                    let (tcp, tls) = s.into_close_parts();
                    close_conn_parts(io.ctx, io.io_pool, tcp, tls).await;
                }

                Err(err)
            } else {
                if let Some(mut s) = slot_opt {
                    s.last_used = io.ctx.now();
                    if let Some(victim) = self.put_slot_sync(s) {
                        let (tcp, tls) = victim.into_close_parts();
                        close_conn_parts(io.ctx, io.io_pool, tcp, tls).await;
                    }
                }

                Ok(next_idx)
            }
        }
    }

    fn resolve_and_dial<F, C>(
        &self,
        io: &PoolIo<'_, '_, '_, F, C>,
        rng: &mut SecureRng,
        origin: Origin<'_>,
        cause: Option<&SpanRecord<'_>>,
    ) -> impl Future<Output = Result<PooledSlot<'a>, ClientError>>
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        async move {
            let unbracketed = strip_ipv6_brackets(origin.host);
            let mut ips: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
            if let Ok(lit) = IpAddr::parse_str(unbracketed) {
                let _ = ips.try_push(lit);
            } else {
                let Some((resolver, dns_io)) = io.dns else {
                    return Err(ClientError::Io(OsError::invalid_input()));
                };

                let _ = resolver
                    .resolve_ips(dns_io, rng, unbracketed, &mut ips)
                    .await
                    .map_err(ClientError::Dns)?;
            }

            let mut last_err = ClientError::Io(OsError::from_carbyne(ErrorKind::HostUnreachable));
            for &ip in ips.as_slice() {
                match self.dial_ip(io, rng, origin, cause, ip).await {
                    Ok(slot) => return Ok(slot),
                    Err(e) => last_err = e,
                }
            }

            Err(last_err)
        }
    }

    fn dial_ip<F, C>(
        &self,
        io: &PoolIo<'_, '_, '_, F, C>,
        rng: &mut SecureRng,
        origin: Origin<'_>,
        cause: Option<&SpanRecord<'_>>,
        ip: IpAddr,
    ) -> impl Future<Output = Result<PooledSlot<'a>, ClientError>>
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        async move {
            let dst_addr = SocketAddr::new(ip, origin.port);
            let tcp = io
                .socket_factory
                .open_tcp(dst_addr.version())
                .map_err(ClientError::Io)?;
            let dial_dl = Deadline::after(io.ctx.now(), self.cfg.dial_timeout);

            if let Err(err) = io.ctx.connect(&tcp, dst_addr, dial_dl).await {
                let _ = io.ctx.close_raw(tcp.into_raw(), None).await;
                return Err(ClientError::Io(err));
            }

            if origin.tls {
                let (Some(tls_pools), Some(tls_session_cache)) =
                    (self.tls_pools, self.tls_session_cache)
                else {
                    let _ = io.ctx.close_raw(tcp.into_raw(), None).await;
                    return Err(ClientError::Tls(TlsError::Internal));
                };

                let Some(base_cfg) = io.tls_cfg else {
                    let _ = io.ctx.close_raw(tcp.into_raw(), None).await;
                    return Err(ClientError::Tls(TlsError::Internal));
                };

                let server_name = match ServerName::parse(origin.host) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = io.ctx.close_raw(tcp.into_raw(), None).await;
                        return Err(ClientError::Tls(TlsError::X509(e)));
                    }
                };

                let Some(mut tls_lease) = tls_pools.acquire_session() else {
                    let _ = io.ctx.close_raw(tcp.into_raw(), None).await;
                    return Err(ClientError::PoolExhausted);
                };

                self.counters.borrow_mut().tls_handshakes += 1;
                let now_unix = io.clock.unix_now();
                let dial_cfg = build_pool_dial_tls_cfg(base_cfg, tls_session_cache, origin.port);
                let timer = self.tel.get().map(|&tel| {
                    let parent = place(Some(tel), cause, TraceContext::NONE);
                    HandshakeTimer::client(io.ctx, tel, parent)
                });
                let connected = TlsStream::connect_pooled(
                    io.ctx,
                    io.io_pool,
                    tcp,
                    &mut tls_lease,
                    tls_pools,
                    &dial_cfg,
                    &server_name,
                    now_unix,
                    rng,
                    dial_dl,
                )
                .await;
                if let Some(timer) = timer {
                    timer.finish(&connected);
                }

                let mut tls_stream = connected?;
                if is_tls_resumed(&tls_stream) {
                    self.counters.borrow_mut().tls_resumptions += 1;
                }

                let alpn_h2 = is_tls_alpn_h2(&tls_stream);
                let h2 = if alpn_h2 {
                    let Some(h2_lease) = self
                        .h2_pool
                        .and_then(|hp| acquire_client_h2(hp, self.cfg.h2_limits))
                    else {
                        let dl =
                            Deadline::after(io.ctx.now(), Duration::from_millis_saturating(250));
                        let _ = tls_stream.shutdown(io.ctx, io.io_pool, dl).await;
                        let (tcp_back, _) = tls_stream.into_inner();
                        let _ = io.ctx.shutdown(&tcp_back, ShutdownHow::Write, None).await;
                        let _ = io.ctx.close_raw(tcp_back.into_raw(), None).await;
                        return Err(ClientError::PoolExhausted);
                    };

                    Some(h2_lease)
                } else {
                    None
                };

                let (tcp_back, _) = tls_stream.into_inner();
                self.new_slot(origin, tcp_back, Some(tls_lease), h2, io.ctx.now())
            } else {
                self.new_slot(origin, tcp, None, None, io.ctx.now())
            }
        }
    }

    #[inline(never)]
    fn new_slot(
        &self,
        origin: Origin<'_>,
        tcp: TcpConn,
        tls: Option<Lease<'a, TlsConn>>,
        h2: Option<Lease<'a, H2Connection>>,
        last_used: Instant,
    ) -> Result<PooledSlot<'a>, ClientError> {
        let key = PoolKey::build(origin.tls, origin.host, origin.port)?;
        Ok(PooledSlot {
            key,
            tcp: Some(tcp),
            tls,
            h2,
            last_used,
            open: self
                .tel
                .get()
                .map(|&tel| OpenConnection::active(tel, origin)),
        })
    }

    fn take_one_expired(&self, now: Instant, ttl_ns: u64) -> Option<PooledSlot<'a>> {
        for slot_opt in self.slots.borrow_mut().iter_mut() {
            let expired = slot_opt
                .as_ref()
                .is_some_and(|s| now.as_nanos().saturating_sub(s.last_used.as_nanos()) >= ttl_ns);
            if expired {
                return slot_opt.take();
            }
        }

        None
    }

    fn take_one_idle(&self) -> Option<PooledSlot<'a>> {
        for slot_opt in self.slots.borrow_mut().iter_mut() {
            if slot_opt.is_some() {
                return slot_opt.take();
            }
        }

        None
    }

    fn take_matching(&self, is_tls: bool, host: &str, port: u16) -> Option<PooledSlot<'a>> {
        for slot_opt in self.slots.borrow_mut().iter_mut() {
            if slot_opt.as_ref().is_some_and(|s| {
                s.key.is_tls == is_tls
                    && s.key.port == port
                    && s.key.host.as_str().eq_ignore_ascii_case(host)
            }) {
                if let Some(open) = slot_opt.as_mut().and_then(|s| s.open.as_mut()) {
                    open.set_idle(false);
                }

                return slot_opt.take();
            }
        }

        None
    }

    /// Inserts `slot` into the pool, returning an LRU-evicted victim to close (if full).
    fn put_slot_sync(&self, mut slot: PooledSlot<'a>) -> Option<PooledSlot<'a>> {
        if let Some(open) = &mut slot.open {
            open.set_idle(true);
        }

        let mut slots = self.slots.borrow_mut();
        for s in slots.iter_mut() {
            if s.is_none() {
                *s = Some(slot);
                return None;
            }
        }

        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        for (i, s) in slots.iter().enumerate() {
            if let Some(entry) = s
                && entry.last_used.as_nanos() < oldest_ts
            {
                oldest_ts = entry.last_used.as_nanos();
                oldest_idx = i;
            }
        }

        if let Some(victim_opt) = slots.get_mut(oldest_idx) {
            if let Some(victim) = victim_opt.replace(slot) {
                self.count_closed(CloseReason::Full);
                return Some(victim);
            }

            None
        } else {
            Some(slot)
        }
    }
}

const fn is_idempotent(m: Method<'_>) -> bool {
    matches!(
        m,
        Method::Get | Method::Head | Method::Put | Method::Delete | Method::Options
    )
}

pub(crate) fn strip_ipv6_brackets(host: &str) -> &str {
    if host.len() >= 2 && host.starts_with('[') && host.ends_with(']') {
        host.get(1..host.len() - 1).unwrap_or(host)
    } else {
        host
    }
}

#[inline(never)]
fn validate_origin_host(origin: Origin<'_>) -> Result<(), ClientError> {
    format_origin_host(origin).map(|_| ())
}

#[inline(never)]
fn build_pool_dial_tls_cfg<'c>(
    base: &TlsClientConfig<'c>,
    fallback_cache: &'c RefCell<TlsSessionCache<'_>>,
    port: u16,
) -> TlsClientConfig<'c> {
    let mut out = base.clone().with_session_cache_port(port);
    if out.enable_psk && out.session_cache.is_none() {
        out.session_cache = Some(fallback_cache);
    }

    out
}

#[inline(never)]
fn is_tls_resumed(tls_stream: &TlsStream<'_>) -> bool {
    tls_stream.handshake_info().is_some_and(|i| i.resumed)
}

#[inline(never)]
fn is_tls_alpn_h2(tls_stream: &TlsStream<'_>) -> bool {
    tls_stream
        .handshake_info()
        .and_then(|i| i.alpn)
        .is_some_and(|a| a.as_str() == "h2")
}

#[inline(never)]
fn acquire_client_h2<'a>(
    pool: &'a Pool<'a, H2Connection>,
    limits: HttpLimits,
) -> Option<Lease<'a, H2Connection>> {
    pool.acquire_one_with(|| H2Connection::new(H2Role::Client, limits))
}

pub(crate) fn format_origin_host(origin: Origin<'_>) -> Result<InlineStr<264>, ClientError> {
    let mut out = InlineStr::<264>::new();
    let unbracketed = strip_ipv6_brackets(origin.host);
    let is_raw_v6 = !origin.host.starts_with('[') && unbracketed.contains(':');
    if is_raw_v6 {
        out.try_push_char('[').map_err(|_| ClientError::Capacity)?;
    }

    out.try_push_str(origin.host)
        .map_err(|_| ClientError::Capacity)?;
    if is_raw_v6 {
        out.try_push_char(']').map_err(|_| ClientError::Capacity)?;
    }

    let default_port = if origin.tls { 443 } else { 80 };
    if origin.port != default_port {
        out.try_push_char(':').map_err(|_| ClientError::Capacity)?;
        out.put_dec_u64(u64::from(origin.port))
            .map_err(|_| ClientError::Capacity)?;
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn execute_on_slot<'rt, 'p>(
    ctx: ShardCtx<'rt>,
    io_pool: &'rt IoPool<'rt>,
    tls_exec: Option<(
        &'p Pool<'p, TlsRxScratch>,
        &'p dyn SessionTicketStore,
        UnixTimestamp,
    )>,
    slot: &mut PooledSlot<'_>,
    is_fresh: bool,
    origin: Origin<'_>,
    req: &ClientRequest<'_>,
    span: Option<&SpanRecord<'_>>,
    tel: Option<&ShardTelemetry<'_>>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<ClientResponse, ClientError>> {
    async move {
        let mut out = ClientResponse {
            version: Version::Http11,
            status: StatusCode::OK,
            headers: InlineVec::new(),
            body_len: 0,
            keep_alive: false,
        };

        let (version, status, body_len, keep_alive) = execute_inner_on_slot(
            ctx,
            io_pool,
            tls_exec,
            slot,
            is_fresh,
            origin,
            req,
            span,
            tel,
            Some(&mut out.headers),
            resp_body_out,
        )
        .await?;
        out.version = version;
        out.status = status;
        out.body_len = body_len;
        out.keep_alive = keep_alive;
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_inner_on_slot<'rt, 'p>(
    ctx: ShardCtx<'rt>,
    io_pool: &'rt IoPool<'rt>,
    tls_exec: Option<(
        &'p Pool<'p, TlsRxScratch>,
        &'p dyn SessionTicketStore,
        UnixTimestamp,
    )>,
    slot: &mut PooledSlot<'_>,
    is_fresh: bool,
    origin: Origin<'_>,
    req: &ClientRequest<'_>,
    span: Option<&SpanRecord<'_>>,
    tel: Option<&ShardTelemetry<'_>>,
    headers_out: Option<&mut CapturedRespHeaders>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<(Version, StatusCode, usize, bool), ClientError>> {
    async move {
        let parent = req.parent.copied().unwrap_or_default();
        let trace = place(tel.copied(), span, parent);
        if let Some(tls_lease) = slot.tls.as_mut() {
            let (rx_pool, ticket_store, now_unix) =
                tls_exec.ok_or(ClientError::Tls(TlsError::Internal))?;
            let tcp_tmp = slot.tcp.take().ok_or(ClientError::UnexpectedEof)?;
            let mut tls_stream = TlsStream::from_established_pooled(tcp_tmp, tls_lease, rx_pool)?;
            tls_stream.set_ticket_sink(ticket_store, now_unix, origin.port);
            let mut tr = TransportRef::Tls(&mut tls_stream);

            let res = if let Some(h2) = slot.h2.as_mut() {
                h2_request_transport_inner(
                    ctx,
                    &mut tr,
                    io_pool,
                    h2,
                    is_fresh,
                    Some(origin),
                    req,
                    trace,
                    headers_out,
                    resp_body_out,
                )
                .await
            } else {
                h1_request_transport_inner(
                    ctx,
                    &mut tr,
                    io_pool,
                    Some(origin),
                    req,
                    trace,
                    headers_out,
                    resp_body_out,
                )
                .await
            };

            let (tcp_back, _) = tls_stream.into_inner();
            slot.tcp = Some(tcp_back);
            res
        } else if let Some(tcp) = slot.tcp.as_ref() {
            let mut tr = TransportRef::Plain(tcp);
            h1_request_transport_inner(
                ctx,
                &mut tr,
                io_pool,
                Some(origin),
                req,
                trace,
                headers_out,
                resp_body_out,
            )
            .await
        } else {
            Err(ClientError::UnexpectedEof)
        }
    }
}

#[inline(never)]
fn seal_close_notify_buf<'rt>(
    tls: &mut TlsConn,
    io_pool: &'rt IoPool<'rt>,
) -> Option<carbyne_io::IoBuf<'rt>> {
    tls.queue_close_notify().ok()?;
    let mut buf = io_pool.acquire_one()?;
    buf.resize_zeroed(32).ok()?;
    let written = tls.seal_pending_control(buf.as_mut_slice()).ok()?;
    if written == 0 {
        return None;
    }

    buf.truncate(written);
    Some(buf)
}

async fn close_conn_parts<'rt>(
    ctx: ShardCtx<'rt>,
    io_pool: &'rt IoPool<'rt>,
    tcp: Option<TcpConn>,
    tls: Option<Lease<'_, TlsConn>>,
) {
    let Some(tcp) = tcp else {
        return;
    };

    if let Some(mut tls_lease) = tls {
        if let Some(buf) = seal_close_notify_buf(&mut tls_lease, io_pool) {
            let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(500));
            let _ = ctx.send_some(&tcp, buf, dl, false).await;
        }

        drop(tls_lease);
    }

    let _ = ctx.shutdown(&tcp, ShutdownHow::Write, None).await;
    let _ = ctx.close_raw(tcp.into_raw(), None).await;
}
