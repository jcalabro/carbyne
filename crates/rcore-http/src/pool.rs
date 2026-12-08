//! Shard-local, arena-backed, bounded HTTP/1.1 + HTTPS + HTTP/2 connection pool (`ConnPool`).
//!
//! Integrates directly with `rcore-dns` (async stub resolver + `DnsSocketFactory`),
//! `rcore-tls` (PQ-first `X25519MLKEM768` + ALPN `h2`/`http/1.1`), `rcore-ops` counters,
//! and explicit `Clock` + `Rng` for 100% deterministic simulation under `rcore-sim`.

use core::cell::RefCell;

use rcore_alloc::{AllocError, Arena, Lease, Pool};
use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::InlineVec;
use rcore_dns::{DnsIo, DnsResolver, DnsSocketFactory, MAX_CACHED_IPS};
use rcore_io::{IoPool, ShutdownHow, TcpConn};
use rcore_net::{DnsRecordType, IpAddr, SocketAddr};
use rcore_ops::Counter;
use rcore_rand::Rng;
use rcore_runtime::ShardCtx;
use rcore_sys::Errno;
use rcore_time::{Clock, Deadline, Duration, Instant, UnixTimestamp};
use rcore_tls::{
    ArenaTlsExt, ClientConfig as TlsClientConfig, ServerName, SessionTicketStore, TlsConn,
    TlsError, TlsPools, TlsRxScratch, TlsSessionCache, TlsStream,
};

use crate::client::{
    CapturedRespHeaders, ClientError, ClientRequest, ClientResponse, TransportRef,
    h1_request_transport_inner, h2_request_transport_inner, https2_request_batch_inner,
};
use crate::h2::{H2Connection, H2Role};
use crate::types::{HttpLimits, Method, StatusCode, Version};

/// Configuration for [`ConnPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnPoolConfig {
    /// Maximum idle connections retained across all origins.
    pub max_idle_conns: u32,
    /// Idle TTL after which cached keep-alive/H2 connections are evicted (explicit `Clock`).
    pub idle_ttl: Duration,
    /// Connect + TLS handshake timeout when dialing a new origin connection.
    pub dial_timeout: Duration,
    /// HTTP/2 limits used for ALPN-negotiated `h2` connections.
    pub h2_limits: HttpLimits,
}

impl Default for ConnPoolConfig {
    fn default() -> Self {
        Self {
            max_idle_conns: 8,
            idle_ttl: Duration::from_secs_saturating(30),
            dial_timeout: Duration::from_secs_saturating(5),
            h2_limits: HttpLimits::STANDARD,
        }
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

    /// Constructs an [`Origin`] directly from a parsed [`rcore_net::Authority`] and TLS flag,
    /// applying default HTTP (`80`) or HTTPS (`443`) port when omitted.
    #[must_use]
    #[inline]
    pub const fn from_authority(auth: &rcore_net::Authority<'a>, tls: bool) -> Self {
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

    /// Constructs an [`Origin`] directly from a parsed absolute [`rcore_net::Uri`] (`http://` or `https://`).
    #[must_use]
    pub fn from_uri(uri: &rcore_net::Uri<'a>) -> Option<Self> {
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

/// Shard-local bounded HTTP/1.1, HTTPS, and HTTP/2 connection pool backed by an [`Arena`].
pub struct ConnPool<'a> {
    cfg: ConnPoolConfig,
    slots: &'a mut [Option<PooledSlot<'a>>],
    tls_pools: &'a TlsPools<'a>,
    tls_session_cache: &'a RefCell<TlsSessionCache<'a>>,
    h2_pool: &'a Pool<'a, H2Connection>,
    hits: Counter,
    misses: Counter,
    evictions: Counter,
    stale_drops: Counter,
    tls_handshakes: Counter,
    tls_resumptions: Counter,
}

impl core::fmt::Debug for ConnPool<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnPool")
            .field("capacity", &self.slots.len())
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl<'a> ConnPool<'a> {
    /// Carves a bounded [`ConnPool`] (slots + `Pool<TlsConn>` + `TlsSessionCache` + `Pool<H2Connection>`) from `arena`.
    pub fn new_in(arena: &mut Arena<'a>, cfg: ConnPoolConfig) -> Result<Self, AllocError> {
        let cap = cfg.max_idle_conns.max(1);
        let slots = arena.alloc_with(cap as usize, |_| None)?;
        // +1 headroom so a single in-flight request can dial even when all idle slots are occupied.
        let max_sess = cap.saturating_add(1);
        let max_hs = cap.min(16).saturating_add(1);
        let max_rx = cap.min(16).saturating_add(1);
        let tls_pools_val = arena.carve_tls_pools(max_sess, max_hs, max_rx)?;
        let sess_cache_val =
            TlsSessionCache::new_in(arena, (cap as usize).saturating_mul(2).max(8))?;
        let h2_pool_val = arena.carve_pool::<H2Connection>(max_sess)?;
        let tls_pools: &'a TlsPools<'a> = arena.alloc_val(tls_pools_val)?;
        let tls_session_cache: &'a RefCell<TlsSessionCache<'a>> =
            arena.alloc_val(RefCell::new(sess_cache_val))?;
        let h2_pool: &'a Pool<'a, H2Connection> = arena.alloc_val(h2_pool_val)?;
        Ok(Self {
            cfg,
            slots,
            tls_pools,
            tls_session_cache,
            h2_pool,
            hits: Counter::new(0),
            misses: Counter::new(0),
            evictions: Counter::new(0),
            stale_drops: Counter::new(0),
            tls_handshakes: Counter::new(0),
            tls_resumptions: Counter::new(0),
        })
    }

    /// Returns a snapshot of pool hit/miss/eviction/TLS metrics.
    #[must_use]
    pub fn stats(&self) -> ConnPoolStats {
        let idle_conns = self.slots.iter().filter(|s| s.is_some()).count();
        ConnPoolStats {
            hits: self.hits.get(),
            misses: self.misses.get(),
            evictions: self.evictions.get(),
            stale_drops: self.stale_drops.get(),
            tls_handshakes: self.tls_handshakes.get(),
            tls_resumptions: self.tls_resumptions.get(),
            idle_conns,
        }
    }

    /// Evicts any idle connection whose `last_used + idle_ttl <= now`.
    pub async fn evict_expired<'rt>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        now: Instant,
    ) {
        let ttl_ns = self.cfg.idle_ttl.as_nanos();
        for slot_opt in self.slots.iter_mut() {
            let expired = slot_opt
                .as_ref()
                .is_some_and(|s| now.as_nanos().saturating_sub(s.last_used.as_nanos()) >= ttl_ns);
            if expired && let Some(slot) = slot_opt.take() {
                self.evictions.inc();
                let (tcp, tls) = slot.into_close_parts();
                close_conn_parts(ctx, io_pool, tcp, tls).await;
            }
        }
    }

    /// Cleanly shuts down and closes every idle connection currently retained in the pool.
    pub async fn close_all_idle<'rt>(&mut self, ctx: ShardCtx<'rt>, io_pool: &'rt IoPool<'rt>) {
        for slot_opt in self.slots.iter_mut() {
            if let Some(slot) = slot_opt.take() {
                let (tcp, tls) = slot.into_close_parts();
                close_conn_parts(ctx, io_pool, tcp, tls).await;
            }
        }
    }

    /// Sends an HTTP/HTTPS request using a pooled idle connection if available, otherwise dials
    /// via `dns` (or IP literal) + `socket_factory` + PQ-first `rcore-tls` (with ALPN `h2`/`http/1.1`).
    ///
    /// Automatically drops and re-dials once if a reused idle connection was closed/RST by the peer
    /// on an idempotent HTTP method (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn send<'rt, F, C>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        socket_factory: &F,
        mut dns: Option<(&mut DnsResolver<'_>, &DnsIo<'rt, '_, C, F>)>,
        tls_cfg: Option<&TlsClientConfig<'_>>,
        clock: &C,
        rng: &mut Rng,
        origin: Origin<'_>,
        req: &ClientRequest<'_>,
        resp_body_out: &mut ByteBuf<'_>,
    ) -> Result<ClientResponse, ClientError>
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        let now_mono = clock.now();
        self.evict_expired(ctx, io_pool, now_mono).await;
        validate_origin_host(origin)?;

        let mut try_reuse = true;
        loop {
            let (mut slot, is_fresh) = if try_reuse
                && let Some(s) = self.take_matching(origin.tls, origin.host, origin.port)
            {
                self.hits.inc();
                (s, false)
            } else {
                if try_reuse {
                    self.misses.inc();
                }
                let s = self
                    .resolve_and_dial(
                        ctx,
                        io_pool,
                        socket_factory,
                        dns.as_mut(),
                        tls_cfg,
                        clock,
                        rng,
                        origin,
                    )
                    .await?;
                (s, true)
            };

            let saved_body_len = resp_body_out.len();
            let ticket_store: &dyn SessionTicketStore = tls_cfg
                .and_then(|c| c.session_cache)
                .unwrap_or(self.tls_session_cache);
            match execute_on_slot(
                ctx,
                io_pool,
                &self.tls_pools.rx_scratch,
                (ticket_store, clock.unix_now()),
                &mut slot,
                is_fresh,
                origin,
                req,
                resp_body_out,
            )
            .await
            {
                Ok(resp) => {
                    let to_close = if resp.keep_alive {
                        slot.last_used = clock.now();
                        self.put_slot_sync(slot)
                    } else {
                        Some(slot)
                    };
                    if let Some(victim) = to_close {
                        let (tcp, tls) = victim.into_close_parts();
                        close_conn_parts(ctx, io_pool, tcp, tls).await;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    let (tcp, tls) = slot.into_close_parts();
                    close_conn_parts(ctx, io_pool, tcp, tls).await;
                    let is_stale = matches!(
                        err,
                        ClientError::UnexpectedEof
                            | ClientError::Io(Errno::ECONNRESET | Errno::EPIPE | Errno::ENOTCONN)
                    );
                    if !is_fresh
                        && is_stale
                        && is_idempotent(req.method)
                        && resp_body_out.len() == saved_body_len
                    {
                        self.stale_drops.inc();
                        try_reuse = false;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    /// Sends a batch of HTTP/HTTPS requests to `origin`, multiplexing them concurrently as
    /// parallel HTTP/2 streams on a single pooled PQ-first TLS 1.3 connection when ALPN `h2`
    /// is negotiated (falling back sequentially over the pooled connection for HTTP/1.1).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn send_h2_batch<'rt, F, C>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        socket_factory: &F,
        mut dns: Option<(&mut DnsResolver<'_>, &DnsIo<'rt, '_, C, F>)>,
        tls_cfg: Option<&TlsClientConfig<'_>>,
        clock: &C,
        rng: &mut Rng,
        origin: Origin<'_>,
        reqs: &[ClientRequest<'_>],
        statuses_out: &mut [StatusCode],
        bodies_out: &mut [ByteBuf<'_>],
    ) -> Result<usize, ClientError>
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        if reqs.is_empty() {
            return Ok(0);
        }
        self.evict_expired(ctx, io_pool, clock.now()).await;
        validate_origin_host(origin)?;

        let mut slot_opt: Option<PooledSlot<'a>> = None;
        let mut is_fresh = false;
        let mut next_idx = 0usize;
        let mut batch_err: Option<ClientError> = None;

        while next_idx < reqs.len() {
            if slot_opt.is_none() {
                if next_idx == 0
                    && let Some(s) = self.take_matching(origin.tls, origin.host, origin.port)
                {
                    self.hits.inc();
                    slot_opt = Some(s);
                    is_fresh = false;
                } else {
                    self.misses.inc();
                    match self
                        .resolve_and_dial(
                            ctx,
                            io_pool,
                            socket_factory,
                            dns.as_mut(),
                            tls_cfg,
                            clock,
                            rng,
                            origin,
                        )
                        .await
                    {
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
                let Some(tcp_tmp) = slot_ref.tcp.take() else {
                    batch_err = Some(ClientError::UnexpectedEof);
                    break;
                };
                let (Some(tls_lease), Some(h2)) = (slot_ref.tls.as_mut(), slot_ref.h2.as_mut())
                else {
                    batch_err = Some(ClientError::UnexpectedEof);
                    break;
                };
                let mut tls_stream = match TlsStream::from_established_pooled(
                    tcp_tmp,
                    tls_lease,
                    &self.tls_pools.rx_scratch,
                ) {
                    Ok(ts) => ts,
                    Err(e) => {
                        batch_err = Some(e.into());
                        break;
                    }
                };
                let ticket_store: &dyn SessionTicketStore = tls_cfg
                    .and_then(|c| c.session_cache)
                    .unwrap_or(self.tls_session_cache);
                tls_stream.set_ticket_sink(ticket_store, clock.unix_now(), origin.port);
                let r = https2_request_batch_inner(
                    ctx,
                    &mut tls_stream,
                    io_pool,
                    h2,
                    is_fresh,
                    Some(origin),
                    reqs,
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

            let (Some(req), Some(body), Some(slot_ref)) = (
                reqs.get(next_idx),
                bodies_out.get_mut(next_idx),
                slot_opt.as_mut(),
            ) else {
                batch_err = Some(ClientError::Capacity);
                break;
            };
            let ticket_store: &dyn SessionTicketStore = tls_cfg
                .and_then(|c| c.session_cache)
                .unwrap_or(self.tls_session_cache);
            match execute_inner_on_slot(
                ctx,
                io_pool,
                &self.tls_pools.rx_scratch,
                (ticket_store, clock.unix_now()),
                slot_ref,
                is_fresh,
                origin,
                req,
                None,
                body,
            )
            .await
            {
                Ok((_, status, _, keep_alive)) => {
                    is_fresh = false;
                    if let Some(st) = statuses_out.get_mut(next_idx) {
                        *st = status;
                    }
                    next_idx += 1;
                    if !keep_alive && let Some(closed) = slot_opt.take() {
                        let (tcp, tls) = closed.into_close_parts();
                        close_conn_parts(ctx, io_pool, tcp, tls).await;
                    }
                }
                Err(e) => {
                    batch_err = Some(e);
                    break;
                }
            }
        }

        if let Some(err) = batch_err {
            if let Some(s) = slot_opt {
                let (tcp, tls) = s.into_close_parts();
                close_conn_parts(ctx, io_pool, tcp, tls).await;
            }
            Err(err)
        } else {
            if let Some(mut s) = slot_opt {
                s.last_used = clock.now();
                if let Some(victim) = self.put_slot_sync(s) {
                    let (tcp, tls) = victim.into_close_parts();
                    close_conn_parts(ctx, io_pool, tcp, tls).await;
                }
            }
            Ok(next_idx)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_and_dial<'rt, F, C>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        socket_factory: &F,
        dns: Option<&mut (&mut DnsResolver<'_>, &DnsIo<'rt, '_, C, F>)>,
        tls_cfg: Option<&TlsClientConfig<'_>>,
        clock: &C,
        rng: &mut Rng,
        origin: Origin<'_>,
    ) -> Result<PooledSlot<'a>, ClientError>
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        let unbracketed = strip_ipv6_brackets(origin.host);
        let mut ips: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
        if let Ok(lit) = IpAddr::parse_str(unbracketed) {
            let _ = ips.try_push(lit);
        } else {
            let Some((resolver, dns_io)) = dns else {
                return Err(ClientError::Io(Errno::EINVAL));
            };
            resolve_all_ips(resolver, dns_io, rng, unbracketed, &mut ips).await?;
        }
        let mut last_err = ClientError::Io(Errno::EHOSTUNREACH);
        for &ip in ips.as_slice() {
            match self
                .dial_ip(
                    ctx,
                    io_pool,
                    socket_factory,
                    tls_cfg,
                    clock,
                    rng,
                    origin,
                    ip,
                )
                .await
            {
                Ok(slot) => return Ok(slot),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dial_ip<'rt, F, C>(
        &mut self,
        ctx: ShardCtx<'rt>,
        io_pool: &'rt IoPool<'rt>,
        socket_factory: &F,
        tls_cfg: Option<&TlsClientConfig<'_>>,
        clock: &C,
        rng: &mut Rng,
        origin: Origin<'_>,
        ip: IpAddr,
    ) -> Result<PooledSlot<'a>, ClientError>
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        let dst_addr = SocketAddr::new(ip, origin.port);
        let tcp = socket_factory
            .open_tcp(dst_addr.version())
            .map_err(ClientError::Io)?;
        let dial_dl = Deadline::after(ctx.now(), self.cfg.dial_timeout);
        if let Err(err) = ctx.connect(&tcp, dst_addr, dial_dl).await {
            let _ = ctx.close_raw(tcp.into_raw(), None).await;
            return Err(ClientError::Io(err));
        }

        if origin.tls {
            let base_cfg = tls_cfg.ok_or(ClientError::Tls(TlsError::Internal))?;
            let server_name =
                ServerName::parse(origin.host).map_err(|e| ClientError::Tls(TlsError::X509(e)))?;
            let Some(mut tls_lease) = self.tls_pools.acquire_session() else {
                let _ = ctx.close_raw(tcp.into_raw(), None).await;
                return Err(ClientError::PoolExhausted);
            };
            self.tls_handshakes.inc();
            let now_unix = clock.unix_now();
            let dial_cfg = build_pool_dial_tls_cfg(base_cfg, self.tls_session_cache, origin.port);
            let mut tls_stream = TlsStream::connect_pooled(
                ctx,
                io_pool,
                tcp,
                &mut tls_lease,
                &self.tls_pools.handshakes,
                &self.tls_pools.rx_scratch,
                &dial_cfg,
                &server_name,
                now_unix,
                rng,
                dial_dl,
            )
            .await?;
            if is_tls_resumed(&tls_stream) {
                self.tls_resumptions.inc();
            }
            let alpn_h2 = is_tls_alpn_h2(&tls_stream);
            let h2 = if alpn_h2 {
                let Some(h2_lease) = acquire_client_h2(self.h2_pool, self.cfg.h2_limits) else {
                    let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(250));
                    let _ = tls_stream.shutdown(ctx, io_pool, dl).await;
                    let (tcp_back, _) = tls_stream.into_inner();
                    let _ = ctx.shutdown(&tcp_back, ShutdownHow::Write, None).await;
                    let _ = ctx.close_raw(tcp_back.into_raw(), None).await;
                    return Err(ClientError::PoolExhausted);
                };
                Some(h2_lease)
            } else {
                None
            };
            let (tcp_back, _) = tls_stream.into_inner();
            Ok(build_pooled_slot(
                origin,
                tcp_back,
                Some(tls_lease),
                h2,
                clock.now(),
            )?)
        } else {
            Ok(build_pooled_slot(origin, tcp, None, None, clock.now())?)
        }
    }

    fn take_matching(&mut self, is_tls: bool, host: &str, port: u16) -> Option<PooledSlot<'a>> {
        for slot_opt in self.slots.iter_mut() {
            if slot_opt.as_ref().is_some_and(|s| {
                s.key.is_tls == is_tls
                    && s.key.port == port
                    && s.key.host.as_str().eq_ignore_ascii_case(host)
            }) {
                return slot_opt.take();
            }
        }
        None
    }

    /// Inserts `slot` into the pool, returning an LRU-evicted victim to close (if full).
    fn put_slot_sync(&mut self, slot: PooledSlot<'a>) -> Option<PooledSlot<'a>> {
        for s in self.slots.iter_mut() {
            if s.is_none() {
                *s = Some(slot);
                return None;
            }
        }
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        for (i, s) in self.slots.iter().enumerate() {
            if let Some(entry) = s
                && entry.last_used.as_nanos() < oldest_ts
            {
                oldest_ts = entry.last_used.as_nanos();
                oldest_idx = i;
            }
        }
        if let Some(victim_opt) = self.slots.get_mut(oldest_idx) {
            if let Some(victim) = victim_opt.replace(slot) {
                self.evictions.inc();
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

fn strip_ipv6_brackets(host: &str) -> &str {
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

#[inline(never)]
fn build_pooled_slot<'a>(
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
    })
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

async fn resolve_all_ips<C: Clock + ?Sized, F: DnsSocketFactory + ?Sized>(
    resolver: &mut DnsResolver<'_>,
    dns_io: &DnsIo<'_, '_, C, F>,
    rng: &mut Rng,
    host: &str,
    out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
) -> Result<(), ClientError> {
    out.clear();
    let mut tmp: InlineVec<IpAddr, MAX_CACHED_IPS> = InlineVec::new();
    let mut last_err = ClientError::Io(Errno::EHOSTUNREACH);
    for qtype in [DnsRecordType::A, DnsRecordType::Aaaa] {
        tmp.clear();
        match resolver
            .resolve_typed(dns_io, rng, host, qtype, &mut tmp)
            .await
        {
            Ok(_) => {
                for &ip in tmp.as_slice() {
                    let _ = out.try_push(ip);
                }
            }
            Err(e) => {
                last_err = ClientError::Dns(e);
            }
        }
    }
    if out.is_empty() {
        Err(last_err)
    } else {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_on_slot<'rt, 'p>(
    ctx: ShardCtx<'rt>,
    io_pool: &'rt IoPool<'rt>,
    rx_pool: &'p Pool<'p, TlsRxScratch>,
    ticket_sink: (&'p dyn SessionTicketStore, UnixTimestamp),
    slot: &mut PooledSlot<'_>,
    is_fresh: bool,
    origin: Origin<'_>,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> Result<ClientResponse, ClientError> {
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
        rx_pool,
        ticket_sink,
        slot,
        is_fresh,
        origin,
        req,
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

#[allow(clippy::too_many_arguments)]
async fn execute_inner_on_slot<'rt, 'p>(
    ctx: ShardCtx<'rt>,
    io_pool: &'rt IoPool<'rt>,
    rx_pool: &'p Pool<'p, TlsRxScratch>,
    ticket_sink: (&'p dyn SessionTicketStore, UnixTimestamp),
    slot: &mut PooledSlot<'_>,
    is_fresh: bool,
    origin: Origin<'_>,
    req: &ClientRequest<'_>,
    headers_out: Option<&mut CapturedRespHeaders>,
    resp_body_out: &mut ByteBuf<'_>,
) -> Result<(Version, StatusCode, usize, bool), ClientError> {
    if let Some(tls_lease) = slot.tls.as_mut() {
        let tcp_tmp = slot.tcp.take().ok_or(ClientError::UnexpectedEof)?;
        let mut tls_stream = TlsStream::from_established_pooled(tcp_tmp, tls_lease, rx_pool)?;
        tls_stream.set_ticket_sink(ticket_sink.0, ticket_sink.1, origin.port);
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
            headers_out,
            resp_body_out,
        )
        .await
    } else {
        Err(ClientError::UnexpectedEof)
    }
}

#[inline(never)]
fn seal_close_notify_buf<'rt>(
    tls: &mut TlsConn,
    io_pool: &'rt IoPool<'rt>,
) -> Option<rcore_io::IoBuf<'rt>> {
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
