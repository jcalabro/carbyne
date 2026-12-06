//! Unified async HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2c` prior-knowledge + `Upgrade: h2c`) server
//! running identically over `LinuxUring` (`ShardedRuntime`) and `rcore-sim` (`SimEngine`).
//!
//! Zero heap allocations in steady state: each connection borrows a pre-faulted [`ConnState`]
//! (typically leased from a shard-local `rcore_alloc::Pool<ConnState>`) and two DMA [`IoBuf`]s
//! from [`IoPool`]. That keeps the async `serve_connection` future compact (`< 1 KiB`), fitting
//! inside the runtime's inline task slabs for hundreds of concurrent connections per shard.

use core::mem::MaybeUninit;

use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::{CapError, InlineVec};
use rcore_io::{DmaResource, IoBuf, IoPool, ShutdownHow, StreamBuf, Submission, TcpConn};
use rcore_net::Uri;
use rcore_runtime::ShardCtx;
use rcore_sys::Errno;
use rcore_time::{Clock, Deadline, Duration, UnixTimestamp, format_http_date};

use crate::h1::{
    BodyFraming, ChunkStep, ChunkedDecoder, H1Error, H1ParseStatus, decode_http2_settings_header,
    encode_response_head, parse_request_head,
};
use crate::h2::{FrameHeader, H2Connection, H2ErrorCode, H2Event, H2RequestHeaders, H2Role};
use crate::router::MethodMask;
use crate::types::{
    DEFAULT_MAX_HEADERS, HeaderError, HeaderName, HeaderValue, Headers, HttpLimits, Method,
    StatusCode, Version, WellKnownHeader,
};

/// Cached 29-byte RFC 9110 IMF-fixdate header updated at most once per Unix second.
#[derive(Debug, Clone, Copy)]
pub struct DateCache {
    last_sec: i64,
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
            last_sec: i64::MIN,
            formatted: [0u8; 29],
            valid: false,
        }
    }

    /// Returns the cached 29-byte IMF-fixdate for `now`, formatting only when the second ticks.
    #[inline]
    pub fn get(&mut self, now: UnixTimestamp) -> Option<&[u8; 29]> {
        let sec = now.secs();
        if !self.valid || self.last_sec != sec {
            let fmt = format_http_date(now)?;
            self.formatted = fmt;
            self.last_sec = sec;
            self.valid = true;
        }
        Some(&self.formatted)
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
    };
}

/// Unified HTTP request view passed to application handlers across HTTP/1.0, HTTP/1.1, and HTTP/2.
#[derive(Debug)]
pub struct Request<'a> {
    pub version: Version,
    pub method: Method<'a>,
    pub target: Uri<'a>,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a Headers<'a, DEFAULT_MAX_HEADERS>,
    pub body: &'a [u8],
}

/// Zero-heap response builder passed to application handlers.
#[derive(Debug)]
pub struct ResponseBuilder<'a> {
    status: StatusCode,
    headers: Headers<'a, 32>,
    body: ByteBuf<'a>,
    static_body: Option<&'a [u8]>,
    allow_mask: Option<MethodMask>,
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

    /// Appends a validated `(name, value)` response header.
    #[inline]
    pub fn header(&mut self, name: &'a str, value: &'a str) -> Result<(), HeaderError> {
        self.headers.append(name, value)
    }

    /// Appends a well-known response header.
    #[inline]
    pub fn header_known(
        &mut self,
        name: WellKnownHeader,
        value: &'a str,
    ) -> Result<(), HeaderError> {
        self.headers.append_known(name, value)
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
            .append_known(WellKnownHeader::ContentType, "text/plain; charset=utf-8");
        self.static_body = Some(text.as_bytes());
    }

    /// Sets status and writes an `application/json` body (zero-copy for static bytes).
    #[inline]
    pub fn json_bytes(&mut self, status: StatusCode, json: &'a [u8]) {
        self.status = status;
        let _ = self
            .headers
            .append_known(WellKnownHeader::ContentType, "application/json");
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
struct PendingH2Req {
    headers: H2RequestHeaders,
    body_len: usize,
    body: [u8; 4096],
}

/// Pre-allocated per-connection scratch & HTTP/2 protocol state.
///
/// Intended to be carved once at startup in a shard-local `rcore_alloc::Pool<ConnState>` so
/// every connection task's `Future` frame stays compact (`< 1 KiB`) with zero heap allocations.
pub struct ConnState {
    date_cache: DateCache,
    resp_body_scratch: [MaybeUninit<u8>; 16_384],
    req_body_scratch: [MaybeUninit<u8>; 16_384],
    hdr_encode_scratch: [MaybeUninit<u8>; 4_096],
    h2_out_scratch: [MaybeUninit<u8>; 16_384],
    h1_method_scratch: InlineStr<16>,
    h1_target_scratch: InlineStr<512>,
    h1_hdr_scratch: InlineVec<(InlineStr<48>, InlineStr<128>), 16>,
    h2: Option<H2Connection>,
    pending_h2: InlineVec<PendingH2Req, 4>,
}

impl core::fmt::Debug for ConnState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnState")
            .field("has_h2", &self.h2.is_some())
            .field("pending_h2", &self.pending_h2.len())
            .finish_non_exhaustive()
    }
}

impl ConnState {
    /// Initializes a `ConnState` directly inside an uninitialized slot (e.g. from
    /// `Pool::acquire_one_uninit`) with zero large stack temporaries.
    #[allow(unsafe_code)]
    pub fn init_in(slot: &mut MaybeUninit<Self>) -> &mut Self {
        let base = slot.as_mut_ptr();
        // SAFETY: `base` points to valid uninitialized storage for `Self`.
        let p_date = unsafe { &raw mut (*base).date_cache };
        // SAFETY: `p_date` is uniquely owned and aligned for `DateCache`.
        unsafe { p_date.write(DateCache::new()) };

        // SAFETY: `base` points to valid uninitialized storage for `Self`.
        let p_method = unsafe { &raw mut (*base).h1_method_scratch };
        // SAFETY: `p_method` is uniquely owned and aligned for `InlineStr<16>`.
        unsafe { p_method.write(InlineStr::new()) };

        // SAFETY: `base` points to valid uninitialized storage for `Self`.
        let p_target = unsafe { &raw mut (*base).h1_target_scratch };
        // SAFETY: `p_target` is uniquely owned and aligned for `InlineStr<512>`.
        unsafe { p_target.write(InlineStr::new()) };

        // SAFETY: `base` points to valid uninitialized storage for `Self`.
        let p_hdrs = unsafe { &raw mut (*base).h1_hdr_scratch };
        // SAFETY: `p_hdrs` is uniquely owned and aligned for `InlineVec`.
        unsafe { p_hdrs.write(InlineVec::new()) };

        // SAFETY: `base` points to valid uninitialized storage for `Self`.
        let p_h2 = unsafe { &raw mut (*base).h2 };
        // SAFETY: `p_h2` is uniquely owned and aligned for `Option<H2Connection>`.
        unsafe { p_h2.write(None) };

        // SAFETY: `base` points to valid uninitialized storage for `Self`.
        let p_pending = unsafe { &raw mut (*base).pending_h2 };
        // SAFETY: `p_pending` is uniquely owned and aligned for `InlineVec`.
        unsafe { p_pending.write(InlineVec::new()) };

        // SAFETY: All non-`MaybeUninit` fields are initialized; `[MaybeUninit<u8>; N]` arrays need no init.
        unsafe { slot.assume_init_mut() }
    }

    /// Resets transient protocol state for connection reuse across `Pool` leases.
    pub fn reset(&mut self) {
        self.h2 = None;
        self.pending_h2.clear();
        self.h1_hdr_scratch.clear();
    }
}

struct TxSlot<'a> {
    buf: Option<IoBuf<'a>>,
}

impl<'a> TxSlot<'a> {
    const fn new(buf: IoBuf<'a>) -> Self {
        Self { buf: Some(buf) }
    }

    async fn send_two_all(
        &mut self,
        ctx: ShardCtx<'a>,
        conn: &TcpConn,
        a: &[u8],
        b: &[u8],
        deadline: Option<Deadline>,
    ) -> bool {
        let Some(mut buf) = self.buf.take() else {
            return false;
        };
        buf.clear();
        if a.len() + b.len() <= buf.capacity() {
            let _ = buf.put_slice(a);
            let _ = buf.put_slice(b);
            let (res, returned) = ctx.send_all(conn, buf, deadline).await;
            self.buf = Some(returned);
            return res.is_ok();
        }
        self.buf = Some(buf);
        if !self.send_slice_all(ctx, conn, a, deadline).await {
            return false;
        }
        self.send_slice_all(ctx, conn, b, deadline).await
    }

    async fn send_slice_all(
        &mut self,
        ctx: ShardCtx<'a>,
        conn: &TcpConn,
        data: &[u8],
        deadline: Option<Deadline>,
    ) -> bool {
        if data.is_empty() {
            return true;
        }
        let Some(mut buf) = self.buf.take() else {
            return false;
        };
        let mut off = 0usize;
        while off < data.len() {
            buf.clear();
            let take = (data.len() - off).min(buf.capacity());
            let _ = buf.put_slice(data.get(off..off + take).unwrap_or(&[]));
            let (res, returned) = ctx.send_all(conn, buf, deadline).await;
            buf = returned;
            if res.is_err() {
                self.buf = Some(buf);
                return false;
            }
            off += take;
        }
        self.buf = Some(buf);
        true
    }
}

/// Serves a single accepted [`TcpConn`] through its full lifetime across HTTP/1.0, HTTP/1.1,
/// HTTP/2 prior-knowledge (`h2c`), and HTTP/1.1 `Upgrade: h2c`.
///
/// Works identically on real Linux `io_uring` shards and deterministic `rcore-sim` virtual networks.
#[allow(clippy::too_many_lines, clippy::similar_names)]
pub async fn serve_connection<'a, C, F>(
    ctx: ShardCtx<'a>,
    conn: TcpConn,
    pool: &'a IoPool<'a>,
    cfg: &ServerConfig,
    clock: &C,
    state: &mut ConnState,
    handler: &mut F,
) -> ConnStats
where
    C: Clock + ?Sized,
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    state.reset();
    let mut stats = ConnStats::default();
    let Some(read_buf) = pool.acquire_one() else {
        let _ = ctx.close_raw(conn.raw_handle(), None).await;
        return stats;
    };
    let Some(tx_raw) = pool.acquire_one() else {
        drop(read_buf);
        let _ = ctx.close_raw(conn.raw_handle(), None).await;
        return stats;
    };

    let mut tx = TxSlot::new(tx_raw);
    let mut stream = StreamBuf::new(read_buf);

    'conn: loop {
        let mut is_first_bytes = stream.is_empty();
        let read_deadline = Deadline::after(
            ctx.now(),
            if stats.requests_served == 0 {
                cfg.header_read_timeout
            } else {
                cfg.idle_keepalive_timeout
            },
        );

        // 1. Wait until a complete HTTP/1.x head, HTTP/2 preface, or parse error arrives.
        let step = loop {
            if !stream.is_empty() {
                match parse_request_head::<DEFAULT_MAX_HEADERS>(stream.readable(), &cfg.limits) {
                    Ok(H1ParseStatus::NeedMore) => {}
                    Ok(H1ParseStatus::H2PriorKnowledge) => break H1HeadAction::H2PriorKnowledge,
                    Err(err) => break H1HeadAction::Error(err),
                    Ok(H1ParseStatus::Complete { head, head_len }) => {
                        // HTTP/1.1 `Upgrade: h2c` (RFC 9113 §3.2) for bodyless requests.
                        if head.h2c_upgrade
                            && head.framing == BodyFraming::None
                            && let Some(upgraded_len) = try_prepare_h2c_upgrade(
                                &head.headers,
                                head.method,
                                head.target,
                                cfg,
                                clock,
                                state,
                                handler,
                            )
                        {
                            break H1HeadAction::UpgradeH2c {
                                head_len,
                                upgraded_len,
                            };
                        }

                        let version = head.version;
                        let is_head_req = head.method == Method::Head;
                        let framing = head.framing;
                        let keep_alive = head.keep_alive
                            && (cfg.max_requests_per_conn == 0
                                || stats.requests_served + 1
                                    < u64::from(cfg.max_requests_per_conn));

                        if framing == BodyFraming::None {
                            // Fast path: zero-copy request borrow -> encode response synchronously before `.await`!
                            let req = Request {
                                version,
                                method: head.method,
                                target: head.target,
                                path: head.target.path(),
                                query: head.target.query(),
                                headers: &head.headers,
                                body: &[],
                            };
                            let encoded = encode_h1_response_sync(
                                version,
                                is_head_req,
                                keep_alive,
                                cfg,
                                clock,
                                state,
                                &req,
                                handler,
                            );
                            break H1HeadAction::SendPrepared {
                                head_len,
                                expect_continue: head.expect_continue,
                                keep_alive,
                                encoded,
                            };
                        }

                        // Request has a body: snapshot metadata into `ConnState` before dropping borrow.
                        state.h1_method_scratch =
                            InlineStr::<16>::try_from_str(head.method.as_str()).unwrap_or_default();
                        state.h1_target_scratch =
                            InlineStr::<512>::try_from_str(head.target.as_str())
                                .unwrap_or_default();
                        state.h1_hdr_scratch.clear();
                        for h in head.headers.as_slice() {
                            if let Ok(nk) = InlineStr::<48>::try_from_str(h.name.as_str())
                                && let Some(vs) = h.value.as_str()
                                && let Ok(vk) = InlineStr::<128>::try_from_str(vs)
                            {
                                let _ = state.h1_hdr_scratch.try_push((nk, vk));
                            }
                        }
                        break H1HeadAction::ReadBody {
                            head_len,
                            version,
                            is_head_req,
                            framing,
                            keep_alive,
                            expect_continue: head.expect_continue,
                        };
                    }
                }
            }
            match recv_more(ctx, &conn, &mut stream, read_deadline).await {
                Ok(0) => break H1HeadAction::Close,
                Ok(_) => {
                    is_first_bytes = false;
                }
                Err(Errno::ETIMEDOUT | Errno::ECANCELED) => {
                    if !is_first_bytes {
                        send_simple_error(
                            ctx,
                            &conn,
                            &mut tx,
                            state,
                            Version::Http11,
                            StatusCode::REQUEST_TIMEOUT,
                            cfg.write_timeout,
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
                stats.upgraded_to_h2 = true;
                state.h2 = Some(H2Connection::new(H2Role::Server, cfg.limits));
                serve_h2_loop(
                    ctx,
                    &conn,
                    &mut stream,
                    &mut tx,
                    cfg,
                    clock,
                    state,
                    true,
                    &mut stats,
                    handler,
                )
                .await;
                break 'conn;
            }
            H1HeadAction::Error(err) => {
                stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                send_simple_error(
                    ctx,
                    &conn,
                    &mut tx,
                    state,
                    Version::Http11,
                    err.status_code(),
                    cfg.write_timeout,
                )
                .await;
                break 'conn;
            }
            H1HeadAction::UpgradeH2c {
                head_len,
                upgraded_len,
            } => {
                stream.consume(head_len);
                let wdl = Deadline::after(ctx.now(), cfg.write_timeout);
                let out_bytes = state
                    .h2_out_scratch
                    .get(..upgraded_len)
                    .map_or(&[][..], assume_init_slice);
                if !tx.send_slice_all(ctx, &conn, out_bytes, wdl).await {
                    break 'conn;
                }
                stats.requests_served += 1;
                stats.upgraded_to_h2 = true;
                serve_h2_loop(
                    ctx,
                    &conn,
                    &mut stream,
                    &mut tx,
                    cfg,
                    clock,
                    state,
                    false,
                    &mut stats,
                    handler,
                )
                .await;
                break 'conn;
            }
            H1HeadAction::SendPrepared {
                head_len,
                expect_continue,
                keep_alive,
                encoded,
            } => {
                stream.consume(head_len);
                let wdl = Deadline::after(ctx.now(), cfg.write_timeout);
                if expect_continue
                    && !tx
                        .send_slice_all(ctx, &conn, b"HTTP/1.1 100 Continue\r\n\r\n", wdl)
                        .await
                {
                    break 'conn;
                }
                let Some(prep) = encoded else {
                    break 'conn;
                };
                if !send_prepared_h1(ctx, &conn, &mut tx, state, prep, wdl).await {
                    break 'conn;
                }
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
                stream.consume(head_len);
                if expect_continue {
                    let wdl = Deadline::after(ctx.now(), cfg.write_timeout);
                    if !tx
                        .send_slice_all(ctx, &conn, b"HTTP/1.1 100 Continue\r\n\r\n", wdl)
                        .await
                    {
                        break 'conn;
                    }
                }
                let body_res = {
                    let mut req_body = ByteBuf::from_uninit_slice(&mut state.req_body_scratch);
                    read_h1_body(
                        ctx,
                        &conn,
                        &mut stream,
                        framing,
                        cfg.limits.max_body_bytes,
                        cfg.header_read_timeout,
                        &mut req_body,
                    )
                    .await
                };
                match body_res {
                    Ok(body_len) => {
                        let prep = dispatch_h1_with_body(
                            version,
                            is_head_req,
                            keep_alive,
                            body_len,
                            cfg,
                            clock,
                            state,
                            handler,
                        );
                        let Some(prep) = prep else {
                            break 'conn;
                        };
                        let wdl = Deadline::after(ctx.now(), cfg.write_timeout);
                        if !send_prepared_h1(ctx, &conn, &mut tx, state, prep, wdl).await {
                            break 'conn;
                        }
                        stats.requests_served += 1;
                        if !keep_alive {
                            break 'conn;
                        }
                    }
                    Err(status) => {
                        stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                        send_simple_error(
                            ctx,
                            &conn,
                            &mut tx,
                            state,
                            version,
                            status,
                            cfg.write_timeout,
                        )
                        .await;
                        break 'conn;
                    }
                }
            }
        }
    }

    let _ = ctx.shutdown(&conn, ShutdownHow::Write, None).await;
    let _ = ctx.close_raw(conn.raw_handle(), None).await;
    stats
}

enum H1HeadAction {
    Close,
    H2PriorKnowledge,
    Error(H1Error),
    UpgradeH2c {
        head_len: usize,
        upgraded_len: usize,
    },
    SendPrepared {
        head_len: usize,
        expect_continue: bool,
        keep_alive: bool,
        encoded: Option<PreparedH1>,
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

struct PreparedH1 {
    head_len: usize,
    body_len: usize,
    emit_body: bool,
}

#[allow(clippy::too_many_arguments)]
fn try_prepare_h2c_upgrade<C, F>(
    headers: &Headers<'_, DEFAULT_MAX_HEADERS>,
    method: Method<'_>,
    target: Uri<'_>,
    cfg: &ServerConfig,
    clock: &C,
    state: &mut ConnState,
    handler: &mut F,
) -> Option<usize>
where
    C: Clock + ?Sized,
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let mut settings_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut settings_buf = ByteBuf::from_uninit_slice(&mut settings_raw);
    let _ = decode_http2_settings_header(headers, &mut settings_buf).ok()?;

    let mut h2 = H2Connection::new(H2Role::Server, cfg.limits);
    h2.apply_upgrade_settings(settings_buf.as_bytes()).ok()?;
    h2.open_upgraded_stream_1().ok()?;

    let mut resp_b = ResponseBuilder::new(&mut state.resp_body_scratch);
    let req = Request {
        version: Version::Http11,
        method,
        target,
        path: target.path(),
        query: target.query(),
        headers,
        body: &[],
    };
    handler(&req, &mut resp_b);

    let mut out = ByteBuf::from_uninit_slice(&mut state.h2_out_scratch);
    let _ = out
        .put_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: h2c\r\n\r\n",
        )
        .ok()?;
    h2.encode_local_settings(&mut out).ok()?;
    let date_hdr = if cfg.emit_date_header {
        state.date_cache.get(clock.unix_now())
    } else {
        None
    };
    let resp_body = resp_b.body_bytes();
    let end_stream = resp_body.is_empty() || resp_b.status().forbids_body();
    let mut allow_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut allow_buf = ByteBuf::from_uninit_slice(&mut allow_raw);
    if let Some(mask) = resp_b.allow_mask
        && mask.format_allow(&mut allow_buf).is_ok()
        && let Ok(allow_str) = core::str::from_utf8(allow_buf.as_bytes())
    {
        let mut with_allow = resp_b.headers().clone();
        let _ = with_allow.append_known(WellKnownHeader::Allow, allow_str);
        h2.send_response_headers(
            1,
            resp_b.status(),
            &with_allow,
            date_hdr,
            Some(resp_body.len() as u64),
            end_stream,
            &mut out,
        )
        .ok()?;
    } else {
        h2.send_response_headers(
            1,
            resp_b.status(),
            resp_b.headers(),
            date_hdr,
            Some(resp_body.len() as u64),
            end_stream,
            &mut out,
        )
        .ok()?;
    }
    if !end_stream {
        let _ = h2.send_data(1, resp_body, true, &mut out).ok()?;
    }
    let total = out.len();
    state.h2 = Some(h2);
    Some(total)
}

#[allow(clippy::too_many_arguments)]
fn encode_h1_response_sync<C, F>(
    version: Version,
    is_head_req: bool,
    keep_alive: bool,
    cfg: &ServerConfig,
    clock: &C,
    state: &mut ConnState,
    req: &Request<'_>,
    handler: &mut F,
) -> Option<PreparedH1>
where
    C: Clock + ?Sized,
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let mut resp_b = ResponseBuilder::new(&mut state.resp_body_scratch);
    handler(req, &mut resp_b);

    let static_slice = resp_b.static_body;
    let body_len = static_slice.map_or(resp_b.body.len(), <[u8]>::len);
    let emit_body = !is_head_req && !resp_b.status().forbids_body() && body_len > 0;
    let date_hdr = if cfg.emit_date_header {
        state.date_cache.get(clock.unix_now())
    } else {
        None
    };

    let mut hdr_buf = ByteBuf::from_uninit_slice(&mut state.hdr_encode_scratch);
    let mut allow_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut allow_buf = ByteBuf::from_uninit_slice(&mut allow_raw);
    if let Some(mask) = resp_b.allow_mask
        && mask.format_allow(&mut allow_buf).is_ok()
        && let Ok(allow_str) = core::str::from_utf8(allow_buf.as_bytes())
    {
        let mut with_allow = resp_b.headers().clone();
        let _ = with_allow.append_known(WellKnownHeader::Allow, allow_str);
        encode_response_head(
            version,
            resp_b.status(),
            &with_allow,
            Some(body_len as u64),
            false,
            keep_alive,
            date_hdr,
            &mut hdr_buf,
        )
        .ok()?;
    } else {
        encode_response_head(
            version,
            resp_b.status(),
            resp_b.headers(),
            Some(body_len as u64),
            false,
            keep_alive,
            date_hdr,
            &mut hdr_buf,
        )
        .ok()?;
    }
    let head_len = hdr_buf.len();

    // If handler supplied a static slice, copy into `resp_body_scratch` so `PreparedH1` is lifetime-free.
    if emit_body && let Some(s) = static_slice {
        resp_b.body.clear();
        let _ = resp_b.body.put_slice(s).ok()?;
    }

    Some(PreparedH1 {
        head_len,
        body_len,
        emit_body,
    })
}

#[allow(clippy::too_many_arguments)]
fn dispatch_h1_with_body<C, F>(
    version: Version,
    is_head_req: bool,
    keep_alive: bool,
    body_len: usize,
    cfg: &ServerConfig,
    clock: &C,
    state: &mut ConnState,
    handler: &mut F,
) -> Option<PreparedH1>
where
    C: Clock + ?Sized,
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    for (k, v) in state.h1_hdr_scratch.as_slice() {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::parse(k.as_bytes()),
            HeaderValue::parse(v.as_bytes()),
        ) {
            let _ = hdrs.push(hn, hv);
        }
    }
    let parsed_uri =
        Uri::parse(state.h1_target_scratch.as_str()).unwrap_or_else(|_| unreachable_root());
    let parsed_method = Method::parse(state.h1_method_scratch.as_bytes()).unwrap_or(Method::Post);
    let body_slice = state
        .req_body_scratch
        .get(..body_len)
        .map_or(&[][..], assume_init_slice);

    let mut resp_b = ResponseBuilder::new(&mut state.resp_body_scratch);
    let req = Request {
        version,
        method: parsed_method,
        target: parsed_uri,
        path: parsed_uri.path(),
        query: parsed_uri.query(),
        headers: &hdrs,
        body: body_slice,
    };
    handler(&req, &mut resp_b);

    let static_slice = resp_b.static_body;
    let resp_len = static_slice.map_or(resp_b.body.len(), <[u8]>::len);
    let emit_body = !is_head_req && !resp_b.status().forbids_body() && resp_len > 0;
    let date_hdr = if cfg.emit_date_header {
        state.date_cache.get(clock.unix_now())
    } else {
        None
    };

    let mut hdr_buf = ByteBuf::from_uninit_slice(&mut state.hdr_encode_scratch);
    let mut allow_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut allow_buf = ByteBuf::from_uninit_slice(&mut allow_raw);
    if let Some(mask) = resp_b.allow_mask
        && mask.format_allow(&mut allow_buf).is_ok()
        && let Ok(allow_str) = core::str::from_utf8(allow_buf.as_bytes())
    {
        let mut with_allow = resp_b.headers().clone();
        let _ = with_allow.append_known(WellKnownHeader::Allow, allow_str);
        encode_response_head(
            version,
            resp_b.status(),
            &with_allow,
            Some(resp_len as u64),
            false,
            keep_alive,
            date_hdr,
            &mut hdr_buf,
        )
        .ok()?;
    } else {
        encode_response_head(
            version,
            resp_b.status(),
            resp_b.headers(),
            Some(resp_len as u64),
            false,
            keep_alive,
            date_hdr,
            &mut hdr_buf,
        )
        .ok()?;
    }
    let head_len = hdr_buf.len();

    if emit_body && let Some(s) = static_slice {
        resp_b.body.clear();
        let _ = resp_b.body.put_slice(s).ok()?;
    }

    Some(PreparedH1 {
        head_len,
        body_len: resp_len,
        emit_body,
    })
}

async fn send_prepared_h1<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    tx: &mut TxSlot<'a>,
    state: &ConnState,
    prep: PreparedH1,
    deadline: Option<Deadline>,
) -> bool {
    let head_bytes = state
        .hdr_encode_scratch
        .get(..prep.head_len)
        .map_or(&[][..], assume_init_slice);
    if prep.emit_body {
        let body_bytes = state
            .resp_body_scratch
            .get(..prep.body_len)
            .map_or(&[][..], assume_init_slice);
        tx.send_two_all(ctx, conn, head_bytes, body_bytes, deadline)
            .await
    } else {
        tx.send_slice_all(ctx, conn, head_bytes, deadline).await
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::similar_names
)]
async fn serve_h2_loop<'a, C, F>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    stream: &mut StreamBuf<'a>,
    tx: &mut TxSlot<'a>,
    cfg: &ServerConfig,
    clock: &C,
    state: &mut ConnState,
    send_initial_settings: bool,
    stats: &mut ConnStats,
    handler: &mut F,
) where
    C: Clock + ?Sized,
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    if send_initial_settings && let Some(h2) = state.h2.as_ref() {
        let mut init_buf = ByteBuf::from_uninit_slice(&mut state.hdr_encode_scratch);
        if h2.encode_local_settings(&mut init_buf).is_ok() {
            let wdl = Deadline::after(ctx.now(), cfg.write_timeout);
            if !tx.send_slice_all(ctx, conn, init_buf.as_bytes(), wdl).await {
                return;
            }
        }
    }

    loop {
        let (out_len, conn_closed) = drain_h2_batch(stream, cfg, clock, state, stats, handler);

        if out_len > 0 {
            let wdl = Deadline::after(ctx.now(), cfg.write_timeout);
            let slice = state
                .h2_out_scratch
                .get(..out_len)
                .map_or(&[][..], assume_init_slice);
            if !tx.send_slice_all(ctx, conn, slice, wdl).await {
                return;
            }
        }

        if conn_closed {
            return;
        }

        // Keep draining if another complete frame is already buffered.
        if stream.readable_len() >= 9
            && let Some(fh) = FrameHeader::decode(stream.readable())
            && stream.readable_len() >= 9 + (fh.length as usize)
        {
            continue;
        }

        let rdl = Deadline::after(ctx.now(), cfg.idle_keepalive_timeout);
        match recv_more(ctx, conn, stream, rdl).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

#[allow(clippy::similar_names, clippy::too_many_lines)]
fn drain_h2_batch<C, F>(
    stream: &mut StreamBuf<'_>,
    cfg: &ServerConfig,
    clock: &C,
    state: &mut ConnState,
    stats: &mut ConnStats,
    handler: &mut F,
) -> (usize, bool)
where
    C: Clock + ?Sized,
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let Some(h2) = state.h2.as_mut() else {
        return (0, true);
    };
    let mut out_buf = ByteBuf::from_uninit_slice(&mut state.h2_out_scratch);
    let mut conn_closed = false;

    loop {
        let Ok((consumed, event)) = h2.step(stream.readable(), &mut out_buf) else {
            stats.protocol_errors = stats.protocol_errors.saturating_add(1);
            conn_closed = true;
            break;
        };
        if consumed > 0 {
            stream.consume(consumed);
        }
        match event {
            Some(H2Event::RequestHeaders {
                stream_id,
                end_stream,
            }) => {
                if end_stream {
                    dispatch_h2_last_request(
                        h2,
                        cfg,
                        &mut state.date_cache,
                        clock.unix_now(),
                        &mut state.resp_body_scratch,
                        &mut out_buf,
                        handler,
                    );
                    stats.requests_served += 1;
                } else {
                    let p = PendingH2Req {
                        headers: h2.last_request_headers().clone(),
                        body_len: 0,
                        body: [0u8; 4096],
                    };
                    if state.pending_h2.try_push(p).is_err() {
                        let _ =
                            h2.send_rst_stream(stream_id, H2ErrorCode::RefusedStream, &mut out_buf);
                    }
                }
            }
            Some(H2Event::Data {
                stream_id,
                len,
                end_stream,
            }) => {
                if let Some(pos) = state
                    .pending_h2
                    .as_slice()
                    .iter()
                    .position(|p| p.headers.stream_id == stream_id)
                {
                    let data = h2.last_data();
                    let copy_n = len.min(data.len());
                    let mut overflow = false;
                    if let Some(entry) = state.pending_h2.as_mut_slice().get_mut(pos) {
                        if entry.body_len + copy_n > entry.body.len() {
                            overflow = true;
                        } else if let (Some(dst), Some(src)) = (
                            entry.body.get_mut(entry.body_len..entry.body_len + copy_n),
                            data.get(..copy_n),
                        ) {
                            dst.copy_from_slice(src);
                            entry.body_len += copy_n;
                        }
                    }
                    if overflow {
                        let _ = state.pending_h2.swap_remove(pos);
                        let _ = h2.send_rst_stream(
                            stream_id,
                            H2ErrorCode::EnhanceYourCalm,
                            &mut out_buf,
                        );
                    } else if end_stream && let Some(done) = state.pending_h2.swap_remove(pos) {
                        dispatch_h2_request(
                            h2,
                            &done.headers,
                            done.body.get(..done.body_len).unwrap_or(&[]),
                            cfg,
                            &mut state.date_cache,
                            clock.unix_now(),
                            &mut state.resp_body_scratch,
                            &mut out_buf,
                            handler,
                        );
                        stats.requests_served += 1;
                    }
                }
            }
            Some(H2Event::Trailers { stream_id }) => {
                if let Some(pos) = state
                    .pending_h2
                    .as_slice()
                    .iter()
                    .position(|p| p.headers.stream_id == stream_id)
                    && let Some(done) = state.pending_h2.swap_remove(pos)
                {
                    dispatch_h2_request(
                        h2,
                        &done.headers,
                        done.body.get(..done.body_len).unwrap_or(&[]),
                        cfg,
                        &mut state.date_cache,
                        clock.unix_now(),
                        &mut state.resp_body_scratch,
                        &mut out_buf,
                        handler,
                    );
                    stats.requests_served += 1;
                }
            }
            Some(H2Event::StreamReset { stream_id, .. }) => {
                if let Some(pos) = state
                    .pending_h2
                    .as_slice()
                    .iter()
                    .position(|p| p.headers.stream_id == stream_id)
                {
                    let _ = state.pending_h2.swap_remove(pos);
                }
            }
            Some(H2Event::GoAway { .. }) => {
                conn_closed = true;
                break;
            }
            Some(
                H2Event::SettingsApplied | H2Event::PingAck(_) | H2Event::ResponseHeaders { .. },
            ) => {}
            None => {
                if consumed == 0 {
                    break;
                }
            }
        }
        if out_buf.remaining() < 4096 {
            break;
        }
    }

    (out_buf.len(), conn_closed)
}

/// Fast-path HTTP/2 request dispatch reading directly from `h2.last_request_headers()` with zero header struct clone.
#[allow(clippy::too_many_arguments)]
fn dispatch_h2_last_request<F>(
    h2: &mut H2Connection,
    cfg: &ServerConfig,
    date_cache: &mut DateCache,
    now_unix: UnixTimestamp,
    body_scratch: &mut [MaybeUninit<u8>],
    out_buf: &mut ByteBuf<'_>,
    handler: &mut F,
) where
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let stream_id;
    let is_head;
    let mut resp_b = ResponseBuilder::new(body_scratch);
    {
        let req_hdrs = h2.last_request_headers();
        stream_id = req_hdrs.stream_id;
        let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
        for (k, v) in req_hdrs.regular_headers.as_slice() {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::parse(k.as_bytes()),
                HeaderValue::parse(v.as_bytes()),
            ) {
                let _ = hdrs.push(hn, hv);
            }
        }
        let method = Method::parse(req_hdrs.method.as_bytes()).unwrap_or(Method::Get);
        is_head = method == Method::Head;
        let target = Uri::parse(req_hdrs.path.as_str()).unwrap_or_else(|_| unreachable_root());
        let req = Request {
            version: Version::Http2,
            method,
            target,
            path: target.path(),
            query: target.query(),
            headers: &hdrs,
            body: &[],
        };
        handler(&req, &mut resp_b);
    }
    finish_h2_response(
        h2, stream_id, is_head, cfg, date_cache, now_unix, &resp_b, out_buf,
    );
}

#[allow(clippy::too_many_arguments)]
fn dispatch_h2_request<F>(
    h2: &mut H2Connection,
    req_hdrs: &H2RequestHeaders,
    body: &[u8],
    cfg: &ServerConfig,
    date_cache: &mut DateCache,
    now_unix: UnixTimestamp,
    body_scratch: &mut [MaybeUninit<u8>],
    out_buf: &mut ByteBuf<'_>,
    handler: &mut F,
) where
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    for (k, v) in req_hdrs.regular_headers.as_slice() {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::parse(k.as_bytes()),
            HeaderValue::parse(v.as_bytes()),
        ) {
            let _ = hdrs.push(hn, hv);
        }
    }
    let method = Method::parse(req_hdrs.method.as_bytes()).unwrap_or(Method::Get);
    let is_head = method == Method::Head;
    let target = Uri::parse(req_hdrs.path.as_str()).unwrap_or_else(|_| unreachable_root());

    let mut resp_b = ResponseBuilder::new(body_scratch);
    let req = Request {
        version: Version::Http2,
        method,
        target,
        path: target.path(),
        query: target.query(),
        headers: &hdrs,
        body,
    };
    handler(&req, &mut resp_b);
    finish_h2_response(
        h2,
        req_hdrs.stream_id,
        is_head,
        cfg,
        date_cache,
        now_unix,
        &resp_b,
        out_buf,
    );
}

#[allow(clippy::too_many_arguments)]
fn finish_h2_response(
    h2: &mut H2Connection,
    stream_id: u32,
    is_head: bool,
    cfg: &ServerConfig,
    date_cache: &mut DateCache,
    now_unix: UnixTimestamp,
    resp_b: &ResponseBuilder<'_>,
    out_buf: &mut ByteBuf<'_>,
) {
    let resp_body = resp_b.body_bytes();
    let emit_body = !is_head && !resp_b.status().forbids_body();
    let date_hdr = if cfg.emit_date_header {
        date_cache.get(now_unix)
    } else {
        None
    };
    let end_stream = !emit_body || resp_body.is_empty();
    let mut allow_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut allow_buf = ByteBuf::from_uninit_slice(&mut allow_raw);
    if let Some(mask) = resp_b.allow_mask
        && mask.format_allow(&mut allow_buf).is_ok()
        && let Ok(allow_str) = core::str::from_utf8(allow_buf.as_bytes())
    {
        let mut with_allow = resp_b.headers().clone();
        let _ = with_allow.append_known(WellKnownHeader::Allow, allow_str);
        let _ = h2.send_response_headers(
            stream_id,
            resp_b.status(),
            &with_allow,
            date_hdr,
            Some(resp_body.len() as u64),
            end_stream,
            out_buf,
        );
    } else {
        let _ = h2.send_response_headers(
            stream_id,
            resp_b.status(),
            resp_b.headers(),
            date_hdr,
            Some(resp_body.len() as u64),
            end_stream,
            out_buf,
        );
    }
    if !end_stream {
        let _ = h2.send_data(stream_id, resp_body, true, out_buf);
    }
}

async fn read_h1_body<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    stream: &mut StreamBuf<'a>,
    framing: BodyFraming,
    max_body_bytes: u64,
    timeout: Duration,
    out: &mut ByteBuf<'_>,
) -> Result<usize, StatusCode> {
    let deadline = Deadline::after(ctx.now(), timeout);
    match framing {
        BodyFraming::None | BodyFraming::CloseDelimited => Ok(0),
        BodyFraming::ContentLength(total) => {
            if total > max_body_bytes || total > (out.remaining() as u64) {
                return Err(StatusCode::CONTENT_TOO_LARGE);
            }
            let target = usize::try_from(total).map_err(|_| StatusCode::CONTENT_TOO_LARGE)?;
            while out.len() < target {
                if !stream.is_empty() {
                    let take = (target - out.len()).min(stream.readable_len());
                    let _ = out
                        .put_slice(stream.readable().get(..take).unwrap_or(&[]))
                        .map_err(|_| StatusCode::CONTENT_TOO_LARGE)?;
                    stream.consume(take);
                    continue;
                }
                match recv_more(ctx, conn, stream, deadline).await {
                    Ok(0) => return Err(StatusCode::BAD_REQUEST),
                    Ok(_) => {}
                    Err(Errno::ETIMEDOUT | Errno::ECANCELED) => {
                        return Err(StatusCode::REQUEST_TIMEOUT);
                    }
                    Err(_) => return Err(StatusCode::BAD_REQUEST),
                }
            }
            Ok(out.len())
        }
        BodyFraming::Chunked => {
            let mut dec = ChunkedDecoder::new(max_body_bytes);
            loop {
                match dec.decode(stream.readable(), out) {
                    Ok(ChunkStep::Done { consumed }) => {
                        stream.consume(consumed);
                        return Ok(out.len());
                    }
                    Ok(ChunkStep::Progress { consumed, .. }) => {
                        stream.consume(consumed);
                    }
                    Ok(ChunkStep::NeedMore) => match recv_more(ctx, conn, stream, deadline).await {
                        Ok(0) => return Err(StatusCode::BAD_REQUEST),
                        Ok(_) => {}
                        Err(Errno::ETIMEDOUT | Errno::ECANCELED) => {
                            return Err(StatusCode::REQUEST_TIMEOUT);
                        }
                        Err(_) => return Err(StatusCode::BAD_REQUEST),
                    },
                    Err(H1Error::BodyTooLarge | H1Error::Capacity) => {
                        return Err(StatusCode::CONTENT_TOO_LARGE);
                    }
                    Err(_) => return Err(StatusCode::BAD_REQUEST),
                }
            }
        }
    }
}

async fn send_simple_error<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    tx: &mut TxSlot<'a>,
    state: &mut ConnState,
    version: Version,
    status: StatusCode,
    timeout: Duration,
) {
    let mut hdr_buf = ByteBuf::from_uninit_slice(&mut state.hdr_encode_scratch);
    let empty_hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    if encode_response_head(
        version,
        status,
        &empty_hdrs,
        Some(0),
        false,
        false,
        None,
        &mut hdr_buf,
    )
    .is_ok()
    {
        let wdl = Deadline::after(ctx.now(), timeout);
        let _ = tx.send_slice_all(ctx, conn, hdr_buf.as_bytes(), wdl).await;
    }
}

/// Zero-copy DMA receive directly into the writable tail of `stream`.
async fn recv_more<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    stream: &mut StreamBuf<'a>,
    deadline: Option<Deadline>,
) -> Result<usize, Errno> {
    let Some(tail) = stream.take_recv_tail() else {
        return Err(Errno::ENOBUFS);
    };
    let tail_len = tail.capacity();
    #[allow(clippy::cast_possible_truncation)]
    let sub = Submission::recv(conn, tail_len as u32, 0, false);
    let (res, dma) = ctx
        .submit_io(sub, DmaResource::ReadSlice(tail), deadline)
        .await;
    match (res, dma) {
        (Ok(n), DmaResource::ReadBuf(buf)) => {
            // Simulator already called `finish_read(added)` and converted `ReadSlice` -> `ReadBuf`.
            let added = (n as usize).min(tail_len);
            stream.restore_buf(buf);
            Ok(added)
        }
        (Ok(n), DmaResource::ReadSlice(slice_mut)) => {
            // Real kernel io_uring wrote `added` bytes at `slice_mut.offset()`; commit via `finish_read`.
            let added = (n as usize).min(tail_len);
            #[allow(unsafe_code)]
            // SAFETY: Kernel DMA initialized `added` bytes starting at `slice_mut.offset()`.
            let buf = unsafe { slice_mut.finish_read(added) };
            stream.restore_buf(buf);
            Ok(added)
        }
        (Err(e), dma) => {
            if let Some(buf) = dma.into_io_buf() {
                stream.restore_buf(buf);
            }
            Err(e)
        }
        (Ok(_), dma) => {
            if let Some(buf) = dma.into_io_buf() {
                stream.restore_buf(buf);
            }
            Err(Errno::EIO)
        }
    }
}

#[inline]
#[allow(unsafe_code)]
const fn assume_init_slice(s: &[MaybeUninit<u8>]) -> &[u8] {
    // SAFETY: Caller only passes slices written by `ByteBuf::from_uninit_slice` up to `buf.len()`.
    unsafe { core::slice::from_raw_parts(s.as_ptr().cast::<u8>(), s.len()) }
}

fn unreachable_root() -> Uri<'static> {
    Uri::parse("/").unwrap_or_else(|_| rcore_sys::exit(134))
}
