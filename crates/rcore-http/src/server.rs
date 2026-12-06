//! Unified async HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2c` prior-knowledge + `Upgrade: h2c`) server
//! running identically over `LinuxUring` (`ShardedRuntime`) and `rcore-sim` (`SimEngine`).
//!
//! Zero heap allocations in steady state: each connection borrows a pre-faulted [`ConnState`]
//! (typically leased from a shard-local `rcore_alloc::Pool<ConnState>`) and two DMA [`IoBuf`]s
//! from [`IoPool`]. That keeps the async `serve_connection` future compact (`< 1 KiB`), fitting
//! inside the runtime's inline task slabs for hundreds of concurrent connections per shard.

use core::mem::MaybeUninit;

use rcore_bytes::ByteBuf;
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

/// Pending HTTP/2 response body awaiting flow-control window or output buffer space.
struct PendingH2Resp {
    stream_id: u32,
    sent: usize,
    len: usize,
    body: [u8; 16_384],
}

/// All initialized protocol state of a connection (split from raw scratch so `init_in` is
/// verified exhaustive at compile time via `_assert_conn_proto_fields`).
struct ConnProto {
    date_cache: DateCache,
    h1_head_len: usize,
    h2: Option<H2Connection>,
    pending_h2: InlineVec<PendingH2Req, 4>,
    pending_h2_resp: InlineVec<PendingH2Resp, 4>,
}

/// Compile-time guard: adding any field to `ConnProto` fails to compile until `ConnState::init_in`
/// initializes it too.
const fn assert_conn_proto_fields(p: &ConnProto) {
    let ConnProto {
        date_cache: _,
        h1_head_len: _,
        h2: _,
        pending_h2: _,
        pending_h2_resp: _,
    } = p;
}

/// Pre-allocated per-connection scratch & HTTP/2 protocol state.
///
/// Intended to be carved once at startup in a shard-local `rcore_alloc::Pool<ConnState>` so
/// every connection task's `Future` frame stays compact with zero heap allocations.
pub struct ConnState {
    proto: ConnProto,
    resp_body_scratch: [MaybeUninit<u8>; 16_384],
    req_body_scratch: [MaybeUninit<u8>; 16_384],
    h1_head_scratch: [MaybeUninit<u8>; 16_384],
    hdr_encode_scratch: [MaybeUninit<u8>; 4_096],
    h2_out_scratch: [MaybeUninit<u8>; 20_480],
}

impl core::fmt::Debug for ConnState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnState")
            .field("has_h2", &self.proto.h2.is_some())
            .field("pending_h2", &self.proto.pending_h2.len())
            .field("pending_h2_resp", &self.proto.pending_h2_resp.len())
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
        let p_proto = unsafe { &raw mut (*base).proto };

        // SAFETY: `p_proto` is uniquely owned and aligned for `ConnProto`.
        let p_date = unsafe { &raw mut (*p_proto).date_cache };
        // SAFETY: `p_date` points to uninitialized `DateCache` field.
        unsafe { p_date.write(DateCache::new()) };

        // SAFETY: `p_proto` is uniquely owned and aligned for `ConnProto`.
        let p_hlen = unsafe { &raw mut (*p_proto).h1_head_len };
        // SAFETY: `p_hlen` points to uninitialized `usize` field.
        unsafe { p_hlen.write(0) };

        // SAFETY: `p_proto` is uniquely owned and aligned for `ConnProto`.
        let p_h2 = unsafe { &raw mut (*p_proto).h2 };
        // SAFETY: `p_h2` points to uninitialized `Option<H2Connection>` field.
        unsafe { p_h2.write(None) };

        // SAFETY: `p_proto` is uniquely owned and aligned for `ConnProto`.
        let p_pending = unsafe { &raw mut (*p_proto).pending_h2 };
        // SAFETY: `p_pending` points to uninitialized `InlineVec<PendingH2Req, 4>` field.
        unsafe { p_pending.write(InlineVec::new()) };

        // SAFETY: `p_proto` is uniquely owned and aligned for `ConnProto`.
        let p_pending_resp = unsafe { &raw mut (*p_proto).pending_h2_resp };
        // SAFETY: `p_pending_resp` points to uninitialized `InlineVec<PendingH2Resp, 4>` field.
        unsafe { p_pending_resp.write(InlineVec::new()) };

        // SAFETY: `proto` is fully initialized above; all remaining fields are `[MaybeUninit<u8>; N]`.
        let out = unsafe { slot.assume_init_mut() };
        assert_conn_proto_fields(&out.proto);
        out
    }

    /// Resets transient protocol state for connection reuse across `Pool` leases.
    pub fn reset(&mut self) {
        self.proto.h1_head_len = 0;
        self.proto.h2 = None;
        self.proto.pending_h2.clear();
        self.proto.pending_h2_resp.clear();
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
        let mut read_deadline = Deadline::after(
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
                            // Zero-copy request borrow -> encode response synchronously before `.await`.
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

                        // Request has a body: preserve exact raw head bytes in `h1_head_scratch`
                        // so nothing (URI, method, headers) is ever truncated or rewritten.
                        let raw_head = stream.readable().get(..head_len).unwrap_or(&[]);
                        let mut hcopy = ByteBuf::from_uninit_slice(&mut state.h1_head_scratch);
                        if hcopy.put_slice(raw_head).is_err() {
                            break H1HeadAction::Error(H1Error::HeadersTooLarge);
                        }
                        state.proto.h1_head_len = hcopy.len();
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
                    if is_first_bytes {
                        // Switch from keep-alive idle timeout to tight header-read timeout once bytes start.
                        is_first_bytes = false;
                        read_deadline = Deadline::after(ctx.now(), cfg.header_read_timeout);
                    }
                }
                Err(Errno::ENOBUFS) => break H1HeadAction::Error(H1Error::HeadersTooLarge),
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
                state.proto.h2 = Some(H2Connection::new(H2Role::Server, cfg.limits));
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
                #[allow(unsafe_code)]
                // SAFETY: `try_prepare_h2c_upgrade` initialized `h2_out_scratch[..upgraded_len]`.
                let out_bytes = state
                    .h2_out_scratch
                    .get(..upgraded_len)
                    .map_or(&[][..], |s| unsafe { assume_init_slice(s) });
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
                // Check Content-Length against limits BEFORE emitting `100 Continue`.
                if let BodyFraming::ContentLength(total) = framing
                    && (total > cfg.limits.max_body_bytes
                        || total > (state.req_body_scratch.len() as u64))
                {
                    stats.protocol_errors = stats.protocol_errors.saturating_add(1);
                    send_simple_error(
                        ctx,
                        &conn,
                        &mut tx,
                        state,
                        version,
                        StatusCode::CONTENT_TOO_LARGE,
                        cfg.write_timeout,
                    )
                    .await;
                    break 'conn;
                }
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
    // Validate HTTP2-Settings and open upgraded stream 1 BEFORE running `handler` so a rejected
    // upgrade falls back cleanly to HTTP/1.1 without invoking `handler` twice.
    let mut settings_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut settings_buf = ByteBuf::from_uninit_slice(&mut settings_raw);
    let _ = decode_http2_settings_header(headers, &mut settings_buf).ok()?;

    let mut h2 = H2Connection::new(H2Role::Server, cfg.limits);
    h2.apply_upgrade_settings(settings_buf.as_bytes()).ok()?;
    h2.open_upgraded_stream_1().ok()?;

    let mut out = ByteBuf::from_uninit_slice(&mut state.h2_out_scratch);
    let _ = out
        .put_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: h2c\r\n\r\n",
        )
        .ok()?;
    h2.encode_local_settings(&mut out).ok()?;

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

    let date_hdr = if cfg.emit_date_header {
        state.proto.date_cache.get(clock.unix_now())
    } else {
        None
    };
    let resp_body = resp_b.body_bytes();
    let end_stream =
        method == Method::Head || resp_body.is_empty() || resp_b.status().forbids_body();
    let mut allow_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut allow_buf = ByteBuf::from_uninit_slice(&mut allow_raw);
    let hdr_res = if let Some(mask) = resp_b.allow_mask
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
    };
    if hdr_res.is_err() {
        let _ = h2.send_goaway(1, H2ErrorCode::InternalError, &mut out);
        state.proto.h2 = Some(h2);
        return Some(out.len());
    }
    if !end_stream {
        let sent = h2.send_data(1, resp_body, true, &mut out).unwrap_or(0);
        if sent < resp_body.len() {
            queue_pending_h2_resp(
                &mut state.proto.pending_h2_resp,
                &mut h2,
                1,
                resp_body,
                sent,
                &mut out,
            );
        }
    }
    let total = out.len();
    state.proto.h2 = Some(h2);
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
        state.proto.date_cache.get(clock.unix_now())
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
    // Re-parse exact preserved raw head bytes from `h1_head_scratch` (zero truncation).
    #[allow(unsafe_code)]
    // SAFETY: `h1_head_scratch[..state.proto.h1_head_len]` was written in `H1HeadAction::ReadBody`.
    let raw_head = state
        .h1_head_scratch
        .get(..state.proto.h1_head_len)
        .map_or(&[][..], |s| unsafe { assume_init_slice(s) });
    let Ok(H1ParseStatus::Complete { head, .. }) =
        parse_request_head::<DEFAULT_MAX_HEADERS>(raw_head, &cfg.limits)
    else {
        return None;
    };
    #[allow(unsafe_code)]
    // SAFETY: `req_body_scratch[..body_len]` was initialized by `read_h1_body`.
    let body_slice = state
        .req_body_scratch
        .get(..body_len)
        .map_or(&[][..], |s| unsafe { assume_init_slice(s) });

    let mut resp_b = ResponseBuilder::new(&mut state.resp_body_scratch);
    let req = Request {
        version,
        method: head.method,
        target: head.target,
        path: head.target.path(),
        query: head.target.query(),
        headers: &head.headers,
        body: body_slice,
    };
    handler(&req, &mut resp_b);

    let static_slice = resp_b.static_body;
    let resp_len = static_slice.map_or(resp_b.body.len(), <[u8]>::len);
    let emit_body = !is_head_req && !resp_b.status().forbids_body() && resp_len > 0;
    let date_hdr = if cfg.emit_date_header {
        state.proto.date_cache.get(clock.unix_now())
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
    #[allow(unsafe_code)]
    // SAFETY: `hdr_encode_scratch[..prep.head_len]` was written by `encode_response_head`.
    let head_bytes = state
        .hdr_encode_scratch
        .get(..prep.head_len)
        .map_or(&[][..], |s| unsafe { assume_init_slice(s) });
    if prep.emit_body {
        #[allow(unsafe_code)]
        // SAFETY: `resp_body_scratch[..prep.body_len]` was written by `ResponseBuilder`.
        let body_bytes = state
            .resp_body_scratch
            .get(..prep.body_len)
            .map_or(&[][..], |s| unsafe { assume_init_slice(s) });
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
    if send_initial_settings && let Some(h2) = state.proto.h2.as_ref() {
        let mut init_buf = ByteBuf::from_uninit_slice(&mut state.hdr_encode_scratch);
        if h2.encode_local_settings(&mut init_buf).is_ok() {
            let wdl = Deadline::after(ctx.now(), cfg.write_timeout);
            if !tx.send_slice_all(ctx, conn, init_buf.as_bytes(), wdl).await {
                return;
            }
        }
    }

    loop {
        let (out_len, conn_closed, more_pending_send) =
            drain_h2_batch(stream, cfg, clock, state, stats, handler);

        if out_len > 0 {
            let wdl = Deadline::after(ctx.now(), cfg.write_timeout);
            #[allow(unsafe_code)]
            // SAFETY: `drain_h2_batch` initialized `h2_out_scratch[..out_len]`.
            let slice = state
                .h2_out_scratch
                .get(..out_len)
                .map_or(&[][..], |s| unsafe { assume_init_slice(s) });
            if !tx.send_slice_all(ctx, conn, slice, wdl).await {
                return;
            }
        }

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

        let rdl = Deadline::after(ctx.now(), cfg.idle_keepalive_timeout);
        match recv_more(ctx, conn, stream, rdl).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// Resumes queued partial HTTP/2 response bodies as send window / output buffer space becomes available.
fn flush_pending_h2_resps(
    pending: &mut InlineVec<PendingH2Resp, 4>,
    h2: &mut H2Connection,
    out_buf: &mut ByteBuf<'_>,
) -> bool {
    let mut idx = 0usize;
    let mut needs_more_out = false;
    while idx < pending.len() {
        let mut finished = false;
        let mut remove = false;
        if let Some(entry) = pending.as_mut_slice().get_mut(idx) {
            let rem = entry.body.get(entry.sent..entry.len).unwrap_or(&[]);
            if rem.is_empty() {
                finished = true;
            } else {
                match h2.send_data(entry.stream_id, rem, true, out_buf) {
                    Ok(n) => {
                        entry.sent += n;
                        if entry.sent >= entry.len {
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
            let _ = pending.swap_remove(idx);
        } else {
            idx += 1;
        }
        if out_buf.remaining() < 512 {
            break;
        }
    }
    needs_more_out
}

fn queue_pending_h2_resp(
    pending: &mut InlineVec<PendingH2Resp, 4>,
    h2: &mut H2Connection,
    stream_id: u32,
    resp_body: &[u8],
    sent: usize,
    out_buf: &mut ByteBuf<'_>,
) {
    let mut entry = PendingH2Resp {
        stream_id,
        sent,
        len: resp_body.len().min(16_384),
        body: [0u8; 16_384],
    };
    let copy_len = entry.len;
    if let (Some(dst), Some(src)) = (entry.body.get_mut(..copy_len), resp_body.get(..copy_len)) {
        dst.copy_from_slice(src);
    }
    if pending.try_push(entry).is_err() {
        let _ = h2.send_rst_stream(stream_id, H2ErrorCode::InternalError, out_buf);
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
) -> (usize, bool, bool)
where
    C: Clock + ?Sized,
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let Some(h2) = state.proto.h2.as_mut() else {
        return (0, true, false);
    };
    let mut out_buf = ByteBuf::from_uninit_slice(&mut state.h2_out_scratch);
    let mut conn_closed = false;

    let mut more_pending =
        flush_pending_h2_resps(&mut state.proto.pending_h2_resp, h2, &mut out_buf);

    loop {
        let Ok((consumed, event)) = h2.step(stream.readable(), &mut out_buf) else {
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
                // Zero-copy slice from `stream.readable()` BEFORE `stream.consume(consumed)`.
                if let Some(pos) = state
                    .proto
                    .pending_h2
                    .as_slice()
                    .iter()
                    .position(|p| p.headers.stream_id == stream_id)
                {
                    let data = stream
                        .readable()
                        .get(offset..offset.saturating_add(len))
                        .unwrap_or(&[]);
                    let copy_n = data.len();
                    let mut overflow = false;
                    if let Some(entry) = state.proto.pending_h2.as_mut_slice().get_mut(pos) {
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
                    if consumed > 0 {
                        stream.consume(consumed);
                    }
                    if overflow {
                        let _ = state.proto.pending_h2.swap_remove(pos);
                        let _ = h2.send_rst_stream(
                            stream_id,
                            H2ErrorCode::EnhanceYourCalm,
                            &mut out_buf,
                        );
                    } else if end_stream && let Some(done) = state.proto.pending_h2.swap_remove(pos)
                    {
                        if !dispatch_h2_request(
                            h2,
                            &done.headers,
                            done.body.get(..done.body_len).unwrap_or(&[]),
                            cfg,
                            &mut state.proto.date_cache,
                            clock.unix_now(),
                            &mut state.resp_body_scratch,
                            &mut state.proto.pending_h2_resp,
                            &mut out_buf,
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
                        if end_stream {
                            if !dispatch_h2_last_request(
                                h2,
                                cfg,
                                &mut state.proto.date_cache,
                                clock.unix_now(),
                                &mut state.resp_body_scratch,
                                &mut state.proto.pending_h2_resp,
                                &mut out_buf,
                                handler,
                            ) {
                                conn_closed = true;
                                break;
                            }
                            stats.requests_served += 1;
                        } else {
                            let p = PendingH2Req {
                                headers: h2.last_request_headers().clone(),
                                body_len: 0,
                                body: [0u8; 4096],
                            };
                            if state.proto.pending_h2.try_push(p).is_err() {
                                let _ = h2.send_rst_stream(
                                    stream_id,
                                    H2ErrorCode::RefusedStream,
                                    &mut out_buf,
                                );
                            }
                        }
                    }
                    Some(H2Event::Trailers { stream_id }) => {
                        if let Some(pos) = state
                            .proto
                            .pending_h2
                            .as_slice()
                            .iter()
                            .position(|p| p.headers.stream_id == stream_id)
                            && let Some(done) = state.proto.pending_h2.swap_remove(pos)
                        {
                            if !dispatch_h2_request(
                                h2,
                                &done.headers,
                                done.body.get(..done.body_len).unwrap_or(&[]),
                                cfg,
                                &mut state.proto.date_cache,
                                clock.unix_now(),
                                &mut state.resp_body_scratch,
                                &mut state.proto.pending_h2_resp,
                                &mut out_buf,
                                handler,
                            ) {
                                conn_closed = true;
                                break;
                            }
                            stats.requests_served += 1;
                        }
                    }
                    Some(H2Event::StreamReset { stream_id, .. }) => {
                        if let Some(pos) = state
                            .proto
                            .pending_h2
                            .as_slice()
                            .iter()
                            .position(|p| p.headers.stream_id == stream_id)
                        {
                            let _ = state.proto.pending_h2.swap_remove(pos);
                        }
                        if let Some(pos) = state
                            .proto
                            .pending_h2_resp
                            .as_slice()
                            .iter()
                            .position(|p| p.stream_id == stream_id)
                        {
                            let _ = state.proto.pending_h2_resp.swap_remove(pos);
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
                        if !state.proto.pending_h2_resp.is_empty() {
                            more_pending |= flush_pending_h2_resps(
                                &mut state.proto.pending_h2_resp,
                                h2,
                                &mut out_buf,
                            );
                        }
                    }
                    Some(H2Event::Data { .. }) => {}
                    None => {
                        if consumed > 0 && !state.proto.pending_h2_resp.is_empty() {
                            more_pending |= flush_pending_h2_resps(
                                &mut state.proto.pending_h2_resp,
                                h2,
                                &mut out_buf,
                            );
                        }
                        if consumed == 0 {
                            break;
                        }
                    }
                }
            }
        }
        if out_buf.remaining() < 4096 {
            more_pending |= !state.proto.pending_h2_resp.is_empty();
            break;
        }
    }

    (out_buf.len(), conn_closed, more_pending)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_h2_last_request<F>(
    h2: &mut H2Connection,
    cfg: &ServerConfig,
    date_cache: &mut DateCache,
    now_unix: UnixTimestamp,
    body_scratch: &mut [MaybeUninit<u8>],
    pending_resp: &mut InlineVec<PendingH2Resp, 4>,
    out_buf: &mut ByteBuf<'_>,
    handler: &mut F,
) -> bool
where
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let stream_id;
    let is_head;
    let mut resp_b = ResponseBuilder::new(body_scratch);
    {
        let req_hdrs = h2.last_request_headers();
        stream_id = req_hdrs.stream_id;
        let Ok(method) = Method::parse(req_hdrs.method.as_bytes()) else {
            let _ = h2.send_rst_stream(stream_id, H2ErrorCode::ProtocolError, out_buf);
            return true;
        };
        let Ok((target, _)) = Uri::parse_http_target(req_hdrs.path.as_str()) else {
            let _ = h2.send_rst_stream(stream_id, H2ErrorCode::ProtocolError, out_buf);
            return true;
        };
        let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
        for (k, v) in req_hdrs.regular_headers.as_slice() {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::parse(k.as_bytes()),
                HeaderValue::parse(v.as_bytes()),
            ) {
                let _ = hdrs.push(hn, hv);
            }
        }
        is_head = method == Method::Head;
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
        h2,
        stream_id,
        is_head,
        cfg,
        date_cache,
        now_unix,
        &resp_b,
        pending_resp,
        out_buf,
    )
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
    pending_resp: &mut InlineVec<PendingH2Resp, 4>,
    out_buf: &mut ByteBuf<'_>,
    handler: &mut F,
) -> bool
where
    F: FnMut(&Request<'_>, &mut ResponseBuilder<'_>),
{
    let Ok(method) = Method::parse(req_hdrs.method.as_bytes()) else {
        let _ = h2.send_rst_stream(req_hdrs.stream_id, H2ErrorCode::ProtocolError, out_buf);
        return true;
    };
    let Ok((target, _)) = Uri::parse_http_target(req_hdrs.path.as_str()) else {
        let _ = h2.send_rst_stream(req_hdrs.stream_id, H2ErrorCode::ProtocolError, out_buf);
        return true;
    };
    let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    for (k, v) in req_hdrs.regular_headers.as_slice() {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::parse(k.as_bytes()),
            HeaderValue::parse(v.as_bytes()),
        ) {
            let _ = hdrs.push(hn, hv);
        }
    }
    let is_head = method == Method::Head;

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
        pending_resp,
        out_buf,
    )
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
    pending_resp: &mut InlineVec<PendingH2Resp, 4>,
    out_buf: &mut ByteBuf<'_>,
) -> bool {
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
    let hdr_res = if let Some(mask) = resp_b.allow_mask
        && mask.format_allow(&mut allow_buf).is_ok()
        && let Ok(allow_str) = core::str::from_utf8(allow_buf.as_bytes())
    {
        let mut with_allow = resp_b.headers().clone();
        let _ = with_allow.append_known(WellKnownHeader::Allow, allow_str);
        h2.send_response_headers(
            stream_id,
            resp_b.status(),
            &with_allow,
            date_hdr,
            Some(resp_body.len() as u64),
            end_stream,
            out_buf,
        )
    } else {
        h2.send_response_headers(
            stream_id,
            resp_b.status(),
            resp_b.headers(),
            date_hdr,
            Some(resp_body.len() as u64),
            end_stream,
            out_buf,
        )
    };
    if hdr_res.is_err() {
        let _ = h2.send_goaway(
            h2.last_peer_stream_id(),
            H2ErrorCode::InternalError,
            out_buf,
        );
        return false;
    }
    if !end_stream {
        let sent = h2
            .send_data(stream_id, resp_body, true, out_buf)
            .unwrap_or(0);
        if sent < resp_body.len() {
            queue_pending_h2_resp(pending_resp, h2, stream_id, resp_body, sent, out_buf);
        }
    }
    true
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
        BodyFraming::None | BodyFraming::CloseDelimited | BodyFraming::Tunnel => Ok(0),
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
                    Ok(ChunkStep::OutputFull) => return Err(StatusCode::CONTENT_TOO_LARGE),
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
    let encoded_len = {
        let mut hdr_buf = ByteBuf::from_uninit_slice(&mut state.hdr_encode_scratch);
        let empty_hdrs = Headers::<1>::new();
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
            Some(hdr_buf.len())
        } else {
            None
        }
    };
    if let Some(n) = encoded_len {
        #[allow(unsafe_code)]
        // SAFETY: `hdr_encode_scratch[..n]` was just initialized by `encode_response_head`.
        let bytes = state
            .hdr_encode_scratch
            .get(..n)
            .map_or(&[][..], |s| unsafe { assume_init_slice(s) });
        let wdl = Deadline::after(ctx.now(), timeout);
        let _ = tx.send_slice_all(ctx, conn, bytes, wdl).await;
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
    let Ok(tail_u32) = u32::try_from(tail_len) else {
        stream.restore_buf(tail.into_inner());
        return Err(Errno::EINVAL);
    };
    let sub = Submission::recv(conn, tail_u32, 0, false);
    let (res, dma) = ctx
        .submit_io(sub, DmaResource::ReadSlice(tail), deadline)
        .await;
    match (res, dma) {
        (Ok(n), DmaResource::ReadBuf(buf)) => {
            let added = n as usize;
            stream.restore_buf(buf);
            if added > tail_len {
                return Err(Errno::EIO);
            }
            Ok(added)
        }
        (Ok(n), DmaResource::ReadSlice(slice_mut)) => {
            let added = n as usize;
            if added > tail_len {
                stream.restore_buf(slice_mut.into_inner());
                return Err(Errno::EIO);
            }
            #[allow(unsafe_code)]
            // SAFETY: Kernel DMA initialized `added <= tail_len` bytes starting at `slice_mut.offset()`.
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

/// # Safety
/// Every byte in `s` must have been initialized prior to calling this function.
#[inline]
#[allow(unsafe_code)]
const unsafe fn assume_init_slice(s: &[MaybeUninit<u8>]) -> &[u8] {
    // SAFETY: Guaranteed by caller contract.
    unsafe { core::slice::from_raw_parts(s.as_ptr().cast::<u8>(), s.len()) }
}
