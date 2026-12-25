//! Async `#![forbid(unsafe_code)]` HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2c`) client built on
//! [`ShardCtx`] + [`IoPool`].
//!
//! Runs identically over Linux `io_uring` and `carbyne-sim` deterministic simulation.

// An `async fn` keeps its arguments twice, and these futures are large already.
#![allow(clippy::manual_async_fn)]

use core::slice;

use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{FullError, InlineVec};
use carbyne_dns::DnsError;
use carbyne_io::{IoBuf, IoPool, StreamBuf, TcpConn};
use carbyne_ops::semconv::ErrorType;
use carbyne_ops::{ShardTelemetry, TraceContext};
use carbyne_runtime::ShardCtx;
use carbyne_sys::OsError;
use carbyne_time::{Deadline, Duration};
use carbyne_tls::{TlsError, TlsStream, TlsStreamError};

use crate::h1::{
    BodyFraming, ChunkStep, ChunkedDecoder, H1Error, H1ParseStatus, encode_request_head,
    parse_response_head,
};
use crate::h2::{H2Connection, H2ErrorCode, H2Event};
use crate::observe::{Attempts, origin_of};
use crate::pool::{Origin, format_origin_host};
use crate::trace::sent_headers;
use crate::transport::TransportError;
use crate::types::{
    DEFAULT_MAX_HEADERS, Headers, HttpLimits, Method, StatusCode, Version, WellKnownHeader,
};

/// Error returned by HTTP/1.x, HTTP/2, or HTTPS client requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    Io(OsError),
    Tls(TlsError),
    Dns(DnsError),
    PoolExhausted,
    Protocol(H1Error),
    H2Protocol(H2ErrorCode),
    UnexpectedEof,
    Capacity,
}

impl From<TlsStreamError> for ClientError {
    #[inline]
    fn from(e: TlsStreamError) -> Self {
        match e {
            TlsStreamError::Tls(t) => Self::Tls(t),
            TlsStreamError::Io(io) => Self::Io(io),
            TlsStreamError::UnexpectedEof => Self::UnexpectedEof,
            TlsStreamError::PoolExhausted | TlsStreamError::HandshakePoolExhausted => {
                Self::PoolExhausted
            }
            TlsStreamError::BufferFull => Self::Capacity,
        }
    }
}

impl From<TransportError> for ClientError {
    #[inline]
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::Io(io) => Self::Io(io),
            TransportError::Tls(t) => Self::Tls(t),
            TransportError::UnexpectedEof => Self::UnexpectedEof,
            TransportError::PoolExhausted => Self::PoolExhausted,
            TransportError::BufferFull => Self::Capacity,
        }
    }
}

impl From<DnsError> for ClientError {
    #[inline]
    fn from(e: DnsError) -> Self {
        Self::Dns(e)
    }
}

impl core::fmt::Display for ClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "HTTP client I/O error: {e:?}"),
            Self::Tls(e) => write!(f, "HTTP client TLS error: {e}"),
            Self::Dns(e) => write!(f, "HTTP client DNS error: {e:?}"),
            Self::PoolExhausted => f.write_str("HTTP client pool exhausted"),
            Self::Protocol(e) => write!(f, "HTTP/1.x protocol error: {e}"),
            Self::H2Protocol(e) => write!(f, "HTTP/2 protocol error: {e}"),
            Self::UnexpectedEof => f.write_str("unexpected EOF from HTTP server"),
            Self::Capacity => f.write_str("HTTP client buffer capacity exceeded"),
        }
    }
}

impl core::error::Error for ClientError {}

impl ClientError {
    /// What a metric reports for this error.
    #[must_use]
    pub const fn error_type(&self) -> ErrorType {
        match self {
            Self::Io(e) => ErrorType::from_os(e.kind()),
            Self::Tls(e) => e.error_type(),
            Self::Dns(_) => ErrorType::Dns,
            Self::Protocol(_) | Self::H2Protocol(_) => ErrorType::Protocol,
            Self::UnexpectedEof => ErrorType::ConnectionLost,
            Self::PoolExhausted | Self::Capacity => ErrorType::Capacity,
        }
    }
}

/// Self-documenting HTTP client request specification (eliminates positional-argument footguns).
#[derive(Debug, Clone, Copy)]
pub struct ClientRequest<'a> {
    pub version: Version,
    pub method: Method<'a>,
    pub target: &'a str,
    pub scheme: &'a str,
    pub host: Option<&'a str>,
    pub headers: Option<&'a Headers<'a, DEFAULT_MAX_HEADERS>>,
    pub body: &'a [u8],
    pub limits: HttpLimits,
    pub timeout: Duration,
    pub tel: Option<&'a ShardTelemetry<'a>>,
    pub parent: Option<&'a TraceContext<'a>>,
}

impl<'a> ClientRequest<'a> {
    /// Creates a default HTTP/1.1 request populated from a parsed [`carbyne_net::Uri`].
    #[must_use]
    pub const fn from_uri(method: Method<'a>, uri: &carbyne_net::Uri<'a>) -> Self {
        let path = uri.path();
        let mut req = Self::new(method, if path.is_empty() { "/" } else { path });
        if let Some(scheme) = uri.scheme() {
            req.scheme = scheme;
        }

        if let Some(auth) = uri.authority() {
            req.host = Some(auth.as_str());
        }

        req
    }

    /// Creates a default HTTP/1.1 request with `HttpLimits::STANDARD` and a 5-second timeout.
    #[must_use]
    #[inline]
    pub const fn new(method: Method<'a>, target: &'a str) -> Self {
        Self {
            version: Version::Http11,
            method,
            target,
            scheme: "http",
            host: None,
            headers: None,
            body: &[],
            limits: HttpLimits::STANDARD,
            timeout: Duration::from_nanos(5_000_000_000),
            tel: None,
            parent: None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn get(target: &'a str) -> Self {
        Self::new(Method::Get, target)
    }

    #[must_use]
    #[inline]
    pub const fn head(target: &'a str) -> Self {
        Self::new(Method::Head, target)
    }

    #[must_use]
    #[inline]
    pub const fn delete(target: &'a str) -> Self {
        Self::new(Method::Delete, target)
    }

    #[must_use]
    #[inline]
    pub const fn post(target: &'a str, body: &'a [u8]) -> Self {
        Self::new(Method::Post, target).body(body)
    }

    #[must_use]
    #[inline]
    pub const fn put(target: &'a str, body: &'a [u8]) -> Self {
        Self::new(Method::Put, target).body(body)
    }

    #[must_use]
    #[inline]
    pub const fn version(mut self, version: Version) -> Self {
        self.version = version;
        self
    }

    #[must_use]
    #[inline]
    pub const fn scheme(mut self, scheme: &'a str) -> Self {
        self.scheme = scheme;
        self
    }

    #[must_use]
    #[inline]
    pub const fn host(mut self, host: &'a str) -> Self {
        self.host = Some(host);
        self
    }

    #[must_use]
    #[inline]
    pub const fn headers(mut self, headers: &'a Headers<'a, DEFAULT_MAX_HEADERS>) -> Self {
        self.headers = Some(headers);
        self
    }

    #[must_use]
    #[inline]
    pub const fn body(mut self, body: &'a [u8]) -> Self {
        self.body = body;
        self
    }

    #[must_use]
    #[inline]
    pub const fn limits(mut self, limits: HttpLimits) -> Self {
        self.limits = limits;
        self
    }

    #[must_use]
    #[inline]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Makes this request part of a trace, such as that of the request which caused it, from
    /// [`crate::Request::trace`]. The server is told about it.
    #[must_use]
    #[inline]
    pub const fn parent(mut self, parent: &'a TraceContext<'a>) -> Self {
        self.parent = Some(parent);
        self
    }

    /// Reports this request as `http.client.request.duration` and as a span, under the server
    /// that [`Self::host`] names. Not needed for requests through an observed
    /// [`crate::ConnPool`].
    #[must_use]
    #[inline]
    pub const fn observe(mut self, tel: &'a ShardTelemetry<'a>) -> Self {
        self.tel = Some(tel);
        self
    }
}

/// Decoded HTTP client response metadata (body bytes are written into the caller's `ByteBuf`).
#[derive(Debug, Clone)]
pub struct ClientResponse {
    pub version: Version,
    pub status: StatusCode,
    /// The first eight that are short enough, and `Retry-After` even if it comes later.
    pub headers: InlineVec<(InlineStr<32>, InlineStr<96>), 8>,
    pub body_len: usize,
    pub keep_alive: bool,
}

impl ClientResponse {
    /// Returns the first captured response header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        for (k, v) in self.headers.as_slice() {
            if k.as_str().eq_ignore_ascii_case(name) {
                return Some(v.as_str());
            }
        }

        None
    }
}

/// Borrowed transport reference used internally to unify plain TCP and PQ TLS HTTP clients.
pub(crate) enum TransportRef<'c, 't> {
    Plain(&'c TcpConn),
    Tls(&'c mut TlsStream<'t>),
}

impl TransportRef<'_, '_> {
    const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    const fn conn(&self) -> &TcpConn {
        match self {
            Self::Plain(conn) => conn,
            Self::Tls(tls) => tls.tcp(),
        }
    }

    fn send_iobuf<'a>(
        &mut self,
        ctx: ShardCtx<'a>,
        pool: &'a IoPool<'a>,
        tx_buf: IoBuf<'a>,
        deadline: Option<Deadline>,
    ) -> impl Future<Output = (Result<(), ClientError>, IoBuf<'a>)> {
        async move {
            match self {
                Self::Plain(conn) => {
                    let (res, returned) = ctx.send_all(conn, tx_buf, deadline).await;
                    (res.map_err(|e| ClientError::Io(e.err)), returned)
                }
                Self::Tls(tls) => {
                    let res = tls
                        .write_all(ctx, pool, tx_buf.as_slice(), deadline)
                        .await
                        .map_err(ClientError::from);
                    (res, tx_buf)
                }
            }
        }
    }

    fn recv_into_stream<'a>(
        &mut self,
        ctx: ShardCtx<'a>,
        pool: &'a IoPool<'a>,
        stream: &mut StreamBuf<'a>,
        deadline: Option<Deadline>,
    ) -> impl Future<Output = Result<usize, ClientError>> {
        async move {
            match self {
                Self::Plain(conn) => ctx
                    .recv_into_stream(conn, stream, deadline)
                    .await
                    .map_err(ClientError::Io),
                Self::Tls(tls) => tls
                    .read_into_stream(ctx, pool, stream, deadline)
                    .await
                    .map_err(ClientError::from),
            }
        }
    }
}

pub(crate) type CapturedRespHeaders = InlineVec<(InlineStr<32>, InlineStr<96>), 8>;

/// Keeps a response header, if there is room. `Retry-After` always gets some: whoever sends the
/// request again has to know it.
fn capture(out: &mut CapturedRespHeaders, name: &str, value: Option<&str>) {
    if let Ok(name) = InlineStr::try_from_str(name)
        && let Some(value) = value
        && let Ok(value) = InlineStr::try_from_str(value)
        && let Err(FullError(header)) = out.try_push((name, value))
        && header.0.as_str() == WellKnownHeader::RetryAfter.as_str()
        && let Some(last) = out.as_mut_slice().last_mut()
    {
        *last = header;
    }
}

#[inline(never)]
fn encode_h1_req_initial<'a>(
    pool: &'a IoPool<'a>,
    default_origin: Option<Origin<'_>>,
    req: &ClientRequest<'_>,
    trace: &TraceContext<'_>,
) -> Result<(IoBuf<'a>, usize), ClientError> {
    let mut tx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let traceparent = trace.traceparent();
    let hdrs = &sent_headers(req.headers, trace, &traceparent);
    let body_len = if req.body.is_empty()
        && matches!(req.method, Method::Get | Method::Head | Method::Delete)
    {
        None
    } else {
        Some(req.body.len() as u64)
    };

    let fallback_host = if req.host.is_none() {
        match default_origin {
            Some(orig) => Some(format_origin_host(orig)?),
            None => None,
        }
    } else {
        None
    };

    let host_str = req
        .host
        .or_else(|| fallback_host.as_ref().map(InlineStr::as_str));
    tx_buf.clear();
    tx_buf
        .write_with(|out| {
            encode_request_head(
                req.method,
                req.target,
                req.version,
                host_str,
                hdrs,
                body_len,
                out,
            )
        })
        .map_err(|_| ClientError::Capacity)?;

    let inline_take = req.body.len().min(tx_buf.remaining());
    if inline_take > 0 {
        let _ = tx_buf.put_slice(req.body.get(..inline_take).unwrap_or(&[]));
    }

    Ok((tx_buf, inline_take))
}

#[inline(never)]
fn encode_h2_req_initial<'a>(
    pool: &'a IoPool<'a>,
    h2: &mut H2Connection,
    send_preface: bool,
    is_tls: bool,
    default_origin: Option<Origin<'_>>,
    req: &ClientRequest<'_>,
    trace: &TraceContext<'_>,
) -> Result<(IoBuf<'a>, u32, usize), ClientError> {
    let mut tx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let traceparent = trace.traceparent();
    let hdrs = &sent_headers(req.headers, trace, &traceparent);
    let fallback_host = if req.host.is_none() {
        match default_origin {
            Some(orig) => Some(format_origin_host(orig)?),
            None => None,
        }
    } else {
        None
    };

    let authority = req
        .host
        .or_else(|| fallback_host.as_ref().map(InlineStr::as_str))
        .unwrap_or("");
    let scheme = if is_tls && (req.scheme.is_empty() || req.scheme == "http") {
        "https"
    } else {
        req.scheme
    };

    tx_buf.clear();
    let (stream_id, sent) = tx_buf.write_with(|out| -> Result<(u32, usize), ClientError> {
        if send_preface {
            h2.write_initial_preface(out)
                .map_err(|_| ClientError::Capacity)?;
        }

        let end_stream = req.body.is_empty();
        let sid = h2
            .send_request_headers(
                req.method, scheme, authority, req.target, hdrs, end_stream, out,
            )
            .map_err(|_| ClientError::Capacity)?;
        let sent = if req.body.is_empty() {
            0
        } else {
            h2.send_data(sid, req.body, true, out)
                .map_err(|_| ClientError::Capacity)?
        };

        Ok((sid, sent))
    })?;
    Ok((tx_buf, stream_id, sent))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn h1_request_transport_inner<'a>(
    ctx: ShardCtx<'a>,
    transport: &mut TransportRef<'_, '_>,
    pool: &'a IoPool<'a>,
    default_origin: Option<Origin<'_>>,
    req: &ClientRequest<'_>,
    trace: TraceContext<'_>,
    mut resp_hdrs_out: Option<&mut CapturedRespHeaders>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<(Version, StatusCode, usize, bool), ClientError>> {
    // Encode request head (and body if it fits) with zero copies. Out here, the future does not
    // have to hold what only this needs.
    let encoded = encode_h1_req_initial(pool, default_origin, req, &trace);
    async move {
        let (mut tx_buf, mut body_off) = encoded?;
        let rx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
        let deadline = Deadline::after(ctx.now(), req.timeout);

        // Single send loop handles both initial head(+body) buffer and any remaining body chunks.
        loop {
            let (res, returned) = transport.send_iobuf(ctx, pool, tx_buf, deadline).await;
            tx_buf = returned;
            res?;
            if body_off >= req.body.len() {
                break;
            }

            tx_buf.clear();
            let take = (req.body.len() - body_off).min(tx_buf.capacity());
            let _ = tx_buf.put_slice(req.body.get(body_off..body_off + take).unwrap_or(&[]));
            body_off += take;
        }

        drop(tx_buf);

        // Receive and parse response head (skipping intermediate 1xx informational responses except 101).
        let mut stream = StreamBuf::new(rx_buf);
        let (resp_ver, resp_status, framing, keep_alive) = loop {
            if !stream.is_empty() {
                match step_parse_resp_head_sync(
                    stream.readable(),
                    req.method,
                    &req.limits,
                    resp_hdrs_out.as_deref_mut(),
                )? {
                    RespHeadStep::NeedMore => {}
                    RespHeadStep::SkipInfo(head_len) => {
                        stream.consume(head_len);
                        continue;
                    }
                    RespHeadStep::Done {
                        head_len,
                        version,
                        status,
                        framing,
                        keep_alive,
                    } => {
                        stream.consume(head_len);
                        break (version, status, framing, keep_alive);
                    }
                }
            }

            let n = transport
                .recv_into_stream(ctx, pool, &mut stream, deadline)
                .await?;
            if n == 0 {
                return Err(ClientError::UnexpectedEof);
            }
        };

        let start_len = resp_body_out.len();
        let mut chunk_dec = ChunkedDecoder::new(req.limits.max_body_bytes);
        // Single body-read loop avoids duplicating `recv_into_stream` await states across framing arms.
        loop {
            let need_more = match framing {
                BodyFraming::None | BodyFraming::Tunnel => false,
                BodyFraming::ContentLength(total) => {
                    if total > req.limits.max_body_bytes {
                        return Err(ClientError::Protocol(H1Error::BodyTooLarge));
                    }

                    let need = usize::try_from(total).map_err(|_| ClientError::Capacity)?;
                    let have = resp_body_out.len() - start_len;
                    if have >= need {
                        false
                    } else if !stream.is_empty() {
                        let take = (need - have).min(stream.readable_len());
                        let _ = resp_body_out
                            .put_slice(stream.readable().get(..take).unwrap_or(&[]))
                            .map_err(|_| ClientError::Capacity)?;
                        stream.consume(take);
                        continue;
                    } else {
                        true
                    }
                }
                BodyFraming::Chunked => match chunk_dec.decode(stream.readable(), resp_body_out) {
                    Ok(ChunkStep::Done { consumed, .. }) => {
                        stream.consume(consumed);
                        false
                    }
                    Ok(ChunkStep::Progress { consumed, .. }) => {
                        stream.consume(consumed);
                        continue;
                    }
                    Ok(ChunkStep::NeedMore) => true,
                    Ok(ChunkStep::OutputFull) => return Err(ClientError::Capacity),
                    Err(e) => return Err(ClientError::Protocol(e)),
                },
                BodyFraming::CloseDelimited => {
                    if !stream.is_empty() {
                        let have = resp_body_out.len() - start_len;
                        if ((have.saturating_add(stream.readable_len())) as u64)
                            > req.limits.max_body_bytes
                        {
                            return Err(ClientError::Protocol(H1Error::BodyTooLarge));
                        }

                        let _ = resp_body_out
                            .put_slice(stream.readable())
                            .map_err(|_| ClientError::Capacity)?;
                        stream.clear();
                    }

                    true
                }
            };

            if !need_more {
                break;
            }

            let n = transport
                .recv_into_stream(ctx, pool, &mut stream, deadline)
                .await?;
            if n == 0 {
                if matches!(framing, BodyFraming::CloseDelimited) {
                    break;
                }

                return Err(ClientError::UnexpectedEof);
            }
        }

        Ok((
            resp_ver,
            resp_status,
            resp_body_out.len() - start_len,
            keep_alive,
        ))
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn h2_request_transport_inner<'a>(
    ctx: ShardCtx<'a>,
    transport: &mut TransportRef<'_, '_>,
    pool: &'a IoPool<'a>,
    h2: &mut H2Connection,
    send_preface: bool,
    default_origin: Option<Origin<'_>>,
    req: &ClientRequest<'_>,
    trace: TraceContext<'_>,
    mut resp_headers_out: Option<&mut CapturedRespHeaders>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<(Version, StatusCode, usize, bool), ClientError>> {
    // Encode preface (first call only) + HEADERS + initial DATA.
    let is_tls = transport.is_tls();
    let encoded =
        encode_h2_req_initial(pool, h2, send_preface, is_tls, default_origin, req, &trace);
    async move {
        let (mut tx_buf, stream_id, mut body_sent) = encoded?;
        let rx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
        let deadline = Deadline::after(ctx.now(), req.timeout);

        // Single send loop for initial preface/headers/data plus any remaining body chunks.
        loop {
            let (sres, returned) = transport.send_iobuf(ctx, pool, tx_buf, deadline).await;
            tx_buf = returned;
            sres?;
            if body_sent >= req.body.len() {
                break;
            }

            let rem = req.body.get(body_sent..).unwrap_or(&[]);
            tx_buf.clear();
            let n = tx_buf
                .write_with(|out| h2.send_data(stream_id, rem, true, out))
                .map_err(|_| ClientError::Capacity)?;
            if n == 0 {
                break;
            }

            body_sent += n;
        }

        let mut stream = StreamBuf::new(rx_buf);
        let mut resp_status: Option<StatusCode> = None;
        let start_len = resp_body_out.len();
        let mut done = false;

        while !done {
            let need_flush = {
                tx_buf.clear();
                tx_buf.write_with(|out_buf| -> Result<(), ClientError> {
                    loop {
                        match h2.step(stream.readable(), out_buf) {
                            Ok((consumed, ev)) => match ev {
                                Some(H2Event::Data {
                                    stream_id: sid,
                                    offset,
                                    len,
                                    end_stream,
                                }) if sid == stream_id => {
                                    let d = stream
                                        .readable()
                                        .get(offset..offset.saturating_add(len))
                                        .unwrap_or(&[]);
                                    let have = resp_body_out.len() - start_len;
                                    if ((have.saturating_add(d.len())) as u64)
                                        > req.limits.max_body_bytes
                                    {
                                        return Err(ClientError::Protocol(H1Error::BodyTooLarge));
                                    }

                                    let _ = resp_body_out
                                        .put_slice(d)
                                        .map_err(|_| ClientError::Capacity)?;
                                    if consumed > 0 {
                                        stream.consume(consumed);
                                    }

                                    if end_stream {
                                        done = true;
                                        break;
                                    }
                                }
                                other => {
                                    if consumed > 0 {
                                        stream.consume(consumed);
                                    }

                                    match other {
                                        Some(H2Event::ResponseHeaders {
                                            stream_id: sid,
                                            status,
                                            end_stream,
                                        }) if sid == stream_id => {
                                            if status.is_informational() {
                                                if end_stream {
                                                    return Err(ClientError::H2Protocol(
                                                        H2ErrorCode::ProtocolError,
                                                    ));
                                                }
                                            } else {
                                                resp_status = Some(status);
                                                if let Some(out_h) = resp_headers_out.as_deref_mut()
                                                {
                                                    out_h.clear();
                                                    if let Some(rh) = h2.last_response_headers() {
                                                        for (k, v) in rh.iter_headers() {
                                                            let v = core::str::from_utf8(v);
                                                            capture(out_h, k, v.ok());
                                                        }
                                                    }
                                                }

                                                if end_stream {
                                                    done = true;
                                                    break;
                                                }
                                            }
                                        }
                                        Some(H2Event::StreamReset {
                                            stream_id: sid,
                                            error,
                                        }) if sid == stream_id => {
                                            return Err(ClientError::H2Protocol(error));
                                        }
                                        Some(H2Event::GoAway { error, .. }) => {
                                            return Err(ClientError::H2Protocol(error));
                                        }
                                        None if consumed == 0 => break,
                                        _ => {}
                                    }
                                }
                            },
                            Err(ce) => return Err(ClientError::H2Protocol(ce.code)),
                        }
                    }

                    if body_sent < req.body.len() {
                        let rem = req.body.get(body_sent..).unwrap_or(&[]);
                        if let Ok(n) = h2.send_data(stream_id, rem, true, out_buf) {
                            body_sent += n;
                        }
                    }

                    Ok(())
                })?;

                !tx_buf.is_empty()
            };

            if need_flush {
                let (sres, returned) = transport.send_iobuf(ctx, pool, tx_buf, deadline).await;
                tx_buf = returned;
                sres?;
            }

            let can_send_more = body_sent < req.body.len() && h2.stream_send_window(stream_id) > 0;
            if !done && !can_send_more {
                let n = transport
                    .recv_into_stream(ctx, pool, &mut stream, deadline)
                    .await?;
                if n == 0 {
                    return Err(ClientError::UnexpectedEof);
                }
            }
        }

        let status = resp_status.ok_or(ClientError::H2Protocol(H2ErrorCode::ProtocolError))?;
        Ok((
            Version::Http2,
            status,
            resp_body_out.len() - start_len,
            true,
        ))
    }
}

/// Sends `req` over `h2` if there is one, along with whether its preface is still due, and over
/// HTTP/1.x otherwise.
fn exchange<'a>(
    ctx: ShardCtx<'a>,
    mut transport: TransportRef<'_, '_>,
    pool: &'a IoPool<'a>,
    h2: Option<(&mut H2Connection, bool)>,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<ClientResponse, ClientError>> {
    async move {
        let origin = origin_of(req, transport.is_tls());
        let mut attempt = Attempts::<1>::start(ctx, req.tel, origin, slice::from_ref(req), 0);
        attempt.connected(Some(transport.conn()));
        let trace = attempt.place(0);
        let mut headers = InlineVec::new();
        let captured = Some(&mut headers);
        let done = match h2 {
            Some((h2, send_preface)) => {
                h2_request_transport_inner(
                    ctx,
                    &mut transport,
                    pool,
                    h2,
                    send_preface,
                    None,
                    req,
                    trace,
                    captured,
                    resp_body_out,
                )
                .await
            }
            None => {
                h1_request_transport_inner(
                    ctx,
                    &mut transport,
                    pool,
                    None,
                    req,
                    trace,
                    captured,
                    resp_body_out,
                )
                .await
            }
        };

        let (version, status, body_len, keep_alive) = done.inspect_err(|&e| attempt.fail(e))?;
        attempt.finish(0, version, status);
        Ok(ClientResponse {
            version,
            status,
            headers,
            body_len,
            keep_alive,
        })
    }
}

/// Performs a single HTTP/1.0 or HTTP/1.1 request/response exchange on an open `conn`.
pub fn http1_request<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    pool: &'a IoPool<'a>,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<ClientResponse, ClientError>> {
    exchange(
        ctx,
        TransportRef::Plain(conn),
        pool,
        None,
        req,
        resp_body_out,
    )
}

/// Performs a complete HTTP/2 prior-knowledge (`h2c`) request/response exchange on an open `conn`.
///
/// Reuses `h2` across multiple sequential requests on the same TCP connection (the preface and
/// initial `SETTINGS` frame are automatically emitted once on the first call).
pub fn http2_request<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    pool: &'a IoPool<'a>,
    h2: &mut H2Connection,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<ClientResponse, ClientError>> {
    let transport = TransportRef::Plain(conn);
    exchange(ctx, transport, pool, Some((h2, true)), req, resp_body_out)
}

/// Performs an HTTP/1.1 request/response exchange over an established PQ-first [`TlsStream`].
pub fn https1_request<'a>(
    ctx: ShardCtx<'a>,
    tls: &mut TlsStream<'_>,
    pool: &'a IoPool<'a>,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<ClientResponse, ClientError>> {
    exchange(ctx, TransportRef::Tls(tls), pool, None, req, resp_body_out)
}

/// Performs an HTTP/2 request over an established PQ-first [`TlsStream`] (ALPN `h2`).
///
/// Set `send_preface = true` on the first request of an [`H2Connection`], and `false` on
/// subsequent pooled/multiplexed requests reusing the same `H2Connection`.
pub fn https2_request<'a>(
    ctx: ShardCtx<'a>,
    tls: &mut TlsStream<'_>,
    pool: &'a IoPool<'a>,
    h2: &mut H2Connection,
    send_preface: bool,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<ClientResponse, ClientError>> {
    let transport = TransportRef::Tls(tls);
    let h2 = Some((h2, send_preface));
    exchange(ctx, transport, pool, h2, req, resp_body_out)
}

/// Maximum concurrent HTTP/2 streams multiplexed in a single [`https2_request_batch`] call.
pub const MAX_H2_BATCH_STREAMS: usize = 16;

/// Sends up to [`MAX_H2_BATCH_STREAMS`] concurrent HTTP/2 requests on one [`TlsStream`].
///
/// Multiplexes all requests onto `h2` in a single coalesced write flight, writing each stream's
/// status into `statuses_out[i]` and response body into `bodies_out[i]`.
///
/// The batch is observed as a whole if one of its requests is, under the first one's host.
#[allow(clippy::too_many_arguments)]
pub async fn https2_request_batch<'a>(
    ctx: ShardCtx<'a>,
    tls: &mut TlsStream<'_>,
    pool: &'a IoPool<'a>,
    h2: &mut H2Connection,
    send_preface: bool,
    reqs: &[ClientRequest<'_>],
    statuses_out: &mut [StatusCode],
    bodies_out: &mut [ByteBuf<'_>],
) -> Result<usize, ClientError> {
    let origin = reqs
        .first()
        .map_or(Origin::https("", 0), |r| origin_of(r, true));
    let tel = reqs.iter().find_map(|r| r.tel);
    let mut attempts = Attempts::start(ctx, tel, origin, reqs, 0);
    attempts.connected(Some(tls.tcp()));
    https2_request_batch_inner(
        ctx,
        tls,
        pool,
        h2,
        send_preface,
        None,
        reqs,
        &mut attempts,
        statuses_out,
        bodies_out,
    )
    .await
    .inspect_err(|&err| attempts.fail(err))
}

#[inline(never)]
fn encode_h2_batch_item(
    tx_buf: &mut IoBuf<'_>,
    h2: &mut H2Connection,
    preface_pending: &mut bool,
    default_origin: Option<Origin<'_>>,
    req: &ClientRequest<'_>,
    trace: &TraceContext<'_>,
) -> Result<(u32, usize), ClientError> {
    tx_buf.write_with(|out| -> Result<(u32, usize), ClientError> {
        let traceparent = trace.traceparent();
        let hdrs = &sent_headers(req.headers, trace, &traceparent);
        let fallback_host = if req.host.is_none() {
            match default_origin {
                Some(orig) => Some(format_origin_host(orig)?),
                None => None,
            }
        } else {
            None
        };

        let authority = req
            .host
            .or_else(|| fallback_host.as_ref().map(InlineStr::as_str))
            .unwrap_or("");
        let scheme = if req.scheme.is_empty() || req.scheme == "http" {
            "https"
        } else {
            req.scheme
        };

        let end_stream = req.body.is_empty();
        if *preface_pending {
            h2.write_initial_preface(out)
                .map_err(|_| ClientError::Capacity)?;
            *preface_pending = false;
        }

        let sid = h2
            .send_request_headers(
                req.method, scheme, authority, req.target, hdrs, end_stream, out,
            )
            .map_err(|_| ClientError::Capacity)?;
        let sent = if req.body.is_empty() {
            0
        } else {
            h2.send_data(sid, req.body, true, out)
                .map_err(|_| ClientError::Capacity)?
        };

        Ok((sid, sent))
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn https2_request_batch_inner<'a>(
    ctx: ShardCtx<'a>,
    tls: &mut TlsStream<'_>,
    pool: &'a IoPool<'a>,
    h2: &mut H2Connection,
    send_preface: bool,
    default_origin: Option<Origin<'_>>,
    reqs: &[ClientRequest<'_>],
    attempts: &mut Attempts<'_, '_, MAX_H2_BATCH_STREAMS>,
    statuses_out: &mut [StatusCode],
    bodies_out: &mut [ByteBuf<'_>],
) -> impl Future<Output = Result<usize, ClientError>> {
    async move {
        let count = reqs.len();
        if count == 0 {
            return Ok(0);
        }

        if count > MAX_H2_BATCH_STREAMS || statuses_out.len() < count || bodies_out.len() < count {
            return Err(ClientError::Capacity);
        }

        let mut tx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
        let rx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
        let max_timeout = reqs
            .iter()
            .map(|r| r.timeout)
            .max()
            .unwrap_or(Duration::from_nanos(5_000_000_000));
        let deadline = Deadline::after(ctx.now(), max_timeout);

        let mut stream_ids = [0u32; MAX_H2_BATCH_STREAMS];
        let mut body_sent = [0u32; MAX_H2_BATCH_STREAMS];
        let mut body_start = [0u32; MAX_H2_BATCH_STREAMS];
        let mut done_flags = [false; MAX_H2_BATCH_STREAMS];
        let mut got_status = [false; MAX_H2_BATCH_STREAMS];

        for (idx, b) in bodies_out.iter().take(count).enumerate() {
            if let Some(slot) = body_start.get_mut(idx) {
                *slot = u32::try_from(b.len()).map_err(|_| ClientError::Capacity)?;
            }
        }

        // Pipeline preface (once) + all HEADERS + initial DATA frames into a coalesced TLS write flight.
        tx_buf.clear();
        let mut preface_pending = send_preface;
        for (idx, req) in reqs.iter().enumerate() {
            // Flush `tx_buf` if getting close to full so large batches never overflow a single IoBuf.
            if tx_buf.remaining() < 512 + req.body.len().min(4096) && !tx_buf.is_empty() {
                tls.write_all(ctx, pool, tx_buf.as_slice(), deadline)
                    .await?;
                tx_buf.clear();
            }

            let trace = &attempts.place(idx);
            let (sid, sent) = encode_h2_batch_item(
                &mut tx_buf,
                h2,
                &mut preface_pending,
                default_origin,
                req,
                trace,
            )?;
            if let Some(slot) = stream_ids.get_mut(idx) {
                *slot = sid;
            }

            if let Some(bs) = body_sent.get_mut(idx) {
                *bs = u32::try_from(sent).map_err(|_| ClientError::Capacity)?;
            }
        }

        if !tx_buf.is_empty() {
            tls.write_all(ctx, pool, tx_buf.as_slice(), deadline)
                .await?;
        }

        let mut stream = StreamBuf::new(rx_buf);
        let mut remaining = count;
        while remaining > 0 {
            let need_flush = {
                tx_buf.clear();
                tx_buf.write_with(|out_buf| -> Result<(), ClientError> {
                    loop {
                        match h2.step(stream.readable(), out_buf) {
                            Ok((consumed, ev)) => match ev {
                                Some(H2Event::Data {
                                    stream_id: sid,
                                    offset,
                                    len,
                                    end_stream,
                                }) => {
                                    if let Some(idx) = stream_ids
                                        .get(..count)
                                        .and_then(|s| s.iter().position(|&x| x == sid))
                                    {
                                        let d = stream
                                            .readable()
                                            .get(offset..offset.saturating_add(len))
                                            .unwrap_or(&[]);
                                        let max_body = reqs
                                            .get(idx)
                                            .map_or(u64::MAX, |r| r.limits.max_body_bytes);
                                        let start_b =
                                            body_start.get(idx).copied().unwrap_or(0) as usize;

                                        if let Some(body) = bodies_out.get_mut(idx) {
                                            let have = body.len().saturating_sub(start_b);
                                            if ((have.saturating_add(d.len())) as u64) > max_body {
                                                return Err(ClientError::Protocol(
                                                    H1Error::BodyTooLarge,
                                                ));
                                            }

                                            let _ = body
                                                .put_slice(d)
                                                .map_err(|_| ClientError::Capacity)?;
                                        }

                                        if end_stream
                                            && let Some(df) = done_flags.get_mut(idx)
                                            && !*df
                                        {
                                            *df = true;
                                            remaining = remaining.saturating_sub(1);
                                            if got_status.get(idx) == Some(&true)
                                                && let Some(&status) = statuses_out.get(idx)
                                            {
                                                attempts.finish(idx, Version::Http2, status);
                                            }
                                        }
                                    }

                                    if consumed > 0 {
                                        stream.consume(consumed);
                                    }

                                    if remaining == 0 {
                                        break;
                                    }
                                }
                                other => {
                                    if consumed > 0 {
                                        stream.consume(consumed);
                                    }

                                    match other {
                                        Some(H2Event::ResponseHeaders {
                                            stream_id: sid,
                                            status,
                                            end_stream,
                                        }) => {
                                            if status.is_informational() {
                                                if end_stream {
                                                    return Err(ClientError::H2Protocol(
                                                        H2ErrorCode::ProtocolError,
                                                    ));
                                                }
                                            } else if let Some(idx) = stream_ids
                                                .get(..count)
                                                .and_then(|s| s.iter().position(|&x| x == sid))
                                            {
                                                if let Some(st) = statuses_out.get_mut(idx) {
                                                    *st = status;
                                                }

                                                if let Some(gs) = got_status.get_mut(idx) {
                                                    *gs = true;
                                                }

                                                if end_stream
                                                    && let Some(df) = done_flags.get_mut(idx)
                                                    && !*df
                                                {
                                                    *df = true;
                                                    remaining = remaining.saturating_sub(1);
                                                    attempts.finish(idx, Version::Http2, status);
                                                }
                                            }

                                            if remaining == 0 {
                                                break;
                                            }
                                        }
                                        Some(
                                            H2Event::StreamReset { error, .. }
                                            | H2Event::GoAway { error, .. },
                                        ) => {
                                            return Err(ClientError::H2Protocol(error));
                                        }
                                        None if consumed == 0 => break,
                                        _ => {}
                                    }
                                }
                            },
                            Err(ce) => return Err(ClientError::H2Protocol(ce.code)),
                        }
                    }

                    for (idx, req) in reqs.iter().enumerate() {
                        let sent = body_sent.get(idx).map_or(req.body.len(), |&v| v as usize);
                        let sid = stream_ids.get(idx).copied().unwrap_or(0);
                        if sent < req.body.len()
                            && sid != 0
                            && let Some(rem) = req.body.get(sent..)
                            && let Ok(n) = h2.send_data(sid, rem, true, out_buf)
                            && let Some(bs) = body_sent.get_mut(idx)
                        {
                            *bs = bs.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
                        }

                        if out_buf.remaining() < 64 {
                            break;
                        }
                    }

                    Ok(())
                })?;

                !tx_buf.is_empty()
            };

            if need_flush {
                tls.write_all(ctx, pool, tx_buf.as_slice(), deadline)
                    .await?;
            }

            let can_send_more = reqs.iter().enumerate().any(|(idx, r)| {
                let sent = body_sent.get(idx).map_or(r.body.len(), |&v| v as usize);
                let sid = stream_ids.get(idx).copied().unwrap_or(0);
                sent < r.body.len() && sid != 0 && h2.stream_send_window(sid) > 0
            });

            if remaining > 0 && !can_send_more {
                let n = tls
                    .read_into_stream(ctx, pool, &mut stream, deadline)
                    .await?;
                if n == 0 {
                    return Err(ClientError::UnexpectedEof);
                }
            }
        }

        if got_status
            .get(..count)
            .is_some_and(|s| s.iter().all(|&g| g))
        {
            Ok(count)
        } else {
            Err(ClientError::H2Protocol(H2ErrorCode::ProtocolError))
        }
    }
}

/// Performs an HTTPS request automatically selecting HTTP/2 or HTTP/1.1 from negotiated TLS ALPN.
pub fn https_request<'a>(
    ctx: ShardCtx<'a>,
    tls: &mut TlsStream<'_>,
    pool: &'a IoPool<'a>,
    h2: Option<(&mut H2Connection, bool)>,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> impl Future<Output = Result<ClientResponse, ClientError>> {
    let alpn_h2 = tls
        .handshake_info()
        .and_then(|i| i.alpn)
        .is_some_and(|a| a.as_str() == "h2");
    let h2 = h2.filter(|_| alpn_h2);
    exchange(ctx, TransportRef::Tls(tls), pool, h2, req, resp_body_out)
}

enum RespHeadStep {
    NeedMore,
    SkipInfo(usize),

    Done {
        head_len: usize,
        version: Version,
        status: StatusCode,
        framing: BodyFraming,
        keep_alive: bool,
    },
}

fn step_parse_resp_head_sync(
    readable: &[u8],
    method: Method<'_>,
    limits: &HttpLimits,
    out_hdrs: Option<&mut CapturedRespHeaders>,
) -> Result<RespHeadStep, ClientError> {
    match parse_response_head::<DEFAULT_MAX_HEADERS>(readable, method, limits) {
        Ok(H1ParseStatus::Complete { head, head_len }) => {
            if head.status.is_informational() && head.status != StatusCode::SWITCHING_PROTOCOLS {
                Ok(RespHeadStep::SkipInfo(head_len))
            } else {
                if let Some(out) = out_hdrs {
                    out.clear();
                    for h in head.headers.as_slice() {
                        capture(out, h.name.as_str(), h.value.as_str());
                    }
                }

                Ok(RespHeadStep::Done {
                    head_len,
                    version: head.version,
                    status: head.status,
                    framing: head.framing,
                    keep_alive: head.keep_alive,
                })
            }
        }
        Ok(H1ParseStatus::NeedMore | H1ParseStatus::H2PriorKnowledge) => Ok(RespHeadStep::NeedMore),
        Err(e) => Err(ClientError::Protocol(e)),
    }
}
