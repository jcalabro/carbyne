//! Async `#![forbid(unsafe_code)]` HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2c`) client built on
//! [`ShardCtx`] + [`IoPool`].
//!
//! Runs identically over Linux `io_uring` and `rcore-sim` deterministic simulation.

use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::InlineVec;
use rcore_io::{IoPool, StreamBuf, TcpConn};
use rcore_runtime::ShardCtx;
use rcore_sys::Errno;
use rcore_time::{Deadline, Duration};

use crate::h1::{
    BodyFraming, ChunkStep, ChunkedDecoder, H1Error, H1ParseStatus, encode_request_head,
    parse_response_head,
};
use crate::h2::{H2Connection, H2ErrorCode, H2Event};
use crate::types::{DEFAULT_MAX_HEADERS, Headers, HttpLimits, Method, StatusCode, Version};

/// Error returned by HTTP/1.x or HTTP/2 client requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    Io(Errno),
    PoolExhausted,
    Protocol(H1Error),
    H2Protocol(H2ErrorCode),
    UnexpectedEof,
    Capacity,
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
}

impl<'a> ClientRequest<'a> {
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
}

/// Decoded HTTP client response metadata (body bytes are written into the caller's `ByteBuf`).
#[derive(Debug, Clone)]
pub struct ClientResponse {
    pub version: Version,
    pub status: StatusCode,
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

/// Performs a single HTTP/1.0 or HTTP/1.1 request/response exchange on an open `conn`.
#[allow(clippy::too_many_lines)]
pub async fn http1_request<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    pool: &'a IoPool<'a>,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> Result<ClientResponse, ClientError> {
    let mut tx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let rx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let deadline = Deadline::after(ctx.now(), req.timeout);

    // Encode request head (and body if it fits) directly into `tx_buf` with zero copies.
    let body_sent_inline = {
        let empty = Headers::<DEFAULT_MAX_HEADERS>::new();
        let hdrs = req.headers.unwrap_or(&empty);
        let body_len = if req.body.is_empty()
            && matches!(req.method, Method::Get | Method::Head | Method::Delete)
        {
            None
        } else {
            Some(req.body.len() as u64)
        };
        tx_buf.clear();
        tx_buf
            .write_with(|out| {
                encode_request_head(
                    req.method,
                    req.target,
                    req.version,
                    req.host,
                    hdrs,
                    body_len,
                    out,
                )
            })
            .map_err(|_| ClientError::Capacity)?;

        if req.body.len() <= tx_buf.remaining() {
            let _ = tx_buf.put_slice(req.body);
            true
        } else {
            false
        }
    };

    let (res, returned) = ctx.send_all(conn, tx_buf, deadline).await;
    tx_buf = returned;
    res.map_err(|e| ClientError::Io(e.errno))?;
    if !body_sent_inline {
        let mut off = 0usize;
        while off < req.body.len() {
            tx_buf.clear();
            let take = (req.body.len() - off).min(tx_buf.capacity());
            let _ = tx_buf.put_slice(req.body.get(off..off + take).unwrap_or(&[]));
            let (sres, ret) = ctx.send_all(conn, tx_buf, deadline).await;
            tx_buf = ret;
            sres.map_err(|e| ClientError::Io(e.errno))?;
            off += take;
        }
    }
    drop(tx_buf);

    // Receive and parse response head (skipping intermediate 1xx informational responses except 101).
    let mut stream = StreamBuf::new(rx_buf);
    let (resp_ver, resp_status, resp_hdrs, framing, keep_alive) = loop {
        if !stream.is_empty() {
            #[allow(clippy::large_enum_variant)]
            enum ParseAction {
                NeedMore,
                SkipInfo(usize),
                Done(
                    usize,
                    Version,
                    StatusCode,
                    InlineVec<(InlineStr<32>, InlineStr<96>), 8>,
                    BodyFraming,
                    bool,
                ),
            }
            let action = match parse_response_head::<DEFAULT_MAX_HEADERS>(
                stream.readable(),
                req.method,
                &req.limits,
            ) {
                Ok(H1ParseStatus::Complete { head, head_len }) => {
                    if head.status.is_informational()
                        && head.status != StatusCode::SWITCHING_PROTOCOLS
                    {
                        ParseAction::SkipInfo(head_len)
                    } else {
                        let mut owned: InlineVec<(InlineStr<32>, InlineStr<96>), 8> =
                            InlineVec::new();
                        for h in head.headers.as_slice() {
                            if let Ok(nk) = InlineStr::<32>::try_from_str(h.name.as_str())
                                && let Some(vs) = h.value.as_str()
                                && let Ok(vk) = InlineStr::<96>::try_from_str(vs)
                            {
                                let _ = owned.try_push((nk, vk));
                            }
                        }
                        ParseAction::Done(
                            head_len,
                            head.version,
                            head.status,
                            owned,
                            head.framing,
                            head.keep_alive,
                        )
                    }
                }
                Ok(H1ParseStatus::NeedMore | H1ParseStatus::H2PriorKnowledge) => {
                    ParseAction::NeedMore
                }
                Err(e) => return Err(ClientError::Protocol(e)),
            };
            match action {
                ParseAction::NeedMore => {}
                ParseAction::SkipInfo(head_len) => {
                    stream.consume(head_len);
                    continue;
                }
                ParseAction::Done(head_len, ver, st, owned, fr, ka) => {
                    stream.consume(head_len);
                    break (ver, st, owned, fr, ka);
                }
            }
        }
        let n = ctx
            .recv_into_stream(conn, &mut stream, deadline)
            .await
            .map_err(ClientError::Io)?;
        if n == 0 {
            return Err(ClientError::UnexpectedEof);
        }
    };

    let start_len = resp_body_out.len();
    match framing {
        BodyFraming::None | BodyFraming::Tunnel => {}
        BodyFraming::ContentLength(total) => {
            let need = usize::try_from(total).map_err(|_| ClientError::Capacity)?;
            while resp_body_out.len() - start_len < need {
                if !stream.is_empty() {
                    let take =
                        (need - (resp_body_out.len() - start_len)).min(stream.readable_len());
                    let _ = resp_body_out
                        .put_slice(stream.readable().get(..take).unwrap_or(&[]))
                        .map_err(|_| ClientError::Capacity)?;
                    stream.consume(take);
                    continue;
                }
                let n = ctx
                    .recv_into_stream(conn, &mut stream, deadline)
                    .await
                    .map_err(ClientError::Io)?;
                if n == 0 {
                    return Err(ClientError::UnexpectedEof);
                }
            }
        }
        BodyFraming::Chunked => {
            let mut dec = ChunkedDecoder::new(req.limits.max_body_bytes);
            loop {
                match dec.decode(stream.readable(), resp_body_out) {
                    Ok(ChunkStep::Done { consumed }) => {
                        stream.consume(consumed);
                        break;
                    }
                    Ok(ChunkStep::Progress { consumed, .. }) => stream.consume(consumed),
                    Ok(ChunkStep::NeedMore) => {
                        let n = ctx
                            .recv_into_stream(conn, &mut stream, deadline)
                            .await
                            .map_err(ClientError::Io)?;
                        if n == 0 {
                            return Err(ClientError::UnexpectedEof);
                        }
                    }
                    Ok(ChunkStep::OutputFull) => return Err(ClientError::Capacity),
                    Err(e) => return Err(ClientError::Protocol(e)),
                }
            }
        }
        BodyFraming::CloseDelimited => loop {
            if !stream.is_empty() {
                let _ = resp_body_out
                    .put_slice(stream.readable())
                    .map_err(|_| ClientError::Capacity)?;
                stream.clear();
            }
            let n = ctx
                .recv_into_stream(conn, &mut stream, deadline)
                .await
                .map_err(ClientError::Io)?;
            if n == 0 {
                break;
            }
        },
    }

    Ok(ClientResponse {
        version: resp_ver,
        status: resp_status,
        headers: resp_hdrs,
        body_len: resp_body_out.len() - start_len,
        keep_alive,
    })
}

/// Performs a complete HTTP/2 prior-knowledge (`h2c`) request/response exchange on an open `conn`.
///
/// Reuses `h2` across multiple sequential requests on the same TCP connection (the preface and
/// initial `SETTINGS` frame are automatically emitted once on the first call).
#[allow(clippy::too_many_lines)]
pub async fn http2_request<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    pool: &'a IoPool<'a>,
    h2: &mut H2Connection,
    req: &ClientRequest<'_>,
    resp_body_out: &mut ByteBuf<'_>,
) -> Result<ClientResponse, ClientError> {
    let mut tx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let rx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let deadline = Deadline::after(ctx.now(), req.timeout);

    // Encode preface (first call only) + HEADERS + initial DATA directly into `tx_buf`.
    let (stream_id, mut body_sent) = {
        let empty = Headers::<DEFAULT_MAX_HEADERS>::new();
        let hdrs = req.headers.unwrap_or(&empty);
        let authority = req.host.unwrap_or("");
        tx_buf.clear();
        tx_buf.write_with(|out| {
            h2.write_initial_preface(out)
                .map_err(|_| ClientError::Capacity)?;
            let end_stream = req.body.is_empty();
            let sid = h2
                .send_request_headers(
                    req.method, req.scheme, authority, req.target, hdrs, end_stream, out,
                )
                .map_err(|_| ClientError::Capacity)?;
            let sent = if req.body.is_empty() {
                0
            } else {
                h2.send_data(sid, req.body, true, out)
                    .map_err(|_| ClientError::Capacity)?
            };
            Ok((sid, sent))
        })?
    };

    let (sres, returned) = ctx.send_all(conn, tx_buf, deadline).await;
    tx_buf = returned;
    sres.map_err(|e| ClientError::Io(e.errno))?;

    // Flush any remaining request body chunks if body exceeded initial tx_buf/frame size.
    while body_sent < req.body.len() {
        let rem = req.body.get(body_sent..).unwrap_or(&[]);
        tx_buf.clear();
        let n = tx_buf
            .write_with(|out| h2.send_data(stream_id, rem, true, out))
            .map_err(|_| ClientError::Capacity)?;
        if n == 0 {
            break;
        }
        body_sent += n;
        let (sr, ret) = ctx.send_all(conn, tx_buf, deadline).await;
        tx_buf = ret;
        sr.map_err(|e| ClientError::Io(e.errno))?;
    }

    let mut stream = StreamBuf::new(rx_buf);
    let mut resp_status: Option<StatusCode> = None;
    let mut resp_headers: InlineVec<(InlineStr<32>, InlineStr<96>), 8> = InlineVec::new();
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
                                        resp_status = Some(status);
                                        resp_headers.clear();
                                        if let Some(rh) = h2.last_response_headers() {
                                            for (k, v) in rh.iter_headers() {
                                                if let Ok(nk) = InlineStr::<32>::try_from_str(k)
                                                    && let Ok(vs) = core::str::from_utf8(v)
                                                    && let Ok(vk) =
                                                        InlineStr::<96>::try_from_str(vs)
                                                {
                                                    let _ = resp_headers.try_push((nk, vk));
                                                }
                                            }
                                        }
                                        if end_stream {
                                            done = true;
                                            break;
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
                // Resume any remaining request body if peer granted flow-control window.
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
            let (sres, returned) = ctx.send_all(conn, tx_buf, deadline).await;
            tx_buf = returned;
            sres.map_err(|e| ClientError::Io(e.errno))?;
        }
        if !done {
            let n = ctx
                .recv_into_stream(conn, &mut stream, deadline)
                .await
                .map_err(ClientError::Io)?;
            if n == 0 {
                return Err(ClientError::UnexpectedEof);
            }
        }
    }

    let status = resp_status.ok_or(ClientError::H2Protocol(H2ErrorCode::ProtocolError))?;
    Ok(ClientResponse {
        version: Version::Http2,
        status,
        headers: resp_headers,
        body_len: resp_body_out.len() - start_len,
        keep_alive: true,
    })
}
