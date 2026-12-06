//! Async HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2c`) client built on [`ShardCtx`] + [`IoPool`].
//!
//! Runs identically over Linux `io_uring` and `rcore-sim` deterministic simulation.

use core::mem::MaybeUninit;

use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::InlineVec;
use rcore_io::{DmaResource, IoPool, StreamBuf, Submission, TcpConn};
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

/// Decoded HTTP client response metadata (body bytes are written into the caller's `ByteBuf`).
#[derive(Debug, Clone)]
pub struct ClientResponse {
    pub version: Version,
    pub status: StatusCode,
    pub headers: InlineVec<(InlineStr<32>, InlineStr<96>), 8>,
    pub body_len: usize,
    pub keep_alive: bool,
}

/// Performs a single HTTP/1.0 or HTTP/1.1 request/response exchange on an open `conn`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn http1_request<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    pool: &'a IoPool<'a>,
    version: Version,
    method: Method<'_>,
    host: Option<&str>,
    target: &str,
    headers: &Headers<'_>,
    body: &[u8],
    limits: &HttpLimits,
    timeout: Duration,
    resp_body_out: &mut ByteBuf<'_>,
) -> Result<ClientResponse, ClientError> {
    let mut tx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let rx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let deadline = Deadline::after(ctx.now(), timeout);

    // Encode request head synchronously so `head_raw` is NOT held across `.await`.
    let body_sent_inline = {
        let mut head_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
        let mut head_buf = ByteBuf::from_uninit_slice(&mut head_raw);
        let body_len =
            if body.is_empty() && matches!(method, Method::Get | Method::Head | Method::Delete) {
                None
            } else {
                Some(body.len() as u64)
            };
        encode_request_head(
            method,
            target,
            version,
            host,
            headers,
            body_len,
            &mut head_buf,
        )
        .map_err(|_| ClientError::Capacity)?;

        tx_buf.clear();
        if head_buf.len() + body.len() <= tx_buf.capacity() {
            let _ = tx_buf.put_slice(head_buf.as_bytes());
            let _ = tx_buf.put_slice(body);
            true
        } else {
            let _ = tx_buf.put_slice(head_buf.as_bytes());
            false
        }
    };

    let (res, returned) = ctx.send_all(conn, tx_buf, deadline).await;
    tx_buf = returned;
    res.map_err(|e| ClientError::Io(e.errno))?;
    if !body_sent_inline {
        let mut off = 0usize;
        while off < body.len() {
            tx_buf.clear();
            let take = (body.len() - off).min(tx_buf.capacity());
            let _ = tx_buf.put_slice(body.get(off..off + take).unwrap_or(&[]));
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
            let action =
                match parse_response_head::<DEFAULT_MAX_HEADERS>(stream.readable(), method, limits)
                {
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
        let n = client_recv_more(ctx, conn, &mut stream, deadline)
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
                let n = client_recv_more(ctx, conn, &mut stream, deadline)
                    .await
                    .map_err(ClientError::Io)?;
                if n == 0 {
                    return Err(ClientError::UnexpectedEof);
                }
            }
        }
        BodyFraming::Chunked => {
            let mut dec = ChunkedDecoder::new(limits.max_body_bytes);
            loop {
                match dec.decode(stream.readable(), resp_body_out) {
                    Ok(ChunkStep::Done { consumed }) => {
                        stream.consume(consumed);
                        break;
                    }
                    Ok(ChunkStep::Progress { consumed, .. }) => stream.consume(consumed),
                    Ok(ChunkStep::NeedMore) => {
                        let n = client_recv_more(ctx, conn, &mut stream, deadline)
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
            let n = client_recv_more(ctx, conn, &mut stream, deadline)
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
/// Caller supplies a caller-owned/arena-backed `h2: &mut H2Connection` (initialized with
/// `H2Role::Client`) so the async `Future` stays compact (`< 1 KiB`) and fits in inline task slabs.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn http2_request<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    pool: &'a IoPool<'a>,
    h2: &mut H2Connection,
    method: Method<'_>,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &Headers<'_>,
    body: &[u8],
    timeout: Duration,
    resp_body_out: &mut ByteBuf<'_>,
) -> Result<ClientResponse, ClientError> {
    let mut tx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let rx_buf = pool.acquire_one().ok_or(ClientError::PoolExhausted)?;
    let deadline = Deadline::after(ctx.now(), timeout);

    // Encode preface + SETTINGS + HEADERS + DATA synchronously into `tx_buf` (keeps Future < 1 KiB).
    let stream_id = {
        let mut out_raw = [const { MaybeUninit::<u8>::uninit() }; 4_096];
        let mut out_buf = ByteBuf::from_uninit_slice(&mut out_raw);
        h2.write_initial_preface(&mut out_buf)
            .map_err(|_| ClientError::Capacity)?;
        let end_stream = body.is_empty();
        let sid = h2
            .send_request_headers(
                method,
                scheme,
                authority,
                path,
                headers,
                end_stream,
                &mut out_buf,
            )
            .map_err(|_| ClientError::Capacity)?;
        if !body.is_empty() {
            let _ = h2
                .send_data(sid, body, true, &mut out_buf)
                .map_err(|_| ClientError::Capacity)?;
        }
        tx_buf.clear();
        tx_buf
            .put_slice(out_buf.as_bytes())
            .map_err(|_| ClientError::Capacity)?;
        sid
    };

    let (sres, returned) = ctx.send_all(conn, tx_buf, deadline).await;
    tx_buf = returned;
    sres.map_err(|e| ClientError::Io(e.errno))?;

    let mut stream = StreamBuf::new(rx_buf);
    let mut resp_status: Option<StatusCode> = None;
    let mut resp_headers: InlineVec<(InlineStr<32>, InlineStr<96>), 8> = InlineVec::new();
    let start_len = resp_body_out.len();
    let mut done = false;

    while !done {
        let need_flush = {
            let mut out_raw = [const { MaybeUninit::<u8>::uninit() }; 1_024];
            let mut out_buf = ByteBuf::from_uninit_slice(&mut out_raw);
            loop {
                match h2.step(stream.readable(), &mut out_buf) {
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
                                    for (k, v) in
                                        h2.last_response_headers().regular_headers.as_slice()
                                    {
                                        if let (Ok(nk), Ok(vk)) = (
                                            InlineStr::<32>::try_from_str(k.as_str()),
                                            InlineStr::<96>::try_from_str(v.as_str()),
                                        ) {
                                            let _ = resp_headers.try_push((nk, vk));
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
            if out_buf.is_empty() {
                false
            } else {
                tx_buf.clear();
                tx_buf
                    .put_slice(out_buf.as_bytes())
                    .map_err(|_| ClientError::Capacity)?;
                true
            }
        };
        if need_flush {
            let (sres, returned) = ctx.send_all(conn, tx_buf, deadline).await;
            tx_buf = returned;
            sres.map_err(|e| ClientError::Io(e.errno))?;
        }
        if !done {
            let n = client_recv_more(ctx, conn, &mut stream, deadline)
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
        keep_alive: false,
    })
}

async fn client_recv_more<'a>(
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
