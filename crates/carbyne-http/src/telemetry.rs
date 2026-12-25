//! Prometheus scrapes over HTTP.

use core::sync::atomic::AtomicBool;

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;
use carbyne_io::{IoBuf, IoPool, ShutdownHow, StreamBuf, TcpConn, TcpListenerCap};
use carbyne_ops::{Scrape, Telemetry, TextFormat};
use carbyne_runtime::ShardCtx;
use carbyne_time::Duration;

use crate::h1::{H1ParseStatus, encode_response_head, parse_request_head_into};
use crate::semantics::negotiate_accept;
use crate::server::{Request, ResponseBuilder, TxSlot, next_conn};
use crate::types::{
    DEFAULT_MAX_HEADERS, HeaderValue, Headers, HttpLimits, Method, StatusCode, Version,
    WellKnownHeader,
};

/// A scraper sends its request as soon as it connects. Browsers also open connections they
/// may never use, and the next scrape should not wait long for one of those.
const HEAD_TIMEOUT: Duration = Duration::from_nanos(1_000_000_000);

/// Prometheus itself gives up after ten seconds unless told otherwise.
const PAGE_TIMEOUT: Duration = Duration::from_nanos(10_000_000_000);

/// Answers `GET /metrics` on `listener` until `shutdown` is set.
///
/// Give it a port of its own, away from public traffic. It takes two buffers from `io_pool` at
/// the start, keeps them, and answers one connection at a time. A scrape therefore still works
/// when the shard has no buffer or task slot left for another connection.
///
/// The page goes out in pieces, with other tasks running in between, so it can be any size. A
/// buffer has to hold the response head and the page's longest line; 4 KiB is plenty.
///
/// To serve the page from a server you already have, call [`render_metrics`] in a route instead.
pub async fn serve_metrics<'a>(
    ctx: ShardCtx<'a>,
    io_pool: &'a IoPool<'a>,
    listener: TcpListenerCap,
    tel: &'a Telemetry<'a>,
    shutdown: Option<&'a AtomicBool>,
) {
    let mut stream = StreamBuf::new(first_buf(ctx, io_pool).await);
    let mut tx = TxSlot::holding(io_pool, first_buf(ctx, io_pool).await);
    let mut incoming = ctx.accept_stream(&listener);
    while let Some(conn) = next_conn(ctx, &mut incoming, shutdown).await {
        stream.clear();
        if let Some(reply) = read_request(ctx, &conn, &mut stream).await {
            let _ = send_reply(ctx, &conn, &mut tx, &reply, tel).await;
            let _ = ctx.shutdown(&conn, ShutdownHow::Write, None).await;
        }

        let _ = ctx.close_raw(conn.into_raw(), None).await;
    }
}

/// Writes the metrics page as the response to `req`, in the format its `Accept` header prefers.
///
/// The page has to fit in [`crate::ServerConfig::max_response_body_bytes`]. If it does not, the
/// response is a `500` that says so.
pub fn render_metrics(tel: &Telemetry<'_>, req: &Request<'_>, res: &mut ResponseBuilder<'_>) {
    let format = format_for(req.headers.get_known(WellKnownHeader::Accept));
    let body = res.body_buf();
    body.clear();
    if tel.scrape(format).fill(body) == Ok(true) {
        res.set_status(StatusCode::OK);
        let _ = res.set_header_known(WellKnownHeader::ContentType, format.content_type());
    } else {
        res.text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the metrics page is larger than max_response_body_bytes\n",
        );
    }
}

async fn first_buf<'a>(ctx: ShardCtx<'a>, io_pool: &'a IoPool<'a>) -> IoBuf<'a> {
    loop {
        if let Some(buf) = io_pool.acquire_one() {
            return buf;
        }

        let _ = ctx.sleep(Duration::from_nanos(10_000_000)).await;
    }
}

struct Reply {
    version: Version,
    status: StatusCode,
    format: TextFormat,
    /// False for a `HEAD` request.
    body: bool,
}

/// Reads until there is something to answer. `None` if the peer closed or took too long.
async fn read_request<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    stream: &mut StreamBuf<'a>,
) -> Option<Reply> {
    let deadline = Some(ctx.deadline_in(HEAD_TIMEOUT));
    loop {
        if ctx.recv_into_stream(conn, stream, deadline).await.ok()? == 0 {
            return None;
        }

        if let Some(reply) = reply_to(stream.readable(), stream.spare_tail() == 0) {
            return Some(reply);
        }
    }
}

/// The answer to `head`, or `None` if more of it has to arrive first.
fn reply_to(head: &[u8], is_full: bool) -> Option<Reply> {
    let mut headers = Headers::<DEFAULT_MAX_HEADERS>::new();
    let error = |status| Reply {
        version: Version::Http11,
        status,
        format: TextFormat::Prometheus,
        body: true,
    };
    match parse_request_head_into(head, &mut headers, &HttpLimits::STANDARD) {
        Ok(H1ParseStatus::Complete { head, .. }) => Some(Reply {
            version: head.version,
            status: match head.method {
                _ if head.target.path() != "/metrics" => StatusCode::NOT_FOUND,
                Method::Get | Method::Head => StatusCode::OK,
                _ => StatusCode::METHOD_NOT_ALLOWED,
            },
            format: format_for(headers.get_known(WellKnownHeader::Accept)),
            body: head.method != Method::Head,
        }),
        Ok(H1ParseStatus::NeedMore) if is_full => {
            Some(error(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE))
        }
        Ok(H1ParseStatus::NeedMore) => None,
        Ok(H1ParseStatus::H2PriorKnowledge) => Some(error(StatusCode::BAD_REQUEST)),
        Err(e) => Some(error(e.status_code())),
    }
}

fn format_for(accept: Option<HeaderValue<'_>>) -> TextFormat {
    let openmetrics = TextFormat::OpenMetrics.content_type();
    let offered = [TextFormat::Prometheus.content_type(), openmetrics];
    let chosen = accept
        .and_then(HeaderValue::as_str)
        .and_then(|a| negotiate_accept(a, &offered));
    if chosen == Some(openmetrics) {
        TextFormat::OpenMetrics
    } else {
        TextFormat::Prometheus
    }
}

/// Sends `reply`, with the page behind it if there is one. `None` if the connection failed.
async fn send_reply<'a>(
    ctx: ShardCtx<'a>,
    conn: &TcpConn,
    tx: &mut TxSlot<'a>,
    reply: &Reply,
    tel: &'a Telemetry<'a>,
) -> Option<()> {
    let deadline = Some(ctx.deadline_in(PAGE_TIMEOUT));
    let has_page = reply.status == StatusCode::OK && reply.body;
    // A scraper can tell a chunked page that was cut off from a whole one.
    let chunked = reply.version != Version::Http10;
    let mut scrape = tel.scrape(reply.format);

    let buf = tx.buf_mut()?;
    buf.clear();
    let mut done = buf
        .write_with(|out| {
            put_head(reply, chunked, out)?;
            if has_page {
                put_part(&mut scrape, chunked, out)
            } else {
                Ok(true)
            }
        })
        .ok()?;
    while tx.flush_current(ctx, conn, deadline).await {
        if done {
            return Some(());
        }

        let buf = tx.buf_mut()?;
        buf.clear();
        done = buf
            .write_with(|out| {
                if chunked {
                    let _ = out.put_slice(b"\r\n")?;
                }

                put_part(&mut scrape, chunked, out)
            })
            .ok()?;
    }

    None
}

fn put_head(reply: &Reply, chunked: bool, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let mut headers = Headers::<1>::new();
    let (name, value) = match reply.status {
        StatusCode::OK => (WellKnownHeader::ContentType, reply.format.content_type()),
        StatusCode::METHOD_NOT_ALLOWED => (WellKnownHeader::Allow, "GET, HEAD"),
        _ => (WellKnownHeader::ContentType, "text/plain; charset=utf-8"),
    };
    let _ = headers.set_known(name, value);

    let has_page = reply.status == StatusCode::OK;
    encode_response_head(
        reply.version,
        reply.status,
        &headers,
        (!has_page).then_some(0),
        has_page && chunked,
        false,
        None,
        out,
    )
}

/// Appends as much of the page as fits. As an HTTP chunk it lacks the line break at its end,
/// which the next part starts with. Returns whether the response is complete.
fn put_part(
    scrape: &mut Scrape<'_>,
    chunked: bool,
    out: &mut ByteBuf<'_>,
) -> Result<bool, CapError> {
    if !chunked {
        return scrape.fill(out);
    }

    // The size goes here once it is known. Leading zeros are allowed.
    let at = out.len();
    let _ = out.put_slice(b"00000000\r\n")?;
    let start = out.len();
    let last = scrape.fill(out)?;
    let mut size = out.len() - start;
    // An empty chunk ends the body by itself.
    let end: &[u8] = if size == 0 { b"\r\n" } else { b"\r\n0\r\n\r\n" };
    for digit in out.as_mut_bytes().iter_mut().skip(at).take(8).rev() {
        *digit = b"0123456789abcdef".get(size % 16).copied().unwrap_or(b'0');
        size /= 16;
    }

    Ok(last && out.put_slice(end).is_ok())
}
