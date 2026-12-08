//! Strict RFC 9112 HTTP/1.0 and HTTP/1.1 sans-I/O request/response parser, encoder,
//! streaming chunked transfer-coding codec, and `h2c` upgrade parser.
//!
//! Enforces anti-smuggling invariants by construction:
//! - Rejects `Transfer-Encoding` + `Content-Length` together
//! - Rejects `Transfer-Encoding` on HTTP/1.0
//! - Rejects duplicate or non-final `chunked` in `Transfer-Encoding`
//! - Rejects duplicate, comma-separated, or non-digit `Content-Length`
//! - Rejects whitespace before header `:`, obs-fold (`CRLF SP/HTAB`), and bare LF
//! - Enforces single valid `Host` header (no userinfo) on HTTP/1.1 matching absolute-form authority

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;
use carbyne_encoding::base64::URL_SAFE_NO_PAD;
use carbyne_net::{Authority, Uri, UriForm};
use carbyne_text::{find_crlf, parse_u64_ascii, trim_ascii_ws};

use crate::semantics::put_u64;
use crate::types::{
    DEFAULT_MAX_HEADERS, HeaderName, HeaderValue, Headers, HttpLimits, Method, StatusCode, Version,
    WellKnownHeader,
};

/// HTTP/2 connection preface (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`, RFC 9113 §3.4).
pub const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Error returned when parsing an HTTP/1.x message or chunked body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum H1Error {
    MalformedRequestLine,
    MalformedStatusLine,
    UnsupportedVersion,
    UriTooLong,
    InvalidTarget,
    HeadersTooLarge,
    TooManyHeaders,
    InvalidHeaderName,
    InvalidHeaderValue,
    ObsFoldForbidden,
    MissingHost,
    DuplicateHost,
    InvalidHost,
    HostTargetMismatch,
    ConflictingFraming,
    InvalidContentLength,
    InvalidTransferEncoding,
    TransferEncodingInHttp10,
    ExpectationFailed,
    BodyTooLarge,
    InvalidChunkedEncoding,
    InvalidH2cUpgrade,
    Capacity,
}

impl H1Error {
    /// Canonical RFC 9110/9112 HTTP status code to send back to the client on parse rejection.
    #[must_use]
    #[inline]
    pub const fn status_code(self) -> StatusCode {
        match self {
            Self::UnsupportedVersion => StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            Self::UriTooLong => StatusCode::URI_TOO_LONG,
            Self::HeadersTooLarge | Self::TooManyHeaders => {
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
            }
            Self::BodyTooLarge => StatusCode::CONTENT_TOO_LARGE,
            Self::ExpectationFailed => StatusCode::EXPECTATION_FAILED,
            Self::InvalidTransferEncoding => StatusCode::NOT_IMPLEMENTED,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

impl core::fmt::Display for H1Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::MalformedRequestLine => "malformed HTTP/1.x request line",
            Self::MalformedStatusLine => "malformed HTTP/1.x status line",
            Self::UnsupportedVersion => "unsupported HTTP version",
            Self::UriTooLong => "request-target URI too long",
            Self::InvalidTarget => "invalid HTTP request-target",
            Self::HeadersTooLarge => "HTTP header block too large",
            Self::TooManyHeaders => "too many HTTP headers",
            Self::InvalidHeaderName => "invalid HTTP header name",
            Self::InvalidHeaderValue => "invalid HTTP header value",
            Self::ObsFoldForbidden => "obsolete HTTP line folding forbidden",
            Self::MissingHost => "missing required Host header",
            Self::DuplicateHost => "duplicate Host header",
            Self::InvalidHost => "invalid Host header authority",
            Self::HostTargetMismatch => "Host header mismatches request-target authority",
            Self::ConflictingFraming => "conflicting Transfer-Encoding and Content-Length",
            Self::InvalidContentLength => "invalid Content-Length header",
            Self::InvalidTransferEncoding => "invalid or unsupported Transfer-Encoding",
            Self::TransferEncodingInHttp10 => "Transfer-Encoding forbidden in HTTP/1.0",
            Self::ExpectationFailed => "unsupported Expect header value",
            Self::BodyTooLarge => "HTTP message body exceeds configured limit",
            Self::InvalidChunkedEncoding => "malformed HTTP/1.1 chunked encoding",
            Self::InvalidH2cUpgrade => "invalid HTTP/1.1 h2c upgrade headers",
            Self::Capacity => "output buffer capacity exceeded",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for H1Error {}

/// Result of attempting to parse an HTTP/1.x head from a byte buffer.
#[derive(Debug)]
pub enum H1ParseStatus<T> {
    /// Complete head parsed; `head_len` bytes consumed (body starts at `buf[head_len..]`).
    Complete { head: T, head_len: usize },

    /// Need more bytes from the transport before the head terminates (`\r\n\r\n`).
    NeedMore,

    /// Detected HTTP/2 prior-knowledge connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
    H2PriorKnowledge,
}

/// Determined message body framing (RFC 9112 §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BodyFraming {
    /// No message body (`Content-Length: 0`, or request with neither CL nor TE).
    None,

    /// Fixed-length message body of exactly `u64` bytes.
    ContentLength(u64),

    /// Streaming `Transfer-Encoding: chunked` body.
    Chunked,

    /// HTTP/1.x response terminated by peer EOF (valid only for responses without CL/TE).
    CloseDelimited,

    /// `CONNECT` 2xx response switches the connection into a raw byte tunnel (RFC 9112 §6.3).
    Tunnel,
}

/// Compact parsed HTTP/1.x request metadata (headers stored in caller-supplied [`Headers`]).
#[derive(Debug, Clone, Copy)]
pub struct RequestMeta<'a> {
    pub method: Method<'a>,
    pub target: Uri<'a>,
    pub target_form: UriForm,
    pub version: Version,
    pub host: Option<Authority<'a>>,
    pub framing: BodyFraming,
    pub keep_alive: bool,
    pub expect_continue: bool,
    pub h2c_upgrade: bool,
}

/// Parsed HTTP/1.x request head (zero-copy borrows from the connection's read buffer).
#[derive(Debug)]
pub struct RequestHead<'a, const N: usize = DEFAULT_MAX_HEADERS> {
    pub method: Method<'a>,
    pub target: Uri<'a>,
    pub target_form: UriForm,
    pub version: Version,
    pub host: Option<Authority<'a>>,
    pub headers: Headers<'a, N>,
    pub framing: BodyFraming,
    pub keep_alive: bool,
    pub expect_continue: bool,
    pub h2c_upgrade: bool,
}

/// Parsed HTTP/1.x response head (zero-copy borrows from the connection's read buffer).
#[derive(Debug)]
pub struct ResponseHead<'a, const N: usize = DEFAULT_MAX_HEADERS> {
    pub version: Version,
    pub status: StatusCode,
    pub reason: &'a str,
    pub headers: Headers<'a, N>,
    pub framing: BodyFraming,
    pub keep_alive: bool,
}

/// Parses an HTTP/1.0 or HTTP/1.1 request head into caller-owned `headers`, avoiding
/// returning a multi-kilobyte [`Headers`] array by value on the hot path.
///
/// Enforces RFC 9112 anti-smuggling rules and detects HTTP/2 prior-knowledge prefaces.
pub fn parse_request_head_into<'a, const N: usize>(
    buf: &'a [u8],
    headers: &mut Headers<'a, N>,
    limits: &HttpLimits,
) -> Result<H1ParseStatus<RequestMeta<'a>>, H1Error> {
    headers.clear();
    if buf.is_empty() {
        return Ok(H1ParseStatus::NeedMore);
    }

    // RFC 9112 §2.2: ignore at most one leading empty line (`\r\n`) before the request line.
    let (prefix_skip, work) = if let Some(rest) = buf.strip_prefix(b"\r\n") {
        if rest.is_empty() {
            return Ok(H1ParseStatus::NeedMore);
        }

        (2usize, rest)
    } else {
        (0usize, buf)
    };

    // Check for HTTP/2 prior-knowledge preface before HTTP/1.x parsing.
    if prefix_skip == 0 {
        if work.starts_with(H2_PREFACE) {
            return Ok(H1ParseStatus::H2PriorKnowledge);
        }

        if work.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(work) {
            return Ok(H1ParseStatus::NeedMore);
        }
    }

    // Find end of request line (`CRLF`); reject bare LF before first CRLF.
    let Some(req_line_end) = find_crlf(work) else {
        if work.contains(&b'\n') {
            return Err(H1Error::MalformedRequestLine);
        }

        if work.len() > limits.max_request_line_bytes {
            return Err(H1Error::UriTooLong);
        }

        return Ok(H1ParseStatus::NeedMore);
    };

    if req_line_end > limits.max_request_line_bytes {
        return Err(H1Error::UriTooLong);
    }

    let req_line = work.get(..req_line_end).unwrap_or(&[]);

    // Parse `METHOD SP request-target SP HTTP/1.(0|1)`.
    let (method, target, target_form, version) = parse_request_line(req_line)?;

    // Parse header lines in one pass, tracking seen/duplicate well-known header bitmasks.
    let header_start = req_line_end + 2;
    let Some((rel_head_len, seen, dups)) =
        parse_headers_block(work, header_start, limits, headers)?
    else {
        return Ok(H1ParseStatus::NeedMore);
    };

    let head_len = prefix_skip + rel_head_len;

    // Validate `Host` header (RFC 9112 §3.2).
    let host = validate_request_host(version, target, target_form, headers, seen, dups)?;

    // Validate body framing (RFC 9112 §6.3 anti-smuggling).
    let framing = determine_request_framing(version, headers, seen, dups, limits)?;

    // Validate `Expect` header (RFC 9110 §10.1.1: servers MUST ignore Expect from HTTP/1.0).
    let expect_continue = version == Version::Http11
        && (seen & WellKnownHeader::Expect.bit()) != 0
        && validate_expect(headers)?;

    // Connection persistence & `Upgrade: h2c` detection.
    let (keep_alive, h2c_upgrade) = inspect_connection_and_upgrade(version, headers, seen, dups);

    Ok(H1ParseStatus::Complete {
        head: RequestMeta {
            method,
            target,
            target_form,
            version,
            host,
            framing,
            keep_alive,
            expect_continue,
            h2c_upgrade,
        },
        head_len,
    })
}

/// Parses an HTTP/1.0 or HTTP/1.1 request head from `buf`, enforcing RFC 9112 anti-smuggling rules.
///
/// Also detects HTTP/2 prior-knowledge (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) before rejecting.
pub fn parse_request_head<'a, const N: usize>(
    buf: &'a [u8],
    limits: &HttpLimits,
) -> Result<H1ParseStatus<RequestHead<'a, N>>, H1Error> {
    let mut headers = Headers::<N>::new();
    match parse_request_head_into(buf, &mut headers, limits)? {
        H1ParseStatus::NeedMore => Ok(H1ParseStatus::NeedMore),
        H1ParseStatus::H2PriorKnowledge => Ok(H1ParseStatus::H2PriorKnowledge),
        H1ParseStatus::Complete { head, head_len } => Ok(H1ParseStatus::Complete {
            head: RequestHead {
                method: head.method,
                target: head.target,
                target_form: head.target_form,
                version: head.version,
                host: head.host,
                headers,
                framing: head.framing,
                keep_alive: head.keep_alive,
                expect_continue: head.expect_continue,
                h2c_upgrade: head.h2c_upgrade,
            },
            head_len,
        }),
    }
}

/// Parses an HTTP/1.0 or HTTP/1.1 response head (for [`crate::client`]).
pub fn parse_response_head<'a, const N: usize>(
    buf: &'a [u8],
    request_method: Method<'_>,
    limits: &HttpLimits,
) -> Result<H1ParseStatus<ResponseHead<'a, N>>, H1Error> {
    if buf.is_empty() {
        return Ok(H1ParseStatus::NeedMore);
    }

    let Some(line_end) = find_crlf(buf) else {
        if buf.contains(&b'\n') {
            return Err(H1Error::MalformedStatusLine);
        }

        if buf.len() > limits.max_request_line_bytes {
            return Err(H1Error::MalformedStatusLine);
        }

        return Ok(H1ParseStatus::NeedMore);
    };

    if line_end > limits.max_request_line_bytes {
        return Err(H1Error::MalformedStatusLine);
    }

    let line = buf.get(..line_end).unwrap_or(&[]);
    let (version, status, reason) = parse_status_line(line)?;

    let mut headers = Headers::<N>::new();
    let Some((head_len, seen, dups)) =
        parse_headers_block(buf, line_end + 2, limits, &mut headers)?
    else {
        return Ok(H1ParseStatus::NeedMore);
    };

    let framing = determine_response_framing(
        version,
        status,
        request_method,
        &headers,
        seen,
        dups,
        limits,
    )?;

    let (keep_alive, _) = inspect_connection_and_upgrade(version, &headers, seen, dups);

    Ok(H1ParseStatus::Complete {
        head: ResponseHead {
            version,
            status,
            reason,
            headers,
            framing,
            keep_alive: keep_alive
                && status != StatusCode::SWITCHING_PROTOCOLS
                && !matches!(framing, BodyFraming::CloseDelimited | BodyFraming::Tunnel),
        },
        head_len,
    })
}

/// Decodes the base64url `HTTP2-Settings` header payload (RFC 9113 §3.2.1) into `out`.
/// Payload length must be a non-empty multiple of 6 bytes (one or more 6-byte H2 settings).
pub fn decode_http2_settings_header<const N: usize>(
    headers: &Headers<'_, N>,
    out: &mut ByteBuf<'_>,
) -> Result<usize, H1Error> {
    if headers.count_known(WellKnownHeader::Http2Settings) != 1 {
        return Err(H1Error::InvalidH2cUpgrade);
    }

    let val = headers
        .get_known(WellKnownHeader::Http2Settings)
        .ok_or(H1Error::InvalidH2cUpgrade)?;
    let n = URL_SAFE_NO_PAD
        .decode(val.as_bytes(), out)
        .map_err(|_| H1Error::InvalidH2cUpgrade)?;
    if n == 0 || !n.is_multiple_of(6) {
        return Err(H1Error::InvalidH2cUpgrade);
    }

    Ok(n)
}

// =============================================================================
// HTTP/1.x Wire Encoders
// =============================================================================

/// Encodes an HTTP/1.x status line + headers + `Content-Length` / `Transfer-Encoding` + `\r\n`.
#[allow(clippy::too_many_arguments)]
pub fn encode_response_head<const N: usize>(
    version: Version,
    status: StatusCode,
    headers: &Headers<'_, N>,
    body_len: Option<u64>,
    chunked: bool,
    keep_alive: bool,
    date_header: Option<&[u8; 29]>,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let saved = out.len();
    if encode_response_head_inner(
        version,
        status,
        headers,
        body_len,
        chunked,
        keep_alive,
        date_header,
        out,
    )
    .is_err()
    {
        out.truncate(saved);
        return Err(CapError);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encode_response_head_inner<const N: usize>(
    version: Version,
    status: StatusCode,
    headers: &Headers<'_, N>,
    body_len: Option<u64>,
    chunked: bool,
    keep_alive: bool,
    date_header: Option<&[u8; 29]>,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    // Reject framing/hop-by-hop headers in caller-provided headers so the encoder owns framing.
    if headers.as_slice().iter().any(|h| {
        h.name
            .as_known()
            .is_some_and(WellKnownHeader::is_transport_managed)
    }) {
        return Err(CapError);
    }

    if chunked && version == Version::Http10 {
        return Err(CapError);
    }

    let ver_bytes = match version {
        Version::Http10 => b"HTTP/1.0 ",
        Version::Http11 | Version::Http2 => b"HTTP/1.1 ",
    };

    let _ = out.put_slice(ver_bytes)?;
    let _ = out.put_slice(&status.to_ascii_bytes())?;
    out.put_u8(b' ')?;
    let _ = out.put_slice(status.reason_phrase().as_bytes())?;
    let _ = out.put_slice(b"\r\n")?;

    headers.write_h1_into(out)?;

    if let Some(date) = date_header
        && headers.get_known(WellKnownHeader::Date).is_none()
    {
        let _ = out.put_slice(b"date: ")?;
        let _ = out.put_slice(date)?;
        let _ = out.put_slice(b"\r\n")?;
    }

    let mut effective_keep_alive = keep_alive;
    if !status.forbids_body() {
        if chunked {
            let _ = out.put_slice(b"transfer-encoding: chunked\r\n")?;
        } else if let Some(len) = body_len {
            let _ = out.put_slice(b"content-length: ")?;
            put_u64(out, len)?;
            let _ = out.put_slice(b"\r\n")?;
        } else {
            // Close-delimited body cannot be kept alive.
            effective_keep_alive = false;
        }
    }

    if version != Version::Http10 && !effective_keep_alive {
        let _ = out.put_slice(b"connection: close\r\n")?;
    } else if version == Version::Http10 && effective_keep_alive {
        let _ = out.put_slice(b"connection: keep-alive\r\n")?;
    }

    let _ = out.put_slice(b"\r\n")?;
    Ok(())
}

/// Encodes an HTTP/1.x request head (`METHOD target HTTP/1.x\r\n` + headers + `\r\n`).
/// Validates `target` and `host` to prevent CRLF injection / request splitting.
pub fn encode_request_head<const N: usize>(
    method: Method<'_>,
    target: &str,
    version: Version,
    host: Option<&str>,
    headers: &Headers<'_, N>,
    body_len: Option<u64>,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let saved = out.len();
    if encode_request_head_inner(method, target, version, host, headers, body_len, out).is_err() {
        out.truncate(saved);
        return Err(CapError);
    }

    Ok(())
}

fn encode_request_head_inner<const N: usize>(
    method: Method<'_>,
    target: &str,
    version: Version,
    host: Option<&str>,
    headers: &Headers<'_, N>,
    body_len: Option<u64>,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    // Reject HTTP/2 version on H1 encoder, invalid targets, and CRLF injection in target/host.
    if version == Version::Http2
        || target.is_empty()
        || !target.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(CapError);
    }

    if headers.as_slice().iter().any(|h| {
        matches!(
            h.name.as_known(),
            Some(WellKnownHeader::ContentLength | WellKnownHeader::TransferEncoding)
        )
    }) {
        return Err(CapError);
    }

    let host_count = headers.count_known(WellKnownHeader::Host);
    if host_count > 1 {
        return Err(CapError);
    }

    if let Some(hv) = headers.get_known(WellKnownHeader::Host) {
        let Some(hs) = hv.as_str() else {
            return Err(CapError);
        };

        if Authority::parse_http_host(hs).is_err() {
            return Err(CapError);
        }
    }

    if let Some(h) = host {
        if Authority::parse_http_host(h).is_err() {
            return Err(CapError);
        }
    } else if version == Version::Http11 && host_count == 0 {
        return Err(CapError);
    }

    let _ = out.put_slice(method.as_str().as_bytes())?;
    out.put_u8(b' ')?;
    let _ = out.put_slice(target.as_bytes())?;
    out.put_u8(b' ')?;
    let _ = out.put_slice(version.as_bytes())?;
    let _ = out.put_slice(b"\r\n")?;

    if let Some(h) = host
        && headers.get_known(WellKnownHeader::Host).is_none()
    {
        let _ = out.put_slice(b"host: ")?;
        let _ = out.put_slice(h.as_bytes())?;
        let _ = out.put_slice(b"\r\n")?;
    }

    headers.write_h1_into(out)?;

    if let Some(len) = body_len {
        let _ = out.put_slice(b"content-length: ")?;
        put_u64(out, len)?;
        let _ = out.put_slice(b"\r\n")?;
    }

    let _ = out.put_slice(b"\r\n")?;
    Ok(())
}

// =============================================================================
// Streaming Chunked Transfer-Coding Codec (RFC 9112 §7.1)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data(u64),
    DataCrlf,
    Trailers,
    Done,
}

/// Incremental sans-I/O RFC 9112 §7.1 chunked transfer-coding decoder.
#[derive(Debug, Clone)]
pub struct ChunkedDecoder {
    state: ChunkState,
    total_decoded: u64,
    max_body_bytes: u64,
    max_line_bytes: usize,
    overhead_bytes: usize,
    max_overhead_bytes: usize,
    trailer_count: usize,
    max_trailers: usize,
}

/// Outcome of one [`ChunkedDecoder::decode`] step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkStep {
    /// Produced bytes into `out` and consumed `consumed` bytes from `src`; call again or read more.
    Progress { consumed: usize, written: usize },

    /// Reached terminal `0\r\n...trailers...\r\n`; `consumed` bytes taken from `src`, `written` payload bytes emitted in this call.
    Done { consumed: usize, written: usize },

    /// Need more input bytes before advancing.
    NeedMore,

    /// Output buffer `out` is full; drain `out` and call again without consuming more input.
    OutputFull,
}

impl ChunkedDecoder {
    #[must_use]
    #[inline]
    pub const fn new(max_body_bytes: u64) -> Self {
        Self {
            state: ChunkState::SizeLine,
            total_decoded: 0,
            max_body_bytes,
            max_line_bytes: 4096,
            overhead_bytes: 0,
            max_overhead_bytes: 16 * 1024,
            trailer_count: 0,
            max_trailers: 64,
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, ChunkState::Done)
    }

    #[must_use]
    #[inline]
    pub const fn total_decoded(&self) -> u64 {
        self.total_decoded
    }

    /// Incrementally decodes chunked bytes from `src` into `out` (returns `ChunkStep`).
    #[allow(clippy::too_many_lines)]
    pub fn decode(&mut self, src: &[u8], out: &mut ByteBuf<'_>) -> Result<ChunkStep, H1Error> {
        let mut consumed = 0usize;
        let mut written = 0usize;

        loop {
            let rem = src.get(consumed..).unwrap_or(&[]);
            match self.state {
                ChunkState::Done => return Ok(ChunkStep::Done { consumed, written }),
                ChunkState::SizeLine => {
                    let Some(crlf) = find_crlf(rem) else {
                        if rem.contains(&b'\n') || rem.len() > self.max_line_bytes {
                            return Err(H1Error::InvalidChunkedEncoding);
                        }

                        return Ok(if consumed > 0 || written > 0 {
                            ChunkStep::Progress { consumed, written }
                        } else {
                            ChunkStep::NeedMore
                        });
                    };

                    if crlf > self.max_line_bytes {
                        return Err(H1Error::InvalidChunkedEncoding);
                    }

                    let line = rem.get(..crlf).unwrap_or(&[]);
                    let chunk_size = parse_chunk_size_line(line)?;
                    // Bound total chunk-extension overhead across the stream (CVE-2023-39326).
                    if let Some(semi) = line.iter().position(|&b| b == b';') {
                        self.overhead_bytes = self.overhead_bytes.saturating_add(line.len() - semi);
                        if self.overhead_bytes > self.max_overhead_bytes {
                            return Err(H1Error::InvalidChunkedEncoding);
                        }
                    }

                    consumed += crlf + 2;
                    if chunk_size == 0 {
                        self.state = ChunkState::Trailers;
                    } else {
                        let next_total = self
                            .total_decoded
                            .checked_add(chunk_size)
                            .ok_or(H1Error::BodyTooLarge)?;
                        if next_total > self.max_body_bytes {
                            return Err(H1Error::BodyTooLarge);
                        }

                        self.state = ChunkState::Data(chunk_size);
                    }
                }
                ChunkState::Data(mut left) => {
                    if rem.is_empty() {
                        return Ok(if consumed > 0 || written > 0 {
                            ChunkStep::Progress { consumed, written }
                        } else {
                            ChunkStep::NeedMore
                        });
                    }

                    let cap = out.remaining();
                    if cap == 0 {
                        return Ok(if consumed > 0 || written > 0 {
                            ChunkStep::Progress { consumed, written }
                        } else {
                            ChunkStep::OutputFull
                        });
                    }

                    let take = usize::try_from(left)
                        .unwrap_or(usize::MAX)
                        .min(rem.len())
                        .min(cap);
                    let slice = rem.get(..take).unwrap_or(&[]);
                    let _ = out.put_slice(slice).map_err(|_| H1Error::Capacity)?;
                    consumed += take;
                    written += take;
                    self.total_decoded += take as u64;
                    left -= take as u64;

                    if left == 0 {
                        self.state = ChunkState::DataCrlf;
                    } else {
                        self.state = ChunkState::Data(left);
                    }
                }
                ChunkState::DataCrlf => {
                    if rem.len() < 2 {
                        return Ok(if consumed > 0 || written > 0 {
                            ChunkStep::Progress { consumed, written }
                        } else {
                            ChunkStep::NeedMore
                        });
                    }

                    if rem.get(..2) != Some(b"\r\n".as_slice()) {
                        return Err(H1Error::InvalidChunkedEncoding);
                    }

                    consumed += 2;
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::Trailers => {
                    let Some(crlf) = find_crlf(rem) else {
                        if rem.contains(&b'\n') || rem.len() > self.max_line_bytes {
                            return Err(H1Error::InvalidChunkedEncoding);
                        }

                        return Ok(if consumed > 0 || written > 0 {
                            ChunkStep::Progress { consumed, written }
                        } else {
                            ChunkStep::NeedMore
                        });
                    };

                    if crlf > self.max_line_bytes {
                        return Err(H1Error::InvalidChunkedEncoding);
                    }

                    if crlf == 0 {
                        consumed += 2;
                        self.state = ChunkState::Done;
                        return Ok(ChunkStep::Done { consumed, written });
                    }

                    self.trailer_count += 1;
                    self.overhead_bytes = self.overhead_bytes.saturating_add(crlf + 2);
                    if self.trailer_count > self.max_trailers
                        || self.overhead_bytes > self.max_overhead_bytes
                    {
                        return Err(H1Error::InvalidChunkedEncoding);
                    }

                    // Validate trailer header syntax (`name: value`) even when discarded.
                    let line = rem.get(..crlf).unwrap_or(&[]);
                    validate_header_line_syntax(line)?;
                    consumed += crlf + 2;
                }
            }
        }
    }
}

/// Encodes a single non-empty HTTP/1.1 chunk (`<hex>\r\n<data>\r\n`) into `out`.
pub fn encode_chunk(data: &[u8], out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    if data.is_empty() {
        return Ok(());
    }

    let saved = out.len();
    if put_hex_usize(out, data.len()).is_err()
        || out.put_slice(b"\r\n").is_err()
        || out.put_slice(data).is_err()
        || out.put_slice(b"\r\n").is_err()
    {
        out.truncate(saved);
        return Err(CapError);
    }

    Ok(())
}

/// Encodes the terminal HTTP/1.1 chunk (`0\r\n` + optional trailers + `\r\n`).
pub fn encode_chunk_end<const N: usize>(
    trailers: Option<&Headers<'_, N>>,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    if let Some(t) = trailers
        && t.as_slice().iter().any(|h| {
            h.name.as_known().is_some_and(|k| {
                k.is_transport_managed()
                    || matches!(k, WellKnownHeader::Host | WellKnownHeader::Authorization)
            })
        })
    {
        return Err(CapError);
    }

    let saved = out.len();
    if out.put_slice(b"0\r\n").is_err() {
        out.truncate(saved);
        return Err(CapError);
    }

    if let Some(t) = trailers
        && t.write_h1_into(out).is_err()
    {
        out.truncate(saved);
        return Err(CapError);
    }

    if out.put_slice(b"\r\n").is_err() {
        out.truncate(saved);
        return Err(CapError);
    }

    Ok(())
}

// =============================================================================
// Internal strict RFC 9112 validators
// =============================================================================

fn parse_request_line(line: &[u8]) -> Result<(Method<'_>, Uri<'_>, UriForm, Version), H1Error> {
    let sp1 = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or(H1Error::MalformedRequestLine)?;
    let method_bytes = line.get(..sp1).unwrap_or(&[]);
    let method = Method::parse(method_bytes).map_err(|_| H1Error::MalformedRequestLine)?;

    let after_m = line.get(sp1 + 1..).unwrap_or(&[]);
    let sp2 = after_m
        .iter()
        .position(|&b| b == b' ')
        .ok_or(H1Error::MalformedRequestLine)?;
    let target_bytes = after_m.get(..sp2).unwrap_or(&[]);
    let ver_bytes = after_m.get(sp2 + 1..).unwrap_or(&[]);

    // Reject extra spaces in request line.
    if target_bytes.is_empty() || ver_bytes.contains(&b' ') {
        return Err(H1Error::MalformedRequestLine);
    }

    let version = parse_h1_version(ver_bytes)?;
    let target_str = core::str::from_utf8(target_bytes).map_err(|_| H1Error::InvalidTarget)?;
    let (target, form) = Uri::parse_http_target(target_str).map_err(|_| H1Error::InvalidTarget)?;

    // RFC 9112 §3.2.2-3.2.4: authority-form iff CONNECT; asterisk-form only with OPTIONS;
    // absolute-form HTTP requests must use `http` or `https` scheme.
    if (form == UriForm::Authority) != (method == Method::Connect) {
        return Err(H1Error::InvalidTarget);
    }

    if form == UriForm::Asterisk && method != Method::Options {
        return Err(H1Error::InvalidTarget);
    }

    if form == UriForm::Absolute
        && !target
            .scheme()
            .is_some_and(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
    {
        return Err(H1Error::InvalidTarget);
    }

    Ok((method, target, form, version))
}

fn parse_status_line(line: &[u8]) -> Result<(Version, StatusCode, &str), H1Error> {
    let sp1 = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or(H1Error::MalformedStatusLine)?;
    let ver_bytes = line.get(..sp1).unwrap_or(&[]);
    let version = parse_h1_version(ver_bytes)?;

    let rest = line.get(sp1 + 1..).unwrap_or(&[]);
    let code_bytes = rest.get(..3).ok_or(H1Error::MalformedStatusLine)?;
    let status = StatusCode::parse_bytes(code_bytes).ok_or(H1Error::MalformedStatusLine)?;

    let reason = if rest.len() == 3 {
        ""
    } else if rest.get(3).copied() == Some(b' ') {
        let rbytes = rest.get(4..).unwrap_or(&[]);
        if !rbytes
            .iter()
            .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7F))
        {
            return Err(H1Error::MalformedStatusLine);
        }

        core::str::from_utf8(rbytes).map_err(|_| H1Error::MalformedStatusLine)?
    } else {
        return Err(H1Error::MalformedStatusLine);
    };

    Ok((version, status, reason))
}

fn parse_h1_version(bytes: &[u8]) -> Result<Version, H1Error> {
    match bytes {
        b"HTTP/1.0" => Ok(Version::Http10),
        b"HTTP/1.1" => Ok(Version::Http11),
        _ if bytes.len() == 8
            && bytes.starts_with(b"HTTP/")
            && bytes.get(5).is_some_and(u8::is_ascii_digit)
            && bytes.get(6).copied() == Some(b'.')
            && bytes.get(7).is_some_and(u8::is_ascii_digit) =>
        {
            Err(H1Error::UnsupportedVersion)
        }
        _ => Err(H1Error::MalformedRequestLine),
    }
}

#[allow(clippy::indexing_slicing)]
fn parse_headers_block<'a, const N: usize>(
    buf: &'a [u8],
    start: usize,
    limits: &HttpLimits,
    headers: &mut Headers<'a, N>,
) -> Result<Option<(usize, u64, u64)>, H1Error> {
    let mut pos = start;
    let mut seen = 0u64;
    let mut dups = 0u64;

    loop {
        let rem = buf.get(pos..).unwrap_or(&[]);
        let Some(crlf) = find_crlf(rem) else {
            if rem.contains(&b'\n') {
                return Err(H1Error::InvalidHeaderValue);
            }

            if buf.len().saturating_sub(start) > limits.max_header_bytes {
                return Err(H1Error::HeadersTooLarge);
            }

            return Ok(None);
        };

        if (pos + crlf + 2).saturating_sub(start) > limits.max_header_bytes {
            return Err(H1Error::HeadersTooLarge);
        }

        if crlf == 0 {
            return Ok(Some((pos + 2, seen, dups)));
        }

        let line = rem.get(..crlf).unwrap_or(&[]);
        // RFC 9112 §5.2: reject obsolete line folding (`obs-fold`).
        if matches!(line.first().copied(), Some(b' ' | b'\t')) {
            return Err(H1Error::ObsFoldForbidden);
        }

        // Header names are short (typically 4..20 bytes); a tight scalar scan beats SIMD dispatch.
        let mut colon = 0usize;
        while colon < line.len() && line[colon] != b':' {
            colon += 1;
        }

        if colon == line.len() {
            return Err(H1Error::InvalidHeaderName);
        }

        let raw_name = line.get(..colon).unwrap_or(&[]);
        let raw_val = trim_ascii_ws(line.get(colon + 1..).unwrap_or(&[]));

        let name = HeaderName::parse(raw_name).map_err(|_| H1Error::InvalidHeaderName)?;
        let value = HeaderValue::parse(raw_val).map_err(|_| H1Error::InvalidHeaderValue)?;
        if let HeaderName::Known(k) = name {
            let bit = k.bit();
            dups |= seen & bit;
            seen |= bit;
        }

        if headers.len() >= limits.max_headers {
            return Err(H1Error::TooManyHeaders);
        }

        headers
            .push(name, value)
            .map_err(|_| H1Error::TooManyHeaders)?;
        pos += crlf + 2;
    }
}

fn validate_header_line_syntax(line: &[u8]) -> Result<(), H1Error> {
    if matches!(line.first().copied(), Some(b' ' | b'\t')) {
        return Err(H1Error::ObsFoldForbidden);
    }

    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(H1Error::InvalidHeaderName)?;
    let _ = HeaderName::parse(line.get(..colon).unwrap_or(&[]))
        .map_err(|_| H1Error::InvalidHeaderName)?;
    let _ = HeaderValue::parse(trim_ascii_ws(line.get(colon + 1..).unwrap_or(&[])))
        .map_err(|_| H1Error::InvalidHeaderValue)?;
    Ok(())
}

fn validate_request_host<'a, const N: usize>(
    version: Version,
    target: Uri<'a>,
    target_form: UriForm,
    headers: &Headers<'a, N>,
    seen: u64,
    dups: u64,
) -> Result<Option<Authority<'a>>, H1Error> {
    let host_bit = WellKnownHeader::Host.bit();
    if (dups & host_bit) != 0 {
        return Err(H1Error::DuplicateHost);
    }

    if (seen & host_bit) == 0 {
        return if version == Version::Http11 {
            Err(H1Error::MissingHost)
        } else {
            Ok(target.authority())
        };
    }

    let raw_host = headers
        .get_known(WellKnownHeader::Host)
        .and_then(HeaderValue::as_str)
        .ok_or(H1Error::InvalidHost)?;
    let auth = Authority::parse_http_host(raw_host).map_err(|_| H1Error::InvalidHost)?;
    if target_form == UriForm::Authority {
        let Some(t_auth) = target.authority() else {
            return Err(H1Error::InvalidTarget);
        };

        if !t_auth.host_str().eq_ignore_ascii_case(auth.host_str()) || t_auth.port() != auth.port()
        {
            return Err(H1Error::HostTargetMismatch);
        }
    } else if target_form == UriForm::Absolute
        && let Some(t_auth) = target.authority()
    {
        let default_port = target.scheme().and_then(|s| {
            if s.eq_ignore_ascii_case("http") {
                Some(80u16)
            } else if s.eq_ignore_ascii_case("https") {
                Some(443u16)
            } else {
                None
            }
        });

        if !t_auth.host_str().eq_ignore_ascii_case(auth.host_str())
            || t_auth.port().or(default_port) != auth.port().or(default_port)
        {
            return Err(H1Error::HostTargetMismatch);
        }
    }

    Ok(Some(auth))
}

fn determine_request_framing<const N: usize>(
    version: Version,
    headers: &Headers<'_, N>,
    seen: u64,
    dups: u64,
    limits: &HttpLimits,
) -> Result<BodyFraming, H1Error> {
    let has_te = (seen & WellKnownHeader::TransferEncoding.bit()) != 0;
    let has_cl = (seen & WellKnownHeader::ContentLength.bit()) != 0;

    if has_te && has_cl {
        return Err(H1Error::ConflictingFraming);
    }

    if has_te {
        if version == Version::Http10 {
            return Err(H1Error::TransferEncodingInHttp10);
        }

        return validate_transfer_encoding(headers);
    }

    if has_cl {
        if (dups & WellKnownHeader::ContentLength.bit()) != 0 {
            return Err(H1Error::ConflictingFraming);
        }

        let len = parse_strict_content_length(headers)?;
        if len > limits.max_body_bytes {
            return Err(H1Error::BodyTooLarge);
        }

        return Ok(if len == 0 {
            BodyFraming::None
        } else {
            BodyFraming::ContentLength(len)
        });
    }

    Ok(BodyFraming::None)
}

fn determine_response_framing<const N: usize>(
    version: Version,
    status: StatusCode,
    request_method: Method<'_>,
    headers: &Headers<'_, N>,
    seen: u64,
    dups: u64,
    limits: &HttpLimits,
) -> Result<BodyFraming, H1Error> {
    let has_te = (seen & WellKnownHeader::TransferEncoding.bit()) != 0;
    let has_cl = (seen & WellKnownHeader::ContentLength.bit()) != 0;
    let is_connect_2xx = request_method == Method::Connect && status.is_success();

    if has_te && has_cl {
        return Err(H1Error::ConflictingFraming);
    }

    if has_te {
        if version == Version::Http10 {
            return Err(H1Error::TransferEncodingInHttp10);
        }

        // RFC 9112 §6.1 / §6.3: Transfer-Encoding MUST NOT appear in 1xx, 204, or 2xx CONNECT.
        if status.is_informational() || status == StatusCode::NO_CONTENT || is_connect_2xx {
            return Err(H1Error::InvalidTransferEncoding);
        }

        let te_framing = validate_transfer_encoding(headers)?;
        if request_method == Method::Head || status == StatusCode::NOT_MODIFIED {
            return Ok(BodyFraming::None);
        }

        return Ok(te_framing);
    }

    if has_cl {
        if (dups & WellKnownHeader::ContentLength.bit()) != 0 {
            return Err(H1Error::ConflictingFraming);
        }

        let len = parse_strict_content_length(headers)?;
        if (status.is_informational() || status == StatusCode::NO_CONTENT || is_connect_2xx)
            && len != 0
        {
            return Err(H1Error::InvalidContentLength);
        }

        if is_connect_2xx {
            return Ok(BodyFraming::Tunnel);
        }

        if request_method == Method::Head || status.forbids_body() {
            return Ok(BodyFraming::None);
        }

        if len > limits.max_body_bytes {
            return Err(H1Error::BodyTooLarge);
        }

        return Ok(if len == 0 {
            BodyFraming::None
        } else {
            BodyFraming::ContentLength(len)
        });
    }

    if is_connect_2xx {
        return Ok(BodyFraming::Tunnel);
    }

    if request_method == Method::Head || status.forbids_body() {
        return Ok(BodyFraming::None);
    }

    Ok(BodyFraming::CloseDelimited)
}

fn validate_transfer_encoding<const N: usize>(
    headers: &Headers<'_, N>,
) -> Result<BodyFraming, H1Error> {
    let mut chunked_seen = false;
    let mut last_was_chunked = false;
    let mut any_coding = false;

    for val in headers.iter_known(WellKnownHeader::TransferEncoding) {
        for part in val.as_bytes().split(|&b| b == b',') {
            let coding = trim_ascii_ws(part);
            if coding.is_empty() {
                return Err(H1Error::InvalidTransferEncoding);
            }

            any_coding = true;
            if coding.eq_ignore_ascii_case(b"chunked") {
                if chunked_seen {
                    return Err(H1Error::InvalidTransferEncoding);
                }

                chunked_seen = true;
                last_was_chunked = true;
            } else {
                // Only `chunked` is supported as a transfer-coding; reject unknown/non-final codings.
                return Err(H1Error::InvalidTransferEncoding);
            }
        }
    }

    if !any_coding || !last_was_chunked {
        return Err(H1Error::InvalidTransferEncoding);
    }

    Ok(BodyFraming::Chunked)
}

fn parse_strict_content_length<const N: usize>(headers: &Headers<'_, N>) -> Result<u64, H1Error> {
    let val = headers
        .get_known(WellKnownHeader::ContentLength)
        .ok_or(H1Error::InvalidContentLength)?;
    let raw = val.as_bytes();
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return Err(H1Error::InvalidContentLength);
    }

    parse_u64_ascii(raw).map_err(|_| H1Error::InvalidContentLength)
}

fn validate_expect<const N: usize>(headers: &Headers<'_, N>) -> Result<bool, H1Error> {
    let mut expect_100 = false;
    for val in headers.iter_known(WellKnownHeader::Expect) {
        if val.as_bytes().eq_ignore_ascii_case(b"100-continue") {
            expect_100 = true;
        } else {
            return Err(H1Error::ExpectationFailed);
        }
    }

    Ok(expect_100)
}

fn inspect_connection_and_upgrade<const N: usize>(
    version: Version,
    headers: &Headers<'_, N>,
    seen: u64,
    dups: u64,
) -> (bool, bool) {
    let conn_bit = WellKnownHeader::Connection.bit();
    let upg_bit = WellKnownHeader::Upgrade.bit();
    let h2s_bit = WellKnownHeader::Http2Settings.bit();

    if (seen & (conn_bit | upg_bit | h2s_bit)) == 0 {
        return (version != Version::Http10, false);
    }

    let mut saw_close = false;
    let mut saw_keep_alive = false;
    let mut conn_upgrade = false;
    let mut conn_h2_settings = false;

    if (seen & conn_bit) != 0 {
        for val in headers.iter_known(WellKnownHeader::Connection) {
            for tok in val.as_bytes().split(|&b| b == b',') {
                let t = trim_ascii_ws(tok);
                if t.eq_ignore_ascii_case(b"close") {
                    saw_close = true;
                } else if t.eq_ignore_ascii_case(b"keep-alive") {
                    saw_keep_alive = true;
                } else if t.eq_ignore_ascii_case(b"upgrade") {
                    conn_upgrade = true;
                } else if t.eq_ignore_ascii_case(b"http2-settings") {
                    conn_h2_settings = true;
                }
            }
        }
    }

    let keep_alive = match version {
        Version::Http11 => !saw_close,
        Version::Http10 => saw_keep_alive && !saw_close,
        Version::Http2 => true,
    };

    let h2c_upgrade = version == Version::Http11
        && conn_upgrade
        && conn_h2_settings
        && (seen & upg_bit) != 0
        && (seen & h2s_bit) != 0
        && (dups & h2s_bit) == 0
        && headers.iter_known(WellKnownHeader::Upgrade).any(|v| {
            v.as_bytes()
                .split(|&b| b == b',')
                .any(|p| trim_ascii_ws(p).eq_ignore_ascii_case(b"h2c"))
        });

    (keep_alive, h2c_upgrade)
}

fn parse_chunk_size_line(line: &[u8]) -> Result<u64, H1Error> {
    if line.is_empty() {
        return Err(H1Error::InvalidChunkedEncoding);
    }

    // RFC 9112 §7.1: chunk-size MUST start with a hex digit (no leading whitespace!).
    let mut i = 0usize;
    let mut val = 0u64;
    let mut digits = 0usize;

    while let Some(&b) = line.get(i) {
        let d = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => break,
        };

        digits += 1;
        if digits > 16 {
            return Err(H1Error::InvalidChunkedEncoding);
        }

        val = val
            .checked_shl(4)
            .and_then(|v| v.checked_add(d))
            .ok_or(H1Error::InvalidChunkedEncoding)?;
        i += 1;
    }

    if digits == 0 {
        return Err(H1Error::InvalidChunkedEncoding);
    }

    // Validate optional chunk extensions (`*( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )`).
    while let Some(&b) = line.get(i) {
        if b == b' ' || b == b'\t' {
            i += 1;
        } else {
            break;
        }
    }

    if i < line.len() {
        if line.get(i) != Some(&b';') {
            return Err(H1Error::InvalidChunkedEncoding);
        }

        validate_chunk_extensions(line.get(i..).unwrap_or(&[]))?;
    }

    Ok(val)
}

fn validate_chunk_extensions(mut rem: &[u8]) -> Result<(), H1Error> {
    while !rem.is_empty() {
        rem = rem
            .strip_prefix(b";")
            .ok_or(H1Error::InvalidChunkedEncoding)?;
        rem = strip_leading_bws(rem);
        let name_len = rem
            .iter()
            .take_while(|&&b| crate::types::is_tchar(b))
            .count();
        if name_len == 0 {
            return Err(H1Error::InvalidChunkedEncoding);
        }

        rem = strip_leading_bws(rem.get(name_len..).unwrap_or(&[]));
        if let Some(after_eq) = rem.strip_prefix(b"=") {
            rem = strip_leading_bws(after_eq);
            if let Some(mut q) = rem.strip_prefix(b"\"") {
                let mut closed = false;
                while let Some((&b, tail)) = q.split_first() {
                    if b == b'\\' {
                        let Some((&esc, tail2)) = tail.split_first() else {
                            return Err(H1Error::InvalidChunkedEncoding);
                        };

                        if !(esc == b'\t' || (esc >= 0x20 && esc != 0x7F)) {
                            return Err(H1Error::InvalidChunkedEncoding);
                        }

                        q = tail2;
                    } else if b == b'"' {
                        q = tail;
                        closed = true;
                        break;
                    } else if b == b'\t' || (b >= 0x20 && b != 0x7F) {
                        q = tail;
                    } else {
                        return Err(H1Error::InvalidChunkedEncoding);
                    }
                }

                if !closed {
                    return Err(H1Error::InvalidChunkedEncoding);
                }

                rem = strip_leading_bws(q);
            } else {
                let vlen = rem
                    .iter()
                    .take_while(|&&b| crate::types::is_tchar(b))
                    .count();
                if vlen == 0 {
                    return Err(H1Error::InvalidChunkedEncoding);
                }

                rem = strip_leading_bws(rem.get(vlen..).unwrap_or(&[]));
            }
        }
    }

    Ok(())
}

#[inline]
const fn strip_leading_bws(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }

    s
}

#[allow(clippy::indexing_slicing)]
fn put_hex_usize(out: &mut ByteBuf<'_>, mut v: usize) -> Result<(), CapError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 16];
    let mut i = buf.len();

    loop {
        i -= 1;
        buf[i] = HEX[v & 0x0F];
        v >>= 4;
        if v == 0 {
            break;
        }
    }

    let _ = out.put_slice(&buf[i..])?;
    Ok(())
}
