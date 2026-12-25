//! Core validated HTTP value types: [`Version`], [`Method`], [`StatusCode`],
//! [`HeaderName`], [`HeaderValue`], [`Header`], [`Headers`], and [`HttpLimits`].
//!
//! Every header name and value is validated against RFC 9110 grammar on construction,
//! making CRLF header injection and response splitting impossible by construction.

use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, InlineVec};

/// HTTP protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Version {
    Http10,
    Http11,
    Http2,
}

impl Version {
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }
}

/// Validated non-standard HTTP method token (`tchar+`, cannot be forged unvalidated).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtensionMethod<'a>(&'a str);

impl<'a> ExtensionMethod<'a> {
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

/// Validated HTTP request method (RFC 9110 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method<'a> {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
    Extension(ExtensionMethod<'a>),
}

impl<'a> Method<'a> {
    /// Parses a validated HTTP method token (RFC 9110 `tchar+`).
    pub fn parse(raw: &'a [u8]) -> Result<Self, HeaderError> {
        if raw.is_empty() {
            return Err(HeaderError::InvalidMethod);
        }

        match raw {
            b"GET" => Ok(Self::Get),
            b"HEAD" => Ok(Self::Head),
            b"POST" => Ok(Self::Post),
            b"PUT" => Ok(Self::Put),
            b"DELETE" => Ok(Self::Delete),
            b"CONNECT" => Ok(Self::Connect),
            b"OPTIONS" => Ok(Self::Options),
            b"TRACE" => Ok(Self::Trace),
            b"PATCH" => Ok(Self::Patch),
            _ => {
                if !raw.iter().all(|&b| is_tchar(b)) {
                    return Err(HeaderError::InvalidMethod);
                }

                let s = core::str::from_utf8(raw).map_err(|_| HeaderError::InvalidMethod)?;
                Ok(Self::Extension(ExtensionMethod(s)))
            }
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'a str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
            Self::Patch => "PATCH",
            Self::Extension(s) => s.as_str(),
        }
    }

    /// Returns `true` for RFC 9110 §9.2.1 safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
    #[must_use]
    #[inline]
    pub const fn is_safe(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options | Self::Trace)
    }

    /// Returns `true` for RFC 9110 §9.2.2 idempotent methods.
    #[must_use]
    #[inline]
    pub const fn is_idempotent(self) -> bool {
        matches!(
            self,
            Self::Get | Self::Head | Self::Put | Self::Delete | Self::Options | Self::Trace
        )
    }
}

/// Validated 3-digit HTTP status code (`100..=599`, RFC 9110 §15).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusCode(u16);

impl fmt::Debug for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StatusCode({})", self.0)
    }
}

impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.0, self.reason_phrase())
    }
}

impl StatusCode {
    pub const CONTINUE: Self = Self(100);
    pub const SWITCHING_PROTOCOLS: Self = Self(101);
    pub const EARLY_HINTS: Self = Self(103);

    pub const OK: Self = Self(200);
    pub const CREATED: Self = Self(201);
    pub const ACCEPTED: Self = Self(202);
    pub const NO_CONTENT: Self = Self(204);
    pub const RESET_CONTENT: Self = Self(205);
    pub const PARTIAL_CONTENT: Self = Self(206);

    pub const MOVED_PERMANENTLY: Self = Self(301);
    pub const FOUND: Self = Self(302);
    pub const SEE_OTHER: Self = Self(303);
    pub const NOT_MODIFIED: Self = Self(304);
    pub const TEMPORARY_REDIRECT: Self = Self(307);
    pub const PERMANENT_REDIRECT: Self = Self(308);

    pub const BAD_REQUEST: Self = Self(400);
    pub const UNAUTHORIZED: Self = Self(401);
    pub const FORBIDDEN: Self = Self(403);
    pub const NOT_FOUND: Self = Self(404);
    pub const METHOD_NOT_ALLOWED: Self = Self(405);
    pub const NOT_ACCEPTABLE: Self = Self(406);
    pub const REQUEST_TIMEOUT: Self = Self(408);
    pub const CONFLICT: Self = Self(409);
    pub const GONE: Self = Self(410);
    pub const LENGTH_REQUIRED: Self = Self(411);
    pub const PRECONDITION_FAILED: Self = Self(412);
    pub const CONTENT_TOO_LARGE: Self = Self(413);
    pub const URI_TOO_LONG: Self = Self(414);
    pub const UNSUPPORTED_MEDIA_TYPE: Self = Self(415);
    pub const RANGE_NOT_SATISFIABLE: Self = Self(416);
    pub const EXPECTATION_FAILED: Self = Self(417);
    pub const MISDIRECTED_REQUEST: Self = Self(421);
    pub const UNPROCESSABLE_CONTENT: Self = Self(422);
    pub const UPGRADE_REQUIRED: Self = Self(426);
    pub const PRECONDITION_REQUIRED: Self = Self(428);
    pub const TOO_MANY_REQUESTS: Self = Self(429);
    pub const REQUEST_HEADER_FIELDS_TOO_LARGE: Self = Self(431);

    pub const INTERNAL_SERVER_ERROR: Self = Self(500);
    pub const NOT_IMPLEMENTED: Self = Self(501);
    pub const BAD_GATEWAY: Self = Self(502);
    pub const SERVICE_UNAVAILABLE: Self = Self(503);
    pub const GATEWAY_TIMEOUT: Self = Self(504);
    pub const HTTP_VERSION_NOT_SUPPORTED: Self = Self(505);

    /// Constructs a validated status code (`100..=599`).
    #[must_use]
    #[inline]
    pub const fn from_u16(code: u16) -> Option<Self> {
        if code >= 100 && code <= 599 {
            Some(Self(code))
        } else {
            None
        }
    }

    /// Parses a 3-digit ASCII status code (`"200"` -> `StatusCode::OK`).
    #[must_use]
    pub fn parse_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != 3 {
            return None;
        }

        let d0 = raw.first()?.wrapping_sub(b'0');
        let d1 = raw.get(1)?.wrapping_sub(b'0');
        let d2 = raw.get(2)?.wrapping_sub(b'0');
        if d0 > 9 || d1 > 9 || d2 > 9 {
            return None;
        }

        Self::from_u16(u16::from(d0) * 100 + u16::from(d1) * 10 + u16::from(d2))
    }

    #[must_use]
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Formats the 3 ASCII status digits (`b"200"`).
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn to_ascii_bytes(self) -> [u8; 3] {
        [
            b'0' + (self.0 / 100) as u8,
            b'0' + ((self.0 / 10) % 10) as u8,
            b'0' + (self.0 % 10) as u8,
        ]
    }

    #[must_use]
    #[inline]
    pub const fn is_informational(self) -> bool {
        self.0 >= 100 && self.0 < 200
    }

    #[must_use]
    #[inline]
    pub const fn is_success(self) -> bool {
        self.0 >= 200 && self.0 < 300
    }

    #[must_use]
    #[inline]
    pub const fn is_redirection(self) -> bool {
        self.0 >= 300 && self.0 < 400
    }

    #[must_use]
    #[inline]
    pub const fn is_client_error(self) -> bool {
        self.0 >= 400 && self.0 < 500
    }

    #[must_use]
    #[inline]
    pub const fn is_server_error(self) -> bool {
        self.0 >= 500 && self.0 < 600
    }

    /// RFC 9110 §6.4.1 / RFC 9112 §6.3: `1xx`, `204`, and `304` responses MUST NOT carry a body.
    #[must_use]
    #[inline]
    pub const fn forbids_body(self) -> bool {
        self.is_informational() || self.0 == 204 || self.0 == 304
    }

    #[must_use]
    #[inline]
    pub const fn reason_phrase(self) -> &'static str {
        match self.0 {
            100 => "Continue",
            101 => "Switching Protocols",
            103 => "Early Hints",
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            204 => "No Content",
            205 => "Reset Content",
            206 => "Partial Content",
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            304 => "Not Modified",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            406 => "Not Acceptable",
            408 => "Request Timeout",
            409 => "Conflict",
            410 => "Gone",
            411 => "Length Required",
            412 => "Precondition Failed",
            413 => "Content Too Large",
            414 => "URI Too Long",
            415 => "Unsupported Media Type",
            416 => "Range Not Satisfiable",
            417 => "Expectation Failed",
            421 => "Misdirected Request",
            422 => "Unprocessable Content",
            426 => "Upgrade Required",
            428 => "Precondition Required",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            505 => "HTTP Version Not Supported",
            _ => "Unknown",
        }
    }
}

/// Validation error for HTTP method, header name, or header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderError {
    InvalidMethod,
    InvalidName,
    InvalidValue,
    UppercaseInHttp2,
    ServerManaged,
    Capacity,
}

impl From<CapError> for HeaderError {
    #[inline]
    fn from(_: CapError) -> Self {
        Self::Capacity
    }
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidMethod => "invalid HTTP method token",
            Self::InvalidName => "invalid HTTP header name",
            Self::InvalidValue => "invalid HTTP header value",
            Self::UppercaseInHttp2 => "uppercase header name forbidden in HTTP/2",
            Self::ServerManaged => "header is managed by the HTTP transport",
            Self::Capacity => "header table capacity exceeded",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for HeaderError {}

#[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
const TCHAR_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
                | b'0'..=b'9'
                | b'A'..=b'Z'
                | b'a'..=b'z'
        ) {
            lut[i] = 1;
        }

        i += 1;
    }

    lut
};

#[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
const H2_NAME_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_uppercase() {
            lut[i] = 2;
        } else if TCHAR_LUT[i] != 0 {
            lut[i] = 1;
        }

        i += 1;
    }

    lut
};

#[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
const FIELD_VAL_BAD_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if !(b == b'\t' || (b >= 0x20 && b != 0x7F)) {
            lut[i] = 1;
        }

        i += 1;
    }

    lut
};

/// RFC 9110 §5.6.2 `tchar`: valid token character for HTTP methods & header names.
#[must_use]
#[inline]
#[allow(clippy::indexing_slicing)]
pub const fn is_tchar(b: u8) -> bool {
    TCHAR_LUT[b as usize] != 0
}

/// Valid HTTP/1.x & HTTP/2 header field-value byte (RFC 9110 §5.5: SP, HTAB, VCHAR, obs-text).
/// Strictly forbids NUL (`0x00`), CR (`0x0D`), LF (`0x0A`), and all other CTL bytes.
#[must_use]
#[inline]
#[allow(clippy::indexing_slicing)]
pub const fn is_field_value_byte(b: u8) -> bool {
    FIELD_VAL_BAD_LUT[b as usize] == 0
}

#[inline]
const fn ci_mask_byte(b: u8) -> u8 {
    if b.is_ascii_lowercase() { 0x20 } else { 0x00 }
}

#[allow(clippy::indexing_slicing)]
const fn pack4(pat: &[u8], off: usize) -> (u64, u64) {
    let m = u32::from_le_bytes([
        ci_mask_byte(pat[off]),
        ci_mask_byte(pat[off + 1]),
        ci_mask_byte(pat[off + 2]),
        ci_mask_byte(pat[off + 3]),
    ]) as u64;

    let w = u32::from_le_bytes([pat[off], pat[off + 1], pat[off + 2], pat[off + 3]]) as u64;
    (m, w)
}

#[allow(clippy::indexing_slicing)]
const fn pack8(pat: &[u8], off: usize) -> (u64, u64) {
    let m = u64::from_le_bytes([
        ci_mask_byte(pat[off]),
        ci_mask_byte(pat[off + 1]),
        ci_mask_byte(pat[off + 2]),
        ci_mask_byte(pat[off + 3]),
        ci_mask_byte(pat[off + 4]),
        ci_mask_byte(pat[off + 5]),
        ci_mask_byte(pat[off + 6]),
        ci_mask_byte(pat[off + 7]),
    ]);

    let w = u64::from_le_bytes([
        pat[off],
        pat[off + 1],
        pat[off + 2],
        pat[off + 3],
        pat[off + 4],
        pat[off + 5],
        pat[off + 6],
        pat[off + 7],
    ]);

    (m, w)
}

struct CiPat<const N: usize> {
    m0: u64,
    w0: u64,
    m1: u64,
    w1: u64,
    m2: u64,
    w2: u64,
}

impl<const N: usize> CiPat<N> {
    #[allow(clippy::indexing_slicing)]
    const fn new(pat: &[u8; N]) -> Self {
        if N == 2 {
            let m0 = u16::from_le_bytes([ci_mask_byte(pat[0]), ci_mask_byte(pat[1])]) as u64;
            let w0 = u16::from_le_bytes([pat[0], pat[1]]) as u64;
            Self {
                m0,
                w0,
                m1: 0,
                w1: 0,
                m2: 0,
                w2: 0,
            }
        } else if N >= 4 && N <= 7 {
            let (m0, w0) = pack4(pat, 0);
            let (m1, w1) = pack4(pat, N - 4);
            Self {
                m0,
                w0,
                m1,
                w1,
                m2: 0,
                w2: 0,
            }
        } else if N >= 8 && N <= 16 {
            let (m0, w0) = pack8(pat, 0);
            let (m1, w1) = pack8(pat, N - 8);
            Self {
                m0,
                w0,
                m1,
                w1,
                m2: 0,
                w2: 0,
            }
        } else {
            let (m0, w0) = pack8(pat, 0);
            let (m1, w1) = pack8(pat, 8);
            let (m2, w2) = pack8(pat, N - 8);

            Self {
                m0,
                w0,
                m1,
                w1,
                m2,
                w2,
            }
        }
    }

    #[inline]
    #[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
    const fn matches(&self, raw: &[u8]) -> bool {
        if raw.len() != N {
            return false;
        }

        if N == 2 {
            let g0 = u16::from_le_bytes([raw[0], raw[1]]);
            (g0 | (self.m0 as u16)) == (self.w0 as u16)
        } else if N == 4 {
            let g0 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            (g0 | (self.m0 as u32)) == (self.w0 as u32)
        } else if N >= 5 && N <= 7 {
            let g0 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let g1 = u32::from_le_bytes([raw[N - 4], raw[N - 3], raw[N - 2], raw[N - 1]]);
            ((g0 | (self.m0 as u32)) == (self.w0 as u32))
                && ((g1 | (self.m1 as u32)) == (self.w1 as u32))
        } else if N == 8 {
            let g0 = u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);

            (g0 | self.m0) == self.w0
        } else if N >= 9 && N <= 16 {
            let g0 = u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);

            let g1 = u64::from_le_bytes([
                raw[N - 8],
                raw[N - 7],
                raw[N - 6],
                raw[N - 5],
                raw[N - 4],
                raw[N - 3],
                raw[N - 2],
                raw[N - 1],
            ]);

            ((g0 | self.m0) == self.w0) && ((g1 | self.m1) == self.w1)
        } else {
            let g0 = u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);

            let g1 = u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]);

            let g2 = u64::from_le_bytes([
                raw[N - 8],
                raw[N - 7],
                raw[N - 6],
                raw[N - 5],
                raw[N - 4],
                raw[N - 3],
                raw[N - 2],
                raw[N - 1],
            ]);

            ((g0 | self.m0) == self.w0)
                && ((g1 | self.m1) == self.w1)
                && ((g2 | self.m2) == self.w2)
        }
    }
}

/// Fast enum tag for the most common HTTP headers (`O(1)` comparison without string scans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WellKnownHeader {
    Host,
    ContentLength,
    ContentType,
    TransferEncoding,
    Connection,
    Upgrade,
    Http2Settings,
    Accept,
    AcceptEncoding,
    Cookie,
    SetCookie,
    ETag,
    IfMatch,
    IfNoneMatch,
    IfModifiedSince,
    IfUnmodifiedSince,
    IfRange,
    Range,
    ContentRange,
    CacheControl,
    Date,
    LastModified,
    Location,
    Allow,
    Expect,
    Te,
    Trailer,
    Authorization,
    UserAgent,
    Server,
    Vary,
    RetryAfter,
    Origin,
    KeepAlive,
    ProxyConnection,
    Traceparent,
    Tracestate,
}

impl WellKnownHeader {
    /// Canonical lowercase wire name (valid for both HTTP/1.x and HTTP/2).
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::ContentLength => "content-length",
            Self::ContentType => "content-type",
            Self::TransferEncoding => "transfer-encoding",
            Self::Connection => "connection",
            Self::Upgrade => "upgrade",
            Self::Http2Settings => "http2-settings",
            Self::Accept => "accept",
            Self::AcceptEncoding => "accept-encoding",
            Self::Cookie => "cookie",
            Self::SetCookie => "set-cookie",
            Self::ETag => "etag",
            Self::IfMatch => "if-match",
            Self::IfNoneMatch => "if-none-match",
            Self::IfModifiedSince => "if-modified-since",
            Self::IfUnmodifiedSince => "if-unmodified-since",
            Self::IfRange => "if-range",
            Self::Range => "range",
            Self::ContentRange => "content-range",
            Self::CacheControl => "cache-control",
            Self::Date => "date",
            Self::LastModified => "last-modified",
            Self::Location => "location",
            Self::Allow => "allow",
            Self::Expect => "expect",
            Self::Te => "te",
            Self::Trailer => "trailer",
            Self::Authorization => "authorization",
            Self::UserAgent => "user-agent",
            Self::Server => "server",
            Self::Vary => "vary",
            Self::RetryAfter => "retry-after",
            Self::Origin => "origin",
            Self::KeepAlive => "keep-alive",
            Self::ProxyConnection => "proxy-connection",
            Self::Traceparent => "traceparent",
            Self::Tracestate => "tracestate",
        }
    }

    /// Matches a header name case-insensitively in `O(1)` `(len, first_byte)` SWAR word dispatch.
    #[must_use]
    #[inline]
    pub const fn from_bytes_ignore_case(raw: &[u8]) -> Option<Self> {
        let Some(&first) = raw.first() else {
            return None;
        };

        match (raw.len(), first | 0x20) {
            (2, b't') if const { CiPat::new(b"te") }.matches(raw) => Some(Self::Te),
            (4, b'h') if const { CiPat::new(b"host") }.matches(raw) => Some(Self::Host),
            (4, b'd') if const { CiPat::new(b"date") }.matches(raw) => Some(Self::Date),
            (4, b'e') if const { CiPat::new(b"etag") }.matches(raw) => Some(Self::ETag),
            (4, b'v') if const { CiPat::new(b"vary") }.matches(raw) => Some(Self::Vary),
            (5, b'r') if const { CiPat::new(b"range") }.matches(raw) => Some(Self::Range),
            (5, b'a') if const { CiPat::new(b"allow") }.matches(raw) => Some(Self::Allow),
            (6, b'a') if const { CiPat::new(b"accept") }.matches(raw) => Some(Self::Accept),
            (6, b'c') if const { CiPat::new(b"cookie") }.matches(raw) => Some(Self::Cookie),
            (6, b'e') if const { CiPat::new(b"expect") }.matches(raw) => Some(Self::Expect),
            (6, b's') if const { CiPat::new(b"server") }.matches(raw) => Some(Self::Server),
            (6, b'o') if const { CiPat::new(b"origin") }.matches(raw) => Some(Self::Origin),
            (7, b'u') if const { CiPat::new(b"upgrade") }.matches(raw) => Some(Self::Upgrade),
            (7, b't') if const { CiPat::new(b"trailer") }.matches(raw) => Some(Self::Trailer),
            (8, b'i') => {
                if const { CiPat::new(b"if-match") }.matches(raw) {
                    Some(Self::IfMatch)
                } else if const { CiPat::new(b"if-range") }.matches(raw) {
                    Some(Self::IfRange)
                } else {
                    None
                }
            }
            (8, b'l') if const { CiPat::new(b"location") }.matches(raw) => Some(Self::Location),
            (10, b'c') if const { CiPat::new(b"connection") }.matches(raw) => {
                Some(Self::Connection)
            }
            (10, b's') if const { CiPat::new(b"set-cookie") }.matches(raw) => Some(Self::SetCookie),
            (10, b'u') if const { CiPat::new(b"user-agent") }.matches(raw) => Some(Self::UserAgent),
            (10, b'k') if const { CiPat::new(b"keep-alive") }.matches(raw) => Some(Self::KeepAlive),
            (10, b't') if const { CiPat::new(b"tracestate") }.matches(raw) => {
                Some(Self::Tracestate)
            }
            (11, b'r') if const { CiPat::new(b"retry-after") }.matches(raw) => {
                Some(Self::RetryAfter)
            }
            (11, b't') if const { CiPat::new(b"traceparent") }.matches(raw) => {
                Some(Self::Traceparent)
            }
            (12, b'c') if const { CiPat::new(b"content-type") }.matches(raw) => {
                Some(Self::ContentType)
            }
            (13, b'i') if const { CiPat::new(b"if-none-match") }.matches(raw) => {
                Some(Self::IfNoneMatch)
            }
            (13, b'l') if const { CiPat::new(b"last-modified") }.matches(raw) => {
                Some(Self::LastModified)
            }
            (13, b'a') if const { CiPat::new(b"authorization") }.matches(raw) => {
                Some(Self::Authorization)
            }
            (13, b'c') => {
                if const { CiPat::new(b"cache-control") }.matches(raw) {
                    Some(Self::CacheControl)
                } else if const { CiPat::new(b"content-range") }.matches(raw) {
                    Some(Self::ContentRange)
                } else {
                    None
                }
            }
            (14, b'c') if const { CiPat::new(b"content-length") }.matches(raw) => {
                Some(Self::ContentLength)
            }
            (14, b'h') if const { CiPat::new(b"http2-settings") }.matches(raw) => {
                Some(Self::Http2Settings)
            }
            (15, b'a') if const { CiPat::new(b"accept-encoding") }.matches(raw) => {
                Some(Self::AcceptEncoding)
            }
            (16, b'p') if const { CiPat::new(b"proxy-connection") }.matches(raw) => {
                Some(Self::ProxyConnection)
            }
            (17, b't') if const { CiPat::new(b"transfer-encoding") }.matches(raw) => {
                Some(Self::TransferEncoding)
            }
            (17, b'i') if const { CiPat::new(b"if-modified-since") }.matches(raw) => {
                Some(Self::IfModifiedSince)
            }
            (19, b'i') if const { CiPat::new(b"if-unmodified-since") }.matches(raw) => {
                Some(Self::IfUnmodifiedSince)
            }
            _ => None,
        }
    }

    /// Exact lowercase match against well-known header names (for RFC 9113 HTTP/2 fast path).
    #[must_use]
    #[inline]
    pub const fn from_bytes_exact(raw: &[u8]) -> Option<Self> {
        match raw {
            b"te" => Some(Self::Te),
            b"host" => Some(Self::Host),
            b"date" => Some(Self::Date),
            b"etag" => Some(Self::ETag),
            b"vary" => Some(Self::Vary),
            b"range" => Some(Self::Range),
            b"allow" => Some(Self::Allow),
            b"accept" => Some(Self::Accept),
            b"cookie" => Some(Self::Cookie),
            b"expect" => Some(Self::Expect),
            b"server" => Some(Self::Server),
            b"origin" => Some(Self::Origin),
            b"upgrade" => Some(Self::Upgrade),
            b"trailer" => Some(Self::Trailer),
            b"if-match" => Some(Self::IfMatch),
            b"if-range" => Some(Self::IfRange),
            b"location" => Some(Self::Location),
            b"connection" => Some(Self::Connection),
            b"set-cookie" => Some(Self::SetCookie),
            b"user-agent" => Some(Self::UserAgent),
            b"keep-alive" => Some(Self::KeepAlive),
            b"tracestate" => Some(Self::Tracestate),
            b"retry-after" => Some(Self::RetryAfter),
            b"traceparent" => Some(Self::Traceparent),
            b"content-type" => Some(Self::ContentType),
            b"if-none-match" => Some(Self::IfNoneMatch),
            b"last-modified" => Some(Self::LastModified),
            b"authorization" => Some(Self::Authorization),
            b"cache-control" => Some(Self::CacheControl),
            b"content-range" => Some(Self::ContentRange),
            b"content-length" => Some(Self::ContentLength),
            b"http2-settings" => Some(Self::Http2Settings),
            b"accept-encoding" => Some(Self::AcceptEncoding),
            b"proxy-connection" => Some(Self::ProxyConnection),
            b"transfer-encoding" => Some(Self::TransferEncoding),
            b"if-modified-since" => Some(Self::IfModifiedSince),
            b"if-unmodified-since" => Some(Self::IfUnmodifiedSince),
            _ => None,
        }
    }

    /// Bitmask bit for `O(1)` header-presence tracking during parsing.
    #[must_use]
    #[inline]
    pub(crate) const fn bit(self) -> u64 {
        1u64 << (self as u8)
    }

    /// Returns `true` for framing or hop-by-hop headers owned by the HTTP transport layer.
    #[must_use]
    #[inline]
    pub const fn is_transport_managed(self) -> bool {
        matches!(
            self,
            Self::ContentLength
                | Self::TransferEncoding
                | Self::Connection
                | Self::KeepAlive
                | Self::ProxyConnection
                | Self::Upgrade
                | Self::Te
                | Self::Trailer
        )
    }
}

/// Validated custom HTTP header name (`tchar+`, guaranteed not to collide with [`WellKnownHeader`]).
#[derive(Debug, Clone, Copy)]
pub struct CustomHeaderName<'a>(&'a str);

impl<'a> CustomHeaderName<'a> {
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

/// Validated HTTP header field name (zero-copy; compares ASCII case-insensitively).
#[derive(Debug, Clone, Copy)]
pub enum HeaderName<'a> {
    Known(WellKnownHeader),
    Custom(CustomHeaderName<'a>),
}

impl<'a> HeaderName<'a> {
    /// Parses a validated HTTP/1.x header field name (RFC 9110 `tchar+`).
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub fn parse(raw: &'a [u8]) -> Result<Self, HeaderError> {
        if raw.is_empty() {
            return Err(HeaderError::InvalidName);
        }

        if let Some(known) = WellKnownHeader::from_bytes_ignore_case(raw) {
            return Ok(Self::Known(known));
        }

        let mut ok = 1u8;
        for &b in raw {
            ok &= TCHAR_LUT[usize::from(b)];
        }

        if ok == 0 {
            return Err(HeaderError::InvalidName);
        }

        let s = core::str::from_utf8(raw).map_err(|_| HeaderError::InvalidName)?;
        Ok(Self::Custom(CustomHeaderName(s)))
    }

    /// Parses a validated HTTP/2 regular header name (strictly lowercase `tchar+`, RFC 9113 §8.2.1).
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub fn parse_h2(raw: &'a [u8]) -> Result<Self, HeaderError> {
        if raw.is_empty() {
            return Err(HeaderError::InvalidName);
        }

        // All `WellKnownHeader` names are lowercase valid `tchar+`, so exact match skips the LUT scan.
        if let Some(known) = WellKnownHeader::from_bytes_exact(raw) {
            return Ok(Self::Known(known));
        }

        let mut flags = 0u8;
        let mut ok = 1u8;
        for &b in raw {
            let v = H2_NAME_LUT[usize::from(b)];
            flags |= v;
            ok &= v;
        }

        if (flags & 2) != 0 {
            return Err(HeaderError::UppercaseInHttp2);
        }

        if ok == 0 {
            return Err(HeaderError::InvalidName);
        }

        let s = core::str::from_utf8(raw).map_err(|_| HeaderError::InvalidName)?;
        Ok(Self::Custom(CustomHeaderName(s)))
    }

    #[must_use]
    #[inline]
    pub const fn from_known(k: WellKnownHeader) -> Self {
        Self::Known(k)
    }

    /// Internal constructor for a custom header name already validated by RFC 9110/9113 rules.
    #[must_use]
    #[inline]
    pub(crate) const fn from_validated_custom(s: &'a str) -> Self {
        Self::Custom(CustomHeaderName(s))
    }

    #[must_use]
    #[inline]
    pub const fn as_str(&self) -> &'a str {
        match self {
            Self::Known(k) => k.as_str(),
            Self::Custom(s) => s.as_str(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_known(&self) -> Option<WellKnownHeader> {
        match self {
            Self::Known(k) => Some(*k),
            Self::Custom(_) => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn eq_ignore_case(&self, other: &str) -> bool {
        self.as_str().eq_ignore_ascii_case(other)
    }
}

impl PartialEq for HeaderName<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Known(a), Self::Known(b)) => a == b,
            (Self::Custom(a), Self::Custom(b)) => a.as_str().eq_ignore_ascii_case(b.as_str()),
            _ => false,
        }
    }
}

impl Eq for HeaderName<'_> {}

/// Validated HTTP header field value (forbids `\r`, `\n`, `\0`, and all CTLs except HTAB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderValue<'a>(&'a [u8]);

impl<'a> HeaderValue<'a> {
    /// Validates `raw` against RFC 9110 §5.5 field-value grammar.
    #[inline]
    #[allow(clippy::indexing_slicing)]
    pub fn parse(raw: &'a [u8]) -> Result<Self, HeaderError> {
        let mut bad = 0u8;
        for &b in raw {
            bad |= FIELD_VAL_BAD_LUT[usize::from(b)];
        }

        if bad != 0 {
            return Err(HeaderError::InvalidValue);
        }

        Ok(Self(raw))
    }

    /// Validates an HTTP/2 header field value (RFC 9113 §8.2.1: also forbids leading/trailing SP/HTAB).
    pub fn parse_h2(raw: &'a [u8]) -> Result<Self, HeaderError> {
        if matches!(raw.first(), Some(b' ' | b'\t')) || matches!(raw.last(), Some(b' ' | b'\t')) {
            return Err(HeaderError::InvalidValue);
        }

        Self::parse(raw)
    }

    /// Validates an ASCII/UTF-8 `&str` as a header value.
    pub fn from_str_checked(s: &'a str) -> Result<Self, HeaderError> {
        Self::parse(s.as_bytes())
    }

    /// Internal constructor for bytes already validated against RFC 9110/9113 field-value rules.
    #[must_use]
    #[inline]
    pub(crate) const fn from_validated_bytes(raw: &'a [u8]) -> Self {
        Self(raw)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    #[must_use]
    #[inline]
    pub fn as_str(self) -> Option<&'a str> {
        core::str::from_utf8(self.0).ok()
    }
}

/// A validated `(HeaderName, HeaderValue)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    pub name: HeaderName<'a>,
    pub value: HeaderValue<'a>,
}

impl<'a> Header<'a> {
    #[must_use]
    #[inline]
    pub const fn new(name: HeaderName<'a>, value: HeaderValue<'a>) -> Self {
        Self { name, value }
    }
}

/// Default inline header table capacity (zero-heap, fits in 1.5 KiB on stack).
pub const DEFAULT_MAX_HEADERS: usize = 64;

/// Fixed-capacity validated HTTP header list (`InlineVec`-backed, zero heap).
#[derive(Debug, Clone)]
pub struct Headers<'a, const N: usize = DEFAULT_MAX_HEADERS> {
    items: InlineVec<Header<'a>, N>,
}

impl<const N: usize> Default for Headers<'_, N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, const N: usize> Headers<'a, N> {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            items: InlineVec::new(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.items.clear();
    }

    #[must_use]
    #[inline]
    pub const fn as_slice(&self) -> &[Header<'a>] {
        self.items.as_slice()
    }

    /// Appends a validated header pair.
    #[inline]
    pub fn push(&mut self, name: HeaderName<'a>, value: HeaderValue<'a>) -> Result<(), CapError> {
        self.items
            .try_push(Header { name, value })
            .map(|_| ())
            .map_err(|_| CapError)
    }

    /// Parses and appends a `(name, value)` pair, validating against RFC 9110.
    pub fn append(&mut self, name: &'a str, value: &'a str) -> Result<(), HeaderError> {
        let n = HeaderName::parse(name.as_bytes())?;
        let v = HeaderValue::from_str_checked(value)?;
        self.push(n, v).map_err(HeaderError::from)
    }

    /// Appends a well-known header with a validated value.
    pub fn append_known(
        &mut self,
        name: WellKnownHeader,
        value: &'a str,
    ) -> Result<(), HeaderError> {
        let v = HeaderValue::from_str_checked(value)?;
        self.push(HeaderName::Known(name), v)
            .map_err(HeaderError::from)
    }

    /// Replaces `name` with `value` (removing any duplicate occurrences), or appends if absent.
    pub fn set_known(&mut self, name: WellKnownHeader, value: &'a str) -> Result<(), HeaderError> {
        let v = HeaderValue::from_str_checked(value)?;
        let mut first_idx = None;
        for (i, h) in self.items.as_mut_slice().iter_mut().enumerate() {
            if h.name.as_known() == Some(name) {
                h.value = v;
                first_idx = Some(i);
                break;
            }
        }

        if let Some(idx) = first_idx {
            let has_dup = self
                .items
                .as_slice()
                .get(idx + 1..)
                .is_some_and(|rest| rest.iter().any(|h| h.name.as_known() == Some(name)));
            if has_dup {
                let mut kept_first = false;
                self.items.retain(|h| {
                    if h.name.as_known() == Some(name) {
                        if kept_first {
                            false
                        } else {
                            kept_first = true;
                            true
                        }
                    } else {
                        true
                    }
                });
            }

            return Ok(());
        }

        self.push(HeaderName::Known(name), v)
            .map_err(HeaderError::from)
    }

    /// Returns the first value matching `known` in `O(n)` enum comparisons.
    #[must_use]
    pub fn get_known(&self, known: WellKnownHeader) -> Option<HeaderValue<'a>> {
        for h in self.items.as_slice() {
            if h.name.as_known() == Some(known) {
                return Some(h.value);
            }
        }

        None
    }

    /// Returns the first value matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<HeaderValue<'a>> {
        if let Some(known) = WellKnownHeader::from_bytes_ignore_case(name.as_bytes()) {
            return self.get_known(known);
        }

        for h in self.items.as_slice() {
            if h.name.eq_ignore_case(name) {
                return Some(h.value);
            }
        }

        None
    }

    /// Counts occurrences of `known`.
    #[must_use]
    pub fn count_known(&self, known: WellKnownHeader) -> usize {
        self.items
            .as_slice()
            .iter()
            .filter(|h| h.name.as_known() == Some(known))
            .count()
    }

    /// Iterates over all values matching `known`.
    pub fn iter_known(&self, known: WellKnownHeader) -> impl Iterator<Item = HeaderValue<'a>> + '_ {
        self.items
            .as_slice()
            .iter()
            .filter(move |h| h.name.as_known() == Some(known))
            .map(|h| h.value)
    }

    /// Writes all headers in HTTP/1.x `name: value\r\n` wire format into `out`.
    pub fn write_h1_into(&self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        for h in self.items.as_slice() {
            let _ = out.put_slice(h.name.as_str().as_bytes())?;
            let _ = out.put_slice(b": ")?;
            let _ = out.put_slice(h.value.as_bytes())?;
            let _ = out.put_slice(b"\r\n")?;
        }

        Ok(())
    }
}

/// Configurable security & resource limits enforced across HTTP/1.x and HTTP/2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpLimits {
    /// Maximum HTTP/1.x request-line length (`414 URI Too Long` / `400`).
    pub max_request_line_bytes: usize,

    /// Maximum total header block bytes (`431 Request Header Fields Too Large`).
    pub max_header_bytes: usize,

    /// Maximum header count per message (`431`).
    pub max_headers: usize,

    /// Maximum body size accepted by buffered handlers (`413 Content Too Large`).
    pub max_body_bytes: u64,

    /// Maximum concurrent streams per HTTP/2 connection (`SETTINGS_MAX_CONCURRENT_STREAMS`).
    pub h2_max_concurrent_streams: u32,

    /// Maximum HTTP/2 frame payload size (`16_384..=16_777_215`).
    pub h2_max_frame_size: u32,

    /// Maximum HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`).
    pub h2_header_table_size: u32,

    /// Initial HTTP/2 stream flow-control window (`SETTINGS_INITIAL_WINDOW_SIZE`).
    pub h2_initial_window_size: u32,

    /// Rapid-reset (`RST_STREAM`) budget per connection before `ENHANCE_YOUR_CALM` (CVE-2023-44487).
    pub h2_max_rapid_resets: u32,

    /// Maximum consecutive `CONTINUATION` frames per header block (CVE-2024-27316).
    pub h2_max_continuation_frames: u16,

    /// Maximum consecutive zero-length / control-flood frames before `ENHANCE_YOUR_CALM`.
    pub h2_max_control_flood: u32,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self::STANDARD
    }
}

impl HttpLimits {
    pub const STANDARD: Self = Self {
        max_request_line_bytes: 8 * 1024,
        max_header_bytes: 16 * 1024,
        max_headers: DEFAULT_MAX_HEADERS,
        max_body_bytes: 16 * 1024 * 1024,
        h2_max_concurrent_streams: 128,
        h2_max_frame_size: 16_384,
        h2_header_table_size: 4_096,
        h2_initial_window_size: 65_535,
        h2_max_rapid_resets: 256,
        h2_max_continuation_frames: 8,
        h2_max_control_flood: 1_024,
    };
}
