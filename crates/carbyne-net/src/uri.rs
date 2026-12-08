//! Zero-copy RFC 3986 URI parser, RFC 9112 HTTP request-target classifier,
//! RFC 3986 §5.2.4 path dot-segment normalization, and query-string iteration.

use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;
use carbyne_encoding::percent::{PercentDecodeError, decode_form};

use crate::{Ipv4Addr, Ipv6Addr};

/// Error returned when parsing a URI, authority, or HTTP request-target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UriError {
    Empty,
    InvalidScheme,
    InvalidAuthority,
    InvalidHost,
    InvalidPort,
    InvalidPath,
    InvalidQuery,
    InvalidFragment,
    InvalidPercentEncoding,
    InvalidTargetForm,
}

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "empty URI",
            Self::InvalidScheme => "invalid URI scheme",
            Self::InvalidAuthority => "invalid URI authority",
            Self::InvalidHost => "invalid URI host",
            Self::InvalidPort => "invalid URI port",
            Self::InvalidPath => "invalid URI path",
            Self::InvalidQuery => "invalid URI query",
            Self::InvalidFragment => "invalid URI fragment",
            Self::InvalidPercentEncoding => "invalid percent-encoding in URI",
            Self::InvalidTargetForm => "invalid HTTP request-target form",
        };

        f.pad(msg)
    }
}

impl core::error::Error for UriError {}

/// Parsed URI host component (RFC 3986 §3.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Host<'a> {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    RegName(&'a str),
}

impl Host<'_> {
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        match self {
            Self::RegName(s) => s.is_empty(),
            Self::Ipv4(_) | Self::Ipv6(_) => false,
        }
    }
}

/// Parsed URI authority component (`[userinfo "@"] host [":" port]`, RFC 3986 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Authority<'a> {
    raw: &'a str,
    userinfo: Option<&'a str>,
    host: Host<'a>,
    host_raw: &'a str,
    port: Option<u16>,
}

impl<'a> Authority<'a> {
    /// Parses an HTTP `Host` / `:authority` value: rejects userinfo (`@`) and percent-encoded
    /// characters (`%`) in reg-names to eliminate host-confusion & SSRF differentials.
    #[allow(clippy::indexing_slicing)]
    pub fn parse_http_host(raw: &'a str) -> Result<Self, UriError> {
        let bytes = raw.as_bytes();
        let Some(&first) = bytes.first() else {
            return Err(UriError::InvalidAuthority);
        };

        if first == b'[' {
            let (host, host_raw, port) = parse_host_port(raw)?;
            return Ok(Self {
                raw,
                userinfo: None,
                host,
                host_raw,
                port,
            });
        }

        // Single-pass scan for plain reg-name/IPv4 (forbids `@`, `%`, whitespace, CTLs).
        let mut i = 0usize;
        while i < bytes.len() && (URI_CHAR_FLAGS[usize::from(bytes[i])] & URI_REG_NAME) != 0 {
            i += 1;
        }

        if i == 0 {
            return Err(UriError::InvalidHost);
        }

        let (host_raw, port) = if i == bytes.len() {
            (raw, None)
        } else if bytes[i] == b':' {
            let h = raw.get(..i).ok_or(UriError::InvalidHost)?;
            let tail = raw.get(i..).ok_or(UriError::InvalidPort)?;
            (h, parse_optional_port(tail)?)
        } else {
            return Err(UriError::InvalidHost);
        };

        let host = if first.is_ascii_digit() {
            Ipv4Addr::parse_bytes(host_raw.as_bytes()).map_or(Host::RegName(host_raw), Host::Ipv4)
        } else {
            Host::RegName(host_raw)
        };

        Ok(Self {
            raw,
            userinfo: None,
            host,
            host_raw,
            port,
        })
    }

    /// Parses an RFC 3986 authority (`[userinfo@]host[:port]`).
    ///
    /// Permits an empty `reg-name` per RFC 3986 §3.2.2 (e.g. `file:///etc/hosts`). Callers
    /// parsing HTTP `Host` / `:authority` values should prefer [`Self::parse_http_host`].
    pub fn parse(raw: &'a str) -> Result<Self, UriError> {
        if raw.is_empty() {
            return Ok(Self {
                raw,
                userinfo: None,
                host: Host::RegName(""),
                host_raw: "",
                port: None,
            });
        }

        let bytes = raw.as_bytes();
        let (userinfo, host_port) = if let Some(at) = bytes.iter().position(|&b| b == b'@') {
            let ui = raw.get(..at).ok_or(UriError::InvalidAuthority)?;
            validate_userinfo(ui.as_bytes())?;
            (
                Some(ui),
                raw.get(at + 1..).ok_or(UriError::InvalidAuthority)?,
            )
        } else {
            (None, raw)
        };

        let (host, host_raw, port) = parse_host_port(host_port)?;
        Ok(Self {
            raw,
            userinfo,
            host,
            host_raw,
            port,
        })
    }

    #[must_use]
    #[inline]
    pub const fn as_str(&self) -> &'a str {
        self.raw
    }

    #[must_use]
    #[inline]
    pub const fn userinfo(&self) -> Option<&'a str> {
        self.userinfo
    }

    #[must_use]
    #[inline]
    pub const fn host(&self) -> Host<'a> {
        self.host
    }

    /// Raw host slice (includes brackets for IPv6 literals, e.g. `"[::1]"`).
    #[must_use]
    #[inline]
    pub const fn host_str(&self) -> &'a str {
        self.host_raw
    }

    #[must_use]
    #[inline]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}

/// RFC 9112 §3.2 HTTP request-target form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UriForm {
    /// `/path?query` (most HTTP/1.x & HTTP/2 requests).
    Origin,

    /// `http://example.com/path?query` (proxy requests & general URIs).
    Absolute,

    /// `example.com:443` (`CONNECT`).
    Authority,

    /// `*` (`OPTIONS *`).
    Asterisk,

    /// General RFC 3986 relative reference (not starting with `/`).
    Relative,
}

/// Zero-copy validated RFC 3986 URI reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Uri<'a> {
    raw: &'a str,
    scheme: Option<&'a str>,
    authority: Option<Authority<'a>>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

impl<'a> Uri<'a> {
    /// Parses a general RFC 3986 URI or relative reference without allocation.
    pub fn parse(raw: &'a str) -> Result<Self, UriError> {
        if raw.is_empty() {
            return Err(UriError::Empty);
        }

        // Strip `#fragment` first.
        let (before_frag, fragment) = match raw.as_bytes().iter().position(|&b| b == b'#') {
            Some(pos) => {
                let frag = raw.get(pos + 1..).ok_or(UriError::InvalidFragment)?;
                validate_query_or_frag(frag.as_bytes(), UriError::InvalidFragment)?;
                (raw.get(..pos).ok_or(UriError::InvalidFragment)?, Some(frag))
            }
            None => (raw, None),
        };

        // Strip `?query`.
        let (before_query, query) = match before_frag.as_bytes().iter().position(|&b| b == b'?') {
            Some(pos) => {
                let q = before_frag.get(pos + 1..).ok_or(UriError::InvalidQuery)?;
                validate_query_or_frag(q.as_bytes(), UriError::InvalidQuery)?;
                (
                    before_frag.get(..pos).ok_or(UriError::InvalidQuery)?,
                    Some(q),
                )
            }
            None => (before_frag, None),
        };

        // Detect `scheme ":"` before any `/`.
        let (scheme, after_scheme) = detect_scheme(before_query)?;

        // Detect `"//" authority` followed by path.
        let (authority, path) = if let Some(rest) = after_scheme.strip_prefix("//") {
            let auth_end = rest
                .as_bytes()
                .iter()
                .position(|&b| b == b'/')
                .unwrap_or(rest.len());
            let auth_str = rest.get(..auth_end).ok_or(UriError::InvalidAuthority)?;
            let auth = Authority::parse(auth_str)?;
            let path = rest.get(auth_end..).unwrap_or("");
            validate_path(path.as_bytes())?;
            (Some(auth), path)
        } else {
            validate_path(after_scheme.as_bytes())?;
            (None, after_scheme)
        };

        Ok(Self {
            raw,
            scheme,
            authority,
            path,
            query,
            fragment,
        })
    }

    /// Parses a strict RFC 9112 §3.2 HTTP request-target (`origin-form`, `absolute-form`,
    /// `authority-form`, or `asterisk-form`).
    ///
    /// Rejects `#fragment`, empty targets, and malformed forms.
    #[allow(clippy::indexing_slicing)]
    pub fn parse_http_target(raw: &'a str) -> Result<(Self, UriForm), UriError> {
        let bytes = raw.as_bytes();
        let Some(&first) = bytes.first() else {
            return Err(UriError::Empty);
        };

        // 1. origin-form (99% fast path): starts with `/`, validated in a single pass.
        if first == b'/' {
            let mut i = 1usize;
            while i < bytes.len() {
                let b = bytes[i];
                if (URI_CHAR_FLAGS[usize::from(b)] & URI_PATH) != 0 {
                    i += 1;
                } else if b == b'?' {
                    let path = raw.get(..i).ok_or(UriError::InvalidPath)?;
                    let query = raw.get(i + 1..).ok_or(UriError::InvalidQuery)?;
                    validate_http_query(query.as_bytes())?;

                    return Ok((
                        Self {
                            raw,
                            scheme: None,
                            authority: None,
                            path,
                            query: Some(query),
                            fragment: None,
                        },
                        UriForm::Origin,
                    ));
                } else if b == b'%' {
                    validate_pct_seq(bytes, i)?;
                    i += 3;
                } else if b == b'#' {
                    return Err(UriError::InvalidFragment);
                } else {
                    return Err(UriError::InvalidPath);
                }
            }

            return Ok((
                Self {
                    raw,
                    scheme: None,
                    authority: None,
                    path: raw,
                    query: None,
                    fragment: None,
                },
                UriForm::Origin,
            ));
        }

        if bytes.contains(&b'#') {
            return Err(UriError::InvalidFragment);
        }

        // 2. asterisk-form: `*`
        if raw == "*" {
            return Ok((
                Self {
                    raw,
                    scheme: None,
                    authority: None,
                    path: "*",
                    query: None,
                    fragment: None,
                },
                UriForm::Asterisk,
            ));
        }

        // 3. absolute-form: `scheme "://" ...` (RFC 9110 §4.2.1/§4.2.4 forbids empty host & userinfo)
        if raw.contains("://") {
            let uri = Self::parse(raw)?;
            let Some(auth) = uri.authority else {
                return Err(UriError::InvalidTargetForm);
            };

            if auth.host().is_empty() {
                return Err(UriError::InvalidHost);
            }

            if uri.scheme.is_none() || auth.userinfo().is_some() || auth.host_str().contains('%') {
                return Err(UriError::InvalidTargetForm);
            }

            return Ok((uri, UriForm::Absolute));
        }

        // 4. authority-form (`CONNECT`): `host:port` (no userinfo, no `%`, mandatory port, no `/`, no `?`)
        if !raw.contains('/') && !raw.contains('?') {
            let auth = Authority::parse_http_host(raw)?;
            if auth.port().is_none() {
                return Err(UriError::InvalidTargetForm);
            }

            return Ok((
                Self {
                    raw,
                    scheme: None,
                    authority: Some(auth),
                    path: "",
                    query: None,
                    fragment: None,
                },
                UriForm::Authority,
            ));
        }

        Err(UriError::InvalidTargetForm)
    }

    #[must_use]
    #[inline]
    pub const fn as_str(&self) -> &'a str {
        self.raw
    }

    #[must_use]
    #[inline]
    pub const fn scheme(&self) -> Option<&'a str> {
        self.scheme
    }

    #[must_use]
    #[inline]
    pub const fn authority(&self) -> Option<Authority<'a>> {
        self.authority
    }

    #[must_use]
    #[inline]
    pub const fn path(&self) -> &'a str {
        self.path
    }

    #[must_use]
    #[inline]
    pub const fn query(&self) -> Option<&'a str> {
        self.query
    }

    #[must_use]
    #[inline]
    pub const fn fragment(&self) -> Option<&'a str> {
        self.fragment
    }

    /// Default port for well-known schemes (`http`/`ws` = `80`, `https`/`wss` = `443`).
    #[must_use]
    #[inline]
    pub fn default_port(&self) -> Option<u16> {
        let s = self.scheme?;
        if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("ws") {
            Some(80)
        } else if s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss") {
            Some(443)
        } else {
            None
        }
    }

    /// Explicit authority port if present, otherwise [`Self::default_port`].
    #[must_use]
    #[inline]
    pub fn effective_port(&self) -> Option<u16> {
        self.authority
            .and_then(|a| a.port())
            .or_else(|| self.default_port())
    }

    /// Iterates raw `(key, value)` pairs split by `&` and `=` over this URI's query string.
    #[must_use]
    #[inline]
    pub const fn query_pairs(&self) -> QueryIter<'a> {
        QueryIter {
            rest: match self.query {
                Some(q) => q,
                None => "",
            },
        }
    }

    /// Writes this URI's raw representation into `out`.
    #[inline]
    pub fn format_into(&self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let _ = out.put_slice(self.raw.as_bytes())?;
        Ok(())
    }
}

/// Zero-copy iterator over `key=value` pairs in a URI query string.
#[derive(Debug, Clone)]
pub struct QueryIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for QueryIter<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }

            let (pair, next_rest) = match self.rest.as_bytes().iter().position(|&b| b == b'&') {
                Some(idx) => (
                    self.rest.get(..idx).unwrap_or(""),
                    self.rest.get(idx + 1..).unwrap_or(""),
                ),
                None => (self.rest, ""),
            };

            self.rest = next_rest;
            if pair.is_empty() {
                continue;
            }

            let kv = pair
                .as_bytes()
                .iter()
                .position(|&b| b == b'=')
                .map_or((pair, ""), |eq| {
                    (
                        pair.get(..eq).unwrap_or(""),
                        pair.get(eq + 1..).unwrap_or(""),
                    )
                });

            return Some(kv);
        }
    }
}

/// Decodes a `application/x-www-form-urlencoded` query key or value (`+` -> space, `%XX` -> byte).
#[inline]
pub fn decode_query_component(
    raw: &[u8],
    out: &mut ByteBuf<'_>,
) -> Result<usize, PercentDecodeError> {
    decode_form(raw, out)
}

/// Normalizes a URI path according to RFC 3986 §5.2.4 (`remove_dot_segments`) into `out`.
///
/// Resolves `.` and `..` segments (including percent-encoded `%2e` / `%2E` dot segments per
/// RFC 3986 §6.2.2.2) without ever escaping above the root `/`.
pub fn normalize_path(path: &str, out: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let saved = out.len();
    let mut input = path;

    while !input.is_empty() {
        let leading_slash = input.starts_with('/');
        let seg_start = usize::from(leading_slash);
        let seg_end = input
            .as_bytes()
            .get(seg_start..)
            .and_then(|s| s.iter().position(|&b| b == b'/'))
            .map_or(input.len(), |rel| seg_start + rel);
        let seg_body = input.get(seg_start..seg_end).unwrap_or("");
        let has_next_slash = seg_end < input.len();

        if is_single_dot_seg(seg_body) {
            if leading_slash && !has_next_slash {
                if out.put_slice(b"/").is_err() {
                    out.truncate(saved);
                    return Err(CapError);
                }

                break;
            }

            input = if leading_slash {
                input.get(seg_end..).unwrap_or("")
            } else {
                input
                    .get(seg_end + usize::from(has_next_slash)..)
                    .unwrap_or("")
            };
        } else if is_double_dot_seg(seg_body) {
            if leading_slash {
                pop_last_segment(out, saved);
                if !has_next_slash {
                    if out.put_slice(b"/").is_err() {
                        out.truncate(saved);
                        return Err(CapError);
                    }

                    break;
                }

                input = input.get(seg_end..).unwrap_or("");
            } else {
                input = input
                    .get(seg_end + usize::from(has_next_slash)..)
                    .unwrap_or("");
            }
        } else {
            let full_seg = input.get(..seg_end).unwrap_or("");
            if out.put_slice(full_seg.as_bytes()).is_err() {
                out.truncate(saved);
                return Err(CapError);
            }

            input = input.get(seg_end..).unwrap_or("");
        }
    }

    Ok(out.len() - saved)
}

#[inline]
fn is_single_dot_seg(s: &str) -> bool {
    s == "." || s.eq_ignore_ascii_case("%2e")
}

#[inline]
fn is_double_dot_seg(s: &str) -> bool {
    let b = s.as_bytes();
    let Some(rest) = strip_dot_atom(b) else {
        return false;
    };

    let Some(tail) = strip_dot_atom(rest) else {
        return false;
    };

    tail.is_empty()
}

#[inline]
fn strip_dot_atom(b: &[u8]) -> Option<&[u8]> {
    if let Some(rest) = b.strip_prefix(b".") {
        return Some(rest);
    }

    if b.len() >= 3
        && b.first() == Some(&b'%')
        && b.get(1) == Some(&b'2')
        && matches!(b.get(2), Some(b'e' | b'E'))
    {
        b.get(3..)
    } else {
        None
    }
}

fn pop_last_segment(out: &mut ByteBuf<'_>, floor: usize) {
    let written = out.as_bytes().get(floor..).unwrap_or(&[]);
    match written.iter().rposition(|&b| b == b'/') {
        Some(rel) => out.truncate(floor + rel),
        None => out.truncate(floor),
    }
}

// =============================================================================
// RFC 3986 character-class & component validators
// =============================================================================

fn detect_scheme(s: &str) -> Result<(Option<&str>, &str), UriError> {
    // RFC 3986 §3.1 & §4.2: a relative-path reference's first path segment (`segment-nz-nc`)
    // cannot contain `:`. Therefore, if `:` appears before `/`, `?`, or `#`, the prefix MUST
    // be a syntactically valid `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
    let bytes = s.as_bytes();
    let mut scheme_valid = true;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            if idx == 0 || !scheme_valid {
                return Err(UriError::InvalidScheme);
            }

            let scheme = s.get(..idx).ok_or(UriError::InvalidScheme)?;
            let rest = s.get(idx + 1..).ok_or(UriError::InvalidScheme)?;
            return Ok((Some(scheme), rest));
        }

        if b == b'/' || b == b'?' || b == b'#' {
            return Ok((None, s));
        }

        let char_ok = if idx == 0 {
            b.is_ascii_alphabetic()
        } else {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
        };

        if !char_ok {
            scheme_valid = false;
        }
    }

    Ok((None, s))
}

fn parse_host_port(raw: &str) -> Result<(Host<'_>, &'_ str, Option<u16>), UriError> {
    if raw.is_empty() {
        return Err(UriError::InvalidHost);
    }

    // Bracketed IPv6 literal: `[...]` optionally followed by `:port`
    if raw.starts_with('[') {
        let close = raw
            .as_bytes()
            .iter()
            .position(|&b| b == b']')
            .ok_or(UriError::InvalidHost)?;
        let inner = raw.get(1..close).ok_or(UriError::InvalidHost)?;
        let ipv6 = Ipv6Addr::parse_bytes(inner.as_bytes()).map_err(|_| UriError::InvalidHost)?;
        let host_raw = raw.get(..=close).ok_or(UriError::InvalidHost)?;
        let tail = raw.get(close + 1..).unwrap_or("");
        let port = parse_optional_port(tail)?;
        return Ok((Host::Ipv6(ipv6), host_raw, port));
    }

    // Split optional `:port` (at most one `:` allowed in host:port).
    // Note: stray `[` / `]` are rejected by `validate_reg_name` / `parse_optional_port`.
    let (host_str, port) = match raw.as_bytes().iter().position(|&b| b == b':') {
        Some(colon) => {
            let h = raw.get(..colon).ok_or(UriError::InvalidHost)?;
            let tail = raw.get(colon..).ok_or(UriError::InvalidPort)?;
            (h, parse_optional_port(tail)?)
        }
        None => (raw, None),
    };

    if host_str.is_empty() {
        return Err(UriError::InvalidHost);
    }

    validate_reg_name(host_str.as_bytes())?;
    let host = if host_str.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        Ipv4Addr::parse_bytes(host_str.as_bytes()).map_or(Host::RegName(host_str), Host::Ipv4)
    } else {
        Host::RegName(host_str)
    };

    Ok((host, host_str, port))
}

fn parse_optional_port(tail: &str) -> Result<Option<u16>, UriError> {
    if tail.is_empty() {
        return Ok(None);
    }

    let Some(digits) = tail.strip_prefix(':') else {
        return Err(UriError::InvalidPort);
    };

    if digits.is_empty() {
        // RFC 3986 §3.2.3 allows empty port (`host:`), equivalent to omitted port.
        return Ok(None);
    }

    let mut val = 0u32;
    for &b in digits.as_bytes() {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return Err(UriError::InvalidPort);
        }

        val = val * 10 + u32::from(d);
        if val > u32::from(u16::MAX) {
            return Err(UriError::InvalidPort);
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    Ok(Some(val as u16))
}

const URI_REG_NAME: u8 = 1 << 0; // unreserved | sub-delims
const URI_USERINFO: u8 = 1 << 1; // unreserved | sub-delims | ':'
const URI_PATH: u8 = 1 << 2; // pchar (non-pct) | '/'
const URI_QUERY: u8 = 1 << 3; // pchar (non-pct) | '/' | '?'

/// Single 256-byte RFC 3986 character-class bitmask table (L1-resident, 1 load per byte).
#[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
const URI_CHAR_FLAGS: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        let sub_delim = matches!(
            b,
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
        );

        let mut f = 0u8;
        if unreserved || sub_delim {
            f |= URI_REG_NAME | URI_USERINFO | URI_PATH | URI_QUERY;
        }

        if b == b':' {
            f |= URI_USERINFO | URI_PATH | URI_QUERY;
        }

        if b == b'@' || b == b'/' {
            f |= URI_PATH | URI_QUERY;
        }

        if b == b'?' {
            f |= URI_QUERY;
        }

        lut[i] = f;
        i += 1;
    }

    lut
};

#[inline]
fn validate_pct_seq(bytes: &[u8], i: usize) -> Result<(), UriError> {
    let Some(&h1) = bytes.get(i + 1) else {
        return Err(UriError::InvalidPercentEncoding);
    };

    let Some(&h2) = bytes.get(i + 2) else {
        return Err(UriError::InvalidPercentEncoding);
    };

    if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
        return Err(UriError::InvalidPercentEncoding);
    }

    Ok(())
}

#[inline]
#[allow(clippy::indexing_slicing)]
fn validate_class_with_pct(bytes: &[u8], mask: u8, err: UriError) -> Result<(), UriError> {
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if (URI_CHAR_FLAGS[usize::from(b)] & mask) != 0 {
            i += 1;
        } else if b == b'%' {
            validate_pct_seq(bytes, i)?;
            i += 3;
        } else {
            return Err(err);
        }
    }

    Ok(())
}

#[inline]
fn validate_userinfo(bytes: &[u8]) -> Result<(), UriError> {
    validate_class_with_pct(bytes, URI_USERINFO, UriError::InvalidAuthority)
}

#[inline]
fn validate_reg_name(bytes: &[u8]) -> Result<(), UriError> {
    validate_class_with_pct(bytes, URI_REG_NAME, UriError::InvalidHost)
}

#[inline]
fn validate_path(bytes: &[u8]) -> Result<(), UriError> {
    validate_class_with_pct(bytes, URI_PATH, UriError::InvalidPath)
}

#[inline]
fn validate_query_or_frag(bytes: &[u8], err: UriError) -> Result<(), UriError> {
    validate_class_with_pct(bytes, URI_QUERY, err)
}

#[inline]
#[allow(clippy::indexing_slicing)]
fn validate_http_query(bytes: &[u8]) -> Result<(), UriError> {
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (URI_CHAR_FLAGS[usize::from(b)] & URI_QUERY) != 0 {
            i += 1;
        } else if b == b'%' {
            validate_pct_seq(bytes, i)?;
            i += 3;
        } else if b == b'#' {
            return Err(UriError::InvalidFragment);
        } else {
            return Err(UriError::InvalidQuery);
        }
    }

    Ok(())
}
