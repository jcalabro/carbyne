//! RFC 9110 HTTP semantics: conditional requests, byte ranges, cookies, media types, cache control, and SSE.
//!
//! Includes `ETag`, `If-Match`/`If-None-Match`/`If-Modified-Since`/`If-Unmodified-Since`/`If-Range`,
//! `Range`/`Content-Range` (206/416), RFC 6265 `Cookie`/`Set-Cookie`, `Accept` q-value negotiation,
//! `Cache-Control`, and Server-Sent Events.

use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, InlineVec};
use carbyne_text::{parse_u64_ascii, trim_ascii_ws};
use carbyne_time::{UnixTimestamp, format_http_date, parse_http_date_with_pivot};

use crate::types::{Headers, Method, StatusCode, WellKnownHeader};

// =============================================================================
// Entity-Tags (RFC 9110 §8.8.3) & Conditional Evaluation (RFC 9110 §13.2.2)
// =============================================================================

/// Parsed HTTP `ETag` (`"opaque"` or `W/"opaque"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ETag<'a> {
    pub weak: bool,
    pub tag: &'a str,
}

impl<'a> ETag<'a> {
    /// Parses a single `ETag` (`"abc"` or `W/"abc"`).
    #[must_use]
    pub fn parse(raw: &'a str) -> Option<Self> {
        let s = raw.trim_matches(|c| c == ' ' || c == '\t');
        let (weak, rest) = s.strip_prefix("W/").map_or((false, s), |r| (true, r));
        let inner = rest.strip_prefix('"')?.strip_suffix('"')?;

        if inner
            .as_bytes()
            .iter()
            .any(|&b| b == b'"' || b < 0x21 || b == 0x7F)
        {
            return None;
        }

        Some(Self { weak, tag: inner })
    }

    /// RFC 9110 §8.8.3.2 strong comparison (both must be strong and identical).
    #[must_use]
    #[inline]
    pub fn strong_eq(self, other: Self) -> bool {
        !self.weak && !other.weak && self.tag == other.tag
    }

    /// RFC 9110 §8.8.3.2 weak comparison (opaque tags identical regardless of weakness).
    #[must_use]
    #[inline]
    pub fn weak_eq(self, other: Self) -> bool {
        self.tag == other.tag
    }
}

/// Formats a strong content-addressed HTTP `ETag` (`"<32-hex-chars>"`) derived from the first
/// 128 bits of `BLAKE3(body)` into `out` (zero heap allocation, dogfoods `carbyne-crypto::blake3`).
pub fn write_blake3_etag<'a>(body: &[u8], out: &'a mut ByteBuf<'_>) -> Result<&'a str, CapError> {
    let digest = carbyne_crypto::blake3(body);
    let start = out.len();
    out.put_u8(b'"')?;

    for &b in &digest[..16] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let hi = HEX.get((b >> 4) as usize).copied().unwrap_or(b'0');
        let lo = HEX.get((b & 0x0F) as usize).copied().unwrap_or(b'0');
        out.put_u8(hi)?;
        out.put_u8(lo)?;
    }

    out.put_u8(b'"')?;
    let written = out.as_bytes().get(start..).unwrap_or(&[]);
    Ok(core::str::from_utf8(written).unwrap_or(""))
}

/// Compares two HTTP authentication tokens (Bearer, API key, CSRF token, HMAC header) in constant
/// time via `carbyne-crypto::subtle::ct_eq` to prevent timing side-channel leaks.
#[must_use]
#[inline]
pub fn constant_time_token_eq(presented: &[u8], expected: &[u8]) -> bool {
    carbyne_crypto::subtle::ct_eq(presented, expected).to_bool()
}

/// Checks if `header_val` (quote-aware comma-separated entity-tags or `*`) matches `current`.
#[must_use]
pub fn etag_list_matches(header_val: &str, current: Option<ETag<'_>>, strong: bool) -> bool {
    let trimmed = header_val.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed == "*" {
        return current.is_some();
    }

    let Some(cur) = current else {
        return false;
    };

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while bytes
            .get(i)
            .is_some_and(|&b| b == b' ' || b == b'\t' || b == b',')
        {
            i += 1;
        }

        if i >= bytes.len() {
            break;
        }

        let start = i;
        let mut in_quotes = false;
        while let Some(&b) = bytes.get(i) {
            if b == b'"' {
                in_quotes = !in_quotes;
                i += 1;
            } else if b == b',' && !in_quotes {
                break;
            } else {
                i += 1;
            }
        }

        let part = trimmed.get(start..i).unwrap_or("");
        if let Some(cand) = ETag::parse(part) {
            let hit = if strong {
                cand.strong_eq(cur)
            } else {
                cand.weak_eq(cur)
            };

            if hit {
                return true;
            }
        }
    }

    false
}

/// Outcome of RFC 9110 §13.2.2 conditional request precondition evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreconditionResult {
    /// All preconditions satisfied — proceed with normal request handling.
    Proceed,

    /// `304 Not Modified` (for `GET`/`HEAD`).
    NotModified,

    /// `412 Precondition Failed`.
    PreconditionFailed,
}

/// Evaluates RFC 9110 §13.2.2 conditional headers in exact specification precedence order:
/// 1. `If-Match` (overrides `If-Unmodified-Since`)
/// 2. `If-Unmodified-Since` (only when `If-Match` is absent)
/// 3. `If-None-Match` (overrides `If-Modified-Since`)
/// 4. `If-Modified-Since` (only on `GET`/`HEAD` when `If-None-Match` is absent)
#[must_use]
pub fn evaluate_preconditions<const N: usize>(
    method: Method<'_>,
    headers: &Headers<'_, N>,
    etag: Option<ETag<'_>>,
    last_modified: Option<UnixTimestamp>,
    now: UnixTimestamp,
) -> PreconditionResult {
    // Step 1: If-Match (strong comparison across all If-Match header lines; fail closed on non-UTF-8)
    let mut saw_if_match = false;
    let mut if_match_ok = false;
    for val in headers.iter_known(WellKnownHeader::IfMatch) {
        saw_if_match = true;
        if let Some(s) = val.as_str()
            && etag_list_matches(s, etag, true)
        {
            if_match_ok = true;
        }
    }

    if saw_if_match {
        if !if_match_ok {
            return PreconditionResult::PreconditionFailed;
        }
    } else if let Some(ius) = headers.get_known(WellKnownHeader::IfUnmodifiedSince) {
        // Step 2: If-Unmodified-Since (only when If-Match is absent)
        if let (Some(lm), Ok(cond_ts)) = (
            last_modified,
            parse_http_date_with_pivot(ius.as_bytes(), now),
        ) && lm.secs() > cond_ts.secs()
        {
            return PreconditionResult::PreconditionFailed;
        }
    }

    // Step 3: If-None-Match (weak comparison across all If-None-Match header lines)
    let mut saw_if_none_match = false;
    let mut if_none_match_hit = false;
    for val in headers.iter_known(WellKnownHeader::IfNoneMatch) {
        saw_if_none_match = true;
        if let Some(s) = val.as_str()
            && etag_list_matches(s, etag, false)
        {
            if_none_match_hit = true;
        }
    }

    if saw_if_none_match {
        if if_none_match_hit {
            return if matches!(method, Method::Get | Method::Head) {
                PreconditionResult::NotModified
            } else {
                PreconditionResult::PreconditionFailed
            };
        }
    } else if matches!(method, Method::Get | Method::Head)
        && let Some(ims) = headers.get_known(WellKnownHeader::IfModifiedSince)
        && let (Some(lm), Ok(cond_ts)) = (
            last_modified,
            parse_http_date_with_pivot(ims.as_bytes(), now),
        )
        && cond_ts.secs() <= now.secs()
        && lm.secs() <= cond_ts.secs()
    {
        // Step 4: If-Modified-Since (only on GET/HEAD when If-None-Match is absent; ignore future dates)
        return PreconditionResult::NotModified;
    }

    PreconditionResult::Proceed
}

/// Evaluates `If-Range` (RFC 9110 §13.1.5): returns `true` if partial `Range` should be honored,
/// `false` if the server should send the full `200 OK` representation instead.
#[must_use]
pub fn evaluate_if_range<const N: usize>(
    headers: &Headers<'_, N>,
    etag: Option<ETag<'_>>,
    last_modified: Option<UnixTimestamp>,
    now: UnixTimestamp,
) -> bool {
    let Some(val) = headers.get_known(WellKnownHeader::IfRange) else {
        return true;
    };

    let Some(s) = val.as_str() else {
        return false;
    };

    let trimmed = s.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.starts_with('"') || trimmed.starts_with("W/") {
        let Some(cand) = ETag::parse(trimmed) else {
            return false;
        };

        etag.is_some_and(|cur| cand.strong_eq(cur))
    } else {
        let Ok(cond_ts) = parse_http_date_with_pivot(trimmed.as_bytes(), now) else {
            return false;
        };

        last_modified.is_some_and(|lm| lm.secs() == cond_ts.secs())
    }
}

// =============================================================================
// Byte Range Requests (RFC 9110 §14, 206 Partial Content / 416 Range Not Satisfiable)
// =============================================================================

/// Resolved inclusive byte range `[start..=end]` within a resource of known total length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    #[must_use]
    #[inline]
    pub const fn len(self) -> u64 {
        self.end - self.start + 1
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// Formats `Content-Range: bytes <start>-<end>/<total>` value into `out`.
    pub fn format_content_range(self, total: u64, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let _ = out.put_slice(b"bytes ")?;
        put_u64(out, self.start)?;
        out.put_u8(b'-')?;
        put_u64(out, self.end)?;
        out.put_u8(b'/')?;
        put_u64(out, total)
    }
}

/// Formats `Content-Range: bytes */<total>` for `416 Range Not Satisfiable`.
pub fn format_unsatisfied_content_range(total: u64, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let _ = out.put_slice(b"bytes */")?;
    put_u64(out, total)
}

/// Outcome of parsing an HTTP `Range: bytes=...` header against `total_len`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RangeOutcome {
    /// Satisfiable byte ranges (`206 Partial Content`).
    Satisfiable(InlineVec<ByteRange, 16>),

    /// Valid syntax but no range overlaps `[0..total_len)` (`416 Range Not Satisfiable`).
    NotSatisfiable,

    /// Unsupported range unit or malformed syntax — ignore `Range` and serve full `200 OK`.
    Ignore,
}

/// Parses an RFC 9110 §14.1.2 `Range: bytes=...` header against a representation of `total_len` bytes.
#[must_use]
pub fn parse_byte_ranges(header_val: &[u8], total_len: u64) -> RangeOutcome {
    let trimmed = trim_ascii_ws(header_val);
    let Some(prefix) = trimmed.get(..6) else {
        return RangeOutcome::Ignore;
    };

    if !prefix.eq_ignore_ascii_case(b"bytes=") {
        return RangeOutcome::Ignore;
    }

    let spec = trimmed.get(6..).unwrap_or(&[]);
    if spec.is_empty() {
        return RangeOutcome::Ignore;
    }

    let mut out: InlineVec<ByteRange, 16> = InlineVec::new();
    let mut any_valid_spec = false;
    let mut total_range_bytes = 0u64;

    for part in spec.split(|&b| b == b',') {
        let p = trim_ascii_ws(part);
        if p.is_empty() {
            continue;
        }

        let Some(dash) = p.iter().position(|&b| b == b'-') else {
            return RangeOutcome::Ignore;
        };

        let left = p.get(..dash).unwrap_or(&[]);
        let right = p.get(dash + 1..).unwrap_or(&[]);
        if left.is_empty() && right.is_empty() {
            return RangeOutcome::Ignore;
        }

        any_valid_spec = true;

        let resolved = if left.is_empty() {
            // Suffix range: `-<suffix_len>`
            let Ok(suffix) = parse_u64_ascii(right) else {
                return RangeOutcome::Ignore;
            };

            if suffix == 0 || total_len == 0 {
                None
            } else {
                let start = total_len.saturating_sub(suffix);
                Some(ByteRange {
                    start,
                    end: total_len - 1,
                })
            }
        } else if right.is_empty() {
            // Open-ended range: `<first>-`
            let Ok(first) = parse_u64_ascii(left) else {
                return RangeOutcome::Ignore;
            };

            if first >= total_len {
                None
            } else {
                Some(ByteRange {
                    start: first,
                    end: total_len - 1,
                })
            }
        } else {
            // Closed range: `<first>-<last>`
            let (Ok(first), Ok(last)) = (parse_u64_ascii(left), parse_u64_ascii(right)) else {
                return RangeOutcome::Ignore;
            };

            if first > last {
                return RangeOutcome::Ignore;
            }

            if first >= total_len {
                None
            } else {
                Some(ByteRange {
                    start: first,
                    end: last.min(total_len - 1),
                })
            }
        };

        if let Some(r) = resolved {
            total_range_bytes = total_range_bytes.saturating_add(r.len());
            // Defend against overlapping range-amplification DoS (RFC 9110 §14.2).
            if total_range_bytes > total_len || out.try_push(r).is_err() {
                return RangeOutcome::Ignore;
            }
        }
    }

    if !any_valid_spec {
        return RangeOutcome::Ignore;
    }

    if out.is_empty() {
        RangeOutcome::NotSatisfiable
    } else {
        RangeOutcome::Satisfiable(out)
    }
}

// =============================================================================
// Cookies (RFC 6265)
// =============================================================================

/// Zero-copy iterator over `name=value` pairs inside a `Cookie` request header.
#[derive(Debug, Clone)]
pub struct CookieIter<'a> {
    rest: &'a str,
}

impl<'a> CookieIter<'a> {
    #[must_use]
    #[inline]
    pub const fn new(header_val: &'a str) -> Self {
        Self { rest: header_val }
    }
}

impl<'a> Iterator for CookieIter<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }

            let (pair, next_rest) = match self.rest.as_bytes().iter().position(|&b| b == b';') {
                Some(idx) => (
                    self.rest.get(..idx).unwrap_or(""),
                    self.rest.get(idx + 1..).unwrap_or(""),
                ),
                None => (self.rest, ""),
            };

            self.rest = next_rest;
            let p = pair.trim_matches(|c| c == ' ' || c == '\t');
            let Some(eq) = p.as_bytes().iter().position(|&b| b == b'=') else {
                continue;
            };

            let name = p
                .get(..eq)
                .unwrap_or("")
                .trim_matches(|c| c == ' ' || c == '\t');
            let mut val = p
                .get(eq + 1..)
                .unwrap_or("")
                .trim_matches(|c| c == ' ' || c == '\t');
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                val = val.get(1..val.len() - 1).unwrap_or("");
            }

            if !name.is_empty() {
                return Some((name, val));
            }
        }
    }
}

/// `SameSite` cookie attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

/// Typed `Set-Cookie` builder (RFC 6265 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetCookie<'a> {
    pub name: &'a str,
    pub value: &'a str,
    pub path: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub max_age: Option<i64>,
    pub expires: Option<UnixTimestamp>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<SameSite>,
}

impl<'a> SetCookie<'a> {
    #[must_use]
    #[inline]
    pub const fn new(name: &'a str, value: &'a str) -> Self {
        Self {
            name,
            value,
            path: None,
            domain: None,
            max_age: None,
            expires: None,
            secure: false,
            http_only: false,
            same_site: None,
        }
    }

    /// Formats the `Set-Cookie` header value into `out`.
    pub fn format_into(self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let saved = out.len();
        if self.format_inner(out).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        Ok(())
    }

    fn format_inner(self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        if self.name.is_empty() || !self.name.bytes().all(crate::types::is_tchar) {
            return Err(CapError);
        }

        if !is_valid_cookie_value(self.value.as_bytes()) {
            return Err(CapError);
        }

        let _ = out.put_slice(self.name.as_bytes())?;
        out.put_u8(b'=')?;
        let _ = out.put_slice(self.value.as_bytes())?;

        if let Some(p) = self.path {
            if !is_valid_cookie_attr(p.as_bytes()) {
                return Err(CapError);
            }

            let _ = out.put_slice(b"; Path=")?;
            let _ = out.put_slice(p.as_bytes())?;
        }

        if let Some(d) = self.domain {
            if !is_valid_cookie_attr(d.as_bytes()) {
                return Err(CapError);
            }

            let _ = out.put_slice(b"; Domain=")?;
            let _ = out.put_slice(d.as_bytes())?;
        }

        if let Some(age) = self.max_age {
            let _ = out.put_slice(b"; Max-Age=")?;
            if age <= 0 {
                out.put_u8(b'0')?;
            } else {
                put_u64(out, age.unsigned_abs())?;
            }
        }

        if let Some(exp) = self.expires {
            let fmt = format_http_date(exp).ok_or(CapError)?;
            let _ = out.put_slice(b"; Expires=")?;
            let _ = out.put_slice(&fmt)?;
        }

        if self.secure {
            let _ = out.put_slice(b"; Secure")?;
        }

        if self.http_only {
            let _ = out.put_slice(b"; HttpOnly")?;
        }

        if let Some(ss) = self.same_site {
            let _ = out.put_slice(b"; SameSite=")?;
            let label: &[u8] = match ss {
                SameSite::Strict => b"Strict",
                SameSite::Lax => b"Lax",
                SameSite::None => b"None",
            };

            let _ = out.put_slice(label)?;
        }

        Ok(())
    }
}

#[inline]
fn is_valid_cookie_value(bytes: &[u8]) -> bool {
    let inner = if bytes.len() >= 2 && bytes.first() == Some(&b'"') && bytes.last() == Some(&b'"') {
        bytes.get(1..bytes.len() - 1).unwrap_or(&[])
    } else {
        bytes
    };

    inner.iter().all(|&b| {
        b == 0x21
            || (0x23..=0x2B).contains(&b)
            || (0x2D..=0x3A).contains(&b)
            || (0x3C..=0x5B).contains(&b)
            || (0x5D..=0x7E).contains(&b)
    })
}

#[inline]
fn is_valid_cookie_attr(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b) && b != b';')
}

// =============================================================================
// MediaType & Accept Content Negotiation (RFC 9110 §8.3, §12.5.1)
// =============================================================================

/// Parsed media type (`type/subtype`, e.g. `application/json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaType<'a> {
    pub ty: &'a str,
    pub subtype: &'a str,
    pub params: &'a str,
}

impl<'a> MediaType<'a> {
    /// Parses `type/subtype[; params]`.
    #[must_use]
    pub fn parse(raw: &'a str) -> Option<Self> {
        let trimmed = raw.trim_matches(|c| c == ' ' || c == '\t');
        let (essence, params) = match find_unquoted_delim(trimmed, b';') {
            Some(semi) => (
                trimmed.get(..semi)?.trim_matches(|c| c == ' ' || c == '\t'),
                trimmed
                    .get(semi + 1..)?
                    .trim_matches(|c| c == ' ' || c == '\t'),
            ),
            None => (trimmed, ""),
        };

        let slash = essence.as_bytes().iter().position(|&b| b == b'/')?;
        let ty = essence
            .get(..slash)?
            .trim_matches(|c| c == ' ' || c == '\t');
        let subtype = essence
            .get(slash + 1..)?
            .trim_matches(|c| c == ' ' || c == '\t');

        if ty.is_empty()
            || subtype.is_empty()
            || !ty.bytes().all(crate::types::is_tchar)
            || !subtype.bytes().all(crate::types::is_tchar)
        {
            return None;
        }

        Some(Self {
            ty,
            subtype,
            params,
        })
    }

    /// Extracts a parameter value (e.g. `boundary` or `charset`) from `params` (quote-aware).
    #[must_use]
    pub fn param(self, name: &str) -> Option<&'a str> {
        let mut rem = self.params;
        while !rem.is_empty() {
            let (part, next) = match find_unquoted_delim(rem, b';') {
                Some(semi) => (rem.get(..semi)?, rem.get(semi + 1..)?),
                None => (rem, ""),
            };

            rem = next;
            let p = part.trim_matches(|c| c == ' ' || c == '\t');
            if let Some(eq) = p.as_bytes().iter().position(|&b| b == b'=') {
                let k = p.get(..eq)?.trim_matches(|c| c == ' ' || c == '\t');
                if !k.is_empty()
                    && k.bytes().all(crate::types::is_tchar)
                    && k.eq_ignore_ascii_case(name)
                {
                    let v = p.get(eq + 1..)?.trim_matches(|c| c == ' ' || c == '\t');
                    if v.starts_with('"') {
                        if v.len() >= 2 && is_valid_quoted_param(v.as_bytes()) {
                            return v.get(1..v.len() - 1);
                        }

                        return None;
                    }

                    if !v.is_empty() && v.bytes().all(crate::types::is_tchar) {
                        return Some(v);
                    }

                    return None;
                }
            }
        }

        None
    }

    fn has_param_key(self, name: &str) -> bool {
        let mut rem = self.params;
        while !rem.is_empty() {
            let (part, next) = find_unquoted_delim(rem, b';').map_or((rem, ""), |semi| {
                (
                    rem.get(..semi).unwrap_or(""),
                    rem.get(semi + 1..).unwrap_or(""),
                )
            });

            rem = next;
            let p = part.trim_matches(|c| c == ' ' || c == '\t');
            if let Some(eq) = p.as_bytes().iter().position(|&b| b == b'=') {
                let k = p
                    .get(..eq)
                    .unwrap_or("")
                    .trim_matches(|c| c == ' ' || c == '\t');
                if k.eq_ignore_ascii_case(name) {
                    return true;
                }
            }
        }

        false
    }
}

fn find_unquoted_delim(s: &str, delim: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_quotes = false;
    let mut i = 0usize;

    while let Some(&b) = bytes.get(i) {
        if in_quotes {
            if b == b'\\' {
                i = i.saturating_add(2);
                continue;
            }

            if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == delim {
            return Some(i);
        }

        i += 1;
    }

    None
}

fn is_valid_quoted_param(bytes: &[u8]) -> bool {
    let Some(inner) = bytes.get(1..bytes.len().saturating_sub(1)) else {
        return false;
    };

    if bytes.first() != Some(&b'"') || bytes.last() != Some(&b'"') {
        return false;
    }

    let mut i = 0usize;
    while let Some(&b) = inner.get(i) {
        if b == b'\\' {
            let Some(&esc) = inner.get(i + 1) else {
                return false;
            };

            if !(esc == b'\t' || (esc >= 0x20 && esc != 0x7F)) {
                return false;
            }

            i += 2;
        } else if b == b'"' || !(b == b'\t' || (b >= 0x20 && b != 0x7F)) {
            return false;
        } else {
            i += 1;
        }
    }

    true
}

/// Selects the highest-priority offered media type matching an `Accept` header (RFC 9110 §12.5.1).
/// Returns `None` if no offered type is acceptable (`406 Not Acceptable`).
#[must_use]
pub fn negotiate_accept<'a>(accept: &str, offered: &[&'a str]) -> Option<&'a str> {
    let mut best: Option<(&'a str, u16, u8)> = None;
    for &offer in offered {
        let Some(om) = MediaType::parse(offer) else {
            continue;
        };

        let mut offer_q = 0u16;
        let mut offer_spec = 0u8;
        let mut matched = false;
        let mut rem = accept;

        while !rem.is_empty() {
            let (range, next) = find_unquoted_delim(rem, b',').map_or((rem, ""), |comma| {
                (
                    rem.get(..comma).unwrap_or(""),
                    rem.get(comma + 1..).unwrap_or(""),
                )
            });

            rem = next;
            let Some(rm) = MediaType::parse(range) else {
                continue;
            };

            let spec = if rm.ty == "*" && rm.subtype == "*" {
                1u8
            } else if rm.ty.eq_ignore_ascii_case(om.ty) && rm.subtype == "*" {
                2u8
            } else if rm.ty.eq_ignore_ascii_case(om.ty)
                && rm.subtype.eq_ignore_ascii_case(om.subtype)
            {
                3u8
            } else {
                continue;
            };

            let q = if rm.has_param_key("q") {
                rm.param("q").map_or(0u16, parse_qvalue)
            } else {
                1000u16
            };

            if !matched || spec > offer_spec || (spec == offer_spec && q > offer_q) {
                offer_spec = spec;
                offer_q = q;
                matched = true;
            }
        }

        if matched && offer_q > 0 {
            let replace = match best {
                None => true,
                Some((_, bq, bs)) => offer_q > bq || (offer_q == bq && offer_spec > bs),
            };

            if replace {
                best = Some((offer, offer_q, offer_spec));
            }
        }
    }

    best.map(|(m, _, _)| m)
}

fn parse_qvalue(s: &str) -> u16 {
    let b = s.as_bytes();
    if b == b"1" || b == b"1." || b == b"1.0" || b == b"1.00" || b == b"1.000" {
        return 1000;
    }

    if b == b"0" || b == b"0." {
        return 0;
    }

    let Some(rest) = b.strip_prefix(b"0.") else {
        return 0;
    };

    if rest.len() > 3 {
        return 0;
    }

    let mut q = 0u16;
    let mut mult = 100u16;
    for &ch in rest {
        let d = ch.wrapping_sub(b'0');
        if d > 9 {
            return 0;
        }

        q += u16::from(d) * mult;
        mult /= 10;
    }

    q
}

// =============================================================================
// Cache-Control (RFC 9111 §5.2)
// =============================================================================

/// Parsed HTTP `Cache-Control` directives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CacheControl {
    pub no_cache: bool,
    pub no_store: bool,
    pub no_transform: bool,
    pub must_revalidate: bool,
    pub public: bool,
    pub private: bool,
    pub immutable: bool,
    pub max_age: Option<u64>,
    pub s_maxage: Option<u64>,
}

impl CacheControl {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let mut cc = Self::default();
        for part in raw.split(',') {
            let p = part.trim_matches(|c| c == ' ' || c == '\t');
            let (k, v) = p
                .as_bytes()
                .iter()
                .position(|&b| b == b'=')
                .map_or((p, None), |eq| {
                    (
                        p.get(..eq)
                            .unwrap_or("")
                            .trim_matches(|c| c == ' ' || c == '\t'),
                        Some(
                            p.get(eq + 1..)
                                .unwrap_or("")
                                .trim_matches(|c| c == ' ' || c == '\t' || c == '"'),
                        ),
                    )
                });

            if k.eq_ignore_ascii_case("no-cache") {
                cc.no_cache = true;
            } else if k.eq_ignore_ascii_case("no-store") {
                cc.no_store = true;
            } else if k.eq_ignore_ascii_case("no-transform") {
                cc.no_transform = true;
            } else if k.eq_ignore_ascii_case("must-revalidate") {
                cc.must_revalidate = true;
            } else if k.eq_ignore_ascii_case("public") {
                cc.public = true;
            } else if k.eq_ignore_ascii_case("private") {
                cc.private = true;
            } else if k.eq_ignore_ascii_case("immutable") {
                cc.immutable = true;
            } else if k.eq_ignore_ascii_case("max-age") {
                cc.max_age = v.and_then(|s| parse_u64_ascii(s.as_bytes()).ok());
            } else if k.eq_ignore_ascii_case("s-maxage") {
                cc.s_maxage = v.and_then(|s| parse_u64_ascii(s.as_bytes()).ok());
            }
        }

        cc
    }
}

// =============================================================================
// Server-Sent Events (SSE — WHATWG HTML §9.2)
// =============================================================================

/// Formats a single Server-Sent Event frame (`event:`, `id:`, `retry:`, `data:` lines + `\n`).
pub struct SseEvent<'a> {
    pub event: Option<&'a str>,
    pub id: Option<&'a str>,
    pub retry_ms: Option<u64>,
    pub data: &'a str,
}

impl core::fmt::Debug for SseEvent<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SseEvent")
            .field("event", &self.event)
            .field("id", &self.id)
            .field("retry_ms", &self.retry_ms)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl SseEvent<'_> {
    /// Writes this SSE frame into `out`, splitting multi-line `data` across `data:` lines.
    pub fn write_into(&self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let saved = out.len();
        if self.write_inner(out).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        Ok(())
    }

    fn write_inner(&self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        if let Some(ev) = self.event {
            if ev.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(CapError);
            }

            let _ = out.put_slice(b"event: ")?;
            let _ = out.put_slice(ev.as_bytes())?;
            out.put_u8(b'\n')?;
        }

        if let Some(id) = self.id {
            if id.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(CapError);
            }

            let _ = out.put_slice(b"id: ")?;
            let _ = out.put_slice(id.as_bytes())?;
            out.put_u8(b'\n')?;
        }

        if let Some(retry) = self.retry_ms {
            let _ = out.put_slice(b"retry: ")?;
            put_u64(out, retry)?;
            out.put_u8(b'\n')?;
        }

        // Split `data` on CRLF, CR, and LF per WHATWG SSE specification to prevent field injection.
        let bytes = self.data.as_bytes();
        let mut start = 0usize;
        let mut i = 0usize;

        while i < bytes.len() {
            let b = bytes.get(i).copied().unwrap_or(0);
            if b == b'\r' || b == b'\n' {
                let _ = out.put_slice(b"data: ")?;
                let _ = out.put_slice(bytes.get(start..i).unwrap_or(&[]))?;
                out.put_u8(b'\n')?;

                if b == b'\r' && bytes.get(i + 1).copied() == Some(b'\n') {
                    i += 2;
                } else {
                    i += 1;
                }

                start = i;
            } else {
                i += 1;
            }
        }

        let _ = out.put_slice(b"data: ")?;
        let _ = out.put_slice(bytes.get(start..).unwrap_or(&[]))?;
        out.put_u8(b'\n')?;
        out.put_u8(b'\n')
    }
}

/// Maps `PreconditionResult` to an HTTP status when short-circuiting a request.
#[must_use]
#[inline]
pub const fn precondition_status(res: PreconditionResult) -> Option<StatusCode> {
    match res {
        PreconditionResult::Proceed => None,
        PreconditionResult::NotModified => Some(StatusCode::NOT_MODIFIED),
        PreconditionResult::PreconditionFailed => Some(StatusCode::PRECONDITION_FAILED),
    }
}

pub(crate) fn put_u64(out: &mut ByteBuf<'_>, mut v: u64) -> Result<(), CapError> {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        if let Some(slot) = digits.get_mut(i) {
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = b'0' + (v % 10) as u8;
            }
        }

        v /= 10;
        if v == 0 {
            break;
        }
    }

    let slice = digits.get(i..).unwrap_or(&[]);
    let _ = out.put_slice(slice)?;
    Ok(())
}
