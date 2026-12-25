//! Zero-allocation-per-request HTTP router (`RadixRouter`).
//!
//! Built once at startup into fixed-capacity inline storage sorted by lexicographic precedence:
//! - Per-segment priority: `Static > :param > ExactEnd > *wildcard`
//! - `O(1)` single-slice comparison fast path for static routes
//! - Automatic `405 Method Not Allowed` with exact `Allow:` mask
//! - Automatic `HEAD` fallback to `GET` handlers
//! - Zero heap allocations on lookup (`RouteParams` stored in `InlineVec`)

use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, InlineVec};

use crate::types::{Method, StatusCode};

/// Error returned when registering a route on [`RadixRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteError {
    /// Router reached its compile-time `MAX_ROUTES` capacity.
    Capacity,

    /// An overlapping `(method, pattern)` route is already registered.
    DuplicateRoute,

    /// A `*wildcard` segment appeared before the final segment of the pattern.
    MidPathWildcard,

    /// Pattern exceeded the maximum of 12 path segments.
    TooManySegments,

    /// Pattern exceeded `MAX_ROUTE_PARAMS` (`8`) captures.
    TooManyParams,

    /// Pattern syntax is invalid (must be `"*"` or start with `'/'`, and `:param` names cannot be empty).
    InvalidPattern,
}

impl core::fmt::Display for RouteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::Capacity => "router capacity exceeded",
            Self::DuplicateRoute => "duplicate or structurally overlapping route",
            Self::MidPathWildcard => "wildcard segment must be the final segment",
            Self::TooManySegments => "route pattern exceeds 12 segments",
            Self::TooManyParams => "route pattern exceeds 8 parameter captures",
            Self::InvalidPattern => "invalid route pattern syntax",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for RouteError {}

/// Bitmask of standard HTTP methods for fast `Allow:` header generation & method dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MethodMask(u16);

impl MethodMask {
    pub const EMPTY: Self = Self(0);
    pub const GET: Self = Self(1 << 0);
    pub const HEAD: Self = Self(1 << 1);
    pub const POST: Self = Self(1 << 2);
    pub const PUT: Self = Self(1 << 3);
    pub const DELETE: Self = Self(1 << 4);
    pub const CONNECT: Self = Self(1 << 5);
    pub const OPTIONS: Self = Self(1 << 6);
    pub const TRACE: Self = Self(1 << 7);
    pub const PATCH: Self = Self(1 << 8);

    #[must_use]
    #[inline]
    pub const fn from_method(m: Method<'_>) -> Option<Self> {
        match m {
            Method::Get => Some(Self::GET),
            Method::Head => Some(Self::HEAD),
            Method::Post => Some(Self::POST),
            Method::Put => Some(Self::PUT),
            Method::Delete => Some(Self::DELETE),
            Method::Connect => Some(Self::CONNECT),
            Method::Options => Some(Self::OPTIONS),
            Method::Trace => Some(Self::TRACE),
            Method::Patch => Some(Self::PATCH),
            Method::Extension(_) => None,
        }
    }

    /// Place of a single method in [`carbyne_ops::semconv::HTTP_METHODS`].
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) const fn semconv_index(self) -> u8 {
        self.0.trailing_zeros() as u8 + 1
    }

    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Formats the `Allow:` header value (e.g. `"GET, HEAD, POST"`) into `out`.
    pub fn format_allow(self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        const NAMES: [(MethodMask, &[u8]); 9] = [
            (MethodMask::GET, b"GET"),
            (MethodMask::HEAD, b"HEAD"),
            (MethodMask::POST, b"POST"),
            (MethodMask::PUT, b"PUT"),
            (MethodMask::DELETE, b"DELETE"),
            (MethodMask::PATCH, b"PATCH"),
            (MethodMask::OPTIONS, b"OPTIONS"),
            (MethodMask::CONNECT, b"CONNECT"),
            (MethodMask::TRACE, b"TRACE"),
        ];

        let mut effective = self;
        if effective.contains(Self::GET) {
            effective = effective.union(Self::HEAD);
        }

        let mut first = true;
        for (bit, name) in NAMES {
            if effective.contains(bit) {
                if !first {
                    let _ = out.put_slice(b", ")?;
                }

                let _ = out.put_slice(name)?;
                first = false;
            }
        }

        Ok(())
    }
}

/// Maximum number of `:param` / `*wildcard` captures per route.
pub const MAX_ROUTE_PARAMS: usize = 8;

/// Captured route parameters (`:id`, `*rest`) for a single matched request.
#[derive(Debug, Clone, Default)]
pub struct RouteParams<'a> {
    items: InlineVec<(&'static str, &'a str), MAX_ROUTE_PARAMS>,
}

impl<'a> RouteParams<'a> {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            items: InlineVec::new(),
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.items.clear();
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

    /// Returns the captured value for parameter `name` (without leading `:` or `*`).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a str> {
        for &(k, v) in self.items.as_slice() {
            if k == name {
                return Some(v);
            }
        }

        None
    }
}

/// Compact register-sized routing outcome returned by [`RadixRouter::lookup_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteResult<H> {
    /// Matched handler and the pattern it was registered under. Any captures were written into
    /// the caller's `RouteParams`.
    Matched { handler: H, pattern: &'static str },

    /// Path exists for other HTTP methods (`405 Method Not Allowed` with `Allow:`).
    MethodNotAllowed { allowed: MethodMask },

    /// No route matched (`404 Not Found`).
    NotFound,
}

/// Result of routing `(Method, path)` through [`RadixRouter::lookup`].
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum RouteMatch<'a, H> {
    /// Matched handler, the pattern it was registered under, and extracted path parameters.
    Matched {
        handler: H,
        pattern: &'static str,
        params: RouteParams<'a>,
    },

    /// Path exists for other HTTP methods (`405 Method Not Allowed` with `Allow:`).
    MethodNotAllowed { allowed: MethodMask },

    /// No route matched (`404 Not Found`).
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentKind {
    Static(&'static str),
    Param(&'static str),
    Wildcard(&'static str),
}

impl SegmentKind {
    /// Structural equivalence ignoring capture parameter names (`/:id` == `/:uid`).
    const fn structurally_eq(self, other: Self) -> bool {
        match (self, other) {
            (Self::Static(a), Self::Static(b)) => {
                a.len() == b.len() && bytes_eq(a.as_bytes(), b.as_bytes())
            }
            (Self::Param(_), Self::Param(_)) | (Self::Wildcard(_), Self::Wildcard(_)) => true,
            _ => false,
        }
    }
}

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut i = 0usize;
    while i < a.len() {
        #[allow(clippy::indexing_slicing)]
        if a[i] != b[i] {
            return false;
        }

        i += 1;
    }

    true
}

#[derive(Debug, Clone, Copy)]
struct RouteEntry<H: Copy> {
    method: MethodMask,
    pattern: &'static str,
    /// `pattern` without its leading `/`.
    trimmed_pattern: &'static str,
    is_static: bool,
    is_asterisk: bool,
    segments: [SegmentKind; 12],
    seg_len: u8,

    /// Per-segment lexicographic precedence key (2 bits/segment, MSB = segment 0:
    /// Static=3, Param=2, ExactEnd=1, Wildcard=0).
    priority: u32,

    handler: H,
}

impl<H: Copy> RouteEntry<H> {
    #[inline]
    const fn matched(&self) -> RouteResult<H> {
        RouteResult::Matched {
            handler: self.handler,
            pattern: self.pattern,
        }
    }
}

/// Fixed-capacity zero-heap HTTP router supporting static, `:param`, and `*wildcard` routes.
///
/// Entries are maintained in strictly descending precedence order so exact matches terminate early,
/// and static routes execute a single byte-slice comparison without segment splitting.
#[derive(Debug)]
pub struct RadixRouter<H: Copy, const MAX_ROUTES: usize = 64> {
    routes: InlineVec<RouteEntry<H>, MAX_ROUTES>,
}

impl<H: Copy, const MAX_ROUTES: usize> Default for RadixRouter<H, MAX_ROUTES> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<H: Copy, const MAX_ROUTES: usize> RadixRouter<H, MAX_ROUTES> {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            routes: InlineVec::new(),
        }
    }

    /// Registers `(method, pattern, handler)`.
    ///
    /// Pattern syntax: `/static`, `/users/:id`, `/files/*rest` (max 12 segments, max 8 params).
    /// Rejects mid-path wildcards (`/a/*x/b`), >8 params, and structurally overlapping duplicates.
    pub fn add(
        &mut self,
        method: MethodMask,
        pattern: &'static str,
        handler: H,
    ) -> Result<(), RouteError> {
        let mut segments = [SegmentKind::Static(""); 12];
        let mut seg_len = 0usize;
        let mut param_count = 0usize;
        // Initialize every 2-bit slot to `1` (`ExactEnd`) so exact paths beat `*wildcard` (`0`).
        let mut priority = 0x0055_5555u32;
        let mut saw_wildcard = false;
        let mut is_static = true;

        let is_asterisk = pattern == "*";
        let trimmed = if is_asterisk {
            ""
        } else if let Some(rest) = pattern.strip_prefix('/') {
            rest
        } else {
            return Err(RouteError::InvalidPattern);
        };

        if !is_asterisk && !trimmed.is_empty() {
            for part in trimmed.split('/') {
                if saw_wildcard {
                    return Err(RouteError::MidPathWildcard);
                }

                let Some(slot) = segments.get_mut(seg_len) else {
                    return Err(RouteError::TooManySegments);
                };

                let shift = (11 - seg_len) * 2;
                priority &= !(3u32 << shift);
                if let Some(name) = part.strip_prefix('*') {
                    if !name.is_empty() {
                        param_count += 1;
                    }

                    *slot = SegmentKind::Wildcard(name);
                    saw_wildcard = true;
                    is_static = false;
                } else if let Some(name) = part.strip_prefix(':') {
                    if name.is_empty() {
                        return Err(RouteError::InvalidPattern);
                    }

                    param_count += 1;
                    *slot = SegmentKind::Param(name);
                    priority |= 2u32 << shift;
                    is_static = false;
                } else {
                    if is_dot_segment(part) {
                        return Err(RouteError::InvalidPattern);
                    }

                    *slot = SegmentKind::Static(part);
                    priority |= 3u32 << shift;
                }

                if param_count > MAX_ROUTE_PARAMS {
                    return Err(RouteError::TooManyParams);
                }

                seg_len += 1;
            }
        }

        // Reject structurally overlapping duplicate `(method, pattern)` registrations.
        for existing in self.routes.as_slice() {
            if existing.is_asterisk == is_asterisk
                && usize::from(existing.seg_len) == seg_len
                && (existing.method.0 & method.0) != 0
                && segments_structurally_eq(&existing.segments, &segments, seg_len)
            {
                return Err(RouteError::DuplicateRoute);
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        let entry = RouteEntry {
            method,
            pattern,
            trimmed_pattern: trimmed,
            is_static,
            is_asterisk,
            segments,
            seg_len: seg_len as u8,
            priority,
            handler,
        };

        // Insert in descending `priority` order so lookup exits on the first exact match.
        let insert_pos = self
            .routes
            .as_slice()
            .iter()
            .position(|e| entry.priority > e.priority)
            .unwrap_or(self.routes.len());
        self.routes
            .try_insert(insert_pos, entry)
            .map(|_| ())
            .map_err(|_| RouteError::Capacity)
    }

    /// Convenience helper for registering a `GET` route.
    pub fn get(&mut self, pattern: &'static str, handler: H) -> Result<(), RouteError> {
        self.add(MethodMask::GET, pattern, handler)
    }

    /// Convenience helper for registering a `POST` route.
    pub fn post(&mut self, pattern: &'static str, handler: H) -> Result<(), RouteError> {
        self.add(MethodMask::POST, pattern, handler)
    }

    /// Convenience helper for registering a `PUT` route.
    pub fn put(&mut self, pattern: &'static str, handler: H) -> Result<(), RouteError> {
        self.add(MethodMask::PUT, pattern, handler)
    }

    /// Convenience helper for registering a `DELETE` route.
    pub fn delete(&mut self, pattern: &'static str, handler: H) -> Result<(), RouteError> {
        self.add(MethodMask::DELETE, pattern, handler)
    }

    /// Matches `(method, path)` in descending precedence order, writing any captured parameters
    /// directly into `params` (zero `RouteParams` copy on static matches).
    #[must_use]
    pub fn lookup_into<'a>(
        &self,
        method: Method<'_>,
        path: &'a str,
        params: &mut RouteParams<'a>,
    ) -> RouteResult<H> {
        params.clear();
        let req_mask = MethodMask::from_method(method).unwrap_or(MethodMask::EMPTY);
        let is_asterisk = path == "*";

        let trimmed = if is_asterisk {
            ""
        } else if let Some(rest) = path.strip_prefix('/') {
            rest
        } else {
            return RouteResult::NotFound;
        };

        let mut allowed = MethodMask::EMPTY;
        let mut head_fallback: Option<&RouteEntry<H>> = None;

        for entry in self.routes.as_slice() {
            // Once a HEAD->GET fallback is found, only routes with equal priority can override it.
            if let Some(fallback) = head_fallback
                && entry.priority < fallback.priority
            {
                return fallback.matched();
            }

            if entry.is_asterisk != is_asterisk {
                continue;
            }

            let exact = !req_mask.is_empty() && entry.method.contains(req_mask);
            let is_head_fb = head_fallback.is_none()
                && req_mask == MethodMask::HEAD
                && entry.method.contains(MethodMask::GET);
            let capture_in_first_pass =
                !entry.is_static && head_fallback.is_none() && (exact || is_head_fb);

            let matched = if entry.is_static {
                trimmed == entry.trimmed_pattern
            } else if capture_in_first_pass {
                match_segments(entry, trimmed, Some(params))
            } else {
                match_segments(entry, trimmed, None)
            };

            if !matched {
                continue;
            }

            if exact {
                if !entry.is_static && !capture_in_first_pass {
                    params.clear();
                    let _ = match_segments(entry, trimmed, Some(params));
                }

                return entry.matched();
            }

            if is_head_fb {
                head_fallback = Some(entry);
            } else {
                allowed = allowed.union(entry.method);
            }
        }

        match head_fallback {
            Some(fallback) => fallback.matched(),
            None if allowed.is_empty() => RouteResult::NotFound,
            None => RouteResult::MethodNotAllowed { allowed },
        }
    }

    /// Matches `(method, path)` with per-segment `Static > :param > ExactEnd > *wildcard`
    /// precedence and automatic `HEAD` -> `GET` fallback.
    #[must_use]
    pub fn lookup<'a>(&self, method: Method<'_>, path: &'a str) -> RouteMatch<'a, H> {
        let mut params = RouteParams::new();
        match self.lookup_into(method, path, &mut params) {
            RouteResult::Matched { handler, pattern } => RouteMatch::Matched {
                handler,
                pattern,
                params,
            },
            RouteResult::MethodNotAllowed { allowed } => RouteMatch::MethodNotAllowed { allowed },
            RouteResult::NotFound => RouteMatch::NotFound,
        }
    }

    /// Dispatches `req` through this router, invoking `on_match` on hit or automatically writing
    /// `405 Method Not Allowed` (with `Allow:`) / `404 Not Found` into `res`.
    #[inline]
    pub fn dispatch<F>(
        &self,
        req: &crate::server::Request<'_>,
        res: &mut crate::server::ResponseBuilder<'_>,
        on_match: F,
    ) where
        F: FnOnce(
            H,
            &RouteParams<'_>,
            &crate::server::Request<'_>,
            &mut crate::server::ResponseBuilder<'_>,
        ),
    {
        let mut params = RouteParams::new();
        match self.lookup_into(req.method, req.path, &mut params) {
            RouteResult::Matched { handler, pattern } => {
                res.set_route(pattern);
                on_match(handler, &params, req, res);
            }
            RouteResult::MethodNotAllowed { allowed } => res.method_not_allowed(allowed),
            RouteResult::NotFound => res.text(StatusCode::NOT_FOUND, "not found\n"),
        }
    }
}

fn segments_structurally_eq(a: &[SegmentKind; 12], b: &[SegmentKind; 12], len: usize) -> bool {
    for i in 0..len {
        let (Some(&sa), Some(&sb)) = (a.get(i), b.get(i)) else {
            return false;
        };

        if !sa.structurally_eq(sb) {
            return false;
        }
    }

    true
}

fn match_segments<'a, H: Copy>(
    entry: &RouteEntry<H>,
    trimmed: &'a str,
    mut params: Option<&mut RouteParams<'a>>,
) -> bool {
    let seg_count = usize::from(entry.seg_len);
    if seg_count == 0 {
        return trimmed.is_empty();
    }

    let mut rest: Option<&'a str> = if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    };

    for idx in 0..seg_count {
        let Some(&kind) = entry.segments.get(idx) else {
            return false;
        };

        match kind {
            SegmentKind::Wildcard(name) => {
                if rest.is_some_and(has_unnormalized_dot_segment) {
                    if let Some(p) = params {
                        p.clear();
                    }

                    return false;
                }

                if let Some(p) = params.as_deref_mut()
                    && !name.is_empty()
                {
                    let _ = p.items.try_push((name, rest.unwrap_or("")));
                }

                return true;
            }
            SegmentKind::Static(lit) => {
                let Some(cur) = rest else {
                    if let Some(p) = params {
                        p.clear();
                    }

                    return false;
                };

                let (seg, next_rest) = split_next_segment(cur);
                if seg != lit {
                    if let Some(p) = params {
                        p.clear();
                    }

                    return false;
                }

                rest = next_rest;
            }
            SegmentKind::Param(name) => {
                let Some(cur) = rest else {
                    if let Some(p) = params {
                        p.clear();
                    }

                    return false;
                };

                let (seg, next_rest) = split_next_segment(cur);
                if seg.is_empty() || is_dot_segment(seg) {
                    if let Some(p) = params {
                        p.clear();
                    }

                    return false;
                }

                if let Some(p) = params.as_deref_mut() {
                    let _ = p.items.try_push((name, seg));
                }

                rest = next_rest;
            }
        }
    }

    if rest.is_some() {
        if let Some(p) = params {
            p.clear();
        }

        return false;
    }

    true
}

#[inline]
fn is_dot_segment(seg: &str) -> bool {
    match seg.as_bytes() {
        b"." | b".." => true,
        [b'.' | b'%', ..] if matches!(seg.len(), 3 | 4 | 6) => {
            is_pct_encoded_dot_seg(seg.as_bytes())
        }
        _ => false,
    }
}

#[inline]
fn split_next_segment(s: &str) -> (&str, Option<&str>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    #[allow(clippy::indexing_slicing)]
    while i < bytes.len() {
        if bytes[i] == b'/' {
            return (s.get(..i).unwrap_or(""), Some(s.get(i + 1..).unwrap_or("")));
        }

        i += 1;
    }

    (s, None)
}

/// Rejects unnormalized `.` / `..` segments (including `%2e` / `%2E` encodings) so direct
/// `RadixRouter::lookup` callers cannot traverse out of `:param` or `*wildcard` prefixes.
#[inline]
pub(crate) fn has_unnormalized_dot_segment(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    let mut has_dot_or_pct = false;
    for &b in bytes {
        if b == b'.' || b == b'%' {
            has_dot_or_pct = true;
            break;
        }
    }

    if !has_dot_or_pct {
        return false;
    }

    for seg in trimmed.split('/') {
        if seg == "." || seg == ".." {
            return true;
        }

        let sb = seg.as_bytes();
        if matches!(sb.len(), 3 | 4 | 6) && is_pct_encoded_dot_seg(sb) {
            return true;
        }
    }

    false
}

fn is_pct_encoded_dot_seg(seg: &[u8]) -> bool {
    let mut dots = 0u8;
    let mut i = 0usize;
    while i < seg.len() {
        if seg.get(i) == Some(&b'.') {
            dots += 1;
            i += 1;
        } else if seg
            .get(i..i + 3)
            .is_some_and(|w| w.eq_ignore_ascii_case(b"%2e"))
        {
            dots += 1;
            i += 3;
        } else {
            return false;
        }
    }

    matches!(dots, 1 | 2)
}
