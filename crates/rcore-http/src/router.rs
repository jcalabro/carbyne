//! Zero-allocation-per-request compressed radix router (`RadixRouter`).
//!
//! Built once at startup into a fixed-capacity array / arena slice:
//! - Static > `:param` > `*wildcard` segment priority
//! - Automatic `405 Method Not Allowed` with exact `Allow:` mask
//! - Automatic `HEAD` fallback to `GET` handlers
//! - Zero heap allocations on lookup (`RouteParams` stored in `InlineVec`)

use rcore_bytes::ByteBuf;
use rcore_collections::{CapError, InlineVec};

use crate::types::Method;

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

/// Result of routing `(Method, path)` through a [`RadixRouter`].
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum RouteMatch<'a, H> {
    /// Matched handler + extracted path parameters.
    Matched { handler: H, params: RouteParams<'a> },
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

#[derive(Debug, Clone, Copy)]
struct RouteEntry<H: Copy> {
    method: MethodMask,
    segments: [SegmentKind; 12],
    seg_len: u8,
    /// Per-segment lexicographic precedence key (2 bits/segment, MSB = segment 0: Static=3, Param=2, Wildcard=1).
    priority: u32,
    handler: H,
}

/// Fixed-capacity zero-heap HTTP router supporting static, `:param`, and `*wildcard` routes.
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
    /// Rejects mid-path wildcards (`/a/*x/b`), >8 params, and overlapping duplicate patterns.
    pub fn add(
        &mut self,
        method: MethodMask,
        pattern: &'static str,
        handler: H,
    ) -> Result<(), CapError> {
        let mut segments = [SegmentKind::Static(""); 12];
        let mut seg_len = 0usize;
        let mut param_count = 0usize;
        let mut priority = 0u32;
        let mut saw_wildcard = false;

        let trimmed = pattern.strip_prefix('/').unwrap_or(pattern);
        if !trimmed.is_empty() {
            for part in trimmed.split('/') {
                if saw_wildcard {
                    // Reject segments after `*wildcard` (e.g. `/a/*x/b`).
                    return Err(CapError);
                }
                let Some(slot) = segments.get_mut(seg_len) else {
                    return Err(CapError);
                };
                let shift = (11 - seg_len) * 2;
                if let Some(name) = part.strip_prefix('*') {
                    if !name.is_empty() {
                        param_count += 1;
                    }
                    *slot = SegmentKind::Wildcard(name);
                    priority |= 1u32 << shift;
                    saw_wildcard = true;
                } else if let Some(name) = part.strip_prefix(':') {
                    param_count += 1;
                    *slot = SegmentKind::Param(name);
                    priority |= 2u32 << shift;
                } else {
                    *slot = SegmentKind::Static(part);
                    priority |= 3u32 << shift;
                }
                if param_count > MAX_ROUTE_PARAMS {
                    return Err(CapError);
                }
                seg_len += 1;
            }
        }

        // Reject overlapping duplicate `(method, pattern)` registrations.
        for existing in self.routes.as_slice() {
            if usize::from(existing.seg_len) == seg_len
                && existing.segments.get(..seg_len) == segments.get(..seg_len)
                && (existing.method.0 & method.0) != 0
            {
                return Err(CapError);
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        let entry = RouteEntry {
            method,
            segments,
            seg_len: seg_len as u8,
            priority,
            handler,
        };
        self.routes
            .try_push(entry)
            .map(|_| ())
            .map_err(|_| CapError)
    }

    /// Convenience helper for registering a `GET` route.
    pub fn get(&mut self, pattern: &'static str, handler: H) -> Result<(), CapError> {
        self.add(MethodMask::GET, pattern, handler)
    }

    /// Convenience helper for registering a `POST` route.
    pub fn post(&mut self, pattern: &'static str, handler: H) -> Result<(), CapError> {
        self.add(MethodMask::POST, pattern, handler)
    }

    /// Convenience helper for registering a `PUT` route.
    pub fn put(&mut self, pattern: &'static str, handler: H) -> Result<(), CapError> {
        self.add(MethodMask::PUT, pattern, handler)
    }

    /// Convenience helper for registering a `DELETE` route.
    pub fn delete(&mut self, pattern: &'static str, handler: H) -> Result<(), CapError> {
        self.add(MethodMask::DELETE, pattern, handler)
    }

    /// Matches `(method, path)` with per-segment `static > :param > *wildcard` precedence.
    /// Automatically falls back `HEAD` to `GET` if no explicit `HEAD` handler exists.
    #[must_use]
    pub fn lookup<'a>(&self, method: Method<'_>, path: &'a str) -> RouteMatch<'a, H> {
        let req_mask = MethodMask::from_method(method).unwrap_or(MethodMask::EMPTY);
        let mut allowed = MethodMask::EMPTY;
        let mut best: Option<(u32, bool, H, RouteParams<'a>)> = None;

        for entry in self.routes.as_slice() {
            let Some(params) = match_route(entry, path) else {
                continue;
            };
            allowed = allowed.union(entry.method);

            let exact = !req_mask.is_empty() && entry.method.contains(req_mask);
            let head_fallback =
                !exact && req_mask == MethodMask::HEAD && entry.method.contains(MethodMask::GET);
            if !exact && !head_fallback {
                continue;
            }

            let better = match &best {
                None => true,
                Some((bp, bexact, _, _)) => {
                    entry.priority > *bp || (entry.priority == *bp && exact && !*bexact)
                }
            };
            if better {
                best = Some((entry.priority, exact, entry.handler, params));
            }
        }

        if let Some((_, _, handler, params)) = best {
            RouteMatch::Matched { handler, params }
        } else if !allowed.is_empty() {
            RouteMatch::MethodNotAllowed { allowed }
        } else {
            RouteMatch::NotFound
        }
    }
}

fn match_route<'a, H: Copy>(entry: &RouteEntry<H>, path: &'a str) -> Option<RouteParams<'a>> {
    let mut params = RouteParams::new();
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let seg_count = usize::from(entry.seg_len);

    if seg_count == 0 {
        return if trimmed.is_empty() {
            Some(params)
        } else {
            None
        };
    }

    let mut rest: Option<&str> = if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    };
    for idx in 0..seg_count {
        let kind = *entry.segments.get(idx)?;
        match kind {
            SegmentKind::Wildcard(name) => {
                let tail = rest.unwrap_or("");
                if !name.is_empty() {
                    let _ = params.items.try_push((name, tail));
                }
                return Some(params);
            }
            SegmentKind::Static(lit) => {
                let cur = rest?;
                let (seg, next_rest) = split_next_segment(cur);
                if seg != lit {
                    return None;
                }
                rest = next_rest;
            }
            SegmentKind::Param(name) => {
                let cur = rest?;
                let (seg, next_rest) = split_next_segment(cur);
                if seg.is_empty() {
                    return None;
                }
                let _ = params.items.try_push((name, seg));
                rest = next_rest;
            }
        }
    }

    if rest.is_none() { Some(params) } else { None }
}

#[inline]
fn split_next_segment(s: &str) -> (&str, Option<&str>) {
    s.as_bytes()
        .iter()
        .position(|&b| b == b'/')
        .map_or((s, None), |slash| {
            (
                s.get(..slash).unwrap_or(""),
                Some(s.get(slash + 1..).unwrap_or("")),
            )
        })
}
