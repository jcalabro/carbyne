//! What spans say about HTTP requests, and the headers that carry a trace from one to the next.

use core::fmt::Write;
use core::mem::MaybeUninit;

use carbyne_bytes::{FixedStr, InlineStr};
use carbyne_collections::CapError;
use carbyne_io::RawIoHandle;
use carbyne_net::{Authority, Uri};
use carbyne_ops::semconv::{HTTP_METHODS, URL_SCHEMES};
use carbyne_ops::{ShardTelemetry, SpanRecord, TraceContext};

use crate::client::ClientRequest;
use crate::pool::{Origin, format_origin_host, strip_ipv6_brackets};
use crate::router::MethodMask;
use crate::server::handle_peer_addr;
use crate::types::{
    DEFAULT_MAX_HEADERS, HeaderName, HeaderValue, Headers, Method, WellKnownHeader,
};

/// Longest `tracestate` that has to be passed on.
const MAX_STATE_BYTES: usize = 512;

/// Backing for a `tracestate` that arrived in several headers.
pub(crate) type StateBuf = [MaybeUninit<u8>; MAX_STATE_BYTES];

pub(crate) const STATE_BUF: StateBuf = [const { MaybeUninit::uninit() }; MAX_STATE_BYTES];

/// Most bytes of a URL that a span can hold.
const MAX_URL_BYTES: usize = 512;

/// Parts of a query that grant access to something. The conventions list these.
const SECRET_KEYS: [&str; 7] = [
    "X-Amz-Signature",
    "X-Amz-Credential",
    "X-Amz-Security-Token",
    "AWSAccessKeyId",
    "Signature",
    "sig",
    "X-Goog-Signature",
];

/// Place in its trace of whoever sent these headers.
pub(crate) fn caller<'h>(
    headers: &Headers<'h, DEFAULT_MAX_HEADERS>,
    joined: &'h mut StateBuf,
) -> TraceContext<'h> {
    let mut parents = headers.iter_known(WellKnownHeader::Traceparent);
    let (Some(parent), None) = (parents.next(), parents.next()) else {
        return TraceContext::NONE;
    };

    let mut states = headers
        .iter_known(WellKnownHeader::Tracestate)
        .filter_map(HeaderValue::as_str);
    let mut state = states.next().unwrap_or("");
    if let Some(second) = states.next() {
        // These are parts of one list.
        let mut list = FixedStr::from_uninit_slice(joined);
        let mut fits = list.try_push_str(state).is_ok();
        for part in core::iter::once(second).chain(states) {
            let whole = list.len();
            fits = fits && list.try_push_str(",").is_ok() && list.try_push_str(part).is_ok();
            if !fits {
                let _ = list.truncate(whole);
                break;
            }
        }

        if !list.is_empty() {
            state = list.into_str();
        }
    }

    TraceContext::parse(parent.as_bytes(), state)
}

/// The place that whatever is called next belongs to.
pub(crate) fn place<'p>(
    tel: Option<ShardTelemetry<'_>>,
    span: Option<&SpanRecord<'_>>,
    parent: TraceContext<'p>,
) -> TraceContext<'p> {
    match (span, tel) {
        (Some(span), _) => span.context(parent),
        (None, Some(tel)) => tel.skip_span(parent),
        (None, None) => parent,
    }
}

/// Room for the headers of a request and those that carry its trace.
pub(crate) type SentHeaders<'h> = Headers<'h, { DEFAULT_MAX_HEADERS + 2 }>;

/// The headers to send with a request made at `trace`. They replace any that `headers` has for
/// that already.
pub(crate) fn sent_headers<'h>(
    headers: Option<&Headers<'h, DEFAULT_MAX_HEADERS>>,
    trace: &TraceContext<'h>,
    traceparent: &'h [u8; 55],
) -> SentHeaders<'h> {
    let mut out = SentHeaders::new();
    let traced = !trace.is_none();
    for h in headers.map_or(&[][..], Headers::as_slice) {
        let is_trace = matches!(
            h.name.as_known(),
            Some(WellKnownHeader::Traceparent | WellKnownHeader::Tracestate)
        );
        if !(traced && is_trace) {
            let _ = out.push(h.name, h.value);
        }
    }

    if traced {
        let value = HeaderValue::from_validated_bytes(traceparent);
        let _ = out.push(HeaderName::Known(WellKnownHeader::Traceparent), value);
        if let Ok(state) = HeaderValue::from_str_checked(trace.tracestate())
            && !trace.tracestate().is_empty()
        {
            let _ = out.push(HeaderName::Known(WellKnownHeader::Tracestate), state);
        }
    }

    out
}

/// Place of a method in [`HTTP_METHODS`].
#[inline]
pub(crate) fn method_index(method: Method<'_>) -> u8 {
    if let Some(mask) = MethodMask::from_method(method) {
        return mask.semconv_index();
    }

    let mut names = HTTP_METHODS.iter();
    let index = names.position(|&name| name == method.as_str());
    index.and_then(|i| u8::try_from(i).ok()).unwrap_or(0)
}

/// A method's value for `http.request.method`, and how the name of a span starts with it.
pub(crate) fn method_names(index: u8) -> (&'static str, &'static str) {
    match HTTP_METHODS.get(usize::from(index)) {
        Some(&name) if index != 0 => (name, name),
        _ => ("_OTHER", "HTTP"),
    }
}

/// A request that has arrived, as far as its span tells about it.
pub(crate) struct Received<'r> {
    pub(crate) parent: TraceContext<'r>,
    pub(crate) authority: Option<&'r str>,
    pub(crate) path: &'r str,
    pub(crate) query: Option<&'r str>,
    pub(crate) headers: &'r Headers<'r, DEFAULT_MAX_HEADERS>,
    pub(crate) peer: RawIoHandle,
}

impl Received<'_> {
    pub(crate) fn describe(&self, span: &SpanRecord<'_>, tls: bool) {
        let host = self.authority.and_then(|a| Authority::parse(a).ok());
        if let Some(host) = host {
            add_server(span, Origin::from_authority(&host, tls));
        }

        if let Some(ip) = add_peer(span, self.peer) {
            span.add("client.address", ip.as_str());
        }

        add_cut(span, "url.path", self.path);
        if let Some(query) = self.query {
            let mut shown = InlineStr::new();
            let _ = put_query(&mut shown, query);
            add_cut(span, "url.query", shown.as_str());
        }

        let agent = self.headers.get_known(WellKnownHeader::UserAgent);
        if let Some(agent) = agent.and_then(HeaderValue::as_str) {
            add_cut(span, "user_agent.original", agent);
        }
    }
}

/// Tells what kind of request a span is for.
pub(crate) fn add_method(span: &SpanRecord<'_>, method: Option<Method<'_>>) {
    let index = method.map_or(0, method_index);
    span.add("http.request.method", method_names(index).0);
    if index == 0
        && let Some(method) = method
    {
        add_cut(span, "http.request.method_original", method.as_str());
    }
}

/// Tells what `req` is about to ask of `origin`, for the first time or once more.
pub(crate) fn describe_sent(
    span: &SpanRecord<'_>,
    req: &ClientRequest<'_>,
    origin: Origin<'_>,
    resends: u32,
) {
    span.name([method_names(method_index(req.method)).1]);
    add_method(span, Some(req.method));
    add_server(span, origin);
    if resends > 0 {
        span.add("http.request.resend_count", resends);
    }

    let mut url = InlineStr::new();
    let _ = put_url(&mut url, req, origin);
    add_cut(span, "url.full", url.as_str());
}

fn add_server(span: &SpanRecord<'_>, origin: Origin<'_>) {
    span.add("server.address", strip_ipv6_brackets(origin.host));
    span.add("server.port", origin.port);
}

/// Tells which address is at the other end of a connection, and returns it.
pub(crate) fn add_peer(span: &SpanRecord<'_>, conn: RawIoHandle) -> Option<InlineStr<48>> {
    let peer = handle_peer_addr(conn)?;
    let mut ip = InlineStr::new();
    write!(ip, "{}", peer.ip()).ok()?;
    span.add("network.peer.address", ip.as_str());
    span.add("network.peer.port", peer.port());
    Some(ip)
}

/// Adds text that a stranger may have chosen. It takes at most half of the room that is left.
fn add_cut(span: &SpanRecord<'_>, key: &str, text: &str) {
    let most = (span.room() / 2).saturating_sub(key.len() + 12);
    let (shown, _) = text.split_at(text.floor_char_boundary(most));
    span.add(key, shown);
}

type Shown = InlineStr<MAX_URL_BYTES>;

/// Appends as much of `text` as fits. Fails if that is not all of it.
fn put(out: &mut Shown, text: &str) -> Result<(), CapError> {
    if out.push_str_truncated(text) == text.len() {
        Ok(())
    } else {
        Err(CapError)
    }
}

/// Writes the URL that `req` asks `origin` for, without its secrets.
fn put_url(out: &mut Shown, req: &ClientRequest<'_>, origin: Origin<'_>) -> Result<(), CapError> {
    if req.method == Method::Connect {
        return put(out, req.target);
    }

    // A proxy is sent the whole URL.
    let absolute = Uri::parse(req.target).ok();
    let absolute = absolute.and_then(|uri| Some((uri.scheme()?, uri.authority()?, uri)));
    let (path, query) = if let Some((scheme, authority, uri)) = absolute {
        put(out, scheme)?;
        put(out, "://")?;
        let host = authority.as_str();
        if let Some((_, host)) = host.rsplit_once('@') {
            put(out, "REDACTED:REDACTED@")?;
            put(out, host)?;
        } else {
            put(out, host)?;
        }

        (uri.path(), uri.query())
    } else {
        put(out, URL_SCHEMES.get(usize::from(origin.tls)).unwrap_or(&""))?;
        put(out, "://")?;
        match (req.host, format_origin_host(origin)) {
            (Some(host), _) => put(out, host)?,
            (None, Ok(host)) => put(out, host.as_str())?,
            (None, Err(_)) => return Err(CapError),
        }

        match req.target.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (req.target, None),
        }
    };
    put(out, path)?;
    if let Some(query) = query {
        put(out, "?")?;
        put_query(out, query)?;
    }

    Ok(())
}

/// Writes a query with its secrets blacked out.
fn put_query(out: &mut Shown, query: &str) -> Result<(), CapError> {
    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            put(out, "&")?;
        }

        match pair.split_once('=') {
            Some((key, _)) if SECRET_KEYS.contains(&key) => {
                put(out, key)?;
                put(out, "=REDACTED")?;
            }
            _ => put(out, pair)?,
        }
    }

    Ok(())
}
