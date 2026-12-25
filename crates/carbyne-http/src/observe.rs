//! What observed HTTP servers and clients report about their requests.

use core::cell::{Cell, OnceCell};

use carbyne_io::TcpConn;
use carbyne_net::Authority;
use carbyne_ops::semconv::{
    ErrorType, HTTP_CLIENT_OPEN_CONNECTIONS, HTTP_CLIENT_REQUEST_DURATION,
    HTTP_SERVER_ACTIVE_REQUESTS, HTTP_SERVER_CONNECTIONS, HTTP_SERVER_REFUSED_CONNECTIONS,
    HTTP_SERVER_REQUEST_DURATION, HTTP_VERSIONS, URL_SCHEMES, WEBSOCKET_CLOSED_CONNECTIONS,
    WEBSOCKET_CONNECTIONS, WEBSOCKET_IO, WEBSOCKET_MESSAGE_COUNT,
};
use carbyne_ops::{Counter, Gauge, ShardTelemetry, SpanKind, SpanRecord, TraceContext};
use carbyne_runtime::ShardCtx;
use carbyne_time::Instant;

use crate::client::{ClientError, ClientRequest};
use crate::pool::{Origin, strip_ipv6_brackets};
use crate::trace::{
    Received, add_method, add_peer, describe_sent, method_index, method_names, place,
};
use crate::types::{Method, StatusCode, Version};
use crate::ws::{WsError, WsOpcode, WsRole};

/// One request, from its first byte until its response is sent. It counts as active from
/// [`ServerObserver::begin`] until it ends, or is dropped because its connection was cancelled.
///
/// Every connection's task holds one, so labels are kept as small numbers.
pub(crate) struct Exchange<'a> {
    started: Instant,
    active: Option<Gauge<'a>>,
    span: Option<SpanRecord<'a>>,
    route: Cell<u32>,
    /// Zero until there is a response.
    status: Cell<u16>,
    method: u8,
    version: u8,
    tls: bool,
    failed: bool,
}

impl<'a> Exchange<'a> {
    #[inline]
    pub(crate) const fn new(started: Instant) -> Self {
        Self {
            started,
            active: None,
            span: None,
            route: Cell::new(0),
            status: Cell::new(0),
            method: 0,
            version: 0,
            tls: false,
            failed: false,
        }
    }

    /// Whether the request is observed and still has to be reported.
    #[inline]
    pub(crate) const fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// The request's span, if it is recorded.
    #[inline]
    pub(crate) const fn span(&self) -> Option<&SpanRecord<'a>> {
        self.span.as_ref()
    }

    /// The client will not get the whole response.
    #[inline]
    pub(crate) const fn fail(&mut self) {
        self.failed = true;
    }

    /// Hands the request over, leaving nothing to report here.
    #[inline]
    pub(crate) const fn take(&mut self) -> Self {
        core::mem::replace(self, Self::new(self.started))
    }
}

impl Drop for Exchange<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            active.dec();
        }
    }
}

/// Place of a version in [`carbyne_ops::semconv::HTTP_VERSIONS`].
#[inline]
const fn version_index(version: Version) -> u8 {
    version as u8 + 1
}

/// Adds the version whose place in [`HTTP_VERSIONS`] this is, if it is known.
fn add_version(span: &SpanRecord<'_>, index: u8) {
    if let Some(&version) = HTTP_VERSIONS.get(usize::from(index))
        && !version.is_empty()
    {
        span.add("network.protocol.version", version);
    }
}

struct Cells<'a> {
    tel: ShardTelemetry<'a>,
    connections: Gauge<'a>,
    refused: Counter<'a>,
}

/// Reports a server's requests and connections once a shard's metrics are set.
#[derive(Default)]
pub(crate) struct ServerObserver<'a>(OnceCell<Cells<'a>>);

impl<'a> ServerObserver<'a> {
    pub(crate) fn set(&self, tel: ShardTelemetry<'a>) {
        let _ = self.0.set(Cells {
            tel,
            connections: tel.gauge(HTTP_SERVER_CONNECTIONS, []),
            refused: tel.counter(HTTP_SERVER_REFUSED_CONNECTIONS, []),
        });
    }

    #[inline]
    pub(crate) fn is_set(&self) -> bool {
        self.0.get().is_some()
    }

    #[inline]
    pub(crate) fn telemetry(&self) -> Option<ShardTelemetry<'a>> {
        self.0.get().map(|cells| cells.tel)
    }

    #[inline]
    pub(crate) fn connection_opened(&self) {
        if let Some(cells) = self.0.get() {
            cells.connections.inc();
        }
    }

    #[inline]
    pub(crate) fn connection_closed(&self) {
        if let Some(cells) = self.0.get() {
            cells.connections.dec();
        }
    }

    pub(crate) fn connection_refused(&self) {
        if let Some(cells) = self.0.get() {
            cells.refused.inc();
        }
    }

    /// Whether requests can get a span.
    #[inline]
    pub(crate) fn traces(&self) -> bool {
        self.telemetry().is_some_and(ShardTelemetry::traces)
    }

    /// The request's head has arrived. `method` and `received` are `None` if it could not be
    /// parsed. Returns the request's place in its trace.
    #[inline]
    pub(crate) fn begin<'r>(
        &self,
        ex: &mut Exchange<'a>,
        method: Option<Method<'_>>,
        version: Version,
        tls: bool,
        received: Option<&Received<'r>>,
    ) -> TraceContext<'r> {
        let parent = received.map_or(TraceContext::NONE, |r| r.parent);
        if let Some(cells) = self.0.get() {
            ex.method = method.map_or(0, method_index);
            ex.version = version_index(version);
            ex.tls = tls;
            let labels = [u64::from(ex.method), u64::from(tls)];
            let active = cells.tel.gauge(HTTP_SERVER_ACTIVE_REQUESTS, labels);
            active.inc();
            ex.active = Some(active);

            let (context, span) = cells.tel.start_span(SpanKind::Server, parent, ex.started);
            if let Some(span) = &span {
                span.mark_builtin();
                add_method(span, method);
                span.add(
                    "url.scheme",
                    *URL_SCHEMES.get(usize::from(tls)).unwrap_or(&""),
                );
                add_version(span, ex.version);
                if let Some(received) = received {
                    received.describe(span, tls);
                }
            }

            ex.span = span;
            return context;
        }

        parent
    }

    /// The place that [`Self::begin`] returned for a request under `parent`.
    #[inline]
    pub(crate) fn place<'r>(
        &self,
        ex: &Exchange<'a>,
        parent: TraceContext<'r>,
    ) -> TraceContext<'r> {
        place(self.telemetry(), ex.span(), parent)
    }

    /// The request has a response. `route` is empty if no route served it.
    #[inline]
    pub(crate) fn respond(&self, ex: &Exchange<'a>, status: StatusCode, route: &str) {
        if ex.active.is_some()
            && let Some(cells) = self.0.get()
        {
            let first = ex.status.replace(status.as_u16()) == 0;
            // The largest number is no route, so its sample goes to the overflow series.
            let number = u32::try_from(cells.tel.text(route)).unwrap_or(u32::MAX);
            ex.route.set(number);
            if let Some(span) = ex.span()
                && first
            {
                let (_, method) = method_names(ex.method);
                if route.is_empty() {
                    span.name([method]);
                } else {
                    span.name([method, " ", route]);
                    span.add("http.route", route);
                }

                span.add("http.response.status_code", status.as_u16());
            }
        }
    }

    /// Records the request, unless that has happened or it is not observed. `sent` is false if
    /// the connection was lost before the response was out.
    #[inline]
    pub(crate) fn end(&self, ex: &mut Exchange<'a>, now: Instant, sent: bool) {
        if let Some(active) = ex.active.take()
            && let Some(cells) = self.0.get()
        {
            active.dec();
            let status = ex.status.get();
            let aborted = ex.failed || !sent;
            let error = match status {
                _ if aborted => ErrorType::Aborted as u64,
                500.. => u64::from(status),
                _ => 0,
            };
            if let Some(span) = ex.span.take() {
                if status == 0 {
                    span.name([method_names(ex.method).1]);
                }

                if aborted {
                    span.fail(ErrorType::Aborted.as_str());
                } else if status >= 500 {
                    fail_with_status(&span, status);
                }

                span.end(now);
            }

            let labels = [
                u64::from(ex.method),
                u64::from(ex.tls),
                u64::from(ex.version),
                u64::from(status),
                u64::from(ex.route.get()),
                error,
            ];
            cells
                .tel
                .histogram(HTTP_SERVER_REQUEST_DURATION, labels)
                .record(now.saturating_duration_since(ex.started));
        }
    }
}

/// Marks a span as failed because of the response's status code.
fn fail_with_status(span: &SpanRecord<'_>, status: u16) {
    if let Some(status) = StatusCode::from_u16(status) {
        span.fail(core::str::from_utf8(&status.to_ascii_bytes()).unwrap_or(""));
    }
}

/// Requests sent together to one server, `N` at most. Each is reported once, when it ends;
/// whatever is still open when this is dropped was cancelled.
pub(crate) struct Attempts<'t, 'rt, const N: usize> {
    ctx: ShardCtx<'rt>,
    tel: Option<&'t ShardTelemetry<'t>>,
    reqs: &'t [ClientRequest<'t>],
    started: Instant,
    /// Host name as the value of a text label.
    host: u32,
    port: u16,
    /// One bit per request that has not ended.
    open: u16,
    spans: [Option<SpanRecord<'t>>; N],
}

impl<'t, 'rt, const N: usize> Attempts<'t, 'rt, N> {
    /// `resends` counts how often the same requests were sent before.
    #[inline(never)]
    pub(crate) fn start(
        ctx: ShardCtx<'rt>,
        tel: Option<&'t ShardTelemetry<'t>>,
        origin: Origin<'_>,
        reqs: &'t [ClientRequest<'t>],
        resends: u32,
    ) -> Self {
        const { assert!(N <= u16::BITS as usize) };
        let host = tel.map_or(0, |tel| tel.text(strip_ipv6_brackets(origin.host)));
        let count = u32::try_from(reqs.len()).unwrap_or(u32::MAX);
        let open = !u16::MAX.unbounded_shl(count);
        let started = ctx.now();
        let mut spans = [const { None }; N];
        if let Some(tel) = tel.filter(|tel| tel.traces()) {
            for (slot, req) in spans.iter_mut().zip(reqs) {
                let parent = req.parent.copied().unwrap_or_default();
                let (_, span) = tel.start_span(SpanKind::Client, parent, started);
                if let Some(span) = &span {
                    span.mark_builtin();
                    describe_sent(span, req, origin, resends);
                }

                *slot = span;
            }
        }

        Self {
            ctx,
            tel,
            reqs,
            started,
            host: u32::try_from(host).unwrap_or(u32::MAX),
            port: origin.port,
            open: if tel.is_some() { open } else { 0 },
            spans,
        }
    }

    /// The other requests are not sent yet, so there is nothing to report about them.
    pub(crate) fn keep_first(&mut self) {
        self.open &= 1;
        for span in self.spans.iter_mut().skip(1) {
            *span = None;
        }
    }

    /// The span of request `index`, if it is recorded.
    pub(crate) fn span(&self, index: usize) -> Option<&SpanRecord<'t>> {
        self.spans.get(index)?.as_ref()
    }

    /// The place in a trace to tell the server about in request `index`.
    #[inline(never)]
    pub(crate) fn place(&self, index: usize) -> TraceContext<'t> {
        let parent = self.reqs.get(index).and_then(|req| req.parent);
        place(
            self.tel.copied(),
            self.span(index),
            parent.copied().unwrap_or_default(),
        )
    }

    /// The requests go out on `conn`.
    pub(crate) fn connected(&self, conn: Option<&TcpConn>) {
        if let Some(conn) = conn {
            for span in self.spans.iter().flatten() {
                let _ = add_peer(span, conn.raw_handle());
            }
        }
    }

    /// Request `index` has its whole response.
    #[inline]
    pub(crate) fn finish(&mut self, index: usize, version: Version, status: StatusCode) {
        self.record(index, version_index(version), Ok(status.as_u16()));
    }

    /// Every request that has not ended failed with `err`.
    pub(crate) fn fail(&mut self, err: ClientError) {
        self.fail_open(err.error_type());
    }

    fn fail_open(&mut self, error: ErrorType) {
        while self.open != 0 {
            self.record(self.open.trailing_zeros() as usize, 0, Err(error));
        }
    }

    #[inline(never)]
    fn record(&mut self, index: usize, version: u8, outcome: Result<u16, ErrorType>) {
        self.open &= !u32::try_from(index).map_or(0, |i| 1u16.unbounded_shl(i));
        if let Some(req) = self.reqs.get(index)
            && let Some(tel) = self.tel
        {
            let now = self.ctx.now();
            let (status, error) = match outcome {
                Ok(status) if status >= 400 => (status, u64::from(status)),
                Ok(status) => (status, 0),
                Err(error) => (0, error as u64),
            };
            let labels = [
                u64::from(method_index(req.method)),
                u64::from(self.host),
                u64::from(self.port),
                u64::from(version),
                u64::from(status),
                error,
            ];
            tel.histogram(HTTP_CLIENT_REQUEST_DURATION, labels)
                .record(now.saturating_duration_since(self.started));

            if let Some(span) = self.spans.get_mut(index).and_then(Option::take) {
                add_version(&span, version);
                match outcome {
                    Ok(status) => {
                        span.add("http.response.status_code", status);
                        if status >= 400 {
                            fail_with_status(&span, status);
                        }
                    }
                    // The caller gave up on it, which the conventions do not call an error.
                    Err(ErrorType::Aborted) => {}
                    Err(error) => span.fail(error.as_str()),
                }

                span.end(now);
            }
        }
    }
}

impl<const N: usize> Drop for Attempts<'_, '_, N> {
    #[inline]
    fn drop(&mut self) {
        self.fail_open(ErrorType::Aborted);
    }
}

/// The server a request names in its own `host`, for connections that no pool opened.
pub(crate) fn origin_of<'a>(req: &ClientRequest<'a>, tls: bool) -> Origin<'a> {
    let authority = req.host.and_then(|host| Authority::parse(host).ok());
    authority.map_or(
        Origin {
            host: "",
            port: 0,
            tls,
        },
        |a| Origin::from_authority(&a, tls),
    )
}

/// An open connection of an observed pool, counted as active or idle until this is dropped.
pub(crate) struct OpenConnection<'a> {
    active: Gauge<'a>,
    idle: Gauge<'a>,
    is_idle: bool,
}

impl<'a> OpenConnection<'a> {
    pub(crate) fn active(tel: ShardTelemetry<'a>, origin: Origin<'_>) -> Self {
        let host = tel.text(strip_ipv6_brackets(origin.host));
        let port = u64::from(origin.port);
        let [idle, active] =
            [0, 1].map(|state| tel.gauge(HTTP_CLIENT_OPEN_CONNECTIONS, [state, host, port]));
        active.inc();
        Self {
            active,
            idle,
            is_idle: false,
        }
    }

    pub(crate) fn set_idle(&mut self, is_idle: bool) {
        self.gauge().dec();
        self.is_idle = is_idle;
        self.gauge().inc();
    }

    const fn gauge(&self) -> Gauge<'a> {
        if self.is_idle { self.idle } else { self.active }
    }
}

impl Drop for OpenConnection<'_> {
    #[inline]
    fn drop(&mut self) {
        self.gauge().dec();
    }
}

/// Places in [`carbyne_ops::semconv::IO_DIRECTIONS`].
#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Transmit,
    Receive,
}

/// An observed WebSocket, open until this is dropped.
#[derive(Debug)]
pub(crate) struct OpenSocket<'a> {
    tel: ShardTelemetry<'a>,
    role: u64,
    /// A Close message was sent or received, so the connection is meant to end.
    closing: bool,
    /// Why the connection ends, if it ends now.
    error: ErrorType,
}

impl<'a> OpenSocket<'a> {
    pub(crate) fn new(tel: ShardTelemetry<'a>, role: WsRole) -> Self {
        let role = u64::from(role == WsRole::Server);
        tel.gauge(WEBSOCKET_CONNECTIONS, [role]).inc();
        Self {
            tel,
            role,
            closing: false,
            error: ErrorType::Aborted,
        }
    }

    /// A frame with `bytes` of payload went through. A message has one frame that is not a
    /// continuation.
    #[inline]
    pub(crate) fn frame(&mut self, direction: Direction, opcode: WsOpcode, bytes: usize) {
        let direction = direction as u64;
        self.tel
            .counter(WEBSOCKET_IO, [self.role, direction])
            .add(bytes as u64);
        let kind = match opcode {
            WsOpcode::Continuation => return,
            WsOpcode::Text => 0,
            WsOpcode::Binary => 1,
            WsOpcode::Ping => 2,
            WsOpcode::Pong => 3,
            WsOpcode::Close => 4,
        };
        self.closing |= opcode == WsOpcode::Close;
        self.tel
            .counter(WEBSOCKET_MESSAGE_COUNT, [self.role, direction, kind])
            .inc();
    }

    /// The last thing done with the connection failed, or did not.
    #[inline]
    pub(crate) fn settle(&mut self, err: Option<&WsError>) {
        self.error = err.map_or(ErrorType::Aborted, WsError::error_type);
    }
}

impl Drop for OpenSocket<'_> {
    fn drop(&mut self) {
        let error = if self.closing {
            ErrorType::None
        } else {
            self.error
        };
        self.tel.gauge(WEBSOCKET_CONNECTIONS, [self.role]).dec();
        self.tel
            .counter(WEBSOCKET_CLOSED_CONNECTIONS, [self.role, error as u64])
            .inc();
    }
}
