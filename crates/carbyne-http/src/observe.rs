//! What observed HTTP servers and clients report about their requests.

use core::cell::OnceCell;

use carbyne_net::Authority;
use carbyne_ops::semconv::{
    ErrorType, HTTP_CLIENT_OPEN_CONNECTIONS, HTTP_CLIENT_REQUEST_DURATION,
    HTTP_SERVER_ACTIVE_REQUESTS, HTTP_SERVER_CONNECTIONS, HTTP_SERVER_REFUSED_CONNECTIONS,
    HTTP_SERVER_REQUEST_DURATION, WEBSOCKET_CLOSED_CONNECTIONS, WEBSOCKET_CONNECTIONS,
    WEBSOCKET_IO, WEBSOCKET_MESSAGE_COUNT,
};
use carbyne_ops::{Counter, Gauge, ShardTelemetry};
use carbyne_runtime::ShardCtx;
use carbyne_time::Instant;

use crate::client::{ClientError, ClientRequest, MAX_H2_BATCH_STREAMS};
use crate::pool::{Origin, strip_ipv6_brackets};
use crate::router::MethodMask;
use crate::types::{Method, StatusCode, Version};
use crate::ws::{WsError, WsOpcode, WsRole};

/// One request, from its first byte until its response is sent. It counts as active from
/// [`ServerObserver::begin`] until it ends, or is dropped because its connection was cancelled.
///
/// Every connection's task holds one, so labels are kept as small numbers.
pub(crate) struct Exchange<'a> {
    started: Instant,
    active: Option<Gauge<'a>>,
    route: u32,
    /// Zero until there is a response.
    status: u16,
    method: u8,
    version: u8,
    tls: bool,
    failed: bool,
}

impl Exchange<'_> {
    #[inline]
    pub(crate) const fn new(started: Instant) -> Self {
        Self {
            started,
            active: None,
            route: 0,
            status: 0,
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

/// Place of a method in [`carbyne_ops::semconv::HTTP_METHODS`].
#[inline]
fn method_index(method: Method<'_>) -> u8 {
    MethodMask::from_method(method).map_or(0, MethodMask::semconv_index)
}

/// Place of a version in [`carbyne_ops::semconv::HTTP_VERSIONS`].
#[inline]
const fn version_index(version: Version) -> u8 {
    version as u8 + 1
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

    /// The request's head has arrived. `method` is `None` if it could not be parsed.
    #[inline]
    pub(crate) fn begin(
        &self,
        ex: &mut Exchange<'a>,
        method: Option<Method<'_>>,
        version: Version,
        tls: bool,
    ) {
        if let Some(cells) = self.0.get() {
            ex.method = method.map_or(0, method_index);
            ex.version = version_index(version);
            ex.tls = tls;
            let labels = [u64::from(ex.method), u64::from(tls)];
            let active = cells.tel.gauge(HTTP_SERVER_ACTIVE_REQUESTS, labels);
            active.inc();
            ex.active = Some(active);
        }
    }

    /// The request has a response. `route` is empty if no route served it.
    #[inline]
    pub(crate) fn respond(&self, ex: &mut Exchange<'a>, status: StatusCode, route: &str) {
        if ex.active.is_some()
            && let Some(cells) = self.0.get()
        {
            ex.status = status.as_u16();
            // The largest number is no route, so its sample goes to the overflow series.
            ex.route = u32::try_from(cells.tel.text(route)).unwrap_or(u32::MAX);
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
            let status = u64::from(ex.status);
            let error = match status {
                _ if ex.failed || !sent => ErrorType::Aborted as u64,
                500.. => status,
                _ => 0,
            };
            let labels = [
                u64::from(ex.method),
                u64::from(ex.tls),
                u64::from(ex.version),
                status,
                u64::from(ex.route),
                error,
            ];
            cells
                .tel
                .histogram(HTTP_SERVER_REQUEST_DURATION, labels)
                .record(now.saturating_duration_since(ex.started));
        }
    }
}

/// Requests sent together to one server. Each is reported once, when it ends; whatever is still
/// open when this is dropped was cancelled.
pub(crate) struct Attempts<'t, 'rt> {
    ctx: ShardCtx<'rt>,
    tel: Option<ShardTelemetry<'t>>,
    reqs: &'t [ClientRequest<'t>],
    started: Instant,
    /// Host name as the value of a text label.
    host: u32,
    port: u16,
    /// One bit per request that has not ended.
    open: u16,
}

impl<'t, 'rt> Attempts<'t, 'rt> {
    pub(crate) fn start(
        ctx: ShardCtx<'rt>,
        tel: Option<ShardTelemetry<'t>>,
        origin: Origin<'_>,
        reqs: &'t [ClientRequest<'t>],
    ) -> Self {
        const { assert!(MAX_H2_BATCH_STREAMS == u16::BITS as usize) };
        let host = tel.map_or(0, |tel| tel.text(strip_ipv6_brackets(origin.host)));
        let count = u32::try_from(reqs.len()).unwrap_or(u32::MAX);
        let open = !u16::MAX.unbounded_shl(count);
        Self {
            ctx,
            tel,
            reqs,
            started: ctx.now(),
            host: u32::try_from(host).unwrap_or(u32::MAX),
            port: origin.port,
            open: if tel.is_some() { open } else { 0 },
        }
    }

    /// The other requests are not sent yet, so there is nothing to report about them.
    pub(crate) const fn keep_first(&mut self) {
        self.open &= 1;
    }

    /// Request `index` has its whole response.
    #[inline]
    pub(crate) fn finish(&mut self, index: usize, version: Version, status: StatusCode) {
        let status = status.as_u16();
        let error = if status >= 400 { u64::from(status) } else { 0 };
        self.record(index, version_index(version), status, error);
    }

    /// Every request that has not ended failed with `err`.
    pub(crate) fn fail(&mut self, err: ClientError) {
        self.fail_open(err.error_type());
    }

    fn fail_open(&mut self, error: ErrorType) {
        while self.open != 0 {
            self.record(self.open.trailing_zeros() as usize, 0, 0, error as u64);
        }
    }

    #[inline]
    fn record(&mut self, index: usize, version: u8, status: u16, error: u64) {
        self.open &= !u32::try_from(index).map_or(0, |i| 1u16.unbounded_shl(i));
        if let Some(req) = self.reqs.get(index)
            && let Some(tel) = self.tel
        {
            let labels = [
                u64::from(method_index(req.method)),
                u64::from(self.host),
                u64::from(self.port),
                u64::from(version),
                u64::from(status),
                error,
            ];
            tel.histogram(HTTP_CLIENT_REQUEST_DURATION, labels)
                .record(self.ctx.now().saturating_duration_since(self.started));
        }
    }
}

impl Drop for Attempts<'_, '_> {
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
