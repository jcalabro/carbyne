//! What an observed [`HttpServer`](crate::HttpServer) reports about its requests.

use core::cell::OnceCell;

use carbyne_ops::semconv::{
    HTTP_ERROR_ABORTED, HTTP_SERVER_ACTIVE_REQUESTS, HTTP_SERVER_CONNECTIONS,
    HTTP_SERVER_REFUSED_CONNECTIONS, HTTP_SERVER_REQUEST_DURATION,
};
use carbyne_ops::{Counter, Gauge, ShardTelemetry};
use carbyne_time::Instant;

use crate::router::MethodMask;
use crate::types::{Method, StatusCode, Version};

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
            ex.method = method
                .and_then(MethodMask::from_method)
                .map_or(0, MethodMask::semconv_index);
            ex.version = version as u8;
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
                _ if ex.failed || !sent => HTTP_ERROR_ABORTED,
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
