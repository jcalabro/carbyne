//! Metrics that carbyne's own clients and servers report.
//!
//! Every [`crate::Registry`] holds these. One appears in the output once a shard records it.
//! Names and labels follow the OpenTelemetry semantic conventions where they define one, and
//! start with `carbyne.` otherwise.

use carbyne_time::Duration;

use crate::metrics::{CounterId, GaugeId, HistogramId, Kind, Label};

pub(crate) struct Builtin {
    pub(crate) name: &'static str,
    pub(crate) unit: &'static str,
    pub(crate) help: &'static str,
    pub(crate) kind: Kind,
    pub(crate) labels: &'static [Label],
}

/// Values of `http.request.method`, by index. Methods outside the list report as `_OTHER`.
pub const HTTP_METHODS: [&str; 10] = [
    "_OTHER", "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
];

/// Values of `url.scheme`, by index.
pub const URL_SCHEMES: [&str; 2] = ["http", "https"];

/// Values of `network.protocol.version` for HTTP, by index.
pub const HTTP_VERSIONS: [&str; 3] = ["1.0", "1.1", "2"];

/// Values of `error.type` for HTTP, by index. A larger value is the status code that marks the
/// request as failed.
pub const HTTP_ERRORS: [&str; 2] = ["", "aborted"];

/// The connection or stream ended before the whole response was sent.
pub const HTTP_ERROR_ABORTED: u64 = 1;

const METHOD: Label = Label::one_of("http.request.method", &HTTP_METHODS);
const SCHEME: Label = Label::one_of("url.scheme", &URL_SCHEMES);
const VERSION: Label = Label::one_of("network.protocol.version", &HTTP_VERSIONS);
const STATUS: Label = Label::number("http.response.status_code", 999);
const ROUTE: Label = Label::text("http.route");

const ERROR: Label = Label::one_of_or_code("error.type", &HTTP_ERRORS, 999);

pub(crate) const BUILTIN: [Builtin; 4] = [
    Builtin {
        name: "http.server.request.duration",
        unit: "s",
        help: "Duration of HTTP server requests.",
        kind: Kind::Histogram,
        labels: &[METHOD, SCHEME, VERSION, STATUS, ROUTE, ERROR],
    },
    Builtin {
        name: "http.server.active_requests",
        unit: "{request}",
        help: "Number of active HTTP server requests.",
        kind: Kind::Gauge,
        labels: &[METHOD, SCHEME],
    },
    Builtin {
        name: "carbyne.http.server.connections",
        unit: "{connection}",
        help: "Open HTTP server connections.",
        kind: Kind::Gauge,
        labels: &[],
    },
    Builtin {
        name: "carbyne.http.server.refused_connections",
        unit: "{connection}",
        help: "Connections closed on accept because the shard had no task slot left.",
        kind: Kind::Counter,
        labels: &[],
    },
];

/// Labels: method, scheme, version, status code, route, error.
pub const HTTP_SERVER_REQUEST_DURATION: HistogramId<Duration, 6> =
    HistogramId::at(index_of(0, Kind::Histogram, 6));

/// Labels: method, scheme.
pub const HTTP_SERVER_ACTIVE_REQUESTS: GaugeId<2> = GaugeId::at(index_of(1, Kind::Gauge, 2));

pub const HTTP_SERVER_CONNECTIONS: GaugeId = GaugeId::at(index_of(2, Kind::Gauge, 0));

pub const HTTP_SERVER_REFUSED_CONNECTIONS: CounterId = CounterId::at(index_of(3, Kind::Counter, 0));

/// `index` as a metric number. Fails the build if its entry in [`BUILTIN`] differs from the
/// type of the constant that names it.
#[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
const fn index_of(index: usize, kind: Kind, labels: usize) -> u8 {
    let entry = &BUILTIN[index];
    assert!(entry.kind as u8 == kind as u8 && entry.labels.len() == labels);
    index as u8
}
