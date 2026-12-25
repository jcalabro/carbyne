//! Metrics that carbyne's own clients and servers report.
//!
//! Every [`crate::Registry`] holds these. One appears in the output once a shard records it.
//! Names and labels follow the OpenTelemetry semantic conventions where they define one, and
//! start with `carbyne.` otherwise.

use carbyne_sys::ErrorKind;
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

/// Values of `network.protocol.version` for HTTP, by index. Zero is not known.
pub const HTTP_VERSIONS: [&str; 4] = ["", "1.0", "1.1", "2"];

/// Values of `error.type`. Where HTTP reports one, a larger number is the status code that marks
/// the request as failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorType {
    None,

    /// It was given up before it ended: a cancelled task, or a client that hung up.
    Aborted,
    Timeout,
    ConnectionRefused,

    /// The other side closed or reset the connection too early.
    ConnectionLost,
    Unreachable,

    /// Any other error of the operating system.
    Io,
    Dns,
    Certificate,

    /// The other side broke the protocol, or says that this side did.
    Protocol,

    /// A buffer, pool, or limit of this process was too small.
    Capacity,

    /// Anything else, such as a wrong setup.
    Other,
}

impl ErrorType {
    pub(crate) const NAMES: [&'static str; 12] = [
        "",
        "aborted",
        "timeout",
        "connection_refused",
        "connection_lost",
        "unreachable",
        "io",
        "dns",
        "certificate",
        "protocol",
        "capacity",
        "_OTHER",
    ];

    #[must_use]
    pub const fn from_os(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::TimedOut => Self::Timeout,
            ErrorKind::Canceled => Self::Aborted,
            ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected => Self::ConnectionLost,
            ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => Self::Unreachable,
            _ => Self::Io,
        }
    }
}

const _: () = assert!(ErrorType::NAMES.len() == ErrorType::Other as usize + 1);

/// Values of `http.connection.state`, by index.
pub const CONNECTION_STATES: [&str; 2] = ["idle", "active"];

/// Values of `carbyne.pool.result`, by index.
pub const POOL_RESULTS: [&str; 2] = ["miss", "hit"];

/// Why a pool closed a connection, by index: it was idle for too long, the pool was full, or the
/// server had already closed it.
pub const POOL_CLOSE_REASONS: [&str; 3] = ["idle", "full", "stale"];

/// Values of `carbyne.tls.role`, by index.
pub const TLS_ROLES: [&str; 2] = ["client", "server"];

const METHOD: Label = Label::one_of("http.request.method", &HTTP_METHODS);
const SCHEME: Label = Label::one_of("url.scheme", &URL_SCHEMES);
const VERSION: Label = Label::one_of("network.protocol.version", &HTTP_VERSIONS);
const STATUS: Label = Label::number("http.response.status_code", 999);
const ROUTE: Label = Label::text("http.route");
const SERVER: Label = Label::text("server.address");
const PORT: Label = Label::number("server.port", 65_535);
const HTTP_ERROR: Label = Label::one_of_or_code("error.type", &ErrorType::NAMES, 999);
const ERROR: Label = Label::one_of("error.type", &ErrorType::NAMES);

pub(crate) const BUILTIN: [Builtin; 9] = [
    Builtin {
        name: "http.server.request.duration",
        unit: "s",
        help: "Duration of HTTP server requests.",
        kind: Kind::Histogram,
        labels: &[METHOD, SCHEME, VERSION, STATUS, ROUTE, HTTP_ERROR],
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
    Builtin {
        name: "http.client.request.duration",
        unit: "s",
        help: "Duration of HTTP client requests.",
        kind: Kind::Histogram,
        labels: &[METHOD, SERVER, PORT, VERSION, STATUS, HTTP_ERROR],
    },
    Builtin {
        name: "http.client.open_connections",
        unit: "{connection}",
        help: "Number of outbound HTTP connections that are currently active or idle.",
        kind: Kind::Gauge,
        labels: &[
            Label::one_of("http.connection.state", &CONNECTION_STATES),
            SERVER,
            PORT,
        ],
    },
    Builtin {
        name: "carbyne.http.client.pool.lookups",
        unit: "{lookup}",
        help: "Searches for an idle connection to reuse.",
        kind: Kind::Counter,
        labels: &[Label::one_of("carbyne.pool.result", &POOL_RESULTS)],
    },
    Builtin {
        name: "carbyne.http.client.pool.closed_connections",
        unit: "{connection}",
        help: "Idle connections closed instead of reused.",
        kind: Kind::Counter,
        labels: &[Label::one_of("carbyne.pool.reason", &POOL_CLOSE_REASONS)],
    },
    Builtin {
        name: "carbyne.tls.handshake.duration",
        unit: "s",
        help: "Duration of TLS handshakes.",
        kind: Kind::Histogram,
        labels: &[
            Label::one_of("carbyne.tls.role", &TLS_ROLES),
            Label::one_of("tls.resumed", &["false", "true"]),
            ERROR,
        ],
    },
];

/// Labels: method, scheme, version, status code, route, error.
pub const HTTP_SERVER_REQUEST_DURATION: HistogramId<Duration, 6> =
    HistogramId::at(index_of(0, Kind::Histogram, 6));

/// Labels: method, scheme.
pub const HTTP_SERVER_ACTIVE_REQUESTS: GaugeId<2> = GaugeId::at(index_of(1, Kind::Gauge, 2));

pub const HTTP_SERVER_CONNECTIONS: GaugeId = GaugeId::at(index_of(2, Kind::Gauge, 0));

pub const HTTP_SERVER_REFUSED_CONNECTIONS: CounterId = CounterId::at(index_of(3, Kind::Counter, 0));

/// Labels: method, server address, server port, version, status code, error.
pub const HTTP_CLIENT_REQUEST_DURATION: HistogramId<Duration, 6> =
    HistogramId::at(index_of(4, Kind::Histogram, 6));

/// Labels: state, server address, server port.
pub const HTTP_CLIENT_OPEN_CONNECTIONS: GaugeId<3> = GaugeId::at(index_of(5, Kind::Gauge, 3));

/// Labels: result.
pub const HTTP_CLIENT_POOL_LOOKUPS: CounterId<1> = CounterId::at(index_of(6, Kind::Counter, 1));

/// Labels: reason.
pub const HTTP_CLIENT_POOL_CLOSED_CONNECTIONS: CounterId<1> =
    CounterId::at(index_of(7, Kind::Counter, 1));

/// Labels: role, whether the session was resumed, error.
pub const TLS_HANDSHAKE_DURATION: HistogramId<Duration, 3> =
    HistogramId::at(index_of(8, Kind::Histogram, 3));

/// `index` as a metric number. Fails the build if its entry in [`BUILTIN`] differs from the
/// type of the constant that names it.
#[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
const fn index_of(index: usize, kind: Kind, labels: usize) -> u8 {
    let entry = &BUILTIN[index];
    assert!(entry.kind as u8 == kind as u8 && entry.labels.len() == labels);
    index as u8
}
