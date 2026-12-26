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
pub const HTTP_METHODS: [&str; 11] = [
    "_OTHER", "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
    "QUERY",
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

    /// The name of the server did not resolve.
    Dns,

    /// DNS knows no such name.
    HostNotFound,

    /// The name has no DNS record of the type asked for.
    NoData,

    /// A nameserver replied that it cannot answer.
    ServerFailure,
    Certificate,

    /// The other side broke the protocol, or says that this side did.
    Protocol,

    /// A buffer, pool, or limit of this process was too small.
    Capacity,

    /// The exporter fell so far behind that there was no room for the span.
    QueueFull,

    /// The collector accepted the request but not this part of it.
    Rejected,

    /// Anything else, such as a wrong setup.
    Other,
}

impl ErrorType {
    pub(crate) const NAMES: [&'static str; 17] = [
        "",
        "aborted",
        "timeout",
        "connection_refused",
        "connection_lost",
        "unreachable",
        "io",
        "dns",
        "host_not_found",
        "no_data",
        "server_failure",
        "certificate",
        "protocol",
        "capacity",
        "queue_full",
        "rejected",
        "_OTHER",
    ];

    /// Value of `error.type`. Empty for [`Self::None`].
    #[must_use]
    pub fn as_str(self) -> &'static str {
        Self::NAMES.get(self as usize).copied().unwrap_or("")
    }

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

/// Values of `carbyne.tls.role` and `carbyne.websocket.role`, by index.
pub const ROLES: [&str; 2] = ["client", "server"];

/// Values of `network.io.direction`, by index.
pub const IO_DIRECTIONS: [&str; 2] = ["transmit", "receive"];

/// Values of `carbyne.websocket.message.type`, by index.
pub const WEBSOCKET_MESSAGES: [&str; 5] = ["text", "binary", "ping", "pong", "close"];

/// Values of `carbyne.io.buffer.state`, by index.
pub const BUFFER_STATES: [&str; 2] = ["idle", "used"];

/// Values of `carbyne.io.operation`, by index.
pub const FILE_OPERATIONS: [&str; 5] = ["read", "write", "sync", "open", "_OTHER"];

/// Values of `network.transport` for DNS queries, by index.
pub const DNS_TRANSPORTS: [&str; 2] = ["udp", "tcp"];

/// Values of `carbyne.dns.cache.result`, by index.
///
/// A negative hit says that there is no such name or record, a merged lookup waited for an
/// identical one, and a failure hit says that every nameserver failed a moment ago.
pub const DNS_CACHE_RESULTS: [&str; 5] = ["miss", "hit", "negative_hit", "merged", "failure_hit"];

/// Values of `otel.component.type` for exporters, by index.
pub const EXPORTERS: [&str; 3] = [
    "otlp_http_span_exporter",
    "otlp_http_metric_exporter",
    "otlp_http_log_exporter",
];

/// Default buckets of `carbyne.runtime.tick.duration`. A tick should take microseconds.
pub const TICK_BOUNDS: [Duration; 14] = [
    Duration::from_nanos(5_000),
    Duration::from_nanos(10_000),
    Duration::from_nanos(25_000),
    Duration::from_nanos(50_000),
    Duration::from_nanos(100_000),
    Duration::from_nanos(250_000),
    Duration::from_nanos(500_000),
    Duration::from_nanos(1_000_000),
    Duration::from_nanos(2_500_000),
    Duration::from_nanos(5_000_000),
    Duration::from_nanos(10_000_000),
    Duration::from_nanos(50_000_000),
    Duration::from_nanos(100_000_000),
    Duration::from_nanos(1_000_000_000),
];

const METHOD: Label = Label::one_of("http.request.method", &HTTP_METHODS);
const SCHEME: Label = Label::one_of("url.scheme", &URL_SCHEMES);
const VERSION: Label = Label::one_of("network.protocol.version", &HTTP_VERSIONS);
const STATUS: Label = Label::number("http.response.status_code", 999);
const ROUTE: Label = Label::text("http.route");
const SERVER: Label = Label::text("server.address");
const PORT: Label = Label::number("server.port", 65_535);
const HTTP_ERROR: Label = Label::one_of_or_code("error.type", &ErrorType::NAMES, 999);
const ERROR: Label = Label::one_of("error.type", &ErrorType::NAMES);
const WEBSOCKET_ROLE: Label = Label::one_of("carbyne.websocket.role", &ROLES);
const DIRECTION: Label = Label::one_of("network.io.direction", &IO_DIRECTIONS);

const EXPORTER: Label = Label::one_of("otel.component.type", &EXPORTERS);
const EXPORT_ERROR: Label = Label::one_of_or_code("error.type", &ErrorType::NAMES, 999);

pub(crate) const BUILTIN: [Builtin; 33] = [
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
            Label::one_of("carbyne.tls.role", &ROLES),
            Label::flag("tls.resumed"),
            ERROR,
        ],
    },
    Builtin {
        name: "carbyne.websocket.connections",
        unit: "{connection}",
        help: "Open WebSockets.",
        kind: Kind::Gauge,
        labels: &[WEBSOCKET_ROLE],
    },
    Builtin {
        name: "carbyne.websocket.closed_connections",
        unit: "{connection}",
        help: "WebSockets that ended. One that ended without a Close message has an error.",
        kind: Kind::Counter,
        labels: &[WEBSOCKET_ROLE, ERROR],
    },
    Builtin {
        name: "carbyne.websocket.messages",
        unit: "{message}",
        help: "WebSocket messages.",
        kind: Kind::Counter,
        labels: &[
            WEBSOCKET_ROLE,
            DIRECTION,
            Label::one_of("carbyne.websocket.message.type", &WEBSOCKET_MESSAGES),
        ],
    },
    Builtin {
        name: "carbyne.websocket.io",
        unit: "By",
        help: "Payload bytes of WebSocket messages.",
        kind: Kind::Counter,
        labels: &[WEBSOCKET_ROLE, DIRECTION],
    },
    Builtin {
        name: "carbyne.wal.append.duration",
        unit: "s",
        help: "Duration of write-ahead log appends, with their sync.",
        kind: Kind::Histogram,
        labels: &[ERROR],
    },
    Builtin {
        name: "carbyne.wal.sync.duration",
        unit: "s",
        help: "Duration of write-ahead log syncs.",
        kind: Kind::Histogram,
        labels: &[ERROR],
    },
    Builtin {
        name: "carbyne.wal.appended_records",
        unit: "{record}",
        help: "Records appended to write-ahead logs.",
        kind: Kind::Counter,
        labels: &[],
    },
    Builtin {
        name: "carbyne.runtime.tick.duration",
        unit: "s",
        help: "Time a shard ran tasks before it looked for new events again.",
        kind: Kind::Histogram,
        labels: &[],
    },
    Builtin {
        name: "carbyne.runtime.polls",
        unit: "{poll}",
        help: "Times a shard ran a task.",
        kind: Kind::Counter,
        labels: &[],
    },
    Builtin {
        name: "carbyne.runtime.tasks",
        unit: "{task}",
        help: "Tasks that have not finished.",
        kind: Kind::Gauge,
        labels: &[],
    },
    Builtin {
        name: "carbyne.runtime.refused_tasks",
        unit: "{task}",
        help: "Tasks not spawned because there was no room for them.",
        kind: Kind::Counter,
        labels: &[],
    },
    Builtin {
        name: "carbyne.io.active_operations",
        unit: "{operation}",
        help: "I/O operations that have not completed.",
        kind: Kind::Gauge,
        labels: &[],
    },
    Builtin {
        name: "carbyne.io.buffers",
        unit: "{buffer}",
        help: "I/O buffers of the shards.",
        kind: Kind::Gauge,
        labels: &[Label::one_of("carbyne.io.buffer.state", &BUFFER_STATES)],
    },
    Builtin {
        name: "carbyne.io.file.operation.duration",
        unit: "s",
        help: "Duration of file operations.",
        kind: Kind::Histogram,
        labels: &[
            Label::one_of("carbyne.io.operation", &FILE_OPERATIONS),
            ERROR,
        ],
    },
    Builtin {
        name: "otel.sdk.processor.span.processed",
        unit: "{span}",
        help: "Spans handed to the exporter, or dropped because the queue was full.",
        kind: Kind::Counter,
        labels: &[
            Label::one_of("otel.component.type", &["batching_span_processor"]),
            ERROR,
        ],
    },
    Builtin {
        name: "otel.sdk.exporter.span.exported",
        unit: "{span}",
        help: "Spans whose export has ended, either successfully or not.",
        kind: Kind::Counter,
        labels: &[EXPORTER, EXPORT_ERROR],
    },
    Builtin {
        name: "otel.sdk.exporter.metric_data_point.exported",
        unit: "{data_point}",
        help: "Metric data points whose export has ended, either successfully or not.",
        kind: Kind::Counter,
        labels: &[EXPORTER, EXPORT_ERROR],
    },
    Builtin {
        name: "otel.sdk.exporter.operation.duration",
        unit: "s",
        help: "Time taken to export a batch, with all attempts.",
        kind: Kind::Histogram,
        labels: &[EXPORTER, STATUS, EXPORT_ERROR],
    },
    Builtin {
        name: "otel.sdk.processor.log.processed",
        unit: "{log_record}",
        help: "Log records handed to the exporter, or dropped because the queue was full.",
        kind: Kind::Counter,
        labels: &[
            Label::one_of("otel.component.type", &["batching_log_processor"]),
            ERROR,
        ],
    },
    Builtin {
        name: "otel.sdk.exporter.log.exported",
        unit: "{log_record}",
        help: "Log records whose export has ended, either successfully or not.",
        kind: Kind::Counter,
        labels: &[EXPORTER, EXPORT_ERROR],
    },
    Builtin {
        name: "dns.lookup.duration",
        unit: "s",
        help: "Time taken to look a name up.",
        kind: Kind::Histogram,
        labels: &[Label::text("dns.question.name"), ERROR],
    },
    Builtin {
        name: "carbyne.dns.query.duration",
        unit: "s",
        help: "Time until a nameserver answered one query, or did not.",
        kind: Kind::Histogram,
        labels: &[
            SERVER,
            PORT,
            Label::one_of("network.transport", &DNS_TRANSPORTS),
            ERROR,
        ],
    },
    Builtin {
        name: "carbyne.dns.cache.lookups",
        unit: "{lookup}",
        help: "Searches of the DNS cache, one per name and record type.",
        kind: Kind::Counter,
        labels: &[Label::one_of(
            "carbyne.dns.cache.result",
            &DNS_CACHE_RESULTS,
        )],
    },
    Builtin {
        name: "carbyne.dns.dropped_replies",
        unit: "{reply}",
        help: "DNS replies that do not match the query: late, corrupt, or forged.",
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

/// Labels: role.
pub const WEBSOCKET_CONNECTIONS: GaugeId<1> = GaugeId::at(index_of(9, Kind::Gauge, 1));

/// Labels: role, error.
pub const WEBSOCKET_CLOSED_CONNECTIONS: CounterId<2> =
    CounterId::at(index_of(10, Kind::Counter, 2));

/// Labels: role, direction, message type.
pub const WEBSOCKET_MESSAGE_COUNT: CounterId<3> = CounterId::at(index_of(11, Kind::Counter, 3));

/// Labels: role, direction.
pub const WEBSOCKET_IO: CounterId<2> = CounterId::at(index_of(12, Kind::Counter, 2));

/// Labels: error.
pub const WAL_APPEND_DURATION: HistogramId<Duration, 1> =
    HistogramId::at(index_of(13, Kind::Histogram, 1));

/// Labels: error.
pub const WAL_SYNC_DURATION: HistogramId<Duration, 1> =
    HistogramId::at(index_of(14, Kind::Histogram, 1));

pub const WAL_APPENDED_RECORDS: CounterId = CounterId::at(index_of(15, Kind::Counter, 0));

/// A task that is ready, or an event that has arrived, waits about this long at most.
pub const RUNTIME_TICK_DURATION: HistogramId<Duration> =
    HistogramId::at(index_of(16, Kind::Histogram, 0));

pub const RUNTIME_POLLS: CounterId = CounterId::at(index_of(17, Kind::Counter, 0));

pub const RUNTIME_TASKS: GaugeId = GaugeId::at(index_of(18, Kind::Gauge, 0));

pub const RUNTIME_REFUSED_TASKS: CounterId = CounterId::at(index_of(19, Kind::Counter, 0));

pub const IO_ACTIVE_OPERATIONS: GaugeId = GaugeId::at(index_of(20, Kind::Gauge, 0));

/// Labels: state.
pub const IO_BUFFERS: GaugeId<1> = GaugeId::at(index_of(21, Kind::Gauge, 1));

/// Labels: operation, error.
pub const FILE_OPERATION_DURATION: HistogramId<Duration, 2> =
    HistogramId::at(index_of(22, Kind::Histogram, 2));

/// Labels: always 0, error.
pub const SPAN_PROCESSOR_PROCESSED: CounterId<2> = CounterId::at(index_of(23, Kind::Counter, 2));

/// Labels: exporter, error.
pub const SPAN_EXPORTER_EXPORTED: CounterId<2> = CounterId::at(index_of(24, Kind::Counter, 2));

/// Labels: exporter, error.
pub const METRIC_EXPORTER_EXPORTED: CounterId<2> = CounterId::at(index_of(25, Kind::Counter, 2));

/// Labels: exporter, status code, error.
pub const EXPORTER_DURATION: HistogramId<Duration, 3> =
    HistogramId::at(index_of(26, Kind::Histogram, 3));

/// Labels: always 0, error.
pub const LOG_PROCESSOR_PROCESSED: CounterId<2> = CounterId::at(index_of(27, Kind::Counter, 2));

/// Labels: exporter, error.
pub const LOG_EXPORTER_EXPORTED: CounterId<2> = CounterId::at(index_of(28, Kind::Counter, 2));

/// Labels: name, error.
pub const DNS_LOOKUP_DURATION: HistogramId<Duration, 2> =
    HistogramId::at(index_of(29, Kind::Histogram, 2));

/// Labels: server address, server port, transport, error.
pub const DNS_QUERY_DURATION: HistogramId<Duration, 4> =
    HistogramId::at(index_of(30, Kind::Histogram, 4));

/// Labels: result.
pub const DNS_CACHE_LOOKUPS: CounterId<1> = CounterId::at(index_of(31, Kind::Counter, 1));

pub const DNS_DROPPED_REPLIES: CounterId = CounterId::at(index_of(32, Kind::Counter, 0));

/// `index` as a metric number. Fails the build if its entry in [`BUILTIN`] differs from the
/// type of the constant that names it.
#[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
const fn index_of(index: usize, kind: Kind, labels: usize) -> u8 {
    let entry = &BUILTIN[index];
    assert!(entry.kind as u8 == kind as u8 && entry.labels.len() == labels);
    index as u8
}
