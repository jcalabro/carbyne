//! Sends traces, metrics, and logs to an OpenTelemetry collector.

use core::cell::RefCell;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll};

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::{ByteBuf, FixedStr};
use carbyne_collections::CapError;
use carbyne_compress::Level;
use carbyne_compress::deflate::GzipEncoder;
use carbyne_dns::DnsSocketFactory;
use carbyne_net::Uri;
use carbyne_ops::semconv::{
    EXPORTER_DURATION, ErrorType, LOG_EXPORTER_EXPORTED, METRIC_EXPORTER_EXPORTED,
    SPAN_EXPORTER_EXPORTED,
};
use carbyne_ops::{Backoff, BackoffConfig, JitterMode, ShardTelemetry, otlp};
use carbyne_rand::{SecureRng, Seed};
use carbyne_runtime::trace::Tracer;
use carbyne_runtime::{ShardCtx, race};
use carbyne_time::{Clock, Duration, Instant, UnixTimestamp, parse_http_date_with_pivot};
use carbyne_tls::ClientPemFiles;

use crate::client::{ClientError, ClientRequest, ClientResponse};
use crate::pool::{ConnPool, ConnPoolConfig, Origin, PoolIo};
use crate::types::{DEFAULT_MAX_HEADERS, Headers, WellKnownHeader};

const USER_AGENT: &str = concat!("OTel-OTLP-Exporter-Carbyne/", env!("CARGO_PKG_VERSION"));

/// Pause of an exporter that can never send anything.
const IDLE: Duration = Duration::from_nanos(10_000_000_000);

const BACKOFF: BackoffConfig = BackoffConfig {
    initial: Duration::from_nanos(1_000_000_000),
    max: Duration::from_nanos(5_000_000_000),
    factor_num: 3,
    factor_den: 2,
    max_attempts: None,
    jitter: JitterMode::Equal,
};

/// Longest `Retry-After` that is obeyed. A nonsensical one must not end the export for good.
const MAX_RETRY_AFTER: Duration = Duration::from_nanos(300_000_000_000);

/// Shortest pause between two rounds, so that an exporter with nothing to do yields.
const MIN_DELAY: Duration = Duration::from_nanos(1_000_000);

/// How often a waiting exporter looks whether it should stop.
const STOP_CHECK: Duration = Duration::from_nanos(50_000_000);

/// How much of a request is compressed before the shard gets to do other things. This takes some
/// 3 microseconds, and 25 if more comes in than goes out.
const GZIP_STEP: usize = 2 * 1024;
const GZIP_STEP_BEHIND: usize = 16 * 1024;

/// Most headers that [`OtlpConfig::headers`] may have. The exporter adds three.
pub const MAX_OTLP_HEADERS: usize = DEFAULT_MAX_HEADERS - 3;

/// Room for a response. A collector has little to say.
const RESPONSE_BYTES: usize = 16 * 1024;

/// Largest record that a [`Tracer`] can hold.
const MAX_RECORD_BYTES: usize = 64 * 1024;

/// Room for a request, whatever the configuration says. The largest span takes a quarter of it.
const MIN_REQUEST_BYTES: usize = 64 * 1024;

/// The same for logs. A record takes up to 64 KiB, and some more as OTLP.
const MIN_LOGS_REQUEST_BYTES: usize = 128 * 1024;

/// Path that requests go to.
#[derive(Debug, Clone, Copy)]
enum Path<'a> {
    /// The path of each signal goes behind it. Without a slash at the end.
    Base(&'a str),
    /// With the query, if there is one.
    Exact(&'a str),
}

/// Where an [`OtlpExporter`] sends to, and when.
#[derive(Clone, Copy)]
pub struct OtlpConfig<'a> {
    seed: Seed,
    path: Path<'a>,

    /// The collector, as [`Self::new`] found it in the endpoint. A host name needs
    /// [`PoolIo::with_dns`], and `https` needs [`PoolIo::with_tls`].
    pub origin: Origin<'a>,

    /// What `tls_in` reads. The exporter itself does not look at files.
    pub tls_files: ClientPemFiles<'a>,

    /// Sent along with every request, such as an API key. [`MAX_OTLP_HEADERS`] at most.
    pub headers: Option<&'a Headers<'a, DEFAULT_MAX_HEADERS>>,

    /// Longest time that a finished span waits before it is sent.
    pub span_delay: Duration,

    /// Number of finished spans that are sent without waiting any longer. Also how many go into
    /// one request at most.
    pub span_batch: u32,

    /// Longest time that a log record waits before it is sent.
    pub log_delay: Duration,

    /// Like [`Self::span_batch`], for log records.
    pub log_batch: u32,

    /// Time from one report of all metrics to the next.
    pub metric_interval: Duration,

    /// How long to keep trying to send the same data. Then it is dropped, and until the collector
    /// takes something again, only one span or log record at a time is put at risk. The others
    /// wait as long as there is room for them.
    pub timeout: Duration,

    /// The part of [`Self::timeout`] that one request may take. An exporter that is told to stop
    /// can take twice as long if the collector does not answer.
    pub request_timeout: Duration,

    /// Memory for one request, 64 KiB at least. What does not fit goes into the next request.
    pub request_bytes: usize,

    /// Compresses requests to about a tenth, for a microsecond of CPU time per span or record.
    /// That is worth it if the collector is on another machine, and not if it is on this one.
    /// Takes 240 KiB more memory and half of [`Self::request_bytes`].
    pub gzip: bool,
}

impl core::fmt::Debug for OtlpConfig<'_> {
    /// Leaves out the seed and the headers, which are secrets.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtlpConfig")
            .field("origin", &self.origin)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl<'a> OtlpConfig<'a> {
    /// `endpoint` is the base URL of a collector, such as `http://127.0.0.1:4318`. Traces go to
    /// `/v1/traces` below it, metrics to `/v1/metrics`, and logs to `/v1/logs`. `None` if it is
    /// not an `http` or `https` URL.
    ///
    /// With `http`, `localhost` means 127.0.0.1 and needs no DNS.
    ///
    /// TLS keys come from `seed`, so it has to be a secret, such as [`Seed::from_os`]. All
    /// shards may share one configuration.
    #[must_use]
    pub fn new(seed: Seed, endpoint: &'a str) -> Option<Self> {
        Self::local(seed).with_endpoint(endpoint)
    }

    /// The same settings, but requests go to `url` exactly as it is. An exporter of another
    /// signal then needs another configuration.
    #[must_use]
    pub fn with_url(self, url: &'a str) -> Option<Self> {
        let (uri, origin) = parse_url(url)?;
        let len = |part: Option<&str>| part.map_or(0, |part| part.len() + 1);
        let end = url.len() - len(uri.fragment());
        let start = end - len(uri.query()) - uri.path().len();
        let path = match url.get(start..end)? {
            "" => "/",
            path if path.starts_with('/') => path,
            _ => return None,
        };
        let path = Path::Exact(path);
        Some(Self {
            path,
            origin,
            ..self
        })
    }

    pub(crate) fn with_endpoint(self, endpoint: &'a str) -> Option<Self> {
        let (uri, origin) = parse_url(endpoint)?;
        let path = Path::Base(uri.path().trim_end_matches('/'));
        uri.query().is_none().then_some(Self {
            path,
            origin,
            ..self
        })
    }

    /// Where collectors listen unless told otherwise.
    pub(crate) const fn local(seed: Seed) -> Self {
        Self {
            seed,
            path: Path::Base(""),
            origin: Origin::http("127.0.0.1", 4318),
            tls_files: ClientPemFiles {
                roots: None,
                cert: None,
                key: None,
            },
            headers: None,
            span_delay: Duration::from_nanos(5_000_000_000),
            span_batch: 512,
            log_delay: Duration::from_nanos(1_000_000_000),
            log_batch: 512,
            metric_interval: Duration::from_nanos(60_000_000_000),
            timeout: Duration::from_nanos(10_000_000_000),
            request_timeout: Duration::from_nanos(10_000_000_000),
            request_bytes: 256 * 1024,
            gzip: false,
        }
    }
}

fn parse_url(url: &str) -> Option<(Uri<'_>, Origin<'_>)> {
    let uri = Uri::parse(url).ok()?;
    let mut origin = Origin::from_uri(&uri)?;
    if origin.host.eq_ignore_ascii_case("localhost") && !origin.tls {
        origin.host = "127.0.0.1";
    }

    (!origin.host.is_empty()).then_some((uri, origin))
}

/// What an exporter sends, as a place in [`carbyne_ops::semconv::EXPORTERS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Spans,
    Metrics,
    Logs,
}

/// A [`Tracer`] with any clock.
trait LogSource {
    fn records(&self) -> u32;
    fn poll_records(&self, count: u32, cx: &Context<'_>) -> Poll<()>;
    fn take_logs(
        &self,
        tel: ShardTelemetry<'_>,
        limit: u32,
        scratch: &mut ByteBuf<'_>,
        out: &mut ByteBuf<'_>,
    ) -> Result<u32, CapError>;
}

impl<C: Clock> LogSource for RefCell<Tracer<'_, C>> {
    fn records(&self) -> u32 {
        self.borrow().records()
    }

    fn poll_records(&self, count: u32, cx: &Context<'_>) -> Poll<()> {
        self.borrow_mut().poll_records(count, cx)
    }

    fn take_logs(
        &self,
        tel: ShardTelemetry<'_>,
        limit: u32,
        scratch: &mut ByteBuf<'_>,
        out: &mut ByteBuf<'_>,
    ) -> Result<u32, CapError> {
        self.borrow_mut().take_logs(tel, limit, scratch, out)
    }
}

/// Sends one shard's spans or logs, or the metrics of the whole process, to an OpenTelemetry
/// collector with OTLP over HTTP. [`Self::run`] does the work and is a task of its own.
///
/// Nothing ever waits for an exporter. While the collector does not answer, spans collect in the
/// shard's own memory until that is full, and new ones are then counted and dropped. Logs do the
/// same in the ring of their [`Tracer`], whose policy decides which records are lost. Metrics are
/// totals, so the next report makes up for one that is lost.
///
/// It reports about itself as `otel.sdk.exporter.*`, but its requests get neither spans nor
/// `http.client` metrics, since those would cause requests in turn.
pub struct OtlpExporter<'a> {
    cfg: OtlpConfig<'a>,
    signal: Signal,
    tel: ShardTelemetry<'a>,
    /// Of an exporter of logs.
    logs: Option<&'a dyn LogSource>,
    target: &'a str,
    headers: Headers<'a, DEFAULT_MAX_HEADERS>,
    conns: ConnPool<'a>,
    rng: SecureRng,
    request: ByteBuf<'a>,
    gzip: Option<Gzip<'a>>,
    response: ByteBuf<'a>,
    /// When the collector wants to hear from us again.
    quiet_until: Instant,
    /// That, or later if our own patience is what we wait for.
    retry_at: Instant,
    /// Whether the collector failed to take the last request, for a reason that will pass.
    down: bool,
}

impl core::fmt::Debug for OtlpExporter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtlpExporter")
            .field("signal", &self.signal)
            .field("origin", &self.cfg.origin)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// The compressed version of a request.
struct Gzip<'a> {
    encoder: GzipEncoder<'a>,
    body: ByteBuf<'a>,
    headers: Headers<'a, DEFAULT_MAX_HEADERS>,
}

impl Gzip<'_> {
    /// Returns false if the result is not even half as large as `request` may be. Then it is no
    /// use.
    async fn compress(&mut self, ctx: ShardCtx<'_>, request: &[u8], step: usize) -> bool {
        self.body.clear();
        let Ok(mut stream) = self.encoder.start(request, &mut self.body) else {
            return false;
        };
        loop {
            match stream.step(step) {
                Ok(true) => return true,
                // To yield is not enough, since a shard sees to its I/O only when no task can run.
                Ok(false) => {
                    let _ = ctx.sleep(Duration::from_nanos(1)).await;
                }
                Err(_) => return false,
            }
        }
    }
}

/// How a request went.
struct Outcome {
    /// Zero if there was no response.
    status: u16,
    /// Value of the `error.type` label: zero, an [`ErrorType`], or the status.
    error: u64,
    /// Whether to send the same again, and how long the collector wants to be left alone.
    retry: Option<Duration>,
}

impl<'a> OtlpExporter<'a> {
    /// Sends the spans of `tel`'s shard. Every shard that traces needs its own.
    pub fn spans_in(
        arena: &mut Arena<'a>,
        tel: ShardTelemetry<'a>,
        cfg: OtlpConfig<'a>,
    ) -> Result<Self, AllocError> {
        Self::new_in(arena, tel, cfg, Signal::Spans, None)
    }

    /// Sends the metrics of all shards. One shard should do that.
    pub fn metrics_in(
        arena: &mut Arena<'a>,
        tel: ShardTelemetry<'a>,
        cfg: OtlpConfig<'a>,
    ) -> Result<Self, AllocError> {
        Self::new_in(arena, tel, cfg, Signal::Metrics, None)
    }

    /// Sends the records of `log`, and takes them out of it. Every shard that logs needs its own.
    pub fn logs_in<C: Clock>(
        arena: &mut Arena<'a>,
        tel: ShardTelemetry<'a>,
        cfg: OtlpConfig<'a>,
        log: &'a RefCell<Tracer<'a, C>>,
    ) -> Result<Self, AllocError> {
        Self::new_in(arena, tel, cfg, Signal::Logs, Some(log))
    }

    fn new_in(
        arena: &mut Arena<'a>,
        tel: ShardTelemetry<'a>,
        cfg: OtlpConfig<'a>,
        signal: Signal,
        logs: Option<&'a dyn LogSource>,
    ) -> Result<Self, AllocError> {
        let (path, domain) = match signal {
            Signal::Spans => ("/v1/traces", &b"otlp.spans"[..]),
            Signal::Metrics => ("/v1/metrics", &b"otlp.metrics"[..]),
            Signal::Logs => ("/v1/logs", &b"otlp.logs"[..]),
        };
        // Records also need room to be put together.
        let (min_request, response) = match signal {
            Signal::Spans | Signal::Metrics => (MIN_REQUEST_BYTES, RESPONSE_BYTES),
            Signal::Logs => (MIN_LOGS_REQUEST_BYTES, MAX_RECORD_BYTES),
        };
        arena.section("http.otlp");
        let (base, path) = match cfg.path {
            Path::Base(base) => (base, path),
            Path::Exact(path) => ("", path),
        };
        let mut target = FixedStr::new_in(arena, base.len() + path.len())?;
        let _ = target.try_push_str(base);
        let _ = target.try_push_str(path);

        let mut headers = Headers::new();
        let _ = headers.append_known(WellKnownHeader::ContentType, "application/x-protobuf");
        let _ = headers.append_known(WellKnownHeader::UserAgent, USER_AGENT);
        for h in cfg.headers.map_or(&[][..], Headers::as_slice) {
            let _ = headers.push(h.name, h.value);
        }

        let request_bytes = cfg.request_bytes.max(min_request);
        let gzip = if cfg.gzip {
            let mut headers = headers.clone();
            let _ = headers.append("content-encoding", "gzip");
            Some(Gzip {
                encoder: GzipEncoder::new_in(arena, Level::Default)?,
                body: ByteBuf::new_in(arena, request_bytes / 2)?,
                headers,
            })
        } else {
            None
        };

        let conns = ConnPoolConfig {
            enable_tls: cfg.origin.tls,
            enable_h2: cfg.origin.tls,
            ..ConnPoolConfig::cleartext_http1(1)
        };
        let shard = u64::from(tel.shard_id().as_u16());
        Ok(Self {
            cfg,
            signal,
            tel,
            logs,
            target: target.into_str(),
            headers,
            conns: ConnPool::new_in(arena, conns)?,
            rng: SecureRng::from_seed(cfg.seed.derive(domain, shard)),
            request: ByteBuf::new_in(arena, request_bytes)?,
            gzip,
            response: ByteBuf::new_in(arena, response)?,
            quiet_until: Instant::EPOCH,
            retry_at: Instant::EPOCH,
            down: false,
        })
    }

    /// Sends until `stop` is set. Then it sends what is left, up to the first request that fails,
    /// and returns. Set `stop` when the shard's servers are done, or the spans of their last
    /// requests are lost. For metrics, that means the servers of all shards.
    pub async fn run<F, C>(&mut self, io: PoolIo<'_, '_, '_, F, C>, stop: Option<&AtomicBool>)
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        match self.signal {
            Signal::Spans | Signal::Logs => loop {
                let more = self.wait_for_batch(io.ctx, stop).await;
                if !self.send_batches(&io, stop).await || !more {
                    break;
                }
            },
            Signal::Metrics => {
                let started = unix_nanos(io.clock.unix_now());
                let interval = self.cfg.metric_interval.max(MIN_DELAY);
                let mut next = io.ctx.now().saturating_add(interval);
                while sleep_until(io.ctx, next, stop).await {
                    self.send_metrics(&io, started, stop).await;
                    next = next.saturating_add(interval);
                    next = next.max(io.ctx.now());
                }

                self.send_metrics(&io, started, stop).await;
            }
        }

        self.conns.close_all_idle(io.ctx, io.io_pool).await;
    }

    /// How many go into one request, and how long to wait for them.
    fn batch(&self) -> (u32, Duration) {
        let (batch, delay) = match self.signal {
            Signal::Logs => (self.cfg.log_batch, self.cfg.log_delay),
            _ => (self.cfg.span_batch, self.cfg.span_delay),
        };
        (batch.max(1), delay.max(MIN_DELAY))
    }

    /// How many spans or records could be sent now.
    fn waiting(&self) -> u32 {
        match (self.signal, self.logs) {
            (Signal::Metrics, _) => 0,
            (_, Some(logs)) => logs.records(),
            _ => self.tel.finished_spans(),
        }
    }

    /// Waits for a full batch, but not longer than a span or record may have to wait. Returns
    /// false if `stop` is set.
    async fn wait_for_batch(&self, ctx: ShardCtx<'_>, stop: Option<&AtomicBool>) -> bool {
        let (batch, delay) = self.batch();
        let due = ctx.now().saturating_add(delay);
        let full = poll_fn(|cx| {
            if let Some(logs) = self.logs {
                return logs.poll_records(batch, cx);
            }

            self.tel.poll_spans(batch, cx)
        });
        let _ = race(full, sleep_until(ctx, due, stop)).await;
        !is_set(stop)
    }

    /// Waits until the next request may be sent. Returns false if `stop` is set and the collector
    /// does not want to hear from us before.
    async fn wait_for_turn(&self, ctx: ShardCtx<'_>, stop: Option<&AtomicBool>) -> bool {
        sleep_until(ctx, self.retry_at, stop).await || ctx.now() >= self.quiet_until
    }

    /// Sends the spans that have finished by now, or the records that have been written. Returns
    /// false if `stop` is set and there is no point in sending more.
    async fn send_batches<F, C>(
        &mut self,
        io: &PoolIo<'_, '_, '_, F, C>,
        stop: Option<&AtomicBool>,
    ) -> bool
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        let (batch, _) = self.batch();
        let mut left = self.waiting();
        while left > 0 {
            if !self.wait_for_turn(io.ctx, stop).await {
                return false;
            }

            self.request.clear();
            let limit = if self.down { 1 } else { left.min(batch) };
            let now = io.ctx.now();
            let taken = if let Some(logs) = self.logs {
                logs.take_logs(self.tel, limit, &mut self.response, &mut self.request)
            } else {
                let unix_now = io.clock.unix_now();
                self.tel.take_spans(limit, now, unix_now, &mut self.request)
            };
            let Ok(taken) = taken else {
                // Not one fits behind the resource. That will not change, but whoever waits for
                // this shard should not notice.
                let _ = sleep_until(io.ctx, now.saturating_add(IDLE), stop).await;
                return true;
            };
            if taken == 0 {
                return true;
            }

            left = left.saturating_sub(taken);
            if !self.export(io, taken, stop).await && is_set(stop) {
                return false;
            }
        }

        true
    }

    async fn send_metrics<F, C>(
        &mut self,
        io: &PoolIo<'_, '_, '_, F, C>,
        started: u64,
        stop: Option<&AtomicBool>,
    ) where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        let now = unix_nanos(io.clock.unix_now());
        let mut export = self.tel.shared().export_metrics(started, now);
        while self.wait_for_turn(io.ctx, stop).await {
            self.request.clear();
            let points = export.fill(&mut self.request).unwrap_or(0);
            if points == 0 || !self.export(io, points, stop).await {
                return;
            }
        }
    }

    /// Sends the request until the collector takes it or it is time to give up. `count` spans,
    /// data points, or log records are in it. Returns whether they have arrived.
    async fn export<F, C>(
        &mut self,
        io: &PoolIo<'_, '_, '_, F, C>,
        count: u32,
        stop: Option<&AtomicBool>,
    ) -> bool
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        let started = io.ctx.now();
        let deadline = started.saturating_add(self.cfg.timeout);
        let is_behind = self.waiting() >= self.batch().0;
        let chunk = if is_behind {
            GZIP_STEP_BEHIND
        } else {
            GZIP_STEP
        };
        let zipped = match &mut self.gzip {
            Some(gzip) => gzip.compress(io.ctx, self.request.as_bytes(), chunk).await,
            None => false,
        };
        let (headers, body) = match &self.gzip {
            Some(gzip) if zipped => (&gzip.headers, &gzip.body),
            _ => (&self.headers, &self.request),
        };
        let mut backoff = Backoff::new(BACKOFF);
        let last = loop {
            let last_try = is_set(stop);
            let left = deadline.saturating_duration_since(io.ctx.now());
            let request = ClientRequest::post(self.target, body.as_bytes())
                .headers(headers)
                .timeout(left.min(self.cfg.request_timeout));
            self.response.clear();
            let answer = self
                .conns
                .send(
                    io,
                    &mut self.rng,
                    self.cfg.origin,
                    &request,
                    &mut self.response,
                )
                .await;
            let outcome = judge(answer, io.clock.unix_now());
            self.down = outcome.retry.is_some();
            let Some(asked) = outcome.retry else {
                self.retry_at = Instant::EPOCH;
                break outcome;
            };

            let now = io.ctx.now();
            let delay = backoff.next_delay(&mut self.rng).unwrap_or(BACKOFF.max);
            self.quiet_until = now.saturating_add(asked);
            self.retry_at = now.saturating_add(delay.max(asked));
            if last_try || self.retry_at > deadline || !self.wait_for_turn(io.ctx, stop).await {
                break outcome;
            }

            // The last report has newer values than this one.
            if is_set(stop) && self.signal == Signal::Metrics {
                break outcome;
            }
        };

        self.report(
            count,
            &last,
            io.ctx.now().saturating_duration_since(started),
        );
        last.error == 0
    }

    fn report(&self, count: u32, last: &Outcome, took: Duration) {
        let exporter = self.signal as u64;
        let counter = match self.signal {
            Signal::Spans => SPAN_EXPORTER_EXPORTED,
            Signal::Metrics => METRIC_EXPORTER_EXPORTED,
            Signal::Logs => LOG_EXPORTER_EXPORTED,
        };
        let count = u64::from(count);
        let rejected = if last.error == 0 {
            otlp::rejected(self.response.as_bytes()).min(count)
        } else {
            0
        };
        for (error, count) in [
            (last.error, count - rejected),
            (ErrorType::Rejected as u64, rejected),
        ] {
            if count > 0 {
                self.tel.counter(counter, [exporter, error]).add(count);
            }
        }

        let labels = [exporter, u64::from(last.status), last.error];
        self.tel.histogram(EXPORTER_DURATION, labels).record(took);
    }
}

/// Decides what an answer means, by the rules of OTLP.
fn judge(answer: Result<ClientResponse, ClientError>, now: UnixTimestamp) -> Outcome {
    match answer {
        Ok(response) => {
            let status = response.status.as_u16();
            let done = response.status.is_success();
            let passing = matches!(status, 408 | 429 | 502..=504);
            Outcome {
                status,
                error: if done { 0 } else { status.into() },
                retry: passing.then(|| retry_after(&response, now)),
            }
        }
        Err(err) => {
            let error = err.error_type();
            // Whatever only the network or a lack of buffers prevented can work the next time.
            let passing = matches!(
                error,
                ErrorType::Timeout
                    | ErrorType::ConnectionRefused
                    | ErrorType::ConnectionLost
                    | ErrorType::Unreachable
                    | ErrorType::Io
                    | ErrorType::Dns
            ) || matches!(err, ClientError::PoolExhausted);
            Outcome {
                status: 0,
                error: error as u64,
                retry: passing.then_some(Duration::ZERO),
            }
        }
    }
}

/// How long the collector asks to be left alone, as seconds or as a date.
fn retry_after(response: &ClientResponse, now: UnixTimestamp) -> Duration {
    let value = response.header("retry-after").unwrap_or("");
    let date = parse_http_date_with_pivot(value.as_bytes(), now);
    let asked = match (value.parse::<u32>(), date) {
        (Ok(seconds), _) => Duration::from_secs_saturating(seconds.into()),
        (_, Ok(date)) => date.checked_duration_since(now).unwrap_or_default(),
        _ => Duration::ZERO,
    };
    asked.min(MAX_RETRY_AFTER)
}

/// Returns false if `stop` was set before that time came.
async fn sleep_until(ctx: ShardCtx<'_>, until: Instant, stop: Option<&AtomicBool>) -> bool {
    loop {
        let left = until.saturating_duration_since(ctx.now());
        if left.is_zero() {
            return true;
        }

        if is_set(stop) {
            return false;
        }

        let nap = if stop.is_some() {
            left.min(STOP_CHECK)
        } else {
            left
        };
        let _ = ctx.sleep(nap).await;
    }
}

fn is_set(stop: Option<&AtomicBool>) -> bool {
    stop.is_some_and(|stop| stop.load(Ordering::Acquire))
}

fn unix_nanos(at: UnixTimestamp) -> u64 {
    u64::try_from(at.as_nanos_i128()).unwrap_or(0)
}
