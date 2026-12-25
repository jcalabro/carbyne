//! Sends traces and metrics to an OpenTelemetry collector.

use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::{ByteBuf, FixedStr};
use carbyne_dns::DnsSocketFactory;
use carbyne_net::Uri;
use carbyne_ops::semconv::{
    EXPORTER_DURATION, ErrorType, METRIC_EXPORTER_EXPORTED, SPAN_EXPORTER_EXPORTED,
};
use carbyne_ops::{Backoff, BackoffConfig, JitterMode, ShardTelemetry, otlp};
use carbyne_rand::{SecureRng, Seed};
use carbyne_runtime::{ShardCtx, race};
use carbyne_time::{Clock, Duration, Instant, UnixTimestamp, parse_http_date_with_pivot};

use crate::client::{ClientError, ClientRequest, ClientResponse};
use crate::pool::{ConnPool, ConnPoolConfig, Origin, PoolIo};
use crate::types::{DEFAULT_MAX_HEADERS, Headers, WellKnownHeader};

const USER_AGENT: &str = concat!("OTel-OTLP-Exporter-Carbyne/", env!("CARGO_PKG_VERSION"));

/// How long the collector gets to answer one request.
const ATTEMPT_TIMEOUT: Duration = Duration::from_nanos(10_000_000_000);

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

/// How often a waiting exporter looks whether it should stop.
const STOP_CHECK: Duration = Duration::from_nanos(50_000_000);

/// Room for a response. A collector has little to say.
const RESPONSE_BYTES: usize = 16 * 1024;

/// Room for a request, whatever the configuration says. The largest span takes a quarter of it.
const MIN_REQUEST_BYTES: usize = 64 * 1024;

/// Where an [`OtlpExporter`] sends to, and when.
#[derive(Debug, Clone, Copy)]
pub struct OtlpConfig<'a> {
    seed: Seed,
    /// Path of the endpoint, without a slash at the end.
    prefix: &'a str,

    /// The collector, as [`Self::new`] found it in the endpoint. A host name needs
    /// [`PoolIo::with_dns`], and `https` needs [`PoolIo::with_tls`].
    pub origin: Origin<'a>,

    /// Sent along with every request, such as an API key. 62 at most.
    pub headers: Option<&'a Headers<'a, DEFAULT_MAX_HEADERS>>,

    /// Longest time that a finished span waits before it is sent.
    pub span_delay: Duration,

    /// Number of finished spans that are sent without waiting any longer. Also how many go into
    /// one request at most.
    pub span_batch: u32,

    /// Time from one report of all metrics to the next.
    pub metric_interval: Duration,

    /// How long to keep trying to send the same data before it is given up.
    pub timeout: Duration,

    /// Memory for one request, 64 KiB at least. What does not fit goes into the next request.
    pub request_bytes: usize,
}

impl<'a> OtlpConfig<'a> {
    /// `endpoint` is the base URL of a collector, such as `http://127.0.0.1:4318`. `None` if it
    /// is not an `http` or `https` URL.
    ///
    /// TLS keys come from `seed`, so it has to be a secret, such as [`Seed::from_os`]. All
    /// shards may share one configuration.
    #[must_use]
    pub fn new(seed: Seed, endpoint: &'a str) -> Option<Self> {
        let uri = Uri::parse(endpoint).ok()?;
        let origin = Origin::from_uri(&uri)?;
        if origin.host.is_empty() || uri.query().is_some() {
            return None;
        }

        Some(Self {
            seed,
            prefix: uri.path().trim_end_matches('/'),
            origin,
            headers: None,
            span_delay: Duration::from_nanos(5_000_000_000),
            span_batch: 512,
            metric_interval: Duration::from_nanos(60_000_000_000),
            timeout: Duration::from_nanos(30_000_000_000),
            request_bytes: 256 * 1024,
        })
    }
}

/// What an exporter sends, as a place in [`carbyne_ops::semconv::EXPORTERS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Spans,
    Metrics,
}

/// Sends one shard's spans, or the metrics of the whole process, to an OpenTelemetry collector
/// with OTLP over HTTP. [`Self::run`] does the work and is a task of its own.
///
/// Nothing ever waits for an exporter. While the collector does not answer, spans collect in the
/// shard's own memory until that is full, and new ones are then counted and dropped. Metrics are
/// totals, so the next report makes up for one that is lost.
///
/// It reports about itself as `otel.sdk.exporter.*`, but its requests get neither spans nor
/// `http.client` metrics, since those would cause requests in turn.
pub struct OtlpExporter<'a> {
    cfg: OtlpConfig<'a>,
    signal: Signal,
    tel: ShardTelemetry<'a>,
    target: &'a str,
    headers: Headers<'a, DEFAULT_MAX_HEADERS>,
    conns: ConnPool<'a>,
    rng: SecureRng,
    request: ByteBuf<'a>,
    response: ByteBuf<'a>,
    /// Not to send anything before.
    quiet_until: Instant,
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
        Self::new_in(arena, tel, cfg, Signal::Spans)
    }

    /// Sends the metrics of all shards. One shard should do that.
    pub fn metrics_in(
        arena: &mut Arena<'a>,
        tel: ShardTelemetry<'a>,
        cfg: OtlpConfig<'a>,
    ) -> Result<Self, AllocError> {
        Self::new_in(arena, tel, cfg, Signal::Metrics)
    }

    fn new_in(
        arena: &mut Arena<'a>,
        tel: ShardTelemetry<'a>,
        cfg: OtlpConfig<'a>,
        signal: Signal,
    ) -> Result<Self, AllocError> {
        let (path, domain) = match signal {
            Signal::Spans => ("/v1/traces", &b"otlp.spans"[..]),
            Signal::Metrics => ("/v1/metrics", &b"otlp.metrics"[..]),
        };
        arena.section("http.otlp");
        let room = arena.alloc_uninit(cfg.prefix.len() + path.len())?;
        let mut target = FixedStr::from_uninit_slice(room);
        let _ = target.try_push_str(cfg.prefix);
        let _ = target.try_push_str(path);

        let mut headers = Headers::new();
        let _ = headers.append_known(WellKnownHeader::ContentType, "application/x-protobuf");
        let _ = headers.append_known(WellKnownHeader::UserAgent, USER_AGENT);
        for h in cfg.headers.map_or(&[][..], Headers::as_slice) {
            let _ = headers.push(h.name, h.value);
        }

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
            target: target.into_str(),
            headers,
            conns: ConnPool::new_in(arena, conns)?,
            rng: SecureRng::from_seed(cfg.seed.derive(domain, shard)),
            request: ByteBuf::new_in(arena, cfg.request_bytes.max(MIN_REQUEST_BYTES))?,
            response: ByteBuf::new_in(arena, RESPONSE_BYTES)?,
            quiet_until: Instant::EPOCH,
        })
    }

    /// Sends until `stop` is set. Then it sends what is left, without trying anything twice, and
    /// returns. Set `stop` when the shard's servers are done, or the spans of their last requests
    /// are lost. For metrics, that means the servers of all shards.
    pub async fn run<F, C>(&mut self, io: PoolIo<'_, '_, '_, F, C>, stop: Option<&AtomicBool>)
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        match self.signal {
            Signal::Spans => {
                while self.wait_for_spans(io.ctx, stop).await {
                    self.send_spans(&io, stop).await;
                }

                self.send_spans(&io, stop).await;
            }
            Signal::Metrics => {
                let started = unix_nanos(io.clock.unix_now());
                let mut next = io.ctx.now().saturating_add(self.cfg.metric_interval);
                while sleep_until(io.ctx, next, stop).await {
                    self.send_metrics(&io, started, stop).await;
                    next = next.saturating_add(self.cfg.metric_interval);
                    next = next.max(io.ctx.now());
                }

                self.send_metrics(&io, started, stop).await;
            }
        }

        self.conns.close_all_idle(io.ctx, io.io_pool).await;
    }

    /// Waits for a full batch, but not longer than a span may have to wait. Returns false if
    /// `stop` is set.
    async fn wait_for_spans(&self, ctx: ShardCtx<'_>, stop: Option<&AtomicBool>) -> bool {
        let due = ctx.now().saturating_add(self.cfg.span_delay);
        let full = poll_fn(|cx| self.tel.poll_spans(self.cfg.span_batch, cx));
        let _ = race(full, sleep_until(ctx, due, stop)).await;
        !is_set(stop)
    }

    /// Sends the spans that have finished by now.
    async fn send_spans<F, C>(&mut self, io: &PoolIo<'_, '_, '_, F, C>, stop: Option<&AtomicBool>)
    where
        F: DnsSocketFactory + ?Sized,
        C: Clock + ?Sized,
    {
        let mut left = self.tel.finished_spans();
        while left > 0 && sleep_until(io.ctx, self.quiet_until, stop).await {
            self.request.clear();
            let batch = left.min(self.cfg.span_batch.max(1));
            let (now, unix_now) = (io.ctx.now(), io.clock.unix_now());
            let taken = self.tel.take_spans(batch, now, unix_now, &mut self.request);
            let Ok(taken) = taken else {
                // Not one span fits behind the resource. That will not change, but whoever
                // waits for this shard should not notice.
                let _ = sleep_until(io.ctx, now.saturating_add(ATTEMPT_TIMEOUT), stop).await;
                return;
            };

            left -= taken;
            if !self.export(io, taken, stop).await && is_set(stop) {
                return;
            }
        }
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
        while sleep_until(io.ctx, self.quiet_until, stop).await {
            self.request.clear();
            let points = export.fill(&mut self.request).unwrap_or(0);
            if points == 0 || !self.export(io, points, stop).await {
                return;
            }
        }
    }

    /// Sends the request until the collector takes it or it is time to give up. `count` spans or
    /// data points are in it. Returns whether they have arrived.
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
        let mut backoff = Backoff::new(BACKOFF);
        let last = loop {
            let left = deadline.saturating_duration_since(io.ctx.now());
            let request = ClientRequest::post(self.target, self.request.as_bytes())
                .headers(&self.headers)
                .timeout(left.min(ATTEMPT_TIMEOUT));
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
            let Some(asked) = outcome.retry else {
                break outcome;
            };

            let delay = backoff.next_delay(&mut self.rng).unwrap_or(BACKOFF.max);
            self.quiet_until = io.ctx.now().saturating_add(delay.max(asked));
            if self.quiet_until > deadline || !sleep_until(io.ctx, self.quiet_until, stop).await {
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
