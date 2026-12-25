//! `OTEL_*` variables, and where telemetry goes because of them.

use core::cell::RefCell;
use core::fmt::Write;

use carbyne_alloc::{Arena, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_collections::InlineVec;
use carbyne_http::{Headers, OtelEnv, OtlpConfig, OtlpExporter};
use carbyne_ops::{Registry, RegistryConfig, Sampler, ShardTelemetry};
use carbyne_prop::{PropRng, PropRunner};
use carbyne_rand::{SecureRng, Seed};
use carbyne_runtime::trace::{Level, OverflowPolicy, Tracer};
use carbyne_sys::{EnvEntry, ProcessArgs, ShardId};
use carbyne_time::ManualClock;
use carbyne_tls::{ClientPemFiles, TlsError, X509Error};

use crate::check;

/// What to set, and lines that [`describe`] then has to write.
type Case = (&'static [&'static str], &'static [&'static str]);

const CASES: [Case; 45] = [
    // The defaults of the specification.
    (
        &["PATH=/bin", "OTEL_SERVICE_NAME=", "OTEL_SDK_DISABLED"],
        &[
            "service -",
            "resource",
            "spans -",
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512",
            "metrics http://127.0.0.1:4318/v1/metrics 10000 60000",
            "logs http://127.0.0.1:4318/v1/logs 10000 1000 512",
            "ignored",
        ],
    ),
    // Its three examples of endpoints.
    (
        &["OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318"],
        &[
            "traces http://collector:4318/v1/traces 10000 5000 512",
            "metrics http://collector:4318/v1/metrics 10000 60000",
            "logs http://collector:4318/v1/logs 10000 1000 512",
        ],
    ),
    (
        &[
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://collector:4318",
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=https://collector.example.com/v1/metrics",
        ],
        &[
            "traces http://collector:4318/ 10000 5000 512",
            "metrics https://collector.example.com:443/v1/metrics 10000 60000",
            "logs http://127.0.0.1:4318/v1/logs 10000 1000 512",
            "ignored",
        ],
    ),
    (
        &[
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=https://collector.example.com/v1/metrics/",
            "OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318/mycollector/",
        ],
        &[
            "traces http://collector:4318/mycollector/v1/traces 10000 5000 512",
            "metrics https://collector.example.com:443/v1/metrics/ 10000 60000",
            "logs http://collector:4318/mycollector/v1/logs 10000 1000 512",
            "ignored",
        ],
    ),
    (
        &["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://LocalHost/in/?key=a/b#top"],
        &["logs http://127.0.0.1:80/in/?key=a/b 10000 1000 512"],
    ),
    // One that is no URL counts for nothing.
    (
        &[
            "OTEL_EXPORTER_OTLP_ENDPOINT= http://a:1 ",
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=collector:4317",
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=ftp://b/",
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://b?c",
        ],
        &[
            "traces http://a:1/v1/traces 10000 5000 512",
            "metrics http://a:1/v1/metrics 10000 60000",
            "logs http://a:1/v1/logs 10000 1000 512",
            "ignored OTEL_EXPORTER_OTLP_TRACES_ENDPOINT OTEL_EXPORTER_OTLP_METRICS_ENDPOINT \
             OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
        ],
    ),
    (
        &["OTEL_EXPORTER_OTLP_ENDPOINT=http://a/?b"],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512",
            "ignored OTEL_EXPORTER_OTLP_ENDPOINT",
        ],
    ),
    // Headers for one signal replace those for all.
    (
        &[
            "OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic%20YTpi==, x-a = 1=2 ,,",
            "OTEL_EXPORTER_OTLP_LOGS_HEADERS=x-b=",
        ],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512 \
             [authorization: Basic YTpi==] [x-a: 1=2]",
            "metrics http://127.0.0.1:4318/v1/metrics 10000 60000 \
             [authorization: Basic YTpi==] [x-a: 1=2]",
            "logs http://127.0.0.1:4318/v1/logs 10000 1000 512 [x-b: ]",
            "ignored",
        ],
    ),
    // Nobody can smuggle in another line.
    (
        &[
            "OTEL_EXPORTER_OTLP_HEADERS=x-a=1",
            "OTEL_EXPORTER_OTLP_TRACES_HEADERS=x-b=1,x-c=2%0d%0ax-d:3",
            "OTEL_EXPORTER_OTLP_METRICS_HEADERS=x b=1",
            "OTEL_EXPORTER_OTLP_LOGS_HEADERS=x-b",
        ],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512 [x-a: 1]",
            "metrics http://127.0.0.1:4318/v1/metrics 10000 60000 [x-a: 1]",
            "logs http://127.0.0.1:4318/v1/logs 10000 1000 512 [x-a: 1]",
            "ignored OTEL_EXPORTER_OTLP_TRACES_HEADERS OTEL_EXPORTER_OTLP_METRICS_HEADERS \
             OTEL_EXPORTER_OTLP_LOGS_HEADERS",
        ],
    ),
    (
        &[
            "OTEL_EXPORTER_OTLP_TRACES_HEADERS=x-a=%4",
            "OTEL_EXPORTER_OTLP_LOGS_HEADERS=x-a=%ff",
        ],
        &["ignored OTEL_EXPORTER_OTLP_TRACES_HEADERS OTEL_EXPORTER_OTLP_LOGS_HEADERS"],
    ),
    // The exporter's limit and that of what feeds it both hold. Zero means that there is none,
    // but one attempt still has to end.
    (
        &[
            "OTEL_EXPORTER_OTLP_TIMEOUT=20000",
            "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT=40000",
            "OTEL_BLRP_EXPORT_TIMEOUT=2000",
        ],
        &[
            "traces http://127.0.0.1:4318/v1/traces 30000 5000 512 attempt=40000",
            "metrics http://127.0.0.1:4318/v1/metrics 20000 60000 attempt=20000",
            "logs http://127.0.0.1:4318/v1/logs 2000 1000 512 attempt=20000",
            "ignored",
        ],
    ),
    (
        &[
            "OTEL_EXPORTER_OTLP_TIMEOUT=0",
            "OTEL_BSP_EXPORT_TIMEOUT=0",
            "OTEL_METRIC_EXPORT_TIMEOUT=70000",
        ],
        &[
            "traces http://127.0.0.1:4318/v1/traces 4294967295 5000 512",
            "metrics http://127.0.0.1:4318/v1/metrics 70000 60000",
            "logs http://127.0.0.1:4318/v1/logs 30000 1000 512",
        ],
    ),
    (
        &[
            "OTEL_BSP_SCHEDULE_DELAY=0",
            "OTEL_BSP_MAX_EXPORT_BATCH_SIZE=7",
            "OTEL_BSP_MAX_QUEUE_SIZE=99",
            "OTEL_BLRP_SCHEDULE_DELAY=8",
            "OTEL_BLRP_MAX_EXPORT_BATCH_SIZE=9",
            "OTEL_METRIC_EXPORT_INTERVAL=10",
        ],
        &[
            "spans 99",
            "traces http://127.0.0.1:4318/v1/traces 10000 0 7",
            "metrics http://127.0.0.1:4318/v1/metrics 10000 10",
            "logs http://127.0.0.1:4318/v1/logs 10000 8 9",
            "ignored",
        ],
    ),
    (
        &[
            "OTEL_EXPORTER_OTLP_TIMEOUT=-1",
            "OTEL_BSP_EXPORT_TIMEOUT=5s",
            "OTEL_BSP_SCHEDULE_DELAY=1.5",
            "OTEL_BSP_MAX_EXPORT_BATCH_SIZE=0",
            "OTEL_BSP_MAX_QUEUE_SIZE=0",
            "OTEL_METRIC_EXPORT_INTERVAL=99999999999",
        ],
        &[
            "spans -",
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512",
            "metrics http://127.0.0.1:4318/v1/metrics 10000 60000",
            "ignored OTEL_EXPORTER_OTLP_TIMEOUT OTEL_BSP_EXPORT_TIMEOUT OTEL_BSP_SCHEDULE_DELAY \
             OTEL_BSP_MAX_EXPORT_BATCH_SIZE OTEL_BSP_MAX_QUEUE_SIZE OTEL_METRIC_EXPORT_INTERVAL",
        ],
    ),
    // Which signals are sent at all.
    (
        &[
            "OTEL_TRACES_EXPORTER=none",
            "OTEL_METRICS_EXPORTER=prometheus",
            "OTEL_LOGS_EXPORTER=OTLP",
        ],
        &[
            "traces -",
            "metrics -",
            "logs http://127.0.0.1:4318/v1/logs 10000 1000 512",
            "ignored",
        ],
    ),
    (
        &[
            "OTEL_TRACES_EXPORTER=prometheus",
            "OTEL_METRICS_EXPORTER=Prometheus, otlp",
            "OTEL_LOGS_EXPORTER=console",
        ],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512",
            "metrics http://127.0.0.1:4318/v1/metrics 10000 60000",
            "logs http://127.0.0.1:4318/v1/logs 10000 1000 512",
            "ignored OTEL_TRACES_EXPORTER OTEL_LOGS_EXPORTER",
        ],
    ),
    (
        &["OTEL_SDK_DISABLED=True", "OTEL_TRACES_EXPORTER=otlp"],
        &["traces -", "metrics -", "logs -", "ignored"],
    ),
    (
        &["OTEL_SDK_DISABLED=1"],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512",
            "ignored OTEL_SDK_DISABLED",
        ],
    ),
    (
        &["OTEL_SDK_DISABLED=FALSE"],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512",
            "ignored",
        ],
    ),
    // The service, and what else there is to say about the process.
    (
        &["OTEL_RESOURCE_ATTRIBUTES=team=a%2Cb%3dc, service.name = shop ,host.name=,"],
        &["service shop", "resource team=a,b=c host.name=", "ignored"],
    ),
    (
        &[
            "OTEL_RESOURCE_ATTRIBUTES=service.name=shop",
            "OTEL_SERVICE_NAME=caf\u{e9}",
        ],
        &["service caf\u{e9}", "resource", "ignored"],
    ),
    (
        &["OTEL_RESOURCE_ATTRIBUTES=a=1,b=2,a=3,service.name=x,service.name=y"],
        &["service y", "resource b=2 a=3"],
    ),
    (
        &["OTEL_RESOURCE_ATTRIBUTES=service.name=shop,team"],
        &["service -", "resource", "ignored OTEL_RESOURCE_ATTRIBUTES"],
    ),
    (
        &["OTEL_RESOURCE_ATTRIBUTES=team=%zz"],
        &["resource", "ignored OTEL_RESOURCE_ATTRIBUTES"],
    ),
    (
        &["OTEL_RESOURCE_ATTRIBUTES==x"],
        &["resource", "ignored OTEL_RESOURCE_ATTRIBUTES"],
    ),
    (
        &["OTEL_RESOURCE_ATTRIBUTES=telemetry.sdk.name=x"],
        &["resource", "ignored OTEL_RESOURCE_ATTRIBUTES"],
    ),
    // Compression.
    (
        &[
            "OTEL_EXPORTER_OTLP_COMPRESSION=GZip",
            "OTEL_EXPORTER_OTLP_METRICS_COMPRESSION=none",
            "OTEL_EXPORTER_OTLP_LOGS_COMPRESSION=zstd",
        ],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512 gzip",
            "metrics http://127.0.0.1:4318/v1/metrics 10000 60000",
            "logs http://127.0.0.1:4318/v1/logs 10000 1000 512 gzip",
            "ignored OTEL_EXPORTER_OTLP_LOGS_COMPRESSION",
        ],
    ),
    // Certificates. Each file for one signal replaces only its counterpart for all.
    (
        &[
            "OTEL_EXPORTER_OTLP_CERTIFICATE=/ca.pem",
            "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE= /a b.pem ",
            "OTEL_EXPORTER_OTLP_CLIENT_KEY=/a.key",
            "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE=/logs.pem",
            "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE=/m.pem",
            "OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY=/m.key",
        ],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512 \
             roots=/ca.pem cert=/a b.pem key=/a.key",
            "metrics http://127.0.0.1:4318/v1/metrics 10000 60000 \
             roots=/ca.pem cert=/m.pem key=/m.key",
            "logs http://127.0.0.1:4318/v1/logs 10000 1000 512 \
             roots=/logs.pem cert=/a b.pem key=/a.key",
            "ignored",
        ],
    ),
    (
        &["OTEL_EXPORTER_OTLP_CERTIFICATE=/a\0b"],
        &[
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512",
            "ignored OTEL_EXPORTER_OTLP_CERTIFICATE",
        ],
    ),
    (&["OTEL_PROPAGATORS=TraceContext"], &["ignored"]),
    // What carbyne does not do.
    (
        &["OTEL_PROPAGATORS=tracecontext,baggage"],
        &["ignored OTEL_PROPAGATORS"],
    ),
    (
        &[
            "OTEL_EXPORTER_OTLP_PROTOCOL=grpc",
            "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=HTTP/protobuf",
        ],
        &["ignored OTEL_EXPORTER_OTLP_PROTOCOL"],
    ),
    (
        &[
            "OTEL_EXPORTER_OTLP_ENDPONT=http://a",
            "OTEL_EXPORTER_OTLP_ENDPOINT_=http://a",
            "OTEL_EXPORTER_OTLP_INSECURE=true",
            "OTEL_SERVICE_NAME=a",
            "OTEL_SERVICE_NAME=b",
            "MY_OTEL_SERVICE_NAME=c",
        ],
        &[
            "service a",
            "traces http://127.0.0.1:4318/v1/traces 10000 5000 512",
            "ignored OTEL_EXPORTER_OTLP_ENDPONT OTEL_EXPORTER_OTLP_ENDPOINT_ \
             OTEL_EXPORTER_OTLP_INSECURE OTEL_SERVICE_NAME",
        ],
    ),
    // Samplers, by what they are the same as.
    (&[], &["sampler -"]),
    (
        &["OTEL_TRACES_SAMPLER=always_on"],
        &["sampler ratio 1", "ignored"],
    ),
    (
        &["OTEL_TRACES_SAMPLER=always_off"],
        &["sampler ratio 0", "ignored"],
    ),
    (
        &["OTEL_TRACES_SAMPLER=parentbased_always_on"],
        &["sampler parent_or_ratio 1", "ignored"],
    ),
    (
        &["OTEL_TRACES_SAMPLER=ParentBased_Always_Off"],
        &["sampler parent_or_ratio 0", "ignored"],
    ),
    (
        &["OTEL_TRACES_SAMPLER=traceidratio"],
        &["sampler ratio 1", "ignored"],
    ),
    (
        &[
            "OTEL_TRACES_SAMPLER_ARG=0.25",
            "OTEL_TRACES_SAMPLER=traceidratio",
        ],
        &["sampler ratio 0.25", "ignored"],
    ),
    (
        &[
            "OTEL_TRACES_SAMPLER=parentbased_traceidratio",
            "OTEL_TRACES_SAMPLER_ARG=0.25",
        ],
        &["sampler parent_or_ratio 0.25", "ignored"],
    ),
    (
        &[
            "OTEL_TRACES_SAMPLER=parentbased_traceidratio",
            "OTEL_TRACES_SAMPLER_ARG=1.25",
        ],
        &[
            "sampler parent_or_ratio 1",
            "ignored OTEL_TRACES_SAMPLER_ARG",
        ],
    ),
    (
        &[
            "OTEL_TRACES_SAMPLER=traceidratio",
            "OTEL_TRACES_SAMPLER_ARG=nan",
        ],
        &["sampler ratio 1", "ignored OTEL_TRACES_SAMPLER_ARG"],
    ),
    (
        &[
            "OTEL_TRACES_SAMPLER=always_off",
            "OTEL_TRACES_SAMPLER_ARG=0.25",
        ],
        &["sampler ratio 0", "ignored OTEL_TRACES_SAMPLER_ARG"],
    ),
    (
        &["OTEL_TRACES_SAMPLER=parentbased_jaeger_remote"],
        &["sampler -", "ignored OTEL_TRACES_SAMPLER"],
    ),
];

const SHARES: [f64; 3] = [0.0, 0.25, 1.0];

#[derive(Clone, Copy)]
struct Setup<'a> {
    tel: ShardTelemetry<'a>,
    log: &'a RefCell<Tracer<'a, ManualClock>>,
}

fn read<'a>(arena: &mut Arena<'a>, entries: &[&'a [u8]]) -> Option<OtelEnv<'a>> {
    let entries = entries.iter().map(|raw| EnvEntry::new(raw));
    OtelEnv::read_in(arena, entries).ok()
}

/// Writes a line about each signal: where an exporter sends it to, the timeout, the delay, the
/// size of a batch, the headers, and then what differs from the default.
fn describe_signal<'a>(
    arena: &mut Arena<'a>,
    setup: Setup<'a>,
    signal: &str,
    cfg: Option<OtlpConfig<'a>>,
    out: &mut ByteBuf<'_>,
) -> Option<()> {
    let Some(mut cfg) = cfg else {
        return writeln!(out, "{signal} -").ok();
    };
    let origin = cfg.origin;
    cfg.origin.tls = false;
    cfg.request_bytes = 0;
    let rng = &mut SecureRng::from_seed(Seed::from_u64(1));
    let (exporter, delay, batch) = match signal {
        "traces" => (
            OtlpExporter::spans_in(arena, setup.tel, cfg, rng),
            cfg.span_delay,
            Some(cfg.span_batch),
        ),
        "metrics" => (
            OtlpExporter::metrics_in(arena, setup.tel, cfg, rng),
            cfg.metric_interval,
            None,
        ),
        _ => (
            OtlpExporter::logs_in(arena, setup.tel, cfg, setup.log, rng),
            cfg.log_delay,
            Some(cfg.log_batch),
        ),
    };
    let mut debug = ByteBuf::new_in(arena, 512).ok()?;
    write!(debug, "{:?}", exporter.ok()?).ok()?;
    let debug = core::str::from_utf8(debug.as_bytes()).ok()?;
    let target = debug.split_once("target: \"")?.1.split_once('"')?.0;
    let scheme = if origin.tls { "https" } else { "http" };
    let (timeout, delay) = (cfg.timeout.as_millis(), delay.as_millis());
    write!(
        out,
        "{signal} {scheme}://{}:{}{target} {timeout} {delay}",
        origin.host, origin.port
    )
    .ok()?;
    if let Some(batch) = batch {
        write!(out, " {batch}").ok()?;
    }

    for header in cfg.headers.map_or(&[][..], |headers| headers.as_slice()) {
        let (name, value) = (header.name.as_str(), header.value.as_str()?);
        write!(out, " [{}: {value}]", LowerCase(name)).ok()?;
    }

    if cfg.gzip {
        write!(out, " gzip").ok()?;
    }

    let attempt = cfg.request_timeout.as_millis();
    if attempt != 10_000 {
        write!(out, " attempt={attempt}").ok()?;
    }

    let ClientPemFiles { roots, cert, key } = cfg.tls_files;
    for (name, file) in [("roots", roots), ("cert", cert), ("key", key)] {
        if let Some(file) = file {
            write!(out, " {name}={}", file.to_str().ok()?).ok()?;
        }
    }

    writeln!(out).ok()
}

struct LowerCase<'a>(&'a str);

impl core::fmt::Display for LowerCase<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0
            .chars()
            .try_for_each(|c| f.write_char(c.to_ascii_lowercase()))
    }
}

/// Writes everything there is to know about `env`, a line for each part.
fn describe<'a>(arena: &mut Arena<'a>, env: &OtelEnv<'a>, out: &mut ByteBuf<'_>) -> Option<()> {
    let telemetry = Registry::new_in(arena, RegistryConfig::new("env", 1))
        .and_then(Registry::finish)
        .ok()?;
    let clock = ManualClock::at_epoch();
    let log = Tracer::new_in(arena, 512, clock, Level::Info, OverflowPolicy::DropOldest).ok()?;
    let setup = Setup {
        tel: telemetry.claim(ShardId::ZERO)?,
        log: arena.alloc_val(RefCell::new(log)).ok()?,
    };

    writeln!(out, "service {}", env.service.unwrap_or("-")).ok()?;
    write!(out, "resource").ok()?;
    let resource = env.resource_in(arena, &[]).ok()?;
    // They come in reverse, which nobody has to care about.
    for (key, value) in resource.iter().rev() {
        write!(out, " {key}={value}").ok()?;
    }

    let known = SHARES.iter().flat_map(|&share| {
        [
            ("ratio", share, Sampler::ratio(share)),
            ("parent_or_ratio", share, Sampler::parent_or_ratio(share)),
        ]
    });
    match env.sampler {
        None => write!(out, "\nsampler -"),
        Some(sampler) => match { known }.find(|(.., other)| *other == sampler) {
            Some((name, share, _)) => write!(out, "\nsampler {name} {share}"),
            None => write!(out, "\nsampler {sampler:?}"),
        },
    }
    .ok()?;
    match env.max_spans {
        None => writeln!(out, "\nspans -"),
        Some(count) => writeln!(out, "\nspans {count}"),
    }
    .ok()?;
    describe_signal(arena, setup, "traces", env.traces, out)?;
    describe_signal(arena, setup, "metrics", env.metrics, out)?;
    describe_signal(arena, setup, "logs", env.logs, out)?;
    write!(out, "ignored").ok()?;
    for name in env.ignored {
        write!(out, " {name}").ok()?;
    }

    writeln!(out).ok()
}

pub(crate) fn test_otel_env(args: ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(4 * 1024 * 1024, &args).map_err(|_| 1500)?;
    let mut arena = map.arena();
    for (i, (set, want)) in CASES.iter().enumerate() {
        let mut scope = arena.checkpoint();
        let mut entries = InlineVec::<&[u8], 8>::new();
        for raw in *set {
            let _ = entries.try_push(raw.as_bytes()).map_err(|_| 1501)?;
        }

        let env = read(&mut scope, entries.as_slice()).ok_or(1502)?;
        let mut out = ByteBuf::new_in(&mut scope, 4_096).map_err(|_| 1501)?;
        describe(&mut scope, &env, &mut out).ok_or(1503)?;
        let got = core::str::from_utf8(out.as_bytes()).map_err(|_| 1503)?;
        for want in *want {
            if !got.lines().any(|line| line == *want) {
                let mut raw = [const { core::mem::MaybeUninit::<u8>::uninit() }; 4096];
                let mut text = ByteBuf::from_uninit_slice(&mut raw);
                let _ = writeln!(text, "case {i} lacks {want:?}:\n{got}");
                let _ = carbyne_sys::write_stderr_all(text.as_bytes());
                return Err(1504);
            }
        }
    }

    test_merging(&mut arena.checkpoint())?;
    test_limits(&mut arena.checkpoint())?;
    test_files(&mut arena.checkpoint())?;

    let mut runner = PropRunner::new(args, "carbyne-http", "http_suite");
    let run = runner.check("otel_env_ignored", 200, 2, |rng| {
        check_ignored(&mut arena.checkpoint(), rng)
    });
    run.map_err(|_| 1505)
}

/// What the program says about itself wins over the environment, and a registry takes the result.
fn test_merging(arena: &mut Arena<'_>) -> Result<(), i32> {
    let raw: &[u8] = b"OTEL_RESOURCE_ATTRIBUTES=team=blue,service.version=0,zone_id=1";
    let env = read(arena, &[raw]).ok_or(1510)?;
    let own = [("service.version", "1.4.2"), ("zone.id", "2")];
    let all = env.resource_in(arena, &own).map_err(|_| 1510)?;
    check(all == [own[0], own[1], ("team", "blue")], 1511)?;

    let mut cfg = RegistryConfig::new("env", 1);
    cfg.resource = all;
    check(Registry::new_in(arena, cfg).is_ok(), 1512)
}

/// Values that are too long to write down above.
fn test_limits(arena: &mut Arena<'_>) -> Result<(), i32> {
    for (count, fits) in [(61, true), (62, false)] {
        let mut scope = arena.checkpoint();
        let mut raw = ByteBuf::new_in(&mut scope, 4_096).map_err(|_| 1515)?;
        let _ = write!(raw, "OTEL_EXPORTER_OTLP_HEADERS=x-0=0");
        for i in 1..count {
            let _ = write!(raw, ",x-{i}={i}");
        }

        let raw = &*raw.into_slice();
        let not_text: &[u8] = b"OTEL_SERVICE_NAME=\xff";
        let env = read(&mut scope, &[raw, not_text]).ok_or(1515)?;
        let headers = env.logs.and_then(|cfg| cfg.headers);
        check(headers.map(Headers::len) == fits.then_some(count), 1516)?;
        check(env.service.is_none(), 1517)?;
        let ignored = ["OTEL_EXPORTER_OTLP_HEADERS", "OTEL_SERVICE_NAME"];
        check(env.ignored == &ignored[usize::from(fits)..], 1518)?;
    }

    // Too little memory is an error, not a variable that goes missing.
    let mut scope = arena
        .split(256, carbyne_alloc::Align::of::<u64>())
        .map_err(|_| 1519)?;
    let raw: &[u8] = b"OTEL_EXPORTER_OTLP_HEADERS=x=1";
    check(read(&mut scope, &[raw]).is_none(), 1519)
}

/// Only `https` looks at the files, and says so if it cannot.
fn test_files(arena: &mut Arena<'_>) -> Result<(), i32> {
    let env = read(
        arena,
        &[
            b"OTEL_EXPORTER_OTLP_CERTIFICATE=/no/such/file",
            b"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=https://collector/",
        ],
    )
    .ok_or(1580)?;
    let (traces, logs) = env.traces.zip(env.logs).ok_or(1580)?;
    let scratch = &mut [0; 64];
    check(matches!(logs.tls_in(arena, scratch), Ok(None)), 1581)?;
    let failed = traces.tls_in(arena, scratch).err();
    check(
        failed == Some(TlsError::X509(X509Error::FileUnreadable)),
        1582,
    )
}

/// To ignore a variable means to do exactly what happens without it.
fn check_ignored(arena: &mut Arena<'_>, rng: &mut PropRng) -> Result<(), i32> {
    const NAMES: [&str; 16] = [
        "OTEL_SDK_DISABLED",
        "OTEL_SERVICE_NAME",
        "OTEL_RESOURCE_ATTRIBUTES",
        "OTEL_TRACES_SAMPLER",
        "OTEL_TRACES_SAMPLER_ARG",
        "OTEL_METRICS_EXPORTER",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_HEADERS",
        "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
        "OTEL_EXPORTER_OTLP_METRICS_TIMEOUT",
        "OTEL_EXPORTER_OTLP_COMPRESSION",
        "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION",
        "OTEL_EXPORTER_OTLP_CLIENT_KEY",
        "OTEL_PROPAGATORS",
        "OTEL_BSP_MAX_QUEUE_SIZE",
    ];
    const PIECES: [&str; 29] = [
        "true",
        "http://",
        "https://",
        "h",
        ":",
        "80",
        "/",
        "?",
        "#",
        "a",
        "=",
        ",",
        " ",
        "%",
        "%41",
        "%0a",
        "%ff",
        "0",
        "1",
        ".",
        "service.name",
        "otlp",
        "none",
        "always_on",
        "traceidratio",
        "tracecontext",
        "gzip",
        "\0",
        "\u{e9}",
    ];

    let mut raw: InlineVec<ByteBuf<'_>, 8> = InlineVec::new();
    for _ in 0..rng.range_usize(8) {
        let mut entry = ByteBuf::new_in(arena, 256).map_err(|_| 1)?;
        let name = rng.choose(&NAMES).ok_or(1)?;
        let _ = write!(entry, "{name}=");
        for _ in 0..rng.range_usize(8) {
            let _ = write!(entry, "{}", rng.choose(&PIECES).ok_or(1)?);
        }

        let _ = raw.try_push(entry).map_err(|_| 1)?;
    }

    let mut all = InlineVec::<&[u8], 8>::new();
    for entry in raw.as_slice() {
        let _ = all.try_push(entry.as_bytes()).map_err(|_| 1)?;
    }

    let mut scope = arena.checkpoint();
    let env = read(&mut scope, all.as_slice()).ok_or(2)?;
    let mut kept = InlineVec::<&[u8], 8>::new();
    for (i, entry) in all.as_slice().iter().enumerate() {
        let name = EnvEntry::new(entry).key();
        let is_same = |other: &&&[u8]| {
            let other = EnvEntry::new(other);
            other.key() == name && other.value().is_some_and(|v| !v.trim_ascii().is_empty())
        };
        // Only the first of those with the same name can count.
        let count = all.as_slice().iter().filter(is_same).count();
        let ignored = env.ignored.iter().filter(|n| n.as_bytes() == name).count();
        check(ignored == count || ignored + 1 == count, 3)?;
        if ignored < count && all.as_slice()[..i].iter().filter(is_same).count() == 0 {
            let _ = kept.try_push(entry).map_err(|_| 1)?;
        }
    }

    let again = read(&mut scope, kept.as_slice()).ok_or(4)?;
    check(again.ignored.is_empty(), 5)?;
    let mut texts = [
        ByteBuf::new_in(&mut scope, 4_096).map_err(|_| 6)?,
        ByteBuf::new_in(&mut scope, 4_096).map_err(|_| 6)?,
    ];
    for (env, text) in [env, again].iter().zip(&mut texts) {
        let mut known = *env;
        known.ignored = &[];
        describe(&mut scope, &known, text).ok_or(7)?;
    }

    check(texts[0].as_bytes() == texts[1].as_bytes(), 8)
}
