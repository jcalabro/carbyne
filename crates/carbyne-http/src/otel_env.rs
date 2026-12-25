//! Settings from the standard `OTEL_*` environment variables.

use core::ffi::CStr;

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::ByteBuf;
use carbyne_encoding::percent;
use carbyne_ops::{RegistryConfig, Sampler};
use carbyne_rand::Seed;
use carbyne_sys::EnvEntry;
use carbyne_time::Duration;
use carbyne_tls::ClientPemFiles;

use crate::otlp::{MAX_OTLP_HEADERS, OtlpConfig};
use crate::types::{DEFAULT_MAX_HEADERS, Headers};

/// Default of `OTEL_BSP_EXPORT_TIMEOUT` and its like, which limit the exporter's own timeout.
const PROCESSOR_TIMEOUT: Duration = Duration::from_nanos(30_000_000_000);

/// What a timeout of zero stands for: 49 days.
const NO_LIMIT: Duration = Duration::from_nanos(u32::MAX as u64 * 1_000_000);

/// What the standard `OTEL_*` environment variables ask for.
///
/// carbyne never looks at them by itself. Read them once with [`Self::read_in`], and pass on what
/// you want to leave to whoever starts the process:
///
/// ```ignore
/// let otel = OtelEnv::read_in(&mut arena, seed, args.envs())?;
/// let mut cfg = RegistryConfig::new(otel.service.unwrap_or("shop"), shards);
/// cfg.resource = otel.resource_in(&mut arena, &[("service.version", "1.4.2")])?;
/// ```
///
/// These have an effect, with `TRACES`, `METRICS`, or `LOGS` for `*`:
///
/// - `OTEL_SDK_DISABLED`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`
/// - `OTEL_TRACES_SAMPLER` (all but the `jaeger_remote` and `xray` ones) and
///   `OTEL_TRACES_SAMPLER_ARG`
/// - `OTEL_*_EXPORTER`: `otlp` or `none`, and `prometheus` for metrics
/// - `OTEL_EXPORTER_OTLP_ENDPOINT`, `_HEADERS`, `_TIMEOUT`, `_COMPRESSION`, `_CERTIFICATE`,
///   `_CLIENT_CERTIFICATE`, `_CLIENT_KEY`, and `_PROTOCOL` (only `http/protobuf`), also as
///   `OTEL_EXPORTER_OTLP_*_ENDPOINT` and so on. The files are for [`OtlpConfig::tls_in`]
/// - `OTEL_BSP_SCHEDULE_DELAY`, `_EXPORT_TIMEOUT`, `_MAX_EXPORT_BATCH_SIZE`, `_MAX_QUEUE_SIZE`
/// - `OTEL_BLRP_SCHEDULE_DELAY`, `_EXPORT_TIMEOUT`, `_MAX_EXPORT_BATCH_SIZE`
/// - `OTEL_METRIC_EXPORT_INTERVAL`, `_TIMEOUT`
/// - `OTEL_PROPAGATORS` (only `tracecontext`)
///
/// The three `_EXPORT_TIMEOUT`s are 30 seconds unless set, and no other timeout can exceed them.
#[derive(Debug, Clone, Copy)]
pub struct OtelEnv<'a> {
    /// Name of this service.
    pub service: Option<&'a str>,

    /// Which traces to record. The standard records all of them if nothing is set, as
    /// [`Sampler::parent_or_ratio`] with 1.0 does.
    pub sampler: Option<Sampler>,

    /// For [`carbyne_ops::TraceConfig::max_spans`], so it counts for each shard.
    pub max_spans: Option<u32>,

    /// Where to send traces, `None` if they are not wanted. Without any variables, that is a
    /// collector on this machine. The same goes for the other two.
    pub traces: Option<OtlpConfig<'a>>,
    pub metrics: Option<OtlpConfig<'a>>,
    pub logs: Option<OtlpConfig<'a>>,

    /// Names of all `OTEL_*` variables without an effect, because the value makes no sense or
    /// carbyne does not know the variable. Tell someone. The values may be secrets.
    pub ignored: &'a [&'a str],

    resource: &'a [(&'a str, &'a str)],
}

impl<'a> OtelEnv<'a> {
    /// Reads the variables among `envs`, which is [`carbyne_sys::ProcessArgs::envs`]. `seed` is
    /// that of [`OtlpConfig::new`].
    pub fn read_in(
        arena: &mut Arena<'a>,
        seed: Seed,
        envs: impl Iterator<Item = EnvEntry<'a>> + Clone,
    ) -> Result<Self, AllocError> {
        let mut found = envs.filter_map(Var::from_entry);
        let count = found.clone().count();
        let mut vars = Vars(arena.alloc_with(count, |_| found.next().unwrap_or_default())?);

        let enabled = vars.get(["OTEL_SDK_DISABLED"], flag) != Some(true);
        let resource = vars
            .get(["OTEL_RESOURCE_ATTRIBUTES"], |raw| {
                attributes_in(arena, raw).transpose()
            })
            .transpose()?
            .unwrap_or(&[]);
        let named = resource.iter().rfind(|(key, _)| *key == SERVICE_NAME);
        let service = vars
            .get(["OTEL_SERVICE_NAME"], Some)
            .or_else(|| named.map(|(_, name)| *name));
        let sampler = sampler(&mut vars);
        let _ = vars.get(["OTEL_PROPAGATORS"], |v| only(v, "tracecontext"));
        let max_spans = vars.get(["OTEL_BSP_MAX_QUEUE_SIZE"], count_of);

        let mut all = OtlpConfig::local(seed);
        for (name, delay) in [
            ("OTEL_BSP_SCHEDULE_DELAY", &mut all.span_delay),
            ("OTEL_BLRP_SCHEDULE_DELAY", &mut all.log_delay),
            ("OTEL_METRIC_EXPORT_INTERVAL", &mut all.metric_interval),
        ] {
            *delay = vars.get([name], millis).unwrap_or(*delay);
        }

        for (name, batch) in [
            ("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", &mut all.span_batch),
            ("OTEL_BLRP_MAX_EXPORT_BATCH_SIZE", &mut all.log_batch),
        ] {
            *batch = vars.get([name], count_of).unwrap_or(*batch);
        }

        let all = otlp_in(&mut vars, arena, "", all)?;
        let mut signal = |signal: &str, limit: &str| {
            let mut cfg = otlp_in(&mut vars, arena, signal, all)?;
            let limit = vars.get([limit], timeout).unwrap_or(PROCESSOR_TIMEOUT);
            cfg.timeout = cfg.timeout.min(limit);
            let exports = vars.get(["OTEL_", signal, "EXPORTER"], |list| {
                has_otlp(list, signal == "METRICS_")
            });
            Ok((enabled && exports.unwrap_or(true)).then_some(cfg))
        };
        let traces = signal("TRACES_", "OTEL_BSP_EXPORT_TIMEOUT")?;
        let metrics = signal("METRICS_", "OTEL_METRIC_EXPORT_TIMEOUT")?;
        let logs = signal("LOGS_", "OTEL_BLRP_EXPORT_TIMEOUT")?;

        let mut ignored = vars.0.iter().filter(|var| !var.used).map(|var| var.name);
        let count = ignored.clone().count();
        Ok(Self {
            service,
            sampler,
            max_spans,
            traces,
            metrics,
            logs,
            ignored: arena.alloc_with(count, |_| ignored.next().unwrap_or_default())?,
            resource,
        })
    }

    /// `own` and the attributes from `OTEL_RESOURCE_ATTRIBUTES`, for [`RegistryConfig::resource`].
    /// Where both have the same one, `own` wins, as the standard asks.
    pub fn resource_in(
        &self,
        arena: &mut Arena<'a>,
        own: &[(&'a str, &'a str)],
    ) -> Result<&'a [(&'a str, &'a str)], AllocError> {
        let most = own.len() + self.resource.len();
        let all = arena.alloc_with(most, |i| own.get(i).copied().unwrap_or_default())?;
        let mut len = own.len();
        // From the back, since the last of two equal keys counts.
        for &(key, value) in self.resource.iter().rev() {
            let mut cfg = RegistryConfig::new("", 1);
            cfg.resource = all.get(..len).unwrap_or(&[]);
            if cfg.accepts(key)
                && let Some(next) = all.get_mut(len)
            {
                *next = (key, value);
                len += 1;
            }
        }

        Ok(all.get(..len).unwrap_or(&[]))
    }
}

const SERVICE_NAME: &str = "service.name";

#[derive(Clone, Copy, Default)]
struct Var<'a> {
    name: &'a str,
    /// `None` if it is not UTF-8.
    value: Option<&'a str>,
    used: bool,
}

impl<'a> Var<'a> {
    /// `None` if this is not for us, or empty, which means the same as unset.
    fn from_entry(entry: EnvEntry<'a>) -> Option<Self> {
        let name = str::from_utf8(entry.key()).ok()?;
        let value = entry.value()?.trim_ascii();
        (name.starts_with("OTEL_") && !value.is_empty()).then(|| Self {
            name,
            value: str::from_utf8(value).ok(),
            used: false,
        })
    }
}

struct Vars<'a, 'v>(&'v mut [Var<'a>]);

impl<'a> Vars<'a, '_> {
    /// What `read` makes of the variable whose name consists of these parts. `None` if there is
    /// none, or if `read` rejects it, and then it counts as ignored.
    fn get<T, const N: usize>(
        &mut self,
        name: [&str; N],
        read: impl FnOnce(&'a str) -> Option<T>,
    ) -> Option<T> {
        let var = self.0.iter_mut().find(|var| {
            let rest = name
                .iter()
                .try_fold(var.name, |rest, part| rest.strip_prefix(part));
            rest == Some("")
        })?;
        let got = read(var.value?)?;
        var.used = true;
        Some(got)
    }
}

/// `cfg` with the changes that `OTEL_EXPORTER_OTLP_*` make for one signal, or for all of them if
/// `signal` is empty.
fn otlp_in<'a>(
    vars: &mut Vars<'a, '_>,
    arena: &mut Arena<'a>,
    signal: &str,
    mut cfg: OtlpConfig<'a>,
) -> Result<OtlpConfig<'a>, AllocError> {
    let name = |option| ["OTEL_EXPORTER_OTLP_", signal, option];
    let found = vars.get(name("ENDPOINT"), |url| {
        if signal.is_empty() {
            cfg.with_endpoint(url)
        } else {
            cfg.with_url(url)
        }
    });
    cfg = found.unwrap_or(cfg);
    let headers = vars.get(name("HEADERS"), |raw| headers_in(arena, raw).transpose());
    cfg.headers = headers.transpose()?.or(cfg.headers);
    if let Some(limit) = vars.get(name("TIMEOUT"), timeout) {
        cfg.timeout = limit;
        // Whoever raises it may have a slow collector. But no limit at all is about giving up.
        if limit != NO_LIMIT {
            cfg.request_timeout = cfg.request_timeout.max(limit);
        }
    }

    let gzip = [("gzip", true), ("none", false)];
    cfg.gzip = vars
        .get(name("COMPRESSION"), |v| one_of(v, gzip))
        .unwrap_or(cfg.gzip);
    let _ = vars.get(name("PROTOCOL"), |v| only(v, "http/protobuf"));

    let ClientPemFiles { roots, cert, key } = &mut cfg.tls_files;
    for (option, file) in [
        ("CERTIFICATE", roots),
        ("CLIENT_CERTIFICATE", cert),
        ("CLIENT_KEY", key),
    ] {
        let path = vars.get(name(option), |path| path_in(arena, path).transpose());
        *file = path.transpose()?.or(*file);
    }

    Ok(cfg)
}

fn sampler(vars: &mut Vars<'_, '_>) -> Option<Sampler> {
    const PARENT_BASED: &str = "parentbased_";

    let (make, share) = vars.get(["OTEL_TRACES_SAMPLER"], |name| {
        let (make, root): (fn(f64) -> Sampler, _) = match name.split_at_checked(PARENT_BASED.len())
        {
            Some((start, root)) if start.eq_ignore_ascii_case(PARENT_BASED) => {
                (Sampler::parent_or_ratio, root)
            }
            _ => (Sampler::ratio, name),
        };
        let shares = [
            ("always_on", Some(1.0)),
            ("always_off", Some(0.0)),
            ("traceidratio", None),
        ];
        let (_, share) = shares
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(root))?;
        Some((make, share))
    })?;
    let share = share.unwrap_or_else(|| {
        let arg = vars.get(["OTEL_TRACES_SAMPLER_ARG"], |raw| {
            let share: f64 = raw.parse().ok()?;
            (0.0..=1.0).contains(&share).then_some(share)
        });
        arg.unwrap_or(1.0)
    });
    Some(make(share))
}

/// Whether a list of exporters contains the one there is. `None` if one of them is unknown.
fn has_otlp(list: &str, metrics: bool) -> Option<bool> {
    let mut found = false;
    for name in list.split(',').map(str::trim) {
        let is = |other| name.eq_ignore_ascii_case(other);
        found |= is("otlp");
        if !is("otlp") && !is("none") && (!metrics || !is("prometheus")) {
            return None;
        }
    }

    Some(found)
}

fn one_of<T>(raw: &str, choices: [(&str, T); 2]) -> Option<T> {
    choices
        .into_iter()
        .find_map(|(name, value)| name.eq_ignore_ascii_case(raw).then_some(value))
}

/// Where there is one choice, the only question is whether it was asked for.
fn only(raw: &str, choice: &str) -> Option<()> {
    raw.eq_ignore_ascii_case(choice).then_some(())
}

fn flag(raw: &str) -> Option<bool> {
    one_of(raw, [("true", true), ("false", false)])
}

fn millis(raw: &str) -> Option<Duration> {
    let ms: u32 = raw.parse().ok()?;
    Some(Duration::from_millis_saturating(ms.into()))
}

fn timeout(raw: &str) -> Option<Duration> {
    millis(raw).map(|limit| if limit.is_zero() { NO_LIMIT } else { limit })
}

fn count_of(raw: &str) -> Option<u32> {
    raw.parse().ok().filter(|&count| count > 0)
}

fn path_in<'a>(arena: &mut Arena<'a>, raw: &str) -> Result<Option<&'a CStr>, AllocError> {
    let path = arena.alloc_zeroed::<u8>(raw.len() + 1)?;
    if let Some(start) = path.get_mut(..raw.len()) {
        start.copy_from_slice(raw.as_bytes());
    }

    Ok(CStr::from_bytes_with_nul(path).ok())
}

fn attributes_in<'a>(
    arena: &mut Arena<'a>,
    raw: &'a str,
) -> Result<Option<&'a [(&'a str, &'a str)]>, AllocError> {
    let empty = RegistryConfig::new("", 1);
    let pairs = pairs_in(arena, raw)?;
    Ok(pairs.filter(|pairs| {
        pairs
            .iter()
            .all(|(key, _)| *key == SERVICE_NAME || empty.accepts(key))
    }))
}

fn headers_in<'a>(
    arena: &mut Arena<'a>,
    raw: &'a str,
) -> Result<Option<&'a Headers<'a, DEFAULT_MAX_HEADERS>>, AllocError> {
    let Some(pairs) = pairs_in(arena, raw)? else {
        return Ok(None);
    };
    let mut headers = Headers::new();
    for (name, value) in pairs {
        if headers.len() == MAX_OTLP_HEADERS || headers.append(name, value).is_err() {
            return Ok(None);
        }
    }

    Ok(Some(arena.alloc_val(headers)?))
}

/// Reads `key1=value1,key2=value2` with percent escapes. `None` if any part of it is malformed.
fn pairs_in<'a>(
    arena: &mut Arena<'a>,
    raw: &'a str,
) -> Result<Option<&'a [(&'a str, &'a str)]>, AllocError> {
    let parts = raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty());
    let pairs = arena.alloc_with(parts.clone().count(), |_| ("", ""))?;
    for (pair, part) in pairs.iter_mut().zip(parts) {
        let Some((key, value)) = part.split_once('=') else {
            return Ok(None);
        };
        let key = unescape_in(arena, key.trim_end())?;
        let value = unescape_in(arena, value.trim_start())?;
        let (Some(key), Some(value)) = (key, value) else {
            return Ok(None);
        };
        *pair = (key, value);
    }

    Ok(Some(pairs))
}

fn unescape_in<'a>(arena: &mut Arena<'a>, raw: &'a str) -> Result<Option<&'a str>, AllocError> {
    if !raw.contains('%') {
        return Ok(Some(raw));
    }

    let mut text = ByteBuf::new_in(arena, raw.len())?;
    let decoded = percent::decode(raw.as_bytes(), &mut text);
    Ok(decoded
        .ok()
        .and_then(|_| str::from_utf8(text.into_slice()).ok()))
}
