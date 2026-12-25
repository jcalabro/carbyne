//! Freestanding `#![no_std]` `#![no_main]` multi-shard HTTP/1.0, HTTP/1.1, HTTP/2 (`h2c` &
//! ALPN `h2`), and PQ-first TLS 1.3 (`X25519MLKEM768`) server (`carbyne_http_server`).
//!
//! Dogfoods `carbyne-cli`, `carbyne-net::IpPrefixTrie`, `carbyne-tls`, `carbyne-http`, `carbyne-encoding`,
//! `carbyne-ops`, and `carbyne-runtime` in clean layered standard-library style.
//!
//! Usage:
//!   `carbyne_http_server [--port PORT] [--shards N] [--tls] [--ca-out PATH] [--allow-cidr CIDR]`
//!   (positional `[port] [shards]` is also supported; defaults: `127.0.0.1:8080`, `4` shards)
//!
//! Prometheus scrapes `GET /metrics` on a port of its own, `--metrics-port` (default `9464`).
//! With `--otel`, metrics and traces also go to an OpenTelemetry collector on this machine, or
//! wherever the standard `OTEL_*` environment variables say.
//!
//! Routes:
//!   `GET  /`           -> `200 OK` `"hello from carbyne-http\n"`
//!   `GET  /health`     -> `200 OK` `{"status":"ok"}`
//!   `GET  /json`       -> `200 OK` dynamically serialized JSON payload
//!   `GET  /users/:id`  -> `200 OK` JSON with extracted `:id` param
//!   `POST /echo`       -> `200 OK` echoes request body

#![no_std]
#![no_main]

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod os_server {
    use core::ffi::CStr;
    use core::fmt::Write as _;
    use core::mem::MaybeUninit;
    use core::num::{NonZeroU16, NonZeroU32};
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use carbyne_alloc::{Arena, MemoryMap};
    use carbyne_bytes::{ByteBuf, InlineStr};
    use carbyne_cli::{ParseOutcome, cli_args, format_error};
    use carbyne_collections::InlineVec;
    use carbyne_crypto::Ed25519SigningKey;
    use carbyne_dns::{ArenaDnsExt, DnsIo, OsSocketFactory, ResolverConfig};
    use carbyne_encoding::base64;
    use carbyne_encoding::json::{JsonError, JsonReader, JsonWriter};
    use carbyne_http::{
        HttpServer, HttpTransport, OtelEnv, OtlpConfig, OtlpExporter, PoolIo, RadixRouter, Request,
        ResponseBuilder, RouteParams, ServerConfig, ServerPools, StatusCode, WellKnownHeader,
        WsCloseCode, WsLimits, WsMessageKind, serve_metrics,
    };
    use carbyne_io::{IoPoolConfig, TcpListenerCap, bind_tcp_listener, tcp_peer_addr};
    use carbyne_net::{IpAddr, IpNet, IpPrefixTrie, Ipv4Addr, SocketAddr, SocketAddrV4};
    use carbyne_ops::{
        CounterId, Registry, RegistryConfig, RegistryError, Sampler, Telemetry, TraceConfig,
    };
    use carbyne_rand::{SecureRng, Seed};
    #[cfg(not(target_os = "ios"))]
    use carbyne_runtime::signal::{Signal, SignalCap, SignalSet};
    use carbyne_runtime::{
        InlineSlabConfig, ShardedConfig, ShardedMaps, ShardedRuntime, SharedTcpListener,
        TimerPrecision,
    };
    use carbyne_sys::os::fs::{
        OpenFlags, ResolveMode, close as close_fd, open_at, read as read_fd, write as write_fd,
    };
    use carbyne_sys::topology::MAX_SHARDS;
    use carbyne_sys::{Fd, OsError, PageFaults, ProcessArgs, ShardId};
    use carbyne_time::{Clock, Duration, OsClock, UnixTimestamp};
    use carbyne_tls::{
        ArenaTlsExt, CertBuilderParams, ServerConfig as TlsServerConfig, TlsIdentity,
        TlsSigningKey, TlsStream, build_cert_der, parse_cert_chain_pem_in, parse_private_key_pem,
    };

    static SHUTDOWN: AtomicBool = AtomicBool::new(false);

    /// Shards that still serve requests or send spans, and whether all have finished. The last
    /// report of the metrics waits for that, so that it has every count.
    static RECORDING: AtomicU32 = AtomicU32::new(0);
    static RECORDED: AtomicBool = AtomicBool::new(false);

    /// Per-shard allowance for what this binary carves besides `ServerPools`.
    const APP_MISC_BYTES: usize = 1024 * 1024;

    /// Per-shard memory for `--otel`: two requests, also compressed, and the memory for that.
    const OTEL_BYTES: usize = 2 * 1024 * 1024;

    /// More of it for each span, and for TLS with the authorities that a system trusts.
    const OTEL_SPAN_BYTES: usize = 1_200;
    const OTEL_TLS_BYTES: usize = 2 * 1024 * 1024;

    /// More of it to look up the collector's name.
    const OTEL_DNS_BYTES: usize = 256 * 1024;

    /// Enough to read those authorities from a file, at startup.
    const PEM_BYTES: usize = 512 * 1024;

    /// Period between per-shard memory-ledger snapshots.
    const LEDGER_INTERVAL_NS: u64 = 250_000_000;

    /// Port that the OpenTelemetry exporters for Prometheus use.
    const DEFAULT_METRICS_PORT: u16 = 9464;

    /// Memory for the metric registry itself, and for each shard's cells.
    const REGISTRY_BYTES: usize = 256 * 1024;
    const SHARD_CELL_BYTES: usize = 128 * 1024;

    /// This binary's own metrics, next to those of [`HttpServer`].
    #[derive(Clone, Copy)]
    struct AppMetrics<'a> {
        telemetry: &'a Telemetry<'a>,
        requests: CounterId,
        denied: CounterId,
    }

    impl<'a> AppMetrics<'a> {
        fn new_in(arena: &mut Arena<'a>, cfg: RegistryConfig<'a>) -> Result<Self, RegistryError> {
            let mut reg = Registry::new_in(arena, cfg)?;
            let requests = reg.counter(
                "app.requests",
                "{request}",
                "Requests that reached a handler.",
                [],
            )?;
            let denied = reg.counter(
                "app.denied",
                "{client}",
                "Requests and connections refused by --allow-cidr.",
                [],
            )?;
            Ok(Self {
                telemetry: reg.finish()?,
                requests,
                denied,
            })
        }
    }

    #[derive(Clone, Copy)]
    enum Route {
        Root,
        Health,
        Json,
        User,
        Echo,
        Sum,
    }

    /// Parses `{"values": [integers]}` (other keys are skipped) into the count and the sum.
    fn sum_values(body: &[u8]) -> Result<(u64, i64), JsonError> {
        let mut r = JsonReader::new(body);
        let (mut count, mut sum) = (0u64, 0i64);
        r.begin_object()?;
        while let Some(key) = r.next_object_key()? {
            if !key.eq_str("values") {
                r.skip_value()?;
                continue;
            }

            r.begin_array()?;
            while r.next_array_item()? {
                sum = sum.wrapping_add(r.read_i64()?);
                count += 1;
            }
        }

        r.finish()?;
        Ok((count, sum))
    }

    fn build_router() -> RadixRouter<Route, 16> {
        let mut r = RadixRouter::new();
        let _ = r.get("/", Route::Root);
        let _ = r.get("/health", Route::Health);
        let _ = r.get("/json", Route::Json);
        let _ = r.get("/users/:id", Route::User);
        let _ = r.post("/echo", Route::Echo);
        let _ = r.post("/sum", Route::Sum);
        r
    }

    fn handle_route(
        route: Route,
        params: &RouteParams<'_>,
        req: &Request<'_>,
        res: &mut ResponseBuilder<'_>,
    ) {
        match route {
            Route::Root => res.text(StatusCode::OK, "hello from carbyne-http\n"),
            Route::Health => res.json_bytes(StatusCode::OK, br#"{"status":"ok"}"#),
            Route::Json => {
                res.set_status(StatusCode::OK);
                let _ = res.set_header_known(WellKnownHeader::ContentType, "application/json");
                let mut w = JsonWriter::new(res.body_buf());
                let _ = w.begin_object();
                let _ = w.key("server");
                let _ = w.write_str("carbyne-http");
                let _ = w.key("protocol");
                let _ = w.write_str(req.version.as_str());
                let _ = w.key("ok");
                let _ = w.write_bool(true);
                let _ = w.end_object();
            }
            Route::User => {
                let id = params.get("id").unwrap_or("unknown");
                res.set_status(StatusCode::OK);
                let _ = res.set_header_known(WellKnownHeader::ContentType, "application/json");
                let mut w = JsonWriter::new(res.body_buf());
                let _ = w.begin_object();
                let _ = w.key("id");
                let _ = w.write_str(id);
                let _ = w.end_object();
            }
            Route::Sum => match sum_values(req.body) {
                Ok((count, sum)) => {
                    res.set_status(StatusCode::OK);
                    let _ = res.set_header_known(WellKnownHeader::ContentType, "application/json");
                    let mut w = JsonWriter::new(res.body_buf());
                    let _ = w.begin_object();
                    let _ = w.key("count");
                    let _ = w.write_u64(count);
                    let _ = w.key("sum");
                    let _ = w.write_i64(sum);
                    let _ = w.end_object();
                }
                Err(_) => res.text(StatusCode::BAD_REQUEST, "bad json\n"),
            },
            Route::Echo => {
                res.set_status(StatusCode::OK);
                let _ =
                    res.set_header_known(WellKnownHeader::ContentType, "application/octet-stream");
                let _ = res.write_body(req.body);
            }
        }
    }

    const MAX_CLI_IDENTITIES: usize = 8;

    cli_args! {
        /// Multi-shard HTTP/1.1, HTTP/2, WebSocket, and PQ-first TLS 1.3 server
        #[command(name = "carbyne_http_server")]
        struct CliOpts<'a> {
            /// TCP listen port (0 for ephemeral)
            #[arg(opt, short = 'p', value_name = "PORT")]
            port: Option<u16>,

            /// Port for Prometheus scrapes of /metrics (0 for ephemeral, default 9464)
            #[arg(opt, value_name = "PORT")]
            metrics_port: Option<u16>,

            /// Send metrics and traces to an OpenTelemetry collector, as the OTEL_* variables say
            #[arg(flag)]
            otel: bool,

            /// Number of worker shards
            #[arg(opt, short = 's', long = "shards", value_name = "N")]
            max_shards: Option<NonZeroU16>,

            /// Enable PQ-first TLS 1.3 (X25519MLKEM768) + ALPN h2/http/1.1
            #[arg(flag)]
            tls: bool,

            /// Load server certificate chain PEM (repeatable with matching --key)
            #[arg(repeat, long = "cert", value_name = "PEM")]
            cert_paths: InlineVec<&'a [u8], MAX_CLI_IDENTITIES>,

            /// Load PKCS#8/SEC1 private key PEM (repeatable: ML-DSA, Ed25519, ECDSA-P256/P384)
            #[arg(repeat, long = "key", value_name = "PEM")]
            key_paths: InlineVec<&'a [u8], MAX_CLI_IDENTITIES>,

            /// Write generated ephemeral root CA PEM to PATH (with --tls)
            #[arg(opt, value_name = "PATH")]
            ca_out: Option<&'a [u8]>,

            /// Serve RFC 6455 WebSocket echo (ws://, or PQ wss:// with --tls)
            #[arg(flag)]
            ws: bool,

            /// Restrict X-Forwarded-For/client IP via carbyne-net IpPrefixTrie
            #[arg(opt, value_name = "CIDR")]
            allow_cidr: Option<IpNet>,

            /// Per-shard sizing options
            #[arg(flatten)]
            sizing: Sizing,

            /// Write memory-ledger JSON Lines snapshots to PATH (needs the mem-ledger feature)
            #[arg(opt, value_name = "PATH")]
            mem_ledger: Option<&'a [u8]>,

            /// Optional positional TCP listen port (default 8080)
            #[arg(pos, opt, value_name = "PORT")]
            pos_port: Option<u16>,

            /// Optional positional worker shard count (default 4)
            #[arg(pos, opt, value_name = "SHARDS")]
            pos_shards: Option<NonZeroU16>,
        }
    }

    cli_args! {
        /// Per-shard sizing flags. Whatever is not given is derived in [`Sizing::plan`].
        #[derive(Clone, Copy, Default)]
        struct Sizing {
            /// Per-shard connection target; every size below derives from it (default 10000)
            #[arg(opt, value_name = "N")]
            max_conns: Option<NonZeroU32>,

            /// Per-shard HTTP/2 session slots (default: max-conns / 4)
            #[arg(opt, value_name = "N")]
            h2_sessions: Option<u32>,

            /// Per-shard concurrent TLS handshake slots (default: max-conns / 16)
            #[arg(opt, value_name = "N")]
            tls_handshakes: Option<NonZeroU32>,

            /// Per-shard TLS receive scratch slots (default: max-conns / 8)
            #[arg(opt, value_name = "N")]
            tls_rx_scratch: Option<NonZeroU32>,

            /// Per-shard I/O buffers; a busy connection holds 2, or 3 with TLS (default: max-conns / 4, at least 2048 or 3 per connection)
            #[arg(opt, value_name = "N")]
            io_bufs: Option<NonZeroU32>,

            /// Size of each I/O buffer in KiB, a multiple of 4 (default 24)
            #[arg(opt, value_name = "KIB")]
            io_buf_kib: Option<NonZeroU32>,

            /// Per-shard large buffers for bodies over one I/O buffer (default 16)
            #[arg(opt, value_name = "N")]
            large_bufs: Option<u32>,

            /// Size of each large buffer, the largest buffered body (default 1024)
            #[arg(opt, value_name = "KIB")]
            large_buf_kib: Option<NonZeroU32>,

            /// Idle connections keep buffers while this share of them is free (default 50)
            #[arg(opt, value_name = "PCT")]
            idle_hold_pct: Option<u32>,

            /// How long a request waits for I/O buffers before its connection is dropped (default 1000)
            #[arg(opt, value_name = "MS")]
            buf_wait_ms: Option<u32>,

            /// New requests and connections a shard lets in per tick; 0 lets all in at once (default 64)
            #[arg(opt, value_name = "N")]
            admit_per_tick: Option<u32>,

            /// Idle connections keep buffers while at most this many admissions wait (default 384)
            #[arg(opt, value_name = "N")]
            idle_hold_backlog: Option<u32>,

            /// Per-shard task limit (default: max-conns + 64)
            #[arg(opt, value_name = "N")]
            max_tasks: Option<NonZeroU32>,

            /// Per-shard in-flight I/O limit (default: max-tasks * 5 / 4)
            #[arg(opt, value_name = "N")]
            max_inflight_io: Option<NonZeroU32>,

            /// Per-shard sleeps and queued waits; I/O deadlines are separate (default: max-conns + 256)
            #[arg(opt, value_name = "N")]
            max_timers: Option<NonZeroU32>,

            /// Per-shard 256 B task frames (default 64)
            #[arg(opt, value_name = "N")]
            tasks_256b: Option<NonZeroU32>,

            /// Per-shard 1 KiB task frames (default: max-tasks cleartext, 64 TLS)
            #[arg(opt, value_name = "N")]
            tasks_1k: Option<NonZeroU32>,

            /// Per-shard 4 KiB task frames (default: max-tasks TLS or --ws, 64 cleartext)
            #[arg(opt, value_name = "N")]
            tasks_4k: Option<NonZeroU32>,

            /// Per-shard arena size in MiB (default: measured runtime + server pools + 1 MiB)
            #[arg(opt, value_name = "MIB")]
            shard_mib: Option<NonZeroU32>,
        }
    }

    /// Resolved sizes for one shard.
    #[derive(Clone, Copy)]
    struct ShardPlan {
        /// Connection target the plan was derived from.
        conns: u32,
        pools: ServerPools,
        io_pool: IoPoolConfig,
        idle_hold_pct: u8,
        idle_hold_backlog: u32,
        buf_wait: Duration,
        admit_per_tick: u32,
        max_tasks: u32,
        max_inflight_io: u32,
        max_timers: u32,
        task_slabs: InlineSlabConfig,
    }

    /// Holds the largest request head (8 KiB request line + 16 KiB headers) and the largest
    /// HTTP/2 frame (16 KiB + 9) without borrowing a large buffer.
    const DEFAULT_IO_BUF_KIB: u32 = 24;

    /// Tasks a shard runs besides connections: accept loop, signal watcher, ledger writer.
    const SERVICE_TASKS: u32 = 64;

    impl Sizing {
        /// Sizes a shard for `--max-conns` concurrent connections, most of them idle at any
        /// instant. The ratios come from ledger measurements of this server under load:
        ///
        /// - A connection is one task: a 1 KiB frame in cleartext, 4 KiB with TLS.
        /// - A parked task has one operation in flight; a cancelled one lingers until the
        ///   kernel confirms it, hence the extra quarter.
        /// - I/O buffers follow requests in progress, since idle connections give theirs back.
        ///   A busy connection holds two, three with TLS.
        /// - A TLS handshake slot (123 KiB) is held for one handshake and receive scratch
        ///   (18 KiB) for one split record, so both are a fraction of the session count.
        fn plan(&self, tls: bool, ws: bool) -> ShardPlan {
            let default_conns = if ws { 32 } else { 10_000 };
            let conns = self.max_conns.map_or(default_conns, NonZeroU32::get);
            let max_tasks = self
                .max_tasks
                .map_or_else(|| conns.saturating_add(SERVICE_TASKS), NonZeroU32::get);
            let max_inflight_io = self
                .max_inflight_io
                .map_or_else(|| max_tasks.saturating_add(max_tasks / 4), NonZeroU32::get);

            let big_frames = tls || ws;
            let task_slabs = InlineSlabConfig::new(
                self.tasks_256b.map_or(SERVICE_TASKS, NonZeroU32::get),
                self.tasks_1k.map_or(
                    if big_frames && !ws {
                        SERVICE_TASKS
                    } else {
                        max_tasks
                    },
                    NonZeroU32::get,
                ),
                self.tasks_4k.map_or(
                    if big_frames { max_tasks } else { SERVICE_TASKS },
                    NonZeroU32::get,
                ),
            );

            // Up to 2048 buffers a busy TLS connection gets its full three (read, write,
            // ciphertext); beyond that the pool grows with a quarter of the connections.
            let io_bufs = self.io_bufs.map_or_else(
                || (conns / 4).max(conns.saturating_mul(3).min(2048)),
                NonZeroU32::get,
            );
            let io_pool = IoPoolConfig::page_4k(
                u16::try_from(io_bufs).unwrap_or(u16::MAX),
                self.io_buf_kib
                    .map_or(DEFAULT_IO_BUF_KIB, NonZeroU32::get)
                    .saturating_mul(1024),
            );

            let tls_conns = if tls { conns } else { 0 };
            let pools = ServerPools {
                h2_sessions: self
                    .h2_sessions
                    .unwrap_or_else(|| (conns / 4).max(64).min(conns)),
                tls_sessions: tls_conns,
                tls_handshakes: self
                    .tls_handshakes
                    .map_or_else(|| (tls_conns / 16).max(16).min(tls_conns), NonZeroU32::get),
                tls_rx_scratch: self
                    .tls_rx_scratch
                    .map_or_else(|| (tls_conns / 8).max(64).min(tls_conns), NonZeroU32::get),
                large_bufs: u16::try_from(self.large_bufs.unwrap_or(16)).unwrap_or(u16::MAX),
                large_buf_bytes: self
                    .large_buf_kib
                    .map_or(1024, NonZeroU32::get)
                    .saturating_mul(1024),
                buf_waiters: conns,
            };

            ShardPlan {
                conns,
                pools,
                io_pool,
                idle_hold_pct: u8::try_from(self.idle_hold_pct.unwrap_or(50)).unwrap_or(u8::MAX),
                idle_hold_backlog: self
                    .idle_hold_backlog
                    .unwrap_or(ServerConfig::STANDARD.idle_hold_max_backlog),
                buf_wait: Duration::from_millis_saturating(u64::from(
                    self.buf_wait_ms.unwrap_or(1000),
                )),
                admit_per_tick: self
                    .admit_per_tick
                    .unwrap_or(carbyne_runtime::ShardConfig::DEFAULT_ADMIT_PER_TICK),
                max_tasks,
                max_inflight_io,
                // A connection queued for a TLS handshake slot holds one timer for its deadline.
                max_timers: self
                    .max_timers
                    .map_or_else(|| conns.saturating_add(256), NonZeroU32::get),
                task_slabs,
            }
        }
    }

    impl ShardPlan {
        const fn server_config(&self) -> ServerConfig {
            let mut cfg = ServerConfig::STANDARD;
            cfg.idle_hold_min_free_pct = self.idle_hold_pct;
            cfg.idle_hold_max_backlog = self.idle_hold_backlog;
            cfg.buf_wait_timeout = self.buf_wait;
            cfg
        }

        /// WebSocket mode carves its own pools: `(sessions, handshakes, rx_scratch)`.
        fn ws_pools(&self) -> (u32, u32, u32) {
            (
                self.conns,
                self.pools.tls_handshakes.max(16),
                self.pools.tls_rx_scratch.max(16),
            )
        }
    }

    fn open_ledger_file(path: &[u8]) -> Result<Fd, ()> {
        let mut cbuf = [0u8; 512];
        if path.len() >= cbuf.len() {
            return Err(());
        }

        if let Some(dst) = cbuf.get_mut(..path.len()) {
            dst.copy_from_slice(path);
        }

        let cstr = CStr::from_bytes_until_nul(&cbuf).map_err(|_| ())?;
        // `APPEND` keeps each line-sized write from different shards intact.
        let flags = OpenFlags::WRITE
            .union(OpenFlags::CREATE)
            .union(OpenFlags::TRUNCATE)
            .union(OpenFlags::APPEND);
        open_at(None, cstr, flags, ResolveMode::NONE, 0o644).map_err(|_| ())
    }

    fn write_process_record(fd: Fd, seq: u64, t_ns: u64, metrics: AppMetrics<'_>) {
        let faults = carbyne_sys::page_fault_counts().unwrap_or(PageFaults { minor: 0, major: 0 });
        let mut line = InlineStr::<192>::new();
        let _ = writeln!(
            line,
            "{{\"rec\":\"process\",\"seq\":{seq},\"t_ns\":{t_ns},\"minor_faults\":{},\"major_faults\":{},\"requests\":{}}}",
            faults.minor,
            faults.major,
            metrics.telemetry.total(metrics.requests, []),
        );
        let _ = write_fd(fd, line.as_bytes());
    }

    fn read_file_bytes(path: &[u8], out: &mut [u8]) -> Result<usize, ()> {
        let mut cbuf = [0u8; 512];
        if path.len() >= cbuf.len() {
            return Err(());
        }

        if let Some(dst) = cbuf.get_mut(..path.len()) {
            dst.copy_from_slice(path);
        }

        let cstr = CStr::from_bytes_until_nul(&cbuf).map_err(|_| ())?;
        let fd = open_at(None, cstr, OpenFlags::READ, ResolveMode::NONE, 0).map_err(|_| ())?;
        let mut total = 0usize;

        while total < out.len() {
            let Some(dst) = out.get_mut(total..) else {
                break;
            };

            match read_fd(fd, dst) {
                Ok(0) => {
                    let _ = close_fd(fd);
                    return Ok(total);
                }
                Ok(n) => total += n,
                Err(_) => {
                    let _ = close_fd(fd);
                    return Err(());
                }
            }
        }

        // Reject truncated files larger than `out.len()`.
        let mut extra = [0u8; 1];
        let eof = matches!(read_fd(fd, &mut extra), Ok(0));
        let _ = close_fd(fd);
        if eof { Ok(total) } else { Err(()) }
    }

    fn write_pem_cert(path: &[u8], der: &[u8]) -> Result<(), ()> {
        let mut pem_raw = [MaybeUninit::<u8>::uninit(); 4096];
        let mut pem = ByteBuf::from_uninit_slice(&mut pem_raw);
        let _ = pem
            .put_slice(b"-----BEGIN CERTIFICATE-----\n")
            .map_err(|_| ())?;
        let mut b64_raw = [MaybeUninit::<u8>::uninit(); 4096];
        let mut b64 = ByteBuf::from_uninit_slice(&mut b64_raw);
        let _ = base64::STANDARD.encode(der, &mut b64).map_err(|_| ())?;

        for chunk in b64.as_bytes().chunks(64) {
            let _ = pem.put_slice(chunk).map_err(|_| ())?;
            pem.put_u8(b'\n').map_err(|_| ())?;
        }

        let _ = pem
            .put_slice(b"-----END CERTIFICATE-----\n")
            .map_err(|_| ())?;

        let mut cbuf = [0u8; 512];
        if path.len() >= cbuf.len() {
            return Err(());
        }

        if let Some(dst) = cbuf.get_mut(..path.len()) {
            dst.copy_from_slice(path);
        }

        let cstr = CStr::from_bytes_until_nul(&cbuf).map_err(|_| ())?;
        let write_flags = OpenFlags::WRITE
            .union(OpenFlags::CREATE)
            .union(OpenFlags::TRUNCATE);
        let fd = open_at(None, cstr, write_flags, ResolveMode::NONE, 0o644).map_err(|_| ())?;
        let data = pem.as_bytes();
        let mut off = 0usize;
        let mut res = Ok(());
        while off < data.len() {
            match write_fd(fd, &data[off..]) {
                Ok(0) | Err(_) => {
                    res = Err(());
                    break;
                }
                Ok(n) => off += n,
            }
        }
        let _ = close_fd(fd);
        res
    }

    #[derive(Clone, Copy)]
    struct EphemeralCerts {
        root_der: [u8; 2048],
        root_len: usize,
        leaf_der: [u8; 2048],
        leaf_len: usize,
        leaf_seed: [u8; 32],
    }

    struct WsMsgBuf {
        raw: [MaybeUninit<u8>; 65_536],
    }

    impl WsMsgBuf {
        #[allow(clippy::large_stack_arrays)]
        const fn new() -> Self {
            Self {
                raw: [const { MaybeUninit::uninit() }; 65_536],
            }
        }
    }

    /// Reads the `OTEL_*` variables, and says which of them have no effect.
    fn read_otel_env<'a>(
        arena: &mut Arena<'a>,
        args: ProcessArgs,
        seed: Seed,
        cfg: &mut RegistryConfig<'a>,
    ) -> Option<OtelEnv<'a>> {
        let say = |parts: &[&str]| {
            for part in parts {
                let _ = carbyne_sys::write_stderr_all(part.as_bytes());
            }
        };
        let read = OtelEnv::read_in(arena, seed, args.envs())
            .and_then(|otel| Ok((otel, otel.resource_in(arena, &[])?)));
        let Ok((otel, resource)) = read else {
            say(&["the OTEL_* variables are too long\n"]);
            return None;
        };
        for name in otel.ignored {
            say(&["ignoring ", name, "\n"]);
        }

        cfg.service = otel.service.unwrap_or(cfg.service);
        cfg.resource = resource;
        Some(otel)
    }

    /// Memory that each shard needs to do what `otel` asks for.
    fn otel_bytes(otel: &OtelEnv<'_>, max_spans: u32) -> usize {
        let tls = [otel.traces, otel.metrics]
            .into_iter()
            .flatten()
            .filter(|cfg| cfg.origin.tls)
            .count();
        (max_spans as usize)
            .saturating_mul(OTEL_SPAN_BYTES)
            .saturating_add(OTEL_BYTES + OTEL_DNS_BYTES + tls * OTEL_TLS_BYTES)
    }

    /// `io` with the TLS settings of `cfg`.
    fn with_otel_tls<'a, 'rt>(
        io: PoolIo<'rt, 'a, 'a, OsSocketFactory, OsClock>,
        arena: &mut Arena<'a>,
        cfg: OtlpConfig<'a>,
        args: &ProcessArgs,
    ) -> Result<PoolIo<'rt, 'a, 'a, OsSocketFactory, OsClock>, OsError> {
        if !cfg.origin.tls {
            return Ok(io);
        }

        let mut map = MemoryMap::new(PEM_BYTES, args).map_err(|_| OsError::out_of_memory())?;
        let scratch = map
            .arena()
            .alloc_zeroed(PEM_BYTES)
            .map_err(|_| OsError::out_of_memory())?;
        let tls_cfg = cfg.tls_in(arena, scratch).map_err(|err| {
            let mut line = InlineStr::<1024>::new();
            let _ = writeln!(line, "--otel: {err}: {:?}", cfg.tls_files);
            let _ = carbyne_sys::write_stderr_all(line.as_bytes());
            OsError::io()
        })?;
        Ok(PoolIo { tls_cfg, ..io })
    }

    fn generate_ephemeral_certs(now: UnixTimestamp) -> Result<EphemeralCerts, ()> {
        let mut krng = SecureRng::from_os().map_err(|_| ())?;
        let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
        let mut leaf_seed = [0u8; 32];
        krng.fill_bytes(&mut leaf_seed);
        let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(&leaf_seed));

        let nb = UnixTimestamp::from_secs(now.secs().saturating_sub(3600));
        let na = UnixTimestamp::from_secs(now.secs().saturating_add(86_400 * 30));

        let mut root_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut root_bb = ByteBuf::from_uninit_slice(&mut root_raw);
        let root_len = build_cert_der(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "carbyne-http-ephemeral-ca",
                issuer_cn: "carbyne-http-ephemeral-ca",
                not_before: nb,
                not_after: na,
                is_ca: true,
                path_len: Some(0),
                server_auth: false,
                client_auth: false,
                san_dns: &[],
                san_ips: &[],
            },
            &root_k,
            &root_k,
            &mut krng,
            &mut root_bb,
        )
        .map_err(|_| ())?;

        let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 2048];
        let mut leaf_bb = ByteBuf::from_uninit_slice(&mut leaf_raw);
        let leaf_len = build_cert_der(
            &CertBuilderParams {
                serial: 2,
                subject_cn: "localhost",
                issuer_cn: "carbyne-http-ephemeral-ca",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["localhost"],
                san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            },
            &leaf_k,
            &root_k,
            &mut krng,
            &mut leaf_bb,
        )
        .map_err(|_| ())?;

        let mut root_der = [0u8; 2048];
        let mut leaf_der = [0u8; 2048];
        if let (Some(rd), Some(rs)) = (
            root_der.get_mut(..root_len),
            root_bb.as_bytes().get(..root_len),
        ) {
            rd.copy_from_slice(rs);
        } else {
            return Err(());
        }

        if let (Some(ld), Some(ls)) = (
            leaf_der.get_mut(..leaf_len),
            leaf_bb.as_bytes().get(..leaf_len),
        ) {
            ld.copy_from_slice(ls);
        } else {
            return Err(());
        }

        Ok(EphemeralCerts {
            root_der,
            root_len,
            leaf_der,
            leaf_len,
            leaf_seed,
        })
    }

    fn check_cidr_allow(trie: &IpPrefixTrie<'_, bool>, req: &Request<'_>) -> bool {
        // Fail-closed conjunction: the real TCP socket peer MUST be allowed AND every
        // comma-separated IP in any `X-Forwarded-For` header (if present) MUST parse and be allowed.
        let Some(peer) = req.peer_addr() else {
            return false;
        };

        if !trie.contains_ip(peer.ip()) {
            return false;
        }

        for hdr in req.headers.as_slice() {
            if hdr.name.eq_ignore_case("x-forwarded-for") {
                let Some(val) = hdr.value.as_str() else {
                    return false;
                };

                for part in val.split(',') {
                    let Ok(ip) = IpAddr::parse_str(part.trim()) else {
                        return false;
                    };

                    if !trie.contains_ip(ip) {
                        return false;
                    }
                }
            }
        }

        true
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn run(args: ProcessArgs) -> i32 {
        let opts = match CliOpts::parse(args) {
            Ok(ParseOutcome::Parsed(o)) => o,
            Ok(ParseOutcome::Help(help)) => {
                let mut hraw = [MaybeUninit::<u8>::uninit(); 4096];
                let mut hbb = ByteBuf::from_uninit_slice(&mut hraw);
                let _ = help.format(&mut hbb);
                let _ = carbyne_sys::write_stdout_all(hbb.as_bytes());
                return 0;
            }
            Ok(ParseOutcome::Version(ver)) => {
                let _ = carbyne_sys::write_stdout_all(ver.as_bytes());
                let _ = carbyne_sys::write_stdout_all(b"\n");
                return 0;
            }
            Err(err) => {
                let mut raw = [MaybeUninit::<u8>::uninit(); 256];
                let mut bb = ByteBuf::from_uninit_slice(&mut raw);
                let _ = format_error(err, &mut bb);
                let _ = carbyne_sys::write_stderr_all(bb.as_bytes());
                return 2;
            }
        };

        let port = opts.port.or(opts.pos_port).unwrap_or(8080);
        let max_shards = opts
            .max_shards
            .or(opts.pos_shards)
            .map_or(4, NonZeroU16::get);

        let clock = OsClock::from_args(args);
        let cert_paths = opts.cert_paths;
        let key_paths = opts.key_paths;

        if cert_paths.len() != key_paths.len() {
            let _ = carbyne_sys::write_stderr_all(
                b"--cert and --key must be provided in matching pairs\n",
            );
            return 2;
        }

        // Validate external PEM files up front if provided (64 KiB covers PQ ML-DSA-87 chains).
        if !cert_paths.is_empty() {
            let Ok(mut tmp_map) = MemoryMap::new(512 * 1024, &args) else {
                return 1;
            };

            for (&cp, &kp) in cert_paths
                .as_slice()
                .iter()
                .zip(key_paths.as_slice().iter())
            {
                let mut tmp_arena = tmp_map.arena();
                let Ok(cbuf) = tmp_arena.alloc_copied(65_536, 0u8) else {
                    return 1;
                };

                let Ok(kbuf) = tmp_arena.alloc_copied(65_536, 0u8) else {
                    return 1;
                };

                let Ok(clen) = read_file_bytes(cp, cbuf) else {
                    let _ = carbyne_sys::write_stderr_all(b"failed to read --cert PEM file\n");
                    return 2;
                };

                let Ok(klen) = read_file_bytes(kp, kbuf) else {
                    let _ = carbyne_sys::write_stderr_all(b"failed to read --key PEM file\n");
                    return 2;
                };

                let key_ok = parse_private_key_pem(kbuf.get(..klen).unwrap_or(&[])).is_ok();
                carbyne_crypto::zeroize_bytes(kbuf);
                if !key_ok {
                    let _ = carbyne_sys::write_stderr_all(b"invalid --key PKCS#8/SEC1 PEM\n");
                    return 2;
                }

                if parse_cert_chain_pem_in(&mut tmp_arena, cbuf.get(..clen).unwrap_or(&[])).is_err()
                {
                    let _ = carbyne_sys::write_stderr_all(b"invalid --cert PEM chain\n");
                    return 2;
                }
            }
        }

        let ephemeral_certs = if opts.tls && cert_paths.is_empty() {
            let Ok(certs) = generate_ephemeral_certs(clock.unix_now()) else {
                let _ = carbyne_sys::write_stderr_all(b"failed to generate ephemeral TLS certs\n");
                return 1;
            };

            if let Some(ca_path) = opts.ca_out
                && let Some(der) = certs.root_der.get(..certs.root_len)
                && write_pem_cert(ca_path, der).is_err()
            {
                let _ = carbyne_sys::write_stderr_all(b"failed to write --ca-out PEM\n");
                return 1;
            }

            Some(certs)
        } else {
            None
        };

        let parsed_cidr: Option<IpNet> = opts.allow_cidr;

        let shards = max_shards.min(u16::try_from(MAX_SHARDS).unwrap_or(u16::MAX));
        let metrics_bytes = REGISTRY_BYTES + usize::from(shards) * SHARD_CELL_BYTES;
        let Ok(mut metrics_map) = MemoryMap::new(metrics_bytes, &args) else {
            let _ = carbyne_sys::write_stderr_all(b"failed to map metric memory\n");
            return 1;
        };
        let mut metrics_arena = metrics_map.arena();
        let mut metrics_cfg = RegistryConfig::new("carbyne_http_server", shards);
        let Ok(seed) = Seed::from_os() else {
            let _ = carbyne_sys::write_stderr_all(b"the OS gave no random numbers\n");
            return 1;
        };
        let otel = if opts.otel {
            let otlp_seed = seed.derive(b"otlp", 0);
            let Some(otel) = read_otel_env(&mut metrics_arena, args, otlp_seed, &mut metrics_cfg)
            else {
                return 2;
            };

            Some(otel)
        } else {
            None
        };
        let Ok(metrics) = AppMetrics::new_in(&mut metrics_arena, metrics_cfg) else {
            let _ = carbyne_sys::write_stderr_all(b"failed to set up metrics\n");
            return 1;
        };

        let traces = otel.is_some_and(|otel| otel.traces.is_some());
        let sampler = otel.and_then(|otel| otel.sampler);
        let mut trace_cfg = TraceConfig::new(
            seed.derive(b"trace", 0),
            sampler.unwrap_or(Sampler::parent_or_ratio(1.0)),
        );
        if let Some(count) = otel.and_then(|otel| otel.max_spans) {
            trace_cfg.max_spans = count;
        }

        let mut cfg = ShardedConfig::for_args(
            &args,
            max_shards,
            Seed::from_u64(0x4854_5450_2026),
            TimerPrecision::Precise,
        );
        let use_tls = opts.tls || !cert_paths.is_empty();
        let ws_mode = opts.ws;
        let plan = opts.sizing.plan(use_tls, ws_mode);
        let srv_cfg = plan.server_config();
        cfg.io_pool = Some(plan.io_pool);
        cfg.reactor = cfg
            .reactor
            .with_capacity(plan.max_tasks, plan.max_inflight_io);
        cfg.reactor.shard.max_timers = plan.max_timers;
        cfg.reactor.shard.admit_per_tick = plan.admit_per_tick;
        cfg.reactor.shard.inline_slabs = plan.task_slabs;

        cfg.shard_arena_bytes = if let Some(mib) = opts.sizing.shard_mib {
            (mib.get() as usize).saturating_mul(1024 * 1024)
        } else if ws_mode {
            // WebSocket pools are carved by this binary, not `ServerPools`; keep the old budget.
            32 * 1024 * 1024
        } else {
            // What the runtime carves is measured, what the server carves is computed, and
            // the rest (router, TLS identities) gets a fixed allowance. Huge pages want 2 MiB.
            let Ok(runtime_bytes) = cfg.measure_runtime_bytes(clock) else {
                let _ = carbyne_sys::write_stderr_all(b"failed to measure runtime memory\n");
                return 1;
            };

            runtime_bytes
                .saturating_add(plan.pools.arena_bytes(&srv_cfg))
                .saturating_add(APP_MISC_BYTES)
                .saturating_add(otel.map_or(0, |otel| otel_bytes(&otel, trace_cfg.max_spans)))
                .next_multiple_of(2 * 1024 * 1024)
        };

        let ledger_fd = if let Some(path) = opts.mem_ledger {
            if !cfg!(feature = "mem-ledger") {
                let _ = carbyne_sys::write_stderr_all(
                    b"--mem-ledger needs a build with --features mem-ledger\n",
                );
                return 2;
            }

            let Ok(fd) = open_ledger_file(path) else {
                let _ = carbyne_sys::write_stderr_all(b"failed to open --mem-ledger file\n");
                return 1;
            };

            Some(fd)
        } else {
            None
        };
        let ledger_start_ns = carbyne_sys::monotonic_nanos().unwrap_or(0);

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        // Room for every shard's connections to arrive at once; the kernel clamps this to
        // `net.core.somaxconn`.
        let listen_backlog = plan
            .conns
            .saturating_mul(u32::from(max_shards))
            .clamp(1024, 65_535);
        let Ok(shared_listener) = SharedTcpListener::bind(bind_addr, listen_backlog) else {
            let _ = carbyne_sys::write_stderr_all(b"failed to bind TCP listener\n");
            return 1;
        };
        let bound = shared_listener.local_addr();
        let shared_ref = &shared_listener;

        let metrics_port = opts.metrics_port.unwrap_or(DEFAULT_METRICS_PORT);
        let metrics_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, metrics_port));
        // Without `SO_REUSEPORT`, so that a second server on this port fails instead of
        // answering some of the scrapes meant for the first.
        let Ok((metrics_listener, metrics_bound)) = bind_tcp_listener(metrics_addr, 16, false)
        else {
            let _ = carbyne_sys::write_stderr_all(
                b"failed to bind the metrics port; choose another with --metrics-port\n",
            );
            return 1;
        };
        let metrics_handle = metrics_listener.into_raw();

        let Ok(mut maps) = ShardedMaps::new_numa_local(2 * 1024 * 1024, &cfg) else {
            let _ = carbyne_sys::write_stderr_all(b"failed to map shard arenas\n");
            return 1;
        };

        let res =
            ShardedRuntime::run_with_maps::<u64, u64, _>(&mut maps, clock, &cfg, move |shard| {
                let Some(io_pool) = shard.io_pool() else {
                    return Err(OsError::out_of_memory());
                };

                let listener = shard.attach_tcp_listener(shared_ref)?;
                if shard.shard_id().as_u16() == 0 {
                    let mut msg_raw = [const { MaybeUninit::<u8>::uninit() }; 192];
                    let mut msg = ByteBuf::from_uninit_slice(&mut msg_raw);
                    let scheme: &[u8] = match (ws_mode, use_tls) {
                        (true, true) => b"carbyne_http_server listening on wss://127.0.0.1:",
                        (true, false) => b"carbyne_http_server listening on ws://127.0.0.1:",
                        (false, true) => b"carbyne_http_server listening on https://127.0.0.1:",
                        (false, false) => b"carbyne_http_server listening on http://127.0.0.1:",
                    };

                    let _ = msg.put_slice(scheme);
                    let _ = msg.put_dec_u64(u64::from(bound.port()));
                    let _ = msg.put_slice(b"\nmetrics on http://127.0.0.1:");
                    let _ = msg.put_dec_u64(u64::from(metrics_bound.port()));
                    let _ = msg.put_slice(b"/metrics\n");
                    let _ = carbyne_sys::write_stdout_all(msg.as_bytes());
                }

                let mut tel = metrics
                    .telemetry
                    .claim(shard.shard_id())
                    .ok_or_else(OsError::invalid_input)?;
                if traces {
                    tel = tel
                        .trace_in(shard.arena_mut(), &trace_cfg)
                        .map_err(|_| OsError::out_of_memory())?;
                }

                let (requests, denied) = (
                    tel.counter(metrics.requests, []),
                    tel.counter(metrics.denied, []),
                );

                // WebSocket mode carves its own TLS pools further down.
                let srv_pools = if ws_mode {
                    ServerPools::cleartext(plan.pools.h2_sessions)
                } else {
                    plan.pools
                };
                let server_val =
                    HttpServer::new_with_pools_in(shard.arena_mut(), io_pool, srv_cfg, srv_pools)
                        .map_err(|_| OsError::out_of_memory())?;
                server_val.observe(tel);
                shard.reactor().ctx().observe(tel);

                shard.arena_mut().section("app.server");
                let server: &_ = shard
                    .arena_mut()
                    .alloc_val(server_val)
                    .map_err(|_| OsError::out_of_memory())?;
                let router: &_ = shard
                    .arena_mut()
                    .alloc_val(build_router())
                    .map_err(|_| OsError::out_of_memory())?;
                let clock_ref: &_ = shard
                    .arena_mut()
                    .alloc_val(clock)
                    .map_err(|_| OsError::out_of_memory())?;

                // Optional shard-local LPM allowlist trie (`carbyne-net::IpPrefixTrie`).
                shard.arena_mut().section("app.allow_trie");
                let allow_trie: Option<&_> = if let Some(net) = parsed_cidr {
                    let mut t = IpPrefixTrie::<bool>::new_in(shard.arena_mut(), 64, 64)
                        .map_err(|_| OsError::out_of_memory())?;
                    let _ = t.insert(net, true);
                    Some(
                        shard
                            .arena_mut()
                            .alloc_val(t)
                            .map_err(|_| OsError::out_of_memory())?,
                    )
                } else {
                    None
                };

                shard.arena_mut().section("app.handler");
                let handler: &_ = shard
                    .arena_mut()
                    .alloc_val(move |req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                        if let Some(trie) = allow_trie
                            && !check_cidr_allow(trie, req)
                        {
                            denied.inc();
                            res.empty(StatusCode::FORBIDDEN);
                            return;
                        }

                        requests.inc();
                        router.dispatch(req, res, handle_route);
                    })
                    .map_err(|_| OsError::out_of_memory())?;

                // Build optional shard-local `TlsServerConfig` from either `--cert`/`--key` PEMs or ephemeral certs.
                shard.arena_mut().section("app.tls_config");
                let tls_cfg_opt: Option<&_> = if use_tls {
                    let alpn: &[&str] = if ws_mode {
                        &["http/1.1"]
                    } else {
                        &["h2", "http/1.1"]
                    };

                    // Certificate pre-compression needs scratch only here, so it comes from a
                    // startup map that is unmapped as soon as the TLS config is built.
                    let mut startup_map =
                        MemoryMap::new(TlsIdentity::PRECOMPRESS_SCRATCH_BYTES, &args)
                            .map_err(|_| OsError::out_of_memory())?;
                    let mut comp_scratch = startup_map
                        .arena()
                        .carve_scratch(
                            TlsIdentity::PRECOMPRESS_SCRATCH_BYTES,
                            carbyne_alloc::Align::CACHE_LINE,
                        )
                        .map_err(|_| OsError::out_of_memory())?;

                    let tls_cfg_val = if !cert_paths.is_empty() {
                        let mut loaded_ids: InlineVec<&TlsIdentity<'_>, MAX_CLI_IDENTITIES> =
                            InlineVec::new();
                        for (&cp, &kp) in cert_paths
                            .as_slice()
                            .iter()
                            .zip(key_paths.as_slice().iter())
                        {
                            let cbuf = shard
                                .arena_mut()
                                .alloc_copied(65_536, 0u8)
                                .map_err(|_| OsError::out_of_memory())?;
                            let kbuf = shard
                                .arena_mut()
                                .alloc_copied(65_536, 0u8)
                                .map_err(|_| OsError::out_of_memory())?;
                            let clen = read_file_bytes(cp, cbuf).map_err(|()| OsError::io())?;
                            let klen = read_file_bytes(kp, kbuf).map_err(|()| OsError::io())?;
                            let chain = parse_cert_chain_pem_in(
                                shard.arena_mut(),
                                cbuf.get(..clen).unwrap_or(&[]),
                            )
                            .map_err(|_| OsError::io())?;
                            let parsed_key = parse_private_key_pem(kbuf.get(..klen).unwrap_or(&[]));
                            carbyne_crypto::zeroize_bytes(kbuf);
                            let sk = parsed_key.map_err(|_| OsError::io())?;
                            let sk_ref: &_ = shard
                                .arena_mut()
                                .alloc_val(sk)
                                .map_err(|_| OsError::out_of_memory())?;
                            let id_val = TlsIdentity::new(chain, sk_ref)
                                .and_then(|id| {
                                    id.with_precompressed_using_scratch(
                                        shard.arena_mut(),
                                        &mut comp_scratch,
                                    )
                                })
                                .map_err(|_| OsError::io())?;
                            let id_ref: &_ = shard
                                .arena_mut()
                                .alloc_val(id_val)
                                .map_err(|_| OsError::out_of_memory())?;
                            let _ = loaded_ids.try_push(id_ref);
                        }

                        let Some(&first_id) = loaded_ids.as_slice().first() else {
                            return Err(OsError::invalid_input());
                        };

                        let ids_slice = shard
                            .arena_mut()
                            .alloc_copied(loaded_ids.len(), first_id)
                            .map_err(|_| OsError::out_of_memory())?;
                        ids_slice.copy_from_slice(loaded_ids.as_slice());
                        TlsServerConfig::new(first_id)
                            .with_identities(ids_slice)
                            .with_alpn(alpn)
                    } else if let Some(certs) = ephemeral_certs {
                        let leaf_slice = shard
                            .arena_mut()
                            .alloc_copied(certs.leaf_len, 0u8)
                            .map_err(|_| OsError::out_of_memory())?;
                        if let Some(src) = certs.leaf_der.get(..certs.leaf_len) {
                            leaf_slice.copy_from_slice(src);
                        }

                        let leaf_key_ref: &_ = shard
                            .arena_mut()
                            .alloc_val(TlsSigningKey::Ed25519(Ed25519SigningKey::from_bytes(
                                &certs.leaf_seed,
                            )))
                            .map_err(|_| OsError::out_of_memory())?;
                        let srv_id_val = TlsIdentity::new(&[leaf_slice], leaf_key_ref)
                            .and_then(|id| {
                                id.with_precompressed_using_scratch(
                                    shard.arena_mut(),
                                    &mut comp_scratch,
                                )
                            })
                            .map_err(|_| OsError::io())?;
                        let srv_id: &_ = shard
                            .arena_mut()
                            .alloc_val(srv_id_val)
                            .map_err(|_| OsError::out_of_memory())?;
                        TlsServerConfig::new(srv_id).with_alpn(alpn)
                    } else {
                        return Err(OsError::invalid_input());
                    };

                    Some(
                        shard
                            .arena_mut()
                            .alloc_val(tls_cfg_val)
                            .map_err(|_| OsError::out_of_memory())?,
                    )
                } else {
                    None
                };

                let ctx = shard.reactor().ctx();

                // Watch SIGINT / SIGTERM on shard 0 for graceful drain across all shards.
                #[cfg(not(target_os = "ios"))]
                {
                    let mut term_set = SignalSet::empty();
                    let _ = term_set.insert(Signal::SIGINT);
                    let _ = term_set.insert(Signal::SIGTERM);

                    if shard.shard_id().as_u16() == 0
                        && let Ok((sig_cap, _)) = SignalCap::open_masked(term_set)
                    {
                        let _ = shard.spawn(async move {
                            if let Some(buf) = io_pool.acquire_one() {
                                let (res, _buf) = sig_cap.recv_one(ctx, buf, None).await;
                                if res.is_ok() {
                                    SHUTDOWN.store(true, Ordering::Release);
                                }
                            }
                        });
                    }
                }

                if shard.shard_id().as_u16() == 0 {
                    let listener = TcpListenerCap::from_raw(metrics_handle);
                    let _ = shard.spawn(serve_metrics(
                        ctx,
                        io_pool,
                        listener,
                        metrics.telemetry,
                        Some(&SHUTDOWN),
                    ));
                }

                // Set once this shard's connections are done, so that their spans still go out.
                let conns_done: &_ = shard
                    .arena_mut()
                    .alloc_val(AtomicBool::new(false))
                    .map_err(|_| OsError::out_of_memory())?;
                if let Some(otel) = otel {
                    let mut rng = SecureRng::from_os()?;
                    let arena = shard.arena_mut();
                    let resolver: &_ = arena
                        .carve_dns_resolver(ResolverConfig::system(), b"", 16, &mut rng)
                        .and_then(|resolver| arena.alloc_val(resolver))
                        .map_err(|_| OsError::out_of_memory())?;
                    resolver.observe(tel);
                    let dns_io: &_ = arena
                        .alloc_val(DnsIo::new(ctx, &OsSocketFactory, io_pool))
                        .map_err(|_| OsError::out_of_memory())?;
                    let io = PoolIo::new(ctx, io_pool, &OsSocketFactory, clock_ref)
                        .with_dns(resolver, dns_io);
                    let spans = match otel.traces {
                        Some(cfg) => {
                            let io = with_otel_tls(io, shard.arena_mut(), cfg, &args)?;
                            let spans = OtlpExporter::spans_in(shard.arena_mut(), tel, cfg)
                                .and_then(|e| shard.arena_mut().alloc_val(e))
                                .map_err(|_| OsError::out_of_memory())?;
                            Some((spans, io))
                        }
                        None => None,
                    };
                    let spawned = shard.spawn(async move {
                        if let Some((spans, io)) = spans {
                            spans.run(io, Some(conns_done)).await;
                        }

                        while !conns_done.load(Ordering::Acquire) {
                            let _ = ctx.sleep(Duration::from_nanos(50_000_000)).await;
                        }

                        if RECORDING.fetch_sub(1, Ordering::AcqRel) == 1 {
                            RECORDED.store(true, Ordering::Release);
                        }
                    });
                    if spawned.is_ok() {
                        let _ = RECORDING.fetch_add(1, Ordering::Relaxed);
                    }

                    if let Some(cfg) = otel.metrics
                        && shard.shard_id() == ShardId::ZERO
                    {
                        let io = with_otel_tls(io, shard.arena_mut(), cfg, &args)?;
                        let metrics = OtlpExporter::metrics_in(shard.arena_mut(), tel, cfg)
                            .and_then(|e| shard.arena_mut().alloc_val(e))
                            .map_err(|_| OsError::out_of_memory())?;
                        let _ = shard.spawn(metrics.run(io, Some(&RECORDED)));
                    }
                }

                if let Some(fd) = ledger_fd {
                    let ledger = shard.arena_mut().ledger();
                    let sid = shard.shard_id().as_u16();
                    let _ = shard.spawn(async move {
                        let mut label = InlineStr::<16>::new();
                        let _ = write!(label, "shard{sid}");
                        while !SHUTDOWN.load(Ordering::Relaxed) {
                            let t_ns = carbyne_sys::monotonic_nanos()
                                .unwrap_or(0)
                                .saturating_sub(ledger_start_ns);
                            ledger.write_jsonl(
                                label.as_str(),
                                t_ns / LEDGER_INTERVAL_NS,
                                t_ns,
                                &mut |line| {
                                    let _ = write_fd(fd, line);
                                },
                            );
                            if sid == 0 {
                                write_process_record(fd, t_ns / LEDGER_INTERVAL_NS, t_ns, metrics);
                            }

                            let _ = ctx.sleep(Duration::from_nanos(LEDGER_INTERVAL_NS)).await;
                        }
                    });
                }

                if ws_mode {
                    shard.arena_mut().section("app.ws");
                    let (ws_sessions, ws_handshakes, ws_rx) = plan.ws_pools();
                    let ws_tls_pools: &_ = shard
                        .arena_mut()
                        .carve_tls_pools(ws_sessions, ws_handshakes, ws_rx)
                        .and_then(|p| shard.arena_mut().alloc_val(p))
                        .map_err(|_| OsError::out_of_memory())?;
                    let ws_msg_pool: &_ = shard
                        .arena_mut()
                        .carve_pool::<WsMsgBuf>(ws_sessions)
                        .and_then(|p| shard.arena_mut().alloc_val(p))
                        .map_err(|_| OsError::out_of_memory())?;
                    let mut rng = SecureRng::from_os()?;

                    let _ = shard.spawn(async move {
                        let mut incoming = ctx.accept_stream(&listener);
                        loop {
                            if SHUTDOWN.load(Ordering::Relaxed) {
                                break;
                            }

                            let accept_dl = ctx.deadline_in(Duration::from_millis_saturating(50));
                            let Ok(conn) = incoming.next(Some(accept_dl)).await else {
                                continue;
                            };

                            if let Some(trie) = allow_trie
                                && !tcp_peer_addr(&conn).is_some_and(|p| trie.contains_ip(p.ip()))
                            {
                                denied.inc();
                                let _ = ctx.close_raw(conn.into_raw(), None).await;
                                continue;
                            }

                            let mut rng = rng.fork();
                            let raw_handle = conn.raw_handle();

                            let spawned = ctx.spawn(async move {
                                let Some(mut msg_backing) =
                                    ws_msg_pool.acquire_one_with(WsMsgBuf::new)
                                else {
                                    let _ = ctx.close_raw(conn.into_raw(), None).await;
                                    return;
                                };

                                let mut msg_buf = ByteBuf::from_uninit_slice(&mut msg_backing.raw);
                                let io_dl = ctx.deadline_in(Duration::from_secs_saturating(10));
                                let mut tls_lease = if tls_cfg_opt.is_some() {
                                    let Some(l) = ws_tls_pools.acquire_session() else {
                                        let _ = ctx.close_raw(conn.into_raw(), None).await;
                                        return;
                                    };

                                    Some(l)
                                } else {
                                    None
                                };

                                let transport = if let (Some(tcfg), Some(lease)) =
                                    (tls_cfg_opt, tls_lease.as_mut())
                                {
                                    match TlsStream::accept_pooled(
                                        ctx,
                                        io_pool,
                                        conn,
                                        lease,
                                        ws_tls_pools,
                                        tcfg,
                                        clock_ref.unix_now(),
                                        &mut rng,
                                        Some(io_dl),
                                    )
                                    .await
                                    {
                                        Ok(ts) => HttpTransport::Tls(ts),
                                        Err(_) => return,
                                    }
                                } else {
                                    HttpTransport::Plain(conn)
                                };

                                let Ok((_path, mut ws)) = server
                                    .accept_websocket(ctx, transport, None, WsLimits::STANDARD)
                                    .await
                                else {
                                    return;
                                };

                                loop {
                                    msg_buf.clear();
                                    let dl = ctx.deadline_in(Duration::from_secs_saturating(10));
                                    match ws
                                        .recv_message(
                                            ctx,
                                            io_pool,
                                            &mut msg_buf,
                                            &mut rng,
                                            Some(dl),
                                        )
                                        .await
                                    {
                                        Ok((WsMessageKind::Text, n)) => {
                                            if let Ok(s) = core::str::from_utf8(
                                                msg_buf.as_bytes().get(..n).unwrap_or(&[]),
                                            ) {
                                                let _ = ws
                                                    .send_text(ctx, io_pool, s, &mut rng, Some(dl))
                                                    .await;
                                            }
                                        }
                                        Ok((WsMessageKind::Binary, n)) => {
                                            let _ = ws
                                                .send_binary(
                                                    ctx,
                                                    io_pool,
                                                    msg_buf.as_bytes().get(..n).unwrap_or(&[]),
                                                    &mut rng,
                                                    Some(dl),
                                                )
                                                .await;
                                        }
                                        Ok((WsMessageKind::Close(_), _)) => {
                                            let _ = ws
                                                .send_close(
                                                    ctx,
                                                    io_pool,
                                                    WsCloseCode::Normal,
                                                    "",
                                                    &mut rng,
                                                    Some(dl),
                                                )
                                                .await;
                                            break;
                                        }
                                        Ok((WsMessageKind::Ping | WsMessageKind::Pong, _)) => {}
                                        Err(_) => break,
                                    }
                                }

                                ws.close(ctx, io_pool, Some(io_dl)).await;
                            });

                            if spawned.is_err() {
                                let _ = ctx.close_raw(raw_handle, None).await;
                            }
                        }

                        let _ = listener;
                        conns_done.store(true, Ordering::Release);
                    });
                } else if let Some(tls_cfg) = tls_cfg_opt {
                    let mut rng = SecureRng::from_os()?;
                    let _ = shard.spawn(async move {
                        server
                            .serve_tls_listener(
                                ctx,
                                &listener,
                                tls_cfg,
                                clock_ref,
                                &mut rng,
                                Some(&SHUTDOWN),
                                None,
                                handler,
                            )
                            .await;
                        conns_done.store(true, Ordering::Release);
                    });
                } else {
                    let _ = shard.spawn(async move {
                        server
                            .serve_listener(
                                ctx,
                                &listener,
                                clock_ref,
                                Some(&SHUTDOWN),
                                None,
                                handler,
                            )
                            .await;
                        conns_done.store(true, Ordering::Release);
                    });
                }

                let _ = shard.run_until_done()?;
                Ok(0)
            });

        let ok = res.is_ok();
        if let Some(fd) = ledger_fd {
            // Final snapshot of every map, one past the last periodic sequence number.
            let t_ns = carbyne_sys::monotonic_nanos()
                .unwrap_or(0)
                .saturating_sub(ledger_start_ns);
            let seq = t_ns / LEDGER_INTERVAL_NS + 1;
            maps.write_mem_ledger(seq, t_ns, &mut |line| {
                let _ = write_fd(fd, line);
            });
            write_process_record(fd, seq, t_ns, metrics);
            let _ = close_fd(fd);
        }

        if ok {
            0
        } else {
            let _ = carbyne_sys::write_stderr_all(b"carbyne_http_server failed\n");
            1
        }
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn main(args: carbyne_sys::ProcessArgs) -> i32 {
    os_server::run(args)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_cli::parse_u16;
    let _ = carbyne_sys::write_stderr_all(b"carbyne_http_server requires Linux or Darwin\n");
    1
}

carbyne_sys::entry!(main);
