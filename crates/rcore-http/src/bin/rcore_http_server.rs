//! Freestanding `#![no_std]` `#![no_main]` multi-shard HTTP/1.0 + HTTP/1.1 + HTTP/2 (`h2c`)
//! benchmark & load-test server (`rcore_http_server`).
//!
//! Usage:
//!   `rcore_http_server [port] [shards]` (defaults: `127.0.0.1:8080`, `4` shards)
//!
//! Routes:
//!   `GET  /`           -> `200 OK` `"hello from rcore-http\n"`
//!   `GET  /health`     -> `200 OK` `{"status":"ok"}`
//!   `GET  /json`       -> `200 OK` dynamically serialized JSON payload
//!   `GET  /users/:id`  -> `200 OK` JSON with extracted `:id` param
//!   `POST /echo`       -> `200 OK` echoes request body

#![no_std]
#![no_main]

use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rcore_alloc::MemoryMap;
use rcore_bytes::ByteBuf;
use rcore_encoding::json::JsonWriter;
use rcore_http::{
    HttpServer, RadixRouter, Request, ResponseBuilder, RouteParams, ServerConfig, StatusCode,
    WellKnownHeader,
};
use rcore_io::{IoPoolConfig, bind_tcp_listener};
use rcore_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use rcore_rand::Seed;
use rcore_runtime::ops::{Counter, OpenMetricsWriter};
use rcore_runtime::signal::{Signal, SignalCap, SignalSet};
use rcore_runtime::{InlineSlabConfig, ShardedConfig, ShardedRuntime};
use rcore_sys::{Errno, ProcessArgs};
use rcore_text::parse_u64_ascii;
use rcore_time::OsClock;

rcore_sys::entry!(main);

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static HTTP_REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
enum Route {
    Root,
    Health,
    Metrics,
    Json,
    User,
    Echo,
}

fn build_router() -> RadixRouter<Route, 16> {
    let mut r = RadixRouter::new();
    let _ = r.get("/", Route::Root);
    let _ = r.get("/health", Route::Health);
    let _ = r.get("/metrics", Route::Metrics);
    let _ = r.get("/json", Route::Json);
    let _ = r.get("/users/:id", Route::User);
    let _ = r.post("/echo", Route::Echo);
    r
}

fn handle_route(
    route: Route,
    params: &RouteParams<'_>,
    req: &Request<'_>,
    res: &mut ResponseBuilder<'_>,
) {
    let total = HTTP_REQUESTS_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
    match route {
        Route::Root => res.text(StatusCode::OK, "hello from rcore-http\n"),
        Route::Health => res.json_bytes(StatusCode::OK, br#"{"status":"ok"}"#),
        Route::Metrics => {
            res.set_status(StatusCode::OK);
            let _ = res.set_header_known(
                WellKnownHeader::ContentType,
                "text/plain; version=0.0.4; charset=utf-8",
            );
            let mut w = OpenMetricsWriter::new(res.body_buf());
            let _ = w.write_counter("rcore_http_requests_total", &[], Counter::new(total));
            let _ = w.finish();
        }
        Route::Json => {
            res.set_status(StatusCode::OK);
            let _ = res.set_header_known(WellKnownHeader::ContentType, "application/json");
            let mut w = JsonWriter::new(res.body_buf());
            let _ = w.begin_object();
            let _ = w.key("server");
            let _ = w.write_str("rcore-http");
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
        Route::Echo => {
            res.set_status(StatusCode::OK);
            let _ = res.set_header_known(WellKnownHeader::ContentType, "application/octet-stream");
            let _ = res.write_body(req.body);
        }
    }
}

fn parse_cli(args: &ProcessArgs) -> (u16, u16) {
    let mut port: u16 = 8080;
    let mut max_shards: u16 = 4;

    let mut arg_iter = args.args().skip(1);
    let mut pos_idx = 0u8;
    while let Some(arg) = arg_iter.next() {
        if arg == b"--port" || arg == b"-p" {
            if let Some(val) = arg_iter.next()
                && let Ok(v) = parse_u64_ascii(val)
                && let Ok(p16) = u16::try_from(v)
            {
                port = p16;
            }
        } else if arg == b"--shards" || arg == b"-s" {
            if let Some(val) = arg_iter.next()
                && let Ok(v) = parse_u64_ascii(val)
                && let Ok(s16) = u16::try_from(v)
                && s16 >= 1
            {
                max_shards = s16;
            }
        } else if let Ok(v) = parse_u64_ascii(arg) {
            if pos_idx == 0
                && let Ok(p16) = u16::try_from(v)
            {
                port = p16;
                pos_idx = 1;
            } else if pos_idx == 1
                && let Ok(s16) = u16::try_from(v)
                && s16 >= 1
            {
                max_shards = s16;
                pos_idx = 2;
            }
        }
    }
    (port, max_shards)
}

fn main(args: ProcessArgs) -> i32 {
    let (port, max_shards) = parse_cli(&args);

    let clock = OsClock::from_args(args);
    let mut cfg = ShardedConfig::for_args(&args, Seed::from_u64(0x4854_5450_2026));
    cfg.max_shards = Some(max_shards);
    // 24 MiB per shard covers 128 pre-allocated HTTP/2 sessions + 256 x 32 KiB DMA buffers.
    cfg.shard_arena_bytes = 24 * 1024 * 1024;
    cfg.io_pool = Some(IoPoolConfig::page_4k(256, 32 * 1024));
    cfg.reactor.uring.sq_entries = 512;
    cfg.reactor.shard.max_inflight_io = 512;
    cfg.reactor.shard.max_tasks = 256;
    cfg.reactor.shard.inline_slabs = InlineSlabConfig::new(64, 160, 160);

    let Ok(mut out_map) = MemoryMap::new(64 * 1024, &args) else {
        let _ = rcore_sys::write_stderr_all(b"failed to map output arena\n");
        return 1;
    };
    let mut out_arena = out_map.arena();
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

    let res = ShardedRuntime::run::<u64, u64, _>(&mut out_arena, clock, cfg, move |shard| {
        let Some(io_pool) = shard.io_pool() else {
            return Err(Errno::ENOMEM);
        };
        let (listener, bound) = bind_tcp_listener(bind_addr, 2048, true)?;
        if shard.shard_id().as_u16() == 0 {
            let mut msg_raw = [const { MaybeUninit::<u8>::uninit() }; 96];
            let mut msg = ByteBuf::from_uninit_slice(&mut msg_raw);
            let _ = msg.put_slice(b"rcore_http_server listening on 127.0.0.1:");
            let mut p_str = rcore_bytes::InlineStr::<8>::new();
            let _ = core::fmt::Write::write_fmt(&mut p_str, format_args!("{}", bound.port()));
            let _ = msg.put_slice(p_str.as_bytes());
            let _ = msg.put_slice(b"\n");
            let _ = rcore_sys::write_stdout_all(msg.as_bytes());
        }

        let server_val =
            HttpServer::new_in(shard.arena_mut(), io_pool, ServerConfig::STANDARD, 128)
                .map_err(|_| Errno::ENOMEM)?;
        let server: &_ = shard
            .arena_mut()
            .alloc_val(server_val)
            .map_err(|_| Errno::ENOMEM)?;
        let router: &_ = shard
            .arena_mut()
            .alloc_val(build_router())
            .map_err(|_| Errno::ENOMEM)?;
        let clock_ref: &_ = shard
            .arena_mut()
            .alloc_val(clock)
            .map_err(|_| Errno::ENOMEM)?;

        let ctx = shard.reactor().ctx();

        // Watch SIGINT / SIGTERM on shard 0 via signalfd for graceful drain across all shards.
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

        let _ = shard.spawn(async move {
            server
                .serve_listener(
                    ctx,
                    &listener,
                    clock_ref,
                    Some(&SHUTDOWN),
                    None,
                    |req, res| {
                        router.dispatch(req, res, handle_route);
                    },
                )
                .await;
        });

        let _ = shard.run_until_done()?;
        Ok(0)
    });

    if res.is_ok() {
        0
    } else {
        let _ = rcore_sys::write_stderr_all(b"rcore_http_server failed\n");
        1
    }
}
