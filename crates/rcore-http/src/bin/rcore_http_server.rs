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

use rcore_alloc::{Align, MemoryMap};
use rcore_bytes::ByteBuf;
use rcore_encoding::json::JsonWriter;
use rcore_http::{
    ConnState, RadixRouter, Request, ResponseBuilder, RouteMatch, ServerConfig, StatusCode,
    WellKnownHeader, serve_connection,
};
use rcore_io::{IoPoolConfig, bind_tcp_listener};
use rcore_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use rcore_rand::Seed;
use rcore_runtime::signal::{SignalCap, SignalSet};
use rcore_runtime::{ShardedConfig, ShardedRuntime};
use rcore_sys::{Errno, ProcessArgs};
use rcore_text::parse_u64_ascii;
use rcore_time::OsClock;

rcore_sys::entry!(main);

#[derive(Clone, Copy)]
enum Route {
    Root,
    Health,
    Json,
    User,
    Echo,
}

fn build_router() -> RadixRouter<Route, 16> {
    let mut r = RadixRouter::new();
    let _ = r.get("/", Route::Root);
    let _ = r.get("/health", Route::Health);
    let _ = r.get("/json", Route::Json);
    let _ = r.get("/users/:id", Route::User);
    let _ = r.post("/echo", Route::Echo);
    r
}

fn handle_request(
    router: &RadixRouter<Route, 16>,
    req: &Request<'_>,
    res: &mut ResponseBuilder<'_>,
) {
    match router.lookup(req.method, req.path) {
        RouteMatch::Matched { handler, params } => match handler {
            Route::Root => res.text(StatusCode::OK, "hello from rcore-http\n"),
            Route::Health => res.json_bytes(StatusCode::OK, br#"{"status":"ok"}"#),
            Route::Json => {
                res.set_status(StatusCode::OK);
                let _ = res.header_known(WellKnownHeader::ContentType, "application/json");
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
                let _ = res.header_known(WellKnownHeader::ContentType, "application/json");
                let mut w = JsonWriter::new(res.body_buf());
                let _ = w.begin_object();
                let _ = w.key("id");
                let _ = w.write_str(id);
                let _ = w.end_object();
            }
            Route::Echo => {
                res.set_status(StatusCode::OK);
                let _ = res.header_known(WellKnownHeader::ContentType, "application/octet-stream");
                let _ = res.write_body(req.body);
            }
        },
        RouteMatch::MethodNotAllowed { allowed } => {
            res.method_not_allowed(allowed);
        }
        RouteMatch::NotFound => res.text(StatusCode::NOT_FOUND, "not found\n"),
    }
}

#[allow(clippy::too_many_lines)]
fn main(args: ProcessArgs) -> i32 {
    let mut port: u16 = 8080;
    let mut max_shards: u16 = 4;

    let mut arg_iter = args.args().skip(1);
    if let Some(p_arg) = arg_iter.next()
        && let Ok(v) = parse_u64_ascii(p_arg)
        && let Ok(p16) = u16::try_from(v)
    {
        port = p16;
    }
    if let Some(s_arg) = arg_iter.next()
        && let Ok(v) = parse_u64_ascii(s_arg)
        && let Ok(s16) = u16::try_from(v)
        && s16 >= 1
    {
        max_shards = s16;
    }

    let clock = OsClock::from_args(args);
    let mut cfg = ShardedConfig::for_args(&args, Seed::from_u64(0x4854_5450_2026));
    cfg.max_shards = Some(max_shards);
    cfg.shard_arena_bytes = 32 * 1024 * 1024;
    cfg.io_pool = Some(IoPoolConfig::page_4k(512, 16 * 1024));
    cfg.reactor.uring.sq_entries = 512;
    cfg.reactor.shard.max_inflight_io = 512;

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

        // Pre-allocate shard-local `Pool<ConnState>` for 128 concurrent connections per shard.
        let conn_pool = shard
            .arena_mut()
            .carve_pool_aligned::<ConnState>(128, Align::CACHE_LINE)
            .map_err(|_| Errno::ENOMEM)?;
        let conn_pool_ref: &_ = shard
            .arena_mut()
            .alloc_val(conn_pool)
            .map_err(|_| Errno::ENOMEM)?;
        let router_ref: &_ = shard
            .arena_mut()
            .alloc_val(build_router())
            .map_err(|_| Errno::ENOMEM)?;
        let http_cfg = ServerConfig::STANDARD;

        let ctx = shard.reactor().ctx();

        // Watch SIGTERM / SIGINT / SIGHUP / SIGQUIT on shard 0 via signalfd for clean shutdown
        // (ShardedRuntime masks async signals across worker threads so signalfd handles them).
        if shard.shard_id().as_u16() == 0
            && let Ok((sig_cap, _)) = SignalCap::open_masked(SignalSet::shutdown_and_reload())
        {
            let _ = shard.spawn(async move {
                if let Some(buf) = io_pool.acquire_one() {
                    let (_res, _buf) = sig_cap.recv_one(ctx, buf, None).await;
                }
                rcore_sys::exit(0);
            });
        }

        let _ = shard.spawn(async move {
            loop {
                match ctx.accept(&listener, None).await {
                    Ok(conn) => {
                        let Some(mut state_slot) = conn_pool_ref.acquire_one_uninit() else {
                            let _ = ctx.close_raw(conn.raw_handle(), None).await;
                            continue;
                        };
                        let _ = ctx.spawn(async move {
                            let state = ConnState::init_in(&mut state_slot);
                            let mut h = |req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                                handle_request(router_ref, req, res);
                            };
                            let _ = serve_connection(
                                ctx, conn, io_pool, &http_cfg, &clock, state, &mut h,
                            )
                            .await;
                        });
                    }
                    Err(Errno::EAGAIN | Errno::EINTR | Errno::ECONNABORTED) => {}
                    Err(_) => break,
                }
            }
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
