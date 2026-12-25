//! HTTP requests that are part of a trace.

use core::cell::Cell;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_http::{
    ClientRequest, DEFAULT_MAX_HEADERS, H2Connection, H2Role, Headers, HttpLimits, HttpServer,
    RadixRouter, Request, ResponseBuilder, ServerConfig, StatusCode, WellKnownHeader,
    http1_request, http2_request,
};
use carbyne_io::ShardId;
use carbyne_ops::{Registry, RegistryConfig};
use carbyne_rand::Seed;
use carbyne_runtime::ArenaRuntimeExt;
use carbyne_sim::{SimConfig, SimEngine};
use carbyne_sys::ProcessArgs;
use carbyne_time::{Duration, ManualClock, UnixTimestamp};

use crate::span_lines::{CALLER, all_slots_free, describe, same_lines, trace};
use crate::{check, raw_exchange};

const QUIET: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";

/// Every request that reaches a traced server, over HTTP/1.1 and HTTP/2, with and without a
/// caller that traces.
pub(crate) fn test_traced_requests_dst(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(16 * 1024 * 1024, args).map_err(|_| 1450)?;
    let mut arena = map.arena();
    let mut own = arena
        .split(4 * 1024 * 1024, Align::PAGE_4K)
        .map_err(|_| 1450)?;
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x5452_4143), 2, 1);
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1451)?;
    let (ln, addr) = sim.bind_tcp_listener(0, 8080).map_err(|_| 1451)?;
    let socks: [_; 4] = core::array::from_fn(|_| sim.open_tcp_socket(1).ok());
    let [Some(raw), Some(h1), Some(h2), Some(late)] = socks else {
        return Err(1451);
    };
    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1451)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1451)?;

    let telemetry = Registry::new_in(&mut own, RegistryConfig::new("trace", 2))
        .and_then(Registry::finish)
        .map_err(|_| 1452)?;
    let srv_tel = telemetry.claim(ShardId::ZERO).ok_or(1452)?;
    let srv_tel = trace(srv_tel, &mut own, 1).ok_or(1452)?;
    let cli_tel = telemetry.claim(ShardId::new(1)).ok_or(1452)?;
    let cli_tel = trace(cli_tel, &mut own, 2).ok_or(1452)?;
    let cli_tel: &_ = own.alloc_val(cli_tel).map_err(|_| 1452)?;
    let srv = HttpServer::new_in(&mut own, pool0, ServerConfig::STANDARD, 1).map_err(|_| 1452)?;
    srv.observe(srv_tel);
    let srv: &_ = own.alloc_val(srv).map_err(|_| 1452)?;
    let clock: &_ = own
        .alloc_val(ManualClock::new(
            carbyne_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 1452)?;

    let mut router = RadixRouter::<u8, 8>::new();
    router.get("/users/:id", 1).map_err(|_| 1453)?;
    router.post("/users/:id", 1).map_err(|_| 1453)?;
    let router: &_ = own.alloc_val(router).map_err(|_| 1453)?;
    let handler: &_ = own
        .alloc_val(|req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
            if req.path == "/fail" {
                return res.set_status(StatusCode::INTERNAL_SERVER_ERROR);
            }

            router.dispatch(req, res, |_, _, req, res| {
                let trace = req.trace();
                if let Some(span) = req.span() {
                    let same = span.context(*trace) == *trace;
                    span.add("app.state", trace.tracestate());
                    span.add("app.same", u16::from(same));
                    if let Some(own) = req.headers.get("x-app") {
                        span.add("app.header", own.as_str().unwrap_or("?"));
                    }
                }

                let _ = res.write_body(&trace.traceparent());
                let _ = res.write_body(trace.tracestate().as_bytes());
            });
        })
        .map_err(|_| 1453)?;
    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        srv.serve_listener(ctx0, &ln, clock, None, Some(4), handler)
            .await;
        let _ = ctx0.close_raw(ln.into_raw(), None).await;
    });

    let backing = own.alloc_uninit::<u8>(1_024).map_err(|_| 1454)?;
    let h2_state = own
        .alloc_val(H2Connection::new(H2Role::Client, HttpLimits::STANDARD))
        .map_err(|_| 1454)?;
    let stale: &_ = {
        let mut headers = Headers::<DEFAULT_MAX_HEADERS>::new();
        let _ = headers.append_known(WellKnownHeader::Traceparent, QUIET);
        let _ = headers.append("x-app", "own");
        let _ = headers.append_known(WellKnownHeader::Tracestate, "z=9");
        own.alloc_val(headers).map_err(|_| 1454)?
    };
    let step: &_ = own.alloc_val(Cell::new(0)).map_err(|_| 1454)?;

    let client = async move {
        let dl = ctx1.deadline_in(Duration::from_secs_saturating(5));
        let mut out = ByteBuf::from_uninit_slice(backing);
        if ctx1.connect(&raw, addr, Some(dl)).await.is_err() {
            return;
        }

        let caller = ["traceparent: ", CALLER, "\r\n"];
        let quiet = ["traceparent: ", QUIET, "\r\n"];
        let none = [""; 3];
        // What is sent, and what the handler then sees: a status, and how its trace begins and
        // ends.
        let cases = [
            (
                "GET /users/7?q=1&sig=secret HTTP/1.1\r\nhost: svc.test:81\r\n\
                 tracestate: a=1\r\nuser-agent: probe/1\r\ntracestate: b=2\r\n",
                caller,
                "\r\n",
                (200, "00-4bf92f3577b34da6a3ce929d0e0e4736-", "-01a=1,b=2"),
            ),
            (
                "POST /users/7 HTTP/1.1\r\nhost: svc.test\r\ncontent-length: 5\r\ntracestate: a=1\r\n",
                caller,
                "\r\nhello",
                (200, "00-4bf92f3577b34da6a3ce929d0e0e4736-", "-01a=1"),
            ),
            (
                "GET /users/7 HTTP/1.1\r\nhost: svc.test\r\ntracestate: a=1\r\n",
                quiet,
                "\r\n",
                (200, QUIET, "-00a=1"),
            ),
            (
                "GET /users/7 HTTP/1.1\r\nhost: svc.test\r\ntraceparent: 00-1-1-01\r\n",
                caller,
                "\r\n",
                (200, "00-", "-01"),
            ),
            (
                "BREW /fail HTTP/1.1\r\nhost: svc.test\r\n",
                none,
                "\r\n",
                (500, "", ""),
            ),
            (
                "GET /missing HTTP/1.1\r\nhost: svc.test\r\n",
                none,
                "\r\n",
                (404, "", ""),
            ),
            (
                "PUT /users/7 HTTP/1.1\r\nhost: a b\r\n",
                caller,
                "\r\n",
                (400, "", ""),
            ),
        ];
        for (head, trace, end, (status, start_of_body, end_of_body)) in cases {
            let parts = [head, trace[0], trace[1], trace[2], end].map(str::as_bytes);
            let answer = raw_exchange(ctx1, &raw, pool1, &parts, &mut out, dl).await;
            let Some((got, at)) = answer else {
                return;
            };
            let body = out.as_bytes().get(at..).unwrap_or(&[]);
            if got != status
                || !body.starts_with(start_of_body.as_bytes())
                || !body.ends_with(end_of_body.as_bytes())
            {
                return;
            }

            step.set(step.get() + 1);
        }

        let _ = ctx1.close_raw(raw.into_raw(), None).await;

        // Only its place is passed on if the request itself is not observed.
        let caller = crate::span_lines::caller();
        let get = ClientRequest::get("/users/7?sig=s").host("svc.test:81");
        let relayed = get.parent(&caller).headers(stale);
        let observed = relayed.observe(cli_tel);
        let root = get.observe(cli_tel).headers(stale);
        if ctx1.connect(&h1, addr, Some(dl)).await.is_ok() {
            for req in [&relayed, &observed, &root] {
                out.clear();
                let done = http1_request(ctx1, &h1, pool1, req, &mut out).await;
                if done.is_ok_and(|r| r.status == StatusCode::OK) && !out.as_bytes().ends_with(b"9")
                {
                    step.set(step.get() + 1);
                }
            }
        }

        let _ = ctx1.close_raw(h1.into_raw(), None).await;
        let post = ClientRequest::post("/users/7", b"hello").host("svc.test:81");
        let post = post.observe(cli_tel).parent(&caller);
        if ctx1.connect(&h2, addr, Some(dl)).await.is_ok() {
            for req in [&relayed, &observed, &root, &post] {
                out.clear();
                let done = http2_request(ctx1, &h2, pool1, h2_state, req, &mut out).await;
                if done.is_ok_and(|r| r.status == StatusCode::OK) && !out.as_bytes().ends_with(b"9")
                {
                    step.set(step.get() + 1);
                }
            }
        }

        let _ = ctx1.close_raw(h2.into_raw(), None).await;
    };
    let tasks = own.carve_task_pool(1).map_err(|_| 1455)?;
    let tasks: &_ = own.alloc_val(tasks).map_err(|_| 1455)?;
    let client = ctx1.spawn_from_pool(tasks, client).map_err(|_| 1455)?;
    let _ = sim.spawn_on(1, ShardId::ZERO, client);
    let _ = sim.run_until(carbyne_time::Instant::from_nanos(6_000_000_000), 400_000);

    let mut body = ByteBuf::new_in(&mut own, 32 * 1024).map_err(|_| 1456)?;
    let mut text = ByteBuf::new_in(&mut own, 32 * 1024).map_err(|_| 1456)?;
    let lines = describe(&[*cli_tel, srv_tel], &mut body, &mut text).ok_or(1456)?;
    same_lines(
        lines,
        &[
            "0<caller CLIENT GET http.request.method=GET server.address=svc.test \
             server.port=81 url.full=http://svc.test:81/users/7?sig=REDACTED \
             network.protocol.version=1.1 http.response.status_code=200",
            "1 CLIENT GET http.request.method=GET server.address=svc.test server.port=81 \
             url.full=http://svc.test:81/users/7?sig=REDACTED network.protocol.version=1.1 \
             http.response.status_code=200",
            "2<caller CLIENT GET http.request.method=GET server.address=svc.test \
             server.port=81 url.full=http://svc.test:81/users/7?sig=REDACTED \
             network.protocol.version=2 http.response.status_code=200",
            "3 CLIENT GET http.request.method=GET server.address=svc.test server.port=81 \
             url.full=http://svc.test:81/users/7?sig=REDACTED network.protocol.version=2 \
             http.response.status_code=200",
            "4<caller CLIENT POST http.request.method=POST server.address=svc.test \
             server.port=81 url.full=http://svc.test:81/users/7 network.protocol.version=2 \
             http.response.status_code=200",
            "5<caller SERVER GET /users/:id http.request.method=GET url.scheme=http \
             network.protocol.version=1.1 server.address=svc.test server.port=81 \
             url.path=/users/7 url.query=q=1&sig=REDACTED user_agent.original=probe/1 \
             app.state=a=1,b=2 app.same=1 http.route=/users/:id \
             http.response.status_code=200",
            "6<caller SERVER POST /users/:id http.request.method=POST url.scheme=http \
             network.protocol.version=1.1 server.address=svc.test server.port=80 \
             url.path=/users/7 app.state=a=1 app.same=1 http.route=/users/:id \
             http.response.status_code=200",
            "7 SERVER GET /users/:id http.request.method=GET url.scheme=http \
             network.protocol.version=1.1 server.address=svc.test server.port=80 \
             url.path=/users/7 app.state= app.same=1 http.route=/users/:id \
             http.response.status_code=200",
            "8 SERVER HTTP ERROR http.request.method=_OTHER \
             http.request.method_original=BREW url.scheme=http \
             network.protocol.version=1.1 server.address=svc.test server.port=80 \
             url.path=/fail http.response.status_code=500 error.type=500",
            "9 SERVER GET http.request.method=GET url.scheme=http \
             network.protocol.version=1.1 server.address=svc.test server.port=80 \
             url.path=/missing http.response.status_code=404",
            "10 SERVER PUT http.request.method=PUT url.scheme=http \
             network.protocol.version=1.1 http.response.status_code=400",
            "11<caller SERVER GET /users/:id http.request.method=GET url.scheme=http \
             network.protocol.version=1.1 server.address=svc.test server.port=81 \
             url.path=/users/7 url.query=sig=REDACTED app.state=a=1 app.same=1 \
             app.header=own http.route=/users/:id http.response.status_code=200",
            "12<0 SERVER GET /users/:id http.request.method=GET url.scheme=http \
             network.protocol.version=1.1 server.address=svc.test server.port=81 \
             url.path=/users/7 url.query=sig=REDACTED app.state=a=1 app.same=1 \
             app.header=own http.route=/users/:id http.response.status_code=200",
            "13<1 SERVER GET /users/:id http.request.method=GET url.scheme=http \
             network.protocol.version=1.1 server.address=svc.test server.port=81 \
             url.path=/users/7 url.query=sig=REDACTED app.state= app.same=1 \
             app.header=own http.route=/users/:id http.response.status_code=200",
            "14<caller SERVER GET /users/:id http.request.method=GET url.scheme=http \
             network.protocol.version=2 server.address=svc.test server.port=81 \
             url.path=/users/7 url.query=sig=REDACTED app.state=a=1 app.same=1 \
             app.header=own http.route=/users/:id http.response.status_code=200",
            "15<2 SERVER GET /users/:id http.request.method=GET url.scheme=http \
             network.protocol.version=2 server.address=svc.test server.port=81 \
             url.path=/users/7 url.query=sig=REDACTED app.state=a=1 app.same=1 \
             app.header=own http.route=/users/:id http.response.status_code=200",
            "16<3 SERVER GET /users/:id http.request.method=GET url.scheme=http \
             network.protocol.version=2 server.address=svc.test server.port=81 \
             url.path=/users/7 url.query=sig=REDACTED app.state= app.same=1 \
             app.header=own http.route=/users/:id http.response.status_code=200",
            "17<4 SERVER POST /users/:id http.request.method=POST url.scheme=http \
             network.protocol.version=2 server.address=svc.test server.port=81 \
             url.path=/users/7 app.state=a=1 app.same=1 http.route=/users/:id \
             http.response.status_code=200",
        ],
        1457,
    )?;
    check(step.get() == 14, 1458)?;

    // A stranger's longest texts are cut, and none of them pushes out what comes after.
    let long: &_ = own.alloc_val([b'x'; 1_000]).map_err(|_| 1460)?;
    let backing = own.alloc_uninit::<u8>(1_024).map_err(|_| 1460)?;
    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        let dl = ctx1.deadline_in(Duration::from_secs_saturating(5));
        let mut out = ByteBuf::from_uninit_slice(backing);
        if ctx1.connect(&late, addr, Some(dl)).await.is_ok() {
            let end = b" HTTP/1.1\r\nhost: svc.test\r\nuser-agent: ";
            let parts: [&[u8]; 7] = [b"QUERY /", long, b"?", long, end, long, b"\r\n\r\n"];
            let answer = raw_exchange(ctx1, &late, pool1, &parts, &mut out, dl).await;
            step.set(answer.map_or(0, |(status, _)| status.into()));
        }

        let _ = ctx1.close_raw(late.into_raw(), None).await;
    });
    let _ = sim.run_until(carbyne_time::Instant::from_nanos(12_000_000_000), 400_000);
    let line = describe(&[srv_tel], &mut body, &mut text).ok_or(1461)?;
    let whole = line.starts_with("0 SERVER QUERY http.request.method=QUERY url.scheme=http ")
        && line.contains(" url.path=/xxxx")
        && line.contains(" url.query=xxxx")
        && line.contains(" user_agent.original=xxxx")
        && line.ends_with("x http.response.status_code=404\n");
    check(step.get() == 404 && whole, 1462)?;
    check(all_slots_free(*cli_tel) && all_slots_free(srv_tel), 1459)
}
