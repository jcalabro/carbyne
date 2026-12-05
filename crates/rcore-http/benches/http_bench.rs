#![no_std]
#![no_main]

use core::hint::black_box;
use core::mem::MaybeUninit;

use rcore_bytes::ByteBuf;
use rcore_http::{
    CLIENT_PREFACE, DEFAULT_MAX_HEADERS, H2Connection, H2Role, Headers, HttpLimits, Method,
    RadixRouter, StatusCode, Version, encode_response_head, parse_request_head,
};
use rcore_sys::{ProcessArgs, monotonic_nanos};

rcore_sys::entry!(main);

fn write_u64(buf: &mut [u8], pos: &mut usize, mut v: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        #[allow(clippy::cast_possible_truncation)]
        {
            digits[i] = b'0' + (v % 10) as u8;
        }
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let slice = &digits[i..];
    let end = (*pos + slice.len()).min(buf.len());
    let take = end - *pos;
    buf[*pos..end].copy_from_slice(&slice[..take]);
    *pos = end;
}

fn write_str(buf: &mut [u8], pos: &mut usize, s: &[u8]) {
    let end = (*pos + s.len()).min(buf.len());
    let take = end - *pos;
    buf[*pos..end].copy_from_slice(&s[..take]);
    *pos = end;
}

fn report(name: &[u8], val: u64, unit: &[u8]) {
    let mut line = [0u8; 128];
    let mut pos = 0usize;
    write_str(&mut line, &mut pos, name);
    write_str(&mut line, &mut pos, b": ");
    write_u64(&mut line, &mut pos, val);
    write_str(&mut line, &mut pos, unit);
    write_str(&mut line, &mut pos, b"\n");
    let _ = rcore_sys::write_stdout_all(&line[..pos]);
}

fn main(args: ProcessArgs) -> i32 {
    let full = args.env(b"RCORE_BENCH").is_some_and(|v| v == b"full")
        || args.args().any(|a| a == b"--full");
    let iters: u64 = if full { 500_000 } else { 2_000 };
    let limits = HttpLimits::STANDARD;

    // 1. HTTP/1.1 request parse throughput
    let req_bytes = b"GET /users/42?expand=profile HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: oha/1.0\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n";
    let mut acc = 0usize;
    let t0 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        if let Ok(rcore_http::H1ParseStatus::Complete { head, head_len }) =
            parse_request_head::<DEFAULT_MAX_HEADERS>(black_box(req_bytes), &limits)
        {
            acc ^= head_len ^ head.headers.len();
        }
    }
    let dt0 = monotonic_nanos().unwrap_or(0).saturating_sub(t0).max(1);
    report(
        b"h1_parse_req",
        u64::try_from(u128::from(iters) * 1_000_000_000 / u128::from(dt0)).unwrap_or(0),
        b" req/s",
    );

    // 2. HTTP/1.1 response head encode throughput
    let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    let _ = hdrs.append("content-type", "application/json");
    let date = *b"Sat, 05 Dec 2026 22:00:00 GMT";
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let t1 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let mut out = ByteBuf::from_uninit_slice(&mut raw);
        let _ = encode_response_head(
            Version::Http11,
            StatusCode::OK,
            black_box(&hdrs),
            Some(21),
            false,
            true,
            Some(&date),
            &mut out,
        );
        acc ^= out.len();
    }
    let dt1 = monotonic_nanos().unwrap_or(0).saturating_sub(t1).max(1);
    report(
        b"h1_encode_resp",
        u64::try_from(u128::from(iters) * 1_000_000_000 / u128::from(dt1)).unwrap_or(0),
        b" resp/s",
    );

    // 3. RadixRouter lookup throughput
    let mut router: RadixRouter<u32, 32> = RadixRouter::new();
    let _ = router.get("/", 1);
    let _ = router.get("/health", 2);
    let _ = router.get("/api/v1/users/:id/orders/:oid", 3);
    let _ = router.get("/files/*rest", 4);
    let t2 = monotonic_nanos().unwrap_or(0);
    for _ in 0..iters {
        let m = router.lookup(Method::Get, black_box("/api/v1/users/991/orders/42"));
        if let rcore_http::RouteMatch::Matched { handler, params } = m {
            acc ^= (handler as usize) ^ params.len();
        }
    }
    let dt2 = monotonic_nanos().unwrap_or(0).saturating_sub(t2).max(1);
    report(
        b"router_lookup",
        u64::try_from(u128::from(iters) * 1_000_000_000 / u128::from(dt2)).unwrap_or(0),
        b" lookups/s",
    );

    // 4. HTTP/2 + HPACK full client->server->client stream roundtrip
    let h2_iters = iters / 5;
    let mut client = H2Connection::new(H2Role::Client, limits);
    let mut server = H2Connection::new(H2Role::Server, limits);
    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 1024];
    let mut s_raw = [const { MaybeUninit::<u8>::uninit() }; 1024];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    let mut s_out = ByteBuf::from_uninit_slice(&mut s_raw);
    let _ = client.write_initial_preface(&mut c_out);
    let _ = server.step(c_out.as_bytes(), &mut s_out);
    let _ = server.step(&c_out.as_bytes()[CLIENT_PREFACE.len()..], &mut s_out);
    let empty_h = Headers::<DEFAULT_MAX_HEADERS>::new();

    let t3 = monotonic_nanos().unwrap_or(0);
    for _ in 0..h2_iters {
        c_out.clear();
        s_out.clear();
        if let Ok(sid) = client.send_request_headers(
            Method::Get,
            "http",
            "127.0.0.1:8080",
            "/json",
            &empty_h,
            true,
            &mut c_out,
        ) && let Ok((_, Some(_))) = server.step(c_out.as_bytes(), &mut s_out)
        {
            let _ = server.send_response_headers(
                sid,
                StatusCode::OK,
                &hdrs,
                Some(&date),
                Some(15),
                false,
                &mut s_out,
            );
            let _ = server.send_data(sid, br#"{"status":"ok"}"#, true, &mut s_out);
            acc ^= s_out.len();
        }
    }
    let dt3 = monotonic_nanos().unwrap_or(0).saturating_sub(t3).max(1);
    report(
        b"h2_stream_roundtrip",
        u64::try_from(u128::from(h2_iters) * 1_000_000_000 / u128::from(dt3)).unwrap_or(0),
        b" streams/s",
    );

    let _ = black_box(acc);
    0
}
