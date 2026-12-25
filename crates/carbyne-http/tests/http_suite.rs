#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

#[cfg(not(miri))]
use core::cell::Cell;
use core::mem::MaybeUninit;
#[cfg(not(miri))]
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(miri))]
use carbyne_alloc::MemoryMap;
use carbyne_bytes::ByteBuf;
use carbyne_http::h2::{
    FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FRAME_CONTINUATION, FRAME_DATA,
    FRAME_HEADERS, FRAME_PING, FRAME_PRIORITY, FRAME_RST_STREAM, FRAME_SETTINGS,
    FRAME_WINDOW_UPDATE, SETTING_INITIAL_WINDOW_SIZE,
};
use carbyne_http::{
    BodyFraming, CLIENT_PREFACE, CacheControl, ChunkStep, ChunkedDecoder, CookieIter,
    DEFAULT_MAX_HEADERS, ETag, FrameHeader, H1Error, H1ParseStatus, H2Connection, H2ErrorCode,
    H2Event, H2Role, HeaderError, HeaderName, HeaderValue, Headers, HpackDecodeErr, HpackDecoder,
    HpackEncoder, HpackError, HttpLimits, MediaType, Method, MethodMask, PreconditionResult,
    RadixRouter, RangeOutcome, ResponseBuilder, RouteError, RouteMatch, RouteParams, RouteResult,
    SameSite, SetCookie, SseEvent, StatusCode, Version, WellKnownHeader, encode_chunk,
    encode_chunk_end, encode_request_head, encode_response_head, etag_list_matches,
    evaluate_if_range, evaluate_preconditions, huffman_decode, huffman_encode, negotiate_accept,
    parse_byte_ranges, parse_request_head, parse_request_head_into, parse_response_head,
};
#[cfg(not(miri))]
use carbyne_http::{
    ClientRequest, HttpServer, Request, ServerConfig, ServerPools, http1_request, http2_request,
    render_metrics, serve_metrics,
};
#[cfg(not(miri))]
use carbyne_io::ShardId;
use carbyne_net::{Authority, Uri, normalize_path};
#[cfg(not(miri))]
use carbyne_ops::{Label, Registry, RegistryConfig, TextFormat};
use carbyne_rand::{Rng, SecureRng, Seed};
#[cfg(not(miri))]
use carbyne_sim::{SimConfig, SimEngine};
use carbyne_sys::ProcessArgs;
use carbyne_time::UnixTimestamp;
#[cfg(not(miri))]
use carbyne_time::{Deadline, Duration, ManualClock};

#[cfg(not(miri))]
mod http_otlp;
#[cfg(not(miri))]
mod http_trace;
#[cfg(not(miri))]
mod otel_env;
#[cfg(not(miri))]
#[path = "../../carbyne-ops/tests/otlp_reader.rs"]
mod otlp_reader;
#[cfg(not(miri))]
mod span_lines;

carbyne_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

// =============================================================================
// 1. Core Protocol Invariants (RFC 9110 / 9112 / 9113 / 7541 & CVE Hardening)
// =============================================================================

fn test_h1_invariants() -> Result<(), i32> {
    let limits = HttpLimits::STANDARD;

    // Anti-smuggling rejections (RFC 9112).
    let bad_requests: &[(&[u8], H1Error)] = &[
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            H1Error::ConflictingFraming,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            H1Error::ConflictingFraming,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n",
            H1Error::InvalidContentLength,
        ),
        (
            b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            H1Error::TransferEncodingInHttp10,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
            H1Error::InvalidTransferEncoding,
        ),
        (b"GET / HTTP/1.1\r\n\r\n", H1Error::MissingHost),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            H1Error::DuplicateHost,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n",
            H1Error::InvalidHost,
        ),
        (
            b"GET http://a.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n",
            H1Error::HostTargetMismatch,
        ),
        (
            b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
            H1Error::InvalidHeaderName,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
            H1Error::ObsFoldForbidden,
        ),
        (b"GET / HTTP/1.1\nHost: a\n\n", H1Error::MalformedRequestLine),
        (b"GET / HTTP/2.9\r\nHost: a\r\n\r\n", H1Error::UnsupportedVersion),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: bogus\r\n\r\n",
            H1Error::ExpectationFailed,
        ),
        (
            b"GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            H1Error::InvalidTarget,
        ),
        (b"GET * HTTP/1.1\r\nHost: a\r\n\r\n", H1Error::InvalidTarget),
    ];

    let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    for (idx, &(raw, expected)) in bad_requests.iter().enumerate() {
        let got = parse_request_head_into(raw, &mut hdrs, &limits).err();
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        check(got == Some(expected), 100 + idx as i32)?;
    }

    // Leading single CRLF tolerated; H2 preface detected; header injection impossible by construction.
    check(
        matches!(
            parse_request_head_into(
                b"\r\nGET / HTTP/1.1\r\nHost: a.com\r\n\r\n",
                &mut hdrs,
                &limits
            ),
            Ok(H1ParseStatus::Complete { .. })
        ),
        120,
    )?;

    check(
        matches!(
            parse_request_head_into(CLIENT_PREFACE, &mut hdrs, &limits),
            Ok(H1ParseStatus::H2PriorKnowledge)
        ),
        121,
    )?;

    check(
        HeaderValue::parse(b"ok\r\nEvil: injected") == Err(HeaderError::InvalidValue),
        122,
    )?;

    check(
        HeaderName::parse(b"Bad Name") == Err(HeaderError::InvalidName),
        123,
    )?;

    // Encoder injection & transport-managed header rejections.
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut out = ByteBuf::from_uninit_slice(&mut raw);
    let empty_hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();

    check(
        encode_request_head(
            Method::Get,
            "/ok\r\nEvil: 1",
            Version::Http11,
            Some("example.com"),
            &empty_hdrs,
            None,
            &mut out,
        )
        .is_err(),
        124,
    )?;

    check(
        encode_request_head(
            Method::Get,
            "/ok",
            Version::Http11,
            Some("user@evil.com"),
            &empty_hdrs,
            None,
            &mut out,
        )
        .is_err(),
        125,
    )?;

    check(
        encode_request_head(
            Method::Get,
            "/ok",
            Version::Http11,
            None,
            &empty_hdrs,
            None,
            &mut out,
        )
        .is_err(),
        126,
    )?;

    check(
        encode_request_head(
            Method::Get,
            "/ok",
            Version::Http2,
            Some("example.com"),
            &empty_hdrs,
            None,
            &mut out,
        )
        .is_err(),
        127,
    )?;

    // ResponseBuilder: rejects ServerManaged headers, deduplicates Content-Type, clears stale body.
    let mut b_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut rb = ResponseBuilder::new(&mut b_raw);
    check(
        rb.header("Content-Length", "99") == Err(HeaderError::ServerManaged),
        128,
    )?;

    check(
        rb.header_known(WellKnownHeader::TransferEncoding, "chunked")
            == Err(HeaderError::ServerManaged),
        129,
    )?;

    rb.write_body(b"stale").map_err(|_| 130)?;
    rb.text(StatusCode::OK, "first");
    rb.json_bytes(StatusCode::CREATED, b"{}");

    check(
        rb.status() == StatusCode::CREATED
            && rb.body_bytes() == b"{}"
            && rb.headers().count_known(WellKnownHeader::ContentType) == 1,
        131,
    )?;

    rb.write_body(b"fresh").map_err(|_| 132)?;
    check(rb.body_bytes() == b"fresh", 133)?;

    // 204 MUST NOT emit Content-Length; CONNECT 200 -> BodyFraming::Tunnel.
    out.clear();
    encode_response_head(
        Version::Http11,
        StatusCode::NO_CONTENT,
        &empty_hdrs,
        Some(99),
        false,
        true,
        None,
        &mut out,
    )
    .map_err(|_| 134)?;
    check(
        !core::str::from_utf8(out.as_bytes())
            .map_err(|_| 135)?
            .contains("content-length"),
        136,
    )?;

    let H1ParseStatus::Complete {
        head: conn_head, ..
    } = parse_response_head::<DEFAULT_MAX_HEADERS>(
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        Method::Connect,
        &limits,
    )
    .map_err(|_| 137)?
    else {
        return Err(138);
    };

    check(
        conn_head.framing == BodyFraming::Tunnel && !conn_head.keep_alive,
        139,
    )?;

    // Chunked decoder edge cases: reject leading whitespace, bad ext, enforce OutputFull.
    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 4];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    check(
        ChunkedDecoder::new(1024)
            .decode(b" 5\r\nhello\r\n", &mut c_out)
            .is_err(),
        140,
    )?;

    check(
        ChunkedDecoder::new(1024)
            .decode(b"5;bad\x07ext\r\nhello\r\n", &mut c_out)
            .is_err(),
        141,
    )?;

    let mut cdec = ChunkedDecoder::new(1024);
    check(
        matches!(
            cdec.decode(b"5\r\nhello\r\n0\r\n\r\n", &mut c_out),
            Ok(ChunkStep::Progress { written: 4, .. })
        ),
        142,
    )?;

    check(
        matches!(
            cdec.decode(b"o\r\n0\r\n\r\n", &mut c_out),
            Ok(ChunkStep::OutputFull)
        ),
        143,
    )?;

    // URI normalize_path %2e%2e defense & Authority::parse_http_host.
    let mut p_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut p_buf = ByteBuf::from_uninit_slice(&mut p_raw);
    let _ = normalize_path("/static/%2e%2e/secret", &mut p_buf).map_err(|_| 144)?;
    check(p_buf.as_bytes() == b"/secret", 145)?;
    check(Authority::parse_http_host("user@example.com").is_err(), 146)?;
    check(Authority::parse_http_host("exa%20mple.com").is_err(), 147)?;
    check(Authority::parse_http_host("example.com:8080").is_ok(), 148)?;
    check(Authority::parse_http_host("[::1]:8080").is_ok(), 149)?;
    Ok(())
}

fn test_hpack_and_h2_invariants() -> Result<(), i32> {
    // 1. RFC 7541 Appendix C.4 Huffman vectors + strict padding/EOS rejection.
    let vectors: &[(&[u8], &[u8])] = &[
        (
            b"www.example.com",
            &[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
            ],
        ),
        (b"no-cache", &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]),
        (b"302", &[0x64, 0x02]),
        (
            b"Mon, 21 Oct 2013 20:13:21 GMT",
            &[
                0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b,
                0x81, 0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff,
            ],
        ),
    ];

    let mut enc_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut dec_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    for &(plain, wire) in vectors {
        let mut eb = ByteBuf::from_uninit_slice(&mut enc_raw);
        let _ = huffman_encode(plain, &mut eb).map_err(|_| 200)?;
        check(eb.as_bytes() == wire, 201)?;
        let mut db = ByteBuf::from_uninit_slice(&mut dec_raw);
        let _ = huffman_decode(wire, &mut db).map_err(|_| 202)?;
        check(db.as_bytes() == plain, 203)?;
    }

    let mut db = ByteBuf::from_uninit_slice(&mut dec_raw);
    check(
        huffman_decode(&[0xFF, 0xFF, 0xFF, 0xFF], &mut db) == Err(HpackError::InvalidHuffman),
        204,
    )?;

    db.clear();
    check(
        huffman_decode(&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbe], &mut db)
            == Err(HpackError::InvalidHuffman),
        205,
    )?;

    // Dynamic table stays synchronized even when callback returns Err mid-block.
    let mut enc = HpackEncoder::new(256);
    let mut dec = HpackDecoder::new(256);
    let mut blk_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut blk = ByteBuf::from_uninit_slice(&mut blk_raw);
    enc.encode_header(b"x-bad", b"trigger", false, false, &mut blk)
        .map_err(|_| 206)?;
    enc.encode_header(b"x-sync", b"value-after-err", false, false, &mut blk)
        .map_err(|_| 207)?;

    check(
        matches!(
            dec.decode(blk.as_bytes(), |n, _| if n == b"x-bad" {
                Err(42u32)
            } else {
                Ok(())
            }),
            Err(HpackDecodeErr::Callback(42))
        ),
        208,
    )?;

    blk.clear();
    enc.encode_header(b"x-sync", b"value-after-err", false, false, &mut blk)
        .map_err(|_| 209)?;
    let mut saw_sync = false;
    dec.decode::<(), _>(blk.as_bytes(), |n, v| {
        if n == b"x-sync" && v == b"value-after-err" {
            saw_sync = true;
        }

        Ok(())
    })
    .map_err(|_| 210)?;
    check(saw_sync, 211)?;

    check(
        dec.decode(&[0x82, 0x20], |_, _| Ok::<(), ()>(())).is_err(),
        212,
    )?;

    check(
        dec.decode(&[0x3F, 0xE2, 0x01], |_, _| Ok::<(), ()>(()))
            .is_err(),
        213,
    )?;

    check(dec.decode(&[0x80], |_, _| Ok::<(), ()>(())).is_err(), 214)?;

    // 2. HTTP/2: large >300-byte JWT Authorization + RFC 9113 §8.2.3 cookie joining + 12 KiB DATA.
    let limits = HttpLimits::STANDARD;
    let mut client = H2Connection::new(H2Role::Client, limits);
    let mut server = H2Connection::new(H2Role::Server, limits);
    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 16_384];
    let mut s_raw = [const { MaybeUninit::<u8>::uninit() }; 4_096];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    let mut s_out = ByteBuf::from_uninit_slice(&mut s_raw);

    client.write_initial_preface(&mut c_out).map_err(|_| 215)?;
    let (n1, ev1) = server.step(c_out.as_bytes(), &mut s_out).map_err(|_| 216)?;
    check(
        n1 == c_out.len() && matches!(ev1, Some(H2Event::SettingsApplied)),
        217,
    )?;

    // Idempotent second `write_initial_preface` writes 0 bytes.
    c_out.clear();
    client.write_initial_preface(&mut c_out).map_err(|_| 218)?;
    check(c_out.is_empty(), 219)?;

    let long_jwt = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6InJjb3JlLWh0dHAtc2VydmVyIiwicm9sZXMiOlsiYWRtaW4iLCJvcGVyYXRvciJdLCJpYXQiOjE3NjQ5NjAwMDB9.abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz0123456789";
    let mut req_h = Headers::<DEFAULT_MAX_HEADERS>::new();
    req_h.append("cookie", "a=1").map_err(|_| 220)?;
    req_h.append("cookie", "b=2").map_err(|_| 221)?;
    req_h
        .append_known(WellKnownHeader::Authorization, long_jwt)
        .map_err(|_| 222)?;
    let sid = client
        .send_request_headers(
            Method::Post,
            "http",
            "example.com",
            "/big",
            &req_h,
            false,
            &mut c_out,
        )
        .map_err(|_| 223)?;
    s_out.clear();
    let (_, ev_hdr) = server.step(c_out.as_bytes(), &mut s_out).map_err(|_| 224)?;

    check(
        matches!(
            ev_hdr,
            Some(H2Event::RequestHeaders {
                stream_id,
                end_stream: false
            }) if stream_id == sid
        ),
        225,
    )?;

    let rh = server.last_request_headers().ok_or(226)?;
    check(
        rh.method() == "POST"
            && rh.path() == "/big"
            && rh.get_header("cookie") == Some("a=1; b=2")
            && rh.get_header("authorization") == Some(long_jwt),
        227,
    )?;

    // Zero-copy 12 KiB DATA frame.
    c_out.clear();
    let big_payload = [0xABu8; 12_000];
    let sent = client
        .send_data(sid, &big_payload, true, &mut c_out)
        .map_err(|_| 228)?;
    check(sent == 12_000, 229)?;
    let (dn, ev_big) = server.step(c_out.as_bytes(), &mut s_out).map_err(|_| 230)?;

    check(
        dn == c_out.len()
            && matches!(
                ev_big,
                Some(H2Event::Data {
                    stream_id,
                    offset,
                    len: 12_000,
                    end_stream: true
                }) if stream_id == sid
                    && &c_out.as_bytes()[offset..offset + 12_000] == big_payload.as_slice()
            ),
        231,
    )?;

    test_h2_unindexed_headers(limits)?;

    // 3. HTTP/2 CVE & protocol error matrix (separate frame to keep stack lean).
    test_h2_cves(limits)
}

/// Secrets never enter the compression table, where a guess could be told from its size. Trace
/// headers do not either, since no later request has the same.
fn test_h2_unindexed_headers(limits: HttpLimits) -> Result<(), i32> {
    for (name, indexed) in [
        ("user-agent", true),
        ("x-custom", true),
        ("authorization", false),
        ("cookie", false),
        ("set-cookie", false),
        ("proxy-authorization", false),
        ("traceparent", false),
        ("tracestate", false),
    ] {
        let mut client = H2Connection::new(H2Role::Client, limits);
        let mut headers = Headers::<DEFAULT_MAX_HEADERS>::new();
        let mut sent = [0; 3];
        for len in &mut sent {
            let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
            let mut out = ByteBuf::from_uninit_slice(&mut raw);
            let _ = client
                .send_request_headers(Method::Get, "http", "a.test", "/", &headers, true, &mut out)
                .map_err(|_| 232)?;
            *len = out.len();
            if headers.is_empty() {
                headers.append(name, "0af7651916cd43dd").map_err(|_| 233)?;
            }
        }

        let [_, first, second] = sent;
        check((second < first) == indexed, 234)?;
    }

    Ok(())
}

fn test_h2_cves(limits: HttpLimits) -> Result<(), i32> {
    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
    let mut s_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    let mut s_out = ByteBuf::from_uninit_slice(&mut s_raw);

    // WINDOW_UPDATE(0) -> PROTOCOL_ERROR; overflow -> FLOW_CONTROL_ERROR; idle RST -> PROTOCOL_ERROR.
    let mut bad = H2Connection::new(H2Role::Server, limits);
    bad.mark_preface_verified();
    FrameHeader {
        length: 4,
        frame_type: FRAME_WINDOW_UPDATE,
        flags: 0,
        stream_id: 0,
    }
    .encode(&mut c_out)
    .map_err(|_| 240)?;
    let _ = c_out.put_slice(&0u32.to_be_bytes());

    check(
        bad.step(c_out.as_bytes(), &mut s_out)
            .err()
            .is_some_and(|e| e.code == H2ErrorCode::ProtocolError),
        241,
    )?;

    let mut bad2 = H2Connection::new(H2Role::Server, limits);
    bad2.mark_preface_verified();
    c_out.clear();
    H2Connection::send_window_update(0, 0x7FFF_FFFF, &mut c_out).map_err(|_| 242)?;

    check(
        bad2.step(c_out.as_bytes(), &mut s_out)
            .err()
            .is_some_and(|e| e.code == H2ErrorCode::FlowControlError),
        243,
    )?;

    let mut bad3 = H2Connection::new(H2Role::Server, limits);
    bad3.mark_preface_verified();
    c_out.clear();
    FrameHeader {
        length: 4,
        frame_type: FRAME_RST_STREAM,
        flags: 0,
        stream_id: 99,
    }
    .encode(&mut c_out)
    .map_err(|_| 244)?;
    let _ = c_out.put_slice(&0u32.to_be_bytes());

    check(
        bad3.step(c_out.as_bytes(), &mut s_out)
            .err()
            .is_some_and(|e| e.code == H2ErrorCode::ProtocolError),
        245,
    )?;

    // CVE-2023-44487 Rapid Reset defense.
    let mut tight = limits;
    tight.h2_max_rapid_resets = 3;
    let mut rr_srv = H2Connection::new(H2Role::Server, tight);
    rr_srv.mark_preface_verified();
    let mut rr_cli = H2Connection::new(H2Role::Client, tight);
    let empty_h = Headers::<DEFAULT_MAX_HEADERS>::new();
    let mut got_calm = false;

    for _ in 0..5 {
        c_out.clear();
        s_out.clear();
        let sid = rr_cli
            .send_request_headers(Method::Get, "http", "a", "/", &empty_h, true, &mut c_out)
            .map_err(|_| 246)?;
        let _ = rr_srv.step(c_out.as_bytes(), &mut s_out);
        c_out.clear();
        rr_cli
            .send_rst_stream(sid, H2ErrorCode::Cancel, &mut c_out)
            .map_err(|_| 247)?;

        if rr_srv
            .step(c_out.as_bytes(), &mut s_out)
            .err()
            .is_some_and(|e| e.code == H2ErrorCode::EnhanceYourCalm)
        {
            got_calm = true;
            break;
        }
    }

    check(got_calm, 248)?;

    // CVE-2024-27316 CONTINUATION flood & interleaved frame rejection.
    let mut cont_lim = limits;
    cont_lim.h2_max_continuation_frames = 2;
    let mut cs = H2Connection::new(H2Role::Server, cont_lim);
    cs.mark_preface_verified();
    c_out.clear();
    s_out.clear();
    FrameHeader {
        length: 1,
        frame_type: FRAME_HEADERS,
        flags: 0,
        stream_id: 1,
    }
    .encode(&mut c_out)
    .map_err(|_| 249)?;
    c_out.put_u8(0x82).map_err(|_| 250)?;
    let _ = cs.step(c_out.as_bytes(), &mut s_out).map_err(|_| 251)?;

    // Interleaved PING during CONTINUATION -> PROTOCOL_ERROR.
    let mut cs_inter = H2Connection::new(H2Role::Server, cont_lim);
    cs_inter.mark_preface_verified();
    let _ = cs_inter
        .step(c_out.as_bytes(), &mut s_out)
        .map_err(|_| 252)?;
    let mut ping_raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut ping_buf = ByteBuf::from_uninit_slice(&mut ping_raw);
    H2Connection::send_ping([0; 8], false, &mut ping_buf).map_err(|_| 253)?;

    check(
        cs_inter
            .step(ping_buf.as_bytes(), &mut s_out)
            .err()
            .is_some_and(|e| e.code == H2ErrorCode::ProtocolError),
        254,
    )?;

    // Exceeding max CONTINUATION frames -> ENHANCE_YOUR_CALM.
    let mut cont_calm = false;
    for _ in 0..4 {
        c_out.clear();
        FrameHeader {
            length: 0,
            frame_type: FRAME_CONTINUATION,
            flags: 0,
            stream_id: 1,
        }
        .encode(&mut c_out)
        .map_err(|_| 255)?;
        if cs
            .step(c_out.as_bytes(), &mut s_out)
            .err()
            .is_some_and(|e| e.code == H2ErrorCode::EnhanceYourCalm)
        {
            cont_calm = true;
            break;
        }
    }

    check(cont_calm, 256)?;

    // SETTINGS_INITIAL_WINDOW_SIZE overflow -> FLOW_CONTROL_ERROR.
    let mut bad_win = H2Connection::new(H2Role::Server, limits);
    bad_win.mark_preface_verified();
    c_out.clear();
    FrameHeader {
        length: 6,
        frame_type: FRAME_SETTINGS,
        flags: 0,
        stream_id: 0,
    }
    .encode(&mut c_out)
    .map_err(|_| 257)?;
    let _ = c_out.put_slice(&SETTING_INITIAL_WINDOW_SIZE.to_be_bytes());
    let _ = c_out.put_slice(&0x8000_0000u32.to_be_bytes());

    check(
        bad_win
            .step(c_out.as_bytes(), &mut s_out)
            .err()
            .is_some_and(|e| e.code == H2ErrorCode::FlowControlError),
        258,
    )?;

    // host != :authority -> stream PROTOCOL_ERROR.
    let mut bad_enc = HpackEncoder::new(4096);
    c_out.clear();
    s_out.clear();
    let mut hb_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut hb = ByteBuf::from_uninit_slice(&mut hb_raw);
    bad_enc
        .encode_header(b":method", b"GET", false, false, &mut hb)
        .map_err(|_| 259)?;
    bad_enc
        .encode_header(b":scheme", b"http", false, false, &mut hb)
        .map_err(|_| 260)?;
    bad_enc
        .encode_header(b":authority", b"good.com", false, false, &mut hb)
        .map_err(|_| 261)?;
    bad_enc
        .encode_header(b":path", b"/ok", false, false, &mut hb)
        .map_err(|_| 262)?;
    bad_enc
        .encode_header(b"host", b"evil.com", false, false, &mut hb)
        .map_err(|_| 263)?;
    let mut s_check = H2Connection::new(H2Role::Server, limits);
    s_check.mark_preface_verified();
    #[allow(clippy::cast_possible_truncation)]
    FrameHeader {
        length: hb.len() as u32,
        frame_type: FRAME_HEADERS,
        flags: FLAG_END_HEADERS | FLAG_END_STREAM,
        stream_id: 1,
    }
    .encode(&mut c_out)
    .map_err(|_| 264)?;
    let _ = c_out.put_slice(hb.as_bytes()).map_err(|_| 265)?;
    let (_, ev_mm) = s_check
        .step(c_out.as_bytes(), &mut s_out)
        .map_err(|_| 266)?;

    check(
        matches!(
            ev_mm,
            Some(H2Event::StreamReset {
                stream_id: 1,
                error: H2ErrorCode::ProtocolError
            })
        ),
        267,
    )?;

    let _ = (
        FLAG_ACK,
        FLAG_PADDED,
        FRAME_DATA,
        FRAME_PING,
        FRAME_PRIORITY,
    );

    Ok(())
}

fn test_semantics_invariants() -> Result<(), i32> {
    let cur_etag = ETag::parse("\"v1\"").ok_or(300)?;
    let weak_etag = ETag::parse("W/\"v1\"").ok_or(301)?;
    check(
        cur_etag.weak_eq(weak_etag) && !cur_etag.strong_eq(weak_etag),
        302,
    )?;

    let now = UnixTimestamp::from_secs(1_700_000_000);
    let lm = UnixTimestamp::from_secs(1_699_999_000);
    let mut h = Headers::<DEFAULT_MAX_HEADERS>::new();
    h.append_known(WellKnownHeader::IfNoneMatch, "\"v2\"")
        .map_err(|_| 303)?;
    h.append_known(
        WellKnownHeader::IfModifiedSince,
        "Sun, 06 Nov 2099 08:49:37 GMT",
    )
    .map_err(|_| 304)?;

    check(
        evaluate_preconditions(Method::Get, &h, Some(cur_etag), Some(lm), now)
            == PreconditionResult::Proceed,
        305,
    )?;

    h.clear();
    h.append_known(WellKnownHeader::IfNoneMatch, "W/\"v1\"")
        .map_err(|_| 306)?;
    check(
        evaluate_preconditions(Method::Get, &h, Some(cur_etag), Some(lm), now)
            == PreconditionResult::NotModified
            && evaluate_preconditions(Method::Put, &h, Some(cur_etag), Some(lm), now)
                == PreconditionResult::PreconditionFailed,
        307,
    )?;

    h.clear();
    h.append_known(WellKnownHeader::IfRange, "W/\"v1\"")
        .map_err(|_| 308)?;
    check(!evaluate_if_range(&h, Some(cur_etag), Some(lm), now), 309)?;

    let et = ETag::parse(r#""a,b""#).ok_or(310)?;
    check(etag_list_matches(r#""x", "a,b""#, Some(et), true), 311)?;
    let mut bad_im = Headers::<8>::new();
    bad_im
        .push(
            HeaderName::Known(WellKnownHeader::IfMatch),
            HeaderValue::parse(b"\xff\xfe").map_err(|_| 312)?,
        )
        .map_err(|_| 313)?;

    check(
        evaluate_preconditions(Method::Put, &bad_im, Some(et), None, now)
            == PreconditionResult::PreconditionFailed,
        314,
    )?;

    // Range parsing + amplification guard.
    check(
        matches!(parse_byte_ranges(b"bytes=0-9, -5", 100), RangeOutcome::Satisfiable(ref r) if r.len() == 2 && r.as_slice()[1].start == 95),
        315,
    )?;

    check(
        parse_byte_ranges(b"bytes=500-600", 100) == RangeOutcome::NotSatisfiable
            && parse_byte_ranges(b"BYTES=0-99,0-99", 100) == RangeOutcome::Ignore,
        316,
    )?;

    // Cookies, Set-Cookie, MediaType, Accept, CacheControl, SSE.
    let mut ci = CookieIter::new("sid=abc; theme=\"dark\"");
    check(
        ci.next() == Some(("sid", "abc"))
            && ci.next() == Some(("theme", "dark"))
            && ci.next().is_none(),
        317,
    )?;

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let mut sc = SetCookie::new("sid", "xyz");
    sc.path = Some("/");
    sc.max_age = Some(3600);
    sc.secure = true;
    sc.http_only = true;
    sc.same_site = Some(SameSite::Strict);
    sc.format_into(&mut buf).map_err(|_| 318)?;

    check(
        buf.as_bytes() == b"sid=xyz; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Strict",
        319,
    )?;

    buf.clear();
    check(
        SetCookie::new("sid", "a; Path=/x")
            .format_into(&mut buf)
            .is_err(),
        320,
    )?;

    check(
        negotiate_accept(
            "text/html;q=0.8, application/json;q=0.9, */*;q=0.1",
            &["text/html", "application/json"],
        ) == Some("application/json"),
        321,
    )?;

    let mt = MediaType::parse("multipart/form-data; boundary=\"---abc\"").ok_or(322)?;
    check(mt.param("boundary") == Some("---abc"), 323)?;
    let cc = CacheControl::parse("public, max-age=60, immutable");
    check(cc.public && cc.max_age == Some(60) && cc.immutable, 324)?;

    buf.clear();
    let bad_sse = SseEvent {
        event: Some("ok\r\ndata: injected"),
        id: None,
        retry_ms: None,
        data: "hi",
    };

    check(bad_sse.write_into(&mut buf).is_err(), 325)?;
    let sse = SseEvent {
        event: Some("msg"),
        id: Some("1"),
        retry_ms: Some(1000),
        data: "a\r\nb\rc\nd",
    };

    sse.write_into(&mut buf).map_err(|_| 326)?;
    check(
        buf.as_bytes() == b"event: msg\nid: 1\nretry: 1000\ndata: a\ndata: b\ndata: c\ndata: d\n\n",
        327,
    )?;

    Ok(())
}

// =============================================================================
// 2. Seeded Property-Based & Differential Oracle Tests (Native + Miri)
// =============================================================================

fn test_property_h1_hpack_and_router() -> Result<(), i32> {
    type RouteCase<'a> = (Method<'a>, &'a str, u8, Option<(&'a str, &'a str)>);
    let mut rng = Rng::from_seed(Seed::from_u64(0x5052_4F50_2026));
    let limits = HttpLimits::STANDARD;
    let rounds = if cfg!(miri) { 4 } else { 120 };

    // A. HTTP/1.1 request/response/chunked round-trip property across arbitrary byte splits.
    let methods = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
    ];

    let paths = [
        "/",
        "/health",
        "/users/42",
        "/api/v1/items/99?expand=true&limit=10",
        "/a/b/c",
    ];

    let mut wire_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
    let mut body_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut dec_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut feed_raw = [const { MaybeUninit::<u8>::uninit() }; 512];

    for _ in 0..rounds {
        let m = methods[rng.range_usize(methods.len()).unwrap_or(0)];
        let path = paths[rng.range_usize(paths.len()).unwrap_or(0)];
        let ver = if rng.range_usize(2).unwrap_or(0) == 0 {
            Version::Http11
        } else {
            Version::Http10
        };

        let mut req_h = Headers::<DEFAULT_MAX_HEADERS>::new();
        req_h.append("x-trace-id", "abc-123").map_err(|_| 400)?;
        if rng.range_usize(2).unwrap_or(0) == 1 {
            req_h
                .append_known(WellKnownHeader::Accept, "application/json")
                .map_err(|_| 401)?;
        }

        let blen = rng.range_usize(64).unwrap_or(0);
        let mut body_buf = ByteBuf::from_uninit_slice(&mut body_raw);
        for _ in 0..blen {
            let b = b'a' + u8::try_from(rng.range_usize(26).unwrap_or(0)).unwrap_or(0);
            body_buf.put_u8(b).map_err(|_| 402)?;
        }

        let mut wire = ByteBuf::from_uninit_slice(&mut wire_raw);
        let cl = if blen == 0 { None } else { Some(blen as u64) };
        encode_request_head(
            m,
            path,
            ver,
            Some("host.example:8080"),
            &req_h,
            cl,
            &mut wire,
        )
        .map_err(|_| 403)?;

        // Any strict prefix of `wire` MUST yield `NeedMore`; full `wire` MUST parse identically!
        {
            let split = rng.range_usize(wire.len()).unwrap_or(0);
            let mut parsed_hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
            check(
                matches!(
                    parse_request_head_into(&wire.as_bytes()[..split], &mut parsed_hdrs, &limits),
                    Ok(H1ParseStatus::NeedMore)
                ),
                404,
            )?;

            let Ok(H1ParseStatus::Complete { head, head_len }) =
                parse_request_head_into(wire.as_bytes(), &mut parsed_hdrs, &limits)
            else {
                return Err(405);
            };

            check(
                head_len == wire.len()
                    && head.method == m
                    && head.version == ver
                    && head.target.as_str() == path
                    && parsed_hdrs.get("x-trace-id").and_then(HeaderValue::as_str)
                        == Some("abc-123"),
                406,
            )?;
        }

        // Chunked encode + random-chunk-size streaming decode round-trip.
        wire.clear();
        let src_body = body_buf.as_bytes();
        let mut off = 0usize;

        while off < src_body.len() {
            let take = 1 + rng.range_usize((src_body.len() - off).min(16)).unwrap_or(0);
            encode_chunk(&src_body[off..off + take], &mut wire).map_err(|_| 407)?;
            off += take;
        }

        encode_chunk_end::<DEFAULT_MAX_HEADERS>(None, &mut wire).map_err(|_| 408)?;

        let mut cdec = ChunkedDecoder::new(1024);
        let mut dec_out = ByteBuf::from_uninit_slice(&mut dec_raw);
        let mut feed = ByteBuf::from_uninit_slice(&mut feed_raw);
        let mut wpos = 0usize;
        let mut done = false;

        while wpos < wire.len() {
            let step_n = 1 + rng.range_usize((wire.len() - wpos).min(7)).unwrap_or(0);
            let _ = feed.put_slice(&wire.as_bytes()[wpos..wpos + step_n]);
            wpos += step_n;

            match cdec
                .decode(feed.as_bytes(), &mut dec_out)
                .map_err(|_| 409)?
            {
                ChunkStep::Done { consumed, .. } => {
                    check(consumed == feed.len(), 410)?;
                    done = true;
                }
                ChunkStep::Progress { consumed, .. } => {
                    let rem = feed.len() - consumed;
                    let mut tmp = [0u8; 512];
                    tmp[..rem].copy_from_slice(&feed.as_bytes()[consumed..]);
                    feed.clear();
                    let _ = feed.put_slice(&tmp[..rem]);
                }
                ChunkStep::NeedMore | ChunkStep::OutputFull => {}
            }
        }

        check(done && dec_out.as_bytes() == src_body, 411)?;
    }

    // B. HPACK randomized stateful encoder <-> decoder round-trip with dynamic table size updates & eviction.
    let mut enc = HpackEncoder::new(512);
    let mut dec = HpackDecoder::new(512);
    let hnames: &[&[u8]] = &[
        b":method",
        b":path",
        b"content-type",
        b"x-req-id",
        b"authorization",
        b"cookie",
        b"x-custom-long-header-name",
    ];

    let hvals: &[&[u8]] = &[
        b"GET",
        b"/users/42",
        b"application/json",
        b"req-998877665544332211",
        b"Bearer secret-token-value-0123456789",
        b"session=xyz; theme=dark",
        b"",
    ];

    let mut hblk_raw = [const { MaybeUninit::<u8>::uninit() }; 2_048];
    let hpack_rounds = if cfg!(miri) { 4 } else { 80 };
    for _ in 0..hpack_rounds {
        if rng.range_usize(4).unwrap_or(0) == 0 {
            let new_sz = rng.range_usize(513).unwrap_or(256);
            enc.set_max_table_size(new_sz);
        }

        let mut hblk = ByteBuf::from_uninit_slice(&mut hblk_raw);
        let n_hdrs = 1 + rng.range_usize(8).unwrap_or(0);
        let mut expected: [(usize, usize); 8] = [(0, 0); 8];

        for slot in expected.iter_mut().take(n_hdrs) {
            let ni = rng.range_usize(hnames.len()).unwrap_or(0);
            let vi = rng.range_usize(hvals.len()).unwrap_or(0);
            let sensitive = ni == 4 || rng.range_usize(4).unwrap_or(0) == 0;
            let huff = rng.range_usize(2).unwrap_or(0) == 0;
            enc.encode_header(hnames[ni], hvals[vi], sensitive, huff, &mut hblk)
                .map_err(|_| 412)?;
            *slot = (ni, vi);
        }

        let mut idx = 0usize;
        let mut mismatch = false;
        dec.decode::<(), _>(hblk.as_bytes(), |k, v| {
            if idx >= n_hdrs || k != hnames[expected[idx].0] || v != hvals[expected[idx].1] {
                mismatch = true;
            }

            idx += 1;
            Ok(())
        })
        .map_err(|_| 413)?;
        check(!mismatch && idx == n_hdrs, 414)?;
    }

    // C. RadixRouter validation errors + differential precedence oracle (including `/users` vs `/users/*rest`!).
    let mut r = RadixRouter::<u8, 32>::new();
    r.get("/", 1).map_err(|_| 420)?;
    r.get("/*rest", 2).map_err(|_| 421)?;
    r.get("/users", 3).map_err(|_| 422)?;
    r.get("/users/", 4).map_err(|_| 423)?;
    r.get("/users/me", 5).map_err(|_| 424)?;
    r.get("/users/:id", 6).map_err(|_| 425)?;
    r.post("/users/:id", 7).map_err(|_| 426)?;
    r.get("/users/*rest", 8).map_err(|_| 427)?;
    r.get("/:x/profile", 9).map_err(|_| 428)?;
    r.add(MethodMask::HEAD, "/users/me", 10).map_err(|_| 429)?;

    // Exact RouteError variants: structural duplicate param name, mid-path wildcard, >8 params.
    check(
        r.get("/users/:uid", 99) == Err(RouteError::DuplicateRoute),
        430,
    )?;

    check(
        r.get("/a/*mid/b", 99) == Err(RouteError::MidPathWildcard),
        431,
    )?;

    check(
        r.get("/:a/:b/:c/:d/:e/:f/:g/:h/:i", 99) == Err(RouteError::TooManyParams),
        432,
    )?;

    // Precedence oracle cases: Static > :param > ExactEnd > *wildcard; explicit HEAD beats HEAD->GET.
    let cases: &[RouteCase<'_>] = &[
        (Method::Get, "/", 1, None),
        (Method::Get, "/users", 3, None),
        (Method::Get, "/users/", 4, None),
        (Method::Get, "/users/me", 5, None),
        (Method::Head, "/users/me", 10, None),
        (Method::Head, "/users/42", 6, Some(("id", "42"))),
        (Method::Get, "/users/profile", 6, Some(("id", "profile"))),
        (Method::Post, "/users/99", 7, Some(("id", "99"))),
        (Method::Get, "/users/a/b", 8, Some(("rest", "a/b"))),
        (Method::Get, "/other/profile", 9, Some(("x", "other"))),
        (
            Method::Get,
            "/anything/else",
            2,
            Some(("rest", "anything/else")),
        ),
    ];

    // The pattern each handler above was registered under.
    let patterns = [
        "",
        "/",
        "/*rest",
        "/users",
        "/users/",
        "/users/me",
        "/users/:id",
        "/users/:id",
        "/users/*rest",
        "/:x/profile",
        "/users/me",
    ];

    let mut params = RouteParams::new();
    for (i, &(m, p, exp_h, exp_param)) in cases.iter().enumerate() {
        let res = r.lookup_into(m, p, &mut params);
        let expected = RouteResult::Matched {
            handler: exp_h,
            pattern: patterns[usize::from(exp_h)],
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        check(res == expected, 440 + i as i32)?;
        if let Some((k, v)) = exp_param {
            check(params.get(k) == Some(v), 460)?;
        }

        // `lookup` must agree 100% with `lookup_into`.
        check(
            matches!(
                r.lookup(m, p),
                RouteMatch::Matched { handler, pattern, .. }
                    if (RouteResult::Matched { handler, pattern }) == expected
            ),
            461,
        )?;
    }

    // 405 Method Not Allowed with exact Allow:
    let mut r_405 = RadixRouter::<u8, 8>::new();
    r_405.get("/items/:id", 1).map_err(|_| 462)?;
    r_405.post("/items/:id", 2).map_err(|_| 463)?;

    if let RouteResult::MethodNotAllowed { allowed } =
        r_405.lookup_into(Method::Delete, "/items/7", &mut params)
    {
        let mut a_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
        let mut a_buf = ByteBuf::from_uninit_slice(&mut a_raw);
        allowed.format_allow(&mut a_buf).map_err(|_| 464)?;
        check(a_buf.as_bytes() == b"GET, HEAD, POST", 465)?;
    } else {
        return Err(466);
    }

    check(
        r_405.lookup_into(Method::Get, "/missing", &mut params) == RouteResult::NotFound,
        467,
    )?;

    Ok(())
}

// =============================================================================
// 3. Seeded Structure-Aware & Mutation Fuzzer (Native + Miri)
// =============================================================================

fn test_fuzz_parsers() -> Result<(), i32> {
    let mut rng = Rng::from_seed(Seed::from_u64(0xF022_CAFE_2026));
    let limits = HttpLimits::STANDARD;
    let iters = if cfg!(miri) { 12 } else { 1_000 };

    let h1_corpus: &[&[u8]] = &[
        b"GET /users/42?a=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n",
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABk\r\n\r\n",
    ];

    let chunk_corpus: &[u8] = b"5;ext=1\r\nhello\r\n0\r\nx-t: v\r\n\r\n";

    let mut scratch = [0u8; 256];
    let mut out_raw = [const { MaybeUninit::<u8>::uninit() }; 512];

    for i in 0..iters {
        // 1. Mutate H1 request/response inputs.
        let base = h1_corpus[i % h1_corpus.len()];
        let len = base.len().min(scratch.len());
        scratch[..len].copy_from_slice(&base[..len]);
        let mutations = 1 + rng.range_usize(6).unwrap_or(0);

        for _ in 0..mutations {
            let pos = rng.range_usize(len).unwrap_or(0);
            #[allow(clippy::cast_possible_truncation)]
            {
                scratch[pos] = rng.next_u64() as u8;
            }
        }

        {
            let slice = &scratch[..len];
            let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
            let _ = parse_request_head_into(slice, &mut hdrs, &limits);
            let _ = parse_response_head::<DEFAULT_MAX_HEADERS>(slice, Method::Get, &limits);

            if let Ok(s) = core::str::from_utf8(slice) {
                let _ = Uri::parse_http_target(s);
                let _ = Authority::parse_http_host(s);
                let _ = CacheControl::parse(s);
                let _ = negotiate_accept(s, &["text/plain", "application/json"]);
                for _ in CookieIter::new(s) {}
            }

            let _ = parse_byte_ranges(slice, 1024);
        }

        // 2. Mutate chunked input and verify bounded termination.
        let clen = chunk_corpus.len();
        scratch[..clen].copy_from_slice(chunk_corpus);
        let cpos = rng.range_usize(clen).unwrap_or(0);

        #[allow(clippy::cast_possible_truncation)]
        {
            scratch[cpos] ^= (rng.next_u64() as u8).max(1);
        }

        let mut cdec = ChunkedDecoder::new(512);
        let mut cout = ByteBuf::from_uninit_slice(&mut out_raw);
        let _ = cdec.decode(&scratch[..clen], &mut cout);

        // 3. Mutate HPACK & Huffman streams.
        let hlen = 1 + rng.range_usize(48).unwrap_or(0);
        for b in scratch.iter_mut().take(hlen) {
            #[allow(clippy::cast_possible_truncation)]
            {
                *b = rng.next_u64() as u8;
            }
        }

        cout.clear();
        let _ = huffman_decode(&scratch[..hlen], &mut cout);
        let mut hdec = HpackDecoder::new(256);
        let _ = hdec.decode::<(), _>(&scratch[..hlen], |_, _| Ok(()));

        // 4. Structure-aware HTTP/2 frame fuzzer: construct mutated valid 9-byte frame headers + payloads.
        let mut h2_srv = H2Connection::new(H2Role::Server, limits);
        h2_srv.mark_preface_verified();
        cout.clear();
        let n_frames = 1 + rng.range_usize(4).unwrap_or(0);

        for _ in 0..n_frames {
            #[allow(clippy::cast_possible_truncation)]
            let plen = rng.range_usize(32).unwrap_or(0) as u32;
            #[allow(clippy::cast_possible_truncation)]
            let ftype = (rng.next_u64() % 12) as u8;
            #[allow(clippy::cast_possible_truncation)]
            let flags = rng.next_u64() as u8;
            #[allow(clippy::cast_possible_truncation)]
            let sid = (rng.next_u64() % 8) as u32;

            let fh = FrameHeader {
                length: plen,
                frame_type: ftype,
                flags,
                stream_id: sid,
            };

            if fh.encode(&mut cout).is_err() {
                break;
            }

            for _ in 0..plen {
                #[allow(clippy::cast_possible_truncation)]
                if cout.put_u8(rng.next_u64() as u8).is_err() {
                    break;
                }
            }
        }

        let mut off = 0usize;
        let mut step_out_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
        let mut steps = 0usize;

        while off < cout.len() && steps < 32 {
            steps += 1;
            let mut sout = ByteBuf::from_uninit_slice(&mut step_out_raw);
            match h2_srv.step(&cout.as_bytes()[off..], &mut sout) {
                Ok((0, _)) | Err(_) => break,
                Ok((n, _)) => off += n,
            }
        }
    }

    // Verify `parse_request_head` wrapper still works identically to `parse_request_head_into`.
    let _ = parse_request_head::<DEFAULT_MAX_HEADERS>(h1_corpus[0], &limits).map_err(|_| 490)?;
    Ok(())
}

// =============================================================================
// 4. Deterministic Simulation Testing (Multi-Seed Swarm + Network Nemesis)
// =============================================================================

#[cfg(not(miri))]
fn encode_h2_upgrade_followup(tx: &mut carbyne_io::IoBuf<'_>) {
    let mut enc = HpackEncoder::new(4096);
    let mut hb_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut hb = ByteBuf::from_uninit_slice(&mut hb_raw);
    let _ = enc.encode_header(b":method", b"GET", false, false, &mut hb);
    let _ = enc.encode_header(b":scheme", b"http", false, false, &mut hb);
    let _ = enc.encode_header(b":authority", b"localhost", false, false, &mut hb);
    let _ = enc.encode_header(b":path", b"/users/33", false, false, &mut hb);
    tx.clear();

    tx.write_with(|out| {
        let _ = out.put_slice(CLIENT_PREFACE);
        let _ = FrameHeader {
            length: 0,
            frame_type: FRAME_SETTINGS,
            flags: 0,
            stream_id: 0,
        }
        .encode(out);
        #[allow(clippy::cast_possible_truncation)]
        let _ = FrameHeader {
            length: hb.len() as u32,
            frame_type: FRAME_HEADERS,
            flags: FLAG_END_HEADERS | FLAG_END_STREAM,
            stream_id: 3,
        }
        .encode(out);
        let _ = out.put_slice(hb.as_bytes());
    });
}

#[cfg(not(miri))]
fn encode_h2_mux_probe(tx: &mut carbyne_io::IoBuf<'_>) {
    let mut enc = HpackEncoder::new(4096);
    let mut hb1_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut hb1 = ByteBuf::from_uninit_slice(&mut hb1_raw);
    let _ = enc.encode_header(b":method", b"GET", false, false, &mut hb1);
    let _ = enc.encode_header(b":scheme", b"http", false, false, &mut hb1);
    let _ = enc.encode_header(b":authority", b"localhost", false, false, &mut hb1);
    let _ = enc.encode_header(b":path", b"/big", false, false, &mut hb1);

    let mut hb3_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut hb3 = ByteBuf::from_uninit_slice(&mut hb3_raw);
    let _ = enc.encode_header(b":method", b"GET", false, false, &mut hb3);
    let _ = enc.encode_header(b":scheme", b"http", false, false, &mut hb3);
    let _ = enc.encode_header(b":authority", b"localhost", false, false, &mut hb3);
    let _ = enc.encode_header(b":path", b"/users/mux", false, false, &mut hb3);

    tx.clear();
    tx.write_with(|out| {
        let _ = out.put_slice(CLIENT_PREFACE);
        let _ = FrameHeader {
            length: 6,
            frame_type: FRAME_SETTINGS,
            flags: 0,
            stream_id: 0,
        }
        .encode(out);
        let _ = out.put_slice(&SETTING_INITIAL_WINDOW_SIZE.to_be_bytes());
        let _ = out.put_slice(&1024u32.to_be_bytes());
        #[allow(clippy::cast_possible_truncation)]
        let _ = FrameHeader {
            length: hb1.len() as u32,
            frame_type: FRAME_HEADERS,
            flags: FLAG_END_HEADERS | FLAG_END_STREAM,
            stream_id: 1,
        }
        .encode(out);
        let _ = out.put_slice(hb1.as_bytes());
        #[allow(clippy::cast_possible_truncation)]
        let _ = FrameHeader {
            length: hb3.len() as u32,
            frame_type: FRAME_HEADERS,
            flags: FLAG_END_HEADERS | FLAG_END_STREAM,
            stream_id: 3,
        }
        .encode(out);
        let _ = out.put_slice(hb3.as_bytes());
    });
}

#[cfg(not(miri))]
fn run_dst_seed(args: &ProcessArgs, seed_val: u64, chaotic_rst: bool) -> Result<(u32, u64), i32> {
    let mut map = MemoryMap::new(34 * 1024 * 1024, args).map_err(|_| 500)?;
    let mut arena = map.arena();
    let mut srv_arena = arena
        .split(4 * 1024 * 1024, carbyne_alloc::Align::PAGE_4K)
        .map_err(|_| 500)?;

    let clock: &_ = arena
        .alloc_val(ManualClock::new(
            carbyne_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 501)?;
    let done_mask: &_ = arena.alloc_val(Cell::new(0u32)).map_err(|_| 502)?;
    let total_reqs: &_ = arena.alloc_val(Cell::new(0u64)).map_err(|_| 503)?;
    let h2_client_state = arena
        .alloc_val(H2Connection::new(H2Role::Client, HttpLimits::STANDARD))
        .map_err(|_| 504)?;
    let c8_body_backing: &mut [MaybeUninit<u8>] = arena.alloc_uninit(8 * 1024).map_err(|_| 504)?;
    let c8_payload: &[u8] = arena.alloc_with(6_000, |_| b'H').map_err(|_| 504)?;

    let c8_hdrs: &_ = {
        let mut h = Headers::<DEFAULT_MAX_HEADERS>::new();
        let _ = h.append_known(
            WellKnownHeader::Authorization,
            "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );

        arena.alloc_val(h).map_err(|_| 504)?
    };

    let mut router_val = RadixRouter::<u8, 16>::new();
    router_val.get("/hello", 1).map_err(|_| 505)?;
    router_val.post("/echo", 2).map_err(|_| 506)?;
    router_val.get("/users/:id", 3).map_err(|_| 507)?;
    router_val.get("/big", 4).map_err(|_| 508)?;
    let router: &_ = arena.alloc_val(router_val).map_err(|_| 509)?;

    let mut sim_cfg = SimConfig::new(Seed::from_u64(seed_val), 1, 1);
    sim_cfg.io_bufs_per_shard = 96;
    sim_cfg.io_buf_size = 16 * 1024;
    sim_cfg.node_partition_bytes = 6 * 1024 * 1024;
    sim_cfg.trace_ring_bytes = 64 * 1024;
    // Crank legal OS TCP stream splitting/coalescing & short writes to torture framing!
    sim_cfg.profile.tcp_split_ppm = 850_000;
    sim_cfg.profile.tcp_coalesce_ppm = 850_000;
    sim_cfg.profile.net_short_write_ppm = 750_000;
    sim_cfg.profile.cqe_permute_ppm = 500_000;
    if chaotic_rst {
        sim_cfg.profile.net_rst_ppm = 250_000;
    }

    let mut engine = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 510)?;

    let (listener, addr) = engine
        .net_mut()
        .bind_tcp_listener(0, 8080)
        .map_err(|_| 511)?;

    let mut srv_cfg = ServerConfig::STANDARD;
    srv_cfg.header_read_timeout = Duration::from_nanos(500_000_000); // 500 ms
    srv_cfg.idle_keepalive_timeout = Duration::from_nanos(1_000_000_000); // 1 s
    srv_cfg.limits.max_body_bytes = 8 * 1024;

    let (ctx, io_pool) = engine.shard_handles(0, ShardId::ZERO).ok_or(512)?;
    let server_val = HttpServer::new_in(&mut srv_arena, io_pool, srv_cfg, 16).map_err(|_| 513)?;
    let server: &_ = srv_arena.alloc_val(server_val).map_err(|_| 514)?;
    let telemetry = Registry::new_in(&mut srv_arena, RegistryConfig::new("dst", 1))
        .and_then(Registry::finish)
        .map_err(|_| 517)?;
    let tel = telemetry.claim(ShardId::ZERO).ok_or(518)?;
    let tel = span_lines::trace(tel, &mut srv_arena, seed_val).ok_or(518)?;
    server.observe(tel);

    // Future-size regression guard: keep `serve_connection` compact (`<= 1 KiB` medium slab).
    {
        let probe_sock = engine.net_mut().open_tcp_socket(0).map_err(|_| 515)?;
        let mut h = |_req: &Request<'_>, _res: &mut ResponseBuilder<'_>| {};
        let fut = server.serve_connection(ctx, probe_sock, clock, &mut h);
        check(size_of_val(&fut) <= 1024, 516)?;
        drop(fut);
    }

    let c_h10 = engine.net_mut().open_tcp_socket(0).map_err(|_| 520)?;
    let c_h11 = engine.net_mut().open_tcp_socket(0).map_err(|_| 521)?;
    let c_pipe = engine.net_mut().open_tcp_socket(0).map_err(|_| 522)?;
    let c_chunked = engine.net_mut().open_tcp_socket(0).map_err(|_| 523)?;
    let c_too_large = engine.net_mut().open_tcp_socket(0).map_err(|_| 524)?;
    let c_slow = engine.net_mut().open_tcp_socket(0).map_err(|_| 525)?;
    let c_h2c_upg = engine.net_mut().open_tcp_socket(0).map_err(|_| 526)?;
    let c_h2_reuse = engine.net_mut().open_tcp_socket(0).map_err(|_| 527)?;
    let c_h2_mux = engine.net_mut().open_tcp_socket(0).map_err(|_| 528)?;

    let handler: &_ = arena
        .alloc_val(|req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
            total_reqs.set(total_reqs.get() + 1);
            router.dispatch(req, res, |route, params, req, res| match route {
                1 => res.text(StatusCode::OK, "world"),
                2 => {
                    res.set_status(StatusCode::OK);
                    let _ = res.write_body(req.body);
                }
                3 => {
                    res.set_status(StatusCode::OK);
                    let _ = res.write_body(params.get("id").unwrap_or("?").as_bytes());
                }
                4 => {
                    // 4 KiB payload to exercise HTTP/2 flow-control backpressure & resumption.
                    res.set_status(StatusCode::OK);
                    let chunk = [b'Z'; 512];
                    for _ in 0..8 {
                        let _ = res.write_body(&chunk);
                    }
                }
                _ => res.empty(StatusCode::NOT_FOUND),
            });
        })
        .map_err(|_| 529)?;

    // Server accept loop via `HttpServer::serve_listener` (9 connections).
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            server
                .serve_listener(ctx, &listener, clock, None, Some(9), handler)
                .await;
        })
        .map_err(|_| 529)?;

    // Client 1 (bit 0): HTTP/1.0 GET /hello
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_h10, addr, None).await.is_ok() {
                let mut raw = [const { MaybeUninit::<u8>::uninit() }; 256];
                let mut body = ByteBuf::from_uninit_slice(&mut raw);
                let req = ClientRequest::get("/hello").version(Version::Http10);

                if let Ok(resp) = http1_request(ctx, &c_h10, io_pool, &req, &mut body).await
                    && resp.status == StatusCode::OK
                    && !resp.keep_alive
                    && body.as_bytes() == b"world"
                {
                    done_mask.set(done_mask.get() | (1 << 0));
                }
            }

            let _ = ctx.close_raw(c_h10.raw_handle(), None).await;
        })
        .map_err(|_| 530)?;

    // Client 2 (bit 1): HTTP/1.1 keep-alive GET /users/77 + POST /echo + 405 DELETE /hello + idle close
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_h11, addr, None).await.is_ok() {
                let mut raw = [const { MaybeUninit::<u8>::uninit() }; 256];
                let mut body = ByteBuf::from_uninit_slice(&mut raw);
                let r1 = http1_request(
                    ctx,
                    &c_h11,
                    io_pool,
                    &ClientRequest::get("/users/77").host("localhost"),
                    &mut body,
                )
                .await;
                let ok1 = r1.is_ok_and(|r| r.status == StatusCode::OK && r.keep_alive)
                    && body.as_bytes() == b"77";

                body.clear();
                let r2 = http1_request(
                    ctx,
                    &c_h11,
                    io_pool,
                    &ClientRequest::post("/echo", b"ping-http11").host("localhost"),
                    &mut body,
                )
                .await;
                let ok2 = r2.is_ok_and(|r| r.status == StatusCode::OK)
                    && body.as_bytes() == b"ping-http11";

                body.clear();
                let r3 = http1_request(
                    ctx,
                    &c_h11,
                    io_pool,
                    &ClientRequest::delete("/hello").host("localhost"),
                    &mut body,
                )
                .await;
                let ok3 = r3.is_ok_and(|r| {
                    r.status == StatusCode::METHOD_NOT_ALLOWED
                        && r.header("allow") == Some("GET, HEAD")
                });

                if ok1 && ok2 && ok3 {
                    done_mask.set(done_mask.get() | (1 << 1));
                }
            }

            let _ = ctx.close_raw(c_h11.raw_handle(), None).await;
        })
        .map_err(|_| 531)?;

    // Client 3 (bit 2): HTTP/1.1 pipelining (3 requests in one TCP write -> 3 ordered responses)
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_pipe, addr, None).await.is_ok()
                && let Some(mut tx) = io_pool.acquire_one()
                && let Some(mut rx) = io_pool.acquire_one()
            {
                let pipe_req = b"GET /hello HTTP/1.1\r\nHost: a\r\n\r\nGET /users/9 HTTP/1.1\r\nHost: a\r\n\r\nPOST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nConnection: close\r\n\r\nABCD";
                let _ = tx.put_slice(pipe_req);
                let (sres, tx_back) = ctx.send_all(&c_pipe, tx, None).await;
                drop(tx_back);

                if sres.is_ok() {
                    let mut raw_acc = [const { MaybeUninit::<u8>::uninit() }; 1_024];
                    let mut acc = ByteBuf::from_uninit_slice(&mut raw_acc);
                    loop {
                        let (rres, ret) = ctx.recv_some(&c_pipe, rx, None).await;
                        rx = ret;
                        match rres {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = acc.put_slice(rx.as_slice().get(..n).unwrap_or(&[]));
                            }
                        }
                    }

                    let s = core::str::from_utf8(acc.as_bytes()).unwrap_or("");
                    if s.contains("world") && s.contains("\r\n\r\n9") && s.ends_with("\r\n\r\nABCD")
                    {
                        done_mask.set(done_mask.get() | (1 << 2));
                    }
                }
            }

            let _ = ctx.close_raw(c_pipe.raw_handle(), None).await;
        })
        .map_err(|_| 532)?;

    // Client 4 (bit 3): HTTP/1.1 Expect: 100-continue + chunked POST /echo
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_chunked, addr, None).await.is_ok()
                && let Some(mut tx) = io_pool.acquire_one()
                && let Some(mut rx) = io_pool.acquire_one()
            {
                let req = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n-chunk\r\n0\r\n\r\n";
                let _ = tx.put_slice(req);
                let (sres, tx_back) = ctx.send_all(&c_chunked, tx, None).await;
                drop(tx_back);

                if sres.is_ok() {
                    let mut raw_acc = [const { MaybeUninit::<u8>::uninit() }; 512];
                    let mut acc = ByteBuf::from_uninit_slice(&mut raw_acc);
                    loop {
                        let (rres, ret) = ctx.recv_some(&c_chunked, rx, None).await;
                        rx = ret;
                        match rres {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = acc.put_slice(rx.as_slice().get(..n).unwrap_or(&[]));
                            }
                        }
                    }

                    let bytes = acc.as_bytes();
                    if bytes.starts_with(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n")
                        && bytes.ends_with(b"\r\n\r\nhello-chunk")
                    {
                        done_mask.set(done_mask.get() | (1 << 3));
                    }
                }
            }

            let _ = ctx.close_raw(c_chunked.raw_handle(), None).await;
        })
        .map_err(|_| 533)?;

    // Client 5 (bit 4): Expect: 100-continue with Content-Length > max_body_bytes -> 413 (NO 100!)
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_too_large, addr, None).await.is_ok()
                && let Some(mut tx) = io_pool.acquire_one()
                && let Some(mut rx) = io_pool.acquire_one()
            {
                let req = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 99999\r\n\r\n";
                let _ = tx.put_slice(req);
                let (sres, tx_back) = ctx.send_all(&c_too_large, tx, None).await;
                drop(tx_back);

                if sres.is_ok() {
                    let mut raw_acc = [const { MaybeUninit::<u8>::uninit() }; 256];
                    let mut acc = ByteBuf::from_uninit_slice(&mut raw_acc);
                    loop {
                        let (rres, ret) = ctx.recv_some(&c_too_large, rx, None).await;
                        rx = ret;
                        match rres {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = acc.put_slice(rx.as_slice().get(..n).unwrap_or(&[]));
                            }
                        }
                    }

                    if acc.as_bytes().starts_with(b"HTTP/1.1 413 ") {
                        done_mask.set(done_mask.get() | (1 << 4));
                    }
                }
            }

            let _ = ctx.close_raw(c_too_large.raw_handle(), None).await;
        })
        .map_err(|_| 534)?;

    // Client 6 (bit 5): Slowloris partial head -> virtual clock fires header_read_timeout -> 408!
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_slow, addr, None).await.is_ok()
                && let Some(mut tx) = io_pool.acquire_one()
                && let Some(mut rx) = io_pool.acquire_one()
            {
                let _ = tx.put_slice(b"GET /hello HTTP/1.1\r\nHost: slow");
                let (sres, tx_back) = ctx.send_all(&c_slow, tx, None).await;
                drop(tx_back);

                if sres.is_ok() {
                    let mut raw_acc = [const { MaybeUninit::<u8>::uninit() }; 256];
                    let mut acc = ByteBuf::from_uninit_slice(&mut raw_acc);
                    loop {
                        let (rres, ret) = ctx.recv_some(&c_slow, rx, None).await;
                        rx = ret;
                        match rres {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = acc.put_slice(rx.as_slice().get(..n).unwrap_or(&[]));
                            }
                        }
                    }

                    if acc.as_bytes().starts_with(b"HTTP/1.1 408 ") {
                        done_mask.set(done_mask.get() | (1 << 5));
                    }
                }
            }

            let _ = ctx.close_raw(c_slow.raw_handle(), None).await;
        })
        .map_err(|_| 535)?;

    // Client 7 (bit 6): Upgrade: h2c -> 101 + stream 1 response + follow-up HTTP/2 stream 3!
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_h2c_upg, addr, None).await.is_ok()
                && let Some(mut tx) = io_pool.acquire_one()
                && let Some(mut rx) = io_pool.acquire_one()
            {
                // Send Upgrade: h2c followed immediately by client preface + SETTINGS + stream 3 GET /users/33!
                let upg_req = b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
                let _ = tx.put_slice(upg_req);
                let (sres, mut tx) = ctx.send_all(&c_h2c_upg, tx, None).await;

                if sres.is_ok() {
                    let mut raw_acc = [const { MaybeUninit::<u8>::uninit() }; 1_024];
                    let mut acc = ByteBuf::from_uninit_slice(&mut raw_acc);
                    for _ in 0..128 {
                        let (rres, ret) = ctx.recv_some(&c_h2c_upg, rx, None).await;
                        rx = ret;
                        match rres {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = acc.put_slice(rx.as_slice().get(..n).unwrap_or(&[]));
                                if acc.as_bytes().windows(5).any(|w| w == b"world") {
                                    break;
                                }
                            }
                        }
                    }

                    let got_101 = acc.as_bytes().starts_with(
                        b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: h2c\r\n\r\n",
                    ) && acc.as_bytes().windows(5).any(|w| w == b"world");

                    // Now send HTTP/2 client preface + SETTINGS + stream 3 GET /users/33!
                    if got_101 {
                        encode_h2_upgrade_followup(&mut tx);
                        let (s2, tx_back) = ctx.send_all(&c_h2c_upg, tx, None).await;
                        drop(tx_back);

                        if s2.is_ok() {
                            acc.clear();
                            for _ in 0..128 {
                                let (rres, ret) = ctx.recv_some(&c_h2c_upg, rx, None).await;
                                rx = ret;
                                match rres {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        let _ = acc.put_slice(rx.as_slice().get(..n).unwrap_or(&[]));
                                        if acc.as_bytes().windows(2).any(|w| w == b"33") {
                                            done_mask.set(done_mask.get() | (1 << 6));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let _ = ctx.close_raw(c_h2c_upg.raw_handle(), None).await;
        })
        .map_err(|_| 536)?;

    // Client 8 (bit 7): HTTP/2 prior-knowledge connection reuse via `http2_request` (GET + 6 KiB POST + >256B JWT!)
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_h2_reuse, addr, None).await.is_ok() {
                let mut body = ByteBuf::from_uninit_slice(c8_body_backing);
                let req1 = ClientRequest::get("/hello")
                    .host("localhost:8080")
                    .headers(c8_hdrs);
                let r1 =
                    http2_request(ctx, &c_h2_reuse, io_pool, h2_client_state, &req1, &mut body)
                        .await;
                let ok1 = r1
                    .is_ok_and(|r| r.status == StatusCode::OK && r.version == Version::Http2)
                    && body.as_bytes() == b"world";

                body.clear();
                let req2 = ClientRequest::post("/echo", c8_payload).host("localhost:8080");
                let r2 =
                    http2_request(ctx, &c_h2_reuse, io_pool, h2_client_state, &req2, &mut body)
                        .await;
                let ok2 =
                    r2.is_ok_and(|r| r.status == StatusCode::OK) && body.as_bytes() == c8_payload;
                if ok1 && ok2 {
                    done_mask.set(done_mask.get() | (1 << 7));
                }
            }

            let _ = ctx.close_raw(c_h2_reuse.raw_handle(), None).await;
        })
        .map_err(|_| 537)?;

    // Client 9 (bit 8): HTTP/2 concurrent multiplexed streams + tight flow-control window (1024 B) forcing PendingH2Resp!
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&c_h2_mux, addr, None).await.is_ok()
                && let Some(mut tx) = io_pool.acquire_one()
                && let Some(mut rx) = io_pool.acquire_one()
            {
                encode_h2_mux_probe(&mut tx);
                let (sres, mut tx) = ctx.send_all(&c_h2_mux, tx, None).await;
                if sres.is_ok() {
                    // Grant additional flow-control window on stream 1 so server flushes PendingH2Resp!
                    let mut stream1_bytes = 0usize;
                    let mut stream3_ok = false;
                    let mut stream1_done = false;
                    let mut stream_buf = carbyne_io::StreamBuf::new(rx);

                    for _ in 0..256 {
                        while stream_buf.readable_len() >= 9 {
                            let Some(fh) = FrameHeader::decode(stream_buf.readable()) else {
                                break;
                            };

                            let total = 9 + (fh.length as usize);
                            if stream_buf.readable_len() < total {
                                break;
                            }

                            let payload = stream_buf.readable().get(9..total).unwrap_or(&[]);
                            if fh.frame_type == FRAME_DATA && fh.stream_id == 1 {
                                stream1_bytes += payload.len();
                                if (fh.flags & FLAG_END_STREAM) != 0 {
                                    stream1_done = true;
                                }
                            } else if fh.frame_type == FRAME_DATA
                                && fh.stream_id == 3
                                && payload == b"mux"
                            {
                                stream3_ok = true;
                            }

                            stream_buf.consume(total);
                        }

                        if stream1_done && stream3_ok {
                            break;
                        }

                        if stream1_bytes > 0 && !stream1_done {
                            tx.clear();
                            tx.write_with(|out| {
                                let _ = H2Connection::send_window_update(1, 2048, out);
                            });

                            let (_, t2) = ctx.send_all(&c_h2_mux, tx, None).await;
                            tx = t2;
                        }

                        let dl = Deadline::after(ctx.now(), Duration::from_nanos(2_000_000_000));
                        match ctx.recv_into_stream(&c_h2_mux, &mut stream_buf, dl).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }

                    rx = stream_buf.take_buf().unwrap_or_else(|| {
                        io_pool
                            .acquire_one()
                            .unwrap_or_else(|| carbyne_sys::exit(99))
                    });

                    drop(rx);
                    if stream1_done && stream1_bytes == 4096 && stream3_ok {
                        done_mask.set(done_mask.get() | (1 << 8));
                    }
                }
            }

            let _ = ctx.close_raw(c_h2_mux.raw_handle(), None).await;
        })
        .map_err(|_| 538)?;

    let _ = engine.run_until(carbyne_time::Instant::from_nanos(15_000_000_000), 120_000);

    // Zero-leak invariant: every single DMA buffer, connection, and H2 session MUST be reclaimed!
    check(server.active_connections() == 0, 540)?;
    check(server.active_h2_connections() == 0, 541)?;
    check(io_pool.in_use() == 0, 542)?;

    let mut page = ByteBuf::new_in(&mut srv_arena, 256 * 1024).map_err(|_| 543)?;
    check(
        telemetry.scrape(TextFormat::Prometheus).fill(&mut page) == Ok(true),
        544,
    )?;
    let page = core::str::from_utf8(page.as_bytes()).map_err(|_| 545)?;
    check_dst_metrics(page, total_reqs.get(), chaotic_rst)?;

    // Whatever the network does, each request that is counted has a span, and none is leaked.
    let mut spans = ByteBuf::new_in(&mut srv_arena, 32 * 1024).map_err(|_| 543)?;
    let mut text = ByteBuf::new_in(&mut srv_arena, 32 * 1024).map_err(|_| 543)?;
    let lines = span_lines::describe(&[tel], &mut spans, &mut text).ok_or(546)?;
    let counted = sum_samples(page, "http_server_request_duration_seconds_count", &[]);
    check(lines.lines().count() as u64 == counted, 547)?;
    check(span_lines::all_slots_free(tel), 548)?;

    Ok((done_mask.get(), total_reqs.get()))
}

/// Adds up the samples of `name` that carry every one of `labels`.
#[cfg(not(miri))]
fn sum_samples(page: &str, name: &str, labels: &[&str]) -> u64 {
    page.lines()
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix('{'))
        .filter(|line| labels.iter().all(|label| line.contains(label)))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .sum()
}

/// The whole Prometheus page. `None` if it does not fit in `out`.
#[cfg(not(miri))]
fn scrape_page<'o>(tel: &carbyne_ops::Telemetry<'_>, out: &'o mut ByteBuf<'_>) -> Option<&'o str> {
    out.clear();
    if tel.scrape(TextFormat::Prometheus).fill(out) != Ok(true) {
        return None;
    }

    core::str::from_utf8(out.as_bytes()).ok()
}

/// Every request of [`run_dst_seed`] is reported once, whatever became of its connection.
#[cfg(not(miri))]
fn check_dst_metrics(page: &str, handled: u64, chaotic_rst: bool) -> Result<(), i32> {
    const COUNT: &str = "http_server_request_duration_seconds_count";
    const BUCKET: &str = "http_server_request_duration_seconds_bucket";
    const TIMEOUT: &str = "status_code=\"408\"";

    let routed = sum_samples(page, COUNT, &["http_route="]);
    let not_allowed = sum_samples(page, COUNT, &["status_code=\"405\""]);
    check(routed + not_allowed == handled, 560)?;
    check(page.contains("http_server_active_requests{"), 561)?;
    for line in page.lines() {
        let is_gauge = line.starts_with("http_server_active_requests{")
            || line.starts_with("carbyne_http_server_connections{");
        check(!is_gauge || line.ends_with(" 0"), 562)?;
    }

    if chaotic_rst {
        // The resets leave some responses unsent.
        return check(
            sum_samples(page, COUNT, &["error_type=\"aborted\""]) > 0,
            563,
        );
    }

    for (i, (method, version, status, route, want)) in (0..).zip([
        ("GET", "1.0", 200, "/hello", 1),
        ("GET", "1.1", 200, "/hello", 2),
        ("GET", "1.1", 200, "/users/:id", 2),
        ("POST", "1.1", 200, "/echo", 3),
        ("GET", "2", 200, "/hello", 1),
        ("GET", "2", 200, "/users/:id", 2),
        ("GET", "2", 200, "/big", 1),
        ("POST", "2", 200, "/echo", 1),
        ("DELETE", "1.1", 405, "", 1),
        ("POST", "1.1", 413, "", 1),
        ("_OTHER", "1.1", 408, "", 1),
    ]) {
        let mut labels = carbyne_bytes::InlineStr::<256>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut labels,
            format_args!(
                "http_request_method=\"{method}\",url_scheme=\"http\",\
                 network_protocol_version=\"{version}\",http_response_status_code=\"{status}\",",
            ),
        );
        let labels = labels.as_str();
        let found = if route.is_empty() {
            check(sum_samples(page, COUNT, &[labels, "http_route="]) == 0, 564)?;
            sum_samples(page, COUNT, &[labels])
        } else {
            sum_samples(page, COUNT, &[labels, "http_route=\"", route])
        };
        check(found == want, 570 + i)?;
    }

    check(sum_samples(page, COUNT, &[]) == handled + 2, 565)?;
    check(sum_samples(page, COUNT, &["error_type="]) == 0, 566)?;

    // The partial head waited out its 500 ms, and nothing else came near that.
    check(
        sum_samples(page, BUCKET, &[TIMEOUT, "le=\"0.25\""]) == 0,
        567,
    )?;
    check(
        sum_samples(page, BUCKET, &[TIMEOUT, "le=\"0.75\""]) == 1,
        568,
    )?;
    check(
        sum_samples(page, BUCKET, &["le=\"0.25\""]) == handled + 1,
        569,
    )
}

#[cfg(not(miri))]
fn test_dst_swarm_and_determinism(args: &ProcessArgs) -> Result<(), i32> {
    // 1. Multi-seed swarm with aggressive TCP splitting/coalescing + short writes.
    let seeds = [0x4854_5450_0001u64, 0x4854_5450_0002, 0x4854_5450_0003];
    let mut first_res = (0u32, 0u64);
    for (idx, &seed) in seeds.iter().enumerate() {
        let (mask, reqs) = run_dst_seed(args, seed, false)?;
        if mask != 0x1FF {
            let mut m = carbyne_bytes::InlineStr::<64>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut m,
                format_args!("dst seed {idx} mask=0x{mask:x} reqs={reqs}\n"),
            );

            let _ = carbyne_sys::write_stderr_all(m.as_bytes());
            return Err(550);
        }

        if idx == 0 {
            first_res = (mask, reqs);
        }
    }

    // 2. Bit-exact determinism check: re-running seed 0 must produce identical mask & request count.
    let replay = run_dst_seed(args, seeds[0], false)?;
    check(replay == first_res, 551)?;

    // 3. Destructive nemesis chaos (25% random TCP RSTs mid-flight): must never panic or leak buffers!
    let _ = run_dst_seed(args, 0xDEAD_BEEF_2026, true)?;
    Ok(())
}

fn test_ws_rfc6455_and_fuzz() -> Result<(), i32> {
    use carbyne_http::{
        WsCloseCode, WsDecodeStatus, WsError, WsLimits, WsOpcode, WsRole, apply_ws_mask_in_place,
        compute_ws_accept_key, decode_ws_frame_header, encode_ws_frame, encode_ws_upgrade_request,
        encode_ws_upgrade_response, generate_ws_key, validate_ws_upgrade_request,
        validate_ws_upgrade_response,
    };

    // 1. Official RFC 6455 §1.3 test vector!
    let accept = compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==").ok_or(700)?;
    if accept.as_str() != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
        return Err(701);
    }

    if compute_ws_accept_key("short").is_some()
        || compute_ws_accept_key("not-valid-base64-at-all!").is_some()
    {
        return Err(702);
    }

    // 2. Client/server upgrade request & response roundtrip.
    let mut rng = SecureRng::from_seed(Seed::from_u64(0x6455_0001));
    let key = generate_ws_key(&mut rng);
    let expected_accept = compute_ws_accept_key(key.as_str()).ok_or(703)?;
    let mut raw = [MaybeUninit::<u8>::uninit(); 512];
    let mut bb = ByteBuf::from_uninit_slice(&mut raw);
    let _ = encode_ws_upgrade_request(
        "ws.carbyne.local",
        "/ws",
        key.as_str(),
        Some("chat"),
        &mut bb,
    )
    .map_err(|_| 704)?;

    {
        let mut req_hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
        match parse_request_head_into(bb.as_bytes(), &mut req_hdrs, &HttpLimits::STANDARD) {
            Ok(H1ParseStatus::Complete { head, .. }) => {
                let srv_accept =
                    validate_ws_upgrade_request(head.method, &req_hdrs).map_err(|_| 705)?;
                if srv_accept.as_str() != expected_accept.as_str() {
                    return Err(706);
                }
            }
            _ => return Err(707),
        }
    }

    bb.clear();
    let _ = encode_ws_upgrade_response(expected_accept.as_str(), Some("chat"), &mut bb)
        .map_err(|_| 708)?;
    match parse_response_head::<DEFAULT_MAX_HEADERS>(
        bb.as_bytes(),
        Method::Get,
        &HttpLimits::STANDARD,
    ) {
        Ok(H1ParseStatus::Complete { head, .. }) => {
            validate_ws_upgrade_response(head.status, &head.headers, expected_accept.as_str())
                .map_err(|_| 709)?;
        }
        _ => return Err(710),
    }

    // 3. SWAR 8-byte XOR mask equivalence against byte-by-byte oracle across lengths 0..=67.
    let mask = [0x37u8, 0xFA, 0x21, 0x3D];
    for len in 0..=67usize {
        let mut a = [0u8; 68];
        let mut b = [0u8; 68];
        for i in 0..len {
            #[allow(clippy::cast_possible_truncation)]
            let v = (i * 19 + 7) as u8;
            a[i] = v;
            b[i] = v;
        }

        apply_ws_mask_in_place(&mut a[..len], mask);
        for (i, byte) in b[..len].iter_mut().enumerate() {
            *byte ^= mask[i & 3];
        }

        if a[..len] != b[..len] {
            return Err(711);
        }

        apply_ws_mask_in_place(&mut a[..len], mask);
        for (i, &byte) in a.iter().enumerate().take(len) {
            #[allow(clippy::cast_possible_truncation)]
            if byte != (i * 19 + 7) as u8 {
                return Err(712);
            }
        }
    }

    // 4. Frame encode/decode round-trip (0B, 125B, 126B, 512B, masked & unmasked).
    let mut fraw = [MaybeUninit::<u8>::uninit(); 1024];
    for len in [0usize, 1, 125, 126, 512] {
        let mut payload = [0u8; 512];
        for (i, p) in payload[..len].iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            {
                *p = (i ^ 0x5A) as u8;
            }
        }

        let mut fb = ByteBuf::from_uninit_slice(&mut fraw);
        let _ = encode_ws_frame(true, WsOpcode::Binary, Some(mask), &payload[..len], &mut fb)
            .map_err(|_| 713)?;
        let WsDecodeStatus::Complete(hdr) =
            decode_ws_frame_header(fb.as_bytes(), WsRole::Client, WsLimits::STANDARD)
                .map_err(|_| 714)?
        else {
            return Err(715);
        };

        if !hdr.fin || hdr.opcode != WsOpcode::Binary || hdr.payload_len != len {
            return Err(716);
        }

        let mut dec = [0u8; 512];
        dec[..len].copy_from_slice(&fb.as_bytes()[hdr.header_len..hdr.header_len + len]);
        apply_ws_mask_in_place(&mut dec[..len], hdr.mask.ok_or(717)?);
        if dec[..len] != payload[..len] {
            return Err(718);
        }
    }

    // 5. Strict negative RFC 6455 rejections.
    if decode_ws_frame_header(
        &[0xC1, 0x80, 0, 0, 0, 0],
        WsRole::Client,
        WsLimits::STANDARD,
    ) != Err(WsError::ReservedBitsSet)
    {
        return Err(720);
    }

    if decode_ws_frame_header(&[0x81, 0x00], WsRole::Client, WsLimits::STANDARD)
        != Err(WsError::MaskingViolation)
    {
        return Err(721);
    }

    if decode_ws_frame_header(
        &[0x81, 0x80, 0, 0, 0, 0],
        WsRole::Server,
        WsLimits::STANDARD,
    ) != Err(WsError::MaskingViolation)
    {
        return Err(722);
    }

    // Non-minimal 16-bit length encoding for payload len 5 (< 126) MUST fail!
    if decode_ws_frame_header(
        &[0x82, 0x7E, 0x00, 0x05],
        WsRole::Server,
        WsLimits::STANDARD,
    ) != Err(WsError::NonMinimalLength)
    {
        return Err(723);
    }

    // Fragmented Ping (FIN=0) MUST fail!
    if decode_ws_frame_header(&[0x09, 0x00], WsRole::Server, WsLimits::STANDARD)
        != Err(WsError::ControlFrameFragmented)
    {
        return Err(724);
    }

    // Ping > 125 bytes MUST fail!
    if decode_ws_frame_header(
        &[0x89, 0x7E, 0x00, 0x7E],
        WsRole::Server,
        WsLimits::STANDARD,
    ) != Err(WsError::ControlFrameTooLarge)
    {
        return Err(725);
    }

    // Invalid close codes!
    for bad_code in [0u16, 999, 1004, 1005, 1006, 1015, 2999, 5000] {
        if WsCloseCode::is_valid_wire_code(bad_code) {
            return Err(726);
        }
    }

    if !WsCloseCode::is_valid_wire_code(1000) || !WsCloseCode::is_valid_wire_code(4000) {
        return Err(727);
    }

    // 6. Seeded fuzzing of `decode_ws_frame_header`.
    let iters = if cfg!(miri) { 32 } else { 512 };
    let mut fbuf = [0u8; 64];
    for _ in 0..iters {
        let l = (rng.next_u32() as usize) % fbuf.len();
        rng.fill_bytes(&mut fbuf[..l]);
        let _ = decode_ws_frame_header(&fbuf[..l], WsRole::Client, WsLimits::STANDARD);
        let _ = decode_ws_frame_header(&fbuf[..l], WsRole::Server, WsLimits::STANDARD);
    }

    Ok(())
}

#[cfg(not(miri))]
#[allow(clippy::too_many_lines, clippy::large_stack_arrays)]
fn test_m6_ws_https_and_connpool_dst() -> Result<(), i32> {
    use carbyne_crypto::mldsa::MlDsa65SigningKey;
    use carbyne_dns::{ArenaDnsExt, DnsIo, ResolverConfig, StaticDnsZone};
    use carbyne_http::{
        ConnPool, ConnPoolConfig, HttpTransport, Origin, PoolIo, WsCloseCode, WsLimits,
        WsMessageKind, WsOpcode, WsStream, https_request,
    };

    use carbyne_net::{DnsName, IpAddr, Ipv4Addr, ResolvConfig};
    use carbyne_rand::{SecureRng, Seed};
    use carbyne_sim::{SimConfig, SimEngine, SwarmProfile};
    use carbyne_sys::ShardId;
    use carbyne_time::{Clock, Duration, Instant, UnixTimestamp};

    use carbyne_tls::{
        ArenaTlsExt, CertBuilderParams, ClientConfig as TlsClientConfig,
        ServerConfig as TlsServerConfig, ServerName, TlsIdentity, TlsSigningKey, TlsStream,
        TrustStore, build_cert_der,
    };

    use core::cell::Cell;

    const NOW_S: i64 = 1_760_000_000;

    struct SimClock<'c> {
        mono_ns: &'c Cell<u64>,
    }

    impl Clock for SimClock<'_> {
        fn now(&self) -> Instant {
            Instant::from_nanos(self.mono_ns.get())
        }

        fn unix_now(&self) -> UnixTimestamp {
            UnixTimestamp::from_secs(NOW_S)
        }
    }

    fn run_once(seed: u64) -> Result<u64, i32> {
        let mut mem = carbyne_sim::map_sim_memory(16 * 1024 * 1024).map_err(|_| 750)?;
        let mut arena = mem.arena();

        // 3 nodes: Node 0 = DNS Server, Node 1 = PQ HTTPS (h2 + h1) & wss:// Server, Node 2 = Client!
        let mut sim_cfg = SimConfig::new(Seed::from_u64(seed), 3, 1);
        sim_cfg.profile = SwarmProfile::healthy();
        sim_cfg.profile.tcp_split_ppm = 850_000;
        sim_cfg.profile.net_short_write_ppm = 500_000;
        sim_cfg.io_bufs_per_shard = 32;
        sim_cfg.net.max_sockets = 64;
        sim_cfg.net.packet_pool_cap = 256;

        let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 751)?;
        let (dns_udp, dns_addr) = sim.bind_udp_socket(0, 53).map_err(|_| 752)?;
        let (https_ln, https_addr) = sim.bind_tcp_listener(1, 8443).map_err(|_| 753)?;
        let (wss_ln, wss_addr) = sim.bind_tcp_listener(1, 8444).map_err(|_| 754)?;
        let sockets = sim.socket_factory(2);
        let wss_sock = sim.open_tcp_socket(2).map_err(|_| 756)?;

        // Mint PQ ML-DSA-65 Root CA -> Leaf cert for `api.carbyne.internal`!
        let mut krng = SecureRng::from_seed(Seed::from_u64(seed ^ 0xA11CE));
        let root_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut krng).0);
        let leaf_k = TlsSigningKey::MlDsa65(MlDsa65SigningKey::generate(&mut krng).0);
        let mut root_raw = [MaybeUninit::<u8>::uninit(); 8192];
        let mut root_bb = ByteBuf::from_uninit_slice(&mut root_raw);
        let rlen = build_cert_der(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "m6-root",
                issuer_cn: "m6-root",
                not_before: UnixTimestamp::from_secs(NOW_S - 3600),
                not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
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
        .map_err(|_| 758)?;
        let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 8192];
        let mut leaf_bb = ByteBuf::from_uninit_slice(&mut leaf_raw);
        let llen = build_cert_der(
            &CertBuilderParams {
                serial: 2,
                subject_cn: "api.carbyne.internal",
                issuer_cn: "m6-root",
                not_before: UnixTimestamp::from_secs(NOW_S - 3600),
                not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["api.carbyne.internal"],
                san_ips: &[https_addr.ip()],
            },
            &leaf_k,
            &root_k,
            &mut krng,
            &mut leaf_bb,
        )
        .map_err(|_| 759)?;

        let root_slice = arena.alloc_copied(rlen, 0u8).map_err(|_| 760)?;
        root_slice.copy_from_slice(&root_bb.as_bytes()[..rlen]);
        let leaf_slice = arena.alloc_copied(llen, 0u8).map_err(|_| 761)?;
        leaf_slice.copy_from_slice(&leaf_bb.as_bytes()[..llen]);
        let leaf_k_ref: &_ = arena.alloc_val(leaf_k).map_err(|_| 762)?;
        let srv_id: &_ = arena
            .alloc_val(TlsIdentity::new(&[leaf_slice], leaf_k_ref).map_err(|_| 763)?)
            .map_err(|_| 764)?;
        let tls_srv_h2: &_ = arena
            .alloc_val(TlsServerConfig::new(srv_id).with_alpn(&["h2", "http/1.1"]))
            .map_err(|_| 765)?;
        let tls_srv_ws: &_ = arena
            .alloc_val(TlsServerConfig::new(srv_id).with_alpn(&["http/1.1"]))
            .map_err(|_| 766)?;

        let mut trust_val = TrustStore::new();
        trust_val.add_der(root_slice).map_err(|_| 767)?;
        let trust: &_ = arena.alloc_val(trust_val).map_err(|_| 768)?;
        let tls_cli_h2: &_ = arena
            .alloc_val(
                TlsClientConfig::new(carbyne_tls::TrustPolicy::Custom(trust))
                    .with_alpn(&["h2", "http/1.1"]),
            )
            .map_err(|_| 769)?;
        let tls_cli_ws: &_ = arena
            .alloc_val(
                TlsClientConfig::new(carbyne_tls::TrustPolicy::Custom(trust))
                    .with_alpn(&["http/1.1"]),
            )
            .map_err(|_| 770)?;

        // Node 0: Static DNS zone resolving `api.carbyne.internal` -> Node 1 IP!
        let mut zone = StaticDnsZone::<8>::new();
        let IpAddr::V4(node1_v4) = https_addr.ip() else {
            return Err(771);
        };

        zone.add_a(
            DnsName::parse("api.carbyne.internal").map_err(|_| 772)?,
            300,
            node1_v4,
        )
        .map_err(|_| 773)?;
        let zone_ref: &_ = arena.alloc_val(zone).map_err(|_| 774)?;

        let done_flag: &_ = arena.alloc_val(Cell::new(false)).map_err(|_| 775)?;
        let ok_flag: &_ = arena.alloc_val(Cell::new(false)).map_err(|_| 776)?;
        let telemetry = Registry::new_in(&mut arena, RegistryConfig::new("m6", 2))
            .and_then(Registry::finish)
            .map_err(|_| 776)?;
        let srv_tel = telemetry.claim(ShardId::ZERO).ok_or(776)?;
        let srv_tel = span_lines::trace(srv_tel, &mut arena, 1).ok_or(776)?;
        let cli_tel = telemetry.claim(ShardId::new(1)).ok_or(776)?;
        let cli_tel = span_lines::trace(cli_tel, &mut arena, 2).ok_or(776)?;
        let srv_mono_ns: &_ = arena.alloc_val(Cell::new(1_000_000u64)).map_err(|_| 777)?;
        let cli_mono_ns: &_ = arena.alloc_val(Cell::new(1_000_000u64)).map_err(|_| 778)?;

        // Node 0 task: DNS responder.
        if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
            let _ = sim.spawn_on(0, ShardId::ZERO, async move {
                while !done_flag.get() {
                    let dl = ctx0.deadline_in(Duration::from_millis_saturating(20));
                    let _ = zone_ref
                        .serve_udp_once(ctx0, &dns_udp, pool0, Some(dl))
                        .await;
                }

                let _ = ctx0.close_raw(dns_udp.into_raw(), None).await;
            });
        }

        // Node 1 tasks: PQ HTTPS (ALPN h2) server + PQ wss:// WebSocket echo server!
        if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
            let srv_cfg = ServerConfig {
                idle_keepalive_timeout: Duration::from_secs_saturating(2),
                ..ServerConfig::default()
            };

            let http_srv_val = HttpServer::new_with_pools_in(
                &mut arena,
                pool1,
                srv_cfg,
                ServerPools::for_connections(4, true),
            )
            .map_err(|_| 779)?;
            http_srv_val.observe(srv_tel);
            let http_srv: &_ = arena.alloc_val(http_srv_val).map_err(|_| 780)?;
            let (wss_srv_tls, wss_srv_hs, wss_srv_rx) =
                arena.carve_tls_workspace().map_err(|_| 781)?;
            let srv_clock: &_ = arena
                .alloc_val(SimClock {
                    mono_ns: srv_mono_ns,
                })
                .map_err(|_| 782)?;

            let _ = sim.spawn_on(1, ShardId::ZERO, async move {
                // Accept up to 3 HTTPS connections (initial pooled, post-TTL re-dial, post-close stale re-dial).
                for idx in 0..3u64 {
                    let dl = ctx1.deadline_in(Duration::from_secs_saturating(3));
                    let Ok(conn) = ctx1.accept(&https_ln, Some(dl)).await else {
                        break;
                    };

                    srv_mono_ns.set(ctx1.now().as_nanos());
                    let mut srng = SecureRng::from_seed(Seed::from_u64(seed ^ 0x5E77 ^ idx));
                    let mut handler = |req: &Request<'_>, resp: &mut ResponseBuilder<'_>| {
                        if req.path == "/hello" {
                            resp.set_status(StatusCode::OK);
                            let _ = resp.write_body(b"hello-pq-h2");
                        } else {
                            resp.set_status(StatusCode::NOT_FOUND);
                        }
                    };

                    let fut = http_srv.serve_tls_connection(
                        ctx1,
                        conn,
                        tls_srv_h2,
                        srv_clock,
                        &mut srng,
                        &mut handler,
                    );

                    if size_of_val(&fut) > 2048 {
                        return;
                    }

                    let _ = fut.await;
                }

                let _ = ctx1.close_raw(https_ln.into_raw(), None).await;
            });

            let _ = sim.spawn_on(1, ShardId::ZERO, async move {
                let dl = ctx1.deadline_in(Duration::from_secs_saturating(3));
                if let Ok(conn) = ctx1.accept(&wss_ln, Some(dl)).await {
                    let mut srng = SecureRng::from_seed(Seed::from_u64(seed ^ 0x7755));
                    if let Ok(tls) = TlsStream::accept(
                        ctx1,
                        pool1,
                        conn,
                        wss_srv_tls,
                        wss_srv_hs,
                        wss_srv_rx,
                        tls_srv_ws,
                        UnixTimestamp::from_secs(NOW_S),
                        &mut srng,
                        Some(dl),
                    )
                    .await
                        && let Ok((path, mut ws)) = http_srv
                            .accept_websocket(
                                ctx1,
                                HttpTransport::Tls(tls),
                                Some("echo"),
                                WsLimits::STANDARD,
                            )
                            .await
                        && path.as_str() == "/ws"
                    {
                        let mut mraw = [MaybeUninit::<u8>::uninit(); 1024];
                        let mut mbuf = ByteBuf::from_uninit_slice(&mut mraw);
                        loop {
                            mbuf.clear();
                            match ws
                                .recv_message(ctx1, pool1, &mut mbuf, &mut srng, Some(dl))
                                .await
                            {
                                Ok((WsMessageKind::Text, n)) => {
                                    if let Ok(s) = core::str::from_utf8(&mbuf.as_bytes()[..n]) {
                                        let _ =
                                            ws.send_text(ctx1, pool1, s, &mut srng, Some(dl)).await;
                                    }
                                }
                                Ok((WsMessageKind::Binary, n)) => {
                                    let _ = ws
                                        .send_binary(
                                            ctx1,
                                            pool1,
                                            &mbuf.as_bytes()[..n],
                                            &mut srng,
                                            Some(dl),
                                        )
                                        .await;
                                }
                                Ok((WsMessageKind::Close(_), _)) | Err(_) => break,
                                Ok((WsMessageKind::Ping | WsMessageKind::Pong, _)) => {}
                            }
                        }

                        ws.close(ctx1, pool1, Some(dl)).await;
                    }
                }

                let _ = ctx1.close_raw(wss_ln.into_raw(), None).await;
            });
        }

        // Node 2 task: Client using `DnsResolver` + `ConnPool` (HTTPS ALPN h2) + `WsStream` (`wss://`)!
        if let Some((ctx2, pool2)) = sim.shard_handles(2, ShardId::ZERO) {
            let mut resolv = ResolvConfig::new();
            let _ = resolv.nameservers.try_push(dns_addr);
            let mut dcfg = ResolverConfig::from_resolv(resolv);
            dcfg.per_attempt_timeout = Duration::from_millis_saturating(200);
            let mut drng = SecureRng::from_seed(Seed::from_u64(seed ^ 0xD15));
            let resolver_val = arena
                .carve_dns_resolver(dcfg, b"", 8, &mut drng)
                .map_err(|_| 783)?;
            let resolver: &carbyne_dns::DnsResolver<'_> =
                arena.alloc_val(resolver_val).map_err(|_| 784)?;

            let pcfg = ConnPoolConfig {
                max_idle_conns: 4,
                idle_ttl: Duration::from_millis_saturating(200),
                ..ConnPoolConfig::default()
            };

            let conn_pool_val = ConnPool::new_in(&mut arena, pcfg).map_err(|_| 785)?;
            conn_pool_val.observe(cli_tel);
            let conn_pool: &ConnPool<'_> = arena.alloc_val(conn_pool_val).map_err(|_| 786)?;
            let (wss_cli_tls, wss_cli_hs, wss_cli_rx) =
                arena.carve_tls_workspace().map_err(|_| 787)?;
            let cli_clock: &_ = arena
                .alloc_val(SimClock {
                    mono_ns: cli_mono_ns,
                })
                .map_err(|_| 788)?;

            let pool_ok: &_ = arena.alloc_val(Cell::new(false)).map_err(|_| 789)?;
            let wss_ok: &_ = arena.alloc_val(Cell::new(false)).map_err(|_| 789)?;
            let body_backing = arena.alloc_uninit::<u8>(256).map_err(|_| 789)?;
            let w_backing = arena.alloc_uninit::<u8>(512).map_err(|_| 789)?;

            let _ = sim.spawn_on(2, ShardId::ZERO, async move {
                let mut crng = SecureRng::from_seed(Seed::from_u64(seed ^ 0xC11E));
                let dns_io = DnsIo::new(ctx2, &sockets, pool2);
                let pool_io = PoolIo::new(ctx2, pool2, &sockets, cli_clock)
                    .with_dns(resolver, &dns_io)
                    .with_tls(tls_cli_h2);
                let origin = Origin::https("api.carbyne.internal", 8443);
                let req = ClientRequest::get("/hello").host("api.carbyne.internal");
                // 1. First HTTPS request + 2 pooled hits + post-TTL re-dial (single loop keeps future tiny!).
                let mut body = ByteBuf::from_uninit_slice(body_backing);

                for step in 0..4u8 {
                    if step == 3 {
                        let st1 = conn_pool.stats();
                        if st1.hits != 2 || st1.misses != 1 || st1.tls_handshakes != 1 {
                            done_flag.set(true);
                            return;
                        }

                        let _ = ctx2.sleep(Duration::from_millis_saturating(250)).await;
                    }

                    cli_mono_ns.set(ctx2.now().as_nanos());
                    body.clear();
                    let Ok(resp) = conn_pool
                        .send(&pool_io, &mut crng, origin, &req, &mut body)
                        .await
                    else {
                        done_flag.set(true);
                        return;
                    };

                    if resp.status != StatusCode::OK
                        || resp.version != Version::Http2
                        || body.as_bytes() != b"hello-pq-h2"
                    {
                        done_flag.set(true);
                        return;
                    }
                }

                let st2 = conn_pool.stats();
                if st2.evictions != 1 || st2.misses != 2 || st2.tls_handshakes != 2 {
                    done_flag.set(true);
                    return;
                }

                conn_pool.close_all_idle(ctx2, pool2).await;
                pool_ok.set(true);

                if wss_ok.get() {
                    ok_flag.set(true);
                    done_flag.set(true);
                }
            });

            // Separate task for PQ-first `wss://` WebSocket client <-> server!
            let _ = sim.spawn_on(2, ShardId::ZERO, async move {
                let mut crng = SecureRng::from_seed(Seed::from_u64(seed ^ 0x7756));
                let dl = ctx2.deadline_in(Duration::from_secs_saturating(3));
                if ctx2.connect(&wss_sock, wss_addr, Some(dl)).await.is_err() {
                    done_flag.set(true);
                    return;
                }

                let sni = ServerName::parse("api.carbyne.internal").unwrap();
                let Ok(tls) = TlsStream::connect(
                    ctx2,
                    pool2,
                    wss_sock,
                    wss_cli_tls,
                    wss_cli_hs,
                    wss_cli_rx,
                    tls_cli_ws,
                    &sni,
                    UnixTimestamp::from_secs(NOW_S),
                    &mut crng,
                    Some(dl),
                )
                .await
                else {
                    done_flag.set(true);
                    return;
                };

                let Ok(mut ws) = WsStream::connect_tls(
                    ctx2,
                    pool2,
                    tls,
                    "api.carbyne.internal",
                    "/ws",
                    Some("echo"),
                    WsLimits::STANDARD,
                    &mut crng,
                    Some(dl),
                )
                .await
                else {
                    done_flag.set(true);
                    return;
                };

                ws.observe(cli_tel);
                // Fragmented UTF-8 text (splitting multi-byte emoji across frames!) + interleaved Ping!
                let full_utf8 = "PQ-WSS-hello-\u{1F680}-world";
                let bytes = full_utf8.as_bytes();
                let _ = ws
                    .send_frame(
                        ctx2,
                        pool2,
                        false,
                        WsOpcode::Text,
                        &bytes[..15],
                        &mut crng,
                        Some(dl),
                    )
                    .await;
                let _ = ws
                    .send_ping(ctx2, pool2, b"keepalive", &mut crng, Some(dl))
                    .await;
                let _ = ws
                    .send_frame(
                        ctx2,
                        pool2,
                        true,
                        WsOpcode::Continuation,
                        &bytes[15..],
                        &mut crng,
                        Some(dl),
                    )
                    .await;

                let mut wbuf = ByteBuf::from_uninit_slice(w_backing);
                let mut got_pong = false;
                let mut got_text = false;

                for _ in 0..4 {
                    wbuf.clear();
                    match ws
                        .recv_message(ctx2, pool2, &mut wbuf, &mut crng, Some(dl))
                        .await
                    {
                        Ok((WsMessageKind::Pong, _)) => got_pong = true,
                        Ok((WsMessageKind::Text, n)) if &wbuf.as_bytes()[..n] == bytes => {
                            got_text = true;
                            break;
                        }
                        _ => break,
                    }
                }

                let _ = ws
                    .send_close(ctx2, pool2, WsCloseCode::Normal, "bye", &mut crng, Some(dl))
                    .await;
                ws.close(ctx2, pool2, Some(dl)).await;

                if got_pong && got_text {
                    wss_ok.set(true);
                    if pool_ok.get() {
                        ok_flag.set(true);
                        done_flag.set(true);
                    }
                } else {
                    done_flag.set(true);
                }

                let _ = https_request;
                let _ = Ipv4Addr::LOCALHOST;
            });
        }

        let _ = sim.run_until(Instant::from_nanos(3_000_000_000), 400_000);
        if !ok_flag.get() {
            return Err(790);
        }

        let mut page = ByteBuf::new_in(&mut arena, 32 * 1024).map_err(|_| 791)?;
        let page = scrape_page(telemetry, &mut page).ok_or(791)?;
        let requests = "http_client_request_duration_seconds_count";
        let labels = [
            "http_request_method=\"GET\"",
            "server_address=\"api.carbyne.internal\"",
            "server_port=\"8443\"",
            "network_protocol_version=\"2\"",
            "http_response_status_code=\"200\"",
        ];
        check(sum_samples(page, requests, &labels) == 4, 792)?;
        check(sum_samples(page, requests, &[]) == 4, 792)?;

        let handshakes = "carbyne_tls_handshake_duration_seconds_count";
        let resumed = ["tls_resumed=\"false\""];
        check(sum_samples(page, handshakes, &["\"client\""]) == 2, 793)?;
        check(sum_samples(page, handshakes, &["\"server\""]) == 2, 793)?;
        check(sum_samples(page, handshakes, &resumed) == 4, 794)?;
        check(sum_samples(page, handshakes, &["error_type"]) == 0, 794)?;

        let lookups = "carbyne_http_client_pool_lookups_total";
        check(sum_samples(page, lookups, &["\"hit\""]) == 2, 795)?;
        check(sum_samples(page, lookups, &["\"miss\""]) == 2, 795)?;
        let closed = "carbyne_http_client_pool_closed_connections_total";
        check(sum_samples(page, closed, &["\"idle\""]) == 1, 796)?;
        check(
            sum_samples(page, "http_client_open_connections", &[]) == 0,
            797,
        )?;

        // The text goes both ways, in two frames and in one. The client does not wait for the
        // answer to its Close message.
        let (sent, received) = ("\"transmit\"", "\"receive\"");
        let messages = "carbyne_websocket_messages_total";
        for (role, direction, kinds) in [
            (
                "\"client\"",
                sent,
                ["\"text\"", "\"ping\"", "\"close\""].as_slice(),
            ),
            ("\"client\"", received, &["\"text\"", "\"pong\""]),
            (
                "\"server\"",
                received,
                &["\"text\"", "\"ping\"", "\"close\""],
            ),
            ("\"server\"", sent, &["\"text\"", "\"pong\"", "\"close\""]),
        ] {
            for kind in kinds {
                check(
                    sum_samples(page, messages, &[role, direction, kind]) == 1,
                    1440,
                )?;
            }
        }

        check(sum_samples(page, messages, &[]) == 11, 1440)?;
        let bytes = "carbyne_websocket_io_bytes_total";
        let text = "PQ-WSS-hello-\u{1F680}-world".len() as u64;
        let ping = b"keepalive".len() as u64;
        check(
            sum_samples(page, bytes, &["\"client\"", sent]) == text + ping + 5,
            1441,
        )?;
        check(
            sum_samples(page, bytes, &["\"client\"", received]) == text + ping,
            1441,
        )?;
        check(
            sum_samples(page, bytes, &["\"server\"", received]) == text + ping + 5,
            1441,
        )?;
        check(
            sum_samples(page, bytes, &["\"server\"", sent]) == text + ping + 2,
            1441,
        )?;

        let ended = "carbyne_websocket_closed_connections_total";
        check(sum_samples(page, ended, &[]) == 2, 1442)?;
        check(sum_samples(page, ended, &["error_type"]) == 0, 1442)?;
        check(
            sum_samples(page, "carbyne_websocket_connections", &[]) == 0,
            1442,
        )?;

        let mut spans = ByteBuf::new_in(&mut arena, 16 * 1024).map_err(|_| 798)?;
        let mut text = ByteBuf::new_in(&mut arena, 16 * 1024).map_err(|_| 798)?;
        let lines = span_lines::describe(&[cli_tel, srv_tel], &mut spans, &mut text).ok_or(798)?;
        span_lines::same_lines(
            lines,
            &[
                "0<1 INTERNAL TLS handshake tls.resumed=0",
                "1 CLIENT GET http.request.method=GET server.address=api.carbyne.internal \
                 server.port=8443 url.full=https://api.carbyne.internal/hello \
                 network.protocol.version=2 http.response.status_code=200",
                "2 CLIENT GET http.request.method=GET server.address=api.carbyne.internal \
                 server.port=8443 url.full=https://api.carbyne.internal/hello \
                 network.protocol.version=2 http.response.status_code=200",
                "3 CLIENT GET http.request.method=GET server.address=api.carbyne.internal \
                 server.port=8443 url.full=https://api.carbyne.internal/hello \
                 network.protocol.version=2 http.response.status_code=200",
                "4<5 INTERNAL TLS handshake tls.resumed=0",
                "5 CLIENT GET http.request.method=GET server.address=api.carbyne.internal \
                 server.port=8443 url.full=https://api.carbyne.internal/hello \
                 network.protocol.version=2 http.response.status_code=200",
                "6<1 SERVER GET http.request.method=GET url.scheme=https \
                 network.protocol.version=2 server.address=api.carbyne.internal \
                 server.port=443 url.path=/hello http.response.status_code=200",
                "7<2 SERVER GET http.request.method=GET url.scheme=https \
                 network.protocol.version=2 server.address=api.carbyne.internal \
                 server.port=443 url.path=/hello http.response.status_code=200",
                "8<3 SERVER GET http.request.method=GET url.scheme=https \
                 network.protocol.version=2 server.address=api.carbyne.internal \
                 server.port=443 url.path=/hello http.response.status_code=200",
                "9<5 SERVER GET http.request.method=GET url.scheme=https \
                 network.protocol.version=2 server.address=api.carbyne.internal \
                 server.port=443 url.path=/hello http.response.status_code=200",
            ],
            1443,
        )?;
        Ok(sim.digest())
    }

    let d1 = run_once(0x0603_2026)?;
    let d2 = run_once(0x0603_2026)?;
    if d1 != d2 {
        return Err(799);
    }

    Ok(())
}

/// Deterministic test covering:
/// 1. HTTPS `http/1.1` ALPN + rejection of `h2c` prior-knowledge over TLS.
/// 2. `ConnPool` stale idle connection detection & automatic idempotent retry (`stale_drops == 1`).
/// 3. Plain `ws://` client/server WebSocket handshake & binary echo.
#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn test_m6_https_h1_stale_retry_and_plain_ws_dst() -> Result<(), i32> {
    use carbyne_crypto::Ed25519SigningKey;
    use carbyne_http::{
        ClientError, ConnPool, ConnPoolConfig, HttpTransport, Origin, PoolIo, WsCloseCode,
        WsLimits, WsMessageKind, WsStream,
    };

    use carbyne_time::{Clock, Instant};
    use carbyne_tls::{
        ArenaTlsExt, CertBuilderParams, ClientConfig as TlsClientConfig,
        ServerConfig as TlsServerConfig, ServerName, TlsIdentity, TlsSigningKey, TlsStream,
        TrustStore, build_cert_der,
    };

    const NOW_S: i64 = 1_750_000_000;
    struct SimClock<'a> {
        mono_ns: &'a Cell<u64>,
    }

    impl Clock for SimClock<'_> {
        fn now(&self) -> Instant {
            Instant::from_nanos(self.mono_ns.get())
        }

        fn unix_now(&self) -> UnixTimestamp {
            UnixTimestamp::from_secs(NOW_S)
        }
    }

    let mut mem = carbyne_sim::map_sim_memory(8 * 1024 * 1024).map_err(|_| 800)?;
    let mut arena = mem.arena();

    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x0603_57A1), 2, 1);
    sim_cfg.profile = carbyne_sim::SwarmProfile::healthy();
    sim_cfg.io_bufs_per_shard = 32;
    sim_cfg.net.max_sockets = 64;
    sim_cfg.net.packet_pool_cap = 128;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 813)?;

    let (h1_tls_ln, h1_tls_addr) = sim.bind_tcp_listener(0, 8443).map_err(|_| 815)?;
    let (stale_ln, stale_addr) = sim.bind_tcp_listener(0, 8081).map_err(|_| 816)?;
    let (ws_ln, ws_addr) = sim.bind_tcp_listener(0, 8082).map_err(|_| 817)?;

    let h2c_cli_sock = sim.open_tcp_socket(1).map_err(|_| 818)?;
    let ws_cli_sock = sim.open_tcp_socket(1).map_err(|_| 819)?;
    let sockets = sim.socket_factory(1);

    let telemetry = Registry::new_in(&mut arena, RegistryConfig::new("stale", 1))
        .and_then(Registry::finish)
        .map_err(|_| 822)?;
    let tel = telemetry.claim(ShardId::ZERO).ok_or(829)?;
    let tel = span_lines::trace(tel, &mut arena, 1).ok_or(829)?;

    // Mint Ed25519 Root CA -> Leaf cert for `h1.carbyne.local`.
    let mut krng = SecureRng::from_seed(Seed::from_u64(0xCAFE_1111));
    let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
    let leaf_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
    let mut root_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut root_bb = ByteBuf::from_uninit_slice(&mut root_raw);
    let rlen = build_cert_der(
        &CertBuilderParams {
            serial: 1,
            subject_cn: "carbyne-h1-ca",
            issuer_cn: "carbyne-h1-ca",
            not_before: UnixTimestamp::from_secs(NOW_S - 3600),
            not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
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
    .map_err(|_| 802)?;
    let mut leaf_raw = [MaybeUninit::<u8>::uninit(); 2048];
    let mut leaf_bb = ByteBuf::from_uninit_slice(&mut leaf_raw);
    let llen = build_cert_der(
        &CertBuilderParams {
            serial: 2,
            subject_cn: "h1.carbyne.local",
            issuer_cn: "carbyne-h1-ca",
            not_before: UnixTimestamp::from_secs(NOW_S - 3600),
            not_after: UnixTimestamp::from_secs(NOW_S + 86_400),
            is_ca: false,
            path_len: None,
            server_auth: true,
            client_auth: false,
            san_dns: &["h1.carbyne.local"],
            san_ips: &[h1_tls_addr.ip()],
        },
        &leaf_k,
        &root_k,
        &mut krng,
        &mut leaf_bb,
    )
    .map_err(|_| 805)?;
    let root_der = arena.alloc_copied(rlen, 0u8).map_err(|_| 803)?;
    root_der.copy_from_slice(&root_bb.as_bytes()[..rlen]);
    let leaf_der = arena.alloc_copied(llen, 0u8).map_err(|_| 806)?;
    leaf_der.copy_from_slice(&leaf_bb.as_bytes()[..llen]);
    let leaf_k_ref: &_ = arena.alloc_val(leaf_k).map_err(|_| 807)?;
    let srv_id: &_ = arena
        .alloc_val(TlsIdentity::new(&[leaf_der], leaf_k_ref).map_err(|_| 808)?)
        .map_err(|_| 809)?;
    let tls_srv_cfg: &_ = arena
        .alloc_val(TlsServerConfig::new(srv_id).with_alpn(&["http/1.1"]))
        .map_err(|_| 811)?;
    let mut trust_val = TrustStore::new();
    trust_val.add_der(root_der).map_err(|_| 807)?;
    let trust: &_ = arena.alloc_val(trust_val).map_err(|_| 808)?;
    let tls_cli_cfg: &_ = arena
        .alloc_val(
            TlsClientConfig::new(carbyne_tls::TrustPolicy::Custom(trust)).with_alpn(&["http/1.1"]),
        )
        .map_err(|_| 812)?;

    let ok_a: &_ = arena.alloc_val(Cell::new(false)).map_err(|_| 822)?;
    let b_err: &_ = arena.alloc_val(Cell::new(0i32)).map_err(|_| 822)?;
    let ok_c: &_ = arena.alloc_val(Cell::new(false)).map_err(|_| 822)?;
    let mono_ns: &_ = arena.alloc_val(Cell::new(0u64)).map_err(|_| 823)?;

    // Node 0: PQ HTTPS HTTP/1.1 server + stale-close server + plain `ws://` echo server.
    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
        let srv_val = HttpServer::new_with_pools_in(
            &mut arena,
            pool0,
            ServerConfig::STANDARD,
            ServerPools::for_connections(4, true),
        )
        .map_err(|_| 825)?;
        let srv: &_ = arena.alloc_val(srv_val).map_err(|_| 826)?;
        let srv_clock: &_ = arena.alloc_val(SimClock { mono_ns }).map_err(|_| 826)?;

        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            let mut srng = SecureRng::from_seed(Seed::from_u64(0x1001));
            for _ in 0..2 {
                if let Ok(conn) = ctx0.accept(&h1_tls_ln, None).await {
                    let _ = srv
                        .serve_tls_connection(
                            ctx0,
                            conn,
                            tls_srv_cfg,
                            srv_clock,
                            &mut srng,
                            &mut |req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                                if req.path == "/ping" {
                                    res.set_status(StatusCode::OK);
                                    let _ = res.write_body(b"pong-h1-tls");
                                } else {
                                    res.empty(StatusCode::NOT_FOUND);
                                }
                            },
                        )
                        .await;
                }
            }

            let _ = ctx0.close_raw(h1_tls_ln.into_raw(), None).await;
        });

        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            let resp =
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry";
            for _ in 0..2u8 {
                if let Ok(conn) = ctx0.accept(&stale_ln, None).await {
                    if let Some(buf) = pool0.acquire_one() {
                        let (_, b) = ctx0.recv_some(&conn, buf, None).await;
                        drop(b);
                    }

                    if let Some(mut tx) = pool0.acquire_one() {
                        let _ = tx.put_slice(resp);
                        let (_, b) = ctx0.send_all(&conn, tx, None).await;
                        drop(b);
                    }

                    // Let client read the 200 keep-alive response before closing the socket:
                    // on idx 0 this makes the parked idle pool slot stale; on idx 1 this lets
                    // the retried request cleanly receive the response before teardown.
                    let _ = ctx0.sleep(Duration::from_millis_saturating(5)).await;
                    let _ = ctx0
                        .shutdown(&conn, carbyne_io::ShutdownHow::Write, None)
                        .await;
                    let _ = ctx0.close_raw(conn.into_raw(), None).await;
                }
            }

            let _ = ctx0.close_raw(stale_ln.into_raw(), None).await;
        });

        let ws_srv_buf = arena.alloc_uninit::<u8>(256).map_err(|_| 827)?;
        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            let mut srng = SecureRng::from_seed(Seed::from_u64(0x1002));
            let dl = ctx0.deadline_in(Duration::from_secs_saturating(2));
            if let Ok(conn) = ctx0.accept(&ws_ln, Some(dl)).await
                && let Ok((_path, mut ws)) = srv
                    .accept_websocket(ctx0, HttpTransport::Plain(conn), None, WsLimits::STANDARD)
                    .await
            {
                let mut wb = ByteBuf::from_uninit_slice(ws_srv_buf);
                if let Ok((WsMessageKind::Binary, n)) = ws
                    .recv_message(ctx0, pool0, &mut wb, &mut srng, Some(dl))
                    .await
                {
                    let _ = ws
                        .send_binary(ctx0, pool0, &wb.as_bytes()[..n], &mut srng, Some(dl))
                        .await;
                }

                ws.close(ctx0, pool0, Some(dl)).await;
            }

            let _ = ctx0.close_raw(ws_ln.into_raw(), None).await;
        });
    }

    // Node 1: Client tasks verifying (A) HTTPS HTTP/1.1 + h2c-over-TLS rejection,
    // (B) ConnPool stale retry, and (C) plain `ws://` binary echo.
    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
        let cp_val =
            ConnPool::new_in(&mut arena, ConnPoolConfig::cleartext_http1(4)).map_err(|_| 828)?;
        cp_val.observe(tel);
        let conn_pool: &ConnPool<'_> = arena.alloc_val(cp_val).map_err(|_| 829)?;
        let cli_clock: &_ = arena.alloc_val(SimClock { mono_ns }).map_err(|_| 830)?;
        let (h2c_tls, h2c_hs, h2c_rx) = arena.carve_tls_workspace().map_err(|_| 831)?;
        let (h2c_tls2, h2c_hs2, h2c_rx2) = arena.carve_tls_workspace().map_err(|_| 831)?;
        let body_a = arena.alloc_uninit::<u8>(256).map_err(|_| 832)?;
        let body_b = arena.alloc_uninit::<u8>(256).map_err(|_| 832)?;
        let ws_cli_buf = arena.alloc_uninit::<u8>(256).map_err(|_| 833)?;
        let stale_ip = stale_addr.ip();

        // Task A: HTTPS HTTP/1.1 + h2c-over-TLS rejection.
        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x2001));
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(2));
            let mut body = ByteBuf::from_uninit_slice(body_a);

            if ctx1
                .connect(&h2c_cli_sock, h1_tls_addr, Some(dl))
                .await
                .is_err()
            {
                return;
            }

            let sni = ServerName::parse("h1.carbyne.local").unwrap();
            let Ok(mut tls) = TlsStream::connect(
                ctx1,
                pool1,
                h2c_cli_sock,
                h2c_tls,
                h2c_hs,
                h2c_rx,
                tls_cli_cfg,
                &sni,
                UnixTimestamp::from_secs(NOW_S),
                &mut crng,
                Some(dl),
            )
            .await
            else {
                return;
            };

            let req = ClientRequest::get("/ping").host("h1.carbyne.local");
            let Ok(r1) = carbyne_http::https1_request(ctx1, &mut tls, pool1, &req, &mut body).await
            else {
                return;
            };

            if r1.status != StatusCode::OK
                || r1.version != Version::Http11
                || body.as_bytes() != b"pong-h1-tls"
            {
                return;
            }

            let _ = tls.shutdown(ctx1, pool1, Some(dl)).await;
            let (tcp_done, _) = tls.into_inner();
            let _ = ctx1.close_raw(tcp_done.into_raw(), None).await;

            // Attempt `h2c` prior-knowledge preface over TLS ALPN `http/1.1` -> MUST be rejected (400)!
            let Ok(h2c_sock2) = sockets.open_tcp(carbyne_net::IpVersion::V4) else {
                return;
            };

            if ctx1
                .connect(&h2c_sock2, h1_tls_addr, Some(dl))
                .await
                .is_err()
            {
                return;
            }

            let Ok(mut tls2) = TlsStream::connect(
                ctx1,
                pool1,
                h2c_sock2,
                h2c_tls2,
                h2c_hs2,
                h2c_rx2,
                tls_cli_cfg,
                &sni,
                UnixTimestamp::from_secs(NOW_S),
                &mut crng,
                Some(dl),
            )
            .await
            else {
                return;
            };

            let _ = tls2
                .write_all(ctx1, pool1, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Some(dl))
                .await;
            let mut rx_b = [0u8; 64];
            let n = tls2
                .read_some(ctx1, pool1, &mut rx_b, Some(dl))
                .await
                .unwrap_or(0);
            let (tcp_done2, _) = tls2.into_inner();
            let _ = ctx1.close_raw(tcp_done2.into_raw(), None).await;
            if n > 0 && rx_b[..n].starts_with(b"HTTP/1.1 400") {
                ok_a.set(true);
            }
        });

        // Task B: `ConnPool` stale-connection retry on idempotent `GET`.
        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x2002));
            let mut body = ByteBuf::from_uninit_slice(body_b);
            let mut host_s = carbyne_bytes::InlineStr::<32>::new();
            let _ = core::fmt::Write::write_fmt(&mut host_s, format_args!("{stale_ip}"));
            let stale_origin = Origin::http(host_s.as_str(), 8081);
            let pool_io = PoolIo::new(ctx1, pool1, &sockets, cli_clock);
            let stale_req = ClientRequest::get("/stale").host(host_s.as_str());

            for step in 0..2u8 {
                if step == 1 {
                    let _ = ctx1.sleep(Duration::from_millis_saturating(10)).await;
                }

                mono_ns.set(ctx1.now().as_nanos());
                body.clear();
                let sr = match conn_pool
                    .send(&pool_io, &mut crng, stale_origin, &stale_req, &mut body)
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        let code = match e {
                            #[allow(clippy::cast_possible_wrap)]
                            ClientError::Io(en) => 1000 + (en.code() as i32),
                            ClientError::UnexpectedEof => 1200,
                            ClientError::PoolExhausted => 1201,
                            _ => 1299,
                        };

                        b_err.set(i32::from(step) * 10000 + code);
                        return;
                    }
                };

                if sr.status != StatusCode::OK || body.as_bytes() != b"retry" {
                    b_err.set(i32::from(step) * 10000 + 2000);
                    return;
                }
            }

            let st = conn_pool.stats();
            conn_pool.close_all_idle(ctx1, pool1).await;
            if st.stale_drops == 1 {
                b_err.set(1);
            } else {
                b_err.set(3000 + i32::try_from(st.stale_drops).unwrap_or(99));
            }
        });

        // Task C: Plain `ws://` client <-> server binary echo.
        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x2003));
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(2));
            if ctx1.connect(&ws_cli_sock, ws_addr, Some(dl)).await.is_err() {
                return;
            }

            let Ok(mut ws) = WsStream::connect_plain(
                ctx1,
                pool1,
                ws_cli_sock,
                "ws.carbyne.local",
                "/bin",
                None,
                WsLimits::STANDARD,
                &mut crng,
                Some(dl),
            )
            .await
            else {
                return;
            };

            let payload = [0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99];
            let _ = ws
                .send_binary(ctx1, pool1, &payload, &mut crng, Some(dl))
                .await;
            let mut wb = ByteBuf::from_uninit_slice(ws_cli_buf);

            let got_bin = matches!(
                ws.recv_message(ctx1, pool1, &mut wb, &mut crng, Some(dl)).await,
                Ok((WsMessageKind::Binary, 6)) if wb.as_bytes() == payload
            );

            let _ = ws
                .send_close(ctx1, pool1, WsCloseCode::Normal, "", &mut crng, Some(dl))
                .await;
            ws.close(ctx1, pool1, Some(dl)).await;
            if got_bin {
                ok_c.set(true);
            }
        });
    }

    let _ = sim.run_until(Instant::from_nanos(3_000_000_000), 400_000);
    if !ok_a.get() {
        return Err(841);
    }

    if b_err.get() != 1 {
        return Err(b_err.get());
    }

    if !ok_c.get() {
        return Err(843);
    }

    // The request that met the closed connection counts beside its retry.
    let mut page = ByteBuf::new_in(&mut arena, 32 * 1024).map_err(|_| 844)?;
    let page = scrape_page(telemetry, &mut page).ok_or(844)?;
    let count =
        |labels: &[&str]| sum_samples(page, "http_client_request_duration_seconds_count", labels);
    check(count(&["status_code=\"200\""]) == 2, 845)?;
    check(count(&["error_type=\"connection_lost\""]) == 1, 845)?;
    check(count(&[]) == 3, 845)?;
    let closed = "carbyne_http_client_pool_closed_connections_total";
    check(sum_samples(page, closed, &["\"stale\""]) == 1, 846)?;

    let mut spans = ByteBuf::new_in(&mut arena, 8 * 1024).map_err(|_| 847)?;
    let mut text = ByteBuf::new_in(&mut arena, 8 * 1024).map_err(|_| 847)?;
    let lines = span_lines::describe(&[tel], &mut spans, &mut text).ok_or(847)?;
    span_lines::same_lines(
        lines,
        &[
            "0 CLIENT GET http.request.method=GET server.address=10.0.0.1 server.port=8081 \
             url.full=http://10.0.0.1/stale network.protocol.version=1.1 \
             http.response.status_code=200",
            "1 CLIENT GET ERROR http.request.method=GET server.address=10.0.0.1 \
             server.port=8081 url.full=http://10.0.0.1/stale error.type=connection_lost",
            "2 CLIENT GET http.request.method=GET server.address=10.0.0.1 server.port=8081 \
             http.request.resend_count=1 url.full=http://10.0.0.1/stale \
             network.protocol.version=1.1 http.response.status_code=200",
        ],
        848,
    )
}

fn test_m6_audit_sans_io_regressions() -> Result<(), i32> {
    let limits = HttpLimits::STANDARD;

    // 1. ChunkedDecoder single-buffer Done reports exact `written` bytes.
    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    let step = ChunkedDecoder::new(1024)
        .decode(b"5\r\nhello\r\n0\r\n\r\n", &mut c_out)
        .map_err(|_| 900)?;

    check(
        step == ChunkStep::Done {
            consumed: 15,
            written: 5,
        } && c_out.as_bytes() == b"hello",
        901,
    )?;

    // 2. CONNECT authority-form, Host match, and absolute-form http/https scheme enforcement.
    let mut hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    check(
        parse_request_head_into(
            b"CONNECT /origin HTTP/1.1\r\nHost: a.com\r\n\r\n",
            &mut hdrs,
            &limits,
        )
        .err()
            == Some(H1Error::InvalidTarget),
        902,
    )?;

    check(
        parse_request_head_into(
            b"CONNECT a.com:443 HTTP/1.1\r\nHost: b.com:443\r\n\r\n",
            &mut hdrs,
            &limits,
        )
        .err()
            == Some(H1Error::HostTargetMismatch),
        903,
    )?;

    check(
        parse_request_head_into(
            b"GET ftp://a.com/x HTTP/1.1\r\nHost: a.com\r\n\r\n",
            &mut hdrs,
            &limits,
        )
        .err()
            == Some(H1Error::InvalidTarget),
        904,
    )?;

    // 3. Response anti-smuggling checks run even on HEAD / 204 / 304.
    check(
        parse_response_head::<DEFAULT_MAX_HEADERS>(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            Method::Head,
            &limits,
        )
        .err()
            == Some(H1Error::ConflictingFraming),
        905,
    )?;

    check(
        parse_response_head::<DEFAULT_MAX_HEADERS>(
            b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
            Method::Get,
            &limits,
        )
        .err()
            == Some(H1Error::InvalidTransferEncoding),
        906,
    )?;

    check(
        parse_response_head::<DEFAULT_MAX_HEADERS>(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
            Method::Get,
            &limits,
        )
        .err()
            == Some(H1Error::InvalidContentLength),
        907,
    )?;

    // 4. Headers::set_known deduplicates multiple existing entries.
    let mut dh = Headers::<8>::new();
    dh.append_known(WellKnownHeader::ContentType, "text/plain")
        .map_err(|_| 908)?;
    dh.append_known(WellKnownHeader::ContentType, "text/html")
        .map_err(|_| 908)?;
    dh.set_known(WellKnownHeader::ContentType, "application/json")
        .map_err(|_| 908)?;

    check(
        dh.count_known(WellKnownHeader::ContentType) == 1
            && dh
                .get_known(WellKnownHeader::ContentType)
                .and_then(HeaderValue::as_str)
                == Some("application/json"),
        909,
    )?;

    // 5. Quote-aware MediaType::param & negotiate_accept.
    let mt =
        MediaType::parse(r#"multipart/form-data; boundary="a;b"; charset=utf-8"#).ok_or(910)?;
    check(
        mt.param("boundary") == Some("a;b") && mt.param("charset") == Some("utf-8"),
        911,
    )?;

    check(
        negotiate_accept(
            r#"text/plain; q=0.2, text/plain; ext="x,y"; q=0.9, application/json; q=0.5"#,
            &["application/json", "text/plain"],
        ) == Some("text/plain"),
        912,
    )?;

    // 6. RadixRouter: `OPTIONS *`, InvalidPattern, and unnormalized dot-segment rejection.
    let mut rr = RadixRouter::<u8, 8>::new();
    check(
        rr.get("missing-slash", 1) == Err(RouteError::InvalidPattern),
        913,
    )?;

    check(
        rr.get("/users/:", 1) == Err(RouteError::InvalidPattern),
        914,
    )?;

    rr.get("/*rest", 1).map_err(|_| 915)?;
    rr.add(MethodMask::OPTIONS, "*", 2).map_err(|_| 915)?;
    let mut rp = RouteParams::new();

    check(
        rr.lookup_into(Method::Options, "*", &mut rp)
            == RouteResult::Matched {
                handler: 2,
                pattern: "*",
            }
            && rr.lookup_into(Method::Get, "*", &mut rp)
                == RouteResult::MethodNotAllowed {
                    allowed: MethodMask::OPTIONS,
                }
            && rr.lookup_into(Method::Get, "/a/../b", &mut rp) == RouteResult::NotFound
            && rr.lookup_into(Method::Get, "/a/%2e%2e/b", &mut rp) == RouteResult::NotFound,
        916,
    )?;

    test_m6_audit_h2_regressions(limits)
}

#[allow(clippy::large_stack_arrays)]
fn test_m6_audit_h2_regressions(limits: HttpLimits) -> Result<(), i32> {
    let empty_h = Headers::<DEFAULT_MAX_HEADERS>::new();

    // 1. Peer's first frame MUST be non-ACK SETTINGS (RFC 9113 §3.4), and client rejects ENABLE_PUSH=1.
    {
        let mut srv = H2Connection::new(H2Role::Server, limits);
        let mut in_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
        let mut out_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
        let mut in_b = ByteBuf::from_uninit_slice(&mut in_raw);
        let mut out_b = ByteBuf::from_uninit_slice(&mut out_raw);
        let _ = in_b.put_slice(CLIENT_PREFACE);
        H2Connection::send_ping([1; 8], false, &mut in_b).map_err(|_| 920)?;

        check(
            srv.step(in_b.as_bytes(), &mut out_b)
                .err()
                .is_some_and(|e| e.code == H2ErrorCode::ProtocolError),
            921,
        )?;

        let mut cli = H2Connection::new(H2Role::Client, limits);
        in_b.clear();
        out_b.clear();
        FrameHeader {
            length: 6,
            frame_type: FRAME_SETTINGS,
            flags: 0,
            stream_id: 0,
        }
        .encode(&mut in_b)
        .map_err(|_| 922)?;
        let _ = in_b.put_slice(&carbyne_http::h2::SETTING_ENABLE_PUSH.to_be_bytes());
        let _ = in_b.put_slice(&1u32.to_be_bytes());

        check(
            cli.step(in_b.as_bytes(), &mut out_b)
                .err()
                .is_some_and(|e| e.code == H2ErrorCode::ProtocolError),
            923,
        )?;
    }

    // 2. 16 KiB exact output buffer `send_data` writes 16,375 payload bytes instead of deadlocking at 0,
    //    >64-byte uppercase custom header is preserved intact, and closed stream rejects late HEADERS.
    let mut cli = H2Connection::new(H2Role::Client, limits);
    let mut srv = H2Connection::new(H2Role::Server, limits);
    let mut io_raw = [const { MaybeUninit::<u8>::uninit() }; 16_384];
    let mut s_raw = [const { MaybeUninit::<u8>::uninit() }; 4_096];
    let mut io_b = ByteBuf::from_uninit_slice(&mut io_raw);
    let mut s_b = ByteBuf::from_uninit_slice(&mut s_raw);

    cli.write_initial_preface(&mut io_b).map_err(|_| 924)?;
    let _ = srv.step(io_b.as_bytes(), &mut s_b).map_err(|_| 925)?;
    io_b.clear();
    srv.encode_local_settings(&mut io_b).map_err(|_| 926)?;
    let _ = cli.step(io_b.as_bytes(), &mut s_b).map_err(|_| 927)?;

    let long_upper_name =
        "X-Custom-Very-Long-Header-Name-Exceeding-Sixty-Four-Bytes-Threshold-Check";
    let mut custom_h = Headers::<DEFAULT_MAX_HEADERS>::new();
    custom_h
        .append(long_upper_name, "preserved-ok")
        .map_err(|_| 928)?;
    io_b.clear();
    let sid = cli
        .send_request_headers(
            Method::Post,
            "https",
            "example.com",
            "/upload",
            &custom_h,
            false,
            &mut io_b,
        )
        .map_err(|_| 929)?;
    s_b.clear();
    let _ = srv.step(io_b.as_bytes(), &mut s_b).map_err(|_| 930)?;

    check(
        srv.last_request_headers()
            .and_then(|r| r.get_header(long_upper_name))
            == Some("preserved-ok"),
        931,
    )?;

    // Exact 16,384-byte `io_b` with 20,000-byte payload -> `send_data` emits 16,375 bytes (16384 - 9)!
    io_b.clear();
    let payload_20k = [0x5Au8; 20_000];
    let n_first = cli
        .send_data(sid, &payload_20k, true, &mut io_b)
        .map_err(|_| 932)?;
    check(n_first == 16_375 && io_b.len() == 16_384, 933)?;
    s_b.clear();
    let _ = srv.step(io_b.as_bytes(), &mut s_b).map_err(|_| 934)?;
    io_b.clear();
    let n_rest = cli
        .send_data(sid, &payload_20k[n_first..], true, &mut io_b)
        .map_err(|_| 935)?;
    check(n_rest == 20_000 - 16_375, 936)?;
    s_b.clear();
    let _ = srv.step(io_b.as_bytes(), &mut s_b).map_err(|_| 937)?;

    // Complete stream 1 on server, then verify a late HEADERS frame from client triggers STREAM_CLOSED.
    s_b.clear();
    srv.send_response_headers(sid, StatusCode::OK, &empty_h, None, Some(0), true, &mut s_b)
        .map_err(|_| 938)?;
    io_b.clear();
    FrameHeader {
        length: 1,
        frame_type: FRAME_HEADERS,
        flags: FLAG_END_HEADERS | FLAG_END_STREAM,
        stream_id: sid,
    }
    .encode(&mut io_b)
    .map_err(|_| 939)?;
    io_b.put_u8(0x82).map_err(|_| 939)?;
    s_b.clear();

    check(
        srv.step(io_b.as_bytes(), &mut s_b)
            .err()
            .is_some_and(|e| e.code == H2ErrorCode::StreamClosed),
        940,
    )?;

    // 3. Outbound validation: invalid scheme/path rejected; HEAD response with Content-Length: 500 + 0 DATA succeeds.
    io_b.clear();
    check(
        cli.send_request_headers(
            Method::Get,
            "bad scheme",
            "a.com",
            "/",
            &empty_h,
            true,
            &mut io_b,
        )
        .is_err(),
        941,
    )?;

    check(
        cli.send_request_headers(
            Method::Get,
            "https",
            "a.com",
            "*",
            &empty_h,
            true,
            &mut io_b,
        )
        .is_err(),
        942,
    )?;

    let mut cli2 = H2Connection::new(H2Role::Client, limits);
    cli2.mark_preface_verified();
    let mut srv2 = H2Connection::new(H2Role::Server, limits);
    srv2.mark_preface_verified();
    io_b.clear();
    let head_sid = cli2
        .send_request_headers(
            Method::Head,
            "https",
            "a.com",
            "/file",
            &empty_h,
            true,
            &mut io_b,
        )
        .map_err(|_| 943)?;
    s_b.clear();
    let _ = srv2.step(io_b.as_bytes(), &mut s_b).map_err(|_| 944)?;
    s_b.clear();
    srv2.send_response_headers(
        head_sid,
        StatusCode::OK,
        &empty_h,
        None,
        Some(500),
        true,
        &mut s_b,
    )
    .map_err(|_| 945)?;
    io_b.clear();
    let (_, head_ev) = cli2.step(s_b.as_bytes(), &mut io_b).map_err(|_| 946)?;

    check(
        matches!(
            head_ev,
            Some(H2Event::ResponseHeaders {
                status: StatusCode::OK,
                end_stream: true,
                ..
            })
        ),
        947,
    )?;

    Ok(())
}

#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn test_m6_audit_async_ws_h2_and_server_dst(args: &ProcessArgs) -> Result<(), i32> {
    use carbyne_http::{
        ArenaHttpExt, ConnPoolConfig, Origin, PoolIo, WsCloseCode, WsError, WsLimits,
        WsMessageKind, WsStream,
    };

    #[derive(Clone, Copy)]
    struct SimClk<'a> {
        ns: &'a Cell<u64>,
    }

    impl carbyne_time::Clock for SimClk<'_> {
        fn now(&self) -> carbyne_time::Instant {
            carbyne_time::Instant::from_nanos(self.ns.get())
        }

        fn unix_now(&self) -> UnixTimestamp {
            UnixTimestamp::from_secs(1_765_000_000)
        }
    }

    let mut map = MemoryMap::new(24 * 1024 * 1024, args).map_err(|_| 950)?;
    let mut arena = map.arena();

    // Small 4 KiB IoPool buffers to prove 32 KiB single WebSocket frames stream across chunks!
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x4854_5450_9999), 2, 1);
    sim_cfg.io_bufs_per_shard = 64;
    sim_cfg.io_buf_size = 4_096;
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    sim_cfg.net.max_sockets = 64;
    sim_cfg.net.packet_pool_cap = 256;
    sim_cfg.profile.tcp_split_ppm = 700_000;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 951)?;

    let (http_ln, http_addr) = sim.bind_tcp_listener(0, 8080).map_err(|_| 952)?;
    let (ws_ln, ws_addr) = sim.bind_tcp_listener(0, 8081).map_err(|_| 953)?;

    let done_bits: &_ = arena.alloc_val(Cell::new(0u32)).map_err(|_| 954)?;
    let mono_ns: &_ = arena.alloc_val(Cell::new(0u64)).map_err(|_| 954)?;
    let clk: &_ = arena.alloc_val(SimClk { ns: mono_ns }).map_err(|_| 955)?;
    let sockets = sim.socket_factory(1);
    let h2_big_sock = sim.open_tcp_socket(1).map_err(|_| 957)?;
    let ws_cli_sock = sim.open_tcp_socket(1).map_err(|_| 957)?;

    // Node 0: HTTP/1.1 + h2c server (with 128 KiB IoPool-independent H2 upload test? Note: buffered PendingH2Req
    // uses a single IoBuf so test 3 KiB upload on 4 KiB IoBuf + 32 KiB multi-frame response? Wait: response scratch is 96 KiB!)
    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
        let mut srv_cfg = ServerConfig::STANDARD;
        srv_cfg.max_response_body_bytes = 96 * 1024;
        let srv = arena
            .carve_http_server(pool0, srv_cfg, 4)
            .map_err(|_| 958)?;
        let mut r = RadixRouter::<u8, 8>::new();
        r.get("/hello", 1).map_err(|_| 959)?;
        r.get("/files/*rest", 2).map_err(|_| 959)?;
        r.post("/echo", 3).map_err(|_| 959)?;
        let router: &_ = arena.alloc_val(r).map_err(|_| 959)?;
        let ws_srv_backing = arena.alloc_uninit::<u8>(40 * 1024).map_err(|_| 960)?;

        let handler: &_ = arena
            .alloc_val(|req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                router.dispatch(req, res, |id, _params, req, res| match id {
                    1 => {
                        let host = req.host().unwrap_or("none");
                        let sc = req.scheme.unwrap_or("none");
                        let _ = res.write_body(sc.as_bytes());
                        let _ = res.write_body(b":");
                        let _ = res.write_body(host.as_bytes());
                    }
                    2 => res.text(StatusCode::OK, "wildcard"),
                    3 => {
                        res.set_status(StatusCode::OK);
                        let _ = res.write_body(req.body);
                    }
                    _ => res.empty(StatusCode::NOT_FOUND),
                });
            })
            .map_err(|_| 959)?;

        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            srv.serve_listener(ctx0, &http_ln, clk, None, Some(3), handler)
                .await;
            let _ = ctx0.close_raw(http_ln.into_raw(), None).await;
        });

        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            let mut srng = SecureRng::from_seed(Seed::from_u64(0x9001));
            let dl = ctx0.deadline_in(Duration::from_secs_saturating(3));
            if let Ok(c) = ctx0.accept(&ws_ln, Some(dl)).await
                && let Ok((_, mut ws)) = srv
                    .accept_websocket(
                        ctx0,
                        carbyne_http::HttpTransport::Plain(c),
                        None,
                        WsLimits::STANDARD,
                    )
                    .await
            {
                let mut wb = ByteBuf::from_uninit_slice(ws_srv_backing);
                if let Ok((WsMessageKind::Binary, n)) = ws
                    .recv_message(ctx0, pool0, &mut wb, &mut srng, Some(dl))
                    .await
                {
                    let _ = ws
                        .send_pong(ctx0, pool0, b"pong-42", &mut srng, Some(dl))
                        .await;
                    let _ = ws
                        .send_binary(ctx0, pool0, &wb.as_bytes()[..n], &mut srng, Some(dl))
                        .await;
                    let _ = ws
                        .send_close(ctx0, pool0, WsCloseCode::Normal, "bye", &mut srng, Some(dl))
                        .await;
                }

                ws.close(ctx0, pool0, Some(dl)).await;
            }

            let _ = ctx0.close_raw(ws_ln.into_raw(), None).await;
        });
    }

    // Node 1: Clients testing dot-segment normalization, default Host + case-insensitive ConnPool,
    // and 32 KiB single-frame WebSocket send/recv over 4 KiB IoPool + Pong payload + post-Close rejection!
    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
        let before_cp = arena.remaining();
        let cp: &_ = arena
            .carve_conn_pool(ConnPoolConfig::cleartext_http1(4))
            .map_err(|_| 961)?;
        // Cleartext HTTP/1.1 pool skips TLS/H2 carving and uses < 4 KiB.
        check(before_cp.saturating_sub(arena.remaining()) < 4096, 960)?;
        let h2_conn = arena
            .carve_h2_conn(H2Role::Client, HttpLimits::STANDARD)
            .map_err(|_| 962)?;
        let b_pool = arena.alloc_uninit::<u8>(256).map_err(|_| 963)?;
        let b_pool2 = arena.alloc_uninit::<u8>(256).map_err(|_| 963)?;
        let b_h2 = arena.alloc_uninit::<u8>(4096).map_err(|_| 963)?;
        let ws_cli_backing = arena.alloc_uninit::<u8>(40 * 1024).map_err(|_| 964)?;
        #[allow(clippy::cast_possible_truncation)]
        let ws_big_payload: &[u8] = arena
            .alloc_with(32 * 1024, |i| (i & 0xFF) as u8)
            .map_err(|_| 964)?;
        let http_ip = http_addr.ip();

        // Concurrent `ConnPool::send(&self, ...)` from two tasks sharing `&ConnPool` on one shard.
        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x9002));
            let mut out = ByteBuf::from_uninit_slice(b_pool);
            let mut ip_str = carbyne_bytes::InlineStr::<48>::new();
            let _ = core::fmt::Write::write_fmt(&mut ip_str, format_args!("{http_ip}"));
            let mut exp_body = carbyne_bytes::InlineStr::<64>::new();
            let _ = core::fmt::Write::write_fmt(&mut exp_body, format_args!("http:{http_ip}:8080"));
            let pool_io = PoolIo::new(ctx1, pool1, &sockets, clk);
            let origin = Origin::http(ip_str.as_str(), 8080);
            let r1 = cp
                .send(
                    &pool_io,
                    &mut crng,
                    origin,
                    &ClientRequest::get("/files/%2e%2e/hello"),
                    &mut out,
                )
                .await;
            let ok1 = r1.is_ok_and(|r| r.status == StatusCode::OK)
                && out.as_bytes() == exp_body.as_bytes();
            out.clear();
            let r2 = cp
                .send(
                    &pool_io,
                    &mut crng,
                    origin,
                    &ClientRequest::get("/files/../hello"),
                    &mut out,
                )
                .await;
            let ok2 = r2.is_ok_and(|r| r.status == StatusCode::OK)
                && out.as_bytes() == exp_body.as_bytes()
                && cp.stats().hits >= 1;
            if ok1 && ok2 {
                done_bits.set(done_bits.get() | 1);
            }
        });

        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x9003));
            let mut out = ByteBuf::from_uninit_slice(b_pool2);
            let mut ip_str = carbyne_bytes::InlineStr::<48>::new();
            let _ = core::fmt::Write::write_fmt(&mut ip_str, format_args!("{http_ip}"));
            let mut exp_body = carbyne_bytes::InlineStr::<64>::new();
            let _ = core::fmt::Write::write_fmt(&mut exp_body, format_args!("http:{http_ip}:8080"));
            let pool_io = PoolIo::new(ctx1, pool1, &sockets, clk);
            let origin = Origin::http(ip_str.as_str(), 8080);
            let r = cp
                .send(
                    &pool_io,
                    &mut crng,
                    origin,
                    &ClientRequest::get("/files/%2e%2e/hello"),
                    &mut out,
                )
                .await;

            if r.is_ok_and(|resp| resp.status == StatusCode::OK)
                && out.as_bytes() == exp_body.as_bytes()
            {
                done_bits.set(done_bits.get() | 8);
            }
        });

        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(3));
            if ctx1
                .connect(&h2_big_sock, http_addr, Some(dl))
                .await
                .is_ok()
            {
                let mut out = ByteBuf::from_uninit_slice(b_h2);
                let req = ClientRequest::get("/files/../hello")
                    .scheme("http")
                    .host("svc.local:8080");
                if let Ok(resp) =
                    http2_request(ctx1, &h2_big_sock, pool1, h2_conn, &req, &mut out).await
                    && resp.status == StatusCode::OK
                    && out.as_bytes() == b"http:svc.local:8080"
                {
                    done_bits.set(done_bits.get() | 2);
                }
            }

            let _ = ctx1.close_raw(h2_big_sock.into_raw(), None).await;
        });

        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x9003));
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(3));
            if ctx1.connect(&ws_cli_sock, ws_addr, Some(dl)).await.is_ok()
                && let Ok(mut ws) = WsStream::connect_plain(
                    ctx1,
                    pool1,
                    ws_cli_sock,
                    "10.0.0.1:8081",
                    "/ws",
                    None,
                    WsLimits::STANDARD,
                    &mut crng,
                    Some(dl),
                )
                .await
            {
                let mut wb = ByteBuf::from_uninit_slice(ws_cli_backing);
                let sent_ok = ws
                    .send_binary(ctx1, pool1, ws_big_payload, &mut crng, Some(dl))
                    .await
                    .is_ok();
                let pong_ok = matches!(
                    ws.recv_message(ctx1, pool1, &mut wb, &mut crng, Some(dl))
                        .await,
                    Ok((WsMessageKind::Pong, 7))
                ) && wb.as_bytes() == b"pong-42";

                wb.clear();
                let bin_ok = matches!(
                    ws.recv_message(ctx1, pool1, &mut wb, &mut crng, Some(dl)).await,
                    Ok((WsMessageKind::Binary, n)) if n == 32 * 1024
                ) && wb.as_bytes() == ws_big_payload;

                wb.clear();
                let close_ok = matches!(
                    ws.recv_message(ctx1, pool1, &mut wb, &mut crng, Some(dl))
                        .await,
                    Ok((WsMessageKind::Close(Some(1000)), 0))
                );

                let after_close_rejected = matches!(
                    ws.recv_message(ctx1, pool1, &mut wb, &mut crng, Some(dl))
                        .await,
                    Err(WsError::Closed(_))
                ) && matches!(
                    ws.send_text(ctx1, pool1, "late", &mut crng, Some(dl)).await,
                    Err(WsError::Closed(_))
                );

                ws.close(ctx1, pool1, Some(dl)).await;
                if sent_ok && pong_ok && bin_ok && close_ok && after_close_rejected {
                    done_bits.set(done_bits.get() | 4);
                }
            }
        });
    }

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(5_000_000_000), 300_000);
    check(done_bits.get() == 0b1111, 965)?;
    Ok(())
}

/// Deterministic `SimEngine` test verifying multi-vhost SNI routing, dual `ML-DSA-65` + `ECDSA-P256`
/// server configuration, and RFC 9110 §15.5.20 / RFC 9113 §9.1.1 `421 Misdirected Request`
/// HTTP/2 & HTTP/1.1 connection-coalescing guard (while preserving sibling/subsequent streams).
#[cfg(not(miri))]
#[allow(clippy::too_many_lines)]
fn test_tls_sni_vhosts_and_421_misdirected_dst() -> Result<(), i32> {
    use carbyne_crypto::{EcdsaP256SigningKey, Ed25519SigningKey, MlDsa65SigningKey};
    use carbyne_time::{Clock, Instant};
    use carbyne_tls::{
        ArenaTlsExt, CertBuilderParams, ClientConfig as TlsClientConfig,
        ServerConfig as TlsServerConfig, ServerName, SignatureScheme, SniHostEntry, TlsIdentity,
        TlsSigningKey, TlsStream, TrustStore, build_cert_der,
    };

    const NOW_S: i64 = 1_750_000_000;
    struct SimClock;
    impl Clock for SimClock {
        fn now(&self) -> Instant {
            Instant::from_nanos(0)
        }

        fn unix_now(&self) -> UnixTimestamp {
            UnixTimestamp::from_secs(NOW_S)
        }
    }

    let mut mem = carbyne_sim::map_sim_memory(12 * 1024 * 1024).map_err(|_| 970)?;
    let mut arena = mem.arena();

    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x0421_5A11), 2, 1);
    sim_cfg.profile = carbyne_sim::SwarmProfile::healthy();
    // Too few buffers for three TLS connections at once: requests wait for them.
    sim_cfg.io_bufs_per_shard = 10;
    sim_cfg.net.max_sockets = 32;
    sim_cfg.net.packet_pool_cap = 128;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 971)?;

    let (https_ln, https_addr) = sim.bind_tcp_listener(0, 8443).map_err(|_| 972)?;
    let cli_sock_h2 = sim.open_tcp_socket(1).map_err(|_| 973)?;
    let cli_sock_h1 = sim.open_tcp_socket(1).map_err(|_| 973)?;
    let cli_sock_ec = sim.open_tcp_socket(1).map_err(|_| 973)?;

    let mut krng = SecureRng::from_seed(Seed::from_u64(0x4210_9999));
    let root_k = TlsSigningKey::Ed25519(Ed25519SigningKey::generate(&mut krng));
    let mut pq_seed = [0u8; 32];
    krng.fill_bytes(&mut pq_seed);
    let foo_pq_k: &_ = arena
        .alloc_val(TlsSigningKey::MlDsa65(
            MlDsa65SigningKey::from_seed(&pq_seed).0,
        ))
        .map_err(|_| 974)?;
    let foo_ec_k: &_ = arena
        .alloc_val(TlsSigningKey::EcdsaP256(EcdsaP256SigningKey::generate(
            &mut krng,
        )))
        .map_err(|_| 974)?;
    let bar_ed_k: &_ = arena
        .alloc_val(TlsSigningKey::Ed25519(Ed25519SigningKey::generate(
            &mut krng,
        )))
        .map_err(|_| 974)?;

    let nb = UnixTimestamp::from_secs(NOW_S - 3600);
    let na = UnixTimestamp::from_secs(NOW_S + 86_400);
    let mut der_raw = [MaybeUninit::<u8>::uninit(); 12_288];

    let root_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 1,
                subject_cn: "carbyne-421-ca",
                issuer_cn: "carbyne-421-ca",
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
            &mut bb,
        )
        .map_err(|_| 975)?;
        let s = arena.alloc_copied(n, 0u8).map_err(|_| 975)?;
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let foo_pq_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 2,
                subject_cn: "foo.example.test",
                issuer_cn: "carbyne-421-ca",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["foo.example.test"],
                san_ips: &[],
            },
            foo_pq_k,
            &root_k,
            &mut krng,
            &mut bb,
        )
        .map_err(|_| 976)?;
        let s = arena.alloc_copied(n, 0u8).map_err(|_| 976)?;
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let foo_ec_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 3,
                subject_cn: "foo.example.test",
                issuer_cn: "carbyne-421-ca",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["foo.example.test"],
                san_ips: &[],
            },
            foo_ec_k,
            &root_k,
            &mut krng,
            &mut bb,
        )
        .map_err(|_| 976)?;
        let s = arena.alloc_copied(n, 0u8).map_err(|_| 976)?;
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let bar_ed_der: &[u8] = {
        let mut bb = ByteBuf::from_uninit_slice(&mut der_raw);
        let n = build_cert_der(
            &CertBuilderParams {
                serial: 4,
                subject_cn: "*.bar.example.test",
                issuer_cn: "carbyne-421-ca",
                not_before: nb,
                not_after: na,
                is_ca: false,
                path_len: None,
                server_auth: true,
                client_auth: false,
                san_dns: &["*.bar.example.test"],
                san_ips: &[],
            },
            bar_ed_k,
            &root_k,
            &mut krng,
            &mut bb,
        )
        .map_err(|_| 976)?;
        let s = arena.alloc_copied(n, 0u8).map_err(|_| 976)?;
        s.copy_from_slice(&bb.as_bytes()[..n]);
        s
    };

    let foo_pq_id: &_ = arena
        .alloc_val(TlsIdentity::new(&[foo_pq_der], foo_pq_k).map_err(|_| 977)?)
        .map_err(|_| 977)?;
    let foo_ec_id: &_ = arena
        .alloc_val(TlsIdentity::new(&[foo_ec_der], foo_ec_k).map_err(|_| 977)?)
        .map_err(|_| 977)?;
    let bar_ed_id: &_ = arena
        .alloc_val(TlsIdentity::new(&[bar_ed_der], bar_ed_k).map_err(|_| 977)?)
        .map_err(|_| 977)?;

    let foo_ids_s = arena.alloc_copied(2, foo_pq_id).map_err(|_| 978)?;
    foo_ids_s[0] = foo_pq_id;
    foo_ids_s[1] = foo_ec_id;
    let bar_ids_s = arena.alloc_copied(1, bar_ed_id).map_err(|_| 978)?;
    let vhosts_s = arena
        .alloc_copied(2, SniHostEntry::exact("foo.example.test", foo_ids_s))
        .map_err(|_| 978)?;
    vhosts_s[1] = SniHostEntry::wildcard("*.bar.example.test", bar_ids_s);

    let tls_srv_cfg: &_ = arena
        .alloc_val(
            TlsServerConfig::new(foo_pq_id)
                .with_sni_hosts(vhosts_s, true)
                .with_alpn(&["h2", "http/1.1"]),
        )
        .map_err(|_| 979)?;

    let mut trust_val = TrustStore::new();
    trust_val.add_der(root_der).map_err(|_| 980)?;
    let trust: &_ = arena.alloc_val(trust_val).map_err(|_| 980)?;
    let tls_cli_h2_pq: &_ = arena
        .alloc_val(TlsClientConfig::new(carbyne_tls::TrustPolicy::Custom(trust)).with_alpn(&["h2"]))
        .map_err(|_| 981)?;
    let tls_cli_h2_ec: &_ = arena
        .alloc_val(
            TlsClientConfig::new(carbyne_tls::TrustPolicy::Custom(trust))
                .with_alpn(&["h2"])
                .with_sig_algs(&[SignatureScheme::EcdsaSecp256r1Sha256]),
        )
        .map_err(|_| 981)?;
    let tls_cli_h1: &_ = arena
        .alloc_val(
            TlsClientConfig::new(carbyne_tls::TrustPolicy::Custom(trust)).with_alpn(&["http/1.1"]),
        )
        .map_err(|_| 981)?;

    let done_bits: &_ = arena.alloc_val(Cell::new(0u8)).map_err(|_| 982)?;
    let mut reg_cfg = RegistryConfig::new("vhosts", 2);
    reg_cfg.max_series = 16;
    let telemetry = Registry::new_in(&mut arena, reg_cfg)
        .and_then(Registry::finish)
        .map_err(|_| 983)?;
    let cli_tel = telemetry.claim(ShardId::new(1)).ok_or(985)?;
    let cli_tel = span_lines::trace(cli_tel, &mut arena, 1).ok_or(985)?;

    if let Some((ctx0, pool0)) = sim.shard_handles(0, ShardId::ZERO) {
        let srv_val = HttpServer::new_with_pools_in(
            &mut arena,
            pool0,
            ServerConfig::STANDARD,
            // One handshake slot for three clients that connect together: they queue for it.
            ServerPools {
                tls_handshakes: 1,
                ..ServerPools::for_connections(4, true)
            },
        )
        .map_err(|_| 983)?;
        let srv: &_ = arena.alloc_val(srv_val).map_err(|_| 983)?;
        let srv_clock: &_ = arena.alloc_val(SimClock).map_err(|_| 983)?;
        srv.observe(telemetry.claim(ShardId::ZERO).ok_or(983)?);

        // Connections are served concurrently, so the three handshakes overlap.
        let mut srng = SecureRng::from_seed(Seed::from_u64(0x4211));
        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            srv.serve_tls_listener(
                ctx0,
                &https_ln,
                tls_srv_cfg,
                srv_clock,
                &mut srng,
                None,
                Some(3),
                &|req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                    res.set_status(StatusCode::OK);
                    let _ = res.write_body(req.authority.unwrap_or("").as_bytes());
                },
            )
            .await;
            let _ = ctx0.close_raw(https_ln.into_raw(), None).await;
        });
    }

    if let Some((ctx1, pool1)) = sim.shard_handles(1, ShardId::ZERO) {
        let (tls1, hs1, rx1) = arena.carve_tls_workspace().map_err(|_| 984)?;
        let (tls2, hs2, rx2) = arena.carve_tls_workspace().map_err(|_| 984)?;
        let (tls3, hs3, rx3) = arena.carve_tls_workspace().map_err(|_| 984)?;
        let h2c: &mut H2Connection = arena
            .alloc_val(H2Connection::new(H2Role::Client, HttpLimits::STANDARD))
            .map_err(|_| 985)?;
        let tx_raw = arena.alloc_uninit::<u8>(1024).map_err(|_| 985)?;
        let body_buf = arena.alloc_uninit::<u8>(256).map_err(|_| 985)?;
        let batch_buf = arena.alloc_uninit::<u8>(128).map_err(|_| 985)?;

        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x4212));
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(3));

            // 1) PQ HTTP/2 client connects to `SNI = foo.example.test` (negotiates `ML-DSA-65`),
            //    verifies `:authority: other.example.test` and `:authority: api.bar.example.test`
            //    receive `421 Misdirected Request`, and subsequent stream on the SAME HTTP/2
            //    connection for `foo.example.test` succeeds with `200 OK`!
            if ctx1
                .connect(&cli_sock_h2, https_addr, Some(dl))
                .await
                .is_err()
            {
                return;
            }

            let foo_sn = ServerName::parse("foo.example.test").unwrap();
            let Ok(mut tls_h2) = TlsStream::connect(
                ctx1,
                pool1,
                cli_sock_h2,
                tls1,
                hs1,
                rx1,
                tls_cli_h2_pq,
                &foo_sn,
                UnixTimestamp::from_secs(NOW_S),
                &mut crng,
                Some(dl),
            )
            .await
            else {
                return;
            };

            if tls_h2.handshake_info().and_then(|i| i.peer_sig_scheme)
                != Some(SignatureScheme::MlDsa65)
            {
                return;
            }

            let Some(rb) = pool1.acquire_one() else {
                return;
            };

            let mut stream_in = carbyne_io::StreamBuf::new(rb);
            // Send H2 client preface + SETTINGS, then 4 sequential requests on streams 1, 3, 5, 7!
            for (expected_status, auth) in [
                (StatusCode::OK, "foo.example.test"),
                (StatusCode::MISDIRECTED_REQUEST, "other.example.test"),
                (StatusCode::MISDIRECTED_REQUEST, "api.bar.example.test"),
                (StatusCode::OK, "foo.example.test"),
            ] {
                let sid = {
                    let mut tx_bb = ByteBuf::from_uninit_slice(tx_raw);
                    let _ = h2c.write_initial_preface(&mut tx_bb);
                    let empty_h = Headers::<4>::new();

                    let Ok(sid) = h2c.send_request_headers(
                        Method::Get,
                        "https",
                        auth,
                        "/who",
                        &empty_h,
                        true,
                        &mut tx_bb,
                    ) else {
                        return;
                    };

                    if tls_h2
                        .write_all(ctx1, pool1, tx_bb.as_bytes(), Some(dl))
                        .await
                        .is_err()
                    {
                        return;
                    }

                    sid
                };

                let mut got_status: Option<StatusCode> = None;
                let mut stream_done = false;
                while !stream_done {
                    let mut out_bb = ByteBuf::from_uninit_slice(tx_raw);
                    while let Ok((cons, ev_opt)) = h2c.step(stream_in.readable(), &mut out_bb) {
                        if cons > 0 {
                            stream_in.consume(cons);
                        }

                        match ev_opt {
                            Some(H2Event::ResponseHeaders {
                                stream_id,
                                status,
                                end_stream,
                            }) if stream_id == sid => {
                                got_status = Some(status);
                                if end_stream {
                                    stream_done = true;
                                }
                            }
                            Some(H2Event::Data {
                                stream_id,
                                end_stream: true,
                                ..
                            }) if stream_id == sid => {
                                stream_done = true;
                            }
                            None if cons == 0 => break,
                            _ => {}
                        }
                    }

                    if !out_bb.is_empty()
                        && tls_h2
                            .write_all(ctx1, pool1, out_bb.as_bytes(), Some(dl))
                            .await
                            .is_err()
                    {
                        return;
                    }

                    if !stream_done
                        && tls_h2
                            .read_into_stream(ctx1, pool1, &mut stream_in, Some(dl))
                            .await
                            .is_err()
                    {
                        return;
                    }
                }

                if got_status != Some(expected_status) {
                    return;
                }
            }

            drop(stream_in);

            // The same connection takes a batch.
            let batch = [
                ClientRequest::get("/who")
                    .host("foo.example.test")
                    .observe(&cli_tel),
                ClientRequest::get("/who").host("other.example.test"),
            ];
            let mut statuses = [StatusCode::OK; 2];
            let (a, b) = batch_buf.split_at_mut(64);
            let mut bodies = [ByteBuf::from_uninit_slice(a), ByteBuf::from_uninit_slice(b)];
            let sent = carbyne_http::https2_request_batch(
                ctx1,
                &mut tls_h2,
                pool1,
                h2c,
                false,
                &batch,
                &mut statuses,
                &mut bodies,
            )
            .await;
            if sent != Ok(2)
                || statuses != [StatusCode::OK, StatusCode::MISDIRECTED_REQUEST]
                || bodies[0].as_bytes() != b"foo.example.test"
            {
                return;
            }

            let _ = tls_h2.shutdown(ctx1, pool1, Some(dl)).await;
            let (tcp_h2, _) = tls_h2.into_inner();
            let _ = ctx1.close_raw(tcp_h2.into_raw(), None).await;
            done_bits.set(done_bits.get() | 1);
        });

        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x4213));
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(3));
            let foo_sn = ServerName::parse("foo.example.test").unwrap();

            // 2) Classical-only (`ECDSA-P256`) client connects to the EXACT SAME listener for
            //    `foo.example.test` and negotiates `ECDSA-P256`!
            if ctx1
                .connect(&cli_sock_ec, https_addr, Some(dl))
                .await
                .is_err()
            {
                return;
            }

            let Ok(mut tls_ec) = TlsStream::connect(
                ctx1,
                pool1,
                cli_sock_ec,
                tls2,
                hs2,
                rx2,
                tls_cli_h2_ec,
                &foo_sn,
                UnixTimestamp::from_secs(NOW_S),
                &mut crng,
                Some(dl),
            )
            .await
            else {
                return;
            };

            let ok = tls_ec.handshake_info().and_then(|i| i.peer_sig_scheme)
                == Some(SignatureScheme::EcdsaSecp256r1Sha256);
            let _ = tls_ec.shutdown(ctx1, pool1, Some(dl)).await;
            let (tcp_ec, _) = tls_ec.into_inner();
            let _ = ctx1.close_raw(tcp_ec.into_raw(), None).await;
            if ok {
                done_bits.set(done_bits.get() | 2);
            }
        });

        let _ = sim.spawn_on(1, ShardId::ZERO, async move {
            let mut crng = SecureRng::from_seed(Seed::from_u64(0x4214));
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(3));
            let mut body = ByteBuf::from_uninit_slice(body_buf);

            // 3) HTTP/1.1 keep-alive connection to `api.bar.example.test` (`*.bar.example.test`
            //    under `strict_sni = true`): `Host: other.bar.example.test` returns `421`,
            //    and next request on the SAME connection for `Host: api.bar.example.test` returns `200`!
            if ctx1
                .connect(&cli_sock_h1, https_addr, Some(dl))
                .await
                .is_err()
            {
                return;
            }

            let bar_sn = ServerName::parse("api.bar.example.test").unwrap();
            let Ok(mut tls_h1) = TlsStream::connect(
                ctx1,
                pool1,
                cli_sock_h1,
                tls3,
                hs3,
                rx3,
                tls_cli_h1,
                &bar_sn,
                UnixTimestamp::from_secs(NOW_S),
                &mut crng,
                Some(dl),
            )
            .await
            else {
                return;
            };

            let mut both_ok = true;
            for (idx, host_str, want_status) in [
                (
                    0u8,
                    "other.bar.example.test",
                    StatusCode::MISDIRECTED_REQUEST,
                ),
                (1u8, "api.bar.example.test", StatusCode::OK),
            ] {
                body.clear();
                let req = ClientRequest::get("/who").host(host_str);
                let Ok(resp) =
                    carbyne_http::https1_request(ctx1, &mut tls_h1, pool1, &req, &mut body).await
                else {
                    both_ok = false;
                    break;
                };

                if resp.status != want_status
                    || (idx == 1 && body.as_bytes() != b"api.bar.example.test")
                {
                    both_ok = false;
                    break;
                }
            }

            let _ = tls_h1.shutdown(ctx1, pool1, Some(dl)).await;
            let (tcp_h1, _) = tls_h1.into_inner();
            let _ = ctx1.close_raw(tcp_h1.into_raw(), None).await;
            if both_ok {
                done_bits.set(done_bits.get() | 4);
            }
        });
    }

    let _ = sim.run_until(Instant::from_nanos(3_000_000_000), 400_000);
    check(done_bits.get() == 0b111, 990)?;

    let mut page = ByteBuf::new_in(&mut arena, 64 * 1024).map_err(|_| 991)?;
    let _ = telemetry.scrape(TextFormat::Prometheus).fill(&mut page);
    let page = core::str::from_utf8(page.as_bytes()).map_err(|_| 991)?;
    let count =
        |labels: &[&str]| sum_samples(page, "http_server_request_duration_seconds_count", labels);
    for (version, status, want) in [
        ("2", 200, 3),
        ("2", 421, 3),
        ("1.1", 200, 1),
        ("1.1", 421, 1),
    ] {
        let mut labels = carbyne_bytes::InlineStr::<96>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut labels,
            format_args!(
                "https\",network_protocol_version=\"{version}\",http_response_status_code=\"{status}\"",
            ),
        );
        check(count(&[labels.as_str()]) == want, 992)?;
    }

    check(count(&[]) == 8, 993)?;

    let sent =
        |labels: &[&str]| sum_samples(page, "http_client_request_duration_seconds_count", labels);
    let host = "server_address=\"foo.example.test\",server_port=\"443\"";
    check(sent(&[host, "status_code=\"200\",otel"]) == 1, 994)?;
    check(sent(&[host, "error_type=\"421\""]) == 1, 994)?;
    check(sent(&[]) == 2, 994)?;

    let mut spans = ByteBuf::new_in(&mut arena, 8 * 1024).map_err(|_| 995)?;
    let mut text = ByteBuf::new_in(&mut arena, 8 * 1024).map_err(|_| 995)?;
    let lines = span_lines::describe(&[cli_tel], &mut spans, &mut text).ok_or(995)?;
    span_lines::same_lines(
        lines,
        &[
            "0 CLIENT GET http.request.method=GET server.address=foo.example.test \
             server.port=443 url.full=https://foo.example.test/who \
             network.protocol.version=2 http.response.status_code=200",
            "1 CLIENT GET ERROR http.request.method=GET server.address=foo.example.test \
             server.port=443 url.full=https://other.example.test/who \
             network.protocol.version=2 http.response.status_code=421 error.type=421",
        ],
        996,
    )
}

/// A metrics port and a route of an ordinary server both answer a scrape with the whole page.
#[cfg(not(miri))]
fn test_scrape_dst(args: &ProcessArgs) -> Result<(), i32> {
    const OPENMETRICS: &str = "application/openmetrics-text;version=1.0.0;q=0.5,text/plain;q=0.2";
    const TEXT: &str = "application/openmetrics-text;q=0.2,text/plain;q=0.5";
    const PAGE: usize = 64 * 1024;
    const SOCKETS: usize = 12;

    let mut map = MemoryMap::new(16 * 1024 * 1024, args).map_err(|_| 1370)?;
    let mut arena = map.arena();
    let mut own = arena
        .split(2 * 1024 * 1024, carbyne_alloc::Align::PAGE_4K)
        .map_err(|_| 1370)?;
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x5343_5250), 2, 1);
    sim_cfg.io_bufs_per_shard = 32;
    sim_cfg.io_buf_size = 4_096;
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    sim_cfg.profile.tcp_split_ppm = 500_000;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1371)?;
    let (metrics_ln, metrics_addr) = sim.bind_tcp_listener(0, 9464).map_err(|_| 1372)?;
    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1373)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1373)?;

    // Enough series for a page of several buffers.
    let mut cfg = RegistryConfig::new("scraped", 1);
    cfg.max_series = 256;
    let mut reg = Registry::new_in(&mut own, cfg).map_err(|_| 1374)?;
    let depth = reg
        .gauge(
            "queue.depth",
            "{job}",
            "Jobs",
            [Label::number("queue", 200)],
        )
        .map_err(|_| 1374)?;
    let telemetry = reg.finish().map_err(|_| 1374)?;
    let tel = telemetry.claim(ShardId::ZERO).ok_or(1374)?;
    for queue in 1..=200 {
        tel.gauge(depth, [queue]).inc();
    }

    let mut pages: [&[u8]; 2] = [&[]; 2];
    for (page, format) in pages
        .iter_mut()
        .zip([TextFormat::Prometheus, TextFormat::OpenMetrics])
    {
        let mut buf = ByteBuf::new_in(&mut own, PAGE).map_err(|_| 1375)?;
        check(telemetry.scrape(format).fill(&mut buf) == Ok(true), 1375)?;
        *page = buf.into_slice();
        check(page.len() > 2 * 4_096, 1375)?;
    }

    // One server whose responses can hold the page, and one whose responses cannot.
    let clock: &_ = own
        .alloc_val(ManualClock::new(
            carbyne_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 1376)?;
    let render: &_ = own
        .alloc_val(|req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
            render_metrics(telemetry, req, res);
        })
        .map_err(|_| 1376)?;
    let mut app_addrs = [metrics_addr; 2];
    for (i, (addr, max_body)) in (0..).zip(app_addrs.iter_mut().zip([PAGE, 1_024])) {
        let mut cfg = ServerConfig::STANDARD;
        cfg.max_response_body_bytes = max_body;
        let sizing = ServerPools::cleartext(0).with_large_bufs(1, 64 * 1024);
        let srv = HttpServer::new_with_pools_in(&mut own, pool0, cfg, sizing).map_err(|_| 1376)?;
        let srv: &_ = own.alloc_val(srv).map_err(|_| 1376)?;
        let (ln, bound) = sim.bind_tcp_listener(0, 8080 + i).map_err(|_| 1372)?;
        *addr = bound;
        let _ = sim.spawn_on(0, ShardId::ZERO, async move {
            srv.serve_listener(ctx0, &ln, clock, None, Some(1), render)
                .await;
            let _ = ctx0.close_raw(ln.into_raw(), None).await;
        });
    }

    let stop: &_ = own.alloc_val(AtomicBool::new(false)).map_err(|_| 1376)?;
    let passed: &_ = own.alloc_val(Cell::new(0i32)).map_err(|_| 1376)?;
    let accept = own
        .alloc_with(2, |_| Headers::<DEFAULT_MAX_HEADERS>::new())
        .map_err(|_| 1376)?;
    for (headers, value) in accept.iter_mut().zip([OPENMETRICS, TEXT]) {
        let _ = headers.append_known(WellKnownHeader::Accept, value);
    }
    let accept: &[_] = accept;
    let backing = own.alloc_uninit::<u8>(PAGE).map_err(|_| 1376)?;
    let socks: &[Option<carbyne_io::TcpConn>] = own
        .alloc_with(SOCKETS, |_| sim.open_tcp_socket(1).ok())
        .map_err(|_| 1376)?;

    let _ = sim.spawn_on(
        0,
        ShardId::ZERO,
        serve_metrics(ctx0, pool0, metrics_ln, telemetry, Some(stop)),
    );
    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        // The scrapes of the metrics port find every other buffer of the shard taken.
        let _ = ctx0.sleep(Duration::from_millis_saturating(1)).await;
        let mut hoard = [const { None }; 32];
        let _ = pool0.acquire_batch(&mut hoard);
        while passed.get() < 9 {
            let _ = ctx0.sleep(Duration::from_millis_saturating(1)).await;
        }
    });

    let [text, openmetrics] = pages;
    let get = ClientRequest::get("/metrics").host("x");
    let plain = "text/plain; charset=utf-8";
    let text_type = "text/plain; version=0.0.4; charset=utf-8";
    let openmetrics_type = "application/openmetrics-text; version=1.0.0; charset=utf-8";
    let too_large: &[u8] = b"the metrics page is larger than max_response_body_bytes\n";
    let own_port = metrics_addr;
    let long_path: &[u8] = own.alloc_copied(4_091, b'a').map_err(|_| 1376)?;
    // Request, where to, and the status, header, and body that must come back.
    let cases: &[_; 9] = own
        .alloc_val([
            (get, own_port, 200, text_type, text),
            (
                get.headers(&accept[0]),
                own_port,
                200,
                openmetrics_type,
                openmetrics,
            ),
            (get.headers(&accept[1]), own_port, 200, text_type, text),
            (get.version(Version::Http10), own_port, 200, text_type, text),
            (
                ClientRequest::head("/metrics").host("x"),
                own_port,
                200,
                text_type,
                &[],
            ),
            (ClientRequest::get("/").host("x"), own_port, 404, plain, &[]),
            (
                ClientRequest::delete("/metrics").host("x"),
                own_port,
                405,
                "GET, HEAD",
                &[],
            ),
            (get, app_addrs[0], 200, text_type, text),
            (get, app_addrs[1], 500, plain, too_large),
        ])
        .map_err(|_| 1376)?;

    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        let _ = ctx1.sleep(Duration::from_millis_saturating(5)).await;

        // A connection that stays silent must not hold up the ones behind it for long.
        let mut socks = socks.iter().flatten();
        let Some(silent) = socks.next() else { return };
        let dl = ctx1.deadline_in(Duration::from_secs_saturating(5));
        if ctx1.connect(silent, metrics_addr, Some(dl)).await.is_err() {
            return;
        }

        let mut out = ByteBuf::from_uninit_slice(backing);
        for (&(ref request, addr, status, header, body), sock) in cases.iter().zip(&mut socks) {
            // By now the metrics port has answered everything meant for it.
            if addr != metrics_addr {
                passed.set(passed.get().max(9));
                let _ = ctx1.sleep(Duration::from_millis_saturating(5)).await;
            }

            out.clear();
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(2));
            if ctx1.connect(sock, addr, Some(dl)).await.is_err() {
                return;
            }

            let started = ctx1.now();
            let Ok(got) = http1_request(ctx1, sock, pool1, request, &mut out).await else {
                return;
            };
            let name = if status == 405 {
                "allow"
            } else {
                "content-type"
            };
            if got.status.as_u16() != status
                || got.header(name) != Some(header)
                || out.as_bytes() != body
                || ctx1.now().saturating_duration_since(started) > Duration::from_secs_saturating(2)
            {
                return;
            }

            passed.set(passed.get() + 1);
            let _ = ctx1.close_raw(sock.raw_handle(), None).await;
        }

        let Some(garbled) = socks.next() else { return };
        let dl = ctx1.deadline_in(Duration::from_secs_saturating(2));
        if ctx1.connect(garbled, metrics_addr, Some(dl)).await.is_ok()
            && let Some((400, _)) =
                raw_exchange(ctx1, garbled, pool1, &[b"BAD\r\n", b"\r\n"], &mut out, dl).await
        {
            passed.set(passed.get() + 100);
        }

        let Some(oversized) = socks.next() else {
            return;
        };
        let dl = ctx1.deadline_in(Duration::from_secs_saturating(2));
        if ctx1
            .connect(oversized, metrics_addr, Some(dl))
            .await
            .is_ok()
            && let Some((431, _)) =
                raw_exchange(ctx1, oversized, pool1, &[b"GET /", long_path], &mut out, dl).await
        {
            passed.set(passed.get() + 100);
        }

        stop.store(true, Ordering::Release);
        for sock in [silent, garbled, oversized] {
            let _ = ctx1.close_raw(sock.raw_handle(), None).await;
        }
    });

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(20_000_000_000), 2_000_000);
    check(passed.get() == 211, 1380 + passed.get())?;
    check(pool0.in_use() == 0, 1377)
}

/// `ServerPools` capacities are used as given, and `arena_bytes` bounds what the server carves.
#[cfg(not(miri))]
fn test_server_pools_sizing(args: &ProcessArgs) -> Result<(), i32> {
    let plain = ServerPools::for_connections(9, false);
    check(plain.h2_sessions == 9 && plain.tls_sessions == 0, 1200)?;
    check(plain.buf_waiters == 9, 1200)?;
    let worst = ServerPools::for_connections(9, true);
    check(
        worst.h2_sessions == 9
            && worst.tls_sessions == 9
            && worst.tls_handshakes == 9
            && worst.tls_rx_scratch == 9,
        1201,
    )?;

    let mut map = MemoryMap::new(8 * 1024 * 1024, args).map_err(|_| 1202)?;
    let mut arena = map.arena();
    let io_pool_val =
        carbyne_io::IoPool::new_in(&mut arena, carbyne_io::IoPoolConfig::page_4k(4, 4096))
            .map_err(|_| 1203)?;
    let io_pool: &_ = arena.alloc_val(io_pool_val).map_err(|_| 1203)?;

    let decoupled = ServerPools {
        h2_sessions: 2,
        tls_sessions: 7,
        tls_handshakes: 1,
        tls_rx_scratch: 3,
        large_bufs: 0,
        large_buf_bytes: 0,
        buf_waiters: 9,
    };

    // 70_000 rounds up to 18 pages per large buffer.
    let with_large = ServerPools::cleartext(1).with_large_bufs(3, 70_000);
    for (pools, code) in [
        ServerPools::cleartext(0),
        ServerPools::cleartext(3),
        ServerPools::for_connections(5, true),
        decoupled,
        with_large,
    ]
    .into_iter()
    .zip(1205..)
    {
        let cfg = ServerConfig::STANDARD;
        let before = arena.remaining();
        let srv =
            HttpServer::new_with_pools_in(&mut arena, io_pool, cfg, pools).map_err(|_| 1204)?;
        let used = before - arena.remaining();
        let bound = pools.arena_bytes(&cfg);
        // A large pool is page-aligned, so its lead padding can take up to a page.
        let slack = if pools.large_bufs > 0 {
            1024 + 4096
        } else {
            1024
        };
        check(used <= bound && bound - used < slack, code)?;
        if pools.large_bufs > 0 {
            check(used >= 3 * 18 * 4096, 1213)?;
        }

        check(srv.h2_capacity() == pools.h2_sessions as usize, 1210)?;

        match srv.tls_pools() {
            Some(tls) => check(
                tls.sessions.capacity() == pools.tls_sessions as usize
                    && tls.handshakes.capacity() == pools.tls_handshakes as usize
                    && tls.rx_scratch.capacity() == pools.tls_rx_scratch as usize,
                1211,
            )?,
            None => check(pools.tls_sessions == 0, 1212)?,
        }
    }

    Ok(())
}

/// Sends `parts` on `conn`.
#[cfg(not(miri))]
#[allow(clippy::future_not_send)]
async fn raw_send<'a>(
    ctx: carbyne_runtime::ShardCtx<'a>,
    conn: &carbyne_io::TcpConn,
    pool: &'a carbyne_io::IoPool<'a>,
    parts: &[&[u8]],
    dl: Deadline,
) -> Option<()> {
    for part in parts {
        let mut rest = *part;
        while !rest.is_empty() {
            let mut buf = pool.acquire_one()?;
            let n = rest.len().min(buf.capacity());
            buf.put_slice(rest.get(..n)?).ok()?;
            let (res, _buf) = ctx.send_all(conn, buf, Some(dl)).await;
            res.ok()?;
            rest = rest.get(n..)?;
        }
    }

    Some(())
}

/// Sends `parts` on `conn`, then reads one response into `out`. Returns its status and the
/// offset of its body.
#[cfg(not(miri))]
#[allow(clippy::future_not_send)]
async fn raw_exchange<'a>(
    ctx: carbyne_runtime::ShardCtx<'a>,
    conn: &carbyne_io::TcpConn,
    pool: &'a carbyne_io::IoPool<'a>,
    parts: &[&[u8]],
    out: &mut ByteBuf<'_>,
    dl: Deadline,
) -> Option<(u16, usize)> {
    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    raw_send(ctx, conn, pool, parts, dl).await?;
    out.clear();
    loop {
        let bytes = out.as_bytes();
        if let Some(head_end) = find(bytes, b"\r\n\r\n") {
            let head = bytes.get(..head_end)?;
            let status = head
                .get(9..12)?
                .iter()
                .fold(0u16, |acc, d| acc * 10 + u16::from(d.wrapping_sub(b'0')));
            let body_len = find(head, b"content-length: ").map_or(0usize, |at| {
                head.get(at + 16..)
                    .unwrap_or(&[])
                    .iter()
                    .take_while(|d| d.is_ascii_digit())
                    .fold(0usize, |acc, d| acc * 10 + usize::from(d - b'0'))
            });

            if bytes.len() >= head_end + 4 + body_len {
                return Some((status, head_end + 4));
            }
        }

        let buf = pool.acquire_one()?;
        let (res, buf) = ctx.recv_up_to(conn, buf, usize::MAX, Some(dl)).await;
        if res.ok()? == 0 {
            return None;
        }

        let _ = out.put_slice(buf.as_slice()).ok()?;
    }
}

/// One server on 16 I/O buffers of 4 KiB plus two 64 KiB large buffers, `conns` keep-alive
/// clients. Checks how many buffers the idle connections hold, that they resume, and that
/// bodies bigger than an I/O buffer are served through the large pool up to its size.
#[cfg(not(miri))]
fn run_buffer_economy(
    args: &ProcessArgs,
    hold_pct: u8,
    conns: usize,
    want_idle_bufs: usize,
) -> Result<(), i32> {
    const BODY: usize = 40_000;
    const CHUNKED: usize = 20_000;
    const H2_BODY: usize = 6_000;

    let mut map = MemoryMap::new(32 * 1024 * 1024, args).map_err(|_| 1300)?;
    let mut arena = map.arena();
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x4255_4653), 2, 1);
    sim_cfg.io_bufs_per_shard = 16;
    sim_cfg.io_buf_size = 4_096;
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    sim_cfg.net.max_sockets = 64;
    sim_cfg.net.packet_pool_cap = 512;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1301)?;
    let (ln, addr) = sim.bind_tcp_listener(0, 8080).map_err(|_| 1302)?;

    let clock: &_ = arena
        .alloc_val(ManualClock::new(
            carbyne_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 1303)?;
    let done: &_ = arena.alloc_val(Cell::new(0u32)).map_err(|_| 1303)?;
    let payload: &[u8] = arena
        .alloc_with(BODY, |i| u8::try_from(i % 251).unwrap_or(0))
        .map_err(|_| 1303)?;
    let payload_text: &[u8] = arena.alloc_with(6_000, |_| b'a').map_err(|_| 1303)?;
    let resp_backing = arena.alloc_uninit::<u8>(BODY + 1024).map_err(|_| 1303)?;
    let socks: &[Option<carbyne_io::TcpConn>] = arena
        .alloc_with(conns, |_| sim.open_tcp_socket(1).ok())
        .map_err(|_| 1303)?;
    let h2_sock = sim.open_tcp_socket(1).map_err(|_| 1303)?;
    let h2_conn = arena
        .alloc_val(H2Connection::new(H2Role::Client, HttpLimits::STANDARD))
        .map_err(|_| 1303)?;

    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1304)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1304)?;

    let mut cfg = ServerConfig::STANDARD;
    cfg.idle_hold_min_free_pct = hold_pct;
    cfg.max_response_body_bytes = 48 * 1024;
    let sizing = ServerPools::cleartext(1).with_large_bufs(2, 64 * 1024);
    let srv_val =
        HttpServer::new_with_pools_in(&mut arena, pool0, cfg, sizing).map_err(|_| 1305)?;
    let srv: &_ = arena.alloc_val(srv_val).map_err(|_| 1305)?;

    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        srv.serve_listener(
            ctx0,
            &ln,
            clock,
            None,
            Some(conns as u64 + 1),
            &|req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
                res.set_status(StatusCode::OK);
                let _ = res.write_body(if req.body.is_empty() { b"hi" } else { req.body });
            },
        )
        .await;
        let _ = ctx0.close_raw(ln.into_raw(), None).await;
    });

    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        const GET: &[u8] = b"GET /a HTTP/1.1\r\nhost: x\r\n\r\n";
        let dl = ctx1.deadline_in(Duration::from_secs_saturating(5));
        let mut out = ByteBuf::from_uninit_slice(resp_backing);

        for round in 0..2u32 {
            for sock in socks {
                let Some(conn) = sock else {
                    return;
                };

                if round == 0 && ctx1.connect(conn, addr, Some(dl)).await.is_err() {
                    return;
                }

                match raw_exchange(ctx1, conn, pool1, &[GET], &mut out, dl).await {
                    Some((200, at)) if out.as_bytes().get(at..) == Some(b"hi") => {}
                    _ => return,
                }
            }

            done.set(done.get() | (1 << round));
            if round == 0 {
                // Every connection is now idle between requests.
                let _ = ctx1.sleep(Duration::from_millis_saturating(5)).await;
                if pool0.in_use() != want_idle_bufs {
                    return;
                }

                done.set(done.get() | 4);
            }
        }

        // Six uploads stall half way. A request reading a body holds four buffers, so the
        // sixteen in the pool run out and the later requests wait instead of being dropped.
        let half = payload.get(..1_000).unwrap_or(&[]);
        let head = b"POST /e HTTP/1.1\r\nhost: x\r\ncontent-length: 2000\r\n\r\n";
        for sock in socks.iter().flatten().take(6) {
            if raw_send(ctx1, sock, pool1, &[head, half], dl)
                .await
                .is_none()
            {
                return;
            }
        }

        let _ = ctx1.sleep(Duration::from_millis_saturating(5)).await;
        for sock in socks.iter().flatten().take(6) {
            match raw_exchange(ctx1, sock, pool1, &[half], &mut out, dl).await {
                Some((200, at)) if out.as_bytes().len() == at + 2_000 => {}
                _ => return,
            }
        }

        done.set(done.get() | 256);

        let (Some(Some(c0)), Some(Some(c1)), Some(Some(c2))) =
            (socks.first(), socks.get(1), socks.get(2))
        else {
            return;
        };

        // Content-Length body and its echo, both ten times one I/O buffer.
        let head = b"POST /e HTTP/1.1\r\nhost: x\r\ncontent-length: 40000\r\n\r\n";
        match raw_exchange(ctx1, c0, pool1, &[head, payload], &mut out, dl).await {
            Some((200, at)) if out.as_bytes().get(at..) == Some(payload) => {
                done.set(done.get() | 8);
            }
            _ => return,
        }

        // A chunked body starts in an I/O buffer and moves to a large one as it grows.
        let chunked = payload.get(..CHUNKED).unwrap_or(&[]);
        let head = b"POST /e HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n4e20\r\n";
        let parts: [&[u8]; 3] = [head, chunked, b"\r\n0\r\n\r\n"];
        match raw_exchange(ctx1, c1, pool1, &parts, &mut out, dl).await {
            Some((200, at)) if out.as_bytes().get(at..) == Some(chunked) => {
                done.set(done.get() | 16);
            }
            _ => return,
        }

        // A request head bigger than an I/O buffer: the read buffer itself grows.
        let big_value = payload_text.get(..6_000).unwrap_or(&[]);
        let parts: [&[u8]; 3] = [
            b"GET /a HTTP/1.1\r\nhost: x\r\nx-big: ",
            big_value,
            b"\r\n\r\n",
        ];
        match raw_exchange(ctx1, c1, pool1, &parts, &mut out, dl).await {
            Some((200, at)) if out.as_bytes().get(at..) == Some(b"hi") => {
                done.set(done.get() | 128);
            }
            _ => return,
        }

        // Longer than a large buffer: refused before any of the body is read.
        let head = b"POST /e HTTP/1.1\r\nhost: x\r\ncontent-length: 100000\r\n\r\n";
        if matches!(
            raw_exchange(ctx1, c2, pool1, &[head], &mut out, dl).await,
            Some((413, _))
        ) {
            done.set(done.get() | 32);
        }

        for sock in socks.iter().flatten() {
            let _ = ctx1.close_raw(sock.raw_handle(), None).await;
        }

        // HTTP/2: one DATA frame and its echo are both bigger than an I/O buffer, so the
        // server's read buffer and the request body each move to a large buffer.
        let h2_body = payload.get(..H2_BODY).unwrap_or(&[]);
        let req = ClientRequest::post("/e", h2_body).scheme("http").host("x");
        if ctx1.connect(&h2_sock, addr, Some(dl)).await.is_ok() {
            out.clear();
            if let Ok(resp) = http2_request(ctx1, &h2_sock, pool1, h2_conn, &req, &mut out).await
                && resp.status == StatusCode::OK
                && out.as_bytes() == h2_body
            {
                done.set(done.get() | 64);
            }
        }

        let _ = ctx1.close_raw(h2_sock.into_raw(), None).await;
    });

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(6_000_000_000), 2_000_000);
    check(
        done.get() == 0b1_1111_1111,
        1310 + i32::try_from(done.get()).unwrap_or(0),
    )?;
    check(pool0.in_use() == 0, 1309)
}

/// Six keep-alive clients on two nodes send eight requests each at once to a shard that lets
/// in `admit_per_tick` admissions a tick. Returns how many admissions had to wait and the
/// fewest I/O buffers in use while a request from the middle of the run was handled.
#[cfg(not(miri))]
fn run_admission(args: &ProcessArgs, admit_per_tick: u32) -> Result<(u64, usize), i32> {
    const CLIENTS: u32 = 6;
    const ROUNDS: u32 = 8;

    let mut map = MemoryMap::new(32 * 1024 * 1024, args).map_err(|_| 1330)?;
    let mut arena = map.arena();
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x4144_4d54), 3, 1);
    sim_cfg.io_bufs_per_shard = 64;
    sim_cfg.io_buf_size = 4_096;
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    sim_cfg.net.max_sockets = 64;
    sim_cfg.net.packet_pool_cap = 512;
    sim_cfg.admit_per_tick = admit_per_tick;
    // Three ticks in four start a busy spell, during which nothing is let in.
    sim_cfg.profile.admit_hold_ppm = 750_000;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1331)?;
    let (ln, addr) = sim.bind_tcp_listener(0, 8080).map_err(|_| 1332)?;

    let clock: &_ = arena
        .alloc_val(ManualClock::new(
            carbyne_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 1333)?;
    let served: &_ = arena.alloc_val(Cell::new(0u32)).map_err(|_| 1333)?;
    let min_bufs: &_ = arena.alloc_val(Cell::new(usize::MAX)).map_err(|_| 1333)?;

    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1334)?;

    // Idle connections keep their buffers unless the shard is backlogged at all.
    let mut cfg = ServerConfig::STANDARD;
    cfg.idle_hold_min_free_pct = 0;
    cfg.idle_hold_max_backlog = 0;
    let srv_val = HttpServer::new_with_pools_in(&mut arena, pool0, cfg, ServerPools::cleartext(0))
        .map_err(|_| 1335)?;
    let srv: &_ = arena.alloc_val(srv_val).map_err(|_| 1335)?;

    let handler: &_ = arena
        .alloc_val(|_req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
            // In this window every connection has had a request, and so a read buffer,
            // and none has had its last.
            if (CLIENTS * 2..CLIENTS * (ROUNDS - 2)).contains(&served.get()) {
                min_bufs.set(min_bufs.get().min(pool0.in_use()));
            }

            res.set_status(StatusCode::OK);
            let _ = res.write_body(b"hi");
        })
        .map_err(|_| 1335)?;

    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        srv.serve_listener(ctx0, &ln, clock, None, Some(u64::from(CLIENTS)), handler)
            .await;
        let _ = ctx0.close_raw(ln.into_raw(), None).await;
    });

    for node in (1..=2u16).cycle().take(CLIENTS as usize) {
        let (ctx1, pool1) = sim.shard_handles(node, ShardId::ZERO).ok_or(1334)?;
        let conn = sim.open_tcp_socket(node).map_err(|_| 1336)?;
        let backing = arena.alloc_uninit::<u8>(1024).map_err(|_| 1336)?;
        let spawned = sim.spawn_on(node, ShardId::ZERO, async move {
            const GET: &[u8] = b"GET /a HTTP/1.1\r\nhost: x\r\n\r\n";
            let dl = ctx1.deadline_in(Duration::from_secs_saturating(5));
            let mut out = ByteBuf::from_uninit_slice(backing);
            if ctx1.connect(&conn, addr, Some(dl)).await.is_err() {
                return;
            }

            for _ in 0..ROUNDS {
                match raw_exchange(ctx1, &conn, pool1, &[GET], &mut out, dl).await {
                    Some((200, at)) if out.as_bytes().get(at..) == Some(b"hi") => {
                        served.set(served.get() + 1);
                    }
                    _ => return,
                }
            }

            let _ = ctx1.close_raw(conn.into_raw(), None).await;
        });
        check(spawned.is_ok(), 1336)?;
    }

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(6_000_000_000), 2_000_000);
    check(served.get() == CLIENTS * ROUNDS, 1337)?;
    check(pool0.in_use() == 0, 1338)?;
    check(ctx0.admission_backlog() == 0, 1339)?;
    Ok((ctx0.admissions_waited(), min_bufs.get()))
}

/// Every request is served though most ticks let no admission in. Connections wait their
/// turn, and one that goes idle while others wait gives its buffer back.
#[cfg(not(miri))]
fn test_admission_dst(args: &ProcessArgs) -> Result<(), i32> {
    // Nothing waits, so every connection keeps its read buffer between requests.
    let (waited, bufs) = run_admission(args, 0)?;
    check(waited == 0 && bufs == 6, 1340)?;

    let (waited, bufs) = run_admission(args, 1)?;
    check(waited >= 40, 1341)?;
    check(bufs < 6, 1342)
}

/// Opens `conns` connections and keeps them open, to a server whose handler captures 256 bytes.
/// Returns how many got an answer and how many the listener refused, and checks the metrics.
#[cfg(not(miri))]
fn run_capturing_handler(args: &ProcessArgs, conns: usize) -> Result<(usize, u64), i32> {
    let mut map = MemoryMap::new(32 * 1024 * 1024, args).map_err(|_| 1350)?;
    let mut arena = map.arena();
    let mut own = arena
        .split(1024 * 1024, carbyne_alloc::Align::PAGE_4K)
        .map_err(|_| 1350)?;
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x4341_5054), 2, 1);
    sim_cfg.io_bufs_per_shard = 128;
    sim_cfg.io_buf_size = 4_096;
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    sim_cfg.net.max_sockets = 128;
    sim_cfg.net.packet_pool_cap = 512;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1351)?;
    let (ln, addr) = sim.bind_tcp_listener(0, 8080).map_err(|_| 1352)?;

    let clock: &_ = arena
        .alloc_val(ManualClock::new(
            carbyne_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 1353)?;
    let served: &_ = arena.alloc_val(Cell::new(0usize)).map_err(|_| 1353)?;
    let backing = arena.alloc_uninit::<u8>(1_024).map_err(|_| 1353)?;
    let socks: &[Option<carbyne_io::TcpConn>] = arena
        .alloc_with(conns, |_| sim.open_tcp_socket(1).ok())
        .map_err(|_| 1353)?;

    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1354)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1354)?;
    let srv_val = HttpServer::new_with_pools_in(
        &mut arena,
        pool0,
        ServerConfig::STANDARD,
        ServerPools::cleartext(0),
    )
    .map_err(|_| 1355)?;
    let srv: &_ = arena.alloc_val(srv_val).map_err(|_| 1355)?;

    let telemetry = Registry::new_in(&mut own, RegistryConfig::new("capture", 1))
        .and_then(Registry::finish)
        .map_err(|_| 1355)?;
    srv.observe(telemetry.claim(ShardId::ZERO).ok_or(1355)?);

    let page = [b'p'; 256];
    let handler: &_ = arena
        .alloc_val(move |req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
            res.set_status(if req.path == "/a" {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            });
            let _ = res.write_body(&page);
        })
        .map_err(|_| 1355)?;

    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        srv.serve_listener(ctx0, &ln, clock, None, Some(conns as u64), handler)
            .await;
        let _ = ctx0.close_raw(ln.into_raw(), None).await;
    });

    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        const GET: &[u8] = b"GET /a HTTP/1.1\r\nhost: x\r\n\r\n";
        const FAIL: &[u8] = b"GET /fail HTTP/1.1\r\nhost: x\r\n\r\n";
        let dl = ctx1.deadline_in(Duration::from_secs_saturating(5));
        let mut out = ByteBuf::from_uninit_slice(backing);

        for sock in socks.iter().flatten() {
            if ctx1.connect(sock, addr, Some(dl)).await.is_ok()
                && let Some((200, at)) = raw_exchange(ctx1, sock, pool1, &[GET], &mut out, dl).await
                && out.as_bytes().get(at..) == Some(&page[..])
            {
                served.set(served.get() + 1);
            }
        }

        if let Some(sock) = socks.iter().flatten().next() {
            let _ = raw_exchange(ctx1, sock, pool1, &[FAIL], &mut out, dl).await;
        }

        for sock in socks.iter().flatten() {
            let _ = ctx1.close_raw(sock.raw_handle(), None).await;
        }
    });

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(6_000_000_000), 2_000_000);
    check(srv.active_connections() == 0, 1356)?;

    let mut text = ByteBuf::new_in(&mut own, 64 * 1024).map_err(|_| 1357)?;
    let _ = telemetry.scrape(TextFormat::Prometheus).fill(&mut text);
    let text = core::str::from_utf8(text.as_bytes()).map_err(|_| 1357)?;
    let requests = "http_server_request_duration_seconds_count";
    let error = ["status_code=\"503\"", "error_type=\"503\""];
    check(sum_samples(text, requests, &error) == 1, 1358)?;
    check(
        sum_samples(text, requests, &["error_type"]) == 1
            && sum_samples(text, requests, &["status_code=\"200\""]) == served.get() as u64,
        1358,
    )?;
    check(
        sum_samples(text, "carbyne_http_server_refused_connections_total", &[])
            == srv.refused_connections(),
        1359,
    )?;
    Ok((served.get(), srv.refused_connections()))
}

/// What a handler captures does not count against a connection's 1 KiB task slot. A simulated
/// shard has sixteen of those and eight of 4 KiB.
#[cfg(not(miri))]
fn test_capturing_handler_dst(args: &ProcessArgs) -> Result<(), i32> {
    check(run_capturing_handler(args, 14)? == (14, 0), 1360)?;

    // Past every slot, each connection is either answered or counted as refused.
    let (served, refused) = run_capturing_handler(args, 40)?;
    check(served >= 16 && refused >= 16, 1361)?;
    check(served as u64 + refused == 40, 1362)
}

/// Requests that end without a response: an HTTP/2 stream the client resets, one it leaves
/// open when it disconnects, and an HTTP/1.1 request whose connection the server drops.
#[cfg(not(miri))]
fn test_unfinished_requests_dst(args: &ProcessArgs) -> Result<(), i32> {
    fn put_headers(
        enc: &mut HpackEncoder,
        id: u32,
        method: &[u8],
        end: bool,
        out: &mut ByteBuf<'_>,
    ) {
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; 128];
        let mut block = ByteBuf::from_uninit_slice(&mut raw);
        let _ = enc.encode_header(b":method", method, false, false, &mut block);
        let _ = enc.encode_header(b":scheme", b"http", false, false, &mut block);
        let _ = enc.encode_header(b":authority", b"x", false, false, &mut block);
        let _ = enc.encode_header(b":path", b"/", false, false, &mut block);
        #[allow(clippy::cast_possible_truncation)]
        let _ = FrameHeader {
            length: block.len() as u32,
            frame_type: FRAME_HEADERS,
            flags: FLAG_END_HEADERS | if end { FLAG_END_STREAM } else { 0 },
            stream_id: id,
        }
        .encode(out);
        let _ = out.put_slice(block.as_bytes());
    }

    let mut map = MemoryMap::new(16 * 1024 * 1024, args).map_err(|_| 1390)?;
    let mut arena = map.arena();
    let mut own = arena
        .split(2 * 1024 * 1024, carbyne_alloc::Align::PAGE_4K)
        .map_err(|_| 1390)?;
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x4142_5254), 2, 1);
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1391)?;
    let (ln, addr) = sim.bind_tcp_listener(0, 8080).map_err(|_| 1392)?;
    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1393)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1393)?;

    let telemetry = Registry::new_in(&mut own, RegistryConfig::new("unfinished", 1))
        .and_then(Registry::finish)
        .map_err(|_| 1394)?;
    let srv = HttpServer::new_in(&mut own, pool0, ServerConfig::STANDARD, 1).map_err(|_| 1394)?;
    let srv: &_ = own.alloc_val(srv).map_err(|_| 1394)?;
    let tel = telemetry.claim(ShardId::ZERO).ok_or(1394)?;
    let tel = span_lines::trace(tel, &mut own, 1).ok_or(1394)?;
    srv.observe(tel);
    let clock: &_ = own
        .alloc_val(ManualClock::new(
            carbyne_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 1394)?;
    let pages: [&Cell<Option<&[u8]>>; 2] = [
        own.alloc_val(Cell::new(None)).map_err(|_| 1394)?,
        own.alloc_val(Cell::new(None)).map_err(|_| 1394)?,
    ];
    let bufs = [
        ByteBuf::new_in(&mut own, 64 * 1024).map_err(|_| 1394)?,
        ByteBuf::new_in(&mut own, 64 * 1024).map_err(|_| 1394)?,
    ];

    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        let mut handler = |_: &Request<'_>, res: &mut ResponseBuilder<'_>| {
            res.set_route("/");
        };
        let Ok(first) = ctx0.accept(&ln, None).await else {
            return;
        };
        let _ = srv.serve_connection(ctx0, first, clock, &mut handler).await;

        // The second connection is dropped in the middle of a request.
        let Ok(second) = ctx0.accept(&ln, None).await else {
            return;
        };
        let handle = second.raw_handle();
        let [mut during, mut after] = bufs;
        let _ = carbyne_runtime::race(
            srv.serve_connection(ctx0, second, clock, &mut handler),
            async {
                let _ = ctx0.sleep(Duration::from_millis_saturating(50)).await;
                let _ = telemetry.scrape(TextFormat::Prometheus).fill(&mut during);
            },
        )
        .await;
        let _ = telemetry.scrape(TextFormat::Prometheus).fill(&mut after);
        pages[0].set(Some(during.into_slice()));
        pages[1].set(Some(after.into_slice()));
        let _ = ctx0.close_raw(handle, None).await;
        let _ = ctx0.close_raw(ln.into_raw(), None).await;
    });

    let first = sim.open_tcp_socket(1).map_err(|_| 1395)?;
    let second = sim.open_tcp_socket(1).map_err(|_| 1395)?;
    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        let Some(mut tx) = pool1.acquire_one() else {
            return;
        };
        tx.write_with(|out| {
            let mut enc = HpackEncoder::new(4096);
            let _ = out.put_slice(CLIENT_PREFACE);
            let _ = FrameHeader {
                length: 0,
                frame_type: FRAME_SETTINGS,
                flags: 0,
                stream_id: 0,
            }
            .encode(out);
            put_headers(&mut enc, 1, b"POST", false, out);
            let _ = FrameHeader {
                length: 4,
                frame_type: FRAME_RST_STREAM,
                flags: 0,
                stream_id: 1,
            }
            .encode(out);
            let _ = out.put_slice(&8u32.to_be_bytes());
            put_headers(&mut enc, 3, b"GET", true, out);
            put_headers(&mut enc, 5, b"PUT", false, out);
        });
        if ctx1.connect(&first, addr, None).await.is_ok() {
            let _ = ctx1.send_all(&first, tx, None).await;
            let _ = ctx1.sleep(Duration::from_millis_saturating(50)).await;
        }

        let _ = ctx1.close_raw(first.into_raw(), None).await;
        let dl = ctx1.deadline_in(Duration::from_secs_saturating(1));
        if ctx1.connect(&second, addr, None).await.is_ok() {
            let head = b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 5\r\n\r\nab";
            let _ = raw_send(ctx1, &second, pool1, &[head], dl).await;
            let _ = ctx1.sleep(Duration::from_millis_saturating(100)).await;
        }

        let _ = ctx1.close_raw(second.into_raw(), None).await;
    });

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(5_000_000_000), 400_000);
    let read = |i: usize| core::str::from_utf8(pages[i].get()?).ok();
    let (during, after) = (read(0).ok_or(1396)?, read(1).ok_or(1396)?);
    let count =
        |labels: &[&str]| sum_samples(after, "http_server_request_duration_seconds_count", labels);
    let aborted = "network_protocol_version=\"2\",error_type=\"aborted\"";
    check(count(&["\"POST\"", aborted]) == 1, 1397)?;
    check(count(&["\"PUT\"", aborted]) == 1, 1397)?;
    check(
        count(&["\"GET\"", "status_code=\"200\",http_route=\"/\",otel"]) == 1,
        1397,
    )?;
    check(count(&[]) == 3, 1397)?;

    let active = |page| sum_samples(page, "http_server_active_requests", &["\"POST\""]);
    let open = |page| sum_samples(page, "carbyne_http_server_connections", &[]);
    check((active(during), open(during)) == (1, 1), 1398)?;
    check((active(after), open(after)) == (0, 0), 1399)?;

    // Nobody knows when the request ended whose connection was dropped, so it has no span.
    let mut spans = ByteBuf::new_in(&mut own, 8 * 1024).map_err(|_| 1389)?;
    let mut text = ByteBuf::new_in(&mut own, 8 * 1024).map_err(|_| 1389)?;
    let lines = span_lines::describe(&[tel], &mut spans, &mut text).ok_or(1389)?;
    span_lines::same_lines(
        lines,
        &[
            "0 SERVER POST ERROR http.request.method=POST url.scheme=http \
             network.protocol.version=2 server.address=x server.port=80 url.path=/ \
             error.type=aborted",
            "1 SERVER GET / http.request.method=GET url.scheme=http \
             network.protocol.version=2 server.address=x server.port=80 url.path=/ \
             http.route=/ http.response.status_code=200",
            "2 SERVER PUT ERROR http.request.method=PUT url.scheme=http \
             network.protocol.version=2 server.address=x server.port=80 url.path=/ \
             error.type=aborted",
        ],
        1388,
    )?;
    check(span_lines::all_slots_free(tel), 1387)
}

/// Client requests that end in every way but a plain success, and requests on a connection that
/// no pool opened.
#[cfg(not(miri))]
fn test_client_metrics_dst(args: &ProcessArgs) -> Result<(), i32> {
    use carbyne_http::{ConnPool, ConnPoolConfig, Origin, PoolIo};
    use carbyne_runtime::ArenaRuntimeExt;
    use carbyne_tls::{ClientConfig, TrustPolicy, TrustStore};

    let mut map = MemoryMap::new(16 * 1024 * 1024, args).map_err(|_| 1400)?;
    let mut arena = map.arena();
    let mut own = arena
        .split(4 * 1024 * 1024, carbyne_alloc::Align::PAGE_4K)
        .map_err(|_| 1400)?;
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x434C_4945), 2, 1);
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1401)?;
    let (ln, addr) = sim.bind_tcp_listener(0, 8080).map_err(|_| 1402)?;
    let (mute_ln, _) = sim.bind_tcp_listener(0, 8081).map_err(|_| 1402)?;
    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1403)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1403)?;

    let clock: &_ = own
        .alloc_val(ManualClock::new(
            carbyne_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 1404)?;
    let handler: &_ = own
        .alloc_val(|req: &Request<'_>, res: &mut ResponseBuilder<'_>| {
            let found = req.path == "/ok";
            res.set_status(if found {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            });
        })
        .map_err(|_| 1404)?;
    let srv = HttpServer::new_in(&mut own, pool0, ServerConfig::STANDARD, 1).map_err(|_| 1404)?;
    let srv: &_ = own.alloc_val(srv).map_err(|_| 1404)?;
    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        srv.serve_listener(ctx0, &ln, clock, None, Some(3), handler)
            .await;
        let _ = ctx0.close_raw(ln.into_raw(), None).await;
    });
    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        // Accepts and never answers.
        let first = ctx0.accept(&mute_ln, None).await;
        let second = ctx0.accept(&mute_ln, None).await;
        let _ = ctx0.sleep(Duration::from_secs_saturating(2)).await;
        for conn in [first, second].into_iter().flatten() {
            let _ = ctx0.close_raw(conn.into_raw(), None).await;
        }

        let _ = ctx0.close_raw(mute_ln.into_raw(), None).await;
    });

    let telemetry = Registry::new_in(&mut own, RegistryConfig::new("client", 1))
        .and_then(Registry::finish)
        .map_err(|_| 1405)?;
    let tel = telemetry.claim(ShardId::ZERO).ok_or(1405)?;
    let tel = span_lines::trace(tel, &mut own, 2).ok_or(1405)?;
    let conns = ConnPool::new_in(&mut own, ConnPoolConfig::cleartext_http1(2)).map_err(|_| 1405)?;
    conns.observe(tel);
    let conns: &_ = own.alloc_val(conns).map_err(|_| 1405)?;
    let tls_conns = ConnPool::new_in(
        &mut own,
        ConnPoolConfig {
            max_idle_conns: 1,
            ..ConnPoolConfig::default()
        },
    )
    .map_err(|_| 1405)?;
    tls_conns.observe(tel);
    let tls_conns: &_ = own.alloc_val(tls_conns).map_err(|_| 1405)?;
    let sockets: &_ = own.alloc_val(sim.socket_factory(1)).map_err(|_| 1405)?;

    let direct = sim.open_tcp_socket(1).map_err(|_| 1405)?;
    let mut bufs = [
        ByteBuf::new_in(&mut own, 64 * 1024).map_err(|_| 1405)?,
        ByteBuf::new_in(&mut own, 64 * 1024).map_err(|_| 1405)?,
    ];
    let backing = own.alloc_uninit::<u8>(3 * 64).map_err(|_| 1405)?;
    let result: &_ = own.alloc_val(Cell::new(Err(1406))).map_err(|_| 1405)?;
    let host = own
        .alloc_val(carbyne_bytes::InlineStr::<48>::new())
        .map_err(|_| 1405)?;
    let _ = core::fmt::Write::write_fmt(host, format_args!("{}", addr.ip()));
    let host: &str = host.as_str();

    let client = async move {
        let io = PoolIo::new(ctx1, pool1, sockets, clock);
        let mut rng = SecureRng::from_seed(Seed::from_u64(7));
        let server = Origin::http(host, 8080);
        let mute = Origin::http(host, 8081);
        let nobody = Origin::http(host, 8082);
        let not_tls = Origin::https(host, 8080);

        // Three requests on one HTTP/1.1 connection, which takes them one at a time.
        let batch = [
            ClientRequest::get("/ok"),
            ClientRequest::head("/missing"),
            ClientRequest::get("/ok"),
        ];
        let mut statuses = [StatusCode::OK; 3];
        let (a, rest) = backing.split_at_mut(64);
        let (b, c) = rest.split_at_mut(64);
        let mut bodies = [a, b, c].map(ByteBuf::from_uninit_slice);
        let sent = conns
            .send_h2_batch(&io, &mut rng, server, &batch, &mut statuses, &mut bodies)
            .await;

        let [first, body, _] = &mut bodies;
        let quick = ClientRequest::get("/ok").timeout(Duration::from_millis_saturating(20));
        let refused = conns.send(&io, &mut rng, nobody, &quick, body).await;
        let refused = refused.is_err();
        let timed_out = conns.send(&io, &mut rng, mute, &quick, body).await;
        let timed_out = timed_out.is_err();

        let trust = TrustStore::new();
        let tls = ClientConfig::new(TrustPolicy::Custom(&trust));
        let garbled = tls_conns
            .send(&io.with_tls(&tls), &mut rng, not_tls, &quick, body)
            .await;
        let garbled = garbled.is_err();

        // This one is given up while it waits.
        let slow = ClientRequest::get("/ok");
        let [during, after] = &mut bufs;
        let _ = carbyne_runtime::race(conns.send(&io, &mut rng, mute, &slow, body), async {
            let _ = ctx1.sleep(Duration::from_millis_saturating(50)).await;
            let _ = scrape_page(telemetry, during);
        })
        .await;

        let named = ClientRequest::get("/ok")
            .host("svc.local:8080")
            .observe(&tel);
        let unobserved = if ctx1.connect(&direct, addr, None).await.is_ok() {
            let _ = http1_request(ctx1, &direct, pool1, &named, first).await;
            let other = quick.host("other");
            let answer = http1_request(ctx1, &direct, pool1, &other, first).await;
            answer.is_ok()
        } else {
            return;
        };
        let _ = ctx1.close_raw(direct.into_raw(), None).await;

        let as_expected = sent == Ok(3)
            && statuses == [StatusCode::OK, StatusCode::NOT_FOUND, StatusCode::OK]
            && refused
            && timed_out
            && garbled
            && unobserved;
        let during = core::str::from_utf8(during.as_bytes()).unwrap_or("");
        let after = scrape_page(telemetry, after).unwrap_or("");
        result.set(check(as_expected, 1407).and_then(|()| check_client_metrics(during, after)));
        conns.close_all_idle(ctx1, pool1).await;
    };
    let tasks = own.carve_task_pool(1).map_err(|_| 1405)?;
    let tasks: &_ = own.alloc_val(tasks).map_err(|_| 1405)?;
    // The future is too large for the inline slab. Awaiting it from a simulator task is what
    // schedules the shard's first poll.
    let client = ctx1.spawn_from_pool(tasks, client).map_err(|_| 1405)?;
    let _ = sim.spawn_on(1, ShardId::ZERO, client);

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(5_000_000_000), 400_000);
    result.get()?;

    let mut spans = ByteBuf::new_in(&mut own, 16 * 1024).map_err(|_| 1422)?;
    let mut text = ByteBuf::new_in(&mut own, 16 * 1024).map_err(|_| 1422)?;
    let lines = span_lines::describe(&[tel], &mut spans, &mut text).ok_or(1422)?;
    span_lines::same_lines(
        lines,
        &[
            "0 CLIENT GET http.request.method=GET server.address=10.0.0.1 server.port=8080 \
             url.full=http://10.0.0.1:8080/ok network.protocol.version=1.1 \
             http.response.status_code=200",
            "1 CLIENT HEAD ERROR http.request.method=HEAD server.address=10.0.0.1 \
             server.port=8080 url.full=http://10.0.0.1:8080/missing \
             network.protocol.version=1.1 http.response.status_code=404 error.type=404",
            "2 CLIENT GET http.request.method=GET server.address=10.0.0.1 server.port=8080 \
             url.full=http://10.0.0.1:8080/ok network.protocol.version=1.1 \
             http.response.status_code=200",
            "3 CLIENT GET ERROR http.request.method=GET server.address=10.0.0.1 \
             server.port=8082 url.full=http://10.0.0.1:8082/ok \
             error.type=connection_refused",
            "4 CLIENT GET ERROR http.request.method=GET server.address=10.0.0.1 \
             server.port=8081 url.full=http://10.0.0.1:8081/ok error.type=timeout",
            "5<6 INTERNAL TLS handshake ERROR error.type=protocol",
            "6 CLIENT GET ERROR http.request.method=GET server.address=10.0.0.1 \
             server.port=8080 url.full=https://10.0.0.1:8080/ok error.type=protocol",
            "7 CLIENT GET http.request.method=GET server.address=10.0.0.1 server.port=8081 \
             url.full=http://10.0.0.1:8081/ok",
            "8 CLIENT GET http.request.method=GET server.address=svc.local \
             server.port=8080 url.full=http://svc.local:8080/ok \
             network.protocol.version=1.1 http.response.status_code=200",
        ],
        1423,
    )?;
    check(span_lines::all_slots_free(tel), 1424)
}

#[cfg(not(miri))]
fn check_client_metrics(during: &str, after: &str) -> Result<(), i32> {
    const COUNT: &str = "http_client_request_duration_seconds_count";
    const OPEN: &str = "http_client_open_connections";
    const REAL: &str = "server_port=\"8080\"";
    const MUTE: &str = "server_port=\"8081\"";
    const NOBODY: &str = "server_port=\"8082\"";

    let count = |labels: &[&str]| sum_samples(after, COUNT, labels);
    let ok = "network_protocol_version=\"1.1\",http_response_status_code=\"200\",otel";
    let missing = "status_code=\"404\",error_type=\"404\"";
    check(
        count(&["\"GET\"", "server_address=\"10.", REAL, ok]) == 2,
        1410,
    )?;
    check(count(&["\"HEAD\"", REAL, missing]) == 1, 1411)?;

    // No response, so there is neither a version nor a status.
    let refused = "server_port=\"8082\",error_type=\"connection_refused\"";
    let timeout = "server_port=\"8081\",error_type=\"timeout\"";
    let aborted = "server_port=\"8081\",error_type=\"aborted\"";
    check(count(&[refused]) == 1, 1412)?;
    check(count(&[timeout]) == 1, 1413)?;
    check(count(&[aborted]) == 1, 1414)?;
    check(
        count(&["server_address=\"svc.local\"", REAL, ok]) == 1,
        1415,
    )?;
    let garbled = "server_port=\"8080\",error_type=\"protocol\"";
    check(count(&[garbled]) == 1, 1416)?;
    check(count(&[]) == 8, 1416)?;
    let handshake = ["\"client\"", "error_type=\"protocol\""];
    let handshakes = "carbyne_tls_handshake_duration_seconds_count";
    check(sum_samples(after, handshakes, &handshake) == 1, 1421)?;

    let open = |page, labels: &[&str]| sum_samples(page, OPEN, labels);
    check(open(during, &["\"active\"", MUTE]) == 1, 1417)?;
    check(open(during, &["\"idle\"", REAL]) == 1, 1418)?;
    check(open(after, &["\"active\""]) == 0, 1419)?;
    check(open(after, &[]) == 1 && open(after, &[NOBODY]) == 0, 1420)
}

/// A WebSocket that ends without a Close message says why, on both sides.
#[cfg(not(miri))]
fn test_websocket_ends_dst(args: &ProcessArgs) -> Result<(), i32> {
    use carbyne_http::{HttpTransport, WsLimits, WsStream};

    let mut map = MemoryMap::new(16 * 1024 * 1024, args).map_err(|_| 1430)?;
    let mut arena = map.arena();
    let mut own = arena
        .split(2 * 1024 * 1024, carbyne_alloc::Align::PAGE_4K)
        .map_err(|_| 1430)?;
    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x5753_454E), 2, 1);
    sim_cfg.node_partition_bytes = 2 * 1024 * 1024;
    let mut sim = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 1431)?;
    let (ln, addr) = sim.bind_tcp_listener(0, 8080).map_err(|_| 1431)?;
    let sock = sim.open_tcp_socket(1).map_err(|_| 1431)?;
    let (ctx0, pool0) = sim.shard_handles(0, ShardId::ZERO).ok_or(1431)?;
    let (ctx1, pool1) = sim.shard_handles(1, ShardId::ZERO).ok_or(1431)?;

    let telemetry = Registry::new_in(&mut own, RegistryConfig::new("ws", 2))
        .and_then(Registry::finish)
        .map_err(|_| 1432)?;
    let srv = HttpServer::new_in(&mut own, pool0, ServerConfig::STANDARD, 1).map_err(|_| 1432)?;
    srv.observe(telemetry.claim(ShardId::ZERO).ok_or(1432)?);
    let srv: &_ = own.alloc_val(srv).map_err(|_| 1432)?;
    let cli_tel = telemetry.claim(ShardId::new(1)).ok_or(1432)?;
    let mut during = ByteBuf::new_in(&mut own, 16 * 1024).map_err(|_| 1432)?;
    let open: &_ = own.alloc_val(Cell::new(0)).map_err(|_| 1432)?;

    let _ = sim.spawn_on(0, ShardId::ZERO, async move {
        let mut rng = SecureRng::from_seed(Seed::from_u64(1));
        let mut raw = [MaybeUninit::uninit(); 64];
        let mut out = ByteBuf::from_uninit_slice(&mut raw);
        if let Ok(conn) = ctx0.accept(&ln, None).await
            && let Ok((_, mut ws)) = srv
                .accept_websocket(ctx0, HttpTransport::Plain(conn), None, WsLimits::STANDARD)
                .await
        {
            // A wait that runs out is not the end if the next one succeeds.
            let soon = ctx0.deadline_in(Duration::from_millis_saturating(5));
            let _ = ws
                .recv_message(ctx0, pool0, &mut out, &mut rng, Some(soon))
                .await;
            let _ = ws.recv_message(ctx0, pool0, &mut out, &mut rng, None).await;
            let _ = ws.recv_message(ctx0, pool0, &mut out, &mut rng, None).await;
            ws.close(ctx0, pool0, None).await;
        }

        let _ = ctx0.close_raw(ln.into_raw(), None).await;
    });

    let _ = sim.spawn_on(1, ShardId::ZERO, async move {
        let mut rng = SecureRng::from_seed(Seed::from_u64(2));
        if ctx1.connect(&sock, addr, None).await.is_err() {
            return;
        }

        let limits = WsLimits::STANDARD;
        let upgraded =
            WsStream::connect_plain(ctx1, pool1, sock, "h", "/", None, limits, &mut rng, None);
        let Ok(mut ws) = upgraded.await else {
            return;
        };

        ws.observe(cli_tel);
        let _ = ctx1.sleep(Duration::from_millis_saturating(20)).await;
        let _ = ws.send_text(ctx1, pool1, "bye", &mut rng, None).await;
        let page = scrape_page(telemetry, &mut during).unwrap_or("");
        open.set(sum_samples(page, "carbyne_websocket_connections", &[]));
        ws.close(ctx1, pool1, None).await;
    });

    let _ = sim.run_until(carbyne_time::Instant::from_nanos(5_000_000_000), 100_000);
    check(open.get() == 2, 1433)?;
    let mut page = ByteBuf::new_in(&mut own, 16 * 1024).map_err(|_| 1434)?;
    let page = scrape_page(telemetry, &mut page).ok_or(1434)?;
    let ended =
        |labels: &[&str]| sum_samples(page, "carbyne_websocket_closed_connections_total", labels);
    check(ended(&["\"client\"", "error_type=\"aborted\""]) == 1, 1435)?;
    check(
        ended(&["\"server\"", "error_type=\"connection_lost\""]) == 1,
        1436,
    )?;
    check(ended(&[]) == 2, 1437)?;
    let received = ["\"server\"", "\"receive\"", "\"text\""];
    check(
        sum_samples(page, "carbyne_websocket_messages_total", &received) == 1,
        1438,
    )?;
    check(
        sum_samples(page, "carbyne_websocket_connections", &[]) == 0,
        1439,
    )
}

/// Idle connections give their buffers back under pressure and keep them otherwise.
#[cfg(not(miri))]
fn test_buffer_economy_dst(args: &ProcessArgs) -> Result<(), i32> {
    // Always park: twelve idle connections on sixteen buffers hold none of them.
    run_buffer_economy(args, 101, 12, 0)?;
    // Always hold: each idle connection keeps its read buffer and gives back its write buffer.
    run_buffer_economy(args, 0, 4, 4)
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    #[cfg(not(miri))]
    test_server_pools_sizing(args)?;
    test_h1_invariants()?;
    test_hpack_and_h2_invariants()?;
    test_semantics_invariants()?;
    test_ws_rfc6455_and_fuzz()?;
    test_m6_audit_sans_io_regressions()?;

    {
        let mut backing = [MaybeUninit::uninit(); 64];
        let mut bb = ByteBuf::from_uninit_slice(&mut backing);
        let etag_str =
            carbyne_http::write_blake3_etag(b"hello carbyne", &mut bb).map_err(|_| 390)?;
        let parsed = ETag::parse(etag_str).ok_or(391)?;
        if parsed.weak || parsed.tag.len() != 32 {
            return Err(392);
        }

        if !carbyne_http::constant_time_token_eq(b"secret-token-123", b"secret-token-123")
            || carbyne_http::constant_time_token_eq(b"secret-token-123", b"secret-token-124")
        {
            return Err(393);
        }
    }

    test_property_h1_hpack_and_router()?;
    test_fuzz_parsers()?;
    #[cfg(not(miri))]
    test_dst_swarm_and_determinism(args)?;
    #[cfg(not(miri))]
    test_m6_ws_https_and_connpool_dst()?;
    #[cfg(not(miri))]
    test_m6_https_h1_stale_retry_and_plain_ws_dst()?;
    #[cfg(not(miri))]
    test_m6_audit_async_ws_h2_and_server_dst(args)?;
    #[cfg(not(miri))]
    test_buffer_economy_dst(args)?;
    #[cfg(not(miri))]
    test_admission_dst(args)?;
    #[cfg(not(miri))]
    test_capturing_handler_dst(args)?;
    #[cfg(not(miri))]
    test_scrape_dst(args)?;
    #[cfg(not(miri))]
    test_unfinished_requests_dst(args)?;
    #[cfg(not(miri))]
    test_client_metrics_dst(args)?;
    #[cfg(not(miri))]
    test_websocket_ends_dst(args)?;
    #[cfg(not(miri))]
    http_trace::test_traced_requests_dst(args)?;
    #[cfg(not(miri))]
    http_otlp::test_otlp_exporter_dst(args)?;
    #[cfg(not(miri))]
    http_otlp::test_otlp_outage_dst(args)?;
    #[cfg(not(miri))]
    otel_env::test_otel_env(*args)?;
    #[cfg(not(miri))]
    test_tls_sni_vhosts_and_421_misdirected_dst()?;
    let _ = args;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = carbyne_sys::write_stdout_all(b"http_suite ok\n");
            0
        }
        Err(code) => carbyne_prop::fail_status("http_suite", code),
    }
}
