#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

#[cfg(not(miri))]
use core::cell::Cell;
use core::mem::MaybeUninit;
#[cfg(not(miri))]
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(miri))]
use rcore_alloc::MemoryMap;
use rcore_bytes::ByteBuf;
use rcore_http::h2::{
    FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FRAME_CONTINUATION, FRAME_DATA,
    FRAME_HEADERS, FRAME_PING, FRAME_PRIORITY, FRAME_RST_STREAM, FRAME_SETTINGS,
    FRAME_WINDOW_UPDATE, SETTING_INITIAL_WINDOW_SIZE,
};
use rcore_http::{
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
use rcore_http::{ClientRequest, HttpServer, Request, ServerConfig, http1_request, http2_request};
#[cfg(not(miri))]
use rcore_io::{IoPoolConfig, ShardId, bind_tcp_listener, open_tcp_socket};
use rcore_net::{Authority, Uri, normalize_path};
#[cfg(not(miri))]
use rcore_net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use rcore_rand::{Rng, Seed};
#[cfg(not(miri))]
use rcore_runtime::{InlineSlabConfig, ShardedConfig, ShardedRuntime};
#[cfg(not(miri))]
use rcore_sim::{SimConfig, SimEngine};
use rcore_sys::ProcessArgs;
use rcore_time::UnixTimestamp;
#[cfg(not(miri))]
use rcore_time::{Deadline, Duration, ManualClock, OsClock};

rcore_sys::entry!(main);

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

    // 3. HTTP/2 CVE & protocol error matrix (separate frame to keep stack lean).
    test_h2_cves(limits)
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
                ChunkStep::Done { consumed } => {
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
    let mut params = RouteParams::new();
    for (i, &(m, p, exp_h, exp_param)) in cases.iter().enumerate() {
        let res = r.lookup_into(m, p, &mut params);
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        check(res == RouteResult::Matched(exp_h), 440 + i as i32)?;
        if let Some((k, v)) = exp_param {
            check(params.get(k) == Some(v), 460)?;
        }
        // `lookup` must agree 100% with `lookup_into`.
        check(
            matches!(r.lookup(m, p), RouteMatch::Matched { handler, .. } if handler == exp_h),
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
fn encode_h2_upgrade_followup(tx: &mut rcore_io::IoBuf<'_>) {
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
fn encode_h2_mux_probe(tx: &mut rcore_io::IoBuf<'_>) {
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
    let mut map = MemoryMap::new(32 * 1024 * 1024, args).map_err(|_| 500)?;
    let mut arena = map.arena();
    let mut srv_arena = arena
        .split(2 * 1024 * 1024, rcore_alloc::Align::PAGE_4K)
        .map_err(|_| 500)?;

    let clock: &_ = arena
        .alloc_val(ManualClock::new(
            rcore_time::Instant::EPOCH,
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

    // Server accept loop via `HttpServer::serve_listener` (9 connections).
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            server
                .serve_listener(ctx, &listener, clock, None, Some(9), |req, res| {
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
                    let mut stream_buf = rcore_io::StreamBuf::new(rx);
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
                        io_pool.acquire_one().unwrap_or_else(|| rcore_sys::exit(99))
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

    let _ = engine.run_until(15_000_000_000, 120_000);

    // Zero-leak invariant: every single DMA buffer, connection, and H2 session MUST be reclaimed!
    check(server.active_connections() == 0, 540)?;
    check(server.active_h2_connections() == 0, 541)?;
    check(io_pool.in_use() == 0, 542)?;

    Ok((done_mask.get(), total_reqs.get()))
}

#[cfg(not(miri))]
fn test_dst_swarm_and_determinism(args: &ProcessArgs) -> Result<(), i32> {
    // 1. Multi-seed swarm with aggressive TCP splitting/coalescing + short writes.
    let seeds = [0x4854_5450_0001u64, 0x4854_5450_0002, 0x4854_5450_0003];
    let mut first_res = (0u32, 0u64);
    for (idx, &seed) in seeds.iter().enumerate() {
        let (mask, reqs) = run_dst_seed(args, seed, false)?;
        if mask != 0x1FF {
            let mut m = rcore_bytes::InlineStr::<64>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut m,
                format_args!("dst seed {idx} mask=0x{mask:x} reqs={reqs}\n"),
            );
            let _ = rcore_sys::write_stderr_all(m.as_bytes());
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

// =============================================================================
// 5. Real Linux io_uring TCP Loopback End-to-End Test
// =============================================================================

#[cfg(not(miri))]
fn test_real_linux_uring_e2e(args: &ProcessArgs) -> Result<(), i32> {
    static E2E_SHUTDOWN: AtomicBool = AtomicBool::new(false);
    E2E_SHUTDOWN.store(false, Ordering::Release);

    let clock = OsClock::from_args(*args);
    let mut cfg = ShardedConfig::for_args(args, Seed::from_u64(0xE2E0_2026));
    cfg.max_shards = Some(1);
    cfg.shard_arena_bytes = 8 * 1024 * 1024;
    cfg.io_pool = Some(IoPoolConfig::page_4k(64, 16 * 1024));
    cfg.reactor.uring.sq_entries = 128;
    cfg.reactor.shard.max_inflight_io = 128;
    cfg.reactor.shard.max_tasks = 64;
    cfg.reactor.shard.inline_slabs = InlineSlabConfig::new(32, 32, 16);

    let mut out_map = MemoryMap::new(64 * 1024, args).map_err(|_| 600)?;
    let mut out_arena = out_map.arena();

    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let res = ShardedRuntime::run::<u64, u64, _>(&mut out_arena, clock, cfg, move |shard| {
        let Some(io_pool) = shard.io_pool() else {
            return Err(rcore_sys::Errno::ENOMEM);
        };
        let (listener, bound) = bind_tcp_listener(bind_addr, 64, true)?;
        let server_val = HttpServer::new_in(shard.arena_mut(), io_pool, ServerConfig::STANDARD, 8)
            .map_err(|_| rcore_sys::Errno::ENOMEM)?;
        let server: &_ = shard
            .arena_mut()
            .alloc_val(server_val)
            .map_err(|_| rcore_sys::Errno::ENOMEM)?;
        let mut r = RadixRouter::<u8, 8>::new();
        let _ = r.get("/users/:id", 1);
        let _ = r.post("/echo", 2);
        let router: &_ = shard
            .arena_mut()
            .alloc_val(r)
            .map_err(|_| rcore_sys::Errno::ENOMEM)?;
        let clock_ref: &_ = shard
            .arena_mut()
            .alloc_val(clock)
            .map_err(|_| rcore_sys::Errno::ENOMEM)?;
        let h2_cli: &mut _ = shard
            .arena_mut()
            .alloc_val(H2Connection::new(H2Role::Client, HttpLimits::STANDARD))
            .map_err(|_| rcore_sys::Errno::ENOMEM)?;
        let client_ok: &_ = shard
            .arena_mut()
            .alloc_val(Cell::new(false))
            .map_err(|_| rcore_sys::Errno::ENOMEM)?;

        let ctx = shard.reactor().ctx();

        // Spawn server listener on real Linux io_uring loopback.
        let _ = shard.spawn(async move {
            server
                .serve_listener(
                    ctx,
                    &listener,
                    clock_ref,
                    Some(&E2E_SHUTDOWN),
                    None,
                    |req, res| {
                        router.dispatch(req, res, |route, params, req, res| match route {
                            1 => {
                                res.set_status(StatusCode::OK);
                                let _ = res.write_body(params.get("id").unwrap_or("?").as_bytes());
                            }
                            2 => {
                                res.set_status(StatusCode::OK);
                                let _ = res.write_body(req.body);
                            }
                            _ => res.empty(StatusCode::NOT_FOUND),
                        });
                    },
                )
                .await;
        });

        // Spawn real kernel TCP loopback client exercising both HTTP/1.1 keep-alive and HTTP/2 reuse.
        let _ = shard.spawn(async move {
            let mut ok = false;
            if let Ok(c1) = open_tcp_socket(false)
                && ctx.connect(&c1, bound, None).await.is_ok()
            {
                let mut raw = [const { MaybeUninit::<u8>::uninit() }; 512];
                let mut body = ByteBuf::from_uninit_slice(&mut raw);
                let r1 = http1_request(
                    ctx,
                    &c1,
                    io_pool,
                    &ClientRequest::get("/users/42").host("127.0.0.1"),
                    &mut body,
                )
                .await;
                let ok1 = r1.is_ok_and(|r| r.status == StatusCode::OK) && body.as_bytes() == b"42";

                body.clear();
                let r2 = http1_request(
                    ctx,
                    &c1,
                    io_pool,
                    &ClientRequest::post("/echo", b"kernel-h1").host("127.0.0.1"),
                    &mut body,
                )
                .await;
                let ok2 =
                    r2.is_ok_and(|r| r.status == StatusCode::OK) && body.as_bytes() == b"kernel-h1";
                let _ = ctx.close_raw(c1.raw_handle(), None).await;

                if ok1
                    && ok2
                    && let Ok(c2) = open_tcp_socket(false)
                    && ctx.connect(&c2, bound, None).await.is_ok()
                {
                    body.clear();
                    let h2_r1 = http2_request(
                        ctx,
                        &c2,
                        io_pool,
                        h2_cli,
                        &ClientRequest::get("/users/99").host("127.0.0.1"),
                        &mut body,
                    )
                    .await;
                    let ok3 = h2_r1
                        .is_ok_and(|r| r.status == StatusCode::OK && r.version == Version::Http2)
                        && body.as_bytes() == b"99";

                    body.clear();
                    let h2_r2 = http2_request(
                        ctx,
                        &c2,
                        io_pool,
                        h2_cli,
                        &ClientRequest::post("/echo", b"kernel-h2").host("127.0.0.1"),
                        &mut body,
                    )
                    .await;
                    let ok4 = h2_r2.is_ok_and(|r| r.status == StatusCode::OK)
                        && body.as_bytes() == b"kernel-h2";
                    let _ = ctx.close_raw(c2.raw_handle(), None).await;
                    ok = ok3 && ok4;
                }
            }
            client_ok.set(ok);
            E2E_SHUTDOWN.store(true, Ordering::Release);
        });

        let _ = shard.run_until_done()?;
        if !client_ok.get()
            || server.active_connections() != 0
            || server.active_h2_connections() != 0
            || io_pool.in_use() != 0
        {
            return Err(rcore_sys::Errno::EIO);
        }
        Ok(1)
    });

    let allow_enosys = args.args().skip(1).any(|a| a == b"--allow-enosys");
    match res {
        Ok(_) => Ok(()),
        Err(rcore_runtime::ShardedError::Reactor {
            err: rcore_runtime::RuntimeError::UnsupportedKernel,
            ..
        }) if allow_enosys => Ok(()),
        Err(_) => Err(601),
    }
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_h1_invariants()?;
    test_hpack_and_h2_invariants()?;
    test_semantics_invariants()?;
    {
        let mut backing = [MaybeUninit::uninit(); 64];
        let mut bb = ByteBuf::from_uninit_slice(&mut backing);
        let etag_str = rcore_http::write_blake3_etag(b"hello rcore", &mut bb).map_err(|_| 390)?;
        let parsed = ETag::parse(etag_str).ok_or(391)?;
        if parsed.weak || parsed.tag.len() != 32 {
            return Err(392);
        }
        if !rcore_http::constant_time_token_eq(b"secret-token-123", b"secret-token-123")
            || rcore_http::constant_time_token_eq(b"secret-token-123", b"secret-token-124")
        {
            return Err(393);
        }
    }
    test_property_h1_hpack_and_router()?;
    test_fuzz_parsers()?;
    #[cfg(not(miri))]
    test_dst_swarm_and_determinism(args)?;
    #[cfg(not(miri))]
    test_real_linux_uring_e2e(args)?;
    let _ = args;
    Ok(())
}

fn main(args: ProcessArgs) -> i32 {
    match run(&args) {
        Ok(()) => {
            let _ = rcore_sys::write_stdout_all(b"http_suite ok\n");
            0
        }
        Err(code) => {
            let mut msg = rcore_bytes::InlineStr::<48>::new();
            let _ =
                core::fmt::Write::write_fmt(&mut msg, format_args!("http_suite fail: {code}\n"));
            let _ = rcore_sys::write_stderr_all(msg.as_bytes());
            code
        }
    }
}
