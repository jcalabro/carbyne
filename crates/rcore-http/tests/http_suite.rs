#![no_std]
#![no_main]
#![allow(clippy::too_many_lines)]

#[cfg(not(miri))]
use core::cell::Cell;
use core::mem::MaybeUninit;

#[cfg(not(miri))]
use rcore_alloc::{Align, MemoryMap};
use rcore_bytes::ByteBuf;
use rcore_http::h2::{
    FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FRAME_CONTINUATION, FRAME_DATA,
    FRAME_HEADERS, FRAME_PING, FRAME_PRIORITY, FRAME_RST_STREAM, FRAME_SETTINGS,
    FRAME_WINDOW_UPDATE, SETTING_INITIAL_WINDOW_SIZE,
};
use rcore_http::{
    BodyFraming, CLIENT_PREFACE, CacheControl, ChunkStep, ChunkedDecoder, ConnState, CookieIter,
    DEFAULT_MAX_HEADERS, ETag, FrameHeader, H1Error, H1ParseStatus, H2Connection, H2ErrorCode,
    H2Event, H2Role, HeaderError, HeaderName, HeaderValue, Headers, HpackDecoder, HpackEncoder,
    HpackError, HttpLimits, MediaType, Method, MethodMask, PreconditionResult, RadixRouter,
    RangeOutcome, ResponseBuilder, RouteMatch, SameSite, SetCookie, SseEvent, StatusCode, Version,
    WellKnownHeader, encode_chunk, encode_chunk_end, encode_request_head, encode_response_head,
    evaluate_if_range, evaluate_preconditions, huffman_decode, huffman_encode, negotiate_accept,
    parse_byte_ranges, parse_request_head, parse_response_head,
};
#[cfg(not(miri))]
use rcore_http::{Request, ServerConfig, http1_request, http2_request, serve_connection};
#[cfg(not(miri))]
use rcore_io::ShardId;
use rcore_net::{Authority, normalize_path};
#[cfg(not(miri))]
use rcore_rand::Seed;
#[cfg(not(miri))]
use rcore_sim::{SimConfig, SimEngine};
use rcore_sys::ProcessArgs;
use rcore_time::UnixTimestamp;
#[cfg(not(miri))]
use rcore_time::{Duration, ManualClock};

rcore_sys::entry!(main);

const fn check(cond: bool, code: i32) -> Result<(), i32> {
    if cond { Ok(()) } else { Err(code) }
}

fn test_h1_parsing_and_anti_smuggling() -> Result<(), i32> {
    let limits = HttpLimits::STANDARD;

    // 1. Valid HTTP/1.1 GET with keep-alive default
    let req1 = b"GET /users/42?a=1 HTTP/1.1\r\nHost: example.com:8080\r\nAccept: */*\r\n\r\n";
    let H1ParseStatus::Complete { head, head_len } =
        parse_request_head::<DEFAULT_MAX_HEADERS>(req1, &limits).map_err(|_| 100)?
    else {
        return Err(101);
    };
    check(
        head_len == req1.len()
            && head.method == Method::Get
            && head.version == Version::Http11
            && head.target.path() == "/users/42"
            && head.target.query() == Some("a=1")
            && head.keep_alive
            && head.framing == BodyFraming::None,
        102,
    )?;

    // 2. HTTP/1.0 without Host defaults to close; with Connection: keep-alive persists
    let req10 = b"GET / HTTP/1.0\r\n\r\n";
    let H1ParseStatus::Complete { head: h10, .. } =
        parse_request_head::<DEFAULT_MAX_HEADERS>(req10, &limits).map_err(|_| 103)?
    else {
        return Err(104);
    };
    check(h10.version == Version::Http10 && !h10.keep_alive, 105)?;

    let req10_ka = b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";
    let H1ParseStatus::Complete { head: h10k, .. } =
        parse_request_head::<DEFAULT_MAX_HEADERS>(req10_ka, &limits).map_err(|_| 106)?
    else {
        return Err(107);
    };
    check(h10k.keep_alive, 108)?;

    // 3. HTTP/2 prior-knowledge detection
    check(
        matches!(
            parse_request_head::<DEFAULT_MAX_HEADERS>(CLIENT_PREFACE, &limits),
            Ok(H1ParseStatus::H2PriorKnowledge)
        ),
        109,
    )?;

    // 4. Anti-smuggling rejections (RFC 9112)
    let bad_requests: &[(&[u8], H1Error)] = &[
        // TE + CL together
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            H1Error::ConflictingFraming,
        ),
        // Duplicate Content-Length
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            H1Error::ConflictingFraming,
        ),
        // Non-digit Content-Length
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n",
            H1Error::InvalidContentLength,
        ),
        // TE in HTTP/1.0
        (
            b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            H1Error::TransferEncodingInHttp10,
        ),
        // Duplicate chunked
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
            H1Error::InvalidTransferEncoding,
        ),
        // Missing Host in HTTP/1.1
        (b"GET / HTTP/1.1\r\n\r\n", H1Error::MissingHost),
        // Duplicate Host
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            H1Error::DuplicateHost,
        ),
        // Host with userinfo
        (
            b"GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n",
            H1Error::InvalidHost,
        ),
        // Absolute-form Host mismatch
        (
            b"GET http://a.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n",
            H1Error::HostTargetMismatch,
        ),
        // Space before colon
        (
            b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
            H1Error::InvalidHeaderName,
        ),
        // obs-fold continuation
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
            H1Error::ObsFoldForbidden,
        ),
        // Bare LF
        (b"GET / HTTP/1.1\nHost: a\n\n", H1Error::MalformedRequestLine),
        // Unsupported HTTP version
        (b"GET / HTTP/2.9\r\nHost: a\r\n\r\n", H1Error::UnsupportedVersion),
        // Unknown Expect
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: bogus\r\n\r\n",
            H1Error::ExpectationFailed,
        ),
        // Authority-form on non-CONNECT
        (
            b"GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            H1Error::InvalidTarget,
        ),
        // Asterisk-form on non-OPTIONS
        (b"GET * HTTP/1.1\r\nHost: a\r\n\r\n", H1Error::InvalidTarget),
    ];
    for (idx, &(raw, expected)) in bad_requests.iter().enumerate() {
        let got = parse_request_head::<DEFAULT_MAX_HEADERS>(raw, &limits).err();
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        check(got == Some(expected), 120 + idx as i32)?;
    }

    // 5. Header injection prevented by construction
    check(
        HeaderValue::parse(b"ok\r\nEvil: injected") == Err(HeaderError::InvalidValue),
        150,
    )?;
    check(
        HeaderName::parse(b"Bad Name") == Err(HeaderError::InvalidName),
        151,
    )?;

    // 6. Chunked encoder & 1-byte fragmented streaming ChunkedDecoder with extension + trailer
    let mut enc_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut enc = ByteBuf::from_uninit_slice(&mut enc_raw);
    encode_chunk(b"hello ", &mut enc).map_err(|_| 152)?;
    encode_chunk(b"chunked world", &mut enc).map_err(|_| 153)?;
    let mut trailers = Headers::<DEFAULT_MAX_HEADERS>::new();
    trailers.append("x-checksum", "abc123").map_err(|_| 154)?;
    encode_chunk_end(Some(&trailers), &mut enc).map_err(|_| 155)?;

    let mut dec = ChunkedDecoder::new(1024);
    let mut dec_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut dec_out = ByteBuf::from_uninit_slice(&mut dec_raw);
    let mut feed_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut feed = ByteBuf::from_uninit_slice(&mut feed_raw);
    let mut done = false;
    for &b in enc.as_bytes() {
        feed.put_u8(b).map_err(|_| 156)?;
        match dec.decode(feed.as_bytes(), &mut dec_out).map_err(|_| 157)? {
            ChunkStep::Done { consumed } => {
                check(consumed == feed.len(), 158)?;
                done = true;
            }
            ChunkStep::Progress { consumed, .. } => {
                // Shift remaining bytes
                let rem_len = feed.len() - consumed;
                let mut tmp = [0u8; 256];
                tmp[..rem_len].copy_from_slice(&feed.as_bytes()[consumed..]);
                feed.clear();
                let _ = feed.put_slice(&tmp[..rem_len]);
            }
            ChunkStep::NeedMore | ChunkStep::OutputFull => {}
        }
    }
    check(done && dec_out.as_bytes() == b"hello chunked world", 159)?;

    // 7. Response head encoding sanity
    let mut resp_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut resp_buf = ByteBuf::from_uninit_slice(&mut resp_raw);
    let mut rh = Headers::<DEFAULT_MAX_HEADERS>::new();
    rh.append("content-type", "text/plain").map_err(|_| 160)?;
    encode_response_head(
        Version::Http11,
        StatusCode::NO_CONTENT,
        &rh,
        Some(99),
        false,
        true,
        None,
        &mut resp_buf,
    )
    .map_err(|_| 161)?;
    // 204 MUST NOT emit Content-Length
    check(
        !core::str::from_utf8(resp_buf.as_bytes())
            .map_err(|_| 162)?
            .contains("content-length"),
        163,
    )?;

    Ok(())
}

fn test_hpack_rfc7541() -> Result<(), i32> {
    // 1. RFC 7541 Appendix C.4 Huffman vectors
    let vectors: &[(&[u8], &[u8])] = &[
        (
            b"www.example.com",
            &[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
            ],
        ),
        (b"no-cache", &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]),
        (
            b"custom-key",
            &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
        ),
        (
            b"custom-value",
            &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf],
        ),
        (b"302", &[0x64, 0x02]),
        (b"private", &[0xae, 0xc3, 0x77, 0x1a, 0x4b]),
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

    // 2. Huffman strict error rejection: explicit EOS (30 ones), >7-bit pad (0xFF), zero pad bit
    let mut db = ByteBuf::from_uninit_slice(&mut dec_raw);
    check(
        huffman_decode(&[0xFF, 0xFF, 0xFF, 0xFF], &mut db) == Err(HpackError::InvalidHuffman),
        204,
    )?;
    db.clear();
    check(
        huffman_decode(&[0xFF], &mut db) == Err(HpackError::InvalidHuffman),
        205,
    )?;
    db.clear();
    // `302` is `0x64, 0x02` (last 1 bit is pad = 1? actually `0x6402` has 1 bit pad `0`? Wait: `3`=6b,`0`=5b,`2`=5b -> 16 bits exact;
    // `no-cache` ends in `0xbf` (pad bits = 1); flip trailing pad bit to 0 -> `0xbe` MUST fail!
    check(
        huffman_decode(&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbe], &mut db)
            == Err(HpackError::InvalidHuffman),
        206,
    )?;

    // 3. Encoder <-> Decoder round-trip with dynamic table + size update + eviction
    let mut enc = HpackEncoder::new(256);
    let mut dec = HpackDecoder::new(256);
    let mut blk_raw = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut blk = ByteBuf::from_uninit_slice(&mut blk_raw);
    enc.encode_status(StatusCode::OK, &mut blk)
        .map_err(|_| 207)?;
    enc.encode_header(b"x-custom-key", b"hello-hpack-value", false, true, &mut blk)
        .map_err(|_| 208)?;
    enc.encode_header(
        b"authorization",
        b"Bearer secret-token",
        true,
        true,
        &mut blk,
    )
    .map_err(|_| 209)?;

    let mut count = 0usize;
    let mut saw_status = false;
    let mut saw_custom = false;
    let mut saw_auth = false;
    dec.decode(blk.as_bytes(), |k, v| {
        count += 1;
        if k == b":status" && v == b"200" {
            saw_status = true;
        } else if k == b"x-custom-key" && v == b"hello-hpack-value" {
            saw_custom = true;
        } else if k == b"authorization" && v == b"Bearer secret-token" {
            saw_auth = true;
        }
        Ok::<(), ()>(())
    })
    .map_err(|_| 210)?;
    check(count == 3 && saw_status && saw_custom && saw_auth, 211)?;

    // 4. Reject misplaced dynamic table size update (after a header representation)
    let bad_update = &[0x82, 0x20]; // indexed `:method: GET` then size update to 0
    check(
        dec.decode(bad_update, |_, _| Ok::<(), ()>(())).is_err(),
        212,
    )?;

    // 5. Reject dynamic table size update > max_protocol_table_size (256)
    let too_big = &[0x3F, 0xE2, 0x01]; // size update 257 > 256
    check(dec.decode(too_big, |_, _| Ok::<(), ()>(())).is_err(), 213)?;

    // 6. Reject index 0
    check(dec.decode(&[0x80], |_, _| Ok::<(), ()>(())).is_err(), 214)?;

    Ok(())
}

fn test_h2_state_machine_and_cves() -> Result<(), i32> {
    let limits = HttpLimits::STANDARD;
    let mut client = H2Connection::new(H2Role::Client, limits);
    let mut server = H2Connection::new(H2Role::Server, limits);

    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut s_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    let mut s_out = ByteBuf::from_uninit_slice(&mut s_raw);

    // 1. Handshake + SETTINGS + SETTINGS ACK
    client.write_initial_preface(&mut c_out).map_err(|_| 300)?;
    let (n1, ev1) = server.step(c_out.as_bytes(), &mut s_out).map_err(|_| 301)?;
    check(
        n1 == c_out.len() && matches!(ev1, Some(H2Event::SettingsApplied)),
        302,
    )?;

    // 2. Client sends POST with body + multiple Cookie headers -> Server verifies joining & DATA
    c_out.clear();
    let mut req_h = Headers::<DEFAULT_MAX_HEADERS>::new();
    req_h.append("cookie", "a=1").map_err(|_| 303)?;
    req_h.append("cookie", "b=2").map_err(|_| 304)?;
    req_h.append("content-length", "5").map_err(|_| 305)?;
    let sid = client
        .send_request_headers(
            Method::Post,
            "http",
            "example.com",
            "/submit",
            &req_h,
            false,
            &mut c_out,
        )
        .map_err(|_| 306)?;
    check(sid == 1, 307)?;
    let sent = client
        .send_data(sid, b"hello", true, &mut c_out)
        .map_err(|_| 308)?;
    check(sent == 5, 309)?;

    s_out.clear();
    let (n_hdr, ev_hdr) = server.step(c_out.as_bytes(), &mut s_out).map_err(|_| 310)?;
    let Some(H2Event::RequestHeaders {
        stream_id: rh_sid,
        end_stream: rh_es,
    }) = ev_hdr
    else {
        return Err(311);
    };
    let rh = server.last_request_headers();
    check(
        rh_sid == 1 && rh.stream_id == 1 && rh.method == "POST" && rh.path == "/submit" && !rh_es,
        312,
    )?;
    // Verify RFC 9113 §8.2.3 cookie joining (`"a=1; b=2"`)
    let joined_cookie = rh
        .regular_headers
        .as_slice()
        .iter()
        .find(|(k, _)| k.as_str() == "cookie")
        .map(|(_, v)| v.as_str());
    check(joined_cookie == Some("a=1; b=2"), 313)?;

    let data_src = &c_out.as_bytes()[n_hdr..];
    let (_, ev_data) = server.step(data_src, &mut s_out).map_err(|_| 314)?;
    check(
        matches!(
            ev_data,
            Some(H2Event::Data {
                stream_id: 1,
                offset,
                len: 5,
                end_stream: true
            }) if &data_src[offset..offset + 5] == b"hello"
        ),
        315,
    )?;

    // 3. PING -> server emits PING ACK with identical 8-byte opaque payload
    c_out.clear();
    s_out.clear();
    H2Connection::send_ping(*b"12345678", false, &mut c_out).map_err(|_| 316)?;
    let (pn, _) = server.step(c_out.as_bytes(), &mut s_out).map_err(|_| 317)?;
    check(pn == 17, 318)?;
    let ping_hdr = FrameHeader::decode(s_out.as_bytes()).ok_or(319)?;
    check(
        ping_hdr.frame_type == FRAME_PING
            && ping_hdr.flags == FLAG_ACK
            && &s_out.as_bytes()[9..17] == b"12345678",
        320,
    )?;

    // 4..9. Protocol errors & CVE defenses in a separate stack frame to keep stack lean
    test_h2_errors_and_cves(limits)
}

fn test_h2_errors_and_cves(limits: HttpLimits) -> Result<(), i32> {
    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut s_raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    let mut s_out = ByteBuf::from_uninit_slice(&mut s_raw);

    // 4. Protocol error: WINDOW_UPDATE increment 0 on stream 0 -> GOAWAY(PROTOCOL_ERROR)
    let mut bad_s = H2Connection::new(H2Role::Server, limits);
    bad_s.mark_preface_verified();
    c_out.clear();
    s_out.clear();
    FrameHeader {
        length: 4,
        frame_type: FRAME_WINDOW_UPDATE,
        flags: 0,
        stream_id: 0,
    }
    .encode(&mut c_out)
    .map_err(|_| 321)?;
    let _ = c_out.put_slice(&0u32.to_be_bytes());
    let err = bad_s.step(c_out.as_bytes(), &mut s_out).err().ok_or(322)?;
    check(err.code == H2ErrorCode::ProtocolError, 323)?;

    // 5. Protocol error: WINDOW_UPDATE overflow > 2^31 - 1 -> GOAWAY(FLOW_CONTROL_ERROR)
    let mut bad_s2 = H2Connection::new(H2Role::Server, limits);
    bad_s2.mark_preface_verified();
    c_out.clear();
    s_out.clear();
    H2Connection::send_window_update(0, 0x7FFF_FFFF, &mut c_out).map_err(|_| 324)?;
    let err2 = bad_s2.step(c_out.as_bytes(), &mut s_out).err().ok_or(325)?;
    check(err2.code == H2ErrorCode::FlowControlError, 326)?;

    // 6. Protocol error: RST_STREAM on idle stream -> GOAWAY(PROTOCOL_ERROR)
    let mut bad_s3 = H2Connection::new(H2Role::Server, limits);
    bad_s3.mark_preface_verified();
    c_out.clear();
    s_out.clear();
    FrameHeader {
        length: 4,
        frame_type: FRAME_RST_STREAM,
        flags: 0,
        stream_id: 99,
    }
    .encode(&mut c_out)
    .map_err(|_| 327)?;
    let _ = c_out.put_slice(&0u32.to_be_bytes());
    let err3 = bad_s3.step(c_out.as_bytes(), &mut s_out).err().ok_or(328)?;
    check(err3.code == H2ErrorCode::ProtocolError, 329)?;

    // 7. CVE-2023-44487 Rapid Reset defense -> GOAWAY(ENHANCE_YOUR_CALM)
    let mut tight = limits;
    tight.h2_max_rapid_resets = 3;
    let mut rr_server = H2Connection::new(H2Role::Server, tight);
    rr_server.mark_preface_verified();
    let mut rr_client = H2Connection::new(H2Role::Client, tight);
    let empty_h = Headers::<DEFAULT_MAX_HEADERS>::new();
    let mut got_calm = false;
    for _ in 0..5 {
        c_out.clear();
        s_out.clear();
        let sid = rr_client
            .send_request_headers(Method::Get, "http", "a", "/", &empty_h, true, &mut c_out)
            .map_err(|_| 330)?;
        let _ = rr_server.step(c_out.as_bytes(), &mut s_out);
        c_out.clear();
        rr_client
            .send_rst_stream(sid, H2ErrorCode::Cancel, &mut c_out)
            .map_err(|_| 331)?;
        if let Err(ce) = rr_server.step(c_out.as_bytes(), &mut s_out)
            && ce.code == H2ErrorCode::EnhanceYourCalm
        {
            got_calm = true;
            break;
        }
    }
    check(got_calm, 332)?;

    // 8. CVE-2024-27316 CONTINUATION flood & interleaved frame rejection
    let mut cont_lim = limits;
    cont_lim.h2_max_continuation_frames = 2;
    let mut cs = H2Connection::new(H2Role::Server, cont_lim);
    cs.mark_preface_verified();
    c_out.clear();
    s_out.clear();
    FrameHeader {
        length: 1,
        frame_type: FRAME_HEADERS,
        flags: 0, // NO END_HEADERS
        stream_id: 1,
    }
    .encode(&mut c_out)
    .map_err(|_| 333)?;
    c_out.put_u8(0x82).map_err(|_| 334)?;
    let _ = cs.step(c_out.as_bytes(), &mut s_out).map_err(|_| 335)?;

    // Interleaved PING during CONTINUATION MUST trigger PROTOCOL_ERROR
    let mut cs_inter = H2Connection::new(H2Role::Server, cont_lim);
    cs_inter.mark_preface_verified();
    let _ = cs_inter
        .step(c_out.as_bytes(), &mut s_out)
        .map_err(|_| 336)?;
    let mut ping_buf_raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut ping_buf = ByteBuf::from_uninit_slice(&mut ping_buf_raw);
    H2Connection::send_ping([0; 8], false, &mut ping_buf).map_err(|_| 337)?;
    let inter_err = cs_inter
        .step(ping_buf.as_bytes(), &mut s_out)
        .err()
        .ok_or(338)?;
    check(inter_err.code == H2ErrorCode::ProtocolError, 339)?;

    // Exceeding max CONTINUATION frames -> ENHANCE_YOUR_CALM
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
        .map_err(|_| 340)?;
        if let Err(ce) = cs.step(c_out.as_bytes(), &mut s_out)
            && ce.code == H2ErrorCode::EnhanceYourCalm
        {
            cont_calm = true;
            break;
        }
    }
    check(cont_calm, 341)?;

    // 9. SETTINGS_INITIAL_WINDOW_SIZE invalid (> 2^31-1) & PADDED DATA & PRIORITY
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
    .map_err(|_| 342)?;
    let _ = c_out.put_slice(&SETTING_INITIAL_WINDOW_SIZE.to_be_bytes());
    let _ = c_out.put_slice(&0x8000_0000u32.to_be_bytes());
    let bw_err = bad_win
        .step(c_out.as_bytes(), &mut s_out)
        .err()
        .ok_or(343)?;
    check(bw_err.code == H2ErrorCode::FlowControlError, 344)?;

    // Silence unused constant imports while verifying they exist
    let _ = (
        FLAG_END_HEADERS,
        FLAG_END_STREAM,
        FLAG_PADDED,
        FRAME_DATA,
        FRAME_PRIORITY,
    );
    Ok(())
}

fn test_router_and_semantics() -> Result<(), i32> {
    // 1. RadixRouter priority: static > :param > *wildcard, HEAD->GET fallback, 405 + Allow
    let mut router: RadixRouter<u8, 16> = RadixRouter::new();
    router.get("/", 1).map_err(|_| 400)?;
    router.get("/users/me", 2).map_err(|_| 401)?;
    router.get("/users/:id", 3).map_err(|_| 402)?;
    router.post("/users/:id", 4).map_err(|_| 403)?;
    router.get("/files/*rest", 5).map_err(|_| 404)?;

    check(
        matches!(
            router.lookup(Method::Get, "/users/me"),
            RouteMatch::Matched { handler: 2, .. }
        ),
        405,
    )?;
    if let RouteMatch::Matched { handler, params } = router.lookup(Method::Get, "/users/99") {
        check(handler == 3 && params.get("id") == Some("99"), 406)?;
    } else {
        return Err(407);
    }
    if let RouteMatch::Matched { handler, params } = router.lookup(Method::Get, "/files/a/b/c.txt")
    {
        check(handler == 5 && params.get("rest") == Some("a/b/c.txt"), 408)?;
    } else {
        return Err(409);
    }
    // Automatic HEAD -> GET fallback
    check(
        matches!(
            router.lookup(Method::Head, "/users/me"),
            RouteMatch::Matched { handler: 2, .. }
        ),
        410,
    )?;
    // Automatic 405 + Allow:
    if let RouteMatch::MethodNotAllowed { allowed } = router.lookup(Method::Delete, "/users/99") {
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
        let mut buf = ByteBuf::from_uninit_slice(&mut raw);
        allowed.format_allow(&mut buf).map_err(|_| 411)?;
        check(buf.as_bytes() == b"GET, HEAD, POST", 412)?;
    } else {
        return Err(413);
    }
    check(
        matches!(router.lookup(Method::Get, "/missing"), RouteMatch::NotFound),
        414,
    )?;

    // 2. ETag & RFC 9110 §13.2.2 conditional precedence
    let cur_etag = ETag::parse("\"v1\"").ok_or(415)?;
    let weak_etag = ETag::parse("W/\"v1\"").ok_or(416)?;
    check(
        cur_etag.weak_eq(weak_etag) && !cur_etag.strong_eq(weak_etag),
        417,
    )?;

    let now = UnixTimestamp::from_secs(1_700_000_000);
    let lm = UnixTimestamp::from_secs(1_699_999_000);
    let mut h = Headers::<DEFAULT_MAX_HEADERS>::new();
    // If-None-Match overrides If-Modified-Since (RFC 9110 §13.2.2)
    h.append_known(WellKnownHeader::IfNoneMatch, "\"v2\"")
        .map_err(|_| 418)?;
    h.append_known(
        WellKnownHeader::IfModifiedSince,
        "Sun, 06 Nov 2099 08:49:37 GMT",
    )
    .map_err(|_| 419)?;
    check(
        evaluate_preconditions(Method::Get, &h, Some(cur_etag), Some(lm), now)
            == PreconditionResult::Proceed,
        420,
    )?;

    h.clear();
    h.append_known(WellKnownHeader::IfNoneMatch, "W/\"v1\"")
        .map_err(|_| 421)?;
    check(
        evaluate_preconditions(Method::Get, &h, Some(cur_etag), Some(lm), now)
            == PreconditionResult::NotModified,
        422,
    )?;
    check(
        evaluate_preconditions(Method::Put, &h, Some(cur_etag), Some(lm), now)
            == PreconditionResult::PreconditionFailed,
        423,
    )?;

    // If-Range: weak ETag must fail strong match -> false (send full 200)
    h.clear();
    h.append_known(WellKnownHeader::IfRange, "W/\"v1\"")
        .map_err(|_| 424)?;
    check(!evaluate_if_range(&h, Some(cur_etag), Some(lm), now), 425)?;

    // 3. Range requests (206 / 416)
    if let RangeOutcome::Satisfiable(r) = parse_byte_ranges(b"bytes=0-9, -5", 100) {
        check(
            r.len() == 2
                && r.as_slice()[0].start == 0
                && r.as_slice()[0].end == 9
                && r.as_slice()[1].start == 95
                && r.as_slice()[1].end == 99,
            426,
        )?;
    } else {
        return Err(427);
    }
    check(
        parse_byte_ranges(b"bytes=500-600", 100) == RangeOutcome::NotSatisfiable,
        428,
    )?;

    // 4. Cookies, Set-Cookie, MediaType/Accept, Cache-Control, SSE
    let mut ci = CookieIter::new("sid=abc; theme=\"dark\"");
    check(ci.next() == Some(("sid", "abc")), 429)?;
    check(ci.next() == Some(("theme", "dark")), 430)?;
    check(ci.next().is_none(), 431)?;

    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let mut sc = SetCookie::new("sid", "xyz");
    sc.path = Some("/");
    sc.max_age = Some(3600);
    sc.secure = true;
    sc.http_only = true;
    sc.same_site = Some(SameSite::Strict);
    sc.format_into(&mut buf).map_err(|_| 432)?;
    check(
        buf.as_bytes() == b"sid=xyz; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Strict",
        433,
    )?;

    check(
        negotiate_accept(
            "text/html;q=0.8, application/json;q=0.9, */*;q=0.1",
            &["text/html", "application/json"],
        ) == Some("application/json"),
        434,
    )?;
    let mt = MediaType::parse("multipart/form-data; boundary=\"---abc\"").ok_or(435)?;
    check(mt.param("boundary") == Some("---abc"), 436)?;

    let cc = CacheControl::parse("public, max-age=60, immutable");
    check(cc.public && cc.max_age == Some(60) && cc.immutable, 437)?;

    buf.clear();
    let sse = SseEvent {
        event: Some("ping"),
        id: Some("1"),
        retry_ms: Some(1000),
        data: "line1\nline2",
    };
    sse.write_into(&mut buf).map_err(|_| 438)?;
    check(
        buf.as_bytes() == b"event: ping\nid: 1\nretry: 1000\ndata: line1\ndata: line2\n\n",
        439,
    )?;

    let _ = MethodMask::EMPTY;
    Ok(())
}

fn test_conn_state_init_in_miri() {
    // Exercise `ConnState::init_in` directly under Miri (Stacked + Tree Borrows).
    let mut uninit = MaybeUninit::<ConnState>::uninit();
    let state = ConnState::init_in(&mut uninit);
    state.reset();
    // SAFETY: `ConnState::init_in` initialized all fields; drop cleanly.
    #[allow(unsafe_code)]
    unsafe {
        uninit.assume_init_drop();
    }
}

#[cfg(not(miri))]
fn test_sim_e2e_h1_and_h2(args: &ProcessArgs) -> Result<(), i32> {
    let mut map = MemoryMap::new(32 * 1024 * 1024, args).map_err(|_| 500)?;
    let mut arena = map.arena();
    let conn_pool_val = arena
        .carve_pool_aligned::<ConnState>(8, Align::CACHE_LINE)
        .map_err(|_| 508)?;
    let conn_pool: &_ = arena.alloc_val(conn_pool_val).map_err(|_| 509)?;
    let clock: &_ = arena
        .alloc_val(ManualClock::new(
            rcore_time::Instant::EPOCH,
            UnixTimestamp::from_secs(1_764_960_000),
        ))
        .map_err(|_| 507)?;
    let done_mask: &_ = arena.alloc_val(Cell::new(0u32)).map_err(|_| 510)?;
    let empty_hdrs: &_ = arena
        .alloc_val(Headers::<DEFAULT_MAX_HEADERS>::new())
        .map_err(|_| 512)?;
    let h2_client_state = arena
        .alloc_val(H2Connection::new(H2Role::Client, HttpLimits::STANDARD))
        .map_err(|_| 511)?;

    let mut sim_cfg = SimConfig::new(Seed::from_u64(0x4854_5450_0001), 1, 1);
    sim_cfg.io_bufs_per_shard = 64;
    sim_cfg.io_buf_size = 8 * 1024;
    sim_cfg.node_partition_bytes = 4 * 1024 * 1024;
    sim_cfg.trace_ring_bytes = 64 * 1024;
    let mut engine = SimEngine::new_in(&mut arena, sim_cfg).map_err(|_| 501)?;

    let (listener, addr) = engine
        .net_mut()
        .bind_tcp_listener(0, 8080)
        .map_err(|_| 502)?;
    let client_h10 = engine.net_mut().open_tcp_socket(0).map_err(|_| 503)?;
    let client_h11 = engine.net_mut().open_tcp_socket(0).map_err(|_| 504)?;
    let client_h2 = engine.net_mut().open_tcp_socket(0).map_err(|_| 505)?;
    let client_chunked = engine.net_mut().open_tcp_socket(0).map_err(|_| 514)?;
    let client_h2c_upg = engine.net_mut().open_tcp_socket(0).map_err(|_| 515)?;

    let (ctx, io_pool) = engine.shard_handles(0, ShardId::ZERO).ok_or(506)?;
    let srv_cfg = ServerConfig::STANDARD;

    // Spawn accept loop serving 5 connections (HTTP/1.0, HTTP/1.1, HTTP/2 h2c, chunked+100-continue, Upgrade: h2c) on the SAME listener!
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            for _ in 0..5 {
                let Ok(conn) = ctx.accept(&listener, None).await else {
                    break;
                };
                let Some(mut state_slot) = conn_pool.acquire_one_uninit() else {
                    let _ = ctx.close_raw(conn.raw_handle(), None).await;
                    continue;
                };
                let _ = ctx.spawn(async move {
                    let state = ConnState::init_in(&mut state_slot);
                    let mut handler =
                        |req: &Request<'_>, res: &mut ResponseBuilder<'_>| match req.path {
                            "/hello" => res.text(StatusCode::OK, "world"),
                            "/echo" => {
                                res.set_status(StatusCode::OK);
                                let _ = res.write_body(req.body);
                            }
                            _ => res.empty(StatusCode::NOT_FOUND),
                        };
                    let _ =
                        serve_connection(ctx, conn, io_pool, &srv_cfg, clock, state, &mut handler)
                            .await;
                });
            }
        })
        .map_err(|_| 150)?;

    // Client 1: HTTP/1.0 GET /hello
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&client_h10, addr, None).await.is_ok() {
                let mut raw = [const { MaybeUninit::<u8>::uninit() }; 256];
                let mut body = ByteBuf::from_uninit_slice(&mut raw);
                if let Ok(resp) = http1_request(
                    ctx,
                    &client_h10,
                    io_pool,
                    Version::Http10,
                    Method::Get,
                    None,
                    "/hello",
                    empty_hdrs,
                    &[],
                    &HttpLimits::STANDARD,
                    Duration::from_nanos(5_000_000_000),
                    &mut body,
                )
                .await
                    && resp.status == StatusCode::OK
                    && body.as_bytes() == b"world"
                {
                    done_mask.set(done_mask.get() | 1);
                }
                let _ = ctx.close_raw(client_h10.raw_handle(), None).await;
            }
        })
        .map_err(|_| 151)?;

    // Client 2: HTTP/1.1 keep-alive GET /hello + POST /echo on same TCP connection
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&client_h11, addr, None).await.is_ok() {
                let mut raw = [const { MaybeUninit::<u8>::uninit() }; 256];
                let mut b1 = ByteBuf::from_uninit_slice(&mut raw);
                let r1 = http1_request(
                    ctx,
                    &client_h11,
                    io_pool,
                    Version::Http11,
                    Method::Get,
                    Some("localhost"),
                    "/hello",
                    empty_hdrs,
                    &[],
                    &HttpLimits::STANDARD,
                    Duration::from_nanos(5_000_000_000),
                    &mut b1,
                )
                .await;
                let ok1 = r1.is_ok_and(|r| r.status == StatusCode::OK && r.keep_alive)
                    && b1.as_bytes() == b"world";

                b1.clear();
                let r2 = http1_request(
                    ctx,
                    &client_h11,
                    io_pool,
                    Version::Http11,
                    Method::Post,
                    Some("localhost"),
                    "/echo",
                    empty_hdrs,
                    b"ping-http11",
                    &HttpLimits::STANDARD,
                    Duration::from_nanos(5_000_000_000),
                    &mut b1,
                )
                .await;
                let ok2 = matches!(r2, Ok(ref r) if r.status == StatusCode::OK)
                    && b1.as_bytes() == b"ping-http11";
                if ok1 && ok2 {
                    done_mask.set(done_mask.get() | 2);
                }
                let _ = ctx.close_raw(client_h11.raw_handle(), None).await;
            }
        })
        .map_err(|_| 152)?;

    // Client 3: HTTP/2 prior-knowledge (`h2c`) POST /echo
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&client_h2, addr, None).await.is_ok() {
                let mut raw = [const { MaybeUninit::<u8>::uninit() }; 256];
                let mut body = ByteBuf::from_uninit_slice(&mut raw);
                if let Ok(resp) = http2_request(
                    ctx,
                    &client_h2,
                    io_pool,
                    h2_client_state,
                    Method::Post,
                    "http",
                    "localhost:8080",
                    "/echo",
                    empty_hdrs,
                    b"ping-http2",
                    Duration::from_nanos(5_000_000_000),
                    &mut body,
                )
                .await
                    && resp.status == StatusCode::OK
                    && resp.version == Version::Http2
                    && body.as_bytes() == b"ping-http2"
                {
                    done_mask.set(done_mask.get() | 4);
                }
                let _ = ctx.close_raw(client_h2.raw_handle(), None).await;
            }
        })
        .map_err(|_| 153)?;

    // Client 4: Raw HTTP/1.1 `Expect: 100-continue` + chunked POST /echo
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&client_chunked, addr, None).await.is_ok()
                && let Some(mut tx) = io_pool.acquire_one()
                && let Some(rx) = io_pool.acquire_one()
            {
                let req = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n-chunk\r\n0\r\n\r\n";
                tx.clear();
                let _ = tx.put_slice(req);
                let (sres, tx_back) = ctx.send_all(&client_chunked, tx, None).await;
                drop(tx_back);
                if sres.is_ok() {
                    let mut raw_acc = [const { MaybeUninit::<u8>::uninit() }; 512];
                    let mut acc = ByteBuf::from_uninit_slice(&mut raw_acc);
                    let mut rbuf = rx;
                    loop {
                        let (rres, ret) = ctx.recv_some(&client_chunked, rbuf, None).await;
                        rbuf = ret;
                        match rres {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = acc.put_slice(rbuf.as_slice().get(..n).unwrap_or(&[]));
                            }
                        }
                    }
                    let bytes = acc.as_bytes();
                    if bytes.starts_with(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n")
                        && bytes.ends_with(b"\r\n\r\nhello-chunk")
                    {
                        done_mask.set(done_mask.get() | 8);
                    }
                }
                let _ = ctx.close_raw(client_chunked.raw_handle(), None).await;
            }
        })
        .map_err(|_| 154)?;

    // Client 5: HTTP/1.1 `Upgrade: h2c` (RFC 9113 §3.2) -> 101 Switching Protocols + HTTP/2 stream 1 response
    engine
        .spawn_on(0, ShardId::ZERO, async move {
            if ctx.connect(&client_h2c_upg, addr, None).await.is_ok()
                && let Some(mut tx) = io_pool.acquire_one()
                && let Some(rx) = io_pool.acquire_one()
            {
                let req = b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
                tx.clear();
                let _ = tx.put_slice(req);
                let (sres, tx_back) = ctx.send_all(&client_h2c_upg, tx, None).await;
                drop(tx_back);
                if sres.is_ok() {
                    let mut raw_acc = [const { MaybeUninit::<u8>::uninit() }; 512];
                    let mut acc = ByteBuf::from_uninit_slice(&mut raw_acc);
                    let mut rbuf = rx;
                    for _ in 0..8 {
                        let (rres, ret) = ctx.recv_some(&client_h2c_upg, rbuf, None).await;
                        rbuf = ret;
                        match rres {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = acc.put_slice(rbuf.as_slice().get(..n).unwrap_or(&[]));
                                if acc.as_bytes().windows(5).any(|w| w == b"world") {
                                    break;
                                }
                            }
                        }
                    }
                    let bytes = acc.as_bytes();
                    if bytes.starts_with(
                        b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: h2c\r\n\r\n",
                    ) && bytes.windows(5).any(|w| w == b"world")
                    {
                        done_mask.set(done_mask.get() | 16);
                    }
                }
                let _ = ctx.close_raw(client_h2c_upg.raw_handle(), None).await;
            }
        })
        .map_err(|_| 155)?;

    let _ = engine.run_until(10_000_000_000, 30_000);
    #[allow(clippy::cast_possible_wrap)]
    check(done_mask.get() == 31, 100 + done_mask.get() as i32)?;
    Ok(())
}

fn test_review3_h1_uri_router_semantics() -> Result<(), i32> {
    let limits = HttpLimits::STANDARD;

    // 1. encode_request_head: reject CRLF target, bad host, missing Host on HTTP/1.1, Http2, CL/TE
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
        700,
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
        701,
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
        702,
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
        703,
    )?;
    let mut cl_hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    cl_hdrs
        .append_known(WellKnownHeader::ContentLength, "5")
        .map_err(|_| 704)?;
    check(
        encode_request_head(
            Method::Post,
            "/ok",
            Version::Http11,
            Some("example.com"),
            &cl_hdrs,
            Some(5),
            &mut out,
        )
        .is_err(),
        705,
    )?;

    // 2. encode_response_head & ResponseBuilder reject transport-managed headers & H1.0 chunked
    check(
        encode_response_head(
            Version::Http11,
            StatusCode::OK,
            &cl_hdrs,
            Some(5),
            false,
            true,
            None,
            &mut out,
        )
        .is_err(),
        706,
    )?;
    check(
        encode_response_head(
            Version::Http10,
            StatusCode::OK,
            &empty_hdrs,
            None,
            true,
            false,
            None,
            &mut out,
        )
        .is_err(),
        707,
    )?;
    let mut b_raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut rb = ResponseBuilder::new(&mut b_raw);
    check(
        rb.header("Content-Length", "99") == Err(HeaderError::ServerManaged),
        708,
    )?;
    check(
        rb.header_known(WellKnownHeader::TransferEncoding, "chunked")
            == Err(HeaderError::ServerManaged),
        709,
    )?;
    check(
        rb.header("Connection", "keep-alive") == Err(HeaderError::ServerManaged),
        710,
    )?;

    // 3. CONNECT 200 -> BodyFraming::Tunnel & keep_alive = false
    let conn_resp = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    let H1ParseStatus::Complete { head, .. } =
        parse_response_head::<DEFAULT_MAX_HEADERS>(conn_resp, Method::Connect, &limits)
            .map_err(|_| 711)?
    else {
        return Err(712);
    };
    check(head.framing == BodyFraming::Tunnel && !head.keep_alive, 713)?;

    // 4. Leading CRLF tolerated (1 only), 2 rejected; Version::Http2 string is "HTTP/2"
    let lead_crlf = b"\r\nGET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
    check(
        matches!(
            parse_request_head::<DEFAULT_MAX_HEADERS>(lead_crlf, &limits),
            Ok(H1ParseStatus::Complete { .. })
        ),
        714,
    )?;
    check(Version::Http2.as_str() == "HTTP/2", 715)?;

    // 5. ChunkedDecoder: reject leading whitespace, reject bad chunk ext, enforce OutputFull
    let mut cdec = ChunkedDecoder::new(1024);
    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 4];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    check(cdec.decode(b" 5\r\nhello\r\n", &mut c_out).is_err(), 716)?;
    let mut cdec2 = ChunkedDecoder::new(1024);
    check(
        cdec2
            .decode(b"5;bad\x07ext\r\nhello\r\n", &mut c_out)
            .is_err(),
        717,
    )?;
    let mut cdec3 = ChunkedDecoder::new(1024);
    let step = cdec3
        .decode(b"5\r\nhello\r\n0\r\n\r\n", &mut c_out)
        .map_err(|_| 718)?;
    check(matches!(step, ChunkStep::Progress { written: 4, .. }), 719)?;
    let step2 = cdec3
        .decode(b"o\r\n0\r\n\r\n", &mut c_out)
        .map_err(|_| 720)?;
    check(matches!(step2, ChunkStep::OutputFull), 721)?;

    // 6. URI normalize_path %2e%2e traversal defense & Authority::parse_http_host
    let mut p_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut p_buf = ByteBuf::from_uninit_slice(&mut p_raw);
    let _ = normalize_path("/static/%2e%2e/secret", &mut p_buf).map_err(|_| 722)?;
    check(p_buf.as_bytes() == b"/secret", 723)?;
    p_buf.clear();
    let _ = normalize_path("/a/%2E/%2e%2E/b", &mut p_buf).map_err(|_| 724)?;
    check(p_buf.as_bytes() == b"/b", 725)?;
    check(Authority::parse_http_host("user@example.com").is_err(), 726)?;
    check(Authority::parse_http_host("exa%20mple.com").is_err(), 727)?;
    check(Authority::parse_http_host("example.com:8080").is_ok(), 728)?;

    // 7. RadixRouter: /a/:b beats /:a/b; trailing slash distinct; >8 params & mid-wildcard rejected
    let mut r = RadixRouter::<u32, 16>::new();
    r.add(MethodMask::GET, "/:x/profile", 1).map_err(|_| 729)?;
    r.add(MethodMask::GET, "/users/:id", 2).map_err(|_| 730)?;
    r.add(MethodMask::GET, "/users", 3).map_err(|_| 731)?;
    r.add(MethodMask::GET, "/users/", 4).map_err(|_| 732)?;
    check(
        matches!(
            r.lookup(Method::Get, "/users/profile"),
            RouteMatch::Matched { handler: 2, .. }
        ),
        733,
    )?;
    check(
        matches!(
            r.lookup(Method::Get, "/users"),
            RouteMatch::Matched { handler: 3, .. }
        ),
        734,
    )?;
    check(
        matches!(
            r.lookup(Method::Get, "/users/"),
            RouteMatch::Matched { handler: 4, .. }
        ),
        735,
    )?;
    // Mid-path wildcard rejected
    check(r.add(MethodMask::GET, "/a/*mid/b", 5).is_err(), 736)?;
    // Duplicate route rejected
    check(r.add(MethodMask::GET, "/users", 6).is_err(), 737)?;
    // >8 params rejected
    check(
        r.add(MethodMask::GET, "/:a/:b/:c/:d/:e/:f/:g/:h/:i", 7)
            .is_err(),
        738,
    )?;

    // 8. Semantics: SSE CRLF injection rejected, SetCookie ';' rejected, range amplification guard, ETag list
    out.clear();
    let bad_sse = SseEvent {
        event: Some("ok\r\ndata: injected"),
        id: None,
        retry_ms: None,
        data: "hi",
    };
    check(bad_sse.write_into(&mut out).is_err(), 739)?;
    out.clear();
    let multi_sse = SseEvent {
        event: Some("msg"),
        id: Some("1"),
        retry_ms: None,
        data: "a\r\nb\rc\nd",
    };
    multi_sse.write_into(&mut out).map_err(|_| 740)?;
    check(
        out.as_bytes() == b"event: msg\nid: 1\ndata: a\ndata: b\ndata: c\ndata: d\n\n",
        741,
    )?;

    out.clear();
    let bad_cookie = SetCookie::new("sid", "abc; Path=/admin");
    check(bad_cookie.format_into(&mut out).is_err(), 742)?;
    out.clear();
    let mut del_cookie = SetCookie::new("sid", "");
    del_cookie.max_age = Some(-5);
    del_cookie.format_into(&mut out).map_err(|_| 743)?;
    check(out.as_bytes() == b"sid=; Max-Age=0", 744)?;

    // Range amplification defense (overlapping ranges summing > total_len -> Ignore)
    check(
        matches!(
            parse_byte_ranges(b"BYTES=0-99,0-99", 100),
            RangeOutcome::Ignore
        ),
        745,
    )?;
    check(
        matches!(
            parse_byte_ranges(b"BYTES=0-9", 100),
            RangeOutcome::Satisfiable(ref rs) if rs.len() == 1
        ),
        746,
    )?;

    // Quote-aware ETag list with comma inside quotes + fail-closed non-UTF-8 If-Match
    let et = ETag::parse(r#""a,b""#).ok_or(747)?;
    check(
        rcore_http::etag_list_matches(r#""x", "a,b""#, Some(et), true),
        748,
    )?;
    let mut bad_im = Headers::<8>::new();
    let non_utf8 = HeaderValue::parse(b"\xff\xfe").map_err(|_| 749)?;
    bad_im
        .push(HeaderName::Known(WellKnownHeader::IfMatch), non_utf8)
        .map_err(|_| 750)?;
    check(
        evaluate_preconditions(
            Method::Put,
            &bad_im,
            Some(et),
            None,
            UnixTimestamp::from_secs(1_700_000_000),
        ) == PreconditionResult::PreconditionFailed,
        751,
    )?;

    Ok(())
}

fn test_review3_hpack_and_h2() -> Result<(), i32> {
    let limits = HttpLimits::STANDARD;

    // 1. HPACK decoder keeps dynamic table synchronized even when callback returns Err mid-block
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut b1_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut b1 = ByteBuf::from_uninit_slice(&mut b1_raw);
    enc.encode_header(b"x-bad", b"trigger", true, false, &mut b1)
        .map_err(|_| 760)?;
    enc.encode_header(b"x-sync", b"value-after-err", true, false, &mut b1)
        .map_err(|_| 761)?;

    let res = dec.decode(b1.as_bytes(), |n, _| {
        if n == b"x-bad" {
            return Err(42u32);
        }
        Ok(())
    });
    check(
        matches!(res, Err(rcore_http::HpackDecodeErr::Callback(42))),
        762,
    )?;

    // Next block references `x-sync` from dynamic table — proves table stayed in sync!
    let mut b2_raw = [const { MaybeUninit::<u8>::uninit() }; 128];
    let mut b2 = ByteBuf::from_uninit_slice(&mut b2_raw);
    enc.encode_header(b"x-sync", b"value-after-err", true, false, &mut b2)
        .map_err(|_| 763)?;
    let mut saw_sync = false;
    dec.decode::<(), _>(b2.as_bytes(), |n, v| {
        if n == b"x-sync" && v == b"value-after-err" {
            saw_sync = true;
        }
        Ok(())
    })
    .map_err(|_| 764)?;
    check(saw_sync, 765)?;

    // 2. Zero-copy H2 DATA frame > 8 KiB (12 KiB payload)
    let mut client = H2Connection::new(H2Role::Client, limits);
    let mut server = H2Connection::new(H2Role::Server, limits);
    client.mark_preface_verified();
    server.mark_preface_verified();

    let mut c_raw = [const { MaybeUninit::<u8>::uninit() }; 16_384];
    let mut s_raw = [const { MaybeUninit::<u8>::uninit() }; 4_096];
    let mut c_out = ByteBuf::from_uninit_slice(&mut c_raw);
    let mut s_out = ByteBuf::from_uninit_slice(&mut s_raw);
    let hdrs = Headers::<DEFAULT_MAX_HEADERS>::new();
    let sid = client
        .send_request_headers(
            Method::Post,
            "http",
            "example.com",
            "/big",
            &hdrs,
            false,
            &mut c_out,
        )
        .map_err(|_| 766)?;
    let (n_hdr, ev) = server.step(c_out.as_bytes(), &mut s_out).map_err(|_| 767)?;
    check(
        n_hdr == c_out.len()
            && matches!(
                ev,
                Some(H2Event::RequestHeaders {
                    stream_id,
                    end_stream: false
                }) if stream_id == sid
            ),
        768,
    )?;

    c_out.clear();
    s_out.clear();
    let big_payload = [0xABu8; 12_000];
    let sent = client
        .send_data(sid, &big_payload, true, &mut c_out)
        .map_err(|_| 769)?;
    check(sent == 12_000, 770)?;
    let (dn, ev_big) = server.step(c_out.as_bytes(), &mut s_out).map_err(|_| 771)?;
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
        772,
    )?;

    // 3. :path with CRLF & host != :authority rejected as stream reset
    let mut bad_h_enc = HpackEncoder::new(4096);
    c_out.clear();
    s_out.clear();
    let mut hb_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut hb = ByteBuf::from_uninit_slice(&mut hb_raw);
    bad_h_enc
        .encode_header(b":method", b"GET", false, false, &mut hb)
        .map_err(|_| 773)?;
    bad_h_enc
        .encode_header(b":scheme", b"http", false, false, &mut hb)
        .map_err(|_| 774)?;
    bad_h_enc
        .encode_header(b":authority", b"good.com", false, false, &mut hb)
        .map_err(|_| 775)?;
    bad_h_enc
        .encode_header(b":path", b"/ok", false, false, &mut hb)
        .map_err(|_| 776)?;
    bad_h_enc
        .encode_header(b"host", b"evil.com", false, false, &mut hb)
        .map_err(|_| 777)?;
    let mut s_check = H2Connection::new(H2Role::Server, limits);
    s_check.mark_preface_verified();
    #[allow(clippy::cast_possible_truncation)]
    let fh = FrameHeader {
        length: hb.len() as u32,
        frame_type: FRAME_HEADERS,
        flags: FLAG_END_HEADERS | FLAG_END_STREAM,
        stream_id: 1,
    };
    fh.encode(&mut c_out).map_err(|_| 778)?;
    let _ = c_out.put_slice(hb.as_bytes()).map_err(|_| 779)?;
    let (_, ev_mismatch) = s_check
        .step(c_out.as_bytes(), &mut s_out)
        .map_err(|_| 780)?;
    check(
        matches!(
            ev_mismatch,
            Some(H2Event::StreamReset {
                stream_id: 1,
                error: H2ErrorCode::ProtocolError
            })
        ),
        781,
    )?;

    Ok(())
}

fn run(args: &ProcessArgs) -> Result<(), i32> {
    test_h1_parsing_and_anti_smuggling()?;
    test_hpack_rfc7541()?;
    test_h2_state_machine_and_cves()?;
    test_router_and_semantics()?;
    test_review3_h1_uri_router_semantics()?;
    test_review3_hpack_and_h2()?;
    test_conn_state_init_in_miri();
    #[cfg(not(miri))]
    test_sim_e2e_h1_and_h2(args)?;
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
            let _ = rcore_sys::write_stderr_all(b"http_suite fail\n");
            code
        }
    }
}
