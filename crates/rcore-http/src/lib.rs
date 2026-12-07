#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]
// Thread-per-core share-nothing tasks and futures are intentionally `!Send`.
#![allow(clippy::future_not_send)]

//! Zero-heap, `#![forbid(unsafe_code)]`, anti-smuggling HTTP/1.0, HTTP/1.1, and HTTP/2
//! (RFC 9110 / 9112 / 9113 / 7541) server, client, router, HPACK codec, and HTTP semantics.
//!
//! Runs identically over Linux `io_uring` (`ShardedRuntime`) and `rcore-sim` (`SimEngine`).

pub mod client;
pub mod h1;
pub mod h2;
pub mod hpack;
pub mod hpack_table;
pub mod pool;
pub mod router;
pub mod semantics;
pub mod server;
pub mod transport;
pub mod types;
pub mod ws;

pub use client::{
    ClientError, ClientRequest, ClientResponse, MAX_H2_BATCH_STREAMS, http1_request, http2_request,
    https_request, https1_request, https2_request, https2_request_batch,
};
pub use h1::{
    BodyFraming, ChunkStep, ChunkedDecoder, H1Error, H1ParseStatus, RequestHead, RequestMeta,
    ResponseHead, encode_chunk, encode_chunk_end, encode_request_head, encode_response_head,
    parse_request_head, parse_request_head_into, parse_response_head,
};
pub use h2::{
    CLIENT_PREFACE, FrameHeader, H2ConnError, H2Connection, H2ErrorCode, H2Event, H2RequestHeaders,
    H2ResponseHeaders, H2Role, H2Settings,
};
pub use hpack::{
    HpackDecodeErr, HpackDecoder, HpackEncoder, HpackError, huffman_decode, huffman_encode,
};
pub use pool::{ConnPool, ConnPoolConfig, ConnPoolStats, Origin};
pub use router::{
    MAX_ROUTE_PARAMS, MethodMask, RadixRouter, RouteError, RouteMatch, RouteParams, RouteResult,
};
pub use semantics::{
    ByteRange, CacheControl, CookieIter, ETag, MediaType, PreconditionResult, RangeOutcome,
    SameSite, SetCookie, SseEvent, constant_time_token_eq, etag_list_matches, evaluate_if_range,
    evaluate_preconditions, negotiate_accept, parse_byte_ranges, write_blake3_etag,
};
pub use server::{ConnStats, DateCache, HttpServer, Request, ResponseBuilder, ServerConfig};
pub use transport::{HttpTransport, TransportError};
pub use types::{
    CustomHeaderName, DEFAULT_MAX_HEADERS, ExtensionMethod, Header, HeaderError, HeaderName,
    HeaderValue, Headers, HttpLimits, Method, StatusCode, Version, WellKnownHeader,
};
pub use ws::{
    MAX_CONTROL_PAYLOAD, WsCloseCode, WsDecodeStatus, WsError, WsFrameHeader, WsLimits,
    WsMessageKind, WsOpcode, WsRole, WsStream, apply_ws_mask_in_place, compute_ws_accept_key,
    decode_ws_frame_header, encode_ws_frame, encode_ws_upgrade_request, encode_ws_upgrade_response,
    generate_ws_key, validate_ws_upgrade_request, validate_ws_upgrade_response,
};
