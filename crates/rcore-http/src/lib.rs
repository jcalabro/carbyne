#![no_std]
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

//! Zero-heap, anti-smuggling HTTP/1.0, HTTP/1.1, and HTTP/2 (RFC 9110 / 9112 / 9113 / 7541)
//! server, client, radix router, HPACK codec, and HTTP semantics.
//!
//! Runs identically over Linux `io_uring` (`ShardedRuntime`) and `rcore-sim` (`SimEngine`).

pub mod client;
#[forbid(unsafe_code)]
pub mod h1;
#[forbid(unsafe_code)]
pub mod h2;
#[forbid(unsafe_code)]
pub mod hpack;
#[forbid(unsafe_code)]
pub mod hpack_table;
#[forbid(unsafe_code)]
pub mod router;
#[forbid(unsafe_code)]
pub mod semantics;
pub mod server;
#[forbid(unsafe_code)]
pub mod types;

pub use client::{ClientError, ClientResponse, http1_request, http2_request};
pub use h1::{
    BodyFraming, ChunkStep, ChunkedDecoder, H1Error, H1ParseStatus, RequestHead, ResponseHead,
    encode_chunk, encode_chunk_end, encode_request_head, encode_response_head, parse_request_head,
    parse_response_head,
};
pub use h2::{
    CLIENT_PREFACE, FrameHeader, H2ConnError, H2Connection, H2ErrorCode, H2Event, H2RequestHeaders,
    H2ResponseHeaders, H2Role, H2Settings,
};
pub use hpack::{
    HpackDecodeErr, HpackDecoder, HpackEncoder, HpackError, huffman_decode, huffman_encode,
};
pub use router::{MAX_ROUTE_PARAMS, MethodMask, RadixRouter, RouteMatch, RouteParams};
pub use semantics::{
    ByteRange, CacheControl, CookieIter, ETag, MediaType, PreconditionResult, RangeOutcome,
    SameSite, SetCookie, SseEvent, etag_list_matches, evaluate_if_range, evaluate_preconditions,
    negotiate_accept, parse_byte_ranges,
};
pub use server::{
    ConnState, ConnStats, DateCache, Request, ResponseBuilder, ServerConfig, serve_connection,
};
pub use types::{
    CustomHeaderName, DEFAULT_MAX_HEADERS, ExtensionMethod, Header, HeaderError, HeaderName,
    HeaderValue, Headers, HttpLimits, Method, StatusCode, Version, WellKnownHeader,
};
