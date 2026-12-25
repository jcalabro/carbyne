//! Complete RFC 9113 HTTP/2 sans-I/O framing, multiplexing, flow control, header validation,
//! and CVE-hardened connection state machine (Rapid Reset, CONTINUATION flood, control floods).
//!
//! Zero heap allocations: all open streams, HPACK state, and header-block assembly buffers live in
//! bounded, fixed-capacity inline storage.

use core::mem::MaybeUninit;

use carbyne_bytes::ByteBuf;
use carbyne_collections::{CapError, InlineVec};
use carbyne_net::Authority;
use carbyne_text::{parse_u64_ascii, trim_ascii_ws};

use crate::hpack::{HpackDecodeErr, HpackDecoder, HpackEncoder};
use crate::types::{
    DEFAULT_MAX_HEADERS, HeaderName, HeaderValue, Headers, HttpLimits, Method, StatusCode,
    WellKnownHeader,
};

/// RFC 9113 §3.4 client connection preface (`24` bytes).
pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// RFC 9113 §4.1 fixed frame header length (`9` bytes).
pub const FRAME_HEADER_LEN: usize = 9;

/// RFC 9113 §6.5.2 default maximum frame payload size (`16_384` bytes).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// RFC 9113 §6.5.2 maximum legal `SETTINGS_MAX_FRAME_SIZE` (`2^24 - 1`).
pub const MAX_ALLOWED_FRAME_SIZE: u32 = 16_777_215;

/// RFC 9113 §6.9.2 initial flow-control window (`65_535` bytes).
pub const DEFAULT_INITIAL_WINDOW_SIZE: i32 = 65_535;

/// RFC 9113 §6.9.1 maximum flow-control window (`2^31 - 1`).
pub const MAX_FLOW_WINDOW: i32 = i32::MAX;

/// Maximum open streams tracked concurrently per HTTP/2 connection.
pub const MAX_OPEN_STREAMS: usize = 64;

// Frame type codes (RFC 9113 §6).
pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_PRIORITY: u8 = 0x2;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PUSH_PROMISE: u8 = 0x5;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

// Frame flags (RFC 9113 §6).
pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x01;
pub const FLAG_END_HEADERS: u8 = 0x04;
pub const FLAG_PADDED: u8 = 0x08;
pub const FLAG_PRIORITY: u8 = 0x20;

// Settings identifiers (RFC 9113 §6.5.2).
pub const SETTING_HEADER_TABLE_SIZE: u16 = 0x1;
pub const SETTING_ENABLE_PUSH: u16 = 0x2;
pub const SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x3;
pub const SETTING_INITIAL_WINDOW_SIZE: u16 = 0x4;
pub const SETTING_MAX_FRAME_SIZE: u16 = 0x5;
pub const SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x6;

/// RFC 9113 §7 HTTP/2 error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum H2ErrorCode {
    NoError = 0x0,
    ProtocolError = 0x1,
    InternalError = 0x2,
    FlowControlError = 0x3,
    SettingsTimeout = 0x4,
    StreamClosed = 0x5,
    FrameSizeError = 0x6,
    RefusedStream = 0x7,
    Cancel = 0x8,
    CompressionError = 0x9,
    ConnectError = 0xa,
    EnhanceYourCalm = 0xb,
    InadequateSecurity = 0xc,
    Http11Required = 0xd,
}

impl H2ErrorCode {
    #[must_use]
    #[inline]
    pub const fn from_u32(raw: u32) -> Self {
        match raw {
            0x0 => Self::NoError,
            0x2 => Self::InternalError,
            0x3 => Self::FlowControlError,
            0x4 => Self::SettingsTimeout,
            0x5 => Self::StreamClosed,
            0x6 => Self::FrameSizeError,
            0x7 => Self::RefusedStream,
            0x8 => Self::Cancel,
            0x9 => Self::CompressionError,
            0xa => Self::ConnectError,
            0xb => Self::EnhanceYourCalm,
            0xc => Self::InadequateSecurity,
            0xd => Self::Http11Required,
            _ => Self::ProtocolError,
        }
    }
}

impl core::fmt::Display for H2ErrorCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::NoError => "NO_ERROR",
            Self::ProtocolError => "PROTOCOL_ERROR",
            Self::InternalError => "INTERNAL_ERROR",
            Self::FlowControlError => "FLOW_CONTROL_ERROR",
            Self::SettingsTimeout => "SETTINGS_TIMEOUT",
            Self::StreamClosed => "STREAM_CLOSED",
            Self::FrameSizeError => "FRAME_SIZE_ERROR",
            Self::RefusedStream => "REFUSED_STREAM",
            Self::Cancel => "CANCEL",
            Self::CompressionError => "COMPRESSION_ERROR",
            Self::ConnectError => "CONNECT_ERROR",
            Self::EnhanceYourCalm => "ENHANCE_YOUR_CALM",
            Self::InadequateSecurity => "INADEQUATE_SECURITY",
            Self::Http11Required => "HTTP_1_1_REQUIRED",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for H2ErrorCode {}

/// Decoded 9-byte HTTP/2 frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub length: u32,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
}

impl FrameHeader {
    /// Decodes a 9-byte big-endian RFC 9113 frame header (masks off reserved MSB on `stream_id`).
    #[must_use]
    pub fn decode(src: &[u8]) -> Option<Self> {
        let b = src.get(..9)?;
        let length =
            (u32::from(*b.first()?) << 16) | (u32::from(*b.get(1)?) << 8) | u32::from(*b.get(2)?);
        let frame_type = *b.get(3)?;
        let flags = *b.get(4)?;
        let stream_id = ((u32::from(*b.get(5)?) << 24)
            | (u32::from(*b.get(6)?) << 16)
            | (u32::from(*b.get(7)?) << 8)
            | u32::from(*b.get(8)?))
            & 0x7FFF_FFFF;

        Some(Self {
            length,
            frame_type,
            flags,
            stream_id,
        })
    }

    /// Encodes this 9-byte frame header into `out`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn encode(self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let sid = self.stream_id & 0x7FFF_FFFF;
        let bytes = [
            ((self.length >> 16) & 0xFF) as u8,
            ((self.length >> 8) & 0xFF) as u8,
            (self.length & 0xFF) as u8,
            self.frame_type,
            self.flags,
            ((sid >> 24) & 0xFF) as u8,
            ((sid >> 16) & 0xFF) as u8,
            ((sid >> 8) & 0xFF) as u8,
            (sid & 0xFF) as u8,
        ];

        let _ = out.put_slice(&bytes)?;
        Ok(())
    }
}

/// RFC 9113 §5.1 stream lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    Open,
    HalfClosedRemote,
    HalfClosedLocal,
    Closed,
}

/// Active HTTP/2 stream metadata (compact fixed-size slot, zero heap).
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub struct H2Stream {
    pub id: u32,
    pub state: StreamState,
    pub recv_window: i32,
    pub send_window: i32,
    pub unacked_recv: u32,
    pub expected_content_length: Option<u64>,
    pub received_data_bytes: u64,
    pub response_sent: bool,
    pub headers_received: bool,
    pub trailers_received: bool,
    pub is_head_request: bool,
}

/// Connection endpoint role (`Server` or `Client`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2Role {
    Server,
    Client,
}

/// Peer `SETTINGS` parameters negotiated over the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2Settings {
    pub header_table_size: u32,
    pub enable_push: bool,
    pub max_concurrent_streams: u32,
    pub initial_window_size: u32,
    pub max_frame_size: u32,
    pub max_header_list_size: u32,
}

impl Default for H2Settings {
    fn default() -> Self {
        Self::RFC_DEFAULT
    }
}

impl H2Settings {
    pub const RFC_DEFAULT: Self = Self {
        header_table_size: 4_096,
        enable_push: true,
        max_concurrent_streams: u32::MAX,
        initial_window_size: 65_535,
        max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        max_header_list_size: u32::MAX,
    };
}

/// Packed decoded HTTP/2 header byte storage capacity (`4 KiB`, zero-memset via `InlineVec`).
pub const H2_HEADER_STORAGE_CAP: usize = 4_096;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct H2Span {
    pub(crate) start: u16,
    pub(crate) len: u16,
}

impl H2Span {
    const EMPTY: Self = Self { start: 0, len: 0 };

    #[inline]
    fn slice(self, buf: &[u8]) -> &[u8] {
        let s = usize::from(self.start);
        let e = s.saturating_add(usize::from(self.len));
        buf.get(s..e).unwrap_or(&[])
    }

    #[inline]
    fn as_str(self, buf: &[u8]) -> &str {
        core::str::from_utf8(self.slice(buf)).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum H2StoredName {
    Known(WellKnownHeader),
    Custom(H2Span),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct H2StoredHeader {
    pub(crate) name: H2StoredName,
    pub(crate) value: H2Span,
}

/// Fixed-capacity packed byte storage for decoded HTTP/2 headers (zero-memset via `InlineVec`).
#[derive(Debug, Clone)]
pub(crate) struct H2ByteStorage {
    buf: InlineVec<u8, H2_HEADER_STORAGE_CAP>,
}

impl H2ByteStorage {
    #[must_use]
    const fn new() -> Self {
        Self {
            buf: InlineVec::new(),
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.buf.clear();
    }

    #[inline]
    pub(crate) const fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }
}

#[inline]
fn push_span(storage: &mut H2ByteStorage, bytes: &[u8]) -> Option<H2Span> {
    let start = storage.buf.len();
    let start_u16 = u16::try_from(start).ok()?;
    let len_u16 = u16::try_from(bytes.len()).ok()?;
    let _ = storage.buf.try_extend_copied(bytes).ok()?;

    Some(H2Span {
        start: start_u16,
        len: len_u16,
    })
}

/// Decoded HTTP/2 request headers stored in a compact packed byte slab.
#[derive(Debug, Clone)]
pub struct H2RequestHeaders {
    pub stream_id: u32,
    pub content_length: Option<u64>,
    pub end_stream: bool,
    pub(crate) method: H2Span,
    pub(crate) scheme: H2Span,
    pub(crate) authority: H2Span,
    pub(crate) path: H2Span,
    pub(crate) headers: InlineVec<H2StoredHeader, DEFAULT_MAX_HEADERS>,
    pub(crate) storage: H2ByteStorage,
}

impl H2RequestHeaders {
    #[must_use]
    const fn empty() -> Self {
        Self {
            stream_id: 0,
            content_length: None,
            end_stream: false,
            method: H2Span::EMPTY,
            scheme: H2Span::EMPTY,
            authority: H2Span::EMPTY,
            path: H2Span::EMPTY,
            headers: InlineVec::new(),
            storage: H2ByteStorage::new(),
        }
    }

    fn reset(&mut self) {
        self.stream_id = 0;
        self.content_length = None;
        self.end_stream = false;
        self.method = H2Span::EMPTY;
        self.scheme = H2Span::EMPTY;
        self.authority = H2Span::EMPTY;
        self.path = H2Span::EMPTY;
        self.headers.clear();
        self.storage.clear();
    }

    #[must_use]
    #[inline]
    pub fn method(&self) -> &str {
        self.method.as_str(self.storage.as_slice())
    }

    #[must_use]
    #[inline]
    pub fn scheme(&self) -> &str {
        self.scheme.as_str(self.storage.as_slice())
    }

    #[must_use]
    #[inline]
    pub fn authority(&self) -> &str {
        self.authority.as_str(self.storage.as_slice())
    }

    #[must_use]
    #[inline]
    pub fn path(&self) -> &str {
        self.path.as_str(self.storage.as_slice())
    }

    #[must_use]
    #[inline]
    pub const fn header_count(&self) -> usize {
        self.headers.len()
    }

    /// Iterates decoded regular `(name, value_bytes)` header pairs.
    pub fn iter_headers(&self) -> impl Iterator<Item = (&str, &[u8])> + '_ {
        let buf = self.storage.as_slice();
        self.headers.as_slice().iter().map(move |h| {
            let name = match h.name {
                H2StoredName::Known(k) => k.as_str(),
                H2StoredName::Custom(s) => s.as_str(buf),
            };

            (name, h.value.slice(buf))
        })
    }

    /// Returns the first decoded regular header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn get_header(&self, name: &str) -> Option<&str> {
        for (k, v) in self.iter_headers() {
            if k.eq_ignore_ascii_case(name) {
                return core::str::from_utf8(v).ok();
            }
        }

        None
    }

    /// Populates `out` with zero-copy, already-validated [`Headers`] borrowing from `self`.
    pub fn populate_headers<'a>(&'a self, out: &mut Headers<'a, DEFAULT_MAX_HEADERS>) {
        out.clear();
        let buf = self.storage.as_slice();
        for h in self.headers.as_slice() {
            let name = match h.name {
                H2StoredName::Known(k) => HeaderName::Known(k),
                H2StoredName::Custom(s) => HeaderName::from_validated_custom(s.as_str(buf)),
            };

            let val = HeaderValue::from_validated_bytes(h.value.slice(buf));
            let _ = out.push(name, val);
        }
    }
}

/// Decoded HTTP/2 response headers stored in a compact packed byte slab.
#[derive(Debug, Clone)]
pub struct H2ResponseHeaders {
    pub stream_id: u32,
    pub status: StatusCode,
    pub content_length: Option<u64>,
    pub end_stream: bool,
    headers: InlineVec<H2StoredHeader, DEFAULT_MAX_HEADERS>,
    storage: H2ByteStorage,
}

impl H2ResponseHeaders {
    #[must_use]
    const fn empty() -> Self {
        Self {
            stream_id: 0,
            status: StatusCode::OK,
            content_length: None,
            end_stream: false,
            headers: InlineVec::new(),
            storage: H2ByteStorage::new(),
        }
    }

    fn reset(&mut self) {
        self.stream_id = 0;
        self.status = StatusCode::OK;
        self.content_length = None;
        self.end_stream = false;
        self.headers.clear();
        self.storage.clear();
    }

    #[must_use]
    #[inline]
    pub const fn header_count(&self) -> usize {
        self.headers.len()
    }

    /// Iterates decoded regular `(name, value_bytes)` response header pairs.
    pub fn iter_headers(&self) -> impl Iterator<Item = (&str, &[u8])> + '_ {
        let buf = self.storage.as_slice();
        self.headers.as_slice().iter().map(move |h| {
            let name = match h.name {
                H2StoredName::Known(k) => k.as_str(),
                H2StoredName::Custom(s) => s.as_str(buf),
            };

            (name, h.value.slice(buf))
        })
    }

    /// Returns the first decoded regular response header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn get_header(&self, name: &str) -> Option<&str> {
        for (k, v) in self.iter_headers() {
            if k.eq_ignore_ascii_case(name) {
                return core::str::from_utf8(v).ok();
            }
        }

        None
    }
}

enum H2LastHeaders {
    Request(H2RequestHeaders),
    Response(H2ResponseHeaders),
}

/// Compact `Copy` events emitted by [`H2Connection::step`] to the async server/client driver.
///
/// Header details live inside [`H2Connection::last_request_headers`] /
/// [`H2Connection::last_response_headers`], and `Data` carries `(offset, len)` directly into the
/// `src` slice passed to [`H2Connection::step`] (zero-copy, supports full 16 KiB+ frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2Event {
    /// Complete validated request header block received (server role); inspect via [`H2Connection::last_request_headers`].
    RequestHeaders { stream_id: u32, end_stream: bool },

    /// Complete validated response header block received (client role); inspect via [`H2Connection::last_response_headers`].
    ResponseHeaders {
        stream_id: u32,
        status: StatusCode,
        end_stream: bool,
    },

    /// Stream trailers received (with `END_STREAM`).
    Trailers { stream_id: u32 },

    /// Application `DATA` chunk received at `src[offset..offset + len]`.
    Data {
        stream_id: u32,
        offset: usize,
        len: usize,
        end_stream: bool,
    },

    /// Stream `stream_id` was reset (by peer `RST_STREAM` or locally enforced protocol/flow error).
    StreamReset { stream_id: u32, error: H2ErrorCode },

    /// Peer sent `GOAWAY`.
    GoAway {
        last_stream_id: u32,
        error: H2ErrorCode,
    },

    /// Peer sent `PING ACK`.
    PingAck([u8; 8]),

    /// Peer updated `SETTINGS`.
    SettingsApplied,
}

/// Fatal connection error requiring immediate `GOAWAY` + socket close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2ConnError {
    pub code: H2ErrorCode,
    pub last_stream_id: u32,
}

impl core::fmt::Display for H2ConnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "HTTP/2 connection error {} (last_stream_id={})",
            self.code, self.last_stream_id
        )
    }
}

impl core::error::Error for H2ConnError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContAction {
    Headers,
    Trailer,
    Discard,
    Reset(H2ErrorCode),
}

#[derive(Debug, Clone, Copy)]
struct ContState {
    stream_id: u32,
    end_stream: bool,
    action: ContAction,
    frames: u16,
}

/// Complete RFC 9113 HTTP/2 connection state machine (server or client, zero heap).
#[allow(clippy::struct_excessive_bools)]
pub struct H2Connection {
    role: H2Role,
    limits: HttpLimits,
    preface_verified: bool,
    peer_settings_received: bool,
    preface_sent: bool,
    local_settings: H2Settings,
    peer_settings: H2Settings,
    conn_recv_window: i32,
    conn_send_window: i32,
    conn_unacked_recv: u32,
    last_peer_stream_id: u32,
    next_local_stream_id: u32,
    goaway_sent: bool,
    goaway_received: bool,
    encoder_poisoned: bool,
    rapid_reset_count: u32,
    control_flood_count: u32,
    completed_streams: u32,
    hpack_dec: HpackDecoder,
    hpack_enc: HpackEncoder,
    streams: InlineVec<H2Stream, MAX_OPEN_STREAMS>,
    // Streams we reset via `RST_STREAM` before peer `END_STREAM` (late peer frames ignored per §5.1).
    local_reset_ring: [u32; 64],
    local_reset_cursor: usize,
    // Streams where the peer already sent `END_STREAM` (late peer frames trigger `STREAM_CLOSED`).
    peer_closed_ring: [u32; 64],
    peer_closed_cursor: usize,
    // Reassembly buffer for `HEADERS` + `CONTINUATION` fragments (zero-memset via `InlineVec`).
    cont: Option<ContState>,
    header_block_buf: InlineVec<u8, 8_192>,
    // Last decoded request or response headers stored in-place (only one active per role).
    last_headers: H2LastHeaders,
}

impl core::fmt::Debug for H2Connection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("H2Connection")
            .field("role", &self.role)
            .field("preface_verified", &self.preface_verified)
            .field("open_streams", &self.streams.len())
            .field("conn_recv_window", &self.conn_recv_window)
            .field("conn_send_window", &self.conn_send_window)
            .field("last_peer_stream_id", &self.last_peer_stream_id)
            .finish_non_exhaustive()
    }
}

impl H2Connection {
    /// Creates a new HTTP/2 connection state machine for `role` with explicit `limits`.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn new(role: H2Role, limits: HttpLimits) -> Self {
        let clamped_table = limits.h2_header_table_size.min(4_096);
        let clamped_init_win = limits.h2_initial_window_size.min(MAX_FLOW_WINDOW as u32);
        let clamped_hdr_list = u32::try_from(limits.max_header_bytes.min(8_192)).unwrap_or(8_192);

        let local_settings = H2Settings {
            header_table_size: clamped_table,
            enable_push: false,
            max_concurrent_streams: limits
                .h2_max_concurrent_streams
                .min(MAX_OPEN_STREAMS as u32),
            initial_window_size: clamped_init_win,
            max_frame_size: limits
                .h2_max_frame_size
                .clamp(DEFAULT_MAX_FRAME_SIZE, MAX_ALLOWED_FRAME_SIZE),
            max_header_list_size: clamped_hdr_list,
        };

        let (next_local_stream_id, last_headers) = match role {
            H2Role::Client => (1, H2LastHeaders::Response(H2ResponseHeaders::empty())),
            H2Role::Server => (2, H2LastHeaders::Request(H2RequestHeaders::empty())),
        };

        Self {
            role,
            limits,
            preface_verified: role == H2Role::Client,
            peer_settings_received: false,
            preface_sent: false,
            local_settings,
            peer_settings: H2Settings::RFC_DEFAULT,
            conn_recv_window: DEFAULT_INITIAL_WINDOW_SIZE,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE,
            conn_unacked_recv: 0,
            last_peer_stream_id: 0,
            next_local_stream_id,
            goaway_sent: false,
            goaway_received: false,
            encoder_poisoned: false,
            rapid_reset_count: 0,
            control_flood_count: 0,
            completed_streams: 0,
            hpack_dec: HpackDecoder::new(clamped_table as usize),
            hpack_enc: HpackEncoder::new(4_096),
            streams: InlineVec::new(),
            local_reset_ring: [0; 64],
            local_reset_cursor: 0,
            peer_closed_ring: [0; 64],
            peer_closed_cursor: 0,
            cont: None,
            header_block_buf: InlineVec::new(),
            last_headers,
        }
    }

    /// Marks the client preface and initial `SETTINGS` as already verified (for sans-I/O unit tests).
    #[inline]
    pub const fn mark_preface_verified(&mut self) {
        self.preface_verified = true;
        self.peer_settings_received = true;
    }

    /// Returns `true` if [`Self::write_initial_preface`] has already been sent.
    #[must_use]
    #[inline]
    pub const fn preface_sent(&self) -> bool {
        self.preface_sent
    }

    #[must_use]
    #[inline]
    pub const fn role(&self) -> H2Role {
        self.role
    }

    #[must_use]
    #[inline]
    pub const fn last_peer_stream_id(&self) -> u32 {
        self.last_peer_stream_id
    }

    #[must_use]
    #[inline]
    pub const fn open_stream_count(&self) -> usize {
        self.streams.len()
    }

    #[must_use]
    #[inline]
    pub const fn peer_settings(&self) -> H2Settings {
        self.peer_settings
    }

    /// Accesses the decoded request headers of the most recently emitted [`H2Event::RequestHeaders`].
    #[must_use]
    #[inline]
    pub const fn last_request_headers(&self) -> Option<&H2RequestHeaders> {
        match &self.last_headers {
            H2LastHeaders::Request(r) => Some(r),
            H2LastHeaders::Response(_) => None,
        }
    }

    /// Accesses the decoded response headers of the most recently emitted [`H2Event::ResponseHeaders`].
    #[must_use]
    #[inline]
    pub const fn last_response_headers(&self) -> Option<&H2ResponseHeaders> {
        match &self.last_headers {
            H2LastHeaders::Response(r) => Some(r),
            H2LastHeaders::Request(_) => None,
        }
    }

    /// Returns `true` if a stream is open and has positive connection + stream send window.
    #[must_use]
    #[inline]
    pub fn stream_send_window(&self, stream_id: u32) -> i32 {
        let Some(idx) = self.find_stream_idx(stream_id) else {
            return 0;
        };

        let sw = self
            .streams
            .as_slice()
            .get(idx)
            .map_or(0, |s| s.send_window);
        sw.min(self.conn_send_window).max(0)
    }

    /// Writes the initial preface (for `Client`) and initial `SETTINGS` frame into `out`.
    /// Idempotent: subsequent calls after the preface is sent are no-ops.
    pub fn write_initial_preface(&mut self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        if self.preface_sent {
            return Ok(());
        }

        let saved = out.len();
        if self.role == H2Role::Client && out.put_slice(CLIENT_PREFACE).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        if self.encode_local_settings(out).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        self.preface_sent = true;
        Ok(())
    }

    /// Applies raw 6-byte settings pairs decoded from an HTTP/1.1 `HTTP2-Settings` upgrade header.
    pub fn apply_upgrade_settings(&mut self, payload: &[u8]) -> Result<(), H2ConnError> {
        if !payload.len().is_multiple_of(6) {
            return Err(self.conn_err(H2ErrorCode::FrameSizeError));
        }

        self.apply_peer_settings(payload, None)
    }

    /// Registers stream `1` as `HalfClosedRemote` after an HTTP/1.1 `Upgrade: h2c` request.
    pub fn open_upgraded_stream_1(&mut self) -> Result<(), H2ConnError> {
        self.last_peer_stream_id = 1;
        let stream = H2Stream {
            id: 1,
            state: StreamState::HalfClosedRemote,
            recv_window: i32::try_from(self.local_settings.initial_window_size)
                .unwrap_or(DEFAULT_INITIAL_WINDOW_SIZE),
            send_window: i32::try_from(self.peer_settings.initial_window_size)
                .unwrap_or(DEFAULT_INITIAL_WINDOW_SIZE),
            unacked_recv: 0,
            expected_content_length: None,
            received_data_bytes: 0,
            response_sent: false,
            headers_received: true,
            trailers_received: false,
            is_head_request: false,
        };

        self.streams
            .try_push(stream)
            .map(|_| ())
            .map_err(|_| self.conn_err(H2ErrorCode::InternalError))
    }

    /// Encodes local `SETTINGS` frame into `out`.
    pub fn encode_local_settings(&self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let mut payload = [0u8; 36];
        let mut p = 0usize;
        put_setting(
            &mut payload,
            &mut p,
            SETTING_HEADER_TABLE_SIZE,
            self.local_settings.header_table_size,
        );

        put_setting(
            &mut payload,
            &mut p,
            SETTING_ENABLE_PUSH,
            u32::from(self.local_settings.enable_push),
        );

        put_setting(
            &mut payload,
            &mut p,
            SETTING_MAX_CONCURRENT_STREAMS,
            self.local_settings.max_concurrent_streams,
        );

        put_setting(
            &mut payload,
            &mut p,
            SETTING_INITIAL_WINDOW_SIZE,
            self.local_settings.initial_window_size,
        );

        put_setting(
            &mut payload,
            &mut p,
            SETTING_MAX_FRAME_SIZE,
            self.local_settings.max_frame_size,
        );

        put_setting(
            &mut payload,
            &mut p,
            SETTING_MAX_HEADER_LIST_SIZE,
            self.local_settings.max_header_list_size,
        );

        #[allow(clippy::cast_possible_truncation)]
        let hdr = FrameHeader {
            length: p as u32,
            frame_type: FRAME_SETTINGS,
            flags: 0,
            stream_id: 0,
        };

        if out.remaining() < FRAME_HEADER_LEN + p {
            return Err(CapError);
        }

        hdr.encode(out)?;
        let _ = out.put_slice(payload.get(..p).unwrap_or(&[]))?;
        Ok(())
    }

    /// Processes a single incoming frame (or preface) from `src`.
    ///
    /// Returns `Ok(Some((consumed, event)))` when an application event was produced,
    /// `Ok(None)` when `src` needs more bytes (note: check `consumed_out` for preface/control frames
    /// consumed even when no application event was emitted!).
    ///
    /// Writes any automatic protocol control responses (`SETTINGS ACK`, `PING ACK`,
    /// `WINDOW_UPDATE`, `RST_STREAM`, `GOAWAY`) directly into `out`.
    pub fn step(
        &mut self,
        src: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<(usize, Option<H2Event>), H2ConnError> {
        let mut consumed = 0usize;

        // 1. Server must verify 24-byte client preface before any frames.
        if !self.preface_verified {
            if src.len() < CLIENT_PREFACE.len() {
                if !CLIENT_PREFACE.starts_with(src) {
                    return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
                }

                return Ok((0, None));
            }

            if src.get(..CLIENT_PREFACE.len()) != Some(CLIENT_PREFACE.as_slice()) {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }

            self.preface_verified = true;
            consumed += CLIENT_PREFACE.len();
        }

        let rem = src.get(consumed..).unwrap_or(&[]);
        if rem.len() < FRAME_HEADER_LEN {
            return Ok((consumed, None));
        }

        let Some(fh) = FrameHeader::decode(rem) else {
            return Ok((consumed, None));
        };

        // RFC 9113 §3.4: the peer's very first frame MUST be a non-ACK `SETTINGS` frame on stream 0.
        if !self.peer_settings_received
            && (fh.frame_type != FRAME_SETTINGS || (fh.flags & FLAG_ACK) != 0 || fh.stream_id != 0)
        {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        // Enforce local `SETTINGS_MAX_FRAME_SIZE` before waiting for payload.
        if fh.length > self.local_settings.max_frame_size {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }

        let total_frame = FRAME_HEADER_LEN + (fh.length as usize);
        if rem.len() < total_frame {
            return Ok((consumed, None));
        }

        let payload_offset = consumed + FRAME_HEADER_LEN;
        let payload = rem.get(FRAME_HEADER_LEN..total_frame).unwrap_or(&[]);
        consumed += total_frame;

        // Strict RFC 9113 §6.10 CONTINUATION lock: NO other frame type or stream ID allowed!
        if let Some(cont) = self.cont {
            if fh.frame_type != FRAME_CONTINUATION || fh.stream_id != cont.stream_id {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }

            let ev = self.handle_continuation(fh, payload, out)?;
            return Ok((consumed, ev));
        }

        let ev = if fh.frame_type == FRAME_HEADERS {
            self.handle_headers(fh, payload, out)?
        } else if fh.frame_type == FRAME_DATA {
            self.handle_data(fh, payload_offset, payload, out)?
        } else {
            self.handle_control_frame(fh, payload, out)?
        };

        Ok((consumed, ev))
    }

    #[cold]
    #[inline(never)]
    fn handle_control_frame(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        match fh.frame_type {
            FRAME_PRIORITY => self.handle_priority(fh, payload, out),
            FRAME_RST_STREAM => self.handle_rst_stream(fh, payload, out),
            FRAME_SETTINGS => self.handle_settings(fh, payload, out),
            FRAME_PUSH_PROMISE | FRAME_CONTINUATION => {
                // Reject client PUSH_PROMISE and stray CONTINUATION outside a HEADERS sequence.
                Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out))
            }
            FRAME_PING => self.handle_ping(fh, payload, out),
            FRAME_GOAWAY => self.handle_goaway(fh, payload, out),
            FRAME_WINDOW_UPDATE => self.handle_window_update(fh, payload, out),
            _ => {
                // RFC 9113 §4.1: ignore unknown extension frame types (guard against flood).
                self.bump_control_flood(out)?;
                Ok(None)
            }
        }
    }

    // =========================================================================
    // Outbound Frame Encoders (Server Responses & Client Requests)
    // =========================================================================

    /// Opens a new client stream and encodes an HTTP/2 request header block (`HEADERS` + optional `CONTINUATION`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn send_request_headers<const N: usize>(
        &mut self,
        method: Method<'_>,
        scheme: &str,
        authority: &str,
        path: &str,
        headers: &Headers<'_, N>,
        end_stream: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<u32, CapError> {
        if self.role != H2Role::Client
            || self.encoder_poisoned
            || self.goaway_received
            || self.next_local_stream_id > (i32::MAX as u32)
            || u32::try_from(self.streams.len())
                .is_ok_and(|n| n >= self.peer_settings.max_concurrent_streams)
            || self.streams.len() >= MAX_OPEN_STREAMS
        {
            return Err(CapError);
        }

        // Validate outbound pseudo-headers before mutating the HPACK encoder dynamic table.
        let is_connect = method == Method::Connect;
        let effective_auth = if !authority.is_empty() {
            if Authority::parse_http_host(authority).is_err() {
                return Err(CapError);
            }

            Some(authority)
        } else if let Some(hv) = headers.get_known(WellKnownHeader::Host) {
            let Some(hs) = hv.as_str() else {
                return Err(CapError);
            };

            if Authority::parse_http_host(hs).is_err() {
                return Err(CapError);
            }

            Some(hs)
        } else {
            None
        };

        if is_connect {
            if effective_auth.is_none() {
                return Err(CapError);
            }
        } else {
            if !is_valid_h2_scheme(scheme.as_bytes()) || !is_valid_h2_path(path.as_bytes()) {
                return Err(CapError);
            }

            if path == "*" && method != Method::Options {
                return Err(CapError);
            }
        }

        if headers
            .as_slice()
            .iter()
            .any(|h| h.name.as_str().len() > 256)
        {
            return Err(CapError);
        }

        let stream_id = self.next_local_stream_id;

        let mut hblock_raw = [const { MaybeUninit::<u8>::uninit() }; 8192];
        let mut hblock = ByteBuf::from_uninit_slice(&mut hblock_raw);
        let enc_res = (|| -> Result<(), CapError> {
            self.hpack_enc.encode_method(method.as_str(), &mut hblock)?;
            if !is_connect {
                self.hpack_enc.encode_scheme(scheme, &mut hblock)?;
            }

            if let Some(auth) = effective_auth {
                self.hpack_enc.encode_header(
                    b":authority",
                    auth.as_bytes(),
                    false,
                    true,
                    &mut hblock,
                )?;
            }

            if !is_connect {
                self.hpack_enc.encode_header(
                    b":path",
                    path.as_bytes(),
                    false,
                    true,
                    &mut hblock,
                )?;
            }

            encode_regular_headers_hpack(
                &mut self.hpack_enc,
                headers,
                effective_auth.is_some(),
                &mut hblock,
            )?;

            self.write_header_block_frames(stream_id, hblock.as_bytes(), end_stream, out)
        })();

        if enc_res.is_err() {
            // HPACK encoder dynamic table may have mutated; poison to prevent peer desync.
            self.encoder_poisoned = true;
            return Err(CapError);
        }

        self.next_local_stream_id = self.next_local_stream_id.saturating_add(2);
        let stream = H2Stream {
            id: stream_id,
            state: if end_stream {
                StreamState::HalfClosedLocal
            } else {
                StreamState::Open
            },
            recv_window: i32::try_from(self.local_settings.initial_window_size)
                .unwrap_or(DEFAULT_INITIAL_WINDOW_SIZE),
            send_window: i32::try_from(self.peer_settings.initial_window_size)
                .unwrap_or(DEFAULT_INITIAL_WINDOW_SIZE),
            unacked_recv: 0,
            expected_content_length: None,
            received_data_bytes: 0,
            response_sent: false,
            headers_received: false,
            trailers_received: false,
            is_head_request: method == Method::Head,
        };

        let _ = self.streams.try_push(stream).map_err(|_| CapError)?;
        Ok(stream_id)
    }

    /// Encodes an HTTP/2 server response header block (`:status` + headers) into `out`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_response_headers<const N: usize>(
        &mut self,
        stream_id: u32,
        status: StatusCode,
        headers: &Headers<'_, N>,
        date_header: Option<&[u8; 29]>,
        body_len: Option<u64>,
        end_stream: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        if self.encoder_poisoned {
            return Err(CapError);
        }

        let Some(idx) = self.find_stream_idx(stream_id) else {
            return Err(CapError);
        };

        if let Some(st) = self.streams.as_slice().get(idx)
            && (matches!(st.state, StreamState::HalfClosedLocal | StreamState::Closed)
                || (st.response_sent && !status.is_informational()))
        {
            return Err(CapError);
        }

        if headers
            .as_slice()
            .iter()
            .any(|h| h.name.as_str().len() > 256)
        {
            return Err(CapError);
        }

        let mut hblock_raw = [const { MaybeUninit::<u8>::uninit() }; 8192];
        let mut hblock = ByteBuf::from_uninit_slice(&mut hblock_raw);
        let enc_res = (|| -> Result<(), CapError> {
            self.hpack_enc.encode_status(status, &mut hblock)?;
            if let Some(date) = date_header
                && headers.get_known(WellKnownHeader::Date).is_none()
            {
                self.hpack_enc
                    .encode_header(b"date", date, false, true, &mut hblock)?;
            }

            if !status.forbids_body()
                && headers.get_known(WellKnownHeader::ContentLength).is_none()
                && let Some(len) = body_len
            {
                let mut cl_raw = [const { MaybeUninit::<u8>::uninit() }; 24];
                let mut cl_buf = ByteBuf::from_uninit_slice(&mut cl_raw);
                crate::semantics::put_u64(&mut cl_buf, len)?;

                self.hpack_enc.encode_header(
                    b"content-length",
                    cl_buf.as_bytes(),
                    false,
                    false,
                    &mut hblock,
                )?;
            }

            encode_regular_headers_hpack(&mut self.hpack_enc, headers, false, &mut hblock)?;
            self.write_header_block_frames(stream_id, hblock.as_bytes(), end_stream, out)
        })();

        if enc_res.is_err() {
            self.encoder_poisoned = true;
            return Err(CapError);
        }

        if let Some(st) = self.streams.as_mut_slice().get_mut(idx) {
            if !status.is_informational() {
                st.response_sent = true;
            }

            if end_stream {
                if st.state == StreamState::HalfClosedRemote {
                    st.state = StreamState::Closed;
                    self.record_peer_closed(stream_id);
                    self.remove_stream_at(idx);
                    self.note_stream_completed();
                } else {
                    st.state = StreamState::HalfClosedLocal;
                }
            }
        }

        Ok(())
    }

    /// Encodes up to `data.len()` bytes of `DATA` frames respecting connection & stream flow control
    /// and `peer_settings.max_frame_size`. Returns the number of payload bytes encoded.
    pub fn send_data(
        &mut self,
        stream_id: u32,
        data: &[u8],
        end_stream: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<usize, CapError> {
        let Some(idx) = self.find_stream_idx(stream_id) else {
            return Ok(0);
        };

        let stream_win = self
            .streams
            .as_slice()
            .get(idx)
            .map_or(0, |s| s.send_window);
        let max_frame = self.peer_settings.max_frame_size as usize;

        if data.is_empty() {
            if end_stream {
                let hdr = FrameHeader {
                    length: 0,
                    frame_type: FRAME_DATA,
                    flags: FLAG_END_STREAM,
                    stream_id,
                };

                hdr.encode(out)?;
                self.close_local_stream(stream_id);
            }

            return Ok(0);
        }

        #[allow(clippy::cast_sign_loss)]
        let avail_win = self.conn_send_window.min(stream_win).max(0) as usize;
        let to_send = data.len().min(avail_win);
        let mut sent = 0usize;

        while sent < to_send {
            let avail_out = out.remaining().saturating_sub(FRAME_HEADER_LEN);
            if avail_out == 0 {
                break;
            }

            let chunk_len = (to_send - sent).min(max_frame).min(avail_out);
            let is_final = end_stream && (sent + chunk_len == data.len());
            #[allow(clippy::cast_possible_truncation)]
            let hdr = FrameHeader {
                length: chunk_len as u32,
                frame_type: FRAME_DATA,
                flags: if is_final { FLAG_END_STREAM } else { 0 },
                stream_id,
            };

            hdr.encode(out)?;
            let _ = out.put_slice(data.get(sent..sent + chunk_len).unwrap_or(&[]))?;

            #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
            let delta = chunk_len as i32;
            self.conn_send_window -= delta;
            if let Some(st) = self.streams.as_mut_slice().get_mut(idx) {
                st.send_window -= delta;
            }

            sent += chunk_len;
            if is_final {
                self.close_local_stream(stream_id);
            }
        }

        Ok(sent)
    }

    /// Encodes a `PING` frame (`ack = false` for probe, `true` for reply).
    pub fn send_ping(opaque: [u8; 8], ack: bool, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        if out.remaining() < FRAME_HEADER_LEN + 8 {
            return Err(CapError);
        }

        let hdr = FrameHeader {
            length: 8,
            frame_type: FRAME_PING,
            flags: if ack { FLAG_ACK } else { 0 },
            stream_id: 0,
        };

        hdr.encode(out)?;
        let _ = out.put_slice(&opaque)?;
        Ok(())
    }

    /// Encodes a `RST_STREAM` frame.
    pub fn send_rst_stream(
        &mut self,
        stream_id: u32,
        error: H2ErrorCode,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        if out.remaining() < FRAME_HEADER_LEN + 4 {
            return Err(CapError);
        }

        let hdr = FrameHeader {
            length: 4,
            frame_type: FRAME_RST_STREAM,
            flags: 0,
            stream_id,
        };

        hdr.encode(out)?;
        let _ = out.put_slice(&(error as u32).to_be_bytes())?;
        if let Some(idx) = self.find_stream_idx(stream_id) {
            let peer_already_ended = self.streams.as_slice().get(idx).is_some_and(|s| {
                matches!(s.state, StreamState::HalfClosedRemote | StreamState::Closed)
            });

            if peer_already_ended {
                self.record_peer_closed(stream_id);
            } else {
                self.record_local_reset(stream_id);
            }

            self.remove_stream_at(idx);
        }

        Ok(())
    }

    /// Encodes a `GOAWAY` frame (phase 1 graceful shutdown uses `last_stream_id = i32::MAX as u32`,
    /// phase 2 uses `self.last_peer_stream_id`).
    pub fn send_goaway(
        &mut self,
        last_stream_id: u32,
        error: H2ErrorCode,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        if out.remaining() < FRAME_HEADER_LEN + 8 {
            return Err(CapError);
        }

        let hdr = FrameHeader {
            length: 8,
            frame_type: FRAME_GOAWAY,
            flags: 0,
            stream_id: 0,
        };

        hdr.encode(out)?;
        let _ = out.put_slice(&(last_stream_id & 0x7FFF_FFFF).to_be_bytes())?;
        let _ = out.put_slice(&(error as u32).to_be_bytes())?;
        self.goaway_sent = true;
        Ok(())
    }

    /// Encodes a `WINDOW_UPDATE` frame on `stream_id` (`0` for connection).
    pub fn send_window_update(
        stream_id: u32,
        increment: u32,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        if out.remaining() < FRAME_HEADER_LEN + 4 {
            return Err(CapError);
        }

        let hdr = FrameHeader {
            length: 4,
            frame_type: FRAME_WINDOW_UPDATE,
            flags: 0,
            stream_id,
        };

        hdr.encode(out)?;
        let _ = out.put_slice(&(increment & 0x7FFF_FFFF).to_be_bytes())?;
        Ok(())
    }

    // =========================================================================
    // Inbound Frame Handlers
    // =========================================================================

    fn handle_data(
        &mut self,
        fh: FrameHeader,
        payload_offset: usize,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if fh.stream_id == 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        // RFC 9113 §6.1: unwrap optional PADDED length before flow-control check.
        let pad_prefix = usize::from((fh.flags & FLAG_PADDED) != 0);
        let data =
            strip_padding(fh.flags, payload).map_err(|code| self.emit_goaway_err(code, out))?;
        let data_offset = payload_offset + pad_prefix;

        // Connection-level flow control ALWAYS applies (even on closed streams!).
        #[allow(clippy::cast_possible_wrap)]
        let full_len = fh.length as i32;
        self.conn_recv_window -= full_len;
        if self.conn_recv_window < 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::FlowControlError, out));
        }

        self.conn_unacked_recv = self.conn_unacked_recv.saturating_add(fh.length);
        let conn_wu_thresh = ((DEFAULT_INITIAL_WINDOW_SIZE as u32) / 2).max(1);
        if self.conn_unacked_recv >= conn_wu_thresh {
            let inc = self.conn_unacked_recv;
            if Self::send_window_update(0, inc, out).is_ok() {
                self.conn_unacked_recv = 0;
                #[allow(clippy::cast_possible_wrap)]
                {
                    self.conn_recv_window += inc as i32;
                }
            }
        }

        let end_stream = (fh.flags & FLAG_END_STREAM) != 0;
        if data.is_empty() && !end_stream {
            self.bump_control_flood(out)?;
        }

        let Some(idx) = self.find_stream_idx(fh.stream_id) else {
            // Idle stream -> connection PROTOCOL_ERROR; locally-reset stream -> ignore;
            // peer-closed stream -> connection STREAM_CLOSED (RFC 9113 §5.1).
            if self.is_stream_idle(fh.stream_id) {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }

            if self.local_reset_ring.contains(&fh.stream_id) {
                self.bump_control_flood(out)?;
                return Ok(None);
            }

            return Err(self.emit_goaway_err(H2ErrorCode::StreamClosed, out));
        };

        let Some(st) = self.streams.as_mut_slice().get_mut(idx) else {
            return Err(self.emit_goaway_err(H2ErrorCode::InternalError, out));
        };

        if matches!(
            st.state,
            StreamState::HalfClosedRemote | StreamState::Closed
        ) {
            return Err(self.emit_goaway_err(H2ErrorCode::StreamClosed, out));
        }

        if !st.headers_received {
            return self.local_reset(fh.stream_id, H2ErrorCode::ProtocolError, out);
        }

        st.recv_window -= full_len;
        if st.recv_window < 0 {
            return self.local_reset(fh.stream_id, H2ErrorCode::FlowControlError, out);
        }

        st.received_data_bytes = st.received_data_bytes.saturating_add(data.len() as u64);
        if let Some(cl) = st.expected_content_length
            && (st.received_data_bytes > cl || (end_stream && st.received_data_bytes != cl))
        {
            return self.local_reset(fh.stream_id, H2ErrorCode::ProtocolError, out);
        }

        st.unacked_recv = st.unacked_recv.saturating_add(fh.length);
        let stream_wu_thresh = (self.local_settings.initial_window_size / 2).max(1);
        if !end_stream && st.unacked_recv >= stream_wu_thresh {
            let inc = st.unacked_recv;
            if Self::send_window_update(fh.stream_id, inc, out).is_ok() {
                st.unacked_recv = 0;
                #[allow(clippy::cast_possible_wrap)]
                {
                    st.recv_window += inc as i32;
                }
            }
        }

        if end_stream {
            if st.state == StreamState::HalfClosedLocal {
                st.state = StreamState::Closed;
                self.record_peer_closed(fh.stream_id);
                self.remove_stream_at(idx);
                self.note_stream_completed();
            } else {
                st.state = StreamState::HalfClosedRemote;
            }
        }

        Ok(Some(H2Event::Data {
            stream_id: fh.stream_id,
            offset: data_offset,
            len: data.len(),
            end_stream,
        }))
    }

    fn handle_headers(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if fh.stream_id == 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        let mut frag =
            strip_padding(fh.flags, payload).map_err(|code| self.emit_goaway_err(code, out))?;

        // Strip optional 5-byte PRIORITY fields (RFC 9113 §6.2).
        let mut self_dep_err = false;
        if (fh.flags & FLAG_PRIORITY) != 0 {
            if frag.len() < 5 {
                return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
            }

            let dep = read_be_u32(frag) & 0x7FFF_FFFF;
            if dep == fh.stream_id {
                self_dep_err = true;
            }

            frag = frag.get(5..).unwrap_or(&[]);
        }

        let end_stream = (fh.flags & FLAG_END_STREAM) != 0;
        let end_headers = (fh.flags & FLAG_END_HEADERS) != 0;

        // Determine stream action while ALWAYS decoding the HPACK block to preserve sync (RFC 9113 §4.3).
        let mut action = ContAction::Headers;

        if let Some(idx) = self.find_stream_idx(fh.stream_id) {
            let st = self.streams.as_slice().get(idx).copied();
            match st {
                Some(s)
                    if matches!(s.state, StreamState::HalfClosedRemote | StreamState::Closed) =>
                {
                    return Err(self.emit_goaway_err(H2ErrorCode::StreamClosed, out));
                }
                Some(s) if s.headers_received => {
                    // Trailers MUST carry END_STREAM (RFC 9113 §8.1).
                    if !end_stream || s.trailers_received {
                        return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
                    }

                    action = ContAction::Trailer;
                }
                _ => {}
            }
        } else if self.local_reset_ring.contains(&fh.stream_id) {
            // RFC 9113 §5.1 / §5.4.2: ignore late HEADERS/trailers on streams we reset before
            // receiving peer END_STREAM, while still decoding HPACK to preserve table sync.
            action = ContAction::Discard;
        } else if self.peer_closed_ring.contains(&fh.stream_id) {
            return Err(self.emit_goaway_err(H2ErrorCode::StreamClosed, out));
        } else if self.role == H2Role::Server {
            // Client stream IDs must be odd and strictly monotonic.
            if (fh.stream_id & 1) == 0 || fh.stream_id <= self.last_peer_stream_id {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }

            self.last_peer_stream_id = fh.stream_id;
            if self_dep_err {
                action = ContAction::Reset(H2ErrorCode::ProtocolError);
            } else if self.goaway_sent
                || self.streams.len() >= self.local_settings.max_concurrent_streams as usize
            {
                action = ContAction::Reset(H2ErrorCode::RefusedStream);
            } else {
                let stream = H2Stream {
                    id: fh.stream_id,
                    state: StreamState::Open,
                    recv_window: i32::try_from(self.local_settings.initial_window_size)
                        .unwrap_or(DEFAULT_INITIAL_WINDOW_SIZE),
                    send_window: i32::try_from(self.peer_settings.initial_window_size)
                        .unwrap_or(DEFAULT_INITIAL_WINDOW_SIZE),
                    unacked_recv: 0,
                    expected_content_length: None,
                    received_data_bytes: 0,
                    response_sent: false,
                    headers_received: false,
                    trailers_received: false,
                    is_head_request: false,
                };

                if self.streams.try_push(stream).is_err() {
                    action = ContAction::Reset(H2ErrorCode::RefusedStream);
                }
            }
        } else {
            // Client received HEADERS for unknown/closed/server-pushed stream.
            if (fh.stream_id & 1) == 0 || self.is_stream_idle(fh.stream_id) {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }

            return Err(self.emit_goaway_err(H2ErrorCode::StreamClosed, out));
        }

        if self_dep_err && !matches!(action, ContAction::Discard | ContAction::Reset(_)) {
            action = ContAction::Reset(H2ErrorCode::ProtocolError);
        }

        // Fast path (99.99% of frames): complete single-frame HEADERS decoded directly from `frag`
        // with zero copy and zero 8 KiB stack memset!
        if end_headers {
            if frag.len() > self.limits.max_header_bytes {
                return Err(self.emit_goaway_err(H2ErrorCode::EnhanceYourCalm, out));
            }

            return self.finish_header_block_slice(fh.stream_id, end_stream, action, frag, out);
        }

        self.header_block_buf.clear();
        self.append_header_block_frag(frag, out)?;
        self.cont = Some(ContState {
            stream_id: fh.stream_id,
            end_stream,
            action,
            frames: 0,
        });

        Ok(None)
    }

    #[cold]
    #[inline(never)]
    fn handle_continuation(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let Some(mut cont) = self.cont else {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        };

        cont.frames = cont.frames.saturating_add(1);
        if cont.frames > self.limits.h2_max_continuation_frames {
            return Err(self.emit_goaway_err(H2ErrorCode::EnhanceYourCalm, out));
        }

        self.append_header_block_frag(payload, out)?;
        if (fh.flags & FLAG_END_HEADERS) != 0 {
            self.cont = None;
            let mut copy_raw = [const { MaybeUninit::<u8>::uninit() }; 8_192];
            let mut copy_buf = ByteBuf::from_uninit_slice(&mut copy_raw);
            let _ = copy_buf.put_slice(self.header_block_buf.as_slice());
            self.header_block_buf.clear();

            return self.finish_header_block_slice(
                cont.stream_id,
                cont.end_stream,
                cont.action,
                copy_buf.as_bytes(),
                out,
            );
        }

        self.cont = Some(cont);
        Ok(None)
    }

    fn append_header_block_frag(
        &mut self,
        frag: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<(), H2ConnError> {
        let new_len = self.header_block_buf.len().saturating_add(frag.len());
        if new_len > self.header_block_buf.capacity() || new_len > self.limits.max_header_bytes {
            return Err(self.emit_goaway_err(H2ErrorCode::EnhanceYourCalm, out));
        }

        if self.header_block_buf.try_extend_copied(frag).is_err() {
            return Err(self.emit_goaway_err(H2ErrorCode::EnhanceYourCalm, out));
        }

        Ok(())
    }

    fn finish_header_block_slice(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        action: ContAction,
        block: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        match action {
            ContAction::Discard => {
                self.bump_control_flood(out)?;
                self.decode_discard_bounded(block, out)?;
                Ok(None)
            }
            ContAction::Reset(code) => {
                self.decode_discard_bounded(block, out)?;
                self.local_reset(stream_id, code, out)
            }
            ContAction::Trailer => self.decode_trailers_block(stream_id, block, out),
            ContAction::Headers => match self.role {
                H2Role::Server => self.decode_request_block(stream_id, end_stream, block, out),
                H2Role::Client => self.decode_response_block(stream_id, end_stream, block, out),
            },
        }
    }

    fn decode_discard_bounded(
        &mut self,
        block: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<(), H2ConnError> {
        let max_discard = (self.local_settings.max_header_list_size as usize)
            .saturating_mul(4)
            .max(65_536);
        let mut decoded_bytes = 0usize;
        let res = self.hpack_dec.decode::<H2ErrorCode, _>(block, |n, v| {
            decoded_bytes = decoded_bytes
                .saturating_add(n.len())
                .saturating_add(v.len())
                .saturating_add(32);
            if decoded_bytes > max_discard {
                return Err(H2ErrorCode::EnhanceYourCalm);
            }

            Ok(())
        });

        match res {
            Ok(()) => Ok(()),
            Err(HpackDecodeErr::Hpack(_)) => {
                Err(self.emit_goaway_err(H2ErrorCode::CompressionError, out))
            }
            Err(HpackDecodeErr::Callback(code)) => Err(self.emit_goaway_err(code, out)),
        }
    }

    fn decode_trailers_block(
        &mut self,
        stream_id: u32,
        block: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let max_list_size = self.local_settings.max_header_list_size as usize;
        let max_headers = self.limits.max_headers;
        let mut decoded_list_size = 0usize;
        let mut header_count = 0usize;

        let res = self.hpack_dec.decode_h2(block, |name, value, kind| {
            decoded_list_size = decoded_list_size
                .saturating_add(name.len())
                .saturating_add(value.len())
                .saturating_add(32);
            header_count = header_count.saturating_add(1);
            if decoded_list_size > max_list_size || header_count > max_headers {
                return Err(H2ErrorCode::EnhanceYourCalm);
            }

            match kind {
                CachedH2Header::Custom => Ok(()),
                CachedH2Header::Known(k) if !is_forbidden_trailer(k) => Ok(()),
                _ => Err(H2ErrorCode::ProtocolError),
            }
        });

        match res {
            Ok(()) => {}
            Err(HpackDecodeErr::Hpack(_)) => {
                return Err(self.emit_goaway_err(H2ErrorCode::CompressionError, out));
            }
            Err(HpackDecodeErr::Callback(code)) => {
                return self.local_reset(stream_id, code, out);
            }
        }

        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            st.trailers_received = true;
            if let Some(cl) = st.expected_content_length
                && st.received_data_bytes != cl
            {
                return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
            }

            if st.state == StreamState::HalfClosedLocal {
                st.state = StreamState::Closed;
                self.record_peer_closed(stream_id);
                self.remove_stream_at(idx);
                self.note_stream_completed();
            } else {
                st.state = StreamState::HalfClosedRemote;
            }
        }

        Ok(Some(H2Event::Trailers { stream_id }))
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn decode_request_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let max_list_size = self.local_settings.max_header_list_size as usize;
        let max_headers = self.limits.max_headers;
        let mut decoded_list_size = 0usize;
        let mut header_count = 0usize;
        let mut method: Option<H2Span> = None;
        let mut scheme: Option<H2Span> = None;
        let mut authority: Option<H2Span> = None;
        let mut path: Option<H2Span> = None;
        let mut host_header: Option<H2Span> = None;
        let mut content_length: Option<u64> = None;
        let mut saw_regular = false;
        let mut cookie_raw = [const { MaybeUninit::<u8>::uninit() }; H2_HEADER_STORAGE_CAP];
        let mut cookie_buf = ByteBuf::from_uninit_slice(&mut cookie_raw);

        let H2LastHeaders::Request(ref mut req_hdrs) = self.last_headers else {
            return Err(self.emit_goaway_err(H2ErrorCode::InternalError, out));
        };

        req_hdrs.reset();
        let req_regular = &mut req_hdrs.headers;
        let req_storage = &mut req_hdrs.storage;

        let dec_res = self.hpack_dec.decode_h2(block, |name, value, kind| {
            // RFC 9113 §6.5.2 HPACK-bomb defense: bound decoded header list size & count.
            decoded_list_size = decoded_list_size
                .saturating_add(name.len())
                .saturating_add(value.len())
                .saturating_add(32);
            header_count = header_count.saturating_add(1);
            if decoded_list_size > max_list_size || header_count > max_headers {
                return Err(H2ErrorCode::EnhanceYourCalm);
            }

            let known = match kind {
                CachedH2Header::PseudoMethod => {
                    if saw_regular || method.is_some() {
                        return Err(H2ErrorCode::ProtocolError);
                    }

                    method = Some(push_span(req_storage, value).ok_or(H2ErrorCode::RefusedStream)?);
                    return Ok(());
                }
                CachedH2Header::PseudoScheme => {
                    if saw_regular || scheme.is_some() {
                        return Err(H2ErrorCode::ProtocolError);
                    }

                    scheme = Some(push_span(req_storage, value).ok_or(H2ErrorCode::RefusedStream)?);
                    return Ok(());
                }
                CachedH2Header::PseudoAuthority => {
                    if saw_regular || authority.is_some() {
                        return Err(H2ErrorCode::ProtocolError);
                    }

                    authority =
                        Some(push_span(req_storage, value).ok_or(H2ErrorCode::RefusedStream)?);
                    return Ok(());
                }
                CachedH2Header::PseudoPath => {
                    if saw_regular || path.is_some() {
                        return Err(H2ErrorCode::ProtocolError);
                    }

                    path = Some(push_span(req_storage, value).ok_or(H2ErrorCode::RefusedStream)?);
                    return Ok(());
                }
                CachedH2Header::Known(k) => Some(k),
                CachedH2Header::Custom => None,
                CachedH2Header::PseudoStatus | CachedH2Header::Invalid => {
                    return Err(H2ErrorCode::ProtocolError);
                }
            };

            saw_regular = true;
            if known == Some(WellKnownHeader::ContentLength) {
                if content_length.is_some() {
                    return Err(H2ErrorCode::ProtocolError);
                }

                let cl = parse_u64_ascii(value).map_err(|_| H2ErrorCode::ProtocolError)?;
                content_length = Some(cl);
            } else if known == Some(WellKnownHeader::Host) {
                let hs = core::str::from_utf8(value).map_err(|_| H2ErrorCode::ProtocolError)?;
                let _ = Authority::parse_http_host(hs).map_err(|_| H2ErrorCode::ProtocolError)?;
                if host_header.is_some() {
                    return Err(H2ErrorCode::ProtocolError);
                }

                let val_span = push_span(req_storage, value).ok_or(H2ErrorCode::RefusedStream)?;
                host_header = Some(val_span);
                let _ = req_regular
                    .try_push(H2StoredHeader {
                        name: H2StoredName::Known(WellKnownHeader::Host),
                        value: val_span,
                    })
                    .map_err(|_| H2ErrorCode::RefusedStream)?;
                return Ok(());
            } else if known == Some(WellKnownHeader::Cookie) {
                // RFC 9113 §8.2.3: concatenate multiple `cookie` fields with `"; "`.
                if !cookie_buf.is_empty() {
                    let _ = cookie_buf
                        .put_slice(b"; ")
                        .map_err(|_| H2ErrorCode::RefusedStream)?;
                }

                let _ = cookie_buf
                    .put_slice(value)
                    .map_err(|_| H2ErrorCode::RefusedStream)?;
                return Ok(());
            }

            let stored_name = match known {
                Some(k) => H2StoredName::Known(k),
                None => H2StoredName::Custom(
                    push_span(req_storage, name).ok_or(H2ErrorCode::RefusedStream)?,
                ),
            };

            let val_span = push_span(req_storage, value).ok_or(H2ErrorCode::RefusedStream)?;
            let _ = req_regular
                .try_push(H2StoredHeader {
                    name: stored_name,
                    value: val_span,
                })
                .map_err(|_| H2ErrorCode::RefusedStream)?;
            Ok(())
        });

        match dec_res {
            Ok(()) => {}
            Err(HpackDecodeErr::Hpack(_)) => {
                return Err(self.emit_goaway_err(H2ErrorCode::CompressionError, out));
            }
            Err(HpackDecodeErr::Callback(code)) => {
                return self.local_reset(stream_id, code, out);
            }
        }

        if !cookie_buf.is_empty() {
            let Some(val_span) = push_span(req_storage, cookie_buf.as_bytes()) else {
                return self.local_reset(stream_id, H2ErrorCode::RefusedStream, out);
            };

            if req_regular
                .try_push(H2StoredHeader {
                    name: H2StoredName::Known(WellKnownHeader::Cookie),
                    value: val_span,
                })
                .is_err()
            {
                return self.local_reset(stream_id, H2ErrorCode::RefusedStream, out);
            }
        }

        // Validate mandatory pseudo-headers (RFC 9113 §8.3.1).
        let Some(m) = method else {
            return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
        };

        let storage_slice = req_storage.as_slice();
        if let (Some(auth), Some(h)) = (authority, host_header)
            && !auth
                .as_str(storage_slice)
                .eq_ignore_ascii_case(h.as_str(storage_slice))
        {
            return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
        }

        let m_str = m.as_str(storage_slice);
        let (sc, pa) = if m_str == "CONNECT" {
            if authority.is_none() || scheme.is_some() || path.is_some() {
                return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
            }

            (H2Span::EMPTY, H2Span::EMPTY)
        } else {
            let (Some(s), Some(p)) = (scheme, path) else {
                return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
            };

            if p.as_str(storage_slice) == "*" && m_str != "OPTIONS" {
                return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
            }

            (s, p)
        };

        if let Some(cl) = content_length
            && end_stream
            && cl != 0
        {
            return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
        }

        req_hdrs.stream_id = stream_id;
        req_hdrs.method = m;
        req_hdrs.scheme = sc;
        req_hdrs.authority = authority.unwrap_or(H2Span::EMPTY);
        req_hdrs.path = pa;
        req_hdrs.content_length = content_length;
        req_hdrs.end_stream = end_stream;

        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            st.headers_received = true;
            st.expected_content_length = content_length;
            if end_stream {
                st.state = StreamState::HalfClosedRemote;
            }
        }

        Ok(Some(H2Event::RequestHeaders {
            stream_id,
            end_stream,
        }))
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn decode_response_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let max_list_size = self.local_settings.max_header_list_size as usize;
        let max_headers = self.limits.max_headers;
        let mut decoded_list_size = 0usize;
        let mut header_count = 0usize;
        let mut status: Option<StatusCode> = None;
        let mut content_length: Option<u64> = None;
        let mut saw_regular = false;

        let H2LastHeaders::Response(ref mut resp_hdrs) = self.last_headers else {
            return Err(self.emit_goaway_err(H2ErrorCode::InternalError, out));
        };

        resp_hdrs.reset();
        let resp_regular = &mut resp_hdrs.headers;
        let resp_storage = &mut resp_hdrs.storage;

        let dec_res = self.hpack_dec.decode_h2(block, |name, value, kind| {
            decoded_list_size = decoded_list_size
                .saturating_add(name.len())
                .saturating_add(value.len())
                .saturating_add(32);
            header_count = header_count.saturating_add(1);
            if decoded_list_size > max_list_size || header_count > max_headers {
                return Err(H2ErrorCode::EnhanceYourCalm);
            }

            let known = match kind {
                CachedH2Header::PseudoStatus => {
                    if saw_regular || status.is_some() {
                        return Err(H2ErrorCode::ProtocolError);
                    }

                    status =
                        Some(StatusCode::parse_bytes(value).ok_or(H2ErrorCode::ProtocolError)?);
                    return Ok(());
                }
                CachedH2Header::Known(k) => Some(k),
                CachedH2Header::Custom => None,
                CachedH2Header::PseudoMethod
                | CachedH2Header::PseudoScheme
                | CachedH2Header::PseudoAuthority
                | CachedH2Header::PseudoPath
                | CachedH2Header::Invalid => {
                    return Err(H2ErrorCode::ProtocolError);
                }
            };

            saw_regular = true;
            if known == Some(WellKnownHeader::ContentLength) {
                if content_length.is_some() {
                    return Err(H2ErrorCode::ProtocolError);
                }

                content_length =
                    Some(parse_u64_ascii(value).map_err(|_| H2ErrorCode::ProtocolError)?);
            }

            let stored_name = match known {
                Some(k) => H2StoredName::Known(k),
                None => H2StoredName::Custom(
                    push_span(resp_storage, name).ok_or(H2ErrorCode::RefusedStream)?,
                ),
            };

            let val_span = push_span(resp_storage, value).ok_or(H2ErrorCode::RefusedStream)?;
            let _ = resp_regular
                .try_push(H2StoredHeader {
                    name: stored_name,
                    value: val_span,
                })
                .map_err(|_| H2ErrorCode::RefusedStream)?;
            Ok(())
        });

        match dec_res {
            Ok(()) => {}
            Err(HpackDecodeErr::Hpack(_)) => {
                return Err(self.emit_goaway_err(H2ErrorCode::CompressionError, out));
            }
            Err(HpackDecodeErr::Callback(code)) => {
                return self.local_reset(stream_id, code, out);
            }
        }

        let Some(st_code) = status else {
            return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
        };

        if st_code.is_informational() && end_stream {
            return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
        }

        resp_hdrs.stream_id = stream_id;
        resp_hdrs.status = st_code;
        resp_hdrs.content_length = content_length;
        resp_hdrs.end_stream = end_stream;

        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            if !st_code.is_informational() {
                st.headers_received = true;
                if st_code == StatusCode::NO_CONTENT && content_length.is_some_and(|cl| cl != 0) {
                    return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
                }

                let expected_cl = if st.is_head_request || st_code.forbids_body() {
                    Some(0)
                } else {
                    content_length
                };

                if end_stream && expected_cl.is_some_and(|cl| cl != 0) {
                    return self.local_reset(stream_id, H2ErrorCode::ProtocolError, out);
                }

                st.expected_content_length = expected_cl;
            }

            if end_stream {
                if st.state == StreamState::HalfClosedLocal {
                    st.state = StreamState::Closed;
                    self.record_peer_closed(stream_id);
                    self.remove_stream_at(idx);
                    self.note_stream_completed();
                } else {
                    st.state = StreamState::HalfClosedRemote;
                }
            }
        }

        Ok(Some(H2Event::ResponseHeaders {
            stream_id,
            status: st_code,
            end_stream,
        }))
    }

    fn handle_priority(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if fh.stream_id == 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        if payload.len() != 5 {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }

        let dep = read_be_u32(payload) & 0x7FFF_FFFF;
        if dep == fh.stream_id {
            self.bump_control_flood(out)?;
            return self.local_reset(fh.stream_id, H2ErrorCode::ProtocolError, out);
        }

        Ok(None)
    }

    fn handle_rst_stream(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if fh.stream_id == 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        if payload.len() != 4 {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }

        if self.is_stream_idle(fh.stream_id) {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        let error = H2ErrorCode::from_u32(read_be_u32(payload));
        if let Some(idx) = self.find_stream_idx(fh.stream_id) {
            let unresponded = self
                .streams
                .as_slice()
                .get(idx)
                .is_some_and(|s| !s.response_sent);
            self.remove_stream_at(idx);
            // CVE-2023-44487 Rapid Reset defense.
            if unresponded {
                self.rapid_reset_count = self.rapid_reset_count.saturating_add(1);
                if self.rapid_reset_count > self.limits.h2_max_rapid_resets {
                    return Err(self.emit_goaway_err(H2ErrorCode::EnhanceYourCalm, out));
                }
            }
        }

        Ok(Some(H2Event::StreamReset {
            stream_id: fh.stream_id,
            error,
        }))
    }

    fn handle_settings(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if fh.stream_id != 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        if (fh.flags & FLAG_ACK) != 0 {
            if !payload.is_empty() {
                return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
            }

            return Ok(None);
        }

        if !payload.len().is_multiple_of(6) {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }

        if payload.is_empty() {
            self.bump_control_flood(out)?;
        }

        self.apply_peer_settings(payload, Some(out))?;
        self.peer_settings_received = true;

        // Send mandatory SETTINGS ACK.
        let ack = FrameHeader {
            length: 0,
            frame_type: FRAME_SETTINGS,
            flags: FLAG_ACK,
            stream_id: 0,
        };

        if out.remaining() < FRAME_HEADER_LEN {
            return Err(self.emit_goaway_err(H2ErrorCode::InternalError, out));
        }

        let _ = ack.encode(out);
        Ok(Some(H2Event::SettingsApplied))
    }

    fn apply_peer_settings(
        &mut self,
        payload: &[u8],
        mut out: Option<&mut ByteBuf<'_>>,
    ) -> Result<(), H2ConnError> {
        let (chunks, _) = payload.as_chunks::<6>();
        for chunk in chunks {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                SETTING_HEADER_TABLE_SIZE => {
                    self.peer_settings.header_table_size = val;
                    let capped = (val as usize).min(4_096);
                    self.hpack_enc.set_max_table_size(capped);
                }
                SETTING_ENABLE_PUSH => {
                    if val > 1 || (self.role == H2Role::Client && val != 0) {
                        return Err(if let Some(o) = out.as_deref_mut() {
                            self.emit_goaway_err(H2ErrorCode::ProtocolError, o)
                        } else {
                            self.conn_err(H2ErrorCode::ProtocolError)
                        });
                    }

                    self.peer_settings.enable_push = val == 1;
                }
                SETTING_MAX_CONCURRENT_STREAMS => {
                    self.peer_settings.max_concurrent_streams = val;
                }
                SETTING_INITIAL_WINDOW_SIZE => {
                    if val > (MAX_FLOW_WINDOW as u32) {
                        return Err(if let Some(o) = out.as_deref_mut() {
                            self.emit_goaway_err(H2ErrorCode::FlowControlError, o)
                        } else {
                            self.conn_err(H2ErrorCode::FlowControlError)
                        });
                    }

                    let old_win = i64::from(self.peer_settings.initial_window_size);
                    let new_win = i64::from(val);
                    let delta = new_win - old_win;
                    self.peer_settings.initial_window_size = val;

                    for st in self.streams.as_mut_slice() {
                        let updated = i64::from(st.send_window) + delta;
                        if updated > i64::from(MAX_FLOW_WINDOW) {
                            return Err(if let Some(o) = out.as_deref_mut() {
                                self.emit_goaway_err(H2ErrorCode::FlowControlError, o)
                            } else {
                                self.conn_err(H2ErrorCode::FlowControlError)
                            });
                        }

                        #[allow(clippy::cast_possible_truncation)]
                        {
                            st.send_window = updated as i32;
                        }
                    }
                }
                SETTING_MAX_FRAME_SIZE => {
                    if !(DEFAULT_MAX_FRAME_SIZE..=MAX_ALLOWED_FRAME_SIZE).contains(&val) {
                        return Err(if let Some(o) = out.as_deref_mut() {
                            self.emit_goaway_err(H2ErrorCode::ProtocolError, o)
                        } else {
                            self.conn_err(H2ErrorCode::ProtocolError)
                        });
                    }

                    self.peer_settings.max_frame_size = val;
                }
                SETTING_MAX_HEADER_LIST_SIZE => {
                    self.peer_settings.max_header_list_size = val;
                }
                _ => {
                    // RFC 9113 §6.5.2: unknown settings MUST be ignored.
                }
            }
        }

        Ok(())
    }

    fn handle_ping(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if fh.stream_id != 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        if payload.len() != 8 {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }

        let mut opaque = [0u8; 8];
        opaque.copy_from_slice(payload);
        if (fh.flags & FLAG_ACK) != 0 {
            return Ok(Some(H2Event::PingAck(opaque)));
        }

        self.bump_control_flood(out)?;
        let _ = Self::send_ping(opaque, true, out);
        Ok(None)
    }

    fn handle_goaway(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if fh.stream_id != 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        if payload.len() < 8 {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }

        let last_stream_id = read_be_u32(payload) & 0x7FFF_FFFF;
        let error = H2ErrorCode::from_u32(read_be_u32(payload.get(4..).unwrap_or(&[])));
        self.goaway_received = true;

        Ok(Some(H2Event::GoAway {
            last_stream_id,
            error,
        }))
    }

    fn handle_window_update(
        &mut self,
        fh: FrameHeader,
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if payload.len() != 4 {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }

        let inc = read_be_u32(payload) & 0x7FFF_FFFF;
        if inc == 0 {
            if fh.stream_id == 0 {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }

            self.bump_control_flood(out)?;
            return self.local_reset(fh.stream_id, H2ErrorCode::ProtocolError, out);
        }

        if fh.stream_id == 0 {
            let next = i64::from(self.conn_send_window) + i64::from(inc);
            if next > i64::from(MAX_FLOW_WINDOW) {
                return Err(self.emit_goaway_err(H2ErrorCode::FlowControlError, out));
            }

            #[allow(clippy::cast_possible_truncation)]
            {
                self.conn_send_window = next as i32;
            }

            return Ok(None);
        }

        if let Some(idx) = self.find_stream_idx(fh.stream_id) {
            if let Some(st) = self.streams.as_mut_slice().get_mut(idx) {
                let next = i64::from(st.send_window) + i64::from(inc);
                if next > i64::from(MAX_FLOW_WINDOW) {
                    return self.local_reset(fh.stream_id, H2ErrorCode::FlowControlError, out);
                }

                #[allow(clippy::cast_possible_truncation)]
                {
                    st.send_window = next as i32;
                }
            }
        } else if self.is_stream_idle(fh.stream_id) {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        Ok(None)
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    #[inline]
    fn write_header_block_frames(
        &self,
        stream_id: u32,
        block: &[u8],
        end_stream: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        let max_frame = (self.peer_settings.max_frame_size as usize).max(1);
        if block.len() <= max_frame {
            let total_needed = block.len().saturating_add(FRAME_HEADER_LEN);
            if out.remaining() < total_needed {
                return Err(CapError);
            }

            let flags = FLAG_END_HEADERS | u8::from(end_stream);
            #[allow(clippy::cast_possible_truncation)]
            let hdr = FrameHeader {
                length: block.len() as u32,
                frame_type: FRAME_HEADERS,
                flags,
                stream_id,
            };

            hdr.encode(out)?;
            let _ = out.put_slice(block)?;
            return Ok(());
        }

        Self::write_header_block_frames_continued(max_frame, stream_id, block, end_stream, out)
    }

    #[cold]
    #[inline(never)]
    fn write_header_block_frames_continued(
        max_frame: usize,
        stream_id: u32,
        block: &[u8],
        end_stream: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        let n_frames = block.len().div_ceil(max_frame);
        let total_needed = block
            .len()
            .saturating_add(n_frames.saturating_mul(FRAME_HEADER_LEN));
        if out.remaining() < total_needed {
            return Err(CapError);
        }

        let mut off = 0usize;
        let mut first = true;
        loop {
            let chunk_len = (block.len() - off).min(max_frame);
            let is_last = off + chunk_len == block.len();
            let mut flags = 0u8;
            if first && end_stream {
                flags |= FLAG_END_STREAM;
            }

            if is_last {
                flags |= FLAG_END_HEADERS;
            }

            #[allow(clippy::cast_possible_truncation)]
            let hdr = FrameHeader {
                length: chunk_len as u32,
                frame_type: if first {
                    FRAME_HEADERS
                } else {
                    FRAME_CONTINUATION
                },
                flags,
                stream_id,
            };

            hdr.encode(out)?;
            let _ = out.put_slice(block.get(off..off + chunk_len).unwrap_or(&[]))?;
            off += chunk_len;
            first = false;
            if is_last {
                break;
            }
        }

        Ok(())
    }

    fn find_stream_idx(&self, stream_id: u32) -> Option<usize> {
        self.streams
            .as_slice()
            .iter()
            .position(|s| s.id == stream_id)
    }

    fn is_stream_idle(&self, stream_id: u32) -> bool {
        if self.local_reset_ring.contains(&stream_id) || self.peer_closed_ring.contains(&stream_id)
        {
            return false;
        }

        match self.role {
            H2Role::Server => {
                if (stream_id & 1) == 1 {
                    stream_id > self.last_peer_stream_id
                } else {
                    stream_id >= self.next_local_stream_id
                }
            }
            H2Role::Client => {
                if (stream_id & 1) == 1 {
                    stream_id >= self.next_local_stream_id
                } else {
                    stream_id > self.last_peer_stream_id
                }
            }
        }
    }

    fn record_local_reset(&mut self, stream_id: u32) {
        if let Some(slot) = self.local_reset_ring.get_mut(self.local_reset_cursor) {
            *slot = stream_id;
        }

        self.local_reset_cursor = (self.local_reset_cursor + 1) % self.local_reset_ring.len();
    }

    fn record_peer_closed(&mut self, stream_id: u32) {
        if let Some(slot) = self.peer_closed_ring.get_mut(self.peer_closed_cursor) {
            *slot = stream_id;
        }

        self.peer_closed_cursor = (self.peer_closed_cursor + 1) % self.peer_closed_ring.len();
    }

    fn remove_stream_at(&mut self, idx: usize) {
        let _ = self.streams.swap_remove(idx);
    }

    fn close_local_stream(&mut self, stream_id: u32) {
        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            if st.state == StreamState::HalfClosedRemote {
                st.state = StreamState::Closed;
                self.record_peer_closed(stream_id);
                self.remove_stream_at(idx);
                self.note_stream_completed();
            } else {
                st.state = StreamState::HalfClosedLocal;
            }
        }
    }

    /// Locally resets a stream (`MadeYouReset` CVE-2025-8671 defense: counts against rapid-reset
    /// budget and notifies the driver via `H2Event::StreamReset`).
    fn local_reset(
        &mut self,
        stream_id: u32,
        code: H2ErrorCode,
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let is_peer_opened = match self.role {
            H2Role::Server => (stream_id & 1) == 1,
            H2Role::Client => (stream_id & 1) == 0,
        };

        let _ = self.send_rst_stream(stream_id, code, out);
        if is_peer_opened {
            self.rapid_reset_count = self.rapid_reset_count.saturating_add(1);
            if self.rapid_reset_count > self.limits.h2_max_rapid_resets {
                return Err(self.emit_goaway_err(H2ErrorCode::EnhanceYourCalm, out));
            }
        }

        Ok(Some(H2Event::StreamReset {
            stream_id,
            error: code,
        }))
    }

    #[inline]
    const fn note_stream_completed(&mut self) {
        self.completed_streams = self.completed_streams.wrapping_add(1);
        // Branchlessly decay flood counters every 8 completed streams.
        let shift = if self.completed_streams.trailing_zeros() >= 3 {
            1u32
        } else {
            0u32
        };

        self.rapid_reset_count >>= shift;
        self.control_flood_count >>= shift;
    }

    fn bump_control_flood(&mut self, out: &mut ByteBuf<'_>) -> Result<(), H2ConnError> {
        self.control_flood_count = self.control_flood_count.saturating_add(1);
        if self.control_flood_count > self.limits.h2_max_control_flood {
            return Err(self.emit_goaway_err(H2ErrorCode::EnhanceYourCalm, out));
        }

        Ok(())
    }

    #[inline]
    const fn conn_err(&self, code: H2ErrorCode) -> H2ConnError {
        H2ConnError {
            code,
            last_stream_id: self.last_peer_stream_id,
        }
    }

    fn emit_goaway_err(&mut self, code: H2ErrorCode, out: &mut ByteBuf<'_>) -> H2ConnError {
        let last = self.last_peer_stream_id;
        let _ = self.send_goaway(last, code, out);
        H2ConnError {
            code,
            last_stream_id: last,
        }
    }
}

const H2_FORBIDDEN_MASK: u64 = WellKnownHeader::Connection.bit()
    | WellKnownHeader::KeepAlive.bit()
    | WellKnownHeader::ProxyConnection.bit()
    | WellKnownHeader::TransferEncoding.bit()
    | WellKnownHeader::Upgrade.bit();

/// Secrets, and values that differ in every request and would only push others out of the table.
const H2_UNINDEXED_MASK: u64 = WellKnownHeader::Authorization.bit()
    | WellKnownHeader::Cookie.bit()
    | WellKnownHeader::SetCookie.bit()
    | WellKnownHeader::Traceparent.bit()
    | WellKnownHeader::Tracestate.bit();

/// Pre-validated HTTP/2 header classification cached in HPACK tables so indexed
/// lookups avoid re-scanning immutable header names and values on every stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CachedH2Header {
    Invalid,
    PseudoMethod,
    PseudoScheme,
    PseudoAuthority,
    PseudoPath,
    PseudoStatus,
    Custom,
    Known(WellKnownHeader),
}

const _: () = assert!(size_of::<CachedH2Header>() == 1);

/// Classifies and validates an HTTP/2 `(name, value)` pair once on literal decode/insertion.
pub(crate) fn classify_h2_header(name: &[u8], value: &[u8]) -> CachedH2Header {
    if name.starts_with(b":") {
        let Ok(val_str) = core::str::from_utf8(value) else {
            return CachedH2Header::Invalid;
        };

        return match name {
            b":method" if Method::parse(value).is_ok() => CachedH2Header::PseudoMethod,
            b":scheme" if is_valid_h2_scheme(value) => CachedH2Header::PseudoScheme,
            b":authority" if Authority::parse_http_host(val_str).is_ok() => {
                CachedH2Header::PseudoAuthority
            }
            b":path" if is_valid_h2_path(value) => CachedH2Header::PseudoPath,
            b":status" if StatusCode::parse_bytes(value).is_some() => CachedH2Header::PseudoStatus,
            _ => CachedH2Header::Invalid,
        };
    }

    match validate_h2_regular_header(name, value) {
        Ok(Some(k)) => CachedH2Header::Known(k),
        Ok(None) => CachedH2Header::Custom,
        Err(_) => CachedH2Header::Invalid,
    }
}

#[inline]
fn validate_h2_regular_header(
    name: &[u8],
    value: &[u8],
) -> Result<Option<WellKnownHeader>, H2ErrorCode> {
    let parsed_name = HeaderName::parse_h2(name).map_err(|_| H2ErrorCode::ProtocolError)?;
    let _ = HeaderValue::parse_h2(value).map_err(|_| H2ErrorCode::ProtocolError)?;
    let known = parsed_name.as_known();

    if let Some(k) = known {
        // RFC 9113 §8.2.2: connection-specific headers are strictly forbidden in HTTP/2.
        if (k.bit() & H2_FORBIDDEN_MASK) != 0 {
            return Err(H2ErrorCode::ProtocolError);
        }

        if k == WellKnownHeader::Te && value != b"trailers" {
            return Err(H2ErrorCode::ProtocolError);
        }
    }

    Ok(known)
}

const fn is_forbidden_trailer(k: WellKnownHeader) -> bool {
    k.is_transport_managed()
        || matches!(
            k,
            WellKnownHeader::Host
                | WellKnownHeader::Authorization
                | WellKnownHeader::Expect
                | WellKnownHeader::Range
                | WellKnownHeader::IfMatch
                | WellKnownHeader::IfNoneMatch
                | WellKnownHeader::IfModifiedSince
                | WellKnownHeader::IfUnmodifiedSince
                | WellKnownHeader::IfRange
                | WellKnownHeader::CacheControl
                | WellKnownHeader::ContentRange
        )
}

#[inline]
fn encode_regular_headers_hpack<const N: usize>(
    enc: &mut HpackEncoder,
    headers: &Headers<'_, N>,
    skip_host: bool,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    for h in headers.as_slice() {
        // RFC 9113 §8.2.1 forbids leading/trailing SP/HTAB in HTTP/2 field values.
        let val = trim_ascii_ws(h.value.as_bytes());
        match h.name {
            HeaderName::Known(k) => {
                if skip_host && k == WellKnownHeader::Host {
                    continue;
                }

                let bit = k.bit();
                // Strip HTTP/1.x hop-by-hop connection headers automatically when emitting HTTP/2.
                if (bit & H2_FORBIDDEN_MASK) != 0 {
                    continue;
                }

                let sensitive = (bit & H2_UNINDEXED_MASK) != 0;
                // `WellKnownHeader::as_str` is already canonical lowercase ASCII.
                enc.encode_header(k.as_str().as_bytes(), val, sensitive, true, out)?;
            }
            HeaderName::Custom(c) => {
                let sensitive = c.as_str().eq_ignore_ascii_case("proxy-authorization");
                let raw_name = c.as_str().as_bytes();
                if raw_name.iter().any(u8::is_ascii_uppercase) {
                    if raw_name.len() > 256 {
                        return Err(CapError);
                    }

                    let mut lower = [0u8; 256];
                    let n = raw_name.len();
                    for (dst, &b) in lower.iter_mut().take(n).zip(raw_name.iter()) {
                        *dst = b.to_ascii_lowercase();
                    }

                    enc.encode_header(lower.get(..n).unwrap_or(&[]), val, sensitive, true, out)?;
                } else {
                    enc.encode_header(raw_name, val, sensitive, true, out)?;
                }
            }
        }
    }

    Ok(())
}

fn strip_padding(flags: u8, payload: &[u8]) -> Result<&[u8], H2ErrorCode> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }

    let Some(&pad_len) = payload.first() else {
        return Err(H2ErrorCode::FrameSizeError);
    };

    let pad = usize::from(pad_len);
    if 1 + pad > payload.len() {
        return Err(H2ErrorCode::ProtocolError);
    }

    Ok(payload.get(1..payload.len() - pad).unwrap_or(&[]))
}

#[inline]
fn read_be_u32(src: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    if let Some(s) = src.get(..4) {
        b.copy_from_slice(s);
    }

    u32::from_be_bytes(b)
}

#[inline]
fn put_setting(buf: &mut [u8], pos: &mut usize, id: u16, val: u32) {
    if let Some(s) = buf.get_mut(*pos..*pos + 2) {
        s.copy_from_slice(&id.to_be_bytes());
    }

    if let Some(s) = buf.get_mut(*pos + 2..*pos + 6) {
        s.copy_from_slice(&val.to_be_bytes());
    }

    *pos += 6;
}

/// Validates RFC 3986 §3.1 scheme (`ALPHA *(ALPHA / DIGIT / "+" / "-" / ".")`).
#[inline]
fn is_valid_h2_scheme(bytes: &[u8]) -> bool {
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };

    first.is_ascii_alphabetic()
        && rest
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Validates RFC 9113 §8.3.1 `:path` pseudo-header: non-empty visible ASCII (`0x21..=0x7E`),
/// starting with `/` or equal to `*`.
#[inline]
fn is_valid_h2_path(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }

    if bytes == b"*" {
        return true;
    }

    bytes.first() == Some(&b'/') && bytes.iter().all(|&b| (0x21..=0x7E).contains(&b))
}
