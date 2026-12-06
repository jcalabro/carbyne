//! Complete RFC 9113 HTTP/2 sans-I/O framing, multiplexing, flow control, header validation,
//! and CVE-hardened connection state machine (Rapid Reset, CONTINUATION flood, control floods).
//!
//! Zero heap allocations: all open streams, HPACK state, and header-block assembly buffers live in
//! bounded, fixed-capacity inline storage.

use core::mem::MaybeUninit;

use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::{CapError, InlineVec};
use rcore_net::Authority;
use rcore_text::parse_u64_ascii;

use crate::hpack::{HpackDecodeErr, HpackDecoder, HpackEncoder};
use crate::types::{
    HeaderName, HeaderValue, Headers, HttpLimits, Method, StatusCode, WellKnownHeader,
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

/// Decoded HTTP/2 request headers delivered by [`H2Connection::step`].
#[derive(Debug, Clone)]
pub struct H2RequestHeaders {
    pub stream_id: u32,
    pub method: InlineStr<16>,
    pub scheme: InlineStr<16>,
    pub authority: InlineStr<128>,
    pub path: InlineStr<512>,
    pub content_length: Option<u64>,
    pub end_stream: bool,
    /// Decoded regular headers stored as owned `(name, value)` pairs.
    pub regular_headers: InlineVec<(InlineStr<48>, InlineStr<128>), 16>,
}

impl H2RequestHeaders {
    #[must_use]
    const fn empty() -> Self {
        Self {
            stream_id: 0,
            method: InlineStr::new(),
            scheme: InlineStr::new(),
            authority: InlineStr::new(),
            path: InlineStr::new(),
            content_length: None,
            end_stream: false,
            regular_headers: InlineVec::new(),
        }
    }
}

/// Decoded HTTP/2 response headers stored inside [`H2Connection::last_response_headers`].
#[derive(Debug, Clone)]
pub struct H2ResponseHeaders {
    pub stream_id: u32,
    pub status: StatusCode,
    pub content_length: Option<u64>,
    pub end_stream: bool,
    pub regular_headers: InlineVec<(InlineStr<48>, InlineStr<128>), 16>,
}

impl H2ResponseHeaders {
    #[must_use]
    const fn empty() -> Self {
        Self {
            stream_id: 0,
            status: StatusCode::OK,
            content_length: None,
            end_stream: false,
            regular_headers: InlineVec::new(),
        }
    }
}

/// Compact `Copy` events emitted by [`H2Connection::step`] to the async server/client driver.
///
/// Header details live inside [`H2Connection::last_request_headers`] /
/// [`H2Connection::last_response_headers`] and payload bytes live in [`H2Connection::last_data`],
/// avoiding multi-kilobyte stack copies on every frame step.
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
    /// Application `DATA` chunk received (`payload` is copied/sliced from frame).
    Data {
        stream_id: u32,
        len: usize,
        end_stream: bool,
    },
    /// Peer reset stream `stream_id`.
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

#[derive(Debug, Clone, Copy)]
struct ContState {
    stream_id: u32,
    end_stream: bool,
    is_trailer: bool,
    frames: u16,
}

/// Complete RFC 9113 HTTP/2 connection state machine (server or client, zero heap).
pub struct H2Connection {
    role: H2Role,
    limits: HttpLimits,
    preface_verified: bool,
    local_settings: H2Settings,
    peer_settings: H2Settings,
    conn_recv_window: i32,
    conn_send_window: i32,
    conn_unacked_recv: u32,
    last_peer_stream_id: u32,
    next_local_stream_id: u32,
    goaway_sent: bool,
    goaway_received: bool,
    rapid_reset_count: u32,
    control_flood_count: u32,
    hpack_dec: HpackDecoder,
    hpack_enc: HpackEncoder,
    streams: InlineVec<H2Stream, MAX_OPEN_STREAMS>,
    // Recently closed stream IDs ring (distinguishes idle vs closed for RST_STREAM/DATA).
    closed_ring: [u32; 64],
    closed_cursor: usize,
    // Reassembly buffer for `HEADERS` + `CONTINUATION` fragments.
    cont: Option<ContState>,
    header_block_buf: [u8; 8_192],
    header_block_len: usize,
    // Last decoded `DATA` payload slice copy (avoids lifetime coupling with `src`).
    last_data_buf: [u8; 8_192],
    last_data_len: usize,
    // Last decoded request/response headers stored in-place (zero return-value memcpy).
    last_req_headers: H2RequestHeaders,
    last_resp_headers: H2ResponseHeaders,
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
        let local_settings = H2Settings {
            header_table_size: limits.h2_header_table_size,
            enable_push: false,
            max_concurrent_streams: limits
                .h2_max_concurrent_streams
                .min(MAX_OPEN_STREAMS as u32),
            initial_window_size: limits.h2_initial_window_size,
            max_frame_size: limits
                .h2_max_frame_size
                .clamp(DEFAULT_MAX_FRAME_SIZE, MAX_ALLOWED_FRAME_SIZE),
            max_header_list_size: u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX),
        };
        let next_local_stream_id = match role {
            H2Role::Client => 1,
            H2Role::Server => 2,
        };
        Self {
            role,
            limits,
            preface_verified: role == H2Role::Client,
            local_settings,
            peer_settings: H2Settings::RFC_DEFAULT,
            conn_recv_window: DEFAULT_INITIAL_WINDOW_SIZE,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE,
            conn_unacked_recv: 0,
            last_peer_stream_id: 0,
            next_local_stream_id,
            goaway_sent: false,
            goaway_received: false,
            rapid_reset_count: 0,
            control_flood_count: 0,
            hpack_dec: HpackDecoder::new(limits.h2_header_table_size as usize),
            hpack_enc: HpackEncoder::new(4_096),
            streams: InlineVec::new(),
            closed_ring: [0; 64],
            closed_cursor: 0,
            cont: None,
            header_block_buf: [0; 8_192],
            header_block_len: 0,
            last_data_buf: [0; 8_192],
            last_data_len: 0,
            last_req_headers: H2RequestHeaders::empty(),
            last_resp_headers: H2ResponseHeaders::empty(),
        }
    }

    /// Marks the client preface as already verified (e.g. after `h2c` prior-knowledge detection).
    #[inline]
    pub const fn mark_preface_verified(&mut self) {
        self.preface_verified = true;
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

    /// Accesses the payload bytes of the most recently emitted [`H2Event::Data`].
    #[must_use]
    #[inline]
    pub fn last_data(&self) -> &[u8] {
        self.last_data_buf.get(..self.last_data_len).unwrap_or(&[])
    }

    /// Accesses the decoded request headers of the most recently emitted [`H2Event::RequestHeaders`].
    #[must_use]
    #[inline]
    pub const fn last_request_headers(&self) -> &H2RequestHeaders {
        &self.last_req_headers
    }

    /// Accesses the decoded response headers of the most recently emitted [`H2Event::ResponseHeaders`].
    #[must_use]
    #[inline]
    pub const fn last_response_headers(&self) -> &H2ResponseHeaders {
        &self.last_resp_headers
    }

    /// Writes the initial preface (for `Client`) and initial `SETTINGS` frame into `out`.
    pub fn write_initial_preface(&mut self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        if self.role == H2Role::Client {
            let _ = out.put_slice(CLIENT_PREFACE)?;
        }
        self.encode_local_settings(out)
    }

    /// Applies raw 6-byte settings pairs decoded from an HTTP/1.1 `HTTP2-Settings` upgrade header.
    pub fn apply_upgrade_settings(&mut self, payload: &[u8]) -> Result<(), H2ConnError> {
        self.apply_peer_settings(payload)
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
        };
        self.streams
            .try_push(stream)
            .map(|_| ())
            .map_err(|_| self.conn_err(H2ErrorCode::InternalError))
    }

    /// Encodes local `SETTINGS` frame into `out`.
    pub fn encode_local_settings(&self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let mut payload = [0u8; 30];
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

        #[allow(clippy::cast_possible_truncation)]
        let hdr = FrameHeader {
            length: p as u32,
            frame_type: FRAME_SETTINGS,
            flags: 0,
            stream_id: 0,
        };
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

        // Enforce local `SETTINGS_MAX_FRAME_SIZE` before waiting for payload.
        if fh.length > self.local_settings.max_frame_size {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }

        let total_frame = FRAME_HEADER_LEN + (fh.length as usize);
        if rem.len() < total_frame {
            return Ok((consumed, None));
        }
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

        let ev = match fh.frame_type {
            FRAME_DATA => self.handle_data(fh, payload, out)?,
            FRAME_HEADERS => self.handle_headers(fh, payload, out)?,
            FRAME_PRIORITY => {
                self.handle_priority(fh, payload, out)?;
                None
            }
            FRAME_RST_STREAM => self.handle_rst_stream(fh, payload, out)?,
            FRAME_SETTINGS => self.handle_settings(fh, payload, out)?,
            FRAME_PUSH_PROMISE | FRAME_CONTINUATION => {
                // Reject client PUSH_PROMISE and stray CONTINUATION outside a HEADERS sequence.
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }
            FRAME_PING => self.handle_ping(fh, payload, out)?,
            FRAME_GOAWAY => self.handle_goaway(fh, payload, out)?,
            FRAME_WINDOW_UPDATE => {
                self.handle_window_update(fh, payload, out)?;
                None
            }
            _ => {
                // RFC 9113 §4.1: ignore unknown extension frame types (guard against flood).
                self.bump_control_flood(out)?;
                None
            }
        };

        Ok((consumed, ev))
    }

    // =========================================================================
    // Outbound Frame Encoders (Server Responses & Client Requests)
    // =========================================================================

    /// Opens a new client stream and encodes an HTTP/2 request header block (`HEADERS` + optional `CONTINUATION`).
    #[allow(clippy::too_many_arguments)]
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
        let stream_id = self.next_local_stream_id;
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
        };
        let _ = self.streams.try_push(stream).map_err(|_| CapError)?;

        let mut hblock_raw = [const { MaybeUninit::<u8>::uninit() }; 8192];
        let mut hblock = ByteBuf::from_uninit_slice(&mut hblock_raw);
        self.hpack_enc.encode_header(
            b":method",
            method.as_str().as_bytes(),
            false,
            true,
            &mut hblock,
        )?;
        self.hpack_enc
            .encode_header(b":scheme", scheme.as_bytes(), false, true, &mut hblock)?;
        if !authority.is_empty() {
            self.hpack_enc.encode_header(
                b":authority",
                authority.as_bytes(),
                false,
                true,
                &mut hblock,
            )?;
        }
        self.hpack_enc
            .encode_header(b":path", path.as_bytes(), false, true, &mut hblock)?;
        encode_regular_headers_hpack(&mut self.hpack_enc, headers, &mut hblock)?;

        self.write_header_block_frames(stream_id, hblock.as_bytes(), end_stream, out)?;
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
        let mut hblock_raw = [const { MaybeUninit::<u8>::uninit() }; 8192];
        let mut hblock = ByteBuf::from_uninit_slice(&mut hblock_raw);

        self.hpack_enc.encode_status(status, &mut hblock)?;
        if let Some(date) = date_header
            && headers.get_known(WellKnownHeader::Date).is_none()
        {
            self.hpack_enc
                .encode_header(b"date", date, false, true, &mut hblock)?;
        }
        if !status.forbids_body()
            && let Some(len) = body_len
            && headers.get_known(WellKnownHeader::ContentLength).is_none()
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
        encode_regular_headers_hpack(&mut self.hpack_enc, headers, &mut hblock)?;

        self.write_header_block_frames(stream_id, hblock.as_bytes(), end_stream, out)?;

        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            st.response_sent = true;
            if end_stream {
                if st.state == StreamState::HalfClosedRemote {
                    st.state = StreamState::Closed;
                    self.remove_stream_at(idx);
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
            let chunk_len = (to_send - sent).min(max_frame);
            let is_final = end_stream && (sent + chunk_len == data.len());
            let need = FRAME_HEADER_LEN + chunk_len;
            if out.remaining() < need {
                break;
            }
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
        let hdr = FrameHeader {
            length: 4,
            frame_type: FRAME_RST_STREAM,
            flags: 0,
            stream_id,
        };
        hdr.encode(out)?;
        let _ = out.put_slice(&(error as u32).to_be_bytes())?;
        if let Some(idx) = self.find_stream_idx(stream_id) {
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
        payload: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        if fh.stream_id == 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }

        // RFC 9113 §6.1: unwrap optional PADDED length before flow-control check.
        let data =
            strip_padding(fh.flags, payload).map_err(|code| self.emit_goaway_err(code, out))?;

        // Connection-level flow control ALWAYS applies (even on closed streams!).
        #[allow(clippy::cast_possible_wrap)]
        let full_len = fh.length as i32;
        self.conn_recv_window -= full_len;
        if self.conn_recv_window < 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::FlowControlError, out));
        }
        self.conn_unacked_recv = self.conn_unacked_recv.saturating_add(fh.length);
        if self.conn_unacked_recv >= 32_768 {
            let inc = self.conn_unacked_recv;
            self.conn_unacked_recv = 0;
            #[allow(clippy::cast_possible_wrap)]
            {
                self.conn_recv_window += inc as i32;
            }
            let _ = Self::send_window_update(0, inc, out);
        }

        let end_stream = (fh.flags & FLAG_END_STREAM) != 0;
        if data.is_empty() && !end_stream {
            self.bump_control_flood(out)?;
        }

        let Some(idx) = self.find_stream_idx(fh.stream_id) else {
            // Idle stream -> connection PROTOCOL_ERROR; closed stream -> STREAM_CLOSED.
            if self.is_stream_idle(fh.stream_id) {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }
            let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::StreamClosed, out);
            return Ok(None);
        };

        let Some(st) = self.streams.as_mut_slice().get_mut(idx) else {
            return Err(self.emit_goaway_err(H2ErrorCode::InternalError, out));
        };
        if matches!(
            st.state,
            StreamState::HalfClosedRemote | StreamState::Closed
        ) {
            let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::StreamClosed, out);
            return Ok(None);
        }

        st.recv_window -= full_len;
        if st.recv_window < 0 {
            let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::FlowControlError, out);
            return Ok(None);
        }

        st.received_data_bytes = st.received_data_bytes.saturating_add(data.len() as u64);
        if let Some(cl) = st.expected_content_length
            && (st.received_data_bytes > cl || (end_stream && st.received_data_bytes != cl))
        {
            let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::ProtocolError, out);
            return Ok(None);
        }

        st.unacked_recv = st.unacked_recv.saturating_add(fh.length);
        let send_stream_wu = if !end_stream && st.unacked_recv >= 32_768 {
            let inc = st.unacked_recv;
            st.unacked_recv = 0;
            #[allow(clippy::cast_possible_wrap)]
            {
                st.recv_window += inc as i32;
            }
            Some(inc)
        } else {
            None
        };

        if end_stream {
            if st.state == StreamState::HalfClosedLocal {
                st.state = StreamState::Closed;
                self.remove_stream_at(idx);
            } else {
                st.state = StreamState::HalfClosedRemote;
            }
        }

        if let Some(inc) = send_stream_wu {
            let _ = Self::send_window_update(fh.stream_id, inc, out);
        }

        let copy_len = data.len().min(self.last_data_buf.len());
        if let (Some(dst), Some(src_s)) =
            (self.last_data_buf.get_mut(..copy_len), data.get(..copy_len))
        {
            dst.copy_from_slice(src_s);
        }
        self.last_data_len = copy_len;

        Ok(Some(H2Event::Data {
            stream_id: fh.stream_id,
            len: copy_len,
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
        if (fh.flags & FLAG_PRIORITY) != 0 {
            if frag.len() < 5 {
                return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
            }
            let dep = read_be_u32(frag) & 0x7FFF_FFFF;
            if dep == fh.stream_id {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }
            frag = frag.get(5..).unwrap_or(&[]);
        }

        let end_stream = (fh.flags & FLAG_END_STREAM) != 0;
        let end_headers = (fh.flags & FLAG_END_HEADERS) != 0;

        // Check stream state (new stream vs trailers on open stream vs invalid closed stream).
        let is_trailer = if let Some(idx) = self.find_stream_idx(fh.stream_id) {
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
                    true
                }
                _ => false,
            }
        } else {
            if self.role == H2Role::Server {
                // Client stream IDs must be odd and strictly monotonic.
                if (fh.stream_id & 1) == 0 || fh.stream_id <= self.last_peer_stream_id {
                    return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
                }
                if self.goaway_sent {
                    let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::RefusedStream, out);
                    return Ok(None);
                }
                if self.streams.len() >= self.local_settings.max_concurrent_streams as usize {
                    let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::RefusedStream, out);
                    return Ok(None);
                }
                self.last_peer_stream_id = fh.stream_id;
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
                };
                if self.streams.try_push(stream).is_err() {
                    let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::RefusedStream, out);
                    return Ok(None);
                }
            } else {
                // Client received HEADERS for unknown/closed stream.
                return Err(self.emit_goaway_err(H2ErrorCode::StreamClosed, out));
            }
            false
        };

        self.header_block_len = 0;
        self.append_header_block_frag(frag, out)?;

        if !end_headers {
            self.cont = Some(ContState {
                stream_id: fh.stream_id,
                end_stream,
                is_trailer,
                frames: 0,
            });
            return Ok(None);
        }

        self.finish_header_block(fh.stream_id, end_stream, is_trailer, out)
    }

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
            return self.finish_header_block(cont.stream_id, cont.end_stream, cont.is_trailer, out);
        }
        self.cont = Some(cont);
        Ok(None)
    }

    fn append_header_block_frag(
        &mut self,
        frag: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<(), H2ConnError> {
        let new_len = self.header_block_len.saturating_add(frag.len());
        if new_len > self.header_block_buf.len() || new_len > self.limits.max_header_bytes {
            return Err(self.emit_goaway_err(H2ErrorCode::EnhanceYourCalm, out));
        }
        if let Some(dst) = self
            .header_block_buf
            .get_mut(self.header_block_len..new_len)
        {
            dst.copy_from_slice(frag);
        }
        self.header_block_len = new_len;
        Ok(())
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        is_trailer: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let block_len = self.header_block_len;
        self.header_block_len = 0;

        let mut block_copy = [0u8; 8_192];
        if let (Some(dst), Some(src)) = (
            block_copy.get_mut(..block_len),
            self.header_block_buf.get(..block_len),
        ) {
            dst.copy_from_slice(src);
        }
        let block = block_copy.get(..block_len).unwrap_or(&[]);

        if is_trailer {
            return self.decode_trailers_block(stream_id, block, out);
        }
        match self.role {
            H2Role::Server => self.decode_request_block(stream_id, end_stream, block, out),
            H2Role::Client => self.decode_response_block(stream_id, end_stream, block, out),
        }
    }

    fn decode_trailers_block(
        &mut self,
        stream_id: u32,
        block: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let res = self.hpack_dec.decode(block, |name, value| {
            if name.starts_with(b":") {
                return Err(H2ErrorCode::ProtocolError);
            }
            let _ = validate_h2_regular_header(name, value)?;
            Ok(())
        });
        match res {
            Ok(()) => {}
            Err(HpackDecodeErr::Hpack(_)) => {
                return Err(self.emit_goaway_err(H2ErrorCode::CompressionError, out));
            }
            Err(HpackDecodeErr::Callback(code)) => {
                let _ = self.send_rst_stream(stream_id, code, out);
                return Ok(None);
            }
        }
        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            st.trailers_received = true;
            if let Some(cl) = st.expected_content_length
                && st.received_data_bytes != cl
            {
                let _ = self.send_rst_stream(stream_id, H2ErrorCode::ProtocolError, out);
                return Ok(None);
            }
            if st.state == StreamState::HalfClosedLocal {
                st.state = StreamState::Closed;
                self.remove_stream_at(idx);
            } else {
                st.state = StreamState::HalfClosedRemote;
            }
        }
        Ok(Some(H2Event::Trailers { stream_id }))
    }

    #[allow(clippy::too_many_lines)]
    fn decode_request_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let mut method: Option<InlineStr<16>> = None;
        let mut scheme: Option<InlineStr<16>> = None;
        let mut authority: Option<InlineStr<128>> = None;
        let mut path: Option<InlineStr<512>> = None;
        let mut content_length: Option<u64> = None;
        let mut saw_regular = false;
        let mut cookie_buf = InlineStr::<128>::new();
        self.last_req_headers.regular_headers.clear();
        let req_regular = &mut self.last_req_headers.regular_headers;

        let dec_res = self.hpack_dec.decode(block, |name, value| {
            if name.starts_with(b":") {
                if saw_regular {
                    return Err(H2ErrorCode::ProtocolError);
                }
                let val_str =
                    core::str::from_utf8(value).map_err(|_| H2ErrorCode::ProtocolError)?;
                match name {
                    b":method" => {
                        if method.is_some() || Method::parse(value).is_err() {
                            return Err(H2ErrorCode::ProtocolError);
                        }
                        method = Some(
                            InlineStr::try_from_str(val_str)
                                .map_err(|_| H2ErrorCode::ProtocolError)?,
                        );
                    }
                    b":scheme" => {
                        if scheme.is_some() || val_str.is_empty() {
                            return Err(H2ErrorCode::ProtocolError);
                        }
                        scheme = Some(
                            InlineStr::try_from_str(val_str)
                                .map_err(|_| H2ErrorCode::ProtocolError)?,
                        );
                    }
                    b":authority" => {
                        if authority.is_some() {
                            return Err(H2ErrorCode::ProtocolError);
                        }
                        let auth =
                            Authority::parse(val_str).map_err(|_| H2ErrorCode::ProtocolError)?;
                        if auth.userinfo().is_some() {
                            return Err(H2ErrorCode::ProtocolError);
                        }
                        authority = Some(
                            InlineStr::try_from_str(val_str)
                                .map_err(|_| H2ErrorCode::ProtocolError)?,
                        );
                    }
                    b":path" => {
                        if path.is_some() || val_str.is_empty() {
                            return Err(H2ErrorCode::ProtocolError);
                        }
                        path = Some(
                            InlineStr::try_from_str(val_str)
                                .map_err(|_| H2ErrorCode::ProtocolError)?,
                        );
                    }
                    _ => return Err(H2ErrorCode::ProtocolError),
                }
                return Ok(());
            }

            saw_regular = true;
            let known = validate_h2_regular_header(name, value)?;
            if known == Some(WellKnownHeader::ContentLength) {
                if content_length.is_some() {
                    return Err(H2ErrorCode::ProtocolError);
                }
                let cl = parse_u64_ascii(value).map_err(|_| H2ErrorCode::ProtocolError)?;
                content_length = Some(cl);
            } else if known == Some(WellKnownHeader::Cookie) {
                // RFC 9113 §8.2.3: concatenate multiple `cookie` fields with `"; "`.
                if let Ok(s) = core::str::from_utf8(value) {
                    if !cookie_buf.is_empty() {
                        let _ = cookie_buf.try_push_str("; ");
                    }
                    let _ = cookie_buf.try_push_str(s);
                }
                return Ok(());
            }

            if let (Ok(ns), Ok(vs)) = (core::str::from_utf8(name), core::str::from_utf8(value))
                && let (Ok(nk), Ok(vk)) = (
                    InlineStr::<48>::try_from_str(ns),
                    InlineStr::<128>::try_from_str(vs),
                )
            {
                let _ = req_regular.try_push((nk, vk));
            }
            Ok(())
        });

        match dec_res {
            Ok(()) => {}
            Err(HpackDecodeErr::Hpack(_)) => {
                return Err(self.emit_goaway_err(H2ErrorCode::CompressionError, out));
            }
            Err(HpackDecodeErr::Callback(code)) => {
                let _ = self.send_rst_stream(stream_id, code, out);
                return Ok(None);
            }
        }

        if !cookie_buf.is_empty()
            && let Ok(ck) = InlineStr::<48>::try_from_str("cookie")
        {
            let _ = self
                .last_req_headers
                .regular_headers
                .try_push((ck, cookie_buf));
        }

        // Validate mandatory pseudo-headers (RFC 9113 §8.3.1).
        let Some(m) = method else {
            let _ = self.send_rst_stream(stream_id, H2ErrorCode::ProtocolError, out);
            return Ok(None);
        };
        let is_connect = m.as_str() == "CONNECT";
        let (sc, pa) = if is_connect {
            if authority.is_none() || scheme.is_some() || path.is_some() {
                let _ = self.send_rst_stream(stream_id, H2ErrorCode::ProtocolError, out);
                return Ok(None);
            }
            (InlineStr::new(), InlineStr::new())
        } else {
            let (Some(s), Some(p)) = (scheme, path) else {
                let _ = self.send_rst_stream(stream_id, H2ErrorCode::ProtocolError, out);
                return Ok(None);
            };
            (s, p)
        };

        if let Some(cl) = content_length
            && end_stream
            && cl != 0
        {
            let _ = self.send_rst_stream(stream_id, H2ErrorCode::ProtocolError, out);
            return Ok(None);
        }

        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            st.headers_received = true;
            st.expected_content_length = content_length;
            if end_stream {
                st.state = StreamState::HalfClosedRemote;
            }
        }

        self.last_req_headers.stream_id = stream_id;
        self.last_req_headers.method = m;
        self.last_req_headers.scheme = sc;
        self.last_req_headers.authority = authority.unwrap_or_default();
        self.last_req_headers.path = pa;
        self.last_req_headers.content_length = content_length;
        self.last_req_headers.end_stream = end_stream;

        Ok(Some(H2Event::RequestHeaders {
            stream_id,
            end_stream,
        }))
    }

    fn decode_response_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
        out: &mut ByteBuf<'_>,
    ) -> Result<Option<H2Event>, H2ConnError> {
        let mut status: Option<StatusCode> = None;
        let mut content_length: Option<u64> = None;
        let mut saw_regular = false;
        self.last_resp_headers.regular_headers.clear();
        let resp_regular = &mut self.last_resp_headers.regular_headers;

        let dec_res = self.hpack_dec.decode(block, |name, value| {
            if name.starts_with(b":") {
                if saw_regular || name != b":status" || status.is_some() {
                    return Err(H2ErrorCode::ProtocolError);
                }
                status = Some(StatusCode::parse_bytes(value).ok_or(H2ErrorCode::ProtocolError)?);
                return Ok(());
            }
            saw_regular = true;
            let known = validate_h2_regular_header(name, value)?;
            if known == Some(WellKnownHeader::ContentLength) {
                content_length =
                    Some(parse_u64_ascii(value).map_err(|_| H2ErrorCode::ProtocolError)?);
            }
            if let (Ok(ns), Ok(vs)) = (core::str::from_utf8(name), core::str::from_utf8(value))
                && let (Ok(nk), Ok(vk)) = (
                    InlineStr::<48>::try_from_str(ns),
                    InlineStr::<128>::try_from_str(vs),
                )
            {
                let _ = resp_regular.try_push((nk, vk));
            }
            Ok(())
        });

        match dec_res {
            Ok(()) => {}
            Err(HpackDecodeErr::Hpack(_)) => {
                return Err(self.emit_goaway_err(H2ErrorCode::CompressionError, out));
            }
            Err(HpackDecodeErr::Callback(code)) => {
                let _ = self.send_rst_stream(stream_id, code, out);
                return Ok(None);
            }
        }

        let Some(st_code) = status else {
            let _ = self.send_rst_stream(stream_id, H2ErrorCode::ProtocolError, out);
            return Ok(None);
        };

        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            if !st_code.is_informational() {
                st.headers_received = true;
                st.expected_content_length = content_length;
            }
            if end_stream {
                if st.state == StreamState::HalfClosedLocal {
                    st.state = StreamState::Closed;
                    self.remove_stream_at(idx);
                } else {
                    st.state = StreamState::HalfClosedRemote;
                }
            }
        }

        self.last_resp_headers.stream_id = stream_id;
        self.last_resp_headers.status = st_code;
        self.last_resp_headers.content_length = content_length;
        self.last_resp_headers.end_stream = end_stream;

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
    ) -> Result<(), H2ConnError> {
        if fh.stream_id == 0 {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }
        if payload.len() != 5 {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }
        let dep = read_be_u32(payload) & 0x7FFF_FFFF;
        if dep == fh.stream_id {
            let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::ProtocolError, out);
        }
        Ok(())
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
        self.apply_peer_settings(payload)?;

        // Send mandatory SETTINGS ACK.
        let ack = FrameHeader {
            length: 0,
            frame_type: FRAME_SETTINGS,
            flags: FLAG_ACK,
            stream_id: 0,
        };
        let _ = ack.encode(out);
        Ok(Some(H2Event::SettingsApplied))
    }

    fn apply_peer_settings(&mut self, payload: &[u8]) -> Result<(), H2ConnError> {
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
                    if val > 1 {
                        return Err(self.conn_err(H2ErrorCode::ProtocolError));
                    }
                    self.peer_settings.enable_push = val == 1;
                }
                SETTING_MAX_CONCURRENT_STREAMS => {
                    self.peer_settings.max_concurrent_streams = val;
                }
                SETTING_INITIAL_WINDOW_SIZE => {
                    if val > (MAX_FLOW_WINDOW as u32) {
                        return Err(self.conn_err(H2ErrorCode::FlowControlError));
                    }
                    let old_win = i64::from(self.peer_settings.initial_window_size);
                    let new_win = i64::from(val);
                    let delta = new_win - old_win;
                    self.peer_settings.initial_window_size = val;
                    for st in self.streams.as_mut_slice() {
                        let updated = i64::from(st.send_window) + delta;
                        if updated > i64::from(MAX_FLOW_WINDOW) {
                            return Err(self.conn_err(H2ErrorCode::FlowControlError));
                        }
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            st.send_window = updated as i32;
                        }
                    }
                }
                SETTING_MAX_FRAME_SIZE => {
                    if !(DEFAULT_MAX_FRAME_SIZE..=MAX_ALLOWED_FRAME_SIZE).contains(&val) {
                        return Err(self.conn_err(H2ErrorCode::ProtocolError));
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
    ) -> Result<(), H2ConnError> {
        if payload.len() != 4 {
            return Err(self.emit_goaway_err(H2ErrorCode::FrameSizeError, out));
        }
        let inc = read_be_u32(payload) & 0x7FFF_FFFF;
        if inc == 0 {
            if fh.stream_id == 0 {
                return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
            }
            let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::ProtocolError, out);
            return Ok(());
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
            return Ok(());
        }

        if let Some(idx) = self.find_stream_idx(fh.stream_id) {
            if let Some(st) = self.streams.as_mut_slice().get_mut(idx) {
                let next = i64::from(st.send_window) + i64::from(inc);
                if next > i64::from(MAX_FLOW_WINDOW) {
                    let _ = self.send_rst_stream(fh.stream_id, H2ErrorCode::FlowControlError, out);
                    return Ok(());
                }
                #[allow(clippy::cast_possible_truncation)]
                {
                    st.send_window = next as i32;
                }
            }
        } else if self.is_stream_idle(fh.stream_id) {
            return Err(self.emit_goaway_err(H2ErrorCode::ProtocolError, out));
        }
        Ok(())
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    fn write_header_block_frames(
        &self,
        stream_id: u32,
        block: &[u8],
        end_stream: bool,
        out: &mut ByteBuf<'_>,
    ) -> Result<(), CapError> {
        let max_frame = self.peer_settings.max_frame_size as usize;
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
        if self.closed_ring.contains(&stream_id) {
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

    fn remove_stream_at(&mut self, idx: usize) {
        if let Some(removed) = self.streams.swap_remove(idx) {
            if let Some(slot) = self.closed_ring.get_mut(self.closed_cursor) {
                *slot = removed.id;
            }
            self.closed_cursor = (self.closed_cursor + 1) % self.closed_ring.len();
        }
    }

    fn close_local_stream(&mut self, stream_id: u32) {
        if let Some(idx) = self.find_stream_idx(stream_id)
            && let Some(st) = self.streams.as_mut_slice().get_mut(idx)
        {
            if st.state == StreamState::HalfClosedRemote {
                st.state = StreamState::Closed;
                self.remove_stream_at(idx);
            } else {
                st.state = StreamState::HalfClosedLocal;
            }
        }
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

fn validate_h2_regular_header(
    name: &[u8],
    value: &[u8],
) -> Result<Option<WellKnownHeader>, H2ErrorCode> {
    let parsed_name = HeaderName::parse_h2(name).map_err(|_| H2ErrorCode::ProtocolError)?;
    let _ = HeaderValue::parse_h2(value).map_err(|_| H2ErrorCode::ProtocolError)?;
    let known = parsed_name.as_known();
    // RFC 9113 §8.2.2: connection-specific headers are strictly forbidden in HTTP/2.
    if matches!(
        known,
        Some(
            WellKnownHeader::Connection
                | WellKnownHeader::KeepAlive
                | WellKnownHeader::ProxyConnection
                | WellKnownHeader::TransferEncoding
                | WellKnownHeader::Upgrade
        )
    ) {
        return Err(H2ErrorCode::ProtocolError);
    }
    if known == Some(WellKnownHeader::Te) && value != b"trailers" {
        return Err(H2ErrorCode::ProtocolError);
    }
    Ok(known)
}

fn encode_regular_headers_hpack<const N: usize>(
    enc: &mut HpackEncoder,
    headers: &Headers<'_, N>,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    for h in headers.as_slice() {
        // Strip HTTP/1.x hop-by-hop connection headers automatically when emitting HTTP/2.
        if matches!(
            h.name.as_known(),
            Some(
                WellKnownHeader::Connection
                    | WellKnownHeader::KeepAlive
                    | WellKnownHeader::ProxyConnection
                    | WellKnownHeader::TransferEncoding
                    | WellKnownHeader::Upgrade
            )
        ) {
            continue;
        }
        let sensitive = matches!(
            h.name.as_known(),
            Some(
                WellKnownHeader::Authorization
                    | WellKnownHeader::Cookie
                    | WellKnownHeader::SetCookie
            )
        );
        // Ensure lowercase header name on wire (RFC 9113 §8.2.1).
        let raw_name = h.name.as_str().as_bytes();
        if raw_name.iter().any(u8::is_ascii_uppercase) {
            let mut lower = [0u8; 64];
            let n = raw_name.len().min(lower.len());
            for (dst, &b) in lower.iter_mut().take(n).zip(raw_name.iter().take(n)) {
                *dst = b.to_ascii_lowercase();
            }
            enc.encode_header(
                lower.get(..n).unwrap_or(&[]),
                h.value.as_bytes(),
                sensitive,
                true,
                out,
            )?;
        } else {
            enc.encode_header(raw_name, h.value.as_bytes(), sensitive, true, out)?;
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
