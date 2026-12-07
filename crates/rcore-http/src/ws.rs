//! RFC 6455 WebSocket (`ws://` and `wss://`) sans-I/O framing codec, upgrade handshake,
//! and async [`WsStream`] over [`HttpTransport`].
//!
//! 100% `#![forbid(unsafe_code)]`, zero heap allocation, strict RFC 6455 validation
//! (RSV=0, minimal payload length, mask enforcement by role, control frame `<= 125B` & FIN=1,
//! valid close codes, strict UTF-8 on Text & Close reason), and SWAR 8-byte XOR masking.

use core::mem::MaybeUninit;

use rcore_bytes::{ByteBuf, InlineStr};
use rcore_encoding::base64;
use rcore_io::{IoPool, StreamBuf, TcpConn};
use rcore_rand::Rng;
use rcore_runtime::ShardCtx;
use rcore_time::Deadline;
use rcore_tls::TlsStream;

use crate::h1::{H1ParseStatus, parse_response_head};
use crate::transport::{HttpTransport, TransportError};
use crate::types::{DEFAULT_MAX_HEADERS, Headers, HttpLimits, Method, StatusCode, WellKnownHeader};

/// RFC 6455 §1.3 WebSocket handshake GUID.
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum payload length for WebSocket control frames (RFC 6455 §5.5).
pub const MAX_CONTROL_PAYLOAD: usize = 125;

/// RFC 6455 §5.2 WebSocket frame opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WsOpcode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl WsOpcode {
    #[must_use]
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_control(self) -> bool {
        (self as u8) >= 0x8
    }
}

/// Endpoint role (enforces RFC 6455 §5.1 masking rules: client->server masked, server->client unmasked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsRole {
    Client,
    Server,
}

/// Standard RFC 6455 §7.4.1 WebSocket close status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum WsCloseCode {
    Normal = 1000,
    GoingAway = 1001,
    ProtocolError = 1002,
    UnsupportedData = 1003,
    InvalidPayload = 1007,
    PolicyViolation = 1008,
    MessageTooBig = 1009,
    MandatoryExtension = 1010,
    InternalError = 1011,
}

impl WsCloseCode {
    /// Returns `true` if `code` is permitted on the wire per RFC 6455 §7.4.1 / §7.4.2.
    #[must_use]
    #[inline]
    pub const fn is_valid_wire_code(code: u16) -> bool {
        matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
    }
}

/// Configurable framing limits for WebSocket connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsLimits {
    pub max_frame_bytes: usize,
    pub max_message_bytes: usize,
}

impl Default for WsLimits {
    fn default() -> Self {
        Self::STANDARD
    }
}

impl WsLimits {
    pub const STANDARD: Self = Self {
        max_frame_bytes: 64 * 1024,
        max_message_bytes: 256 * 1024,
    };
}

/// Errors produced by WebSocket framing, upgrade handshake, or async I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsError {
    ProtocolError,
    ReservedBitsSet,
    InvalidOpcode,
    MaskingViolation,
    NonMinimalLength,
    ControlFrameFragmented,
    ControlFrameTooLarge,
    FrameTooLarge,
    MessageTooLarge,
    InvalidUtf8,
    InvalidCloseCode,
    InvalidHandshake,
    BufferFull,
    Closed(Option<u16>),
    Transport(TransportError),
}

impl From<TransportError> for WsError {
    #[inline]
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}

/// Decoded single RFC 6455 frame header + payload span inside the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsFrameHeader {
    pub fin: bool,
    pub opcode: WsOpcode,
    pub mask: Option<[u8; 4]>,
    pub header_len: usize,
    pub payload_len: usize,
}

/// Result of attempting to decode a frame from a byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsDecodeStatus {
    NeedMore,
    Complete(WsFrameHeader),
}

/// Reassembled high-level WebSocket message delivered to application code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsMessageKind {
    Text,
    Binary,
    Ping,
    Pong,
    Close(Option<u16>),
}

// =============================================================================
// Private RFC 3174 SHA-1 strictly for RFC 6455 §1.3 `Sec-WebSocket-Accept`
// (SHA-1 is intentionally excluded from `rcore-crypto` as a deprecated crypto hash)
// =============================================================================

#[allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]
fn sha1_ws_only(parts: &[&[u8]]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut block = [0u8; 64];
    let mut blen = 0usize;
    let mut total_bytes = 0u64;

    let compress = |state: &mut [u32; 5], blk: &[u8; 64]| {
        let mut w = [0u32; 80];
        let (chunks, _) = blk.as_chunks::<4>();
        for (i, c) in chunks.iter().enumerate() {
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes(*c);
            }
        }
        for i in 16..80 {
            let v = w.get(i - 3).copied().unwrap_or(0)
                ^ w.get(i - 8).copied().unwrap_or(0)
                ^ w.get(i - 14).copied().unwrap_or(0)
                ^ w.get(i - 16).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = v.rotate_left(1);
            }
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    };

    for &part in parts {
        total_bytes = total_bytes.wrapping_add(part.len() as u64);
        let mut rem = part;
        while !rem.is_empty() {
            let space = 64 - blen;
            let take = rem.len().min(space);
            if let (Some(src), Some(dst)) = (rem.get(..take), block.get_mut(blen..blen + take)) {
                dst.copy_from_slice(src);
            }
            blen += take;
            rem = rem.get(take..).unwrap_or(&[]);
            if blen == 64 {
                compress(&mut h, &block);
                blen = 0;
            }
        }
    }

    if let Some(slot) = block.get_mut(blen) {
        *slot = 0x80;
    }
    blen += 1;
    if blen > 56 {
        if let Some(z) = block.get_mut(blen..) {
            z.fill(0);
        }
        compress(&mut h, &block);
        block.fill(0);
    } else if let Some(z) = block.get_mut(blen..56) {
        z.fill(0);
    }
    let bit_len = total_bytes.wrapping_mul(8).to_be_bytes();
    if let Some(tail) = block.get_mut(56..64) {
        tail.copy_from_slice(&bit_len);
    }
    compress(&mut h, &block);

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        if let Some(dst) = out.get_mut(i * 4..i * 4 + 4) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
    }
    out
}

/// Computes RFC 6455 §1.3 `Sec-WebSocket-Accept = Base64(SHA-1(client_key || WS_GUID))`.
///
/// Validates that `client_key` decodes to exactly 16 bytes of canonical Base64 (24 ASCII chars).
#[must_use]
pub fn compute_ws_accept_key(client_key: &str) -> Option<InlineStr<28>> {
    let trimmed = client_key.trim();
    if trimmed.len() != 24 {
        return None;
    }
    let mut raw_dec = [MaybeUninit::<u8>::uninit(); 24];
    let mut dec_buf = ByteBuf::from_uninit_slice(&mut raw_dec);
    let dec_len = base64::STANDARD
        .decode(trimmed.as_bytes(), &mut dec_buf)
        .ok()?;
    if dec_len != 16 {
        return None;
    }

    let digest = sha1_ws_only(&[trimmed.as_bytes(), WS_GUID]);
    let mut enc_raw = [MaybeUninit::<u8>::uninit(); 32];
    let mut enc_buf = ByteBuf::from_uninit_slice(&mut enc_raw);
    let _ = base64::STANDARD.encode(&digest, &mut enc_buf).ok()?;
    let accept_str = core::str::from_utf8(enc_buf.as_bytes()).ok()?;
    let mut out = InlineStr::<28>::new();
    out.try_push_str(accept_str).ok()?;
    Some(out)
}

/// Generates a random 16-byte Base64-encoded `Sec-WebSocket-Key` using explicit `rng`.
#[must_use]
pub fn generate_ws_key(rng: &mut Rng) -> InlineStr<24> {
    let mut nonce = [0u8; 16];
    rng.fill_bytes(&mut nonce);
    let mut enc_raw = [MaybeUninit::<u8>::uninit(); 28];
    let mut enc_buf = ByteBuf::from_uninit_slice(&mut enc_raw);
    let _ = base64::STANDARD.encode(&nonce, &mut enc_buf);
    let mut out = InlineStr::<24>::new();
    if let Ok(s) = core::str::from_utf8(enc_buf.as_bytes()) {
        let _ = out.try_push_str(s);
    }
    out
}

// =============================================================================
// Fast 8-Byte SWAR XOR Masking (`#![forbid(unsafe_code)]`)
// =============================================================================

/// Applies RFC 6455 §5.3 XOR masking in-place at 8 bytes per iteration (SWAR).
#[inline]
pub fn apply_ws_mask_in_place(payload: &mut [u8], mask: [u8; 4]) {
    let m32 = u32::from_ne_bytes(mask);
    let m64 = u64::from(m32) | (u64::from(m32) << 32);
    let (chunks8, rest) = payload.as_chunks_mut::<8>();
    for c in chunks8 {
        let v = u64::from_ne_bytes(*c) ^ m64;
        *c = v.to_ne_bytes();
    }
    for (i, b) in rest.iter_mut().enumerate() {
        if let Some(&mb) = mask.get(i & 3) {
            *b ^= mb;
        }
    }
}

// =============================================================================
// Sans-I/O RFC 6455 Frame Decoder & Encoder
// =============================================================================

/// Parses a single RFC 6455 frame header from `buf`, enforcing role masking & minimal lengths.
pub fn decode_ws_frame_header(
    buf: &[u8],
    expected_from_peer: WsRole,
    limits: WsLimits,
) -> Result<WsDecodeStatus, WsError> {
    let Some(&[b0, b1]) = buf.first_chunk::<2>() else {
        return Ok(WsDecodeStatus::NeedMore);
    };
    if (b0 & 0x70) != 0 {
        return Err(WsError::ReservedBitsSet);
    }
    let fin = (b0 & 0x80) != 0;
    let Some(opcode) = WsOpcode::from_u8(b0 & 0x0F) else {
        return Err(WsError::InvalidOpcode);
    };
    let masked = (b1 & 0x80) != 0;
    let expect_masked = expected_from_peer == WsRole::Client;
    if masked != expect_masked {
        return Err(WsError::MaskingViolation);
    }

    let len7 = b1 & 0x7F;
    let (payload_len, mut pos) = match len7 {
        0..=125 => (usize::from(len7), 2usize),
        126 => {
            let Some(ext) = buf.get(2..4).and_then(<[u8]>::first_chunk::<2>) else {
                return Ok(WsDecodeStatus::NeedMore);
            };
            let n = usize::from(u16::from_be_bytes(*ext));
            if n < 126 {
                return Err(WsError::NonMinimalLength);
            }
            (n, 4usize)
        }
        _ => {
            let Some(ext) = buf.get(2..10).and_then(<[u8]>::first_chunk::<8>) else {
                return Ok(WsDecodeStatus::NeedMore);
            };
            let raw = u64::from_be_bytes(*ext);
            if (raw & (1u64 << 63)) != 0 {
                return Err(WsError::ProtocolError);
            }
            if raw <= 65_535 {
                return Err(WsError::NonMinimalLength);
            }
            let Ok(n) = usize::try_from(raw) else {
                return Err(WsError::FrameTooLarge);
            };
            (n, 10usize)
        }
    };

    if opcode.is_control() {
        if !fin {
            return Err(WsError::ControlFrameFragmented);
        }
        if payload_len > MAX_CONTROL_PAYLOAD {
            return Err(WsError::ControlFrameTooLarge);
        }
    }
    if payload_len > limits.max_frame_bytes {
        return Err(WsError::FrameTooLarge);
    }

    let mask = if masked {
        let Some(m) = buf.get(pos..pos + 4).and_then(<[u8]>::first_chunk::<4>) else {
            return Ok(WsDecodeStatus::NeedMore);
        };
        pos += 4;
        Some(*m)
    } else {
        None
    };

    let Some(total) = pos.checked_add(payload_len) else {
        return Err(WsError::FrameTooLarge);
    };
    if buf.len() < total {
        return Ok(WsDecodeStatus::NeedMore);
    }

    Ok(WsDecodeStatus::Complete(WsFrameHeader {
        fin,
        opcode,
        mask,
        header_len: pos,
        payload_len,
    }))
}

/// Encodes a single RFC 6455 frame into `out` (masking payload if `mask` is `Some`).
pub fn encode_ws_frame(
    fin: bool,
    opcode: WsOpcode,
    mask: Option<[u8; 4]>,
    payload: &[u8],
    out: &mut ByteBuf<'_>,
) -> Result<usize, WsError> {
    if opcode.is_control() && (!fin || payload.len() > MAX_CONTROL_PAYLOAD) {
        return Err(WsError::ControlFrameTooLarge);
    }
    let start = out.len();
    let b0 = (if fin { 0x80 } else { 0 }) | (opcode as u8);
    let mbit = if mask.is_some() { 0x80u8 } else { 0 };
    out.put_u8(b0).map_err(|_| WsError::BufferFull)?;
    #[allow(clippy::cast_possible_truncation)]
    if payload.len() <= 125 {
        out.put_u8(mbit | (payload.len() as u8))
            .map_err(|_| WsError::BufferFull)?;
    } else if payload.len() <= 65_535 {
        out.put_u8(mbit | 0x7E).map_err(|_| WsError::BufferFull)?;
        let _ = out
            .put_slice(&(payload.len() as u16).to_be_bytes())
            .map_err(|_| WsError::BufferFull)?;
    } else {
        out.put_u8(mbit | 0x7F).map_err(|_| WsError::BufferFull)?;
        let _ = out
            .put_slice(&(payload.len() as u64).to_be_bytes())
            .map_err(|_| WsError::BufferFull)?;
    }
    if let Some(m) = mask {
        let _ = out.put_slice(&m).map_err(|_| WsError::BufferFull)?;
    }
    let payload_off = out.len();
    let _ = out.put_slice(payload).map_err(|_| WsError::BufferFull)?;
    if let Some(m) = mask
        && let Some(dst) = out
            .as_mut_bytes()
            .get_mut(payload_off..payload_off + payload.len())
    {
        apply_ws_mask_in_place(dst, m);
    }
    Ok(out.len().saturating_sub(start))
}

// =============================================================================
// RFC 6455 §4 HTTP/1.1 Upgrade Handshake Helpers
// =============================================================================

/// Validates an incoming HTTP/1.1 WebSocket upgrade request and returns `Sec-WebSocket-Accept`.
pub fn validate_ws_upgrade_request(
    method: Method<'_>,
    headers: &Headers<'_, DEFAULT_MAX_HEADERS>,
) -> Result<InlineStr<28>, WsError> {
    if method != Method::Get {
        return Err(WsError::InvalidHandshake);
    }
    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    let mut has_version_13 = false;
    let mut ws_key: Option<&str> = None;

    for h in headers.as_slice() {
        let Some(val) = h.value.as_str() else {
            continue;
        };
        if h.name.as_known() == Some(WellKnownHeader::Upgrade) {
            for tok in val.split(',') {
                if tok.trim().eq_ignore_ascii_case("websocket") {
                    has_upgrade_ws = true;
                }
            }
        } else if h.name.as_known() == Some(WellKnownHeader::Connection) {
            for tok in val.split(',') {
                if tok.trim().eq_ignore_ascii_case("upgrade") {
                    has_conn_upgrade = true;
                }
            }
        } else if h
            .name
            .as_str()
            .eq_ignore_ascii_case("sec-websocket-version")
        {
            if val.trim() == "13" {
                has_version_13 = true;
            }
        } else if h.name.as_str().eq_ignore_ascii_case("sec-websocket-key") {
            if ws_key.is_some() {
                return Err(WsError::InvalidHandshake);
            }
            ws_key = Some(val);
        }
    }

    if !has_upgrade_ws || !has_conn_upgrade || !has_version_13 {
        return Err(WsError::InvalidHandshake);
    }
    let key = ws_key.ok_or(WsError::InvalidHandshake)?;
    compute_ws_accept_key(key).ok_or(WsError::InvalidHandshake)
}

/// Writes an RFC 6455 §4.2.2 `101 Switching Protocols` server response into `out`.
pub fn encode_ws_upgrade_response(
    accept_key: &str,
    subprotocol: Option<&str>,
    out: &mut ByteBuf<'_>,
) -> Result<usize, WsError> {
    let start = out.len();
    let _ = out
        .put_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ",
        )
        .map_err(|_| WsError::BufferFull)?;
    let _ = out
        .put_slice(accept_key.as_bytes())
        .map_err(|_| WsError::BufferFull)?;
    let _ = out.put_slice(b"\r\n").map_err(|_| WsError::BufferFull)?;
    if let Some(proto) = subprotocol {
        let _ = out
            .put_slice(b"Sec-WebSocket-Protocol: ")
            .map_err(|_| WsError::BufferFull)?;
        let _ = out
            .put_slice(proto.as_bytes())
            .map_err(|_| WsError::BufferFull)?;
        let _ = out.put_slice(b"\r\n").map_err(|_| WsError::BufferFull)?;
    }
    let _ = out.put_slice(b"\r\n").map_err(|_| WsError::BufferFull)?;
    Ok(out.len().saturating_sub(start))
}

/// Writes an RFC 6455 §4.1 HTTP/1.1 client WebSocket upgrade request into `out`.
pub fn encode_ws_upgrade_request(
    host: &str,
    path: &str,
    key_b64: &str,
    subprotocol: Option<&str>,
    out: &mut ByteBuf<'_>,
) -> Result<usize, WsError> {
    let start = out.len();
    let _ = out.put_slice(b"GET ").map_err(|_| WsError::BufferFull)?;
    let _ = out
        .put_slice(path.as_bytes())
        .map_err(|_| WsError::BufferFull)?;
    let _ = out
        .put_slice(b" HTTP/1.1\r\nHost: ")
        .map_err(|_| WsError::BufferFull)?;
    let _ = out
        .put_slice(host.as_bytes())
        .map_err(|_| WsError::BufferFull)?;
    let _ = out
        .put_slice(
            b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ",
        )
        .map_err(|_| WsError::BufferFull)?;
    let _ = out
        .put_slice(key_b64.as_bytes())
        .map_err(|_| WsError::BufferFull)?;
    let _ = out.put_slice(b"\r\n").map_err(|_| WsError::BufferFull)?;
    if let Some(proto) = subprotocol {
        let _ = out
            .put_slice(b"Sec-WebSocket-Protocol: ")
            .map_err(|_| WsError::BufferFull)?;
        let _ = out
            .put_slice(proto.as_bytes())
            .map_err(|_| WsError::BufferFull)?;
        let _ = out.put_slice(b"\r\n").map_err(|_| WsError::BufferFull)?;
    }
    let _ = out.put_slice(b"\r\n").map_err(|_| WsError::BufferFull)?;
    Ok(out.len().saturating_sub(start))
}

/// Validates a server's `101 Switching Protocols` response against `expected_accept`.
pub fn validate_ws_upgrade_response(
    status: StatusCode,
    headers: &Headers<'_, DEFAULT_MAX_HEADERS>,
    expected_accept: &str,
) -> Result<(), WsError> {
    if status != StatusCode::SWITCHING_PROTOCOLS {
        return Err(WsError::InvalidHandshake);
    }
    let mut has_upgrade = false;
    let mut has_conn = false;
    let mut accept_ok = false;
    for h in headers.as_slice() {
        let Some(v) = h.value.as_str() else {
            continue;
        };
        if h.name.as_known() == Some(WellKnownHeader::Upgrade) {
            if v.trim().eq_ignore_ascii_case("websocket") {
                has_upgrade = true;
            }
        } else if h.name.as_known() == Some(WellKnownHeader::Connection) {
            for tok in v.split(',') {
                if tok.trim().eq_ignore_ascii_case("upgrade") {
                    has_conn = true;
                }
            }
        } else if h.name.as_str().eq_ignore_ascii_case("sec-websocket-accept")
            && v.trim() == expected_accept
        {
            accept_ok = true;
        }
    }
    if has_upgrade && has_conn && accept_ok {
        Ok(())
    } else {
        Err(WsError::InvalidHandshake)
    }
}

// =============================================================================
// Async `WsStream` over BOTH `ws://` (`Plain`) and `wss://` (`Tls`)
// =============================================================================

/// Async RFC 6455 WebSocket stream over plain TCP (`ws://`) or PQ-first TLS 1.3 (`wss://`).
#[derive(Debug)]
pub struct WsStream<'t, 'p> {
    transport: HttpTransport<'t>,
    rx: StreamBuf<'p>,
    role: WsRole,
    limits: WsLimits,
    close_sent: bool,
    close_received: bool,
}

impl<'t, 'p> WsStream<'t, 'p> {
    /// Performs a client WebSocket upgrade over an established plain TCP connection (`ws://`).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_plain(
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        conn: TcpConn,
        host: &str,
        path: &str,
        subprotocol: Option<&str>,
        limits: WsLimits,
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<Self, WsError> {
        Self::connect_transport(
            ctx,
            io_pool,
            HttpTransport::Plain(conn),
            host,
            path,
            subprotocol,
            limits,
            rng,
            deadline,
        )
        .await
    }

    /// Performs a client WebSocket upgrade over an established PQ TLS 1.3 stream (`wss://`).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_tls(
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        tls: TlsStream<'t>,
        host: &str,
        path: &str,
        subprotocol: Option<&str>,
        limits: WsLimits,
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<Self, WsError> {
        Self::connect_transport(
            ctx,
            io_pool,
            HttpTransport::Tls(tls),
            host,
            path,
            subprotocol,
            limits,
            rng,
            deadline,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_transport(
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        mut transport: HttpTransport<'t>,
        host: &str,
        path: &str,
        subprotocol: Option<&str>,
        limits: WsLimits,
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<Self, WsError> {
        let key = generate_ws_key(rng);
        let expected_accept =
            compute_ws_accept_key(key.as_str()).ok_or(WsError::InvalidHandshake)?;
        let req_buf = {
            let mut b = io_pool
                .acquire_one()
                .ok_or(WsError::Transport(TransportError::PoolExhausted))?;
            let mut raw = [MaybeUninit::<u8>::uninit(); 1024];
            let mut bb = ByteBuf::from_uninit_slice(&mut raw);
            let _ = encode_ws_upgrade_request(host, path, key.as_str(), subprotocol, &mut bb)?;
            b.put_slice(bb.as_bytes())
                .map_err(|_| WsError::BufferFull)?;
            b
        };
        transport
            .write_all(ctx, io_pool, req_buf.as_slice(), deadline)
            .await?;
        drop(req_buf);

        let rx_buf = io_pool
            .acquire_one()
            .ok_or(WsError::Transport(TransportError::PoolExhausted))?;
        let mut rx = StreamBuf::new(rx_buf);

        loop {
            if !rx.is_empty()
                && let Some(consumed) =
                    check_upgrade_resp_sync(rx.readable(), expected_accept.as_str())?
            {
                rx.consume(consumed);
                return Ok(Self {
                    transport,
                    rx,
                    role: WsRole::Client,
                    limits,
                    close_sent: false,
                    close_received: false,
                });
            }
            let n = transport
                .recv_into_stream(ctx, io_pool, &mut rx, deadline)
                .await?;
            if n == 0 {
                return Err(WsError::InvalidHandshake);
            }
        }
    }

    /// Completes a server-side WebSocket upgrade by writing `101 Switching Protocols` and
    /// preserving any pipelined WebSocket bytes already buffered in `rx`.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_upgraded(
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        mut transport: HttpTransport<'t>,
        rx: StreamBuf<'p>,
        accept_key: &str,
        subprotocol: Option<&str>,
        limits: WsLimits,
        deadline: Option<Deadline>,
    ) -> Result<Self, WsError> {
        let resp_buf = {
            let mut b = io_pool
                .acquire_one()
                .ok_or(WsError::Transport(TransportError::PoolExhausted))?;
            let mut raw = [MaybeUninit::<u8>::uninit(); 512];
            let mut bb = ByteBuf::from_uninit_slice(&mut raw);
            let _ = encode_ws_upgrade_response(accept_key, subprotocol, &mut bb)?;
            b.put_slice(bb.as_bytes())
                .map_err(|_| WsError::BufferFull)?;
            b
        };
        transport
            .write_all(ctx, io_pool, resp_buf.as_slice(), deadline)
            .await?;
        drop(resp_buf);
        Ok(Self {
            transport,
            rx,
            role: WsRole::Server,
            limits,
            close_sent: false,
            close_received: false,
        })
    }

    #[must_use]
    #[inline]
    pub const fn is_tls(&self) -> bool {
        self.transport.is_tls()
    }

    fn next_mask(&self, rng: &mut Rng) -> Option<[u8; 4]> {
        if self.role == WsRole::Client {
            let mut m = [0u8; 4];
            rng.fill_bytes(&mut m);
            Some(m)
        } else {
            None
        }
    }

    /// Sends a single frame (auto-masked for Client role, unmasked for Server role).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_frame(
        &mut self,
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        fin: bool,
        opcode: WsOpcode,
        payload: &[u8],
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<(), WsError> {
        let mask = self.next_mask(rng);
        // Encode header (max 14 bytes) into a tiny stack buffer, then stream payload in pool chunks.
        let mut hdr_raw = [MaybeUninit::<u8>::uninit(); 16];
        let mut hdr = ByteBuf::from_uninit_slice(&mut hdr_raw);
        let b0 = (if fin { 0x80 } else { 0 }) | (opcode as u8);
        let mbit = if mask.is_some() { 0x80u8 } else { 0 };
        hdr.put_u8(b0).map_err(|_| WsError::BufferFull)?;
        #[allow(clippy::cast_possible_truncation)]
        if payload.len() <= 125 {
            hdr.put_u8(mbit | (payload.len() as u8))
                .map_err(|_| WsError::BufferFull)?;
        } else if payload.len() <= 65_535 {
            hdr.put_u8(mbit | 0x7E).map_err(|_| WsError::BufferFull)?;
            let _ = hdr
                .put_slice(&(payload.len() as u16).to_be_bytes())
                .map_err(|_| WsError::BufferFull)?;
        } else {
            hdr.put_u8(mbit | 0x7F).map_err(|_| WsError::BufferFull)?;
            let _ = hdr
                .put_slice(&(payload.len() as u64).to_be_bytes())
                .map_err(|_| WsError::BufferFull)?;
        }
        if let Some(m) = mask {
            let _ = hdr.put_slice(&m).map_err(|_| WsError::BufferFull)?;
        }

        // Coalesce header + payload into IoBuf chunks (zero large stack buffers across `.await`!).
        let mut off = 0usize;
        let mut sent_hdr = false;
        while !sent_hdr || off < payload.len() {
            let mut io_b = io_pool
                .acquire_one()
                .ok_or(WsError::Transport(TransportError::PoolExhausted))?;
            if !sent_hdr {
                io_b.put_slice(hdr.as_bytes())
                    .map_err(|_| WsError::BufferFull)?;
                sent_hdr = true;
            }
            let space = io_b.remaining();
            let take = (payload.len() - off).min(space);
            // Align chunk take to multiple of 4 when masking multi-chunk payloads!
            let take = if mask.is_some() && take < payload.len() - off {
                take & !3usize
            } else {
                take
            };
            if take > 0 {
                let pstart = io_b.len();
                let src = payload.get(off..off + take).unwrap_or(&[]);
                io_b.put_slice(src).map_err(|_| WsError::BufferFull)?;
                if let Some(m) = mask
                    && let Some(dst) = io_b.as_mut_slice().get_mut(pstart..pstart + take)
                {
                    apply_ws_mask_in_place(dst, m);
                }
                off += take;
            }
            self.transport
                .write_all(ctx, io_pool, io_b.as_slice(), deadline)
                .await?;
            drop(io_b);
        }
        Ok(())
    }

    /// Sends a UTF-8 WebSocket Text message.
    pub async fn send_text(
        &mut self,
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        text: &str,
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<(), WsError> {
        self.send_frame(
            ctx,
            io_pool,
            true,
            WsOpcode::Text,
            text.as_bytes(),
            rng,
            deadline,
        )
        .await
    }

    /// Sends a WebSocket Binary message.
    pub async fn send_binary(
        &mut self,
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        data: &[u8],
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<(), WsError> {
        self.send_frame(ctx, io_pool, true, WsOpcode::Binary, data, rng, deadline)
            .await
    }

    /// Sends a WebSocket Ping control frame (`<= 125` bytes).
    pub async fn send_ping(
        &mut self,
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        data: &[u8],
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<(), WsError> {
        self.send_frame(ctx, io_pool, true, WsOpcode::Ping, data, rng, deadline)
            .await
    }

    /// Sends a WebSocket Pong control frame (`<= 125` bytes).
    pub async fn send_pong(
        &mut self,
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        data: &[u8],
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<(), WsError> {
        self.send_frame(ctx, io_pool, true, WsOpcode::Pong, data, rng, deadline)
            .await
    }

    /// Sends an RFC 6455 Close control frame with a validated status code & optional UTF-8 reason.
    pub async fn send_close(
        &mut self,
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        code: WsCloseCode,
        reason: &str,
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<(), WsError> {
        if self.close_sent {
            return Ok(());
        }
        if 2 + reason.len() > MAX_CONTROL_PAYLOAD {
            return Err(WsError::ControlFrameTooLarge);
        }
        self.close_sent = true;
        let mut body = [0u8; MAX_CONTROL_PAYLOAD];
        if let Some(c) = body.get_mut(0..2) {
            c.copy_from_slice(&(code as u16).to_be_bytes());
        }
        if let Some(r) = body.get_mut(2..2 + reason.len()) {
            r.copy_from_slice(reason.as_bytes());
        }
        self.send_frame(
            ctx,
            io_pool,
            true,
            WsOpcode::Close,
            body.get(..2 + reason.len()).unwrap_or(&[]),
            rng,
            deadline,
        )
        .await
    }

    /// Reads the next complete WebSocket message (reassembling fragmented Text/Binary frames,
    /// auto-replying Pong to interleaved Pings, validating UTF-8 and Close codes).
    ///
    /// Appends the decoded message payload into `out` and returns `(WsMessageKind, bytes_written)`.
    #[allow(clippy::too_many_lines)]
    pub async fn recv_message(
        &mut self,
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        out: &mut ByteBuf<'_>,
        rng: &mut Rng,
        deadline: Option<Deadline>,
    ) -> Result<(WsMessageKind, usize), WsError> {
        let start_len = out.len();
        let peer_role = match self.role {
            WsRole::Client => WsRole::Server,
            WsRole::Server => WsRole::Client,
        };
        let mut frag_kind: Option<WsMessageKind> = None;

        loop {
            let hdr = loop {
                match decode_ws_frame_header(self.rx.readable(), peer_role, self.limits)? {
                    WsDecodeStatus::Complete(h) => break h,
                    WsDecodeStatus::NeedMore => {
                        let n = self
                            .transport
                            .recv_into_stream(ctx, io_pool, &mut self.rx, deadline)
                            .await?;
                        if n == 0 {
                            return Err(WsError::Closed(None));
                        }
                    }
                }
            };

            let total_frame = hdr.header_len + hdr.payload_len;
            match hdr.opcode {
                WsOpcode::Ping => {
                    let mut ping_data = [0u8; MAX_CONTROL_PAYLOAD];
                    if let (Some(src), Some(dst)) = (
                        self.rx.readable().get(hdr.header_len..total_frame),
                        ping_data.get_mut(..hdr.payload_len),
                    ) {
                        dst.copy_from_slice(src);
                        if let Some(m) = hdr.mask {
                            apply_ws_mask_in_place(dst, m);
                        }
                    }
                    self.rx.consume(total_frame);
                    // RFC 6455 §5.5.3: reply with Pong carrying identical application data.
                    let payload = ping_data.get(..hdr.payload_len).unwrap_or(&[]);
                    self.send_pong(ctx, io_pool, payload, rng, deadline).await?;
                }
                WsOpcode::Pong => {
                    self.rx.consume(total_frame);
                    if frag_kind.is_none() {
                        return Ok((WsMessageKind::Pong, 0));
                    }
                }
                WsOpcode::Close => {
                    let mut close_data = [0u8; MAX_CONTROL_PAYLOAD];
                    if let (Some(src), Some(dst)) = (
                        self.rx.readable().get(hdr.header_len..total_frame),
                        close_data.get_mut(..hdr.payload_len),
                    ) {
                        dst.copy_from_slice(src);
                        if let Some(m) = hdr.mask {
                            apply_ws_mask_in_place(dst, m);
                        }
                    }
                    self.rx.consume(total_frame);
                    let code = parse_and_validate_close_body(
                        close_data.get(..hdr.payload_len).unwrap_or(&[]),
                    )?;
                    self.close_received = true;
                    if !self.close_sent {
                        let _ = self
                            .send_close(ctx, io_pool, WsCloseCode::Normal, "", rng, deadline)
                            .await;
                    }
                    return Ok((WsMessageKind::Close(code), 0));
                }
                WsOpcode::Text | WsOpcode::Binary => {
                    if frag_kind.is_some() {
                        return Err(WsError::ProtocolError);
                    }
                    let kind = if hdr.opcode == WsOpcode::Text {
                        WsMessageKind::Text
                    } else {
                        WsMessageKind::Binary
                    };
                    let written_so_far = out.len().saturating_sub(start_len);
                    if written_so_far + hdr.payload_len > self.limits.max_message_bytes {
                        return Err(WsError::MessageTooLarge);
                    }
                    let pstart = out.len();
                    let src = self
                        .rx
                        .readable()
                        .get(hdr.header_len..total_frame)
                        .unwrap_or(&[]);
                    let _ = out.put_slice(src).map_err(|_| WsError::BufferFull)?;
                    if let Some(m) = hdr.mask
                        && let Some(dst) =
                            out.as_mut_bytes().get_mut(pstart..pstart + hdr.payload_len)
                    {
                        apply_ws_mask_in_place(dst, m);
                    }
                    self.rx.consume(total_frame);
                    if hdr.fin {
                        let msg_bytes = out.as_bytes().get(start_len..).unwrap_or(&[]);
                        if kind == WsMessageKind::Text && core::str::from_utf8(msg_bytes).is_err() {
                            return Err(WsError::InvalidUtf8);
                        }
                        return Ok((kind, msg_bytes.len()));
                    }
                    frag_kind = Some(kind);
                }
                WsOpcode::Continuation => {
                    let Some(kind) = frag_kind else {
                        return Err(WsError::ProtocolError);
                    };
                    let written_so_far = out.len().saturating_sub(start_len);
                    if written_so_far + hdr.payload_len > self.limits.max_message_bytes {
                        return Err(WsError::MessageTooLarge);
                    }
                    let pstart = out.len();
                    let src = self
                        .rx
                        .readable()
                        .get(hdr.header_len..total_frame)
                        .unwrap_or(&[]);
                    let _ = out.put_slice(src).map_err(|_| WsError::BufferFull)?;
                    if let Some(m) = hdr.mask
                        && let Some(dst) =
                            out.as_mut_bytes().get_mut(pstart..pstart + hdr.payload_len)
                    {
                        apply_ws_mask_in_place(dst, m);
                    }
                    self.rx.consume(total_frame);
                    if hdr.fin {
                        let msg_bytes = out.as_bytes().get(start_len..).unwrap_or(&[]);
                        if kind == WsMessageKind::Text && core::str::from_utf8(msg_bytes).is_err() {
                            return Err(WsError::InvalidUtf8);
                        }
                        return Ok((kind, msg_bytes.len()));
                    }
                }
            }
        }
    }

    /// Cleanly closes the underlying TCP/TLS transport.
    pub async fn close(
        self,
        ctx: ShardCtx<'p>,
        io_pool: &'p IoPool<'p>,
        deadline: Option<Deadline>,
    ) {
        self.transport
            .shutdown_and_close(ctx, io_pool, deadline)
            .await;
    }
}

fn check_upgrade_resp_sync(
    readable: &[u8],
    expected_accept: &str,
) -> Result<Option<usize>, WsError> {
    match parse_response_head::<DEFAULT_MAX_HEADERS>(readable, Method::Get, &HttpLimits::STANDARD) {
        Ok(H1ParseStatus::NeedMore) => Ok(None),
        Ok(H1ParseStatus::Complete { head, head_len }) => {
            validate_ws_upgrade_response(head.status, &head.headers, expected_accept)?;
            Ok(Some(head_len))
        }
        Ok(H1ParseStatus::H2PriorKnowledge) | Err(_) => Err(WsError::InvalidHandshake),
    }
}

fn parse_and_validate_close_body(body: &[u8]) -> Result<Option<u16>, WsError> {
    if body.is_empty() {
        return Ok(None);
    }
    if body.len() == 1 {
        return Err(WsError::ProtocolError);
    }
    let Some(&[hi, lo]) = body.first_chunk::<2>() else {
        return Err(WsError::ProtocolError);
    };
    let code = u16::from_be_bytes([hi, lo]);
    if !WsCloseCode::is_valid_wire_code(code) {
        return Err(WsError::InvalidCloseCode);
    }
    let reason = body.get(2..).unwrap_or(&[]);
    if core::str::from_utf8(reason).is_err() {
        return Err(WsError::InvalidUtf8);
    }
    Ok(Some(code))
}
