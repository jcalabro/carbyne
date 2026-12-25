use core::fmt;
use core::str;

use carbyne_bytes::{ByteBuf, ByteReader, FixedStr, str_from_utf8_fast};
use carbyne_collections::CapError;
use carbyne_net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use carbyne_ops::TraceContext;
use carbyne_sys::OsError;
use carbyne_time::{Duration, Instant};

/// Binary record format version.
pub const RECORD_VERSION: u8 = 2;

/// Fixed binary header size in bytes.
pub const RECORD_HEADER_LEN: usize = 16;

/// Set in the byte of the level if the header is followed by a place in a trace.
const TRACED: u8 = 0x80;

/// Size of that: the trace ID, the span ID, and whether the span is sampled.
const TRACE_LEN: usize = 25;

const TAG_U64: u8 = 1;
const TAG_I64: u8 = 2;
const TAG_BOOL: u8 = 3;
const TAG_STR: u8 = 4;
const TAG_BYTES: u8 = 5;
const TAG_HEX: u8 = 6;
const TAG_IPV4: u8 = 7;
const TAG_IPV6: u8 = 8;
const TAG_SOCKADDR_V4: u8 = 9;
const TAG_SOCKADDR_V6: u8 = 10;
const TAG_DURATION: u8 = 11;
const TAG_OS_ERROR: u8 = 12;

/// Structured trace severity level (lower discriminant = higher severity).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl Level {
    #[must_use]
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Error),
            2 => Some(Self::Warn),
            3 => Some(Self::Info),
            4 => Some(Self::Debug),
            5 => Some(Self::Trace),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Typed structured field value attached to a trace event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldValue<'a> {
    U64(u64),
    I64(i64),
    Bool(bool),
    Str(&'a str),
    Bytes(&'a [u8]),
    Hex(u64),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    SocketAddr(SocketAddr),
    Duration(Duration),
    OsError(OsError),
}

impl FieldValue<'_> {
    /// Exact encoded byte length of this field value (including the 1-byte tag).
    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(super) const fn encoded_len(&self) -> Option<usize> {
        let payload = match *self {
            Self::U64(_) | Self::I64(_) | Self::Hex(_) | Self::Duration(_) => 8,
            Self::Bool(_) => 1,
            Self::Str(s) => {
                if s.len() > u16::MAX as usize {
                    return None;
                }

                2usize.wrapping_add(s.len())
            }
            Self::Bytes(b) => {
                if b.len() > u16::MAX as usize {
                    return None;
                }

                2usize.wrapping_add(b.len())
            }
            Self::Ipv4(_) => 4,
            Self::Ipv6(_) => 16,
            Self::SocketAddr(SocketAddr::V4(_)) | Self::OsError(_) => 6,
            Self::SocketAddr(SocketAddr::V6(_)) => 26,
        };

        Some(1usize.wrapping_add(payload))
    }
}

/// Named structured key-value field attached to a trace event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Field<'a> {
    pub key: &'a str,
    pub value: FieldValue<'a>,
}

impl<'a> Field<'a> {
    #[must_use]
    #[inline]
    pub const fn new(key: &'a str, value: FieldValue<'a>) -> Self {
        Self { key, value }
    }

    #[must_use]
    #[inline]
    pub const fn u64(key: &'a str, v: u64) -> Self {
        Self::new(key, FieldValue::U64(v))
    }

    #[must_use]
    #[inline]
    pub const fn i64(key: &'a str, v: i64) -> Self {
        Self::new(key, FieldValue::I64(v))
    }

    #[must_use]
    #[inline]
    pub const fn bool(key: &'a str, v: bool) -> Self {
        Self::new(key, FieldValue::Bool(v))
    }

    #[must_use]
    #[inline]
    pub const fn str(key: &'a str, v: &'a str) -> Self {
        Self::new(key, FieldValue::Str(v))
    }

    #[must_use]
    #[inline]
    pub const fn bytes(key: &'a str, v: &'a [u8]) -> Self {
        Self::new(key, FieldValue::Bytes(v))
    }

    #[must_use]
    #[inline]
    pub const fn hex(key: &'a str, v: u64) -> Self {
        Self::new(key, FieldValue::Hex(v))
    }

    #[must_use]
    #[inline]
    pub const fn ip(key: &'a str, v: IpAddr) -> Self {
        match v {
            IpAddr::V4(v4) => Self::new(key, FieldValue::Ipv4(v4)),
            IpAddr::V6(v6) => Self::new(key, FieldValue::Ipv6(v6)),
        }
    }

    #[must_use]
    #[inline]
    pub const fn addr(key: &'a str, v: SocketAddr) -> Self {
        Self::new(key, FieldValue::SocketAddr(v))
    }

    #[must_use]
    #[inline]
    pub const fn duration(key: &'a str, v: Duration) -> Self {
        Self::new(key, FieldValue::Duration(v))
    }

    #[must_use]
    #[inline]
    pub const fn os_error(key: &'a str, v: OsError) -> Self {
        Self::new(key, FieldValue::OsError(v))
    }
}

/// Error returned when decoding a binary trace record frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodeError {
    Truncated,
    UnsupportedVersion(u8),
    InvalidLevel(u8),
    InvalidUtf8,
    InvalidFieldTag(u8),
    InvalidBool(u8),
    FrameLengthMismatch,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Truncated => "truncated trace record frame",
            Self::UnsupportedVersion(_) => "unsupported trace record version",
            Self::InvalidLevel(_) => "invalid trace severity level",
            Self::InvalidUtf8 => "invalid UTF-8 in trace record",
            Self::InvalidFieldTag(_) => "invalid trace field tag",
            Self::InvalidBool(_) => "invalid boolean byte in trace field",
            Self::FrameLengthMismatch => "trace record frame length mismatch",
        };

        f.pad(msg)
    }
}

impl core::error::Error for DecodeError {}

/// Zero-copy decoded view of a single binary trace record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordView<'a> {
    pub level: Level,
    pub timestamp: Instant,
    /// [`TraceContext::NONE`] if the event is not part of a trace.
    pub trace: TraceContext<'static>,
    pub target: &'a str,
    pub message: &'a str,
    field_count: u8,
    fields_raw: &'a [u8],
}

impl<'a> RecordView<'a> {
    #[must_use]
    #[inline]
    pub const fn field_count(&self) -> usize {
        self.field_count as usize
    }

    #[must_use]
    #[inline]
    pub const fn fields(&self) -> FieldIter<'a> {
        FieldIter {
            reader: ByteReader::new(self.fields_raw),
            remaining: self.field_count,
        }
    }
}

/// Zero-allocation iterator over the decoded [`Field`] entries of a [`RecordView`].
#[derive(Debug, Clone)]
pub struct FieldIter<'a> {
    reader: ByteReader<'a>,
    remaining: u8,
}

impl<'a> Iterator for FieldIter<'a> {
    type Item = Result<Field<'a>, DecodeError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        self.remaining = self.remaining.wrapping_sub(1);
        Some(decode_single_field(&mut self.reader))
    }
}

/// A record up to its fields.
struct Head<'a> {
    level: Level,
    mono_nanos: u64,
    trace: TraceContext<'static>,
    target: &'a str,
    message: &'a str,
    field_count: u8,
}

/// Reads the head of `frame`. `r` must be at its beginning, and is at the first field afterwards.
#[inline(always)]
#[allow(clippy::inline_always)]
fn decode_head<'a>(r: &mut ByteReader<'a>, frame: &[u8]) -> Result<Head<'a>, DecodeError> {
    let frame_len = usize::from(r.read_u16_le().ok_or(DecodeError::Truncated)?);
    if frame_len < RECORD_HEADER_LEN || frame_len != frame.len() {
        return Err(DecodeError::FrameLengthMismatch);
    }

    let version = r.read_u8().ok_or(DecodeError::Truncated)?;
    if version != RECORD_VERSION {
        return Err(DecodeError::UnsupportedVersion(version));
    }

    let raw_level = r.read_u8().ok_or(DecodeError::Truncated)?;
    let level = Level::from_u8(raw_level & !TRACED).ok_or(DecodeError::InvalidLevel(raw_level))?;
    let mono_nanos = r.read_u64_le().ok_or(DecodeError::Truncated)?;
    let target_len = usize::from(r.read_u8().ok_or(DecodeError::Truncated)?);
    let msg_len = usize::from(r.read_u16_le().ok_or(DecodeError::Truncated)?);
    let field_count = r.read_u8().ok_or(DecodeError::Truncated)?;

    let trace = if raw_level & TRACED == 0 {
        TraceContext::NONE
    } else {
        let trace_id = r.read_array::<16>().ok_or(DecodeError::Truncated)?;
        let span_id = r.read_u64_le().ok_or(DecodeError::Truncated)?;
        let sampled = match r.read_u8().ok_or(DecodeError::Truncated)? {
            0 => false,
            1 => true,
            other => return Err(DecodeError::InvalidBool(other)),
        };
        TraceContext::new(u128::from_le_bytes(trace_id), span_id, sampled)
    };

    let target_bytes = r.read_exact(target_len).ok_or(DecodeError::Truncated)?;
    let target = str_from_utf8_fast(target_bytes).map_err(|_| DecodeError::InvalidUtf8)?;
    let msg_bytes = r.read_exact(msg_len).ok_or(DecodeError::Truncated)?;
    let message = str_from_utf8_fast(msg_bytes).map_err(|_| DecodeError::InvalidUtf8)?;
    Ok(Head {
        level,
        mono_nanos,
        trace,
        target,
        message,
        field_count,
    })
}

/// Validates and decodes a complete binary trace record frame without allocation.
pub fn decode_record(frame: &[u8]) -> Result<RecordView<'_>, DecodeError> {
    let mut r = ByteReader::new(frame);
    let head = decode_head(&mut r, frame)?;

    let fields_raw = r.as_slice();
    // Eagerly validate all field boundaries and UTF-8 so `RecordView` is guaranteed well-formed.
    let mut check_reader = ByteReader::new(fields_raw);
    for _ in 0..head.field_count {
        let _ = decode_single_field(&mut check_reader)?;
    }

    if !check_reader.is_empty() {
        return Err(DecodeError::FrameLengthMismatch);
    }

    Ok(RecordView {
        level: head.level,
        timestamp: Instant::from_nanos(head.mono_nanos),
        trace: head.trace,
        target: head.target,
        message: head.message,
        field_count: head.field_count,
        fields_raw,
    })
}

#[inline]
fn decode_single_field<'a>(r: &mut ByteReader<'a>) -> Result<Field<'a>, DecodeError> {
    let key_len = usize::from(r.read_u8().ok_or(DecodeError::Truncated)?);
    let key_bytes = r.read_exact(key_len).ok_or(DecodeError::Truncated)?;
    let key = str_from_utf8_fast(key_bytes).map_err(|_| DecodeError::InvalidUtf8)?;

    let tag = r.read_u8().ok_or(DecodeError::Truncated)?;
    let value = match tag {
        TAG_U64 => FieldValue::U64(r.read_u64_le().ok_or(DecodeError::Truncated)?),
        TAG_I64 => FieldValue::I64(r.read_i64_le().ok_or(DecodeError::Truncated)?),
        TAG_BOOL => match r.read_u8().ok_or(DecodeError::Truncated)? {
            0 => FieldValue::Bool(false),
            1 => FieldValue::Bool(true),
            other => return Err(DecodeError::InvalidBool(other)),
        },
        TAG_STR => {
            let n = usize::from(r.read_u16_le().ok_or(DecodeError::Truncated)?);
            let b = r.read_exact(n).ok_or(DecodeError::Truncated)?;
            let s = str_from_utf8_fast(b).map_err(|_| DecodeError::InvalidUtf8)?;
            FieldValue::Str(s)
        }
        TAG_BYTES => {
            let n = usize::from(r.read_u16_le().ok_or(DecodeError::Truncated)?);
            let b = r.read_exact(n).ok_or(DecodeError::Truncated)?;
            FieldValue::Bytes(b)
        }
        TAG_HEX => FieldValue::Hex(r.read_u64_le().ok_or(DecodeError::Truncated)?),
        TAG_IPV4 => {
            let octets = r.read_array::<4>().ok_or(DecodeError::Truncated)?;
            FieldValue::Ipv4(Ipv4Addr::from_octets(octets))
        }
        TAG_IPV6 => {
            let octets = r.read_array::<16>().ok_or(DecodeError::Truncated)?;
            FieldValue::Ipv6(Ipv6Addr::from_octets(octets))
        }
        TAG_SOCKADDR_V4 => {
            let octets = r.read_array::<4>().ok_or(DecodeError::Truncated)?;
            let port = r.read_u16_le().ok_or(DecodeError::Truncated)?;
            FieldValue::SocketAddr(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from_octets(octets),
                port,
            )))
        }
        TAG_SOCKADDR_V6 => {
            let octets = r.read_array::<16>().ok_or(DecodeError::Truncated)?;
            let port = r.read_u16_le().ok_or(DecodeError::Truncated)?;
            let flowinfo = r.read_u32_le().ok_or(DecodeError::Truncated)?;
            let scope_id = r.read_u32_le().ok_or(DecodeError::Truncated)?;

            FieldValue::SocketAddr(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from_octets(octets),
                port,
                flowinfo,
                scope_id,
            )))
        }
        TAG_DURATION => {
            let nanos = r.read_u64_le().ok_or(DecodeError::Truncated)?;
            FieldValue::Duration(Duration::from_nanos(nanos))
        }
        TAG_OS_ERROR => {
            let raw = r.read_array::<6>().ok_or(DecodeError::Truncated)?;
            let err =
                OsError::from_wire_bytes(raw).ok_or(DecodeError::InvalidFieldTag(TAG_OS_ERROR))?;
            FieldValue::OsError(err)
        }
        other => return Err(DecodeError::InvalidFieldTag(other)),
    };

    Ok(Field { key, value })
}

/// Computes the exact binary frame length for an event, returning `None` if any field exceeds limits.
#[inline]
pub(super) fn compute_frame_len(
    trace: &TraceContext<'_>,
    target: &str,
    msg: &str,
    fields: &[Field<'_>],
) -> Option<usize> {
    if target.len() > u8::MAX as usize
        || msg.len() > u16::MAX as usize
        || fields.len() > u8::MAX as usize
    {
        return None;
    }

    // Bounded sum: `41 + 255 + 65535 + 255 * (1 + 255 + 65538) = 16_843_301 < u32::MAX`.
    let trace_len = if trace.is_none() { 0 } else { TRACE_LEN };
    let mut total = RECORD_HEADER_LEN
        .wrapping_add(trace_len)
        .wrapping_add(target.len())
        .wrapping_add(msg.len());
    for f in fields {
        if f.key.len() > u8::MAX as usize {
            return None;
        }

        let val_len = f.value.encoded_len()?;
        total = total
            .wrapping_add(1)
            .wrapping_add(f.key.len())
            .wrapping_add(val_len);
    }

    if total > u16::MAX as usize {
        return None;
    }

    Some(total)
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(super) const fn make_header_bytes(
    frame_len: usize,
    level: Level,
    ts: u64,
    trace: &TraceContext<'_>,
    target_len: usize,
    msg_len: usize,
    field_count: usize,
) -> [u8; RECORD_HEADER_LEN] {
    let fl = (frame_len as u16).to_le_bytes();
    let ts_b = ts.to_le_bytes();
    let ml = (msg_len as u16).to_le_bytes();
    let traced = if trace.is_none() { 0 } else { TRACED };

    [
        fl[0],
        fl[1],
        RECORD_VERSION,
        level as u8 | traced,
        ts_b[0],
        ts_b[1],
        ts_b[2],
        ts_b[3],
        ts_b[4],
        ts_b[5],
        ts_b[6],
        ts_b[7],
        target_len as u8,
        ml[0],
        ml[1],
        field_count as u8,
    ]
}

/// What follows the header of an event that is part of a trace.
#[inline]
pub(super) fn trace_bytes(trace: &TraceContext<'_>) -> Option<[u8; TRACE_LEN]> {
    if trace.is_none() {
        return None;
    }

    let mut out = [0; TRACE_LEN];
    let (trace_id, rest) = out.split_at_mut(16);
    trace_id.copy_from_slice(&trace.trace_id().to_le_bytes());
    let (span_id, sampled) = rest.split_at_mut(8);
    span_id.copy_from_slice(&trace.span_id().to_le_bytes());
    sampled.fill(u8::from(trace.is_sampled()));
    Some(out)
}

/// Encodes an entire validated trace frame into `buf` (which has capacity `>= frame_len`).
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(super) fn encode_frame_into_buf(
    buf: &mut ByteBuf<'_>,
    hdr: [u8; RECORD_HEADER_LEN],
    trace: Option<[u8; TRACE_LEN]>,
    target: &str,
    message: &str,
    fields: &[Field<'_>],
) {
    let _ = buf.write_uninit(|w| {
        w.put_array(hdr)?;
        if let Some(trace) = trace {
            w.put_array(trace)?;
        }

        w.put_slice(target.as_bytes())?;
        w.put_slice(message.as_bytes())?;

        for field in fields {
            w.put_u8(field.key.len() as u8)?;
            w.put_slice(field.key.as_bytes())?;
            match field.value {
                FieldValue::U64(v) => {
                    let b = v.to_le_bytes();
                    w.put_array([TAG_U64, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])?;
                }
                FieldValue::I64(v) => {
                    let b = v.to_le_bytes();
                    w.put_array([TAG_I64, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])?;
                }
                FieldValue::Bool(v) => {
                    w.put_array([TAG_BOOL, u8::from(v)])?;
                }
                FieldValue::Str(s) => {
                    let len_b = (s.len() as u16).to_le_bytes();
                    w.put_array([TAG_STR, len_b[0], len_b[1]])?;
                    w.put_slice(s.as_bytes())?;
                }
                FieldValue::Bytes(b) => {
                    let len_b = (b.len() as u16).to_le_bytes();
                    w.put_array([TAG_BYTES, len_b[0], len_b[1]])?;
                    w.put_slice(b)?;
                }
                FieldValue::Hex(v) => {
                    let b = v.to_le_bytes();
                    w.put_array([TAG_HEX, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])?;
                }
                FieldValue::Ipv4(ip) => {
                    let [o0, o1, o2, o3] = ip.octets();
                    w.put_array([TAG_IPV4, o0, o1, o2, o3])?;
                }
                FieldValue::Ipv6(ip) => {
                    w.put_u8(TAG_IPV6)?;
                    w.put_array(ip.octets())?;
                }
                FieldValue::SocketAddr(SocketAddr::V4(sa)) => {
                    let [o0, o1, o2, o3] = sa.ip().octets();
                    let [p0, p1] = sa.port().to_le_bytes();
                    w.put_array([TAG_SOCKADDR_V4, o0, o1, o2, o3, p0, p1])?;
                }
                FieldValue::SocketAddr(SocketAddr::V6(sa)) => {
                    let [p0, p1] = sa.port().to_le_bytes();
                    let [f0, f1, f2, f3] = sa.flowinfo().to_le_bytes();
                    let [s0, s1, s2, s3] = sa.scope_id().to_le_bytes();
                    w.put_u8(TAG_SOCKADDR_V6)?;
                    w.put_array(sa.ip().octets())?;
                    w.put_array([p0, p1, f0, f1, f2, f3, s0, s1, s2, s3])?;
                }
                FieldValue::Duration(d) => {
                    let b = d.as_nanos().to_le_bytes();
                    w.put_array([TAG_DURATION, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])?;
                }
                FieldValue::OsError(e) => {
                    let b = e.to_wire_bytes();
                    w.put_array([TAG_OS_ERROR, b[0], b[1], b[2], b[3], b[4], b[5]])?;
                }
            }
        }

        Ok::<(), CapError>(())
    });
}

/// Encodes a single field's tag and value bytes via `emit` callback (used on >128B ring wrap).
#[allow(clippy::cast_possible_truncation)]
pub(super) fn encode_field<F: FnMut(&[u8])>(field: Field<'_>, emit: &mut F) {
    emit(&[field.key.len() as u8]);
    emit(field.key.as_bytes());
    match field.value {
        FieldValue::U64(v) => {
            emit(&[TAG_U64]);
            emit(&v.to_le_bytes());
        }
        FieldValue::I64(v) => {
            emit(&[TAG_I64]);
            emit(&v.to_le_bytes());
        }
        FieldValue::Bool(v) => {
            emit(&[TAG_BOOL, u8::from(v)]);
        }
        FieldValue::Str(s) => {
            emit(&[TAG_STR]);
            emit(&(s.len() as u16).to_le_bytes());
            emit(s.as_bytes());
        }
        FieldValue::Bytes(b) => {
            emit(&[TAG_BYTES]);
            emit(&(b.len() as u16).to_le_bytes());
            emit(b);
        }
        FieldValue::Hex(v) => {
            emit(&[TAG_HEX]);
            emit(&v.to_le_bytes());
        }
        FieldValue::Ipv4(ip) => {
            emit(&[TAG_IPV4]);
            emit(&ip.octets());
        }
        FieldValue::Ipv6(ip) => {
            emit(&[TAG_IPV6]);
            emit(&ip.octets());
        }
        FieldValue::SocketAddr(SocketAddr::V4(s)) => {
            emit(&[TAG_SOCKADDR_V4]);
            emit(&s.ip().octets());
            emit(&s.port().to_le_bytes());
        }
        FieldValue::SocketAddr(SocketAddr::V6(s)) => {
            emit(&[TAG_SOCKADDR_V6]);
            emit(&s.ip().octets());
            emit(&s.port().to_le_bytes());
            emit(&s.flowinfo().to_le_bytes());
            emit(&s.scope_id().to_le_bytes());
        }
        FieldValue::Duration(d) => {
            emit(&[TAG_DURATION]);
            emit(&d.as_nanos().to_le_bytes());
        }
        FieldValue::OsError(e) => {
            emit(&[TAG_OS_ERROR]);
            emit(&e.to_wire_bytes());
        }
    }
}

/// Decodes and formats a complete binary trace frame in a single pass without intermediate re-decoding.
///
/// Preserves exact `decode_record` + `format_record_text` error precedence and rollback semantics.
pub(super) fn decode_and_format_record(
    frame: &[u8],
    out: &mut ByteBuf<'_>,
) -> Result<Result<usize, CapError>, DecodeError> {
    let mut r = ByteReader::new(frame);
    let head = decode_head(&mut r, frame)?;
    let field_count = head.field_count;

    let start = out.len();
    if write_record_prefix_buf(
        out,
        head.mono_nanos,
        head.level,
        &head.trace,
        head.target,
        head.message,
    )
    .is_err()
    {
        out.truncate(start);
        validate_remaining_fields(&mut r, field_count)?;
        return Ok(Err(CapError));
    }

    let mut rem = field_count;
    while rem > 0 {
        rem = rem.wrapping_sub(1);
        let field = match decode_single_field(&mut r) {
            Ok(parsed) => parsed,
            Err(err) => {
                out.truncate(start);
                return Err(err);
            }
        };

        if write_field_buf(out, &field).is_err() {
            out.truncate(start);
            validate_remaining_fields(&mut r, rem)?;
            return Ok(Err(CapError));
        }
    }

    if !r.is_empty() {
        out.truncate(start);
        return Err(DecodeError::FrameLengthMismatch);
    }

    if out.put_u8(b'\n').is_err() {
        out.truncate(start);
        return Ok(Err(CapError));
    }

    Ok(Ok(out.len().wrapping_sub(start)))
}

#[cold]
fn validate_remaining_fields(r: &mut ByteReader<'_>, mut rem: u8) -> Result<(), DecodeError> {
    while rem > 0 {
        rem = rem.wrapping_sub(1);
        let _ = decode_single_field(r)?;
    }

    if !r.is_empty() {
        return Err(DecodeError::FrameLengthMismatch);
    }

    Ok(())
}

/// Formats a decoded [`RecordView`] as a single compact logfmt line into `buf` without allocation.
///
/// On `CapError`, `buf` is rolled back to its length before the call.
pub fn format_record_text(rec: &RecordView<'_>, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let start = buf.len();
    if format_record_text_inner(rec, buf).is_err() {
        buf.truncate(start);
        return Err(CapError);
    }

    Ok(buf.len().wrapping_sub(start))
}

/// Formats a decoded [`RecordView`] as a single compact logfmt line into a [`FixedStr`].
pub fn format_record_str(rec: &RecordView<'_>, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
    let start = out.len();
    let ok = (|| -> Result<(), CapError> {
        out.try_push_str("ts=")?;
        out.put_dec_u64(rec.timestamp.as_nanos())?;
        out.try_push_str(" level=")?;
        out.try_push_str(rec.level.as_str())?;

        if !rec.trace.is_none() {
            for (key, id) in TRACE_KEYS.iter().zip(trace_ids(&rec.trace.traceparent())) {
                for part in [" ", key, "=", id] {
                    out.try_push_str(part)?;
                }
            }
        }

        if !rec.target.is_empty() {
            out.try_push_str(" target=")?;
            write_ident_str(out, rec.target)?;
        }

        out.try_push_str(" msg=")?;
        write_quoted_str(out, rec.message)?;
        for item in rec.fields() {
            let Ok(field) = item else {
                return Err(CapError);
            };

            out.try_push_str(" ")?;
            write_ident_str(out, field.key)?;
            out.try_push_str("=")?;
            format_field_value_str(field.value, out)?;
        }

        out.try_push_str("\n")
    })();

    if ok.is_err() {
        let _ = out.truncate(start);
        return Err(CapError);
    }

    Ok(out.len().wrapping_sub(start))
}

/// Names that OpenTelemetry gives to the parts of a trace context in text logs.
pub(super) const TRACE_KEYS: [&str; 3] = ["trace_id", "span_id", "trace_flags"];

/// The trace ID, the span ID, and the flags in a `traceparent`.
pub(super) fn trace_ids(traceparent: &[u8; 55]) -> [&str; 3] {
    [3..35, 36..52, 53..55].map(|at| {
        let digits = traceparent.get(at).unwrap_or(&[]);
        str::from_utf8(digits).unwrap_or("")
    })
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn write_record_prefix_buf(
    buf: &mut ByteBuf<'_>,
    ts_nanos: u64,
    level: Level,
    trace: &TraceContext<'_>,
    target: &str,
    message: &str,
) -> Result<(), CapError> {
    let _ = buf.put_array(*b"ts=")?;
    let _ = buf.put_dec_u64(ts_nanos)?;
    match level {
        Level::Error => {
            let _ = buf.put_array(*b" level=ERROR")?;
        }
        Level::Warn => {
            let _ = buf.put_array(*b" level=WARN")?;
        }
        Level::Info => {
            let _ = buf.put_array(*b" level=INFO")?;
        }
        Level::Debug => {
            let _ = buf.put_array(*b" level=DEBUG")?;
        }
        Level::Trace => {
            let _ = buf.put_array(*b" level=TRACE")?;
        }
    }

    if !trace.is_none() {
        for (key, id) in TRACE_KEYS.iter().zip(trace_ids(&trace.traceparent())) {
            for part in [" ", key, "=", id] {
                let _ = buf.put_slice(part.as_bytes())?;
            }
        }
    }

    if !target.is_empty() {
        let _ = buf.put_array(*b" target=")?;
        write_ident_bytes(buf, target.as_bytes())?;
    }

    let _ = buf.put_array(*b" msg=")?;
    write_quoted_bytes(buf, message.as_bytes())
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn write_field_buf(buf: &mut ByteBuf<'_>, field: &Field<'_>) -> Result<(), CapError> {
    let key_bytes = field.key.as_bytes();
    if ident_needs_quoting(key_bytes) {
        buf.put_u8(b' ')?;
        write_quoted_bytes(buf, key_bytes)?;
        buf.put_u8(b'=')?;
    } else {
        let _ = buf.write_uninit(|w| {
            w.put_u8(b' ')?;
            w.put_slice(key_bytes)?;
            w.put_u8(b'=')
        })?;
    }

    format_field_value_buf(&field.value, buf)
}

#[inline]
fn format_record_text_inner(rec: &RecordView<'_>, buf: &mut ByteBuf<'_>) -> Result<(), CapError> {
    write_record_prefix_buf(
        buf,
        rec.timestamp.as_nanos(),
        rec.level,
        &rec.trace,
        rec.target,
        rec.message,
    )?;

    for item in rec.fields() {
        let Ok(field) = item else {
            return Err(CapError);
        };

        write_field_buf(buf, &field)?;
    }

    buf.put_u8(b'\n')
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn format_field_value_buf(val: &FieldValue<'_>, buf: &mut ByteBuf<'_>) -> Result<(), CapError> {
    match *val {
        FieldValue::U64(v) => {
            let _ = buf.put_dec_u64(v)?;
        }
        FieldValue::I64(v) => {
            let _ = buf.put_dec_i64(v)?;
        }
        FieldValue::Bool(v) => {
            if v {
                let _ = buf.put_array(*b"true")?;
            } else {
                let _ = buf.put_array(*b"false")?;
            }
        }
        FieldValue::Str(s) => write_quoted_bytes(buf, s.as_bytes())?,
        FieldValue::Bytes(bytes) => {
            let _ = buf.put_array(*b"0x")?;
            for &b in bytes {
                let _ = buf.put_array([hex_nibble(b >> 4), hex_nibble(b & 0x0f)])?;
            }
        }
        FieldValue::Hex(v) => {
            let _ = buf.put_array(*b"0x")?;
            let _ = buf.put_hex_u64(v)?;
        }
        FieldValue::Ipv4(ip) => {
            let _ = ip.write_to_buf(buf)?;
        }
        FieldValue::Ipv6(ip) => {
            let _ = ip.write_to_buf(buf)?;
        }
        FieldValue::SocketAddr(sa) => {
            let _ = sa.write_to_buf(buf)?;
        }
        FieldValue::Duration(d) => {
            let _ = buf.put_dec_u64(d.as_nanos())?;
            let _ = buf.put_array(*b"ns")?;
        }
        FieldValue::OsError(e) => {
            let _ = buf.put_array(*b"oserr:")?;
            let _ = buf.put_dec_u64(u64::from(e.code()))?;
        }
    }

    Ok(())
}

fn format_field_value_str(val: FieldValue<'_>, out: &mut FixedStr<'_>) -> Result<(), CapError> {
    match val {
        FieldValue::U64(v) => out.put_dec_u64(v)?,
        FieldValue::I64(v) => out.put_dec_i64(v)?,
        FieldValue::Bool(v) => out.try_push_str(if v { "true" } else { "false" })?,
        FieldValue::Str(s) => write_quoted_str(out, s)?,
        FieldValue::Bytes(bytes) => {
            out.try_push_str("0x")?;
            for &b in bytes {
                let pair = [hex_nibble(b >> 4), hex_nibble(b & 0x0f)];
                if let Ok(s) = str::from_utf8(&pair) {
                    out.try_push_str(s)?;
                }
            }
        }
        FieldValue::Hex(v) => {
            out.try_push_str("0x")?;
            out.put_hex_u64(v)?;
        }
        FieldValue::Ipv4(ip) => {
            let _ = ip.write_to_str(out)?;
        }
        FieldValue::Ipv6(ip) => {
            let _ = ip.write_to_str(out)?;
        }
        FieldValue::SocketAddr(sa) => {
            let _ = sa.write_to_str(out)?;
        }
        FieldValue::Duration(d) => {
            out.put_dec_u64(d.as_nanos())?;
            out.try_push_str("ns")?;
        }
        FieldValue::OsError(e) => {
            out.try_push_str("oserr:")?;
            out.put_dec_u64(u64::from(e.code()))?;
        }
    }

    Ok(())
}

#[inline]
const fn hex_nibble(n: u8) -> u8 {
    if n < 10 {
        b'0'.wrapping_add(n)
    } else {
        b'a'.wrapping_add(n.wrapping_sub(10))
    }
}

const STR_ESCAPE_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let b = i as u8;
        if b < 0x20 || b == b'"' || b == b'\\' || b == 0x7f {
            let (_, tail) = lut.split_at_mut(i);
            if let [slot, ..] = tail {
                *slot = true;
            }
        }

        i = i.wrapping_add(1);
    }

    lut
};

const IDENT_QUOTE_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let b = i as u8;
        if b <= b' ' || b == 0x7f || b == b'=' || b == b'"' || b == b'\\' {
            let (_, tail) = lut.split_at_mut(i);
            if let [slot, ..] = tail {
                *slot = true;
            }
        }

        i = i.wrapping_add(1);
    }

    lut
};

#[inline]
const fn byte_needs_escape(b: u8) -> bool {
    matches!(STR_ESCAPE_LUT.split_at(b as usize).1.first(), Some(&true))
}

#[inline]
const fn find_escape_pos(bytes: &[u8]) -> Option<usize> {
    let mut cur = bytes;
    let total = bytes.len();
    while let [b, rest @ ..] = cur {
        if byte_needs_escape(*b) {
            return Some(total.wrapping_sub(cur.len()));
        }

        cur = rest;
    }

    None
}

#[inline]
const fn ident_needs_quoting(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }

    let mut cur = bytes;
    while let [b, rest @ ..] = cur {
        if matches!(IDENT_QUOTE_LUT.split_at(*b as usize).1.first(), Some(&true)) {
            return true;
        }

        cur = rest;
    }

    false
}

#[inline]
fn write_ident_bytes(buf: &mut ByteBuf<'_>, bytes: &[u8]) -> Result<(), CapError> {
    if ident_needs_quoting(bytes) {
        write_quoted_bytes(buf, bytes)
    } else {
        let _ = buf.put_slice(bytes)?;
        Ok(())
    }
}

#[inline]
fn write_ident_str(out: &mut FixedStr<'_>, s: &str) -> Result<(), CapError> {
    if ident_needs_quoting(s.as_bytes()) {
        write_quoted_str(out, s)
    } else {
        out.try_push_str(s)
    }
}

fn write_quoted_bytes(buf: &mut ByteBuf<'_>, bytes: &[u8]) -> Result<(), CapError> {
    let Some(first_esc) = find_escape_pos(bytes) else {
        return buf
            .write_uninit(|w| {
                w.put_u8(b'"')?;
                w.put_slice(bytes)?;
                w.put_u8(b'"')
            })
            .map(|_| ());
    };

    buf.put_u8(b'"')?;
    let (prefix, mut rem) = bytes.split_at(first_esc);
    if !prefix.is_empty() {
        let _ = buf.put_slice(prefix)?;
    }

    while !rem.is_empty() {
        if let Some(esc_pos) = find_escape_pos(rem) {
            if esc_pos > 0 {
                let (clean, after_clean) = rem.split_at(esc_pos);
                let _ = buf.put_slice(clean)?;
                rem = after_clean;
            }

            if let [esc, after_esc @ ..] = rem {
                match *esc {
                    b'"' => {
                        let _ = buf.put_array(*b"\\\"")?;
                    }
                    b'\\' => {
                        let _ = buf.put_array(*b"\\\\")?;
                    }
                    b'\n' => {
                        let _ = buf.put_array(*b"\\n")?;
                    }
                    b'\r' => {
                        let _ = buf.put_array(*b"\\r")?;
                    }
                    b'\t' => {
                        let _ = buf.put_array(*b"\\t")?;
                    }
                    ctrl => {
                        let _ = buf.put_array([
                            b'\\',
                            b'x',
                            hex_nibble(ctrl >> 4),
                            hex_nibble(ctrl & 0x0f),
                        ])?;
                    }
                }

                rem = after_esc;
            }
        } else {
            let _ = buf.put_slice(rem)?;
            break;
        }
    }

    buf.put_u8(b'"')
}

fn write_quoted_str(out: &mut FixedStr<'_>, s: &str) -> Result<(), CapError> {
    let Some(first_esc) = find_escape_pos(s.as_bytes()) else {
        out.try_push_str("\"")?;
        out.try_push_str(s)?;
        return out.try_push_str("\"");
    };

    out.try_push_str("\"")?;
    let Some((prefix, mut rem)) = s.split_at_checked(first_esc) else {
        return Err(CapError);
    };

    if !prefix.is_empty() {
        out.try_push_str(prefix)?;
    }

    while !rem.is_empty() {
        if let Some(esc_pos) = find_escape_pos(rem.as_bytes()) {
            if esc_pos > 0 {
                let Some((clean, after_clean)) = rem.split_at_checked(esc_pos) else {
                    return Err(CapError);
                };

                out.try_push_str(clean)?;
                rem = after_clean;
            }

            let Some((esc_str, after_esc)) = rem.split_at_checked(1) else {
                return Err(CapError);
            };

            if let [esc] = esc_str.as_bytes() {
                match *esc {
                    b'"' => out.try_push_str("\\\"")?,
                    b'\\' => out.try_push_str("\\\\")?,
                    b'\n' => out.try_push_str("\\n")?,
                    b'\r' => out.try_push_str("\\r")?,
                    b'\t' => out.try_push_str("\\t")?,
                    ctrl => {
                        let hex_esc = [b'\\', b'x', hex_nibble(ctrl >> 4), hex_nibble(ctrl & 0x0f)];
                        if let Ok(hex_str) = str::from_utf8(&hex_esc) {
                            out.try_push_str(hex_str)?;
                        }
                    }
                }
            }

            rem = after_esc;
        } else {
            out.try_push_str(rem)?;
            break;
        }
    }

    out.try_push_str("\"")
}
