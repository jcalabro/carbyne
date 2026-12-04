use core::fmt;
use core::num::NonZeroU64;
use core::str;

use crate::Errno;
use crate::bytes::{ByteBuf, ByteReader, FixedStr};
use crate::collections::CapError;
use crate::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use crate::time::{Duration, Instant};

/// Binary record format version.
pub const RECORD_VERSION: u8 = 1;

/// Fixed binary header size in bytes.
pub const RECORD_HEADER_LEN: usize = 24;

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
const TAG_ERRNO: u8 = 12;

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
        f.write_str(self.as_str())
    }
}

/// Non-zero span identifier for correlating related trace events.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpanId(NonZeroU64);

impl SpanId {
    #[must_use]
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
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
    Errno(Errno),
}

impl FieldValue<'_> {
    /// Exact encoded byte length of this field value (including the 1-byte tag).
    pub(super) const fn encoded_len(self) -> Option<usize> {
        let payload = match self {
            Self::U64(_) | Self::I64(_) | Self::Hex(_) | Self::Duration(_) => 8,
            Self::Bool(_) => 1,
            Self::Str(s) => {
                if s.len() > u16::MAX as usize {
                    return None;
                }
                2 + s.len()
            }
            Self::Bytes(b) => {
                if b.len() > u16::MAX as usize {
                    return None;
                }
                2 + b.len()
            }
            Self::Ipv4(_) => 4,
            Self::Ipv6(_) => 16,
            Self::SocketAddr(SocketAddr::V4(_)) => 6,
            Self::SocketAddr(SocketAddr::V6(_)) => 26,
            Self::Errno(_) => 2,
        };
        Some(1 + payload)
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
    pub const fn errno(key: &'a str, v: Errno) -> Self {
        Self::new(key, FieldValue::Errno(v))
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

/// Zero-copy decoded view of a single binary trace record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordView<'a> {
    pub level: Level,
    pub timestamp: Instant,
    pub span: Option<SpanId>,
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

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(decode_single_field(&mut self.reader))
    }
}

/// Validates and decodes a complete binary trace record frame without allocation.
pub fn decode_record(frame: &[u8]) -> Result<RecordView<'_>, DecodeError> {
    let mut r = ByteReader::new(frame);
    let frame_len = usize::from(r.read_u16_le().ok_or(DecodeError::Truncated)?);
    if frame_len < RECORD_HEADER_LEN || frame_len != frame.len() {
        return Err(DecodeError::FrameLengthMismatch);
    }

    let version = r.read_u8().ok_or(DecodeError::Truncated)?;
    if version != RECORD_VERSION {
        return Err(DecodeError::UnsupportedVersion(version));
    }

    let raw_level = r.read_u8().ok_or(DecodeError::Truncated)?;
    let level = Level::from_u8(raw_level).ok_or(DecodeError::InvalidLevel(raw_level))?;
    let mono_nanos = r.read_u64_le().ok_or(DecodeError::Truncated)?;
    let raw_span = r.read_u64_le().ok_or(DecodeError::Truncated)?;
    let target_len = usize::from(r.read_u8().ok_or(DecodeError::Truncated)?);
    let msg_len = usize::from(r.read_u16_le().ok_or(DecodeError::Truncated)?);
    let field_count = r.read_u8().ok_or(DecodeError::Truncated)?;

    let target_bytes = r.read_exact(target_len).ok_or(DecodeError::Truncated)?;
    let target = str::from_utf8(target_bytes).map_err(|_| DecodeError::InvalidUtf8)?;
    let msg_bytes = r.read_exact(msg_len).ok_or(DecodeError::Truncated)?;
    let message = str::from_utf8(msg_bytes).map_err(|_| DecodeError::InvalidUtf8)?;

    let fields_raw = r.as_slice();
    // Eagerly validate all field boundaries and UTF-8 so `RecordView` is guaranteed well-formed.
    let mut check_reader = ByteReader::new(fields_raw);
    for _ in 0..field_count {
        let _ = decode_single_field(&mut check_reader)?;
    }
    if !check_reader.is_empty() {
        return Err(DecodeError::FrameLengthMismatch);
    }

    Ok(RecordView {
        level,
        timestamp: Instant::from_nanos(mono_nanos),
        span: SpanId::new(raw_span),
        target,
        message,
        field_count,
        fields_raw,
    })
}

fn decode_single_field<'a>(r: &mut ByteReader<'a>) -> Result<Field<'a>, DecodeError> {
    let key_len = usize::from(r.read_u8().ok_or(DecodeError::Truncated)?);
    let key_bytes = r.read_exact(key_len).ok_or(DecodeError::Truncated)?;
    let key = str::from_utf8(key_bytes).map_err(|_| DecodeError::InvalidUtf8)?;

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
            let s = str::from_utf8(b).map_err(|_| DecodeError::InvalidUtf8)?;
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
        TAG_ERRNO => {
            let raw = r.read_u16_le().ok_or(DecodeError::Truncated)?;
            FieldValue::Errno(Errno::from_raw(raw))
        }
        other => return Err(DecodeError::InvalidFieldTag(other)),
    };

    Ok(Field { key, value })
}

/// Computes the exact binary frame length for an event, returning `None` if any field exceeds limits.
pub(super) fn compute_frame_len(target: &str, msg: &str, fields: &[Field<'_>]) -> Option<usize> {
    if target.len() > u8::MAX as usize
        || msg.len() > u16::MAX as usize
        || fields.len() > u8::MAX as usize
    {
        return None;
    }
    let mut total = RECORD_HEADER_LEN
        .checked_add(target.len())?
        .checked_add(msg.len())?;
    for f in fields {
        if f.key.len() > u8::MAX as usize {
            return None;
        }
        let val_len = f.value.encoded_len()?;
        total = total
            .checked_add(1)?
            .checked_add(f.key.len())?
            .checked_add(val_len)?;
    }
    if total > u16::MAX as usize {
        return None;
    }
    Some(total)
}

/// Encodes a single field's tag and value bytes via `emit` callback.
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
        FieldValue::Errno(e) => {
            emit(&[TAG_ERRNO]);
            emit(&e.as_raw().to_le_bytes());
        }
    }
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
        if let Some(span) = rec.span {
            out.try_push_str(" span=")?;
            out.put_dec_u64(span.get())?;
        }
        if !rec.target.is_empty() {
            out.try_push_str(" target=")?;
            out.try_push_str(rec.target)?;
        }
        out.try_push_str(" msg=")?;
        write_quoted_str(out, rec.message)?;
        for item in rec.fields() {
            let Ok(field) = item else {
                return Err(CapError);
            };
            out.try_push_str(" ")?;
            out.try_push_str(field.key)?;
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

fn format_record_text_inner(rec: &RecordView<'_>, buf: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let _ = buf.put_slice(b"ts=")?;
    let _ = buf.put_dec_u64(rec.timestamp.as_nanos())?;
    let _ = buf.put_slice(b" level=")?;
    let _ = buf.put_slice(rec.level.as_str().as_bytes())?;
    if let Some(span) = rec.span {
        let _ = buf.put_slice(b" span=")?;
        let _ = buf.put_dec_u64(span.get())?;
    }
    if !rec.target.is_empty() {
        let _ = buf.put_slice(b" target=")?;
        let _ = buf.put_slice(rec.target.as_bytes())?;
    }
    let _ = buf.put_slice(b" msg=")?;
    write_quoted_bytes(buf, rec.message.as_bytes())?;
    for item in rec.fields() {
        let Ok(field) = item else {
            return Err(CapError);
        };
        buf.put_u8(b' ')?;
        let _ = buf.put_slice(field.key.as_bytes())?;
        buf.put_u8(b'=')?;
        format_field_value_buf(field.value, buf)?;
    }
    buf.put_u8(b'\n')
}

fn format_field_value_buf(val: FieldValue<'_>, buf: &mut ByteBuf<'_>) -> Result<(), CapError> {
    match val {
        FieldValue::U64(v) => {
            let _ = buf.put_dec_u64(v)?;
        }
        FieldValue::I64(v) => {
            let _ = buf.put_dec_i64(v)?;
        }
        FieldValue::Bool(v) => {
            let _ = buf.put_slice(if v { b"true" } else { b"false" })?;
        }
        FieldValue::Str(s) => write_quoted_bytes(buf, s.as_bytes())?,
        FieldValue::Bytes(bytes) => {
            let _ = buf.put_slice(b"0x")?;
            for &b in bytes {
                buf.put_u8(hex_nibble(b >> 4))?;
                buf.put_u8(hex_nibble(b & 0x0f))?;
            }
        }
        FieldValue::Hex(v) => {
            let _ = buf.put_slice(b"0x")?;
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
            let _ = buf.put_slice(b"ns")?;
        }
        FieldValue::Errno(e) => {
            let _ = buf.put_slice(b"errno:")?;
            let _ = buf.put_dec_u64(u64::from(e.as_raw()))?;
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
        FieldValue::Errno(e) => {
            out.try_push_str("errno:")?;
            out.put_dec_u64(u64::from(e.as_raw()))?;
        }
    }
    Ok(())
}

#[inline]
const fn hex_nibble(n: u8) -> u8 {
    if n < 10 { b'0' + n } else { b'a' + (n - 10) }
}

fn write_quoted_bytes(buf: &mut ByteBuf<'_>, bytes: &[u8]) -> Result<(), CapError> {
    buf.put_u8(b'"')?;
    for &b in bytes {
        match b {
            b'"' => {
                let _ = buf.put_slice(b"\\\"")?;
            }
            b'\\' => {
                let _ = buf.put_slice(b"\\\\")?;
            }
            b'\n' => {
                let _ = buf.put_slice(b"\\n")?;
            }
            b'\r' => {
                let _ = buf.put_slice(b"\\r")?;
            }
            b'\t' => {
                let _ = buf.put_slice(b"\\t")?;
            }
            _ => buf.put_u8(b)?,
        }
    }
    buf.put_u8(b'"')
}

fn write_quoted_str(out: &mut FixedStr<'_>, s: &str) -> Result<(), CapError> {
    out.try_push_str("\"")?;
    for ch in s.chars() {
        match ch {
            '"' => out.try_push_str("\\\"")?,
            '\\' => out.try_push_str("\\\\")?,
            '\n' => out.try_push_str("\\n")?,
            '\r' => out.try_push_str("\\r")?,
            '\t' => out.try_push_str("\\t")?,
            c => out.try_push_char(c)?,
        }
    }
    out.try_push_str("\"")
}
