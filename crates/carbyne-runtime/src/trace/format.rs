//! `slog`-style structured JSON (NDJSON) and ANSI console log formatters over [`RecordView`].

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

use super::record::{
    DecodeError, FieldValue, Level, RecordView, TRACE_KEYS, decode_record, trace_ids,
};

/// Output encoding selected for [`super::Tracer::drain_with_format`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogFormat {
    /// Compact key=value logfmt line.
    Logfmt,

    /// `slog`-style RFC 8259 JSON line (NDJSON).
    Json,

    /// Human-readable `slog`-style console line (optionally ANSI-colored).
    Console { color: bool },
}

#[inline]
const fn hex_digit(n: u8) -> u8 {
    let v = n & 0x0f;
    if v < 10 { b'0' + v } else { b'a' + (v - 10) }
}

fn write_json_str(buf: &mut ByteBuf<'_>, s: &str) -> Result<(), CapError> {
    buf.put_u8(b'"')?;
    for &b in s.as_bytes() {
        match b {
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
            0x08 => {
                let _ = buf.put_array(*b"\\b")?;
            }
            0x0c => {
                let _ = buf.put_array(*b"\\f")?;
            }
            0x00..=0x1f => {
                let _ =
                    buf.put_array([b'\\', b'u', b'0', b'0', hex_digit(b >> 4), hex_digit(b)])?;
            }
            _ => buf.put_u8(b)?,
        }
    }

    buf.put_u8(b'"')
}

fn write_json_field_value(val: FieldValue<'_>, buf: &mut ByteBuf<'_>) -> Result<(), CapError> {
    match val {
        FieldValue::U64(v) => {
            let _ = buf.put_dec_u64(v)?;
            Ok(())
        }
        FieldValue::I64(v) => {
            let _ = buf.put_dec_i64(v)?;
            Ok(())
        }
        FieldValue::Bool(v) => {
            if v {
                let _ = buf.put_slice(b"true")?;
            } else {
                let _ = buf.put_slice(b"false")?;
            }

            Ok(())
        }
        FieldValue::Str(s) => write_json_str(buf, s),
        FieldValue::Bytes(bytes) => {
            let _ = buf.put_slice(b"\"0x")?;
            for &b in bytes {
                let _ = buf.put_array([hex_digit(b >> 4), hex_digit(b)])?;
            }

            buf.put_u8(b'"')
        }
        FieldValue::Hex(v) => {
            let _ = buf.put_slice(b"\"0x")?;
            let _ = buf.put_hex_u64(v)?;
            buf.put_u8(b'"')
        }
        FieldValue::Ipv4(ip) => {
            buf.put_u8(b'"')?;
            let _ = ip.write_to_buf(buf)?;
            buf.put_u8(b'"')
        }
        FieldValue::Ipv6(ip) => {
            buf.put_u8(b'"')?;
            let _ = ip.write_to_buf(buf)?;
            buf.put_u8(b'"')
        }
        FieldValue::SocketAddr(sa) => {
            buf.put_u8(b'"')?;
            let _ = sa.write_to_buf(buf)?;
            buf.put_u8(b'"')
        }
        FieldValue::Duration(d) => {
            let _ = buf.put_dec_u64(d.as_nanos())?;
            Ok(())
        }
        FieldValue::OsError(e) => {
            let _ = buf.put_dec_u64(u64::from(e.code()))?;
            Ok(())
        }
    }
}

/// Formats a decoded [`RecordView`] as a single `slog`-style RFC 8259 JSON line (NDJSON) into `buf`.
///
/// On `CapError`, `buf` is rolled back cleanly to its previous length.
pub fn format_record_json(rec: &RecordView<'_>, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
    let start = buf.len();
    let res = (|| -> Result<(), CapError> {
        let _ = buf.put_slice(b"{\"ts_ns\":")?;
        let _ = buf.put_dec_u64(rec.timestamp.as_nanos())?;
        let _ = buf.put_slice(b",\"level\":\"")?;
        let _ = buf.put_slice(rec.level.as_str().as_bytes())?;
        buf.put_u8(b'"')?;

        if !rec.trace.is_none() {
            for (key, id) in TRACE_KEYS.iter().zip(trace_ids(&rec.trace.traceparent())) {
                for part in [",\"", key, "\":\"", id, "\""] {
                    let _ = buf.put_slice(part.as_bytes())?;
                }
            }
        }

        if !rec.target.is_empty() {
            let _ = buf.put_slice(b",\"target\":")?;
            write_json_str(buf, rec.target)?;
        }

        let _ = buf.put_slice(b",\"msg\":")?;
        write_json_str(buf, rec.message)?;
        for item in rec.fields() {
            let Ok(field) = item else {
                return Err(CapError);
            };

            buf.put_u8(b',')?;
            write_json_str(buf, field.key)?;
            buf.put_u8(b':')?;
            write_json_field_value(field.value, buf)?;
        }

        let _ = buf.put_slice(b"}\n")?;
        Ok(())
    })();

    if res.is_err() {
        buf.truncate(start);
        return Err(CapError);
    }

    Ok(buf.len().wrapping_sub(start))
}

const fn level_ansi(level: Level) -> &'static [u8] {
    match level {
        Level::Error => b"\x1b[1;31mERROR\x1b[0m",
        Level::Warn => b"\x1b[1;33mWARN \x1b[0m",
        Level::Info => b"\x1b[32mINFO \x1b[0m",
        Level::Debug => b"\x1b[36mDEBUG\x1b[0m",
        Level::Trace => b"\x1b[2mTRACE\x1b[0m",
    }
}

const fn level_plain_padded(level: Level) -> &'static [u8] {
    match level {
        Level::Error => b"ERROR",
        Level::Warn => b"WARN ",
        Level::Info => b"INFO ",
        Level::Debug => b"DEBUG",
        Level::Trace => b"TRACE",
    }
}

fn write_console_value(val: FieldValue<'_>, buf: &mut ByteBuf<'_>) -> Result<(), CapError> {
    match val {
        FieldValue::U64(v) => {
            let _ = buf.put_dec_u64(v)?;
            Ok(())
        }
        FieldValue::I64(v) => {
            let _ = buf.put_dec_i64(v)?;
            Ok(())
        }
        FieldValue::Bool(v) => {
            let _ = buf.put_slice(if v { b"true" } else { b"false" })?;
            Ok(())
        }
        FieldValue::Str(s) => {
            let needs_quote = s.is_empty()
                || s.bytes()
                    .any(|b| b <= b' ' || b == b'"' || b == b'\\' || b == b'=');
            if needs_quote {
                write_json_str(buf, s)
            } else {
                let _ = buf.put_slice(s.as_bytes())?;
                Ok(())
            }
        }
        FieldValue::Bytes(bytes) => {
            let _ = buf.put_slice(b"0x")?;
            for &b in bytes {
                let _ = buf.put_array([hex_digit(b >> 4), hex_digit(b)])?;
            }

            Ok(())
        }
        FieldValue::Hex(v) => {
            let _ = buf.put_slice(b"0x")?;
            let _ = buf.put_hex_u64(v)?;
            Ok(())
        }
        FieldValue::Ipv4(ip) => {
            let _ = ip.write_to_buf(buf)?;
            Ok(())
        }
        FieldValue::Ipv6(ip) => {
            let _ = ip.write_to_buf(buf)?;
            Ok(())
        }
        FieldValue::SocketAddr(sa) => {
            let _ = sa.write_to_buf(buf)?;
            Ok(())
        }
        FieldValue::Duration(d) => {
            let _ = buf.put_dec_u64(d.as_nanos())?;
            let _ = buf.put_slice(b"ns")?;
            Ok(())
        }
        FieldValue::OsError(e) => {
            let _ = buf.put_dec_u64(u64::from(e.code()))?;
            Ok(())
        }
    }
}

/// Formats a decoded [`RecordView`] as a `slog`-style human-readable console line into `buf`.
///
/// When `color` is `true`, emits standard ANSI SGR escape sequences for severity and field keys.
/// On `CapError`, `buf` is rolled back cleanly to its previous length.
pub fn format_record_console(
    rec: &RecordView<'_>,
    buf: &mut ByteBuf<'_>,
    color: bool,
) -> Result<usize, CapError> {
    let start = buf.len();
    let res = (|| -> Result<(), CapError> {
        if color {
            let _ = buf.put_slice(b"\x1b[2m")?;
        }

        let _ = buf.put_dec_u64(rec.timestamp.as_nanos())?;
        let _ = buf.put_slice(b"ns")?;
        if color {
            let _ = buf.put_slice(b"\x1b[0m ")?;
            let _ = buf.put_slice(level_ansi(rec.level))?;
        } else {
            buf.put_u8(b' ')?;
            let _ = buf.put_slice(level_plain_padded(rec.level))?;
        }

        if !rec.trace.is_none() {
            let traceparent = rec.trace.traceparent();
            let [trace_id, span_id, _] = trace_ids(&traceparent);
            for part in [" #", trace_id, "-", span_id] {
                let _ = buf.put_slice(part.as_bytes())?;
            }
        }

        if !rec.target.is_empty() {
            buf.put_u8(b' ')?;
            if color {
                let _ = buf.put_slice(b"\x1b[2m")?;
            }

            let _ = buf.put_slice(rec.target.as_bytes())?;
            let _ = buf.put_slice(b":")?;
            if color {
                let _ = buf.put_slice(b"\x1b[0m")?;
            }
        }

        buf.put_u8(b' ')?;
        let _ = buf.put_slice(rec.message.as_bytes())?;

        for item in rec.fields() {
            let Ok(field) = item else {
                return Err(CapError);
            };

            buf.put_u8(b' ')?;
            if color {
                let _ = buf.put_slice(b"\x1b[36m")?;
                let _ = buf.put_slice(field.key.as_bytes())?;
                let _ = buf.put_slice(b"\x1b[0m=")?;
            } else {
                let _ = buf.put_slice(field.key.as_bytes())?;
                buf.put_u8(b'=')?;
            }

            write_console_value(field.value, buf)?;
        }

        buf.put_u8(b'\n')
    })();

    if res.is_err() {
        buf.truncate(start);
        return Err(CapError);
    }

    Ok(buf.len().wrapping_sub(start))
}

pub(super) fn decode_and_format_with(
    frame: &[u8],
    out: &mut ByteBuf<'_>,
    format: LogFormat,
) -> Result<Result<usize, CapError>, DecodeError> {
    let rec = decode_record(frame)?;
    let res = match format {
        LogFormat::Logfmt => super::record::format_record_text(&rec, out),
        LogFormat::Json => format_record_json(&rec, out),
        LogFormat::Console { color } => format_record_console(&rec, out, color),
    };

    Ok(res)
}
