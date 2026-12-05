//! RFC 8259 JSON codec implementing the unified **A + B + C** pattern:
//! - **Layer A**: zero-allocation streaming [`JsonReader`] and [`JsonWriter`]
//! - **Layer B**: caller-`Arena` DOM [`JsonValue`] (`parse_value_in`)
//! - **Layer C**: declarative [`json_struct!`] macro expanding directly into Layer A

use core::mem::MaybeUninit;

use rcore_alloc::{AllocError, Arena};
use rcore_bytes::{ByteBuf, InlineStr};
use rcore_collections::{CapError, InlineVec};
use rcore_sys::invariant;
use rcore_text::{
    SourceSpan, format_f64, memchr3, parse_f64, parse_i64_ascii, parse_u64_ascii, validate_utf8,
};

/// Default maximum nesting depth for objects and arrays.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// Hard ceiling on nesting depth (bounded stack state, zero heap).
pub const MAX_ALLOWED_DEPTH: usize = 256;

/// Category of RFC 8259 JSON parse, decode, or encode error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsonErrorKind {
    UnexpectedEof,
    UnexpectedByte,
    InvalidUtf8,
    InvalidNumber,
    InvalidEscape,
    InvalidSurrogate,
    ControlCharInString,
    MaxDepthExceeded,
    TrailingCharacters,
    TypeMismatch,
    MissingField,
    NonFiniteFloat,
    Capacity,
    Alloc,
}

/// JSON error annotated with exact [`SourceSpan`] for [`rcore_text::format_diagnostic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonError {
    pub kind: JsonErrorKind,
    pub span: SourceSpan,
}

impl JsonError {
    #[must_use]
    #[inline]
    pub const fn at(kind: JsonErrorKind, offset: usize) -> Self {
        Self {
            kind,
            span: SourceSpan::point(offset),
        }
    }

    #[must_use]
    #[inline]
    pub const fn span(kind: JsonErrorKind, offset: usize, len: usize) -> Self {
        Self {
            kind,
            span: SourceSpan::new(offset, len),
        }
    }
}

impl From<CapError> for JsonError {
    #[inline]
    fn from(_: CapError) -> Self {
        Self::at(JsonErrorKind::Capacity, 0)
    }
}

impl From<AllocError> for JsonError {
    #[inline]
    fn from(_: AllocError) -> Self {
        Self::at(JsonErrorKind::Alloc, 0)
    }
}

/// Discriminant of the next JSON value in a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsonKind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

/// Zero-copy JSON string token (raw interior slice between quotes, without surrounding `"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonRawStr<'a> {
    raw: &'a str,
    has_escapes: bool,
    offset: usize,
}

impl<'a> JsonRawStr<'a> {
    /// Raw interior slice as it appeared in the JSON input (valid UTF-8).
    #[must_use]
    #[inline]
    pub const fn raw(self) -> &'a str {
        self.raw
    }

    /// Returns `true` if the string contains any `\` escape sequences.
    #[must_use]
    #[inline]
    pub const fn has_escapes(self) -> bool {
        self.has_escapes
    }

    /// Zero-copy borrow if the string has no escape sequences.
    #[must_use]
    #[inline]
    pub const fn as_unescaped(self) -> Option<&'a str> {
        if self.has_escapes {
            None
        } else {
            Some(self.raw)
        }
    }

    /// Compares this JSON string against an unescaped literal without allocating.
    #[must_use]
    pub fn eq_str(self, target: &str) -> bool {
        if !self.has_escapes {
            return self.raw == target;
        }
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; 256];
        if target.len() <= raw.len() {
            let mut buf = ByteBuf::from_uninit_slice(&mut raw);
            if self.unescape_into(&mut buf).is_ok() {
                return buf.as_bytes() == target.as_bytes();
            }
        }
        false
    }

    /// Unescapes this JSON string into `out` (fast `put_slice` copy if no escapes).
    pub fn unescape_into(self, out: &mut ByteBuf<'_>) -> Result<usize, JsonError> {
        let saved = out.len();
        if !self.has_escapes {
            if out.put_slice(self.raw.as_bytes()).is_err() {
                out.truncate(saved);
                return Err(JsonError::at(JsonErrorKind::Capacity, self.offset));
            }
            return Ok(self.raw.len());
        }
        let res = unescape_json_bytes(self.raw.as_bytes(), self.offset, out);
        if res.is_err() {
            out.truncate(saved);
        }
        res
    }

    /// Returns a zero-copy `&'a str` when unescaped, or allocates the unescaped string in `arena`.
    pub fn into_str_in(self, arena: &mut Arena<'a>) -> Result<&'a str, JsonError> {
        if !self.has_escapes {
            return Ok(self.raw);
        }
        let mut buf = ByteBuf::new_in(arena, self.raw.len())?;
        let _ = self.unescape_into(&mut buf)?;
        let slice = buf.into_slice();
        validate_utf8(slice).map_err(|_| JsonError::at(JsonErrorKind::InvalidUtf8, self.offset))
    }
}

// =============================================================================
// Layer A: Zero-Allocation Streaming Pull-Parser (`JsonReader`)
// =============================================================================

/// Zero-allocation RFC 8259 streaming JSON pull-parser.
#[derive(Debug, Clone)]
pub struct JsonReader<'a> {
    input: &'a [u8],
    pos: usize,
    depth: usize,
    max_depth: usize,
}

impl<'a> JsonReader<'a> {
    /// Creates a new `JsonReader` with [`DEFAULT_MAX_DEPTH`] (`64`).
    #[must_use]
    #[inline]
    pub const fn new(input: &'a [u8]) -> Self {
        Self::with_max_depth(input, DEFAULT_MAX_DEPTH)
    }

    /// Creates a new `JsonReader` with an explicit nesting depth budget (clamped to `256`).
    #[must_use]
    #[inline]
    pub const fn with_max_depth(input: &'a [u8], max_depth: usize) -> Self {
        let cap = if max_depth > MAX_ALLOWED_DEPTH {
            MAX_ALLOWED_DEPTH
        } else {
            max_depth
        };
        Self {
            input,
            pos: 0,
            depth: 0,
            max_depth: cap,
        }
    }

    /// Current byte cursor offset within the input.
    #[must_use]
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Skips RFC 8259 whitespace (`SP`, `HTAB`, `LF`, `CR`).
    #[inline]
    pub fn skip_ws(&mut self) {
        while let Some(&b) = self.input.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    /// Peeks the kind of the next JSON value without consuming it.
    pub fn peek_kind(&mut self) -> Result<JsonKind, JsonError> {
        self.skip_ws();
        let Some(&b) = self.input.get(self.pos) else {
            return Err(JsonError::at(JsonErrorKind::UnexpectedEof, self.pos));
        };
        match b {
            b'n' => Ok(JsonKind::Null),
            b't' | b'f' => Ok(JsonKind::Bool),
            b'"' => Ok(JsonKind::String),
            b'[' => Ok(JsonKind::Array),
            b'{' => Ok(JsonKind::Object),
            b'-' | b'0'..=b'9' => Ok(JsonKind::Number),
            _ => Err(JsonError::at(JsonErrorKind::UnexpectedByte, self.pos)),
        }
    }

    /// Consumes a JSON `null` literal.
    pub fn read_null(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        let start = self.pos;
        if self.input.get(start..start + 4) == Some(b"null".as_slice()) {
            self.pos += 4;
            Ok(())
        } else {
            Err(JsonError::at(JsonErrorKind::TypeMismatch, start))
        }
    }

    /// Consumes a JSON boolean literal (`true` or `false`).
    pub fn read_bool(&mut self) -> Result<bool, JsonError> {
        self.skip_ws();
        let start = self.pos;
        if self.input.get(start..start + 4) == Some(b"true".as_slice()) {
            self.pos += 4;
            Ok(true)
        } else if self.input.get(start..start + 5) == Some(b"false".as_slice()) {
            self.pos += 5;
            Ok(false)
        } else {
            Err(JsonError::at(JsonErrorKind::TypeMismatch, start))
        }
    }

    /// Validates and consumes a strict RFC 8259 JSON number, returning its raw ASCII byte slice.
    fn read_number_raw_bytes(&mut self) -> Result<&'a [u8], JsonError> {
        self.skip_ws();
        let start = self.pos;
        let mut i = start;

        // Optional leading minus (RFC 8259 forbids leading `+`).
        if self.input.get(i).copied() == Some(b'-') {
            i += 1;
        }

        // Integer part: `0` or `[1-9][0-9]*`
        match self.input.get(i).copied() {
            Some(b'0') => {
                i += 1;
                if matches!(self.input.get(i).copied(), Some(b'0'..=b'9')) {
                    return Err(JsonError::at(JsonErrorKind::InvalidNumber, i));
                }
            }
            Some(b'1'..=b'9') => {
                i += 1;
                while matches!(self.input.get(i).copied(), Some(b'0'..=b'9')) {
                    i += 1;
                }
            }
            Some(_) => return Err(JsonError::at(JsonErrorKind::InvalidNumber, i)),
            None => return Err(JsonError::at(JsonErrorKind::UnexpectedEof, i)),
        }

        // Optional fraction: `.` followed by `>= 1` digit
        if self.input.get(i).copied() == Some(b'.') {
            i += 1;
            let frac_start = i;
            while matches!(self.input.get(i).copied(), Some(b'0'..=b'9')) {
                i += 1;
            }
            if i == frac_start {
                return Err(JsonError::at(JsonErrorKind::InvalidNumber, i));
            }
        }

        // Optional exponent: `e|E [+-]? [0-9]+`
        if matches!(self.input.get(i).copied(), Some(b'e' | b'E')) {
            i += 1;
            if matches!(self.input.get(i).copied(), Some(b'+' | b'-')) {
                i += 1;
            }
            let exp_start = i;
            while matches!(self.input.get(i).copied(), Some(b'0'..=b'9')) {
                i += 1;
            }
            if i == exp_start {
                return Err(JsonError::at(JsonErrorKind::InvalidNumber, i));
            }
        }

        let slice = self.input.get(start..i).unwrap_or(&[]);
        self.pos = i;
        Ok(slice)
    }

    /// Validates and consumes a strict RFC 8259 JSON number, returning its raw ASCII slice.
    pub fn read_number_raw(&mut self) -> Result<&'a str, JsonError> {
        let start = self.pos;
        let slice = self.read_number_raw_bytes()?;
        core::str::from_utf8(slice).map_err(|_| JsonError::at(JsonErrorKind::InvalidUtf8, start))
    }

    /// Parses a JSON integer into `i64`.
    #[inline]
    pub fn read_i64(&mut self) -> Result<i64, JsonError> {
        let start = self.pos;
        let raw = self.read_number_raw_bytes()?;
        parse_i64_ascii(raw)
            .map_err(|_| JsonError::span(JsonErrorKind::InvalidNumber, start, raw.len()))
    }

    /// Parses a JSON unsigned integer into `u64`.
    #[inline]
    pub fn read_u64(&mut self) -> Result<u64, JsonError> {
        self.skip_ws();
        let start = self.pos;
        let Some(&first) = self.input.get(start) else {
            return Err(JsonError::at(JsonErrorKind::UnexpectedEof, start));
        };
        if first == b'0' {
            let next = self.input.get(start + 1).copied();
            if !matches!(next, Some(b'0'..=b'9' | b'.' | b'e' | b'E')) {
                self.pos = start + 1;
                return Ok(0);
            }
            return Err(JsonError::at(JsonErrorKind::InvalidNumber, start));
        }
        if first.is_ascii_digit() {
            let mut acc = u64::from(first - b'0');
            let mut i = start + 1;
            while let Some(&b) = self.input.get(i) {
                let d = b.wrapping_sub(b'0');
                if d <= 9 {
                    let Some(next_acc) = acc
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(u64::from(d)))
                    else {
                        return Err(JsonError::at(JsonErrorKind::InvalidNumber, start));
                    };
                    acc = next_acc;
                    i += 1;
                } else if matches!(b, b'.' | b'e' | b'E') {
                    return Err(JsonError::at(JsonErrorKind::InvalidNumber, i));
                } else {
                    break;
                }
            }
            self.pos = i;
            return Ok(acc);
        }
        Err(JsonError::at(JsonErrorKind::InvalidNumber, start))
    }

    /// Parses a JSON number into an exact IEEE-754 `f64` (Eisel-Lemire + exact fallback).
    #[inline]
    pub fn read_f64(&mut self) -> Result<f64, JsonError> {
        let start = self.pos;
        let raw = self.read_number_raw_bytes()?;
        let val = parse_f64(raw)
            .map_err(|_| JsonError::span(JsonErrorKind::InvalidNumber, start, raw.len()))?;
        if !val.is_finite() {
            return Err(JsonError::span(
                JsonErrorKind::NonFiniteFloat,
                start,
                raw.len(),
            ));
        }
        Ok(val)
    }

    /// Consumes and validates a JSON string, returning a zero-copy [`JsonRawStr`].
    #[allow(clippy::indexing_slicing)]
    pub fn read_raw_str(&mut self) -> Result<JsonRawStr<'a>, JsonError> {
        self.skip_ws();
        let quote_pos = self.pos;
        if self.input.get(quote_pos).copied() != Some(b'"') {
            let kind = if quote_pos >= self.input.len() {
                JsonErrorKind::UnexpectedEof
            } else {
                JsonErrorKind::TypeMismatch
            };
            return Err(JsonError::at(kind, quote_pos));
        }

        let content_start = quote_pos + 1;
        let mut i = content_start;
        // Fast inline path for common unescaped ASCII strings (object keys & short values) —
        // avoids calling out-of-line SIMD `memchr3` on 2..32 byte strings.
        let fast_limit = self.input.len().min(content_start + 48);
        while i < fast_limit {
            let b = self.input[i];
            if b == b'"' {
                let raw_bytes = &self.input[content_start..i];
                // All bytes were strictly `< 0x80` (`>= 0x20`), so UTF-8 validation is trivial.
                let raw_str = core::str::from_utf8(raw_bytes)
                    .map_err(|_| JsonError::at(JsonErrorKind::InvalidUtf8, content_start))?;
                self.pos = i + 1;
                return Ok(JsonRawStr {
                    raw: raw_str,
                    has_escapes: false,
                    offset: content_start,
                });
            }
            if b < 0x20 {
                return Err(JsonError::at(JsonErrorKind::ControlCharInString, i));
            }
            if b == b'\\' || b >= 0x80 {
                break;
            }
            i += 1;
        }

        let mut has_escapes = false;
        loop {
            let Some(rem) = self.input.get(i..) else {
                return Err(JsonError::at(
                    JsonErrorKind::UnexpectedEof,
                    self.input.len(),
                ));
            };
            let next_special = memchr3(rem, b'"', b'\\', b'\n');
            let scan_end = match next_special {
                Some(rel) => i + rel,
                None => self.input.len(),
            };
            for (rel, &ch) in self.input[i..scan_end].iter().enumerate() {
                if ch < 0x20 {
                    return Err(JsonError::at(JsonErrorKind::ControlCharInString, i + rel));
                }
            }
            i = scan_end;

            let Some(&b) = self.input.get(i) else {
                return Err(JsonError::at(JsonErrorKind::UnexpectedEof, i));
            };
            if b == b'"' {
                let raw_bytes = self.input.get(content_start..i).unwrap_or(&[]);
                let raw_str = validate_utf8(raw_bytes).map_err(|e| {
                    JsonError::at(JsonErrorKind::InvalidUtf8, content_start + e.valid_up_to)
                })?;
                if has_escapes {
                    validate_json_escapes(raw_bytes, content_start)?;
                }
                self.pos = i + 1;
                return Ok(JsonRawStr {
                    raw: raw_str,
                    has_escapes,
                    offset: content_start,
                });
            }
            if b == b'\\' {
                has_escapes = true;
                let Some(&esc) = self.input.get(i + 1) else {
                    return Err(JsonError::at(JsonErrorKind::UnexpectedEof, i + 1));
                };
                if esc == b'u' {
                    if i + 6 > self.input.len() {
                        return Err(JsonError::at(JsonErrorKind::InvalidEscape, i));
                    }
                    i += 6;
                } else {
                    i += 2;
                }
            } else {
                return Err(JsonError::at(JsonErrorKind::ControlCharInString, i));
            }
        }
    }

    /// Consumes a JSON string and writes its unescaped UTF-8 text into `out`.
    pub fn read_str_into(&mut self, out: &mut ByteBuf<'_>) -> Result<usize, JsonError> {
        let raw = self.read_raw_str()?;
        raw.unescape_into(out)
    }

    /// Consumes `{` and increments nesting depth.
    pub fn begin_object(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        let pos = self.pos;
        if self.input.get(pos).copied() != Some(b'{') {
            return Err(JsonError::at(
                if pos >= self.input.len() {
                    JsonErrorKind::UnexpectedEof
                } else {
                    JsonErrorKind::TypeMismatch
                },
                pos,
            ));
        }
        if self.depth >= self.max_depth {
            return Err(JsonError::at(JsonErrorKind::MaxDepthExceeded, pos));
        }
        self.depth += 1;
        self.pos += 1;
        Ok(())
    }

    /// Advances to the next object key (`Some(key)`) or consumes `}` (`None`).
    ///
    /// Pass `first = true` on the first call after [`Self::begin_object`]; this method updates
    /// `*first = false` and enforces `,` separators and `:` after each key.
    pub fn next_object_key(
        &mut self,
        first: &mut bool,
    ) -> Result<Option<JsonRawStr<'a>>, JsonError> {
        invariant!(self.depth > 0);
        self.skip_ws();
        let pos = self.pos;
        let Some(&b) = self.input.get(pos) else {
            return Err(JsonError::at(JsonErrorKind::UnexpectedEof, pos));
        };
        if b == b'}' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(None);
        }
        if *first {
            *first = false;
        } else {
            if b != b',' {
                return Err(JsonError::at(JsonErrorKind::UnexpectedByte, pos));
            }
            self.pos += 1;
            self.skip_ws();
            // Reject trailing comma `{"a":1,}`
            if self.input.get(self.pos).copied() == Some(b'}') {
                return Err(JsonError::at(JsonErrorKind::UnexpectedByte, self.pos));
            }
        }
        let key = self.read_raw_str()?;
        self.skip_ws();
        if self.input.get(self.pos).copied() != Some(b':') {
            return Err(JsonError::at(
                if self.pos >= self.input.len() {
                    JsonErrorKind::UnexpectedEof
                } else {
                    JsonErrorKind::UnexpectedByte
                },
                self.pos,
            ));
        }
        self.pos += 1;
        Ok(Some(key))
    }

    /// Consumes `[` and increments nesting depth.
    pub fn begin_array(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        let pos = self.pos;
        if self.input.get(pos).copied() != Some(b'[') {
            return Err(JsonError::at(
                if pos >= self.input.len() {
                    JsonErrorKind::UnexpectedEof
                } else {
                    JsonErrorKind::TypeMismatch
                },
                pos,
            ));
        }
        if self.depth >= self.max_depth {
            return Err(JsonError::at(JsonErrorKind::MaxDepthExceeded, pos));
        }
        self.depth += 1;
        self.pos += 1;
        Ok(())
    }

    /// Advances to the next array element (`true`) or consumes `]` (`false`).
    pub fn next_array_item(&mut self, first: &mut bool) -> Result<bool, JsonError> {
        invariant!(self.depth > 0);
        self.skip_ws();
        let pos = self.pos;
        let Some(&b) = self.input.get(pos) else {
            return Err(JsonError::at(JsonErrorKind::UnexpectedEof, pos));
        };
        if b == b']' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(false);
        }
        if *first {
            *first = false;
        } else {
            if b != b',' {
                return Err(JsonError::at(JsonErrorKind::UnexpectedByte, pos));
            }
            self.pos += 1;
            self.skip_ws();
            // Reject trailing comma `[1,]`
            if self.input.get(self.pos).copied() == Some(b']') {
                return Err(JsonError::at(JsonErrorKind::UnexpectedByte, self.pos));
            }
        }
        Ok(true)
    }

    /// Strictly validates and skips one complete JSON value (including nested objects/arrays).
    pub fn skip_value(&mut self) -> Result<(), JsonError> {
        match self.peek_kind()? {
            JsonKind::Null => self.read_null(),
            JsonKind::Bool => {
                let _ = self.read_bool()?;
                Ok(())
            }
            JsonKind::Number => {
                let _ = self.read_number_raw()?;
                Ok(())
            }
            JsonKind::String => {
                let _ = self.read_raw_str()?;
                Ok(())
            }
            JsonKind::Array => {
                self.begin_array()?;
                let mut first = true;
                while self.next_array_item(&mut first)? {
                    self.skip_value()?;
                }
                Ok(())
            }
            JsonKind::Object => {
                self.begin_object()?;
                let mut first = true;
                while self.next_object_key(&mut first)?.is_some() {
                    self.skip_value()?;
                }
                Ok(())
            }
        }
    }

    /// Verifies that only trailing whitespace remains after the root JSON value.
    pub fn finish(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        if self.pos != self.input.len() {
            return Err(JsonError::at(JsonErrorKind::TrailingCharacters, self.pos));
        }
        invariant!(self.depth == 0);
        Ok(())
    }
}

#[inline]
const fn hex4(b0: u8, b1: u8, b2: u8, b3: u8) -> Option<u16> {
    let Some(d0) = hex_digit(b0) else {
        return None;
    };
    let Some(d1) = hex_digit(b1) else {
        return None;
    };
    let Some(d2) = hex_digit(b2) else {
        return None;
    };
    let Some(d3) = hex_digit(b3) else {
        return None;
    };
    Some(((d0 as u16) << 12) | ((d1 as u16) << 8) | ((d2 as u16) << 4) | (d3 as u16))
}

#[inline]
const fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_json_escapes(raw: &[u8], base_off: usize) -> Result<(), JsonError> {
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw.get(i).copied().unwrap_or(0);
        if b != b'\\' {
            i += 1;
            continue;
        }
        let Some(&esc) = raw.get(i + 1) else {
            return Err(JsonError::at(JsonErrorKind::InvalidEscape, base_off + i));
        };
        match esc {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                i += 2;
            }
            b'u' => {
                let code = parse_u_escape(raw, i, base_off)?;
                i += 6;
                if (0xD800..=0xDBFF).contains(&code) {
                    // Must be immediately followed by a low surrogate `\uDC00..\uDFFF`.
                    if raw.get(i..i + 2) != Some(b"\\u".as_slice()) {
                        return Err(JsonError::at(JsonErrorKind::InvalidSurrogate, base_off + i));
                    }
                    let lo = parse_u_escape(raw, i, base_off)?;
                    if !(0xDC00..=0xDFFF).contains(&lo) {
                        return Err(JsonError::at(JsonErrorKind::InvalidSurrogate, base_off + i));
                    }
                    i += 6;
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    return Err(JsonError::at(
                        JsonErrorKind::InvalidSurrogate,
                        base_off + i - 6,
                    ));
                }
            }
            _ => {
                return Err(JsonError::at(JsonErrorKind::InvalidEscape, base_off + i));
            }
        }
    }
    Ok(())
}

fn parse_u_escape(raw: &[u8], slash_idx: usize, base_off: usize) -> Result<u16, JsonError> {
    let b0 = raw
        .get(slash_idx + 2)
        .copied()
        .ok_or_else(|| JsonError::at(JsonErrorKind::InvalidEscape, base_off + slash_idx))?;
    let b1 = raw
        .get(slash_idx + 3)
        .copied()
        .ok_or_else(|| JsonError::at(JsonErrorKind::InvalidEscape, base_off + slash_idx))?;
    let b2 = raw
        .get(slash_idx + 4)
        .copied()
        .ok_or_else(|| JsonError::at(JsonErrorKind::InvalidEscape, base_off + slash_idx))?;
    let b3 = raw
        .get(slash_idx + 5)
        .copied()
        .ok_or_else(|| JsonError::at(JsonErrorKind::InvalidEscape, base_off + slash_idx))?;
    hex4(b0, b1, b2, b3)
        .ok_or_else(|| JsonError::at(JsonErrorKind::InvalidEscape, base_off + slash_idx))
}

fn unescape_json_bytes(
    raw: &[u8],
    base_off: usize,
    out: &mut ByteBuf<'_>,
) -> Result<usize, JsonError> {
    let start_len = out.len();
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw.get(i).copied().unwrap_or(0);
        if b != b'\\' {
            out.put_u8(b)
                .map_err(|_| JsonError::at(JsonErrorKind::Capacity, base_off + i))?;
            i += 1;
            continue;
        }
        let esc = raw
            .get(i + 1)
            .copied()
            .ok_or_else(|| JsonError::at(JsonErrorKind::InvalidEscape, base_off + i))?;
        match esc {
            b'"' => {
                out.put_u8(b'"')?;
                i += 2;
            }
            b'\\' => {
                out.put_u8(b'\\')?;
                i += 2;
            }
            b'/' => {
                out.put_u8(b'/')?;
                i += 2;
            }
            b'b' => {
                out.put_u8(0x08)?;
                i += 2;
            }
            b'f' => {
                out.put_u8(0x0C)?;
                i += 2;
            }
            b'n' => {
                out.put_u8(b'\n')?;
                i += 2;
            }
            b'r' => {
                out.put_u8(b'\r')?;
                i += 2;
            }
            b't' => {
                out.put_u8(b'\t')?;
                i += 2;
            }
            b'u' => {
                let code = parse_u_escape(raw, i, base_off)?;
                i += 6;
                let scalar = if (0xD800..=0xDBFF).contains(&code) {
                    if raw.get(i..i + 2) != Some(b"\\u".as_slice()) {
                        return Err(JsonError::at(JsonErrorKind::InvalidSurrogate, base_off + i));
                    }
                    let lo = parse_u_escape(raw, i, base_off)?;
                    if !(0xDC00..=0xDFFF).contains(&lo) {
                        return Err(JsonError::at(JsonErrorKind::InvalidSurrogate, base_off + i));
                    }
                    i += 6;
                    let cp =
                        0x10000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(lo) - 0xDC00);
                    char::from_u32(cp).ok_or_else(|| {
                        JsonError::at(JsonErrorKind::InvalidSurrogate, base_off + i)
                    })?
                } else {
                    char::from_u32(u32::from(code)).ok_or_else(|| {
                        JsonError::at(JsonErrorKind::InvalidSurrogate, base_off + i)
                    })?
                };
                let mut enc = [0u8; 4];
                let s = scalar.encode_utf8(&mut enc);
                let _ = out.put_slice(s.as_bytes())?;
            }
            _ => return Err(JsonError::at(JsonErrorKind::InvalidEscape, base_off + i)),
        }
    }
    Ok(out.len() - start_len)
}

// =============================================================================
// Layer A: Zero-Allocation Streaming Writer (`JsonWriter`)
// =============================================================================

/// Zero-allocation streaming RFC 8259 JSON writer into a caller [`ByteBuf`].
#[derive(Debug)]
pub struct JsonWriter<'a, 'b> {
    out: &'b mut ByteBuf<'a>,
    depth: usize,
    needs_comma: [bool; 64],
    expect_value_after_key: bool,
}

impl<'a, 'b> JsonWriter<'a, 'b> {
    /// Creates a compact JSON writer targeting `out`.
    #[must_use]
    #[inline]
    pub const fn new(out: &'b mut ByteBuf<'a>) -> Self {
        Self {
            out,
            depth: 0,
            needs_comma: [false; 64],
            expect_value_after_key: false,
        }
    }

    #[inline]
    fn before_value(&mut self) -> Result<(), JsonError> {
        if self.expect_value_after_key {
            self.expect_value_after_key = false;
            return Ok(());
        }
        if self.depth > 0
            && let Some(slot) = self.needs_comma.get_mut(self.depth - 1)
        {
            if *slot {
                self.out.put_u8(b',')?;
            } else {
                *slot = true;
            }
        }
        Ok(())
    }

    /// Writes `null`.
    #[inline]
    pub fn write_null(&mut self) -> Result<(), JsonError> {
        self.before_value()?;
        let _ = self.out.put_slice(b"null")?;
        Ok(())
    }

    /// Writes `true` or `false`.
    #[inline]
    pub fn write_bool(&mut self, v: bool) -> Result<(), JsonError> {
        self.before_value()?;
        let _ = self.out.put_slice(if v { b"true" } else { b"false" })?;
        Ok(())
    }

    /// Writes a signed integer `i64`.
    #[inline]
    pub fn write_i64(&mut self, v: i64) -> Result<(), JsonError> {
        self.before_value()?;
        let _ = self.out.put_dec_i64(v)?;
        Ok(())
    }

    /// Writes an unsigned integer `u64`.
    #[inline]
    pub fn write_u64(&mut self, v: u64) -> Result<(), JsonError> {
        self.before_value()?;
        let _ = self.out.put_dec_u64(v)?;
        Ok(())
    }

    /// Writes a finite `f64` using Ryu shortest round-trip formatting.
    /// Returns [`JsonErrorKind::NonFiniteFloat`] on `NaN` or `±Inf`.
    #[inline]
    pub fn write_f64(&mut self, v: f64) -> Result<(), JsonError> {
        if !v.is_finite() {
            return Err(JsonError::at(JsonErrorKind::NonFiniteFloat, 0));
        }
        self.before_value()?;
        format_f64(self.out, v)?;
        Ok(())
    }

    /// Writes a raw pre-validated JSON number slice (used by DOM serialization).
    #[inline]
    pub fn write_raw_number(&mut self, raw: &str) -> Result<(), JsonError> {
        self.before_value()?;
        let _ = self.out.put_slice(raw.as_bytes())?;
        Ok(())
    }

    /// Writes an escaped JSON string value.
    #[inline]
    pub fn write_str(&mut self, s: &str) -> Result<(), JsonError> {
        self.before_value()?;
        write_escaped_str(self.out, s)
    }

    /// Begins a JSON object `{`.
    #[inline]
    pub fn begin_object(&mut self) -> Result<(), JsonError> {
        self.before_value()?;
        if self.depth >= self.needs_comma.len() {
            return Err(JsonError::at(JsonErrorKind::MaxDepthExceeded, 0));
        }
        self.out.put_u8(b'{')?;
        if let Some(slot) = self.needs_comma.get_mut(self.depth) {
            *slot = false;
        }
        self.depth += 1;
        Ok(())
    }

    /// Writes an object member key followed by `:`.
    #[inline]
    pub fn key(&mut self, name: &str) -> Result<(), JsonError> {
        invariant!(self.depth > 0 && !self.expect_value_after_key);
        if let Some(slot) = self.needs_comma.get_mut(self.depth - 1) {
            if *slot {
                self.out.put_u8(b',')?;
            } else {
                *slot = true;
            }
        }
        write_escaped_str(self.out, name)?;
        self.out.put_u8(b':')?;
        self.expect_value_after_key = true;
        Ok(())
    }

    /// Ends the current JSON object `}`.
    #[inline]
    pub fn end_object(&mut self) -> Result<(), JsonError> {
        invariant!(self.depth > 0 && !self.expect_value_after_key);
        self.depth -= 1;
        self.out.put_u8(b'}')?;
        Ok(())
    }

    /// Begins a JSON array `[`.
    #[inline]
    pub fn begin_array(&mut self) -> Result<(), JsonError> {
        self.before_value()?;
        if self.depth >= self.needs_comma.len() {
            return Err(JsonError::at(JsonErrorKind::MaxDepthExceeded, 0));
        }
        self.out.put_u8(b'[')?;
        if let Some(slot) = self.needs_comma.get_mut(self.depth) {
            *slot = false;
        }
        self.depth += 1;
        Ok(())
    }

    /// Ends the current JSON array `]`.
    #[inline]
    pub fn end_array(&mut self) -> Result<(), JsonError> {
        invariant!(self.depth > 0 && !self.expect_value_after_key);
        self.depth -= 1;
        self.out.put_u8(b']')?;
        Ok(())
    }

    /// Convenience helper: writes an object field `"name": value`.
    #[inline]
    pub fn field<T: JsonEncode>(&mut self, name: &str, value: &T) -> Result<(), JsonError> {
        self.key(name)?;
        value.json_encode(self)
    }
}

fn write_escaped_str(out: &mut ByteBuf<'_>, s: &str) -> Result<(), JsonError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.put_u8(b'"')?;
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'"' || b == b'\\' || b < 0x20 {
            if i > start
                && let Some(run) = bytes.get(start..i)
            {
                let _ = out.put_slice(run)?;
            }
            match b {
                b'"' => {
                    let _ = out.put_slice(b"\\\"")?;
                }
                b'\\' => {
                    let _ = out.put_slice(b"\\\\")?;
                }
                0x08 => {
                    let _ = out.put_slice(b"\\b")?;
                }
                0x0C => {
                    let _ = out.put_slice(b"\\f")?;
                }
                b'\n' => {
                    let _ = out.put_slice(b"\\n")?;
                }
                b'\r' => {
                    let _ = out.put_slice(b"\\r")?;
                }
                b'\t' => {
                    let _ = out.put_slice(b"\\t")?;
                }
                ctrl => {
                    let hi = HEX.get((ctrl >> 4) as usize).copied().unwrap_or(b'0');
                    let lo = HEX.get((ctrl & 0x0F) as usize).copied().unwrap_or(b'0');
                    let _ = out.put_slice(&[b'\\', b'u', b'0', b'0', hi, lo])?;
                }
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len()
        && let Some(tail) = bytes.get(start..)
    {
        let _ = out.put_slice(tail)?;
    }
    out.put_u8(b'"')?;
    Ok(())
}

// =============================================================================
// Layer B: Caller-Arena DOM (`JsonValue<'a>`)
// =============================================================================

/// Thin `Arena`-backed JSON DOM node (`24` bytes on 64-bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonValue<'a> {
    Null,
    Bool(bool),
    Number(&'a str),
    Str(&'a str),
    Array(&'a [Self]),
    Object(&'a [(&'a str, Self)]),
}

const _: () = assert!(size_of::<JsonValue<'_>>() <= 24);

impl<'a> JsonValue<'a> {
    #[must_use]
    #[inline]
    pub const fn is_null(self) -> bool {
        matches!(self, Self::Null)
    }

    #[must_use]
    #[inline]
    pub const fn as_bool(self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_str(self) -> Option<&'a str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_number_str(self) -> Option<&'a str> {
        match self {
            Self::Number(n) => Some(n),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub fn as_i64(self) -> Option<i64> {
        let s = self.as_number_str()?;
        parse_i64_ascii(s.as_bytes()).ok()
    }

    #[must_use]
    #[inline]
    pub fn as_u64(self) -> Option<u64> {
        let s = self.as_number_str()?;
        parse_u64_ascii(s.as_bytes()).ok()
    }

    #[must_use]
    #[inline]
    pub fn as_f64(self) -> Option<f64> {
        let s = self.as_number_str()?;
        parse_f64(s.as_bytes()).ok()
    }

    #[must_use]
    #[inline]
    pub const fn as_array(self) -> Option<&'a [Self]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_object(self) -> Option<&'a [(&'a str, Self)]> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }

    /// Looks up object field `key` (returns the last matching entry per RFC 8259 convention).
    #[must_use]
    pub fn get(self, key: &str) -> Option<Self> {
        let entries = self.as_object()?;
        for &(k, v) in entries.iter().rev() {
            if k == key {
                return Some(v);
            }
        }
        None
    }

    /// Looks up array element at `idx`.
    #[must_use]
    #[inline]
    pub fn index(self, idx: usize) -> Option<Self> {
        self.as_array()?.get(idx).copied()
    }

    /// Serializes this DOM tree into `writer`.
    pub fn write_to(self, writer: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        match self {
            Self::Null => writer.write_null(),
            Self::Bool(b) => writer.write_bool(b),
            Self::Number(raw) => writer.write_raw_number(raw),
            Self::Str(s) => writer.write_str(s),
            Self::Array(items) => {
                writer.begin_array()?;
                for &item in items {
                    item.write_to(writer)?;
                }
                writer.end_array()
            }
            Self::Object(entries) => {
                writer.begin_object()?;
                for &(k, v) in entries {
                    writer.key(k)?;
                    v.write_to(writer)?;
                }
                writer.end_object()
            }
        }
    }
}

/// Parses a complete RFC 8259 JSON document into a dense [`JsonValue`] DOM inside `arena`.
///
/// Uses `scratch` for temporary container staging during recursive parsing; on return, `arena`
/// contains only the final compact DOM slices and unescaped strings.
pub fn parse_value_in<'a>(
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
    input: &'a [u8],
    max_depth: usize,
) -> Result<JsonValue<'a>, JsonError> {
    let mut reader = JsonReader::with_max_depth(input, max_depth);
    let val = parse_dom_node(&mut reader, arena, scratch)?;
    reader.finish()?;
    Ok(val)
}

#[inline]
fn alloc_slice_copy<'a, T: Copy>(
    arena: &mut Arena<'a>,
    src: &[T],
) -> Result<&'a mut [T], AllocError> {
    let Some(&first) = src.first() else {
        return Ok(&mut []);
    };
    let dst = arena.alloc_copied(src.len(), first)?;
    dst.copy_from_slice(src);
    Ok(dst)
}

fn parse_dom_node<'a>(
    reader: &mut JsonReader<'a>,
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
) -> Result<JsonValue<'a>, JsonError> {
    match reader.peek_kind()? {
        JsonKind::Null => {
            reader.read_null()?;
            Ok(JsonValue::Null)
        }
        JsonKind::Bool => Ok(JsonValue::Bool(reader.read_bool()?)),
        JsonKind::Number => Ok(JsonValue::Number(reader.read_number_raw()?)),
        JsonKind::String => {
            let raw = reader.read_raw_str()?;
            Ok(JsonValue::Str(raw.into_str_in(arena)?))
        }
        JsonKind::Array => parse_dom_array(reader, arena, scratch),
        JsonKind::Object => parse_dom_object(reader, arena, scratch),
    }
}

fn parse_dom_array<'a>(
    reader: &mut JsonReader<'a>,
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
) -> Result<JsonValue<'a>, JsonError> {
    reader.begin_array()?;
    let mut inline: InlineVec<JsonValue<'a>, 16> = InlineVec::new();
    let mut first = true;
    let mut spilled = false;
    let mut spill_list: Option<&mut [JsonValue<'a>]> = None;
    let mut spill_len = 0usize;

    let mut sc = scratch.checkpoint();
    while reader.next_array_item(&mut first)? {
        let elem = parse_dom_node(reader, arena, &mut sc)?;
        if !spilled {
            if inline.try_push(elem).is_ok() {
                continue;
            }
            spilled = true;
            let buf = sc.alloc_copied(64, JsonValue::Null)?;
            if let Some(dst) = buf.get_mut(..inline.len()) {
                dst.copy_from_slice(inline.as_slice());
            }
            spill_len = inline.len();
            if let Some(slot) = buf.get_mut(spill_len) {
                *slot = elem;
            }
            spill_len += 1;
            spill_list = Some(buf);
        } else if let Some(buf) = spill_list.take() {
            let buf = if spill_len == buf.len() {
                let grown = sc.alloc_copied(buf.len().saturating_mul(2), JsonValue::Null)?;
                if let Some(dst) = grown.get_mut(..spill_len) {
                    dst.copy_from_slice(buf);
                }
                grown
            } else {
                buf
            };
            if let Some(slot) = buf.get_mut(spill_len) {
                *slot = elem;
            }
            spill_len += 1;
            spill_list = Some(buf);
        }
    }

    let src_slice = if spilled {
        spill_list
            .as_deref()
            .and_then(|b| b.get(..spill_len))
            .unwrap_or(&[])
    } else {
        inline.as_slice()
    };
    let out_slice = alloc_slice_copy(arena, src_slice)?;
    Ok(JsonValue::Array(out_slice))
}

fn parse_dom_object<'a>(
    reader: &mut JsonReader<'a>,
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
) -> Result<JsonValue<'a>, JsonError> {
    reader.begin_object()?;
    let mut inline: InlineVec<(&'a str, JsonValue<'a>), 16> = InlineVec::new();
    let mut first = true;
    let mut spilled = false;
    let mut spill_list: Option<&mut [(&'a str, JsonValue<'a>)]> = None;
    let mut spill_len = 0usize;

    let mut sc = scratch.checkpoint();
    while let Some(raw_key) = reader.next_object_key(&mut first)? {
        let key = raw_key.into_str_in(arena)?;
        let val = parse_dom_node(reader, arena, &mut sc)?;
        let pair = (key, val);
        if !spilled {
            if inline.try_push(pair).is_ok() {
                continue;
            }
            spilled = true;
            let buf = sc.alloc_copied(64, ("", JsonValue::Null))?;
            if let Some(dst) = buf.get_mut(..inline.len()) {
                dst.copy_from_slice(inline.as_slice());
            }
            spill_len = inline.len();
            if let Some(slot) = buf.get_mut(spill_len) {
                *slot = pair;
            }
            spill_len += 1;
            spill_list = Some(buf);
        } else if let Some(buf) = spill_list.take() {
            let buf = if spill_len == buf.len() {
                let grown = sc.alloc_copied(buf.len().saturating_mul(2), ("", JsonValue::Null))?;
                if let Some(dst) = grown.get_mut(..spill_len) {
                    dst.copy_from_slice(buf);
                }
                grown
            } else {
                buf
            };
            if let Some(slot) = buf.get_mut(spill_len) {
                *slot = pair;
            }
            spill_len += 1;
            spill_list = Some(buf);
        }
    }

    let src_slice = if spilled {
        spill_list
            .as_deref()
            .and_then(|b| b.get(..spill_len))
            .unwrap_or(&[])
    } else {
        inline.as_slice()
    };
    let out_slice = alloc_slice_copy(arena, src_slice)?;
    Ok(JsonValue::Object(out_slice))
}

// =============================================================================
// Layer C: Zero-Proc-Macro Declarative Struct Codecs (`JsonEncode` / `JsonDecode` / `json_struct!`)
// =============================================================================

/// Streaming zero-allocation JSON serializer trait (Layer C).
pub trait JsonEncode {
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError>;
}

/// Streaming zero-allocation JSON deserializer trait (Layer C).
pub trait JsonDecode<'a>: Sized {
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError>;

    /// Default value used when a struct field is omitted (returns `None` for required fields).
    #[must_use]
    #[inline]
    fn json_missing_default() -> Option<Self> {
        None
    }
}

impl JsonEncode for bool {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_bool(*self)
    }
}

impl<'a> JsonDecode<'a> for bool {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        r.read_bool()
    }
}

impl JsonEncode for i64 {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_i64(*self)
    }
}

impl<'a> JsonDecode<'a> for i64 {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        r.read_i64()
    }
}

impl JsonEncode for u64 {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_u64(*self)
    }
}

impl<'a> JsonDecode<'a> for u64 {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        r.read_u64()
    }
}

impl JsonEncode for i32 {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_i64(i64::from(*self))
    }
}

impl<'a> JsonDecode<'a> for i32 {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        let pos = r.position();
        Self::try_from(r.read_i64()?).map_err(|_| JsonError::at(JsonErrorKind::InvalidNumber, pos))
    }
}

impl JsonEncode for u32 {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_u64(u64::from(*self))
    }
}

impl<'a> JsonDecode<'a> for u32 {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        let pos = r.position();
        Self::try_from(r.read_u64()?).map_err(|_| JsonError::at(JsonErrorKind::InvalidNumber, pos))
    }
}

impl JsonEncode for u16 {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_u64(u64::from(*self))
    }
}

impl<'a> JsonDecode<'a> for u16 {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        let pos = r.position();
        Self::try_from(r.read_u64()?).map_err(|_| JsonError::at(JsonErrorKind::InvalidNumber, pos))
    }
}

impl JsonEncode for u8 {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_u64(u64::from(*self))
    }
}

impl<'a> JsonDecode<'a> for u8 {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        let pos = r.position();
        Self::try_from(r.read_u64()?).map_err(|_| JsonError::at(JsonErrorKind::InvalidNumber, pos))
    }
}

impl JsonEncode for f64 {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_f64(*self)
    }
}

impl<'a> JsonDecode<'a> for f64 {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        r.read_f64()
    }
}

impl JsonEncode for str {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_str(self)
    }
}

impl JsonEncode for &str {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_str(self)
    }
}

impl<const N: usize> JsonEncode for InlineStr<N> {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.write_str(self.as_str())
    }
}

impl<'a, const N: usize> JsonDecode<'a> for InlineStr<N> {
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        let raw = r.read_raw_str()?;
        if let Some(s) = raw.as_unescaped() {
            return Self::try_from_str(s)
                .map_err(|_| JsonError::at(JsonErrorKind::Capacity, raw.offset));
        }
        let mut stack = [const { MaybeUninit::<u8>::uninit() }; N];
        let mut buf = ByteBuf::from_uninit_slice(&mut stack);
        let _ = raw.unescape_into(&mut buf)?;
        let s = validate_utf8(buf.as_bytes())
            .map_err(|_| JsonError::at(JsonErrorKind::InvalidUtf8, raw.offset))?;
        Self::try_from_str(s).map_err(|_| JsonError::at(JsonErrorKind::Capacity, raw.offset))
    }
}

impl<T: JsonEncode> JsonEncode for Option<T> {
    #[inline]
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        match self {
            Some(v) => v.json_encode(w),
            None => w.write_null(),
        }
    }
}

impl<'a, T: JsonDecode<'a>> JsonDecode<'a> for Option<T> {
    #[inline]
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        if r.peek_kind()? == JsonKind::Null {
            r.read_null()?;
            Ok(None)
        } else {
            Ok(Some(T::json_decode(r)?))
        }
    }

    #[inline]
    fn json_missing_default() -> Option<Self> {
        Some(None)
    }
}

impl<T: JsonEncode, const N: usize> JsonEncode for InlineVec<T, N> {
    fn json_encode(&self, w: &mut JsonWriter<'_, '_>) -> Result<(), JsonError> {
        w.begin_array()?;
        for item in self.as_slice() {
            item.json_encode(w)?;
        }
        w.end_array()
    }
}

impl<'a, T: JsonDecode<'a>, const N: usize> JsonDecode<'a> for InlineVec<T, N> {
    fn json_decode(r: &mut JsonReader<'a>) -> Result<Self, JsonError> {
        r.begin_array()?;
        let mut out = Self::new();
        let mut first = true;
        while r.next_array_item(&mut first)? {
            let pos = r.position();
            let elem = T::json_decode(r)?;
            if out.try_push(elem).is_err() {
                return Err(JsonError::at(JsonErrorKind::Capacity, pos));
            }
        }
        Ok(out)
    }
}

/// Encodes `value` directly into `out` via Layer C [`JsonEncode`].
#[inline]
pub fn to_byte_buf<T: JsonEncode>(value: &T, out: &mut ByteBuf<'_>) -> Result<(), JsonError> {
    let mut w = JsonWriter::new(out);
    value.json_encode(&mut w)
}

/// Decodes a complete JSON document from `input` into `T` via Layer C [`JsonDecode`].
#[inline]
pub fn from_bytes<'a, T: JsonDecode<'a>>(input: &'a [u8]) -> Result<T, JsonError> {
    let mut r = JsonReader::new(input);
    let val = T::json_decode(&mut r)?;
    r.finish()?;
    Ok(val)
}

/// Declarative Layer C `macro_rules!` generating zero-alloc [`JsonEncode`] and [`JsonDecode`]
/// implementations expanding directly into Layer A [`JsonWriter`] / [`JsonReader`] calls.
#[macro_export]
macro_rules! json_struct {
    (
        $name:ident {
            $( $field:ident : $ty:ty ),* $(,)?
        }
    ) => {
        impl $crate::json::JsonEncode for $name {
            fn json_encode(
                &self,
                w: &mut $crate::json::JsonWriter<'_, '_>,
            ) -> core::result::Result<(), $crate::json::JsonError> {
                w.begin_object()?;
                $(
                    w.field(stringify!($field), &self.$field)?;
                )*
                w.end_object()
            }
        }

        impl<'a> $crate::json::JsonDecode<'a> for $name {
            fn json_decode(
                r: &mut $crate::json::JsonReader<'a>,
            ) -> core::result::Result<Self, $crate::json::JsonError> {
                let obj_start = r.position();
                r.begin_object()?;
                $(
                    let mut $field: core::option::Option<$ty> = core::option::Option::None;
                )*
                let mut first = true;
                while let core::option::Option::Some(key) = r.next_object_key(&mut first)? {
                    match key.as_unescaped() {
                        $(
                            core::option::Option::Some(stringify!($field)) => {
                                $field = core::option::Option::Some(
                                    <$ty as $crate::json::JsonDecode<'a>>::json_decode(r)?
                                );
                            }
                        )*
                        _ => {
                            let mut matched = false;
                            $(
                                if !matched && key.eq_str(stringify!($field)) {
                                    $field = core::option::Option::Some(
                                        <$ty as $crate::json::JsonDecode<'a>>::json_decode(r)?
                                    );
                                    matched = true;
                                }
                            )*
                            if !matched {
                                r.skip_value()?;
                            }
                        }
                    }
                }
                core::result::Result::Ok(Self {
                    $(
                        $field: match $field {
                            core::option::Option::Some(v) => v,
                            core::option::Option::None => {
                                <$ty as $crate::json::JsonDecode<'a>>::json_missing_default()
                                    .ok_or_else(|| $crate::json::JsonError::at(
                                        $crate::json::JsonErrorKind::MissingField,
                                        obj_start,
                                    ))?
                            }
                        },
                    )*
                })
            }
        }
    };
}
