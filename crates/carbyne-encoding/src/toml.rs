//! TOML v1.0.0 codec following the unified **A + B + C** pattern:
//! - **Layer A**: zero-allocation streaming [`TomlReader`] and [`TomlWriter`]
//! - **Layer B**: caller-`Arena` DOM [`TomlValue`] (`parse_document_in` / `write_document`)
//! - **Layer C**: declarative [`toml_struct!`] macro expanding directly into Layer A/B

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, FixedVec, InlineVec};
use carbyne_text::{SourceSpan, format_f64, parse_f64, validate_utf8};
use carbyne_time::civil::{Date, DateTime, TimeOfDay, UtcOffset};

/// Default maximum nesting depth for arrays and inline tables.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Hard ceiling on nesting depth.
pub const MAX_ALLOWED_DEPTH: usize = 128;

/// Validated TOML v1.0.0 datetime value dogfooding [`carbyne_time::civil`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TomlDatetime {
    OffsetDateTime(DateTime),
    LocalDateTime { date: Date, time: TimeOfDay },
    LocalDate(Date),
    LocalTime(TimeOfDay),
}

/// Category of TOML v1.0.0 parse, decode, or encode error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TomlErrorKind {
    UnexpectedEof,
    UnexpectedByte,
    InvalidUtf8,
    InvalidControlChar,
    InvalidEscape,
    InvalidKey,
    InvalidNumber,
    InvalidDatetime,
    InvalidString,
    InvalidInlineTable,
    DuplicateKey,
    TableRedefined,
    MaxDepthExceeded,
    TypeMismatch,
    MissingField,
    Capacity,
    Alloc,
}

/// TOML error annotated with [`SourceSpan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TomlError {
    pub kind: TomlErrorKind,
    pub span: SourceSpan,
}

impl core::fmt::Display for TomlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "TOML error ({:?}) at byte {}",
            self.kind,
            self.span.start()
        )
    }
}

impl core::error::Error for TomlError {}

impl TomlError {
    #[must_use]
    #[inline]
    pub const fn at(kind: TomlErrorKind, offset: usize) -> Self {
        Self {
            kind,
            span: SourceSpan::point(offset),
        }
    }
}

impl From<CapError> for TomlError {
    #[inline]
    fn from(_: CapError) -> Self {
        Self::at(TomlErrorKind::Capacity, 0)
    }
}

impl From<AllocError> for TomlError {
    #[inline]
    fn from(_: AllocError) -> Self {
        Self::at(TomlErrorKind::Alloc, 0)
    }
}

// =============================================================================
// Layer B Types (shared by DOM and streaming helpers)
// =============================================================================

/// Caller-`Arena` TOML v1.0.0 DOM value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TomlValue<'a> {
    String(&'a str),
    Integer(i64),
    Float(f64),
    Bool(bool),
    Datetime(TomlDatetime),
    Array(&'a [Self]),
    Table(&'a [(&'a str, Self)]),
}

impl<'a> TomlValue<'a> {
    #[must_use]
    #[inline]
    pub const fn as_str(&self) -> Option<&'a str> {
        match *self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Integer(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Integer(v) => u64::try_from(v).ok(),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Float(f) => Some(f),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_datetime(&self) -> Option<TomlDatetime> {
        match *self {
            Self::Datetime(dt) => Some(dt),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_array(&self) -> Option<&'a [Self]> {
        match *self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_table(&self) -> Option<&'a [(&'a str, Self)]> {
        match *self {
            Self::Table(entries) => Some(entries),
            _ => None,
        }
    }

    /// Looks up a direct child key in a `TomlValue::Table`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a Self> {
        let entries = self.as_table()?;
        for (k, v) in entries {
            if *k == key {
                return Some(v);
            }
        }

        None
    }

    /// Looks up a dot-separated key path (e.g. `"database.ports"`) through nested tables.
    #[must_use]
    pub fn get_path(&self, dotted: &str) -> Option<&Self> {
        let mut cur = self;
        for seg in dotted.split('.') {
            cur = cur.get(seg)?;
        }

        Some(cur)
    }
}

// =============================================================================
// Layer A: Streaming TomlReader & TomlWriter
// =============================================================================

/// Streaming event emitted by [`TomlReader::next_event`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TomlEvent<'a> {
    /// `[a.b]` standard table header with its parsed key path.
    TableHeader(&'a [&'a str]),

    /// `[[a.b]]` array-of-tables header with its parsed key path.
    ArrayTableHeader(&'a [&'a str]),

    /// `k1.k2 = value` key-value assignment within the current table.
    KeyValue {
        path: &'a [&'a str],
        value: TomlValue<'a>,
    },
}

/// Zero-allocation streaming TOML v1.0.0 pull-parser.
#[derive(Debug)]
pub struct TomlReader<'a> {
    input: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> TomlReader<'a> {
    /// Creates a new [`TomlReader`] after validating UTF-8 on `input`.
    pub fn new(input: &'a [u8]) -> Result<Self, TomlError> {
        Self::with_max_depth(input, DEFAULT_MAX_DEPTH)
    }

    /// Creates a new [`TomlReader`] with an explicit nesting depth budget.
    pub fn with_max_depth(input: &'a [u8], max_depth: usize) -> Result<Self, TomlError> {
        let _ = validate_utf8(input)
            .map_err(|e| TomlError::at(TomlErrorKind::InvalidUtf8, e.valid_up_to))?;
        Ok(Self {
            input,
            pos: 0,
            max_depth: max_depth.min(MAX_ALLOWED_DEPTH),
        })
    }

    #[must_use]
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    #[inline]
    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_comment(&mut self) -> Result<(), TomlError> {
        if self.peek() == Some(b'#') {
            self.pos += 1;
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    break;
                }

                if b == b'\r' && self.input.get(self.pos + 1) == Some(&b'\n') {
                    break;
                }

                if is_forbidden_control(b) {
                    return Err(TomlError::at(TomlErrorKind::InvalidControlChar, self.pos));
                }

                self.pos += 1;
            }
        }

        Ok(())
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), TomlError> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\n') => self.pos += 1,
                Some(b'\r') if self.input.get(self.pos + 1) == Some(&b'\n') => self.pos += 2,
                Some(b'#') => self.skip_comment()?,
                _ => return Ok(()),
            }
        }
    }

    fn expect_eol_or_eof(&mut self) -> Result<(), TomlError> {
        self.skip_inline_ws();
        self.skip_comment()?;
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.pos += 1;
                Ok(())
            }
            Some(b'\r') if self.input.get(self.pos + 1) == Some(&b'\n') => {
                self.pos += 2;
                Ok(())
            }
            Some(_) => Err(TomlError::at(TomlErrorKind::UnexpectedByte, self.pos)),
        }
    }

    /// Pulls the next top-level [`TomlEvent`] (`[table]`, `[[array_table]]`, or `key = value`),
    /// allocating strings/arrays/tables into `arena` and temporary work into `scratch`.
    pub fn next_event(
        &mut self,
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
    ) -> Result<Option<TomlEvent<'a>>, TomlError> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Ok(None);
        };

        if b == b'[' {
            let is_array = self.input.get(self.pos + 1) == Some(&b'[');
            self.pos += if is_array { 2 } else { 1 };
            let path = self.parse_key_path_in(arena)?;
            self.skip_inline_ws();

            if is_array {
                if self.input.get(self.pos..self.pos + 2) != Some(b"]]") {
                    return Err(TomlError::at(TomlErrorKind::UnexpectedByte, self.pos));
                }

                self.pos += 2;
            } else {
                if self.peek() != Some(b']') {
                    return Err(TomlError::at(TomlErrorKind::UnexpectedByte, self.pos));
                }

                self.pos += 1;
            }

            self.expect_eol_or_eof()?;
            return Ok(Some(if is_array {
                TomlEvent::ArrayTableHeader(path)
            } else {
                TomlEvent::TableHeader(path)
            }));
        }

        let path = self.parse_key_path_in(arena)?;
        self.skip_inline_ws();
        if self.peek() != Some(b'=') {
            return Err(TomlError::at(TomlErrorKind::UnexpectedByte, self.pos));
        }

        self.pos += 1;
        self.skip_inline_ws();
        let value = self.parse_value_in(arena, scratch, 0)?;
        self.expect_eol_or_eof()?;
        Ok(Some(TomlEvent::KeyValue { path, value }))
    }

    fn parse_key_path_in(&mut self, arena: &mut Arena<'a>) -> Result<&'a [&'a str], TomlError> {
        let mut segs = InlineVec::<&'a str, 32>::new();
        loop {
            self.skip_inline_ws();
            let seg = self.parse_single_key(arena)?;
            if segs.try_push(seg).is_err() {
                return Err(TomlError::at(TomlErrorKind::MaxDepthExceeded, self.pos));
            }

            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }

        let mut dst = FixedVec::<&'a str>::new_in(arena, segs.len())?;
        let _ = dst.try_extend_copied(segs.as_slice());
        Ok(dst.into_slice())
    }

    fn parse_single_key(&mut self, arena: &mut Arena<'a>) -> Result<&'a str, TomlError> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(arena, false),
            Some(b'\'') => self.parse_literal_string(false),
            Some(b) if is_bare_key_byte(b) => {
                let start = self.pos;
                while self.peek().is_some_and(is_bare_key_byte) {
                    self.pos += 1;
                }

                let slice = self.input.get(start..self.pos).unwrap_or(&[]);
                core::str::from_utf8(slice)
                    .map_err(|_| TomlError::at(TomlErrorKind::InvalidUtf8, start))
            }
            _ => Err(TomlError::at(TomlErrorKind::InvalidKey, self.pos)),
        }
    }

    fn parse_value_in(
        &mut self,
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        depth: usize,
    ) -> Result<TomlValue<'a>, TomlError> {
        if depth > self.max_depth {
            return Err(TomlError::at(TomlErrorKind::MaxDepthExceeded, self.pos));
        }

        let Some(b) = self.peek() else {
            return Err(TomlError::at(TomlErrorKind::UnexpectedEof, self.pos));
        };

        match b {
            b'"' => {
                let multi = self.input.get(self.pos..self.pos + 3) == Some(b"\"\"\"");
                let s = self.parse_basic_string(arena, multi)?;
                Ok(TomlValue::String(s))
            }
            b'\'' => {
                let multi = self.input.get(self.pos..self.pos + 3) == Some(b"'''");
                let s = self.parse_literal_string(multi)?;
                Ok(TomlValue::String(s))
            }
            b'[' => self.parse_array_in(arena, scratch, depth + 1),
            b'{' => self.parse_inline_table_in(arena, scratch, depth + 1),
            _ => self.parse_unquoted_scalar(),
        }
    }

    fn parse_array_in(
        &mut self,
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        depth: usize,
    ) -> Result<TomlValue<'a>, TomlError> {
        self.pos += 1; // '['
        let mut sc = scratch.checkpoint();
        // Count items on a probe pass or collect into scratch FixedVec (max 4096 per array or remaining).
        let cap = self.input.len().saturating_sub(self.pos).min(4096) + 1;
        let mut tmp = FixedVec::<TomlValue<'a>>::new_in(&mut sc, cap)?;

        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }

            let val = self.parse_value_in(arena, &mut sc, depth)?;
            if tmp.try_push(val).is_err() {
                return Err(TomlError::at(TomlErrorKind::Capacity, self.pos));
            }

            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(TomlError::at(TomlErrorKind::UnexpectedByte, self.pos)),
            }
        }

        let mut dst = FixedVec::<TomlValue<'a>>::new_in(arena, tmp.len())?;
        let _ = dst.try_extend_copied(tmp.as_slice());
        Ok(TomlValue::Array(dst.into_slice()))
    }

    fn parse_inline_table_in(
        &mut self,
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
        depth: usize,
    ) -> Result<TomlValue<'a>, TomlError> {
        let open_pos = self.pos;
        self.pos += 1; // '{'
        self.skip_inline_ws();

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(TomlValue::Table(&[]));
        }

        let mut sc = scratch.checkpoint();
        let max_nodes = (self.input.len().saturating_sub(open_pos) / 2).clamp(32, 256);
        let mut builder = DocBuilder::new(&mut sc, max_nodes)?;

        loop {
            self.skip_inline_ws();
            let path = self.parse_key_path_in(arena)?;
            self.skip_inline_ws();
            if self.peek() != Some(b'=') {
                return Err(TomlError::at(TomlErrorKind::InvalidInlineTable, self.pos));
            }

            self.pos += 1;
            self.skip_inline_ws();
            let val = {
                let mut val_sc = sc.checkpoint();
                self.parse_value_in(arena, &mut val_sc, depth)?
            };

            builder.insert_kv(0, path, val, open_pos)?;
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_inline_ws();
                    // TOML 1.0 forbids trailing comma inside inline tables.
                    if self.peek() == Some(b'}') {
                        return Err(TomlError::at(TomlErrorKind::InvalidInlineTable, self.pos));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(TomlError::at(TomlErrorKind::InvalidInlineTable, self.pos)),
            }
        }

        builder.freeze(arena, 0)
    }

    fn parse_literal_string(&mut self, multiline: bool) -> Result<&'a str, TomlError> {
        let open = self.pos;
        if !multiline {
            self.pos += 1;
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'\'' {
                    let s = core::str::from_utf8(self.input.get(start..self.pos).unwrap_or(&[]))
                        .map_err(|_| TomlError::at(TomlErrorKind::InvalidUtf8, start))?;
                    self.pos += 1;
                    return Ok(s);
                }

                if b == b'\n' || b == b'\r' || is_forbidden_control(b) {
                    return Err(TomlError::at(TomlErrorKind::InvalidControlChar, self.pos));
                }

                self.pos += 1;
            }

            return Err(TomlError::at(TomlErrorKind::UnexpectedEof, open));
        }

        self.pos += 3;
        // Trim one immediate newline after opening `'''`.
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        } else if self.input.get(self.pos..self.pos + 2) == Some(b"\r\n") {
            self.pos += 2;
        }

        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' && self.input.get(self.pos..self.pos + 3) == Some(b"'''") {
                // Up to 5 consecutive quotes: extra 1 or 2 belong to the string content.
                let mut q_count = 3usize;
                while q_count < 5 && self.input.get(self.pos + q_count) == Some(&b'\'') {
                    q_count += 1;
                }

                let extra = q_count - 3;
                let end = self.pos + extra;
                self.pos += q_count;
                return core::str::from_utf8(self.input.get(start..end).unwrap_or(&[]))
                    .map_err(|_| TomlError::at(TomlErrorKind::InvalidUtf8, start));
            }

            if b != b'\n' && b != b'\r' && is_forbidden_control(b) {
                return Err(TomlError::at(TomlErrorKind::InvalidControlChar, self.pos));
            }

            self.pos += 1;
        }

        Err(TomlError::at(TomlErrorKind::UnexpectedEof, open))
    }

    fn parse_basic_string(
        &mut self,
        arena: &mut Arena<'a>,
        multiline: bool,
    ) -> Result<&'a str, TomlError> {
        let open = self.pos;
        self.pos += if multiline { 3 } else { 1 };
        if multiline {
            if self.peek() == Some(b'\n') {
                self.pos += 1;
            } else if self.input.get(self.pos..self.pos + 2) == Some(b"\r\n") {
                self.pos += 2;
            }
        }

        // Fast pass: check if there are any escapes and measure exact unescaped length.
        let content_start = self.pos;
        let mut scan = self.pos;
        let mut has_escapes = false;
        let mut unescaped_len = 0usize;
        let content_end;
        let after_close;

        loop {
            let Some(&b) = self.input.get(scan) else {
                return Err(TomlError::at(TomlErrorKind::UnexpectedEof, open));
            };

            if b == b'"' {
                if !multiline {
                    content_end = scan;
                    after_close = scan + 1;
                    break;
                }

                if self.input.get(scan..scan + 3) == Some(b"\"\"\"") {
                    let mut q_count = 3usize;
                    while q_count < 5 && self.input.get(scan + q_count) == Some(&b'"') {
                        q_count += 1;
                    }

                    let extra = q_count - 3;
                    content_end = scan + extra;
                    unescaped_len += extra;
                    after_close = scan + q_count;
                    break;
                }

                unescaped_len += 1;
                scan += 1;
                continue;
            }

            if b == b'\\' {
                has_escapes = true;
                let (add_len, step) = scan_toml_escape(self.input, scan, multiline)?;
                unescaped_len += add_len;
                scan += step;
                continue;
            }

            if !multiline && (b == b'\n' || b == b'\r') {
                return Err(TomlError::at(TomlErrorKind::InvalidString, scan));
            }

            if b != b'\n' && b != b'\r' && is_forbidden_control(b) {
                return Err(TomlError::at(TomlErrorKind::InvalidControlChar, scan));
            }

            unescaped_len += 1;
            scan += 1;
        }

        self.pos = after_close;
        let raw_slice = self.input.get(content_start..content_end).unwrap_or(&[]);
        if !has_escapes {
            return core::str::from_utf8(raw_slice)
                .map_err(|_| TomlError::at(TomlErrorKind::InvalidUtf8, content_start));
        }

        let mut buf = ByteBuf::new_in(arena, unescaped_len)?;
        unescape_toml_string(raw_slice, multiline, content_start, &mut buf)?;
        validate_utf8(buf.into_slice())
            .map_err(|_| TomlError::at(TomlErrorKind::InvalidUtf8, content_start))
    }

    fn parse_unquoted_scalar(&mut self) -> Result<TomlValue<'a>, TomlError> {
        let start = self.pos;
        // Scan until value delimiter (`,`, `]`, `}`, `#`, `\n`, `\r`).
        // Note: RFC 3339 datetimes in TOML allow a single space between date and time!
        while let Some(b) = self.peek() {
            if matches!(b, b',' | b']' | b'}' | b'#' | b'\n' | b'\r' | b'\t') {
                break;
            }

            if b == b' ' {
                // Only continue across a single space if preceded by YYYY-MM-DD and followed by HH:MM.
                let so_far = self.pos - start;
                if so_far == 10
                    && matches!(
                        self.input.get(self.pos + 1..self.pos + 4),
                        Some([d0, d1, b':']) if d0.is_ascii_digit() && d1.is_ascii_digit()
                    )
                {
                    self.pos += 1;
                    continue;
                }

                break;
            }

            self.pos += 1;
        }

        let raw = self.input.get(start..self.pos).unwrap_or(&[]);
        if raw.is_empty() {
            return Err(TomlError::at(TomlErrorKind::UnexpectedByte, start));
        }

        if raw == b"true" {
            return Ok(TomlValue::Bool(true));
        }

        if raw == b"false" {
            return Ok(TomlValue::Bool(false));
        }

        if raw == b"inf" || raw == b"+inf" {
            return Ok(TomlValue::Float(f64::INFINITY));
        }

        if raw == b"-inf" {
            return Ok(TomlValue::Float(f64::NEG_INFINITY));
        }

        if raw == b"nan" || raw == b"+nan" || raw == b"-nan" {
            return Ok(TomlValue::Float(f64::NAN));
        }

        if looks_like_datetime(raw) {
            return parse_toml_datetime(raw, start).map(TomlValue::Datetime);
        }

        parse_toml_number(raw, start)
    }
}

#[inline]
const fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
const fn is_forbidden_control(b: u8) -> bool {
    (b <= 0x08) || (b >= 0x0B && b <= 0x1F && b != b'\r') || b == 0x7F
}

fn scan_toml_escape(
    input: &[u8],
    pos: usize,
    multiline: bool,
) -> Result<(usize, usize), TomlError> {
    let Some(&esc) = input.get(pos + 1) else {
        return Err(TomlError::at(TomlErrorKind::InvalidEscape, pos));
    };

    match esc {
        b'b' | b't' | b'n' | b'f' | b'r' | b'"' | b'\\' => Ok((1, 2)),
        b'u' => {
            let cp = parse_hex_n(input, pos + 2, 4, pos)?;
            let c = char::from_u32(cp)
                .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidEscape, pos))?;
            Ok((c.len_utf8(), 6))
        }
        b'U' => {
            let cp = parse_hex_n(input, pos + 2, 8, pos)?;
            let c = char::from_u32(cp)
                .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidEscape, pos))?;
            Ok((c.len_utf8(), 10))
        }
        b' ' | b'\t' | b'\n' | b'\r' if multiline => {
            // Line-ending backslash: must reach a newline with only spaces/tabs before it,
            // then trims all subsequent spaces/tabs/newlines.
            let mut i = pos + 1;
            let mut saw_nl = false;
            while let Some(&b) = input.get(i) {
                match b {
                    b' ' | b'\t' => i += 1,
                    b'\n' => {
                        saw_nl = true;
                        i += 1;
                    }
                    b'\r' if input.get(i + 1) == Some(&b'\n') => {
                        saw_nl = true;
                        i += 2;
                    }
                    _ => break,
                }
            }

            if !saw_nl {
                return Err(TomlError::at(TomlErrorKind::InvalidEscape, pos));
            }

            Ok((0, i - pos))
        }
        _ => Err(TomlError::at(TomlErrorKind::InvalidEscape, pos)),
    }
}

fn unescape_toml_string(
    raw: &[u8],
    multiline: bool,
    base_off: usize,
    out: &mut ByteBuf<'_>,
) -> Result<(), TomlError> {
    let mut i = 0usize;
    while let Some(&b) = raw.get(i) {
        if b != b'\\' {
            out.put_u8(b)?;
            i += 1;
            continue;
        }

        let Some(&esc) = raw.get(i + 1) else {
            return Err(TomlError::at(TomlErrorKind::InvalidEscape, base_off + i));
        };

        match esc {
            b'b' => {
                out.put_u8(0x08)?;
                i += 2;
            }
            b't' => {
                out.put_u8(b'\t')?;
                i += 2;
            }
            b'n' => {
                out.put_u8(b'\n')?;
                i += 2;
            }
            b'f' => {
                out.put_u8(0x0C)?;
                i += 2;
            }
            b'r' => {
                out.put_u8(b'\r')?;
                i += 2;
            }
            b'"' => {
                out.put_u8(b'"')?;
                i += 2;
            }
            b'\\' => {
                out.put_u8(b'\\')?;
                i += 2;
            }
            b'u' => {
                let cp = parse_hex_n(raw, i + 2, 4, base_off + i)?;
                let c = char::from_u32(cp)
                    .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidEscape, base_off + i))?;
                let mut tmp = [0u8; 4];
                let _ = out.put_slice(c.encode_utf8(&mut tmp).as_bytes())?;
                i += 6;
            }
            b'U' => {
                let cp = parse_hex_n(raw, i + 2, 8, base_off + i)?;
                let c = char::from_u32(cp)
                    .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidEscape, base_off + i))?;
                let mut tmp = [0u8; 4];
                let _ = out.put_slice(c.encode_utf8(&mut tmp).as_bytes())?;
                i += 10;
            }
            b' ' | b'\t' | b'\n' | b'\r' if multiline => {
                i += 1;
                while let Some(&c) = raw.get(i) {
                    match c {
                        b' ' | b'\t' | b'\n' => i += 1,
                        b'\r' if raw.get(i + 1) == Some(&b'\n') => i += 2,
                        _ => break,
                    }
                }
            }
            _ => return Err(TomlError::at(TomlErrorKind::InvalidEscape, base_off + i)),
        }
    }

    Ok(())
}

fn parse_hex_n(bytes: &[u8], start: usize, n: usize, err_pos: usize) -> Result<u32, TomlError> {
    let slice = bytes
        .get(start..start + n)
        .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidEscape, err_pos))?;
    let mut val = 0u32;
    for &b in slice {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a') + 10,
            b'A'..=b'F' => u32::from(b - b'A') + 10,
            _ => return Err(TomlError::at(TomlErrorKind::InvalidEscape, err_pos)),
        };

        val = (val << 4) | d;
    }

    Ok(val)
}

fn looks_like_datetime(raw: &[u8]) -> bool {
    (raw.len() >= 10
        && raw.get(4) == Some(&b'-')
        && raw.get(7) == Some(&b'-')
        && raw.first().is_some_and(u8::is_ascii_digit))
        || (raw.len() >= 8
            && raw.get(2) == Some(&b':')
            && raw.get(5) == Some(&b':')
            && raw.first().is_some_and(u8::is_ascii_digit))
}

fn parse_2d(b: &[u8], off: usize, err_pos: usize) -> Result<u8, TomlError> {
    let d0 = *b
        .get(off)
        .filter(|c| c.is_ascii_digit())
        .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidDatetime, err_pos))?;
    let d1 = *b
        .get(off + 1)
        .filter(|c| c.is_ascii_digit())
        .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidDatetime, err_pos))?;
    Ok((d0 - b'0') * 10 + (d1 - b'0'))
}

fn parse_4d(b: &[u8], off: usize, err_pos: usize) -> Result<i32, TomlError> {
    let hi = i32::from(parse_2d(b, off, err_pos)?);
    let lo = i32::from(parse_2d(b, off + 2, err_pos)?);
    Ok(hi * 100 + lo)
}

fn parse_time_part(raw: &[u8], err_pos: usize) -> Result<(TimeOfDay, usize), TomlError> {
    if raw.len() < 8 || raw.get(2) != Some(&b':') || raw.get(5) != Some(&b':') {
        return Err(TomlError::at(TomlErrorKind::InvalidDatetime, err_pos));
    }

    let hour = parse_2d(raw, 0, err_pos)?;
    let min = parse_2d(raw, 3, err_pos)?;
    let sec = parse_2d(raw, 6, err_pos)?;
    let mut pos = 8usize;
    let mut nanos = 0u32;

    if raw.get(pos) == Some(&b'.') {
        pos += 1;
        let mut scale = 100_000_000u32;
        let mut digits = 0usize;

        while let Some(&b) = raw.get(pos) {
            if !b.is_ascii_digit() {
                break;
            }

            if scale > 0 {
                nanos += u32::from(b - b'0') * scale;
                scale /= 10;
            }

            digits += 1;
            pos += 1;
        }

        if digits == 0 {
            return Err(TomlError::at(TomlErrorKind::InvalidDatetime, err_pos));
        }
    }

    let tod = TimeOfDay::new(hour, min, sec, nanos)
        .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidDatetime, err_pos))?;
    Ok((tod, pos))
}

fn parse_toml_datetime(raw: &[u8], err_pos: usize) -> Result<TomlDatetime, TomlError> {
    if raw.get(2) == Some(&b':') {
        let (time, consumed) = parse_time_part(raw, err_pos)?;
        if consumed != raw.len() {
            return Err(TomlError::at(TomlErrorKind::InvalidDatetime, err_pos));
        }

        return Ok(TomlDatetime::LocalTime(time));
    }

    if raw.len() < 10 || raw.get(4) != Some(&b'-') || raw.get(7) != Some(&b'-') {
        return Err(TomlError::at(TomlErrorKind::InvalidDatetime, err_pos));
    }

    let year = parse_4d(raw, 0, err_pos)?;
    let month = parse_2d(raw, 5, err_pos)?;
    let day = parse_2d(raw, 8, err_pos)?;
    let date = Date::new(year, month, day)
        .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidDatetime, err_pos))?;
    if raw.len() == 10 {
        return Ok(TomlDatetime::LocalDate(date));
    }

    if !matches!(raw.get(10), Some(b'T' | b't' | b' ')) {
        return Err(TomlError::at(TomlErrorKind::InvalidDatetime, err_pos));
    }

    let rest = raw.get(11..).unwrap_or(&[]);
    let (time, used) = parse_time_part(rest, err_pos)?;
    let tz = rest.get(used..).unwrap_or(&[]);
    if tz.is_empty() {
        return Ok(TomlDatetime::LocalDateTime { date, time });
    }

    let offset = if tz == b"Z" || tz == b"z" {
        UtcOffset::UTC
    } else if tz.len() == 6 && matches!(tz.first(), Some(b'+' | b'-')) && tz.get(3) == Some(&b':') {
        let neg = tz.first() == Some(&b'-');
        let oh = parse_2d(tz, 1, err_pos)?;
        let om = parse_2d(tz, 4, err_pos)?;
        UtcOffset::from_hm(neg, oh, om)
            .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidDatetime, err_pos))?
    } else {
        return Err(TomlError::at(TomlErrorKind::InvalidDatetime, err_pos));
    };

    Ok(TomlDatetime::OffsetDateTime(DateTime {
        date,
        time,
        offset,
    }))
}

fn parse_radix_int(digits: &[u8], radix: u64, err_pos: usize) -> Result<i64, TomlError> {
    if digits.is_empty() || digits.first() == Some(&b'_') || digits.last() == Some(&b'_') {
        return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
    }

    let mut acc = 0u64;
    let mut prev_under = false;
    for &b in digits {
        if b == b'_' {
            if prev_under {
                return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
            }

            prev_under = true;
            continue;
        }

        prev_under = false;
        let d = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a') + 10,
            b'A'..=b'F' => u64::from(b - b'A') + 10,
            _ => return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos)),
        };

        if d >= radix {
            return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
        }

        acc = acc
            .checked_mul(radix)
            .and_then(|v| v.checked_add(d))
            .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidNumber, err_pos))?;
    }

    i64::try_from(acc).map_err(|_| TomlError::at(TomlErrorKind::InvalidNumber, err_pos))
}

#[allow(clippy::too_many_lines)]
fn parse_toml_number<'a>(raw: &[u8], err_pos: usize) -> Result<TomlValue<'a>, TomlError> {
    if let Some(hex) = raw.strip_prefix(b"0x") {
        return parse_radix_int(hex, 16, err_pos).map(TomlValue::Integer);
    }

    if let Some(oct) = raw.strip_prefix(b"0o") {
        return parse_radix_int(oct, 8, err_pos).map(TomlValue::Integer);
    }

    if let Some(bin) = raw.strip_prefix(b"0b") {
        return parse_radix_int(bin, 2, err_pos).map(TomlValue::Integer);
    }

    let is_float = raw.iter().any(|&b| matches!(b, b'.' | b'e' | b'E'));
    let (neg, body) = match raw.first() {
        Some(b'+') => (false, raw.get(1..).unwrap_or(&[])),
        Some(b'-') => (true, raw.get(1..).unwrap_or(&[])),
        _ => (false, raw),
    };

    if body.is_empty() {
        return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
    }

    if !is_float {
        // Strict TOML 1.0 decimal int: no leading zeros (except `0`), underscores only between digits.
        if body.len() > 1 && body.first() == Some(&b'0') {
            return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
        }

        if body.first() == Some(&b'_') || body.last() == Some(&b'_') {
            return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
        }

        let mut mag = 0u64;
        let mut prev_under = false;
        for &b in body {
            if b == b'_' {
                if prev_under {
                    return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
                }

                prev_under = true;
                continue;
            }

            if !b.is_ascii_digit() {
                return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
            }

            prev_under = false;
            mag = mag
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(b - b'0')))
                .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidNumber, err_pos))?;
        }

        let val = if neg {
            if mag == (i64::MAX as u64) + 1 {
                i64::MIN
            } else {
                -i64::try_from(mag)
                    .map_err(|_| TomlError::at(TomlErrorKind::InvalidNumber, err_pos))?
            }
        } else {
            i64::try_from(mag).map_err(|_| TomlError::at(TomlErrorKind::InvalidNumber, err_pos))?
        };

        return Ok(TomlValue::Integer(val));
    }

    // Strict TOML 1.0 float validation + underscore stripping into stack buffer for Eisel-Lemire.
    let mut clean = InlineVec::<u8, 128>::new();
    if neg {
        let _ = clean.try_push(b'-');
    }

    let mut i = 0usize;
    // Integer part
    let int_start = i;
    while let Some(&b) = body.get(i) {
        if b.is_ascii_digit() {
            let _ = clean.try_push(b);
            i += 1;
        } else if b == b'_' {
            if i == int_start || !body.get(i + 1).is_some_and(u8::is_ascii_digit) {
                return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
            }

            i += 1;
        } else {
            break;
        }
    }

    if i == int_start || (i - int_start > 1 && body.first() == Some(&b'0')) {
        return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
    }

    // Optional fraction part
    if body.get(i) == Some(&b'.') {
        let _ = clean.try_push(b'.');
        i += 1;
        let frac_start = i;

        while let Some(&b) = body.get(i) {
            if b.is_ascii_digit() {
                let _ = clean.try_push(b);
                i += 1;
            } else if b == b'_' {
                if i == frac_start || !body.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
                }

                i += 1;
            } else {
                break;
            }
        }

        if i == frac_start {
            return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
        }
    }

    // Optional exponent part
    if matches!(body.get(i), Some(b'e' | b'E')) {
        let _ = clean.try_push(b'e');
        i += 1;
        if let Some(&sign) = body.get(i)
            && matches!(sign, b'+' | b'-')
        {
            let _ = clean.try_push(sign);
            i += 1;
        }

        let exp_start = i;
        while let Some(&b) = body.get(i) {
            if b.is_ascii_digit() {
                let _ = clean.try_push(b);
                i += 1;
            } else if b == b'_' {
                if i == exp_start || !body.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
                }

                i += 1;
            } else {
                break;
            }
        }

        if i == exp_start {
            return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
        }
    }

    if i != body.len() {
        return Err(TomlError::at(TomlErrorKind::InvalidNumber, err_pos));
    }

    let f = parse_f64(clean.as_slice())
        .map_err(|_| TomlError::at(TomlErrorKind::InvalidNumber, err_pos))?;
    Ok(TomlValue::Float(f))
}

// =============================================================================
// Layer B: Document Tree Builder (`parse_document_in`)
// =============================================================================

/// Temporary mutable node arena used in `scratch` while merging `[table]`, `[[array]]`,
/// and dotted keys with full TOML v1.0.0 redefinition & immutability enforcement.
#[derive(Clone, Copy)]
enum BuildNode<'a> {
    Leaf(TomlValue<'a>),

    Table {
        first_entry: u32,
        last_entry: u32,
        count: u32,
        explicit: bool,
        closed: bool,
    },

    ArrayOfTables {
        first_item: u32,
        last_item: u32,
        count: u32,
    },
}

const NODE_NONE: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct BuildEntry<'a> {
    key: &'a str,
    node_idx: u32,
    next: u32,
}

#[derive(Clone, Copy)]
struct ArrayLink {
    node_idx: u32,
    next: u32,
}

struct DocBuilder<'a, 's> {
    nodes: FixedVec<'s, BuildNode<'a>>,
    entries: FixedVec<'s, BuildEntry<'a>>,
    arr_links: FixedVec<'s, ArrayLink>,
}

impl<'a, 's> DocBuilder<'a, 's> {
    fn new(sc: &mut Arena<'s>, max_nodes: usize) -> Result<Self, AllocError> {
        let mut nodes = FixedVec::new_in(sc, max_nodes)?;
        let entries = FixedVec::new_in(sc, max_nodes)?;
        let arr_links = FixedVec::new_in(sc, max_nodes)?;

        let _ = nodes.try_push(BuildNode::Table {
            first_entry: NODE_NONE,
            last_entry: NODE_NONE,
            count: 0,
            explicit: false,
            closed: false,
        });

        Ok(Self {
            nodes,
            entries,
            arr_links,
        })
    }

    #[allow(clippy::cast_possible_truncation)]
    fn push_node(&mut self, node: BuildNode<'a>, err_pos: usize) -> Result<u32, TomlError> {
        let idx = self.nodes.len() as u32;
        if self.nodes.try_push(node).is_err() {
            return Err(TomlError::at(TomlErrorKind::Capacity, err_pos));
        }

        Ok(idx)
    }

    fn find_entry(&self, table_idx: u32, key: &str) -> Option<u32> {
        let BuildNode::Table { first_entry, .. } =
            *self.nodes.as_slice().get(table_idx as usize)?
        else {
            return None;
        };

        let mut cur = first_entry;
        while cur != NODE_NONE {
            let e = self.entries.as_slice().get(cur as usize)?;
            if e.key == key {
                return Some(e.node_idx);
            }

            cur = e.next;
        }

        None
    }

    #[allow(clippy::cast_possible_truncation)]
    fn add_entry(
        &mut self,
        table_idx: u32,
        key: &'a str,
        child_idx: u32,
        err_pos: usize,
    ) -> Result<(), TomlError> {
        let entry_idx = self.entries.len() as u32;
        if self
            .entries
            .try_push(BuildEntry {
                key,
                node_idx: child_idx,
                next: NODE_NONE,
            })
            .is_err()
        {
            return Err(TomlError::at(TomlErrorKind::Capacity, err_pos));
        }

        let Some(BuildNode::Table {
            first_entry,
            last_entry,
            count,
            ..
        }) = self.nodes.as_mut_slice().get_mut(table_idx as usize)
        else {
            return Err(TomlError::at(TomlErrorKind::TableRedefined, err_pos));
        };

        if *first_entry == NODE_NONE {
            *first_entry = entry_idx;
            *last_entry = entry_idx;
        } else {
            let prev_last = *last_entry;
            *last_entry = entry_idx;
            if let Some(pe) = self.entries.as_mut_slice().get_mut(prev_last as usize) {
                pe.next = entry_idx;
            }
        }

        *count += 1;
        Ok(())
    }

    /// Descends intermediate path segments, creating implicit tables where absent and descending
    /// into the last element of any existing `ArrayOfTables`.
    fn descend_parent(
        &mut self,
        start_table: u32,
        prefix: &[&'a str],
        err_pos: usize,
    ) -> Result<u32, TomlError> {
        let mut cur = start_table;
        for &seg in prefix {
            if let Some(existing) = self.find_entry(cur, seg) {
                match self.nodes.as_slice().get(existing as usize).copied() {
                    Some(BuildNode::Table { closed: false, .. }) => {
                        cur = existing;
                    }
                    Some(BuildNode::ArrayOfTables { last_item, .. }) if last_item != NODE_NONE => {
                        cur = self
                            .arr_links
                            .as_slice()
                            .get(last_item as usize)
                            .map_or(NODE_NONE, |l| l.node_idx);
                    }
                    _ => return Err(TomlError::at(TomlErrorKind::TableRedefined, err_pos)),
                }
            } else {
                let new_tbl = self.push_node(
                    BuildNode::Table {
                        first_entry: NODE_NONE,
                        last_entry: NODE_NONE,
                        count: 0,
                        explicit: false,
                        closed: false,
                    },
                    err_pos,
                )?;

                self.add_entry(cur, seg, new_tbl, err_pos)?;
                cur = new_tbl;
            }
        }

        Ok(cur)
    }

    fn define_table(&mut self, path: &[&'a str], err_pos: usize) -> Result<u32, TomlError> {
        let (&last, prefix) = path
            .split_last()
            .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidKey, err_pos))?;
        let parent = self.descend_parent(0, prefix, err_pos)?;
        if let Some(existing) = self.find_entry(parent, last) {
            match self.nodes.as_mut_slice().get_mut(existing as usize) {
                Some(BuildNode::Table {
                    explicit,
                    closed: false,
                    ..
                }) if !*explicit => {
                    *explicit = true;
                    Ok(existing)
                }
                _ => Err(TomlError::at(TomlErrorKind::TableRedefined, err_pos)),
            }
        } else {
            let tbl = self.push_node(
                BuildNode::Table {
                    first_entry: NODE_NONE,
                    last_entry: NODE_NONE,
                    count: 0,
                    explicit: true,
                    closed: false,
                },
                err_pos,
            )?;

            self.add_entry(parent, last, tbl, err_pos)?;
            Ok(tbl)
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn define_array_table(&mut self, path: &[&'a str], err_pos: usize) -> Result<u32, TomlError> {
        let (&last, prefix) = path
            .split_last()
            .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidKey, err_pos))?;
        let parent = self.descend_parent(0, prefix, err_pos)?;
        let item_tbl = self.push_node(
            BuildNode::Table {
                first_entry: NODE_NONE,
                last_entry: NODE_NONE,
                count: 0,
                explicit: true,
                closed: false,
            },
            err_pos,
        )?;

        let link_idx = self.arr_links.len() as u32;
        if self
            .arr_links
            .try_push(ArrayLink {
                node_idx: item_tbl,
                next: NODE_NONE,
            })
            .is_err()
        {
            return Err(TomlError::at(TomlErrorKind::Capacity, err_pos));
        }

        if let Some(existing) = self.find_entry(parent, last) {
            let Some(BuildNode::ArrayOfTables {
                last_item, count, ..
            }) = self.nodes.as_mut_slice().get_mut(existing as usize)
            else {
                return Err(TomlError::at(TomlErrorKind::TableRedefined, err_pos));
            };

            let prev = *last_item;
            *last_item = link_idx;
            *count += 1;
            if let Some(pl) = self.arr_links.as_mut_slice().get_mut(prev as usize) {
                pl.next = link_idx;
            }
        } else {
            let arr = self.push_node(
                BuildNode::ArrayOfTables {
                    first_item: link_idx,
                    last_item: link_idx,
                    count: 1,
                },
                err_pos,
            )?;

            self.add_entry(parent, last, arr, err_pos)?;
        }

        Ok(item_tbl)
    }

    fn insert_kv(
        &mut self,
        current_table: u32,
        path: &[&'a str],
        val: TomlValue<'a>,
        err_pos: usize,
    ) -> Result<(), TomlError> {
        let (&last, prefix) = path
            .split_last()
            .ok_or_else(|| TomlError::at(TomlErrorKind::InvalidKey, err_pos))?;
        let target_tbl = self.descend_parent(current_table, prefix, err_pos)?;
        if self.find_entry(target_tbl, last).is_some() {
            return Err(TomlError::at(TomlErrorKind::DuplicateKey, err_pos));
        }

        let leaf = self.push_node(BuildNode::Leaf(val), err_pos)?;
        self.add_entry(target_tbl, last, leaf, err_pos)
    }

    fn freeze(&self, arena: &mut Arena<'a>, node_idx: u32) -> Result<TomlValue<'a>, TomlError> {
        match self.nodes.as_slice().get(node_idx as usize).copied() {
            Some(BuildNode::Leaf(v)) => Ok(v),
            Some(BuildNode::Table {
                first_entry, count, ..
            }) => {
                let mut pairs =
                    FixedVec::<(&'a str, TomlValue<'a>)>::new_in(arena, count as usize)?;
                let mut cur = first_entry;
                while cur != NODE_NONE {
                    let Some(e) = self.entries.as_slice().get(cur as usize) else {
                        break;
                    };

                    let child_val = self.freeze(arena, e.node_idx)?;
                    let _ = pairs.try_push((e.key, child_val));
                    cur = e.next;
                }

                Ok(TomlValue::Table(pairs.into_slice()))
            }
            Some(BuildNode::ArrayOfTables {
                first_item, count, ..
            }) => {
                let mut items = FixedVec::<TomlValue<'a>>::new_in(arena, count as usize)?;
                let mut cur = first_item;
                while cur != NODE_NONE {
                    let Some(l) = self.arr_links.as_slice().get(cur as usize) else {
                        break;
                    };

                    let item_val = self.freeze(arena, l.node_idx)?;
                    let _ = items.try_push(item_val);
                    cur = l.next;
                }

                Ok(TomlValue::Array(items.into_slice()))
            }
            None => Err(TomlError::at(TomlErrorKind::Capacity, 0)),
        }
    }
}

/// Parses a complete TOML v1.0.0 document into an `Arena`-backed [`TomlValue::Table`].
pub fn parse_document_in<'a>(
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
    input: &'a [u8],
) -> Result<TomlValue<'a>, TomlError> {
    let mut reader = TomlReader::new(input)?;
    let mut sc = scratch.checkpoint();
    let max_nodes = (input.len() / 2).clamp(64, 4096);
    let mut builder = DocBuilder::new(&mut sc, max_nodes)?;
    let mut cur_table = 0u32;

    let mut parse_sc = sc.checkpoint();
    while let Some(ev) = reader.next_event(arena, &mut parse_sc)? {
        let pos = reader.position();
        match ev {
            TomlEvent::TableHeader(path) => {
                cur_table = builder.define_table(path, pos)?;
            }
            TomlEvent::ArrayTableHeader(path) => {
                cur_table = builder.define_array_table(path, pos)?;
            }
            TomlEvent::KeyValue { path, value } => {
                builder.insert_kv(cur_table, path, value, pos)?;
            }
        }
    }

    builder.freeze(arena, 0)
}

// =============================================================================
// Layer A: Streaming TomlWriter & Layer B `write_document`
// =============================================================================

/// Zero-allocation TOML v1.0.0 writer into [`ByteBuf`].
#[derive(Debug)]
pub struct TomlWriter<'a, 'b> {
    out: &'a mut ByteBuf<'b>,
}

impl<'a, 'b> TomlWriter<'a, 'b> {
    #[must_use]
    #[inline]
    pub const fn new(out: &'a mut ByteBuf<'b>) -> Self {
        Self { out }
    }

    pub fn write_key(&mut self, key: &str) -> Result<(), TomlError> {
        if !key.is_empty() && key.as_bytes().iter().all(|&b| is_bare_key_byte(b)) {
            let _ = self.out.put_slice(key.as_bytes())?;
            Ok(())
        } else {
            self.write_str_val(key)
        }
    }

    pub fn write_str_val(&mut self, s: &str) -> Result<(), TomlError> {
        self.out.put_u8(b'"')?;
        for &b in s.as_bytes() {
            match b {
                b'"' => {
                    let _ = self.out.put_slice(b"\\\"")?;
                }
                b'\\' => {
                    let _ = self.out.put_slice(b"\\\\")?;
                }
                0x08 => {
                    let _ = self.out.put_slice(b"\\b")?;
                }
                0x0C => {
                    let _ = self.out.put_slice(b"\\f")?;
                }
                b'\n' => {
                    let _ = self.out.put_slice(b"\\n")?;
                }
                b'\r' => {
                    let _ = self.out.put_slice(b"\\r")?;
                }
                b'\t' => {
                    let _ = self.out.put_slice(b"\\t")?;
                }
                c if c < 0x20 || c == 0x7F => {
                    let _ = self.out.put_slice(b"\\u00")?;
                    let hex = b"0123456789ABCDEF";
                    let hi = hex.get(usize::from(c >> 4)).copied().unwrap_or(b'0');
                    let lo = hex.get(usize::from(c & 0x0F)).copied().unwrap_or(b'0');
                    let _ = self.out.put_slice(&[hi, lo])?;
                }
                c => self.out.put_u8(c)?,
            }
        }

        self.out.put_u8(b'"')?;
        Ok(())
    }

    pub fn write_i64_val(&mut self, v: i64) -> Result<(), TomlError> {
        let _ = self.out.put_dec_i64(v)?;
        Ok(())
    }

    pub fn write_u64_val(&mut self, v: u64) -> Result<(), TomlError> {
        let _ = self.out.put_dec_u64(v)?;
        Ok(())
    }

    pub fn write_f64_val(&mut self, v: f64) -> Result<(), TomlError> {
        if v.is_nan() {
            let _ = self.out.put_slice(b"nan")?;
        } else if v == f64::INFINITY {
            let _ = self.out.put_slice(b"inf")?;
        } else if v == f64::NEG_INFINITY {
            let _ = self.out.put_slice(b"-inf")?;
        } else {
            let start = self.out.len();
            format_f64(v, self.out)?;
            let written = self.out.as_bytes().get(start..).unwrap_or(&[]);
            if !written.iter().any(|&b| matches!(b, b'.' | b'e' | b'E')) {
                let _ = self.out.put_slice(b".0")?;
            }
        }

        Ok(())
    }

    pub fn write_bool_val(&mut self, v: bool) -> Result<(), TomlError> {
        let _ = self.out.put_slice(if v { b"true" } else { b"false" })?;
        Ok(())
    }

    pub fn write_datetime_val(&mut self, dt: TomlDatetime) -> Result<(), TomlError> {
        match dt {
            TomlDatetime::LocalDate(d) => write_date(self.out, d),
            TomlDatetime::LocalTime(t) => write_time(self.out, t),
            TomlDatetime::LocalDateTime { date, time } => {
                write_date(self.out, date)?;
                self.out.put_u8(b'T')?;
                write_time(self.out, time)
            }
            TomlDatetime::OffsetDateTime(dt) => {
                write_date(self.out, dt.date)?;
                self.out.put_u8(b'T')?;
                write_time(self.out, dt.time)?;
                let secs = dt.offset.seconds();

                if secs == 0 {
                    self.out.put_u8(b'Z')?;
                } else {
                    self.out.put_u8(if secs < 0 { b'-' } else { b'+' })?;
                    let abs_min = secs.unsigned_abs() / 60;
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        write_2d(self.out, (abs_min / 60) as u8)?;
                        self.out.put_u8(b':')?;
                        write_2d(self.out, (abs_min % 60) as u8)?;
                    }
                }

                Ok(())
            }
        }
    }

    pub fn write_value(&mut self, val: &TomlValue<'_>) -> Result<(), TomlError> {
        match *val {
            TomlValue::String(s) => self.write_str_val(s),
            TomlValue::Integer(i) => self.write_i64_val(i),
            TomlValue::Float(f) => self.write_f64_val(f),
            TomlValue::Bool(b) => self.write_bool_val(b),
            TomlValue::Datetime(dt) => self.write_datetime_val(dt),
            TomlValue::Array(items) => {
                self.out.put_u8(b'[')?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        let _ = self.out.put_slice(b", ")?;
                    }

                    self.write_value(item)?;
                }

                self.out.put_u8(b']')?;
                Ok(())
            }
            TomlValue::Table(entries) => {
                self.out.put_u8(b'{')?;
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        let _ = self.out.put_slice(b", ")?;
                    }

                    self.write_key(k)?;
                    let _ = self.out.put_slice(b" = ")?;
                    self.write_value(v)?;
                }

                self.out.put_u8(b'}')?;
                Ok(())
            }
        }
    }

    pub fn write_kv(&mut self, key: &str, val: &TomlValue<'_>) -> Result<(), TomlError> {
        self.write_key(key)?;
        let _ = self.out.put_slice(b" = ")?;
        self.write_value(val)?;
        self.out.put_u8(b'\n')?;
        Ok(())
    }

    pub fn write_kv_str(&mut self, key: &str, val: &str) -> Result<(), TomlError> {
        self.write_key(key)?;
        let _ = self.out.put_slice(b" = ")?;
        self.write_str_val(val)?;
        self.out.put_u8(b'\n')?;
        Ok(())
    }

    pub fn write_kv_i64(&mut self, key: &str, val: i64) -> Result<(), TomlError> {
        self.write_key(key)?;
        let _ = self.out.put_slice(b" = ")?;
        self.write_i64_val(val)?;
        self.out.put_u8(b'\n')?;
        Ok(())
    }

    pub fn write_kv_u64(&mut self, key: &str, val: u64) -> Result<(), TomlError> {
        self.write_key(key)?;
        let _ = self.out.put_slice(b" = ")?;
        self.write_u64_val(val)?;
        self.out.put_u8(b'\n')?;
        Ok(())
    }

    pub fn write_kv_f64(&mut self, key: &str, val: f64) -> Result<(), TomlError> {
        self.write_key(key)?;
        let _ = self.out.put_slice(b" = ")?;
        self.write_f64_val(val)?;
        self.out.put_u8(b'\n')?;
        Ok(())
    }

    pub fn write_kv_bool(&mut self, key: &str, val: bool) -> Result<(), TomlError> {
        self.write_key(key)?;
        let _ = self.out.put_slice(b" = ")?;
        self.write_bool_val(val)?;
        self.out.put_u8(b'\n')?;
        Ok(())
    }

    pub fn write_table_header(&mut self, path: &[&str]) -> Result<(), TomlError> {
        self.out.put_u8(b'[')?;
        for (i, seg) in path.iter().enumerate() {
            if i > 0 {
                self.out.put_u8(b'.')?;
            }

            self.write_key(seg)?;
        }

        let _ = self.out.put_slice(b"]\n")?;
        Ok(())
    }
}

fn write_2d(out: &mut ByteBuf<'_>, v: u8) -> Result<(), TomlError> {
    let _ = out.put_slice(&[b'0' + (v / 10), b'0' + (v % 10)])?;
    Ok(())
}

#[allow(clippy::cast_possible_truncation)]
fn write_date(out: &mut ByteBuf<'_>, d: Date) -> Result<(), TomlError> {
    let y = d.year().unsigned_abs();
    write_2d(out, ((y / 100) % 100) as u8)?;
    write_2d(out, (y % 100) as u8)?;
    out.put_u8(b'-')?;
    write_2d(out, d.month())?;
    out.put_u8(b'-')?;
    write_2d(out, d.day())
}

fn write_time(out: &mut ByteBuf<'_>, t: TimeOfDay) -> Result<(), TomlError> {
    write_2d(out, t.hour())?;
    out.put_u8(b':')?;
    write_2d(out, t.minute())?;
    out.put_u8(b':')?;
    write_2d(out, t.second())?;
    let ns = t.nanosecond();

    if ns > 0 {
        out.put_u8(b'.')?;
        let mut digits = [b'0'; 9];
        let mut rem = ns;

        for slot in digits.iter_mut().rev() {
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = b'0' + (rem % 10) as u8;
            }

            rem /= 10;
        }

        let mut end = 9usize;
        while end > 1 && digits.get(end - 1) == Some(&b'0') {
            end -= 1;
        }

        if let Some(slice) = digits.get(..end) {
            let _ = out.put_slice(slice)?;
        }
    }

    Ok(())
}

/// Writes a Layer B [`TomlValue::Table`] document cleanly into `out`.
pub fn write_document(doc: &TomlValue<'_>, out: &mut ByteBuf<'_>) -> Result<(), TomlError> {
    let entries = doc
        .as_table()
        .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))?;
    let mut w = TomlWriter::new(out);
    for (k, v) in entries {
        w.write_kv(k, v)?;
    }

    Ok(())
}

// =============================================================================
// Layer C: Declarative Typed TOML Traits & `toml_struct!` Macro
// =============================================================================

pub trait TomlEncodeValue {
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError>;

    #[inline]
    fn toml_is_omitted(&self) -> bool {
        false
    }
}

pub trait TomlDecodeValue<'a>: Sized {
    fn toml_decode_val(val: &TomlValue<'a>) -> Result<Self, TomlError>;

    #[must_use]
    #[inline]
    fn toml_missing_default() -> Option<Self> {
        None
    }
}

pub trait TomlEncodeDoc {
    fn toml_encode_doc(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError>;
}

pub trait TomlDecodeDoc<'a>: Sized {
    fn toml_decode_table(table: &TomlValue<'a>) -> Result<Self, TomlError>;
}

impl TomlEncodeValue for bool {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.write_bool_val(*self)
    }
}

impl TomlDecodeValue<'_> for bool {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'_>) -> Result<Self, TomlError> {
        val.as_bool()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))
    }
}

impl TomlEncodeValue for i64 {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.write_i64_val(*self)
    }
}

impl TomlDecodeValue<'_> for i64 {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'_>) -> Result<Self, TomlError> {
        val.as_i64()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))
    }
}

impl TomlEncodeValue for u64 {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.write_u64_val(*self)
    }
}

impl TomlDecodeValue<'_> for u64 {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'_>) -> Result<Self, TomlError> {
        val.as_u64()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))
    }
}

impl TomlEncodeValue for u32 {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.write_u64_val(u64::from(*self))
    }
}

impl TomlDecodeValue<'_> for u32 {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'_>) -> Result<Self, TomlError> {
        let v = val
            .as_u64()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))?;
        Self::try_from(v).map_err(|_| TomlError::at(TomlErrorKind::TypeMismatch, 0))
    }
}

impl TomlEncodeValue for f64 {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.write_f64_val(*self)
    }
}

impl TomlDecodeValue<'_> for f64 {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'_>) -> Result<Self, TomlError> {
        val.as_f64()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))
    }
}

impl TomlEncodeValue for &str {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.write_str_val(self)
    }
}

impl<'a> TomlDecodeValue<'a> for &'a str {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'a>) -> Result<Self, TomlError> {
        val.as_str()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))
    }
}

impl<const N: usize> TomlEncodeValue for InlineStr<N> {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.write_str_val(self.as_str())
    }
}

impl<const N: usize> TomlDecodeValue<'_> for InlineStr<N> {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'_>) -> Result<Self, TomlError> {
        let s = val
            .as_str()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))?;
        Self::try_from_str(s).map_err(|_| TomlError::at(TomlErrorKind::Capacity, 0))
    }
}

impl TomlEncodeValue for TomlDatetime {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.write_datetime_val(*self)
    }
}

impl TomlDecodeValue<'_> for TomlDatetime {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'_>) -> Result<Self, TomlError> {
        val.as_datetime()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))
    }
}

impl<T: TomlEncodeValue, const N: usize> TomlEncodeValue for InlineVec<T, N> {
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        w.out.put_u8(b'[')?;
        for (i, item) in self.as_slice().iter().enumerate() {
            if i > 0 {
                let _ = w.out.put_slice(b", ")?;
            }

            item.toml_encode_val(w)?;
        }

        w.out.put_u8(b']')?;
        Ok(())
    }
}

impl<'a, T: TomlDecodeValue<'a>, const N: usize> TomlDecodeValue<'a> for InlineVec<T, N> {
    fn toml_decode_val(val: &TomlValue<'a>) -> Result<Self, TomlError> {
        let items = val
            .as_array()
            .ok_or_else(|| TomlError::at(TomlErrorKind::TypeMismatch, 0))?;
        let mut out = Self::new();
        for item in items {
            let v = T::toml_decode_val(item)?;
            if out.try_push(v).is_err() {
                return Err(TomlError::at(TomlErrorKind::Capacity, 0));
            }
        }

        Ok(out)
    }
}

impl<T: TomlEncodeValue> TomlEncodeValue for Option<T> {
    #[inline]
    fn toml_encode_val(&self, w: &mut TomlWriter<'_, '_>) -> Result<(), TomlError> {
        self.as_ref().map_or(Ok(()), |v| v.toml_encode_val(w))
    }

    #[inline]
    fn toml_is_omitted(&self) -> bool {
        self.is_none()
    }
}

impl<'a, T: TomlDecodeValue<'a>> TomlDecodeValue<'a> for Option<T> {
    #[inline]
    fn toml_decode_val(val: &TomlValue<'a>) -> Result<Self, TomlError> {
        Ok(Some(T::toml_decode_val(val)?))
    }

    #[inline]
    fn toml_missing_default() -> Option<Self> {
        Some(None)
    }
}

/// Encodes a Layer C [`TomlEncodeDoc`] struct into `out`.
#[inline]
pub fn to_byte_buf<T: TomlEncodeDoc>(value: &T, out: &mut ByteBuf<'_>) -> Result<(), TomlError> {
    let mut w = TomlWriter::new(out);
    value.toml_encode_doc(&mut w)
}

/// Decodes a Layer C [`TomlDecodeDoc`] struct from `input` using caller `arena` and `scratch`.
pub fn from_bytes_in<'a, T: TomlDecodeDoc<'a>>(
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
    input: &'a [u8],
) -> Result<T, TomlError> {
    let doc = parse_document_in(arena, scratch, input)?;
    T::toml_decode_table(&doc)
}

/// Declarative Layer C `macro_rules!` generating [`TomlEncodeDoc`], [`TomlDecodeDoc`],
/// [`TomlEncodeValue`], and [`TomlDecodeValue`] for a struct (supports nested tables and renames).
#[macro_export]
macro_rules! toml_struct {
    (@key $field:ident) => {
        stringify!($field)
    };
    (@key $field:ident => $wire_name:literal) => {
        $wire_name
    };
    (
        $name:ident {
            $( $field:ident : $ty:ty $( => $wire_name:literal )? ),* $(,)?
        }
    ) => {
        impl $crate::toml::TomlEncodeDoc for $name {
            fn toml_encode_doc(
                &self,
                w: &mut $crate::toml::TomlWriter<'_, '_>,
            ) -> core::result::Result<(), $crate::toml::TomlError> {
                $(
                    if !<$ty as $crate::toml::TomlEncodeValue>::toml_is_omitted(&self.$field) {
                        w.write_key($crate::toml_struct!(@key $field $( => $wire_name )?))?;
                        w.write_str_val_raw_sep()?;
                        <$ty as $crate::toml::TomlEncodeValue>::toml_encode_val(&self.$field, w)?;
                        w.write_newline()?;
                    }
                )*
                core::result::Result::Ok(())
            }
        }

        impl $crate::toml::TomlEncodeValue for $name {
            fn toml_encode_val(
                &self,
                w: &mut $crate::toml::TomlWriter<'_, '_>,
            ) -> core::result::Result<(), $crate::toml::TomlError> {
                w.write_inline_open()?;
                let mut first = true;
                $(
                    if !<$ty as $crate::toml::TomlEncodeValue>::toml_is_omitted(&self.$field) {
                        if !first {
                            w.write_inline_comma()?;
                        }
                        first = false;
                        w.write_key($crate::toml_struct!(@key $field $( => $wire_name )?))?;
                        w.write_str_val_raw_sep()?;
                        <$ty as $crate::toml::TomlEncodeValue>::toml_encode_val(&self.$field, w)?;
                    }
                )*
                let _ = first;
                w.write_inline_close()
            }
        }

        impl<'a> $crate::toml::TomlDecodeDoc<'a> for $name {
            fn toml_decode_table(
                table: &$crate::toml::TomlValue<'a>,
            ) -> core::result::Result<Self, $crate::toml::TomlError> {
                if table.as_table().is_none() {
                    return core::result::Result::Err($crate::toml::TomlError::at(
                        $crate::toml::TomlErrorKind::TypeMismatch,
                        0,
                    ));
                }
                core::result::Result::Ok(Self {
                    $(
                        $field: match table.get($crate::toml_struct!(@key $field $( => $wire_name )?)) {
                            core::option::Option::Some(v) => {
                                <$ty as $crate::toml::TomlDecodeValue<'a>>::toml_decode_val(v)?
                            }
                            core::option::Option::None => {
                                <$ty as $crate::toml::TomlDecodeValue<'a>>::toml_missing_default()
                                    .ok_or_else(|| $crate::toml::TomlError::at(
                                        $crate::toml::TomlErrorKind::MissingField,
                                        0,
                                    ))?
                            }
                        },
                    )*
                })
            }
        }

        impl<'a> $crate::toml::TomlDecodeValue<'a> for $name {
            #[inline]
            fn toml_decode_val(
                val: &$crate::toml::TomlValue<'a>,
            ) -> core::result::Result<Self, $crate::toml::TomlError> {
                <Self as $crate::toml::TomlDecodeDoc<'a>>::toml_decode_table(val)
            }
        }
    };
}

impl TomlWriter<'_, '_> {
    #[doc(hidden)]
    #[inline]
    pub fn write_str_val_raw_sep(&mut self) -> Result<(), TomlError> {
        let _ = self.out.put_slice(b" = ")?;
        Ok(())
    }

    #[doc(hidden)]
    #[inline]
    pub fn write_newline(&mut self) -> Result<(), TomlError> {
        self.out.put_u8(b'\n')?;
        Ok(())
    }

    #[doc(hidden)]
    #[inline]
    pub fn write_inline_open(&mut self) -> Result<(), TomlError> {
        self.out.put_u8(b'{')?;
        Ok(())
    }

    #[doc(hidden)]
    #[inline]
    pub fn write_inline_comma(&mut self) -> Result<(), TomlError> {
        let _ = self.out.put_slice(b", ")?;
        Ok(())
    }

    #[doc(hidden)]
    #[inline]
    pub fn write_inline_close(&mut self) -> Result<(), TomlError> {
        self.out.put_u8(b'}')?;
        Ok(())
    }
}
