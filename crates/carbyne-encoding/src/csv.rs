//! RFC 4180 CSV codec following the unified **A + B + C** pattern:
//! - **Layer A**: zero-allocation streaming [`CsvReader`] and [`CsvWriter`]
//! - **Layer B**: caller-`Arena` DOM [`CsvTable`] (`parse_table_in`)
//! - **Layer C**: declarative [`csv_row!`] macro expanding directly into Layer A

use core::mem::MaybeUninit;

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, FixedVec};
use carbyne_text::{
    SourceSpan, format_f64, memchr3, parse_f64, parse_i64_ascii, parse_u64_ascii, validate_utf8,
};

/// CSV dialect configuration (RFC 4180 defaults: `,`, `"`, `\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CsvConfig {
    pub delimiter: u8,
    pub quote: u8,
    pub crlf: bool,
    pub flexible_columns: bool,
}

impl CsvConfig {
    /// Strict RFC 4180 comma-separated dialect with CRLF output and uniform column count.
    pub const RFC4180: Self = Self {
        delimiter: b',',
        quote: b'"',
        crlf: true,
        flexible_columns: false,
    };

    /// Unix LF-terminated comma-separated dialect.
    pub const UNIX: Self = Self {
        delimiter: b',',
        quote: b'"',
        crlf: false,
        flexible_columns: false,
    };

    /// Tab-separated (`\t`) dialect.
    pub const TSV: Self = Self {
        delimiter: b'\t',
        quote: b'"',
        crlf: false,
        flexible_columns: false,
    };
}

impl Default for CsvConfig {
    #[inline]
    fn default() -> Self {
        Self::RFC4180
    }
}

/// Category of RFC 4180 CSV error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CsvErrorKind {
    UnclosedQuote,
    UnexpectedQuote,
    InvalidUtf8,
    ColumnCountMismatch,
    MissingField,
    ExtraField,
    TypeMismatch,
    Capacity,
    Alloc,
}

/// CSV error annotated with [`SourceSpan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CsvError {
    pub kind: CsvErrorKind,
    pub span: SourceSpan,
}

impl core::fmt::Display for CsvError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "CSV error ({:?}) at byte {}",
            self.kind,
            self.span.start()
        )
    }
}

impl core::error::Error for CsvError {}

impl CsvError {
    #[must_use]
    #[inline]
    pub const fn at(kind: CsvErrorKind, offset: usize) -> Self {
        Self {
            kind,
            span: SourceSpan::point(offset),
        }
    }
}

impl From<CapError> for CsvError {
    #[inline]
    fn from(_: CapError) -> Self {
        Self::at(CsvErrorKind::Capacity, 0)
    }
}

impl From<AllocError> for CsvError {
    #[inline]
    fn from(_: AllocError) -> Self {
        Self::at(CsvErrorKind::Alloc, 0)
    }
}

// =============================================================================
// Layer A: Streaming CsvReader & CsvWriter
// =============================================================================

/// Zero-copy CSV field token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsvField<'a> {
    raw: &'a str,
    has_escaped_quotes: bool,
    quote: u8,
    offset: usize,
    unescaped_len: usize,
}

impl<'a> CsvField<'a> {
    /// Raw field slice (without surrounding quotes if quoted).
    #[must_use]
    #[inline]
    pub const fn raw(self) -> &'a str {
        self.raw
    }

    /// Byte offset of this field in the source input.
    #[must_use]
    #[inline]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// Exact UTF-8 byte length after collapsing doubled quotes (`""` -> `"`).
    #[must_use]
    #[inline]
    pub const fn unescaped_len(self) -> usize {
        self.unescaped_len
    }

    /// Zero-copy `&'a str` if the field has no escaped quotes.
    #[must_use]
    #[inline]
    pub const fn as_unescaped(self) -> Option<&'a str> {
        if self.has_escaped_quotes {
            None
        } else {
            Some(self.raw)
        }
    }

    /// Writes the unescaped field contents into `out`.
    pub fn unescape_into(self, out: &mut ByteBuf<'_>) -> Result<usize, CsvError> {
        let saved = out.len();
        if !self.has_escaped_quotes {
            if out.put_slice(self.raw.as_bytes()).is_err() {
                out.truncate(saved);
                return Err(CsvError::at(CsvErrorKind::Capacity, self.offset));
            }

            return Ok(self.raw.len());
        }

        let bytes = self.raw.as_bytes();
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if out.put_u8(b).is_err() {
                out.truncate(saved);
                return Err(CsvError::at(CsvErrorKind::Capacity, self.offset));
            }

            if b == self.quote && bytes.get(i + 1) == Some(&self.quote) {
                i += 2;
            } else {
                i += 1;
            }
        }

        Ok(out.len() - saved)
    }

    /// Returns zero-copy `&'a str` when unescaped, or allocates the exact unescaped string in `arena`.
    pub fn into_str_in(self, arena: &mut Arena<'a>) -> Result<&'a str, CsvError> {
        if !self.has_escaped_quotes {
            return Ok(self.raw);
        }

        let mut buf = ByteBuf::new_in(arena, self.unescaped_len)?;
        let _ = self.unescape_into(&mut buf)?;
        validate_utf8(buf.into_slice())
            .map_err(|_| CsvError::at(CsvErrorKind::InvalidUtf8, self.offset))
    }
}

/// Zero-allocation streaming RFC 4180 CSV pull-parser.
#[derive(Debug, Clone)]
pub struct CsvReader<'a> {
    input: &'a [u8],
    pos: usize,
    cfg: CsvConfig,
    in_row: bool,
    row_has_more: bool,
}

impl<'a> CsvReader<'a> {
    /// Creates a new CSV reader with [`CsvConfig::RFC4180`].
    #[must_use]
    #[inline]
    pub const fn new(input: &'a [u8]) -> Self {
        Self::with_config(input, CsvConfig::RFC4180)
    }

    /// Creates a new CSV reader with explicit [`CsvConfig`].
    #[must_use]
    #[inline]
    pub const fn with_config(input: &'a [u8], cfg: CsvConfig) -> Self {
        Self {
            input,
            pos: 0,
            cfg,
            in_row: false,
            row_has_more: false,
        }
    }

    /// Current byte offset in the input.
    #[must_use]
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Advances to the next row, returning `Ok(true)` if a row is available or `Ok(false)` at EOF.
    ///
    /// If the caller did not consume all fields of the previous row, skips the remainder of that row.
    pub fn next_row(&mut self) -> Result<bool, CsvError> {
        if self.in_row {
            while self.next_field()?.is_some() {}
        }

        if self.pos >= self.input.len() {
            return Ok(false);
        }

        self.in_row = true;
        self.row_has_more = true;
        Ok(true)
    }

    /// Pulls the next [`CsvField`] in the current row, or `Ok(None)` at end-of-row.
    pub fn next_field(&mut self) -> Result<Option<CsvField<'a>>, CsvError> {
        if !self.in_row || !self.row_has_more {
            return Ok(None);
        }

        let start = self.pos;
        if self.input.get(start) == Some(&self.cfg.quote) {
            self.read_quoted_field(start).map(Some)
        } else {
            self.read_unquoted_field(start).map(Some)
        }
    }

    fn read_quoted_field(&mut self, open_pos: usize) -> Result<CsvField<'a>, CsvError> {
        let q = self.cfg.quote;
        let content_start = open_pos + 1;
        let mut i = content_start;
        let mut has_escaped = false;
        let mut unescaped_len = 0usize;

        while let Some(&b) = self.input.get(i) {
            if b == q {
                if self.input.get(i + 1) == Some(&q) {
                    has_escaped = true;
                    unescaped_len += 1;
                    i += 2;
                    continue;
                }

                // Closing quote found at `i`.
                let slice = self
                    .input
                    .get(content_start..i)
                    .ok_or_else(|| CsvError::at(CsvErrorKind::UnclosedQuote, open_pos))?;
                let raw = validate_utf8(slice).map_err(|e| {
                    CsvError::at(CsvErrorKind::InvalidUtf8, content_start + e.valid_up_to)
                })?;

                let after = i + 1;
                match self.input.get(after) {
                    None => {
                        self.pos = after;
                        self.in_row = false;
                        self.row_has_more = false;
                    }
                    Some(&b) if b == self.cfg.delimiter => {
                        self.pos = after + 1;
                        self.row_has_more = true;
                    }
                    Some(b'\r') if self.input.get(after + 1) == Some(&b'\n') => {
                        self.pos = after + 2;
                        self.in_row = false;
                        self.row_has_more = false;
                    }
                    Some(b'\n' | b'\r') => {
                        self.pos = after + 1;
                        self.in_row = false;
                        self.row_has_more = false;
                    }
                    Some(_) => {
                        return Err(CsvError::at(CsvErrorKind::UnexpectedQuote, after));
                    }
                }

                return Ok(CsvField {
                    raw,
                    has_escaped_quotes: has_escaped,
                    quote: q,
                    offset: content_start,
                    unescaped_len,
                });
            }

            unescaped_len += 1;
            i += 1;
        }

        Err(CsvError::at(CsvErrorKind::UnclosedQuote, open_pos))
    }

    fn read_unquoted_field(&mut self, start: usize) -> Result<CsvField<'a>, CsvError> {
        let tail = self.input.get(start..).unwrap_or(&[]);
        // Fast SIMD scan for delimiter, '\n', or '\r'.
        let end_rel = memchr3(tail, self.cfg.delimiter, b'\n', b'\r').unwrap_or(tail.len());
        let end = start + end_rel;
        let slice = self.input.get(start..end).unwrap_or(&[]);

        // RFC 4180 forbids bare quotes inside unquoted fields.
        if let Some(q_rel) = carbyne_text::memchr(slice, self.cfg.quote) {
            return Err(CsvError::at(CsvErrorKind::UnexpectedQuote, start + q_rel));
        }

        let raw = validate_utf8(slice)
            .map_err(|e| CsvError::at(CsvErrorKind::InvalidUtf8, start + e.valid_up_to))?;

        match self.input.get(end) {
            None => {
                self.pos = end;
                self.in_row = false;
                self.row_has_more = false;
            }
            Some(&b) if b == self.cfg.delimiter => {
                self.pos = end + 1;
                self.row_has_more = true;
            }
            Some(b'\r') if self.input.get(end + 1) == Some(&b'\n') => {
                self.pos = end + 2;
                self.in_row = false;
                self.row_has_more = false;
            }
            Some(b'\n' | b'\r') => {
                self.pos = end + 1;
                self.in_row = false;
                self.row_has_more = false;
            }
            _ => {}
        }

        Ok(CsvField {
            raw,
            has_escaped_quotes: false,
            quote: self.cfg.quote,
            offset: start,
            unescaped_len: raw.len(),
        })
    }
}

/// Zero-allocation streaming RFC 4180 CSV writer into [`ByteBuf`].
#[derive(Debug)]
pub struct CsvWriter<'a, 'b> {
    out: &'a mut ByteBuf<'b>,
    cfg: CsvConfig,
    col: usize,
}

impl<'a, 'b> CsvWriter<'a, 'b> {
    #[must_use]
    #[inline]
    pub const fn new(out: &'a mut ByteBuf<'b>) -> Self {
        Self::with_config(out, CsvConfig::RFC4180)
    }

    #[must_use]
    #[inline]
    pub const fn with_config(out: &'a mut ByteBuf<'b>, cfg: CsvConfig) -> Self {
        Self { out, cfg, col: 0 }
    }

    #[inline]
    fn write_sep(&mut self) -> Result<(), CsvError> {
        if self.col > 0 {
            self.out.put_u8(self.cfg.delimiter)?;
        }

        self.col += 1;
        Ok(())
    }

    /// Writes a string field, automatically quoting and doubling quotes if required by RFC 4180.
    pub fn write_field(&mut self, value: &str) -> Result<(), CsvError> {
        let saved = self.out.len();
        let saved_col = self.col;
        let res = self.write_field_inner(value);

        if res.is_err() {
            self.out.truncate(saved);
            self.col = saved_col;
        }

        res
    }

    fn write_field_inner(&mut self, value: &str) -> Result<(), CsvError> {
        self.write_sep()?;
        let bytes = value.as_bytes();
        let needs_quote = memchr3(bytes, self.cfg.delimiter, b'\n', b'\r').is_some()
            || carbyne_text::memchr(bytes, self.cfg.quote).is_some();

        if !needs_quote {
            let _ = self.out.put_slice(bytes)?;
            return Ok(());
        }

        self.out.put_u8(self.cfg.quote)?;
        let mut rem = bytes;
        while let Some(pos) = carbyne_text::memchr(rem, self.cfg.quote) {
            if pos > 0
                && let Some(head) = rem.get(..pos)
            {
                let _ = self.out.put_slice(head)?;
            }

            let _ = self.out.put_slice(&[self.cfg.quote, self.cfg.quote])?;
            rem = rem.get(pos + 1..).unwrap_or(&[]);
        }

        if !rem.is_empty() {
            let _ = self.out.put_slice(rem)?;
        }

        self.out.put_u8(self.cfg.quote)?;
        Ok(())
    }

    pub fn write_u64(&mut self, v: u64) -> Result<(), CsvError> {
        self.write_sep()?;
        let _ = self.out.put_dec_u64(v)?;
        Ok(())
    }

    pub fn write_i64(&mut self, v: i64) -> Result<(), CsvError> {
        self.write_sep()?;
        let _ = self.out.put_dec_i64(v)?;
        Ok(())
    }

    pub fn write_f64(&mut self, v: f64) -> Result<(), CsvError> {
        self.write_sep()?;
        format_f64(v, self.out)?;
        Ok(())
    }

    pub fn write_bool(&mut self, v: bool) -> Result<(), CsvError> {
        self.write_sep()?;
        let _ = self.out.put_slice(if v { b"true" } else { b"false" })?;
        Ok(())
    }

    /// Terminates the current row with `\r\n` (if `cfg.crlf`) or `\n`.
    pub fn end_row(&mut self) -> Result<(), CsvError> {
        if self.cfg.crlf {
            let _ = self.out.put_slice(b"\r\n")?;
        } else {
            self.out.put_u8(b'\n')?;
        }

        self.col = 0;
        Ok(())
    }
}

// =============================================================================
// Layer B: Arena DOM (`CsvTable`)
// =============================================================================

/// Caller-`Arena` parsed CSV table.
#[derive(Debug, Clone, Copy)]
pub struct CsvTable<'a> {
    headers: Option<&'a [&'a str]>,
    rows: &'a [&'a [&'a str]],
}

impl<'a> CsvTable<'a> {
    #[must_use]
    #[inline]
    pub const fn headers(&self) -> Option<&'a [&'a str]> {
        self.headers
    }

    #[must_use]
    #[inline]
    pub const fn rows(&self) -> &'a [&'a [&'a str]] {
        self.rows
    }

    #[must_use]
    #[inline]
    pub const fn row_count(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    #[inline]
    pub fn get(&self, row: usize, col: usize) -> Option<&'a str> {
        self.rows.get(row)?.get(col).copied()
    }

    #[must_use]
    pub fn get_by_header(&self, row: usize, header: &str) -> Option<&'a str> {
        let headers = self.headers?;
        let col = headers.iter().position(|&h| h == header)?;
        self.get(row, col)
    }
}

/// Parses an entire CSV document into `arena` using `scratch` for intermediate row assembly.
pub fn parse_table_in<'a>(
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
    input: &'a [u8],
    cfg: CsvConfig,
    has_header: bool,
) -> Result<CsvTable<'a>, CsvError> {
    // Pass 1: count rows and max row width without allocating.
    let mut counter = CsvReader::with_config(input, cfg);
    let mut total_rows = 0usize;
    let mut expected_cols: Option<usize> = None;
    let mut max_cols = 0usize;

    while counter.next_row()? {
        let row_pos = counter.position();
        let mut cols = 0usize;
        while counter.next_field()?.is_some() {
            cols += 1;
        }

        if let Some(exp) = expected_cols {
            if !cfg.flexible_columns && cols != exp {
                return Err(CsvError::at(CsvErrorKind::ColumnCountMismatch, row_pos));
            }
        } else {
            expected_cols = Some(cols);
        }

        if cols > max_cols {
            max_cols = cols;
        }

        total_rows += 1;
    }

    if total_rows == 0 {
        return Ok(CsvTable {
            headers: None,
            rows: &[],
        });
    }

    let data_rows = if has_header {
        total_rows.saturating_sub(1)
    } else {
        total_rows
    };

    let mut sc = scratch.checkpoint();
    let mut tmp_fields = FixedVec::<&'a str>::new_in(&mut sc, max_cols)?;
    let mut row_slices = FixedVec::<&'a [&'a str]>::new_in(arena, data_rows)?;
    let mut headers: Option<&'a [&'a str]> = None;

    let mut reader = CsvReader::with_config(input, cfg);
    let mut row_idx = 0usize;
    while reader.next_row()? {
        tmp_fields.clear();
        while let Some(field) = reader.next_field()? {
            let s = field.into_str_in(arena)?;
            let _ = tmp_fields.try_push(s);
        }

        let mut row_vec = FixedVec::<&'a str>::new_in(arena, tmp_fields.len())?;
        let _ = row_vec.try_extend_copied(tmp_fields.as_slice());
        let row_slice = row_vec.into_slice();

        if has_header && row_idx == 0 {
            headers = Some(row_slice);
        } else {
            let _ = row_slices.try_push(row_slice);
        }

        row_idx += 1;
    }

    Ok(CsvTable {
        headers,
        rows: row_slices.into_slice(),
    })
}

// =============================================================================
// Layer C: Declarative Typed CSV Row Traits & `csv_row!` Macro
// =============================================================================

/// Encodes a single typed field into [`CsvWriter`].
pub trait CsvEncodeField {
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError>;
}

/// Decodes a single typed field from [`CsvField`].
pub trait CsvDecodeField<'a>: Sized {
    fn csv_decode_field(field: CsvField<'a>) -> Result<Self, CsvError>;
}

/// Encodes a typed struct as one CSV row.
pub trait CsvEncodeRow {
    fn csv_encode_row(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError>;
}

/// Decodes one CSV row from [`CsvReader`] into a typed struct.
pub trait CsvDecodeRow<'a>: Sized {
    fn csv_decode_row(r: &mut CsvReader<'a>) -> Result<Self, CsvError>;
}

impl CsvEncodeField for bool {
    #[inline]
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError> {
        w.write_bool(*self)
    }
}

impl CsvDecodeField<'_> for bool {
    #[inline]
    fn csv_decode_field(field: CsvField<'_>) -> Result<Self, CsvError> {
        match field.as_unescaped() {
            Some("true" | "1") => Ok(true),
            Some("false" | "0") => Ok(false),
            _ => Err(CsvError::at(CsvErrorKind::TypeMismatch, field.offset())),
        }
    }
}

impl CsvEncodeField for u64 {
    #[inline]
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError> {
        w.write_u64(*self)
    }
}

impl CsvDecodeField<'_> for u64 {
    #[inline]
    fn csv_decode_field(field: CsvField<'_>) -> Result<Self, CsvError> {
        let s = field
            .as_unescaped()
            .ok_or_else(|| CsvError::at(CsvErrorKind::TypeMismatch, field.offset()))?;
        parse_u64_ascii(s.as_bytes())
            .map_err(|_| CsvError::at(CsvErrorKind::TypeMismatch, field.offset()))
    }
}

impl CsvEncodeField for u32 {
    #[inline]
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError> {
        w.write_u64(u64::from(*self))
    }
}

impl CsvDecodeField<'_> for u32 {
    #[inline]
    fn csv_decode_field(field: CsvField<'_>) -> Result<Self, CsvError> {
        let v = u64::csv_decode_field(field)?;
        Self::try_from(v).map_err(|_| CsvError::at(CsvErrorKind::TypeMismatch, field.offset()))
    }
}

impl CsvEncodeField for i64 {
    #[inline]
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError> {
        w.write_i64(*self)
    }
}

impl CsvDecodeField<'_> for i64 {
    #[inline]
    fn csv_decode_field(field: CsvField<'_>) -> Result<Self, CsvError> {
        let s = field
            .as_unescaped()
            .ok_or_else(|| CsvError::at(CsvErrorKind::TypeMismatch, field.offset()))?;
        parse_i64_ascii(s.as_bytes())
            .map_err(|_| CsvError::at(CsvErrorKind::TypeMismatch, field.offset()))
    }
}

impl CsvEncodeField for f64 {
    #[inline]
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError> {
        w.write_f64(*self)
    }
}

impl CsvDecodeField<'_> for f64 {
    #[inline]
    fn csv_decode_field(field: CsvField<'_>) -> Result<Self, CsvError> {
        let s = field
            .as_unescaped()
            .ok_or_else(|| CsvError::at(CsvErrorKind::TypeMismatch, field.offset()))?;
        parse_f64(s.as_bytes())
            .map_err(|_| CsvError::at(CsvErrorKind::TypeMismatch, field.offset()))
    }
}

impl CsvEncodeField for &str {
    #[inline]
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError> {
        w.write_field(self)
    }
}

impl<'a> CsvDecodeField<'a> for &'a str {
    #[inline]
    fn csv_decode_field(field: CsvField<'a>) -> Result<Self, CsvError> {
        field
            .as_unescaped()
            .ok_or_else(|| CsvError::at(CsvErrorKind::TypeMismatch, field.offset()))
    }
}

impl<const N: usize> CsvEncodeField for InlineStr<N> {
    #[inline]
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError> {
        w.write_field(self.as_str())
    }
}

impl<const N: usize> CsvDecodeField<'_> for InlineStr<N> {
    fn csv_decode_field(field: CsvField<'_>) -> Result<Self, CsvError> {
        if field.unescaped_len() > N {
            return Err(CsvError::at(CsvErrorKind::Capacity, field.offset()));
        }

        if let Some(s) = field.as_unescaped() {
            return Self::try_from_str(s)
                .map_err(|_| CsvError::at(CsvErrorKind::Capacity, field.offset()));
        }

        let mut stack = [const { MaybeUninit::<u8>::uninit() }; N];
        let mut buf = ByteBuf::from_uninit_slice(&mut stack);
        let _ = field.unescape_into(&mut buf)?;
        let s = validate_utf8(buf.as_bytes())
            .map_err(|_| CsvError::at(CsvErrorKind::InvalidUtf8, field.offset()))?;
        Self::try_from_str(s).map_err(|_| CsvError::at(CsvErrorKind::Capacity, field.offset()))
    }
}

impl<T: CsvEncodeField> CsvEncodeField for Option<T> {
    #[inline]
    fn csv_encode_field(&self, w: &mut CsvWriter<'_, '_>) -> Result<(), CsvError> {
        match self {
            Some(v) => v.csv_encode_field(w),
            None => w.write_field(""),
        }
    }
}

impl<'a, T: CsvDecodeField<'a>> CsvDecodeField<'a> for Option<T> {
    #[inline]
    fn csv_decode_field(field: CsvField<'a>) -> Result<Self, CsvError> {
        if field.unescaped_len() == 0 {
            Ok(None)
        } else {
            Ok(Some(T::csv_decode_field(field)?))
        }
    }
}

/// Declarative Layer C `macro_rules!` generating zero-alloc [`CsvEncodeRow`] & [`CsvDecodeRow`]
/// implementations expanding directly into Layer A [`CsvWriter`] / [`CsvReader`] calls.
#[macro_export]
macro_rules! csv_row {
    (
        $name:ident {
            $( $field:ident : $ty:ty ),* $(,)?
        }
    ) => {
        impl $crate::csv::CsvEncodeRow for $name {
            fn csv_encode_row(
                &self,
                w: &mut $crate::csv::CsvWriter<'_, '_>,
            ) -> core::result::Result<(), $crate::csv::CsvError> {
                $(
                    <$ty as $crate::csv::CsvEncodeField>::csv_encode_field(&self.$field, w)?;
                )*
                w.end_row()
            }
        }

        impl<'a> $crate::csv::CsvDecodeRow<'a> for $name {
            fn csv_decode_row(
                r: &mut $crate::csv::CsvReader<'a>,
            ) -> core::result::Result<Self, $crate::csv::CsvError> {
                let row_pos = r.position();
                $(
                    let $field = match r.next_field()? {
                        core::option::Option::Some(f) => {
                            <$ty as $crate::csv::CsvDecodeField<'a>>::csv_decode_field(f)?
                        }
                        core::option::Option::None => {
                            return core::result::Result::Err($crate::csv::CsvError::at(
                                $crate::csv::CsvErrorKind::MissingField,
                                row_pos,
                            ));
                        }
                    };
                )*
                if r.next_field()?.is_some() {
                    return core::result::Result::Err($crate::csv::CsvError::at(
                        $crate::csv::CsvErrorKind::ExtraField,
                        r.position(),
                    ));
                }
                core::result::Result::Ok(Self {
                    $( $field, )*
                })
            }
        }
    };
}
