use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

use crate::search::{memchr, memrchr};
use crate::strings::floor_char_boundary;

/// Compact 8-byte half-open byte span within a source buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SourceSpan {
    pub offset: u32,
    pub len: u32,
}

const _: () = assert!(size_of::<SourceSpan>() == 8);

impl SourceSpan {
    /// Creates a span from `(offset, len)` saturating to `u32::MAX`.
    #[must_use]
    #[inline]
    pub const fn new(offset: usize, len: usize) -> Self {
        let off = if offset > u32::MAX as usize {
            u32::MAX
        } else {
            #[allow(clippy::cast_possible_truncation)]
            {
                offset as u32
            }
        };

        let l = if len > u32::MAX as usize {
            u32::MAX
        } else {
            #[allow(clippy::cast_possible_truncation)]
            {
                len as u32
            }
        };

        Self {
            offset: off,
            len: l,
        }
    }

    /// Creates a single-byte point span at `offset`.
    #[must_use]
    #[inline]
    pub const fn point(offset: usize) -> Self {
        Self::new(offset, 1)
    }

    /// Start byte offset.
    #[must_use]
    #[inline]
    pub const fn start(self) -> usize {
        self.offset as usize
    }

    /// Exclusive end byte offset.
    #[must_use]
    #[inline]
    pub const fn end(self) -> usize {
        (self.offset as usize).saturating_add(self.len as usize)
    }
}

/// 1-based line and UTF-8 scalar column coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LineCol {
    pub line: u32,
    pub col: u32,
}

impl fmt::Display for LineCol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

/// Resolves `byte_offset` in `source` to 1-based `(line, col)` coordinates.
#[must_use]
pub fn resolve_line_col(source: &str, byte_offset: usize) -> LineCol {
    let clamped = floor_char_boundary(source, byte_offset.min(source.len()));
    let prefix = source.as_bytes().get(..clamped).unwrap_or(&[]);

    let mut line = 1u32;
    let mut line_start = 0usize;
    let mut pos = 0usize;

    while let Some(rem) = prefix.get(pos..) {
        let Some(nl) = memchr(rem, b'\n') else {
            break;
        };

        line = line.saturating_add(1);
        pos = pos + nl + 1;
        line_start = pos;
    }

    let line_prefix = source.get(line_start..clamped).unwrap_or("");
    #[allow(clippy::cast_possible_truncation)]
    let col = (line_prefix.chars().count() as u32).saturating_add(1);
    LineCol { line, col }
}

/// Formats a compiler-style caret diagnostic for `span` inside `source` into `out`.
///
/// Output shape:
/// ```text
/// error[2:5]: unexpected token
///   2 | {"a": [1, ]}
///     |          ^
/// ```
pub fn format_diagnostic(
    source: &str,
    span: SourceSpan,
    message: &str,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let saved = out.len();
    let res = format_diagnostic_inner(source, span, message, out);
    if res.is_err() {
        out.truncate(saved);
    }

    res
}

fn format_diagnostic_inner(
    source: &str,
    span: SourceSpan,
    message: &str,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    let start = floor_char_boundary(source, span.start().min(source.len()));
    let lc = resolve_line_col(source, start);

    // Header: `error[line:col]: message\n`
    let _ = out.put_slice(b"error[")?;
    let _ = out.put_dec_u64(u64::from(lc.line))?;
    let _ = out.put_slice(b":")?;
    let _ = out.put_dec_u64(u64::from(lc.col))?;
    let _ = out.put_slice(b"]: ")?;
    let _ = out.put_slice(message.as_bytes())?;
    let _ = out.put_slice(b"\n")?;

    // Extract the enclosing line
    let bytes = source.as_bytes();
    let line_start = bytes
        .get(..start)
        .and_then(|p| memrchr(p, b'\n'))
        .map_or(0, |idx| idx + 1);
    let line_end_raw = bytes
        .get(start..)
        .and_then(|r| memchr(r, b'\n'))
        .map_or(source.len(), |rel| start + rel);

    let line_end =
        if line_end_raw > line_start && bytes.get(line_end_raw - 1).copied() == Some(b'\r') {
            line_end_raw - 1
        } else {
            line_end_raw
        };

    let line_text = source.get(line_start..line_end).unwrap_or("");

    // Line number width
    let num_width = digit_count(lc.line);
    let _ = out.put_slice(b" ")?;
    let _ = out.put_dec_u64(u64::from(lc.line))?;
    let _ = out.put_slice(b" | ")?;
    let _ = out.put_slice(line_text.as_bytes())?;
    let _ = out.put_slice(b"\n")?;

    // Caret underline
    let _ = out.put_slice(b" ")?;
    for _ in 0..num_width {
        let _ = out.put_slice(b" ")?;
    }

    let _ = out.put_slice(b" | ")?;
    let col_offset = lc.col.saturating_sub(1) as usize;
    for _ in 0..col_offset {
        let _ = out.put_slice(b" ")?;
    }

    let span_end = floor_char_boundary(source, span.end().min(line_end)).max(start);
    let highlight_chars = source
        .get(start..span_end)
        .map_or(1, |s| s.chars().count().max(1));
    for _ in 0..highlight_chars {
        let _ = out.put_slice(b"^")?;
    }

    let _ = out.put_slice(b"\n")?;
    Ok(())
}

const fn digit_count(mut n: u32) -> usize {
    let mut d = 1usize;
    while n >= 10 {
        n /= 10;
        d += 1;
    }

    d
}
