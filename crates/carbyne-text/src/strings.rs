use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

use crate::search::{find_crlf, memchr, memmem, rmemmem};

/// Splits `s` around the first occurrence of `sep` (Go `strings.Cut`).
#[must_use]
#[inline]
pub fn cut<'a>(s: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    let idx = memmem(s.as_bytes(), sep.as_bytes())?;
    let before = s.get(..idx)?;
    let after = s.get(idx + sep.len()..)?;
    Some((before, after))
}

/// Splits `s` around the last occurrence of `sep`.
#[must_use]
#[inline]
pub fn cut_last<'a>(s: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    let idx = rmemmem(s.as_bytes(), sep.as_bytes())?;
    let before = s.get(..idx)?;
    let after = s.get(idx + sep.len()..)?;
    Some((before, after))
}

/// Trims leading and trailing ASCII optional whitespace (`' '` and `'\t'`, RFC 9110 OWS).
#[must_use]
#[inline]
pub fn trim_ascii_ws(s: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = s.len();
    while start < end && matches!(s.get(start), Some(b' ' | b'\t')) {
        start += 1;
    }

    while end > start && matches!(s.get(end - 1), Some(b' ' | b'\t')) {
        end -= 1;
    }

    s.get(start..end).unwrap_or(&[])
}

/// Largest valid UTF-8 character boundary `<= index` (clamped to `s.len()`).
#[must_use]
#[inline]
pub const fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }

    let mut i = index;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }

    i
}

/// Smallest valid UTF-8 character boundary `>= index` (clamped to `s.len()`).
#[must_use]
#[inline]
pub const fn ceil_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }

    let mut i = index;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }

    i
}

/// Truncates `s` to at most `max_bytes` without ever splitting a UTF-8 code point.
#[must_use]
#[inline]
pub fn truncate_char_boundary(s: &str, max_bytes: usize) -> &str {
    let end = floor_char_boundary(s, max_bytes);
    s.get(..end).unwrap_or("")
}

/// Replaces all non-overlapping occurrences of `from` in `src` with `to`, writing into `out`.
///
/// Rolls back `out` on [`CapError`] so partial output is never left behind.
pub fn replace_into(
    src: &str,
    from: &str,
    to: &str,
    out: &mut ByteBuf<'_>,
) -> Result<usize, CapError> {
    let saved = out.len();
    if from.is_empty() {
        if out.put_slice(src.as_bytes()).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        return Ok(0);
    }

    let mut count = 0usize;
    let mut rest = src.as_bytes();
    while let Some(idx) = memmem(rest, from.as_bytes()) {
        if let Some(prefix) = rest.get(..idx)
            && out.put_slice(prefix).is_err()
        {
            out.truncate(saved);
            return Err(CapError);
        }

        if out.put_slice(to.as_bytes()).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        count += 1;
        rest = rest.get(idx + from.len()..).unwrap_or(&[]);
    }

    if out.put_slice(rest).is_err() {
        out.truncate(saved);
        return Err(CapError);
    }

    Ok(count)
}

/// Joins `parts` with `sep` into `out`, rolling back `out` on [`CapError`].
pub fn join_into(parts: &[&str], sep: &str, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let saved = out.len();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 && out.put_slice(sep.as_bytes()).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }

        if out.put_slice(part.as_bytes()).is_err() {
            out.truncate(saved);
            return Err(CapError);
        }
    }

    Ok(())
}

/// Repeats `s` `count` times into `out`, rolling back `out` on [`CapError`].
pub fn repeat_into(s: &str, count: usize, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let total = s.len().checked_mul(count).ok_or(CapError)?;
    if total > out.remaining() {
        return Err(CapError);
    }

    for _ in 0..count {
        let _ = out.put_slice(s.as_bytes())?;
    }

    Ok(())
}

/// Zero-allocation iterator splitting `s` on `\r\n` or `\n`.
#[derive(Debug, Clone)]
pub struct LinesCrlf<'a> {
    rest: &'a str,
}

/// Returns an iterator over lines of `s`, stripping trailing `\r\n` or `\n`.
#[must_use]
#[inline]
pub const fn lines_crlf(s: &str) -> LinesCrlf<'_> {
    LinesCrlf { rest: s }
}

impl<'a> Iterator for LinesCrlf<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        if self.rest.is_empty() {
            return None;
        }

        let bytes = self.rest.as_bytes();
        if let Some(nl) = memchr(bytes, b'\n') {
            let line_end = if nl > 0 && bytes.get(nl - 1).copied() == Some(b'\r') {
                nl - 1
            } else {
                nl
            };

            let line = self.rest.get(..line_end).unwrap_or("");
            self.rest = self.rest.get(nl + 1..).unwrap_or("");
            Some(line)
        } else {
            let line = self.rest;
            self.rest = "";
            Some(line)
        }
    }
}

/// Counts non-overlapping occurrences of `\r\n` in `bytes`.
#[must_use]
pub fn count_crlf(mut bytes: &[u8]) -> usize {
    let mut n = 0usize;
    while let Some(idx) = find_crlf(bytes) {
        n += 1;
        bytes = bytes.get(idx + 2..).unwrap_or(&[]);
    }

    n
}
