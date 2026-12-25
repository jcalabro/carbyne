//! The little of Protocol Buffers that OTLP needs.

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

use crate::trace::AttrValue;

/// Something that encoded fields are appended to.
pub(crate) trait Sink {
    fn len(&self) -> usize;

    /// Appends all of `bytes`, or nothing.
    fn put(&mut self, bytes: &[u8]) -> Result<(), CapError>;

    /// Overwrites what was appended at `at`.
    fn patch(&mut self, at: usize, bytes: &[u8]);
}

impl Sink for ByteBuf<'_> {
    #[inline]
    fn len(&self) -> usize {
        ByteBuf::len(self)
    }

    #[inline]
    fn put(&mut self, bytes: &[u8]) -> Result<(), CapError> {
        self.put_slice(bytes).map(|_| ())
    }

    #[inline]
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        for (dst, &src) in self.as_mut_bytes().iter_mut().skip(at).zip(bytes) {
            *dst = src;
        }
    }
}

const VARINT: u32 = 0;
const FIXED64: u32 = 1;
const LEN: u32 = 2;
const FIXED32: u32 = 5;

#[allow(clippy::cast_possible_truncation)]
pub(crate) fn varint(out: &mut impl Sink, mut value: u64) -> Result<(), CapError> {
    if value < 0x80 {
        return out.put(&[value as u8]);
    }

    let mut raw = [0u8; 10];
    let mut len = 0;
    for byte in &mut raw {
        *byte = value as u8 | 0x80;
        value >>= 7;
        len += 1;
        if value == 0 {
            *byte &= 0x7f;
            break;
        }
    }

    out.put(raw.get(..len).unwrap_or(&raw))
}

/// Bytes that [`varint`] takes for `value`.
const fn varint_len(value: usize) -> usize {
    (value | 1).ilog2() as usize / 7 + 1
}

#[inline]
fn tag(out: &mut impl Sink, field: u32, wire: u32) -> Result<(), CapError> {
    varint(out, u64::from(field << 3 | wire))
}

/// An unsigned integer, enum, or `bool`.
pub(crate) fn uint(out: &mut impl Sink, field: u32, value: u64) -> Result<(), CapError> {
    tag(out, field, VARINT)?;
    varint(out, value)
}

pub(crate) fn fixed64(out: &mut impl Sink, field: u32, value: u64) -> Result<(), CapError> {
    tag(out, field, FIXED64)?;
    out.put(&value.to_le_bytes())
}

pub(crate) fn fixed32(out: &mut impl Sink, field: u32, value: u32) -> Result<(), CapError> {
    tag(out, field, FIXED32)?;
    out.put(&value.to_le_bytes())
}

pub(crate) fn double(out: &mut impl Sink, field: u32, value: f64) -> Result<(), CapError> {
    fixed64(out, field, value.to_bits())
}

/// A string or byte string that consists of `parts`.
pub(crate) fn text(out: &mut impl Sink, field: u32, parts: &[&[u8]]) -> Result<(), CapError> {
    tag(out, field, LEN)?;
    varint(out, parts.iter().map(|p| p.len() as u64).sum())?;
    for part in parts {
        out.put(part)?;
    }

    Ok(())
}

/// Packed 64-bit values.
pub(crate) fn packed64(
    out: &mut impl Sink,
    field: u32,
    count: usize,
    values: impl Iterator<Item = u64>,
) -> Result<(), CapError> {
    tag(out, field, LEN)?;
    varint(out, count as u64 * 8)?;
    for value in values.take(count) {
        out.put(&value.to_le_bytes())?;
    }

    Ok(())
}

/// A message whose length is filled in by [`Self::close`]. The length takes `WIDTH` bytes even if
/// it is small, which decoders accept. Closing needs no more space, so a message can end where
/// the output is full.
#[must_use]
pub(crate) struct Open<const WIDTH: usize> {
    start: usize,
}

impl<const WIDTH: usize> Open<WIDTH> {
    pub(crate) fn new(out: &mut impl Sink, field: u32) -> Result<Self, CapError> {
        tag(out, field, LEN)?;
        out.put(&[0; WIDTH])?;
        Ok(Self { start: out.len() })
    }

    pub(crate) fn close(self, out: &mut impl Sink) {
        let end = out.len();
        self.close_at(out, end);
    }

    /// Ends the message at `end`, before what was appended since.
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn close_at(self, out: &mut impl Sink, end: usize) {
        let mut rest = end - self.start;
        carbyne_sys::invariant!(rest >> (7 * WIDTH) == 0);
        let mut raw = [0u8; WIDTH];
        for byte in &mut raw {
            *byte = rest as u8 | 0x80;
            rest >>= 7;
        }

        if let Some(last) = raw.last_mut() {
            *last &= 0x7f;
        }

        out.patch(self.start - WIDTH, &raw);
    }
}

/// Runs `body` inside a message of up to 16 KiB.
pub(crate) fn message<S: Sink>(
    out: &mut S,
    field: u32,
    body: impl FnOnce(&mut S) -> Result<(), CapError>,
) -> Result<(), CapError> {
    let open = Open::<2>::new(out, field)?;
    body(out)?;
    open.close(out);
    Ok(())
}

/// A `KeyValue`.
pub(crate) fn attribute(
    out: &mut impl Sink,
    field: u32,
    key: &str,
    value: AttrValue<'_>,
) -> Result<(), CapError> {
    match value {
        AttrValue::Str(s) => joined_attribute(out, field, key, &[s.as_bytes()]),
        AttrValue::Bytes(b) => {
            let len = text_len(b.len());
            key_value(out, field, key, len, |out| text(out, 7, &[b]))
        }
        AttrValue::Bool(b) => key_value(out, field, key, 2, |out| uint(out, 2, u64::from(b))),
        AttrValue::Int(i) => {
            let i = i.cast_unsigned();
            let len = 1 + (i | 1).ilog2() as usize / 7 + 1;
            key_value(out, field, key, len, |out| uint(out, 3, i))
        }
        AttrValue::Float(f) => key_value(out, field, key, 9, |out| double(out, 4, f)),
    }
}

/// A `KeyValue` whose value is a string that consists of `parts`.
pub(crate) fn joined_attribute(
    out: &mut impl Sink,
    field: u32,
    key: &str,
    parts: &[&[u8]],
) -> Result<(), CapError> {
    let len = text_len(parts.iter().map(|p| p.len()).sum());
    key_value(out, field, key, len, |out| text(out, 1, parts))
}

/// Bytes of a string field with a string of `len` bytes.
const fn text_len(len: usize) -> usize {
    1 + varint_len(len) + len
}

/// A `KeyValue` whose value consists of the `len` bytes that `value` writes.
fn key_value<S: Sink>(
    out: &mut S,
    field: u32,
    key: &str,
    len: usize,
    value: impl FnOnce(&mut S) -> Result<(), CapError>,
) -> Result<(), CapError> {
    tag(out, field, LEN)?;
    varint(out, (text_len(key.len()) + text_len(len)) as u64)?;
    text(out, 1, &[key.as_bytes()])?;
    tag(out, 2, LEN)?;
    varint(out, len as u64)?;
    value(out)
}

/// An `AnyValue` that is a string.
pub(crate) fn any_text(out: &mut impl Sink, field: u32, value: &str) -> Result<(), CapError> {
    tag(out, field, LEN)?;
    varint(out, text_len(value.len()) as u64)?;
    text(out, 1, &[value.as_bytes()])
}

/// Reads one field of a message: its number, its value if that is an integer, its bytes if it
/// has a length, and what follows it. `None` at the end or if `raw` is malformed.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn next_field(raw: &[u8]) -> Option<(u64, u64, &[u8], &[u8])> {
    let (tag, rest) = read_varint(raw)?;
    let (number, wire) = (tag >> 3, tag as u32 & 7);
    match wire {
        VARINT => read_varint(rest).map(|(value, rest)| (number, value, &[][..], rest)),
        FIXED64 => rest.get(8..).map(|rest| (number, 0, &[][..], rest)),
        FIXED32 => rest.get(4..).map(|rest| (number, 0, &[][..], rest)),
        LEN => {
            let (len, rest) = read_varint(rest)?;
            let (body, rest) = rest.split_at_checked(usize::try_from(len).ok()?)?;
            Some((number, 0, body, rest))
        }
        _ => None,
    }
}

fn read_varint(raw: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (i, &byte) in raw.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte < 0x80 {
            return Some((value, raw.get(i + 1..)?));
        }
    }

    None
}
