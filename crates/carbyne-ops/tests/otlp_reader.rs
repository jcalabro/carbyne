//! Reads OTLP messages. It shares no code with the encoder it checks. `carbyne-http` uses it too.

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Value<'a> {
    Int(u64),
    Fixed64(u64),
    Fixed32(u32),
    Bytes(&'a [u8]),
}

/// A message's fields in order. A malformed one ends with an `Err`.
#[derive(Clone, Copy)]
pub(crate) struct Msg<'a>(pub(crate) &'a [u8]);

impl<'a> Msg<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut value = 0;
        let mut shift = 0;
        loop {
            let (&byte, rest) = self.0.split_first()?;
            self.0 = rest;
            value |= u64::from(byte & 127).checked_shl(shift)?;
            shift += 7;
            if byte < 128 {
                return Some(value);
            }
        }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    fn field(&mut self) -> Option<(u64, Value<'a>)> {
        let tag = self.varint()?;
        let value = match tag & 7 {
            0 => Value::Int(self.varint()?),
            1 => Value::Fixed64(u64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            2 => {
                let len = usize::try_from(self.varint()?).ok()?;
                Value::Bytes(self.take(len)?)
            }
            5 => Value::Fixed32(u32::from_le_bytes(self.take(4)?.try_into().ok()?)),
            _ => return None,
        };
        Some((tag >> 3, value))
    }

    pub(crate) fn fields(mut self) -> impl Iterator<Item = Result<(u64, Value<'a>), ()>> {
        core::iter::from_fn(move || {
            if self.0.is_empty() {
                return None;
            }

            let field = self.field();
            if field.is_none() {
                self.0 = &[];
            }

            Some(field.ok_or(()))
        })
    }

    /// Bodies of the message, string, or bytes fields with this number.
    pub(crate) fn all(self, number: u64) -> impl Iterator<Item = &'a [u8]> {
        self.fields().filter_map(move |f| match f {
            Ok((n, Value::Bytes(b))) if n == number => Some(b),
            _ => None,
        })
    }

    pub(crate) fn one(self, number: u64) -> Option<Value<'a>> {
        self.fields()
            .filter_map(Result::ok)
            .find(|(n, _)| *n == number)
            .map(|(_, v)| v)
    }

    pub(crate) fn text(self, number: u64) -> &'a str {
        match self.one(number) {
            Some(Value::Bytes(raw)) => core::str::from_utf8(raw).unwrap_or("not UTF-8"),
            _ => "",
        }
    }
}
