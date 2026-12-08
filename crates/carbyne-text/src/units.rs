use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

/// Error returned when parsing an ASCII integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntParseError {
    Empty,
    InvalidDigit,
    Overflow,
}

impl core::fmt::Display for IntParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("empty integer string"),
            Self::InvalidDigit => f.write_str("invalid ASCII digit"),
            Self::Overflow => f.write_str("integer overflow"),
        }
    }
}

impl core::error::Error for IntParseError {}

/// Parses an unsigned base-10 ASCII integer strictly (no sign, no whitespace).
#[inline]
pub fn parse_u64_ascii(bytes: &[u8]) -> Result<u64, IntParseError> {
    if bytes.is_empty() {
        return Err(IntParseError::Empty);
    }

    let mut acc = 0u64;
    for &b in bytes {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return Err(IntParseError::InvalidDigit);
        }

        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d)))
            .ok_or(IntParseError::Overflow)?;
    }

    Ok(acc)
}

/// Parses a signed base-10 ASCII integer strictly (optional leading `+` or `-`).
#[inline]
pub fn parse_i64_ascii(bytes: &[u8]) -> Result<i64, IntParseError> {
    let Some(&first) = bytes.first() else {
        return Err(IntParseError::Empty);
    };

    let (neg, digits) = match first {
        b'-' => (true, bytes.get(1..).unwrap_or(&[])),
        b'+' => (false, bytes.get(1..).unwrap_or(&[])),
        _ => (false, bytes),
    };

    if digits.is_empty() {
        return Err(IntParseError::InvalidDigit);
    }

    let mag = parse_u64_ascii(digits)?;
    if neg {
        if mag == (i64::MAX as u64) + 1 {
            return Ok(i64::MIN);
        }

        let pos = i64::try_from(mag).map_err(|_| IntParseError::Overflow)?;
        Ok(-pos)
    } else {
        i64::try_from(mag).map_err(|_| IntParseError::Overflow)
    }
}

/// Parses an unsigned hexadecimal ASCII integer strictly (no `0x` prefix).
#[inline]
pub fn parse_hex_u64_ascii(bytes: &[u8]) -> Result<u64, IntParseError> {
    if bytes.is_empty() {
        return Err(IntParseError::Empty);
    }

    let mut acc = 0u64;
    for &b in bytes {
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(IntParseError::InvalidDigit),
        };

        if acc > (u64::MAX >> 4) {
            return Err(IntParseError::Overflow);
        }

        acc = (acc << 4) | u64::from(nib);
    }

    Ok(acc)
}

/// Formats `bytes` as a compact binary human size (e.g., `"512 B"`, `"1.50 KiB"`, `"64.00 MiB"`).
pub fn format_byte_size(bytes: u64, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    const UNITS: [&[u8]; 5] = [b" B", b" KiB", b" MiB", b" GiB", b" TiB"];
    let saved = out.len();
    let res = (|| {
        if bytes < 1024 {
            let _ = out.put_dec_u64(bytes)?;
            let _ = out.put_slice(UNITS[0])?;
            return Ok(());
        }

        let mut shift = 10u32;
        let mut unit_idx = 1usize;
        while unit_idx + 1 < UNITS.len() && (bytes >> shift) >= 1024 {
            shift += 10;
            unit_idx += 1;
        }

        let whole = bytes >> shift;
        let mask = (1u64 << shift) - 1;
        #[allow(clippy::cast_possible_truncation)]
        let frac = ((u128::from(bytes & mask) * 100) >> shift) as u64;
        let _ = out.put_dec_u64(whole)?;
        let _ = out.put_slice(b".")?;
        if frac < 10 {
            let _ = out.put_slice(b"0")?;
        }

        let _ = out.put_dec_u64(frac)?;
        let _ = out.put_slice(UNITS.get(unit_idx).copied().unwrap_or(b" TiB"))?;
        Ok(())
    })();

    if res.is_err() {
        out.truncate(saved);
    }

    res
}

/// Formats a typed [`carbyne_time::Duration`] into a compact human-readable string
/// (`"42 ns"`, `"12.34 us"`, `"1.50 ms"`, `"3.25 s"`).
#[inline]
pub fn format_duration(
    duration: carbyne_time::Duration,
    out: &mut ByteBuf<'_>,
) -> Result<(), CapError> {
    format_duration_ns(duration.as_nanos(), out)
}

/// Formats `nanos` into a compact human-readable duration (`"42 ns"`, `"12.34 us"`, `"1.50 ms"`, `"3.25 s"`).
pub fn format_duration_ns(nanos: u64, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let saved = out.len();
    let res = (|| {
        if nanos < 1_000 {
            let _ = out.put_dec_u64(nanos)?;
            let _ = out.put_slice(b" ns")?;
            return Ok(());
        }

        let (div, suffix): (u64, &[u8]) = if nanos < 1_000_000 {
            (1_000, b" us")
        } else if nanos < 1_000_000_000 {
            (1_000_000, b" ms")
        } else {
            (1_000_000_000, b" s")
        };

        let whole = nanos / div;
        let frac = (nanos % div) * 100 / div;
        let _ = out.put_dec_u64(whole)?;
        let _ = out.put_slice(b".")?;
        if frac < 10 {
            let _ = out.put_slice(b"0")?;
        }

        let _ = out.put_dec_u64(frac)?;
        let _ = out.put_slice(suffix)?;
        Ok(())
    })();

    if res.is_err() {
        out.truncate(saved);
    }

    res
}
