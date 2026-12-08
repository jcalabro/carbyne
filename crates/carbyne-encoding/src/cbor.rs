//! RFC 8949 CBOR codec following the unified **A + B + C** pattern:
//! - **Layer A**: zero-allocation streaming [`CborReader`] and [`CborWriter`] (all 8 major types,
//!   definite + indefinite-length items, exact IEEE-754 half-precision `f16`, optional RFC 8949 §4.2
//!   Deterministic Encoding enforcement)
//! - **Layer B**: caller-`Arena` DOM [`CborValue`] (`parse_value_in` / `write_value`)
//! - **Layer C**: declarative [`cbor_struct!`] macro expanding directly into Layer A

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, FixedVec, InlineVec};
use carbyne_text::validate_utf8;

/// Default maximum nesting depth for arrays, maps, and nested tags.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Hard ceiling on nesting depth.
pub const MAX_ALLOWED_DEPTH: usize = 256;

/// CBOR major type (`0..=7`, top 3 bits of initial byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MajorType {
    Unsigned = 0,
    Negative = 1,
    Bytes = 2,
    Text = 3,
    Array = 4,
    Map = 5,
    Tag = 6,
    SimpleOrFloat = 7,
}

impl MajorType {
    #[inline]
    const fn from_initial(b: u8) -> Self {
        match b >> 5 {
            0 => Self::Unsigned,
            1 => Self::Negative,
            2 => Self::Bytes,
            3 => Self::Text,
            4 => Self::Array,
            5 => Self::Map,
            6 => Self::Tag,
            _ => Self::SimpleOrFloat,
        }
    }
}

/// Category of RFC 8949 CBOR error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CborErrorKind {
    UnexpectedEof,
    InvalidAdditionalInfo,
    InvalidSimpleValue,
    InvalidUtf8,
    IndefiniteNotAllowed,
    UnexpectedBreak,
    NonCanonical,
    MaxDepthExceeded,
    TrailingBytes,
    TypeMismatch,
    MissingField,
    DuplicateKey,
    Overflow,
    Capacity,
    Alloc,
}

/// CBOR error annotated with exact byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CborError {
    pub kind: CborErrorKind,
    pub offset: usize,
}

impl core::fmt::Display for CborError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CBOR error ({:?}) at byte {}", self.kind, self.offset)
    }
}

impl core::error::Error for CborError {}

impl CborError {
    #[must_use]
    #[inline]
    pub const fn at(kind: CborErrorKind, offset: usize) -> Self {
        Self { kind, offset }
    }
}

impl From<CapError> for CborError {
    #[inline]
    fn from(_: CapError) -> Self {
        Self::at(CborErrorKind::Capacity, 0)
    }
}

impl From<AllocError> for CborError {
    #[inline]
    fn from(_: AllocError) -> Self {
        Self::at(CborErrorKind::Alloc, 0)
    }
}

/// Parser options for [`CborReader`] and [`parse_value_in`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CborOptions {
    pub max_depth: usize,
    pub allow_indefinite: bool,

    /// Enforces RFC 8949 §4.2.1 preferred minimal argument lengths and forbids indefinite encoding.
    pub deterministic: bool,
}

impl CborOptions {
    pub const DEFAULT: Self = Self {
        max_depth: DEFAULT_MAX_DEPTH,
        allow_indefinite: true,
        deterministic: false,
    };

    pub const DETERMINISTIC: Self = Self {
        max_depth: DEFAULT_MAX_DEPTH,
        allow_indefinite: false,
        deterministic: true,
    };
}

impl Default for CborOptions {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

// =============================================================================
// IEEE-754 Half-Precision f16 Exact Conversion (RFC 8949 §3.3 & Appendix D)
// =============================================================================

/// Exact IEEE-754 binary16 (`f16`) to binary64 (`f64`) conversion (handles subnormals, `±0`, `±Inf`, `NaN`).
#[must_use]
pub fn f16_to_f64(bits: u16) -> f64 {
    let sign = u64::from(bits >> 15) << 63;
    let exp = u32::from((bits >> 10) & 0x1F);
    let mant = u32::from(bits & 0x03FF);

    if exp == 0 {
        if mant == 0 {
            return f64::from_bits(sign);
        }

        // Subnormal: value = (-1)^sign * 2^-14 * (mant / 1024) = (-1)^sign * mant * 2^-24
        let shift = mant.leading_zeros() - 21; // normalize leading 1 to bit 10
        let norm_mant = u64::from((mant << shift) & 0x03FF);
        let f64_exp = u64::from(1023u32 - 14 - shift);
        return f64::from_bits(sign | (f64_exp << 52) | (norm_mant << 42));
    }

    if exp == 31 {
        let f64_mant = u64::from(mant) << 42;
        return f64::from_bits(sign | (0x7FFu64 << 52) | f64_mant);
    }

    let f64_exp = u64::from(exp + (1023 - 15));
    let f64_mant = u64::from(mant) << 42;
    f64::from_bits(sign | (f64_exp << 52) | f64_mant)
}

/// Converts `v` to exact IEEE-754 binary16 bits if lossless (`f16_to_f64(bits).to_bits() == v.to_bits()`),
/// or canonical quiet NaN (`0x7E00`) when `v.is_nan()`.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn f64_to_f16_exact(v: f64) -> Option<u16> {
    if v.is_nan() {
        return Some(0x7E00);
    }

    let bits = v.to_bits();
    let sign = ((bits >> 48) & 0x8000) as u16;
    let exp = ((bits >> 52) & 0x7FF) as i32 - 1023;
    let mant = bits & 0x000F_FFFF_FFFF_FFFF;

    if bits.trailing_zeros() >= 63 {
        return Some(sign);
    }

    if exp == 1024 && mant == 0 {
        return Some(sign | 0x7C00);
    }

    if (-14..=15).contains(&exp) {
        if (mant & ((1u64 << 42) - 1)) != 0 {
            return None;
        }

        let h_exp = ((exp + 15).cast_unsigned() as u16) << 10;
        let h_mant = (mant >> 42) as u16;
        return Some(sign | h_exp | h_mant);
    }

    if (-24..=-15).contains(&exp) {
        let shift = (-14 - exp).cast_unsigned(); // 1..=10
        let full_mant = (1u64 << 52) | mant;
        let low_shift = 42 + shift;
        if (full_mant & ((1u64 << low_shift) - 1)) != 0 {
            return None;
        }

        let h_mant = (full_mant >> low_shift) as u16;
        return Some(sign | h_mant);
    }

    None
}

// =============================================================================
// Layer A: Streaming CborReader & CborWriter
// =============================================================================

#[derive(Debug, Clone, Copy)]
enum Arg {
    Value(u64),
    Indefinite,
}

/// Zero-allocation streaming RFC 8949 CBOR pull-parser.
#[derive(Debug, Clone)]
pub struct CborReader<'a> {
    input: &'a [u8],
    pos: usize,
    opts: CborOptions,
}

impl<'a> CborReader<'a> {
    #[must_use]
    #[inline]
    pub const fn new(input: &'a [u8]) -> Self {
        Self::with_options(input, CborOptions::DEFAULT)
    }

    #[must_use]
    #[inline]
    pub const fn with_options(input: &'a [u8], opts: CborOptions) -> Self {
        Self {
            input,
            pos: 0,
            opts,
        }
    }

    #[must_use]
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    /// Ensures no trailing bytes remain in the buffer.
    #[inline]
    pub const fn finish(&self) -> Result<(), CborError> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(CborError::at(CborErrorKind::TrailingBytes, self.pos))
        }
    }

    /// Peeks the [`MajorType`] of the next CBOR data item without consuming it.
    #[inline]
    pub fn peek_major(&self) -> Result<MajorType, CborError> {
        let &b = self
            .input
            .get(self.pos)
            .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
        Ok(MajorType::from_initial(b))
    }

    /// Peeks the raw initial byte of the next CBOR data item.
    #[inline]
    pub fn peek_initial(&self) -> Result<u8, CborError> {
        self.input
            .get(self.pos)
            .copied()
            .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))
    }

    /// Returns `true` if the next byte is the CBOR break stop code (`0xFF`).
    #[must_use]
    #[inline]
    pub fn is_break(&self) -> bool {
        self.input.get(self.pos) == Some(&0xFF)
    }

    /// Consumes a CBOR break stop code (`0xFF`).
    #[inline]
    pub fn read_break(&mut self) -> Result<(), CborError> {
        if self.input.get(self.pos) == Some(&0xFF) {
            self.pos += 1;
            Ok(())
        } else {
            Err(CborError::at(CborErrorKind::TypeMismatch, self.pos))
        }
    }

    fn read_head(&mut self) -> Result<(MajorType, u8, Arg, usize), CborError> {
        let start = self.pos;
        let &initial = self
            .input
            .get(start)
            .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, start))?;
        let major = MajorType::from_initial(initial);
        let ai = initial & 0x1F;
        self.pos = start + 1;

        if ai < 24 {
            return Ok((major, ai, Arg::Value(u64::from(ai)), start));
        }

        match ai {
            24 => {
                let &v = self
                    .input
                    .get(self.pos)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                self.pos += 1;
                if self.opts.deterministic && v < 24 && major != MajorType::SimpleOrFloat {
                    return Err(CborError::at(CborErrorKind::NonCanonical, start));
                }

                Ok((major, ai, Arg::Value(u64::from(v)), start))
            }
            25 => {
                let bytes: [u8; 2] = self
                    .input
                    .get(self.pos..self.pos + 2)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                self.pos += 2;
                let v = u16::from_be_bytes(bytes);
                if self.opts.deterministic && major != MajorType::SimpleOrFloat && v <= 0xFF {
                    return Err(CborError::at(CborErrorKind::NonCanonical, start));
                }

                Ok((major, ai, Arg::Value(u64::from(v)), start))
            }
            26 => {
                let bytes: [u8; 4] = self
                    .input
                    .get(self.pos..self.pos + 4)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                self.pos += 4;
                let v = u32::from_be_bytes(bytes);
                if self.opts.deterministic && major != MajorType::SimpleOrFloat && v <= 0xFFFF {
                    return Err(CborError::at(CborErrorKind::NonCanonical, start));
                }

                Ok((major, ai, Arg::Value(u64::from(v)), start))
            }
            27 => {
                let bytes: [u8; 8] = self
                    .input
                    .get(self.pos..self.pos + 8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                self.pos += 8;
                let v = u64::from_be_bytes(bytes);

                if self.opts.deterministic
                    && major != MajorType::SimpleOrFloat
                    && u32::try_from(v).is_ok()
                {
                    return Err(CborError::at(CborErrorKind::NonCanonical, start));
                }

                Ok((major, ai, Arg::Value(v), start))
            }
            31 => {
                if !self.opts.allow_indefinite || self.opts.deterministic {
                    return Err(CborError::at(CborErrorKind::IndefiniteNotAllowed, start));
                }

                Ok((major, ai, Arg::Indefinite, start))
            }
            _ => Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start)),
        }
    }

    /// Reads an unsigned integer (Major Type 0).
    pub fn read_u64(&mut self) -> Result<u64, CborError> {
        let (major, _, arg, start) = self.read_head()?;
        match (major, arg) {
            (MajorType::Unsigned, Arg::Value(v)) => Ok(v),
            (MajorType::Unsigned, Arg::Indefinite) => {
                Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start))
            }
            _ => Err(CborError::at(CborErrorKind::TypeMismatch, start)),
        }
    }

    /// Reads a signed integer (Major Type 0 or 1) that fits in `i64`.
    pub fn read_i64(&mut self) -> Result<i64, CborError> {
        let start = self.pos;
        let v = self.read_i128()?;
        i64::try_from(v).map_err(|_| CborError::at(CborErrorKind::Overflow, start))
    }

    /// Reads any CBOR integer (Major Type 0 or 1, full `-2^64 ..= 2^64 - 1` range).
    pub fn read_i128(&mut self) -> Result<i128, CborError> {
        let (major, _, arg, start) = self.read_head()?;
        match (major, arg) {
            (MajorType::Unsigned, Arg::Value(v)) => Ok(i128::from(v)),
            (MajorType::Negative, Arg::Value(v)) => Ok(-1 - i128::from(v)),
            (MajorType::Unsigned | MajorType::Negative, Arg::Indefinite) => {
                Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start))
            }
            _ => Err(CborError::at(CborErrorKind::TypeMismatch, start)),
        }
    }

    /// Reads a CBOR boolean (`0xF4` = false, `0xF5` = true).
    pub fn read_bool(&mut self) -> Result<bool, CborError> {
        let start = self.pos;
        let b = self.peek_initial()?;
        match b {
            0xF4 => {
                self.pos += 1;
                Ok(false)
            }
            0xF5 => {
                self.pos += 1;
                Ok(true)
            }
            _ => Err(CborError::at(CborErrorKind::TypeMismatch, start)),
        }
    }

    /// Reads a CBOR `null` (`0xF6`).
    pub fn read_null(&mut self) -> Result<(), CborError> {
        let start = self.pos;
        if self.peek_initial()? == 0xF6 {
            self.pos += 1;
            Ok(())
        } else {
            Err(CborError::at(CborErrorKind::TypeMismatch, start))
        }
    }

    /// Reads any CBOR floating-point number (`f16`, `f32`, or `f64`) as `f64`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn read_f64(&mut self) -> Result<f64, CborError> {
        let (major, ai, arg, start) = self.read_head()?;
        if major != MajorType::SimpleOrFloat {
            return Err(CborError::at(CborErrorKind::TypeMismatch, start));
        }

        match (ai, arg) {
            (25, Arg::Value(bits)) => Ok(f16_to_f64(bits as u16)),
            (26, Arg::Value(bits)) => {
                let v = f64::from(f32::from_bits(bits as u32));
                if self.opts.deterministic && f64_to_f16_exact(v).is_some() {
                    return Err(CborError::at(CborErrorKind::NonCanonical, start));
                }

                Ok(v)
            }
            (27, Arg::Value(bits)) => {
                let v = f64::from_bits(bits);
                if self.opts.deterministic {
                    let f32_v = v as f32;
                    if f64_to_f16_exact(v).is_some()
                        || (!v.is_nan() && f64::from(f32_v).to_bits() == bits)
                    {
                        return Err(CborError::at(CborErrorKind::NonCanonical, start));
                    }
                }

                Ok(v)
            }
            _ => Err(CborError::at(CborErrorKind::TypeMismatch, start)),
        }
    }

    /// Reads a definite-length byte string zero-copy (Major Type 2).
    pub fn read_bytes(&mut self) -> Result<&'a [u8], CborError> {
        let (major, _, arg, start) = self.read_head()?;
        if major != MajorType::Bytes {
            return Err(CborError::at(CborErrorKind::TypeMismatch, start));
        }

        let Arg::Value(len_u64) = arg else {
            return Err(CborError::at(CborErrorKind::IndefiniteNotAllowed, start));
        };

        let len = usize::try_from(len_u64)
            .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
        self.pos = end;
        Ok(slice)
    }

    /// Reads a definite or indefinite-length byte string into `out`.
    pub fn read_bytes_into(&mut self, out: &mut ByteBuf<'_>) -> Result<usize, CborError> {
        let saved = out.len();
        let (major, _, arg, start) = self.read_head()?;
        if major != MajorType::Bytes {
            return Err(CborError::at(CborErrorKind::TypeMismatch, start));
        }

        match arg {
            Arg::Value(len_u64) => {
                let len = usize::try_from(len_u64)
                    .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                let end = self
                    .pos
                    .checked_add(len)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                let slice = self
                    .input
                    .get(self.pos..end)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;

                if out.put_slice(slice).is_err() {
                    out.truncate(saved);
                    return Err(CborError::at(CborErrorKind::Capacity, start));
                }

                self.pos = end;
                Ok(len)
            }
            Arg::Indefinite => {
                while !self.is_break() {
                    let chunk = self.read_bytes()?;
                    if out.put_slice(chunk).is_err() {
                        out.truncate(saved);
                        return Err(CborError::at(CborErrorKind::Capacity, start));
                    }
                }

                self.read_break()?;
                Ok(out.len() - saved)
            }
        }
    }

    /// Reads a definite-length UTF-8 text string zero-copy (Major Type 3).
    pub fn read_text(&mut self) -> Result<&'a str, CborError> {
        let (major, _, arg, start) = self.read_head()?;
        if major != MajorType::Text {
            return Err(CborError::at(CborErrorKind::TypeMismatch, start));
        }

        let Arg::Value(len_u64) = arg else {
            return Err(CborError::at(CborErrorKind::IndefiniteNotAllowed, start));
        };

        let len = usize::try_from(len_u64)
            .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
        let s = validate_utf8(slice)
            .map_err(|e| CborError::at(CborErrorKind::InvalidUtf8, self.pos + e.valid_up_to))?;
        self.pos = end;
        Ok(s)
    }

    /// Reads a definite or indefinite-length UTF-8 text string into `out`.
    pub fn read_text_into(&mut self, out: &mut ByteBuf<'_>) -> Result<usize, CborError> {
        let saved = out.len();
        let (major, _, arg, start) = self.read_head()?;
        if major != MajorType::Text {
            return Err(CborError::at(CborErrorKind::TypeMismatch, start));
        }

        match arg {
            Arg::Value(len_u64) => {
                let len = usize::try_from(len_u64)
                    .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                let end = self
                    .pos
                    .checked_add(len)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                let slice = self
                    .input
                    .get(self.pos..end)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                let _ = validate_utf8(slice).map_err(|e| {
                    CborError::at(CborErrorKind::InvalidUtf8, self.pos + e.valid_up_to)
                })?;

                if out.put_slice(slice).is_err() {
                    out.truncate(saved);
                    return Err(CborError::at(CborErrorKind::Capacity, start));
                }

                self.pos = end;
                Ok(len)
            }
            Arg::Indefinite => {
                while !self.is_break() {
                    let chunk = self.read_text()?;
                    if out.put_slice(chunk.as_bytes()).is_err() {
                        out.truncate(saved);
                        return Err(CborError::at(CborErrorKind::Capacity, start));
                    }
                }

                self.read_break()?;
                Ok(out.len() - saved)
            }
        }
    }

    /// Reads an array header (Major Type 4), returning `Some(len)` or `None` if indefinite.
    pub fn begin_array(&mut self) -> Result<Option<usize>, CborError> {
        let (major, _, arg, start) = self.read_head()?;
        if major != MajorType::Array {
            return Err(CborError::at(CborErrorKind::TypeMismatch, start));
        }

        match arg {
            Arg::Value(n) => {
                let len = usize::try_from(n)
                    .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                Ok(Some(len))
            }
            Arg::Indefinite => Ok(None),
        }
    }

    /// Reads a map header (Major Type 5), returning `Some(pair_count)` or `None` if indefinite.
    pub fn begin_map(&mut self) -> Result<Option<usize>, CborError> {
        let (major, _, arg, start) = self.read_head()?;
        if major != MajorType::Map {
            return Err(CborError::at(CborErrorKind::TypeMismatch, start));
        }

        match arg {
            Arg::Value(n) => {
                let len = usize::try_from(n)
                    .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                Ok(Some(len))
            }
            Arg::Indefinite => Ok(None),
        }
    }

    /// Reads a CBOR semantic tag number (Major Type 6).
    pub fn read_tag(&mut self) -> Result<u64, CborError> {
        let (major, _, arg, start) = self.read_head()?;
        match (major, arg) {
            (MajorType::Tag, Arg::Value(tag)) => Ok(tag),
            (MajorType::Tag, Arg::Indefinite) => {
                Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start))
            }
            _ => Err(CborError::at(CborErrorKind::TypeMismatch, start)),
        }
    }

    /// Skips one complete CBOR data item, validating well-formedness & depth budget.
    pub fn skip_value(&mut self) -> Result<(), CborError> {
        self.skip_value_depth(0)
    }

    #[allow(clippy::too_many_lines)]
    fn skip_value_depth(&mut self, depth: usize) -> Result<(), CborError> {
        if depth > self.opts.max_depth.min(MAX_ALLOWED_DEPTH) {
            return Err(CborError::at(CborErrorKind::MaxDepthExceeded, self.pos));
        }

        let (major, ai, arg, start) = self.read_head()?;
        match major {
            MajorType::Unsigned | MajorType::Negative => {
                if matches!(arg, Arg::Indefinite) {
                    return Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start));
                }

                Ok(())
            }
            MajorType::Bytes => match arg {
                Arg::Value(len_u64) => {
                    let len = usize::try_from(len_u64)
                        .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                    let end = self
                        .pos
                        .checked_add(len)
                        .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                    if end > self.input.len() {
                        return Err(CborError::at(CborErrorKind::UnexpectedEof, self.pos));
                    }

                    self.pos = end;
                    Ok(())
                }
                Arg::Indefinite => {
                    while !self.is_break() {
                        let _ = self.read_bytes()?;
                    }

                    self.read_break()
                }
            },
            MajorType::Text => match arg {
                Arg::Value(len_u64) => {
                    let len = usize::try_from(len_u64)
                        .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                    let end = self
                        .pos
                        .checked_add(len)
                        .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                    let slice = self
                        .input
                        .get(self.pos..end)
                        .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, self.pos))?;
                    let _ = validate_utf8(slice).map_err(|e| {
                        CborError::at(CborErrorKind::InvalidUtf8, self.pos + e.valid_up_to)
                    })?;

                    self.pos = end;
                    Ok(())
                }
                Arg::Indefinite => {
                    while !self.is_break() {
                        let _ = self.read_text()?;
                    }

                    self.read_break()
                }
            },
            MajorType::Array => match arg {
                Arg::Value(n) => {
                    let count = usize::try_from(n)
                        .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                    for _ in 0..count {
                        self.skip_value_depth(depth + 1)?;
                    }

                    Ok(())
                }
                Arg::Indefinite => {
                    while !self.is_break() {
                        self.skip_value_depth(depth + 1)?;
                    }

                    self.read_break()
                }
            },
            MajorType::Map => match arg {
                Arg::Value(n) => {
                    let count = usize::try_from(n)
                        .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                    for _ in 0..count {
                        self.skip_value_depth(depth + 1)?;
                        self.skip_value_depth(depth + 1)?;
                    }

                    Ok(())
                }
                Arg::Indefinite => {
                    while !self.is_break() {
                        self.skip_value_depth(depth + 1)?;
                        if self.is_break() {
                            return Err(CborError::at(CborErrorKind::UnexpectedBreak, self.pos));
                        }

                        self.skip_value_depth(depth + 1)?;
                    }

                    self.read_break()
                }
            },
            MajorType::Tag => {
                if matches!(arg, Arg::Indefinite) {
                    return Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start));
                }

                self.skip_value_depth(depth + 1)
            }
            MajorType::SimpleOrFloat => {
                if ai == 31 {
                    return Err(CborError::at(CborErrorKind::UnexpectedBreak, start));
                }

                if ai == 24
                    && let Arg::Value(v) = arg
                    && v < 32
                {
                    return Err(CborError::at(CborErrorKind::InvalidSimpleValue, start));
                }

                Ok(())
            }
        }
    }
}

/// Zero-allocation streaming RFC 8949 CBOR writer into [`ByteBuf`].
#[derive(Debug)]
pub struct CborWriter<'a, 'b> {
    out: &'a mut ByteBuf<'b>,
}

impl<'a, 'b> CborWriter<'a, 'b> {
    #[must_use]
    #[inline]
    pub const fn new(out: &'a mut ByteBuf<'b>) -> Self {
        Self { out }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn write_head(&mut self, major: MajorType, val: u64) -> Result<(), CborError> {
        let prefix = (major as u8) << 5;
        if val < 24 {
            self.out.put_u8(prefix | (val as u8))?;
        } else if u8::try_from(val).is_ok() {
            let _ = self.out.put_slice(&[prefix | 0x18, val as u8])?;
        } else if u16::try_from(val).is_ok() {
            let b = (val as u16).to_be_bytes();
            let _ = self.out.put_slice(&[prefix | 0x19, b[0], b[1]])?;
        } else if u32::try_from(val).is_ok() {
            let b = (val as u32).to_be_bytes();
            let _ = self
                .out
                .put_slice(&[prefix | 0x1A, b[0], b[1], b[2], b[3]])?;
        } else {
            let b = val.to_be_bytes();
            let _ = self.out.put_slice(&[
                prefix | 0x1B,
                b[0],
                b[1],
                b[2],
                b[3],
                b[4],
                b[5],
                b[6],
                b[7],
            ])?;
        }

        Ok(())
    }

    #[inline]
    pub fn write_u64(&mut self, v: u64) -> Result<(), CborError> {
        self.write_head(MajorType::Unsigned, v)
    }

    #[inline]
    pub fn write_negative_raw(&mut self, n: u64) -> Result<(), CborError> {
        self.write_head(MajorType::Negative, n)
    }

    #[inline]
    pub fn write_i64(&mut self, v: i64) -> Result<(), CborError> {
        if v >= 0 {
            self.write_head(MajorType::Unsigned, v.cast_unsigned())
        } else {
            // `-1 - v == -(v + 1)` without overflow even for `i64::MIN`.
            let n = (-1i64).wrapping_sub(v).cast_unsigned();
            self.write_head(MajorType::Negative, n)
        }
    }

    #[inline]
    pub fn write_i128(&mut self, v: i128) -> Result<(), CborError> {
        if v >= 0 {
            let u = u64::try_from(v).map_err(|_| CborError::at(CborErrorKind::Overflow, 0))?;
            self.write_head(MajorType::Unsigned, u)
        } else {
            let n = u64::try_from(-1 - v).map_err(|_| CborError::at(CborErrorKind::Overflow, 0))?;
            self.write_head(MajorType::Negative, n)
        }
    }

    #[inline]
    pub fn write_bool(&mut self, v: bool) -> Result<(), CborError> {
        self.out.put_u8(if v { 0xF5 } else { 0xF4 })?;
        Ok(())
    }

    #[inline]
    pub fn write_null(&mut self) -> Result<(), CborError> {
        self.out.put_u8(0xF6)?;
        Ok(())
    }

    #[inline]
    pub fn write_undefined(&mut self) -> Result<(), CborError> {
        self.out.put_u8(0xF7)?;
        Ok(())
    }

    #[inline]
    pub fn write_simple(&mut self, v: u8) -> Result<(), CborError> {
        if v < 24 {
            self.out.put_u8(0xE0 | v)?;
        } else if v >= 32 {
            let _ = self.out.put_slice(&[0xF8, v])?;
        } else {
            return Err(CborError::at(CborErrorKind::InvalidSimpleValue, 0));
        }

        Ok(())
    }

    #[inline]
    pub fn write_f16_bits(&mut self, bits: u16) -> Result<(), CborError> {
        let b = bits.to_be_bytes();
        let _ = self.out.put_slice(&[0xF9, b[0], b[1]])?;
        Ok(())
    }

    #[inline]
    pub fn write_f32(&mut self, v: f32) -> Result<(), CborError> {
        let b = v.to_be_bytes();
        let _ = self.out.put_slice(&[0xFA, b[0], b[1], b[2], b[3]])?;
        Ok(())
    }

    #[inline]
    pub fn write_f64(&mut self, v: f64) -> Result<(), CborError> {
        let b = v.to_be_bytes();
        let _ = self
            .out
            .put_slice(&[0xFB, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])?;
        Ok(())
    }

    /// Writes `v` using RFC 8949 §4.2.1 preferred shortest lossless float encoding (`f16`, `f32`, or `f64`).
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn write_f64_preferred(&mut self, v: f64) -> Result<(), CborError> {
        if let Some(h) = f64_to_f16_exact(v) {
            return self.write_f16_bits(h);
        }

        let f32_v = v as f32;
        if f64::from(f32_v).to_bits() == v.to_bits() {
            return self.write_f32(f32_v);
        }

        self.write_f64(v)
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CborError> {
        let saved = self.out.len();
        if self
            .write_head(MajorType::Bytes, bytes.len() as u64)
            .is_err()
            || self.out.put_slice(bytes).is_err()
        {
            self.out.truncate(saved);
            return Err(CborError::at(CborErrorKind::Capacity, 0));
        }

        Ok(())
    }

    pub fn write_text(&mut self, s: &str) -> Result<(), CborError> {
        let saved = self.out.len();
        if self.write_head(MajorType::Text, s.len() as u64).is_err()
            || self.out.put_slice(s.as_bytes()).is_err()
        {
            self.out.truncate(saved);
            return Err(CborError::at(CborErrorKind::Capacity, 0));
        }

        Ok(())
    }

    #[inline]
    pub fn write_tag(&mut self, tag: u64) -> Result<(), CborError> {
        self.write_head(MajorType::Tag, tag)
    }

    #[inline]
    pub fn begin_array(&mut self, len: usize) -> Result<(), CborError> {
        self.write_head(MajorType::Array, len as u64)
    }

    #[inline]
    pub fn begin_map(&mut self, pair_count: usize) -> Result<(), CborError> {
        self.write_head(MajorType::Map, pair_count as u64)
    }

    #[inline]
    pub fn begin_indefinite_array(&mut self) -> Result<(), CborError> {
        self.out.put_u8(0x9F)?;
        Ok(())
    }

    #[inline]
    pub fn begin_indefinite_map(&mut self) -> Result<(), CborError> {
        self.out.put_u8(0xBF)?;
        Ok(())
    }

    #[inline]
    pub fn write_break(&mut self) -> Result<(), CborError> {
        self.out.put_u8(0xFF)?;
        Ok(())
    }
}

// =============================================================================
// Layer B: Caller-Arena DOM (`CborValue`)
// =============================================================================

/// Caller-`Arena` CBOR DOM value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CborValue<'a> {
    Unsigned(u64),

    /// Represents `-1 - n` (covers full RFC 8949 Major Type 1 range down to `-2^64`).
    Negative(u64),

    Bytes(&'a [u8]),
    Text(&'a str),
    Array(&'a [Self]),
    Map(&'a [(Self, Self)]),
    Tag(u64, &'a Self),
    Bool(bool),
    Null,
    Undefined,
    Simple(u8),
    Float(f64),
}

impl<'a> CborValue<'a> {
    #[must_use]
    #[inline]
    pub const fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Unsigned(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Unsigned(v) => i64::try_from(v).ok(),
            Self::Negative(n) => i64::try_from(-1i128 - i128::from(n)).ok(),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_str(&self) -> Option<&'a str> {
        match *self {
            Self::Text(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> Option<&'a [u8]> {
        match *self {
            Self::Bytes(b) => Some(b),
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
    pub const fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Float(f) => Some(f),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_array(&self) -> Option<&'a [Self]> {
        match *self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn as_map(&self) -> Option<&'a [(Self, Self)]> {
        match *self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    /// Looks up a text key in a `CborValue::Map`.
    #[must_use]
    pub fn get_text(&self, key: &str) -> Option<&'a Self> {
        let Self::Map(pairs) = *self else {
            return None;
        };

        for (k, v) in pairs {
            if let Self::Text(ks) = *k
                && ks == key
            {
                return Some(v);
            }
        }

        None
    }
}

/// Parses a complete CBOR document into `arena` using `scratch` for intermediate collection frames.
pub fn parse_value_in<'a>(
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
    input: &'a [u8],
    opts: CborOptions,
) -> Result<CborValue<'a>, CborError> {
    let mut reader = CborReader::with_options(input, opts);
    let val = parse_item_in(arena, scratch, &mut reader, 0)?;
    reader.finish()?;
    Ok(val)
}

#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
fn parse_item_in<'a>(
    arena: &mut Arena<'a>,
    scratch: &mut Arena<'_>,
    r: &mut CborReader<'a>,
    depth: usize,
) -> Result<CborValue<'a>, CborError> {
    if depth > r.opts.max_depth.min(MAX_ALLOWED_DEPTH) {
        return Err(CborError::at(CborErrorKind::MaxDepthExceeded, r.pos));
    }

    let (major, ai, arg, start) = r.read_head()?;
    match major {
        MajorType::Unsigned => match arg {
            Arg::Value(v) => Ok(CborValue::Unsigned(v)),
            Arg::Indefinite => Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start)),
        },
        MajorType::Negative => match arg {
            Arg::Value(v) => Ok(CborValue::Negative(v)),
            Arg::Indefinite => Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start)),
        },
        MajorType::Bytes => match arg {
            Arg::Value(len_u64) => {
                let len = usize::try_from(len_u64)
                    .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                let end = r
                    .pos
                    .checked_add(len)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, r.pos))?;
                let slice = r
                    .input
                    .get(r.pos..end)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, r.pos))?;
                r.pos = end;
                Ok(CborValue::Bytes(slice))
            }
            Arg::Indefinite => {
                // Measure total chunk length first using a cloned reader, then copy once into `arena`.
                let mut probe = r.clone();
                let mut total = 0usize;
                while !probe.is_break() {
                    total = total
                        .checked_add(probe.read_bytes()?.len())
                        .ok_or_else(|| CborError::at(CborErrorKind::Overflow, start))?;
                }

                probe.read_break()?;
                let mut buf = ByteBuf::new_in(arena, total)?;
                while !r.is_break() {
                    let chunk = r.read_bytes()?;
                    let _ = buf.put_slice(chunk)?;
                }

                r.read_break()?;
                Ok(CborValue::Bytes(buf.into_slice()))
            }
        },
        MajorType::Text => match arg {
            Arg::Value(len_u64) => {
                let len = usize::try_from(len_u64)
                    .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                let end = r
                    .pos
                    .checked_add(len)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, r.pos))?;
                let slice = r
                    .input
                    .get(r.pos..end)
                    .ok_or_else(|| CborError::at(CborErrorKind::UnexpectedEof, r.pos))?;
                let s = validate_utf8(slice).map_err(|e| {
                    CborError::at(CborErrorKind::InvalidUtf8, r.pos + e.valid_up_to)
                })?;

                r.pos = end;
                Ok(CborValue::Text(s))
            }
            Arg::Indefinite => {
                let mut probe = r.clone();
                let mut total = 0usize;
                while !probe.is_break() {
                    total = total
                        .checked_add(probe.read_text()?.len())
                        .ok_or_else(|| CborError::at(CborErrorKind::Overflow, start))?;
                }

                probe.read_break()?;
                let mut buf = ByteBuf::new_in(arena, total)?;
                while !r.is_break() {
                    let chunk = r.read_text()?;
                    let _ = buf.put_slice(chunk.as_bytes())?;
                }

                r.read_break()?;
                let s = validate_utf8(buf.into_slice())
                    .map_err(|_| CborError::at(CborErrorKind::InvalidUtf8, start))?;
                Ok(CborValue::Text(s))
            }
        },
        MajorType::Array => {
            let count = match arg {
                Arg::Value(n) => {
                    let c = usize::try_from(n)
                        .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                    // Prevent bogus huge allocations on truncated headers (each item >= 1 byte).
                    if c > r.remaining() {
                        return Err(CborError::at(CborErrorKind::UnexpectedEof, start));
                    }

                    c
                }
                Arg::Indefinite => {
                    let mut probe = r.clone();
                    let mut c = 0usize;
                    while !probe.is_break() {
                        probe.skip_value_depth(depth + 1)?;
                        c += 1;
                    }

                    probe.read_break()?;
                    c
                }
            };

            let mut sc = scratch.checkpoint();
            let mut tmp = FixedVec::<CborValue<'a>>::new_in(&mut sc, count)?;
            for _ in 0..count {
                let item = parse_item_in(arena, &mut sc, r, depth + 1)?;
                let _ = tmp.try_push(item);
            }

            if matches!(arg, Arg::Indefinite) {
                r.read_break()?;
            }

            let mut dst = FixedVec::<CborValue<'a>>::new_in(arena, count)?;
            let _ = dst.try_extend_copied(tmp.as_slice());
            Ok(CborValue::Array(dst.into_slice()))
        }
        MajorType::Map => {
            let count = match arg {
                Arg::Value(n) => {
                    let c = usize::try_from(n)
                        .map_err(|_| CborError::at(CborErrorKind::UnexpectedEof, start))?;
                    if c.saturating_mul(2) > r.remaining() {
                        return Err(CborError::at(CborErrorKind::UnexpectedEof, start));
                    }

                    c
                }
                Arg::Indefinite => {
                    let mut probe = r.clone();
                    let mut c = 0usize;
                    while !probe.is_break() {
                        probe.skip_value_depth(depth + 1)?;
                        if probe.is_break() {
                            return Err(CborError::at(CborErrorKind::UnexpectedBreak, probe.pos));
                        }

                        probe.skip_value_depth(depth + 1)?;
                        c += 1;
                    }

                    probe.read_break()?;
                    c
                }
            };

            let mut sc = scratch.checkpoint();
            let mut tmp = FixedVec::<(CborValue<'a>, CborValue<'a>)>::new_in(&mut sc, count)?;
            let mut prev_key_bytes: Option<&'a [u8]> = None;

            for _ in 0..count {
                let key_start = r.pos;
                let k = parse_item_in(arena, &mut sc, r, depth + 1)?;
                let key_end = r.pos;

                if r.opts.deterministic {
                    let key_wire = r.input.get(key_start..key_end).unwrap_or(&[]);
                    if let Some(prev) = prev_key_bytes
                        && prev >= key_wire
                    {
                        return Err(CborError::at(CborErrorKind::NonCanonical, key_start));
                    }

                    prev_key_bytes = Some(key_wire);
                }

                let v = parse_item_in(arena, &mut sc, r, depth + 1)?;
                let _ = tmp.try_push((k, v));
            }

            if matches!(arg, Arg::Indefinite) {
                r.read_break()?;
            }

            let mut dst = FixedVec::<(CborValue<'a>, CborValue<'a>)>::new_in(arena, count)?;
            let _ = dst.try_extend_copied(tmp.as_slice());
            Ok(CborValue::Map(dst.into_slice()))
        }
        MajorType::Tag => {
            let Arg::Value(tag) = arg else {
                return Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start));
            };

            let inner = parse_item_in(arena, scratch, r, depth + 1)?;
            let boxed = arena.alloc_val(inner)?;
            Ok(CborValue::Tag(tag, boxed))
        }
        MajorType::SimpleOrFloat => match (ai, arg) {
            (20, _) => Ok(CborValue::Bool(false)),
            (21, _) => Ok(CborValue::Bool(true)),
            (22, _) => Ok(CborValue::Null),
            (23, _) => Ok(CborValue::Undefined),
            (0..=19, _) => Ok(CborValue::Simple(ai)),
            (24, Arg::Value(v)) if v >= 32 => Ok(CborValue::Simple(v as u8)),
            (24, _) => Err(CborError::at(CborErrorKind::InvalidSimpleValue, start)),
            (25, Arg::Value(bits)) => Ok(CborValue::Float(f16_to_f64(bits as u16))),
            (26, Arg::Value(bits)) => {
                let v = f64::from(f32::from_bits(bits as u32));
                if r.opts.deterministic && f64_to_f16_exact(v).is_some() {
                    return Err(CborError::at(CborErrorKind::NonCanonical, start));
                }

                Ok(CborValue::Float(v))
            }
            (27, Arg::Value(bits)) => {
                let v = f64::from_bits(bits);
                if r.opts.deterministic {
                    let f32_v = v as f32;
                    if f64_to_f16_exact(v).is_some()
                        || (!v.is_nan() && f64::from(f32_v).to_bits() == bits)
                    {
                        return Err(CborError::at(CborErrorKind::NonCanonical, start));
                    }
                }

                Ok(CborValue::Float(v))
            }
            (31, _) => Err(CborError::at(CborErrorKind::UnexpectedBreak, start)),
            _ => Err(CborError::at(CborErrorKind::InvalidAdditionalInfo, start)),
        },
    }
}

/// Writes a Layer B [`CborValue`] into `w`.
pub fn write_value(val: &CborValue<'_>, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
    match *val {
        CborValue::Unsigned(u) => w.write_u64(u),
        CborValue::Negative(n) => w.write_negative_raw(n),
        CborValue::Bytes(b) => w.write_bytes(b),
        CborValue::Text(s) => w.write_text(s),
        CborValue::Array(items) => {
            w.begin_array(items.len())?;
            for item in items {
                write_value(item, w)?;
            }

            Ok(())
        }
        CborValue::Map(pairs) => {
            w.begin_map(pairs.len())?;
            for (k, v) in pairs {
                write_value(k, w)?;
                write_value(v, w)?;
            }

            Ok(())
        }
        CborValue::Tag(tag, inner) => {
            w.write_tag(tag)?;
            write_value(inner, w)
        }
        CborValue::Bool(b) => w.write_bool(b),
        CborValue::Null => w.write_null(),
        CborValue::Undefined => w.write_undefined(),
        CborValue::Simple(s) => w.write_simple(s),
        CborValue::Float(f) => w.write_f64_preferred(f),
    }
}

/// Writes a Layer B [`CborValue`] in RFC 8949 §4.2.1 Deterministic CBOR form.
///
/// Uses minimal arguments, preferred floats, definite lengths, and maps sorted by
/// bytewise lexicographic order of encoded keys (rejecting duplicate keys).
pub fn write_value_deterministic(
    val: &CborValue<'_>,
    out: &mut ByteBuf<'_>,
    scratch: &mut Arena<'_>,
) -> Result<(), CborError> {
    let mut w = CborWriter::new(out);
    write_value_det_inner(val, &mut w, scratch)
}

fn write_value_det_inner(
    val: &CborValue<'_>,
    w: &mut CborWriter<'_, '_>,
    scratch: &mut Arena<'_>,
) -> Result<(), CborError> {
    match *val {
        CborValue::Unsigned(u) => w.write_u64(u),
        CborValue::Negative(n) => w.write_negative_raw(n),
        CborValue::Bytes(b) => w.write_bytes(b),
        CborValue::Text(s) => w.write_text(s),
        CborValue::Array(items) => {
            w.begin_array(items.len())?;
            for item in items {
                write_value_det_inner(item, w, scratch)?;
            }

            Ok(())
        }
        CborValue::Map(pairs) => {
            w.begin_map(pairs.len())?;
            if pairs.is_empty() {
                return Ok(());
            }

            let mut sc = scratch.checkpoint();
            // Encode each key into a scratch arena buffer to sort by wire bytes (RFC 8949 §4.2.1).
            let mut entries = FixedVec::<(usize, usize, usize)>::new_in(&mut sc, pairs.len())?;
            let key_buf_cap = pairs
                .len()
                .saturating_mul(64)
                .max(512)
                .min(sc.remaining() / 2);
            let mut key_buf = ByteBuf::new_in(&mut sc, key_buf_cap)?;

            for (idx, (k, _)) in pairs.iter().enumerate() {
                let start = key_buf.len();
                {
                    let mut kw = CborWriter::new(&mut key_buf);
                    write_value_det_inner(k, &mut kw, &mut sc)?;
                }

                let end = key_buf.len();
                let _ = entries.try_push((start, end, idx));
            }

            let all_keys = key_buf.as_bytes();
            // Insertion sort on encoded key slices (fast & deterministic, zero alloc).
            let slice = entries.as_mut_slice();
            for i in 1..slice.len() {
                let mut j = i;
                while j > 0 {
                    if let (Some(&(a0, a1, _)), Some(&(b0, b1, _))) =
                        (slice.get(j - 1), slice.get(j))
                        && all_keys.get(a0..a1) > all_keys.get(b0..b1)
                    {
                        slice.swap(j - 1, j);
                        j -= 1;
                        continue;
                    }

                    break;
                }
            }

            for i in 1..slice.len() {
                if let (Some(&(a0, a1, _)), Some(&(b0, b1, _))) = (slice.get(i - 1), slice.get(i))
                    && all_keys.get(a0..a1) == all_keys.get(b0..b1)
                {
                    return Err(CborError::at(CborErrorKind::DuplicateKey, 0));
                }
            }

            for &(start, end, idx) in slice.iter() {
                if let Some(kbytes) = all_keys.get(start..end) {
                    let _ = w.out.put_slice(kbytes)?;
                }

                if let Some((_, v)) = pairs.get(idx) {
                    write_value_det_inner(v, w, &mut sc)?;
                }
            }

            Ok(())
        }
        CborValue::Tag(tag, inner) => {
            w.write_tag(tag)?;
            write_value_det_inner(inner, w, scratch)
        }
        CborValue::Bool(b) => w.write_bool(b),
        CborValue::Null => w.write_null(),
        CborValue::Undefined => w.write_undefined(),
        CborValue::Simple(s) => w.write_simple(s),
        CborValue::Float(f) => w.write_f64_preferred(f),
    }
}

// =============================================================================
// Layer C: Declarative Typed CBOR Traits & `cbor_struct!` Macro
// =============================================================================

pub trait CborEncode {
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError>;
}

pub trait CborDecode<'a>: Sized {
    fn cbor_decode(r: &mut CborReader<'a>) -> Result<Self, CborError>;

    #[must_use]
    #[inline]
    fn cbor_missing_default() -> Option<Self> {
        None
    }
}

impl CborEncode for bool {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.write_bool(*self)
    }
}

impl CborDecode<'_> for bool {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'_>) -> Result<Self, CborError> {
        r.read_bool()
    }
}

impl CborEncode for u64 {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.write_u64(*self)
    }
}

impl CborDecode<'_> for u64 {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'_>) -> Result<Self, CborError> {
        r.read_u64()
    }
}

impl CborEncode for u32 {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.write_u64(u64::from(*self))
    }
}

impl CborDecode<'_> for u32 {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'_>) -> Result<Self, CborError> {
        let pos = r.position();
        Self::try_from(r.read_u64()?).map_err(|_| CborError::at(CborErrorKind::Overflow, pos))
    }
}

impl CborEncode for i64 {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.write_i64(*self)
    }
}

impl CborDecode<'_> for i64 {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'_>) -> Result<Self, CborError> {
        r.read_i64()
    }
}

impl CborEncode for f64 {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.write_f64_preferred(*self)
    }
}

impl CborDecode<'_> for f64 {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'_>) -> Result<Self, CborError> {
        r.read_f64()
    }
}

impl CborEncode for &str {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.write_text(self)
    }
}

impl<'a> CborDecode<'a> for &'a str {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'a>) -> Result<Self, CborError> {
        r.read_text()
    }
}

impl CborEncode for &[u8] {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.write_bytes(self)
    }
}

impl<'a> CborDecode<'a> for &'a [u8] {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'a>) -> Result<Self, CborError> {
        r.read_bytes()
    }
}

impl<const N: usize> CborEncode for InlineStr<N> {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.write_text(self.as_str())
    }
}

impl<const N: usize> CborDecode<'_> for InlineStr<N> {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'_>) -> Result<Self, CborError> {
        let pos = r.position();
        let s = r.read_text()?;
        Self::try_from_str(s).map_err(|_| CborError::at(CborErrorKind::Capacity, pos))
    }
}

impl<T: CborEncode> CborEncode for Option<T> {
    #[inline]
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        match self {
            Some(v) => v.cbor_encode(w),
            None => w.write_null(),
        }
    }
}

impl<'a, T: CborDecode<'a>> CborDecode<'a> for Option<T> {
    #[inline]
    fn cbor_decode(r: &mut CborReader<'a>) -> Result<Self, CborError> {
        if r.peek_initial()? == 0xF6 {
            r.read_null()?;
            Ok(None)
        } else {
            Ok(Some(T::cbor_decode(r)?))
        }
    }

    #[inline]
    fn cbor_missing_default() -> Option<Self> {
        Some(None)
    }
}

impl<T: CborEncode, const N: usize> CborEncode for InlineVec<T, N> {
    fn cbor_encode(&self, w: &mut CborWriter<'_, '_>) -> Result<(), CborError> {
        w.begin_array(self.len())?;
        for item in self.as_slice() {
            item.cbor_encode(w)?;
        }

        Ok(())
    }
}

impl<'a, T: CborDecode<'a>, const N: usize> CborDecode<'a> for InlineVec<T, N> {
    fn cbor_decode(r: &mut CborReader<'a>) -> Result<Self, CborError> {
        let mut out = Self::new();
        if let Some(len) = r.begin_array()? {
            for _ in 0..len {
                let pos = r.position();
                let item = T::cbor_decode(r)?;
                if out.try_push(item).is_err() {
                    return Err(CborError::at(CborErrorKind::Capacity, pos));
                }
            }
        } else {
            while !r.is_break() {
                let pos = r.position();
                let item = T::cbor_decode(r)?;
                if out.try_push(item).is_err() {
                    return Err(CborError::at(CborErrorKind::Capacity, pos));
                }
            }

            r.read_break()?;
        }

        Ok(out)
    }
}

/// Encodes `value` directly into `out` via Layer C [`CborEncode`].
#[inline]
pub fn to_byte_buf<T: CborEncode>(value: &T, out: &mut ByteBuf<'_>) -> Result<(), CborError> {
    let mut w = CborWriter::new(out);
    value.cbor_encode(&mut w)
}

/// Decodes a complete CBOR document from `input` via Layer C [`CborDecode`].
#[inline]
pub fn from_bytes<'a, T: CborDecode<'a>>(input: &'a [u8]) -> Result<T, CborError> {
    let mut r = CborReader::new(input);
    let val = T::cbor_decode(&mut r)?;
    r.finish()?;
    Ok(val)
}

/// Declarative Layer C `macro_rules!` generating zero-alloc [`CborEncode`] and [`CborDecode`]
/// implementations expanding directly into Layer A [`CborWriter`] / [`CborReader`] calls.
#[macro_export]
macro_rules! cbor_struct {
    (@key $field:ident) => {
        stringify!($field)
    };
    (@key $field:ident => $wire_name:literal) => {
        $wire_name
    };
    (@count) => { 0usize };
    (@count $head:ident $(, $tail:ident)*) => { 1usize + $crate::cbor_struct!(@count $($tail),*) };
    (
        $name:ident {
            $( $field:ident : $ty:ty $( => $wire_name:literal )? ),* $(,)?
        }
    ) => {
        impl $crate::cbor::CborEncode for $name {
            fn cbor_encode(
                &self,
                w: &mut $crate::cbor::CborWriter<'_, '_>,
            ) -> core::result::Result<(), $crate::cbor::CborError> {
                w.begin_map($crate::cbor_struct!(@count $($field),*))?;
                $(
                    w.write_text($crate::cbor_struct!(@key $field $( => $wire_name )?))?;
                    <$ty as $crate::cbor::CborEncode>::cbor_encode(&self.$field, w)?;
                )*
                core::result::Result::Ok(())
            }
        }

        impl<'a> $crate::cbor::CborDecode<'a> for $name {
            fn cbor_decode(
                r: &mut $crate::cbor::CborReader<'a>,
            ) -> core::result::Result<Self, $crate::cbor::CborError> {
                let map_start = r.position();
                let pair_count = r.begin_map()?;
                $(
                    let mut $field: core::option::Option<$ty> = core::option::Option::None;
                )*
                let mut seen = 0usize;
                loop {
                    if let core::option::Option::Some(limit) = pair_count {
                        if seen >= limit {
                            break;
                        }
                    } else if r.is_break() {
                        r.read_break()?;
                        break;
                    }
                    seen += 1;
                    let key_pos = r.position();
                    let key = r.read_text()?;
                    match key {
                        $(
                            $crate::cbor_struct!(@key $field $( => $wire_name )?) => {
                                if $field.is_some() {
                                    return core::result::Result::Err($crate::cbor::CborError::at(
                                        $crate::cbor::CborErrorKind::DuplicateKey,
                                        key_pos,
                                    ));
                                }
                                $field = core::option::Option::Some(
                                    <$ty as $crate::cbor::CborDecode<'a>>::cbor_decode(r)?
                                );
                            }
                        )*
                        _ => {
                            r.skip_value()?;
                        }
                    }
                }
                core::result::Result::Ok(Self {
                    $(
                        $field: match $field {
                            core::option::Option::Some(v) => v,
                            core::option::Option::None => {
                                <$ty as $crate::cbor::CborDecode<'a>>::cbor_missing_default()
                                    .ok_or_else(|| $crate::cbor::CborError::at(
                                        $crate::cbor::CborErrorKind::MissingField,
                                        map_start,
                                    ))?
                            }
                        },
                    )*
                })
            }
        }
    };
}
