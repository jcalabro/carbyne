//! Deterministic, explicit-capability `Uuid` (RFC 9562 v4 & v7) and `Ulid` identifiers.
//!
//! Neither type reads ambient clocks or entropy; callers pass explicit `UnixTimestamp` and
//! `&mut impl RngCore` so every generated ID is 100% replayable under `carbyne-sim`.

use core::fmt;

use carbyne_bytes::{ByteBuf, HEX_LOWER_LUT};
use carbyne_collections::CapError;
use carbyne_time::UnixTimestamp;

use crate::RngCore;

/// Error returned when parsing a [`Uuid`] or [`Ulid`] string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdParseError {
    InvalidLength,
    InvalidCharacter,
    Overflow,
}

impl fmt::Display for IdParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid identifier length"),
            Self::InvalidCharacter => f.write_str("invalid character in identifier"),
            Self::Overflow => f.write_str("identifier value overflow"),
        }
    }
}

impl core::error::Error for IdParseError {}

impl core::str::FromStr for Uuid {
    type Err = IdParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl core::str::FromStr for Ulid {
    type Err = IdParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

// =============================================================================
// UUID (RFC 9562: v4 random & v7 Unix-time-ordered)
// =============================================================================

/// 128-bit Universally Unique Identifier (RFC 9562).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Uuid([u8; 16]);

const _: () = assert!(size_of::<Uuid>() == 16);

impl Uuid {
    /// The nil UUID (`00000000-0000-0000-0000-000000000000`).
    pub const NIL: Self = Self([0u8; 16]);

    /// The max UUID (`ffffffff-ffff-ffff-ffff-ffffffffffff`).
    pub const MAX: Self = Self([0xFFu8; 16]);

    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    #[must_use]
    #[inline]
    pub const fn to_u128(self) -> u128 {
        u128::from_be_bytes(self.0)
    }

    #[must_use]
    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self(v.to_be_bytes())
    }

    /// Returns the 4-bit RFC 9562 version field (`4`, `7`, etc.).
    #[must_use]
    #[inline]
    pub const fn version(self) -> u8 {
        self.0[6] >> 4
    }

    /// Generates an RFC 9562 version-4 random UUID from explicit `rng`.
    #[must_use]
    #[inline]
    pub fn new_v4(rng: &mut impl RngCore) -> Self {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        bytes[6] = (bytes[6] & 0x0F) | 0x40; // version 4
        bytes[8] = (bytes[8] & 0x3F) | 0x80; // RFC 4122/9562 variant `10xx`
        Self(bytes)
    }

    /// Generates an RFC 9562 version-7 time-ordered UUID from explicit `(ts, rng)`.
    #[must_use]
    #[inline]
    pub fn new_v7(ts: UnixTimestamp, rng: &mut impl RngCore) -> Self {
        let ms = unix_ts_to_u48_ms(ts);
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        let ms_be = ms.to_be_bytes();
        bytes[0] = ms_be[2];
        bytes[1] = ms_be[3];
        bytes[2] = ms_be[4];
        bytes[3] = ms_be[5];
        bytes[4] = ms_be[6];
        bytes[5] = ms_be[7];
        bytes[6] = (bytes[6] & 0x0F) | 0x70; // version 7
        bytes[8] = (bytes[8] & 0x3F) | 0x80; // variant `10xx`
        Self(bytes)
    }

    /// Generates a strictly monotonic `UUIDv7` relative to `prev` even within the same millisecond.
    ///
    /// Returns `None` if `prev` is not a version-7 UUID or if the 48-bit timestamp + 74-bit counter
    /// is completely exhausted.
    #[must_use]
    pub fn new_v7_monotonic(ts: UnixTimestamp, prev: Self, rng: &mut impl RngCore) -> Option<Self> {
        if prev.version() != 7 {
            return None;
        }

        let candidate = Self::new_v7(ts, rng);
        if candidate > prev {
            return Some(candidate);
        }

        // Increment 12-bit rand_a + 62-bit rand_b while preserving version/variant bits.
        let prev_ms = prev.timestamp_ms_v7();
        let rand_a = u16::from_be_bytes([prev.0[6] & 0x0F, prev.0[7]]);
        let mut rand_b_bytes = [0u8; 8];
        rand_b_bytes.copy_from_slice(&prev.0[8..16]);
        rand_b_bytes[0] &= 0x3F;
        let rand_b = u64::from_be_bytes(rand_b_bytes);

        let (next_ms, next_a, next_b) = if rand_b < ((1u64 << 62) - 1) {
            (prev_ms, rand_a, rand_b + 1)
        } else if rand_a < 0x0FFF {
            (prev_ms, rand_a + 1, 0)
        } else if prev_ms < 0xFFFF_FFFF_FFFF {
            (prev_ms + 1, 0, 0)
        } else {
            return None;
        };

        let mut bytes = [0u8; 16];
        let ms_be = next_ms.to_be_bytes();
        bytes[0] = ms_be[2];
        bytes[1] = ms_be[3];
        bytes[2] = ms_be[4];
        bytes[3] = ms_be[5];
        bytes[4] = ms_be[6];
        bytes[5] = ms_be[7];
        let a_be = next_a.to_be_bytes();
        bytes[6] = (a_be[0] & 0x0F) | 0x70;
        bytes[7] = a_be[1];
        let b_be = next_b.to_be_bytes();
        bytes[8] = (b_be[0] & 0x3F) | 0x80;
        bytes[9] = b_be[1];
        bytes[10] = b_be[2];
        bytes[11] = b_be[3];
        bytes[12] = b_be[4];
        bytes[13] = b_be[5];
        bytes[14] = b_be[6];
        bytes[15] = b_be[7];
        Some(Self(bytes))
    }

    /// Extracts the 48-bit Unix millisecond timestamp from a `UUIDv7`.
    #[must_use]
    #[inline]
    pub const fn timestamp_ms_v7(self) -> u64 {
        u64::from_be_bytes([
            0, 0, self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5],
        ])
    }

    /// Formats as lowercase hyphenated ASCII (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub const fn format_hyphenated(self) -> [u8; 36] {
        let mut out = [0u8; 36];
        let mut oi = 0usize;
        let mut i = 0usize;

        while i < 16 {
            if i == 4 || i == 6 || i == 8 || i == 10 {
                out[oi] = b'-';
                oi += 1;
            }

            let b = self.0[i];
            out[oi] = HEX_LOWER_LUT[(b >> 4) as usize];
            out[oi + 1] = HEX_LOWER_LUT[(b & 0x0F) as usize];
            oi += 2;
            i += 1;
        }

        out
    }

    /// Formats as 32 lowercase hex ASCII characters (no hyphens).
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub const fn format_simple(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 16 {
            let b = self.0[i];
            out[i * 2] = HEX_LOWER_LUT[(b >> 4) as usize];
            out[i * 2 + 1] = HEX_LOWER_LUT[(b & 0x0F) as usize];
            i += 1;
        }

        out
    }

    /// Writes the hyphenated UUID string directly into `out`.
    #[inline]
    pub fn write_hyphenated(self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let formatted = self.format_hyphenated();
        let _ = out.put_slice(&formatted)?;
        Ok(())
    }

    /// Parses hyphenated, simple 32-hex, `{braced}`, or `urn:uuid:...` UUID strings.
    /// Braced and URN forms require the canonical 36-character hyphenated representation.
    pub fn parse_str(s: &str) -> Result<Self, IdParseError> {
        let mut bytes = s.as_bytes();
        let mut allow_simple = true;
        if let Some(prefix) = bytes.get(..9)
            && prefix.eq_ignore_ascii_case(b"urn:uuid:")
        {
            bytes = bytes.get(9..).unwrap_or(&[]);
            allow_simple = false;
        } else if let Some(inner) = bytes.strip_prefix(b"{").and_then(|b| b.strip_suffix(b"}")) {
            bytes = inner;
            allow_simple = false;
        }

        let mut out = [0u8; 16];
        if allow_simple && bytes.len() == 32 {
            for (i, slot) in out.iter_mut().enumerate() {
                let hi = hex_val(
                    bytes
                        .get(i * 2)
                        .copied()
                        .ok_or(IdParseError::InvalidLength)?,
                )?;

                let lo = hex_val(
                    bytes
                        .get(i * 2 + 1)
                        .copied()
                        .ok_or(IdParseError::InvalidLength)?,
                )?;

                *slot = (hi << 4) | lo;
            }

            return Ok(Self(out));
        }

        if bytes.len() != 36
            || bytes.get(8).copied() != Some(b'-')
            || bytes.get(13).copied() != Some(b'-')
            || bytes.get(18).copied() != Some(b'-')
            || bytes.get(23).copied() != Some(b'-')
        {
            return Err(IdParseError::InvalidLength);
        }

        let mut src_i = 0usize;
        for (i, slot) in out.iter_mut().enumerate() {
            if i == 4 || i == 6 || i == 8 || i == 10 {
                src_i += 1;
            }

            let hi = hex_val(
                bytes
                    .get(src_i)
                    .copied()
                    .ok_or(IdParseError::InvalidLength)?,
            )?;

            let lo = hex_val(
                bytes
                    .get(src_i + 1)
                    .copied()
                    .ok_or(IdParseError::InvalidLength)?,
            )?;

            *slot = (hi << 4) | lo;
            src_i += 2;
        }

        Ok(Self(out))
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let buf = self.format_hyphenated();
        let s = core::str::from_utf8(&buf).unwrap_or("");
        f.write_str(s)
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

// =============================================================================
// ULID (Universally Unique Lexicographically Sortable Identifier)
// =============================================================================

const CROCKFORD_ENC: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 128-bit lexicographically sortable ULID (`48`-bit Unix ms timestamp | `80`-bit randomness).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ulid(u128);

const _: () = assert!(size_of::<Ulid>() == 16);

impl Ulid {
    pub const NIL: Self = Self(0);

    #[must_use]
    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self(v)
    }

    #[must_use]
    #[inline]
    pub const fn to_u128(self) -> u128 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(bytes))
    }

    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }

    /// Extracts the 48-bit Unix millisecond timestamp.
    #[must_use]
    #[inline]
    pub const fn timestamp_ms(self) -> u64 {
        (self.0 >> 80) as u64
    }

    /// Generates a new ULID from explicit `(ts, rng)`.
    #[must_use]
    #[inline]
    pub fn new(ts: UnixTimestamp, rng: &mut impl RngCore) -> Self {
        let ms = u128::from(unix_ts_to_u48_ms(ts));
        let mut r = [0u8; 16];
        rng.fill_bytes(&mut r);
        let rand80 = u128::from_be_bytes(r) & ((1u128 << 80) - 1);
        Self((ms << 80) | rand80)
    }

    /// Generates a strictly monotonic ULID relative to `prev`.
    /// Returns `None` only if the 80-bit random payload overflows within the same millisecond.
    #[must_use]
    pub fn new_monotonic(ts: UnixTimestamp, prev: Self, rng: &mut impl RngCore) -> Option<Self> {
        let ms = unix_ts_to_u48_ms(ts);
        let prev_ms = prev.timestamp_ms();
        if ms > prev_ms {
            return Some(Self::new(ts, rng));
        }

        let rand_mask = (1u128 << 80) - 1;
        let prev_rand = prev.0 & rand_mask;
        if prev_rand == rand_mask {
            return None;
        }

        Some(Self((u128::from(prev_ms) << 80) | (prev_rand + 1)))
    }

    /// Encodes as 26-character canonical uppercase Crockford Base32 ASCII.
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub const fn format_str(self) -> [u8; 26] {
        let mut out = [0u8; 26];
        let mut val = self.0;
        let mut i = 26usize;

        while i > 0 {
            i -= 1;
            out[i] = CROCKFORD_ENC[(val & 0x1F) as usize];
            val >>= 5;
        }

        out
    }

    /// Writes the 26-character Crockford Base32 string directly into `out`.
    #[inline]
    pub fn write_str(self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let formatted = self.format_str();
        let _ = out.put_slice(&formatted)?;
        Ok(())
    }

    /// Parses a 26-character Crockford Base32 ULID string (case-insensitive, `I`/`L`->`1`, `O`->`0`).
    pub fn parse_str(s: &str) -> Result<Self, IdParseError> {
        let bytes = s.as_bytes();
        if bytes.len() != 26 {
            return Err(IdParseError::InvalidLength);
        }

        let first = crockford_val(bytes.first().copied().ok_or(IdParseError::InvalidLength)?)?;
        if first > 7 {
            // Top character carries only 3 bits (`128 = 3 + 25*5`).
            return Err(IdParseError::Overflow);
        }

        let mut acc = u128::from(first);
        for &b in bytes.get(1..).unwrap_or(&[]) {
            let v = crockford_val(b)?;
            acc = (acc << 5) | u128::from(v);
        }

        Ok(Self(acc))
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let buf = self.format_str();
        let s = core::str::from_utf8(&buf).unwrap_or("");
        f.write_str(s)
    }
}

impl fmt::Debug for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[inline]
const fn unix_ts_to_u48_ms(ts: UnixTimestamp) -> u64 {
    let secs = ts.secs();
    if secs < 0 {
        return 0;
    }

    #[allow(clippy::cast_sign_loss)]
    let ms = (secs as u64)
        .saturating_mul(1_000)
        .saturating_add((ts.subsec_nanos() / 1_000_000) as u64);
    if ms > 0xFFFF_FFFF_FFFF {
        0xFFFF_FFFF_FFFF
    } else {
        ms
    }
}

#[inline]
const fn hex_val(b: u8) -> Result<u8, IdParseError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(IdParseError::InvalidCharacter),
    }
}

#[inline]
const fn crockford_val(b: u8) -> Result<u8, IdParseError> {
    match b {
        b'0' | b'O' | b'o' => Ok(0),
        b'1' | b'I' | b'i' | b'L' | b'l' => Ok(1),
        b'2'..=b'9' => Ok(b - b'0'),
        b'A'..=b'H' => Ok(b - b'A' + 10),
        b'a'..=b'h' => Ok(b - b'a' + 10),
        b'J'..=b'K' => Ok(b - b'J' + 18),
        b'j'..=b'k' => Ok(b - b'j' + 18),
        b'M'..=b'N' => Ok(b - b'M' + 20),
        b'm'..=b'n' => Ok(b - b'm' + 20),
        b'P'..=b'T' => Ok(b - b'P' + 22),
        b'p'..=b't' => Ok(b - b'p' + 22),
        b'V'..=b'Z' => Ok(b - b'V' + 27),
        b'v'..=b'z' => Ok(b - b'v' + 27),
        _ => Err(IdParseError::InvalidCharacter),
    }
}
