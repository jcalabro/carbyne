//! Proleptic Gregorian civil calendar (Howard Hinnant `O(1)` algorithms), RFC 3339,
//! RFC 9110 HTTP-Date codecs, and Hybrid Logical Clocks (`Hlc`).

use core::fmt;

use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;

use crate::UnixTimestamp;

const SECS_PER_DAY: i64 = 86_400;

/// Error returned when parsing an RFC 3339 or RFC 9110 HTTP-Date timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeParseError {
    InvalidFormat,
    OutOfRange,
}

impl fmt::Display for TimeParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("invalid timestamp format"),
            Self::OutOfRange => f.write_str("timestamp component out of range"),
        }
    }
}

impl core::error::Error for TimeParseError {}

impl core::str::FromStr for DateTime {
    type Err = TimeParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_rfc3339(s.as_bytes())
    }
}

/// Day of the week (`Sun = 0 .. Sat = 6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Weekday {
    Sun = 0,
    Mon = 1,
    Tue = 2,
    Wed = 3,
    Thu = 4,
    Fri = 5,
    Sat = 6,
}

impl Weekday {
    /// 3-letter ASCII abbreviation (`"Sun"`, `"Mon"`, ...).
    #[must_use]
    #[inline]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Sun => "Sun",
            Self::Mon => "Mon",
            Self::Tue => "Tue",
            Self::Wed => "Wed",
            Self::Thu => "Thu",
            Self::Fri => "Fri",
            Self::Sat => "Sat",
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_days_since_unix_epoch(days: i64) -> Self {
        // 1970-01-01 was Thursday (4); reduce first to avoid `days + 4` overflow near `i64::MAX`.
        match (days.rem_euclid(7) + 4) % 7 {
            0 => Self::Sun,
            1 => Self::Mon,
            2 => Self::Tue,
            3 => Self::Wed,
            4 => Self::Thu,
            5 => Self::Fri,
            _ => Self::Sat,
        }
    }
}

/// Validated proleptic Gregorian calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    year: i32,
    month: u8,
    day: u8,
}

impl Date {
    /// Returns `true` if `year` is a Gregorian leap year.
    #[must_use]
    #[inline]
    pub const fn is_leap_year(year: i32) -> bool {
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
    }

    /// Number of calendar days in `(year, month)` (`month` in `1..=12`, `0` if invalid).
    #[must_use]
    #[inline]
    pub const fn days_in_month(year: i32, month: u8) -> u8 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if Self::is_leap_year(year) {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        }
    }

    /// Constructs a validated calendar date (`month` in `1..=12`, `day` in `1..=days_in_month`).
    #[must_use]
    #[inline]
    pub const fn new(year: i32, month: u8, day: u8) -> Option<Self> {
        let dim = Self::days_in_month(year, month);
        if dim == 0 || day == 0 || day > dim {
            return None;
        }

        Some(Self { year, month, day })
    }

    #[must_use]
    #[inline]
    pub const fn year(self) -> i32 {
        self.year
    }

    #[must_use]
    #[inline]
    pub const fn month(self) -> u8 {
        self.month
    }

    #[must_use]
    #[inline]
    pub const fn day(self) -> u8 {
        self.day
    }

    /// Howard Hinnant `O(1)` civil date to days since `1970-01-01`.
    #[must_use]
    #[inline]
    pub const fn days_since_unix_epoch(self) -> i64 {
        let y = (self.year as i64) - if self.month <= 2 { 1 } else { 0 };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let m = self.month as i64;
        let d = self.day as i64;
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Howard Hinnant `O(1)` days since `1970-01-01` to proleptic Gregorian [`Date`].
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub const fn from_days_since_unix_epoch(days: i64) -> Option<Self> {
        let Some(z) = days.checked_add(719_468) else {
            return None;
        };

        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = mp + if mp < 10 { 3 } else { -9 };
        let year_i64 = y + if m <= 2 { 1 } else { 0 };
        if year_i64 < i32::MIN as i64 || year_i64 > i32::MAX as i64 {
            return None;
        }

        Some(Self {
            year: year_i64 as i32,
            month: m as u8,
            day: d as u8,
        })
    }

    #[must_use]
    #[inline]
    pub const fn weekday(self) -> Weekday {
        Weekday::from_days_since_unix_epoch(self.days_since_unix_epoch())
    }

    /// 1-based ordinal day of the year (`1..=366`).
    #[must_use]
    #[inline]
    pub const fn day_of_year(self) -> u16 {
        const CUM_DAYS: [u16; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
        #[allow(clippy::indexing_slicing)]
        let base = CUM_DAYS[(self.month - 1) as usize];
        let leap = if self.month > 2 && Self::is_leap_year(self.year) {
            1
        } else {
            0
        };

        base + leap + self.day as u16
    }
}

/// Validated time-of-day (`00:00:00.000000000 ..= 23:59:59.999999999`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeOfDay {
    hour: u8,
    minute: u8,
    second: u8,
    nanosecond: u32,
}

impl TimeOfDay {
    pub const MIDNIGHT: Self = Self {
        hour: 0,
        minute: 0,
        second: 0,
        nanosecond: 0,
    };

    #[must_use]
    #[inline]
    pub const fn new(hour: u8, minute: u8, second: u8, nanosecond: u32) -> Option<Self> {
        if hour > 23 || minute > 59 || second > 59 || nanosecond >= 1_000_000_000 {
            return None;
        }

        Some(Self {
            hour,
            minute,
            second,
            nanosecond,
        })
    }

    #[must_use]
    #[inline]
    pub const fn hour(self) -> u8 {
        self.hour
    }

    #[must_use]
    #[inline]
    pub const fn minute(self) -> u8 {
        self.minute
    }

    #[must_use]
    #[inline]
    pub const fn second(self) -> u8 {
        self.second
    }

    #[must_use]
    #[inline]
    pub const fn nanosecond(self) -> u32 {
        self.nanosecond
    }

    #[must_use]
    #[inline]
    pub const fn seconds_since_midnight(self) -> u32 {
        (self.hour as u32) * 3600 + (self.minute as u32) * 60 + (self.second as u32)
    }
}

/// Signed UTC offset in whole-minute increments (`-86_340..=86_340`, `-23:59..=+23:59`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcOffset {
    seconds: i32,
}

impl UtcOffset {
    pub const UTC: Self = Self { seconds: 0 };

    /// Constructs a UTC offset from signed seconds; must be a whole minute in `-23:59..=+23:59`.
    #[must_use]
    #[inline]
    pub const fn from_seconds(seconds: i32) -> Option<Self> {
        if seconds < -86_340 || seconds > 86_340 || seconds % 60 != 0 {
            return None;
        }

        Some(Self { seconds })
    }

    #[must_use]
    #[inline]
    pub const fn from_hm(neg: bool, hours: u8, minutes: u8) -> Option<Self> {
        if hours > 23 || minutes > 59 {
            return None;
        }

        let mag = (hours as i32) * 3600 + (minutes as i32) * 60;
        Some(Self {
            seconds: if neg { -mag } else { mag },
        })
    }

    #[must_use]
    #[inline]
    pub const fn seconds(self) -> i32 {
        self.seconds
    }
}

/// Civil date + time-of-day + explicit [`UtcOffset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTime {
    pub date: Date,
    pub time: TimeOfDay,
    pub offset: UtcOffset,
}

impl DateTime {
    /// Converts a [`UnixTimestamp`] to UTC [`DateTime`].
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub const fn from_unix_utc(ts: UnixTimestamp) -> Option<Self> {
        let secs = ts.secs();
        let days = secs.div_euclid(SECS_PER_DAY);
        let sod = secs.rem_euclid(SECS_PER_DAY) as u32;
        let Some(date) = Date::from_days_since_unix_epoch(days) else {
            return None;
        };

        let hour = (sod / 3600) as u8;
        let rem = sod % 3600;
        let minute = (rem / 60) as u8;
        let second = (rem % 60) as u8;

        Some(Self {
            date,
            time: TimeOfDay {
                hour,
                minute,
                second,
                nanosecond: ts.subsec_nanos(),
            },
            offset: UtcOffset::UTC,
        })
    }

    /// Converts this [`DateTime`] (respecting its [`UtcOffset`]) into a [`UnixTimestamp`].
    #[must_use]
    #[inline]
    pub const fn to_unix(self) -> Option<UnixTimestamp> {
        let days = self.date.days_since_unix_epoch();
        let Some(day_secs) = days.checked_mul(SECS_PER_DAY) else {
            return None;
        };

        let Some(local_secs) = day_secs.checked_add(self.time.seconds_since_midnight() as i64)
        else {
            return None;
        };

        let Some(utc_secs) = local_secs.checked_sub(self.offset.seconds() as i64) else {
            return None;
        };

        UnixTimestamp::from_secs_nanos(utc_secs, self.time.nanosecond)
    }

    /// Formats this `DateTime` in strict RFC 3339 format into `out`.
    pub fn format_rfc3339(self, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
        let saved = out.len();
        let (buf, len) = self.format_rfc3339_bytes()?;
        if let Some(slice) = buf.get(..len)
            && out.put_slice(slice).is_err()
        {
            out.truncate(saved);
            return Err(CapError);
        }

        Ok(())
    }

    /// Formats this `DateTime` in strict RFC 3339 format into a stack `[u8; 35]` buffer.
    /// Returns [`CapError`] if `year` is outside `0..=9999`.
    pub fn format_rfc3339_bytes(self) -> Result<([u8; 35], usize), CapError> {
        if !(0..=9999).contains(&self.date.year) {
            return Err(CapError);
        }

        let mut buf = [0u8; 35];
        let mut pos = 0usize;

        #[allow(clippy::cast_sign_loss)]
        let y = self.date.year as u32;
        put_4(&mut buf, &mut pos, y);
        put_1(&mut buf, &mut pos, b'-');
        put_2(&mut buf, &mut pos, self.date.month);
        put_1(&mut buf, &mut pos, b'-');
        put_2(&mut buf, &mut pos, self.date.day);
        put_1(&mut buf, &mut pos, b'T');
        put_2(&mut buf, &mut pos, self.time.hour);
        put_1(&mut buf, &mut pos, b':');
        put_2(&mut buf, &mut pos, self.time.minute);
        put_1(&mut buf, &mut pos, b':');
        put_2(&mut buf, &mut pos, self.time.second);

        if self.time.nanosecond > 0 {
            put_1(&mut buf, &mut pos, b'.');
            let mut n = self.time.nanosecond;
            let mut frac = [0u8; 9];
            let mut i = 9usize;

            while i > 0 {
                i -= 1;
                if let Some(slot) = frac.get_mut(i) {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        *slot = b'0' + (n % 10) as u8;
                    }
                }

                n /= 10;
            }

            let mut trim = 9usize;
            while trim > 1 && frac.get(trim - 1).copied() == Some(b'0') {
                trim -= 1;
            }

            for &b in frac.get(..trim).unwrap_or(&[]) {
                put_1(&mut buf, &mut pos, b);
            }
        }

        let off = self.offset.seconds;
        if off == 0 {
            put_1(&mut buf, &mut pos, b'Z');
        } else {
            put_1(&mut buf, &mut pos, if off < 0 { b'-' } else { b'+' });
            let abs = off.unsigned_abs();
            #[allow(clippy::cast_possible_truncation)]
            let oh = (abs / 3600) as u8;
            #[allow(clippy::cast_possible_truncation)]
            let om = ((abs % 3600) / 60) as u8;
            put_2(&mut buf, &mut pos, oh);
            put_1(&mut buf, &mut pos, b':');
            put_2(&mut buf, &mut pos, om);
        }

        Ok((buf, pos))
    }

    /// Parses a strict RFC 3339 timestamp (`YYYY-MM-DD[T|t| ]HH:MM:SS[.frac](Z|z|±HH:MM)`).
    pub fn parse_rfc3339(input: &[u8]) -> Result<Self, TimeParseError> {
        if input.len() < 20 {
            return Err(TimeParseError::InvalidFormat);
        }

        let year = parse_4(input, 0)?;
        if input.get(4).copied() != Some(b'-') {
            return Err(TimeParseError::InvalidFormat);
        }

        let month = parse_2(input, 5)?;
        if input.get(7).copied() != Some(b'-') {
            return Err(TimeParseError::InvalidFormat);
        }

        let day = parse_2(input, 8)?;
        if !matches!(input.get(10).copied(), Some(b'T' | b't' | b' ')) {
            return Err(TimeParseError::InvalidFormat);
        }

        let hour = parse_2(input, 11)?;
        if input.get(13).copied() != Some(b':') {
            return Err(TimeParseError::InvalidFormat);
        }

        let minute = parse_2(input, 14)?;
        if input.get(16).copied() != Some(b':') {
            return Err(TimeParseError::InvalidFormat);
        }

        let second = parse_2(input, 17)?;

        let mut pos = 19usize;
        let mut nanos = 0u32;
        if input.get(pos).copied() == Some(b'.') {
            pos += 1;
            let frac_start = pos;
            let mut scale = 100_000_000u32;

            while let Some(&b) = input.get(pos) {
                let d = b.wrapping_sub(b'0');
                if d > 9 {
                    break;
                }

                if scale > 0 {
                    nanos += u32::from(d) * scale;
                    scale /= 10;
                }

                pos += 1;
            }

            if pos == frac_start {
                return Err(TimeParseError::InvalidFormat);
            }
        }

        let offset = match input.get(pos).copied() {
            Some(b'Z' | b'z') => {
                pos += 1;
                UtcOffset::UTC
            }
            Some(sign @ (b'+' | b'-')) => {
                if pos + 6 != input.len() || input.get(pos + 3).copied() != Some(b':') {
                    return Err(TimeParseError::InvalidFormat);
                }

                let oh = parse_2(input, pos + 1)?;
                let om = parse_2(input, pos + 4)?;
                pos += 6;
                UtcOffset::from_hm(sign == b'-', oh, om).ok_or(TimeParseError::OutOfRange)?
            }
            _ => return Err(TimeParseError::InvalidFormat),
        };

        if pos != input.len() {
            return Err(TimeParseError::InvalidFormat);
        }

        #[allow(clippy::cast_possible_wrap)]
        let date = Date::new(year as i32, month, day).ok_or(TimeParseError::OutOfRange)?;
        // RFC 3339 permits leap second `60`; clamp to `59` for POSIX/Unix time compatibility.
        let clamped_sec = if second == 60 { 59 } else { second };
        let time =
            TimeOfDay::new(hour, minute, clamped_sec, nanos).ok_or(TimeParseError::OutOfRange)?;
        Ok(Self { date, time, offset })
    }
}

// =============================================================================
// RFC 9110 §5.6.7 HTTP-Date (IMF-fixdate, obsolete RFC 850, and asctime)
// =============================================================================

const MONTH_NAMES: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

const WEEKDAY_NAMES: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];

/// Formats `ts` as a 29-byte RFC 9110 IMF-fixdate (`"Sun, 06 Nov 1994 08:49:37 GMT"`).
///
/// Returns `None` if `ts` falls outside years `0..=9999`.
#[must_use]
pub fn format_http_date(ts: UnixTimestamp) -> Option<[u8; 29]> {
    let dt = DateTime::from_unix_utc(ts)?;
    if !(0..=9999).contains(&dt.date.year) {
        return None;
    }

    let mut out = [0u8; 29];
    let mut pos = 0usize;
    let wk = WEEKDAY_NAMES
        .get(dt.date.weekday() as usize)
        .copied()
        .unwrap_or(b"Sun");
    put_slice(&mut out, &mut pos, wk);
    put_slice(&mut out, &mut pos, b", ");
    put_2(&mut out, &mut pos, dt.date.day);
    put_1(&mut out, &mut pos, b' ');
    let mon = MONTH_NAMES
        .get((dt.date.month - 1) as usize)
        .copied()
        .unwrap_or(b"Jan");
    put_slice(&mut out, &mut pos, mon);
    put_1(&mut out, &mut pos, b' ');
    #[allow(clippy::cast_sign_loss)]
    put_4(&mut out, &mut pos, dt.date.year as u32);
    put_1(&mut out, &mut pos, b' ');
    put_2(&mut out, &mut pos, dt.time.hour);
    put_1(&mut out, &mut pos, b':');
    put_2(&mut out, &mut pos, dt.time.minute);
    put_1(&mut out, &mut pos, b':');
    put_2(&mut out, &mut pos, dt.time.second);
    put_slice(&mut out, &mut pos, b" GMT");
    Some(out)
}

/// Formats `ts` as an RFC 9110 IMF-fixdate directly into `out`.
pub fn format_http_date_into(ts: UnixTimestamp, out: &mut ByteBuf<'_>) -> Result<(), CapError> {
    let formatted = format_http_date(ts).ok_or(CapError)?;
    let _ = out.put_slice(&formatted)?;
    Ok(())
}

/// Parses any of the three RFC 9110 §5.6.7 HTTP-Date formats using a default 2019 pivot
/// (`70..=99 -> 1970..=1999`, `00..=69 -> 2000..=2069`) for obsolete RFC 850 2-digit years.
///
/// Prefer [`parse_http_date_with_pivot`] when an explicit `Clock` is available.
pub fn parse_http_date(input: &[u8]) -> Result<UnixTimestamp, TimeParseError> {
    // 2019-01-01T00:00:00Z -> rolling 50-year window maps 70..=99 -> 19xx and 00..=69 -> 20xx.
    parse_http_date_with_pivot(input, UnixTimestamp::from_secs(1_546_300_800))
}

#[inline]
const fn utc_parts_to_unix(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Result<UnixTimestamp, TimeParseError> {
    let clamped_sec = if second == 60 { 59 } else { second };
    let Some(date) = Date::new(year, month, day) else {
        return Err(TimeParseError::OutOfRange);
    };

    let Some(time) = TimeOfDay::new(hour, minute, clamped_sec, 0) else {
        return Err(TimeParseError::OutOfRange);
    };

    match (DateTime {
        date,
        time,
        offset: UtcOffset::UTC,
    })
    .to_unix()
    {
        Some(ts) => Ok(ts),
        None => Err(TimeParseError::OutOfRange),
    }
}

/// Parses any of the three RFC 9110 §5.6.7 HTTP-Date formats:
/// 1. IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`
/// 2. Obsolete RFC 850: `Sunday, 06-Nov-94 08:49:37 GMT` (resolved via RFC 9110 §5.6.7 rolling
///    50-year window relative to `now`)
/// 3. ANSI C `asctime()`: `Sun Nov  6 08:49:37 1994`
pub fn parse_http_date_with_pivot(
    input: &[u8],
    now: UnixTimestamp,
) -> Result<UnixTimestamp, TimeParseError> {
    // 1. IMF-fixdate (29 bytes): `Sun, 06 Nov 1994 08:49:37 GMT`
    if input.len() == 29
        && input.get(3..5) == Some(b", ".as_slice())
        && input.get(25..29) == Some(b" GMT".as_slice())
        && input.get(7).copied() == Some(b' ')
        && input.get(11).copied() == Some(b' ')
        && input.get(16).copied() == Some(b' ')
        && input.get(19).copied() == Some(b':')
        && input.get(22).copied() == Some(b':')
    {
        let _ = parse_weekday3(input.get(0..3).unwrap_or(&[]))?;
        let day = parse_2(input, 5)?;
        let month = parse_month3(input.get(8..11).unwrap_or(&[]))?;
        let year = parse_4(input, 12)?;
        let hour = parse_2(input, 17)?;
        let minute = parse_2(input, 20)?;
        let second = parse_2(input, 23)?;
        #[allow(clippy::cast_possible_wrap)]
        return utc_parts_to_unix(year as i32, month, day, hour, minute, second);
    }

    // 2. Obsolete RFC 850: `Sunday, 06-Nov-94 08:49:37 GMT`
    if let Some(comma) = input.iter().position(|&b| b == b',') {
        let day_name = input.get(..comma).unwrap_or(&[]);
        let rest = input.get(comma + 1..).unwrap_or(&[]);
        if rest.len() == 23
            && rest.first().copied() == Some(b' ')
            && rest.get(3).copied() == Some(b'-')
            && rest.get(7).copied() == Some(b'-')
            && rest.get(10).copied() == Some(b' ')
            && rest.get(13).copied() == Some(b':')
            && rest.get(16).copied() == Some(b':')
            && rest.get(19..23) == Some(b" GMT".as_slice())
        {
            let _ = parse_weekday_full(day_name)?;
            let day = parse_2(rest, 1)?;
            let month = parse_month3(rest.get(4..7).unwrap_or(&[]))?;
            let yy = parse_2(rest, 8)?;
            let now_year = DateTime::from_unix_utc(now).map_or(2019, |dt| dt.date.year);
            let mut year = now_year.div_euclid(100) * 100 + i32::from(yy);

            if year - now_year > 50 {
                year -= 100;
            } else if now_year - year > 50 {
                year += 100;
            }

            return utc_parts_to_unix(
                year,
                month,
                day,
                parse_2(rest, 11)?,
                parse_2(rest, 14)?,
                parse_2(rest, 17)?,
            );
        }
    }

    // 3. ANSI C asctime() (24 bytes): `Sun Nov  6 08:49:37 1994`
    if input.len() == 24
        && input.get(3).copied() == Some(b' ')
        && input.get(7).copied() == Some(b' ')
        && input.get(10).copied() == Some(b' ')
        && input.get(13).copied() == Some(b':')
        && input.get(16).copied() == Some(b':')
        && input.get(19).copied() == Some(b' ')
    {
        let _ = parse_weekday3(input.get(0..3).unwrap_or(&[]))?;
        let month = parse_month3(input.get(4..7).unwrap_or(&[]))?;
        let day = if input.get(8).copied() == Some(b' ') {
            let d = input.get(9).copied().unwrap_or(0).wrapping_sub(b'0');
            if d > 9 {
                return Err(TimeParseError::InvalidFormat);
            }

            d
        } else {
            parse_2(input, 8)?
        };

        #[allow(clippy::cast_possible_wrap)]
        return utc_parts_to_unix(
            parse_4(input, 20)? as i32,
            month,
            day,
            parse_2(input, 11)?,
            parse_2(input, 14)?,
            parse_2(input, 17)?,
        );
    }

    Err(TimeParseError::InvalidFormat)
}

// =============================================================================
// Hybrid Logical Clock (HLC) — 64-bit packed (48-bit ms physical | 16-bit logical)
// =============================================================================

/// Packed 64-bit Hybrid Logical Clock timestamp (`48`-bit physical ms | `16`-bit logical counter).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct HlcTimestamp(u64);

impl fmt::Debug for HlcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HlcTimestamp")
            .field("physical_ms", &self.physical_ms())
            .field("logical", &self.logical())
            .finish()
    }
}

impl HlcTimestamp {
    pub const ZERO: Self = Self(0);

    #[must_use]
    #[inline]
    pub const fn new(physical_ms: u64, logical: u16) -> Option<Self> {
        if physical_ms >= (1u64 << 48) {
            return None;
        }

        Some(Self((physical_ms << 16) | (logical as u64)))
    }

    #[must_use]
    #[inline]
    pub const fn physical_ms(self) -> u64 {
        self.0 >> 16
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn logical(self) -> u16 {
        self.0 as u16
    }

    #[must_use]
    #[inline]
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn from_u64(raw: u64) -> Self {
        Self(raw)
    }
}

/// Deterministic Hybrid Logical Clock driven by explicit wall-clock milliseconds.
#[derive(Debug, Clone, Copy, Default)]
pub struct HybridLogicalClock {
    last: HlcTimestamp,
}

impl HybridLogicalClock {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            last: HlcTimestamp::ZERO,
        }
    }

    /// Generates the next strictly monotonic local HLC timestamp given `wall_ms`.
    #[must_use]
    pub const fn tick(&mut self, wall_ms: u64) -> Option<HlcTimestamp> {
        let prev_ms = self.last.physical_ms();
        let next = if wall_ms > prev_ms {
            HlcTimestamp::new(wall_ms, 0)
        } else {
            let Some(next_logical) = self.last.logical().checked_add(1) else {
                return None;
            };

            HlcTimestamp::new(prev_ms, next_logical)
        };

        if let Some(ts) = next {
            self.last = ts;
        }

        next
    }

    /// Advances the local HLC upon receiving `remote` at local physical time `wall_ms`.
    ///
    /// For untrusted peers, prefer [`Self::observe_bounded`] to reject excessive future clock skew.
    #[must_use]
    pub const fn observe(&mut self, wall_ms: u64, remote: HlcTimestamp) -> Option<HlcTimestamp> {
        self.observe_bounded(wall_ms, remote, u64::MAX)
    }

    /// Advances the local HLC upon receiving `remote`, returning `None` (without mutating `self`)
    /// if `remote.physical_ms()` exceeds `wall_ms + max_drift_ms` or the logical counter overflows.
    #[must_use]
    pub const fn observe_bounded(
        &mut self,
        wall_ms: u64,
        remote: HlcTimestamp,
        max_drift_ms: u64,
    ) -> Option<HlcTimestamp> {
        let prev_ms = self.last.physical_ms();
        let rem_ms = remote.physical_ms();
        if rem_ms > wall_ms.saturating_add(max_drift_ms) {
            return None;
        }

        let max_ms = if wall_ms >= prev_ms && wall_ms >= rem_ms {
            wall_ms
        } else if prev_ms >= rem_ms {
            prev_ms
        } else {
            rem_ms
        };

        let next_logical = if max_ms == prev_ms && max_ms == rem_ms {
            let hi = if self.last.logical() >= remote.logical() {
                self.last.logical()
            } else {
                remote.logical()
            };

            let Some(v) = hi.checked_add(1) else {
                return None;
            };

            v
        } else if max_ms == prev_ms {
            let Some(v) = self.last.logical().checked_add(1) else {
                return None;
            };

            v
        } else if max_ms == rem_ms {
            let Some(v) = remote.logical().checked_add(1) else {
                return None;
            };

            v
        } else {
            0
        };

        let next = HlcTimestamp::new(max_ms, next_logical);
        if let Some(ts) = next {
            self.last = ts;
        }

        next
    }

    /// Generates the next strictly monotonic local HLC timestamp from a typed [`UnixTimestamp`].
    #[must_use]
    #[inline]
    pub const fn tick_at(&mut self, wall: UnixTimestamp) -> Option<HlcTimestamp> {
        let secs = wall.secs();
        if secs < 0 {
            return None;
        }

        let wall_ms = (secs.cast_unsigned())
            .saturating_mul(1_000)
            .saturating_add((wall.subsec_nanos() / 1_000_000) as u64);
        self.tick(wall_ms)
    }

    /// Advances the local HLC upon receiving `remote` at typed local physical time `wall`.
    #[must_use]
    #[inline]
    pub const fn observe_at(
        &mut self,
        wall: UnixTimestamp,
        remote: HlcTimestamp,
    ) -> Option<HlcTimestamp> {
        let secs = wall.secs();
        if secs < 0 {
            return None;
        }

        let wall_ms = (secs.cast_unsigned())
            .saturating_mul(1_000)
            .saturating_add((wall.subsec_nanos() / 1_000_000) as u64);
        self.observe(wall_ms, remote)
    }

    /// Advances the local HLC upon receiving `remote` with a typed `max_drift` [`crate::Duration`].
    #[must_use]
    #[inline]
    pub const fn observe_bounded_at(
        &mut self,
        wall: UnixTimestamp,
        remote: HlcTimestamp,
        max_drift: crate::Duration,
    ) -> Option<HlcTimestamp> {
        let secs = wall.secs();
        if secs < 0 {
            return None;
        }

        let wall_ms = (secs.cast_unsigned())
            .saturating_mul(1_000)
            .saturating_add((wall.subsec_nanos() / 1_000_000) as u64);
        self.observe_bounded(wall_ms, remote, max_drift.as_millis())
    }

    #[must_use]
    #[inline]
    pub const fn last(&self) -> HlcTimestamp {
        self.last
    }
}

// =============================================================================
// Formatting & parsing helpers
// =============================================================================

#[inline]
fn put_1(buf: &mut [u8], pos: &mut usize, b: u8) {
    if let Some(slot) = buf.get_mut(*pos) {
        *slot = b;
        *pos += 1;
    }
}

#[inline]
fn put_2(buf: &mut [u8], pos: &mut usize, v: u8) {
    put_1(buf, pos, b'0' + (v / 10));
    put_1(buf, pos, b'0' + (v % 10));
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn put_4(buf: &mut [u8], pos: &mut usize, v: u32) {
    put_1(buf, pos, b'0' + ((v / 1000) % 10) as u8);
    put_1(buf, pos, b'0' + ((v / 100) % 10) as u8);
    put_1(buf, pos, b'0' + ((v / 10) % 10) as u8);
    put_1(buf, pos, b'0' + (v % 10) as u8);
}

#[inline]
fn put_slice(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let end = (*pos + src.len()).min(buf.len());
    let n = end - *pos;
    if let (Some(dst), Some(s)) = (buf.get_mut(*pos..end), src.get(..n)) {
        dst.copy_from_slice(s);
        *pos = end;
    }
}

#[inline]
fn parse_2(buf: &[u8], off: usize) -> Result<u8, TimeParseError> {
    let d0 = buf
        .get(off)
        .copied()
        .ok_or(TimeParseError::InvalidFormat)?
        .wrapping_sub(b'0');
    let d1 = buf
        .get(off + 1)
        .copied()
        .ok_or(TimeParseError::InvalidFormat)?
        .wrapping_sub(b'0');
    if d0 > 9 || d1 > 9 {
        return Err(TimeParseError::InvalidFormat);
    }

    Ok(d0 * 10 + d1)
}

#[inline]
fn parse_4(buf: &[u8], off: usize) -> Result<u32, TimeParseError> {
    let hi = u32::from(parse_2(buf, off)?);
    let lo = u32::from(parse_2(buf, off + 2)?);
    Ok(hi * 100 + lo)
}

#[inline]
const fn parse_weekday3(slice: &[u8]) -> Result<Weekday, TimeParseError> {
    match slice {
        b"Sun" => Ok(Weekday::Sun),
        b"Mon" => Ok(Weekday::Mon),
        b"Tue" => Ok(Weekday::Tue),
        b"Wed" => Ok(Weekday::Wed),
        b"Thu" => Ok(Weekday::Thu),
        b"Fri" => Ok(Weekday::Fri),
        b"Sat" => Ok(Weekday::Sat),
        _ => Err(TimeParseError::InvalidFormat),
    }
}

#[inline]
const fn parse_weekday_full(slice: &[u8]) -> Result<Weekday, TimeParseError> {
    match slice {
        b"Sunday" => Ok(Weekday::Sun),
        b"Monday" => Ok(Weekday::Mon),
        b"Tuesday" => Ok(Weekday::Tue),
        b"Wednesday" => Ok(Weekday::Wed),
        b"Thursday" => Ok(Weekday::Thu),
        b"Friday" => Ok(Weekday::Fri),
        b"Saturday" => Ok(Weekday::Sat),
        _ => Err(TimeParseError::InvalidFormat),
    }
}

#[inline]
const fn parse_month3(slice: &[u8]) -> Result<u8, TimeParseError> {
    match slice {
        b"Jan" => Ok(1),
        b"Feb" => Ok(2),
        b"Mar" => Ok(3),
        b"Apr" => Ok(4),
        b"May" => Ok(5),
        b"Jun" => Ok(6),
        b"Jul" => Ok(7),
        b"Aug" => Ok(8),
        b"Sep" => Ok(9),
        b"Oct" => Ok(10),
        b"Nov" => Ok(11),
        b"Dec" => Ok(12),
        _ => Err(TimeParseError::InvalidFormat),
    }
}
