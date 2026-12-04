use core::cmp::Ordering;
use core::fmt;
use core::str::FromStr;

use crate::bytes::{ByteBuf, FixedStr};
use crate::collections::CapError;

/// Error returned when parsing an IP address, socket address, or CIDR prefix fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddrParseError {
    /// Input was empty.
    Empty,
    /// Syntax or character was invalid for the target address format.
    InvalidSyntax,
    /// A numeric component overflowed its valid range (e.g. octet `> 255`, port `> 65535`).
    ValueOverflow,
    /// Octet or hextet had a disallowed leading zero (e.g. `01.2.3.4`).
    LeadingZero,
    /// IPv6 address contained more than one `::` zero-compression marker.
    MultipleCompressions,
    /// Input had unexpected trailing bytes after a valid address.
    TrailingData,
    /// Prefix length in a CIDR notation exceeded 32 (IPv4) or 128 (IPv6).
    InvalidPrefixLen,
    /// Socket address was missing its required `:port` suffix or closing `]`.
    MissingPort,
}

impl fmt::Display for AddrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "empty network address",
            Self::InvalidSyntax => "invalid network address syntax",
            Self::ValueOverflow => "network address component overflow",
            Self::LeadingZero => "disallowed leading zero in network address",
            Self::MultipleCompressions => "multiple '::' compressions in IPv6 address",
            Self::TrailingData => "trailing bytes after network address",
            Self::InvalidPrefixLen => "invalid CIDR prefix length",
            Self::MissingPort => "missing port in socket address",
        };
        f.write_str(msg)
    }
}

/// An IPv4 address stored in network byte order (big-endian octets).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Addr {
    octets: [u8; 4],
}

impl Ipv4Addr {
    /// Maximum formatted ASCII length (`255.255.255.255`).
    pub const MAX_STR_LEN: usize = 15;

    pub const UNSPECIFIED: Self = Self::new(0, 0, 0, 0);
    pub const LOCALHOST: Self = Self::new(127, 0, 0, 1);
    pub const BROADCAST: Self = Self::new(255, 255, 255, 255);

    #[must_use]
    #[inline]
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self {
            octets: [a, b, c, d],
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_octets(octets: [u8; 4]) -> Self {
        Self { octets }
    }

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        Self {
            octets: bits.to_be_bytes(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn octets(self) -> [u8; 4] {
        self.octets
    }

    #[must_use]
    #[inline]
    pub const fn to_bits(self) -> u32 {
        u32::from_be_bytes(self.octets)
    }

    #[must_use]
    #[inline]
    pub const fn is_unspecified(self) -> bool {
        self.to_bits() == 0
    }

    #[must_use]
    #[inline]
    pub const fn is_loopback(self) -> bool {
        self.octets[0] == 127
    }

    #[must_use]
    #[inline]
    pub const fn is_private(self) -> bool {
        match self.octets {
            [10, ..] | [192, 168, ..] => true,
            [172, b, ..] => b >= 16 && b <= 31,
            _ => false,
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_link_local(self) -> bool {
        matches!(self.octets, [169, 254, ..])
    }

    #[must_use]
    #[inline]
    pub const fn is_multicast(self) -> bool {
        self.octets[0] >= 224 && self.octets[0] <= 239
    }

    #[must_use]
    #[inline]
    pub const fn is_broadcast(self) -> bool {
        self.to_bits() == u32::MAX
    }

    #[must_use]
    #[inline]
    pub const fn is_documentation(self) -> bool {
        matches!(
            self.octets,
            [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
        )
    }

    /// Converts this IPv4 address into an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
    #[must_use]
    #[inline]
    pub const fn to_ipv6_mapped(self) -> Ipv6Addr {
        let [a, b, c, d] = self.octets;
        Ipv6Addr::from_octets([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d])
    }

    /// Parses an IPv4 address from ASCII bytes without allocation.
    ///
    /// Rejects leading zeros (`01.2.3.4`), whitespace, signs, and trailing bytes.
    #[inline]
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }
        match parse_ipv4_prefix(input) {
            Ok((addr, consumed)) => {
                if consumed == input.len() {
                    Ok(addr)
                } else {
                    Err(AddrParseError::TrailingData)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Parses an IPv4 address from a `&str` without allocation.
    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    /// Returns the exact ASCII byte length when formatted.
    #[must_use]
    #[inline]
    pub const fn formatted_len(self) -> usize {
        let [a, b, c, d] = self.octets;
        u8_dec_len(a) + u8_dec_len(b) + u8_dec_len(c) + u8_dec_len(d) + 3
    }

    /// Formats the address into a stack `[u8; 15]` buffer and returns `(buf, len)`.
    #[must_use]
    #[inline]
    pub const fn format_array(self) -> ([u8; Self::MAX_STR_LEN], usize) {
        let [a, b, c, d] = self.octets;
        let mut out = [0u8; Self::MAX_STR_LEN];
        let mut pos = 0usize;
        pos = write_u8_dec_arr(&mut out, pos, a);
        set_byte(&mut out, pos, b'.');
        pos += 1;
        pos = write_u8_dec_arr(&mut out, pos, b);
        set_byte(&mut out, pos, b'.');
        pos += 1;
        pos = write_u8_dec_arr(&mut out, pos, c);
        set_byte(&mut out, pos, b'.');
        pos += 1;
        pos = write_u8_dec_arr(&mut out, pos, d);
        (out, pos)
    }

    /// Formats the address directly into `buf` without allocation.
    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let (arr, len) = self.format_array();
        let Some(slice) = arr.get(..len) else {
            return Err(CapError);
        };
        let _ = buf.put_slice(slice)?;
        Ok(len)
    }

    /// Formats the address directly into `out` without allocation.
    #[inline]
    pub fn write_to_str(self, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
        let (arr, len) = self.format_array();
        let Some(slice) = arr.get(..len) else {
            return Err(CapError);
        };
        let Ok(s) = core::str::from_utf8(slice) else {
            return Err(CapError);
        };
        out.try_push_str(s)?;
        Ok(len)
    }
}

impl Ord for Ipv4Addr {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.to_bits().cmp(&other.to_bits())
    }
}

impl PartialOrd for Ipv4Addr {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (arr, len) = self.format_array();
        let Some(slice) = arr.get(..len) else {
            return Err(fmt::Error);
        };
        let Ok(s) = core::str::from_utf8(slice) else {
            return Err(fmt::Error);
        };
        f.write_str(s)
    }
}

impl fmt::Debug for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Ipv4Addr {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl From<[u8; 4]> for Ipv4Addr {
    #[inline]
    fn from(octets: [u8; 4]) -> Self {
        Self::from_octets(octets)
    }
}

impl From<u32> for Ipv4Addr {
    #[inline]
    fn from(bits: u32) -> Self {
        Self::from_bits(bits)
    }
}

/// An IPv6 address stored in network byte order (16 big-endian octets).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Addr {
    octets: [u8; 16],
}

impl Ipv6Addr {
    /// Maximum formatted ASCII length (`ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff`).
    pub const MAX_STR_LEN: usize = 39;

    pub const UNSPECIFIED: Self = Self::new(0, 0, 0, 0, 0, 0, 0, 0);
    pub const LOCALHOST: Self = Self::new(0, 0, 0, 0, 0, 0, 0, 1);

    #[must_use]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        s0: u16,
        s1: u16,
        s2: u16,
        s3: u16,
        s4: u16,
        s5: u16,
        s6: u16,
        s7: u16,
    ) -> Self {
        Self::from_segments([s0, s1, s2, s3, s4, s5, s6, s7])
    }

    #[must_use]
    #[inline]
    pub const fn from_octets(octets: [u8; 16]) -> Self {
        Self { octets }
    }

    #[must_use]
    #[inline]
    pub const fn from_segments(segs: [u16; 8]) -> Self {
        let [s0, s1, s2, s3, s4, s5, s6, s7] = segs;
        let [a0, a1] = s0.to_be_bytes();
        let [b0, b1] = s1.to_be_bytes();
        let [c0, c1] = s2.to_be_bytes();
        let [d0, d1] = s3.to_be_bytes();
        let [e0, e1] = s4.to_be_bytes();
        let [f0, f1] = s5.to_be_bytes();
        let [g0, g1] = s6.to_be_bytes();
        let [h0, h1] = s7.to_be_bytes();
        Self {
            octets: [
                a0, a1, b0, b1, c0, c1, d0, d1, e0, e1, f0, f1, g0, g1, h0, h1,
            ],
        }
    }

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u128) -> Self {
        Self {
            octets: bits.to_be_bytes(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn octets(self) -> [u8; 16] {
        self.octets
    }

    #[must_use]
    #[inline]
    pub const fn segments(self) -> [u16; 8] {
        let [
            a0,
            a1,
            b0,
            b1,
            c0,
            c1,
            d0,
            d1,
            e0,
            e1,
            f0,
            f1,
            g0,
            g1,
            h0,
            h1,
        ] = self.octets;
        [
            u16::from_be_bytes([a0, a1]),
            u16::from_be_bytes([b0, b1]),
            u16::from_be_bytes([c0, c1]),
            u16::from_be_bytes([d0, d1]),
            u16::from_be_bytes([e0, e1]),
            u16::from_be_bytes([f0, f1]),
            u16::from_be_bytes([g0, g1]),
            u16::from_be_bytes([h0, h1]),
        ]
    }

    #[must_use]
    #[inline]
    pub const fn to_bits(self) -> u128 {
        u128::from_be_bytes(self.octets)
    }

    #[must_use]
    #[inline]
    pub const fn is_unspecified(self) -> bool {
        self.to_bits() == 0
    }

    #[must_use]
    #[inline]
    pub const fn is_loopback(self) -> bool {
        self.to_bits() == 1
    }

    #[must_use]
    #[inline]
    pub const fn is_multicast(self) -> bool {
        self.octets[0] == 0xff
    }

    #[must_use]
    #[inline]
    pub const fn is_unicast_link_local(self) -> bool {
        self.octets[0] == 0xfe && (self.octets[1] & 0xc0) == 0x80
    }

    #[must_use]
    #[inline]
    pub const fn is_unique_local(self) -> bool {
        (self.octets[0] & 0xfe) == 0xfc
    }

    #[must_use]
    #[inline]
    pub const fn is_documentation(self) -> bool {
        matches!(self.segments(), [0x2001, 0x0db8, ..])
    }

    /// Returns the embedded IPv4 address if this is an IPv4-mapped address (`::ffff:a.b.c.d`).
    #[must_use]
    #[inline]
    pub const fn to_ipv4_mapped(self) -> Option<Ipv4Addr> {
        match self.octets {
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d] => {
                Some(Ipv4Addr::new(a, b, c, d))
            }
            _ => None,
        }
    }

    /// Parses an IPv6 address (RFC 4291, including `::` compression and embedded IPv4)
    /// from ASCII bytes without allocation.
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }
        match parse_ipv6_prefix(input) {
            Ok((addr, consumed)) => {
                if consumed == input.len() {
                    Ok(addr)
                } else {
                    Err(AddrParseError::TrailingData)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Parses an IPv6 address from a `&str` without allocation.
    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    /// Formats this IPv6 address in canonical RFC 5952 form into a stack `[u8; 39]` buffer.
    ///
    /// - Compresses the longest run of two or more consecutive zero hextets to `::`
    ///   (first run wins ties).
    /// - Uses lowercase hex digits without leading zeros.
    /// - Renders IPv4-mapped addresses as `::ffff:a.b.c.d`.
    #[must_use]
    pub const fn format_array(self) -> ([u8; Self::MAX_STR_LEN], usize) {
        let mut out = [0u8; Self::MAX_STR_LEN];
        let mut pos = 0usize;

        if let Some(v4) = self.to_ipv4_mapped() {
            let prefix = b"::ffff:";
            let mut i = 0usize;
            while i < prefix.len() {
                if let Some(ch) = byte_at(prefix, i) {
                    set_byte(&mut out, pos, ch);
                    pos += 1;
                }
                i += 1;
            }
            let (v4_arr, v4_len) = v4.format_array();
            let mut j = 0usize;
            while j < v4_len {
                if let Some(ch) = byte_at(&v4_arr, j) {
                    set_byte(&mut out, pos, ch);
                    pos += 1;
                }
                j += 1;
            }
            return (out, pos);
        }

        let segs = self.segments();

        // Find longest run of >= 2 consecutive zero segments (earliest wins ties).
        let mut best_start = 8usize;
        let mut best_len = 0usize;
        let mut cur_start = 0usize;
        let mut cur_len = 0usize;
        let mut i = 0usize;
        while i < 8 {
            if u16_at(&segs, i) == 0 {
                if cur_len == 0 {
                    cur_start = i;
                }
                cur_len += 1;
                if cur_len > best_len {
                    best_start = cur_start;
                    best_len = cur_len;
                }
            } else {
                cur_len = 0;
            }
            i += 1;
        }
        if best_len < 2 {
            best_start = 8;
            best_len = 0;
        }

        let mut idx = 0usize;
        while idx < 8 {
            if idx == best_start {
                set_byte(&mut out, pos, b':');
                pos += 1;
                set_byte(&mut out, pos, b':');
                pos += 1;
                idx += best_len;
                continue;
            }
            if idx > 0 && idx != best_start + best_len {
                set_byte(&mut out, pos, b':');
                pos += 1;
            }
            pos = write_u16_hex_arr(&mut out, pos, u16_at(&segs, idx));
            idx += 1;
        }

        (out, pos)
    }

    /// Formats the address directly into `buf` without allocation.
    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let (arr, len) = self.format_array();
        let Some(slice) = arr.get(..len) else {
            return Err(CapError);
        };
        let _ = buf.put_slice(slice)?;
        Ok(len)
    }

    /// Formats the address directly into `out` without allocation.
    #[inline]
    pub fn write_to_str(self, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
        let (arr, len) = self.format_array();
        let Some(slice) = arr.get(..len) else {
            return Err(CapError);
        };
        let Ok(s) = core::str::from_utf8(slice) else {
            return Err(CapError);
        };
        out.try_push_str(s)?;
        Ok(len)
    }
}

impl Ord for Ipv6Addr {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.to_bits().cmp(&other.to_bits())
    }
}

impl PartialOrd for Ipv6Addr {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Ipv6Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (arr, len) = self.format_array();
        let Some(slice) = arr.get(..len) else {
            return Err(fmt::Error);
        };
        let Ok(s) = core::str::from_utf8(slice) else {
            return Err(fmt::Error);
        };
        f.write_str(s)
    }
}

impl fmt::Debug for Ipv6Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Ipv6Addr {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl From<[u8; 16]> for Ipv6Addr {
    #[inline]
    fn from(octets: [u8; 16]) -> Self {
        Self::from_octets(octets)
    }
}

impl From<[u16; 8]> for Ipv6Addr {
    #[inline]
    fn from(segs: [u16; 8]) -> Self {
        Self::from_segments(segs)
    }
}

impl From<u128> for Ipv6Addr {
    #[inline]
    fn from(bits: u128) -> Self {
        Self::from_bits(bits)
    }
}

/// Either an IPv4 or IPv6 address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpAddr {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl IpAddr {
    /// Maximum formatted ASCII length (IPv6 max).
    pub const MAX_STR_LEN: usize = Ipv6Addr::MAX_STR_LEN;

    #[must_use]
    #[inline]
    pub const fn is_ipv4(self) -> bool {
        matches!(self, Self::V4(_))
    }

    #[must_use]
    #[inline]
    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    #[must_use]
    #[inline]
    pub const fn is_unspecified(self) -> bool {
        match self {
            Self::V4(v4) => v4.is_unspecified(),
            Self::V6(v6) => v6.is_unspecified(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_loopback(self) -> bool {
        match self {
            Self::V4(v4) => v4.is_loopback(),
            Self::V6(v6) => v6.is_loopback(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_multicast(self) -> bool {
        match self {
            Self::V4(v4) => v4.is_multicast(),
            Self::V6(v6) => v6.is_multicast(),
        }
    }

    /// Parses either an IPv4 or IPv6 address from ASCII bytes without allocation.
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }
        // Any valid IPv6 address contains at least two ':' characters; IPv4 contains none.
        let mut i = 0usize;
        let mut has_colon = false;
        while i < input.len() {
            if matches!(byte_at(input, i), Some(b':')) {
                has_colon = true;
                break;
            }
            i += 1;
        }
        if has_colon {
            match Ipv6Addr::parse_bytes(input) {
                Ok(v6) => Ok(Self::V6(v6)),
                Err(e) => Err(e),
            }
        } else {
            match Ipv4Addr::parse_bytes(input) {
                Ok(v4) => Ok(Self::V4(v4)),
                Err(e) => Err(e),
            }
        }
    }

    /// Parses either an IPv4 or IPv6 address from a `&str` without allocation.
    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        match self {
            Self::V4(v4) => v4.write_to_buf(buf),
            Self::V6(v6) => v6.write_to_buf(buf),
        }
    }

    #[inline]
    pub fn write_to_str(self, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
        match self {
            Self::V4(v4) => v4.write_to_str(out),
            Self::V6(v6) => v6.write_to_str(out),
        }
    }
}

impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(v4) => fmt::Display::fmt(v4, f),
            Self::V6(v6) => fmt::Display::fmt(v6, f),
        }
    }
}

impl fmt::Debug for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for IpAddr {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl From<Ipv4Addr> for IpAddr {
    #[inline]
    fn from(v4: Ipv4Addr) -> Self {
        Self::V4(v4)
    }
}

impl From<Ipv6Addr> for IpAddr {
    #[inline]
    fn from(v6: Ipv6Addr) -> Self {
        Self::V6(v6)
    }
}

// ============================================================================
// Internal const parsers & formatters (zero indexing_slicing, zero unsafe)
// ============================================================================

#[inline]
pub(super) const fn byte_at(input: &[u8], idx: usize) -> Option<u8> {
    if idx >= input.len() {
        return None;
    }
    let (_, tail) = input.split_at(idx);
    match tail.split_first() {
        Some((&b, _)) => Some(b),
        None => None,
    }
}

#[inline]
pub(super) const fn set_byte(buf: &mut [u8], idx: usize, val: u8) {
    if idx < buf.len() {
        let (_, tail) = buf.split_at_mut(idx);
        if let Some((slot, _)) = tail.split_first_mut() {
            *slot = val;
        }
    }
}

#[inline]
const fn u16_at(arr: &[u16; 8], idx: usize) -> u16 {
    if idx >= 8 {
        return 0;
    }
    let (_, tail) = arr.split_at(idx);
    match tail.split_first() {
        Some((&v, _)) => v,
        None => 0,
    }
}

#[inline]
const fn set_u16(arr: &mut [u16; 8], idx: usize, val: u16) {
    if idx < 8 {
        let (_, tail) = arr.split_at_mut(idx);
        if let Some((slot, _)) = tail.split_first_mut() {
            *slot = val;
        }
    }
}

#[inline]
const fn u8_dec_len(v: u8) -> usize {
    1 + (v >= 10) as usize + (v >= 100) as usize
}

#[inline]
const fn write_u8_dec_arr<const N: usize>(out: &mut [u8; N], mut pos: usize, v: u8) -> usize {
    if v >= 100 {
        set_byte(out, pos, b'0' + (v / 100));
        pos += 1;
        set_byte(out, pos, b'0' + ((v / 10) % 10));
        pos += 1;
        set_byte(out, pos, b'0' + (v % 10));
    } else if v >= 10 {
        set_byte(out, pos, b'0' + (v / 10));
        pos += 1;
        set_byte(out, pos, b'0' + (v % 10));
    } else {
        set_byte(out, pos, b'0' + v);
    }
    pos + 1
}

#[inline]
const fn hex_digit_lower(nib: u8) -> u8 {
    if nib < 10 {
        b'0' + nib
    } else {
        b'a' + (nib - 10)
    }
}

#[inline]
const fn write_u16_hex_arr<const N: usize>(out: &mut [u8; N], mut pos: usize, v: u16) -> usize {
    if v == 0 {
        set_byte(out, pos, b'0');
        return pos + 1;
    }
    let mut started = false;
    let mut shift = 12u32;
    loop {
        #[allow(clippy::cast_possible_truncation)]
        let nib = ((v >> shift) & 0x0f) as u8;
        if nib != 0 || started {
            started = true;
            set_byte(out, pos, hex_digit_lower(nib));
            pos += 1;
        }
        if shift == 0 {
            break;
        }
        shift -= 4;
    }
    pos
}

#[inline]
const fn hex_val(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'a'..=b'f' => Some((b - b'a' + 10) as u16),
        b'A'..=b'F' => Some((b - b'A' + 10) as u16),
        _ => None,
    }
}

/// Parses a single IPv4 decimal octet starting at `input[pos]`.
/// Returns `(value, next_pos)`. Rejects leading zeros (`00`, `01`) and values `> 255`.
const fn parse_octet_at(input: &[u8], pos: usize) -> Result<(u8, usize), AddrParseError> {
    let Some(first) = byte_at(input, pos) else {
        return Err(AddrParseError::InvalidSyntax);
    };
    if !first.is_ascii_digit() {
        return Err(AddrParseError::InvalidSyntax);
    }
    let mut val = (first - b'0') as u16;
    let mut i = pos + 1;
    let mut digits = 1usize;

    while let Some(b) = byte_at(input, i) {
        if !b.is_ascii_digit() {
            break;
        }
        if val == 0 {
            return Err(AddrParseError::LeadingZero);
        }
        digits += 1;
        if digits > 3 {
            return Err(AddrParseError::ValueOverflow);
        }
        val = val * 10 + (b - b'0') as u16;
        i += 1;
    }

    if val > 255 {
        return Err(AddrParseError::ValueOverflow);
    }
    #[allow(clippy::cast_possible_truncation)]
    Ok((val as u8, i))
}

/// Parses an IPv4 address at the beginning of `input`, returning `(addr, bytes_consumed)`.
pub(super) const fn parse_ipv4_prefix(input: &[u8]) -> Result<(Ipv4Addr, usize), AddrParseError> {
    let (a, pos) = match parse_octet_at(input, 0) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if !matches!(byte_at(input, pos), Some(b'.')) {
        return Err(AddrParseError::InvalidSyntax);
    }
    let (b, pos) = match parse_octet_at(input, pos + 1) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if !matches!(byte_at(input, pos), Some(b'.')) {
        return Err(AddrParseError::InvalidSyntax);
    }
    let (c, pos) = match parse_octet_at(input, pos + 1) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if !matches!(byte_at(input, pos), Some(b'.')) {
        return Err(AddrParseError::InvalidSyntax);
    }
    let (d, pos) = match parse_octet_at(input, pos + 1) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok((Ipv4Addr::new(a, b, c, d), pos))
}

/// Parses a `u16` port or decimal number (no leading zeros except `"0"` itself) from `input`.
pub(super) const fn parse_u16_dec(input: &[u8]) -> Result<u16, AddrParseError> {
    let Some(first) = byte_at(input, 0) else {
        return Err(AddrParseError::Empty);
    };
    if !first.is_ascii_digit() {
        return Err(AddrParseError::InvalidSyntax);
    }
    if first == b'0' {
        return if input.len() == 1 {
            Ok(0)
        } else {
            Err(AddrParseError::LeadingZero)
        };
    }
    let mut val = (first - b'0') as u32;
    let mut i = 1usize;
    while let Some(b) = byte_at(input, i) {
        if !b.is_ascii_digit() {
            return Err(AddrParseError::InvalidSyntax);
        }
        val = val * 10 + (b - b'0') as u32;
        if val > u16::MAX as u32 {
            return Err(AddrParseError::ValueOverflow);
        }
        i += 1;
    }
    #[allow(clippy::cast_possible_truncation)]
    Ok(val as u16)
}

/// Parses a `u32` decimal number (no leading zeros except `"0"` itself) from `input`.
pub(super) const fn parse_u32_dec(input: &[u8]) -> Result<u32, AddrParseError> {
    let Some(first) = byte_at(input, 0) else {
        return Err(AddrParseError::Empty);
    };
    if !first.is_ascii_digit() {
        return Err(AddrParseError::InvalidSyntax);
    }
    if first == b'0' {
        return if input.len() == 1 {
            Ok(0)
        } else {
            Err(AddrParseError::LeadingZero)
        };
    }
    let mut val = (first - b'0') as u64;
    let mut i = 1usize;
    while let Some(b) = byte_at(input, i) {
        if !b.is_ascii_digit() {
            return Err(AddrParseError::InvalidSyntax);
        }
        val = val * 10 + (b - b'0') as u64;
        if val > u32::MAX as u64 {
            return Err(AddrParseError::ValueOverflow);
        }
        i += 1;
    }
    #[allow(clippy::cast_possible_truncation)]
    Ok(val as u32)
}

/// Parses an IPv6 address starting at `input[0]`, returning `(addr, bytes_consumed)`.
///
/// Stops before non-IPv6 delimiters such as `]`, `/`, `%`, or end-of-slice.
#[allow(clippy::too_many_lines)]
pub(super) const fn parse_ipv6_prefix(input: &[u8]) -> Result<(Ipv6Addr, usize), AddrParseError> {
    let mut head = [0u16; 8];
    let mut head_len = 0usize;
    let mut tail = [0u16; 8];
    let mut tail_len = 0usize;
    let mut has_compress = false;
    let mut pos = 0usize;

    // Leading `::` check.
    if matches!(byte_at(input, 0), Some(b':')) {
        if matches!(byte_at(input, 1), Some(b':')) {
            has_compress = true;
            pos = 2;
        } else {
            return Err(AddrParseError::InvalidSyntax);
        }
    }

    loop {
        let total = head_len + tail_len;
        // Stop at end of input or known outer delimiters (`]`, `/`, `%`).
        let Some(next) = byte_at(input, pos) else {
            break;
        };
        if next == b']' || next == b'/' || next == b'%' {
            break;
        }

        // If we already saw at least one group and did not just consume `::`, expect `:`.
        let just_compressed = has_compress && tail_len == 0;
        if (head_len > 0 || tail_len > 0) && !just_compressed {
            if next != b':' {
                return Err(AddrParseError::InvalidSyntax);
            }
            pos += 1;
            // Check for `::` compression after a segment.
            if matches!(byte_at(input, pos), Some(b':')) {
                if has_compress {
                    return Err(AddrParseError::MultipleCompressions);
                }
                has_compress = true;
                pos += 1;
                // Trailing `::` at end or before delimiter is valid.
                match byte_at(input, pos) {
                    None | Some(b']' | b'/' | b'%') => break,
                    _ => continue,
                }
            }
            // A single trailing `:` with nothing after is invalid.
            if matches!(byte_at(input, pos), None | Some(b']' | b'/' | b'%')) {
                return Err(AddrParseError::InvalidSyntax);
            }
        }

        // Scan up to 4 hex digits to see whether this group is a hex segment or embedded IPv4.
        let group_start = pos;
        let mut val = 0u16;
        let mut hex_digits = 0usize;
        while let Some(b) = byte_at(input, pos) {
            if let Some(d) = hex_val(b) {
                hex_digits += 1;
                if hex_digits > 4 {
                    return Err(AddrParseError::ValueOverflow);
                }
                val = (val << 4) | d;
                pos += 1;
            } else {
                break;
            }
        }

        if hex_digits == 0 {
            return Err(AddrParseError::InvalidSyntax);
        }

        // If immediately followed by `.`, backtrack and parse an embedded IPv4 address (2 segments).
        if matches!(byte_at(input, pos), Some(b'.')) {
            if total + 2 > 8 {
                return Err(AddrParseError::InvalidSyntax);
            }
            let v4_tail = input.split_at(group_start).1;
            let (v4, v4_consumed) = match parse_ipv4_prefix(v4_tail) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            let [a, b, c, d] = v4.octets();
            let hi = u16::from_be_bytes([a, b]);
            let lo = u16::from_be_bytes([c, d]);
            if has_compress {
                set_u16(&mut tail, tail_len, hi);
                set_u16(&mut tail, tail_len + 1, lo);
                tail_len += 2;
            } else {
                set_u16(&mut head, head_len, hi);
                set_u16(&mut head, head_len + 1, lo);
                head_len += 2;
            }
            pos = group_start + v4_consumed;
            // Embedded IPv4 must be the final component of an IPv6 address.
            break;
        }

        if total >= 8 {
            return Err(AddrParseError::InvalidSyntax);
        }
        if has_compress {
            set_u16(&mut tail, tail_len, val);
            tail_len += 1;
        } else {
            set_u16(&mut head, head_len, val);
            head_len += 1;
        }
    }

    let total = head_len + tail_len;
    if has_compress {
        // RFC 4291: `::` must represent at least one 16-bit group (so total <= 7).
        if total >= 8 {
            return Err(AddrParseError::InvalidSyntax);
        }
    } else if total != 8 {
        return Err(AddrParseError::InvalidSyntax);
    }

    let mut segs = [0u16; 8];
    let mut i = 0usize;
    while i < head_len {
        set_u16(&mut segs, i, u16_at(&head, i));
        i += 1;
    }
    let tail_offset = 8 - tail_len;
    let mut j = 0usize;
    while j < tail_len {
        set_u16(&mut segs, tail_offset + j, u16_at(&tail, j));
        j += 1;
    }

    Ok((Ipv6Addr::from_segments(segs), pos))
}
