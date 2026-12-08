use core::cmp::Ordering;
use core::fmt;
use core::mem::MaybeUninit;
use core::str::FromStr;

use carbyne_bytes::{
    ByteBuf, DEC_PAIR_LUT, FixedStr, HEX_LOWER_LUT, UninitWriter, push_uninit_array,
    push_uninit_byte,
};
use carbyne_collections::CapError;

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

        f.pad(msg)
    }
}

impl core::error::Error for AddrParseError {}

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
            Ok((addr, rest)) => {
                if rest.is_empty() {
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
        u8_dec_len(a)
            .wrapping_add(u8_dec_len(b))
            .wrapping_add(u8_dec_len(c))
            .wrapping_add(u8_dec_len(d))
            .wrapping_add(3)
    }

    /// Formats the address into a stack `[u8; 15]` buffer and returns `(buf, len)`.
    #[must_use]
    #[inline]
    pub const fn format_array(self) -> ([u8; Self::MAX_STR_LEN], usize) {
        let [a, b, c, d] = self.octets;
        let mut out = [0u8; Self::MAX_STR_LEN];
        let mut rem: &mut [u8] = &mut out;
        rem = write_u8_dec_slice(rem, a);
        rem = push_slice_byte(rem, b'.');
        rem = write_u8_dec_slice(rem, b);
        rem = push_slice_byte(rem, b'.');
        rem = write_u8_dec_slice(rem, c);
        rem = push_slice_byte(rem, b'.');
        rem = write_u8_dec_slice(rem, d);
        let len = Self::MAX_STR_LEN.wrapping_sub(rem.len());
        (out, len)
    }

    #[inline]
    pub(crate) fn write_uninit(self, out: &mut UninitWriter<'_>) -> Result<(), CapError> {
        let [o0, o1, o2, o3] = self.octets;
        let mut rem = out.take_rem();
        rem = write_u8_dec_uninit_slice(rem, o0)?;
        rem = push_uninit_byte(rem, b'.')?;
        rem = write_u8_dec_uninit_slice(rem, o1)?;
        rem = push_uninit_byte(rem, b'.')?;
        rem = write_u8_dec_uninit_slice(rem, o2)?;
        rem = push_uninit_byte(rem, b'.')?;
        rem = write_u8_dec_uninit_slice(rem, o3)?;
        out.restore_rem(rem);
        Ok(())
    }

    /// Formats the address directly into `buf` without allocation.
    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        buf.write_uninit(|w| self.write_uninit(w))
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

        f.pad(s)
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
        matches!(self.octets, [0x20, 0x01, 0x0d, 0xb8, ..])
    }

    /// Returns the embedded IPv4 address if this is an IPv4-mapped address (`::ffff:a.b.c.d`).
    #[must_use]
    #[inline]
    pub const fn to_ipv4_mapped(self) -> Option<Ipv4Addr> {
        if (self.to_bits() >> 32) == 0x0000_ffff {
            let [.., a, b, c, d] = self.octets;
            Some(Ipv4Addr::new(a, b, c, d))
        } else {
            None
        }
    }

    /// Parses an IPv6 address (RFC 4291, including `::` compression and embedded IPv4)
    /// from ASCII bytes without allocation.
    #[inline]
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }

        match parse_ipv6_prefix(input) {
            Ok((addr, rest)) => {
                if rest.is_empty() {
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
        let bits = self.to_bits();
        if bits == 0 {
            out = [
                b':', b':', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ];

            return (out, 2);
        }

        if bits == 1 {
            out = [
                b':', b':', b'1', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ];

            return (out, 3);
        }

        let mut rem: &mut [u8] = &mut out;

        if let Some(v4) = self.to_ipv4_mapped() {
            let [a, b, c, d] = v4.octets();
            if let [p0, p1, p2, p3, p4, p5, p6, rest @ ..] = rem {
                *p0 = b':';
                *p1 = b':';
                *p2 = b'f';
                *p3 = b'f';
                *p4 = b'f';
                *p5 = b'f';
                *p6 = b':';
                rem = rest;
            }

            rem = write_u8_dec_slice(rem, a);
            rem = push_slice_byte(rem, b'.');
            rem = write_u8_dec_slice(rem, b);
            rem = push_slice_byte(rem, b'.');
            rem = write_u8_dec_slice(rem, c);
            rem = push_slice_byte(rem, b'.');
            rem = write_u8_dec_slice(rem, d);
            let rem_len = rem.len();
            return (out, Self::MAX_STR_LEN.wrapping_sub(rem_len));
        }

        let segs = self.segments();
        let (best_start, best_len) = longest_zero_run(segs);
        let best_end = best_start.wrapping_add(best_len);

        let mut idx = 0usize;
        while idx < 8 {
            if idx == best_start {
                if let [c0, c1, rest @ ..] = rem {
                    *c0 = b':';
                    *c1 = b':';
                    rem = rest;
                }

                idx = best_end;
                continue;
            }

            if idx > 0 && idx != best_end {
                rem = push_slice_byte(rem, b':');
            }

            rem = write_u16_hex_slice(rem, seg_at(segs, idx));
            idx = idx.wrapping_add(1);
        }

        let rem_len = rem.len();
        (out, Self::MAX_STR_LEN.wrapping_sub(rem_len))
    }

    pub(crate) fn write_uninit(self, w: &mut UninitWriter<'_>) -> Result<(), CapError> {
        let bits = self.to_bits();
        if bits == 0 {
            return w.put_array(*b"::");
        }

        if bits == 1 {
            return w.put_array(*b"::1");
        }

        if let Some(v4) = self.to_ipv4_mapped() {
            w.put_array(*b"::ffff:")?;
            return v4.write_uninit(w);
        }

        let segs = self.segments();
        let (best_start, best_len) = longest_zero_run(segs);
        let best_end = best_start.wrapping_add(best_len);

        let mut rem = w.take_rem();
        let mut idx = 0usize;
        while idx < 8 {
            if idx == best_start {
                rem = push_uninit_array(rem, *b"::")?;
                idx = best_end;
                continue;
            }

            if idx > 0 && idx != best_end {
                rem = push_uninit_byte(rem, b':')?;
            }

            rem = write_u16_hex_uninit_slice(rem, seg_at(segs, idx))?;
            idx = idx.wrapping_add(1);
        }

        w.restore_rem(rem);
        Ok(())
    }

    /// Formats the address directly into `buf` without allocation.
    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        buf.write_uninit(|w| self.write_uninit(w))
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

        f.pad(s)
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
/// Internet Protocol address family (`V4` vs `V6`).
///
/// Preferred over bare `ipv6: bool` flags across socket creation, DNS, HTTP, and simulator APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpVersion {
    V4,
    V6,
}

impl IpVersion {
    #[must_use]
    #[inline]
    pub const fn is_v4(self) -> bool {
        matches!(self, Self::V4)
    }

    #[must_use]
    #[inline]
    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6)
    }
}

impl fmt::Display for IpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 => f.write_str("IPv4"),
            Self::V6 => f.write_str("IPv6"),
        }
    }
}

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
    pub const fn version(self) -> IpVersion {
        match self {
            Self::V4(_) => IpVersion::V4,
            Self::V6(_) => IpVersion::V6,
        }
    }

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

    /// Converts IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into [`IpAddr::V4`], leaving all
    /// other addresses unchanged.
    #[must_use]
    #[inline]
    pub const fn to_canonical(self) -> Self {
        match self {
            Self::V4(_) => self,
            Self::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4),
                None => Self::V6(v6),
            },
        }
    }

    /// Parses either an IPv4 or IPv6 address from ASCII bytes without allocation.
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }

        if slice_has_colon(input) {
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
pub(super) const fn slice_has_colon(mut s: &[u8]) -> bool {
    while let [b, rest @ ..] = s {
        if *b == b':' {
            return true;
        }

        s = rest;
    }

    false
}

#[inline]
const fn u8_dec_len(v: u8) -> usize {
    1usize
        .wrapping_add((v >= 10) as usize)
        .wrapping_add((v >= 100) as usize)
}

#[inline]
const fn dec_pair(val_lt_100: u8) -> [u8; 2] {
    let off = (val_lt_100 as usize).wrapping_mul(2);
    if off < DEC_PAIR_LUT.len() {
        let (_, tail) = DEC_PAIR_LUT.split_at(off);
        if let Some(&pair) = tail.first_chunk::<2>() {
            return pair;
        }
    }

    *b"00"
}

#[inline]
const fn hex_lower(nib: u16) -> u8 {
    let idx = (nib & 0x0f) as usize;
    let (_, tail) = HEX_LOWER_LUT.split_at(idx);
    match tail.first() {
        Some(&b) => b,
        None => b'0',
    }
}

#[inline]
const fn push_slice_byte(rem: &mut [u8], b: u8) -> &mut [u8] {
    if rem.is_empty() {
        return rem;
    }

    let (slot, next) = rem.split_at_mut(1);
    if let [dst] = slot {
        *dst = b;
    }

    next
}

#[inline]
const fn write_u8_dec_slice(rem: &mut [u8], v: u8) -> &mut [u8] {
    if v >= 100 {
        if rem.len() < 3 {
            return rem;
        }

        let (hundreds, tail_val) = if v >= 200 {
            (b'2', v.wrapping_sub(200))
        } else {
            (b'1', v.wrapping_sub(100))
        };

        let [d1, d2] = dec_pair(tail_val);
        let (dst, rest) = rem.split_at_mut(3);
        if let [o0, o1, o2] = dst {
            *o0 = hundreds;
            *o1 = d1;
            *o2 = d2;
        }

        rest
    } else if v >= 10 {
        if rem.len() < 2 {
            return rem;
        }

        let [d0, d1] = dec_pair(v);
        let (dst, rest) = rem.split_at_mut(2);
        if let [o0, o1] = dst {
            *o0 = d0;
            *o1 = d1;
        }

        rest
    } else {
        push_slice_byte(rem, b'0'.wrapping_add(v))
    }
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(super) const fn write_u16_dec_uninit_slice(
    rem: &mut [MaybeUninit<u8>],
    v: u16,
) -> Result<&mut [MaybeUninit<u8>], CapError> {
    if v < 10 {
        return push_uninit_byte(rem, b'0'.wrapping_add(v as u8));
    }

    if v < 100 {
        return push_uninit_array(rem, dec_pair(v as u8));
    }

    if v < 10_000 {
        let hi = (v / 100) as u8;
        let [d2, d3] = dec_pair((v % 100) as u8);
        if hi < 10 {
            return push_uninit_array(rem, [b'0'.wrapping_add(hi), d2, d3]);
        }

        let [d0, d1] = dec_pair(hi);
        return push_uninit_array(rem, [d0, d1, d2, d3]);
    }

    let top = (v / 10_000) as u8;
    let rem4 = v % 10_000;
    let [d1, d2] = dec_pair((rem4 / 100) as u8);
    let [d3, d4] = dec_pair((rem4 % 100) as u8);
    push_uninit_array(rem, [b'0'.wrapping_add(top), d1, d2, d3, d4])
}

#[inline]
pub(super) fn write_u32_dec_uninit(w: &mut UninitWriter<'_>, mut v: u32) -> Result<(), CapError> {
    if let Ok(short) = u16::try_from(v) {
        let mut rem = w.take_rem();
        rem = write_u16_dec_uninit_slice(rem, short)?;
        w.restore_rem(rem);
        return Ok(());
    }

    let mut tmp = [0u8; 10];
    let mut pos = 10usize;
    while v > 0 {
        pos = pos.wrapping_sub(1);
        #[allow(clippy::cast_possible_truncation)]
        let digit = (v % 10) as u8;
        v /= 10;
        let (_, tail) = tmp.split_at_mut(pos);
        if let [slot, ..] = tail {
            *slot = b'0'.wrapping_add(digit);
        }
    }

    w.put_slice(tmp.split_at(pos).1)
}

#[inline]
const fn write_u8_dec_uninit_slice(
    rem: &mut [MaybeUninit<u8>],
    v: u8,
) -> Result<&mut [MaybeUninit<u8>], CapError> {
    if v >= 100 {
        let (hundreds, tail_val) = if v >= 200 {
            (b'2', v.wrapping_sub(200))
        } else {
            (b'1', v.wrapping_sub(100))
        };

        let [d1, d2] = dec_pair(tail_val);
        push_uninit_array(rem, [hundreds, d1, d2])
    } else if v >= 10 {
        push_uninit_array(rem, dec_pair(v))
    } else {
        push_uninit_byte(rem, b'0'.wrapping_add(v))
    }
}

#[inline]
const fn seg_at(segs: [u16; 8], idx: usize) -> u16 {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = segs;
    match idx {
        0 => s0,
        1 => s1,
        2 => s2,
        3 => s3,
        4 => s4,
        5 => s5,
        6 => s6,
        _ => s7,
    }
}

/// Compile-time 256-byte table mapping an 8-bit zero-segment mask `z` to `(best_start << 4) | best_len`
/// (or `0x80` when no run of `>= 2` consecutive zero segments exists).
const ZERO_RUN_LUT: [u8; 256] = {
    let mut lut = [0x80u8; 256];
    let mut z = 0usize;
    while z < 256 {
        let mut best_start = 8u8;
        let mut best_len = 0u8;
        let mut cur_start = 0u8;
        let mut cur_len = 0u8;
        let mut bit = 0u8;

        while bit < 8 {
            if ((z >> bit) & 1) != 0 {
                if cur_len == 0 {
                    cur_start = bit;
                }

                cur_len = cur_len.wrapping_add(1);
            } else {
                if cur_len >= 2 && cur_len > best_len {
                    best_start = cur_start;
                    best_len = cur_len;
                }

                cur_len = 0;
            }

            bit = bit.wrapping_add(1);
        }

        if cur_len >= 2 && cur_len > best_len {
            best_start = cur_start;
            best_len = cur_len;
        }

        let (_, tail) = lut.split_at_mut(z);
        if let [slot, ..] = tail {
            *slot = (best_start << 4) | best_len;
        }

        z = z.wrapping_add(1);
    }

    lut
};

/// Finds the longest run of `>= 2` consecutive zero segments in `segs` (RFC 5952 §4.2: first run wins ties).
/// Returns `(8, 0)` if no run of length `>= 2` exists.
#[inline]
const fn longest_zero_run(segs: [u16; 8]) -> (usize, usize) {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = segs;
    let z: u8 = ((s0 == 0) as u8)
        | (((s1 == 0) as u8) << 1)
        | (((s2 == 0) as u8) << 2)
        | (((s3 == 0) as u8) << 3)
        | (((s4 == 0) as u8) << 4)
        | (((s5 == 0) as u8) << 5)
        | (((s6 == 0) as u8) << 6)
        | (((s7 == 0) as u8) << 7);

    let (_, tail) = ZERO_RUN_LUT.split_at(z as usize);
    let packed = match tail.first() {
        Some(&v) => v,
        None => 0x80,
    };

    ((packed >> 4) as usize, (packed & 0x0f) as usize)
}

#[inline]
const fn write_u16_hex_slice(rem: &mut [u8], v: u16) -> &mut [u8] {
    if v < 0x10 {
        push_slice_byte(rem, hex_lower(v))
    } else if v < 0x100 {
        if rem.len() < 2 {
            return rem;
        }

        let (dst, rest) = rem.split_at_mut(2);
        if let [o0, o1] = dst {
            *o0 = hex_lower(v >> 4);
            *o1 = hex_lower(v);
        }

        rest
    } else if v < 0x1000 {
        if rem.len() < 3 {
            return rem;
        }

        let (dst, rest) = rem.split_at_mut(3);
        if let [o0, o1, o2] = dst {
            *o0 = hex_lower(v >> 8);
            *o1 = hex_lower(v >> 4);
            *o2 = hex_lower(v);
        }

        rest
    } else {
        if rem.len() < 4 {
            return rem;
        }

        let (dst, rest) = rem.split_at_mut(4);
        if let [o0, o1, o2, o3] = dst {
            *o0 = hex_lower(v >> 12);
            *o1 = hex_lower(v >> 8);
            *o2 = hex_lower(v >> 4);
            *o3 = hex_lower(v);
        }

        rest
    }
}

#[inline]
const fn write_u16_hex_uninit_slice(
    rem: &mut [MaybeUninit<u8>],
    v: u16,
) -> Result<&mut [MaybeUninit<u8>], CapError> {
    if v < 0x10 {
        push_uninit_byte(rem, hex_lower(v))
    } else if v < 0x100 {
        push_uninit_array(rem, [hex_lower(v >> 4), hex_lower(v)])
    } else if v < 0x1000 {
        push_uninit_array(rem, [hex_lower(v >> 8), hex_lower(v >> 4), hex_lower(v)])
    } else {
        push_uninit_array(
            rem,
            [
                hex_lower(v >> 12),
                hex_lower(v >> 8),
                hex_lower(v >> 4),
                hex_lower(v),
            ],
        )
    }
}

#[inline]
const fn hex_val(b: u8) -> Option<u16> {
    let d = b.wrapping_sub(b'0');
    if d <= 9 {
        return Some(d as u16);
    }

    let h = (b | 0x20).wrapping_sub(b'a');
    if h <= 5 {
        return Some(h.wrapping_add(10) as u16);
    }

    None
}

/// Parses a single IPv4 decimal octet at the front of `s`.
/// Rejects leading zeros (`00`, `01`) and values `> 255`.
#[inline(always)]
#[allow(clippy::cast_possible_truncation, clippy::inline_always)]
const fn parse_octet(s: &[u8]) -> Result<(u8, &[u8]), AddrParseError> {
    let [b0, rest0 @ ..] = s else {
        return Err(AddrParseError::InvalidSyntax);
    };

    let d0 = b0.wrapping_sub(b'0');
    if d0 > 9 {
        return Err(AddrParseError::InvalidSyntax);
    }

    let [b1, rest1 @ ..] = rest0 else {
        return Ok((d0, rest0));
    };

    let d1 = b1.wrapping_sub(b'0');
    if d1 > 9 {
        return Ok((d0, rest0));
    }

    if d0 == 0 {
        return Err(AddrParseError::LeadingZero);
    }

    let val2 = (d0 as u16).wrapping_mul(10).wrapping_add(d1 as u16);

    let [b2, rest2 @ ..] = rest1 else {
        return Ok((val2 as u8, rest1));
    };

    let d2 = b2.wrapping_sub(b'0');
    if d2 > 9 {
        return Ok((val2 as u8, rest1));
    }

    let val3 = val2.wrapping_mul(10).wrapping_add(d2 as u16);
    if val3 > 255 {
        return Err(AddrParseError::ValueOverflow);
    }

    if let [b3, ..] = rest2
        && b3.wrapping_sub(b'0') <= 9
    {
        return Err(AddrParseError::ValueOverflow);
    }

    Ok((val3 as u8, rest2))
}

/// Parses an IPv4 address at the beginning of `input`, returning `(addr, remaining_bytes)`.
#[inline]
pub(super) const fn parse_ipv4_prefix(input: &[u8]) -> Result<(Ipv4Addr, &[u8]), AddrParseError> {
    let (o0, rest) = match parse_octet(input) {
        Ok(parsed) => parsed,
        Err(err) => return Err(err),
    };

    let [b'.', rest @ ..] = rest else {
        return Err(AddrParseError::InvalidSyntax);
    };

    let (o1, rest) = match parse_octet(rest) {
        Ok(parsed) => parsed,
        Err(err) => return Err(err),
    };

    let [b'.', rest @ ..] = rest else {
        return Err(AddrParseError::InvalidSyntax);
    };

    let (o2, rest) = match parse_octet(rest) {
        Ok(parsed) => parsed,
        Err(err) => return Err(err),
    };

    let [b'.', rest @ ..] = rest else {
        return Err(AddrParseError::InvalidSyntax);
    };

    let (o3, rest) = match parse_octet(rest) {
        Ok(parsed) => parsed,
        Err(err) => return Err(err),
    };

    Ok((Ipv4Addr::new(o0, o1, o2, o3), rest))
}

/// Parses a `u16` port or decimal number (no leading zeros except `"0"` itself) from `input`.
pub(super) const fn parse_u16_dec(input: &[u8]) -> Result<u16, AddrParseError> {
    let [first, tail @ ..] = input else {
        return Err(AddrParseError::Empty);
    };

    let mut rest = tail;
    let d0 = first.wrapping_sub(b'0');
    if d0 > 9 {
        return Err(AddrParseError::InvalidSyntax);
    }

    if d0 == 0 {
        return if rest.is_empty() {
            Ok(0)
        } else {
            while let [byte, next @ ..] = rest {
                if byte.wrapping_sub(b'0') > 9 {
                    return Err(AddrParseError::InvalidSyntax);
                }

                rest = next;
            }

            Err(AddrParseError::LeadingZero)
        };
    }

    let mut val = d0 as u32;
    while let [byte, next @ ..] = rest {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return Err(AddrParseError::InvalidSyntax);
        }

        val = val.wrapping_mul(10).wrapping_add(digit as u32);
        if val > u16::MAX as u32 {
            return Err(AddrParseError::ValueOverflow);
        }

        rest = next;
    }

    #[allow(clippy::cast_possible_truncation)]
    Ok(val as u16)
}

/// Parses a `u32` decimal number (no leading zeros except `"0"` itself) from `input`.
pub(super) const fn parse_u32_dec(input: &[u8]) -> Result<u32, AddrParseError> {
    let [first, tail @ ..] = input else {
        return Err(AddrParseError::Empty);
    };

    let mut rest = tail;
    let d0 = first.wrapping_sub(b'0');
    if d0 > 9 {
        return Err(AddrParseError::InvalidSyntax);
    }

    if d0 == 0 {
        return if rest.is_empty() {
            Ok(0)
        } else {
            while let [byte, next @ ..] = rest {
                if byte.wrapping_sub(b'0') > 9 {
                    return Err(AddrParseError::InvalidSyntax);
                }

                rest = next;
            }

            Err(AddrParseError::LeadingZero)
        };
    }

    let mut val = d0 as u64;
    while let [byte, next @ ..] = rest {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return Err(AddrParseError::InvalidSyntax);
        }

        val = val.wrapping_mul(10).wrapping_add(digit as u64);
        if val > u32::MAX as u64 {
            return Err(AddrParseError::ValueOverflow);
        }

        rest = next;
    }

    #[allow(clippy::cast_possible_truncation)]
    Ok(val as u32)
}

/// Parses a CIDR prefix length (`0..=max_len`, no leading zeros) from `input`.
pub(super) const fn parse_prefix_len_dec(input: &[u8], max_len: u8) -> Result<u8, AddrParseError> {
    let [first, tail @ ..] = input else {
        return Err(AddrParseError::InvalidPrefixLen);
    };

    let mut rest = tail;
    let d0 = first.wrapping_sub(b'0');
    if d0 > 9 {
        return Err(AddrParseError::InvalidSyntax);
    }

    if d0 == 0 {
        while let [byte, next @ ..] = rest {
            if byte.wrapping_sub(b'0') > 9 {
                return Err(AddrParseError::InvalidSyntax);
            }

            rest = next;
        }

        return if input.len() == 1 {
            Ok(0)
        } else {
            Err(AddrParseError::LeadingZero)
        };
    }

    let mut val = d0 as u16;
    while let [byte, next @ ..] = rest {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return Err(AddrParseError::InvalidSyntax);
        }

        val = val.saturating_mul(10).saturating_add(digit as u16);
        rest = next;
    }

    if val > max_len as u16 {
        return Err(AddrParseError::InvalidPrefixLen);
    }

    #[allow(clippy::cast_possible_truncation)]
    Ok(val as u8)
}

/// Parses an IPv6 address starting at `input[0]`, returning `(addr, remaining_bytes)`.
///
/// Stops before outer delimiters (`]`, `/`, `%`, or end-of-slice).
#[allow(clippy::too_many_lines)]
pub(super) const fn parse_ipv6_prefix(input: &[u8]) -> Result<(Ipv6Addr, &[u8]), AddrParseError> {
    let mut head_bits = 0u128;
    let mut head_len = 0u32;
    let mut tail_bits = 0u128;
    let mut tail_len = 0u32;
    let mut has_compress = false;
    let mut cur = input;

    // Leading `::` check.
    if let [b':', after_first @ ..] = cur {
        if let [b':', after_second @ ..] = after_first {
            has_compress = true;
            cur = after_second;
        } else {
            return Err(AddrParseError::InvalidSyntax);
        }
    }

    loop {
        let total = head_len.wrapping_add(tail_len);
        let [next, ..] = cur else {
            break;
        };

        if *next == b']' || *next == b'/' || *next == b'%' {
            break;
        }

        // If we already saw at least one group and did not just consume `::`, expect `:`.
        let just_compressed = has_compress && tail_len == 0;
        if total > 0 && !just_compressed {
            let [b':', after_colon @ ..] = cur else {
                return Err(AddrParseError::InvalidSyntax);
            };

            if let [b':', after_dbl @ ..] = after_colon {
                if has_compress {
                    return Err(AddrParseError::MultipleCompressions);
                }

                has_compress = true;
                cur = after_dbl;
                match cur {
                    [] | [b']' | b'/' | b'%', ..] => break,
                    _ => continue,
                }
            }

            cur = after_colon;
            if matches!(cur, [] | [b']' | b'/' | b'%', ..]) {
                return Err(AddrParseError::InvalidSyntax);
            }
        }

        let group_slice = cur;
        let [b0, r0 @ ..] = cur else {
            return Err(AddrParseError::InvalidSyntax);
        };

        let Some(mut val) = hex_val(*b0) else {
            return Err(AddrParseError::InvalidSyntax);
        };

        cur = r0;
        if let [b1, r1 @ ..] = cur
            && let Some(d1) = hex_val(*b1)
        {
            val = (val << 4) | d1;
            cur = r1;
            if let [b2, r2 @ ..] = cur
                && let Some(d2) = hex_val(*b2)
            {
                val = (val << 4) | d2;
                cur = r2;
                if let [b3, r3 @ ..] = cur
                    && let Some(d3) = hex_val(*b3)
                {
                    val = (val << 4) | d3;
                    cur = r3;
                    if let [b4, ..] = cur
                        && hex_val(*b4).is_some()
                    {
                        return Err(AddrParseError::ValueOverflow);
                    }
                }
            }
        }

        // Embedded IPv4 address (2 segments) at the end of the IPv6 address.
        if matches!(cur, [b'.', ..]) {
            if total.wrapping_add(2) > 8 {
                return Err(AddrParseError::InvalidSyntax);
            }

            let (v4, after_v4) = match parse_ipv4_prefix(group_slice) {
                Ok(parsed) => parsed,
                Err(err) => return Err(err),
            };

            let v4_u128 = v4.to_bits() as u128;
            if has_compress {
                tail_bits = (tail_bits << 32) | v4_u128;
                tail_len = tail_len.wrapping_add(2);
            } else {
                head_bits = (head_bits << 32) | v4_u128;
                head_len = head_len.wrapping_add(2);
            }

            cur = after_v4;
            break;
        }

        if total >= 8 {
            return Err(AddrParseError::InvalidSyntax);
        }

        let seg_u128 = val as u128;
        if has_compress {
            tail_bits = (tail_bits << 16) | seg_u128;
            tail_len = tail_len.wrapping_add(1);
        } else {
            head_bits = (head_bits << 16) | seg_u128;
            head_len = head_len.wrapping_add(1);
        }
    }

    let total = head_len.wrapping_add(tail_len);
    if has_compress {
        // RFC 4291: `::` must represent at least one 16-bit group (`total <= 7`).
        if total >= 8 {
            return Err(AddrParseError::InvalidSyntax);
        }

        if head_len > 0 {
            head_bits <<= 8u32.wrapping_sub(head_len).wrapping_mul(16);
        }
    } else if total != 8 {
        return Err(AddrParseError::InvalidSyntax);
    }

    Ok((Ipv6Addr::from_bits(head_bits | tail_bits), cur))
}
