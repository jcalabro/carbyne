use core::fmt;
use core::str::FromStr;

use crate::bytes::{ByteBuf, FixedStr};
use crate::collections::CapError;

use super::ip::{
    AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, byte_at, parse_ipv4_prefix, parse_ipv6_prefix,
    parse_u16_dec,
};

/// Error returned when a CIDR prefix length exceeds the address bit width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrefixLenError;

/// An IPv4 CIDR network (`addr/prefix_len`, with `prefix_len <= 32`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Net {
    pub const MAX_PREFIX_LEN: u8 = 32;
    pub const MAX_STR_LEN: usize = Ipv4Addr::MAX_STR_LEN + 3;

    #[inline]
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, PrefixLenError> {
        if prefix_len > Self::MAX_PREFIX_LEN {
            return Err(PrefixLenError);
        }
        Ok(Self { addr, prefix_len })
    }

    #[must_use]
    #[inline]
    pub const fn addr(self) -> Ipv4Addr {
        self.addr
    }

    #[must_use]
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    #[must_use]
    #[inline]
    pub const fn netmask_bits(self) -> u32 {
        if self.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix_len)
        }
    }

    #[must_use]
    #[inline]
    pub const fn netmask(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.netmask_bits())
    }

    #[must_use]
    #[inline]
    pub const fn hostmask(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(!self.netmask_bits())
    }

    /// Returns the masked network address (host bits cleared).
    #[must_use]
    #[inline]
    pub const fn network(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.addr.to_bits() & self.netmask_bits())
    }

    /// Returns the broadcast/last address in this prefix (host bits set).
    #[must_use]
    #[inline]
    pub const fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.addr.to_bits() | !self.netmask_bits())
    }

    /// Returns a copy with host bits zeroed.
    #[must_use]
    #[inline]
    pub const fn trunc(self) -> Self {
        Self {
            addr: self.network(),
            prefix_len: self.prefix_len,
        }
    }

    /// Returns `true` if `ip` lies within this CIDR prefix.
    #[must_use]
    #[inline]
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = self.netmask_bits();
        (ip.to_bits() & mask) == (self.addr.to_bits() & mask)
    }

    /// Returns `true` if `other` is completely contained within `self`.
    #[must_use]
    #[inline]
    pub const fn contains_net(self, other: Self) -> bool {
        self.prefix_len <= other.prefix_len && self.contains(other.addr)
    }

    /// Returns `true` if `self` and `other` share at least one address.
    #[must_use]
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        if self.prefix_len <= other.prefix_len {
            self.contains(other.addr)
        } else {
            other.contains(self.addr)
        }
    }

    /// Parses `a.b.c.d/len` without allocation.
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }
        let (addr, consumed) = match parse_ipv4_prefix(input) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if !matches!(byte_at(input, consumed), Some(b'/')) {
            return Err(AddrParseError::InvalidSyntax);
        }
        let len_bytes = input.split_at(consumed + 1).1;
        let raw_len = match parse_u16_dec(len_bytes) {
            Ok(v) => v,
            Err(AddrParseError::Empty) => return Err(AddrParseError::InvalidPrefixLen),
            Err(e) => return Err(e),
        };
        if raw_len > Self::MAX_PREFIX_LEN as u16 {
            return Err(AddrParseError::InvalidPrefixLen);
        }
        #[allow(clippy::cast_possible_truncation)]
        Ok(Self {
            addr,
            prefix_len: raw_len as u8,
        })
    }

    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let start = buf.len();
        let _ = self.addr.write_to_buf(buf)?;
        if buf.put_u8(b'/').is_err() || buf.put_dec_u64(u64::from(self.prefix_len)).is_err() {
            buf.truncate(start);
            return Err(CapError);
        }
        Ok(buf.len().wrapping_sub(start))
    }

    #[inline]
    pub fn write_to_str(self, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
        let start = out.len();
        let _ = self.addr.write_to_str(out)?;
        if out.try_push_str("/").is_err() || out.put_dec_u64(u64::from(self.prefix_len)).is_err() {
            let _ = out.truncate(start);
            return Err(CapError);
        }
        Ok(out.len().wrapping_sub(start))
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl fmt::Debug for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Ipv4Net {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

/// An IPv6 CIDR network (`addr/prefix_len`, with `prefix_len <= 128`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Net {
    addr: Ipv6Addr,
    prefix_len: u8,
}

impl Ipv6Net {
    pub const MAX_PREFIX_LEN: u8 = 128;
    pub const MAX_STR_LEN: usize = Ipv6Addr::MAX_STR_LEN + 4;

    #[inline]
    pub const fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, PrefixLenError> {
        if prefix_len > Self::MAX_PREFIX_LEN {
            return Err(PrefixLenError);
        }
        Ok(Self { addr, prefix_len })
    }

    #[must_use]
    #[inline]
    pub const fn addr(self) -> Ipv6Addr {
        self.addr
    }

    #[must_use]
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    #[must_use]
    #[inline]
    pub const fn netmask_bits(self) -> u128 {
        if self.prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - self.prefix_len)
        }
    }

    #[must_use]
    #[inline]
    pub const fn netmask(self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.netmask_bits())
    }

    #[must_use]
    #[inline]
    pub const fn hostmask(self) -> Ipv6Addr {
        Ipv6Addr::from_bits(!self.netmask_bits())
    }

    /// Returns the masked network address (host bits cleared).
    #[must_use]
    #[inline]
    pub const fn network(self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.addr.to_bits() & self.netmask_bits())
    }

    /// Returns the last address in this prefix (host bits set).
    #[must_use]
    #[inline]
    pub const fn last_addr(self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.addr.to_bits() | !self.netmask_bits())
    }

    /// Returns a copy with host bits zeroed.
    #[must_use]
    #[inline]
    pub const fn trunc(self) -> Self {
        Self {
            addr: self.network(),
            prefix_len: self.prefix_len,
        }
    }

    /// Returns `true` if `ip` lies within this CIDR prefix.
    #[must_use]
    #[inline]
    pub const fn contains(self, ip: Ipv6Addr) -> bool {
        let mask = self.netmask_bits();
        (ip.to_bits() & mask) == (self.addr.to_bits() & mask)
    }

    /// Returns `true` if `other` is completely contained within `self`.
    #[must_use]
    #[inline]
    pub const fn contains_net(self, other: Self) -> bool {
        self.prefix_len <= other.prefix_len && self.contains(other.addr)
    }

    /// Returns `true` if `self` and `other` share at least one address.
    #[must_use]
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        if self.prefix_len <= other.prefix_len {
            self.contains(other.addr)
        } else {
            other.contains(self.addr)
        }
    }

    /// Parses `ipv6/len` without allocation.
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }
        let (addr, consumed) = match parse_ipv6_prefix(input) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if !matches!(byte_at(input, consumed), Some(b'/')) {
            return Err(AddrParseError::InvalidSyntax);
        }
        let len_bytes = input.split_at(consumed + 1).1;
        let raw_len = match parse_u16_dec(len_bytes) {
            Ok(v) => v,
            Err(AddrParseError::Empty) => return Err(AddrParseError::InvalidPrefixLen),
            Err(e) => return Err(e),
        };
        if raw_len > Self::MAX_PREFIX_LEN as u16 {
            return Err(AddrParseError::InvalidPrefixLen);
        }
        #[allow(clippy::cast_possible_truncation)]
        Ok(Self {
            addr,
            prefix_len: raw_len as u8,
        })
    }

    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let start = buf.len();
        let _ = self.addr.write_to_buf(buf)?;
        if buf.put_u8(b'/').is_err() || buf.put_dec_u64(u64::from(self.prefix_len)).is_err() {
            buf.truncate(start);
            return Err(CapError);
        }
        Ok(buf.len().wrapping_sub(start))
    }

    #[inline]
    pub fn write_to_str(self, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
        let start = out.len();
        let _ = self.addr.write_to_str(out)?;
        if out.try_push_str("/").is_err() || out.put_dec_u64(u64::from(self.prefix_len)).is_err() {
            let _ = out.truncate(start);
            return Err(CapError);
        }
        Ok(out.len().wrapping_sub(start))
    }
}

impl fmt::Display for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl fmt::Debug for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Ipv6Net {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

/// Either an IPv4 or IPv6 CIDR network.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpNet {
    V4(Ipv4Net),
    V6(Ipv6Net),
}

impl IpNet {
    #[inline]
    pub const fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, PrefixLenError> {
        match addr {
            IpAddr::V4(v4) => match Ipv4Net::new(v4, prefix_len) {
                Ok(n) => Ok(Self::V4(n)),
                Err(e) => Err(e),
            },
            IpAddr::V6(v6) => match Ipv6Net::new(v6, prefix_len) {
                Ok(n) => Ok(Self::V6(n)),
                Err(e) => Err(e),
            },
        }
    }

    #[must_use]
    #[inline]
    pub const fn addr(self) -> IpAddr {
        match self {
            Self::V4(n) => IpAddr::V4(n.addr()),
            Self::V6(n) => IpAddr::V6(n.addr()),
        }
    }

    #[must_use]
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        match self {
            Self::V4(n) => n.prefix_len(),
            Self::V6(n) => n.prefix_len(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(n), IpAddr::V4(v4)) => n.contains(v4),
            (Self::V6(n), IpAddr::V6(v6)) => n.contains(v6),
            _ => false,
        }
    }

    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }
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
            match Ipv6Net::parse_bytes(input) {
                Ok(v6) => Ok(Self::V6(v6)),
                Err(e) => Err(e),
            }
        } else {
            match Ipv4Net::parse_bytes(input) {
                Ok(v4) => Ok(Self::V4(v4)),
                Err(e) => Err(e),
            }
        }
    }

    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        match self {
            Self::V4(n) => n.write_to_buf(buf),
            Self::V6(n) => n.write_to_buf(buf),
        }
    }

    #[inline]
    pub fn write_to_str(self, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
        match self {
            Self::V4(n) => n.write_to_str(out),
            Self::V6(n) => n.write_to_str(out),
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(n) => fmt::Display::fmt(n, f),
            Self::V6(n) => fmt::Display::fmt(n, f),
        }
    }
}

impl fmt::Debug for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for IpNet {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl From<Ipv4Net> for IpNet {
    #[inline]
    fn from(n: Ipv4Net) -> Self {
        Self::V4(n)
    }
}

impl From<Ipv6Net> for IpNet {
    #[inline]
    fn from(n: Ipv6Net) -> Self {
        Self::V6(n)
    }
}
