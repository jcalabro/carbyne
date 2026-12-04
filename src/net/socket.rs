use core::fmt;
use core::str::FromStr;

use crate::bytes::{ByteBuf, FixedStr};
use crate::collections::CapError;

use super::ip::{
    AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, byte_at, parse_ipv4_prefix, parse_ipv6_prefix,
    parse_u16_dec, parse_u32_dec,
};

/// An IPv4 socket address (`ip:port`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketAddrV4 {
    ip: Ipv4Addr,
    port: u16,
}

impl SocketAddrV4 {
    /// Maximum formatted ASCII length (`255.255.255.255:65535`).
    pub const MAX_STR_LEN: usize = Ipv4Addr::MAX_STR_LEN + 1 + 5;

    #[must_use]
    #[inline]
    pub const fn new(ip: Ipv4Addr, port: u16) -> Self {
        Self { ip, port }
    }

    #[must_use]
    #[inline]
    pub const fn ip(self) -> Ipv4Addr {
        self.ip
    }

    #[must_use]
    #[inline]
    pub const fn port(self) -> u16 {
        self.port
    }

    #[inline]
    pub const fn set_ip(&mut self, ip: Ipv4Addr) {
        self.ip = ip;
    }

    #[inline]
    pub const fn set_port(&mut self, port: u16) {
        self.port = port;
    }

    /// Parses `a.b.c.d:port` from ASCII bytes without allocation.
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }
        let (ip, consumed) = match parse_ipv4_prefix(input) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if !matches!(byte_at(input, consumed), Some(b':')) {
            return Err(AddrParseError::MissingPort);
        }
        let port_bytes = input.split_at(consumed + 1).1;
        if port_bytes.is_empty() {
            return Err(AddrParseError::MissingPort);
        }
        let port = match parse_u16_dec(port_bytes) {
            Ok(p) => p,
            Err(e) => return Err(e),
        };
        Ok(Self::new(ip, port))
    }

    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let start = buf.len();
        let _ = self.ip.write_to_buf(buf)?;
        if buf.put_u8(b':').is_err() || buf.put_dec_u64(u64::from(self.port)).is_err() {
            buf.truncate(start);
            return Err(CapError);
        }
        Ok(buf.len().wrapping_sub(start))
    }

    #[inline]
    pub fn write_to_str(self, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
        let start = out.len();
        let _ = self.ip.write_to_str(out)?;
        if out.try_push_str(":").is_err() || out.put_dec_u64(u64::from(self.port)).is_err() {
            let _ = out.truncate(start);
            return Err(CapError);
        }
        Ok(out.len().wrapping_sub(start))
    }
}

impl fmt::Display for SocketAddrV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ip, self.port)
    }
}

impl fmt::Debug for SocketAddrV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for SocketAddrV4 {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

/// An IPv6 socket address (`[ip]:port` or `[ip%scope_id]:port`), with flowinfo and scope ID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketAddrV6 {
    ip: Ipv6Addr,
    port: u16,
    flowinfo: u32,
    scope_id: u32,
}

impl SocketAddrV6 {
    /// Maximum formatted ASCII length (`[<39-char-ipv6>%4294967295]:65535`).
    pub const MAX_STR_LEN: usize = 1 + Ipv6Addr::MAX_STR_LEN + 1 + 10 + 2 + 5;

    #[must_use]
    #[inline]
    pub const fn new(ip: Ipv6Addr, port: u16, flowinfo: u32, scope_id: u32) -> Self {
        Self {
            ip,
            port,
            flowinfo,
            scope_id,
        }
    }

    #[must_use]
    #[inline]
    pub const fn ip(self) -> Ipv6Addr {
        self.ip
    }

    #[must_use]
    #[inline]
    pub const fn port(self) -> u16 {
        self.port
    }

    #[must_use]
    #[inline]
    pub const fn flowinfo(self) -> u32 {
        self.flowinfo
    }

    #[must_use]
    #[inline]
    pub const fn scope_id(self) -> u32 {
        self.scope_id
    }

    #[inline]
    pub const fn set_ip(&mut self, ip: Ipv6Addr) {
        self.ip = ip;
    }

    #[inline]
    pub const fn set_port(&mut self, port: u16) {
        self.port = port;
    }

    #[inline]
    pub const fn set_flowinfo(&mut self, flowinfo: u32) {
        self.flowinfo = flowinfo;
    }

    #[inline]
    pub const fn set_scope_id(&mut self, scope_id: u32) {
        self.scope_id = scope_id;
    }

    /// Parses `[ipv6]:port` or `[ipv6%numeric_scope_id]:port` without allocation.
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        if input.is_empty() {
            return Err(AddrParseError::Empty);
        }
        if !matches!(byte_at(input, 0), Some(b'[')) {
            return Err(AddrParseError::InvalidSyntax);
        }
        let body = input.split_at(1).1;
        let (ip, consumed) = match parse_ipv6_prefix(body) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let mut pos = consumed;
        let scope_id = if matches!(byte_at(body, pos), Some(b'%')) {
            pos += 1;
            let scope_start = pos;
            while let Some(b) = byte_at(body, pos) {
                if b == b']' {
                    break;
                }
                pos += 1;
            }
            let scope_bytes = body.split_at(scope_start).1.split_at(pos - scope_start).0;
            match parse_u32_dec(scope_bytes) {
                Ok(v) => v,
                Err(e) => return Err(e),
            }
        } else {
            0
        };

        if !matches!(byte_at(body, pos), Some(b']')) {
            return Err(AddrParseError::MissingPort);
        }
        pos += 1;
        if !matches!(byte_at(body, pos), Some(b':')) {
            return Err(AddrParseError::MissingPort);
        }
        pos += 1;
        let port_bytes = body.split_at(pos).1;
        if port_bytes.is_empty() {
            return Err(AddrParseError::MissingPort);
        }
        let port = match parse_u16_dec(port_bytes) {
            Ok(p) => p,
            Err(e) => return Err(e),
        };
        Ok(Self::new(ip, port, 0, scope_id))
    }

    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        let start = buf.len();
        let ok = buf.put_u8(b'[').is_ok()
            && self.ip.write_to_buf(buf).is_ok()
            && (self.scope_id == 0
                || (buf.put_u8(b'%').is_ok() && buf.put_dec_u64(u64::from(self.scope_id)).is_ok()))
            && buf.put_slice(b"]:").is_ok()
            && buf.put_dec_u64(u64::from(self.port)).is_ok();
        if !ok {
            buf.truncate(start);
            return Err(CapError);
        }
        Ok(buf.len().wrapping_sub(start))
    }

    #[inline]
    pub fn write_to_str(self, out: &mut FixedStr<'_>) -> Result<usize, CapError> {
        let start = out.len();
        let ok = out.try_push_str("[").is_ok()
            && self.ip.write_to_str(out).is_ok()
            && (self.scope_id == 0
                || (out.try_push_str("%").is_ok()
                    && out.put_dec_u64(u64::from(self.scope_id)).is_ok()))
            && out.try_push_str("]:").is_ok()
            && out.put_dec_u64(u64::from(self.port)).is_ok();
        if !ok {
            let _ = out.truncate(start);
            return Err(CapError);
        }
        Ok(out.len().wrapping_sub(start))
    }
}

impl fmt::Display for SocketAddrV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.scope_id == 0 {
            write!(f, "[{}]:{}", self.ip, self.port)
        } else {
            write!(f, "[{}%{}]:{}", self.ip, self.scope_id, self.port)
        }
    }
}

impl fmt::Debug for SocketAddrV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for SocketAddrV6 {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

/// Either an IPv4 or IPv6 socket address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketAddr {
    V4(SocketAddrV4),
    V6(SocketAddrV6),
}

impl SocketAddr {
    /// Maximum formatted ASCII length (IPv6 socket address max).
    pub const MAX_STR_LEN: usize = SocketAddrV6::MAX_STR_LEN;

    #[must_use]
    #[inline]
    pub const fn new(ip: IpAddr, port: u16) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(SocketAddrV4::new(v4, port)),
            IpAddr::V6(v6) => Self::V6(SocketAddrV6::new(v6, port, 0, 0)),
        }
    }

    #[must_use]
    #[inline]
    pub const fn ip(self) -> IpAddr {
        match self {
            Self::V4(s) => IpAddr::V4(s.ip()),
            Self::V6(s) => IpAddr::V6(s.ip()),
        }
    }

    #[must_use]
    #[inline]
    pub const fn port(self) -> u16 {
        match self {
            Self::V4(s) => s.port(),
            Self::V6(s) => s.port(),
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

    /// Parses either an IPv4 (`a.b.c.d:port`) or IPv6 (`[addr]:port`) socket address.
    pub const fn parse_bytes(input: &[u8]) -> Result<Self, AddrParseError> {
        match byte_at(input, 0) {
            None => Err(AddrParseError::Empty),
            Some(b'[') => match SocketAddrV6::parse_bytes(input) {
                Ok(v6) => Ok(Self::V6(v6)),
                Err(e) => Err(e),
            },
            Some(_) => match SocketAddrV4::parse_bytes(input) {
                Ok(v4) => Ok(Self::V4(v4)),
                Err(e) => Err(e),
            },
        }
    }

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

impl fmt::Display for SocketAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(v4) => fmt::Display::fmt(v4, f),
            Self::V6(v6) => fmt::Display::fmt(v6, f),
        }
    }
}

impl fmt::Debug for SocketAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for SocketAddr {
    type Err = AddrParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl From<SocketAddrV4> for SocketAddr {
    #[inline]
    fn from(v4: SocketAddrV4) -> Self {
        Self::V4(v4)
    }
}

impl From<SocketAddrV6> for SocketAddr {
    #[inline]
    fn from(v6: SocketAddrV6) -> Self {
        Self::V6(v6)
    }
}
