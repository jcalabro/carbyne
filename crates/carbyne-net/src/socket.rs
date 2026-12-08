use core::fmt;
use core::mem::MaybeUninit;
use core::str::FromStr;

use carbyne_bytes::{ByteBuf, FixedStr, UninitWriter, push_uninit_array, push_uninit_byte};
use carbyne_collections::CapError;

use super::ip::{
    AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, parse_ipv4_prefix, parse_ipv6_prefix,
    parse_u16_dec, parse_u32_dec, write_u16_dec_uninit_slice, write_u32_dec_uninit,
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

        let (ip, rest) = match parse_ipv4_prefix(input) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };

        match rest {
            [] | [b':'] => Err(AddrParseError::MissingPort),
            [b':', port_bytes @ ..] => match parse_u16_dec(port_bytes) {
                Ok(port) => Ok(Self::new(ip, port)),
                Err(e) => Err(e),
            },
            _ => Err(AddrParseError::InvalidSyntax),
        }
    }

    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    #[inline]
    pub(crate) fn write_uninit(self, w: &mut UninitWriter<'_>) -> Result<(), CapError> {
        self.ip.write_uninit(w)?;
        let mut rem = w.take_rem();
        rem = push_uninit_byte(rem, b':')?;
        rem = write_u16_dec_uninit_slice(rem, self.port)?;
        w.restore_rem(rem);
        Ok(())
    }

    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        buf.write_uninit(|w| self.write_uninit(w))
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
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; Self::MAX_STR_LEN];
        let mut s = FixedStr::from_uninit_slice(&mut raw);
        let _ = self.write_to_str(&mut s).map_err(|_| fmt::Error)?;
        f.pad(s.as_str())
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
        let [first, body @ ..] = input else {
            return Err(AddrParseError::Empty);
        };

        if *first != b'[' {
            return Err(AddrParseError::InvalidSyntax);
        }

        let (ip, mut rest) = match parse_ipv6_prefix(body) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };

        let scope_id = if let [b'%', after_pct @ ..] = rest {
            let mut scan = after_pct;
            let mut scope_len = 0usize;
            let mut found_bracket = false;

            while let [b, next @ ..] = scan {
                if *b == b']' {
                    found_bracket = true;
                    break;
                }

                scope_len = scope_len.wrapping_add(1);
                scan = next;
            }

            if !found_bracket {
                return Err(AddrParseError::MissingPort);
            }

            let (scope_bytes, tail) = after_pct.split_at(scope_len);
            rest = tail;
            match parse_u32_dec(scope_bytes) {
                Ok(v) => v,
                Err(e) => return Err(e),
            }
        } else {
            0
        };

        match rest {
            [] | [b']'] | [b']', b':'] => Err(AddrParseError::MissingPort),
            [b']', b':', port_bytes @ ..] => match parse_u16_dec(port_bytes) {
                Ok(port) => Ok(Self::new(ip, port, 0, scope_id)),
                Err(e) => Err(e),
            },
            _ => Err(AddrParseError::InvalidSyntax),
        }
    }

    #[inline]
    pub const fn parse_str(s: &str) -> Result<Self, AddrParseError> {
        Self::parse_bytes(s.as_bytes())
    }

    #[inline]
    pub(crate) fn write_uninit(self, w: &mut UninitWriter<'_>) -> Result<(), CapError> {
        w.put_u8(b'[')?;
        self.ip.write_uninit(w)?;
        if self.scope_id != 0 {
            w.put_u8(b'%')?;
            write_u32_dec_uninit(w, self.scope_id)?;
        }

        let mut rem = w.take_rem();
        rem = push_uninit_array(rem, *b"]:")?;
        rem = write_u16_dec_uninit_slice(rem, self.port)?;
        w.restore_rem(rem);
        Ok(())
    }

    #[inline]
    pub fn write_to_buf(self, buf: &mut ByteBuf<'_>) -> Result<usize, CapError> {
        buf.write_uninit(|w| self.write_uninit(w))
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
        let mut raw = [const { MaybeUninit::<u8>::uninit() }; Self::MAX_STR_LEN];
        let mut s = FixedStr::from_uninit_slice(&mut raw);
        let _ = self.write_to_str(&mut s).map_err(|_| fmt::Error)?;
        f.pad(s.as_str())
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
    pub const fn version(self) -> super::ip::IpVersion {
        match self {
            Self::V4(_) => super::ip::IpVersion::V4,
            Self::V6(_) => super::ip::IpVersion::V6,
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
        match input.first() {
            None => Err(AddrParseError::Empty),
            Some(&b'[') => match SocketAddrV6::parse_bytes(input) {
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
