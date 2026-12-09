use crate::error::OsError;
use crate::imp::active;
use crate::sys::Fd;

/// Portable socket address family translated inside `carbyne-sys::imp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketDomain {
    Ipv4,
    Ipv6,
}

/// Portable socket transport kind translated inside `carbyne-sys::imp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketType {
    Stream,
    Datagram,
}

/// Portable socket protocol translated inside `carbyne-sys::imp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketProtocol {
    Default,
    Tcp,
    Udp,
}

/// Portable socket creation flags translated inside `carbyne-sys::imp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SocketFlags(u8);

impl SocketFlags {
    pub const NONE: Self = Self(0);
    pub const NONBLOCK: Self = Self(1 << 0);
    pub const CLOEXEC: Self = Self(1 << 1);

    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// Portable IPv4/IPv6 socket address encoded into native `sockaddr_in`/`sockaddr_in6` inside `imp::*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OsSockAddr {
    V4 {
        ip: [u8; 4],
        port: u16,
    },
    V6 {
        ip: [u8; 16],
        port: u16,
        flowinfo: u32,
        scope_id: u32,
    },
}

/// Creates a socket with OS-neutral domain/type/protocol/flags (setting `SO_NOSIGPIPE` on Darwin).
#[inline]
pub fn socket(
    domain: SocketDomain,
    ty: SocketType,
    protocol: SocketProtocol,
    flags: SocketFlags,
) -> Result<Fd, OsError> {
    active::net_socket(domain, ty, protocol, flags)
}

#[inline]
pub fn set_reuseaddr(fd: Fd, enabled: bool) -> Result<(), OsError> {
    active::net_set_reuseaddr(fd, enabled)
}

#[inline]
pub fn set_reuseport(fd: Fd, enabled: bool) -> Result<(), OsError> {
    active::net_set_reuseport(fd, enabled)
}

#[inline]
pub fn set_v6only(fd: Fd, enabled: bool) -> Result<(), OsError> {
    active::net_set_v6only(fd, enabled)
}

#[inline]
pub fn set_nodelay(fd: Fd, enabled: bool) -> Result<(), OsError> {
    active::net_set_nodelay(fd, enabled)
}

#[inline]
pub fn set_keepalive(fd: Fd, enabled: bool) -> Result<(), OsError> {
    active::net_set_keepalive(fd, enabled)
}

/// Configures `SO_LINGER` (`Some(secs)` enables linger for `secs`; `None` disables it).
#[inline]
pub fn set_linger(fd: Fd, linger_secs: Option<u16>) -> Result<(), OsError> {
    active::net_set_linger(fd, linger_secs)
}

#[inline]
pub fn bind(fd: Fd, addr: OsSockAddr) -> Result<(), OsError> {
    active::net_bind(fd, addr)
}

/// Connects `fd` to `addr`; returns `Ok(true)` if connected immediately or `Ok(false)` on `EINPROGRESS`.
#[inline]
pub fn connect(fd: Fd, addr: OsSockAddr) -> Result<bool, OsError> {
    active::net_connect(fd, addr)
}

#[inline]
pub fn listen(fd: Fd, backlog: u32) -> Result<(), OsError> {
    active::net_listen(fd, backlog)
}

#[inline]
pub fn local_addr(fd: Fd) -> Result<OsSockAddr, OsError> {
    active::net_local_addr(fd)
}

#[inline]
pub fn peer_addr(fd: Fd) -> Result<OsSockAddr, OsError> {
    active::net_peer_addr(fd)
}
