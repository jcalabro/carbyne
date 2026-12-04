//! Zero-allocation network address types, CIDR prefixes, and raw kernel `sockaddr` codecs.
//!
//! Pure data plane: never performs implicit DNS resolution or blocking syscalls.

#![forbid(unsafe_code)]

mod cidr;
mod ip;
mod raw;
mod socket;

pub use cidr::{IpNet, Ipv4Net, Ipv6Net, PrefixLenError};
pub use ip::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr};
pub use raw::{AF_INET, AF_INET6, RawSockAddrError, SockAddrIn, SockAddrIn6, SockAddrStorage};
pub use socket::{SocketAddr, SocketAddrV4, SocketAddrV6};
