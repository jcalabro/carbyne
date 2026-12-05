#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

//! Zero-allocation network address types, CIDR prefixes, and raw kernel `sockaddr` codecs.
//!
//! Pure data plane: never performs implicit DNS resolution or blocking syscalls.

mod cidr;
mod ip;
mod raw;
mod socket;
pub mod uri;

pub use cidr::{IpNet, Ipv4Net, Ipv6Net, PrefixLenError};
pub use ip::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr};
pub use raw::{AF_INET, AF_INET6, RawSockAddrError, SockAddrIn, SockAddrIn6, SockAddrStorage};
pub use socket::{SocketAddr, SocketAddrV4, SocketAddrV6};
pub use uri::{
    Authority, Host, QueryIter, Uri, UriError, UriForm, decode_query_component, normalize_path,
};
