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
pub mod dns;
pub mod hosts;
mod ip;
pub mod lpm;
mod raw;
mod socket;
pub mod uri;

pub use cidr::{IpNet, Ipv4Net, Ipv6Net, PrefixLenError};
pub use dns::{
    CLASSIC_UDP_PAYLOAD_SIZE, DEFAULT_EDNS_UDP_SIZE, DNS_HEADER_LEN, DnsClass, DnsHeader,
    DnsMessage, DnsName, DnsOpcode, DnsQuestion, DnsRcode, DnsRdata, DnsRecord, DnsRecordType,
    DnsWireError, MAX_COMPRESSION_HOPS, MAX_DNS_LABEL_LEN, MAX_DNS_TEXT_NAME_LEN,
    MAX_DNS_WIRE_NAME_LEN, QuestionIter, RecordIter, TxtIter, decode_dns_tcp_frame,
    encode_dns_message, encode_dns_query, encode_dns_tcp_frame,
};
pub use hosts::{
    DNS_PORT, HostsIter, HostsLine, HostsNameIter, MAX_RESOLV_NAMESERVERS,
    MAX_RESOLV_SEARCH_DOMAINS, ResolvConfig, lookup_hosts, lookup_hosts_with,
};
pub use ip::{AddrParseError, IpAddr, IpVersion, Ipv4Addr, Ipv6Addr};
pub use lpm::{ArenaNetExt, IpPrefixTrie, Ipv4PrefixTrie, Ipv6PrefixTrie};
pub use raw::{AF_INET, AF_INET6, RawSockAddrError, SockAddrIn, SockAddrIn6, SockAddrStorage};
pub use socket::{SocketAddr, SocketAddrV4, SocketAddrV6};
pub use uri::{
    Authority, Host, QueryIter, Uri, UriError, UriForm, decode_query_component, normalize_path,
};
