//! Target-specific DNS socket factory isolation (Linux & Darwin).

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod os_sock {
    use carbyne_io::{TcpConn, UdpSock};
    use carbyne_net::{IpAddr, IpVersion, Ipv4Addr, Ipv6Addr, SocketAddr};
    use carbyne_sys::OsError;

    use crate::resolver::DnsSocketFactory;

    /// OS socket factory opening non-blocking `O_CLOEXEC` sockets on demand (Linux & Darwin).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct OsSocketFactory;

    impl DnsSocketFactory for OsSocketFactory {
        #[inline]
        fn open_tcp(&self, version: IpVersion) -> Result<TcpConn, OsError> {
            carbyne_io::open_tcp_socket(version)
        }

        #[inline]
        fn open_udp(&self, version: IpVersion) -> Result<UdpSock, OsError> {
            let bind_addr = match version {
                IpVersion::V6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                IpVersion::V4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            };

            carbyne_io::bind_udp_socket(bind_addr, false).map(|(sock, _)| sock)
        }
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub use os_sock::OsSocketFactory;
