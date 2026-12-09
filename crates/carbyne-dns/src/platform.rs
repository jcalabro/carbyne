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

/// Whether this target resolves `ResolverMode::System` via an async OS daemon (`mDNSResponder`).
pub(crate) const HAS_ASYNC_SYSTEM_DNS: bool = cfg!(target_vendor = "apple");

/// Whether this target resolves `ResolverMode::System` via `/etc/resolv.conf` + `/etc/hosts`.
pub(crate) const HAS_LINUX_SYSTEM_DNS: bool = cfg!(target_os = "linux");

#[cfg(target_vendor = "apple")]
pub(crate) mod sys_dns {
    use core::ffi::CStr;

    use carbyne_collections::InlineVec;
    use carbyne_io::{Interest, RawIoHandle};
    use carbyne_net::{DnsRecordType, IpAddr, Ipv4Addr, Ipv6Addr};
    use carbyne_runtime::ShardCtx;
    use carbyne_sys::os::darwin::{SystemDnsAddr, SystemDnsQuery, SystemDnsResult};
    use carbyne_sys::{ErrorKind, OsError};
    use carbyne_time::Duration;

    use crate::cache::MAX_CACHED_IPS;
    use crate::resolver::DnsError;

    const DEFAULT_SYSTEM_TTL_SECS: u32 = 60;

    #[inline(never)]
    fn start_system_dns_query<'s>(
        hostname: &str,
        want_v4: bool,
        want_v6: bool,
        result_slot: &'s mut SystemDnsResult,
    ) -> Result<SystemDnsQuery<'s>, DnsError> {
        let host_bytes = hostname.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() >= 256 || host_bytes.contains(&0) {
            return Err(DnsError::InvalidName(
                carbyne_net::DnsWireError::InvalidNameChar,
            ));
        }

        let mut c_buf = [0u8; 256];
        let Some(dst) = c_buf.get_mut(..host_bytes.len()) else {
            return Err(DnsError::InvalidName(
                carbyne_net::DnsWireError::NameTooLong,
            ));
        };
        dst.copy_from_slice(host_bytes);
        let Ok(c_host) = CStr::from_bytes_until_nul(&c_buf) else {
            return Err(DnsError::InvalidName(
                carbyne_net::DnsWireError::InvalidNameChar,
            ));
        };

        SystemDnsQuery::start(c_host, want_v4, want_v6, result_slot).map_err(DnsError::Io)
    }

    #[inline(never)]
    fn finish_system_dns_result(
        final_snap: &SystemDnsResult,
        qtype: DnsRecordType,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<(usize, u32), DnsError> {
        let mut added = 0usize;
        for &addr in final_snap.addrs.iter().take(final_snap.count).flatten() {
            let ip = match (addr, qtype) {
                (SystemDnsAddr::V4(octets), DnsRecordType::A) => {
                    Some(IpAddr::V4(Ipv4Addr::from_octets(octets)))
                }
                (SystemDnsAddr::V6(octets), DnsRecordType::Aaaa) => {
                    Some(IpAddr::V6(Ipv6Addr::from_octets(octets)))
                }
                _ => None,
            };

            if let Some(ip) = ip
                && !out.as_slice().contains(&ip)
                && out.try_push(ip).is_ok()
            {
                added += 1;
            }
        }

        if added > 0 {
            let ttl = if final_snap.min_ttl == u32::MAX {
                DEFAULT_SYSTEM_TTL_SECS
            } else {
                final_snap.min_ttl
            };
            return Ok((added, ttl));
        }

        if final_snap.saw_no_such_record {
            return Err(DnsError::NoRecords);
        }

        if final_snap.error_code != 0 {
            return Err(DnsError::Io(OsError::from_carbyne(ErrorKind::Io)));
        }

        Err(DnsError::NoRecords)
    }

    /// Resolves `hostname` via Apple's `mDNSResponder` (`DNSServiceGetAddrInfo`), driving the
    /// Unix-domain socket asynchronously on `KqueueReactor`.
    pub(crate) async fn resolve_system_record(
        ctx: ShardCtx<'_>,
        hostname: &str,
        qtype: DnsRecordType,
        timeout: Duration,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<(usize, u32), DnsError> {
        let (want_v4, want_v6) = match qtype {
            DnsRecordType::A => (true, false),
            DnsRecordType::Aaaa => (false, true),
            _ => return Err(DnsError::NoRecords),
        };

        let mut result_slot = SystemDnsResult::new();
        let mut query = start_system_dns_query(hostname, want_v4, want_v6, &mut result_slot)?;
        let deadline = ctx.deadline_in(timeout);
        let handle = RawIoHandle::OsFd(query.sock_fd());

        loop {
            match ctx
                .poll_ready(handle, Interest::READABLE, Some(deadline))
                .await
            {
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::TimedOut => return Err(DnsError::Timeout),
                Err(err) => return Err(DnsError::Io(err)),
            }

            let snap = query.process_result().map_err(DnsError::Io)?;
            if snap.done {
                drop(query);
                return finish_system_dns_result(&snap, qtype, out);
            }
        }
    }
}

#[cfg(not(target_vendor = "apple"))]
pub(crate) mod sys_dns {
    use carbyne_collections::InlineVec;
    use carbyne_net::{DnsRecordType, IpAddr};
    use carbyne_runtime::ShardCtx;
    use carbyne_sys::OsError;
    use carbyne_time::Duration;

    use crate::cache::MAX_CACHED_IPS;
    use crate::resolver::DnsError;

    #[allow(clippy::unused_async)]
    pub(crate) async fn resolve_system_record(
        _ctx: ShardCtx<'_>,
        _hostname: &str,
        _qtype: DnsRecordType,
        _timeout: Duration,
        _out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> Result<(usize, u32), DnsError> {
        Err(DnsError::Io(OsError::unsupported()))
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_sys_dns {
    use core::ffi::CStr;

    use carbyne_collections::InlineVec;
    use carbyne_net::{IpAddr, ResolvConfig, lookup_hosts};
    use carbyne_sys::os::fs as os_fs;

    use crate::cache::MAX_CACHED_IPS;

    fn read_small_file(path: &CStr, buf: &mut [u8]) -> usize {
        let Ok(fd) = os_fs::open_at(
            None,
            path,
            os_fs::OpenFlags::READ.union(os_fs::OpenFlags::CLOEXEC),
            os_fs::ResolveMode::NONE,
            0,
        ) else {
            return 0;
        };

        let mut total = 0usize;
        while total < buf.len() {
            let Some(tail) = buf.get_mut(total..) else {
                break;
            };
            match os_fs::read(fd, tail) {
                Ok(0) | Err(_) => break,
                Ok(n) => total = total.saturating_add(n),
            }
        }

        let _ = os_fs::close(fd);
        total
    }

    pub(crate) fn load_system_resolv_config() -> ResolvConfig {
        let mut buf = [0u8; 4096];
        let n = read_small_file(c"/etc/resolv.conf", &mut buf);
        buf.get(..n)
            .map_or_else(ResolvConfig::new, ResolvConfig::parse)
    }

    pub(crate) fn lookup_system_hosts(
        hostname: &str,
        out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> usize {
        let mut buf = [0u8; 8192];
        let n = read_small_file(c"/etc/hosts", &mut buf);
        buf.get(..n)
            .map_or(0, |content| lookup_hosts(content, hostname, out))
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) mod linux_sys_dns {
    use carbyne_collections::InlineVec;
    use carbyne_net::{IpAddr, ResolvConfig};

    use crate::cache::MAX_CACHED_IPS;

    pub(crate) const fn load_system_resolv_config() -> ResolvConfig {
        ResolvConfig::new()
    }

    pub(crate) const fn lookup_system_hosts(
        _hostname: &str,
        _out: &mut InlineVec<IpAddr, MAX_CACHED_IPS>,
    ) -> usize {
        0
    }
}
