//! Portable synchronous bootstrap capability constructors over [`carbyne_sys::os`].

use core::ffi::CStr;
use core::mem::MaybeUninit;

use carbyne_net::{IpVersion, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use carbyne_path::{
    DirFd, FileMode, IntoPathSlice, LeafName, OpenHow, PathBuf, PathSlice, ResolveFlags,
    UnlinkFlags,
};
use carbyne_sys::os::fs as os_fs;
use carbyne_sys::os::net::{
    self as os_net, OsSockAddr, SocketDomain, SocketFlags, SocketProtocol, SocketType,
};
use carbyne_sys::{ErrorKind, Fd, OsError};

use crate::{DirCap, RawIoHandle, TcpConn, TcpListenerCap, UdpSock};

fn with_stack_c_path<R, F: FnOnce(&CStr) -> Result<R, OsError>>(
    path: PathSlice<'_>,
    f: F,
) -> Result<R, OsError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(OsError::invalid_input());
    }

    if bytes.len() >= 4096 {
        return Err(OsError::from_carbyne(ErrorKind::NameTooLong));
    }

    let mut scratch = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut pb = PathBuf::from_uninit_slice(&mut scratch).map_err(|_| OsError::invalid_input())?;
    pb.set_bytes(bytes).map_err(|_| OsError::invalid_input())?;
    f(pb.as_cstr())
}

const fn socket_addr_to_os(addr: SocketAddr) -> OsSockAddr {
    match addr {
        SocketAddr::V4(v4) => OsSockAddr::V4 {
            ip: v4.ip().octets(),
            port: v4.port(),
        },
        SocketAddr::V6(v6) => OsSockAddr::V6 {
            ip: v6.ip().octets(),
            port: v6.port(),
            flowinfo: v6.flowinfo(),
            scope_id: v6.scope_id(),
        },
    }
}

const fn os_to_socket_addr(addr: OsSockAddr) -> SocketAddr {
    match addr {
        OsSockAddr::V4 { ip, port } => {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from_octets(ip), port))
        }
        OsSockAddr::V6 {
            ip,
            port,
            flowinfo,
            scope_id,
        } => SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from_octets(ip),
            port,
            flowinfo,
            scope_id,
        )),
    }
}

/// Synchronously opens a bootstrap [`DirCap`] using the OS confined open primitive.
pub fn open_dir_sync<'p>(
    base_dir: DirFd,
    path: impl IntoPathSlice<'p>,
    resolve: ResolveFlags,
) -> Result<DirCap, OsError> {
    let path = path
        .into_path_slice()
        .map_err(|_| OsError::invalid_input())?;
    let how = OpenHow::open_dir()
        .with_resolve(resolve)
        .map_err(|_| OsError::invalid_input())?;
    with_stack_c_path(path, |c_path| {
        let fd = os_fs::open_at(
            base_dir.as_fd(),
            c_path,
            how.open_flags().to_os(),
            how.resolve_flags().to_os(),
            how.file_mode().bits(),
        )?;

        Ok(DirCap::from_raw(RawIoHandle::OsFd(fd)))
    })
}

/// Synchronously creates a directory for a validated [`LeafName`] relative to `base_dir`.
pub fn mkdir_at_sync(base_dir: DirFd, name: LeafName<'_>, mode: FileMode) -> Result<(), OsError> {
    os_fs::mkdir_at(base_dir.as_fd(), name, mode.bits())
}

/// Synchronously unlinks a file or empty directory ([`UnlinkFlags::REMOVEDIR`]) for a validated [`LeafName`].
pub fn unlink_at_sync(
    base_dir: DirFd,
    name: LeafName<'_>,
    flags: UnlinkFlags,
) -> Result<(), OsError> {
    os_fs::unlink_at(base_dir.as_fd(), name, flags.to_os())
}

/// Synchronously creates a symbolic link `link_name` inside `new_dir` pointing to `target`.
pub fn symlink_at_sync<'a>(
    target: impl IntoPathSlice<'a>,
    new_dir: DirFd,
    link_name: LeafName<'_>,
) -> Result<(), OsError> {
    let target = target
        .into_path_slice()
        .map_err(|_| OsError::invalid_input())?;
    with_stack_c_path(target, |target_c| {
        os_fs::symlink_at(target_c, new_dir.as_fd(), link_name)
    })
}

/// Queries the bound local [`SocketAddr`] of `fd`.
pub fn socket_local_addr(fd: Fd) -> Result<SocketAddr, OsError> {
    os_net::local_addr(fd).map(os_to_socket_addr)
}

/// Queries the connected remote [`SocketAddr`] of `fd`.
pub fn socket_peer_addr(fd: Fd) -> Result<SocketAddr, OsError> {
    os_net::peer_addr(fd).map(os_to_socket_addr)
}

/// Returns the connected remote [`SocketAddr`] if `conn` wraps an OS file descriptor.
#[must_use]
pub fn tcp_peer_addr(conn: &TcpConn) -> Option<SocketAddr> {
    match conn.raw_handle() {
        RawIoHandle::OsFd(fd) => socket_peer_addr(fd).ok(),
        _ => None,
    }
}

/// Creates a non-blocking, close-on-exec, `TCP_NODELAY` stream socket ready for `ctx.connect(...)`.
pub fn open_tcp_socket(version: IpVersion) -> Result<TcpConn, OsError> {
    let domain = match version {
        IpVersion::V6 => SocketDomain::Ipv6,
        IpVersion::V4 => SocketDomain::Ipv4,
    };
    let flags = SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC);
    let fd = os_net::socket(domain, SocketType::Stream, SocketProtocol::Default, flags)?;

    if version.is_v6()
        && let Err(err) = os_net::set_v6only(fd, true)
    {
        let _ = os_fs::close(fd);
        return Err(err);
    }

    if let Err(err) = os_net::set_nodelay(fd, true) {
        let _ = os_fs::close(fd);
        return Err(err);
    }

    Ok(TcpConn::from_raw(RawIoHandle::OsFd(fd)))
}

/// Opens a non-blocking, close-on-exec UDP socket connected to `peer`, on a port the OS picks.
///
/// The OS drops datagrams from anyone else and reports an unreachable `peer` as an I/O error.
/// Connecting only records the address, so it never blocks.
pub fn connect_udp_socket(peer: SocketAddr) -> Result<UdpSock, OsError> {
    let domain = match peer {
        SocketAddr::V4(_) => SocketDomain::Ipv4,
        SocketAddr::V6(_) => SocketDomain::Ipv6,
    };
    let flags = SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC);
    let fd = os_net::socket(domain, SocketType::Datagram, SocketProtocol::Default, flags)?;

    if let Err(err) = os_net::connect(fd, socket_addr_to_os(peer)) {
        let _ = os_fs::close(fd);
        return Err(err);
    }

    Ok(UdpSock::from_raw(RawIoHandle::OsFd(fd)))
}

/// Binds and listens on a non-blocking close-on-exec TCP socket, returning `(TcpListenerCap, bound_addr)`.
pub fn bind_tcp_listener(
    addr: SocketAddr,
    backlog: u32,
    reuse_port: bool,
) -> Result<(TcpListenerCap, SocketAddr), OsError> {
    let domain = match addr {
        SocketAddr::V4(_) => SocketDomain::Ipv4,
        SocketAddr::V6(_) => SocketDomain::Ipv6,
    };
    let flags = SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC);
    let fd = os_net::socket(domain, SocketType::Stream, SocketProtocol::Default, flags)?;

    let setup_res = (|| -> Result<SocketAddr, OsError> {
        if addr.is_ipv6() {
            os_net::set_v6only(fd, true)?;
        }

        os_net::set_reuseaddr(fd, true)?;
        if reuse_port {
            os_net::set_reuseport(fd, true)?;
        }

        os_net::set_nodelay(fd, true)?;
        os_net::bind(fd, socket_addr_to_os(addr))?;
        os_net::listen(fd, backlog)?;
        socket_local_addr(fd)
    })();

    match setup_res {
        Ok(bound) => Ok((TcpListenerCap::from_raw(RawIoHandle::OsFd(fd)), bound)),
        Err(err) => {
            let _ = os_fs::close(fd);
            Err(err)
        }
    }
}

/// Binds a non-blocking close-on-exec UDP datagram socket, returning `(UdpSock, bound_addr)`.
pub fn bind_udp_socket(
    addr: SocketAddr,
    reuse_port: bool,
) -> Result<(UdpSock, SocketAddr), OsError> {
    let domain = match addr {
        SocketAddr::V4(_) => SocketDomain::Ipv4,
        SocketAddr::V6(_) => SocketDomain::Ipv6,
    };
    let flags = SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC);
    let fd = os_net::socket(domain, SocketType::Datagram, SocketProtocol::Default, flags)?;

    let setup_res = (|| -> Result<SocketAddr, OsError> {
        if addr.is_ipv6() {
            os_net::set_v6only(fd, true)?;
        }

        if reuse_port {
            os_net::set_reuseaddr(fd, true)?;
            os_net::set_reuseport(fd, true)?;
        }

        os_net::bind(fd, socket_addr_to_os(addr))?;
        socket_local_addr(fd)
    })();

    match setup_res {
        Ok(bound) => Ok((UdpSock::from_raw(RawIoHandle::OsFd(fd)), bound)),
        Err(err) => {
            let _ = os_fs::close(fd);
            Err(err)
        }
    }
}
