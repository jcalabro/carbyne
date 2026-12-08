//! Typed Linux bootstrap capability constructors built over [`carbyne_sys::sys`] raw syscalls.

use core::ffi::CStr;
use core::mem::MaybeUninit;

#[cfg(not(miri))]
use carbyne_net::{AF_INET, AF_INET6, SockAddrStorage};
use carbyne_net::{IpVersion, SocketAddr};
#[cfg(not(miri))]
use carbyne_path::OpenFlags;
use carbyne_path::{
    DirFd, FileMode, IntoPathSlice, OpenHow, PathBuf, PathSlice, ResolveFlags, UnlinkFlags,
};
#[cfg(not(miri))]
use carbyne_sys::sys;
use carbyne_sys::{Errno, Fd};

#[cfg(not(miri))]
use crate::RawIoHandle;
use crate::{DirCap, TcpConn, TcpListenerCap, UdpSock};

fn with_stack_c_path<R, F: FnOnce(&CStr) -> Result<R, Errno>>(
    path: PathSlice<'_>,
    f: F,
) -> Result<R, Errno> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(Errno::EINVAL);
    }

    if bytes.len() >= 4096 {
        return Err(Errno::ENAMETOOLONG);
    }

    let mut scratch = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut pb = PathBuf::from_uninit_slice(&mut scratch).map_err(|_| Errno::EINVAL)?;
    pb.set_bytes(bytes).map_err(|_| Errno::EINVAL)?;
    f(pb.as_cstr())
}

/// Synchronously opens a bootstrap [`DirCap`] via `SYS_OPENAT2`.
pub fn open_dir_sync<'p>(
    base_dir: DirFd,
    path: impl IntoPathSlice<'p>,
    resolve: ResolveFlags,
) -> Result<DirCap, Errno> {
    let path = path.into_path_slice().map_err(|_| Errno::EINVAL)?;
    let how = OpenHow::open_dir()
        .with_resolve(resolve)
        .map_err(|_| Errno::EINVAL)?;
    with_stack_c_path(path, |c_path| {
        #[cfg(not(miri))]
        {
            let fd = sys::openat2_raw(
                base_dir.as_raw(),
                c_path,
                how.flags(),
                how.mode(),
                how.resolve(),
            )?;

            Ok(DirCap::from_raw(RawIoHandle::OsFd(fd)))
        }

        #[cfg(miri)]
        {
            let _ = (base_dir, how, c_path);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously creates a directory relative to `base_dir` (`SYS_MKDIRAT`).
pub fn mkdir_at_sync<'p>(
    base_dir: DirFd,
    path: impl IntoPathSlice<'p>,
    mode: FileMode,
) -> Result<(), Errno> {
    let path = path.into_path_slice().map_err(|_| Errno::EINVAL)?;
    with_stack_c_path(path, |c_path| {
        #[cfg(not(miri))]
        {
            sys::mkdirat_raw(base_dir.as_raw(), c_path, mode.bits())
        }

        #[cfg(miri)]
        {
            let _ = (base_dir, mode, c_path);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously unlinks a file or empty directory ([`UnlinkFlags::REMOVEDIR`]) relative to `base_dir`.
pub fn unlink_at_sync<'p>(
    base_dir: DirFd,
    path: impl IntoPathSlice<'p>,
    flags: UnlinkFlags,
) -> Result<(), Errno> {
    let path = path.into_path_slice().map_err(|_| Errno::EINVAL)?;
    with_stack_c_path(path, |c_path| {
        #[cfg(not(miri))]
        {
            sys::unlinkat_raw(base_dir.as_raw(), c_path, flags.bits())
        }

        #[cfg(miri)]
        {
            let _ = (base_dir, flags, c_path);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously creates a symbolic link `link_path` inside `new_dir` pointing to `target`.
pub fn symlink_at_sync<'a, 'b>(
    target: impl IntoPathSlice<'a>,
    new_dir: DirFd,
    link_path: impl IntoPathSlice<'b>,
) -> Result<(), Errno> {
    let target = target.into_path_slice().map_err(|_| Errno::EINVAL)?;
    let link_path = link_path.into_path_slice().map_err(|_| Errno::EINVAL)?;
    with_stack_c_path(target, |target_c| {
        with_stack_c_path(link_path, |link_c| {
            #[cfg(not(miri))]
            {
                sys::symlinkat_raw(target_c, new_dir.as_raw(), link_c)
            }

            #[cfg(miri)]
            {
                let _ = (new_dir, target_c, link_c);
                Err(Errno::ENOSYS)
            }
        })
    })
}

/// Queries the bound local [`SocketAddr`] of `fd` via `SYS_GETSOCKNAME`.
pub fn socket_local_addr(fd: Fd) -> Result<SocketAddr, Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    #[cfg(not(miri))]
    {
        let mut storage = SockAddrStorage::zeroed();
        let addrlen = sys::getsockname_raw(fd, storage.as_mut_bytes())?;
        storage.to_socket_addr(addrlen).map_err(|_| Errno::EINVAL)
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Queries the connected remote [`SocketAddr`] of `fd` via `SYS_GETPEERNAME`.
pub fn socket_peer_addr(fd: Fd) -> Result<SocketAddr, Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }

    #[cfg(not(miri))]
    {
        let mut storage = SockAddrStorage::zeroed();
        let addrlen = sys::getpeername_raw(fd, storage.as_mut_bytes())?;
        storage.to_socket_addr(addrlen).map_err(|_| Errno::EINVAL)
    }

    #[cfg(miri)]
    {
        Err(Errno::ENOSYS)
    }
}

/// Returns the connected remote [`SocketAddr`] if `conn` wraps an OS file descriptor.
#[must_use]
pub fn tcp_peer_addr(conn: &TcpConn) -> Option<SocketAddr> {
    #[cfg(not(miri))]
    {
        match conn.raw_handle() {
            RawIoHandle::OsFd(fd) => socket_peer_addr(fd).ok(),
            _ => None,
        }
    }

    #[cfg(miri)]
    {
        let _ = conn;
        None
    }
}

#[cfg(not(miri))]
fn set_sockopt_i32(fd: Fd, level: usize, optname: usize, val: i32) -> Result<(), Errno> {
    let bytes = val.to_ne_bytes();
    sys::setsockopt_raw(fd, level, optname, &bytes)
}

/// Creates a non-blocking, `O_CLOEXEC`, `TCP_NODELAY` stream socket ready for `ctx.connect(...)`.
#[allow(clippy::cast_possible_truncation)]
pub fn open_tcp_socket(version: IpVersion) -> Result<TcpConn, Errno> {
    #[cfg(not(miri))]
    {
        const SOCK_STREAM: usize = 1;
        const IPPROTO_TCP: usize = 6;
        const TCP_NODELAY: usize = 1;
        const IPPROTO_IPV6: usize = 41;
        const IPV6_V6ONLY: usize = 26;

        let domain = match version {
            IpVersion::V6 => usize::from(AF_INET6),
            IpVersion::V4 => usize::from(AF_INET),
        };

        let ty = SOCK_STREAM
            | (OpenFlags::NONBLOCK.bits() as usize)
            | (OpenFlags::CLOEXEC.bits() as usize);
        let fd = sys::socket_raw(domain, ty, 0)?;
        if version.is_v6()
            && let Err(err) = set_sockopt_i32(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1)
        {
            let _ = sys::close_fd(fd);
            return Err(err);
        }

        if let Err(err) = set_sockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1) {
            let _ = sys::close_fd(fd);
            return Err(err);
        }

        Ok(TcpConn::from_raw(RawIoHandle::OsFd(fd)))
    }

    #[cfg(miri)]
    {
        let _ = version;
        Err(Errno::ENOSYS)
    }
}

/// Binds and listens on a non-blocking `O_CLOEXEC` TCP socket, returning `(TcpListenerCap, bound_addr)`.
#[allow(clippy::cast_possible_truncation)]
pub fn bind_tcp_listener(
    addr: SocketAddr,
    backlog: u32,
    reuse_port: bool,
) -> Result<(TcpListenerCap, SocketAddr), Errno> {
    #[cfg(not(miri))]
    {
        const SOCK_STREAM: usize = 1;
        const SOL_SOCKET: usize = 1;
        const SO_REUSEADDR: usize = 2;
        const SO_REUSEPORT: usize = 15;
        const IPPROTO_TCP: usize = 6;
        const TCP_NODELAY: usize = 1;
        const IPPROTO_IPV6: usize = 41;
        const IPV6_V6ONLY: usize = 26;

        let domain = match addr {
            SocketAddr::V4(_) => usize::from(AF_INET),
            SocketAddr::V6(_) => usize::from(AF_INET6),
        };

        let ty = SOCK_STREAM
            | (OpenFlags::NONBLOCK.bits() as usize)
            | (OpenFlags::CLOEXEC.bits() as usize);
        let fd = sys::socket_raw(domain, ty, 0)?;

        let setup_res = (|| -> Result<SocketAddr, Errno> {
            if addr.is_ipv6() {
                set_sockopt_i32(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1)?;
            }

            set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
            if reuse_port {
                set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
            }

            set_sockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1)?;

            let (storage, socklen) = addr.to_storage();
            let raw = storage
                .as_bytes()
                .get(..socklen as usize)
                .ok_or(Errno::EINVAL)?;
            sys::bind_raw(fd, raw)?;
            sys::listen_raw(fd, backlog)?;
            socket_local_addr(fd)
        })();

        match setup_res {
            Ok(bound) => Ok((TcpListenerCap::from_raw(RawIoHandle::OsFd(fd)), bound)),
            Err(err) => {
                let _ = sys::close_fd(fd);
                Err(err)
            }
        }
    }

    #[cfg(miri)]
    {
        let _ = (addr, backlog, reuse_port);
        Err(Errno::ENOSYS)
    }
}

/// Binds a non-blocking `O_CLOEXEC` UDP datagram socket, returning `(UdpSock, bound_addr)`.
#[allow(clippy::cast_possible_truncation)]
pub fn bind_udp_socket(addr: SocketAddr, reuse_port: bool) -> Result<(UdpSock, SocketAddr), Errno> {
    #[cfg(not(miri))]
    {
        const SOCK_DGRAM: usize = 2;
        const SOL_SOCKET: usize = 1;
        const SO_REUSEADDR: usize = 2;
        const SO_REUSEPORT: usize = 15;
        const IPPROTO_IPV6: usize = 41;
        const IPV6_V6ONLY: usize = 26;

        let domain = match addr {
            SocketAddr::V4(_) => usize::from(AF_INET),
            SocketAddr::V6(_) => usize::from(AF_INET6),
        };

        let ty = SOCK_DGRAM
            | (OpenFlags::NONBLOCK.bits() as usize)
            | (OpenFlags::CLOEXEC.bits() as usize);
        let fd = sys::socket_raw(domain, ty, 0)?;

        let setup_res = (|| -> Result<SocketAddr, Errno> {
            if addr.is_ipv6() {
                set_sockopt_i32(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1)?;
            }

            if reuse_port {
                set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
                set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
            }

            let (storage, socklen) = addr.to_storage();
            let raw = storage
                .as_bytes()
                .get(..socklen as usize)
                .ok_or(Errno::EINVAL)?;
            sys::bind_raw(fd, raw)?;
            socket_local_addr(fd)
        })();

        match setup_res {
            Ok(bound) => Ok((UdpSock::from_raw(RawIoHandle::OsFd(fd)), bound)),
            Err(err) => {
                let _ = sys::close_fd(fd);
                Err(err)
            }
        }
    }

    #[cfg(miri)]
    {
        let _ = (addr, reuse_port);
        Err(Errno::ENOSYS)
    }
}
