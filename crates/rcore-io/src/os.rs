//! Typed Linux bootstrap capability constructors built over [`rcore_sys::sys`] raw syscalls.

use core::mem::MaybeUninit;

use rcore_net::SocketAddr;
#[cfg(not(miri))]
use rcore_net::{AF_INET, AF_INET6, SockAddrStorage};
#[cfg(not(miri))]
use rcore_path::OpenFlags;
use rcore_path::{DirFd, FileMode, OpenHow, PathBuf, ResolveFlags};
#[cfg(not(miri))]
use rcore_sys::sys;
use rcore_sys::{Errno, Fd};

#[cfg(not(miri))]
use crate::RawIoHandle;
use crate::{DirCap, TcpConn, TcpListenerCap, UdpSock};

fn with_stack_c_path<R, F: FnOnce(*const u8) -> Result<R, Errno>>(
    path: &[u8],
    f: F,
) -> Result<R, Errno> {
    if path.is_empty() || path.contains(&0) {
        return Err(Errno::EINVAL);
    }
    if path.len() >= 4096 {
        return Err(Errno::ENAMETOOLONG);
    }
    let mut scratch = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut pb = PathBuf::from_uninit_slice(&mut scratch).map_err(|_| Errno::EINVAL)?;
    pb.set_bytes(path).map_err(|_| Errno::EINVAL)?;
    f(pb.as_bytes_with_nul().as_ptr())
}

/// Synchronously opens a bootstrap [`DirCap`] via `SYS_OPENAT2`.
#[allow(unsafe_code)]
pub fn open_dir_sync(base_dir: DirFd, path: &[u8], resolve: ResolveFlags) -> Result<DirCap, Errno> {
    let how = OpenHow::open_dir()
        .with_resolve(resolve)
        .map_err(|_| Errno::EINVAL)?;
    with_stack_c_path(path, |c_ptr| {
        #[cfg(not(miri))]
        {
            let how_ptr = (&raw const how).cast::<u8>();
            // SAFETY: `c_ptr` is NUL-terminated and `how` is a valid 24-byte `OpenHow`.
            let fd = unsafe { sys::openat2_raw(base_dir.as_raw(), c_ptr, how_ptr, OpenHow::SIZE) }?;
            Ok(DirCap::from_raw(RawIoHandle::OsFd(fd)))
        }
        #[cfg(miri)]
        {
            let _ = (base_dir, how, c_ptr);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously creates a directory relative to `base_dir` (`SYS_MKDIRAT`).
#[allow(unsafe_code)]
pub fn mkdir_at_sync(base_dir: DirFd, path: &[u8], mode: FileMode) -> Result<(), Errno> {
    with_stack_c_path(path, |c_ptr| {
        #[cfg(not(miri))]
        {
            // SAFETY: `c_ptr` is NUL-terminated.
            unsafe { sys::mkdirat_raw(base_dir.as_raw(), c_ptr, mode.bits()) }
        }
        #[cfg(miri)]
        {
            let _ = (base_dir, mode, c_ptr);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously unlinks a file or empty directory (`AT_REMOVEDIR = 0x200`) relative to `base_dir`.
#[allow(unsafe_code)]
pub fn unlink_at_sync(base_dir: DirFd, path: &[u8], flags: u32) -> Result<(), Errno> {
    with_stack_c_path(path, |c_ptr| {
        #[cfg(not(miri))]
        {
            // SAFETY: `c_ptr` is NUL-terminated.
            unsafe { sys::unlinkat_raw(base_dir.as_raw(), c_ptr, flags) }
        }
        #[cfg(miri)]
        {
            let _ = (base_dir, flags, c_ptr);
            Err(Errno::ENOSYS)
        }
    })
}

/// Synchronously creates a symbolic link `link_path` inside `new_dir` pointing to `target`.
#[allow(unsafe_code)]
pub fn symlink_at_sync(target: &[u8], new_dir: DirFd, link_path: &[u8]) -> Result<(), Errno> {
    with_stack_c_path(target, |target_ptr| {
        with_stack_c_path(link_path, |link_ptr| {
            #[cfg(not(miri))]
            {
                // SAFETY: `target_ptr` and `link_ptr` are NUL-terminated stack buffers.
                unsafe { sys::symlinkat_raw(target_ptr, new_dir.as_raw(), link_ptr) }
            }
            #[cfg(miri)]
            {
                let _ = (new_dir, target_ptr, link_ptr);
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

#[cfg(not(miri))]
fn set_sockopt_i32(fd: Fd, level: usize, optname: usize, val: i32) -> Result<(), Errno> {
    let bytes = val.to_ne_bytes();
    sys::setsockopt_raw(fd, level, optname, &bytes)
}

/// Creates a non-blocking, `O_CLOEXEC`, `TCP_NODELAY` stream socket ready for `ctx.connect(...)`.
#[allow(clippy::cast_possible_truncation)]
pub fn open_tcp_socket(ipv6: bool) -> Result<TcpConn, Errno> {
    #[cfg(not(miri))]
    {
        const SOCK_STREAM: usize = 1;
        const IPPROTO_TCP: usize = 6;
        const TCP_NODELAY: usize = 1;

        let domain = if ipv6 {
            usize::from(AF_INET6)
        } else {
            usize::from(AF_INET)
        };
        let ty = SOCK_STREAM
            | (OpenFlags::NONBLOCK.bits() as usize)
            | (OpenFlags::CLOEXEC.bits() as usize);
        let fd = sys::socket_raw(domain, ty, 0)?;
        if let Err(err) = set_sockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1) {
            let _ = sys::close_fd(fd);
            return Err(err);
        }
        Ok(TcpConn::from_raw(RawIoHandle::OsFd(fd)))
    }
    #[cfg(miri)]
    {
        let _ = ipv6;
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

        let domain = match addr {
            SocketAddr::V4(_) => usize::from(AF_INET),
            SocketAddr::V6(_) => usize::from(AF_INET6),
        };
        let ty = SOCK_STREAM
            | (OpenFlags::NONBLOCK.bits() as usize)
            | (OpenFlags::CLOEXEC.bits() as usize);
        let fd = sys::socket_raw(domain, ty, 0)?;

        let setup_res = (|| -> Result<SocketAddr, Errno> {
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

        let domain = match addr {
            SocketAddr::V4(_) => usize::from(AF_INET),
            SocketAddr::V6(_) => usize::from(AF_INET6),
        };
        let ty = SOCK_DGRAM
            | (OpenFlags::NONBLOCK.bits() as usize)
            | (OpenFlags::CLOEXEC.bits() as usize);
        let fd = sys::socket_raw(domain, ty, 0)?;

        let setup_res = (|| -> Result<SocketAddr, Errno> {
            set_sockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
            if reuse_port {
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
