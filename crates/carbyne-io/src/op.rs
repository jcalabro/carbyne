use core::fmt;

use carbyne_collections::SlotKey;
use carbyne_net::SocketAddr;
use carbyne_path::{
    FallocateMode, FileMode, IntoPathSlice, OpenHow, PathSlice, RenameFlags, UnlinkFlags,
};
use carbyne_sys::{Errno, Fd};

use super::buf::IoBuf;
use super::cap::{
    DirCap, DirectAlignError, FileCap, RawIoHandle, ShutdownHow, TcpConn, TcpListenerCap, UdpSock,
};

/// Byte offset inside an `IoBuf` where `Statx` stores its NUL-terminated path (`0..256` receives `struct statx`).
pub const STATX_PATH_OFFSET: usize = 256;

/// Standard `statx` field mask (`STATX_BASIC_STATS`).
pub const STATX_BASIC_STATS: u32 = 0x0000_07FF;

/// Error returned by `send_all` / `write_all` loops when an error or deadline cuts transfer short,
/// reporting the exact prefix byte count already transferred before failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendAllError {
    pub errno: Errno,
    pub bytes_sent: usize,
}

impl fmt::Display for SendAllError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "send_all failed after {} bytes with {}",
            self.bytes_sent, self.errno
        )
    }
}

impl core::error::Error for SendAllError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.errno)
    }
}

/// Portable file metadata summary populated by `statx` / `SimStorage`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FileStat {
    pub size: u64,
    pub blocks: u64,
    pub block_size: u32,
    pub mode: u32,
    pub nlink: u32,
    pub is_dir: bool,
    pub is_regular: bool,
    pub is_symlink: bool,
}

/// Decodes a [`FileStat`] from `buf[0..256]` (compatible with both Linux `struct statx` and `SimStorage`).
#[must_use]
pub fn decode_statx_buffer(buf: &[u8]) -> Option<FileStat> {
    if buf.len() < 56 {
        return None;
    }

    let block_size = u32::from_ne_bytes(buf.get(4..8)?.try_into().ok()?);
    let nlink = u32::from_ne_bytes(buf.get(16..20)?.try_into().ok()?);
    let mode_u16 = u16::from_ne_bytes(buf.get(28..30)?.try_into().ok()?);
    let size = u64::from_ne_bytes(buf.get(40..48)?.try_into().ok()?);
    let blocks = u64::from_ne_bytes(buf.get(48..56)?.try_into().ok()?);

    let ftype = mode_u16 & 0o170_000;
    Some(FileStat {
        size,
        blocks,
        block_size,
        mode: u32::from(mode_u16 & 0o7777),
        nlink,
        is_dir: ftype == 0o040_000,
        is_regular: ftype == 0o100_000,
        is_symlink: ftype == 0o120_000,
    })
}

/// Readiness event interest bitmasks for [`OpDescriptor::PollAdd`] (`include/uapi/asm-generic/poll.h`).
pub const POLLIN: u32 = 0x0001;

pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;

/// Compact operation opcode tag stored in [`InFlightTable`](super::InFlightTable) and debug metadata.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpCode {
    Nop = 0,
    ReadAt = 1,
    WriteAt = 2,
    Fsync = 3,
    Fdatasync = 4,
    Fallocate = 5,
    Ftruncate = 6,
    OpenAt2 = 7,
    Statx = 8,
    UnlinkAt = 9,
    RenameAt2 = 10,
    MkdirAt = 11,
    Close = 12,
    Accept = 13,
    Connect = 14,
    Recv = 15,
    Send = 16,
    SendZc = 17,
    SendTo = 18,
    RecvFrom = 19,
    Shutdown = 20,
    MsgRing = 21,
    AsyncCancel = 22,
    PollAdd = 23,
}

/// OS-neutral completion operation descriptor staged into [`InFlightTable`](super::InFlightTable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpDescriptor {
    /// Kernel / simulator ring protocol no-op (`IORING_OP_NOP`).
    Nop,

    /// Positional read at `offset` (or `u64::MAX` for current cursor / stream fd).
    ReadAt {
        handle: RawIoHandle,
        offset: u64,
        len: u32,
        direct: bool,
    },

    /// Positional write at `offset` (or `u64::MAX` for append / stream fd).
    WriteAt {
        handle: RawIoHandle,
        offset: u64,
        len: u32,
        direct: bool,
    },

    /// Full metadata + data durability barrier (`IORING_OP_FSYNC`, `F_FULLFSYNC` on macOS).
    Fsync { handle: RawIoHandle, datasync: bool },

    /// Pre-allocates disk blocks (`IORING_OP_FALLOCATE`).
    Fallocate {
        handle: RawIoHandle,
        mode: u32,
        offset: u64,
        len: u64,
    },

    /// Truncates or extends a file (`IORING_OP_FTRUNCATE`).
    Ftruncate { handle: RawIoHandle, len: u64 },

    /// Capability-confined file open (`IORING_OP_OPENAT2`).
    /// The NUL-terminated relative path (`path_len` non-NUL bytes + `0x00`) resides at `[0..=path_len]`
    /// inside the operation's `WriteBuf`/`WriteSlice` `DmaResource` so it stays pinned through `Zombie`.
    OpenAt2 {
        dir: RawIoHandle,
        how: OpenHow,
        path_len: u16,
        direct_io: bool,
        allocate_direct_slot: bool,
    },

    /// Queries file metadata (`IORING_OP_STATX`).
    /// Bytes `[0..256]` of the `ReadBuf` receive `struct statx` / [`FileStat`]; bytes
    /// `[path_offset..=path_offset + path_len]` hold the NUL-terminated path.
    Statx {
        dir: RawIoHandle,
        mask: u32,
        flags: u32,
        path_offset: u16,
        path_len: u16,
    },

    /// Unlinks a file or empty directory (`IORING_OP_UNLINKAT`); NUL-terminated path in `WriteBuf`.
    UnlinkAt {
        dir: RawIoHandle,
        path_len: u16,
        flags: u32,
    },

    /// Atomically renames `old_path\0` (`[0..=old_len]`) to `new_path\0` (`[new_offset..=new_offset + new_len]`) in `WriteBuf`.
    RenameAt2 {
        old_dir: RawIoHandle,
        new_dir: RawIoHandle,
        old_len: u16,
        new_offset: u16,
        new_len: u16,
        flags: u32,
    },

    /// Creates a directory (`IORING_OP_MKDIRAT`); NUL-terminated path in `WriteBuf`.
    MkdirAt {
        dir: RawIoHandle,
        path_len: u16,
        mode: FileMode,
    },

    /// Closes an OS or direct descriptor (`IORING_OP_CLOSE`).
    Close { handle: RawIoHandle },

    /// Accepts incoming TCP connection(s) (`IORING_OP_ACCEPT`, single or multishot).
    Accept {
        listener: RawIoHandle,
        multishot: bool,
        allocate_direct_slot: bool,
    },

    /// Connects a stream socket to `peer` (`IORING_OP_CONNECT`).
    Connect { sock: RawIoHandle, peer: SocketAddr },

    /// Receives bytes from a connected socket (`IORING_OP_RECV`, single or multishot).
    Recv {
        sock: RawIoHandle,
        len: u32,
        flags: u32,
        multishot: bool,
    },

    /// Transmits bytes on a connected socket (`IORING_OP_SEND` or `IORING_OP_SEND_ZC`).
    Send {
        sock: RawIoHandle,
        len: u32,
        flags: u32,
        zero_copy: bool,
    },

    /// Transmits a UDP datagram to `peer`.
    SendTo {
        sock: RawIoHandle,
        peer: SocketAddr,
        len: u32,
        flags: u32,
    },

    /// Receives a UDP datagram. When `with_peer` is `true`, the first
    /// `SockAddrStorage::SIZE` (128) bytes of the `ReadBuf` receive the
    /// sender's `SockAddrStorage` and the payload starts at byte offset 128.
    RecvFrom {
        sock: RawIoHandle,
        len: u32,
        flags: u32,
        with_peer: bool,
    },

    /// Shuts down half or both directions of a socket (`IORING_OP_SHUTDOWN`).
    Shutdown { sock: RawIoHandle, how: ShutdownHow },

    /// Injects a wakeup CQE directly into a peer shard's ring (`IORING_OP_MSG_RING`).
    MsgRing {
        target_ring_fd: Fd,
        user_data: u64,
        val: i32,
    },

    /// Cancels an in-flight operation by its `SlotKey` (`IORING_OP_ASYNC_CANCEL`).
    AsyncCancel { target_key: SlotKey },

    /// Awaits readiness events (`POLLIN` / `POLLOUT` / `POLLHUP`) on a pollable descriptor
    /// (`PidFd`, `SignalFd`, pipe, or socket via `IORING_OP_POLL_ADD`).
    PollAdd { handle: RawIoHandle, events: u32 },
}

impl OpDescriptor {
    #[must_use]
    #[inline]
    pub const fn opcode(&self) -> OpCode {
        match self {
            Self::Nop => OpCode::Nop,
            Self::ReadAt { .. } => OpCode::ReadAt,
            Self::WriteAt { .. } => OpCode::WriteAt,
            Self::Fsync {
                datasync: false, ..
            } => OpCode::Fsync,
            Self::Fsync { datasync: true, .. } => OpCode::Fdatasync,
            Self::Fallocate { .. } => OpCode::Fallocate,
            Self::Ftruncate { .. } => OpCode::Ftruncate,
            Self::OpenAt2 { .. } => OpCode::OpenAt2,
            Self::Statx { .. } => OpCode::Statx,
            Self::UnlinkAt { .. } => OpCode::UnlinkAt,
            Self::RenameAt2 { .. } => OpCode::RenameAt2,
            Self::MkdirAt { .. } => OpCode::MkdirAt,
            Self::Close { .. } => OpCode::Close,
            Self::Accept { .. } => OpCode::Accept,
            Self::Connect { .. } => OpCode::Connect,
            Self::Recv { .. } => OpCode::Recv,
            Self::Send {
                zero_copy: false, ..
            } => OpCode::Send,
            Self::Send {
                zero_copy: true, ..
            } => OpCode::SendZc,
            Self::SendTo { .. } => OpCode::SendTo,
            Self::RecvFrom { .. } => OpCode::RecvFrom,
            Self::Shutdown { .. } => OpCode::Shutdown,
            Self::MsgRing { .. } => OpCode::MsgRing,
            Self::AsyncCancel { .. } => OpCode::AsyncCancel,
            Self::PollAdd { .. } => OpCode::PollAdd,
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_zero_copy_tx(&self) -> bool {
        matches!(
            self,
            Self::Send {
                zero_copy: true,
                ..
            }
        )
    }

    #[must_use]
    #[inline]
    pub const fn is_multishot(&self) -> bool {
        matches!(
            self,
            Self::Accept {
                multishot: true,
                ..
            } | Self::Recv {
                multishot: true,
                ..
            }
        )
    }

    #[must_use]
    #[inline]
    pub const fn primary_handle_debug_id(&self) -> i32 {
        match *self {
            Self::Nop | Self::AsyncCancel { .. } => -1,
            Self::MsgRing { target_ring_fd, .. } => target_ring_fd.as_raw(),
            Self::ReadAt { handle, .. }
            | Self::WriteAt { handle, .. }
            | Self::Fsync { handle, .. }
            | Self::Fallocate { handle, .. }
            | Self::Ftruncate { handle, .. }
            | Self::Close { handle }
            | Self::PollAdd { handle, .. } => handle.debug_id(),
            Self::OpenAt2 { dir, .. }
            | Self::Statx { dir, .. }
            | Self::UnlinkAt { dir, .. }
            | Self::MkdirAt { dir, .. } => dir.debug_id(),
            Self::RenameAt2 { old_dir, .. } => old_dir.debug_id(),
            Self::Accept { listener, .. } => listener.debug_id(),
            Self::Connect { sock, .. }
            | Self::Recv { sock, .. }
            | Self::Send { sock, .. }
            | Self::SendTo { sock, .. }
            | Self::RecvFrom { sock, .. }
            | Self::Shutdown { sock, .. } => sock.debug_id(),
        }
    }
}

/// Validated submission request pairing an [`OpDescriptor`] with optional `QoS` scheduling metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Submission {
    pub op: OpDescriptor,
    pub sched_group: u8,
}

impl Submission {
    #[must_use]
    #[inline]
    pub const fn new(op: OpDescriptor) -> Self {
        Self { op, sched_group: 0 }
    }

    #[must_use]
    #[inline]
    pub const fn with_sched_group(mut self, group: u8) -> Self {
        self.sched_group = group;
        self
    }

    #[must_use]
    #[inline]
    pub const fn nop() -> Self {
        Self::new(OpDescriptor::Nop)
    }

    #[must_use]
    #[inline]
    pub const fn poll_add(handle: RawIoHandle, events: u32) -> Self {
        Self::new(OpDescriptor::PollAdd { handle, events })
    }

    /// Constructs a validated file read submission, checking `O_DIRECT` alignment synchronously.
    pub const fn read_at(
        file: &FileCap,
        offset: u64,
        len: u32,
        buf_addr: usize,
    ) -> Result<Self, DirectAlignError> {
        if let Err(err) = file.validate_io(offset, len, buf_addr) {
            return Err(err);
        }

        Ok(Self::new(OpDescriptor::ReadAt {
            handle: file.raw_handle(),
            offset,
            len,
            direct: file.is_direct(),
        }))
    }

    /// Constructs a validated file write submission, checking `O_DIRECT` alignment synchronously.
    pub const fn write_at(
        file: &FileCap,
        offset: u64,
        len: u32,
        buf_addr: usize,
    ) -> Result<Self, DirectAlignError> {
        if let Err(err) = file.validate_io(offset, len, buf_addr) {
            return Err(err);
        }

        Ok(Self::new(OpDescriptor::WriteAt {
            handle: file.raw_handle(),
            offset,
            len,
            direct: file.is_direct(),
        }))
    }

    #[must_use]
    #[inline]
    pub const fn fsync(file: &FileCap, datasync: bool) -> Self {
        Self::new(OpDescriptor::Fsync {
            handle: file.raw_handle(),
            datasync,
        })
    }

    #[must_use]
    #[inline]
    pub const fn fsync_dir(dir: &DirCap) -> Self {
        Self::new(OpDescriptor::Fsync {
            handle: dir.raw_handle(),
            datasync: false,
        })
    }

    #[must_use]
    #[inline]
    pub const fn ftruncate(file: &FileCap, len: u64) -> Self {
        Self::new(OpDescriptor::Ftruncate {
            handle: file.raw_handle(),
            len,
        })
    }

    #[must_use]
    #[inline]
    pub const fn fallocate(file: &FileCap, mode: FallocateMode, offset: u64, len: u64) -> Self {
        Self::new(OpDescriptor::Fallocate {
            handle: file.raw_handle(),
            mode: mode.bits(),
            offset,
            len,
        })
    }

    #[must_use]
    #[inline]
    pub const fn accept(listener: &TcpListenerCap, multishot: bool) -> Self {
        Self::new(OpDescriptor::Accept {
            listener: listener.raw_handle(),
            multishot,
            allocate_direct_slot: false,
        })
    }

    #[must_use]
    #[inline]
    pub const fn accept_direct(listener: &TcpListenerCap, multishot: bool) -> Self {
        Self::new(OpDescriptor::Accept {
            listener: listener.raw_handle(),
            multishot,
            allocate_direct_slot: true,
        })
    }

    #[must_use]
    #[inline]
    pub const fn recv(conn: &TcpConn, len: u32, flags: u32, multishot: bool) -> Self {
        Self::new(OpDescriptor::Recv {
            sock: conn.raw_handle(),
            len,
            flags,
            multishot,
        })
    }

    #[must_use]
    #[inline]
    pub const fn send(conn: &TcpConn, len: u32, flags: u32, zero_copy: bool) -> Self {
        Self::new(OpDescriptor::Send {
            sock: conn.raw_handle(),
            len,
            flags,
            zero_copy,
        })
    }

    #[must_use]
    #[inline]
    pub const fn send_to(sock: &UdpSock, peer: SocketAddr, len: u32, flags: u32) -> Self {
        Self::new(OpDescriptor::SendTo {
            sock: sock.raw_handle(),
            peer,
            len,
            flags,
        })
    }

    #[must_use]
    #[inline]
    pub const fn recv_from(sock: &UdpSock, len: u32, flags: u32) -> Self {
        Self::new(OpDescriptor::RecvFrom {
            sock: sock.raw_handle(),
            len,
            flags,
            with_peer: false,
        })
    }

    #[must_use]
    #[inline]
    pub const fn recv_from_peer(sock: &UdpSock, len: u32, flags: u32) -> Self {
        Self::new(OpDescriptor::RecvFrom {
            sock: sock.raw_handle(),
            len,
            flags,
            with_peer: true,
        })
    }

    #[must_use]
    #[inline]
    pub const fn connect(conn: &TcpConn, peer: SocketAddr) -> Self {
        Self::new(OpDescriptor::Connect {
            sock: conn.raw_handle(),
            peer,
        })
    }

    #[must_use]
    #[inline]
    pub const fn shutdown(conn: &TcpConn, how: ShutdownHow) -> Self {
        Self::new(OpDescriptor::Shutdown {
            sock: conn.raw_handle(),
            how,
        })
    }

    #[must_use]
    #[inline]
    pub const fn close_raw(handle: RawIoHandle) -> Self {
        Self::new(OpDescriptor::Close { handle })
    }

    /// Writes `path` + trailing NUL into `buf` and returns a Zombie-safe `OpenAt2` submission.
    #[allow(clippy::cast_possible_truncation)]
    pub fn open_at2<'p>(
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        how: OpenHow,
        direct_io: bool,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, Errno> {
        let path = path.into_path_slice().map_err(|_| Errno::EINVAL)?;
        let path_len = stage_c_path_into(buf, path)?;
        Ok(Self::new(OpDescriptor::OpenAt2 {
            dir: dir.raw_handle(),
            how,
            path_len,
            direct_io,
            allocate_direct_slot: false,
        }))
    }

    /// Writes `path` + trailing NUL into `buf` and returns a Zombie-safe `OpenAt2` submission
    /// requesting an `io_uring` shard-private direct descriptor (`IORING_FILE_INDEX_ALLOC`).
    #[allow(clippy::cast_possible_truncation)]
    pub fn open_at2_direct<'p>(
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        how: OpenHow,
        direct_io: bool,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, Errno> {
        let path = path.into_path_slice().map_err(|_| Errno::EINVAL)?;
        let path_len = stage_c_path_into(buf, path)?;
        Ok(Self::new(OpDescriptor::OpenAt2 {
            dir: dir.raw_handle(),
            how,
            path_len,
            direct_io,
            allocate_direct_slot: true,
        }))
    }

    /// Stages `[0..256]` zeroed `statx` output area + `[256..=256 + path_len]` NUL-terminated path into `buf`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn statx<'p>(
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        mask: u32,
        flags: u32,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, Errno> {
        let path = path
            .into_path_slice()
            .map_err(|_| Errno::EINVAL)?
            .as_bytes();
        if path.len() > (u16::MAX as usize).saturating_sub(STATX_PATH_OFFSET + 1) {
            return Err(Errno::EINVAL);
        }

        let total = STATX_PATH_OFFSET
            .checked_add(path.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Errno::EINVAL)?;
        if total > buf.capacity() {
            return Err(Errno::ENAMETOOLONG);
        }

        buf.clear();
        buf.resize_zeroed(STATX_PATH_OFFSET)
            .map_err(|_| Errno::ENOMEM)?;
        buf.put_slice(path).map_err(|_| Errno::ENOMEM)?;
        buf.put_slice(&[0]).map_err(|_| Errno::ENOMEM)?;

        Ok(Self::new(OpDescriptor::Statx {
            dir: dir.raw_handle(),
            mask,
            flags,
            path_offset: STATX_PATH_OFFSET as u16,
            path_len: path.len() as u16,
        }))
    }

    /// Writes `path` + trailing NUL into `buf` and returns a Zombie-safe `UnlinkAt` submission.
    pub fn unlink_at<'p>(
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        flags: UnlinkFlags,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, Errno> {
        let path = path.into_path_slice().map_err(|_| Errno::EINVAL)?;
        let path_len = stage_c_path_into(buf, path)?;
        Ok(Self::new(OpDescriptor::UnlinkAt {
            dir: dir.raw_handle(),
            path_len,
            flags: flags.bits(),
        }))
    }

    /// Writes `path` + trailing NUL into `buf` and returns a Zombie-safe `MkdirAt` submission.
    pub fn mkdir_at<'p>(
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        mode: FileMode,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, Errno> {
        let path = path.into_path_slice().map_err(|_| Errno::EINVAL)?;
        let path_len = stage_c_path_into(buf, path)?;
        Ok(Self::new(OpDescriptor::MkdirAt {
            dir: dir.raw_handle(),
            path_len,
            mode,
        }))
    }

    /// Writes `old_path\0new_path\0` into `buf` and returns a Zombie-safe `RenameAt2` submission.
    #[allow(clippy::cast_possible_truncation)]
    pub fn rename_at2<'o, 'n>(
        old_dir: &DirCap,
        old_path: impl IntoPathSlice<'o>,
        new_dir: &DirCap,
        new_path: impl IntoPathSlice<'n>,
        flags: RenameFlags,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, Errno> {
        let old_path = old_path
            .into_path_slice()
            .map_err(|_| Errno::EINVAL)?
            .as_bytes();
        let new_path = new_path
            .into_path_slice()
            .map_err(|_| Errno::EINVAL)?
            .as_bytes();
        if old_path.is_empty() || new_path.is_empty() {
            return Err(Errno::EINVAL);
        }

        let new_offset = old_path.len().checked_add(1).ok_or(Errno::EINVAL)?;
        let total = new_offset
            .checked_add(new_path.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Errno::EINVAL)?;
        if total > u16::MAX as usize || total > buf.capacity() {
            return Err(Errno::ENAMETOOLONG);
        }

        buf.clear();
        buf.put_slice(old_path).map_err(|_| Errno::ENOMEM)?;
        buf.put_slice(&[0]).map_err(|_| Errno::ENOMEM)?;
        buf.put_slice(new_path).map_err(|_| Errno::ENOMEM)?;
        buf.put_slice(&[0]).map_err(|_| Errno::ENOMEM)?;

        Ok(Self::new(OpDescriptor::RenameAt2 {
            old_dir: old_dir.raw_handle(),
            new_dir: new_dir.raw_handle(),
            old_len: old_path.len() as u16,
            new_offset: new_offset as u16,
            new_len: new_path.len() as u16,
            flags: flags.bits(),
        }))
    }
}

#[allow(clippy::cast_possible_truncation)]
fn stage_c_path_into(buf: &mut IoBuf<'_>, path: PathSlice<'_>) -> Result<u16, Errno> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(Errno::EINVAL);
    }

    let total = bytes.len().checked_add(1).ok_or(Errno::EINVAL)?;
    if total > u16::MAX as usize || total > buf.capacity() {
        return Err(Errno::ENAMETOOLONG);
    }

    buf.clear();
    buf.put_slice(bytes).map_err(|_| Errno::ENOMEM)?;
    buf.put_slice(&[0]).map_err(|_| Errno::ENOMEM)?;
    Ok(bytes.len() as u16)
}

/// Portable completion flags corresponding to `io_uring` `cqe.flags`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CompletionFlags(u32);

impl CompletionFlags {
    pub const NONE: Self = Self(0);

    /// Provided buffer ID is encoded in the upper 16 bits (`IORING_CQE_F_BUFFER` = `1 << 0`).
    pub const BUFFER: Self = Self(1 << 0);

    /// Operation remains active and will produce additional CQEs (`IORING_CQE_F_MORE` = `1 << 1`).
    pub const MORE: Self = Self(1 << 1);

    /// Socket still had readable bytes at completion time (`IORING_CQE_F_SOCK_NONEMPTY` = `1 << 2`).
    pub const SOCK_NONEMPTY: Self = Self(1 << 2);

    /// Secondary notification CQE releasing zero-copy TX DMA (`IORING_CQE_F_NOTIF` = `1 << 3`).
    pub const NOTIF: Self = Self(1 << 3);

    /// Provided buffer still has remaining unconsumed bytes in incremental mode (`IORING_CQE_F_BUF_MORE` = `1 << 4`).
    pub const BUF_MORE: Self = Self(1 << 4);

    #[must_use]
    #[inline]
    pub const fn from_raw(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    #[must_use]
    #[inline]
    pub const fn has_more(self) -> bool {
        self.contains(Self::MORE)
    }

    #[must_use]
    #[inline]
    pub const fn is_notif(self) -> bool {
        self.contains(Self::NOTIF)
    }

    #[must_use]
    #[inline]
    pub const fn has_buffer_more(self) -> bool {
        self.contains(Self::BUF_MORE)
    }

    /// Extracts the 16-bit provided buffer ID when [`Self::BUFFER`] is set.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn provided_buffer_id(self) -> Option<u16> {
        if self.contains(Self::BUFFER) {
            Some((self.0 >> 16) as u16)
        } else {
            None
        }
    }

    #[must_use]
    #[inline]
    pub const fn with_provided_buffer_id(self, buf_id: u16) -> Self {
        Self((self.0 & 0x0000_FFFF) | Self::BUFFER.0 | ((buf_id as u32) << 16))
    }
}

/// OS-neutral completion event delivered by `LinuxUring`, `SimEngine`, or cross-OS drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    pub user_data: u64,
    pub result: Result<u32, Errno>,
    pub flags: CompletionFlags,
}

impl Completion {
    /// Sentinel bit in `user_data` marking internal runtime SQEs (such as `ASYNC_CANCEL` or `MSG_RING`)
    /// that do not map to an `InFlightTable` `SlotKey` (recall `SlotKey` generations are odd `NonZeroU32`
    /// in the high 32 bits, so `user_data == u64::MAX` has an odd high word unless we reserve a free
    /// even high-word tag! Specifically, `0x0000_0000_FFFF_FFFE` has `gen == 0` which `SlotKey::from_u64`
    /// unconditionally rejects!).
    pub const INTERNAL_CANCEL_USER_DATA: u64 = 0x0000_0000_FFFF_FFFE;

    pub const INTERNAL_WAKEUP_USER_DATA: u64 = 0x0000_0000_FFFF_FFFD;
    pub const INTERNAL_ORPHAN_CLOSE_USER_DATA: u64 = 0x0000_0000_FFFF_FFFC;
    pub const INTERNAL_EVENTFD_USER_DATA: u64 = 0x0000_0000_FFFF_FFFB;
    pub const INTERNAL_TIMEOUT_USER_DATA: u64 = 0x0000_0000_FFFF_FFFA;

    #[must_use]
    #[inline]
    pub const fn for_key(key: SlotKey, result: Result<u32, Errno>, flags: CompletionFlags) -> Self {
        Self {
            user_data: key.to_u64(),
            result,
            flags,
        }
    }

    /// Decodes a raw signed 32-bit kernel CQE `res` (`< 0` -> `Err(Errno)`).
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn from_raw_cqe(user_data: u64, res: i32, raw_flags: u32) -> Self {
        let result = if res < 0 {
            let neg = res.wrapping_neg().cast_unsigned();
            let code = if neg > u16::MAX as u32 {
                u16::MAX
            } else {
                neg as u16
            };

            Err(Errno::from_raw(code))
        } else {
            Ok(res.cast_unsigned())
        };

        Self {
            user_data,
            result,
            flags: CompletionFlags::from_raw(raw_flags),
        }
    }

    #[must_use]
    #[inline]
    pub const fn slot_key(&self) -> Option<SlotKey> {
        SlotKey::from_u64(self.user_data)
    }
}
