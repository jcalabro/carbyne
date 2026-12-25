use core::fmt;
use core::ops::{BitAnd, BitOr};

use carbyne_collections::SlotKey;
use carbyne_net::SocketAddr;
use carbyne_path::{
    FallocateMode, FileMode, IntoPathSlice, LeafName, OpenHow, PathSlice, RenameFlags, UnlinkFlags,
};
pub use carbyne_sys::os::fs::{FILE_STAT_WIRE_BYTES, FileKind, FileStat};
use carbyne_sys::{ErrorKind, OsError};

use super::buf::IoBuf;
use super::cap::{
    DirCap, DirectAlignError, FileCap, RawIoHandle, ShutdownHow, TcpConn, TcpListenerCap, UdpSock,
};

/// Byte offset inside an `IoBuf` where `StatAt` stores its NUL-terminated [`LeafName`]
/// (`0..256` receives backend stat data normalized into [`FileStat::encode_wire`]).
pub const STAT_PATH_OFFSET: usize = 256;

/// Error returned by `send_all` / `write_all` loops when an error or deadline cuts transfer short,
/// reporting the exact prefix byte count already transferred before failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendAllError {
    pub err: OsError,
    pub bytes_sent: usize,
}

impl fmt::Display for SendAllError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "send_all failed after {} bytes with {}",
            self.bytes_sent, self.err
        )
    }
}

impl core::error::Error for SendAllError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.err)
    }
}

/// Portable readiness interest flags for [`OpDescriptor::PollAdd`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Interest(u8);

impl Interest {
    pub const NONE: Self = Self(0);
    pub const READABLE: Self = Self(1 << 0);
    pub const PRIORITY: Self = Self(1 << 1);
    pub const WRITABLE: Self = Self(1 << 2);
    pub const ERROR: Self = Self(1 << 3);
    pub const HANGUP: Self = Self(1 << 4);

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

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

    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for Interest {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for Interest {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Safe function-pointer wrapper for blocking worker-pool offload ([`OpDescriptor::Offload`]).
///
/// Returns a non-negative status code (`0..=i32::MAX as u32`) delivered directly as the completion
/// result value.
#[derive(Clone, Copy)]
pub struct BlockingWorkFn(pub fn(&[u8]) -> u32);

impl fmt::Debug for BlockingWorkFn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlockingWorkFn(..)")
    }
}

impl PartialEq for BlockingWorkFn {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        core::ptr::fn_addr_eq(self.0, other.0)
    }
}

impl Eq for BlockingWorkFn {}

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
    StatAt = 8,
    Fstat = 9,
    UnlinkAt = 10,
    RenameAt = 11,
    MkdirAt = 12,
    Close = 13,
    Accept = 14,
    Connect = 15,
    Recv = 16,
    Send = 17,
    SendZc = 18,
    SendTo = 19,
    RecvFrom = 20,
    Shutdown = 21,
    AsyncCancel = 22,
    PollAdd = 23,
    WaitPid = 24,
    Offload = 25,
}

/// OS-neutral completion operation descriptor staged into [`InFlightTable`](super::InFlightTable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpDescriptor {
    /// Kernel / simulator ring protocol no-op.
    Nop,

    /// Positional read at `offset` (or `u64::MAX` for current cursor / stream handle).
    ReadAt {
        handle: RawIoHandle,
        offset: u64,
        len: u32,
        direct: bool,
    },

    /// Positional write at `offset` (or `u64::MAX` for append / stream handle).
    WriteAt {
        handle: RawIoHandle,
        offset: u64,
        len: u32,
        direct: bool,
    },

    /// Full metadata + data durability barrier (`fdatasync`/`fsync` on Linux, `F_FULLFSYNC` on Darwin).
    Fsync { handle: RawIoHandle, datasync: bool },

    /// Pre-allocates or punches disk blocks.
    Fallocate {
        handle: RawIoHandle,
        mode: FallocateMode,
        offset: u64,
        len: u64,
    },

    /// Truncates or extends a file.
    Ftruncate { handle: RawIoHandle, len: u64 },

    /// Capability-confined file open (`openat2` on Linux, `openat(O_RESOLVE_BENEATH)` on Darwin).
    /// The NUL-terminated relative path (`path_len` non-NUL bytes + `0x00`) resides at `[0..=path_len]`
    /// inside the operation's `WriteBuf`/`WriteSlice` `DmaResource` so it stays pinned through `Zombie`.
    OpenAt2 {
        dir: RawIoHandle,
        how: OpenHow,
        path_len: u16,
        direct_io: bool,
        allocate_direct_slot: bool,
    },

    /// Queries metadata of a single validated [`LeafName`] under `dir` with `AT_SYMLINK_NOFOLLOW`.
    /// Bytes `[0..256]` of the `ReadBuf` receive backend stat output normalized into [`FileStat`];
    /// bytes `[path_offset..=path_offset + path_len]` hold the NUL-terminated leaf name.
    StatAt {
        dir: RawIoHandle,
        path_offset: u16,
        path_len: u16,
    },

    /// Queries metadata of an already-open file or directory handle into `ReadBuf[0..256]`.
    Fstat { handle: RawIoHandle },

    /// Unlinks a single validated [`LeafName`] (file or empty directory); NUL-terminated name in `WriteBuf`.
    UnlinkAt {
        dir: RawIoHandle,
        path_len: u16,
        flags: UnlinkFlags,
    },

    /// Atomically renames validated [`LeafName`] `old\0` (`[0..=old_len]`) to `new\0`
    /// (`[new_offset..=new_offset + new_len]`) in `WriteBuf`.
    RenameAt {
        old_dir: RawIoHandle,
        new_dir: RawIoHandle,
        old_len: u16,
        new_offset: u16,
        new_len: u16,
        flags: RenameFlags,
    },

    /// Creates a directory for a single validated [`LeafName`]; NUL-terminated name in `WriteBuf`.
    MkdirAt {
        dir: RawIoHandle,
        path_len: u16,
        mode: FileMode,
    },

    /// Closes an OS or direct descriptor.
    Close { handle: RawIoHandle },

    /// Accepts incoming TCP connection(s) (single or multishot).
    Accept {
        listener: RawIoHandle,
        multishot: bool,
        allocate_direct_slot: bool,
    },

    /// Connects a stream socket to `peer`.
    Connect { sock: RawIoHandle, peer: SocketAddr },

    /// Receives bytes from a connected socket (single or multishot).
    Recv {
        sock: RawIoHandle,
        len: u32,
        flags: u32,
        multishot: bool,
    },

    /// Transmits bytes on a connected socket (copying or zero-copy).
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

    /// Shuts down half or both directions of a socket.
    Shutdown { sock: RawIoHandle, how: ShutdownHow },

    /// Cancels an in-flight operation by its `SlotKey`.
    AsyncCancel { target_key: SlotKey },

    /// Awaits readiness events (`Interest`) on a pollable descriptor.
    PollAdd {
        handle: RawIoHandle,
        interest: Interest,
    },

    /// Awaits process exit notification for OS process `pid` (Darwin `EVFILT_PROC`).
    WaitPid { pid: u32 },

    /// Offloads a blocking evaluation function operating on `WriteBuf[..len]` onto the reactor's
    /// worker pool with `Zombie` buffer retention across cancellation.
    Offload { func: BlockingWorkFn, len: u32 },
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
            Self::StatAt { .. } => OpCode::StatAt,
            Self::Fstat { .. } => OpCode::Fstat,
            Self::UnlinkAt { .. } => OpCode::UnlinkAt,
            Self::RenameAt { .. } => OpCode::RenameAt,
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
            Self::AsyncCancel { .. } => OpCode::AsyncCancel,
            Self::PollAdd { .. } => OpCode::PollAdd,
            Self::WaitPid { .. } => OpCode::WaitPid,
            Self::Offload { .. } => OpCode::Offload,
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
    pub fn primary_handle_debug_id(&self) -> i32 {
        match *self {
            Self::Nop | Self::AsyncCancel { .. } | Self::Offload { .. } => -1,
            Self::WaitPid { pid } => pid.cast_signed(),
            Self::ReadAt { handle, .. }
            | Self::WriteAt { handle, .. }
            | Self::Fsync { handle, .. }
            | Self::Fallocate { handle, .. }
            | Self::Ftruncate { handle, .. }
            | Self::Fstat { handle }
            | Self::Close { handle }
            | Self::PollAdd { handle, .. } => handle.debug_id(),
            Self::OpenAt2 { dir, .. }
            | Self::StatAt { dir, .. }
            | Self::UnlinkAt { dir, .. }
            | Self::MkdirAt { dir, .. } => dir.debug_id(),
            Self::RenameAt { old_dir, .. } => old_dir.debug_id(),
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

/// What an operation's completion means to the shard that reaps it.
///
/// A busy shard finishes the work it has begun before it takes on more. A completion that
/// continues such work is handled as soon as it is reaped. One that lets new work in waits
/// its turn behind earlier admissions, so a shard with many connections keeps few requests
/// in progress at a time, and their state stays cached until they are done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IoRole {
    /// Continues work its task has begun: a response being sent, the rest of a request.
    #[default]
    Continue,
    /// Lets new work in: an accepted connection, or the wait for a request to arrive.
    Admit,
}

/// Validated submission request pairing an [`OpDescriptor`] with scheduling metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Submission {
    pub op: OpDescriptor,
    pub sched_group: u8,
    pub role: IoRole,
}

impl Submission {
    #[must_use]
    #[inline]
    pub const fn new(op: OpDescriptor) -> Self {
        Self {
            op,
            sched_group: 0,
            role: IoRole::Continue,
        }
    }

    #[must_use]
    #[inline]
    pub const fn with_role(mut self, role: IoRole) -> Self {
        self.role = role;
        self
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
    pub const fn poll_add(handle: RawIoHandle, interest: Interest) -> Self {
        Self::new(OpDescriptor::PollAdd { handle, interest })
    }

    #[must_use]
    #[inline]
    pub const fn wait_pid(pid: u32) -> Self {
        Self::new(OpDescriptor::WaitPid { pid })
    }

    #[must_use]
    #[inline]
    pub const fn offload(func: BlockingWorkFn, len: u32) -> Self {
        Self::new(OpDescriptor::Offload { func, len })
    }

    /// Constructs a validated file read submission, checking direct-I/O alignment synchronously.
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

    /// Constructs a validated file write submission, checking direct-I/O alignment synchronously.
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
            mode,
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

    /// Sends a datagram to the peer that `sock` is connected to.
    #[must_use]
    #[inline]
    pub const fn send_connected(sock: &UdpSock, len: u32, flags: u32) -> Self {
        Self::new(OpDescriptor::Send {
            sock: sock.raw_handle(),
            len,
            flags,
            zero_copy: false,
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
    ) -> Result<Self, OsError> {
        let path = path
            .into_path_slice()
            .map_err(|_| OsError::invalid_input())?;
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
    /// requesting a direct descriptor slot when supported by the reactor.
    #[allow(clippy::cast_possible_truncation)]
    pub fn open_at2_direct<'p>(
        dir: &DirCap,
        path: impl IntoPathSlice<'p>,
        how: OpenHow,
        direct_io: bool,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, OsError> {
        let path = path
            .into_path_slice()
            .map_err(|_| OsError::invalid_input())?;
        let path_len = stage_c_path_into(buf, path)?;
        Ok(Self::new(OpDescriptor::OpenAt2 {
            dir: dir.raw_handle(),
            how,
            path_len,
            direct_io,
            allocate_direct_slot: true,
        }))
    }

    /// Stages `[0..256]` zeroed stat output area + `[256..=256 + len]` NUL-terminated [`LeafName`]
    /// into `buf`. Always sets `AT_SYMLINK_NOFOLLOW` so symlinks cannot escape `dir`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn stat_at(dir: &DirCap, name: LeafName<'_>, buf: &mut IoBuf<'_>) -> Result<Self, OsError> {
        let bytes = name.as_bytes();
        if bytes.len() > (u16::MAX as usize).saturating_sub(STAT_PATH_OFFSET + 1) {
            return Err(OsError::invalid_input());
        }

        let total = STAT_PATH_OFFSET
            .checked_add(bytes.len())
            .and_then(|n| n.checked_add(1))
            .ok_or_else(OsError::invalid_input)?;
        if total > buf.capacity() {
            return Err(OsError::from_carbyne(ErrorKind::NameTooLong));
        }

        buf.clear();
        buf.resize_zeroed(STAT_PATH_OFFSET)
            .map_err(|_| OsError::out_of_memory())?;
        buf.put_slice(bytes).map_err(|_| OsError::out_of_memory())?;
        buf.put_slice(&[0]).map_err(|_| OsError::out_of_memory())?;

        Ok(Self::new(OpDescriptor::StatAt {
            dir: dir.raw_handle(),
            path_offset: STAT_PATH_OFFSET as u16,
            path_len: bytes.len() as u16,
        }))
    }

    /// Stages `[0..256]` zeroed stat output area for an already-open file or directory handle.
    pub fn fstat(handle: RawIoHandle, buf: &mut IoBuf<'_>) -> Result<Self, OsError> {
        if STAT_PATH_OFFSET > buf.capacity() {
            return Err(OsError::out_of_memory());
        }

        buf.clear();
        buf.resize_zeroed(STAT_PATH_OFFSET)
            .map_err(|_| OsError::out_of_memory())?;

        Ok(Self::new(OpDescriptor::Fstat { handle }))
    }

    /// Writes validated [`LeafName`] + trailing NUL into `buf` and returns an `UnlinkAt` submission.
    pub fn unlink_at(
        dir: &DirCap,
        name: LeafName<'_>,
        flags: UnlinkFlags,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, OsError> {
        let path_len = stage_leaf_into(buf, name)?;
        Ok(Self::new(OpDescriptor::UnlinkAt {
            dir: dir.raw_handle(),
            path_len,
            flags,
        }))
    }

    /// Writes validated [`LeafName`] + trailing NUL into `buf` and returns a `MkdirAt` submission.
    pub fn mkdir_at(
        dir: &DirCap,
        name: LeafName<'_>,
        mode: FileMode,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, OsError> {
        let path_len = stage_leaf_into(buf, name)?;
        Ok(Self::new(OpDescriptor::MkdirAt {
            dir: dir.raw_handle(),
            path_len,
            mode,
        }))
    }

    /// Writes validated `old_name\0new_name\0` into `buf` and returns a `RenameAt` submission.
    #[allow(clippy::cast_possible_truncation)]
    pub fn rename_at(
        old_dir: &DirCap,
        old_name: LeafName<'_>,
        new_dir: &DirCap,
        new_name: LeafName<'_>,
        flags: RenameFlags,
        buf: &mut IoBuf<'_>,
    ) -> Result<Self, OsError> {
        let old_bytes = old_name.as_bytes();
        let new_bytes = new_name.as_bytes();

        let new_offset = old_bytes
            .len()
            .checked_add(1)
            .ok_or_else(OsError::invalid_input)?;
        let total = new_offset
            .checked_add(new_bytes.len())
            .and_then(|n| n.checked_add(1))
            .ok_or_else(OsError::invalid_input)?;
        if total > u16::MAX as usize || total > buf.capacity() {
            return Err(OsError::from_carbyne(ErrorKind::NameTooLong));
        }

        buf.clear();
        buf.put_slice(old_bytes)
            .map_err(|_| OsError::out_of_memory())?;
        buf.put_slice(&[0]).map_err(|_| OsError::out_of_memory())?;
        buf.put_slice(new_bytes)
            .map_err(|_| OsError::out_of_memory())?;
        buf.put_slice(&[0]).map_err(|_| OsError::out_of_memory())?;

        Ok(Self::new(OpDescriptor::RenameAt {
            old_dir: old_dir.raw_handle(),
            new_dir: new_dir.raw_handle(),
            old_len: old_bytes.len() as u16,
            new_offset: new_offset as u16,
            new_len: new_bytes.len() as u16,
            flags,
        }))
    }
}

#[allow(clippy::cast_possible_truncation)]
fn stage_leaf_into(buf: &mut IoBuf<'_>, name: LeafName<'_>) -> Result<u16, OsError> {
    let bytes = name.as_bytes();
    let total = bytes
        .len()
        .checked_add(1)
        .ok_or_else(OsError::invalid_input)?;
    if total > u16::MAX as usize || total > buf.capacity() {
        return Err(OsError::from_carbyne(ErrorKind::NameTooLong));
    }

    buf.clear();
    buf.put_slice(bytes).map_err(|_| OsError::out_of_memory())?;
    buf.put_slice(&[0]).map_err(|_| OsError::out_of_memory())?;
    Ok(bytes.len() as u16)
}

#[allow(clippy::cast_possible_truncation)]
fn stage_c_path_into(buf: &mut IoBuf<'_>, path: PathSlice<'_>) -> Result<u16, OsError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(OsError::invalid_input());
    }

    let total = bytes
        .len()
        .checked_add(1)
        .ok_or_else(OsError::invalid_input)?;
    if total > u16::MAX as usize || total > buf.capacity() {
        return Err(OsError::from_carbyne(ErrorKind::NameTooLong));
    }

    buf.clear();
    buf.put_slice(bytes).map_err(|_| OsError::out_of_memory())?;
    buf.put_slice(&[0]).map_err(|_| OsError::out_of_memory())?;
    Ok(bytes.len() as u16)
}

/// Portable completion flags corresponding to `io_uring` `cqe.flags` and `KqueueReactor` emulation.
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

/// OS-neutral 24-byte completion event delivered by `OsReactor` and `SimEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    pub user_data: u64,
    pub result: Result<u32, OsError>,
    pub flags: CompletionFlags,
}

const _: () = assert!(size_of::<Completion>() == 24);

impl Completion {
    /// Sentinel `user_data` values marking internal runtime operations (`gen == 0`, rejected by
    /// `SlotKey::from_u64`).
    pub const INTERNAL_CANCEL_USER_DATA: u64 = 0x0000_0000_FFFF_FFFE;
    pub const INTERNAL_WAKEUP_USER_DATA: u64 = 0x0000_0000_FFFF_FFFD;
    pub const INTERNAL_ORPHAN_CLOSE_USER_DATA: u64 = 0x0000_0000_FFFF_FFFC;
    pub const INTERNAL_EVENTFD_USER_DATA: u64 = 0x0000_0000_FFFF_FFFB;
    pub const INTERNAL_TIMEOUT_USER_DATA: u64 = 0x0000_0000_FFFF_FFFA;

    #[must_use]
    #[inline]
    pub const fn new(user_data: u64, result: Result<u32, OsError>, flags: CompletionFlags) -> Self {
        Self {
            user_data,
            result,
            flags,
        }
    }

    #[must_use]
    #[inline]
    pub const fn for_key(
        key: SlotKey,
        result: Result<u32, OsError>,
        flags: CompletionFlags,
    ) -> Self {
        Self::new(key.to_u64(), result, flags)
    }

    /// Decodes a raw signed 32-bit Linux `io_uring` CQE `res` (`< 0` -> `Err(OsError::from_linux)`).
    #[must_use]
    #[inline]
    pub const fn from_raw_linux_cqe(user_data: u64, res: i32, raw_flags: u32) -> Self {
        let result = if res < 0 {
            Err(OsError::from_linux(res.wrapping_neg()))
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
