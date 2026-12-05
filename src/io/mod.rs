//! OS-independent batch completion I/O primitives, `Lease`-owned DMA buffers, and `Zombie`
//! cancellation safety.
//!
//! Every DMA-capable buffer (`IoBuf`) comes from a pre-faulted, sector/page-aligned [`IoPool`].
//! Passing a buffer into an asynchronous operation moves ownership into [`InFlightTable`]; if the
//! caller cancels or drops the operation before completion, the slot transitions to `Zombie` and
//! retains the physical buffer until the kernel (or [`crate::sim`]) posts the terminal completion.

mod buf;
#[forbid(unsafe_code)]
mod cap;
#[forbid(unsafe_code)]
mod op;
mod table;

use core::fmt;

pub use buf::{
    ForeignIoBuf, ForeignLease, ForeignLocalLease, ForeignPool, IoBuf, IoBufRangeError, IoPool,
    IoPoolConfig, IoPoolError, IoSlice, IoSliceMut, KernelIoVec,
};
pub use cap::{
    DirCap, DirectAlignError, FileCap, RawIoHandle, ShutdownHow, TcpConn, TcpListenerCap, UdpSock,
};
pub use op::{
    Completion, CompletionFlags, FileStat, OpCode, OpDescriptor, POLLERR, POLLHUP, POLLIN, POLLOUT,
    POLLPRI, STATX_BASIC_STATS, STATX_PATH_OFFSET, SendAllError, Submission, decode_statx_buffer,
};
pub use table::{
    CancelAction, CompletionDisposition, DmaResource, DriverDmaView, InFlightOpMeta,
    InFlightSlotState, InFlightTable, OrphanedOpen, StageError, StageErrorKind, StagedOpView,
};

/// Zero-indexed logical shard identifier within a node (`0..max_shards`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ShardId(u16);

impl ShardId {
    /// Shard `0` (always present in single-shard and multi-shard runtimes).
    pub const ZERO: Self = Self(0);

    #[must_use]
    #[inline]
    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    #[must_use]
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Debug for ShardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShardId({})", self.0)
    }
}

impl fmt::Display for ShardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
