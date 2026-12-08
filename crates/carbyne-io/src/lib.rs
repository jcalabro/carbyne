#![no_std]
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

//! OS-independent batch completion I/O primitives, `Lease`-owned DMA buffers, and `Zombie`
//! cancellation safety.
//!
//! Every DMA-capable buffer (`IoBuf`) comes from a pre-faulted, sector/page-aligned [`IoPool`].
//! Passing a buffer into an asynchronous operation moves ownership into [`InFlightTable`]; if the
//! caller cancels or drops the operation before completion, the slot transitions to `Zombie` and
//! retains the physical buffer until the kernel (or simulator) posts the terminal completion.

mod buf;
#[forbid(unsafe_code)]
mod cap;
#[forbid(unsafe_code)]
mod op;
#[forbid(unsafe_code)]
#[cfg(target_os = "linux")]
pub mod os;
#[forbid(unsafe_code)]
pub mod stream;
mod table;

pub use buf::{
    ForeignIoBuf, ForeignLease, ForeignLocalLease, ForeignPool, IoBuf, IoBufRangeError, IoPool,
    IoPoolConfig, IoPoolError, IoSlice, IoSliceMut, KernelIoVec,
};
pub use cap::{
    DirCap, DirectAlignError, FileCap, RawIoHandle, ShutdownHow, TcpConn, TcpListenerCap, UdpSock,
};
pub use carbyne_sys::ShardId;
pub use op::{
    Completion, CompletionFlags, FileStat, OpCode, OpDescriptor, POLLERR, POLLHUP, POLLIN, POLLOUT,
    POLLPRI, STATX_BASIC_STATS, STATX_PATH_OFFSET, SendAllError, Submission, decode_statx_buffer,
};
#[cfg(target_os = "linux")]
pub use os::{
    bind_tcp_listener, bind_udp_socket, mkdir_at_sync, open_dir_sync, open_tcp_socket,
    socket_local_addr, socket_peer_addr, symlink_at_sync, tcp_peer_addr, unlink_at_sync,
};
pub use stream::{DecodeOutcome, FrameDecoder, FrameEncoder, FrameStatus, StreamBuf, WriteBuf};
pub use table::{
    CancelAction, CompletionDisposition, DmaResource, DriverDmaView, InFlightOpMeta,
    InFlightSlotState, InFlightTable, OrphanedOpen, StageError, StageErrorKind, StagedOpView,
};

/// Extension methods on [`carbyne_alloc::Arena`] for carving completion I/O pools and tables.
pub trait ArenaIoExt<'a> {
    fn carve_io_pool(&mut self, config: IoPoolConfig) -> Result<IoPool<'a>, IoPoolError>;

    fn carve_foreign_pool<T>(
        &mut self,
        capacity: u32,
        align: carbyne_alloc::Align,
    ) -> Result<ForeignPool<'a, T>, carbyne_alloc::AllocError>;

    fn carve_inflight_table<'pool>(
        &mut self,
        capacity: u32,
    ) -> Result<InFlightTable<'a, 'pool>, carbyne_alloc::AllocError>;
}

impl<'a> ArenaIoExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn carve_io_pool(&mut self, config: IoPoolConfig) -> Result<IoPool<'a>, IoPoolError> {
        IoPool::new_in(self, config)
    }

    #[inline]
    fn carve_foreign_pool<T>(
        &mut self,
        capacity: u32,
        align: carbyne_alloc::Align,
    ) -> Result<ForeignPool<'a, T>, carbyne_alloc::AllocError> {
        ForeignPool::new_in(self, capacity, align)
    }

    #[inline]
    fn carve_inflight_table<'pool>(
        &mut self,
        capacity: u32,
    ) -> Result<InFlightTable<'a, 'pool>, carbyne_alloc::AllocError> {
        InFlightTable::new_in(self, capacity)
    }
}
