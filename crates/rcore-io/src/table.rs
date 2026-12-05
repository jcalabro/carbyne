use core::fmt;
use core::mem::MaybeUninit;
use core::ptr;
use core::task::Waker;

use rcore_alloc::{Align, AllocError, Arena, Zeroable};
use rcore_collections::{CapError, RingBuf, SlotKey, SlotMap};
use rcore_sys::Errno;

use super::buf::{ForeignIoBuf, IoBuf, IoSlice, IoSliceMut, RawIoLease};
use super::op::{Completion, CompletionFlags, OpCode, OpDescriptor, Submission};

const STATE_MASK: u8 = 0b0000_0111;
const STATE_STAGED: u8 = 1;
const STATE_SUBMITTED: u8 = 2;
const STATE_COMPLETED: u8 = 3;
const STATE_ZOMBIE: u8 = 4;

const FLAG_ZC_TX: u8 = 1 << 3;
const FLAG_MULTISHOT: u8 = 1 << 4;
const FLAG_GOT_PRIMARY: u8 = 1 << 5;
const FLAG_EXPECT_NOTIF: u8 = 1 << 6;
const FLAG_GOT_NOTIF: u8 = 1 << 7;

#[inline]
#[allow(clippy::cast_possible_wrap)]
const fn encode_res(res: Result<u32, Errno>) -> i32 {
    match res {
        Ok(n) => n as i32,
        Err(err) => -(err.as_raw() as i32),
    }
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn decode_res(raw: i32) -> Result<u32, Errno> {
    if raw >= 0 {
        Ok(raw.cast_unsigned())
    } else {
        let neg = raw.wrapping_neg().cast_unsigned();
        let code = if neg > u16::MAX as u32 {
            u16::MAX
        } else {
            neg as u16
        };
        Err(Errno::from_raw(code))
    }
}

/// DMA buffer ownership attached to an [`InFlightTable`] operation.
#[derive(Debug, Default)]
pub enum DmaResource<'pool> {
    /// Operation carries no leased `IoPool` buffer (e.g. `Nop`, `Fsync`, `Close`, `Accept`).
    #[default]
    None,
    /// Full [`IoBuf`] target for DMA read/recv (device writes into `[0..capacity()]`).
    ReadBuf(IoBuf<'pool>),
    /// Full [`IoBuf`] source for DMA write/send (device reads from `[0..len()]`).
    WriteBuf(IoBuf<'pool>),
    /// Sub-window [`IoSliceMut`] target for positioned DMA read/recv.
    ReadSlice(IoSliceMut<'pool>),
    /// Sub-window [`IoSlice`] source for partial/offset DMA write/send.
    WriteSlice(IoSlice<'pool>),
    /// Cross-shard [`ForeignIoBuf`] source for zero-copy transmit (`SEND_ZC`) without payload copy.
    ForeignWrite(ForeignIoBuf<'pool>),
}

impl<'pool> DmaResource<'pool> {
    #[must_use]
    #[inline]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Fixed-buffer registration index on the local shard's [`super::buf::IoPool`] (`None` for
    /// `None` and cross-shard `ForeignWrite`).
    #[must_use]
    #[inline]
    pub const fn buf_index(&self) -> Option<u16> {
        match self {
            Self::None | Self::ForeignWrite(_) => None,
            Self::ReadBuf(b) | Self::WriteBuf(b) => Some(b.buf_index()),
            Self::ReadSlice(s) => Some(s.buf_index()),
            Self::WriteSlice(s) => Some(s.buf_index()),
        }
    }

    /// Raw `(ptr, byte_len)` span exposed to kernel SQE setup.
    #[must_use]
    #[inline]
    pub const fn raw_dma_span(&mut self) -> (*mut u8, u32) {
        #[allow(clippy::cast_possible_truncation)]
        match self {
            Self::None => (ptr::null_mut(), 0),
            Self::ReadBuf(b) => (b.as_mut_ptr(), b.capacity() as u32),
            Self::WriteBuf(b) => (b.as_ptr().cast_mut(), b.len() as u32),
            Self::ReadSlice(s) => (s.as_mut_ptr(), s.capacity() as u32),
            Self::WriteSlice(s) => (s.as_ptr().cast_mut(), s.len() as u32),
            Self::ForeignWrite(fb) => (fb.as_ptr().cast_mut(), fb.len() as u32),
        }
    }

    /// Copies simulated inbound read bytes into a `ReadBuf` or `ReadSlice` safely, updating
    /// initialized length and returning the byte count written.
    pub fn write_simulated_read(&mut self, src: &[u8]) -> usize {
        match self {
            Self::ReadBuf(buf) => {
                buf.clear();
                let n = src.len().min(buf.capacity());
                if let Some(prefix) = src.get(..n) {
                    let _ = buf.put_slice(prefix);
                }
                n
            }
            Self::ReadSlice(_) => {
                let prev = core::mem::take(self);
                if let Self::ReadSlice(mut slice_mut) = prev {
                    let uninit = slice_mut.as_uninit_slice_mut();
                    let n = src.len().min(uninit.len());
                    if let (Some(dst), Some(prefix)) = (uninit.get_mut(..n), src.get(..n)) {
                        for (d, &b) in dst.iter_mut().zip(prefix.iter()) {
                            let _ = d.write(b);
                        }
                    }
                    #[allow(unsafe_code)]
                    // SAFETY: `0..n` was just initialized above, and `IoSliceMut::slice_mut`
                    // verified `[0..offset]` was already initialized.
                    let whole = unsafe { slice_mut.finish_read(n) };
                    *self = Self::ReadBuf(whole);
                    n
                } else {
                    0
                }
            }
            Self::None | Self::WriteBuf(_) | Self::WriteSlice(_) | Self::ForeignWrite(_) => 0,
        }
    }

    /// Zero-initializes up to `max_len` writable bytes directly inside a `ReadBuf` or `ReadSlice`
    /// (without any fixed-size stack bounce buffer), invokes `fill(&mut [u8]) -> (bytes_written, R)`,
    /// and truncates/commits the exact initialized prefix.
    pub fn fill_simulated_read<R, F>(&mut self, max_len: usize, fill: F) -> R
    where
        F: FnOnce(&mut [u8]) -> (usize, R),
    {
        match self {
            Self::ReadBuf(buf) => {
                buf.clear();
                let target = max_len.min(buf.capacity());
                let _ = buf.resize_zeroed(target);
                let (written, out) = fill(buf.as_mut_slice());
                buf.truncate(written.min(target));
                out
            }
            Self::ReadSlice(_) => {
                let prev = core::mem::take(self);
                if let Self::ReadSlice(mut slice_mut) = prev {
                    let uninit = slice_mut.as_uninit_slice_mut();
                    let target = max_len.min(uninit.len());
                    if let Some(dst_uninit) = uninit.get_mut(..target) {
                        for d in dst_uninit.iter_mut() {
                            let _ = d.write(0);
                        }
                        #[allow(unsafe_code)]
                        // SAFETY: Every byte in `dst_uninit[0..target]` was initialized to `0` above.
                        let dst_init = unsafe {
                            core::slice::from_raw_parts_mut(
                                dst_uninit.as_mut_ptr().cast::<u8>(),
                                target,
                            )
                        };
                        let (written, out) = fill(dst_init);
                        let n = written.min(target);
                        if n > 0 {
                            #[allow(unsafe_code)]
                            // SAFETY: `0..n <= target` was initialized above, and `[0..offset]` was pre-initialized.
                            let whole = unsafe { slice_mut.finish_read(n) };
                            *self = Self::ReadBuf(whole);
                        } else {
                            // Preserve `ReadSlice` (including its `offset`) when 0 bytes were
                            // written (e.g., parked recv awaiting later `fulfill_rx_fill` or EOF).
                            *self = Self::ReadSlice(slice_mut);
                        }
                        out
                    } else {
                        let (_, out) = fill(&mut []);
                        *self = Self::ReadSlice(slice_mut);
                        out
                    }
                } else {
                    fill(&mut []).1
                }
            }
            Self::None | Self::WriteBuf(_) | Self::WriteSlice(_) | Self::ForeignWrite(_) => {
                fill(&mut []).1
            }
        }
    }

    /// Reads simulated outbound write bytes from a `WriteBuf`, `WriteSlice`, or `ForeignWrite`.
    #[must_use]
    pub const fn simulated_write_bytes(&self) -> &[u8] {
        match self {
            Self::WriteBuf(buf) => buf.as_slice(),
            Self::WriteSlice(slice_ro) => slice_ro.as_slice(),
            Self::ForeignWrite(fb) => fb.as_slice(),
            Self::None | Self::ReadBuf(_) | Self::ReadSlice(_) => &[],
        }
    }

    /// Commits `bytes_transferred` after a real kernel DMA read initialized `[0..bytes_transferred]`
    /// of the target buffer or slice.
    ///
    /// # Safety
    ///
    /// For `ReadBuf` / `ReadSlice`, the kernel must have initialized at least `bytes_transferred`
    /// bytes starting at the target DMA address (and for `ReadSlice`, `[0..slice.offset()]` must
    /// already be initialized).
    #[inline]
    #[allow(unsafe_code)]
    pub unsafe fn commit_kernel_read(&mut self, bytes_transferred: usize) {
        match self {
            Self::ReadBuf(buf) => {
                let capped = bytes_transferred.min(buf.capacity());
                // SAFETY: Caller guarantees kernel DMA initialized `[0..capped]`.
                unsafe {
                    buf.set_init_len(capped);
                }
            }
            Self::ReadSlice(_) => {
                let prev = core::mem::take(self);
                if let Self::ReadSlice(s) = prev {
                    let capped = bytes_transferred.min(s.capacity());
                    // SAFETY: Caller guarantees `[0..offset + capped]` is initialized.
                    let whole = unsafe { s.finish_read(capped) };
                    *self = Self::ReadBuf(whole);
                }
            }
            Self::None | Self::WriteBuf(_) | Self::WriteSlice(_) | Self::ForeignWrite(_) => {}
        }
    }

    /// Unwraps a local `IoBuf`/`IoSlice`/`IoSliceMut` variant back into its owned [`IoBuf`].
    #[must_use]
    #[inline]
    pub fn into_io_buf(self) -> Option<IoBuf<'pool>> {
        match self {
            Self::None | Self::ForeignWrite(_) => None,
            Self::ReadBuf(b) | Self::WriteBuf(b) => Some(b),
            Self::ReadSlice(s) => Some(s.into_inner()),
            Self::WriteSlice(s) => Some(s.into_inner()),
        }
    }

    /// Unwraps a `ForeignWrite` variant back into its owned [`ForeignIoBuf`].
    #[must_use]
    #[inline]
    pub fn into_foreign_buf(self) -> Option<ForeignIoBuf<'pool>> {
        match self {
            Self::ForeignWrite(fb) => Some(fb),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn writable_len(&self) -> Option<usize> {
        match self {
            Self::ReadBuf(b) => Some(b.capacity()),
            Self::ReadSlice(s) => Some(s.capacity()),
            _ => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn readable_len(&self) -> Option<usize> {
        match self {
            Self::WriteBuf(b) => Some(b.len()),
            Self::WriteSlice(s) => Some(s.len()),
            Self::ForeignWrite(fb) => Some(fb.len()),
            _ => None,
        }
    }
}

/// Restricted view passed to [`InFlightTable::with_driver_dma`] so safe code can inspect or populate
/// DMA payloads in simulation without stealing or dropping an in-flight kernel `Lease`.
#[derive(Debug)]
pub struct DriverDmaView<'d, 'pool>(&'d mut DmaResource<'pool>);

impl DriverDmaView<'_, '_> {
    #[must_use]
    #[inline]
    pub const fn is_none(&self) -> bool {
        self.0.is_none()
    }

    #[must_use]
    #[inline]
    pub const fn buf_index(&self) -> Option<u16> {
        self.0.buf_index()
    }

    #[inline]
    pub fn write_simulated_read(&mut self, src: &[u8]) -> usize {
        self.0.write_simulated_read(src)
    }

    #[inline]
    pub fn fill_simulated_read<R, F>(&mut self, max_len: usize, fill: F) -> R
    where
        F: FnOnce(&mut [u8]) -> (usize, R),
    {
        self.0.fill_simulated_read(max_len, fill)
    }

    #[must_use]
    #[inline]
    pub const fn simulated_write_bytes(&self) -> &[u8] {
        self.0.simulated_write_bytes()
    }

    #[must_use]
    #[inline]
    pub const fn initialized_bytes(&self) -> &[u8] {
        match &*self.0 {
            DmaResource::ReadBuf(b) | DmaResource::WriteBuf(b) => b.as_slice(),
            DmaResource::WriteSlice(s) => s.as_slice(),
            DmaResource::ForeignWrite(fb) => fb.as_slice(),
            DmaResource::None | DmaResource::ReadSlice(_) => &[],
        }
    }

    #[must_use]
    #[inline]
    pub const fn writable_capacity(&self) -> usize {
        match self.0.writable_len() {
            Some(cap) => cap,
            None => 0,
        }
    }

    #[must_use]
    #[inline]
    pub fn dma_base_addr(&self) -> usize {
        match &*self.0 {
            DmaResource::None => 0,
            DmaResource::ReadBuf(b) | DmaResource::WriteBuf(b) => b.base_addr(),
            DmaResource::ReadSlice(s) => s.addr(),
            DmaResource::WriteSlice(s) => s.as_ptr().addr(),
            DmaResource::ForeignWrite(fb) => fb.as_ptr().addr(),
        }
    }

    /// Commits `bytes_transferred` after a real kernel DMA read initialized `[0..bytes_transferred]`.
    ///
    /// # Safety
    ///
    /// Same contract as [`DmaResource::commit_kernel_read`].
    #[inline]
    #[allow(unsafe_code)]
    pub unsafe fn commit_kernel_read(&mut self, bytes_transferred: usize) {
        // SAFETY: Forwarded from caller.
        unsafe {
            self.0.commit_kernel_read(bytes_transferred);
        }
    }
}

#[inline]
fn validate_submission_dma(sub: &Submission, dma: &DmaResource<'_>) -> bool {
    match sub.op {
        OpDescriptor::Nop => true,
        OpDescriptor::ReadAt { len, .. }
        | OpDescriptor::Recv {
            len,
            multishot: false,
            ..
        }
        | OpDescriptor::RecvFrom { len, .. } => {
            dma.writable_len().is_some_and(|cap| (len as usize) <= cap)
        }
        OpDescriptor::Statx {
            path_offset,
            path_len,
            ..
        } => {
            let Some(end) = (path_offset as usize)
                .checked_add(path_len as usize)
                .and_then(|n| n.checked_add(1))
            else {
                return false;
            };
            let req = end.max(super::op::STATX_PATH_OFFSET);
            dma.writable_len().is_some_and(|cap| req <= cap)
        }
        OpDescriptor::WriteAt { len, .. }
        | OpDescriptor::Send { len, .. }
        | OpDescriptor::SendTo { len, .. } => dma
            .readable_len()
            .is_some_and(|avail| (len as usize) <= avail),
        OpDescriptor::OpenAt2 { path_len, .. }
        | OpDescriptor::UnlinkAt { path_len, .. }
        | OpDescriptor::MkdirAt { path_len, .. } => dma
            .readable_len()
            .is_some_and(|avail| (path_len as usize).saturating_add(1) <= avail),
        OpDescriptor::RenameAt2 {
            old_len,
            new_offset,
            new_len,
            ..
        } => {
            let old_end = (old_len as usize).saturating_add(1);
            let new_off = new_offset as usize;
            let new_end = new_off.saturating_add(new_len as usize).saturating_add(1);
            old_end <= new_off && dma.readable_len().is_some_and(|avail| new_end <= avail)
        }
        OpDescriptor::Accept {
            multishot: false, ..
        } => dma.is_none() || dma.writable_len().is_some_and(|cap| cap >= 128),
        OpDescriptor::Accept {
            multishot: true, ..
        }
        | OpDescriptor::Recv {
            multishot: true, ..
        }
        | OpDescriptor::Fsync { .. }
        | OpDescriptor::Fallocate { .. }
        | OpDescriptor::Ftruncate { .. }
        | OpDescriptor::Close { .. }
        | OpDescriptor::Connect { .. }
        | OpDescriptor::Shutdown { .. }
        | OpDescriptor::MsgRing { .. }
        | OpDescriptor::AsyncCancel { .. }
        | OpDescriptor::PollAdd { .. } => dma.is_none(),
    }
}

#[inline]
const fn clamp_view_dma_len(sub: &Submission, span_len: u32) -> u32 {
    match sub.op {
        OpDescriptor::ReadAt { len, .. }
        | OpDescriptor::WriteAt { len, .. }
        | OpDescriptor::Recv {
            len,
            multishot: false,
            ..
        }
        | OpDescriptor::Send { len, .. }
        | OpDescriptor::SendTo { len, .. }
        | OpDescriptor::RecvFrom { len, .. } => {
            if len < span_len {
                len
            } else {
                span_len
            }
        }
        _ => span_len,
    }
}

/// Tag stored in `HotSlot::dma_tag` selecting how the 16-byte `RawIoLease` + optional `(u32, u32)`
/// slice window reconstructs [`DmaResource`].
const DMA_TAG_NONE: u8 = 0;
const DMA_TAG_READ_BUF: u8 = 1;
const DMA_TAG_WRITE_BUF: u8 = 2;
const DMA_TAG_READ_SLICE: u8 = 3;
const DMA_TAG_WRITE_SLICE: u8 = 4;
const DMA_TAG_FOREIGN_WRITE: u8 = 5;

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn decompose_dma(res: DmaResource<'_>) -> (u8, Option<RawIoLease<'_>>, Option<(u32, u32)>) {
    match res {
        DmaResource::None => (DMA_TAG_NONE, None, None),
        DmaResource::ReadBuf(b) => (DMA_TAG_READ_BUF, Some(RawIoLease::from_io_buf(b)), None),
        DmaResource::WriteBuf(b) => (DMA_TAG_WRITE_BUF, Some(RawIoLease::from_io_buf(b)), None),
        DmaResource::ReadSlice(s) => {
            let win = (s.offset() as u32, s.capacity() as u32);
            (
                DMA_TAG_READ_SLICE,
                Some(RawIoLease::from_io_buf(s.into_inner())),
                Some(win),
            )
        }
        DmaResource::WriteSlice(s) => {
            let win = (s.offset() as u32, s.len() as u32);
            (
                DMA_TAG_WRITE_SLICE,
                Some(RawIoLease::from_io_buf(s.into_inner())),
                Some(win),
            )
        }
        DmaResource::ForeignWrite(fb) => (
            DMA_TAG_FOREIGN_WRITE,
            Some(RawIoLease::from_foreign_buf(fb)),
            None,
        ),
    }
}

#[inline]
fn reconstruct_dma(lease: RawIoLease<'_>, tag: u8, win: (u32, u32)) -> DmaResource<'_> {
    if tag == DMA_TAG_READ_BUF {
        return DmaResource::ReadBuf(lease.into_io_buf());
    }
    match tag {
        DMA_TAG_WRITE_BUF => DmaResource::WriteBuf(lease.into_io_buf()),
        DMA_TAG_FOREIGN_WRITE => DmaResource::ForeignWrite(lease.into_foreign_buf()),
        DMA_TAG_READ_SLICE => {
            let off = win.0 as usize;
            let end = off.wrapping_add(win.1 as usize);
            match lease.into_io_buf().slice_mut(off..end) {
                Ok(s) => DmaResource::ReadSlice(s),
                Err((_, orig)) => DmaResource::ReadBuf(orig),
            }
        }
        DMA_TAG_WRITE_SLICE => {
            let off = win.0 as usize;
            let end = off.wrapping_add(win.1 as usize);
            match lease.into_io_buf().slice(off..end) {
                Ok(s) => DmaResource::WriteSlice(s),
                Err((_, orig)) => DmaResource::WriteBuf(orig),
            }
        }
        _ => DmaResource::ReadBuf(lease.into_io_buf()),
    }
}

#[inline]
#[allow(unsafe_code)]
const fn lease_span_and_index(
    lease: RawIoLease<'_>,
    tag: u8,
    win: (u32, u32),
) -> (Option<u16>, *mut u8, u32) {
    let base = lease.slot_ptr();
    match tag {
        DMA_TAG_READ_BUF => (Some(lease.buf_index()), base, lease.buf_capacity()),
        DMA_TAG_WRITE_BUF => (Some(lease.buf_index()), base, lease.len()),
        DMA_TAG_FOREIGN_WRITE => (None, base, lease.len()),
        DMA_TAG_READ_SLICE | DMA_TAG_WRITE_SLICE => {
            // SAFETY: `win.0 + win.1 <= buf_capacity` was validated when `IoSlice`/`IoSliceMut` was created.
            let p = unsafe { base.add(win.0 as usize) };
            (Some(lease.buf_index()), p, win.1)
        }
        _ => (None, ptr::null_mut(), 0),
    }
}

/// Public lifecycle state of a slot in [`InFlightTable`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InFlightSlotState {
    Free = 0,
    Staged = 1,
    Submitted = 2,
    Completed = 3,
    Zombie = 4,
}

impl InFlightSlotState {
    #[inline]
    const fn from_bits(state_flags: u8) -> Self {
        match state_flags & STATE_MASK {
            STATE_STAGED => Self::Staged,
            STATE_SUBMITTED => Self::Submitted,
            STATE_COMPLETED => Self::Completed,
            STATE_ZOMBIE => Self::Zombie,
            _ => Self::Free,
        }
    }
}

/// Contiguous `#[repr(C)]` Glass-Box diagnostic entry for external `microscope` inspection.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InFlightOpMeta {
    pub key_raw: u64,
    pub offset_or_arg: u64,
    pub handle_id: i32,
    pub bytes: u32,
    pub buf_index: u16,
    pub opcode: u8,
    pub state: u8,
    pub sched_group: u8,
    pub flags: u8,
    pub reserved: u16,
}

const _: () = assert!(size_of::<InFlightOpMeta>() == 32);

// SAFETY: All fields of `InFlightOpMeta` are primitive integers where all-zeros represents `Free`.
#[allow(unsafe_code)]
unsafe impl Zeroable for InFlightOpMeta {}

/// Reason [`InFlightTable::stage`] rejected an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageErrorKind {
    /// `InFlightTable` has no free slots remaining.
    Full,
    /// `Submission` opcode and `DmaResource` direction or byte span are incompatible (`EINVAL`).
    InvalidDma,
}

/// Error returned when staging into [`InFlightTable`] fails, returning caller's [`DmaResource`] intact.
#[derive(Debug)]
pub struct StageError<'pool> {
    pub kind: StageErrorKind,
    pub dma: DmaResource<'pool>,
}

/// Outcome of cancelling or dropping an operation in [`InFlightTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CancelAction {
    /// Key was already completed/reclaimed or stale.
    NotFound,
    /// Operation was still `Staged` in userspace and reclaimed immediately without kernel cancel.
    ReclaimedStaged,
    /// Operation had already `Completed` and was reclaimed immediately.
    ReclaimedCompleted,
    /// Operation is live in kernel DMA; transitioned to `Zombie` and queued `ASYNC_CANCEL`.
    TransitionedToZombie { cancel_sqe_queued: bool },
}

/// Outcome of feeding a [`Completion`] into [`InFlightTable::complete_cqe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionDisposition {
    /// Internal runtime CQE (`ASYNC_CANCEL` ack or `MSG_RING` wakeup) or stale key.
    IgnoredInternalOrStale,
    /// Multi-CQE operation (`SEND_ZC` awaiting `F_NOTIF`) recorded partial progress; DMA stays pinned.
    PendingMoreCqes,
    /// Intermediate `F_MORE` item on a multishot operation; wakes waiter while keeping slot `Submitted`.
    MultishotItem {
        key: SlotKey,
        result: Result<u32, Errno>,
        flags: CompletionFlags,
        waiter_task: Option<SlotKey>,
    },
    /// Operation reached `Completed`; caller task should be woken to harvest `(Result, DmaResource)`.
    CompletedWake {
        key: SlotKey,
        waiter_task: Option<SlotKey>,
    },
    /// `Zombie` operation received a non-final CQE (`F_MORE`); buffer remains pinned!
    ZombieAwaitingFinalCqe { key: SlotKey },
    /// `Zombie` operation received its terminal CQE; slot & `IoBuf` were safely reclaimed!
    ZombieReclaimed { key: SlotKey },
}

/// Descriptor opened by the kernel/simulator whose owning `IoFuture` was cancelled before harvest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OrphanedOpen {
    pub opcode: OpCode,
    pub allocate_direct_slot: bool,
    pub raw_val: u32,
}

/// Borrowed view yielded by [`InFlightTable::pop_next_staged`] and [`InFlightTable::flush_staged_batch`].
#[derive(Debug)]
pub struct StagedOpView<'t, 'pool> {
    pub key: SlotKey,
    pub submission: Submission,
    pub dma_ptr: *mut u8,
    pub dma_len: u32,
    pub buf_index: Option<u16>,
    _marker: core::marker::PhantomData<&'t mut DmaResource<'pool>>,
}

const AUX_EXT_WAKER: u8 = 1 << 0;
const AUX_IS_NOP: u8 = 1 << 1;
const AUX_CANCEL_QUEUED: u8 = 1 << 2;
const AUX_OPENS_HANDLE: u8 = 1 << 3;
const AUX_DIRECT_SLOT: u8 = 1 << 4;
const AUX_IS_ACCEPT: u8 = 1 << 5;
const MS_NONE_U32: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct MsNode {
    raw_res: i32,
    raw_flags: u32,
    next: u32,
}

// SAFETY: All fields of `MsNode` are primitive integers.
#[allow(unsafe_code)]
unsafe impl Zeroable for MsNode {}

/// 16-byte `Copy` Struct-of-Arrays hot entry inside `SlotMap` (`4` entries per 64B cache line).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct HotSlot {
    waiter_task: Option<SlotKey>,
    raw_res: i32,
    state_flags: u8,
    dma_tag: u8,
    aux_flags: u8,
    _pad: u8,
}

const _: () = assert!(size_of::<HotSlot>() == 16);

impl HotSlot {
    #[inline]
    const fn new_staged(sub: &Submission, dma_tag: u8) -> Self {
        let is_nop = matches!(sub.op, OpDescriptor::Nop);
        let mut flags = STATE_STAGED;
        let mut aux = 0u8;
        if is_nop {
            aux |= AUX_IS_NOP;
        } else {
            if sub.op.is_zero_copy_tx() {
                flags |= FLAG_ZC_TX;
            }
            if sub.op.is_multishot() {
                flags |= FLAG_MULTISHOT;
            }
            match sub.op {
                OpDescriptor::OpenAt2 {
                    allocate_direct_slot,
                    ..
                } => {
                    aux |= AUX_OPENS_HANDLE;
                    if allocate_direct_slot {
                        aux |= AUX_DIRECT_SLOT;
                    }
                }
                OpDescriptor::Accept {
                    allocate_direct_slot,
                    ..
                } => {
                    aux |= AUX_OPENS_HANDLE | AUX_IS_ACCEPT;
                    if allocate_direct_slot {
                        aux |= AUX_DIRECT_SLOT;
                    }
                }
                _ => {}
            }
        }
        Self {
            waiter_task: None,
            raw_res: 0,
            state_flags: flags,
            dma_tag,
            aux_flags: aux,
            _pad: 0,
        }
    }

    #[inline]
    const fn has_ext_waker(self) -> bool {
        (self.aux_flags & AUX_EXT_WAKER) != 0
    }

    #[inline]
    const fn is_nop(self) -> bool {
        (self.aux_flags & AUX_IS_NOP) != 0
    }
}

/// Arena-backed Struct-of-Arrays completion table enforcing the 4-state DMA soundness state
/// machine (`Staged -> Submitted -> Completed | Zombie`).
pub struct InFlightTable<'a, 'pool> {
    slots: SlotMap<'a, HotSlot>,
    dmas: &'a mut [MaybeUninit<RawIoLease<'pool>>],
    slice_windows: &'a mut [(u32, u32)],
    submissions: &'a mut [MaybeUninit<Submission>],
    ext_wakers: &'a mut [Option<Waker>],
    staged_queue: RingBuf<'a, SlotKey>,
    cancel_queue: RingBuf<'a, SlotKey>,
    orphaned_opens: RingBuf<'a, OrphanedOpen>,
    ms_nodes: &'a mut [MsNode],
    ms_heads: &'a mut [u32],
    ms_tails: &'a mut [u32],
    ms_free_head: u32,
    ms_bump: u32,
    ms_in_use: u32,
    debug_meta: &'a mut [InFlightOpMeta],
    staged_count: u32,
    submitted_count: u32,
    completed_count: u32,
    zombie_count: u32,
    track_debug_meta: bool,
}

impl fmt::Debug for InFlightTable<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InFlightTable")
            .field("capacity", &self.capacity())
            .field("len", &self.len())
            .field("staged", &self.staged_count)
            .field("submitted", &self.submitted_count)
            .field("completed", &self.completed_count)
            .field("zombies", &self.zombie_count)
            .finish()
    }
}

impl Drop for InFlightTable<'_, '_> {
    fn drop(&mut self) {
        self.clear_and_reclaim_all();
    }
}

impl<'a, 'pool> InFlightTable<'a, 'pool> {
    /// Drops all remaining DMA leases (`Staged`, `Submitted`, `Completed`, or `Zombie`) after the
    /// underlying completion ring / simulation node has quiesced, leaving `self` valid and empty.
    #[allow(unsafe_code)]
    #[doc(hidden)]
    pub fn clear_and_reclaim_all(&mut self) {
        let track_meta = self.track_debug_meta;
        for (key, slot) in &self.slots {
            let idx = key.index() as usize;
            if slot.dma_tag != DMA_TAG_NONE
                && let Some(d_slot) = self.dmas.get_mut(idx)
            {
                // SAFETY: `slot.dma_tag != DMA_TAG_NONE` on a live `SlotMap` entry guarantees initialization.
                let lease = unsafe { d_slot.assume_init_read() };
                #[cfg(miri)]
                // SAFETY: `d_slot` was just moved out.
                unsafe {
                    rcore_sys::sys::miri_mark_uninit(
                        d_slot.as_mut_ptr().cast::<u8>(),
                        size_of::<RawIoLease<'pool>>(),
                    );
                }
                let win = self.slice_windows.get(idx).copied().unwrap_or((0, 0));
                let _ = reconstruct_dma(lease, slot.dma_tag, win);
            }
            if slot.has_ext_waker()
                && let Some(w_slot) = self.ext_wakers.get_mut(idx)
            {
                let _ = w_slot.take();
            }
            if let Some(h) = self.ms_heads.get_mut(idx) {
                *h = MS_NONE_U32;
            }
            if let Some(t) = self.ms_tails.get_mut(idx) {
                *t = MS_NONE_U32;
            }
            if track_meta && let Some(entry) = self.debug_meta.get_mut(idx) {
                entry.state = InFlightSlotState::Free as u8;
                entry.key_raw = 0;
            }
        }
        self.slots.clear();
        self.staged_queue.clear();
        self.cancel_queue.clear();
        self.orphaned_opens.clear();
        self.ms_free_head = MS_NONE_U32;
        self.ms_bump = 0;
        self.ms_in_use = 0;
        self.staged_count = 0;
        self.submitted_count = 0;
        self.completed_count = 0;
        self.zombie_count = 0;
    }

    /// Safely reclaims all slots when zero kernel DMA operations (`Submitted` / `Zombie`) are in flight.
    pub fn reclaim_non_inflight(&mut self) -> Result<(), Errno> {
        if self.submitted_count != 0 || self.zombie_count != 0 {
            return Err(Errno::EBUSY);
        }
        self.clear_and_reclaim_all();
        Ok(())
    }

    /// Carves an `InFlightTable` for up to `capacity` concurrent operations from `arena`.
    /// Leaves `arena` unmodified on error.
    pub fn new_in(arena: &mut Arena<'a>, capacity: u32) -> Result<Self, AllocError> {
        let cap = capacity as usize;
        let ring_cap = if cap == 0 {
            0
        } else {
            cap.checked_next_power_of_two()
                .ok_or(AllocError::LayoutOverflow)?
        };
        let dma_bytes = cap
            .checked_mul(size_of::<RawIoLease<'pool>>())
            .ok_or(AllocError::LayoutOverflow)?;
        let win_bytes = cap
            .checked_mul(size_of::<(u32, u32)>())
            .ok_or(AllocError::LayoutOverflow)?;
        let sub_bytes = cap
            .checked_mul(size_of::<Submission>())
            .ok_or(AllocError::LayoutOverflow)?;
        let waker_bytes = cap
            .checked_mul(size_of::<Option<Waker>>())
            .ok_or(AllocError::LayoutOverflow)?;
        let meta_bytes = cap
            .checked_mul(size_of::<InFlightOpMeta>())
            .ok_or(AllocError::LayoutOverflow)?;
        let ms_node_bytes = ring_cap
            .checked_mul(size_of::<MsNode>())
            .ok_or(AllocError::LayoutOverflow)?;
        let ms_link_bytes = cap
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;

        {
            let mut probe = arena.checkpoint();
            let _ = SlotMap::<HotSlot>::new_in(&mut probe, capacity)?;
            probe.ensure_chunks_fit(&[
                (dma_bytes, Align::of::<RawIoLease<'pool>>()),
                (win_bytes, Align::of::<(u32, u32)>()),
                (sub_bytes, Align::of::<Submission>()),
                (waker_bytes, Align::of::<Option<Waker>>()),
            ])?;
            let _ = RingBuf::<SlotKey>::new_in(&mut probe, ring_cap)?;
            let _ = RingBuf::<SlotKey>::new_in(&mut probe, ring_cap)?;
            let _ = RingBuf::<OrphanedOpen>::new_in(&mut probe, ring_cap)?;
            probe.ensure_chunks_fit(&[
                (ms_node_bytes, Align::of::<MsNode>()),
                (ms_link_bytes, Align::of::<u32>()),
                (ms_link_bytes, Align::of::<u32>()),
                (meta_bytes, Align::of::<InFlightOpMeta>()),
            ])?;
        }

        let slots = SlotMap::new_in(arena, capacity)?;
        let dmas = arena.alloc_uninit::<RawIoLease<'pool>>(cap)?;
        let slice_windows = arena.alloc_with(cap, |_| (0u32, 0u32))?;
        let submissions = arena.alloc_uninit::<Submission>(cap)?;
        let ext_wakers = arena.alloc_with(cap, |_| None)?;
        let staged_queue = RingBuf::new_in(arena, ring_cap)?;
        let cancel_queue = RingBuf::new_in(arena, ring_cap)?;
        let orphaned_opens = RingBuf::new_in(arena, ring_cap)?;
        let ms_nodes = arena.alloc_zeroed::<MsNode>(ring_cap)?;
        let ms_heads = arena.alloc_with(cap, |_| MS_NONE_U32)?;
        let ms_tails = arena.alloc_with(cap, |_| MS_NONE_U32)?;
        let debug_meta = arena.alloc_zeroed::<InFlightOpMeta>(cap)?;

        Ok(Self {
            slots,
            dmas,
            slice_windows,
            submissions,
            ext_wakers,
            staged_queue,
            cancel_queue,
            orphaned_opens,
            ms_nodes,
            ms_heads,
            ms_tails,
            ms_free_head: MS_NONE_U32,
            ms_bump: 0,
            ms_in_use: 0,
            debug_meta,
            staged_count: 0,
            submitted_count: 0,
            completed_count: 0,
            zombie_count: 0,
            track_debug_meta: false,
        })
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.slots.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> u32 {
        self.slots.len()
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> u32 {
        self.slots.remaining()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.slots.is_full()
    }

    #[must_use]
    #[inline]
    pub const fn staged_ops(&self) -> u32 {
        self.staged_count
    }

    #[must_use]
    #[inline]
    pub const fn submitted_ops(&self) -> u32 {
        self.submitted_count
    }

    #[must_use]
    #[inline]
    pub const fn completed_ops(&self) -> u32 {
        self.completed_count
    }

    #[must_use]
    #[inline]
    pub const fn zombie_ops(&self) -> u32 {
        self.zombie_count
    }

    /// Enables or disables eager per-op [`InFlightOpMeta`] writes on every hot transition
    /// (`snapshot_debug_metadata` always populates the full Glass-Box table on demand).
    #[inline]
    pub const fn set_debug_meta_tracking(&mut self, enabled: bool) {
        self.track_debug_meta = enabled;
    }

    /// Rebuilds and returns the contiguous `#[repr(C)]` [`InFlightOpMeta`] slice for Glass-Box /
    /// `microscope` inspection from the live Struct-of-Arrays tables.
    #[allow(unsafe_code)]
    pub fn snapshot_debug_metadata(&mut self) -> &[InFlightOpMeta] {
        for entry in self.debug_meta.iter_mut() {
            entry.state = InFlightSlotState::Free as u8;
            entry.key_raw = 0;
        }
        for (key, slot) in &self.slots {
            let idx = key.index() as usize;
            let sub = if slot.is_nop() {
                Submission::nop()
            } else if let Some(s_slot) = self.submissions.get(idx) {
                // SAFETY: `!is_nop` guarantees `submissions[idx]` was initialized at `stage`.
                unsafe { s_slot.assume_init_read() }
            } else {
                Submission::nop()
            };
            let buf_idx = if slot.dma_tag != DMA_TAG_NONE
                && slot.dma_tag != DMA_TAG_FOREIGN_WRITE
                && let Some(d_slot) = self.dmas.get(idx)
            {
                // SAFETY: `slot.dma_tag != DMA_TAG_NONE` guarantees `dmas[idx]` is initialized.
                unsafe { d_slot.assume_init_ref() }.buf_index()
            } else {
                u16::MAX
            };
            if let Some(m_slot) = self.debug_meta.get_mut(idx) {
                Self::fill_meta_entry(
                    m_slot,
                    key,
                    &sub,
                    buf_idx,
                    InFlightSlotState::from_bits(slot.state_flags),
                );
            }
        }
        self.debug_meta
    }

    /// Contiguous `#[repr(C)]` metadata slice for external `process_vm_readv` snapshots.
    #[must_use]
    #[inline]
    pub const fn debug_metadata(&self) -> &[InFlightOpMeta] {
        self.debug_meta
    }

    /// Queries the public state of `key` (`Free` if stale or absent).
    #[must_use]
    #[inline]
    pub const fn slot_state(&self, key: SlotKey) -> InFlightSlotState {
        let Some(slot) = self.slots.get(key) else {
            return InFlightSlotState::Free;
        };
        InFlightSlotState::from_bits(slot.state_flags)
    }

    /// Stages `submission` and takes ownership of `dma`.
    ///
    /// On error (`Full` or `InvalidDma`), returns `dma` completely untouched to the caller.
    #[inline]
    pub fn stage(
        &mut self,
        submission: Submission,
        dma: DmaResource<'pool>,
    ) -> Result<SlotKey, StageError<'pool>> {
        if !validate_submission_dma(&submission, &dma) {
            return Err(StageError {
                kind: StageErrorKind::InvalidDma,
                dma,
            });
        }
        if self.slots.is_full() {
            return Err(StageError {
                kind: StageErrorKind::Full,
                dma,
            });
        }
        if self.staged_queue.is_full() {
            self.compact_staged_queue();
            if self.staged_queue.is_full() {
                return Err(StageError {
                    kind: StageErrorKind::Full,
                    dma,
                });
            }
        }

        let buf_idx = dma.buf_index().unwrap_or(u16::MAX);
        let (dma_tag, lease_opt, win_opt) = decompose_dma(dma);
        let hot = HotSlot::new_staged(&submission, dma_tag);
        let Ok(key) = self.slots.try_insert(hot) else {
            let recovered = lease_opt.map_or(DmaResource::None, |l| {
                reconstruct_dma(l, dma_tag, win_opt.unwrap_or((0, 0)))
            });
            return Err(StageError {
                kind: StageErrorKind::Full,
                dma: recovered,
            });
        };
        let idx = key.index() as usize;
        if let Some(lease) = lease_opt
            && let Some(d_slot) = self.dmas.get_mut(idx)
        {
            let _ = d_slot.write(lease);
        }
        if let Some(win) = win_opt
            && let Some(w_slot) = self.slice_windows.get_mut(idx)
        {
            *w_slot = win;
        }
        if !hot.is_nop()
            && let Some(s_slot) = self.submissions.get_mut(idx)
        {
            let _ = s_slot.write(submission);
        }

        let _ = self.staged_queue.try_push(key);
        self.staged_count = self.staged_count.wrapping_add(1);
        if self.track_debug_meta {
            self.write_meta(key, &submission, buf_idx, InFlightSlotState::Staged);
        }
        Ok(key)
    }

    #[cold]
    #[inline(never)]
    fn compact_staged_queue(&mut self) {
        let len = self.staged_queue.len();
        for _ in 0..len {
            let Some(k) = self.staged_queue.pop() else {
                break;
            };
            if self
                .slots
                .get(k)
                .is_some_and(|s| (s.state_flags & STATE_MASK) == STATE_STAGED)
            {
                let _ = self.staged_queue.try_push(k);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn compact_cancel_queue(&mut self) {
        let len = self.cancel_queue.len();
        for _ in 0..len {
            let Some(k) = self.cancel_queue.pop() else {
                break;
            };
            if self.slots.get(k).is_some_and(|s| {
                let st = s.state_flags & STATE_MASK;
                (st == STATE_SUBMITTED || st == STATE_ZOMBIE)
                    && (s.aux_flags & AUX_CANCEL_QUEUED) != 0
            }) {
                let _ = self.cancel_queue.try_push(k);
            }
        }
    }

    /// Single-pass all-or-nothing batch staging of `keys_out.len()` operations using 16-byte
    /// `HotSlot` + 16-byte `RawIoLease` writes and a single `RingBuf::enqueue_copied` commit.
    pub fn stage_batch_with<'b, F>(
        &mut self,
        keys_out: &'b mut [MaybeUninit<SlotKey>],
        mut init: F,
    ) -> Result<&'b mut [SlotKey], CapError>
    where
        F: FnMut(usize) -> (Submission, DmaResource<'pool>),
    {
        let n = keys_out.len();
        if n > self.staged_queue.remaining() {
            self.compact_staged_queue();
            if n > self.staged_queue.remaining() {
                return Err(CapError);
            }
        }

        let dmas = &mut *self.dmas;
        let wins = &mut *self.slice_windows;
        let subs = &mut *self.submissions;
        let debug_meta = &mut *self.debug_meta;
        let track_meta = self.track_debug_meta;
        let mut invalid_dma = false;

        let keys = self.slots.insert_batch_keyed_with(keys_out, |i, key| {
            let (sub, dma) = init(i);
            if !validate_submission_dma(&sub, &dma) {
                invalid_dma = true;
            }
            let idx = key.index() as usize;
            let buf_idx = dma.buf_index().unwrap_or(u16::MAX);
            let (dma_tag, lease_opt, win_opt) = decompose_dma(dma);
            let hot = HotSlot::new_staged(&sub, dma_tag);
            if let Some(lease) = lease_opt
                && let Some(d_slot) = dmas.get_mut(idx)
            {
                let _ = d_slot.write(lease);
            }
            if let Some(win) = win_opt
                && let Some(w_slot) = wins.get_mut(idx)
            {
                *w_slot = win;
            }
            if !hot.is_nop()
                && let Some(s_slot) = subs.get_mut(idx)
            {
                let _ = s_slot.write(sub);
            }
            if track_meta && let Some(m_slot) = debug_meta.get_mut(idx) {
                Self::fill_meta_entry(m_slot, key, &sub, buf_idx, InFlightSlotState::Staged);
            }
            hot
        })?;

        if invalid_dma {
            for &k in &*keys {
                if let Some(slot) = self.slots.remove(k) {
                    let _ = self.take_dma_raw(k.index() as usize, slot.dma_tag);
                }
            }
            return Err(CapError);
        }

        let _ = self.staged_queue.enqueue_copied(keys);
        #[allow(clippy::cast_possible_truncation)]
        {
            self.staged_count = self.staged_count.wrapping_add(n as u32);
        }
        Ok(keys)
    }

    /// Zero-enum-overhead batch staging directly from `&mut [Option<IoBuf<'pool>>]` (the slice layout
    /// produced by [`super::buf::IoPool::acquire_batch`]). Consumes each `Some(IoBuf)` in `bufs` as
    /// `ReadBuf` (`is_write == false`) or `WriteBuf` (`is_write == true`).
    #[inline]
    pub fn stage_buf_batch<'b, F>(
        &mut self,
        keys_out: &'b mut [MaybeUninit<SlotKey>],
        bufs: &mut [Option<IoBuf<'pool>>],
        is_write: bool,
        mut make_sub: F,
    ) -> Result<&'b mut [SlotKey], CapError>
    where
        F: FnMut(usize, Option<u16>) -> Submission,
    {
        let n = keys_out.len();
        if bufs.len() < n || n > self.staged_queue.remaining() {
            return Err(CapError);
        }

        let tag_if_some = if is_write {
            DMA_TAG_WRITE_BUF
        } else {
            DMA_TAG_READ_BUF
        };
        let dmas = &mut *self.dmas;
        let subs = &mut *self.submissions;
        let debug_meta = &mut *self.debug_meta;
        let track_meta = self.track_debug_meta;

        let keys = self.slots.insert_batch_keyed_with(keys_out, |i, key| {
            let idx = key.index() as usize;
            let taken = bufs.get_mut(i).and_then(Option::take);
            let (dma_tag, buf_idx_opt) = taken.map_or((DMA_TAG_NONE, None), |buf| {
                let b_idx = buf.buf_index();
                if let Some(d_slot) = dmas.get_mut(idx) {
                    let _ = d_slot.write(RawIoLease::from_io_buf(buf));
                }
                (tag_if_some, Some(b_idx))
            });
            let sub = make_sub(i, buf_idx_opt);
            let hot = HotSlot::new_staged(&sub, dma_tag);
            if !hot.is_nop()
                && let Some(s_slot) = subs.get_mut(idx)
            {
                let _ = s_slot.write(sub);
            }
            if track_meta && let Some(m_slot) = debug_meta.get_mut(idx) {
                Self::fill_meta_entry(
                    m_slot,
                    key,
                    &sub,
                    buf_idx_opt.unwrap_or(u16::MAX),
                    InFlightSlotState::Staged,
                );
            }
            hot
        })?;

        let _ = self.staged_queue.enqueue_copied(keys);
        #[allow(clippy::cast_possible_truncation)]
        {
            self.staged_count = self.staged_count.wrapping_add(n as u32);
        }
        Ok(keys)
    }

    /// Single-pass direct batch submission of `keys_out.len()` `IoBuf` operations straight into
    /// `Submitted` state (`0` `staged_queue` ring detour, `0` second `SlotMap` lookup), invoking
    /// `emit_sqe(batch_idx, StagedOpView)` as each slot is allocated.
    #[inline]
    pub fn submit_buf_batch<'b, F, E>(
        &mut self,
        keys_out: &'b mut [MaybeUninit<SlotKey>],
        bufs: &mut [Option<IoBuf<'pool>>],
        is_write: bool,
        mut make_sub: F,
        mut emit_sqe: E,
    ) -> Result<&'b mut [SlotKey], CapError>
    where
        F: FnMut(usize, Option<u16>) -> Submission,
        E: FnMut(usize, StagedOpView<'_, 'pool>),
    {
        let n = keys_out.len();
        if bufs.len() < n {
            return Err(CapError);
        }

        let tag_if_some = if is_write {
            DMA_TAG_WRITE_BUF
        } else {
            DMA_TAG_READ_BUF
        };
        let dmas = &mut *self.dmas;
        let subs = &mut *self.submissions;
        let debug_meta = &mut *self.debug_meta;
        let track_meta = self.track_debug_meta;

        let keys = self.slots.insert_batch_keyed_with(keys_out, |i, key| {
            let idx = key.index() as usize;
            let taken = bufs.get_mut(i).and_then(Option::take);
            let (dma_tag, buf_idx_opt, dma_ptr, dma_len) =
                taken.map_or((DMA_TAG_NONE, None, ptr::null_mut(), 0), |buf| {
                    let lease = RawIoLease::from_io_buf(buf);
                    let b_idx = lease.buf_index();
                    let span_len = if is_write {
                        lease.len()
                    } else {
                        lease.buf_capacity()
                    };
                    let ptr_raw = lease.slot_ptr();
                    if let Some(d_slot) = dmas.get_mut(idx) {
                        let _ = d_slot.write(lease);
                    }
                    (tag_if_some, Some(b_idx), ptr_raw, span_len)
                });
            let sub = make_sub(i, buf_idx_opt);
            let mut hot = HotSlot::new_staged(&sub, dma_tag);
            hot.state_flags = (hot.state_flags & !STATE_MASK) | STATE_SUBMITTED;
            if !hot.is_nop()
                && let Some(s_slot) = subs.get_mut(idx)
            {
                let _ = s_slot.write(sub);
            }
            if track_meta && let Some(m_slot) = debug_meta.get_mut(idx) {
                Self::fill_meta_entry(
                    m_slot,
                    key,
                    &sub,
                    buf_idx_opt.unwrap_or(u16::MAX),
                    InFlightSlotState::Submitted,
                );
            }
            emit_sqe(
                i,
                StagedOpView {
                    key,
                    submission: sub,
                    dma_ptr,
                    dma_len,
                    buf_index: buf_idx_opt,
                    _marker: core::marker::PhantomData,
                },
            );
            hot
        })?;

        #[allow(clippy::cast_possible_truncation)]
        {
            self.submitted_count = self.submitted_count.wrapping_add(n as u32);
        }
        Ok(keys)
    }

    /// Registers or updates the shard-local `TaskKey` and/or external `Waker` waiting on `key`.
    #[inline]
    pub fn register_waiter(
        &mut self,
        key: SlotKey,
        waiter_task: Option<SlotKey>,
        ext_waker: Option<Waker>,
    ) -> bool {
        let Some(slot) = self.slots.get_mut(key) else {
            return false;
        };
        slot.waiter_task = waiter_task;
        if let Some(new_w) = ext_waker {
            slot.aux_flags |= AUX_EXT_WAKER;
            if let Some(w_slot) = self.ext_wakers.get_mut(key.index() as usize) {
                match w_slot {
                    Some(old_w) if old_w.will_wake(&new_w) => {}
                    other => *other = Some(new_w),
                }
            }
        }
        true
    }

    /// Pops the next `Staged` operation and transitions it to `Submitted` (live DMA!).
    #[allow(unsafe_code)]
    pub fn pop_next_staged(&mut self) -> Option<StagedOpView<'_, 'pool>> {
        while let Some(key) = self.staged_queue.pop() {
            if let Some(slot) = self.slots.get_mut(key)
                && (slot.state_flags & STATE_MASK) == STATE_STAGED
            {
                slot.state_flags = (slot.state_flags & !STATE_MASK) | STATE_SUBMITTED;
                let is_nop = slot.is_nop();
                let dma_tag = slot.dma_tag;
                self.staged_count = self.staged_count.wrapping_sub(1);
                self.submitted_count = self.submitted_count.wrapping_add(1);

                let idx = key.index() as usize;
                let submission = if is_nop {
                    Submission::nop()
                } else if let Some(s_slot) = self.submissions.get(idx) {
                    // SAFETY: `!is_nop` guarantees `submissions[idx]` was initialized at `stage`.
                    unsafe { s_slot.assume_init_read() }
                } else {
                    Submission::nop()
                };

                let (buf_index, dma_ptr, raw_span_len) = if dma_tag != DMA_TAG_NONE
                    && let Some(d_slot) = self.dmas.get(idx)
                {
                    // SAFETY: `dma_tag != DMA_TAG_NONE` guarantees `dmas[idx]` was initialized.
                    let lease = unsafe { d_slot.assume_init_read() };
                    let win = if dma_tag == DMA_TAG_READ_SLICE || dma_tag == DMA_TAG_WRITE_SLICE {
                        self.slice_windows.get(idx).copied().unwrap_or((0, 0))
                    } else {
                        (0, 0)
                    };
                    lease_span_and_index(lease, dma_tag, win)
                } else {
                    (None, ptr::null_mut(), 0)
                };
                let dma_len = clamp_view_dma_len(&submission, raw_span_len);

                if self.track_debug_meta
                    && let Some(meta) = self.debug_meta.get_mut(idx)
                {
                    meta.state = InFlightSlotState::Submitted as u8;
                }

                return Some(StagedOpView {
                    key,
                    submission,
                    dma_ptr,
                    dma_len,
                    buf_index,
                    _marker: core::marker::PhantomData,
                });
            }
        }
        None
    }

    /// Batch-flushes up to `max_ops` `Staged` operations in-place directly from `staged_queue`
    /// (`0` intermediate stack copies), transitioning each to `Submitted` and invoking `emit(StagedOpView)`.
    #[inline]
    pub fn flush_staged_batch<F>(&mut self, max_ops: usize, mut emit: F) -> usize
    where
        F: FnMut(StagedOpView<'_, 'pool>),
    {
        self.try_flush_staged_batch(max_ops, |view| {
            emit(view);
            true
        })
    }

    /// Batch-flushes up to `max_ops` `Staged` operations while `emit` accepts each [`StagedOpView`].
    /// If `emit` returns `false`, the operation remains in `Staged` state at the head of `staged_queue`
    /// so zero operations are ever lost under kernel ring backpressure.
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_flush_staged_batch<F>(&mut self, max_ops: usize, mut emit: F) -> usize
    where
        F: FnMut(StagedOpView<'_, 'pool>) -> bool,
    {
        if max_ops == 0 || self.staged_queue.is_empty() {
            return 0;
        }

        let (s1, s2) = self.staged_queue.as_slices();
        let take1 = s1.len().min(max_ops);
        let take2 = s2.len().min(max_ops.wrapping_sub(take1));
        let mut consumed = 0usize;
        let mut flushed = 0u32;

        let slots = &mut self.slots;
        let dmas = &*self.dmas;
        let wins = &*self.slice_windows;
        let subs = &*self.submissions;
        let debug_meta = &mut *self.debug_meta;
        let track_meta = self.track_debug_meta;

        let mut flush_slice = |slice_part: &[SlotKey]| -> bool {
            for &key in slice_part {
                if let Some(slot) = slots.get_mut(key)
                    && (slot.state_flags & STATE_MASK) == STATE_STAGED
                {
                    let is_nop = slot.is_nop();
                    let dma_tag = slot.dma_tag;
                    let idx = key.index() as usize;

                    let submission = if is_nop {
                        Submission::nop()
                    } else if let Some(s_slot) = subs.get(idx) {
                        // SAFETY: `!is_nop` guarantees `submissions[idx]` was initialized at `stage`.
                        unsafe { s_slot.assume_init_read() }
                    } else {
                        Submission::nop()
                    };
                    let (buf_index, dma_ptr, raw_span_len) = if dma_tag != DMA_TAG_NONE
                        && let Some(d_slot) = dmas.get(idx)
                    {
                        // SAFETY: `dma_tag != DMA_TAG_NONE` guarantees `dmas[idx]` was initialized.
                        let lease = unsafe { d_slot.assume_init_read() };
                        let win = if dma_tag == DMA_TAG_READ_SLICE || dma_tag == DMA_TAG_WRITE_SLICE
                        {
                            wins.get(idx).copied().unwrap_or((0, 0))
                        } else {
                            (0, 0)
                        };
                        lease_span_and_index(lease, dma_tag, win)
                    } else {
                        (None, ptr::null_mut(), 0)
                    };
                    let dma_len = clamp_view_dma_len(&submission, raw_span_len);
                    let accepted = emit(StagedOpView {
                        key,
                        submission,
                        dma_ptr,
                        dma_len,
                        buf_index,
                        _marker: core::marker::PhantomData,
                    });
                    if !accepted {
                        return true;
                    }

                    slot.state_flags = (slot.state_flags & !STATE_MASK) | STATE_SUBMITTED;
                    flushed = flushed.wrapping_add(1);
                    if track_meta && let Some(meta) = debug_meta.get_mut(idx) {
                        meta.state = InFlightSlotState::Submitted as u8;
                    }
                }
                consumed = consumed.wrapping_add(1);
            }
            false
        };

        let halted = s1.get(..take1).is_some_and(&mut flush_slice);
        if !halted
            && take2 > 0
            && let Some(part2) = s2.get(..take2)
        {
            let _ = flush_slice(part2);
        }

        let _ = self.staged_queue.consume_front(consumed);
        self.staged_count = self.staged_count.wrapping_sub(flushed);
        self.submitted_count = self.submitted_count.wrapping_add(flushed);
        flushed as usize
    }

    /// Peeks the next live target `SlotKey` requiring cancellation, pruning already-retired keys.
    pub const fn peek_next_cancel_request(&mut self) -> Option<SlotKey> {
        while let Some(&key) = self.cancel_queue.as_slices().0.first() {
            if let Some(slot) = self.slots.get(key) {
                let st = slot.state_flags & STATE_MASK;
                if st == STATE_ZOMBIE || st == STATE_SUBMITTED {
                    return Some(key);
                }
            }
            let _ = self.cancel_queue.pop();
        }
        None
    }

    /// Pops the head of `cancel_queue` after [`Self::peek_next_cancel_request`] was dispatched.
    pub const fn consume_cancel_request(&mut self) -> Option<SlotKey> {
        self.cancel_queue.pop()
    }

    /// Pops the next target `SlotKey` requiring a kernel `IORING_OP_ASYNC_CANCEL` SQE.
    pub fn pop_next_cancel_request(&mut self) -> Option<SlotKey> {
        let key = self.peek_next_cancel_request()?;
        let _ = self.cancel_queue.pop();
        Some(key)
    }

    /// Peeks any newly-opened descriptor (`OpenAt2` / `Accept`) whose owning `IoFuture` was cancelled
    /// before harvest without removing it until the backend has SQ space to close it.
    #[must_use]
    pub const fn peek_orphaned_open(&self) -> Option<OrphanedOpen> {
        self.orphaned_opens.as_slices().0.first().copied()
    }

    /// Pops any newly-opened descriptor (`OpenAt2` / `Accept`) whose owning `IoFuture` was cancelled
    /// before harvest so the backend reactor (`LinuxUring` / `SimEngine`) can close it without leaking.
    pub const fn pop_orphaned_open(&mut self) -> Option<OrphanedOpen> {
        self.orphaned_opens.pop()
    }

    /// Returns `true` if `key` is currently live in kernel/simulator DMA (`Submitted` or `Zombie`).
    #[must_use]
    #[inline]
    pub const fn is_submitted_or_zombie(&self, key: SlotKey) -> bool {
        matches!(
            self.slot_state(key),
            InFlightSlotState::Submitted | InFlightSlotState::Zombie
        )
    }

    /// Inspects and populates a live `Submitted` or `Zombie` slot's DMA buffer via [`DriverDmaView`].
    #[allow(unsafe_code)]
    pub fn with_driver_dma<R, F>(&mut self, key: SlotKey, f: F) -> Option<R>
    where
        F: FnOnce(&Submission, DriverDmaView<'_, 'pool>) -> R,
    {
        let slot = self.slots.get_mut(key)?;
        let st = slot.state_flags & STATE_MASK;
        if st != STATE_SUBMITTED && st != STATE_ZOMBIE {
            return None;
        }
        let idx = key.index() as usize;
        let sub = if slot.is_nop() {
            Submission::nop()
        } else if let Some(s_slot) = self.submissions.get(idx) {
            // SAFETY: `!is_nop` guarantees `submissions[idx]` was initialized at `stage`.
            unsafe { s_slot.assume_init_read() }
        } else {
            Submission::nop()
        };

        let old_tag = slot.dma_tag;
        let mut temp_res = if old_tag != DMA_TAG_NONE
            && let Some(d_slot) = self.dmas.get_mut(idx)
        {
            slot.dma_tag = DMA_TAG_NONE;
            // SAFETY: `old_tag != DMA_TAG_NONE` guarantees `dmas[idx]` is initialized; `slot.dma_tag`
            // was just reset to `DMA_TAG_NONE` before running `f`.
            let lease = unsafe { d_slot.assume_init_read() };
            let win = if old_tag == DMA_TAG_READ_SLICE || old_tag == DMA_TAG_WRITE_SLICE {
                self.slice_windows.get(idx).copied().unwrap_or((0, 0))
            } else {
                (0, 0)
            };
            reconstruct_dma(lease, old_tag, win)
        } else {
            DmaResource::None
        };

        let out = f(&sub, DriverDmaView(&mut temp_res));
        let (new_tag, new_lease, new_win) = decompose_dma(temp_res);
        if let Some(slot_after) = self.slots.get_mut(key) {
            slot_after.dma_tag = new_tag;
            if let Some(lease) = new_lease
                && let Some(d_slot) = self.dmas.get_mut(idx)
            {
                let _ = d_slot.write(lease);
            }
            if let Some(win) = new_win
                && let Some(w_slot) = self.slice_windows.get_mut(idx)
            {
                *w_slot = win;
            }
        }
        Some(out)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn push_multishot_item(&mut self, idx: usize, res: Result<u32, Errno>, flags: CompletionFlags) {
        let node_idx = if self.ms_free_head != MS_NONE_U32 {
            let n_idx = self.ms_free_head;
            if let Some(node) = self.ms_nodes.get(n_idx as usize) {
                self.ms_free_head = node.next;
            } else {
                self.ms_free_head = MS_NONE_U32;
            }
            n_idx
        } else if (self.ms_bump as usize) < self.ms_nodes.len() {
            let n_idx = self.ms_bump;
            self.ms_bump = n_idx.wrapping_add(1);
            n_idx
        } else {
            return;
        };

        if let Some(node) = self.ms_nodes.get_mut(node_idx as usize) {
            *node = MsNode {
                raw_res: encode_res(res),
                raw_flags: flags.bits(),
                next: MS_NONE_U32,
            };
        }
        let old_tail = self.ms_tails.get(idx).copied().unwrap_or(MS_NONE_U32);
        if old_tail != MS_NONE_U32 {
            if let Some(tail_node) = self.ms_nodes.get_mut(old_tail as usize) {
                tail_node.next = node_idx;
            }
        } else if let Some(h_slot) = self.ms_heads.get_mut(idx) {
            *h_slot = node_idx;
        }
        if let Some(t_slot) = self.ms_tails.get_mut(idx) {
            *t_slot = node_idx;
        }
        self.ms_in_use = self.ms_in_use.wrapping_add(1);
    }

    /// Pops the next queued intermediate `IORING_CQE_F_MORE` completion for a multishot slot `key`.
    pub fn pop_multishot_cqe(
        &mut self,
        key: SlotKey,
    ) -> Option<(Result<u32, Errno>, CompletionFlags)> {
        if !self.slots.contains_key(key) {
            return None;
        }
        let idx = key.index() as usize;
        let head = self.ms_heads.get(idx).copied().unwrap_or(MS_NONE_U32);
        if head == MS_NONE_U32 {
            return None;
        }
        let node = *self.ms_nodes.get(head as usize)?;
        if let Some(h_slot) = self.ms_heads.get_mut(idx) {
            *h_slot = node.next;
        }
        if node.next == MS_NONE_U32
            && let Some(t_slot) = self.ms_tails.get_mut(idx)
        {
            *t_slot = MS_NONE_U32;
        }
        if let Some(recycled) = self.ms_nodes.get_mut(head as usize) {
            recycled.next = self.ms_free_head;
        }
        self.ms_free_head = head;
        self.ms_in_use = self.ms_in_use.saturating_sub(1);
        Some((
            decode_res(node.raw_res),
            CompletionFlags::from_raw(node.raw_flags),
        ))
    }

    #[inline]
    #[allow(clippy::cast_sign_loss)]
    fn record_orphan_if_opened(&mut self, aux: u8, raw_res: i32) {
        if (aux & AUX_OPENS_HANDLE) != 0 && raw_res >= 0 {
            let opcode = if (aux & AUX_IS_ACCEPT) != 0 {
                OpCode::Accept
            } else {
                OpCode::OpenAt2
            };
            let _ = self.orphaned_opens.try_push(OrphanedOpen {
                opcode,
                allocate_direct_slot: (aux & AUX_DIRECT_SLOT) != 0,
                raw_val: raw_res as u32,
            });
        }
    }

    fn drain_multishot_list(&mut self, idx: usize, aux: u8) {
        let mut cur = self.ms_heads.get(idx).copied().unwrap_or(MS_NONE_U32);
        if cur == MS_NONE_U32 {
            return;
        }
        if let Some(h_slot) = self.ms_heads.get_mut(idx) {
            *h_slot = MS_NONE_U32;
        }
        if let Some(t_slot) = self.ms_tails.get_mut(idx) {
            *t_slot = MS_NONE_U32;
        }
        while cur != MS_NONE_U32 {
            let (raw_res, next) = self
                .ms_nodes
                .get(cur as usize)
                .map_or((-1, MS_NONE_U32), |n| (n.raw_res, n.next));
            self.record_orphan_if_opened(aux, raw_res);
            if let Some(recycled) = self.ms_nodes.get_mut(cur as usize) {
                recycled.next = self.ms_free_head;
            }
            self.ms_free_head = cur;
            self.ms_in_use = self.ms_in_use.saturating_sub(1);
            cur = next;
        }
    }

    /// Number of free multishot item nodes currently available in `self`.
    #[must_use]
    #[inline]
    pub const fn available_multishot_nodes(&self) -> usize {
        self.ms_nodes.len().saturating_sub(self.ms_in_use as usize)
    }

    /// Number of operations currently live in kernel/simulator DMA (`Submitted + Zombie`).
    #[must_use]
    #[inline]
    pub const fn inflight_or_zombie_count(&self) -> u32 {
        self.submitted_count.saturating_add(self.zombie_count)
    }

    /// Processes a single [`Completion`] from the kernel or simulator, returning any external
    /// `Waker` so reactor callers can invoke `Waker::wake()` outside `&mut InFlightTable` borrows.
    #[inline]
    pub fn complete_cqe_deferred_waker(
        &mut self,
        cqe: Completion,
    ) -> (CompletionDisposition, Option<Waker>) {
        let Some(key) = cqe.slot_key() else {
            return (CompletionDisposition::IgnoredInternalOrStale, None);
        };
        let Some(slot) = self.slots.get_mut(key) else {
            return (CompletionDisposition::IgnoredInternalOrStale, None);
        };

        let sf = slot.state_flags;
        if sf == STATE_SUBMITTED {
            slot.raw_res = encode_res(cqe.result);
            slot.state_flags = STATE_COMPLETED;
            let waiter_task = slot.waiter_task.take();
            let had_ext = slot.has_ext_waker();
            slot.aux_flags &= !AUX_EXT_WAKER;

            self.submitted_count = self.submitted_count.wrapping_sub(1);
            self.completed_count = self.completed_count.wrapping_add(1);

            let idx = key.index() as usize;
            if self.track_debug_meta
                && let Some(meta) = self.debug_meta.get_mut(idx)
            {
                meta.state = InFlightSlotState::Completed as u8;
            }
            let ext_w = if had_ext {
                self.ext_wakers.get_mut(idx).and_then(Option::take)
            } else {
                None
            };
            return (
                CompletionDisposition::CompletedWake { key, waiter_task },
                ext_w,
            );
        }

        self.complete_cqe_slow(key, cqe)
    }

    /// Processes a single [`Completion`] from the kernel or simulator (`16`-byte hot-slot update!).
    #[inline]
    pub fn complete_cqe(&mut self, cqe: Completion) -> CompletionDisposition {
        let (disp, ext_w) = self.complete_cqe_deferred_waker(cqe);
        if let Some(w) = ext_w {
            w.wake();
        }
        disp
    }

    /// Processes a batch of [`Completion`]s, hoisting `SlotMap` pointers and counter updates into
    /// registers across the entire batch.
    #[inline]
    pub fn complete_batch<F>(&mut self, cqes: &[Completion], mut on_disp: F)
    where
        F: FnMut(CompletionDisposition),
    {
        if self.track_debug_meta {
            for &cqe in cqes {
                on_disp(self.complete_cqe(cqe));
            }
            return;
        }

        let mut fast_done = 0u32;
        for (i, &cqe) in cqes.iter().enumerate() {
            let Some(key) = cqe.slot_key() else {
                on_disp(CompletionDisposition::IgnoredInternalOrStale);
                continue;
            };
            if let Some(slot) = self.slots.get_mut(key) {
                if slot.state_flags == STATE_SUBMITTED && !slot.has_ext_waker() {
                    slot.raw_res = encode_res(cqe.result);
                    slot.state_flags = STATE_COMPLETED;
                    let waiter_task = slot.waiter_task.take();
                    fast_done = fast_done.wrapping_add(1);
                    on_disp(CompletionDisposition::CompletedWake { key, waiter_task });
                    continue;
                }
            } else {
                on_disp(CompletionDisposition::IgnoredInternalOrStale);
                continue;
            }
            if fast_done > 0 {
                self.submitted_count = self.submitted_count.wrapping_sub(fast_done);
                self.completed_count = self.completed_count.wrapping_add(fast_done);
            }
            if let Some(rest) = cqes.get(i..) {
                self.complete_batch_fallback(rest, on_disp);
            }
            return;
        }
        if fast_done > 0 {
            self.submitted_count = self.submitted_count.wrapping_sub(fast_done);
            self.completed_count = self.completed_count.wrapping_add(fast_done);
        }
    }

    #[cold]
    #[inline(never)]
    fn complete_batch_fallback<F>(&mut self, rest: &[Completion], mut on_disp: F)
    where
        F: FnMut(CompletionDisposition),
    {
        for &cqe in rest {
            on_disp(self.complete_cqe(cqe));
        }
    }

    /// Single-pass CQE batch reaper for single-shot `IoBuf` operations: retires live `Submitted`
    /// `SlotMap` slots and reclaims their [`IoBuf`]s directly from CQEs (`1` `SlotMap` lookup per CQE),
    /// while falling back cleanly to [`Self::complete_cqe`] for `Zombie`, `SEND_ZC`, or `MULTISHOT` slots.
    #[inline]
    #[allow(unsafe_code)]
    pub fn reap_cqe_buf_batch<F>(&mut self, cqes: &[Completion], mut on_reaped: F) -> usize
    where
        F: FnMut(usize, SlotKey, Result<u32, Errno>, Option<IoBuf<'pool>>, Option<SlotKey>),
    {
        if self.track_debug_meta {
            return self.reap_cqe_fallback_slice(0, cqes, on_reaped);
        }

        let mut reaped = 0u32;
        for (i, &cqe) in cqes.iter().enumerate() {
            let Some(key) = cqe.slot_key() else {
                continue;
            };
            if let Some(slot) = self.slots.take_if(key, |s| {
                s.state_flags == STATE_SUBMITTED
                    && !s.has_ext_waker()
                    && s.dma_tag != DMA_TAG_FOREIGN_WRITE
            }) {
                reaped = reaped.wrapping_add(1);
                let idx = key.index() as usize;
                let buf_opt = if slot.dma_tag != DMA_TAG_NONE
                    && let Some(d_slot) = self.dmas.get_mut(idx)
                {
                    // SAFETY: `slot` was just removed from `SlotMap` with `dma_tag != DMA_TAG_NONE`.
                    let lease = unsafe { d_slot.assume_init_read() };
                    #[cfg(miri)]
                    // SAFETY: `d_slot` was just moved out and has no active references.
                    unsafe {
                        rcore_sys::sys::miri_mark_uninit(
                            d_slot.as_mut_ptr().cast::<u8>(),
                            size_of::<RawIoLease<'pool>>(),
                        );
                    }
                    Some(lease.into_io_buf())
                } else {
                    None
                };
                on_reaped(i, key, cqe.result, buf_opt, slot.waiter_task);
                continue;
            }
            self.submitted_count = self.submitted_count.wrapping_sub(reaped);
            let extra = cqes
                .get(i..)
                .map_or(0, |rest| self.reap_cqe_fallback_slice(i, rest, on_reaped));
            return (reaped as usize).wrapping_add(extra);
        }
        self.submitted_count = self.submitted_count.wrapping_sub(reaped);
        reaped as usize
    }

    #[cold]
    #[inline(never)]
    #[allow(unsafe_code)]
    fn reap_cqe_fallback_slice<F>(
        &mut self,
        base_idx: usize,
        rest: &[Completion],
        mut on_reaped: F,
    ) -> usize
    where
        F: FnMut(usize, SlotKey, Result<u32, Errno>, Option<IoBuf<'pool>>, Option<SlotKey>),
    {
        let mut count = 0usize;
        for (off, &cqe) in rest.iter().enumerate() {
            let disp = self.complete_cqe(cqe);
            if let CompletionDisposition::CompletedWake { key, waiter_task } = disp
                && let Some((res, dma)) = self.take_completed(key)
            {
                let buf_opt = match dma {
                    DmaResource::ForeignWrite(fb) => {
                        drop(fb);
                        None
                    }
                    other => other.into_io_buf(),
                };
                on_reaped(base_idx.wrapping_add(off), key, res, buf_opt, waiter_task);
                count = count.wrapping_add(1);
            }
        }
        count
    }

    #[cold]
    #[inline(never)]
    fn complete_cqe_slow(
        &mut self,
        key: SlotKey,
        cqe: Completion,
    ) -> (CompletionDisposition, Option<Waker>) {
        let Some(slot) = self.slots.get_mut(key) else {
            return (CompletionDisposition::IgnoredInternalOrStale, None);
        };
        let idx = key.index() as usize;
        let sf = slot.state_flags;
        match sf & STATE_MASK {
            STATE_SUBMITTED => {
                if (sf & FLAG_ZC_TX) != 0 {
                    if cqe.flags.is_notif() {
                        slot.state_flags |= FLAG_GOT_NOTIF;
                        if (slot.state_flags & FLAG_GOT_PRIMARY) == 0 {
                            return (CompletionDisposition::PendingMoreCqes, None);
                        }
                    } else {
                        slot.raw_res = encode_res(cqe.result);
                        let mut next_sf = sf | FLAG_GOT_PRIMARY;
                        if cqe.flags.has_more() {
                            next_sf |= FLAG_EXPECT_NOTIF;
                        }
                        slot.state_flags = next_sf;
                        if (next_sf & FLAG_EXPECT_NOTIF) != 0 && (next_sf & FLAG_GOT_NOTIF) == 0 {
                            return (CompletionDisposition::PendingMoreCqes, None);
                        }
                    }

                    slot.state_flags = (slot.state_flags & !STATE_MASK) | STATE_COMPLETED;
                    let waiter_task = slot.waiter_task.take();
                    let had_ext = slot.has_ext_waker();
                    slot.aux_flags &= !AUX_EXT_WAKER;
                    self.submitted_count = self.submitted_count.wrapping_sub(1);
                    self.completed_count = self.completed_count.wrapping_add(1);
                    if self.track_debug_meta
                        && let Some(meta) = self.debug_meta.get_mut(idx)
                    {
                        meta.state = InFlightSlotState::Completed as u8;
                    }
                    let ext_w = if had_ext {
                        self.ext_wakers.get_mut(idx).and_then(Option::take)
                    } else {
                        None
                    };
                    return (
                        CompletionDisposition::CompletedWake { key, waiter_task },
                        ext_w,
                    );
                }

                if cqe.flags.has_more() {
                    let waiter_task = slot.waiter_task;
                    let ext_w = if slot.has_ext_waker() {
                        self.ext_wakers.get(idx).and_then(Option::clone)
                    } else {
                        None
                    };
                    self.push_multishot_item(idx, cqe.result, cqe.flags);
                    return (
                        CompletionDisposition::MultishotItem {
                            key,
                            result: cqe.result,
                            flags: cqe.flags,
                            waiter_task,
                        },
                        ext_w,
                    );
                }

                slot.raw_res = encode_res(cqe.result);
                slot.state_flags = (sf & !STATE_MASK) | STATE_COMPLETED;
                let waiter_task = slot.waiter_task.take();
                let had_ext = slot.has_ext_waker();
                slot.aux_flags &= !AUX_EXT_WAKER;
                self.submitted_count = self.submitted_count.wrapping_sub(1);
                self.completed_count = self.completed_count.wrapping_add(1);
                if self.track_debug_meta
                    && let Some(meta) = self.debug_meta.get_mut(idx)
                {
                    meta.state = InFlightSlotState::Completed as u8;
                }
                let ext_w = if had_ext {
                    self.ext_wakers.get_mut(idx).and_then(Option::take)
                } else {
                    None
                };
                (
                    CompletionDisposition::CompletedWake { key, waiter_task },
                    ext_w,
                )
            }
            STATE_ZOMBIE => (self.complete_zombie_cqe(key, idx, cqe), None),
            _ => (CompletionDisposition::IgnoredInternalOrStale, None),
        }
    }

    fn complete_zombie_cqe(
        &mut self,
        key: SlotKey,
        idx: usize,
        cqe: Completion,
    ) -> CompletionDisposition {
        let Some(slot) = self.slots.get_mut(key) else {
            return CompletionDisposition::IgnoredInternalOrStale;
        };
        let sf = slot.state_flags;
        let aux = slot.aux_flags;
        let terminal = if (sf & FLAG_ZC_TX) != 0 {
            let mut next_sf = sf;
            if cqe.flags.is_notif() {
                next_sf |= FLAG_GOT_NOTIF;
            } else {
                next_sf |= FLAG_GOT_PRIMARY;
                if cqe.flags.has_more() {
                    next_sf |= FLAG_EXPECT_NOTIF;
                }
            }
            slot.state_flags = next_sf;
            (next_sf & FLAG_GOT_PRIMARY) != 0
                && ((next_sf & FLAG_EXPECT_NOTIF) == 0 || (next_sf & FLAG_GOT_NOTIF) != 0)
        } else if (sf & FLAG_MULTISHOT) != 0 {
            !cqe.flags.has_more()
        } else {
            true
        };

        if let Ok(val) = cqe.result
            && !cqe.flags.is_notif()
            && (aux & AUX_OPENS_HANDLE) != 0
        {
            let opcode = if (aux & AUX_IS_ACCEPT) != 0 {
                OpCode::Accept
            } else {
                OpCode::OpenAt2
            };
            let _ = self.orphaned_opens.try_push(OrphanedOpen {
                opcode,
                allocate_direct_slot: (aux & AUX_DIRECT_SLOT) != 0,
                raw_val: val,
            });
        }

        if !terminal {
            return CompletionDisposition::ZombieAwaitingFinalCqe { key };
        }

        let Some(slot2) = self.slots.get_mut(key) else {
            return CompletionDisposition::IgnoredInternalOrStale;
        };
        let dma_tag = slot2.dma_tag;
        slot2.dma_tag = DMA_TAG_NONE;
        self.zombie_count = self.zombie_count.wrapping_sub(1);
        if self.track_debug_meta {
            self.clear_meta(idx);
        }
        let _ = self.slots.remove(key);
        self.drain_multishot_list(idx, aux);
        let _ = self.take_dma_raw(idx, dma_tag);
        CompletionDisposition::ZombieReclaimed { key }
    }

    #[inline]
    #[allow(unsafe_code)]
    fn take_dma_raw(&mut self, idx: usize, dma_tag: u8) -> DmaResource<'pool> {
        if dma_tag == DMA_TAG_NONE {
            return DmaResource::None;
        }
        let Some(d_slot) = self.dmas.get_mut(idx) else {
            return DmaResource::None;
        };
        // SAFETY: Caller verified `dma_tag != DMA_TAG_NONE` and cleared/retired the owning `HotSlot`.
        let lease = unsafe { d_slot.assume_init_read() };
        #[cfg(miri)]
        // SAFETY: `d_slot` was just moved out and has no active references.
        unsafe {
            rcore_sys::sys::miri_mark_uninit(
                d_slot.as_mut_ptr().cast::<u8>(),
                size_of::<RawIoLease<'pool>>(),
            );
        }
        let win = if dma_tag == DMA_TAG_READ_SLICE || dma_tag == DMA_TAG_WRITE_SLICE {
            self.slice_windows.get(idx).copied().unwrap_or((0, 0))
        } else {
            (0, 0)
        };
        reconstruct_dma(lease, dma_tag, win)
    }

    /// Harvests a `Completed` operation, removing its 16-byte `HotSlot` (`0` `memcpy`!) and moving
    /// its [`DmaResource`] back to the caller.
    #[inline]
    pub fn take_completed(
        &mut self,
        key: SlotKey,
    ) -> Option<(Result<u32, Errno>, DmaResource<'pool>)> {
        let slot = self.slots.get_mut(key)?;
        if (slot.state_flags & STATE_MASK) != STATE_COMPLETED {
            return None;
        }
        let raw_res = slot.raw_res;
        let dma_tag = slot.dma_tag;
        slot.dma_tag = DMA_TAG_NONE;
        let idx = key.index() as usize;

        self.completed_count = self.completed_count.wrapping_sub(1);
        if self.track_debug_meta {
            self.clear_meta(idx);
        }
        let _ = self.slots.remove(key);
        self.drain_multishot_list(idx, 0);
        let dma = self.take_dma_raw(idx, dma_tag);
        Some((decode_res(raw_res), dma))
    }

    /// Single-pass batch harvest of completed `keys`, retiring `SlotMap` entries and reconstructing
    /// [`DmaResource`] handles in one loop without double generation lookups.
    #[inline]
    #[allow(unsafe_code)]
    pub fn take_completed_batch<F>(&mut self, keys: &[SlotKey], mut on_item: F) -> usize
    where
        F: FnMut(usize, Result<u32, Errno>, DmaResource<'pool>),
    {
        let dmas = &mut *self.dmas;
        let wins = &*self.slice_windows;
        let debug_meta = &mut *self.debug_meta;
        let track_meta = self.track_debug_meta;

        let removed = self.slots.remove_batch_if(
            keys,
            |slot| (slot.state_flags & STATE_MASK) == STATE_COMPLETED,
            |i, key, slot| {
                let idx = key.index() as usize;
                let res = decode_res(slot.raw_res);
                let dma_tag = slot.dma_tag;
                let dma = if dma_tag != DMA_TAG_NONE
                    && let Some(d_slot) = dmas.get_mut(idx)
                {
                    // SAFETY: `slot` was just removed from `SlotMap` with `dma_tag != DMA_TAG_NONE`.
                    let lease = unsafe { d_slot.assume_init_read() };
                    #[cfg(miri)]
                    // SAFETY: `d_slot` was just moved out and has no active references.
                    unsafe {
                        rcore_sys::sys::miri_mark_uninit(
                            d_slot.as_mut_ptr().cast::<u8>(),
                            size_of::<RawIoLease<'pool>>(),
                        );
                    }
                    let win = if dma_tag == DMA_TAG_READ_SLICE || dma_tag == DMA_TAG_WRITE_SLICE {
                        wins.get(idx).copied().unwrap_or((0, 0))
                    } else {
                        (0, 0)
                    };
                    reconstruct_dma(lease, dma_tag, win)
                } else {
                    DmaResource::None
                };
                if track_meta && let Some(entry) = debug_meta.get_mut(idx) {
                    entry.state = InFlightSlotState::Free as u8;
                    entry.key_raw = 0;
                }
                on_item(i, res, dma);
            },
        );
        #[allow(clippy::cast_possible_truncation)]
        {
            self.completed_count = self.completed_count.wrapping_sub(removed as u32);
        }
        removed
    }

    /// Zero-enum-overhead single-pass batch harvest of completed `IoBuf` operations directly back
    /// into `bufs_out` (`&mut [Option<IoBuf<'pool>>]`, ready for immediate inspection or
    /// [`super::buf::IoPool::release_batch`]) and `results_out`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn take_completed_bufs(
        &mut self,
        keys: &[SlotKey],
        bufs_out: &mut [Option<IoBuf<'pool>>],
        results_out: &mut [Result<u32, Errno>],
    ) -> usize {
        let dmas = &mut *self.dmas;
        let debug_meta = &mut *self.debug_meta;
        let track_meta = self.track_debug_meta;

        let removed = self.slots.remove_batch_if(
            keys,
            |slot| (slot.state_flags & STATE_MASK) == STATE_COMPLETED,
            |i, key, slot| {
                let idx = key.index() as usize;
                let res = decode_res(slot.raw_res);
                if let Some(r_dst) = results_out.get_mut(i) {
                    *r_dst = res;
                }
                let dma_tag = slot.dma_tag;
                if dma_tag != DMA_TAG_NONE
                    && let Some(d_slot) = dmas.get_mut(idx)
                {
                    // SAFETY: `slot` was just removed from `SlotMap` with `dma_tag != DMA_TAG_NONE`.
                    let lease = unsafe { d_slot.assume_init_read() };
                    #[cfg(miri)]
                    // SAFETY: `d_slot` was just moved out and has no active references.
                    unsafe {
                        rcore_sys::sys::miri_mark_uninit(
                            d_slot.as_mut_ptr().cast::<u8>(),
                            size_of::<RawIoLease<'pool>>(),
                        );
                    }
                    if dma_tag == DMA_TAG_FOREIGN_WRITE {
                        drop(lease.into_foreign_buf());
                    } else if let Some(b_dst) = bufs_out.get_mut(i) {
                        *b_dst = Some(lease.into_io_buf());
                    } else {
                        drop(lease.into_io_buf());
                    }
                }
                if track_meta && let Some(entry) = debug_meta.get_mut(idx) {
                    entry.state = InFlightSlotState::Free as u8;
                    entry.key_raw = 0;
                }
            },
        );
        #[allow(clippy::cast_possible_truncation)]
        {
            self.completed_count = self.completed_count.wrapping_sub(removed as u32);
        }
        removed
    }

    /// Cancels a `Staged` or `Completed` operation AND returns its `DmaResource` directly to the caller
    /// if the kernel does not currently own DMA (i.e. not `Submitted` / `Zombie`).
    pub fn cancel_and_try_reclaim(
        &mut self,
        key: SlotKey,
    ) -> Result<(Option<Result<u32, Errno>>, DmaResource<'pool>), CancelAction> {
        let Some(slot_mut) = self.slots.get_mut(key) else {
            return Err(CancelAction::NotFound);
        };
        let st = slot_mut.state_flags & STATE_MASK;
        let raw_res = slot_mut.raw_res;
        let had_ext = slot_mut.has_ext_waker();
        let idx = key.index() as usize;

        if st == STATE_STAGED || st == STATE_COMPLETED {
            let dma_tag = slot_mut.dma_tag;
            slot_mut.dma_tag = DMA_TAG_NONE;
            slot_mut.aux_flags &= !AUX_EXT_WAKER;
            if st == STATE_STAGED {
                self.staged_count = self.staged_count.wrapping_sub(1);
            } else {
                self.completed_count = self.completed_count.wrapping_sub(1);
            }
            if self.track_debug_meta {
                self.clear_meta(idx);
            }
            if had_ext && let Some(w_slot) = self.ext_wakers.get_mut(idx) {
                *w_slot = None;
            }
            let _ = self.slots.remove(key);
            self.drain_multishot_list(idx, 0);
            let dma = self.take_dma_raw(idx, dma_tag);
            let opt_res = if st == STATE_COMPLETED {
                Some(decode_res(raw_res))
            } else {
                None
            };
            return Ok((opt_res, dma));
        }
        Err(self.cancel_or_drop(key))
    }

    #[inline]
    fn enqueue_cancel_once(&mut self, key: SlotKey) -> bool {
        if let Some(s) = self.slots.get_mut(key)
            && (s.aux_flags & AUX_CANCEL_QUEUED) == 0
        {
            s.aux_flags |= AUX_CANCEL_QUEUED;
        } else {
            return false;
        }
        if self.cancel_queue.is_full() {
            self.compact_cancel_queue();
        }
        self.cancel_queue.try_push(key).is_ok()
    }

    /// Requests asynchronous cancellation of a `Submitted` operation while preserving its
    /// `waiter_task` and `Submitted` state so a deadline-expired `IoFuture` can safely await the
    /// kernel's cancellation CQE (`-ECANCELED`) and return the owned DMA buffer without UAF.
    #[inline]
    pub fn request_cancel_keep_waiter(&mut self, key: SlotKey) -> bool {
        if self.slot_state(key) == InFlightSlotState::Submitted {
            self.enqueue_cancel_once(key)
        } else {
            false
        }
    }

    /// Invoked by `IoFuture::drop` or timeout cancellation.
    pub fn cancel_or_drop(&mut self, key: SlotKey) -> CancelAction {
        let Some(slot) = self.slots.get_mut(key) else {
            return CancelAction::NotFound;
        };

        let idx = key.index() as usize;
        let sf = slot.state_flags;
        let aux = slot.aux_flags;
        let raw_res = slot.raw_res;
        let had_ext = slot.has_ext_waker();
        match sf & STATE_MASK {
            STATE_STAGED => {
                let dma_tag = slot.dma_tag;
                slot.dma_tag = DMA_TAG_NONE;
                slot.aux_flags &= !AUX_EXT_WAKER;
                self.staged_count = self.staged_count.wrapping_sub(1);
                if self.track_debug_meta {
                    self.clear_meta(idx);
                }
                if had_ext && let Some(w_slot) = self.ext_wakers.get_mut(idx) {
                    *w_slot = None;
                }
                let _ = self.slots.remove(key);
                self.drain_multishot_list(idx, aux);
                let _ = self.take_dma_raw(idx, dma_tag);
                CancelAction::ReclaimedStaged
            }
            STATE_COMPLETED => {
                let dma_tag = slot.dma_tag;
                slot.dma_tag = DMA_TAG_NONE;
                slot.aux_flags &= !AUX_EXT_WAKER;
                self.completed_count = self.completed_count.wrapping_sub(1);
                if self.track_debug_meta {
                    self.clear_meta(idx);
                }
                if had_ext && let Some(w_slot) = self.ext_wakers.get_mut(idx) {
                    *w_slot = None;
                }
                let _ = self.slots.remove(key);
                self.record_orphan_if_opened(aux, raw_res);
                self.drain_multishot_list(idx, aux);
                let _ = self.take_dma_raw(idx, dma_tag);
                CancelAction::ReclaimedCompleted
            }
            STATE_SUBMITTED => {
                slot.waiter_task = None;
                slot.aux_flags &= !AUX_EXT_WAKER;
                slot.state_flags = (sf & !STATE_MASK) | STATE_ZOMBIE;
                if had_ext && let Some(w_slot) = self.ext_wakers.get_mut(idx) {
                    *w_slot = None;
                }
                self.submitted_count = self.submitted_count.wrapping_sub(1);
                self.zombie_count = self.zombie_count.wrapping_add(1);
                if self.track_debug_meta
                    && let Some(meta) = self.debug_meta.get_mut(idx)
                {
                    meta.state = InFlightSlotState::Zombie as u8;
                }
                self.drain_multishot_list(idx, aux);
                let queued = self.enqueue_cancel_once(key);
                CancelAction::TransitionedToZombie {
                    cancel_sqe_queued: queued,
                }
            }
            STATE_ZOMBIE => CancelAction::TransitionedToZombie {
                cancel_sqe_queued: false,
            },
            _ => CancelAction::NotFound,
        }
    }

    #[inline]
    fn write_meta(
        &mut self,
        key: SlotKey,
        sub: &Submission,
        buf_index: u16,
        state: InFlightSlotState,
    ) {
        if let Some(entry) = self.debug_meta.get_mut(key.index() as usize) {
            Self::fill_meta_entry(entry, key, sub, buf_index, state);
        }
    }

    #[inline]
    fn fill_meta_entry(
        entry: &mut InFlightOpMeta,
        key: SlotKey,
        sub: &Submission,
        buf_index: u16,
        state: InFlightSlotState,
    ) {
        if matches!(sub.op, OpDescriptor::Nop) {
            *entry = InFlightOpMeta {
                key_raw: key.to_u64(),
                offset_or_arg: 0,
                handle_id: -1,
                bytes: 0,
                buf_index,
                opcode: OpCode::Nop as u8,
                state: state as u8,
                sched_group: sub.sched_group,
                flags: 0,
                reserved: 0,
            };
            return;
        }
        let opcode: OpCode = sub.op.opcode();
        let (offset_or_arg, bytes) = match sub.op {
            OpDescriptor::ReadAt { offset, len, .. }
            | OpDescriptor::WriteAt { offset, len, .. } => (offset, len),
            OpDescriptor::Fallocate { offset, len, .. } =>
            {
                #[allow(clippy::cast_possible_truncation)]
                (offset, len as u32)
            }
            OpDescriptor::Ftruncate { len, .. } => (len, 0),
            OpDescriptor::Recv { len, .. }
            | OpDescriptor::Send { len, .. }
            | OpDescriptor::SendTo { len, .. }
            | OpDescriptor::RecvFrom { len, .. } => (0, len),
            OpDescriptor::AsyncCancel { target_key } => (target_key.to_u64(), 0),
            OpDescriptor::MsgRing { user_data, .. } => (user_data, 0),
            OpDescriptor::PollAdd { events, .. } => (u64::from(events), 0),
            OpDescriptor::Nop
            | OpDescriptor::Fsync { .. }
            | OpDescriptor::OpenAt2 { .. }
            | OpDescriptor::Statx { .. }
            | OpDescriptor::UnlinkAt { .. }
            | OpDescriptor::RenameAt2 { .. }
            | OpDescriptor::MkdirAt { .. }
            | OpDescriptor::Close { .. }
            | OpDescriptor::Accept { .. }
            | OpDescriptor::Connect { .. }
            | OpDescriptor::Shutdown { .. } => (0, 0),
        };
        *entry = InFlightOpMeta {
            key_raw: key.to_u64(),
            offset_or_arg,
            handle_id: sub.op.primary_handle_debug_id(),
            bytes,
            buf_index,
            opcode: opcode as u8,
            state: state as u8,
            sched_group: sub.sched_group,
            flags: u8::from(sub.op.is_zero_copy_tx()) | (u8::from(sub.op.is_multishot()) << 1),
            reserved: 0,
        };
    }

    #[inline]
    fn clear_meta(&mut self, idx: usize) {
        if let Some(entry) = self.debug_meta.get_mut(idx) {
            entry.state = InFlightSlotState::Free as u8;
            entry.key_raw = 0;
        }
    }
}
