use core::fmt;

use carbyne_alloc::Align;
use carbyne_path::{DirFd, OpenHow};
use carbyne_sys::Fd;

/// Underlying kernel or virtual descriptor backing a typed I/O capability handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RawIoHandle {
    /// Standard OS file descriptor (`Fd`).
    OsFd(Fd),

    /// `io_uring` shard-private registered direct descriptor (`IOSQE_FIXED_FILE`).
    DirectSlot { slot: u32, generation: u32 },

    /// Deterministic simulator (`carbyne::sim`) generational virtual descriptor.
    Virtual { id: u32, generation: u32 },
}

impl RawIoHandle {
    /// Encodes a compact 32-bit diagnostic identifier for debug/trace tables.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_wrap)]
    pub fn debug_id(self) -> i32 {
        match self {
            Self::OsFd(fd) => crate::platform::fd_debug_id(fd),
            Self::DirectSlot { slot, .. } | Self::Virtual { id: slot, .. } => slot as i32,
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_fixed_slot(self) -> bool {
        matches!(self, Self::DirectSlot { .. })
    }

    /// Maximum 15-bit virtual generation (`0x7FFE`) so packed `u32` CQE results keep sign bit 31 `0`.
    pub const MAX_VIRTUAL_GENERATION: u16 = 0x7FFE;

    /// Packs a 16-bit virtual descriptor slot and 15-bit non-zero generation into a `u32` CQE result.
    #[must_use]
    #[inline]
    pub const fn pack_virtual_u32(slot: u16, generation: u16) -> u32 {
        (((generation & 0x7FFF) as u32) << 16) | (slot as u32)
    }

    /// Unpacks a `u32` CQE result produced by [`Self::pack_virtual_u32`] into [`Self::Virtual`].
    #[must_use]
    #[inline]
    pub const fn unpack_virtual_u32(packed: u32) -> Self {
        Self::Virtual {
            id: packed & 0xFFFF,
            generation: (packed >> 16) & 0x7FFF,
        }
    }
}

/// Error returned synchronously when an `O_DIRECT` file operation violates sector/page alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectAlignError {
    /// File byte offset is not aligned to the file's required `O_DIRECT` alignment.
    UnalignedOffset { offset: u64, required: usize },

    /// Transfer byte length is not a multiple of the file's required `O_DIRECT` alignment.
    UnalignedLength { len: u32, required: usize },

    /// DMA buffer address is not aligned to the file's required `O_DIRECT` alignment.
    UnalignedBuffer {
        addr_low_bits: usize,
        required: usize,
    },
}

impl fmt::Display for DirectAlignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnalignedOffset { .. } => f.pad("unaligned O_DIRECT file offset"),
            Self::UnalignedLength { .. } => f.pad("unaligned O_DIRECT transfer length"),
            Self::UnalignedBuffer { .. } => f.pad("unaligned O_DIRECT buffer address"),
        }
    }
}

impl core::error::Error for DirectAlignError {}

/// Move-only open directory capability handle enforcing `RESOLVE_BENEATH` confinement by default.
///
/// Intentionally non-`Copy` and non-`Clone` so ownership and close lifecycle are explicit.
#[derive(Debug, PartialEq, Eq)]
pub struct DirCap {
    handle: RawIoHandle,
}

impl DirCap {
    /// Wraps an already-opened raw directory handle.
    #[must_use]
    #[inline]
    pub const fn from_raw(handle: RawIoHandle) -> Self {
        Self { handle }
    }

    /// Wraps an opened [`DirFd`] OS descriptor (`None` if `dir_fd` is [`DirFd::CWD`]).
    #[must_use]
    #[inline]
    pub const fn from_dir_fd(dir_fd: DirFd) -> Option<Self> {
        match dir_fd.as_fd() {
            Some(fd) => Some(Self {
                handle: RawIoHandle::OsFd(fd),
            }),
            None => None,
        }
    }

    /// Borrows the underlying [`RawIoHandle`].
    #[must_use]
    #[inline]
    pub const fn raw_handle(&self) -> RawIoHandle {
        self.handle
    }

    /// Consumes this capability and returns its raw handle (e.g. to stage an explicit `Close`).
    #[must_use]
    #[inline]
    pub const fn into_raw(self) -> RawIoHandle {
        self.handle
    }

    /// Default confined `OpenHow` for opening a read-only file beneath this directory.
    #[must_use]
    #[inline]
    pub const fn default_read_how(&self) -> OpenHow {
        OpenHow::read_only()
    }
}

/// Move-only open file capability handle tracking `O_DIRECT` alignment invariants.
#[derive(Debug, PartialEq, Eq)]
pub struct FileCap {
    handle: RawIoHandle,
    direct_align: Option<Align>,
}

impl FileCap {
    /// Wraps a buffered (non-`O_DIRECT`) file handle.
    #[must_use]
    #[inline]
    pub const fn new_buffered(handle: RawIoHandle) -> Self {
        Self {
            handle,
            direct_align: None,
        }
    }

    /// Wraps an `O_DIRECT` file handle requiring `sector_align` (`>= 512`) on offsets, lengths,
    /// and DMA buffer addresses.
    #[must_use]
    #[inline]
    pub const fn new_direct(handle: RawIoHandle, sector_align: Align) -> Self {
        let align = if sector_align.as_usize() < Align::SECTOR_512.as_usize() {
            Align::SECTOR_512
        } else {
            sector_align
        };

        Self {
            handle,
            direct_align: Some(align),
        }
    }

    #[must_use]
    #[inline]
    pub const fn raw_handle(&self) -> RawIoHandle {
        self.handle
    }

    #[must_use]
    #[inline]
    pub const fn into_raw(self) -> RawIoHandle {
        self.handle
    }

    #[must_use]
    #[inline]
    pub const fn is_direct(&self) -> bool {
        self.direct_align.is_some()
    }

    #[must_use]
    #[inline]
    pub const fn direct_alignment(&self) -> Option<Align> {
        self.direct_align
    }

    /// Validates `(offset, len, buf_addr)` synchronously before staging an I/O submission.
    #[inline]
    pub const fn validate_io(
        &self,
        offset: u64,
        len: u32,
        buf_addr: usize,
    ) -> Result<(), DirectAlignError> {
        let Some(align) = self.direct_align else {
            return Ok(());
        };

        let req = align.as_usize();
        let mask_usize = req - 1;
        let mask_u64 = req as u64 - 1;

        if (offset & mask_u64) != 0 {
            return Err(DirectAlignError::UnalignedOffset {
                offset,
                required: req,
            });
        }

        if ((len as usize) & mask_usize) != 0 {
            return Err(DirectAlignError::UnalignedLength { len, required: req });
        }

        if (buf_addr & mask_usize) != 0 {
            return Err(DirectAlignError::UnalignedBuffer {
                addr_low_bits: buf_addr & mask_usize,
                required: req,
            });
        }

        Ok(())
    }
}

/// Move-only bound listening TCP socket capability handle.
#[derive(Debug, PartialEq, Eq)]
pub struct TcpListenerCap {
    handle: RawIoHandle,
}

impl TcpListenerCap {
    #[must_use]
    #[inline]
    pub const fn from_raw(handle: RawIoHandle) -> Self {
        Self { handle }
    }

    #[must_use]
    #[inline]
    pub const fn raw_handle(&self) -> RawIoHandle {
        self.handle
    }

    #[must_use]
    #[inline]
    pub const fn into_raw(self) -> RawIoHandle {
        self.handle
    }
}

/// Socket shutdown direction for [`TcpConn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShutdownHow {
    /// Further receptions will be disallowed (`SHUT_RD` = `0`).
    Read = 0,

    /// Further transmissions will be disallowed (`SHUT_WR` = `1`).
    Write = 1,

    /// Further receptions and transmissions will be disallowed (`SHUT_RDWR` = `2`).
    Both = 2,
}

/// Move-only connected TCP stream socket capability handle.
#[derive(Debug, PartialEq, Eq)]
pub struct TcpConn {
    handle: RawIoHandle,
}

impl TcpConn {
    #[must_use]
    #[inline]
    pub const fn from_raw(handle: RawIoHandle) -> Self {
        Self { handle }
    }

    #[must_use]
    #[inline]
    pub const fn raw_handle(&self) -> RawIoHandle {
        self.handle
    }

    #[must_use]
    #[inline]
    pub const fn into_raw(self) -> RawIoHandle {
        self.handle
    }
}

/// Move-only UDP datagram socket capability handle.
#[derive(Debug, PartialEq, Eq)]
pub struct UdpSock {
    handle: RawIoHandle,
}

impl UdpSock {
    #[must_use]
    #[inline]
    pub const fn from_raw(handle: RawIoHandle) -> Self {
        Self { handle }
    }

    #[must_use]
    #[inline]
    pub const fn raw_handle(&self) -> RawIoHandle {
        self.handle
    }

    #[must_use]
    #[inline]
    pub const fn into_raw(self) -> RawIoHandle {
        self.handle
    }
}
