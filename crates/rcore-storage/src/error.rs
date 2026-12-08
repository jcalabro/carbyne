//! Typed error definitions for `rcore-storage`.

use rcore_sys::Errno;

/// Exact failure reason when verifying a `512 B` WAL sector on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectorVerifyError {
    /// All 512 bytes are `0x00` (unwritten pre-allocated tail).
    ZeroTail,
    /// Header magic != `LOG_MAGIC` (e.g. torn initial bytes).
    BadMagic,
    /// Hardware CRC32C, end sentinel, or 64-bit hash-chain digest failed (torn write or bitrot).
    ChecksumMismatch,
    /// Valid checksum, wrong `(cluster_id, node_id, shard_id, file_tag)` (misdirected write).
    MisdirectedIdentity,
    /// Valid checksum, wrong `byte_offset` within file (misdirected LBA).
    MisdirectedOffset,
    /// Valid checksum, `prev_hash` or `lsn` broke continuity (phantom/dropped write).
    BrokenHashChain,
    /// Out-of-bounds `payload_len` or malformed header fields.
    InvalidFields,
}

/// Exact failure reason when verifying an atomic checkpoint file on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointVerifyError {
    /// File is shorter than a single `512 B` sector or truncated before declared length.
    Truncated,
    /// Header magic != `CKPT_MAGIC`.
    BadMagic,
    /// Header CRC32C mismatch.
    HeaderChecksumMismatch,
    /// Wrong `(cluster_id, node_id, shard_id, file_tag)` identity.
    MisdirectedIdentity,
    /// Declared payload length or sector count is out of bounds.
    InvalidLayout,
    /// Full-file CRC32C or chained 64-bit digest mismatch.
    BodyChecksumMismatch,
}

/// Unified error type returned by `RecordLog` and `CheckpointStore` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    /// Underlying OS / `io_uring` / `SimStorage` I/O error.
    Io(Errno),
    /// Sector verification failure.
    Sector(SectorVerifyError),
    /// Mid-log corruption detected before valid higher-LSN records (must not be silently truncated).
    MidLogCorruption {
        /// Byte offset of the corrupted sector.
        offset: u64,
        /// Expected LSN at that offset.
        expected_lsn: u64,
    },
    /// Checkpoint verification failure.
    Checkpoint(CheckpointVerifyError),
    /// Caller `IoBuf` capacity is smaller than `SECTOR_BYTES` (`512 B`).
    BufferTooSmall,
    /// Record payload exceeds `MAX_SECTOR_PAYLOAD` (`428 B`).
    PayloadTooLarge,
    /// Invalid argument or unaligned offset.
    InvalidArgument,
    /// Application callback rejected a record or checkpoint payload during recovery.
    Callback(Errno),
}

impl StorageError {
    /// Maps this storage error to a canonical POSIX [`Errno`].
    #[must_use]
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::Io(e) | Self::Callback(e) => e,
            Self::Sector(_) | Self::MidLogCorruption { .. } | Self::Checkpoint(_) => Errno::EIO,
            Self::BufferTooSmall => Errno::ENOMEM,
            Self::PayloadTooLarge | Self::InvalidArgument => Errno::EINVAL,
        }
    }
}

impl From<Errno> for StorageError {
    #[inline]
    fn from(err: Errno) -> Self {
        Self::Io(err)
    }
}
