//! Typed error definitions for `carbyne-storage`.

use carbyne_ops::semconv::ErrorType;
use carbyne_sys::OsError;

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
    Io(OsError),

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
    Callback(OsError),
}

impl StorageError {
    /// What a metric reports for this error.
    #[must_use]
    pub const fn error_type(self) -> ErrorType {
        match self {
            Self::Io(e) | Self::Callback(e) => ErrorType::from_os(e.kind()),
            Self::BufferTooSmall | Self::PayloadTooLarge => ErrorType::Capacity,
            Self::Sector(_)
            | Self::MidLogCorruption { .. }
            | Self::Checkpoint(_)
            | Self::InvalidArgument => ErrorType::Other,
        }
    }

    /// Maps this storage error to a portable [`OsError`].
    #[must_use]
    pub const fn to_os_error(self) -> OsError {
        match self {
            Self::Io(e) | Self::Callback(e) => e,
            Self::Sector(_) | Self::MidLogCorruption { .. } | Self::Checkpoint(_) => OsError::io(),
            Self::BufferTooSmall => OsError::out_of_memory(),
            Self::PayloadTooLarge | Self::InvalidArgument => OsError::invalid_input(),
        }
    }
}

impl From<OsError> for StorageError {
    #[inline]
    fn from(err: OsError) -> Self {
        Self::Io(err)
    }
}

impl core::fmt::Display for SectorVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::ZeroTail => "unwritten zero tail sector",
            Self::BadMagic => "invalid WAL sector magic",
            Self::ChecksumMismatch => "WAL sector checksum or hash-chain mismatch",
            Self::MisdirectedIdentity => "WAL sector identity mismatch",
            Self::MisdirectedOffset => "WAL sector offset mismatch",
            Self::BrokenHashChain => "WAL hash chain continuity broken",
            Self::InvalidFields => "invalid WAL sector header fields",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for SectorVerifyError {}

impl core::fmt::Display for CheckpointVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::Truncated => "truncated checkpoint file",
            Self::BadMagic => "invalid checkpoint magic",
            Self::HeaderChecksumMismatch => "checkpoint header checksum mismatch",
            Self::MisdirectedIdentity => "checkpoint identity mismatch",
            Self::InvalidLayout => "invalid checkpoint layout",
            Self::BodyChecksumMismatch => "checkpoint body checksum mismatch",
        };

        f.write_str(msg)
    }
}

impl core::error::Error for CheckpointVerifyError {}

impl core::fmt::Display for StorageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "storage I/O error: {e}"),
            Self::Sector(e) => write!(f, "storage sector error: {e}"),
            Self::MidLogCorruption {
                offset,
                expected_lsn,
            } => write!(
                f,
                "mid-log corruption at offset {offset} (expected LSN {expected_lsn})"
            ),
            Self::Checkpoint(e) => write!(f, "storage checkpoint error: {e}"),
            Self::BufferTooSmall => f.write_str("storage I/O buffer smaller than 512B sector"),
            Self::PayloadTooLarge => f.write_str("WAL record payload exceeds 428B sector limit"),
            Self::InvalidArgument => f.write_str("invalid storage argument or unaligned offset"),
            Self::Callback(e) => write!(f, "storage recovery callback error: {e}"),
        }
    }
}

impl core::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(e) | Self::Callback(e) => Some(e),
            Self::Sector(e) => Some(e),
            Self::Checkpoint(e) => Some(e),
            Self::MidLogCorruption { .. }
            | Self::BufferTooSmall
            | Self::PayloadTooLarge
            | Self::InvalidArgument => None,
        }
    }
}
