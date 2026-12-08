#![no_std]
#![forbid(unsafe_code)]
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
// Async storage futures run on single-threaded shards (`!Send`) by construction.
#![allow(clippy::future_not_send)]

//! Crash-safe, sector-aligned, CRC32C-checksummed, hash-chained storage engine (`carbyne-storage`).
//!
//! Provides reusable durability primitives that run identically over Linux `io_uring`
//! (`LinuxUring`) and `carbyne-sim` (`SimStorage`) through [`carbyne_runtime::ShardCtx`]:
//! - [`RecordLog`] / [`Wal`]: `512 B` sector-aligned, identity-tagged, hardware-CRC32C +
//!   XXH3-64 hash-chained write-ahead log with single and batched group-commit appends,
//!   explicit `fdatasync` / `fsync` / `fsync_dir` ordering, torn-tail truncation, and
//!   mid-log corruption rejection.
//! - [`CheckpointStore`] & [`compact_wal_with_checkpoint`]: atomic staged-write + `fsync` +
//!   `rename_at2` + parent `DirCap` `fsync_dir` checkpointing and crash-safe WAL compaction.

pub mod checkpoint;
pub mod error;
pub mod sector;
pub mod wal;

pub use checkpoint::{
    CKPT_HEADER_BYTES, CKPT_MAGIC, CKPT_TRAILER_BYTES, CheckpointHeader, CheckpointStore,
    MAX_CHECKPOINT_BYTES, checkpoint_total_bytes, compact_wal_with_checkpoint,
    decode_checkpoint_header, encode_checkpoint_into, encode_checkpoint_with,
    verify_checkpoint_bytes,
};
pub use error::{CheckpointVerifyError, SectorVerifyError, StorageError};
pub use sector::{
    GENESIS_CHAIN_HASH, LOG_MAGIC, LogIdentity, MAX_SECTOR_PAYLOAD, RecordHeader, RecordRef,
    SECTOR_BYTES, SECTOR_HEADER_BYTES, SECTOR_TRAILER_BYTES, TAIL_SENTINEL_MASK, decode_sector,
    encode_sector, encode_sector_into_slice, encode_sector_with_into_slice, is_valid_later_sector,
};
pub use wal::{
    AppendEntry, AppendedRecord, BatchAppendResult, RecordLog, SyncKind, SyncMode, Wal,
    WalRecoveryAnchor, WalRecoveryReport, WalStats,
};
