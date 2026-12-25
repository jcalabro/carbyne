//! Crash-safe, sector-aligned, CRC32C-checksummed, hash-chained [`RecordLog`] / [`Wal`].
//!
//! Runs identically over `LinuxUring` (`io_uring`) and `carbyne-sim` (`SimStorage`) through
//! [`ShardCtx`], enforcing:
//! - Explicit parent [`DirCap`] `fsync` after file creation.
//! - Sector-aligned `512 B` writes with hardware `CRC32C` + 64-bit `XXH3` hash chaining.
//! - Explicit `fdatasync` / `fsync` durability barriers (single-record and batched group commit).
//! - Deterministic crash recovery that truncates uncommitted torn tails and rejects mid-log
//!   corruption.

use carbyne_io::{DirCap, FileCap, IoBuf};
use carbyne_ops::semconv::{
    ErrorType, WAL_APPEND_DURATION, WAL_APPENDED_RECORDS, WAL_SYNC_DURATION,
};
use carbyne_ops::{HistogramId, ShardTelemetry};
use carbyne_path::{FileMode, IntoPathSlice, OpenFlags, OpenHow, ResolveFlags};
use carbyne_runtime::ShardCtx;
use carbyne_sys::OsError;
use carbyne_time::{Deadline, Duration, Instant};

use crate::error::StorageError;
use crate::sector::{
    GENESIS_CHAIN_HASH, LOG_MAGIC, LogIdentity, MAX_SECTOR_PAYLOAD, RecordHeader, RecordRef,
    SECTOR_BYTES, decode_sector, encode_sector_into_slice, encode_sector_with_into_slice,
    is_valid_later_sector, peek_sector_anchor,
};

/// Durability barrier policy for [`RecordLog::append`] and [`RecordLog::append_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Flush file data via `fdatasync` (fast durable commit when metadata size is synced or
    /// preallocated; `SimStorage` treats `fdatasync` as persisting written sectors and size).
    DataSync,

    /// Flush both file data and inode metadata via full `fsync`.
    FullSync,

    /// Write to page cache without syncing yet; caller must issue [`RecordLog::sync`] before
    /// acknowledging durability.
    None,
}

/// Starting anchor for [`RecordLog::open_or_recover`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalRecoveryAnchor {
    /// No prior checkpoint exists; WAL must start at LSN 1 chained from [`GENESIS_CHAIN_HASH`].
    Genesis,

    /// A verified checkpoint at `lsn` with `chain_hash` has already been loaded.
    ///
    /// Recovery seamlessly handles both:
    /// - An uncompacted WAL starting at LSN 1 (verifying `record_hash == chain_hash` at `lsn`
    ///   and replaying only records with `rec.lsn > lsn`).
    /// - A compacted WAL starting at `lsn + 1` chained directly from `chain_hash`.
    Checkpoint { lsn: u64, chain_hash: u64 },
}

impl WalRecoveryAnchor {
    #[must_use]
    #[inline]
    pub(crate) const fn snap_lsn(self) -> u64 {
        match self {
            Self::Genesis => 0,
            Self::Checkpoint { lsn, .. } => lsn,
        }
    }

    #[must_use]
    #[inline]
    pub(crate) const fn snap_hash(self) -> u64 {
        match self {
            Self::Genesis => GENESIS_CHAIN_HASH,
            Self::Checkpoint { chain_hash, .. } => chain_hash,
        }
    }
}

/// Input descriptor for appending one record to [`RecordLog`].
#[derive(Debug, Clone, Copy)]
pub struct AppendEntry<'a> {
    pub term: u64,
    pub user_tag: u32,
    pub flags: u16,
    pub payload: &'a [u8],
}

/// Durable metadata returned for a single appended record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendedRecord {
    pub lsn: u64,
    pub byte_offset: u64,
    pub prev_hash: u64,
    pub crc32c: u32,
    pub record_hash: u64,
}

/// Summary returned by [`RecordLog::append_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchAppendResult {
    pub first_lsn: u64,
    pub last_lsn: u64,
    pub first_offset: u64,
    pub next_offset: u64,
    pub last_record_hash: u64,
    pub count: usize,
}

/// Summary returned by [`RecordLog::open_or_recover`] and [`RecordLog::scrub`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalRecoveryReport {
    /// Total valid WAL records scanned from disk (including pre-checkpoint records if uncompacted).
    pub scanned_records: u64,

    /// Records with `lsn > anchor.lsn` delivered to the replay callback.
    pub replayed_records: u64,

    /// Trailing partial or torn bytes truncated during recovery.
    pub truncated_tail_bytes: u64,

    /// Highest `term` observed across all valid scanned records.
    pub highest_term: u64,

    /// Highest committed LSN after recovery.
    pub last_lsn: u64,

    /// Hash-chain tip at `last_lsn`.
    pub prev_hash: u64,

    /// Valid byte length of the WAL file after any tail truncation.
    pub valid_bytes: u64,
}

/// Cumulative runtime statistics maintained by [`RecordLog`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalStats {
    pub recovered_records: u64,
    pub truncated_tail_bytes: u64,
    pub appended_records: u64,
    pub sync_ops: u64,
    pub truncations: u64,
}

/// Buffered multi-sector reader over `ShardCtx::read_at` that tolerates arbitrary short reads
/// (`StorageShortTransfer`) and returns exact `512 B` aligned chunks (or a short trailing EOF).
pub(crate) async fn read_chunk_at<'b>(
    ctx: ShardCtx<'b>,
    file: &FileCap,
    file_off: u64,
    mut buf: IoBuf<'b>,
    want_bytes: usize,
    deadline: Option<Deadline>,
) -> (Result<usize, OsError>, IoBuf<'b>) {
    let cap = buf.capacity();
    let target = want_bytes.min(cap);
    if target == 0 {
        return (Ok(0), buf);
    }

    // Fast path: single read_at into `buf` (common case on both io_uring and SimStorage).
    buf.clear();
    let (r0, b0) = ctx.read_at(file, file_off, buf, deadline).await;
    buf = b0;

    let first = match r0 {
        Ok(0) => return (Ok(0), buf),
        Ok(n) => n.min(target),
        Err(e) => return (Err(e), buf),
    };

    if first >= target || (first >= SECTOR_BYTES && first.is_multiple_of(SECTOR_BYTES)) {
        return (Ok(first), buf);
    }

    // Short read path: assemble at least one complete sector (or hit true EOF) without losing
    // already-read bytes. Because `ctx.read_at` overwrites from index 0, we only need to pull
    // remaining bytes into a 512 B stack staging buffer when `first < SECTOR_BYTES`.
    if first < SECTOR_BYTES {
        let mut sec = [0u8; SECTOR_BYTES];
        if let (Some(dst), Some(src)) = (sec.get_mut(..first), buf.as_slice().get(..first)) {
            dst.copy_from_slice(src);
        }

        let mut got = first;
        while got < SECTOR_BYTES {
            buf.clear();
            let (rn, bn) = ctx
                .read_at(file, file_off + (got as u64), buf, deadline)
                .await;
            buf = bn;

            match rn {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(SECTOR_BYTES - got);
                    if let (Some(dst), Some(src)) =
                        (sec.get_mut(got..got + take), buf.as_slice().get(..take))
                    {
                        dst.copy_from_slice(src);
                    }

                    got += take;
                }
                Err(e) => return (Err(e), buf),
            }
        }

        buf.clear();
        let _ = buf.resize_zeroed(got);
        if let (Some(dst), Some(src)) = (buf.as_mut_slice().get_mut(..got), sec.get(..got)) {
            dst.copy_from_slice(src);
        }

        return (Ok(got), buf);
    }

    // `first > SECTOR_BYTES` but not sector-aligned: trim down to whole sectors so the next
    // outer loop iteration starts cleanly at a sector boundary.
    let aligned = first - (first % SECTOR_BYTES);
    (Ok(aligned), buf)
}

async fn read_single_sector<'b>(
    ctx: ShardCtx<'b>,
    file: &FileCap,
    file_off: u64,
    mut buf: IoBuf<'b>,
    out_sec: &mut [u8; SECTOR_BYTES],
    deadline: Option<Deadline>,
) -> (Result<usize, OsError>, IoBuf<'b>) {
    let mut got = 0usize;
    out_sec.fill(0);
    while got < SECTOR_BYTES {
        buf.clear();
        let (r_res, b_next) = ctx
            .read_at(file, file_off + (got as u64), buf, deadline)
            .await;
        buf = b_next;

        match r_res {
            Ok(0) => return (Ok(got), buf),
            Ok(n) => {
                let take = n.min(SECTOR_BYTES - got);
                if let (Some(dst), Some(src)) =
                    (out_sec.get_mut(got..got + take), buf.as_slice().get(..take))
                {
                    dst.copy_from_slice(src);
                }

                got += take;
            }
            Err(e) => return (Err(e), buf),
        }
    }

    (Ok(SECTOR_BYTES), buf)
}

async fn has_valid_sector_after<'b>(
    ctx: ShardCtx<'b>,
    file: &FileCap,
    after_offset: u64,
    min_lsn: u64,
    identity: LogIdentity,
    mut buf: IoBuf<'b>,
    deadline: Option<Deadline>,
) -> (Result<bool, OsError>, IoBuf<'b>) {
    let mut probe_off = after_offset.saturating_add(SECTOR_BYTES as u64);
    let mut sec = [0u8; SECTOR_BYTES];
    loop {
        let (rn, bn) = read_single_sector(ctx, file, probe_off, buf, &mut sec, deadline).await;
        buf = bn;
        match rn {
            Ok(n) if n < SECTOR_BYTES => return (Ok(false), buf),
            Ok(_) => {
                if is_valid_later_sector(&sec, identity, min_lsn) {
                    return (Ok(true), buf);
                }

                probe_off = probe_off.saturating_add(SECTOR_BYTES as u64);
            }
            Err(e) => return (Err(e), buf),
        }
    }
}

/// Explicit sync durability level for [`RecordLog::sync`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncKind {
    /// Full `fsync` (flushes file data and inode metadata).
    Full,

    /// `fdatasync` (flushes file data and required size metadata only).
    DataOnly,
}

/// Crash-safe, sector-aligned, CRC32C-checksummed, hash-chained Write-Ahead Log.
#[derive(Debug)]
pub struct RecordLog<'t> {
    file: FileCap,
    identity: LogIdentity,
    next_offset: u64,
    last_lsn: u64,
    prev_hash: u64,
    stats: WalStats,
    tel: Option<ShardTelemetry<'t>>,
}

/// Ergonomic alias for [`RecordLog`].
pub type Wal<'t> = RecordLog<'t>;

/// Times one append or sync. It counts as aborted if this is dropped first.
struct Timer<'rt, 't> {
    ctx: ShardCtx<'rt>,
    tel: ShardTelemetry<'t>,
    metric: HistogramId<Duration, 1>,
    started: Instant,
    error: ErrorType,
}

impl Timer<'_, '_> {
    /// Ends an append of `records`.
    fn finish_append(self, records: usize, err: Option<&StorageError>) {
        if err.is_none() {
            let counter = self.tel.counter(WAL_APPENDED_RECORDS, []);
            counter.add(records as u64);
        }

        self.finish(err);
    }

    fn finish(mut self, err: Option<&StorageError>) {
        self.error = err.map_or(ErrorType::None, |e| e.error_type());
    }
}

impl Drop for Timer<'_, '_> {
    fn drop(&mut self) {
        self.tel
            .histogram(self.metric, [self.error as u64])
            .record(self.ctx.now().saturating_duration_since(self.started));
    }
}

impl<'t> RecordLog<'t> {
    /// Reports this log's appends and syncs to `tel` from now on.
    pub const fn observe(&mut self, tel: ShardTelemetry<'t>) {
        self.tel = Some(tel);
    }

    fn time<'rt>(
        &self,
        ctx: ShardCtx<'rt>,
        metric: HistogramId<Duration, 1>,
    ) -> Option<Timer<'rt, 't>> {
        self.tel.map(|tel| Timer {
            ctx,
            tel,
            metric,
            started: ctx.now(),
            error: ErrorType::Aborted,
        })
    }

    async fn fsync(
        &mut self,
        ctx: ShardCtx<'_>,
        data_only: bool,
        deadline: Option<Deadline>,
    ) -> Result<(), StorageError> {
        let timer = self.time(ctx, WAL_SYNC_DURATION);
        let synced = ctx
            .fsync(&self.file, data_only, deadline)
            .await
            .map_err(StorageError::Io);
        if let Some(timer) = timer {
            timer.finish(synced.as_ref().err());
        }

        if synced.is_ok() {
            self.stats.sync_ops += 1;
        }

        synced
    }

    /// Opens or creates `filename` inside `dir`, fsyncs `dir`, scans and verifies every `512 B`
    /// sector, rejects mid-log corruption, truncates any uncommitted torn tail, and delivers
    /// every valid record with `lsn > anchor.lsn` to `on_record`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn open_or_recover<'b, 'p, F>(
        ctx: ShardCtx<'b>,
        dir: &DirCap,
        filename: impl IntoPathSlice<'p>,
        identity: LogIdentity,
        anchor: WalRecoveryAnchor,
        mut buf: IoBuf<'b>,
        deadline: Option<Deadline>,
        mut on_record: F,
    ) -> (Result<(Self, WalRecoveryReport), StorageError>, IoBuf<'b>)
    where
        F: FnMut(RecordRef<'_>) -> Result<(), OsError>,
    {
        if buf.capacity() < SECTOR_BYTES {
            return (Err(StorageError::BufferTooSmall), buf);
        }

        let rw_create = OpenHow::new(
            OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::CLOEXEC,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));

        let (open_res, b1) = ctx
            .open_file_at(dir, filename, rw_create, None, buf, deadline)
            .await;
        buf = b1;
        let file = match open_res {
            Ok(f) => f,
            Err(e) => return (Err(StorageError::Io(e)), buf),
        };

        if let Err(e) = ctx.fsync_dir(dir, deadline).await {
            let _ = ctx.close_raw(file.into_raw(), None).await;
            return (Err(StorageError::Io(e)), buf);
        }

        let snap_lsn = anchor.snap_lsn();
        let snap_hash = anchor.snap_hash();
        let mut scan_off = 0u64;
        let mut expected_lsn = 1u64;
        let mut prev_hash = GENESIS_CHAIN_HASH;
        let mut anchored_scan = false;
        let mut highest_term = 0u64;
        let mut scanned_records = 0u64;
        let mut replayed_records = 0u64;
        let mut truncated_tail_bytes = 0u64;
        let mut need_truncate_at: Option<u64> = None;

        let max_chunk_bytes = (buf.capacity() / SECTOR_BYTES) * SECTOR_BYTES;
        let mut sec = [0u8; SECTOR_BYTES];

        'scan: loop {
            let (r_res, b_next) =
                read_chunk_at(ctx, &file, scan_off, buf, max_chunk_bytes, deadline).await;
            buf = b_next;
            let got = match r_res {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    let _ = ctx.close_raw(file.into_raw(), None).await;
                    return (Err(StorageError::Io(e)), buf);
                }
            };

            let mut pos = 0usize;
            while pos < got {
                let rem = got - pos;
                if rem < SECTOR_BYTES {
                    // Partial trailing sub-sector at EOF: truncate cleanly unless uncompacted log
                    // broke before reaching `snap_lsn`.
                    if scan_off > 0 && expected_lsn <= snap_lsn {
                        let _ = ctx.close_raw(file.into_raw(), None).await;
                        return (
                            Err(StorageError::MidLogCorruption {
                                offset: scan_off,
                                expected_lsn,
                            }),
                            buf,
                        );
                    }

                    need_truncate_at = Some(scan_off);
                    truncated_tail_bytes = truncated_tail_bytes.saturating_add(rem as u64);
                    break 'scan;
                }

                if let Some(src) = buf.as_slice().get(pos..pos + SECTOR_BYTES) {
                    sec.copy_from_slice(src);
                }

                if !anchored_scan {
                    anchored_scan = true;
                    if snap_lsn > 0 {
                        let (magic0, lsn0, prev0) = peek_sector_anchor(&sec);
                        if magic0 == LOG_MAGIC && lsn0 == 1 {
                            expected_lsn = 1;
                            prev_hash = GENESIS_CHAIN_HASH;
                        } else if magic0 == LOG_MAGIC && lsn0 > 1 && lsn0 <= snap_lsn {
                            // Uncompacted WAL segment from an earlier compaction: anchor from
                            // sector 0's `prev_hash` and strictly verify that the chain arrives
                            // at `snap_hash` at `rec.header.lsn == snap_lsn`.
                            expected_lsn = lsn0;
                            prev_hash = prev0;
                        } else {
                            expected_lsn = snap_lsn + 1;
                            prev_hash = snap_hash;
                        }
                    }
                }

                if let Ok(rec) = decode_sector(&sec, identity, scan_off, expected_lsn, prev_hash) {
                    prev_hash = rec.record_hash;
                    highest_term = highest_term.max(rec.header.term);
                    scanned_records += 1;

                    if rec.header.lsn > snap_lsn {
                        if let Err(cb_err) = on_record(rec) {
                            let _ = ctx.close_raw(file.into_raw(), None).await;
                            return (Err(StorageError::Callback(cb_err)), buf);
                        }

                        replayed_records += 1;
                    } else if rec.header.lsn == snap_lsn && prev_hash != snap_hash {
                        let _ = ctx.close_raw(file.into_raw(), None).await;
                        return (
                            Err(StorageError::MidLogCorruption {
                                offset: scan_off,
                                expected_lsn,
                            }),
                            buf,
                        );
                    }

                    expected_lsn += 1;
                    scan_off += SECTOR_BYTES as u64;
                    pos += SECTOR_BYTES;
                } else {
                    // Distinguish power-loss torn tail from mid-log corruption before higher-LSN records.
                    let (later_res, b_probe) = has_valid_sector_after(
                        ctx,
                        &file,
                        scan_off,
                        expected_lsn.saturating_sub(1).max(snap_lsn),
                        identity,
                        buf,
                        deadline,
                    )
                    .await;
                    buf = b_probe;
                    match later_res {
                        Ok(true) => {
                            let _ = ctx.close_raw(file.into_raw(), None).await;
                            return (
                                Err(StorageError::MidLogCorruption {
                                    offset: scan_off,
                                    expected_lsn,
                                }),
                                buf,
                            );
                        }
                        Err(e) => {
                            let _ = ctx.close_raw(file.into_raw(), None).await;
                            return (Err(StorageError::Io(e)), buf);
                        }
                        Ok(false) => {}
                    }

                    if expected_lsn <= snap_lsn {
                        let _ = ctx.close_raw(file.into_raw(), None).await;
                        return (
                            Err(StorageError::MidLogCorruption {
                                offset: scan_off,
                                expected_lsn,
                            }),
                            buf,
                        );
                    }

                    need_truncate_at = Some(scan_off);
                    truncated_tail_bytes = truncated_tail_bytes.saturating_add(SECTOR_BYTES as u64);
                    break 'scan;
                }
            }
        }

        let valid_bytes = if let Some(trunc_off) = need_truncate_at {
            if let Err(e) = ctx.ftruncate(&file, trunc_off, deadline).await {
                let _ = ctx.close_raw(file.into_raw(), None).await;
                return (Err(StorageError::Io(e)), buf);
            }

            if let Err(e) = ctx.fsync(&file, false, deadline).await {
                let _ = ctx.close_raw(file.into_raw(), None).await;
                return (Err(StorageError::Io(e)), buf);
            }

            trunc_off
        } else {
            scan_off
        };

        let last_lsn = expected_lsn.saturating_sub(1).max(snap_lsn);
        if last_lsn == snap_lsn && valid_bytes == 0 && snap_lsn > 0 {
            prev_hash = snap_hash;
        }

        let stats = WalStats {
            recovered_records: replayed_records,
            truncated_tail_bytes,
            appended_records: 0,
            sync_ops: u64::from(need_truncate_at.is_some()),
            truncations: u64::from(need_truncate_at.is_some()),
        };

        let report = WalRecoveryReport {
            scanned_records,
            replayed_records,
            truncated_tail_bytes,
            highest_term,
            last_lsn,
            prev_hash,
            valid_bytes,
        };

        let wal = Self {
            file,
            identity,
            next_offset: valid_bytes,
            last_lsn,
            prev_hash,
            stats,
            tel: None,
        };

        (Ok((wal, report)), buf)
    }

    /// Creates or truncates `filename` to an empty WAL at LSN `0` chained from
    /// [`GENESIS_CHAIN_HASH`], syncing both the file and parent directory.
    pub async fn format_fresh<'b, 'p>(
        ctx: ShardCtx<'b>,
        dir: &DirCap,
        filename: impl IntoPathSlice<'p>,
        identity: LogIdentity,
        mut buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> (Result<Self, StorageError>, IoBuf<'b>) {
        let rw_trunc = OpenHow::new(
            OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC | OpenFlags::CLOEXEC,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
        let (open_res, b1) = ctx
            .open_file_at(dir, filename, rw_trunc, None, buf, deadline)
            .await;
        buf = b1;

        let file = match open_res {
            Ok(f) => f,
            Err(e) => return (Err(StorageError::Io(e)), buf),
        };

        if let Err(e) = ctx.fsync(&file, false, deadline).await {
            let _ = ctx.close_raw(file.into_raw(), None).await;
            return (Err(StorageError::Io(e)), buf);
        }

        if let Err(e) = ctx.fsync_dir(dir, deadline).await {
            let _ = ctx.close_raw(file.into_raw(), None).await;
            return (Err(StorageError::Io(e)), buf);
        }

        let wal = Self {
            file,
            identity,
            next_offset: 0,
            last_lsn: 0,
            prev_hash: GENESIS_CHAIN_HASH,
            stats: WalStats::default(),
            tel: None,
        };

        (Ok(wal), buf)
    }

    /// Returns the storage identity embedded in every sector of this log.
    #[must_use]
    #[inline]
    pub const fn identity(&self) -> LogIdentity {
        self.identity
    }

    /// Returns the byte offset where the next sector will be written.
    #[must_use]
    #[inline]
    pub const fn next_offset(&self) -> u64 {
        self.next_offset
    }

    /// Returns the highest LSN appended to this log (`0` if empty).
    #[must_use]
    #[inline]
    pub const fn last_lsn(&self) -> u64 {
        self.last_lsn
    }

    /// Returns the 64-bit hash-chain tip at `last_lsn`.
    #[must_use]
    #[inline]
    pub const fn prev_hash(&self) -> u64 {
        self.prev_hash
    }

    /// Appends a single `512 B` sector-aligned record by encoding its payload directly into `buf`
    /// via `fill_payload` (zero intermediate stack buffer, minimal async future footprint).
    #[allow(clippy::too_many_arguments)]
    pub async fn append_with<'b, F>(
        &mut self,
        ctx: ShardCtx<'b>,
        buf: IoBuf<'b>,
        term: u64,
        user_tag: u32,
        flags: u16,
        payload_len: usize,
        sync_mode: SyncMode,
        deadline: Option<Deadline>,
        fill_payload: F,
    ) -> (Result<AppendedRecord, StorageError>, IoBuf<'b>)
    where
        F: FnOnce(&mut [u8]),
    {
        let timer = self.time(ctx, WAL_APPEND_DURATION);
        let (appended, buf) = self
            .append_one(
                ctx,
                buf,
                term,
                user_tag,
                flags,
                payload_len,
                sync_mode,
                deadline,
                fill_payload,
            )
            .await;
        if let Some(timer) = timer {
            timer.finish_append(1, appended.as_ref().err());
        }

        (appended, buf)
    }

    #[allow(clippy::cast_possible_truncation, clippy::too_many_arguments)]
    async fn append_one<'b, F>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        term: u64,
        user_tag: u32,
        flags: u16,
        payload_len: usize,
        sync_mode: SyncMode,
        deadline: Option<Deadline>,
        fill_payload: F,
    ) -> (Result<AppendedRecord, StorageError>, IoBuf<'b>)
    where
        F: FnOnce(&mut [u8]),
    {
        if buf.capacity() < SECTOR_BYTES {
            return (Err(StorageError::BufferTooSmall), buf);
        }

        if payload_len > MAX_SECTOR_PAYLOAD {
            return (Err(StorageError::PayloadTooLarge), buf);
        }

        let next_lsn = self.last_lsn + 1;
        let offset = self.next_offset;
        let prev_hash = self.prev_hash;

        let header = RecordHeader {
            identity: self.identity,
            byte_offset: offset,
            term,
            lsn: next_lsn,
            prev_hash,
            payload_len: payload_len as u16,
            flags,
            user_tag,
        };

        buf.clear();
        if buf.resize_zeroed(SECTOR_BYTES).is_err() {
            return (Err(StorageError::BufferTooSmall), buf);
        }

        let (crc, rec_hash) = match encode_sector_with_into_slice(
            &header,
            payload_len,
            buf.as_mut_slice(),
            fill_payload,
        ) {
            Ok(v) => v,
            Err(e) => return (Err(e), buf),
        };

        let (w_res, b2) = ctx.write_all_at(&self.file, offset, buf, deadline).await;
        buf = b2;
        if let Err(err) = w_res {
            return (Err(StorageError::Io(err.err)), buf);
        }

        if let Err(e) = self.apply_sync(ctx, sync_mode, deadline).await {
            return (Err(e), buf);
        }

        self.next_offset = offset + (SECTOR_BYTES as u64);
        self.last_lsn = next_lsn;
        self.prev_hash = rec_hash;
        self.stats.appended_records += 1;

        (
            Ok(AppendedRecord {
                lsn: next_lsn,
                byte_offset: offset,
                prev_hash,
                crc32c: crc,
                record_hash: rec_hash,
            }),
            buf,
        )
    }

    /// Appends a single `512 B` sector-aligned record and applies `sync_mode`.
    #[allow(clippy::cast_possible_truncation)]
    pub async fn append<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        buf: IoBuf<'b>,
        entry: AppendEntry<'_>,
        sync_mode: SyncMode,
        deadline: Option<Deadline>,
    ) -> (Result<AppendedRecord, StorageError>, IoBuf<'b>) {
        self.append_with(
            ctx,
            buf,
            entry.term,
            entry.user_tag,
            entry.flags,
            entry.payload.len(),
            sync_mode,
            deadline,
            |dst| dst.copy_from_slice(entry.payload),
        )
        .await
    }

    /// Appends a batch of `N` consecutive hash-chained `512 B` records in batched `write_all_at`
    /// transfers followed by a single durability barrier (`sync_mode`), amortizing syscall and
    /// `fdatasync` latency across the entire batch (group commit).
    pub async fn append_batch<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        buf: IoBuf<'b>,
        entries: &[AppendEntry<'_>],
        sync_mode: SyncMode,
        deadline: Option<Deadline>,
    ) -> (Result<BatchAppendResult, StorageError>, IoBuf<'b>) {
        let timer = self.time(ctx, WAL_APPEND_DURATION);
        let (appended, buf) = self
            .append_all(ctx, buf, entries, sync_mode, deadline)
            .await;
        if let Some(timer) = timer {
            timer.finish_append(entries.len(), appended.as_ref().err());
        }

        (appended, buf)
    }

    #[allow(clippy::cast_possible_truncation)]
    async fn append_all<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        entries: &[AppendEntry<'_>],
        sync_mode: SyncMode,
        deadline: Option<Deadline>,
    ) -> (Result<BatchAppendResult, StorageError>, IoBuf<'b>) {
        if entries.is_empty() {
            return (
                Ok(BatchAppendResult {
                    first_lsn: self.last_lsn,
                    last_lsn: self.last_lsn,
                    first_offset: self.next_offset,
                    next_offset: self.next_offset,
                    last_record_hash: self.prev_hash,
                    count: 0,
                }),
                buf,
            );
        }

        let max_sectors_per_chunk = buf.capacity() / SECTOR_BYTES;
        if max_sectors_per_chunk == 0 {
            return (Err(StorageError::BufferTooSmall), buf);
        }

        for e in entries {
            if e.payload.len() > MAX_SECTOR_PAYLOAD {
                return (Err(StorageError::PayloadTooLarge), buf);
            }
        }

        let first_lsn = self.last_lsn + 1;
        let first_offset = self.next_offset;
        let mut cur_lsn = self.last_lsn;
        let mut cur_off = self.next_offset;
        let mut cur_hash = self.prev_hash;

        let mut idx = 0usize;
        while idx < entries.len() {
            let chunk_count = (entries.len() - idx).min(max_sectors_per_chunk);
            let chunk_bytes = chunk_count * SECTOR_BYTES;
            let chunk_start_off = cur_off;

            buf.clear();
            if buf.resize_zeroed(chunk_bytes).is_err() {
                return (Err(StorageError::BufferTooSmall), buf);
            }

            let slice = buf.as_mut_slice();
            for rel in 0..chunk_count {
                let Some(entry) = entries.get(idx + rel) else {
                    return (Err(StorageError::InvalidArgument), buf);
                };

                cur_lsn += 1;
                let header = RecordHeader {
                    identity: self.identity,
                    byte_offset: cur_off,
                    term: entry.term,
                    lsn: cur_lsn,
                    prev_hash: cur_hash,
                    payload_len: entry.payload.len() as u16,
                    flags: entry.flags,
                    user_tag: entry.user_tag,
                };

                let dst_off = rel * SECTOR_BYTES;
                let Some(dst) = slice.get_mut(dst_off..dst_off + SECTOR_BYTES) else {
                    return (Err(StorageError::BufferTooSmall), buf);
                };

                let (_, rec_hash) = match encode_sector_into_slice(&header, entry.payload, dst) {
                    Ok(v) => v,
                    Err(e) => return (Err(e), buf),
                };

                cur_hash = rec_hash;
                cur_off += SECTOR_BYTES as u64;
            }

            let (w_res, b_next) = ctx
                .write_all_at(&self.file, chunk_start_off, buf, deadline)
                .await;
            buf = b_next;
            if let Err(err) = w_res {
                return (Err(StorageError::Io(err.err)), buf);
            }

            idx += chunk_count;
        }

        if let Err(e) = self.apply_sync(ctx, sync_mode, deadline).await {
            return (Err(e), buf);
        }

        self.next_offset = cur_off;
        self.last_lsn = cur_lsn;
        self.prev_hash = cur_hash;
        self.stats.appended_records += entries.len() as u64;

        (
            Ok(BatchAppendResult {
                first_lsn,
                last_lsn: cur_lsn,
                first_offset,
                next_offset: cur_off,
                last_record_hash: cur_hash,
                count: entries.len(),
            }),
            buf,
        )
    }

    async fn apply_sync(
        &mut self,
        ctx: ShardCtx<'_>,
        sync_mode: SyncMode,
        deadline: Option<Deadline>,
    ) -> Result<(), StorageError> {
        let data_only = match sync_mode {
            SyncMode::DataSync => true,
            SyncMode::FullSync => false,
            SyncMode::None => return Ok(()),
        };
        self.fsync(ctx, data_only, deadline).await
    }

    /// Returns cumulative WAL operational statistics.
    #[must_use]
    #[inline]
    pub const fn stats(&self) -> WalStats {
        self.stats
    }

    /// Explicitly issues `fdatasync` ([`SyncKind::DataOnly`]) or full `fsync` ([`SyncKind::Full`]).
    pub async fn sync(
        &mut self,
        ctx: ShardCtx<'_>,
        kind: SyncKind,
        deadline: Option<Deadline>,
    ) -> Result<(), StorageError> {
        let data_only = matches!(kind, SyncKind::DataOnly);
        self.fsync(ctx, data_only, deadline).await
    }

    /// Truncates the WAL back to a prior sector-aligned offset (e.g. rolling back an uncommitted
    /// consensus suffix from a superseded term) and syncs the truncation with full `fsync` so
    /// inode size metadata is durable.
    pub async fn truncate_to(
        &mut self,
        ctx: ShardCtx<'_>,
        new_offset: u64,
        new_last_lsn: u64,
        new_prev_hash: u64,
        deadline: Option<Deadline>,
    ) -> Result<(), StorageError> {
        if !new_offset.is_multiple_of(SECTOR_BYTES as u64) || new_offset > self.next_offset {
            return Err(StorageError::InvalidArgument);
        }

        ctx.ftruncate(&self.file, new_offset, deadline)
            .await
            .map_err(StorageError::Io)?;
        self.fsync(ctx, false, deadline).await?;
        self.next_offset = new_offset;
        self.last_lsn = new_last_lsn;
        self.prev_hash = new_prev_hash;
        self.stats.truncations += 1;
        Ok(())
    }

    /// Resets the WAL file length to `0` after a durable atomic checkpoint at `(new_base_lsn,
    /// new_base_hash)` has already been renamed and directory-synced.
    pub async fn compact_reset(
        &mut self,
        ctx: ShardCtx<'_>,
        new_base_lsn: u64,
        new_base_hash: u64,
        deadline: Option<Deadline>,
    ) -> Result<(), StorageError> {
        ctx.ftruncate(&self.file, 0, deadline)
            .await
            .map_err(StorageError::Io)?;
        self.fsync(ctx, false, deadline).await?;
        self.next_offset = 0;
        self.last_lsn = new_base_lsn;

        self.prev_hash = if new_base_lsn == 0 {
            GENESIS_CHAIN_HASH
        } else {
            new_base_hash
        };

        self.stats.truncations += 1;
        Ok(())
    }

    /// Performs a read-only full integrity scrub of the WAL file on disk without mutating state.
    pub async fn scrub<'b>(
        &self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        anchor: WalRecoveryAnchor,
        deadline: Option<Deadline>,
    ) -> (Result<WalRecoveryReport, StorageError>, IoBuf<'b>) {
        if buf.capacity() < SECTOR_BYTES {
            return (Err(StorageError::BufferTooSmall), buf);
        }

        let snap_lsn = anchor.snap_lsn();
        let snap_hash = anchor.snap_hash();
        let mut scan_off = 0u64;
        let mut expected_lsn = 1u64;
        let mut prev_hash = GENESIS_CHAIN_HASH;
        let mut anchored_scan = false;
        let mut highest_term = 0u64;
        let mut scanned_records = 0u64;
        let max_chunk_bytes = (buf.capacity() / SECTOR_BYTES) * SECTOR_BYTES;
        let mut sec = [0u8; SECTOR_BYTES];

        loop {
            let (r_res, b_next) =
                read_chunk_at(ctx, &self.file, scan_off, buf, max_chunk_bytes, deadline).await;
            buf = b_next;
            let got = match r_res {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return (Err(StorageError::Io(e)), buf),
            };

            let mut pos = 0usize;
            while pos < got {
                if got - pos < SECTOR_BYTES {
                    return (
                        Err(StorageError::MidLogCorruption {
                            offset: scan_off,
                            expected_lsn,
                        }),
                        buf,
                    );
                }

                if let Some(src) = buf.as_slice().get(pos..pos + SECTOR_BYTES) {
                    sec.copy_from_slice(src);
                }

                if !anchored_scan {
                    anchored_scan = true;
                    if snap_lsn > 0 {
                        let (magic0, lsn0, prev0) = peek_sector_anchor(&sec);
                        if magic0 == LOG_MAGIC && lsn0 == 1 {
                            expected_lsn = 1;
                            prev_hash = GENESIS_CHAIN_HASH;
                        } else if magic0 == LOG_MAGIC && lsn0 > 1 && lsn0 <= snap_lsn {
                            expected_lsn = lsn0;
                            prev_hash = prev0;
                        } else {
                            expected_lsn = snap_lsn + 1;
                            prev_hash = snap_hash;
                        }
                    }
                }

                match decode_sector(&sec, self.identity, scan_off, expected_lsn, prev_hash) {
                    Ok(rec) => {
                        if snap_lsn > 0
                            && rec.header.lsn == snap_lsn
                            && rec.record_hash != snap_hash
                        {
                            return (
                                Err(StorageError::MidLogCorruption {
                                    offset: scan_off,
                                    expected_lsn: rec.header.lsn,
                                }),
                                buf,
                            );
                        }

                        prev_hash = rec.record_hash;
                        highest_term = highest_term.max(rec.header.term);
                        scanned_records += 1;
                        expected_lsn += 1;
                        scan_off += SECTOR_BYTES as u64;
                        pos += SECTOR_BYTES;
                    }
                    Err(e) => return (Err(StorageError::Sector(e)), buf),
                }
            }
        }

        let last_lsn = expected_lsn.saturating_sub(1).max(snap_lsn);
        if last_lsn == snap_lsn && scan_off == 0 && snap_lsn > 0 {
            prev_hash = snap_hash;
        }

        (
            Ok(WalRecoveryReport {
                scanned_records,
                replayed_records: 0,
                truncated_tail_bytes: 0,
                highest_term,
                last_lsn,
                prev_hash,
                valid_bytes: scan_off,
            }),
            buf,
        )
    }

    /// Gracefully closes the underlying [`FileCap`].
    pub async fn close(self, ctx: ShardCtx<'_>) -> Result<(), StorageError> {
        ctx.close_raw(self.file.into_raw(), None)
            .await
            .map_err(StorageError::Io)
    }
}
