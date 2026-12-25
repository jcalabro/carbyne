//! Atomic sector-aligned checkpointing and crash-safe WAL compaction primitives.
//!
//! Durability protocol:
//! 1. Write complete sector-aligned checkpoint to `<tmp_name>` (`O_RDWR | O_CREAT | O_TRUNC`).
//! 2. `fsync` `<tmp_name>` (`data_only = false`, syncing both data and inode size).
//! 3. Close `<tmp_name>`.
//! 4. Atomic `rename_at2(<tmp_name> -> <dst_name>)`.
//! 5. Parent [`DirCap`] `fsync_dir` to make the directory entry swap durable.
//! 6. Only after step 5 succeeds may the caller compact/truncate the associated [`RecordLog`].

use carbyne_hash::{Crc32c, Xxh3Hasher64, crc32c, xxh3_64};
use carbyne_io::{DirCap, IoBuf};
use carbyne_path::{
    FileMode, LeafName, OpenFlags, OpenHow, RenameFlags, ResolveFlags, UnlinkFlags,
};
use carbyne_runtime::ShardCtx;
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::Deadline;

fn leaf_from_bytes<'a>(name: &[u8], buf: &'a mut [u8; 256]) -> Result<LeafName<'a>, StorageError> {
    if name.is_empty() || name.len() >= buf.len() || name.contains(&0) {
        return Err(StorageError::InvalidArgument);
    }

    if let Some(dst) = buf.get_mut(..name.len()) {
        dst.copy_from_slice(name);
    }
    if let Some(nul) = buf.get_mut(name.len()) {
        *nul = 0;
    }

    let cstr = core::ffi::CStr::from_bytes_with_nul(buf.get(..=name.len()).unwrap_or(&[]))
        .map_err(|_| StorageError::InvalidArgument)?;
    LeafName::from_cstr(cstr).ok_or(StorageError::InvalidArgument)
}

use crate::error::{CheckpointVerifyError, StorageError};
use crate::sector::{
    LogIdentity, SECTOR_BYTES, get_le_u16, get_le_u32, get_le_u64, put_le_u16, put_le_u32,
    put_le_u64,
};
use crate::wal::{RecordLog, read_chunk_at};

/// Magic header `"CRBYNCKP"` (`0x4352_4259_4E43_4B50`) for atomic checkpoints.
pub const CKPT_MAGIC: u64 = 0x4352_4259_4E43_4B50;

/// Fixed header size at offset `0..64` of every checkpoint file.
pub const CKPT_HEADER_BYTES: usize = 64;

/// Fixed trailer size at the end of the final `512 B` sector (`4 B` CRC32C + `4 B` sectors + `8 B` hash).
pub const CKPT_TRAILER_BYTES: usize = 16;

/// Maximum supported checkpoint size (`64 MiB`), bounding allocation and sector-count arithmetic.
pub const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;

/// Metadata embedded in the `64 B` header of an atomic checkpoint file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointHeader {
    pub identity: LogIdentity,
    pub lsn: u64,
    pub term: u64,
    pub wal_chain_hash: u64,
    pub payload_len: u64,
    pub format_version: u32,
}

const _: () = assert!(size_of::<CheckpointHeader>() <= 64);

/// Returns the total sector-aligned byte size required to store a checkpoint with `payload_len`
/// payload bytes, or `None` if `payload_len` exceeds [`MAX_CHECKPOINT_BYTES`].
#[must_use]
pub const fn checkpoint_total_bytes(payload_len: u64) -> Option<u64> {
    let Some(raw) = (CKPT_HEADER_BYTES as u64).checked_add(payload_len) else {
        return None;
    };

    let Some(with_trailer) = raw.checked_add(CKPT_TRAILER_BYTES as u64) else {
        return None;
    };

    let sec = SECTOR_BYTES as u64;
    let rem = with_trailer % sec;
    let aligned = if rem == 0 {
        with_trailer
    } else {
        let Some(a) = with_trailer.checked_add(sec - rem) else {
            return None;
        };

        a
    };

    if aligned > MAX_CHECKPOINT_BYTES {
        return None;
    }

    Some(aligned)
}

fn encode_header_bytes(header: &CheckpointHeader, dst: &mut [u8]) {
    put_le_u64(dst, 0, CKPT_MAGIC);
    put_le_u64(dst, 8, header.identity.cluster_id);
    put_le_u16(dst, 16, header.identity.node_id);
    put_le_u16(dst, 18, header.identity.shard_id);
    put_le_u32(dst, 20, header.identity.file_tag);
    put_le_u64(dst, 24, header.lsn);
    put_le_u64(dst, 32, header.term);
    put_le_u64(dst, 40, header.wal_chain_hash);
    put_le_u64(dst, 48, header.payload_len);
    put_le_u32(dst, 56, header.format_version);
    let hcrc = crc32c(dst.get(..60).unwrap_or(&[]));
    put_le_u32(dst, 60, hcrc);
}

/// Validates a `64 B` checkpoint header slice against `expected_identity`.
pub fn decode_checkpoint_header(
    raw: &[u8],
    expected_identity: LogIdentity,
) -> Result<(CheckpointHeader, u64), CheckpointVerifyError> {
    if raw.len() < CKPT_HEADER_BYTES {
        return Err(CheckpointVerifyError::Truncated);
    }

    if get_le_u64(raw, 0) != CKPT_MAGIC {
        return Err(CheckpointVerifyError::BadMagic);
    }

    let stored_hcrc = get_le_u32(raw, 60);
    let computed_hcrc = crc32c(raw.get(..60).unwrap_or(&[]));
    if stored_hcrc != computed_hcrc {
        return Err(CheckpointVerifyError::HeaderChecksumMismatch);
    }

    let identity = LogIdentity {
        cluster_id: get_le_u64(raw, 8),
        node_id: get_le_u16(raw, 16),
        shard_id: get_le_u16(raw, 18),
        file_tag: get_le_u32(raw, 20),
    };

    if identity != expected_identity {
        return Err(CheckpointVerifyError::MisdirectedIdentity);
    }

    let payload_len = get_le_u64(raw, 48);
    let Some(total_bytes) = checkpoint_total_bytes(payload_len) else {
        return Err(CheckpointVerifyError::InvalidLayout);
    };

    let hdr = CheckpointHeader {
        identity,
        lsn: get_le_u64(raw, 24),
        term: get_le_u64(raw, 32),
        wal_chain_hash: get_le_u64(raw, 40),
        payload_len,
        format_version: get_le_u32(raw, 56),
    };

    Ok((hdr, total_bytes))
}

/// Encodes a complete sector-aligned checkpoint (`header + payload + zero-pad + trailer`) into
/// `dst`, generating the payload in-place via `fill_payload(dst_payload_slice)` with zero
/// intermediate buffers.
#[allow(clippy::cast_possible_truncation)]
pub fn encode_checkpoint_with<F>(
    header: &CheckpointHeader,
    dst: &mut [u8],
    fill_payload: F,
) -> Result<usize, StorageError>
where
    F: FnOnce(&mut [u8]) -> Result<(), OsError>,
{
    let Some(total_u64) = checkpoint_total_bytes(header.payload_len) else {
        return Err(StorageError::PayloadTooLarge);
    };

    let total = total_u64 as usize;
    if dst.len() < total {
        return Err(StorageError::BufferTooSmall);
    }

    let out = dst.get_mut(..total).ok_or(StorageError::BufferTooSmall)?;
    encode_header_bytes(header, out);

    let payload_end = CKPT_HEADER_BYTES + (header.payload_len as usize);
    if let Some(p_dst) = out.get_mut(CKPT_HEADER_BYTES..payload_end) {
        fill_payload(p_dst).map_err(StorageError::Callback)?;
    }

    let trailer_off = total - CKPT_TRAILER_BYTES;
    if let Some(pad) = out.get_mut(payload_end..trailer_off) {
        pad.fill(0);
    }

    let body_crc = crc32c(out.get(..trailer_off).unwrap_or(&[]));
    let sector_count = (total / SECTOR_BYTES) as u32;
    put_le_u32(out, trailer_off, body_crc);
    put_le_u32(out, trailer_off + 4, sector_count);

    let chain = xxh3_64(out.get(..total - 8).unwrap_or(&[]));
    put_le_u64(out, total - 8, chain);
    Ok(total)
}

/// Encodes a complete sector-aligned checkpoint (`header + payload + zero-pad + trailer`) into
/// `dst`, returning the total encoded byte length.
pub fn encode_checkpoint_into(
    header: &CheckpointHeader,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, StorageError> {
    if payload.len() as u64 != header.payload_len {
        return Err(StorageError::InvalidArgument);
    }

    encode_checkpoint_with(header, dst, |p_dst| {
        p_dst.copy_from_slice(payload);
        Ok(())
    })
}

/// Verifies a complete in-memory checkpoint image and returns its header and zero-copy payload slice.
#[allow(clippy::cast_possible_truncation)]
pub fn verify_checkpoint_bytes(
    raw: &[u8],
    expected_identity: LogIdentity,
) -> Result<(CheckpointHeader, &[u8]), CheckpointVerifyError> {
    let (hdr, total_u64) = decode_checkpoint_header(raw, expected_identity)?;
    let total = total_u64 as usize;
    if raw.len() < total {
        return Err(CheckpointVerifyError::Truncated);
    }

    let img = raw.get(..total).ok_or(CheckpointVerifyError::Truncated)?;
    let trailer_off = total - CKPT_TRAILER_BYTES;
    let stored_crc = get_le_u32(img, trailer_off);
    let stored_sectors = get_le_u32(img, trailer_off + 4);
    let stored_chain = get_le_u64(img, total - 8);

    let total_sectors = total / SECTOR_BYTES;
    if stored_sectors != total_sectors as u32 {
        return Err(CheckpointVerifyError::InvalidLayout);
    }

    let computed_crc = crc32c(img.get(..trailer_off).unwrap_or(&[]));
    if stored_crc != computed_crc {
        return Err(CheckpointVerifyError::BodyChecksumMismatch);
    }

    let chain = xxh3_64(img.get(..total - 8).unwrap_or(&[]));
    if stored_chain != chain {
        return Err(CheckpointVerifyError::BodyChecksumMismatch);
    }

    let payload_end = CKPT_HEADER_BYTES + (hdr.payload_len as usize);
    let Some(payload) = img.get(CKPT_HEADER_BYTES..payload_end) else {
        return Err(CheckpointVerifyError::InvalidLayout);
    };

    Ok((hdr, payload))
}

/// Stateless atomic checkpoint operations over [`ShardCtx`] and a capability [`DirCap`].
#[derive(Debug, Clone, Copy)]
pub struct CheckpointStore;

impl CheckpointStore {
    /// Atomically writes `header` + `payload` to `dst_name` via `tmp_name` -> `fsync` ->
    /// `rename_at2` -> `fsync_dir`.
    ///
    /// Automatically streams in chunks when `total_bytes > buf.capacity()`.
    #[allow(clippy::too_many_arguments)]
    pub async fn write_atomic_bytes<'b>(
        ctx: ShardCtx<'b>,
        dir: &DirCap,
        tmp_name: &[u8],
        dst_name: &[u8],
        header: &CheckpointHeader,
        payload: &[u8],
        buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> (Result<usize, StorageError>, IoBuf<'b>) {
        if payload.len() as u64 != header.payload_len {
            return (Err(StorageError::InvalidArgument), buf);
        }

        Self::write_atomic_stream(
            ctx,
            dir,
            tmp_name,
            dst_name,
            header,
            buf,
            deadline,
            |off, dst| {
                #[allow(clippy::cast_possible_truncation)]
                let start = off as usize;
                let end = start + dst.len();
                let Some(src) = payload.get(start..end) else {
                    return Err(OsError::invalid_input());
                };

                dst.copy_from_slice(src);
                Ok(())
            },
        )
        .await
    }

    /// Atomically writes a checkpoint whose payload is generated on demand by
    /// `fill_payload(payload_offset, dst_slice)`, supporting checkpoints arbitrarily larger than
    /// `buf.capacity()` with zero additional arena allocations.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_possible_truncation
    )]
    pub async fn write_atomic_stream<'b, F>(
        ctx: ShardCtx<'b>,
        dir: &DirCap,
        tmp_name: &[u8],
        dst_name: &[u8],
        header: &CheckpointHeader,
        mut buf: IoBuf<'b>,
        deadline: Option<Deadline>,
        mut fill_payload: F,
    ) -> (Result<usize, StorageError>, IoBuf<'b>)
    where
        F: FnMut(u64, &mut [u8]) -> Result<(), OsError>,
    {
        if buf.capacity() < SECTOR_BYTES {
            return (Err(StorageError::BufferTooSmall), buf);
        }

        let Some(total_u64) = checkpoint_total_bytes(header.payload_len) else {
            return (Err(StorageError::PayloadTooLarge), buf);
        };

        let total = total_u64 as usize;

        let how = OpenHow::new(
            OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC | OpenFlags::CLOEXEC,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));

        let (open_res, b1) = ctx
            .open_file_at(dir, tmp_name, how, None, buf, deadline)
            .await;
        buf = b1;
        let tmp_file = match open_res {
            Ok(f) => f,
            Err(e) => return (Err(StorageError::Io(e)), buf),
        };

        let total_sectors = total / SECTOR_BYTES;
        let sectors_per_chunk = (buf.capacity() / SECTOR_BYTES).max(1);
        let payload_end_abs = (CKPT_HEADER_BYTES as u64) + header.payload_len;
        let trailer_off_abs = (total - CKPT_TRAILER_BYTES) as u64;

        let mut crc = Crc32c::new();
        let mut hasher = Xxh3Hasher64::new();
        let mut chunk_start = 0usize;

        while chunk_start < total_sectors {
            let chunk_end = (chunk_start + sectors_per_chunk).min(total_sectors);
            let chunk_bytes = (chunk_end - chunk_start) * SECTOR_BYTES;

            buf.clear();
            if buf.resize_zeroed(chunk_bytes).is_err() {
                let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                return (Err(StorageError::BufferTooSmall), buf);
            }

            let slice = buf.as_mut_slice();

            for s_idx in chunk_start..chunk_end {
                let rel_base = (s_idx - chunk_start) * SECTOR_BYTES;
                let sec_abs_start = (s_idx * SECTOR_BYTES) as u64;
                let sec_abs_end = sec_abs_start + (SECTOR_BYTES as u64);

                let Some(sec) = slice.get_mut(rel_base..rel_base + SECTOR_BYTES) else {
                    let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                    return (Err(StorageError::BufferTooSmall), buf);
                };

                if s_idx == 0 {
                    encode_header_bytes(header, sec);
                }

                // Fill payload bytes intersecting this sector.
                let p_abs_lo = sec_abs_start.max(CKPT_HEADER_BYTES as u64);
                let p_abs_hi = sec_abs_end.min(payload_end_abs);
                if p_abs_lo < p_abs_hi {
                    let in_sec_lo = (p_abs_lo - sec_abs_start) as usize;
                    let in_sec_hi = (p_abs_hi - sec_abs_start) as usize;
                    let payload_off = p_abs_lo - (CKPT_HEADER_BYTES as u64);

                    if let Some(p_dst) = sec.get_mut(in_sec_lo..in_sec_hi)
                        && let Err(e) = fill_payload(payload_off, p_dst)
                    {
                        let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                        return (Err(StorageError::Callback(e)), buf);
                    }
                }

                if s_idx + 1 < total_sectors {
                    crc.update(sec);
                    hasher.update(sec);
                } else {
                    let in_sec_trailer = (trailer_off_abs - sec_abs_start) as usize;
                    crc.update(sec.get(..in_sec_trailer).unwrap_or(&[]));
                    let final_crc = crc.finalize();
                    put_le_u32(sec, in_sec_trailer, final_crc);
                    put_le_u32(sec, in_sec_trailer + 4, total_sectors as u32);
                    hasher.update(sec.get(..504).unwrap_or(&[]));
                    put_le_u64(sec, 504, hasher.finalize());
                }
            }

            let file_off = (chunk_start * SECTOR_BYTES) as u64;
            let (w_res, b_next) = ctx.write_all_at(&tmp_file, file_off, buf, deadline).await;
            buf = b_next;

            if let Err(e) = w_res {
                let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                return (Err(StorageError::Io(e.err)), buf);
            }

            chunk_start = chunk_end;
        }

        if let Err(e) = ctx.fsync(&tmp_file, false, deadline).await {
            let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
            return (Err(StorageError::Io(e)), buf);
        }

        let _ = ctx.close_raw(tmp_file.into_raw(), None).await;

        let mut tmp_leaf_buf = [0u8; 256];
        let mut dst_leaf_buf = [0u8; 256];
        let tmp_leaf = match leaf_from_bytes(tmp_name, &mut tmp_leaf_buf) {
            Ok(l) => l,
            Err(e) => return (Err(e), buf),
        };
        let dst_leaf = match leaf_from_bytes(dst_name, &mut dst_leaf_buf) {
            Ok(l) => l,
            Err(e) => return (Err(e), buf),
        };

        let (ren_res, b2) = ctx
            .rename_at(
                dir,
                tmp_leaf,
                dir,
                dst_leaf,
                RenameFlags::NONE,
                buf,
                deadline,
            )
            .await;
        buf = b2;
        if let Err(e) = ren_res {
            return (Err(StorageError::Io(e)), buf);
        }

        if let Err(e) = ctx.fsync_dir(dir, deadline).await {
            return (Err(StorageError::Io(e)), buf);
        }

        (Ok(total), buf)
    }

    /// Atomically persists a pre-encoded checkpoint image already sitting in `buf`
    /// (`tmp_name` -> `write_all_at` -> `fsync(false)` -> `rename_at2` -> `fsync_dir`).
    pub async fn write_preencoded_atomic<'b>(
        ctx: ShardCtx<'b>,
        dir: &DirCap,
        tmp_name: &[u8],
        dst_name: &[u8],
        mut buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> (Result<(), StorageError>, IoBuf<'b>) {
        let how = OpenHow::new(
            OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC | OpenFlags::CLOEXEC,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));

        let (open_res, b1) = ctx
            .open_file_at(dir, tmp_name, how, None, buf, deadline)
            .await;
        buf = b1;
        let tmp_file = match open_res {
            Ok(f) => f,
            Err(e) => return (Err(StorageError::Io(e)), buf),
        };

        let (w_res, b2) = ctx.write_all_at(&tmp_file, 0, buf, deadline).await;
        buf = b2;
        if let Err(e) = w_res {
            let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
            return (Err(StorageError::Io(e.err)), buf);
        }

        if let Err(e) = ctx.fsync(&tmp_file, false, deadline).await {
            let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
            return (Err(StorageError::Io(e)), buf);
        }

        let _ = ctx.close_raw(tmp_file.into_raw(), None).await;

        let mut tmp_leaf_buf = [0u8; 256];
        let mut dst_leaf_buf = [0u8; 256];
        let tmp_leaf = match leaf_from_bytes(tmp_name, &mut tmp_leaf_buf) {
            Ok(l) => l,
            Err(e) => return (Err(e), buf),
        };
        let dst_leaf = match leaf_from_bytes(dst_name, &mut dst_leaf_buf) {
            Ok(l) => l,
            Err(e) => return (Err(e), buf),
        };

        let (ren_res, b3) = ctx
            .rename_at(
                dir,
                tmp_leaf,
                dir,
                dst_leaf,
                RenameFlags::NONE,
                buf,
                deadline,
            )
            .await;
        buf = b3;
        if let Err(e) = ren_res {
            return (Err(StorageError::Io(e)), buf);
        }

        if let Err(e) = ctx.fsync_dir(dir, deadline).await {
            return (Err(StorageError::Io(e)), buf);
        }

        (Ok(()), buf)
    }

    /// Loads and verifies `dst_name` against `expected_identity`.
    ///
    /// - Returns `Ok(None)` if `dst_name` does not exist (`ENOENT`).
    /// - Verifies header CRC32C, identity, full-file CRC32C, and sector-chained 64-bit digest
    ///   **before** invoking `on_payload_chunk(payload_offset, chunk)`.
    /// - Uses a fast single-read path when `total_bytes <= buf.capacity()`, and automatically
    ///   falls back to a two-pass streaming path for larger checkpoints with zero extra memory.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_possible_truncation
    )]
    pub async fn load_verified<'b, F>(
        ctx: ShardCtx<'b>,
        dir: &DirCap,
        dst_name: &[u8],
        expected_identity: LogIdentity,
        mut buf: IoBuf<'b>,
        deadline: Option<Deadline>,
        mut on_payload_chunk: F,
    ) -> (Result<Option<CheckpointHeader>, StorageError>, IoBuf<'b>)
    where
        F: FnMut(u64, &[u8]) -> Result<(), OsError>,
    {
        if buf.capacity() < SECTOR_BYTES {
            return (Err(StorageError::BufferTooSmall), buf);
        }

        let rd_how = OpenHow::read_only();
        let (open_res, b1) = ctx
            .open_file_at(dir, dst_name, rd_how, None, buf, deadline)
            .await;
        buf = b1;

        let ck_file = match open_res {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return (Ok(None), buf),
            Err(e) => return (Err(StorageError::Io(e)), buf),
        };

        let max_chunk_bytes = (buf.capacity() / SECTOR_BYTES) * SECTOR_BYTES;
        let (r0, b2) = read_chunk_at(ctx, &ck_file, 0, buf, max_chunk_bytes, deadline).await;
        buf = b2;

        let first_len = match r0 {
            Ok(n) if n >= SECTOR_BYTES => n,
            Ok(_) => {
                let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                return (
                    Err(StorageError::Checkpoint(CheckpointVerifyError::Truncated)),
                    buf,
                );
            }
            Err(e) => {
                let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                return (Err(StorageError::Io(e)), buf);
            }
        };

        let (hdr, total_u64) = match decode_checkpoint_header(buf.as_slice(), expected_identity) {
            Ok(v) => v,
            Err(e) => {
                let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                return (Err(StorageError::Checkpoint(e)), buf);
            }
        };

        let total = total_u64 as usize;

        // Fast single-pass path when the entire checkpoint was already read into `buf`.
        if first_len >= total {
            let _ = ctx.close_raw(ck_file.into_raw(), None).await;
            let payload = match verify_checkpoint_bytes(
                buf.as_slice().get(..total).unwrap_or(&[]),
                expected_identity,
            ) {
                Ok((_, p)) => p,
                Err(e) => return (Err(StorageError::Checkpoint(e)), buf),
            };

            if !payload.is_empty()
                && let Err(e) = on_payload_chunk(0, payload)
            {
                return (Err(StorageError::Callback(e)), buf);
            }

            return (Ok(Some(hdr)), buf);
        }

        // Two-pass streaming path for checkpoints larger than `buf.capacity()` (or short first read).
        let total_sectors = total / SECTOR_BYTES;
        let mut crc = Crc32c::new();
        let mut hasher = Xxh3Hasher64::new();
        let mut file_off = 0u64;
        let mut s_idx = 0usize;
        let mut have_len = first_len;

        // Pass 1: Verify complete CRC32C and sector-chained XXH3 without mutating caller state.
        loop {
            let mut pos = 0usize;
            while pos + SECTOR_BYTES <= have_len && s_idx < total_sectors {
                let Some(sec) = buf.as_slice().get(pos..pos + SECTOR_BYTES) else {
                    let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                    return (
                        Err(StorageError::Checkpoint(CheckpointVerifyError::Truncated)),
                        buf,
                    );
                };

                if s_idx + 1 < total_sectors {
                    crc.update(sec);
                    hasher.update(sec);
                } else {
                    let in_sec_trailer = SECTOR_BYTES - CKPT_TRAILER_BYTES;
                    crc.update(sec.get(..in_sec_trailer).unwrap_or(&[]));
                    let stored_crc = get_le_u32(sec, in_sec_trailer);
                    let stored_sectors = get_le_u32(sec, in_sec_trailer + 4);
                    let stored_chain = get_le_u64(sec, 504);

                    if stored_sectors != total_sectors as u32 {
                        let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                        return (
                            Err(StorageError::Checkpoint(
                                CheckpointVerifyError::InvalidLayout,
                            )),
                            buf,
                        );
                    }

                    if stored_crc != crc.finalize() {
                        let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                        return (
                            Err(StorageError::Checkpoint(
                                CheckpointVerifyError::BodyChecksumMismatch,
                            )),
                            buf,
                        );
                    }

                    hasher.update(sec.get(..504).unwrap_or(&[]));
                    if stored_chain != hasher.finalize() {
                        let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                        return (
                            Err(StorageError::Checkpoint(
                                CheckpointVerifyError::BodyChecksumMismatch,
                            )),
                            buf,
                        );
                    }
                }

                s_idx += 1;
                pos += SECTOR_BYTES;
                file_off += SECTOR_BYTES as u64;
            }

            if s_idx >= total_sectors {
                break;
            }

            let remaining = (total_sectors - s_idx) * SECTOR_BYTES;
            let want = remaining.min(max_chunk_bytes);
            let (rn, bn) = read_chunk_at(ctx, &ck_file, file_off, buf, want, deadline).await;
            buf = bn;

            have_len = match rn {
                Ok(n) if n >= SECTOR_BYTES => n,
                Ok(_) => {
                    let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                    return (
                        Err(StorageError::Checkpoint(CheckpointVerifyError::Truncated)),
                        buf,
                    );
                }
                Err(e) => {
                    let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                    return (Err(StorageError::Io(e)), buf);
                }
            };
        }

        // Pass 2: Verified! Stream payload chunks to caller.
        let payload_end_abs = (CKPT_HEADER_BYTES as u64) + hdr.payload_len;
        let mut p_file_off = 0u64;
        while p_file_off < payload_end_abs {
            let rem_bytes = (payload_end_abs - p_file_off) as usize;
            let want = rem_bytes.div_ceil(SECTOR_BYTES) * SECTOR_BYTES;
            let want_clamped = want.min(max_chunk_bytes);
            let (rn, bn) =
                read_chunk_at(ctx, &ck_file, p_file_off, buf, want_clamped, deadline).await;
            buf = bn;

            let got = match rn {
                Ok(n) if n > 0 => n,
                Ok(_) => {
                    let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                    return (
                        Err(StorageError::Checkpoint(CheckpointVerifyError::Truncated)),
                        buf,
                    );
                }
                Err(e) => {
                    let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                    return (Err(StorageError::Io(e)), buf);
                }
            };

            let chunk_start_abs = p_file_off;
            let chunk_end_abs = p_file_off + (got as u64);
            let lo = chunk_start_abs.max(CKPT_HEADER_BYTES as u64);
            let hi = chunk_end_abs.min(payload_end_abs);

            if lo < hi {
                let rel_lo = (lo - chunk_start_abs) as usize;
                let rel_hi = (hi - chunk_start_abs) as usize;
                let payload_off = lo - (CKPT_HEADER_BYTES as u64);

                if let Some(chunk) = buf.as_slice().get(rel_lo..rel_hi)
                    && let Err(e) = on_payload_chunk(payload_off, chunk)
                {
                    let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                    return (Err(StorageError::Callback(e)), buf);
                }
            }

            p_file_off = chunk_end_abs;
        }

        let _ = ctx.close_raw(ck_file.into_raw(), None).await;
        (Ok(Some(hdr)), buf)
    }

    /// Durably removes `dst_name` (`unlink_at` + `fsync_dir`), ignoring `NotFound`.
    pub async fn remove_durable<'b>(
        ctx: ShardCtx<'b>,
        dir: &DirCap,
        dst_name: &[u8],
        mut buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> (Result<(), StorageError>, IoBuf<'b>) {
        let mut dst_leaf_buf = [0u8; 256];
        let dst_leaf = match leaf_from_bytes(dst_name, &mut dst_leaf_buf) {
            Ok(l) => l,
            Err(e) => return (Err(e), buf),
        };

        let (u_res, b1) = ctx
            .unlink_at(dir, dst_leaf, UnlinkFlags::NONE, buf, deadline)
            .await;
        buf = b1;
        match u_res {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return (Err(StorageError::Io(e)), buf),
        }

        if let Err(e) = ctx.fsync_dir(dir, deadline).await {
            return (Err(StorageError::Io(e)), buf);
        }

        (Ok(()), buf)
    }
}

/// Crash-safe log compaction: atomically persists a checkpoint (`tmp` -> `fsync` -> `rename_at`
/// -> `fsync_dir`) and **only then** resets `wal` to byte offset `0` anchored at
/// `(header.lsn, header.wal_chain_hash)`.
#[allow(clippy::too_many_arguments)]
pub async fn compact_wal_with_checkpoint<'b, F>(
    ctx: ShardCtx<'b>,
    dir: &DirCap,
    wal: &mut RecordLog<'_>,
    tmp_name: &[u8],
    dst_name: &[u8],
    header: &CheckpointHeader,
    mut buf: IoBuf<'b>,
    deadline: Option<Deadline>,
    fill_payload: F,
) -> (Result<usize, StorageError>, IoBuf<'b>)
where
    F: FnMut(u64, &mut [u8]) -> Result<(), OsError>,
{
    let (ck_res, b1) = CheckpointStore::write_atomic_stream(
        ctx,
        dir,
        tmp_name,
        dst_name,
        header,
        buf,
        deadline,
        fill_payload,
    )
    .await;
    buf = b1;
    let total_bytes = match ck_res {
        Ok(n) => n,
        Err(e) => return (Err(e), buf),
    };

    if let Err(e) = wal
        .compact_reset(ctx, header.lsn, header.wal_chain_hash, deadline)
        .await
    {
        return (Err(e), buf);
    }

    (Ok(total_bytes), buf)
}
