//! Sector-aligned (`512 B`), CRC32C-checksummed, hash-chained WAL sector codec.
//!
//! Layout (`512` bytes total):
//! - `0..64`: Fixed little-endian header (`magic`, `identity`, `byte_offset`, `term`, `lsn`,
//!   `prev_hash`, `payload_len`, `flags`, `user_tag`).
//! - `64..492`: Inline payload (`0..=428` bytes), zero-padded to byte `492`.
//! - `492..500`: Tail canary sentinel (`lsn ^ 0xA5A5_5A5A_F0F0_0F0F`) to catch partial tears.
//! - `500..504`: Hardware-accelerated `CRC32C` over bytes `0..500`.
//! - `504..512`: `XXH3-64` digest over bytes `0..504` (serves as `prev_hash` for the next sector).

use carbyne_hash::{crc32c, xxh3_64};

use crate::error::{SectorVerifyError, StorageError};

/// Hardware sector size (`512` bytes) for WAL records and checkpoint alignment.
pub const SECTOR_BYTES: usize = 512;

/// Fixed header size at the start of every WAL sector (`64` bytes, one cache line).
pub const SECTOR_HEADER_BYTES: usize = 64;

/// Fixed trailer size at the end of every WAL sector (`8 B` sentinel + `4 B` CRC32C + `8 B` hash).
pub const SECTOR_TRAILER_BYTES: usize = 20;

/// Maximum inline payload bytes carried in a single `512 B` WAL sector (`428` bytes).
pub const MAX_SECTOR_PAYLOAD: usize = SECTOR_BYTES - SECTOR_HEADER_BYTES - SECTOR_TRAILER_BYTES;

/// Magic header `"CRBYNWAL"` (`0x4352_4259_4E57_414C`).
pub const LOG_MAGIC: u64 = 0x4352_4259_4E57_414C;

/// Initial hash-chain anchor seed for WAL sector 0 (`LSN 1`).
pub const GENESIS_CHAIN_HASH: u64 = 0x9E37_79B9_7F4A_7C15;

/// Tail sentinel XOR mask stamped at bytes `492..500` of every sector.
pub const TAIL_SENTINEL_MASK: u64 = 0xA5A5_5A5A_F0F0_0F0F;

const SENTINEL_OFF: usize = 492;
const CRC32C_OFF: usize = 500;
const HASH_OFF: usize = 504;

const _: () = assert!(SECTOR_HEADER_BYTES + MAX_SECTOR_PAYLOAD + SECTOR_TRAILER_BYTES == 512);
const _: () = assert!(SENTINEL_OFF == SECTOR_HEADER_BYTES + MAX_SECTOR_PAYLOAD);
const _: () = assert!(CRC32C_OFF == SENTINEL_OFF + 8);
const _: () = assert!(HASH_OFF == CRC32C_OFF + 4);
const _: () = assert!(HASH_OFF + 8 == SECTOR_BYTES);

/// Explicit storage identity embedded in every WAL sector and checkpoint header to detect
/// misdirected writes across clusters, nodes, shards, or files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LogIdentity {
    pub cluster_id: u64,
    pub node_id: u16,
    pub shard_id: u16,
    pub file_tag: u32,
}

impl LogIdentity {
    /// Constructs a new [`LogIdentity`].
    #[must_use]
    #[inline]
    pub const fn new(cluster_id: u64, node_id: u16, shard_id: u16, file_tag: u32) -> Self {
        Self {
            cluster_id,
            node_id,
            shard_id,
            file_tag,
        }
    }

    /// Constructs a new [`LogIdentity`] using a typed [`carbyne_sys::ShardId`].
    #[must_use]
    #[inline]
    pub const fn for_shard(
        cluster_id: u64,
        node_id: u16,
        shard: carbyne_sys::ShardId,
        file_tag: u32,
    ) -> Self {
        Self::new(cluster_id, node_id, shard.as_u16(), file_tag)
    }

    /// Returns the typed [`carbyne_sys::ShardId`].
    #[must_use]
    #[inline]
    pub const fn shard(self) -> carbyne_sys::ShardId {
        carbyne_sys::ShardId::new(self.shard_id)
    }
}

/// Decoded `64 B` header of a single `512 B` WAL sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    pub identity: LogIdentity,
    pub byte_offset: u64,
    pub term: u64,
    pub lsn: u64,
    pub prev_hash: u64,
    pub payload_len: u16,
    pub flags: u16,
    pub user_tag: u32,
}

const _: () = assert!(size_of::<LogIdentity>() <= 16);
const _: () = assert!(size_of::<RecordHeader>() <= 64);

/// Zero-copy view of a verified `512 B` WAL sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordRef<'a> {
    pub header: RecordHeader,
    pub payload: &'a [u8],
    pub crc32c: u32,
    pub record_hash: u64,
}

#[inline]
pub(crate) fn put_le_u16(dst: &mut [u8], off: usize, v: u16) {
    if let Some(s) = dst.get_mut(off..off + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

#[inline]
pub(crate) fn put_le_u32(dst: &mut [u8], off: usize, v: u32) {
    if let Some(s) = dst.get_mut(off..off + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

#[inline]
pub(crate) fn put_le_u64(dst: &mut [u8], off: usize, v: u64) {
    if let Some(s) = dst.get_mut(off..off + 8) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

#[inline]
pub(crate) fn get_le_u16(src: &[u8], off: usize) -> u16 {
    let mut b = [0u8; 2];
    if let Some(s) = src.get(off..off + 2) {
        b.copy_from_slice(s);
    }

    u16::from_le_bytes(b)
}

#[inline]
pub(crate) fn get_le_u32(src: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    if let Some(s) = src.get(off..off + 4) {
        b.copy_from_slice(s);
    }

    u32::from_le_bytes(b)
}

#[inline]
pub(crate) fn get_le_u64(src: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    if let Some(s) = src.get(off..off + 8) {
        b.copy_from_slice(s);
    }

    u64::from_le_bytes(b)
}

/// Fast word-wise all-zero check for `512 B` sectors.
#[inline]
pub(crate) fn is_all_zero_sector(raw: &[u8; SECTOR_BYTES]) -> bool {
    let mut acc = 0u64;
    for &chunk in raw.as_chunks::<8>().0 {
        acc |= u64::from_le_bytes(chunk);
    }

    acc == 0
}

/// Encodes `header` and `payload` into `dst[..512]`, returning `(crc32c, record_hash)`.
///
/// The returned `record_hash` is the `prev_hash` anchor for the immediately following sector.
#[allow(clippy::cast_possible_truncation)]
pub fn encode_sector(
    header: &RecordHeader,
    payload: &[u8],
    dst: &mut [u8; SECTOR_BYTES],
) -> Result<(u32, u64), StorageError> {
    encode_sector_into_slice(header, payload, dst)
}

/// Encodes `header` and `payload` directly into the first `512` bytes of `dst` (e.g. an `IoBuf`),
/// avoiding an intermediate stack sector copy.
#[allow(clippy::cast_possible_truncation)]
pub fn encode_sector_into_slice(
    header: &RecordHeader,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<(u32, u64), StorageError> {
    if payload.len() > MAX_SECTOR_PAYLOAD {
        return Err(StorageError::PayloadTooLarge);
    }

    let Some(sec) = dst.get_mut(..SECTOR_BYTES) else {
        return Err(StorageError::BufferTooSmall);
    };

    let payload_len = payload.len() as u16;

    put_le_u64(sec, 0, LOG_MAGIC);
    put_le_u64(sec, 8, header.identity.cluster_id);
    put_le_u16(sec, 16, header.identity.node_id);
    put_le_u16(sec, 18, header.identity.shard_id);
    put_le_u32(sec, 20, header.identity.file_tag);
    put_le_u64(sec, 24, header.byte_offset);
    put_le_u64(sec, 32, header.term);
    put_le_u64(sec, 40, header.lsn);
    put_le_u64(sec, 48, header.prev_hash);
    put_le_u16(sec, 56, payload_len);
    put_le_u16(sec, 58, header.flags);
    put_le_u32(sec, 60, header.user_tag);

    let payload_end = SECTOR_HEADER_BYTES + payload.len();
    if let Some(p_dst) = sec.get_mut(SECTOR_HEADER_BYTES..payload_end) {
        p_dst.copy_from_slice(payload);
    }

    if let Some(pad_dst) = sec.get_mut(payload_end..SENTINEL_OFF) {
        pad_dst.fill(0);
    }

    put_le_u64(sec, SENTINEL_OFF, header.lsn ^ TAIL_SENTINEL_MASK);
    let crc = crc32c(sec.get(..CRC32C_OFF).unwrap_or(&[]));
    put_le_u32(sec, CRC32C_OFF, crc);
    let rec_hash = xxh3_64(sec.get(..HASH_OFF).unwrap_or(&[]));
    put_le_u64(sec, HASH_OFF, rec_hash);
    Ok((crc, rec_hash))
}

/// Encodes `header` and a caller-filled payload directly into the first `512` bytes of `dst`.
#[allow(clippy::cast_possible_truncation)]
pub fn encode_sector_with_into_slice<F>(
    header: &RecordHeader,
    payload_len: usize,
    dst: &mut [u8],
    fill_payload: F,
) -> Result<(u32, u64), StorageError>
where
    F: FnOnce(&mut [u8]),
{
    if payload_len > MAX_SECTOR_PAYLOAD {
        return Err(StorageError::PayloadTooLarge);
    }

    let Some(sec) = dst.get_mut(..SECTOR_BYTES) else {
        return Err(StorageError::BufferTooSmall);
    };

    put_le_u64(sec, 0, LOG_MAGIC);
    put_le_u64(sec, 8, header.identity.cluster_id);
    put_le_u16(sec, 16, header.identity.node_id);
    put_le_u16(sec, 18, header.identity.shard_id);
    put_le_u32(sec, 20, header.identity.file_tag);
    put_le_u64(sec, 24, header.byte_offset);
    put_le_u64(sec, 32, header.term);
    put_le_u64(sec, 40, header.lsn);
    put_le_u64(sec, 48, header.prev_hash);
    put_le_u16(sec, 56, payload_len as u16);
    put_le_u16(sec, 58, header.flags);
    put_le_u32(sec, 60, header.user_tag);

    let payload_end = SECTOR_HEADER_BYTES + payload_len;
    if let Some(p_dst) = sec.get_mut(SECTOR_HEADER_BYTES..payload_end) {
        fill_payload(p_dst);
    }

    if let Some(pad_dst) = sec.get_mut(payload_end..SENTINEL_OFF) {
        pad_dst.fill(0);
    }

    put_le_u64(sec, SENTINEL_OFF, header.lsn ^ TAIL_SENTINEL_MASK);
    let crc = crc32c(sec.get(..CRC32C_OFF).unwrap_or(&[]));
    put_le_u32(sec, CRC32C_OFF, crc);
    let rec_hash = xxh3_64(sec.get(..HASH_OFF).unwrap_or(&[]));
    put_le_u64(sec, HASH_OFF, rec_hash);
    Ok((crc, rec_hash))
}

/// Decodes and strictly validates a `512 B` WAL sector against expected identity, offset, LSN,
/// and hash-chain predecessor.
pub fn decode_sector(
    raw: &[u8; SECTOR_BYTES],
    expected_identity: LogIdentity,
    expected_offset: u64,
    expected_lsn: u64,
    expected_prev_hash: u64,
) -> Result<RecordRef<'_>, SectorVerifyError> {
    let magic = get_le_u64(raw, 0);
    if magic != LOG_MAGIC {
        if is_all_zero_sector(raw) {
            return Err(SectorVerifyError::ZeroTail);
        }

        return Err(SectorVerifyError::BadMagic);
    }

    let lsn = get_le_u64(raw, 40);
    let sentinel = get_le_u64(raw, SENTINEL_OFF);
    if sentinel != (lsn ^ TAIL_SENTINEL_MASK) {
        return Err(SectorVerifyError::ChecksumMismatch);
    }

    let stored_crc = get_le_u32(raw, CRC32C_OFF);
    let computed_crc = crc32c(raw.get(..CRC32C_OFF).unwrap_or(&[]));
    if stored_crc != computed_crc {
        return Err(SectorVerifyError::ChecksumMismatch);
    }

    let stored_hash = get_le_u64(raw, HASH_OFF);
    let computed_hash = xxh3_64(raw.get(..HASH_OFF).unwrap_or(&[]));
    if stored_hash != computed_hash {
        return Err(SectorVerifyError::ChecksumMismatch);
    }

    let identity = LogIdentity {
        cluster_id: get_le_u64(raw, 8),
        node_id: get_le_u16(raw, 16),
        shard_id: get_le_u16(raw, 18),
        file_tag: get_le_u32(raw, 20),
    };

    if identity != expected_identity {
        return Err(SectorVerifyError::MisdirectedIdentity);
    }

    let byte_offset = get_le_u64(raw, 24);
    if byte_offset != expected_offset {
        return Err(SectorVerifyError::MisdirectedOffset);
    }

    let prev_hash = get_le_u64(raw, 48);
    if lsn != expected_lsn || prev_hash != expected_prev_hash {
        return Err(SectorVerifyError::BrokenHashChain);
    }

    let payload_len = get_le_u16(raw, 56);
    if usize::from(payload_len) > MAX_SECTOR_PAYLOAD {
        return Err(SectorVerifyError::InvalidFields);
    }

    let payload_end = SECTOR_HEADER_BYTES + usize::from(payload_len);
    let Some(payload) = raw.get(SECTOR_HEADER_BYTES..payload_end) else {
        return Err(SectorVerifyError::InvalidFields);
    };

    Ok(RecordRef {
        header: RecordHeader {
            identity,
            byte_offset,
            term: get_le_u64(raw, 32),
            lsn,
            prev_hash,
            payload_len,
            flags: get_le_u16(raw, 58),
            user_tag: get_le_u32(raw, 60),
        },
        payload,
        crc32c: stored_crc,
        record_hash: stored_hash,
    })
}

/// Checks whether `raw` is a valid sector for `expected_identity` with `lsn > min_lsn`.
///
/// Used during crash recovery to distinguish a power-loss torn tail from mid-log corruption
/// preceding valid later records.
#[must_use]
pub fn is_valid_later_sector(
    raw: &[u8; SECTOR_BYTES],
    expected_identity: LogIdentity,
    min_lsn: u64,
) -> bool {
    if get_le_u64(raw, 0) != LOG_MAGIC {
        return false;
    }

    let lsn = get_le_u64(raw, 40);
    if lsn <= min_lsn {
        return false;
    }

    if get_le_u64(raw, SENTINEL_OFF) != (lsn ^ TAIL_SENTINEL_MASK) {
        return false;
    }

    let stored_crc = get_le_u32(raw, CRC32C_OFF);
    if stored_crc != crc32c(raw.get(..CRC32C_OFF).unwrap_or(&[])) {
        return false;
    }

    let stored_hash = get_le_u64(raw, HASH_OFF);
    if stored_hash != xxh3_64(raw.get(..HASH_OFF).unwrap_or(&[])) {
        return false;
    }

    let identity = LogIdentity {
        cluster_id: get_le_u64(raw, 8),
        node_id: get_le_u16(raw, 16),
        shard_id: get_le_u16(raw, 18),
        file_tag: get_le_u32(raw, 20),
    };

    identity == expected_identity && usize::from(get_le_u16(raw, 56)) <= MAX_SECTOR_PAYLOAD
}

/// Peeks at `(magic, lsn, prev_hash)` from raw sector 0 to detect whether a WAL starts at
/// genesis (`lsn == 1`), an older uncompacted segment (`1 < lsn <= snap_lsn`), or a freshly
/// compacted segment (`lsn == snap_lsn + 1`).
#[must_use]
#[inline]
pub(crate) fn peek_sector_anchor(raw: &[u8; SECTOR_BYTES]) -> (u64, u64, u64) {
    (get_le_u64(raw, 0), get_le_u64(raw, 40), get_le_u64(raw, 48))
}
