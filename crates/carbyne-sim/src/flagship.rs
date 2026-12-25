#![forbid(unsafe_code)]
#![allow(clippy::future_not_send)]

//! Flagship Milestone 8.2 reference storage, RPC, and replication components shared between
//! `SimEngine` deterministic simulation and multi-core `ShardedRuntime` execution:
//!
//! 1. Sector-aligned write-ahead log (`WalRecord`, `ShardWalEngine`) and state machine (`KvStateMachine`):
//!    - `512 B` records embedding `(magic, cluster_id, node_id, shard_id, file_tag, byte_offset,
//!      term, lsn, prev_checksum, payload, checksum)` to detect torn writes, bitrot, dropped
//!      sectors, and misdirected I/O.
//!    - Parent `DirCap` `fsync` after file creation and atomic checkpoint `rename_at2`.
//!    - Full-payload `write_all_at` and `fdatasync` before replication vote or commit.
//!    - Crash recovery scanning sector chains, truncating torn tails, and rejecting mid-log corruption.
//!
//! 2. Dual-protocol binary (`RRPC`) and HTTP/1.1 sharded RPC codec, router, and client:
//!    - Stream framing tolerant of arbitrary `1 B` TCP splits and coalesced pipelines.
//!    - Zero-copy `ForeignIoBuf` cross-shard forwarding with generational `SlotKey` correlation,
//!      `Semaphore` admission control, and `Gate` drain.
//!
//! 3. Multi-node, multi-shard quorum replication and swarm workload (`run_flagship_seed`):
//!    - Majority-quorum `Prepare -> WAL fdatasync -> Vote -> Commit` with 64-bit `term` fencing.
//!    - Linearizability verification under faults and post-heal state convergence across crashes.

use core::cell::RefCell;
use core::fmt::Write as _;

use carbyne_alloc::{Align, AllocError, Arena};
use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::{CapError, FixedTable, SlotKey, SlotMap};
use carbyne_http::{
    BodyFraming, H1ParseStatus, Headers, HttpLimits, Method, StatusCode, Version,
    encode_request_head, encode_response_head, parse_request_head, parse_response_head,
};
use carbyne_io::{DirCap, ForeignIoBuf, IoBuf, IoPool, ShardId, TcpConn, TcpListenerCap};
use carbyne_net::SocketAddr;
use carbyne_rand::{Rng, Seed};
use carbyne_runtime::ShardCtx;
use carbyne_runtime::sync::{Gate, Semaphore};
use carbyne_storage::{
    CheckpointHeader, CheckpointStore, LogIdentity, RecordHeader, RecordLog, SyncMode,
    WalRecoveryAnchor, checkpoint_total_bytes, compact_wal_with_checkpoint, decode_sector,
    encode_checkpoint_with, encode_sector, verify_checkpoint_bytes,
};
use carbyne_sys::{ErrorKind, OsError};

#[inline]
const fn sim_err(kind: ErrorKind) -> OsError {
    OsError::from_sim(kind)
}
use carbyne_time::{Deadline, Duration};

use super::cluster::{RunOutcome, SimConfig, SimEngine};
use super::fault::{FaultFilter, SwarmProfile};
use super::net::{LinkState, SimNetConfig};
use super::smp::SimSmp;
use super::storage::SimStorageConfig;
use super::swarm::{SingleSeedRun, SwarmFailure};

/// Magic header `"CRBYNCKP"` (`0x4352_4259_4E43_4B50`) for atomic checkpoints.
pub use carbyne_storage::CKPT_MAGIC;
/// Initial hash-chain anchor seed for WAL sector 0 (`LSN 1`).
pub use carbyne_storage::GENESIS_CHAIN_HASH as GENESIS_CHAIN_SEED;
/// Magic header `"CRBYNWAL"` (`0x4352_4259_4E57_414C`).
pub use carbyne_storage::LOG_MAGIC as WAL_MAGIC;
/// Hardware sector size (`512` bytes) used for WAL records and checkpoint alignment.
pub use carbyne_storage::SECTOR_BYTES as WAL_SECTOR_BYTES;
/// Exact failure reason when verifying a `512 B` WAL sector on disk.
pub use carbyne_storage::SectorVerifyError as WalVerifyError;

/// Magic header `"RRPC"` (`0x5252_5043`) for binary framed wire RPCs.
pub const WIRE_MAGIC: u32 = 0x5252_5043;

/// Fixed binary wire frame header size (`40` bytes, carrying full 64-bit `term` and `lsn`).
pub const WIRE_HEADER_BYTES: usize = 40;

/// Maximum inline key length in bytes (`32`).
pub const MAX_KEY_LEN: usize = 32;

/// Maximum inline value length in bytes (`256`).
pub const MAX_VAL_LEN: usize = 256;

const WAL_FILE_TAG_BASE: u32 = 0x5741_0000;
const CKPT_FILE_TAG_BASE: u32 = 0x434B_0000;
const KV_WAL_PAYLOAD_BYTES: usize = 304;
const KV_CKPT_FORMAT_VERSION: u32 = 1;

// ============================================================================
// Portable Endian-Explicit Avalanche Checksum & Key Hash
// ============================================================================

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Computes a portable, endian-explicit 64-bit checksum over `bytes` keyed by `seed` via `carbyne-hash` (`XXH3`).
#[must_use]
#[inline]
pub fn checksum64(seed: u64, bytes: &[u8]) -> u64 {
    carbyne_hash::xxh3_64_with_seed(bytes, seed)
}

/// Deterministic 64-bit key hash used with `TopologyMap::shard_for_hash`.
#[must_use]
#[inline]
pub fn route_key_hash(key: &[u8]) -> u64 {
    checksum64(0x5243_4F52_455F_4B56, key)
}

#[inline]
fn put_u8(dst: &mut [u8], off: usize, v: u8) {
    if let Some(s) = dst.get_mut(off) {
        *s = v;
    }
}

#[inline]
fn get_u8(src: &[u8], off: usize) -> u8 {
    src.get(off).copied().unwrap_or(0)
}

#[inline]
fn put_le_u16(dst: &mut [u8], off: usize, v: u16) {
    if let Some(s) = dst.get_mut(off..off + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

#[inline]
fn put_le_u32(dst: &mut [u8], off: usize, v: u32) {
    if let Some(s) = dst.get_mut(off..off + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

#[inline]
fn put_le_u64(dst: &mut [u8], off: usize, v: u64) {
    if let Some(s) = dst.get_mut(off..off + 8) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

#[inline]
fn get_le_u16(src: &[u8], off: usize) -> u16 {
    let mut b = [0u8; 2];
    if let Some(s) = src.get(off..off + 2) {
        b.copy_from_slice(s);
    }

    u16::from_le_bytes(b)
}

#[inline]
fn get_le_u32(src: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    if let Some(s) = src.get(off..off + 4) {
        b.copy_from_slice(s);
    }

    u32::from_le_bytes(b)
}

#[inline]
fn get_le_u64(src: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    if let Some(s) = src.get(off..off + 8) {
        b.copy_from_slice(s);
    }

    u64::from_le_bytes(b)
}

// ============================================================================
// 1. 512-Byte Sector-Aligned Crash-Safe WAL Record & Checkpoint Codec
// ============================================================================

/// State-machine mutation encoded inside a [`WalRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WalOpKind {
    Put = 1,
    Delete = 2,
    NoopBarrier = 3,
}

impl WalOpKind {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Put),
            2 => Some(Self::Delete),
            3 => Some(Self::NoopBarrier),
            _ => None,
        }
    }
}

/// Fixed-capacity validated key (`1..=32` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KvKey {
    len: u8,
    bytes: [u8; MAX_KEY_LEN],
}

impl KvKey {
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0u8; MAX_KEY_LEN],
    };

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.is_empty() || src.len() > MAX_KEY_LEN {
            return None;
        }

        let mut bytes = [0u8; MAX_KEY_LEN];
        bytes.get_mut(..src.len())?.copy_from_slice(src);
        Some(Self {
            len: src.len() as u8,
            bytes,
        })
    }

    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..(self.len as usize)).unwrap_or(&[])
    }
}

/// Self-describing `512 B` WAL record spanning one full hardware sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalRecord {
    pub cluster_id: u64,
    pub node_id: u16,
    pub shard_id: u16,
    pub file_tag: u32,
    pub byte_offset: u64,
    pub term: u64,
    pub lsn: u64,
    pub op_kind: WalOpKind,
    pub client_id: u32,
    pub client_seq: u64,
    pub prev_checksum: u64,
    pub key: KvKey,
    pub val_len: u16,
    pub val: [u8; MAX_VAL_LEN],
}

impl WalRecord {
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::too_many_arguments)]
    pub fn new(
        cluster_id: u64,
        node_id: u16,
        shard_id: u16,
        byte_offset: u64,
        term: u64,
        lsn: u64,
        op_kind: WalOpKind,
        client_id: u32,
        client_seq: u64,
        prev_checksum: u64,
        key: KvKey,
        value: &[u8],
    ) -> Option<Self> {
        if value.len() > MAX_VAL_LEN {
            return None;
        }

        let mut val = [0u8; MAX_VAL_LEN];
        if !value.is_empty() {
            val.get_mut(..value.len())?.copy_from_slice(value);
        }

        Some(Self {
            cluster_id,
            node_id,
            shard_id,
            file_tag: WAL_FILE_TAG_BASE | u32::from(shard_id),
            byte_offset,
            term,
            lsn,
            op_kind,
            client_id,
            client_seq,
            prev_checksum,
            key,
            val_len: value.len() as u16,
            val,
        })
    }

    #[must_use]
    #[inline]
    pub fn value_bytes(&self) -> &[u8] {
        self.val.get(..(self.val_len as usize)).unwrap_or(&[])
    }

    /// Encodes the application KV payload (`304 B`) into `dst[..304]`.
    fn encode_payload_slice(&self, dst: &mut [u8]) {
        dst.fill(0);
        put_u8(dst, 0, self.op_kind as u8);
        put_u8(dst, 1, self.key.len);
        put_le_u16(dst, 2, self.val_len);
        put_le_u32(dst, 4, self.client_id);
        put_le_u64(dst, 8, self.client_seq);
        if let Some(ks) = dst.get_mut(16..16 + MAX_KEY_LEN) {
            ks.copy_from_slice(&self.key.bytes);
        }

        if let Some(vs) = dst.get_mut(48..48 + MAX_VAL_LEN) {
            vs.copy_from_slice(&self.val);
        }
    }

    /// Encodes the application KV payload (`304 B`) carried inside an `carbyne-storage` WAL sector.
    fn encode_payload(&self, dst: &mut [u8; KV_WAL_PAYLOAD_BYTES]) {
        self.encode_payload_slice(dst);
    }

    /// Decodes a [`WalRecord`] from an `carbyne-storage` [`RecordHeader`] and its verified payload.
    fn decode_from_storage(header: RecordHeader, payload: &[u8]) -> Result<Self, WalVerifyError> {
        if payload.len() != KV_WAL_PAYLOAD_BYTES {
            return Err(WalVerifyError::InvalidFields);
        }

        let Some(op_kind) = WalOpKind::from_u8(get_u8(payload, 0)) else {
            return Err(WalVerifyError::InvalidFields);
        };

        let key_len = get_u8(payload, 1) as usize;
        let val_len = get_le_u16(payload, 2) as usize;
        if key_len > MAX_KEY_LEN
            || val_len > MAX_VAL_LEN
            || (op_kind != WalOpKind::NoopBarrier && key_len == 0)
        {
            return Err(WalVerifyError::InvalidFields);
        }

        let mut key_bytes = [0u8; MAX_KEY_LEN];
        if let Some(src) = payload.get(16..16 + MAX_KEY_LEN) {
            key_bytes.copy_from_slice(src);
        }

        let mut val = [0u8; MAX_VAL_LEN];
        if let Some(src) = payload.get(48..48 + MAX_VAL_LEN) {
            val.copy_from_slice(src);
        }

        #[allow(clippy::cast_possible_truncation)]
        Ok(Self {
            cluster_id: header.identity.cluster_id,
            node_id: header.identity.node_id,
            shard_id: header.identity.shard_id,
            file_tag: header.identity.file_tag,
            byte_offset: header.byte_offset,
            term: header.term,
            lsn: header.lsn,
            op_kind,
            client_id: get_le_u32(payload, 4),
            client_seq: get_le_u64(payload, 8),
            prev_checksum: header.prev_hash,
            key: KvKey {
                len: key_len as u8,
                bytes: key_bytes,
            },
            val_len: val_len as u16,
            val,
        })
    }

    /// Encodes this record into `dst[0..512]` via `carbyne-storage` and returns the 64-bit hash-chain
    /// digest (`record_hash`).
    pub fn encode_into_sector(&self, dst: &mut [u8; WAL_SECTOR_BYTES]) -> u64 {
        let mut payload = [0u8; KV_WAL_PAYLOAD_BYTES];
        self.encode_payload(&mut payload);
        #[allow(clippy::cast_possible_truncation)]
        let header = RecordHeader {
            identity: LogIdentity::new(self.cluster_id, self.node_id, self.shard_id, self.file_tag),
            byte_offset: self.byte_offset,
            term: self.term,
            lsn: self.lsn,
            prev_hash: self.prev_checksum,
            payload_len: KV_WAL_PAYLOAD_BYTES as u16,
            flags: 0,
            user_tag: u32::from(self.op_kind as u8),
        };

        encode_sector(&header, &payload, dst).map_or(0, |(_, h)| h)
    }

    /// Decodes and validates a `512 B` sector via `carbyne-storage` against expected identity,
    /// offset, LSN, and hash chain.
    #[allow(clippy::too_many_arguments)]
    pub fn decode_sector(
        raw: &[u8; WAL_SECTOR_BYTES],
        expected_cluster: u64,
        expected_node: u16,
        expected_shard: u16,
        expected_offset: u64,
        expected_lsn: u64,
        expected_prev_checksum: u64,
    ) -> Result<(Self, u64), WalVerifyError> {
        let expected_id = LogIdentity::new(
            expected_cluster,
            expected_node,
            expected_shard,
            WAL_FILE_TAG_BASE | u32::from(expected_shard),
        );

        let rec_ref = decode_sector(
            raw,
            expected_id,
            expected_offset,
            expected_lsn,
            expected_prev_checksum,
        )?;

        let rec = Self::decode_from_storage(rec_ref.header, rec_ref.payload)?;
        Ok((rec, rec_ref.record_hash))
    }
}

// ============================================================================
// 2. Deterministic Arena-Backed KV State Machine (`KvStateMachine`)
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct KvSlot {
    occupied: bool,
    key: KvKey,
    val_len: u16,
    val: [u8; MAX_VAL_LEN],
    version_lsn: u64,
}

impl KvSlot {
    const EMPTY: Self = Self {
        occupied: false,
        key: KvKey::EMPTY,
        val_len: 0,
        val: [0u8; MAX_VAL_LEN],
        version_lsn: 0,
    };
}

#[derive(Debug, Clone, Copy)]
struct DedupSlot {
    client_id: u32,
    client_seq: u64,
    applied_lsn: u64,
}

/// Deterministic, zero-heap replicated state machine with `O(1)` SIMD `FixedTable` indexing,
/// idempotent `(client_id, client_seq)` deduplication, and order-independent state digests.
#[derive(Debug)]
pub struct KvStateMachine<'a> {
    index: FixedTable<'a, KvKey, u16>,
    slots: &'a mut [KvSlot],
    dedup: &'a mut [DedupSlot],
    dedup_cursor: usize,
    applied_lsn: u64,
    applied_term: u64,
    live_count: usize,
}

impl<'a> KvStateMachine<'a> {
    pub fn new_in(
        arena: &mut Arena<'a>,
        max_keys: usize,
        dedup_cap: usize,
        hash_seed: u64,
    ) -> Result<Self, AllocError> {
        let cap = max_keys.clamp(4, 4096);
        let dcap = dedup_cap.max(8);
        let index = FixedTable::new_in(arena, cap * 2, hash_seed)?;
        let slots = arena.alloc_with(cap, |_| KvSlot::EMPTY)?;

        let dedup = arena.alloc_with(dcap, |_| DedupSlot {
            client_id: 0,
            client_seq: 0,
            applied_lsn: 0,
        })?;

        Ok(Self {
            index,
            slots,
            dedup,
            dedup_cursor: 0,
            applied_lsn: 0,
            applied_term: 0,
            live_count: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn applied_lsn(&self) -> u64 {
        self.applied_lsn
    }

    #[must_use]
    #[inline]
    pub const fn applied_term(&self) -> u64 {
        self.applied_term
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.live_count
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.live_count == 0
    }

    /// Checks whether `(client_id, client_seq)` (`client_id != 0`) was already applied.
    #[must_use]
    pub fn check_dedup(&self, client_id: u32, client_seq: u64) -> Option<u64> {
        if client_id == 0 {
            return None;
        }

        for d in self.dedup.iter() {
            if d.client_id == client_id && d.client_seq == client_seq && d.applied_lsn != 0 {
                return Some(d.applied_lsn);
            }
        }

        None
    }

    fn record_dedup(&mut self, client_id: u32, client_seq: u64, lsn: u64) {
        if client_id == 0 || self.dedup.is_empty() {
            return;
        }

        for d in self.dedup.iter_mut() {
            if d.client_id == client_id && d.client_seq == client_seq {
                d.applied_lsn = lsn;
                return;
            }
        }

        let pos = self.dedup_cursor % self.dedup.len();
        if let Some(slot) = self.dedup.get_mut(pos) {
            *slot = DedupSlot {
                client_id,
                client_seq,
                applied_lsn: lsn,
            };
        }

        self.dedup_cursor = self.dedup_cursor.wrapping_add(1);
    }

    /// Looks up `key`, returning `(value_bytes, version_lsn)`.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<(&[u8], u64)> {
        let kv_key = KvKey::from_slice(key)?;
        let &slot_idx = self.index.get(&kv_key)?;
        let slot = self.slots.get(slot_idx as usize)?;
        if !slot.occupied {
            return None;
        }

        let v = slot.val.get(..(slot.val_len as usize))?;
        Some((v, slot.version_lsn))
    }

    /// Applies a committed [`WalRecord`] in strictly consecutive `lsn` order (`applied_lsn + 1`).
    #[allow(clippy::cast_possible_truncation)]
    pub fn apply(&mut self, rec: &WalRecord) -> Result<u64, OsError> {
        if rec.lsn <= self.applied_lsn {
            return Ok(self.applied_lsn);
        }

        if rec.lsn != self.applied_lsn + 1 {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        if let Some(prev_lsn) = self.check_dedup(rec.client_id, rec.client_seq) {
            self.applied_lsn = rec.lsn;
            self.applied_term = rec.term;
            return Ok(prev_lsn);
        }

        match rec.op_kind {
            WalOpKind::NoopBarrier => {}
            WalOpKind::Put => {
                if let Some(&idx) = self.index.get(&rec.key) {
                    if let Some(slot) = self.slots.get_mut(idx as usize) {
                        slot.val_len = rec.val_len;
                        slot.val = rec.val;
                        slot.version_lsn = rec.lsn;
                    }
                } else {
                    let Some(free_idx) = self.slots.iter().position(|s| !s.occupied) else {
                        return Err(sim_err(ErrorKind::NoSpace));
                    };

                    let idx_u16 = free_idx as u16;
                    let _ = self
                        .index
                        .try_insert(rec.key, idx_u16)
                        .map_err(|_| sim_err(ErrorKind::NoSpace))?;
                    if let Some(slot) = self.slots.get_mut(free_idx) {
                        *slot = KvSlot {
                            occupied: true,
                            key: rec.key,
                            val_len: rec.val_len,
                            val: rec.val,
                            version_lsn: rec.lsn,
                        };
                    }

                    self.live_count += 1;
                }
            }
            WalOpKind::Delete => {
                if let Some(idx) = self.index.remove(&rec.key) {
                    if let Some(slot) = self.slots.get_mut(idx as usize) {
                        *slot = KvSlot::EMPTY;
                    }

                    self.live_count = self.live_count.saturating_sub(1);
                }
            }
        }

        self.record_dedup(rec.client_id, rec.client_seq, rec.lsn);
        self.applied_lsn = rec.lsn;
        self.applied_term = rec.term;
        Ok(rec.lsn)
    }

    /// Commutative, order-independent 64-bit state digest over all live `(key, val, version_lsn)`
    /// entries plus `(applied_lsn, live_count)`. Replicas with identical logical KV contents
    /// produce identical digests regardless of slot insertion order or table seed.
    #[must_use]
    pub fn canonical_digest(&self) -> u64 {
        let mut sum = 0u64;
        let mut xor = 0u64;
        for s in self.slots.iter() {
            if !s.occupied {
                continue;
            }

            let kh = checksum64(0x1111_2222_3333_4444, s.key.as_bytes());
            let vh = checksum64(
                kh ^ s.version_lsn,
                s.val.get(..(s.val_len as usize)).unwrap_or(&[]),
            );

            let entry_mix = splitmix64(kh ^ vh.rotate_left(17) ^ s.version_lsn);
            sum = sum.wrapping_add(entry_mix);
            xor ^= entry_mix.rotate_left(9);
        }

        let head = splitmix64(self.applied_lsn ^ ((self.live_count as u64) << 32));
        splitmix64(head ^ sum ^ xor)
    }

    fn active_dedup_count(&self) -> usize {
        self.dedup
            .iter()
            .filter(|d| d.client_id != 0 && d.applied_lsn != 0)
            .count()
    }

    const CKPT_PAYLOAD_HDR: usize = 8;
    const CKPT_ENTRY_STRIDE: usize = 304;
    const CKPT_DEDUP_STRIDE: usize = 24;

    /// Returns the unpadded application payload byte length for a KV checkpoint.
    #[must_use]
    pub fn checkpoint_payload_len(&self) -> usize {
        Self::CKPT_PAYLOAD_HDR
            .saturating_add(self.live_count.saturating_mul(Self::CKPT_ENTRY_STRIDE))
            .saturating_add(
                self.active_dedup_count()
                    .saturating_mul(Self::CKPT_DEDUP_STRIDE),
            )
    }

    /// Returns the `512 B`-aligned byte length required to encode this state machine checkpoint.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn checkpoint_byte_len(&self) -> usize {
        checkpoint_total_bytes(self.checkpoint_payload_len() as u64)
            .unwrap_or(WAL_SECTOR_BYTES as u64) as usize
    }

    /// Builds the `carbyne-storage` [`CheckpointHeader`] for this state machine.
    #[must_use]
    pub fn checkpoint_header(
        &self,
        cluster_id: u64,
        node_id: u16,
        shard_id: u16,
        persisted_term: u64,
        chain_checksum: u64,
    ) -> CheckpointHeader {
        CheckpointHeader {
            identity: LogIdentity::new(
                cluster_id,
                node_id,
                shard_id,
                CKPT_FILE_TAG_BASE | u32::from(shard_id),
            ),
            lsn: self.applied_lsn,
            term: persisted_term.max(self.applied_term),
            wal_chain_hash: chain_checksum,
            payload_len: self.checkpoint_payload_len() as u64,
            format_version: KV_CKPT_FORMAT_VERSION,
        }
    }

    /// Streams any slice `[payload_off .. payload_off + dst.len()]` of the KV checkpoint payload
    /// into `dst` with zero heap/arena allocations.
    #[allow(clippy::cast_possible_truncation)]
    pub fn fill_checkpoint_payload(&self, payload_off: u64, dst: &mut [u8]) -> Result<(), OsError> {
        let req_start = payload_off as usize;
        let req_end = req_start.saturating_add(dst.len());
        let mut cursor = 0usize;

        let copy_range = |dst: &mut [u8], cursor: &mut usize, src: &[u8]| {
            let seg_start = *cursor;
            let seg_end = seg_start + src.len();
            *cursor = seg_end;
            let lo = seg_start.max(req_start);
            let hi = seg_end.min(req_end);

            if lo < hi
                && let (Some(d), Some(s)) = (
                    dst.get_mut(lo - req_start..hi - req_start),
                    src.get(lo - seg_start..hi - seg_start),
                )
            {
                d.copy_from_slice(s);
            }
        };

        // 8-byte payload mini-header: entry_count: u16, dedup_count: u16, reserved: u32.
        let mut phdr = [0u8; Self::CKPT_PAYLOAD_HDR];
        put_le_u16(&mut phdr, 0, self.live_count as u16);
        put_le_u16(&mut phdr, 2, self.active_dedup_count() as u16);
        copy_range(dst, &mut cursor, &phdr);

        let mut rec_buf = [0u8; Self::CKPT_ENTRY_STRIDE];
        for s in self.slots.iter() {
            if !s.occupied {
                continue;
            }

            if cursor >= req_end {
                return Ok(());
            }

            if cursor + Self::CKPT_ENTRY_STRIDE <= req_start {
                cursor += Self::CKPT_ENTRY_STRIDE;
                continue;
            }

            rec_buf.fill(0);
            put_u8(&mut rec_buf, 0, s.key.len);
            put_le_u16(&mut rec_buf, 2, s.val_len);
            put_le_u64(&mut rec_buf, 8, s.version_lsn);
            if let Some(kd) = rec_buf.get_mut(16..16 + MAX_KEY_LEN) {
                kd.copy_from_slice(&s.key.bytes);
            }

            if let Some(vd) = rec_buf.get_mut(48..48 + MAX_VAL_LEN) {
                vd.copy_from_slice(&s.val);
            }

            copy_range(dst, &mut cursor, &rec_buf);
        }

        let mut dedup_buf = [0u8; Self::CKPT_DEDUP_STRIDE];
        for d in self.dedup.iter() {
            if d.client_id == 0 || d.applied_lsn == 0 {
                continue;
            }

            if cursor >= req_end {
                return Ok(());
            }

            if cursor + Self::CKPT_DEDUP_STRIDE <= req_start {
                cursor += Self::CKPT_DEDUP_STRIDE;
                continue;
            }

            dedup_buf.fill(0);
            put_le_u32(&mut dedup_buf, 0, d.client_id);
            put_le_u64(&mut dedup_buf, 8, d.client_seq);
            put_le_u64(&mut dedup_buf, 16, d.applied_lsn);
            copy_range(dst, &mut cursor, &dedup_buf);
        }

        Ok(())
    }

    /// Encodes a `512 B`-sector-aligned checkpoint image into `out` via `carbyne-storage`.
    pub fn encode_checkpoint(
        &self,
        cluster_id: u64,
        node_id: u16,
        shard_id: u16,
        chain_checksum: u64,
        out: &mut IoBuf<'_>,
    ) -> Result<usize, CapError> {
        let aligned_len = self.checkpoint_byte_len();
        let hdr = self.checkpoint_header(
            cluster_id,
            node_id,
            shard_id,
            self.applied_term,
            chain_checksum,
        );

        out.clear();
        out.resize_zeroed(aligned_len)?;
        encode_checkpoint_with(&hdr, out.as_mut_slice(), |payload_dst| {
            self.fill_checkpoint_payload(0, payload_dst)
        })
        .map_err(|_| CapError)
    }

    fn reset_for_checkpoint_load(&mut self) {
        self.index.clear();
        for s in self.slots.iter_mut() {
            *s = KvSlot::EMPTY;
        }

        for d in self.dedup.iter_mut() {
            *d = DedupSlot {
                client_id: 0,
                client_seq: 0,
                applied_lsn: 0,
            };
        }

        self.live_count = 0;
        self.dedup_cursor = 0;
    }

    /// Restores state from a validated `carbyne-storage` checkpoint image, returning
    /// `wal_chain_hash`. Validates checksums, bounds, and key uniqueness before mutating `self`.
    #[allow(clippy::too_many_lines)]
    pub fn load_checkpoint(
        &mut self,
        raw: &[u8],
        expected_cluster: u64,
        expected_node: u16,
        expected_shard: u16,
    ) -> Result<u64, OsError> {
        let expected_id = LogIdentity::new(
            expected_cluster,
            expected_node,
            expected_shard,
            CKPT_FILE_TAG_BASE | u32::from(expected_shard),
        );

        let (hdr, payload) =
            verify_checkpoint_bytes(raw, expected_id).map_err(|_| sim_err(ErrorKind::Io))?;
        if hdr.format_version != KV_CKPT_FORMAT_VERSION || payload.len() < Self::CKPT_PAYLOAD_HDR {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        let entry_count = get_le_u16(payload, 0) as usize;
        let dedup_count = get_le_u16(payload, 2) as usize;
        let expected_len = Self::CKPT_PAYLOAD_HDR
            .saturating_add(entry_count.saturating_mul(Self::CKPT_ENTRY_STRIDE))
            .saturating_add(dedup_count.saturating_mul(Self::CKPT_DEDUP_STRIDE));
        if payload.len() != expected_len {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        if entry_count > self.slots.len() || dedup_count > self.dedup.len() {
            return Err(sim_err(ErrorKind::NoSpace));
        }

        for idx in 0..entry_count {
            let off = Self::CKPT_PAYLOAD_HDR + idx * Self::CKPT_ENTRY_STRIDE;
            let Some(rec_src) = payload.get(off..off + Self::CKPT_ENTRY_STRIDE) else {
                return Err(sim_err(ErrorKind::InvalidInput));
            };

            let klen = get_u8(rec_src, 0) as usize;
            let vlen = get_le_u16(rec_src, 2) as usize;
            if klen == 0 || klen > MAX_KEY_LEN || vlen > MAX_VAL_LEN {
                return Err(sim_err(ErrorKind::InvalidInput));
            }

            let Some(k_i) = rec_src.get(16..16 + klen) else {
                return Err(sim_err(ErrorKind::InvalidInput));
            };

            for prev in 0..idx {
                let p_off = Self::CKPT_PAYLOAD_HDR + prev * Self::CKPT_ENTRY_STRIDE;
                if let Some(p_src) = payload.get(p_off..p_off + Self::CKPT_ENTRY_STRIDE) {
                    let pk_len = get_u8(p_src, 0) as usize;
                    if pk_len == klen && p_src.get(16..16 + pk_len) == Some(k_i) {
                        return Err(sim_err(ErrorKind::InvalidInput));
                    }
                }
            }
        }

        self.reset_for_checkpoint_load();
        for idx in 0..entry_count {
            let off = Self::CKPT_PAYLOAD_HDR + idx * Self::CKPT_ENTRY_STRIDE;
            let Some(rec_src) = payload.get(off..off + Self::CKPT_ENTRY_STRIDE) else {
                return Err(sim_err(ErrorKind::InvalidInput));
            };

            let klen = get_u8(rec_src, 0) as usize;
            let vlen = get_le_u16(rec_src, 2) as usize;
            let ver = get_le_u64(rec_src, 8);
            let mut key_bytes = [0u8; MAX_KEY_LEN];
            if let Some(ks) = rec_src.get(16..16 + MAX_KEY_LEN) {
                key_bytes.copy_from_slice(ks);
            }

            let mut val_bytes = [0u8; MAX_VAL_LEN];
            if let Some(vs) = rec_src.get(48..48 + MAX_VAL_LEN) {
                val_bytes.copy_from_slice(vs);
            }

            #[allow(clippy::cast_possible_truncation)]
            let key = KvKey {
                len: klen as u8,
                bytes: key_bytes,
            };

            #[allow(clippy::cast_possible_truncation)]
            let idx_u16 = idx as u16;
            let _ = self
                .index
                .try_insert(key, idx_u16)
                .map_err(|_| sim_err(ErrorKind::NoSpace))?;
            if let Some(slot) = self.slots.get_mut(idx) {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *slot = KvSlot {
                        occupied: true,
                        key,
                        val_len: vlen as u16,
                        val: val_bytes,
                        version_lsn: ver,
                    };
                }
            }

            self.live_count += 1;
        }

        let dedup_base = Self::CKPT_PAYLOAD_HDR + entry_count * Self::CKPT_ENTRY_STRIDE;
        for d_idx in 0..dedup_count {
            let off = dedup_base + d_idx * Self::CKPT_DEDUP_STRIDE;
            if let Some(d_src) = payload.get(off..off + Self::CKPT_DEDUP_STRIDE)
                && let Some(d_slot) = self.dedup.get_mut(d_idx)
            {
                *d_slot = DedupSlot {
                    client_id: get_le_u32(d_src, 0),
                    client_seq: get_le_u64(d_src, 8),
                    applied_lsn: get_le_u64(d_src, 16),
                };
            }
        }

        self.dedup_cursor = dedup_count;
        self.applied_lsn = hdr.lsn;
        self.applied_term = hdr.term;
        Ok(hdr.wal_chain_hash)
    }
}

// ============================================================================
// 3. Backend-Neutral Crash-Safe `ShardWalEngine` (`ShardCtx` over Uring or Sim)
// ============================================================================

fn format_shard_filename<'b>(
    prefix: &str,
    shard_id: u16,
    suffix: &str,
    out: &'b mut [u8; 32],
) -> &'b [u8] {
    let mut uninit = [core::mem::MaybeUninit::uninit(); 32];
    let mut bb = ByteBuf::from_uninit_slice(&mut uninit);
    let _ = write!(bb, "{prefix}_{shard_id}.{suffix}");
    let len = bb.len().min(32);

    if let Some(dst) = out.get_mut(..len) {
        dst.copy_from_slice(bb.as_bytes().get(..len).unwrap_or(&[]));
        dst
    } else {
        b"wal_0.log"
    }
}

/// Statistics tracked by [`ShardWalEngine`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalStats {
    pub recovered_records: u64,
    pub truncated_tail_bytes: u64,
    pub appended_records: u64,
    pub checkpoints_written: u64,
}

const PREPARED_RING_CAP: usize = 32;

struct KvCheckpointStreamDecoder {
    hdr_buf: [u8; KvStateMachine::CKPT_PAYLOAD_HDR],
    hdr_fill: usize,
    entry_count: usize,
    dedup_count: usize,
    rec_buf: [u8; KvStateMachine::CKPT_ENTRY_STRIDE],
    rec_fill: usize,
    cur_kv_idx: usize,
    dedup_buf: [u8; KvStateMachine::CKPT_DEDUP_STRIDE],
    dedup_fill: usize,
    cur_dedup_idx: usize,
    reset_done: bool,
}

impl KvCheckpointStreamDecoder {
    const fn new() -> Self {
        Self {
            hdr_buf: [0u8; KvStateMachine::CKPT_PAYLOAD_HDR],
            hdr_fill: 0,
            entry_count: 0,
            dedup_count: 0,
            rec_buf: [0u8; KvStateMachine::CKPT_ENTRY_STRIDE],
            rec_fill: 0,
            cur_kv_idx: 0,
            dedup_buf: [0u8; KvStateMachine::CKPT_DEDUP_STRIDE],
            dedup_fill: 0,
            cur_dedup_idx: 0,
            reset_done: false,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn feed(&mut self, state: &mut KvStateMachine<'_>, mut chunk: &[u8]) -> Result<(), OsError> {
        while !chunk.is_empty() {
            if self.hdr_fill < KvStateMachine::CKPT_PAYLOAD_HDR {
                let need = KvStateMachine::CKPT_PAYLOAD_HDR - self.hdr_fill;
                let take = chunk.len().min(need);
                if let (Some(dst), Some(src)) = (
                    self.hdr_buf.get_mut(self.hdr_fill..self.hdr_fill + take),
                    chunk.get(..take),
                ) {
                    dst.copy_from_slice(src);
                }

                self.hdr_fill += take;
                chunk = chunk.get(take..).unwrap_or(&[]);
                if self.hdr_fill == KvStateMachine::CKPT_PAYLOAD_HDR {
                    self.entry_count = get_le_u16(&self.hdr_buf, 0) as usize;
                    self.dedup_count = get_le_u16(&self.hdr_buf, 2) as usize;
                    if self.entry_count > state.slots.len() || self.dedup_count > state.dedup.len()
                    {
                        return Err(sim_err(ErrorKind::NoSpace));
                    }

                    state.reset_for_checkpoint_load();
                    self.reset_done = true;
                }
            } else if self.cur_kv_idx < self.entry_count {
                let need = KvStateMachine::CKPT_ENTRY_STRIDE - self.rec_fill;
                let take = chunk.len().min(need);
                if let (Some(dst), Some(src)) = (
                    self.rec_buf.get_mut(self.rec_fill..self.rec_fill + take),
                    chunk.get(..take),
                ) {
                    dst.copy_from_slice(src);
                }

                self.rec_fill += take;
                chunk = chunk.get(take..).unwrap_or(&[]);
                if self.rec_fill == KvStateMachine::CKPT_ENTRY_STRIDE {
                    let klen = get_u8(&self.rec_buf, 0) as usize;
                    let vlen = get_le_u16(&self.rec_buf, 2) as usize;
                    if klen == 0 || klen > MAX_KEY_LEN || vlen > MAX_VAL_LEN {
                        return Err(sim_err(ErrorKind::InvalidInput));
                    }

                    let ver = get_le_u64(&self.rec_buf, 8);
                    let mut key_bytes = [0u8; MAX_KEY_LEN];
                    if let Some(ks) = self.rec_buf.get(16..16 + MAX_KEY_LEN) {
                        key_bytes.copy_from_slice(ks);
                    }

                    let mut val_bytes = [0u8; MAX_VAL_LEN];
                    if let Some(vs) = self.rec_buf.get(48..48 + MAX_VAL_LEN) {
                        val_bytes.copy_from_slice(vs);
                    }

                    #[allow(clippy::cast_possible_truncation)]
                    let key = KvKey {
                        len: klen as u8,
                        bytes: key_bytes,
                    };

                    #[allow(clippy::cast_possible_truncation)]
                    let slot_u16 = self.cur_kv_idx as u16;
                    if state.index.try_insert(key, slot_u16).is_err() {
                        return Err(sim_err(ErrorKind::InvalidInput));
                    }

                    if let Some(slot) = state.slots.get_mut(self.cur_kv_idx) {
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            *slot = KvSlot {
                                occupied: true,
                                key,
                                val_len: vlen as u16,
                                val: val_bytes,
                                version_lsn: ver,
                            };
                        }
                    }

                    state.live_count += 1;
                    self.cur_kv_idx += 1;
                    self.rec_fill = 0;
                }
            } else if self.cur_dedup_idx < self.dedup_count {
                let need = KvStateMachine::CKPT_DEDUP_STRIDE - self.dedup_fill;
                let take = chunk.len().min(need);
                if let (Some(dst), Some(src)) = (
                    self.dedup_buf
                        .get_mut(self.dedup_fill..self.dedup_fill + take),
                    chunk.get(..take),
                ) {
                    dst.copy_from_slice(src);
                }

                self.dedup_fill += take;
                chunk = chunk.get(take..).unwrap_or(&[]);
                if self.dedup_fill == KvStateMachine::CKPT_DEDUP_STRIDE {
                    if let Some(d_slot) = state.dedup.get_mut(self.cur_dedup_idx) {
                        *d_slot = DedupSlot {
                            client_id: get_le_u32(&self.dedup_buf, 0),
                            client_seq: get_le_u64(&self.dedup_buf, 8),
                            applied_lsn: get_le_u64(&self.dedup_buf, 16),
                        };
                    }

                    self.cur_dedup_idx += 1;
                    self.dedup_fill = 0;
                }
            } else {
                return Err(sim_err(ErrorKind::InvalidInput));
            }
        }

        Ok(())
    }

    const fn finish(
        self,
        state: &mut KvStateMachine<'_>,
        hdr: CheckpointHeader,
    ) -> Result<(), OsError> {
        if !self.reset_done
            || self.cur_kv_idx != self.entry_count
            || self.cur_dedup_idx != self.dedup_count
            || self.rec_fill != 0
            || self.dedup_fill != 0
        {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        state.dedup_cursor = self.dedup_count;
        state.applied_lsn = hdr.lsn;
        state.applied_term = hdr.term;
        Ok(())
    }
}

/// Per-shard crash-safe WAL + atomic checkpointer + deterministic `KvStateMachine`,
/// dogfooding `carbyne_storage::{RecordLog, CheckpointStore}`.
#[derive(Debug)]
pub struct ShardWalEngine<'a> {
    cluster_id: u64,
    node_id: u16,
    shard_id: u16,
    dir: DirCap,
    log: RecordLog<'a>,
    current_term: u64,
    prepared_ring: &'a mut [Option<WalRecord>],
    pub state: KvStateMachine<'a>,
    pub stats: WalStats,
}

impl<'a> ShardWalEngine<'a> {
    /// Opens or creates `wal_<shard>.log` via `carbyne-storage`, loads any valid
    /// `ckpt_<shard>.dat`, scans and verifies all `512 B` WAL sectors, truncates any
    /// uncommitted power-loss tail sector, and replays committed entries into `KvStateMachine`.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub async fn open_or_recover_in(
        arena: &mut Arena<'a>,
        ctx: ShardCtx<'a>,
        pool: &'a IoPool<'a>,
        dir: DirCap,
        cluster_id: u64,
        node_id: u16,
        shard_id: u16,
        max_keys: usize,
        deadline: Option<Deadline>,
    ) -> Result<Self, OsError> {
        let hash_seed = splitmix64(cluster_id ^ (u64::from(node_id) << 16) ^ u64::from(shard_id));
        let Ok(mut state) = KvStateMachine::new_in(arena, max_keys, max_keys.max(16), hash_seed)
        else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(sim_err(ErrorKind::OutOfMemory));
        };

        let Ok(prepared_ring) = arena.alloc_with(PREPARED_RING_CAP, |_| None) else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(sim_err(ErrorKind::OutOfMemory));
        };

        let Some(mut buf) = pool.acquire_one() else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(sim_err(ErrorKind::OutOfMemory));
        };

        // 1. Optional atomic checkpoint load (`ckpt_<shard>.dat`) via `carbyne_storage::CheckpointStore`.
        let mut ckpt_name_buf = [0u8; 32];
        let ckpt_name = format_shard_filename("ckpt", shard_id, "dat", &mut ckpt_name_buf);
        let ckpt_id = LogIdentity::new(
            cluster_id,
            node_id,
            shard_id,
            CKPT_FILE_TAG_BASE | u32::from(shard_id),
        );

        let mut decoder = KvCheckpointStreamDecoder::new();
        let (ck_res, b1) = CheckpointStore::load_verified(
            ctx,
            &dir,
            ckpt_name,
            ckpt_id,
            buf,
            deadline,
            |_off, chunk| decoder.feed(&mut state, chunk),
        )
        .await;
        buf = b1;

        let anchor = match ck_res {
            Ok(Some(hdr)) => {
                if hdr.format_version != KV_CKPT_FORMAT_VERSION
                    || decoder.finish(&mut state, hdr).is_err()
                {
                    drop(buf);
                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return Err(sim_err(ErrorKind::InvalidInput));
                }

                WalRecoveryAnchor::Checkpoint {
                    lsn: hdr.lsn,
                    chain_hash: hdr.wal_chain_hash,
                }
            }
            Ok(None) => WalRecoveryAnchor::Genesis,
            Err(e) => {
                drop(buf);
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return Err(e.to_os_error());
            }
        };

        // 2. Open/recover `wal_<shard>.log` via `carbyne_storage::RecordLog`.
        let mut wal_name_buf = [0u8; 32];
        let wal_name = format_shard_filename("wal", shard_id, "log", &mut wal_name_buf);
        let wal_id = LogIdentity::new(
            cluster_id,
            node_id,
            shard_id,
            WAL_FILE_TAG_BASE | u32::from(shard_id),
        );

        let (wal_res, b2) = RecordLog::open_or_recover(
            ctx,
            &dir,
            wal_name,
            wal_id,
            anchor,
            buf,
            deadline,
            |rec_ref| {
                let rec = WalRecord::decode_from_storage(rec_ref.header, rec_ref.payload)
                    .map_err(|_| sim_err(ErrorKind::InvalidInput))?;
                let _ = state.apply(&rec)?;
                Ok(())
            },
        )
        .await;
        drop(b2);
        let (log, report) = match wal_res {
            Ok(v) => v,
            Err(e) => {
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return Err(e.to_os_error());
            }
        };

        let wal_stats = WalStats {
            recovered_records: report.replayed_records,
            truncated_tail_bytes: report.truncated_tail_bytes,
            appended_records: 0,
            checkpoints_written: 0,
        };

        let highest_term = state.applied_term().max(report.highest_term).max(1);

        Ok(Self {
            cluster_id,
            node_id,
            shard_id,
            dir,
            log,
            current_term: highest_term,
            prepared_ring,
            state,
            stats: wal_stats,
        })
    }

    /// Formats a clean empty replica `ShardWalEngine` (`term = 0, lsn = 0`) when a replica's local
    /// disk suffered detected bitrot/corruption so quorum `install_snapshot_from` can repair it.
    #[allow(clippy::too_many_arguments)]
    pub async fn format_fresh_in(
        arena: &mut Arena<'a>,
        ctx: ShardCtx<'a>,
        pool: &'a IoPool<'a>,
        dir: DirCap,
        cluster_id: u64,
        node_id: u16,
        shard_id: u16,
        max_keys: usize,
        deadline: Option<Deadline>,
    ) -> Result<Self, OsError> {
        let hash_seed = splitmix64(cluster_id ^ (u64::from(node_id) << 16) ^ u64::from(shard_id));
        let Ok(state) = KvStateMachine::new_in(arena, max_keys, max_keys.max(16), hash_seed) else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(sim_err(ErrorKind::OutOfMemory));
        };

        let Ok(prepared_ring) = arena.alloc_with(PREPARED_RING_CAP, |_| None) else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(sim_err(ErrorKind::OutOfMemory));
        };

        let Some(mut buf) = pool.acquire_one() else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(sim_err(ErrorKind::OutOfMemory));
        };

        let mut ckpt_name_buf = [0u8; 32];
        let ckpt_name = format_shard_filename("ckpt", shard_id, "dat", &mut ckpt_name_buf);
        let (_, b1) = CheckpointStore::remove_durable(ctx, &dir, ckpt_name, buf, deadline).await;
        buf = b1;

        let mut wal_name_buf = [0u8; 32];
        let wal_name = format_shard_filename("wal", shard_id, "log", &mut wal_name_buf);
        let wal_id = LogIdentity::new(
            cluster_id,
            node_id,
            shard_id,
            WAL_FILE_TAG_BASE | u32::from(shard_id),
        );

        let (log_res, b2) =
            RecordLog::format_fresh(ctx, &dir, wal_name, wal_id, buf, deadline).await;
        drop(b2);
        let log = match log_res {
            Ok(l) => l,
            Err(e) => {
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return Err(e.to_os_error());
            }
        };

        Ok(Self {
            cluster_id,
            node_id,
            shard_id,
            dir,
            log,
            current_term: 0,
            prepared_ring,
            state,
            stats: WalStats::default(),
        })
    }

    #[must_use]
    #[inline]
    pub const fn prev_checksum(&self) -> u64 {
        self.log.prev_hash()
    }

    #[must_use]
    #[inline]
    pub const fn last_lsn(&self) -> u64 {
        self.log.last_lsn()
    }

    #[must_use]
    #[inline]
    pub const fn current_term(&self) -> u64 {
        self.current_term
    }

    /// Returns the term of the highest entry in this replica's log (`last_lsn`), matching Raft's
    /// election up-to-date log criterion.
    #[must_use]
    pub fn last_log_term(&self) -> u64 {
        let last_lsn = self.log.last_lsn();
        if last_lsn == 0 {
            return 0;
        }

        if last_lsn > self.state.applied_lsn() {
            #[allow(clippy::cast_possible_truncation)]
            let slot_idx = (last_lsn as usize) % PREPARED_RING_CAP;
            if let Some(rec) = self.prepared_ring.get(slot_idx).copied().flatten()
                && rec.lsn == last_lsn
            {
                return rec.term;
            }
        }

        self.state.applied_term()
    }

    #[inline]
    pub const fn advance_term(&mut self, new_term: u64) {
        if new_term > self.current_term {
            self.current_term = new_term;
        }
    }

    /// Appends a single `512 B` sector-aligned `WalRecord` via `carbyne-storage`, flushes via
    /// `fdatasync`, and applies to `self.state` (`apply_immediately == true` for single-node /
    /// leader-commit, or `false` when waiting for quorum commit).
    #[allow(clippy::too_many_arguments)]
    pub async fn append_and_sync<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        term: u64,
        op_kind: WalOpKind,
        client_id: u32,
        client_seq: u64,
        key: KvKey,
        value: &[u8],
        apply_immediately: bool,
        deadline: Option<Deadline>,
    ) -> (Result<(WalRecord, u64), OsError>, IoBuf<'b>) {
        if term < self.current_term {
            return (Err(sim_err(ErrorKind::StaleHandle)), buf);
        }

        if !apply_immediately
            && self.log.last_lsn().saturating_sub(self.state.applied_lsn())
                >= PREPARED_RING_CAP as u64
        {
            return (Err(sim_err(ErrorKind::Busy)), buf);
        }

        self.current_term = term;
        let next_lsn = self.log.last_lsn() + 1;
        let Some(rec) = WalRecord::new(
            self.cluster_id,
            self.node_id,
            self.shard_id,
            self.log.next_offset(),
            term,
            next_lsn,
            op_kind,
            client_id,
            client_seq,
            self.log.prev_hash(),
            key,
            value,
        ) else {
            return (Err(sim_err(ErrorKind::InvalidInput)), buf);
        };

        let (app_res, b2) = self
            .log
            .append_with(
                ctx,
                buf,
                term,
                u32::from(op_kind as u8),
                0,
                KV_WAL_PAYLOAD_BYTES,
                SyncMode::DataSync,
                deadline,
                |dst| rec.encode_payload_slice(dst),
            )
            .await;
        buf = b2;
        let appended = match app_res {
            Ok(a) => a,
            Err(e) => return (Err(e.to_os_error()), buf),
        };

        self.stats.appended_records += 1;

        if apply_immediately {
            if let Err(e) = self.state.apply(&rec) {
                return (Err(e), buf);
            }
        } else {
            #[allow(clippy::cast_possible_truncation)]
            if let Some(slot) = self
                .prepared_ring
                .get_mut((next_lsn as usize) % PREPARED_RING_CAP)
            {
                *slot = Some(rec);
            }
        }

        (Ok((rec, appended.record_hash)), buf)
    }

    /// Replicates a leader-prepared `WalRecord` at its exact `lsn` and `byte_offset` on a follower,
    /// enforcing monotonic `term` fencing (`M6`) and hash-chain continuity.
    #[allow(clippy::too_many_lines)]
    pub async fn append_replica_record<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        mut rec: WalRecord,
        apply_immediately: bool,
        deadline: Option<Deadline>,
    ) -> (Result<u64, OsError>, IoBuf<'b>) {
        if rec.term < self.current_term {
            return (Err(sim_err(ErrorKind::StaleHandle)), buf);
        }

        self.current_term = rec.term;
        if rec.lsn <= self.state.applied_lsn() {
            return (Ok(self.log.last_lsn()), buf);
        }

        if rec.lsn <= self.log.last_lsn() {
            #[allow(clippy::cast_possible_truncation)]
            let slot_idx = (rec.lsn as usize) % PREPARED_RING_CAP;
            let existing_opt = self.prepared_ring.get(slot_idx).copied().flatten();
            let Some(existing) = existing_opt.filter(|e| e.lsn == rec.lsn) else {
                return (Err(sim_err(ErrorKind::Io)), buf);
            };

            let same_entry = existing.term == rec.term
                && existing.op_kind == rec.op_kind
                && existing.client_id == rec.client_id
                && existing.client_seq == rec.client_seq
                && existing.key == rec.key
                && existing.value_bytes() == rec.value_bytes();
            if same_entry {
                if apply_immediately && rec.lsn == self.state.applied_lsn() + 1 {
                    let _ = self.state.apply(&existing);
                }

                return (Ok(self.log.last_lsn()), buf);
            }

            // Conflicting uncommitted suffix from an older term: truncate back to `rec.lsn - 1`
            // via `RecordLog::truncate_to` and overwrite cleanly.
            let prev_last = self.log.last_lsn();
            if let Err(e) = self
                .log
                .truncate_to(
                    ctx,
                    existing.byte_offset,
                    rec.lsn - 1,
                    existing.prev_checksum,
                    deadline,
                )
                .await
            {
                return (Err(e.to_os_error()), buf);
            }

            let mut purge = rec.lsn;
            while purge <= prev_last {
                #[allow(clippy::cast_possible_truncation)]
                if let Some(s) = self
                    .prepared_ring
                    .get_mut((purge as usize) % PREPARED_RING_CAP)
                {
                    *s = None;
                }

                purge += 1;
            }
        }

        if rec.lsn != self.log.last_lsn() + 1 {
            return (Err(sim_err(ErrorKind::WouldBlock)), buf);
        }

        if !apply_immediately
            && self.log.last_lsn().saturating_sub(self.state.applied_lsn())
                >= PREPARED_RING_CAP as u64
        {
            return (Err(sim_err(ErrorKind::Busy)), buf);
        }

        rec.node_id = self.node_id;
        rec.shard_id = self.shard_id;
        rec.file_tag = WAL_FILE_TAG_BASE | u32::from(self.shard_id);
        rec.byte_offset = self.log.next_offset();
        rec.prev_checksum = self.log.prev_hash();

        let (app_res, b2) = self
            .log
            .append_with(
                ctx,
                buf,
                rec.term,
                u32::from(rec.op_kind as u8),
                0,
                KV_WAL_PAYLOAD_BYTES,
                SyncMode::DataSync,
                deadline,
                |dst| rec.encode_payload_slice(dst),
            )
            .await;
        buf = b2;
        if let Err(e) = app_res {
            return (Err(e.to_os_error()), buf);
        }

        self.stats.appended_records += 1;

        if apply_immediately {
            let _ = self.state.apply(&rec);
        } else {
            #[allow(clippy::cast_possible_truncation)]
            if let Some(slot) = self
                .prepared_ring
                .get_mut((rec.lsn as usize) % PREPARED_RING_CAP)
            {
                *slot = Some(rec);
            }
        }

        (Ok(rec.lsn), buf)
    }

    /// Commits and applies all durably prepared WAL entries up to `commit_lsn` in `term`.
    pub fn commit_up_to(&mut self, term: u64, commit_lsn: u64) -> Result<u64, OsError> {
        if term < self.current_term {
            return Err(sim_err(ErrorKind::StaleHandle));
        }

        self.advance_term(term);
        let target = commit_lsn.min(self.log.last_lsn());
        while self.state.applied_lsn() < target {
            let next_lsn = self.state.applied_lsn() + 1;
            #[allow(clippy::cast_possible_truncation)]
            let slot_idx = (next_lsn as usize) % PREPARED_RING_CAP;
            let Some(rec) = self.prepared_ring.get(slot_idx).copied().flatten() else {
                break;
            };

            if rec.lsn != next_lsn {
                break;
            }

            let _ = self.state.apply(&rec)?;
        }

        if self.state.applied_term < term {
            self.state.applied_term = term;
        }

        Ok(self.state.applied_lsn())
    }

    /// Checks whether `prepared_ring` already holds a durable entry matching `(term, key, val)`.
    #[must_use]
    pub fn find_prepared_matching(&self, term: u64, key: KvKey, val: &[u8]) -> Option<u64> {
        let mut lsn = self.state.applied_lsn() + 1;
        while lsn <= self.log.last_lsn() {
            #[allow(clippy::cast_possible_truncation)]
            let idx = (lsn as usize) % PREPARED_RING_CAP;
            if let Some(rec) = self.prepared_ring.get(idx).copied().flatten()
                && rec.lsn == lsn
                && rec.term == term
                && rec.key == key
                && rec.value_bytes() == val
            {
                return Some(lsn);
            }

            lsn += 1;
        }

        None
    }

    /// Synchronously copies an authoritative quorum `KvStateMachine` into `self` prior to
    /// `persist_installed_snapshot`.
    pub fn copy_state_from(
        &mut self,
        src_state: &KvStateMachine<'_>,
        new_term: u64,
        _snap_chain_csum: u64,
    ) {
        self.state.reset_for_checkpoint_load();
        for (k_i, src_slot) in src_state.slots.iter().enumerate() {
            if !src_slot.occupied {
                continue;
            }

            #[allow(clippy::cast_possible_truncation)]
            let _ = self.state.index.try_insert(src_slot.key, k_i as u16);
            if let Some(d_slot) = self.state.slots.get_mut(k_i) {
                *d_slot = *src_slot;
            }

            self.state.live_count += 1;
        }

        for (d_slot, s_slot) in self.state.dedup.iter_mut().zip(src_state.dedup.iter()) {
            *d_slot = *s_slot;
        }

        self.state.dedup_cursor = src_state.dedup_cursor;
        self.state.applied_lsn = src_state.applied_lsn;
        self.state.applied_term = new_term;
        for slot in self.prepared_ring.iter_mut() {
            *slot = None;
        }

        self.current_term = new_term;
    }

    /// Atomically persists an authoritative quorum snapshot on disk BEFORE truncating the local
    /// WAL or mutating in-memory state (`F1`/`F3` crash-safe order) via `carbyne-storage`.
    pub async fn install_snapshot_durable<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        src_state: &KvStateMachine<'_>,
        new_term: u64,
        snap_chain_csum: u64,
        deadline: Option<Deadline>,
    ) -> (Result<(), OsError>, IoBuf<'b>) {
        if src_state.applied_lsn() > 0 {
            let mut tmp_name_buf = [0u8; 32];
            let tmp_name = format_shard_filename("ckpt", self.shard_id, "tmp", &mut tmp_name_buf);
            let mut dst_name_buf = [0u8; 32];
            let dst_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut dst_name_buf);

            let hdr = src_state.checkpoint_header(
                self.cluster_id,
                self.node_id,
                self.shard_id,
                new_term,
                snap_chain_csum,
            );

            let (comp_res, b1) = compact_wal_with_checkpoint(
                ctx,
                &self.dir,
                &mut self.log,
                tmp_name,
                dst_name,
                &hdr,
                buf,
                deadline,
                |off, dst| src_state.fill_checkpoint_payload(off, dst),
            )
            .await;
            buf = b1;
            if let Err(e) = comp_res {
                return (Err(e.to_os_error()), buf);
            }

            self.stats.checkpoints_written += 1;
        } else {
            if let Err(e) = self
                .log
                .compact_reset(ctx, 0, GENESIS_CHAIN_SEED, deadline)
                .await
            {
                return (Err(e.to_os_error()), buf);
            }

            let mut ckpt_name_buf = [0u8; 32];
            let ckpt_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut ckpt_name_buf);
            let (_, b2) =
                CheckpointStore::remove_durable(ctx, &self.dir, ckpt_name, buf, deadline).await;
            buf = b2;
        }

        self.copy_state_from(src_state, new_term, snap_chain_csum);
        (Ok(()), buf)
    }

    /// Persists a pre-encoded checkpoint buffer (`ckpt_<shard>.tmp` -> `fsync` -> `rename_at2` ->
    /// `fsync_dir`) via `CheckpointStore` before resetting `wal_<shard>.log` to `0`.
    pub async fn persist_preencoded_snapshot<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        has_ckpt: bool,
        deadline: Option<Deadline>,
    ) -> (Result<(), OsError>, IoBuf<'b>) {
        let mut target_lsn = self.state.applied_lsn();
        let mut target_hash = self.log.prev_hash();
        if has_ckpt {
            // Read the pre-encoded checkpoint header so `compact_reset` anchors the WAL at the
            // exact `(lsn, wal_chain_hash)` stored in the snapshot.
            let ckpt_id = LogIdentity::new(
                self.cluster_id,
                self.node_id,
                self.shard_id,
                CKPT_FILE_TAG_BASE | u32::from(self.shard_id),
            );

            if let Ok((hdr, _)) = carbyne_storage::decode_checkpoint_header(buf.as_slice(), ckpt_id)
            {
                target_lsn = hdr.lsn;
                target_hash = hdr.wal_chain_hash;
            }

            let mut tmp_name_buf = [0u8; 32];
            let tmp_name = format_shard_filename("ckpt", self.shard_id, "tmp", &mut tmp_name_buf);
            let mut dst_name_buf = [0u8; 32];
            let dst_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut dst_name_buf);
            let (res, b1) = CheckpointStore::write_preencoded_atomic(
                ctx, &self.dir, tmp_name, dst_name, buf, deadline,
            )
            .await;
            buf = b1;
            if let Err(e) = res {
                return (Err(e.to_os_error()), buf);
            }

            self.stats.checkpoints_written += 1;
        }

        if let Err(e) = self
            .log
            .compact_reset(ctx, target_lsn, target_hash, deadline)
            .await
        {
            return (Err(e.to_os_error()), buf);
        }

        if !has_ckpt {
            let mut ckpt_name_buf = [0u8; 32];
            let ckpt_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut ckpt_name_buf);
            let (_, b2) =
                CheckpointStore::remove_durable(ctx, &self.dir, ckpt_name, buf, deadline).await;
            buf = b2;
        }

        (Ok(()), buf)
    }

    /// Durably writes `ckpt_<shard>.dat` first and only then truncates `wal_<shard>.log` to `0`.
    pub async fn persist_installed_snapshot<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> (Result<(), OsError>, IoBuf<'b>) {
        if self.state.applied_lsn > 0 {
            let (ck_res, b1) = self.write_checkpoint_atomic(ctx, buf, deadline).await;
            buf = b1;
            if let Err(e) = ck_res {
                return (Err(e), buf);
            }
        }

        if let Err(e) = self
            .log
            .compact_reset(ctx, self.state.applied_lsn, self.log.prev_hash(), deadline)
            .await
        {
            return (Err(e.to_os_error()), buf);
        }

        if self.state.applied_lsn == 0 {
            let mut ckpt_name_buf = [0u8; 32];
            let ckpt_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut ckpt_name_buf);
            let (_, b2) =
                CheckpointStore::remove_durable(ctx, &self.dir, ckpt_name, buf, deadline).await;
            return (Ok(()), b2);
        }

        (Ok(()), buf)
    }

    /// Writes an atomic full-state checkpoint (`ckpt_<shard>.tmp` -> `fsync` -> `rename_at2` ->
    /// `fsync_dir`) via `carbyne_storage::CheckpointStore`.
    pub async fn write_checkpoint_atomic<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> (Result<(), OsError>, IoBuf<'b>) {
        if self.state.applied_lsn() != self.log.last_lsn() {
            return (Ok(()), buf);
        }

        let mut tmp_name_buf = [0u8; 32];
        let tmp_name = format_shard_filename("ckpt", self.shard_id, "tmp", &mut tmp_name_buf);
        let mut dst_name_buf = [0u8; 32];
        let dst_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut dst_name_buf);

        let hdr = self.state.checkpoint_header(
            self.cluster_id,
            self.node_id,
            self.shard_id,
            self.current_term,
            self.log.prev_hash(),
        );

        let (res, out_buf) = CheckpointStore::write_atomic_stream(
            ctx,
            &self.dir,
            tmp_name,
            dst_name,
            &hdr,
            buf,
            deadline,
            |off, dst| self.state.fill_checkpoint_payload(off, dst),
        )
        .await;
        match res {
            Ok(_) => {
                self.stats.checkpoints_written += 1;
                (Ok(()), out_buf)
            }
            Err(e) => (Err(e.to_os_error()), out_buf),
        }
    }

    /// Gracefully closes both `log` and `dir` on the completion ring.
    pub async fn close(self, ctx: ShardCtx<'_>) {
        let _ = self.log.close(ctx).await;
        let _ = ctx.close_raw(self.dir.into_raw(), None).await;
    }
}

// ============================================================================
// 4. Dual-Protocol Wire (`RRPC`) + HTTP/1.1 Stream Framing & Codec
// ============================================================================

/// Wire & HTTP RPC operation codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RpcOp {
    Get = 1,
    Put = 2,
    Delete = 3,
    Health = 4,
    ReplPrepare = 10,
    ReplVote = 11,
    ReplCommit = 12,
}

impl RpcOp {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Get),
            2 => Some(Self::Put),
            3 => Some(Self::Delete),
            4 => Some(Self::Health),
            10 => Some(Self::ReplPrepare),
            11 => Some(Self::ReplVote),
            12 => Some(Self::ReplCommit),
            _ => None,
        }
    }
}

/// RPC response status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RpcStatus {
    Ok = 0,
    Created = 1,
    NotFound = 2,
    StaleTerm = 3,
    Overloaded = 4,
    BadRequest = 5,
    InternalError = 6,
}

impl RpcStatus {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::Created,
            2 => Self::NotFound,
            3 => Self::StaleTerm,
            4 => Self::Overloaded,
            5 => Self::BadRequest,
            _ => Self::InternalError,
        }
    }
}

/// Decoded binary or HTTP/1.1 request/response frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcFrame {
    pub is_http: bool,
    pub keep_alive: bool,
    pub op: RpcOp,
    pub status: RpcStatus,
    pub client_id: u32,
    pub req_id: u64,
    pub term: u64,
    pub lsn: u64,
    pub key: KvKey,
    pub val_len: u16,
    pub val: [u8; MAX_VAL_LEN],
}

impl RpcFrame {
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn new_wire_req(
        op: RpcOp,
        client_id: u32,
        req_id: u64,
        key: KvKey,
        value: &[u8],
    ) -> Option<Self> {
        if value.len() > MAX_VAL_LEN {
            return None;
        }

        let mut val = [0u8; MAX_VAL_LEN];
        if !value.is_empty() {
            val.get_mut(..value.len())?.copy_from_slice(value);
        }

        Some(Self {
            is_http: false,
            keep_alive: true,
            op,
            status: RpcStatus::Ok,
            client_id,
            req_id,
            term: 0,
            lsn: 0,
            key,
            val_len: value.len() as u16,
            val,
        })
    }

    #[must_use]
    #[inline]
    pub fn value_bytes(&self) -> &[u8] {
        self.val.get(..(self.val_len as usize)).unwrap_or(&[])
    }

    /// Encodes a `40 B` header + `key` + `val` + `8 B` trailer binary `RRPC` frame into `dst`.
    pub fn encode_wire(&self, dst: &mut IoBuf<'_>) -> Result<usize, CapError> {
        let klen = self.key.len as usize;
        let vlen = self.val_len as usize;
        let total = WIRE_HEADER_BYTES + klen + vlen;
        dst.clear();
        dst.resize_zeroed(total)?;
        let b = dst.as_mut_slice();
        put_le_u32(b, 0, WIRE_MAGIC);
        put_u8(b, 4, self.op as u8);
        put_u8(b, 5, self.status as u8);
        put_u8(b, 6, self.key.len);
        put_u8(b, 7, u8::from(self.keep_alive));
        put_le_u16(b, 8, self.val_len);
        put_le_u16(b, 10, 0);
        put_le_u32(b, 12, self.client_id);
        put_le_u64(b, 16, self.req_id);
        put_le_u64(b, 24, self.lsn);
        put_le_u64(b, 32, self.term);
        if let Some(kd) = b.get_mut(WIRE_HEADER_BYTES..WIRE_HEADER_BYTES + klen) {
            kd.copy_from_slice(self.key.as_bytes());
        }

        if let Some(vd) = b.get_mut(WIRE_HEADER_BYTES + klen..total) {
            vd.copy_from_slice(self.value_bytes());
        }

        let csum = checksum64(u64::from(WIRE_MAGIC), b);
        dst.put_slice(&csum.to_le_bytes())?;
        Ok(total + 8)
    }

    /// Encodes a standard HTTP/1.1 response into `dst` via `carbyne-http`.
    pub fn encode_http_response(
        &self,
        served_shard: u16,
        dst: &mut IoBuf<'_>,
    ) -> Result<usize, CapError> {
        let status = match self.status {
            RpcStatus::Ok => StatusCode::OK,
            RpcStatus::Created => StatusCode::CREATED,
            RpcStatus::NotFound => StatusCode::NOT_FOUND,
            RpcStatus::Overloaded | RpcStatus::StaleTerm => StatusCode::SERVICE_UNAVAILABLE,
            RpcStatus::BadRequest => StatusCode::BAD_REQUEST,
            RpcStatus::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
        };

        let body = self.value_bytes();
        let mut shard_s = InlineStr::<8>::new();
        let mut req_s = InlineStr::<24>::new();
        let mut lsn_s = InlineStr::<24>::new();
        let _ = write!(shard_s, "{served_shard}");
        let _ = write!(req_s, "{}", self.req_id);
        let _ = write!(lsn_s, "{}", self.lsn);

        let mut hdrs = Headers::<8>::new();
        let _ = hdrs.append("x-carbyne-shard", shard_s.as_str());
        let _ = hdrs.append("x-carbyne-req-id", req_s.as_str());
        let _ = hdrs.append("x-carbyne-lsn", lsn_s.as_str());

        let mut hdr_mem = [core::mem::MaybeUninit::uninit(); 256];
        let mut hdr = ByteBuf::from_uninit_slice(&mut hdr_mem);
        encode_response_head(
            Version::Http11,
            status,
            &hdrs,
            Some(body.len() as u64),
            false,
            self.keep_alive,
            None,
            &mut hdr,
        )?;

        dst.clear();
        dst.put_slice(hdr.as_bytes())?;
        dst.put_slice(body)?;
        Ok(dst.len())
    }
}

/// Outcome of attempting to decode one complete `RRPC` or `HTTP/1.1` message from a stream buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum DecodePoll {
    NeedMoreBytes,
    Frame { frame: RpcFrame, consumed: usize },
    ProtocolError,
}

/// Stream-safe parser handling arbitrary `1 B` TCP splits and coalesced back-to-back requests
/// for BOTH `RRPC` binary frames and `HTTP/1.1` requests (`GET /healthz`, `GET|PUT|DELETE /kv/<key>`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn try_decode_request_stream(buf: &[u8]) -> DecodePoll {
    let Some(&first) = buf.first() else {
        return DecodePoll::NeedMoreBytes;
    };

    // `WIRE_MAGIC = 0x5252_5043` -> little-endian byte 0 is `0x43` (`'C'`), whereas HTTP methods
    // start with `'G'` (`GET`), `'P'` (`PUT`), or `'D'` (`DELETE`) — check exact 4-byte prefix!
    if first == 0x43 {
        if buf.len() < WIRE_HEADER_BYTES + 8 {
            return DecodePoll::NeedMoreBytes;
        }

        if get_le_u32(buf, 0) != WIRE_MAGIC {
            return DecodePoll::ProtocolError;
        }

        let Some(op) = RpcOp::from_u8(get_u8(buf, 4)) else {
            return DecodePoll::ProtocolError;
        };

        let status = RpcStatus::from_u8(get_u8(buf, 5));
        let klen = get_u8(buf, 6) as usize;
        let keep_alive = get_u8(buf, 7) != 0;
        let vlen = get_le_u16(buf, 8) as usize;
        if klen > MAX_KEY_LEN || vlen > MAX_VAL_LEN {
            return DecodePoll::ProtocolError;
        }

        let body_end = WIRE_HEADER_BYTES + klen + vlen;
        let total = body_end + 8;
        if buf.len() < total {
            return DecodePoll::NeedMoreBytes;
        }

        let expected_csum = checksum64(u64::from(WIRE_MAGIC), buf.get(..body_end).unwrap_or(&[]));
        let wire_csum = get_le_u64(buf, body_end);
        if expected_csum != wire_csum {
            return DecodePoll::ProtocolError;
        }

        let mut key_bytes = [0u8; MAX_KEY_LEN];
        if klen > 0
            && let Some(ks) = buf.get(WIRE_HEADER_BYTES..WIRE_HEADER_BYTES + klen)
            && let Some(kd) = key_bytes.get_mut(..klen)
        {
            kd.copy_from_slice(ks);
        }

        let mut val = [0u8; MAX_VAL_LEN];
        if vlen > 0
            && let Some(vs) = buf.get(WIRE_HEADER_BYTES + klen..body_end)
            && let Some(vd) = val.get_mut(..vlen)
        {
            vd.copy_from_slice(vs);
        }

        #[allow(clippy::cast_possible_truncation)]
        let frame = RpcFrame {
            is_http: false,
            keep_alive,
            op,
            status,
            client_id: get_le_u32(buf, 12),
            req_id: get_le_u64(buf, 16),
            term: get_le_u64(buf, 32),
            lsn: get_le_u64(buf, 24),
            key: KvKey {
                len: klen as u8,
                bytes: key_bytes,
            },
            val_len: vlen as u16,
            val,
        };

        return DecodePoll::Frame {
            frame,
            consumed: total,
        };
    }

    // HTTP/1.1 request parser via `carbyne-http` (`GET /healthz`, `GET|PUT|DELETE /kv/<key>`):
    let limits = HttpLimits {
        max_request_line_bytes: 512,
        max_header_bytes: 512,
        max_headers: 16,
        max_body_bytes: MAX_VAL_LEN as u64,
        ..HttpLimits::STANDARD
    };

    let (head, head_len) = match parse_request_head::<16>(buf, &limits) {
        Ok(H1ParseStatus::Complete { head, head_len }) => (head, head_len),
        Ok(H1ParseStatus::NeedMore) => {
            return if buf.len() >= 512 {
                DecodePoll::ProtocolError
            } else {
                DecodePoll::NeedMoreBytes
            };
        }
        Ok(H1ParseStatus::H2PriorKnowledge) | Err(_) => return DecodePoll::ProtocolError,
    };

    let content_len = match head.framing {
        BodyFraming::None => 0usize,
        BodyFraming::ContentLength(n) => {
            let Ok(cl) = usize::try_from(n) else {
                return DecodePoll::ProtocolError;
            };

            if cl > MAX_VAL_LEN {
                return DecodePoll::ProtocolError;
            }

            cl
        }
        BodyFraming::Chunked | BodyFraming::CloseDelimited | BodyFraming::Tunnel => {
            return DecodePoll::ProtocolError;
        }
    };

    let mut req_id = 0u64;
    let mut client_id = 0u32;
    let mut http_term = 0u64;

    for h in head.headers.as_slice() {
        let name = h.name.as_str();
        let val = h.value.as_bytes();
        if name.eq_ignore_ascii_case("x-client-id") {
            let Some(cid) = carbyne_text::parse_u64_ascii(val)
                .ok()
                .and_then(|v| u32::try_from(v).ok())
            else {
                return DecodePoll::ProtocolError;
            };

            client_id = cid;
        } else if name.eq_ignore_ascii_case("x-request-id") {
            let Ok(rid) = carbyne_text::parse_u64_ascii(val) else {
                return DecodePoll::ProtocolError;
            };

            req_id = rid;
        } else if name.eq_ignore_ascii_case("x-term") {
            let Ok(t) = carbyne_text::parse_u64_ascii(val) else {
                return DecodePoll::ProtocolError;
            };

            http_term = t;
        }
    }

    let total = head_len + content_len;
    if buf.len() < total {
        return DecodePoll::NeedMoreBytes;
    }

    let path = head.target.path();
    let (op, key) = if head.method == Method::Get && path == "/healthz" {
        (RpcOp::Health, KvKey::EMPTY)
    } else if let Some(raw_k) = path.as_bytes().strip_prefix(b"/kv/") {
        let Some(k) = KvKey::from_slice(raw_k) else {
            return DecodePoll::ProtocolError;
        };

        let m_op = match head.method {
            Method::Get => RpcOp::Get,
            Method::Put => RpcOp::Put,
            Method::Delete => RpcOp::Delete,
            _ => return DecodePoll::ProtocolError,
        };

        (m_op, k)
    } else {
        return DecodePoll::ProtocolError;
    };

    let mut val = [0u8; MAX_VAL_LEN];
    if content_len > 0
        && let Some(bs) = buf.get(head_len..total)
        && let Some(vd) = val.get_mut(..content_len)
    {
        vd.copy_from_slice(bs);
    }

    #[allow(clippy::cast_possible_truncation)]
    DecodePoll::Frame {
        frame: RpcFrame {
            is_http: true,
            keep_alive: head.keep_alive,
            op,
            status: RpcStatus::Ok,
            client_id,
            req_id,
            term: http_term,
            lsn: 0,
            key,
            val_len: content_len as u16,
            val,
        },
        consumed: total,
    }
}

/// Decodes an HTTP/1.1 client response via `carbyne-http`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedHttpResponse {
    pub status_code: u16,
    pub served_shard: u16,
    pub has_req_id: bool,
    pub req_id: u64,
    pub lsn: u64,
    pub body_len: u16,
    pub body: [u8; MAX_VAL_LEN],
    pub consumed: usize,
}

#[must_use]
pub fn try_decode_http_response(buf: &[u8]) -> Option<DecodedHttpResponse> {
    let limits = HttpLimits {
        max_request_line_bytes: 512,
        max_header_bytes: 512,
        max_headers: 16,
        max_body_bytes: MAX_VAL_LEN as u64,
        ..HttpLimits::STANDARD
    };

    let H1ParseStatus::Complete { head, head_len } =
        parse_response_head::<16>(buf, Method::Get, &limits).ok()?
    else {
        return None;
    };

    let content_len = match head.framing {
        BodyFraming::None => 0usize,
        BodyFraming::ContentLength(n) => {
            let cl = usize::try_from(n).ok()?;
            if cl > MAX_VAL_LEN {
                return None;
            }

            cl
        }
        BodyFraming::Chunked | BodyFraming::CloseDelimited | BodyFraming::Tunnel => return None,
    };

    let mut served_shard = 0u16;
    let mut has_req_id = false;
    let mut req_id = 0u64;
    let mut lsn = 0u64;

    for h in head.headers.as_slice() {
        let name = h.name.as_str();
        let val = h.value.as_bytes();
        if name.eq_ignore_ascii_case("x-carbyne-shard") {
            served_shard = carbyne_text::parse_u64_ascii(val)
                .ok()
                .and_then(|v| u16::try_from(v).ok())?;
        } else if name.eq_ignore_ascii_case("x-carbyne-req-id") {
            req_id = carbyne_text::parse_u64_ascii(val).ok()?;
            has_req_id = true;
        } else if name.eq_ignore_ascii_case("x-carbyne-lsn") {
            lsn = carbyne_text::parse_u64_ascii(val).ok()?;
        }
    }

    let total = head_len + content_len;
    if buf.len() < total {
        return None;
    }

    let mut body = [0u8; MAX_VAL_LEN];
    if content_len > 0 {
        body.get_mut(..content_len)?
            .copy_from_slice(buf.get(head_len..total)?);
    }

    #[allow(clippy::cast_possible_truncation)]
    Some(DecodedHttpResponse {
        status_code: head.status.as_u16(),
        served_shard,
        has_req_id,
        req_id,
        lsn,
        body_len: content_len as u16,
        body,
        consumed: total,
    })
}

/// Bounded per-connection stream accumulator (`512 B`) that handles arbitrary TCP segmentation.
#[derive(Debug)]
pub struct StreamAccum {
    buf: [u8; 512],
    len: usize,
}

impl Default for StreamAccum {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamAccum {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; 512],
            len: 0,
        }
    }

    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    pub fn push(&mut self, data: &[u8]) -> Result<(), CapError> {
        if self.len.saturating_add(data.len()) > self.buf.len() {
            return Err(CapError);
        }

        if let Some(dst) = self.buf.get_mut(self.len..self.len + data.len()) {
            dst.copy_from_slice(data);
            self.len += data.len();
            Ok(())
        } else {
            Err(CapError)
        }
    }

    pub fn consume(&mut self, n: usize) {
        if n >= self.len {
            self.len = 0;
            return;
        }

        self.buf.copy_within(n..self.len, 0);
        self.len -= n;
    }
}

// ============================================================================
// 5. Cross-Shard Zero-Copy `ForeignIoBuf` SPSC Message & Generational Correlation
// ============================================================================

/// Cross-shard message shared identically between hardware `SmpMesh<'s, FlagshipSmpMsg<'s>>`
/// and simulated `SimSmp<'s, FlagshipSmpMsg<'s>>`!
///
/// Carries the caller's leased [`ForeignIoBuf<'s>`] across CPU cores with **zero byte copies**,
/// paired with a generational [`SlotKey`] correlation token (`M8` ABA-proof).
#[derive(Debug)]
pub enum FlagshipSmpMsg<'s> {
    /// Forwarded KV request from `origin_shard` owning `payload_buf` (`ForeignIoBuf<'s>`).
    ForwardReq {
        origin_shard: ShardId,
        reply_slot: SlotKey,
        op: RpcOp,
        client_id: u32,
        req_id: u64,
        term: u64,
        lsn: u64,
        key: KvKey,
        payload_buf: ForeignIoBuf<'s>,
    },

    /// Completed response returning `payload_buf` back to `origin_shard` for `try_reclaim_into_pool`.
    ForwardResp {
        reply_slot: SlotKey,
        status: RpcStatus,
        served_shard: u16,
        lsn: u64,
        payload_buf: ForeignIoBuf<'s>,
    },

    /// Graceful cluster/server shutdown broadcast initiated by `SignalCap` (`SIGTERM`/`SIGINT`) or test driver.
    Shutdown,
}

/// Generational waiter table on an ingress shard correlating cross-shard `ForwardResp` replies (`M8`).
#[derive(Debug)]
pub struct PendingSmpSlot<'s> {
    pub waiter_task: Option<SlotKey>,
    pub completed: Option<(RpcStatus, u16, u64, ForeignIoBuf<'s>)>,
}

/// Reusable async Wire + HTTP/1.1 client over `ShardCtx` + `TcpConn`.
///
/// Enforces strict request-ID correlation (`M8`) and poisons the stream on any timeout or framing
/// error so a delayed response from a timed-out request can NEVER be misattributed to a later call!
#[derive(Debug)]
pub struct FlagshipClient {
    conn: TcpConn,
    accum: StreamAccum,
    client_id: u32,
    next_seq: u64,
    poisoned: bool,
}

impl FlagshipClient {
    #[must_use]
    pub const fn new(conn: TcpConn, client_id: u32) -> Self {
        Self::with_initial_seq(conn, client_id, 1)
    }

    #[must_use]
    pub const fn with_initial_seq(conn: TcpConn, client_id: u32, initial_seq: u64) -> Self {
        Self {
            conn,
            accum: StreamAccum::new(),
            client_id,
            next_seq: if initial_seq == 0 { 1 } else { initial_seq },
            poisoned: false,
        }
    }

    #[must_use]
    #[inline]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    #[must_use]
    #[inline]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn call_wire_with_term<'a>(
        &mut self,
        ctx: ShardCtx<'a>,
        mut buf: IoBuf<'a>,
        op: RpcOp,
        term: u64,
        lsn: u64,
        key: KvKey,
        value: &[u8],
        deadline: Option<Deadline>,
    ) -> (Result<RpcFrame, OsError>, IoBuf<'a>) {
        if self.poisoned {
            return (Err(sim_err(ErrorKind::BrokenPipe)), buf);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let Some(mut req) = RpcFrame::new_wire_req(op, self.client_id, seq, key, value) else {
            return (Err(sim_err(ErrorKind::InvalidInput)), buf);
        };

        req.term = term;
        req.lsn = lsn;
        if req.encode_wire(&mut buf).is_err() {
            return (Err(sim_err(ErrorKind::OutOfMemory)), buf);
        }

        let (s_res, b1) = ctx.send_all(&self.conn, buf, deadline).await;
        buf = b1;
        if let Err(e) = s_res {
            self.poisoned = true;
            return (Err(e.err), buf);
        }

        loop {
            match try_decode_request_stream(self.accum.as_bytes()) {
                DecodePoll::Frame { frame, consumed } => {
                    self.accum.consume(consumed);
                    if frame.req_id != seq {
                        self.poisoned = true;
                        return (Err(sim_err(ErrorKind::Protocol)), buf);
                    }

                    return (Ok(frame), buf);
                }
                DecodePoll::ProtocolError => {
                    self.poisoned = true;
                    return (Err(sim_err(ErrorKind::Protocol)), buf);
                }
                DecodePoll::NeedMoreBytes => {}
            }

            buf.clear();
            let (r_res, b2) = ctx.recv_some(&self.conn, buf, deadline).await;
            buf = b2;

            match r_res {
                Ok(0) => {
                    self.poisoned = true;
                    return (Err(sim_err(ErrorKind::ConnectionReset)), buf);
                }
                Ok(n) => {
                    let chunk = buf.as_slice().get(..n).unwrap_or(&[]);
                    if self.accum.push(chunk).is_err() {
                        self.poisoned = true;
                        return (Err(sim_err(ErrorKind::MessageTooLarge)), buf);
                    }
                }
                Err(e) => {
                    self.poisoned = true;
                    return (Err(e), buf);
                }
            }
        }
    }

    /// Sends a binary framed `RRPC` request (`Put` / `Get` / `Delete` / `Health`) and awaits the
    /// matching CRC-verified `RpcFrame` reply.
    pub async fn call_wire<'a>(
        &mut self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        op: RpcOp,
        key: KvKey,
        value: &[u8],
        deadline: Option<Deadline>,
    ) -> (Result<RpcFrame, OsError>, IoBuf<'a>) {
        self.call_wire_with_term(ctx, buf, op, 0, 0, key, value, deadline)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn call_http_with_term<'a>(
        &mut self,
        ctx: ShardCtx<'a>,
        mut buf: IoBuf<'a>,
        method: &str,
        path: &str,
        term: u64,
        body: &[u8],
        deadline: Option<Deadline>,
    ) -> (Result<DecodedHttpResponse, OsError>, IoBuf<'a>) {
        if self.poisoned {
            return (Err(sim_err(ErrorKind::BrokenPipe)), buf);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        buf.clear();

        {
            let Ok(parsed_method) = Method::parse(method.as_bytes()) else {
                return (Err(sim_err(ErrorKind::InvalidInput)), buf);
            };

            let mut cid_s = InlineStr::<16>::new();
            let mut seq_s = InlineStr::<24>::new();
            let mut term_s = InlineStr::<24>::new();
            let _ = write!(cid_s, "{}", self.client_id);
            let _ = write!(seq_s, "{seq}");
            let _ = write!(term_s, "{term}");
            let mut hdrs = Headers::<8>::new();
            let _ = hdrs.append("x-client-id", cid_s.as_str());
            let _ = hdrs.append("x-request-id", seq_s.as_str());
            let _ = hdrs.append("x-term", term_s.as_str());
            let mut hdr_mem = [core::mem::MaybeUninit::uninit(); 256];
            let mut hdr = ByteBuf::from_uninit_slice(&mut hdr_mem);

            if encode_request_head(
                parsed_method,
                path,
                Version::Http11,
                Some("carbyne"),
                &hdrs,
                Some(body.len() as u64),
                &mut hdr,
            )
            .is_err()
                || buf.put_slice(hdr.as_bytes()).is_err()
                || buf.put_slice(body).is_err()
            {
                return (Err(sim_err(ErrorKind::OutOfMemory)), buf);
            }
        }

        let (s_res, b1) = ctx.send_all(&self.conn, buf, deadline).await;
        buf = b1;
        if let Err(e) = s_res {
            self.poisoned = true;
            return (Err(e.err), buf);
        }

        loop {
            if let Some(resp) = try_decode_http_response(self.accum.as_bytes()) {
                self.accum.consume(resp.consumed);
                if !resp.has_req_id || resp.req_id != seq {
                    self.poisoned = true;
                    return (Err(sim_err(ErrorKind::Protocol)), buf);
                }

                return (Ok(resp), buf);
            }

            buf.clear();
            let (r_res, b2) = ctx.recv_some(&self.conn, buf, deadline).await;
            buf = b2;

            match r_res {
                Ok(0) => {
                    self.poisoned = true;
                    return (Err(sim_err(ErrorKind::ConnectionReset)), buf);
                }
                Ok(n) => {
                    let chunk = buf.as_slice().get(..n).unwrap_or(&[]);
                    if self.accum.push(chunk).is_err() {
                        self.poisoned = true;
                        return (Err(sim_err(ErrorKind::MessageTooLarge)), buf);
                    }
                }
                Err(e) => {
                    self.poisoned = true;
                    return (Err(e), buf);
                }
            }
        }
    }

    /// Sends a standard HTTP/1.1 request (`GET /healthz`, `GET /kv/<k>`, `PUT /kv/<k>`,
    /// `DELETE /kv/<k>`) with keep-alive and decodes the HTTP/1.1 response!
    pub async fn call_http<'a>(
        &mut self,
        ctx: ShardCtx<'a>,
        buf: IoBuf<'a>,
        method: &str,
        path: &str,
        body: &[u8],
        deadline: Option<Deadline>,
    ) -> (Result<DecodedHttpResponse, OsError>, IoBuf<'a>) {
        self.call_http_with_term(ctx, buf, method, path, 0, body, deadline)
            .await
    }

    pub async fn close(self, ctx: ShardCtx<'_>) {
        let _ = ctx.close_raw(self.conn.into_raw(), None).await;
    }
}

// ============================================================================
// 6. Multi-Node × Multi-Shard Quorum WAL + Sharded RPC Swarm Campaign (`run_flagship_seed`)
// ============================================================================

const MAX_SWARM_NODES: usize = 5;
const MAX_SWARM_SHARDS: usize = 4;
const ORACLE_KEY_SPACE: usize = 8;
const CLUSTER_ID: u64 = 0x5243_4F52_455F_3832;
static HEAL_DISABLE_WORDS: [u64; 0] = [];

type OracleLogItem = (u64, u8, KvKey, [u8; 16], u8);

#[derive(Debug, Clone, Copy)]
struct KeyHistory {
    confirmed: Option<(u64, u64, [u8; 16], u8)>,
    indeterminate: [(u64, [u8; 16], u8); 4],
    indeterminate_len: u8,
}

impl KeyHistory {
    const EMPTY: Self = Self {
        confirmed: None,
        indeterminate: [(0, [0u8; 16], 0); 4],
        indeterminate_len: 0,
    };
}

/// Ground-truth linearizability & log-matching oracle verifying every acknowledged quorum commit
/// and cross-checking replica convergence across crashes, partitions, bitrot, and failovers.
#[derive(Debug, Clone, Copy)]
struct LinearizabilityOracle {
    keys: [KeyHistory; ORACLE_KEY_SPACE],
    committed_log: [Option<OracleLogItem>; 64],
    highest_committed_lsn: [u64; MAX_SWARM_SHARDS],
    total_committed_writes: u32,
    total_verified_reads: u32,
}

impl LinearizabilityOracle {
    const fn new() -> Self {
        Self {
            keys: [KeyHistory::EMPTY; ORACLE_KEY_SPACE],
            committed_log: [None; 64],
            highest_committed_lsn: [0; MAX_SWARM_SHARDS],
            total_committed_writes: 0,
            total_verified_reads: 0,
        }
    }

    fn note_attempt(&mut self, key_idx: usize, term: u64, val: &[u8]) {
        let Some(kh) = self.keys.get_mut(key_idx) else {
            return;
        };

        let mut v16 = [0u8; 16];
        let vlen = val.len().min(16);
        if let Some(dst) = v16.get_mut(..vlen)
            && let Some(src) = val.get(..vlen)
        {
            dst.copy_from_slice(src);
        }

        #[allow(clippy::cast_possible_truncation)]
        let vlen_u8 = vlen as u8;
        let slot_idx = (kh.indeterminate_len as usize) % kh.indeterminate.len();
        if let Some(slot) = kh.indeterminate.get_mut(slot_idx) {
            *slot = (term, v16, vlen_u8);
        }

        if (kh.indeterminate_len as usize) < kh.indeterminate.len() {
            kh.indeterminate_len += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_commit(
        &mut self,
        shard: usize,
        lsn: u64,
        term: u64,
        key_idx: usize,
        op: WalOpKind,
        key: KvKey,
        val: &[u8],
    ) -> bool {
        if let Some(prev_hi) = self.highest_committed_lsn.get_mut(shard)
            && lsn > *prev_hi
        {
            *prev_hi = lsn;
        }

        let mut v16 = [0u8; 16];
        let vlen = val.len().min(16);
        if let Some(dst) = v16.get_mut(..vlen)
            && let Some(src) = val.get(..vlen)
        {
            dst.copy_from_slice(src);
        }

        #[allow(clippy::cast_possible_truncation)]
        let vlen_u8 = vlen as u8;
        #[allow(clippy::cast_possible_truncation)]
        let log_slot = ((shard * 16) + ((lsn as usize) % 16)) % self.committed_log.len();
        if let Some(existing) = self.committed_log.get(log_slot).copied().flatten() {
            // Log-matching invariant: if the same `(shard, lsn)` was already recorded, key & op & val must match!
            if existing.0 == lsn
                && (existing.1 != (op as u8)
                    || existing.2 != key
                    || existing.3 != v16
                    || existing.4 != vlen_u8)
            {
                return false;
            }
        }

        if let Some(slot) = self.committed_log.get_mut(log_slot) {
            *slot = Some((lsn, op as u8, key, v16, vlen_u8));
        }

        if let Some(kh) = self.keys.get_mut(key_idx) {
            match op {
                WalOpKind::Put => {
                    if let Some((old_lsn, _, old_v, old_len)) = kh.confirmed {
                        if lsn == old_lsn && (old_v != v16 || old_len != vlen_u8) {
                            return false;
                        }

                        if lsn >= old_lsn {
                            kh.confirmed = Some((lsn, term, v16, vlen_u8));
                        }
                    } else {
                        kh.confirmed = Some((lsn, term, v16, vlen_u8));
                    }

                    // Prune any indeterminate attempts from `<= term` since this write succeeded:
                    let mut write_pos = 0usize;
                    let count = (kh.indeterminate_len as usize).min(kh.indeterminate.len());
                    for read_pos in 0..count {
                        if let Some(att) = kh.indeterminate.get(read_pos).copied()
                            && att.0 > term
                        {
                            if let Some(dst) = kh.indeterminate.get_mut(write_pos) {
                                *dst = att;
                            }

                            write_pos += 1;
                        }
                    }

                    #[allow(clippy::cast_possible_truncation)]
                    {
                        kh.indeterminate_len = write_pos as u8;
                    }
                }
                WalOpKind::Delete => {
                    kh.confirmed = None;
                    kh.indeterminate_len = 0;
                }
                WalOpKind::NoopBarrier => {}
            }
        }

        self.total_committed_writes = self.total_committed_writes.saturating_add(1);
        true
    }

    fn verify_final_key(&self, key_idx: usize, actual: Option<(&[u8], u64)>) -> bool {
        let Some(kh) = self.keys.get(key_idx) else {
            return false;
        };

        let att_count = (kh.indeterminate_len as usize).min(kh.indeterminate.len());
        match (kh.confirmed, actual) {
            (Some((conf_lsn, conf_term, conf_v, conf_sz)), Some((got_v, got_lsn))) => {
                let conf_slice = conf_v.get(..(conf_sz as usize)).unwrap_or(&[]);
                if got_v == conf_slice && got_lsn >= conf_lsn {
                    return true;
                }

                if got_lsn > conf_lsn {
                    for i in 0..att_count {
                        if let Some((att_term, att_v, att_sz)) = kh.indeterminate.get(i)
                            && *att_term >= conf_term
                        {
                            let att_slice = att_v.get(..(*att_sz as usize)).unwrap_or(&[]);
                            if got_v == att_slice {
                                return true;
                            }
                        }
                    }
                }

                false
            }
            (Some(_), None) => false,
            (None, None) => true,
            (None, Some((got_v, got_lsn))) => {
                if got_lsn == 0 {
                    return false;
                }

                for i in 0..att_count {
                    if let Some((_, att_v, att_sz)) = kh.indeterminate.get(i) {
                        let att_slice = att_v.get(..(*att_sz as usize)).unwrap_or(&[]);
                        if got_v == att_slice {
                            return true;
                        }
                    }
                }

                false
            }
        }
    }
}

#[derive(Debug)]
struct SimShardSlot<'a> {
    wal: Option<ShardWalEngine<'a>>,
    pending: SlotMap<'a, PendingSmpSlot<'a>>,
    rpc_sem: Semaphore<'a>,
    gate: Gate<'a>,
    listener_addr: Option<SocketAddr>,
}

/// Executes one deterministic seed of the Flagship Multi-Node × Multi-Shard Replicated WAL +
/// Sharded Wire/HTTP RPC Engine inside `SimEngine`.
///
/// Exercises:
/// - `M` replica nodes (`>= 3` for majority quorum) × `K` shards per node (`TopologyMap::shard_for_hash`).
/// - Zero-copy `ForeignIoBuf` cross-shard forwarding over `SimSmp` + generational `SlotKey` correlation.
/// - Both Binary Wire (`RRPC`) AND `HTTP/1.1` (`PUT /kv/<k>`, `GET /kv/<k>`, `GET /healthz`) over `SimNet`.
/// - Quorum `ReplPrepare` -> `512 B` sector-aligned `WalRecord` + `fdatasync` -> `ReplVote` -> `ReplCommit`
///   with monotonic `term` fencing against asymmetric network partitions + `SimClock` skew.
/// - Seeded power-cord-pull `sim.crash_node(victim)` + `sim.reboot_node(victim)` + crash-safe WAL/checkpoint recovery.
/// - Phase 1 Chaos (continuous linearizability safety checks) + Phase 2 Heal & Anti-Entropy Catchup
///   (asserting 100% replica state & LSN convergence + `Gate` & `IoPool` conservation!).
#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
pub fn run_flagship_seed(
    arena: &mut Arena<'_>,
    seed: Seed,
    profile: SwarmProfile,
    filter: Option<FaultFilter<'_>>,
    nodes_req: u16,
    shards_req: u16,
    chaos_ms: u64,
) -> Result<SingleSeedRun, SwarmFailure> {
    let nodes = nodes_req.clamp(1, MAX_SWARM_NODES as u16);
    let shards = shards_req.clamp(1, MAX_SWARM_SHARDS as u16);
    let quorum = (nodes / 2) + 1;

    let mut cfg = SimConfig::new(seed, nodes, shards);
    cfg.profile = profile;
    cfg.event_wheel_cap = 512;
    cfg.max_tasks_per_shard = 32;
    cfg.max_timers_per_shard = 32;
    cfg.max_io_per_shard = 32;
    cfg.io_buf_size = 4_096;
    cfg.io_bufs_per_shard = 12;
    cfg.node_partition_bytes = (shards as usize) * (208 * 1024);
    cfg.trace_ring_bytes = 4_096;
    cfg.max_recorded_faults = 256;
    cfg.max_buggify_sites = 32;

    cfg.storage = SimStorageConfig {
        num_nodes: nodes,
        max_inodes_per_node: 16,
        max_open_handles: 48,
        sector_pool_cap: 384,
        max_sectors_per_node: 160,
    };

    cfg.net = SimNetConfig {
        num_nodes: nodes,
        max_sockets: 96,
        packet_pool_cap: 160,
        ephemeral_port_limit: 2_048,
    };

    let mut sim = SimEngine::new_in(arena, cfg).map_err(SwarmFailure::Alloc)?;
    sim.set_fault_filter(Some(FaultFilter::new(&HEAL_DISABLE_WORDS, 0)));

    arena.section("flagship.smp");
    let smp_val = SimSmp::<FlagshipSmpMsg<'_>>::new_in(arena, nodes, shards, 16)
        .map_err(SwarmFailure::Alloc)?;
    let smp: &_ = arena.alloc_val(smp_val).map_err(SwarmFailure::Alloc)?;

    arena.section("flagship.state");
    let oracle = arena
        .alloc_val(RefCell::new(LinearizabilityOracle::new()))
        .map_err(SwarmFailure::Alloc)?;
    let safety_err = arena
        .alloc_val(core::cell::Cell::new(0u32))
        .map_err(SwarmFailure::Alloc)?;
    let round_done = arena
        .alloc_val(core::cell::Cell::new(false))
        .map_err(SwarmFailure::Alloc)?;

    let total_shard_slots = (nodes as usize) * (shards as usize);
    let shard_states: &_ = arena
        .alloc_with(total_shard_slots, |_| RefCell::new(None))
        .map_err(SwarmFailure::Alloc)?;
    for (idx, cell) in shard_states.iter().enumerate() {
        let n_id = (idx / (shards as usize)) as u16;
        let s_id = (idx % (shards as usize)) as u16;
        let sync_base = ((u64::from(n_id) + 1) << 16) | u64::from(s_id);
        let pending = SlotMap::new_in(arena, 16).map_err(SwarmFailure::Alloc)?;
        let rpc_sem =
            Semaphore::new_with_id_in(arena, sync_base | 1, 8, 16).map_err(SwarmFailure::Alloc)?;
        let gate = Gate::new_with_id_in(arena, sync_base | 2, 4).map_err(SwarmFailure::Alloc)?;

        *cell.borrow_mut() = Some(SimShardSlot {
            wal: None,
            pending,
            rpc_sem,
            gate,
            listener_addr: None,
        });
    }

    arena.section("flagship.services");
    boot_online_node_services(&mut sim, arena, shard_states, smp, nodes, shards, 1)?;
    let boot_out =
        sim.run_with_smp_until(smp, carbyne_time::Instant::from_nanos(20_000_000), 50_000);
    if let RunOutcome::Deadlocked(rep) = boot_out {
        return Err(SwarmFailure::Deadlocked {
            seed,
            stalled_tasks: rep.stalled_tasks,
        });
    }

    sim.set_fault_filter(filter);

    let mut chaos_rng = Rng::from_seed(seed.derive(b"flagship.chaos", 0));
    let mut term = 2u64;
    let leader_node = (chaos_rng.next_u64() % u64::from(nodes)) as u16;

    if nodes >= 3 && chaos_rng.next_u64().trailing_zeros() >= 2 {
        let isolated = (leader_node + nodes - 1) % nodes;
        sim.net_mut()
            .set_link_state(leader_node, isolated, LinkState::Blackhole);
    }

    round_done.set(false);
    spawn_quorum_client_batch(
        &mut sim,
        arena,
        shard_states,
        smp,
        oracle,
        safety_err,
        round_done,
        leader_node,
        nodes,
        shards,
        quorum,
        term,
        1,
        false,
    );

    let r1_cap_ns = sim
        .now_ns()
        .saturating_add((chaos_ms.max(12) / 2 + 120).saturating_mul(1_000_000));
    run_until_round_quiesced(
        &mut sim,
        shard_states,
        smp,
        round_done,
        nodes,
        shards,
        r1_cap_ns,
        seed,
    )?;

    if safety_err.get() != 0 {
        return Err(SwarmFailure::SafetyViolation {
            seed,
            code: safety_err.get(),
        });
    }

    let crashed_node = if nodes >= 2 && (chaos_rng.next_u64() & 1) == 0 {
        let victim = (chaos_rng.next_u64() % u64::from(nodes)) as u16;
        forget_crashed_node_slots(shard_states, victim, shards);
        sim.crash_node(victim);
        Some(victim)
    } else {
        None
    };

    drain_until_online_wals_parked(
        &mut sim,
        shard_states,
        smp,
        nodes,
        shards,
        500_000_000,
        seed,
    )?;

    term += 1;
    let online_count = (0..nodes).filter(|&n| sim.is_node_online(n)).count() as u16;
    if online_count >= quorum
        && let Some(phase1b_leader) = reconcile_quorum_view_change(
            &mut sim,
            shard_states,
            smp,
            nodes,
            shards,
            term,
            false,
            seed,
        )?
    {
        round_done.set(false);
        spawn_quorum_client_batch(
            &mut sim,
            arena,
            shard_states,
            smp,
            oracle,
            safety_err,
            round_done,
            phase1b_leader,
            nodes,
            shards,
            quorum,
            term,
            2,
            false,
        );

        let r2_cap_ns = sim
            .now_ns()
            .saturating_add((chaos_ms.max(12) / 2 + 150).saturating_mul(1_000_000));
        run_until_round_quiesced(
            &mut sim,
            shard_states,
            smp,
            round_done,
            nodes,
            shards,
            r2_cap_ns,
            seed,
        )?;

        if safety_err.get() != 0 {
            return Err(SwarmFailure::SafetyViolation {
                seed,
                code: safety_err.get(),
            });
        }
    }

    // ========================================================================
    // Phase 2 — Heal Network, Reboot Crashed Node, Recover WAL & Converge 100%
    // ========================================================================
    sim.heal_network();
    sim.set_fault_filter(Some(FaultFilter::new(&HEAL_DISABLE_WORDS, 0)));
    drain_until_online_wals_parked(
        &mut sim,
        shard_states,
        smp,
        nodes,
        shards,
        500_000_000,
        seed,
    )?;

    if let Some(victim) = crashed_node {
        let mut reboot_part = arena
            .split(cfg.node_partition_bytes, Align::PAGE_4K)
            .map_err(SwarmFailure::Alloc)?;
        sim.reboot_node_in(&mut reboot_part, victim)
            .map_err(SwarmFailure::Alloc)?;
        reinit_rebooted_node_slots(arena, shard_states, victim, shards)
            .map_err(SwarmFailure::Alloc)?;
        boot_single_node_services(&mut sim, arena, shard_states, smp, victim, shards, 1)?;

        let reb_out = sim.run_with_smp_until(
            smp,
            sim.now()
                .saturating_add(Duration::from_millis_saturating(60)),
            60_000,
        );

        if let RunOutcome::Deadlocked(rep) = reb_out {
            return Err(SwarmFailure::Deadlocked {
                seed,
                stalled_tasks: rep.stalled_tasks,
            });
        }
    }

    term += 1;
    let Some(heal_leader) =
        reconcile_quorum_view_change(&mut sim, shard_states, smp, nodes, shards, term, true, seed)?
    else {
        return Err(SwarmFailure::LivenessFailure { seed, code: 913 });
    };

    round_done.set(false);
    spawn_quorum_client_batch(
        &mut sim,
        arena,
        shard_states,
        smp,
        oracle,
        safety_err,
        round_done,
        heal_leader,
        nodes,
        shards,
        quorum,
        term,
        3,
        true,
    );

    let heal_deadline_ns = sim.now_ns().saturating_add(400_000_000);
    run_until_round_quiesced(
        &mut sim,
        shard_states,
        smp,
        round_done,
        nodes,
        shards,
        heal_deadline_ns,
        seed,
    )?;

    if safety_err.get() != 0 {
        return Err(SwarmFailure::SafetyViolation {
            seed,
            code: safety_err.get(),
        });
    }

    let _ =
        reconcile_quorum_view_change(&mut sim, shard_states, smp, nodes, shards, term, true, seed)?;
    initiate_graceful_cluster_shutdown(&mut sim, shard_states, smp, nodes, shards);
    let drain_out = sim.run_with_smp_until(
        smp,
        sim.now()
            .saturating_add(Duration::from_millis_saturating(200)),
        100_000,
    );

    if let RunOutcome::Deadlocked(rep) = drain_out {
        return Err(SwarmFailure::Deadlocked {
            seed,
            stalled_tasks: rep.stalled_tasks,
        });
    }

    if sim.total_active_tasks() != 0 {
        return Err(SwarmFailure::LivenessFailure { seed, code: 901 });
    }

    let (writes, reads) = {
        let o = oracle.borrow();
        (o.total_committed_writes, o.total_verified_reads)
    };

    if writes == 0 || reads == 0 {
        return Err(SwarmFailure::LivenessFailure { seed, code: 902 });
    }

    for s in 0..shards {
        let mut ref_digest = None;
        let mut ref_lsn = None;
        for n in 0..nodes {
            if let Some((_, pool)) = sim.shard_handles(n, ShardId::new(s))
                && (pool.available() != pool.capacity() || pool.foreign_in_flight() != 0)
            {
                return Err(SwarmFailure::SafetyViolation { seed, code: 903 });
            }

            let slot_idx = (n as usize) * (shards as usize) + (s as usize);
            let Some(cell) = shard_states.get(slot_idx) else {
                return Err(SwarmFailure::SafetyViolation { seed, code: 904 });
            };

            let guard = cell.borrow();
            let Some(st) = guard.as_ref() else {
                return Err(SwarmFailure::LivenessFailure { seed, code: 905 });
            };

            if st.gate.holders() != 0 {
                return Err(SwarmFailure::SafetyViolation { seed, code: 906 });
            }

            let Some(wal) = st.wal.as_ref() else {
                return Err(SwarmFailure::LivenessFailure { seed, code: 907 });
            };

            let d = wal.state.canonical_digest();
            let a_lsn = wal.state.applied_lsn();
            if let (Some(expected_d), Some(expected_lsn)) = (ref_digest, ref_lsn) {
                if d != expected_d || a_lsn != expected_lsn {
                    return Err(SwarmFailure::LivenessFailure { seed, code: 908 });
                }
            } else {
                ref_digest = Some(d);
                ref_lsn = Some(a_lsn);
            }
        }
    }

    {
        let o = oracle.borrow();
        let topo_fn = sim
            .shard_handles(0, ShardId::ZERO)
            .map(|(c, _)| c.topology());
        for k_idx in 0..ORACLE_KEY_SPACE {
            let key = make_test_key(k_idx);
            let owner_shard = topo_fn.map_or_else(
                || ShardId::new((k_idx as u16) % shards),
                |t| {
                    let r = t.shard_for_hash(route_key_hash(key.as_bytes()));
                    if r.as_u16() < shards {
                        r
                    } else {
                        ShardId::new((k_idx as u16) % shards)
                    }
                },
            );

            let slot_idx = owner_shard.as_usize();
            if let Some(cell) = shard_states.get(slot_idx) {
                let guard = cell.borrow();
                if let Some(wal) = guard.as_ref().and_then(|st| st.wal.as_ref())
                    && !o.verify_final_key(k_idx, wal.state.get(key.as_bytes()))
                {
                    return Err(SwarmFailure::SafetyViolation { seed, code: 910 });
                }
            }
        }
    }

    close_all_wal_handles(&mut sim, shard_states, smp, nodes, shards);

    sim.note_committed_ops(u64::from(writes + reads));
    Ok(SingleSeedRun {
        digest: sim.digest(),
        trace_digest: sim.trace_digest(),
        watermarks: sim.watermarks(),
    })
}

fn make_test_key(idx: usize) -> KvKey {
    let mut mem = [core::mem::MaybeUninit::uninit(); 16];
    let mut bb = ByteBuf::from_uninit_slice(&mut mem);
    let _ = write!(bb, "k{idx:02}");
    KvKey::from_slice(bb.as_bytes()).unwrap_or(KvKey::EMPTY)
}

fn forget_crashed_node_slots<'a>(
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    node_id: u16,
    shards: u16,
) {
    let base = (node_id as usize) * (shards as usize);
    for s in 0..(shards as usize) {
        if let Some(cell) = shard_states.get(base + s) {
            let taken = cell.borrow_mut().take();
            core::mem::forget(taken);
        }
    }
}

fn reinit_rebooted_node_slots<'a>(
    arena: &mut Arena<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    node_id: u16,
    shards: u16,
) -> Result<(), AllocError> {
    let base = (node_id as usize) * (shards as usize);
    for s in 0..(shards as usize) {
        let sync_base = ((u64::from(node_id) + 9) << 16) | (s as u64);
        let pending = SlotMap::new_in(arena, 16)?;
        let rpc_sem = Semaphore::new_with_id_in(arena, sync_base | 1, 8, 16)?;
        let gate = Gate::new_with_id_in(arena, sync_base | 2, 4)?;

        if let Some(cell) = shard_states.get(base + s) {
            *cell.borrow_mut() = Some(SimShardSlot {
                wal: None,
                pending,
                rpc_sem,
                gate,
                listener_addr: None,
            });
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn boot_online_node_services<'a>(
    sim: &mut SimEngine<'a>,
    arena: &mut Arena<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    nodes: u16,
    shards: u16,
    initial_term: u64,
) -> Result<(), SwarmFailure> {
    for n in 0..nodes {
        boot_single_node_services(sim, arena, shard_states, smp, n, shards, initial_term)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn boot_single_node_services<'a>(
    sim: &mut SimEngine<'a>,
    arena: &mut Arena<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    node_id: u16,
    shards: u16,
    initial_term: u64,
) -> Result<(), SwarmFailure> {
    for s in 0..shards {
        let shard_id = ShardId::new(s);
        let Ok(root_dir) = sim.open_node_root_dir(node_id) else {
            return Err(SwarmFailure::Alloc(AllocError::OutOfMemory));
        };

        let repair_dir_opt = sim.open_node_root_dir(node_id).ok();
        let port = 10_000u16
            .saturating_add(node_id * 100)
            .saturating_add(s * 10);
        let listener_opt = sim.bind_tcp_listener(node_id, port).ok();
        let wal_sub_arena = arena
            .split(88 * 1024, Align::PAGE_4K)
            .map_err(SwarmFailure::Alloc)?
            .tagged("wal");
        let wal_arena_cell: &_ = arena
            .alloc_val(RefCell::new(wal_sub_arena))
            .map_err(SwarmFailure::Alloc)?;

        let slot_idx = (node_id as usize) * (shards as usize) + (s as usize);
        let Some(slot_cell) = shard_states.get(slot_idx) else {
            return Err(SwarmFailure::Alloc(AllocError::OutOfMemory));
        };

        if let Some((_, addr)) = listener_opt
            && let Some(st) = slot_cell.borrow_mut().as_mut()
        {
            st.listener_addr = Some(addr);
        }

        if let Some((ctx, pool)) = sim.shard_handles(node_id, shard_id) {
            let _ = sim.spawn_on(
                node_id,
                shard_id,
                run_sim_shard_daemon(
                    ctx,
                    pool,
                    wal_arena_cell,
                    root_dir,
                    repair_dir_opt,
                    listener_opt.map(|(l, _)| l),
                    slot_cell,
                    smp,
                    shards,
                    initial_term,
                ),
            );
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_sim_shard_daemon<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    wal_arena_cell: &'a RefCell<Arena<'a>>,
    root_dir: DirCap,
    repair_dir_opt: Option<DirCap>,
    listener_opt: Option<TcpListenerCap>,
    slot_cell: &'a RefCell<Option<SimShardSlot<'a>>>,
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    shards: u16,
    initial_term: u64,
) {
    let _ = ctx.buggify("flagship.shard_boot");
    let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(150));
    let sub_res = {
        let mut guard = wal_arena_cell.borrow_mut();
        guard.split(44 * 1024, Align::PAGE_4K)
    };

    let Ok(mut sub_arena) = sub_res else {
        if let Some(rd) = repair_dir_opt {
            let _ = ctx.close_raw(rd.into_raw(), None).await;
        }

        if let Some(l) = listener_opt {
            let _ = ctx.close_raw(l.into_raw(), None).await;
        }

        let _ = ctx.close_raw(root_dir.into_raw(), None).await;
        return;
    };

    let wal_res = ShardWalEngine::open_or_recover_in(
        &mut sub_arena,
        ctx,
        pool,
        root_dir,
        CLUSTER_ID,
        ctx.node_id(),
        ctx.shard_id().as_u16(),
        32,
        dl,
    )
    .await;

    let final_wal = match wal_res {
        Ok(mut wal) => {
            if let Some(rd) = repair_dir_opt {
                let _ = ctx.close_raw(rd.into_raw(), None).await;
            }

            wal.advance_term(initial_term);
            Some(wal)
        }
        Err(_) => {
            if let Some(rd) = repair_dir_opt {
                let rep_sub = {
                    let mut guard = wal_arena_cell.borrow_mut();
                    let rem = guard.remaining();
                    guard.split(rem, Align::PAGE_4K)
                };

                if let Ok(mut rep_arena) = rep_sub {
                    ShardWalEngine::format_fresh_in(
                        &mut rep_arena,
                        ctx,
                        pool,
                        rd,
                        CLUSTER_ID,
                        ctx.node_id(),
                        ctx.shard_id().as_u16(),
                        32,
                        dl,
                    )
                    .await
                    .ok()
                } else {
                    let _ = ctx.close_raw(rd.into_raw(), None).await;
                    None
                }
            } else {
                None
            }
        }
    };

    if let Some(wal) = final_wal {
        if let Some(st) = slot_cell.borrow_mut().as_mut() {
            st.wal = Some(wal);
        }
    } else if let Some(l) = listener_opt {
        let _ = ctx.close_raw(l.into_raw(), None).await;
        return;
    } else {
        return;
    }

    // Spawn TCP Wire + HTTP/1.1 ingress acceptor on Shard 0 of each node:
    if let Some(listener) = listener_opt {
        let _ = ctx.spawn(run_sim_tcp_acceptor(
            ctx, pool, listener, slot_cell, smp, shards,
        ));
    }

    // Spawn intra-node SPSC Zero-Copy `ForeignIoBuf` handler loop for all peer shards:
    for peer in 0..shards {
        if peer == ctx.shard_id().as_u16() {
            continue;
        }

        let _ = ctx.spawn(run_sim_smp_peer_rx(
            ctx,
            pool,
            ShardId::new(peer),
            slot_cell,
            smp,
        ));
    }
}

async fn run_sim_tcp_acceptor<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    listener: TcpListenerCap,
    slot_cell: &'a RefCell<Option<SimShardSlot<'a>>>,
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    shards: u16,
) {
    loop {
        let closing = slot_cell
            .borrow()
            .as_ref()
            .is_none_or(|st| st.gate.is_closing());
        if closing {
            break;
        }

        let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(25));
        match ctx.accept(&listener, dl).await {
            Ok(conn) => {
                let guard_opt = slot_cell
                    .borrow()
                    .as_ref()
                    .and_then(|st| st.gate.enter().ok());
                if let Some(guard) = guard_opt {
                    let raw_conn = conn.into_raw();
                    if ctx
                        .spawn(handle_sim_ingress_conn(
                            ctx, pool, raw_conn, slot_cell, smp, shards, guard,
                        ))
                        .is_err()
                    {
                        let _ = ctx.close_raw(raw_conn, None).await;
                    }
                } else {
                    let _ = ctx.close_raw(conn.into_raw(), None).await;
                    break;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::BadHandle | ErrorKind::InvalidInput) => break,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Canceled) => {}
            Err(_) => {
                // Transient accept fault: keep listener open until `Gate::close` initiates drain.
                let _ = ctx
                    .sleep_until(
                        ctx.now()
                            .saturating_add(Duration::from_micros_saturating(200)),
                    )
                    .await;
            }
        }
    }

    let _ = ctx.close_raw(listener.into_raw(), None).await;
}

fn encode_sim_response(
    frame: &RpcFrame,
    resp_status: RpcStatus,
    served_shard: u16,
    lsn: u64,
    buf: &mut IoBuf<'_>,
) -> bool {
    let mut resp = *frame;
    resp.status = resp_status;
    resp.lsn = lsn;

    if resp_status == RpcStatus::Ok && frame.op == RpcOp::Get {
        let vlen = buf.len().min(MAX_VAL_LEN);
        #[allow(clippy::cast_possible_truncation)]
        {
            resp.val_len = vlen as u16;
        }

        if let Some(vd) = resp.val.get_mut(..vlen)
            && let Some(vs) = buf.as_slice().get(..vlen)
        {
            vd.copy_from_slice(vs);
        }
    } else if frame.op == RpcOp::Health {
        resp.val_len = 2;
        resp.val[0] = b'O';
        resp.val[1] = b'K';
    } else {
        resp.val_len = 0;
    }

    if frame.is_http {
        resp.encode_http_response(served_shard, buf).is_ok()
    } else {
        resp.encode_wire(buf).is_ok()
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_sim_ingress_conn<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    raw_conn: carbyne_io::RawIoHandle,
    slot_cell: &'a RefCell<Option<SimShardSlot<'a>>>,
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    shards: u16,
    _gate_guard: carbyne_runtime::sync::GateGuard<'a>,
) {
    let conn = TcpConn::from_raw(raw_conn);
    let _ = ctx.buggify("flagship.ingress_conn");
    let sem_opt = slot_cell.borrow().as_ref().map(|st| st.rpc_sem);

    let Some(sem) = sem_opt else {
        let _ = ctx.close_raw(conn.into_raw(), None).await;
        return;
    };

    let sem_dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(40));
    let Ok(_permit) = sem.acquire(ctx, 1, sem_dl).await else {
        let _ = ctx.close_raw(conn.into_raw(), None).await;
        return;
    };

    let Some(mut buf) = pool.acquire_one() else {
        let _ = ctx.close_raw(conn.into_raw(), None).await;
        return;
    };

    let mut accum = StreamAccum::new();
    loop {
        while let DecodePoll::Frame { frame, consumed } =
            try_decode_request_stream(accum.as_bytes())
        {
            accum.consume(consumed);
            let keep_alive = frame.keep_alive;
            let (resp_status, served_shard, lsn, val_slice_opt) =
                dispatch_sim_request(ctx, pool, slot_cell, smp, shards, &frame, buf).await;
            let Some(val_slice_buf) = val_slice_opt else {
                let _ = ctx.close_raw(conn.into_raw(), None).await;
                return;
            };

            buf = val_slice_buf;

            let enc_ok = encode_sim_response(&frame, resp_status, served_shard, lsn, &mut buf);
            if !enc_ok {
                let _ = ctx.close_raw(conn.into_raw(), None).await;
                return;
            }

            let send_dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(60));
            let (s_res, b_after) = ctx.send_all(&conn, buf, send_dl).await;
            buf = b_after;

            if s_res.is_err() || !keep_alive {
                drop(buf);
                let _ = ctx.close_raw(conn.into_raw(), None).await;
                return;
            }
        }

        let recv_dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(80));
        buf.clear();
        let (r_res, b_rx) = ctx.recv_some(&conn, buf, recv_dl).await;
        buf = b_rx;

        match r_res {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if accum.push(buf.as_slice().get(..n).unwrap_or(&[])).is_err() {
                    break;
                }

                if matches!(
                    try_decode_request_stream(accum.as_bytes()),
                    DecodePoll::ProtocolError
                ) {
                    break;
                }
            }
        }
    }

    drop(buf);
    let _ = ctx.close_raw(conn.into_raw(), None).await;
}

#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
async fn dispatch_sim_request<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    slot_cell: &'a RefCell<Option<SimShardSlot<'a>>>,
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    shards: u16,
    frame: &RpcFrame,
    mut buf: IoBuf<'a>,
) -> (RpcStatus, u16, u64, Option<IoBuf<'a>>) {
    if frame.op == RpcOp::Health {
        buf.clear();
        let _ = buf.put_slice(b"OK");
        return (RpcStatus::Ok, ctx.shard_id().as_u16(), 0, Some(buf));
    }

    let owner = if shards <= 1 {
        ShardId::ZERO
    } else {
        let h = route_key_hash(frame.key.as_bytes());
        let routed = ctx.topology().shard_for_hash(h);
        if routed.as_u16() < shards {
            routed
        } else {
            ShardId::new((h as u16) % shards)
        }
    };

    if owner == ctx.shard_id() {
        let (st, sv, ls, b_out) = execute_local_shard_op(ctx, slot_cell, frame, buf).await;
        return (st, sv, ls, Some(b_out));
    }

    let _ = ctx.buggify("flagship.smp_reroute");
    let reply_slot_opt = slot_cell.borrow_mut().as_mut().and_then(|st| {
        st.pending
            .try_insert(PendingSmpSlot {
                waiter_task: ctx.current_task_key(),
                completed: None,
            })
            .ok()
    });

    let Some(reply_slot) = reply_slot_opt else {
        return (RpcStatus::Overloaded, ctx.shard_id().as_u16(), 0, Some(buf));
    };

    buf.clear();
    if buf.put_slice(frame.value_bytes()).is_err() {
        if let Some(st) = slot_cell.borrow_mut().as_mut() {
            let _ = st.pending.remove(reply_slot);
        }

        return (RpcStatus::BadRequest, ctx.shard_id().as_u16(), 0, Some(buf));
    }

    let foreign = buf.into_foreign(ctx.shard_id());
    let msg = FlagshipSmpMsg::ForwardReq {
        origin_shard: ctx.shard_id(),
        reply_slot,
        op: frame.op,
        client_id: frame.client_id,
        req_id: frame.req_id,
        term: frame.term,
        lsn: frame.lsn,
        key: frame.key,
        payload_buf: foreign,
    };

    if let Err(carbyne_collections::FullError(unmoved)) = smp.send(ctx, owner, msg).await {
        if let Some(st) = slot_cell.borrow_mut().as_mut() {
            let _ = st.pending.remove(reply_slot);
        }

        if let FlagshipSmpMsg::ForwardReq { payload_buf, .. } = unmoved
            && let Ok(reclaimed) = payload_buf.try_reclaim_into_pool(pool)
        {
            return (
                RpcStatus::Overloaded,
                ctx.shard_id().as_u16(),
                0,
                Some(reclaimed),
            );
        }

        return (
            RpcStatus::Overloaded,
            ctx.shard_id().as_u16(),
            0,
            pool.acquire_one(),
        );
    }

    let wait_dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(80));
    loop {
        let ready = slot_cell.borrow_mut().as_mut().and_then(|st| {
            if let Some(slot) = st.pending.get_mut(reply_slot) {
                slot.waiter_task = ctx.current_task_key();
                if slot.completed.is_some() {
                    return st.pending.remove(reply_slot).and_then(|s| s.completed);
                }
            }

            None
        });

        if let Some((status, served, lsn, ret_foreign)) = ready {
            let reclaimed = ret_foreign
                .try_reclaim_into_pool(pool)
                .ok()
                .or_else(|| pool.acquire_one());
            return (status, served, lsn, reclaimed);
        }

        if wait_dl.is_some_and(|d| d.is_expired(ctx.now())) {
            if let Some(st) = slot_cell.borrow_mut().as_mut() {
                let _ = st.pending.remove(reply_slot);
            }

            return (
                RpcStatus::Overloaded,
                ctx.shard_id().as_u16(),
                0,
                pool.acquire_one(),
            );
        }

        let _ = ctx
            .sleep_until(
                ctx.now()
                    .saturating_add(Duration::from_micros_saturating(250)),
            )
            .await;
    }
}

#[allow(clippy::too_many_lines)]
async fn execute_local_shard_op<'a>(
    ctx: ShardCtx<'a>,
    slot_cell: &'a RefCell<Option<SimShardSlot<'a>>>,
    frame: &RpcFrame,
    mut buf: IoBuf<'a>,
) -> (RpcStatus, u16, u64, IoBuf<'a>) {
    let served = ctx.shard_id().as_u16();
    match frame.op {
        RpcOp::Get => {
            buf.clear();
            let found = slot_cell.borrow().as_ref().and_then(|st| {
                let wal = st.wal.as_ref()?;
                let (v, lsn) = wal.state.get(frame.key.as_bytes())?;
                let _ = buf.put_slice(v);
                Some(lsn)
            });

            if let Some(lsn) = found {
                (RpcStatus::Ok, served, lsn, buf)
            } else {
                (RpcStatus::NotFound, served, 0, buf)
            }
        }
        RpcOp::ReplPrepare => {
            let wal_opt = slot_cell.borrow_mut().as_mut().and_then(|st| st.wal.take());
            let Some(mut wal) = wal_opt else {
                return (RpcStatus::Overloaded, served, 0, buf);
            };

            if frame.term < wal.current_term() {
                if let Some(st) = slot_cell.borrow_mut().as_mut() {
                    st.wal = Some(wal);
                }

                return (RpcStatus::StaleTerm, served, 0, buf);
            }

            let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(60));
            let term = wal.current_term().max(frame.term);
            if frame.lsn == 0 {
                let (app_res, mut b2) = wal
                    .append_and_sync(
                        ctx,
                        buf,
                        term,
                        WalOpKind::Put,
                        frame.client_id,
                        frame.req_id,
                        frame.key,
                        frame.value_bytes(),
                        false,
                        dl,
                    )
                    .await;
                if let Some(st) = slot_cell.borrow_mut().as_mut() {
                    st.wal = Some(wal);
                }

                match app_res {
                    Ok((rec, _)) => {
                        b2.clear();
                        (RpcStatus::Ok, served, rec.lsn, b2)
                    }
                    Err(e) if e.kind() == ErrorKind::StaleHandle => {
                        (RpcStatus::StaleTerm, served, 0, b2)
                    }
                    Err(_) => (RpcStatus::InternalError, served, 0, b2),
                }
            } else {
                let Some(rec) = WalRecord::new(
                    CLUSTER_ID,
                    ctx.node_id(),
                    served,
                    0,
                    term,
                    frame.lsn,
                    WalOpKind::Put,
                    frame.client_id,
                    frame.req_id,
                    0,
                    frame.key,
                    frame.value_bytes(),
                ) else {
                    if let Some(st) = slot_cell.borrow_mut().as_mut() {
                        st.wal = Some(wal);
                    }

                    return (RpcStatus::BadRequest, served, 0, buf);
                };

                let (rep_res, mut b2) = wal.append_replica_record(ctx, buf, rec, false, dl).await;
                if let Some(st) = slot_cell.borrow_mut().as_mut() {
                    st.wal = Some(wal);
                }

                match rep_res {
                    Ok(lsn) => {
                        b2.clear();
                        (RpcStatus::Ok, served, lsn, b2)
                    }
                    Err(e) if e.kind() == ErrorKind::StaleHandle => {
                        (RpcStatus::StaleTerm, served, 0, b2)
                    }
                    Err(_) => (RpcStatus::InternalError, served, 0, b2),
                }
            }
        }
        RpcOp::Put | RpcOp::Delete => {
            let wal_opt = slot_cell.borrow_mut().as_mut().and_then(|st| st.wal.take());
            let Some(mut wal) = wal_opt else {
                return (RpcStatus::Overloaded, served, 0, buf);
            };

            let req_term = frame.term.max(1);
            if req_term < wal.current_term() {
                if let Some(st) = slot_cell.borrow_mut().as_mut() {
                    st.wal = Some(wal);
                }

                return (RpcStatus::StaleTerm, served, 0, buf);
            }

            let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(60));
            let term = wal.current_term().max(req_term);

            if frame.op == RpcOp::Put {
                if let Some(prep_lsn) =
                    wal.find_prepared_matching(term, frame.key, frame.value_bytes())
                {
                    let c_res = wal.commit_up_to(term, prep_lsn);
                    let mut b2 = buf;
                    if c_res.is_ok() && ctx.buggify("flagship.force_checkpoint") {
                        let (_, b_ck) = wal.write_checkpoint_atomic(ctx, b2, dl).await;
                        b2 = b_ck;
                    }

                    if let Some(st) = slot_cell.borrow_mut().as_mut() {
                        st.wal = Some(wal);
                    }

                    b2.clear();
                    return match c_res {
                        Ok(_) => (RpcStatus::Created, served, prep_lsn, b2),
                        Err(e) if e.kind() == ErrorKind::StaleHandle => {
                            (RpcStatus::StaleTerm, served, 0, b2)
                        }
                        Err(_) => (RpcStatus::InternalError, served, 0, b2),
                    };
                }

                // In quorum-replicated terms (`term >= 2`), never fall back to an unreplicated append.
                if term >= 2 {
                    if let Some(st) = slot_cell.borrow_mut().as_mut() {
                        st.wal = Some(wal);
                    }

                    buf.clear();
                    return (RpcStatus::BadRequest, served, 0, buf);
                }
            }

            let op_kind = if frame.op == RpcOp::Delete {
                WalOpKind::Delete
            } else {
                WalOpKind::Put
            };

            let (app_res, mut b2) = wal
                .append_and_sync(
                    ctx,
                    buf,
                    term,
                    op_kind,
                    frame.client_id,
                    frame.req_id,
                    frame.key,
                    frame.value_bytes(),
                    true,
                    dl,
                )
                .await;
            if app_res.is_ok() && ctx.buggify("flagship.force_checkpoint") {
                let (_, b_ck) = wal.write_checkpoint_atomic(ctx, b2, dl).await;
                b2 = b_ck;
            }

            if let Some(st) = slot_cell.borrow_mut().as_mut() {
                st.wal = Some(wal);
            }

            match app_res {
                Ok((rec, _)) => {
                    let st_code = if frame.op == RpcOp::Put {
                        RpcStatus::Created
                    } else {
                        RpcStatus::Ok
                    };

                    b2.clear();
                    (st_code, served, rec.lsn, b2)
                }
                Err(e) if e.kind() == ErrorKind::StaleHandle => {
                    (RpcStatus::StaleTerm, served, 0, b2)
                }
                Err(_) => (RpcStatus::InternalError, served, 0, b2),
            }
        }
        RpcOp::ReplCommit => {
            let wal_opt = slot_cell.borrow_mut().as_mut().and_then(|st| st.wal.take());
            let Some(mut wal) = wal_opt else {
                return (RpcStatus::Overloaded, served, 0, buf);
            };

            if frame.term < wal.current_term() {
                if let Some(st) = slot_cell.borrow_mut().as_mut() {
                    st.wal = Some(wal);
                }

                return (RpcStatus::StaleTerm, served, 0, buf);
            }

            let c_res = wal.commit_up_to(frame.term, frame.lsn);
            let mut b2 = buf;
            if c_res.is_ok() && ctx.buggify("flagship.force_checkpoint") {
                let dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(60));
                let (_, b_ck) = wal.write_checkpoint_atomic(ctx, b2, dl).await;
                b2 = b_ck;
            }

            if let Some(st) = slot_cell.borrow_mut().as_mut() {
                st.wal = Some(wal);
            }

            b2.clear();
            match c_res {
                Ok(applied) => (RpcStatus::Ok, served, applied, b2),
                Err(e) if e.kind() == ErrorKind::StaleHandle => {
                    (RpcStatus::StaleTerm, served, 0, b2)
                }
                Err(_) => (RpcStatus::InternalError, served, 0, b2),
            }
        }
        _ => (RpcStatus::BadRequest, served, 0, buf),
    }
}

async fn run_sim_smp_peer_rx<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    peer_shard: ShardId,
    slot_cell: &'a RefCell<Option<SimShardSlot<'a>>>,
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
) {
    loop {
        let msg = smp.recv(ctx, peer_shard).await;
        match msg {
            FlagshipSmpMsg::Shutdown => {
                let gate_opt = slot_cell.borrow().as_ref().map(|st| st.gate);
                if let Some(gate) = gate_opt {
                    gate.close(ctx).await;
                }

                break;
            }
            FlagshipSmpMsg::ForwardReq {
                origin_shard,
                reply_slot,
                op,
                client_id,
                req_id,
                term,
                lsn,
                key,
                mut payload_buf,
            } => {
                let Some(local_buf) = pool.acquire_one() else {
                    // Drop `payload_buf` (returns to `origin_shard` via atomic bitset) if pool exhausted.
                    drop(payload_buf);
                    continue;
                };

                let mut val = [0u8; MAX_VAL_LEN];
                let vlen = payload_buf.len().min(MAX_VAL_LEN);
                if let Some(vd) = val.get_mut(..vlen)
                    && let Some(vs) = payload_buf.as_slice().get(..vlen)
                {
                    vd.copy_from_slice(vs);
                }

                #[allow(clippy::cast_possible_truncation)]
                let frame = RpcFrame {
                    is_http: false,
                    keep_alive: true,
                    op,
                    status: RpcStatus::Ok,
                    client_id,
                    req_id,
                    term,
                    lsn,
                    key,
                    val_len: vlen as u16,
                    val,
                };

                let (status, served, lsn, out_local) =
                    execute_local_shard_op(ctx, slot_cell, &frame, local_buf).await;
                payload_buf.clear();
                let _ = payload_buf.put_slice(out_local.as_slice());
                drop(out_local);
                let _ = smp
                    .send(
                        ctx,
                        origin_shard,
                        FlagshipSmpMsg::ForwardResp {
                            reply_slot,
                            status,
                            served_shard: served,
                            lsn,
                            payload_buf,
                        },
                    )
                    .await;
            }
            FlagshipSmpMsg::ForwardResp {
                reply_slot,
                status,
                served_shard,
                lsn,
                payload_buf,
            } => {
                let wake_key = slot_cell.borrow_mut().as_mut().and_then(|st| {
                    let slot = st.pending.get_mut(reply_slot)?;
                    slot.completed = Some((status, served_shard, lsn, payload_buf));
                    slot.waiter_task
                });

                if let Some(tk) = wake_key {
                    let _ = ctx.wake_task_key(tk);
                }
            }
        }
    }
}

struct ClientBatchScratch {
    leader: Option<FlagshipClient>,
    peers: [Option<FlagshipClient>; MAX_SWARM_NODES],
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_quorum_client_batch<'a>(
    sim: &mut SimEngine<'a>,
    arena: &mut Arena<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    _smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    oracle: &'a RefCell<LinearizabilityOracle>,
    safety_err: &'a core::cell::Cell<u32>,
    round_done: &'a core::cell::Cell<bool>,
    leader_node: u16,
    nodes: u16,
    shards: u16,
    quorum: u16,
    term: u64,
    round_id: u32,
    must_succeed: bool,
) {
    if !sim.is_node_online(leader_node) {
        round_done.set(true);
        return;
    }

    let srv_addr_opt = shard_states
        .get((leader_node as usize) * (shards as usize))
        .and_then(|c| c.borrow().as_ref().and_then(|st| st.listener_addr));
    let Some(srv_addr) = srv_addr_opt else {
        round_done.set(true);
        return;
    };

    let mut client_node = (leader_node + 1) % nodes;
    if !sim.is_node_online(client_node) {
        client_node = leader_node;
    }

    let Ok(scratch) = arena.alloc_val(ClientBatchScratch {
        leader: None,
        peers: [const { None }; MAX_SWARM_NODES],
    }) else {
        round_done.set(true);
        return;
    };

    let Ok(cli_sock) = sim.open_tcp_socket(client_node) else {
        round_done.set(true);
        return;
    };

    let Some((cli_ctx, cli_pool)) = sim.shard_handles(client_node, ShardId::ZERO) else {
        let _ = cli_sock.into_raw();
        round_done.set(true);
        return;
    };

    let mut peer_socks: [Option<(u16, SocketAddr, TcpConn)>; MAX_SWARM_NODES] =
        [const { None }; MAX_SWARM_NODES];
    for p_node in 0..nodes {
        if p_node == leader_node || !sim.is_node_online(p_node) {
            continue;
        }

        if let Some(p_addr) = shard_states
            .get((p_node as usize) * (shards as usize))
            .and_then(|c| c.borrow().as_ref().and_then(|st| st.listener_addr))
            && let Ok(ps) = sim.open_tcp_socket(client_node)
            && let Some(slot) = peer_socks.get_mut(p_node as usize)
        {
            *slot = Some((p_node, p_addr, ps));
        }
    }

    let _ = sim.spawn_on(client_node, ShardId::ZERO, async move {
        let _ = cli_ctx.buggify("flagship.client_round");
        let rpc_ms = if must_succeed { 80 } else { 25 };
        let dl = Deadline::after(cli_ctx.now(), Duration::from_millis_saturating(rpc_ms * 2));

        for (idx, p_opt) in peer_socks.into_iter().enumerate() {
            if let Some((pnode, paddr, psock)) = p_opt {
                let pdl = Deadline::after(cli_ctx.now(), Duration::from_millis_saturating(rpc_ms));
                if cli_ctx.connect(&psock, paddr, pdl).await.is_ok() {
                    if let Some(dst) = scratch.peers.get_mut(idx) {
                        let peer_cid = round_id * 100 + u32::from(pnode) + 1;
                        *dst = Some(FlagshipClient::new(psock, peer_cid));
                    }
                } else {
                    let _ = cli_ctx.close_raw(psock.into_raw(), None).await;
                }
            }
        }

        if let Err(ce) = cli_ctx.connect(&cli_sock, srv_addr, dl).await {
            let _ = cli_ctx.close_raw(cli_sock.into_raw(), None).await;
            for p_slot in &mut scratch.peers {
                if let Some(pc) = p_slot.take() {
                    pc.close(cli_ctx).await;
                }
            }

            if must_succeed {
                safety_err.set(80_000 + ce.code());
            }

            round_done.set(true);
            return;
        }

        let Some(mut buf) = cli_pool.acquire_one() else {
            let _ = cli_ctx.close_raw(cli_sock.into_raw(), None).await;
            for p_slot in &mut scratch.peers {
                if let Some(pc) = p_slot.take() {
                    pc.close(cli_ctx).await;
                }
            }

            round_done.set(true);
            return;
        };

        scratch.leader = Some(FlagshipClient::new(cli_sock, round_id * 100));

        let hz_res = if let Some(lc) = scratch.leader.as_mut() {
            let hdl = Deadline::after(cli_ctx.now(), Duration::from_millis_saturating(rpc_ms));
            let (r, b1) = lc
                .call_http(cli_ctx, buf, "GET", "/healthz", b"", hdl)
                .await;
            buf = b1;
            r
        } else {
            Err(sim_err(ErrorKind::InvalidInput))
        };

        if let Ok(hz) = hz_res {
            if hz.status_code != 200 || hz.body.get(..2) != Some(b"OK") {
                safety_err.set(802);
                drop(buf);
                if let Some(lc) = scratch.leader.take() {
                    lc.close(cli_ctx).await;
                }

                for p_slot in &mut scratch.peers {
                    if let Some(pc) = p_slot.take() {
                        pc.close(cli_ctx).await;
                    }
                }

                round_done.set(true);
                return;
            }
        } else if must_succeed {
            safety_err.set(803);
            drop(buf);
            if let Some(lc) = scratch.leader.take() {
                lc.close(cli_ctx).await;
            }

            for p_slot in &mut scratch.peers {
                if let Some(pc) = p_slot.take() {
                    pc.close(cli_ctx).await;
                }
            }

            round_done.set(true);
            return;
        }

        for k_step in 0..4usize {
            let key_idx = ((round_id as usize) * 2 + k_step) % ORACLE_KEY_SPACE;
            let key = make_test_key(key_idx);
            let mut val_arr = [0u8; 16];

            let val_len = {
                let mut val_mem = [core::mem::MaybeUninit::uninit(); 16];
                let mut val_bb = ByteBuf::from_uninit_slice(&mut val_mem);
                let _ = write!(val_bb, "v{round_id}_{k_step}_t{term}");
                let n = val_bb.len().min(16);

                if let Some(d) = val_arr.get_mut(..n)
                    && let Some(s) = val_bb.as_bytes().get(..n)
                {
                    d.copy_from_slice(s);
                }

                n
            };

            let val_slice = val_arr.get(..val_len).unwrap_or(&[]);

            let owner_shard = if shards <= 1 {
                0usize
            } else {
                let h = route_key_hash(key.as_bytes());
                let r = cli_ctx.topology().shard_for_hash(h).as_usize();
                if r < shards as usize {
                    r
                } else {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        (h as usize) % (shards as usize)
                    }
                }
            };

            oracle.borrow_mut().note_attempt(key_idx, term, val_slice);

            let leader_prep_lsn: Option<u64> = if let Some(lc) = scratch.leader.as_mut() {
                let ldl = Deadline::after(cli_ctx.now(), Duration::from_millis_saturating(rpc_ms));
                let (lr, b_l) = lc
                    .call_wire_with_term(
                        cli_ctx,
                        buf,
                        RpcOp::ReplPrepare,
                        term,
                        0,
                        key,
                        val_slice,
                        ldl,
                    )
                    .await;
                buf = b_l;

                match lr {
                    Ok(lf) if lf.status == RpcStatus::Ok && lf.lsn > 0 => Some(lf.lsn),
                    _ => None,
                }
            } else {
                None
            };

            let Some(prep_lsn) = leader_prep_lsn else {
                if must_succeed {
                    safety_err.set(811);
                    break;
                }

                continue;
            };

            let mut follower_votes = 0u16;
            let mut stale_rejected = false;
            for pc_opt in &mut scratch.peers {
                let Some(pc) = pc_opt.as_mut() else {
                    continue;
                };

                let pdl = Deadline::after(cli_ctx.now(), Duration::from_millis_saturating(rpc_ms));
                let (vr, b_p) = pc
                    .call_wire_with_term(
                        cli_ctx,
                        buf,
                        RpcOp::ReplPrepare,
                        term,
                        prep_lsn,
                        key,
                        val_slice,
                        pdl,
                    )
                    .await;
                buf = b_p;

                match vr {
                    Ok(vframe) if vframe.status == RpcStatus::Ok => {
                        follower_votes += 1;
                    }
                    Ok(vframe) if vframe.status == RpcStatus::StaleTerm => {
                        stale_rejected = true;
                    }
                    _ => {}
                }

                let _ = cli_ctx.buggify("flagship.repl_vote");
            }

            if stale_rejected || (1 + follower_votes) < quorum {
                if must_succeed {
                    safety_err.set(809);
                    break;
                }

                continue;
            }

            let use_http = (k_step & 1) == 1;
            let mut http_path_arr = [0u8; 24];
            let http_path_len = {
                let mut path_mem = [core::mem::MaybeUninit::uninit(); 24];
                let mut path_bb = ByteBuf::from_uninit_slice(&mut path_mem);
                let _ = write!(
                    path_bb,
                    "/kv/{}",
                    core::str::from_utf8(key.as_bytes()).unwrap_or("k00")
                );

                let n = path_bb.len().min(24);
                if let Some(d) = http_path_arr.get_mut(..n)
                    && let Some(s) = path_bb.as_bytes().get(..n)
                {
                    d.copy_from_slice(s);
                }

                n
            };

            let cdl = Deadline::after(cli_ctx.now(), Duration::from_millis_saturating(rpc_ms));
            let put_lsn_opt: Option<u64> = if let Some(lc) = scratch.leader.as_mut() {
                if use_http {
                    let p_str = core::str::from_utf8(
                        http_path_arr.get(..http_path_len).unwrap_or(b"/kv/k00"),
                    )
                    .unwrap_or("/kv/k00");
                    let (pr, b2) = lc
                        .call_http_with_term(cli_ctx, buf, "PUT", p_str, term, val_slice, cdl)
                        .await;
                    buf = b2;

                    match pr {
                        Ok(resp) if resp.status_code == 201 => Some(resp.lsn),
                        _ => None,
                    }
                } else {
                    let (pr, b2) = lc
                        .call_wire_with_term(
                            cli_ctx,
                            buf,
                            RpcOp::Put,
                            term,
                            prep_lsn,
                            key,
                            val_slice,
                            cdl,
                        )
                        .await;
                    buf = b2;
                    match pr {
                        Ok(resp) if resp.status == RpcStatus::Created => Some(resp.lsn),
                        _ => None,
                    }
                }
            } else {
                None
            };

            if let Some(leader_lsn) = put_lsn_opt {
                let ok = oracle.borrow_mut().record_commit(
                    owner_shard,
                    leader_lsn,
                    term,
                    key_idx,
                    WalOpKind::Put,
                    key,
                    val_slice,
                );

                if !ok {
                    safety_err.set(804);
                    break;
                }

                for pc_opt in &mut scratch.peers {
                    let Some(pc) = pc_opt.as_mut() else {
                        continue;
                    };

                    let fdl =
                        Deadline::after(cli_ctx.now(), Duration::from_millis_saturating(rpc_ms));
                    let (_, b_c) = pc
                        .call_wire_with_term(
                            cli_ctx,
                            buf,
                            RpcOp::ReplCommit,
                            term,
                            leader_lsn,
                            key,
                            val_slice,
                            fdl,
                        )
                        .await;
                    buf = b_c;
                }

                if let Some(lc) = scratch.leader.as_mut() {
                    let gdl =
                        Deadline::after(cli_ctx.now(), Duration::from_millis_saturating(rpc_ms));
                    if use_http {
                        let p_str = core::str::from_utf8(
                            http_path_arr.get(..http_path_len).unwrap_or(b"/kv/k00"),
                        )
                        .unwrap_or("/kv/k00");
                        let (gr, b3) = lc.call_http(cli_ctx, buf, "GET", p_str, b"", gdl).await;
                        buf = b3;

                        if let Ok(gresp) = gr
                            && gresp.status_code == 200
                        {
                            let got_body =
                                gresp.body.get(..(gresp.body_len as usize)).unwrap_or(&[]);
                            if got_body != val_slice && gresp.lsn <= leader_lsn {
                                safety_err.set(805);
                                break;
                            }

                            oracle.borrow_mut().total_verified_reads += 1;
                        } else if must_succeed {
                            safety_err.set(806);
                            break;
                        }
                    } else {
                        let (gr, b3) = lc.call_wire(cli_ctx, buf, RpcOp::Get, key, b"", gdl).await;
                        buf = b3;
                        if let Ok(gresp) = gr
                            && gresp.status == RpcStatus::Ok
                        {
                            if gresp.value_bytes() != val_slice && gresp.lsn <= leader_lsn {
                                safety_err.set(807);
                                break;
                            }

                            oracle.borrow_mut().total_verified_reads += 1;
                        } else if must_succeed {
                            safety_err.set(808);
                            break;
                        }
                    }
                }
            } else if must_succeed {
                safety_err.set(810);
                break;
            }
        }

        drop(buf);
        if let Some(lc) = scratch.leader.take() {
            lc.close(cli_ctx).await;
        }

        for p_slot in &mut scratch.peers {
            if let Some(pc) = p_slot.take() {
                pc.close(cli_ctx).await;
            }
        }

        round_done.set(true);
    });
}

fn online_wals_all_parked(
    sim: &SimEngine<'_>,
    shard_states: &[RefCell<Option<SimShardSlot<'_>>>],
    nodes: u16,
    shards: u16,
) -> bool {
    for n in 0..nodes {
        if !sim.is_node_online(n) {
            continue;
        }

        for s in 0..shards {
            let idx = (n as usize) * (shards as usize) + (s as usize);
            let present = shard_states
                .get(idx)
                .is_some_and(|c| c.borrow().as_ref().is_some_and(|st| st.wal.is_some()));
            if !present {
                return false;
            }
        }
    }

    true
}

#[allow(clippy::too_many_arguments)]
fn run_until_round_quiesced<'a>(
    sim: &mut SimEngine<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    round_done: &core::cell::Cell<bool>,
    nodes: u16,
    shards: u16,
    cap_ns: u64,
    seed: Seed,
) -> Result<(), SwarmFailure> {
    let mut guards = 0u32;
    while sim.now_ns() < cap_ns && guards < 64 {
        guards += 1;
        let step_ns = sim.now_ns().saturating_add(40_000_000).min(cap_ns);
        let out = sim.run_with_smp_until(smp, carbyne_time::Instant::from_nanos(step_ns), 25_000);

        match out {
            RunOutcome::Deadlocked(rep) => {
                return Err(SwarmFailure::Deadlocked {
                    seed,
                    stalled_tasks: rep.stalled_tasks,
                });
            }
            RunOutcome::Quiescent { .. }
            | RunOutcome::ReachedLimit {
                events_processed: 0,
                ..
            } => break,
            RunOutcome::ReachedLimit { .. } => {}
        }

        if round_done.get() && online_wals_all_parked(sim, shard_states, nodes, shards) {
            break;
        }
    }

    Ok(())
}

fn drain_until_online_wals_parked<'a>(
    sim: &mut SimEngine<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    nodes: u16,
    shards: u16,
    budget_ns: u64,
    seed: Seed,
) -> Result<(), SwarmFailure> {
    let end_ns = sim.now_ns().saturating_add(budget_ns);
    let mut guards = 0u32;
    while guards < 64 && !online_wals_all_parked(sim, shard_states, nodes, shards) {
        guards += 1;
        let out = sim.run_with_smp_until(smp, carbyne_time::Instant::from_nanos(end_ns), 50_000);
        match out {
            RunOutcome::Deadlocked(rep) => {
                return Err(SwarmFailure::Deadlocked {
                    seed,
                    stalled_tasks: rep.stalled_tasks,
                });
            }
            RunOutcome::Quiescent { .. }
            | RunOutcome::ReachedLimit {
                events_processed: 0,
                ..
            } => break,
            RunOutcome::ReachedLimit { .. } => {}
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn reconcile_quorum_view_change<'a>(
    sim: &mut SimEngine<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    nodes: u16,
    shards: u16,
    new_term: u64,
    must_converge: bool,
    seed: Seed,
) -> Result<Option<u16>, SwarmFailure> {
    if !online_wals_all_parked(sim, shard_states, nodes, shards) {
        if must_converge {
            return Err(SwarmFailure::LivenessFailure { seed, code: 911 });
        }

        return Ok(None);
    }

    let mut spawned_installs = false;
    let mut target_lsns = [0u64; MAX_SWARM_SHARDS];
    let mut target_digests = [0u64; MAX_SWARM_SHARDS];

    for s in 0..(shards as usize) {
        let mut best_node: Option<usize> = None;
        let mut best_rank = (0u64, 0u64, 0u64);

        for n in 0..(nodes as usize) {
            #[allow(clippy::cast_possible_truncation)]
            if !sim.is_node_online(n as u16) {
                continue;
            }

            let idx = n * (shards as usize) + s;
            if let Some(cell) = shard_states.get(idx)
                && let Some(wal) = cell.borrow().as_ref().and_then(|st| st.wal.as_ref())
            {
                let rank = (wal.last_log_term(), wal.last_lsn(), wal.state.applied_lsn());
                if best_node.is_none() || rank > best_rank {
                    best_rank = rank;
                    best_node = Some(n);
                }
            }
        }

        let Some(b_node) = best_node else {
            continue;
        };

        let best_idx = b_node * (shards as usize) + s;
        let Some(best_cell) = shard_states.get(best_idx) else {
            continue;
        };

        let best_chain_csum = {
            let mut b_guard = best_cell.borrow_mut();
            b_guard
                .as_mut()
                .and_then(|st| st.wal.as_mut())
                .map_or(GENESIS_CHAIN_SEED, |b_wal| {
                    let top = b_wal.last_lsn();
                    let _ = b_wal.commit_up_to(new_term, top);
                    if let Some(tl) = target_lsns.get_mut(s) {
                        *tl = b_wal.last_lsn();
                    }

                    if let Some(td) = target_digests.get_mut(s) {
                        *td = b_wal.state.canonical_digest();
                    }

                    b_wal.prev_checksum()
                })
        };

        for n in 0..(nodes as usize) {
            #[allow(clippy::cast_possible_truncation)]
            if n == b_node || !sim.is_node_online(n as u16) {
                continue;
            }

            let dst_idx = n * (shards as usize) + s;
            let Some(dst_cell) = shard_states.get(dst_idx) else {
                continue;
            };

            let needs_snapshot = {
                let src_g = best_cell.borrow();
                let mut dst_g = dst_cell.borrow_mut();
                match (
                    src_g.as_ref().and_then(|st| st.wal.as_ref()),
                    dst_g.as_mut().and_then(|st| st.wal.as_mut()),
                ) {
                    (Some(sw), Some(dw)) => {
                        // Fence `dw` immediately into `new_term` so deposed `< new_term` leaders/clients
                        // cannot assemble a stale split-brain quorum on lagging replicas.
                        dw.advance_term(new_term);
                        if dw.last_lsn() == sw.last_lsn()
                            && dw.last_log_term() == sw.last_log_term()
                        {
                            let top = dw.last_lsn();
                            let _ = dw.commit_up_to(new_term, top);
                        }

                        dw.last_lsn() != sw.last_lsn()
                            || dw.state.canonical_digest() != sw.state.canonical_digest()
                    }
                    _ => false,
                }
            };

            if !needs_snapshot {
                continue;
            }

            #[allow(clippy::cast_possible_truncation)]
            let n_u16 = n as u16;
            #[allow(clippy::cast_possible_truncation)]
            let s_id = ShardId::new(s as u16);
            if let Some((ctx, pool)) = sim.shard_handles(n_u16, s_id) {
                spawned_installs = true;
                let _ = sim.spawn_on(n_u16, s_id, async move {
                    let Some(mut buf) = pool.acquire_one() else {
                        return;
                    };

                    let mut wal_opt = dst_cell.borrow_mut().as_mut().and_then(|st| st.wal.take());
                    if let Some(mut dst_wal) = wal_opt.take() {
                        let staged = {
                            let src_guard = best_cell.borrow();
                            src_guard
                                .as_ref()
                                .and_then(|st| st.wal.as_ref())
                                .and_then(|src_wal| {
                                    if src_wal.state.applied_lsn() == 0 {
                                        buf.clear();
                                        Some(false)
                                    } else {
                                        let need = src_wal.state.checkpoint_byte_len();
                                        let hdr = src_wal.state.checkpoint_header(
                                            CLUSTER_ID,
                                            n_u16,
                                            s_id.as_u16(),
                                            new_term,
                                            best_chain_csum,
                                        );

                                        buf.clear();
                                        buf.resize_zeroed(need).ok()?;
                                        encode_checkpoint_with(
                                            &hdr,
                                            buf.as_mut_slice(),
                                            |payload_dst| {
                                                src_wal
                                                    .state
                                                    .fill_checkpoint_payload(0, payload_dst)
                                            },
                                        )
                                        .ok()
                                        .map(|_| true)
                                    }
                                })
                        };

                        if let Some(has_ckpt) = staged {
                            let dl =
                                Deadline::after(ctx.now(), Duration::from_millis_saturating(120));
                            let (p_res, b_out) = dst_wal
                                .persist_preencoded_snapshot(ctx, buf, has_ckpt, dl)
                                .await;
                            drop(b_out);

                            if p_res.is_ok() {
                                let src_guard = best_cell.borrow();
                                if let Some(src_wal) =
                                    src_guard.as_ref().and_then(|st| st.wal.as_ref())
                                {
                                    dst_wal.copy_state_from(
                                        &src_wal.state,
                                        new_term,
                                        best_chain_csum,
                                    );
                                }
                            }
                        } else {
                            drop(buf);
                        }

                        if let Some(st) = dst_cell.borrow_mut().as_mut() {
                            st.wal = Some(dst_wal);
                        }
                    } else {
                        drop(buf);
                    }
                });
            }
        }
    }

    if spawned_installs {
        let snap_out = sim.run_with_smp_until(
            smp,
            sim.now()
                .saturating_add(Duration::from_millis_saturating(100)),
            80_000,
        );

        if let RunOutcome::Deadlocked(rep) = snap_out {
            return Err(SwarmFailure::Deadlocked {
                seed,
                stalled_tasks: rep.stalled_tasks,
            });
        }
    }

    if must_converge && !online_wals_all_parked(sim, shard_states, nodes, shards) {
        return Err(SwarmFailure::LivenessFailure { seed, code: 912 });
    }

    let quorum = (nodes / 2) + 1;
    for s in 0..(shards as usize) {
        let mut fenced = 0u16;
        for n in 0..(nodes as usize) {
            #[allow(clippy::cast_possible_truncation)]
            if !sim.is_node_online(n as u16) {
                continue;
            }

            let idx = n * (shards as usize) + s;
            if shard_states.get(idx).is_some_and(|cell| {
                cell.borrow()
                    .as_ref()
                    .and_then(|st| st.wal.as_ref())
                    .is_some_and(|w| w.current_term() >= new_term)
            }) {
                fenced += 1;
            }
        }

        if fenced < quorum {
            return Ok(None);
        }
    }

    // Only elect a node that durably caught up to the authoritative state on EVERY shard.
    let mut elected_leader: Option<u16> = None;
    for n in 0..(nodes as usize) {
        #[allow(clippy::cast_possible_truncation)]
        if !sim.is_node_online(n as u16) {
            continue;
        }

        let mut all_shards_ready = true;
        for s in 0..(shards as usize) {
            let idx = n * (shards as usize) + s;
            let exp_lsn = target_lsns.get(s).copied().unwrap_or(0);
            let exp_dig = target_digests.get(s).copied().unwrap_or(0);

            let ready = shard_states.get(idx).is_some_and(|cell| {
                cell.borrow()
                    .as_ref()
                    .and_then(|st| st.wal.as_ref())
                    .is_some_and(|w| {
                        w.current_term() == new_term
                            && w.last_lsn() == exp_lsn
                            && w.state.canonical_digest() == exp_dig
                    })
            });

            if !ready {
                all_shards_ready = false;
                break;
            }
        }

        if all_shards_ready {
            #[allow(clippy::cast_possible_truncation)]
            {
                elected_leader = Some(n as u16);
            }

            break;
        }
    }

    Ok(elected_leader)
}

fn initiate_graceful_cluster_shutdown<'a>(
    sim: &mut SimEngine<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    nodes: u16,
    shards: u16,
) {
    for n in 0..nodes {
        for s in 0..shards {
            let slot_idx = (n as usize) * (shards as usize) + (s as usize);
            let gate_opt = shard_states
                .get(slot_idx)
                .and_then(|c| c.borrow().as_ref().map(|st| st.gate));
            if let Some((ctx, _)) = sim.shard_handles(n, ShardId::new(s)) {
                let _ = sim.spawn_on(n, ShardId::new(s), async move {
                    if let Some(g) = gate_opt {
                        g.close(ctx).await;
                    }

                    for peer in 0..shards {
                        if peer != s {
                            let _ = smp
                                .send(ctx, ShardId::new(peer), FlagshipSmpMsg::Shutdown)
                                .await;
                        }
                    }
                });
            }
        }
    }
}

fn close_all_wal_handles<'a>(
    sim: &mut SimEngine<'a>,
    shard_states: &'a [RefCell<Option<SimShardSlot<'a>>>],
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    nodes: u16,
    shards: u16,
) {
    for n in 0..nodes {
        for s in 0..shards {
            let idx = (n as usize) * (shards as usize) + (s as usize);
            let wal_opt = shard_states
                .get(idx)
                .and_then(|c| c.borrow_mut().as_mut().and_then(|st| st.wal.take()));
            if let Some(wal) = wal_opt
                && let Some((ctx, _)) = sim.shard_handles(n, ShardId::new(s))
            {
                let _ = sim.spawn_on(n, ShardId::new(s), async move {
                    wal.close(ctx).await;
                });
            }
        }
    }

    let _ = sim.run_with_smp_until(
        smp,
        sim.now()
            .saturating_add(Duration::from_millis_saturating(50)),
        20_000,
    );
}
