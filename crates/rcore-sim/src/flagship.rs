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

use rcore_alloc::{Align, AllocError, Arena};
use rcore_bytes::ByteBuf;
use rcore_collections::{CapError, FixedTable, SlotKey, SlotMap};
use rcore_io::{DirCap, FileCap, ForeignIoBuf, IoBuf, IoPool, ShardId, TcpConn, TcpListenerCap};
use rcore_net::SocketAddr;
use rcore_path::{FileMode, OpenFlags, OpenHow, ResolveFlags};
use rcore_rand::{Rng, Seed};
use rcore_runtime::ShardCtx;
use rcore_runtime::sync::{Gate, Semaphore};
use rcore_sys::Errno;
use rcore_time::{Deadline, Duration};

use super::cluster::{RunOutcome, SimConfig, SimEngine};
use super::fault::{FaultFilter, SwarmProfile};
use super::net::{LinkState, SimNetConfig};
use super::smp::SimSmp;
use super::storage::SimStorageConfig;
use super::swarm::{SingleSeedRun, SwarmFailure};

const ERRNO_ESTALE: Errno = Errno::from_raw(116);

/// Hardware sector size (`512` bytes) used for WAL records and checkpoint alignment.
pub const WAL_SECTOR_BYTES: usize = 512;
/// Magic header `"RCOREWAL"` (`0x5243_4F52_4557_414C`).
pub const WAL_MAGIC: u64 = 0x5243_4F52_4557_414C;
/// Magic header `"RCORECKP"` (`0x5243_4F52_4543_4B50`) for atomic checkpoints.
pub const CKPT_MAGIC: u64 = 0x5243_4F52_4543_4B50;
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
/// Initial hash-chain anchor seed for WAL sector 0 (`LSN 1`).
pub const GENESIS_CHAIN_SEED: u64 = 0x9E37_79B9_7F4A_7C15;

// ============================================================================
// Portable Endian-Explicit Avalanche Checksum & Key Hash
// ============================================================================

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Computes a portable, endian-explicit 64-bit avalanche checksum over `bytes` keyed by `seed`.
#[must_use]
pub fn checksum64(seed: u64, bytes: &[u8]) -> u64 {
    let mut acc = splitmix64(seed ^ (bytes.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut idx = 0usize;
    while idx + 8 <= bytes.len() {
        let mut word_bytes = [0u8; 8];
        if let Some(src) = bytes.get(idx..idx + 8) {
            word_bytes.copy_from_slice(src);
        }
        let w = u64::from_le_bytes(word_bytes);
        acc = splitmix64(acc ^ w);
        idx += 8;
    }
    if idx < bytes.len() {
        let mut tail = [0u8; 8];
        if let Some(rem) = bytes.get(idx..)
            && let Some(dst) = tail.get_mut(..rem.len())
        {
            dst.copy_from_slice(rem);
        }
        let w = u64::from_le_bytes(tail);
        acc = splitmix64(acc ^ w ^ 0xD6E8_FEB8_6659_FD93);
    }
    acc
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

/// Exact failure reason when verifying a `512 B` WAL sector on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalVerifyError {
    /// All 512 bytes are `0x00` (unwritten pre-allocated tail).
    ZeroTail,
    /// Header magic != `WAL_MAGIC` (e.g. torn initial bytes).
    BadMagic,
    /// Full-sector checksum failed (torn multi-byte sector write `M2` or bitrot).
    ChecksumMismatch,
    /// Valid checksum, wrong `(cluster_id, node_id, shard_id, file_tag)` (misdirected write `M3`).
    MisdirectedIdentity,
    /// Valid checksum, wrong `byte_offset` within file (misdirected LBA `M3`).
    MisdirectedOffset,
    /// Valid checksum, `prev_checksum` or `lsn` broke continuity (phantom/dropped write `M3`).
    BrokenHashChain,
    /// Out-of-bounds `op_kind`, `key_len`, or `val_len`.
    InvalidFields,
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

    /// Encodes this record into `dst[0..512]` and returns the `512 B` record checksum.
    pub fn encode_into_sector(&self, dst: &mut [u8; WAL_SECTOR_BYTES]) -> u64 {
        dst.fill(0);
        put_le_u64(dst, 0, WAL_MAGIC);
        put_le_u64(dst, 8, self.cluster_id);
        put_le_u16(dst, 16, self.node_id);
        put_le_u16(dst, 18, self.shard_id);
        put_le_u32(dst, 20, self.file_tag);
        put_le_u64(dst, 24, self.byte_offset);
        put_le_u64(dst, 32, self.term);
        put_le_u64(dst, 40, self.lsn);
        dst[48] = self.op_kind as u8;
        dst[49] = self.key.len;
        put_le_u16(dst, 50, self.val_len);
        put_le_u32(dst, 52, self.client_id);
        put_le_u64(dst, 56, self.client_seq);
        put_le_u64(dst, 64, self.prev_checksum);
        if let Some(ks) = dst.get_mut(72..72 + MAX_KEY_LEN) {
            ks.copy_from_slice(&self.key.bytes);
        }
        if let Some(vs) = dst.get_mut(104..104 + MAX_VAL_LEN) {
            vs.copy_from_slice(&self.val);
        }
        // Stamp deterministic canary sentinel near the end of the 512B sector (`496..504`) so
        // partial sub-sector writes or zero-padded tears always perturb bytes `0..504`.
        put_le_u64(dst, 496, self.lsn ^ 0xA5A5_5A5A_F0F0_0F0F);
        let csum = checksum64(WAL_MAGIC, dst.get(..504).unwrap_or(&[]));
        put_le_u64(dst, 504, csum);
        csum
    }

    /// Decodes and validates a `512 B` sector against expected identity, offset, LSN, and hash chain.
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
        if raw.iter().all(|&b| b == 0) {
            return Err(WalVerifyError::ZeroTail);
        }
        let magic = get_le_u64(raw, 0);
        if magic != WAL_MAGIC {
            return Err(WalVerifyError::BadMagic);
        }
        let stored_csum = get_le_u64(raw, 504);
        let computed_csum = checksum64(WAL_MAGIC, raw.get(..504).unwrap_or(&[]));
        let end_sentinel = get_le_u64(raw, 496);
        let lsn = get_le_u64(raw, 40);
        if stored_csum != computed_csum || end_sentinel != (lsn ^ 0xA5A5_5A5A_F0F0_0F0F) {
            return Err(WalVerifyError::ChecksumMismatch);
        }

        let cluster_id = get_le_u64(raw, 8);
        let node_id = get_le_u16(raw, 16);
        let shard_id = get_le_u16(raw, 18);
        let file_tag = get_le_u32(raw, 20);
        let expected_tag = WAL_FILE_TAG_BASE | u32::from(expected_shard);
        if cluster_id != expected_cluster
            || node_id != expected_node
            || shard_id != expected_shard
            || file_tag != expected_tag
        {
            return Err(WalVerifyError::MisdirectedIdentity);
        }

        let byte_offset = get_le_u64(raw, 24);
        if byte_offset != expected_offset {
            return Err(WalVerifyError::MisdirectedOffset);
        }

        let prev_checksum = get_le_u64(raw, 64);
        if lsn != expected_lsn || prev_checksum != expected_prev_checksum {
            return Err(WalVerifyError::BrokenHashChain);
        }

        let Some(op_kind) = WalOpKind::from_u8(raw[48]) else {
            return Err(WalVerifyError::InvalidFields);
        };
        let key_len = raw[49] as usize;
        let val_len = get_le_u16(raw, 50) as usize;
        if key_len > MAX_KEY_LEN
            || val_len > MAX_VAL_LEN
            || (op_kind != WalOpKind::NoopBarrier && key_len == 0)
        {
            return Err(WalVerifyError::InvalidFields);
        }

        let mut key_bytes = [0u8; MAX_KEY_LEN];
        if let Some(src) = raw.get(72..72 + MAX_KEY_LEN) {
            key_bytes.copy_from_slice(src);
        }
        let mut val = [0u8; MAX_VAL_LEN];
        if let Some(src) = raw.get(104..104 + MAX_VAL_LEN) {
            val.copy_from_slice(src);
        }

        #[allow(clippy::cast_possible_truncation)]
        let rec = Self {
            cluster_id,
            node_id,
            shard_id,
            file_tag,
            byte_offset,
            term: get_le_u64(raw, 32),
            lsn,
            op_kind,
            client_id: get_le_u32(raw, 52),
            client_seq: get_le_u64(raw, 56),
            prev_checksum,
            key: KvKey {
                len: key_len as u8,
                bytes: key_bytes,
            },
            val_len: val_len as u16,
            val,
        };
        Ok((rec, stored_csum))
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
    pub fn apply(&mut self, rec: &WalRecord) -> Result<u64, Errno> {
        if rec.lsn <= self.applied_lsn {
            return Ok(self.applied_lsn);
        }
        if rec.lsn != self.applied_lsn + 1 {
            return Err(Errno::EINVAL);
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
                        return Err(Errno::ENOSPC);
                    };
                    let idx_u16 = free_idx as u16;
                    let _ = self
                        .index
                        .try_insert(rec.key, idx_u16)
                        .map_err(|_| Errno::ENOSPC)?;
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

    /// Returns the `512 B`-aligned byte length required to encode this state machine checkpoint.
    #[must_use]
    pub fn checkpoint_byte_len(&self) -> usize {
        const ENTRY_STRIDE: usize = 304;
        const DEDUP_STRIDE: usize = 24;
        let kv_bytes = self.live_count.saturating_mul(ENTRY_STRIDE);
        let dedup_bytes = self.active_dedup_count().saturating_mul(DEDUP_STRIDE);
        let raw_len = 64usize
            .saturating_add(kv_bytes)
            .saturating_add(dedup_bytes)
            .saturating_add(8);
        raw_len.div_ceil(WAL_SECTOR_BYTES) * WAL_SECTOR_BYTES
    }

    /// Streams a `512 B`-sector-aligned checkpoint image sector-by-sector to `emit_sector`.
    /// Layout:
    /// - Header (`0..64`): `CKPT_MAGIC`, `cluster_id`, `node_id`, `shard_id`, `file_tag`,
    ///   `snap_lsn`, `snap_term`, `chain_checksum`, `entry_count: u16`, `dedup_count: u16`,
    ///   `total_bytes: u32`, `hdr_checksum: u64`.
    /// - KV entries (`64..`): `304 B` each (`key_len: u8`, `val_len: u16`, `version_lsn: u64`,
    ///   `key[32]`, `val[256]`).
    /// - Dedup entries: `24 B` each (`client_id: u32`, `_pad: u32`, `client_seq: u64`,
    ///   `applied_lsn: u64`).
    /// - Zero-padded to `total_bytes - 8`, followed by an `8 B` sector-chained image checksum.
    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    pub fn stream_checkpoint_sectors<F>(
        &self,
        cluster_id: u64,
        node_id: u16,
        shard_id: u16,
        persisted_term: u64,
        chain_checksum: u64,
        mut emit_sector: F,
    ) -> Result<usize, Errno>
    where
        F: FnMut(usize, &[u8; WAL_SECTOR_BYTES]) -> Result<(), Errno>,
    {
        const ENTRY_STRIDE: usize = 304;
        const DEDUP_STRIDE: usize = 24;

        let dedup_cnt = self.active_dedup_count();
        let aligned_len = self.checkpoint_byte_len();
        let total_sectors = aligned_len / WAL_SECTOR_BYTES;
        let snap_term = persisted_term.max(self.applied_term);
        let file_tag = CKPT_FILE_TAG_BASE | u32::from(shard_id);

        let mut sec = [0u8; WAL_SECTOR_BYTES];
        let mut sec_pos = 0usize;
        let mut sec_idx = 0usize;
        let mut chain_acc = CKPT_MAGIC;

        let mut push_slice = |mut src: &[u8],
                              sec: &mut [u8; WAL_SECTOR_BYTES],
                              sec_pos: &mut usize,
                              sec_idx: &mut usize,
                              chain_acc: &mut u64|
         -> Result<(), Errno> {
            while !src.is_empty() {
                let avail = WAL_SECTOR_BYTES - *sec_pos;
                let take = src.len().min(avail);
                if let (Some(dst), Some(head)) =
                    (sec.get_mut(*sec_pos..*sec_pos + take), src.get(..take))
                {
                    dst.copy_from_slice(head);
                }
                *sec_pos += take;
                src = src.get(take..).unwrap_or(&[]);
                if *sec_pos == WAL_SECTOR_BYTES && *sec_idx + 1 < total_sectors {
                    *chain_acc = checksum64(*chain_acc, sec);
                    emit_sector(*sec_idx, sec)?;
                    sec.fill(0);
                    *sec_pos = 0;
                    *sec_idx += 1;
                }
            }
            Ok(())
        };

        let mut hdr = [0u8; 64];
        put_le_u64(&mut hdr, 0, CKPT_MAGIC);
        put_le_u64(&mut hdr, 8, cluster_id);
        put_le_u16(&mut hdr, 16, node_id);
        put_le_u16(&mut hdr, 18, shard_id);
        put_le_u32(&mut hdr, 20, file_tag);
        put_le_u64(&mut hdr, 24, self.applied_lsn);
        put_le_u64(&mut hdr, 32, snap_term);
        put_le_u64(&mut hdr, 40, chain_checksum);
        put_le_u16(&mut hdr, 48, self.live_count as u16);
        put_le_u16(&mut hdr, 50, dedup_cnt as u16);
        put_le_u32(&mut hdr, 52, aligned_len as u32);
        let hdr_csum = checksum64(CKPT_MAGIC, hdr.get(0..56).unwrap_or(&[]));
        put_le_u64(&mut hdr, 56, hdr_csum);
        push_slice(&hdr, &mut sec, &mut sec_pos, &mut sec_idx, &mut chain_acc)?;

        let mut rec_buf = [0u8; ENTRY_STRIDE];
        for s in self.slots.iter() {
            if !s.occupied {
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
            push_slice(
                &rec_buf,
                &mut sec,
                &mut sec_pos,
                &mut sec_idx,
                &mut chain_acc,
            )?;
        }

        let mut dedup_buf = [0u8; DEDUP_STRIDE];
        for d in self.dedup.iter() {
            if d.client_id == 0 || d.applied_lsn == 0 {
                continue;
            }
            dedup_buf.fill(0);
            put_le_u32(&mut dedup_buf, 0, d.client_id);
            put_le_u64(&mut dedup_buf, 8, d.client_seq);
            put_le_u64(&mut dedup_buf, 16, d.applied_lsn);
            push_slice(
                &dedup_buf,
                &mut sec,
                &mut sec_pos,
                &mut sec_idx,
                &mut chain_acc,
            )?;
        }

        let written = sec_idx * WAL_SECTOR_BYTES + sec_pos;
        let zero_pad_total = aligned_len.saturating_sub(8).saturating_sub(written);
        let zero_chunk = [0u8; 64];
        let mut rem_pad = zero_pad_total;
        while rem_pad > 0 {
            let step = rem_pad.min(zero_chunk.len());
            push_slice(
                zero_chunk.get(..step).unwrap_or(&[]),
                &mut sec,
                &mut sec_pos,
                &mut sec_idx,
                &mut chain_acc,
            )?;
            rem_pad -= step;
        }

        let tail_csum = checksum64(chain_acc, sec.get(..504).unwrap_or(&[]));
        put_le_u64(&mut sec, 504, tail_csum);
        emit_sector(sec_idx, &sec)?;
        Ok(aligned_len)
    }

    /// Encodes a `512 B`-sector-aligned checkpoint image into `out`.
    pub fn encode_checkpoint(
        &self,
        cluster_id: u64,
        node_id: u16,
        shard_id: u16,
        chain_checksum: u64,
        out: &mut IoBuf<'_>,
    ) -> Result<usize, CapError> {
        let aligned_len = self.checkpoint_byte_len();
        out.clear();
        out.resize_zeroed(aligned_len)?;
        let bytes = out.as_mut_slice();
        self.stream_checkpoint_sectors(
            cluster_id,
            node_id,
            shard_id,
            self.applied_term,
            chain_checksum,
            |sec_idx, sec_bytes| {
                let off = sec_idx * WAL_SECTOR_BYTES;
                bytes
                    .get_mut(off..off + WAL_SECTOR_BYTES)
                    .map_or(Err(Errno::ENOMEM), |dst| {
                        dst.copy_from_slice(sec_bytes);
                        Ok(())
                    })
            },
        )
        .map_err(|_| CapError)
    }

    fn validate_checkpoint_header(
        &self,
        hdr_sec: &[u8],
        expected_cluster: u64,
        expected_node: u16,
        expected_shard: u16,
    ) -> Result<(u64, u64, u64, usize, usize, usize), Errno> {
        const ENTRY_STRIDE: usize = 304;
        const DEDUP_STRIDE: usize = 24;

        if hdr_sec.len() < WAL_SECTOR_BYTES || get_le_u64(hdr_sec, 0) != CKPT_MAGIC {
            return Err(Errno::EINVAL);
        }
        let stored_hdr_csum = get_le_u64(hdr_sec, 56);
        let computed_hdr_csum = checksum64(CKPT_MAGIC, hdr_sec.get(0..56).unwrap_or(&[]));
        if stored_hdr_csum != computed_hdr_csum {
            return Err(Errno::EIO);
        }
        let cluster_id = get_le_u64(hdr_sec, 8);
        let node_id = get_le_u16(hdr_sec, 16);
        let shard_id = get_le_u16(hdr_sec, 18);
        let file_tag = get_le_u32(hdr_sec, 20);
        if cluster_id != expected_cluster
            || node_id != expected_node
            || shard_id != expected_shard
            || file_tag != (CKPT_FILE_TAG_BASE | u32::from(expected_shard))
        {
            return Err(Errno::EIO);
        }
        let snap_lsn = get_le_u64(hdr_sec, 24);
        let snap_term = get_le_u64(hdr_sec, 32);
        let chain_checksum = get_le_u64(hdr_sec, 40);
        let entry_count = get_le_u16(hdr_sec, 48) as usize;
        let dedup_count = get_le_u16(hdr_sec, 50) as usize;
        let total_bytes = get_le_u32(hdr_sec, 52) as usize;
        if total_bytes < WAL_SECTOR_BYTES || !total_bytes.is_multiple_of(WAL_SECTOR_BYTES) {
            return Err(Errno::EINVAL);
        }
        let min_bytes = 64usize
            .saturating_add(entry_count.saturating_mul(ENTRY_STRIDE))
            .saturating_add(dedup_count.saturating_mul(DEDUP_STRIDE))
            .saturating_add(8);
        if min_bytes > total_bytes {
            return Err(Errno::EINVAL);
        }
        if entry_count > self.slots.len() || dedup_count > self.dedup.len() {
            return Err(Errno::ENOSPC);
        }
        Ok((
            snap_lsn,
            snap_term,
            chain_checksum,
            entry_count,
            dedup_count,
            total_bytes,
        ))
    }

    /// Restores state from a validated checkpoint image, returning `snap_chain_checksum`.
    /// Validates checksums, bounds, and key uniqueness before mutating `self`.
    #[allow(clippy::too_many_lines)]
    pub fn load_checkpoint(
        &mut self,
        raw: &[u8],
        expected_cluster: u64,
        expected_node: u16,
        expected_shard: u16,
    ) -> Result<u64, Errno> {
        const ENTRY_STRIDE: usize = 304;
        const DEDUP_STRIDE: usize = 24;

        let (snap_lsn, snap_term, chain_checksum, entry_count, dedup_count, total_bytes) =
            self.validate_checkpoint_header(raw, expected_cluster, expected_node, expected_shard)?;
        if raw.len() < total_bytes {
            return Err(Errno::EINVAL);
        }

        let total_sectors = total_bytes / WAL_SECTOR_BYTES;
        let mut chain_acc = CKPT_MAGIC;
        for s_idx in 0..total_sectors {
            let s_off = s_idx * WAL_SECTOR_BYTES;
            let Some(sec) = raw.get(s_off..s_off + WAL_SECTOR_BYTES) else {
                return Err(Errno::EINVAL);
            };
            if s_idx + 1 < total_sectors {
                chain_acc = checksum64(chain_acc, sec);
            } else {
                let expected_tail = checksum64(chain_acc, sec.get(..504).unwrap_or(&[]));
                if get_le_u64(sec, 504) != expected_tail {
                    return Err(Errno::EIO);
                }
            }
        }

        for idx in 0..entry_count {
            let off = 64 + idx * ENTRY_STRIDE;
            let Some(rec_src) = raw.get(off..off + ENTRY_STRIDE) else {
                return Err(Errno::EINVAL);
            };
            let klen = get_u8(rec_src, 0) as usize;
            let vlen = get_le_u16(rec_src, 2) as usize;
            if klen == 0 || klen > MAX_KEY_LEN || vlen > MAX_VAL_LEN {
                return Err(Errno::EINVAL);
            }
            let Some(k_i) = rec_src.get(16..16 + klen) else {
                return Err(Errno::EINVAL);
            };
            for prev in 0..idx {
                let p_off = 64 + prev * ENTRY_STRIDE;
                if let Some(p_src) = raw.get(p_off..p_off + ENTRY_STRIDE) {
                    let pk_len = get_u8(p_src, 0) as usize;
                    if pk_len == klen && p_src.get(16..16 + pk_len) == Some(k_i) {
                        return Err(Errno::EINVAL);
                    }
                }
            }
        }

        self.index.clear();
        for s in self.slots.iter_mut() {
            *s = KvSlot::EMPTY;
        }
        self.live_count = 0;

        for idx in 0..entry_count {
            let off = 64 + idx * ENTRY_STRIDE;
            let Some(rec_src) = raw.get(off..off + ENTRY_STRIDE) else {
                return Err(Errno::EINVAL);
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
                .map_err(|_| Errno::ENOSPC)?;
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

        for d in self.dedup.iter_mut() {
            *d = DedupSlot {
                client_id: 0,
                client_seq: 0,
                applied_lsn: 0,
            };
        }
        let dedup_base = 64 + entry_count * ENTRY_STRIDE;
        for d_idx in 0..dedup_count {
            let off = dedup_base + d_idx * DEDUP_STRIDE;
            if let Some(d_src) = raw.get(off..off + DEDUP_STRIDE)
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
        self.applied_lsn = snap_lsn;
        self.applied_term = snap_term;
        Ok(chain_checksum)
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

async fn read_sector_at<'b>(
    ctx: ShardCtx<'b>,
    file: &FileCap,
    file_off: u64,
    mut buf: IoBuf<'b>,
    out_sec: &mut [u8; WAL_SECTOR_BYTES],
    deadline: Option<Deadline>,
) -> (Result<usize, Errno>, IoBuf<'b>) {
    let mut got = 0usize;
    out_sec.fill(0);
    while got < WAL_SECTOR_BYTES {
        buf.clear();
        let (r_res, b_next) = ctx
            .read_at(file, file_off + (got as u64), buf, deadline)
            .await;
        buf = b_next;
        match r_res {
            Ok(0) => return (Ok(got), buf),
            Ok(n) => {
                let take = n.min(WAL_SECTOR_BYTES - got);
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
    (Ok(WAL_SECTOR_BYTES), buf)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn load_checkpoint_from_file<'b>(
    state: &mut KvStateMachine<'_>,
    ctx: ShardCtx<'b>,
    ck_file: &FileCap,
    mut buf: IoBuf<'b>,
    cluster_id: u64,
    node_id: u16,
    shard_id: u16,
    deadline: Option<Deadline>,
) -> (Result<u64, Errno>, IoBuf<'b>) {
    const ENTRY_STRIDE: usize = 304;
    const DEDUP_STRIDE: usize = 24;

    let mut sec0 = [0u8; WAL_SECTOR_BYTES];
    let (r0, b0) = read_sector_at(ctx, ck_file, 0, buf, &mut sec0, deadline).await;
    buf = b0;
    match r0 {
        Ok(WAL_SECTOR_BYTES) => {}
        Ok(_) => return (Err(Errno::EIO), buf),
        Err(e) => return (Err(e), buf),
    }

    let (snap_lsn, snap_term, chain_checksum, entry_count, dedup_count, total_bytes) =
        match state.validate_checkpoint_header(&sec0, cluster_id, node_id, shard_id) {
            Ok(v) => v,
            Err(e) => return (Err(e), buf),
        };

    // Two-pass sector streaming path (works for any `total_bytes` with zero extra Arena memory):
    // Pass 1: Verify full sector-chained checksum and all record field bounds without mutating `state`.
    let total_sectors = total_bytes / WAL_SECTOR_BYTES;
    let mut chain_acc = CKPT_MAGIC;
    let mut sec = [0u8; WAL_SECTOR_BYTES];
    let mut rec_window = [0u8; ENTRY_STRIDE];
    let mut rec_fill = 0usize;
    let mut recs_checked = 0usize;
    let kv_end_off = 64 + entry_count * ENTRY_STRIDE;

    for s_idx in 0..total_sectors {
        if s_idx == 0 {
            sec = sec0;
        } else {
            let (rs, bs) = read_sector_at(
                ctx,
                ck_file,
                (s_idx * WAL_SECTOR_BYTES) as u64,
                buf,
                &mut sec,
                deadline,
            )
            .await;
            buf = bs;
            match rs {
                Ok(WAL_SECTOR_BYTES) => {}
                Ok(_) => return (Err(Errno::EIO), buf),
                Err(e) => return (Err(e), buf),
            }
        }

        if s_idx + 1 < total_sectors {
            chain_acc = checksum64(chain_acc, &sec);
        } else {
            let expected_tail = checksum64(chain_acc, sec.get(..504).unwrap_or(&[]));
            if get_le_u64(&sec, 504) != expected_tail {
                return (Err(Errno::EIO), buf);
            }
        }

        let sec_start = s_idx * WAL_SECTOR_BYTES;
        let payload_from = if s_idx == 0 { 64usize } else { 0usize };
        let payload_to = WAL_SECTOR_BYTES.min(kv_end_off.saturating_sub(sec_start));
        if payload_from < payload_to
            && let Some(mut slice) = sec.get(payload_from..payload_to)
        {
            while !slice.is_empty() && recs_checked < entry_count {
                let need = ENTRY_STRIDE - rec_fill;
                let take = slice.len().min(need);
                if let (Some(dst), Some(head)) = (
                    rec_window.get_mut(rec_fill..rec_fill + take),
                    slice.get(..take),
                ) {
                    dst.copy_from_slice(head);
                }
                rec_fill += take;
                slice = slice.get(take..).unwrap_or(&[]);
                if rec_fill == ENTRY_STRIDE {
                    let klen = get_u8(&rec_window, 0) as usize;
                    let vlen = get_le_u16(&rec_window, 2) as usize;
                    if klen == 0 || klen > MAX_KEY_LEN || vlen > MAX_VAL_LEN {
                        return (Err(Errno::EINVAL), buf);
                    }
                    rec_fill = 0;
                    recs_checked += 1;
                }
            }
        }
    }

    // Pass 2: Checksum and field bounds verified; apply entries and dedup slots into `state`.
    state.index.clear();
    for s in state.slots.iter_mut() {
        *s = KvSlot::EMPTY;
    }
    for d in state.dedup.iter_mut() {
        *d = DedupSlot {
            client_id: 0,
            client_seq: 0,
            applied_lsn: 0,
        };
    }
    state.live_count = 0;

    let dedup_end_off = kv_end_off + dedup_count * DEDUP_STRIDE;
    let mut rec_pos = 0usize;
    let mut cur_kv_idx = 0usize;
    let mut dedup_window = [0u8; DEDUP_STRIDE];
    let mut dedup_pos = 0usize;
    let mut cur_dedup_idx = 0usize;

    for s_idx in 0..total_sectors {
        let sec_start = s_idx * WAL_SECTOR_BYTES;
        if sec_start >= dedup_end_off {
            break;
        }
        if s_idx == 0 {
            sec = sec0;
        } else {
            let (rs, bs) =
                read_sector_at(ctx, ck_file, sec_start as u64, buf, &mut sec, deadline).await;
            buf = bs;
            if rs != Ok(WAL_SECTOR_BYTES) {
                return (Err(Errno::EIO), buf);
            }
        }

        for (b_i, &byte_val) in sec.iter().enumerate() {
            let abs_off = sec_start + b_i;
            if abs_off < 64 {
                continue;
            }
            if abs_off < kv_end_off {
                if let Some(dst) = rec_window.get_mut(rec_pos) {
                    *dst = byte_val;
                }
                rec_pos += 1;
                if rec_pos == ENTRY_STRIDE {
                    let klen = get_u8(&rec_window, 0) as usize;
                    let vlen = get_le_u16(&rec_window, 2) as usize;
                    let ver = get_le_u64(&rec_window, 8);
                    let mut key_bytes = [0u8; MAX_KEY_LEN];
                    if let Some(ks) = rec_window.get(16..16 + MAX_KEY_LEN) {
                        key_bytes.copy_from_slice(ks);
                    }
                    let mut val_bytes = [0u8; MAX_VAL_LEN];
                    if let Some(vs) = rec_window.get(48..48 + MAX_VAL_LEN) {
                        val_bytes.copy_from_slice(vs);
                    }
                    #[allow(clippy::cast_possible_truncation)]
                    let key = KvKey {
                        len: klen as u8,
                        bytes: key_bytes,
                    };
                    #[allow(clippy::cast_possible_truncation)]
                    let slot_u16 = cur_kv_idx as u16;
                    if state.index.try_insert(key, slot_u16).is_err() {
                        return (Err(Errno::EINVAL), buf);
                    }
                    if let Some(slot) = state.slots.get_mut(cur_kv_idx) {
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
                    cur_kv_idx += 1;
                    rec_pos = 0;
                }
            } else if abs_off < dedup_end_off {
                if let Some(dst) = dedup_window.get_mut(dedup_pos) {
                    *dst = byte_val;
                }
                dedup_pos += 1;
                if dedup_pos == DEDUP_STRIDE {
                    if let Some(d_slot) = state.dedup.get_mut(cur_dedup_idx) {
                        *d_slot = DedupSlot {
                            client_id: get_le_u32(&dedup_window, 0),
                            client_seq: get_le_u64(&dedup_window, 8),
                            applied_lsn: get_le_u64(&dedup_window, 16),
                        };
                    }
                    cur_dedup_idx += 1;
                    dedup_pos = 0;
                }
            }
        }
    }

    state.dedup_cursor = dedup_count;
    state.applied_lsn = snap_lsn;
    state.applied_term = snap_term;
    (Ok(chain_checksum), buf)
}

#[allow(clippy::too_many_arguments)]
async fn has_valid_sector_after<'b>(
    ctx: ShardCtx<'b>,
    wal_file: &FileCap,
    after_offset: u64,
    min_lsn: u64,
    cluster_id: u64,
    node_id: u16,
    shard_id: u16,
    mut buf: IoBuf<'b>,
    deadline: Option<Deadline>,
) -> (Result<bool, Errno>, IoBuf<'b>) {
    let expected_tag = WAL_FILE_TAG_BASE | u32::from(shard_id);
    let mut probe_off = after_offset.saturating_add(WAL_SECTOR_BYTES as u64);
    let mut sec = [0u8; WAL_SECTOR_BYTES];
    loop {
        let (rn, bn) = read_sector_at(ctx, wal_file, probe_off, buf, &mut sec, deadline).await;
        buf = bn;
        match rn {
            Ok(0) => return (Ok(false), buf),
            Ok(n) if n < WAL_SECTOR_BYTES => return (Ok(false), buf),
            Ok(_) => {
                let magic = get_le_u64(&sec, 0);
                let lsn = get_le_u64(&sec, 40);
                let stored_csum = get_le_u64(&sec, 504);
                let computed_csum = checksum64(WAL_MAGIC, sec.get(..504).unwrap_or(&[]));
                let sentinel = get_le_u64(&sec, 496);
                if magic == WAL_MAGIC
                    && stored_csum == computed_csum
                    && sentinel == (lsn ^ 0xA5A5_5A5A_F0F0_0F0F)
                    && get_le_u64(&sec, 8) == cluster_id
                    && get_le_u16(&sec, 16) == node_id
                    && get_le_u16(&sec, 18) == shard_id
                    && get_le_u32(&sec, 20) == expected_tag
                    && lsn > min_lsn
                {
                    return (Ok(true), buf);
                }
                probe_off = probe_off.saturating_add(WAL_SECTOR_BYTES as u64);
            }
            Err(e) => return (Err(e), buf),
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn write_checkpoint_atomic_for<'b>(
    state: &KvStateMachine<'_>,
    ctx: ShardCtx<'b>,
    dir: &DirCap,
    mut buf: IoBuf<'b>,
    cluster_id: u64,
    node_id: u16,
    shard_id: u16,
    persisted_term: u64,
    chain_checksum: u64,
    deadline: Option<Deadline>,
) -> (Result<(), Errno>, IoBuf<'b>) {
    if buf.capacity() < WAL_SECTOR_BYTES {
        return (Err(Errno::ENOMEM), buf);
    }
    let mut tmp_name_buf = [0u8; 32];
    let tmp_name = format_shard_filename("ckpt", shard_id, "tmp", &mut tmp_name_buf);
    let mut dst_name_buf = [0u8; 32];
    let dst_name = format_shard_filename("ckpt", shard_id, "dat", &mut dst_name_buf);

    let how = OpenHow::new(
        OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC,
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
        Err(e) => return (Err(e), buf),
    };

    let total_bytes = state.checkpoint_byte_len();
    if buf.capacity() >= total_bytes {
        buf.clear();
        if buf.resize_zeroed(total_bytes).is_err() {
            let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
            return (Err(Errno::ENOMEM), buf);
        }
        let slice = buf.as_mut_slice();
        if let Err(e) = state.stream_checkpoint_sectors(
            cluster_id,
            node_id,
            shard_id,
            persisted_term,
            chain_checksum,
            |s_idx, sec_bytes| {
                let off = s_idx * WAL_SECTOR_BYTES;
                slice
                    .get_mut(off..off + WAL_SECTOR_BYTES)
                    .map_or(Err(Errno::ENOMEM), |dst| {
                        dst.copy_from_slice(sec_bytes);
                        Ok(())
                    })
            },
        ) {
            let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
            return (Err(e), buf);
        }
        let (w_res, b2) = ctx.write_all_at(&tmp_file, 0, buf, deadline).await;
        buf = b2;
        if let Err(e) = w_res {
            let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
            return (Err(e.errno), buf);
        }
    } else {
        // Multi-chunk streaming write when `total_bytes > buf.capacity()`:
        let total_sectors = total_bytes / WAL_SECTOR_BYTES;
        let sectors_per_chunk = (buf.capacity() / WAL_SECTOR_BYTES).max(1);
        let mut chunk_start = 0usize;
        while chunk_start < total_sectors {
            let chunk_end = (chunk_start + sectors_per_chunk).min(total_sectors);
            let chunk_bytes = (chunk_end - chunk_start) * WAL_SECTOR_BYTES;
            buf.clear();
            if buf.resize_zeroed(chunk_bytes).is_err() {
                let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                return (Err(Errno::ENOMEM), buf);
            }
            let slice = buf.as_mut_slice();
            if let Err(e) = state.stream_checkpoint_sectors(
                cluster_id,
                node_id,
                shard_id,
                persisted_term,
                chain_checksum,
                |s_idx, sec_bytes| {
                    if s_idx >= chunk_start && s_idx < chunk_end {
                        let rel = (s_idx - chunk_start) * WAL_SECTOR_BYTES;
                        if let Some(dst) = slice.get_mut(rel..rel + WAL_SECTOR_BYTES) {
                            dst.copy_from_slice(sec_bytes);
                        }
                    }
                    Ok(())
                },
            ) {
                let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                return (Err(e), buf);
            }
            let file_off = (chunk_start * WAL_SECTOR_BYTES) as u64;
            let (w_res, b_next) = ctx.write_all_at(&tmp_file, file_off, buf, deadline).await;
            buf = b_next;
            if let Err(e) = w_res {
                let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                return (Err(e.errno), buf);
            }
            chunk_start = chunk_end;
        }
    }

    if let Err(e) = ctx.fsync(&tmp_file, false, deadline).await {
        let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
        return (Err(e), buf);
    }
    let _ = ctx.close_raw(tmp_file.into_raw(), None).await;

    let (ren_res, b3) = ctx
        .rename_at2(dir, tmp_name, dir, dst_name, 0, buf, deadline)
        .await;
    buf = b3;
    if let Err(e) = ren_res {
        return (Err(e), buf);
    }
    if let Err(e) = ctx.fsync_dir(dir, deadline).await {
        return (Err(e), buf);
    }
    (Ok(()), buf)
}

/// Per-shard crash-safe WAL + atomic checkpointer + deterministic `KvStateMachine`.
#[derive(Debug)]
pub struct ShardWalEngine<'a> {
    cluster_id: u64,
    node_id: u16,
    shard_id: u16,
    dir: DirCap,
    wal_file: FileCap,
    next_offset: u64,
    last_lsn: u64,
    current_term: u64,
    prev_checksum: u64,
    prepared_ring: &'a mut [Option<WalRecord>],
    pub state: KvStateMachine<'a>,
    pub stats: WalStats,
}

impl<'a> ShardWalEngine<'a> {
    /// Opens or creates `wal_<shard>.log` (syncing parent `dir`!), loads any valid
    /// `ckpt_<shard>.dat`, scans all `512 B` WAL sectors, truncates any uncommitted power-loss
    /// tail sector, and replays committed entries into a fresh `KvStateMachine`.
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
    ) -> Result<Self, Errno> {
        let hash_seed = splitmix64(cluster_id ^ (u64::from(node_id) << 16) ^ u64::from(shard_id));
        let Ok(mut state) = KvStateMachine::new_in(arena, max_keys, max_keys.max(16), hash_seed)
        else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(Errno::ENOMEM);
        };
        let Ok(prepared_ring) = arena.alloc_with(PREPARED_RING_CAP, |_| None) else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(Errno::ENOMEM);
        };
        let Some(mut buf) = pool.acquire_one() else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(Errno::ENOMEM);
        };

        // 1. Optional checkpoint load (`ckpt_<shard>.dat`): only `ENOENT` means no checkpoint.
        let mut ckpt_name_buf = [0u8; 32];
        let ckpt_name = format_shard_filename("ckpt", shard_id, "dat", &mut ckpt_name_buf);
        let rd_how = OpenHow::read_only();
        let mut snap_lsn = 0u64;
        let mut snap_chain_csum = GENESIS_CHAIN_SEED;

        let (ck_open, b1) = ctx
            .open_file_at(&dir, ckpt_name, rd_how, None, buf, deadline)
            .await;
        buf = b1;
        match ck_open {
            Ok(ck_file) => {
                let (ck_res, b2) = load_checkpoint_from_file(
                    &mut state, ctx, &ck_file, buf, cluster_id, node_id, shard_id, deadline,
                )
                .await;
                buf = b2;
                let _ = ctx.close_raw(ck_file.into_raw(), None).await;
                match ck_res {
                    Ok(cc) => {
                        snap_lsn = state.applied_lsn();
                        snap_chain_csum = cc;
                    }
                    Err(e) => {
                        drop(buf);
                        let _ = ctx.close_raw(dir.into_raw(), None).await;
                        return Err(e);
                    }
                }
            }
            Err(Errno::ENOENT) => {}
            Err(e) => {
                drop(buf);
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return Err(e);
            }
        }

        // 2. Open or create `wal_<shard>.log` and `fsync_dir(&dir)`.
        let mut wal_name_buf = [0u8; 32];
        let wal_name = format_shard_filename("wal", shard_id, "log", &mut wal_name_buf);
        let rw_create = OpenHow::new(
            OpenFlags::RDWR | OpenFlags::CREAT,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
        let (w_open, b3) = ctx
            .open_file_at(&dir, wal_name, rw_create, None, buf, deadline)
            .await;
        buf = b3;
        let wal_file = match w_open {
            Ok(f) => f,
            Err(e) => {
                drop(buf);
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return Err(e);
            }
        };
        if let Err(e) = ctx.fsync_dir(&dir, deadline).await {
            drop(buf);
            let _ = ctx.close_raw(wal_file.into_raw(), None).await;
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(e);
        }

        // 3. Sector-by-sector WAL verification and replay from offset 0:
        let mut scan_off = 0u64;
        let mut expected_lsn = 1u64;
        let mut prev_csum = GENESIS_CHAIN_SEED;
        let mut anchored_scan = false;
        let mut highest_term = state.applied_term();
        let mut wal_stats = WalStats::default();
        let mut need_truncate_at: Option<u64> = None;
        let mut sec = [0u8; WAL_SECTOR_BYTES];

        loop {
            let (r_res, b_next) =
                read_sector_at(ctx, &wal_file, scan_off, buf, &mut sec, deadline).await;
            buf = b_next;
            let n = match r_res {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(buf);
                    let _ = ctx.close_raw(wal_file.into_raw(), None).await;
                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return Err(e);
                }
            };

            if n < WAL_SECTOR_BYTES {
                // Partial trailing sub-sector at true EOF: truncate cleanly unless uncompacted log
                // did not yet reach `snap_lsn`.
                if scan_off > 0 && expected_lsn <= snap_lsn {
                    drop(buf);
                    let _ = ctx.close_raw(wal_file.into_raw(), None).await;
                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return Err(Errno::EIO);
                }
                need_truncate_at = Some(scan_off);
                wal_stats.truncated_tail_bytes =
                    wal_stats.truncated_tail_bytes.saturating_add(n as u64);
                break;
            }

            if !anchored_scan {
                anchored_scan = true;
                if snap_lsn > 0 {
                    let is_uncompacted_genesis =
                        get_le_u64(&sec, 0) == WAL_MAGIC && get_le_u64(&sec, 40) == 1;
                    if !is_uncompacted_genesis {
                        expected_lsn = snap_lsn + 1;
                        prev_csum = snap_chain_csum;
                    }
                }
            }

            if let Ok((rec, csum)) = WalRecord::decode_sector(
                &sec,
                cluster_id,
                node_id,
                shard_id,
                scan_off,
                expected_lsn,
                prev_csum,
            ) {
                prev_csum = csum;
                highest_term = highest_term.max(rec.term);
                if rec.lsn > snap_lsn {
                    if let Err(e) = state.apply(&rec) {
                        drop(buf);
                        let _ = ctx.close_raw(wal_file.into_raw(), None).await;
                        let _ = ctx.close_raw(dir.into_raw(), None).await;
                        return Err(e);
                    }
                    wal_stats.recovered_records += 1;
                } else if rec.lsn == snap_lsn && prev_csum != snap_chain_csum {
                    drop(buf);
                    let _ = ctx.close_raw(wal_file.into_raw(), None).await;
                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return Err(Errno::EIO);
                }
                expected_lsn += 1;
                scan_off += WAL_SECTOR_BYTES as u64;
            } else {
                // Distinguish power-loss torn tail from mid-log corruption before higher-LSN records.
                let (later_res, b_probe) = has_valid_sector_after(
                    ctx,
                    &wal_file,
                    scan_off,
                    expected_lsn.max(snap_lsn),
                    cluster_id,
                    node_id,
                    shard_id,
                    buf,
                    deadline,
                )
                .await;
                buf = b_probe;
                match later_res {
                    Ok(true) | Err(_) => {
                        drop(buf);
                        let _ = ctx.close_raw(wal_file.into_raw(), None).await;
                        let _ = ctx.close_raw(dir.into_raw(), None).await;
                        return Err(Errno::EIO);
                    }
                    Ok(false) => {}
                }
                if expected_lsn <= snap_lsn {
                    drop(buf);
                    let _ = ctx.close_raw(wal_file.into_raw(), None).await;
                    let _ = ctx.close_raw(dir.into_raw(), None).await;
                    return Err(Errno::EIO);
                }
                need_truncate_at = Some(scan_off);
                wal_stats.truncated_tail_bytes = wal_stats
                    .truncated_tail_bytes
                    .saturating_add(WAL_SECTOR_BYTES as u64);
                break;
            }
        }

        drop(buf);

        let valid_bytes = if let Some(trunc_off) = need_truncate_at {
            if let Err(e) = ctx.ftruncate(&wal_file, trunc_off, deadline).await {
                let _ = ctx.close_raw(wal_file.into_raw(), None).await;
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return Err(e);
            }
            if let Err(e) = ctx.fsync(&wal_file, false, deadline).await {
                let _ = ctx.close_raw(wal_file.into_raw(), None).await;
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return Err(e);
            }
            trunc_off
        } else {
            scan_off
        };

        let last_lsn = expected_lsn.saturating_sub(1).max(snap_lsn);
        if last_lsn == snap_lsn && valid_bytes == 0 && snap_lsn > 0 {
            prev_csum = snap_chain_csum;
        }

        Ok(Self {
            cluster_id,
            node_id,
            shard_id,
            dir,
            wal_file,
            next_offset: valid_bytes,
            last_lsn,
            current_term: highest_term.max(1),
            prev_checksum: prev_csum,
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
    ) -> Result<Self, Errno> {
        let hash_seed = splitmix64(cluster_id ^ (u64::from(node_id) << 16) ^ u64::from(shard_id));
        let Ok(state) = KvStateMachine::new_in(arena, max_keys, max_keys.max(16), hash_seed) else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(Errno::ENOMEM);
        };
        let Ok(prepared_ring) = arena.alloc_with(PREPARED_RING_CAP, |_| None) else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(Errno::ENOMEM);
        };
        let Some(mut buf) = pool.acquire_one() else {
            let _ = ctx.close_raw(dir.into_raw(), None).await;
            return Err(Errno::ENOMEM);
        };
        let mut ckpt_name_buf = [0u8; 32];
        let ckpt_name = format_shard_filename("ckpt", shard_id, "dat", &mut ckpt_name_buf);
        let (_, b1) = ctx.unlink_at(&dir, ckpt_name, 0, buf, deadline).await;
        buf = b1;

        let mut wal_name_buf = [0u8; 32];
        let wal_name = format_shard_filename("wal", shard_id, "log", &mut wal_name_buf);
        let rw_trunc = OpenHow::new(
            OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC,
            FileMode::PRIVATE_FILE,
            ResolveFlags::BENEATH,
        )
        .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));
        let (w_open, b2) = ctx
            .open_file_at(&dir, wal_name, rw_trunc, None, buf, deadline)
            .await;
        drop(b2);
        let wal_file = match w_open {
            Ok(f) => f,
            Err(e) => {
                let _ = ctx.close_raw(dir.into_raw(), None).await;
                return Err(e);
            }
        };
        let _ = ctx.fsync(&wal_file, false, deadline).await;
        let _ = ctx.fsync_dir(&dir, deadline).await;
        Ok(Self {
            cluster_id,
            node_id,
            shard_id,
            dir,
            wal_file,
            next_offset: 0,
            last_lsn: 0,
            current_term: 0,
            prev_checksum: GENESIS_CHAIN_SEED,
            prepared_ring,
            state,
            stats: WalStats::default(),
        })
    }

    #[must_use]
    #[inline]
    pub const fn prev_checksum(&self) -> u64 {
        self.prev_checksum
    }

    #[must_use]
    #[inline]
    pub const fn last_lsn(&self) -> u64 {
        self.last_lsn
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
        if self.last_lsn == 0 {
            return 0;
        }
        if self.last_lsn > self.state.applied_lsn() {
            #[allow(clippy::cast_possible_truncation)]
            let slot_idx = (self.last_lsn as usize) % PREPARED_RING_CAP;
            if let Some(rec) = self.prepared_ring.get(slot_idx).copied().flatten()
                && rec.lsn == self.last_lsn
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

    /// Appends a single `512 B` sector-aligned `WalRecord`, flushes via `fdatasync`, and applies
    /// to `self.state` (`apply_immediately == true` for single-node/leader-commit, or `false` when
    /// waiting for quorum commit).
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
    ) -> (Result<(WalRecord, u64), Errno>, IoBuf<'b>) {
        if term < self.current_term {
            return (Err(ERRNO_ESTALE), buf);
        }
        if !apply_immediately
            && self.last_lsn.saturating_sub(self.state.applied_lsn()) >= PREPARED_RING_CAP as u64
        {
            return (Err(Errno::EBUSY), buf);
        }
        self.current_term = term;
        let next_lsn = self.last_lsn + 1;
        let Some(rec) = WalRecord::new(
            self.cluster_id,
            self.node_id,
            self.shard_id,
            self.next_offset,
            term,
            next_lsn,
            op_kind,
            client_id,
            client_seq,
            self.prev_checksum,
            key,
            value,
        ) else {
            return (Err(Errno::EINVAL), buf);
        };

        buf.clear();
        if buf.resize_zeroed(WAL_SECTOR_BYTES).is_err() {
            return (Err(Errno::ENOMEM), buf);
        }
        let mut sec = [0u8; WAL_SECTOR_BYTES];
        let csum = rec.encode_into_sector(&mut sec);
        if let Some(dst) = buf.as_mut_slice().get_mut(..WAL_SECTOR_BYTES) {
            dst.copy_from_slice(&sec);
        }

        let (w_res, b2) = ctx
            .write_all_at(&self.wal_file, self.next_offset, buf, deadline)
            .await;
        buf = b2;
        if let Err(err) = w_res {
            return (Err(err.errno), buf);
        }
        if let Err(err) = ctx.fsync(&self.wal_file, true, deadline).await {
            return (Err(err), buf);
        }

        self.next_offset += WAL_SECTOR_BYTES as u64;
        self.last_lsn = next_lsn;
        self.prev_checksum = csum;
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
        (Ok((rec, csum)), buf)
    }

    /// Replicates a leader-prepared `WalRecord` at its exact `lsn` and `byte_offset` on a follower,
    /// enforcing monotonic `term` fencing (`M6`) and hash-chain continuity.
    pub async fn append_replica_record<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        mut rec: WalRecord,
        apply_immediately: bool,
        deadline: Option<Deadline>,
    ) -> (Result<u64, Errno>, IoBuf<'b>) {
        if rec.term < self.current_term {
            return (Err(ERRNO_ESTALE), buf);
        }
        self.current_term = rec.term;
        if rec.lsn <= self.state.applied_lsn() {
            return (Ok(self.last_lsn), buf);
        }
        if rec.lsn <= self.last_lsn {
            #[allow(clippy::cast_possible_truncation)]
            let slot_idx = (rec.lsn as usize) % PREPARED_RING_CAP;
            let existing_opt = self.prepared_ring.get(slot_idx).copied().flatten();
            let Some(existing) = existing_opt.filter(|e| e.lsn == rec.lsn) else {
                return (Err(Errno::EIO), buf);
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
                return (Ok(self.last_lsn), buf);
            }

            // Conflicting uncommitted suffix from an older term: truncate back to `rec.lsn - 1`
            // and overwrite cleanly.
            let trunc_offset = existing.byte_offset;
            let trunc_prev_csum = existing.prev_checksum;
            if let Err(e) = ctx.ftruncate(&self.wal_file, trunc_offset, deadline).await {
                return (Err(e), buf);
            }
            if let Err(e) = ctx.fsync(&self.wal_file, true, deadline).await {
                return (Err(e), buf);
            }
            let mut purge = rec.lsn;
            while purge <= self.last_lsn {
                #[allow(clippy::cast_possible_truncation)]
                if let Some(s) = self
                    .prepared_ring
                    .get_mut((purge as usize) % PREPARED_RING_CAP)
                {
                    *s = None;
                }
                purge += 1;
            }
            self.next_offset = trunc_offset;
            self.last_lsn = rec.lsn - 1;
            self.prev_checksum = trunc_prev_csum;
        }
        if rec.lsn != self.last_lsn + 1 {
            return (Err(Errno::EAGAIN), buf);
        }
        if !apply_immediately
            && self.last_lsn.saturating_sub(self.state.applied_lsn()) >= PREPARED_RING_CAP as u64
        {
            return (Err(Errno::EBUSY), buf);
        }

        rec.node_id = self.node_id;
        rec.shard_id = self.shard_id;
        rec.file_tag = WAL_FILE_TAG_BASE | u32::from(self.shard_id);
        rec.byte_offset = self.next_offset;
        rec.prev_checksum = self.prev_checksum;

        buf.clear();
        if buf.resize_zeroed(WAL_SECTOR_BYTES).is_err() {
            return (Err(Errno::ENOMEM), buf);
        }
        let mut sec = [0u8; WAL_SECTOR_BYTES];
        let csum = rec.encode_into_sector(&mut sec);
        if let Some(dst) = buf.as_mut_slice().get_mut(..WAL_SECTOR_BYTES) {
            dst.copy_from_slice(&sec);
        }

        let (w_res, b2) = ctx
            .write_all_at(&self.wal_file, self.next_offset, buf, deadline)
            .await;
        buf = b2;
        if let Err(e) = w_res {
            return (Err(e.errno), buf);
        }
        if let Err(e) = ctx.fsync(&self.wal_file, true, deadline).await {
            return (Err(e), buf);
        }

        self.next_offset += WAL_SECTOR_BYTES as u64;
        self.last_lsn = rec.lsn;
        self.prev_checksum = csum;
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
    pub fn commit_up_to(&mut self, term: u64, commit_lsn: u64) -> Result<u64, Errno> {
        if term < self.current_term {
            return Err(ERRNO_ESTALE);
        }
        self.advance_term(term);
        let target = commit_lsn.min(self.last_lsn);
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
        while lsn <= self.last_lsn {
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
        snap_chain_csum: u64,
    ) {
        self.state.index.clear();
        for sl in self.state.slots.iter_mut() {
            *sl = KvSlot::EMPTY;
        }
        self.state.live_count = 0;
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
        for d in self.state.dedup.iter_mut() {
            *d = DedupSlot {
                client_id: 0,
                client_seq: 0,
                applied_lsn: 0,
            };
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
        self.last_lsn = src_state.applied_lsn;
        self.current_term = new_term;
        self.prev_checksum = if src_state.applied_lsn == 0 {
            GENESIS_CHAIN_SEED
        } else {
            snap_chain_csum
        };
    }

    /// Atomically persists an authoritative quorum snapshot on disk BEFORE truncating the local
    /// WAL or mutating in-memory state (`F1`/`F3` crash-safe order).
    pub async fn install_snapshot_durable<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        src_state: &KvStateMachine<'_>,
        new_term: u64,
        snap_chain_csum: u64,
        deadline: Option<Deadline>,
    ) -> (Result<(), Errno>, IoBuf<'b>) {
        if src_state.applied_lsn() > 0 {
            let (ck_res, b1) = write_checkpoint_atomic_for(
                src_state,
                ctx,
                &self.dir,
                buf,
                self.cluster_id,
                self.node_id,
                self.shard_id,
                new_term,
                snap_chain_csum,
                deadline,
            )
            .await;
            buf = b1;
            if let Err(e) = ck_res {
                return (Err(e), buf);
            }
            self.stats.checkpoints_written += 1;
        }
        if let Err(e) = ctx.ftruncate(&self.wal_file, 0, deadline).await {
            return (Err(e), buf);
        }
        if let Err(e) = ctx.fsync(&self.wal_file, false, deadline).await {
            return (Err(e), buf);
        }
        if src_state.applied_lsn() == 0 {
            let mut ckpt_name_buf = [0u8; 32];
            let ckpt_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut ckpt_name_buf);
            let (_, b2) = ctx.unlink_at(&self.dir, ckpt_name, 0, buf, deadline).await;
            buf = b2;
            let _ = ctx.fsync_dir(&self.dir, deadline).await;
        }
        self.copy_state_from(src_state, new_term, snap_chain_csum);
        self.next_offset = 0;
        (Ok(()), buf)
    }

    /// Persists a pre-encoded checkpoint buffer (`ckpt_<shard>.tmp` -> `fsync` -> `rename_at2` ->
    /// `fsync_dir`) before truncating `wal_<shard>.log` to `0`.
    pub async fn persist_preencoded_snapshot<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        has_ckpt: bool,
        deadline: Option<Deadline>,
    ) -> (Result<(), Errno>, IoBuf<'b>) {
        if has_ckpt {
            let mut tmp_name_buf = [0u8; 32];
            let tmp_name = format_shard_filename("ckpt", self.shard_id, "tmp", &mut tmp_name_buf);
            let mut dst_name_buf = [0u8; 32];
            let dst_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut dst_name_buf);
            let how = OpenHow::new(
                OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC,
                FileMode::PRIVATE_FILE,
                ResolveFlags::BENEATH,
            )
            .unwrap_or_else(|_| OpenHow::create_read_write(FileMode::PRIVATE_FILE));

            let (open_res, b1) = ctx
                .open_file_at(&self.dir, tmp_name, how, None, buf, deadline)
                .await;
            buf = b1;
            let tmp_file = match open_res {
                Ok(f) => f,
                Err(e) => return (Err(e), buf),
            };
            let (w_res, b2) = ctx.write_all_at(&tmp_file, 0, buf, deadline).await;
            buf = b2;
            if let Err(e) = w_res {
                let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                return (Err(e.errno), buf);
            }
            if let Err(e) = ctx.fsync(&tmp_file, false, deadline).await {
                let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
                return (Err(e), buf);
            }
            let _ = ctx.close_raw(tmp_file.into_raw(), None).await;
            let (ren_res, b3) = ctx
                .rename_at2(&self.dir, tmp_name, &self.dir, dst_name, 0, buf, deadline)
                .await;
            buf = b3;
            if let Err(e) = ren_res {
                return (Err(e), buf);
            }
            if let Err(e) = ctx.fsync_dir(&self.dir, deadline).await {
                return (Err(e), buf);
            }
            self.stats.checkpoints_written += 1;
        }
        if let Err(e) = ctx.ftruncate(&self.wal_file, 0, deadline).await {
            return (Err(e), buf);
        }
        if let Err(e) = ctx.fsync(&self.wal_file, false, deadline).await {
            return (Err(e), buf);
        }
        if !has_ckpt {
            let mut ckpt_name_buf = [0u8; 32];
            let ckpt_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut ckpt_name_buf);
            let (_, b4) = ctx.unlink_at(&self.dir, ckpt_name, 0, buf, deadline).await;
            buf = b4;
            let _ = ctx.fsync_dir(&self.dir, deadline).await;
        }
        self.next_offset = 0;
        (Ok(()), buf)
    }

    /// Durably writes `ckpt_<shard>.dat` first and only then truncates `wal_<shard>.log` to `0`.
    pub async fn persist_installed_snapshot<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        mut buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> (Result<(), Errno>, IoBuf<'b>) {
        if self.state.applied_lsn > 0 {
            let (ck_res, b1) = self.write_checkpoint_atomic(ctx, buf, deadline).await;
            buf = b1;
            if let Err(e) = ck_res {
                return (Err(e), buf);
            }
        }
        if let Err(e) = ctx.ftruncate(&self.wal_file, 0, deadline).await {
            return (Err(e), buf);
        }
        if let Err(e) = ctx.fsync(&self.wal_file, false, deadline).await {
            return (Err(e), buf);
        }
        self.next_offset = 0;
        if self.state.applied_lsn == 0 {
            let mut ckpt_name_buf = [0u8; 32];
            let ckpt_name = format_shard_filename("ckpt", self.shard_id, "dat", &mut ckpt_name_buf);
            let (_, b2) = ctx.unlink_at(&self.dir, ckpt_name, 0, buf, deadline).await;
            let _ = ctx.fsync_dir(&self.dir, deadline).await;
            return (Ok(()), b2);
        }
        (Ok(()), buf)
    }

    /// Writes an atomic full-state checkpoint (`ckpt_<shard>.tmp` -> `fsync` -> `rename_at2` ->
    /// `fsync_dir`), suitable for running in a low-share `BackgroundCompaction` `SchedGroup`.
    pub async fn write_checkpoint_atomic<'b>(
        &mut self,
        ctx: ShardCtx<'b>,
        buf: IoBuf<'b>,
        deadline: Option<Deadline>,
    ) -> (Result<(), Errno>, IoBuf<'b>) {
        if self.state.applied_lsn() != self.last_lsn {
            return (Ok(()), buf);
        }
        let (res, out_buf) = write_checkpoint_atomic_for(
            &self.state,
            ctx,
            &self.dir,
            buf,
            self.cluster_id,
            self.node_id,
            self.shard_id,
            self.current_term,
            self.prev_checksum,
            deadline,
        )
        .await;
        if res.is_ok() {
            self.stats.checkpoints_written += 1;
        }
        (res, out_buf)
    }

    /// Gracefully closes both `wal_file` and `dir` on the completion ring.
    pub async fn close(self, ctx: ShardCtx<'_>) {
        let _ = ctx.close_raw(self.wal_file.into_raw(), None).await;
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

    /// Encodes a standard HTTP/1.1 response into `dst`.
    pub fn encode_http_response(
        &self,
        served_shard: u16,
        dst: &mut IoBuf<'_>,
    ) -> Result<usize, CapError> {
        let (code, reason) = match self.status {
            RpcStatus::Ok => (200u16, "OK"),
            RpcStatus::Created => (201u16, "Created"),
            RpcStatus::NotFound => (404u16, "Not Found"),
            RpcStatus::Overloaded | RpcStatus::StaleTerm => (503u16, "Service Unavailable"),
            RpcStatus::BadRequest => (400u16, "Bad Request"),
            RpcStatus::InternalError => (500u16, "Internal Server Error"),
        };
        let body = self.value_bytes();
        let conn_hdr = if self.keep_alive {
            "keep-alive"
        } else {
            "close"
        };
        let mut hdr_mem = [core::mem::MaybeUninit::uninit(); 256];
        let mut hdr = ByteBuf::from_uninit_slice(&mut hdr_mem);
        let _ = write!(
            hdr,
            "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\nX-RCore-Shard: {served_shard}\r\nX-RCore-Req-Id: {}\r\nX-RCore-Lsn: {}\r\n\r\n",
            body.len(),
            self.req_id,
            self.lsn,
        );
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

    // HTTP/1.1 request parser (`GET /healthz`, `GET /kv/<key>`, `PUT /kv/<key>`, `DELETE /kv/<key>`):
    let Some(hdr_end) = find_crlf_crlf(buf) else {
        if buf.len() >= 512 {
            return DecodePoll::ProtocolError;
        }
        return DecodePoll::NeedMoreBytes;
    };
    let hdr_bytes = buf.get(..hdr_end).unwrap_or(&[]);
    let Some(line_end) = find_crlf(hdr_bytes) else {
        return DecodePoll::ProtocolError;
    };
    let req_line = hdr_bytes.get(..line_end).unwrap_or(&[]);
    let mut parts = req_line.split(|&b| b == b' ');
    let Some(method) = parts.next() else {
        return DecodePoll::ProtocolError;
    };
    let Some(target) = parts.next() else {
        return DecodePoll::ProtocolError;
    };
    let Some(version) = parts.next() else {
        return DecodePoll::ProtocolError;
    };
    if parts.next().is_some() || (version != b"HTTP/1.1" && version != b"HTTP/1.0") {
        return DecodePoll::ProtocolError;
    }

    let mut content_len = 0usize;
    let mut seen_content_len = false;
    let mut keep_alive = version == b"HTTP/1.1";
    let mut req_id = 0u64;
    let mut client_id = 0u32;
    let mut http_term = 0u64;

    let mut scan = line_end + 2;
    while scan < hdr_bytes.len() {
        let rest = hdr_bytes.get(scan..).unwrap_or(&[]);
        let rel_end = find_crlf(rest).unwrap_or(rest.len());
        let line = rest.get(..rel_end).unwrap_or(&[]);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return DecodePoll::ProtocolError;
        };
        let name = line.get(..colon).unwrap_or(&[]);
        let raw_val = trim_ascii_ws(line.get(colon + 1..).unwrap_or(&[]));
        if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            return DecodePoll::ProtocolError;
        } else if name.eq_ignore_ascii_case(b"Content-Length") {
            if seen_content_len {
                return DecodePoll::ProtocolError;
            }
            let Some(cl) = parse_strict_decimal_u64(raw_val).and_then(|v| usize::try_from(v).ok())
            else {
                return DecodePoll::ProtocolError;
            };
            if cl > MAX_VAL_LEN {
                return DecodePoll::ProtocolError;
            }
            seen_content_len = true;
            content_len = cl;
        } else if name.eq_ignore_ascii_case(b"Connection") {
            if raw_val.eq_ignore_ascii_case(b"close") {
                keep_alive = false;
            } else if raw_val.eq_ignore_ascii_case(b"keep-alive") {
                keep_alive = true;
            }
        } else if name.eq_ignore_ascii_case(b"X-Client-Id") {
            let Some(cid) = parse_strict_decimal_u64(raw_val).and_then(|v| u32::try_from(v).ok())
            else {
                return DecodePoll::ProtocolError;
            };
            client_id = cid;
        } else if name.eq_ignore_ascii_case(b"X-Request-Id") {
            let Some(rid) = parse_strict_decimal_u64(raw_val) else {
                return DecodePoll::ProtocolError;
            };
            req_id = rid;
        } else if name.eq_ignore_ascii_case(b"X-Term") {
            let Some(t) = parse_strict_decimal_u64(raw_val) else {
                return DecodePoll::ProtocolError;
            };
            http_term = t;
        }
        scan += rel_end + 2;
    }

    let body_start = hdr_end + 4;
    let total = body_start + content_len;
    if buf.len() < total {
        return DecodePoll::NeedMoreBytes;
    }

    let (op, key) = if method == b"GET" && target == b"/healthz" {
        (RpcOp::Health, KvKey::EMPTY)
    } else if let Some(raw_k) = target.strip_prefix(b"/kv/") {
        let Some(k) = KvKey::from_slice(raw_k) else {
            return DecodePoll::ProtocolError;
        };
        let m_op = if method == b"GET" {
            RpcOp::Get
        } else if method == b"PUT" {
            RpcOp::Put
        } else if method == b"DELETE" {
            RpcOp::Delete
        } else {
            return DecodePoll::ProtocolError;
        };
        (m_op, k)
    } else {
        return DecodePoll::ProtocolError;
    };

    let mut val = [0u8; MAX_VAL_LEN];
    if content_len > 0
        && let Some(bs) = buf.get(body_start..total)
        && let Some(vd) = val.get_mut(..content_len)
    {
        vd.copy_from_slice(bs);
    }

    #[allow(clippy::cast_possible_truncation)]
    DecodePoll::Frame {
        frame: RpcFrame {
            is_http: true,
            keep_alive,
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

/// Decodes an HTTP/1.1 client response (`HTTP/1.1 <status> ...\r\nContent-Length: <N>\r\n\r\n<body>`).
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
    let hdr_end = find_crlf_crlf(buf)?;
    let hdr_bytes = buf.get(..hdr_end)?;
    let line_end = find_crlf(hdr_bytes)?;
    let status_line = hdr_bytes.get(..line_end)?;
    let mut parts = status_line.split(|&b| b == b' ');
    let ver = parts.next()?;
    if ver != b"HTTP/1.1" && ver != b"HTTP/1.0" {
        return None;
    }
    let status_code =
        parse_strict_decimal_u64(parts.next()?).and_then(|v| u16::try_from(v).ok())?;

    let mut content_len = 0usize;
    let mut seen_content_len = false;
    let mut served_shard = 0u16;
    let mut has_req_id = false;
    let mut req_id = 0u64;
    let mut lsn = 0u64;
    let mut scan = line_end + 2;
    while scan < hdr_bytes.len() {
        let rest = hdr_bytes.get(scan..)?;
        let rel_end = find_crlf(rest).unwrap_or(rest.len());
        let line = rest.get(..rel_end)?;
        let colon = line.iter().position(|&b| b == b':')?;
        let name = line.get(..colon)?;
        let val = trim_ascii_ws(line.get(colon + 1..)?);
        if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            return None;
        } else if name.eq_ignore_ascii_case(b"Content-Length") {
            if seen_content_len {
                return None;
            }
            content_len = parse_strict_decimal_u64(val).and_then(|v| usize::try_from(v).ok())?;
            seen_content_len = true;
        } else if name.eq_ignore_ascii_case(b"X-RCore-Shard") {
            served_shard = parse_strict_decimal_u64(val).and_then(|v| u16::try_from(v).ok())?;
        } else if name.eq_ignore_ascii_case(b"X-RCore-Req-Id") {
            req_id = parse_strict_decimal_u64(val)?;
            has_req_id = true;
        } else if name.eq_ignore_ascii_case(b"X-RCore-Lsn") {
            lsn = parse_strict_decimal_u64(val)?;
        }
        scan += rel_end + 2;
    }
    if content_len > MAX_VAL_LEN {
        return None;
    }
    let body_start = hdr_end + 4;
    let total = body_start + content_len;
    if buf.len() < total {
        return None;
    }
    let mut body = [0u8; MAX_VAL_LEN];
    if content_len > 0 {
        body.get_mut(..content_len)?
            .copy_from_slice(buf.get(body_start..total)?);
    }
    #[allow(clippy::cast_possible_truncation)]
    Some(DecodedHttpResponse {
        status_code,
        served_shard,
        has_req_id,
        req_id,
        lsn,
        body_len: content_len as u16,
        body,
        consumed: total,
    })
}

fn parse_strict_decimal_u64(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in raw {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

fn find_crlf(b: &[u8]) -> Option<usize> {
    b.windows(2).position(|w| w == b"\r\n")
}

fn find_crlf_crlf(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

const fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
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
    ) -> (Result<RpcFrame, Errno>, IoBuf<'a>) {
        if self.poisoned {
            return (Err(Errno::EPIPE), buf);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let Some(mut req) = RpcFrame::new_wire_req(op, self.client_id, seq, key, value) else {
            return (Err(Errno::EINVAL), buf);
        };
        req.term = term;
        req.lsn = lsn;
        if req.encode_wire(&mut buf).is_err() {
            return (Err(Errno::ENOMEM), buf);
        }
        let (s_res, b1) = ctx.send_all(&self.conn, buf, deadline).await;
        buf = b1;
        if let Err(e) = s_res {
            self.poisoned = true;
            return (Err(e.errno), buf);
        }

        loop {
            match try_decode_request_stream(self.accum.as_bytes()) {
                DecodePoll::Frame { frame, consumed } => {
                    self.accum.consume(consumed);
                    if frame.req_id != seq {
                        self.poisoned = true;
                        return (Err(Errno::EPROTO), buf);
                    }
                    return (Ok(frame), buf);
                }
                DecodePoll::ProtocolError => {
                    self.poisoned = true;
                    return (Err(Errno::EPROTO), buf);
                }
                DecodePoll::NeedMoreBytes => {}
            }
            buf.clear();
            let (r_res, b2) = ctx.recv_some(&self.conn, buf, deadline).await;
            buf = b2;
            match r_res {
                Ok(0) => {
                    self.poisoned = true;
                    return (Err(Errno::ECONNRESET), buf);
                }
                Ok(n) => {
                    let chunk = buf.as_slice().get(..n).unwrap_or(&[]);
                    if self.accum.push(chunk).is_err() {
                        self.poisoned = true;
                        return (Err(Errno::EMSGSIZE), buf);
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
    ) -> (Result<RpcFrame, Errno>, IoBuf<'a>) {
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
    ) -> (Result<DecodedHttpResponse, Errno>, IoBuf<'a>) {
        if self.poisoned {
            return (Err(Errno::EPIPE), buf);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        buf.clear();
        {
            let mut hdr_mem = [core::mem::MaybeUninit::uninit(); 256];
            let mut hdr = ByteBuf::from_uninit_slice(&mut hdr_mem);
            let _ = write!(
                hdr,
                "{method} {path} HTTP/1.1\r\nHost: rcore\r\nConnection: keep-alive\r\nX-Client-Id: {}\r\nX-Request-Id: {seq}\r\nX-Term: {term}\r\nContent-Length: {}\r\n\r\n",
                self.client_id,
                body.len(),
            );
            if buf.put_slice(hdr.as_bytes()).is_err() || buf.put_slice(body).is_err() {
                return (Err(Errno::ENOMEM), buf);
            }
        }
        let (s_res, b1) = ctx.send_all(&self.conn, buf, deadline).await;
        buf = b1;
        if let Err(e) = s_res {
            self.poisoned = true;
            return (Err(e.errno), buf);
        }

        loop {
            if let Some(resp) = try_decode_http_response(self.accum.as_bytes()) {
                self.accum.consume(resp.consumed);
                if !resp.has_req_id || resp.req_id != seq {
                    self.poisoned = true;
                    return (Err(Errno::EPROTO), buf);
                }
                return (Ok(resp), buf);
            }
            buf.clear();
            let (r_res, b2) = ctx.recv_some(&self.conn, buf, deadline).await;
            buf = b2;
            match r_res {
                Ok(0) => {
                    self.poisoned = true;
                    return (Err(Errno::ECONNRESET), buf);
                }
                Ok(n) => {
                    let chunk = buf.as_slice().get(..n).unwrap_or(&[]);
                    if self.accum.push(chunk).is_err() {
                        self.poisoned = true;
                        return (Err(Errno::EMSGSIZE), buf);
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
    ) -> (Result<DecodedHttpResponse, Errno>, IoBuf<'a>) {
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

    let smp_val = SimSmp::<FlagshipSmpMsg<'_>>::new_in(arena, nodes, shards, 16)
        .map_err(SwarmFailure::Alloc)?;
    let smp: &_ = arena.alloc_val(smp_val).map_err(SwarmFailure::Alloc)?;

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

    boot_online_node_services(&mut sim, arena, shard_states, smp, nodes, shards, 1)?;
    let boot_out = sim.run_with_smp_until(smp, 20_000_000, 50_000);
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
        let reb_out = sim.run_with_smp_until(smp, sim.now_ns() + 60_000_000, 60_000);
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
    let drain_out = sim.run_with_smp_until(smp, sim.now_ns().saturating_add(200_000_000), 100_000);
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
            .map_err(SwarmFailure::Alloc)?;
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
            Err(Errno::EBADF | Errno::EINVAL) => break,
            Err(Errno::ETIMEDOUT | Errno::ECANCELED) => {}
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

#[allow(clippy::too_many_lines)]
async fn handle_sim_ingress_conn<'a>(
    ctx: ShardCtx<'a>,
    pool: &'a IoPool<'a>,
    raw_conn: rcore_io::RawIoHandle,
    slot_cell: &'a RefCell<Option<SimShardSlot<'a>>>,
    smp: &'a SimSmp<'a, FlagshipSmpMsg<'a>>,
    shards: u16,
    _gate_guard: rcore_runtime::sync::GateGuard<'a>,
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
            let (resp_status, served_shard, lsn, val_slice_opt) =
                dispatch_sim_request(ctx, pool, slot_cell, smp, shards, &frame, buf).await;
            let Some(val_slice_buf) = val_slice_opt else {
                let _ = ctx.close_raw(conn.into_raw(), None).await;
                return;
            };
            buf = val_slice_buf;

            let mut resp = frame;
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

            let enc_ok = if frame.is_http {
                resp.encode_http_response(served_shard, &mut buf).is_ok()
            } else {
                resp.encode_wire(&mut buf).is_ok()
            };
            if !enc_ok {
                let _ = ctx.close_raw(conn.into_raw(), None).await;
                return;
            }
            let send_dl = Deadline::after(ctx.now(), Duration::from_millis_saturating(60));
            let (s_res, b_after) = ctx.send_all(&conn, buf, send_dl).await;
            buf = b_after;
            if s_res.is_err() || !frame.keep_alive {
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

    if let Err(rcore_collections::FullError(unmoved)) = smp.send(ctx, owner, msg).await {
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
                    Err(e) if e == ERRNO_ESTALE => (RpcStatus::StaleTerm, served, 0, b2),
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
                    Err(e) if e == ERRNO_ESTALE => (RpcStatus::StaleTerm, served, 0, b2),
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
                        Err(e) if e == ERRNO_ESTALE => (RpcStatus::StaleTerm, served, 0, b2),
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
                Err(e) if e == ERRNO_ESTALE => (RpcStatus::StaleTerm, served, 0, b2),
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
                Err(e) if e == ERRNO_ESTALE => (RpcStatus::StaleTerm, served, 0, b2),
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
                safety_err.set(80_000 + u32::from(ce.as_raw()));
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
            Err(Errno::EINVAL)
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
        let out = sim.run_with_smp_until(smp, step_ns, 25_000);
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
        let out = sim.run_with_smp_until(smp, end_ns, 50_000);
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
                                        buf.clear();
                                        buf.resize_zeroed(need).ok()?;
                                        let slice = buf.as_mut_slice();
                                        src_wal
                                            .state
                                            .stream_checkpoint_sectors(
                                                CLUSTER_ID,
                                                n_u16,
                                                s_id.as_u16(),
                                                new_term,
                                                best_chain_csum,
                                                |sec_i, sec_b| {
                                                    let off = sec_i * WAL_SECTOR_BYTES;
                                                    slice
                                                        .get_mut(off..off + WAL_SECTOR_BYTES)
                                                        .map_or(Err(Errno::ENOMEM), |dst| {
                                                            dst.copy_from_slice(sec_b);
                                                            Ok(())
                                                        })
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
                                    dst_wal.next_offset = 0;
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
        let snap_out =
            sim.run_with_smp_until(smp, sim.now_ns().saturating_add(100_000_000), 80_000);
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
    let _ = sim.run_with_smp_until(smp, sim.now_ns().saturating_add(50_000_000), 20_000);
}
