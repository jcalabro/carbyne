//! Hybrid CPU / L3-CCX / NUMA hardware topology discovery, `sched_setaffinity(2)` pinning,
//! capacity-weighted partition ring (`shard_for_hash`), and `SO_ATTACH_REUSEPORT_CBPF` steering.

use core::fmt;

#[cfg(not(miri))]
use super::arch;
use crate::io::ShardId;
use crate::{Errno, Fd};

/// Maximum OS CPU IDs tracked in a [`CpuSet`] (`1024` bits = `128` bytes, matching `CPU_SETSIZE`).
pub const MAX_CPUS: usize = 1024;

/// Maximum shards supported in a single process `SmpMesh` (`64`, matching 64-bit sender masks).
pub const MAX_SHARDS: usize = 64;

/// Number of virtual partition slots in [`TopologyMap`]'s `O(1)` lookup ring.
pub const HASH_RING_SLOTS: usize = 1024;

const CPUSET_WORDS: usize = MAX_CPUS / 64;

/// 1024-bit Linux `cpu_set_t` bitmask (`128` bytes, 8-byte aligned).
#[repr(C, align(8))]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CpuSet {
    words: [u64; CPUSET_WORDS],
}

const _: () = {
    assert!(size_of::<CpuSet>() == 128);
    assert!(align_of::<CpuSet>() == 8);
};

impl Default for CpuSet {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for CpuSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CpuSet")
            .field("count", &self.count())
            .field("first", &self.first())
            .finish()
    }
}

impl CpuSet {
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            words: [0u64; CPUSET_WORDS],
        }
    }

    /// Creates a `CpuSet` containing solely `cpu_id` (if `< 1024`).
    #[must_use]
    #[inline]
    pub fn single(cpu_id: u16) -> Option<Self> {
        if (cpu_id as usize) >= MAX_CPUS {
            return None;
        }
        let mut set = Self::empty();
        let _ = set.insert(cpu_id);
        Some(set)
    }

    #[inline]
    pub fn insert(&mut self, cpu_id: u16) -> bool {
        let idx = cpu_id as usize;
        let Some(slot) = self.words.get_mut(idx >> 6) else {
            return false;
        };
        let bit = 1u64 << (idx & 63);
        let was_unset = (*slot & bit) == 0;
        *slot |= bit;
        was_unset
    }

    #[inline]
    pub fn remove(&mut self, cpu_id: u16) {
        let idx = cpu_id as usize;
        if let Some(slot) = self.words.get_mut(idx >> 6) {
            *slot &= !(1u64 << (idx & 63));
        }
    }

    #[must_use]
    #[inline]
    pub fn contains(&self, cpu_id: u16) -> bool {
        let idx = cpu_id as usize;
        let Some(&word) = self.words.get(idx >> 6) else {
            return false;
        };
        (word & (1u64 << (idx & 63))) != 0
    }

    #[must_use]
    pub const fn count(&self) -> u32 {
        let mut total = 0u32;
        let mut rem: &[u64] = &self.words;
        while let Some((&w, tail)) = rem.split_first() {
            total += w.count_ones();
            rem = tail;
        }
        total
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count() == 0
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn first(&self) -> Option<u16> {
        let mut rem: &[u64] = &self.words;
        let mut i = 0usize;
        while let Some((&w, tail)) = rem.split_first() {
            if w != 0 {
                return Some(((i << 6) as u16) | (w.trailing_zeros() as u16));
            }
            i += 1;
            rem = tail;
        }
        None
    }

    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        let mut out = Self::empty();
        for (dst, (&a, &b)) in out
            .words
            .iter_mut()
            .zip(self.words.iter().zip(other.words.iter()))
        {
            *dst = a & b;
        }
        out
    }

    #[must_use]
    #[inline]
    pub const fn iter(&self) -> CpuSetIter {
        CpuSetIter {
            words: self.words,
            word_idx: 0,
        }
    }
}

impl IntoIterator for &CpuSet {
    type Item = u16;
    type IntoIter = CpuSetIter;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator over set CPU IDs in ascending order.
pub struct CpuSetIter {
    words: [u64; CPUSET_WORDS],
    word_idx: usize,
}

impl fmt::Debug for CpuSetIter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CpuSetIter")
            .field("word_idx", &self.word_idx)
            .finish_non_exhaustive()
    }
}

impl Iterator for CpuSetIter {
    type Item = u16;

    #[allow(clippy::cast_possible_truncation)]
    fn next(&mut self) -> Option<Self::Item> {
        while self.word_idx < CPUSET_WORDS {
            let w = self.words.get(self.word_idx).copied().unwrap_or(0);
            if w != 0 {
                let tz = w.trailing_zeros() as u16;
                if let Some(slot) = self.words.get_mut(self.word_idx) {
                    *slot = w & (w - 1);
                }
                return Some(((self.word_idx << 6) as u16) | tz);
            }
            self.word_idx += 1;
        }
        None
    }
}

/// Queries the calling thread's allowed [`CpuSet`] via `sched_getaffinity(0, ...)`.
#[allow(unsafe_code)]
pub fn get_thread_affinity() -> Result<CpuSet, Errno> {
    #[cfg(not(miri))]
    {
        let mut set = CpuSet::empty();
        // SAFETY: `set` is a writable 128-byte, 8-byte aligned `cpu_set_t` buffer.
        let ret = unsafe {
            arch::syscall_sched_getaffinity(0, size_of::<CpuSet>(), (&raw mut set).cast::<u8>())
        };
        match super::decode(ret) {
            Ok(_) => Ok(set),
            Err(Errno::EINVAL) => {
                // Kernels built with `CONFIG_NR_CPUS > 1024` (e.g. 8192-CPU enterprise kernels)
                // require `cpusetsize >= nr_cpu_ids / 8`; retry with a 1024-byte (`8192`-CPU) buffer.
                #[repr(C, align(8))]
                struct WideCpuSet([u64; 128]);
                let mut wide = WideCpuSet([0u64; 128]);
                // SAFETY: `wide` is a writable 1024-byte, 8-byte aligned buffer on stack.
                let wide_ret = unsafe {
                    arch::syscall_sched_getaffinity(
                        0,
                        size_of::<WideCpuSet>(),
                        (&raw mut wide).cast::<u8>(),
                    )
                };
                let _ = super::decode(wide_ret)?;
                set.words.copy_from_slice(&wide.0[..CPUSET_WORDS]);
                Ok(set)
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(miri)]
    {
        let mut set = CpuSet::empty();
        for c in 0..4u16 {
            let _ = set.insert(c);
        }
        Ok(set)
    }
}

/// Pins the calling thread strictly to the CPUs in `mask` via `sched_setaffinity(0, ...)`.
#[allow(unsafe_code)]
pub fn set_thread_affinity(mask: &CpuSet) -> Result<(), Errno> {
    if mask.is_empty() {
        return Err(Errno::EINVAL);
    }

    #[cfg(not(miri))]
    {
        // SAFETY: `mask` is a readable 128-byte, 8-byte aligned `cpu_set_t` buffer.
        let ret = unsafe {
            arch::syscall_sched_setaffinity(0, size_of::<CpuSet>(), (&raw const *mask).cast::<u8>())
        };
        let _ = super::decode(ret)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        Ok(())
    }
}

/// Parses a Linux sysfs CPU list string (e.g. `b"0-3,8,12-15\n"`) into a [`CpuSet`].
#[must_use]
pub fn parse_cpu_list(bytes: &[u8]) -> Option<CpuSet> {
    let trimmed = trim_ascii(bytes);
    if trimmed.is_empty() {
        return Some(CpuSet::empty());
    }
    let mut out = CpuSet::empty();
    for part in trimmed.split(|&b| b == b',') {
        let seg = trim_ascii(part);
        if seg.is_empty() {
            return None;
        }
        if let Some(dash_pos) = seg.iter().position(|&b| b == b'-') {
            let lo_bytes = seg.get(..dash_pos)?;
            let hi_bytes = seg.get(dash_pos + 1..)?;
            let lo_u64 = parse_u64_ascii(lo_bytes)?;
            let hi_u64 = parse_u64_ascii(hi_bytes)?;
            if lo_u64 > hi_u64 || hi_u64 >= MAX_CPUS as u64 {
                return None;
            }
            let mut cur = lo_u64;
            while cur <= hi_u64 {
                if let Ok(c16) = u16::try_from(cur) {
                    let _ = out.insert(c16);
                }
                cur += 1;
            }
        } else {
            let val = parse_u64_ascii(seg)?;
            if val >= MAX_CPUS as u64 {
                return None;
            }
            let c16 = u16::try_from(val).ok()?;
            let _ = out.insert(c16);
        }
    }
    Some(out)
}

#[inline]
const fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[must_use]
pub(crate) fn parse_u64_ascii(bytes: &[u8]) -> Option<u64> {
    let s = trim_ascii(bytes);
    if s.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

/// Hardware topology and single-thread capacity descriptor for one selected shard core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreInfo {
    pub shard_id: ShardId,
    pub cpu_id: u16,
    pub smt_primary_cpu: u16,
    pub core_id: u16,
    pub package_id: u16,
    pub ccx_id: u16,
    pub numa_node: u16,
    /// Single-thread relative speed normalized to `1..=1024` (`1024` = fastest core in map).
    pub capacity: u16,
    /// Raw frequency (`kHz`), ACPI CPPC `highest_perf`, or `cpu_capacity` reported by the OS.
    pub raw_perf: u64,
    /// `true` for P-cores (`capacity >= 896`), `false` for E-cores / dense efficiency cores.
    pub is_performance_core: bool,
}

impl CoreInfo {
    /// Single-CPU [`CpuSet`] pinning strictly to `self.cpu_id`.
    #[must_use]
    #[inline]
    pub fn cpuset(&self) -> CpuSet {
        CpuSet::single(self.cpu_id).unwrap_or_else(CpuSet::empty)
    }
}

/// Options controlling hardware [`TopologyMap`] discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopologyConfig {
    /// Upper bound on discovered shards (`1..=64`).
    pub max_shards: u16,
    /// When `false` (default), selects 1 logical CPU per physical core, skipping SMT siblings.
    pub include_smt: bool,
}

impl Default for TopologyConfig {
    #[inline]
    fn default() -> Self {
        Self::physical_cores_only()
    }
}

impl TopologyConfig {
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn physical_cores_only() -> Self {
        Self {
            max_shards: MAX_SHARDS as u16,
            include_smt: false,
        }
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn with_max_shards(mut self, max_shards: u16) -> Self {
        let clamped = if max_shards == 0 {
            1
        } else if max_shards > MAX_SHARDS as u16 {
            MAX_SHARDS as u16
        } else {
            max_shards
        };
        self.max_shards = clamped;
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_smt(mut self, include_smt: bool) -> Self {
        self.include_smt = include_smt;
        self
    }
}

/// Immutable, allocation-free hardware topology map and `O(1)` capacity-weighted shard hash ring.
#[derive(Clone, Copy)]
pub struct TopologyMap {
    cores: [CoreInfo; MAX_SHARDS],
    num_shards: u16,
    is_hybrid: bool,
    num_ccx: u16,
    num_numa_nodes: u16,
    hash_ring: [u8; HASH_RING_SLOTS],
}

impl fmt::Debug for TopologyMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TopologyMap")
            .field("num_shards", &self.num_shards)
            .field("is_hybrid", &self.is_hybrid)
            .field("num_ccx", &self.num_ccx)
            .field("num_numa_nodes", &self.num_numa_nodes)
            .field("cores", &self.cores_slice())
            .finish_non_exhaustive()
    }
}

const DEFAULT_CORE_ZERO: CoreInfo = CoreInfo {
    shard_id: ShardId::ZERO,
    cpu_id: 0,
    smt_primary_cpu: 0,
    core_id: 0,
    package_id: 0,
    ccx_id: 0,
    numa_node: 0,
    capacity: 1024,
    raw_perf: 1024,
    is_performance_core: true,
};

/// Compile-time 1-shard default topology so `ShardCtx::topology()` works with zero setup.
pub static SINGLE_SHARD_TOPOLOGY: TopologyMap = TopologyMap {
    cores: [DEFAULT_CORE_ZERO; MAX_SHARDS],
    num_shards: 1,
    is_hybrid: false,
    num_ccx: 1,
    num_numa_nodes: 1,
    hash_ring: [0u8; HASH_RING_SLOTS],
};

impl TopologyMap {
    /// Probes the running Linux system's `/sys/devices/system/{cpu,node}` and calling thread's
    /// `sched_getaffinity` mask using default 1-shard-per-physical-core settings.
    pub fn probe() -> Result<Self, Errno> {
        Self::probe_with_config(TopologyConfig::default())
    }

    /// Probes the running Linux system according to `config`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn probe_with_config(config: TopologyConfig) -> Result<Self, Errno> {
        let allowed = get_thread_affinity()?;
        if allowed.is_empty() {
            return Err(Errno::EINVAL);
        }

        #[cfg(not(miri))]
        let active =
            read_sysfs_cpuset(b"/sys/devices/system/cpu/online").map_or(allowed, |online| {
                let inter = allowed.intersect(&online);
                if inter.is_empty() { allowed } else { inter }
            });

        #[cfg(miri)]
        let active = allowed;

        #[cfg(not(miri))]
        let numa_map = probe_numa_cpu_table();
        #[cfg(not(miri))]
        let perf_source = select_perf_source(&active);

        let mut candidates = [DEFAULT_CORE_ZERO; 512];
        let mut seen_primary = CpuSet::empty();
        let mut cand_len = 0usize;

        for cpu_id in &active {
            if cand_len >= candidates.len() {
                break;
            }
            #[cfg(not(miri))]
            let info = probe_single_cpu(cpu_id, &numa_map, perf_source);
            #[cfg(miri)]
            let info = CoreInfo {
                shard_id: ShardId::ZERO,
                cpu_id,
                smt_primary_cpu: cpu_id,
                core_id: cpu_id,
                package_id: 0,
                ccx_id: 0,
                numa_node: 0,
                capacity: 1024,
                raw_perf: 1024,
                is_performance_core: true,
            };

            if !config.include_smt {
                if seen_primary.contains(info.smt_primary_cpu) {
                    continue;
                }
                let _ = seen_primary.insert(info.smt_primary_cpu);
            }

            if let Some(dst) = candidates.get_mut(cand_len) {
                *dst = info;
                cand_len += 1;
            }
        }

        let slice = candidates.get(..cand_len).unwrap_or(&[]);
        Ok(Self::from_cores(slice, config))
    }

    /// Constructs a synthetic uniform topology with `num_shards` (`1..=64`) identical cores.
    /// Ideal for `SimCluster` deterministic multi-shard runs.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn uniform(num_shards: u16) -> Self {
        let count = (num_shards.clamp(1, MAX_SHARDS as u16)) as usize;
        let mut raw = [DEFAULT_CORE_ZERO; MAX_SHARDS];
        for (i, slot) in raw.iter_mut().take(count).enumerate() {
            let id = i as u16;
            *slot = CoreInfo {
                shard_id: ShardId::new(id),
                cpu_id: id,
                smt_primary_cpu: id,
                core_id: id,
                package_id: 0,
                ccx_id: 0,
                numa_node: 0,
                capacity: 1024,
                raw_perf: 1024,
                is_performance_core: true,
            };
        }
        let slice = raw.get(..count).unwrap_or(&[]);
        Self::from_cores(
            slice,
            TopologyConfig::physical_cores_only().with_max_shards(count as u16),
        )
    }

    /// Builds a deterministic `TopologyMap` from explicit [`CoreInfo`] candidates (filtering SMT
    /// siblings when `!config.include_smt`, clustering by `(numa_node, package_id, ccx_id, perf)`,
    /// normalizing hybrid P/E capacities, and constructing the 1024-slot SWRR partition ring).
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
    pub fn from_cores(candidates: &[CoreInfo], config: TopologyConfig) -> Self {
        if candidates.is_empty() {
            return SINGLE_SHARD_TOPOLOGY;
        }

        let mut selected = [DEFAULT_CORE_ZERO; MAX_SHARDS];
        let max_keep = (config.max_shards.clamp(1, MAX_SHARDS as u16)) as usize;

        // Step 1: Filter SMT siblings (keep lowest `cpu_id` per `(package_id, smt_primary_cpu)`),
        // collecting up to 256 physical/logical candidates before locality sorting.
        let mut filtered = [DEFAULT_CORE_ZERO; 256];
        let mut filt_len = 0usize;

        for &cand in candidates {
            if !config.include_smt {
                let mut existing_idx = None;
                for (idx, prev) in filtered.iter().take(filt_len).enumerate() {
                    if prev.package_id == cand.package_id
                        && prev.smt_primary_cpu == cand.smt_primary_cpu
                    {
                        existing_idx = Some(idx);
                        break;
                    }
                }
                if let Some(idx) = existing_idx {
                    if let Some(prev) = filtered.get_mut(idx)
                        && cand.cpu_id < prev.cpu_id
                    {
                        *prev = cand;
                    }
                    continue;
                }
            }
            if let Some(dst) = filtered.get_mut(filt_len) {
                *dst = cand;
                filt_len += 1;
            }
        }

        // Step 2: Deterministic insertion sort by:
        // `(numa_node ASC, package_id ASC, ccx_id ASC, raw_perf DESC, cpu_id ASC)`.
        for i in 1..filt_len {
            let Some(item) = filtered.get(i).copied() else {
                continue;
            };
            let mut j = i;
            while j > 0 {
                let Some(prev) = filtered.get(j - 1).copied() else {
                    break;
                };
                if core_sort_lt(&item, &prev) {
                    if let Some(dst) = filtered.get_mut(j) {
                        *dst = prev;
                    }
                    j -= 1;
                } else {
                    break;
                }
            }
            if let Some(dst) = filtered.get_mut(j) {
                *dst = item;
            }
        }

        let sel_len = filt_len.min(max_keep).min(MAX_SHARDS);
        let mut max_raw = 1u64;
        for &c in filtered.iter().take(sel_len) {
            if c.raw_perf > max_raw {
                max_raw = c.raw_perf;
            }
        }

        let mut min_cap = 1024u16;
        let mut max_cap = 1u16;
        for i in 0..sel_len {
            let Some(mut c) = filtered.get(i).copied() else {
                continue;
            };
            let raw = c.raw_perf.max(1);
            let norm = raw
                .saturating_mul(1024)
                .saturating_add(max_raw / 2)
                .checked_div(max_raw)
                .unwrap_or(1024)
                .clamp(1, 1024) as u16;
            c.shard_id = ShardId::new(i as u16);
            c.capacity = norm;
            c.is_performance_core = norm >= 896;
            min_cap = min_cap.min(norm);
            max_cap = max_cap.max(norm);
            if let Some(dst) = selected.get_mut(i) {
                *dst = c;
            }
        }

        // Count distinct `(package_id, ccx_id)` and `numa_node` domains across selected shards.
        let mut num_ccx = 0u16;
        let mut num_numa = 0u16;
        for i in 0..sel_len {
            let Some(cur) = selected.get(i) else {
                continue;
            };
            let mut seen_ccx = false;
            let mut seen_numa = false;
            for j in 0..i {
                if let Some(prev) = selected.get(j) {
                    if prev.package_id == cur.package_id && prev.ccx_id == cur.ccx_id {
                        seen_ccx = true;
                    }
                    if prev.numa_node == cur.numa_node {
                        seen_numa = true;
                    }
                }
            }
            if !seen_ccx {
                num_ccx = num_ccx.saturating_add(1);
            }
            if !seen_numa {
                num_numa = num_numa.saturating_add(1);
            }
        }

        let ring = build_weighted_hash_ring(selected.get(..sel_len).unwrap_or(&[]));

        Self {
            cores: selected,
            num_shards: sel_len as u16,
            is_hybrid: sel_len > 1 && min_cap < 896 && max_cap > min_cap,
            num_ccx: num_ccx.max(1),
            num_numa_nodes: num_numa.max(1),
            hash_ring: ring,
        }
    }

    #[must_use]
    #[inline]
    pub const fn num_shards(&self) -> u16 {
        self.num_shards
    }

    #[must_use]
    #[inline]
    pub const fn is_hybrid(&self) -> bool {
        self.is_hybrid
    }

    #[must_use]
    #[inline]
    pub const fn num_ccx(&self) -> u16 {
        self.num_ccx
    }

    #[must_use]
    #[inline]
    pub const fn num_numa_nodes(&self) -> u16 {
        self.num_numa_nodes
    }

    #[must_use]
    #[inline]
    pub fn cores_slice(&self) -> &[CoreInfo] {
        self.cores.get(..(self.num_shards as usize)).unwrap_or(&[])
    }

    #[must_use]
    #[inline]
    pub fn core_for_shard(&self, shard: ShardId) -> Option<&CoreInfo> {
        let idx = shard.as_usize();
        if idx < self.num_shards as usize {
            self.cores.get(idx)
        } else {
            None
        }
    }

    /// Maps an arbitrary 64-bit partition key hash in `O(1)` (1 array load, 0 divisions) to a
    /// [`ShardId`], weighted proportionally to each physical core's single-thread speed.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn shard_for_hash(&self, hash: u64) -> ShardId {
        let mixed = hash ^ (hash >> 33) ^ (hash >> 17);
        let idx = (mixed as usize) & (HASH_RING_SLOTS - 1);
        let sid = self.hash_ring.get(idx).copied().unwrap_or(0);
        ShardId::new(u16::from(sid))
    }

    /// Counts how many of the `1024` hash-ring slots route to `shard`.
    #[must_use]
    pub fn ring_slots_for_shard(&self, shard: ShardId) -> u16 {
        if shard.as_u16() >= self.num_shards {
            return 0;
        }
        let target = u8::try_from(shard.as_u16()).unwrap_or(u8::MAX);
        let mut count = 0u16;
        for &b in &self.hash_ring {
            if b == target {
                count += 1;
            }
        }
        count
    }

    /// Returns `true` if `a` and `b` share the same L3 CCX cache domain.
    #[must_use]
    pub fn are_same_ccx(&self, a: ShardId, b: ShardId) -> bool {
        let (Some(ca), Some(cb)) = (self.core_for_shard(a), self.core_for_shard(b)) else {
            return false;
        };
        ca.package_id == cb.package_id && ca.ccx_id == cb.ccx_id
    }

    /// Returns `true` if `a` and `b` reside on the same NUMA memory node.
    #[must_use]
    pub fn are_same_numa(&self, a: ShardId, b: ShardId) -> bool {
        let (Some(ca), Some(cb)) = (self.core_for_shard(a), self.core_for_shard(b)) else {
            return false;
        };
        ca.numa_node == cb.numa_node
    }
}

#[inline]
const fn core_sort_lt(a: &CoreInfo, b: &CoreInfo) -> bool {
    if a.numa_node != b.numa_node {
        return a.numa_node < b.numa_node;
    }
    if a.package_id != b.package_id {
        return a.package_id < b.package_id;
    }
    if a.ccx_id != b.ccx_id {
        return a.ccx_id < b.ccx_id;
    }
    if a.raw_perf != b.raw_perf {
        return a.raw_perf > b.raw_perf;
    }
    a.cpu_id < b.cpu_id
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]
fn build_weighted_hash_ring(cores: &[CoreInfo]) -> [u8; HASH_RING_SLOTS] {
    let mut ring = [0u8; HASH_RING_SLOTS];
    let n = cores.len().min(MAX_SHARDS);
    if n <= 1 {
        return ring;
    }

    let mut total_cap = 0u64;
    for c in cores.iter().take(n) {
        total_cap = total_cap.saturating_add(u64::from(c.capacity.max(1)));
    }
    total_cap = total_cap.max(1);

    let mut quotas = [0u16; MAX_SHARDS];
    let mut remainders = [0u64; MAX_SHARDS];
    let mut assigned = 0u16;

    for (i, c) in cores.iter().take(n).enumerate() {
        let prod = u64::from(c.capacity.max(1)) * (HASH_RING_SLOTS as u64);
        let q = (prod / total_cap) as u16;
        let rem = prod % total_cap;
        if let Some(qs) = quotas.get_mut(i) {
            *qs = q;
        }
        if let Some(rs) = remainders.get_mut(i) {
            *rs = rem;
        }
        assigned = assigned.saturating_add(q);
    }

    // Largest-Remainder (Hamilton) distribution for exact 1024-slot conservation.
    let mut used_bonus = [false; MAX_SHARDS];
    while (assigned as usize) < HASH_RING_SLOTS {
        let mut best_idx = 0usize;
        let mut found = false;
        for i in 0..n {
            if used_bonus.get(i).copied().unwrap_or(true) {
                continue;
            }
            if !found {
                best_idx = i;
                found = true;
                continue;
            }
            let r_i = remainders.get(i).copied().unwrap_or(0);
            let r_b = remainders.get(best_idx).copied().unwrap_or(0);
            let c_i = cores.get(i).map_or(0, |c| c.capacity);
            let c_b = cores.get(best_idx).map_or(0, |c| c.capacity);
            if (r_i, c_i) > (r_b, c_b) {
                best_idx = i;
            }
        }
        if !found {
            used_bonus = [false; MAX_SHARDS];
            continue;
        }
        if let Some(ub) = used_bonus.get_mut(best_idx) {
            *ub = true;
        }
        if let Some(qs) = quotas.get_mut(best_idx) {
            *qs = qs.saturating_add(1);
        }
        assigned = assigned.saturating_add(1);
    }

    // Guarantee every active shard owns at least 1 slot even under extreme 1024:1 skew.
    for i in 0..n {
        if quotas.get(i).copied().unwrap_or(0) == 0 {
            let mut donor = 0usize;
            for j in 1..n {
                if quotas.get(j).copied().unwrap_or(0) > quotas.get(donor).copied().unwrap_or(0) {
                    donor = j;
                }
            }
            if quotas.get(donor).copied().unwrap_or(0) > 1 {
                if let Some(dq) = quotas.get_mut(donor) {
                    *dq -= 1;
                }
                if let Some(iq) = quotas.get_mut(i) {
                    *iq = 1;
                }
            }
        }
    }

    // Smooth Weighted Round-Robin (SWRR) placement across `0..1024`.
    let mut cur_weights = [0i32; MAX_SHARDS];
    let mut rem_quotas = quotas;
    let total_weight = HASH_RING_SLOTS as i32;

    for slot in &mut ring {
        for i in 0..n {
            if rem_quotas.get(i).copied().unwrap_or(0) > 0
                && let Some(cw) = cur_weights.get_mut(i)
            {
                *cw = cw.saturating_add(i32::from(quotas.get(i).copied().unwrap_or(0)));
            }
        }

        let mut best = 0usize;
        let mut has_best = false;
        for i in 0..n {
            if rem_quotas.get(i).copied().unwrap_or(0) == 0 {
                continue;
            }
            if !has_best {
                best = i;
                has_best = true;
                continue;
            }
            let w_i = cur_weights.get(i).copied().unwrap_or(i32::MIN);
            let w_b = cur_weights.get(best).copied().unwrap_or(i32::MIN);
            let q_i = quotas.get(i).copied().unwrap_or(0);
            let q_b = quotas.get(best).copied().unwrap_or(0);
            if (w_i, q_i) > (w_b, q_b) {
                best = i;
            }
        }

        if let Some(cw) = cur_weights.get_mut(best) {
            *cw = cw.saturating_sub(total_weight);
        }
        if let Some(rq) = rem_quotas.get_mut(best) {
            *rq = rq.saturating_sub(1);
        }
        *slot = best as u8;
    }

    ring
}

// ============================================================================
// Zero-Alloc Linux `/sys/devices/system/{cpu,node}` Sysfs Reader
// ============================================================================

#[cfg(not(miri))]
struct SmallPath {
    buf: [u8; 128],
    len: usize,
}

#[cfg(not(miri))]
impl SmallPath {
    const fn new() -> Self {
        Self {
            buf: [0u8; 128],
            len: 0,
        }
    }

    fn push_bytes(&mut self, src: &[u8]) -> bool {
        if self.len.saturating_add(src.len()).saturating_add(1) > self.buf.len() {
            return false;
        }
        if let Some(dst) = self.buf.get_mut(self.len..self.len + src.len()) {
            dst.copy_from_slice(src);
            self.len += src.len();
            if let Some(nul) = self.buf.get_mut(self.len) {
                *nul = 0;
            }
            true
        } else {
            false
        }
    }

    fn push_u16(&mut self, mut val: u16) -> bool {
        let mut tmp = [0u8; 6];
        let mut pos = tmp.len();
        if val == 0 {
            pos -= 1;
            if let Some(d) = tmp.get_mut(pos) {
                *d = b'0';
            }
        } else {
            while val > 0 {
                pos -= 1;
                #[allow(clippy::cast_possible_truncation)]
                if let Some(d) = tmp.get_mut(pos) {
                    *d = b'0' + ((val % 10) as u8);
                }
                val /= 10;
            }
        }
        self.push_bytes(tmp.get(pos..).unwrap_or(b"0"))
    }

    const fn as_c_ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }
}

#[cfg(not(miri))]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
fn read_sysfs_c_path(c_path: *const u8, out: &mut [u8]) -> Option<usize> {
    // Note: `OpenHow::read_only()` defaults to `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, which
    // rejects leading `/` paths (`-EXDEV`) and sysfs `cpufreq -> ../cpufreq/policyN` kobject symlinks
    // (`-ELOOP`). Clear `ResolveFlags` explicitly for trusted `/sys/devices/system` reads.
    let how: crate::path::OpenHow = crate::path::OpenHow::read_only()
        .with_resolve(crate::path::ResolveFlags::NONE)
        .ok()?;
    let dfd = crate::path::DirFd::AT_FDCWD.as_raw().cast_unsigned() as usize;
    // SAFETY: `c_path` is NUL-terminated and `how` is a valid 24-byte `OpenHow`.
    let ret = unsafe {
        arch::syscall_openat2(
            dfd,
            c_path,
            (&raw const how).cast::<u8>(),
            crate::path::OpenHow::SIZE,
        )
    };
    let raw_fd = super::decode(ret).ok()?;
    let fd = Fd::from_raw(raw_fd as i32);
    let n_res = super::read_fd(fd, out);
    let _ = super::close_fd(fd);
    n_res.ok()
}

#[cfg(not(miri))]
fn read_sysfs_cpuset(path_no_nul: &[u8]) -> Option<CpuSet> {
    let mut sp = SmallPath::new();
    if !sp.push_bytes(path_no_nul) {
        return None;
    }
    let mut buf = [0u8; 4096];
    let n = read_sysfs_c_path(sp.as_c_ptr(), &mut buf)?;
    if n >= buf.len() {
        return None;
    }
    parse_cpu_list(buf.get(..n)?)
}

#[cfg(not(miri))]
fn read_cpu_attr_u64(cpu_id: u16, suffix: &[u8]) -> Option<u64> {
    let mut sp = SmallPath::new();
    if !sp.push_bytes(b"/sys/devices/system/cpu/cpu")
        || !sp.push_u16(cpu_id)
        || !sp.push_bytes(suffix)
    {
        return None;
    }
    let mut buf = [0u8; 64];
    let n = read_sysfs_c_path(sp.as_c_ptr(), &mut buf)?;
    if n >= buf.len() {
        return None;
    }
    parse_u64_ascii(buf.get(..n)?)
}

#[cfg(not(miri))]
fn read_cpu_attr_cpuset(cpu_id: u16, suffix: &[u8]) -> Option<CpuSet> {
    let mut sp = SmallPath::new();
    if !sp.push_bytes(b"/sys/devices/system/cpu/cpu")
        || !sp.push_u16(cpu_id)
        || !sp.push_bytes(suffix)
    {
        return None;
    }
    let mut buf = [0u8; 4096];
    let n = read_sysfs_c_path(sp.as_c_ptr(), &mut buf)?;
    if n >= buf.len() {
        return None;
    }
    parse_cpu_list(buf.get(..n)?)
}

#[cfg(not(miri))]
fn probe_numa_cpu_table() -> [u16; MAX_CPUS] {
    let mut cpu_to_node = [0u16; MAX_CPUS];
    let Some(online_nodes) = read_sysfs_cpuset(b"/sys/devices/system/node/online") else {
        return cpu_to_node;
    };
    for node_id in &online_nodes {
        let mut sp = SmallPath::new();
        if !sp.push_bytes(b"/sys/devices/system/node/node")
            || !sp.push_u16(node_id)
            || !sp.push_bytes(b"/cpulist")
        {
            continue;
        }
        let mut buf = [0u8; 4096];
        let Some(n) = read_sysfs_c_path(sp.as_c_ptr(), &mut buf) else {
            continue;
        };
        if n >= buf.len() {
            continue;
        }
        let Some(set) = buf.get(..n).and_then(parse_cpu_list) else {
            continue;
        };
        for cpu in &set {
            if let Some(dst) = cpu_to_node.get_mut(cpu as usize) {
                *dst = node_id;
            }
        }
    }
    cpu_to_node
}

#[cfg(not(miri))]
#[derive(Clone, Copy)]
enum PerfMetricSource {
    CpuCapacity,
    CpufreqMaxKhz,
    AcpiCppcHighest,
    Uniform,
}

#[cfg(not(miri))]
fn select_perf_source(active: &CpuSet) -> PerfMetricSource {
    let Some(first_cpu) = active.first() else {
        return PerfMetricSource::Uniform;
    };
    if read_cpu_attr_u64(first_cpu, b"/cpu_capacity").is_some_and(|v| v > 0) {
        return PerfMetricSource::CpuCapacity;
    }
    if read_cpu_attr_u64(first_cpu, b"/cpufreq/cpuinfo_max_freq").is_some_and(|v| v > 0) {
        return PerfMetricSource::CpufreqMaxKhz;
    }
    if read_cpu_attr_u64(first_cpu, b"/acpi_cppc/highest_perf").is_some_and(|v| v > 0) {
        return PerfMetricSource::AcpiCppcHighest;
    }
    PerfMetricSource::Uniform
}

#[cfg(not(miri))]
#[allow(clippy::cast_possible_truncation)]
fn probe_single_cpu(
    cpu_id: u16,
    numa_map: &[u16; MAX_CPUS],
    perf_source: PerfMetricSource,
) -> CoreInfo {
    let siblings = read_cpu_attr_cpuset(cpu_id, b"/topology/thread_siblings_list");
    let smt_primary_cpu = siblings.as_ref().and_then(CpuSet::first).unwrap_or(cpu_id);
    let core_id =
        read_cpu_attr_u64(cpu_id, b"/topology/core_id").map_or(smt_primary_cpu, |v| v as u16);
    let package_id =
        read_cpu_attr_u64(cpu_id, b"/topology/physical_package_id").map_or(0, |v| v as u16);

    // L3 CCX identification: prefer explicit `cache/index3/id` (Zen CCX / Intel LLC ID),
    // falling back to lowest CPU in `cache/index3/shared_cpu_list`, else `0`.
    let ccx_id = read_cpu_attr_u64(cpu_id, b"/cache/index3/id").map_or_else(
        || {
            read_cpu_attr_cpuset(cpu_id, b"/cache/index3/shared_cpu_list")
                .and_then(|s| s.first())
                .unwrap_or(0)
        },
        |l3_id| l3_id as u16,
    );

    let numa_node = numa_map.get(cpu_id as usize).copied().unwrap_or(0);

    // Query the single homogeneous metric family selected across the host (`select_perf_source`)
    // so relative capacities never mix `kHz` (`3_289_474`) on one core with CPPC (`208`) on another.
    let raw_perf = match perf_source {
        PerfMetricSource::CpuCapacity => read_cpu_attr_u64(cpu_id, b"/cpu_capacity"),
        PerfMetricSource::CpufreqMaxKhz => read_cpu_attr_u64(cpu_id, b"/cpufreq/cpuinfo_max_freq"),
        PerfMetricSource::AcpiCppcHighest => read_cpu_attr_u64(cpu_id, b"/acpi_cppc/highest_perf"),
        PerfMetricSource::Uniform => Some(1024),
    }
    .filter(|&v| v > 0)
    .unwrap_or(1024);

    CoreInfo {
        shard_id: ShardId::ZERO,
        cpu_id,
        smt_primary_cpu,
        core_id,
        package_id,
        ccx_id,
        numa_node,
        capacity: 1024,
        raw_perf,
        is_performance_core: true,
    }
}

// ============================================================================
// Optional `SO_ATTACH_REUSEPORT_CBPF` Socket Steering (`SOL_SOCKET = 1`, `51`)
// ============================================================================

/// Socket steering policy for `SO_REUSEPORT` listener groups via `SO_ATTACH_REUSEPORT_CBPF`.
///
/// Note: Sockets in the reuseport group must be bound in shard order `0..num_sockets` and kept open
/// for the lifetime of the server (closing an intermediate socket causes the kernel to compact the
/// reuseport array). On NICs with hardware RSS, [`Self::ByRxHash`] steers by L4 flow hash; on
/// loopback (`skb->hash == 0`), prefer [`Self::ByCpuModulo`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReusePortSteer {
    /// Steers incoming connections/datagrams deterministically by kernel Toeplitz L4 flow hash
    /// (`SKF_AD_RXHASH % num_sockets`).
    ByRxHash { num_sockets: u16 },
    /// Steers incoming connections/datagrams to `SKF_AD_CPU % num_sockets` for softirq locality.
    ByCpuModulo { num_sockets: u16 },
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    pad: [u8; 6],
    filter: *const SockFilter,
}

const _: () = {
    assert!(size_of::<SockFilter>() == 8);
    assert!(size_of::<SockFprog>() == 16);
};

/// Attaches a 3-instruction classic BPF socket-selection filter (`SO_ATTACH_REUSEPORT_CBPF`) to
/// the first `SO_REUSEPORT` listener/UDP socket `fd` in a group (works unprivileged under UID 1000).
#[allow(unsafe_code)]
pub fn attach_reuseport_cbpf(fd: Fd, steer: ReusePortSteer) -> Result<(), Errno> {
    if fd.as_raw() < 0 {
        return Err(Errno::EBADF);
    }
    let (ad_k, num_sockets) = match steer {
        ReusePortSteer::ByRxHash { num_sockets } => (0xFFFF_F020u32, num_sockets),
        ReusePortSteer::ByCpuModulo { num_sockets } => (0xFFFF_F024u32, num_sockets),
    };
    if num_sockets == 0 {
        return Err(Errno::EINVAL);
    }

    #[cfg(not(miri))]
    {
        const SOL_SOCKET: usize = 1;
        const SO_ATTACH_REUSEPORT_CBPF: usize = 51;
        const BPF_LD_W_ABS: u16 = 0x20;
        const BPF_ALU_MOD_K: u16 = 0x94;
        const BPF_RET_A: u16 = 0x16;

        let insns = [
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: ad_k,
            },
            SockFilter {
                code: BPF_ALU_MOD_K,
                jt: 0,
                jf: 0,
                k: u32::from(num_sockets),
            },
            SockFilter {
                code: BPF_RET_A,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        let prog = SockFprog {
            len: 3,
            pad: [0; 6],
            filter: insns.as_ptr(),
        };
        let raw_fd = fd.as_raw().cast_unsigned() as usize;
        // SAFETY: `prog` and `insns` live on stack for the duration of `setsockopt`.
        let ret = unsafe {
            arch::syscall_setsockopt(
                raw_fd,
                SOL_SOCKET,
                SO_ATTACH_REUSEPORT_CBPF,
                (&raw const prog).cast::<u8>(),
                size_of::<SockFprog>(),
            )
        };
        let _ = super::decode(ret)?;
        Ok(())
    }

    #[cfg(miri)]
    {
        let _ = ad_k;
        Err(Errno::ENOSYS)
    }
}
