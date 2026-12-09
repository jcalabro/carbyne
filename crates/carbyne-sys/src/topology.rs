//! OS-neutral CPU topology descriptors and `O(1)` capacity-weighted shard hash ring.

use core::fmt;

use crate::ShardId;

/// Maximum shards supported in a single process `SmpMesh` (`64`, matching 64-bit sender masks).
pub const MAX_SHARDS: usize = 64;

/// Number of virtual partition slots in [`TopologyMap`]'s `O(1)` lookup ring.
pub const HASH_RING_SLOTS: usize = 1024;

/// Microarchitectural performance tier of a CPU core on hybrid systems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreClass {
    Performance,
    Efficiency,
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
    #[must_use]
    #[inline]
    pub const fn core_class(self) -> CoreClass {
        if self.is_performance_core {
            CoreClass::Performance
        } else {
            CoreClass::Efficiency
        }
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

pub(crate) const DEFAULT_CORE_ZERO: CoreInfo = CoreInfo {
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

        // Filter SMT siblings (keep lowest `cpu_id` per `(package_id, smt_primary_cpu)`),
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

        // Deterministic insertion sort by:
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

    /// Number of performance (P) cores discovered in this topology map.
    #[must_use]
    #[inline]
    pub fn performance_cores(&self) -> u16 {
        let mut count = 0u16;
        for core in self.cores_slice() {
            if core.is_performance_core {
                count = count.saturating_add(1);
            }
        }

        count
    }

    /// Number of efficiency (E) cores discovered in this topology map.
    #[must_use]
    #[inline]
    pub fn efficiency_cores(&self) -> u16 {
        self.num_shards.saturating_sub(self.performance_cores())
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
