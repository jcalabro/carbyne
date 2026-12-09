//! Hybrid CPU / L3-CCX / NUMA hardware topology discovery, `sched_setaffinity(2)` pinning,
//! capacity-weighted partition ring (`shard_for_hash`), and `SO_ATTACH_REUSEPORT_CBPF` steering.

use core::fmt;

#[cfg(not(miri))]
use super::arch::{self, Arg};
use crate::topology::DEFAULT_CORE_ZERO;
pub use crate::topology::{
    CoreInfo, HASH_RING_SLOTS, MAX_SHARDS, SINGLE_SHARD_TOPOLOGY, TopologyConfig, TopologyMap,
};
use crate::{Errno, Fd, ShardId};
#[cfg(not(miri))]
use core::ffi::CStr;

/// Maximum OS CPU IDs tracked in a [`CpuSet`] (`1024` bits = `128` bytes, matching `CPU_SETSIZE`).
pub const MAX_CPUS: usize = 1024;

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
            arch::syscall3(
                arch::SYS_SCHED_GETAFFINITY,
                Arg::int(0),
                Arg::int(size_of::<CpuSet>()),
                Arg::mut_ptr(&raw mut set),
            )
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
                    arch::syscall3(
                        arch::SYS_SCHED_GETAFFINITY,
                        Arg::int(0),
                        Arg::int(size_of::<WideCpuSet>()),
                        Arg::mut_ptr(&raw mut wide),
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
            arch::syscall3_ro(
                arch::SYS_SCHED_SETAFFINITY,
                Arg::int(0),
                Arg::int(size_of::<CpuSet>()),
                Arg::ptr(&raw const *mask),
            )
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

impl CoreInfo {
    /// Single-CPU [`CpuSet`] pinning strictly to `self.cpu_id`.
    #[must_use]
    #[inline]
    pub fn cpuset(&self) -> CpuSet {
        CpuSet::single(self.cpu_id).unwrap_or_else(CpuSet::empty)
    }
}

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

    fn as_cstr(&self) -> Option<&CStr> {
        let bytes = self.buf.get(..=self.len)?;
        CStr::from_bytes_with_nul(bytes).ok()
    }
}

#[cfg(not(miri))]
fn read_sysfs_c_path(c_path: &CStr, out: &mut [u8]) -> Option<usize> {
    let fd = super::openat2_raw(super::AT_FDCWD_RAW, c_path, super::O_CLOEXEC as u64, 0, 0).ok()?;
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
    let n = read_sysfs_c_path(sp.as_cstr()?, &mut buf)?;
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
    let n = read_sysfs_c_path(sp.as_cstr()?, &mut buf)?;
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
    let n = read_sysfs_c_path(sp.as_cstr()?, &mut buf)?;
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
        let Some(n) = sp.as_cstr().and_then(|p| read_sysfs_c_path(p, &mut buf)) else {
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
            arch::syscall5_ro(
                arch::SYS_SETSOCKOPT,
                Arg::int(raw_fd),
                Arg::int(SOL_SOCKET),
                Arg::int(SO_ATTACH_REUSEPORT_CBPF),
                Arg::ptr(&raw const prog),
                Arg::int(size_of::<SockFprog>()),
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
