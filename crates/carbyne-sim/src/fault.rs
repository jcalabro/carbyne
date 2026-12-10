#![forbid(unsafe_code)]

use carbyne_alloc::{AllocError, Arena};
use carbyne_rand::{Rng, Seed, swarm_weights, weighted_index};

/// Categories of adversarial or normal-case perturbations tracked by [`FaultController`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultKind {
    NetPacketDrop = 0,
    NetPacketReorder = 1,
    NetPacketDuplicate = 2,
    NetTcpSplit = 3,
    NetTcpCoalesce = 4,
    NetShortWrite = 5,
    NetReset = 6,
    StorageTornWrite = 7,
    StorageBitrot = 8,
    StorageMisdirectedWrite = 9,
    StoragePhantomWrite = 10,
    StorageOutOfOrderPersist = 11,
    StorageShortTransfer = 12,
    StorageIoError = 13,
    StorageNoSpace = 14,
    SmpLatencySpike = 15,
    NodeCrash = 16,
    NetworkPartition = 17,
    CqePermute = 18,
    Buggify = 19,
    NetBitFlip = 20,
    /// A tick too busy to let any admission in.
    AdmitHold = 21,
}

pub const FAULT_KIND_COUNT: usize = 22;

impl FaultKind {
    pub const ALL: [Self; FAULT_KIND_COUNT] = [
        Self::NetPacketDrop,
        Self::NetPacketReorder,
        Self::NetPacketDuplicate,
        Self::NetTcpSplit,
        Self::NetTcpCoalesce,
        Self::NetShortWrite,
        Self::NetReset,
        Self::StorageTornWrite,
        Self::StorageBitrot,
        Self::StorageMisdirectedWrite,
        Self::StoragePhantomWrite,
        Self::StorageOutOfOrderPersist,
        Self::StorageShortTransfer,
        Self::StorageIoError,
        Self::StorageNoSpace,
        Self::SmpLatencySpike,
        Self::NodeCrash,
        Self::NetworkPartition,
        Self::CqePermute,
        Self::Buggify,
        Self::NetBitFlip,
        Self::AdmitHold,
    ];

    #[must_use]
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NetPacketDrop => "net_packet_drop",
            Self::NetPacketReorder => "net_packet_reorder",
            Self::NetPacketDuplicate => "net_packet_duplicate",
            Self::NetTcpSplit => "net_tcp_split",
            Self::NetTcpCoalesce => "net_tcp_coalesce",
            Self::NetShortWrite => "net_short_write",
            Self::NetReset => "net_reset",
            Self::StorageTornWrite => "storage_torn_write",
            Self::StorageBitrot => "storage_bitrot",
            Self::StorageMisdirectedWrite => "storage_misdirected_write",
            Self::StoragePhantomWrite => "storage_phantom_write",
            Self::StorageOutOfOrderPersist => "storage_out_of_order_persist",
            Self::StorageShortTransfer => "storage_short_transfer",
            Self::StorageIoError => "storage_eio",
            Self::StorageNoSpace => "storage_enospc",
            Self::SmpLatencySpike => "smp_latency_spike",
            Self::NodeCrash => "node_crash",
            Self::NetworkPartition => "network_partition",
            Self::CqePermute => "cqe_permute",
            Self::Buggify => "buggify",
            Self::NetBitFlip => "net_bitflip",
            Self::AdmitHold => "admit_hold",
        }
    }
}

/// Fault-intensity profile (in parts-per-million `0..=1_000_000`) drawn per seed in Swarm DST.
///
/// Notice that legal OS normal-case perturbations (`tcp_split_ppm`, `tcp_coalesce_ppm`,
/// `smp_jitter_max_ns`, `disk_ooo_completion`) remain active even in `SwarmProfile::healthy()`!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmProfile {
    pub net_base_latency_ns: u64,
    pub net_jitter_max_ns: u64,
    pub net_drop_ppm: u32,
    pub net_reorder_ppm: u32,
    pub net_duplicate_ppm: u32,
    pub net_rst_ppm: u32,
    pub net_bitflip_ppm: u32,
    pub tcp_split_ppm: u32,
    pub tcp_coalesce_ppm: u32,
    pub net_short_write_ppm: u32,
    pub disk_base_latency_ns: u64,
    pub disk_jitter_max_ns: u64,
    pub storage_torn_write_ppm: u32,
    pub storage_bitrot_ppm: u32,
    pub storage_misdirected_ppm: u32,
    pub storage_phantom_ppm: u32,
    pub storage_ooo_persist_ppm: u32,
    pub storage_short_io_ppm: u32,
    pub storage_eio_ppm: u32,
    pub storage_enospc_ppm: u32,
    pub smp_min_latency_ns: u64,
    pub smp_max_latency_ns: u64,
    pub smp_spike_ppm: u32,
    pub smp_spike_ns: u64,
    pub clock_max_skew_ppm: i32,
    pub cqe_permute_ppm: u32,
    /// Share of ticks on which a shard holds every admission back, as it does under load.
    pub admit_hold_ppm: u32,
    pub buggify_ppm: u32,
    pub partition_ppm: u32,
    pub crash_ppm: u32,
}

impl Default for SwarmProfile {
    #[inline]
    fn default() -> Self {
        Self::healthy()
    }
}

impl SwarmProfile {
    /// Zero destructive faults, while still exercising legal OS normal-case perturbations
    /// (TCP byte-stream splitting/coalescing, short transfers, `NVMe` completion jitter, SPSC skew).
    #[must_use]
    pub const fn healthy() -> Self {
        Self {
            net_base_latency_ns: 50_000, // 50 µs
            net_jitter_max_ns: 200_000,  // 0..200 µs
            net_drop_ppm: 0,
            net_reorder_ppm: 0,
            net_duplicate_ppm: 0,
            net_rst_ppm: 0,
            net_bitflip_ppm: 0,
            tcp_split_ppm: 350_000,       // 35% legal stream slicing
            tcp_coalesce_ppm: 350_000,    // 35% legal segment coalescing
            net_short_write_ppm: 250_000, // 25% legal partial socket send
            disk_base_latency_ns: 15_000, // 15 µs NVMe
            disk_jitter_max_ns: 85_000,   // out-of-order concurrent NVMe completions
            storage_torn_write_ppm: 0,
            storage_bitrot_ppm: 0,
            storage_misdirected_ppm: 0,
            storage_phantom_ppm: 0,
            storage_ooo_persist_ppm: 0,
            storage_short_io_ppm: 200_000, // 20% legal short buffered read/write
            storage_eio_ppm: 0,
            storage_enospc_ppm: 0,
            smp_min_latency_ns: 40,    // 40 ns intra-CCX floor
            smp_max_latency_ns: 2_000, // 2 µs normal jitter
            smp_spike_ppm: 100_000,    // 10% core preemption / C-state skew up to 250 µs
            smp_spike_ns: 250_000,
            clock_max_skew_ppm: 250, // ±250 ppm crystal drift
            cqe_permute_ppm: 250_000,
            admit_hold_ppm: 0,
            buggify_ppm: 0,
            partition_ppm: 0,
            crash_ppm: 0,
        }
    }

    /// Clean post-chaos healing profile: zero drops/partitions/crashes/corruptions so replicas converge.
    #[must_use]
    pub const fn healing() -> Self {
        let mut p = Self::healthy();
        p.net_jitter_max_ns = 25_000;
        p.smp_spike_ppm = 10_000;
        p
    }

    /// Draws a diverse per-seed Swarm fault configuration spanning orders of magnitude in fault intensity.
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    pub fn from_swarm_rng(rng: &mut Rng) -> Self {
        const TIERS_PPM: [u32; 6] = [0, 500, 5_000, 25_000, 100_000, 300_000];
        const DISK_ERR_TIERS: [u32; 5] = [0, 0, 1_000, 10_000, 50_000];

        let weights: [u64; 6] = swarm_weights(rng, 2, 16);
        let pick_tier = |r: &mut Rng, w: &[u64; 6]| -> u32 {
            let i = weighted_index(r, w).unwrap_or(0);
            TIERS_PPM.get(i).copied().unwrap_or(0)
        };

        let err_weights: [u64; 5] = swarm_weights(rng, 1, 16);
        let pick_disk_err = |r: &mut Rng, w: &[u64; 5]| -> u32 {
            let i = weighted_index(r, w).unwrap_or(0);
            DISK_ERR_TIERS.get(i).copied().unwrap_or(0)
        };

        let skew_mag = match rng.range_u64(4).unwrap_or(0) {
            0 => 100i32,
            1 => 1_000,
            2 => 15_000,
            _ => 75_000, // Aggressive lease-drift stress (7.5%)
        };

        Self {
            net_base_latency_ns: 20_000 + rng.range_u64(500_000).unwrap_or(0),
            net_jitter_max_ns: 50_000 + rng.range_u64(2_000_000).unwrap_or(0),
            net_drop_ppm: pick_tier(rng, &weights),
            net_reorder_ppm: pick_tier(rng, &weights),
            net_duplicate_ppm: pick_tier(rng, &weights) / 2,
            net_rst_ppm: pick_disk_err(rng, &err_weights),
            net_bitflip_ppm: 0,
            tcp_split_ppm: 250_000 + (rng.range_u64(550_000).unwrap_or(0) as u32),
            tcp_coalesce_ppm: 250_000 + (rng.range_u64(550_000).unwrap_or(0) as u32),
            net_short_write_ppm: 200_000 + (rng.range_u64(500_000).unwrap_or(0) as u32),
            disk_base_latency_ns: 10_000 + rng.range_u64(100_000).unwrap_or(0),
            disk_jitter_max_ns: 20_000 + rng.range_u64(400_000).unwrap_or(0),
            storage_torn_write_ppm: (pick_tier(rng, &weights) * 2).min(600_000),
            storage_bitrot_ppm: pick_disk_err(rng, &err_weights),
            storage_misdirected_ppm: pick_disk_err(rng, &err_weights),
            storage_phantom_ppm: pick_disk_err(rng, &err_weights),
            storage_ooo_persist_ppm: (pick_tier(rng, &weights) * 2).min(700_000),
            storage_short_io_ppm: 150_000 + (rng.range_u64(450_000).unwrap_or(0) as u32),
            storage_eio_ppm: pick_disk_err(rng, &err_weights),
            storage_enospc_ppm: pick_disk_err(rng, &err_weights) / 2,
            smp_min_latency_ns: 40,
            smp_max_latency_ns: 500 + rng.range_u64(20_000).unwrap_or(0),
            smp_spike_ppm: 150_000 + (rng.range_u64(350_000).unwrap_or(0) as u32),
            smp_spike_ns: 200_000 + rng.range_u64(50_000).unwrap_or(0),
            clock_max_skew_ppm: skew_mag,
            cqe_permute_ppm: 300_000,
            admit_hold_ppm: 200_000,
            buggify_ppm: pick_tier(rng, &weights).max(25_000),
            partition_ppm: pick_tier(rng, &weights),
            crash_ppm: pick_tier(rng, &weights),
        }
    }
}

/// Recorded fault activation entry for Gate C delta-debugging (`FaultShrinker`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordedFault {
    /// Monotonic index among activated faults (`0, 1, 2, ...`).
    pub activation_ord: u32,

    /// Monotonic decision call site index (`0, 1, 2, ...`).
    pub decision_seq: u64,

    /// Cluster timestamp when this fault activated.
    pub at_ns: u64,

    /// Node associated with the fault (`u16::MAX` if cluster-wide).
    pub node_id: u16,

    /// Fault category.
    pub kind: FaultKind,

    /// Site hash or auxiliary detail.
    pub detail: u64,
}

#[derive(Clone, Copy)]
struct BuggifySiteStat {
    site_hash: u64,
    prob_ppm: u32,
    hits: u64,
    misses: u64,
}

/// Anti-vacuity telemetry counters accumulated across one or more simulation runs (Proof S4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watermarks {
    pub committed_ops: u64,
    pub total_events: u64,
    pub fault_hits: [u64; FAULT_KIND_COUNT],
    pub buggify_sites_seen: u32,
    pub buggify_sites_fired: u32,
}

impl Default for Watermarks {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Watermarks {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            committed_ops: 0,
            total_events: 0,
            fault_hits: [0; FAULT_KIND_COUNT],
            buggify_sites_seen: 0,
            buggify_sites_fired: 0,
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.committed_ops = self.committed_ops.saturating_add(other.committed_ops);
        self.total_events = self.total_events.saturating_add(other.total_events);
        for (dst, &src) in self.fault_hits.iter_mut().zip(other.fault_hits.iter()) {
            *dst = dst.saturating_add(src);
        }

        self.buggify_sites_seen = self.buggify_sites_seen.max(other.buggify_sites_seen);
        self.buggify_sites_fired = self.buggify_sites_fired.max(other.buggify_sites_fired);
    }

    #[must_use]
    #[inline]
    pub fn hits(&self, kind: FaultKind) -> u64 {
        self.fault_hits.get(kind as usize).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn total_faults(&self) -> u64 {
        let mut s = 0u64;
        for &h in &self.fault_hits {
            s = s.saturating_add(h);
        }

        s
    }

    #[must_use]
    pub fn storage_faults(&self) -> u64 {
        const KINDS: [FaultKind; 8] = [
            FaultKind::StorageTornWrite,
            FaultKind::StorageBitrot,
            FaultKind::StorageMisdirectedWrite,
            FaultKind::StoragePhantomWrite,
            FaultKind::StorageOutOfOrderPersist,
            FaultKind::StorageShortTransfer,
            FaultKind::StorageIoError,
            FaultKind::StorageNoSpace,
        ];

        let mut s = 0u64;
        for k in KINDS {
            s = s.saturating_add(self.hits(k));
        }

        s
    }

    #[must_use]
    pub fn net_faults(&self) -> u64 {
        const KINDS: [FaultKind; 8] = [
            FaultKind::NetPacketDrop,
            FaultKind::NetPacketReorder,
            FaultKind::NetPacketDuplicate,
            FaultKind::NetTcpSplit,
            FaultKind::NetTcpCoalesce,
            FaultKind::NetShortWrite,
            FaultKind::NetReset,
            FaultKind::NetworkPartition,
        ];

        let mut s = 0u64;
        for k in KINDS {
            s = s.saturating_add(self.hits(k));
        }

        s
    }
}

/// Optional decision filter used by `FaultShrinker` to selectively suppress recorded fault activations
/// while consuming the exact same number of RNG draws per `decide` call so downstream choices stay stable!
#[derive(Debug, Clone, Copy)]
pub struct FaultFilter<'a> {
    /// Bitset over `decision_seq` or `would_fire_ord` (`1` = allow fault, `0` = suppress fault).
    enabled_words: &'a [u64],

    max_ord: u32,
}

impl<'a> FaultFilter<'a> {
    #[must_use]
    #[inline]
    pub const fn new(enabled_words: &'a [u64], max_ord: u32) -> Self {
        Self {
            enabled_words,
            max_ord,
        }
    }

    #[must_use]
    #[inline]
    pub fn allows(&self, ord: u32) -> bool {
        if ord >= self.max_ord {
            return false;
        }

        let wi = (ord as usize) >> 6;
        let bit = 1u64 << (ord & 63);
        self.enabled_words.get(wi).is_some_and(|&w| (w & bit) != 0)
    }
}

/// Deterministic fault oracle, `ctx.buggify` site table, shrinker recorder, and watermark tracker.
pub struct FaultController<'a> {
    base_seed: Seed,
    rng: Rng,
    profile: SwarmProfile,
    decision_seq: u64,
    would_fire_ord: u32,
    recorded: &'a mut [RecordedFault],
    recorded_len: usize,
    sites: &'a mut [BuggifySiteStat],
    sites_len: usize,
    fault_hits: [u64; FAULT_KIND_COUNT],
    committed_ops: u64,
    filter_words: &'a mut [u64],
    filter_max_ord: Option<u32>,
}

impl core::fmt::Debug for FaultController<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FaultController")
            .field("decision_seq", &self.decision_seq)
            .field("recorded_len", &self.recorded_len)
            .field("sites_len", &self.sites_len)
            .field("committed_ops", &self.committed_ops)
            .finish()
    }
}

impl<'a> FaultController<'a> {
    pub fn new_in(
        arena: &mut Arena<'a>,
        seed: Seed,
        profile: SwarmProfile,
        max_recorded_faults: usize,
        max_buggify_sites: usize,
    ) -> Result<Self, AllocError> {
        let rec_cap = max_recorded_faults.max(1);
        let site_cap = max_buggify_sites.max(1);
        let filter_word_cap = rec_cap.max(16_384).div_ceil(64);
        let rec_bytes = rec_cap
            .checked_mul(size_of::<RecordedFault>())
            .ok_or(AllocError::LayoutOverflow)?;
        let site_bytes = site_cap
            .checked_mul(size_of::<BuggifySiteStat>())
            .ok_or(AllocError::LayoutOverflow)?;
        let filt_bytes = filter_word_cap
            .checked_mul(size_of::<u64>())
            .ok_or(AllocError::LayoutOverflow)?;

        arena.ensure_chunks_fit(&[
            (rec_bytes, carbyne_alloc::Align::of::<RecordedFault>()),
            (site_bytes, carbyne_alloc::Align::of::<BuggifySiteStat>()),
            (filt_bytes, carbyne_alloc::Align::of::<u64>()),
        ])?;

        let recorded = arena.alloc_copied(
            rec_cap,
            RecordedFault {
                activation_ord: 0,
                decision_seq: 0,
                at_ns: 0,
                node_id: 0,
                kind: FaultKind::Buggify,
                detail: 0,
            },
        )?;

        let sites = arena.alloc_copied(
            site_cap,
            BuggifySiteStat {
                site_hash: 0,
                prob_ppm: 0,
                hits: 0,
                misses: 0,
            },
        )?;

        let filter_words = arena.alloc_zeroed::<u64>(filter_word_cap)?;

        Ok(Self {
            base_seed: seed,
            rng: Rng::from_seed(seed.derive(b"sim.fault_controller", 0)),
            profile,
            decision_seq: 0,
            would_fire_ord: 0,
            recorded,
            recorded_len: 0,
            sites,
            sites_len: 0,
            fault_hits: [0; FAULT_KIND_COUNT],
            committed_ops: 0,
            filter_words,
            filter_max_ord: None,
        })
    }

    #[must_use]
    #[inline]
    pub const fn profile(&self) -> &SwarmProfile {
        &self.profile
    }

    #[inline]
    pub const fn set_profile(&mut self, profile: SwarmProfile) {
        self.profile = profile;
    }

    #[inline]
    pub fn set_filter(&mut self, filter: Option<FaultFilter<'_>>) {
        match filter {
            Some(f) => {
                self.filter_words.fill(0);
                let copy_n = f.enabled_words.len().min(self.filter_words.len());
                if let (Some(dst), Some(src)) = (
                    self.filter_words.get_mut(..copy_n),
                    f.enabled_words.get(..copy_n),
                ) {
                    dst.copy_from_slice(src);
                }

                self.filter_max_ord = Some(f.max_ord);
            }
            None => {
                self.filter_max_ord = None;
            }
        }
    }

    #[inline]
    pub const fn rng_mut(&mut self) -> &mut Rng {
        &mut self.rng
    }

    /// Returns an isolated per-decision sub-PRNG derived from `(base_seed, decision_seq, salt)`
    /// without advancing `self.rng`, so follow-up parameter draws (split lengths, corrupt offsets,
    /// CQE permutations) never shift downstream fault decisions when a fault is suppressed by [`FaultFilter`].
    #[must_use]
    #[inline]
    pub fn aux_rng(&self, salt: u64) -> Rng {
        Rng::from_seed(
            self.base_seed
                .derive(b"sim.fault_aux", self.decision_seq ^ salt.rotate_left(17)),
        )
    }

    /// Records a deterministic non-random fault marker (such as an explicit `crash_node` call)
    /// into watermarks without consuming a shrinker candidate ordinal.
    #[inline]
    pub fn note_deterministic_event(
        &mut self,
        kind: FaultKind,
        at: carbyne_time::Instant,
        node_id: u16,
    ) {
        if let Some(cnt) = self.fault_hits.get_mut(kind as usize) {
            *cnt = cnt.saturating_add(1);
        }

        let _ = (at, node_id);
    }

    #[inline]
    pub const fn note_committed_ops(&mut self, count: u64) {
        self.committed_ops = self.committed_ops.saturating_add(count);
    }

    #[must_use]
    #[inline]
    pub const fn committed_ops(&self) -> u64 {
        self.committed_ops
    }

    #[must_use]
    #[inline]
    pub fn recorded_faults(&self) -> &[RecordedFault] {
        self.recorded.get(..self.recorded_len).unwrap_or(&[])
    }

    #[must_use]
    #[inline]
    pub const fn candidate_fault_count(&self) -> u32 {
        self.would_fire_ord
    }

    /// Evaluates a fault candidate with probability `prob_ppm` (`0..=1_000_000`).
    ///
    /// Always consumes exactly 1 PRNG draw when `0 < prob_ppm < 1_000_000`, and consults
    /// [`FaultFilter`] (when shrinking) so suppressing one fault keeps subsequent PRNG draws aligned.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn decide_ppm(
        &mut self,
        kind: FaultKind,
        prob_ppm: u32,
        at_ns: u64,
        node_id: u16,
        detail: u64,
    ) -> bool {
        let seq = self.decision_seq;
        self.decision_seq = seq.wrapping_add(1);

        if prob_ppm == 0 {
            return false;
        }

        let raw_hit = if prob_ppm >= 1_000_000 {
            true
        } else {
            let draw = (self.rng.next_u64() % 1_000_000) as u32;
            draw < prob_ppm
        };

        if !raw_hit {
            return false;
        }

        let ord = self.would_fire_ord;
        self.would_fire_ord = ord.saturating_add(1);
        if let Some(max_ord) = self.filter_max_ord {
            let allowed = ord < max_ord
                && self
                    .filter_words
                    .get((ord as usize) >> 6)
                    .is_some_and(|&w| (w & (1u64 << (ord & 63))) != 0);
            if !allowed {
                return false;
            }
        }

        if let Some(cnt) = self.fault_hits.get_mut(kind as usize) {
            *cnt = cnt.saturating_add(1);
        }

        if let Some(slot) = self.recorded.get_mut(self.recorded_len) {
            *slot = RecordedFault {
                activation_ord: ord,
                decision_seq: seq,
                at_ns,
                node_id,
                kind,
                detail,
            };

            self.recorded_len = self.recorded_len.wrapping_add(1);
        }

        true
    }

    /// Deterministic per-site `ctx.buggify("site")` evaluation with Swarm per-site probability draws.
    #[allow(clippy::cast_possible_truncation)]
    pub fn eval_buggify(
        &mut self,
        site_hash: u64,
        at: carbyne_time::Instant,
        node_id: u16,
    ) -> bool {
        let base_ppm = self.profile.buggify_ppm;
        let site_idx = self.find_or_insert_site(site_hash, base_ppm);
        let site_ppm = if base_ppm == 0 {
            0
        } else {
            self.sites.get(site_idx).map_or(base_ppm, |s| s.prob_ppm)
        };

        let fired = self.decide_ppm(
            FaultKind::Buggify,
            site_ppm,
            at.as_nanos(),
            node_id,
            site_hash,
        );

        if let Some(s) = self.sites.get_mut(site_idx) {
            if fired {
                s.hits = s.hits.saturating_add(1);
            } else {
                s.misses = s.misses.saturating_add(1);
            }
        }

        fired
    }

    #[allow(clippy::cast_possible_truncation)]
    fn find_or_insert_site(&mut self, site_hash: u64, base_ppm: u32) -> usize {
        for (i, s) in self.sites.iter().take(self.sites_len).enumerate() {
            if s.site_hash == site_hash {
                return i;
            }
        }

        let idx = self.sites_len;
        if let Some(slot) = self.sites.get_mut(idx) {
            // Give each site its own deterministic Swarm activation bias around `base_ppm`.
            let mult = match self.rng.range_u64(4).unwrap_or(0) {
                0 => base_ppm / 4,
                1 => base_ppm,
                2 => base_ppm.saturating_mul(2).min(800_000),
                _ => base_ppm.saturating_mul(4).min(900_000),
            };

            *slot = BuggifySiteStat {
                site_hash,
                prob_ppm: mult.max(u32::from(base_ppm > 0) * 5_000),
                hits: 0,
                misses: 0,
            };

            self.sites_len = idx.wrapping_add(1);
            idx
        } else {
            0
        }
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn watermarks(&self, total_events: u64) -> Watermarks {
        let mut fired_sites = 0u32;
        for s in self.sites.iter().take(self.sites_len) {
            if s.hits > 0 {
                fired_sites = fired_sites.saturating_add(1);
            }
        }

        Watermarks {
            committed_ops: self.committed_ops,
            total_events,
            fault_hits: self.fault_hits,
            buggify_sites_seen: self.sites_len as u32,
            buggify_sites_fired: fired_sites,
        }
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the fault activation history.
    #[must_use]
    pub fn digest(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for f in self.recorded_faults() {
            h = fnv_mix_u64(h, u64::from(f.activation_ord));
            h = fnv_mix_u64(h, f.at_ns);
            h = fnv_mix_u64(h, u64::from(f.node_id));
            h = fnv_mix_u64(h, u64::from(f.kind as u8));
            h = fnv_mix_u64(h, f.detail);
        }

        h
    }
}

#[inline]
pub(crate) fn fnv_mix_u64(h: u64, val: u64) -> u64 {
    carbyne_hash::xxh3_64_with_seed(&val.to_le_bytes(), h)
}

#[inline]
pub(crate) fn fnv_mix_bytes(h: u64, bytes: &[u8]) -> u64 {
    carbyne_hash::xxh3_64_with_seed(bytes, h)
}
