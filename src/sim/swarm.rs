#![forbid(unsafe_code)]

use crate::alloc::{
    Align, AllocError, Arena, GuardPolicy, HugePagePolicy, MapConfig, MemoryMap, PrefaultPolicy,
};
use crate::rand::{Rng, Seed};

use super::fault::{FaultFilter, FaultKind, SwarmProfile, Watermarks};

type WorkerResult = Result<(u32, u64, Watermarks), (u32, SwarmFailure)>;

/// Maps an anonymous simulation `MemoryMap` aligned to 64 KiB (compatible with both 4K and 64K OS pages).
pub fn map_sim_memory(bytes: usize) -> Result<MemoryMap, AllocError> {
    let cfg = MapConfig {
        page_size: 65_536,
        min_align: Align::PAGE_4K,
        guard: GuardPolicy::None,
        huge_pages: HugePagePolicy::None,
        prefault: PrefaultPolicy::PopulateWrite,
        lock_in_ram: false,
        exclude_core_dump: true,
    };
    MemoryMap::with_config(bytes.max(65_536), cfg).map_err(|_| AllocError::OutOfMemory)
}

/// Failure classification returned by [`SwarmRunner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwarmFailure {
    /// Safety invariant violated during Chaos or Healing phase.
    SafetyViolation { seed: Seed, code: u32 },
    /// Replicas failed to converge or drain queues during the Healing phase.
    LivenessFailure { seed: Seed, code: u32 },
    /// Cluster stalled with waiting tasks in a deadlock cycle.
    Deadlocked { seed: Seed, stalled_tasks: u32 },
    /// Dual-Arena ASLR Canary detected pointer-address leakage (`digest_a != digest_b`)!
    AslrDeterminismLeak {
        seed: Seed,
        digest_a: u64,
        digest_b: u64,
    },
    /// Vacuous campaign: `committed_ops == 0` across executed seeds (Proof S4).
    VacuousZeroCommits,
    /// Vacuous campaign: a required `FaultKind` had `0` activations across the seed batch.
    VacuousMissingFault(FaultKind),
    /// Vacuous campaign: `ctx.buggify` sites were encountered (`> 0`) yet `0` sites ever fired.
    VacuousBuggifyNeverFired,
    /// Arena or `MemoryMap` allocation failed.
    Alloc(AllocError),
}

/// Summary of a single deterministic seed execution.
#[derive(Debug, Clone, Copy)]
pub struct SingleSeedRun {
    pub digest: u64,
    pub trace_digest: u64,
    pub watermarks: Watermarks,
}

/// Configuration for a multi-seed [`SwarmRunner`] campaign.
#[derive(Debug, Clone, Copy)]
pub struct SwarmCampaignConfig {
    pub base_seed: Seed,
    pub seed_count: u32,
    pub arena_bytes: usize,
    /// Run Dual-Arena ASLR Canary every `N` seeds (`0` disables canary, `1` checks every seed).
    pub aslr_canary_every: u32,
    pub require_nonzero_commits: bool,
    pub require_buggify_if_seen: bool,
    /// Bitmask `(1 << (FaultKind as u8))` of fault categories that MUST fire `>= 1` time in the campaign.
    pub required_fault_mask: u32,
}

impl SwarmCampaignConfig {
    #[must_use]
    pub const fn new(base_seed: Seed, seed_count: u32) -> Self {
        Self {
            base_seed,
            seed_count: if seed_count == 0 { 1 } else { seed_count },
            arena_bytes: 8 * 1024 * 1024, // 8 MiB per simulation arena
            aslr_canary_every: 8,
            require_nonzero_commits: true,
            require_buggify_if_seen: true,
            required_fault_mask: 0,
        }
    }

    #[must_use]
    #[inline]
    pub const fn require_fault(mut self, kind: FaultKind) -> Self {
        self.required_fault_mask |= 1u32 << (kind as u8);
        self
    }
}

/// Aggregate result of a passing [`SwarmRunner`] campaign.
#[derive(Debug, Clone, Copy)]
pub struct SwarmSummary {
    pub seeds_run: u32,
    pub canaries_verified: u32,
    pub campaign_digest: u64,
    pub watermarks: Watermarks,
}

/// Orchestrates multi-seed Swarm DST campaigns, Dual-Arena ASLR Canaries, and Proof S4 Watermark gates.
#[derive(Debug, Default, Clone, Copy)]
pub struct SwarmRunner;

impl SwarmRunner {
    /// Executes `run_one` twice on `seed` inside two separate OS `MemoryMap`s (biasing the second
    /// arena's base pointer by 4096 bytes so every internal allocation address differs) and verifies
    /// bit-for-bit equality of both `digest` and `trace_digest` (Proof S2 Gate A).
    #[allow(clippy::similar_names)]
    pub fn verify_dual_arena_canary<F>(
        seed: Seed,
        profile: SwarmProfile,
        arena_bytes: usize,
        mut run_one: F,
    ) -> Result<SingleSeedRun, SwarmFailure>
    where
        F: FnMut(
            &mut Arena<'_>,
            Seed,
            SwarmProfile,
            Option<FaultFilter<'_>>,
        ) -> Result<SingleSeedRun, SwarmFailure>,
    {
        let pad_bytes = 4_096usize + 192;
        let first_bytes = arena_bytes.max(65_536);
        let second_bytes = first_bytes.saturating_add(8_192);

        let mut map_a = map_sim_memory(first_bytes).map_err(SwarmFailure::Alloc)?;
        let mut map_b = map_sim_memory(second_bytes).map_err(SwarmFailure::Alloc)?;

        let res_a = {
            let mut arena_a = map_a.arena();
            run_one(&mut arena_a, seed, profile, None)?
        };
        let res_b = {
            let mut arena_b = map_b.arena();
            let _ = arena_b
                .split(pad_bytes, Align::CACHE_LINE)
                .map_err(SwarmFailure::Alloc)?;
            run_one(&mut arena_b, seed, profile, None)?
        };

        if res_a.digest != res_b.digest || res_a.trace_digest != res_b.trace_digest {
            return Err(SwarmFailure::AslrDeterminismLeak {
                seed,
                digest_a: res_a.digest ^ res_a.trace_digest,
                digest_b: res_b.digest ^ res_b.trace_digest,
            });
        }
        Ok(res_a)
    }

    /// Runs `cfg.seed_count` deterministic Swarm seeds inside a single reused `MemoryMap`
    /// (plus Dual-Arena ASLR Canaries and Proof S4 anti-vacuity watermark assertions).
    pub fn run_campaign<F>(
        cfg: SwarmCampaignConfig,
        mut run_one: F,
    ) -> Result<SwarmSummary, SwarmFailure>
    where
        F: FnMut(
            &mut Arena<'_>,
            Seed,
            SwarmProfile,
            Option<FaultFilter<'_>>,
        ) -> Result<SingleSeedRun, SwarmFailure>,
    {
        let map_bytes = cfg.arena_bytes.max(65_536);
        let canary_extra = 8_192usize;
        let mut primary_map = map_sim_memory(map_bytes).map_err(SwarmFailure::Alloc)?;
        let mut scratch = primary_map
            .arena()
            .carve_scratch(map_bytes, Align::PAGE_4K)
            .map_err(SwarmFailure::Alloc)?;

        // Pre-allocate the shifted second `MemoryMap` once up front when ASLR canaries are enabled
        // so 1,000,000-seed campaigns perform zero `mmap`/`munmap` syscalls inside the seed loop!
        let mut canary_map = if cfg.aslr_canary_every > 0 {
            Some(
                map_sim_memory(map_bytes.saturating_add(canary_extra))
                    .map_err(SwarmFailure::Alloc)?,
            )
        } else {
            None
        };
        let mut canary_scratch = if let Some(ref mut cmap) = canary_map {
            let mut carena = cmap.arena();
            let _ = carena
                .split(4_096, Align::PAGE_4K)
                .map_err(SwarmFailure::Alloc)?;
            Some(
                carena
                    .carve_scratch(map_bytes.saturating_add(4_096), Align::PAGE_4K)
                    .map_err(SwarmFailure::Alloc)?,
            )
        } else {
            None
        };

        let mut agg_watermarks = Watermarks::new();
        let mut campaign_digest = 0xcbf2_9ce4_8422_2325u64;
        let mut canaries = 0u32;

        for idx in 0..cfg.seed_count {
            let seed = if idx == 0 {
                cfg.base_seed
            } else {
                cfg.base_seed.derive(b"sim.swarm_seed", u64::from(idx))
            };
            let mut prof_rng = Rng::from_seed(seed.derive(b"sim.swarm_profile", 0));
            let profile = SwarmProfile::from_swarm_rng(&mut prof_rng);

            let run_res = {
                let mut scope_a = scratch.scope();
                run_one(&mut scope_a, seed, profile, None)?
            };

            let check_canary = cfg.aslr_canary_every > 0 && (idx % cfg.aslr_canary_every) == 0;
            if check_canary && let Some(ref mut cscratch) = canary_scratch {
                canaries = canaries.saturating_add(1);
                let mut scope_b = cscratch.scope();
                // Shift intra-page cache-line offset (`+192`) while preserving `Align::PAGE_4K` base_align!
                let _ = scope_b
                    .split(192, Align::CACHE_LINE)
                    .map_err(SwarmFailure::Alloc)?;
                let res_b = run_one(&mut scope_b, seed, profile, None)?;
                if run_res.digest != res_b.digest || run_res.trace_digest != res_b.trace_digest {
                    return Err(SwarmFailure::AslrDeterminismLeak {
                        seed,
                        digest_a: run_res.digest ^ run_res.trace_digest,
                        digest_b: res_b.digest ^ res_b.trace_digest,
                    });
                }
            }

            agg_watermarks.merge(&run_res.watermarks);
            campaign_digest = campaign_digest.wrapping_add(fold_seed_digest(
                idx,
                run_res.digest,
                run_res.trace_digest,
            ));
        }

        validate_watermarks(&cfg, &agg_watermarks)?;

        Ok(SwarmSummary {
            seeds_run: cfg.seed_count,
            canaries_verified: canaries,
            campaign_digest,
            watermarks: agg_watermarks,
        })
    }

    /// Executes `cfg.seed_count` Swarm seeds in parallel across `threads` (`1..=64`) freestanding
    /// `clone3` OS threads with dynamic batch work-stealing, producing the **exact same bit-for-bit
    /// `campaign_digest` and `Watermarks`** as [`Self::run_campaign`].
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_lines)]
    pub fn run_campaign_parallel<F>(
        cfg: SwarmCampaignConfig,
        threads: u16,
        page_size: usize,
        run_one: F,
    ) -> Result<SwarmSummary, SwarmFailure>
    where
        F: Fn(
                &mut Arena<'_>,
                Seed,
                SwarmProfile,
                Option<FaultFilter<'_>>,
            ) -> Result<SingleSeedRun, SwarmFailure>
            + Sync,
    {
        use crate::thread::{self, ThreadConfig, ThreadStack};
        use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

        let num_threads = (threads.clamp(1, 64) as usize).min(cfg.seed_count.max(1) as usize);
        if num_threads <= 1 {
            return Self::run_campaign(cfg, &run_one);
        }

        let mut stacks: [Option<ThreadStack>; 64] = [const { None }; 64];
        for slot in stacks.iter_mut().take(num_threads.saturating_sub(1)) {
            *slot = Some(
                ThreadStack::new(256 * 1024, page_size)
                    .map_err(|_| SwarmFailure::Alloc(AllocError::OutOfMemory))?,
            );
        }

        let next_idx = AtomicU32::new(0);
        let aborted = AtomicBool::new(false);
        let first_fail_idx = AtomicU32::new(u32::MAX);
        let run_ref = &run_one;
        let next_ref = &next_idx;
        let abort_ref = &aborted;
        let fail_idx_ref = &first_fail_idx;

        let fail_setup = |err: SwarmFailure| -> (u32, SwarmFailure) {
            abort_ref.store(true, Ordering::Release);
            let _ = fail_idx_ref.fetch_min(0, Ordering::AcqRel);
            (0, err)
        };

        let worker_body = move || -> WorkerResult {
            let map_bytes = cfg.arena_bytes.max(65_536);
            let canary_extra = 8_192usize;
            let mut primary_map =
                map_sim_memory(map_bytes).map_err(|e| fail_setup(SwarmFailure::Alloc(e)))?;
            let mut scratch = primary_map
                .arena()
                .carve_scratch(map_bytes, Align::PAGE_4K)
                .map_err(|e| fail_setup(SwarmFailure::Alloc(e)))?;

            let mut canary_map = if cfg.aslr_canary_every > 0 {
                Some(
                    map_sim_memory(map_bytes.saturating_add(canary_extra))
                        .map_err(|e| fail_setup(SwarmFailure::Alloc(e)))?,
                )
            } else {
                None
            };
            let mut canary_scratch = if let Some(ref mut cmap) = canary_map {
                let mut carena = cmap.arena();
                let _ = carena
                    .split(4_096, Align::PAGE_4K)
                    .map_err(|e| fail_setup(SwarmFailure::Alloc(e)))?;
                Some(
                    carena
                        .carve_scratch(map_bytes.saturating_add(4_096), Align::PAGE_4K)
                        .map_err(|e| fail_setup(SwarmFailure::Alloc(e)))?,
                )
            } else {
                None
            };

            let mut local_wm = Watermarks::new();
            let mut local_digest = 0u64;
            let mut local_canaries = 0u32;
            let batch_stride = 32u32;

            loop {
                let base = next_ref.fetch_add(batch_stride, Ordering::Relaxed);
                if base >= cfg.seed_count || base >= fail_idx_ref.load(Ordering::Acquire) {
                    break;
                }
                let end = base.saturating_add(batch_stride).min(cfg.seed_count);
                for idx in base..end {
                    if idx >= fail_idx_ref.load(Ordering::Acquire) {
                        break;
                    }
                    let seed = if idx == 0 {
                        cfg.base_seed
                    } else {
                        cfg.base_seed.derive(b"sim.swarm_seed", u64::from(idx))
                    };
                    let mut prof_rng = Rng::from_seed(seed.derive(b"sim.swarm_profile", 0));
                    let profile = SwarmProfile::from_swarm_rng(&mut prof_rng);

                    let seed_out = {
                        let mut scope_a = scratch.scope();
                        match run_ref(&mut scope_a, seed, profile, None) {
                            Ok(r) => r,
                            Err(e) => {
                                let _ = fail_idx_ref.fetch_min(idx, Ordering::AcqRel);
                                abort_ref.store(true, Ordering::Release);
                                return Err((idx, e));
                            }
                        }
                    };

                    let check_canary =
                        cfg.aslr_canary_every > 0 && (idx % cfg.aslr_canary_every) == 0;
                    if check_canary && let Some(ref mut cscratch) = canary_scratch {
                        local_canaries = local_canaries.saturating_add(1);
                        let mut scope_b = cscratch.scope();
                        let _ = scope_b.split(192, Align::CACHE_LINE).map_err(|e| {
                            let _ = fail_idx_ref.fetch_min(idx, Ordering::AcqRel);
                            abort_ref.store(true, Ordering::Release);
                            (idx, SwarmFailure::Alloc(e))
                        })?;
                        let res_b = match run_ref(&mut scope_b, seed, profile, None) {
                            Ok(r) => r,
                            Err(e) => {
                                let _ = fail_idx_ref.fetch_min(idx, Ordering::AcqRel);
                                abort_ref.store(true, Ordering::Release);
                                return Err((idx, e));
                            }
                        };
                        if seed_out.digest != res_b.digest
                            || seed_out.trace_digest != res_b.trace_digest
                        {
                            let _ = fail_idx_ref.fetch_min(idx, Ordering::AcqRel);
                            abort_ref.store(true, Ordering::Release);
                            return Err((
                                idx,
                                SwarmFailure::AslrDeterminismLeak {
                                    seed,
                                    digest_a: seed_out.digest ^ seed_out.trace_digest,
                                    digest_b: res_b.digest ^ res_b.trace_digest,
                                },
                            ));
                        }
                    }

                    local_wm.merge(&seed_out.watermarks);
                    local_digest = local_digest.wrapping_add(fold_seed_digest(
                        idx,
                        seed_out.digest,
                        seed_out.trace_digest,
                    ));
                }
                if abort_ref.load(Ordering::Acquire)
                    && next_ref.load(Ordering::Relaxed) >= fail_idx_ref.load(Ordering::Acquire)
                {
                    break;
                }
            }

            Ok((local_canaries, local_digest, local_wm))
        };

        let mut agg_wm = Watermarks::new();
        let mut campaign_digest = 0xcbf2_9ce4_8422_2325u64;
        let mut total_canaries = 0u32;

        let scope_out: Result<(), SwarmFailure> = thread::scope(|s| {
            let mut handles: [Option<thread::ScopeJoinHandle<'_, WorkerResult>>; 64] =
                [const { None }; 64];

            for (i, st_opt) in stacks
                .iter_mut()
                .take(num_threads.saturating_sub(1))
                .enumerate()
            {
                let Some(st_ref) = st_opt.as_mut() else {
                    continue;
                };
                if let Ok(h) = s.spawn(st_ref, ThreadConfig::new(), worker_body) {
                    if let Some(dst) = handles.get_mut(i) {
                        *dst = Some(h);
                    }
                } else {
                    let _ = fail_idx_ref.fetch_min(0, Ordering::AcqRel);
                    abort_ref.store(true, Ordering::Release);
                    return Err(SwarmFailure::Alloc(AllocError::OutOfMemory));
                }
            }

            let main_res = worker_body();
            let mut best_err: Option<(u32, SwarmFailure)> = None;
            let mut record_err = |cand: (u32, SwarmFailure)| {
                if best_err.is_none_or(|(cur_idx, _)| cand.0 < cur_idx) {
                    best_err = Some(cand);
                }
            };

            match main_res {
                Ok((c, d, w)) => {
                    total_canaries = total_canaries.saturating_add(c);
                    campaign_digest = campaign_digest.wrapping_add(d);
                    agg_wm.merge(&w);
                }
                Err(e) => record_err(e),
            }

            for h in handles.into_iter().flatten() {
                match h.join() {
                    Ok(Ok((c, d, w))) => {
                        total_canaries = total_canaries.saturating_add(c);
                        campaign_digest = campaign_digest.wrapping_add(d);
                        agg_wm.merge(&w);
                    }
                    Ok(Err(e)) => record_err(e),
                    Err(_) => record_err((0, SwarmFailure::Alloc(AllocError::OutOfMemory))),
                }
            }

            best_err.map_or(Ok(()), |(_, e)| Err(e))
        });
        scope_out?;

        validate_watermarks(&cfg, &agg_wm)?;

        Ok(SwarmSummary {
            seeds_run: cfg.seed_count,
            canaries_verified: total_canaries,
            campaign_digest,
            watermarks: agg_wm,
        })
    }
}

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn fold_seed_digest(seed_idx: u32, digest: u64, trace_digest: u64) -> u64 {
    let k0 = (seed_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ digest;
    let k1 = (seed_idx as u64)
        .wrapping_mul(0xBF58_476D_1CE4_E5B9)
        .wrapping_add(1)
        ^ trace_digest;
    splitmix64(k0).wrapping_add(splitmix64(k1).rotate_left(29))
}

fn validate_watermarks(
    cfg: &SwarmCampaignConfig,
    agg_watermarks: &Watermarks,
) -> Result<(), SwarmFailure> {
    if cfg.require_nonzero_commits && agg_watermarks.committed_ops == 0 {
        return Err(SwarmFailure::VacuousZeroCommits);
    }
    if cfg.require_buggify_if_seen
        && agg_watermarks.buggify_sites_seen > 0
        && agg_watermarks.buggify_sites_fired == 0
    {
        return Err(SwarmFailure::VacuousBuggifyNeverFired);
    }
    for kind in FaultKind::ALL {
        let bit = 1u32 << (kind as u8);
        if (cfg.required_fault_mask & bit) != 0 && agg_watermarks.hits(kind) == 0 {
            return Err(SwarmFailure::VacuousMissingFault(kind));
        }
    }
    Ok(())
}
