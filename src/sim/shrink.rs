#![forbid(unsafe_code)]

use crate::alloc::{Align, AllocError, Arena, Scratch};
use crate::rand::Seed;

use super::fault::{FaultFilter, RecordedFault, SwarmProfile};

const MAX_SHRINK_WORDS: usize = 128; // Supports shrinking up to 8,192 candidate faults per run.
pub const MAX_SHRUNK_FAULTS: usize = 64;

/// Output of [`FaultShrinker::shrink`], isolating a minimal fault subset that still triggers failure.
#[derive(Clone, Copy)]
pub struct ShrinkResult {
    pub seed: Seed,
    pub initial_fault_count: u32,
    pub minimal_fault_count: u32,
    pub trials_executed: u32,
    pub minimal_faults: [Option<RecordedFault>; MAX_SHRUNK_FAULTS],
    pub minimal_len: usize,
}

impl core::fmt::Debug for ShrinkResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShrinkResult")
            .field("seed", &self.seed)
            .field("initial_fault_count", &self.initial_fault_count)
            .field("minimal_fault_count", &self.minimal_fault_count)
            .field("trials_executed", &self.trials_executed)
            .field("minimal_len", &self.minimal_len)
            .finish_non_exhaustive()
    }
}

/// Automated Zeller `ddmin` Fault-Schedule Shrinker (Proof S2 Gate C).
///
/// Binary-searches disabled subsets of candidate fault activations while keeping `FaultController`
/// PRNG draws aligned, reducing large multi-fault storms into minimal causal fault schedules.
#[derive(Debug, Default, Clone, Copy)]
pub struct FaultShrinker;

impl FaultShrinker {
    /// Shrinks a failing `(seed, profile)` execution using `scratch` for zero-heap trial isolation.
    ///
    /// `test_run(arena, seed, profile, filter, out_faults)` returns `(still_fails: bool, candidate_count: u32, recorded_len: usize)`.
    #[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
    pub fn shrink<F>(
        scratch: &mut Scratch<'_>,
        seed: Seed,
        profile: SwarmProfile,
        max_trials: u32,
        mut test_run: F,
    ) -> Result<Option<ShrinkResult>, AllocError>
    where
        F: FnMut(
            &mut Arena<'_>,
            Seed,
            SwarmProfile,
            Option<FaultFilter<'_>>,
            &mut [RecordedFault],
        ) -> Result<(bool, u32, usize), AllocError>,
    {
        let mut init_captured = [RecordedFault {
            activation_ord: 0,
            decision_seq: 0,
            at_ns: 0,
            node_id: 0,
            kind: super::fault::FaultKind::Buggify,
            detail: 0,
        }; MAX_SHRUNK_FAULTS];

        let (failed_initially, cand_total, init_rec_len) = {
            let mut scope = scratch.scope();
            test_run(&mut scope, seed, profile, None, &mut init_captured)?
        };
        if !failed_initially {
            return Ok(None);
        }
        let mut captured = init_captured;

        let capped_total = cand_total.min((MAX_SHRINK_WORDS * 64) as u32);
        if capped_total == 0 {
            let mut minimal_faults = [None; MAX_SHRUNK_FAULTS];
            let m_len = init_rec_len.min(MAX_SHRUNK_FAULTS);
            for (dst, &src) in minimal_faults.iter_mut().zip(captured.iter()).take(m_len) {
                *dst = Some(src);
            }
            return Ok(Some(ShrinkResult {
                seed,
                initial_fault_count: 0,
                minimal_fault_count: 0,
                trials_executed: 1,
                minimal_faults,
                minimal_len: m_len,
            }));
        }

        // Start with all `0..capped_total` fault ordinals enabled (`1`).
        let mut active_words = [0u64; MAX_SHRINK_WORDS];
        for ord in 0..capped_total {
            set_bit(&mut active_words, ord, true);
        }

        let mut trials = 1u32;

        // Quick zero-fault probe: check if the bug reproduces with ALL faults disabled!
        if trials < max_trials {
            let zero_words = [0u64; MAX_SHRINK_WORDS];
            let mut trial_cap = captured;
            let (fails_zero, _, rec_len) = {
                let mut scope = scratch.scope();
                let filt = FaultFilter::new(&zero_words, capped_total);
                test_run(&mut scope, seed, profile, Some(filt), &mut trial_cap)?
            };
            trials += 1;
            if fails_zero {
                let mut minimal_faults = [None; MAX_SHRUNK_FAULTS];
                let m_len = rec_len.min(MAX_SHRUNK_FAULTS);
                for (dst, &src) in minimal_faults.iter_mut().zip(trial_cap.iter()).take(m_len) {
                    *dst = Some(src);
                }
                return Ok(Some(ShrinkResult {
                    seed,
                    initial_fault_count: capped_total,
                    minimal_fault_count: 0,
                    trials_executed: trials,
                    minimal_faults,
                    minimal_len: m_len,
                }));
            }
        }

        // Zeller `ddmin`: partition active ordinal list into `n = 2, 4, ...` chunks, testing complements!
        let mut active_list = [0u16; MAX_SHRINK_WORDS * 64];
        let mut active_cnt = collect_set_bits(&active_words, capped_total, &mut active_list);
        let mut chunks = 2usize;

        while active_cnt >= 1 && chunks <= active_cnt && trials < max_trials {
            let mut reduced = false;

            // Step A: Try ONLY a single chunk (huge jump when a single fault suffices!).
            if chunks >= 2 {
                let cur_chunks = chunks;
                for c_idx in 0..cur_chunks {
                    if trials >= max_trials {
                        break;
                    }
                    let lo = (c_idx * active_cnt) / cur_chunks;
                    let hi = ((c_idx + 1) * active_cnt) / cur_chunks;
                    if lo >= hi {
                        continue;
                    }
                    let mut cand_words = [0u64; MAX_SHRINK_WORDS];
                    for &ord in active_list.get(lo..hi).unwrap_or(&[]) {
                        set_bit(&mut cand_words, u32::from(ord), true);
                    }
                    let mut trial_cap = captured;
                    let (still_fails, _, rec_len) = {
                        let mut scope = scratch.scope();
                        let filt = FaultFilter::new(&cand_words, capped_total);
                        test_run(&mut scope, seed, profile, Some(filt), &mut trial_cap)?
                    };
                    trials += 1;
                    if still_fails {
                        active_words = cand_words;
                        captured = trial_cap;
                        let _ = rec_len;
                        active_cnt =
                            collect_set_bits(&active_words, capped_total, &mut active_list);
                        chunks = 2;
                        reduced = true;
                        break;
                    }
                }
            }
            if reduced {
                continue;
            }

            // Step B: Try complement of each chunk (dropping `1/chunks` of remaining faults).
            let cur_chunks = chunks;
            for c_idx in 0..cur_chunks {
                if trials >= max_trials {
                    break;
                }
                let lo = (c_idx * active_cnt) / cur_chunks;
                let hi = ((c_idx + 1) * active_cnt) / cur_chunks;
                if lo >= hi {
                    continue;
                }
                let mut cand_words = active_words;
                for &ord in active_list.get(lo..hi).unwrap_or(&[]) {
                    set_bit(&mut cand_words, u32::from(ord), false);
                }
                let mut trial_cap = captured;
                let (still_fails, _, _) = {
                    let mut scope = scratch.scope();
                    let filt = FaultFilter::new(&cand_words, capped_total);
                    test_run(&mut scope, seed, profile, Some(filt), &mut trial_cap)?
                };
                trials += 1;
                if still_fails {
                    active_words = cand_words;
                    captured = trial_cap;
                    active_cnt = collect_set_bits(&active_words, capped_total, &mut active_list);
                    chunks = (chunks - 1).max(2);
                    reduced = true;
                    break;
                }
            }

            if !reduced {
                if chunks >= active_cnt {
                    break;
                }
                chunks = (chunks * 2).min(active_cnt);
            }
        }

        // Final replay under the minimized mask to verify reproduction and capture minimal trace.
        let (final_failed, _, final_rec_len) = {
            let mut scope = scratch.scope();
            let filt = FaultFilter::new(&active_words, capped_total);
            test_run(&mut scope, seed, profile, Some(filt), &mut captured)?
        };
        let _ = Align::PAGE_4K;

        let (eff_count, eff_len, src_slice) = if final_failed {
            (
                active_cnt as u32,
                final_rec_len.min(MAX_SHRUNK_FAULTS),
                &captured,
            )
        } else {
            (
                cand_total,
                init_rec_len.min(MAX_SHRUNK_FAULTS),
                &init_captured,
            )
        };

        let mut minimal_faults = [None; MAX_SHRUNK_FAULTS];
        for (dst, &src) in minimal_faults
            .iter_mut()
            .zip(src_slice.iter())
            .take(eff_len)
        {
            *dst = Some(src);
        }

        Ok(Some(ShrinkResult {
            seed,
            initial_fault_count: cand_total,
            minimal_fault_count: eff_count,
            trials_executed: trials,
            minimal_faults,
            minimal_len: eff_len,
        }))
    }
}

#[inline]
fn set_bit(words: &mut [u64; MAX_SHRINK_WORDS], ord: u32, val: bool) {
    let wi = (ord as usize) >> 6;
    let mask = 1u64 << (ord & 63);
    if let Some(w) = words.get_mut(wi) {
        if val {
            *w |= mask;
        } else {
            *w &= !mask;
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
fn collect_set_bits(
    words: &[u64; MAX_SHRINK_WORDS],
    limit: u32,
    out: &mut [u16; MAX_SHRINK_WORDS * 64],
) -> usize {
    let mut len = 0usize;
    for ord in 0..limit {
        let wi = (ord as usize) >> 6;
        let mask = 1u64 << (ord & 63);
        if words.get(wi).is_some_and(|&w| (w & mask) != 0)
            && let Some(dst) = out.get_mut(len)
        {
            *dst = ord as u16;
            len += 1;
        }
    }
    len
}
