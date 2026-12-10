#![forbid(unsafe_code)]

use carbyne_alloc::{Arena, Scratch};

pub const MAX_EXPLORE_DEPTH: usize = 256;

#[derive(Debug, Clone, Copy)]
struct ChoiceFrame {
    chosen: u8,
    arity: u8,
}

/// Per-execution nondeterministic branch selector driven by [`ScheduleExplorer`] (Proof S5).
#[derive(Debug)]
pub struct ExploreCursor<'c> {
    stack: &'c mut [ChoiceFrame; MAX_EXPLORE_DEPTH],
    prefix_len: usize,
    cur_depth: usize,
    effective_len: usize,
    depth_truncated: bool,
}

impl ExploreCursor<'_> {
    /// Chooses one branch in `0..arity` (`arity >= 1`).
    ///
    /// Replays predetermined choices along the current DFS prefix and records `(0, arity)` at
    /// newly discovered decision points so the tree walker systematically explores `1..arity` next!
    #[must_use]
    pub fn choose(&mut self, arity: u8) -> u8 {
        if arity <= 1 {
            return 0;
        }

        let d = self.cur_depth;
        if d >= MAX_EXPLORE_DEPTH {
            self.depth_truncated = true;
            return 0;
        }

        self.cur_depth = d + 1;
        if d < self.prefix_len {
            return self.stack.get(d).map_or(0, |f| f.chosen.min(arity - 1));
        }

        if let Some(slot) = self.stack.get_mut(d) {
            *slot = ChoiceFrame { chosen: 0, arity };
        }

        if self.cur_depth > self.effective_len {
            self.effective_len = self.cur_depth;
        }

        0
    }

    /// Convenience binary fork (`false`, then `true`).
    #[must_use]
    #[inline]
    pub fn fork_bool(&mut self) -> bool {
        self.choose(2) != 0
    }
}

/// Summary of an exhaustive bounded DFS schedule exploration (Proof S5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExploreSummary {
    pub interleavings_explored: u64,
    pub max_depth_reached: usize,
    pub exhausted_all: bool,
}

/// Exhaustive bounded DFS schedule & race explorer (`carbyne::sim::ScheduleExplorer`).
///
/// Systematically enumerates *100% of reachable nondeterministic interleavings* (up to
/// `MAX_EXPLORE_DEPTH` and `max_interleavings`) for critical runtime/protocol state machines.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScheduleExplorer;

impl ScheduleExplorer {
    pub fn explore_all<E, F>(
        scratch: &mut Scratch<'_>,
        max_interleavings: u64,
        mut scenario: F,
    ) -> Result<ExploreSummary, E>
    where
        F: FnMut(&mut Arena<'_>, &mut ExploreCursor<'_>) -> Result<(), E>,
    {
        let mut stack = [ChoiceFrame {
            chosen: 0,
            arity: 1,
        }; MAX_EXPLORE_DEPTH];

        let mut prefix_len = 0usize;
        let mut runs = 0u64;
        let mut max_depth = 0usize;
        let mut any_truncated = false;

        while runs < max_interleavings {
            let (used_len, truncated) = {
                let mut scope = scratch.scope();
                let mut cursor = ExploreCursor {
                    stack: &mut stack,
                    prefix_len,
                    cur_depth: 0,
                    effective_len: prefix_len,
                    depth_truncated: false,
                };

                scenario(&mut scope, &mut cursor)?;
                (
                    cursor.effective_len.min(cursor.cur_depth),
                    cursor.depth_truncated,
                )
            };

            any_truncated |= truncated;
            runs = runs.wrapping_add(1);
            if used_len > max_depth {
                max_depth = used_len;
            }

            // Backtrack from deepest active decision point with `chosen + 1 < arity`.
            let mut next_prefix = None;
            let mut d = used_len;
            while d > 0 {
                d -= 1;
                if let Some(frame) = stack.get_mut(d)
                    && frame.chosen + 1 < frame.arity
                {
                    frame.chosen += 1;
                    next_prefix = Some(d + 1);
                    break;
                }
            }

            if let Some(np) = next_prefix {
                prefix_len = np;
            } else {
                return Ok(ExploreSummary {
                    interleavings_explored: runs,
                    max_depth_reached: max_depth,
                    exhausted_all: !any_truncated,
                });
            }
        }

        Ok(ExploreSummary {
            interleavings_explored: runs,
            max_depth_reached: max_depth,
            exhausted_all: false,
        })
    }
}
