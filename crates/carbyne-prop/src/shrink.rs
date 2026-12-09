/// Generates progressively simpler values for shrinking a failing test input.
pub trait Shrink: Copy {
    /// Returns the `step`-th simpler candidate (`0, 1, 2, ...`), or `None` when exhausted.
    fn shrink_step(&self, step: u32) -> Option<Self>;
}

const fn shrink_unsigned(val: u64, step: u32) -> Option<u64> {
    if val == 0 {
        return None;
    }
    match step {
        0 => Some(0),
        1 if val > 1 => Some(val / 2),
        2 if val > 2 => {
            let q = val / 4;
            let delta = if q > 1 { q } else { 1 };
            Some(val - delta)
        }
        3 if val > 1 => Some(val - 1),
        _ => None,
    }
}

const fn shrink_signed(val: i64, step: u32) -> Option<i64> {
    if val == 0 {
        return None;
    }
    if val > 0 {
        match step {
            0 => Some(0),
            1 if val > 1 => Some(val / 2),
            2 if val > 1 => Some(val - 1),
            _ => None,
        }
    } else {
        match step {
            0 => Some(0),
            1 => match val.checked_neg() {
                Some(pos) => Some(pos),
                None => Some(i64::MAX),
            },
            2 if val < -1 => Some(val / 2),
            3 if val < -1 => Some(val + 1),
            _ => None,
        }
    }
}

impl Shrink for bool {
    fn shrink_step(&self, step: u32) -> Option<Self> {
        if *self && step == 0 {
            Some(false)
        } else {
            None
        }
    }
}

impl Shrink for u8 {
    #[allow(clippy::cast_possible_truncation)]
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_unsigned(u64::from(*self), step).map(|v| v as Self)
    }
}

impl Shrink for u16 {
    #[allow(clippy::cast_possible_truncation)]
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_unsigned(u64::from(*self), step).map(|v| v as Self)
    }
}

impl Shrink for u32 {
    #[allow(clippy::cast_possible_truncation)]
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_unsigned(u64::from(*self), step).map(|v| v as Self)
    }
}

impl Shrink for u64 {
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_unsigned(*self, step)
    }
}

impl Shrink for usize {
    #[allow(clippy::cast_possible_truncation)]
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_unsigned(*self as u64, step).map(|v| v as Self)
    }
}

impl Shrink for i8 {
    #[allow(clippy::cast_possible_truncation)]
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_signed(i64::from(*self), step).map(|v| v as Self)
    }
}

impl Shrink for i16 {
    #[allow(clippy::cast_possible_truncation)]
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_signed(i64::from(*self), step).map(|v| v as Self)
    }
}

impl Shrink for i32 {
    #[allow(clippy::cast_possible_truncation)]
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_signed(i64::from(*self), step).map(|v| v as Self)
    }
}

impl Shrink for i64 {
    fn shrink_step(&self, step: u32) -> Option<Self> {
        shrink_signed(*self, step)
    }
}

impl<T: Shrink> Shrink for Option<T> {
    fn shrink_step(&self, step: u32) -> Option<Self> {
        let inner = (*self)?;
        if step == 0 {
            Some(None)
        } else {
            inner.shrink_step(step - 1).map(Some)
        }
    }
}

impl<A: Shrink, B: Shrink> Shrink for (A, B) {
    fn shrink_step(&self, step: u32) -> Option<Self> {
        let half = step / 2;
        if step.is_multiple_of(2) {
            self.0
                .shrink_step(half)
                .map(|a| (a, self.1))
                .or_else(|| self.1.shrink_step(half).map(|b| (self.0, b)))
        } else {
            self.1
                .shrink_step(half)
                .map(|b| (self.0, b))
                .or_else(|| self.0.shrink_step(half).map(|a| (a, self.1)))
        }
    }
}

impl<A: Shrink, B: Shrink, C: Shrink> Shrink for (A, B, C) {
    fn shrink_step(&self, step: u32) -> Option<Self> {
        let slot = step % 3;
        let sub = step / 3;
        match slot {
            0 => self.0.shrink_step(sub).map(|a| (a, self.1, self.2)),
            1 => self.1.shrink_step(sub).map(|b| (self.0, b, self.2)),
            _ => self.2.shrink_step(sub).map(|c| (self.0, self.1, c)),
        }
    }
}

/// Shrinks a single failing value `initial` via greedy descent up to `budget` trials.
///
/// Returns `(minimal_value, last_error, trials_executed)`.
pub fn shrink_value<T, E, F>(initial: T, initial_err: E, budget: u32, mut check: F) -> (T, E, u32)
where
    T: Shrink,
    F: FnMut(T) -> Result<(), E>,
{
    let mut best = initial;
    let mut best_err = initial_err;
    let mut trials = 0u32;

    while trials < budget {
        let mut improved = false;
        let mut step = 0u32;
        while trials < budget {
            let Some(cand) = best.shrink_step(step) else {
                break;
            };
            step += 1;
            trials += 1;
            if let Err(err) = check(cand) {
                best = cand;
                best_err = err;
                improved = true;
                break;
            }
        }
        if !improved {
            break;
        }
    }

    (best, best_err, trials)
}

/// Summary of shrinking a failing operation sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqShrinkOutcome<E> {
    pub initial_len: usize,
    pub minimal_len: usize,
    pub trials: u32,
    pub error: E,
}

/// Shrinks a failing operation sequence `ops[..initial_len]` in place using Zeller `ddmin`.
///
/// `scratch` must be at least `initial_len` elements long. On return, `ops[..outcome.minimal_len]`
/// holds the smallest failing subsequence found within `budget` trials.
pub fn shrink_seq<Op, E, F>(
    ops: &mut [Op],
    scratch: &mut [Op],
    initial_len: usize,
    initial_err: E,
    budget: u32,
    run: F,
) -> SeqShrinkOutcome<E>
where
    Op: Copy,
    F: FnMut(&[Op]) -> Result<(), E>,
{
    shrink_seq_with_simplify(
        ops,
        scratch,
        initial_len,
        initial_err,
        budget,
        run,
        |_, _| None,
    )
}

/// Shrinks a failing operation sequence via `ddmin` and then simplifies individual operations.
pub fn shrink_seq_with_simplify<Op, E, F, S>(
    ops: &mut [Op],
    scratch: &mut [Op],
    initial_len: usize,
    initial_err: E,
    budget: u32,
    mut run: F,
    mut simplify: S,
) -> SeqShrinkOutcome<E>
where
    Op: Copy,
    F: FnMut(&[Op]) -> Result<(), E>,
    S: FnMut(&Op, u32) -> Option<Op>,
{
    let mut len = initial_len.min(ops.len()).min(scratch.len());
    let mut best_err = initial_err;
    let mut trials = 0u32;

    if len > 0 && trials < budget {
        trials += 1;
        if let Err(err) = run(&[]) {
            return SeqShrinkOutcome {
                initial_len,
                minimal_len: 0,
                trials,
                error: err,
            };
        }
    }

    // Phase 1: Zeller ddmin chunk deletion.
    let mut granularity = 2usize;
    while len > 1 && trials < budget {
        let mut reduced = false;
        let chunks = granularity.min(len);
        let chunk_size = len.div_ceil(chunks);

        let mut chunk_idx = 0usize;
        while chunk_idx < chunks && trials < budget {
            let start = chunk_idx * chunk_size;
            if start >= len {
                break;
            }
            let end = (start + chunk_size).min(len);
            let cand_len = len - (end - start);

            scratch[..start].copy_from_slice(&ops[..start]);
            scratch[start..cand_len].copy_from_slice(&ops[end..len]);

            trials += 1;
            if let Err(err) = run(&scratch[..cand_len]) {
                ops[..cand_len].copy_from_slice(&scratch[..cand_len]);
                len = cand_len;
                best_err = err;
                granularity = (granularity - 1).max(2);
                reduced = true;
                break;
            }
            chunk_idx += 1;
        }

        if !reduced {
            if granularity < len {
                granularity = (granularity * 2).min(len);
            } else {
                break;
            }
        }
    }

    // Phase 2: per-element simplification.
    let mut idx = 0usize;
    while idx < len && trials < budget {
        let mut step = 0u32;
        while trials < budget {
            let orig = ops[idx];
            let Some(cand) = simplify(&orig, step) else {
                break;
            };
            step += 1;
            ops[idx] = cand;
            trials += 1;
            if let Err(err) = run(&ops[..len]) {
                best_err = err;
                step = 0;
            } else {
                ops[idx] = orig;
            }
        }
        idx += 1;
    }

    SeqShrinkOutcome {
        initial_len,
        minimal_len: len,
        trials,
        error: best_err,
    }
}
