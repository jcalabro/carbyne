//! The choices made in the current execution, and the depth-first walk over the alternatives.

pub(super) const NO_ENTRY: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
pub(super) enum Branch {
    /// Which thread ran. `backtrack` holds the threads worth trying here, `done` those tried.
    Thread {
        enabled: u8,
        backtrack: u8,
        done: u8,
        chosen: u8,
    },
    /// Which of `arity` alternatives was taken (a stale read, or which waiter a wake picks).
    Value { arity: u8, chosen: u8 },
}

impl Branch {
    pub(super) const EMPTY: Self = Self::Value {
        arity: 0,
        chosen: 0,
    };

    pub(super) const fn chosen(self) -> u8 {
        match self {
            Self::Thread { chosen, .. } | Self::Value { chosen, .. } => chosen,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathError {
    /// More branches than `max_branches`.
    Full,
    /// The execution reached a different branch than the one recorded at this position.
    Diverged,
}

#[derive(Debug)]
pub(super) struct Path<'a> {
    branches: &'a mut [Branch],
    len: usize,
    cursor: usize,
}

impl<'a> Path<'a> {
    pub(super) const fn new(branches: &'a mut [Branch]) -> Self {
        Self {
            branches,
            len: 0,
            cursor: 0,
        }
    }

    /// Starts a new execution that follows the recorded branches again.
    pub(super) const fn restart(&mut self) {
        self.cursor = 0;
    }

    pub(super) const fn clear(&mut self) {
        self.len = 0;
        self.cursor = 0;
    }

    /// True once the execution has followed every recorded branch.
    pub(super) const fn at_end(&self) -> bool {
        self.cursor == self.len
    }

    pub(super) fn branches(&self) -> &[Branch] {
        &self.branches[..self.len]
    }

    fn next(&mut self, new: impl FnOnce() -> Branch) -> Result<(Branch, u32), PathError> {
        let at = self.cursor;
        if at == self.len {
            let slot = self.branches.get_mut(at).ok_or(PathError::Full)?;
            *slot = new();
            self.len += 1;
        }
        self.cursor += 1;
        let entry = u32::try_from(at).map_err(|_| PathError::Full)?;
        Ok((self.branches[at], entry))
    }

    /// Scheduling choice among `enabled`. On the first visit `first` gives the thread to run
    /// and the initial backtrack set. Returns the thread and the index of this branch.
    pub(super) fn thread(
        &mut self,
        enabled: u8,
        first: impl FnOnce() -> (u8, u8),
    ) -> Result<(u8, u32), PathError> {
        let (branch, entry) = self.next(|| {
            let (chosen, backtrack) = first();
            Branch::Thread {
                enabled,
                backtrack,
                done: 0,
                chosen,
            }
        })?;
        match branch {
            Branch::Thread {
                enabled: recorded,
                chosen,
                ..
            } if recorded == enabled => Ok((chosen, entry)),
            _ => Err(PathError::Diverged),
        }
    }

    /// Choice among `arity` alternatives. On the first visit `first` gives the one to take.
    pub(super) fn value(&mut self, arity: u8, first: impl FnOnce() -> u8) -> Result<u8, PathError> {
        let (branch, _) = self.next(|| Branch::Value {
            arity,
            chosen: first(),
        })?;
        match branch {
            Branch::Value {
                arity: recorded,
                chosen,
            } if recorded == arity => Ok(chosen),
            _ => Err(PathError::Diverged),
        }
    }

    /// Requests that `thread` be tried at branch `entry`. If it could not run there, every
    /// thread that could is tried instead.
    pub(super) const fn backtrack(&mut self, entry: u32, thread: usize) {
        if let Branch::Thread {
            enabled, backtrack, ..
        } = &mut self.branches[entry as usize]
        {
            let bit = 1u8 << thread;
            *backtrack |= if *enabled & bit == 0 { *enabled } else { bit };
        }
    }

    /// Moves to the next unexplored path. Returns `false` when there is none.
    pub(super) const fn advance(&mut self) -> bool {
        while let Some(last) = self.len.checked_sub(1) {
            match &mut self.branches[last] {
                Branch::Thread {
                    backtrack,
                    done,
                    chosen,
                    ..
                } => {
                    *done |= 1 << *chosen;
                    let rest = *backtrack & !*done;
                    if rest != 0 {
                        // `rest` is a non-zero `u8`, so this is below 8.
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            *chosen = rest.trailing_zeros() as u8;
                        }
                        return true;
                    }
                }
                Branch::Value { arity, chosen } => {
                    if *chosen + 1 < *arity {
                        *chosen += 1;
                        return true;
                    }
                }
            }
            self.len = last;
        }
        false
    }
}
