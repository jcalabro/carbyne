use super::MAX_THREADS;

/// Vector clock with one logical timestamp per thread. Zero means "nothing seen".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Clock([u16; MAX_THREADS]);

impl Clock {
    pub(super) const ZERO: Self = Self([0; MAX_THREADS]);

    pub(super) const fn get(&self, thread: usize) -> u16 {
        self.0[thread]
    }

    pub(super) const fn set(&mut self, thread: usize, value: u16) {
        self.0[thread] = value;
    }

    /// Advances `thread`'s own entry and returns the new timestamp.
    pub(super) const fn tick(&mut self, thread: usize) -> u16 {
        self.0[thread] += 1;
        self.0[thread]
    }

    pub(super) fn join(&mut self, other: &Self) {
        for (mine, theirs) in self.0.iter_mut().zip(other.0) {
            *mine = (*mine).max(theirs);
        }
    }

    /// True if some timestamp recorded in `self` is covered by `seen`.
    pub(super) fn any_within(&self, seen: &Self) -> bool {
        self.0
            .iter()
            .zip(seen.0)
            .any(|(&mine, theirs)| mine != 0 && mine <= theirs)
    }
}
