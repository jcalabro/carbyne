#![forbid(unsafe_code)]

use core::fmt;

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::FullError;
use carbyne_time::{Duration, Instant, TimerToken, TimerWheel, TimerWheelError};

/// 64-bit ABA-safe handle identifying a scheduled discrete event in an [`EventWheel`].
pub type EventToken = TimerToken;

/// Discrete-event simulation wheel (`1 ns` Level-0 buckets) built directly atop
/// [`carbyne_time::TimerWheel`].
///
/// Preserves exact `(at_ns, insertion_order)` FIFO total ordering with `O(1)` bitmask `tzcnt`
/// dispatch, `O(1)` ABA-safe cancel, zero sorting, and zero heap allocations.
pub struct EventWheel<'a, E> {
    wheel: TimerWheel<'a, E>,
    total_pushed: u64,
    total_popped: u64,
}

impl<E> fmt::Debug for EventWheel<'_, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventWheel")
            .field("wheel", &self.wheel)
            .field("total_pushed", &self.total_pushed)
            .field("total_popped", &self.total_popped)
            .finish()
    }
}

impl<'a, E: Copy> EventWheel<'a, E> {
    /// Carves an [`EventWheel`] for up to `capacity` concurrent events from `arena`.
    pub fn new_in(
        arena: &mut Arena<'a>,
        capacity: u32,
        initial_ns: u64,
        sentinel: E,
    ) -> Result<Self, AllocError> {
        let wheel = TimerWheel::new_with_payload_in(
            arena,
            capacity,
            Duration::from_nanos(1),
            Instant::from_nanos(initial_ns),
            sentinel,
        )
        .map_err(|e| match e {
            TimerWheelError::Alloc(a) => a,
            TimerWheelError::ZeroTick => AllocError::LayoutOverflow,
        })?;

        Ok(Self {
            wheel,
            total_pushed: 0,
            total_popped: 0,
        })
    }

    #[must_use]
    #[inline]
    pub const fn now_ns(&self) -> u64 {
        self.wheel.now().as_nanos()
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> u32 {
        self.wheel.len()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.wheel.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.wheel.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn total_pushed(&self) -> u64 {
        self.total_pushed
    }

    #[must_use]
    #[inline]
    pub const fn total_popped(&self) -> u64 {
        self.total_popped
    }

    /// Schedules `payload` at `max(at_ns, self.now_ns())` in `O(1)` time.
    #[inline]
    pub fn push(&mut self, at_ns: u64, payload: E) -> Result<EventToken, FullError<E>> {
        let target = Instant::from_nanos(at_ns.max(self.now_ns()));
        match self.wheel.schedule_with(target, payload) {
            Ok(tok) => {
                self.total_pushed = self.total_pushed.wrapping_add(1);
                Ok(tok)
            }
            Err(_) => Err(FullError(payload)),
        }
    }

    /// Cancels `token` in `O(1)` if it is still queued, returning its `(at_ns, payload)`.
    #[inline]
    pub fn cancel(&mut self, token: EventToken) -> Option<(u64, E)> {
        self.wheel
            .cancel_take(token)
            .map(|(dl, payload)| (dl.as_nanos(), payload))
    }

    /// Cancels all queued events satisfying `pred`, returning the number of removed events.
    #[inline]
    pub fn cancel_matching<F>(&mut self, mut pred: F) -> usize
    where
        F: FnMut(u64, &E) -> bool,
    {
        self.wheel
            .cancel_matching(|dl, payload| pred(dl.as_nanos(), payload))
    }

    /// Pops the earliest scheduled `(at_ns, payload)` event in `O(1)` amortized time,
    /// advancing `now_ns()` monotonically to `at_ns` (leaves `now_ns()` unchanged when empty).
    #[inline]
    pub fn pop_next(&mut self) -> Option<(u64, E)> {
        let (dl, payload) = self.wheel.pop_next()?;
        self.total_popped = self.total_popped.wrapping_add(1);
        Some((dl.as_nanos(), payload))
    }

    /// Pops the earliest scheduled event with `at_ns <= limit_ns`.
    ///
    /// If no event has `at_ns <= limit_ns`, monotonically advances `now_ns()` to
    /// `max(now_ns(), limit_ns)` and returns `None`.
    #[inline]
    pub fn pop_up_to(&mut self, limit_ns: u64) -> Option<(u64, E)> {
        let (dl, payload) = self.wheel.pop_up_to(Instant::from_nanos(limit_ns))?;
        self.total_popped = self.total_popped.wrapping_add(1);
        Some((dl.as_nanos(), payload))
    }

    /// Peeks at the FIFO head event scheduled at the exact current `self.now_ns()` without popping.
    #[must_use]
    #[inline]
    pub fn peek_at_now(&self) -> Option<&E> {
        self.wheel.peek_at_now()
    }

    /// Returns the exact timestamp of the next scheduled event without popping it.
    #[must_use]
    #[inline]
    pub fn peek_next_ns(&self) -> Option<u64> {
        self.wheel.next_expiry().map(Instant::as_nanos)
    }
}
