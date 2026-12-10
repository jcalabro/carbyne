#[cfg(feature = "explore")]
use core::panic::Location;
#[cfg(feature = "explore")]
use core::ptr;
use core::sync::atomic::{AtomicU32 as CoreAtomicU32, Ordering};

use crate::error::{ErrorKind, OsError};
use crate::imp::active;
use crate::sync::atomic::AtomicU32;
#[cfg(feature = "explore")]
use crate::sync::explore::active_hooks;

/// Direct OS futex/ulock wait bypassing concurrency-explorer hooks (for internal runtime/explorer use).
#[inline]
pub fn raw_wait_on_u32(
    addr: &CoreAtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
) -> Result<(), OsError> {
    if addr.load(Ordering::Acquire) != expected {
        return Ok(());
    }

    if timeout_ns == Some(0) {
        return Err(OsError::from_carbyne(ErrorKind::TimedOut));
    }

    active::wait_on_u32(addr, expected, timeout_ns)
}

/// Direct OS wake of at most one waiter bypassing concurrency-explorer hooks.
#[inline]
pub fn raw_wake_one(addr: &CoreAtomicU32) -> Result<usize, OsError> {
    active::wake_one(addr)
}

/// Direct OS wake of all waiters bypassing concurrency-explorer hooks.
#[inline]
pub fn raw_wake_all(addr: &CoreAtomicU32) -> Result<usize, OsError> {
    active::wake_all(addr)
}

/// Blocks the calling thread while `*addr == expected`, optionally waking after `timeout_ns`.
///
/// - Returns `Ok(())` on wakeup or if `*addr != expected` (spurious wakeups are possible;
///   callers must re-check their predicate in a loop).
/// - Returns `Err(e)` with `e.kind() == ErrorKind::TimedOut` if `timeout_ns` expires.
/// - Handles `timeout_ns == Some(0)` in user space without calling the kernel.
#[inline]
#[track_caller]
pub fn wait_on_u32(
    addr: &CoreAtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
) -> Result<(), OsError> {
    #[cfg(feature = "explore")]
    if let Some(h) = active_hooks() {
        return (h.on_wait)(h.ctx, addr, expected, timeout_ns, Location::caller());
    }

    raw_wait_on_u32(addr, expected, timeout_ns)
}

/// Wakes at most one waiter blocked on `addr`, returning the number of threads woken (`0` or `1`).
#[inline]
#[track_caller]
pub fn wake_one(addr: &CoreAtomicU32) -> Result<usize, OsError> {
    #[cfg(feature = "explore")]
    if let Some(h) = active_hooks() {
        let woken = (h.on_wake)(h.ctx, ptr::from_ref(addr).addr(), false, Location::caller());
        return Ok(woken);
    }

    raw_wake_one(addr)
}

/// Wakes all waiters blocked on `addr`, returning the number of threads woken.
#[inline]
#[track_caller]
pub fn wake_all(addr: &CoreAtomicU32) -> Result<usize, OsError> {
    #[cfg(feature = "explore")]
    if let Some(h) = active_hooks() {
        let woken = (h.on_wake)(h.ctx, ptr::from_ref(addr).addr(), true, Location::caller());
        return Ok(woken);
    }

    raw_wake_all(addr)
}

/// Portable reusable multi-thread barrier built on [`wait_on_u32`] and [`wake_all`].
#[repr(C, align(64))]
#[derive(Debug)]
pub struct WaitBarrier {
    expected: u32,
    arrived: AtomicU32,
    generation: AtomicU32,
}

impl WaitBarrier {
    #[must_use]
    pub const fn new(expected: u32) -> Self {
        Self {
            expected,
            arrived: AtomicU32::new(0),
            generation: AtomicU32::new(0),
        }
    }

    /// Blocks until `expected` threads reach the barrier. Returns `true` for the single leader
    /// thread that completed the generation.
    pub fn wait(&self) -> bool {
        if self.expected <= 1 {
            return true;
        }

        let epoch = self.generation.load(Ordering::Acquire);
        let prev = self.arrived.fetch_add(1, Ordering::AcqRel);

        if prev + 1 == self.expected {
            self.arrived.store(0, Ordering::Release);
            self.generation
                .store(epoch.wrapping_add(1), Ordering::Release);
            let _ = wake_all(self.generation.as_raw());
            true
        } else {
            while self.generation.load(Ordering::Acquire) == epoch {
                let _ = wait_on_u32(self.generation.as_raw(), epoch, None);
            }

            false
        }
    }

    /// Credits `missing_parties` unspawned participants so any threads already blocked inside
    /// [`Self::wait`] wake cleanly during aborted startup.
    pub fn arrive_aborted(&self, missing_parties: u32) {
        if missing_parties == 0 || self.expected <= 1 {
            return;
        }

        let epoch = self.generation.load(Ordering::Acquire);
        let prev = self.arrived.fetch_add(missing_parties, Ordering::AcqRel);
        if prev.saturating_add(missing_parties) >= self.expected {
            self.arrived.store(0, Ordering::Release);
            self.generation
                .store(epoch.wrapping_add(1), Ordering::Release);
            let _ = wake_all(self.generation.as_raw());
        }
    }
}
