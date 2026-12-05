//! Zero-`libc` Linux `futex(2)` and `futex_waitv(2)` (`futex2`) synchronization primitives,
//! with zero-`libc` Miri weak-memory concurrency support under `#[cfg(miri)]`.

use core::fmt;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(not(miri))]
use super::arch;
use crate::Errno;
use crate::alloc::Zeroable;
use crate::time::Duration;

#[cfg(not(miri))]
const CLOCK_REALTIME_ID: usize = 0;
#[cfg(not(miri))]
const CLOCK_MONOTONIC_ID: usize = 1;

#[cfg(not(miri))]
const FUTEX_WAIT: usize = 0;
#[cfg(not(miri))]
const FUTEX_WAKE: usize = 1;
#[cfg(not(miri))]
const FUTEX_PRIVATE_FLAG: usize = 128;
#[cfg(not(miri))]
const FUTEX_WAIT_PRIVATE: usize = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;
#[cfg(not(miri))]
const FUTEX_WAKE_PRIVATE: usize = FUTEX_WAKE | FUTEX_PRIVATE_FLAG;

/// `FUTEX_32 | FUTEX_PRIVATE_FLAG` flag word required by `struct futex_waitv` (`futex2` UAPI).
pub const FUTEX_WAITV_U32_PRIVATE: u32 = 2 | 128;

/// Maximum `waiters` slice length accepted by Linux `futex_waitv(2)` (`FUTEX_WAITV_MAX = 128`).
pub const FUTEX_WAITV_MAX: usize = 128;

#[repr(C)]
struct FutexTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const _: () = {
    assert!(size_of::<FutexTimespec>() == 16);
    assert!(align_of::<FutexTimespec>() == 8);
};

/// Linux 5.16+ `struct futex_waitv` (`24` bytes, 8-byte aligned) for batch multi-futex waiting.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FutexWaitv {
    pub val: u64,
    pub uaddr: u64,
    pub flags: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<FutexWaitv>() == 24);
    assert!(align_of::<FutexWaitv>() == 8);
};

impl FutexWaitv {
    /// Constructs a process-private 32-bit `FutexWaitv` entry watching `word` for `expected`.
    #[must_use]
    #[inline]
    pub fn private_u32(word: &FutexWord, expected: u32) -> Self {
        Self {
            val: u64::from(expected),
            uaddr: ptr::from_ref(&word.0).addr() as u64,
            flags: FUTEX_WAITV_U32_PRIVATE,
            reserved: 0,
        }
    }
}

/// 32-bit atomic word supporting kernel `futex` wait/wake operations (`#[repr(transparent)]`).
#[repr(transparent)]
pub struct FutexWord(AtomicU32);

// SAFETY: `FutexWord` is `#[repr(transparent)]` over `AtomicU32`, for which all-zero is valid (`0u32`).
#[allow(unsafe_code)]
unsafe impl Zeroable for FutexWord {}

impl fmt::Debug for FutexWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FutexWord")
            .field(&self.0.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for FutexWord {
    #[inline]
    fn default() -> Self {
        Self::new(0)
    }
}

impl FutexWord {
    #[must_use]
    #[inline]
    pub const fn new(val: u32) -> Self {
        Self(AtomicU32::new(val))
    }

    #[must_use]
    #[inline]
    pub const fn as_atomic(&self) -> &AtomicU32 {
        &self.0
    }

    #[must_use]
    #[inline]
    pub fn load(&self, order: Ordering) -> u32 {
        self.0.load(order)
    }

    #[inline]
    pub fn store(&self, val: u32, order: Ordering) {
        self.0.store(val, order);
    }

    #[inline]
    pub fn swap(&self, val: u32, order: Ordering) -> u32 {
        self.0.swap(val, order)
    }

    #[inline]
    pub fn fetch_add(&self, val: u32, order: Ordering) -> u32 {
        self.0.fetch_add(val, order)
    }

    #[inline]
    pub fn fetch_or(&self, val: u32, order: Ordering) -> u32 {
        self.0.fetch_or(val, order)
    }

    #[inline]
    pub fn compare_exchange(
        &self,
        current: u32,
        new: u32,
        success: Ordering,
        failure: Ordering,
    ) -> Result<u32, u32> {
        self.0.compare_exchange(current, new, success, failure)
    }

    /// Blocks in the kernel if `self == expected` (`FUTEX_WAIT_PRIVATE`), or until `timeout` elapses.
    /// Returns `Ok(())` on wakeup, `Err(Errno::EAGAIN)` if `self != expected`, or `Err(Errno::ETIMEDOUT)`.
    #[inline]
    pub fn wait(&self, expected: u32, timeout: Option<Duration>) -> Result<(), Errno> {
        raw_futex_wait(&self.0, expected, timeout, true)
    }

    /// Blocks using a shared (non-`FUTEX_PRIVATE_FLAG`) futex key.
    ///
    /// Required when waiting on a kernel `CLONE_CHILD_CLEARTID` address because Linux's
    /// `mm_release()` issues `do_futex(clear_child_tid, FUTEX_WAKE, 1, ...)` without
    /// `FUTEX_PRIVATE_FLAG`.
    #[cfg(not(miri))]
    #[inline]
    pub(crate) fn wait_kernel_cleartid(
        &self,
        expected: u32,
        timeout: Option<Duration>,
    ) -> Result<(), Errno> {
        raw_futex_wait(&self.0, expected, timeout, false)
    }

    /// Wakes at most `1` thread parked in [`Self::wait`] (`FUTEX_WAKE_PRIVATE`).
    #[inline]
    pub fn wake_one(&self) -> Result<usize, Errno> {
        raw_futex_wake(&self.0, 1)
    }

    /// Wakes all threads parked in [`Self::wait`] (`FUTEX_WAKE_PRIVATE` with `i32::MAX`).
    #[inline]
    pub fn wake_all(&self) -> Result<usize, Errno> {
        raw_futex_wake(&self.0, i32::MAX.cast_unsigned())
    }
}

#[cfg(not(miri))]
#[inline]
fn duration_to_timespec(d: Duration) -> FutexTimespec {
    let nanos = d.as_nanos();
    let secs = i64::try_from(nanos / 1_000_000_000).unwrap_or(i64::MAX);
    let subsec = i64::try_from(nanos % 1_000_000_000).unwrap_or(0);
    FutexTimespec {
        tv_sec: secs,
        tv_nsec: subsec,
    }
}

#[cfg(miri)]
static MIRI_FUTEX_EPOCH: AtomicU32 = AtomicU32::new(0);

#[allow(unsafe_code)]
fn raw_futex_wait(
    word: &AtomicU32,
    expected: u32,
    timeout: Option<Duration>,
    private: bool,
) -> Result<(), Errno> {
    #[cfg(not(miri))]
    {
        let op = if private {
            FUTEX_WAIT_PRIVATE
        } else {
            FUTEX_WAIT
        };
        let ts = timeout.map(duration_to_timespec);
        let ts_ptr = ts
            .as_ref()
            .map_or(ptr::null(), |t| ptr::from_ref(t).cast::<u8>());
        // SAFETY: `word` is a valid 4-byte aligned `AtomicU32` and `ts_ptr` is null or valid for 16B.
        let ret = unsafe {
            arch::syscall_futex(
                ptr::from_ref(word).cast::<u32>(),
                op,
                expected,
                ts_ptr,
                ptr::null(),
                0,
            )
        };
        super::decode(ret).map(|_| ())
    }

    #[cfg(miri)]
    {
        let _ = private;
        unsafe extern "C" {
            fn sched_yield() -> i32;
        }

        let start_epoch = MIRI_FUTEX_EPOCH.load(Ordering::Relaxed);
        // Use `Ordering::Relaxed` so Miri's C++20 weak-memory checker flags any missing fences in callers.
        if word.load(Ordering::Relaxed) != expected {
            return Err(Errno::EAGAIN);
        }
        if let Some(d) = timeout {
            if d.is_zero() {
                return Err(Errno::ETIMEDOUT);
            }
            for _ in 0..4 {
                // SAFETY: Cooperative yield into Miri's thread scheduler.
                let _ = unsafe { sched_yield() };
                if word.load(Ordering::Relaxed) != expected
                    || MIRI_FUTEX_EPOCH.load(Ordering::Relaxed) != start_epoch
                {
                    return Ok(());
                }
            }
            return Err(Errno::ETIMEDOUT);
        }
        while word.load(Ordering::Relaxed) == expected
            && MIRI_FUTEX_EPOCH.load(Ordering::Relaxed) == start_epoch
        {
            // SAFETY: Cooperative yield into Miri's thread scheduler.
            let _ = unsafe { sched_yield() };
        }
        Ok(())
    }
}

#[allow(unsafe_code)]
fn raw_futex_wake(word: &AtomicU32, count: u32) -> Result<usize, Errno> {
    #[cfg(not(miri))]
    {
        // SAFETY: `word` is a valid 4-byte aligned `AtomicU32`.
        let ret = unsafe {
            arch::syscall_futex(
                ptr::from_ref(word).cast::<u32>(),
                FUTEX_WAKE_PRIVATE,
                count,
                ptr::null(),
                ptr::null(),
                0,
            )
        };
        super::decode(ret)
    }

    #[cfg(miri)]
    {
        let _ = (word, count);
        let _ = MIRI_FUTEX_EPOCH.fetch_add(1, Ordering::Relaxed);
        Ok(1)
    }
}

/// Waits on up to `128` `FutexWaitv` entries simultaneously via Linux 5.16+ `futex_waitv(2)` (`futex2`),
/// returning the slice index of the woken futex (or `Err(Errno::EAGAIN)` if any entry mismatched).
#[allow(unsafe_code)]
pub fn futex_waitv(waiters: &[FutexWaitv], timeout: Option<Duration>) -> Result<usize, Errno> {
    if waiters.is_empty() || waiters.len() > FUTEX_WAITV_MAX {
        return Err(Errno::EINVAL);
    }

    #[cfg(not(miri))]
    {
        let abs_ts = if let Some(rel) = timeout {
            let now_ns = super::monotonic_nanos()?;
            let deadline_ns = now_ns.saturating_add(rel.as_nanos());
            Some(FutexTimespec {
                tv_sec: i64::try_from(deadline_ns / 1_000_000_000).unwrap_or(i64::MAX),
                tv_nsec: i64::try_from(deadline_ns % 1_000_000_000).unwrap_or(0),
            })
        } else {
            None
        };

        // Linux `kernel/futex/syscalls.c` rejects non-zero `clockid` when `timeout == NULL`.
        let (ts_ptr, clock_id) = abs_ts
            .as_ref()
            .map_or((ptr::null(), CLOCK_REALTIME_ID), |ts| {
                (ptr::from_ref(ts).cast::<u8>(), CLOCK_MONOTONIC_ID)
            });

        // SAFETY: `waiters` is a valid slice of `FutexWaitv` (`1..=128` items) with intact provenance;
        // Note: `futex_waitv` reads `uaddr` integers from `waiters`, so callers keep the referenced
        // `FutexWord`s alive across this call.
        let ret = unsafe {
            arch::syscall_futex_waitv(
                waiters.as_ptr().cast::<u8>(),
                waiters.len(),
                0,
                ts_ptr,
                clock_id,
            )
        };
        super::decode(ret)
    }

    #[cfg(miri)]
    {
        let _ = timeout;
        Err(Errno::ENOSYS)
    }
}

/// Reusable, allocation-free multi-thread rendezvous barrier backed by two `FutexWord`s.
pub struct FutexBarrier {
    arrived: FutexWord,
    generation: FutexWord,
    party_count: u32,
}

impl fmt::Debug for FutexBarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FutexBarrier")
            .field("party_count", &self.party_count)
            .field("arrived", &self.arrived.load(Ordering::Relaxed))
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish()
    }
}

impl FutexBarrier {
    #[must_use]
    #[inline]
    pub const fn new(party_count: u32) -> Self {
        Self {
            arrived: FutexWord::new(0),
            generation: FutexWord::new(0),
            party_count: if party_count == 0 { 1 } else { party_count },
        }
    }

    /// Blocks until all `party_count` threads reach this barrier; returns `true` for exactly one
    /// leader thread per generation.
    pub fn wait(&self) -> bool {
        if self.party_count <= 1 {
            return true;
        }
        let cur_gen = self.generation.load(Ordering::Acquire);
        let prev = self.arrived.fetch_add(1, Ordering::AcqRel);
        if prev.wrapping_add(1) == self.party_count {
            self.arrived.store(0, Ordering::Release);
            let _ = self.generation.fetch_add(1, Ordering::Release);
            let _ = self.generation.wake_all();
            return true;
        }
        while self.generation.load(Ordering::Acquire) == cur_gen {
            let _ = self.generation.wait(cur_gen, None);
        }
        false
    }

    /// Advances the barrier on behalf of `count` parties that aborted before spawning so already
    /// spawned peers never deadlock waiting for unspawned threads.
    pub fn arrive_aborted(&self, count: u32) {
        if count == 0 || self.party_count <= 1 {
            return;
        }
        for _ in 0..count {
            let prev = self.arrived.fetch_add(1, Ordering::AcqRel);
            if prev.wrapping_add(1) == self.party_count {
                self.arrived.store(0, Ordering::Release);
                let _ = self.generation.fetch_add(1, Ordering::Release);
                let _ = self.generation.wake_all();
            }
        }
    }
}
