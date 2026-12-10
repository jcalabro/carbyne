//! Hook seam for `carbyne-sim`'s concurrency explorer.
//!
//! While no handler is installed, every wrapper in [`super::atomic`] and [`crate::os::wait`]
//! performs the real operation.

use core::cell::UnsafeCell;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::panic::Location;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use crate::OsError;

/// Kind of atomic access announced to [`ExploreHandler::begin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Load,
    Store,
    Swap,
    CompareExchange,
    FetchAdd,
    FetchSub,
    FetchAnd,
    FetchOr,
}

/// Value of an atomic: its integer bits, plus the pointer itself for `AtomicPtr` so a handler
/// can hand an earlier value back with its provenance intact.
#[derive(Debug, Clone, Copy)]
pub struct Word {
    pub bits: u64,
    pub ptr: *mut (),
}

// SAFETY: `Word` only carries the pointer between the atomic it was stored in and a later load
// of that same atomic; it is never dereferenced by a handler.
#[allow(unsafe_code)]
unsafe impl Send for Word {}
// SAFETY: See above.
#[allow(unsafe_code)]
unsafe impl Sync for Word {}

/// One atomic access.
#[derive(Debug, Clone, Copy)]
pub struct Access {
    pub addr: usize,
    pub op: Op,
    pub order: Ordering,
    /// Failure ordering of a compare-exchange; equal to `order` otherwise.
    pub failure: Ordering,
    pub loc: &'static Location<'static>,
}

/// Receives every hooked operation while installed by [`with_handler`].
///
/// An atomic access is two calls: [`Self::begin`], after which the caller performs the real
/// operation, then [`Self::load`] or [`Self::store`]. The handler must let only one thread run
/// between `begin` returning and the matching completion call.
pub trait ExploreHandler: Sync {
    /// Schedule point. Returns when the calling thread may perform `access`.
    fn begin(&self, access: Access);

    /// Completes a load or a failed compare-exchange. `current` is the value in memory; the
    /// return value is what the caller observes.
    fn load(&self, current: Word) -> Word;

    /// Completes a store or a successful read-modify-write.
    fn store(&self, old: Word, new: Word);

    fn fence(&self, order: Ordering, loc: &'static Location<'static>);

    fn spin(&self, loc: &'static Location<'static>);

    fn wait(
        &self,
        word: &AtomicU32,
        expected: u32,
        timeout_ns: Option<u64>,
        loc: &'static Location<'static>,
    ) -> Result<(), OsError>;

    /// Returns the number of waiters woken.
    fn wake(&self, addr: usize, all: bool, loc: &'static Location<'static>) -> usize;
}

type Erased = &'static (dyn ExploreHandler + 'static);

static ACTIVE: AtomicPtr<Erased> = AtomicPtr::new(ptr::null_mut());

/// Threads currently holding a [`Hook`].
static IN_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Borrow of the installed handler. [`with_handler`] does not return while one exists.
pub(crate) struct Hook(Erased);

impl Deref for Hook {
    type Target = dyn ExploreHandler;

    fn deref(&self) -> &Self::Target {
        self.0
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        let _ = IN_HOOK.fetch_sub(1, Ordering::SeqCst);
    }
}

#[inline]
pub(crate) fn active() -> Option<Hook> {
    if ACTIVE.load(Ordering::Relaxed).is_null() {
        return None;
    }

    active_slow()
}

#[cold]
#[allow(unsafe_code)]
fn active_slow() -> Option<Hook> {
    // Announce ourselves before re-reading, so `with_handler` either sees the count or we see null.
    let _ = IN_HOOK.fetch_add(1, Ordering::SeqCst);
    let p = ACTIVE.load(Ordering::SeqCst);
    if p.is_null() {
        let _ = IN_HOOK.fetch_sub(1, Ordering::SeqCst);
        return None;
    }

    // SAFETY: `p` was installed by `with_handler`, which keeps its target alive until `IN_HOOK`
    // returns to zero after clearing `ACTIVE`.
    Some(Hook(unsafe { *p }))
}

fn fatal(msg: &[u8]) -> ! {
    let _ = crate::os::start::write_stderr_all(msg);
    crate::os::start::abort()
}

/// Installs `handler` while `f` runs. Only one handler can be installed at a time.
///
/// Returns once `f` has returned and no thread is still inside a hooked operation.
pub fn with_handler<R>(handler: &dyn ExploreHandler, f: impl FnOnce() -> R) -> R {
    let slot: &dyn ExploreHandler = handler;
    let erased = ptr::from_ref(&slot).cast::<Erased>().cast_mut();
    if ACTIVE
        .compare_exchange(ptr::null_mut(), erased, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        fatal(b"explore: a handler is already installed\n");
    }

    let res = f();

    ACTIVE.store(ptr::null_mut(), Ordering::SeqCst);
    while IN_HOOK.load(Ordering::SeqCst) != 0 {
        core::hint::spin_loop();
    }

    res
}

/// Exclusive cell for explorer state shared between threads that take turns.
///
/// It never waits: entering it while another thread is inside means the turn-taking is broken,
/// so the process is terminated.
pub struct ExploreCell<T> {
    busy: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `busy` admits one thread at a time, so `T` is only ever accessed exclusively.
#[allow(unsafe_code)]
unsafe impl<T: Send> Sync for ExploreCell<T> {}

impl<T> fmt::Debug for ExploreCell<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExploreCell").finish_non_exhaustive()
    }
}

impl<T> ExploreCell<T> {
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            busy: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn enter(&self) -> ExploreRef<'_, T> {
        if self.busy.swap(true, Ordering::Acquire) {
            fatal(b"explore: state entered by two threads at once\n");
        }

        ExploreRef { cell: self }
    }

    #[must_use]
    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}

/// Exclusive access to the contents of an [`ExploreCell`].
pub struct ExploreRef<'a, T> {
    cell: &'a ExploreCell<T>,
}

impl<T> fmt::Debug for ExploreRef<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExploreRef").finish_non_exhaustive()
    }
}

impl<T> Deref for ExploreRef<'_, T> {
    type Target = T;

    #[allow(unsafe_code)]
    fn deref(&self) -> &T {
        // SAFETY: `busy` is held by this guard.
        unsafe { &*self.cell.value.get() }
    }
}

impl<T> DerefMut for ExploreRef<'_, T> {
    #[allow(unsafe_code)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: `busy` is held by this guard.
        unsafe { &mut *self.cell.value.get() }
    }
}

impl<T> Drop for ExploreRef<'_, T> {
    fn drop(&mut self) {
        self.cell.busy.store(false, Ordering::Release);
    }
}
