//! Runtime hook table installed by `carbyne-sim`'s concurrency explorer.
//!
//! Outside an active exploration run, `ACTIVE_HOOKS` is null and all wrappers fall
//! directly through to `core::sync::atomic` and raw OS wait syscalls.

use core::cell::UnsafeCell;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::panic::Location;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32 as CoreAtomicU32, Ordering};

use crate::OsError;

/// Kind of atomic or synchronization operation reported to [`ExploreHooks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicOpKind {
    Load,
    Store,
    Swap,
    CompareExchange,
    FetchAdd,
    FetchSub,
    FetchAnd,
    FetchOr,
    Fence,
    SpinYield,
    WaitBlock,
    WaitWakeOne,
    WaitWakeAll,
}

impl AtomicOpKind {
    /// Returns `true` if this operation mutates the target atomic location.
    #[must_use]
    #[inline]
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::Store
                | Self::Swap
                | Self::CompareExchange
                | Self::FetchAdd
                | Self::FetchSub
                | Self::FetchAnd
                | Self::FetchOr
        )
    }

    /// Returns `true` if this operation is a read-modify-write.
    #[must_use]
    #[inline]
    pub const fn is_rmw(self) -> bool {
        matches!(
            self,
            Self::Swap
                | Self::CompareExchange
                | Self::FetchAdd
                | Self::FetchSub
                | Self::FetchAnd
                | Self::FetchOr
        )
    }

    /// Short display tag for failure transcripts.
    #[must_use]
    #[inline]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Load => "Load",
            Self::Store => "Store",
            Self::Swap => "Swap",
            Self::CompareExchange => "Cas",
            Self::FetchAdd => "FetchAdd",
            Self::FetchSub => "FetchSub",
            Self::FetchAnd => "FetchAnd",
            Self::FetchOr => "FetchOr",
            Self::Fence => "Fence",
            Self::SpinYield => "SpinYield",
            Self::WaitBlock => "WaitBlock",
            Self::WaitWakeOne => "WakeOne",
            Self::WaitWakeAll => "WakeAll",
        }
    }
}

/// Provenance-preserving `Send + Sync` wrapper around `*mut ()` for explorer store histories.
#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
pub struct SendPtr(pub *mut ());

impl SendPtr {
    pub const NULL: Self = Self(ptr::null_mut());
}

// SAFETY: `SendPtr` is stored inside the explorer's synchronized shadow table and only
// returned back to the original atomic pointer type when replaying a valid modification-order store.
#[allow(unsafe_code)]
unsafe impl Send for SendPtr {}
// SAFETY: See above.
#[allow(unsafe_code)]
unsafe impl Sync for SendPtr {}

/// Optional weak-memory value override returned by [`ExploreHooks::after_load`].
#[derive(Debug, Clone, Copy)]
pub struct LoadOverride {
    /// `Some(v)` if RC11 weak-memory exploration selected an older store value `v`.
    pub val: Option<u64>,
    /// Pointer with preserved provenance for `AtomicPtr` loads when `val.is_some()`.
    pub ptr: *mut (),
}

impl LoadOverride {
    pub const NONE: Self = Self {
        val: None,
        ptr: ptr::null_mut(),
    };
}

/// Hook called immediately after a store or RMW completes.
pub type AfterWriteFn = fn(
    ctx: *const (),
    addr: usize,
    kind: AtomicOpKind,
    ordering: Ordering,
    fail_ordering: Ordering,
    old_val: u64,
    new_val: u64,
    new_ptr: *mut (),
    succeeded: bool,
    loc: &'static Location<'static>,
);

/// Hook called on `os::wait::wait_on_u32`.
pub type OnWaitFn = fn(
    ctx: *const (),
    addr: &CoreAtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
    loc: &'static Location<'static>,
) -> Result<(), OsError>;

/// Callback table installed during an active concurrency-exploration run.
#[derive(Debug, Clone, Copy)]
pub struct ExploreHooks {
    pub ctx: *const (),
    /// Invoked immediately before an atomic operation executes (scheduler yield point).
    pub before_op: fn(
        ctx: *const (),
        addr: usize,
        kind: AtomicOpKind,
        ordering: Ordering,
        loc: &'static Location<'static>,
    ),
    /// Invoked immediately after an atomic load reads `actual_val` from hardware.
    /// Returns [`LoadOverride::NONE`] to keep `actual_val`, or an RC11 stale-store override.
    pub after_load: fn(
        ctx: *const (),
        addr: usize,
        ordering: Ordering,
        actual_val: u64,
        actual_ptr: *mut (),
        loc: &'static Location<'static>,
    ) -> LoadOverride,
    /// Invoked immediately after a store or RMW completes.
    pub after_write: AfterWriteFn,
    /// Invoked on `fence(ordering)`.
    pub on_fence: fn(ctx: *const (), ordering: Ordering, loc: &'static Location<'static>),
    /// Invoked on `spin_loop()`.
    pub on_spin: fn(ctx: *const (), loc: &'static Location<'static>),
    /// Invoked on `os::wait::wait_on_u32`.
    pub on_wait: OnWaitFn,
    /// Invoked on `os::wait::wake_one` / `wake_all`.
    pub on_wake:
        fn(ctx: *const (), addr: usize, all: bool, loc: &'static Location<'static>) -> usize,
}

// SAFETY: `ExploreHooks` is installed exclusively while the owning explorer is live and only
// accessed by registered explorer threads synchronized through the explorer's baton.
#[allow(unsafe_code)]
unsafe impl Send for ExploreHooks {}
// SAFETY: See above.
#[allow(unsafe_code)]
unsafe impl Sync for ExploreHooks {}

static ACTIVE_HOOKS: AtomicPtr<ExploreHooks> = AtomicPtr::new(ptr::null_mut());

/// Installs `hooks` as the active global explorer table, returning the previous pointer.
///
/// # Safety
///
/// `hooks` (if non-null) must point to a valid [`ExploreHooks`] and its `ctx` must remain valid
/// until [`uninstall_hooks`] restores the previous pointer and all worker threads have exited.
#[allow(unsafe_code)]
pub unsafe fn install_hooks(hooks: *const ExploreHooks) -> *const ExploreHooks {
    ACTIVE_HOOKS
        .swap(hooks.cast_mut(), Ordering::SeqCst)
        .cast_const()
}

/// Restores a previously saved hooks pointer (typically `ptr::null()`).
///
/// # Safety
///
/// `prev` must be null or a valid pointer previously returned by [`install_hooks`].
#[allow(unsafe_code)]
pub unsafe fn uninstall_hooks(prev: *const ExploreHooks) {
    ACTIVE_HOOKS.store(prev.cast_mut(), Ordering::SeqCst);
}

#[inline]
#[allow(unsafe_code)]
pub(crate) fn active_hooks() -> Option<&'static ExploreHooks> {
    let p = ACTIVE_HOOKS.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: Installed via `install_hooks` and kept alive until after all workers join.
        Some(unsafe { &*p })
    }
}

/// Safe trait implemented by `carbyne-sim`'s concurrency explorer so `carbyne-sim` remains
/// `#![forbid(unsafe_code)]`.
pub trait ExploreHandler: Sync {
    fn before_op(
        &self,
        addr: usize,
        kind: AtomicOpKind,
        ordering: Ordering,
        loc: &'static Location<'static>,
    );

    fn after_load(
        &self,
        addr: usize,
        ordering: Ordering,
        actual_val: u64,
        actual_ptr: *mut (),
        loc: &'static Location<'static>,
    ) -> LoadOverride;

    #[allow(clippy::too_many_arguments)]
    fn after_write(
        &self,
        addr: usize,
        kind: AtomicOpKind,
        ordering: Ordering,
        fail_ordering: Ordering,
        old_val: u64,
        new_val: u64,
        new_ptr: *mut (),
        succeeded: bool,
        loc: &'static Location<'static>,
    );

    fn on_fence(&self, ordering: Ordering, loc: &'static Location<'static>);

    fn on_spin(&self, loc: &'static Location<'static>);

    fn on_wait(
        &self,
        addr: &CoreAtomicU32,
        expected: u32,
        timeout_ns: Option<u64>,
        loc: &'static Location<'static>,
    ) -> Result<(), OsError>;

    fn on_wake(&self, addr: usize, all: bool, loc: &'static Location<'static>) -> usize;
}

#[allow(unsafe_code)]
fn trampoline_before_op<H: ExploreHandler>(
    ctx: *const (),
    addr: usize,
    kind: AtomicOpKind,
    ordering: Ordering,
    loc: &'static Location<'static>,
) {
    // SAFETY: `ctx` points to a live `H` for the duration of `with_explore_handler`.
    let h = unsafe { &*ctx.cast::<H>() };
    h.before_op(addr, kind, ordering, loc);
}

#[allow(unsafe_code)]
fn trampoline_after_load<H: ExploreHandler>(
    ctx: *const (),
    addr: usize,
    ordering: Ordering,
    actual_val: u64,
    actual_ptr: *mut (),
    loc: &'static Location<'static>,
) -> LoadOverride {
    // SAFETY: `ctx` points to a live `H` for the duration of `with_explore_handler`.
    let h = unsafe { &*ctx.cast::<H>() };
    h.after_load(addr, ordering, actual_val, actual_ptr, loc)
}

#[allow(unsafe_code, clippy::too_many_arguments)]
fn trampoline_after_write<H: ExploreHandler>(
    ctx: *const (),
    addr: usize,
    kind: AtomicOpKind,
    ordering: Ordering,
    fail_ordering: Ordering,
    old_val: u64,
    new_val: u64,
    new_ptr: *mut (),
    succeeded: bool,
    loc: &'static Location<'static>,
) {
    // SAFETY: `ctx` points to a live `H` for the duration of `with_explore_handler`.
    let h = unsafe { &*ctx.cast::<H>() };
    h.after_write(
        addr,
        kind,
        ordering,
        fail_ordering,
        old_val,
        new_val,
        new_ptr,
        succeeded,
        loc,
    );
}

#[allow(unsafe_code)]
fn trampoline_on_fence<H: ExploreHandler>(
    ctx: *const (),
    ordering: Ordering,
    loc: &'static Location<'static>,
) {
    // SAFETY: `ctx` points to a live `H` for the duration of `with_explore_handler`.
    let h = unsafe { &*ctx.cast::<H>() };
    h.on_fence(ordering, loc);
}

#[allow(unsafe_code)]
fn trampoline_on_spin<H: ExploreHandler>(ctx: *const (), loc: &'static Location<'static>) {
    // SAFETY: `ctx` points to a live `H` for the duration of `with_explore_handler`.
    let h = unsafe { &*ctx.cast::<H>() };
    h.on_spin(loc);
}

#[allow(unsafe_code)]
fn trampoline_on_wait<H: ExploreHandler>(
    ctx: *const (),
    addr: &CoreAtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
    loc: &'static Location<'static>,
) -> Result<(), OsError> {
    // SAFETY: `ctx` points to a live `H` for the duration of `with_explore_handler`.
    let h = unsafe { &*ctx.cast::<H>() };
    h.on_wait(addr, expected, timeout_ns, loc)
}

#[allow(unsafe_code)]
fn trampoline_on_wake<H: ExploreHandler>(
    ctx: *const (),
    addr: usize,
    all: bool,
    loc: &'static Location<'static>,
) -> usize {
    // SAFETY: `ctx` points to a live `H` for the duration of `with_explore_handler`.
    let h = unsafe { &*ctx.cast::<H>() };
    h.on_wake(addr, all, loc)
}

struct HookGuard {
    prev: *const ExploreHooks,
}

impl Drop for HookGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: Restores the previous hook pointer saved in `with_explore_handler`.
        unsafe {
            uninstall_hooks(self.prev);
        }
    }
}

/// Installs `handler` for the lexical scope of `f`, restoring the previous hooks on return.
///
/// Caller must join all spawned worker threads before `f` returns.
#[allow(unsafe_code)]
pub fn with_explore_handler<H: ExploreHandler, R>(handler: &H, f: impl FnOnce() -> R) -> R {
    let hooks = ExploreHooks {
        ctx: ptr::from_ref(handler).cast::<()>(),
        before_op: trampoline_before_op::<H>,
        after_load: trampoline_after_load::<H>,
        after_write: trampoline_after_write::<H>,
        on_fence: trampoline_on_fence::<H>,
        on_spin: trampoline_on_spin::<H>,
        on_wait: trampoline_on_wait::<H>,
        on_wake: trampoline_on_wake::<H>,
    };
    // SAFETY: `hooks` and `handler` stay pinned on the stack until `guard` drops after `f` returns.
    let prev = unsafe { install_hooks(&raw const hooks) };
    let _guard = HookGuard { prev };
    f()
}

/// Minimal `no_std` spin-lock for explorer state, bypassing explorer atomic hooks.
pub struct ExploreLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `ExploreLock<T>` serializes all mutable access to `T` via `Acquire`/`Release` lock.
#[allow(unsafe_code)]
unsafe impl<T: Send> Sync for ExploreLock<T> {}
// SAFETY: Moving `ExploreLock<T>` requires exclusive ownership.
#[allow(unsafe_code)]
unsafe impl<T: Send> Send for ExploreLock<T> {}

impl<T: fmt::Debug> fmt::Debug for ExploreLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExploreLock").finish_non_exhaustive()
    }
}

impl<T> ExploreLock<T> {
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> ExploreGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        ExploreGuard { lock: self }
    }
}

/// RAII guard for [`ExploreLock`].
pub struct ExploreGuard<'a, T> {
    lock: &'a ExploreLock<T>,
}

impl<T: fmt::Debug> fmt::Debug for ExploreGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<T> Deref for ExploreGuard<'_, T> {
    type Target = T;

    #[allow(unsafe_code)]
    fn deref(&self) -> &Self::Target {
        // SAFETY: `self` holds exclusive `Acquire` ownership of `self.lock`.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for ExploreGuard<'_, T> {
    #[allow(unsafe_code)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `self` holds exclusive `Acquire` ownership of `self.lock`.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for ExploreGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}
