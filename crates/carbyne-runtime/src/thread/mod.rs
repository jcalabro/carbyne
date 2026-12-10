//! Zero-heap OS threads over explicit guard-paged [`ThreadStack`]s (`clone3` on Linux,
//! `pthread_create` + `pthread_attr_setstack` at `QOS_CLASS_USER_INITIATED` on Darwin, and
//! transparent Miri thread support).
//!
//! Invariants:
//! 1. **Explicit Stack Ownership:** Every thread executes on an explicitly provided [`ThreadStack`]
//!    surrounded by `PROT_NONE` hardware guard pages (`0` implicit allocations, deterministic
//!    `SIGSEGV` trap on stack overflow). Both `stack_base` and `stack_size` are multiples of the
//!    OS page size (`4 KiB` on Linux, `16 KiB` on Darwin arm64).
//! 2. **Zero UAF / Zero Detached Leaks:** Dropping a [`JoinHandle`] or [`ScopeJoinHandle`]
//!    synchronously joins the underlying OS thread before unmapping or releasing its
//!    [`ThreadStack`], and [`scope`] tracks an intrusive stack list so even `core::mem::forget`
//!    on a [`ScopeJoinHandle`] joins every child thread before `'scope` borrows end.

use carbyne_sys::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering, fence};
use core::cell::UnsafeCell;
use core::fmt;
use core::marker::PhantomData;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::{self, NonNull};

use carbyne_alloc::{
    Align, GuardPolicy, HugePagePolicy, MapConfig, MapError, MemoryMap, PrefaultPolicy,
};
use carbyne_sys::OsError;
use carbyne_sys::os::thread::{OsThreadHandle, ThreadStart};

use crate::platform::{PlatformThreadAffinity, apply_thread_affinity};

#[cfg(feature = "explore")]
mod pool;

#[cfg(feature = "explore")]
pub use pool::{Pool, with_pool};

/// Minimum usable downward-growing stack capacity (`16 KiB`, matching Darwin `PTHREAD_STACK_MIN`)
/// after carving the top page-aligned control region.
pub const MIN_THREAD_STACK_BYTES: usize = 16 * 1024;

/// Default worker thread stack size (`256 KiB` usable + leading/trailing `PROT_NONE` guard pages).
pub const DEFAULT_THREAD_STACK_BYTES: usize = 256 * 1024;

const STATE_RUNNING: u32 = 0;
const STATE_FINISHED_OK: u32 = 1;
const STATE_AFFINITY_ERR: u32 = 2;

/// Errors returned when spawning or joining an OS thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadError {
    /// Stack reservation was smaller than [`MIN_THREAD_STACK_BYTES`] plus a page-aligned control frame.
    StackTooSmall,

    /// Provided [`MemoryMap`] lacked leading/trailing `PROT_NONE` guard pages.
    MissingGuardPages,

    /// Underlying OS thread spawn call failed.
    Spawn(OsError),

    /// Strict CPU affinity pinning failed on child startup (Linux).
    Affinity(OsError),
}

impl fmt::Display for ThreadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StackTooSmall => f.write_str("thread stack smaller than minimum size"),
            Self::MissingGuardPages => f.write_str("thread stack MemoryMap lacks guard pages"),
            Self::Spawn(e) => write!(f, "thread spawn failed: {e}"),
            Self::Affinity(e) => write!(f, "thread CPU affinity pinning failed: {e}"),
        }
    }
}

impl core::error::Error for ThreadError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Spawn(e) | Self::Affinity(e) => Some(e),
            Self::StackTooSmall | Self::MissingGuardPages => None,
        }
    }
}

/// Explicit configuration for spawning a thread onto a [`ThreadStack`].
///
/// Linux-only CPU affinity methods (`pinned`, `with_affinity`) are exposed via `crate::platform`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadConfig {
    pub(crate) affinity: PlatformThreadAffinity,
}

impl Default for ThreadConfig {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadConfig {
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            affinity: PlatformThreadAffinity::none(),
        }
    }
}

/// Guard-paged, pre-faulted thread stack backed by an explicit [`MemoryMap`].
///
/// Can be reused across sequential threads via [`JoinHandle::join_into_stack`] with zero `mmap`
/// or `munmap` syscalls.
pub struct ThreadStack {
    map: MemoryMap,
}

impl fmt::Debug for ThreadStack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThreadStack")
            .field("capacity", &self.map.capacity())
            .field("page_size", &self.map.page_size())
            .finish()
    }
}

impl ThreadStack {
    /// Maps a pre-faulted stack of at least `usable_bytes` (`>= 16 KiB`) plus one full OS page
    /// for the page-aligned control block, surrounded by `1` base page of `PROT_NONE` guard space
    /// at both ends.
    pub fn new(usable_bytes: usize, page_size: usize) -> Result<Self, MapError> {
        let ctrl_reserve = page_size.max(4096);
        let requested = usable_bytes
            .max(MIN_THREAD_STACK_BYTES)
            .saturating_add(ctrl_reserve);
        let cfg = MapConfig {
            page_size,
            min_align: Align::PAGE_4K,
            guard: GuardPolicy::Pages(1),
            huge_pages: HugePagePolicy::None,
            prefault: PrefaultPolicy::PopulateWrite,
            lock_in_ram: false,
            exclude_core_dump: false,
        };

        let map = MemoryMap::with_config(requested, cfg)?;
        Ok(Self { map })
    }

    /// Wraps a caller-configured [`MemoryMap`] (`capacity >= 16 KiB + page_size` with
    /// `GuardPolicy::Pages(>= 1)`) as a `ThreadStack`.
    pub const fn from_memory_map(map: MemoryMap) -> Result<Self, (ThreadError, MemoryMap)> {
        if !map.has_guard_pages() {
            return Err((ThreadError::MissingGuardPages, map));
        }

        if map.capacity() < MIN_THREAD_STACK_BYTES.saturating_add(map.page_size()) {
            return Err((ThreadError::StackTooSmall, map));
        }

        Ok(Self { map })
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.map.capacity()
    }

    #[must_use]
    #[inline]
    pub fn into_memory_map(self) -> MemoryMap {
        self.map
    }
}

#[repr(C, align(64))]
struct StackCommon {
    tid_slot: AtomicU32,
    state: AtomicU32,
    join_done: AtomicU32,
    join_started: AtomicBool,
    harvested: AtomicBool,
    affinity: PlatformThreadAffinity,
    affinity_err: UnsafeCell<Option<OsError>>,
    os_handle: UnsafeCell<Option<OsThreadHandle>>,
    start: ThreadStart,
    next_scoped: AtomicPtr<Self>,
    next_drained: AtomicPtr<Self>,
    drop_unharvested_fn: unsafe fn(*mut Self),
}

/// Single-slot cross-thread transfer cell synchronized externally by OS thread spawn/join.
#[repr(transparent)]
struct TransferCell<T>(UnsafeCell<MaybeUninit<T>>);

impl<T> TransferCell<T> {
    const fn uninit() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }

    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(MaybeUninit::new(val)))
    }

    #[inline]
    #[allow(unsafe_code)]
    const unsafe fn write(&self, val: T) {
        // SAFETY: Caller guarantees exclusive uninitialized access.
        unsafe {
            ptr::write(self.0.get(), MaybeUninit::new(val));
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    const unsafe fn take(&self) -> T {
        // SAFETY: Caller guarantees exclusive ownership of an initialized `T` read once.
        unsafe { ptr::read(self.0.get().cast::<T>()) }
    }

    #[inline]
    #[allow(unsafe_code)]
    unsafe fn drop_in_place(&self) {
        // SAFETY: Caller guarantees exclusive ownership of an initialized `T` dropped once.
        unsafe {
            ptr::drop_in_place(self.0.get().cast::<T>());
        }
    }
}

#[repr(C)]
struct ThreadOutputFrame<T> {
    common: StackCommon,
    output: TransferCell<T>,
}

#[repr(C)]
struct ThreadControl<T, F> {
    frame: ThreadOutputFrame<T>,
    func: TransferCell<F>,
}

#[allow(unsafe_code)]
unsafe fn drop_unharvested_impl<T>(common_ptr: *mut StackCommon) {
    // SAFETY: `common_ptr` is the `#[repr(C)]` first field of `ThreadOutputFrame<T>`, and caller
    // invokes this exclusively after `join_os_thread` has established `Acquire` synchronization.
    let frame = unsafe { &*common_ptr.cast::<ThreadOutputFrame<T>>() };
    if frame.common.harvested.swap(true, Ordering::AcqRel) {
        return;
    }

    if frame.common.state.load(Ordering::Acquire) == STATE_FINISHED_OK {
        // SAFETY: Child initialized `output` before storing `STATE_FINISHED_OK` with `Release`.
        unsafe {
            frame.output.drop_in_place();
        }
    }
}

#[allow(unsafe_code)]
extern "C" fn raw_thread_entry<T, F>(ctrl_raw: *mut u8) -> i32
where
    F: FnOnce() -> T,
{
    let ctrl_ptr = ctrl_raw.cast::<ThreadControl<T, F>>();
    // SAFETY: `ctrl_ptr` lives in the dedicated top page-aligned region of `ThreadStack` above
    // initial `sp` and remains valid until `OsThreadHandle::join` completes.
    let ctrl = unsafe { &*ctrl_ptr };

    // Take `func` onto this thread's own stack immediately so `f` drops even if affinity fails.
    // SAFETY: Parent initialized `func` prior to `spawn_on_stack`.
    let func = unsafe { ctrl.func.take() };

    if let Err(err) = apply_thread_affinity(&ctrl.frame.common.affinity) {
        drop(func);
        // SAFETY: Exclusive write to `affinity_err` before `Release` store to `common.state`.
        unsafe {
            *ctrl.frame.common.affinity_err.get() = Some(err);
        }

        ctrl.frame
            .common
            .state
            .store(STATE_AFFINITY_ERR, Ordering::Release);
        fence(Ordering::SeqCst);
        return 1;
    }

    let out = func();
    // SAFETY: Exclusive write to `output` before `Release` store to `common.state`.
    unsafe {
        ctrl.frame.output.write(out);
    }

    ctrl.frame
        .common
        .state
        .store(STATE_FINISHED_OK, Ordering::Release);
    fence(Ordering::SeqCst);
    0
}

#[allow(unsafe_code)]
unsafe fn join_os_thread(common_ptr: *mut StackCommon) {
    // SAFETY: `common_ptr` points to a live `StackCommon` inside a joined/joining `ThreadStack`.
    let common = unsafe { &*common_ptr };

    if common.join_started.swap(true, Ordering::AcqRel) {
        while common.join_done.load(Ordering::Acquire) == 0 {
            let _ = carbyne_sys::os::wait::wait_on_u32(common.join_done.as_raw(), 0, None);
        }
    } else {
        // SAFETY: Single winner takes `os_handle` written before `spawn_into_stack_raw` returned.
        let handle_opt = unsafe { (*common.os_handle.get()).take() };
        if let Some(handle) = handle_opt {
            let _ = handle.join();
        }

        common.join_done.store(1, Ordering::Release);
        let _ = carbyne_sys::os::wait::wake_all(common.join_done.as_raw());
    }

    fence(Ordering::SeqCst);
    let _ = common.state.load(Ordering::Acquire);
}

#[allow(unsafe_code)]
unsafe fn harvest_result<T>(common_ptr: *mut StackCommon) -> Result<T, ThreadError> {
    // SAFETY: Caller keeps `ThreadStack` alive through harvest.
    unsafe {
        join_os_thread(common_ptr);
    }

    // SAFETY: `common_ptr` is the `#[repr(C)]` first field of `ThreadOutputFrame<T>` (`ThreadControl<T, F>`).
    let frame = unsafe { &*common_ptr.cast::<ThreadOutputFrame<T>>() };
    let already_harvested = frame.common.harvested.swap(true, Ordering::AcqRel);
    let st = frame.common.state.load(Ordering::Acquire);

    if st == STATE_AFFINITY_ERR {
        // SAFETY: Child wrote `affinity_err` before storing `STATE_AFFINITY_ERR` with `Release`.
        let err =
            unsafe { (*frame.common.affinity_err.get()).unwrap_or_else(OsError::invalid_input) };
        return Err(ThreadError::Affinity(err));
    }

    if already_harvested || st != STATE_FINISHED_OK {
        return Err(ThreadError::Spawn(OsError::invalid_input()));
    }

    // SAFETY: Single winner of `harvested.swap(true)` when `st == STATE_FINISHED_OK`.
    let val = unsafe { frame.output.take() };
    Ok(val)
}

#[allow(unsafe_code)]
unsafe fn join_and_drop_common(ptr: *mut StackCommon) {
    // SAFETY: Joins underlying thread and establishes `Acquire` synchronization.
    unsafe {
        join_os_thread(ptr);
    }

    // SAFETY: `ptr` points to live `StackCommon`.
    let drop_fn = unsafe { (*ptr).drop_unharvested_fn };
    // SAFETY: Drops unharvested `T` at most once after thread exit.
    unsafe {
        drop_fn(ptr);
    }
}

#[allow(unsafe_code)]
fn spawn_into_stack_raw<F, T>(
    stack: &mut ThreadStack,
    config: ThreadConfig,
    f: F,
) -> Result<NonNull<StackCommon>, (ThreadError, F)>
where
    F: FnOnce() -> T,
{
    let page_size = stack.map.page_size();
    let (usable_base, usable_len) = stack.map.raw_usable_region();
    let ctrl_size = size_of::<ThreadControl<T, F>>();
    // Align `ThreadControl` down to a full OS page boundary so both `stack_base` and
    // `stack_len = ctrl_addr - base_addr` are exact multiples of `page_size` (required by
    // Darwin `pthread_attr_setstack` on 16 KiB pages).
    let ctrl_align = align_of::<ThreadControl<T, F>>().max(page_size).max(64);

    let base_addr = usable_base.as_ptr().addr();
    let Some(end_addr) = base_addr.checked_add(usable_len) else {
        return Err((ThreadError::StackTooSmall, f));
    };

    let Some(unaligned_ctrl) = end_addr.checked_sub(ctrl_size) else {
        return Err((ThreadError::StackTooSmall, f));
    };

    let ctrl_addr = unaligned_ctrl & !(ctrl_align - 1);
    if ctrl_addr < base_addr {
        return Err((ThreadError::StackTooSmall, f));
    }

    let stack_len = ctrl_addr - base_addr;
    if stack_len < MIN_THREAD_STACK_BYTES || !stack_len.is_multiple_of(page_size) {
        return Err((ThreadError::StackTooSmall, f));
    }

    let ctrl_offset = ctrl_addr - base_addr;
    // SAFETY: `ctrl_offset + ctrl_size <= usable_len` and `ctrl_addr` is aligned to `ctrl_align`.
    let ctrl_nn = unsafe { usable_base.add(ctrl_offset) }.cast::<ThreadControl<T, F>>();
    let ctrl_ptr = ctrl_nn.as_ptr();

    // SAFETY: Exclusive write to `ctrl_ptr` before spawning child thread.
    unsafe {
        ptr::write(
            ctrl_ptr,
            ThreadControl {
                frame: ThreadOutputFrame {
                    common: StackCommon {
                        tid_slot: AtomicU32::new(0),
                        state: AtomicU32::new(STATE_RUNNING),
                        join_done: AtomicU32::new(0),
                        join_started: AtomicBool::new(false),
                        harvested: AtomicBool::new(false),
                        affinity: config.affinity,
                        affinity_err: UnsafeCell::new(None),
                        os_handle: UnsafeCell::new(None),
                        start: ThreadStart {
                            entry: raw_thread_entry::<T, F>,
                            arg: ctrl_ptr.cast::<u8>(),
                        },
                        next_scoped: AtomicPtr::new(ptr::null_mut()),
                        next_drained: AtomicPtr::new(ptr::null_mut()),
                        drop_unharvested_fn: drop_unharvested_impl::<T>,
                    },
                    output: TransferCell::uninit(),
                },
                func: TransferCell::new(f),
            },
        );
    }

    // SAFETY: `ctrl_ptr` was just initialized above.
    let ctrl = unsafe { &*ctrl_ptr };
    let common_nn = ctrl_nn.cast::<StackCommon>();

    // SAFETY: `[usable_base..usable_base + stack_len)` is page-aligned and disjoint from `ctrl_ptr`,
    // and both `tid_slot` and `start` live in `ctrl_ptr` until `OsThreadHandle::join` returns.
    let spawn_res = unsafe {
        carbyne_sys::os::thread::spawn_on_stack(
            usable_base.as_ptr(),
            stack_len,
            ctrl.frame.common.tid_slot.as_raw(),
            &raw const ctrl.frame.common.start,
        )
    };

    match spawn_res {
        Ok(handle) => {
            // SAFETY: Parent still holds exclusive access to `os_handle` before publishing `common_nn`.
            unsafe {
                *ctrl.frame.common.os_handle.get() = Some(handle);
            }

            Ok(common_nn)
        }
        Err(err) => {
            // Recover `f` intact so the caller never loses resources on spawn failure.
            // SAFETY: No child thread started, so `ctrl.func` holds initialized `f`.
            let recovered_f = unsafe { ctrl.func.take() };
            Err((ThreadError::Spawn(err), recovered_f))
        }
    }
}

/// Exploration-only: the join state of a thread that has exited, without the OS thread.
///
/// Lets a concurrency explorer race the join, harvest and drop paths that a
/// [`ScopeJoinHandle`], its siblings and the scope's exit guard run on a real thread.
#[cfg(feature = "explore")]
pub struct ExploreJoin<T> {
    frame: ThreadOutputFrame<T>,
}

// SAFETY: `output` is handed to exactly one caller by the `harvested` swap, which is the
// property under test; everything else in the frame is atomic.
#[cfg(feature = "explore")]
#[allow(unsafe_code)]
unsafe impl<T: Send> Sync for ExploreJoin<T> {}

#[cfg(feature = "explore")]
impl<T> fmt::Debug for ExploreJoin<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExploreJoin").finish_non_exhaustive()
    }
}

#[cfg(feature = "explore")]
impl<T> ExploreJoin<T> {
    #[must_use]
    pub fn finished(output: T) -> Self {
        Self {
            frame: ThreadOutputFrame {
                common: StackCommon {
                    tid_slot: AtomicU32::new(0),
                    state: AtomicU32::new(STATE_FINISHED_OK),
                    join_done: AtomicU32::new(0),
                    join_started: AtomicBool::new(false),
                    harvested: AtomicBool::new(false),
                    affinity: ThreadConfig::new().affinity,
                    affinity_err: UnsafeCell::new(None),
                    // No OS thread to join: `join_os_thread` skips straight to the handshake.
                    os_handle: UnsafeCell::new(None),
                    start: ThreadStart {
                        entry: raw_thread_entry::<T, fn() -> T>,
                        arg: ptr::null_mut(),
                    },
                    next_scoped: AtomicPtr::new(ptr::null_mut()),
                    next_drained: AtomicPtr::new(ptr::null_mut()),
                    drop_unharvested_fn: drop_unharvested_impl::<T>,
                },
                output: TransferCell::new(output),
            },
        }
    }

    const fn common(&self) -> *mut StackCommon {
        ptr::from_ref(&self.frame).cast_mut().cast::<StackCommon>()
    }

    /// What [`ScopeJoinHandle::join`] does.
    #[allow(unsafe_code)]
    pub fn join(&self) -> Result<T, ThreadError> {
        // SAFETY: `self.frame` is a live `ThreadOutputFrame<T>` whose thread has "exited".
        unsafe { harvest_result::<T>(self.common()) }
    }

    /// What dropping a join handle, or leaving the scope, does.
    #[allow(unsafe_code)]
    pub fn join_and_drop(&self) {
        // SAFETY: As in `join`.
        unsafe { join_and_drop_common(self.common()) }
    }
}

#[cfg(feature = "explore")]
impl<T> Drop for ExploreJoin<T> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: Drops `output` unless a caller already took or dropped it.
        unsafe { drop_unharvested_impl::<T>(self.common()) }
    }
}

/// Owned handle to a running `'static` thread and its [`ThreadStack`].
///
/// Dropping a `JoinHandle` without calling [`Self::join`] or [`Self::join_into_stack`]
/// synchronously waits for the thread to exit before unmapping its [`ThreadStack`].
#[must_use = "dropping JoinHandle immediately joins the spawned thread; bind it to a named variable or collect handles before joining"]
pub struct JoinHandle<T> {
    stack: ManuallyDrop<ThreadStack>,
    common: NonNull<StackCommon>,
    _marker: PhantomData<T>,
}

// SAFETY: `JoinHandle<T>` uniquely owns `ThreadStack` and transfers `T: Send` across threads.
#[allow(unsafe_code)]
unsafe impl<T: Send> Send for JoinHandle<T> {}

impl<T> fmt::Debug for JoinHandle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinHandle")
            .field("stack_capacity", &self.stack.capacity())
            .finish_non_exhaustive()
    }
}

impl<T> JoinHandle<T> {
    /// Linux kernel `TID` of the running thread (`0` if already exited or on Darwin).
    #[must_use]
    #[allow(unsafe_code)]
    pub fn tid(&self) -> u32 {
        // SAFETY: `self.common` lives inside `self.stack`.
        unsafe { self.common.as_ref().tid_slot.load(Ordering::Acquire) }
    }

    /// Waits for the thread to exit, returning `(Result<T, ThreadError>, ThreadStack)` so the
    /// pre-faulted [`ThreadStack`] can be reused immediately with zero OS syscalls.
    #[allow(unsafe_code)]
    pub fn join_into_stack(self) -> (Result<T, ThreadError>, ThreadStack) {
        let mut this = ManuallyDrop::new(self);
        // SAFETY: `this.common` is valid inside `this.stack` and harvested at most once.
        let res = unsafe { harvest_result::<T>(this.common.as_ptr()) };
        // SAFETY: `this` is `ManuallyDrop`, moving `stack` out once after OS thread exit.
        let stack = unsafe { ManuallyDrop::take(&mut this.stack) };
        (res, stack)
    }

    /// Waits for the thread to exit, unmaps its [`ThreadStack`], and returns its output.
    pub fn join(self) -> Result<T, ThreadError> {
        let (res, _stack) = self.join_into_stack();
        res
    }
}

impl<T> Drop for JoinHandle<T> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        let ptr = self.common.as_ptr();
        // SAFETY: Synchronously joins the OS thread and drops any unharvested `T` BEFORE
        // unmapping `self.stack`.
        unsafe {
            join_and_drop_common(ptr);
        }

        // SAFETY: OS thread has completely exited userspace; safe to unmap `self.stack`.
        unsafe {
            ManuallyDrop::drop(&mut self.stack);
        }
    }
}

/// Spawns a `'static` thread onto `stack` with `config`.
/// On failure, returns `(ThreadError, ThreadStack, F)` with zero leaked resources.
pub fn spawn<F, T>(
    mut stack: ThreadStack,
    config: ThreadConfig,
    f: F,
) -> Result<JoinHandle<T>, (ThreadError, ThreadStack, F)>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    match spawn_into_stack_raw(&mut stack, config, f) {
        Ok(common) => Ok(JoinHandle {
            stack: ManuallyDrop::new(stack),
            common,
            _marker: PhantomData,
        }),
        Err((err, recovered_f)) => Err((err, stack, recovered_f)),
    }
}

// ============================================================================
// Structured Non-`'static` Scoped Threads (`carbyne::thread::scope`)
// ============================================================================

struct ScopeData {
    head: AtomicPtr<StackCommon>,
}

struct ScopeDropGuard<'a> {
    data: &'a ScopeData,
}

impl Drop for ScopeDropGuard<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // Pass 1: Repeatedly drain `head` and wait for every thread to exit until quiescent.
        let mut all_joined: *mut StackCommon = ptr::null_mut();
        loop {
            let mut cur = self.data.head.swap(ptr::null_mut(), Ordering::AcqRel);
            if cur.is_null() {
                break;
            }

            while !cur.is_null() {
                // SAFETY: `cur` lives inside a `&'scope mut ThreadStack` that outlives `ScopeDropGuard`.
                let cur_ref = unsafe { &*cur };
                let next = cur_ref.next_scoped.load(Ordering::Relaxed);
                // SAFETY: Joins OS thread without touching `output` yet (a sibling scoped thread
                // might still be harvesting `cur` via `ScopeJoinHandle`).
                unsafe {
                    join_os_thread(cur);
                }

                cur_ref.next_drained.store(all_joined, Ordering::Relaxed);
                all_joined = cur;
                cur = next;
            }
        }

        // Pass 2: Now that 100% of threads in `'scope` have exited, drop any unharvested outputs
        // (e.g. handles passed to `core::mem::forget`).
        let mut node = all_joined;
        while !node.is_null() {
            // SAFETY: `node` remains valid until `'scope` ends after `ScopeDropGuard::drop`.
            let node_ref = unsafe { &*node };
            let next = node_ref.next_drained.load(Ordering::Relaxed);
            let drop_fn = node_ref.drop_unharvested_fn;
            // SAFETY: Single-winner `harvested.swap(true, AcqRel)` drops unharvested `T` at most once.
            unsafe {
                drop_fn(node);
            }

            node = next;
        }
    }
}

/// Scope token allowing threads to borrow stack or [`carbyne_alloc::Arena`] data of lifetime `'env`
/// without `Arc` or `'static` bounds.
pub struct ThreadScope<'scope, 'env: 'scope> {
    data: &'scope ScopeData,
    _scope: PhantomData<&'scope mut &'scope ()>,
    _env: PhantomData<&'env mut &'env ()>,
}

// SAFETY: `ScopeData::head` uses lock-free CAS push, allowing nested/parallel scoped spawns.
#[allow(unsafe_code)]
unsafe impl Sync for ThreadScope<'_, '_> {}

impl fmt::Debug for ThreadScope<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThreadScope").finish_non_exhaustive()
    }
}

/// Join handle for a thread spawned inside [`scope`].
#[must_use = "dropping ScopeJoinHandle immediately joins the spawned thread; bind it to a named variable or collect handles before joining"]
pub struct ScopeJoinHandle<'scope, T> {
    common: NonNull<StackCommon>,
    _marker: PhantomData<(&'scope mut ThreadStack, T)>,
}

// SAFETY: `ScopeJoinHandle` transfers `T: Send` across threads within `'scope`.
#[allow(unsafe_code)]
unsafe impl<T: Send> Send for ScopeJoinHandle<'_, T> {}

impl<T> fmt::Debug for ScopeJoinHandle<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeJoinHandle").finish_non_exhaustive()
    }
}

impl<T> ScopeJoinHandle<'_, T> {
    /// Waits for this scoped thread to finish and returns its output.
    #[allow(unsafe_code)]
    pub fn join(self) -> Result<T, ThreadError> {
        let this = ManuallyDrop::new(self);
        // SAFETY: `this.common` remains valid for `'scope` inside its borrowed `ThreadStack`.
        unsafe { harvest_result::<T>(this.common.as_ptr()) }
    }
}

impl<T> Drop for ScopeJoinHandle<'_, T> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        let ptr = self.common.as_ptr();
        // SAFETY: Joins thread and drops unharvested `T` if `.join()` was not called.
        unsafe {
            join_and_drop_common(ptr);
        }
    }
}

impl<'scope> ThreadScope<'scope, '_> {
    /// Spawns a scoped thread onto `stack` (borrowed exclusively for `'scope`), allowing `f` to
    /// borrow any `Sync` data of lifetime `'env`.
    #[allow(unsafe_code)]
    pub fn spawn<F, T>(
        &'scope self,
        stack: &'scope mut ThreadStack,
        config: ThreadConfig,
        f: F,
    ) -> Result<ScopeJoinHandle<'scope, T>, (ThreadError, F)>
    where
        F: FnOnce() -> T + Send + 'scope,
        T: Send + 'scope,
    {
        let common = spawn_into_stack_raw(stack, config, f)?;
        let node_ptr = common.as_ptr();

        // Register `node_ptr` on `self.data.head` so `scope` guarantees join even if the returned
        // `ScopeJoinHandle` is leaked via `core::mem::forget`.
        let mut cur_head = self.data.head.load(Ordering::Relaxed);
        loop {
            // SAFETY: `node_ptr` is valid for `'scope` and `next_scoped` is written only here.
            unsafe {
                (*node_ptr).next_scoped.store(cur_head, Ordering::Relaxed);
            }

            match self.data.head.compare_exchange_weak(
                cur_head,
                node_ptr,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur_head = actual,
            }
        }

        Ok(ScopeJoinHandle {
            common,
            _marker: PhantomData,
        })
    }
}

/// Runs `body` with a [`ThreadScope`], guaranteeing that every thread spawned inside `body` has
/// completely exited userspace before `scope` returns.
pub fn scope<'env, F, R>(body: F) -> R
where
    F: for<'scope> FnOnce(&'scope ThreadScope<'scope, 'env>) -> R,
{
    let data = ScopeData {
        head: AtomicPtr::new(ptr::null_mut()),
    };

    let guard = ScopeDropGuard { data: &data };
    let scope_token = ThreadScope {
        data: &data,
        _scope: PhantomData,
        _env: PhantomData,
    };

    let res = body(&scope_token);
    drop(guard);
    res
}
