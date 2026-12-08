//! Zero-`pthread`, zero-heap freestanding OS threads (`clone3` + `MemoryMap` guard-paged stacks +
//! `CLONE_CHILD_CLEARTID` race-free join), with transparent Miri thread support under `#[cfg(miri)]`.
//!
//! Invariants:
//! 1. **Explicit Stack Ownership:** Every thread executes on an explicitly provided [`ThreadStack`]
//!    surrounded by `PROT_NONE` hardware guard pages (`0` implicit allocations, deterministic
//!    `SIGSEGV` trap on stack overflow).
//! 2. **Zero UAF / Zero Detached Leaks:** Dropping a [`JoinHandle`] or [`ScopeJoinHandle`]
//!    synchronously joins the underlying kernel thread before unmapping or releasing its
//!    [`ThreadStack`], and [`scope`] tracks an intrusive stack list so even `core::mem::forget`
//!    on a [`ScopeJoinHandle`] joins every child thread before `'scope` borrows end.
//! 3. **Pin-First NUMA Locality:** When [`ThreadConfig::affinity`] is specified, the child thread
//!    applies `sched_setaffinity` *before* running the caller's closure, guaranteeing first-touch
//!    NUMA locality for any shard [`MemoryMap`] mapped inside the thread.

use core::cell::UnsafeCell;
use core::fmt;
use core::marker::PhantomData;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::{self, NonNull};
#[cfg(miri)]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use carbyne_alloc::{
    Align, GuardPolicy, HugePagePolicy, MapConfig, MapError, MemoryMap, PrefaultPolicy,
};
use carbyne_sys::Errno;
use carbyne_sys::sys::futex::FutexWord;
use carbyne_sys::sys::topology::{CpuSet, set_thread_affinity};

/// Minimum usable downward-growing stack capacity (`16 KiB`) after carving the top control header.
pub const MIN_THREAD_STACK_BYTES: usize = 16 * 1024;

/// Default worker thread stack size (`256 KiB` usable + leading/trailing `PROT_NONE` guard pages).
pub const DEFAULT_THREAD_STACK_BYTES: usize = 256 * 1024;

const STATE_RUNNING: u32 = 0;
const STATE_FINISHED_OK: u32 = 1;
const STATE_AFFINITY_ERR: u32 = 2;

/// Errors returned when spawning or joining an OS thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadError {
    /// Stack reservation was smaller than [`MIN_THREAD_STACK_BYTES`] plus closure/return frame.
    StackTooSmall,

    /// Provided [`MemoryMap`] lacked leading/trailing `PROT_NONE` guard pages.
    MissingGuardPages,

    /// Underlying `clone3` or thread syscall failed.
    Spawn(Errno),

    /// Strict CPU affinity pinning failed on child startup.
    Affinity(Errno),
}

impl fmt::Display for ThreadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StackTooSmall => f.write_str("thread stack smaller than minimum size"),
            Self::MissingGuardPages => f.write_str("thread stack MemoryMap lacks guard pages"),
            Self::Spawn(e) => write!(f, "thread spawn syscall failed: {e}"),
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadConfig {
    /// Optional CPU mask applied via `sched_setaffinity` on the child thread *before* running `f()`.
    pub affinity: Option<CpuSet>,

    /// If `true` (default), abort running `f()` and return `Err(ThreadError::Affinity(err))` on
    /// join when `set_thread_affinity` fails; if `false`, treat pinning as best-effort.
    pub strict_affinity: bool,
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
            affinity: None,
            strict_affinity: true,
        }
    }

    #[must_use]
    #[inline]
    pub fn pinned(cpu_id: u16) -> Option<Self> {
        let mask = CpuSet::single(cpu_id)?;
        Some(Self {
            affinity: Some(mask),
            strict_affinity: true,
        })
    }

    #[must_use]
    #[inline]
    pub const fn with_affinity(mut self, mask: CpuSet, strict: bool) -> Self {
        self.affinity = Some(mask);
        self.strict_affinity = strict;
        self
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
    /// Maps a pre-faulted stack of at least `usable_bytes` (`>= 16 KiB`) surrounded by `1` base
    /// page of `PROT_NONE` hardware guard space at both ends (`0` RAM cost, instant `SIGSEGV` on
    /// downward stack overflow).
    pub fn new(usable_bytes: usize, page_size: usize) -> Result<Self, MapError> {
        let requested = usable_bytes.max(MIN_THREAD_STACK_BYTES + 4096);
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

    /// Wraps a caller-configured [`MemoryMap`] (`capacity >= 20 KiB` with `GuardPolicy::Pages(>= 1)`)
    /// as a `ThreadStack`.
    pub const fn from_memory_map(map: MemoryMap) -> Result<Self, (ThreadError, MemoryMap)> {
        if !map.has_guard_pages() {
            return Err((ThreadError::MissingGuardPages, map));
        }

        if map.capacity() < MIN_THREAD_STACK_BYTES + 4096 {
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
    tid_futex: FutexWord,
    state: AtomicU32,
    affinity_errno: AtomicU32,
    joined: AtomicBool,
    harvested: AtomicBool,
    has_affinity: bool,
    strict_affinity: bool,
    affinity: CpuSet,

    #[cfg(miri)]
    miri_thread_id: AtomicUsize,

    #[cfg(miri)]
    miri_join_done: AtomicBool,

    next_scoped: AtomicPtr<Self>,
    next_drained: AtomicPtr<Self>,
    drop_unharvested_fn: unsafe fn(*mut Self),
}

/// Single-slot cross-thread transfer cell synchronized externally by `clone3` / `futex` atomics.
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
fn run_thread_body<T, F>(ctrl_raw: *mut u8) -> i32
where
    F: FnOnce() -> T,
{
    let ctrl_ptr = ctrl_raw.cast::<ThreadControl<T, F>>();
    // SAFETY: `ctrl_ptr` lives in the dedicated top region of `ThreadStack` above initial `sp`
    // and remains valid until kernel `CLONE_CHILD_CLEARTID`.
    let ctrl = unsafe { &*ctrl_ptr };

    // Take `func` onto this thread's own stack immediately so `f` drops even if affinity fails.
    // SAFETY: Parent initialized `func` prior to `clone3` / Miri thread spawn.
    let func = unsafe { ctrl.func.take() };

    if ctrl.frame.common.has_affinity
        && let Err(err) = set_thread_affinity(&ctrl.frame.common.affinity)
        && ctrl.frame.common.strict_affinity
    {
        drop(func);
        ctrl.frame
            .common
            .affinity_errno
            .store(u32::from(err.as_raw()), Ordering::Relaxed);
        ctrl.frame
            .common
            .state
            .store(STATE_AFFINITY_ERR, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);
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
    core::sync::atomic::fence(Ordering::SeqCst);
    0
}

#[cfg(not(miri))]
extern "C" fn raw_clone3_entry<T, F>(arg: *mut u8) -> i32
where
    F: FnOnce() -> T,
{
    run_thread_body::<T, F>(arg)
}

#[cfg(miri)]
extern "Rust" fn raw_miri_entry<T, F>(arg: *mut u8)
where
    F: FnOnce() -> T,
{
    let _ = run_thread_body::<T, F>(arg);
}

#[allow(unsafe_code)]
unsafe fn join_os_thread(common_ptr: *mut StackCommon) {
    // SAFETY: `common_ptr` points to a live `StackCommon` inside a joined/joining `ThreadStack`.
    let common = unsafe { &*common_ptr };

    #[cfg(not(miri))]
    {
        common.joined.store(true, Ordering::Release);
        loop {
            let tid = common.tid_futex.load(Ordering::Acquire);
            if tid == 0 {
                break;
            }

            let _ = common.tid_futex.wait_kernel_cleartid_nanos(tid, None);
        }
    }

    #[cfg(miri)]
    {
        if !common.joined.swap(true, Ordering::AcqRel) {
            let encoded = common.miri_thread_id.load(Ordering::Acquire);
            if encoded != 0 {
                let native = encoded - 1;
                // SAFETY: Single winner joins the live Miri thread created by `miri_spawn_thread`.
                let _ = unsafe { carbyne_sys::sys::clone::miri_join_thread(native) };
            }

            common.miri_join_done.store(true, Ordering::Release);
        } else {
            while !common.miri_join_done.load(Ordering::Acquire) {
                carbyne_sys::sys::clone::miri_yield_thread();
            }
        }
    }

    core::sync::atomic::fence(Ordering::SeqCst);
    // Synchronize with `ctrl.common.state.store(..., Ordering::Release)` in `run_thread_body`.
    let _ = common.state.load(Ordering::Acquire);
}

#[allow(unsafe_code, clippy::cast_possible_truncation)]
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
        let code = frame.common.affinity_errno.load(Ordering::Relaxed) as u16;
        return Err(ThreadError::Affinity(Errno::from_raw(code)));
    }

    if already_harvested || st != STATE_FINISHED_OK {
        return Err(ThreadError::Spawn(Errno::EINVAL));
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

#[allow(unsafe_code, clippy::too_many_lines)]
fn spawn_into_stack_raw<F, T>(
    stack: &mut ThreadStack,
    config: ThreadConfig,
    f: F,
) -> Result<NonNull<StackCommon>, (ThreadError, F)>
where
    F: FnOnce() -> T,
{
    let (usable_base, usable_len) = stack.map.raw_usable_region();
    let ctrl_size = size_of::<ThreadControl<T, F>>();
    let ctrl_align = align_of::<ThreadControl<T, F>>().max(64);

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

    let stack_len = (ctrl_addr - base_addr) & !15;
    if stack_len < MIN_THREAD_STACK_BYTES {
        return Err((ThreadError::StackTooSmall, f));
    }

    let ctrl_offset = ctrl_addr - base_addr;
    // SAFETY: `ctrl_offset + ctrl_size <= usable_len` and `ctrl_addr` is aligned to `ctrl_align`.
    let ctrl_nn = unsafe { usable_base.add(ctrl_offset) }.cast::<ThreadControl<T, F>>();
    let ctrl_ptr = ctrl_nn.as_ptr();

    let (has_aff, aff_mask) = config
        .affinity
        .map_or_else(|| (false, CpuSet::empty()), |m| (true, m));

    // SAFETY: Exclusive write to `ctrl_ptr` before spawning child thread.
    unsafe {
        ptr::write(
            ctrl_ptr,
            ThreadControl {
                frame: ThreadOutputFrame {
                    common: StackCommon {
                        tid_futex: FutexWord::new(0),
                        state: AtomicU32::new(STATE_RUNNING),
                        affinity_errno: AtomicU32::new(0),
                        joined: AtomicBool::new(false),
                        harvested: AtomicBool::new(false),
                        has_affinity: has_aff,
                        strict_affinity: config.strict_affinity,
                        affinity: aff_mask,
                        #[cfg(miri)]
                        miri_thread_id: AtomicUsize::new(0),
                        #[cfg(miri)]
                        miri_join_done: AtomicBool::new(false),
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

    #[cfg(not(miri))]
    {
        // SAFETY: `tid_futex` is initialized and `[usable_base..+stack_len]` is disjoint from `ctrl_ptr`.
        let spawn_res = unsafe {
            carbyne_sys::sys::clone::spawn_clone3_thread(
                usable_base,
                stack_len,
                &ctrl.frame.common.tid_futex,
                raw_clone3_entry::<T, F>,
                ctrl_ptr.cast::<u8>(),
            )
        };

        if let Err(err) = spawn_res {
            // Recover `f` intact so the caller never loses resources on `EAGAIN` / `ENOMEM`.
            // SAFETY: No child thread started, so `ctrl.func` holds initialized `f`.
            let recovered_f = unsafe { ctrl.func.take() };
            return Err((ThreadError::Spawn(err), recovered_f));
        }
    }

    #[cfg(miri)]
    {
        let _ = stack_len;
        // SAFETY: Spawns a concurrent Miri thread executing `raw_miri_entry::<T, F>`.
        let native_id = unsafe {
            carbyne_sys::sys::clone::miri_spawn_thread(
                raw_miri_entry::<T, F>,
                ctrl_ptr.cast::<u8>(),
            )
        };

        ctrl.frame
            .common
            .miri_thread_id
            .store(native_id.wrapping_add(1), Ordering::Release);
    }

    Ok(common_nn)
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
    /// Kernel `TID` of the running thread (`0` if already exited, `1` under Miri).
    #[must_use]
    #[allow(unsafe_code)]
    pub fn tid(&self) -> u32 {
        // SAFETY: `self.common` lives inside `self.stack`.
        unsafe { self.common.as_ref().tid_futex.load(Ordering::Acquire) }
    }

    /// Waits for the thread to exit, returning `(Result<T, ThreadError>, ThreadStack)` so the
    /// pre-faulted [`ThreadStack`] can be reused immediately with zero OS syscalls.
    #[allow(unsafe_code)]
    pub fn join_into_stack(self) -> (Result<T, ThreadError>, ThreadStack) {
        let mut this = ManuallyDrop::new(self);
        // SAFETY: `this.common` is valid inside `this.stack` and harvested at most once.
        let res = unsafe { harvest_result::<T>(this.common.as_ptr()) };
        // SAFETY: `this` is `ManuallyDrop`, moving `stack` out once after kernel thread exit.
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
        // SAFETY: Synchronously waits for kernel `CLONE_CHILD_CLEARTID` (`tid_futex == 0`) and
        // drops any unharvested `T` BEFORE dropping `self.stack` (`MemoryMap::unmap`).
        unsafe {
            join_and_drop_common(ptr);
        }

        // SAFETY: Kernel thread has completely exited userspace; safe to unmap `self.stack`.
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
        // Looping handles nested `s.spawn(...)` + `mem::forget(handle)` calls made by scoped
        // child threads while `ScopeDropGuard::drop` is already in progress.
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
                // SAFETY: Waits until kernel `CLONE_CHILD_CLEARTID` (`0`) without touching `output`
                // yet (a sibling scoped thread might still be harvesting `cur` via `ScopeJoinHandle`).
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
    /// borrow any `Sync` data of lifetime `'env` (such as `&SmpMesh<'a, M>` or `&TopologyMap`).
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
/// completely exited userspace (`CLONE_CHILD_CLEARTID` == `0`) before `scope` returns.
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

    let out = body(&scope_token);
    drop(guard);
    out
}
