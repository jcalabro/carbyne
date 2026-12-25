//! Single-shard 5-stage deterministic Darwin `kevent64` reactor driving [`ShardExecutor`],
//! calibrated [`DiskIoScheduler`], arena-backed disk worker threads, and multi-shard TCP
//! accept-token coordination.

use core::cell::UnsafeCell;
use core::ffi::CStr;
use core::fmt;
use core::future::Future;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{RingBuf, SlotKey};
use carbyne_io::{
    Completion, CompletionFlags, FILE_STAT_WIRE_BYTES, Interest, IoPool, OpDescriptor,
    OrphanedOpen, RawIoHandle, ShardId, StagedOpView, Submission, TcpListenerCap,
};
use carbyne_net::{Ipv4Addr, Ipv6Addr, SockAddrStorage, SocketAddr, SocketAddrV4, SocketAddrV6};
use carbyne_path::{FallocateMode as PathFallocateMode, LeafName};
use carbyne_sys::os::darwin::{
    self as os_darwin, AsRawFd as _, EV_ADD, EV_CLEAR, EV_DELETE, EV_DISPATCH, EV_ENABLE, EV_EOF,
    EV_ERROR, EV_ONESHOT, EVFILT_READ, EVFILT_TIMER, EVFILT_USER, EVFILT_WRITE, FromRawFd as _,
    Kevent64, NOTE_CRITICAL, NOTE_LEEWAY, NOTE_NSECONDS, NOTE_TRIGGER,
};
use carbyne_sys::os::fs as os_fs;
use carbyne_sys::os::net::OsSockAddr;
use carbyne_sys::os::wait as os_wait;
use carbyne_sys::topology::MAX_SHARDS;
use carbyne_sys::{ErrorKind, Fd, OsError};
use carbyne_time::{Clock, Duration, Instant, OsClock};

use crate::disk_sched::{DiskIoScheduler, DiskSchedConfig};
use crate::platform::SmpReactorHooks;
use crate::sched::SchedGroupId;
use crate::scope::TaskHandle;
use crate::sync::smp::SleepDecision;
use crate::thread::{JoinHandle, ThreadConfig, ThreadStack, spawn as spawn_thread};
use crate::waker::RemoteWakeNotify;
use crate::{
    BufRegMode, RuntimeError, ShardConfig, ShardCtx, ShardExecutor, TickStats, TimerPrecision,
};

const NONE_U32: u32 = u32::MAX;
const KQ_WAKE_IDENT: u64 = 1;
const KQ_TIMER_IDENT: u64 = 2;

const UDATA_WAKE: u64 = 1;
const UDATA_TIMER: u64 = 2;
const UDATA_DELETE: u64 = 3;
const UDATA_FD_READ: u64 = 4;
const UDATA_FD_WRITE: u64 = 5;
const UDATA_PROC_TAG: u64 = 1u64 << 63;

const DARWIN_ESRCH: i64 = 3;

const MAX_DISK_WORKERS: usize = 8;
// 256 KiB gives generous headroom for Apple `SecTrustEvaluateWithError` / CoreFoundation offload.
const DISK_WORKER_STACK_BYTES: usize = 256 * 1024;
const MAX_SHARED_LISTENERS: usize = 4;
const DEFAULT_ACCEPT_BATCH: u32 = 8;
const MAX_MULTISHOT_PER_TICK: usize = 8;
const KEVENT_BATCH_CAP: usize = 128;

// =============================================================================
// Configuration
// =============================================================================

/// Configuration for building a single-shard Darwin [`KqueueReactor`].
#[derive(Debug, Clone, Copy)]
pub struct KqueueReactorConfig {
    pub shard: ShardConfig,
    pub disk_sched: DiskSchedConfig,
    pub timer_precision: TimerPrecision,
    pub max_polls_per_tick: usize,
    pub max_reap_per_tick: usize,
    pub disk_workers: u16,
    pub pbuf_entries: u16,
}

impl KqueueReactorConfig {
    #[must_use]
    pub const fn new(shard: ShardConfig, timer_precision: TimerPrecision) -> Self {
        Self {
            shard,
            disk_sched: DiskSchedConfig::calibrated_darwin_apfs(),
            timer_precision,
            max_polls_per_tick: 512,
            max_reap_per_tick: 256,
            disk_workers: 2,
            pbuf_entries: 16,
        }
    }

    /// Sizes the shard for `max_tasks` tasks with `max_inflight_io` operations in flight.
    #[must_use]
    pub const fn with_capacity(mut self, max_tasks: u32, max_inflight_io: u32) -> Self {
        self.shard.max_tasks = max_tasks;
        self.shard.max_inflight_io = max_inflight_io;
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_disk_sched(mut self, disk_sched: DiskSchedConfig) -> Self {
        self.disk_sched = disk_sched;
        self
    }

    #[must_use]
    #[inline]
    pub const fn with_disk_workers(mut self, workers: u16) -> Self {
        self.disk_workers = workers;
        self
    }
}

// =============================================================================
// Cross-thread Wake Handle (`EVFILT_USER`)
// =============================================================================

/// `Sync` cross-thread wakeup handle posting coalesced `EVFILT_USER` (`NOTE_TRIGGER`) events
/// onto a shard's `kqueue` descriptor.
#[derive(Debug)]
pub struct KqueueRemoteWake {
    kq_fd: AtomicI32,
    pending: AtomicBool,
}

impl KqueueRemoteWake {
    #[must_use]
    pub(crate) fn new(kq_fd: Fd) -> Self {
        Self {
            kq_fd: AtomicI32::new(kq_fd.as_raw_fd()),
            pending: AtomicBool::new(false),
        }
    }

    /// Triggers `EVFILT_USER` on the target shard's `kqueue` if no wakeup is already pending.
    pub fn wake(&self) -> Result<(), OsError> {
        if self.pending.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let raw = self.kq_fd.load(Ordering::Acquire);
        if raw < 0 {
            return Ok(());
        }

        let ev = Kevent64 {
            ident: KQ_WAKE_IDENT,
            filter: EVFILT_USER,
            flags: 0,
            fflags: NOTE_TRIGGER,
            data: 0,
            udata: UDATA_WAKE,
            ext: [0; 2],
        };
        if let Err(err) = os_darwin::kevent64(Fd::from_raw_fd(raw), &[ev], &mut [], true, None) {
            self.pending.store(false, Ordering::SeqCst);
            return Err(err);
        }
        Ok(())
    }

    #[inline]
    fn clear_pending(&self) {
        // A swap, not a store: reading the waker's `swap(true)` is what orders its queue
        // write before the `Acquire` check the reactor makes next. A plain store may leave
        // that check stale, and the reactor would sleep with work queued.
        let _ = self.pending.swap(false, Ordering::SeqCst);
    }

    #[inline]
    fn close(&self) {
        self.kq_fd.store(-1, Ordering::Release);
    }
}

impl RemoteWakeNotify for KqueueRemoteWake {
    #[inline]
    fn notify(&self) {
        let _ = self.wake();
    }
}

// =============================================================================
// Software Provided Buffer Group (for Multishot Recv Emulation)
// =============================================================================

#[derive(Clone, Copy)]
struct SwBufEntry {
    ptr: *mut u8,
    len: u32,
    bid: u16,
}

/// Arena-carved software provided-buffer ring used by [`KqueueReactor`] to emulate multishot `recv`.
pub struct KqueueProvidedBufGroup<'a> {
    ring: RingBuf<'a, SwBufEntry>,
    capacity: u16,
}

impl fmt::Debug for KqueueProvidedBufGroup<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KqueueProvidedBufGroup")
            .field("capacity", &self.capacity)
            .field("available", &self.ring.len())
            .finish()
    }
}

impl<'a> KqueueProvidedBufGroup<'a> {
    pub fn new_in(arena: &mut Arena<'a>, entries: u16) -> Result<Self, AllocError> {
        let cap = entries.max(2).checked_next_power_of_two().unwrap_or(16);
        let ring = RingBuf::new_in(arena, cap as usize)?;
        Ok(Self {
            ring,
            capacity: cap,
        })
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> u16 {
        self.capacity
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn available_in_ring(&self) -> u16 {
        self.ring.len() as u16
    }

    pub fn try_publish_one(&mut self, bid: u16, ptr: *mut u8, len: u32) -> bool {
        self.ring.try_push(SwBufEntry { ptr, len, bid }).is_ok()
    }

    pub fn publish_one(&mut self, bid: u16, ptr: *mut u8, len: u32) {
        let _ = self.try_publish_one(bid, ptr, len);
    }

    #[must_use]
    #[inline]
    #[allow(clippy::unused_self)]
    pub const fn consume_cqe_window(
        &mut self,
        _bid: u16,
        bytes: u32,
        _buf_more: bool,
    ) -> (usize, usize) {
        (0, bytes as usize)
    }

    const fn pop(&mut self) -> Option<SwBufEntry> {
        self.ring.pop()
    }

    fn return_unused(&mut self, entry: SwBufEntry) {
        let _ = self.ring.try_push(entry);
    }
}

// =============================================================================
// Multi-Shard TCP Accept-Token Coordinator (`M2.5`)
// =============================================================================

const NO_HOLDER: u8 = 0xFF;

struct CoordinatorState {
    active_mask: u64,
    holder: u8,
    kq_fds: [i32; MAX_SHARDS],
}

/// Multi-shard TCP listener sharing one non-blocking socket on Darwin via atomic accept-token
/// rotation across active shards (eliminating `SO_REUSEPORT` last-socket skew, E8–E9).
pub struct DarwinSharedTcpListener {
    listener_fd: Fd,
    bound_addr: SocketAddr,
    batch_size: u32,
    lock: AtomicBool,
    state: UnsafeCell<CoordinatorState>,
}

// SAFETY: `state` is exclusively accessed under `lock` (`Acquire`/`Release` spinlock);
// `listener_fd`, `bound_addr`, and `batch_size` are immutable after construction.
#[allow(unsafe_code)]
unsafe impl Send for DarwinSharedTcpListener {}
// SAFETY: Synchronized via `lock` spinlock.
#[allow(unsafe_code)]
unsafe impl Sync for DarwinSharedTcpListener {}

impl fmt::Debug for DarwinSharedTcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedTcpListener")
            .field("addr", &self.bound_addr)
            .field("batch_size", &self.batch_size)
            .finish_non_exhaustive()
    }
}

impl Drop for DarwinSharedTcpListener {
    fn drop(&mut self) {
        let _ = os_fs::close(self.listener_fd);
    }
}

impl DarwinSharedTcpListener {
    /// Binds one shared non-blocking listening socket on `addr` with accept-token rotation.
    pub fn bind(addr: SocketAddr, backlog: u32) -> Result<Self, OsError> {
        let (cap, bound_addr) = carbyne_io::bind_tcp_listener(addr, backlog, false)?;
        let RawIoHandle::OsFd(listener_fd) = cap.into_raw() else {
            return Err(OsError::bad_handle());
        };

        Ok(Self {
            listener_fd,
            bound_addr,
            batch_size: DEFAULT_ACCEPT_BATCH,
            lock: AtomicBool::new(false),
            state: UnsafeCell::new(CoordinatorState {
                active_mask: 0,
                holder: NO_HOLDER,
                kq_fds: [-1; MAX_SHARDS],
            }),
        })
    }

    #[must_use]
    #[inline]
    pub const fn with_accept_batch(mut self, batch: u32) -> Self {
        self.batch_size = if batch == 0 { 1 } else { batch };
        self
    }

    #[must_use]
    #[inline]
    pub const fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    #[must_use]
    #[inline]
    pub(crate) const fn listener_cap(&self) -> TcpListenerCap {
        TcpListenerCap::from_raw(RawIoHandle::OsFd(self.listener_fd))
    }

    #[inline]
    pub(crate) fn raw_fd(&self) -> i32 {
        self.listener_fd.as_raw_fd()
    }

    #[inline]
    pub(crate) const fn batch_size(&self) -> u32 {
        self.batch_size
    }

    #[inline]
    #[allow(unsafe_code)]
    fn with_state<R, F: FnOnce(&mut CoordinatorState) -> R>(&self, f: F) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }

        // SAFETY: Spinlock `self.lock` guarantees exclusive access to `self.state`.
        let out = f(unsafe { &mut *self.state.get() });
        self.lock.store(false, Ordering::Release);
        out
    }

    const fn pick_next_active(mask: u64, after: usize) -> Option<u8> {
        if mask == 0 {
            return None;
        }

        #[allow(clippy::cast_possible_truncation)]
        let start = (after + 1) & 63;
        let high = mask & (!0u64 << start);
        let idx = if high != 0 {
            high.trailing_zeros()
        } else {
            mask.trailing_zeros()
        };

        #[allow(clippy::cast_possible_truncation)]
        Some(idx as u8)
    }

    pub(crate) fn register_shard(&self, shard_idx: usize, kq_fd: Fd) {
        if shard_idx >= MAX_SHARDS {
            return;
        }

        let raw_kq = kq_fd.as_raw_fd();
        self.with_state(|st| {
            if let Some(slot) = st.kq_fds.get_mut(shard_idx) {
                *slot = raw_kq;
            }
        });
    }

    pub(crate) fn unregister_shard(&self, shard_idx: usize) {
        if shard_idx >= MAX_SHARDS {
            return;
        }

        self.with_state(|st| {
            if let Some(slot) = st.kq_fds.get_mut(shard_idx) {
                *slot = -1;
            }

            st.active_mask &= !(1u64 << shard_idx);
            if usize::from(st.holder) == shard_idx {
                let _ = Self::transfer_to_next(self.listener_fd, st, shard_idx);
            }
        });
    }

    fn arm_remote_kqueue_locked(listener_fd: Fd, target_kq: i32) -> Result<(), OsError> {
        if target_kq < 0 {
            return Err(OsError::bad_handle());
        }

        let ch = Kevent64 {
            ident: u64::from(listener_fd.as_raw_fd().cast_unsigned()),
            filter: EVFILT_READ,
            flags: EV_ADD | EV_ENABLE | EV_DISPATCH,
            fflags: 0,
            data: 0,
            udata: UDATA_FD_READ,
            ext: [0; 2],
        };
        let _ = os_darwin::kevent64(Fd::from_raw_fd(target_kq), &[ch], &mut [], true, None)?;
        Ok(())
    }

    /// Selects and arms the next active shard's kqueue while holding the coordinator spinlock so
    /// a remote `kevent64` can never race with `unregister_shard` / kqueue close, and advances
    /// automatically if arming a peer fails.
    fn transfer_to_next(listener_fd: Fd, st: &mut CoordinatorState, from: usize) -> bool {
        let mut cur = from;
        while let Some(next) = Self::pick_next_active(st.active_mask, cur) {
            let next_idx = usize::from(next);
            let kq = st.kq_fds.get(next_idx).copied().unwrap_or(-1);
            if kq >= 0 && Self::arm_remote_kqueue_locked(listener_fd, kq).is_ok() {
                st.holder = next;
                return true;
            }

            st.active_mask &= !(1u64 << next);
            if kq < 0
                && let Some(slot) = st.kq_fds.get_mut(next_idx)
            {
                *slot = -1;
            }
            cur = next_idx;
        }

        st.holder = NO_HOLDER;
        false
    }

    /// Marks `shard_idx` as having at least one pending `Accept`. Returns `true` if `shard_idx`
    /// now holds the accept token.
    pub(crate) fn on_accept_submit(&self, shard_idx: usize) -> bool {
        if shard_idx >= MAX_SHARDS {
            return true;
        }

        self.with_state(|st| {
            st.active_mask |= 1u64 << shard_idx;
            if st.holder == NO_HOLDER {
                #[allow(clippy::cast_possible_truncation)]
                {
                    st.holder = shard_idx as u8;
                }

                true
            } else {
                usize::from(st.holder) == shard_idx
            }
        })
    }

    /// Rotates the accept token after `shard_idx` completed `>= 1` accepts (or hit batch cap),
    /// arming any peer kqueue under the lock. Returns `true` if `shard_idx` retains the token.
    pub(crate) fn rotate_after_accept(&self, shard_idx: usize, still_active: bool) -> bool {
        if shard_idx >= MAX_SHARDS {
            return still_active;
        }

        self.with_state(|st| {
            if still_active {
                st.active_mask |= 1u64 << shard_idx;
            } else {
                st.active_mask &= !(1u64 << shard_idx);
            }

            if usize::from(st.holder) != shard_idx {
                return false;
            }

            let next = Self::pick_next_active(st.active_mask, shard_idx);
            match next {
                None => {
                    st.holder = NO_HOLDER;
                    false
                }
                Some(n) if usize::from(n) == shard_idx => still_active,
                Some(_) => {
                    if Self::transfer_to_next(self.listener_fd, st, shard_idx) {
                        false
                    } else if still_active {
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            st.holder = shard_idx as u8;
                        }

                        true
                    } else {
                        st.holder = NO_HOLDER;
                        false
                    }
                }
            }
        })
    }

    /// Releases the accept token when `shard_idx` no longer has any pending `Accept` submissions
    /// (on completion or cancellation), arming the next active peer under the lock.
    pub(crate) fn on_accept_idle(&self, shard_idx: usize) {
        if shard_idx >= MAX_SHARDS {
            return;
        }

        self.with_state(|st| {
            st.active_mask &= !(1u64 << shard_idx);
            if usize::from(st.holder) == shard_idx {
                let _ = Self::transfer_to_next(self.listener_fd, st, shard_idx);
            }
        });
    }
}

// =============================================================================
// Lock-Free SPSC Ring & Pre-Spawned Disk Worker Pool (`M2.6`)
// =============================================================================

#[repr(C, align(128))]
struct AlignedAtomicU32 {
    val: AtomicU32,
    _pad: [u8; 124],
}

impl AlignedAtomicU32 {
    const fn new(v: u32) -> Self {
        Self {
            val: AtomicU32::new(v),
            _pad: [0; 124],
        }
    }
}

struct SpscRing<'a, T: Copy> {
    slots: &'a [UnsafeCell<T>],
    mask: u32,
    head: AlignedAtomicU32,
    tail: AlignedAtomicU32,
}

// SAFETY: Single-producer / single-consumer access synchronized via Acquire/Release `head`/`tail`.
#[allow(unsafe_code)]
unsafe impl<T: Copy + Send> Sync for SpscRing<'_, T> {}

impl<'a, T: Copy> SpscRing<'a, T> {
    #[allow(clippy::cast_possible_truncation)]
    fn new_in(arena: &mut Arena<'a>, cap: usize, init: T) -> Result<Self, AllocError> {
        let pow2 = cap
            .max(16)
            .checked_next_power_of_two()
            .ok_or(AllocError::LayoutOverflow)?;
        let slots = arena.alloc_with(pow2, |_| UnsafeCell::new(init))?;
        Ok(Self {
            slots,
            mask: (pow2 - 1) as u32,
            head: AlignedAtomicU32::new(0),
            tail: AlignedAtomicU32::new(0),
        })
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.head.val.load(Ordering::Acquire) == self.tail.val.load(Ordering::Acquire)
    }

    #[inline]
    fn is_full(&self) -> bool {
        let tail = self.tail.val.load(Ordering::Relaxed);
        let head = self.head.val.load(Ordering::Acquire);
        tail.wrapping_sub(head) > self.mask
    }

    #[inline]
    #[allow(unsafe_code)]
    fn try_push(&self, item: T) -> bool {
        let tail = self.tail.val.load(Ordering::Relaxed);
        let head = self.head.val.load(Ordering::Acquire);
        if tail.wrapping_sub(head) > self.mask {
            return false;
        }

        let idx = (tail & self.mask) as usize;
        let Some(cell) = self.slots.get(idx) else {
            return false;
        };

        // SAFETY: Producer exclusively owns slot `tail` until `tail` advances with `Release`.
        unsafe {
            ptr::write(cell.get(), item);
        }
        self.tail.val.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    #[inline]
    #[allow(unsafe_code)]
    fn try_pop(&self) -> Option<T> {
        let head = self.head.val.load(Ordering::Relaxed);
        let tail = self.tail.val.load(Ordering::Acquire);
        if head == tail {
            return None;
        }

        let idx = (head & self.mask) as usize;
        let cell = self.slots.get(idx)?;
        // SAFETY: Consumer exclusively owns slot `head` until `head` advances with `Release`.
        let item = unsafe { ptr::read(cell.get()) };
        self.head.val.store(head.wrapping_add(1), Ordering::Release);
        Some(item)
    }
}

#[derive(Clone, Copy)]
struct SendMutPtr(*mut u8);

// SAFETY: Points to a pinned `InFlightTable` DMA buffer held alive across `Submitted` / `Zombie`.
#[allow(unsafe_code)]
unsafe impl Send for SendMutPtr {}

#[derive(Clone, Copy)]
struct DiskWorkItem {
    key: Option<SlotKey>,
    op: OpDescriptor,
    dma_ptr: SendMutPtr,
    dma_len: u32,
}

impl DiskWorkItem {
    const EMPTY: Self = Self {
        key: None,
        op: OpDescriptor::Nop,
        dma_ptr: SendMutPtr(ptr::null_mut()),
        dma_len: 0,
    };
}

struct DiskWorkerChannel<'a> {
    sub: SpscRing<'a, DiskWorkItem>,
    cmp: SpscRing<'a, Completion>,
    wake_word: AtomicU32,
    started: AtomicU32,
    remote_wake: &'a KqueueRemoteWake,
}

const WORKER_IDLE: u32 = 0;
const WORKER_ACTIVE: u32 = 1;
const WORKER_SHUTDOWN: u32 = 2;

#[derive(Clone, Copy)]
struct WorkerChannelPtr(*const DiskWorkerChannel<'static>);

// SAFETY: `DiskWorkerChannel` is `Sync` and guaranteed alive until `JoinHandle::join()` finishes
// during `KqueueReactor::shutdown_and_drain`.
#[allow(unsafe_code)]
unsafe impl Send for WorkerChannelPtr {}

fn disk_worker_main(chan_ptr: WorkerChannelPtr) {
    let _ = carbyne_sys::os::thread::set_current_name(c"carbyne-disk");

    // SAFETY: Channel lives in the shard's `'a` arena and outlives this worker thread, which is
    // joined synchronously in `DarwinDiskPool::shutdown_and_join`.
    #[allow(unsafe_code)]
    let chan = unsafe { &*chan_ptr.0 };

    // Signal startup complete so `KqueueReactor::new_in` returns only after worker stack pages are touched.
    chan.started.store(1, Ordering::Release);
    let _ = os_wait::wake_one(&chan.started);

    loop {
        let mut did_work = false;
        while let Some(item) = chan.sub.try_pop() {
            did_work = true;
            let comp = execute_disk_work_item(item);
            while !chan.cmp.try_push(comp) {
                carbyne_sys::os::thread::yield_now();
            }

            let _ = chan.remote_wake.wake();
        }

        if chan.wake_word.load(Ordering::Acquire) == WORKER_SHUTDOWN {
            if !chan.sub.is_empty() {
                continue;
            }

            return;
        }

        if did_work {
            continue;
        }

        // Dekker sleep protocol: publish `IDLE`, then re-check `sub` before blocking.
        let is_idle = chan
            .wake_word
            .compare_exchange(
                WORKER_ACTIVE,
                WORKER_IDLE,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
            || chan.wake_word.load(Ordering::SeqCst) == WORKER_IDLE;
        if is_idle {
            if !chan.sub.is_empty() {
                continue;
            }

            let _ = os_wait::wait_on_u32(&chan.wake_word, WORKER_IDLE, None);
        }
    }
}

#[allow(unsafe_code, clippy::too_many_lines, clippy::cast_possible_truncation)]
fn execute_disk_work_item(item: DiskWorkItem) -> Completion {
    let Some(item_key) = item.key else {
        return Completion {
            user_data: 0,
            result: Err(OsError::invalid_input()),
            flags: CompletionFlags::NONE,
        };
    };

    let res: Result<u32, OsError> = match item.op {
        OpDescriptor::ReadAt {
            handle,
            offset,
            len,
            ..
        } => {
            let RawIoHandle::OsFd(fd) = handle else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            let n = len.min(item.dma_len) as usize;
            if n == 0 {
                Ok(0)
            } else if item.dma_ptr.0.is_null() {
                Err(OsError::invalid_input())
            } else {
                // SAFETY: `InFlightTable` pins writable `ReadBuf`/`ReadSlice` of `>= dma_len` bytes.
                let slice = unsafe { core::slice::from_raw_parts_mut(item.dma_ptr.0, n) };
                os_darwin::pread(fd, slice, offset).map(|got| got as u32)
            }
        }
        OpDescriptor::WriteAt {
            handle,
            offset,
            len,
            ..
        } => {
            let RawIoHandle::OsFd(fd) = handle else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            let n = len.min(item.dma_len) as usize;
            if n == 0 {
                Ok(0)
            } else if item.dma_ptr.0.is_null() {
                Err(OsError::invalid_input())
            } else {
                // SAFETY: `InFlightTable` pins readable `WriteBuf`/`WriteSlice`/`ForeignWrite`.
                let slice = unsafe { core::slice::from_raw_parts(item.dma_ptr.0.cast_const(), n) };
                os_darwin::pwrite(fd, slice, offset).map(|got| got as u32)
            }
        }
        OpDescriptor::Fsync { handle, .. } => {
            let RawIoHandle::OsFd(fd) = handle else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            // Both `SyncKind::Data` and `SyncKind::Full` use `F_FULLFSYNC` on Darwin (D10, E16).
            os_darwin::full_fsync(fd).map(|()| 0)
        }
        OpDescriptor::Fallocate {
            handle,
            mode,
            offset,
            len,
        } => {
            let RawIoHandle::OsFd(fd) = handle else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            let punch_keep = PathFallocateMode::from_bits(
                PathFallocateMode::PUNCH_HOLE.bits() | PathFallocateMode::KEEP_SIZE.bits(),
            );
            let os_mode = if mode == PathFallocateMode::ALLOCATE {
                Ok(os_fs::FallocateMode::Allocate)
            } else if mode == PathFallocateMode::KEEP_SIZE {
                Ok(os_fs::FallocateMode::KeepSize)
            } else if mode == punch_keep {
                Ok(os_fs::FallocateMode::PunchHole)
            } else {
                Err(OsError::invalid_input())
            };
            os_mode.and_then(|m| os_darwin::fallocate(fd, m, offset, len).map(|()| 0))
        }
        OpDescriptor::Ftruncate { handle, len } => {
            let RawIoHandle::OsFd(fd) = handle else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            os_fs::ftruncate(fd, len).map(|()| 0)
        }
        OpDescriptor::OpenAt2 {
            dir,
            how,
            path_len,
            direct_io,
            ..
        } => {
            let RawIoHandle::OsFd(dfd) = dir else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            let total = (path_len as usize).saturating_add(1);
            if item.dma_ptr.0.is_null() || total > item.dma_len as usize {
                Err(OsError::invalid_input())
            } else {
                // SAFETY: `Submission::open_at2` staged NUL-terminated path in `[0..=path_len]`.
                let bytes =
                    unsafe { core::slice::from_raw_parts(item.dma_ptr.0.cast_const(), total) };
                CStr::from_bytes_with_nul(bytes).map_or_else(
                    |_| Err(OsError::invalid_input()),
                    |c_path| {
                        let mut flags = how.open_flags().to_os().union(os_fs::OpenFlags::CLOEXEC);
                        if direct_io {
                            flags = flags.union(os_fs::OpenFlags::DIRECT);
                        }

                        os_fs::open_at(
                            Some(dfd),
                            c_path,
                            flags,
                            how.resolve_flags().to_os(),
                            how.file_mode().bits(),
                        )
                        .map(|fd| fd.as_raw_fd().cast_unsigned())
                    },
                )
            }
        }
        OpDescriptor::StatAt {
            dir,
            path_offset,
            path_len,
        } => {
            let RawIoHandle::OsFd(dfd) = dir else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            let p_off = path_offset as usize;
            let p_end = p_off.saturating_add(path_len as usize).saturating_add(1);
            if item.dma_ptr.0.is_null()
                || p_end > item.dma_len as usize
                || (item.dma_len as usize) < FILE_STAT_WIRE_BYTES
            {
                Err(OsError::invalid_input())
            } else {
                // SAFETY: `Submission::stat_at` pinned `[0..dma_len]` with NUL-terminated leaf at `p_off`.
                let full = unsafe {
                    core::slice::from_raw_parts_mut(item.dma_ptr.0, item.dma_len as usize)
                };
                let stat_res = full
                    .get(p_off..p_end)
                    .and_then(|s| CStr::from_bytes_with_nul(s).ok())
                    .and_then(LeafName::from_cstr)
                    .map_or_else(
                        || Err(OsError::invalid_input()),
                        |leaf| os_fs::stat_at(Some(dfd), leaf),
                    );
                match stat_res {
                    Ok(st) => {
                        if st.encode_wire(full).is_some() {
                            Ok(0)
                        } else {
                            Err(OsError::invalid_input())
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
        OpDescriptor::Fstat { handle } => {
            let RawIoHandle::OsFd(fd) = handle else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            if item.dma_ptr.0.is_null() || (item.dma_len as usize) < FILE_STAT_WIRE_BYTES {
                Err(OsError::invalid_input())
            } else {
                match os_fs::fstat(fd) {
                    Ok(st) => {
                        // SAFETY: `Submission::fstat` pinned writable `[0..dma_len]` (`>= 256` bytes).
                        let full = unsafe {
                            core::slice::from_raw_parts_mut(item.dma_ptr.0, item.dma_len as usize)
                        };
                        if st.encode_wire(full).is_some() {
                            Ok(0)
                        } else {
                            Err(OsError::invalid_input())
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
        OpDescriptor::Offload { func, len } => {
            if item.dma_ptr.0.is_null() || len > item.dma_len {
                Err(OsError::invalid_input())
            } else {
                // SAFETY: `Submission::offload` pinned readable `WriteBuf[..len]` through `Zombie`.
                let slice = unsafe { core::slice::from_raw_parts(item.dma_ptr.0, len as usize) };
                Ok((func.0)(slice) & 0x7FFF_FFFF)
            }
        }
        OpDescriptor::UnlinkAt {
            dir,
            path_len,
            flags,
        } => {
            let RawIoHandle::OsFd(dfd) = dir else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            let total = (path_len as usize).saturating_add(1);
            if item.dma_ptr.0.is_null() || total > item.dma_len as usize {
                Err(OsError::invalid_input())
            } else {
                // SAFETY: `Submission::unlink_at` staged NUL-terminated leaf in `[0..=path_len]`.
                let bytes =
                    unsafe { core::slice::from_raw_parts(item.dma_ptr.0.cast_const(), total) };
                CStr::from_bytes_with_nul(bytes)
                    .ok()
                    .and_then(LeafName::from_cstr)
                    .map_or_else(
                        || Err(OsError::invalid_input()),
                        |leaf| os_fs::unlink_at(Some(dfd), leaf, flags.to_os()).map(|()| 0),
                    )
            }
        }
        OpDescriptor::MkdirAt {
            dir,
            path_len,
            mode,
        } => {
            let RawIoHandle::OsFd(dfd) = dir else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            let total = (path_len as usize).saturating_add(1);
            if item.dma_ptr.0.is_null() || total > item.dma_len as usize {
                Err(OsError::invalid_input())
            } else {
                // SAFETY: `Submission::mkdir_at` staged NUL-terminated leaf in `[0..=path_len]`.
                let bytes =
                    unsafe { core::slice::from_raw_parts(item.dma_ptr.0.cast_const(), total) };
                CStr::from_bytes_with_nul(bytes)
                    .ok()
                    .and_then(LeafName::from_cstr)
                    .map_or_else(
                        || Err(OsError::invalid_input()),
                        |leaf| os_fs::mkdir_at(Some(dfd), leaf, mode.bits()).map(|()| 0),
                    )
            }
        }
        OpDescriptor::RenameAt {
            old_dir,
            new_dir,
            old_len,
            new_offset,
            new_len,
            flags,
        } => {
            let (RawIoHandle::OsFd(old_dfd), RawIoHandle::OsFd(new_dfd)) = (old_dir, new_dir)
            else {
                return Completion::for_key(
                    item_key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                );
            };
            let old_end = (old_len as usize).saturating_add(1);
            let new_off = new_offset as usize;
            let new_end = new_off.saturating_add(new_len as usize).saturating_add(1);
            if item.dma_ptr.0.is_null() || old_end > new_off || new_end > item.dma_len as usize {
                Err(OsError::invalid_input())
            } else {
                // SAFETY: `Submission::rename_at` staged both NUL-terminated leaf names.
                let full = unsafe {
                    core::slice::from_raw_parts(item.dma_ptr.0.cast_const(), item.dma_len as usize)
                };
                let old_leaf = full
                    .get(..old_end)
                    .and_then(|s| CStr::from_bytes_with_nul(s).ok())
                    .and_then(LeafName::from_cstr);
                let new_leaf = full
                    .get(new_off..new_end)
                    .and_then(|s| CStr::from_bytes_with_nul(s).ok())
                    .and_then(LeafName::from_cstr);
                match (old_leaf, new_leaf) {
                    (Some(ol), Some(nl)) => {
                        os_fs::rename_at(Some(old_dfd), ol, Some(new_dfd), nl, flags.to_os())
                            .map(|()| 0)
                    }
                    _ => Err(OsError::invalid_input()),
                }
            }
        }
        _ => Err(OsError::unsupported()),
    };

    Completion::for_key(item_key, res, CompletionFlags::NONE)
}

struct DarwinDiskPool<'a> {
    channels: [Option<&'a DiskWorkerChannel<'a>>; MAX_DISK_WORKERS],
    handles: [Option<JoinHandle<()>>; MAX_DISK_WORKERS],
    inflight_per_worker: [u32; MAX_DISK_WORKERS],
    num_workers: usize,
    total_inflight: u32,
    rr_cursor: usize,
    shut_down: bool,
}

impl<'a> DarwinDiskPool<'a> {
    fn new_in(
        arena: &mut Arena<'a>,
        num_workers: u16,
        ring_cap: usize,
        remote_wake: &'a KqueueRemoteWake,
    ) -> Result<Self, RuntimeError> {
        let count = (num_workers as usize).clamp(1, MAX_DISK_WORKERS);
        let page_size = carbyne_sys::os::mem::page_size();

        let mut channels: [Option<&'a DiskWorkerChannel<'a>>; MAX_DISK_WORKERS] =
            [const { None }; MAX_DISK_WORKERS];
        let mut handles: [Option<JoinHandle<()>>; MAX_DISK_WORKERS] =
            [const { None }; MAX_DISK_WORKERS];

        for i in 0..count {
            let sub = SpscRing::new_in(arena, ring_cap, DiskWorkItem::EMPTY)?;
            let cmp = SpscRing::new_in(
                arena,
                ring_cap,
                Completion {
                    user_data: 0,
                    result: Ok(0),
                    flags: CompletionFlags::NONE,
                },
            )?;
            let ch_ref = arena.alloc_val(DiskWorkerChannel {
                sub,
                cmp,
                wake_word: AtomicU32::new(WORKER_ACTIVE),
                started: AtomicU32::new(0),
                remote_wake,
            })?;
            let ch: &'a DiskWorkerChannel<'a> = &*ch_ref;
            if let Some(slot) = channels.get_mut(i) {
                *slot = Some(ch);
            }

            let Ok(stack) = ThreadStack::new(DISK_WORKER_STACK_BYTES, page_size) else {
                Self::abort_partial_init(&channels, &mut handles, i);
                return Err(RuntimeError::Alloc(AllocError::OutOfMemory));
            };

            let raw_ptr: *const DiskWorkerChannel<'static> =
                ptr::from_ref(ch).cast::<DiskWorkerChannel<'static>>();
            let arg = WorkerChannelPtr(raw_ptr);

            if let Ok(h) = spawn_thread(stack, ThreadConfig::new(), move || disk_worker_main(arg)) {
                if let Some(slot) = handles.get_mut(i) {
                    *slot = Some(h);
                }
            } else {
                Self::abort_partial_init(&channels, &mut handles, i);
                return Err(RuntimeError::UnsupportedKernel);
            }
        }

        // Wait until every worker thread has entered its loop so steady-state runs take 0 stack faults.
        for ch in channels.iter().take(count).flatten() {
            while ch.started.load(Ordering::Acquire) == 0 {
                let _ = os_wait::wait_on_u32(&ch.started, 0, Some(5_000_000));
            }
        }

        Ok(Self {
            channels,
            handles,
            inflight_per_worker: [0; MAX_DISK_WORKERS],
            num_workers: count,
            total_inflight: 0,
            rr_cursor: 0,
            shut_down: false,
        })
    }

    fn abort_partial_init(
        channels: &[Option<&'a DiskWorkerChannel<'a>>; MAX_DISK_WORKERS],
        handles: &mut [Option<JoinHandle<()>>; MAX_DISK_WORKERS],
        spawned: usize,
    ) {
        for ch in channels.iter().take(spawned).flatten() {
            ch.wake_word.store(WORKER_SHUTDOWN, Ordering::SeqCst);
            let _ = os_wait::wake_all(&ch.wake_word);
        }

        for h in handles.iter_mut().take(spawned) {
            if let Some(jh) = h.take() {
                let _ = jh.join();
            }
        }
    }

    fn submit(&mut self, item: DiskWorkItem) -> bool {
        if self.shut_down || self.num_workers == 0 {
            return false;
        }

        // Pick the least-loaded worker (breaking ties round-robin) so slow `F_FULLFSYNC` ops
        // do not stall fast reads or metadata calls on other workers.
        let mut best_idx = self.rr_cursor % self.num_workers;
        let mut best_load = self
            .inflight_per_worker
            .get(best_idx)
            .copied()
            .unwrap_or(u32::MAX);
        for off in 1..self.num_workers {
            let idx = (self.rr_cursor + off) % self.num_workers;
            let load = self
                .inflight_per_worker
                .get(idx)
                .copied()
                .unwrap_or(u32::MAX);
            if load < best_load {
                best_load = load;
                best_idx = idx;
            }
        }

        let Some(Some(ch)) = self.channels.get(best_idx) else {
            return false;
        };

        if !ch.sub.try_push(item) {
            return false;
        }

        self.rr_cursor = (best_idx + 1) % self.num_workers;
        if let Some(cnt) = self.inflight_per_worker.get_mut(best_idx) {
            *cnt = cnt.saturating_add(1);
        }

        self.total_inflight = self.total_inflight.saturating_add(1);
        if ch.wake_word.swap(WORKER_ACTIVE, Ordering::SeqCst) == WORKER_IDLE {
            let _ = os_wait::wake_one(&ch.wake_word);
        }

        true
    }

    fn has_pending_completions(&self) -> bool {
        for ch in self.channels.iter().take(self.num_workers).flatten() {
            if !ch.cmp.is_empty() {
                return true;
            }
        }

        false
    }

    fn can_accept(&self) -> bool {
        if self.shut_down || self.num_workers == 0 {
            return false;
        }
        self.channels
            .iter()
            .take(self.num_workers)
            .flatten()
            .any(|ch| !ch.sub.is_full())
    }

    fn drain_completions<F>(&mut self, out: &mut RingBuf<'_, Completion>, mut on_done: F) -> usize
    where
        F: FnMut(Completion, &mut RingBuf<'_, Completion>),
    {
        let mut drained = 0usize;
        for w in 0..self.num_workers {
            let Some(Some(ch)) = self.channels.get(w) else {
                continue;
            };

            while !out.is_full() {
                let Some(comp) = ch.cmp.try_pop() else {
                    break;
                };

                let _ = out.try_push(comp);
                if let Some(cnt) = self.inflight_per_worker.get_mut(w) {
                    *cnt = cnt.saturating_sub(1);
                }

                self.total_inflight = self.total_inflight.saturating_sub(1);
                on_done(comp, out);
                drained = drained.saturating_add(1);
            }
        }

        drained
    }

    fn shutdown_and_join(&mut self) {
        if self.shut_down {
            return;
        }

        self.shut_down = true;
        for ch in self.channels.iter().take(self.num_workers).flatten() {
            ch.wake_word.store(WORKER_SHUTDOWN, Ordering::SeqCst);
            let _ = os_wait::wake_all(&ch.wake_word);
        }

        for h in self.handles.iter_mut().take(self.num_workers) {
            if let Some(jh) = h.take() {
                let _ = jh.join();
            }
        }
    }
}

impl Drop for DarwinDiskPool<'_> {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

// =============================================================================
// Per-FD Arena Table & Intrusive Wait Queues (`M2.2`)
// =============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitKindSlot {
    Empty,
    Read,
    Write,
    Poll,
    Disk,
    Proc,
    DeferredClose,
}

#[derive(Clone, Copy)]
struct WaitSlot {
    kind: WaitKindSlot,
    key: Option<SlotKey>,
    op: OpDescriptor,
    dma_ptr: *mut u8,
    dma_len: u32,
    fd: i32,
    fd2: i32,
    in_read_q: bool,
    in_write_q: bool,
    read_prev: u32,
    read_next: u32,
    write_prev: u32,
    write_next: u32,
}

impl WaitSlot {
    const EMPTY: Self = Self {
        kind: WaitKindSlot::Empty,
        key: None,
        op: OpDescriptor::Nop,
        dma_ptr: ptr::null_mut(),
        dma_len: 0,
        fd: -1,
        fd2: -1,
        in_read_q: false,
        in_write_q: false,
        read_prev: NONE_U32,
        read_next: NONE_U32,
        write_prev: NONE_U32,
        write_next: NONE_U32,
    };
}

#[derive(Clone, Copy)]
struct FdEntry {
    fd: i32,
    read_head: u32,
    read_tail: u32,
    write_head: u32,
    write_tail: u32,
    read_armed: bool,
    write_armed: bool,
    disk_inflight: u32,
    pending_close: Option<SlotKey>,
    detached_close: bool,
}

impl FdEntry {
    const EMPTY: Self = Self {
        fd: -1,
        read_head: NONE_U32,
        read_tail: NONE_U32,
        write_head: NONE_U32,
        write_tail: NONE_U32,
        read_armed: false,
        write_armed: false,
        disk_inflight: 0,
        pending_close: None,
        detached_close: false,
    };

    #[inline]
    const fn is_empty_slot(&self) -> bool {
        self.fd < 0
    }

    #[inline]
    const fn is_idle(&self) -> bool {
        self.read_head == NONE_U32
            && self.write_head == NONE_U32
            && !self.read_armed
            && !self.write_armed
            && self.disk_inflight == 0
            && self.pending_close.is_none()
            && !self.detached_close
    }
}

struct FdTable<'a> {
    entries: &'a mut [FdEntry],
    mask: usize,
}

impl<'a> FdTable<'a> {
    fn new_in(arena: &mut Arena<'a>, max_inflight: u32) -> Result<Self, AllocError> {
        let cap = (max_inflight as usize)
            .saturating_mul(2)
            .max(64)
            .checked_next_power_of_two()
            .ok_or(AllocError::LayoutOverflow)?;
        let entries = arena.alloc_with(cap, |_| FdEntry::EMPTY)?;
        Ok(Self {
            entries,
            mask: cap - 1,
        })
    }

    #[inline]
    const fn hash_fd(fd: i32) -> usize {
        (fd.cast_unsigned() as usize).wrapping_mul(0x9E37_79B9)
    }

    fn find_idx(&self, fd: i32) -> Option<usize> {
        if fd < 0 {
            return None;
        }

        let start = Self::hash_fd(fd) & self.mask;
        for off in 0..self.entries.len() {
            let idx = (start + off) & self.mask;
            let entry = self.entries.get(idx)?;
            if entry.fd == fd {
                return Some(idx);
            }

            if entry.is_empty_slot() {
                return None;
            }
        }

        None
    }

    fn get_or_insert_idx(&mut self, fd: i32) -> Option<usize> {
        if fd < 0 {
            return None;
        }

        let start = Self::hash_fd(fd) & self.mask;
        for off in 0..self.entries.len() {
            let idx = (start + off) & self.mask;
            let entry = self.entries.get_mut(idx)?;
            if entry.fd == fd {
                return Some(idx);
            }

            if entry.is_empty_slot() {
                *entry = FdEntry {
                    fd,
                    ..FdEntry::EMPTY
                };
                return Some(idx);
            }
        }

        None
    }

    fn get_mut(&mut self, idx: usize) -> Option<&mut FdEntry> {
        self.entries.get_mut(idx)
    }

    /// Removes an idle entry at `hole` using backward-shift deletion so open-addressing probe
    /// chains stay intact without tombstones.
    fn maybe_remove_idle(&mut self, mut hole: usize) {
        if !self.entries.get(hole).is_some_and(FdEntry::is_idle) {
            return;
        }

        let len = self.entries.len();
        let mut cur = (hole + 1) & self.mask;
        for _ in 0..len {
            let Some(cand) = self.entries.get(cur).copied() else {
                break;
            };

            if cand.is_empty_slot() {
                break;
            }

            let bucket = Self::hash_fd(cand.fd) & self.mask;
            let dist_cur = cur.wrapping_sub(bucket) & self.mask;
            let dist_hole = hole.wrapping_sub(bucket) & self.mask;
            if dist_hole < dist_cur {
                if let Some(dst) = self.entries.get_mut(hole) {
                    *dst = cand;
                }

                hole = cur;
            }

            cur = (cur + 1) & self.mask;
        }

        if let Some(dst) = self.entries.get_mut(hole) {
            *dst = FdEntry::EMPTY;
        }
    }
}

// =============================================================================
// Socket Address Conversion Helpers
// =============================================================================

const fn socket_addr_to_os(addr: SocketAddr) -> OsSockAddr {
    match addr {
        SocketAddr::V4(v4) => OsSockAddr::V4 {
            ip: v4.ip().octets(),
            port: v4.port(),
        },
        SocketAddr::V6(v6) => OsSockAddr::V6 {
            ip: v6.ip().octets(),
            port: v6.port(),
            flowinfo: v6.flowinfo(),
            scope_id: v6.scope_id(),
        },
    }
}

const fn os_to_socket_addr(addr: OsSockAddr) -> SocketAddr {
    match addr {
        OsSockAddr::V4 { ip, port } => {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from_octets(ip), port))
        }
        OsSockAddr::V6 {
            ip,
            port,
            flowinfo,
            scope_id,
        } => SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from_octets(ip),
            port,
            flowinfo,
            scope_id,
        )),
    }
}

// =============================================================================
// `KqueueReactor`
// =============================================================================

/// Complete single-shard Darwin `kevent64` reactor executing the 5-stage deterministic tick loop.
pub struct KqueueReactor<'a> {
    executor: ShardExecutor<'a>,
    kq_fd: Fd,
    kq_closed: bool,
    remote_wake: &'a KqueueRemoteWake,
    disk_pool: DarwinDiskPool<'a>,
    disk_sched: DiskIoScheduler<'a>,
    clock: OsClock,
    timer_precision: TimerPrecision,
    timer_armed: bool,
    fd_table: FdTable<'a>,
    wait_slots: &'a mut [WaitSlot],
    changes: &'a mut [Kevent64],
    changes_len: usize,
    events_scratch: &'a mut [Kevent64],
    synthetic_cqes: RingBuf<'a, Completion>,
    cqe_scratch: &'a mut [Completion],
    pbuf: Option<KqueueProvidedBufGroup<'a>>,
    shared_listeners: [Option<&'a DarwinSharedTcpListener>; MAX_SHARED_LISTENERS],
    shard_id: ShardId,
    max_polls_per_tick: usize,
    max_reap_per_tick: usize,
    synced_groups: u8,
    smp_binding: Option<&'a dyn SmpReactorHooks>,
    foreign_pool: Option<&'a IoPool<'a>>,
    last_mono_ns: u64,
    last_boot_ns: u64,
    resume_gap_threshold_ns: u64,
}

impl fmt::Debug for KqueueReactor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KqueueReactor")
            .field("shard_id", &self.shard_id)
            .field("executor", &self.executor)
            .field("disk_sched", &self.disk_sched)
            .field("disk_inflight", &self.disk_pool.total_inflight)
            .finish()
    }
}

impl Drop for KqueueReactor<'_> {
    fn drop(&mut self) {
        self.shutdown_and_drain();
    }
}

impl<'a> KqueueReactor<'a> {
    /// Carves a complete Darwin `kevent64` reactor + disk worker pool from `arena`.
    #[allow(clippy::too_many_lines)]
    pub fn new_in(
        arena: &mut Arena<'a>,
        clock: OsClock,
        mut cfg: KqueueReactorConfig,
    ) -> Result<Self, RuntimeError> {
        if cfg!(feature = "hosted") && !carbyne_sys::os::embed::is_attached() {
            return Err(RuntimeError::NotInitialized);
        }

        if cfg.shard.initial_now == Instant::EPOCH {
            cfg.shard.initial_now = clock.now();
        }

        let kq_fd = os_darwin::kqueue().map_err(|_| RuntimeError::UnsupportedKernel)?;

        // Register `EVFILT_USER` immediately so cross-thread wakeups work as soon as the shard lives.
        let wake_reg = Kevent64 {
            ident: KQ_WAKE_IDENT,
            filter: EVFILT_USER,
            flags: EV_ADD | EV_CLEAR,
            fflags: 0,
            data: 0,
            udata: UDATA_WAKE,
            ext: [0; 2],
        };
        if os_darwin::kevent64(kq_fd, &[wake_reg], &mut [], true, None).is_err() {
            let _ = os_fs::close(kq_fd);
            return Err(RuntimeError::UnsupportedKernel);
        }

        let remote_wake: &'a KqueueRemoteWake = match arena.alloc_val(KqueueRemoteWake::new(kq_fd))
        {
            Ok(w) => &*w,
            Err(err) => {
                let _ = os_fs::close(kq_fd);
                return Err(RuntimeError::Alloc(err));
            }
        };

        let executor = match ShardExecutor::new_in_with_notify(arena, cfg.shard, Some(remote_wake))
        {
            Ok(ex) => ex,
            Err(err) => {
                remote_wake.close();
                let _ = os_fs::close(kq_fd);
                return Err(err);
            }
        };

        let max_io = cfg.shard.max_inflight_io.max(8);
        let disk_sched = match DiskIoScheduler::new_in(
            arena,
            max_io,
            cfg.shard.default_shares,
            cfg.disk_sched,
        ) {
            Ok(ds) => ds,
            Err(err) => {
                remote_wake.close();
                let _ = os_fs::close(kq_fd);
                return Err(RuntimeError::Alloc(err));
            }
        };

        let fd_table = match FdTable::new_in(arena, max_io) {
            Ok(t) => t,
            Err(err) => {
                remote_wake.close();
                let _ = os_fs::close(kq_fd);
                return Err(RuntimeError::Alloc(err));
            }
        };

        let wait_slots = match arena.alloc_with(max_io as usize, |_| WaitSlot::EMPTY) {
            Ok(s) => s,
            Err(err) => {
                remote_wake.close();
                let _ = os_fs::close(kq_fd);
                return Err(RuntimeError::Alloc(err));
            }
        };

        let changes = match arena.alloc_with(KEVENT_BATCH_CAP, |_| Kevent64::default()) {
            Ok(s) => s,
            Err(err) => {
                remote_wake.close();
                let _ = os_fs::close(kq_fd);
                return Err(RuntimeError::Alloc(err));
            }
        };

        let events_scratch = match arena.alloc_with(KEVENT_BATCH_CAP, |_| Kevent64::default()) {
            Ok(s) => s,
            Err(err) => {
                remote_wake.close();
                let _ = os_fs::close(kq_fd);
                return Err(RuntimeError::Alloc(err));
            }
        };

        let syn_cap = (max_io as usize)
            .saturating_mul(4)
            .max(64)
            .checked_next_power_of_two()
            .unwrap_or(256);
        let synthetic_cqes = match RingBuf::new_in(arena, syn_cap) {
            Ok(r) => r,
            Err(err) => {
                remote_wake.close();
                let _ = os_fs::close(kq_fd);
                return Err(RuntimeError::Alloc(err));
            }
        };

        let reap_cap = cfg.max_reap_per_tick.clamp(16, 512);
        let cqe_scratch = match arena.alloc_with(reap_cap, |_| Completion {
            user_data: 0,
            result: Ok(0),
            flags: CompletionFlags::NONE,
        }) {
            Ok(s) => s,
            Err(err) => {
                remote_wake.close();
                let _ = os_fs::close(kq_fd);
                return Err(RuntimeError::Alloc(err));
            }
        };

        let pbuf = if cfg.pbuf_entries > 0 {
            match KqueueProvidedBufGroup::new_in(arena, cfg.pbuf_entries) {
                Ok(p) => Some(p),
                Err(err) => {
                    remote_wake.close();
                    let _ = os_fs::close(kq_fd);
                    return Err(RuntimeError::Alloc(err));
                }
            }
        } else {
            None
        };

        let disk_pool =
            match DarwinDiskPool::new_in(arena, cfg.disk_workers, max_io as usize, remote_wake) {
                Ok(p) => p,
                Err(err) => {
                    remote_wake.close();
                    let _ = os_fs::close(kq_fd);
                    return Err(err);
                }
            };

        Ok(Self {
            executor,
            kq_fd,
            kq_closed: false,
            remote_wake,
            disk_pool,
            disk_sched,
            clock,
            timer_precision: cfg.timer_precision,
            timer_armed: false,
            fd_table,
            wait_slots,
            changes,
            changes_len: 0,
            events_scratch,
            synthetic_cqes,
            cqe_scratch,
            pbuf,
            shared_listeners: [const { None }; MAX_SHARED_LISTENERS],
            shard_id: cfg.shard.shard_id,
            max_polls_per_tick: cfg.max_polls_per_tick.max(1),
            max_reap_per_tick: reap_cap,
            synced_groups: 1,
            smp_binding: None,
            foreign_pool: None,
            last_mono_ns: carbyne_sys::os::time::now_nanos(
                carbyne_sys::os::time::ClockId::Monotonic,
            )
            .unwrap_or(0),
            last_boot_ns: carbyne_sys::os::time::now_nanos(carbyne_sys::os::time::ClockId::Boot)
                .unwrap_or(0),
            resume_gap_threshold_ns: cfg.shard.resume_gap_threshold.as_nanos(),
        })
    }

    #[must_use]
    #[inline]
    pub const fn ctx(&self) -> ShardCtx<'a> {
        self.executor.ctx()
    }

    #[must_use]
    #[inline]
    pub const fn raw_kqueue_fd(&self) -> Fd {
        self.kq_fd
    }

    #[must_use]
    #[inline]
    pub const fn remote_wake_handle(&self) -> &'a KqueueRemoteWake {
        self.remote_wake
    }

    #[must_use]
    #[inline]
    pub const fn executor(&self) -> &ShardExecutor<'a> {
        &self.executor
    }

    #[inline]
    pub const fn executor_mut(&mut self) -> &mut ShardExecutor<'a> {
        &mut self.executor
    }

    #[must_use]
    #[inline]
    pub const fn disk_scheduler(&self) -> &DiskIoScheduler<'a> {
        &self.disk_sched
    }

    #[inline]
    pub const fn disk_scheduler_mut(&mut self) -> &mut DiskIoScheduler<'a> {
        &mut self.disk_sched
    }

    #[inline]
    pub const fn provided_buf_group_mut(&mut self) -> Option<&mut KqueueProvidedBufGroup<'a>> {
        self.pbuf.as_mut()
    }

    /// Registers `pool` for automatic cross-shard `ForeignIoBuf` reaping in Stage 2.
    #[inline]
    #[allow(clippy::unnecessary_wraps)]
    pub const fn register_io_pool(&mut self, pool: &'a IoPool<'a>) -> Result<BufRegMode, OsError> {
        self.foreign_pool = Some(pool);
        Ok(BufRegMode::None)
    }

    /// Attaches a multi-shard [`DarwinSharedTcpListener`] to this shard's `kqueue` accept-token
    /// coordinator and returns this shard's [`TcpListenerCap`] handle.
    pub fn attach_shared_tcp_listener(
        &mut self,
        shared: &'a DarwinSharedTcpListener,
    ) -> Result<TcpListenerCap, OsError> {
        let raw_fd = shared.raw_fd();
        for existing in self.shared_listeners.iter().flatten() {
            if existing.raw_fd() == raw_fd {
                return Ok(shared.listener_cap());
            }
        }

        for slot in &mut self.shared_listeners {
            if slot.is_none() {
                *slot = Some(shared);
                shared.register_shard(self.shard_id.as_usize(), self.kq_fd);
                return Ok(shared.listener_cap());
            }
        }

        Err(OsError::from_carbyne(ErrorKind::TooManyOpenFiles))
    }

    /// Detaches all shared TCP listeners prior to kqueue teardown.
    pub fn detach_shared_tcp_listeners(&mut self) {
        let sid = self.shard_id.as_usize();
        for slot in &mut self.shared_listeners {
            if let Some(shared) = slot.take() {
                shared.unregister_shard(sid);
            }
        }
    }

    /// Binds a cross-shard [`SmpReactorHooks`] implementation so Stage 2 drains inbound SPSC
    /// notifications, Stage 4 flushes outbound rings + `EVFILT_USER` wakeups, and Stage 5 runs
    /// the `SeqCst` Dekker sleep check.
    #[inline]
    pub fn bind_smp(&mut self, binding: &'a dyn SmpReactorHooks) {
        binding.attach();
        self.smp_binding = Some(binding);
    }

    #[inline]
    pub fn unbind_smp(&mut self) {
        if let Some(smp) = self.smp_binding.take() {
            smp.detach();
        }
    }

    #[inline]
    pub fn spawn<F>(&self, fut: F) -> Result<TaskHandle<'a>, carbyne_collections::FullError<F>>
    where
        F: Future<Output = ()> + 'a,
    {
        self.executor.ctx().spawn(fut)
    }

    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.executor.ctx().active_tasks() == 0
            && self.executor.staged_io_count() == 0
            && self.executor.inflight_or_zombie_io() == 0
            && self.disk_sched.queued_count() == 0
            && self.disk_pool.total_inflight == 0
            && self.executor.peek_orphaned_open().is_none()
            && self.synthetic_cqes.is_empty()
            && !self.disk_pool.has_pending_completions()
            && !self
                .smp_binding
                .is_some_and(SmpReactorHooks::has_pending_work)
    }

    #[inline]
    pub fn tick(&mut self, allow_block: bool) -> Result<TickStats, OsError> {
        self.tick_inner(allow_block, false)
    }

    #[inline]
    pub fn tick_for_mesh(&mut self, allow_block: bool) -> Result<TickStats, OsError> {
        self.tick_inner(allow_block, true)
    }

    fn tick_inner(&mut self, allow_block: bool, park_on_smp: bool) -> Result<TickStats, OsError> {
        // Stage 1: Sample clock once & batch-expire due `TimerWheel` timers.
        let now = self.clock.now();
        let expired_timers = self.executor.advance_time(now);

        // Stage 2: Reap disk worker, kqueue, and synthetic CQEs + close orphaned fds.
        let reaped_cqes = self.reap_stage()?;

        // Stage 2b: Let in this tick's share of the admissions reaped so far.
        let _ = self.executor.admit_completions();

        // Stage 3: Poll runnable tasks ordered by `SchedGroup` `vruntime` + `Coop` budget.
        self.sync_sched_group_shares();
        let (polled_tasks, completed_tasks) =
            self.executor.poll_ready_tasks(self.max_polls_per_tick);

        // Stage 4: Batch-flush cancellations, staged ops, and admissible `DiskIoScheduler` tickets.
        let flushed_io = self.flush_stage();
        self.executor
            .report_tick(polled_tasks, self.foreign_pool, || self.clock.now());

        // Stage 5: Single `kevent64` call (non-blocking `KEVENT_FLAG_IMMEDIATE` or timed wait).
        self.enter_stage(allow_block, park_on_smp)?;
        self.check_suspension_jump();

        Ok(TickStats {
            expired_timers,
            reaped_cqes,
            polled_tasks,
            completed_tasks,
            flushed_io,
        })
    }

    fn check_suspension_jump(&mut self) {
        if self.resume_gap_threshold_ns == 0 {
            return;
        }

        let Ok(now_mono) =
            carbyne_sys::os::time::now_nanos(carbyne_sys::os::time::ClockId::Monotonic)
        else {
            return;
        };
        let Ok(now_boot) = carbyne_sys::os::time::now_nanos(carbyne_sys::os::time::ClockId::Boot)
        else {
            return;
        };

        if let Some(gap) = crate::detect_suspension_gap(
            self.last_mono_ns,
            self.last_boot_ns,
            now_mono,
            now_boot,
            self.resume_gap_threshold_ns,
        ) {
            self.executor.record_resume(gap);
        }

        self.last_mono_ns = now_mono;
        self.last_boot_ns = now_boot;
    }

    /// Pops any pending [`crate::LifecycleEvent`] (such as `Resumed { gap }` after app suspension).
    #[must_use]
    #[inline]
    pub fn take_lifecycle_event(&self) -> Option<crate::LifecycleEvent> {
        self.executor.take_lifecycle_event()
    }

    /// Monotonically increasing counter of app-suspension resume events observed on this shard.
    #[must_use]
    #[inline]
    pub const fn resume_epoch(&self) -> u64 {
        self.executor.resume_epoch()
    }

    pub fn run_until_done(&mut self) -> Result<u64, OsError> {
        let mut ticks = 0u64;
        while !self.is_quiescent() {
            let _ = self.tick(true)?;
            ticks = ticks.wrapping_add(1);
        }

        Ok(ticks)
    }

    /// Cancels all tasks, drains all in-flight disk worker ops (retaining `Zombie` `IoBuf` leases
    /// until workers complete), joins all disk worker threads, and closes the `kqueue` descriptor.
    pub fn shutdown_and_drain(&mut self) {
        if self.kq_closed {
            return;
        }

        self.unbind_smp();
        self.detach_shared_tcp_listeners();
        self.executor.clear_remote_wake_notify();
        self.executor.cancel_all_tasks_for_shutdown();

        loop {
            let _ = self.drain_cancel_requests();
            self.drain_orphaned_opens();
            let _ = self.reap_stage();
            let _ = self.executor.admit_all_completions();

            let done = self.executor.inflight_or_zombie_io() == 0
                && self.executor.peek_cancel_request().is_none()
                && self.executor.peek_orphaned_open().is_none()
                && self.disk_pool.total_inflight == 0
                && !self.disk_pool.has_pending_completions()
                && self.synthetic_cqes.is_empty();

            if done {
                break;
            }

            // Wait briefly for in-flight disk workers to finish and trigger `EVFILT_USER`.
            self.remote_wake.clear_pending();
            if self.disk_pool.has_pending_completions() {
                continue;
            }

            let _ = self.kevent_wait_bounded(Some(Duration::from_millis_saturating(10)));
        }

        self.disk_pool.shutdown_and_join();
        self.remote_wake.close();
        let _ = os_fs::close(self.kq_fd);
        self.kq_closed = true;
    }

    // -------------------------------------------------------------------------
    // Shared Listener Lookup
    // -------------------------------------------------------------------------

    #[inline]
    fn shared_listener_for(&self, raw_fd: i32) -> Option<&'a DarwinSharedTcpListener> {
        for slot in &self.shared_listeners {
            if let Some(shared) = *slot
                && shared.raw_fd() == raw_fd
            {
                return Some(shared);
            }
        }

        None
    }

    // -------------------------------------------------------------------------
    // Changelist Batching & `kevent64` Invocation
    // -------------------------------------------------------------------------

    fn push_change(&mut self, ev: Kevent64) {
        if self.changes_len >= self.changes.len() {
            let _ = self.flush_changes_and_reap_immediate();
        }

        if let Some(slot) = self.changes.get_mut(self.changes_len) {
            *slot = ev;
            self.changes_len += 1;
        }
    }

    fn queue_arm_fd(&mut self, fd: i32, filter: i16) {
        let udata = if filter == EVFILT_READ {
            UDATA_FD_READ
        } else {
            UDATA_FD_WRITE
        };
        self.push_change(Kevent64 {
            ident: u64::from(fd.cast_unsigned()),
            filter,
            flags: EV_ADD | EV_ENABLE | EV_DISPATCH,
            fflags: 0,
            data: 0,
            udata,
            ext: [0; 2],
        });
    }

    fn queue_delete_fd(&mut self, fd: i32, filter: i16) {
        self.push_change(Kevent64 {
            ident: u64::from(fd.cast_unsigned()),
            filter,
            flags: EV_DELETE,
            fflags: 0,
            data: 0,
            udata: UDATA_DELETE,
            ext: [0; 2],
        });
    }

    fn queue_timer_change(&mut self, timeout: Option<Duration>) {
        match timeout {
            Some(dur) => {
                let ns = dur.as_nanos().clamp(1, i64::MAX as u64);
                let (fflags, ext1) = match self.timer_precision {
                    TimerPrecision::Precise => (NOTE_NSECONDS | NOTE_CRITICAL, 0u64),
                    TimerPrecision::Coalesced { leeway } => {
                        (NOTE_NSECONDS | NOTE_LEEWAY, leeway.as_nanos())
                    }
                };
                self.push_change(Kevent64 {
                    ident: KQ_TIMER_IDENT,
                    filter: EVFILT_TIMER,
                    flags: EV_ADD | EV_ENABLE | EV_ONESHOT,
                    fflags,
                    data: ns.cast_signed(),
                    udata: UDATA_TIMER,
                    ext: [0, ext1],
                });
                self.timer_armed = true;
            }
            None => {
                if self.timer_armed {
                    self.push_change(Kevent64 {
                        ident: KQ_TIMER_IDENT,
                        filter: EVFILT_TIMER,
                        flags: EV_DELETE,
                        fflags: 0,
                        data: 0,
                        udata: UDATA_DELETE,
                        ext: [0; 2],
                    });
                    self.timer_armed = false;
                }
            }
        }
    }

    fn flush_changes_and_reap_immediate(&mut self) -> Result<usize, OsError> {
        if self.kq_closed {
            self.changes_len = 0;
            return Ok(0);
        }

        let nchanges = self.changes_len;
        self.changes_len = 0;
        let Some(ch_slice) = self.changes.get(..nchanges) else {
            return Ok(0);
        };

        let n = match os_darwin::kevent64(self.kq_fd, ch_slice, self.events_scratch, true, None) {
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => 0,
            Err(err) => return Err(err),
        };

        self.process_kevents(n);
        Ok(n)
    }

    fn kevent_wait_bounded(&mut self, timeout: Option<Duration>) -> Result<usize, OsError> {
        if self.kq_closed {
            return Ok(0);
        }

        self.queue_timer_change(timeout);
        let nchanges = self.changes_len;
        self.changes_len = 0;
        let Some(ch_slice) = self.changes.get(..nchanges) else {
            return Ok(0);
        };

        let n = match os_darwin::kevent64(self.kq_fd, ch_slice, self.events_scratch, false, None) {
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => 0,
            Err(err) => return Err(err),
        };

        self.process_kevents(n);
        Ok(n)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn process_kevents(&mut self, count: usize) {
        let mut local_evs = [Kevent64::default(); KEVENT_BATCH_CAP];
        let take = count.min(KEVENT_BATCH_CAP).min(self.events_scratch.len());
        if let (Some(dst), Some(src)) = (local_evs.get_mut(..take), self.events_scratch.get(..take))
        {
            dst.copy_from_slice(src);
        }

        for ev in local_evs.iter().take(take) {
            if (ev.flags & EV_ERROR) != 0 {
                self.handle_ev_error(*ev);
                continue;
            }

            if ev.filter == EVFILT_USER && ev.ident == KQ_WAKE_IDENT {
                self.remote_wake.clear_pending();
                continue;
            }

            if ev.filter == EVFILT_TIMER && ev.ident == KQ_TIMER_IDENT {
                self.timer_armed = false;
                continue;
            }

            if ev.filter == os_darwin::EVFILT_PROC && (ev.udata & UDATA_PROC_TAG) != 0 {
                let slot_idx = (ev.udata & !UDATA_PROC_TAG) as usize;
                if let Some(ws) = self.wait_slots.get(slot_idx).copied()
                    && ws.kind == WaitKindSlot::Proc
                    && let Some(key) = ws.key
                {
                    self.clear_wait_slot(slot_idx);
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Ok(ev.data.cast_unsigned() as u32),
                        CompletionFlags::NONE,
                    ));
                }
                continue;
            }

            let fd = ev.ident as i32;
            if ev.filter == EVFILT_READ {
                self.on_fd_readable(fd, ev.flags, ev.fflags);
            } else if ev.filter == EVFILT_WRITE {
                self.on_fd_writable(fd, ev.flags, ev.fflags);
            }
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn handle_ev_error(&mut self, ev: Kevent64) {
        if ev.data == 0
            || ev.udata == UDATA_DELETE
            || ev.udata == UDATA_TIMER
            || ev.udata == UDATA_WAKE
        {
            return;
        }

        if ev.filter == os_darwin::EVFILT_PROC && (ev.udata & UDATA_PROC_TAG) != 0 {
            let slot_idx = (ev.udata & !UDATA_PROC_TAG) as usize;
            if let Some(ws) = self.wait_slots.get(slot_idx).copied()
                && ws.kind == WaitKindSlot::Proc
                && let Some(key) = ws.key
            {
                self.clear_wait_slot(slot_idx);
                // XNU reports `EV_ERROR` with `data == ESRCH` when registering `EVFILT_PROC` on an
                // already-exited zombie child (E11, E29); wake the waiter so `waitpid(WNOHANG)`
                // reaps it immediately.
                let res = if ev.data == DARWIN_ESRCH {
                    Ok(0)
                } else {
                    Err(OsError::from_darwin(ev.data as i32))
                };
                let _ = self.synthetic_cqes.try_push(Completion::for_key(
                    key,
                    res,
                    CompletionFlags::NONE,
                ));
            }
            return;
        }

        let fd = ev.ident as i32;
        let err = OsError::from_darwin(ev.data as i32);
        let Some(fd_idx) = self.fd_table.find_idx(fd) else {
            return;
        };

        if ev.filter == EVFILT_READ {
            if let Some(e) = self.fd_table.get_mut(fd_idx) {
                e.read_armed = false;
            }

            while let Some(slot_idx) = self.pop_read_head(fd_idx) {
                if let Some(ws) = self.wait_slots.get(slot_idx).copied() {
                    if ws.in_write_q {
                        self.unlink_write(fd_idx, slot_idx);
                    }

                    self.clear_wait_slot(slot_idx);
                    if let Some(key) = ws.key {
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            key,
                            Err(err),
                            CompletionFlags::NONE,
                        ));
                    }
                }
            }
        } else if ev.filter == EVFILT_WRITE {
            if let Some(e) = self.fd_table.get_mut(fd_idx) {
                e.write_armed = false;
            }

            while let Some(slot_idx) = self.pop_write_head(fd_idx) {
                if let Some(ws) = self.wait_slots.get(slot_idx).copied() {
                    if ws.in_read_q {
                        self.unlink_read(fd_idx, slot_idx);
                    }

                    self.clear_wait_slot(slot_idx);
                    if let Some(key) = ws.key {
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            key,
                            Err(err),
                            CompletionFlags::NONE,
                        ));
                    }
                }
            }
        }

        self.fd_table.maybe_remove_idle(fd_idx);
    }

    // -------------------------------------------------------------------------
    // Intrusive Per-FD Wait Queue Operations
    // -------------------------------------------------------------------------

    #[allow(clippy::cast_possible_truncation)]
    fn push_read_tail(&mut self, fd_idx: usize, slot_idx: usize) {
        let Some(entry) = self.fd_table.get_mut(fd_idx) else {
            return;
        };

        let old_tail = entry.read_tail;
        let idx_u32 = slot_idx as u32;
        if old_tail == NONE_U32 {
            entry.read_head = idx_u32;
            entry.read_tail = idx_u32;
        } else {
            entry.read_tail = idx_u32;
            if let Some(prev) = self.wait_slots.get_mut(old_tail as usize) {
                prev.read_next = idx_u32;
            }
        }

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            ws.in_read_q = true;
            ws.read_prev = old_tail;
            ws.read_next = NONE_U32;
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn push_read_front(&mut self, fd_idx: usize, slot_idx: usize) {
        let Some(entry) = self.fd_table.get_mut(fd_idx) else {
            return;
        };

        let old_head = entry.read_head;
        let idx_u32 = slot_idx as u32;
        entry.read_head = idx_u32;
        if old_head == NONE_U32 {
            entry.read_tail = idx_u32;
        } else if let Some(next) = self.wait_slots.get_mut(old_head as usize) {
            next.read_prev = idx_u32;
        }

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            ws.in_read_q = true;
            ws.read_prev = NONE_U32;
            ws.read_next = old_head;
        }
    }

    fn pop_read_head(&mut self, fd_idx: usize) -> Option<usize> {
        let head = self.fd_table.get_mut(fd_idx)?.read_head;
        if head == NONE_U32 {
            return None;
        }

        let idx = head as usize;
        self.unlink_read(fd_idx, idx);
        Some(idx)
    }

    fn unlink_read(&mut self, fd_idx: usize, slot_idx: usize) {
        let Some(ws) = self.wait_slots.get_mut(slot_idx) else {
            return;
        };

        if !ws.in_read_q {
            return;
        }

        let prev = ws.read_prev;
        let next = ws.read_next;
        ws.in_read_q = false;
        ws.read_prev = NONE_U32;
        ws.read_next = NONE_U32;

        if prev == NONE_U32 {
            if let Some(e) = self.fd_table.get_mut(fd_idx) {
                e.read_head = next;
            }
        } else if let Some(p) = self.wait_slots.get_mut(prev as usize) {
            p.read_next = next;
        }

        if next == NONE_U32 {
            if let Some(e) = self.fd_table.get_mut(fd_idx) {
                e.read_tail = prev;
            }
        } else if let Some(n) = self.wait_slots.get_mut(next as usize) {
            n.read_prev = prev;
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn push_write_tail(&mut self, fd_idx: usize, slot_idx: usize) {
        let Some(entry) = self.fd_table.get_mut(fd_idx) else {
            return;
        };

        let old_tail = entry.write_tail;
        let idx_u32 = slot_idx as u32;
        if old_tail == NONE_U32 {
            entry.write_head = idx_u32;
            entry.write_tail = idx_u32;
        } else {
            entry.write_tail = idx_u32;
            if let Some(prev) = self.wait_slots.get_mut(old_tail as usize) {
                prev.write_next = idx_u32;
            }
        }

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            ws.in_write_q = true;
            ws.write_prev = old_tail;
            ws.write_next = NONE_U32;
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn push_write_front(&mut self, fd_idx: usize, slot_idx: usize) {
        let Some(entry) = self.fd_table.get_mut(fd_idx) else {
            return;
        };

        let old_head = entry.write_head;
        let idx_u32 = slot_idx as u32;
        entry.write_head = idx_u32;
        if old_head == NONE_U32 {
            entry.write_tail = idx_u32;
        } else if let Some(next) = self.wait_slots.get_mut(old_head as usize) {
            next.write_prev = idx_u32;
        }

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            ws.in_write_q = true;
            ws.write_prev = NONE_U32;
            ws.write_next = old_head;
        }
    }

    fn pop_write_head(&mut self, fd_idx: usize) -> Option<usize> {
        let head = self.fd_table.get_mut(fd_idx)?.write_head;
        if head == NONE_U32 {
            return None;
        }

        let idx = head as usize;
        self.unlink_write(fd_idx, idx);
        Some(idx)
    }

    fn unlink_write(&mut self, fd_idx: usize, slot_idx: usize) {
        let Some(ws) = self.wait_slots.get_mut(slot_idx) else {
            return;
        };

        if !ws.in_write_q {
            return;
        }

        let prev = ws.write_prev;
        let next = ws.write_next;
        ws.in_write_q = false;
        ws.write_prev = NONE_U32;
        ws.write_next = NONE_U32;

        if prev == NONE_U32 {
            if let Some(e) = self.fd_table.get_mut(fd_idx) {
                e.write_head = next;
            }
        } else if let Some(p) = self.wait_slots.get_mut(prev as usize) {
            p.write_next = next;
        }

        if next == NONE_U32 {
            if let Some(e) = self.fd_table.get_mut(fd_idx) {
                e.write_tail = prev;
            }
        } else if let Some(n) = self.wait_slots.get_mut(next as usize) {
            n.write_prev = prev;
        }
    }

    #[inline]
    fn clear_wait_slot(&mut self, slot_idx: usize) {
        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            *ws = WaitSlot::EMPTY;
        }
    }

    // -------------------------------------------------------------------------
    // Readiness Wakeup Handlers (`EVFILT_READ` / `EVFILT_WRITE`)
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn on_fd_readable(&mut self, fd: i32, ev_flags: u16, filter_flags: u32) {
        let Some(fd_idx) = self.fd_table.find_idx(fd) else {
            return;
        };

        if let Some(e) = self.fd_table.get_mut(fd_idx) {
            e.read_armed = false;
        }

        let shared_listener = self.shared_listener_for(fd);
        let max_shared_batch =
            shared_listener.map_or(u32::MAX, DarwinSharedTcpListener::batch_size);
        let mut accepted_on_shared = 0u32;

        while !self.synthetic_cqes.is_full() {
            if shared_listener.is_some() && accepted_on_shared >= max_shared_batch {
                break;
            }

            let Some(slot_idx) = self.pop_read_head(fd_idx) else {
                break;
            };

            let Some(ws) = self.wait_slots.get(slot_idx).copied() else {
                continue;
            };
            let Some(ws_key) = ws.key else {
                self.clear_wait_slot(slot_idx);
                continue;
            };

            match ws.op {
                OpDescriptor::PollAdd { .. } => {
                    if ws.in_write_q {
                        self.unlink_write(fd_idx, slot_idx);
                    }

                    let mut ready = Interest::READABLE;
                    if (ev_flags & EV_EOF) != 0 {
                        ready = ready.union(Interest::HANGUP);
                    }

                    if filter_flags != 0 {
                        ready = ready.union(Interest::ERROR);
                    }

                    self.clear_wait_slot(slot_idx);
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        ws_key,
                        Ok(u32::from(ready.bits())),
                        CompletionFlags::NONE,
                    ));
                }
                OpDescriptor::Accept {
                    multishot: true, ..
                } => {
                    let cap = if shared_listener.is_some() {
                        (max_shared_batch.saturating_sub(accepted_on_shared) as usize)
                            .min(MAX_MULTISHOT_PER_TICK)
                    } else {
                        MAX_MULTISHOT_PER_TICK
                    };
                    let (n_acc, terminal) = self.drain_multishot_accept(ws_key, fd, cap);
                    accepted_on_shared = accepted_on_shared.saturating_add(n_acc);
                    if terminal {
                        self.clear_wait_slot(slot_idx);
                    } else {
                        self.push_read_front(fd_idx, slot_idx);
                        break;
                    }
                }
                OpDescriptor::Recv {
                    flags,
                    multishot: true,
                    ..
                } => {
                    let terminal = self.drain_multishot_recv(ws_key, fd, flags);
                    if terminal {
                        self.clear_wait_slot(slot_idx);
                    } else {
                        self.push_read_front(fd_idx, slot_idx);
                        break;
                    }
                }
                _ => {
                    if let Some(res) = self.try_exec_read_op(ws.op, ws.dma_ptr, ws.dma_len) {
                        if matches!(ws.op, OpDescriptor::Accept { .. }) && res.is_ok() {
                            accepted_on_shared = accepted_on_shared.saturating_add(1);
                        }

                        self.clear_wait_slot(slot_idx);
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            ws_key,
                            res,
                            CompletionFlags::NONE,
                        ));
                    } else {
                        self.push_read_front(fd_idx, slot_idx);
                        break;
                    }
                }
            }
        }

        let still_has_readers = self
            .fd_table
            .get_mut(fd_idx)
            .is_some_and(|e| e.read_head != NONE_U32);

        if let Some(shared) = shared_listener {
            let sid = self.shard_id.as_usize();
            if accepted_on_shared > 0 || !still_has_readers {
                let keep_self = shared.rotate_after_accept(sid, still_has_readers);
                if keep_self
                    && let Some(e) = self.fd_table.get_mut(fd_idx)
                    && !e.read_armed
                {
                    e.read_armed = true;
                    self.queue_arm_fd(fd, EVFILT_READ);
                }
            } else if still_has_readers
                && let Some(e) = self.fd_table.get_mut(fd_idx)
                && !e.read_armed
            {
                e.read_armed = true;
                self.queue_arm_fd(fd, EVFILT_READ);
            }
        } else if still_has_readers
            && let Some(e) = self.fd_table.get_mut(fd_idx)
            && !e.read_armed
        {
            e.read_armed = true;
            self.queue_arm_fd(fd, EVFILT_READ);
        }

        self.fd_table.maybe_remove_idle(fd_idx);
    }

    fn on_fd_writable(&mut self, fd: i32, ev_flags: u16, filter_flags: u32) {
        let Some(fd_idx) = self.fd_table.find_idx(fd) else {
            return;
        };

        if let Some(e) = self.fd_table.get_mut(fd_idx) {
            e.write_armed = false;
        }

        while !self.synthetic_cqes.is_full() {
            let Some(slot_idx) = self.pop_write_head(fd_idx) else {
                break;
            };

            let Some(ws) = self.wait_slots.get(slot_idx).copied() else {
                continue;
            };
            let Some(ws_key) = ws.key else {
                self.clear_wait_slot(slot_idx);
                continue;
            };

            match ws.op {
                OpDescriptor::PollAdd { .. } => {
                    if ws.in_read_q {
                        self.unlink_read(fd_idx, slot_idx);
                    }

                    let mut ready = Interest::WRITABLE;
                    if (ev_flags & EV_EOF) != 0 {
                        ready = ready.union(Interest::HANGUP);
                    }

                    if filter_flags != 0 {
                        ready = ready.union(Interest::ERROR);
                    }

                    self.clear_wait_slot(slot_idx);
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        ws_key,
                        Ok(u32::from(ready.bits())),
                        CompletionFlags::NONE,
                    ));
                }
                OpDescriptor::Connect { .. } => {
                    let res = os_darwin::net_take_so_error(Fd::from_raw_fd(fd)).map(|()| 0u32);
                    self.clear_wait_slot(slot_idx);
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        ws_key,
                        res,
                        CompletionFlags::NONE,
                    ));
                }
                _ => {
                    if let Some(res) = self.try_exec_write_op(ws.op, ws.dma_ptr, ws.dma_len) {
                        self.clear_wait_slot(slot_idx);
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            ws_key,
                            res,
                            CompletionFlags::NONE,
                        ));
                    } else {
                        self.push_write_front(fd_idx, slot_idx);
                        break;
                    }
                }
            }
        }

        let still_has_writers = self
            .fd_table
            .get_mut(fd_idx)
            .is_some_and(|e| e.write_head != NONE_U32);
        if still_has_writers
            && let Some(e) = self.fd_table.get_mut(fd_idx)
            && !e.write_armed
        {
            e.write_armed = true;
            self.queue_arm_fd(fd, EVFILT_WRITE);
        }

        self.fd_table.maybe_remove_idle(fd_idx);
    }

    // -------------------------------------------------------------------------
    // Non-Blocking Socket & Stream Syscall Execution
    // -------------------------------------------------------------------------

    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    fn try_accept_one(
        fd: i32,
        dma_ptr: *mut u8,
        dma_len: u32,
        write_peer: bool,
    ) -> Option<Result<u32, OsError>> {
        loop {
            match os_darwin::net_accept(Fd::from_raw_fd(fd)) {
                Ok((client_fd, peer_opt)) => {
                    // Standalone builds rely on `POSIX_SPAWN_CLOEXEC_DEFAULT` (E29), saving an
                    // `fcntl` per accept. Hosted builds always set `FD_CLOEXEC` explicitly (§4.10).
                    #[cfg(feature = "hosted")]
                    if let Err(err) = os_darwin::set_cloexec(client_fd) {
                        let _ = os_fs::close(client_fd);
                        return Some(Err(err));
                    }

                    if write_peer
                        && !dma_ptr.is_null()
                        && dma_len >= SockAddrStorage::SIZE
                        && let Some(peer) = peer_opt
                    {
                        let (storage, _) =
                            SockAddrStorage::from_socket_addr(os_to_socket_addr(peer));
                        // SAFETY: Caller verified `dma_ptr` has `>= 128` writable bytes.
                        let dst = unsafe {
                            core::slice::from_raw_parts_mut(dma_ptr, SockAddrStorage::SIZE as usize)
                        };
                        dst.copy_from_slice(storage.as_bytes());
                    }

                    return Some(Ok(client_fd.as_raw_fd().cast_unsigned()));
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                Err(err) => return Some(Err(err)),
            }
        }
    }

    /// Reserves `wait_slots.len() + 16` slots in `synthetic_cqes` so multishot `MORE` bursts
    /// can never starve terminal completions (close, cancel, disk, error).
    #[inline]
    const fn has_multishot_headroom(&self) -> bool {
        let free = self
            .synthetic_cqes
            .capacity()
            .saturating_sub(self.synthetic_cqes.len());
        free > self.wait_slots.len().saturating_add(16)
    }

    fn drain_multishot_accept(&mut self, key: SlotKey, fd: i32, max_count: usize) -> (u32, bool) {
        let mut accepted = 0u32;
        for _ in 0..max_count {
            if !self.has_multishot_headroom() {
                break;
            }

            match Self::try_accept_one(fd, ptr::null_mut(), 0, false) {
                Some(Ok(client_u32)) => {
                    accepted = accepted.saturating_add(1);
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Ok(client_u32),
                        CompletionFlags::MORE,
                    ));
                }
                Some(Err(err)) => {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Err(err),
                        CompletionFlags::NONE,
                    ));
                    return (accepted, true);
                }
                None => return (accepted, false),
            }
        }

        (accepted, false)
    }

    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    fn drain_multishot_recv(&mut self, key: SlotKey, fd: i32, flags: u32) -> bool {
        for _ in 0..MAX_MULTISHOT_PER_TICK {
            if !self.has_multishot_headroom() {
                break;
            }

            let Some(buf_entry) = self.pbuf.as_mut().and_then(KqueueProvidedBufGroup::pop) else {
                let _ = self.synthetic_cqes.try_push(Completion::for_key(
                    key,
                    Err(OsError::out_of_memory()),
                    CompletionFlags::NONE,
                ));
                return true;
            };

            let slice = if buf_entry.ptr.is_null() || buf_entry.len == 0 {
                &mut [][..]
            } else {
                // SAFETY: Caller published a live writable buffer `(ptr, len)` in `ProvidedBufGroup`.
                unsafe { core::slice::from_raw_parts_mut(buf_entry.ptr, buf_entry.len as usize) }
            };

            let recv_res = loop {
                match os_darwin::net_recv(Fd::from_raw_fd(fd), slice, flags) {
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    other => break other,
                }
            };

            match recv_res {
                Ok(0) => {
                    if let Some(pbuf) = &mut self.pbuf {
                        pbuf.return_unused(buf_entry);
                    }

                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Ok(0),
                        CompletionFlags::NONE,
                    ));
                    return true;
                }
                Ok(n) => {
                    let cflags = CompletionFlags::from_raw(
                        CompletionFlags::MORE.bits()
                            | CompletionFlags::BUFFER.bits()
                            | (u32::from(buf_entry.bid) << 16),
                    );
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Ok(n as u32),
                        cflags,
                    ));
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if let Some(pbuf) = &mut self.pbuf {
                        pbuf.return_unused(buf_entry);
                    }

                    return false;
                }
                Err(err) => {
                    if let Some(pbuf) = &mut self.pbuf {
                        pbuf.return_unused(buf_entry);
                    }

                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Err(err),
                        CompletionFlags::NONE,
                    ));
                    return true;
                }
            }
        }

        false
    }

    #[allow(
        unsafe_code,
        clippy::cast_possible_truncation,
        clippy::unused_self,
        clippy::too_many_lines
    )]
    fn try_exec_read_op(
        &self,
        op: OpDescriptor,
        dma_ptr: *mut u8,
        dma_len: u32,
    ) -> Option<Result<u32, OsError>> {
        match op {
            OpDescriptor::Accept {
                listener: RawIoHandle::OsFd(lfd),
                multishot: false,
                ..
            } => Self::try_accept_one(lfd.as_raw_fd(), dma_ptr, dma_len, true),
            OpDescriptor::Recv {
                sock: RawIoHandle::OsFd(sfd),
                len,
                flags,
                multishot: false,
            } => {
                let want = len.min(dma_len) as usize;
                let slice = if want == 0 {
                    &mut [][..]
                } else if dma_ptr.is_null() {
                    return Some(Err(OsError::invalid_input()));
                } else {
                    // SAFETY: `InFlightTable` pins writable `ReadBuf`/`ReadSlice` of `>= want` bytes.
                    unsafe { core::slice::from_raw_parts_mut(dma_ptr, want) }
                };

                loop {
                    match os_darwin::net_recv(sfd, slice, flags) {
                        Ok(n) => return Some(Ok(n as u32)),
                        Err(err) if err.kind() == ErrorKind::Interrupted => {}
                        Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                        Err(err) => return Some(Err(err)),
                    }
                }
            }
            OpDescriptor::RecvFrom {
                sock: RawIoHandle::OsFd(sfd),
                len,
                flags,
                with_peer,
            } => {
                if with_peer {
                    let prefix = SockAddrStorage::SIZE;
                    if dma_ptr.is_null() || dma_len < prefix {
                        return Some(Err(OsError::invalid_input()));
                    }

                    let payload_cap = dma_len - prefix;
                    let want = len.min(payload_cap) as usize;
                    // SAFETY: `dma_ptr` has `>= 128 + want` writable bytes pinned in `InFlightTable`.
                    let full = unsafe {
                        core::slice::from_raw_parts_mut(
                            dma_ptr,
                            (prefix as usize).saturating_add(want),
                        )
                    };
                    let (hdr_slice, payload_slice) = full.split_at_mut(prefix as usize);

                    loop {
                        match os_darwin::net_recvfrom(sfd, payload_slice, flags) {
                            Ok((n, peer_opt)) => {
                                if let Some(peer) = peer_opt {
                                    let (storage, _) =
                                        SockAddrStorage::from_socket_addr(os_to_socket_addr(peer));
                                    hdr_slice.copy_from_slice(storage.as_bytes());
                                } else {
                                    hdr_slice.fill(0);
                                }

                                return Some(Ok(n as u32));
                            }
                            Err(err) if err.kind() == ErrorKind::Interrupted => {}
                            Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                            Err(err) => return Some(Err(err)),
                        }
                    }
                }

                let want = len.min(dma_len) as usize;
                let slice = if want == 0 {
                    &mut [][..]
                } else if dma_ptr.is_null() {
                    return Some(Err(OsError::invalid_input()));
                } else {
                    // SAFETY: `InFlightTable` pins writable buffer of `>= want` bytes.
                    unsafe { core::slice::from_raw_parts_mut(dma_ptr, want) }
                };

                loop {
                    match os_darwin::net_recvfrom(sfd, slice, flags) {
                        Ok((n, _)) => return Some(Ok(n as u32)),
                        Err(err) if err.kind() == ErrorKind::Interrupted => {}
                        Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                        Err(err) => return Some(Err(err)),
                    }
                }
            }
            OpDescriptor::ReadAt {
                handle: RawIoHandle::OsFd(fd),
                offset: u64::MAX,
                len,
                ..
            } => {
                let want = len.min(dma_len) as usize;
                let slice = if want == 0 {
                    &mut [][..]
                } else if dma_ptr.is_null() {
                    return Some(Err(OsError::invalid_input()));
                } else {
                    // SAFETY: `InFlightTable` pins writable buffer of `>= want` bytes.
                    unsafe { core::slice::from_raw_parts_mut(dma_ptr, want) }
                };

                loop {
                    match os_fs::read(fd, slice) {
                        Ok(n) => return Some(Ok(n as u32)),
                        Err(err) if err.kind() == ErrorKind::Interrupted => {}
                        Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                        Err(err) => return Some(Err(err)),
                    }
                }
            }
            _ => Some(Err(OsError::bad_handle())),
        }
    }

    #[allow(unsafe_code, clippy::cast_possible_truncation, clippy::unused_self)]
    fn try_exec_write_op(
        &self,
        op: OpDescriptor,
        dma_ptr: *mut u8,
        dma_len: u32,
    ) -> Option<Result<u32, OsError>> {
        match op {
            OpDescriptor::Send {
                sock: RawIoHandle::OsFd(sfd),
                len,
                flags,
                ..
            } => {
                let want = len.min(dma_len) as usize;
                let slice = if want == 0 {
                    &[][..]
                } else if dma_ptr.is_null() {
                    return Some(Err(OsError::invalid_input()));
                } else {
                    // SAFETY: `InFlightTable` pins readable TX buffer of `>= want` bytes.
                    unsafe { core::slice::from_raw_parts(dma_ptr.cast_const(), want) }
                };

                loop {
                    match os_darwin::net_send(sfd, slice, flags) {
                        Ok(n) => return Some(Ok(n as u32)),
                        Err(err) if err.kind() == ErrorKind::Interrupted => {}
                        Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                        Err(err) => return Some(Err(err)),
                    }
                }
            }
            OpDescriptor::SendTo {
                sock: RawIoHandle::OsFd(sfd),
                peer,
                len,
                flags,
            } => {
                let want = len.min(dma_len) as usize;
                let slice = if want == 0 {
                    &[][..]
                } else if dma_ptr.is_null() {
                    return Some(Err(OsError::invalid_input()));
                } else {
                    // SAFETY: `InFlightTable` pins readable TX buffer of `>= want` bytes.
                    unsafe { core::slice::from_raw_parts(dma_ptr.cast_const(), want) }
                };

                let os_peer = socket_addr_to_os(peer);
                loop {
                    match os_darwin::net_sendto(sfd, slice, os_peer, flags) {
                        Ok(n) => return Some(Ok(n as u32)),
                        Err(err) if err.kind() == ErrorKind::Interrupted => {}
                        Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                        Err(err) => return Some(Err(err)),
                    }
                }
            }
            OpDescriptor::WriteAt {
                handle: RawIoHandle::OsFd(fd),
                offset: u64::MAX,
                len,
                ..
            } => {
                let want = len.min(dma_len) as usize;
                let slice = if want == 0 {
                    &[][..]
                } else if dma_ptr.is_null() {
                    return Some(Err(OsError::invalid_input()));
                } else {
                    // SAFETY: `InFlightTable` pins readable TX buffer of `>= want` bytes.
                    unsafe { core::slice::from_raw_parts(dma_ptr.cast_const(), want) }
                };

                loop {
                    match os_fs::write(fd, slice) {
                        Ok(n) => return Some(Ok(n as u32)),
                        Err(err) if err.kind() == ErrorKind::Interrupted => {}
                        Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                        Err(err) => return Some(Err(err)),
                    }
                }
            }
            _ => Some(Err(OsError::bad_handle())),
        }
    }

    // -------------------------------------------------------------------------
    // Submission Dispatch
    // -------------------------------------------------------------------------

    const fn is_disk_op(op: &OpDescriptor) -> bool {
        matches!(
            *op,
            OpDescriptor::ReadAt { offset, .. } | OpDescriptor::WriteAt { offset, .. }
                if offset != u64::MAX
        ) || matches!(
            *op,
            OpDescriptor::Fsync { .. }
                | OpDescriptor::Fallocate { .. }
                | OpDescriptor::Ftruncate { .. }
                | OpDescriptor::OpenAt2 { .. }
                | OpDescriptor::StatAt { .. }
                | OpDescriptor::Fstat { .. }
                | OpDescriptor::UnlinkAt { .. }
                | OpDescriptor::RenameAt { .. }
                | OpDescriptor::MkdirAt { .. }
        )
    }

    fn disk_op_fds(op: &OpDescriptor) -> (i32, i32) {
        match *op {
            OpDescriptor::ReadAt {
                handle: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::WriteAt {
                handle: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::Fsync {
                handle: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::Fallocate {
                handle: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::Ftruncate {
                handle: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::Fstat {
                handle: RawIoHandle::OsFd(fd),
            }
            | OpDescriptor::OpenAt2 {
                dir: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::StatAt {
                dir: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::UnlinkAt {
                dir: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::MkdirAt {
                dir: RawIoHandle::OsFd(fd),
                ..
            } => (fd.as_raw_fd(), -1),
            OpDescriptor::RenameAt {
                old_dir, new_dir, ..
            } => {
                let f1 = match old_dir {
                    RawIoHandle::OsFd(fd) => fd.as_raw_fd(),
                    _ => -1,
                };
                let f2 = match new_dir {
                    RawIoHandle::OsFd(fd) => fd.as_raw_fd(),
                    _ => -1,
                };
                if f1 == f2 { (f1, -1) } else { (f1, f2) }
            }
            _ => (-1, -1),
        }
    }

    fn note_disk_op_fd(&mut self, raw_fd: i32) {
        if raw_fd >= 0
            && let Some(fd_idx) = self.fd_table.get_or_insert_idx(raw_fd)
            && let Some(e) = self.fd_table.get_mut(fd_idx)
        {
            e.disk_inflight = e.disk_inflight.saturating_add(1);
        }
    }

    fn release_disk_op_fd(
        fd_table: &mut FdTable<'_>,
        wait_slots: &mut [WaitSlot],
        out: &mut RingBuf<'_, Completion>,
        raw_fd: i32,
    ) {
        if raw_fd < 0 {
            return;
        }
        let Some(fd_idx) = fd_table.find_idx(raw_fd) else {
            return;
        };
        let (should_close, pending_close_key) = if let Some(e) = fd_table.get_mut(fd_idx) {
            e.disk_inflight = e.disk_inflight.saturating_sub(1);
            if e.disk_inflight == 0 && (e.pending_close.is_some() || e.detached_close) {
                let close_key = e.pending_close.take();
                e.detached_close = false;
                (true, close_key)
            } else {
                (false, None)
            }
        } else {
            (false, None)
        };

        if should_close {
            let res = os_fs::close(Fd::from_raw_fd(raw_fd)).map(|()| 0u32);
            if let Some(ckey) = pending_close_key {
                if let Some(ws) = wait_slots.get_mut(ckey.index() as usize)
                    && ws.kind == WaitKindSlot::DeferredClose
                    && ws.key == Some(ckey)
                {
                    *ws = WaitSlot::EMPTY;
                }
                let _ = out.try_push(Completion::for_key(ckey, res, CompletionFlags::NONE));
            }
        }
        fd_table.maybe_remove_idle(fd_idx);
    }

    fn drain_disk_completions(&mut self) -> usize {
        let fd_table = &mut self.fd_table;
        let wait_slots = &mut self.wait_slots;
        self.disk_pool
            .drain_completions(&mut self.synthetic_cqes, |comp, out| {
                if let Some(key) = comp.slot_key()
                    && !comp.flags.has_more()
                    && let Some(ws) = wait_slots.get_mut(key.index() as usize)
                    && ws.kind == WaitKindSlot::Disk
                    && ws.key == Some(key)
                {
                    let f1 = ws.fd;
                    let f2 = ws.fd2;
                    *ws = WaitSlot::EMPTY;
                    Self::release_disk_op_fd(fd_table, wait_slots, out, f1);
                    Self::release_disk_op_fd(fd_table, wait_slots, out, f2);
                }
            })
    }

    fn submit_disk_op(
        &mut self,
        key: SlotKey,
        op: OpDescriptor,
        dma_ptr: *mut u8,
        dma_len: u32,
    ) -> bool {
        let slot_idx = key.index() as usize;
        let item = DiskWorkItem {
            key: Some(key),
            op,
            dma_ptr: SendMutPtr(dma_ptr),
            dma_len,
        };
        if !self.disk_pool.submit(item) {
            return false;
        }

        let (fd1, fd2) = Self::disk_op_fds(&op);
        self.note_disk_op_fd(fd1);
        self.note_disk_op_fd(fd2);

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            *ws = WaitSlot {
                kind: WaitKindSlot::Disk,
                key: Some(key),
                op,
                dma_ptr,
                dma_len,
                fd: fd1,
                fd2,
                in_read_q: false,
                in_write_q: false,
                read_prev: NONE_U32,
                read_next: NONE_U32,
                write_prev: NONE_U32,
                write_next: NONE_U32,
            };
        }

        true
    }

    #[allow(clippy::too_many_lines)]
    fn submit_raw_op(
        &mut self,
        key: SlotKey,
        sub: &Submission,
        dma_ptr: *mut u8,
        dma_len: u32,
    ) -> bool {
        if self.synthetic_cqes.is_full() {
            return false;
        }

        if Self::is_disk_op(&sub.op) {
            return self.submit_disk_op(key, sub.op, dma_ptr, dma_len);
        }

        let slot_idx = key.index() as usize;
        match sub.op {
            OpDescriptor::Nop => {
                let _ = self.synthetic_cqes.try_push(Completion::for_key(
                    key,
                    Ok(0),
                    CompletionFlags::NONE,
                ));
                true
            }
            OpDescriptor::Close { handle } => {
                match handle {
                    RawIoHandle::OsFd(fd) => {
                        let raw_fd = fd.as_raw_fd();
                        self.cleanup_fd_before_close(raw_fd);
                        // Defer `close(fd)` while disk workers still hold in-flight ops on this
                        // descriptor so a reused fd integer can never receive a zombie write.
                        if let Some(fd_idx) = self.fd_table.find_idx(raw_fd)
                            && let Some(e) = self.fd_table.get_mut(fd_idx)
                            && e.disk_inflight > 0
                        {
                            e.pending_close = Some(key);
                            if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
                                *ws = WaitSlot {
                                    kind: WaitKindSlot::DeferredClose,
                                    key: Some(key),
                                    op: sub.op,
                                    dma_ptr: ptr::null_mut(),
                                    dma_len: 0,
                                    fd: raw_fd,
                                    fd2: -1,
                                    in_read_q: false,
                                    in_write_q: false,
                                    read_prev: NONE_U32,
                                    read_next: NONE_U32,
                                    write_prev: NONE_U32,
                                    write_next: NONE_U32,
                                };
                            }
                            return true;
                        }
                        let res = os_fs::close(fd).map(|()| 0u32);
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            key,
                            res,
                            CompletionFlags::NONE,
                        ));
                    }
                    _ => {
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            key,
                            Err(OsError::bad_handle()),
                            CompletionFlags::NONE,
                        ));
                    }
                }
                true
            }
            OpDescriptor::Shutdown { sock, how } => {
                let res = match sock {
                    RawIoHandle::OsFd(fd) => os_darwin::net_shutdown(fd, how as u8).map(|()| 0u32),
                    _ => Err(OsError::bad_handle()),
                };
                let _ = self.synthetic_cqes.try_push(Completion::for_key(
                    key,
                    res,
                    CompletionFlags::NONE,
                ));
                true
            }
            OpDescriptor::Connect { sock, peer } => {
                let RawIoHandle::OsFd(sfd) = sock else {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Err(OsError::bad_handle()),
                        CompletionFlags::NONE,
                    ));
                    return true;
                };

                match os_darwin::net_connect(sfd, socket_addr_to_os(peer)) {
                    Ok(true) => {
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            key,
                            Ok(0),
                            CompletionFlags::NONE,
                        ));
                        true
                    }
                    Ok(false) => {
                        self.park_write_op(slot_idx, key, sub.op, dma_ptr, dma_len, sfd.as_raw_fd())
                    }
                    Err(err) => {
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            key,
                            Err(err),
                            CompletionFlags::NONE,
                        ));
                        true
                    }
                }
            }
            OpDescriptor::Accept {
                listener,
                multishot,
                ..
            } => {
                let RawIoHandle::OsFd(lfd) = listener else {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Err(OsError::bad_handle()),
                        CompletionFlags::NONE,
                    ));
                    return true;
                };

                let raw_fd = lfd.as_raw_fd();
                let shared_opt = self.shared_listener_for(raw_fd);
                let sid = self.shard_id.as_usize();

                if let Some(shared) = shared_opt {
                    let has_token = shared.on_accept_submit(sid);
                    if !has_token {
                        return self
                            .park_read_op_unarmed(slot_idx, key, sub.op, dma_ptr, dma_len, raw_fd);
                    }
                }

                let existing_waiters = self
                    .fd_table
                    .find_idx(raw_fd)
                    .and_then(|i| self.fd_table.get_mut(i))
                    .is_some_and(|e| e.read_head != NONE_U32);

                if !existing_waiters {
                    if multishot {
                        let cap = shared_opt.map_or(MAX_MULTISHOT_PER_TICK, |s| {
                            (s.batch_size() as usize).min(MAX_MULTISHOT_PER_TICK)
                        });
                        let (n_acc, terminal) = self.drain_multishot_accept(key, raw_fd, cap);
                        if terminal {
                            if let Some(shared) = shared_opt {
                                shared.on_accept_idle(sid);
                            }

                            return true;
                        }

                        if let Some(shared) = shared_opt
                            && n_acc > 0
                        {
                            let keep_self = shared.rotate_after_accept(sid, true);
                            return if keep_self {
                                self.park_read_op(slot_idx, key, sub.op, dma_ptr, dma_len, raw_fd)
                            } else {
                                self.park_read_op_unarmed(
                                    slot_idx, key, sub.op, dma_ptr, dma_len, raw_fd,
                                )
                            };
                        }
                    } else if let Some(res) = Self::try_accept_one(raw_fd, dma_ptr, dma_len, true) {
                        let _ = self.synthetic_cqes.try_push(Completion::for_key(
                            key,
                            res,
                            CompletionFlags::NONE,
                        ));
                        if let Some(shared) = shared_opt {
                            shared.on_accept_idle(sid);
                        }

                        return true;
                    }
                }

                self.park_read_op(slot_idx, key, sub.op, dma_ptr, dma_len, raw_fd)
            }
            OpDescriptor::Recv {
                sock,
                flags,
                multishot: true,
                ..
            } => {
                let RawIoHandle::OsFd(sfd) = sock else {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Err(OsError::bad_handle()),
                        CompletionFlags::NONE,
                    ));
                    return true;
                };

                let raw_fd = sfd.as_raw_fd();
                let existing = self
                    .fd_table
                    .find_idx(raw_fd)
                    .and_then(|i| self.fd_table.get_mut(i))
                    .is_some_and(|e| e.read_head != NONE_U32);
                if !existing && self.drain_multishot_recv(key, raw_fd, flags) {
                    return true;
                }

                self.park_read_op(slot_idx, key, sub.op, dma_ptr, dma_len, raw_fd)
            }
            OpDescriptor::Recv {
                sock: RawIoHandle::OsFd(fd),
                multishot: false,
                ..
            }
            | OpDescriptor::RecvFrom {
                sock: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::ReadAt {
                handle: RawIoHandle::OsFd(fd),
                offset: u64::MAX,
                ..
            } => {
                let raw_fd = fd.as_raw_fd();
                let existing = self
                    .fd_table
                    .find_idx(raw_fd)
                    .and_then(|i| self.fd_table.get_mut(i))
                    .is_some_and(|e| e.read_head != NONE_U32);
                if !existing && let Some(res) = self.try_exec_read_op(sub.op, dma_ptr, dma_len) {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        res,
                        CompletionFlags::NONE,
                    ));
                    return true;
                }

                self.park_read_op(slot_idx, key, sub.op, dma_ptr, dma_len, raw_fd)
            }
            OpDescriptor::Send {
                sock: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::SendTo {
                sock: RawIoHandle::OsFd(fd),
                ..
            }
            | OpDescriptor::WriteAt {
                handle: RawIoHandle::OsFd(fd),
                offset: u64::MAX,
                ..
            } => {
                let raw_fd = fd.as_raw_fd();
                let existing = self
                    .fd_table
                    .find_idx(raw_fd)
                    .and_then(|i| self.fd_table.get_mut(i))
                    .is_some_and(|e| e.write_head != NONE_U32);
                if !existing && let Some(res) = self.try_exec_write_op(sub.op, dma_ptr, dma_len) {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        res,
                        CompletionFlags::NONE,
                    ));
                    return true;
                }

                self.park_write_op(slot_idx, key, sub.op, dma_ptr, dma_len, raw_fd)
            }
            OpDescriptor::PollAdd { handle, interest } => {
                let RawIoHandle::OsFd(fd) = handle else {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Err(OsError::bad_handle()),
                        CompletionFlags::NONE,
                    ));
                    return true;
                };

                self.park_poll_op(slot_idx, key, sub.op, fd.as_raw_fd(), interest)
            }
            OpDescriptor::WaitPid { pid } => {
                if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
                    *ws = WaitSlot {
                        kind: WaitKindSlot::Proc,
                        key: Some(key),
                        op: sub.op,
                        dma_ptr: ptr::null_mut(),
                        dma_len: 0,
                        fd: pid.cast_signed(),
                        fd2: -1,
                        in_read_q: false,
                        in_write_q: false,
                        read_prev: NONE_U32,
                        read_next: NONE_U32,
                        write_prev: NONE_U32,
                        write_next: NONE_U32,
                    };
                }
                self.push_change(Kevent64 {
                    ident: u64::from(pid),
                    filter: os_darwin::EVFILT_PROC,
                    flags: EV_ADD | EV_ONESHOT,
                    fflags: os_darwin::NOTE_EXIT | os_darwin::NOTE_EXITSTATUS,
                    data: 0,
                    udata: UDATA_PROC_TAG | (slot_idx as u64),
                    ext: [0; 2],
                });
                true
            }
            OpDescriptor::Offload { .. } => self.submit_disk_op(key, sub.op, dma_ptr, dma_len),
            OpDescriptor::AsyncCancel { target_key } => {
                let cancelled = self.cancel_wait_slot(target_key);
                let _ = self.synthetic_cqes.try_push(Completion::for_key(
                    key,
                    Ok(u32::from(cancelled)),
                    CompletionFlags::NONE,
                ));
                true
            }
            _ => {
                let _ = self.synthetic_cqes.try_push(Completion::for_key(
                    key,
                    Err(OsError::bad_handle()),
                    CompletionFlags::NONE,
                ));
                true
            }
        }
    }

    fn park_read_op(
        &mut self,
        slot_idx: usize,
        key: SlotKey,
        op: OpDescriptor,
        dma_ptr: *mut u8,
        dma_len: u32,
        fd: i32,
    ) -> bool {
        let Some(fd_idx) = self.fd_table.get_or_insert_idx(fd) else {
            let _ = self.synthetic_cqes.try_push(Completion::for_key(
                key,
                Err(OsError::out_of_memory()),
                CompletionFlags::NONE,
            ));
            return true;
        };

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            *ws = WaitSlot {
                kind: WaitKindSlot::Read,
                key: Some(key),
                op,
                dma_ptr,
                dma_len,
                fd,
                fd2: -1,
                in_read_q: false,
                in_write_q: false,
                read_prev: NONE_U32,
                read_next: NONE_U32,
                write_prev: NONE_U32,
                write_next: NONE_U32,
            };
        }

        self.push_read_tail(fd_idx, slot_idx);
        if let Some(e) = self.fd_table.get_mut(fd_idx)
            && !e.read_armed
        {
            e.read_armed = true;
            self.queue_arm_fd(fd, EVFILT_READ);
        }

        true
    }

    fn park_read_op_unarmed(
        &mut self,
        slot_idx: usize,
        key: SlotKey,
        op: OpDescriptor,
        dma_ptr: *mut u8,
        dma_len: u32,
        fd: i32,
    ) -> bool {
        let Some(fd_idx) = self.fd_table.get_or_insert_idx(fd) else {
            let _ = self.synthetic_cqes.try_push(Completion::for_key(
                key,
                Err(OsError::out_of_memory()),
                CompletionFlags::NONE,
            ));
            return true;
        };

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            *ws = WaitSlot {
                kind: WaitKindSlot::Read,
                key: Some(key),
                op,
                dma_ptr,
                dma_len,
                fd,
                fd2: -1,
                in_read_q: false,
                in_write_q: false,
                read_prev: NONE_U32,
                read_next: NONE_U32,
                write_prev: NONE_U32,
                write_next: NONE_U32,
            };
        }

        self.push_read_tail(fd_idx, slot_idx);
        true
    }

    fn park_write_op(
        &mut self,
        slot_idx: usize,
        key: SlotKey,
        op: OpDescriptor,
        dma_ptr: *mut u8,
        dma_len: u32,
        fd: i32,
    ) -> bool {
        let Some(fd_idx) = self.fd_table.get_or_insert_idx(fd) else {
            let _ = self.synthetic_cqes.try_push(Completion::for_key(
                key,
                Err(OsError::out_of_memory()),
                CompletionFlags::NONE,
            ));
            return true;
        };

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            *ws = WaitSlot {
                kind: WaitKindSlot::Write,
                key: Some(key),
                op,
                dma_ptr,
                dma_len,
                fd,
                fd2: -1,
                in_read_q: false,
                in_write_q: false,
                read_prev: NONE_U32,
                read_next: NONE_U32,
                write_prev: NONE_U32,
                write_next: NONE_U32,
            };
        }

        self.push_write_tail(fd_idx, slot_idx);
        if let Some(e) = self.fd_table.get_mut(fd_idx)
            && !e.write_armed
        {
            e.write_armed = true;
            self.queue_arm_fd(fd, EVFILT_WRITE);
        }

        true
    }

    fn park_poll_op(
        &mut self,
        slot_idx: usize,
        key: SlotKey,
        op: OpDescriptor,
        fd: i32,
        interest: Interest,
    ) -> bool {
        let want_read = interest.contains(Interest::READABLE)
            || interest.contains(Interest::PRIORITY)
            || interest.contains(Interest::HANGUP)
            || interest.contains(Interest::ERROR)
            || interest.is_empty();
        let want_write = interest.contains(Interest::WRITABLE);

        let Some(fd_idx) = self.fd_table.get_or_insert_idx(fd) else {
            let _ = self.synthetic_cqes.try_push(Completion::for_key(
                key,
                Err(OsError::out_of_memory()),
                CompletionFlags::NONE,
            ));
            return true;
        };

        if let Some(ws) = self.wait_slots.get_mut(slot_idx) {
            *ws = WaitSlot {
                kind: WaitKindSlot::Poll,
                key: Some(key),
                op,
                dma_ptr: ptr::null_mut(),
                dma_len: 0,
                fd,
                fd2: -1,
                in_read_q: false,
                in_write_q: false,
                read_prev: NONE_U32,
                read_next: NONE_U32,
                write_prev: NONE_U32,
                write_next: NONE_U32,
            };
        }

        if want_read {
            self.push_read_tail(fd_idx, slot_idx);
            if let Some(e) = self.fd_table.get_mut(fd_idx)
                && !e.read_armed
            {
                e.read_armed = true;
                self.queue_arm_fd(fd, EVFILT_READ);
            }
        }

        if want_write {
            self.push_write_tail(fd_idx, slot_idx);
            if let Some(e) = self.fd_table.get_mut(fd_idx)
                && !e.write_armed
            {
                e.write_armed = true;
                self.queue_arm_fd(fd, EVFILT_WRITE);
            }
        }

        true
    }

    fn cleanup_fd_before_close(&mut self, fd: i32) {
        let Some(fd_idx) = self.fd_table.find_idx(fd) else {
            return;
        };

        if let Some(e) = self.fd_table.get_mut(fd_idx) {
            e.read_armed = false;
            e.write_armed = false;
        }

        while let Some(slot_idx) = self.pop_read_head(fd_idx) {
            if let Some(ws) = self.wait_slots.get(slot_idx).copied() {
                if ws.in_write_q {
                    self.unlink_write(fd_idx, slot_idx);
                }

                self.clear_wait_slot(slot_idx);
                if let Some(key) = ws.key {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Err(OsError::canceled()),
                        CompletionFlags::NONE,
                    ));
                }
            }
        }

        while let Some(slot_idx) = self.pop_write_head(fd_idx) {
            if let Some(ws) = self.wait_slots.get(slot_idx).copied() {
                self.clear_wait_slot(slot_idx);
                if let Some(key) = ws.key {
                    let _ = self.synthetic_cqes.try_push(Completion::for_key(
                        key,
                        Err(OsError::canceled()),
                        CompletionFlags::NONE,
                    ));
                }
            }
        }

        self.fd_table.maybe_remove_idle(fd_idx);
    }

    fn cancel_wait_slot(&mut self, target_key: SlotKey) -> bool {
        let slot_idx = target_key.index() as usize;
        let Some(ws) = self.wait_slots.get(slot_idx).copied() else {
            return false;
        };

        if ws.kind == WaitKindSlot::Empty || ws.key != Some(target_key) {
            return false;
        }

        // Disk worker operations remain in flight while `InFlightTable` holds their `IoBuf` in
        // `Zombie` state until the worker posts its completion.
        if ws.kind == WaitKindSlot::Disk {
            return false;
        }

        if ws.kind == WaitKindSlot::DeferredClose {
            if let Some(fd_idx) = self.fd_table.find_idx(ws.fd)
                && let Some(e) = self.fd_table.get_mut(fd_idx)
                && e.pending_close == Some(target_key)
            {
                e.pending_close = None;
                e.detached_close = true;
            }
            self.clear_wait_slot(slot_idx);
            let _ = self.synthetic_cqes.try_push(Completion::for_key(
                target_key,
                Err(OsError::canceled()),
                CompletionFlags::NONE,
            ));
            return true;
        }

        if ws.kind == WaitKindSlot::Proc {
            self.push_change(Kevent64 {
                ident: u64::from(ws.fd.cast_unsigned()),
                filter: os_darwin::EVFILT_PROC,
                flags: EV_DELETE,
                fflags: 0,
                data: 0,
                udata: UDATA_DELETE,
                ext: [0; 2],
            });
            self.clear_wait_slot(slot_idx);
            let _ = self.synthetic_cqes.try_push(Completion::for_key(
                target_key,
                Err(OsError::canceled()),
                CompletionFlags::NONE,
            ));
            return true;
        }

        if let Some(fd_idx) = self.fd_table.find_idx(ws.fd) {
            if ws.in_read_q {
                self.unlink_read(fd_idx, slot_idx);
                let now_empty = self
                    .fd_table
                    .get_mut(fd_idx)
                    .is_some_and(|e| e.read_head == NONE_U32);
                if now_empty {
                    if let Some(e) = self.fd_table.get_mut(fd_idx)
                        && e.read_armed
                    {
                        e.read_armed = false;
                        self.queue_delete_fd(ws.fd, EVFILT_READ);
                    }

                    if let Some(shared) = self.shared_listener_for(ws.fd) {
                        shared.on_accept_idle(self.shard_id.as_usize());
                    }
                }
            }

            if ws.in_write_q {
                self.unlink_write(fd_idx, slot_idx);
                let now_empty = self
                    .fd_table
                    .get_mut(fd_idx)
                    .is_some_and(|e| e.write_head == NONE_U32);
                if now_empty
                    && let Some(e) = self.fd_table.get_mut(fd_idx)
                    && e.write_armed
                {
                    e.write_armed = false;
                    self.queue_delete_fd(ws.fd, EVFILT_WRITE);
                }
            }

            self.fd_table.maybe_remove_idle(fd_idx);
        }

        self.clear_wait_slot(slot_idx);
        let _ = self.synthetic_cqes.try_push(Completion::for_key(
            target_key,
            Err(OsError::canceled()),
            CompletionFlags::NONE,
        ));
        true
    }

    // -------------------------------------------------------------------------
    // Reactor Stages
    // -------------------------------------------------------------------------

    #[allow(clippy::cast_possible_wrap)]
    fn drain_orphaned_opens(&mut self) {
        while let Some(OrphanedOpen { raw_val, .. }) = self.executor.pop_orphaned_open() {
            let _ = os_fs::close(Fd::from_raw_fd(raw_val as i32));
        }
    }

    fn drain_cancel_requests(&mut self) -> usize {
        let mut processed = 0usize;
        while let Some(cancel_key) = self.executor.peek_cancel_request() {
            if self.synthetic_cqes.is_full() {
                break;
            }

            if self.disk_sched.cancel_queued(cancel_key) {
                let _ = self.synthetic_cqes.try_push(Completion::for_key(
                    cancel_key,
                    Err(OsError::canceled()),
                    CompletionFlags::NONE,
                ));
                let _ = self.executor.consume_cancel_request();
                processed = processed.wrapping_add(1);
                continue;
            }

            let _ = self.cancel_wait_slot(cancel_key);
            let _ = self.executor.consume_cancel_request();
            processed = processed.wrapping_add(1);
        }

        processed
    }

    #[allow(unsafe_code)]
    fn reap_stage(&mut self) -> Result<usize, OsError> {
        if let Some(pool) = self.foreign_pool {
            let _ = pool.reap_foreign();
        }

        if let Some(smp) = &self.smp_binding {
            let _ = smp.poll_inbound();
        }

        let _ = self.executor.drain_external_wakers();
        let _ = self.drain_disk_completions();

        // Harvest any ready kernel events non-blockingly (`KEVENT_FLAG_IMMEDIATE`, ~112 ns).
        let _ = self.flush_changes_and_reap_immediate()?;

        let ms_headroom = self.executor.available_multishot_nodes();
        let budget = self.max_reap_per_tick.min(ms_headroom.max(1));
        let mut total_reaped = 0usize;

        while total_reaped < budget && !self.synthetic_cqes.is_empty() {
            let rem = budget
                .wrapping_sub(total_reaped)
                .min(self.cqe_scratch.len());
            let mut n = 0usize;
            while n < rem {
                let Some(cqe) = self.synthetic_cqes.pop() else {
                    break;
                };

                self.disk_sched.on_cqe(cqe);
                if let Some(dst) = self.cqe_scratch.get_mut(n) {
                    *dst = cqe;
                }

                n = n.wrapping_add(1);
            }

            if n == 0 {
                break;
            }

            if let Some(exec_slice) = self.cqe_scratch.get(..n) {
                // SAFETY: Every completion in `exec_slice` was produced by real Darwin syscalls
                // (`pread`/`recv`/`recvfrom`/`fstat`/`fstatat`) that initialized the reported bytes.
                let _ = unsafe { self.executor.reap_kernel_completions(exec_slice) };
            }

            total_reaped = total_reaped.wrapping_add(n);
            let _ = self.drain_disk_completions();
        }

        self.drain_orphaned_opens();
        Ok(total_reaped)
    }

    fn sync_sched_group_shares(&mut self) {
        if !self.disk_sched.is_enabled() {
            return;
        }

        let grp_cnt = self.executor.ctx().sched_group_count();
        while self.synced_groups < grp_cnt {
            if let Some(gid) = SchedGroupId::from_raw(self.synced_groups)
                && let Some((cfg, _, _, _)) = self.executor.ctx().sched_group_stats(gid)
            {
                self.disk_sched.set_group_shares(gid, cfg.shares);
            }

            self.synced_groups = self.synced_groups.wrapping_add(1);
        }
    }

    fn flush_stage(&mut self) -> usize {
        let mut pushed = self.drain_cancel_requests();

        let mut staged_batch: [Option<(SlotKey, Submission, *mut u8, u32)>; 64] =
            [const { None }; 64];

        while self.executor.staged_io_count() > 0 {
            let syn_free = self
                .synthetic_cqes
                .capacity()
                .saturating_sub(self.synthetic_cqes.len());
            let max_batch = syn_free.min(staged_batch.len());
            if max_batch == 0 {
                break;
            }

            let mut batch_len = 0usize;
            let ds = &mut self.disk_sched;
            let disk_can_accept = self.disk_pool.can_accept();
            let mut stalled = false;

            let n = self
                .executor
                .try_flush_staged_io(max_batch, |view: StagedOpView<'_, '_>| {
                    if ds.should_schedule(&view.submission.op) {
                        if ds.enqueue(&view) {
                            true
                        } else {
                            stalled = true;
                            false
                        }
                    } else if (Self::is_disk_op(&view.submission.op)
                        || matches!(view.submission.op, OpDescriptor::Offload { .. }))
                        && !disk_can_accept
                    {
                        stalled = true;
                        false
                    } else if batch_len < max_batch
                        && let Some(slot) = staged_batch.get_mut(batch_len)
                    {
                        *slot = Some((view.key, view.submission, view.dma_ptr, view.dma_len));
                        batch_len += 1;
                        true
                    } else {
                        stalled = true;
                        false
                    }
                });

            for entry in staged_batch.iter().take(batch_len) {
                if let Some((key, sub, dma_ptr, dma_len)) = *entry
                    && self.submit_raw_op(key, &sub, dma_ptr, dma_len)
                {
                    pushed = pushed.wrapping_add(1);
                }
            }

            if n == 0 || stalled {
                break;
            }
        }

        if self.disk_sched.is_enabled() {
            while self.disk_sched.has_admissible_ready() {
                let Some(op) = self.disk_sched.pop_admissible() else {
                    break;
                };

                if self.submit_disk_op(op.key, op.submission.op, op.dma_ptr, op.dma_len) {
                    pushed = pushed.wrapping_add(1);
                } else {
                    self.disk_sched.on_cqe(Completion::for_key(
                        op.key,
                        Err(OsError::would_block()),
                        CompletionFlags::NONE,
                    ));
                    let _ = self.disk_sched.enqueue_raw(
                        op.key,
                        op.submission,
                        op.dma_ptr,
                        op.dma_len,
                        op.buf_index,
                    );
                    break;
                }
            }
        }

        if let Some(smp) = &self.smp_binding {
            let _ = smp.flush_outbound();
        }

        self.drain_orphaned_opens();
        pushed
    }

    fn enter_stage(&mut self, allow_block: bool, park_on_smp: bool) -> Result<(), OsError> {
        let has_local_work = self.executor.ctx().runnable_tasks() > 0
            || self.executor.deferred_completions() > 0
            || self.executor.has_pending_external_wakers()
            || !self.synthetic_cqes.is_empty()
            || self.disk_pool.has_pending_completions()
            || self
                .smp_binding
                .is_some_and(SmpReactorHooks::has_pending_work);

        if !allow_block || has_local_work {
            if self.changes_len > 0 {
                let _ = self.flush_changes_and_reap_immediate()?;
            }

            return Ok(());
        }

        let live_io = self.executor.inflight_or_zombie_io();
        let active_tasks = self.executor.ctx().active_tasks();
        let keep_parking_on_smp =
            park_on_smp && self.smp_binding.as_ref().is_some_and(|s| !s.is_shutdown());

        if !keep_parking_on_smp
            && active_tasks == 0
            && live_io == 0
            && self.disk_pool.total_inflight == 0
            && self.executor.peek_orphaned_open().is_none()
        {
            if self.changes_len > 0 {
                let _ = self.flush_changes_and_reap_immediate()?;
            }

            return Ok(());
        }

        let base_timeout = if active_tasks == 0 {
            if keep_parking_on_smp && live_io == 0 && self.disk_pool.total_inflight == 0 {
                None
            } else {
                Some(Duration::from_millis_saturating(20))
            }
        } else if let Some(exp) = self.executor.next_timer_expiry() {
            let cur_now = self.clock.now();
            exp.checked_duration_since(cur_now).or(Some(Duration::ZERO))
        } else {
            None
        };

        let wait_timeout = if self.foreign_pool.is_some_and(|p| p.foreign_in_flight() > 0) {
            let cap = Duration::from_millis_saturating(1);
            Some(base_timeout.map_or(cap, |t| t.min(cap)))
        } else {
            base_timeout
        };

        if wait_timeout == Some(Duration::ZERO) {
            if self.changes_len > 0 {
                let _ = self.flush_changes_and_reap_immediate()?;
            }

            return Ok(());
        }

        // Dekker sleep protocol: clear `pending` BEFORE checking external/worker/SMP queues.
        self.remote_wake.clear_pending();
        if self.executor.has_pending_external_wakers()
            || self.disk_pool.has_pending_completions()
            || !self.synthetic_cqes.is_empty()
        {
            if self.changes_len > 0 {
                let _ = self.flush_changes_and_reap_immediate()?;
            }

            return Ok(());
        }

        if let Some(smp) = &self.smp_binding
            && smp.prepare_sleep() == SleepDecision::AbortDrain
        {
            if self.changes_len > 0 {
                let _ = self.flush_changes_and_reap_immediate()?;
            }

            return Ok(());
        }

        let wait_res = self.kevent_wait_bounded(wait_timeout);
        if let Some(smp) = &self.smp_binding {
            smp.finish_sleep();
        }

        wait_res.map(|_| ())
    }
}
