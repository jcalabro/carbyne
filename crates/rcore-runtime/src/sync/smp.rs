//! Hardware `N × N` lock-free batched SPSC [`SmpMesh`] with `128 B` cache-line-pair isolation
//! and `SeqCst` Dekker `AWAKE` / `SLEEPING` cross-shard wakeups (`IORING_OP_MSG_RING` / `eventfd` / `futex`).

use core::cell::{Cell, UnsafeCell};
use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::{MaybeUninit, needs_drop};
use core::pin::Pin;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};

#[cfg(target_os = "linux")]
use crate::uring::{LinuxUring, RemoteWakeHandle};
use crate::{ShardCtx, WaitReason};
use rcore_alloc::{Align, AllocError, Arena};
use rcore_collections::{FullError, SlotKey, SlotMap};
use rcore_io::{ForeignIoBuf, ShardId};
use rcore_sys::Errno;
#[cfg(target_os = "linux")]
use rcore_sys::Fd;
#[cfg(target_os = "linux")]
use rcore_sys::sys::futex::FutexWord;
#[cfg(target_os = "linux")]
use rcore_sys::sys::topology::MAX_SHARDS;
use rcore_time::{Deadline, Duration, TimerToken};

const STATE_AWAKE: u32 = 0;
const STATE_SLEEPING: u32 = 1;
const STATE_WAKING: u32 = 2;

const SHARD_WAITER_CAPACITY: u32 = 1024;

/// Outcome of the `SeqCst` Dekker pre-sleep check in Stage 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SleepDecision {
    /// No inbound SPSC messages or space-freed notifications are pending; caller may block in kernel.
    CanPark,
    /// Inbound work or shutdown arrived concurrently; caller must abort blocking and drain next tick.
    AbortDrain,
}

/// Error returned by [`SmpLocal::send`] when cancelled by deadline, shutdown, or invalid shard target.
#[derive(Debug, PartialEq, Eq)]
pub enum SmpSendError<M> {
    /// Target `ShardId` is out of bounds (`>= num_shards`) or caller lacked task context.
    InvalidTarget(M),
    /// `Deadline` expired while the bounded `(src -> dst)` SPSC ring remained full; returns `M` intact.
    TimedOut(M),
    /// [`SmpMesh::request_shutdown`] fired while the bounded `(src -> dst)` SPSC ring remained full;
    /// returns `M` intact so callers never deadlock at shutdown.
    Shutdown(M),
}

struct BusyGuard<'b>(&'b Cell<bool>);

impl Drop for BusyGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.set(false);
    }
}

#[inline]
fn try_enter_busy(flag: &Cell<bool>) -> Option<BusyGuard<'_>> {
    if flag.get() {
        None
    } else {
        flag.set(true);
        Some(BusyGuard(flag))
    }
}

struct WaiterNode {
    state_ptr: *const (),
    wake_fn: unsafe fn(*const (), SlotKey) -> bool,
    task_key: SlotKey,
    prev: Option<SlotKey>,
    next: Option<SlotKey>,
}

#[allow(unsafe_code)]
unsafe fn wake_shard_state_key(state_ptr: *const (), key: SlotKey) -> bool {
    if state_ptr.is_null() {
        return false;
    }
    // SAFETY: `state_ptr` points to live `ShardState` while the owning `SmpSendFuture` /
    // `SmpRecvFuture` is parked (removed synchronously in `Future::drop` before `'ctx` ends).
    let ctx = unsafe { ShardCtx::from_raw_state_ptr(state_ptr) };
    ctx.wake_task_key(key)
}

#[derive(Clone, Copy)]
struct WaiterQueue {
    head: Option<SlotKey>,
    tail: Option<SlotKey>,
}

impl WaiterQueue {
    const fn new() -> Self {
        Self {
            head: None,
            tail: None,
        }
    }

    const fn is_empty(self) -> bool {
        self.head.is_none()
    }

    fn register(
        &mut self,
        pool: &mut SlotMap<'_, WaiterNode>,
        existing: &mut Option<SlotKey>,
        ctx: ShardCtx<'_>,
        task_key: SlotKey,
    ) -> bool {
        if let Some(cur) = *existing {
            if let Some(node) = pool.get_mut(cur) {
                node.state_ptr = ctx.raw_state_ptr();
                node.task_key = task_key;
                return true;
            }
            *existing = None;
        }
        let prev_tail = self.tail;
        let Ok(slot) = pool.try_insert(WaiterNode {
            state_ptr: ctx.raw_state_ptr(),
            wake_fn: wake_shard_state_key,
            task_key,
            prev: prev_tail,
            next: None,
        }) else {
            return false;
        };
        if let Some(pt) = prev_tail {
            if let Some(pnode) = pool.get_mut(pt) {
                pnode.next = Some(slot);
            }
        } else {
            self.head = Some(slot);
        }
        self.tail = Some(slot);
        *existing = Some(slot);
        true
    }

    fn remove(&mut self, pool: &mut SlotMap<'_, WaiterNode>, slot: SlotKey) {
        let Some(removed) = pool.remove(slot) else {
            return;
        };
        if let Some(prev) = removed.prev {
            if let Some(pnode) = pool.get_mut(prev) {
                pnode.next = removed.next;
            }
        } else {
            self.head = removed.next;
        }
        if let Some(next) = removed.next {
            if let Some(nnode) = pool.get_mut(next) {
                nnode.prev = removed.prev;
            }
        } else {
            self.tail = removed.prev;
        }
    }

    #[allow(unsafe_code)]
    fn wake_all(&mut self, pool: &mut SlotMap<'_, WaiterNode>) -> usize {
        let mut count = 0usize;
        let mut cur_opt = self.head.take();
        self.tail = None;
        while let Some(cur) = cur_opt {
            let Some(node) = pool.remove(cur) else {
                break;
            };
            cur_opt = node.next;
            // SAFETY: `node` was registered by a live parked future on this shard.
            let ok = unsafe { (node.wake_fn)(node.state_ptr, node.task_key) };
            if ok {
                count += 1;
            }
        }
        count
    }

    fn clear_all(&mut self, pool: &mut SlotMap<'_, WaiterNode>) {
        let mut cur_opt = self.head.take();
        self.tail = None;
        while let Some(cur) = cur_opt {
            let Some(node) = pool.remove(cur) else {
                break;
            };
            cur_opt = node.next;
        }
    }
}

/// Producer state for one unidirectional `(src -> dst)` SPSC ring (`256 B` total):
/// - Bytes `0..128`: `tail_published` (shared cross-core line read by Consumer).
/// - Bytes `128..256`: `local_tail`, `committed_tail`, `cached_head`, `busy`, `send_waiters` (100% private to Producer L1!).
#[repr(C, align(128))]
struct ProducerLine {
    tail_published: AtomicU32,
    _pad_shared: [u8; 124],
    local_tail: UnsafeCell<u32>,
    committed_tail: UnsafeCell<u32>,
    cached_head: UnsafeCell<u32>,
    busy: UnsafeCell<Cell<bool>>,
    send_waiters: UnsafeCell<WaiterQueue>,
}

/// Consumer state for one unidirectional `(src -> dst)` SPSC ring (`256 B` total):
/// - Bytes `0..128`: `head_published` + `sender_waiting` (shared cross-core line read by Producer).
/// - Bytes `128..256`: `local_head`, `cached_tail`, `busy`, `recv_waiters` (100% private to Consumer L1!).
#[repr(C, align(128))]
struct ConsumerLine {
    head_published: AtomicU32,
    sender_waiting: AtomicBool,
    _pad_shared: [u8; 123],
    local_head: UnsafeCell<u32>,
    cached_tail: UnsafeCell<u32>,
    busy: UnsafeCell<Cell<bool>>,
    recv_waiters: UnsafeCell<WaiterQueue>,
}

/// `128 B`-isolated per-shard inbound notification block (bytes `0..128` shared across cores;
/// bytes `128..` strictly private to the owning shard's L1 cache so `dirty_outbound` / `rr_cursor`
/// / `waiter_pool` mutations never invalidate peers' Shared (`S`) L1 copies of `pending_senders_mask`!).
#[repr(C, align(128))]
struct ShardNode<'a> {
    pending_senders_mask: AtomicU64,
    space_freed_mask: AtomicU64,
    sleep_state: FutexWord,
    claimed: AtomicBool,
    auto_flush_bound: AtomicBool,
    ring_fd: AtomicI32,
    #[cfg(target_os = "linux")]
    remote_wake: AtomicPtr<RemoteWakeHandle>,
    wakeups_received: AtomicU64,
    _pad_shared: [u8; 80],
    dirty_outbound: UnsafeCell<u64>,
    rr_cursor: UnsafeCell<u16>,
    any_recv_waiters: UnsafeCell<WaiterQueue>,
    waiter_pool: UnsafeCell<SlotMap<'a, WaiterNode>>,
}

const _: () = {
    assert!(align_of::<ProducerLine>() == 128);
    assert!(size_of::<ProducerLine>() == 256);
    assert!(core::mem::offset_of!(ProducerLine, local_tail) == 128);
    assert!(align_of::<ConsumerLine>() == 128);
    assert!(size_of::<ConsumerLine>() == 256);
    assert!(core::mem::offset_of!(ConsumerLine, local_head) == 128);
    assert!(align_of::<ShardNode<'static>>() == 128);
    assert!(core::mem::offset_of!(ShardNode<'static>, dirty_outbound) >= 128);
};

/// Hardware `N × N` lock-free bounded SPSC mesh carved upfront from an [`Arena`].
///
/// Each shard claims an exclusive [`SmpEndpoint`] via [`Self::claim_endpoint`], statically
/// guaranteeing single-producer and single-consumer ownership per ring in 100% safe Rust.
pub struct SmpMesh<'a, M> {
    num_shards: u16,
    ring_cap: u32,
    ring_mask: u32,
    ring_byte_stride: usize,
    producers: &'a [ProducerLine],
    consumers: &'a [ConsumerLine],
    shards: &'a [ShardNode<'a>],
    slots_bytes: NonNull<u8>,
    shutdown_flag: &'a AtomicBool,
    _marker: PhantomData<&'a mut M>,
}

// SAFETY: Cross-thread mutation is partitioned per shard via `ShardNode::claimed` (`AtomicBool`
// `AcqRel`) and synchronized across `(src, dst)` pairs via `Release`/`Acquire`/`SeqCst` atomics;
// `M: Send` allows safe cross-shard transfer.
#[allow(unsafe_code)]
unsafe impl<M: Send> Send for SmpMesh<'_, M> {}

// SAFETY: Shared `&SmpMesh` only permits shard-exclusive `SmpEndpoint` acquisition and atomic
// shutdown queries.
#[allow(unsafe_code)]
unsafe impl<M: Send> Sync for SmpMesh<'_, M> {}

impl<M> fmt::Debug for SmpMesh<'_, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmpMesh")
            .field("num_shards", &self.num_shards)
            .field("ring_cap", &self.ring_cap)
            .field("shutdown", &self.is_shutdown_requested())
            .finish_non_exhaustive()
    }
}

impl<M> SmpMesh<'_, M> {
    #[must_use]
    #[inline]
    pub const fn num_shards(&self) -> u16 {
        self.num_shards
    }

    #[must_use]
    #[inline]
    pub const fn ring_capacity(&self) -> u32 {
        self.ring_cap
    }

    #[must_use]
    #[inline]
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_flag.load(Ordering::Acquire)
    }

    /// Returns `true` if `shard` is currently parked in `STATE_SLEEPING`.
    #[must_use]
    #[inline]
    pub fn is_shard_sleeping(&self, shard: ShardId) -> bool {
        self.shards
            .get(shard.as_usize())
            .is_some_and(|n| n.sleep_state.load(Ordering::Acquire) == STATE_SLEEPING)
    }

    /// Upper-bound arena footprint required by [`Self::new_in`] for `num_shards` and `ring_capacity`.
    #[must_use]
    pub const fn estimate_arena_bytes(num_shards: u16, ring_capacity: u32) -> usize {
        let n = if num_shards == 0 {
            1
        } else {
            num_shards as usize
        };
        let cap = (if ring_capacity < 2 { 2 } else { ring_capacity }).next_power_of_two() as usize;
        let chans = n.saturating_mul(n);
        let line_bytes = chans.saturating_mul(512);
        let waiter_bytes =
            n.saturating_mul((SHARD_WAITER_CAPACITY as usize).saturating_mul(48) + 512);
        let raw_ring = cap.saturating_mul(size_of::<M>());
        let padded_ring = (raw_ring.saturating_add(127)) & !127;
        let slot_bytes = chans.saturating_mul(padded_ring);
        line_bytes
            .saturating_add(waiter_bytes)
            .saturating_add(slot_bytes)
            .saturating_add(64 * 1024)
    }

    #[inline]
    const fn chan_idx(&self, src: ShardId, dst: ShardId) -> Option<usize> {
        if src.as_u16() >= self.num_shards || dst.as_u16() >= self.num_shards {
            return None;
        }
        let n = self.num_shards as usize;
        Some(src.as_usize() * n + dst.as_usize())
    }

    #[inline]
    #[allow(unsafe_code, clippy::cast_ptr_alignment)]
    const fn chan_ring_base(&self, chan_idx: usize) -> *mut UnsafeCell<MaybeUninit<M>> {
        let byte_off = chan_idx.wrapping_mul(self.ring_byte_stride);
        // SAFETY: `slots_bytes` is aligned to `max(align_of::<M>(), 128)` and `ring_byte_stride`
        // is an exact multiple of `max(align_of::<M>(), 128)`.
        unsafe {
            self.slots_bytes
                .as_ptr()
                .add(byte_off)
                .cast::<UnsafeCell<MaybeUninit<M>>>()
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    const fn slot_ptr(&self, chan_idx: usize, ring_pos: u32) -> *mut MaybeUninit<M> {
        let ring_base = self.chan_ring_base(chan_idx);
        // SAFETY: `(ring_pos & ring_mask) < ring_cap <= slot_stride`.
        let cell_ptr = unsafe { ring_base.add((ring_pos & self.ring_mask) as usize) };
        UnsafeCell::raw_get(cell_ptr)
    }
}

impl<'a, M: Send + 'a> SmpMesh<'a, M> {
    /// Carves an `N × N` SPSC mesh from `arena` (`1 <= num_shards <= 64`, `ring_capacity` rounded
    /// up to a power of two `>= 2`). Leaves `arena` untouched on allocation failure.
    #[allow(unsafe_code, clippy::cast_possible_truncation, clippy::too_many_lines)]
    pub fn new_in(
        arena: &mut Arena<'a>,
        num_shards: u16,
        ring_capacity: u32,
    ) -> Result<Self, AllocError> {
        if num_shards == 0 || (num_shards as usize) > MAX_SHARDS {
            return Err(AllocError::LayoutOverflow);
        }
        let raw_cap = ring_capacity.max(2);
        if raw_cap > (1u32 << 24) {
            return Err(AllocError::LayoutOverflow);
        }
        let cap = raw_cap.next_power_of_two();
        let n = num_shards as usize;
        let chan_count = n.checked_mul(n).ok_or(AllocError::LayoutOverflow)?;

        // Pad each channel's slot byte buffer to a multiple of `max(align_of::<M>(), 128)` bytes
        // so adjacent rings' slot buffers NEVER share an L2 spatial-prefetcher 128-byte pair,
        // even when `size_of::<M>()` is not a power of two (e.g. 24-byte enums).
        let elem_size = size_of::<UnsafeCell<MaybeUninit<M>>>();
        let slot_align = Align::of::<UnsafeCell<MaybeUninit<M>>>().max(Align::CACHE_LINE_128);
        let stride_granularity = slot_align.as_usize();
        let raw_ring_bytes = (cap as usize)
            .checked_mul(elem_size)
            .ok_or(AllocError::LayoutOverflow)?;
        let ring_byte_stride = if elem_size == 0 {
            0
        } else {
            (raw_ring_bytes
                .checked_add(stride_granularity - 1)
                .ok_or(AllocError::LayoutOverflow)?)
                & !(stride_granularity - 1)
        };
        let total_slot_bytes = chan_count
            .checked_mul(ring_byte_stride)
            .ok_or(AllocError::LayoutOverflow)?;

        {
            let mut probe = arena.checkpoint();
            let _ = probe.alloc_uninit::<ProducerLine>(chan_count)?;
            let _ = probe.alloc_uninit::<ConsumerLine>(chan_count)?;
            for _ in 0..n {
                let _ = SlotMap::<WaiterNode>::new_in(&mut probe, SHARD_WAITER_CAPACITY)?;
            }
            let _ = probe.alloc_uninit::<ShardNode<'a>>(n)?;
            let _ = probe.alloc_uninit::<AtomicBool>(1)?;
            if total_slot_bytes > 0 {
                let _ = probe.split_raw(total_slot_bytes, slot_align)?;
            }
        }

        let producers = arena.alloc_with(chan_count, |_| ProducerLine {
            tail_published: AtomicU32::new(0),
            _pad_shared: [0u8; 124],
            local_tail: UnsafeCell::new(0),
            committed_tail: UnsafeCell::new(0),
            cached_head: UnsafeCell::new(0),
            busy: UnsafeCell::new(Cell::new(false)),
            send_waiters: UnsafeCell::new(WaiterQueue::new()),
        })?;
        let consumers = arena.alloc_with(chan_count, |_| ConsumerLine {
            head_published: AtomicU32::new(0),
            sender_waiting: AtomicBool::new(false),
            _pad_shared: [0u8; 123],
            local_head: UnsafeCell::new(0),
            cached_tail: UnsafeCell::new(0),
            busy: UnsafeCell::new(Cell::new(false)),
            recv_waiters: UnsafeCell::new(WaiterQueue::new()),
        })?;

        let shards_uninit = arena.alloc_uninit::<ShardNode<'a>>(n)?;
        for slot in shards_uninit.iter_mut() {
            let wpool = SlotMap::new_in(arena, SHARD_WAITER_CAPACITY)?;
            let _ = slot.write(ShardNode {
                pending_senders_mask: AtomicU64::new(0),
                space_freed_mask: AtomicU64::new(0),
                sleep_state: FutexWord::new(STATE_AWAKE),
                claimed: AtomicBool::new(false),
                auto_flush_bound: AtomicBool::new(false),
                ring_fd: AtomicI32::new(-1),
                #[cfg(target_os = "linux")]
                remote_wake: AtomicPtr::new(ptr::null_mut()),
                wakeups_received: AtomicU64::new(0),
                _pad_shared: [0u8; 80],
                dirty_outbound: UnsafeCell::new(0),
                rr_cursor: UnsafeCell::new(0),
                any_recv_waiters: UnsafeCell::new(WaiterQueue::new()),
                waiter_pool: UnsafeCell::new(wpool),
            });
        }
        let shards_ptr = shards_uninit.as_ptr().cast::<ShardNode<'a>>();
        // SAFETY: All `n` elements of `shards_uninit` were initialized above.
        let shards = unsafe { core::slice::from_raw_parts(shards_ptr, n) };

        let shutdown_flag = arena.alloc_val(AtomicBool::new(false))?;

        let slots_bytes = if total_slot_bytes == 0 {
            NonNull::dangling()
        } else {
            let (raw_slab, _) = arena.split_raw(total_slot_bytes, slot_align)?;
            // SAFETY: `raw_slab.as_mut_ptr()` is non-null and aligned to `slot_align`.
            unsafe { NonNull::new_unchecked(raw_slab.as_mut_ptr().cast::<u8>()) }
        };

        Ok(Self {
            num_shards,
            ring_cap: cap,
            ring_mask: cap - 1,
            ring_byte_stride,
            producers,
            consumers,
            shards,
            slots_bytes,
            shutdown_flag,
            _marker: PhantomData,
        })
    }

    /// Exclusively claims the producer/consumer endpoint for `shard` (`None` if out of range or
    /// already claimed by another live [`SmpEndpoint`]).
    #[must_use]
    pub fn claim_endpoint<'mesh>(&'mesh self, shard: ShardId) -> Option<SmpEndpoint<'mesh, 'a, M>> {
        let node = self.shards.get(shard.as_usize())?;
        if node.claimed.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some(SmpEndpoint {
            mesh: self,
            shard,
            _not_sync: PhantomData,
        })
    }

    /// Signals cooperative shutdown across all `N` shards and wakes every currently `SLEEPING` shard.
    pub fn request_shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        for i in 0..self.num_shards {
            self.wake_shard_direct(ShardId::new(i));
        }
    }

    /// Disables cross-shard kernel `ring_fd` / `RemoteWakeHandle` pointers across all shards
    /// prior to phase-2 `UringReactor` ring closure so no peer ever sends `MSG_RING` to a closed fd.
    pub fn disable_all_kernel_wakeups(&self) {
        for node in self.shards {
            node.ring_fd.store(-1, Ordering::Release);
            #[cfg(target_os = "linux")]
            node.remote_wake.store(ptr::null_mut(), Ordering::Release);
        }
    }

    /// Cumulative kernel/futex wakeups triggered toward `shard` across the mesh lifetime.
    #[must_use]
    pub fn wakeups_received(&self, shard: ShardId) -> u64 {
        self.shards
            .get(shard.as_usize())
            .map_or(0, |n| n.wakeups_received.load(Ordering::Relaxed))
    }

    #[allow(unsafe_code)]
    fn wake_shard_direct(&self, dst: ShardId) {
        let Some(node) = self.shards.get(dst.as_usize()) else {
            return;
        };
        if node.sleep_state.load(Ordering::SeqCst) != STATE_SLEEPING {
            return;
        }
        if node
            .sleep_state
            .compare_exchange(
                STATE_SLEEPING,
                STATE_WAKING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return;
        }
        let _ = node.wakeups_received.fetch_add(1, Ordering::Relaxed);
        self.force_wake_claimed_node(node);
    }

    #[allow(unsafe_code)]
    fn force_wake_claimed_node(&self, node: &ShardNode<'_>) {
        let _ = self;
        #[cfg(target_os = "linux")]
        {
            let rw = node.remote_wake.load(Ordering::Acquire);
            if !rw.is_null() {
                // SAFETY: `rw` points to `&'a RemoteWakeHandle` (`Sync`) in `dst`'s arena until
                // `unbind_uring_wakeup` / `disable_all_kernel_wakeups`.
                let handle = unsafe { &*rw };
                if handle.wake().is_ok() && node.auto_flush_bound.load(Ordering::Acquire) {
                    return;
                }
            }
        }
        let _ = node.sleep_state.wake_one();
    }

    /// Fallback wake invoked when an asynchronous `IORING_OP_MSG_RING` CQE reports an error.
    #[cfg(target_os = "linux")]
    pub(crate) fn fallback_wake_peer(&self, dst: ShardId) {
        if let Some(node) = self.shards.get(dst.as_usize()) {
            self.force_wake_claimed_node(node);
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn wake_shard_via_ring(&self, dst: ShardId, sender_ring: &mut LinuxUring<'_>) {
        let Some(node) = self.shards.get(dst.as_usize()) else {
            return;
        };
        if node.sleep_state.load(Ordering::SeqCst) != STATE_SLEEPING {
            return;
        }
        if node
            .sleep_state
            .compare_exchange(
                STATE_SLEEPING,
                STATE_WAKING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return;
        }
        let _ = node.wakeups_received.fetch_add(1, Ordering::Relaxed);

        // Prefer zero-extra-syscall in-ring `IORING_OP_MSG_RING` when supported and SQ has space;
        // fall back seamlessly to `RemoteWakeHandle::wake()` (`eventfd` / `SEND_MSG_RING`) + `futex`.
        let rfd = node.ring_fd.load(Ordering::Acquire);
        if rfd >= 0 && sender_ring.push_wakeup_msg_ring(Fd::from_raw(rfd), dst.as_u16()) {
            return;
        }
        self.force_wake_claimed_node(node);
    }
}

impl<M> Drop for SmpMesh<'_, M> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !needs_drop::<M>() || size_of::<M>() == 0 {
            return;
        }
        let n = self.num_shards as usize;
        let chan_count = n.saturating_mul(n);
        for c_idx in 0..chan_count {
            let (Some(prod), Some(cons)) = (self.producers.get(c_idx), self.consumers.get(c_idx))
            else {
                continue;
            };
            // SAFETY: `&mut self` guarantees exclusive access across the entire mesh at teardown.
            let tail = unsafe { *prod.local_tail.get() };
            // SAFETY: Exclusive access at teardown.
            let mut head = unsafe { *cons.local_head.get() };
            while head != tail {
                let slot_p = self.slot_ptr(c_idx, head);
                // SAFETY: `slot_p` is valid within `slots_base`.
                let slot_mut = unsafe { &mut *slot_p };
                // SAFETY: `[local_head .. local_tail)` holds initialized unread `M` values.
                unsafe {
                    slot_mut.assume_init_drop();
                }
                head = head.wrapping_add(1);
            }
        }
    }
}

/// Exclusive per-shard ownership token (`Send + !Sync + !Clone`) into an [`SmpMesh`].
pub struct SmpEndpoint<'mesh, 'a, M> {
    mesh: &'mesh SmpMesh<'a, M>,
    shard: ShardId,
    _not_sync: PhantomData<UnsafeCell<()>>,
}

// SAFETY: Moving `SmpEndpoint` transfers exclusive shard ownership to the target worker thread.
#[allow(unsafe_code)]
unsafe impl<M: Send> Send for SmpEndpoint<'_, '_, M> {}

impl<M> fmt::Debug for SmpEndpoint<'_, '_, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmpEndpoint")
            .field("shard", &self.shard)
            .finish_non_exhaustive()
    }
}

impl<M> Drop for SmpEndpoint<'_, '_, M> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
            node.auto_flush_bound.store(false, Ordering::Release);
            node.ring_fd.store(-1, Ordering::Release);
            #[cfg(target_os = "linux")]
            node.remote_wake.store(ptr::null_mut(), Ordering::Release);
            node.sleep_state.store(STATE_AWAKE, Ordering::Release);
            // Clear any shard-local waiter references before releasing `claimed`.
            // SAFETY: Exclusive ownership of `self.shard` prior to `claimed.store(false, Release)`.
            let wpool = unsafe { &mut *node.waiter_pool.get() };
            // SAFETY: Exclusive ownership on `self.shard`.
            let any_w = unsafe { &mut *node.any_recv_waiters.get() };
            any_w.clear_all(wpool);
            let n = self.mesh.num_shards as usize;
            let me = self.shard.as_usize();
            for peer in 0..n {
                if let Some(prod) = self.mesh.producers.get(me * n + peer) {
                    // SAFETY: Exclusive producer ownership for `me`.
                    let sw = unsafe { &mut *prod.send_waiters.get() };
                    sw.clear_all(wpool);
                }
                if let Some(cons) = self.mesh.consumers.get(peer * n + me) {
                    // SAFETY: Exclusive consumer ownership for `me`.
                    let rw = unsafe { &mut *cons.recv_waiters.get() };
                    rw.clear_all(wpool);
                }
            }
            node.claimed.store(false, Ordering::Release);
        }
    }
}

impl<'mesh, 'a, M: Send + 'a> SmpEndpoint<'mesh, 'a, M> {
    #[must_use]
    #[inline]
    pub const fn shard_id(&self) -> ShardId {
        self.shard
    }

    #[must_use]
    #[inline]
    pub const fn mesh(&self) -> &'mesh SmpMesh<'a, M> {
        self.mesh
    }

    /// Borrows a lightweight (`16 B`), `Copy`, `!Send` shard-local handle for async tasks on this shard.
    #[must_use]
    #[inline]
    pub const fn local(&self) -> SmpLocal<'_, 'mesh, 'a, M> {
        SmpLocal {
            mesh: self.mesh,
            shard: self.shard,
            _ep: PhantomData,
            _not_send: PhantomData,
        }
    }

    /// Registers this shard's `LinuxUring` descriptor and `Sync` `RemoteWakeHandle` so sleeping
    /// wakeups use zero-SQE `IORING_OP_MSG_RING` (or `eventfd` on Tier 3).
    ///
    /// # Safety
    ///
    /// `remote_wake` must remain valid until [`Self::unbind_uring_wakeup`] or
    /// [`SmpMesh::disable_all_kernel_wakeups`] is called prior to dropping the shard's `Arena`.
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    pub unsafe fn bind_uring_wakeup(&self, ring_fd: Fd, remote_wake: &RemoteWakeHandle) {
        if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
            node.remote_wake
                .store(ptr::from_ref(remote_wake).cast_mut(), Ordering::Release);
            node.ring_fd.store(ring_fd.as_raw(), Ordering::Release);
        }
    }

    /// Clears registered `io_uring` wakeup handles prior to ring teardown.
    #[cfg(target_os = "linux")]
    pub fn unbind_uring_wakeup(&self) {
        if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
            node.ring_fd.store(-1, Ordering::Release);
            node.remote_wake.store(ptr::null_mut(), Ordering::Release);
        }
    }

    /// Creates a type-erased [`SmpReactorBinding`] so [`crate::UringReactor`] drives Stage 2
    /// inbound drains, Stage 4 outbound batch commits + `MSG_RING` wakeups, and Stage 5 Dekker sleep.
    ///
    /// # Safety
    ///
    /// `self` must remain live at a **stable memory address** (not moved or dropped) until
    /// [`crate::UringReactor::unbind_smp`] or `UringReactor::drop`.
    #[cfg(target_os = "linux")]
    #[must_use]
    #[allow(unsafe_code)]
    pub unsafe fn reactor_binding_raw(&self) -> SmpReactorBinding {
        if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
            node.auto_flush_bound.store(true, Ordering::Release);
        }
        SmpReactorBinding {
            ctx: ptr::from_ref(self).cast::<()>(),
            poll_inbound_fn: reactor_poll_inbound_trampoline::<M>,
            flush_outbound_fn: reactor_flush_outbound_trampoline::<M>,
            has_pending_work_fn: reactor_has_pending_trampoline::<M>,
            is_shutdown_fn: reactor_is_shutdown_trampoline::<M>,
            on_msg_ring_error_fn: reactor_on_msg_ring_error_trampoline::<M>,
            prepare_sleep_fn: reactor_prepare_sleep_trampoline::<M>,
            finish_sleep_fn: reactor_finish_sleep_trampoline::<M>,
            detach_fn: reactor_detach_trampoline::<M>,
        }
    }

    /// Standalone `SeqCst` Dekker sleep helper using `FutexWord::wait` (for non-`io_uring` worker
    /// threads and Miri weak-memory verification).
    pub fn park_on_futex(&self, timeout: Option<Duration>) {
        let local = self.local();
        let _ = local.flush_staged();
        if local.prepare_sleep() == SleepDecision::AbortDrain {
            return;
        }
        if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
            let _ = node
                .sleep_state
                .wait_nanos(STATE_SLEEPING, timeout.map(Duration::as_nanos));
        }
        local.finish_sleep();
    }
}

/// Type-erased Stage 2 / Stage 4 / Stage 5 hook binding an [`SmpEndpoint`] to a [`crate::UringReactor`].
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub struct SmpReactorBinding {
    ctx: *const (),
    poll_inbound_fn: fn(*const ()) -> usize,
    flush_outbound_fn: fn(*const (), &mut LinuxUring<'_>) -> usize,
    has_pending_work_fn: fn(*const ()) -> bool,
    is_shutdown_fn: fn(*const ()) -> bool,
    on_msg_ring_error_fn: fn(*const (), ShardId),
    prepare_sleep_fn: fn(*const ()) -> SleepDecision,
    finish_sleep_fn: fn(*const ()),
    detach_fn: fn(*const ()),
}

#[cfg(target_os = "linux")]
impl fmt::Debug for SmpReactorBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmpReactorBinding").finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl SmpReactorBinding {
    #[inline]
    pub(crate) fn poll_inbound(&self) -> usize {
        (self.poll_inbound_fn)(self.ctx)
    }

    #[inline]
    pub(crate) fn flush_outbound(&self, ring: &mut LinuxUring<'_>) -> usize {
        (self.flush_outbound_fn)(self.ctx, ring)
    }

    #[must_use]
    #[inline]
    pub(crate) fn has_pending_work(&self) -> bool {
        (self.has_pending_work_fn)(self.ctx)
    }

    #[must_use]
    #[inline]
    pub(crate) fn is_shutdown(&self) -> bool {
        (self.is_shutdown_fn)(self.ctx)
    }

    #[inline]
    pub(crate) fn on_msg_ring_error(&self, dst: ShardId) {
        (self.on_msg_ring_error_fn)(self.ctx, dst);
    }

    #[must_use]
    #[inline]
    pub(crate) fn prepare_sleep(&self) -> SleepDecision {
        (self.prepare_sleep_fn)(self.ctx)
    }

    #[inline]
    pub(crate) fn finish_sleep(&self) {
        (self.finish_sleep_fn)(self.ctx);
    }

    #[inline]
    pub(crate) fn detach(&self) {
        (self.detach_fn)(self.ctx);
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn reactor_poll_inbound_trampoline<M: Send>(ctx: *const ()) -> usize {
    // SAFETY: `ctx` points to live `SmpEndpoint` bound for `'ep` on the owning shard thread.
    let ep = unsafe { &*ctx.cast::<SmpEndpoint<'_, '_, M>>() };
    ep.local().poll_inbound_waiters()
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn reactor_flush_outbound_trampoline<M: Send>(ctx: *const (), ring: &mut LinuxUring<'_>) -> usize {
    // SAFETY: `ctx` points to live `SmpEndpoint` bound for `'ep` on the owning shard thread.
    let ep = unsafe { &*ctx.cast::<SmpEndpoint<'_, '_, M>>() };
    ep.local().flush_staged_with_ring(ring)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn reactor_has_pending_trampoline<M: Send>(ctx: *const ()) -> bool {
    // SAFETY: `ctx` points to live `SmpEndpoint` bound for `'ep` on the owning shard thread.
    let ep = unsafe { &*ctx.cast::<SmpEndpoint<'_, '_, M>>() };
    ep.local().has_unflushed_or_inbound()
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn reactor_is_shutdown_trampoline<M: Send>(ctx: *const ()) -> bool {
    // SAFETY: `ctx` points to live `SmpEndpoint` bound for `'ep` on the owning shard thread.
    let ep = unsafe { &*ctx.cast::<SmpEndpoint<'_, '_, M>>() };
    ep.mesh.is_shutdown_requested()
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn reactor_on_msg_ring_error_trampoline<M: Send>(ctx: *const (), dst: ShardId) {
    // SAFETY: `ctx` points to live `SmpEndpoint` bound for `'ep` on the owning shard thread.
    let ep = unsafe { &*ctx.cast::<SmpEndpoint<'_, '_, M>>() };
    ep.mesh.fallback_wake_peer(dst);
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn reactor_prepare_sleep_trampoline<M: Send>(ctx: *const ()) -> SleepDecision {
    // SAFETY: `ctx` points to live `SmpEndpoint` bound for `'ep` on the owning shard thread.
    let ep = unsafe { &*ctx.cast::<SmpEndpoint<'_, '_, M>>() };
    ep.local().prepare_sleep()
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn reactor_finish_sleep_trampoline<M: Send>(ctx: *const ()) {
    // SAFETY: `ctx` points to live `SmpEndpoint` bound for `'ep` on the owning shard thread.
    let ep = unsafe { &*ctx.cast::<SmpEndpoint<'_, '_, M>>() };
    ep.local().finish_sleep();
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn reactor_detach_trampoline<M: Send>(ctx: *const ()) {
    // SAFETY: `ctx` points to live `SmpEndpoint` bound for `'ep` on the owning shard thread.
    let ep = unsafe { &*ctx.cast::<SmpEndpoint<'_, '_, M>>() };
    if let Some(node) = ep.mesh.shards.get(ep.shard.as_usize()) {
        node.auto_flush_bound.store(false, Ordering::Release);
    }
}

/// `Copy`, `!Send`, `!Sync` shard-local handle into [`SmpMesh`] (zero atomics during staging).
pub struct SmpLocal<'ep, 'mesh, 'a, M> {
    mesh: &'mesh SmpMesh<'a, M>,
    shard: ShardId,
    _ep: PhantomData<&'ep ()>,
    _not_send: PhantomData<*mut ()>,
}

impl<M> Clone for SmpLocal<'_, '_, '_, M> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<M> Copy for SmpLocal<'_, '_, '_, M> {}

impl<M> fmt::Debug for SmpLocal<'_, '_, '_, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmpLocal")
            .field("shard", &self.shard)
            .field("num_shards", &self.mesh.num_shards)
            .finish()
    }
}

impl<'ep, 'mesh, 'a, M: Send + 'a> SmpLocal<'ep, 'mesh, 'a, M> {
    #[must_use]
    #[inline]
    pub const fn shard_id(self) -> ShardId {
        self.shard
    }

    #[must_use]
    #[inline]
    pub const fn num_shards(self) -> u16 {
        self.mesh.num_shards
    }

    #[must_use]
    #[inline]
    pub const fn mesh(self) -> &'mesh SmpMesh<'a, M> {
        self.mesh
    }

    /// Stages `msg` into the `(self.shard -> dst)` SPSC ring in pure L1d memory (`0` atomics on
    /// the common path), marking `dst` dirty for Stage-4 batch tail publication.
    #[inline]
    #[allow(unsafe_code)]
    pub fn stage_send(self, dst: ShardId, msg: M) -> Result<(), FullError<M>> {
        let Some(c_idx) = self.mesh.chan_idx(self.shard, dst) else {
            return Err(FullError(msg));
        };
        let (Some(prod), Some(cons), Some(my_node)) = (
            self.mesh.producers.get(c_idx),
            self.mesh.consumers.get(c_idx),
            self.mesh.shards.get(self.shard.as_usize()),
        ) else {
            return Err(FullError(msg));
        };

        // SAFETY: Exclusive producer access on `self.shard`.
        let Some(_busy) = try_enter_busy(unsafe { &*prod.busy.get() }) else {
            return Err(FullError(msg));
        };

        // SAFETY: `SmpLocal` proves exclusive producer access on `self.shard`.
        let tail = unsafe { *prod.local_tail.get() };
        // SAFETY: Exclusive producer access.
        let mut cached_head = unsafe { *prod.cached_head.get() };
        if tail.wrapping_sub(cached_head) >= self.mesh.ring_cap {
            cached_head = cons.head_published.load(Ordering::Acquire);
            // SAFETY: Exclusive producer access.
            unsafe {
                *prod.cached_head.get() = cached_head;
            }
            if tail.wrapping_sub(cached_head) >= self.mesh.ring_cap {
                return Err(FullError(msg));
            }
        }

        let slot_p = self.mesh.slot_ptr(c_idx, tail);
        // SAFETY: `tail - cached_head < ring_cap` proved via `head_published` Acquire load.
        unsafe {
            ptr::write(slot_p, MaybeUninit::new(msg));
        }
        // SAFETY: Exclusive producer update of `local_tail`.
        unsafe {
            *prod.local_tail.get() = tail.wrapping_add(1);
        }
        // SAFETY: Exclusive owner of `my_node.dirty_outbound`.
        unsafe {
            *my_node.dirty_outbound.get() |= 1u64 << dst.as_u16();
        }
        Ok(())
    }

    /// Immediately stages AND publishes `msg` to `dst`, waking `dst` if `SLEEPING`.
    #[inline]
    pub fn try_send(self, dst: ShardId, msg: M) -> Result<(), FullError<M>> {
        self.stage_send(dst, msg)?;
        let _ = self.commit_peer(dst, None);
        Ok(())
    }

    /// Stages up to `items.len()` messages into `(self.shard -> dst)` without publishing
    /// `tail_published` yet; the next [`Self::flush_staged`] (or Stage-4 reactor flush) commits
    /// all staged batches with a single `Release` store and `SeqCst` wakeup check.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn stage_batch_copy(self, dst: ShardId, items: &[M]) -> usize
    where
        M: Copy,
    {
        let count = items.len();
        if count == 0 {
            return 0;
        }
        let Some(c_idx) = self.mesh.chan_idx(self.shard, dst) else {
            return 0;
        };
        let (Some(prod), Some(cons), Some(my_node)) = (
            self.mesh.producers.get(c_idx),
            self.mesh.consumers.get(c_idx),
            self.mesh.shards.get(self.shard.as_usize()),
        ) else {
            return 0;
        };

        // SAFETY: Exclusive producer access on `self.shard`.
        let Some(_busy) = try_enter_busy(unsafe { &*prod.busy.get() }) else {
            return 0;
        };

        // SAFETY: Exclusive producer access on `self.shard`.
        let tail = unsafe { *prod.local_tail.get() };
        // SAFETY: Exclusive producer access.
        let mut cached_head = unsafe { *prod.cached_head.get() };
        let cap = self.mesh.ring_cap;
        let mut free = cap.saturating_sub(tail.wrapping_sub(cached_head)) as usize;
        if free < count {
            cached_head = cons.head_published.load(Ordering::Acquire);
            // SAFETY: Exclusive producer access.
            unsafe {
                *prod.cached_head.get() = cached_head;
            }
            free = cap.saturating_sub(tail.wrapping_sub(cached_head)) as usize;
        }

        let to_write = count.min(free);
        if to_write == 0 {
            return 0;
        }

        let ring_base = self.mesh.chan_ring_base(c_idx);
        let start = (tail & self.mesh.ring_mask) as usize;
        let cap_usize = cap as usize;
        let first = to_write.min(cap_usize - start);
        let second = to_write - first;

        // SAFETY: `[start .. start + first]` is within `[0..cap]` and exclusively owned by producer.
        let dst0 = UnsafeCell::raw_get(unsafe { ring_base.add(start) }).cast::<M>();
        let src0 = items.as_ptr();
        let mut i = 0usize;
        while i < first {
            // SAFETY: `i < first <= items.len()`.
            let sp = unsafe { src0.add(i) };
            // SAFETY: `sp` points to an initialized `M` in `items`.
            let v = unsafe { *sp };
            // SAFETY: `start + i < cap` within ring slot slab.
            let dp = unsafe { dst0.add(i) };
            // SAFETY: Exclusive write to ring slot `start + i`.
            unsafe {
                ptr::write(dp, v);
            }
            i += 1;
        }
        if second > 0 {
            let dst1 = UnsafeCell::raw_get(ring_base).cast::<M>();
            // SAFETY: `first + second == to_write <= items.len()`.
            let src1 = unsafe { src0.add(first) };
            let mut j = 0usize;
            while j < second {
                // SAFETY: `j < second` within `items`.
                let sp = unsafe { src1.add(j) };
                // SAFETY: `sp` points to an initialized `M` in `items`.
                let v = unsafe { *sp };
                // SAFETY: `j < second <= cap` within wraparound ring slot slab.
                let dp = unsafe { dst1.add(j) };
                // SAFETY: Exclusive write to wraparound ring slot `j`.
                unsafe {
                    ptr::write(dp, v);
                }
                j += 1;
            }
        }

        // SAFETY: Exclusive producer update of `local_tail`.
        unsafe {
            *prod.local_tail.get() = tail.wrapping_add(to_write as u32);
        }
        // SAFETY: Exclusive owner of `my_node.dirty_outbound`.
        unsafe {
            *my_node.dirty_outbound.get() |= 1u64 << dst.as_u16();
        }
        to_write
    }

    /// Streams as many items from `items` as fit into `(self.shard -> dst)` using at most two
    /// contiguous SIMD `copy_nonoverlapping` spans and a **single** `Release` tail store across the batch.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn send_batch_copy(self, dst: ShardId, items: &[M]) -> usize
    where
        M: Copy,
    {
        let count = items.len();
        if count == 0 {
            return 0;
        }
        let Some(c_idx) = self.mesh.chan_idx(self.shard, dst) else {
            return 0;
        };
        let (Some(prod), Some(cons)) = (
            self.mesh.producers.get(c_idx),
            self.mesh.consumers.get(c_idx),
        ) else {
            return 0;
        };

        // SAFETY: Exclusive producer access on `self.shard`.
        let Some(_busy) = try_enter_busy(unsafe { &*prod.busy.get() }) else {
            return 0;
        };

        // SAFETY: Exclusive producer access on `self.shard`.
        let tail = unsafe { *prod.local_tail.get() };
        // SAFETY: Exclusive producer access.
        let mut cached_head = unsafe { *prod.cached_head.get() };
        let cap = self.mesh.ring_cap;
        let mut free = cap.saturating_sub(tail.wrapping_sub(cached_head)) as usize;
        if free < count {
            cached_head = cons.head_published.load(Ordering::Acquire);
            // SAFETY: Exclusive producer access.
            unsafe {
                *prod.cached_head.get() = cached_head;
            }
            free = cap.saturating_sub(tail.wrapping_sub(cached_head)) as usize;
        }

        let to_write = count.min(free);
        if to_write == 0 {
            return 0;
        }

        let ring_base = self.mesh.chan_ring_base(c_idx);
        let start = (tail & self.mesh.ring_mask) as usize;
        let cap_usize = cap as usize;
        let first = to_write.min(cap_usize - start);
        let second = to_write - first;

        // Inline element loop (rather than `ptr::copy_nonoverlapping` -> `call memcpy`) so LLVM
        // emits inline 128-bit `movups` vector loads/stores with zero indirect-call overhead.
        // SAFETY: `[start .. start + first]` is within `[0..cap]` and exclusively owned by producer.
        let dst0 = UnsafeCell::raw_get(unsafe { ring_base.add(start) }).cast::<M>();
        let src0 = items.as_ptr();
        let mut i = 0usize;
        while i < first {
            // SAFETY: `i < first <= items.len()`.
            let sp = unsafe { src0.add(i) };
            // SAFETY: `sp` points to an initialized `M` in `items`.
            let v = unsafe { *sp };
            // SAFETY: `start + i < cap` within ring slot slab.
            let dp = unsafe { dst0.add(i) };
            // SAFETY: Exclusive write to ring slot `start + i`.
            unsafe {
                ptr::write(dp, v);
            }
            i += 1;
        }
        if second > 0 {
            let dst1 = UnsafeCell::raw_get(ring_base).cast::<M>();
            // SAFETY: `first + second == to_write <= items.len()`.
            let src1 = unsafe { src0.add(first) };
            let mut j = 0usize;
            while j < second {
                // SAFETY: `j < second` within `items`.
                let sp = unsafe { src1.add(j) };
                // SAFETY: `sp` points to an initialized `M` in `items`.
                let v = unsafe { *sp };
                // SAFETY: `j < second <= cap` within wraparound ring slot slab.
                let dp = unsafe { dst1.add(j) };
                // SAFETY: Exclusive write to ring slot `j`.
                unsafe {
                    ptr::write(dp, v);
                }
                j += 1;
            }
        }

        let new_tail = tail.wrapping_add(to_write as u32);
        // SAFETY: Exclusive producer update of `local_tail`.
        unsafe {
            *prod.local_tail.get() = new_tail;
        }
        // SAFETY: Exclusive producer update of `committed_tail`.
        unsafe {
            *prod.committed_tail.get() = new_tail;
        }
        prod.tail_published.store(new_tail, Ordering::Release);
        self.notify_peer_after_publish(dst, None);
        to_write
    }

    /// Generates and publishes up to `count` items into `(self.shard -> dst)` with 1 `Release` store.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn send_batch_with<G>(self, dst: ShardId, count: usize, mut gen_fn: G) -> usize
    where
        G: FnMut(usize) -> Option<M>,
    {
        if count == 0 {
            return 0;
        }
        let Some(c_idx) = self.mesh.chan_idx(self.shard, dst) else {
            return 0;
        };
        let (Some(prod), Some(cons)) = (
            self.mesh.producers.get(c_idx),
            self.mesh.consumers.get(c_idx),
        ) else {
            return 0;
        };

        // SAFETY: Exclusive producer access on `self.shard`; guards against re-entrant `gen_fn`.
        let Some(_busy) = try_enter_busy(unsafe { &*prod.busy.get() }) else {
            return 0;
        };

        // SAFETY: Exclusive producer access on `self.shard`.
        let mut tail = unsafe { *prod.local_tail.get() };
        // SAFETY: Exclusive producer access.
        let mut cached_head = unsafe { *prod.cached_head.get() };
        let mut free = (self
            .mesh
            .ring_cap
            .saturating_sub(tail.wrapping_sub(cached_head))) as usize;
        if free < count {
            cached_head = cons.head_published.load(Ordering::Acquire);
            // SAFETY: Exclusive producer access.
            unsafe {
                *prod.cached_head.get() = cached_head;
            }
            free = (self
                .mesh
                .ring_cap
                .saturating_sub(tail.wrapping_sub(cached_head))) as usize;
        }

        let to_write = count.min(free);
        if to_write == 0 {
            return 0;
        }

        let ring_base = self.mesh.chan_ring_base(c_idx);
        let mask = self.mesh.ring_mask;
        let mut written = 0usize;
        while written < to_write {
            let Some(val) = gen_fn(written) else {
                break;
            };
            // SAFETY: `(tail & mask) < ring_cap` and `written < free` guarantees exclusive ownership.
            let cell_p = unsafe { ring_base.add((tail & mask) as usize) };
            let slot_p = UnsafeCell::raw_get(cell_p);
            // SAFETY: Exclusive write to uninitialized ring slot.
            unsafe {
                ptr::write(slot_p, MaybeUninit::new(val));
            }
            tail = tail.wrapping_add(1);
            written += 1;
        }

        if written > 0 {
            // SAFETY: Exclusive producer update of `local_tail` and `committed_tail`.
            unsafe {
                *prod.local_tail.get() = tail;
            }
            // SAFETY: Exclusive producer update.
            unsafe {
                *prod.committed_tail.get() = tail;
            }
            prod.tail_published.store(tail, Ordering::Release);
            self.notify_peer_after_publish(dst, None);
        }
        written
    }

    /// Commits all staged outbound SPSC batches across dirty peer rings (`1` `Release` store per
    /// dirty peer), waking any `SLEEPING` peers via `RemoteWakeHandle` / `FutexWord`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn flush_staged(self) -> usize {
        let Some(my_node) = self.mesh.shards.get(self.shard.as_usize()) else {
            return 0;
        };
        // SAFETY: Exclusive access to `dirty_outbound` on `self.shard`.
        let mut dirty = unsafe { *my_node.dirty_outbound.get() };
        if dirty == 0 {
            return 0;
        }
        // SAFETY: Exclusive reset of `dirty_outbound`.
        unsafe {
            *my_node.dirty_outbound.get() = 0;
        }
        let mut committed_msgs = 0usize;
        while dirty != 0 {
            let dst_idx = dirty.trailing_zeros() as u16;
            dirty &= dirty - 1;
            committed_msgs =
                committed_msgs.wrapping_add(self.commit_peer(ShardId::new(dst_idx), None));
        }
        committed_msgs
    }

    /// Stage-4 flush variant staging in-ring `IORING_OP_MSG_RING` SQEs onto `ring` for `SLEEPING` peers.
    #[cfg(target_os = "linux")]
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn flush_staged_with_ring(self, ring: &mut LinuxUring<'_>) -> usize {
        let Some(my_node) = self.mesh.shards.get(self.shard.as_usize()) else {
            return 0;
        };
        // SAFETY: Exclusive access to `dirty_outbound` on `self.shard`.
        let mut dirty = unsafe { *my_node.dirty_outbound.get() };
        if dirty == 0 {
            return 0;
        }
        // SAFETY: Exclusive reset of `dirty_outbound`.
        unsafe {
            *my_node.dirty_outbound.get() = 0;
        }
        let mut committed_msgs = 0usize;
        while dirty != 0 {
            let dst_idx = dirty.trailing_zeros() as u16;
            dirty &= dirty - 1;
            committed_msgs = committed_msgs
                .wrapping_add(self.commit_peer(ShardId::new(dst_idx), Some(&mut *ring)));
        }
        committed_msgs
    }

    #[inline]
    #[allow(unsafe_code)]
    fn commit_peer(self, dst: ShardId, ring: Option<&mut LinuxUring<'_>>) -> usize {
        let Some(c_idx) = self.mesh.chan_idx(self.shard, dst) else {
            return 0;
        };
        let Some(prod) = self.mesh.producers.get(c_idx) else {
            return 0;
        };
        // SAFETY: Exclusive producer access on `self.shard`.
        let tail = unsafe { *prod.local_tail.get() };
        // SAFETY: Exclusive producer access.
        let prev = unsafe { *prod.committed_tail.get() };
        let delta = tail.wrapping_sub(prev) as usize;
        if delta == 0 {
            return 0;
        }
        // SAFETY: Exclusive producer update.
        unsafe {
            *prod.committed_tail.get() = tail;
        }
        prod.tail_published.store(tail, Ordering::Release);
        self.notify_peer_after_publish(dst, ring);
        delta
    }

    #[inline]
    fn notify_peer_after_publish(self, dst: ShardId, ring: Option<&mut LinuxUring<'_>>) {
        let Some(dst_node) = self.mesh.shards.get(dst.as_usize()) else {
            return;
        };
        let my_bit = 1u64 << self.shard.as_u16();
        if (dst_node.pending_senders_mask.load(Ordering::Relaxed) & my_bit) == 0 {
            let _ = dst_node
                .pending_senders_mask
                .fetch_or(my_bit, Ordering::SeqCst);
        } else {
            // Avoid cross-core RFO `lock or` on `dst_node` when `my_bit` is already set:
            // `fence(SeqCst)` orders `tail_published (Release)` before `pending_senders_mask`
            // and `sleep_state` loads while keeping `dst_node` in Shared (`S`) L1 cache!
            core::sync::atomic::fence(Ordering::SeqCst);
            if (dst_node.pending_senders_mask.load(Ordering::SeqCst) & my_bit) == 0 {
                let _ = dst_node
                    .pending_senders_mask
                    .fetch_or(my_bit, Ordering::SeqCst);
            }
        }
        if dst == self.shard {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(r) = ring {
            self.mesh.wake_shard_via_ring(dst, r);
            return;
        }
        let _ = ring;
        self.mesh.wake_shard_direct(dst);
    }

    /// Drops a cross-shard [`ForeignIoBuf`] (marking its origin [`rcore_io::IoPool`] atomic return
    /// bitset) and notifies the origin shard so it wakes up if `SLEEPING` to reclaim the slot.
    #[inline]
    pub fn return_foreign_buf(self, buf: ForeignIoBuf<'a>) {
        let origin = buf.origin();
        drop(buf);
        if origin != self.shard
            && let Some(orig_node) = self.mesh.shards.get(origin.as_usize())
        {
            let _ = orig_node
                .pending_senders_mask
                .fetch_or(1u64 << self.shard.as_u16(), Ordering::SeqCst);
            self.mesh.wake_shard_direct(origin);
        }
    }

    /// Pops one message from `(src -> self.shard)`, or `None` if empty.
    #[must_use]
    #[inline]
    pub fn try_recv(self, src: ShardId) -> Option<M> {
        let mut out = None;
        let _ = self.drain_from(src, 1, |m| {
            out = Some(m);
        });
        out
    }

    /// Zero-copy batch drain for `M: Copy`: invokes `f` with 1 or 2 contiguous `&[M]` slices
    /// directly inside the SPSC ring buffer before advancing `head_published` once for the batch.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn drain_slice_copy<F>(self, src: ShardId, max_items: usize, mut f: F) -> usize
    where
        M: Copy,
        F: FnMut(&[M]),
    {
        if max_items == 0 {
            return 0;
        }
        let Some(c_idx) = self.mesh.chan_idx(src, self.shard) else {
            return 0;
        };
        let (Some(prod), Some(cons)) = (
            self.mesh.producers.get(c_idx),
            self.mesh.consumers.get(c_idx),
        ) else {
            return 0;
        };

        // SAFETY: Exclusive consumer access on `self.shard`; guards against re-entrant `f(slice)`.
        let Some(_busy) = try_enter_busy(unsafe { &*cons.busy.get() }) else {
            return 0;
        };

        // SAFETY: Exclusive consumer access on `self.shard`.
        let head = unsafe { *cons.local_head.get() };
        // SAFETY: Exclusive consumer access.
        let mut cached_tail = unsafe { *cons.cached_tail.get() };
        let mut avail = cached_tail.wrapping_sub(head) as usize;
        if avail < max_items {
            cached_tail = prod.tail_published.load(Ordering::Acquire);
            if cached_tail == head {
                return 0;
            }
            // SAFETY: Exclusive consumer access.
            unsafe {
                *cons.cached_tail.get() = cached_tail;
            }
            avail = cached_tail.wrapping_sub(head) as usize;
        }

        let to_read = avail.min(max_items);
        let ring_base = self.mesh.chan_ring_base(c_idx);
        let start = (head & self.mesh.ring_mask) as usize;
        let cap_usize = self.mesh.ring_cap as usize;
        let first = to_read.min(cap_usize - start);
        let second = to_read - first;

        // SAFETY: `[start .. start + first]` was initialized by producer prior to `tail_published`,
        // and producer cannot touch these slots until `head_published` advances below.
        let ptr0 = UnsafeCell::raw_get(unsafe { ring_base.add(start) })
            .cast::<M>()
            .cast_const();
        // SAFETY: Valid contiguous initialized slice of `first` `Copy` elements.
        let slice0 = unsafe { core::slice::from_raw_parts(ptr0, first) };
        f(slice0);

        if second > 0 {
            let ptr1 = UnsafeCell::raw_get(ring_base).cast::<M>().cast_const();
            // SAFETY: Valid contiguous initialized wraparound slice of `second` `Copy` elements.
            let slice1 = unsafe { core::slice::from_raw_parts(ptr1, second) };
            f(slice1);
        }

        let new_head = head.wrapping_add(to_read as u32);
        // SAFETY: Exclusive consumer update of `local_head`.
        unsafe {
            *cons.local_head.get() = new_head;
        }
        cons.head_published.store(new_head, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);

        if cons.sender_waiting.load(Ordering::SeqCst)
            && cons.sender_waiting.swap(false, Ordering::SeqCst)
            && let Some(src_node) = self.mesh.shards.get(src.as_usize())
        {
            let _ = src_node
                .space_freed_mask
                .fetch_or(1u64 << self.shard.as_u16(), Ordering::SeqCst);
            if src != self.shard {
                self.mesh.wake_shard_direct(src);
            }
        }

        to_read
    }

    /// Batch-receives up to `dst.len()` messages from `(src -> self.shard)` in at most two
    /// contiguous SIMD `copy_nonoverlapping` spans, returning the initialized prefix slice.
    #[must_use]
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn recv_batch_uninit(self, src: ShardId, dst: &mut [MaybeUninit<M>]) -> &mut [M] {
        let max_items = dst.len();
        if max_items == 0 {
            return &mut [];
        }
        let Some(c_idx) = self.mesh.chan_idx(src, self.shard) else {
            return &mut [];
        };
        let (Some(prod), Some(cons)) = (
            self.mesh.producers.get(c_idx),
            self.mesh.consumers.get(c_idx),
        ) else {
            return &mut [];
        };

        // SAFETY: Exclusive consumer access on `self.shard`.
        let Some(_busy) = try_enter_busy(unsafe { &*cons.busy.get() }) else {
            return &mut [];
        };

        // SAFETY: Exclusive consumer access on `self.shard`.
        let head = unsafe { *cons.local_head.get() };
        // SAFETY: Exclusive consumer access.
        let mut cached_tail = unsafe { *cons.cached_tail.get() };
        let mut avail = cached_tail.wrapping_sub(head) as usize;
        if avail < max_items {
            cached_tail = prod.tail_published.load(Ordering::Acquire);
            // SAFETY: Exclusive consumer access.
            unsafe {
                *cons.cached_tail.get() = cached_tail;
            }
            avail = cached_tail.wrapping_sub(head) as usize;
            if avail == 0 {
                return &mut [];
            }
        }

        let to_read = avail.min(max_items);
        let ring_base = self.mesh.chan_ring_base(c_idx);
        let start = (head & self.mesh.ring_mask) as usize;
        let cap_usize = self.mesh.ring_cap as usize;
        let first = to_read.min(cap_usize - start);
        let second = to_read - first;

        // SAFETY: `[start .. start + first]` was initialized by producer prior to `tail_published`.
        let src0 = UnsafeCell::raw_get(unsafe { ring_base.add(start) }).cast_const();
        let dst0 = dst.as_mut_ptr();
        let mut i = 0usize;
        while i < first {
            // SAFETY: `i < first` in initialized ring span.
            let sp = unsafe { src0.add(i) };
            // SAFETY: `sp` points to an initialized `MaybeUninit<M>` in ring span.
            let v = unsafe { ptr::read(sp) };
            // SAFETY: `i < first <= dst.len()`.
            let dp = unsafe { dst0.add(i) };
            // SAFETY: `dp` is within caller's destination slice.
            unsafe {
                ptr::write(dp, v);
            }
            i += 1;
        }
        if second > 0 {
            let src1 = UnsafeCell::raw_get(ring_base).cast_const();
            // SAFETY: `first + second == to_read <= dst.len()`.
            let dst1 = unsafe { dst0.add(first) };
            let mut j = 0usize;
            while j < second {
                // SAFETY: `j < second` in initialized wraparound ring span.
                let sp = unsafe { src1.add(j) };
                // SAFETY: `sp` points to an initialized `MaybeUninit<M>`.
                let v = unsafe { ptr::read(sp) };
                // SAFETY: `first + j < to_read <= dst.len()`.
                let dp = unsafe { dst1.add(j) };
                // SAFETY: `dp` is within caller's destination slice.
                unsafe {
                    ptr::write(dp, v);
                }
                j += 1;
            }
        }

        let new_head = head.wrapping_add(to_read as u32);
        // SAFETY: Exclusive consumer update of `local_head`.
        unsafe {
            *cons.local_head.get() = new_head;
        }
        cons.head_published.store(new_head, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);

        if cons.sender_waiting.load(Ordering::SeqCst)
            && cons.sender_waiting.swap(false, Ordering::SeqCst)
            && let Some(src_node) = self.mesh.shards.get(src.as_usize())
        {
            let _ = src_node
                .space_freed_mask
                .fetch_or(1u64 << self.shard.as_u16(), Ordering::SeqCst);
            if src != self.shard {
                self.mesh.wake_shard_direct(src);
            }
        }

        let init_prefix = dst.get_mut(..to_read).unwrap_or(&mut []);
        // SAFETY: All `to_read` elements in `init_prefix` were copied from initialized ring slots.
        unsafe { &mut *(ptr::from_mut(init_prefix) as *mut [M]) }
    }

    /// Drains up to `max_items` messages from `(src -> self.shard)` with **1 `Acquire` load** of
    /// `tail_published`, linear wrap-free inner spans, and **1 `Release` store + `SeqCst` fence**
    /// across the entire batch.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn drain_from<F>(self, src: ShardId, max_items: usize, mut f: F) -> usize
    where
        F: FnMut(M),
    {
        if max_items == 0 {
            return 0;
        }
        let Some(c_idx) = self.mesh.chan_idx(src, self.shard) else {
            return 0;
        };
        let (Some(prod), Some(cons)) = (
            self.mesh.producers.get(c_idx),
            self.mesh.consumers.get(c_idx),
        ) else {
            return 0;
        };

        // SAFETY: Exclusive consumer access on `self.shard`; guards against re-entrant `f(msg)`.
        let Some(_busy) = try_enter_busy(unsafe { &*cons.busy.get() }) else {
            return 0;
        };

        // SAFETY: Exclusive consumer access on `self.shard`.
        let head = unsafe { *cons.local_head.get() };
        // SAFETY: Exclusive consumer access.
        let mut cached_tail = unsafe { *cons.cached_tail.get() };
        let mut avail = cached_tail.wrapping_sub(head) as usize;
        if avail < max_items {
            cached_tail = prod.tail_published.load(Ordering::Acquire);
            // SAFETY: Exclusive consumer access.
            unsafe {
                *cons.cached_tail.get() = cached_tail;
            }
            avail = cached_tail.wrapping_sub(head) as usize;
            if avail == 0 {
                return 0;
            }
        }

        let to_read = avail.min(max_items);
        let ring_base = self.mesh.chan_ring_base(c_idx);
        let start = (head & self.mesh.ring_mask) as usize;
        let cap_usize = self.mesh.ring_cap as usize;
        let first = to_read.min(cap_usize - start);
        let second = to_read - first;

        for idx in start..(start + first) {
            // SAFETY: `idx < cap` and `to_read <= avail` proven by `tail_published` Acquire load.
            let cell_p = unsafe { ring_base.add(idx) };
            let slot_p = UnsafeCell::raw_get(cell_p).cast_const();
            // SAFETY: Slot was initialized by producer prior to advancing `tail_published`.
            let uninit_val = unsafe { ptr::read(slot_p) };
            // SAFETY: Initialized `M`.
            let msg = unsafe { uninit_val.assume_init() };
            f(msg);
        }
        for idx in 0..second {
            // SAFETY: `idx < second < cap` and `to_read <= avail`.
            let cell_p = unsafe { ring_base.add(idx) };
            let slot_p = UnsafeCell::raw_get(cell_p).cast_const();
            // SAFETY: Slot was initialized by producer prior to advancing `tail_published`.
            let uninit_val = unsafe { ptr::read(slot_p) };
            // SAFETY: Initialized `M`.
            let msg = unsafe { uninit_val.assume_init() };
            f(msg);
        }

        let new_head = head.wrapping_add(to_read as u32);
        // SAFETY: Exclusive consumer update of `local_head`.
        unsafe {
            *cons.local_head.get() = new_head;
        }
        // Store `head_published` with `Release` (buffered `mov` rather than shared-line `xchg`!)
        // followed by a thread-local `SeqCst` fence (`lock or [rsp], 0`) before checking `sender_waiting`.
        cons.head_published.store(new_head, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);

        if cons.sender_waiting.load(Ordering::SeqCst)
            && cons.sender_waiting.swap(false, Ordering::SeqCst)
            && let Some(src_node) = self.mesh.shards.get(src.as_usize())
        {
            let _ = src_node
                .space_freed_mask
                .fetch_or(1u64 << self.shard.as_u16(), Ordering::SeqCst);
            if src != self.shard {
                self.mesh.wake_shard_direct(src);
            }
        }

        to_read
    }

    /// Pops one message from any peer shard using fair round-robin cursor scheduling.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn try_recv_any(self) -> Option<(ShardId, M)> {
        let my_node = self.mesh.shards.get(self.shard.as_usize())?;
        let n = self.mesh.num_shards;
        if n == 0 {
            return None;
        }
        // SAFETY: Exclusive access to `rr_cursor` on `self.shard`.
        let start = unsafe { *my_node.rr_cursor.get() } % n;
        for step in 0..n {
            let cand = ShardId::new((start + step) % n);
            if let Some(msg) = self.try_recv(cand) {
                // SAFETY: Exclusive update of `rr_cursor`.
                unsafe {
                    *my_node.rr_cursor.get() = (cand.as_u16() + 1) % n;
                }
                return Some((cand, msg));
            }
        }
        None
    }

    /// Stage-2 inbound poll: atomically swaps `pending_senders_mask` and `space_freed_mask`, waking
    /// any parked [`SmpRecvFuture`], [`SmpRecvAnyFuture`], and backpressured [`SmpSendFuture`] tasks.
    #[must_use]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn poll_inbound_waiters(self) -> usize {
        let Some(my_node) = self.mesh.shards.get(self.shard.as_usize()) else {
            return 0;
        };
        let mut woken = 0usize;
        let n = self.mesh.num_shards as usize;
        let me = self.shard.as_usize();

        // SAFETY: Exclusive shard-local access to `waiter_pool`.
        let wpool = unsafe { &mut *my_node.waiter_pool.get() };

        let mut senders = my_node.pending_senders_mask.swap(0, Ordering::SeqCst);
        if senders != 0 {
            // Pair with sender's `fence(SeqCst)` when `my_bit` was already set under C++20 memory model.
            core::sync::atomic::fence(Ordering::SeqCst);
            // SAFETY: Exclusive access to `any_recv_waiters` on `self.shard`.
            let any_w = unsafe { &mut *my_node.any_recv_waiters.get() };
            woken = woken.wrapping_add(any_w.wake_all(wpool));

            while senders != 0 {
                let src_idx = senders.trailing_zeros() as usize;
                senders &= senders - 1;
                if src_idx < n
                    && let Some(cons) = self.mesh.consumers.get(src_idx * n + me)
                {
                    // SAFETY: Exclusive consumer access on `self.shard`.
                    let rw = unsafe { &mut *cons.recv_waiters.get() };
                    woken = woken.wrapping_add(rw.wake_all(wpool));
                }
            }
        }

        let mut freed = my_node.space_freed_mask.swap(0, Ordering::SeqCst);
        if freed != 0 {
            core::sync::atomic::fence(Ordering::SeqCst);
            while freed != 0 {
                let dst_idx = freed.trailing_zeros() as usize;
                freed &= freed - 1;
                if dst_idx < n
                    && let Some(prod) = self.mesh.producers.get(me * n + dst_idx)
                {
                    // SAFETY: Exclusive producer access on `self.shard`.
                    let sw = unsafe { &mut *prod.send_waiters.get() };
                    woken = woken.wrapping_add(sw.wake_all(wpool));
                }
            }
        }

        if self.mesh.is_shutdown_requested() {
            // Wake ALL parked `recv_any`, `recv`, AND `send` tasks so they observe `is_shutdown_requested()`.
            // SAFETY: Exclusive access on `self.shard`.
            let any_w = unsafe { &mut *my_node.any_recv_waiters.get() };
            woken = woken.wrapping_add(any_w.wake_all(wpool));
            for peer_idx in 0..n {
                if let Some(cons) = self.mesh.consumers.get(peer_idx * n + me) {
                    // SAFETY: Exclusive consumer access on `self.shard`.
                    let rw = unsafe { &mut *cons.recv_waiters.get() };
                    woken = woken.wrapping_add(rw.wake_all(wpool));
                }
                if let Some(prod) = self.mesh.producers.get(me * n + peer_idx) {
                    // SAFETY: Exclusive producer access on `self.shard`.
                    let sw = unsafe { &mut *prod.send_waiters.get() };
                    woken = woken.wrapping_add(sw.wake_all(wpool));
                }
            }
        }

        woken
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn has_unflushed_or_inbound(self) -> bool {
        let Some(my_node) = self.mesh.shards.get(self.shard.as_usize()) else {
            return false;
        };
        // SAFETY: Exclusive read of `dirty_outbound` on `self.shard`.
        let dirty = unsafe { *my_node.dirty_outbound.get() };
        dirty != 0
            || my_node.pending_senders_mask.load(Ordering::Acquire) != 0
            || my_node.space_freed_mask.load(Ordering::Acquire) != 0
    }

    /// Executes the Stage-5 `SeqCst` Dekker pre-sleep handshake:
    /// 1. Fast `Acquire` check for pending inbound bits or shutdown.
    /// 2. Stores `sleep_state = STATE_SLEEPING (SeqCst)`.
    /// 3. Re-loads `pending_senders_mask (SeqCst)`, `space_freed_mask (SeqCst)`, and `shutdown_flag (SeqCst)`;
    ///    if any became non-zero, restores `STATE_AWAKE` and returns [`SleepDecision::AbortDrain`].
    #[must_use]
    pub fn prepare_sleep(self) -> SleepDecision {
        let Some(my_node) = self.mesh.shards.get(self.shard.as_usize()) else {
            return SleepDecision::CanPark;
        };
        if my_node.pending_senders_mask.load(Ordering::Acquire) != 0
            || my_node.space_freed_mask.load(Ordering::Acquire) != 0
            || self.mesh.shutdown_flag.load(Ordering::Acquire)
        {
            return SleepDecision::AbortDrain;
        }

        my_node.sleep_state.store(STATE_SLEEPING, Ordering::SeqCst);

        if my_node.pending_senders_mask.load(Ordering::SeqCst) != 0
            || my_node.space_freed_mask.load(Ordering::SeqCst) != 0
            || self.mesh.shutdown_flag.load(Ordering::SeqCst)
        {
            my_node.sleep_state.store(STATE_AWAKE, Ordering::SeqCst);
            return SleepDecision::AbortDrain;
        }

        SleepDecision::CanPark
    }

    /// Restores `sleep_state = STATE_AWAKE (SeqCst)` immediately after returning from kernel wait.
    #[inline]
    pub fn finish_sleep(self) {
        if let Some(node) = self.mesh.shards.get(self.shard.as_usize()) {
            node.sleep_state.store(STATE_AWAKE, Ordering::SeqCst);
        }
    }

    /// Async backpressured SPSC send with optional `TimerWheel` `Deadline`.
    /// On timeout, cancels cleanly and returns `Err(SmpSendError::TimedOut(msg))` with `msg` intact.
    #[must_use]
    #[inline]
    pub const fn send<'ctx>(
        self,
        ctx: ShardCtx<'ctx>,
        dst: ShardId,
        msg: M,
        deadline: Option<Deadline>,
    ) -> SmpSendFuture<'ep, 'mesh, 'a, 'ctx, M> {
        SmpSendFuture {
            local: self,
            ctx,
            dst,
            msg: Some(msg),
            deadline,
            timer_tok: None,
            parked_slot: None,
        }
    }

    /// Async SPSC receive from a specific peer `src` with optional `Deadline` (`Err(Errno::ETIMEDOUT)`
    /// on deadline expiry, or `Err(Errno::ECANCELED)` when [`SmpMesh::request_shutdown`] fires on empty ring).
    #[must_use]
    #[inline]
    pub const fn recv<'ctx>(
        self,
        ctx: ShardCtx<'ctx>,
        src: ShardId,
        deadline: Option<Deadline>,
    ) -> SmpRecvFuture<'ep, 'mesh, 'a, 'ctx, M> {
        SmpRecvFuture {
            local: self,
            ctx,
            src,
            deadline,
            timer_tok: None,
            parked_slot: None,
        }
    }

    /// Async fair round-robin receive from ANY peer shard `(ShardId, M)` with optional `Deadline`.
    #[must_use]
    #[inline]
    pub const fn recv_any<'ctx>(
        self,
        ctx: ShardCtx<'ctx>,
        deadline: Option<Deadline>,
    ) -> SmpRecvAnyFuture<'ep, 'mesh, 'a, 'ctx, M> {
        SmpRecvAnyFuture {
            local: self,
            ctx,
            deadline,
            timer_tok: None,
            parked_slot: None,
        }
    }
}

// ============================================================================
// Deadline-Aware Shard-Local SPSC Futures (`SmpSendFuture`, `SmpRecvFuture`, `SmpRecvAnyFuture`)
// ============================================================================

/// Future returned by [`SmpLocal::send`].
pub struct SmpSendFuture<'ep, 'mesh, 'a, 'ctx, M> {
    local: SmpLocal<'ep, 'mesh, 'a, M>,
    ctx: ShardCtx<'ctx>,
    dst: ShardId,
    msg: Option<M>,
    deadline: Option<Deadline>,
    timer_tok: Option<TimerToken>,
    parked_slot: Option<SlotKey>,
}

impl<M> Unpin for SmpSendFuture<'_, '_, '_, '_, M> {}

impl<M> fmt::Debug for SmpSendFuture<'_, '_, '_, '_, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmpSendFuture")
            .field("dst", &self.dst)
            .finish_non_exhaustive()
    }
}

impl<M> SmpSendFuture<'_, '_, '_, '_, M> {
    #[allow(unsafe_code)]
    fn cleanup_wait(&mut self) {
        if let Some(tok) = self.timer_tok.take() {
            self.ctx.cancel_timer(tok);
        }
        if let Some(slot) = self.parked_slot.take()
            && let Some(c_idx) = self.local.mesh.chan_idx(self.local.shard, self.dst)
            && let (Some(prod), Some(my_node)) = (
                self.local.mesh.producers.get(c_idx),
                self.local.mesh.shards.get(self.local.shard.as_usize()),
            )
        {
            // SAFETY: `self.local` proves exclusive producer & waiter_pool access on `self.local.shard`.
            let wpool = unsafe { &mut *my_node.waiter_pool.get() };
            // SAFETY: Exclusive producer access on `self.local.shard`.
            let sw = unsafe { &mut *prod.send_waiters.get() };
            sw.remove(wpool, slot);
        }
    }
}

impl<M> Drop for SmpSendFuture<'_, '_, '_, '_, M> {
    fn drop(&mut self) {
        self.cleanup_wait();
    }
}

impl<'a, M: Send + 'a> Future for SmpSendFuture<'_, '_, 'a, '_, M> {
    type Output = Result<(), SmpSendError<M>>;

    #[allow(unsafe_code, clippy::too_many_lines)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let Some(m) = this.msg.take() else {
            return Poll::Ready(Ok(()));
        };
        if this.ctx.shard_id() != this.local.shard {
            return Poll::Ready(Err(SmpSendError::InvalidTarget(m)));
        }

        let Some(c_idx) = this.local.mesh.chan_idx(this.local.shard, this.dst) else {
            return Poll::Ready(Err(SmpSendError::InvalidTarget(m)));
        };

        match this.local.stage_send(this.dst, m) {
            Ok(()) => {
                if this
                    .local
                    .mesh
                    .shards
                    .get(this.local.shard.as_usize())
                    .is_none_or(|n| !n.auto_flush_bound.load(Ordering::Relaxed))
                {
                    let _ = this.local.commit_peer(this.dst, None);
                }
                this.cleanup_wait();
                this.ctx.set_current_wait_reason(WaitReason::NONE);
                Poll::Ready(Ok(()))
            }
            Err(FullError(unmoved)) => {
                if this.local.mesh.is_shutdown_requested() {
                    this.cleanup_wait();
                    this.ctx.set_current_wait_reason(WaitReason::NONE);
                    return Poll::Ready(Err(SmpSendError::Shutdown(unmoved)));
                }
                if let Some(dl) = this.deadline {
                    let fired = this
                        .timer_tok
                        .is_some_and(|tok| this.ctx.take_timer_fired(tok));
                    if fired {
                        this.timer_tok = None;
                    }
                    if fired || dl.is_expired(this.ctx.now()) {
                        this.cleanup_wait();
                        this.ctx.set_current_wait_reason(WaitReason::NONE);
                        return Poll::Ready(Err(SmpSendError::TimedOut(unmoved)));
                    }
                }
                let Some(tk) = this.ctx.current_task_key() else {
                    return Poll::Ready(Err(SmpSendError::InvalidTarget(unmoved)));
                };
                let (Some(prod), Some(cons), Some(my_node)) = (
                    this.local.mesh.producers.get(c_idx),
                    this.local.mesh.consumers.get(c_idx),
                    this.local.mesh.shards.get(this.local.shard.as_usize()),
                ) else {
                    return Poll::Ready(Err(SmpSendError::InvalidTarget(unmoved)));
                };

                // Register unique per-future waiter slot, publish `sender_waiting = true (SeqCst)`,
                // then Dekker re-check `head_published (SeqCst)` and `shutdown_flag (SeqCst)`!
                // SAFETY: Exclusive shard-local access on `this.local.shard`.
                let wpool = unsafe { &mut *my_node.waiter_pool.get() };
                // SAFETY: Exclusive producer access on `this.local.shard`.
                let sw = unsafe { &mut *prod.send_waiters.get() };
                if !sw.register(wpool, &mut this.parked_slot, this.ctx, tk) {
                    cx.waker().wake_by_ref();
                }

                cons.sender_waiting.store(true, Ordering::SeqCst);
                if this.local.mesh.is_shutdown_requested() {
                    this.cleanup_wait();
                    this.ctx.set_current_wait_reason(WaitReason::NONE);
                    return Poll::Ready(Err(SmpSendError::Shutdown(unmoved)));
                }

                let fresh_head = cons.head_published.load(Ordering::SeqCst);
                // SAFETY: Exclusive producer access.
                let cur_tail = unsafe { *prod.local_tail.get() };
                let mut msg_to_park = unmoved;
                if cur_tail.wrapping_sub(fresh_head) < this.local.mesh.ring_cap {
                    match this.local.stage_send(this.dst, msg_to_park) {
                        Ok(()) => {
                            if this
                                .local
                                .mesh
                                .shards
                                .get(this.local.shard.as_usize())
                                .is_none_or(|n| !n.auto_flush_bound.load(Ordering::Relaxed))
                            {
                                let _ = this.local.commit_peer(this.dst, None);
                            }
                            this.cleanup_wait();
                            // Only clear `sender_waiting` if NO other sender futures remain parked
                            // on this channel (avoiding stranding sibling sender tasks!).
                            // SAFETY: Exclusive producer access on `this.local.shard`.
                            if unsafe { (*prod.send_waiters.get()).is_empty() } {
                                cons.sender_waiting.store(false, Ordering::SeqCst);
                            }
                            this.ctx.set_current_wait_reason(WaitReason::NONE);
                            return Poll::Ready(Ok(()));
                        }
                        Err(FullError(still_full)) => {
                            msg_to_park = still_full;
                        }
                    }
                }

                if let Some(dl) = this.deadline {
                    if let Some(tok) = this.timer_tok {
                        this.ctx.update_timer_waiter(tok, Some(tk), cx.waker());
                    } else {
                        this.timer_tok =
                            this.ctx
                                .register_timer(dl.instant(), Some(tk), Some(cx.waker()));
                        if this.timer_tok.is_none() {
                            cx.waker().wake_by_ref();
                        }
                    }
                }

                this.msg = Some(msg_to_park);
                this.ctx
                    .set_current_wait_reason(WaitReason::smp_call(this.dst.as_u16()));
                Poll::Pending
            }
        }
    }
}

/// Future returned by [`SmpLocal::recv`].
pub struct SmpRecvFuture<'ep, 'mesh, 'a, 'ctx, M> {
    local: SmpLocal<'ep, 'mesh, 'a, M>,
    ctx: ShardCtx<'ctx>,
    src: ShardId,
    deadline: Option<Deadline>,
    timer_tok: Option<TimerToken>,
    parked_slot: Option<SlotKey>,
}

impl<M> Unpin for SmpRecvFuture<'_, '_, '_, '_, M> {}

impl<M> fmt::Debug for SmpRecvFuture<'_, '_, '_, '_, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmpRecvFuture")
            .field("src", &self.src)
            .finish_non_exhaustive()
    }
}

impl<M> SmpRecvFuture<'_, '_, '_, '_, M> {
    #[allow(unsafe_code)]
    fn cleanup_wait(&mut self) {
        if let Some(tok) = self.timer_tok.take() {
            self.ctx.cancel_timer(tok);
        }
        if let Some(slot) = self.parked_slot.take()
            && let Some(c_idx) = self.local.mesh.chan_idx(self.src, self.local.shard)
            && let (Some(cons), Some(my_node)) = (
                self.local.mesh.consumers.get(c_idx),
                self.local.mesh.shards.get(self.local.shard.as_usize()),
            )
        {
            // SAFETY: Exclusive consumer & waiter_pool access on `self.local.shard`.
            let wpool = unsafe { &mut *my_node.waiter_pool.get() };
            // SAFETY: Exclusive consumer access on `self.local.shard`.
            let rw = unsafe { &mut *cons.recv_waiters.get() };
            rw.remove(wpool, slot);
        }
    }
}

impl<M> Drop for SmpRecvFuture<'_, '_, '_, '_, M> {
    fn drop(&mut self) {
        self.cleanup_wait();
    }
}

impl<'a, M: Send + 'a> Future for SmpRecvFuture<'_, '_, 'a, '_, M> {
    type Output = Result<M, Errno>;

    #[allow(unsafe_code)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.ctx.shard_id() != this.local.shard {
            return Poll::Ready(Err(Errno::EINVAL));
        }
        let Some(c_idx) = this.local.mesh.chan_idx(this.src, this.local.shard) else {
            return Poll::Ready(Err(Errno::EINVAL));
        };

        if let Some(msg) = this.local.try_recv(this.src) {
            this.cleanup_wait();
            this.ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(Ok(msg));
        }
        if this.local.mesh.is_shutdown_requested() {
            this.cleanup_wait();
            this.ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(Err(Errno::ECANCELED));
        }
        if let Some(dl) = this.deadline {
            let fired = this
                .timer_tok
                .is_some_and(|tok| this.ctx.take_timer_fired(tok));
            if fired {
                this.timer_tok = None;
            }
            if fired || dl.is_expired(this.ctx.now()) {
                this.cleanup_wait();
                this.ctx.set_current_wait_reason(WaitReason::NONE);
                return Poll::Ready(Err(Errno::ETIMEDOUT));
            }
        }
        let Some(tk) = this.ctx.current_task_key() else {
            return Poll::Ready(Err(Errno::EINVAL));
        };
        let (Some(cons), Some(my_node)) = (
            this.local.mesh.consumers.get(c_idx),
            this.local.mesh.shards.get(this.local.shard.as_usize()),
        ) else {
            return Poll::Ready(Err(Errno::EINVAL));
        };

        // SAFETY: Exclusive consumer & waiter_pool access on `this.local.shard`.
        let wpool = unsafe { &mut *my_node.waiter_pool.get() };
        // SAFETY: Exclusive consumer access on `this.local.shard`.
        let rw = unsafe { &mut *cons.recv_waiters.get() };
        if !rw.register(wpool, &mut this.parked_slot, this.ctx, tk) {
            cx.waker().wake_by_ref();
        }

        if let Some(msg) = this.local.try_recv(this.src) {
            this.cleanup_wait();
            this.ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(Ok(msg));
        }
        if this.local.mesh.is_shutdown_requested() {
            this.cleanup_wait();
            this.ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(Err(Errno::ECANCELED));
        }

        if let Some(dl) = this.deadline {
            if let Some(tok) = this.timer_tok {
                this.ctx.update_timer_waiter(tok, Some(tk), cx.waker());
            } else {
                this.timer_tok = this
                    .ctx
                    .register_timer(dl.instant(), Some(tk), Some(cx.waker()));
                if this.timer_tok.is_none() {
                    cx.waker().wake_by_ref();
                }
            }
        }
        this.ctx
            .set_current_wait_reason(WaitReason::smp_call(this.src.as_u16()));
        Poll::Pending
    }
}

/// Future returned by [`SmpLocal::recv_any`].
pub struct SmpRecvAnyFuture<'ep, 'mesh, 'a, 'ctx, M> {
    local: SmpLocal<'ep, 'mesh, 'a, M>,
    ctx: ShardCtx<'ctx>,
    deadline: Option<Deadline>,
    timer_tok: Option<TimerToken>,
    parked_slot: Option<SlotKey>,
}

impl<M> Unpin for SmpRecvAnyFuture<'_, '_, '_, '_, M> {}

impl<M> fmt::Debug for SmpRecvAnyFuture<'_, '_, '_, '_, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmpRecvAnyFuture")
            .field("shard", &self.local.shard)
            .finish_non_exhaustive()
    }
}

impl<M> SmpRecvAnyFuture<'_, '_, '_, '_, M> {
    #[allow(unsafe_code)]
    fn cleanup_wait(&mut self) {
        if let Some(tok) = self.timer_tok.take() {
            self.ctx.cancel_timer(tok);
        }
        if let Some(slot) = self.parked_slot.take()
            && let Some(my_node) = self.local.mesh.shards.get(self.local.shard.as_usize())
        {
            // SAFETY: Exclusive access to `waiter_pool` & `any_recv_waiters` on `self.local.shard`.
            let wpool = unsafe { &mut *my_node.waiter_pool.get() };
            // SAFETY: Exclusive access on `self.local.shard`.
            let aw = unsafe { &mut *my_node.any_recv_waiters.get() };
            aw.remove(wpool, slot);
        }
    }
}

impl<M> Drop for SmpRecvAnyFuture<'_, '_, '_, '_, M> {
    fn drop(&mut self) {
        self.cleanup_wait();
    }
}

impl<'a, M: Send + 'a> Future for SmpRecvAnyFuture<'_, '_, 'a, '_, M> {
    type Output = Result<(ShardId, M), Errno>;

    #[allow(unsafe_code)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.ctx.shard_id() != this.local.shard {
            return Poll::Ready(Err(Errno::EINVAL));
        }

        if let Some(pair) = this.local.try_recv_any() {
            this.cleanup_wait();
            this.ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(Ok(pair));
        }
        if this.local.mesh.is_shutdown_requested() {
            this.cleanup_wait();
            this.ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(Err(Errno::ECANCELED));
        }
        if let Some(dl) = this.deadline {
            let fired = this
                .timer_tok
                .is_some_and(|tok| this.ctx.take_timer_fired(tok));
            if fired {
                this.timer_tok = None;
            }
            if fired || dl.is_expired(this.ctx.now()) {
                this.cleanup_wait();
                this.ctx.set_current_wait_reason(WaitReason::NONE);
                return Poll::Ready(Err(Errno::ETIMEDOUT));
            }
        }
        let Some(tk) = this.ctx.current_task_key() else {
            return Poll::Ready(Err(Errno::EINVAL));
        };
        let Some(my_node) = this.local.mesh.shards.get(this.local.shard.as_usize()) else {
            return Poll::Ready(Err(Errno::EINVAL));
        };

        // SAFETY: Exclusive access on `this.local.shard`.
        let wpool = unsafe { &mut *my_node.waiter_pool.get() };
        // SAFETY: Exclusive access on `this.local.shard`.
        let aw = unsafe { &mut *my_node.any_recv_waiters.get() };
        if !aw.register(wpool, &mut this.parked_slot, this.ctx, tk) {
            cx.waker().wake_by_ref();
        }

        if let Some(pair) = this.local.try_recv_any() {
            this.cleanup_wait();
            this.ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(Ok(pair));
        }
        if this.local.mesh.is_shutdown_requested() {
            this.cleanup_wait();
            this.ctx.set_current_wait_reason(WaitReason::NONE);
            return Poll::Ready(Err(Errno::ECANCELED));
        }

        if let Some(dl) = this.deadline {
            if let Some(tok) = this.timer_tok {
                this.ctx.update_timer_waiter(tok, Some(tk), cx.waker());
            } else {
                this.timer_tok = this
                    .ctx
                    .register_timer(dl.instant(), Some(tk), Some(cx.waker()));
                if this.timer_tok.is_none() {
                    cx.waker().wake_by_ref();
                }
            }
        }
        this.ctx
            .set_current_wait_reason(WaitReason::smp_call(u16::MAX));
        Poll::Pending
    }
}
