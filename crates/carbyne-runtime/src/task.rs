use core::cell::{Cell, UnsafeCell};
use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::pin::Pin;
use core::ptr;
use core::task::{Context, Poll};

use carbyne_alloc::{AllocError, Arena, Gauge};
use carbyne_collections::{FullError, SlotKey};

/// Small inline shard task frame limit (`256 B`).
pub const SMALL_TASK_BYTES: usize = 256;

/// Medium inline shard task frame limit (`1 KiB`).
pub const MEDIUM_TASK_BYTES: usize = 1024;

/// Maximum inline shard task frame limit (`4 KiB`).
pub const MAX_INLINE_TASK_BYTES: usize = 4096;

/// Guaranteed alignment of all inline shard task slab slots (`64 B` cache line).
pub const TASK_SLAB_ALIGN: usize = 64;

/// Strongly typed generational task identifier (`8` bytes; `Option<TaskId>` is `8` bytes).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub(crate) SlotKey);

impl TaskId {
    #[must_use]
    #[inline]
    pub const fn to_u64(self) -> u64 {
        self.0.to_u64()
    }

    #[must_use]
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match SlotKey::from_u64(raw) {
            Some(k) => Some(Self(k)),
            None => None,
        }
    }

    #[must_use]
    #[inline]
    pub const fn slot_index(self) -> u32 {
        self.0.index()
    }
}

/// Cache-line-aligned raw byte storage wrapped inside `UnsafeCell` per slot so Miri Stacked & Tree
/// Borrows never witness aliasing `&mut` slice retags across suspended self-referential futures.
#[repr(C, align(64))]
struct AlignedFrame<const N: usize> {
    bytes: UnsafeCell<[MaybeUninit<u8>; N]>,
}

/// Slab class identifier stored in `TaskMeta`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlabOrigin {
    InlineSmall = 0,
    InlineMedium = 1,
    InlineLarge = 2,
    TypedPool = 3,
}

pub(crate) type ErasedPollFn = unsafe fn(*mut (), &mut Context<'_>) -> Poll<()>;
pub(crate) type ErasedDropFn = unsafe fn(*mut ());

/// Type-erased static function table shared by all tasks of concrete future type `F`.
pub(crate) struct TaskVtable {
    pub(crate) poll_fn: ErasedPollFn,
    pub(crate) drop_fn: Option<ErasedDropFn>,
    /// Size of `F`, so a frame can be prefetched before it is polled.
    pub(crate) frame_bytes: usize,
}

/// 24-byte ready-queue entry bundling `raw_key` with `frame_ptr` and the task's vtable so
/// fast-burst dispatch never chases `SlotMap<TaskMeta>` cache lines during `peek` or `poll`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct ReadyItem {
    pub(crate) raw_key: u64,
    pub(crate) frame_ptr: *mut (),
    pub(crate) vtable: &'static TaskVtable,
}

#[allow(unsafe_code)]
const unsafe fn noop_poll(_frame_ptr: *mut (), _cx: &mut Context<'_>) -> Poll<()> {
    Poll::Ready(())
}

static NOOP_VTABLE: TaskVtable = TaskVtable {
    poll_fn: noop_poll,
    drop_fn: None,
    frame_bytes: 0,
};

impl ReadyItem {
    /// Most of a frame that is prefetched ahead of its poll: one 1 KiB slab slot.
    const PREFETCH_MAX_BYTES: usize = 1024;

    pub(crate) const EMPTY: Self = Self {
        raw_key: 0,
        frame_ptr: ptr::null_mut(),
        vtable: &NOOP_VTABLE,
    };

    /// Starts loading the task's frame into the cache. A resumed future reads state from all
    /// over its frame, and with many tasks none of it is still cached.
    #[inline]
    pub(crate) fn prefetch_frame(&self) {
        let base = self.frame_ptr.cast::<u8>().cast_const();
        let bytes = self.vtable.frame_bytes.min(Self::PREFETCH_MAX_BYTES);
        let mut off = 0usize;
        while off < bytes {
            carbyne_sys::cpu::prefetch_read(base.wrapping_add(off));
            off += 64;
        }
    }
}

impl fmt::Debug for ReadyItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadyItem")
            .field("raw_key", &self.raw_key)
            .finish_non_exhaustive()
    }
}

#[inline]
pub(crate) const fn erased_drop_for<F>() -> Option<ErasedDropFn> {
    if core::mem::needs_drop::<F>() {
        Some(drop_erased::<F>)
    } else {
        None
    }
}

struct VtableHolder<F>(PhantomData<F>);

impl<F: Future<Output = ()>> VtableHolder<F> {
    const VTABLE: TaskVtable = TaskVtable {
        poll_fn: poll_erased::<F>,
        drop_fn: erased_drop_for::<F>(),
        frame_bytes: size_of::<F>(),
    };
}

#[inline]
pub(crate) const fn task_vtable_for<F: Future<Output = ()>>() -> &'static TaskVtable {
    &VtableHolder::<F>::VTABLE
}

#[allow(unsafe_code)]
pub(crate) unsafe fn poll_erased<F: Future<Output = ()>>(
    frame_ptr: *mut (),
    cx: &mut Context<'_>,
) -> Poll<()> {
    // SAFETY: `frame_ptr` points to an initialized `F` inside an `UnsafeCell` slot with no
    // competing references during this `poll` invocation.
    let fut_mut = unsafe { &mut *frame_ptr.cast::<F>() };
    // SAFETY: Task frames live at fixed arena addresses until dropped and are never moved.
    let fut_pin = unsafe { Pin::new_unchecked(fut_mut) };
    let res = fut_pin.poll(cx);

    if res.is_ready() {
        // Drop completed `F` immediately while LLVM knows the coroutine state is `Complete`
        // (constant-folding `Drop` to 0 instructions for `Copy`-capture async blocks!).
        // SAFETY: `fut_pin` borrow has ended and `retire_completed_and_pop_next` will only reclaim raw storage.
        unsafe {
            ptr::drop_in_place(frame_ptr.cast::<F>());
        }
    }

    res
}

#[allow(unsafe_code)]
pub(crate) unsafe fn drop_erased<F>(frame_ptr: *mut ()) {
    // SAFETY: `frame_ptr` points to a live, initialized `F` that is being retired exactly once.
    unsafe {
        ptr::drop_in_place(frame_ptr.cast::<F>());
    }
}

/// Safe arena-backed LIFO freelist with bump allocation for fixed-capacity slot tables.
struct FreeList<'a> {
    indices: &'a [Cell<u32>],
    top: Cell<u32>,
    bump_next: Cell<u32>,
}

impl<'a> FreeList<'a> {
    fn new_in(arena: &mut Arena<'a>, capacity: u32) -> Result<Self, AllocError> {
        let indices: &'a [Cell<u32>] = if capacity == 0 {
            &[]
        } else {
            let raw = arena.alloc_zeroed::<u32>(capacity as usize)?;
            Cell::from_mut(raw).as_slice_of_cells()
        };

        Ok(Self {
            indices,
            top: Cell::new(0),
            bump_next: Cell::new(0),
        })
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn capacity(&self) -> u32 {
        self.indices.len() as u32
    }

    #[inline]
    const fn available(&self) -> u32 {
        self.top
            .get()
            .wrapping_add(self.capacity().wrapping_sub(self.bump_next.get()))
    }

    #[inline]
    fn pop(&self) -> Option<u32> {
        let top = self.top.get();
        if top != 0 {
            let next_top = top.wrapping_sub(1);
            let idx = self.indices.get(next_top as usize)?.get();
            self.top.set(next_top);
            Some(idx)
        } else {
            let bump = self.bump_next.get();
            if bump < self.capacity() {
                self.bump_next.set(bump.wrapping_add(1));
                Some(bump)
            } else {
                None
            }
        }
    }

    #[inline]
    fn push(&self, idx: u32) {
        let top = self.top.get();
        if let Some(dst) = self.indices.get(top as usize) {
            dst.set(idx);
            self.top.set(top.wrapping_add(1));
        }
    }

    #[cfg(not(miri))]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn push_batch(&self, items: &[u32]) {
        if items.is_empty() {
            return;
        }

        let top = self.top.get() as usize;
        let end = top.wrapping_add(items.len());
        if let Some(dst) = self.indices.get(top..end) {
            for (d, &v) in dst.iter().zip(items.iter()) {
                d.set(v);
            }

            self.top.set(end as u32);
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn pop_batch(&self, max_count: usize, popped: &mut [u32; 64]) -> usize {
        let avail = self.available() as usize;
        let count = max_count.min(64).min(avail);
        if count == 0 {
            return 0;
        }

        let top_cur = self.top.get() as usize;
        let from_free = count.min(top_cur);
        let new_top = top_cur.wrapping_sub(from_free);
        self.top.set(new_top as u32);

        if from_free > 0
            && let (Some(dst), Some(src)) = (
                popped.get_mut(..from_free),
                self.indices.get(new_top..top_cur),
            )
        {
            for (d, s) in dst.iter_mut().zip(src.iter().rev()) {
                *d = s.get();
            }
        }

        let from_bump = count.wrapping_sub(from_free);
        if from_bump > 0 {
            let cur_bump = self.bump_next.get();
            self.bump_next.set(cur_bump.wrapping_add(from_bump as u32));
            if let Some(dst) = popped.get_mut(from_free..count) {
                for (k, d) in dst.iter_mut().enumerate() {
                    *d = cur_bump.wrapping_add(k as u32);
                }
            }
        }

        count
    }
}

/// Fixed-capacity homogeneous slab for one inline size class (`256 B`, `1 KiB`, or `4 KiB`).
struct SizeClassSlab<'a, const N: usize> {
    frames: &'a [AlignedFrame<N>],
    free: FreeList<'a>,
    gauge: Gauge<'a>,
}

impl<'a, const N: usize> SizeClassSlab<'a, N> {
    const LEDGER_TAG: &'static str = match N {
        SMALL_TASK_BYTES => "tasks_256b",
        MEDIUM_TASK_BYTES => "tasks_1k",
        _ => "tasks_4k",
    };

    #[allow(unsafe_code)]
    fn new_in(arena: &mut Arena<'a>, capacity: u32) -> Result<Self, AllocError> {
        let cap = capacity as usize;
        if cap == 0 {
            return Ok(Self {
                frames: &[],
                free: FreeList::new_in(arena, 0)?,
                gauge: Gauge::NONE,
            });
        }

        {
            let mut probe = arena.checkpoint();
            let _ = probe.alloc_uninit::<AlignedFrame<N>>(cap)?;
            let _ = probe.alloc_zeroed::<u32>(cap)?;
        }

        let gauge = arena.gauge(Self::LEDGER_TAG, N, capacity);
        let frames_uninit = arena.alloc_uninit::<AlignedFrame<N>>(cap)?;
        // SAFETY: `AlignedFrame<N>` consists solely of `UnsafeCell<[MaybeUninit<u8>; N]>`,
        // which has no validity invariants on its uninitialized byte payload.
        let frames: &'a [AlignedFrame<N>] = unsafe { frames_uninit.assume_init_ref() };
        let free = FreeList::new_in(arena, capacity)?;

        Ok(Self {
            frames,
            free,
            gauge,
        })
    }

    #[inline]
    const fn available(&self) -> u32 {
        self.free.available()
    }

    #[inline]
    fn alloc_raw(&self) -> Option<(u32, *mut ())> {
        let Some(idx) = self.free.pop() else {
            self.gauge.failed(1);
            return None;
        };

        // `frames.len()` is the `u32` capacity this slab was built with.
        #[allow(clippy::cast_possible_truncation)]
        self.gauge
            .observe((self.frames.len() as u32).wrapping_sub(self.free.available()));
        let slot = self.frames.get(idx as usize)?;
        Some((idx, slot.bytes.get().cast::<()>()))
    }

    #[inline]
    #[cfg_attr(miri, allow(unsafe_code))]
    fn free_raw(&self, idx: u32) {
        #[cfg(miri)]
        if let Some(slot) = self.frames.get(idx as usize) {
            // SAFETY: The future in this slot has been dropped; mark bytes uninit for Miri UAF checks.
            unsafe {
                carbyne_sys::os::mem::miri_mark_uninit(slot.bytes.get().cast::<u8>(), N);
            }
        }

        self.free.push(idx);
    }

    #[inline]
    fn free_batch(&self, indices: &[u32]) {
        if indices.is_empty() {
            return;
        }

        #[cfg(miri)]
        for &idx in indices {
            self.free_raw(idx);
        }

        #[cfg(not(miri))]
        {
            self.free.push_batch(indices);
        }
    }
}

/// Capacities for the three arena-carved inline shard task size classes (`256 B`, `1 KiB`, `4 KiB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InlineSlabConfig {
    pub small_256b_cap: u32,
    pub medium_1k_cap: u32,
    pub large_4k_cap: u32,
}

impl InlineSlabConfig {
    #[must_use]
    #[inline]
    pub const fn new(small_256b_cap: u32, medium_1k_cap: u32, large_4k_cap: u32) -> Self {
        Self {
            small_256b_cap,
            medium_1k_cap,
            large_4k_cap,
        }
    }

    #[must_use]
    #[inline]
    pub const fn total_inline_slots(self) -> Option<u32> {
        match self.small_256b_cap.checked_add(self.medium_1k_cap) {
            Some(sm) => sm.checked_add(self.large_4k_cap),
            None => None,
        }
    }
}

/// Tri-tier inline task allocator (`256 B` -> `1 KiB` -> `4 KiB` cascade on full smaller tier).
pub(crate) struct InlineTaskSlabs<'a> {
    small: SizeClassSlab<'a, SMALL_TASK_BYTES>,
    medium: SizeClassSlab<'a, MEDIUM_TASK_BYTES>,
    large: SizeClassSlab<'a, MAX_INLINE_TASK_BYTES>,
}

impl<'a> InlineTaskSlabs<'a> {
    pub(crate) fn new_in(arena: &mut Arena<'a>, cfg: InlineSlabConfig) -> Result<Self, AllocError> {
        {
            let mut probe = arena.checkpoint();
            let _ = SizeClassSlab::<SMALL_TASK_BYTES>::new_in(&mut probe, cfg.small_256b_cap)?;
            let _ = SizeClassSlab::<MEDIUM_TASK_BYTES>::new_in(&mut probe, cfg.medium_1k_cap)?;
            let _ = SizeClassSlab::<MAX_INLINE_TASK_BYTES>::new_in(&mut probe, cfg.large_4k_cap)?;
        }

        Ok(Self {
            small: SizeClassSlab::new_in(arena, cfg.small_256b_cap)?,
            medium: SizeClassSlab::new_in(arena, cfg.medium_1k_cap)?,
            large: SizeClassSlab::new_in(arena, cfg.large_4k_cap)?,
        })
    }

    #[inline]
    pub(crate) const fn available_total(&self) -> u32 {
        self.small
            .available()
            .saturating_add(self.medium.available())
            .saturating_add(self.large.available())
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn write_future<F: Future<Output = ()>>(
        &self,
        fut: F,
    ) -> Result<(SlabOrigin, u32, *mut ()), FullError<F>> {
        const {
            assert!(
                size_of::<F>() <= MAX_INLINE_TASK_BYTES,
                "future exceeds 4 KiB inline shard slab limit; shrink state across .await or use Arena::carve_task_pool"
            );

            assert!(
                align_of::<F>() <= TASK_SLAB_ALIGN,
                "future alignment exceeds 64-byte task slab alignment"
            );
        }

        let alloc = if size_of::<F>() <= SMALL_TASK_BYTES {
            self.small
                .alloc_raw()
                .map(|(i, p)| (SlabOrigin::InlineSmall, i, p))
                .or_else(|| {
                    self.medium
                        .alloc_raw()
                        .map(|(i, p)| (SlabOrigin::InlineMedium, i, p))
                })
                .or_else(|| {
                    self.large
                        .alloc_raw()
                        .map(|(i, p)| (SlabOrigin::InlineLarge, i, p))
                })
        } else if size_of::<F>() <= MEDIUM_TASK_BYTES {
            self.medium
                .alloc_raw()
                .map(|(i, p)| (SlabOrigin::InlineMedium, i, p))
                .or_else(|| {
                    self.large
                        .alloc_raw()
                        .map(|(i, p)| (SlabOrigin::InlineLarge, i, p))
                })
        } else {
            self.large
                .alloc_raw()
                .map(|(i, p)| (SlabOrigin::InlineLarge, i, p))
        };

        let Some((origin, slab_idx, raw_ptr)) = alloc else {
            return Err(FullError(fut));
        };

        // SAFETY: `raw_ptr` is 64B-aligned (`>= align_of::<F>()`), has capacity `>= size_of::<F>()`,
        // and is uniquely owned by `(origin, slab_idx)`.
        unsafe {
            ptr::write(raw_ptr.cast::<F>(), fut);
        }

        Ok((origin, slab_idx, raw_ptr))
    }

    #[inline]
    pub(crate) fn free_slot(&self, origin: SlabOrigin, slab_idx: u32) {
        match origin {
            SlabOrigin::InlineSmall => self.small.free_raw(slab_idx),
            SlabOrigin::InlineMedium => self.medium.free_raw(slab_idx),
            SlabOrigin::InlineLarge => self.large.free_raw(slab_idx),
            SlabOrigin::TypedPool => {}
        }
    }

    #[inline]
    pub(crate) fn free_small_batch(&self, indices: &[u32]) {
        self.small.free_batch(indices);
    }

    #[inline]
    pub(crate) fn begin_small_batch(
        &self,
        max_count: usize,
        popped: &mut [u32; 64],
    ) -> SmallBatchCursor<'a> {
        let count = self.small.free.pop_batch(max_count, popped);
        SmallBatchCursor {
            frames: self.small.frames,
            count,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SmallBatchCursor<'a> {
    frames: &'a [AlignedFrame<SMALL_TASK_BYTES>],
    pub(crate) count: usize,
}

impl SmallBatchCursor<'_> {
    #[inline]
    pub(crate) fn slot_at(&self, popped: &[u32; 64], step: usize) -> (u32, *mut ()) {
        let idx = popped.get(step).copied().unwrap_or(0);
        let raw_ptr = self
            .frames
            .get(idx as usize)
            .map_or(ptr::null_mut(), |slot| slot.bytes.get().cast::<()>());
        (idx, raw_ptr)
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn write_at<F: Future<Output = ()>>(&self, popped: &[u32; 64], step: usize, fut: F) {
        let (_, raw_ptr) = self.slot_at(popped, step);
        if raw_ptr.is_null() {
            return;
        }

        // SAFETY: `raw_ptr` has capacity `256 >= size_of::<F>()` and 64B alignment.
        unsafe {
            ptr::write(raw_ptr.cast::<F>(), fut);
        }
    }
}

/// Type-erased freelist header enabling direct inline slot release without an indirect function call.
pub(crate) struct TaskPoolCommon<'a> {
    #[cfg(miri)]
    slots_base: ptr::NonNull<u8>,

    free: FreeList<'a>,
    in_use: Cell<u32>,

    #[cfg(miri)]
    frame_stride: usize,
}

impl TaskPoolCommon<'_> {
    #[inline]
    #[cfg_attr(miri, allow(unsafe_code))]
    pub(crate) fn release_slot(&self, idx: u32) {
        #[cfg(miri)]
        if self.frame_stride > 0 && idx < self.free.capacity() {
            // SAFETY: `idx < capacity` and the future was already dropped in place.
            let byte_ptr = unsafe {
                self.slots_base
                    .as_ptr()
                    .add((idx as usize).wrapping_mul(self.frame_stride))
            };

            // SAFETY: Marks freed slot bytes uninitialized under Miri.
            unsafe {
                carbyne_sys::os::mem::miri_mark_uninit(byte_ptr, self.frame_stride);
            }
        }

        self.free.push(idx);
        self.in_use.set(self.in_use.get().wrapping_sub(1));
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn release_batch(&self, indices: &[u32]) {
        if indices.is_empty() {
            return;
        }

        #[cfg(miri)]
        for &idx in indices {
            self.release_slot(idx);
        }

        #[cfg(not(miri))]
        {
            self.free.push_batch(indices);
            self.in_use
                .set(self.in_use.get().wrapping_sub(indices.len() as u32));
        }
    }
}

/// Exact-sized zero-padding static task pool for homogeneous futures (e.g. 10,000+ RPC connections),
/// carved via `Arena::carve_task_pool::<F>(capacity)`.
pub struct TaskPool<'a, F> {
    slots: &'a [TaskPoolSlot<F>],
    common: &'a TaskPoolCommon<'a>,
    _marker: PhantomData<*mut F>,
}

impl<F> Clone for TaskPool<'_, F> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<F> Copy for TaskPool<'_, F> {}

#[repr(transparent)]
struct TaskPoolSlot<F> {
    frame: UnsafeCell<MaybeUninit<F>>,
}

impl<F> fmt::Debug for TaskPool<'_, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskPool")
            .field("capacity", &self.capacity())
            .field("in_use", &self.in_use())
            .field("available", &self.available())
            .field("frame_bytes", &size_of::<F>())
            .finish()
    }
}

impl<F> TaskPool<'_, F> {
    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.common.free.capacity()
    }

    #[must_use]
    #[inline]
    pub const fn in_use(&self) -> u32 {
        self.common.in_use.get()
    }

    #[must_use]
    #[inline]
    pub const fn available(&self) -> u32 {
        self.common
            .free
            .capacity()
            .wrapping_sub(self.common.in_use.get())
    }
}

impl<'a, F: Future<Output = ()> + 'a> TaskPool<'a, F> {
    /// Carves a homogeneous `TaskPool<F>` for `capacity` concurrent instances from `arena`.
    #[allow(unsafe_code)]
    pub fn new_in(arena: &mut Arena<'a>, capacity: u32) -> Result<Self, AllocError> {
        let cap = capacity as usize;
        {
            let mut probe = arena.checkpoint();
            if cap > 0 {
                let _ = probe.alloc_uninit::<TaskPoolSlot<F>>(cap)?;
                let _ = probe.alloc_zeroed::<u32>(cap)?;
            }

            let _ = probe.alloc_uninit::<TaskPoolCommon<'a>>(1)?;
        }

        let slots: &'a [TaskPoolSlot<F>] = if cap == 0 {
            &[]
        } else {
            let slots_uninit = arena.alloc_uninit::<TaskPoolSlot<F>>(cap)?;
            // SAFETY: `TaskPoolSlot<F>` is `#[repr(transparent)]` over `UnsafeCell<MaybeUninit<F>>`,
            // which has no validity invariants on uninitialized bytes.
            unsafe { slots_uninit.assume_init_ref() }
        };

        let free = FreeList::new_in(arena, capacity)?;

        let common = arena.alloc_val(TaskPoolCommon {
            #[cfg(miri)]
            slots_base: ptr::NonNull::from(slots).cast::<u8>(),
            free,
            in_use: Cell::new(0),
            #[cfg(miri)]
            frame_stride: size_of::<TaskPoolSlot<F>>(),
        })?;

        Ok(Self {
            slots,
            common,
            _marker: PhantomData,
        })
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn alloc_and_write(
        &self,
        fut: F,
    ) -> Result<(u32, *mut (), &'a TaskPoolCommon<'a>), FullError<F>> {
        let c = self.common;
        let Some(idx) = c.free.pop() else {
            return Err(FullError(fut));
        };

        let Some(slot) = self.slots.get(idx as usize) else {
            c.free.push(idx);
            return Err(FullError(fut));
        };

        c.in_use.set(c.in_use.get().wrapping_add(1));

        let frame_ptr = slot.frame.get().cast::<F>();
        // SAFETY: `frame_ptr` is properly aligned and uniquely owned by slot `idx`.
        unsafe {
            ptr::write(frame_ptr, fut);
        }

        Ok((idx, frame_ptr.cast::<()>(), c))
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn begin_batch(
        &self,
        max_count: usize,
        popped: &mut [u32; 64],
    ) -> (PoolBatchCursor<'a, F>, &'a TaskPoolCommon<'a>) {
        let c = self.common;
        let count = c.free.pop_batch(max_count, popped);
        if count > 0 {
            c.in_use.set(c.in_use.get().wrapping_add(count as u32));
        }

        (
            PoolBatchCursor {
                slots: self.slots,
                count,
            },
            c,
        )
    }
}

pub(crate) struct PoolBatchCursor<'a, F> {
    slots: &'a [TaskPoolSlot<F>],
    pub(crate) count: usize,
}

impl<F> PoolBatchCursor<'_, F> {
    #[inline]
    pub(crate) fn slot_at(&self, popped: &[u32; 64], step: usize) -> (u32, *mut ()) {
        let idx = popped.get(step).copied().unwrap_or(0);
        let raw_ptr = self
            .slots
            .get(idx as usize)
            .map_or(ptr::null_mut(), |slot| slot.frame.get().cast::<()>());
        (idx, raw_ptr)
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn write_at(&self, popped: &[u32; 64], step: usize, fut: F) {
        let (_, raw_ptr) = self.slot_at(popped, step);
        if raw_ptr.is_null() {
            return;
        }

        // SAFETY: Uniquely owned aligned slot for `F`.
        unsafe {
            ptr::write(raw_ptr.cast::<F>(), fut);
        }
    }
}
