use core::cell::{Cell, UnsafeCell};
use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::pin::Pin;
use core::ptr::{self, NonNull};
use core::task::{Context, Poll};

use rcore_alloc::{AllocError, Arena};
use rcore_collections::{FullError, SlotKey};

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
}

/// 24-byte ready-queue entry bundling `raw_key` with `frame_ptr` and `poll_fn` so fast-burst
/// dispatch never chases `SlotMap<TaskMeta>` cache lines during `peek` or `poll`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct ReadyItem {
    pub(crate) raw_key: u64,
    pub(crate) frame_ptr: *mut (),
    pub(crate) poll_fn: ErasedPollFn,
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

/// Fixed-capacity homogeneous slab for one inline size class (`256 B`, `1 KiB`, or `4 KiB`).
struct SizeClassSlab<const N: usize> {
    frames_base: NonNull<AlignedFrame<N>>,
    free_indices: NonNull<u32>,
    free_top: Cell<u32>,
    bump_next: Cell<u32>,
    capacity: u32,
}

impl<const N: usize> SizeClassSlab<N> {
    #[allow(unsafe_code)]
    fn new_in(arena: &mut Arena<'_>, capacity: u32) -> Result<Self, AllocError> {
        let cap = capacity as usize;
        if cap == 0 {
            return Ok(Self {
                frames_base: NonNull::dangling(),
                free_indices: NonNull::dangling(),
                free_top: Cell::new(0),
                bump_next: Cell::new(0),
                capacity: 0,
            });
        }

        {
            let mut probe = arena.checkpoint();
            let _ = probe.alloc_uninit::<AlignedFrame<N>>(cap)?;
            let _ = probe.alloc_uninit::<u32>(cap)?;
        }

        let frames = arena.alloc_uninit::<AlignedFrame<N>>(cap)?;
        let free_slice = arena.alloc_uninit::<u32>(cap)?;
        // SAFETY: Both non-empty arena allocations return non-null pointers.
        let frames_base = unsafe { NonNull::new_unchecked(frames.as_mut_ptr().cast()) };
        // SAFETY: `free_slice` is non-empty and non-null.
        let free_indices = unsafe { NonNull::new_unchecked(free_slice.as_mut_ptr().cast()) };

        Ok(Self {
            frames_base,
            free_indices,
            free_top: Cell::new(0),
            bump_next: Cell::new(0),
            capacity,
        })
    }

    #[inline]
    const fn available(&self) -> u32 {
        self.free_top
            .get()
            .wrapping_add(self.capacity.wrapping_sub(self.bump_next.get()))
    }

    #[inline]
    #[allow(unsafe_code)]
    fn alloc_raw(&self) -> Option<(u32, *mut ())> {
        let top = self.free_top.get();
        let idx = if top != 0 {
            let next_top = top.wrapping_sub(1);
            self.free_top.set(next_top);
            // SAFETY: `next_top < capacity` holds a previously freed slot index.
            let p = unsafe { self.free_indices.as_ptr().add(next_top as usize) };
            // SAFETY: `p` was initialized on `free_raw`.
            unsafe { ptr::read(p) }
        } else {
            let bump = self.bump_next.get();
            if bump < self.capacity {
                self.bump_next.set(bump.wrapping_add(1));
                bump
            } else {
                return None;
            }
        };

        // SAFETY: `idx < self.capacity` within `frames_base`; raw pointer arithmetic avoids `&mut` slice retags.
        let slot_ptr = unsafe { self.frames_base.as_ptr().add(idx as usize) };
        // SAFETY: `UnsafeCell::raw_get` derives a raw mutable pointer with SharedReadWrite provenance.
        let byte_ptr = unsafe { UnsafeCell::raw_get(ptr::addr_of!((*slot_ptr).bytes)) };
        Some((idx, byte_ptr.cast::<()>()))
    }

    #[inline]
    #[allow(unsafe_code)]
    fn free_raw(&self, idx: u32) {
        #[cfg(miri)]
        if idx < self.capacity {
            // SAFETY: `idx < self.capacity` and the future in this slot has already been dropped.
            let slot_ptr = unsafe { self.frames_base.as_ptr().add(idx as usize) };
            // SAFETY: Derives raw pointer to the slot's `UnsafeCell` byte array.
            let byte_ptr = unsafe { UnsafeCell::raw_get(ptr::addr_of!((*slot_ptr).bytes)) };
            // SAFETY: Marks freed task frame bytes uninitialized for Miri UAF/uninit detection.
            unsafe {
                rcore_sys::sys::miri_mark_uninit(byte_ptr.cast::<u8>(), N);
            }
        }
        let top = self.free_top.get();
        // SAFETY: `top < capacity` because each active slot is freed at most once.
        let dst = unsafe { self.free_indices.as_ptr().add(top as usize) };
        // SAFETY: `dst` is writable within `free_indices`.
        unsafe {
            ptr::write(dst, idx);
        }
        self.free_top.set(top.wrapping_add(1));
    }

    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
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
            let top = self.free_top.get() as usize;
            // SAFETY: `top + indices.len() <= capacity`.
            let dst = unsafe { self.free_indices.as_ptr().add(top) };
            // SAFETY: Non-overlapping copy of `u32` slot indices into `free_indices`.
            let _ = unsafe {
                rcore_sys::mem::copy_nonoverlapping_bytes(
                    dst.cast::<u8>(),
                    indices.as_ptr().cast::<u8>(),
                    indices.len().wrapping_mul(size_of::<u32>()),
                )
            };
            self.free_top.set((top.wrapping_add(indices.len())) as u32);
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
pub(crate) struct InlineTaskSlabs {
    small: SizeClassSlab<SMALL_TASK_BYTES>,
    medium: SizeClassSlab<MEDIUM_TASK_BYTES>,
    large: SizeClassSlab<MAX_INLINE_TASK_BYTES>,
}

impl InlineTaskSlabs {
    pub(crate) fn new_in(arena: &mut Arena<'_>, cfg: InlineSlabConfig) -> Result<Self, AllocError> {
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
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub(crate) fn begin_small_batch(
        &self,
        max_count: usize,
        popped: &mut [MaybeUninit<u32>; 64],
    ) -> SmallBatchCursor {
        let avail = self.small.available() as usize;
        let count = max_count.min(64).min(avail);
        if count == 0 {
            return SmallBatchCursor {
                frames_base: self.small.frames_base,
                from_free: 0,
                cur_bump: 0,
                count: 0,
            };
        }
        let top_cur = self.small.free_top.get() as usize;
        let from_free = count.min(top_cur);
        let new_top = top_cur.wrapping_sub(from_free);
        self.small.free_top.set(new_top as u32);
        if from_free > 0 {
            // SAFETY: `free_indices[new_top..top_cur]` holds `from_free <= 64` initialized `u32` indices.
            let src = unsafe { self.small.free_indices.as_ptr().add(new_top) };
            // SAFETY: Non-overlapping copy into stack `popped[0..from_free]`.
            let _ = unsafe {
                rcore_sys::mem::copy_nonoverlapping_bytes(
                    popped.as_mut_ptr().cast::<u8>(),
                    src.cast::<u8>(),
                    from_free.wrapping_mul(size_of::<u32>()),
                )
            };
        }
        let from_bump = count.wrapping_sub(from_free);
        let cur_bump = self.small.bump_next.get();
        if from_bump > 0 {
            self.small
                .bump_next
                .set(cur_bump.wrapping_add(from_bump as u32));
        }
        SmallBatchCursor {
            frames_base: self.small.frames_base,
            from_free,
            cur_bump,
            count,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SmallBatchCursor {
    frames_base: NonNull<AlignedFrame<SMALL_TASK_BYTES>>,
    from_free: usize,
    cur_bump: u32,
    pub(crate) count: usize,
}

impl SmallBatchCursor {
    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn slot_at(&self, popped: &[MaybeUninit<u32>; 64], step: usize) -> (u32, *mut ()) {
        let idx = if step < self.from_free {
            let rev = self.from_free.wrapping_sub(1).wrapping_sub(step);
            // SAFETY: `rev < self.from_free <= 64` was initialized by `begin_small_batch`.
            let slot = unsafe { popped.get_unchecked(rev) };
            // SAFETY: Initialized `u32`.
            unsafe { slot.assume_init() }
        } else {
            #[allow(clippy::cast_possible_truncation)]
            let off = step.wrapping_sub(self.from_free) as u32;
            self.cur_bump.wrapping_add(off)
        };
        // SAFETY: `idx < capacity`.
        let slot_ptr = unsafe { self.frames_base.as_ptr().add(idx as usize) };
        // SAFETY: `ptr::addr_of!` avoids intermediate `&` reference retag.
        let cell_ptr = unsafe { ptr::addr_of!((*slot_ptr).bytes) };
        let raw_ptr = UnsafeCell::raw_get(cell_ptr).cast::<()>();
        (idx, raw_ptr)
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn write_at<F: Future<Output = ()>>(
        &self,
        popped: &[MaybeUninit<u32>; 64],
        step: usize,
        fut: F,
    ) {
        let (_, raw_ptr) = self.slot_at(popped, step);
        // SAFETY: `raw_ptr` has capacity `256 >= size_of::<F>()` and 64B alignment.
        unsafe {
            ptr::write(raw_ptr.cast::<F>(), fut);
        }
    }
}

/// Type-erased freelist header enabling direct inline slot release without an indirect function call.
pub(crate) struct TaskPoolCommon {
    #[cfg(miri)]
    slots_base: NonNull<u8>,
    free_indices: NonNull<u32>,
    free_top: Cell<u32>,
    bump_next: Cell<u32>,
    in_use: Cell<u32>,
    capacity: u32,
    #[cfg(miri)]
    frame_stride: usize,
}

impl TaskPoolCommon {
    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn release_slot(&self, idx: u32) {
        #[cfg(miri)]
        if self.frame_stride > 0 && idx < self.capacity {
            // SAFETY: `idx < capacity` and the future was already dropped in place.
            let byte_ptr = unsafe {
                self.slots_base
                    .as_ptr()
                    .add((idx as usize).wrapping_mul(self.frame_stride))
            };
            // SAFETY: Marks freed slot bytes uninitialized under Miri.
            unsafe {
                rcore_sys::sys::miri_mark_uninit(byte_ptr, self.frame_stride);
            }
        }
        let top = self.free_top.get();
        // SAFETY: `top < capacity` because each leased slot returns at most once.
        let dst = unsafe { self.free_indices.as_ptr().add(top as usize) };
        // SAFETY: `dst` is writable within `free_indices`.
        unsafe {
            ptr::write(dst, idx);
        }
        self.free_top.set(top.wrapping_add(1));
        self.in_use.set(self.in_use.get().wrapping_sub(1));
    }

    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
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
            let n = indices.len();
            let top = self.free_top.get() as usize;
            // SAFETY: `top + n <= capacity`.
            let dst = unsafe { self.free_indices.as_ptr().add(top) };
            // SAFETY: Non-overlapping copy of `u32` slot indices into `free_indices`.
            let _ = unsafe {
                rcore_sys::mem::copy_nonoverlapping_bytes(
                    dst.cast::<u8>(),
                    indices.as_ptr().cast::<u8>(),
                    n.wrapping_mul(size_of::<u32>()),
                )
            };
            self.free_top.set((top.wrapping_add(n)) as u32);
            self.in_use.set(self.in_use.get().wrapping_sub(n as u32));
        }
    }
}

/// Exact-sized zero-padding static task pool for homogeneous futures (e.g. 10,000+ RPC connections),
/// carved via `Arena::carve_task_pool::<F>(capacity)`.
pub struct TaskPool<'a, F> {
    slots_base: NonNull<TaskPoolSlot<F>>,
    common: &'a TaskPoolCommon,
    _marker: PhantomData<*mut F>,
}

impl<F> Clone for TaskPool<'_, F> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<F> Copy for TaskPool<'_, F> {}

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
        self.common.capacity
    }

    #[must_use]
    #[inline]
    pub const fn in_use(&self) -> u32 {
        self.common.in_use.get()
    }

    #[must_use]
    #[inline]
    pub const fn available(&self) -> u32 {
        self.common.capacity.wrapping_sub(self.common.in_use.get())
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
                let _ = probe.alloc_uninit::<u32>(cap)?;
            }
            let _ = probe.alloc_val(TaskPoolCommon {
                #[cfg(miri)]
                slots_base: NonNull::dangling(),
                free_indices: NonNull::dangling(),
                free_top: Cell::new(0),
                bump_next: Cell::new(0),
                in_use: Cell::new(0),
                capacity,
                #[cfg(miri)]
                frame_stride: size_of::<TaskPoolSlot<F>>(),
            })?;
        }

        let (slots_base, free_indices) = if cap == 0 {
            (NonNull::dangling(), NonNull::dangling())
        } else {
            let slots = arena.alloc_uninit::<TaskPoolSlot<F>>(cap)?;
            let free = arena.alloc_uninit::<u32>(cap)?;
            // SAFETY: Non-empty arena slices have non-null base pointers.
            let sb =
                unsafe { NonNull::new_unchecked(slots.as_mut_ptr().cast::<TaskPoolSlot<F>>()) };
            // SAFETY: Non-empty arena slice has non-null base pointer.
            let fi = unsafe { NonNull::new_unchecked(free.as_mut_ptr().cast::<u32>()) };
            (sb, fi)
        };

        let common = arena.alloc_val(TaskPoolCommon {
            #[cfg(miri)]
            slots_base: slots_base.cast::<u8>(),
            free_indices,
            free_top: Cell::new(0),
            bump_next: Cell::new(0),
            in_use: Cell::new(0),
            capacity,
            #[cfg(miri)]
            frame_stride: size_of::<TaskPoolSlot<F>>(),
        })?;

        Ok(Self {
            slots_base,
            common,
            _marker: PhantomData,
        })
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn alloc_and_write(
        &self,
        fut: F,
    ) -> Result<(u32, *mut (), &'a TaskPoolCommon), FullError<F>> {
        let c = self.common;
        let top = c.free_top.get();
        let idx = if top != 0 {
            let next_top = top.wrapping_sub(1);
            c.free_top.set(next_top);
            // SAFETY: `next_top < capacity` holds a previously released slot index.
            let p = unsafe { c.free_indices.as_ptr().add(next_top as usize) };
            // SAFETY: `p` was initialized on release.
            unsafe { ptr::read(p) }
        } else {
            let bump = c.bump_next.get();
            if bump >= c.capacity {
                return Err(FullError(fut));
            }
            c.bump_next.set(bump.wrapping_add(1));
            bump
        };

        c.in_use.set(c.in_use.get().wrapping_add(1));

        // SAFETY: `idx < capacity` inside `slots_base`.
        let slot_ptr = unsafe { self.slots_base.as_ptr().add(idx as usize) };
        // SAFETY: Derives raw mutable pointer into this slot's `UnsafeCell<MaybeUninit<F>>`.
        let cell_ptr = unsafe { UnsafeCell::raw_get(ptr::addr_of!((*slot_ptr).frame)) };
        let frame_ptr = cell_ptr.cast::<F>();
        // SAFETY: `frame_ptr` is properly aligned and uniquely owned by slot `idx`.
        unsafe {
            ptr::write(frame_ptr, fut);
        }

        Ok((idx, frame_ptr.cast::<()>(), c))
    }

    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub(crate) fn begin_batch(
        &self,
        max_count: usize,
        popped: &mut [MaybeUninit<u32>; 64],
    ) -> (PoolBatchCursor<F>, &'a TaskPoolCommon) {
        let c = self.common;
        let avail = (c.capacity.wrapping_sub(c.in_use.get())) as usize;
        let count = max_count.min(64).min(avail);
        if count == 0 {
            return (
                PoolBatchCursor {
                    slots_base: self.slots_base,
                    from_free: 0,
                    cur_bump: 0,
                    count: 0,
                },
                c,
            );
        }
        let top_cur = c.free_top.get() as usize;
        let from_free = count.min(top_cur);
        let new_top = top_cur.wrapping_sub(from_free);
        c.free_top.set(new_top as u32);
        if from_free > 0 {
            // SAFETY: `free_indices[new_top..top_cur]` holds `from_free <= 64` initialized `u32` indices.
            let src = unsafe { c.free_indices.as_ptr().add(new_top) };
            // SAFETY: Non-overlapping copy into stack `popped[0..from_free]`.
            let _ = unsafe {
                rcore_sys::mem::copy_nonoverlapping_bytes(
                    popped.as_mut_ptr().cast::<u8>(),
                    src.cast::<u8>(),
                    from_free.wrapping_mul(size_of::<u32>()),
                )
            };
        }
        let from_bump = count.wrapping_sub(from_free);
        let cur_bump = c.bump_next.get();
        if from_bump > 0 {
            c.bump_next.set(cur_bump.wrapping_add(from_bump as u32));
        }
        c.in_use.set(c.in_use.get().wrapping_add(count as u32));
        (
            PoolBatchCursor {
                slots_base: self.slots_base,
                from_free,
                cur_bump,
                count,
            },
            c,
        )
    }
}

pub(crate) struct PoolBatchCursor<F> {
    slots_base: NonNull<TaskPoolSlot<F>>,
    from_free: usize,
    cur_bump: u32,
    pub(crate) count: usize,
}

impl<F> PoolBatchCursor<F> {
    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn slot_at(&self, popped: &[MaybeUninit<u32>; 64], step: usize) -> (u32, *mut ()) {
        let idx = if step < self.from_free {
            let rev = self.from_free.wrapping_sub(1).wrapping_sub(step);
            // SAFETY: `rev < self.from_free <= 64` was initialized by `begin_batch`.
            let slot = unsafe { popped.get_unchecked(rev) };
            // SAFETY: Initialized `u32`.
            unsafe { slot.assume_init() }
        } else {
            #[allow(clippy::cast_possible_truncation)]
            let off = step.wrapping_sub(self.from_free) as u32;
            self.cur_bump.wrapping_add(off)
        };
        // SAFETY: `idx < capacity` inside `slots_base`.
        let slot_ptr = unsafe { self.slots_base.as_ptr().add(idx as usize) };
        // SAFETY: `ptr::addr_of!` avoids intermediate `&` reference retag.
        let cell_ptr = unsafe { ptr::addr_of!((*slot_ptr).frame) };
        let raw_ptr = UnsafeCell::raw_get(cell_ptr).cast::<()>();
        (idx, raw_ptr)
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(crate) fn write_at(&self, popped: &[MaybeUninit<u32>; 64], step: usize, fut: F) {
        let (_, raw_ptr) = self.slot_at(popped, step);
        // SAFETY: Uniquely owned aligned slot for `F`.
        unsafe {
            ptr::write(raw_ptr.cast::<F>(), fut);
        }
    }
}
