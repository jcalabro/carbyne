use core::cell::{Cell, UnsafeCell};
use core::fmt;
use core::marker::PhantomData;
use core::mem::{self, ManuallyDrop, MaybeUninit};
use core::ops::{Bound, Deref, DerefMut, RangeBounds};
use core::ptr::{self, NonNull};
use core::slice;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use carbyne_alloc::{Align, AllocError, Arena, Gauge};
use carbyne_collections::CapError;

use super::ShardId;

const MAX_ALLOC_BYTES: usize = isize::MAX as usize;
const MAX_KERNEL_IO_BYTES: usize = 0x7FFF_F000;

/// Kernel ABI-exact `struct iovec` (`16` bytes on 64-bit, `8` bytes on 32-bit) for
/// `IORING_REGISTER_BUFFERS` and `readv`/`writev`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelIoVec {
    pub iov_base: *mut u8,
    pub iov_len: usize,
}

const _: () = {
    assert!(size_of::<KernelIoVec>() == 2 * size_of::<usize>());
    assert!(align_of::<KernelIoVec>() == align_of::<usize>());
};

/// Configuration for carving a sector/page-aligned [`IoPool`] from an [`Arena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IoPoolConfig {
    /// Number of fixed-size DMA buffers (`1..=u16::MAX`).
    pub capacity: u16,

    /// Size of each DMA buffer in bytes (must be a non-zero multiple of `align`).
    pub buf_size: u32,

    /// Alignment of every buffer slot (`>= Align::SECTOR_512`, typically `Align::PAGE_4K`).
    pub align: Align,

    /// Optional byte written across every released buffer before returning it to the freelist
    /// (e.g. `Some(0xDE)` in live-kernel cancellation torture tests).
    pub poison_on_release: Option<u8>,
}

impl IoPoolConfig {
    /// Standard 4 KiB page-aligned DMA buffer pool configuration.
    #[must_use]
    #[inline]
    pub const fn page_4k(capacity: u16, buf_size: u32) -> Self {
        Self {
            capacity,
            buf_size,
            align: Align::PAGE_4K,
            poison_on_release: None,
        }
    }

    /// 512-byte sector-aligned DMA buffer pool configuration.
    #[must_use]
    #[inline]
    pub const fn sector_512(capacity: u16, buf_size: u32) -> Self {
        Self {
            capacity,
            buf_size,
            align: Align::SECTOR_512,
            poison_on_release: None,
        }
    }

    /// Upper bound on the arena bytes [`IoPool::new_in`] carves for this configuration.
    #[must_use]
    pub const fn arena_bytes(&self) -> usize {
        let cap = self.capacity as usize;
        let per_buf = size_of::<u16>() + size_of::<KernelIoVec>();
        cap.saturating_mul(self.buf_size as usize)
            .saturating_add(cap.saturating_mul(per_buf))
            .saturating_add(cap.div_ceil(64).saturating_mul(size_of::<AtomicU64>()))
            .saturating_add(self.align.as_usize())
            .saturating_add(3 * size_of::<u64>())
    }

    #[must_use]
    #[inline]
    pub const fn with_poison(mut self, byte: u8) -> Self {
        self.poison_on_release = Some(byte);
        self
    }
}

/// Errors returned when constructing an [`IoPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoPoolError {
    /// `capacity` was `0`.
    ZeroCapacity,

    /// Buffer alignment was smaller than `Align::SECTOR_512` (`512` bytes).
    AlignmentBelowSector,

    /// `buf_size` was `0` or not an exact multiple of `align`.
    InvalidBufferSize,

    /// Underlying [`Arena`] allocation failed.
    Alloc(AllocError),
}

impl From<AllocError> for IoPoolError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl fmt::Display for IoPoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCapacity => f.write_str("IoPool capacity must be non-zero"),
            Self::AlignmentBelowSector => f.write_str("IoPool alignment must be >= 512 bytes"),
            Self::InvalidBufferSize => {
                f.write_str("IoPool buffer size must be non-zero and aligned")
            }
            Self::Alloc(e) => write!(f, "IoPool allocation failed: {e}"),
        }
    }
}

impl core::error::Error for IoPoolError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Alloc(e) => Some(e),
            _ => None,
        }
    }
}

/// Range error returned when slicing an [`IoBuf`] into an [`IoSlice`] or [`IoSliceMut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoBufRangeError {
    /// Start bound exceeded end bound.
    InvertedBounds,

    /// Range exceeded initialized bytes (for [`IoSlice`]) or total buffer capacity (for [`IoSliceMut`]).
    OutOfBounds,
}

impl fmt::Display for IoBufRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvertedBounds => f.write_str("IoBuf slice start bound exceeds end bound"),
            Self::OutOfBounds => f.write_str("IoBuf slice range out of bounds"),
        }
    }
}

impl core::error::Error for IoBufRangeError {}

/// Shared interior metadata for [`IoPool`], [`IoBuf`], and [`ForeignIoBuf`].
struct IoPoolInner<'a> {
    slots_base: NonNull<u8>,
    free_indices: &'a [Cell<u16>],
    free_top: Cell<u32>,
    bump_next: Cell<u32>,
    returned_words: &'a [AtomicU64],
    has_returned: AtomicBool,
    in_flight_foreign: AtomicU32,
    poison_byte: Cell<Option<u8>>,
    buf_size: u32,
    capacity: u16,
    buf_align: Align,
    owner_id: u64,
    gauge: Gauge<'a>,
    _marker: PhantomData<&'a ()>,
}

// SAFETY: Moving `IoPoolInner<'a>` requires exclusive ownership of the enclosing `IoPool`,
// statically guaranteeing zero active `&IoPool`, `IoBuf`, or `ForeignIoBuf` borrows exist yet.
#[allow(unsafe_code)]
unsafe impl Send for IoPoolInner<'_> {}

impl IoPoolInner<'_> {
    #[inline]
    #[allow(unsafe_code)]
    const fn slot_ptr(&self, idx: u16) -> NonNull<u8> {
        let byte_off = (idx as usize).wrapping_mul(self.buf_size as usize);
        // SAFETY: `idx < self.capacity` and `capacity * buf_size <= MAX_ALLOC_BYTES` inside `slots_base`.
        unsafe { self.slots_base.add(byte_off) }
    }

    #[cold]
    #[inline(never)]
    #[allow(unsafe_code)]
    fn poison_slot(&self, slot_ptr: NonNull<u8>) {
        let len = self.buf_size as usize;
        if let Some(byte) = self.poison_byte.get() {
            // SAFETY: `slot_ptr` uniquely owns `len` bytes during release.
            let _ =
                unsafe { carbyne_sys::mem::fill_bytes(slot_ptr.as_ptr(), i32::from(byte), len) };
        }

        #[cfg(miri)]
        if self.poison_byte.get().is_none() && len > 0 {
            // SAFETY: `slot_ptr` uniquely owns `len` bytes with zero active references.
            unsafe {
                carbyne_sys::os::mem::miri_mark_uninit(slot_ptr.as_ptr(), len);
            }
        }
    }

    #[inline]
    fn return_local(&self, idx: u16) {
        if self.poison_byte.get().is_some() || cfg!(miri) {
            self.poison_slot(self.slot_ptr(idx));
        }

        let top = self.free_top.get();
        if let Some(cell) = self.free_indices.get(top as usize) {
            cell.set(idx);
            self.free_top.set(top.wrapping_add(1));
        }
    }

    #[inline]
    fn return_from_foreign(&self, idx: u16) {
        let wi = (idx >> 6) as usize;
        let bit = 1u64 << (idx & 63);
        if let Some(word) = self.returned_words.get(wi) {
            let _ = word.fetch_or(bit, Ordering::Release);
            self.has_returned.store(true, Ordering::Release);
        }
    }

    #[inline]
    fn reap_foreign(&self) -> usize {
        if !self.has_returned.load(Ordering::Acquire) {
            return 0;
        }

        self.reap_foreign_slow()
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::cast_possible_truncation)]
    fn reap_foreign_slow(&self) -> usize {
        if !self.has_returned.swap(false, Ordering::Acquire) {
            return 0;
        }

        let mut reaped = 0u32;
        let mut top = self.free_top.get();

        for (wi, word_cell) in self.returned_words.iter().enumerate() {
            if word_cell.load(Ordering::Relaxed) == 0 {
                continue;
            }

            let mut bits = word_cell.swap(0, Ordering::Acquire);
            let word_base = (wi << 6) as u16;
            while bits != 0 {
                let tz = bits.trailing_zeros() as u16;
                bits &= bits - 1;
                let idx = word_base | tz;
                let slot_ptr = self.slot_ptr(idx);
                self.poison_slot(slot_ptr);

                if let Some(cell) = self.free_indices.get(top as usize) {
                    cell.set(idx);
                    top = top.wrapping_add(1);
                    reaped = reaped.wrapping_add(1);
                }
            }
        }

        if reaped > 0 {
            self.free_top.set(top);
            let _ = self.in_flight_foreign.fetch_sub(reaped, Ordering::Relaxed);
        }

        reaped as usize
    }
}

/// Next monotonic pool owner token (purely local ownership check; never exposed or hashed).
fn next_pool_owner_id() -> u64 {
    static NEXT_OWNER_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_OWNER_ID.fetch_add(1, Ordering::Relaxed)
}

/// Sector/page-aligned zero-free DMA buffer pool carved from a shard [`Arena`].
///
/// Pre-computes kernel `iovec` descriptors for `IORING_REGISTER_BUFFERS` / `CLONE_BUFFERS`,
/// hands out `!Send` [`IoBuf`] handles in `O(1)` batch operations with zero atomics on the local
/// shard, and reclaims cross-shard [`ForeignIoBuf`] drops via a wait-free 64-way atomic bitset.
pub struct IoPool<'a> {
    inner: IoPoolInner<'a>,
    iovecs: &'a [KernelIoVec],
}

// SAFETY: `KernelIoVec` is a passive `(iov_base, iov_len)` kernel descriptor struct; reading its
// fields does not dereference `iov_base`.
#[allow(unsafe_code)]
unsafe impl Send for KernelIoVec {}

// SAFETY: Shared `&KernelIoVec` only exposes immutable descriptor metadata for kernel registration.
#[allow(unsafe_code)]
unsafe impl Sync for KernelIoVec {}

impl fmt::Debug for IoPool<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoPool")
            .field("capacity", &self.capacity())
            .field("buf_size", &self.buf_size())
            .field("align", &self.alignment())
            .field("available", &self.available())
            .field("in_use", &self.in_use())
            .field("foreign_in_flight", &self.foreign_in_flight())
            .finish()
    }
}

impl<'a> IoPool<'a> {
    /// Carves a new `IoPool` from `arena` according to `config`.
    /// Leaves `arena` completely unmodified on error.
    pub fn new_in(arena: &mut Arena<'a>, config: IoPoolConfig) -> Result<Self, IoPoolError> {
        Self::new_tagged_in(arena, config, "io_bufs")
    }

    /// [`Self::new_in`] under a memory-ledger name of the caller's choosing, for a shard that
    /// carves more than one pool.
    #[allow(unsafe_code)]
    pub fn new_tagged_in(
        arena: &mut Arena<'a>,
        config: IoPoolConfig,
        tag: &'static str,
    ) -> Result<Self, IoPoolError> {
        if config.capacity == 0 {
            return Err(IoPoolError::ZeroCapacity);
        }

        if config.align < Align::SECTOR_512 {
            return Err(IoPoolError::AlignmentBelowSector);
        }

        let align_bytes = config.align.as_usize();
        let buf_bytes = config.buf_size as usize;
        if buf_bytes == 0 || buf_bytes > MAX_KERNEL_IO_BYTES || (buf_bytes & (align_bytes - 1)) != 0
        {
            return Err(IoPoolError::InvalidBufferSize);
        }

        let cap = config.capacity as usize;
        let slab_bytes = cap
            .checked_mul(buf_bytes)
            .ok_or(AllocError::LayoutOverflow)?;
        if slab_bytes > MAX_ALLOC_BYTES {
            return Err(IoPoolError::Alloc(AllocError::LayoutOverflow));
        }

        let free_bytes = cap
            .checked_mul(size_of::<u16>())
            .ok_or(AllocError::LayoutOverflow)?;
        let word_count = cap.div_ceil(64);
        let word_bytes = word_count
            .checked_mul(size_of::<AtomicU64>())
            .ok_or(AllocError::LayoutOverflow)?;
        let iovec_bytes = cap
            .checked_mul(size_of::<KernelIoVec>())
            .ok_or(AllocError::LayoutOverflow)?;

        arena.ensure_chunks_fit(&[
            (slab_bytes, config.align),
            (free_bytes, Align::of::<u16>()),
            (word_bytes, Align::of::<AtomicU64>()),
            (iovec_bytes, Align::of::<KernelIoVec>()),
        ])?;

        let gauge = arena.gauge(tag, buf_bytes, u32::from(config.capacity));
        let (raw_slab, _) = arena.split_raw(slab_bytes, config.align)?;
        let slots_base = NonNull::from_mut(raw_slab).cast::<u8>();

        let raw_free = arena.alloc_zeroed::<u16>(cap)?;
        let free_indices = Cell::from_mut(raw_free).as_slice_of_cells();

        let returned_words = arena.alloc_zeroed::<AtomicU64>(word_count)?;
        let iovecs = arena.alloc_with::<KernelIoVec, _>(cap, |i| {
            let off = i.wrapping_mul(buf_bytes);
            // SAFETY: `off + buf_bytes <= slab_bytes` within `slots_base`.
            let ptr = unsafe { slots_base.add(off) }.as_ptr();
            KernelIoVec {
                iov_base: ptr,
                iov_len: buf_bytes,
            }
        })?;

        Ok(Self {
            inner: IoPoolInner {
                slots_base,
                free_indices,
                free_top: Cell::new(0),
                bump_next: Cell::new(0),
                returned_words,
                has_returned: AtomicBool::new(false),
                in_flight_foreign: AtomicU32::new(0),
                poison_byte: Cell::new(config.poison_on_release),
                buf_size: config.buf_size,
                capacity: config.capacity,
                buf_align: config.align,
                owner_id: next_pool_owner_id(),
                gauge,
                _marker: PhantomData,
            },
            iovecs,
        })
    }

    /// Pool over caller-owned storage, for Kani harnesses. Carving from an `Arena` keeps the
    /// bookkeeping in a byte array, which the solver then models pointer by pointer.
    /// `slab` must be aligned to 512 bytes.
    #[cfg(kani)]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn for_kani(
        slab: &'a mut [u8],
        free: &'a mut [u16],
        returned_words: &'a [AtomicU64],
        buf_size: u32,
    ) -> Self {
        assert!(slab.len() == free.len() * buf_size as usize);
        assert!(returned_words.len() == free.len().div_ceil(64));
        Self {
            inner: IoPoolInner {
                slots_base: NonNull::from_mut(slab).cast::<u8>(),
                capacity: free.len() as u16,
                free_indices: Cell::from_mut(free).as_slice_of_cells(),
                free_top: Cell::new(0),
                bump_next: Cell::new(0),
                returned_words,
                has_returned: AtomicBool::new(false),
                in_flight_foreign: AtomicU32::new(0),
                poison_byte: Cell::new(None),
                buf_size,
                buf_align: Align::SECTOR_512,
                owner_id: next_pool_owner_id(),
                _marker: PhantomData,
            },
            iovecs: &[],
        }
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.inner.capacity as usize
    }

    #[must_use]
    #[inline]
    pub const fn buf_size(&self) -> usize {
        self.inner.buf_size as usize
    }

    #[must_use]
    #[inline]
    pub const fn alignment(&self) -> Align {
        self.inner.buf_align
    }

    /// Configures or disables byte poisoning on every returned buffer.
    #[inline]
    pub fn set_poison_on_release(&self, poison: Option<u8>) {
        self.inner.poison_byte.set(poison);
    }

    /// Reclaims any [`ForeignIoBuf`] slots dropped on peer shards into the local freelist,
    /// returning the count reclaimed.
    #[inline]
    pub fn reap_foreign(&self) -> usize {
        self.inner.reap_foreign()
    }

    /// Number of buffers currently available (reaping any completed foreign returns first).
    #[must_use]
    #[inline]
    pub fn available(&self) -> usize {
        let _ = self.inner.reap_foreign();
        self.available_local()
    }

    /// Number of buffers immediately available on the local freelist without scanning foreign words.
    #[must_use]
    #[inline]
    pub const fn available_local(&self) -> usize {
        let stack = self.inner.free_top.get() as usize;
        let unbumped =
            (self.inner.capacity as usize).wrapping_sub(self.inner.bump_next.get() as usize);
        stack.wrapping_add(unbumped)
    }

    /// Number of buffers currently leased out (locally or across shards).
    #[must_use]
    #[inline]
    pub fn in_use(&self) -> usize {
        self.capacity().wrapping_sub(self.available())
    }

    /// Exact count of [`ForeignIoBuf`] handles currently in flight across shards.
    #[must_use]
    #[inline]
    pub fn foreign_in_flight(&self) -> usize {
        let _ = self.inner.reap_foreign();
        self.inner.in_flight_foreign.load(Ordering::Acquire) as usize
    }

    /// Pre-built kernel `iovec` array covering all `0..capacity` fixed buffers in index order.
    #[must_use]
    #[inline]
    pub const fn kernel_iovecs(&self) -> &[KernelIoVec] {
        self.iovecs
    }

    /// Raw contiguous backing slab `(base_ptr, total_bytes)` for single-`iovec` or `CLONE_BUFFERS` registration.
    #[must_use]
    #[inline]
    pub const fn slab_region(&self) -> (NonNull<u8>, usize) {
        (
            self.inner.slots_base,
            (self.inner.capacity as usize).wrapping_mul(self.inner.buf_size as usize),
        )
    }

    /// Acquires one empty (`len == 0`) DMA buffer, or `None` if all slots are in use.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn acquire_one(&self) -> Option<IoBuf<'_>> {
        let top = self.inner.free_top.get();
        if top != 0 {
            let new_top = top.wrapping_sub(1);
            if let Some(cell) = self.inner.free_indices.get(new_top as usize) {
                self.inner.free_top.set(new_top);
                return Some(IoBuf::new_empty(&self.inner, cell.get()));
            }
        }

        let next = self.inner.bump_next.get();
        if next < u32::from(self.inner.capacity) {
            self.inner.bump_next.set(next.wrapping_add(1));
            self.inner.gauge.observe(next.wrapping_add(1));
            let idx = next as u16;
            return Some(IoBuf::new_empty(&self.inner, idx));
        }

        if self.inner.reap_foreign() > 0 {
            return self.acquire_one_after_reap();
        }

        self.inner.gauge.failed(1);
        None
    }

    #[cold]
    #[inline(never)]
    fn acquire_one_after_reap(&self) -> Option<IoBuf<'_>> {
        let top = self.inner.free_top.get();
        if top == 0 {
            return None;
        }

        let new_top = top.wrapping_sub(1);
        let idx = self.inner.free_indices.get(new_top as usize)?.get();
        self.inner.free_top.set(new_top);
        Some(IoBuf::new_empty(&self.inner, idx))
    }

    /// Batch-acquires up to `out.len()` empty DMA buffers and returns the count acquired.
    /// Any pre-existing `Some(IoBuf)` entries in `out` are released first.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub fn acquire_batch<'p>(&'p self, out: &mut [Option<IoBuf<'p>>]) -> usize {
        if Self::find_first_some(out) < out.len() {
            self.release_preexisting_cold(out);
        }

        let mut stack_top = self.inner.free_top.get() as usize;
        let bump_cur = self.inner.bump_next.get() as usize;
        let unbumped = (self.inner.capacity as usize).wrapping_sub(bump_cur);
        if stack_top.wrapping_add(unbumped) < out.len() {
            stack_top = self.reap_and_reload_top_cold();
        }

        let avail = stack_top.wrapping_add(unbumped);
        let count = out.len().min(avail);
        self.inner.gauge.failed(out.len() - count);
        if count == 0 {
            return 0;
        }

        let inner_ref: &'p IoPoolInner<'p> = &self.inner;
        let (out_active, _) = out.split_at_mut(count);
        let from_stack = count.min(stack_top);
        let (stack_out, bump_out) = out_active.split_at_mut(from_stack);

        if from_stack > 0 {
            let new_top = stack_top.wrapping_sub(from_stack);
            if let Some(src_cells) = self.inner.free_indices.get(new_top..stack_top) {
                self.inner.free_top.set(new_top as u32);
                for (dst, cell) in stack_out.iter_mut().zip(src_cells.iter().rev()) {
                    // SAFETY: `out` was verified all-`None` above, so overwriting via `ptr::write`
                    // avoids per-element `Option<IoBuf>` drop glue without leaking.
                    unsafe {
                        ptr::write(dst, Some(IoBuf::new_empty(inner_ref, cell.get())));
                    }
                }
            }
        }

        if !bump_out.is_empty() {
            let bump_new = (bump_cur.wrapping_add(bump_out.len())) as u32;
            self.inner.bump_next.set(bump_new);
            self.inner.gauge.observe(bump_new);
            let mut cur_idx = bump_cur as u16;
            for dst in bump_out {
                // SAFETY: `out` was verified all-`None` above; `ptr::write` avoids drop glue.
                unsafe {
                    ptr::write(dst, Some(IoBuf::new_empty(inner_ref, cur_idx)));
                }

                cur_idx = cur_idx.wrapping_add(1);
            }
        }

        count
    }

    /// All-or-nothing batch acquire of `out.len()` DMA buffers.
    #[inline]
    pub fn try_acquire_batch<'p>(
        &'p self,
        out: &mut [Option<IoBuf<'p>>],
    ) -> Result<(), AllocError> {
        if Self::find_first_some(out) < out.len() {
            let _ = self.release_batch(out);
        }

        if self.available() < out.len() {
            return Err(AllocError::OutOfMemory);
        }

        let n = self.acquire_batch(out);
        if n != out.len() {
            let _ = self.release_batch(out);
            return Err(AllocError::OutOfMemory);
        }

        Ok(())
    }

    /// Releases all `Some(IoBuf)` entries in `bufs` in batch and returns the count released.
    #[inline]
    pub fn release_batch(&self, bufs: &mut [Option<IoBuf<'_>>]) -> usize {
        if bufs.is_empty() {
            return 0;
        }

        if self.inner.poison_byte.get().is_some() || cfg!(miri) {
            return self.release_batch_slow(bufs);
        }

        let mut top = self.inner.free_top.get();
        let stack = self.inner.free_indices;
        let self_id = self.inner.owner_id;
        let mut released = 0usize;

        for slot in bufs {
            if let Some(buf) = slot.take() {
                let manual = ManuallyDrop::new(buf);
                let idx = manual.buf_index();
                if manual.pool.owner_id == self_id {
                    if let Some(cell) = stack.get(top as usize) {
                        cell.set(idx);
                        top = top.wrapping_add(1);
                    }
                } else {
                    self.inner.free_top.set(top);
                    Self::return_cross_pool(&manual);
                    top = self.inner.free_top.get();
                }

                released = released.wrapping_add(1);
            }
        }

        self.inner.free_top.set(top);
        released
    }

    #[cold]
    #[inline(never)]
    fn release_preexisting_cold(&self, out: &mut [Option<IoBuf<'_>>]) {
        let _ = self.release_batch(out);
    }

    #[cold]
    #[inline(never)]
    fn reap_and_reload_top_cold(&self) -> usize {
        let _ = self.inner.reap_foreign();
        self.inner.free_top.get() as usize
    }

    #[cold]
    #[inline(never)]
    fn return_cross_pool(buf: &IoBuf<'_>) {
        buf.pool.return_local(buf.buf_index());
    }

    #[cold]
    #[inline(never)]
    fn release_batch_slow(&self, bufs: &mut [Option<IoBuf<'_>>]) -> usize {
        let mut top = self.inner.free_top.get();
        let stack = self.inner.free_indices;
        let self_id = self.inner.owner_id;
        let mut released = 0usize;

        for slot in bufs {
            if let Some(buf) = slot.take() {
                let manual = ManuallyDrop::new(buf);
                let idx = manual.buf_index();
                if manual.pool.owner_id == self_id {
                    self.inner.poison_slot(self.inner.slot_ptr(idx));
                    if let Some(cell) = stack.get(top as usize) {
                        cell.set(idx);
                        top = top.wrapping_add(1);
                    }
                } else {
                    self.inner.free_top.set(top);
                    manual.pool.return_local(idx);
                    top = self.inner.free_top.get();
                }

                released = released.wrapping_add(1);
            }
        }

        self.inner.free_top.set(top);
        released
    }

    #[inline]
    const fn find_first_some(bufs: &[Option<IoBuf<'_>>]) -> usize {
        let mut i = 0usize;
        let mut rem = bufs;
        while let Some(([a, b, c, d], rest)) = rem.split_first_chunk::<4>() {
            if a.is_some() | b.is_some() | c.is_some() | d.is_some() {
                break;
            }

            i = i.wrapping_add(4);
            rem = rest;
        }

        while let Some((head, rest)) = rem.split_first() {
            if head.is_some() {
                break;
            }

            i = i.wrapping_add(1);
            rem = rest;
        }

        i
    }
}

/// Compact 16-byte `Copy` representation of an owned [`IoBuf`] or [`ForeignIoBuf`] stored inside
/// [`super::table::InFlightTable`] Struct-of-Arrays DMA slots (`0` drop glue, single XMM register).
/// Two-register `(ptr, u64)` representation of [`IoBuf`] / [`ForeignIoBuf`] stored inside
/// [`super::table::InFlightTable`] Struct-of-Arrays DMA slots (`0` drop glue, `0` store-to-load
/// partial-word forwarding stalls on `x86_64`/`aarch64`).
///
/// `meta` bit layout:
/// - `bits 0..32`: initialized `len: u32`
/// - `bits 32..48`: `buf_index: u16`
/// - `bits 48..64`: `origin_shard: u16` (`0` for local `IoBuf`)
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct RawIoLease<'pool> {
    pool: &'pool IoPoolInner<'pool>,
    pub(super) meta: u64,
}

const _: () = {
    assert!(size_of::<RawIoLease<'static>>() == 16);
};

impl<'pool> RawIoLease<'pool> {
    #[inline]
    pub(super) fn from_io_buf(buf: IoBuf<'pool>) -> Self {
        let manual = ManuallyDrop::new(buf);
        Self {
            pool: manual.pool,
            meta: manual.meta,
        }
    }

    #[inline]
    pub(super) fn from_foreign_buf(buf: ForeignIoBuf<'pool>) -> Self {
        let manual = ManuallyDrop::new(buf);
        Self {
            pool: manual.pool,
            meta: manual.meta,
        }
    }

    #[inline]
    pub(super) const fn into_io_buf(self) -> IoBuf<'pool> {
        IoBuf {
            pool: self.pool,
            meta: self.meta & 0x0000_FFFF_FFFF_FFFF,
            _not_send: PhantomData,
        }
    }

    #[inline]
    pub(super) const fn into_foreign_buf(self) -> ForeignIoBuf<'pool> {
        ForeignIoBuf {
            pool: self.pool,
            meta: self.meta,
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(super) const fn len(self) -> u32 {
        self.meta as u32
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(super) const fn buf_index(self) -> u16 {
        (self.meta >> 32) as u16
    }

    #[inline]
    pub(super) const fn slot_ptr(self) -> *mut u8 {
        self.pool.slot_ptr(self.buf_index()).as_ptr()
    }

    #[inline]
    pub(super) const fn buf_capacity(self) -> u32 {
        self.pool.buf_size
    }
}

/// Owned, `!Send`, sector/page-aligned DMA buffer leased from a shard [`IoPool`].
///
/// Occupies 16 bytes on 64-bit (`Option<IoBuf>` is also 16 bytes via reference niche — passed in
/// two general-purpose registers). Automatically returns to its [`IoPool`] on `Drop`.
#[repr(C)]
pub struct IoBuf<'pool> {
    pool: &'pool IoPoolInner<'pool>,
    meta: u64,
    _not_send: PhantomData<*mut ()>,
}

const _: () = {
    assert!(size_of::<IoBuf<'static>>() == 16);
    assert!(size_of::<Option<IoBuf<'static>>>() == 16);
};

impl fmt::Debug for IoBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoBuf")
            .field("buf_index", &self.buf_index())
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .field("align", &self.alignment())
            .finish()
    }
}

impl<'pool> IoBuf<'pool> {
    #[inline]
    const fn new_empty(pool: &'pool IoPoolInner<'pool>, idx: u16) -> Self {
        Self {
            pool,
            meta: (idx as u64) << 32,
            _not_send: PhantomData,
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn len_u32(&self) -> u32 {
        self.meta as u32
    }

    #[inline]
    const fn set_len_u32(&mut self, new_len: u32) {
        self.meta = (self.meta & !0xFFFF_FFFFu64) | (new_len as u64);
    }

    /// Total byte capacity of this DMA buffer.
    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.pool.buf_size as usize
    }

    /// Number of initialized bytes (`0..=capacity()`).
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len_u32() as usize
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len_u32() == 0
    }

    /// Remaining uninitialized byte capacity (`capacity() - len()`).
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        (self.pool.buf_size.wrapping_sub(self.len_u32())) as usize
    }

    /// Pre-registered fixed-buffer table index (`0..pool.capacity()`) for `IORING_OP_READ_FIXED` / `WRITE_FIXED`.
    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn buf_index(&self) -> u16 {
        (self.meta >> 32) as u16
    }

    /// Guaranteed alignment of this buffer's base pointer.
    #[must_use]
    #[inline]
    pub const fn alignment(&self) -> Align {
        self.pool.buf_align
    }

    /// Base address of the buffer as an integer (solely for `O_DIRECT` alignment checks).
    #[must_use]
    #[inline]
    pub fn base_addr(&self) -> usize {
        self.pool.slot_ptr(self.buf_index()).as_ptr().addr()
    }

    /// Raw pointer to byte `0` of the buffer (for kernel DMA SQE setup).
    #[must_use]
    #[inline]
    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.pool.slot_ptr(self.buf_index()).as_ptr()
    }

    /// Raw const pointer to byte `0` of the buffer.
    #[must_use]
    #[inline]
    pub const fn as_ptr(&self) -> *const u8 {
        self.pool.slot_ptr(self.buf_index()).as_ptr().cast_const()
    }

    /// Returns the initialized prefix `[0..len()]`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_slice(&self) -> &[u8] {
        // SAFETY: `[0..self.len()]` bytes are initialized and uniquely owned by `self`.
        unsafe { slice::from_raw_parts(self.as_ptr(), self.len()) }
    }

    /// Returns the initialized prefix `[0..len()]` mutably.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `[0..self.len()]` bytes are initialized and uniquely owned by `&mut self`.
        unsafe { slice::from_raw_parts_mut(self.as_mut_ptr(), self.len()) }
    }

    #[inline]
    #[allow(unsafe_code)]
    const fn as_uninit_full_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        // SAFETY: `&mut self` uniquely owns `self.capacity()` writable bytes at `self.as_mut_ptr()`.
        unsafe {
            slice::from_raw_parts_mut(self.as_mut_ptr().cast::<MaybeUninit<u8>>(), self.capacity())
        }
    }

    /// Returns the uninitialized spare suffix `[len()..capacity()]` for in-place writes.
    #[must_use]
    #[inline]
    pub const fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        let cur = self.len();
        self.as_uninit_full_mut().split_at_mut(cur).1
    }

    /// Appends bytes directly into spare DMA capacity via [`carbyne_bytes::ByteBuf`] without copying.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn write_with<R, F>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut carbyne_bytes::ByteBuf<'_>) -> R,
    {
        let start = self.len();
        let (res, written) = {
            let mut bb = carbyne_bytes::ByteBuf::from_uninit_slice(self.spare_capacity_mut());
            let r = f(&mut bb);
            let w = bb.into_slice().len();
            (r, w)
        };

        self.set_len_u32(start.wrapping_add(written) as u32);
        res
    }

    /// Resets initialized length to `0` in `O(1)`.
    #[inline]
    pub const fn clear(&mut self) {
        self.set_len_u32(0);
    }

    /// Shortens the initialized prefix to `new_len` if `new_len < len()`.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn truncate(&mut self, new_len: usize) {
        if new_len < self.len() {
            self.set_len_u32(new_len as u32);
        }
    }

    /// Appends `src` into spare capacity, returning `Err(CapError)` without partial writes if full.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn put_slice(&mut self, src: &[u8]) -> Result<(), CapError> {
        if src.len() > self.remaining() {
            return Err(CapError);
        }

        if !src.is_empty() {
            let cur = self.len_u32();
            let _ = carbyne_sys::mem::copy_bytes_to_uninit(self.spare_capacity_mut(), src);
            self.set_len_u32(cur.wrapping_add(src.len() as u32));
        }

        Ok(())
    }

    /// Zero-fills `[0..new_len]` (`new_len <= capacity()`) and sets `len` to `new_len`.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn resize_zeroed(&mut self, new_len: usize) -> Result<(), CapError> {
        if new_len > self.capacity() {
            return Err(CapError);
        }

        let cur = self.len();
        if new_len > cur
            && let Some(dst) = self
                .spare_capacity_mut()
                .get_mut(..new_len.wrapping_sub(cur))
        {
            let _ = carbyne_sys::mem::fill_uninit(dst, 0);
        }

        self.set_len_u32(new_len as u32);
        Ok(())
    }

    /// Sets the initialized byte length after a kernel or simulated DMA read has populated `[0..new_len]`.
    ///
    /// # Safety
    ///
    /// `new_len <= self.capacity()`, and all bytes in `0..new_len` must be initialized.
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub const unsafe fn set_init_len(&mut self, new_len: usize) {
        debug_assert!(new_len <= self.capacity());
        self.set_len_u32(new_len as u32);
    }

    /// Views an initialized sub-range of `self` for bounded/partial transmit DMA (`send_all`, `write_at`)
    /// while moving full buffer ownership into the returned [`IoSlice`].
    pub fn slice<R: RangeBounds<usize>>(
        self,
        range: R,
    ) -> Result<IoSlice<'pool>, (IoBufRangeError, Self)> {
        let (start, end) = match resolve_bounds(range, self.len()) {
            Ok(pair) => pair,
            Err(err) => return Err((err, self)),
        };

        #[allow(clippy::cast_possible_truncation)]
        Ok(IoSlice {
            buf: self,
            offset: start as u32,
            sub_len: (end - start) as u32,
        })
    }

    /// Views a writable sub-range within `0..capacity()` for positioned receive/read DMA while moving
    /// full buffer ownership into the returned [`IoSliceMut`].
    pub fn slice_mut<R: RangeBounds<usize>>(
        self,
        range: R,
    ) -> Result<IoSliceMut<'pool>, (IoBufRangeError, Self)> {
        let (start, end) = match resolve_bounds(range, self.capacity()) {
            Ok(pair) => pair,
            Err(err) => return Err((err, self)),
        };

        #[allow(clippy::cast_possible_truncation)]
        Ok(IoSliceMut {
            buf: self,
            offset: start as u32,
            sub_cap: (end - start) as u32,
        })
    }

    /// Converts this `!Send` buffer into a `Send` [`ForeignIoBuf`] tagged with `origin` shard,
    /// enabling zero-copy cross-shard SPSC transfer with guaranteed home-pool return on `Drop`.
    #[must_use]
    #[inline]
    pub fn into_foreign(self, origin: ShardId) -> ForeignIoBuf<'pool> {
        let manual = ManuallyDrop::new(self);
        let _ = manual
            .pool
            .in_flight_foreign
            .fetch_add(1, Ordering::Relaxed);
        ForeignIoBuf {
            pool: manual.pool,
            meta: (manual.meta & 0x0000_FFFF_FFFF_FFFF) | (u64::from(origin.as_u16()) << 48),
        }
    }
}

impl Deref for IoBuf<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for IoBuf<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl Drop for IoBuf<'_> {
    #[inline]
    fn drop(&mut self) {
        self.pool.return_local(self.buf_index());
    }
}

/// Owned read-only DMA window over a sub-slice `[offset .. offset + sub_len]` of an [`IoBuf`].
#[derive(Debug)]
pub struct IoSlice<'pool> {
    buf: IoBuf<'pool>,
    offset: u32,
    sub_len: u32,
}

impl<'pool> IoSlice<'pool> {
    #[must_use]
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset as usize
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.sub_len as usize
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.sub_len == 0
    }

    #[must_use]
    #[inline]
    pub const fn buf_index(&self) -> u16 {
        self.buf.buf_index()
    }

    #[must_use]
    #[inline]
    pub fn addr(&self) -> usize {
        self.as_ptr().addr()
    }

    #[must_use]
    #[inline]
    pub const fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr().wrapping_add(self.offset as usize)
    }

    #[must_use]
    #[inline]
    pub const fn as_slice(&self) -> &[u8] {
        self.buf
            .as_slice()
            .split_at(self.offset as usize)
            .1
            .split_at(self.sub_len as usize)
            .0
    }

    /// Unwraps this window and returns the full underlying [`IoBuf`] with all bytes intact.
    #[must_use]
    #[inline]
    pub fn into_inner(self) -> IoBuf<'pool> {
        self.buf
    }
}

/// Owned writable DMA window over `[offset .. offset + sub_cap]` of an [`IoBuf`].
#[derive(Debug)]
pub struct IoSliceMut<'pool> {
    buf: IoBuf<'pool>,
    offset: u32,
    sub_cap: u32,
}

impl<'pool> IoSliceMut<'pool> {
    #[must_use]
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset as usize
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.sub_cap as usize
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.sub_cap == 0
    }

    #[must_use]
    #[inline]
    pub const fn buf_index(&self) -> u16 {
        self.buf.buf_index()
    }

    #[must_use]
    #[inline]
    pub fn addr(&self) -> usize {
        self.as_ptr().addr()
    }

    #[must_use]
    #[inline]
    pub const fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr().wrapping_add(self.offset as usize)
    }

    #[must_use]
    #[inline]
    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.buf.as_mut_ptr().wrapping_add(self.offset as usize)
    }

    #[must_use]
    #[inline]
    pub const fn as_uninit_slice_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        let offset = self.offset as usize;
        let sub_cap = self.sub_cap as usize;
        self.buf
            .as_uninit_full_mut()
            .split_at_mut(offset)
            .1
            .split_at_mut(sub_cap)
            .0
    }

    /// Unwraps this window and returns the full underlying [`IoBuf`].
    #[must_use]
    #[inline]
    pub fn into_inner(self) -> IoBuf<'pool> {
        self.buf
    }

    /// Copies up to `self.capacity()` bytes from `src` into this window, initializes any gap before
    /// `self.offset()` if needed, updates the underlying buffer length, and returns `(written, buf)`.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn write_from_slice(mut self, src: &[u8]) -> (usize, IoBuf<'pool>) {
        let offset = self.offset as usize;
        if offset > self.buf.len() {
            let _ = self.buf.resize_zeroed(offset);
        }

        let uninit = self.as_uninit_slice_mut();
        let n = carbyne_sys::mem::copy_bytes_to_uninit(uninit, src).len();
        let end = offset.wrapping_add(n);
        if end > self.buf.len() {
            self.buf.set_len_u32(end as u32);
        }

        (n, self.buf)
    }

    /// Zero-initializes up to `max_len` bytes in this window, invokes `fill`, and commits the
    /// resulting initialized prefix into `Ok(IoBuf)` when `written > 0` (preserving `Err(self)` on `0`).
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn fill_zeroed_with<R, F>(
        mut self,
        max_len: usize,
        fill: F,
    ) -> (R, Result<IoBuf<'pool>, Self>)
    where
        F: FnOnce(&mut [u8]) -> (usize, R),
    {
        let target = max_len.min(self.capacity());
        let (written, out) = if let Some(dst_uninit) = self.as_uninit_slice_mut().get_mut(..target)
        {
            let dst_init = carbyne_sys::mem::fill_uninit(dst_uninit, 0);
            fill(dst_init)
        } else {
            fill(&mut [])
        };

        let n = written.min(target);
        if n > 0 {
            let offset = self.offset as usize;
            if offset > self.buf.len() {
                let _ = self.buf.resize_zeroed(offset);
            }

            let end = offset.wrapping_add(n);
            if end > self.buf.len() {
                self.buf.set_len_u32(end as u32);
            }

            (out, Ok(self.buf))
        } else {
            (out, Err(self))
        }
    }

    /// Marks `[0 .. offset + bytes_read]` initialized (assuming `[0..offset]` was already initialized)
    /// and returns the full [`IoBuf`].
    ///
    /// # Safety
    ///
    /// `bytes_read <= self.capacity()`, `[0..self.offset()]` must already be initialized (`self.offset() <= buf.len()`),
    /// and `[self.offset() .. self.offset() + bytes_read]` must have been initialized by DMA.
    #[must_use]
    #[inline]
    #[allow(unsafe_code, clippy::cast_possible_truncation)]
    pub unsafe fn finish_read(mut self, bytes_read: usize) -> IoBuf<'pool> {
        let end = (self.offset as usize).wrapping_add(bytes_read);
        debug_assert!(end <= self.buf.capacity());
        if end > self.buf.len() {
            self.buf.set_len_u32(end as u32);
        }

        self.buf
    }
}

/// Cross-shard `Send` wrapper for a zero-copy [`IoBuf`] leased on `origin` shard (`seastar::foreign_ptr` analog).
///
/// Occupies 16 bytes on 64-bit (`Option<ForeignIoBuf>` is also 16 bytes).
/// If returned to its home shard, [`Self::try_reclaim_into_pool`] unwraps back into a zero-atomic
/// [`IoBuf`] in `O(1)`. If dropped on any shard or OS thread, `Drop` publishes its `buf_index`
/// to `origin`'s wait-free 64-way atomic return bitset so `origin`'s non-atomic freelist is
/// never touched off-thread.
#[repr(C)]
pub struct ForeignIoBuf<'pool> {
    pool: &'pool IoPoolInner<'pool>,
    meta: u64,
}

const _: () = {
    assert!(size_of::<ForeignIoBuf<'static>>() == 16);
    assert!(size_of::<Option<ForeignIoBuf<'static>>>() == 16);
};

// SAFETY: `ForeignIoBuf` uniquely owns `[slot_ptr..slot_ptr + capacity]` and never accesses non-atomic
// `Cell` fields on `pool` unless `try_reclaim_into_pool` proves ownership via `!Sync` `&IoPool`.
// Off-shard `Drop` uses only `AtomicU64::fetch_or(Release)` and `AtomicBool::store(Release)`.
#[allow(unsafe_code)]
unsafe impl Send for ForeignIoBuf<'_> {}

// SAFETY: `&ForeignIoBuf` exposes only shared `&[u8]` reads and immutable metadata.
#[allow(unsafe_code)]
unsafe impl Sync for ForeignIoBuf<'_> {}

impl fmt::Debug for ForeignIoBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForeignIoBuf")
            .field("origin", &self.origin())
            .field("buf_index", &self.buf_index())
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl<'pool> ForeignIoBuf<'pool> {
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn len_u32(&self) -> u32 {
        self.meta as u32
    }

    #[inline]
    const fn set_len_u32(&mut self, new_len: u32) {
        self.meta = (self.meta & !0xFFFF_FFFFu64) | (new_len as u64);
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn origin(&self) -> ShardId {
        ShardId::new((self.meta >> 48) as u16)
    }

    #[must_use]
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn buf_index(&self) -> u16 {
        (self.meta >> 32) as u16
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len_u32() as usize
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len_u32() == 0
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.pool.buf_size as usize
    }

    /// Raw const pointer to byte `0` of the buffer (for zero-copy transmit SQE setup).
    #[must_use]
    #[inline]
    pub const fn as_ptr(&self) -> *const u8 {
        self.pool.slot_ptr(self.buf_index()).as_ptr().cast_const()
    }

    /// Raw mutable pointer to byte `0` of the buffer.
    #[must_use]
    #[inline]
    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.pool.slot_ptr(self.buf_index()).as_ptr()
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_slice(&self) -> &[u8] {
        // SAFETY: `[0..self.len()]` is initialized and owned by `self`.
        unsafe { slice::from_raw_parts(self.as_ptr(), self.len()) }
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `[0..self.len()]` is initialized and uniquely owned by `&mut self`.
        unsafe { slice::from_raw_parts_mut(self.as_mut_ptr(), self.len()) }
    }

    #[inline]
    #[allow(unsafe_code)]
    const fn as_uninit_full_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        // SAFETY: `&mut self` uniquely owns `self.capacity()` writable bytes at `self.as_mut_ptr()`.
        unsafe {
            slice::from_raw_parts_mut(self.as_mut_ptr().cast::<MaybeUninit<u8>>(), self.capacity())
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn put_slice(&mut self, src: &[u8]) -> Result<(), CapError> {
        let cur = self.len_u32();
        let rem = (self.pool.buf_size.wrapping_sub(cur)) as usize;
        if src.len() > rem {
            return Err(CapError);
        }

        if !src.is_empty() {
            let spare = self.as_uninit_full_mut().split_at_mut(cur as usize).1;
            let _ = carbyne_sys::mem::copy_bytes_to_uninit(spare, src);
            self.set_len_u32(cur.wrapping_add(src.len() as u32));
        }

        Ok(())
    }

    #[inline]
    pub const fn clear(&mut self) {
        self.set_len_u32(0);
    }

    /// Reclaims this buffer directly into its verified home [`IoPool`] (`0` SPSC hops, `100%` pool-identity & thread-affinity checked via `!Sync` `&IoPool`).
    pub fn try_reclaim_into_pool(
        self,
        home_pool: &'pool IoPool<'pool>,
    ) -> Result<IoBuf<'pool>, Self> {
        if self.pool.owner_id != home_pool.inner.owner_id {
            return Err(self);
        }

        let manual = ManuallyDrop::new(self);
        let _ = manual
            .pool
            .in_flight_foreign
            .fetch_sub(1, Ordering::Relaxed);
        Ok(IoBuf {
            pool: manual.pool,
            meta: manual.meta & 0x0000_FFFF_FFFF_FFFF,
            _not_send: PhantomData,
        })
    }
}

impl Deref for ForeignIoBuf<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for ForeignIoBuf<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl Drop for ForeignIoBuf<'_> {
    #[inline]
    fn drop(&mut self) {
        self.pool.return_from_foreign(self.buf_index());
    }
}

// ============================================================================
// Generic Typed `ForeignPool<'a, T>` & `ForeignLease<'pool, T>`
// ============================================================================

struct ForeignPoolInner<'a, T> {
    slots_base: NonNull<u8>,
    free_indices: &'a [Cell<u32>],
    free_top: Cell<u32>,
    bump_next: Cell<u32>,
    returned_words: &'a [AtomicU64],
    has_returned: AtomicBool,
    in_flight_foreign: AtomicU32,
    slot_stride: usize,
    capacity: u32,
    owner_id: u64,
    _lifetime: PhantomData<&'a ()>,
    _marker: PhantomData<UnsafeCell<T>>,
}

// SAFETY: Moving `ForeignPoolInner<'a, T>` requires exclusive ownership of `ForeignPool` before any leases exist.
#[allow(unsafe_code)]
unsafe impl<T: Send> Send for ForeignPoolInner<'_, T> {}

impl<T> ForeignPoolInner<'_, T> {
    #[inline]
    #[allow(unsafe_code)]
    const fn slot_ptr(&self, idx: u32) -> NonNull<T> {
        if size_of::<T>() == 0 {
            return self.slots_base.cast::<T>();
        }

        let off = (idx as usize).wrapping_mul(self.slot_stride);
        // SAFETY: `idx < capacity` inside `slots_base`, aligned to `T`.
        unsafe { self.slots_base.add(off) }.cast::<T>()
    }

    #[inline]
    fn return_raw_local(&self, idx: u32, raw_ptr: NonNull<T>) {
        #[cfg(miri)]
        if size_of::<T>() > 0 {
            // SAFETY: `T` was already dropped and `raw_ptr` is uniquely owned.
            #[allow(unsafe_code)]
            unsafe {
                carbyne_sys::os::mem::miri_mark_uninit(
                    raw_ptr.as_ptr().cast::<u8>(),
                    size_of::<T>(),
                );
            }
        }

        #[cfg(not(miri))]
        {
            let _ = raw_ptr;
        }

        let top = self.free_top.get();
        if let Some(cell) = self.free_indices.get(top as usize) {
            cell.set(idx);
            self.free_top.set(top.wrapping_add(1));
        }
    }

    #[inline]
    fn return_raw_from_foreign(&self, idx: u32) {
        let wi = (idx >> 6) as usize;
        let bit = 1u64 << (idx & 63);
        if let Some(word) = self.returned_words.get(wi) {
            let _ = word.fetch_or(bit, Ordering::Release);
            self.has_returned.store(true, Ordering::Release);
        }
    }

    #[inline]
    fn reap_foreign(&self) -> usize {
        if !self.has_returned.load(Ordering::Acquire) {
            return 0;
        }

        self.reap_foreign_slow()
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::cast_possible_truncation)]
    fn reap_foreign_slow(&self) -> usize {
        if !self.has_returned.swap(false, Ordering::Acquire) {
            return 0;
        }

        let mut reaped = 0u32;
        let mut top = self.free_top.get();

        for (wi, word_cell) in self.returned_words.iter().enumerate() {
            if word_cell.load(Ordering::Relaxed) == 0 {
                continue;
            }

            let mut bits = word_cell.swap(0, Ordering::Acquire);
            let word_base = (wi << 6) as u32;
            while bits != 0 {
                let tz = bits.trailing_zeros();
                bits &= bits - 1;
                let idx = word_base | tz;
                let ptr = self.slot_ptr(idx);

                #[cfg(miri)]
                if size_of::<T>() > 0 {
                    // SAFETY: Foreign dropper already executed `drop_in_place` before `fetch_or(Release)`.
                    #[allow(unsafe_code)]
                    unsafe {
                        carbyne_sys::os::mem::miri_mark_uninit(
                            ptr.as_ptr().cast::<u8>(),
                            size_of::<T>(),
                        );
                    }
                }

                #[cfg(not(miri))]
                {
                    let _ = ptr;
                }

                if let Some(cell) = self.free_indices.get(top as usize) {
                    cell.set(idx);
                    top = top.wrapping_add(1);
                    reaped = reaped.wrapping_add(1);
                }
            }
        }

        if reaped > 0 {
            self.free_top.set(top);
            let _ = self.in_flight_foreign.fetch_sub(reaped, Ordering::Relaxed);
        }

        reaped as usize
    }
}

/// Typed shard-local object pool supporting zero-copy cross-shard [`ForeignLease<T>`] handoff.
pub struct ForeignPool<'a, T> {
    inner: ForeignPoolInner<'a, T>,
}

impl<T> fmt::Debug for ForeignPool<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForeignPool")
            .field("capacity", &self.capacity())
            .field("available", &self.available())
            .field("in_use", &self.in_use())
            .field("foreign_in_flight", &self.foreign_in_flight())
            .finish()
    }
}

impl<'a, T> ForeignPool<'a, T> {
    pub fn new_in(
        arena: &mut Arena<'a>,
        capacity: u32,
        requested_align: Align,
    ) -> Result<Self, AllocError> {
        let eff_align = Align::of::<T>().max(requested_align);
        if eff_align > arena.base_alignment() {
            return Err(AllocError::AlignmentExceedsBase);
        }

        let cap = capacity as usize;
        let slot_stride = if size_of::<T>() == 0 {
            0
        } else {
            let mask = eff_align.as_usize() - 1;
            size_of::<T>()
                .checked_add(mask)
                .map(|s| s & !mask)
                .ok_or(AllocError::LayoutOverflow)?
        };

        let slab_bytes = cap
            .checked_mul(slot_stride)
            .ok_or(AllocError::LayoutOverflow)?;
        if slab_bytes > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        let free_bytes = cap
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;
        let word_count = cap.div_ceil(64);
        let word_bytes = word_count
            .checked_mul(size_of::<AtomicU64>())
            .ok_or(AllocError::LayoutOverflow)?;

        arena.ensure_chunks_fit(&[
            (slab_bytes, eff_align),
            (free_bytes, Align::of::<u32>()),
            (word_bytes, Align::of::<AtomicU64>()),
        ])?;

        let slots_base = if slab_bytes == 0 {
            NonNull::without_provenance(eff_align.as_non_zero())
        } else {
            let (raw, _) = arena.split_raw(slab_bytes, eff_align)?;
            NonNull::from_mut(raw).cast::<u8>()
        };

        let raw_free = arena.alloc_zeroed::<u32>(cap)?;
        let free_indices = Cell::from_mut(raw_free).as_slice_of_cells();

        let returned_words = arena.alloc_zeroed::<AtomicU64>(word_count)?;

        Ok(Self {
            inner: ForeignPoolInner {
                slots_base,
                free_indices,
                free_top: Cell::new(0),
                bump_next: Cell::new(0),
                returned_words,
                has_returned: AtomicBool::new(false),
                in_flight_foreign: AtomicU32::new(0),
                slot_stride,
                capacity,
                owner_id: next_pool_owner_id(),
                _lifetime: PhantomData,
                _marker: PhantomData,
            },
        })
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.inner.capacity as usize
    }

    #[inline]
    pub fn reap_foreign(&self) -> usize {
        self.inner.reap_foreign()
    }

    #[must_use]
    #[inline]
    pub fn available(&self) -> usize {
        let _ = self.inner.reap_foreign();
        let stack = self.inner.free_top.get() as usize;
        let unbumped = self.inner.capacity.wrapping_sub(self.inner.bump_next.get()) as usize;
        stack.wrapping_add(unbumped)
    }

    #[must_use]
    #[inline]
    pub fn in_use(&self) -> usize {
        self.capacity().wrapping_sub(self.available())
    }

    #[must_use]
    #[inline]
    pub fn foreign_in_flight(&self) -> usize {
        let _ = self.inner.reap_foreign();
        self.inner.in_flight_foreign.load(Ordering::Acquire) as usize
    }

    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub fn acquire_one(&self, value: T) -> Option<ForeignLocalLease<'_, T>> {
        let idx = self.acquire_slot_index()?;
        let ptr = self.inner.slot_ptr(idx);
        if size_of::<T>() == 0 {
            mem::forget(value);
        } else {
            // SAFETY: `ptr` is uniquely owned and aligned to `T`.
            unsafe {
                ptr::write(ptr.as_ptr(), value);
            }
        }

        Some(ForeignLocalLease {
            pool: &self.inner,
            ptr,
            slot_index: idx,
        })
    }

    #[inline]
    fn acquire_slot_index(&self) -> Option<u32> {
        let top = self.inner.free_top.get();
        if top != 0 {
            let new_top = top.wrapping_sub(1);
            if let Some(cell) = self.inner.free_indices.get(new_top as usize) {
                self.inner.free_top.set(new_top);
                return Some(cell.get());
            }
        }

        let next = self.inner.bump_next.get();
        if next < self.inner.capacity {
            self.inner.bump_next.set(next.wrapping_add(1));
            return Some(next);
        }

        if self.inner.reap_foreign() > 0 {
            let top2 = self.inner.free_top.get();
            if top2 != 0 {
                let new_top = top2.wrapping_sub(1);
                if let Some(cell) = self.inner.free_indices.get(new_top as usize) {
                    self.inner.free_top.set(new_top);
                    return Some(cell.get());
                }
            }
        }

        None
    }
}

/// `!Send` shard-local lease from a [`ForeignPool`], convertible into a `Send` [`ForeignLease`].
pub struct ForeignLocalLease<'pool, T> {
    pool: &'pool ForeignPoolInner<'pool, T>,
    ptr: NonNull<T>,
    slot_index: u32,
}

impl<T: fmt::Debug> fmt::Debug for ForeignLocalLease<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<'pool, T> ForeignLocalLease<'pool, T> {
    #[must_use]
    #[inline]
    pub const fn slot_index(&self) -> u32 {
        self.slot_index
    }

    /// Converts this local lease into a cross-shard `Send` [`ForeignLease`] tagged with `origin`.
    #[must_use]
    #[inline]
    pub fn into_foreign(self, origin: ShardId) -> ForeignLease<'pool, T>
    where
        T: Send,
    {
        let manual = ManuallyDrop::new(self);
        let _ = manual
            .pool
            .in_flight_foreign
            .fetch_add(1, Ordering::Relaxed);
        ForeignLease {
            pool: manual.pool,
            ptr: manual.ptr,
            slot_index: manual.slot_index,
            origin,
        }
    }
}

impl<T> Deref for ForeignLocalLease<'_, T> {
    type Target = T;

    #[inline]
    #[allow(unsafe_code)]
    fn deref(&self) -> &T {
        // SAFETY: `self` uniquely owns an initialized `T` at `self.ptr`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> DerefMut for ForeignLocalLease<'_, T> {
    #[inline]
    #[allow(unsafe_code)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: `&mut self` uniquely owns mutable access to `T` at `self.ptr`.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> Drop for ForeignLocalLease<'_, T> {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        struct ReturnGuard<'a, T> {
            pool: &'a ForeignPoolInner<'a, T>,
            idx: u32,
            ptr: NonNull<T>,
        }

        impl<T> Drop for ReturnGuard<'_, T> {
            #[inline]
            fn drop(&mut self) {
                self.pool.return_raw_local(self.idx, self.ptr);
            }
        }

        let _guard = ReturnGuard {
            pool: self.pool,
            idx: self.slot_index,
            ptr: self.ptr,
        };

        if mem::needs_drop::<T>() {
            // SAFETY: `self` uniquely owns an initialized `T` at `self.ptr`.
            unsafe {
                ptr::drop_in_place(self.ptr.as_ptr());
            }
        }
    }
}

/// Cross-shard `Send` lease to a typed `T` allocated on `origin` shard (`seastar::foreign_ptr<T>`).
///
/// Dropping on a foreign shard runs `T`'s destructor locally with exclusive ownership and then
/// publishes `slot_index` via `Release` to `origin`'s wait-free return bitset.
pub struct ForeignLease<'pool, T> {
    pool: &'pool ForeignPoolInner<'pool, T>,
    ptr: NonNull<T>,
    slot_index: u32,
    origin: ShardId,
}

// SAFETY: `ForeignLease<T>` uniquely owns `T` (`T: Send`) and never touches non-atomic `Cell`s
// on `pool` unless returned on `origin`; off-shard `Drop` uses only `Release` atomics.
#[allow(unsafe_code)]
unsafe impl<T: Send> Send for ForeignLease<'_, T> {}

// SAFETY: Shared `&ForeignLease<T>` only exposes `&T`, safe across threads when `T: Sync`.
#[allow(unsafe_code)]
unsafe impl<T: Sync> Sync for ForeignLease<'_, T> {}

impl<T: fmt::Debug> fmt::Debug for ForeignLease<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForeignLease")
            .field("origin", &self.origin)
            .field("slot_index", &self.slot_index)
            .field("value", &**self)
            .finish()
    }
}

impl<'pool, T> ForeignLease<'pool, T> {
    #[must_use]
    #[inline]
    pub const fn origin(&self) -> ShardId {
        self.origin
    }

    #[must_use]
    #[inline]
    pub const fn slot_index(&self) -> u32 {
        self.slot_index
    }

    /// Reclaims this handle directly into its verified home [`ForeignPool`] (`!Sync` thread-affinity checked).
    pub fn try_reclaim_into_pool(
        self,
        home_pool: &'pool ForeignPool<'pool, T>,
    ) -> Result<ForeignLocalLease<'pool, T>, Self> {
        if self.pool.owner_id != home_pool.inner.owner_id {
            return Err(self);
        }

        let manual = ManuallyDrop::new(self);
        let _ = manual
            .pool
            .in_flight_foreign
            .fetch_sub(1, Ordering::Relaxed);
        Ok(ForeignLocalLease {
            pool: manual.pool,
            ptr: manual.ptr,
            slot_index: manual.slot_index,
        })
    }
}

impl<T> Deref for ForeignLease<'_, T> {
    type Target = T;

    #[inline]
    #[allow(unsafe_code)]
    fn deref(&self) -> &T {
        // SAFETY: `self` uniquely owns an initialized `T` at `self.ptr`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> DerefMut for ForeignLease<'_, T> {
    #[inline]
    #[allow(unsafe_code)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: `&mut self` uniquely owns mutable access to `T` at `self.ptr`.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> Drop for ForeignLease<'_, T> {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        struct ForeignReturnGuard<'a, T> {
            pool: &'a ForeignPoolInner<'a, T>,
            idx: u32,
        }

        impl<T> Drop for ForeignReturnGuard<'_, T> {
            #[inline]
            fn drop(&mut self) {
                self.pool.return_raw_from_foreign(self.idx);
            }
        }

        let _guard = ForeignReturnGuard {
            pool: self.pool,
            idx: self.slot_index,
        };

        if mem::needs_drop::<T>() {
            // SAFETY: `self` uniquely owns `T` prior to `return_raw_from_foreign(Release)`.
            unsafe {
                ptr::drop_in_place(self.ptr.as_ptr());
            }
        }
    }
}

#[inline]
fn resolve_bounds<R: RangeBounds<usize>>(
    range: R,
    limit: usize,
) -> Result<(usize, usize), IoBufRangeError> {
    let start = match range.start_bound() {
        Bound::Included(&s) => s,
        Bound::Excluded(&s) => s.checked_add(1).ok_or(IoBufRangeError::OutOfBounds)?,
        Bound::Unbounded => 0,
    };

    let end = match range.end_bound() {
        Bound::Included(&e) => e.checked_add(1).ok_or(IoBufRangeError::OutOfBounds)?,
        Bound::Excluded(&e) => e,
        Bound::Unbounded => limit,
    };

    if end > limit {
        return Err(IoBufRangeError::OutOfBounds);
    }

    if start > end {
        return Err(IoBufRangeError::InvertedBounds);
    }

    Ok((start, end))
}
