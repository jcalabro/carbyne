use core::fmt;
use core::mem::{self, MaybeUninit};
use core::ptr;
use core::slice;

use super::ledger::{Gauge, Kind, Ledger, Track};
use super::{Align, AllocError, MAX_ALLOC_BYTES, Pool, Zeroable, round_up_pow2};

/// Linear memory partitioner and batch slice allocator over a contiguous `'a` backing span.
///
/// Allocations permanently split off disjoint sub-slices tied to lifetime `'a`, so callers can
/// hold arbitrarily many non-aliasing slices, sub-arenas, [`Scratch`]es, and [`Pool`]s alive
/// simultaneously without interior mutability or atomic synchronization.
pub struct Arena<'a> {
    rest: &'a mut [MaybeUninit<u8>],
    base_align: Align,
    is_virgin_zeroed: bool,
    track: Track<'a>,
}

impl fmt::Debug for Arena<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Arena")
            .field("remaining", &self.rest.len())
            .field("base_align", &self.base_align)
            .field("is_virgin_zeroed", &self.is_virgin_zeroed)
            .finish()
    }
}

impl<'a> Arena<'a> {
    /// Creates an empty zero-capacity arena aligned to `base_align`.
    #[must_use]
    #[inline]
    pub const fn empty(base_align: Align) -> Self {
        Self {
            rest: &mut [],
            base_align,
            is_virgin_zeroed: true,
            track: Track::NONE,
        }
    }

    #[must_use]
    #[inline]
    pub(crate) const fn from_raw_parts(
        rest: &'a mut [MaybeUninit<u8>],
        base_align: Align,
        is_virgin_zeroed: bool,
        track: Track<'a>,
    ) -> Self {
        Self {
            rest,
            base_align,
            is_virgin_zeroed,
            track,
        }
    }

    /// Arena over caller-owned words. Kani cannot run `mmap`, so harnesses start here. The
    /// words are left as they are: Kani gives fresh memory arbitrary contents, so a read of a
    /// slot nobody wrote shows up as a wrong value. Zeroed allocations do not work on this
    /// arena, because they reach an assembly `memset` that Kani cannot translate.
    #[cfg(kani)]
    #[must_use]
    #[allow(unsafe_code)]
    pub const fn for_kani(words: &'a mut [MaybeUninit<u64>]) -> Self {
        let len = size_of_val(words);
        // SAFETY: Same allocation and byte length, and `MaybeUninit<u8>` accepts any byte.
        let bytes =
            unsafe { slice::from_raw_parts_mut(words.as_mut_ptr().cast::<MaybeUninit<u8>>(), len) };
        Self::from_raw_parts(bytes, Align::of::<u64>(), false)
    }

    /// Unallocated byte capacity remaining in this arena.
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Maximum alignment guaranteed by the underlying [`super::MemoryMap`].
    #[must_use]
    #[inline]
    pub const fn base_alignment(&self) -> Align {
        self.base_align
    }

    /// Returns `true` if the remaining unallocated bytes are guaranteed fresh all-zeros from the OS.
    #[must_use]
    #[inline]
    pub const fn is_virgin_zeroed(&self) -> bool {
        self.is_virgin_zeroed
    }

    /// Carves an independent sub-`Arena<'a>` of `bytes` aligned to `align`.
    /// Leaves `self` unmodified on failure.
    #[inline]
    pub fn split(&mut self, bytes: usize, align: Align) -> Result<Self, AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if bytes == 0 {
            return Ok(Self {
                rest: &mut [],
                base_align: self.base_align,
                is_virgin_zeroed: self.is_virgin_zeroed,
                track: Track::NONE,
            });
        }

        let (chunk, was_zeroed, pad) = self.carve(bytes, align)?;
        let track = self
            .track
            .child(Kind::Arena, chunk.as_ptr().addr(), bytes, pad);
        Ok(Self {
            rest: chunk,
            base_align: self.base_align,
            is_virgin_zeroed: was_zeroed,
            track,
        })
    }

    /// Carves `N` isolated sub-arenas of `bytes_each` bytes (e.g. one per CPU core) in a single
    /// all-or-nothing batch. Leaves `self` unmodified if total capacity is insufficient.
    pub fn split_array<const N: usize>(
        &mut self,
        bytes_each: usize,
        align: Align,
    ) -> Result<[Self; N], AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        let cur_virgin = self.is_virgin_zeroed;
        if N == 0 || bytes_each == 0 {
            return Ok([const { None }; N].map(|_: Option<Self>| Self {
                rest: &mut [],
                base_align: self.base_align,
                is_virgin_zeroed: cur_virgin,
                track: Track::NONE,
            }));
        }

        let align_bytes = align.as_usize();
        let stride = round_up_pow2(bytes_each, align_bytes).ok_or(AllocError::LayoutOverflow)?;
        let init_spans = (N - 1)
            .checked_mul(stride)
            .ok_or(AllocError::LayoutOverflow)?;
        let total_bytes = init_spans
            .checked_add(bytes_each)
            .ok_or(AllocError::LayoutOverflow)?;
        if total_bytes > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        let (mut slab, was_zeroed, lead_pad) = self.carve(total_bytes, align)?;
        let base_align = self.base_align;
        let parent = self.track;

        let mut idx = 0usize;
        Ok([(); N].map(|()| {
            let cur = idx;
            idx += 1;

            // Stride rounding after each element is charged as padding before the next one.
            let pad = if cur == 0 {
                lead_pad
            } else {
                stride - bytes_each
            };

            let whole = mem::take(&mut slab);
            let exact = if cur + 1 < N {
                let (part, rest) = whole.split_at_mut(stride);
                let (exact, _) = part.split_at_mut(bytes_each);
                slab = rest;
                exact
            } else {
                whole
            };

            Self {
                track: parent.child(Kind::Arena, exact.as_ptr().addr(), bytes_each, pad),
                rest: exact,
                base_align,
                is_virgin_zeroed: was_zeroed,
            }
        }))
    }

    /// Carves a dedicated reusable [`Scratch`] arena of `bytes` aligned to `align`.
    #[inline]
    pub fn carve_scratch(&mut self, bytes: usize, align: Align) -> Result<Scratch<'a>, AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if bytes == 0 {
            return Ok(Scratch::from_raw_parts(
                &mut [],
                self.base_align,
                self.is_virgin_zeroed,
                Track::NONE,
            ));
        }

        let (chunk, was_zeroed, pad) = self.carve(bytes, align)?;
        let track = self
            .track
            .child(Kind::Scratch, chunk.as_ptr().addr(), bytes, pad);
        Ok(Scratch::from_raw_parts(
            chunk,
            self.base_align,
            was_zeroed,
            track,
        ))
    }

    /// Carves a fixed-capacity [`Pool`] for `capacity` elements of `T` at `T`'s natural alignment.
    #[inline]
    pub fn carve_pool<T>(&mut self, capacity: u32) -> Result<Pool<'a, T>, AllocError> {
        Pool::new_in(self, capacity, Align::of::<T>())
    }

    /// Carves a fixed-capacity [`Pool`] for `capacity` elements of `T` aligned to at least `slot_align`.
    #[inline]
    pub fn carve_pool_aligned<T>(
        &mut self,
        capacity: u32,
        slot_align: Align,
    ) -> Result<Pool<'a, T>, AllocError> {
        Pool::new_in(self, capacity, slot_align)
    }

    /// Creates a lexical sub-scope over the unallocated remainder of `self`.
    ///
    /// Earlier `'a` allocations from `self` remain live and usable while the checkpoint scope is
    /// active; when the returned `Arena` ends, `self`'s cursor rewinds in zero instructions.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn checkpoint(&mut self) -> Arena<'_> {
        let virgin = self.is_virgin_zeroed;
        self.is_virgin_zeroed = false;

        #[cfg(miri)]
        if !virgin && !self.rest.is_empty() {
            // SAFETY: `&mut self` holds unique mutable ownership over `self.rest`.
            unsafe {
                carbyne_sys::os::mem::miri_mark_uninit(
                    self.rest.as_mut_ptr().cast::<u8>(),
                    self.rest.len(),
                );
            }
        }

        Arena {
            rest: self.rest,
            base_align: self.base_align,
            is_virgin_zeroed: virgin,
            track: self.track.transient(),
        }
    }

    /// Allocates and initializes a single value `T` in this arena.
    #[inline]
    pub fn alloc_val<T>(&mut self, value: T) -> Result<&'a mut T, AllocError> {
        let Some(slot) = self.alloc_uninit::<T>(1)?.first_mut() else {
            return Err(AllocError::OutOfMemory);
        };

        Ok(slot.write(value))
    }

    /// Allocates a single slot for `T` first and constructs the value directly via `init()`.
    #[inline]
    pub fn alloc_val_with<T, F>(&mut self, init: F) -> Result<&'a mut T, AllocError>
    where
        F: FnOnce() -> T,
    {
        let Some(slot) = self.alloc_uninit::<T>(1)?.first_mut() else {
            return Err(AllocError::OutOfMemory);
        };

        Ok(slot.write(init()))
    }

    /// Batch-allocates `count` zero-initialized elements of `T`.
    ///
    /// On virgin startup arenas, skips user-space `memset` completely (`O(1)`).
    #[inline]
    pub fn alloc_zeroed<T: Zeroable>(&mut self, count: usize) -> Result<&'a mut [T], AllocError> {
        self.alloc_zeroed_aligned(count, Align::of::<T>())
    }

    /// Batch-allocates `count` zero-initialized elements of `T` aligned to `max(align_of::<T>(), align)`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn alloc_zeroed_aligned<T: Zeroable>(
        &mut self,
        count: usize,
        align: Align,
    ) -> Result<&'a mut [T], AllocError> {
        let eff_align = Align::of::<T>().max(align);
        if eff_align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if size_of::<T>() == 0 || count == 0 {
            let dangling = ptr::without_provenance_mut::<T>(eff_align.as_usize());
            // SAFETY: Zero total bytes (`size_of::<T>() * count == 0`) and `dangling` is non-null & aligned.
            return Ok(unsafe { slice::from_raw_parts_mut(dangling, count) });
        }

        let byte_len = checked_slice_bytes::<T>(count)?;
        let (raw, was_virgin_zeroed) = self.split_raw(byte_len, eff_align)?;
        if !was_virgin_zeroed {
            let _ = carbyne_sys::mem::fill_uninit(raw, 0);
        }

        let ptr = raw.as_mut_ptr().cast::<T>();
        // SAFETY: `ptr` is aligned to `eff_align >= align_of::<T>()` and `count` elements are zeroed (`T: Zeroable`).
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    /// Batch-allocates `count` copies of `value`.
    #[inline]
    pub fn alloc_copied<T: Copy>(
        &mut self,
        count: usize,
        value: T,
    ) -> Result<&'a mut [T], AllocError> {
        self.alloc_copied_aligned(count, value, Align::of::<T>())
    }

    /// Batch-allocates `count` copies of `value` aligned to `max(align_of::<T>(), align)`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn alloc_copied_aligned<T: Copy>(
        &mut self,
        count: usize,
        value: T,
        align: Align,
    ) -> Result<&'a mut [T], AllocError> {
        let uninit = self.alloc_uninit_aligned::<T>(count, align)?;
        if size_of::<T>() > 0 {
            for slot in uninit.iter_mut() {
                let _ = slot.write(value);
            }
        }

        // SAFETY: All `count` elements in `uninit` were initialized above (or `T` is zero-sized).
        Ok(unsafe { uninit.assume_init_mut() })
    }

    /// Batch-allocates `count` elements initialized by `init(index)`.
    #[inline]
    pub fn alloc_with<T, F>(&mut self, count: usize, init: F) -> Result<&'a mut [T], AllocError>
    where
        F: FnMut(usize) -> T,
    {
        self.alloc_with_aligned(count, Align::of::<T>(), init)
    }

    /// Batch-allocates `count` elements aligned to `max(align_of::<T>(), align)` initialized by `init(index)`.
    pub fn alloc_with_aligned<T, F>(
        &mut self,
        count: usize,
        align: Align,
        init: F,
    ) -> Result<&'a mut [T], AllocError>
    where
        F: FnMut(usize) -> T,
    {
        let uninit = self.alloc_uninit_aligned::<T>(count, align)?;
        Ok(super::init_slice_with(uninit, init))
    }

    /// Batch-allocates `count` uninitialized `MaybeUninit<T>` slots in `O(1)`.
    #[inline]
    pub fn alloc_uninit<T>(
        &mut self,
        count: usize,
    ) -> Result<&'a mut [MaybeUninit<T>], AllocError> {
        self.alloc_uninit_aligned(count, Align::of::<T>())
    }

    /// Batch-allocates `count` uninitialized `MaybeUninit<T>` slots aligned to `max(align_of::<T>(), align)`.
    #[inline]
    #[allow(unsafe_code)]
    pub fn alloc_uninit_aligned<T>(
        &mut self,
        count: usize,
        align: Align,
    ) -> Result<&'a mut [MaybeUninit<T>], AllocError> {
        let eff_align = Align::of::<T>().max(align);
        if eff_align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if size_of::<T>() == 0 || count == 0 {
            let dangling = ptr::without_provenance_mut::<MaybeUninit<T>>(eff_align.as_usize());
            // SAFETY: Zero total bytes (`size_of::<MaybeUninit<T>>() * count == 0`) and aligned `dangling`.
            return Ok(unsafe { slice::from_raw_parts_mut(dangling, count) });
        }

        let byte_len = checked_slice_bytes::<T>(count)?;
        let (raw, _) = self.split_raw(byte_len, eff_align)?;
        let ptr = raw.as_mut_ptr().cast::<MaybeUninit<T>>();

        // SAFETY: `raw` is aligned to `eff_align >= align_of::<MaybeUninit<T>>()` and has `byte_len` bytes.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    /// Splits an aligned `byte_len` raw slice from this arena, returning `(slice, was_virgin_zeroed)`.
    /// Leaves `self` unchanged on `Err`.
    #[inline]
    pub fn split_raw(
        &mut self,
        byte_len: usize,
        align: Align,
    ) -> Result<(&'a mut [MaybeUninit<u8>], bool), AllocError> {
        let (chunk, was_zeroed, pad) = self.carve(byte_len, align)?;
        self.track.alloc(byte_len, pad);
        Ok((chunk, was_zeroed))
    }

    /// Bumps the cursor and returns `(slice, was_virgin_zeroed, alignment_pad)`. Callers decide
    /// whether the bytes are a leaf allocation or a child region in the ledger.
    #[inline]
    pub(crate) fn carve(
        &mut self,
        byte_len: usize,
        align: Align,
    ) -> Result<(&'a mut [MaybeUninit<u8>], bool, usize), AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if byte_len > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        let base_addr = self.rest.as_ptr().addr();
        let pad = base_addr.wrapping_neg() & (align.as_usize() - 1);
        let needed = pad
            .checked_add(byte_len)
            .ok_or(AllocError::LayoutOverflow)?;

        if needed > self.rest.len() {
            return Err(AllocError::OutOfMemory);
        }

        let whole = mem::take(&mut self.rest);
        let (_, after_pad) = whole.split_at_mut(pad);
        let (chunk, tail) = after_pad.split_at_mut(byte_len);
        self.rest = tail;
        self.track.bumped(self.rest.as_ptr().addr());

        Ok((chunk, self.is_virgin_zeroed, pad))
    }

    /// Names this arena's own region in the memory ledger. No-op without `mem-ledger`.
    #[must_use]
    #[inline]
    pub fn tagged(self, tag: &'static str) -> Self {
        self.track.set_tag(tag);
        self
    }

    /// Opens a named ledger section at the current cursor. Allocations and carves that follow
    /// are attributed to it until the next `section` call. No-op without `mem-ledger`.
    #[inline]
    pub fn section(&mut self, tag: &'static str) {
        self.track.section(tag, self.rest.as_ptr().addr());
    }

    /// Registers a ledger gauge for a hand-rolled pool of `capacity` slots of `slot_bytes` that
    /// the caller carves from this arena next. Inert without `mem-ledger`.
    #[must_use]
    #[inline]
    pub fn gauge(&self, tag: &'static str, slot_bytes: usize, capacity: u32) -> Gauge<'a> {
        let cursor = self.rest.as_ptr().addr();
        Gauge::new(self.track.gauge(tag, cursor, slot_bytes, capacity))
    }

    /// Snapshot handle for the ledger of the `MemoryMap` this arena was carved from.
    #[must_use]
    #[inline]
    pub const fn ledger(&self) -> Ledger<'a> {
        self.track.ledger()
    }

    #[must_use]
    #[inline]
    pub(crate) const fn track(&self) -> Track<'a> {
        self.track
    }

    /// Checks whether sequential allocations `chunks` fit in `self` without mutating `self`.
    /// Pre-checks whether all `(byte_len, align)` chunks fit sequentially without mutating `self`.
    pub fn ensure_chunks_fit(&self, chunks: &[(usize, Align)]) -> Result<(), AllocError> {
        let base = self.rest.as_ptr().addr();
        let rem = self.rest.len();
        let mut used = 0usize;

        for &(len, align) in chunks {
            if align > self.base_align {
                return Err(AllocError::AlignmentExceedsBase);
            }

            if len > 0 {
                let pad = base.wrapping_add(used).wrapping_neg() & (align.as_usize() - 1);
                used = used
                    .checked_add(pad)
                    .and_then(|u| u.checked_add(len))
                    .ok_or(AllocError::LayoutOverflow)?;
                if used > MAX_ALLOC_BYTES {
                    return Err(AllocError::LayoutOverflow);
                }

                if used > rem {
                    return Err(AllocError::OutOfMemory);
                }
            }
        }

        Ok(())
    }

    /// Checks whether two sequential allocations `(len1, align1)` followed by `(len2, align2)`
    /// fit in `self` without mutating `self`. Uses relative byte offsets so mappings near the top
    /// of the address space return `OutOfMemory` rather than overflowing `usize::MAX`.
    /// Pre-checks whether two sequential `(len, align)` chunks fit without mutating `self`.
    pub fn ensure_two_chunks_fit(
        &self,
        len1: usize,
        align1: Align,
        len2: usize,
        align2: Align,
    ) -> Result<(), AllocError> {
        self.ensure_chunks_fit(&[(len1, align1), (len2, align2)])
    }
}

/// Reusable scoped scratch arena for temporary per-tick, per-request, or per-batch allocations.
///
/// Unlike [`Arena`], `Scratch` intentionally provides no permanent `'a` allocation methods —
/// callers must enter [`Scratch::scope`], guaranteeing via the borrow checker that temporary
/// allocations can never permanently consume scratch capacity across ticks.
pub struct Scratch<'a> {
    backing: &'a mut [MaybeUninit<u8>],
    base_align: Align,
    virgin_zeroed: bool,
    track: Track<'a>,
}

impl fmt::Debug for Scratch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scratch")
            .field("capacity", &self.backing.len())
            .field("base_align", &self.base_align)
            .finish_non_exhaustive()
    }
}

impl<'a> Scratch<'a> {
    #[must_use]
    #[inline]
    const fn from_raw_parts(
        backing: &'a mut [MaybeUninit<u8>],
        base_align: Align,
        virgin_zeroed: bool,
        track: Track<'a>,
    ) -> Self {
        Self {
            backing,
            base_align,
            virgin_zeroed,
            track,
        }
    }

    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.backing.len()
    }

    #[must_use]
    #[inline]
    pub const fn base_alignment(&self) -> Align {
        self.base_align
    }

    /// Names this scratch region in the memory ledger. No-op without `mem-ledger`.
    #[must_use]
    #[inline]
    pub fn tagged(self, tag: &'static str) -> Self {
        self.track.set_tag(tag);
        self
    }

    /// Starts a fresh allocation scope from byte `0` of this scratch buffer.
    ///
    /// When the returned [`Arena`] drops at the end of the scope, the entire scratch buffer is
    /// immediately reusable in zero instructions.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn scope(&mut self) -> Arena<'_> {
        let virgin = self.virgin_zeroed;
        self.virgin_zeroed = false;

        #[cfg(miri)]
        if !virgin && !self.backing.is_empty() {
            // SAFETY: `&mut self` guarantees exclusive access with zero live borrows from prior scopes.
            unsafe {
                carbyne_sys::os::mem::miri_mark_uninit(
                    self.backing.as_mut_ptr().cast::<u8>(),
                    self.backing.len(),
                );
            }
        }

        Arena::from_raw_parts(
            self.backing,
            self.base_align,
            virgin,
            self.track.transient(),
        )
    }

    /// Scrubs the entire scratch backing buffer with volatile zeros (for wiping secrets after a
    /// sensitive scope) and restores the virgin-zeroed state.
    #[inline]
    pub fn zeroize_all(&mut self) {
        let _ = carbyne_sys::mem::zeroize_uninit(self.backing);
        self.virgin_zeroed = true;
    }
}

#[inline]
const fn checked_slice_bytes<T>(count: usize) -> Result<usize, AllocError> {
    match count.checked_mul(size_of::<T>()) {
        Some(bytes) if bytes <= MAX_ALLOC_BYTES => Ok(bytes),
        _ => Err(AllocError::LayoutOverflow),
    }
}
