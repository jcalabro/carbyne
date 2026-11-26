use core::fmt;
use core::mem::{self, MaybeUninit};
use core::ptr;
use core::slice;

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
    #[must_use]
    pub(crate) const fn from_raw_parts(
        rest: &'a mut [MaybeUninit<u8>],
        base_align: Align,
        is_virgin_zeroed: bool,
    ) -> Self {
        Self {
            rest,
            base_align,
            is_virgin_zeroed,
        }
    }

    /// Unallocated byte capacity remaining in this arena.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Maximum alignment guaranteed by the underlying [`super::MemoryMap`].
    #[must_use]
    pub const fn base_alignment(&self) -> Align {
        self.base_align
    }

    /// Returns `true` if the remaining unallocated bytes are guaranteed fresh all-zeros from the OS.
    #[must_use]
    pub const fn is_virgin_zeroed(&self) -> bool {
        self.is_virgin_zeroed
    }

    /// Carves an independent sub-`Arena<'a>` of `bytes` aligned to `align`.
    /// Leaves `self` unmodified on failure.
    pub fn split(&mut self, bytes: usize, align: Align) -> Result<Self, AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if bytes == 0 {
            return Ok(Self {
                rest: &mut [],
                base_align: self.base_align,
                is_virgin_zeroed: self.is_virgin_zeroed,
            });
        }

        let (chunk, was_zeroed) = self.split_raw(bytes, align)?;
        Ok(Self {
            rest: chunk,
            base_align: self.base_align,
            is_virgin_zeroed: was_zeroed,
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

        if N == 0 || bytes_each == 0 {
            return Ok([const { None }; N].map(|_: Option<Self>| Self {
                rest: &mut [],
                base_align: self.base_align,
                is_virgin_zeroed: true,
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

        let (mut slab, was_zeroed) = self.split_raw(total_bytes, align)?;
        let base_align = self.base_align;

        let mut idx = 0usize;
        Ok([(); N].map(|()| {
            let cur = idx;
            idx += 1;

            let whole = mem::take(&mut slab);
            if cur + 1 < N {
                let (part, rest) = whole.split_at_mut(stride);
                let (exact, _) = part.split_at_mut(bytes_each);
                slab = rest;
                Self {
                    rest: exact,
                    base_align,
                    is_virgin_zeroed: was_zeroed,
                }
            } else {
                Self {
                    rest: whole,
                    base_align,
                    is_virgin_zeroed: was_zeroed,
                }
            }
        }))
    }

    /// Carves a dedicated reusable [`Scratch`] arena of `bytes` aligned to `align`.
    pub fn carve_scratch(&mut self, bytes: usize, align: Align) -> Result<Scratch<'a>, AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }

        if bytes == 0 {
            return Ok(Scratch::from_raw_parts(&mut [], self.base_align, true));
        }

        let (chunk, was_zeroed) = self.split_raw(bytes, align)?;
        Ok(Scratch::from_raw_parts(chunk, self.base_align, was_zeroed))
    }

    /// Carves a fixed-capacity [`Pool`] for `capacity` elements of `T` at `T`'s natural alignment.
    pub fn carve_pool<T>(&mut self, capacity: u32) -> Result<Pool<'a, T>, AllocError> {
        Pool::new_in(self, capacity, Align::of::<T>())
    }

    /// Carves a fixed-capacity [`Pool`] for `capacity` elements of `T` aligned to at least `slot_align`.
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
    #[allow(unsafe_code)]
    pub const fn checkpoint(&mut self) -> Arena<'_> {
        self.is_virgin_zeroed = false;

        #[cfg(miri)]
        if !self.rest.is_empty() {
            // SAFETY: `&mut self` holds unique mutable ownership over `self.rest`.
            unsafe {
                crate::sys::miri_mark_uninit(self.rest.as_mut_ptr().cast::<u8>(), self.rest.len());
            }
        }

        Arena {
            rest: self.rest,
            base_align: self.base_align,
            is_virgin_zeroed: false,
        }
    }

    /// Batch-allocates `count` zero-initialized elements of `T`.
    ///
    /// On virgin startup arenas, skips user-space `memset` completely (`O(1)`).
    pub fn alloc_zeroed<T: Zeroable>(&mut self, count: usize) -> Result<&'a mut [T], AllocError> {
        self.alloc_zeroed_aligned(count, Align::of::<T>())
    }

    /// Batch-allocates `count` zero-initialized elements of `T` aligned to `max(align_of::<T>(), align)`.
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
            // SAFETY: `raw` is valid and uniquely owned for `byte_len` bytes.
            unsafe {
                ptr::write_bytes(raw.as_mut_ptr(), 0, byte_len);
            }
        }

        let ptr = raw.as_mut_ptr().cast::<T>();
        // SAFETY: `ptr` is aligned to `eff_align >= align_of::<T>()` and `byte_len` bytes are zeroed (`T: Zeroable`).
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    /// Batch-allocates `count` copies of `value`.
    pub fn alloc_copied<T: Copy>(
        &mut self,
        count: usize,
        value: T,
    ) -> Result<&'a mut [T], AllocError> {
        self.alloc_copied_aligned(count, value, Align::of::<T>())
    }

    /// Batch-allocates `count` copies of `value` aligned to `max(align_of::<T>(), align)`.
    #[allow(unsafe_code)]
    pub fn alloc_copied_aligned<T: Copy>(
        &mut self,
        count: usize,
        value: T,
        align: Align,
    ) -> Result<&'a mut [T], AllocError> {
        let uninit = self.alloc_uninit_aligned::<T>(count, align)?;

        if size_of::<T>() == 1 && count > 0 {
            let byte_ptr = (&raw const value).cast::<u8>();
            // SAFETY: `size_of::<T>() == 1` and `T: Copy` implies a single initialized byte (no padding).
            let fill_byte = unsafe { *byte_ptr };
            // SAFETY: `uninit` covers `count` writable bytes.
            unsafe {
                ptr::write_bytes(uninit.as_mut_ptr().cast::<u8>(), fill_byte, count);
            }
        } else if size_of::<T>() > 0 {
            for slot in &mut *uninit {
                let _ = slot.write(value);
            }
        }

        let ptr = uninit.as_mut_ptr().cast::<T>();
        // SAFETY: All `count` elements in `uninit` have been initialized.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    /// Batch-allocates `count` elements initialized by `init(index)`.
    pub fn alloc_with<T, F>(&mut self, count: usize, init: F) -> Result<&'a mut [T], AllocError>
    where
        F: FnMut(usize) -> T,
    {
        self.alloc_with_aligned(count, Align::of::<T>(), init)
    }

    /// Batch-allocates `count` elements aligned to `max(align_of::<T>(), align)` initialized by `init(index)`.
    #[allow(unsafe_code)]
    pub fn alloc_with_aligned<T, F>(
        &mut self,
        count: usize,
        align: Align,
        mut init: F,
    ) -> Result<&'a mut [T], AllocError>
    where
        F: FnMut(usize) -> T,
    {
        let uninit = self.alloc_uninit_aligned::<T>(count, align)?;

        if size_of::<T>() == 0 {
            for idx in 0..count {
                mem::forget(init(idx));
            }
        } else {
            for (idx, slot) in uninit.iter_mut().enumerate() {
                let _ = slot.write(init(idx));
            }
        }

        let ptr = uninit.as_mut_ptr().cast::<T>();
        // SAFETY: All `count` elements have been initialized.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    /// Batch-allocates `count` uninitialized `MaybeUninit<T>` slots in `O(1)`.
    pub fn alloc_uninit<T>(
        &mut self,
        count: usize,
    ) -> Result<&'a mut [MaybeUninit<T>], AllocError> {
        self.alloc_uninit_aligned(count, Align::of::<T>())
    }

    /// Batch-allocates `count` uninitialized `MaybeUninit<T>` slots aligned to `max(align_of::<T>(), align)`.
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

    /// Internal byte carver used by `Arena` and `Pool`; leaves `self` unchanged on `Err`.
    pub(crate) fn split_raw(
        &mut self,
        byte_len: usize,
        align: Align,
    ) -> Result<(&'a mut [MaybeUninit<u8>], bool), AllocError> {
        if align > self.base_align {
            return Err(AllocError::AlignmentExceedsBase);
        }
        if byte_len > MAX_ALLOC_BYTES {
            return Err(AllocError::LayoutOverflow);
        }

        let base_addr = self.rest.as_ptr().addr();
        let aligned_addr =
            round_up_pow2(base_addr, align.as_usize()).ok_or(AllocError::LayoutOverflow)?;
        let pad = aligned_addr - base_addr;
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

        Ok((chunk, self.is_virgin_zeroed))
    }

    /// Checks whether two sequential allocations `(len1, align1)` followed by `(len2, align2)`
    /// fit in `self` without mutating `self`.
    pub(crate) fn ensure_two_chunks_fit(
        &self,
        len1: usize,
        align1: Align,
        len2: usize,
        align2: Align,
    ) -> Result<(), AllocError> {
        let base = self.rest.as_ptr().addr();
        let rem = self.rest.len();
        let mut cursor = base;

        if len1 > 0 {
            let a1 = round_up_pow2(cursor, align1.as_usize()).ok_or(AllocError::LayoutOverflow)?;
            cursor = a1.checked_add(len1).ok_or(AllocError::LayoutOverflow)?;
        }

        if len2 > 0 {
            let a2 = round_up_pow2(cursor, align2.as_usize()).ok_or(AllocError::LayoutOverflow)?;
            cursor = a2.checked_add(len2).ok_or(AllocError::LayoutOverflow)?;
        }

        if cursor - base > rem {
            return Err(AllocError::OutOfMemory);
        }

        Ok(())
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
    const fn from_raw_parts(
        backing: &'a mut [MaybeUninit<u8>],
        base_align: Align,
        virgin_zeroed: bool,
    ) -> Self {
        Self {
            backing,
            base_align,
            virgin_zeroed,
        }
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.backing.len()
    }

    #[must_use]
    pub const fn base_alignment(&self) -> Align {
        self.base_align
    }

    /// Starts a fresh allocation scope from byte `0` of this scratch buffer.
    ///
    /// When the returned [`Arena`] drops at the end of the scope, the entire scratch buffer is
    /// immediately reusable in zero instructions.
    #[must_use]
    #[allow(unsafe_code)]
    pub const fn scope(&mut self) -> Arena<'_> {
        let virgin = self.virgin_zeroed;
        self.virgin_zeroed = false;

        #[cfg(miri)]
        if !virgin && !self.backing.is_empty() {
            // SAFETY: `&mut self` guarantees exclusive access with zero live borrows from prior scopes.
            unsafe {
                crate::sys::miri_mark_uninit(
                    self.backing.as_mut_ptr().cast::<u8>(),
                    self.backing.len(),
                );
            }
        }

        Arena::from_raw_parts(self.backing, self.base_align, virgin)
    }
}

const fn checked_slice_bytes<T>(count: usize) -> Result<usize, AllocError> {
    match count.checked_mul(size_of::<T>()) {
        Some(bytes) if bytes <= MAX_ALLOC_BYTES => Ok(bytes),
        _ => Err(AllocError::LayoutOverflow),
    }
}
