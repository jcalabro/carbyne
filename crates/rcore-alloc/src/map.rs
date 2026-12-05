use core::fmt;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::NonNull;
use core::slice;

use rcore_sys::{Errno, ProcessArgs};

use super::{Align, Arena, MAX_ALLOC_BYTES, MapError, round_up_pow2};

/// Hardware guard-page policy surrounding a `MemoryMap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardPolicy {
    /// No `PROT_NONE` guard pages.
    None,
    /// Places at least `count` base pages of `PROT_NONE` virtual address space before and after
    /// the usable region (`0` physical RAM cost; faults immediately on underflow/overflow).
    Pages(usize),
}

/// Kernel huge-page backing policy for a `MemoryMap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HugePagePolicy {
    /// Use normal kernel page-table behavior without `MADV_HUGEPAGE` or `MAP_HUGETLB`.
    None,
    /// Aligns mappings `>= 2 MiB` to `2 MiB` and applies best-effort `MADV_HUGEPAGE`.
    Transparent,
    /// Requests dedicated `2 MiB` `hugetlbfs` pages (`MAP_HUGETLB | MAP_HUGE_2MB`).
    Explicit2Mb,
    /// Requests dedicated `1 GiB` `hugetlbfs` pages (`MAP_HUGETLB | MAP_HUGE_1GB`).
    Explicit1Gb,
}

/// Startup page pre-faulting policy for a `MemoryMap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrefaultPolicy {
    /// Synchronously faults all writable PTEs/PMDs at startup (`MADV_POPULATE_WRITE` with
    /// automatic volatile page-stride fallback) so runtime hot paths incur zero page faults.
    PopulateWrite,
    /// Reserves virtual memory without pre-faulting physical frames at startup.
    Lazy,
}

/// Explicit configuration for creating a `MemoryMap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MapConfig {
    pub page_size: usize,
    pub min_align: Align,
    pub guard: GuardPolicy,
    pub huge_pages: HugePagePolicy,
    pub prefault: PrefaultPolicy,
    pub lock_in_ram: bool,
    pub exclude_core_dump: bool,
}

impl MapConfig {
    /// Standard `TigerStyle` production configuration derived from kernel `ProcessArgs`:
    /// `1` hardware guard page on each end, `Transparent` huge pages, eager `PopulateWrite`
    /// pre-faulting, and `MADV_DONTDUMP` enabled.
    #[must_use]
    pub fn for_args(args: &ProcessArgs) -> Self {
        Self::for_page_size(args.page_size())
    }

    #[must_use]
    pub const fn for_page_size(page_size: usize) -> Self {
        Self {
            page_size,
            min_align: Align::BYTE,
            guard: GuardPolicy::Pages(1),
            huge_pages: HugePagePolicy::Transparent,
            prefault: PrefaultPolicy::PopulateWrite,
            lock_in_ram: false,
            exclude_core_dump: true,
        }
    }
}

/// Process-lifetime OS virtual memory reservation.
///
/// `MemoryMap` intentionally exposes no raw slice or byte-indexing methods; callers borrow an
/// [`Arena`] via [`MemoryMap::arena`] and pass sub-arenas, [`super::Scratch`]es, or
/// [`super::Pool`]s into higher-level systems.
pub struct MemoryMap {
    #[cfg(not(miri))]
    raw_ptr: NonNull<u8>,
    #[cfg(not(miri))]
    raw_len: usize,
    usable_ptr: NonNull<u8>,
    usable_len: usize,
    page_size: usize,
    base_align: Align,
    has_guard: bool,
    virgin_zeroed: bool,
}

// SAFETY: `MemoryMap` uniquely owns an anonymous process-wide virtual mapping.
#[allow(unsafe_code)]
unsafe impl Send for MemoryMap {}

// SAFETY: Shared `&MemoryMap` methods only inspect immutable integer metadata.
#[allow(unsafe_code)]
unsafe impl Sync for MemoryMap {}

impl fmt::Debug for MemoryMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryMap")
            .field("capacity", &self.usable_len)
            .field("page_size", &self.page_size)
            .field("alignment", &self.base_align)
            .finish_non_exhaustive()
    }
}

impl MemoryMap {
    /// Maps at least `size` usable bytes using default production settings for `args`.
    pub fn new(size: usize, args: &ProcessArgs) -> Result<Self, MapError> {
        Self::with_config(size, MapConfig::for_args(args))
    }

    /// Maps at least `size` usable bytes according to `config`.
    pub fn with_config(size: usize, config: MapConfig) -> Result<Self, MapError> {
        if size == 0 || size > MAX_ALLOC_BYTES {
            return Err(MapError::InvalidSize);
        }

        if config.page_size < 4096
            || !config.page_size.is_power_of_two()
            || config.page_size > MAX_ALLOC_BYTES
        {
            return Err(MapError::InvalidPageSize);
        }

        #[cfg(all(not(miri), not(target_arch = "x86_64")))]
        if config.page_size < 65_536 {
            match rcore_sys::sys::ensure_os_page_aligned(config.page_size) {
                Ok(()) => {}
                Err(Errno::EINVAL) => return Err(MapError::InvalidPageSize),
                Err(err) => return Err(MapError::Sys(err)),
            }
        }

        let (map_granularity, hugetlb_limit) = match config.huge_pages {
            HugePagePolicy::None | HugePagePolicy::Transparent => (config.page_size, None),
            HugePagePolicy::Explicit2Mb => {
                (Align::HUGE_2M.as_usize(), Some(Align::HUGE_2M.as_usize()))
            }
            HugePagePolicy::Explicit1Gb => {
                (Align::HUGE_1G.as_usize(), Some(Align::HUGE_1G.as_usize()))
            }
        };

        if let Some(limit) = hugetlb_limit
            && config.page_size > limit
        {
            return Err(MapError::InvalidConfig);
        }

        let usable_len = round_up_pow2(size, map_granularity).ok_or(MapError::InvalidSize)?;
        if usable_len > MAX_ALLOC_BYTES {
            return Err(MapError::InvalidSize);
        }

        let mut target_align = config.min_align.as_usize().max(map_granularity);
        if config.huge_pages == HugePagePolicy::Transparent
            && usable_len >= Align::HUGE_2M.as_usize()
        {
            target_align = target_align.max(Align::HUGE_2M.as_usize());
        }

        let base_align = Align::new(target_align).ok_or(MapError::InvalidConfig)?;

        let guard_pages = match config.guard {
            GuardPolicy::None => 0,
            GuardPolicy::Pages(n) => n,
        };

        let is_explicit_hugetlb = hugetlb_limit.is_some();
        if is_explicit_hugetlb && (guard_pages > 0 || target_align > map_granularity) {
            // `hugetlbfs` mappings cannot split `PROT_NONE` base-page guards via `mprotect`
            // or align beyond the kernel hugepage size without wasting physical hugepages.
            return Err(MapError::InvalidConfig);
        }

        let guard_bytes = guard_pages
            .checked_mul(config.page_size)
            .ok_or(MapError::InvalidConfig)?;

        Self::map_platform(
            usable_len,
            guard_bytes,
            base_align,
            is_explicit_hugetlb,
            config,
        )
    }

    /// Total usable byte capacity rounded up to the mapping's page granularity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.usable_len
    }

    /// Base OS page size configured for this mapping.
    #[must_use]
    pub const fn page_size(&self) -> usize {
        self.page_size
    }

    /// Guaranteed alignment of the root usable address (and maximum supported [`Arena`] alignment).
    #[must_use]
    pub const fn alignment(&self) -> Align {
        self.base_align
    }

    /// Returns `true` if this mapping was created with leading and trailing `PROT_NONE` guard pages.
    #[must_use]
    #[inline]
    pub const fn has_guard_pages(&self) -> bool {
        self.has_guard
    }

    /// Borrows the entire mapping mutably and returns the root [`Arena`] allocator.
    ///
    /// Calling `arena()` a second time after an earlier `Arena` (and all slices/pools carved
    /// from it) has ended reuses the mapping safely without OS syscalls.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn arena(&mut self) -> Arena<'_> {
        let virgin = self.virgin_zeroed;
        self.virgin_zeroed = false;

        #[cfg(miri)]
        if !virgin {
            // Poison reused root mapping under Miri so stale reads across root resets fail fast.
            // SAFETY: `&mut self` guarantees exclusive access with zero live borrows.
            unsafe {
                rcore_sys::sys::miri_mark_uninit(self.usable_ptr.as_ptr(), self.usable_len);
            }
        }

        let ptr = self.usable_ptr.as_ptr().cast::<MaybeUninit<u8>>();

        // SAFETY: `[usable_ptr..usable_ptr + usable_len]` is readable, writable, and uniquely
        // borrowed by `&mut self` for `'self`.
        let slice = unsafe { slice::from_raw_parts_mut(ptr, self.usable_len) };

        Arena::from_raw_parts(slice, self.base_align, virgin)
    }

    /// Internal raw `(usable_ptr, usable_len)` accessor for `ThreadStack` so thread stacks and
    /// control blocks derive directly from the root allocation provenance without materializing
    /// an intermediate `&mut [MaybeUninit<u8>]` slice across thread lifetimes.
    #[inline]
    #[allow(unsafe_code)]
    /// Returns the raw `(usable_ptr, usable_len)` span of this mapping for OS stack/ring setup.
    #[must_use]
    pub const fn raw_usable_region(&mut self) -> (NonNull<u8>, usize) {
        #[cfg(miri)]
        let virgin = self.virgin_zeroed;
        self.virgin_zeroed = false;

        #[cfg(miri)]
        if !virgin {
            // SAFETY: `&mut self` guarantees exclusive ownership before a new thread is spawned.
            unsafe {
                rcore_sys::sys::miri_mark_uninit(self.usable_ptr.as_ptr(), self.usable_len);
            }
        }

        (self.usable_ptr, self.usable_len)
    }

    /// Explicitly unmaps the region and returns any OS error (`Drop` also unmaps if omitted).
    pub fn unmap(self) -> Result<(), Errno> {
        let mut this = ManuallyDrop::new(self);
        this.unmap_inner()
    }

    #[cfg(not(miri))]
    #[allow(unsafe_code)]
    fn map_platform(
        usable_len: usize,
        guard_bytes: usize,
        base_align: Align,
        is_explicit_hugetlb: bool,
        config: MapConfig,
    ) -> Result<Self, MapError> {
        use rcore_sys::sys as imp;

        let target_align = base_align.as_usize();

        let (raw_ptr, raw_len, usable_ptr) = if is_explicit_hugetlb {
            let extra = match config.huge_pages {
                HugePagePolicy::Explicit2Mb => imp::MAP_HUGETLB | imp::MAP_HUGE_2MB,
                HugePagePolicy::Explicit1Gb => imp::MAP_HUGETLB | imp::MAP_HUGE_1GB,
                HugePagePolicy::None | HugePagePolicy::Transparent => 0,
            };
            let ptr = imp::mmap_anonymous(usable_len, imp::PROT_READ | imp::PROT_WRITE, extra)
                .map_err(MapError::Sys)?;
            (ptr, usable_len, ptr)
        } else if guard_bytes == 0 && target_align <= 4096 {
            let ptr = imp::mmap_anonymous(usable_len, imp::PROT_READ | imp::PROT_WRITE, 0)
                .map_err(MapError::Sys)?;
            (ptr, usable_len, ptr)
        } else {
            // Linux guarantees at least 4 KiB alignment from `mmap`; over-reserve assuming 4 KiB
            // even when `config.page_size` is larger so `lead_pad + usable_len + guard_bytes`
            // never exceeds `reserve_len`.
            let extra_align = target_align.saturating_sub(4096);
            let total_guards = guard_bytes.checked_mul(2).ok_or(MapError::InvalidConfig)?;
            let reserve_len = usable_len
                .checked_add(total_guards)
                .and_then(|n| n.checked_add(extra_align))
                .ok_or(MapError::InvalidConfig)?;
            if reserve_len > MAX_ALLOC_BYTES {
                return Err(MapError::InvalidConfig);
            }

            let raw = imp::mmap_anonymous(reserve_len, imp::PROT_NONE, 0).map_err(MapError::Sys)?;
            let raw_addr = raw.as_ptr().addr();
            let aligned_usable = raw_addr
                .checked_add(guard_bytes)
                .and_then(|min_usable| round_up_pow2(min_usable, target_align));
            let Some(aligned_usable) = aligned_usable else {
                // SAFETY: `raw` was just mapped for `reserve_len` bytes.
                let _ = unsafe { imp::munmap_region(raw, reserve_len) };
                return Err(MapError::InvalidConfig);
            };
            let lead_pad = aligned_usable - raw_addr;
            let end_offset = lead_pad
                .checked_add(usable_len)
                .and_then(|n| n.checked_add(guard_bytes));
            if end_offset.is_none_or(|end| end > reserve_len) {
                // SAFETY: `raw` was just mapped for `reserve_len` bytes.
                let _ = unsafe { imp::munmap_region(raw, reserve_len) };
                return Err(MapError::InvalidConfig);
            }

            // SAFETY: `lead_pad + usable_len + guard_bytes <= reserve_len <= MAX_ALLOC_BYTES`.
            let usable_raw = unsafe { raw.as_ptr().add(lead_pad) };
            let Some(usable) = NonNull::new(usable_raw) else {
                // SAFETY: `raw` was just mapped for `reserve_len` bytes.
                let _ = unsafe { imp::munmap_region(raw, reserve_len) };
                return Err(MapError::Sys(Errno::ENOMEM));
            };

            // SAFETY: `[usable..usable + usable_len]` is page-aligned inside `raw`.
            let mprot_res = unsafe {
                imp::mprotect_region(usable, usable_len, imp::PROT_READ | imp::PROT_WRITE)
            };
            if let Err(err) = mprot_res {
                // SAFETY: Clean up full reserved VMA before returning error.
                let _ = unsafe { imp::munmap_region(raw, reserve_len) };
                return Err(MapError::Sys(err));
            }

            (raw, reserve_len, usable)
        };

        if config.huge_pages == HugePagePolicy::Transparent
            && usable_len >= Align::HUGE_2M.as_usize()
        {
            // Best-effort: kernels compiled without THP or user-mode emulators may return `EINVAL`.
            // SAFETY: `MADV_HUGEPAGE` only provides a backing-page hint on owned `[usable_ptr..+usable_len]`.
            let _ = unsafe { imp::madvise_region(usable_ptr, usable_len, imp::MADV_HUGEPAGE) };
        }

        if config.exclude_core_dump {
            // Best-effort core-dump exclusion hint.
            // SAFETY: `MADV_DONTDUMP` does not alter memory contents or permissions.
            let _ = unsafe { imp::madvise_region(usable_ptr, usable_len, imp::MADV_DONTDUMP) };
        }

        if config.prefault == PrefaultPolicy::PopulateWrite
            && let Err(err) = Self::prefault_writable(usable_ptr, usable_len)
        {
            // SAFETY: Unmap owned reservation on startup pre-fault failure (e.g. `ENOMEM`).
            let _ = unsafe { imp::munmap_region(raw_ptr, raw_len) };
            return Err(MapError::Sys(err));
        }

        if config.lock_in_ram {
            let on_fault = config.prefault == PrefaultPolicy::Lazy;
            // SAFETY: `[usable_ptr..+usable_len]` is an owned writable mapping.
            let lock_res = unsafe { imp::mlock_region(usable_ptr, usable_len, on_fault) };
            if let Err(err) = lock_res {
                // SAFETY: Unmap owned reservation on `mlock` failure.
                let _ = unsafe { imp::munmap_region(raw_ptr, raw_len) };
                return Err(MapError::Sys(err));
            }
        }

        Ok(Self {
            raw_ptr,
            raw_len,
            usable_ptr,
            usable_len,
            page_size: config.page_size,
            base_align,
            has_guard: guard_bytes > 0,
            virgin_zeroed: true,
        })
    }

    #[cfg(not(miri))]
    #[allow(unsafe_code)]
    fn prefault_writable(ptr: NonNull<u8>, len: usize) -> Result<(), Errno> {
        use rcore_sys::sys as imp;

        loop {
            // Try synchronous kernel pre-faulting (`MADV_POPULATE_WRITE`, Linux 5.14+),
            // retrying automatically if interrupted by a signal (`EINTR`).
            // SAFETY: `[ptr..ptr + len]` is an owned writable anonymous mapping.
            match unsafe { imp::madvise_region(ptr, len, imp::MADV_POPULATE_WRITE) } {
                Ok(()) => return Ok(()),
                Err(Errno::EINTR) => {}
                Err(Errno::EINVAL | Errno::ENOSYS | Errno::EPERM | Errno::EOPNOTSUPP) => {
                    // Fallback for kernels < 5.14, user-mode emulators, or strict seccomp filters:
                    // write `0` once per 4 KiB page (minimum Linux page size) so every PTE/PMD is
                    // faulted writable even if `config.page_size` exceeds the host OS page size.
                    let base = ptr.as_ptr();
                    let mut offset = 0usize;

                    while offset < len {
                        // SAFETY: `offset < len` within `[ptr..ptr + len]`.
                        let page_ptr = unsafe { base.add(offset) };
                        // SAFETY: Volatile zero-byte write faults page writable without changing zero state.
                        unsafe {
                            core::ptr::write_volatile(page_ptr, 0u8);
                        }
                        offset = offset.wrapping_add(4096);
                    }

                    return Ok(());
                }
                Err(hard_err) => return Err(hard_err),
            }
        }
    }

    #[cfg(miri)]
    fn map_platform(
        usable_len: usize,
        guard_bytes: usize,
        base_align: Align,
        is_explicit_hugetlb: bool,
        config: MapConfig,
    ) -> Result<Self, MapError> {
        // Mirror Linux address-space overflow checks identically under Miri.
        if !is_explicit_hugetlb && (guard_bytes > 0 || base_align.as_usize() > 4096) {
            let extra_align = base_align.as_usize().saturating_sub(4096);
            let total_guards = guard_bytes.checked_mul(2).ok_or(MapError::InvalidConfig)?;
            let reserve_len = usable_len
                .checked_add(total_guards)
                .and_then(|n| n.checked_add(extra_align))
                .ok_or(MapError::InvalidConfig)?;
            if reserve_len > MAX_ALLOC_BYTES {
                return Err(MapError::InvalidConfig);
            }
        }

        let usable_ptr = rcore_sys::sys::miri_map_zeroed(usable_len, base_align.as_usize())
            .map_err(MapError::Sys)?;

        Ok(Self {
            usable_ptr,
            usable_len,
            page_size: config.page_size,
            base_align,
            has_guard: guard_bytes > 0,
            virgin_zeroed: true,
        })
    }

    #[allow(unsafe_code)]
    fn unmap_inner(&mut self) -> Result<(), Errno> {
        #[cfg(not(miri))]
        {
            // SAFETY: `MemoryMap` owns `[raw_ptr..raw_ptr + raw_len]`, and Rust's borrow checker
            // guarantees all `Arena`/`Scratch`/`Pool`/`Lease` borrows have ended before drop/unmap.
            unsafe { rcore_sys::sys::munmap_region(self.raw_ptr, self.raw_len) }
        }

        #[cfg(miri)]
        {
            // SAFETY: Matches `(usable_ptr, usable_len, base_align)` allocated by `miri_map_zeroed`.
            unsafe {
                rcore_sys::sys::miri_unmap(
                    self.usable_ptr,
                    self.usable_len,
                    self.base_align.as_usize(),
                );
            }
            Ok(())
        }
    }
}

impl Drop for MemoryMap {
    fn drop(&mut self) {
        let _ = self.unmap_inner();
    }
}
