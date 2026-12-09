use core::fmt;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::NonNull;
use core::slice;

#[cfg(not(miri))]
use carbyne_sys::ErrorKind;
use carbyne_sys::os::mem;
#[cfg(not(miri))]
use carbyne_sys::os::mem::{MemAdvice, MemProt};
use carbyne_sys::{OsError, ProcessArgs};

use super::ledger::{Ledger, LedgerStore, Track};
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

/// Portable huge-page backing policy for a `MemoryMap`.
///
/// Explicit Linux `MAP_HUGETLB` (`2 MiB` / `1 GiB`) reservations live in
/// `MemoryMap::with_linux_hugetlb` on Linux targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HugePagePolicy {
    /// Use normal kernel page-table behavior without `MADV_HUGEPAGE`.
    None,

    /// Aligns mappings `>= 2 MiB` to `2 MiB` and applies a best-effort transparent huge-page hint
    /// (`MADV_HUGEPAGE` on Linux; documented no-op on Darwin).
    Transparent,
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
    /// pre-faulting, and core-dump exclusion enabled.
    #[must_use]
    pub const fn for_args(args: &ProcessArgs) -> Self {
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
    ledger: LedgerStore,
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

        #[cfg(not(miri))]
        if config.page_size < 65_536 {
            match mem::ensure_page_aligned(config.page_size) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::InvalidInput => {
                    return Err(MapError::InvalidPageSize);
                }
                Err(err) => return Err(MapError::Sys(err)),
            }
        }

        let map_granularity = config.page_size;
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

        let guard_bytes = guard_pages
            .checked_mul(config.page_size)
            .ok_or(MapError::InvalidConfig)?;

        Self::map_platform(usable_len, guard_bytes, base_align, config)
    }

    #[cfg(not(miri))]
    #[allow(dead_code)]
    pub(crate) const fn from_raw_mapped(
        raw_ptr: NonNull<u8>,
        raw_len: usize,
        usable_ptr: NonNull<u8>,
        usable_len: usize,
        page_size: usize,
        base_align: Align,
        has_guard: bool,
    ) -> Self {
        Self {
            raw_ptr,
            raw_len,
            usable_ptr,
            usable_len,
            page_size,
            base_align,
            has_guard,
            virgin_zeroed: false,
            ledger: LedgerStore::EMPTY,
        }
    }

    /// Attaches a ledger to a mapping built by `from_raw_mapped` / `from_miri_mapped`.
    #[allow(dead_code)]
    pub(crate) fn init_ledger(&mut self) -> Result<(), MapError> {
        self.ledger = LedgerStore::new(self.usable_ptr.addr().get(), self.usable_len)
            .map_err(MapError::Sys)?;
        Ok(())
    }

    #[cfg(not(miri))]
    #[allow(dead_code)]
    pub(crate) const fn set_virgin_zeroed(&mut self, virgin: bool) {
        self.virgin_zeroed = virgin;
    }

    #[cfg(miri)]
    #[allow(dead_code)]
    pub(crate) const fn from_miri_mapped(
        usable_ptr: NonNull<u8>,
        usable_len: usize,
        page_size: usize,
        base_align: Align,
        has_guard: bool,
    ) -> Self {
        Self {
            usable_ptr,
            usable_len,
            page_size,
            base_align,
            has_guard,
            virgin_zeroed: true,
            ledger: LedgerStore::EMPTY,
        }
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
                mem::miri_mark_uninit(self.usable_ptr.as_ptr(), self.usable_len);
            }
        }

        let ptr = self.usable_ptr.as_ptr().cast::<MaybeUninit<u8>>();

        // SAFETY: `[usable_ptr..usable_ptr + usable_len]` is readable, writable, and uniquely
        // borrowed by `&mut self` for `'self`.
        let slice = unsafe { slice::from_raw_parts_mut(ptr, self.usable_len) };

        Arena::from_raw_parts(
            slice,
            self.base_align,
            virgin,
            Track::root(self.ledger.table()),
        )
    }

    /// Snapshot handle for this mapping's memory ledger (inert without `mem-ledger`).
    #[must_use]
    #[inline]
    pub const fn ledger(&self) -> Ledger<'_> {
        Track::root(self.ledger.table()).ledger()
    }

    /// Returns the raw `(usable_ptr, usable_len)` span of this mapping for OS stack/ring setup.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn raw_usable_region(&mut self) -> (NonNull<u8>, usize) {
        #[cfg(miri)]
        let virgin = self.virgin_zeroed;
        self.virgin_zeroed = false;

        #[cfg(miri)]
        if !virgin {
            // SAFETY: `&mut self` guarantees exclusive ownership before a new thread is spawned.
            unsafe {
                mem::miri_mark_uninit(self.usable_ptr.as_ptr(), self.usable_len);
            }
        }

        (self.usable_ptr, self.usable_len)
    }

    /// Explicitly unmaps the region and returns any OS error (`Drop` also unmaps if omitted).
    pub fn unmap(self) -> Result<(), OsError> {
        let mut this = ManuallyDrop::new(self);
        this.unmap_inner()
    }

    #[cfg(not(miri))]
    #[allow(unsafe_code)]
    fn map_platform(
        usable_len: usize,
        guard_bytes: usize,
        base_align: Align,
        config: MapConfig,
    ) -> Result<Self, MapError> {
        struct UnmapGuard {
            ptr: NonNull<u8>,
            len: usize,
        }

        impl Drop for UnmapGuard {
            fn drop(&mut self) {
                // SAFETY: `UnmapGuard` exclusively owns `[ptr..ptr + len]` until disarmed via `forget`.
                let _ = unsafe { mem::unmap(self.ptr, self.len) };
            }
        }

        let target_align = base_align.as_usize();

        let (guard, usable_ptr) = if guard_bytes == 0 && target_align <= 4096 {
            let ptr = mem::reserve(usable_len, MemProt::READ_WRITE).map_err(MapError::Sys)?;
            (
                UnmapGuard {
                    ptr,
                    len: usable_len,
                },
                ptr,
            )
        } else {
            // Over-reserve assuming 4 KiB minimum alignment so `lead_pad + usable_len + guard_bytes`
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

            let raw = mem::reserve(reserve_len, MemProt::NONE).map_err(MapError::Sys)?;
            let guard = UnmapGuard {
                ptr: raw,
                len: reserve_len,
            };

            let raw_addr = raw.as_ptr().addr();
            let aligned_usable = raw_addr
                .checked_add(guard_bytes)
                .and_then(|min_usable| round_up_pow2(min_usable, target_align))
                .ok_or(MapError::InvalidConfig)?;
            let lead_pad = aligned_usable - raw_addr;
            let end_offset = lead_pad
                .checked_add(usable_len)
                .and_then(|n| n.checked_add(guard_bytes));
            if end_offset.is_none_or(|end| end > reserve_len) {
                return Err(MapError::InvalidConfig);
            }

            // SAFETY: `lead_pad + usable_len + guard_bytes <= reserve_len <= MAX_ALLOC_BYTES`.
            let usable = unsafe { raw.add(lead_pad) };

            // SAFETY: `[usable..usable + usable_len]` is page-aligned inside `raw`.
            unsafe { mem::protect(usable, usable_len, MemProt::READ_WRITE) }
                .map_err(MapError::Sys)?;

            (guard, usable)
        };

        if config.huge_pages == HugePagePolicy::Transparent
            && usable_len >= Align::HUGE_2M.as_usize()
        {
            // Best-effort transparent huge-page hint.
            // SAFETY: Hint does not alter memory contents or permissions.
            let _ = unsafe { mem::advise(usable_ptr, usable_len, MemAdvice::TransparentHugePage) };
        }

        if config.exclude_core_dump {
            // Best-effort core-dump exclusion hint.
            // SAFETY: Hint does not alter memory contents or permissions.
            let _ = unsafe { mem::advise(usable_ptr, usable_len, MemAdvice::DontDump) };
        }

        if config.prefault == PrefaultPolicy::PopulateWrite {
            Self::prefault_writable(usable_ptr, usable_len).map_err(MapError::Sys)?;
        }

        if config.lock_in_ram {
            let on_fault = config.prefault == PrefaultPolicy::Lazy;
            // SAFETY: `[usable_ptr..+usable_len]` is an owned writable mapping.
            unsafe { mem::lock(usable_ptr, usable_len, on_fault) }.map_err(MapError::Sys)?;
        }

        let ledger =
            LedgerStore::new(usable_ptr.addr().get(), usable_len).map_err(MapError::Sys)?;
        let raw_ptr = guard.ptr;
        let raw_len = guard.len;
        core::mem::forget(guard);

        Ok(Self {
            raw_ptr,
            raw_len,
            usable_ptr,
            usable_len,
            page_size: config.page_size,
            base_align,
            has_guard: guard_bytes > 0,
            virgin_zeroed: true,
            ledger,
        })
    }

    #[cfg(not(miri))]
    #[allow(unsafe_code)]
    pub(crate) fn prefault_writable(ptr: NonNull<u8>, len: usize) -> Result<(), OsError> {
        loop {
            // Try synchronous kernel pre-faulting (`MADV_POPULATE_WRITE`, Linux 5.14+),
            // retrying automatically if interrupted by a signal.
            // SAFETY: `[ptr..ptr + len]` is an owned writable anonymous mapping.
            match unsafe { mem::advise(ptr, len, MemAdvice::PopulateWrite) } {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::InvalidInput
                            | ErrorKind::Unsupported
                            | ErrorKind::PermissionDenied
                    ) =>
                {
                    // Fallback for Darwin, older Linux kernels, or seccomp filters:
                    // write `0` once per 4 KiB stride so every PTE/PMD is faulted writable.
                    // SAFETY: `[ptr..ptr + len]` is an exclusively owned writable mapping.
                    let pages = unsafe {
                        slice::from_raw_parts_mut(ptr.as_ptr().cast::<MaybeUninit<u8>>(), len)
                    };

                    for page in pages.chunks_mut(4096) {
                        if let Some(first) = page.first_mut() {
                            // SAFETY: Volatile zero-byte write faults page writable without changing zero state.
                            unsafe {
                                core::ptr::write_volatile(first.as_mut_ptr(), 0u8);
                            }
                        }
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
        config: MapConfig,
    ) -> Result<Self, MapError> {
        if guard_bytes > 0 || base_align.as_usize() > 4096 {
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

        let usable_ptr =
            mem::miri_map_zeroed(usable_len, base_align.as_usize()).map_err(MapError::Sys)?;
        let ledger = match LedgerStore::new(usable_ptr.addr().get(), usable_len) {
            Ok(ledger) => ledger,
            Err(err) => {
                // SAFETY: Matches the `miri_map_zeroed` call above; nothing borrows it yet.
                #[allow(unsafe_code)]
                unsafe {
                    mem::miri_unmap(usable_ptr, usable_len, base_align.as_usize());
                }

                return Err(MapError::Sys(err));
            }
        };

        Ok(Self {
            usable_ptr,
            usable_len,
            page_size: config.page_size,
            base_align,
            has_guard: guard_bytes > 0,
            virgin_zeroed: true,
            ledger,
        })
    }

    #[allow(unsafe_code)]
    fn unmap_inner(&mut self) -> Result<(), OsError> {
        self.ledger.release();

        #[cfg(not(miri))]
        {
            // SAFETY: `MemoryMap` owns `[raw_ptr..raw_ptr + raw_len]`, and Rust's borrow checker
            // guarantees all `Arena`/`Scratch`/`Pool`/`Lease` borrows have ended before drop/unmap.
            unsafe { mem::unmap(self.raw_ptr, self.raw_len) }
        }

        #[cfg(miri)]
        {
            // SAFETY: Matches `(usable_ptr, usable_len, base_align)` allocated by `miri_map_zeroed`.
            unsafe {
                mem::miri_unmap(self.usable_ptr, self.usable_len, self.base_align.as_usize());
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
