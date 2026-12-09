//! Platform-specific extensions for `carbyne-alloc` (sole module permitted to carry target `cfg`).

#[cfg(all(target_os = "linux", not(miri)))]
use crate::PrefaultPolicy;
#[cfg(target_os = "linux")]
use crate::{Align, GuardPolicy, MapConfig, MapError, MemoryMap, Zeroable};

// SAFETY: `FutexWord` is `#[repr(transparent)]` over `AtomicU32`, where `0u32` is valid.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
unsafe impl Zeroable for carbyne_sys::os::linux::FutexWord {}

/// Linux-only `MemoryMap` constructors backed by explicit `MAP_HUGETLB` (`2 MiB` / `1 GiB`) pages.
#[cfg(target_os = "linux")]
impl MemoryMap {
    /// Reserves at least `size` bytes backed by explicit Linux `MAP_HUGETLB` pages.
    ///
    /// Rejects non-zero guard pages, `config.min_align` exceeding the huge-page size, or
    /// `config.page_size` exceeding the huge-page size with [`MapError::InvalidConfig`].
    pub fn with_linux_hugetlb(
        size: usize,
        config: MapConfig,
        huge_size: carbyne_sys::os::linux::HugePageSize,
    ) -> Result<Self, MapError> {
        use carbyne_sys::os::linux::HugePageSize;

        if size == 0 || size > crate::MAX_ALLOC_BYTES {
            return Err(MapError::InvalidSize);
        }

        if config.page_size < 4096
            || !config.page_size.is_power_of_two()
            || config.page_size > crate::MAX_ALLOC_BYTES
        {
            return Err(MapError::InvalidPageSize);
        }

        let granularity = match huge_size {
            HugePageSize::Explicit2Mb => Align::HUGE_2M.as_usize(),
            HugePageSize::Explicit1Gb => Align::HUGE_1G.as_usize(),
        };

        if config.page_size > granularity {
            return Err(MapError::InvalidConfig);
        }

        let guard_pages = match config.guard {
            GuardPolicy::None => 0,
            GuardPolicy::Pages(n) => n,
        };

        if guard_pages > 0 || config.min_align.as_usize() > granularity {
            return Err(MapError::InvalidConfig);
        }

        let usable_len = crate::round_up_pow2(size, granularity).ok_or(MapError::InvalidSize)?;
        if usable_len > crate::MAX_ALLOC_BYTES {
            return Err(MapError::InvalidSize);
        }

        let base_align = Align::new(granularity).ok_or(MapError::InvalidConfig)?;

        #[cfg(not(miri))]
        {
            use carbyne_sys::os::mem::{self, MemAdvice, MemProt};

            let ptr =
                carbyne_sys::os::linux::reserve_hugetlb(usable_len, MemProt::READ_WRITE, huge_size)
                    .map_err(MapError::Sys)?;

            let mut map = Self::from_raw_mapped(
                ptr,
                usable_len,
                ptr,
                usable_len,
                config.page_size,
                base_align,
                false,
            );
            map.init_ledger()?;

            if config.exclude_core_dump {
                // SAFETY: `DontDump` does not alter memory contents or permissions.
                #[allow(unsafe_code)]
                let _ = unsafe { mem::advise(ptr, usable_len, MemAdvice::DontDump) };
            }

            if config.prefault == PrefaultPolicy::PopulateWrite {
                Self::prefault_writable(ptr, usable_len).map_err(MapError::Sys)?;
            }

            if config.lock_in_ram {
                let on_fault = config.prefault == PrefaultPolicy::Lazy;
                // SAFETY: `[ptr..ptr + usable_len]` is an owned writable mapping.
                #[allow(unsafe_code)]
                unsafe { mem::lock(ptr, usable_len, on_fault) }.map_err(MapError::Sys)?;
            }

            map.set_virgin_zeroed(true);
            Ok(map)
        }

        #[cfg(miri)]
        {
            let _ = huge_size;
            let usable_ptr =
                carbyne_sys::os::mem::miri_map_zeroed(usable_len, base_align.as_usize())
                    .map_err(MapError::Sys)?;
            let mut map =
                Self::from_miri_mapped(usable_ptr, usable_len, config.page_size, base_align, false);
            map.init_ledger()?;
            Ok(map)
        }
    }
}
