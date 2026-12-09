//! Hardware Data Independent Timing (`FEAT_DIT` / `PSTATE.DIT`) guard for `aarch64`.
//!
//! On Armv8.4+ / Apple Silicon CPUs advertising [`carbyne_sys::CpuFeatures::ARM_DIT`], setting
//! `PSTATE.DIT` (`s3_3_c4_c2_5`, bit 24) instructs the microarchitecture to execute data-processing
//! instructions with data-independent timing. Nested guards preserve the outer `PSTATE.DIT` state.

/// Bit 24 of the `DIT` system register (`s3_3_c4_c2_5`) enables Data Independent Timing.
#[cfg(all(target_arch = "aarch64", not(miri)))]
const DIT_BIT: u64 = 1u64 << 24;

/// Scoped RAII guard that enables `PSTATE.DIT` on `aarch64` CPUs supporting `FEAT_DIT` and
/// restores the prior state on drop.
///
/// Zero-cost no-op on non-`aarch64` targets, under Miri, and on `aarch64` CPUs without `FEAT_DIT`.
#[derive(Debug)]
#[must_use = "DitGuard immediately restores PSTATE.DIT if dropped"]
pub struct DitGuard {
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    restore_clear: bool,
}

impl DitGuard {
    /// Enters a hardware Data Independent Timing scope if the CPU advertises `FEAT_DIT`.
    #[inline]
    #[allow(unsafe_code, clippy::missing_const_for_fn)]
    pub fn enter() -> Self {
        #[cfg(all(target_arch = "aarch64", not(miri)))]
        {
            if carbyne_sys::CpuFeatures::cached().has_arm_dit() {
                // SAFETY: `CpuFeatures::ARM_DIT` verified via `hw.optional.arm.FEAT_DIT` (Darwin)
                // or `AT_HWCAP` `HWCAP_DIT` (Linux), guaranteeing EL0 access to `s3_3_c4_c2_5`.
                let prev = unsafe { __carbyne_isa_arm64_dit_read() };
                if (prev & DIT_BIT) == 0 {
                    // SAFETY: Same hardware capability check; sets `PSTATE.DIT = 1`.
                    unsafe { __carbyne_isa_arm64_dit_write(DIT_BIT) };
                    return Self {
                        restore_clear: true,
                    };
                }
            }
            Self {
                restore_clear: false,
            }
        }

        #[cfg(not(all(target_arch = "aarch64", not(miri))))]
        {
            Self {}
        }
    }
}

impl Drop for DitGuard {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        #[cfg(all(target_arch = "aarch64", not(miri)))]
        if self.restore_clear {
            // SAFETY: `restore_clear` is only set after verifying `CpuFeatures::ARM_DIT`
            // and observing `PSTATE.DIT == 0` on entry.
            unsafe { __carbyne_isa_arm64_dit_write(0) };
        }
    }
}

/// Returns `true` if `FEAT_DIT` is supported and `PSTATE.DIT` is currently active on this thread.
#[must_use]
#[inline]
#[allow(unsafe_code, clippy::missing_const_for_fn)]
pub fn is_dit_active() -> bool {
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    {
        if carbyne_sys::CpuFeatures::cached().has_arm_dit() {
            // SAFETY: `CpuFeatures::ARM_DIT` guarantees EL0 read access to `s3_3_c4_c2_5`.
            let val = unsafe { __carbyne_isa_arm64_dit_read() };
            return (val & DIT_BIT) != 0;
        }
        false
    }

    #[cfg(not(all(target_arch = "aarch64", not(miri))))]
    {
        false
    }
}

/// Reads the `DIT` system register (`s3_3_c4_c2_5`).
#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline(never)]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[allow(unsafe_code)]
unsafe fn __carbyne_isa_arm64_dit_read() -> u64 {
    let val: u64;
    // SAFETY: Caller verified `CpuFeatures::ARM_DIT`.
    unsafe {
        core::arch::asm!(
            "mrs {val}, s3_3_c4_c2_5",
            val = out(reg) val,
            options(nomem, nostack, preserves_flags),
        );
    }
    val
}

/// Writes the `DIT` system register (`s3_3_c4_c2_5`).
#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline(never)]
#[unsafe(link_section = carbyne_sys::isa_section!())]
#[allow(unsafe_code)]
unsafe fn __carbyne_isa_arm64_dit_write(val: u64) {
    // SAFETY: Caller verified `CpuFeatures::ARM_DIT`.
    unsafe {
        core::arch::asm!(
            "msr s3_3_c4_c2_5, {val}",
            val = in(reg) val,
            options(nomem, nostack, preserves_flags),
        );
    }
}
