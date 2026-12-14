//! Runtime hardware ISA feature detection with startup caching and portable baseline fallback.
//!
//! - On `x86_64`, queries `CPUID` leaves `0`, `1`, and `7` (plus OS-enabled `XGETBV(0)` state
//!   when `OSXSAVE` is advertised so AVX/AVX2/AVX-512 are never used unless the OS saves YMM/ZMM).
//! - On `aarch64`, decodes Linux ELF auxiliary vector `AT_HWCAP` and `AT_HWCAP2` passed at `_start`.
//! - Under Miri or non-Linux targets, returns [`CpuFeatures::BASELINE`].
//!
//! [`CpuFeatures::cached`] is a single relaxed `u64` atomic load (~0.3 ns, zero syscalls).

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

/// Compact 64-bit hardware ISA capability bitmask.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CpuFeatures(u64);

impl CpuFeatures {
    /// Baseline portable ISA (SSE2 on `x86_64`, AdvSIMD/NEON on `aarch64`).
    pub const BASELINE: Self = Self(0);

    // x86_64 feature bits (0..31)
    pub const X86_SSE2: Self = Self(1 << 0);
    pub const X86_SSSE3: Self = Self(1 << 1);
    pub const X86_SSE4_1: Self = Self(1 << 2);
    pub const X86_SSE4_2: Self = Self(1 << 3);
    pub const X86_POPCNT: Self = Self(1 << 4);
    pub const X86_PCLMULQDQ: Self = Self(1 << 5);
    pub const X86_AES: Self = Self(1 << 6);
    pub const X86_AVX: Self = Self(1 << 7);
    pub const X86_AVX2: Self = Self(1 << 8);
    pub const X86_BMI1: Self = Self(1 << 9);
    pub const X86_BMI2: Self = Self(1 << 10);
    pub const X86_SHA: Self = Self(1 << 11);
    pub const X86_AVX512F: Self = Self(1 << 12);
    pub const X86_AVX512VL: Self = Self(1 << 13);
    pub const X86_AVX512BW: Self = Self(1 << 14);
    pub const X86_VAES: Self = Self(1 << 15);
    pub const X86_VPCLMULQDQ: Self = Self(1 << 16);

    // aarch64 feature bits (32..63)
    pub const ARM_NEON: Self = Self(1 << 32);
    pub const ARM_AES: Self = Self(1 << 33);
    pub const ARM_PMULL: Self = Self(1 << 34);
    pub const ARM_SHA1: Self = Self(1 << 35);
    pub const ARM_SHA2: Self = Self(1 << 36);
    pub const ARM_CRC32: Self = Self(1 << 37);
    pub const ARM_ATOMICS: Self = Self(1 << 38);
    pub const ARM_SHA3: Self = Self(1 << 39);
    pub const ARM_SHA512: Self = Self(1 << 40);
    pub const ARM_SVE: Self = Self(1 << 41);
    pub const ARM_BTI: Self = Self(1 << 42);
    pub const ARM_DIT: Self = Self(1 << 43);

    /// Constructs a [`CpuFeatures`] mask directly from raw bits (useful for deterministic testing).
    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if every feature bit in `required` is present in `self`.
    #[must_use]
    #[inline]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns the process-wide cached hardware capabilities detected at startup.
    #[must_use]
    #[inline]
    pub fn cached() -> Self {
        let raw = CACHED_FEATURES.load(Ordering::Relaxed);
        if raw != UNINIT_SENTINEL {
            return Self(raw);
        }

        detect_and_cache(0, 0)
    }

    /// Returns the physical/emulated hardware capabilities detected at process startup.
    #[must_use]
    #[inline]
    pub fn detected() -> Self {
        let raw = BOOT_FEATURES.load(Ordering::Relaxed);
        if raw != UNINIT_SENTINEL {
            return Self(raw);
        }

        detect_and_cache(0, 0)
    }

    /// Restricts [`CpuFeatures::cached`] to `detected() & allowed`, returning the previous mask.
    ///
    /// Safe because it can only mask off supported features, never enable unsupported instructions.
    #[must_use]
    pub fn restrict_cached(allowed: Self) -> Self {
        let prev = Self::cached();
        let restricted = Self::detected().intersection(allowed);
        CACHED_FEATURES.store(restricted.bits(), Ordering::Relaxed);
        prev
    }

    /// Returns hardware capabilities detected directly from `(hwcap, hwcap2)` (and `CPUID` on `x86_64`).
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn detect_from_auxv(hwcap: usize, hwcap2: usize) -> Self {
        detect_impl(hwcap, hwcap2)
    }

    /// Convenience predicates for common acceleration tiers.
    #[must_use]
    #[inline]
    pub const fn has_x86_sse42(self) -> bool {
        self.contains(Self::X86_SSE4_2)
    }

    #[must_use]
    #[inline]
    pub const fn has_x86_avx2(self) -> bool {
        self.contains(Self::X86_AVX2)
    }

    #[must_use]
    #[inline]
    pub const fn has_x86_aes_pclmul(self) -> bool {
        self.contains(Self::X86_AES.union(Self::X86_PCLMULQDQ))
    }

    #[must_use]
    #[inline]
    pub const fn has_x86_sha(self) -> bool {
        self.contains(Self::X86_SHA)
    }

    #[must_use]
    #[inline]
    pub const fn has_arm_neon(self) -> bool {
        self.contains(Self::ARM_NEON)
    }

    #[must_use]
    #[inline]
    pub const fn has_arm_crc32(self) -> bool {
        self.contains(Self::ARM_CRC32)
    }

    #[must_use]
    #[inline]
    pub const fn has_arm_aes_pmull(self) -> bool {
        self.contains(Self::ARM_AES.union(Self::ARM_PMULL))
    }

    #[must_use]
    #[inline]
    pub const fn has_arm_sha2(self) -> bool {
        self.contains(Self::ARM_SHA2)
    }

    #[must_use]
    #[inline]
    pub const fn has_arm_sha3(self) -> bool {
        self.contains(Self::ARM_SHA3)
    }

    #[must_use]
    #[inline]
    pub const fn has_arm_dit(self) -> bool {
        self.contains(Self::ARM_DIT)
    }
}

impl fmt::Debug for CpuFeatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CpuFeatures")
            .field(&format_args!("0x{:016x}", self.0))
            .finish()
    }
}

const UNINIT_SENTINEL: u64 = u64::MAX;
static BOOT_FEATURES: AtomicU64 = AtomicU64::new(UNINIT_SENTINEL);
static CACHED_FEATURES: AtomicU64 = AtomicU64::new(UNINIT_SENTINEL);

/// Returns the cached hardware capabilities for the current process.
#[must_use]
#[inline]
pub fn features() -> CpuFeatures {
    CpuFeatures::cached()
}

/// Initializes the cached [`CpuFeatures`] during process startup or embedded attachment.
#[inline]
pub fn init_from_auxv(hwcap: usize, hwcap2: usize) {
    let _ = detect_and_cache(hwcap, hwcap2);
}

#[cold]
#[inline(never)]
fn detect_and_cache(hwcap: usize, hwcap2: usize) -> CpuFeatures {
    let detected = detect_impl(hwcap, hwcap2);
    crate::invariant!(detected.bits() != UNINIT_SENTINEL);
    BOOT_FEATURES.store(detected.bits(), Ordering::Relaxed);
    CACHED_FEATURES.store(detected.bits(), Ordering::Relaxed);
    detected
}

/// Hints that the cache line at `ptr` is about to be read. Never faults, whatever `ptr` is.
#[inline(always)]
#[allow(clippy::inline_always)]
// The prefetches cannot be const; only the no-op fallback could be, and constness must not vary by target.
#[cfg_attr(
    any(miri, not(any(target_arch = "x86_64", target_arch = "aarch64"))),
    expect(clippy::missing_const_for_fn)
)]
pub fn prefetch_read<T>(ptr: *const T) {
    #[cfg(all(not(miri), target_arch = "x86_64"))]
    // SAFETY: SSE is part of the `x86_64` baseline, and a prefetch reads no memory.
    #[allow(unsafe_code)]
    unsafe {
        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(ptr.cast());
    }

    // SAFETY: `prfm` is a hint: it reads no memory and never faults.
    #[cfg(all(not(miri), target_arch = "aarch64"))]
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!(
            "prfm pldl1keep, [{p}]",
            p = in(reg) ptr,
            options(nostack, preserves_flags, readonly)
        );
    }

    #[cfg(any(miri, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    let _ = ptr;
}

#[cfg(miri)]
fn detect_impl(_hwcap: usize, _hwcap2: usize) -> CpuFeatures {
    #[cfg(target_arch = "x86_64")]
    {
        CpuFeatures::X86_SSE2
    }

    #[cfg(target_arch = "aarch64")]
    {
        CpuFeatures::ARM_NEON
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        CpuFeatures::BASELINE
    }
}

#[cfg(all(not(miri), target_arch = "x86_64"))]
#[allow(unsafe_code)]
fn detect_impl(_hwcap: usize, _hwcap2: usize) -> CpuFeatures {
    let mut bits = CpuFeatures::X86_SSE2.bits();

    let leaf0 = core::arch::x86_64::__cpuid(0);
    let max_leaf = leaf0.eax;
    if max_leaf < 1 {
        return CpuFeatures(bits);
    }

    let leaf1 = core::arch::x86_64::__cpuid(1);
    let feat_ecx = leaf1.ecx;

    if (feat_ecx & (1 << 9)) != 0 {
        bits |= CpuFeatures::X86_SSSE3.bits();
    }

    if (feat_ecx & (1 << 19)) != 0 {
        bits |= CpuFeatures::X86_SSE4_1.bits();
    }

    if (feat_ecx & (1 << 20)) != 0 {
        bits |= CpuFeatures::X86_SSE4_2.bits();
    }

    if (feat_ecx & (1 << 23)) != 0 {
        bits |= CpuFeatures::X86_POPCNT.bits();
    }

    if (feat_ecx & (1 << 1)) != 0 {
        bits |= CpuFeatures::X86_PCLMULQDQ.bits();
    }

    if (feat_ecx & (1 << 25)) != 0 {
        bits |= CpuFeatures::X86_AES.bits();
    }

    let osxsave = (feat_ecx & (1 << 27)) != 0;
    let hw_avx = (feat_ecx & (1 << 28)) != 0;
    let xcr0 = if osxsave {
        // SAFETY: `CPUID` leaf 1 ECX bit 27 (`OSXSAVE`) guarantees `xgetbv(0)` is enabled by the OS.
        unsafe { __carbyne_isa_xsave_read_xcr0() }
    } else {
        0
    };

    let ymm_os_ready = (xcr0 & 0x6) == 0x6;
    let avx512_os_ready = (xcr0 & 0xE6) == 0xE6;

    if hw_avx && ymm_os_ready {
        bits |= CpuFeatures::X86_AVX.bits();
    }

    if max_leaf >= 7 {
        let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);

        if (leaf7.ebx & (1 << 3)) != 0 {
            bits |= CpuFeatures::X86_BMI1.bits();
        }

        if (leaf7.ebx & (1 << 8)) != 0 {
            bits |= CpuFeatures::X86_BMI2.bits();
        }

        if (leaf7.ebx & (1 << 29)) != 0 {
            bits |= CpuFeatures::X86_SHA.bits();
        }

        if ymm_os_ready && (leaf7.ebx & (1 << 5)) != 0 {
            bits |= CpuFeatures::X86_AVX2.bits();
            if (leaf7.ecx & (1 << 9)) != 0 {
                bits |= CpuFeatures::X86_VAES.bits();
            }

            if (leaf7.ecx & (1 << 10)) != 0 {
                bits |= CpuFeatures::X86_VPCLMULQDQ.bits();
            }
        }

        if avx512_os_ready && (leaf7.ebx & (1 << 16)) != 0 {
            bits |= CpuFeatures::X86_AVX512F.bits();
            if (leaf7.ebx & (1 << 31)) != 0 {
                bits |= CpuFeatures::X86_AVX512VL.bits();
            }

            if (leaf7.ebx & (1 << 30)) != 0 {
                bits |= CpuFeatures::X86_AVX512BW.bits();
            }
        }
    }

    CpuFeatures(bits)
}

/// Reads `XCR0` via `xgetbv`. Placed in `.carbyne_isa` so `verify_elf.py` enforces strict
/// `x86-64-v1` purity across all baseline `.text` while allowing explicitly runtime-gated kernels.
#[cfg(all(not(miri), target_arch = "x86_64"))]
#[inline(never)]
#[unsafe(link_section = crate::isa_section!())]
#[allow(unsafe_code)]
unsafe fn __carbyne_isa_xsave_read_xcr0() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Caller verified `OSXSAVE` via `CPUID` leaf 1 ECX bit 27 before invoking `xgetbv(0)`.
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            lateout("eax") lo,
            lateout("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }

    (u64::from(hi) << 32) | u64::from(lo)
}

#[cfg(all(not(miri), target_arch = "aarch64", target_os = "linux"))]
const fn detect_impl(hwcap: usize, hwcap2: usize) -> CpuFeatures {
    // Linux arch/arm64/include/uapi/asm/hwcap.h stable ABI bit positions.
    const HWCAP_ASIMD: usize = 1 << 1;
    const HWCAP_AES: usize = 1 << 3;
    const HWCAP_PMULL: usize = 1 << 4;
    const HWCAP_SHA1: usize = 1 << 5;
    const HWCAP_SHA2: usize = 1 << 6;
    const HWCAP_CRC32: usize = 1 << 7;
    const HWCAP_ATOMICS: usize = 1 << 8;
    const HWCAP_SHA3: usize = 1 << 17;
    const HWCAP_SHA512: usize = 1 << 21;
    const HWCAP_SVE: usize = 1 << 22;
    const HWCAP_DIT: usize = 1 << 24;
    const HWCAP2_BTI: usize = 1 << 17;

    let mut bits = CpuFeatures::ARM_NEON.bits();
    if (hwcap & HWCAP_ASIMD) != 0 {
        bits |= CpuFeatures::ARM_NEON.bits();
    }

    if (hwcap & HWCAP_AES) != 0 {
        bits |= CpuFeatures::ARM_AES.bits();
    }

    if (hwcap & HWCAP_PMULL) != 0 {
        bits |= CpuFeatures::ARM_PMULL.bits();
    }

    if (hwcap & HWCAP_SHA1) != 0 {
        bits |= CpuFeatures::ARM_SHA1.bits();
    }

    if (hwcap & HWCAP_SHA2) != 0 {
        bits |= CpuFeatures::ARM_SHA2.bits();
    }

    if (hwcap & HWCAP_CRC32) != 0 {
        bits |= CpuFeatures::ARM_CRC32.bits();
    }

    if (hwcap & HWCAP_ATOMICS) != 0 {
        bits |= CpuFeatures::ARM_ATOMICS.bits();
    }

    if (hwcap & HWCAP_SHA3) != 0 {
        bits |= CpuFeatures::ARM_SHA3.bits();
    }

    if (hwcap & HWCAP_SHA512) != 0 {
        bits |= CpuFeatures::ARM_SHA512.bits();
    }

    if (hwcap & HWCAP_SVE) != 0 {
        bits |= CpuFeatures::ARM_SVE.bits();
    }

    if (hwcap & HWCAP_DIT) != 0 {
        bits |= CpuFeatures::ARM_DIT.bits();
    }

    if (hwcap2 & HWCAP2_BTI) != 0 {
        bits |= CpuFeatures::ARM_BTI.bits();
    }

    CpuFeatures(bits)
}

#[cfg(all(not(miri), target_arch = "aarch64", target_vendor = "apple"))]
fn detect_impl(_hwcap: usize, _hwcap2: usize) -> CpuFeatures {
    crate::imp::darwin::detect_arm64_cpu_features()
}

#[cfg(all(
    not(miri),
    not(any(
        target_arch = "x86_64",
        all(
            target_arch = "aarch64",
            any(target_os = "linux", target_vendor = "apple")
        )
    ))
))]
const fn detect_impl(_hwcap: usize, _hwcap2: usize) -> CpuFeatures {
    CpuFeatures::BASELINE
}
