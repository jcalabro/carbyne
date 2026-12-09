#![no_std]
#![no_main]

//! Integration & property suite for `carbyne-sys::cpu::CpuFeatures` and always-on `invariant!`.

use carbyne_sys::{CpuFeatures, ProcessArgs, invariant, invariant_eq, invariant_ne};

carbyne_sys::entry!(main);

fn test_cpu_features(args: ProcessArgs) {
    let cached = CpuFeatures::cached();
    let cached2 = CpuFeatures::cached();
    invariant_eq!(cached, cached2);

    #[cfg(target_os = "linux")]
    let (hwcap, hwcap2) = {
        let start = args.start_info();
        (
            carbyne_sys::os::linux::aux_value(&start, carbyne_sys::os::linux::AuxKey::HWCAP)
                .unwrap_or(0),
            carbyne_sys::os::linux::aux_value(&start, carbyne_sys::os::linux::AuxKey::HWCAP2)
                .unwrap_or(0),
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (hwcap, hwcap2) = {
        let _ = args;
        (0usize, 0usize)
    };
    let fresh = CpuFeatures::detect_from_auxv(hwcap, hwcap2);
    invariant_eq!(cached, fresh);

    #[cfg(target_arch = "x86_64")]
    {
        invariant!(cached.contains(CpuFeatures::X86_SSE2));
        // If AVX2 is advertised, AVX must also be OS-enabled via XGETBV.
        if cached.has_x86_avx2() {
            invariant!(cached.contains(CpuFeatures::X86_AVX));
        }

        // If AVX-512VL/BW is advertised, AVX-512F must be present.
        if cached.contains(CpuFeatures::X86_AVX512VL) || cached.contains(CpuFeatures::X86_AVX512BW)
        {
            invariant!(cached.contains(CpuFeatures::X86_AVX512F));
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        invariant!(cached.contains(CpuFeatures::ARM_NEON));
    }

    // Algebraic bitmask property sweep across deterministic bit combinations.
    let samples = [
        CpuFeatures::BASELINE,
        CpuFeatures::X86_SSE2,
        CpuFeatures::X86_SSE4_2,
        CpuFeatures::X86_AVX2,
        CpuFeatures::X86_AES,
        CpuFeatures::X86_PCLMULQDQ,
        CpuFeatures::X86_SHA,
        CpuFeatures::ARM_NEON,
        CpuFeatures::ARM_CRC32,
        CpuFeatures::ARM_AES,
        CpuFeatures::ARM_PMULL,
        CpuFeatures::ARM_SHA2,
    ];

    for &a in &samples {
        invariant!(a.contains(CpuFeatures::BASELINE));
        invariant_eq!(a.union(a), a);
        invariant_eq!(a.intersection(a), a);

        for &b in &samples {
            let u = a.union(b);
            let i = a.intersection(b);
            invariant!(u.contains(a));
            invariant!(u.contains(b));
            invariant!(a.contains(i));
            invariant!(b.contains(i));
        }
    }
}

fn test_invariants_pass() {
    let x = 42u32;
    let y = 99u32;
    invariant!(x < y);
    invariant!(x + y == 141, "addition sanity");
    invariant_eq!(x * 2, 84);
    invariant_eq!(y - x, 57, "subtraction sanity");
    invariant_ne!(x, y);
    invariant_ne!(x, 0, "nonzero sanity");
}

fn main(args: ProcessArgs) -> i32 {
    // Support opt-in child probe mode (`--trigger-invariant`) to verify real trap behavior in release.
    for arg in args.args().skip(1) {
        if arg == b"--trigger-invariant" {
            invariant!(1 + 1 == 3, "intentional probe");
        }
    }

    test_cpu_features(args);
    test_invariants_pass();

    if carbyne_sys::write_stdout_all(b"cpu_and_invariant_suite ok\n").is_err() {
        return 1;
    }

    0
}
