#![no_std]
#![no_main]
#![allow(unsafe_code)]
// `argc`, `argv`, and `envp` are the C runtime's names for these.
#![allow(clippy::similar_names)]

#[cfg(not(target_os = "linux"))]
carbyne_sys::entry!(main);

#[cfg(not(target_os = "linux"))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"entrypoint_abi_probe skipped (linux-only)\n");
    0
}

#[cfg(target_os = "linux")]
mod linux_only {
    use carbyne_sys::ProcessArgs;
    use carbyne_sys::os::linux::{AuxKey, aux_value};
    use core::hint::black_box;
    use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

    carbyne_sys::entry!(main);

    type Constructor = extern "C" fn(i32, *const *const u8, *const *const u8);

    // `_start` must call `.init_array` constructors once, before `main`, with `(argc, argv, envp)`.
    #[used]
    #[unsafe(link_section = ".init_array")]
    static CONSTRUCTOR: Constructor = record_constructor;

    static CONSTRUCTOR_RUNS: AtomicUsize = AtomicUsize::new(0);
    static CONSTRUCTOR_ARGC: AtomicUsize = AtomicUsize::new(usize::MAX);
    static CONSTRUCTOR_ARGV: AtomicPtr<*const u8> = AtomicPtr::new(core::ptr::null_mut());
    static CONSTRUCTOR_ENVP: AtomicPtr<*const u8> = AtomicPtr::new(core::ptr::null_mut());

    extern "C" fn record_constructor(argc: i32, argv: *const *const u8, envp: *const *const u8) {
        let _ = CONSTRUCTOR_RUNS.fetch_add(1, Ordering::Relaxed);
        CONSTRUCTOR_ARGC.store(
            usize::try_from(argc).unwrap_or(usize::MAX),
            Ordering::Relaxed,
        );
        CONSTRUCTOR_ARGV.store(argv.cast_mut(), Ordering::Relaxed);
        CONSTRUCTOR_ENVP.store(envp.cast_mut(), Ordering::Relaxed);
    }

    fn verify_constructors(args: ProcessArgs) -> Result<(), i32> {
        check(CONSTRUCTOR_RUNS.load(Ordering::Relaxed) == 1, 40)?;
        check(CONSTRUCTOR_ARGC.load(Ordering::Relaxed) == args.argc(), 41)?;

        let argv = CONSTRUCTOR_ARGV.load(Ordering::Relaxed);
        let envp = CONSTRUCTOR_ENVP.load(Ordering::Relaxed);
        if let Some(arg0) = args.arg(0) {
            // SAFETY: `argv` came from the kernel startup frame and holds `argc >= 1` pointers.
            check(unsafe { argv.read() } == arg0.as_ptr(), 42)?;
        }

        if let Some(env0) = args.env_entry(0) {
            // SAFETY: `envp` came from the kernel startup frame and holds `env_count >= 1` pointers.
            check(unsafe { envp.read() } == env0.as_bytes().as_ptr(), 43)?;
        }

        Ok(())
    }

    #[repr(C, align(16))]
    struct Aligned16([u8; 16]);

    #[repr(C, align(64))]
    struct Aligned64([u64; 8]);

    const fn check(cond: bool, code: i32) -> Result<(), i32> {
        if cond { Ok(()) } else { Err(code) }
    }

    fn parse_u8_dec(bytes: &[u8]) -> Option<i32> {
        if bytes.is_empty() {
            return None;
        }

        let mut acc = 0i32;

        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }

            acc = acc.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
        }

        Some(acc)
    }

    #[inline(never)]
    fn verify_hardware_abi_invariants() -> Result<(), i32> {
        // 1. Verify 16-byte stack alignment and aligned 128-bit vector load/store.
        //    On x86_64, `movaps` faults with `#GP` (`SIGSEGV`) if `[rax]` is not 16-byte aligned,
        //    which happens immediately if `_start` failed to establish `(rsp + 8) % 16 == 0`.
        let mut vec16 = Aligned16(*b"0123456789abcdef");
        let vec_addr = (&raw const vec16).addr();
        check(vec_addr.is_multiple_of(16), 10)?;

        #[cfg(target_arch = "x86_64")]
        {
            let flags: u64;
            let mut mxcsr: u32 = 0;

            // SAFETY: Reads `rflags` + `mxcsr` and executes an aligned 16-byte `movaps` round-trip.
            unsafe {
                core::arch::asm!(
                    "pushfq",
                    "pop {flags}",
                    "stmxcsr dword ptr [{mxcsr_ptr}]",
                    "movaps {tmp}, xmmword ptr [{ptr}]",
                    "pxor {tmp}, {mask}",
                    "movaps xmmword ptr [{ptr}], {tmp}",
                    flags = out(reg) flags,
                    mxcsr_ptr = in(reg) &raw mut mxcsr,
                    ptr = in(reg) &raw mut vec16,
                    tmp = out(xmm_reg) _,
                    mask = in(xmm_reg) 0u128,
                );
            }

            // System V AMD64 psABI §3.2.1 / §3.4.1: DF (bit 10) == 0, SIMD exceptions masked (0x1f80).
            check((flags & (1 << 10)) == 0, 11)?;
            check((mxcsr & 0x1f80) == 0x1f80, 12)?;
        }

        #[cfg(target_arch = "aarch64")]
        {
            let sp_val: usize;

            // SAFETY: Reads `sp` and performs a 128-bit SIMD load/store round-trip on `vec16`.
            unsafe {
                core::arch::asm!(
                    "mov {sp_out}, sp",
                    "ldr {vtmp:q}, [{ptr}]",
                    "str {vtmp:q}, [{ptr}]",
                    sp_out = out(reg) sp_val,
                    ptr = in(reg) &raw mut vec16,
                    vtmp = out(vreg) _,
                    options(nostack, preserves_flags),
                );
            }

            check(sp_val.is_multiple_of(16), 12)?;
        }

        check(black_box(&vec16.0) == b"0123456789abcdef", 13)?;

        // 2. Verify dynamic 64-byte over-aligned stack locals (used by AVX-512 `zmm` spills).
        let vec64 = black_box(Aligned64([1, 2, 3, 4, 5, 6, 7, 8]));
        check((&raw const vec64).addr().is_multiple_of(64), 14)?;
        check(vec64.0[7] == 8, 15)?;

        // 3. Multi-page (32 KiB = 8 x 4 KiB pages) stack allocation & page-fault growth test.
        #[expect(clippy::large_stack_arrays)]
        let mut stack_pages = [0x5au8; 32 * 1024];

        for page in 0..8 {
            stack_pages[page * 4096] = u8::try_from(page + 1).unwrap_or(0);
        }

        let touched = black_box(&stack_pages);
        check(
            touched[0] == 1 && touched[7 * 4096] == 8 && touched[32 * 1024 - 1] == 0x5a,
            16,
        )?;

        // 4. Exercise struct copy (`memcpy`), slice equality (`bcmp`/`memcmp`), and `copy_within` (`memmove`).
        let copy_pages = black_box(*touched);
        check(copy_pages == stack_pages, 17)?;

        stack_pages.copy_within(0..8192, 2048);
        check(stack_pages[2048] == 1 && stack_pages[2048 + 4096] == 2, 18)?;

        Ok(())
    }

    fn verify_kernel_startup_frame(args: ProcessArgs) -> Result<i32, i32> {
        let allow_argc_zero = args.env(b"CARBYNE_ARGC_ZERO") == Some(b"1");
        if !allow_argc_zero {
            check(args.argc() >= 1, 20)?;
            check(!args.arg(0).unwrap_or(b"").is_empty(), 21)?;
        }

        // Kernel ELF auxiliary vector invariants across Linux 2.6..7.x+:
        let start = args.start_info();
        let page_sz = start.page_size();
        check(page_sz >= 4096 && page_sz.is_power_of_two(), 22)?;
        check(aux_value(&start, AuxKey::PAGESZ) == Some(page_sz), 23)?;
        check(aux_value(&start, AuxKey::PHDR).unwrap_or(0) != 0, 24)?;
        check(aux_value(&start, AuxKey::PHENT).unwrap_or(0) >= 32, 25)?;
        check(aux_value(&start, AuxKey::PHNUM).unwrap_or(0) >= 2, 26)?;

        // `AT_ENTRY` placed by `fs/binfmt_elf.c` must match our `_start` symbol address!
        let expected_entry = (carbyne_sys::__carbyne_start as *const ()).addr();
        check(aux_value(&start, AuxKey::ENTRY) == Some(expected_entry), 27)?;

        let rnd = start.startup_random().ok_or(28)?;
        check(black_box(rnd).len() == 16, 29)?;

        if let Some(expected_env) = args.env(b"CARBYNE_EXPECT_ENV") {
            check(args.env(b"CARBYNE_PROBE_VAR") == Some(expected_env), 30)?;
        }

        // Optional CLI flags used by the QEMU test harness:
        //   --expect-arg <value>
        //   --exit-code <0..125>
        let mut exit_code = 0i32;
        let mut saw_expected_arg = args.env(b"CARBYNE_REQUIRE_ARG").is_none();
        let mut idx = 1usize;

        while idx < args.argc() {
            let arg = args.arg(idx).ok_or(31)?;

            if arg == b"--expect-arg" {
                let val = args.arg(idx + 1).ok_or(32)?;
                if let Some(req) = args.env(b"CARBYNE_REQUIRE_ARG") {
                    check(val == req, 33)?;
                    saw_expected_arg = true;
                }

                idx += 2;
            } else if arg == b"--exit-code" {
                let raw = args.arg(idx + 1).ok_or(34)?;
                exit_code = parse_u8_dec(raw).ok_or(35)?;
                idx += 2;
            } else {
                idx += 1;
            }
        }

        check(saw_expected_arg, 36)?;

        Ok(exit_code)
    }

    fn main(args: ProcessArgs) -> i32 {
        if let Err(code) = verify_hardware_abi_invariants() {
            return code;
        }

        if let Err(code) = verify_constructors(args) {
            return code;
        }

        match verify_kernel_startup_frame(args) {
            Ok(exit_code) => {
                if carbyne_sys::write_stdout(b"entrypoint_abi_probe ok\n") != Ok(24) {
                    return 39;
                }

                exit_code
            }
            Err(code) => code,
        }
    }
}
