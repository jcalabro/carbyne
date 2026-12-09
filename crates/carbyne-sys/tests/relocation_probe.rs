#![no_std]
#![no_main]
#![allow(unsafe_code)]

// Checks that `_start` relocated every stored pointer and then sealed them read-only, in
// both static-pie and non-PIE builds. With `--print-base` it prints the image's load
// address instead, so `verify-elf` can check that ASLR moves it between runs.

#[cfg(not(target_os = "linux"))]
carbyne_sys::entry!(main);

#[cfg(not(target_os = "linux"))]
fn main(_args: carbyne_sys::ProcessArgs) -> i32 {
    let _ = carbyne_sys::write_stdout_all(b"relocation_probe skipped (linux-only)\n");
    0
}

#[cfg(target_os = "linux")]
mod linux_only {
    use carbyne_sys::ProcessArgs;
    use core::hint::black_box;

    carbyne_sys::entry!(main);

    unsafe extern "C" {
        // The linker places the ELF header at the first byte of the image.
        static __ehdr_start: [u8; 64];
    }

    static TARGET: u8 = 7;

    // Each of these stores a pointer, so a static-pie build relocates it at startup.
    static TARGET_REF: &u8 = &TARGET;
    static NAMES: [&str; 3] = ["alpha", "beta", "gamma"];
    static OPS: [fn(u32) -> u32; 2] = [double, square];

    static mut SCRATCH: u64 = 0;

    const fn double(x: u32) -> u32 {
        x.wrapping_mul(2)
    }

    const fn square(x: u32) -> u32 {
        x.wrapping_mul(x)
    }

    const EFAULT: isize = -14;

    /// Asks the kernel to store the 8-byte signal mask at `addr` (`rt_sigprocmask` with no new
    /// mask), which fails with `EFAULT` instead of crashing when the page is not writable.
    fn kernel_write_probe(addr: *mut u64) -> isize {
        let ret: isize;

        #[cfg(target_arch = "x86_64")]
        // SAFETY: `rt_sigprocmask(SIG_BLOCK, NULL, addr, 8)` only writes `addr` if it is writable.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") 14isize => ret,
                in("rdi") 0usize,
                in("rsi") 0usize,
                in("rdx") addr,
                in("r10") 8usize,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }

        #[cfg(target_arch = "aarch64")]
        // SAFETY: `rt_sigprocmask(SIG_BLOCK, NULL, addr, 8)` only writes `addr` if it is writable.
        unsafe {
            core::arch::asm!(
                "svc 0",
                in("x8") 135usize,
                inlateout("x0") 0isize => ret,
                in("x1") 0usize,
                in("x2") addr,
                in("x3") 8usize,
                options(nostack),
            );
        }

        ret
    }

    fn image_base() -> usize {
        (&raw const __ehdr_start).addr()
    }

    fn print_base() -> i32 {
        let mut line = *b"base=0x0000000000000000\n";
        let mut base = image_base();
        for slot in line.iter_mut().skip(7).take(16).rev() {
            *slot = b"0123456789abcdef"[base & 0xf];
            base >>= 4;
        }

        i32::from(carbyne_sys::write_stdout_all(&line).is_err())
    }

    const fn check(cond: bool, code: i32) -> Result<(), i32> {
        if cond { Ok(()) } else { Err(code) }
    }

    fn run() -> Result<(), i32> {
        // SAFETY: `__ehdr_start` is the 64-byte ELF header the kernel mapped with the image.
        let ehdr = unsafe { &__ehdr_start };
        check(ehdr.get(..4) == Some(b"\x7fELF".as_slice()), 10)?;
        let e_type = u16::from_le_bytes([ehdr[16], ehdr[17]]);
        check(e_type == 2 || e_type == 3, 11)?;

        // A static-pie image is linked at 0, so the kernel must have moved it.
        check(e_type == 2 || image_base() != 0, 12)?;

        // Stored pointers must match addresses computed from the code's own location.
        let target_ref: &&u8 = black_box(&TARGET_REF);
        check(core::ptr::eq(*target_ref, &raw const TARGET), 20)?;
        check(**target_ref == 7, 21)?;

        let names: &[&str; 3] = black_box(&NAMES);
        check(names[0].as_bytes() == b"alpha", 22)?;
        check(names[1].len() == 4 && names[2].as_bytes()[4] == b'a', 23)?;

        let ops: &[fn(u32) -> u32; 2] = black_box(&OPS);
        check(ops[0](21) == 42, 24)?;
        check(ops[1](12) == 144, 25)?;

        // Relocated pointer data must be read-only, while ordinary mutable statics stay writable.
        check(
            kernel_write_probe((&raw const TARGET_REF).cast::<u64>().cast_mut()) == EFAULT,
            30,
        )?;
        check(
            kernel_write_probe((&raw const OPS).cast::<u64>().cast_mut()) == EFAULT,
            31,
        )?;
        check(kernel_write_probe(&raw mut SCRATCH) == 0, 32)?;

        Ok(())
    }

    fn main(args: ProcessArgs) -> i32 {
        if args.arg(1) == Some(b"--print-base".as_slice()) {
            return print_base();
        }

        match run() {
            Ok(()) => {
                let _ = carbyne_sys::write_stdout_all(b"relocation_probe ok\n");
                0
            }
            Err(code) => code,
        }
    }
}
