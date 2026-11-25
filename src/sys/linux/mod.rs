#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use aarch64 as arch;
#[cfg(target_arch = "x86_64")]
use x86_64 as arch;

use super::{Errno, Fd};

#[cfg(all(not(test), not(miri)))]
pub use arch::_start as __rcore_start;

#[cfg(all(not(test), not(miri)))]
#[allow(unsafe_code)]
unsafe extern "Rust" {
    fn __rcore_main(args: crate::ProcessArgs) -> i32;
}

#[cfg(all(not(test), not(miri)))]
#[allow(unsafe_code)]
extern "C" fn entry_trampoline(initial_sp: *const usize) -> ! {
    // SAFETY: `initial_sp` is the unmodified stack pointer handed to `_start` by
    // the kernel ELF loader and remains valid for the entire lifetime of the process.
    let args = unsafe { crate::ProcessArgs::from_raw_stack(initial_sp) };

    // SAFETY: `__rcore_main` is defined by `rcore::entry!` with `extern "Rust"` ABI.
    let code = unsafe { __rcore_main(args) };

    exit_group(code)
}

/// Miri entrypoint helper invoked by `rcore::entry!`'s `miri_start`.
/// Synthesizes a valid Linux ELF startup stack frame from Miri's `(argc, argv)` so
/// `ProcessArgs::from_raw_stack` is exercised under Miri with strict provenance.
///
/// # Safety
///
/// Must be called at most once on the initial thread with Miri's valid `(argc, argv)`
/// startup arguments (where `argv` is null or points to `argc` valid NUL-terminated
/// string pointers valid for `'static`).
#[cfg(all(not(test), miri))]
#[allow(unsafe_code)]
pub unsafe fn __rcore_miri_start(
    argc: isize,
    argv: *const *const u8,
    main_fn: fn(crate::ProcessArgs) -> i32,
) -> isize {
    const MAX_MIRI_ARGS: usize = 32;
    const RANDOM_BYTES: [u8; 16] = *b"rcore-miri-seed!";
    const EXEC_NAME: &[u8] = b"/miri/rcore_bin\0";
    const ENV0: &[u8] = b"RCORE_ENV=miri\0";
    const ENV1: &[u8] = b"TERM=dumb\0";

    #[repr(C, align(16))]
    struct MiriFrame {
        slots: [*const u8; 2 + MAX_MIRI_ARGS + 3 + 8],
    }

    struct SyncFrame(core::cell::UnsafeCell<MiriFrame>);

    // SAFETY: Accessed only once on the single initial thread in `__rcore_miri_start`.
    unsafe impl Sync for SyncFrame {}

    static STARTUP_FRAME: SyncFrame = SyncFrame(core::cell::UnsafeCell::new(MiriFrame {
        slots: [core::ptr::null(); 2 + MAX_MIRI_ARGS + 3 + 8],
    }));

    let count = usize::try_from(argc).unwrap_or(0).min(MAX_MIRI_ARGS);
    let mut frame = MiriFrame {
        slots: [core::ptr::null(); 2 + MAX_MIRI_ARGS + 3 + 8],
    };

    let mut idx = 0usize;
    while idx < count && !argv.is_null() {
        // SAFETY: Miri passes `argv` with `argc` valid pointer slots.
        let slot = unsafe { argv.add(idx) };
        // SAFETY: `slot` is readable within `argv`.
        let arg_ptr = unsafe { *slot };

        frame.slots[1 + idx] = arg_ptr;
        idx += 1;
    }

    let actual_argc = idx;
    frame.slots[0] = core::ptr::without_provenance(actual_argc);
    frame.slots[1 + actual_argc] = core::ptr::null();

    let env_base = 2 + actual_argc;
    frame.slots[env_base] = ENV0.as_ptr();
    frame.slots[env_base + 1] = ENV1.as_ptr();
    frame.slots[env_base + 2] = core::ptr::null();

    let aux_base = env_base + 3;
    frame.slots[aux_base] = core::ptr::without_provenance(crate::AuxKey::PAGESZ.as_raw());
    frame.slots[aux_base + 1] = core::ptr::without_provenance(4096);
    frame.slots[aux_base + 2] = core::ptr::without_provenance(crate::AuxKey::RANDOM.as_raw());
    frame.slots[aux_base + 3] = RANDOM_BYTES.as_ptr();
    frame.slots[aux_base + 4] = core::ptr::without_provenance(crate::AuxKey::EXECFN.as_raw());
    frame.slots[aux_base + 5] = EXEC_NAME.as_ptr();
    frame.slots[aux_base + 6] = core::ptr::without_provenance(crate::AuxKey::NULL.as_raw());
    frame.slots[aux_base + 7] = core::ptr::null();

    let dst = STARTUP_FRAME.0.get();

    // SAFETY: Runs once before user `main`; `STARTUP_FRAME` is never mutated afterward.
    unsafe {
        core::ptr::write(dst, frame);
    }

    let sp = dst.cast::<usize>().cast_const();

    // SAFETY: `sp` points to `STARTUP_FRAME`, valid and immutable for `'static`.
    let args = unsafe { crate::ProcessArgs::from_raw_stack(sp) };

    main_fn(args) as isize
}

fn decode(ret: isize) -> Result<usize, Errno> {
    // Linux encodes syscall errors in `-4095..=-1` (`-MAX_ERRNO..=-1`); all other
    // values (including high 57-bit LA57 addresses) are successful return values.
    if (-4095..0).contains(&ret) {
        let code = u16::try_from(ret.unsigned_abs()).unwrap_or(u16::MAX);
        return Err(Errno::from_raw(code));
    }

    Ok(ret.cast_unsigned())
}

#[allow(unsafe_code)]
pub fn write(fd: Fd, buf: &[u8]) -> Result<usize, Errno> {
    let raw_fd = (fd.as_raw() as isize).cast_unsigned();

    // SAFETY: `buf` is valid for reads of `buf.len()` bytes for the duration of `write(2)`.
    let ret = unsafe { arch::syscall3(arch::SYS_WRITE, raw_fd, buf.as_ptr().addr(), buf.len()) };

    decode(ret)
}

#[allow(unsafe_code)]
pub fn exit_group(code: i32) -> ! {
    let raw_code = (code as isize).cast_unsigned();

    // Terminate all threads in the process (`exit_group(2)`).
    // SAFETY: `SYS_EXIT_GROUP` takes a single exit status integer.
    let _ = unsafe { arch::syscall1(arch::SYS_EXIT_GROUP, raw_code) };

    // Fall back to single-thread `exit(2)` if a seccomp filter or minimal kernel
    // rejected `exit_group` with `ENOSYS`/`EPERM`.
    exit(code)
}

#[allow(unsafe_code)]
pub fn exit(code: i32) -> ! {
    let raw_code = (code as isize).cast_unsigned();

    // SAFETY: `SYS_EXIT` takes a single exit status integer.
    let _ = unsafe { arch::syscall1(arch::SYS_EXIT, raw_code) };

    // If a hostile seccomp policy prevented even `SYS_EXIT` from terminating the
    // task, trap deterministically (`SIGILL`) rather than invoking `noreturn` UB.
    arch::trap()
}
