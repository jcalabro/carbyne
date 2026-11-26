#![no_std]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

pub mod alloc;
mod args;

#[doc(hidden)]
pub mod mem;
pub mod sys;

pub use args::{Args, AuxEntries, AuxEntry, AuxKey, EnvEntry, Envs, ProcessArgs};
#[doc(hidden)]
pub use args::{StackArgs, SyntheticAux, SyntheticStackFrame};
pub use sys::{Errno, Fd, PageFaults, monotonic_nanos, page_fault_counts};

pub fn write_stdout(bytes: &[u8]) -> Result<usize, Errno> {
    sys::write(Fd::STDOUT, bytes)
}

pub fn write_stderr(bytes: &[u8]) -> Result<usize, Errno> {
    sys::write(Fd::STDERR, bytes)
}

pub fn exit(code: i32) -> ! {
    sys::exit_group(code)
}

/// Internal symbol anchor referenced by `rcore::entry!` so the linker always extracts
/// the archive member defining `_start` and `.note.ABI-tag` from `librcore.rlib`,
/// even if `main` calls no other functions in `rcore`.
#[cfg(all(not(test), not(miri)))]
#[doc(hidden)]
#[allow(unused_imports)]
pub use sys::__rcore_start;

#[cfg(all(not(test), miri))]
#[doc(hidden)]
#[allow(unused_imports)]
pub use sys::__rcore_miri_start;

/// Registers `$main: fn(rcore::ProcessArgs) -> i32` as the program entry point.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[cfg(not(miri))]
        #[doc(hidden)]
        #[allow(unsafe_code)]
        #[used]
        static __RCORE_ENTRY_ANCHOR: unsafe extern "C" fn() -> ! = $crate::__rcore_start;

        #[cfg(not(miri))]
        #[doc(hidden)]
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "Rust" fn __rcore_main(args: $crate::ProcessArgs) -> i32 {
            let main_fn: fn($crate::ProcessArgs) -> i32 = $main;
            main_fn(args)
        }

        #[cfg(miri)]
        #[doc(hidden)]
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        fn miri_start(argc: isize, argv: *const *const u8) -> isize {
            let main_fn: fn($crate::ProcessArgs) -> i32 = $main;
            // SAFETY: Miri invokes `miri_start` once at program startup with valid `(argc, argv)`.
            unsafe { $crate::__rcore_miri_start(argc, argv, main_fn) }
        }
    };
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = write_stderr(b"panic\n");
    exit(1)
}
