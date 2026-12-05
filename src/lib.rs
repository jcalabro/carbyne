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
pub mod bytes;
pub mod cli;
pub mod collections;
pub mod io;

#[doc(hidden)]
pub mod mem;
pub mod net;
pub mod path;
pub mod process;
pub mod rand;
pub mod rt;
pub mod signal;
pub mod sim;
pub mod sync;
pub mod sys;
#[cfg(target_os = "linux")]
pub mod thread;
pub mod time;
pub mod trace;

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

pub fn write_stdout_all(bytes: &[u8]) -> Result<(), Errno> {
    sys::write_all(Fd::STDOUT, bytes)
}

pub fn write_stderr_all(bytes: &[u8]) -> Result<(), Errno> {
    sys::write_all(Fd::STDERR, bytes)
}

pub fn exit(code: i32) -> ! {
    sys::exit_group(code)
}

/// Internal symbol anchors referenced by `rcore::entry!` so single-pass and multi-pass linkers
/// always extract `_start`, `.note.ABI-tag`, and freestanding C memory symbols from `librcore.rlib`.
#[cfg(all(not(test), not(miri)))]
#[doc(hidden)]
#[allow(unused_imports)]
pub use mem::__rcore_mem_anchor;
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
        const _: () = {
            #[cfg(not(miri))]
            #[allow(unsafe_code)]
            #[used]
            static __RCORE_ENTRY_ANCHOR: (unsafe extern "C" fn() -> !, extern "C" fn()) =
                ($crate::__rcore_start, $crate::__rcore_mem_anchor);

            #[cfg(not(miri))]
            #[allow(unsafe_code, unreachable_pub)]
            #[unsafe(no_mangle)]
            pub extern "Rust" fn __rcore_main(args: $crate::ProcessArgs) -> i32 {
                let main_fn: fn($crate::ProcessArgs) -> i32 = $main;
                main_fn(args)
            }

            #[cfg(miri)]
            #[allow(unsafe_code)]
            #[unsafe(no_mangle)]
            fn miri_start(argc: isize, argv: *const *const u8) -> isize {
                let main_fn: fn($crate::ProcessArgs) -> i32 = $main;
                // SAFETY: Miri invokes `miri_start` once at program startup with valid `(argc, argv)`.
                // `const _: ()` hides `miri_start` from safe lexical scope, and `STARTED` aborts re-entry.
                unsafe { $crate::__rcore_miri_start(argc, argv, main_fn) }
            }
        };
    };
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = write_stderr_all(b"panic\n");
    exit(1)
}
