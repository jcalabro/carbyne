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

pub mod sys;

pub use sys::{Errno, Fd};

pub fn write_stdout(bytes: &[u8]) -> Result<usize, Errno> {
    sys::write(Fd::STDOUT, bytes)
}

pub fn exit(code: i32) -> ! {
    sys::exit_group(code)
}

/// Registers `$main: fn() -> i32` as the program entry point.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "Rust" fn __rcore_main() -> i32 {
            let main_fn: fn() -> i32 = $main;
            main_fn()
        }
    };
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = write_stdout(b"panic\n");
    exit(1)
}
