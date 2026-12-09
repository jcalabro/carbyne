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

mod args;
pub mod cpu;
pub mod error;
mod imp;
pub mod invariant;
#[doc(hidden)]
pub mod mem;
pub mod os;
pub mod process;
pub mod signal;
pub(crate) mod sys;
pub mod topology;

use core::fmt;

pub use args::{Args, EnvEntry, Envs, ProcessArgs, StartInfo};
pub use cpu::CpuFeatures;
pub use error::{CodeSpace, ErrorKind, OsError};
pub use sys::{Fd, PageFaults};

#[cfg(target_os = "linux")]
pub(crate) use sys::Errno;

/// Zero-indexed logical shard identifier within a node (`0..max_shards`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ShardId(u16);

impl ShardId {
    /// Shard `0` (always present in single-shard and multi-shard runtimes).
    pub const ZERO: Self = Self(0);

    #[must_use]
    #[inline]
    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    #[must_use]
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Debug for ShardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShardId({})", self.0)
    }
}

impl fmt::Display for ShardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub fn monotonic_nanos() -> Result<u64, OsError> {
    os::time::now_nanos(os::time::ClockId::Monotonic)
}

pub fn page_fault_counts() -> Result<PageFaults, OsError> {
    os::mem::page_fault_counts()
}

pub fn write_stdout(bytes: &[u8]) -> Result<usize, OsError> {
    os::fs::write(Fd::STDOUT, bytes)
}

pub fn write_stderr(bytes: &[u8]) -> Result<usize, OsError> {
    os::fs::write(Fd::STDERR, bytes)
}

pub fn write_stdout_all(bytes: &[u8]) -> Result<(), OsError> {
    os::start::write_stdout_all(bytes)
}

pub fn write_stderr_all(bytes: &[u8]) -> Result<(), OsError> {
    os::start::write_stderr_all(bytes)
}

pub fn exit(code: i32) -> ! {
    os::start::exit(code)
}

/// Internal symbol anchors referenced by `entry!` so single-pass and multi-pass linkers
/// always extract `_start`, `.note.ABI-tag`, and freestanding C memory symbols from `carbyne-sys`.
#[cfg(all(not(test), not(miri)))]
#[doc(hidden)]
#[allow(unused_imports)]
pub use mem::__carbyne_mem_anchor;
#[cfg(all(
    not(test),
    not(miri),
    not(feature = "hosted"),
    not(all(target_os = "ios", not(target_abi = "sim")))
))]
#[doc(hidden)]
#[allow(unused_imports)]
pub use sys::__carbyne_start;

#[cfg(all(not(test), miri))]
#[doc(hidden)]
#[allow(unused_imports)]
pub use sys::__carbyne_miri_start;

/// Expands to the object-format link section name for runtime-dispatched ISA kernels.
///
/// - Apple Mach-O targets (`macos`, `ios`): `"__TEXT,__carbyne_isa,regular,pure_instructions"`
/// - ELF / COFF / other targets: `".carbyne_isa"`
#[cfg(target_vendor = "apple")]
#[macro_export]
macro_rules! isa_section {
    () => {
        "__TEXT,__carbyne_isa,regular,pure_instructions"
    };
}

/// Expands to the object-format link section name for runtime-dispatched ISA kernels.
///
/// - Apple Mach-O targets (`macos`, `ios`): `"__TEXT,__carbyne_isa"`
/// - ELF / COFF / other targets: `".carbyne_isa"`
#[cfg(not(target_vendor = "apple"))]
#[macro_export]
macro_rules! isa_section {
    () => {
        ".carbyne_isa"
    };
}

/// Registers `$main: fn(carbyne_sys::ProcessArgs) -> i32` as the program entry point.
///
/// Omitted under `feature = "hosted"` and on `aarch64-apple-ios` device builds (where the host
/// iOS app owns `main` and initializes `carbyne` via `os::embed::attach()`).
#[cfg(all(
    not(feature = "hosted"),
    not(all(target_os = "ios", not(target_abi = "sim")))
))]
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        const _: () = {
            #[cfg(not(miri))]
            #[allow(unsafe_code)]
            #[used]
            static __CARBYNE_ENTRY_ANCHOR: (unsafe extern "C" fn() -> !, extern "C" fn()) =
                ($crate::__carbyne_start, $crate::__carbyne_mem_anchor);

            #[cfg(not(miri))]
            #[allow(unsafe_code, unreachable_pub)]
            #[unsafe(no_mangle)]
            pub extern "Rust" fn __carbyne_main(args: $crate::ProcessArgs) -> i32 {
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
                unsafe { $crate::__carbyne_miri_start(argc, argv, main_fn) }
            }
        };
    };
}

// Kani links its own `std`, which already defines a panic handler.
#[cfg(all(not(test), not(kani), not(feature = "hosted")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = os::start::write_stderr_all(b"panic\n");
    #[cfg(target_vendor = "apple")]
    {
        imp::darwin::abort()
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        exit(1)
    }
}
