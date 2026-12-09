//! Portable operating-system contract (`carbyne_sys::os`) and explicit OS extension modules.
//!
//! Each portable submodule is a thin `#[inline]` facade over the crate-private backend
//! (`imp::linux`, `imp::darwin`, or `imp::stub`). Capabilities that a target OS can never
//! support are omitted at compile time so callers fail early at build time.

pub mod cpu;
pub mod embed;
pub mod entropy;
pub mod error;
pub mod fs;
pub mod mem;
pub mod net;
pub mod paths;
#[cfg(all(not(target_os = "ios"), not(target_arch = "wasm32")))]
pub mod process;
#[cfg(all(
    not(target_os = "ios"),
    not(target_arch = "wasm32"),
    not(feature = "hosted")
))]
pub mod signal;
pub mod start;
#[cfg(not(target_arch = "wasm32"))]
pub mod thread;
pub mod time;
pub mod topology;
pub mod wait;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_vendor = "apple")]
pub mod darwin;
