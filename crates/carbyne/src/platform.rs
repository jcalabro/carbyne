//! Platform-gated re-exports for the umbrella `carbyne` crate.

#[cfg(all(feature = "runtime", any(target_os = "linux", target_vendor = "apple")))]
pub use carbyne_runtime::thread;

#[cfg(all(feature = "runtime", not(target_os = "ios")))]
pub use carbyne_runtime::process;

#[cfg(all(feature = "runtime", not(target_os = "ios"), not(feature = "hosted")))]
pub use carbyne_runtime::signal;

#[cfg(all(
    not(test),
    not(miri),
    not(feature = "hosted"),
    not(all(target_os = "ios", not(target_abi = "sim")))
))]
#[doc(hidden)]
pub use carbyne_sys::__carbyne_start;

#[cfg(all(
    not(feature = "hosted"),
    not(all(target_os = "ios", not(target_abi = "sim")))
))]
pub use carbyne_sys::entry;
