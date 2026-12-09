//! Platform-gated re-exports for the umbrella `carbyne` crate.

#[cfg(all(feature = "runtime", any(target_os = "linux", target_vendor = "apple")))]
pub use carbyne_runtime::thread;
