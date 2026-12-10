//! Atomic wrappers and concurrency-exploration hook seam.

pub mod atomic;
#[cfg(feature = "explore")]
pub mod explore;
