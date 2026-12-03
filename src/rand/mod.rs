//! Explicit seeded deterministic randomness, fast PRNGs, and simulation/swarm distributions.
//!
//! No function in this module reads ambient entropy except [`Seed::from_os`], which explicitly
//! invokes `sys::getrandom` at process bootstrap.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod chacha_simd;
#[forbid(unsafe_code)]
mod dist;
#[forbid(unsafe_code)]
mod rng;
#[forbid(unsafe_code)]
mod seed;

pub use dist::{Zipf, ZipfError, swarm_weights, weighted_index};
pub use rng::{ChaCha8Rng, Rng, RngCore};
pub use seed::Seed;
