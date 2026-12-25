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

//! Explicit seeded deterministic randomness, fast PRNGs, and simulation/swarm distributions.
//!
//! No function in this module reads ambient entropy except [`SecureRng::from_os`] and
//! [`Seed::from_os`], which explicitly ask the operating system at process bootstrap.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod chacha_simd;
#[forbid(unsafe_code)]
mod dist;
#[forbid(unsafe_code)]
pub mod id;
#[forbid(unsafe_code)]
mod rng;
#[forbid(unsafe_code)]
mod secure;
#[forbid(unsafe_code)]
mod seed;

pub use dist::{Zipf, ZipfError, range_inclusive_u64, swarm_weights, weighted_index};
pub use id::{IdParseError, Ulid, Uuid};
pub use rng::{ChaCha8Rng, Rng, RngCore};
pub use secure::SecureRng;
pub use seed::Seed;

// SAFETY: `Seed` is `#[repr(transparent)]` over `[u8; 32]`.
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for Seed {}

// SAFETY: `Uuid` is `#[repr(transparent)]` over `[u8; 16]` (all-zeros is `Uuid::NIL`).
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for Uuid {}

// SAFETY: `Ulid` is `#[repr(transparent)]` over `u128` (all-zeros is `Ulid::NIL`).
#[allow(unsafe_code)]
unsafe impl carbyne_alloc::Zeroable for Ulid {}
