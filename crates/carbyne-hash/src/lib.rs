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

//! Non-cryptographic checksums, fast hashes, and consistent hashing with runtime ISA dispatch.
//!
//! Automatically selects hardware-accelerated kernels via [`carbyne_sys::CpuFeatures::cached`]
//! (`SSE4.2` / `AVX2` on `x86_64`, `CRC32` / `NEON` on `aarch64`) while preserving bit-identical
//! portable fallbacks.

#[forbid(unsafe_code)]
mod adler32;
#[forbid(unsafe_code)]
mod consistent;
mod crc32;
mod crc32c;
#[forbid(unsafe_code)]
mod siphash;
mod xxh3;
#[forbid(unsafe_code)]
mod xxh32;
#[forbid(unsafe_code)]
mod xxh64;

pub use adler32::{Adler32, adler32};
pub use consistent::{MaglevError, MaglevTable, jump_hash, rendezvous_hash};
pub use crc32::{Crc32, crc32, crc32_append, crc32_combine, crc32_with_features};
pub use crc32c::{Crc32c, crc32c, crc32c_append, crc32c_combine, crc32c_with_features};
pub use siphash::{
    SipBuildHasher13, SipBuildHasher24, SipHasher13, SipHasher24, siphash13, siphash24,
};
pub use xxh3::{
    Xxh3BuildHasher, Xxh3Hasher64, Xxh3Hasher128, xxh3_64, xxh3_64_with_features,
    xxh3_64_with_seed, xxh3_128, xxh3_128_with_features, xxh3_128_with_seed,
};
pub use xxh32::{Xxh32, xxh32};
pub use xxh64::{Xxh64, xxh64};

/// Ergonomic extension trait for carving consistent-hashing structures from [`carbyne_alloc::Arena`].
pub trait ArenaHashExt<'a> {
    fn carve_maglev_table(
        &mut self,
        scratch: &mut carbyne_alloc::Arena<'_>,
        backend_ids: &[u64],
        table_size: usize,
    ) -> Result<MaglevTable<'a>, MaglevError>;
}

impl<'a> ArenaHashExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn carve_maglev_table(
        &mut self,
        scratch: &mut carbyne_alloc::Arena<'_>,
        backend_ids: &[u64],
        table_size: usize,
    ) -> Result<MaglevTable<'a>, MaglevError> {
        MaglevTable::build_in(self, scratch, backend_ids, table_size)
    }
}
