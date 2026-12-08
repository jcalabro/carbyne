#![no_std]
#![forbid(unsafe_code)]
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

//! Umbrella facade for the `rcore` freestanding `#![no_std]`, `#![no_main]` workspace.
//!
//! Consumers can depend on individual `rcore-*` crates directly for minimal compile times or
//! enable only the Cargo features they need on `rcore`.

#[cfg(feature = "alloc")]
pub use rcore_alloc as alloc;
#[cfg(feature = "bytes")]
pub use rcore_bytes as bytes;
#[cfg(feature = "cli")]
pub use rcore_cli as cli;
#[cfg(feature = "collections")]
pub use rcore_collections as collections;
#[cfg(feature = "compress")]
pub use rcore_compress as compress;
#[cfg(feature = "crypto")]
pub use rcore_crypto as crypto;
#[cfg(feature = "debug")]
pub use rcore_debug as debug;
#[cfg(feature = "dns")]
pub use rcore_dns as dns;
#[cfg(feature = "encoding")]
pub use rcore_encoding as encoding;
#[cfg(feature = "hash")]
pub use rcore_hash as hash;
#[cfg(feature = "http")]
pub use rcore_http as http;
#[cfg(feature = "io")]
pub use rcore_io as io;
#[cfg(feature = "math")]
pub use rcore_math as math;
#[cfg(feature = "net")]
pub use rcore_net as net;
#[cfg(feature = "ops")]
pub use rcore_ops as ops;
#[cfg(feature = "path")]
pub use rcore_path as path;
#[cfg(feature = "rand")]
pub use rcore_rand as rand;
#[cfg(feature = "runtime")]
pub use rcore_runtime as runtime;
#[cfg(feature = "sim")]
pub use rcore_sim as sim;
#[cfg(feature = "storage")]
pub use rcore_storage as storage;
#[cfg(feature = "text")]
pub use rcore_text as text;
#[cfg(feature = "time")]
pub use rcore_time as time;
#[cfg(feature = "tls")]
pub use rcore_tls as tls;

#[cfg(all(feature = "runtime", target_os = "linux"))]
pub use rcore_runtime::thread;
#[cfg(feature = "runtime")]
pub use rcore_runtime::{process, signal, sync, trace};

#[cfg(all(not(test), miri))]
#[doc(hidden)]
pub use rcore_sys::__rcore_miri_start;
#[cfg(all(not(test), not(miri)))]
#[doc(hidden)]
pub use rcore_sys::{__rcore_mem_anchor, __rcore_start};
pub use rcore_sys::{
    Args, AuxEntries, AuxEntry, AuxKey, CpuFeatures, EnvEntry, Envs, Errno, Fd, PageFaults,
    ProcessArgs, ShardId, cpu, entry, exit, invariant, invariant_eq, invariant_ne, monotonic_nanos,
    page_fault_counts, sys, write_stderr, write_stderr_all, write_stdout, write_stdout_all,
};
#[doc(hidden)]
pub use rcore_sys::{StackArgs, SyntheticAux, SyntheticStackFrame, mem};

/// Ergonomic extension traits for carving types from [`alloc::Arena`].
pub mod prelude {
    #[cfg(feature = "bytes")]
    pub use rcore_bytes::ArenaBytesExt;
    #[cfg(feature = "cli")]
    pub use rcore_cli::ArenaCliExt;
    #[cfg(feature = "collections")]
    pub use rcore_collections::ArenaCollectionsExt;
    #[cfg(feature = "dns")]
    pub use rcore_dns::ArenaDnsExt;
    #[cfg(feature = "hash")]
    pub use rcore_hash::ArenaHashExt;
    #[cfg(feature = "http")]
    pub use rcore_http::ArenaHttpExt;
    #[cfg(feature = "io")]
    pub use rcore_io::ArenaIoExt;
    #[cfg(feature = "net")]
    pub use rcore_net::ArenaNetExt;
    #[cfg(feature = "ops")]
    pub use rcore_ops::ArenaOpsExt;
    #[cfg(feature = "path")]
    pub use rcore_path::ArenaPathExt;
    #[cfg(feature = "runtime")]
    pub use rcore_runtime::ArenaRuntimeExt;
    #[cfg(feature = "sim")]
    pub use rcore_sim::ArenaSimExt;
    #[cfg(feature = "text")]
    pub use rcore_text::ArenaTextExt;
    #[cfg(feature = "time")]
    pub use rcore_time::ArenaTimeExt;
    #[cfg(feature = "tls")]
    pub use rcore_tls::ArenaTlsExt;
}
