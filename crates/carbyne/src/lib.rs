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

//! Umbrella facade for the `carbyne` freestanding `#![no_std]`, `#![no_main]` workspace.
//!
//! Consumers can depend on individual `carbyne-*` crates directly for minimal compile times or
//! enable only the Cargo features they need on `carbyne`.

#[cfg(feature = "alloc")]
pub use carbyne_alloc as alloc;
#[cfg(feature = "bytes")]
pub use carbyne_bytes as bytes;
#[cfg(feature = "cli")]
pub use carbyne_cli as cli;
#[cfg(feature = "collections")]
pub use carbyne_collections as collections;
#[cfg(feature = "compress")]
pub use carbyne_compress as compress;
#[cfg(feature = "crypto")]
pub use carbyne_crypto as crypto;
#[cfg(feature = "debug")]
pub use carbyne_debug as debug;
#[cfg(feature = "dns")]
pub use carbyne_dns as dns;
#[cfg(feature = "encoding")]
pub use carbyne_encoding as encoding;
#[cfg(feature = "hash")]
pub use carbyne_hash as hash;
#[cfg(feature = "http")]
pub use carbyne_http as http;
#[cfg(feature = "io")]
pub use carbyne_io as io;
#[cfg(feature = "math")]
pub use carbyne_math as math;
#[cfg(feature = "net")]
pub use carbyne_net as net;
#[cfg(feature = "ops")]
pub use carbyne_ops as ops;
#[cfg(feature = "path")]
pub use carbyne_path as path;
#[cfg(feature = "rand")]
pub use carbyne_rand as rand;
#[cfg(feature = "runtime")]
pub use carbyne_runtime as runtime;
#[cfg(feature = "sim")]
pub use carbyne_sim as sim;
#[cfg(feature = "storage")]
pub use carbyne_storage as storage;
#[cfg(feature = "text")]
pub use carbyne_text as text;
#[cfg(feature = "time")]
pub use carbyne_time as time;
#[cfg(feature = "tls")]
pub use carbyne_tls as tls;

mod platform;

#[cfg(feature = "runtime")]
pub use carbyne_runtime::{process, signal, sync, trace};
#[cfg(feature = "runtime")]
#[allow(unused_imports, unreachable_pub)]
pub use platform::*;

#[cfg(all(not(test), not(miri)))]
#[doc(hidden)]
pub use carbyne_sys::__carbyne_mem_anchor;
#[cfg(all(not(test), miri))]
#[doc(hidden)]
pub use carbyne_sys::__carbyne_miri_start;
#[cfg(all(not(test), not(miri), not(feature = "hosted")))]
#[doc(hidden)]
pub use carbyne_sys::__carbyne_start;
#[cfg(not(feature = "hosted"))]
pub use carbyne_sys::entry;
#[doc(hidden)]
pub use carbyne_sys::mem;
pub use carbyne_sys::{
    Args, CodeSpace, CpuFeatures, EnvEntry, Envs, ErrorKind, Fd, OsError, PageFaults, ProcessArgs,
    ShardId, StartInfo, cpu, exit, invariant, invariant_eq, invariant_ne, monotonic_nanos, os,
    page_fault_counts, write_stderr, write_stderr_all, write_stdout, write_stdout_all,
};

/// Ergonomic extension traits for carving types from [`alloc::Arena`].
pub mod prelude {
    #[cfg(feature = "bytes")]
    pub use carbyne_bytes::ArenaBytesExt;
    #[cfg(feature = "cli")]
    pub use carbyne_cli::ArenaCliExt;
    #[cfg(feature = "collections")]
    pub use carbyne_collections::ArenaCollectionsExt;
    #[cfg(feature = "dns")]
    pub use carbyne_dns::ArenaDnsExt;
    #[cfg(feature = "hash")]
    pub use carbyne_hash::ArenaHashExt;
    #[cfg(feature = "http")]
    pub use carbyne_http::ArenaHttpExt;
    #[cfg(feature = "io")]
    pub use carbyne_io::ArenaIoExt;
    #[cfg(feature = "net")]
    pub use carbyne_net::ArenaNetExt;
    #[cfg(feature = "ops")]
    pub use carbyne_ops::ArenaOpsExt;
    #[cfg(feature = "path")]
    pub use carbyne_path::ArenaPathExt;
    #[cfg(feature = "runtime")]
    pub use carbyne_runtime::ArenaRuntimeExt;
    #[cfg(feature = "sim")]
    pub use carbyne_sim::ArenaSimExt;
    #[cfg(feature = "text")]
    pub use carbyne_text::ArenaTextExt;
    #[cfg(feature = "time")]
    pub use carbyne_time::ArenaTimeExt;
    #[cfg(feature = "tls")]
    pub use carbyne_tls::ArenaTlsExt;
}
