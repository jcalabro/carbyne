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

//! Zero-allocation wire, binary-to-text, and structured codecs:
//! - [`hex`], [`base32`], [`base58`], [`base62`], [`base64`], [`percent`], and [`varint`]
//! - Structured codecs following the unified A + B + C pattern (Layer A streaming reader/writer,
//!   Layer B caller-`Arena`/`Scratch` DOM, Layer C declarative `macro_rules!`):
//!   - [`json`] (RFC 8259) + [`json_struct!`]
//!   - [`csv`] (RFC 4180) + [`csv_row!`]
//!   - [`cbor`] (RFC 8949) + [`cbor_struct!`]
//!   - [`toml`] (TOML v1.0.0) + [`toml_struct!`]
//!   - [`yaml`] (YAML 1.2 Core Schema) + [`yaml_struct!`]

pub mod base32;
pub mod base58;
pub mod base62;
pub mod base64;
pub mod cbor;
pub mod csv;
pub mod hex;
pub mod json;
pub mod percent;
pub mod toml;
pub mod varint;
pub mod yaml;
