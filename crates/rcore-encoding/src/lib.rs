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
//! - [`hex`], [`base64`], [`percent`], and [`varint`]
//! - [`json`] (RFC 8259) following the unified A + B + C pattern:
//!   - **Layer A**: zero-alloc streaming [`json::JsonReader`] & [`json::JsonWriter`]
//!   - **Layer B**: caller-`Arena`/`Scratch` DOM [`json::JsonValue`]
//!   - **Layer C**: declarative [`json_struct!`] macro expanding directly into Layer A

pub mod base64;
pub mod hex;
pub mod json;
pub mod percent;
pub mod varint;
