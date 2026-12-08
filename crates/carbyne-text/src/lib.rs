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

//! Zero-allocation text engine: SIMD byte/substring search, UTF-8 validation, Go `strings`-style
//! utilities, exact shortest round-trip float codecs (Ryu & Eisel-Lemire), human units, and
//! [`SourceSpan`] diagnostics.

#[forbid(unsafe_code)]
pub mod enc;
#[forbid(unsafe_code)]
pub mod float;
#[forbid(unsafe_code)]
pub mod glob;
#[forbid(unsafe_code)]
mod pow5_table;
#[forbid(unsafe_code)]
pub mod regex;
pub mod search;
#[forbid(unsafe_code)]
pub mod span;
#[forbid(unsafe_code)]
pub mod strings;
#[forbid(unsafe_code)]
pub mod units;

pub use enc::{Bom, EncError, char_display_width, detect_bom, str_display_width, strip_bom};
pub use float::{FloatParseError, format_f32, format_f64, parse_f32, parse_f64};
pub use glob::{glob_match, glob_match_path};
pub use regex::{Captures, FindIter, Match, Regex, RegexError};
pub use search::{
    Utf8Error, eq_ignore_ascii_case, find_crlf, is_ascii, memchr, memchr2, memchr3, memmem,
    memrchr, rmemmem, validate_utf8,
};
pub use span::{LineCol, SourceSpan, format_diagnostic, resolve_line_col};
pub use strings::{
    ceil_char_boundary, cut, cut_last, floor_char_boundary, join_into, lines_crlf, repeat_into,
    replace_into, trim_ascii_ws, truncate_char_boundary,
};
pub use units::{
    IntParseError, format_byte_size, format_duration, format_duration_ns, parse_hex_u64_ascii,
    parse_i64_ascii, parse_u64_ascii,
};

/// Ergonomic extension trait for carving compiled text structures from [`carbyne_alloc::Arena`].
pub trait ArenaTextExt<'a> {
    fn compile_regex(&mut self, pattern: &str) -> Result<Regex<'a>, RegexError>;
}

impl<'a> ArenaTextExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn compile_regex(&mut self, pattern: &str) -> Result<Regex<'a>, RegexError> {
        Regex::compile_in(self, pattern)
    }
}
