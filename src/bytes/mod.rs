//! Explicit, bounds-checked byte builders, zero-copy readers, and bounded UTF-8 strings.

#[forbid(unsafe_code)]
mod byte_buf;
#[forbid(unsafe_code)]
mod byte_reader;
mod fixed_str;

pub use byte_buf::{ByteBuf, CStrError};
pub use byte_reader::ByteReader;
pub use fixed_str::FixedStr;
