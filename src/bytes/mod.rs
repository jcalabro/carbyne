//! Explicit, bounds-checked byte builders, zero-copy readers, and bounded UTF-8 strings.

mod byte_buf;
#[forbid(unsafe_code)]
mod byte_reader;
mod fixed_str;

pub use byte_buf::{ByteBuf, CStrError};
pub(crate) use byte_buf::{
    DEC_PAIR_LUT, HEX_LOWER_LUT, UninitWriter, push_uninit_array, push_uninit_byte,
    str_from_utf8_fast,
};
pub use byte_reader::ByteReader;
pub use fixed_str::FixedStr;
