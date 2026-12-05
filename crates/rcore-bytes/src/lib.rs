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

//! Explicit, bounds-checked byte builders, zero-copy readers, and bounded UTF-8 strings.

mod byte_buf;
#[forbid(unsafe_code)]
mod byte_reader;
mod fixed_str;
mod inline_str;

pub use byte_buf::{ByteBuf, CStrError};
#[doc(hidden)]
pub use byte_buf::{
    DEC_PAIR_LUT, HEX_LOWER_LUT, UninitWriter, push_uninit_array, push_uninit_byte,
    str_from_utf8_fast,
};
pub use byte_reader::ByteReader;
pub use fixed_str::FixedStr;
pub use inline_str::InlineStr;

/// Extension methods on [`rcore_alloc::Arena`] for carving bounded byte and string builders.
pub trait ArenaBytesExt<'a> {
    fn carve_byte_buf(&mut self, capacity: usize) -> Result<ByteBuf<'a>, rcore_alloc::AllocError>;
    fn carve_str(&mut self, byte_capacity: usize) -> Result<FixedStr<'a>, rcore_alloc::AllocError>;
}

impl<'a> ArenaBytesExt<'a> for rcore_alloc::Arena<'a> {
    #[inline]
    fn carve_byte_buf(&mut self, capacity: usize) -> Result<ByteBuf<'a>, rcore_alloc::AllocError> {
        ByteBuf::new_in(self, capacity)
    }

    #[inline]
    fn carve_str(&mut self, byte_capacity: usize) -> Result<FixedStr<'a>, rcore_alloc::AllocError> {
        FixedStr::new_in(self, byte_capacity)
    }
}

/// Safely writes an exact `frame_len` payload into contiguous spare space of `ring` via [`ByteBuf`].
#[inline]
#[allow(unsafe_code)]
pub fn try_write_ring_contiguous<F>(
    ring: &mut rcore_collections::RingBuf<'_, u8>,
    frame_len: usize,
    f: F,
) -> Option<()>
where
    F: FnOnce(&mut ByteBuf<'_>),
{
    // SAFETY: `ByteBuf` initializes every byte in `0..buf.len()`, so returning `buf.into_slice().len()`
    // guarantees all `frame_len` bytes of `target` are initialized whenever `written == frame_len`.
    unsafe {
        ring.try_write_contiguous_uninit(frame_len, |target| {
            let mut buf = ByteBuf::from_uninit_slice(target);
            f(&mut buf);
            buf.into_slice().len()
        })
    }
}
