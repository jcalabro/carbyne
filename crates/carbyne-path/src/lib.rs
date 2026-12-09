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

//! Zero-allocation NUL-free paths, inline-NUL-terminated `PathBuf`, and capability FS flags.

mod buf;
#[forbid(unsafe_code)]
mod cap;
#[forbid(unsafe_code)]
mod slice;

pub use buf::PathBuf;
pub use cap::{
    DirFd, FallocateMode, FileMode, OpenFlags, OpenHow, OpenHowError, RenameFlags, ResolveFlags,
    UnlinkFlags,
};
pub use carbyne_sys::os::fs::LeafName;
pub use slice::{Component, Components, FilePath, IntoPathSlice, PathError, PathSlice};

/// Extension methods on [`carbyne_alloc::Arena`] for carving NUL-terminated path builders.
pub trait ArenaPathExt<'a> {
    fn carve_path_buf(
        &mut self,
        max_bytes: usize,
    ) -> Result<PathBuf<'a>, carbyne_alloc::AllocError>;
}

impl<'a> ArenaPathExt<'a> for carbyne_alloc::Arena<'a> {
    #[inline]
    fn carve_path_buf(
        &mut self,
        max_bytes: usize,
    ) -> Result<PathBuf<'a>, carbyne_alloc::AllocError> {
        PathBuf::new_in(self, max_bytes)
    }
}
