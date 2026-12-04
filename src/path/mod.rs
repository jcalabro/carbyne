//! Zero-allocation NUL-free paths, inline-NUL-terminated `PathBuf`, and capability FS flags.

mod buf;
#[forbid(unsafe_code)]
mod cap;
#[forbid(unsafe_code)]
mod slice;

pub use buf::PathBuf;
pub use cap::{DirFd, FileMode, OpenFlags, OpenHow, OpenHowError, ResolveFlags};
pub use slice::{Component, Components, FilePath, PathError, PathSlice};
