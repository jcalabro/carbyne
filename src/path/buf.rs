use core::ffi::{CStr, c_char};
use core::fmt;
use core::mem::MaybeUninit;
use core::str;

use crate::alloc::{AllocError, Arena};
use crate::bytes::ByteBuf;

use super::slice::{Component, FilePath, PathError, PathSlice};

/// Bounded, mutable path builder maintaining an inline trailing NUL (`0x00`) invariant.
///
/// Backed by a caller-supplied stack slice or [`Arena`], `PathBuf` always reserves 1 byte
/// for the trailing NUL so [`Self::as_cstr`] and [`Self::as_file_path`] are O(1), zero-copy,
/// and zero-allocation.
pub struct PathBuf<'a> {
    // Invariant:
    // - `inner.capacity() >= 1`
    // - `inner.len() >= 1`
    // - `inner.as_bytes()[inner.len() - 1] == 0`
    // - `inner.as_bytes()[..inner.len() - 1]` contains NO `0x00` bytes.
    inner: ByteBuf<'a>,
}

impl fmt::Debug for PathBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.as_path_slice(), f)
    }
}

impl<'a> PathBuf<'a> {
    /// Wraps a stack or arena slice. Requires `buf.len() >= 1` for the mandatory trailing NUL.
    /// Usable path capacity is `buf.len() - 1`.
    #[inline]
    pub fn from_uninit_slice(buf: &'a mut [MaybeUninit<u8>]) -> Result<Self, PathError> {
        if buf.is_empty() {
            return Err(PathError::CapacityExceeded);
        }
        let mut inner = ByteBuf::from_uninit_slice(buf);
        inner.put_u8(0).map_err(|_| PathError::CapacityExceeded)?;
        Ok(Self { inner })
    }

    /// Allocates a `PathBuf` in `arena` that can hold up to `max_bytes` path bytes
    /// (allocating `max_bytes + 1` bytes to include the inline trailing NUL).
    #[inline]
    pub fn new_in(arena: &mut Arena<'a>, max_bytes: usize) -> Result<Self, AllocError> {
        let total = max_bytes.checked_add(1).ok_or(AllocError::LayoutOverflow)?;
        let mut inner = ByteBuf::new_in(arena, total)?;
        let _ = inner.put_u8(0);
        Ok(Self { inner })
    }

    /// Current path byte length, excluding the trailing NUL.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.inner.len().saturating_sub(1)
    }

    /// Maximum path byte length, excluding the trailing NUL.
    #[must_use]
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.inner.capacity().saturating_sub(1)
    }

    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.capacity().saturating_sub(self.len())
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes().split_at(self.len()).0
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes_with_nul(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    #[inline]
    pub const fn as_str(&self) -> Result<&str, str::Utf8Error> {
        str::from_utf8(self.as_bytes())
    }

    /// O(1), zero-copy view as a NUL-terminated `&CStr`.
    #[must_use]
    #[inline]
    #[allow(unsafe_code)]
    pub const fn as_cstr(&self) -> &CStr {
        // SAFETY: `PathBuf` maintains the invariant that `inner.as_bytes()` ends with `0x00`
        // and contains no interior NUL bytes.
        unsafe { CStr::from_bytes_with_nul_unchecked(self.inner.as_bytes()) }
    }

    /// O(1), zero-copy view as a [`FilePath`] for syscalls.
    #[must_use]
    #[inline]
    pub const fn as_file_path(&self) -> FilePath<'_> {
        FilePath::from_cstr(self.as_cstr())
    }

    /// O(1), zero-copy view as a [`PathSlice`].
    #[must_use]
    #[inline]
    pub const fn as_path_slice(&self) -> PathSlice<'_> {
        PathSlice::from_cstr(self.as_cstr())
    }

    #[must_use]
    #[inline]
    pub const fn as_c_ptr(&self) -> *const c_char {
        self.as_cstr().as_ptr()
    }

    /// Resets the path to empty (`""`, with trailing NUL at index 0).
    #[inline]
    pub fn clear(&mut self) {
        self.inner.clear();
        let _ = self.inner.put_u8(0);
    }

    /// Replaces the entire buffer with `path`.
    #[inline]
    pub fn set(&mut self, path: PathSlice<'_>) -> Result<(), PathError> {
        let bytes = path.as_bytes();
        if bytes.len() > self.capacity() {
            return Err(PathError::CapacityExceeded);
        }
        self.inner.clear();
        let _ = self.inner.put_slice(bytes);
        let _ = self.inner.put_u8(0);
        Ok(())
    }

    /// Validates `bytes` for interior NULs and replaces the buffer.
    #[inline]
    pub fn set_bytes(&mut self, bytes: &[u8]) -> Result<(), PathError> {
        let slice = PathSlice::from_bytes(bytes)?;
        self.set(slice)
    }

    /// Appends `path` following POSIX path join semantics.
    ///
    /// If `path` is absolute, it replaces the current contents. Otherwise, a `/` separator
    /// is inserted if `self` is non-empty and does not already end with `/`.
    pub fn push(&mut self, path: PathSlice<'_>) -> Result<(), PathError> {
        if path.is_absolute() {
            return self.set(path);
        }
        let add = path.as_bytes();
        if add.is_empty() {
            return Ok(());
        }
        let cur_len = self.len();
        let need_sep = cur_len > 0 && !self.as_path_slice().has_trailing_slash();
        let needed = add
            .len()
            .checked_add(usize::from(need_sep))
            .ok_or(PathError::CapacityExceeded)?;
        if needed > self.remaining() {
            return Err(PathError::CapacityExceeded);
        }

        // Remove trailing NUL, append separator + segment + trailing NUL.
        self.inner.truncate(cur_len);
        if need_sep {
            let _ = self.inner.put_u8(b'/');
        }
        let _ = self.inner.put_slice(add);
        let _ = self.inner.put_u8(0);
        Ok(())
    }

    /// Validates `bytes` and appends it via [`Self::push`].
    #[inline]
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), PathError> {
        let slice = PathSlice::from_bytes(bytes)?;
        self.push(slice)
    }

    /// Appends a single validated normal component (rejecting empty, `/`, `.`, `..`).
    pub fn push_component(&mut self, name: PathSlice<'_>) -> Result<(), PathError> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
            return Err(PathError::InvalidComponent);
        }
        self.push(name)
    }

    /// Truncates `self` to its [`PathSlice::parent`], returning `true` if modified.
    pub fn pop(&mut self) -> bool {
        let Some(parent) = self.as_path_slice().parent() else {
            return false;
        };
        let new_len = parent.len();
        self.inner.truncate(new_len);
        let _ = self.inner.put_u8(0);
        true
    }

    /// Lexically normalizes `src` into `self` without allocation.
    ///
    /// - Collapses repeated `/` and `.` segments.
    /// - Resolves `..` against preceding normal components.
    /// - Clamps `..` at `/` for absolute paths (`/../../a` -> `/a`).
    /// - Preserves leading `..` for relative paths (`a/../../b` -> `../b`).
    /// - Produces `.` when a non-empty relative path normalizes to empty (`./a/..` -> `.`).
    pub fn normalize_from(&mut self, src: PathSlice<'_>) -> Result<(), PathError> {
        self.normalize_impl(src, false)
    }

    /// Capability-safe lexical normalization into `self`.
    ///
    /// Rejects absolute paths and any `..` that would escape the capability directory root
    /// with [`PathError::EscapesRoot`].
    pub fn normalize_beneath(&mut self, src: PathSlice<'_>) -> Result<(), PathError> {
        if src.is_absolute() {
            return Err(PathError::EscapesRoot);
        }
        self.normalize_impl(src, true)
    }

    fn normalize_impl(&mut self, src: PathSlice<'_>, confine: bool) -> Result<(), PathError> {
        let prev_len = self.len();
        // We build directly in `self.inner` after clearing; if we hit an error we reset to empty.
        self.clear();

        if src.is_empty() {
            return Ok(());
        }

        let is_abs = src.is_absolute();
        if is_abs {
            if self.capacity() < 1 {
                return Err(PathError::CapacityExceeded);
            }
            self.inner.truncate(0);
            let _ = self.inner.put_u8(b'/');
            let _ = self.inner.put_u8(0);
        }

        let mut normal_depth = 0usize;
        for comp in src.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    if normal_depth > 0 {
                        self.pop_last_normalized_segment(is_abs);
                        normal_depth -= 1;
                    } else if is_abs {
                        // Clamp at `/` for absolute paths.
                    } else if confine {
                        self.clear();
                        return Err(PathError::EscapesRoot);
                    } else if self.append_normalized_segment(b"..", is_abs).is_err() {
                        self.clear();
                        return Err(PathError::CapacityExceeded);
                    }
                }
                Component::Normal(seg) => {
                    if self
                        .append_normalized_segment(seg.as_bytes(), is_abs)
                        .is_err()
                    {
                        self.clear();
                        return Err(PathError::CapacityExceeded);
                    }
                    normal_depth += 1;
                }
            }
        }

        // Non-empty relative path that collapsed completely becomes `.`.
        if !is_abs && self.is_empty() {
            if self.capacity() < 1 {
                let _ = prev_len;
                return Err(PathError::CapacityExceeded);
            }
            self.inner.truncate(0);
            let _ = self.inner.put_u8(b'.');
            let _ = self.inner.put_u8(0);
        }

        Ok(())
    }

    fn append_normalized_segment(&mut self, seg: &[u8], is_abs: bool) -> Result<(), PathError> {
        let cur_len = self.len();
        let need_sep = if is_abs { cur_len > 1 } else { cur_len > 0 };
        let needed = seg
            .len()
            .checked_add(usize::from(need_sep))
            .ok_or(PathError::CapacityExceeded)?;
        if needed > self.remaining() {
            return Err(PathError::CapacityExceeded);
        }
        self.inner.truncate(cur_len);
        if need_sep {
            let _ = self.inner.put_u8(b'/');
        }
        let _ = self.inner.put_slice(seg);
        let _ = self.inner.put_u8(0);
        Ok(())
    }

    fn pop_last_normalized_segment(&mut self, is_abs: bool) {
        let bytes = self.as_bytes();
        let mut i = bytes.len();
        while i > 0 {
            i -= 1;
            if bytes.get(i) == Some(&b'/') {
                let new_len = if is_abs && i == 0 { 1 } else { i };
                self.inner.truncate(new_len);
                let _ = self.inner.put_u8(0);
                return;
            }
        }
        self.clear();
    }
}

impl PartialEq<PathSlice<'_>> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &PathSlice<'_>) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq<[u8]> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        self.as_bytes() == other
    }
}

impl PartialEq<&[u8]> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_bytes() == *other
    }
}

impl PartialEq<str> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq<&str> for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq for PathBuf<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for PathBuf<'_> {}
