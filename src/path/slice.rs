use core::ffi::{CStr, c_char};
use core::fmt;
use core::str;

use crate::mem::find_byte;

/// Error returned when validating or constructing a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathError {
    /// Input contained an interior NUL (`0x00`) byte.
    InteriorNul,
    /// Backing buffer lacked room for the path bytes plus the mandatory trailing NUL.
    CapacityExceeded,
    /// Component was empty, `.`, `..`, or contained a `/` separator.
    InvalidComponent,
    /// Path was absolute or traversed above the capability directory root via `..`.
    EscapesRoot,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InteriorNul => "path contains interior NUL byte",
            Self::CapacityExceeded => "path exceeds buffer capacity",
            Self::InvalidComponent => "invalid single path component",
            Self::EscapesRoot => "path escapes capability root",
        };
        f.write_str(msg)
    }
}

/// Borrowed, validated NUL-free path byte slice.
///
/// May represent any path or sub-path (such as `parent()` or `file_name()`) without
/// requiring a trailing NUL byte. For zero-copy syscall arguments, use [`FilePath`]
/// or [`super::PathBuf`].
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathSlice<'a> {
    bytes: &'a [u8],
}

impl<'a> PathSlice<'a> {
    pub const EMPTY: Self = Self { bytes: b"" };
    pub const ROOT: Self = Self { bytes: b"/" };

    /// Validates that `bytes` contains no NUL (`0x00`) byte and wraps it as a `PathSlice`.
    #[inline]
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, PathError> {
        if find_byte(bytes, 0).is_some() {
            return Err(PathError::InteriorNul);
        }
        Ok(Self { bytes })
    }

    /// Validates that `s` contains no NUL byte and wraps it as a `PathSlice`.
    #[inline]
    pub fn from_utf8(s: &'a str) -> Result<Self, PathError> {
        Self::from_bytes(s.as_bytes())
    }

    /// Wraps a `&CStr` without scanning (`CStr` is guaranteed NUL-free internally).
    #[must_use]
    #[inline]
    pub const fn from_cstr(cstr: &'a CStr) -> Self {
        Self {
            bytes: cstr.to_bytes(),
        }
    }

    /// Internal constructor for slices already proven to be sub-slices of a valid `PathSlice`.
    #[inline]
    pub(super) const fn from_validated(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }

    #[inline]
    pub const fn as_str(self) -> Result<&'a str, str::Utf8Error> {
        str::from_utf8(self.bytes)
    }

    #[must_use]
    #[inline]
    pub const fn len(self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_absolute(self) -> bool {
        matches!(self.bytes.first(), Some(&b'/'))
    }

    #[must_use]
    #[inline]
    pub const fn is_relative(self) -> bool {
        !self.is_absolute()
    }

    #[must_use]
    #[inline]
    pub const fn has_trailing_slash(self) -> bool {
        matches!(self.bytes.last(), Some(&b'/'))
    }

    /// Returns an iterator over lexical components of this path.
    #[must_use]
    #[inline]
    pub const fn components(self) -> Components<'a> {
        Components::new(self.bytes)
    }

    /// Returns the final normal component of the path, or `None` if the path ends in `/` or `..`.
    #[must_use]
    pub fn file_name(self) -> Option<Self> {
        let mut last = None;
        for comp in self.components() {
            last = Some(comp);
        }
        match last {
            Some(Component::Normal(name)) => Some(name),
            _ => None,
        }
    }

    /// Returns the portion of [`Self::file_name`] before the final `.`, if any.
    #[must_use]
    pub fn file_stem(self) -> Option<Self> {
        let name = self.file_name()?;
        let bytes = name.as_bytes();
        let dot = rfind_byte(bytes, b'.');
        match dot {
            None | Some(0) => Some(name),
            Some(idx) => bytes.get(..idx).map(Self::from_validated),
        }
    }

    /// Returns the extension of [`Self::file_name`] after the final `.`, if any.
    #[must_use]
    pub fn extension(self) -> Option<Self> {
        let name = self.file_name()?;
        let bytes = name.as_bytes();
        let dot = rfind_byte(bytes, b'.')?;
        if dot == 0 {
            return None;
        }
        bytes.get(dot + 1..).map(Self::from_validated)
    }

    /// Returns the path without its final component, or `None` if there is no parent.
    #[must_use]
    pub fn parent(self) -> Option<Self> {
        if self.bytes.is_empty() {
            return None;
        }
        // Strip trailing slashes, keeping a single `/` if the entire path is slashes.
        let mut end = self.bytes.len();
        while end > 0 && self.bytes.get(end - 1) == Some(&b'/') {
            end -= 1;
        }
        if end == 0 {
            // Path was `/` or `///`.
            return None;
        }
        // Strip final component bytes.
        while end > 0 && self.bytes.get(end - 1) != Some(&b'/') {
            end -= 1;
        }
        // Strip slashes separating parent and final component, preserving leading `/`.
        while end > 1 && self.bytes.get(end - 1) == Some(&b'/') {
            end -= 1;
        }
        self.bytes.get(..end).map(Self::from_validated)
    }

    /// Returns `true` if `self` starts with all components of `base`.
    #[must_use]
    pub fn starts_with(self, base: Self) -> bool {
        let mut a = self.components();
        let mut b = base.components();
        loop {
            match b.next() {
                None => return true,
                Some(bc) => {
                    if a.next() != Some(bc) {
                        return false;
                    }
                }
            }
        }
    }

    /// Returns `true` if `self` is relative and lexical traversal never escapes depth 0.
    #[must_use]
    pub fn is_lexically_beneath(self) -> bool {
        if self.is_absolute() {
            return false;
        }
        let mut depth = 0usize;
        for comp in self.components() {
            match comp {
                Component::RootDir => return false,
                Component::CurDir => {}
                Component::ParentDir => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                Component::Normal(_) => {
                    depth = depth.saturating_add(1);
                }
            }
        }
        true
    }
}

impl fmt::Debug for PathSlice<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_str() {
            Ok(s) => fmt::Debug::fmt(s, f),
            Err(_) => fmt::Debug::fmt(self.bytes, f),
        }
    }
}

impl AsRef<[u8]> for PathSlice<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.bytes
    }
}

/// Borrowed, validated NUL-free AND NUL-terminated path ready for zero-copy Linux syscalls.
///
/// Construct zero-cost from a C-string literal (`FilePath::from_cstr(c"etc/hosts")`) or
/// borrow directly from a [`super::PathBuf`] via [`super::PathBuf::as_file_path`].
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilePath<'a> {
    cstr: &'a CStr,
}

impl<'a> FilePath<'a> {
    #[must_use]
    #[inline]
    pub const fn from_cstr(cstr: &'a CStr) -> Self {
        Self { cstr }
    }

    #[must_use]
    #[inline]
    pub const fn as_cstr(self) -> &'a CStr {
        self.cstr
    }

    #[must_use]
    #[inline]
    pub const fn as_c_ptr(self) -> *const c_char {
        self.cstr.as_ptr()
    }

    #[must_use]
    #[inline]
    pub const fn as_slice(self) -> PathSlice<'a> {
        PathSlice::from_cstr(self.cstr)
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.cstr.to_bytes()
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes_with_nul(self) -> &'a [u8] {
        self.cstr.to_bytes_with_nul()
    }

    #[inline]
    pub const fn as_str(self) -> Result<&'a str, str::Utf8Error> {
        self.cstr.to_str()
    }

    #[must_use]
    #[inline]
    pub const fn len(self) -> usize {
        self.cstr.to_bytes().len()
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.cstr.to_bytes().is_empty()
    }

    #[must_use]
    #[inline]
    pub const fn is_absolute(self) -> bool {
        self.as_slice().is_absolute()
    }

    #[must_use]
    #[inline]
    pub const fn is_relative(self) -> bool {
        self.as_slice().is_relative()
    }
}

impl fmt::Debug for FilePath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.as_slice(), f)
    }
}

impl<'a> From<&'a CStr> for FilePath<'a> {
    #[inline]
    fn from(cstr: &'a CStr) -> Self {
        Self::from_cstr(cstr)
    }
}

/// A single lexical component of a POSIX path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Component<'a> {
    /// Leading `/` root directory.
    RootDir,
    /// Current directory `.` (only yielded when leading).
    CurDir,
    /// Parent directory `..`.
    ParentDir,
    /// A normal path segment containing no `/` and no NUL bytes.
    Normal(PathSlice<'a>),
}

/// Zero-allocation iterator over the lexical components of a [`PathSlice`].
#[derive(Debug, Clone)]
pub struct Components<'a> {
    rest: &'a [u8],
    started: bool,
}

impl<'a> Components<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            started: false,
        }
    }
}

impl<'a> Iterator for Components<'a> {
    type Item = Component<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.started {
            self.started = true;
            if matches!(self.rest.first(), Some(&b'/')) {
                self.rest = trim_leading_slashes(self.rest);
                return Some(Component::RootDir);
            }
            // Preserve a single leading `.` component (e.g. `.` or `./a`).
            if self.rest == b"." {
                self.rest = b"";
                return Some(Component::CurDir);
            }
            if let Some(after) = self.rest.strip_prefix(b"./") {
                self.rest = trim_leading_slashes(after);
                return Some(Component::CurDir);
            }
        }

        loop {
            self.rest = trim_leading_slashes(self.rest);
            if self.rest.is_empty() {
                return None;
            }
            let seg_end = find_byte(self.rest, b'/').unwrap_or(self.rest.len());
            let (seg, after) = self.rest.split_at(seg_end);
            self.rest = after;

            if seg == b"." {
                continue;
            }
            if seg == b".." {
                return Some(Component::ParentDir);
            }
            return Some(Component::Normal(PathSlice::from_validated(seg)));
        }
    }
}

#[inline]
fn trim_leading_slashes(mut bytes: &[u8]) -> &[u8] {
    while let Some(rest) = bytes.strip_prefix(b"/") {
        bytes = rest;
    }
    bytes
}

#[inline]
fn rfind_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes.get(i) == Some(&needle) {
            return Some(i);
        }
    }
    None
}
