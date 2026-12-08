use core::ffi::{CStr, c_char};
use core::fmt;
use core::iter::FusedIterator;
use core::str;

use carbyne_sys::mem::{find_byte, rfind_byte};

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

        f.pad(msg)
    }
}

impl core::error::Error for PathError {}

/// Conversion into a validated NUL-free [`PathSlice`].
///
/// Already-validated types ([`PathSlice`], [`FilePath`], [`super::PathBuf`], `&CStr`) convert
/// infallibly with zero runtime scanning; raw `&str` and `&[u8]` validate once at the API boundary.
pub trait IntoPathSlice<'a> {
    fn into_path_slice(self) -> Result<PathSlice<'a>, PathError>;
}

impl<'a> IntoPathSlice<'a> for PathSlice<'a> {
    #[inline]
    fn into_path_slice(self) -> Result<Self, PathError> {
        Ok(self)
    }
}

impl<'a> IntoPathSlice<'a> for FilePath<'a> {
    #[inline]
    fn into_path_slice(self) -> Result<PathSlice<'a>, PathError> {
        Ok(self.as_slice())
    }
}

impl<'a> IntoPathSlice<'a> for &'a super::PathBuf<'_> {
    #[inline]
    fn into_path_slice(self) -> Result<PathSlice<'a>, PathError> {
        Ok(self.as_path_slice())
    }
}

impl<'a> IntoPathSlice<'a> for &'a CStr {
    #[inline]
    fn into_path_slice(self) -> Result<PathSlice<'a>, PathError> {
        Ok(PathSlice::from_cstr(self))
    }
}

impl<'a> IntoPathSlice<'a> for &'a [u8] {
    #[inline]
    fn into_path_slice(self) -> Result<PathSlice<'a>, PathError> {
        PathSlice::from_bytes(self)
    }
}

impl<'a, const N: usize> IntoPathSlice<'a> for &'a [u8; N] {
    #[inline]
    fn into_path_slice(self) -> Result<PathSlice<'a>, PathError> {
        PathSlice::from_bytes(self.as_slice())
    }
}

impl<'a> IntoPathSlice<'a> for &'a str {
    #[inline]
    fn into_path_slice(self) -> Result<PathSlice<'a>, PathError> {
        PathSlice::from_utf8(self)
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
    #[inline]
    pub const fn components(self) -> Components<'a> {
        Components::new(self.bytes)
    }

    /// Returns the final normal component of the path, or `None` if the path has no normal
    /// terminal component (e.g. `""`, `"/"`, `"."`, or ending in `".."`).
    #[must_use]
    #[inline]
    pub fn file_name(self) -> Option<Self> {
        match self.components().next_back() {
            Some(Component::Normal(name)) => Some(name),
            _ => None,
        }
    }

    /// Returns the portion of [`Self::file_name`] before the final `.`, if any.
    #[must_use]
    pub fn file_stem(self) -> Option<Self> {
        let name = self.file_name()?;
        let bytes = name.as_bytes();
        match rfind_byte(bytes, b'.') {
            None | Some(0) => Some(name),
            Some(idx) => Some(Self::from_validated(bytes.split_at(idx).0)),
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

        Some(Self::from_validated(bytes.split_at(dot.wrapping_add(1)).1))
    }

    /// Returns the path without its final component, or `None` if there is no parent.
    #[must_use]
    #[inline]
    pub fn parent(self) -> Option<Self> {
        let mut comps = self.components();
        match comps.next_back()? {
            Component::Normal(_) | Component::CurDir | Component::ParentDir => {
                Some(comps.as_path())
            }
            Component::RootDir => None,
        }
    }

    /// Returns `true` if `self` starts with all components of `base`.
    #[must_use]
    pub fn starts_with(self, base: Self) -> bool {
        let mut a = self.components();
        let mut b = base.components();
        for bc in &mut b {
            if a.next() != Some(bc) {
                return false;
            }
        }

        true
    }

    /// Returns `true` if `self` ends with all components of `child`.
    #[must_use]
    pub fn ends_with(self, child: Self) -> bool {
        let mut a = self.components();
        let mut b = child.components();
        while let Some(bc) = b.next_back() {
            if a.next_back() != Some(bc) {
                return false;
            }
        }

        true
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

impl<'a> Component<'a> {
    #[must_use]
    #[inline]
    pub const fn as_slice(self) -> PathSlice<'a> {
        match self {
            Self::RootDir => PathSlice::ROOT,
            Self::CurDir => PathSlice::from_validated(b"."),
            Self::ParentDir => PathSlice::from_validated(b".."),
            Self::Normal(s) => s,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum State {
    StartDir = 0,
    Body = 1,
    Done = 2,
}

/// Zero-allocation double-ended iterator over the lexical components of a [`PathSlice`].
#[derive(Debug, Clone)]
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct Components<'a> {
    path: &'a [u8],
    has_physical_root: bool,
    has_cur_dir: bool,
    front: State,
    back: State,
}

impl<'a> Components<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        let has_physical_root = matches!(bytes.first(), Some(&b'/'));
        let has_cur_dir = !has_physical_root && matches!(bytes, [b'.'] | [b'.', b'/', ..]);
        Self {
            path: bytes,
            has_physical_root,
            has_cur_dir,
            front: State::StartDir,
            back: State::Body,
        }
    }

    /// Extracts a [`PathSlice`] corresponding to the portion of the path remaining for iteration.
    #[must_use]
    #[inline]
    pub fn as_path(&self) -> PathSlice<'a> {
        let mut comps = self.clone();
        if comps.front == State::Body {
            comps.trim_left();
        }

        if comps.back == State::Body {
            comps.trim_right();
        }

        PathSlice::from_validated(comps.path)
    }

    #[inline]
    const fn len_before_body(&self) -> usize {
        if matches!(self.front, State::StartDir) && (self.has_physical_root || self.has_cur_dir) {
            1
        } else {
            0
        }
    }

    #[inline]
    const fn finished(&self) -> bool {
        matches!(self.front, State::Done)
            || matches!(self.back, State::Done)
            || (self.front as u8) > (self.back as u8)
    }

    #[inline]
    const fn parse_single_component(comp: &'a [u8]) -> Option<Component<'a>> {
        match comp {
            b"" | b"." => None,
            b".." => Some(Component::ParentDir),
            _ => Some(Component::Normal(PathSlice::from_validated(comp))),
        }
    }

    #[inline]
    fn parse_next_component(&self) -> (usize, Option<Component<'a>>) {
        let (extra, comp) = find_byte(self.path, b'/').map_or((0usize, self.path), |idx| {
            (1usize, self.path.split_at(idx).0)
        });

        (
            comp.len().wrapping_add(extra),
            Self::parse_single_component(comp),
        )
    }

    #[inline]
    fn parse_next_component_back(&self, start: usize) -> (usize, Option<Component<'a>>) {
        let (_, body) = self.path.split_at(start);
        let (extra, comp) = rfind_byte(body, b'/').map_or((0usize, body), |idx| {
            (1usize, body.split_at(idx.wrapping_add(1)).1)
        });

        (
            comp.len().wrapping_add(extra),
            Self::parse_single_component(comp),
        )
    }

    #[inline]
    const fn trim_left(&mut self) {
        loop {
            match self.path {
                [b'/', rest @ ..] | [b'.', b'/', rest @ ..] => self.path = rest,
                [b'.'] => {
                    self.path = b"";
                    return;
                }
                _ => return,
            }
        }
    }

    #[inline]
    const fn trim_right(&mut self) {
        let start = self.len_before_body();
        loop {
            if self.path.len() <= start {
                return;
            }

            let (_, body) = self.path.split_at(start);
            let trim_n = match body {
                [.., b'/'] | [b'.'] => 1usize,
                [.., b'/', b'.'] => 2usize,
                _ => return,
            };

            let new_len = self.path.len().wrapping_sub(trim_n);
            self.path = self.path.split_at(new_len).0;
        }
    }
}

impl AsRef<[u8]> for Components<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_path().as_bytes()
    }
}

impl<'a> Iterator for Components<'a> {
    type Item = Component<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.finished() {
            match self.front {
                State::Body => {
                    self.trim_left();
                    if self.path.is_empty() {
                        self.front = State::Done;
                    } else {
                        let (size, comp) = self.parse_next_component();
                        self.path = self.path.split_at(size).1;
                        if comp.is_some() {
                            return comp;
                        }
                    }
                }
                State::StartDir => {
                    self.front = State::Body;
                    if self.has_physical_root {
                        self.path = self.path.split_at(1).1;
                        return Some(Component::RootDir);
                    } else if self.has_cur_dir {
                        self.path = self.path.split_at(1).1;
                        return Some(Component::CurDir);
                    }
                }
                State::Done => break,
            }
        }

        None
    }
}

impl DoubleEndedIterator for Components<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        while !self.finished() {
            match self.back {
                State::Body => {
                    self.trim_right();
                    let start = self.len_before_body();
                    if self.path.len() <= start {
                        self.back = State::StartDir;
                    } else {
                        let (size, comp) = self.parse_next_component_back(start);
                        let new_len = self.path.len().wrapping_sub(size);
                        self.path = self.path.split_at(new_len).0;
                        if comp.is_some() {
                            return comp;
                        }
                    }
                }
                State::StartDir => {
                    self.back = State::Done;
                    if self.has_physical_root {
                        let new_len = self.path.len().wrapping_sub(1);
                        self.path = self.path.split_at(new_len).0;
                        return Some(Component::RootDir);
                    } else if self.has_cur_dir {
                        let new_len = self.path.len().wrapping_sub(1);
                        self.path = self.path.split_at(new_len).0;
                        return Some(Component::CurDir);
                    }
                }
                State::Done => break,
            }
        }

        None
    }
}

impl FusedIterator for Components<'_> {}
