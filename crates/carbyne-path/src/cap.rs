use core::fmt;
use core::ops::{BitAnd, BitOr};

use carbyne_sys::Fd;
use carbyne_sys::os::fs as os_fs;

/// Opaque capability handle representing an open directory descriptor (or process CWD)
/// for `*at` filesystem operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirFd {
    inner: Option<Fd>,
}

impl DirFd {
    /// Sentinel representing the process current working directory (translated to `AT_FDCWD`
    /// inside `carbyne-sys::imp`). Prefer an explicit opened directory capability whenever possible.
    pub const CWD: Self = Self { inner: None };

    #[must_use]
    #[inline]
    pub const fn from_fd(fd: Fd) -> Self {
        Self { inner: Some(fd) }
    }

    #[must_use]
    #[inline]
    pub const fn as_fd(self) -> Option<Fd> {
        self.inner
    }

    #[must_use]
    #[inline]
    pub const fn is_cwd(self) -> bool {
        self.inner.is_none()
    }
}

/// POSIX file permission mode bits (validated to `0o7777`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileMode(u32);

impl FileMode {
    pub const ZERO: Self = Self(0);
    pub const PRIVATE_FILE: Self = Self(0o600);
    pub const STANDARD_FILE: Self = Self(0o644);
    pub const PRIVATE_DIR: Self = Self(0o700);
    pub const STANDARD_DIR: Self = Self(0o755);

    const VALID_MASK: u32 = 0o7777;

    /// Validates that `bits` only sets permission/special bits within `0o7777`.
    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::VALID_MASK) != 0 {
            return None;
        }

        Some(Self(bits))
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// OS-neutral semantic file open flags translated into native kernel bitmasks inside `carbyne-sys::imp`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenFlags(u32);

impl OpenFlags {
    /// Read-only access mode (`0`). Inspect access mode via [`Self::access_mode`] or [`Self::is_read_only`].
    pub const RDONLY: Self = Self(0);
    pub const WRONLY: Self = Self(1 << 0);
    pub const RDWR: Self = Self(1 << 1);
    pub const ACCMODE: Self = Self(Self::WRONLY.0 | Self::RDWR.0);

    pub const CREAT: Self = Self(1 << 2);
    pub const EXCL: Self = Self(1 << 3);
    pub const TRUNC: Self = Self(1 << 4);
    pub const APPEND: Self = Self(1 << 5);
    pub const NONBLOCK: Self = Self(1 << 6);
    pub const DIRECTORY: Self = Self(1 << 7);
    pub const NOFOLLOW: Self = Self(1 << 8);
    pub const CLOEXEC: Self = Self(1 << 9);
    pub const DIRECT: Self = Self(1 << 10);
    pub const SYNC: Self = Self(1 << 11);
    pub const DSYNC: Self = Self(1 << 12);

    const ALL_KNOWN: u32 = Self::WRONLY.0
        | Self::RDWR.0
        | Self::CREAT.0
        | Self::EXCL.0
        | Self::TRUNC.0
        | Self::APPEND.0
        | Self::NONBLOCK.0
        | Self::DIRECTORY.0
        | Self::NOFOLLOW.0
        | Self::CLOEXEC.0
        | Self::DIRECT.0
        | Self::SYNC.0
        | Self::DSYNC.0;

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    #[inline]
    pub const fn access_mode(self) -> Self {
        Self(self.0 & Self::ACCMODE.0)
    }

    #[must_use]
    #[inline]
    pub const fn is_read_only(self) -> bool {
        (self.0 & Self::ACCMODE.0) == Self::RDONLY.0
    }

    #[must_use]
    #[inline]
    pub const fn is_write_only(self) -> bool {
        (self.0 & Self::ACCMODE.0) == Self::WRONLY.0
    }

    #[must_use]
    #[inline]
    pub const fn is_read_write(self) -> bool {
        (self.0 & Self::ACCMODE.0) == Self::RDWR.0
    }

    #[must_use]
    #[inline]
    pub const fn requires_mode(self) -> bool {
        self.contains(Self::CREAT)
    }

    #[must_use]
    #[inline]
    pub const fn access_mode_valid(self) -> bool {
        (self.0 & Self::ACCMODE.0) != Self::ACCMODE.0
    }

    /// Translates to [`carbyne_sys::os::fs::OpenFlags`].
    #[must_use]
    pub const fn to_os(self) -> os_fs::OpenFlags {
        let mut out = if self.is_read_write() {
            os_fs::OpenFlags::READ_WRITE
        } else if self.is_write_only() {
            os_fs::OpenFlags::WRITE
        } else {
            os_fs::OpenFlags::READ
        };

        if self.contains(Self::CREAT) {
            out = out.union(os_fs::OpenFlags::CREATE);
        }

        if self.contains(Self::EXCL) {
            out = out.union(os_fs::OpenFlags::EXCLUSIVE);
        }

        if self.contains(Self::TRUNC) {
            out = out.union(os_fs::OpenFlags::TRUNCATE);
        }

        if self.contains(Self::APPEND) {
            out = out.union(os_fs::OpenFlags::APPEND);
        }

        if self.contains(Self::NONBLOCK) {
            out = out.union(os_fs::OpenFlags::NONBLOCK);
        }

        if self.contains(Self::DIRECTORY) {
            out = out.union(os_fs::OpenFlags::DIRECTORY);
        }

        if self.contains(Self::NOFOLLOW) {
            out = out.union(os_fs::OpenFlags::NOFOLLOW);
        }

        if self.contains(Self::CLOEXEC) {
            out = out.union(os_fs::OpenFlags::CLOEXEC);
        }

        if self.contains(Self::DIRECT) {
            out = out.union(os_fs::OpenFlags::DIRECT);
        }

        if self.contains(Self::SYNC) {
            out = out.union(os_fs::OpenFlags::SYNC);
        }

        if self.contains(Self::DSYNC) {
            out = out.union(os_fs::OpenFlags::DSYNC);
        }

        out
    }
}

impl BitOr for OpenFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for OpenFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// OS-neutral path-resolution confinement flags translated per-OS inside `carbyne-sys::imp`.
///
/// Defaults to [`Self::BENEATH`] so relative capability opens cannot escape their `DirFd`.
/// Linux-only `openat2` flags (`NO_XDEV`, `NO_MAGICLINKS`, `IN_ROOT`, `CACHED`) live in
/// `carbyne_sys::os::linux`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolveFlags(u8);

impl ResolveFlags {
    pub const NONE: Self = Self(0);

    /// Prevent path resolution from escaping beneath `dirfd` (`RESOLVE_BENEATH` / `O_RESOLVE_BENEATH`).
    pub const BENEATH: Self = Self(1 << 0);

    /// Block all symbolic link resolution (`RESOLVE_NO_SYMLINKS` / `O_NOFOLLOW_ANY`).
    pub const NO_SYMLINKS: Self = Self(1 << 1);

    /// Default resolution policy: confined beneath `dirfd`.
    pub const DEFAULT: Self = Self::BENEATH;

    /// Strict portable capability policy: confined beneath `dirfd` with no symlink traversal.
    pub const CONFINED: Self = Self(Self::BENEATH.0 | Self::NO_SYMLINKS.0);

    const ALL_KNOWN: u8 = Self::BENEATH.0 | Self::NO_SYMLINKS.0;

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if (bits & !Self::ALL_KNOWN) != 0 {
            return None;
        }

        Some(Self(bits))
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    #[inline]
    pub const fn is_valid(self) -> bool {
        (self.0 & !Self::ALL_KNOWN) == 0
    }

    /// Translates to [`carbyne_sys::os::fs::ResolveMode`].
    #[must_use]
    pub const fn to_os(self) -> os_fs::ResolveMode {
        let mut out = os_fs::ResolveMode::NONE;
        if self.contains(Self::BENEATH) {
            out = out.union(os_fs::ResolveMode::BENEATH);
        }

        if self.contains(Self::NO_SYMLINKS) {
            out = out.union(os_fs::ResolveMode::NO_SYMLINKS);
        }

        out
    }
}

impl Default for ResolveFlags {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl BitOr for ResolveFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for ResolveFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Validation error returned when constructing an [`OpenHow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpenHowError {
    /// Access mode bits were invalid.
    InvalidAccessMode,

    /// Flags contained unknown bits or an illegal combination.
    InvalidFlags,

    /// Resolve flags contained invalid or conflicting bits.
    ConflictingResolveFlags,

    /// Non-zero `mode` was supplied without `CREAT`.
    UnexpectedMode,
}

impl fmt::Display for OpenHowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidAccessMode => "invalid open access mode",
            Self::InvalidFlags => "invalid or conflicting open flags",
            Self::ConflictingResolveFlags => "conflicting open resolve flags",
            Self::UnexpectedMode => "unexpected non-zero mode without CREAT",
        };

        f.pad(msg)
    }
}

impl core::error::Error for OpenHowError {}

/// OS-neutral bitflags for `unlink_at`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct UnlinkFlags(u8);

impl UnlinkFlags {
    pub const NONE: Self = Self(0);

    /// Remove an empty directory.
    pub const REMOVEDIR: Self = Self(1 << 0);

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    #[inline]
    pub const fn to_os(self) -> os_fs::UnlinkFlags {
        if self.contains(Self::REMOVEDIR) {
            os_fs::UnlinkFlags::REMOVE_DIR
        } else {
            os_fs::UnlinkFlags::NONE
        }
    }
}

impl BitOr for UnlinkFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for UnlinkFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// OS-neutral bitflags for `rename_at`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RenameFlags(u8);

impl RenameFlags {
    pub const NONE: Self = Self(0);

    /// Fail with `AlreadyExists` if the target path already exists (`RENAME_NOREPLACE` / `RENAME_EXCL`).
    pub const NOREPLACE: Self = Self(1 << 0);

    /// Atomically exchange two existing paths (`RENAME_EXCHANGE` / `RENAME_SWAP`).
    pub const EXCHANGE: Self = Self(1 << 1);

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn to_os(self) -> os_fs::RenameFlags {
        let mut out = os_fs::RenameFlags::NONE;
        if self.contains(Self::NOREPLACE) {
            out = out.union(os_fs::RenameFlags::NO_REPLACE);
        }

        if self.contains(Self::EXCHANGE) {
            out = out.union(os_fs::RenameFlags::EXCHANGE);
        }

        out
    }
}

impl BitOr for RenameFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for RenameFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// OS-neutral space allocation / hole-punching modes.
///
/// Linux-only `COLLAPSE_RANGE` and `ZERO_RANGE` live in `carbyne_sys::os::linux`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FallocateMode(u8);

impl FallocateMode {
    /// Allocate and extend file size if `offset + len > size`.
    pub const ALLOCATE: Self = Self(0);

    /// Allocate space without changing apparent file size.
    pub const KEEP_SIZE: Self = Self(1 << 0);

    /// Deallocate range and zero-fill reads (requires `KEEP_SIZE`).
    pub const PUNCH_HOLE: Self = Self(1 << 1);

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for FallocateMode {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for FallocateMode {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Validated OS-neutral file open specification (flags, mode, and confinement policy).
///
/// Safe constructors default `resolve` to [`ResolveFlags::BENEATH`] and include [`OpenFlags::CLOEXEC`].
/// Platform backends translate `OpenHow` to native kernel structures (`struct open_how` on Linux,
/// `openat` flags + `F_NOCACHE` on Darwin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenHow {
    flags: OpenFlags,
    mode: FileMode,
    resolve: ResolveFlags,
}

impl OpenHow {
    /// Constructs a validated `OpenHow`, automatically enforcing [`OpenFlags::CLOEXEC`].
    pub const fn new(
        flags: OpenFlags,
        mode: FileMode,
        resolve: ResolveFlags,
    ) -> Result<Self, OpenHowError> {
        if !flags.access_mode_valid() {
            return Err(OpenHowError::InvalidAccessMode);
        }

        if (flags.0 & !OpenFlags::ALL_KNOWN) != 0 {
            return Err(OpenHowError::InvalidFlags);
        }

        if !resolve.is_valid() {
            return Err(OpenHowError::ConflictingResolveFlags);
        }

        if !flags.requires_mode() && mode.bits() != 0 {
            return Err(OpenHowError::UnexpectedMode);
        }

        Ok(Self {
            flags: flags.union(OpenFlags::CLOEXEC),
            mode,
            resolve,
        })
    }

    /// Read-only open confined beneath `dirfd` (`RDONLY | CLOEXEC`, `BENEATH`).
    #[must_use]
    #[inline]
    pub const fn read_only() -> Self {
        Self {
            flags: OpenFlags::RDONLY.union(OpenFlags::CLOEXEC),
            mode: FileMode::ZERO,
            resolve: ResolveFlags::BENEATH,
        }
    }

    /// Read-write create-or-open confined beneath `dirfd`.
    #[must_use]
    #[inline]
    pub const fn create_read_write(mode: FileMode) -> Self {
        Self {
            flags: OpenFlags::RDWR
                .union(OpenFlags::CREAT)
                .union(OpenFlags::CLOEXEC),
            mode,
            resolve: ResolveFlags::BENEATH,
        }
    }

    /// Opens a directory capability handle (`RDONLY | DIRECTORY | CLOEXEC`, `BENEATH`).
    #[must_use]
    #[inline]
    pub const fn open_dir() -> Self {
        Self {
            flags: OpenFlags::RDONLY
                .union(OpenFlags::DIRECTORY)
                .union(OpenFlags::CLOEXEC),
            mode: FileMode::ZERO,
            resolve: ResolveFlags::BENEATH,
        }
    }

    /// Returns a copy with updated `resolve` flags if valid.
    #[inline]
    pub const fn with_resolve(self, resolve: ResolveFlags) -> Result<Self, OpenHowError> {
        if !resolve.is_valid() {
            return Err(OpenHowError::ConflictingResolveFlags);
        }

        Ok(Self {
            flags: self.flags,
            mode: self.mode,
            resolve,
        })
    }

    #[must_use]
    #[inline]
    pub const fn open_flags(self) -> OpenFlags {
        self.flags
    }

    #[must_use]
    #[inline]
    pub const fn file_mode(self) -> FileMode {
        self.mode
    }

    #[must_use]
    #[inline]
    pub const fn resolve_flags(self) -> ResolveFlags {
        self.resolve
    }

    /// Returns a copy with [`OpenFlags::DIRECT`] added.
    #[inline]
    pub const fn with_direct(self) -> Result<Self, OpenHowError> {
        Ok(Self {
            flags: self.flags.union(OpenFlags::DIRECT),
            mode: self.mode,
            resolve: self.resolve,
        })
    }

    /// Returns a copy with [`OpenFlags::CLOEXEC`] cleared for direct fixed-file opens.
    #[must_use]
    #[inline]
    pub const fn for_fixed_file(self) -> Self {
        Self {
            flags: OpenFlags::from_bits(self.flags.bits() & !OpenFlags::CLOEXEC.bits()),
            mode: self.mode,
            resolve: self.resolve,
        }
    }
}
