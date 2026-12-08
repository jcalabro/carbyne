use core::fmt;
use core::mem::{align_of, size_of};
use core::ops::{BitAnd, BitOr};

use carbyne_sys::Fd;

/// Typed capability handle representing an open directory descriptor for `*at` / `openat2` syscalls.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirFd(Fd);

impl DirFd {
    /// Linux `AT_FDCWD` (`-100`) sentinel: resolve relative paths against the process CWD.
    ///
    /// Prefer an explicit opened directory capability over `AT_FDCWD` whenever possible.
    pub const AT_FDCWD: Self = Self(Fd::from_raw(-100));

    #[must_use]
    #[inline]
    pub const fn from_fd(fd: Fd) -> Self {
        Self(fd)
    }

    #[must_use]
    #[inline]
    pub const fn as_fd(self) -> Fd {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn as_raw(self) -> i32 {
        self.0.as_raw()
    }

    #[must_use]
    #[inline]
    pub const fn is_at_fdcwd(self) -> bool {
        self.0.as_raw() == -100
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

/// Typed Linux `openat` / `openat2` flags with architecture-accurate ABI bit values.
///
/// Note: On Linux, `O_DIRECTORY`, `O_NOFOLLOW`, `O_DIRECT`, `O_LARGEFILE`, and `O_TMPFILE`
/// have different numeric values on `aarch64` than on `x86_64`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenFlags(u64);

impl OpenFlags {
    /// Read-only access mode (`0`). Because its bit pattern is zero, inspect access mode via
    /// [`Self::access_mode`] or [`Self::is_read_only`] rather than [`Self::contains`].
    pub const RDONLY: Self = Self(0o0);

    pub const WRONLY: Self = Self(0o1);
    pub const RDWR: Self = Self(0o2);
    pub const ACCMODE: Self = Self(0o3);

    pub const CREAT: Self = Self(0o100);
    pub const EXCL: Self = Self(0o200);
    pub const NOCTTY: Self = Self(0o400);
    pub const TRUNC: Self = Self(0o1000);
    pub const APPEND: Self = Self(0o2000);
    pub const NONBLOCK: Self = Self(0o4000);
    pub const DSYNC: Self = Self(0o10000);
    pub const SYNC: Self = Self(0o401_0000);
    pub const NOATIME: Self = Self(0o100_0000);
    pub const CLOEXEC: Self = Self(0o200_0000);
    pub const PATH: Self = Self(0o1000_0000);

    #[cfg(target_arch = "aarch64")]
    pub const DIRECTORY: Self = Self(0o40000);

    #[cfg(not(target_arch = "aarch64"))]
    pub const DIRECTORY: Self = Self(0o200_000);

    #[cfg(target_arch = "aarch64")]
    pub const NOFOLLOW: Self = Self(0o100_000);

    #[cfg(not(target_arch = "aarch64"))]
    pub const NOFOLLOW: Self = Self(0o400_000);

    #[cfg(target_arch = "aarch64")]
    pub const DIRECT: Self = Self(0o200_000);

    #[cfg(not(target_arch = "aarch64"))]
    pub const DIRECT: Self = Self(0o40000);

    #[cfg(target_arch = "aarch64")]
    pub const LARGEFILE: Self = Self(0o400_000);

    #[cfg(not(target_arch = "aarch64"))]
    pub const LARGEFILE: Self = Self(0o100_000);

    pub const TMPFILE: Self = Self(Self::RAW_TMPFILE_BIT | Self::DIRECTORY.0);

    const RAW_TMPFILE_BIT: u64 = 0o2000_0000;

    const ALL_KNOWN: u64 = Self::WRONLY.0
        | Self::RDWR.0
        | Self::CREAT.0
        | Self::EXCL.0
        | Self::NOCTTY.0
        | Self::TRUNC.0
        | Self::APPEND.0
        | Self::NONBLOCK.0
        | Self::DSYNC.0
        | Self::SYNC.0
        | Self::NOATIME.0
        | Self::CLOEXEC.0
        | Self::PATH.0
        | Self::DIRECTORY.0
        | Self::NOFOLLOW.0
        | Self::DIRECT.0
        | Self::LARGEFILE.0
        | Self::TMPFILE.0;

    const PATH_ALLOWED_MASK: u64 =
        Self::PATH.0 | Self::DIRECTORY.0 | Self::NOFOLLOW.0 | Self::CLOEXEC.0;

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all 1-bits in `other` are set in `self`.
    ///
    /// Note: [`Self::RDONLY`] is `0`, so `flags.contains(OpenFlags::RDONLY)` is always `true`;
    /// use [`Self::is_read_only`] or [`Self::access_mode`] to test read-only mode.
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
        self.contains(Self::CREAT) || self.contains(Self::TMPFILE)
    }

    #[must_use]
    #[inline]
    pub const fn access_mode_valid(self) -> bool {
        (self.0 & Self::ACCMODE.0) != 0o3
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

/// Typed Linux `openat2` `RESOLVE_*` path resolution confinement flags.
///
/// Defaults to [`Self::BENEATH`] so relative capability opens cannot escape their `DirFd`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolveFlags(u64);

impl ResolveFlags {
    pub const NONE: Self = Self(0);

    /// Block crossing mount-point boundaries (including bind mounts).
    pub const NO_XDEV: Self = Self(0x01);

    /// Block magic-link traversal (e.g. `/proc/self/fd/*`).
    pub const NO_MAGICLINKS: Self = Self(0x02);

    /// Block all symbolic link resolution.
    pub const NO_SYMLINKS: Self = Self(0x04);

    /// Prevent path resolution from escaping beneath `dirfd` (rejects absolute paths and `..`).
    pub const BENEATH: Self = Self(0x08);

    /// Treat `dirfd` as the root directory during resolution (chroot-like).
    pub const IN_ROOT: Self = Self(0x10);

    /// Only succeed if lookup can be satisfied from kernel dcache without blocking.
    pub const CACHED: Self = Self(0x20);

    /// Default resolution policy: confined beneath `dirfd`.
    pub const DEFAULT: Self = Self::BENEATH;

    /// Recommended capability policy: beneath `dirfd`, no symlinks, no magiclinks.
    pub const CONFINED: Self = Self(Self::BENEATH.0 | Self::NO_SYMLINKS.0 | Self::NO_MAGICLINKS.0);

    /// Strictest policy: confined plus no mount-point crossings.
    pub const STRICT: Self = Self(Self::CONFINED.0 | Self::NO_XDEV.0);

    const ALL_KNOWN: u64 = Self::NO_XDEV.0
        | Self::NO_MAGICLINKS.0
        | Self::NO_SYMLINKS.0
        | Self::BENEATH.0
        | Self::IN_ROOT.0
        | Self::CACHED.0;

    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if (bits & !Self::ALL_KNOWN) != 0 {
            return None;
        }

        Some(Self(bits))
    }

    #[must_use]
    #[inline]
    pub const fn bits(self) -> u64 {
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

    /// Validates Linux `openat2` constraints (`BENEATH` and `IN_ROOT` are mutually exclusive).
    #[must_use]
    #[inline]
    pub const fn is_valid(self) -> bool {
        !(self.contains(Self::BENEATH) && self.contains(Self::IN_ROOT))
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
    /// Access mode bits were `0o3` or incompatible with `O_TMPFILE` (which requires write access).
    InvalidAccessMode,

    /// Flags contained unknown bits or an illegal Linux combination (e.g. `O_PATH` with `O_CREAT`,
    /// `O_TMPFILE` with `O_CREAT`, or `__O_TMPFILE` without `O_DIRECTORY`).
    InvalidFlags,

    /// `RESOLVE_BENEATH` and `RESOLVE_IN_ROOT` were both set.
    ConflictingResolveFlags,

    /// Non-zero `mode` was supplied without `O_CREAT` or `O_TMPFILE` (kernel rejects with `EINVAL`).
    UnexpectedMode,
}

impl fmt::Display for OpenHowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidAccessMode => "invalid open access mode",
            Self::InvalidFlags => "invalid or conflicting open flags",
            Self::ConflictingResolveFlags => "conflicting openat2 resolve flags",
            Self::UnexpectedMode => "unexpected non-zero mode without O_CREAT or O_TMPFILE",
        };

        f.pad(msg)
    }
}

impl core::error::Error for OpenHowError {}

/// Typed bitflags for `unlinkat(2)` / `IORING_OP_UNLINKAT`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct UnlinkFlags(u32);

impl UnlinkFlags {
    pub const NONE: Self = Self(0);

    /// Remove an empty directory (`AT_REMOVEDIR = 0x200`).
    pub const REMOVEDIR: Self = Self(0x200);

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
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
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

/// Typed bitflags for `renameat2(2)` / `IORING_OP_RENAMEAT`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RenameFlags(u32);

impl RenameFlags {
    pub const NONE: Self = Self(0);

    /// Fail with `EEXIST` if the target path already exists (`RENAME_NOREPLACE = 1`).
    pub const NOREPLACE: Self = Self(1);

    /// Atomically exchange two existing paths (`RENAME_EXCHANGE = 2`).
    pub const EXCHANGE: Self = Self(2);

    /// Create a whiteout entry at the source path (`RENAME_WHITEOUT = 4`).
    pub const WHITEOUT: Self = Self(4);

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
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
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

/// Typed mode bitflags for `fallocate(2)` / `IORING_OP_FALLOCATE`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FallocateMode(u32);

impl FallocateMode {
    /// Allocate and extend file size if `offset + len > size`.
    pub const ALLOCATE: Self = Self(0);

    /// Allocate space without changing file size (`FALLOC_FL_KEEP_SIZE = 0x01`).
    pub const KEEP_SIZE: Self = Self(0x01);

    /// Deallocate range and zero-fill reads (`FALLOC_FL_PUNCH_HOLE = 0x02`, requires `KEEP_SIZE`).
    pub const PUNCH_HOLE: Self = Self(0x02);

    /// Remove a byte range and shift subsequent data (`FALLOC_FL_COLLAPSE_RANGE = 0x08`).
    pub const COLLAPSE_RANGE: Self = Self(0x08);

    /// Zero a byte range (`FALLOC_FL_ZERO_RANGE = 0x10`).
    pub const ZERO_RANGE: Self = Self(0x10);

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

/// Linux ABI-exact `struct open_how` (24 bytes) for `SYS_OPENAT2`.
///
/// Safe constructors default `resolve` to [`ResolveFlags::BENEATH`] and include `O_CLOEXEC`.
/// Fields are private so callers cannot bypass validation invariants.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

impl OpenHow {
    pub const SIZE: usize = 24;

    /// Constructs a validated `OpenHow`, automatically enforcing `O_CLOEXEC`.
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

        if flags.contains(OpenFlags::PATH) {
            // Linux `build_open_flags`: when `O_PATH` is set, only `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
            // may accompany it, and `how.mode` must be 0.
            if (flags.0 & !OpenFlags::PATH_ALLOWED_MASK) != 0 {
                return Err(OpenHowError::InvalidFlags);
            }

            if mode.bits() != 0 {
                return Err(OpenHowError::UnexpectedMode);
            }
        } else {
            if (flags.0 & OpenFlags::RAW_TMPFILE_BIT) != 0 {
                if !flags.contains(OpenFlags::TMPFILE) || flags.contains(OpenFlags::CREAT) {
                    return Err(OpenHowError::InvalidFlags);
                }

                if flags.is_read_only() {
                    return Err(OpenHowError::InvalidAccessMode);
                }
            }

            if !flags.requires_mode() && mode.bits() != 0 {
                return Err(OpenHowError::UnexpectedMode);
            }
        }

        Ok(Self {
            flags: flags.union(OpenFlags::CLOEXEC).bits(),
            mode: mode.bits() as u64,
            resolve: resolve.bits(),
        })
    }

    /// Read-only open confined beneath `dirfd` (`O_RDONLY | O_CLOEXEC`, `RESOLVE_BENEATH`).
    #[must_use]
    #[inline]
    pub const fn read_only() -> Self {
        Self {
            flags: OpenFlags::RDONLY.union(OpenFlags::CLOEXEC).bits(),
            mode: 0,
            resolve: ResolveFlags::BENEATH.bits(),
        }
    }

    /// Read-write create-or-open confined beneath `dirfd`.
    #[must_use]
    #[inline]
    pub const fn create_read_write(mode: FileMode) -> Self {
        Self {
            flags: OpenFlags::RDWR
                .union(OpenFlags::CREAT)
                .union(OpenFlags::CLOEXEC)
                .bits(),
            mode: mode.bits() as u64,
            resolve: ResolveFlags::BENEATH.bits(),
        }
    }

    /// Opens a directory capability handle (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`, `RESOLVE_BENEATH`).
    #[must_use]
    #[inline]
    pub const fn open_dir() -> Self {
        Self {
            flags: OpenFlags::RDONLY
                .union(OpenFlags::DIRECTORY)
                .union(OpenFlags::CLOEXEC)
                .bits(),
            mode: 0,
            resolve: ResolveFlags::BENEATH.bits(),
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
            resolve: resolve.bits(),
        })
    }

    /// Returns the raw `open_how.flags` bitmask.
    #[must_use]
    #[inline]
    pub const fn flags(self) -> u64 {
        self.flags
    }

    /// Returns the raw `open_how.mode` bitmask.
    #[must_use]
    #[inline]
    pub const fn mode(self) -> u64 {
        self.mode
    }

    /// Returns the raw `open_how.resolve` bitmask.
    #[must_use]
    #[inline]
    pub const fn resolve(self) -> u64 {
        self.resolve
    }

    /// Returns a copy with `O_DIRECT` added, rejecting `O_PATH` descriptors where `O_DIRECT` is invalid.
    #[inline]
    pub const fn with_direct(self) -> Result<Self, OpenHowError> {
        if (self.flags & OpenFlags::PATH.bits()) != 0 {
            return Err(OpenHowError::InvalidFlags);
        }

        Ok(Self {
            flags: self.flags | OpenFlags::DIRECT.bits(),
            mode: self.mode,
            resolve: self.resolve,
        })
    }

    /// Returns a copy with `O_CLOEXEC` cleared specifically for Linux `io_uring` fixed-file
    /// (`IORING_OP_OPENAT2` with `file_index != 0`) installs, where the kernel rejects `O_CLOEXEC`
    /// because direct descriptors never enter the POSIX fd table.
    #[must_use]
    #[inline]
    pub const fn for_fixed_file(self) -> Self {
        Self {
            flags: self.flags & !OpenFlags::CLOEXEC.bits(),
            mode: self.mode,
            resolve: self.resolve,
        }
    }
}

// Compile-time Linux kernel `struct open_how` ABI assertions.
const _: () = assert!(size_of::<OpenHow>() == 24);
const _: () = assert!(align_of::<OpenHow>() == 8);
