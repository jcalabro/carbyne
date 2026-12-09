use core::ffi::CStr;

use crate::error::OsError;
use crate::imp::active;
use crate::sys::Fd;

/// Portable OS-neutral file open flags translated inside `carbyne-sys::imp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OpenFlags(u32);

impl OpenFlags {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const READ_WRITE: Self = Self((1 << 0) | (1 << 1));
    pub const CREATE: Self = Self(1 << 2);
    pub const EXCLUSIVE: Self = Self(1 << 3);
    pub const TRUNCATE: Self = Self(1 << 4);
    pub const APPEND: Self = Self(1 << 5);
    pub const NONBLOCK: Self = Self(1 << 6);
    pub const DIRECTORY: Self = Self(1 << 7);
    pub const NOFOLLOW: Self = Self(1 << 8);
    pub const CLOEXEC: Self = Self(1 << 9);
    pub const DIRECT: Self = Self(1 << 10);
    pub const SYNC: Self = Self(1 << 11);
    pub const DSYNC: Self = Self(1 << 12);

    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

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
}

/// Portable path-resolution confinement mode translated inside `carbyne-sys::imp`.
///
/// Linux-only `openat2` flags (`NO_MAGICLINKS`, `NO_XDEV`, `IN_ROOT`, `CACHED`) live in `os::linux`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ResolveMode(u8);

impl ResolveMode {
    pub const NONE: Self = Self(0);
    /// Confine resolution strictly beneath the directory handle (`RESOLVE_BENEATH` / `O_RESOLVE_BENEATH`).
    pub const BENEATH: Self = Self(1 << 0);
    /// Reject any symlink component during resolution (`RESOLVE_NO_SYMLINKS` / `O_NOFOLLOW_ANY`).
    /// Always paired with `BENEATH` on Darwin when confining beneath a directory handle.
    pub const NO_SYMLINKS: Self = Self(1 << 1);

    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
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
}

/// Portable flags for `unlink_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct UnlinkFlags(u8);

impl UnlinkFlags {
    pub const NONE: Self = Self(0);
    pub const REMOVE_DIR: Self = Self(1 << 0);

    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// Portable flags for `rename_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RenameFlags(u8);

impl RenameFlags {
    pub const NONE: Self = Self(0);
    pub const NO_REPLACE: Self = Self(1 << 0);
    pub const EXCHANGE: Self = Self(1 << 1);

    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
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
}

/// Portable space preallocation / hole-punching modes.
///
/// Linux-only `COLLAPSE_RANGE` and `ZERO_RANGE` live in `os::linux`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FallocateMode {
    /// Preallocate disk blocks and extend file size if needed.
    Allocate,
    /// Preallocate disk blocks without changing apparent file size.
    KeepSize,
    /// Deallocate blocks in `[offset..offset + len]` and zero reads (keeps file size).
    PunchHole,
}

/// Portable durability level for file and directory synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncKind {
    /// Flush file data and essential metadata to media (`fdatasync` on Linux, `F_FULLFSYNC` on Darwin).
    Data,
    /// Flush full file/directory data and metadata to media (`fsync` on Linux, `F_FULLFSYNC` on Darwin).
    Full,
}

/// Portable file type reported by [`FileStat`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    Regular = 1,
    Directory = 2,
    Symlink = 3,
    Fifo = 4,
    Socket = 5,
    CharDevice = 6,
    BlockDevice = 7,
    Unknown = 0,
}

impl FileKind {
    #[must_use]
    #[inline]
    pub const fn from_posix_mode(mode: u32) -> Self {
        match mode & 0o170_000 {
            0o100_000 => Self::Regular,
            0o040_000 => Self::Directory,
            0o120_000 => Self::Symlink,
            0o010_000 => Self::Fifo,
            0o140_000 => Self::Socket,
            0o020_000 => Self::CharDevice,
            0o060_000 => Self::BlockDevice,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    #[inline]
    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Regular,
            2 => Self::Directory,
            3 => Self::Symlink,
            4 => Self::Fifo,
            5 => Self::Socket,
            6 => Self::CharDevice,
            7 => Self::BlockDevice,
            _ => Self::Unknown,
        }
    }
}

/// Fixed portable wire size for [`FileStat`] serialization (`96` bytes).
pub const FILE_STAT_WIRE_BYTES: usize = 96;

/// Portable file metadata replacing Linux-specific `statx` structs in public APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileStat {
    pub size: u64,
    pub blocks: u64,
    pub blksize: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub ino: u64,
    pub dev: u64,
    pub kind: FileKind,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub atime_sec: i64,
    pub atime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
}

impl FileStat {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            size: 0,
            blocks: 0,
            blksize: 0,
            mode: 0,
            nlink: 0,
            uid: 0,
            gid: 0,
            ino: 0,
            dev: 0,
            kind: FileKind::Unknown,
            mtime_sec: 0,
            mtime_nsec: 0,
            atime_sec: 0,
            atime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
        }
    }

    #[must_use]
    #[inline]
    pub const fn is_file(self) -> bool {
        matches!(self.kind, FileKind::Regular)
    }

    #[must_use]
    #[inline]
    pub const fn is_dir(self) -> bool {
        matches!(self.kind, FileKind::Directory)
    }

    #[must_use]
    #[inline]
    pub const fn is_symlink(self) -> bool {
        matches!(self.kind, FileKind::Symlink)
    }

    /// Encodes `self` into a fixed 96-byte little-endian portable buffer.
    #[must_use]
    pub fn encode_wire(&self, dst: &mut [u8]) -> Option<usize> {
        let out = dst.get_mut(..FILE_STAT_WIRE_BYTES)?;
        out.fill(0);
        out.get_mut(0..8)?.copy_from_slice(&self.size.to_le_bytes());
        out.get_mut(8..16)?
            .copy_from_slice(&self.blocks.to_le_bytes());
        out.get_mut(16..20)?
            .copy_from_slice(&self.blksize.to_le_bytes());
        out.get_mut(20..24)?
            .copy_from_slice(&self.mode.to_le_bytes());
        out.get_mut(24..28)?
            .copy_from_slice(&self.nlink.to_le_bytes());
        out.get_mut(28..32)?
            .copy_from_slice(&self.uid.to_le_bytes());
        out.get_mut(32..36)?
            .copy_from_slice(&self.gid.to_le_bytes());
        *out.get_mut(36)? = self.kind as u8;
        out.get_mut(40..48)?
            .copy_from_slice(&self.ino.to_le_bytes());
        out.get_mut(48..56)?
            .copy_from_slice(&self.dev.to_le_bytes());
        out.get_mut(56..64)?
            .copy_from_slice(&self.mtime_sec.to_le_bytes());
        out.get_mut(64..68)?
            .copy_from_slice(&self.mtime_nsec.to_le_bytes());
        out.get_mut(68..76)?
            .copy_from_slice(&self.atime_sec.to_le_bytes());
        out.get_mut(76..80)?
            .copy_from_slice(&self.atime_nsec.to_le_bytes());
        out.get_mut(80..88)?
            .copy_from_slice(&self.ctime_sec.to_le_bytes());
        out.get_mut(88..92)?
            .copy_from_slice(&self.ctime_nsec.to_le_bytes());
        Some(FILE_STAT_WIRE_BYTES)
    }

    /// Decodes a [`FileStat`] from a 96-byte portable buffer written by [`Self::encode_wire`].
    #[must_use]
    pub fn decode_wire(src: &[u8]) -> Option<Self> {
        let b = src.get(..FILE_STAT_WIRE_BYTES)?;
        let u64_at = |off: usize| -> Option<u64> {
            let s: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
            Some(u64::from_le_bytes(s))
        };
        let i64_at = |off: usize| -> Option<i64> {
            let s: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
            Some(i64::from_le_bytes(s))
        };
        let u32_at = |off: usize| -> Option<u32> {
            let s: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
            Some(u32::from_le_bytes(s))
        };

        Some(Self {
            size: u64_at(0)?,
            blocks: u64_at(8)?,
            blksize: u32_at(16)?,
            mode: u32_at(20)?,
            nlink: u32_at(24)?,
            uid: u32_at(28)?,
            gid: u32_at(32)?,
            kind: FileKind::from_u8(*b.get(36)?),
            ino: u64_at(40)?,
            dev: u64_at(48)?,
            mtime_sec: i64_at(56)?,
            mtime_nsec: u32_at(64)?,
            atime_sec: i64_at(68)?,
            atime_nsec: u32_at(76)?,
            ctime_sec: i64_at(80)?,
            ctime_nsec: u32_at(88)?,
        })
    }
}

/// Validated single directory entry leaf name (non-empty, no `/`, no interior NUL,
/// and neither `.` nor `..`).
///
/// Required on non-open directory operations (`mkdir_at`, `unlink_at`, `rename_at`, `stat_at`)
/// because neither Linux nor macOS 15.4 provides kernel confinement flags for all `*at` calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeafName<'a>(&'a CStr);

impl<'a> LeafName<'a> {
    /// Validates a NUL-terminated [`CStr`] as a single confined leaf component.
    #[must_use]
    pub fn from_cstr(name: &'a CStr) -> Option<Self> {
        let bytes = name.to_bytes();
        if bytes.is_empty() || bytes == b"." || bytes == b".." {
            return None;
        }

        if bytes.contains(&b'/') {
            return None;
        }

        Some(Self(name))
    }

    #[must_use]
    #[inline]
    pub const fn as_cstr(self) -> &'a CStr {
        self.0
    }

    #[must_use]
    #[inline]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0.to_bytes()
    }
}

#[inline]
pub fn close(fd: Fd) -> Result<(), OsError> {
    active::os_close(fd)
}

#[inline]
pub fn read(fd: Fd, buf: &mut [u8]) -> Result<usize, OsError> {
    active::os_read(fd, buf)
}

#[inline]
pub fn write(fd: Fd, buf: &[u8]) -> Result<usize, OsError> {
    active::os_write(fd, buf)
}

#[inline]
pub fn ftruncate(fd: Fd, len: u64) -> Result<(), OsError> {
    active::os_ftruncate(fd, len)
}

#[inline]
pub fn open_dev_null() -> Result<Fd, OsError> {
    active::os_open_dev_null()
}

#[inline]
pub fn pipe_cloexec() -> Result<(Fd, Fd), OsError> {
    active::os_pipe_cloexec()
}

#[inline]
pub fn pipe_nonblock() -> Result<(Fd, Fd), OsError> {
    active::os_pipe_nonblock()
}

#[inline]
pub fn open_at(
    dir: Option<Fd>,
    path: &CStr,
    flags: OpenFlags,
    resolve: ResolveMode,
    mode: u32,
) -> Result<Fd, OsError> {
    active::os_open_at(dir, path, flags, resolve, mode)
}

#[inline]
pub fn mkdir_at(dir: Option<Fd>, name: LeafName<'_>, mode: u32) -> Result<(), OsError> {
    active::os_mkdir_at(dir, name, mode)
}

#[inline]
pub fn unlink_at(dir: Option<Fd>, name: LeafName<'_>, flags: UnlinkFlags) -> Result<(), OsError> {
    active::os_unlink_at(dir, name, flags)
}

#[inline]
pub fn rename_at(
    old_dir: Option<Fd>,
    old_name: LeafName<'_>,
    new_dir: Option<Fd>,
    new_name: LeafName<'_>,
    flags: RenameFlags,
) -> Result<(), OsError> {
    active::os_rename_at(old_dir, old_name, new_dir, new_name, flags)
}

/// Stats a single confined [`LeafName`] under `dir`, always passing `AT_SYMLINK_NOFOLLOW`.
#[inline]
pub fn stat_at(dir: Option<Fd>, name: LeafName<'_>) -> Result<FileStat, OsError> {
    active::os_stat_at(dir, name)
}

#[inline]
pub fn fstat(fd: Fd) -> Result<FileStat, OsError> {
    active::os_fstat(fd)
}

#[inline]
pub fn symlink_at(target: &CStr, new_dir: Option<Fd>, link: LeafName<'_>) -> Result<(), OsError> {
    active::os_symlink_at(target, new_dir, link)
}
