//! Portable OS error type (`OsError`), error categories (`ErrorKind`), and origin spaces (`CodeSpace`).

use core::fmt;

/// Portable 8-byte OS error preserving both a stable cross-OS [`ErrorKind`] and the exact
/// originating [`CodeSpace`] and numeric `code`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OsError {
    kind: ErrorKind,
    space: CodeSpace,
    code: u32,
}

/// Stable cross-platform error category used by portable control flow.
#[non_exhaustive]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    WouldBlock,
    Interrupted,
    TimedOut,
    Canceled,
    InvalidInput,
    OutOfMemory,
    NoSpace,
    QuotaExceeded,
    TooManyOpenFiles,
    Busy,
    BadHandle,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    CrossesDevices,
    NameTooLong,
    FileTooLarge,
    TooManySymlinks,
    StaleHandle,
    ReadOnlyFilesystem,
    BrokenPipe,
    ConnectionRefused,
    ConnectionReset,
    ConnectionAborted,
    NotConnected,
    AddrInUse,
    AddrNotAvailable,
    NetworkUnreachable,
    HostUnreachable,
    MessageTooLarge,
    Protocol,
    NotCapable,
    Unsupported,
    Io,
    Other,
}

/// Originating subsystem for the raw numeric [`OsError::code`].
#[non_exhaustive]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeSpace {
    Linux,
    Darwin,
    Sim,
    Carbyne,
}

const _: () = {
    assert!(size_of::<OsError>() == 8);
    assert!(size_of::<Result<u32, OsError>>() == 8);
};

impl OsError {
    /// Constructs an `OsError` from explicit category, origin space, and numeric code.
    #[must_use]
    #[inline]
    pub const fn new(kind: ErrorKind, space: CodeSpace, code: u32) -> Self {
        Self { kind, space, code }
    }

    /// Classifies a positive Linux `errno` value into an [`OsError`].
    #[must_use]
    #[inline]
    pub const fn from_linux(code: i32) -> Self {
        let kind = classify_linux(code);
        let raw = if code >= 0 { code.cast_unsigned() } else { 0 };
        Self {
            kind,
            space: CodeSpace::Linux,
            code: raw,
        }
    }

    /// Constructs a Linux `OsError` with an explicit per-operation [`ErrorKind`] override
    /// (for example mapping `openat2(RESOLVE_BENEATH)` `EXDEV` to [`ErrorKind::NotCapable`]).
    #[must_use]
    #[inline]
    pub const fn from_linux_with_kind(code: i32, kind: ErrorKind) -> Self {
        let raw = if code >= 0 { code.cast_unsigned() } else { 0 };
        Self {
            kind,
            space: CodeSpace::Linux,
            code: raw,
        }
    }

    /// Classifies a positive Darwin `errno` value into an [`OsError`].
    #[must_use]
    #[inline]
    pub const fn from_darwin(code: i32) -> Self {
        let kind = classify_darwin(code);
        let raw = if code >= 0 { code.cast_unsigned() } else { 0 };
        Self {
            kind,
            space: CodeSpace::Darwin,
            code: raw,
        }
    }

    /// Constructs a Darwin `OsError` with an explicit per-operation [`ErrorKind`] override.
    #[must_use]
    #[inline]
    pub const fn from_darwin_with_kind(code: i32, kind: ErrorKind) -> Self {
        let raw = if code >= 0 { code.cast_unsigned() } else { 0 };
        Self {
            kind,
            space: CodeSpace::Darwin,
            code: raw,
        }
    }

    /// Constructs a non-kernel error raised by `carbyne` validation or runtime logic.
    #[must_use]
    #[inline]
    pub const fn carbyne(kind: ErrorKind, code: u32) -> Self {
        Self {
            kind,
            space: CodeSpace::Carbyne,
            code,
        }
    }

    /// Constructs a non-kernel `carbyne` error whose numeric code equals `kind as u32`.
    #[must_use]
    #[inline]
    pub const fn from_carbyne(kind: ErrorKind) -> Self {
        Self {
            kind,
            space: CodeSpace::Carbyne,
            code: kind as u32,
        }
    }

    /// Constructs a deterministic simulator error with an explicit diagnostic code.
    #[must_use]
    #[inline]
    pub const fn sim(kind: ErrorKind, code: u32) -> Self {
        Self {
            kind,
            space: CodeSpace::Sim,
            code,
        }
    }

    /// Constructs a deterministic simulator error whose numeric code equals `kind as u32`.
    #[must_use]
    #[inline]
    pub const fn from_sim(kind: ErrorKind) -> Self {
        Self {
            kind,
            space: CodeSpace::Sim,
            code: kind as u32,
        }
    }

    #[must_use]
    #[inline]
    pub const fn kind(self) -> ErrorKind {
        self.kind
    }

    #[must_use]
    #[inline]
    pub const fn space(self) -> CodeSpace {
        self.space
    }

    #[must_use]
    #[inline]
    pub const fn code(self) -> u32 {
        self.code
    }

    #[must_use]
    #[inline]
    pub const fn is(self, kind: ErrorKind) -> bool {
        (self.kind as u8) == (kind as u8)
    }

    /// Converts this error into an `ErrorKind`-equivalent `CodeSpace::Sim` error if needed.
    #[must_use]
    #[inline]
    pub const fn unsupported() -> Self {
        Self::from_carbyne(ErrorKind::Unsupported)
    }

    #[must_use]
    #[inline]
    pub const fn invalid_input() -> Self {
        Self::from_carbyne(ErrorKind::InvalidInput)
    }

    #[must_use]
    #[inline]
    pub const fn out_of_memory() -> Self {
        Self::from_carbyne(ErrorKind::OutOfMemory)
    }

    #[must_use]
    #[inline]
    pub const fn bad_handle() -> Self {
        Self::from_carbyne(ErrorKind::BadHandle)
    }

    #[must_use]
    #[inline]
    pub const fn would_block() -> Self {
        Self::from_carbyne(ErrorKind::WouldBlock)
    }

    #[must_use]
    #[inline]
    pub const fn timed_out() -> Self {
        Self::from_carbyne(ErrorKind::TimedOut)
    }

    #[must_use]
    #[inline]
    pub const fn canceled() -> Self {
        Self::from_carbyne(ErrorKind::Canceled)
    }

    #[must_use]
    #[inline]
    pub const fn not_capable() -> Self {
        Self::from_carbyne(ErrorKind::NotCapable)
    }

    #[must_use]
    #[inline]
    pub const fn broken_pipe() -> Self {
        Self::from_carbyne(ErrorKind::BrokenPipe)
    }

    #[must_use]
    #[inline]
    pub const fn no_space() -> Self {
        Self::from_carbyne(ErrorKind::NoSpace)
    }

    #[must_use]
    #[inline]
    pub const fn io() -> Self {
        Self::from_carbyne(ErrorKind::Io)
    }

    #[must_use]
    #[inline]
    pub const fn busy() -> Self {
        Self::from_carbyne(ErrorKind::Busy)
    }

    #[must_use]
    #[inline]
    pub const fn protocol() -> Self {
        Self::from_carbyne(ErrorKind::Protocol)
    }

    /// Encodes `(kind, space, code_le)` into 6 stable wire bytes for binary trace records.
    #[must_use]
    #[inline]
    pub const fn to_wire_bytes(self) -> [u8; 6] {
        let [c0, c1, c2, c3] = self.code.to_le_bytes();
        [self.kind as u8, self.space as u8, c0, c1, c2, c3]
    }

    /// Decodes an [`OsError`] previously produced by [`Self::to_wire_bytes`].
    #[must_use]
    #[inline]
    pub const fn from_wire_bytes(raw: [u8; 6]) -> Option<Self> {
        let Some(kind) = ErrorKind::from_u8(raw[0]) else {
            return None;
        };

        let Some(space) = CodeSpace::from_u8(raw[1]) else {
            return None;
        };

        let code = u32::from_le_bytes([raw[2], raw[3], raw[4], raw[5]]);
        Some(Self { kind, space, code })
    }
}

impl ErrorKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::NotFound),
            1 => Some(Self::PermissionDenied),
            2 => Some(Self::AlreadyExists),
            3 => Some(Self::WouldBlock),
            4 => Some(Self::Interrupted),
            5 => Some(Self::TimedOut),
            6 => Some(Self::Canceled),
            7 => Some(Self::InvalidInput),
            8 => Some(Self::OutOfMemory),
            9 => Some(Self::NoSpace),
            10 => Some(Self::QuotaExceeded),
            11 => Some(Self::TooManyOpenFiles),
            12 => Some(Self::Busy),
            13 => Some(Self::BadHandle),
            14 => Some(Self::NotADirectory),
            15 => Some(Self::IsADirectory),
            16 => Some(Self::DirectoryNotEmpty),
            17 => Some(Self::CrossesDevices),
            18 => Some(Self::NameTooLong),
            19 => Some(Self::FileTooLarge),
            20 => Some(Self::TooManySymlinks),
            21 => Some(Self::StaleHandle),
            22 => Some(Self::ReadOnlyFilesystem),
            23 => Some(Self::BrokenPipe),
            24 => Some(Self::ConnectionRefused),
            25 => Some(Self::ConnectionReset),
            26 => Some(Self::ConnectionAborted),
            27 => Some(Self::NotConnected),
            28 => Some(Self::AddrInUse),
            29 => Some(Self::AddrNotAvailable),
            30 => Some(Self::NetworkUnreachable),
            31 => Some(Self::HostUnreachable),
            32 => Some(Self::MessageTooLarge),
            33 => Some(Self::Protocol),
            34 => Some(Self::NotCapable),
            35 => Some(Self::Unsupported),
            36 => Some(Self::Io),
            37 => Some(Self::Other),
            _ => None,
        }
    }
}

impl CodeSpace {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Linux),
            1 => Some(Self::Darwin),
            2 => Some(Self::Sim),
            3 => Some(Self::Carbyne),
            _ => None,
        }
    }
}

impl fmt::Debug for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsError")
            .field("kind", &self.kind)
            .field("space", &self.space)
            .field("code", &self.code)
            .finish()
    }
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}({:?}:{})", self.kind, self.space, self.code)
    }
}

impl core::error::Error for OsError {}

/// Exhaustive classification of Linux `errno-base.h` + `asm-generic/errno.h` constants (1..=133).
#[must_use]
#[inline]
pub const fn classify_linux(code: i32) -> ErrorKind {
    match code {
        // 1: EPERM, 13: EACCES, 127: EKEYEXPIRED, 128: EKEYREVOKED, 129: EKEYREJECTED, 132: ERFKILL
        1 | 13 | 127..=129 | 132 => ErrorKind::PermissionDenied,
        // 2: ENOENT, 3: ESRCH, 6: ENXIO, 10: ECHILD, 19: ENODEV, 42: ENOMSG, 43: EIDRM,
        // 61: ENODATA, 126: ENOKEY
        2 | 3 | 6 | 10 | 19 | 42 | 43 | 61 | 126 => ErrorKind::NotFound,
        // 4: EINTR, 85: ERESTART
        4 | 85 => ErrorKind::Interrupted,
        // 5: EIO, 66: EREMOTE, 67: ENOLINK, 78: EREMCHG, 121: EREMOTEIO, 123: ENOMEDIUM,
        // 133: EHWPOISON
        5 | 66 | 67 | 78 | 121 | 123 | 133 => ErrorKind::Io,
        // 7: E2BIG, 8: ENOEXEC, 14: EFAULT, 15: ENOTBLK, 22: EINVAL, 25: ENOTTY, 29: ESPIPE,
        // 31: EMLINK, 33: EDOM, 34: ERANGE, 44..=57: SVR4/streams/exchange/slot invalid codes,
        // 59: EBFONT, 60: ENOSTR, 63: ENOSR, 64: ENONET, 65: ENOPKG, 68: EADV, 69: ESRMNT,
        // 73: EDOTDOT, 74: EBADMSG, 75: EOVERFLOW, 76: ENOTUNIQ, 79..=83: ELIB*, 84: EILSEQ,
        // 86: ESTRPIPE, 89: EDESTADDRREQ, 117: EUCLEAN, 118: ENOTNAM, 119: ENAVAIL, 120: EISNAM,
        // 124: EMEDIUMTYPE
        7
        | 8
        | 14
        | 15
        | 22
        | 25
        | 29
        | 31
        | 33
        | 34
        | 44..=57
        | 59
        | 60
        | 63..=65
        | 68
        | 69
        | 73..=76
        | 79..=84
        | 86
        | 89
        | 117..=120
        | 124 => ErrorKind::InvalidInput,
        // 9: EBADF, 77: EBADFD, 88: ENOTSOCK
        9 | 77 | 88 => ErrorKind::BadHandle,
        // 11: EAGAIN/EWOULDBLOCK, 115: EINPROGRESS
        11 | 115 => ErrorKind::WouldBlock,
        // 12: ENOMEM, 105: ENOBUFS
        12 | 105 => ErrorKind::OutOfMemory,
        // 16: EBUSY, 26: ETXTBSY, 35: EDEADLK, 37: ENOLCK, 114: EALREADY,
        // 130: EOWNERDEAD, 131: ENOTRECOVERABLE
        16 | 26 | 35 | 37 | 114 | 130 | 131 => ErrorKind::Busy,
        // 17: EEXIST, 106: EISCONN
        17 | 106 => ErrorKind::AlreadyExists,
        // 18: EXDEV
        18 => ErrorKind::CrossesDevices,
        // 20: ENOTDIR
        20 => ErrorKind::NotADirectory,
        // 21: EISDIR
        21 => ErrorKind::IsADirectory,
        // 23: ENFILE, 24: EMFILE, 109: ETOOMANYREFS
        23 | 24 | 109 => ErrorKind::TooManyOpenFiles,
        // 27: EFBIG
        27 => ErrorKind::FileTooLarge,
        // 28: ENOSPC
        28 => ErrorKind::NoSpace,
        // 30: EROFS
        30 => ErrorKind::ReadOnlyFilesystem,
        // 32: EPIPE, 108: ESHUTDOWN
        32 | 108 => ErrorKind::BrokenPipe,
        // 36: ENAMETOOLONG
        36 => ErrorKind::NameTooLong,
        // 38: ENOSYS, 94: ESOCKTNOSUPPORT, 95: EOPNOTSUPP/ENOTSUP, 96: EPFNOSUPPORT,
        // 97: EAFNOSUPPORT
        38 | 94..=97 => ErrorKind::Unsupported,
        // 39: ENOTEMPTY
        39 => ErrorKind::DirectoryNotEmpty,
        // 40: ELOOP, 72: EMULTIHOP
        40 | 72 => ErrorKind::TooManySymlinks,
        // 62: ETIME, 110: ETIMEDOUT
        62 | 110 => ErrorKind::TimedOut,
        // 70: ECOMM, 71: EPROTO, 91: EPROTOTYPE, 92: ENOPROTOOPT, 93: EPROTONOSUPPORT
        70 | 71 | 91..=93 => ErrorKind::Protocol,
        // 87: EUSERS, 122: EDQUOT
        87 | 122 => ErrorKind::QuotaExceeded,
        // 90: EMSGSIZE
        90 => ErrorKind::MessageTooLarge,
        // 98: EADDRINUSE
        98 => ErrorKind::AddrInUse,
        // 99: EADDRNOTAVAIL
        99 => ErrorKind::AddrNotAvailable,
        // 100: ENETDOWN, 101: ENETUNREACH
        100 | 101 => ErrorKind::NetworkUnreachable,
        // 102: ENETRESET, 104: ECONNRESET
        102 | 104 => ErrorKind::ConnectionReset,
        // 103: ECONNABORTED
        103 => ErrorKind::ConnectionAborted,
        // 107: ENOTCONN
        107 => ErrorKind::NotConnected,
        // 111: ECONNREFUSED
        111 => ErrorKind::ConnectionRefused,
        // 112: EHOSTDOWN, 113: EHOSTUNREACH
        112 | 113 => ErrorKind::HostUnreachable,
        // 116: ESTALE
        116 => ErrorKind::StaleHandle,
        // 125: ECANCELED
        125 => ErrorKind::Canceled,
        _ => ErrorKind::Other,
    }
}

/// Exhaustive classification of Darwin `sys/errno.h` constants (1..=106) plus XNU 15.4+ `ENOTCAPABLE` (107).
#[must_use]
#[inline]
pub const fn classify_darwin(code: i32) -> ErrorKind {
    match code {
        // 1: EPERM, 13: EACCES, 80: EAUTH, 81: ENEEDAUTH
        1 | 13 | 80 | 81 => ErrorKind::PermissionDenied,
        // 2: ENOENT, 3: ESRCH, 6: ENXIO, 10: ECHILD, 19: ENODEV, 90: EIDRM, 91: ENOMSG,
        // 93: ENOATTR, 96: ENODATA, 103: ENOPOLICY
        2 | 3 | 6 | 10 | 19 | 90 | 91 | 93 | 96 | 103 => ErrorKind::NotFound,
        // 4: EINTR
        4 => ErrorKind::Interrupted,
        // 5: EIO, 71: EREMOTE, 82: EPWROFF, 83: EDEVERR, 97: ENOLINK
        5 | 71 | 82 | 83 | 97 => ErrorKind::Io,
        // 7: E2BIG, 8: ENOEXEC, 14: EFAULT, 15: ENOTBLK, 22: EINVAL, 25: ENOTTY, 29: ESPIPE,
        // 31: EMLINK, 33: EDOM, 34: ERANGE, 39: EDESTADDRREQ, 79: EFTYPE, 84: EOVERFLOW,
        // 85: EBADEXEC, 86: EBADARCH, 87: ESHLIBVERS, 88: EBADMACHO, 92: EILSEQ, 94: EBADMSG,
        // 98: ENOSR, 99: ENOSTR
        7 | 8 | 14 | 15 | 22 | 25 | 29 | 31 | 33 | 34 | 39 | 79 | 84..=88 | 92 | 94 | 98 | 99 => {
            ErrorKind::InvalidInput
        }
        // 9: EBADF, 38: ENOTSOCK
        9 | 38 => ErrorKind::BadHandle,
        // 11: EDEADLK, 16: EBUSY, 26: ETXTBSY, 37: EALREADY, 77: ENOLCK,
        // 104: ENOTRECOVERABLE, 105: EOWNERDEAD
        11 | 16 | 26 | 37 | 77 | 104 | 105 => ErrorKind::Busy,
        // 12: ENOMEM, 55: ENOBUFS
        12 | 55 => ErrorKind::OutOfMemory,
        // 17: EEXIST, 56: EISCONN
        17 | 56 => ErrorKind::AlreadyExists,
        // 18: EXDEV
        18 => ErrorKind::CrossesDevices,
        // 20: ENOTDIR
        20 => ErrorKind::NotADirectory,
        // 21: EISDIR
        21 => ErrorKind::IsADirectory,
        // 23: ENFILE, 24: EMFILE, 59: ETOOMANYREFS
        23 | 24 | 59 => ErrorKind::TooManyOpenFiles,
        // 27: EFBIG
        27 => ErrorKind::FileTooLarge,
        // 28: ENOSPC, 106: EQFULL
        28 | 106 => ErrorKind::NoSpace,
        // 30: EROFS
        30 => ErrorKind::ReadOnlyFilesystem,
        // 32: EPIPE, 58: ESHUTDOWN
        32 | 58 => ErrorKind::BrokenPipe,
        // 35: EAGAIN/EWOULDBLOCK, 36: EINPROGRESS
        35 | 36 => ErrorKind::WouldBlock,
        // 40: EMSGSIZE
        40 => ErrorKind::MessageTooLarge,
        // 41: EPROTOTYPE, 42: ENOPROTOOPT, 43: EPROTONOSUPPORT, 72..=76: RPC errors, 100: EPROTO
        41..=43 | 72..=76 | 100 => ErrorKind::Protocol,
        // 44: ESOCKTNOSUPPORT, 45: ENOTSUP, 46: EPFNOSUPPORT, 47: EAFNOSUPPORT,
        // 78: ENOSYS, 102: EOPNOTSUPP
        44..=47 | 78 | 102 => ErrorKind::Unsupported,
        // 48: EADDRINUSE
        48 => ErrorKind::AddrInUse,
        // 49: EADDRNOTAVAIL
        49 => ErrorKind::AddrNotAvailable,
        // 50: ENETDOWN, 51: ENETUNREACH
        50 | 51 => ErrorKind::NetworkUnreachable,
        // 52: ENETRESET, 54: ECONNRESET
        52 | 54 => ErrorKind::ConnectionReset,
        // 53: ECONNABORTED
        53 => ErrorKind::ConnectionAborted,
        // 57: ENOTCONN
        57 => ErrorKind::NotConnected,
        // 60: ETIMEDOUT, 101: ETIME
        60 | 101 => ErrorKind::TimedOut,
        // 61: ECONNREFUSED
        61 => ErrorKind::ConnectionRefused,
        // 62: ELOOP, 95: EMULTIHOP
        62 | 95 => ErrorKind::TooManySymlinks,
        // 63: ENAMETOOLONG
        63 => ErrorKind::NameTooLong,
        // 64: EHOSTDOWN, 65: EHOSTUNREACH
        64 | 65 => ErrorKind::HostUnreachable,
        // 66: ENOTEMPTY
        66 => ErrorKind::DirectoryNotEmpty,
        // 67: EPROCLIM, 68: EUSERS, 69: EDQUOT
        67..=69 => ErrorKind::QuotaExceeded,
        // 70: ESTALE
        70 => ErrorKind::StaleHandle,
        // 89: ECANCELED
        89 => ErrorKind::Canceled,
        // 107: ENOTCAPABLE (XNU macOS 15.4+ / iOS 18.4+ O_RESOLVE_BENEATH confinement escape)
        107 => ErrorKind::NotCapable,
        _ => ErrorKind::Other,
    }
}

#[cfg(target_os = "linux")]
impl From<crate::sys::Errno> for OsError {
    #[inline]
    fn from(errno: crate::sys::Errno) -> Self {
        Self::from_linux(i32::from(errno.as_raw()))
    }
}
