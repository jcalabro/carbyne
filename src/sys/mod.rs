#[cfg(target_os = "linux")]
mod linux;

#[cfg(all(target_os = "linux", not(test), miri))]
#[doc(hidden)]
pub use linux::__rcore_miri_start;

#[cfg(all(target_os = "linux", not(test), not(miri)))]
#[doc(hidden)]
pub use linux::__rcore_start;

#[cfg(target_os = "linux")]
pub use linux::{exit, exit_group, write};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fd(i32);

impl Fd {
    pub const STDIN: Self = Self(0);
    pub const STDOUT: Self = Self(1);
    pub const STDERR: Self = Self(2);

    #[must_use]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Errno(u16);

impl Errno {
    #[must_use]
    pub const fn from_raw(code: u16) -> Self {
        Self(code)
    }

    #[must_use]
    pub const fn as_raw(self) -> u16 {
        self.0
    }
}
