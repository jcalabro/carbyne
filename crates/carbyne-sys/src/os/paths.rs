use crate::error::OsError;
use crate::imp::active;

/// Writes the OS user/container temporary directory path (without trailing NUL) into `buf`,
/// returning the byte length written.
///
/// On Darwin, calls `confstr(_CS_DARWIN_USER_TEMP_DIR)` (which allocates internally on first call
/// in `libSystem`), so callers should query once during startup.
#[inline]
pub fn temp_dir(buf: &mut [u8]) -> Result<usize, OsError> {
    active::temp_dir(buf)
}

/// Writes the OS user/container cache directory path (without trailing NUL) into `buf`,
/// returning the byte length written.
///
/// On Darwin, calls `confstr(_CS_DARWIN_USER_CACHE_DIR)`.
#[inline]
pub fn cache_dir(buf: &mut [u8]) -> Result<usize, OsError> {
    active::cache_dir(buf)
}
