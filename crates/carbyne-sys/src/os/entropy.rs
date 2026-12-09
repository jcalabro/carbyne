use crate::error::OsError;
use crate::imp::active;

/// Reads OS cryptographic entropy into `buf`, returning the number of bytes filled.
#[inline]
pub fn read(buf: &mut [u8]) -> Result<usize, OsError> {
    active::entropy_read(buf)
}

/// Fills the entirety of `buf` with OS cryptographic entropy.
#[inline]
pub fn fill(buf: &mut [u8]) -> Result<(), OsError> {
    active::entropy_fill(buf)
}
