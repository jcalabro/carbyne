use crate::error::OsError;
use crate::imp::active;

/// Initializes `carbyne` runtime process state when embedded in a host process (`hosted` mode).
///
/// Caches OS page size and CPU features. On Apple platforms, also executes the `O_RESOLVE_BENEATH`
/// confinement self-test and returns `Err` if the host kernel does not enforce path confinement.
#[inline]
pub fn attach() -> Result<(), OsError> {
    active::embed_attach()
}
