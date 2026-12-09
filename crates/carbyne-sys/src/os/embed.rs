use core::sync::atomic::{AtomicU8, Ordering};

use crate::error::OsError;
use crate::imp::active;

const STATE_UNINIT: u8 = 0;
const STATE_INIT_IN_PROGRESS: u8 = 1;
const STATE_ATTACHED: u8 = 2;

static ATTACH_STATE: AtomicU8 = AtomicU8::new(STATE_UNINIT);

/// Initializes `carbyne` runtime process state when embedded in a host process (`hosted` mode).
///
/// Idempotent and thread-safe: caches OS page size and CPU features once. On Apple platforms,
/// also executes the `O_RESOLVE_BENEATH` confinement self-test inside `os::paths::temp_dir()` and
/// returns `Err` if the host kernel does not enforce path confinement.
#[inline]
pub fn attach() -> Result<(), OsError> {
    loop {
        match ATTACH_STATE.load(Ordering::Acquire) {
            STATE_ATTACHED => return Ok(()),
            STATE_INIT_IN_PROGRESS => core::hint::spin_loop(),
            _ => {
                if ATTACH_STATE
                    .compare_exchange(
                        STATE_UNINIT,
                        STATE_INIT_IN_PROGRESS,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    match active::embed_attach() {
                        Ok(()) => {
                            ATTACH_STATE.store(STATE_ATTACHED, Ordering::Release);
                            return Ok(());
                        }
                        Err(err) => {
                            ATTACH_STATE.store(STATE_UNINIT, Ordering::Release);
                            return Err(err);
                        }
                    }
                }
            }
        }
    }
}

/// Returns `true` if [`attach`] (or standalone `entry!` startup) has completed successfully.
#[must_use]
#[inline]
pub fn is_attached() -> bool {
    ATTACH_STATE.load(Ordering::Acquire) == STATE_ATTACHED
}

#[allow(dead_code)]
#[inline]
pub(crate) fn mark_attached_from_entry() {
    ATTACH_STATE.store(STATE_ATTACHED, Ordering::Release);
}
